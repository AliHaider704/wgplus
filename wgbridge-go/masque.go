package wgbridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
)

const (
	masqueRegBaseURL     = "https://api.cloudflareclient.com/v0a4471/reg"
	masqueConnectSNI     = "consumer-masque.cloudflareclient.com"
	masqueConnectURI     = "https://cloudflareaccess.com"
	masqueMaxInnerMTU    = 1220
	masqueNestedInnerMTU = 1120
	masqueH2InnerMTU     = 1380
	maxStripedConns      = 4
)

var (
	errMasqueRaceLost = errors.New("masque race lost before connect-ip")

	masqueH3Candidates = []string{
		"162.159.198.2:443",
		"162.159.199.1:443",
		"162.159.198.2:8443",
		"162.159.198.1:443",
		"162.159.199.2:443",
		"162.159.198.1:8443",
		"162.159.198.2:4500",
		"162.159.199.1:8095",
	}

	masqueH2Candidates = []string{
		"162.159.198.2:443",
		"162.159.199.2:443",
		"162.159.198.2:8443",
		"162.159.199.2:8443",
		"162.159.198.2:8095",
		"162.159.199.2:8095",
	}

	warpCleanIpCandidates = []string{
		"162.159.192.1:2408",
		"162.159.192.150:2408",
		"162.159.192.7:2408",
		"162.159.193.10:2408",
		"162.159.193.100:2408",
		"162.159.192.110:4500",
		"162.159.193.1:4500",
		"162.159.195.1:2408",
		"162.159.192.1:854",
		"162.159.192.7:500",
		"162.159.193.10:1701",
		"162.159.195.1:859",
		"162.159.192.150:890",
		"162.159.193.100:939",
		"162.159.192.110:1074",
		"188.114.96.1:2408",
		"188.114.96.1:854",
		"188.114.97.66:2408",
		"188.114.97.66:500",
		"188.114.98.224:4500",
		"188.114.98.224:890",
		"188.114.99.1:3138",
		"188.114.96.150:4177",
		"188.114.97.100:7156",
		"188.114.98.1:8854",
	}
)

type masqueCredentials struct {
	PrivKeyB64 string
	PeerPubB64 string
	ClientIP   string
	EndpointV4 string
}

type masqueRegRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FcmToken  string `json:"fcm_token"`
	Tos       string `json:"tos"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OsVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type masquePatchRequest struct {
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
}

type masqueRegResponse struct {
	ID          string `json:"id"`
	Token       string `json:"token"`
	WarpEnabled *bool  `json:"warp_enabled,omitempty"`
	Config      struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4   string `json:"v4"`
				V6   string `json:"v6"`
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

type cachedRouteDecision struct {
	transport string // "masque-h3", "masque-h2", "warp-awg"
	endpoints []string
	rttMs     int64
	cachedAt  time.Time
}

type arbiterDecisionSnapshot struct {
	Mode        string `json:"mode"`
	Chosen      string `json:"chosen"`
	WarpRttMs   int64  `json:"warpRttMs"`
	MasqueRttMs int64  `json:"masqueRttMs"`
	Reason      string `json:"reason"`
}

var (
	masqueCredsMu        sync.Mutex
	masqueCredsPool      []masqueCredentials
	warpAuxCredsMu       sync.Mutex
	warpAuxCredsPool     []warpGeneratedConfig
	arbiterCacheMu       sync.Mutex
	arbiterCacheByLocal  = make(map[string]cachedRouteDecision)
	lastArbiterMu        sync.Mutex
	lastArbiterDecision  arbiterDecisionSnapshot
	masqueTlsSessionCache = tls.NewLRUClientSessionCache(64)
	masqueQuicTokenStore  = quic.NewLRUTokenStore(16, 4)
	masqueQuicErrCount    atomic.Uint64
	evictedAuxCount       atomic.Uint64
	autoFailoverCount     atomic.Uint64
	mtuStepDownCount      atomic.Uint64
	cfRegMu               sync.Mutex
	lastCfRegAt           time.Time
	cfRegVersionURLs      = []string{
		"https://api.cloudflareclient.com/v0a4471/reg",
		"https://api.cloudflareclient.com/v0a2158/reg",
		"https://api.cloudflareclient.com/v0a3922/reg",
	}
)

func recordArbiterDecision(mode, chosen string, warpRtt, masqueRtt int64, reason string) {
	lastArbiterMu.Lock()
	lastArbiterDecision = arbiterDecisionSnapshot{
		Mode:        mode,
		Chosen:      chosen,
		WarpRttMs:   warpRtt,
		MasqueRttMs: masqueRtt,
		Reason:      reason,
	}
	lastArbiterMu.Unlock()
}

func getArbiterDecisionSnapshot() arbiterDecisionSnapshot {
	lastArbiterMu.Lock()
	s := lastArbiterDecision
	lastArbiterMu.Unlock()
	return s
}

func buildMasqueH3EndpointList(creds masqueCredentials) []string {
	var list []string
	seen := make(map[string]bool)
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			list = append(list, ep)
		}
	}
	if ip := strings.TrimSpace(creds.EndpointV4); ip != "" {
		add(net.JoinHostPort(ip, "8443"))
		add(net.JoinHostPort(ip, "443"))
		add(net.JoinHostPort(ip, "4500"))
		add(net.JoinHostPort(ip, "8095"))
	}
	for _, ep := range masqueH3Candidates {
		add(ep)
	}
	return list
}

func buildMasqueH2EndpointList(creds masqueCredentials) []string {
	var list []string
	seen := make(map[string]bool)
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			list = append(list, ep)
		}
	}
	if ip := strings.TrimSpace(creds.EndpointV4); ip != "" {
		add(net.JoinHostPort(ip, "443"))
		add(net.JoinHostPort(ip, "8443"))
		add(net.JoinHostPort(ip, "8095"))
	}
	for _, ep := range masqueH2Candidates {
		add(ep)
	}
	return list
}

const cfRegMinSpacing = 800 * time.Millisecond

func waitCfRegPace(ctx context.Context) error {
	for {
		cfRegMu.Lock()
		wait := cfRegMinSpacing - time.Since(lastCfRegAt)
		if wait <= 0 {
			lastCfRegAt = time.Now()
			cfRegMu.Unlock()
			return nil
		}
		cfRegMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func isHttp429Error(err error) bool {
	return err != nil && strings.Contains(err.Error(), "429")
}

var cfReg429CooldownUntil atomic.Int64

func noteCfReg429() {
	cfReg429CooldownUntil.Store(time.Now().Add(90 * time.Second).Unix())
}

func isCfReg429CoolingDown() bool {
	return time.Now().Unix() < cfReg429CooldownUntil.Load()
}

func activateWarpDevice(ctx context.Context, regBaseURL, id, token string, httpClient *http.Client) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(token) == "" || httpClient == nil {
		return errors.New("missing WARP device credentials for activation")
	}
	patchURL := strings.TrimRight(regBaseURL, "/") + "/" + strings.TrimSpace(id)
	body, err := json.Marshal(map[string]bool{"warp_enabled": true})
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(600 * time.Millisecond):
			}
		}
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, reqErr := http.NewRequestWithContext(pCtx, http.MethodPatch, patchURL, bytes.NewReader(body))
		if reqErr != nil {
			cancel()
			return reqErr
		}
		applyCfClientHeaders(req)
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			cancel()
			lastErr = doErr
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("WARP activation HTTP %d", resp.StatusCode)
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

func applyCfClientHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "WARP for Android")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Connection", "Keep-Alive")
}

func generateMasqueEcKeypair() ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pubPKIX, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return privDER, pubPKIX, nil
}

func enrollMasqueAccount(ctx context.Context, regBaseURL string, httpClient *http.Client) (masqueCredentials, error) {
	if strings.TrimSpace(regBaseURL) == "" {
		regBaseURL = masqueRegBaseURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	urls := []string{regBaseURL}
	backoffs := []time.Duration{1200 * time.Millisecond, 2200 * time.Millisecond}
	if regBaseURL == masqueRegBaseURL {
		urls = cfRegVersionURLs
	}

	var lastErr error
	for attempt := 0; attempt < len(urls); attempt++ {
		if err := waitCfRegPace(ctx); err != nil {
			return masqueCredentials{}, err
		}
		creds, statusCode, err := enrollMasqueAccountOnce(ctx, urls[attempt], httpClient)
		if err == nil {
			return creds, nil
		}
		lastErr = err
		if regBaseURL != masqueRegBaseURL {
			break
		}
		if statusCode == http.StatusTooManyRequests || statusCode == 0 {
			mu.Lock()
			tunNet := activeTnet
			isRun := running
			mu.Unlock()
			if isRun && tunNet != nil {
				if fbClient := newCfFallbackHTTPClient(tunNet); fbClient != nil {
					if fbCreds, _, fbErr := enrollMasqueAccountOnce(ctx, urls[attempt], fbClient); fbErr == nil {
						return fbCreds, nil
					}
				}
			}
		}
		if statusCode != http.StatusTooManyRequests || attempt >= len(backoffs) {
			break
		}
		select {
		case <-ctx.Done():
			return masqueCredentials{}, ctx.Err()
		case <-time.After(backoffs[attempt]):
		}
	}
	return masqueCredentials{}, lastErr
}

func enrollMasqueAccountOnce(ctx context.Context, regBaseURL string, httpClient *http.Client) (masqueCredentials, int, error) {
	privDER, pubPKIX, err := generateMasqueEcKeypair()
	if err != nil {
		return masqueCredentials{}, 0, err
	}
	ecPubB64 := base64.StdEncoding.EncodeToString(pubPKIX)
	var serialBytes [8]byte
	_, _ = rand.Read(serialBytes[:])

	// Try single-step atomic MASQUE enrollment directly on POST /reg first.
	regBody, err := json.Marshal(masqueRegRequest{
		Key:       ecPubB64,
		Tos:       time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Model:     "PC",
		Serial:    hex.EncodeToString(serialBytes[:]),
		OsVersion: "15",
		KeyType:   "secp256r1",
		TunType:   "masque",
		Locale:    "en_US",
	})
	if err != nil {
		return masqueCredentials{}, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regBaseURL, bytes.NewReader(regBody))
	if err != nil {
		return masqueCredentials{}, 0, err
	}
	applyCfClientHeaders(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		return masqueCredentials{}, 0, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if err != nil {
		return masqueCredentials{}, 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return masqueCredentials{}, resp.StatusCode, fmt.Errorf("MASQUE reg HTTP %d", resp.StatusCode)
	}
	var regParsed masqueRegResponse
	if err := json.Unmarshal(body, &regParsed); err != nil {
		return masqueCredentials{}, 0, err
	}

	enrolled := regParsed
	if len(enrolled.Config.Peers) == 0 || strings.TrimSpace(enrolled.Config.Peers[0].PublicKey) == "" {
		if strings.TrimSpace(regParsed.ID) == "" || strings.TrimSpace(regParsed.Token) == "" {
			return masqueCredentials{}, 0, errors.New("MASQUE reg missing device credentials")
		}
		patchURL := strings.TrimRight(regBaseURL, "/") + "/" + regParsed.ID
		patchBody, err := json.Marshal(masquePatchRequest{
			Key:     ecPubB64,
			KeyType: "secp256r1",
			TunType: "masque",
		})
		if err != nil {
			return masqueCredentials{}, 0, err
		}
		if err := waitCfRegPace(ctx); err != nil {
			return masqueCredentials{}, 0, err
		}
		patchReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, bytes.NewReader(patchBody))
		if err != nil {
			return masqueCredentials{}, 0, err
		}
		applyCfClientHeaders(patchReq)
		patchReq.Header.Set("Authorization", "Bearer "+regParsed.Token)

		patchResp, err := httpClient.Do(patchReq)
		if err != nil {
			return masqueCredentials{}, 0, err
		}
		patchBytes, err := io.ReadAll(io.LimitReader(patchResp.Body, 64*1024))
		_ = patchResp.Body.Close()
		if err != nil {
			return masqueCredentials{}, 0, err
		}
		if patchResp.StatusCode < 200 || patchResp.StatusCode >= 300 {
			return masqueCredentials{}, patchResp.StatusCode, fmt.Errorf("MASQUE enroll PATCH HTTP %d", patchResp.StatusCode)
		}
		if err := json.Unmarshal(patchBytes, &enrolled); err != nil {
			return masqueCredentials{}, 0, err
		}
	}
	if len(enrolled.Config.Peers) == 0 || strings.TrimSpace(enrolled.Config.Peers[0].PublicKey) == "" {
		return masqueCredentials{}, 0, errors.New("MASQUE enroll missing peer public key")
	}
	if strings.TrimSpace(regParsed.ID) != "" && strings.TrimSpace(regParsed.Token) != "" && (enrolled.WarpEnabled == nil || !*enrolled.WarpEnabled) {
		if actErr := activateWarpDevice(ctx, regBaseURL, regParsed.ID, regParsed.Token, httpClient); actErr != nil && enrolled.WarpEnabled != nil && !*enrolled.WarpEnabled {
			return masqueCredentials{}, 0, actErr
		}
	}
	rawPeerPub := strings.TrimSpace(enrolled.Config.Peers[0].PublicKey)
	if blk, _ := pem.Decode([]byte(rawPeerPub)); blk != nil && len(blk.Bytes) > 0 {
		rawPeerPub = base64.StdEncoding.EncodeToString(blk.Bytes)
	}
	epV4 := ""
	if rawV4 := strings.TrimSpace(enrolled.Config.Peers[0].Endpoint.V4); rawV4 != "" {
		cand := strings.TrimSuffix(rawV4, ":0")
		if h, _, splitErr := net.SplitHostPort(rawV4); splitErr == nil && h != "" {
			cand = h
		}
		if ip := net.ParseIP(cand); ip != nil && ip.To4() != nil {
			epV4 = cand
		}
	}
	v4 := strings.TrimSpace(enrolled.Config.Interface.Addresses.V4)
	if v4 == "" {
		v4 = "172.16.0.2/32"
	} else if !strings.Contains(v4, "/") {
		v4 += "/32"
	}
	return masqueCredentials{
		PrivKeyB64: base64.StdEncoding.EncodeToString(privDER),
		PeerPubB64: rawPeerPub,
		ClientIP:   v4,
		EndpointV4: epV4,
	}, 200, nil
}

func getMasqueCredsPool(ctx context.Context, primary masqueCredentials, count int) []masqueCredentials {
	if count < 1 {
		count = 1
	}
	seen := make(map[string]bool)
	var result []masqueCredentials
	primaryKey := strings.TrimSpace(primary.PrivKeyB64)
	if primaryKey != "" && strings.TrimSpace(primary.PeerPubB64) != "" {
		seen[primaryKey] = true
		result = append(result, primary)
	}

	masqueCredsMu.Lock()
	for _, c := range masqueCredsPool {
		if len(result) >= count {
			break
		}
		k := strings.TrimSpace(c.PrivKeyB64)
		if k != "" && !seen[k] {
			seen[k] = true
			result = append(result, c)
		}
	}
	masqueCredsMu.Unlock()

	if count > maxStripedConns {
		count = maxStripedConns
	}
	if len(result) >= count || isCfReg429CoolingDown() {
		if len(result) > count {
			return result[:count]
		}
		return result
	}

	// Enroll up to `count` fresh credentials sequentially across URLs to unlock 4-channel striping.
	httpClient := &http.Client{Timeout: 8 * time.Second}
	for attempt := 0; len(result) < count && attempt < 3 && ctx.Err() == nil && !isCfReg429CoolingDown(); attempt++ {
		regURL := cfRegVersionURLs[attempt%len(cfRegVersionURLs)]
		cCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		c, statusCode, err := enrollMasqueAccountOnce(cCtx, regURL, httpClient)
		cancel()
		if err != nil {
			RecordDiag("MASQUE", "ENROLL_POOL_ERR", err.Error())
			if statusCode == http.StatusTooManyRequests || isHttp429Error(err) {
				noteCfReg429()
				break
			}
			continue
		}
		k := strings.TrimSpace(c.PrivKeyB64)
		if k != "" && !seen[k] {
			masqueCredsMu.Lock()
			masqueCredsPool = append(masqueCredsPool, c)
			if len(masqueCredsPool) > 8 {
				masqueCredsPool = masqueCredsPool[len(masqueCredsPool)-8:]
			}
			masqueCredsMu.Unlock()
			seen[k] = true
			result = append(result, c)
		}
	}
	return result
}

func newCfFallbackHTTPClient(fallbackNet *fastNet) *http.Client {
	if fallbackNet == nil {
		return nil
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			ServerName: "api.cloudflareclient.com",
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(dCtx context.Context, network, address string) (net.Conn, error) {
			candidates := make([]string, 0, 4)
			seen := make(map[string]bool, 4)
			addCand := func(ep string) {
				ep = strings.TrimSpace(ep)
				if ep != "" && !seen[ep] {
					seen[ep] = true
					candidates = append(candidates, ep)
				}
			}
			if resolved, rErr := ResolveEndpointDoH("api.cloudflareclient.com:443", true); rErr == nil {
				addCand(resolved)
			}
			addCand("104.16.132.229:443")
			addCand("104.16.133.229:443")
			addCand(address)

			var lastErr error
			for _, target := range candidates {
				if dCtx.Err() != nil {
					return nil, dCtx.Err()
				}
				attemptCtx, cancel := context.WithTimeout(dCtx, 4*time.Second)
				conn, err := fallbackNet.DialContext(attemptCtx, "tcp", target)
				cancel()
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("fallback WARP registration dial failed")
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   8 * time.Second,
		Transport: transport,
	}
}

func getAuxWarpPool(ctx context.Context, count int) []warpGeneratedConfig {
	return getAuxWarpPoolWithFallback(ctx, count, nil)
}

func getAuxWarpPoolWithFallback(ctx context.Context, count int, fallbackNet *fastNet) []warpGeneratedConfig {
	if count <= 0 {
		return nil
	}
	if count > maxStripedConns-1 {
		count = maxStripedConns - 1
	}
	warpAuxCredsMu.Lock()
	existing := append([]warpGeneratedConfig(nil), warpAuxCredsPool...)
	warpAuxCredsMu.Unlock()

	if len(existing) >= count {
		return existing[:count]
	}

	fallbackClient := newCfFallbackHTTPClient(fallbackNet)
	if isCfReg429CoolingDown() && fallbackClient == nil {
		return existing
	}

	httpClient := &http.Client{Timeout: 7 * time.Second}
	preferFallback := false
	triedFallback := false
	backoffs := []time.Duration{1400 * time.Millisecond, 2400 * time.Millisecond}
	backoffIdx := 0
	maxAttempts := 5
	for attempt := 0; len(existing) < count && attempt < maxAttempts && ctx.Err() == nil; attempt++ {
		if !preferFallback && isCfReg429CoolingDown() {
			if fallbackClient != nil && !triedFallback {
				preferFallback = true
				triedFallback = true
			} else {
				break
			}
		}
		regURL := cfRegVersionURLs[attempt%len(cfRegVersionURLs)]
		client := httpClient
		if preferFallback && fallbackClient != nil {
			client = fallbackClient
		}
		cCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		cfg, statusCode, err := registerWarpWireGuardAttempt(cCtx, regURL, client)
		cancel()
		if err == nil {
			warpAuxCredsMu.Lock()
			warpAuxCredsPool = append(warpAuxCredsPool, cfg)
			if len(warpAuxCredsPool) > 8 {
				warpAuxCredsPool = warpAuxCredsPool[len(warpAuxCredsPool)-8:]
			}
			warpAuxCredsMu.Unlock()
			existing = append(existing, cfg)
			continue
		}
		RecordDiag("WARP", "AUX_ENROLL_ERR", err.Error())
		if statusCode == http.StatusTooManyRequests || isHttp429Error(err) {
			if !preferFallback {
				noteCfReg429()
			}
			if !preferFallback && fallbackClient != nil && !triedFallback {
				preferFallback = true
				triedFallback = true
				continue
			}
			break
		}
		if !preferFallback && fallbackClient != nil && statusCode == 0 && !triedFallback {
			preferFallback = true
			triedFallback = true
			continue
		}
		if preferFallback && statusCode == 0 {
			preferFallback = false
		}
		delay := backoffs[backoffIdx%len(backoffs)]
		backoffIdx++
		select {
		case <-ctx.Done():
			break
		case <-time.After(delay):
		}
	}
	if len(existing) > count {
		existing = existing[:count]
	}
	return existing
}

func prepareMasqueTlsConfig(creds masqueCredentials, nextProtos []string) (*tls.Config, error) {
	privDER, err := base64.StdEncoding.DecodeString(strings.TrimSpace(creds.PrivKeyB64))
	if err != nil {
		return nil, fmt.Errorf("invalid MASQUE private key base64: %w", err)
	}
	privKey, err := x509.ParseECPrivateKey(privDER)
	if err != nil {
		return nil, fmt.Errorf("invalid MASQUE EC private key: %w", err)
	}
	rawPeerStr := strings.TrimSpace(creds.PeerPubB64)
	var peerPubDER []byte
	if blk, _ := pem.Decode([]byte(rawPeerStr)); blk != nil && len(blk.Bytes) > 0 {
		peerPubDER = blk.Bytes
	} else {
		peerPubDER, err = base64.StdEncoding.DecodeString(rawPeerStr)
		if err != nil {
			return nil, fmt.Errorf("invalid MASQUE peer public key base64: %w", err)
		}
	}
	parsedPub, err := x509.ParsePKIXPublicKey(peerPubDER)
	if err != nil {
		return nil, fmt.Errorf("invalid MASQUE peer PKIX key: %w", err)
	}
	peerPubKey, ok := parsedPub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("MASQUE peer public key is not ECDSA")
	}

	now := time.Now()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-366 * 24 * time.Hour),
		NotAfter:     now.Add(366 * 24 * time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create MASQUE client cert: %w", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{leafDER},
				PrivateKey:  privKey,
			},
		},
		ClientSessionCache: masqueTlsSessionCache,
		ServerName:         masqueConnectSNI,
		NextProtos:         nextProtos,
		InsecureSkipVerify: true, // Hostname is anycast IP; verified strictly via pinned ECDSA pubkey below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("MASQUE server presented no certificate")
			}
			cert, pErr := x509.ParseCertificate(rawCerts[0])
			if pErr != nil {
				return pErr
			}
			ecPub, okEc := cert.PublicKey.(*ecdsa.PublicKey)
			if !okEc {
				return x509.ErrUnsupportedAlgorithm
			}
			if !ecPub.Equal(peerPubKey) {
				return x509.CertificateInvalidError{
					Cert:   cert,
					Reason: 10,
					Detail: "MASQUE endpoint public key mismatch",
				}
			}
			return nil
		},
	}, nil
}

type masquePacketConn interface {
	WritePacketBuffer(buf []byte, packetOffset, packetLen int) ([]byte, error)
	ReadPacketZeroCopy(allowAny bool) ([]byte, error)
	Close() error
}

var h2CapsuleBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

type h2CapsuleFrame struct {
	data    []byte
	poolBuf *[]byte
}

type h2CapsulePipeReader struct {
	ch         chan h2CapsuleFrame
	closeCh    chan struct{}
	closeOnce  sync.Once
	cur        []byte
	curPoolBuf *[]byte
}

func newH2CapsulePipeReader() *h2CapsulePipeReader {
	return &h2CapsulePipeReader{
		ch:      make(chan h2CapsuleFrame, 2048),
		closeCh: make(chan struct{}),
	}
}

func (r *h2CapsulePipeReader) recycleCurLocked() {
	if r.curPoolBuf != nil {
		if cap(*r.curPoolBuf) <= 4096 {
			*r.curPoolBuf = (*r.curPoolBuf)[:0]
			h2CapsuleBufPool.Put(r.curPoolBuf)
		}
		r.curPoolBuf = nil
	}
	r.cur = nil
}

func (r *h2CapsulePipeReader) Enqueue(frame h2CapsuleFrame) error {
	recycle := func() {
		if frame.poolBuf != nil && cap(*frame.poolBuf) <= 4096 {
			*frame.poolBuf = (*frame.poolBuf)[:0]
			h2CapsuleBufPool.Put(frame.poolBuf)
		}
	}
	select {
	case <-r.closeCh:
		recycle()
		return net.ErrClosed
	default:
	}
	select {
	case r.ch <- frame:
		return nil
	case <-r.closeCh:
		recycle()
		return net.ErrClosed
	}
}

func (r *h2CapsulePipeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.cur) == 0 {
		r.recycleCurLocked()
		select {
		case <-r.closeCh:
			return 0, io.EOF
		case next, ok := <-r.ch:
			if !ok {
				return 0, io.EOF
			}
			r.cur = next.data
			r.curPoolBuf = next.poolBuf
		}
	}
	n := copy(p, r.cur)
	r.cur = r.cur[n:]
	if len(r.cur) == 0 {
		r.recycleCurLocked()
	}
	for len(r.cur) == 0 && n < len(p) {
		select {
		case next, ok := <-r.ch:
			if !ok {
				return n, nil
			}
			k := copy(p[n:], next.data)
			n += k
			if k < len(next.data) {
				r.cur = next.data[k:]
				r.curPoolBuf = next.poolBuf
				return n, nil
			}
			if next.poolBuf != nil && cap(*next.poolBuf) <= 4096 {
				*next.poolBuf = (*next.poolBuf)[:0]
				h2CapsuleBufPool.Put(next.poolBuf)
			}
		default:
			return n, nil
		}
	}
	return n, nil
}

func (r *h2CapsulePipeReader) Close() error {
	r.closeOnce.Do(func() {
		close(r.closeCh)
		for {
			select {
			case f := <-r.ch:
				if f.poolBuf != nil && cap(*f.poolBuf) <= 4096 {
					*f.poolBuf = (*f.poolBuf)[:0]
					h2CapsuleBufPool.Put(f.poolBuf)
				}
			default:
				return
			}
		}
	})
	return nil
}

type bufferedH2MasqueConn struct {
	reqBody   *h2CapsulePipeReader
	respBody  io.ReadCloser
	readMu    sync.Mutex
	recvBuf   []byte
	rOff      int
	wOff      int
	pktOut    []byte
	closeOnce sync.Once
	closeCh   chan struct{}
}

func prepareOutgoingIpPacket(packet []byte) bool {
	if len(packet) == 0 {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return false
		}
		ihl := int(packet[0]&0x0f) * 4
		if ihl < 20 || len(packet) < ihl || packet[8] <= 1 {
			return false
		}
		packet[8]--
		packet[10] = 0
		packet[11] = 0
		binary.BigEndian.PutUint16(packet[10:12], rfc1071Checksum(packet[:ihl]))
		return true
	case 6:
		if len(packet) < 40 || packet[7] <= 1 {
			return false
		}
		packet[7]--
		return true
	default:
		return false
	}
}

func parseH2Varint(buf []byte) (v uint64, n int, ok bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	n = 1 << (buf[0] >> 6)
	if len(buf) < n {
		return 0, 0, false
	}
	v = uint64(buf[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(buf[i])
	}
	return v, n, true
}

func parseH2Capsule(buf []byte) (capsuleType uint64, payload []byte, consumed int, ok bool, err error) {
	cType, tLen, ok := parseH2Varint(buf)
	if !ok {
		return 0, nil, 0, false, nil
	}
	pLen, pLenBytes, ok := parseH2Varint(buf[tLen:])
	if !ok {
		return 0, nil, 0, false, nil
	}
	hdrLen := tLen + pLenBytes
	totalLen := hdrLen + int(pLen)
	if pLen > 65536 || totalLen < hdrLen {
		return 0, nil, 0, false, errors.New("connect-ip: malformed H2 capsule length")
	}
	if len(buf) < totalLen {
		return 0, nil, 0, false, nil
	}
	return cType, buf[hdrLen:totalLen], totalLen, true, nil
}

func dialMasqueH2Buffered(ctx context.Context, client *http.Client, targetURL string, headers http.Header) (masquePacketConn, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	reqPipe := newH2CapsulePipeReader()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, u.String(), reqPipe)
	if err != nil {
		_ = reqPipe.Close()
		return nil, err
	}
	if u.Port() != "" {
		req.Host = u.Host
	} else {
		req.Host = u.Hostname() + ":443"
	}
	req.ContentLength = -1
	req.Header = headers.Clone()

	rsp, err := client.Do(req)
	if err != nil {
		_ = reqPipe.Close()
		return nil, fmt.Errorf("connect-ip: failed to send request: %w", err)
	}
	if rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		_ = reqPipe.Close()
		_ = rsp.Body.Close()
		return nil, fmt.Errorf("connect-ip: server responded with %d", rsp.StatusCode)
	}
	return &bufferedH2MasqueConn{
		reqBody:  reqPipe,
		respBody: rsp.Body,
		recvBuf:  make([]byte, 128*1024),
		pktOut:   make([]byte, 2048),
		closeCh:  make(chan struct{}),
	}, nil
}

func (c *bufferedH2MasqueConn) WritePacketBuffer(buf []byte, packetOffset, packetLen int) ([]byte, error) {
	if packetOffset < 0 || packetLen < 0 || packetOffset+packetLen > len(buf) {
		return nil, errors.New("connect-ip: invalid packet bounds")
	}
	packet := buf[packetOffset : packetOffset+packetLen]
	if !prepareOutgoingIpPacket(packet) {
		return nil, nil
	}
	bufPtr := h2CapsuleBufPool.Get().(*[]byte)
	frame := (*bufPtr)[:0]
	frame = quicvarint.Append(frame, 0)
	frame = quicvarint.Append(frame, uint64(packetLen))
	frame = append(frame, packet...)
	*bufPtr = frame
	return nil, c.reqBody.Enqueue(h2CapsuleFrame{data: frame, poolBuf: bufPtr})
}

func (c *bufferedH2MasqueConn) ReadPacketZeroCopy(_ bool) ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		cType, payload, consumed, ok, err := parseH2Capsule(c.recvBuf[c.rOff:c.wOff])
		if err != nil {
			return nil, err
		}
		if ok {
			if cType != 0 {
				c.rOff += consumed
				continue
			}
			n := len(payload)
			var valid bool
			if n >= 20 && (payload[0]>>4) == 4 {
				valid = true
			} else if n >= 40 && (payload[0]>>4) == 6 {
				valid = true
			}
			if !valid || n > len(c.pktOut) {
				c.rOff += consumed
				continue
			}
			copy(c.pktOut[:n], payload)
			c.rOff += consumed
			return c.pktOut[:n], nil
		}
		if c.rOff > 0 {
			if c.rOff == c.wOff {
				c.rOff = 0
				c.wOff = 0
			} else {
				copy(c.recvBuf, c.recvBuf[c.rOff:c.wOff])
				c.wOff -= c.rOff
				c.rOff = 0
			}
		}
		if c.wOff == len(c.recvBuf) {
			grown := make([]byte, len(c.recvBuf)*2)
			copy(grown, c.recvBuf[:c.wOff])
			c.recvBuf = grown
		}
		nr, rErr := c.respBody.Read(c.recvBuf[c.wOff:])
		if nr > 0 {
			c.wOff += nr
			continue
		}
		if rErr != nil {
			return nil, rErr
		}
	}
}

func (c *bufferedH2MasqueConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		_ = c.reqBody.Close()
		_ = c.respBody.Close()
	})
	return nil
}

type masqueSession struct {
	ctx             context.Context
	cancel          context.CancelFunc
	creds           masqueCredentials
	endpoint        string
	useH2           bool
	udpConn         *net.UDPConn
	quicConn        *quic.Conn
	h3Tr            *http3.Transport
	ipConn          masquePacketConn
	tun             *fastNetTun
	tnet            *fastNet
	rxBytes         atomic.Uint64
	txBytes         atomic.Uint64
	lastRxNano      atomic.Int64
	lastHsSec       atomic.Int64
	connected       atomic.Bool
	closed          atomic.Bool
	closeOnce       sync.Once
	handshakeRttMs  int64
	dialedMtu       int
	dgramClamped    atomic.Bool
}

func (m *masqueSession) stats() (rx uint64, tx uint64, hsSec int64) {
	if m == nil {
		return 0, 0, 0
	}
	return m.rxBytes.Load(), m.txBytes.Load(), m.lastHsSec.Load()
}

func (m *masqueSession) close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		m.connected.Store(false)
		if m.cancel != nil {
			m.cancel()
		}
		if m.ipConn != nil {
			_ = m.ipConn.Close()
		}
		if m.h3Tr != nil {
			_ = m.h3Tr.Close()
		}
		if m.quicConn != nil {
			_ = m.quicConn.CloseWithError(0, "tunnel_stop")
		}
		if m.udpConn != nil {
			_ = m.udpConn.Close()
		}
		if m.tun != nil {
			_ = m.tun.Close()
		}
	})
}

func dialMasqueSession(
	parentCtx context.Context,
	creds masqueCredentials,
	endpoint string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	return dialMasqueSessionInternal(parentCtx, parentCtx, creds, endpoint, useH2, localAddrs, dnsAddrs, mtu, nil)
}

func dialMasqueSessionInternal(
	parentCtx context.Context,
	dialCtx context.Context,
	creds masqueCredentials,
	endpoint string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
	dialClaimed *atomic.Bool,
) (*masqueSession, error) {
	if dialCtx == nil {
		dialCtx = parentCtx
	}
	protos := []string{http3.NextProtoH3}
	if useH2 {
		protos = []string{"h2"}
	}
	tlsCfg, err := prepareMasqueTlsConfig(creds, protos)
	if err != nil {
		return nil, err
	}

	maxCap := effectiveMasqueInnerMTU()
	if useH2 {
		maxCap = masqueH2InnerMTU
		if mtu <= 0 || mtu < maxCap {
			mtu = maxCap
		}
	}
	if mtu <= 0 || mtu > maxCap {
		mtu = maxCap
	}
	if strings.TrimSpace(creds.ClientIP) != "" {
		if parsed, pErr := parseAddresses(creds.ClientIP); pErr == nil && len(parsed) > 0 {
			localAddrs = parsed
		}
	}
	if len(localAddrs) == 0 {
		localAddrs = []netip.Addr{netip.MustParseAddr("172.16.0.2")}
	}
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}

	tunDev, fnet, err := createFastNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, err
	}
	ftun, _ := tunDev.(*fastNetTun)

	// Use sessCtx (not a short function-scoped timeout ctx) for connectip.Dial/DialH2 because
	// connect-ip-go binds the HTTP/3 or HTTP/2 CONNECT stream lifetime to the dial context.
	sessCtx, cancel := context.WithCancel(parentCtx)

	tStart := time.Now()
	template := uritemplate.MustNew(masqueConnectURI)
	extraHdr := http.Header{"User-Agent": []string{""}}

	var (
		udpConn  *net.UDPConn
		quicConn *quic.Conn
		h3Tr     *http3.Transport
		ipConn   masquePacketConn
	)

	if useH2 {
		tcpAddr, rErr := net.ResolveTCPAddr("tcp", endpoint)
		if rErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, rErr
		}
		h2Hdr := extraHdr.Clone()
		h2Hdr.Set("cf-connect-proto", "cf-connect-ip")
		h2Hdr.Set("pq-enabled", "false")

		sockBuf := udpSocketBufSize
		if desktopModeFlag.Load() {
			sockBuf = desktopUdpSocketBufSize
		}
		h2Client := &http.Client{
			Transport: &http2.Transport{
				MaxReadFrameSize: 262144,
				ReadIdleTimeout:  30 * time.Second,
				PingTimeout:      10 * time.Second,
				DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
					d := &net.Dialer{Timeout: 3 * time.Second}
					rawConn, dErr := d.DialContext(ctx, network, tcpAddr.String())
					if dErr != nil {
						return nil, dErr
					}
					if tc, ok := rawConn.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
						_ = tc.SetReadBuffer(sockBuf)
						_ = tc.SetWriteBuffer(sockBuf)
					}
					tConn := tls.Client(rawConn, tlsCfg)
					if hErr := tConn.HandshakeContext(ctx); hErr != nil {
						_ = rawConn.Close()
						return nil, hErr
					}
					return tConn, nil
				},
			},
		}
		var connectDone atomic.Bool
		dialTimer := time.AfterFunc(3500*time.Millisecond, func() {
			if !connectDone.Load() {
				cancel()
			}
		})
		c, dErr := dialMasqueH2Buffered(sessCtx, h2Client, masqueConnectURI, h2Hdr)
		connectDone.Store(true)
		dialTimer.Stop()
		if dErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, dErr
		}
		ipConn = c
	} else {
		udpAddr, rErr := net.ResolveUDPAddr("udp", endpoint)
		if rErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, rErr
		}
		netFam := "udp4"
		bindAddr := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
		if udpAddr.IP.To4() == nil {
			netFam = "udp6"
			bindAddr = &net.UDPAddr{IP: net.IPv6zero, Port: 0}
		}
		udpConn, err = net.ListenUDP(netFam, bindAddr)
		if err != nil {
			cancel()
			_ = tunDev.Close()
			return nil, err
		}
		sockBuf := udpSocketBufSize
		if desktopModeFlag.Load() {
			sockBuf = desktopUdpSocketBufSize
		}
		_ = udpConn.SetReadBuffer(sockBuf)
		_ = udpConn.SetWriteBuffer(sockBuf)

		initPktSize := uint16(1200)
		disablePmtud := true
		qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 8}
		qCfg := &quic.Config{
			EnableDatagrams:                true,
			TokenStore:                     masqueQuicTokenStore,
			KeepAlivePeriod:                25 * time.Second,
			MaxIdleTimeout:                 120 * time.Second,
			InitialStreamReceiveWindow:     16 * 1024 * 1024,
			MaxStreamReceiveWindow:         32 * 1024 * 1024,
			InitialConnectionReceiveWindow: 32 * 1024 * 1024,
			MaxConnectionReceiveWindow:     64 * 1024 * 1024,
			InitialPacketSize:              initPktSize,
			DisablePathMTUDiscovery:        disablePmtud,
		}
		quicDialCtx, quicCancel := context.WithTimeout(dialCtx, 3200*time.Millisecond)
		quicConn, err = qtr.Dial(quicDialCtx, udpAddr, tlsCfg, qCfg)
		quicCancel()
		if err != nil {
			if !(dialClaimed != nil && dialClaimed.Load() && errors.Is(err, context.Canceled)) {
				masqueQuicErrCount.Add(1)
			}
			_ = udpConn.Close()
			cancel()
			_ = tunDev.Close()
			if dialClaimed != nil && dialClaimed.Load() && errors.Is(err, context.Canceled) {
				return nil, errMasqueRaceLost
			}
			return nil, err
		}
		if dialClaimed != nil && !dialClaimed.CompareAndSwap(false, true) {
			_ = quicConn.CloseWithError(0, "race_lost")
			_ = udpConn.Close()
			cancel()
			_ = tunDev.Close()
			return nil, errMasqueRaceLost
		}
		h3Tr = &http3.Transport{
			EnableDatagrams: true,
			AdditionalSettings: map[uint64]uint64{
				0x276: 1,
			},
			DisableCompression: true,
		}
		hconn := h3Tr.NewClientConn(quicConn)
		var connectDone atomic.Bool
		dialTimer := time.AfterFunc(3500*time.Millisecond, func() {
			if !connectDone.Load() {
				cancel()
			}
		})
		c, _, dErr := connectip.Dial(sessCtx, hconn, template, "cf-connect-ip", extraHdr, true)
		connectDone.Store(true)
		dialTimer.Stop()
		if dErr != nil {
			_ = h3Tr.Close()
			_ = quicConn.CloseWithError(0, "connect_ip_failed")
			_ = udpConn.Close()
			cancel()
			_ = tunDev.Close()
			return nil, dErr
		}
		ipConn = c
	}

	rttMs := time.Since(tStart).Milliseconds()
	if rttMs < 1 {
		rttMs = 1
	}
	now := time.Now()
	sess := &masqueSession{
		ctx:            sessCtx,
		cancel:         cancel,
		creds:          creds,
		endpoint:       endpoint,
		useH2:          useH2,
		udpConn:        udpConn,
		quicConn:       quicConn,
		h3Tr:           h3Tr,
		ipConn:         ipConn,
		tun:            ftun,
		tnet:           fnet,
		handshakeRttMs: rttMs,
		dialedMtu:      mtu,
	}
	sess.connected.Store(true)
	sess.lastHsSec.Store(now.Unix())
	sess.lastRxNano.Store(now.UnixNano())

	go sess.pumpTunToMasque()
	go sess.pumpMasqueToTun()
	return sess, nil
}

func (m *masqueSession) pumpTunToMasque() {
	defer m.close()
	const batchN = 32
	const headroom = 1
	bufs := make([][]byte, batchN)
	raw := make([][]byte, batchN)
	sizes := make([]int, batchN)
	for i := 0; i < batchN; i++ {
		raw[i] = make([]byte, 2048)
		bufs[i] = raw[i]
	}
	for {
		if m.closed.Load() || m.ctx.Err() != nil {
			return
		}
		cnt, err := m.tun.Read(bufs, sizes, headroom)
		if err != nil {
			return
		}
		for i := 0; i < cnt; i++ {
			n := sizes[i]
			if n <= 0 {
				continue
			}
			icmpReply, wErr := m.ipConn.WritePacketBuffer(raw[i], headroom, n)
			if len(icmpReply) > 0 {
				_, _ = m.tun.Write([][]byte{icmpReply}, 0)
				if !m.useH2 && n > masqueNestedInnerMTU && m.dgramClamped.CompareAndSwap(false, true) {
					m.tun.SetDynamicMTU(masqueNestedInnerMTU)
					RecordDiag("MASQUE", "DGRAM_MTU_CLAMP", fmt.Sprintf("icmp_pkt=%d->mtu=%d", n, masqueNestedInnerMTU))
				}
			}
			if wErr != nil {
				if errors.Is(wErr, context.Canceled) || errors.Is(wErr, net.ErrClosed) {
					return
				}
				errMsg := strings.ToLower(wErr.Error())
				if !m.useH2 && (n > masqueNestedInnerMTU || strings.Contains(errMsg, "too large") || strings.Contains(errMsg, "datagram")) {
					if m.dgramClamped.CompareAndSwap(false, true) {
						m.tun.SetDynamicMTU(masqueNestedInnerMTU)
						RecordDiag("MASQUE", "DGRAM_MTU_CLAMP", fmt.Sprintf("pkt=%d->mtu=%d", n, masqueNestedInnerMTU))
					}
				}
				continue
			}
			m.txBytes.Add(uint64(n))
		}
	}
}

func (m *masqueSession) pumpMasqueToTun() {
	defer m.close()
	rxCh := make(chan *buffer.View, 4096)
	injDone := make(chan struct{})
	go func() {
		defer close(injDone)
		for v := range rxCh {
			if m.closed.Load() || m.ctx.Err() != nil {
				v.Release()
				continue
			}
			batchBytes := uint64(v.Size())
			_ = m.tun.injectInboundView(v)

			drained := 1
		drainLoop:
			for drained < 64 {
				select {
				case nextV, ok := <-rxCh:
					if !ok {
						break drainLoop
					}
					if m.closed.Load() || m.ctx.Err() != nil {
						nextV.Release()
						drained++
						continue
					}
					batchBytes += uint64(nextV.Size())
					_ = m.tun.injectInboundView(nextV)
					drained++
				default:
					break drainLoop
				}
			}
			now := time.Now()
			m.rxBytes.Add(batchBytes)
			m.lastRxNano.Store(now.UnixNano())
			m.lastHsSec.Store(now.Unix())
		}
	}()
	defer func() {
		close(rxCh)
		<-injDone
	}()

	for {
		if m.closed.Load() || m.ctx.Err() != nil {
			return
		}
		pkt, err := m.ipConn.ReadPacketZeroCopy(true)
		if err != nil {
			return
		}
		n := len(pkt)
		if n == 0 || n > 2048 {
			continue
		}
		if m.tun.checkMtuProbeReply(pkt) {
			continue
		}
		v := buffer.NewView(n)
		_, _ = v.Write(pkt)
		select {
		case rxCh <- v:
		case <-m.ctx.Done():
			v.Release()
			return
		}
	}
}

func detectLocalOutboundIPv4() string {
	c, err := net.Dial("udp4", "1.1.1.1:80")
	if err != nil {
		return ""
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua != nil && ua.IP != nil {
		return ua.IP.String()
	}
	return ""
}

func invalidateArbiterCache() {
	arbiterCacheMu.Lock()
	clear(arbiterCacheByLocal)
	arbiterCacheMu.Unlock()
}

type warpEndpointScore struct {
	ep    string
	rttMs int64
}

func probeFastestWarpCleanEndpoints(ctx context.Context, privHex, pubHex string, awgParams string, useDoH bool) []warpEndpointScore {
	candidates := append([]string(nil), warpCleanIpCandidates...)
	results := make([]warpEndpointScore, len(candidates))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, ep := range candidates {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			ms, pErr := ProbeEndpointHandshakeMs(privHex, "", pubHex, target, awgParams, useDoH, 1100)
			if pErr == nil && ms > 0 {
				results[idx] = warpEndpointScore{ep: target, rttMs: int64(ms)}
			}
		}(i, ep)
	}
	wg.Wait()
	var valid []warpEndpointScore
	for _, r := range results {
		if r.ep != "" && r.rttMs > 0 {
			valid = append(valid, r)
		}
	}
	sort.Slice(valid, func(i, j int) bool {
		return valid[i].rttMs < valid[j].rttMs
	})
	return valid
}

// raceMasqueSession attempts MASQUE connections concurrently across ranked endpoints,
func dialMasqueH2Sequential(
	parentCtx context.Context,
	creds masqueCredentials,
	endpoints []string,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("no MASQUE H2 endpoints")
	}
	limit := len(endpoints)
	if limit > 6 {
		limit = 6
	}
	var lastErr error
	for _, target := range endpoints[:limit] {
		if parentCtx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, parentCtx.Err()
		}
		s, err := dialMasqueSession(parentCtx, creds, target, true, localAddrs, dnsAddrs, mtu)
		if err != nil || s == nil {
			if err != nil {
				lastErr = err
			}
			continue
		}
		pCtx1, pCancel1 := context.WithTimeout(parentCtx, 1500*time.Millisecond)
		c, pErr := s.tnet.DialContext(pCtx1, "tcp", "149.154.167.51:443")
		pCancel1()
		if pErr != nil && parentCtx.Err() == nil {
			pCtx2, pCancel2 := context.WithTimeout(parentCtx, 1500*time.Millisecond)
			c, pErr = s.tnet.DialContext(pCtx2, "tcp", "1.1.1.1:443")
			pCancel2()
		}
		if pErr == nil && c != nil {
			_ = c.Close()
			return s, nil
		}
		lastErr = pErr
		s.close()
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all MASQUE H2 endpoints failed")
}

// raceMasqueSession races wave-1 H3 endpoints (single-claimant before connectip.Dial)
// or dials H2 endpoints sequentially so one EC credential never overwrites its own edge route.
func raceMasqueSession(
	parentCtx context.Context,
	creds masqueCredentials,
	endpoints []string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	maxInner := effectiveMasqueInnerMTU()
	if useH2 {
		maxInner = masqueH2InnerMTU
		if mtu <= 0 || mtu < maxInner {
			mtu = maxInner
		}
		if mtu > maxInner {
			mtu = maxInner
		}
		return dialMasqueH2Sequential(parentCtx, creds, endpoints, localAddrs, dnsAddrs, mtu)
	}
	maxInner = masqueNestedInnerMTU
	if mtu <= 0 || mtu > maxInner {
		mtu = maxInner
	}
	dialWaves := func(tryMtu int, singleWave bool) (*masqueSession, error) {
		if len(endpoints) > 3 {
			s, err := raceMasqueSessionOnce(parentCtx, creds, endpoints[:3], false, localAddrs, dnsAddrs, tryMtu)
			if err == nil || singleWave || parentCtx.Err() != nil {
				return s, err
			}
			return raceMasqueSessionOnce(parentCtx, creds, endpoints[3:], false, localAddrs, dnsAddrs, tryMtu)
		}
		return raceMasqueSessionOnce(parentCtx, creds, endpoints, false, localAddrs, dnsAddrs, tryMtu)
	}
	sess, err := dialWaves(mtu, mtu > masqueNestedInnerMTU)
	if err != nil && parentCtx.Err() == nil && strings.Contains(strings.ToLower(err.Error()), "unknown certificate") {
		// Retry once after brief key-activation propagation window right after enrollment.
		select {
		case <-parentCtx.Done():
			return nil, parentCtx.Err()
		case <-time.After(550 * time.Millisecond):
		}
		sess, err = dialWaves(mtu, mtu > masqueNestedInnerMTU)
	}
	if err != nil && mtu > masqueNestedInnerMTU && parentCtx.Err() == nil {
		RecordDiag("MASQUE", "RETRY_COMPACT_MTU", fmt.Sprintf("mtu=%d->%d", mtu, masqueNestedInnerMTU))
		return dialWaves(masqueNestedInnerMTU, false)
	}
	return sess, err
}

func raceMasqueSessionOnce(
	parentCtx context.Context,
	creds masqueCredentials,
	endpoints []string,
	_ bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("no MASQUE endpoints")
	}
	raceCtx, raceCancel := context.WithTimeout(parentCtx, 8500*time.Millisecond)
	defer raceCancel()

	type dialOutcome struct {
		sess *masqueSession
		err  error
	}
	var dialClaimed atomic.Bool
	ch := make(chan dialOutcome, len(endpoints))
	for _, ep := range endpoints {
		go func(target string) {
			s, err := dialMasqueSessionInternal(parentCtx, raceCtx, creds, target, false, localAddrs, dnsAddrs, mtu, &dialClaimed)
			if err == nil && s != nil {
				pCtx1, pCancel1 := context.WithTimeout(raceCtx, 1500*time.Millisecond)
				c, pErr := s.tnet.DialContext(pCtx1, "tcp", "149.154.167.51:443")
				pCancel1()
				if pErr != nil {
					pCtx2, pCancel2 := context.WithTimeout(raceCtx, 1500*time.Millisecond)
					c, pErr = s.tnet.DialContext(pCtx2, "tcp", "1.1.1.1:443")
					pCancel2()
				}
				if pErr != nil {
					s.close()
					s = nil
					err = pErr
				} else {
					_ = c.Close()
				}
			}
			select {
			case ch <- dialOutcome{sess: s, err: err}:
			default:
				if s != nil {
					s.close()
				}
			}
		}(ep)
	}

	var lastErr error
	pending := len(endpoints)
	drainRemaining := func(rem int) {
		if rem <= 0 {
			return
		}
		go func() {
			for i := 0; i < rem; i++ {
				if extra, ok := <-ch; ok && extra.sess != nil {
					extra.sess.close()
				}
			}
		}()
	}

	for pending > 0 {
		select {
		case res := <-ch:
			pending--
			if res.err == nil && res.sess != nil {
				drainRemaining(pending)
				return res.sess, nil
			} else if res.err != nil && !errors.Is(res.err, errMasqueRaceLost) {
				lastErr = res.err
			}
		case <-raceCtx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, raceCtx.Err()
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all MASQUE endpoints failed")
}

// distinctAuxMasqueCreds returns up to maxAux unique credentials distinct from primary
// so auxiliary CONNECT-IP sessions never overwrite the primary session's edge return route.
func distinctAuxMasqueCreds(primary masqueCredentials, pool []masqueCredentials, maxAux int) []masqueCredentials {
	if maxAux <= 0 {
		return nil
	}
	primaryKey := strings.TrimSpace(primary.PrivKeyB64)
	seen := make(map[string]bool)
	if primaryKey != "" {
		seen[primaryKey] = true
	}
	var aux []masqueCredentials
	for _, c := range pool {
		if len(aux) >= maxAux {
			break
		}
		k := strings.TrimSpace(c.PrivKeyB64)
		if k == "" || strings.TrimSpace(c.PeerPubB64) == "" || seen[k] {
			continue
		}
		seen[k] = true
		aux = append(aux, c)
	}
	return aux
}

// buildMasqueStripedWorkers spins up auxiliary channels (up to maxStripedConns total) so parallel
// Telegram TCP flows break ISP single-flow shaping without displacing primary session keys.
func buildMasqueStripedWorkers(
	ctx context.Context,
	primaryCreds masqueCredentials,
	rankedEndpoints []string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
	targetTotal int,
) []*masqueSession {
	if targetTotal <= 1 || len(rankedEndpoints) == 0 || strings.TrimSpace(primaryCreds.PrivKeyB64) == "" {
		return nil
	}
	if targetTotal > maxStripedConns {
		targetTotal = maxStripedConns
	}
	pool := getMasqueCredsPool(ctx, primaryCreds, targetTotal)
	auxCreds := distinctAuxMasqueCreds(primaryCreds, pool, targetTotal-1)
	if len(auxCreds) == 0 {
		RecordDiag("MASQUE", "AUX_NO_CREDS", "no distinct aux credentials available")
		return nil
	}
	epPool := make([]string, 0, len(rankedEndpoints))
	epSeen := make(map[string]bool, len(rankedEndpoints))
	for _, rawEp := range rankedEndpoints {
		trimmed := strings.TrimSpace(rawEp)
		if trimmed != "" && !epSeen[trimmed] {
			epSeen[trimmed] = true
			epPool = append(epPool, trimmed)
		}
	}
	if len(epPool) == 0 {
		return nil
	}
	if !useH2 && len(epPool) > 4 {
		epPool = epPool[:4]
	}

	auxCtx, auxCancel := context.WithTimeout(ctx, 9*time.Second)
	defer auxCancel()

	ch := make(chan *masqueSession, len(auxCreds))
	var wg sync.WaitGroup
	for idx, cred := range auxCreds {
		altEp := epPool[(idx+1)%len(epPool)]
		wg.Add(1)
		go func(c masqueCredentials, primaryTarget string, fallbackTarget string) {
			defer wg.Done()
			sessAddrs := localAddrs
			if parsed, pErr := parseAddresses(c.ClientIP); pErr == nil && len(parsed) > 0 {
				sessAddrs = parsed
			}
			tryAuxTarget := func(target string) (*masqueSession, error) {
				if auxCtx.Err() != nil {
					return nil, auxCtx.Err()
				}
				s, err := dialMasqueSession(ctx, c, target, useH2, sessAddrs, dnsAddrs, mtu)
				if err != nil {
					RecordDiag("MASQUE", "AUX_DIAL_ERR", target+" "+err.Error())
					return nil, err
				}
				var probeConn net.Conn
				var pErr error
				for attempt := 0; attempt < 2 && auxCtx.Err() == nil; attempt++ {
					if attempt > 0 {
						select {
						case <-auxCtx.Done():
							pErr = auxCtx.Err()
						case <-time.After(550 * time.Millisecond):
						}
						if auxCtx.Err() != nil {
							break
						}
					}
					pCtx1, pCancel1 := context.WithTimeout(auxCtx, 1500*time.Millisecond)
					probeConn, pErr = s.tnet.DialContext(pCtx1, "tcp", "149.154.167.51:443")
					pCancel1()
					if pErr == nil {
						break
					}
					if auxCtx.Err() == nil {
						pCtx2, pCancel2 := context.WithTimeout(auxCtx, 1500*time.Millisecond)
						probeConn, pErr = s.tnet.DialContext(pCtx2, "tcp", "1.1.1.1:443")
						pCancel2()
						if pErr == nil {
							break
						}
					}
				}
				if pErr != nil {
					RecordDiag("MASQUE", "AUX_PROBE_ERR", target+" "+pErr.Error())
					s.close()
					return nil, pErr
				}
				_ = probeConn.Close()
				return s, nil
			}
			s, err := tryAuxTarget(primaryTarget)
			usedEp := primaryTarget
			if err != nil && fallbackTarget != primaryTarget && auxCtx.Err() == nil {
				if s2, err2 := tryAuxTarget(fallbackTarget); err2 == nil {
					s = s2
					err = nil
					usedEp = fallbackTarget
				}
			}
			if err != nil {
				return
			}
			RecordDiag("MASQUE", "AUX_READY", usedEp)
			ch <- s
		}(cred, epPool[0], altEp)
	}
	wg.Wait()
	close(ch)
	var out []*masqueSession
	for s := range ch {
		out = append(out, s)
	}
	return out
}

func prewarmMediaDCs(ctx context.Context, dialers []*fastNet) {
	if len(dialers) == 0 {
		return
	}
	targets := []string{"149.154.167.50:443", "149.154.167.91:443"}
	for idx, d := range dialers {
		if d == nil {
			continue
		}
		target := targets[idx%len(targets)]
		go func(fn *fastNet, addr string) {
			dCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			if c, err := fn.DialContext(dCtx, "tcp", addr); err == nil {
				_ = c.Close()
			}
		}(d, target)
	}
}

type tunnelQualityScore struct {
	reachable int
	avgRttMs  int64
	dataOk    bool
}

func probeFastNetQuality(parentCtx context.Context, fnet *fastNet) tunnelQualityScore {
	if fnet == nil {
		return tunnelQualityScore{}
	}
	targets := []string{
		"149.154.167.50:443", // Telegram DC2
		"149.154.167.91:443", // Telegram DC4
		"1.1.1.1:443",        // Cloudflare anycast edge (full TLS handshake exercises full-MTU packets)
	}
	rtts := make([]int64, len(targets))
	var dataOk atomic.Bool
	var wg sync.WaitGroup
	for i, addr := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			dCtx, cancel := context.WithTimeout(parentCtx, 1600*time.Millisecond)
			defer cancel()
			t0 := time.Now()
			c, err := fnet.DialContext(dCtx, "tcp", target)
			if err != nil {
				return
			}
			if idx == 2 {
				// Exercise full-MTU TLS certificate exchange so MTU-blackholed or QUIC-shaped paths are caught.
				tc := tls.Client(c, &tls.Config{ServerName: "1.1.1.1", MinVersion: tls.VersionTLS12})
				if hErr := tc.HandshakeContext(dCtx); hErr != nil {
					_ = c.Close()
					return
				}
				_ = tc.Close()
				dataOk.Store(true)
			} else {
				_ = c.Close()
			}
			ms := time.Since(t0).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			rtts[idx] = ms
		}(i, addr)
	}
	wg.Wait()
	var sum int64
	var ok int
	for _, ms := range rtts {
		if ms > 0 {
			ok++
			sum += ms
		}
	}
	var avg int64
	if ok > 0 {
		avg = sum / int64(ok)
	}
	return tunnelQualityScore{reachable: ok, avgRttMs: avg, dataOk: dataOk.Load()}
}

func preferMasqueOverWarp(mScore, wScore tunnelQualityScore, mHandshakeMs, wHandshakeMs int64) bool {
	if mScore.dataOk != wScore.dataOk {
		return mScore.dataOk
	}
	if mScore.reachable == 0 && wScore.reachable > 0 {
		return false
	}
	if wScore.reachable == 0 && mScore.reachable > 0 {
		return true
	}
	if mScore.reachable != wScore.reachable {
		// If both protocols are healthy (>= 2 of 3 targets reachable), do not let a single
		// cold probe jitter override a large steady-state latency win (> 25 ms).
		if mScore.reachable >= 2 && wScore.reachable >= 2 && mScore.avgRttMs > 0 && wScore.avgRttMs > 0 {
			if mScore.reachable > wScore.reachable && mScore.avgRttMs > wScore.avgRttMs+25 {
				return false
			}
			if wScore.reachable > mScore.reachable && wScore.avgRttMs > mScore.avgRttMs+25 {
				return true
			}
		}
		return mScore.reachable > wScore.reachable
	}
	if mScore.reachable > 0 && mScore.avgRttMs > 0 && wScore.avgRttMs > 0 {
		return mScore.avgRttMs < wScore.avgRttMs
	}
	if mHandshakeMs > 0 && wHandshakeMs > 0 {
		return mHandshakeMs < wHandshakeMs
	}
	return false
}

var _ = tun.Device((*fastNetTun)(nil))
