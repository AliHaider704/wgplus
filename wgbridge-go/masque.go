package wgbridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
	masqueMaxInnerMTU    = 1180
	masqueNestedInnerMTU = 1120
	masqueH2InnerMTU     = 1380
	maxStripedConns      = 4
)

var (
	errMasqueRaceLost = errors.New("masque race lost before connect-ip")

	// Prioritize :443 first (2026 Cloudflare edge single-packet baseline) then :8095, :4500, :8443 (.2 avoids .1 CDN-cert mismatches).
	masqueH3Candidates = []string{
		"162.159.198.2:443",
		"162.159.199.2:443",
		"162.159.198.2:8095",
		"162.159.199.2:8095",
		"162.159.198.2:4500",
		"162.159.199.2:4500",
		"162.159.198.2:8443",
		"162.159.199.2:8443",
	}

	// Prioritize :443 first for standard TLS/H2 traversal before :8095, :4500, :8443.
	masqueH2Candidates = []string{
		"162.159.198.2:443",
		"162.159.199.2:443",
		"162.159.198.2:8095",
		"162.159.199.2:8095",
		"162.159.198.2:4500",
		"162.159.199.2:4500",
		"162.159.198.2:8443",
		"162.159.199.2:8443",
	}

	// Diverse top-8 Cloudflare anycast IPs & UDP ports across 162.159.x and 188.114.x (:2408/:4500 first; :500 deprioritized).
	warpCleanIpCandidates = []string{
		"162.159.192.1:2408",
		"188.114.97.66:4500",
		"162.159.192.1:4500",
		"188.114.96.1:2408",
		"188.114.98.224:4500",
		"162.159.193.1:4500",
		"162.159.192.110:4500",
		"188.114.97.66:2408",
		"162.159.192.110:2408",
		"162.159.193.10:1701",
		"162.159.192.1:854",
		"188.114.98.224:890",
		"162.159.192.1:500",
		"162.159.192.7:500",
		"188.114.97.66:500",
		"188.114.96.1:854",
		"162.159.195.1:859",
		"162.159.192.150:890",
		"162.159.193.100:939",
		"162.159.192.110:1074",
		"188.114.99.1:3138",
		"162.159.192.150:2408",
		"162.159.192.7:2408",
		"162.159.193.10:2408",
		"162.159.193.100:2408",
		"162.159.195.1:2408",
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
	InstallID string `json:"install_id,omitempty"`
	FcmToken  string `json:"fcm_token,omitempty"`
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
	masqueTlsCacheMu     sync.Mutex
	masqueTlsCacheByKey  = make(map[string]tls.ClientSessionCache)
	masqueLastGoodEpMu   sync.Mutex
	masqueLastGoodH3Ep   string
	masqueLastGoodH3Net  string
	masqueLastGoodH2Ep   string
	masqueLastGoodH2Net  string
	hostNetSigMu         sync.RWMutex
	hostNetSig           string
	h3CooldownMu         sync.Mutex
	h3CooldownUntilByNet = make(map[string]time.Time)
	h3CooldownDurByNet   = make(map[string]time.Duration)
	masqueQuicTokenStore = quic.NewLRUTokenStore(16, 4)
	masqueQuicErrCount   atomic.Uint64
	masqueH3TxErrs       atomic.Uint64
	masqueH3RxErrs       atomic.Uint64
	masqueH2TxErrs       atomic.Uint64
	masqueH2RxErrs       atomic.Uint64
	masqueDgramClamps    atomic.Uint64
	masqueTxAborts       atomic.Uint64
	evictedAuxCount      atomic.Uint64
	autoFailoverCount    atomic.Uint64
	mtuStepDownCount     atomic.Uint64
	cfRegMu              sync.Mutex
	lastCfRegAt          time.Time
	cfRegVersionURLs     = []string{
		"https://api.cloudflareclient.com/v0a4471/reg",
		"https://api.devices.cloudflare.com/v0a4471/reg",
		"https://api.cloudflareclient.com/v0a3922/reg",
	}
)

// getMasqueTlsSessionCache isolates TLS session tickets per EC credential and protocol
// so H3/H2 or auxiliary sessions never resume mismatched tickets or overwrite edge routes.
func getMasqueTlsSessionCache(privKeyB64 string, useH2 bool) tls.ClientSessionCache {
	return getMasqueTlsSessionCacheForEndpoint(privKeyB64, useH2, "")
}

func getMasqueTlsSessionCacheForEndpoint(privKeyB64 string, useH2 bool, endpoint string) tls.ClientSessionCache {
	trimmed := strings.TrimSpace(privKeyB64)
	if trimmed == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(trimmed))
	protoTag := "h3"
	if useH2 {
		protoTag = "h2"
	}
	key := hex.EncodeToString(sum[:8]) + "|" + protoTag
	if ep := strings.TrimSpace(endpoint); ep != "" {
		key += "|" + ep
	}
	masqueTlsCacheMu.Lock()
	defer masqueTlsCacheMu.Unlock()
	if c, ok := masqueTlsCacheByKey[key]; ok {
		return c
	}
	if len(masqueTlsCacheByKey) >= 64 {
		clear(masqueTlsCacheByKey)
	}
	c := tls.NewLRUClientSessionCache(16)
	masqueTlsCacheByKey[key] = c
	return c
}

// SetHostNetworkSignature records an OS-level network signature (interface/SSID/network handle)
// so Smart Auto route caches and warm endpoint pools never leak across distinct Wi-Fi/mobile networks
// that happen to assign the same private LAN IPv4 (e.g. 192.168.1.x).
func SetHostNetworkSignature(sig string) {
	trimmed := strings.TrimSpace(sig)
	hostNetSigMu.Lock()
	changed := trimmed != "" && trimmed != hostNetSig
	hostNetSig = trimmed
	hostNetSigMu.Unlock()
	if changed {
		resetWatchdogBackoffAndWake()
	}
}

func currentNetSig() string {
	hostNetSigMu.RLock()
	h := hostNetSig
	hostNetSigMu.RUnlock()
	localIP := detectLocalOutboundIPv4()
	if h != "" && localIP != "" {
		return h + "|" + localIP
	}
	if h != "" {
		return h
	}
	return localIP
}

func recordLastGoodMasqueEndpoint(useH2 bool, ep string) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return
	}
	netSig := currentNetSig()
	masqueLastGoodEpMu.Lock()
	if useH2 {
		masqueLastGoodH2Ep = ep
		masqueLastGoodH2Net = netSig
	} else {
		masqueLastGoodH3Ep = ep
		masqueLastGoodH3Net = netSig
	}
	masqueLastGoodEpMu.Unlock()
}

func clearLastGoodMasqueEndpoint(useH2 bool, ep string) {
	ep = strings.TrimSpace(ep)
	masqueLastGoodEpMu.Lock()
	if useH2 {
		if ep == "" || masqueLastGoodH2Ep == ep {
			masqueLastGoodH2Ep = ""
			masqueLastGoodH2Net = ""
		}
	} else {
		if ep == "" || masqueLastGoodH3Ep == ep {
			masqueLastGoodH3Ep = ""
			masqueLastGoodH3Net = ""
		}
	}
	masqueLastGoodEpMu.Unlock()
}

func getLastGoodMasqueEndpoint(useH2 bool) string {
	netSig := currentNetSig()
	masqueLastGoodEpMu.Lock()
	defer masqueLastGoodEpMu.Unlock()
	if useH2 {
		if masqueLastGoodH2Net != "" && netSig != "" && masqueLastGoodH2Net != netSig {
			return ""
		}
		return masqueLastGoodH2Ep
	}
	if masqueLastGoodH3Net != "" && netSig != "" && masqueLastGoodH3Net != netSig {
		return ""
	}
	return masqueLastGoodH3Ep
}

func recordH3Cooldown(netSig string) {
	if netSig == "" {
		netSig = currentNetSig()
	}
	h3CooldownMu.Lock()
	dur := h3CooldownDurByNet[netSig]
	if dur < 90*time.Second {
		dur = 90 * time.Second
	} else {
		dur *= 2
		if dur > 600*time.Second {
			dur = 600 * time.Second
		}
	}
	h3CooldownDurByNet[netSig] = dur
	h3CooldownUntilByNet[netSig] = time.Now().Add(dur)
	h3CooldownMu.Unlock()
}

func isH3CoolingDown(netSig string) bool {
	if netSig == "" {
		netSig = currentNetSig()
	}
	h3CooldownMu.Lock()
	until, ok := h3CooldownUntilByNet[netSig]
	h3CooldownMu.Unlock()
	return ok && time.Now().Before(until)
}

func clearH3Cooldown(netSig string) {
	if netSig == "" {
		netSig = currentNetSig()
	}
	h3CooldownMu.Lock()
	delete(h3CooldownUntilByNet, netSig)
	delete(h3CooldownDurByNet, netSig)
	h3CooldownMu.Unlock()
}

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
	if cached := getLastGoodMasqueEndpoint(false); cached != "" {
		add(cached)
	}
	epV4 := strings.TrimSpace(creds.EndpointV4)
	epV4IsDot1 := strings.HasSuffix(epV4, ".1")
	if epV4 != "" && !epV4IsDot1 {
		add(net.JoinHostPort(epV4, "443"))
		add(net.JoinHostPort(epV4, "8095"))
		add(net.JoinHostPort(epV4, "4500"))
	}
	for i, ep := range masqueH3Candidates {
		add(ep)
		if i == 3 && epV4 != "" {
			add(net.JoinHostPort(epV4, "443"))
			add(net.JoinHostPort(epV4, "8095"))
			add(net.JoinHostPort(epV4, "4500"))
			add(net.JoinHostPort(epV4, "8443"))
		}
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
	if cached := getLastGoodMasqueEndpoint(true); cached != "" {
		add(cached)
	}
	epV4 := strings.TrimSpace(creds.EndpointV4)
	if epV4 != "" && !strings.HasSuffix(epV4, ".1") {
		add(net.JoinHostPort(epV4, "443"))
		add(net.JoinHostPort(epV4, "8095"))
		add(net.JoinHostPort(epV4, "4500"))
	}
	for _, ep := range masqueH2Candidates {
		add(ep)
	}
	if epV4 != "" {
		add(net.JoinHostPort(epV4, "443"))
		add(net.JoinHostPort(epV4, "8095"))
		add(net.JoinHostPort(epV4, "4500"))
		add(net.JoinHostPort(epV4, "8443"))
	}
	return list
}

const cfRegMinSpacing = 300 * time.Millisecond

var cfRegSharedHttpClient = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     45 * time.Second,
		ForceAttemptHTTP2:   true,
	},
}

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
		if paceErr := waitCfRegPace(ctx); paceErr != nil {
			return paceErr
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
		httpClient = cfRegSharedHttpClient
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

	// Enroll up to `count` fresh credentials sequentially across URLs reusing the keep-alive client.
	httpClient := cfRegSharedHttpClient
	maxEnrollAttempts := count + 2
	for attempt := 0; len(result) < count && attempt < maxEnrollAttempts && ctx.Err() == nil && !isCfReg429CoolingDown(); attempt++ {
		if paceErr := waitCfRegPace(ctx); paceErr != nil {
			break
		}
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
	return prepareMasqueTlsConfigForEndpoint(creds, nextProtos, "")
}

func prepareMasqueTlsConfigForEndpoint(creds masqueCredentials, nextProtos []string, endpoint string) (*tls.Config, error) {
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
		// Cloudflare MASQUE edges reject X25519 (CRYPTO_ERROR 0x128) and trigger a 6-pkt HRR on Go 1.26 X25519MLKEM768.
		CurvePreferences:   []tls.CurveID{tls.CurveP256},
		ClientSessionCache: getMasqueTlsSessionCacheForEndpoint(creds.PrivKeyB64, len(nextProtos) > 0 && nextProtos[0] == "h2", endpoint),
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
	ReadPacketZeroCopy() ([]byte, error)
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
	prio    bool
}

const (
	h2CapsulePrioCap = 128
	h2CapsuleDataCap = 384
)

type h2CapsulePipeReader struct {
	mu         sync.Mutex
	closed     bool
	prioQueue  [h2CapsulePrioCap]h2CapsuleFrame
	prioHead   int
	prioCount  int
	dataQueue  [h2CapsuleDataCap]h2CapsuleFrame
	dataHead   int
	dataCount  int
	cur        []byte
	curPoolBuf *[]byte
	notifyCh   chan struct{}
	spaceCh    chan struct{}
	closeCh    chan struct{}
}

func newH2CapsulePipeReader() *h2CapsulePipeReader {
	return &h2CapsulePipeReader{
		notifyCh: make(chan struct{}, 1),
		spaceCh:  make(chan struct{}, 1),
		closeCh:  make(chan struct{}),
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

func recycleH2Frame(frame h2CapsuleFrame) {
	if frame.poolBuf != nil && cap(*frame.poolBuf) <= 4096 {
		*frame.poolBuf = (*frame.poolBuf)[:0]
		h2CapsuleBufPool.Put(frame.poolBuf)
	}
}

func signalNonBlocking(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Enqueue inserts a frame preserving priority ordering and blocking backpressure on dataQueue.
// Safe under concurrent Read/Close with guaranteed single pool recycle per frame (UU-A2).
func (r *h2CapsulePipeReader) Enqueue(frame h2CapsuleFrame) error {
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			recycleH2Frame(frame)
			return net.ErrClosed
		}
		if frame.prio && r.prioCount < h2CapsulePrioCap {
			tail := (r.prioHead + r.prioCount) % h2CapsulePrioCap
			r.prioQueue[tail] = frame
			r.prioCount++
			r.mu.Unlock()
			signalNonBlocking(r.notifyCh)
			return nil
		}
		if r.dataCount < h2CapsuleDataCap {
			tail := (r.dataHead + r.dataCount) % h2CapsuleDataCap
			r.dataQueue[tail] = frame
			r.dataCount++
			r.mu.Unlock()
			signalNonBlocking(r.notifyCh)
			return nil
		}
		r.mu.Unlock()

		select {
		case <-r.closeCh:
			recycleH2Frame(frame)
			return net.ErrClosed
		case <-r.spaceCh:
		}
	}
}

func (r *h2CapsulePipeReader) dequeueLocked() (h2CapsuleFrame, bool) {
	if r.prioCount > 0 {
		f := r.prioQueue[r.prioHead]
		r.prioQueue[r.prioHead] = h2CapsuleFrame{}
		r.prioHead = (r.prioHead + 1) % h2CapsulePrioCap
		r.prioCount--
		return f, true
	}
	if r.dataCount > 0 {
		f := r.dataQueue[r.dataHead]
		r.dataQueue[r.dataHead] = h2CapsuleFrame{}
		r.dataHead = (r.dataHead + 1) % h2CapsuleDataCap
		r.dataCount--
		signalNonBlocking(r.spaceCh)
		return f, true
	}
	return h2CapsuleFrame{}, false
}

func (r *h2CapsulePipeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return 0, io.EOF
		}
		if len(r.cur) == 0 {
			r.recycleCurLocked()
			next, ok := r.dequeueLocked()
			if !ok {
				r.mu.Unlock()
				select {
				case <-r.closeCh:
					return 0, io.EOF
				case <-r.notifyCh:
					continue
				}
			}
			r.cur = next.data
			r.curPoolBuf = next.poolBuf
		}
		n := copy(p, r.cur)
		r.cur = r.cur[n:]
		if len(r.cur) == 0 {
			r.recycleCurLocked()
		}
		for len(r.cur) == 0 && n < len(p) {
			next, ok := r.dequeueLocked()
			if !ok {
				break
			}
			k := copy(p[n:], next.data)
			n += k
			if k < len(next.data) {
				r.cur = next.data[k:]
				r.curPoolBuf = next.poolBuf
				break
			}
			recycleH2Frame(next)
		}
		r.mu.Unlock()
		return n, nil
	}
}

func (r *h2CapsulePipeReader) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.closeCh)
	r.recycleCurLocked()
	for r.prioCount > 0 {
		recycleH2Frame(r.prioQueue[r.prioHead])
		r.prioQueue[r.prioHead] = h2CapsuleFrame{}
		r.prioHead = (r.prioHead + 1) % h2CapsulePrioCap
		r.prioCount--
	}
	for r.dataCount > 0 {
		recycleH2Frame(r.dataQueue[r.dataHead])
		r.dataQueue[r.dataHead] = h2CapsuleFrame{}
		r.dataHead = (r.dataHead + 1) % h2CapsuleDataCap
		r.dataCount--
	}
	r.mu.Unlock()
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
	prio := isPriorityIpPacketBytes(packet)
	bufPtr := h2CapsuleBufPool.Get().(*[]byte)
	frame := (*bufPtr)[:0]
	frame = quicvarint.Append(frame, 0)
	frame = quicvarint.Append(frame, uint64(packetLen))
	frame = append(frame, packet...)
	*bufPtr = frame
	return nil, c.reqBody.Enqueue(h2CapsuleFrame{data: frame, poolBuf: bufPtr, prio: prio})
}

func (c *bufferedH2MasqueConn) ReadPacketZeroCopy() ([]byte, error) {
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

type masqueHotEventKind uint8

const (
	masqueHotNone masqueHotEventKind = iota
	masqueHotIcmpClamp
	masqueHotPktClamp
	masqueHotTxErr
	masqueHotRxErr
	masqueHotTxAbort
)

func recordMasqueHotEvent(m *masqueSession, kind masqueHotEventKind, pktLen int) {
	if m == nil {
		return
	}
	switch kind {
	case masqueHotIcmpClamp:
		masqueDgramClamps.Add(1)
		m.pendingClampPktLen.Store(int32(pktLen))
		m.pendingClampKind.Store(1)
	case masqueHotPktClamp:
		masqueDgramClamps.Add(1)
		m.pendingClampPktLen.Store(int32(pktLen))
		m.pendingClampKind.Store(2)
	case masqueHotTxErr:
		if m.useH2 {
			masqueH2TxErrs.Add(1)
		} else {
			masqueH3TxErrs.Add(1)
		}
		if m.txErrLogged.CompareAndSwap(false, true) {
			m.pendingTxErrPktLen.Store(int32(pktLen))
			m.pendingTxErrDiag.Store(true)
		}
	case masqueHotRxErr:
		if m.useH2 {
			masqueH2RxErrs.Add(1)
		} else {
			masqueH3RxErrs.Add(1)
		}
		if m.rxErrLogged.CompareAndSwap(false, true) {
			m.pendingRxErrDiag.Store(true)
		}
	case masqueHotTxAbort:
		masqueTxAborts.Add(1)
		m.pendingTxAbortCnt.Store(int32(pktLen))
		m.pendingTxAbortDiag.Store(true)
	}
}

func asciiContainsFold(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sub) > len(s) {
		return false
	}
	limit := len(s) - len(sub)
	for i := 0; i <= limit; i++ {
		matched := true
		for j := 0; j < len(sub); j++ {
			c1 := s[i+j]
			if c1 >= 'A' && c1 <= 'Z' {
				c1 += 'a' - 'A'
			}
			c2 := sub[j]
			if c2 >= 'A' && c2 <= 'Z' {
				c2 += 'a' - 'A'
			}
			if c1 != c2 {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func isMasqueDatagramSizeErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return asciiContainsFold(msg, "too large") || asciiContainsFold(msg, "datagram")
}

type masqueSession struct {
	ctx                  context.Context
	cancel               context.CancelFunc
	creds                masqueCredentials
	endpoint             string
	useH2                bool
	h2StartedAt          time.Time
	udpConn              *net.UDPConn
	qtr                  *quic.Transport
	quicConn             *quic.Conn
	h3Tr                 *http3.Transport
	h2Tr                 *http2.Transport
	ipConn               masquePacketConn
	tun                  *fastNetTun
	tnet                 *fastNet
	rxBytes              atomic.Uint64
	txBytes              atomic.Uint64
	lastRxNano           atomic.Int64
	lastVerifiedLiveNano atomic.Int64
	lastHsSec            atomic.Int64
	connected            atomic.Bool
	closed               atomic.Bool
	closeOnce            sync.Once
	handshakeRttMs       int64
	dialedMtu            int
	dgramClamped         atomic.Bool
	txErrLogged          atomic.Bool
	rxErrLogged          atomic.Bool
	pendingClampKind     atomic.Int32
	pendingClampPktLen   atomic.Int32
	pendingTxErrDiag     atomic.Bool
	pendingTxErrPktLen   atomic.Int32
	pendingRxErrDiag     atomic.Bool
	pendingTxAbortDiag   atomic.Bool
	pendingTxAbortCnt    atomic.Int32
	metaMu               sync.RWMutex
	lastScore            tunnelQualityScore
	dialedNetSig         string
}

func (m *masqueSession) getLastScore() tunnelQualityScore {
	if m == nil {
		return tunnelQualityScore{}
	}
	m.metaMu.RLock()
	s := m.lastScore
	m.metaMu.RUnlock()
	return s
}

func (m *masqueSession) setLastScore(s tunnelQualityScore) {
	if m == nil {
		return
	}
	m.metaMu.Lock()
	m.lastScore = s
	m.metaMu.Unlock()
}

func (m *masqueSession) getDialedNetSig() string {
	if m == nil {
		return ""
	}
	m.metaMu.RLock()
	sig := m.dialedNetSig
	m.metaMu.RUnlock()
	return sig
}

func (m *masqueSession) setDialedNetSig(sig string) {
	if m == nil {
		return
	}
	m.metaMu.Lock()
	m.dialedNetSig = sig
	m.metaMu.Unlock()
}

func (m *masqueSession) swapDialedNetSigIfChanged(newSig string) bool {
	if m == nil || newSig == "" {
		return false
	}
	m.metaMu.Lock()
	changed := newSig != m.dialedNetSig
	if changed {
		m.dialedNetSig = newSig
	}
	m.metaMu.Unlock()
	return changed
}

func (m *masqueSession) flushPendingHotDiag() {
	if m == nil {
		return
	}
	if kind := m.pendingClampKind.Swap(0); kind > 0 {
		pkt := m.pendingClampPktLen.Load()
		if kind == 1 {
			RecordDiag("MASQUE", "DGRAM_MTU_CLAMP", fmt.Sprintf("icmp_pkt=%d->mtu=%d", pkt, masqueNestedInnerMTU))
		} else {
			RecordDiag("MASQUE", "DGRAM_MTU_CLAMP", fmt.Sprintf("pkt=%d->mtu=%d", pkt, masqueNestedInnerMTU))
		}
	}
	if m.pendingTxErrDiag.Swap(false) {
		tag := "H3_TX_ERR"
		if m.useH2 {
			tag = "H2_TX_ERR"
		}
		RecordDiag("MASQUE", tag, fmt.Sprintf("ep=%s pkt=%d", m.endpoint, m.pendingTxErrPktLen.Load()))
	}
	if m.pendingRxErrDiag.Swap(false) {
		tag := "H3_RX_ERR"
		if m.useH2 {
			tag = "H2_RX_ERR"
		}
		RecordDiag("MASQUE", tag, fmt.Sprintf("ep=%s", m.endpoint))
	}
	if m.pendingTxAbortDiag.Swap(false) {
		RecordDiag("MASQUE", "TX_ABORT", fmt.Sprintf("h2=%v ep=%s errs=%d", m.useH2, m.endpoint, m.pendingTxAbortCnt.Load()))
	}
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
		if m.h2Tr != nil {
			m.h2Tr.CloseIdleConnections()
		}
		if m.quicConn != nil {
			_ = m.quicConn.CloseWithError(0, "tunnel_stop")
		}
		if m.qtr != nil {
			_ = m.qtr.Close()
		}
		if m.udpConn != nil {
			_ = m.udpConn.Close()
		}
		if m.tun != nil {
			_ = m.tun.Close()
		}
		m.flushPendingHotDiag()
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
	transName := "masque-h3"
	if useH2 {
		protos = []string{"h2"}
		transName = "masque-h2"
	}
	tlsCfg, err := prepareMasqueTlsConfigForEndpoint(creds, protos, endpoint)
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

	tunDev, fnet, err := createFastNetTUNForTransport(localAddrs, dnsAddrs, mtu, transName)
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
		qtr      *quic.Transport
		quicConn *quic.Conn
		h3Tr     *http3.Transport
		h2Tr     *http2.Transport
		ipConn   masquePacketConn
	)

	useDoH := getActiveUseDoH()
	if useH2 {
		resolvedEp, sErr := resolveEndpointStrict(endpoint, useDoH)
		if sErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, sErr
		}
		tcpAddr, rErr := net.ResolveTCPAddr("tcp", resolvedEp)
		if rErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, rErr
		}
		endpoint = resolvedEp
		h2Hdr := extraHdr.Clone()
		h2Hdr.Set("cf-connect-proto", "cf-connect-ip")
		h2Hdr.Set("pq-enabled", "false")

		sockBuf := udpSocketBufSize
		if desktopModeFlag.Load() {
			sockBuf = desktopUdpSocketBufSize
		}
		h2Tr = &http2.Transport{
			MaxReadFrameSize: 32768,
			ReadIdleTimeout:  22 * time.Second,
			PingTimeout:      5 * time.Second,
			WriteByteTimeout: 12 * time.Second,
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				d := &net.Dialer{
					Timeout:   2600 * time.Millisecond,
					KeepAlive: 30 * time.Second,
				}
				rawConn, dErr := d.DialContext(ctx, network, tcpAddr.String())
				if dErr != nil {
					return nil, dErr
				}
				if tc, ok := rawConn.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
					_ = tc.SetKeepAlive(true)
					_ = tc.SetKeepAlivePeriod(30 * time.Second)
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
		}
		h2Client := &http.Client{Transport: h2Tr}
		var connectDone atomic.Bool
		dialTimer := time.AfterFunc(3200*time.Millisecond, func() {
			if !connectDone.Load() {
				cancel()
			}
		})
		c, dErr := dialMasqueH2Buffered(sessCtx, h2Client, masqueConnectURI, h2Hdr)
		connectDone.Store(true)
		dialTimer.Stop()
		if dErr != nil {
			h2Tr.CloseIdleConnections()
			cancel()
			_ = tunDev.Close()
			return nil, dErr
		}
		ipConn = c
	} else {
		resolvedEp, sErr := resolveEndpointStrict(endpoint, useDoH)
		if sErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, sErr
		}
		udpAddr, rErr := net.ResolveUDPAddr("udp", resolvedEp)
		if rErr != nil {
			cancel()
			_ = tunDev.Close()
			return nil, rErr
		}
		endpoint = resolvedEp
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

		nestedLowMtu := isNestedOrLowMtuLink() || mtu <= masqueNestedInnerMTU
		pktSize := mtu + 44
		if pktSize < 1200 {
			pktSize = 1200
		}
		if nestedLowMtu {
			if pktSize > 1240 {
				pktSize = 1240
			}
		} else {
			pktSize = 1280
		}
		kaPeriod := 20 * time.Second
		if desktopModeFlag.Load() {
			kaPeriod = 24 * time.Second
		}
		qtr = &quic.Transport{Conn: udpConn, ConnectionIDLength: 8}
		qCfg := &quic.Config{
			EnableDatagrams:                true,
			TokenStore:                     masqueQuicTokenStore,
			KeepAlivePeriod:                kaPeriod,
			MaxIdleTimeout:                 120 * time.Second,
			InitialStreamReceiveWindow:     4 * 1024 * 1024,
			MaxStreamReceiveWindow:         16 * 1024 * 1024,
			InitialConnectionReceiveWindow: 8 * 1024 * 1024,
			MaxConnectionReceiveWindow:     32 * 1024 * 1024,
			InitialPacketSize:              uint16(pktSize),
			DisablePathMTUDiscovery:        true,
		}
		quicDialCtx, quicCancel := context.WithTimeout(dialCtx, 2000*time.Millisecond)
		quicConn, err = qtr.Dial(quicDialCtx, udpAddr, tlsCfg, qCfg)
		quicCancel()
		if err != nil {
			if !(dialClaimed != nil && dialClaimed.Load() && errors.Is(err, context.Canceled)) {
				masqueQuicErrCount.Add(1)
			}
			_ = qtr.Close()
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
			_ = qtr.Close()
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
		dialTimer := time.AfterFunc(2200*time.Millisecond, func() {
			if !connectDone.Load() {
				cancel()
			}
		})
		cipReq, dErr := connectip.NewRequest(sessCtx, template)
		var c *connectip.Conn
		if dErr == nil {
			cipReq.SetProtocol("cf-connect-ip")
			cipReq.SetIgnoreExtendedConnect(true)
			for k, vals := range extraHdr {
				for _, v := range vals {
					cipReq.Header().Add(k, v)
				}
			}
			cipReq.Header().Set("pq-enabled", "false")
			c, _, dErr = connectip.NewClientConn(hconn).Dial(cipReq)
		}
		connectDone.Store(true)
		dialTimer.Stop()
		if dErr != nil {
			_ = h3Tr.Close()
			_ = quicConn.CloseWithError(0, "connect_ip_failed")
			_ = qtr.Close()
			_ = udpConn.Close()
			cancel()
			_ = tunDev.Close()
			return nil, dErr
		}
		c.SetAllowAnyRoute(true)
		ipConn = c
	}

	rttMs := time.Since(tStart).Milliseconds()
	if rttMs < 1 {
		rttMs = 1
	}
	now := time.Now()
	var h2Start time.Time
	if useH2 {
		h2Start = now
	}
	sess := &masqueSession{
		ctx:            sessCtx,
		cancel:         cancel,
		creds:          creds,
		endpoint:       endpoint,
		useH2:          useH2,
		h2StartedAt:    h2Start,
		udpConn:        udpConn,
		qtr:            qtr,
		quicConn:       quicConn,
		h3Tr:           h3Tr,
		h2Tr:           h2Tr,
		ipConn:         ipConn,
		tun:            ftun,
		tnet:           fnet,
		handshakeRttMs: rttMs,
		dialedMtu:      mtu,
	}
	sess.connected.Store(true)
	sess.lastHsSec.Store(now.Unix())
	initMono := monoNano()
	sess.lastRxNano.Store(initMono)
	sess.lastVerifiedLiveNano.Store(initMono)

	go sess.pumpTunToMasque()
	go sess.pumpMasqueToTun()
	return sess, nil
}

func (m *masqueSession) pumpTunToMasque() {
	defer m.close()
	const batchN = 8
	const headroom = 1
	bufs := make([][]byte, batchN)
	raw := make([][]byte, batchN)
	sizes := make([]int, batchN)
	for i := 0; i < batchN; i++ {
		raw[i] = make([]byte, 2048)
		bufs[i] = raw[i]
	}
	consecTxErrs := 0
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
			if !IsHubLeaseSendAllowed() {
				continue
			}
			icmpReply, wErr := m.ipConn.WritePacketBuffer(raw[i], headroom, n)
			if len(icmpReply) > 0 {
				_, _ = m.tun.Write([][]byte{icmpReply}, 0)
				if !m.useH2 && n > masqueNestedInnerMTU && m.dgramClamped.CompareAndSwap(false, true) {
					m.tun.SetDynamicMTU(masqueNestedInnerMTU)
					recordMasqueHotEvent(m, masqueHotIcmpClamp, n)
				}
			}
			if wErr != nil {
				if errors.Is(wErr, context.Canceled) || errors.Is(wErr, net.ErrClosed) {
					return
				}
				recordMasqueHotEvent(m, masqueHotTxErr, n)
				if !m.useH2 && (n > masqueNestedInnerMTU || isMasqueDatagramSizeErr(wErr)) {
					if m.dgramClamped.CompareAndSwap(false, true) {
						m.tun.SetDynamicMTU(masqueNestedInnerMTU)
						recordMasqueHotEvent(m, masqueHotPktClamp, n)
					}
				}
				consecTxErrs++
				if consecTxErrs >= 3 {
					recordMasqueHotEvent(m, masqueHotTxAbort, consecTxErrs)
					return
				}
				continue
			}
			consecTxErrs = 0
			m.txBytes.Add(uint64(n))
		}
	}
}

func (m *masqueSession) pumpMasqueToTun() {
	defer m.close()
	for {
		if m.closed.Load() || m.ctx.Err() != nil {
			return
		}
		pkt, err := m.ipConn.ReadPacketZeroCopy()
		if err != nil {
			if !m.closed.Load() && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
				recordMasqueHotEvent(m, masqueHotRxErr, 0)
			}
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
		_ = m.tun.injectInboundView(v)
		now := time.Now()
		m.rxBytes.Add(uint64(n))
		nowNano := monoNano()
		m.lastRxNano.Store(nowNano)
		m.lastVerifiedLiveNano.Store(nowNano)
		m.lastHsSec.Store(now.Unix())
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

func probeMasqueSessionData(parentCtx context.Context, s *masqueSession, useH2 bool) (int64, error) {
	if s == nil || s.tnet == nil {
		return 0, errors.New("nil masque session")
	}
	budget := 1800 * time.Millisecond
	if useH2 {
		budget = 2000 * time.Millisecond
	}
	score := probeProtocolMultiMetric(parentCtx, s.tnet, budget)
	s.setLastScore(score)
	if score.exitOk || (score.dcReachable >= 2 && score.udpOk) {
		nowNano := monoNano()
		s.lastRxNano.Store(nowNano)
		s.lastVerifiedLiveNano.Store(nowNano)
		rtt := score.avgRttMs
		if rtt <= 0 {
			rtt = score.exitRttMs
		}
		if rtt <= 0 {
			rtt = 1
		}
		return rtt, nil
	}
	if score.udpOk && s.rxBytes.Load() > 0 && !score.exitOk {
		return 0, fmt.Errorf("METAL_TCP_DEGRADED(udp=%dms,dc=%d): tls_or_exit_failed", score.udpRttMs, score.dcReachable)
	}
	if score.dcReachable > 0 && !score.exitOk {
		return 0, fmt.Errorf("tls_blackhole_syn_only(dc=%d)", score.dcReachable)
	}
	return 0, errors.New("masque_probe_no_connectivity")
}

func probeSessionQuickLive(parentCtx context.Context, s *masqueSession) bool {
	if s == nil || s.closed.Load() || !s.connected.Load() || s.tnet == nil {
		return false
	}
	pCtx, cancel := context.WithTimeout(parentCtx, 800*time.Millisecond)
	defer cancel()
	c, err := s.tnet.DialContext(pCtx, "tcp", "1.1.1.1:443")
	if err != nil || c == nil {
		return false
	}
	tc := tls.Client(c, &tls.Config{ServerName: "1.1.1.1", MinVersion: tls.VersionTLS12})
	hErr := tc.HandshakeContext(pCtx)
	_ = tc.Close()
	if hErr != nil {
		return false
	}
	nowNano := monoNano()
	s.lastRxNano.Store(nowNano)
	s.lastVerifiedLiveNano.Store(nowNano)
	return true
}

// dialMasqueH2Sequential dials H2 endpoints one at a time under a bounded 8s total budget,
// always closing any failed session before dialing the next so one EC credential never route-stomps.
func dialMasqueH2Sequential(
	sessParentCtx context.Context,
	dialBudgetCtx context.Context,
	creds masqueCredentials,
	endpoints []string,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	if dialBudgetCtx == nil {
		dialBudgetCtx = sessParentCtx
	}
	if len(endpoints) == 0 {
		return nil, errors.New("no MASQUE H2 endpoints")
	}
	h2BudgetCtx, h2BudgetCancel := context.WithTimeout(dialBudgetCtx, 8*time.Second)
	defer h2BudgetCancel()

	limit := len(endpoints)
	if limit > 4 {
		limit = 4
	}
	var lastErr error
	for _, target := range endpoints[:limit] {
		if h2BudgetCtx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, h2BudgetCtx.Err()
		}
		dialCtx, dialCancel := context.WithTimeout(h2BudgetCtx, 2400*time.Millisecond)
		s, err := dialMasqueSessionInternal(sessParentCtx, dialCtx, creds, target, true, localAddrs, dnsAddrs, mtu, nil)
		dialCancel()
		if err != nil || s == nil {
			clearLastGoodMasqueEndpoint(true, target)
			if err != nil {
				lastErr = err
				RecordEndpointScore("masque-h2", target, false, 0, err.Error())
				RecordDiag("MASQUE", "DIAL_FAIL", fmt.Sprintf("h2=true ep=%s err=%v", target, err))
			}
			continue
		}
		probeCtx, probeCancel := context.WithTimeout(h2BudgetCtx, 2000*time.Millisecond)
		probeRtt, pErr := probeMasqueSessionData(probeCtx, s, true)
		probeCancel()
		if pErr == nil {
			RecordEndpointScore("masque-h2", target, true, probeRtt, "")
			recordLastGoodMasqueEndpoint(true, s.endpoint)
			s.setDialedNetSig(currentNetSig())
			return s, nil
		}
		clearLastGoodMasqueEndpoint(true, target)
		lastErr = pErr
		RecordEndpointScore("masque-h2", target, false, 0, "probe:"+pErr.Error())
		RecordDiag("MASQUE", "DIAL_FAIL", fmt.Sprintf("h2=true ep=%s err=probe:%v rx=%d", target, pErr, s.rxBytes.Load()))
		s.close()
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all MASQUE H2 endpoints failed")
}

// raceMasqueSession dials H3 or H2 MASQUE endpoints strictly sequentially (1 endpoint at a time),
// closing any failed/degraded session immediately before trying the next endpoint so Cloudflare's edge
// never drops return routes from concurrent dials using the same EC credential.
func raceMasqueSession(
	parentCtx context.Context,
	creds masqueCredentials,
	endpoints []string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	return raceMasqueSessionWithBudget(parentCtx, parentCtx, creds, endpoints, useH2, localAddrs, dnsAddrs, mtu)
}

// raceMasqueSessionWithBudget decouples the returned session's long-lived context (sessParentCtx)
// from the dial/probe cancellation budget (dialBudgetCtx) so dual-race callers can abort losing dials cleanly.
func raceMasqueSessionWithBudget(
	sessParentCtx context.Context,
	dialBudgetCtx context.Context,
	creds masqueCredentials,
	endpoints []string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
) (*masqueSession, error) {
	if dialBudgetCtx == nil {
		dialBudgetCtx = sessParentCtx
	}
	maxInner := effectiveMasqueInnerMTU()
	if useH2 {
		maxInner = masqueH2InnerMTU
		if mtu <= 0 || mtu < maxInner {
			mtu = maxInner
		}
		if mtu > maxInner {
			mtu = maxInner
		}
		return dialMasqueH2Sequential(sessParentCtx, dialBudgetCtx, creds, endpoints, localAddrs, dnsAddrs, mtu)
	}
	if mtu <= 0 || mtu > maxInner {
		mtu = maxInner
	}
	// Hoist one shared 8s H3 budget covering initial candidates, unknown-cert retry, and compact-MTU retry.
	h3BudgetCtx, h3BudgetCancel := context.WithTimeout(dialBudgetCtx, 8*time.Second)
	defer h3BudgetCancel()

	dialH3Sequential := func(tryMtu int, maxAttempts int) (*masqueSession, error) {
		limit := len(endpoints)
		if limit > maxAttempts {
			limit = maxAttempts
		}
		var lastErr error
		for _, target := range endpoints[:limit] {
			if h3BudgetCtx.Err() != nil {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, h3BudgetCtx.Err()
			}
			dialCtx, dialCancel := context.WithTimeout(h3BudgetCtx, 2000*time.Millisecond)
			s, err := dialMasqueSessionInternal(sessParentCtx, dialCtx, creds, target, false, localAddrs, dnsAddrs, tryMtu, nil)
			dialCancel()
			if err != nil || s == nil {
				clearLastGoodMasqueEndpoint(false, target)
				if err != nil {
					lastErr = err
					RecordEndpointScore("masque-h3", target, false, 0, err.Error())
					RecordDiag("MASQUE", "DIAL_FAIL", fmt.Sprintf("h2=false ep=%s err=%v", target, err))
				}
				continue
			}
			probeCtx, probeCancel := context.WithTimeout(h3BudgetCtx, 2000*time.Millisecond)
			probeRtt, pErr := probeMasqueSessionData(probeCtx, s, false)
			probeCancel()
			if pErr == nil {
				RecordEndpointScore("masque-h3", target, true, probeRtt, "")
				recordLastGoodMasqueEndpoint(false, s.endpoint)
				sig := currentNetSig()
				s.setDialedNetSig(sig)
				clearH3Cooldown(sig)
				return s, nil
			}
			clearLastGoodMasqueEndpoint(false, target)
			txB := s.txBytes.Load()
			rxB := s.rxBytes.Load()
			s.close()
			wrapped := fmt.Errorf("probe:%w", pErr)
			lastErr = wrapped
			RecordEndpointScore("masque-h3", target, false, 0, wrapped.Error())
			if rxB == 0 {
				RecordDiag("MASQUE", "DIAL_FAIL", fmt.Sprintf("h2=false ep=%s err=%v tx=%d rx=0", target, wrapped, txB))
			} else {
				RecordDiag("MASQUE", "DIAL_FAIL", fmt.Sprintf("h2=false ep=%s err=%v tx=%d rx=%d", target, wrapped, txB, rxB))
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("all MASQUE H3 endpoints failed")
	}

	sess, err := dialH3Sequential(mtu, 4)
	if err != nil && h3BudgetCtx.Err() == nil && strings.Contains(strings.ToLower(err.Error()), "unknown certificate") {
		select {
		case <-h3BudgetCtx.Done():
			return nil, h3BudgetCtx.Err()
		case <-time.After(450 * time.Millisecond):
		}
		sess, err = dialH3Sequential(mtu, 4)
	}
	if err != nil && mtu > masqueNestedInnerMTU && h3BudgetCtx.Err() == nil {
		RecordDiag("MASQUE", "RETRY_COMPACT_MTU", fmt.Sprintf("mtu=%d->%d", mtu, masqueNestedInnerMTU))
		if compactSess, err2 := dialH3Sequential(masqueNestedInnerMTU, 2); err2 == nil {
			return compactSess, nil
		} else {
			err = err2
		}
	}
	return sess, err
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
	return buildMasqueStripedWorkersStream(ctx, primaryCreds, rankedEndpoints, useH2, localAddrs, dnsAddrs, mtu, targetTotal, nil)
}

func buildMasqueStripedWorkersStream(
	ctx context.Context,
	primaryCreds masqueCredentials,
	rankedEndpoints []string,
	useH2 bool,
	localAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	mtu int,
	targetTotal int,
	onWorkerReady func(*masqueSession),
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
		if _, canon, err := parseValidatedEndpointAddrPort(rawEp); err == nil && !epSeen[canon] {
			epSeen[canon] = true
			epPool = append(epPool, canon)
		}
	}
	if len(epPool) == 0 {
		return nil
	}
	if len(epPool) > 4 {
		epPool = epPool[:4]
	}

	auxCtx, auxCancel := context.WithTimeout(ctx, 30*time.Second)
	defer auxCancel()

	var ch chan *masqueSession
	if onWorkerReady == nil {
		ch = make(chan *masqueSession, len(auxCreds))
	}
	var wg sync.WaitGroup
	for idx, cred := range auxCreds {
		targetEp := epPool[idx%len(epPool)]
		fallbackEp := epPool[0]
		if targetEp == fallbackEp && len(epPool) > 1 {
			fallbackEp = epPool[(idx+1)%len(epPool)]
		}
		wg.Add(1)
		go func(c masqueCredentials, primaryTarget string, fallbackTarget string) {
			defer wg.Done()
			sessAddrs := localAddrs
			if parsed, pErr := parseAddresses(c.ClientIP); pErr == nil && len(parsed) > 0 {
				sessAddrs = parsed
			}
			probeBackoffs := []time.Duration{
				0,
				800 * time.Millisecond,
				1500 * time.Millisecond,
				2500 * time.Millisecond,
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
				var pErr error
				for _, waitDur := range probeBackoffs {
					if auxCtx.Err() != nil {
						pErr = auxCtx.Err()
						break
					}
					if waitDur > 0 {
						select {
						case <-auxCtx.Done():
							pErr = auxCtx.Err()
						case <-time.After(waitDur):
						}
						if auxCtx.Err() != nil {
							break
						}
					}
					if _, pErr = probeMasqueSessionData(auxCtx, s, useH2); pErr == nil {
						return s, nil
					}
				}
				RecordDiag("MASQUE", "AUX_PROBE_ERR", target+" "+pErr.Error())
				s.close()
				return nil, pErr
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
			if err != nil || s == nil {
				return
			}
			RecordDiag("MASQUE", "AUX_READY", usedEp)
			if onWorkerReady != nil {
				onWorkerReady(s)
				return
			}
			ch <- s
		}(cred, targetEp, fallbackEp)
	}
	wg.Wait()
	if onWorkerReady != nil {
		return nil
	}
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
	reachable     int
	avgRttMs      int64
	dataOk        bool
	dcReachable   int
	dcMedianRttMs int64
	udpOk         bool
	udpRttMs      int64
	exitOk        bool
	exitRttMs     int64
}

func (s tunnelQualityScore) isLegacyLiteral() bool {
	return !s.exitOk && !s.udpOk && s.dcReachable == 0 && s.dcMedianRttMs == 0 && s.udpRttMs == 0 && s.exitRttMs == 0
}

func (s tunnelQualityScore) tierAndCompositeMs() (tier int, compositeMs int64) {
	dcCount := s.dcReachable
	if dcCount == 0 && s.reachable > 0 {
		dcCount = s.reachable
	}
	dcRtt := s.dcMedianRttMs
	if dcRtt <= 0 {
		dcRtt = s.avgRttMs
	}
	switch {
	case s.exitOk && dcCount >= 2 && s.udpOk:
		tier = 3
		missingPen := int64(4-min(dcCount, 4)) * 15
		compositeMs = (50*dcRtt+30*s.udpRttMs+20*s.exitRttMs)/100 + missingPen
	case s.exitOk && dcCount >= 2:
		tier = 2
		missingPen := int64(4-min(dcCount, 4)) * 15
		compositeMs = (70*dcRtt+30*s.exitRttMs)/100 + missingPen
	case s.exitOk || dcCount >= 1 || s.udpOk:
		tier = 1
		var best int64
		for _, v := range []int64{dcRtt, s.udpRttMs, s.exitRttMs} {
			if v > 0 && (best == 0 || v < best) {
				best = v
			}
		}
		compositeMs = best
	default:
		tier = 0
		compositeMs = 0
	}
	return tier, compositeMs
}

func probeFastNetUdpDns(ctx context.Context, fnet *fastNet, serverAddr string) (int64, bool) {
	if fnet == nil || ctx.Err() != nil {
		return 0, false
	}
	uc, err := fnet.DialContext(ctx, "udp", serverAddr)
	if err != nil || uc == nil {
		return 0, false
	}
	defer uc.Close()
	pkt := []byte{
		0, 0, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	_, _ = rand.Read(pkt[:2])
	if dl, ok := ctx.Deadline(); ok {
		_ = uc.SetDeadline(dl)
	}
	t0 := time.Now()
	if _, wErr := uc.Write(pkt); wErr != nil {
		return 0, false
	}
	var reply [256]byte
	n, rErr := uc.Read(reply[:])
	if rErr != nil || n < 12 || reply[0] != pkt[0] || reply[1] != pkt[1] {
		return 0, false
	}
	ms := time.Since(t0).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

func probeProtocolMultiMetric(parentCtx context.Context, fnet *fastNet, budget time.Duration) tunnelQualityScore {
	if fnet == nil {
		return tunnelQualityScore{}
	}
	if budget <= 0 {
		budget = 1600 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(parentCtx, budget)
	defer cancel()

	dcTargets := []string{
		"149.154.175.53:443", // DC1
		"149.154.167.51:443", // DC2
		"149.154.167.91:443", // DC4
		"91.108.56.130:443",  // DC5
	}
	dcRtts := make([]int64, len(dcTargets))
	var exitOk atomic.Bool
	var exitRtt atomic.Int64
	var udpOk atomic.Bool
	var udpRtt atomic.Int64

	var wg sync.WaitGroup
	// 1. 4x Telegram DC TCP SYN-ACK matrix (pure 1-RTT latency, never diluted by on-net 1.1.1.1).
	for i, addr := range dcTargets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			dCtx, dCancel := context.WithTimeout(ctx, 1300*time.Millisecond)
			defer dCancel()
			t0 := time.Now()
			c, err := fnet.DialContext(dCtx, "tcp", target)
			if err != nil || c == nil {
				return
			}
			_ = c.Close()
			ms := time.Since(t0).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			dcRtts[idx] = ms
		}(i, addr)
	}

	// 2. Exit integrity TLS + HTTP /cdn-cgi/trace header check to verify full-MTU L7 payload flow.
	wg.Add(1)
	go func() {
		defer wg.Done()
		dCtx, dCancel := context.WithTimeout(ctx, 1600*time.Millisecond)
		defer dCancel()
		t0 := time.Now()
		c, err := fnet.DialContext(dCtx, "tcp", "1.0.0.1:443")
		if err != nil || c == nil {
			return
		}
		if dl, ok := dCtx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		tc := tls.Client(c, &tls.Config{ServerName: "one.one.one.one", MinVersion: tls.VersionTLS12})
		if hErr := tc.HandshakeContext(dCtx); hErr != nil {
			_ = tc.Close()
			return
		}
		_, _ = io.WriteString(tc, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")
		var hdrBuf [256]byte
		n, _ := tc.Read(hdrBuf[:])
		_ = tc.Close()
		snippet := string(hdrBuf[:n])
		if n == 0 || (!strings.Contains(snippet, "200") && !strings.Contains(snippet, "ip=")) {
			return
		}
		ms := time.Since(t0).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		exitRtt.Store(ms)
		exitOk.Store(true)
	}()

	// 3. Real in-tunnel UDP DNS Calls-path probe (1.1.1.1:53 with 400ms staggered 8.8.8.8:53 backup).
	wg.Add(1)
	go func() {
		defer wg.Done()
		uCtx, uCancel := context.WithTimeout(ctx, 1100*time.Millisecond)
		defer uCancel()
		type uRes struct {
			rtt int64
			ok  bool
		}
		uCh := make(chan uRes, 2)
		go func() {
			ms, ok := probeFastNetUdpDns(uCtx, fnet, "1.1.1.1:53")
			uCh <- uRes{ms, ok}
		}()
		var backupOnce sync.Once
		startedBackup := make(chan struct{}, 1)
		backupTimer := time.AfterFunc(400*time.Millisecond, func() {
			backupOnce.Do(func() {
				startedBackup <- struct{}{}
				go func() {
					ms, ok := probeFastNetUdpDns(uCtx, fnet, "8.8.8.8:53")
					uCh <- uRes{ms, ok}
				}()
			})
		})
		defer backupTimer.Stop()

		pending := 1
		for rec := 0; rec < pending; {
			r := <-uCh
			rec++
			if r.ok && r.rtt > 0 {
				backupTimer.Stop()
				udpRtt.Store(r.rtt)
				udpOk.Store(true)
				return
			}
			select {
			case <-startedBackup:
				pending = 2
			default:
				if backupTimer.Stop() && pending == 1 {
					pending = 2
					go func() {
						ms, ok := probeFastNetUdpDns(uCtx, fnet, "8.8.8.8:53")
						uCh <- uRes{ms, ok}
					}()
				} else if rec == 1 {
					<-startedBackup
					pending = 2
				}
			}
		}
	}()

	wg.Wait()

	var validDCs []int64
	for _, ms := range dcRtts {
		if ms > 0 {
			validDCs = append(validDCs, ms)
		}
	}
	sort.Slice(validDCs, func(i, j int) bool { return validDCs[i] < validDCs[j] })
	var dcMed int64
	if len(validDCs) == 1 {
		dcMed = validDCs[0]
	} else if len(validDCs) > 1 {
		mid := len(validDCs) / 2
		if len(validDCs)%2 == 1 {
			dcMed = validDCs[mid]
		} else {
			dcMed = (validDCs[mid-1] + validDCs[mid]) / 2
		}
	}

	avg := dcMed
	eMs := exitRtt.Load()
	if avg <= 0 {
		avg = eMs
	}
	uMs := udpRtt.Load()
	return tunnelQualityScore{
		reachable:     len(validDCs),
		avgRttMs:      avg,
		dataOk:        exitOk.Load(),
		dcReachable:   len(validDCs),
		dcMedianRttMs: dcMed,
		udpOk:         udpOk.Load(),
		udpRttMs:      uMs,
		exitOk:        exitOk.Load(),
		exitRttMs:     eMs,
	}
}

func probeFastNetQuality(parentCtx context.Context, fnet *fastNet) tunnelQualityScore {
	return probeProtocolMultiMetric(parentCtx, fnet, 1600*time.Millisecond)
}

func preferMasqueOverWarp(mScore, wScore tunnelQualityScore, mHandshakeMs, wHandshakeMs int64) bool {
	if mScore.isLegacyLiteral() && wScore.isLegacyLiteral() {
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

	mTier, mComp := mScore.tierAndCompositeMs()
	wTier, wComp := wScore.tierAndCompositeMs()
	if mTier != wTier {
		return mTier > wTier
	}
	if mTier == 0 {
		if mHandshakeMs > 0 && wHandshakeMs > 0 {
			return mHandshakeMs < wHandshakeMs
		}
		return false
	}
	diff := mComp - wComp
	if diff < -10 {
		return true
	}
	if diff > 10 {
		return false
	}
	// Tie-break within 10ms composite score: higher DC reachability, then like-for-like single handshake RTT.
	if mScore.dcReachable != wScore.dcReachable {
		return mScore.dcReachable > wScore.dcReachable
	}
	if mHandshakeMs > 0 && wHandshakeMs > 0 && mHandshakeMs != wHandshakeMs {
		return mHandshakeMs < wHandshakeMs
	}
	return mComp < wComp
}

func shouldSwitchTransport(incumbent, challenger tunnelQualityScore) bool {
	iTier, iComp := incumbent.tierAndCompositeMs()
	cTier, cComp := challenger.tierAndCompositeMs()
	if cTier == 0 {
		return false
	}
	if cTier > iTier {
		return true
	}
	if cTier < iTier {
		return false
	}
	return iComp > 0 && cComp > 0 && iComp-cComp >= 35 && cComp*100 <= iComp*75
}

var _ = tun.Device((*fastNetTun)(nil))
