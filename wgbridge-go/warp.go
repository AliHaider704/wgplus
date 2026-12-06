package wgbridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

const defaultWarpRegURL = "https://api.cloudflareclient.com/v0a4471/reg"

type warpRegRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id,omitempty"`
	FcmToken  string `json:"fcm_token,omitempty"`
	Tos       string `json:"tos"`
	Model     string `json:"model"`
	Type      string `json:"type"`
	Locale    string `json:"locale"`
}

type warpRegResponse struct {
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

// warpGeneratedConfig is the internal JSON schema returned by GenerateWarpConfigJSON for Windows and Android.
type warpGeneratedConfig struct {
	Name          string `json:"name"`
	PrivateKey    string `json:"privateKey"`
	ClientIP      string `json:"clientIp"`
	DNS           string `json:"dns"`
	PeerPublicKey string `json:"peerPublicKey"`
	Endpoint      string `json:"endpoint"`
	EndpointV4    string `json:"endpointV4"`
	KeepAlive     int    `json:"keepAlive"`
	MTU           int    `json:"mtu"`
	Jc            int    `json:"jc"`
	Jmin          int    `json:"jmin"`
	Jmax          int    `json:"jmax"`
	I1            string `json:"i1"`
	Reserved      string `json:"reserved"`
	AwgParams     string `json:"awgParams"`
	UseDoH        bool   `json:"useDoH"`
	IsWarp        bool   `json:"isWarp"`
	MasqueKey     string `json:"masqueKey,omitempty"`
	MasquePeerPub string `json:"masquePeerPub,omitempty"`
	MasqueIP      string `json:"masqueIp,omitempty"`
	TransportMode string `json:"transportMode,omitempty"`
	StripingMode  string `json:"stripingMode,omitempty"`
	WgRegPending  bool   `json:"wgRegPending,omitempty"`
}

func generateWireGuardKeypair() (privB64 string, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

func formatWarpReservedBytes(clientID string) string {
	trimmed := strings.TrimSpace(clientID)
	if trimmed == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(trimmed, "="))
	}
	if err != nil || len(raw) != 3 {
		return ""
	}
	return fmt.Sprintf("%d,%d,%d", raw[0], raw[1], raw[2])
}

func normalizeWarpEndpointAddr(v4, host string) string {
	ep := strings.TrimSpace(host)
	if ep == "" {
		ep = strings.TrimSpace(v4)
	}
	if ep == "" {
		return "engage.cloudflareclient.com:2408"
	}
	if _, port, err := net.SplitHostPort(ep); err == nil && port != "" && port != "0" {
		return ep
	}
	cleaned := strings.TrimSuffix(ep, ":0")
	return net.JoinHostPort(cleaned, "2408")
}

// GenerateWarpConfigJSON registers an anonymous Cloudflare Smart (MASQUE + WARP) profile.
func GenerateWarpConfigJSON() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return generateWarpConfigJSONWithEndpoint(ctx, defaultWarpRegURL, cfRegSharedHttpClient)
}

// GenerateWarpConfigJSONForEpoch registers an anonymous Cloudflare Smart (MASQUE + WARP) profile
// bound to a monotonic operation epoch so CancelAndStopTunnel(epoch) immediately aborts provisioning.
func GenerateWarpConfigJSONForEpoch(epoch int64) (string, error) {
	if epoch > 0 && isStartEpochCancelled(epoch, nil) {
		return "", errTunnelCancelled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	if epoch > 0 {
		startCtrlMu.Lock()
		if epoch <= cancelledThroughEpoch.Load() {
			startCtrlMu.Unlock()
			return "", errTunnelCancelled
		}
		activeStartCancels[epoch] = cancel
		startCtrlMu.Unlock()
		defer func() {
			startCtrlMu.Lock()
			delete(activeStartCancels, epoch)
			startCtrlMu.Unlock()
		}()
	}
	rawJSON, err := generateWarpConfigJSONWithEndpoint(ctx, defaultWarpRegURL, cfRegSharedHttpClient)
	if err != nil && epoch > 0 && isStartEpochCancelled(epoch, ctx) {
		return "", errTunnelCancelled
	}
	return rawJSON, err
}

func popCachedAuxWarpConfig() (warpGeneratedConfig, bool) {
	warpAuxCredsMu.Lock()
	defer warpAuxCredsMu.Unlock()
	if len(warpAuxCredsPool) == 0 {
		return warpGeneratedConfig{}, false
	}
	cfg := warpAuxCredsPool[len(warpAuxCredsPool)-1]
	warpAuxCredsPool = warpAuxCredsPool[:len(warpAuxCredsPool)-1]
	return cfg, true
}

func popCachedMasqueCreds() (masqueCredentials, bool) {
	masqueCredsMu.Lock()
	defer masqueCredsMu.Unlock()
	if len(masqueCredsPool) == 0 {
		return masqueCredentials{}, false
	}
	c := masqueCredsPool[len(masqueCredsPool)-1]
	masqueCredsPool = masqueCredsPool[:len(masqueCredsPool)-1]
	return c, true
}

func registerWarpWireGuardAttempt(ctx context.Context, regURL string, httpClient *http.Client) (warpGeneratedConfig, int, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	if err := waitCfRegPace(ctx); err != nil {
		return warpGeneratedConfig{}, 0, err
	}
	privB64, pubB64, err := generateWireGuardKeypair()
	if err != nil {
		return warpGeneratedConfig{}, 0, fmt.Errorf("failed to generate WireGuard keypair: %w", err)
	}

	reqBody := warpRegRequest{
		Key:    pubB64,
		Tos:    time.Now().UTC().Format(time.RFC3339),
		Model:  "PC",
		Type:   "Android",
		Locale: "en_US",
	}
	payloadBytes, err := json.Marshal(reqBody)
	if err != nil {
		return warpGeneratedConfig{}, 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return warpGeneratedConfig{}, 0, err
	}
	applyCfClientHeaders(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		return warpGeneratedConfig{}, 0, fmt.Errorf("WARP registration request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return warpGeneratedConfig{}, 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return warpGeneratedConfig{}, resp.StatusCode, fmt.Errorf("WARP API returned HTTP %d", resp.StatusCode)
	}

	var parsed warpRegResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return warpGeneratedConfig{}, 0, fmt.Errorf("invalid WARP API JSON: %w", err)
	}
	if len(parsed.Config.Peers) == 0 || strings.TrimSpace(parsed.Config.Peers[0].PublicKey) == "" {
		return warpGeneratedConfig{}, 0, errors.New("WARP API response missing peer public key")
	}
	if strings.TrimSpace(parsed.ID) != "" && strings.TrimSpace(parsed.Token) != "" && (parsed.WarpEnabled == nil || !*parsed.WarpEnabled) {
		if actErr := activateWarpDevice(ctx, regURL, parsed.ID, parsed.Token, httpClient); actErr != nil && parsed.WarpEnabled != nil && !*parsed.WarpEnabled {
			return warpGeneratedConfig{}, 0, actErr
		}
	}
	addrV4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4)
	if addrV4 == "" {
		return warpGeneratedConfig{}, 0, errors.New("WARP API response missing client IPv4")
	}
	if !strings.Contains(addrV4, "/") {
		addrV4 += "/32"
	}
	clientIP := addrV4
	if addrV6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6); addrV6 != "" {
		if !strings.Contains(addrV6, "/") {
			addrV6 += "/128"
		}
		clientIP += ", " + addrV6
	}

	reserved := formatWarpReservedBytes(parsed.Config.ClientID)
	// Stock Cloudflare WARP drops or rate-limits unexpected synthetic AmneziaWG junk on modern metals.
	awgPreset := ""
	if reserved != "" {
		awgPreset = "Reserved=" + reserved
	}

	peer := parsed.Config.Peers[0]
	v4Host := ""
	if v4Trim := strings.TrimSpace(peer.Endpoint.V4); v4Trim != "" {
		cand := strings.TrimSuffix(v4Trim, ":0")
		if h, _, splitErr := net.SplitHostPort(v4Trim); splitErr == nil && h != "" {
			cand = h
		}
		if net.ParseIP(cand) != nil {
			v4Host = cand
			RegisterEndpointIpHint("engage.cloudflareclient.com", v4Host)
		}
	}

	return warpGeneratedConfig{
		Name:          "Cloudflare WARP",
		PrivateKey:    privB64,
		ClientIP:      clientIP,
		DNS:           "1.1.1.1, 1.0.0.1",
		PeerPublicKey: strings.TrimSpace(peer.PublicKey),
		Endpoint:      normalizeWarpEndpointAddr(peer.Endpoint.V4, peer.Endpoint.Host),
		EndpointV4:    v4Host,
		KeepAlive:     25,
		MTU:           1280,
		Jc:            0,
		Jmin:          0,
		Jmax:          0,
		I1:            "",
		Reserved:      reserved,
		AwgParams:     awgPreset,
		UseDoH:        true,
		IsWarp:        true,
		TransportMode: "auto",
		StripingMode:  "single",
	}, 200, nil
}

func registerWarpWireGuardOnly(ctx context.Context, regURL string, httpClient *http.Client) (warpGeneratedConfig, error) {
	urls := []string{regURL}
	backoffs := []time.Duration{1200 * time.Millisecond, 2200 * time.Millisecond}
	if regURL == defaultWarpRegURL {
		urls = []string{cfRegVersionURLs[0], cfRegVersionURLs[1], cfRegVersionURLs[2]}
	}

	var lastErr error
	for attempt := 0; attempt < len(urls); attempt++ {
		cfg, statusCode, err := registerWarpWireGuardAttempt(ctx, urls[attempt], httpClient)
		if err == nil {
			return cfg, nil
		}
		lastErr = err
		if regURL != defaultWarpRegURL {
			break
		}
		if statusCode == http.StatusTooManyRequests || statusCode == 0 {
			mu.Lock()
			tunNet := activeTnet
			isRun := running
			mu.Unlock()
			if isRun && tunNet != nil {
				if fbClient := newCfFallbackHTTPClient(tunNet); fbClient != nil {
					if fbCfg, _, fbErr := registerWarpWireGuardAttempt(ctx, urls[attempt], fbClient); fbErr == nil {
						return fbCfg, nil
					}
				}
			}
		}
		if statusCode != http.StatusTooManyRequests || attempt >= len(backoffs) {
			break
		}
		select {
		case <-ctx.Done():
			return warpGeneratedConfig{}, ctx.Err()
		case <-time.After(backoffs[attempt]):
		}
	}
	return warpGeneratedConfig{}, lastErr
}

func buildMasqueOnlyWarpConfig(creds masqueCredentials) (warpGeneratedConfig, error) {
	privB64, _, err := generateWireGuardKeypair()
	if err != nil {
		return warpGeneratedConfig{}, err
	}
	awgPreset := "Transport=masque;Striping=single;MasqueKey=" + creds.PrivKeyB64 +
		";MasquePeerPub=" + creds.PeerPubB64 +
		";MasqueIP=" + creds.ClientIP
	return warpGeneratedConfig{
		Name:          "Cloudflare Smart (MASQUE)",
		PrivateKey:    privB64,
		ClientIP:      creds.ClientIP,
		DNS:           "1.1.1.1, 1.0.0.1",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Endpoint:      "engage.cloudflareclient.com:2408",
		KeepAlive:     25,
		MTU:           1280,
		Jc:            0,
		Jmin:          0,
		Jmax:          0,
		I1:            "",
		AwgParams:     awgPreset,
		UseDoH:        true,
		IsWarp:        true,
		MasqueKey:     creds.PrivKeyB64,
		MasquePeerPub: creds.PeerPubB64,
		MasqueIP:      creds.ClientIP,
		TransportMode: "masque",
		StripingMode:  "single",
	}, nil
}

func generateWarpConfigJSONWithEndpoint(ctx context.Context, regURL string, httpClient *http.Client) (string, error) {
	var (
		out         warpGeneratedConfig
		err         error
		masqueCreds masqueCredentials
		masqueErr   error
	)

	if regURL == defaultWarpRegURL {
		var cachedWarp, cachedMasque bool
		if cached, ok := popCachedAuxWarpConfig(); ok {
			out = cached
			cachedWarp = true
		}
		if cachedM, ok := popCachedMasqueCreds(); ok {
			masqueCreds = cachedM
			cachedMasque = true
		}

		var wg sync.WaitGroup
		if !cachedWarp {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err = registerWarpWireGuardOnly(ctx, regURL, httpClient)
				if isHttp429Error(err) {
					noteCfReg429()
				}
			}()
		}
		if !cachedMasque {
			wg.Add(1)
			go func() {
				defer wg.Done()
				mCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
				masqueCreds, masqueErr = enrollMasqueAccount(mCtx, masqueRegBaseURL, httpClient)
				cancel()
				if isHttp429Error(masqueErr) {
					noteCfReg429()
				}
			}()
		}
		wg.Wait()
	} else {
		out, err = registerWarpWireGuardOnly(ctx, regURL, httpClient)
	}

	if err != nil {
		if regURL == defaultWarpRegURL && masqueErr == nil && masqueCreds.PrivKeyB64 != "" {
			masqueOnly, mBuildErr := buildMasqueOnlyWarpConfig(masqueCreds)
			if mBuildErr != nil {
				return "", mBuildErr
			}
			masqueOnly.WgRegPending = true
			encoded, mErr := json.Marshal(masqueOnly)
			if mErr != nil {
				return "", mErr
			}
			return string(encoded), nil
		}
		return "", err
	}

	if regURL == defaultWarpRegURL && masqueErr == nil && masqueCreds.PrivKeyB64 != "" {
		out.Name = "Cloudflare Smart (MASQUE + WARP)"
		out.MasqueKey = masqueCreds.PrivKeyB64
		out.MasquePeerPub = masqueCreds.PeerPubB64
		out.MasqueIP = masqueCreds.ClientIP
		if out.AwgParams != "" {
			out.AwgParams += ";"
		}
		out.AwgParams += "Transport=auto;Striping=single;MasqueKey=" + masqueCreds.PrivKeyB64 +
			";MasquePeerPub=" + masqueCreds.PeerPubB64 +
			";MasqueIP=" + masqueCreds.ClientIP
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
