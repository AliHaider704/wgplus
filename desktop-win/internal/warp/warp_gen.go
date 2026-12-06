package warp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"wgbridge"
	"wgplus-win/internal/config"
)

type warpBridgePayload struct {
	Name          string `json:"name"`
	PrivateKey    string `json:"privateKey"`
	ClientIP      string `json:"clientIp"`
	DNS           string `json:"dns"`
	PeerPublicKey string `json:"peerPublicKey"`
	Endpoint      string `json:"endpoint"`
	KeepAlive     int    `json:"keepAlive"`
	MTU           int    `json:"mtu"`
	AwgParams     string `json:"awgParams"`
	UseDoH        bool   `json:"useDoH"`
	IsWarp        bool   `json:"isWarp"`
	MasqueKey     string `json:"masqueKey,omitempty"`
	MasquePeerPub string `json:"masquePeerPub,omitempty"`
	MasqueIP      string `json:"masqueIp,omitempty"`
}

func stripMasqueTokensFromAwg(raw string) string {
	var kept []string
	for _, chunk := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	}) {
		tok := strings.TrimSpace(chunk)
		if tok == "" {
			continue
		}
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 {
			kept = append(kept, tok)
			continue
		}
		key := strings.ToLower(strings.TrimSpace(tok[:eq]))
		switch key {
		case "masquekey", "masquepeerpub", "masqueip", "transport", "striping":
			continue
		default:
			kept = append(kept, tok)
		}
	}
	return strings.Join(kept, ";")
}

// ServerProfileFromWarpJSON converts a wgbridge.GenerateWarpConfigJSON payload into a desktop ServerProfile.
func ServerProfileFromWarpJSON(rawJSON string) (config.ServerProfile, error) {
	var parsed warpBridgePayload
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		return config.ServerProfile{}, fmt.Errorf("invalid WARP payload: %w", err)
	}
	if strings.TrimSpace(parsed.PrivateKey) == "" ||
		strings.TrimSpace(parsed.PeerPublicKey) == "" ||
		strings.TrimSpace(parsed.Endpoint) == "" {
		return config.ServerProfile{}, fmt.Errorf("incomplete WARP configuration payload")
	}
	return config.ServerProfile{
		ID:            config.NewRandomID(),
		Name:          parsed.Name,
		PrivateKey:    parsed.PrivateKey,
		ClientIP:      parsed.ClientIP,
		DNS:           parsed.DNS,
		PeerPublicKey: parsed.PeerPublicKey,
		Endpoint:      parsed.Endpoint,
		KeepAlive:     parsed.KeepAlive,
		MTU:           parsed.MTU,
		AwgParams:     stripMasqueTokensFromAwg(parsed.AwgParams),
		UseDoH:        parsed.UseDoH,
		IsWarp:        true,
		MasqueKey:     strings.TrimSpace(parsed.MasqueKey),
		MasquePeerPub: strings.TrimSpace(parsed.MasquePeerPub),
		MasqueIP:      strings.TrimSpace(parsed.MasqueIP),
	}, nil
}

// GenerateProfileForEpoch registers a fresh anonymous Cloudflare WARP profile bound to a bridge epoch
// so CancelAndStopTunnel(epoch) or ctx cancellation immediately aborts HTTP provisioning.
func GenerateProfileForEpoch(ctx context.Context, epoch int64) (config.ServerProfile, error) {
	if err := ctx.Err(); err != nil {
		return config.ServerProfile{}, err
	}
	if epoch > 0 {
		stopWatch := context.AfterFunc(ctx, func() {
			wgbridge.CancelAndStopTunnel(epoch)
		})
		defer stopWatch()
		rawJSON, err := wgbridge.GenerateWarpConfigJSONForEpoch(epoch)
		if err != nil {
			return config.ServerProfile{}, err
		}
		return ServerProfileFromWarpJSON(rawJSON)
	}
	return GenerateProfile(ctx)
}

// GenerateProfile registers a fresh anonymous Cloudflare WARP WireGuard keypair via the shared wgbridge core
// and returns a ready-to-use profile pre-configured with AmneziaWG 1.5 QUIC mimicry (I1 + Jc) and Reserved bytes.
func GenerateProfile(ctx context.Context) (config.ServerProfile, error) {
	if err := ctx.Err(); err != nil {
		return config.ServerProfile{}, err
	}
	rawJSON, err := wgbridge.GenerateWarpConfigJSON()
	if err != nil {
		return config.ServerProfile{}, err
	}
	return ServerProfileFromWarpJSON(rawJSON)
}
