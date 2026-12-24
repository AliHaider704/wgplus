package wgbridge

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

func TestParseAwgConfigSupportsMasqueAndStripingFields(t *testing.T) {
	raw := "Jc=4;Jmin=40;Jmax=120;Transport=masque;Striping=multi;MasqueKey=AAAA;MasquePeerPub=BBBB;MasqueIP=172.16.0.2/32"
	cfg, err := parseAwgConfig(raw)
	if err != nil {
		t.Fatalf("parseAwgConfig failed: %v", err)
	}
	if cfg.Transport != "masque" || cfg.Striping != "multi" {
		t.Fatalf("unexpected Transport/Striping: %q / %q", cfg.Transport, cfg.Striping)
	}
	if cfg.MasqueKey != "AAAA" || cfg.MasquePeerPub != "BBBB" || cfg.MasqueIP != "172.16.0.2/32" {
		t.Fatalf("unexpected Masque fields: %+v", cfg)
	}
	if !cfg.IsActive() {
		t.Fatal("expected IsActive true because Jc=4 is set")
	}

	plainMeta, err := parseAwgConfig("Transport=auto;Striping=single")
	if err != nil {
		t.Fatalf("parseAwgConfig plain metadata failed: %v", err)
	}
	if plainMeta.IsActive() {
		t.Fatal("Transport/Striping metadata alone must not activate awgBind overhead")
	}
}

func TestEnrollMasqueAccountWithMockServer(t *testing.T) {
	_, peerPubPKIX, err := generateMasqueEcKeypair()
	if err != nil {
		t.Fatalf("generateMasqueEcKeypair: %v", err)
	}
	peerPubB64 := base64.StdEncoding.EncodeToString(peerPubPKIX)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"id":"dev-123","token":"tok-abc"}`))
			return
		}
		if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/dev-123") {
			if r.Header.Get("Authorization") != "Bearer tok-abc" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var patch masquePatchRequest
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if patch.KeyType != "secp256r1" || patch.TunType != "masque" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"config": map[string]any{
					"peers": []map[string]any{
						{"public_key": peerPubB64},
					},
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": "172.16.0.99",
						},
					},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	creds, err := enrollMasqueAccount(context.Background(), srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("enrollMasqueAccount failed: %v", err)
	}
	if creds.PrivKeyB64 == "" || creds.PeerPubB64 != peerPubB64 || creds.ClientIP != "172.16.0.99/32" {
		t.Fatalf("unexpected enrolled creds: %+v", creds)
	}
	tlsCfg, err := prepareMasqueTlsConfig(creds, []string{"h2"})
	if err != nil {
		t.Fatalf("prepareMasqueTlsConfig failed: %v", err)
	}
	if tlsCfg.ServerName != masqueConnectSNI || len(tlsCfg.Certificates) != 1 {
		t.Fatalf("unexpected TLS config: %+v", tlsCfg)
	}
}

func TestSelectTcpDialerForSocksBalancesAcrossStripedWorkers(t *testing.T) {
	w0 := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.1")}}
	w1 := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.2")}}
	w2 := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.3")}}

	mu.Lock()
	prevRunning := running
	prevTnet := activeTnet
	prevWorkers := activeWorkers
	running = true
	activeTnet = w0.tnet
	activeWorkers = []*stripedWorker{w0, w1, w2}
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeTnet = prevTnet
		activeWorkers = prevWorkers
		mu.Unlock()
	}()

	d0, rel0 := selectTcpDialerForSocks(w0.tnet)
	d1, rel1 := selectTcpDialerForSocks(w0.tnet)
	d2, rel2 := selectTcpDialerForSocks(w0.tnet)
	if d0 != w0.tnet || d1 != w1.tnet || d2 != w2.tnet {
		t.Fatalf("expected balanced worker selection across 3 workers, got %p %p %p", d0, d1, d2)
	}
	rel0()
	rel1()
	rel2()
	if w0.inFlightTcp.Load() != 0 || w1.inFlightTcp.Load() != 0 || w2.inFlightTcp.Load() != 0 {
		t.Fatalf("expected all inFlightTcp counts returned to 0")
	}
}

func TestLiveCloudflareMasqueAndStriping(t *testing.T) {
	if os.Getenv("WGPLUS_LIVE_NET") != "1" {
		t.Skip("set WGPLUS_LIVE_NET=1 to run live Cloudflare MASQUE smoke test")
	}
	rawJSON, err := GenerateWarpConfigJSON()
	if err != nil {
		t.Fatalf("GenerateWarpConfigJSON: %v", err)
	}
	var cfg warpGeneratedConfig
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cfg.MasqueKey == "" || cfg.MasquePeerPub == "" {
		t.Fatalf("expected live MASQUE credentials enrolled, got empty: %+v", cfg)
	}
	t.Logf("Enrolled Smart Cloudflare: name=%q masqueIP=%s awgEp=%s", cfg.Name, cfg.MasqueIP, cfg.Endpoint)

	ResetClientTelemetry()
	// a) Explicit MASQUE mode verifies multi-socket primaryCreds striping (zero extra /reg calls) and live exit/UDP.
	masqueAwg := strings.Replace(cfg.AwgParams, "Transport=auto", "Transport=masque", 1)
	if !strings.Contains(masqueAwg, "Transport=masque") {
		masqueAwg += ";Transport=masque"
	}
	mPort, err := StartTunnelAdvanced(
		cfg.PrivateKey, "", cfg.ClientIP, cfg.DNS, cfg.PeerPublicKey,
		cfg.Endpoint, cfg.KeepAlive, cfg.MTU, masqueAwg, true,
	)
	if err != nil {
		t.Fatalf("StartTunnelAdvanced(MASQUE): %v", err)
	}
	var mStats string
	var parsedMasque detailedTunnelStats
	mDeadline := time.Now().Add(14 * time.Second)
	for time.Now().Before(mDeadline) {
		time.Sleep(400 * time.Millisecond)
		mStats = GetDetailedStatsJSON()
		_ = json.Unmarshal([]byte(mStats), &parsedMasque)
		if parsedMasque.ActiveChannels >= 2 {
			break
		}
	}
	t.Logf("Live MASQUE Stats JSON (port=%d): %s", mPort, mStats)
	if !strings.HasPrefix(parsedMasque.ActiveTransport, "masque") {
		StopTunnel()
		t.Fatalf("expected activeTransport masque-*, got %q (stats=%s)", parsedMasque.ActiveTransport, mStats)
	}
	if parsedMasque.ActiveChannels < 2 {
		StopTunnel()
		t.Fatalf("expected MASQUE activeChannels >= 2, got %d (stats=%s)", parsedMasque.ActiveChannels, mStats)
	}
	mVerify := VerifyRouteAndCallsJSON(mPort, "", "")
	t.Logf("Live MASQUE VerifyRouteAndCallsJSON: %s", mVerify)
	StopTunnel()
	if !strings.Contains(mVerify, `"exitIp"`) || strings.Contains(mVerify, `"exitIp":""`) || !strings.Contains(mVerify, `"udpOk":true`) {
		t.Fatalf("expected valid MASQUE live exitIp & udpOk=true, got: %s", mVerify)
	}

	// b) Smart Auto mode verifies healthy arbiter selection (WARP or MASQUE) without requiring aux /reg bursts.
	port, err := StartTunnelAdvanced(
		cfg.PrivateKey, "", cfg.ClientIP, cfg.DNS, cfg.PeerPublicKey,
		cfg.Endpoint, cfg.KeepAlive, cfg.MTU, cfg.AwgParams, true,
	)
	if err != nil {
		t.Fatalf("StartTunnelAdvanced(Smart Auto): %v", err)
	}
	defer StopTunnel()

	time.Sleep(1500 * time.Millisecond)
	stats := GetDetailedStatsJSON()
	var parsedStats detailedTunnelStats
	_ = json.Unmarshal([]byte(stats), &parsedStats)
	t.Logf("Live Smart Auto Stats JSON (port=%d): %s", port, stats)
	if !parsedStats.Running || parsedStats.ActiveChannels < 1 {
		t.Fatalf("expected running Smart Auto with activeChannels >= 1, got: %s", stats)
	}

	verify := VerifyRouteAndCallsJSON(port, "", "")
	t.Logf("Live Smart Auto VerifyRouteAndCallsJSON: %s", verify)
	if !strings.Contains(verify, `"exitIp"`) || strings.Contains(verify, `"exitIp":""`) {
		t.Fatalf("expected valid live exitIp, got: %s", verify)
	}
	if !strings.Contains(verify, `"udpOk":true`) {
		t.Fatalf("expected udpOk:true in verify response, got: %s", verify)
	}
}

func TestPreferMasqueOverWarpArbiter(t *testing.T) {
	if preferMasqueOverWarp(tunnelQualityScore{reachable: 0, avgRttMs: 0}, tunnelQualityScore{reachable: 3, avgRttMs: 44}, 30, 40) {
		t.Fatal("expected WARP win when MASQUE has 0 reachable DCs")
	}
	if !preferMasqueOverWarp(tunnelQualityScore{reachable: 3, avgRttMs: 48}, tunnelQualityScore{reachable: 0, avgRttMs: 0}, 60, 40) {
		t.Fatal("expected MASQUE win when WARP has 0 reachable DCs")
	}
	if !preferMasqueOverWarp(tunnelQualityScore{reachable: 3, avgRttMs: 38}, tunnelQualityScore{reachable: 3, avgRttMs: 44}, 40, 44) {
		t.Fatal("expected MASQUE win when MASQUE has strictly lower RTT")
	}
	if preferMasqueOverWarp(tunnelQualityScore{reachable: 3, avgRttMs: 52}, tunnelQualityScore{reachable: 3, avgRttMs: 44}, 30, 44) {
		t.Fatal("expected WARP win when WARP has lower latency")
	}
	if !preferMasqueOverWarp(tunnelQualityScore{reachable: 3, avgRttMs: 120, dataOk: true}, tunnelQualityScore{reachable: 2, avgRttMs: 55, dataOk: false}, 90, 45) {
		t.Fatal("expected data-verified MASQUE to beat SYN-ACK-only blackholed WARP")
	}
}

func TestPreferMasqueOverWarpLatencyVsPartialReachability(t *testing.T) {
	if preferMasqueOverWarp(tunnelQualityScore{reachable: 3, avgRttMs: 165}, tunnelQualityScore{reachable: 2, avgRttMs: 55}, 90, 45) {
		t.Fatal("expected healthy low-ping WARP (2/3 @ 55ms) to beat high-ping MASQUE (3/3 @ 165ms)")
	}
	if !preferMasqueOverWarp(tunnelQualityScore{reachable: 3, avgRttMs: 140}, tunnelQualityScore{reachable: 1, avgRttMs: 55}, 90, 45) {
		t.Fatal("expected healthy MASQUE (3/3) to beat mostly unreachable WARP (1/3)")
	}
	if !preferMasqueOverWarp(tunnelQualityScore{reachable: 2, avgRttMs: 48}, tunnelQualityScore{reachable: 3, avgRttMs: 110}, 40, 80) {
		t.Fatal("expected healthy low-ping MASQUE (2/3 @ 48ms) to beat slower WARP (3/3 @ 110ms)")
	}
}

func TestBackgroundPowerModeParksIdleStripedWorkersPreservingBytes(t *testing.T) {
	SetDesktopMode(false)
	defer SetBackgroundPowerMode(false)

	m0 := &masqueSession{}
	m1 := &masqueSession{}
	m1.rxBytes.Store(12345)
	m1.txBytes.Store(6789)
	w0 := &stripedWorker{tnet: &fastNet{}, masque: m0}
	w1 := &stripedWorker{tnet: &fastNet{}, masque: m1}

	mu.Lock()
	prevRunning := running
	prevMasque := activeMasque
	prevWorkers := activeWorkers
	prevBaseRx := baseRxBytes
	prevBaseTx := baseTxBytes
	running = true
	activeMasque = m0
	activeWorkers = []*stripedWorker{w0, w1}
	baseRxBytes = 0
	baseTxBytes = 0
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeMasque = prevMasque
		activeWorkers = prevWorkers
		baseRxBytes = prevBaseRx
		baseTxBytes = prevBaseTx
		mu.Unlock()
		m0.close()
		m1.close()
	}()

	SetBackgroundPowerMode(true)
	if !IsBackgroundPowerMode() {
		t.Fatal("expected IsBackgroundPowerMode true on mobile mode")
	}
	parkAuxiliaryStripedWorkers()

	mu.Lock()
	remWorkers := len(activeWorkers)
	rxFolded := baseRxBytes
	txFolded := baseTxBytes
	mu.Unlock()

	if remWorkers != 1 {
		t.Fatalf("expected 1 primary worker kept after park, got %d", remWorkers)
	}
	if rxFolded != 12345 || txFolded != 6789 {
		t.Fatalf("expected parked worker counters folded into base (12345/6789), got %d/%d", rxFolded, txFolded)
	}
	if !m1.closed.Load() {
		t.Fatal("expected parked auxiliary masqueSession closed")
	}
	if m0.closed.Load() {
		t.Fatal("expected primary masqueSession kept open")
	}
}

func TestCloudflareRegPacingAndMasqueFallbackConfig(t *testing.T) {
	// Verify minimum spacing between /reg calls prevents instant 429 bursts.
	t0 := time.Now()
	if err := waitCfRegPace(context.Background()); err != nil {
		t.Fatalf("first waitCfRegPace failed: %v", err)
	}
	if err := waitCfRegPace(context.Background()); err != nil {
		t.Fatalf("second waitCfRegPace failed: %v", err)
	}
	if elapsed := time.Since(t0); elapsed < cfRegMinSpacing-25*time.Millisecond {
		t.Fatalf("expected pacing >= ~%v, got %v", cfRegMinSpacing, elapsed)
	}

	// Verify MASQUE-only fallback builds a valid WireGuard/MASQUE profile when WireGuard /reg returns 429.
	cfg, err := buildMasqueOnlyWarpConfig(masqueCredentials{
		PrivKeyB64: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		PeerPubB64: "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=",
		ClientIP:   "172.16.0.5/32",
	})
	if err != nil {
		t.Fatalf("buildMasqueOnlyWarpConfig failed: %v", err)
	}
	if !cfg.IsWarp || cfg.TransportMode != "masque" || !strings.Contains(cfg.AwgParams, "Transport=masque") {
		t.Fatalf("unexpected MASQUE fallback config: %+v", cfg)
	}
	if _, err := normalizeHexKey(cfg.PrivateKey); err != nil {
		t.Fatalf("expected valid Curve25519 placeholder key, got err=%v", err)
	}
}

func TestDistinctAuxMasqueCredsNeverDuplicatesPrimary(t *testing.T) {
	primary := masqueCredentials{PrivKeyB64: "KEY_PRIMARY", PeerPubB64: "PEER", ClientIP: "172.16.0.2/32"}
	pool := []masqueCredentials{
		primary,
		{PrivKeyB64: " KEY_PRIMARY ", PeerPubB64: "PEER", ClientIP: "172.16.0.2/32"},
		{PrivKeyB64: "", PeerPubB64: "PEER", ClientIP: "172.16.0.3/32"},
		{PrivKeyB64: "KEY_AUX_1", PeerPubB64: "", ClientIP: "172.16.0.4/32"},
		{PrivKeyB64: "KEY_AUX_1", PeerPubB64: "PEER", ClientIP: "172.16.0.5/32"},
		{PrivKeyB64: "KEY_AUX_1", PeerPubB64: "PEER", ClientIP: "172.16.0.5/32"},
		{PrivKeyB64: "KEY_AUX_2", PeerPubB64: "PEER", ClientIP: "172.16.0.6/32"},
	}

	got := distinctAuxMasqueCreds(primary, pool, 3)
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct aux creds, got %d: %+v", len(got), got)
	}
	if got[0].PrivKeyB64 != "KEY_AUX_1" || got[1].PrivKeyB64 != "KEY_AUX_2" {
		t.Fatalf("unexpected aux creds order/content: %+v", got)
	}
	if empty := distinctAuxMasqueCreds(primary, pool, 0); len(empty) != 0 {
		t.Fatalf("expected nil/empty for maxAux=0, got %+v", empty)
	}
}

func TestSetExternalSpeedConflictLockParksAndRestores(t *testing.T) {
	SetDesktopMode(false)
	defer SetExternalSpeedConflictLock(false)
	defer SetBackgroundPowerMode(false)

	m0 := &masqueSession{}
	m1 := &masqueSession{}
	m1.rxBytes.Store(4200)
	m1.txBytes.Store(800)
	w0 := &stripedWorker{tnet: &fastNet{}, masque: m0, role: "primary"}
	w1 := &stripedWorker{tnet: &fastNet{}, masque: m1, role: "aux-1"}

	mu.Lock()
	prevRunning := running
	prevMasque := activeMasque
	prevWorkers := activeWorkers
	prevTarget := activeTargetChannels
	prevMode := activeStripingMode
	prevBaseRx := baseRxBytes
	prevBaseTx := baseTxBytes
	running = true
	activeMasque = m0
	activeWorkers = []*stripedWorker{w0, w1}
	activeTargetChannels = 4
	activeStripingMode = "auto"
	baseRxBytes = 0
	baseTxBytes = 0
	mu.Unlock()
	defer func() {
		SetExternalSpeedConflictLock(false)
		mu.Lock()
		running = prevRunning
		activeMasque = prevMasque
		activeWorkers = prevWorkers
		activeTargetChannels = prevTarget
		activeStripingMode = prevMode
		baseRxBytes = prevBaseRx
		baseTxBytes = prevBaseTx
		mu.Unlock()
		m0.close()
		m1.close()
	}()

	SetExternalSpeedConflictLock(true)
	if !IsExternalSpeedConflictLocked() {
		t.Fatal("expected IsExternalSpeedConflictLocked true")
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	var remWorkers int
	var rxFolded, txFolded uint64
	for {
		mu.Lock()
		remWorkers = len(activeWorkers)
		rxFolded = baseRxBytes
		txFolded = baseTxBytes
		mu.Unlock()
		if remWorkers == 1 && m1.closed.Load() {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if remWorkers != 1 {
		t.Fatalf("expected conflict lock to park aux worker leaving 1, got %d", remWorkers)
	}
	if rxFolded != 4200 || txFolded != 800 {
		t.Fatalf("expected parked bytes folded (4200/800), got %d/%d", rxFolded, txFolded)
	}
	if !m1.closed.Load() {
		t.Fatal("expected aux worker closed under conflict lock")
	}
}

func TestSocks5EofDoesNotTriggerAuthRejectCounter(t *testing.T) {
	SetSocksAuth("", "")
	ResetSocksAuthRejectCount()
	defer func() {
		SetSocksAuth("", "")
		ResetSocksAuthRejectCount()
	}()
	SetSocksAuth("wg", "secret-pass")

	cConn, sConn := net.Pipe()
	done := make(chan bool, 1)
	go func() {
		defer sConn.Close()
		_, _, _, _, ok := readSocks5HandshakeAndReqWithLabel(sConn)
		done <- ok
	}()

	if _, err := cConn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	meth := make([]byte, 2)
	if _, err := io.ReadFull(cConn, meth); err != nil || meth[1] != 0x02 {
		t.Fatalf("read method = %v err=%v", meth, err)
	}
	// Close right before sending RFC1929 subnegotiation -> simulates premature client EOF.
	_ = cConn.Close()
	if ok := <-done; ok {
		t.Fatal("expected handshake failure on premature EOF")
	}
	if rej := GetSocksAuthRejectCount(); rej != 0 {
		t.Fatalf("expected 0 auth rejects on premature EOF, got %d", rej)
	}
	if eof := socksEofAborts.Load(); eof != 1 {
		t.Fatalf("expected socksEofAborts=1, got %d", eof)
	}
}

func TestBuildEngineDiagnosticsBundleContainsWorkersAndArbiter(t *testing.T) {
	m0 := &masqueSession{}
	m0.connected.Store(true)
	m0.rxBytes.Store(1024)
	w0 := &stripedWorker{
		tnet:     &fastNet{},
		tun:      &fastNetTun{},
		masque:   m0,
		role:     "primary",
		endpoint: "162.159.198.2:443",
	}
	w0.tun.mtu.Store(1180)
	w0.inFlightTcp.Store(2)

	mu.Lock()
	prevRunning := running
	prevMasque := activeMasque
	prevWorkers := activeWorkers
	prevTarget := activeTargetChannels
	prevMode := activeStripingMode
	prevTrans := activeTransport
	prevEp := activeResolvedEp
	running = true
	activeMasque = m0
	activeWorkers = []*stripedWorker{w0}
	activeTargetChannels = 4
	activeStripingMode = "auto"
	activeTransport = "masque"
	activeResolvedEp = "162.159.198.2:443"
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeMasque = prevMasque
		activeWorkers = prevWorkers
		activeTargetChannels = prevTarget
		activeStripingMode = prevMode
		activeTransport = prevTrans
		activeResolvedEp = prevEp
		mu.Unlock()
		m0.close()
	}()

	prevArb := getArbiterDecisionSnapshot()
	recordArbiterDecision("auto", "masque", 46, 41, "lower_rtt")
	defer recordArbiterDecision(prevArb.Mode, prevArb.Chosen, prevArb.WarpRttMs, prevArb.MasqueRttMs, prevArb.Reason)
	lastVerifyMu.Lock()
	prevVerify := lastVerifySnapshot
	lastVerifySnapshot = &routeAndCallsReport{
		Ok:        true,
		ExitIP:    "104.28.1.2",
		Country:   "IQ",
		ExitRttMs: 42,
		UdpOk:     true,
		UdpRttMs:  40,
		DcLatencies: []dcProbeResult{
			{DC: "DC1", Addr: "149.154.175.53:443", Ok: true, RttMs: 45},
		},
	}
	lastVerifyMu.Unlock()
	defer func() {
		lastVerifyMu.Lock()
		lastVerifySnapshot = prevVerify
		lastVerifyMu.Unlock()
	}()

	raw := BuildEngineDiagnosticsBundleJSON()
	if strings.Contains(raw, "162.159.198.2") || strings.Contains(raw, "104.28.1.2") {
		t.Fatalf("expected endpoint/exit IP redacted from bundle JSON, got: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal bundle JSON failed: %v", err)
	}
	workers, ok := parsed["workers"].([]any)
	if !ok || len(workers) != 1 {
		t.Fatalf("expected 1 worker in bundle, got %#v", parsed["workers"])
	}
	arb, ok := parsed["arbiter"].(map[string]any)
	if !ok || arb["chosen"] != "masque" {
		t.Fatalf("expected arbiter chosen=masque in bundle, got %#v", parsed["arbiter"])
	}
	lv, ok := parsed["lastVerify"].(map[string]any)
	if !ok || lv["ok"] != true || lv["exitOk"] != true {
		t.Fatalf("expected lastVerify ok/exitOk in bundle, got %#v", parsed["lastVerify"])
	}
}

func TestMasqueNestedVpnClampsMtuAndRestores(t *testing.T) {
	SetHostLinkMTU(0, false)
	activeMasqueAtomic.Store(false)
	defer func() {
		activeMasqueAtomic.Store(false)
		SetHostLinkMTU(0, false)
	}()

	if got := effectiveMasqueInnerMTU(); got != masqueMaxInnerMTU {
		t.Fatalf("expected direct effectiveMasqueInnerMTU=%d, got %d", masqueMaxInnerMTU, got)
	}
	if got := clampStepDownMTU(minMTU); got != minMTU {
		t.Fatalf("expected direct non-masque clamp(1280)=1280, got %d", got)
	}

	SetHostLinkMTU(1280, true)
	if !isNestedOrLowMtuLink() {
		t.Fatal("expected isNestedOrLowMtuLink true when outerVpn=true")
	}
	if got := effectiveMasqueInnerMTU(); got != masqueNestedInnerMTU {
		t.Fatalf("expected nested effectiveMasqueInnerMTU=%d, got %d", masqueNestedInnerMTU, got)
	}
	if got := clampStepDownMTU(minMTU); got != nestedMinMTU {
		t.Fatalf("expected nested WARP clamp(1280)=%d (no 1280 clobber), got %d", nestedMinMTU, got)
	}

	activeMasqueAtomic.Store(true)
	if got := clampStepDownMTU(masqueMaxInnerMTU); got != masqueNestedInnerMTU {
		t.Fatalf("expected nested MASQUE clamp(%d)=%d, got %d", masqueMaxInnerMTU, masqueNestedInnerMTU, got)
	}

	SetHostLinkMTU(1500, false)
	if isNestedOrLowMtuLink() {
		t.Fatal("expected isNestedOrLowMtuLink false after restoring 1500/direct")
	}
	if got := effectiveMasqueInnerMTU(); got != masqueMaxInnerMTU {
		t.Fatalf("expected restored effectiveMasqueInnerMTU=%d, got %d", masqueMaxInnerMTU, got)
	}
	if got := clampStepDownMTU(minMTU); got != masqueMaxInnerMTU {
		t.Fatalf("expected direct MASQUE clamp(1280)=%d, got %d", masqueMaxInnerMTU, got)
	}
}

func TestMasqueCandidatePoolsClean(t *testing.T) {
	for _, ep := range masqueH2Candidates {
		if strings.HasPrefix(ep, "162.159.198.1:") || strings.HasPrefix(ep, "162.159.199.1:") {
			t.Fatalf("masqueH2Candidates must exclude CDN-cert .1 endpoints, found %s", ep)
		}
	}
	for _, ep := range masqueH3Candidates {
		if strings.HasSuffix(ep, ":500") || strings.HasSuffix(ep, ":1701") {
			t.Fatalf("masqueH3Candidates must exclude unresponsive port, found %s", ep)
		}
	}
}

func TestSelectTcpDialerForSocksSequentialRoundRobin(t *testing.T) {
	w0 := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.1")}}
	w1 := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.2")}}
	w2 := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.3")}}

	mu.Lock()
	prevRunning := running
	prevTnet := activeTnet
	prevWorkers := activeWorkers
	running = true
	activeTnet = w0.tnet
	activeWorkers = []*stripedWorker{w0, w1, w2}
	stripeCursor.Store(0)
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeTnet = prevTnet
		activeWorkers = prevWorkers
		stripeCursor.Store(0)
		mu.Unlock()
	}()

	expected := []*fastNet{w0.tnet, w1.tnet, w2.tnet, w0.tnet, w1.tnet, w2.tnet}
	for i, want := range expected {
		d, rel := selectTcpDialerForSocks(w0.tnet)
		if d != want {
			t.Fatalf("step %d: expected worker %p, got %p", i, want, d)
		}
		rel()
	}
}

func TestBufferedH2MasqueConnRoundTrip(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush()
		}
		buf := make([]byte, 0, 64*1024)
		tmp := make([]byte, 8192)
		for {
			nr, rErr := r.Body.Read(tmp)
			if nr > 0 {
				buf = append(buf, tmp[:nr]...)
				for len(buf) > 0 {
					cType, payload, consumed, ok, err := parseH2Capsule(buf)
					if err != nil {
						return
					}
					if !ok {
						break
					}
					if cType == 0 && len(payload) > 0 {
						out := make([]byte, 0, 8+len(payload))
						out = quicvarint.Append(out, 0)
						out = quicvarint.Append(out, uint64(len(payload)))
						out = append(out, payload...)
						_, _ = w.Write(out)
						if fl != nil {
							fl.Flush()
						}
					}
					buf = buf[consumed:]
				}
			}
			if rErr != nil {
				return
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.NextProtos = []string{"h2"}
	client := &http.Client{
		Transport: &http2.Transport{
			TLSClientConfig: tlsCfg,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialMasqueH2Buffered(ctx, client, srv.URL, http.Header{"cf-connect-proto": []string{"cf-connect-ip"}})
	if err != nil {
		t.Fatalf("dialMasqueH2Buffered: %v", err)
	}
	defer conn.Close()

	const count = 100
	const pktLen = 1120
	for seq := 0; seq < count; seq++ {
		raw := make([]byte, 1+pktLen)
		pkt := raw[1:]
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(pktLen))
		binary.BigEndian.PutUint16(pkt[4:6], uint16(seq+1))
		pkt[8] = 64
		pkt[9] = 6
		copy(pkt[12:16], []byte{172, 16, 0, 2})
		copy(pkt[16:20], []byte{149, 154, 167, 51})
		binary.BigEndian.PutUint16(pkt[10:12], rfc1071Checksum(pkt[:20]))
		if _, wErr := conn.WritePacketBuffer(raw, 1, pktLen); wErr != nil {
			t.Fatalf("WritePacketBuffer(%d): %v", seq, wErr)
		}
	}

	seen := make([]bool, count)
	for seq := 0; seq < count; seq++ {
		got, rErr := conn.ReadPacketZeroCopy()
		if rErr != nil {
			t.Fatalf("ReadPacketZeroCopy(%d): %v", seq, rErr)
		}
		if len(got) != pktLen {
			t.Fatalf("pkt %d len=%d want=%d", seq, len(got), pktLen)
		}
		if got[8] != 63 {
			t.Fatalf("pkt %d expected TTL decremented to 63, got %d", seq, got[8])
		}
		if sum := rfc1071Checksum(got[:20]); sum != 0 {
			t.Fatalf("pkt %d invalid IPv4 header checksum residual=%#x", seq, sum)
		}
		id := int(binary.BigEndian.Uint16(got[4:6])) - 1
		if id < 0 || id >= count || seen[id] {
			t.Fatalf("unexpected/duplicate packet id %d", id)
		}
		seen[id] = true
	}
}

func TestEffectiveMasqueSessionCapMTUNeverRaisesCompactSession(t *testing.T) {
	prevOuter := hostOuterVpn.Swap(false)
	prevLink := hostLinkMTU.Swap(0)
	defer func() {
		hostOuterVpn.Store(prevOuter)
		hostLinkMTU.Store(prevLink)
	}()

	compactSess := &masqueSession{dialedMtu: masqueNestedInnerMTU}
	if got := effectiveMasqueSessionCapMTU(compactSess); got != masqueNestedInnerMTU {
		t.Fatalf("expected compact session cap %d, got %d", masqueNestedInnerMTU, got)
	}

	normalSess := &masqueSession{dialedMtu: masqueMaxInnerMTU}
	if got := effectiveMasqueSessionCapMTU(normalSess); got != masqueMaxInnerMTU {
		t.Fatalf("expected normal session cap %d, got %d", masqueMaxInnerMTU, got)
	}

	normalSess.dgramClamped.Store(true)
	if got := effectiveMasqueSessionCapMTU(normalSess); got != masqueNestedInnerMTU {
		t.Fatalf("expected dgramClamped session cap %d, got %d", masqueNestedInnerMTU, got)
	}

	unclampedNormal := &masqueSession{dialedMtu: masqueMaxInnerMTU}
	hostOuterVpn.Store(true)
	hostLinkMTU.Store(1280)
	if got := effectiveMasqueSessionCapMTU(unclampedNormal); got != masqueNestedInnerMTU {
		t.Fatalf("expected nested VPN cap %d, got %d", masqueNestedInnerMTU, got)
	}
}

func TestEffectiveMasqueSessionCapMTUForH2(t *testing.T) {
	prevOuter := hostOuterVpn.Swap(false)
	prevLink := hostLinkMTU.Swap(0)
	defer func() {
		hostOuterVpn.Store(prevOuter)
		hostLinkMTU.Store(prevLink)
	}()

	h2Sess := &masqueSession{useH2: true, dialedMtu: masqueNestedInnerMTU}
	if got := effectiveMasqueSessionCapMTU(h2Sess); got != masqueH2InnerMTU {
		t.Fatalf("expected H2 session cap %d, got %d", masqueH2InnerMTU, got)
	}

	hostOuterVpn.Store(true)
	hostLinkMTU.Store(1280)
	if got := effectiveMasqueSessionCapMTU(h2Sess); got != masqueH2InnerMTU {
		t.Fatalf("expected H2 session cap %d even when nested, got %d", masqueH2InnerMTU, got)
	}
}

func TestBuildMasqueH2EndpointList(t *testing.T) {
	masqueLastGoodEpMu.Lock()
	prevH2Good := masqueLastGoodH2Ep
	masqueLastGoodH2Ep = ""
	masqueLastGoodEpMu.Unlock()
	defer func() {
		masqueLastGoodEpMu.Lock()
		masqueLastGoodH2Ep = prevH2Good
		masqueLastGoodEpMu.Unlock()
	}()

	eps := buildMasqueH2EndpointList(masqueCredentials{EndpointV4: "162.159.198.2"})
	if len(eps) < 6 {
		t.Fatalf("expected expanded H2 endpoint list, got %v", eps)
	}
	if eps[0] != "162.159.198.2:443" || eps[1] != "162.159.198.2:8095" {
		t.Fatalf("expected EndpointV4 :443 then :8095 prioritized first, got %v", eps[:4])
	}
	seen := make(map[string]bool)
	for _, ep := range eps {
		if seen[ep] {
			t.Fatalf("duplicate H2 endpoint in list: %s", ep)
		}
		seen[ep] = true
	}

	cfg := AwgConfig{}
	applyAutoWarpQuicMimicry(&cfg, "engage.cloudflareclient.com:2408", "162.159.192.1:2408")
	if cfg.Jc != 0 || cfg.I1 != "" {
		t.Fatalf("expected stock Cloudflare WARP without forced AWG mimicry, got %+v", cfg)
	}
	nonCf := AwgConfig{Jc: 3, I1: "<b 0x1234>"}
	applyAutoWarpQuicMimicry(&nonCf, "1.2.3.4:51820", "1.2.3.4:51820")
	if nonCf.Jc != 3 || nonCf.I1 != "<b 0x1234>" {
		t.Fatalf("expected explicit user AWG mimicry untouched, got %+v", nonCf)
	}
}

func TestProxyBlackholeDoesNotTriggerDuringPureUploadWithAcks(t *testing.T) {
	if isProxyBlackholeStalled(65536, 0, 1400) {
		t.Fatalf("expected healthy pure upload with WireGuard ACKs (rxDelta=1400) NOT to be flagged as blackholed")
	}
	if isProxyBlackholeStalled(2048, 0, 0) {
		t.Fatalf("expected sub-threshold TX (2048B) not to trigger blackhole flag")
	}
	if !isProxyBlackholeStalled(8192, 0, 0) {
		t.Fatalf("expected >=4096 TX with zero proxy RX and zero IP RX to be flagged as blackholed")
	}
	if !isProxyBlackholeStalled(8192, 0, 128) {
		t.Fatalf("expected >=4096 TX with <=256B IP RX and zero proxy RX to be flagged as blackholed")
	}
}

func TestMasquePerCredentialTlsCacheAndMtu1180AndH3Waves(t *testing.T) {
	if masqueMaxInnerMTU != 1180 {
		t.Fatalf("expected masqueMaxInnerMTU == 1180, got %d", masqueMaxInnerMTU)
	}
	cA1 := getMasqueTlsSessionCache("KEY_A", false)
	cA2 := getMasqueTlsSessionCache(" KEY_A ", false)
	cAH2 := getMasqueTlsSessionCache("KEY_A", true)
	cB := getMasqueTlsSessionCache("KEY_B", false)
	if cA1 == nil || cB == nil || cAH2 == nil || cA1 != cA2 || cA1 == cB || cA1 == cAH2 {
		t.Fatalf("expected per-credential and per-protocol isolated TLS session caches")
	}

	h3 := buildMasqueH3EndpointList(masqueCredentials{EndpointV4: "162.159.198.1"})
	if len(h3) < 8 {
		t.Fatalf("expected full H3 candidate list, got %v", h3)
	}
	for i := 0; i < 4; i++ {
		if strings.HasPrefix(h3[i], "162.159.198.1:") || strings.HasPrefix(h3[i], "162.159.199.1:") {
			t.Fatalf("expected Wave 1 (%v) to exclude .1 CDN-cert IPs, got %s", h3[:4], h3[i])
		}
	}
}

func TestH2CapsulePipeBlockingBackpressure(t *testing.T) {
	p := newH2CapsulePipeReader()
	defer p.Close()

	// Fill capacity cleanly without blocking.
	for i := 0; i < h2CapsuleDataCap; i++ {
		if err := p.Enqueue(h2CapsuleFrame{data: []byte{byte(i)}}); err != nil {
			t.Fatalf("Enqueue(%d) unexpected err: %v", i, err)
		}
	}

	// Next Enqueue must block until Read consumes one frame (zero packet drop).
	enqDone := make(chan error, 1)
	go func() {
		enqDone <- p.Enqueue(h2CapsuleFrame{data: []byte{0xAA}})
	}()
	select {
	case err := <-enqDone:
		t.Fatalf("expected Enqueue past capacity to apply blocking backpressure, returned early: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	buf := make([]byte, 1024)
	if n, err := p.Read(buf); err != nil || n == 0 {
		t.Fatalf("Read failed: n=%d err=%v", n, err)
	}
	select {
	case err := <-enqDone:
		if err != nil {
			t.Fatalf("expected Enqueue to succeed after Read relieved backpressure, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Enqueue did not unblock after Read")
	}

	_ = p.Close()
	if err := p.Enqueue(h2CapsuleFrame{data: []byte{0xBB}}); err != net.ErrClosed {
		t.Fatalf("expected net.ErrClosed after Close, got %v", err)
	}
}

func TestCreateFastNetTUNForMasqueH2Profile(t *testing.T) {
	dev, _, err := createFastNetTUNForTransport(
		[]netip.Addr{netip.MustParseAddr("172.16.0.2")},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		masqueH2InnerMTU,
		"masque-h2",
	)
	if err != nil {
		t.Fatalf("createFastNetTUNForTransport failed: %v", err)
	}
	defer dev.Close()
	ft := dev.(*fastNetTun)
	if cap(ft.incomingPacket) != 512 {
		t.Fatalf("expected masque-h2 incomingPacket cap 512, got %d", cap(ft.incomingPacket))
	}
}

func TestWarmEndpointPoolAndYieldFlag(t *testing.T) {
	yieldedExternal.Store(true)
	if !WasTunnelYieldedExternally() {
		t.Fatal("expected WasTunnelYieldedExternally true when flagged")
	}
	StopTunnel()
	if WasTunnelYieldedExternally() {
		t.Fatal("expected StopTunnel to reset yieldedExternal flag")
	}

	warmEndpointMu.Lock()
	clear(warmEndpointPool)
	warmEndpointMu.Unlock()

	// Empty warm pool keeps preferred :2408 endpoint at index 0 (no :2408 demotion).
	rankedCold := getRankedWarpCandidates("162.159.193.99:2408")
	if len(rankedCold) < 2 || rankedCold[0] != "162.159.193.99:2408" {
		t.Fatalf("expected configured :2408 endpoint at index 0 in cold ranking, got %v", rankedCold[:min(4, len(rankedCold))])
	}
	if warpCleanIpCandidates[0] != "162.159.192.1:2408" {
		t.Fatalf("expected 162.159.192.1:2408 first in warpCleanIpCandidates, got %q", warpCleanIpCandidates[0])
	}

	prioritized := prioritizePortEndpoints([]string{"1.1.1.1:4500", "2.2.2.2:2408", "3.3.3.3:500", "4.4.4.4:2408"}, "162.159.192.1:2408")
	if prioritized[0] != "2.2.2.2:2408" || prioritized[1] != "4.4.4.4:2408" {
		t.Fatalf("expected winning port :2408 prioritized first, got %v", prioritized)
	}

	recordWarmEndpointWin("162.159.192.110:4500", 42)
	raw := ExportWarmEndpointPoolJSON()
	warmEndpointMu.Lock()
	clear(warmEndpointPool)
	warmEndpointMu.Unlock()
	ImportWarmEndpointPoolJSON(raw)
	ranked := getRankedWarpCandidates("162.159.192.1:2408")
	if len(ranked) == 0 || ranked[0] != "162.159.192.110:4500" {
		t.Fatalf("expected imported warm endpoint first, got %v", ranked)
	}
}

func TestMasqueTlsCurvePreferencesCurveP256AndEndpointIsolation(t *testing.T) {
	privDER, pubPKIX, err := generateMasqueEcKeypair()
	if err != nil {
		t.Fatalf("generateMasqueEcKeypair failed: %v", err)
	}
	creds := masqueCredentials{
		PrivKeyB64: base64.StdEncoding.EncodeToString(privDER),
		PeerPubB64: base64.StdEncoding.EncodeToString(pubPKIX),
	}
	tlsCfg, err := prepareMasqueTlsConfigForEndpoint(creds, []string{"h3"}, "162.159.198.2:443")
	if err != nil {
		t.Fatalf("prepareMasqueTlsConfigForEndpoint failed: %v", err)
	}
	if len(tlsCfg.CurvePreferences) != 1 || tlsCfg.CurvePreferences[0] != tls.CurveP256 {
		t.Fatalf("expected CurvePreferences == [CurveP256], got %v", tlsCfg.CurvePreferences)
	}
	c1 := getMasqueTlsSessionCacheForEndpoint(creds.PrivKeyB64, false, "162.159.198.2:443")
	c2 := getMasqueTlsSessionCacheForEndpoint(creds.PrivKeyB64, false, "162.159.199.2:443")
	if c1 == nil || c2 == nil || c1 == c2 {
		t.Fatalf("expected distinct TLS session caches per endpoint")
	}
}

func makeFakeIPv4Packet(proto byte) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	pkt[9] = proto
	return pkt
}

func TestFastNetTunPriorityQueueDequeuesUdpAheadOfTcp(t *testing.T) {
	dev, _, err := createFastNetTUNForTransport(
		[]netip.Addr{netip.MustParseAddr("172.16.0.2")},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		masqueMaxInnerMTU,
		"masque-h3",
	)
	if err != nil {
		t.Fatalf("createFastNetTUNForTransport failed: %v", err)
	}
	defer dev.Close()
	ft := dev.(*fastNetTun)
	if cap(ft.priorityPacket) != 128 {
		t.Fatalf("expected priorityPacket cap 128, got %d", cap(ft.priorityPacket))
	}
	if !isPriorityIpPacketBytes(makeFakeIPv4Packet(17)) || !isPriorityIpPacketBytes(makeFakeIPv4Packet(1)) {
		t.Fatal("expected UDP (17) and ICMP (1) classified as priority")
	}
	if isPriorityIpPacketBytes(makeFakeIPv4Packet(6)) {
		t.Fatal("expected TCP (6) NOT classified as priority")
	}
}

func TestH2CapsulePipeReaderPriorityChannel(t *testing.T) {
	p := newH2CapsulePipeReader()
	defer p.Close()

	// Fill standard TCP frames first, then push one priority frame.
	if err := p.Enqueue(h2CapsuleFrame{data: []byte{0xAA, 0x01}, prio: false}); err != nil {
		t.Fatalf("Enqueue normal 1: %v", err)
	}
	if err := p.Enqueue(h2CapsuleFrame{data: []byte{0xAA, 0x02}, prio: false}); err != nil {
		t.Fatalf("Enqueue normal 2: %v", err)
	}
	if err := p.Enqueue(h2CapsuleFrame{data: []byte{0xBB, 0x99}, prio: true}); err != nil {
		t.Fatalf("Enqueue priority: %v", err)
	}

	buf := make([]byte, 2)
	n, err := p.Read(buf)
	if err != nil || n != 2 || buf[0] != 0xBB || buf[1] != 0x99 {
		t.Fatalf("expected priority frame dequeued before TCP backlog, got n=%d buf=%x err=%v", n, buf[:n], err)
	}
}

func TestCompareProtocolScoresUnbiasedZeroOffsetAndMultiMetric(t *testing.T) {
	// 1. Symmetric equality/mirror test: identical scores swap winner cleanly with zero protocol bias.
	fast := tunnelQualityScore{exitOk: true, exitRttMs: 55, dcReachable: 4, dcMedianRttMs: 65, udpOk: true, udpRttMs: 60}
	slowUdp := tunnelQualityScore{exitOk: true, exitRttMs: 35, dcReachable: 4, dcMedianRttMs: 120, udpOk: true, udpRttMs: 1814}
	if preferMasqueOverWarp(slowUdp, fast, 30, 50) {
		t.Fatal("expected slow-UDP MASQUE (1814ms) to lose decisively to healthy WARP (60ms)")
	}
	if !preferMasqueOverWarp(fast, slowUdp, 50, 30) {
		t.Fatal("expected healthy MASQUE to beat slow-UDP WARP symmetrically (zero bias)")
	}

	// 2. Fast on-net 1.1.1.1 cannot mask slow Telegram DCs.
	masqueMasked := tunnelQualityScore{exitOk: true, exitRttMs: 18, dcReachable: 4, dcMedianRttMs: 240, udpOk: true, udpRttMs: 180}
	warpHealthy := tunnelQualityScore{exitOk: true, exitRttMs: 48, dcReachable: 4, dcMedianRttMs: 60, udpOk: true, udpRttMs: 52}
	if preferMasqueOverWarp(masqueMasked, warpHealthy, 25, 45) {
		t.Fatal("expected on-net 1.1.1.1 RTT (18ms) not to mask slow Telegram DCs (240ms vs 60ms)")
	}

	// 3. Tier-3 (with UDP Calls ready) beats Tier-2 (UDP failed) even with faster TCP.
	tier2Tcp := tunnelQualityScore{exitOk: true, exitRttMs: 20, dcReachable: 4, dcMedianRttMs: 40, udpOk: false}
	tier3All := tunnelQualityScore{exitOk: true, exitRttMs: 55, dcReachable: 4, dcMedianRttMs: 75, udpOk: true, udpRttMs: 68}
	if preferMasqueOverWarp(tier2Tcp, tier3All, 20, 60) {
		t.Fatal("expected Tier-3 protocol with healthy UDP Calls to beat Tier-2 without UDP")
	}

	// 4. Tie-break within 10ms composite uses dcReachable then single-dial handshake RTT.
	mTie := tunnelQualityScore{exitOk: true, exitRttMs: 50, dcReachable: 4, dcMedianRttMs: 62, udpOk: true, udpRttMs: 60}
	wTie := tunnelQualityScore{exitOk: true, exitRttMs: 50, dcReachable: 4, dcMedianRttMs: 64, udpOk: true, udpRttMs: 60}
	if preferMasqueOverWarp(mTie, wTie, 90, 42) {
		t.Fatal("expected like-for-like handshake tie-break to favor lower handshake RTT (42ms < 90ms)")
	}
}

func TestShouldSwitchTransportHysteresisAndFlip(t *testing.T) {
	inc := tunnelQualityScore{exitOk: true, exitRttMs: 55, dcReachable: 4, dcMedianRttMs: 80, udpOk: true, udpRttMs: 75}
	minorBetter := tunnelQualityScore{exitOk: true, exitRttMs: 50, dcReachable: 4, dcMedianRttMs: 68, udpOk: true, udpRttMs: 65}
	if shouldSwitchTransport(inc, minorBetter) {
		t.Fatal("expected minor 10-15ms difference NOT to cause transport flap")
	}
	majorWin := tunnelQualityScore{exitOk: true, exitRttMs: 30, dcReachable: 4, dcMedianRttMs: 36, udpOk: true, udpRttMs: 35}
	if !shouldSwitchTransport(inc, majorWin) {
		t.Fatal("expected >=35ms and >=25% improvement to trigger clean switch")
	}
}

func TestMasqueStickyEndpointEvictionAndNetSigIsolation(t *testing.T) {
	SetHostNetworkSignature("net-A")
	defer SetHostNetworkSignature("")
	clearLastGoodMasqueEndpoint(false, "")
	recordLastGoodMasqueEndpoint(false, "162.159.198.2:443")
	if got := getLastGoodMasqueEndpoint(false); got != "162.159.198.2:443" {
		t.Fatalf("expected 162.159.198.2:443 on net-A, got %q", got)
	}
	SetHostNetworkSignature("net-B")
	if got := getLastGoodMasqueEndpoint(false); got != "" {
		t.Fatalf("expected empty sticky endpoint after roaming to net-B, got %q", got)
	}
	SetHostNetworkSignature("net-A")
	clearLastGoodMasqueEndpoint(false, "162.159.198.2:443")
	if got := getLastGoodMasqueEndpoint(false); got != "" {
		t.Fatalf("expected sticky endpoint evicted after DIAL_FAIL, got %q", got)
	}

	invalidateArbiterCache()
	recordH3Cooldown("net-B")
	if !isH3CoolingDown("net-B") {
		t.Fatal("expected H3 cooldown tracked for net-B")
	}
	arbiterCacheMu.Lock()
	_, poisoned := arbiterCacheByLocal["net-B"]
	arbiterCacheMu.Unlock()
	if poisoned {
		t.Fatal("expected recordH3Cooldown NOT to poison arbiterCacheByLocal with masque-h2")
	}
	clearH3Cooldown("net-B")
}

func TestResolveEffectiveStripingHandlesAutoSingleMulti(t *testing.T) {
	if s, ch := resolveEffectiveStriping("auto", true, false); s != "auto" || ch != maxStripedConns {
		t.Fatalf("expected auto + cfSmart -> (auto,%d), got (%q,%d)", maxStripedConns, s, ch)
	}
	if s, ch := resolveEffectiveStriping("multi", true, false); s != "multi" || ch != maxStripedConns {
		t.Fatalf("expected multi + cfSmart -> (multi,%d), got (%q,%d)", maxStripedConns, s, ch)
	}
	if s, ch := resolveEffectiveStriping("single", true, false); s != "single" || ch != 1 {
		t.Fatalf("expected single -> (single,1), got (%q,%d)", s, ch)
	}
	if s, ch := resolveEffectiveStriping("auto", true, true); s != "auto" || ch != 1 {
		t.Fatalf("expected conflictLock to clamp auto to 1, got (%q,%d)", s, ch)
	}
	if s, ch := resolveEffectiveStriping("auto", false, false); s != "auto" || ch != 1 {
		t.Fatalf("expected non-Cloudflare profile to stay 1 channel, got (%q,%d)", s, ch)
	}
}

func TestTtfbTrackingConnStopBeforeWriteDoesNotStall(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	go func() {
		_, _ = io.Copy(io.Discard, server)
	}()

	w := &stripedWorker{role: "aux", endpoint: "162.159.198.2:443"}
	tc := &ttfbTrackingConn{Conn: client, worker: w}
	tc.stopTimer()
	if _, err := tc.Write([]byte("hello")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	_ = tc.Close()
	if tc.timer != nil {
		t.Fatal("expected timer not armed after stopTimer")
	}
	if w.ttfbStalls.Load() != 0 {
		t.Fatalf("expected 0 stalls, got %d", w.ttfbStalls.Load())
	}
}

func TestResolveEndpointFastFallbackRespectsCancelledCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t0 := time.Now()
	_, err := resolveEndpointFastFallback(ctx, "engage.cloudflareclient.com", 2408)
	if err == nil {
		t.Fatal("expected error for pre-cancelled context")
	}
	if time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("resolveEndpointFastFallback blocked too long on cancelled ctx: %v", time.Since(t0))
	}
}

func TestGenerateWarpConfigJSONForEpochCancelledReturnsQuickly(t *testing.T) {
	prevFloor := cancelledThroughEpoch.Load()
	prevNext := nextInternalEpoch.Load()
	defer func() {
		cancelledThroughEpoch.Store(prevFloor)
		nextInternalEpoch.Store(prevNext)
	}()

	ep := nextUnexpiredStartEpoch()
	CancelAndStopTunnel(ep)

	t0 := time.Now()
	_, err := GenerateWarpConfigJSONForEpoch(ep)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "cancelled") {
		t.Fatalf("expected tunnel cancelled error, got %v", err)
	}
	if time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("GenerateWarpConfigJSONForEpoch took too long on cancelled epoch: %v", time.Since(t0))
	}
}

func TestMasqueHotPathZeroAllocs(t *testing.T) {
	m := &masqueSession{useH2: false}
	dgramErr := errTestMasqueDatagramTooLarge
	otherErr := errTestMasqueOther

	hotAllocs := testing.AllocsPerRun(100, func() {
		recordMasqueHotEvent(m, masqueHotIcmpClamp, 1280)
		recordMasqueHotEvent(m, masqueHotPktClamp, 1300)
		recordMasqueHotEvent(m, masqueHotTxErr, 1180)
		recordMasqueHotEvent(m, masqueHotRxErr, 0)
		recordMasqueHotEvent(m, masqueHotTxAbort, 3)
	})
	if hotAllocs != 0 {
		t.Fatalf("expected 0 allocs/run for recordMasqueHotEvent, got %.2f", hotAllocs)
	}

	errCheckAllocs := testing.AllocsPerRun(100, func() {
		if !isMasqueDatagramSizeErr(dgramErr) {
			panic("expected datagram size err match")
		}
		if isMasqueDatagramSizeErr(otherErr) {
			panic("unexpected match on non-datagram err")
		}
	})
	if errCheckAllocs != 0 {
		t.Fatalf("expected 0 allocs/run for isMasqueDatagramSizeErr, got %.2f", errCheckAllocs)
	}
}

var (
	errTestMasqueDatagramTooLarge = &staticTestErr{"QUIC DATAGRAM frame TOO LARGE for path"}
	errTestMasqueOther            = &staticTestErr{"connection reset by peer"}
)

type staticTestErr struct{ msg string }

func (e *staticTestErr) Error() string { return e.msg }

func TestH2CapsulePipeReaderConcurrentCloseNoDoublePut(t *testing.T) {
	r := newH2CapsulePipeReader()
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			bp := h2CapsuleBufPool.Get().(*[]byte)
			*bp = append((*bp)[:0], byte(i), 0x42, 0x99)
			if err := r.Enqueue(h2CapsuleFrame{data: *bp, poolBuf: bp, prio: i%5 == 0}); err != nil {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 64)
		for {
			if _, err := r.Read(buf); err != nil {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		_ = r.Close()
		_ = r.Close()
	}()

	wg.Wait()
	// Verify post-close enqueue returns ErrClosed and drains cleanly without panic.
	bp := h2CapsuleBufPool.Get().(*[]byte)
	*bp = append((*bp)[:0], 0xAA)
	if err := r.Enqueue(h2CapsuleFrame{data: *bp, poolBuf: bp}); err == nil {
		t.Fatal("expected Enqueue after Close to return error")
	}
}

func TestMasqueSessionMetaRaceFree(t *testing.T) {
	m := &masqueSession{}
	var wg sync.WaitGroup
	wg.Add(4)
	for i := 0; i < 2; i++ {
		id := i
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				m.setLastScore(tunnelQualityScore{reachable: id + j, avgRttMs: int64(j + 1), dataOk: j%2 == 0})
				m.setDialedNetSig("sig-" + string(rune('a'+(j%26))))
			}
		}()
	}
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = m.getLastScore()
				_ = m.getDialedNetSig()
				_ = m.swapDialedNetSigIfChanged("sig-x")
			}
		}()
	}
	wg.Wait()
}

func TestMasqueH3DialFailureClosesQuicTransportNoGoroutineLeak(t *testing.T) {
	privDER, pubPKIX, err := generateMasqueEcKeypair()
	if err != nil {
		t.Fatalf("generateMasqueEcKeypair: %v", err)
	}
	creds := masqueCredentials{
		PrivKeyB64: base64.StdEncoding.EncodeToString(privDER),
		PeerPubB64: base64.StdEncoding.EncodeToString(pubPKIX),
	}
	// Bind and immediately close a local UDP port to force fast QUIC dial failure without leaking qtr.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	ep := pc.LocalAddr().String()
	_ = pc.Close()

	// Warm runtime baseline with one call.
	ctx0, cancel0 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = dialMasqueSession(ctx0, creds, ep, false, nil, nil, masqueMaxInnerMTU)
	cancel0()
	time.Sleep(150 * time.Millisecond)
	base := runtime.NumGoroutine()

	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		if sess, dErr := dialMasqueSession(ctx, creds, ep, false, nil, nil, masqueMaxInnerMTU); dErr == nil && sess != nil {
			sess.close()
		}
		cancel()
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	after := runtime.NumGoroutine()
	if after-base > 0 {
		t.Fatalf("MASQUE_H3 failed dials leaked goroutines: base=%d after=%d delta=%d", base, after, after-base)
	}
}

func TestAuxEvictionBacksOffAndWatchdogIntervalScales(t *testing.T) {
	StopTunnel()
	defer StopTunnel()

	// Backoff progression check.
	want := []time.Duration{10 * time.Second, 25 * time.Second, 60 * time.Second, 180 * time.Second, 300 * time.Second}
	for i, exp := range want {
		if got := auxRewarmBackoffDuration(int32(i)); got != exp {
			t.Fatalf("auxRewarmBackoffDuration(%d)=%v, want %v", i, got, exp)
		}
	}

	// Evicting a dead aux worker must bump auxRewarmFailures and stamp auxRewarmLastNano.
	mu.Lock()
	prevRunning, prevWorkers, prevTarget := running, activeWorkers, activeTargetChannels
	running = true
	activeTargetChannels = 2
	prim := &stripedWorker{role: "primary", tnet: &fastNet{}}
	deadAux := &stripedWorker{role: "aux", tnet: &fastNet{}, endpoint: "162.159.192.1:2408"}
	deadAux.dialFails.Store(2)
	activeWorkers = []*stripedWorker{prim, deadAux}
	mu.Unlock()
	auxRewarmFailures.Store(0)
	auxRewarmLastNano.Store(0)
	defer func() {
		mu.Lock()
		running, activeWorkers, activeTargetChannels = prevRunning, prevWorkers, prevTarget
		mu.Unlock()
		auxRewarmFailures.Store(0)
		auxRewarmLastNano.Store(0)
	}()

	maintainAuxiliaryStripedWorkers()
	if auxRewarmFailures.Load() < 1 {
		t.Fatalf("expected eviction to increment auxRewarmFailures, got %d", auxRewarmFailures.Load())
	}
	if auxRewarmLastNano.Load() <= 0 {
		t.Fatal("expected eviction to stamp auxRewarmLastNano")
	}

	// Watchdog interval scaling (Redmi 3s storm fix).
	prevBg := backgroundPowerMode.Load()
	backgroundPowerMode.Store(false)
	watchdogOffline.Store(false)
	watchdogConsecFails.Store(0)
	defer func() {
		backgroundPowerMode.Store(prevBg)
		watchdogOffline.Store(false)
		watchdogConsecFails.Store(0)
	}()
	if got := watchdogStepInterval(); got != 3*time.Second {
		t.Fatalf("healthy watchdogStepInterval=%v, want 3s", got)
	}
	watchdogConsecFails.Store(1)
	if got := watchdogStepInterval(); got != 6*time.Second {
		t.Fatalf("fail=1 watchdogStepInterval=%v, want 6s", got)
	}
	watchdogConsecFails.Store(4)
	if got := watchdogStepInterval(); got != 30*time.Second {
		t.Fatalf("fail=4 watchdogStepInterval=%v, want 30s", got)
	}
	watchdogConsecFails.Store(0)
	watchdogOffline.Store(true)
	if got := watchdogStepInterval(); got != 30*time.Second {
		t.Fatalf("offline watchdogStepInterval=%v, want 30s", got)
	}
}

func TestCreateFastNetTUNForDesktopMasqueH2QueueDepth2048(t *testing.T) {
	SetDesktopMode(true)
	defer SetDesktopMode(false)

	dev, _, err := createFastNetTUNForTransport(
		[]netip.Addr{netip.MustParseAddr("172.16.0.2")},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		masqueH2InnerMTU,
		"masque-h2",
	)
	if err != nil {
		t.Fatalf("createFastNetTUNForTransport failed: %v", err)
	}
	defer dev.Close()
	ft := dev.(*fastNetTun)
	if cap(ft.incomingPacket) != 2048 {
		t.Fatalf("expected desktop masque-h2 incomingPacket cap 2048, got %d", cap(ft.incomingPacket))
	}
}

func TestIdlePowerTuningAndDiagGcCpuFraction(t *testing.T) {
	if innerTcpKeepaliveIdle != 60*time.Second {
		t.Fatalf("innerTcpKeepaliveIdle=%v, want 60s", innerTcpKeepaliveIdle)
	}
	if innerTcpKeepaliveInterval != 15*time.Second {
		t.Fatalf("innerTcpKeepaliveInterval=%v, want 15s", innerTcpKeepaliveInterval)
	}
	raw := BuildEngineDiagnosticsBundleJSON()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("invalid diagnostics JSON: %v", err)
	}
	rt, ok := parsed["runtime"].(map[string]any)
	if !ok {
		t.Fatal("missing runtime section in diagnostics bundle")
	}
	gcFrac, ok := rt["gcCpuFraction"].(float64)
	if !ok || gcFrac < 0 {
		t.Fatalf("expected non-negative numeric runtime.gcCpuFraction, got %#v", rt["gcCpuFraction"])
	}
}

func TestSetHostNetworkSignatureResetsWatchdogBackoff(t *testing.T) {
	hostNetSigMu.RLock()
	origSig := hostNetSig
	hostNetSigMu.RUnlock()
	defer func() {
		SetHostNetworkSignature(origSig)
		watchdogOffline.Store(false)
		watchdogConsecFails.Store(0)
		auxRewarmFailures.Store(0)
		auxRewarmLastNano.Store(0)
	}()

	SetHostNetworkSignature("sig-initial")
	watchdogOffline.Store(true)
	watchdogConsecFails.Store(4)
	auxRewarmFailures.Store(5)
	auxRewarmLastNano.Store(monoNano())
	wakeCh := getBgPowerWakeCh()

	// Repeating the same signature must not spuriously reset or wake.
	SetHostNetworkSignature("sig-initial")
	if !watchdogOffline.Load() || watchdogConsecFails.Load() != 4 {
		t.Fatal("unchanged network signature must not reset watchdog backoff")
	}

	// Switching to a new non-empty network signature must clear backoff and signal wake.
	SetHostNetworkSignature("sig-cellular-handoff")
	if watchdogOffline.Load() {
		t.Fatal("expected SetHostNetworkSignature change to clear watchdogOffline")
	}
	if watchdogConsecFails.Load() != 0 {
		t.Fatalf("expected watchdogConsecFails=0, got %d", watchdogConsecFails.Load())
	}
	if auxRewarmFailures.Load() != 0 {
		t.Fatalf("expected auxRewarmFailures=0, got %d", auxRewarmFailures.Load())
	}
	if auxRewarmLastNano.Load() != 0 {
		t.Fatalf("expected auxRewarmLastNano=0, got %d", auxRewarmLastNano.Load())
	}
	select {
	case <-wakeCh:
	default:
		t.Fatal("expected SetHostNetworkSignature change to wake background watchdog")
	}
}

func TestSetHostLinkMTUOnlyClampsWithoutSpawningRebind(t *testing.T) {
	prevOuter := hostOuterVpn.Load()
	prevLink := hostLinkMTU.Load()
	prevSig := hostLinkApplySig.Load()
	prevRebind := lastOuterVpnRebindNano.Load()
	mu.Lock()
	prevRunning := running
	prevMtu := activeMtu
	mu.Unlock()
	prevMasque := activeMasqueAtomic.Load()
	defer func() {
		hostOuterVpn.Store(prevOuter)
		hostLinkMTU.Store(prevLink)
		hostLinkApplySig.Store(prevSig)
		lastOuterVpnRebindNano.Store(prevRebind)
		mu.Lock()
		running = prevRunning
		activeMtu = prevMtu
		mu.Unlock()
		activeMasqueAtomic.Store(prevMasque)
	}()

	hostOuterVpn.Store(false)
	hostLinkMTU.Store(1500)
	hostLinkApplySig.Store(0)
	lastOuterVpnRebindNano.Store(0)
	activeMasqueAtomic.Store(false)
	mu.Lock()
	running = true
	activeMtu = 1280
	mu.Unlock()

	SetHostLinkMTUOnly(1280, true)

	if !hostOuterVpn.Load() {
		t.Fatal("expected SetHostLinkMTUOnly to record outerVpn=true")
	}
	if hostLinkMTU.Load() != 1280 {
		t.Fatalf("expected hostLinkMTU=1280, got %d", hostLinkMTU.Load())
	}
	if lastOuterVpnRebindNano.Load() != 0 {
		t.Fatalf("SetHostLinkMTUOnly must not spawn async outer_vpn_toggle rebind, got rebindNano=%d", lastOuterVpnRebindNano.Load())
	}
}

func TestWatchdogForceRebindPreservesBackoffOnFailure(t *testing.T) {
	mu.Lock()
	prevRunning := running
	prevDev := activeDev
	prevMasque := activeMasque
	running = false
	activeDev = nil
	activeMasque = nil
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeDev = prevDev
		activeMasque = prevMasque
		mu.Unlock()
		watchdogOffline.Store(false)
		watchdogConsecFails.Store(0)
		auxRewarmFailures.Store(0)
		auxRewarmLastNano.Store(0)
	}()

	watchdogOffline.Store(true)
	watchdogConsecFails.Store(4)
	auxRewarmFailures.Store(5)
	lastTs := monoNano()
	auxRewarmLastNano.Store(lastTs)

	if forceRebindAndHandshakeInternal(false) {
		t.Fatal("expected forceRebindAndHandshakeInternal(false) to fail when tunnel is stopped")
	}
	if !watchdogOffline.Load() || watchdogConsecFails.Load() != 4 || auxRewarmFailures.Load() != 5 || auxRewarmLastNano.Load() != lastTs {
		t.Fatal("watchdog forceRebind failure must preserve backoff state")
	}
	if ForceRebindAndHandshake() {
		t.Fatal("expected ForceRebindAndHandshake() to fail when tunnel is stopped")
	}
	if !watchdogOffline.Load() || watchdogConsecFails.Load() != 4 {
		t.Fatal("ForceRebindAndHandshake() when tunnel is stopped must not reset backoff state")
	}
}
