package wgbridge

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

func TestParseValidatedEndpointAndResolveStrictRejectsHostnamesAndSinkholes(t *testing.T) {
	if _, _, err := parseValidatedEndpointAddrPort("engage.cloudflareclient.com:2408"); err == nil {
		t.Fatalf("expected hostname endpoint to be rejected by parseValidatedEndpointAddrPort")
	}
	if _, _, err := parseValidatedEndpointAddrPort("0.0.0.0:2408"); err == nil {
		t.Fatalf("expected unspecified IP 0.0.0.0 to be rejected")
	}
	if _, _, err := parseValidatedEndpointAddrPort("162.159.192.1:0"); err == nil {
		t.Fatalf("expected port 0 to be rejected")
	}
	if _, canon, err := parseValidatedEndpointAddrPort("162.159.192.1:2408"); err != nil || canon != "162.159.192.1:2408" {
		t.Fatalf("expected valid IPv4 literal canonicalized, got canon=%q err=%v", canon, err)
	}
	if _, canon, err := parseValidatedEndpointAddrPort("127.0.0.1:48729"); err != nil || canon != "127.0.0.1:48729" {
		t.Fatalf("expected loopback literal accepted for local test peers, got canon=%q err=%v", canon, err)
	}

	resolved, err := resolveEndpointStrict("engage.cloudflareclient.com:2408", false)
	if err != nil || !isIPLiteralEndpoint(resolved) {
		t.Fatalf("expected resolveEndpointStrict to always return IP literal or error, got resolved=%q err=%v", resolved, err)
	}
}

func TestApplyPeerUapiRejectsHostnameBeforeReplacePeers(t *testing.T) {
	clientPriv, _ := generateTestKeypairHex(t)
	srv := startLocalWgServer(t, "10.98.0.1", 1280, strings.Repeat("b", 64), "", "")
	defer srv.closeAll()

	dev, err := startWireGuardWorker(
		[]netip.Addr{netip.MustParseAddr("10.98.0.2")},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1280,
		AwgConfig{},
		clientPriv,
		srv.pubHex,
		"",
		fmt.Sprintf("127.0.0.1:%d", srv.udpPort),
		20,
	)
	if err != nil {
		t.Fatalf("startWireGuardWorker failed: %v", err)
	}
	defer dev.dev.Close()

	// Invalid hostname must fail BEFORE emitting replace_peers=true so existing peer survives intact.
	uapiErr := applyPeerUapi(dev.dev, peerHandshakeParams{
		pubHex:     srv.pubHex,
		resolvedEp: "engage.cloudflareclient.com:2408",
		keepAlive:  20,
	}, "", true)
	if uapiErr == nil || !strings.Contains(uapiErr.Error(), "endpoint validation failed") {
		t.Fatalf("expected applyPeerUapi to reject hostname pre-IpcSet, got err=%v", uapiErr)
	}

	ipcOut, gErr := dev.dev.IpcGet()
	if gErr != nil || !strings.Contains(ipcOut, "public_key="+srv.pubHex) {
		t.Fatalf("expected existing peer to remain intact after rejected UAPI, gErr=%v ipc=%q", gErr, ipcOut)
	}
}

func TestDnsLkgCacheExportImportRoundTripFiltersSinkholes(t *testing.T) {
	ClearDnsCache()
	defer ClearDnsCache()

	putCachedDoH("engage.cloudflareclient.com", "162.159.192.1")
	exported := ExportDnsLkgCacheJSON()
	if !strings.Contains(exported, "162.159.192.1") {
		t.Fatalf("expected ExportDnsLkgCacheJSON to contain cached IP, got %q", exported)
	}

	ClearDnsCache()
	ImportDnsLkgCacheJSON(`{"engage.cloudflareclient.com":"162.159.192.1","evil.example":"10.0.0.1","sinkhole.example":"0.0.0.0"}`)
	if ip, ok := getStaleCachedIP("engage.cloudflareclient.com"); !ok || ip != "162.159.192.1" {
		t.Fatalf("expected valid imported LKG IP, got ip=%q ok=%v", ip, ok)
	}
	if _, ok := getStaleCachedIP("evil.example"); ok {
		t.Fatalf("expected RFC1918 sinkhole IP to be filtered on ImportDnsLkgCacheJSON")
	}
	if _, ok := getStaleCachedIP("sinkhole.example"); ok {
		t.Fatalf("expected 0.0.0.0 sinkhole IP to be filtered on ImportDnsLkgCacheJSON")
	}
}

func TestAuthShieldGraceBackoffResetAndPeerEofCancel(t *testing.T) {
	resetAuthShield()
	defer resetAuthShield()

	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 51111}
	if d1 := recordAuthStrikeAndDelay(addr); d1 != 0 {
		t.Fatalf("expected strike 1 delay=0 (grace=2), got %v", d1)
	}
	if d2 := recordAuthStrikeAndDelay(addr); d2 != 0 {
		t.Fatalf("expected strike 2 delay=0 (grace=2), got %v", d2)
	}
	if d3 := recordAuthStrikeAndDelay(addr); d3 != 150*time.Millisecond {
		t.Fatalf("expected strike 3 delay=150ms, got %v", d3)
	}
	if !isAuthStormActive() {
		t.Fatalf("expected auth storm active flag after exceeding grace window")
	}

	// Push the pipe peer past the grace window so tarpitBadAuthAttempt actually enters backoff,
	// then verify peer EOF cancels the 150ms+ tarpit in <80ms (and a stalled 1200ms step cancels on EOF).
	serverSide, clientSide := net.Pipe()
	recordAuthStrikeAndDelay(serverSide.RemoteAddr())
	recordAuthStrikeAndDelay(serverSide.RemoteAddr())
	recordAuthStrikeAndDelay(serverSide.RemoteAddr())
	recordAuthStrikeAndDelay(serverSide.RemoteAddr())
	recordAuthStrikeAndDelay(serverSide.RemoteAddr()) // next strike enters 1200ms tarpit
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = clientSide.Close()
	}()
	start := time.Now()
	tarpitBadAuthAttempt(serverSide)
	elapsed := time.Since(start)
	_ = serverSide.Close()
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected peer EOF to cancel 1200ms tarpit immediately (<200ms), took %v", elapsed)
	}

	// Verify slot saturation drops immediately without sleeping.
	for i := 0; i < authTarpitMaxSlots; i++ {
		authTarpitSem <- struct{}{}
	}
	satSrv, satCli := net.Pipe()
	satStart := time.Now()
	tarpitBadAuthAttempt(satSrv)
	satElapsed := time.Since(satStart)
	_ = satSrv.Close()
	_ = satCli.Close()
	for i := 0; i < authTarpitMaxSlots; i++ {
		<-authTarpitSem
	}
	if satElapsed > 80*time.Millisecond {
		t.Fatalf("expected saturated tarpit slots to drop non-blockingly (<80ms), took %v", satElapsed)
	}

	// Valid credential acceptance clears strike state and storm flag immediately.
	recordAuthSuccess(addr)
	recordAuthSuccess(satSrv.RemoteAddr())
	if isAuthStormActive() {
		t.Fatalf("expected auth storm cleared after valid auth success")
	}
	if dReset := recordAuthStrikeAndDelay(addr); dReset != 0 {
		t.Fatalf("expected grace window restored after recordAuthSuccess, got %v", dReset)
	}
}

type fakeDelayDialer struct {
	delay time.Duration
	err   error
	reply []byte
}

func (f *fakeDelayDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if f.delay > 0 {
		t := time.NewTimer(f.delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	c1, c2 := net.Pipe()
	go func() {
		var buf [64]byte
		_, _ = c2.Read(buf[:])
		if len(f.reply) > 0 {
			_, _ = c2.Write(f.reply)
		}
	}()
	return c1, nil
}

func TestHedgedAuxDialFallsBackToFastPrimaryAndTtfbStallEvicts(t *testing.T) {
	prevHedged := auxHedgedDials.Load()
	wPrim := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.1")}, role: "primary"}
	wPrim.ewmaRttMs.Store(100) // hedgeDelay = 240ms clamp

	mu.Lock()
	prevRunning := running
	prevTnet := activeTnet
	prevWorkers := activeWorkers
	running = true
	activeTnet = wPrim.tnet
	activeWorkers = []*stripedWorker{wPrim, {tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.2")}, role: "aux"}}
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeTnet = prevTnet
		activeWorkers = prevWorkers
		mu.Unlock()
	}()

	hangingAux := &fakeDelayDialer{delay: 5 * time.Second}
	fastPrim := &fakeDelayDialer{delay: 15 * time.Millisecond, reply: []byte("OK")}

	start := time.Now()
	conn, _, usedAux, err := dialHedgedSocksTcp(context.Background(), hangingAux, activeWorkers[1], fastPrim, "149.154.167.51:443")
	elapsed := time.Since(start)
	if err != nil || conn == nil {
		t.Fatalf("expected hedged dial to succeed via primary, err=%v", err)
	}
	_ = conn.Close()
	if usedAux {
		t.Fatalf("expected primary to win hedge over hanging aux")
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("expected hedged fallback <800ms (was 3500ms serially), took %v", elapsed)
	}
	if auxHedgedDials.Load() <= prevHedged {
		t.Fatalf("expected auxHedgedDials to increment when primary won hedge")
	}

	// Verify TTFB-stalled aux worker is skipped by selectSocksDialerPair and evicted after 2 stalls.
	auxW := activeWorkers[1]
	auxW.dialFails.Store(0)
	auxW.cooldownUntil.Store(0)
	markStripedWorkerTtfbStall(auxW)
	if auxW.ttfbStalls.Load() != 1 {
		t.Fatalf("expected ttfbStalls=1, got %d", auxW.ttfbStalls.Load())
	}
	for i := 0; i < 4; i++ {
		d, _, _, rel := selectSocksDialerPair(wPrim.tnet)
		if d != wPrim.tnet {
			if rel != nil {
				rel()
			}
			t.Fatalf("expected selectSocksDialerPair to skip ttfb-stalled aux worker")
		}
		if rel != nil {
			rel()
		}
	}
	markStripedWorkerTtfbStall(auxW)
	time.Sleep(40 * time.Millisecond)
	mu.Lock()
	remaining := len(activeWorkers)
	mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected aux worker with 2 ttfb stalls to be evicted leaving 1 primary, got %d", remaining)
	}
}

func TestIsTunnelHotVerifiedRequiresRecentMasqueRx(t *testing.T) {
	mu.Lock()
	prevRunning := running
	prevDev := activeDev
	prevMasque := activeMasque
	prevEp := activeResolvedEp
	sess := &masqueSession{endpoint: "127.0.0.1:443"}
	sess.connected.Store(true)
	sess.lastRxNano.Store(time.Now().Add(-40 * time.Second).UnixNano())
	sess.lastVerifiedLiveNano.Store(time.Now().Add(-40 * time.Second).UnixNano())
	running = true
	activeDev = nil
	activeMasque = sess
	activeResolvedEp = "127.0.0.1:443"
	mu.Unlock()
	watchdogStalled.Store(false)
	defer func() {
		mu.Lock()
		running = prevRunning
		activeDev = prevDev
		activeMasque = prevMasque
		activeResolvedEp = prevEp
		mu.Unlock()
	}()

	if IsTunnelHotVerified() {
		t.Fatalf("expected IsTunnelHotVerified=false when MASQUE session is idle >25s without RX/live verification")
	}

	sess.lastRxNano.Store(time.Now().UnixNano())
	if !IsTunnelHotVerified() {
		t.Fatalf("expected IsTunnelHotVerified=true when MASQUE session has fresh RX and active route")
	}
}

func TestTtfbTrackingConnDetectsFirstByteStallAndSkipsOnRx(t *testing.T) {
	wPrim := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.1")}, role: "primary"}
	wAuxHealthy := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.2")}, role: "aux"}
	wAuxStalled := &stripedWorker{tnet: &fastNet{localV4: netip.MustParseAddr("10.0.0.3")}, role: "aux"}

	mu.Lock()
	prevRunning := running
	prevTnet := activeTnet
	prevWorkers := activeWorkers
	running = true
	activeTnet = wPrim.tnet
	activeWorkers = []*stripedWorker{wPrim, wAuxHealthy, wAuxStalled}
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeTnet = prevTnet
		activeWorkers = prevWorkers
		mu.Unlock()
	}()

	// Healthy path: Write followed by immediate Read must NOT mark ttfbStalls.
	c1, c2 := net.Pipe()
	go func() {
		var buf [16]byte
		_, _ = c2.Read(buf[:])
		_, _ = c2.Write([]byte("PONG"))
		_ = c2.Close()
	}()
	tc1 := &ttfbTrackingConn{Conn: c1, worker: wAuxHealthy}
	_, _ = tc1.Write([]byte("PING"))
	var reply [16]byte
	if n, err := tc1.Read(reply[:]); err != nil || n != 4 {
		t.Fatalf("expected healthy read, n=%d err=%v", n, err)
	}
	_ = tc1.Close()
	time.Sleep(50 * time.Millisecond)
	if wAuxHealthy.ttfbStalls.Load() != 0 {
		t.Fatalf("expected 0 ttfbStalls when first byte arrived, got %d", wAuxHealthy.ttfbStalls.Load())
	}

	// Stalled path: Write with zero Read for >2.2s must mark wAuxStalled degraded.
	s1, s2 := net.Pipe()
	go func() {
		var buf [16]byte
		_, _ = s2.Read(buf[:])
		time.Sleep(2600 * time.Millisecond)
		_ = s2.Close()
	}()
	tc2 := &ttfbTrackingConn{Conn: s1, worker: wAuxStalled}
	_, _ = tc2.Write([]byte("REQ"))
	time.Sleep(2400 * time.Millisecond)
	_ = tc2.Close()
	if wAuxStalled.ttfbStalls.Load() < 1 {
		t.Fatalf("expected ttfbStalls >= 1 on silent TX pipe, got %d", wAuxStalled.ttfbStalls.Load())
	}
}

type mockUdpDialer struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (m mockUdpDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return m.fn(ctx, network, addr)
}

func TestDialHedgedSocksTcpTypedNilLoserSafety(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	prev := activeWorkers
	wFast := &stripedWorker{role: "primary", endpoint: "fast:1"}
	wSlowTypedNil := &stripedWorker{role: "aux", endpoint: "slow:2"}
	activeWorkers = []*stripedWorker{wFast, wSlowTypedNil}
	defer func() {
		activeWorkers = prev
	}()

	auxDialer := mockUdpDialer{
		fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			<-ctx.Done()
			var typedNil *net.TCPConn
			// Return typed-nil inside interface even with nil err so drainLoser must not panic.
			return typedNil, nil
		},
	}
	primaryDialer := mockUdpDialer{
		fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return c1, nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, _, _, err := dialHedgedSocksTcp(ctx, auxDialer, wSlowTypedNil, primaryDialer, "149.154.167.51:443")
	if err != nil || conn == nil {
		t.Fatalf("expected hedged dial to win via fast primary without panic, conn=%v err=%v", conn, err)
	}
	_ = conn.Close()
	// Wait briefly so drainLoser goroutine receives typed-nil loser cleanly under go test.
	time.Sleep(100 * time.Millisecond)
}

func TestEnsureTunnelAliveBackgroundIdleSkipsTlsProbe(t *testing.T) {
	sess := &masqueSession{endpoint: "162.159.198.2:443"}
	sess.connected.Store(true)
	sess.lastRxNano.Store(time.Now().Add(-10 * time.Minute).UnixNano())
	// Leave sess.tnet nil so probeSessionQuickLive would return false if called.

	mu.Lock()
	prevRunning := running
	prevDev := activeDev
	prevMasque := activeMasque
	prevEp := activeResolvedEp
	prevBg := backgroundPowerMode.Swap(true)
	prevStall := watchdogStalled.Swap(false)
	prevPeerRx := lastPeerRxAtNano.Swap(0)
	running = true
	activeDev = nil
	activeMasque = sess
	activeResolvedEp = "162.159.198.2:443"
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeDev = prevDev
		activeMasque = prevMasque
		activeResolvedEp = prevEp
		backgroundPowerMode.Store(prevBg)
		watchdogStalled.Store(prevStall)
		lastPeerRxAtNano.Store(prevPeerRx)
		mu.Unlock()
	}()

	if !hasOutboundSystemRoute("162.159.198.2:443") {
		t.Skip("no outbound route in test environment")
	}
	if !EnsureTunnelAlive(200) {
		t.Fatalf("expected EnsureTunnelAlive to return true without TLS dial during idle background mode")
	}
}

func TestSetHostLinkMtuNoOpShortCircuitAndEpochReset(t *testing.T) {
	prevSig := hostLinkApplySig.Swap(0)
	prevMtu := hostLinkMTU.Swap(0)
	prevOuter := hostOuterVpn.Swap(false)
	prevEpoch := tunnelStartEpoch.Load()
	defer func() {
		hostLinkApplySig.Store(prevSig)
		hostLinkMTU.Store(prevMtu)
		hostOuterVpn.Store(prevOuter)
		tunnelStartEpoch.Store(prevEpoch)
	}()

	SetHostLinkMTU(1500, false)
	firstSig := hostLinkApplySig.Load()
	if firstSig == 0 {
		t.Fatalf("expected non-zero hostLinkApplySig after SetHostLinkMTU")
	}
	// Manually alter hostLinkMTU out-of-band without changing sig to verify lock-free no-op fast path.
	hostLinkMTU.Store(1444)
	SetHostLinkMTU(1500, false)
	if hostLinkMTU.Load() != 1444 {
		t.Fatalf("expected identical SetHostLinkMTU(1500, false) to short-circuit without swapping state")
	}
	// Advancing tunnelStartEpoch must bypass the short-circuit and re-apply cleanly.
	tunnelStartEpoch.Add(1)
	SetHostLinkMTU(1500, false)
	if hostLinkMTU.Load() != 1500 {
		t.Fatalf("expected SetHostLinkMTU to re-apply after tunnelStartEpoch increment, got %d", hostLinkMTU.Load())
	}
}

func TestMarkStatsQueriedSignalsSamplerWakeCh(t *testing.T) {
	// Drain any pending signal
	select {
	case <-statsWakeCh:
	default:
	}
	lastStatsQueryUnix.Store(0)
	markStatsQueried()
	if lastStatsQueryUnix.Load() <= 0 {
		t.Fatalf("expected lastStatsQueryUnix > 0 after markStatsQueried")
	}
	select {
	case <-statsWakeCh:
	default:
		t.Fatalf("expected markStatsQueried to enqueue wake signal on statsWakeCh")
	}
}

type mockCloseWriteConn struct {
	net.Conn
	closeWriteCalled bool
	closeCalled      bool
}

func (m *mockCloseWriteConn) CloseWrite() error {
	m.closeWriteCalled = true
	return nil
}

func (m *mockCloseWriteConn) Close() error {
	m.closeCalled = true
	return m.Conn.Close()
}

func TestTtfbTrackingConnDelegatesCloseWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	mock := &mockCloseWriteConn{Conn: c1}
	tc := &ttfbTrackingConn{Conn: mock}

	closeWriteOrConn(tc)
	if !mock.closeWriteCalled {
		t.Fatalf("expected closeWriteOrConn(ttfbTrackingConn) to delegate to CloseWrite()")
	}
	if mock.closeCalled {
		t.Fatalf("expected CloseWrite() half-close not to immediately Close() full connection")
	}
	_ = tc.Close()
}

func TestCalibrateActiveTunnelMtuAsyncPreservesWarpCompactFloor(t *testing.T) {
	mu.Lock()
	prevRunning := running
	prevDev := activeDev
	prevMasque := activeMasque
	prevTun := activeTun
	prevRaw := activeRawEp
	prevRes := activeResolvedEp
	prevMtu := activeMtu
	prevOuter := hostOuterVpn.Swap(false)
	prevLink := hostLinkMTU.Swap(1500)

	running = true
	activeDev = new(device.Device)
	activeMasque = nil
	activeTun = &fastNetTun{}
	activeRawEp = "engage.cloudflareclient.com:2408"
	activeResolvedEp = "162.159.192.1:2408"
	activeMtu = warpCompactMTU
	mu.Unlock()
	defer func() {
		mu.Lock()
		running = prevRunning
		activeDev = prevDev
		activeMasque = prevMasque
		activeTun = prevTun
		activeRawEp = prevRaw
		activeResolvedEp = prevRes
		activeMtu = prevMtu
		hostOuterVpn.Store(prevOuter)
		hostLinkMTU.Store(prevLink)
		mu.Unlock()
	}()

	CalibrateActiveTunnelMTUAsync()
	if got := GetActiveMTU(); got != warpCompactMTU {
		t.Fatalf("expected warpCompactMTU %d preserved on non-nested link, got %d", warpCompactMTU, got)
	}
}
