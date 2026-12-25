package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"wgplus-win/internal/config"
	"wgplus-win/internal/syswin"
	"wgplus-win/internal/vault"
)

func newTestAppWithStore(t *testing.T) *App {
	t.Helper()
	store, err := vault.NewStoreAt(t.TempDir(), false)
	if err != nil {
		t.Fatalf("vault.NewStoreAt failed: %v", err)
	}
	st := config.PersistedState{
		Settings: config.DefaultSettings(),
		Profiles: []config.ServerProfile{
			{
				ID:            "p1",
				Name:          "CF Primary",
				PrivateKey:    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
				ClientIP:      "10.0.0.2/32",
				DNS:           "1.1.1.1",
				PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
				Endpoint:      "162.159.192.1:2408",
				KeepAlive:     25,
				MTU:           1280,
			},
			{
				ID:            "p2",
				Name:          "Backup Node",
				PrivateKey:    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
				ClientIP:      "10.0.0.2/32",
				DNS:           "1.1.1.1",
				PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
				Endpoint:      "188.114.96.1:2408",
				KeepAlive:     25,
				MTU:           1280,
			},
		},
	}
	st.Settings.ActiveProfileID = "p1"
	if err := store.Save(st); err != nil {
		t.Fatalf("store.Save failed: %v", err)
	}
	return &App{
		store:    store,
		state:    st,
		activeID: "p1",
	}
}

func resetAppHooks() {
	testHooksMu.Lock()
	testDialTunnelHook = nil
	testCancelTunnelHook = nil
	testGenerateWarpHook = nil
	testWintunStartHook = nil
	testHooksMu.Unlock()
}

func TestCancelOrDisconnectAbortsInFlightConnectUnder300ms(t *testing.T) {
	defer resetAppHooks()
	app := newTestAppWithStore(t)

	dialEntered := make(chan struct{}, 1)
	var cancelCalled atomic.Int32
	testHooksMu.Lock()
	testDialTunnelHook = func(ctx context.Context, epoch int64, endpoint string) (int, error) {
		dialEntered <- struct{}{}
		<-ctx.Done()
		return 0, ctx.Err()
	}
	testCancelTunnelHook = func(upToEpoch int64) {
		cancelCalled.Add(1)
	}
	testHooksMu.Unlock()

	connectDone := make(chan error, 1)
	go func() {
		connectDone <- app.Connect("p1")
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("Connect did not reach dial hook")
	}

	t0 := time.Now()
	if err := app.CancelOrDisconnect(); err != nil {
		t.Fatalf("CancelOrDisconnect failed: %v", err)
	}
	if dur := time.Since(t0); dur > 300*time.Millisecond {
		t.Fatalf("CancelOrDisconnect exceeded 300ms budget: %v", dur)
	}

	select {
	case err := <-connectDone:
		if err != nil {
			t.Fatalf("expected nil error on clean user cancel, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Connect did not unwind after CancelOrDisconnect")
	}

	snap := app.GetBootstrapState()
	if snap.Connected || snap.Connecting || snap.Phase != "idle" || snap.LastError != "" {
		t.Fatalf("expected clean idle snapshot after cancel, got connected=%v connecting=%v phase=%q err=%q",
			snap.Connected, snap.Connecting, snap.Phase, snap.LastError)
	}
	if cancelCalled.Load() == 0 {
		t.Fatal("expected cancel hook to execute")
	}
}

func TestShutdownMidConnectCancelsCleanly(t *testing.T) {
	defer resetAppHooks()
	app := newTestAppWithStore(t)

	dialEntered := make(chan struct{}, 1)
	var cancelled atomic.Bool
	testHooksMu.Lock()
	testDialTunnelHook = func(ctx context.Context, epoch int64, endpoint string) (int, error) {
		dialEntered <- struct{}{}
		<-ctx.Done()
		return 0, ctx.Err()
	}
	testCancelTunnelHook = func(upToEpoch int64) {
		cancelled.Store(true)
	}
	testHooksMu.Unlock()

	done := make(chan error, 1)
	go func() {
		done <- app.Connect("p1")
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("Connect did not enter dial")
	}

	app.shutdown(context.Background())

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil err after shutdown cancel, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Connect hung after shutdown")
	}

	if !cancelled.Load() {
		t.Fatal("expected shutdown to invoke cancel hook")
	}
	if app.GetBootstrapState().Phase != "idle" {
		t.Fatalf("expected phase=idle after shutdown, got %q", app.GetBootstrapState().Phase)
	}
}

func TestIsLikelyWarpProfileCovers188Subnets(t *testing.T) {
	warpCases := []string{
		"engage.cloudflareclient.com:2408",
		"162.159.192.1:2408",
		"162.159.204.2:2408",
		"188.114.96.1:2408",
		"188.114.97.88:500",
		"188.114.98.12:4500",
		"188.114.99.200:1701",
	}
	for _, ep := range warpCases {
		if !isLikelyWarpProfile(config.ServerProfile{Name: "Generic", Endpoint: ep}) {
			t.Fatalf("expected isLikelyWarpProfile true for %s", ep)
		}
	}

	nonWarp := []string{"188.114.95.1:2408", "203.0.113.10:51820"}
	for _, ep := range nonWarp {
		if isLikelyWarpProfile(config.ServerProfile{Name: "Custom", Endpoint: ep}) {
			t.Fatalf("expected isLikelyWarpProfile false for %s", ep)
		}
	}
}

func TestBusyGuardsOnSelectDeleteUpdateAndDiscoverMTU(t *testing.T) {
	app := newTestAppWithStore(t)
	app.mu.Lock()
	app.connecting = true
	app.phase = "connecting"
	app.mu.Unlock()

	if err := app.SelectProfile("p2"); err == nil {
		t.Fatal("expected SelectProfile to fail while busy")
	}
	if err := app.DeleteProfile("p2"); err == nil {
		t.Fatal("expected DeleteProfile to fail while busy")
	}
	if _, err := app.UpdateSettings(app.state.Settings); err == nil {
		t.Fatal("expected UpdateSettings to fail while busy")
	}
	if _, err := app.DiscoverOptimalMTUForProfile(app.state.Profiles[0]); err == nil {
		t.Fatal("expected DiscoverOptimalMTUForProfile to fail while busy")
	}
	if app.activeID != "p1" || len(app.state.Profiles) != 2 {
		t.Fatal("state mutated despite busy guards")
	}
}

func TestClearLastErrorRespectsMatchingEpoch(t *testing.T) {
	app := newTestAppWithStore(t)
	app.mu.Lock()
	app.lastError = "handshake timed out"
	app.lastErrorEpoch = 42
	app.phase = "error"
	app.mu.Unlock()

	app.ClearLastError(99)
	if app.lastError == "" || app.phase != "error" {
		t.Fatalf("expected stale ClearLastError(99) ignored, got err=%q phase=%q", app.lastError, app.phase)
	}

	app.ClearLastError(42)
	if app.lastError != "" || app.lastErrorEpoch != 0 || app.phase != "idle" {
		t.Fatalf("expected ClearLastError(42) to clear, got err=%q ep=%d phase=%q", app.lastError, app.lastErrorEpoch, app.phase)
	}
}

func TestTraySnapshotReturnsTrayConnectingWhenBusy(t *testing.T) {
	app := newTestAppWithStore(t)
	for _, ph := range []string{"connecting", "provisioning", "cancelling"} {
		app.mu.Lock()
		app.phase = ph
		app.connecting = true
		app.mu.Unlock()

		_, vis, tip, _, _, _ := app.traySnapshot()
		if vis != syswin.TrayConnecting {
			t.Fatalf("expected TrayConnecting for phase=%q, got %v (tip=%q)", ph, vis, tip)
		}
	}
}

func TestAsyncWintunSkippedWhenCancelledOrSuperseded(t *testing.T) {
	defer resetAppHooks()
	app := newTestAppWithStore(t)

	var started atomic.Int32
	testHooksMu.Lock()
	testWintunStartHook = func(epoch int64, dir string) error {
		started.Add(1)
		return nil
	}
	testHooksMu.Unlock()

	ep1 := app.allocateOpEpoch()
	app.advanceCancelFloor(ep1)
	app.startVoipTunAsyncForEpoch(ep1, "")
	if started.Load() != 0 {
		t.Fatal("expected cancelled epoch NOT to start Wintun")
	}

	ep2 := app.allocateOpEpoch()
	_ = app.allocateOpEpoch() // supersede ep2 -> ep3
	app.startVoipTunAsyncForEpoch(ep2, "")
	if started.Load() != 0 {
		t.Fatal("expected superseded epoch NOT to start Wintun")
	}

	epCurrent := app.opEpoch.Load()
	app.startVoipTunAsyncForEpoch(epCurrent, "")
	if started.Load() != 1 {
		t.Fatalf("expected active epoch to start Wintun once, got %d", started.Load())
	}
}

func TestCancelMidQuickWarpProvisioningReturnsCleanCancelledWithoutError(t *testing.T) {
	defer resetAppHooks()
	app := newTestAppWithStore(t)

	regEntered := make(chan struct{}, 1)
	testHooksMu.Lock()
	testGenerateWarpHook = func(ctx context.Context) (config.ServerProfile, error) {
		regEntered <- struct{}{}
		<-ctx.Done()
		return config.ServerProfile{}, ctx.Err()
	}
	testHooksMu.Unlock()

	type resPair struct {
		res QuickConnectWarpResult
		err error
	}
	done := make(chan resPair, 1)
	go func() {
		r, err := app.QuickConnectWarp(true)
		done <- resPair{res: r, err: err}
	}()

	select {
	case <-regEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("QuickConnectWarp did not reach generate hook")
	}

	if err := app.CancelOrDisconnect(); err != nil {
		t.Fatalf("CancelOrDisconnect failed: %v", err)
	}

	select {
	case out := <-done:
		if out.err != nil {
			t.Fatalf("expected nil error on cancelled QuickConnectWarp, got %v", out.err)
		}
		if !out.res.Cancelled {
			t.Fatal("expected QuickConnectWarpResult.Cancelled == true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("QuickConnectWarp did not finish after cancel")
	}

	snap := app.GetBootstrapState()
	if snap.Phase != "idle" || snap.LastError != "" || snap.Connecting || snap.Connected {
		t.Fatalf("expected clean idle snapshot after cancelled QuickConnectWarp, got %+v", snap)
	}
}

func TestConcurrentConnectRejectedAtomically(t *testing.T) {
	defer resetAppHooks()
	app := newTestAppWithStore(t)

	dialEntered := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	var dialCount atomic.Int32
	testHooksMu.Lock()
	testDialTunnelHook = func(ctx context.Context, epoch int64, endpoint string) (int, error) {
		dialCount.Add(1)
		select {
		case dialEntered <- struct{}{}:
		default:
		}
		<-releaseDial
		return 0, context.Canceled
	}
	testHooksMu.Unlock()

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- app.Connect("p1")
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("first Connect did not enter dial")
	}

	if err := app.Connect("p2"); err == nil {
		t.Fatal("expected concurrent second Connect to fail atomically while busy")
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected only 1 dial attempt, got %d", dialCount.Load())
	}

	close(releaseDial)
	<-firstDone
}
