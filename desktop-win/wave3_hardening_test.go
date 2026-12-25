package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"wgbridge"
)

func TestTunnelStartFailedStaleEpochSuppressionAndSuccessClear(t *testing.T) {
	defer resetAppHooks()
	testHooksMu.Lock()
	prevOnline := hasOutboundIPv4Fn
	hasOutboundIPv4Fn = func() bool { return true }
	testHooksMu.Unlock()
	defer func() {
		testHooksMu.Lock()
		hasOutboundIPv4Fn = prevOnline
		testHooksMu.Unlock()
	}()

	app := newTestAppWithStore(t)

	// Stale (superseded) epoch must NOT mutate lastError, phase, or anomalies.
	ep1 := app.allocateOpEpoch()
	ep2 := app.allocateOpEpoch()
	app.failLifecycleOp(ep1, errors.New("stale dial failure"), true)
	if app.lastError != "" || app.lastErrorEpoch != 0 {
		t.Fatalf("stale epoch %d mutated lastError=%q ep=%d", ep1, app.lastError, app.lastErrorEpoch)
	}
	if len(app.snapshotAppAnomalies()) != 0 {
		t.Fatalf("stale epoch %d emitted anomaly: %v", ep1, app.snapshotAppAnomalies())
	}

	// Cancelled epoch must NOT mutate lastError or emit anomaly.
	app.advanceCancelFloor(ep2)
	app.failLifecycleOp(ep2, errors.New("cancelled dial failure"), true)
	if app.lastError != "" || len(app.snapshotAppAnomalies()) != 0 {
		t.Fatalf("cancelled epoch %d leaked error/anomaly: err=%q anomalies=%v", ep2, app.lastError, app.snapshotAppAnomalies())
	}

	// Current epoch DOES record lastError and anomaly.
	ep3 := app.allocateOpEpoch()
	app.failLifecycleOp(ep3, errors.New("real handshake timeout"), true)
	if app.lastError != "real handshake timeout" || app.lastErrorEpoch != ep3 || app.phase != "error" {
		t.Fatalf("current epoch %d did not record failure: err=%q ep=%d phase=%q", ep3, app.lastError, app.lastErrorEpoch, app.phase)
	}
	if len(app.snapshotAppAnomalies()) != 1 {
		t.Fatalf("expected 1 anomaly for current epoch, got %d", len(app.snapshotAppAnomalies()))
	}

	// Successful connectWithEpoch explicitly clears lastError & lastErrorEpoch.
	testHooksMu.Lock()
	testDialTunnelHook = func(_ context.Context, _ int64, _ string) (int, error) {
		return 48729, nil
	}
	testWintunStartHook = func(_ int64, _ string) error { return nil }
	testHooksMu.Unlock()
	if err := app.Connect("p1"); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	if app.lastError != "" || app.lastErrorEpoch != 0 || !app.connected || app.phase != "connected" {
		t.Fatalf("expected clean connected state after recovery, got err=%q ep=%d conn=%v phase=%q",
			app.lastError, app.lastErrorEpoch, app.connected, app.phase)
	}
}

func TestSteppedRecoveryOfflineAndSuspendQuiescence(t *testing.T) {
	testHooksMu.Lock()
	prevOnline := hasOutboundIPv4Fn
	prevRebind := forceRebindFn
	prevDelays := steppedRecoveryDelays
	steppedRecoveryDelays = []time.Duration{1 * time.Millisecond, 1 * time.Millisecond}
	testHooksMu.Unlock()
	defer func() {
		testHooksMu.Lock()
		hasOutboundIPv4Fn = prevOnline
		forceRebindFn = prevRebind
		steppedRecoveryDelays = prevDelays
		testHooksMu.Unlock()
	}()

	var rebindCalls atomic.Int32
	testHooksMu.Lock()
	forceRebindFn = func() bool {
		rebindCalls.Add(1)
		return false
	}
	hasOutboundIPv4Fn = func() bool { return false }
	testHooksMu.Unlock()

	// Case 1: Offline before loop starts.
	wgbridge.ClearDiagnostics()
	app := newTestAppWithStore(t)
	app.connected = true
	app.runSteppedRecovery("wake", true)
	if !app.networkOffline.Load() || rebindCalls.Load() != 0 || len(app.snapshotAppAnomalies()) != 0 {
		t.Fatalf("offline pre-check failed: offline=%v rebinds=%d anomalies=%v",
			app.networkOffline.Load(), rebindCalls.Load(), app.snapshotAppAnomalies())
	}

	// Case 2: Suspended via handleSuspend() (must emit OFFLINE_QUIESCE without flipping networkOffline).
	wgbridge.ClearDiagnostics()
	testHooksMu.Lock()
	hasOutboundIPv4Fn = func() bool { return true }
	testHooksMu.Unlock()
	app2 := newTestAppWithStore(t)
	app2.connected = true
	app2.handleSuspend()
	app2.runSteppedRecovery("net_switch", true)
	if rebindCalls.Load() != 0 || len(app2.snapshotAppAnomalies()) != 0 {
		t.Fatalf("suspend quiescence failed: rebinds=%d anomalies=%v", rebindCalls.Load(), app2.snapshotAppAnomalies())
	}
	if app2.networkOffline.Load() {
		t.Fatal("suspend quiescence must NOT flip networkOffline=true when host has outbound IPv4")
	}
	if !strings.Contains(wgbridge.GetDiagnosticsJSON(), "OFFLINE_QUIESCE") {
		t.Fatalf("expected OFFLINE_QUIESCE diag entry for suspend case, got %s", wgbridge.GetDiagnosticsJSON())
	}

	// Case 3: Goes offline mid-loop before exhaust.
	var onlineFlag atomic.Bool
	onlineFlag.Store(true)
	testHooksMu.Lock()
	hasOutboundIPv4Fn = func() bool { return onlineFlag.Load() }
	forceRebindFn = func() bool {
		rebindCalls.Add(1)
		onlineFlag.Store(false)
		return false
	}
	testHooksMu.Unlock()
	app3 := newTestAppWithStore(t)
	app3.connected = true
	app3.runSteppedRecovery("wake", true)
	if !app3.networkOffline.Load() || len(app3.snapshotAppAnomalies()) != 0 {
		t.Fatalf("mid-loop offline quiescence failed: offline=%v anomalies=%v",
			app3.networkOffline.Load(), app3.snapshotAppAnomalies())
	}
}

func TestWgplusMetaHeaderAndSharedRedaction(t *testing.T) {
	app := newTestAppWithStore(t)
	meta := anomalyTriggerMeta{
		Code:               "TUNNEL_START_FAILED",
		Detail:             "Bearer tok_secret_123 api_key=abc999 public_key=pubVal44 203.0.113.9 2001:db8::42 C:\\Users\\Alice\\Desktop",
		TriggeredAtUTC:     "2026-12-23T12:00:00Z",
		Epoch:              9,
		ConnectedAtTrigger: false,
		RunningAtTrigger:   false,
	}
	md := app.buildDiagnosticMarkdownWithMeta(true, &meta)
	if !strings.HasPrefix(md, "<!-- wgplus-meta platform=windows ") {
		t.Fatalf("expected wgplus-meta comment header at start, got:\n%.160s", md)
	}
	for _, want := range []string{"trigger=TUNNEL_START_FAILED", "epoch=9", "stateAtTrigger=disconnected", "Trigger Context"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in report:\n%s", want, md)
		}
	}
	for _, leak := range []string{"tok_secret_123", "abc999", "pubVal44", "203.0.113.9", "2001:db8::42", "Alice"} {
		if strings.Contains(md, leak) {
			t.Fatalf("sensitive token %q leaked in report:\n%s", leak, md)
		}
	}
	// Verify shared RedactDiagnosticText scrubs Basic & cookie headers too.
	cleaned := sanitizeWindowsDiagText("Authorization: Basic dXNlcjpwYXNz set-cookie=sid_secret99")
	if strings.Contains(cleaned, "dXNlcjpwYXNz") || strings.Contains(cleaned, "sid_secret99") {
		t.Fatalf("expected Basic/cookie scrubbed, got %q", cleaned)
	}
}

func TestVerifyAndReplaceHandleLockedAndRunningLock(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "WireGuardPlus-Windows-x64.exe")
	staged := filepath.Join(dir, "staged.download")
	if err := os.WriteFile(target, []byte("MZ_OLD"), 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}

	// Reject too-small binary.
	if err := os.WriteFile(staged, []byte("MZ_SMALL"), 0o755); err != nil {
		t.Fatalf("write small staged: %v", err)
	}
	if err := verifyAndReplaceHandleLocked(target, staged, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected too-small update rejected")
	}

	// Reject non-MZ >= 2 MiB binary.
	nonMZ := make([]byte, minValidExeBytes+64)
	nonMZ[0], nonMZ[1] = 'N', 'O'
	nonMZSum := sha256.Sum256(nonMZ)
	if err := os.WriteFile(staged, nonMZ, 0o755); err != nil {
		t.Fatalf("write non-MZ staged: %v", err)
	}
	if err := verifyAndReplaceHandleLocked(target, staged, hex.EncodeToString(nonMZSum[:])); err == nil {
		t.Fatal("expected non-MZ >= 2 MiB binary rejected")
	}

	// Valid >= 2 MiB MZ binary: mismatch rejected, match replaces cleanly.
	payload := make([]byte, minValidExeBytes+64)
	payload[0], payload[1] = 'M', 'Z'
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	if err := os.WriteFile(staged, payload, 0o755); err != nil {
		t.Fatalf("write valid staged: %v", err)
	}
	if err := verifyAndReplaceHandleLocked(target, staged, strings.Repeat("f", 64)); err == nil {
		t.Fatal("expected SHA-256 mismatch rejected")
	}
	if err := os.WriteFile(staged, payload, 0o755); err != nil {
		t.Fatalf("re-write valid staged: %v", err)
	}
	if err := verifyAndReplaceHandleLocked(target, staged, wantHex); err != nil {
		t.Fatalf("verifyAndReplaceHandleLocked valid update failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || len(got) != len(payload) || got[0] != 'M' || got[1] != 'Z' {
		t.Fatalf("replaced binary mismatch: len=%d err=%v", len(got), err)
	}

	// Verify segment-based isSafeLocalExePath rejects ADS and traversal segments but permits ".." inside a filename.
	if isSafeLocalExePath(filepath.Join(dir, "app.exe:ads")) {
		t.Fatal("expected NTFS ADS path rejected")
	}
	if isSafeLocalExePath(dir + `\..\` + filepath.Base(target)) {
		t.Fatal("expected path traversal segment '..' rejected")
	}
	doubleDotName := filepath.Join(dir, "wgplus..v2.exe")
	if err := os.WriteFile(doubleDotName, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write doubleDotName: %v", err)
	}
	if !isSafeLocalExePath(doubleDotName) {
		t.Fatalf("expected filename containing '..' substring (not segment) to be allowed: %s", doubleDotName)
	}

	// running.lock blocks concurrent write AND delete while held and cleans up on release.
	app := newTestAppWithStore(t)
	if err := app.acquireRunningLock(); err != nil {
		t.Fatalf("acquireRunningLock: %v", err)
	}
	lockPath := filepath.Join(app.store.DataDir(), runningLockFile)
	pPtr, _ := windows.UTF16PtrFromString(lockPath)
	if h2, err := windows.CreateFile(pPtr, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0); err == nil {
		_ = windows.CloseHandle(h2)
		t.Fatal("expected concurrent write open on running.lock to fail while lock held")
	}
	if h3, err := windows.CreateFile(pPtr, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0); err == nil {
		_ = windows.CloseHandle(h3)
		t.Fatal("expected concurrent DELETE open on running.lock to fail while lock held")
	}
	app.releaseRunningLock()
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected running.lock removed on release, err=%v", err)
	}
}

func TestIsSafeLocalExePath83AndSecurity(t *testing.T) {
	root := t.TempDir()
	subDir := filepath.Join(root, "long_dir_name_for_83_test")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	longPath := filepath.Join(subDir, "wgplus..v2.exe")
	if err := os.WriteFile(longPath, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Run("rejects_unsafe_paths", func(t *testing.T) {
		if isSafeLocalExePath(filepath.Join(subDir, "wgplus..v2.exe:ads")) {
			t.Fatal("expected ADS path rejected by isSafeLocalExePath")
		}
		if isSafeLocalExePath(subDir + `\..\` + filepath.Base(subDir) + `\wgplus..v2.exe`) {
			t.Fatal("expected '..' traversal segment rejected by isSafeLocalExePath")
		}
		if isSafeLocalExePath(`\\server\share\wgplus..v2.exe`) {
			t.Fatal("expected UNC path rejected by isSafeLocalExePath")
		}
		for _, slashUNC := range []string{
			`//server/share/wgplus..v2.exe`,
			`\/server/share/wgplus..v2.exe`,
			`/\server/share/wgplus..v2.exe`,
			`//./C:/wgplus..v2.exe`,
		} {
			if isSafeLocalExePath(slashUNC) {
				t.Fatalf("expected slash-normalized UNC/device path %q rejected by isSafeLocalExePath", slashUNC)
			}
		}
		linkPath := filepath.Join(root, "link.exe")
		if err := os.Symlink(longPath, linkPath); err == nil {
			if isSafeLocalExePath(linkPath) {
				t.Fatal("expected symlink rejected by isSafeLocalExePath")
			}
		}
		juncDir := filepath.Join(root, "junc_dir")
		if err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncDir, subDir).Run(); err == nil {
			t.Cleanup(func() { _ = os.Remove(juncDir) })
			if isSafeLocalExePath(filepath.Join(juncDir, "wgplus..v2.exe")) {
				t.Fatal("expected junction ancestor rejected by isSafeLocalExePath")
			}
		}
	})

	t.Run("allows_real_83_short_path", func(t *testing.T) {
		u16, err := windows.UTF16PtrFromString(longPath)
		if err != nil {
			t.Fatalf("UTF16PtrFromString: %v", err)
		}
		buf := make([]uint16, len(longPath)+windows.MAX_PATH)
		n, err := windows.GetShortPathName(u16, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) >= len(buf) {
			t.Fatalf("GetShortPathName(%q) failed: n=%d err=%v", longPath, n, err)
		}
		shortPath := windows.UTF16ToString(buf[:n])
		if strings.EqualFold(filepath.Clean(shortPath), filepath.Clean(longPath)) {
			t.Skip("host volume has 8.3 short-name generation disabled; real 8.3 coverage verified on windows-latest CI (RUNNER~1)")
		}
		if !isSafeLocalExePath(shortPath) {
			t.Fatalf("expected valid 8.3 short path %q to be accepted by isSafeLocalExePath", shortPath)
		}
	})
}
