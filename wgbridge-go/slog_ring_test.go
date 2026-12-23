package wgbridge

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestSlogRingStormCompactionAndCorrelation(t *testing.T) {
	ClearDiagnostics()
	SetCorrelationContext("req-abc-123", 42)
	defer func() {
		SetCorrelationContext("", 0)
		ClearDiagnostics()
	}()

	// Interleave a storm of identical errors with another event inside the 5s window.
	RecordDiag("ROOT", "INIT", "startup ok")
	for i := 0; i < 12; i++ {
		RecordDiag("WATCHDOG", "DIAL_FAIL", "timeout ep=162.159.192.1:2408")
		if i%3 == 0 {
			RecordDiag("INFO", "TICK", "heartbeat")
		}
	}

	if suppressed := getStormSuppressedCount(); suppressed < 10 {
		t.Fatalf("expected storm compaction to suppress >=10 duplicates, got %d", suppressed)
	}

	diagMu.Lock()
	var watchEntries int
	var watchCount int
	for _, e := range diagEntries {
		if e.Category == "WATCHDOG" && e.Code == "DIAL_FAIL" {
			watchEntries++
			watchCount += e.Count
			if e.CorrID != "req-abc-123" || e.OpEpoch != 42 {
				diagMu.Unlock()
				t.Fatalf("expected correlation req-abc-123/42, got %q/%d", e.CorrID, e.OpEpoch)
			}
		}
	}
	diagMu.Unlock()

	if watchEntries != 1 || watchCount != 12 {
		t.Fatalf("expected 1 folded WATCHDOG/DIAL_FAIL entry with count=12, got entries=%d count=%d", watchEntries, watchCount)
	}

	// Verify slog bridge redacts secrets and enters ring buffer.
	logger := NewRingSlogLogger(slog.LevelInfo).WithGroup("tunnel")
	logger.Warn("auth failed", "socksPass", "supersecret99")

	bundleRaw := BuildEngineDiagnosticsBundleJSON()
	if strings.Contains(bundleRaw, "supersecret99") {
		t.Fatalf("slog secret leaked in diagnostics bundle")
	}
	var bundle map[string]any
	if err := json.Unmarshal([]byte(bundleRaw), &bundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	corr := bundle["correlation"].(map[string]any)
	if corr["id"] != "req-abc-123" || int64(corr["opEpoch"].(float64)) != 42 {
		t.Fatalf("unexpected correlation snapshot: %+v", corr)
	}
	rt := bundle["runtime"].(map[string]any)
	if uint64(rt["stormSuppressed"].(float64)) < 10 {
		t.Fatalf("expected runtime.stormSuppressed >= 10, got %v", rt["stormSuppressed"])
	}
}

func TestSafeGoRecoversPanicAndRedactsTopGoroutines(t *testing.T) {
	ClearDiagnostics()
	defer ClearDiagnostics()

	done := make(chan struct{})
	SafeGo("unit_boom", func() {
		defer close(done)
		panic("boom token=topsecret_panic_val")
	})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SafeGo goroutine did not complete")
	}

	// Allow deferred recover handler to finish recording.
	deadline := time.Now().Add(2 * time.Second)
	for getRecoveredPanicCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if getRecoveredPanicCount() != 1 {
		t.Fatalf("expected recoveredPanicCount=1, got %d", getRecoveredPanicCount())
	}

	raw := GetDiagnosticsJSON()
	if !strings.Contains(raw, `"cat":"PANIC"`) || !strings.Contains(raw, `"code":"unit_boom"`) {
		t.Fatalf("expected PANIC/unit_boom in diag ring, got %s", raw)
	}
	if strings.Contains(raw, "topsecret_panic_val") {
		t.Fatalf("panic secret leaked in diag ring: %s", raw)
	}
	if !strings.Contains(raw, "topG=") {
		t.Fatalf("expected top-10 goroutine summary in PANIC entry: %s", raw)
	}
}
