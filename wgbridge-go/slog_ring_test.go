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

func TestSafeGoTopGSurvivesLongPanicStackAndNoTrailingSep(t *testing.T) {
	ClearDiagnostics()
	defer ClearDiagnostics()

	// Verify summarizeTopGoroutines never emits a trailing " ;; " separator.
	longStacks := strings.Repeat("goroutine 1 [running]:\nmain.fn()\n\t/path/to/very/long/file.go:123\n\n", 30)
	summary := summarizeTopGoroutines(longStacks, 10)
	if len(summary) > safeGoTopGMaxBytes {
		t.Fatalf("expected topG summary <= %d bytes, got %d", safeGoTopGMaxBytes, len(summary))
	}
	if strings.HasSuffix(summary, " ;; ") || strings.HasSuffix(summary, ";;") {
		t.Fatalf("summarizeTopGoroutines emitted trailing separator: %q", summary)
	}

	// Verify compactDiagEntry preserves CorrID and OpEpoch and refuses to fold different correlations.
	SetCorrelationContext("corr-a", 1)
	RecordDiag("INFO", "STEP", "same message")
	SetCorrelationContext("corr-b", 2)
	RecordDiag("INFO", "STEP", "same message")
	SetCorrelationContext("", 0)

	diagMu.Lock()
	compacted := compactDiagEntries(diagEntries, 16)
	diagMu.Unlock()
	if len(compacted) != 2 {
		t.Fatalf("expected 2 un-folded entries for distinct corrId/opEpoch, got %d: %+v", len(compacted), compacted)
	}
	if compacted[0].CorrID != "corr-a" || compacted[0].OpEpoch != 1 || compacted[1].CorrID != "corr-b" || compacted[1].OpEpoch != 2 {
		t.Fatalf("compactDiagEntry dropped corrId/opEpoch: %+v", compacted)
	}

	// Deep recursion guarantees a long self-stack; topG= must still survive inside 1600B PANIC cap.
	done := make(chan struct{})
	var recurse func(n int)
	recurse = func(n int) {
		if n <= 0 {
			panic("deep-panic-" + strings.Repeat("X", 200))
		}
		recurse(n - 1)
	}
	SafeGo("deep_boom", func() {
		defer close(done)
		recurse(20)
	})
	<-done
	deadline := time.Now().Add(2 * time.Second)
	for getRecoveredPanicCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	diagMu.Lock()
	compErr := compactDiagEntries(diagErrorEntries, 16)
	diagMu.Unlock()
	foundTopG := false
	for _, e := range compErr {
		if e.Category == "PANIC" && e.Code == "deep_boom" && strings.Contains(e.Message, "topG=") {
			foundTopG = true
			if len(e.Message) > safeGoMaxDumpChars+3 { // +3 for optional "..." suffix from truncateUTF8
				t.Fatalf("PANIC entry exceeded cap: len=%d", len(e.Message))
			}
		}
	}
	if !foundTopG {
		t.Fatalf("expected topG= to survive long panic stack in compacted error ring: %+v", compErr)
	}
}
