package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"wgplus-win/internal/config"
	"wgplus-win/internal/vault"
)

func newTestUsageApp(t *testing.T) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := vault.NewStoreAt(dir, false)
	if err != nil {
		t.Fatalf("NewStoreAt: %v", err)
	}
	st := config.PersistedState{
		SchemaVersion: 1,
		Settings:      config.DefaultSettings(),
	}
	if err := store.Save(st); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	return &App{store: store, state: st}, dir
}

func saveUsageTestGlobals(t *testing.T) {
	t.Helper()
	usageCounterMu.RLock()
	origEP := usageCounterEndpoint
	origClient := usageCounterClient
	origNow := usageCounterNowFn
	origOS := usageCounterOSMajorFn
	origAllow := usageCounterAllowTestH
	usageCounterMu.RUnlock()
	t.Cleanup(func() {
		usageCounterMu.Lock()
		usageCounterEndpoint = origEP
		usageCounterClient = origClient
		usageCounterNowFn = origNow
		usageCounterOSMajorFn = origOS
		usageCounterAllowTestH = origAllow
		usageCounterMu.Unlock()
	})
}

func TestUsageCounterExactSevenFieldsAndRotation(t *testing.T) {
	salt := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	nowUnix := int64(1766620800 + 555)
	b, err := buildUsageCounterPayload(salt, "2.1.3", "11", nowUnix)
	if err != nil {
		t.Fatalf("buildUsageCounterPayload: %v", err)
	}
	if len(b) > usageCounterMaxPayloadBytes {
		t.Fatalf("payload too large: %d > %d", len(b), usageCounterMaxPayloadBytes)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	expected := []string{"schemaVersion", "installHash", "platform", "appVersion", "versionCode", "osMajor", "bucketTs"}
	if len(m) != len(expected) {
		t.Fatalf("expected %d keys, got %d (%v)", len(expected), len(m), m)
	}
	for _, k := range expected {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing key %s", k)
		}
	}
	if int(m["versionCode"].(float64)) != 20103 {
		t.Fatalf("unexpected versionCode: %v", m["versionCode"])
	}
	if int64(m["bucketTs"].(float64)) != 1766620800 {
		t.Fatalf("unexpected bucketTs: %v", m["bucketTs"])
	}

	h1 := computeUsageInstallHash(salt, "windows", "2.1.3")
	h2 := computeUsageInstallHash(salt, "windows", "2.1.4")
	if len(h1) != 64 || h1 == h2 {
		t.Fatalf("installHash did not rotate properly: h1=%s h2=%s", h1, h2)
	}
}

func TestUsageCounterOptOutAndCleanup(t *testing.T) {
	saveUsageTestGlobals(t)
	a, dir := newTestUsageApp(t)
	if err := saveUsageCounterState(dir, usageCounterDiskState{InstallSalt: "abcd", NextPingUnix: 999999}); err != nil {
		t.Fatalf("saveUsageCounterState: %v", err)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"nextPingSec":21600}`))
	}))
	defer srv.Close()

	usageCounterMu.Lock()
	usageCounterEndpoint = srv.URL
	usageCounterClient = srv.Client()
	usageCounterAllowTestH = true
	usageCounterMu.Unlock()

	if _, err := a.SetUsageCounterOptOut(true); err != nil {
		t.Fatalf("SetUsageCounterOptOut: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, usageCounterFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected usage_counter.json to be removed on opt-out, err=%v", err)
	}
	if a.performUsageCounterPing() {
		t.Fatalf("expected ping to be skipped when opted out")
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 requests when opted out, got %d", calls.Load())
	}
}

func TestUsageCounterDedupAndAdaptiveClamp(t *testing.T) {
	saveUsageTestGlobals(t)
	a, dir := newTestUsageApp(t)
	curTime := time.Unix(1766620800+100, 0)

	var calls atomic.Int32
	var respNext atomic.Int64
	respNext.Store(60) // below 4h -> clamp to 14400
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > usageCounterMaxPayloadBytes {
			t.Errorf("payload exceeded 512 bytes: %d", len(raw))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "nextPingSec": respNext.Load()})
	}))
	defer srv.Close()

	usageCounterMu.Lock()
	usageCounterEndpoint = srv.URL
	usageCounterClient = srv.Client()
	usageCounterNowFn = func() time.Time { return curTime }
	usageCounterOSMajorFn = func() string { return "11" }
	usageCounterAllowTestH = true
	usageCounterMu.Unlock()

	if !a.performUsageCounterPing() {
		t.Fatalf("expected first ping to succeed")
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 call, got %d", calls.Load())
	}
	st := loadUsageCounterState(dir)
	if st.NextPingUnix != curTime.Unix()+usageCounterMinNextPingSec {
		t.Fatalf("expected clamped min nextPingUnix=%d, got %d", curTime.Unix()+usageCounterMinNextPingSec, st.NextPingUnix)
	}

	// Immediate repeat must not send another request.
	if a.performUsageCounterPing() {
		t.Fatalf("expected dedup skip")
	}
	if calls.Load() != 1 {
		t.Fatalf("expected still 1 call, got %d", calls.Load())
	}

	// Advance past 4h, server returns >24h -> clamp to 86400.
	curTime = curTime.Add(time.Duration(usageCounterMinNextPingSec+1) * time.Second)
	respNext.Store(999999)
	if !a.performUsageCounterPing() {
		t.Fatalf("expected second ping to succeed")
	}
	st = loadUsageCounterState(dir)
	if st.NextPingUnix != curTime.Unix()+usageCounterMaxNextPingSec {
		t.Fatalf("expected clamped max nextPingUnix=%d, got %d", curTime.Unix()+usageCounterMaxNextPingSec, st.NextPingUnix)
	}
}

func TestUsageCounterFailOpenMatrix(t *testing.T) {
	saveUsageTestGlobals(t)
	curTime := time.Unix(1766620800+50, 0)

	// Unconfigured URL is no-op.
	a0, _ := newTestUsageApp(t)
	usageCounterMu.Lock()
	usageCounterEndpoint = ""
	usageCounterMu.Unlock()
	if a0.performUsageCounterPing() {
		t.Fatalf("expected no-op on empty endpoint")
	}

	cases := []struct {
		name       string
		status     int
		retryAfter string
		body       string
		wantDelay  int64
	}{
		{"429_retry_after", http.StatusTooManyRequests, "20000", "rate limited", 20000},
		{"500", http.StatusInternalServerError, "", "err", usageCounterMinNextPingSec},
		{"bad_json", http.StatusOK, "", "{not-json", usageCounterMinNextPingSec},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, dir := newTestUsageApp(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			usageCounterMu.Lock()
			usageCounterEndpoint = srv.URL
			usageCounterClient = srv.Client()
			usageCounterNowFn = func() time.Time { return curTime }
			usageCounterOSMajorFn = func() string { return "11" }
			usageCounterAllowTestH = true
			usageCounterMu.Unlock()

			if a.performUsageCounterPing() {
				t.Fatalf("expected fail-open false for %s", tc.name)
			}
			st := loadUsageCounterState(dir)
			if st.NextPingUnix != curTime.Unix()+tc.wantDelay {
				t.Fatalf("%s: want nextPingUnix=%d got %d", tc.name, curTime.Unix()+tc.wantDelay, st.NextPingUnix)
			}
		})
	}

	// Non-HTTPS rejected when allowTestHTTP is false.
	aInsecure, dirInsecure := newTestUsageApp(t)
	usageCounterMu.Lock()
	usageCounterEndpoint = "http://insecure.example.test/v1/ping"
	usageCounterNowFn = func() time.Time { return curTime }
	usageCounterAllowTestH = false
	usageCounterMu.Unlock()
	if aInsecure.performUsageCounterPing() {
		t.Fatalf("expected http URL to be rejected")
	}
	if got := loadUsageCounterState(dirInsecure).NextPingUnix; got != curTime.Unix()+usageCounterMinNextPingSec {
		t.Fatalf("expected backoff after insecure URL rejection, got %d", got)
	}
}

func TestUsageCounterOptOutDuringInFlightPingDoesNotResurrectFile(t *testing.T) {
	saveUsageTestGlobals(t)
	a, dir := newTestUsageApp(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"nextPingSec":21600}`))
	}))
	defer srv.Close()

	usageCounterMu.Lock()
	usageCounterEndpoint = srv.URL
	usageCounterClient = srv.Client()
	usageCounterAllowTestH = true
	usageCounterMu.Unlock()

	done := make(chan bool, 1)
	go func() {
		done <- a.performUsageCounterPing()
	}()

	<-entered
	if _, err := a.SetUsageCounterOptOut(true); err != nil {
		t.Fatalf("SetUsageCounterOptOut: %v", err)
	}
	close(release)

	if <-done {
		t.Fatal("expected in-flight ping finishing after opt-out to return false")
	}
	if _, err := os.Stat(filepath.Join(dir, usageCounterFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected usage_counter.json NOT to be resurrected after opt-out, err=%v", err)
	}
}
