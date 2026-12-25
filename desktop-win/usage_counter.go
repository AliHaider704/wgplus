package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wgplus-win/internal/config"
)

const (
	defaultUsageCounterEndpointURL = "https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping"
	usageCounterSchemaVersion      = 1
	usageCounterMaxPayloadBytes    = 512
	usageCounterMaxResponseBytes   = 2048
	usageCounterDefaultNextPingSec = int64(21600) // 6h
	usageCounterMinNextPingSec     = int64(14400) // 4h
	usageCounterMaxNextPingSec     = int64(86400) // 24h
	usageCounterBucketSec          = int64(21600) // 6h
	usageCounterFileName           = "usage_counter.json"
)

type usageCounterPayload struct {
	SchemaVersion int    `json:"schemaVersion"`
	InstallHash   string `json:"installHash"`
	Platform      string `json:"platform"`
	AppVersion    string `json:"appVersion"`
	VersionCode   int    `json:"versionCode"`
	OsMajor       string `json:"osMajor"`
	BucketTs      int64  `json:"bucketTs"`
}

type usageCounterDiskState struct {
	InstallSalt  string `json:"installSalt"`
	NextPingUnix int64  `json:"nextPingUnix"`
}

type usageCounterResp struct {
	OK          bool  `json:"ok"`
	Dedup       bool  `json:"dedup"`
	NextPingSec int64 `json:"nextPingSec"`
}

var (
	usageCounterInFlight atomic.Bool
	usageCounterMu       sync.RWMutex
	usageCounterEndpoint = defaultUsageCounterEndpointURL
	usageCounterClient   = &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	usageCounterNowFn      = time.Now
	usageCounterOSMajorFn  = detectWindowsOsMajor
	usageCounterAllowTestH bool
)

func detectWindowsOsMajor() string {
	_, buildNum, _ := queryWindowsOSInfo()
	if buildNum >= 22000 {
		return "11"
	}
	return "10"
}

func parseWindowsVersionCode(ver string) int {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 3 {
		return 0
	}
	maj, e1 := strconv.Atoi(parts[0])
	minor, e2 := strconv.Atoi(parts[1])
	pat, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || maj < 0 || minor < 0 || pat < 0 {
		return 0
	}
	return maj*10000 + minor*100 + pat
}

func computeUsageInstallHash(saltHex, platform, appVersion string) string {
	sum := sha256.Sum256([]byte("wgplus-usage-v1|" + saltHex + "|" + platform + "|" + appVersion))
	return hex.EncodeToString(sum[:])
}

func clampUsageNextPingSec(sec int64) int64 {
	if sec < usageCounterMinNextPingSec {
		return usageCounterMinNextPingSec
	}
	if sec > usageCounterMaxNextPingSec {
		return usageCounterMaxNextPingSec
	}
	return sec
}

func parseUsageRetryAfterSec(headerVal string) int64 {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return usageCounterMinNextPingSec
	}
	sec, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return usageCounterMinNextPingSec
	}
	return clampUsageNextPingSec(sec)
}

func isValidUsageEndpointURL(raw string, allowTestHTTP bool) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	return allowTestHTTP && strings.EqualFold(u.Scheme, "http")
}

func buildUsageCounterPayload(saltHex, appVersion, osMajor string, nowUnix int64) ([]byte, error) {
	bucketTs := int64(0)
	if nowUnix > 0 {
		bucketTs = (nowUnix / usageCounterBucketSec) * usageCounterBucketSec
	}
	p := usageCounterPayload{
		SchemaVersion: usageCounterSchemaVersion,
		InstallHash:   computeUsageInstallHash(saltHex, "windows", appVersion),
		Platform:      "windows",
		AppVersion:    appVersion,
		VersionCode:   parseWindowsVersionCode(appVersion),
		OsMajor:       osMajor,
		BucketTs:      bucketTs,
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(b) > usageCounterMaxPayloadBytes {
		return nil, errors.New("usage counter payload exceeds 512 bytes")
	}
	return b, nil
}

func usageCounterStatePath(dataDir string) string {
	return filepath.Join(dataDir, usageCounterFileName)
}

func loadUsageCounterState(dataDir string) usageCounterDiskState {
	var st usageCounterDiskState
	if strings.TrimSpace(dataDir) == "" {
		return st
	}
	raw, err := os.ReadFile(usageCounterStatePath(dataDir))
	if err != nil || len(raw) == 0 {
		return st
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return usageCounterDiskState{}
	}
	return st
}

func saveUsageCounterState(dataDir string, st usageCounterDiskState) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("empty data dir")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dst := usageCounterStatePath(dataDir)
	tmp := fmt.Sprintf("%s.tmp.%d", dst, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func removeUsageCounterFiles(dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	_ = os.Remove(usageCounterStatePath(dataDir))
	if matches, err := filepath.Glob(usageCounterStatePath(dataDir) + ".tmp*"); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
}

func generateUsageSaltHex() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// saveUsageCounterStateIfAllowed persists counter state only if opt-out is still false.
func (a *App) saveUsageCounterStateIfAllowed(dataDir string, st usageCounterDiskState) bool {
	if a == nil || strings.TrimSpace(dataDir) == "" {
		return false
	}
	a.usageCounterStateMu.Lock()
	defer a.usageCounterStateMu.Unlock()
	a.mu.Lock()
	optOut := a.state.Settings.UsageCounterOptOut
	a.mu.Unlock()
	if optOut {
		removeUsageCounterFiles(dataDir)
		return false
	}
	_ = saveUsageCounterState(dataDir, st)
	return true
}

// SetUsageCounterOptOut persists the 1-tap usage counter opt-out setting and removes
// local counter state (including the random salt) immediately under lock when opted out.
func (a *App) SetUsageCounterOptOut(optOut bool) (config.AppSettings, error) {
	if a == nil || a.store == nil {
		return config.AppSettings{}, errors.New("app store unavailable")
	}
	a.usageCounterStateMu.Lock()
	defer a.usageCounterStateMu.Unlock()
	a.mu.Lock()
	a.state.Settings.UsageCounterOptOut = optOut
	s := a.state.Settings
	err := a.store.Save(a.state)
	dataDir := a.store.DataDir()
	a.mu.Unlock()
	if err != nil {
		return s, err
	}
	if optOut && dataDir != "" {
		removeUsageCounterFiles(dataDir)
	}
	a.emitStateChanged()
	return s, nil
}

func (a *App) maybePingUsageCounterAsync() {
	if !usageCounterInFlight.CompareAndSwap(false, true) {
		return
	}
	defer usageCounterInFlight.Store(false)
	_ = a.performUsageCounterPing()
}

func (a *App) performUsageCounterPing() bool {
	if a == nil || a.store == nil {
		return false
	}
	a.mu.Lock()
	optOut := a.state.Settings.UsageCounterOptOut
	dataDir := a.store.DataDir()
	bgCtx := a.bgCtx
	a.mu.Unlock()
	if optOut || strings.TrimSpace(dataDir) == "" {
		return false
	}

	usageCounterMu.RLock()
	endpoint := strings.TrimSpace(usageCounterEndpoint)
	client := usageCounterClient
	nowFn := usageCounterNowFn
	osMajorFn := usageCounterOSMajorFn
	allowTestHTTP := usageCounterAllowTestH
	usageCounterMu.RUnlock()

	if endpoint == "" {
		return false
	}

	nowUnix := nowFn().Unix()
	a.usageCounterStateMu.Lock()
	st := loadUsageCounterState(dataDir)
	a.usageCounterStateMu.Unlock()

	if !isValidUsageEndpointURL(endpoint, allowTestHTTP) {
		st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}
	if st.NextPingUnix > nowUnix {
		return false
	}
	if len(st.InstallSalt) != 64 {
		salt, err := generateUsageSaltHex()
		if err != nil {
			st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
			a.saveUsageCounterStateIfAllowed(dataDir, st)
			return false
		}
		st.InstallSalt = salt
	}

	body, err := buildUsageCounterPayload(st.InstallSalt, AppVersion, osMajorFn(), nowUnix)
	if err != nil {
		st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}

	reqCtx := bgCtx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := client.Do(req)
	if err != nil {
		st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}
	defer resp.Body.Close()

	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, usageCounterMaxResponseBytes))
	if resp.StatusCode == http.StatusTooManyRequests {
		st.NextPingUnix = nowUnix + parseUsageRetryAfterSec(resp.Header.Get("Retry-After"))
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
		st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}

	var parsed usageCounterResp
	if err := json.Unmarshal(respBytes, &parsed); err != nil || !parsed.OK {
		st.NextPingUnix = nowUnix + usageCounterMinNextPingSec
		a.saveUsageCounterStateIfAllowed(dataDir, st)
		return false
	}
	nextDelay := usageCounterDefaultNextPingSec
	if parsed.NextPingSec > 0 {
		nextDelay = clampUsageNextPingSec(parsed.NextPingSec)
	}
	st.NextPingUnix = nowUnix + nextDelay
	return a.saveUsageCounterStateIfAllowed(dataDir, st)
}
