package wgbridge

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	diagMaxEntries      = 512
	diagErrorMaxEntries = 256
	backupFormatV1      = "wgplus-backup-v1"
)

type diagEntry struct {
	Timestamp string `json:"ts"`
	Category  string `json:"cat"`
	Code      string `json:"code"`
	Message   string `json:"msg"`
}

type compactDiagEntry struct {
	Timestamp string `json:"ts"`
	LastTs    string `json:"lastTs,omitempty"`
	Count     int    `json:"count,omitempty"`
	Category  string `json:"cat"`
	Code      string `json:"code"`
	Message   string `json:"msg"`
}

type endpointScoreEntry struct {
	Transport string `json:"transport"`
	Port      int    `json:"port"`
	Attempts  uint64 `json:"attempts"`
	Ok        uint64 `json:"ok"`
	Fails     uint64 `json:"fails"`
	LastRttMs int64  `json:"lastRttMs"`
	LastErr   string `json:"lastErr,omitempty"`
}

var (
	diagMu           sync.Mutex
	diagEntries      []diagEntry
	diagErrorEntries []diagEntry

	endpointScoreMu  sync.Mutex
	endpointScoreMap = make(map[string]*endpointScoreEntry)

	udpSocketsOpened     atomic.Uint64
	udpPacketsTx         atomic.Uint64
	udpPacketsRx         atomic.Uint64
	udpGuardDrops        atomic.Uint64
	udpSendErrors        atomic.Uint64
	udpIpv6DialFastFails atomic.Uint64
	watchdogRecoveries   atomic.Uint64

	diagSecretKVRe     = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])((?:private_?key|preshared_?key|(?:(?:socks|proxy|shared)_?)?(?:pass(?:word|phrase)?|secret|token)|(?:proxy|shared)_?auth|auth)\s*[:=]\s*)([^\s,;]+)`)
	diagB64KeyRe       = regexp.MustCompile(`[A-Za-z0-9+/]{42,44}=`)
	diagHexKeyRe       = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	diagPublicIpPortRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b`)
)

func sanitizeDiagMessage(msg string) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		return ""
	}
	s = diagSecretKVRe.ReplaceAllString(s, "${1}${2}[REDACTED]")
	s = diagPublicIpPortRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "127.") {
			return m
		}
		return "[IP_PORT_REDACTED]"
	})
	s = diagB64KeyRe.ReplaceAllString(s, "[KEY_REDACTED]")
	s = diagHexKeyRe.ReplaceAllString(s, "[HEX_KEY_REDACTED]")
	if len(s) > 360 {
		s = s[:360] + "..."
	}
	return s
}

func isDiagErrorOrWarn(category, code string) bool {
	u := strings.ToUpper(category + "/" + code)
	for _, tok := range []string{
		"ERR", "FAIL", "WARN", "REJECT", "STALL", "DROP",
		"BLACKHOLE", "TIMEOUT", "DENY", "MISMATCH", "EXHAUSTED",
		"PANIC", "CRASH", "CLAMP", "ABORT", "THROTTLED", "FALLBACK",
	} {
		if strings.Contains(u, tok) {
			return true
		}
	}
	return false
}

func compactDiagEntries(entries []diagEntry, maxOut int) []compactDiagEntry {
	if len(entries) == 0 {
		return []compactDiagEntry{}
	}
	out := make([]compactDiagEntry, 0, len(entries))
	for _, e := range entries {
		if n := len(out); n > 0 && out[n-1].Category == e.Category && out[n-1].Code == e.Code && out[n-1].Message == e.Message {
			if out[n-1].Count == 0 {
				out[n-1].Count = 1
			}
			out[n-1].Count++
			out[n-1].LastTs = e.Timestamp
			continue
		}
		out = append(out, compactDiagEntry{
			Timestamp: e.Timestamp,
			Count:     1,
			Category:  e.Category,
			Code:      e.Code,
			Message:   sanitizeDiagMessage(e.Message),
		})
	}
	if maxOut > 0 && len(out) > maxOut {
		out = out[len(out)-maxOut:]
	}
	return out
}

// RecordEndpointScore records privacy-safe per-transport/port dial metrics (never stores raw IPs).
func RecordEndpointScore(transport, endpoint string, ok bool, rttMs int64, errMsg string) {
	tr := strings.TrimSpace(transport)
	if tr == "" {
		tr = "unknown"
	}
	port := 0
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint)); err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
			port = p
		}
	}
	key := tr + "|" + strconv.Itoa(port)
	endpointScoreMu.Lock()
	ent, exists := endpointScoreMap[key]
	if !exists {
		if len(endpointScoreMap) >= 32 {
			clear(endpointScoreMap)
		}
		ent = &endpointScoreEntry{Transport: tr, Port: port}
		endpointScoreMap[key] = ent
	}
	ent.Attempts++
	if ok {
		ent.Ok++
		if rttMs > 0 {
			ent.LastRttMs = rttMs
		}
	} else {
		ent.Fails++
		if strings.TrimSpace(errMsg) != "" {
			ent.LastErr = sanitizeDiagMessage(errMsg)
		}
	}
	endpointScoreMu.Unlock()
}

func snapshotEndpointScoreboard() []endpointScoreEntry {
	endpointScoreMu.Lock()
	out := make([]endpointScoreEntry, 0, len(endpointScoreMap))
	for _, ent := range endpointScoreMap {
		out = append(out, *ent)
	}
	endpointScoreMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Attempts != out[j].Attempts {
			return out[i].Attempts > out[j].Attempts
		}
		if out[i].Transport != out[j].Transport {
			return out[i].Transport < out[j].Transport
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

// RecordDiag appends a sanitized diagnostic event into the bounded in-memory ring buffer
// and mirrors error/warning/anomaly events into the dedicated error ring buffer.
func RecordDiag(category, code, message string) {
	cat := strings.TrimSpace(category)
	cd := strings.TrimSpace(code)
	entry := diagEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Category:  cat,
		Code:      cd,
		Message:   sanitizeDiagMessage(message),
	}
	isErr := isDiagErrorOrWarn(cat, cd)
	diagMu.Lock()
	if len(diagEntries) >= diagMaxEntries {
		copy(diagEntries, diagEntries[1:])
		diagEntries[len(diagEntries)-1] = entry
	} else {
		diagEntries = append(diagEntries, entry)
	}
	if isErr {
		if len(diagErrorEntries) >= diagErrorMaxEntries {
			copy(diagErrorEntries, diagErrorEntries[1:])
			diagErrorEntries[len(diagErrorEntries)-1] = entry
		} else {
			diagErrorEntries = append(diagErrorEntries, entry)
		}
	}
	diagMu.Unlock()
}

// GetDiagnosticsJSON returns all buffered Go engine diagnostic events as a JSON array.
func GetDiagnosticsJSON() string {
	diagMu.Lock()
	snapshot := make([]diagEntry, len(diagEntries))
	copy(snapshot, diagEntries)
	diagMu.Unlock()

	raw, err := json.Marshal(snapshot)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// ClearDiagnostics clears the diagnostic and error ring buffers and resets telemetry counters.
func ClearDiagnostics() {
	diagMu.Lock()
	diagEntries = nil
	diagErrorEntries = nil
	diagMu.Unlock()
	endpointScoreMu.Lock()
	clear(endpointScoreMap)
	endpointScoreMu.Unlock()
	udpGuardDrops.Store(0)
	udpSendErrors.Store(0)
	udpIpv6DialFastFails.Store(0)
	watchdogRecoveries.Store(0)
	peakRxBps.Store(0)
	peakTxBps.Store(0)
}

// GetUdpTelemetryJSON returns real-time Full-Cone UDP ASSOCIATE and watchdog counters as JSON.
func GetUdpTelemetryJSON() string {
	payload := map[string]any{
		"activeTcpConns":       activeTcpConns.Load(),
		"activeUdpAssocs":      activeUdpAssocs.Load(),
		"activeProxyStreams":   getActiveProxyStreamCount(),
		"blockedLocalAttempts": blockedLocalAttempts.Load(),
		"udpSocketsOpened":     udpSocketsOpened.Load(),
		"udpPacketsTx":         udpPacketsTx.Load(),
		"udpPacketsRx":         udpPacketsRx.Load(),
		"udpGuardDrops":        udpGuardDrops.Load(),
		"udpSendErrors":        udpSendErrors.Load(),
		"udpIpv6FastFails":     udpIpv6DialFastFails.Load(),
		"watchdogRecoveries":   watchdogRecoveries.Load(),
		"recoveryEpoch":        GetRecoveryEpoch(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// BuildEngineDiagnosticsBundleJSON returns a single privacy-safe JSON snapshot containing live
// detailed tunnel state (endpoint port only, zero raw peer IP/host), UDP & watchdog counters,
// VoIP relay packet counters, and the latest Go ring-buffer entries.
func BuildEngineDiagnosticsBundleJSON() string {
	markStatsQueried()
	mu.Lock()
	dev := activeDev
	masque := activeMasque
	isUp := running && muxListener != nil && (dev != nil || masque != nil)
	ks := muxKillSwitch
	sPort := muxPort
	hPort := httpProxyPort
	epPort := 0
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(activeResolvedEp)); err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
			epPort = p
		}
	}
	mtu := activeMtu
	keepAlive := activeKeepAlive
	activeTrans := activeTransport
	sMode := activeStripingMode
	targetCh := activeTargetChannels
	chCount := len(activeWorkers)
	workersCopy := append([]*stripedWorker(nil), activeWorkers...)
	var uptimeSec int64
	if isUp && !activeStartTime.IsZero() {
		uptimeSec = int64(time.Since(activeStartTime).Seconds())
		if uptimeSec < 0 {
			uptimeSec = 0
		}
	}
	mu.Unlock()

	nowUnix := time.Now().Unix()
	workersSnap := make([]map[string]any, 0, len(workersCopy))
	for idx, w := range workersCopy {
		if w == nil {
			continue
		}
		wTransport := "warp-awg"
		if w.masque != nil {
			if w.masque.useH2 {
				wTransport = "masque-h2"
			} else {
				wTransport = "masque-h3"
			}
		}
		wEpPort := 0
		if _, portStr, err := net.SplitHostPort(strings.TrimSpace(w.endpoint)); err == nil {
			if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
				wEpPort = p
			}
		}
		var wRx, wTx uint64
		var wHs int64
		if w.dev != nil {
			wRx, wTx, wHs = readDeviceCounters(w.dev)
		} else if w.masque != nil {
			wRx, wTx, wHs = w.masque.stats()
		}
		wHsAge := int64(-1)
		if wHs > 0 {
			wHsAge = nowUnix - wHs
			if wHsAge < 0 {
				wHsAge = 0
			}
		}
		wMtu := mtu
		if w.tun != nil {
			if m, mErr := w.tun.MTU(); mErr == nil && m > 0 {
				wMtu = m
			}
		}
		cdRem := w.cooldownUntil.Load() - nowUnix
		if cdRem < 0 {
			cdRem = 0
		}
		workersSnap = append(workersSnap, map[string]any{
			"idx":            idx,
			"role":           w.role,
			"transport":      wTransport,
			"epPort":         wEpPort,
			"mtu":            wMtu,
			"hsAgeSec":       wHsAge,
			"rxBytes":        wRx,
			"txBytes":        wTx,
			"inFlightTcp":    w.inFlightTcp.Load(),
			"dialFails":      w.dialFails.Load(),
			"ewmaRttMs":      w.ewmaRttMs.Load(),
			"ttfbStalls":     w.ttfbStalls.Load(),
			"cooldownRemSec": cdRem,
			"healthy":        isStripedWorkerHealthy(w, nowUnix),
		})
	}

	var rxBytes, txBytes uint64
	var hsAge int64 = -1
	if isUp {
		totalRx, totalTx, hs := readActiveTotalsForSession(dev, masque)
		rxBytes = totalRx
		txBytes = totalTx
		if hs > 0 {
			hsAge = nowUnix - hs
			if hsAge < 0 {
				hsAge = 0
			}
		}
	}

	clientStatsMu.RLock()
	clients := make([]clientTrafficStat, 0, len(clientStatsMap))
	for _, ent := range clientStatsMap {
		clients = append(clients, clientTrafficStat{
			Label:        ent.label,
			ActiveConns:  ent.activeConns.Load(),
			RxBytes:      ent.rxBytes.Load(),
			TxBytes:      ent.txBytes.Load(),
			LastSeenUnix: ent.lastSeenUnix.Load(),
		})
	}
	clientStatsMu.RUnlock()

	diagMu.Lock()
	ringRaw := append([]diagEntry(nil), diagEntries...)
	errRaw := append([]diagEntry(nil), diagErrorEntries...)
	diagMu.Unlock()
	ringCopy := compactDiagEntries(ringRaw, 240)
	errCopy := compactDiagEntries(errRaw, 80)

	var memStats goruntime.MemStats
	goruntime.ReadMemStats(&memStats)

	arb := getArbiterDecisionSnapshot()
	var verifySummary map[string]any
	if lv := getLastVerifySnapshot(); lv != nil {
		verifySummary = map[string]any{
			"ok":          lv.Ok,
			"exitOk":      lv.ExitIP != "",
			"country":     lv.Country,
			"exitRttMs":   lv.ExitRttMs,
			"exitError":   sanitizeDiagMessage(lv.ExitError),
			"udpOk":       lv.UdpOk,
			"udpRttMs":    lv.UdpRttMs,
			"udpError":    sanitizeDiagMessage(lv.UdpError),
			"dcLatencies": lv.DcLatencies,
		}
	}

	bundle := map[string]any{
		"detailed": map[string]any{
			"running":                  isUp,
			"killSwitch":               ks,
			"socksPort":                sPort,
			"httpPort":                 hPort,
			"rxBytes":                  rxBytes,
			"txBytes":                  txBytes,
			"rxBps":                    currentRxBps.Load(),
			"txBps":                    currentTxBps.Load(),
			"hsAgeSec":                 hsAge,
			"handshakeHealthy":         IsHandshakeHealthy(),
			"socksAuthRejectCount":     GetSocksAuthRejectCount(),
			"socksEofAborts":           socksEofAborts.Load(),
			"socksMissingMethod":       socksMissingMethodCount.Load(),
			"socksBadPassword":         socksBadPasswordCount.Load(),
			"socksAuthTarpitted":       socksAuthTarpitted.Load(),
			"socksAuthStormActive":     isAuthStormActive(),
			"auxHedgedDials":           auxHedgedDials.Load(),
			"activeMtu":                mtu,
			"activeKeepAlive":          keepAlive,
			"activeTransport":          activeTrans,
			"stripingMode":             sMode,
			"activeChannels":           chCount,
			"targetChannels":           targetCh,
			"stripingLockedByConflict": externalConflictLock.Load(),
			"backgroundPowerMode":      backgroundPowerMode.Load(),
			"hostLinkMtu":              hostLinkMTU.Load(),
			"hostOuterVpn":             hostOuterVpn.Load(),
			"uptimeSec":                uptimeSec,
			"endpointPort":             epPort,
			"clients":                  clients,
		},
		"tcpDialStats": getTcpDialTelemetrySnapshot(),
		"throughput": map[string]any{
			"curRxBps":      currentRxBps.Load(),
			"curTxBps":      currentTxBps.Load(),
			"peakRxBps":     peakRxBps.Load(),
			"peakTxBps":     peakTxBps.Load(),
			"h3TxErrs":      masqueH3TxErrs.Load(),
			"h3RxErrs":      masqueH3RxErrs.Load(),
			"h2TxErrs":      masqueH2TxErrs.Load(),
			"h2RxErrs":      masqueH2RxErrs.Load(),
			"dgramClamps":   masqueDgramClamps.Load(),
			"warmEndpoints": getWarmEndpointCount(),
		},
		"dohStats":           getDohTelemetrySnapshot(),
		"endpointScoreboard": snapshotEndpointScoreboard(),
		"runtime": map[string]any{
			"goVersion":   goruntime.Version(),
			"goroutines":  goruntime.NumGoroutine(),
			"heapAllocMB": float64(memStats.HeapAlloc) / (1024.0 * 1024.0),
			"sysMB":       float64(memStats.Sys) / (1024.0 * 1024.0),
			"numGC":       memStats.NumGC,
		},
		"udpTelemetry": map[string]any{
			"activeTcpConns":       activeTcpConns.Load(),
			"activeUdpAssocs":      activeUdpAssocs.Load(),
			"activeProxyStreams":   getActiveProxyStreamCount(),
			"blockedLocalAttempts": blockedLocalAttempts.Load(),
			"udpSocketsOpened":     udpSocketsOpened.Load(),
			"udpPacketsTx":         udpPacketsTx.Load(),
			"udpPacketsRx":         udpPacketsRx.Load(),
			"udpGuardDrops":        udpGuardDrops.Load(),
			"udpSendErrors":        udpSendErrors.Load(),
			"udpIpv6FastFails":     udpIpv6DialFastFails.Load(),
			"watchdogRecoveries":   watchdogRecoveries.Load(),
			"recoveryEpoch":        GetRecoveryEpoch(),
			"voipLowTrafficCloses": GetVoipLowTrafficCloseCount(),
		},
		"workers": workersSnap,
		"arbiter": map[string]any{
			"mode":             arb.Mode,
			"chosen":           arb.Chosen,
			"warpRttMs":        arb.WarpRttMs,
			"masqueRttMs":      arb.MasqueRttMs,
			"reason":           arb.Reason,
			"evictedAux":       evictedAuxCount.Load(),
			"autoFailovers":    autoFailoverCount.Load(),
			"masqueQuicErrors": masqueQuicErrCount.Load(),
			"mtuStepDowns":     mtuStepDownCount.Load(),
		},
		"voipRelays":  getVoipRelaysDiagSnapshot(),
		"errorBuffer": errCopy,
		"ringBuffer":  ringCopy,
	}
	if verifySummary != nil {
		bundle["lastVerify"] = verifySummary
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

type backupV1Envelope struct {
	Format     string `json:"format"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// EncryptBackupV1 encrypts a UTF-8 JSON backup using Argon2id (t=2, m=64MB, p=4) + AES-256-GCM
// in the exact wgplus-backup-v1 format used by Windows desktop for cross-platform portability.
func EncryptBackupV1(plaintextJSON, passphrase string) (string, error) {
	if len(passphrase) < 4 {
		return "", errors.New("passphrase must be at least 4 characters")
	}
	if strings.TrimSpace(plaintextJSON) == "" {
		return "", errors.New("backup payload is empty")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(passphrase), salt, 2, 64*1024, 4, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(plaintextJSON), []byte(backupFormatV1))
	env := backupV1Envelope{
		Format:     backupFormatV1,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// DecryptBackupV1 decrypts a wgplus-backup-v1 Argon2id + AES-256-GCM encrypted backup envelope.
func DecryptBackupV1(envelopeJSON, passphrase string) (string, error) {
	if len(passphrase) < 1 {
		return "", errors.New("passphrase is required")
	}
	var env backupV1Envelope
	if err := json.Unmarshal([]byte(envelopeJSON), &env); err != nil {
		return "", errors.New("invalid encrypted backup format")
	}
	if env.Format != backupFormatV1 {
		return "", errors.New("unsupported backup format")
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) < 8 {
		return "", errors.New("corrupt backup salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return "", errors.New("corrupt backup nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return "", errors.New("corrupt backup ciphertext")
	}
	key := argon2.IDKey([]byte(passphrase), salt, 2, 64*1024, 4, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", errors.New("invalid backup nonce size")
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(backupFormatV1))
	if err != nil {
		return "", errors.New("wrong passphrase or tampered backup")
	}
	return string(plain), nil
}
