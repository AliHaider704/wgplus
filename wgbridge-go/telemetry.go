package wgbridge

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

type clientStatEntry struct {
	label        string
	activeConns  atomic.Int64
	rxBytes      atomic.Uint64
	txBytes      atomic.Uint64
	lastSeenUnix atomic.Int64
}

type clientTrafficStat struct {
	Label        string `json:"label"`
	ActiveConns  int64  `json:"activeConns"`
	RxBytes      uint64 `json:"rxBytes"`
	TxBytes      uint64 `json:"txBytes"`
	LastSeenUnix int64  `json:"lastSeenUnix"`
}

type detailedTunnelStats struct {
	Running              bool                `json:"running"`
	KillSwitch           bool                `json:"killSwitch"`
	SocksPort            int                 `json:"socksPort"`
	HttpPort             int                 `json:"httpPort"`
	RxBytes              uint64              `json:"rxBytes"`
	TxBytes              uint64              `json:"txBytes"`
	RxBps                uint64              `json:"rxBps"`
	TxBps                uint64              `json:"txBps"`
	HandshakeAgeSec      int64               `json:"handshakeAgeSec"`
	LastHandshakeUnix    int64               `json:"lastHandshakeUnix"`
	ActiveTcpConns       int64               `json:"activeTcpConns"`
	ActiveUdpAssocs      int64               `json:"activeUdpAssocs"`
	BlockedLocalAttempts uint64              `json:"blockedLocalAttempts"`
	HandshakeHealthy     bool                `json:"handshakeHealthy"`
	SocksAuthRejectCount int64               `json:"socksAuthRejectCount"`
	ResolvedEndpoint     string              `json:"resolvedEndpoint"`
	ActiveMtu            int                 `json:"activeMtu"`
	ActiveTransport      string              `json:"activeTransport"`
	ActiveChannels       int                 `json:"activeChannels"`
	Clients              []clientTrafficStat `json:"clients"`
}

var (
	activeTcpConns       atomic.Int64
	activeUdpAssocs      atomic.Int64
	blockedLocalAttempts atomic.Uint64
	currentRxBps         atomic.Uint64
	currentTxBps         atomic.Uint64
	peakRxBps            atomic.Uint64
	peakTxBps            atomic.Uint64
	lastStatsQueryUnix   atomic.Int64
	cachedUnixSec        atomic.Int64
	statsWakeCh          = make(chan struct{}, 1)

	clientStatsMu  sync.RWMutex
	clientStatsMap = make(map[string]*clientStatEntry)
)

func getCachedUnixSec() int64 {
	if v := cachedUnixSec.Load(); v > 0 {
		return v
	}
	now := time.Now().Unix()
	cachedUnixSec.Store(now)
	return now
}

func markStatsQueried() {
	lastStatsQueryUnix.Store(time.Now().Unix())
	select {
	case statsWakeCh <- struct{}{}:
	default:
	}
}

func updatePeakAtomic(target *atomic.Uint64, val uint64) {
	for {
		cur := target.Load()
		if val <= cur {
			return
		}
		if target.CompareAndSwap(cur, val) {
			return
		}
	}
}

func normalizeClientLabel(label string) string {
	trimmed := strings.TrimSpace(label)
	if trimmed == "" {
		return "local-client"
	}
	return trimmed
}

func getOrCreateClientStat(label string) *clientStatEntry {
	key := normalizeClientLabel(label)
	clientStatsMu.RLock()
	ent, ok := clientStatsMap[key]
	clientStatsMu.RUnlock()
	if ok {
		return ent
	}

	clientStatsMu.Lock()
	ent, ok = clientStatsMap[key]
	if !ok {
		ent = &clientStatEntry{label: key}
		clientStatsMap[key] = ent
	}
	clientStatsMu.Unlock()
	return ent
}

func trackClientConnStart(label string) *clientStatEntry {
	ent := getOrCreateClientStat(label)
	ent.activeConns.Add(1)
	now := time.Now().Unix()
	cachedUnixSec.Store(now)
	ent.lastSeenUnix.Store(now)
	return ent
}

func trackClientConnEnd(ent *clientStatEntry) {
	if ent == nil {
		return
	}
	if v := ent.activeConns.Add(-1); v < 0 {
		ent.activeConns.Store(0)
	}
}

func recordClientRx(ent *clientStatEntry, n int) {
	if ent == nil || n <= 0 {
		return
	}
	ent.rxBytes.Add(uint64(n))
	ent.lastSeenUnix.Store(getCachedUnixSec())
}

func recordClientTx(ent *clientStatEntry, n int) {
	if ent == nil || n <= 0 {
		return
	}
	ent.txBytes.Add(uint64(n))
	ent.lastSeenUnix.Store(getCachedUnixSec())
}

// ResetClientTelemetry clears accumulated per-client traffic counters and blocked attempt totals.
func ResetClientTelemetry() {
	blockedLocalAttempts.Store(0)
	clientStatsMu.Lock()
	clientStatsMap = make(map[string]*clientStatEntry)
	clientStatsMu.Unlock()
}

func readProxyClientTotals() (uint64, uint64) {
	clientStatsMu.RLock()
	defer clientStatsMu.RUnlock()
	var totalRx, totalTx uint64
	for label, ent := range clientStatsMap {
		if label == "android" || ent == nil {
			continue
		}
		totalRx += ent.rxBytes.Load()
		totalTx += ent.txBytes.Load()
	}
	return totalRx, totalTx
}

func tunnelBandwidthSamplerLoop(ctx context.Context, dev *device.Device, masque *masqueSession) {
	ticker := time.NewTicker(1 * time.Second)
	tickerActive := true
	defer func() {
		ticker.Stop()
		currentRxBps.Store(0)
		currentTxBps.Store(0)
	}()

	cachedUnixSec.Store(time.Now().Unix())
	lastRx, lastTx, _ := readActiveTotalsForSession(dev, masque)
	lastTick := time.Now()

	for {
		nowUnix := time.Now().Unix()
		cachedUnixSec.Store(nowUnix)
		lastQ := lastStatsQueryUnix.Load()
		idleUi := lastQ == 0 || (nowUnix-lastQ) > 5
		if (backgroundPowerMode.Load() && !desktopModeFlag.Load()) || idleUi {
			if tickerActive {
				ticker.Stop()
				tickerActive = false
			}
			currentRxBps.Store(0)
			currentTxBps.Store(0)
			wakeCh := getBgPowerWakeCh()
			select {
			case <-ctx.Done():
				return
			case <-statsWakeCh:
			case <-wakeCh:
			}
			if !isActiveSession(dev, masque) {
				return
			}
			cachedUnixSec.Store(time.Now().Unix())
			lastRx, lastTx, _ = readActiveTotalsForSession(dev, masque)
			lastTick = time.Now()
			ticker.Reset(1 * time.Second)
			tickerActive = true
			continue
		}
		if !tickerActive {
			ticker.Reset(1 * time.Second)
			tickerActive = true
		}
		wakeCh := getBgPowerWakeCh()
		select {
		case <-ctx.Done():
			return
		case <-statsWakeCh:
			continue
		case <-wakeCh:
			continue
		case now := <-ticker.C:
			if !isActiveSession(dev, masque) {
				return
			}
			cachedUnixSec.Store(now.Unix())
			rx, tx, _ := readActiveTotalsForSession(dev, masque)
			elapsed := now.Sub(lastTick).Seconds()
			if elapsed > 0.05 {
				var rBps, tBps uint64
				if rx >= lastRx {
					rBps = uint64(float64(rx-lastRx) / elapsed)
				}
				if tx >= lastTx {
					tBps = uint64(float64(tx-lastTx) / elapsed)
				}
				currentRxBps.Store(rBps)
				currentTxBps.Store(tBps)
				updatePeakAtomic(&peakRxBps, rBps)
				updatePeakAtomic(&peakTxBps, tBps)
			}
			lastRx, lastTx = rx, tx
			lastTick = now
		}
	}
}

// GetDetailedStatsJSON returns a JSON snapshot of live tunnel throughput, handshake age,
// active TCP/UDP sessions, blocked loopback attempts, and per-client traffic breakdown.
func GetDetailedStatsJSON() string {
	markStatsQueried()
	mu.Lock()
	dev := activeDev
	masqueSess := activeMasque
	isUp := running && muxListener != nil && (dev != nil || masqueSess != nil)
	ks := muxKillSwitch
	sPort := muxPort
	hPort := httpProxyPort
	resolvedEp := activeResolvedEp
	curMtu := activeMtu
	trans := activeTransport
	chCount := len(activeWorkers)
	if chCount == 0 && isUp {
		chCount = 1
	}
	mu.Unlock()

	var rxBytes, txBytes uint64
	var hsUnix int64
	var hsAge int64 = -1
	if isUp {
		rawRx, rawTx, hs := readActiveTotalsForSession(dev, masqueSess)
		rxBytes = rawRx
		txBytes = rawTx
		hsUnix = hs
		if hs > 0 {
			age := time.Now().Unix() - hs
			if age < 0 {
				age = 0
			}
			hsAge = age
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

	sort.Slice(clients, func(i, j int) bool {
		if clients[i].ActiveConns != clients[j].ActiveConns {
			return clients[i].ActiveConns > clients[j].ActiveConns
		}
		ti := clients[i].RxBytes + clients[i].TxBytes
		tj := clients[j].RxBytes + clients[j].TxBytes
		if ti != tj {
			return ti > tj
		}
		return clients[i].Label < clients[j].Label
	})

	snap := detailedTunnelStats{
		Running:              isUp,
		KillSwitch:           ks,
		SocksPort:            sPort,
		HttpPort:             hPort,
		RxBytes:              rxBytes,
		TxBytes:              txBytes,
		RxBps:                currentRxBps.Load(),
		TxBps:                currentTxBps.Load(),
		HandshakeAgeSec:      hsAge,
		LastHandshakeUnix:    hsUnix,
		ActiveTcpConns:       activeTcpConns.Load(),
		ActiveUdpAssocs:      activeUdpAssocs.Load(),
		BlockedLocalAttempts: blockedLocalAttempts.Load(),
		HandshakeHealthy:     IsHandshakeHealthy(),
		SocksAuthRejectCount: GetSocksAuthRejectCount(),
		ResolvedEndpoint:     resolvedEp,
		ActiveMtu:            curMtu,
		ActiveTransport:      trans,
		ActiveChannels:       chCount,
		Clients:              clients,
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return "{}"
	}
	return string(raw)
}
