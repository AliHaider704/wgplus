package wgbridge

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

const (
	defaultMTU               = 1280
	minMTU                   = 1280
	nestedMinMTU             = 1200
	warpCompactMTU           = 1120
	maxMTU                   = 1420
	maxUdpSessionsCap        = 64
	desktopMaxUdpSessionsCap = 256
	tcpCopyBufSize           = 256 * 1024
	desktopTcpCopyBufSize    = 512 * 1024
	udpSocketBufSize         = 8 * 1024 * 1024
	desktopUdpSocketBufSize  = 16 * 1024 * 1024
)

type stripedWorker struct {
	tnet                 *fastNet
	tun                  *fastNetTun
	dev                  *device.Device
	masque               *masqueSession
	role                 string
	endpoint             string
	singleHandshakeRttMs int64
	inFlightTcp          atomic.Int64
	cooldownUntil        atomic.Int64
	dialFails            atomic.Int64
	lastProbeRx          atomic.Uint64
	stalledSince         atomic.Int64
	ewmaRttMs            atomic.Int64
	ttfbStalls           atomic.Int32
	lastRxNano           atomic.Int64
	lastSuccessNano      atomic.Int64
}

type warmEndpointEntry struct {
	Endpoint      string `json:"endpoint"`
	AvgRttMs      int64  `json:"avgRttMs"`
	Successes     int    `json:"successes"`
	UpdatedAt     int64  `json:"updatedAt"`
	NetSig        string `json:"netSig,omitempty"`
	Fails         int    `json:"fails,omitempty"`
	CooldownUntil int64  `json:"cooldownUntil,omitempty"`
}

var (
	errTunnelCancelled = errors.New("tunnel startup cancelled")

	mu                       sync.Mutex
	startMu                  sync.Mutex
	startCtrlMu              sync.Mutex
	activeStartCancels       = make(map[int64]context.CancelFunc)
	cancelledThroughEpoch    atomic.Int64
	nextInternalEpoch        atomic.Int64
	pendingStartupEpochs     = make(map[int64]struct{})
	lastTransportSwitchAt    atomic.Int64
	roamArbitrateInFlight      atomic.Bool
	warpToMasqueFailoverInFlight atomic.Bool
	rebindMu                 sync.Mutex
	testStartPreRaceHook     func(ctx context.Context, epoch int64) error
	testStartPreCommitHook   func(ctx context.Context, epoch int64)
	h2ProbeMu                sync.Mutex
	lastH2ToH3ProbeAt        time.Time
	warmEndpointMu           sync.Mutex
	warmEndpointPool         = make(map[string]warmEndpointEntry)
	lastForceHopAt           time.Time
	lastAppliedResolvedEp    string
	socksAuthRejectCount     atomic.Int64
	socksEofAborts           atomic.Int64
	socksMissingMethodCount  atomic.Int64
	socksBadPasswordCount    atomic.Int64
	activeDev                *device.Device
	activeMasque             *masqueSession
	activeMasqueAtomic       atomic.Bool
	activeMasqueH2Atomic     atomic.Bool
	externalConflictLock     atomic.Bool
	activeTargetChannels     int
	activeWorkers            []*stripedWorker
	stripeCursor             atomic.Uint64
	activeTransport          string
	activeStripingMode       string
	activePrivHex            string
	activeClientAddrs        []netip.Addr
	activeDnsAddrs           []netip.Addr
	activeAwgCfg             AwgConfig
	activeTun                *fastNetTun
	activeCtx                context.Context
	activeCancel             context.CancelFunc
	activeTnet               *fastNet
	activePort               int
	activePeerPubHex         string
	activePskHex             string
	activeResolvedEp         string
	activeRawEp              string
	activeUseDoH             bool
	activeKeepAlive          int
	activeMtu                int
	activeAwgS4              int
	activeMaxMtuCap          int
	activeStartTime          time.Time
	mtuCalibGen              atomic.Uint64
	handshakeInitMu          sync.Mutex
	lastHandshakeInitAt      time.Time
	baseRxBytes              uint64
	baseTxBytes              uint64
	running                  bool
	muxListener              net.Listener
	muxPort                  int
	muxKillSwitch            bool
	muxStartupPend           bool
	muxNotifyCh              chan struct{}
	preferredMuxPorts        = []int{48729, 48730, 48731, 48732, 0}
	preferredMuxPortOverride int
	recoveryEpoch            atomic.Int64
	tunnelStartEpoch         atomic.Uint64
	hostLinkApplySig         atomic.Uint64
	hostLinkMTU              atomic.Int32
	hostOuterVpn             atomic.Bool
	lastOuterVpnRebindNano   atomic.Int64
	lastPeerRxAtNano         atomic.Int64
	lastTrackedRxBytes       atomic.Uint64
	lastTrackedHsSec         atomic.Int64
	watchdogStalled          atomic.Bool
	lastProactiveRekeyNano   atomic.Int64
	backgroundPowerMode      atomic.Bool
	bgPowerNotifyMu          sync.Mutex
	bgPowerWakeCh            = make(chan struct{})
	routeCheckCacheMu        sync.Mutex
	routeCheckCachedIP       string
	routeCheckCachedIsolated bool
	routeCheckCachedAt       time.Time

	socksAuthMu           sync.RWMutex
	socksAuthUser         string
	socksAuthPass         string
	socksExtraPasses      []string
	socksAuthSnap         atomic.Pointer[socksAuthSnapshot]
	lastSocksAuthDiagNano atomic.Int64
	auxHedgedDials        atomic.Uint64
	stallNotifyCh         = make(chan struct{}, 1)
	auxRewarmLastNano     atomic.Int64
	auxRewarmFailures     atomic.Int32
	auxRewarmInFlight     atomic.Bool
	auxMaintainInFlight   atomic.Bool
	watchdogConsecFails   atomic.Int32
	watchdogOffline       atomic.Bool

	proxyStreamsMu     sync.Mutex
	nextProxyStreamID  uint64
	activeProxyStreams = make(map[uint64]func())

	tcpCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, tcpCopyBufSize)
			return &b
		},
	}

	desktopTcpCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, desktopTcpCopyBufSize)
			return &b
		},
	}

	udpFrameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

// SetDesktopMode enables or disables PC-tuned netstack queue depth, batch size, and socket buffers.
func SetDesktopMode(enabled bool) {
	desktopModeFlag.Store(enabled)
	if enabled && backgroundPowerMode.Swap(false) {
		notifyBackgroundPowerChanged()
	}
}

func getBgPowerWakeCh() <-chan struct{} {
	bgPowerNotifyMu.Lock()
	ch := bgPowerWakeCh
	bgPowerNotifyMu.Unlock()
	return ch
}

func notifyBackgroundPowerChanged() {
	bgPowerNotifyMu.Lock()
	close(bgPowerWakeCh)
	bgPowerWakeCh = make(chan struct{})
	bgPowerNotifyMu.Unlock()
}

func resetWatchdogBackoffAndWake() {
	watchdogOffline.Store(false)
	watchdogConsecFails.Store(0)
	auxRewarmFailures.Store(0)
	auxRewarmLastNano.Store(0)
	notifyBackgroundPowerChanged()
}

// IsBackgroundPowerMode reports whether the shared Go engine is currently in battery-saving background standby.
func IsBackgroundPowerMode() bool {
	return backgroundPowerMode.Load() && !desktopModeFlag.Load()
}

// SetBackgroundPowerMode switches watchdogs, bandwidth telemetry, and auxiliary striping channels
// between full foreground speed and ultra-low-drain background continuity without dropping primary sockets.
func SetBackgroundPowerMode(idle bool) {
	if desktopModeFlag.Load() {
		idle = false
	}
	prev := backgroundPowerMode.Swap(idle)
	if prev == idle {
		return
	}
	notifyBackgroundPowerChanged()
	if idle {
		if !HasActiveVoipStreams() {
			go parkAuxiliaryStripedWorkers()
		}
	} else {
		go restoreStripedWorkersOnForeground()
	}
}

// SetExternalSpeedConflictLock locks multi-channel striping down to 1 channel while an external
// Telegram speed booster conflicts with WireGuard Plus, and restores 4x channels once cleared.
func SetExternalSpeedConflictLock(locked bool) {
	prev := externalConflictLock.Swap(locked)
	if prev == locked {
		return
	}
	RecordDiag("STRIPING", "CONFLICT_LOCK", fmt.Sprintf("locked=%v", locked))
	if locked {
		go parkAuxiliaryStripedWorkers()
	} else {
		go restoreStripedWorkersOnForeground()
	}
}

// IsExternalSpeedConflictLocked reports whether multi-channel striping is locked due to conflict.
func IsExternalSpeedConflictLocked() bool {
	return externalConflictLock.Load()
}

func parkAuxiliaryStripedWorkers() {
	forceLock := externalConflictLock.Load()
	if !forceLock && (!backgroundPowerMode.Load() || desktopModeFlag.Load() || HasActiveVoipStreams()) {
		return
	}
	var toClose []*stripedWorker
	mu.Lock()
	if running && len(activeWorkers) > 1 {
		kept := make([]*stripedWorker, 0, len(activeWorkers))
		kept = append(kept, activeWorkers[0])
		for i := 1; i < len(activeWorkers); i++ {
			w := activeWorkers[i]
			if w == nil {
				continue
			}
			if !forceLock && w.inFlightTcp.Load() > 0 {
				kept = append(kept, w)
				continue
			}
			var wrx, wtx uint64
			if w.dev != nil {
				wrx, wtx, _ = readDeviceCounters(w.dev)
			} else if w.masque != nil {
				wrx, wtx, _ = w.masque.stats()
			}
			baseRxBytes += wrx
			baseTxBytes += wtx
			toClose = append(toClose, w)
		}
		activeWorkers = kept
	}
	mu.Unlock()
	for _, w := range toClose {
		if w.dev != nil {
			w.dev.Close()
		}
		if w.masque != nil {
			w.masque.close()
		}
	}
	if len(toClose) > 0 {
		code := "PARK_STRIPES"
		if forceLock {
			code = "CONFLICT_PARK_STRIPES"
		}
		RecordDiag("POWER", code, fmt.Sprintf("closed=%d", len(toClose)))
	}
}

func restoreStripedWorkersOnForeground() {
	if backgroundPowerMode.Load() || externalConflictLock.Load() {
		return
	}
	mu.Lock()
	if !running || activeCtx == nil || len(activeWorkers) >= maxStripedConns || activeStripingMode == "single" {
		mu.Unlock()
		return
	}
	if isLoopbackEndpoint(activeResolvedEp) {
		mu.Unlock()
		return
	}
	isCf := activeMasque != nil || isCloudflareWarpEndpoint(activeRawEp, activeResolvedEp)
	if !isCf {
		mu.Unlock()
		return
	}
	ctx := activeCtx
	primary := activeWorkers[0]
	trans := activeTransport
	needed := maxStripedConns - len(activeWorkers) + 1
	if activeMasque != nil && (!desktopModeFlag.Load() || activeMasque.handshakeRttMs > 150) && needed > 2 {
		needed = 2
	}
	if needed < 2 {
		mu.Unlock()
		return
	}
	rankedEps := append([]string(nil), warpCleanIpCandidates...)
	if activeResolvedEp != "" {
		rankedEps = append([]string{activeResolvedEp}, rankedEps...)
	}
	var masqueCreds masqueCredentials
	if activeMasque != nil {
		masqueCreds = activeMasque.creds
		if activeMasque.useH2 {
			rankedEps = buildMasqueH2EndpointList(masqueCreds)
		} else {
			rankedEps = buildMasqueH3EndpointList(masqueCreds)
		}
		if activeMasque.endpoint != "" {
			rankedEps = append([]string{activeMasque.endpoint}, rankedEps...)
		}
	}
	clientAddrs := activeClientAddrs
	dnsAddrs := activeDnsAddrs
	curMtu := activeMtu
	if curMtu <= 0 {
		curMtu = defaultMTU
	}
	if activeMasque != nil {
		if mCap := effectiveMasqueSessionCapMTU(activeMasque); curMtu > mCap {
			curMtu = mCap
		}
	}
	awgCfg := activeAwgCfg
	keepAlive := activeKeepAlive
	mu.Unlock()

	spawnStripedWorkersAndPrewarm(
		ctx, primary, trans, rankedEps, masqueCreds,
		clientAddrs, dnsAddrs, curMtu, awgCfg, keepAlive, needed,
	)
}

// SetBlockIPv6 enables or disables IPv6/AAAA blocking inside the userspace tunnel netstack.
func SetBlockIPv6(enabled bool) {
	blockIPv6Flag.Store(enabled)
	mu.Lock()
	if activeTnet != nil {
		activeTnet.blockIPv6.Store(enabled)
	}
	for _, w := range activeWorkers {
		if w != nil && w.tnet != nil {
			w.tnet.blockIPv6.Store(enabled)
		}
	}
	mu.Unlock()
}

type socksAuthSnapshot struct {
	user       string
	pass       string
	userBytes  []byte
	passBytes  []byte
	extraBytes [][]byte
}

func init() {
	socksAuthSnap.Store(&socksAuthSnapshot{})
}

func rebuildSocksAuthSnapLocked() {
	eb := make([][]byte, 0, len(socksExtraPasses))
	for _, ex := range socksExtraPasses {
		if ex != "" {
			eb = append(eb, []byte(ex))
		}
	}
	socksAuthSnap.Store(&socksAuthSnapshot{
		user:       socksAuthUser,
		pass:       socksAuthPass,
		userBytes:  []byte(socksAuthUser),
		passBytes:  []byte(socksAuthPass),
		extraBytes: eb,
	})
}

func getActiveUseDoH() bool {
	mu.Lock()
	u := activeUseDoH
	mu.Unlock()
	return u
}

func signalStallNotify() {
	select {
	case stallNotifyCh <- struct{}{}:
	default:
	}
}

func auxRewarmBackoffDuration(fails int32) time.Duration {
	switch {
	case fails <= 0:
		return 10 * time.Second
	case fails == 1:
		return 25 * time.Second
	case fails == 2:
		return 60 * time.Second
	case fails == 3:
		return 180 * time.Second
	default:
		return 300 * time.Second
	}
}

func scheduleMaintainAuxWorkers() {
	if !auxMaintainInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer auxMaintainInFlight.Store(false)
		maintainAuxiliaryStripedWorkers()
	}()
}

func maybeBackgroundAuxRewarm() {
	if backgroundPowerMode.Load() || externalConflictLock.Load() {
		return
	}
	mu.Lock()
	need := running && activeCtx != nil && activeTargetChannels > 1 && len(activeWorkers) > 0 && len(activeWorkers) < activeTargetChannels && activeStripingMode != "single"
	ctx := activeCtx
	mu.Unlock()
	if !need {
		return
	}
	nowNano := monoNano()
	waitDur := auxRewarmBackoffDuration(auxRewarmFailures.Load())
	lastNano := auxRewarmLastNano.Load()
	if lastNano > 0 && (nowNano-lastNano) < int64(waitDur) {
		return
	}
	if !auxRewarmInFlight.CompareAndSwap(false, true) {
		return
	}
	if !auxRewarmLastNano.CompareAndSwap(lastNano, nowNano) {
		auxRewarmInFlight.Store(false)
		return
	}
	go func(runCtx context.Context) {
		defer auxRewarmInFlight.Store(false)
		restoreStripedWorkersOnForeground()
		if runCtx.Err() != nil {
			return
		}
		mu.Lock()
		curCount := len(activeWorkers)
		target := activeTargetChannels
		stillRunning := running && activeCtx == runCtx
		mu.Unlock()
		if stillRunning && curCount < target {
			if auxRewarmFailures.Load() < 5 {
				auxRewarmFailures.Add(1)
			}
		}
	}(ctx)
}

// SetSocksAuth configures optional RFC 1929 SOCKS5 username/password authentication
// (and HTTP CONNECT Basic auth). Passing empty strings disables authentication (mobile default).
func SetSocksAuth(username, password string) {
	socksAuthMu.Lock()
	socksAuthUser = username
	socksAuthPass = password
	if username == "" && password == "" {
		socksExtraPasses = nil
	}
	rebuildSocksAuthSnapLocked()
	socksAuthMu.Unlock()
	resetAuthShield()
}

// SetSocksExtraPasswords registers additional allowed loopback credentials (e.g. derived from
// sibling local user profiles) so profile switches and multi-client hubs do not trigger auth storms.
func SetSocksExtraPasswords(csv string) {
	var parsed []string
	if strings.TrimSpace(csv) != "" {
		seen := make(map[string]struct{}, 8)
		for _, part := range strings.Split(csv, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			parsed = append(parsed, p)
			if len(parsed) >= 32 {
				break
			}
		}
	}
	socksAuthMu.Lock()
	socksExtraPasses = parsed
	rebuildSocksAuthSnapLocked()
	socksAuthMu.Unlock()
}

func getSocksAuth() (string, string) {
	if snap := socksAuthSnap.Load(); snap != nil {
		return snap.user, snap.pass
	}
	socksAuthMu.RLock()
	u := socksAuthUser
	p := socksAuthPass
	socksAuthMu.RUnlock()
	return u, p
}

func verifySocksPassBytes(candidate []byte) int {
	snap := socksAuthSnap.Load()
	if snap == nil {
		return 0
	}
	matched := subtle.ConstantTimeCompare(candidate, snap.passBytes)
	for _, ex := range snap.extraBytes {
		if subtle.ConstantTimeCompare(candidate, ex) == 1 {
			matched = 1
		}
	}
	return matched
}

// SetPreferredMuxPort overrides the primary local SOCKS5 port tried first when binding 127.0.0.1.
func SetPreferredMuxPort(port int) {
	mu.Lock()
	if port > 0 && port <= 65535 {
		preferredMuxPortOverride = port
	} else {
		preferredMuxPortOverride = 0
	}
	mu.Unlock()
}

func activeUdpSocketBufSize() int {
	if desktopModeFlag.Load() {
		return desktopUdpSocketBufSize
	}
	return udpSocketBufSize
}

func activeMaxUdpSessionsCap() int {
	if desktopModeFlag.Load() {
		return desktopMaxUdpSessionsCap
	}
	return maxUdpSessionsCap
}

func normalizeHexKey(raw string) (string, error) {
	k := strings.TrimSpace(raw)
	if len(k) == 64 {
		if _, err := hex.DecodeString(k); err == nil {
			return strings.ToLower(k), nil
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(k, "="))
	}
	if err == nil && len(decoded) == 32 {
		return hex.EncodeToString(decoded), nil
	}
	return "", errors.New("invalid WireGuard key: expected 64-char hex or 32-byte base64 key")
}

func parseAddresses(raw string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid address prefix %q: %w", s, err)
			}
			out = append(out, pfx.Addr().Unmap())
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid address %q: %w", s, err)
			}
			out = append(out, addr.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one client IP address is required")
	}
	return out, nil
}

func parseDNS(raw string) ([]netip.Addr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "1.1.1.1"
	}
	var out []netip.Addr
	for _, part := range strings.Split(trimmed, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if pfx, err := netip.ParsePrefix(s); err == nil {
				out = append(out, pfx.Addr().Unmap())
				continue
			}
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid DNS server %q: %w", s, err)
		}
		out = append(out, addr.Unmap())
	}
	if len(out) == 0 {
		out = append(out, netip.MustParseAddr("1.1.1.1"))
	}
	return out, nil
}

func normalizeMTU(mtu int) int {
	if mtu <= 0 {
		return defaultMTU
	}
	if mtu < minMTU {
		return minMTU
	}
	if mtu > maxMTU {
		return maxMTU
	}
	return mtu
}

func lookupPeerByHex(dev *device.Device, pubHex string) *device.Peer {
	if dev == nil || len(pubHex) != 64 {
		return nil
	}
	raw, err := hex.DecodeString(pubHex)
	if err != nil || len(raw) != 32 {
		return nil
	}
	var pk device.NoisePublicKey
	copy(pk[:], raw)
	return dev.LookupPeer(pk)
}

func markHandshakeInitNow() {
	handshakeInitMu.Lock()
	lastHandshakeInitAt = time.Now()
	handshakeInitMu.Unlock()
}

func waitNextTai64nTick() {
	handshakeInitMu.Lock()
	prev := lastHandshakeInitAt
	handshakeInitMu.Unlock()
	if !prev.IsZero() {
		// WireGuard drops initiations arriving within 20ms (HandshakeInitationRate = 1s/50)
		// or inside the same ~16.77ms TAI64N bucket; wait 55ms to cover OS timer jitter cleanly.
		if elapsed := time.Since(prev); elapsed >= 0 && elapsed < 55*time.Millisecond {
			time.Sleep(55*time.Millisecond - elapsed)
		}
	}
}

func triggerPeerHandshakeDirect(dev *device.Device, pubHex string, isRetry bool) {
	peer := lookupPeerByHex(dev, pubHex)
	if peer != nil {
		markHandshakeInitNow()
		_ = peer.SendHandshakeInitiation(isRetry)
	}
}

type peerHandshakeParams struct {
	pubHex     string
	pskHex     string
	resolvedEp string
	keepAlive  int
}

func applyPeerUapi(dev *device.Device, params peerHandshakeParams, privHex string, replacePeers bool) error {
	if dev == nil || params.pubHex == "" {
		return errors.New("missing WireGuard peer config")
	}
	validEp := ""
	if strings.TrimSpace(params.resolvedEp) != "" {
		_, canonEp, err := parseValidatedEndpointAddrPort(params.resolvedEp)
		if err != nil {
			RecordDiag("WG_UAPI", "REJECT_NON_IP_EP", sanitizeDiagMessage(err.Error()))
			return fmt.Errorf("uapi endpoint validation failed: %w", err)
		}
		validEp = canonEp
	}
	var uapi strings.Builder
	if privHex != "" {
		fmt.Fprintf(&uapi, "private_key=%s\n", privHex)
	}
	if replacePeers {
		uapi.WriteString("replace_peers=true\n")
	}
	fmt.Fprintf(&uapi, "public_key=%s\n", params.pubHex)
	if params.pskHex != "" {
		fmt.Fprintf(&uapi, "preshared_key=%s\n", params.pskHex)
	}
	if validEp != "" {
		fmt.Fprintf(&uapi, "endpoint=%s\n", validEp)
	}
	uapi.WriteString("allowed_ip=0.0.0.0/0\n")
	uapi.WriteString("allowed_ip=::/0\n")
	if params.keepAlive > 0 {
		fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", params.keepAlive)
	}
	return dev.IpcSet(uapi.String())
}

func isActiveDevice(dev *device.Device) bool {
	mu.Lock()
	ok := running && activeDev == dev && dev != nil
	mu.Unlock()
	return ok
}

func isIsolatedVirtualInterfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, tok := range []string{
		"wireguardpluscalls",
		"vmware",
		"vmnet",
		"virtualbox",
		"vboxnet",
		"vethernet",
		"teredo",
		"isatap",
		"6to4",
		"wsl",
		"hyper-v",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func hasOutboundSystemRoute(resolvedEp string) bool {
	target := strings.TrimSpace(resolvedEp)
	network := "udp4"
	isLoopbackTarget := false
	if target == "" {
		target = "1.1.1.1:80"
	} else if host, _, err := net.SplitHostPort(target); err == nil {
		if ip, pErr := netip.ParseAddr(strings.Trim(host, "[]")); pErr == nil {
			unmapped := ip.Unmap()
			if unmapped.IsLoopback() {
				isLoopbackTarget = true
			}
			if unmapped.Is6() {
				network = "udp6"
			}
		}
	}
	c, err := net.Dial(network, target)
	if err != nil {
		return false
	}
	localAddr := c.LocalAddr()
	_ = c.Close()
	if isLoopbackTarget {
		return true
	}
	ua, ok := localAddr.(*net.UDPAddr)
	if !ok || ua == nil || ua.IP == nil {
		return true
	}
	if ua.IP.IsLoopback() {
		return false
	}
	ipStr := ua.IP.String()
	routeCheckCacheMu.Lock()
	if routeCheckCachedIP == ipStr && !routeCheckCachedAt.IsZero() && time.Since(routeCheckCachedAt) < 30*time.Second {
		isolated := routeCheckCachedIsolated
		routeCheckCacheMu.Unlock()
		return !isolated
	}
	routeCheckCacheMu.Unlock()

	isolated := false
	matched := false
	if ifaces, iErr := net.Interfaces(); iErr == nil {
		for _, ifc := range ifaces {
			addrs, aErr := ifc.Addrs()
			if aErr != nil {
				continue
			}
			for _, addr := range addrs {
				ipn, okAddr := addr.(*net.IPNet)
				if okAddr && ipn != nil && ipn.IP != nil && ipn.IP.Equal(ua.IP) {
					matched = true
					isolated = isIsolatedVirtualInterfaceName(ifc.Name)
					break
				}
			}
			if matched {
				break
			}
		}
	}
	if matched {
		routeCheckCacheMu.Lock()
		routeCheckCachedIP = ipStr
		routeCheckCachedIsolated = isolated
		routeCheckCachedAt = time.Now()
		routeCheckCacheMu.Unlock()
		return !isolated
	}
	return true
}

func waitForHandshakeQuick(dev *device.Device, maxWait time.Duration) bool {
	return waitForHandshakeQuickCtx(context.Background(), dev, maxWait)
}

func waitForHandshakeQuickCtx(ctx context.Context, dev *device.Device, maxWait time.Duration) bool {
	if dev == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		if hasCompletedHandshake(dev) {
			return true
		}
		if muxDeviceClosedOrReplaced(dev) {
			return false
		}
		if ctx != nil {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(12 * time.Millisecond):
			}
		} else {
			time.Sleep(12 * time.Millisecond)
		}
	}
	return hasCompletedHandshake(dev)
}

func muxDeviceClosedOrReplaced(dev *device.Device) bool {
	mu.Lock()
	defer mu.Unlock()
	return activeDev != nil && activeDev != dev
}

const minHardHopInterval = 3500 * time.Millisecond

var (
	cloudflareWarpPeerPubHex, _ = normalizeHexKey("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
	warpFallbackPorts           = [...]string{"2408", "4500", "500", "1701"}
	warpPortCursor              atomic.Uint32
)

func nextWarpFallbackEndpoint(resolvedEp string, pubHex string, curHsSec int64) (string, bool) {
	if curHsSec > 0 || cloudflareWarpPeerPubHex == "" || !strings.EqualFold(strings.TrimSpace(pubHex), cloudflareWarpPeerPubHex) {
		return "", false
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(resolvedEp))
	if err != nil || host == "" {
		return "", false
	}
	isKnownWarpPort := false
	for _, p := range warpFallbackPorts {
		if port == p {
			isKnownWarpPort = true
			break
		}
	}
	if !isKnownWarpPort {
		return "", false
	}
	nextPort := warpFallbackPorts[warpPortCursor.Add(1)%uint32(len(warpFallbackPorts))]
	if nextPort == port {
		nextPort = warpFallbackPorts[warpPortCursor.Add(1)%uint32(len(warpFallbackPorts))]
	}
	return net.JoinHostPort(host, nextPort), true
}

// hopActivePeer forces wireguard-go onto a fresh OS ephemeral UDP port (listen_port=0) and,
// when forcePeerReset is true, cleanly recreates the peer so stale lastSentHandshake (5s RekeyTimeout)
// and stale wlan0 sticky PKTINFO source addresses are wiped before initiating a fresh Noise handshake.
func hopActivePeer(hopPort bool, forcePeerReset bool) bool {
	return hopActivePeerInternal(hopPort, forcePeerReset, false)
}

func hopActivePeerInternal(hopPort bool, forcePeerReset bool, bypassCooldown bool) bool {
	rebindMu.Lock()
	defer rebindMu.Unlock()

	mu.Lock()
	if !running || activeDev == nil || activePeerPubHex == "" {
		mu.Unlock()
		return false
	}
	dev := activeDev
	params := peerHandshakeParams{
		pubHex:     activePeerPubHex,
		pskHex:     activePskHex,
		resolvedEp: activeResolvedEp,
		keepAlive:  activeKeepAlive,
	}
	mu.Unlock()

	epChanged := params.resolvedEp != "" && params.resolvedEp != lastAppliedResolvedEp

	// Prevent parallel guardian/roaming/watchdog loops from wiping the peer back-to-back
	// before a handshake response can return over high-latency mobile/CGNAT links.
	if forcePeerReset && !bypassCooldown && !epChanged && !lastForceHopAt.IsZero() && time.Since(lastForceHopAt) < minHardHopInterval {
		triggerPeerHandshakeDirect(dev, params.pubHex, true)
		return true
	}

	if hopPort {
		for attempt := 0; attempt < 3; attempt++ {
			if err := dev.IpcSet("listen_port=0\n"); err == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}

	if forcePeerReset && params.resolvedEp != "" {
		// Advance past WireGuard's 20ms HandshakeInitationRate & ~16.77ms TAI64N window BEFORE
		// applyPeerUapi(..., replace_peers=true) because persistent_keepalive immediately triggers an initiation inside IpcSet.
		waitNextTai64nTick()
		rawRx, rawTx, curHs := readDeviceCounters(dev)
		mu.Lock()
		if !running || activeDev != dev {
			mu.Unlock()
			return false
		}
		baseRxBytes += rawRx
		baseTxBytes += rawTx
		if rotatedEp, ok := nextWarpFallbackEndpoint(activeResolvedEp, activePeerPubHex, curHs); ok {
			activeResolvedEp = rotatedEp
		}
		params = peerHandshakeParams{
			pubHex:     activePeerPubHex,
			pskHex:     activePskHex,
			resolvedEp: activeResolvedEp,
			keepAlive:  activeKeepAlive,
		}
		err := applyPeerUapi(dev, params, "", true)
		if err == nil {
			if params.keepAlive > 0 {
				markHandshakeInitNow()
			}
			dev.DisableSomeRoamingForBrokenMobileSemantics()
			lastAppliedResolvedEp = params.resolvedEp
		}
		mu.Unlock()
		lastForceHopAt = time.Now()
	}

	if forcePeerReset && params.resolvedEp == "" {
		waitNextTai64nTick()
	}
	triggerPeerHandshakeDirect(dev, params.pubHex, !forcePeerReset)
	recoveryEpoch.Add(1)
	if forcePeerReset {
		RecordDiag("TUNNEL", "REBIND", fmt.Sprintf("peer reset hopPort=%v", hopPort))
	}
	return true
}

// GetRecoveryEpoch returns a monotonically increasing counter incremented on each tunnel rebind/hop.
func GetRecoveryEpoch() int64 {
	return recoveryEpoch.Load()
}

func registerProxyStream(closeFn func()) uint64 {
	if closeFn == nil {
		return 0
	}
	proxyStreamsMu.Lock()
	nextProxyStreamID++
	id := nextProxyStreamID
	activeProxyStreams[id] = closeFn
	proxyStreamsMu.Unlock()
	return id
}

func unregisterProxyStream(id uint64) {
	if id == 0 {
		return
	}
	proxyStreamsMu.Lock()
	delete(activeProxyStreams, id)
	proxyStreamsMu.Unlock()
}

// ResetActiveProxyConnections forcefully closes all open local SOCKS5 TCP and UDP proxy streams
// so Telegram tgnet immediately drops zombie loopback sockets after long sleep or session expiry.
func ResetActiveProxyConnections(reason string) int {
	proxyStreamsMu.Lock()
	var closers []func()
	if len(activeProxyStreams) > 0 {
		closers = make([]func(), 0, len(activeProxyStreams))
		for id, fn := range activeProxyStreams {
			closers = append(closers, fn)
			delete(activeProxyStreams, id)
		}
	}
	proxyStreamsMu.Unlock()

	for _, fn := range closers {
		if fn != nil {
			fn()
		}
	}
	recoveryEpoch.Add(1)
	RecordDiag("TUNNEL", "PROXY_RESET", fmt.Sprintf("closed=%d reason=%s", len(closers), strings.TrimSpace(reason)))
	return len(closers)
}

func getActiveProxyStreamCount() int {
	proxyStreamsMu.Lock()
	n := len(activeProxyStreams)
	proxyStreamsMu.Unlock()
	return n
}

func readActiveTotals(dev *device.Device) (rx uint64, tx uint64, hsSec int64) {
	return readActiveTotalsForSession(dev, nil)
}

func isActiveSession(dev *device.Device, masque *masqueSession) bool {
	mu.Lock()
	ok := running && ((dev != nil && activeDev == dev) || (masque != nil && activeMasque == masque))
	mu.Unlock()
	return ok
}

func readActiveTotalsForSession(dev *device.Device, masque *masqueSession) (rx uint64, tx uint64, hsSec int64) {
	mu.Lock()
	isCurrent := running && ((dev != nil && activeDev == dev) || (masque != nil && activeMasque == masque))
	var workers []*stripedWorker
	var baseRx, baseTx uint64
	if isCurrent {
		workers = append([]*stripedWorker(nil), activeWorkers...)
		baseRx = baseRxBytes
		baseTx = baseTxBytes
	}
	mu.Unlock()

	if !isCurrent {
		if dev != nil {
			return readDeviceCounters(dev)
		}
		if masque != nil {
			return masque.stats()
		}
		return 0, 0, 0
	}

	if len(workers) == 0 {
		if dev != nil {
			r, t, h := readDeviceCounters(dev)
			return baseRx + r, baseTx + t, h
		}
		if masque != nil {
			r, t, h := masque.stats()
			return baseRx + r, baseTx + t, h
		}
		return baseRx, baseTx, 0
	}

	for _, w := range workers {
		if w == nil {
			continue
		}
		var wrx, wtx uint64
		var whs int64
		if w.dev != nil {
			wrx, wtx, whs = readDeviceCounters(w.dev)
		} else if w.masque != nil {
			wrx, wtx, whs = w.masque.stats()
		}
		rx += wrx
		tx += wtx
		if whs > hsSec {
			hsSec = whs
		}
	}
	return baseRx + rx, baseTx + tx, hsSec
}

func isStripedWorkerHealthy(w *stripedWorker, nowUnix int64) bool {
	if w == nil || w.tnet == nil {
		return false
	}
	if w.ttfbStalls.Load() >= 2 {
		return false
	}
	if w.masque != nil {
		return !w.masque.closed.Load() && w.masque.connected.Load()
	}
	if w.dev != nil {
		_, _, hs := readDeviceCounters(w.dev)
		if w.role != "primary" && hs <= 0 {
			return false
		}
		if hs > 0 && (nowUnix-hs) >= 210 {
			return false
		}
		return true
	}
	return true
}

func maintainAuxiliaryStripedWorkers() {
	var toEvict []*stripedWorker
	nowUnix := time.Now().Unix()
	var targetCount int
	var keptCount int
	mu.Lock()
	if running && len(activeWorkers) > 1 {
		kept := make([]*stripedWorker, 0, len(activeWorkers))
		kept = append(kept, activeWorkers[0])
		for i := 1; i < len(activeWorkers); i++ {
			w := activeWorkers[i]
			if w == nil {
				continue
			}
			dead := w.dialFails.Load() >= 2 || w.ttfbStalls.Load() >= 2 || !isStripedWorkerHealthy(w, nowUnix)
			var curRx uint64
			var curHs int64
			if w.dev != nil {
				curRx, _, curHs = readDeviceCounters(w.dev)
			} else if w.masque != nil {
				curRx, _, curHs = w.masque.stats()
			}
			if !dead && w.dev != nil && w.inFlightTcp.Load() > 0 && curHs <= 0 && w.cooldownUntil.Load() > 0 {
				dead = true
			}
			if !dead && w.inFlightTcp.Load() > 0 {
				prevRx := w.lastProbeRx.Swap(curRx)
				if curRx > prevRx {
					w.stalledSince.Store(0)
				} else {
					since := w.stalledSince.Load()
					if since == 0 {
						w.stalledSince.Store(nowUnix)
					} else if nowUnix-since >= 6 {
						dead = true
					}
				}
			} else {
				w.stalledSince.Store(0)
				w.lastProbeRx.Store(curRx)
			}
			if dead {
				var wrx, wtx uint64
				if w.dev != nil {
					wrx, wtx, _ = readDeviceCounters(w.dev)
				} else if w.masque != nil {
					wrx, wtx, _ = w.masque.stats()
				}
				baseRxBytes += wrx
				baseTxBytes += wtx
				toEvict = append(toEvict, w)
			} else {
				kept = append(kept, w)
			}
		}
		if len(toEvict) > 0 {
			activeWorkers = kept
		}
		keptCount = len(activeWorkers)
		targetCount = activeTargetChannels
	}
	mu.Unlock()

	if len(toEvict) > 0 {
		if auxRewarmFailures.Load() < 5 {
			auxRewarmFailures.Add(1)
		}
		auxRewarmLastNano.Store(monoNano())
	} else if targetCount > 1 && keptCount >= targetCount {
		auxRewarmFailures.Store(0)
	}

	for _, w := range toEvict {
		evictedAuxCount.Add(1)
		RecordDiag("STRIPING", "EVICT_DEAD_WORKER", fmt.Sprintf("role=%s ep=%s fails=%d ttfbStalls=%d", w.role, w.endpoint, w.dialFails.Load(), w.ttfbStalls.Load()))
		if w.dev != nil {
			w.dev.Close()
		}
		if w.masque != nil {
			w.masque.close()
		}
	}
}

func updateWorkerEwma(w *stripedWorker, rttMs int64) {
	if w == nil || rttMs <= 0 {
		return
	}
	w.lastSuccessNano.Store(monoNano())
	prev := w.ewmaRttMs.Load()
	if prev <= 0 {
		w.ewmaRttMs.Store(rttMs)
	} else {
		w.ewmaRttMs.Store((prev*3 + rttMs) / 4)
	}
}

func selectSocksDialerPair(fallback udpDialer) (udpDialer, *stripedWorker, udpDialer, func()) {
	mu.Lock()
	if !running || activeTnet == nil || fallback != activeTnet || len(activeWorkers) <= 1 || externalConflictLock.Load() {
		var primW *stripedWorker
		if len(activeWorkers) > 0 && activeWorkers[0] != nil && activeWorkers[0].tnet == fallback {
			primW = activeWorkers[0]
		}
		mu.Unlock()
		return fallback, primW, fallback, nil
	}
	n := len(activeWorkers)
	primary := activeWorkers[0]
	var primaryEwma int64
	if primary != nil {
		primaryEwma = primary.ewmaRttMs.Load()
	}
	start := int((stripeCursor.Add(1) - 1) % uint64(n))
	nowUnix := time.Now().Unix()
	var best *stripedWorker
	var bestLoad int64
	for offset := 0; offset < n; offset++ {
		idx := (start + offset) % n
		w := activeWorkers[idx]
		if w == nil || w.tnet == nil {
			continue
		}
		if idx != 0 {
			if w.cooldownUntil.Load() > nowUnix || w.dialFails.Load() >= 2 || w.ttfbStalls.Load() >= 1 {
				continue
			}
			if ewma := w.ewmaRttMs.Load(); ewma > 250 && primaryEwma > 0 && ewma > primaryEwma*2 {
				continue
			}
			if !isStripedWorkerHealthy(w, nowUnix) {
				continue
			}
		}
		load := w.inFlightTcp.Load()
		if best == nil || load < bestLoad {
			best = w
			bestLoad = load
		}
	}
	if best == nil {
		best = activeWorkers[0]
	}
	best.inFlightTcp.Add(1)
	dialer := best.tnet
	primDialer := fallback
	if primary != nil && primary.tnet != nil {
		primDialer = primary.tnet
	}
	mu.Unlock()
	return dialer, best, primDialer, func() {
		best.inFlightTcp.Add(-1)
	}
}

func selectTcpDialerForSocks(fallback udpDialer) (udpDialer, func()) {
	d, _, _, release := selectSocksDialerPair(fallback)
	return d, release
}

func markStripedDialerFailed(d udpDialer) {
	if d == nil {
		return
	}
	until := time.Now().Add(45 * time.Second).Unix()
	var evict bool
	mu.Lock()
	for i := 1; i < len(activeWorkers); i++ {
		w := activeWorkers[i]
		if w != nil && w.tnet == d {
			w.cooldownUntil.Store(until)
			if w.dialFails.Add(1) >= 2 {
				evict = true
			}
			break
		}
	}
	mu.Unlock()
	signalStallNotify()
	if evict {
		scheduleMaintainAuxWorkers()
	}
}

func markStripedWorkerTtfbStall(w *stripedWorker) {
	if w == nil {
		return
	}
	mu.Lock()
	isAux := false
	for i := 1; i < len(activeWorkers); i++ {
		if activeWorkers[i] == w {
			isAux = true
			break
		}
	}
	mu.Unlock()
	if !isAux {
		signalStallNotify()
		return
	}
	w.cooldownUntil.Store(time.Now().Add(20 * time.Second).Unix())
	stalls := w.ttfbStalls.Add(1)
	RecordDiag("STRIPING", "AUX_TTFB_STALL", fmt.Sprintf("ep=%s stalls=%d", w.endpoint, stalls))
	signalStallNotify()
	if stalls >= 2 {
		scheduleMaintainAuxWorkers()
	}
}

func notifyMuxWaitersLocked() {
	if muxNotifyCh != nil {
		close(muxNotifyCh)
	}
	muxNotifyCh = make(chan struct{})
}

func ensureMuxListenerLocked() (int, error) {
	if muxListener != nil && muxPort > 0 {
		return muxPort, nil
	}
	var candidates []int
	if preferredMuxPortOverride > 0 {
		candidates = append(candidates, preferredMuxPortOverride)
	}
	for _, p := range preferredMuxPorts {
		if p != preferredMuxPortOverride {
			candidates = append(candidates, p)
		}
	}
	var ln net.Listener
	var err error
	for _, p := range candidates {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			break
		}
	}
	if err != nil {
		return 0, fmt.Errorf("failed to bind local SOCKS5 mux listener: %w", err)
	}
	muxListener = ln
	muxPort = ln.Addr().(*net.TCPAddr).Port
	if muxNotifyCh == nil {
		muxNotifyCh = make(chan struct{})
	}
	go muxAcceptLoop(ln)
	return muxPort, nil
}

func ensureMuxListenerEphemeralLocked() (int, error) {
	if muxListener != nil && muxPort > 0 {
		return muxPort, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("failed to bind ephemeral SOCKS5 kill-switch guard: %w", err)
	}
	muxListener = ln
	muxPort = ln.Addr().(*net.TCPAddr).Port
	if muxNotifyCh == nil {
		muxNotifyCh = make(chan struct{})
	}
	go muxAcceptLoop(ln)
	return muxPort, nil
}

// BeginStartupPending marks a specific connect epoch as negotiating so the unified SOCKS5 mux
// holds incoming dials briefly without clobbering concurrent callers.
func BeginStartupPending(epoch int64) {
	mu.Lock()
	startCtrlMu.Lock()
	if epoch > cancelledThroughEpoch.Load() {
		pendingStartupEpochs[epoch] = struct{}{}
	}
	muxStartupPend = len(pendingStartupEpochs) > 0
	startCtrlMu.Unlock()
	notifyMuxWaitersLocked()
	mu.Unlock()
}

// EndStartupPending releases the startup-pending token for the given connect epoch.
func EndStartupPending(epoch int64) {
	mu.Lock()
	startCtrlMu.Lock()
	delete(pendingStartupEpochs, epoch)
	muxStartupPend = len(pendingStartupEpochs) > 0
	startCtrlMu.Unlock()
	notifyMuxWaitersLocked()
	mu.Unlock()
}

// SetTunnelStartupPending preserves the boolean wrapper for legacy callers using epoch 0.
func SetTunnelStartupPending(pending bool) {
	mu.Lock()
	startCtrlMu.Lock()
	if pending {
		pendingStartupEpochs[0] = struct{}{}
	} else {
		delete(pendingStartupEpochs, 0)
	}
	muxStartupPend = len(pendingStartupEpochs) > 0
	startCtrlMu.Unlock()
	notifyMuxWaitersLocked()
	mu.Unlock()
}

func nextUnexpiredStartEpoch() int64 {
	for {
		prev := nextInternalEpoch.Load()
		floor := cancelledThroughEpoch.Load()
		next := prev + 1
		if next <= floor {
			next = floor + 1
		}
		if nextInternalEpoch.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func isStartEpochCancelled(epoch int64, ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	return epoch <= cancelledThroughEpoch.Load()
}

// StartTunnel starts the userspace WireGuard tunnel with default MTU (1280) and no PresharedKey.
func StartTunnel(privateKeyHex string, clientIP string, dnsServer string, peerPublicKeyHex string, endpoint string, keepAlive int) (int, error) {
	return StartTunnelWithOptions(privateKeyHex, "", clientIP, dnsServer, peerPublicKeyHex, endpoint, keepAlive, defaultMTU)
}

// StartTunnelWithOptions starts the userspace WireGuard tunnel and local RFC 1928 SOCKS5 (TCP CONNECT + UDP ASSOCIATE) server on 127.0.0.1:0.
func StartTunnelWithOptions(
	privateKey string,
	presharedKey string,
	clientIP string,
	dnsServer string,
	peerPublicKey string,
	endpoint string,
	keepAlive int,
	mtu int,
) (int, error) {
	return StartTunnelAdvanced(privateKey, presharedKey, clientIP, dnsServer, peerPublicKey, endpoint, keepAlive, mtu, "", false)
}

func isLoopbackEndpoint(ep string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil {
		h = strings.TrimSpace(ep)
	}
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return strings.EqualFold(h, "localhost")
}

// resolveFallbackWireGuardEndpoint guarantees startWireGuardWorker never receives a raw
// hostname when Smart Auto mode skips upfront DoH resolution and both races fail (18/18 Win TUNNEL_START_FAILED).
func resolveFallbackWireGuardEndpoint(ctx context.Context, rawEp string, rankedEps []string, isCfSmart bool, useDoH bool) (string, error) {
	ep := strings.TrimSpace(rawEp)
	if _, canon, err := parseValidatedEndpointAddrPort(ep); err == nil {
		return canon, nil
	}
	if ep != "" && (ctx == nil || ctx.Err() == nil) {
		rCtx := ctx
		if rCtx == nil {
			rCtx = context.Background()
		}
		if resolved, rErr := ResolveEndpointDoHContext(rCtx, ep, useDoH); rErr == nil {
			if _, canon, vErr := parseValidatedEndpointAddrPort(resolved); vErr == nil {
				return canon, nil
			}
		}
	}
	if isCfSmart && (ep == "" || isCloudflareWarpEndpoint(ep, "")) {
		for _, cand := range rankedEps {
			if _, canon, err := parseValidatedEndpointAddrPort(cand); err == nil {
				return canon, nil
			}
		}
		port := "2408"
		host := ep
		if h, p, sErr := net.SplitHostPort(ep); sErr == nil {
			host = h
			if p != "" {
				port = p
			}
		}
		if ipStr, ok := getBuiltinEndpointIP(host); ok {
			if _, canon, vErr := parseValidatedEndpointAddrPort(net.JoinHostPort(ipStr, port)); vErr == nil {
				RecordDiag("DOH", "AUTO_FALLBACK_IP", host+"->"+canon)
				return canon, nil
			}
		}
		RecordDiag("DOH", "AUTO_FALLBACK_IP", "cloudflare_default->162.159.192.1:2408")
		return "162.159.192.1:2408", nil
	}
	return "", fmt.Errorf("endpoint %q could not be resolved to an IP literal", ep)
}

func startWireGuardWorker(
	clientAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	initialMTU int,
	awgCfg AwgConfig,
	privHex string,
	pubHex string,
	pskHex string,
	resolvedEp string,
	keepAlive int,
) (*stripedWorker, error) {
	tunDev, tnet, err := createFastNetTUN(clientAddrs, dnsAddrs, initialMTU)
	if err != nil {
		return nil, fmt.Errorf("failed to create fast netstack TUN: %w", err)
	}
	bindImpl, err := newAwgBind(newPlatformBind(), awgCfg, privHex, pubHex)
	if err != nil {
		_ = tunDev.Close()
		return nil, fmt.Errorf("failed to initialize tunnel bind: %w", err)
	}
	dev := device.NewDevice(tunDev, bindImpl, device.NewLogger(device.LogLevelSilent, ""))
	dev.DisableSomeRoamingForBrokenMobileSemantics()

	peerParams := peerHandshakeParams{
		pubHex:     pubHex,
		pskHex:     pskHex,
		resolvedEp: resolvedEp,
		keepAlive:  keepAlive,
	}
	if err := applyPeerUapi(dev, peerParams, privHex, false); err != nil {
		dev.Close()
		return nil, fmt.Errorf("failed to apply WireGuard UAPI config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("failed to bring WireGuard device up: %w", err)
	}
	markHandshakeInitNow()
	ftun, _ := tunDev.(*fastNetTun)
	return &stripedWorker{tnet: tnet, tun: ftun, dev: dev, role: "wg", endpoint: resolvedEp}, nil
}

func applyAutoWarpQuicMimicry(awgCfg *AwgConfig, endpoint, resolvedEndpoint string) {
	// Intentional no-op: modern Cloudflare edges drop or throttle unexpected synthetic AWG Jc/I1 junk
	// on standard WARP ports. Explicit user-supplied AWG parameters remain untouched.
	_ = awgCfg
	_ = endpoint
	_ = resolvedEndpoint
}

func warmPoolKey(netSig, ep string) string {
	if netSig == "" {
		return ep
	}
	return netSig + "|" + ep
}

func recordWarmEndpointWin(ep string, rttMs int64) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return
	}
	if rttMs <= 0 {
		rttMs = 1
	}
	netSig := currentNetSig()
	key := warmPoolKey(netSig, ep)
	warmEndpointMu.Lock()
	ent := warmEndpointPool[key]
	ent.Endpoint = ep
	ent.NetSig = netSig
	if ent.AvgRttMs <= 0 {
		ent.AvgRttMs = rttMs
	} else {
		ent.AvgRttMs = (ent.AvgRttMs + rttMs) / 2
	}
	ent.Successes++
	ent.Fails = 0
	ent.CooldownUntil = 0
	ent.UpdatedAt = time.Now().Unix()
	warmEndpointPool[key] = ent
	warmEndpointMu.Unlock()
}

func recordWarmEndpointFailure(ep string) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return
	}
	netSig := currentNetSig()
	key := warmPoolKey(netSig, ep)
	now := time.Now().Unix()
	warmEndpointMu.Lock()
	ent, ok := warmEndpointPool[key]
	if !ok {
		ent, ok = warmEndpointPool[ep]
	}
	if !ok {
		ent = warmEndpointEntry{Endpoint: ep, NetSig: netSig, UpdatedAt: now}
	}
	ent.Fails++
	backoffSec := int64(300) // 5m -> 15m -> 30m
	if ent.Fails == 2 {
		backoffSec = 900
	} else if ent.Fails >= 3 {
		backoffSec = 1800
	}
	ent.CooldownUntil = now + backoffSec
	ent.UpdatedAt = now
	warmEndpointPool[key] = ent
	warmEndpointMu.Unlock()
}

func getRankedWarpCandidates(preferredEp string) []string {
	netSig := currentNetSig()
	nowUnix := time.Now().Unix()
	warmEndpointMu.Lock()
	var warm []warmEndpointEntry
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	for k, ent := range warmEndpointPool {
		if ent.UpdatedAt >= cutoff && isIPLiteralEndpoint(ent.Endpoint) {
			if (ent.NetSig == "" || ent.NetSig == netSig) && ent.AvgRttMs > 0 && (ent.CooldownUntil == 0 || nowUnix >= ent.CooldownUntil) {
				warm = append(warm, ent)
			}
		} else {
			delete(warmEndpointPool, k)
		}
	}
	warmEndpointMu.Unlock()
	sort.Slice(warm, func(i, j int) bool {
		if warm[i].AvgRttMs != warm[j].AvgRttMs {
			return warm[i].AvgRttMs < warm[j].AvgRttMs
		}
		return warm[i].Successes > warm[j].Successes
	})
	var out []string
	seen := make(map[string]bool)
	add := func(ep string) {
		_, canon, err := parseValidatedEndpointAddrPort(ep)
		if err == nil && !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	for _, w := range warm {
		add(w.Endpoint)
	}
	p := strings.TrimSpace(preferredEp)
	if p != "" && !isIPLiteralEndpoint(p) {
		if resolved, rErr := resolveEndpointStrict(p, getActiveUseDoH()); rErr == nil {
			p = resolved
		} else {
			p = ""
		}
	}
	if p != "" {
		add(p)
	}
	// Always place preferredEp right after warm winners (index 0 or 1) so configured endpoints
	// including :2408 are tested inside the fast top-5 window instead of buried deeper.
	prefInserted := p == "" || seen[p]
	for idx, ep := range warpCleanIpCandidates {
		if !prefInserted && idx == 1 {
			add(p)
			prefInserted = true
		}
		add(ep)
	}
	if !prefInserted {
		add(p)
	}
	return out
}

// ExportWarmEndpointPoolJSON returns cached clean endpoint winners as JSON for app persistence.
func ExportWarmEndpointPoolJSON() string {
	warmEndpointMu.Lock()
	defer warmEndpointMu.Unlock()
	var list []warmEndpointEntry
	for _, ent := range warmEndpointPool {
		list = append(list, ent)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].AvgRttMs < list[j].AvgRttMs })
	raw, _ := json.Marshal(list)
	return string(raw)
}

// ImportWarmEndpointPoolJSON restores previously measured clean endpoint winners at startup.
func ImportWarmEndpointPoolJSON(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return
	}
	var list []warmEndpointEntry
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return
	}
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	warmEndpointMu.Lock()
	for _, ent := range list {
		_, ep, err := parseValidatedEndpointAddrPort(ent.Endpoint)
		if err == nil && ent.AvgRttMs > 0 && ent.UpdatedAt >= cutoff {
			ent.Endpoint = ep
			warmEndpointPool[warmPoolKey(ent.NetSig, ep)] = ent
		}
	}
	warmEndpointMu.Unlock()
}

func getWarmEndpointCount() int {
	warmEndpointMu.Lock()
	n := len(warmEndpointPool)
	warmEndpointMu.Unlock()
	return n
}

// raceFastestWarpWorker tests diverse WARP endpoints strictly sequentially (one active socket per key)
// so Cloudflare's edge never suffers same-key route stomping, returning both worker and multi-metric score.
func raceFastestWarpWorker(
	parentCtx context.Context,
	clientAddrs, dnsAddrs []netip.Addr,
	initialMTU int,
	awgCfg AwgConfig,
	privHex, pubHex, pskHex, preferredEp string,
	keepAlive int,
) (*stripedWorker, string, tunnelQualityScore, bool) {
	candidates := getRankedWarpCandidates(preferredEp)
	if len(candidates) == 0 {
		return nil, "", tunnelQualityScore{}, false
	}
	raceCtx, raceCancel := context.WithTimeout(parentCtx, 7500*time.Millisecond)
	defer raceCancel()

	var fallbackBest *stripedWorker
	var fallbackEp string
	var fallbackScore tunnelQualityScore
	pickBetter := func(candW *stripedWorker, candEp string, candSc tunnelQualityScore) {
		if fallbackBest == nil || !preferMasqueOverWarp(fallbackScore, candSc, fallbackBest.singleHandshakeRttMs, candW.singleHandshakeRttMs) {
			if fallbackBest != nil && fallbackBest.dev != nil {
				fallbackBest.dev.Close()
			}
			fallbackBest = candW
			fallbackEp = candEp
			fallbackScore = candSc
		} else if candW != nil && candW.dev != nil {
			candW.dev.Close()
		}
	}

	tryCandidate := func(budgetCtx context.Context, target string, tryMtu int) (*stripedWorker, tunnelQualityScore, bool, bool) {
		if budgetCtx.Err() != nil {
			return nil, tunnelQualityScore{}, false, false
		}
		w, err := startWireGuardWorker(clientAddrs, dnsAddrs, tryMtu, awgCfg, privHex, pubHex, pskHex, target, keepAlive)
		if err != nil || w == nil {
			errStr := "worker_init_failed"
			if err != nil {
				errStr = err.Error()
			}
			RecordEndpointScore("warp-awg", target, false, 0, errStr)
			return nil, tunnelQualityScore{}, false, false
		}
		hsStart := time.Now()
		triggerPeerHandshakeDirect(w.dev, pubHex, false)
		if !waitForHandshakeQuick(w.dev, 900*time.Millisecond) {
			recordWarmEndpointFailure(target)
			RecordEndpointScore("warp-awg", target, false, 0, "handshake_timeout")
			w.dev.Close()
			return nil, tunnelQualityScore{}, false, false
		}
		hsMs := time.Since(hsStart).Milliseconds()
		if hsMs < 1 {
			hsMs = 1
		}
		w.singleHandshakeRttMs = hsMs

		score := probeProtocolMultiMetric(budgetCtx, w.tnet, 1600*time.Millisecond)
		if !score.dataOk && score.reachable == 0 && !score.udpOk {
			recordWarmEndpointFailure(target)
			RecordEndpointScore("warp-awg", target, false, 0, "data_probe_0")
			w.dev.Close()
			return nil, score, false, true
		}
		RecordEndpointScore("warp-awg", target, true, score.avgRttMs, "")
		return w, score, true, true
	}

	limit := len(candidates)
	if limit > 5 {
		limit = 5
	}
	triedCompact := false
	for idx, target := range candidates[:limit] {
		if raceCtx.Err() != nil {
			break
		}
		w, sc, ok, hsOk := tryCandidate(raceCtx, target, initialMTU)
		if !ok || w == nil {
			// If handshake succeeded but exit/TLS failed on candidate 0, immediately test compact MTU
			// inside the remaining race budget instead of wasting 7s draining other endpoints first.
			if hsOk && !triedCompact && initialMTU > warpCompactMTU && raceCtx.Err() == nil {
				triedCompact = true
				if cw, csc, cok, _ := tryCandidate(raceCtx, target, warpCompactMTU); cok && cw != nil {
					if csc.dataOk && csc.dcReachable >= 2 && (csc.udpOk || csc.dcMedianRttMs <= 120) {
						recordWarmEndpointWin(target, csc.avgRttMs)
						pickBetter(cw, target, csc)
						return fallbackBest, fallbackEp, fallbackScore, true
					}
					pickBetter(cw, target, csc)
				}
			}
			continue
		}
		pickBetter(w, target, sc)
		// If Tier-3 healthy with good latency (<= 120ms), or we already sampled a 2nd candidate, return the best.
		isFastHealthy := fallbackScore.exitOk && fallbackScore.dcReachable >= 2 && fallbackScore.udpOk &&
			(fallbackScore.dcMedianRttMs <= 120 || idx >= 1)
		if isFastHealthy {
			recordWarmEndpointWin(fallbackEp, fallbackScore.avgRttMs)
			return fallbackBest, fallbackEp, fallbackScore, true
		}
		// Candidate 0 passed handshake but failed full-MTU exit: immediately check compact MTU before moving on.
		if idx == 0 && !fallbackScore.exitOk && !triedCompact && initialMTU > warpCompactMTU && raceCtx.Err() == nil {
			triedCompact = true
			if cw, csc, cok, _ := tryCandidate(raceCtx, target, warpCompactMTU); cok && cw != nil {
				pickBetter(cw, target, csc)
				if fallbackScore.exitOk && fallbackScore.dcReachable >= 2 && fallbackScore.udpOk {
					recordWarmEndpointWin(fallbackEp, fallbackScore.avgRttMs)
					return fallbackBest, fallbackEp, fallbackScore, true
				}
			}
		}
	}

	if fallbackBest != nil {
		if fallbackScore.dataOk && fallbackScore.reachable > 0 {
			recordWarmEndpointWin(fallbackEp, fallbackScore.avgRttMs)
		} else if !fallbackScore.dataOk && initialMTU > warpCompactMTU && fallbackBest.tun != nil && (fallbackScore.reachable < 2 || isNestedOrLowMtuLink()) {
			fallbackBest.tun.SetDynamicMTU(warpCompactMTU)
		}
		return fallbackBest, fallbackEp, fallbackScore, true
	}
	return nil, "", tunnelQualityScore{}, false
}

func probeMasqueThroughputMbps(ctx context.Context, fnet *fastNet) float64 {
	if fnet == nil {
		return 0
	}
	pCtx, cancel := context.WithTimeout(ctx, 3000*time.Millisecond)
	defer cancel()
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext:       fnet.DialContext,
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=524288", nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "WireGuardPlus/2.1")
	resp, err := hc.Do(req)
	if err != nil {
		return 0
	}
	// Time body throughput AFTER TLS/HTTP headers so cold handshake latency does not look like throttling.
	tBody := time.Now()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 524288))
	_ = resp.Body.Close()
	dur := time.Since(tBody).Seconds()
	if n < 65536 || dur <= 0 {
		return 0
	}
	return (float64(n) * 8.0) / (dur * 1e6)
}

func evaluateAndUpgradeMasqueToH2IfThrottled(
	ctx context.Context,
	creds masqueCredentials,
	h3Sess *masqueSession,
	precomputedScore *tunnelQualityScore,
	clientAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	fallbackMtu int,
) (*masqueSession, string, tunnelQualityScore, bool) {
	if h3Sess == nil {
		return nil, "", tunnelQualityScore{}, false
	}
	var score tunnelQualityScore
	if precomputedScore != nil {
		score = *precomputedScore
	} else if cur := h3Sess.getLastScore(); cur.exitOk || cur.reachable > 0 || cur.udpOk {
		score = cur
	} else {
		score = probeProtocolMultiMetric(ctx, h3Sess.tnet, 1600*time.Millisecond)
		h3Sess.setLastScore(score)
	}
	// Accept healthy HTTP/3 immediately; upgrade to H2 if exit failed or DC reachability/UDP collapsed.
	h3Healthy := score.dataOk && (score.dcReachable >= 2 || score.reachable > 0) && !(score.dcReachable == 0 && !score.udpOk)
	if h3Healthy {
		return h3Sess, "masque-h3", score, false
	}
	oldEp := h3Sess.endpoint
	// Always close H3 before dialing H2 with the same EC key so Cloudflare's edge never route-stomps.
	h3Sess.close()

	h2Cands := buildMasqueH2EndpointList(creds)
	if h2Sess, h2Err := raceMasqueSession(ctx, creds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); h2Err == nil && h2Sess != nil {
		h2Score := h2Sess.getLastScore()
		if !h2Score.exitOk && h2Score.reachable == 0 {
			h2Score = probeProtocolMultiMetric(ctx, h2Sess.tnet, 1600*time.Millisecond)
			h2Sess.setLastScore(h2Score)
		}
		if h2Score.dataOk || (h2Score.dcReachable >= 2 && h2Score.udpOk) {
			RecordDiag("MASQUE", "UPGRADE_H3_TO_H2", fmt.Sprintf("h3Rtt=%d h2Rtt=%d ep=%s oldEp=%s", score.avgRttMs, h2Score.avgRttMs, h2Sess.endpoint, oldEp))
			return h2Sess, "masque-h2", h2Score, true
		}
		h2Sess.close()
	}
	return nil, "", score, false
}

// StartTunnelAdvanced starts the userspace WireGuard / AmneziaWG / Cloudflare MASQUE tunnel
// with optional DPI obfuscation, clean-IP/protocol selection, multi-channel striping, and DoH.
func StartTunnelAdvanced(
	privateKey string,
	presharedKey string,
	clientIP string,
	dnsServer string,
	peerPublicKey string,
	endpoint string,
	keepAlive int,
	mtu int,
	awgParams string,
	useDoH bool,
) (int, error) {
	return StartTunnelAdvancedWithEpoch(nextUnexpiredStartEpoch(), privateKey, presharedKey, clientIP, dnsServer, peerPublicKey, endpoint, keepAlive, mtu, awgParams, useDoH)
}

func resolveEffectiveStriping(rawStriping string, isCfSmart bool, conflictLocked bool) (string, int) {
	sMode := strings.ToLower(strings.TrimSpace(rawStriping))
	if sMode != "single" && sMode != "multi" && sMode != "auto" {
		sMode = "single"
	}
	targetChannels := maxStripedConns
	if !isCfSmart || sMode == "single" || conflictLocked {
		targetChannels = 1
	}
	return sMode, targetChannels
}

// StartTunnelAdvancedWithEpoch binds tunnel startup to a monotonic operation epoch so concurrent
// CancelAndStopTunnel(epoch) calls can immediately abort DNS, registration, or racing sockets
// without ever leaking a zombie tunnel into active state.
func StartTunnelAdvancedWithEpoch(
	epoch int64,
	privateKey string,
	presharedKey string,
	clientIP string,
	dnsServer string,
	peerPublicKey string,
	endpoint string,
	keepAlive int,
	mtu int,
	awgParams string,
	useDoH bool,
) (int, error) {
	if isStartEpochCancelled(epoch, nil) {
		return 0, errTunnelCancelled
	}
	privHex, err := normalizeHexKey(privateKey)
	if err != nil {
		return 0, fmt.Errorf("private key error: %w", err)
	}
	pubHex, err := normalizeHexKey(peerPublicKey)
	if err != nil {
		return 0, fmt.Errorf("peer public key error: %w", err)
	}
	var pskHex string
	if strings.TrimSpace(presharedKey) != "" {
		pskHex, err = normalizeHexKey(presharedKey)
		if err != nil {
			return 0, fmt.Errorf("preshared key error: %w", err)
		}
	}
	awgCfg, err := parseAwgConfig(awgParams)
	if err != nil {
		return 0, fmt.Errorf("AmneziaWG config error: %w", err)
	}
	clientAddrs, err := parseAddresses(clientIP)
	if err != nil {
		return 0, err
	}
	dnsAddrs, err := parseDNS(dnsServer)
	if err != nil {
		return 0, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	startCtrlMu.Lock()
	if epoch <= cancelledThroughEpoch.Load() {
		startCtrlMu.Unlock()
		cancel()
		return 0, errTunnelCancelled
	}
	activeStartCancels[epoch] = cancel
	startCtrlMu.Unlock()

	defer func() {
		startCtrlMu.Lock()
		delete(activeStartCancels, epoch)
		startCtrlMu.Unlock()
	}()

	startMu.Lock()
	defer startMu.Unlock()
	if isStartEpochCancelled(epoch, ctx) {
		cancel()
		return 0, errTunnelCancelled
	}
	yieldedExternal.Store(false)

	userCap := maxMTU
	if mtu > defaultMTU && mtu <= maxMTU {
		userCap = mtu
	}
	initialMTU := defaultMTU
	if nestedCap := computeNestedCapMTU(int(hostLinkMTU.Load()), hostOuterVpn.Load()); nestedCap < initialMTU {
		initialMTU = nestedCap
	}

	isCfSmart := !isLoopbackEndpoint(endpoint) && (isCloudflareWarpEndpoint(endpoint, "") || awgCfg.HasReserved || awgCfg.Transport != "" || awgCfg.Striping == "multi" || awgCfg.Striping == "auto" || awgCfg.MasqueKey != "")
	tMode := awgCfg.Transport
	switch tMode {
	case "wireguard", "wg":
		tMode = "warp"
	case "masque", "masque-h2", "masque-h3", "warp":
	default:
		tMode = "auto"
	}
	sMode, targetChannels := resolveEffectiveStriping(awgCfg.Striping, isCfSmart, externalConflictLock.Load())

	resolvedEndpoint := strings.TrimSpace(endpoint)
	if !isCfSmart || tMode == "warp" {
		resolvedEndpoint, err = ResolveEndpointDoHContext(ctx, endpoint, useDoH)
		if err != nil && (!isCfSmart || tMode == "warp") {
			cancel()
			return 0, err
		}
	}
	if isStartEpochCancelled(epoch, ctx) {
		cancel()
		return 0, errTunnelCancelled
	}
	if hook := testStartPreRaceHook; hook != nil {
		if hErr := hook(ctx, epoch); hErr != nil {
			cancel()
			return 0, hErr
		}
	}
	applyAutoWarpQuicMimicry(&awgCfg, endpoint, resolvedEndpoint)

	waitNextTai64nTick()
	if isStartEpochCancelled(epoch, ctx) {
		cancel()
		return 0, errTunnelCancelled
	}
	if getActiveProxyStreamCount() > 0 {
		ResetActiveProxyConnections("tunnel_restart")
	}

	var (
		primaryWorker *stripedWorker
		chosenTrans   string
		chosenEp      string
		rankedEps     []string
		masqueCreds   masqueCredentials
	)

	if isCfSmart && (tMode == "auto" || tMode == "masque" || tMode == "masque-h2" || tMode == "masque-h3") {
		masqueCreds = masqueCredentials{
			PrivKeyB64: awgCfg.MasqueKey,
			PeerPubB64: awgCfg.MasquePeerPub,
			ClientIP:   awgCfg.MasqueIP,
		}
		// Only enroll MASQUE synchronously ahead of race for explicit masque* modes; in "auto"
		// mode, enroll concurrently inside runSmartAutoDualRace so WARP starts at t=0ms.
		if tMode != "auto" && (masqueCreds.PrivKeyB64 == "" || masqueCreds.PeerPubB64 == "") {
			if pool := getMasqueCredsPool(ctx, masqueCreds, 1); len(pool) > 0 {
				masqueCreds = pool[0]
			}
		}

		if tMode == "masque-h2" {
			if masqueCreds.PrivKeyB64 == "" {
				cancel()
				return 0, errors.New("MASQUE credentials unavailable (rate-limited or unreachable)")
			}
			h2Cands := buildMasqueH2EndpointList(masqueCreds)
			if sess2, mErr2 := raceMasqueSession(ctx, masqueCreds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); mErr2 == nil {
				primaryWorker = &stripedWorker{tnet: sess2.tnet, tun: sess2.tun, masque: sess2, role: "primary", endpoint: sess2.endpoint}
				chosenTrans = "masque-h2"
				chosenEp = sess2.endpoint
				rankedEps = append([]string{sess2.endpoint}, h2Cands...)
				recordArbiterDecision("masque-h2", chosenTrans, 0, sess2.handshakeRttMs, "explicit_masque_h2")
			} else {
				cancel()
				return 0, fmt.Errorf("MASQUE H2 connect failed: %v", mErr2)
			}
		} else if tMode == "masque-h3" {
			if masqueCreds.PrivKeyB64 == "" {
				cancel()
				return 0, errors.New("MASQUE credentials unavailable (rate-limited or unreachable)")
			}
			h3Cands := buildMasqueH3EndpointList(masqueCreds)
			if sess, mErr := raceMasqueSession(ctx, masqueCreds, h3Cands, false, clientAddrs, dnsAddrs, initialMTU); mErr == nil {
				primaryWorker = &stripedWorker{tnet: sess.tnet, tun: sess.tun, masque: sess, role: "primary", endpoint: sess.endpoint}
				chosenTrans = "masque-h3"
				chosenEp = sess.endpoint
				rankedEps = append([]string{sess.endpoint}, h3Cands...)
				recordArbiterDecision("masque-h3", chosenTrans, 0, sess.handshakeRttMs, "explicit_masque_h3")
			} else {
				cancel()
				return 0, fmt.Errorf("MASQUE H3 connect failed: %v", mErr)
			}
		} else if tMode == "masque" {
			if masqueCreds.PrivKeyB64 == "" {
				cancel()
				return 0, errors.New("MASQUE credentials unavailable (rate-limited or unreachable)")
			}
			h3Cands := buildMasqueH3EndpointList(masqueCreds)
			if sess, mErr := raceMasqueSession(ctx, masqueCreds, h3Cands, false, clientAddrs, dnsAddrs, initialMTU); mErr == nil {
				upSess, upTrans, upScore, upgraded := evaluateAndUpgradeMasqueToH2IfThrottled(ctx, masqueCreds, sess, nil, clientAddrs, dnsAddrs, initialMTU)
				if upSess != nil {
					primaryWorker = &stripedWorker{tnet: upSess.tnet, tun: upSess.tun, masque: upSess, role: "primary", endpoint: upSess.endpoint}
					chosenTrans = upTrans
					chosenEp = upSess.endpoint
					if upgraded {
						rankedEps = append([]string{upSess.endpoint}, buildMasqueH2EndpointList(masqueCreds)...)
						recordArbiterDecision("masque", chosenTrans, 0, upScore.avgRttMs, "explicit_masque_h2_throttled_h3")
					} else {
						rankedEps = append([]string{upSess.endpoint}, h3Cands...)
						recordArbiterDecision("masque", chosenTrans, 0, upSess.handshakeRttMs, "explicit_masque_h3")
					}
				}
			}
			if primaryWorker == nil {
				h2Cands := buildMasqueH2EndpointList(masqueCreds)
				if sess2, mErr2 := raceMasqueSession(ctx, masqueCreds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); mErr2 == nil {
					primaryWorker = &stripedWorker{tnet: sess2.tnet, tun: sess2.tun, masque: sess2, role: "primary", endpoint: sess2.endpoint}
					chosenTrans = "masque-h2"
					chosenEp = sess2.endpoint
					rankedEps = append([]string{sess2.endpoint}, h2Cands...)
					recordArbiterDecision("masque", chosenTrans, 0, sess2.handshakeRttMs, "explicit_masque_h2_fallback")
				} else {
					cancel()
					return 0, fmt.Errorf("MASQUE connect failed: %v", mErr2)
				}
			}
		} else if tMode == "auto" {
			netSig := currentNetSig()
			var cached cachedRouteDecision
			hasCache := false
			if netSig != "" {
				arbiterCacheMu.Lock()
				c, ok := arbiterCacheByLocal[netSig]
				arbiterCacheMu.Unlock()
				ttl := 3 * time.Minute
				if c.transport == "masque-h2" {
					ttl = 90 * time.Second
				}
				if ok && time.Since(c.cachedAt) < ttl && len(c.endpoints) > 0 {
					cached = c
					hasCache = true
				}
			}

			if hasCache && (cached.transport == "masque-h3" || cached.transport == "masque-h2") && masqueCreds.PrivKeyB64 != "" {
				useH2 := cached.transport == "masque-h2"
				if sess, mErr := raceMasqueSession(ctx, masqueCreds, cached.endpoints[:1], useH2, clientAddrs, dnsAddrs, initialMTU); mErr == nil {
					sScore := sess.getLastScore()
					if tier, _ := sScore.tierAndCompositeMs(); tier >= 3 {
						primaryWorker = &stripedWorker{tnet: sess.tnet, tun: sess.tun, masque: sess, role: "primary", endpoint: sess.endpoint}
						chosenTrans = cached.transport
						chosenEp = sess.endpoint
						rankedEps = cached.endpoints
						recordArbiterDecision("auto", chosenTrans, 0, sScore.avgRttMs, "cached_masque")
					} else {
						sess.close()
						invalidateArbiterCache()
					}
				} else {
					invalidateArbiterCache()
				}
			} else if hasCache && cached.transport == "warp-awg" {
				if wCand, wErr := startWireGuardWorker(clientAddrs, dnsAddrs, initialMTU, awgCfg, privHex, pubHex, pskHex, cached.endpoints[0], keepAlive); wErr == nil {
					triggerPeerHandshakeDirect(wCand.dev, pubHex, false)
					if waitForHandshakeQuick(wCand.dev, 900*time.Millisecond) {
						cScore := probeProtocolMultiMetric(ctx, wCand.tnet, 1400*time.Millisecond)
						if tier, _ := cScore.tierAndCompositeMs(); tier >= 3 {
							primaryWorker = wCand
							primaryWorker.role = "primary"
							primaryWorker.endpoint = cached.endpoints[0]
							chosenTrans = "warp-awg"
							chosenEp = cached.endpoints[0]
							rankedEps = cached.endpoints
							recordArbiterDecision("auto", chosenTrans, cScore.avgRttMs, 0, "cached_warp")
						} else {
							wCand.dev.Close()
							invalidateArbiterCache()
						}
					} else {
						recordWarmEndpointFailure(cached.endpoints[0])
						wCand.dev.Close()
						invalidateArbiterCache()
					}
				} else {
					invalidateArbiterCache()
				}
			}

			if primaryWorker == nil && chosenTrans == "" && !isStartEpochCancelled(epoch, ctx) {
				h3Sess, h3Err, dialedCreds, warpCandWorker, warpEp, warpScore, warpHsMs, warpCandMs, warpCandOk := runSmartAutoDualRace(
					ctx, masqueCreds, clientAddrs, dnsAddrs, initialMTU, initialMTU,
					awgCfg, privHex, pubHex, pskHex, resolvedEndpoint, keepAlive,
				)
				if dialedCreds.PrivKeyB64 != "" {
					masqueCreds = dialedCreds
				}

				if h3Sess != nil && h3Err == nil {
					mScore := h3Sess.getLastScore()
					if !mScore.exitOk && mScore.reachable == 0 && !mScore.udpOk {
						mScore = probeProtocolMultiMetric(ctx, h3Sess.tnet, 1600*time.Millisecond)
						h3Sess.setLastScore(mScore)
					}
					chooseWarp := false
					if warpCandOk && warpCandWorker != nil {
						if curMtu, mErr := warpCandWorker.tun.MTU(); mErr == nil && curMtu > 0 {
							initialMTU = curMtu
						}
						if !preferMasqueOverWarp(mScore, warpScore, h3Sess.handshakeRttMs, warpHsMs) {
							chooseWarp = true
						}
					}
					if chooseWarp && warpCandWorker != nil {
						h3Sess.close()
						primaryWorker = warpCandWorker
						primaryWorker.role = "primary"
						primaryWorker.endpoint = warpEp
						chosenTrans = "warp-awg"
						chosenEp = warpEp
						rankedEps = getRankedWarpCandidates(warpEp)
						_, wComp := warpScore.tierAndCompositeMs()
						_, mComp := mScore.tierAndCompositeMs()
						recordArbiterDecision("auto", chosenTrans, wComp, mComp, "warp_lower_latency")
						if netSig != "" && warpScore.dataOk {
							arbiterCacheMu.Lock()
							arbiterCacheByLocal[netSig] = cachedRouteDecision{
								transport: "warp-awg",
								endpoints: rankedEps,
								rttMs:     wComp,
								cachedAt:  time.Now(),
							}
							arbiterCacheMu.Unlock()
						}
					} else {
						upSess, upTrans, upScore, upgraded := evaluateAndUpgradeMasqueToH2IfThrottled(ctx, masqueCreds, h3Sess, &mScore, clientAddrs, dnsAddrs, initialMTU)
						// If H3 had to degrade/upgrade to H2, compare final H2 multi-metric score fairly against WARP before discarding WARP!
						if upSess != nil && upgraded && warpCandOk && warpCandWorker != nil {
							if !preferMasqueOverWarp(upScore, warpScore, upSess.handshakeRttMs, warpHsMs) {
								upSess.close()
								upSess = nil
								primaryWorker = warpCandWorker
								primaryWorker.role = "primary"
								primaryWorker.endpoint = warpEp
								chosenTrans = "warp-awg"
								chosenEp = warpEp
								rankedEps = getRankedWarpCandidates(warpEp)
								_, wComp := warpScore.tierAndCompositeMs()
								_, h2Comp := upScore.tierAndCompositeMs()
								recordArbiterDecision("auto", chosenTrans, wComp, h2Comp, "warp_beats_h2_fallback")
							}
						}
						if primaryWorker == nil && upSess != nil {
							if warpCandWorker != nil {
								warpCandWorker.dev.Close()
								warpCandWorker = nil
							}
							primaryWorker = &stripedWorker{tnet: upSess.tnet, tun: upSess.tun, masque: upSess, role: "primary", endpoint: upSess.endpoint}
							chosenTrans = upTrans
							chosenEp = upSess.endpoint
							if upgraded {
								rankedEps = append([]string{upSess.endpoint}, buildMasqueH2EndpointList(masqueCreds)...)
							} else {
								rankedEps = append([]string{upSess.endpoint}, buildMasqueH3EndpointList(masqueCreds)...)
							}
							reason := "masque_lower_latency"
							if upgraded {
								reason = "masque_h2_throttled_h3"
							} else if !warpCandOk {
								reason = "warp_udp_blocked_failover_masque"
							}
							_, rttRep := upScore.tierAndCompositeMs()
							if rttRep <= 0 {
								rttRep = upScore.avgRttMs
							}
							if rttRep <= 0 {
								rttRep = upSess.handshakeRttMs
							}
							_, wComp := warpScore.tierAndCompositeMs()
							if wComp <= 0 {
								wComp = warpCandMs
							}
							recordArbiterDecision("auto", chosenTrans, wComp, rttRep, reason)
							if netSig != "" && !upgraded {
								arbiterCacheMu.Lock()
								arbiterCacheByLocal[netSig] = cachedRouteDecision{
									transport: chosenTrans,
									endpoints: rankedEps,
									rttMs:     rttRep,
									cachedAt:  time.Now(),
								}
								arbiterCacheMu.Unlock()
							}
						} else if primaryWorker == nil && warpCandWorker != nil {
							// H3 failed/upgraded to failed H2, recover using live WARP candidate if available.
							primaryWorker = warpCandWorker
							primaryWorker.role = "primary"
							primaryWorker.endpoint = warpEp
							chosenTrans = "warp-awg"
							chosenEp = warpEp
							rankedEps = getRankedWarpCandidates(warpEp)
							recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, 0, "warp_recovered_after_h3")
						}
					}
				} else if warpCandOk && warpCandWorker != nil {
					if curMtu, mErr := warpCandWorker.tun.MTU(); mErr == nil && curMtu > 0 {
						initialMTU = curMtu
					}
					if !warpScore.dataOk && masqueCreds.PrivKeyB64 != "" {
						h2Cands := buildMasqueH2EndpointList(masqueCreds)
						if sess2, mErr2 := raceMasqueSession(ctx, masqueCreds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); mErr2 == nil {
							if preferMasqueOverWarp(sess2.getLastScore(), warpScore, sess2.handshakeRttMs, warpHsMs) {
								warpCandWorker.dev.Close()
								primaryWorker = &stripedWorker{tnet: sess2.tnet, tun: sess2.tun, masque: sess2, role: "primary", endpoint: sess2.endpoint}
								chosenTrans = "masque-h2"
								chosenEp = sess2.endpoint
								rankedEps = append([]string{sess2.endpoint}, h2Cands...)
								recordArbiterDecision("auto", chosenTrans, 0, sess2.handshakeRttMs, "warp_blackholed_h2_fallback")
							} else {
								sess2.close()
							}
						}
					}
					if primaryWorker == nil {
						primaryWorker = warpCandWorker
						primaryWorker.role = "primary"
						primaryWorker.endpoint = warpEp
						chosenTrans = "warp-awg"
						chosenEp = warpEp
						rankedEps = getRankedWarpCandidates(warpEp)
						recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, 0, "warp_ready_masque_unavailable")
						if netSig != "" && warpScore.dataOk {
							arbiterCacheMu.Lock()
							arbiterCacheByLocal[netSig] = cachedRouteDecision{
								transport: "warp-awg",
								endpoints: rankedEps,
								rttMs:     warpScore.avgRttMs,
								cachedAt:  time.Now(),
							}
							arbiterCacheMu.Unlock()
						}
					}
				} else if masqueCreds.PrivKeyB64 != "" && !isStartEpochCancelled(epoch, ctx) {
					h2Cands := buildMasqueH2EndpointList(masqueCreds)
					if sess2, mErr2 := raceMasqueSession(ctx, masqueCreds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); mErr2 == nil {
						primaryWorker = &stripedWorker{tnet: sess2.tnet, tun: sess2.tun, masque: sess2, role: "primary", endpoint: sess2.endpoint}
						chosenTrans = "masque-h2"
						chosenEp = sess2.endpoint
						rankedEps = append([]string{sess2.endpoint}, h2Cands...)
						recordArbiterDecision("auto", chosenTrans, 0, sess2.handshakeRttMs, "udp_blocked_h2_tcp_fallback")
					}
				}
			}
		}
	}

	if primaryWorker == nil {
		if isStartEpochCancelled(epoch, ctx) {
			cancel()
			return 0, errTunnelCancelled
		}
		if chosenEp == "" {
			chosenEp = resolvedEndpoint
		}
		if chosenTrans == "" {
			if isCfSmart {
				chosenTrans = "warp-awg"
				recordArbiterDecision(tMode, chosenTrans, 0, 0, "explicit_"+tMode)
			} else if awgCfg.IsActive() {
				chosenTrans = "awg"
				recordArbiterDecision("awg", chosenTrans, 0, 0, "awg_profile")
			} else {
				chosenTrans = "wireguard"
				recordArbiterDecision("wireguard", chosenTrans, 0, 0, "standard_profile")
			}
		}
		if len(rankedEps) == 0 && isCfSmart {
			rankedEps = getRankedWarpCandidates(chosenEp)
		}
		if isCfSmart && chosenTrans == "warp-awg" {
			if rw, rEp, _, ok := raceFastestWarpWorker(ctx, clientAddrs, dnsAddrs, initialMTU, awgCfg, privHex, pubHex, pskHex, chosenEp, keepAlive); ok && rw != nil {
				primaryWorker = rw
				chosenEp = rEp
				rankedEps = getRankedWarpCandidates(rEp)
				if curMtu, mErr := rw.tun.MTU(); mErr == nil && curMtu > 0 {
					initialMTU = curMtu
				}
			}
		}
		if primaryWorker == nil {
			if isStartEpochCancelled(epoch, ctx) {
				cancel()
				return 0, errTunnelCancelled
			}
			safeEp, rErr := resolveFallbackWireGuardEndpoint(ctx, chosenEp, rankedEps, isCfSmart, useDoH)
			if rErr != nil {
				cancel()
				return 0, rErr
			}
			chosenEp = safeEp
			w, wErr := startWireGuardWorker(clientAddrs, dnsAddrs, initialMTU, awgCfg, privHex, pubHex, pskHex, chosenEp, keepAlive)
			if wErr != nil {
				cancel()
				return 0, wErr
			}
			if isStartEpochCancelled(epoch, ctx) {
				if w.dev != nil {
					w.dev.Close()
				}
				cancel()
				return 0, errTunnelCancelled
			}
			if isCfSmart && chosenTrans == "warp-awg" {
				triggerPeerHandshakeDirect(w.dev, pubHex, false)
				if waitForHandshakeQuickCtx(ctx, w.dev, 1400*time.Millisecond) {
					if !isStartEpochCancelled(epoch, ctx) && !probeFastNetQuality(ctx, w.tnet).dataOk {
						waitTimer := time.NewTimer(400 * time.Millisecond)
						select {
						case <-ctx.Done():
							waitTimer.Stop()
						case <-waitTimer.C:
						}
						if !isStartEpochCancelled(epoch, ctx) && !probeFastNetQuality(ctx, w.tnet).dataOk && initialMTU > warpCompactMTU && w.tun != nil && w.tun.SetDynamicMTU(warpCompactMTU) {
							initialMTU = warpCompactMTU
						}
					}
				}
			}
			primaryWorker = w
		}
	}

	if hook := testStartPreCommitHook; hook != nil {
		hook(ctx, epoch)
	}
	if isStartEpochCancelled(epoch, ctx) {
		if primaryWorker.dev != nil {
			primaryWorker.dev.Close()
		}
		if primaryWorker.masque != nil {
			primaryWorker.masque.close()
		}
		cancel()
		return 0, errTunnelCancelled
	}

	mu.Lock()
	if isStartEpochCancelled(epoch, ctx) {
		mu.Unlock()
		if primaryWorker.dev != nil {
			primaryWorker.dev.Close()
		}
		if primaryWorker.masque != nil {
			primaryWorker.masque.close()
		}
		cancel()
		return 0, errTunnelCancelled
	}
	stopTunnelOnlyLocked()

	port, err := ensureMuxListenerLocked()
	if err != nil {
		if primaryWorker.dev != nil {
			primaryWorker.dev.Close()
		}
		if primaryWorker.masque != nil {
			primaryWorker.masque.close()
		}
		stopMuxIfIdleLocked()
		mu.Unlock()
		cancel()
		return 0, err
	}

	activeDev = primaryWorker.dev
	activeMasque = primaryWorker.masque
	activeMasqueAtomic.Store(primaryWorker.masque != nil)
	activeMasqueH2Atomic.Store(primaryWorker.masque != nil && primaryWorker.masque.useH2)
	primaryWorker.role = "primary"
	primaryWorker.endpoint = chosenEp
	activeTargetChannels = targetChannels
	activeWorkers = []*stripedWorker{primaryWorker}
	stripeCursor.Store(0)
	activeTransport = chosenTrans
	activeStripingMode = sMode
	activePrivHex = privHex
	activeClientAddrs = clientAddrs
	activeDnsAddrs = dnsAddrs
	activeAwgCfg = awgCfg
	activeTun = primaryWorker.tun
	activeCtx = ctx
	activeCancel = cancel
	activeTnet = primaryWorker.tnet
	activePort = port
	activePeerPubHex = pubHex
	activePskHex = pskHex
	activeResolvedEp = chosenEp
	activeRawEp = endpoint
	activeUseDoH = useDoH
	activeKeepAlive = keepAlive
	effectiveInitMtu := initialMTU
	if primaryWorker.masque != nil {
		mCap := effectiveMasqueSessionCapMTU(primaryWorker.masque)
		if primaryWorker.masque.useH2 || effectiveInitMtu > mCap {
			effectiveInitMtu = mCap
		}
	}
	activeMtu = effectiveInitMtu
	activeAwgS4 = awgCfg.S4
	activeMaxMtuCap = userCap
	activeStartTime = time.Now()
	baseRxBytes = 0
	baseTxBytes = 0
	lastTrackedRxBytes.Store(0)
	lastTrackedHsSec.Store(0)
	lastPeerRxAtNano.Store(0)
	watchdogStalled.Store(false)
	tcpDialConsecFails.Store(0)
	peakRxBps.Store(0)
	peakTxBps.Store(0)
	running = true
	tunnelStartEpoch.Add(1)
	lastTransportSwitchAt.Store(time.Now().Unix())
	muxStartupPend = false
	notifyMuxWaitersLocked()
	mu.Unlock()

	RecordDiag("TUNNEL", "UP", fmt.Sprintf("transport=%s ep=%s targetCh=%d", chosenTrans, chosenEp, targetChannels))

	if primaryWorker.dev != nil {
		if _, _, hs := readDeviceCounters(primaryWorker.dev); hs == 0 {
			triggerPeerHandshakeDirect(primaryWorker.dev, pubHex, false)
			waitForHandshakeQuick(primaryWorker.dev, 160*time.Millisecond)
		}
		calibGen := mtuCalibGen.Add(1)
		go autoCalibrateAfterHandshake(ctx, primaryWorker.dev, calibGen)
		go tunnelWatchdogLoop(ctx, primaryWorker.dev, pubHex)
	} else if primaryWorker.masque != nil {
		go masqueWatchdogLoop(ctx, primaryWorker.masque, tMode)
	}
	go tunnelBandwidthSamplerLoop(ctx, primaryWorker.dev, primaryWorker.masque)

	if targetChannels > 1 && !(backgroundPowerMode.Load() && !desktopModeFlag.Load() && !HasActiveVoipStreams()) {
		go spawnStripedWorkersAndPrewarm(
			ctx, primaryWorker, chosenTrans, rankedEps, masqueCreds,
			clientAddrs, dnsAddrs, effectiveInitMtu, awgCfg, keepAlive, targetChannels,
		)
	} else {
		prewarmDialers := []*fastNet{primaryWorker.tnet}
		if primaryWorker.masque != nil {
			time.AfterFunc(300*time.Millisecond, func() {
				if ctx.Err() == nil {
					prewarmMediaDCs(ctx, prewarmDialers)
				}
			})
		} else {
			go prewarmMediaDCs(ctx, prewarmDialers)
		}
	}

	return port, nil
}

func attachStripedWorkerIfActive(ctx context.Context, primary *stripedWorker, transport string, w *stripedWorker) {
	if w == nil {
		return
	}
	var attached bool
	mu.Lock()
	if running && activeCtx == ctx && (activeDev == primary.dev || activeMasque == primary.masque) {
		if activeMtu > 0 && w.tun != nil {
			w.tun.SetDynamicMTU(activeMtu)
		}
		activeWorkers = append(activeWorkers, w)
		chCount := len(activeWorkers)
		attached = true
		RecordDiag("STRIPING", "READY", fmt.Sprintf("transport=%s ep=%s channels=%d", transport, w.endpoint, chCount))
	}
	mu.Unlock()
	if !attached {
		if w.dev != nil {
			w.dev.Close()
		}
		if w.masque != nil {
			w.masque.close()
		}
		return
	}
	if ctx.Err() == nil && w.tnet != nil {
		go prewarmMediaDCs(ctx, []*fastNet{w.tnet})
	}
}

func prioritizePortEndpoints(endpoints []string, winningEp string) []string {
	_, winPort, err := net.SplitHostPort(strings.TrimSpace(winningEp))
	if err != nil || winPort == "" {
		return endpoints
	}
	var samePort []string
	var otherPort []string
	for _, ep := range endpoints {
		if _, p, e := net.SplitHostPort(strings.TrimSpace(ep)); e == nil && p == winPort {
			samePort = append(samePort, ep)
		} else {
			otherPort = append(otherPort, ep)
		}
	}
	return append(samePort, otherPort...)
}

func runSmartAutoDualRace(
	parentCtx context.Context,
	masqueCreds masqueCredentials,
	clientAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	masqueMtu int,
	warpMtu int,
	awgCfg AwgConfig,
	privHex string,
	pubHex string,
	pskHex string,
	warpRawOrResolvedEp string,
	keepAlive int,
) (h3Sess *masqueSession, h3Err error, outCreds masqueCredentials, warpCandWorker *stripedWorker, warpEp string, warpScore tunnelQualityScore, warpHsMs int64, warpCandMs int64, warpCandOk bool) {
	warpCancelCtx, warpCancel := context.WithCancel(parentCtx)
	h3DialCtx, h3DialCancel := context.WithCancel(parentCtx)
	defer h3DialCancel()
	h3Done := make(chan struct{})
	warpDone := make(chan struct{})
	enrolledCredsCh := make(chan masqueCredentials, 1)

	var h3Res struct {
		sess  *masqueSession
		err   error
		creds masqueCredentials
	}
	go func() {
		defer close(h3Done)
		c := masqueCreds
		if strings.TrimSpace(c.PrivKeyB64) == "" || strings.TrimSpace(c.PeerPubB64) == "" {
			enrollCtx, enrollCancel := context.WithTimeout(h3DialCtx, 3500*time.Millisecond)
			pool := getMasqueCredsPool(enrollCtx, c, 1)
			enrollCancel()
			if len(pool) > 0 {
				c = pool[0]
			}
		}
		h3Res.creds = c
		select {
		case enrolledCredsCh <- c:
		default:
		}
		if strings.TrimSpace(c.PrivKeyB64) == "" {
			h3Res.err = errors.New("MASQUE credentials unavailable")
			return
		}
		h3Cands := buildMasqueH3EndpointList(c)
		h3Res.sess, h3Res.err = raceMasqueSessionWithBudget(parentCtx, h3DialCtx, c, h3Cands, false, clientAddrs, dnsAddrs, masqueMtu)
	}()

	var wRes struct {
		worker *stripedWorker
		ep     string
		score  tunnelQualityScore
		hsMs   int64
		ms     int64
		ok     bool
	}
	go func() {
		defer close(warpDone)
		t0 := time.Now()
		warpStartEp := strings.TrimSpace(warpRawOrResolvedEp)
		if warpStartEp != "" && !isIPLiteralEndpoint(warpStartEp) {
			if resolved, rErr := ResolveEndpointDoHContext(warpCancelCtx, warpStartEp, getActiveUseDoH()); rErr == nil {
				warpStartEp = resolved
			} else {
				warpStartEp = ""
			}
		}
		wCand, chosenWep, sc, ok := raceFastestWarpWorker(warpCancelCtx, clientAddrs, dnsAddrs, warpMtu, awgCfg, privHex, pubHex, pskHex, warpStartEp, keepAlive)
		if ok && wCand != nil {
			ms := time.Since(t0).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			wRes.worker = wCand
			wRes.ep = chosenWep
			wRes.score = sc
			wRes.hsMs = wCand.singleHandshakeRttMs
			wRes.ms = ms
			wRes.ok = true
		}
	}()

	reapLateWarp := false
	reapLateH3 := false
	select {
	case <-h3Done:
		if h3Res.sess != nil && h3Res.err == nil {
			grace := time.NewTimer(1800 * time.Millisecond)
			select {
			case <-warpDone:
				grace.Stop()
			case <-parentCtx.Done():
				grace.Stop()
				warpCancel()
				reapLateWarp = true
			case <-grace.C:
				warpCancel()
				reapLateWarp = true
			}
		} else {
			select {
			case <-warpDone:
			case <-parentCtx.Done():
				warpCancel()
				reapLateWarp = true
			}
		}
	case <-warpDone:
		if wRes.ok && wRes.worker != nil && wRes.score.dataOk {
			graceDur := 1500 * time.Millisecond
			if tier, comp := wRes.score.tierAndCompositeMs(); tier >= 3 && comp > 0 && comp <= 120 {
				graceDur = 450 * time.Millisecond
			}
			grace := time.NewTimer(graceDur)
			select {
			case <-h3Done:
				grace.Stop()
			case <-parentCtx.Done():
				grace.Stop()
				h3DialCancel()
				reapLateH3 = true
			case <-grace.C:
				h3DialCancel()
				reapLateH3 = true
			}
		} else {
			select {
			case <-h3Done:
			case <-parentCtx.Done():
				h3DialCancel()
				reapLateH3 = true
			}
		}
	}

	if reapLateWarp {
		go func() {
			<-warpDone
			warpCancel()
			if wRes.worker != nil && wRes.worker.dev != nil {
				wRes.worker.dev.Close()
			}
		}()
		return h3Res.sess, h3Res.err, h3Res.creds, nil, strings.TrimSpace(warpRawOrResolvedEp), tunnelQualityScore{}, 0, 0, false
	}

	warpCancel()
	if reapLateH3 {
		go func() {
			<-h3Done
			if h3Res.sess != nil {
				h3Res.sess.close()
			}
		}()
		retCreds := masqueCreds
		select {
		case ec := <-enrolledCredsCh:
			retCreds = ec
		default:
		}
		return nil, context.DeadlineExceeded, retCreds, wRes.worker, wRes.ep, wRes.score, wRes.hsMs, wRes.ms, wRes.ok && wRes.worker != nil
	}
	if wRes.ok && wRes.worker != nil {
		return h3Res.sess, h3Res.err, h3Res.creds, wRes.worker, wRes.ep, wRes.score, wRes.hsMs, wRes.ms, true
	}
	return h3Res.sess, h3Res.err, h3Res.creds, nil, strings.TrimSpace(warpRawOrResolvedEp), tunnelQualityScore{}, 0, 0, false
}

func spawnStripedWorkersAndPrewarm(
	ctx context.Context,
	primary *stripedWorker,
	transport string,
	rankedEps []string,
	masqueCreds masqueCredentials,
	clientAddrs []netip.Addr,
	dnsAddrs []netip.Addr,
	initialMTU int,
	awgCfg AwgConfig,
	keepAlive int,
	targetTotal int,
) {
	go prewarmMediaDCs(ctx, []*fastNet{primary.tnet})

	if (transport == "masque-h3" || transport == "masque-h2") && masqueCreds.PrivKeyB64 != "" {
		useH2 := transport == "masque-h2"
		buildMasqueStripedWorkersStream(ctx, masqueCreds, rankedEps, useH2, clientAddrs, dnsAddrs, initialMTU, targetTotal, func(s *masqueSession) {
			w := &stripedWorker{tnet: s.tnet, tun: s.tun, masque: s, role: "aux", endpoint: s.endpoint}
			w.lastRxNano.Store(monoNano())
			attachStripedWorkerIfActive(ctx, primary, transport, w)
		})
	} else if transport == "warp-awg" {
		auxCfgs := getAuxWarpPoolWithFallback(ctx, targetTotal-1, primary.tnet)
		epPool := make([]string, 0, len(rankedEps)+len(warpCleanIpCandidates))
		epSeen := make(map[string]bool, len(rankedEps)+len(warpCleanIpCandidates))
		addEp := func(ep string) {
			if _, canon, err := parseValidatedEndpointAddrPort(ep); err == nil && !epSeen[canon] {
				epSeen[canon] = true
				epPool = append(epPool, canon)
			}
		}
		for _, ep := range rankedEps {
			addEp(ep)
		}
		for _, ep := range warpCleanIpCandidates {
			addEp(ep)
		}
		epPool = prioritizePortEndpoints(epPool, primary.endpoint)
		primaryEp := strings.TrimSpace(primary.endpoint)
		if !isIPLiteralEndpoint(primaryEp) {
			if resolved, rErr := resolveEndpointStrict(primaryEp, getActiveUseDoH()); rErr == nil {
				primaryEp = resolved
			} else {
				primaryEp = ""
			}
		}
		if primaryEp == "" && len(epPool) > 0 {
			primaryEp = epPool[0]
		}
		var wg sync.WaitGroup
		for idx, c := range auxCfgs {
			ep := primaryEp
			if len(epPool) > 1 {
				ep = epPool[(idx+1)%len(epPool)]
			}
			if ep == "" {
				ep = c.Endpoint
			}
			wg.Add(1)
			go func(cfg warpGeneratedConfig, target string, fallbackEp string) {
				defer wg.Done()
				if ctx.Err() != nil {
					return
				}
				pHex, e1 := normalizeHexKey(cfg.PrivateKey)
				kHex, e2 := normalizeHexKey(cfg.PeerPublicKey)
				aCfg, e3 := parseAwgConfig(cfg.AwgParams)
				cAddrs, e4 := parseAddresses(cfg.ClientIP)
				if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
					return
				}
				startAux := func(dstEp string) (*stripedWorker, bool) {
					w, wErr := startWireGuardWorker(cAddrs, dnsAddrs, initialMTU, aCfg, pHex, kHex, "", dstEp, keepAlive)
					if wErr != nil {
						return nil, false
					}
					w.role = "aux"
					w.endpoint = dstEp
					triggerPeerHandshakeDirect(w.dev, kHex, false)
					if !waitForHandshakeQuick(w.dev, 1600*time.Millisecond) {
						w.dev.Close()
						return nil, false
					}
					return w, true
				}
				probeTargets := []string{"1.1.1.1:443", "149.154.167.51:443"}
				tryAuxEp := func(candidateEp string) (*stripedWorker, bool) {
					cw, cOk := startAux(candidateEp)
					if !cOk || cw == nil {
						return nil, false
					}
					pCtx, pCancel := context.WithTimeout(ctx, 2000*time.Millisecond)
					tlsOk := false
					synOk := false
					var pWg sync.WaitGroup
					pWg.Add(len(probeTargets))
					for idxPt, pt := range probeTargets {
						go func(isTlsTarget bool, addr string) {
							defer pWg.Done()
							c, pErr := cw.tnet.DialContext(pCtx, "tcp", addr)
							if pErr != nil || c == nil {
								return
							}
							if isTlsTarget {
								tc := tls.Client(c, &tls.Config{ServerName: "1.1.1.1", MinVersion: tls.VersionTLS12})
								hErr := tc.HandshakeContext(pCtx)
								_ = tc.Close()
								if hErr == nil {
									tlsOk = true
								}
							} else {
								_ = c.Close()
								synOk = true
							}
						}(idxPt == 0, pt)
					}
					pWg.Wait()
					pCancel()
					if !tlsOk && !synOk {
						cw.dev.Close()
						return nil, false
					}
					// If 1.1.1.1:443 TLS timed out while SYN passed, endpoint is MTU/UDP blackholed for real TLS flows.
					if !tlsOk {
						cw.dev.Close()
						return nil, false
					}
					return cw, true
				}
				var w *stripedWorker
				var ok bool
				tried := map[string]bool{}
				candidatesToTry := []string{target, fallbackEp}
				for _, poolEp := range epPool {
					candidatesToTry = append(candidatesToTry, poolEp)
					if len(candidatesToTry) >= 6 {
						break
					}
				}
				for _, candEp := range candidatesToTry {
					if candEp == "" || !isIPLiteralEndpoint(candEp) || tried[candEp] || ctx.Err() != nil {
						continue
					}
					tried[candEp] = true
					if w, ok = tryAuxEp(candEp); ok && w != nil {
						break
					}
				}
				if ok && w != nil {
					attachStripedWorkerIfActive(ctx, primary, transport, w)
				}
			}(c, ep, primaryEp)
		}
		wg.Wait()
	}
}

func watchdogStepInterval() time.Duration {
	if backgroundPowerMode.Load() && !desktopModeFlag.Load() && !HasActiveVoipStreams() {
		return 45 * time.Second
	}
	if watchdogOffline.Load() {
		return 30 * time.Second
	}
	switch f := watchdogConsecFails.Load(); {
	case f <= 0:
		return 3 * time.Second
	case f == 1:
		return 6 * time.Second
	case f == 2:
		return 12 * time.Second
	case f == 3:
		return 24 * time.Second
	default:
		return 30 * time.Second
	}
}

func hasRecentSocksTraffic(window time.Duration) bool {
	if getActiveProxyStreamCount() > 0 {
		return true
	}
	lastRxAt := lastPeerRxAtNano.Load()
	age := monoNano() - lastRxAt
	return lastRxAt > 0 && age >= 0 && age < int64(window)
}

func shadowProbeAndMaybePromoteWarp(ctx context.Context, sess *masqueSession, tMode string, isRoam bool, confirmCount *int) bool {
	if sess == nil || sess.closed.Load() || tMode != "auto" {
		return false
	}
	if backgroundPowerMode.Load() && !hasRecentSocksTraffic(60*time.Second) {
		return false
	}
	if !isRoam && time.Now().Unix()-lastTransportSwitchAt.Load() < 120 {
		return false
	}

	mu.Lock()
	canProbe := running && activeMasque == sess && activePrivHex != "" && activePeerPubHex != "" && !sess.closed.Load()
	if !canProbe {
		mu.Unlock()
		return false
	}
	clientAddrs := activeClientAddrs
	dnsAddrs := activeDnsAddrs
	awgCfg := activeAwgCfg
	privHex := activePrivHex
	pubHex := activePeerPubHex
	pskHex := activePskHex
	rawEp := activeRawEp
	resolvedEp := activeResolvedEp
	useDoH := activeUseDoH
	keepAlive := activeKeepAlive
	targetChannels := activeTargetChannels
	mu.Unlock()

	wgMtu := defaultMTU
	if nested := computeNestedCapMTU(int(hostLinkMTU.Load()), hostOuterVpn.Load()); nested < wgMtu {
		wgMtu = nested
	}
	warpBaseEp := strings.TrimSpace(resolvedEp)
	if !isIPLiteralEndpoint(warpBaseEp) {
		warpBaseEp = strings.TrimSpace(rawEp)
		if warpBaseEp != "" && !isIPLiteralEndpoint(warpBaseEp) {
			if r, rErr := ResolveEndpointDoHContext(ctx, warpBaseEp, useDoH); rErr == nil {
				warpBaseEp = r
			} else {
				warpBaseEp = ""
			}
		}
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, 2600*time.Millisecond)
	defer probeCancel()
	wCand, warpEp, wScore, ok := raceFastestWarpWorker(probeCtx, clientAddrs, dnsAddrs, wgMtu, awgCfg, privHex, pubHex, pskHex, warpBaseEp, keepAlive)
	if !ok || wCand == nil {
		if confirmCount != nil {
			*confirmCount = 0
		}
		return false
	}
	mIncScore := probeProtocolMultiMetric(probeCtx, sess.tnet, 1400*time.Millisecond)
	sess.setLastScore(mIncScore)
	if !shouldSwitchTransport(mIncScore, wScore) {
		wCand.dev.Close()
		if confirmCount != nil {
			*confirmCount = 0
		}
		return false
	}
	if confirmCount != nil && !isRoam {
		*confirmCount++
		if *confirmCount < 2 {
			wCand.dev.Close()
			RecordDiag("WATCHDOG", "WARP_CHALLENGER_1OF2", fmt.Sprintf("ep=%s dcMed=%d udp=%d", warpEp, wScore.dcMedianRttMs, wScore.udpRttMs))
			return false
		}
	}

	newCtx, newCancel := context.WithCancel(context.Background())
	var curMtu int
	if cm, err := wCand.tun.MTU(); err == nil && cm > 0 {
		curMtu = cm
	} else {
		curMtu = wgMtu
	}

	mu.Lock()
	if !running || activeMasque != sess || ctx.Err() != nil {
		mu.Unlock()
		newCancel()
		wCand.dev.Close()
		return false
	}
	prevRx, prevTx, _ := readActiveTotalsLocked()
	stopTunnelWorkersOnlyLocked()
	baseRxBytes += prevRx
	baseTxBytes += prevTx
	wCand.role = "primary"
	wCand.endpoint = warpEp
	activeDev = wCand.dev
	activeMasque = nil
	activeMasqueAtomic.Store(false)
	activeMasqueH2Atomic.Store(false)
	activeWorkers = []*stripedWorker{wCand}
	activeTargetChannels = targetChannels
	stripeCursor.Store(0)
	activeTransport = "warp-awg"
	activeTun = wCand.tun
	activeCtx = newCtx
	activeCancel = newCtxCancelOrFallback(newCancel)
	activeTnet = wCand.tnet
	activeResolvedEp = warpEp
	activeMtu = curMtu
	watchdogStalled.Store(false)
	tcpDialConsecFails.Store(0)
	notifyMuxWaitersLocked()
	mu.Unlock()

	autoFailoverCount.Add(1)
	tunnelStartEpoch.Add(1)
	recoveryEpoch.Add(1)
	lastTransportSwitchAt.Store(time.Now().Unix())
	invalidateArbiterCache()
	_, wComp := wScore.tierAndCompositeMs()
	_, mComp := mIncScore.tierAndCompositeMs()
	reason := "watchdog_warp_beats_masque"
	if isRoam {
		reason = "roam_warp_beats_masque"
	}
	recordArbiterDecision("auto", "warp-awg", wComp, mComp, reason)
	RecordDiag("TUNNEL", "SWITCHBACK_WARP", fmt.Sprintf("ep=%s wComp=%d mComp=%d roam=%v", warpEp, wComp, mComp, isRoam))
	ResetActiveProxyConnections("masque_to_warp_switchback")
	go tunnelWatchdogLoop(newCtx, wCand.dev, pubHex)
	go tunnelBandwidthSamplerLoop(newCtx, wCand.dev, nil)
	return true
}

func newCtxCancelOrFallback(fn context.CancelFunc) context.CancelFunc {
	return fn
}

func masqueWatchdogLoop(ctx context.Context, sess *masqueSession, tMode string) {
	lastRx, lastTx, _ := readActiveTotalsForSession(nil, sess)
	lastPrimRx, lastPrimTx, _ := sess.stats()
	var stalledTicks int
	var fgTicks int
	var dcDeadTicks int
	var dcSlowTicks int
	var warpChallengerWins int
	var lastWarpChallengeAt time.Time
	warpChallengeBackoff := 90 * time.Second
	var wasOffline bool

	triggerH3ToH2Failover := func(reason string) bool {
		RecordDiag("WATCHDOG", "MASQUE_H3_THROTTLED_TO_H2", fmt.Sprintf("reason=%s mode=%s", reason, tMode))
		recordH3Cooldown(currentNetSig())
		if forceRebindAndHandshakeInternal(false) {
			ResetActiveProxyConnections("masque_h3_to_h2")
			return true
		}
		return false
	}

	timer := time.NewTimer(watchdogStepInterval())
	defer timer.Stop()
	h2RetryBackoff := 90 * time.Second

	for {
		stepDur := watchdogStepInterval()
		if sess.closed.Load() && stepDur > 5*time.Second {
			stepDur = 5 * time.Second
		}
		timer.Reset(stepDur)
		wakeCh := getBgPowerWakeCh()
		select {
		case <-ctx.Done():
			return
		case <-wakeCh:
		case <-stallNotifyCh:
		case <-timer.C:
		}
		if !isActiveSession(nil, sess) {
			return
		}
		if !hasOutboundSystemRoute("1.1.1.1:80") {
			wasOffline = true
			watchdogOffline.Store(true)
			stalledTicks = 0
			dcDeadTicks = 0
			dcSlowTicks = 0
			warpChallengerWins = 0
			watchdogStalled.Store(false)
			continue
		}
		if wasOffline {
			wasOffline = false
			watchdogOffline.Store(false)
			watchdogConsecFails.Store(0)
			stalledTicks = 0
			dcDeadTicks = 0
			dcSlowTicks = 0
			warpChallengerWins = 0
			h2RetryBackoff = 90 * time.Second
			warpChallengeBackoff = 90 * time.Second
			watchdogStalled.Store(false)
			if forceRebindAndHandshakeInternal(false) {
				ResetActiveProxyConnections("masque_route_restored")
				return
			}
			continue
		}

		rx, tx, hsSec := readActiveTotalsForSession(nil, sess)
		primRx, primTx, _ := sess.stats()
		updatePeerLivenessFromCounters(rx, hsSec)
		maintainAuxiliaryStripedWorkers()
		anyRxMoved := rx > lastRx
		primStalled := primTx > lastPrimTx+4096 && primRx == lastPrimRx && !anyRxMoved
		if !sess.closed.Load() && sess.connected.Load() && (anyRxMoved || tx <= lastTx+2048) && !primStalled {
			watchdogStalled.Store(false)
			watchdogConsecFails.Store(0)
			stalledTicks = 0
			dcDeadTicks = 0
			maybeBackgroundAuxRewarm()
			if sess.useH2 && (tMode == "auto" || tMode == "masque" || tMode == "") && (!backgroundPowerMode.Load() || hasRecentSocksTraffic(60*time.Second)) {
				// Probe H3 recovery using a distinct aux EC credential (never stomping primary H2);
				// remove unreachable stream==0 gate since MTProto holds long-lived streams open.
				h2ProbeMu.Lock()
				shouldRetryH3 := time.Since(sess.h2StartedAt) >= h2RetryBackoff && time.Since(lastH2ToH3ProbeAt) >= h2RetryBackoff
				if shouldRetryH3 {
					lastH2ToH3ProbeAt = time.Now()
				}
				h2ProbeMu.Unlock()
				if shouldRetryH3 {
					auxCreds := distinctAuxMasqueCreds(sess.creds, getMasqueCredsPool(ctx, sess.creds, 2), 1)
					if len(auxCreds) > 0 {
						clearH3Cooldown(currentNetSig())
						invalidateArbiterCache()
						if h3Test, h3Err := raceMasqueSession(ctx, auxCreds[0], buildMasqueH3EndpointList(auxCreds[0]), false, nil, nil, effectiveMasqueInnerMTU()); h3Err == nil && h3Test != nil {
							h3Test.close()
							RecordDiag("WATCHDOG", "MASQUE_H2_TO_H3_RECOVER", "H3 unblocked")
							if forceRebindAndHandshakeInternal(false) {
								ResetActiveProxyConnections("masque_h2_to_h3")
								return
							}
						}
					}
					if h2RetryBackoff < 600*time.Second {
						h2RetryBackoff *= 2
						if h2RetryBackoff > 600*time.Second {
							h2RetryBackoff = 600 * time.Second
						}
					}
				}
			}
		} else if sess.closed.Load() || !sess.connected.Load() || (tx > lastTx+4096 && rx == lastRx) || primStalled {
			stalledTicks++
			if watchdogConsecFails.Load() < 4 {
				watchdogConsecFails.Add(1)
			}
			if stalledTicks >= 2 {
				watchdogStalled.Store(true)
			}
			if !sess.useH2 && stalledTicks >= 2 && (tMode == "auto" || tMode == "masque" || tMode == "") {
				if triggerH3ToH2Failover(fmt.Sprintf("stalledTicks=%d primStall=%v", stalledTicks, primStalled)) {
					return
				}
			}
			if sess.closed.Load() || (sess.useH2 && (primStalled || stalledTicks >= 2)) || stalledTicks >= 4 {
				RecordDiag("WATCHDOG", "MASQUE_RECOVER", fmt.Sprintf("closed=%v h2=%v primStall=%v mode=%s", sess.closed.Load(), sess.useH2, primStalled, tMode))
				invalidateArbiterCache()
				if forceRebindAndHandshakeInternal(false) {
					ResetActiveProxyConnections("masque_stall_recover")
					return
				}
			}
		}
		if (!backgroundPowerMode.Load() || hasRecentSocksTraffic(60*time.Second)) && sess.tnet != nil {
			fgTicks++
			if (rx == lastRx && fgTicks%10 == 0) || stalledTicks >= 1 || dcDeadTicks >= 1 {
				dcAlive := false
				var bestRtt time.Duration
				probeTimeout := 2200 * time.Millisecond
				deadThresh := 2
				if sess.useH2 {
					probeTimeout = 3500 * time.Millisecond
					deadThresh = 3
				}
				for _, dcAddr := range []string{"149.154.167.51:443", "149.154.167.91:443"} {
					pCtx, pCancel := context.WithTimeout(ctx, probeTimeout)
					t0 := time.Now()
					probeConn, pErr := sess.tnet.DialContext(pCtx, "tcp", dcAddr)
					pCancel()
					if pErr == nil && probeConn != nil {
						rtt := time.Since(t0)
						_ = probeConn.Close()
						dcAlive = true
						if bestRtt == 0 || rtt < bestRtt {
							bestRtt = rtt
						}
						break
					}
				}
				if dcAlive {
					dcDeadTicks = 0
					sess.lastVerifiedLiveNano.Store(monoNano())
					curScore := sess.getLastScore()
					masqueDegraded := sess.useH2 || bestRtt > 250*time.Millisecond || (curScore.udpOk && curScore.udpRttMs > 250) || (!curScore.udpOk && curScore.dcReachable > 0)
					if tMode == "auto" && masqueDegraded {
						sinceChal := time.Since(lastWarpChallengeAt)
						waitChal := warpChallengeBackoff
						if warpChallengerWins == 1 {
							waitChal = 20 * time.Second
						}
						if lastWarpChallengeAt.IsZero() || sinceChal >= waitChal {
							lastWarpChallengeAt = time.Now()
							if shadowProbeAndMaybePromoteWarp(ctx, sess, tMode, false, &warpChallengerWins) {
								return
							}
							if warpChallengerWins == 0 && warpChallengeBackoff < 600*time.Second {
								warpChallengeBackoff *= 2
								if warpChallengeBackoff > 600*time.Second {
									warpChallengeBackoff = 600 * time.Second
								}
							}
						}
					}
					if !sess.useH2 && bestRtt > 350*time.Millisecond && (tMode == "auto" || tMode == "masque" || tMode == "") {
						dcSlowTicks++
						if dcSlowTicks >= 2 {
							if triggerH3ToH2Failover(fmt.Sprintf("dcSlowMs=%d", bestRtt.Milliseconds())) {
								return
							}
						}
					} else {
						dcSlowTicks = 0
					}
				} else if ctx.Err() == nil && hasOutboundSystemRoute("1.1.1.1:80") {
					dcDeadTicks++
					if dcDeadTicks >= deadThresh {
						RecordDiag("WATCHDOG", "MASQUE_DC_DEAD_RECOVER", fmt.Sprintf("mode=%s", tMode))
						if !sess.useH2 {
							invalidateArbiterCache()
						}
						if forceRebindAndHandshakeInternal(false) {
							ResetActiveProxyConnections("masque_dc_dead_recover")
							return
						}
					}
				}
			}
		} else {
			fgTicks = 0
			dcDeadTicks = 0
			dcSlowTicks = 0
		}
		lastRx, lastTx = rx, tx
		lastPrimRx, lastPrimTx = primRx, primTx
	}
}

func isProxyBlackholeStalled(proxyBlackholeTx, proxyRxDelta, rxDelta uint64) bool {
	return proxyBlackholeTx >= 4096 && proxyRxDelta == 0 && rxDelta <= 256
}

// tunnelWatchdogLoop runs 24/7 inside the Go runtime to guarantee cellular CGNAT continuity:
//  1. During initial startup, performs fast UDP ephemeral port hopping (listen_port=0) plus clean peer
//     refresh to bypass wireguard-go's 5s RekeyTimeout instead of waiting 5+ seconds on cellular loss.
//  2. Continuously monitors RX/TX progress (ignoring small 32B keepalive packets) and handshake freshness,
//     automatically hopping ports and re-handshaking whenever a mobile CGNAT pinhole collapses or stalls.
func tunnelWatchdogLoop(ctx context.Context, dev *device.Device, pubHex string) {
	// Phase 1: Initial handshake warmup. Try soft retries first (350ms, 900ms), then perform
	// at most one hard port hop at 2200ms only if no handshake has landed yet.
	retryDelays := []time.Duration{350 * time.Millisecond, 900 * time.Millisecond, 2200 * time.Millisecond}
	for idx, wait := range retryDelays {
		if hasCompletedHandshake(dev) || !isActiveDevice(dev) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if hasCompletedHandshake(dev) || !isActiveDevice(dev) {
			break
		}
		if idx < len(retryDelays)-1 {
			triggerPeerHandshakeDirect(dev, pubHex, true)
		} else {
			hopActivePeer(true, true)
		}
	}

	// Phase 2: 24/7 continuous health & CGNAT pinhole guardian (3s foreground / 45s background idle)
	lastRx, lastTx, _ := readActiveTotals(dev)
	lastProxyRx, lastProxyTx := readProxyClientTotals()
	var proxyBlackholeTx uint64
	var stalledTicks int
	var noHandshakeTicks int
	var noHandshakeBackoffTicks = 3 // 9s -> 18s -> 30s
	var lastHardHopAt time.Time
	var wasSystemOffline bool
	var softHopTried bool

	timer := time.NewTimer(watchdogStepInterval())
	defer timer.Stop()

	for {
		timer.Reset(watchdogStepInterval())
		wakeCh := getBgPowerWakeCh()
		select {
		case <-ctx.Done():
			return
		case <-wakeCh:
		case <-stallNotifyCh:
		case <-timer.C:
		}
		if !isActiveDevice(dev) {
			return
		}

		rx, tx, hsSec := readActiveTotals(dev)
		updatePeerLivenessFromCounters(rx, hsSec)
		nowSec := time.Now().Unix()

		needRouteCheck := wasSystemOffline || hsSec <= 0 || (nowSec-hsSec) >= 25 || rx == lastRx
		if needRouteCheck {
			mu.Lock()
			curEp := activeResolvedEp
			mu.Unlock()
			if !hasOutboundSystemRoute(curEp) {
				wasSystemOffline = true
				watchdogOffline.Store(true)
				stalledTicks = 0
				noHandshakeTicks = 0
				softHopTried = false
				watchdogStalled.Store(false)
				continue
			}
			if wasSystemOffline {
				wasSystemOffline = false
				watchdogOffline.Store(false)
				watchdogConsecFails.Store(0)
				if hopActivePeer(true, true) {
					if !isNestedOrLowMtuLink() && GetActiveMTU() == warpCompactMTU {
						setActiveTunnelMTUInternal(minMTU, "RECOVERED_WARP_1280")
					}
					CalibrateActiveTunnelMTUAsync()
				}
				ResetActiveProxyConnections("watchdog_route_restored")
				lastHardHopAt = time.Now()
				stalledTicks = 0
				noHandshakeTicks = 0
				softHopTried = false
				watchdogStalled.Store(false)
				lastRx, lastTx, _ = readActiveTotals(dev)
				continue
			}
		}

		maintainAuxiliaryStripedWorkers()

		if rx < lastRx || tx < lastTx {
			lastRx, lastTx = rx, tx
			lastProxyRx, lastProxyTx = readProxyClientTotals()
			proxyBlackholeTx = 0
			stalledTicks = 0
			noHandshakeTicks = 0
			softHopTried = false
			watchdogStalled.Store(false)
			continue
		}
		if rx > lastRx {
			softHopTried = false
			watchdogStalled.Store(false)
			watchdogConsecFails.Store(0)
		}

		txDelta := tx - lastTx
		canHardHop := lastHardHopAt.IsZero() || time.Since(lastHardHopAt) >= 20*time.Second

		// Case A1: Never completed a handshake; nudge softly and apply backed-off hard hops (9s -> 18s -> 30s),
		// switching automatically from blocked UDP/WARP to MASQUE in Smart Auto mode.
		if hsSec <= 0 {
			noHandshakeTicks++
			if watchdogConsecFails.Load() < 4 {
				watchdogConsecFails.Add(1)
			}
			nestedLink := isNestedOrLowMtuLink()
			if ((noHandshakeTicks >= 2 && canHardHop) || (noHandshakeTicks >= 1 && nestedLink)) && failOverBlockedWarpToMasqueLockedCheck(dev) {
				return
			}
			if noHandshakeTicks >= noHandshakeBackoffTicks && canHardHop {
				hopActivePeer(true, true)
				lastHardHopAt = time.Now()
				noHandshakeTicks = 0
				if noHandshakeBackoffTicks < 10 {
					noHandshakeBackoffTicks += 3
				}
				stalledTicks = 0
				lastRx, lastTx, _ = readActiveTotals(dev)
				continue
			}
			triggerPeerHandshakeDirect(dev, pubHex, true)
			lastRx, lastTx = rx, tx
			lastProxyRx, lastProxyTx = readProxyClientTotals()
			continue
		}
		noHandshakeTicks = 0
		noHandshakeBackoffTicks = 3
		hsAge := nowSec - hsSec

		// Case B: Outbound payload (>=256B) with zero inbound RX across 3s intervals.
		// Step down upload MTU cleanly (1420->1280->1240->1200) on first TX stall and prefer
		// a non-destructive port hop (replace_peers=false) when keys are fresh (<90s).
		rxDelta := rx - lastRx
		proxyRx, proxyTx := readProxyClientTotals()
		proxyRxDelta := proxyRx - lastProxyRx
		proxyTxDelta := proxyTx - lastProxyTx
		if proxyRxDelta > 0 {
			proxyBlackholeTx = 0
		} else if proxyTxDelta > 0 {
			proxyBlackholeTx += proxyTxDelta
		}
		proxyBlackholed := isProxyBlackholeStalled(proxyBlackholeTx, proxyRxDelta, rxDelta)
		dialConsecFails := tcpDialConsecFails.Load()
		dialBlackholed := dialConsecFails >= 2 && proxyRxDelta == 0
		stalled := (txDelta >= 256 && rxDelta == 0) ||
			(txDelta >= 1024 && rxDelta <= 128) ||
			(hsAge > 220 && txDelta >= 128 && rxDelta == 0) ||
			proxyBlackholed ||
			dialBlackholed
		if stalled {
			stalledTicks++
			if stalledTicks >= 2 || dialBlackholed {
				watchdogStalled.Store(true)
			}
			// Try 1 fast WARP port hop before escalating to MASQUE failover so a single clogged
			// UDP port never locks Smart Auto out of an otherwise healthy WARP path.
			if (stalledTicks == 1 || (dialBlackholed && !softHopTried)) && canHardHop {
				softHopTried = true
				hopActivePeer(true, hsAge >= 90)
				lastHardHopAt = time.Now()
				if waitForHandshakeQuick(dev, 850*time.Millisecond) {
					stalledTicks = 0
					lastRx, lastTx, _ = readActiveTotals(dev)
					lastProxyRx, lastProxyTx = readProxyClientTotals()
					continue
				}
			}
			if (stalledTicks >= 2 || dialBlackholed) && failOverBlockedWarpToMasqueLockedCheck(dev) {
				if dialBlackholed {
					RecordDiag("WATCHDOG", "WARP_DIAL_BLACKHOLE", fmt.Sprintf("consecFails=%d hsAge=%d", dialConsecFails, hsAge))
				}
				return
			}
			if stalledTicks == 1 && txDelta >= 2048 && rxDelta <= 256 {
				curMtu := GetActiveMTU()
				if nextMtu := nextStallStepDownMTU(curMtu); nextMtu < curMtu {
					StepDownActiveTunnelMTU(nextMtu, "watchdog_tx_stall")
				}
			}
			if stalledTicks >= 3 && canHardHop {
				watchdogRecoveries.Add(1)
				if hsAge < 90 && !softHopTried {
					softHopTried = true
					RecordDiag("WATCHDOG", "SOFT_HOP", fmt.Sprintf("txDelta=%d hsAge=%d", txDelta, hsAge))
					hopActivePeer(true, false)
				} else {
					softHopTried = false
					RecordDiag("WATCHDOG", "STALL_HOP", fmt.Sprintf("txDelta=%d hsAge=%d", txDelta, hsAge))
					hopActivePeer(true, true)
					if hsAge >= 180 {
						ResetActiveProxyConnections("watchdog_expired_stall")
					}
				}
				lastHardHopAt = time.Now()
				stalledTicks = 0
				lastRx, lastTx, _ = readActiveTotals(dev)
				continue
			}
			triggerPeerHandshakeDirect(dev, pubHex, true)
		} else {
			stalledTicks = 0
			watchdogStalled.Store(false)
			maybeBackgroundAuxRewarm()
		}

		lastRx, lastTx = rx, tx
		lastProxyRx, lastProxyTx = proxyRx, proxyTx
	}
}

func readDevicePeerPubAndHs(dev *device.Device) (pubHex string, hsSec int64) {
	if dev == nil {
		return "", 0
	}
	ipcOut, err := dev.IpcGet()
	if err != nil || ipcOut == "" {
		return "", 0
	}
	for _, line := range strings.Split(ipcOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "public_key=") {
			pubHex = strings.TrimPrefix(line, "public_key=")
		} else if strings.HasPrefix(line, "last_handshake_time_sec=") {
			hsSec, _ = strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64)
		}
	}
	return pubHex, hsSec
}

func readDeviceCounters(dev *device.Device) (rx uint64, tx uint64, hsSec int64) {
	if dev == nil {
		return 0, 0, 0
	}
	ipcOut, err := dev.IpcGet()
	if err != nil || ipcOut == "" {
		return 0, 0, 0
	}
	for _, line := range strings.Split(ipcOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "rx_bytes=") {
			rx, _ = strconv.ParseUint(strings.TrimPrefix(line, "rx_bytes="), 10, 64)
		} else if strings.HasPrefix(line, "tx_bytes=") {
			tx, _ = strconv.ParseUint(strings.TrimPrefix(line, "tx_bytes="), 10, 64)
		} else if strings.HasPrefix(line, "last_handshake_time_sec=") {
			hsSec, _ = strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64)
		}
	}
	return rx, tx, hsSec
}

// UpdatePeerEndpoint updates the WireGuard peer endpoint dynamically on genuine network handoff,
// hops onto a fresh OS ephemeral UDP port (:0), resets peer RekeyTimeout/sticky source state,
// and waits briefly to confirm the new Noise handshake completed across the new interface.
func UpdatePeerEndpoint(endpoint string) error {
	mu.Lock()
	useDoH := activeUseDoH
	isUp := running && (activeDev != nil || activeMasque != nil)
	mu.Unlock()
	if isUp {
		resetWatchdogBackoffAndWake()
	}

	ClearDnsCache()
	resolved, err := ResolveEndpointDoH(endpoint, useDoH)

	mu.Lock()
	if !running || (activeDev == nil && activeMasque == nil) || (activeDev != nil && activePeerPubHex == "") {
		mu.Unlock()
		return errors.New("tunnel is not running")
	}
	dev := activeDev
	masqueSess := activeMasque
	if !(dev == nil && masqueSess != nil) {
		activeRawEp = endpoint
		if err == nil && resolved != "" {
			activeResolvedEp = resolved
		}
	}
	pubHex := activePeerPubHex
	sessCtx := activeCtx
	tMode := activeAwgCfg.Transport
	if tMode == "" {
		tMode = "auto"
	}
	mu.Unlock()

	if dev == nil && masqueSess != nil {
		if sessCtx == nil {
			sessCtx = context.Background()
		}
		if !masqueSess.closed.Load() && masqueSess.connected.Load() && probeSessionQuickLive(sessCtx, masqueSess) {
			RecordDiag("ROAM", "MASQUE_KEEP_HOT", masqueSess.endpoint)
			curSig := currentNetSig()
			if curSig != "" && masqueSess.swapDialedNetSigIfChanged(curSig) {
				invalidateArbiterCache()
				if tMode == "auto" && (!backgroundPowerMode.Load() || hasRecentSocksTraffic(60*time.Second)) {
					if roamArbitrateInFlight.CompareAndSwap(false, true) {
						go func(s *masqueSession, rc context.Context, mode string) {
							defer roamArbitrateInFlight.Store(false)
							_ = shadowProbeAndMaybePromoteWarp(rc, s, mode, true, nil)
						}(masqueSess, sessCtx, tMode)
					}
				}
			}
			return nil
		}
		if !rebindMasqueTunnel() {
			return errors.New("MASQUE roaming rebind failed")
		}
		return nil
	}

	if !hopActivePeerInternal(true, true, true) {
		return errors.New("tunnel is not running")
	}
	if waitForHandshakeQuick(dev, 1400*time.Millisecond) {
		CalibrateActiveTunnelMTUAsync()
		return nil
	}
	// Soft re-nudge after 180ms in case Android netd switched routes asynchronously
	time.Sleep(180 * time.Millisecond)
	if !isActiveDevice(dev) {
		return nil
	}
	triggerPeerHandshakeDirect(dev, pubHex, true)
	if waitForHandshakeQuick(dev, 900*time.Millisecond) {
		CalibrateActiveTunnelMTUAsync()
		return nil
	}
	RecordDiag("ROAM", "EP_UPDATE_TIMEOUT", endpoint)
	go func(d *device.Device) {
		_ = failOverBlockedWarpToMasqueLockedCheck(d)
	}(dev)
	return nil
}

func failOverBlockedWarpToMasqueLockedCheck(dev *device.Device) bool {
	if !warpToMasqueFailoverInFlight.CompareAndSwap(false, true) {
		return false
	}
	defer warpToMasqueFailoverInFlight.Store(false)
	mu.Lock()
	canSwitch := running && activeDev == dev &&
		(activeAwgCfg.Transport == "" || activeAwgCfg.Transport == "auto") &&
		isCloudflareWarpEndpoint(activeRawEp, activeResolvedEp) &&
		activeAwgCfg.MasqueKey != "" && activeAwgCfg.MasquePeerPub != ""
	if !canSwitch {
		mu.Unlock()
		return false
	}
	clientAddrs := activeClientAddrs
	dnsAddrs := activeDnsAddrs
	awgCfg := activeAwgCfg
	creds := masqueCredentials{
		PrivKeyB64: awgCfg.MasqueKey,
		PeerPubB64: awgCfg.MasquePeerPub,
		ClientIP:   awgCfg.MasqueIP,
	}
	sMode := activeStripingMode
	keepAlive := activeKeepAlive
	mtu := activeMtu
	if mCap := effectiveMasqueInnerMTU(); mtu <= 0 || mtu > mCap {
		mtu = mCap
	}
	_, targetChannels := resolveEffectiveStriping(sMode, true, externalConflictLock.Load())
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	var sess *masqueSession
	var trans string
	h3Cands := buildMasqueH3EndpointList(creds)
	if s1, e1 := raceMasqueSession(ctx, creds, h3Cands, false, clientAddrs, dnsAddrs, mtu); e1 == nil {
		sess = s1
		trans = "masque-h3"
	} else {
		h2Cands := buildMasqueH2EndpointList(creds)
		if s2, e2 := raceMasqueSession(ctx, creds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); e2 == nil {
			sess = s2
			trans = "masque-h2"
		}
	}
	if sess == nil {
		cancel()
		return false
	}

	mu.Lock()
	if !running || activeDev != dev {
		mu.Unlock()
		sess.close()
		cancel()
		return false
	}
	prevRx, prevTx, _ := readActiveTotalsLocked()
	stopTunnelWorkersOnlyLocked()
	baseRxBytes += prevRx
	baseTxBytes += prevTx
	w := &stripedWorker{tnet: sess.tnet, tun: sess.tun, masque: sess, role: "primary", endpoint: sess.endpoint}
	activeMasque = sess
	activeMasqueAtomic.Store(true)
	activeMasqueH2Atomic.Store(sess.useH2)
	activeWorkers = []*stripedWorker{w}
	activeTargetChannels = targetChannels
	stripeCursor.Store(0)
	activeTransport = trans
	activeTun = sess.tun
	activeCtx = ctx
	activeCancel = cancel
	activeTnet = sess.tnet
	activeResolvedEp = sess.endpoint
	mCap := effectiveMasqueSessionCapMTU(sess)
	if sess.useH2 || mtu > mCap {
		mtu = mCap
	}
	activeMtu = mtu
	watchdogStalled.Store(false)
	tcpDialConsecFails.Store(0)
	notifyMuxWaitersLocked()
	mu.Unlock()

	autoFailoverCount.Add(1)
	lastTransportSwitchAt.Store(time.Now().Unix())
	invalidateArbiterCache()
	if trans == "masque-h2" {
		recordH3Cooldown(currentNetSig())
	}
	recordArbiterDecision("auto", trans, 0, sess.handshakeRttMs, "runtime_warp_blocked_failover_masque")
	RecordDiag("TUNNEL", "AUTO_FAILOVER_MASQUE", fmt.Sprintf("transport=%s ep=%s", trans, sess.endpoint))
	ResetActiveProxyConnections("warp_to_masque_failover")
	go masqueWatchdogLoop(ctx, sess, "auto")
	go tunnelBandwidthSamplerLoop(ctx, nil, sess)
	if targetChannels > 1 && !(backgroundPowerMode.Load() && !desktopModeFlag.Load() && !HasActiveVoipStreams()) {
		epPool := buildMasqueH3EndpointList(creds)
		if trans == "masque-h2" {
			epPool = buildMasqueH2EndpointList(creds)
		}
		go spawnStripedWorkersAndPrewarm(ctx, w, trans, epPool, creds, clientAddrs, dnsAddrs, mtu, awgCfg, keepAlive, targetChannels)
	}
	return true
}

func rebindMasqueTunnel() bool {
	rebindMu.Lock()
	defer rebindMu.Unlock()

	mu.Lock()
	if !running || activeMasque == nil {
		mu.Unlock()
		return false
	}
	clientAddrs := activeClientAddrs
	dnsAddrs := activeDnsAddrs
	awgCfg := activeAwgCfg
	creds := activeMasque.creds
	tMode := awgCfg.Transport
	if tMode == "" {
		tMode = "auto"
	}
	sMode := activeStripingMode
	keepAlive := activeKeepAlive
	masqueMtu := effectiveMasqueInnerMTU()
	wgMtu := defaultMTU
	if nested := computeNestedCapMTU(int(hostLinkMTU.Load()), hostOuterVpn.Load()); nested < wgMtu {
		wgMtu = nested
	}
	mtu := masqueMtu
	privHex := activePrivHex
	pubHex := activePeerPubHex
	pskHex := activePskHex
	rawEp := activeRawEp
	resolvedEp := activeResolvedEp
	useDoH := activeUseDoH
	oldMasque := activeMasque
	startEpoch := tunnelStartEpoch.Load()
	mu.Unlock()

	// Close the stale MASQUE session before redialing with the same EC credential so
	// Cloudflare's edge releases the prior return route cleanly without stomping.
	if oldMasque != nil {
		oldMasque.close()
	}

	warpBaseEp := strings.TrimSpace(resolvedEp)
	if !isIPLiteralEndpoint(warpBaseEp) {
		warpBaseEp = strings.TrimSpace(rawEp)
		if warpBaseEp != "" && !isIPLiteralEndpoint(warpBaseEp) {
			if r, rErr := resolveEndpointStrict(warpBaseEp, useDoH); rErr == nil {
				warpBaseEp = r
			} else {
				warpBaseEp = ""
			}
		}
	}

	_, targetChannels := resolveEffectiveStriping(sMode, true, externalConflictLock.Load())

	ctx, cancel := context.WithCancel(context.Background())
	var newPrimary *stripedWorker
	var chosenTrans, chosenEp string
	var rankedEps []string
	netSig := currentNetSig()
	h3Cooling := isH3CoolingDown(netSig)

	if tMode == "masque-h2" {
		h2Cands := buildMasqueH2EndpointList(creds)
		if sess2, err2 := raceMasqueSession(ctx, creds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); err2 == nil {
			newPrimary = &stripedWorker{tnet: sess2.tnet, tun: sess2.tun, masque: sess2, role: "primary", endpoint: sess2.endpoint}
			chosenTrans = "masque-h2"
			chosenEp = sess2.endpoint
			mtu = masqueH2InnerMTU
			rankedEps = append([]string{sess2.endpoint}, h2Cands...)
			recordArbiterDecision(tMode, chosenTrans, 0, sess2.handshakeRttMs, "rebind_masque_h2")
		}
	}

	if newPrimary == nil && tMode == "auto" && privHex != "" && pubHex != "" {
		if h3Cooling {
			// When H3 recently throttled on this network, race WARP against H2 cleanly instead of locking out WARP!
			var h2Sess *masqueSession
			var h2Err error
			h2Cands := buildMasqueH2EndpointList(creds)
			h2Done := make(chan struct{})
			go func() {
				defer close(h2Done)
				h2Sess, h2Err = raceMasqueSession(ctx, creds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU)
			}()
			wCand, warpEp, warpScore, warpOk := raceFastestWarpWorker(ctx, clientAddrs, dnsAddrs, wgMtu, awgCfg, privHex, pubHex, pskHex, warpBaseEp, keepAlive)
			<-h2Done
			if h2Sess != nil && h2Err == nil && (!warpOk || wCand == nil || preferMasqueOverWarp(h2Sess.getLastScore(), warpScore, h2Sess.handshakeRttMs, wCand.singleHandshakeRttMs)) {
				if wCand != nil {
					wCand.dev.Close()
				}
				newPrimary = &stripedWorker{tnet: h2Sess.tnet, tun: h2Sess.tun, masque: h2Sess, role: "primary", endpoint: h2Sess.endpoint}
				chosenTrans = "masque-h2"
				chosenEp = h2Sess.endpoint
				mtu = masqueH2InnerMTU
				rankedEps = append([]string{h2Sess.endpoint}, h2Cands...)
				recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, h2Sess.getLastScore().avgRttMs, "rebind_h2_over_h3cooldown")
			} else if warpOk && wCand != nil {
				if h2Sess != nil {
					h2Sess.close()
				}
				wCand.role = "primary"
				wCand.endpoint = warpEp
				newPrimary = wCand
				chosenTrans = "warp-awg"
				chosenEp = warpEp
				if curMtu, mErr := wCand.tun.MTU(); mErr == nil && curMtu > 0 {
					mtu = curMtu
				} else {
					mtu = wgMtu
				}
				rankedEps = getRankedWarpCandidates(warpEp)
				recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, 0, "rebind_warp_over_h2")
			}
		} else {
			h3Sess, h3Err, _, warpCand, warpEp, warpScore, warpHsMs, warpMs, warpOk := runSmartAutoDualRace(
				ctx, creds, clientAddrs, dnsAddrs, masqueMtu, wgMtu,
				awgCfg, privHex, pubHex, pskHex, warpBaseEp, keepAlive,
			)

			if h3Sess != nil && h3Err == nil {
				chooseWarp := false
				mScore := h3Sess.getLastScore()
				if warpOk && warpCand != nil {
					if !preferMasqueOverWarp(mScore, warpScore, h3Sess.handshakeRttMs, warpHsMs) {
						chooseWarp = true
					}
				}
				if chooseWarp && warpCand != nil {
					h3Sess.close()
					warpCand.role = "primary"
					warpCand.endpoint = warpEp
					newPrimary = warpCand
					chosenTrans = "warp-awg"
					chosenEp = warpEp
					if curMtu, mErr := warpCand.tun.MTU(); mErr == nil && curMtu > 0 {
						mtu = curMtu
					} else {
						mtu = wgMtu
					}
					rankedEps = getRankedWarpCandidates(warpEp)
					recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, mScore.avgRttMs, "rebind_warp_lower_latency")
				} else {
					upSess, upTrans, upScore, upgraded := evaluateAndUpgradeMasqueToH2IfThrottled(ctx, creds, h3Sess, &mScore, clientAddrs, dnsAddrs, masqueMtu)
					if upSess != nil && upgraded && warpOk && warpCand != nil {
						if !preferMasqueOverWarp(upScore, warpScore, upSess.handshakeRttMs, warpHsMs) {
							upSess.close()
							upSess = nil
							warpCand.role = "primary"
							warpCand.endpoint = warpEp
							newPrimary = warpCand
							chosenTrans = "warp-awg"
							chosenEp = warpEp
							mtu = wgMtu
							rankedEps = getRankedWarpCandidates(warpEp)
							recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, upScore.avgRttMs, "rebind_warp_beats_h2")
						}
					}
					if newPrimary == nil && upSess != nil {
						if warpCand != nil {
							warpCand.dev.Close()
						}
						newPrimary = &stripedWorker{tnet: upSess.tnet, tun: upSess.tun, masque: upSess, role: "primary", endpoint: upSess.endpoint}
						chosenTrans = upTrans
						chosenEp = upSess.endpoint
						mtu = effectiveMasqueSessionCapMTU(upSess)
						if upgraded {
							rankedEps = append([]string{upSess.endpoint}, buildMasqueH2EndpointList(creds)...)
							recordArbiterDecision("auto", chosenTrans, warpMs, upScore.avgRttMs, "rebind_masque_h2_throttled_h3")
						} else {
							rankedEps = append([]string{upSess.endpoint}, buildMasqueH3EndpointList(creds)...)
							recordArbiterDecision("auto", chosenTrans, warpMs, mScore.avgRttMs, "rebind_masque_h3")
						}
					} else if newPrimary == nil && warpCand != nil {
						warpCand.role = "primary"
						warpCand.endpoint = warpEp
						newPrimary = warpCand
						chosenTrans = "warp-awg"
						chosenEp = warpEp
						mtu = wgMtu
						rankedEps = getRankedWarpCandidates(warpEp)
					}
				}
			} else if warpOk && warpCand != nil && warpScore.dataOk {
				warpCand.role = "primary"
				warpCand.endpoint = warpEp
				newPrimary = warpCand
				chosenTrans = "warp-awg"
				chosenEp = warpEp
				if curMtu, mErr := warpCand.tun.MTU(); mErr == nil && curMtu > 0 {
					mtu = curMtu
				} else {
					mtu = wgMtu
				}
				rankedEps = getRankedWarpCandidates(warpEp)
				recordArbiterDecision("auto", chosenTrans, warpScore.avgRttMs, 0, "rebind_warp_masque_unavailable")
			} else if warpCand != nil {
				warpCand.dev.Close()
			}
		}
	} else if newPrimary == nil {
		if sess, err := raceMasqueSession(ctx, creds, buildMasqueH3EndpointList(creds), false, clientAddrs, dnsAddrs, masqueMtu); err == nil {
			if tMode == "masque-h3" {
				newPrimary = &stripedWorker{tnet: sess.tnet, tun: sess.tun, masque: sess, role: "primary", endpoint: sess.endpoint}
				chosenTrans = "masque-h3"
				chosenEp = sess.endpoint
				mtu = effectiveMasqueSessionCapMTU(sess)
				rankedEps = append([]string{sess.endpoint}, buildMasqueH3EndpointList(creds)...)
			} else if upSess, upTrans, _, upgraded := evaluateAndUpgradeMasqueToH2IfThrottled(ctx, creds, sess, nil, clientAddrs, dnsAddrs, masqueMtu); upSess != nil {
				newPrimary = &stripedWorker{tnet: upSess.tnet, tun: upSess.tun, masque: upSess, role: "primary", endpoint: upSess.endpoint}
				chosenTrans = upTrans
				chosenEp = upSess.endpoint
				mtu = effectiveMasqueSessionCapMTU(upSess)
				if upgraded {
					rankedEps = append([]string{upSess.endpoint}, buildMasqueH2EndpointList(creds)...)
				} else {
					rankedEps = append([]string{upSess.endpoint}, buildMasqueH3EndpointList(creds)...)
				}
			}
		}
	}
	if newPrimary == nil && tMode != "masque-h3" {
		h2Cands := buildMasqueH2EndpointList(creds)
		if sess2, err2 := raceMasqueSession(ctx, creds, h2Cands, true, clientAddrs, dnsAddrs, masqueH2InnerMTU); err2 == nil {
			newPrimary = &stripedWorker{tnet: sess2.tnet, tun: sess2.tun, masque: sess2, role: "primary", endpoint: sess2.endpoint}
			chosenTrans = "masque-h2"
			chosenEp = sess2.endpoint
			mtu = masqueH2InnerMTU
			rankedEps = append([]string{sess2.endpoint}, h2Cands...)
			recordArbiterDecision(tMode, chosenTrans, 0, sess2.handshakeRttMs, "rebind_h2_fallback")
		}
	}
	if newPrimary == nil {
		cancel()
		return false
	}

	mu.Lock()
	if !running || activeMasque != oldMasque || tunnelStartEpoch.Load() != startEpoch {
		mu.Unlock()
		if newPrimary.dev != nil {
			newPrimary.dev.Close()
		}
		if newPrimary.masque != nil {
			newPrimary.masque.close()
		}
		cancel()
		return false
	}
	prevRx, prevTx, _ := readActiveTotalsLocked()
	stopTunnelWorkersOnlyLocked()
	baseRxBytes += prevRx
	baseTxBytes += prevTx
	activeDev = newPrimary.dev
	activeMasque = newPrimary.masque
	activeMasqueAtomic.Store(newPrimary.masque != nil)
	activeMasqueH2Atomic.Store(newPrimary.masque != nil && newPrimary.masque.useH2)
	activeTargetChannels = targetChannels
	activeWorkers = []*stripedWorker{newPrimary}
	stripeCursor.Store(0)
	activeTransport = chosenTrans
	activeTun = newPrimary.tun
	activeCtx = ctx
	activeCancel = cancel
	activeTnet = newPrimary.tnet
	activeResolvedEp = chosenEp
	if newPrimary.masque != nil {
		mCap := effectiveMasqueSessionCapMTU(newPrimary.masque)
		if newPrimary.masque.useH2 || mtu > mCap {
			mtu = mCap
		}
	}
	activeMtu = mtu
	watchdogStalled.Store(false)
	tcpDialConsecFails.Store(0)
	notifyMuxWaitersLocked()
	mu.Unlock()

	if newPrimary.dev != nil {
		if _, _, hs := readDeviceCounters(newPrimary.dev); hs == 0 {
			triggerPeerHandshakeDirect(newPrimary.dev, pubHex, false)
			waitForHandshakeQuick(newPrimary.dev, 200*time.Millisecond)
		}
		go tunnelWatchdogLoop(ctx, newPrimary.dev, pubHex)
	} else if newPrimary.masque != nil {
		go masqueWatchdogLoop(ctx, newPrimary.masque, tMode)
	}
	go tunnelBandwidthSamplerLoop(ctx, newPrimary.dev, newPrimary.masque)
	if targetChannels > 1 && !externalConflictLock.Load() {
		go spawnStripedWorkersAndPrewarm(
			ctx, newPrimary, chosenTrans, rankedEps, creds,
			clientAddrs, dnsAddrs, mtu, awgCfg, keepAlive, targetChannels,
		)
	}
	_ = rawEp
	tunnelStartEpoch.Add(1)
	recoveryEpoch.Add(1)
	lastTransportSwitchAt.Store(time.Now().Unix())
	RecordDiag("TUNNEL", "REBIND_SMART", fmt.Sprintf("transport=%s ep=%s", chosenTrans, chosenEp))
	return true
}

// ForceRebindAndHandshake hops to a fresh OS ephemeral UDP source port (:0) on the active network interface,
// forces an immediate cryptographic re-handshake (within cooldown limits), and verifies completion.
func ForceRebindAndHandshake() bool {
	return forceRebindAndHandshakeInternal(true)
}

func forceRebindAndHandshakeInternal(resetBackoff bool) bool {
	mu.Lock()
	dev := activeDev
	masqueSess := activeMasque
	rawEp := activeRawEp
	useDoH := activeUseDoH
	pubHex := activePeerPubHex
	isUp := running
	mu.Unlock()

	if !isUp || (dev == nil && masqueSess == nil) {
		return false
	}
	if resetBackoff {
		resetWatchdogBackoffAndWake()
	}
	if dev == nil && masqueSess != nil {
		ok := rebindMasqueTunnel()
		if ok && !resetBackoff {
			resetWatchdogBackoffAndWake()
		}
		return ok
	}

	epChanged := false
	if strings.TrimSpace(rawEp) != "" {
		ClearDnsCache()
		if resolved, err := ResolveEndpointDoH(rawEp, useDoH); err == nil && resolved != "" {
			mu.Lock()
			if running && activeDev == dev {
				epChanged = resolved != activeResolvedEp
				activeResolvedEp = resolved
			}
			mu.Unlock()
		}
	}

	if !hopActivePeerInternal(true, true, epChanged) {
		return false
	}
	if waitForHandshakeQuick(dev, 1800*time.Millisecond) {
		if !resetBackoff {
			resetWatchdogBackoffAndWake()
		}
		CalibrateActiveTunnelMTUAsync()
		return true
	}
	if !isActiveDevice(dev) {
		return false
	}
	triggerPeerHandshakeDirect(dev, pubHex, true)
	ok := waitForHandshakeQuick(dev, 900*time.Millisecond)
	if ok {
		if !resetBackoff {
			resetWatchdogBackoffAndWake()
		}
		CalibrateActiveTunnelMTUAsync()
	}
	return ok
}

// EnsureTunnelAlive verifies the active tunnel is genuinely responsive without disturbing
// healthy WireGuard sessions (RekeyAfterTime=120s). Only if the handshake is missing or >=120s old
// does it attempt a non-disruptive soft handshake first, escalating to at most ONE port hop on actual failure.
func EnsureTunnelAlive(timeoutMs int) bool {
	mu.Lock()
	dev := activeDev
	masqueSess := activeMasque
	pubHex := activePeerPubHex
	resolvedEp := activeResolvedEp
	isUp := running
	mu.Unlock()

	if !isUp || (dev == nil && masqueSess == nil) {
		return false
	}
	if dev == nil && masqueSess != nil {
		if !masqueSess.closed.Load() && masqueSess.connected.Load() {
			if backgroundPowerMode.Load() && !hasRecentSocksTraffic(45*time.Second) {
				return !watchdogStalled.Load() && hasOutboundSystemRoute(resolvedEp)
			}
			lastRx := masqueSess.lastRxNano.Load()
			lastLive := masqueSess.lastVerifiedLiveNano.Load()
			if lastLive > lastRx {
				lastRx = lastLive
			}
			if age := monoNano() - lastRx; lastRx > 0 && age >= 0 && age < int64(45*time.Second) {
				return true
			}
			mu.Lock()
			ctx := activeCtx
			mu.Unlock()
			if ctx == nil {
				ctx = context.Background()
			}
			if probeSessionQuickLive(ctx, masqueSess) {
				return true
			}
		}
		return rebindMasqueTunnel()
	}

	prevRx, _, hsSec := readDeviceCounters(dev)
	nowSec := time.Now().Unix()
	if hsSec > 0 && (nowSec-hsSec) < 120 {
		return true
	}

	if timeoutMs <= 0 {
		timeoutMs = 1800
	}
	if timeoutMs > 5000 {
		timeoutMs = 5000
	}

	if pubHex != "" {
		prevHs := hsSec
		triggerPeerHandshakeDirect(dev, pubHex, true)
		probeWait := time.Duration(timeoutMs) * time.Millisecond
		if probeWait > 1500*time.Millisecond {
			probeWait = 1500 * time.Millisecond
		}
		deadline := time.Now().Add(probeWait)
		for time.Now().Before(deadline) {
			curRx, _, curHs := readDeviceCounters(dev)
			if curHs > 0 && (curHs > prevHs || curRx > prevRx) {
				return true
			}
			if muxDeviceClosedOrReplaced(dev) {
				return false
			}
			time.Sleep(15 * time.Millisecond)
		}
	}

	wasExpired := hsSec <= 0 || (nowSec-hsSec) >= 180
	RecordDiag("TUNNEL", "ENSURE_HOP", fmt.Sprintf("hsSec=%d timeoutMs=%d", hsSec, timeoutMs))
	if !hopActivePeer(true, true) {
		return false
	}
	if wasExpired {
		ResetActiveProxyConnections("expired_handshake_recovery")
	}
	waitDur := time.Duration(timeoutMs) * time.Millisecond
	if waitDur < 1500*time.Millisecond {
		waitDur = 1500 * time.Millisecond
	}
	return waitForHandshakeQuick(dev, waitDur)
}

// SetPeerKeepalive dynamically adjusts persistent_keepalive_interval on all active WireGuard workers.
func SetPeerKeepalive(keepAlive int) error {
	if keepAlive < 0 {
		keepAlive = 0
	}
	if keepAlive > 600 {
		keepAlive = 600
	}
	mu.Lock()
	defer mu.Unlock()
	if !running || activeDev == nil || activePeerPubHex == "" {
		return errors.New("tunnel is not running")
	}
	activeKeepAlive = keepAlive
	var uapi strings.Builder
	fmt.Fprintf(&uapi, "public_key=%s\n", activePeerPubHex)
	fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", keepAlive)
	err := activeDev.IpcSet(uapi.String())
	for i := 1; i < len(activeWorkers); i++ {
		w := activeWorkers[i]
		if w != nil && w.dev != nil {
			if ipcOut, gErr := w.dev.IpcGet(); gErr == nil {
				for _, ln := range strings.Split(ipcOut, "\n") {
					if strings.HasPrefix(ln, "public_key=") {
						_ = w.dev.IpcSet(ln + "\n" + fmt.Sprintf("persistent_keepalive_interval=%d\n", keepAlive))
						break
					}
				}
			}
		}
	}
	return err
}

// GetTunnelStats returns UAPI telemetry lines (rx_bytes, tx_bytes, last_handshake_time_sec) for the active tunnel.
func GetTunnelStats() string {
	mu.Lock()
	dev := activeDev
	masqueSess := activeMasque
	isUp := running && (dev != nil || masqueSess != nil)
	mu.Unlock()

	if !isUp {
		return ""
	}
	rx, tx, hsSec := readActiveTotalsForSession(dev, masqueSess)
	return fmt.Sprintf("rx_bytes=%d\ntx_bytes=%d\nlast_handshake_time_sec=%d",
		rx, tx, hsSec)
}

var yieldedExternal atomic.Bool

// WasTunnelYieldedExternally reports whether the local tunnel was stopped via an
// authenticated remote WGP1 YIELD command since the last start or local stop.
func WasTunnelYieldedExternally() bool {
	return yieldedExternal.Load()
}

// CancelAndStopTunnel immediately cancels any in-flight StartTunnelAdvancedWithEpoch
// up through upToEpoch (pass <= 0 to cancel all currently active startup epochs) and
// tears down any running WireGuard / MASQUE tunnel and proxy streams cleanly.
func CancelAndStopTunnel(upToEpoch int64) {
	yieldedExternal.Store(false)
	var cancels []context.CancelFunc
	startCtrlMu.Lock()
	targetEp := upToEpoch
	if targetEp <= 0 {
		for ep := range activeStartCancels {
			if ep > targetEp {
				targetEp = ep
			}
		}
		for ep := range pendingStartupEpochs {
			if ep > targetEp {
				targetEp = ep
			}
		}
		if curNext := nextInternalEpoch.Load(); curNext > targetEp {
			targetEp = curNext
		}
	}
	for {
		prev := cancelledThroughEpoch.Load()
		if targetEp <= prev {
			break
		}
		if cancelledThroughEpoch.CompareAndSwap(prev, targetEp) {
			break
		}
	}
	for {
		curNext := nextInternalEpoch.Load()
		if curNext >= targetEp {
			break
		}
		if nextInternalEpoch.CompareAndSwap(curNext, targetEp) {
			break
		}
	}
	for ep, fn := range activeStartCancels {
		if ep <= targetEp {
			if fn != nil {
				cancels = append(cancels, fn)
			}
			delete(activeStartCancels, ep)
		}
	}
	for ep := range pendingStartupEpochs {
		if ep <= targetEp {
			delete(pendingStartupEpochs, ep)
		}
	}
	startCtrlMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
	if getActiveProxyStreamCount() > 0 {
		ResetActiveProxyConnections("tunnel_stop")
	}
	startMu.Lock()
	mu.Lock()
	stopLocked()
	startCtrlMu.Lock()
	muxStartupPend = len(pendingStartupEpochs) > 0
	startCtrlMu.Unlock()
	notifyMuxWaitersLocked()
	mu.Unlock()
	startMu.Unlock()
	StopAllVoipRelays()
}

// StopTunnel stops the active WireGuard / MASQUE tunnel and aborts any in-flight startup
// while closing the unified local SOCKS5 listener unless KillSwitchGuard is active.
func StopTunnel() {
	CancelAndStopTunnel(0)
}

func readActiveTotalsLocked() (rx uint64, tx uint64, hsSec int64) {
	for _, w := range activeWorkers {
		if w == nil {
			continue
		}
		var wrx, wtx uint64
		var whs int64
		if w.dev != nil {
			wrx, wtx, whs = readDeviceCounters(w.dev)
		} else if w.masque != nil {
			wrx, wtx, whs = w.masque.stats()
		}
		rx += wrx
		tx += wtx
		if whs > hsSec {
			hsSec = whs
		}
	}
	return rx, tx, hsSec
}

func stopTunnelWorkersOnlyLocked() {
	if activeCancel != nil {
		activeCancel()
		activeCancel = nil
	}
	activeCtx = nil
	activeTnet = nil
	activeTun = nil
	seenDev := make(map[*device.Device]bool)
	seenMasque := make(map[*masqueSession]bool)
	for _, w := range activeWorkers {
		if w == nil {
			continue
		}
		if w.dev != nil && !seenDev[w.dev] {
			seenDev[w.dev] = true
			w.dev.Close()
		}
		if w.masque != nil && !seenMasque[w.masque] {
			seenMasque[w.masque] = true
			w.masque.close()
		}
	}
	if activeDev != nil && !seenDev[activeDev] {
		activeDev.Close()
	}
	if activeMasque != nil && !seenMasque[activeMasque] {
		activeMasque.close()
	}
	activeDev = nil
	activeMasque = nil
	activeMasqueAtomic.Store(false)
	activeMasqueH2Atomic.Store(false)
	activeTargetChannels = 0
	activeWorkers = nil
	stripeCursor.Store(0)
	auxRewarmFailures.Store(0)
	auxRewarmLastNano.Store(0)
	watchdogConsecFails.Store(0)
	watchdogOffline.Store(false)
}

func stopTunnelOnlyLocked() {
	stopTunnelWorkersOnlyLocked()
	activePort = 0
	activePeerPubHex = ""
	activePskHex = ""
	activePrivHex = ""
	activeClientAddrs = nil
	activeDnsAddrs = nil
	activeAwgCfg = AwgConfig{}
	activeTransport = ""
	activeStripingMode = ""
	activeResolvedEp = ""
	activeRawEp = ""
	activeUseDoH = false
	activeKeepAlive = 0
	activeMtu = 0
	activeAwgS4 = 0
	activeMaxMtuCap = 0
	baseRxBytes = 0
	baseTxBytes = 0
	running = false
}

func stopMuxIfIdleLocked() {
	if !running && !muxKillSwitch && muxListener != nil {
		_ = muxListener.Close()
		muxListener = nil
		muxPort = 0
	}
	notifyMuxWaitersLocked()
}

func stopLocked() {
	stopTunnelOnlyLocked()
	muxStartupPend = false
	stopMuxIfIdleLocked()
}

// IsRunning returns true if the tunnel and SOCKS5 listener are active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return running && muxListener != nil && (activeDev != nil || activeMasque != nil)
}

// GetActivePort returns the active local SOCKS5 port, or 0 if stopped.
func GetActivePort() int {
	mu.Lock()
	defer mu.Unlock()
	if !running || muxListener == nil {
		return 0
	}
	return muxPort
}

func tuneLocalTcpSocket(c net.Conn) {
	if tcpConn, ok := c.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(20 * time.Second)
	}
}

func muxAcceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(25 * time.Millisecond)
				continue
			}
			return
		}
		tuneLocalTcpSocket(c)
		go handleMuxConn(c)
	}
}

func awaitMuxRouteReady(maxWait time.Duration) (context.Context, udpDialer, bool) {
	deadline := time.Now().Add(maxWait)
	for {
		mu.Lock()
		isUp := running
		dialer := activeTnet
		ctx := activeCtx
		lnOpen := muxListener != nil
		pending := muxStartupPend
		ch := muxNotifyCh
		mu.Unlock()

		if isUp && dialer != nil && ctx != nil {
			return ctx, dialer, true
		}
		if !lnOpen || !pending {
			return nil, nil, false
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, nil, false
		}
		timer := time.NewTimer(rem)
		select {
		case <-ch:
			timer.Stop()
		case <-timer.C:
			return nil, nil, false
		}
	}
}

// IsHandshakeHealthy returns true only when the tunnel is running and has completed
// a fresh WireGuard Noise handshake (or connected MASQUE session) within 210s.
func IsHandshakeHealthy() bool {
	mu.Lock()
	dev := activeDev
	masqueSess := activeMasque
	isUp := running
	mu.Unlock()
	if !isUp || (dev == nil && masqueSess == nil) {
		return false
	}
	if dev == nil && masqueSess != nil {
		return !masqueSess.closed.Load() && masqueSess.connected.Load()
	}
	_, _, hsSec := readDeviceCounters(dev)
	if hsSec <= 0 {
		return false
	}
	return (time.Now().Unix() - hsSec) < 210
}

func isActivePeerPublicKey(pubHex string) bool {
	trimmed := strings.TrimSpace(pubHex)
	if trimmed == "" {
		return false
	}
	mu.Lock()
	match := running && ((activeDev != nil && activePeerPubHex != "" && strings.EqualFold(activePeerPubHex, trimmed)) ||
		(activeMasque != nil && (strings.EqualFold(activePeerPubHex, trimmed) || strings.EqualFold(strings.TrimSpace(activeAwgCfg.MasquePeerPub), trimmed))))
	mu.Unlock()
	return match
}

// GetActiveMTU returns the current live inner tunnel MTU, or 0 if stopped.
func GetActiveMTU() int {
	mu.Lock()
	defer mu.Unlock()
	if !running || (activeDev == nil && activeMasque == nil) {
		return 0
	}
	return activeMtu
}

func updatePeerLivenessFromCounters(rx uint64, hsSec int64) {
	prevRx := lastTrackedRxBytes.Load()
	prevHs := lastTrackedHsSec.Load()
	if rx > prevRx || (hsSec > 0 && hsSec > prevHs) {
		if rx > prevRx {
			lastTrackedRxBytes.CompareAndSwap(prevRx, rx)
		}
		if hsSec > prevHs {
			lastTrackedHsSec.CompareAndSwap(prevHs, hsSec)
		}
		lastPeerRxAtNano.Store(monoNano())
	}
}

func isNestedOrLowMtuLink() bool {
	if hostOuterVpn.Load() {
		return true
	}
	lm := int(hostLinkMTU.Load())
	return lm > 0 && lm <= 1380
}

func effectiveMasqueInnerMTU() int {
	if isNestedOrLowMtuLink() {
		return masqueNestedInnerMTU
	}
	return masqueMaxInnerMTU
}

func effectiveMasqueSessionCapMTU(sess *masqueSession) int {
	if sess != nil && sess.useH2 {
		return masqueH2InnerMTU
	}
	mCap := effectiveMasqueInnerMTU()
	if sess != nil {
		if sess.dgramClamped.Load() && masqueNestedInnerMTU < mCap {
			return masqueNestedInnerMTU
		}
		if sess.dialedMtu > 0 && sess.dialedMtu < mCap {
			return sess.dialedMtu
		}
	}
	return mCap
}

func computeNestedCapMTU(linkMtu int, outerVpn bool) int {
	if outerVpn {
		return nestedMinMTU
	}
	if linkMtu > 0 && linkMtu <= 1380 {
		return nestedMinMTU
	}
	return maxMTU
}

func clampStepDownMTU(mtu int) int {
	if activeMasqueAtomic.Load() {
		if activeMasqueH2Atomic.Load() {
			return masqueH2InnerMTU
		}
		capMtu := effectiveMasqueInnerMTU()
		floorMtu := capMtu
		if mtu <= masqueNestedInnerMTU {
			floorMtu = masqueNestedInnerMTU
		}
		if mtu < floorMtu {
			return floorMtu
		}
		if mtu > capMtu {
			return capMtu
		}
		return mtu
	}
	floorMtu := minMTU
	if mtu == warpCompactMTU {
		floorMtu = warpCompactMTU
	} else if isNestedOrLowMtuLink() || (mtu >= nestedMinMTU && mtu < minMTU) {
		floorMtu = nestedMinMTU
	}
	capMtu := maxMTU
	if isNestedOrLowMtuLink() {
		capMtu = nestedMinMTU
	}
	if mtu < floorMtu {
		return floorMtu
	}
	if mtu > capMtu {
		return capMtu
	}
	return mtu
}

func computeHostLinkApplySig(linkMtu int, outerVpn bool, epoch uint64) uint64 {
	var outerBit uint64
	if outerVpn {
		outerBit = 1
	}
	e := (epoch + 1) & 0x7fffffff
	if e == 0 {
		e = 1
	}
	return uint64(uint32(linkMtu)) | (outerBit << 32) | (e << 33)
}

// SetHostLinkMTU records outer interface MTU and nested-VPN status so inner MTU automatically
// fits inside an outer VPN (e.g. tun1 MTU 1280 -> inner MTU 1200/1120) without blackholing.
func SetHostLinkMTU(linkMtu int, outerVpn bool) {
	applyHostLinkMTUInternal(linkMtu, outerVpn, true)
}

// SetHostLinkMTUOnly updates outer interface MTU and nested-VPN state without spawning
// an asynchronous ForceRebindAndHandshake() goroutine, avoiding double-rebind races during handoff.
func SetHostLinkMTUOnly(linkMtu int, outerVpn bool) {
	applyHostLinkMTUInternal(linkMtu, outerVpn, false)
}

func applyHostLinkMTUInternal(linkMtu int, outerVpn bool, triggerAsyncRebind bool) {
	sig := computeHostLinkApplySig(linkMtu, outerVpn, tunnelStartEpoch.Load())
	if hostLinkApplySig.Load() == sig {
		return
	}
	prevOuter := hostOuterVpn.Swap(outerVpn)
	prevLink := hostLinkMTU.Swap(int32(linkMtu))
	hostLinkApplySig.Store(sig)
	outerToggled := prevOuter != outerVpn
	if outerToggled {
		invalidateArbiterCache()
		RecordDiag("MTU", "OUTER_VPN_STATE", fmt.Sprintf("outerVpn=%v linkMtu=%d", outerVpn, linkMtu))
	}
	if activeMasqueAtomic.Load() {
		mu.Lock()
		curMasque := activeMasque
		mu.Unlock()
		mCap := effectiveMasqueSessionCapMTU(curMasque)
		if cur := GetActiveMTU(); cur != 0 && cur != mCap {
			reason := "MASQUE_LINK_MTU"
			if mCap < cur {
				reason = "STEP_DOWN_nested_link_mtu"
			}
			setActiveTunnelMTUInternal(mCap, reason)
		}
	} else {
		capMtu := computeNestedCapMTU(linkMtu, outerVpn)
		if capMtu < minMTU {
			StepDownActiveTunnelMTU(capMtu, "nested_link_mtu")
		} else if (outerToggled || (prevLink > 0 && prevLink <= 1380)) && capMtu >= minMTU {
			cur := GetActiveMTU()
			if cur > 0 && cur < minMTU {
				CalibrateActiveTunnelMTUAsync()
			}
		}
	}
	if triggerAsyncRebind && outerToggled && IsRunning() {
		nowNano := monoNano()
		prevNano := lastOuterVpnRebindNano.Load()
		if nowNano-prevNano > int64(800*time.Millisecond) && lastOuterVpnRebindNano.CompareAndSwap(prevNano, nowNano) {
			go func() {
				ResetActiveProxyConnections("outer_vpn_toggle")
				_ = ForceRebindAndHandshake()
			}()
		}
	}
}

// IsTunnelHotVerified returns true when the active tunnel has a fresh, un-stalled
// handshake/MASQUE session and healthy outbound route so foreground wakeups can resume in 0ms without resetting sockets.
func IsTunnelHotVerified() bool {
	mu.Lock()
	dev := activeDev
	masqueSess := activeMasque
	isUp := running
	resolvedEp := activeResolvedEp
	mu.Unlock()
	if !isUp || (dev == nil && masqueSess == nil) {
		return false
	}
	if dev == nil && masqueSess != nil {
		if masqueSess.closed.Load() || !masqueSess.connected.Load() || watchdogStalled.Load() {
			return false
		}
		if !hasOutboundSystemRoute(resolvedEp) {
			return false
		}
		lastRx := masqueSess.lastRxNano.Load()
		lastLive := masqueSess.lastVerifiedLiveNano.Load()
		if lastLive > lastRx {
			lastRx = lastLive
		}
		age := monoNano() - lastRx
		return lastRx > 0 && age >= 0 && age < int64(25*time.Second)
	}
	rx, _, hsSec := readActiveTotalsForSession(dev, masqueSess)
	if hsSec <= 0 {
		return false
	}
	updatePeerLivenessFromCounters(rx, hsSec)
	if watchdogStalled.Load() {
		return false
	}
	now := time.Now()
	hsAge := now.Unix() - hsSec
	if hsAge >= 135 {
		return false
	}
	if !hasOutboundSystemRoute(resolvedEp) {
		return false
	}
	if hsAge < 90 {
		return true
	}
	lastRxAt := lastPeerRxAtNano.Load()
	age := monoNano() - lastRxAt
	return lastRxAt > 0 && age >= 0 && age < int64(45*time.Second)
}

func setActiveTunnelMTUInternal(newMtu int, reason string) int {
	clamped := clampStepDownMTU(newMtu)
	mu.Lock()
	isUp := running && (activeDev != nil || activeMasque != nil) && activeTun != nil
	tunDev := activeTun
	workers := append([]*stripedWorker(nil), activeWorkers...)
	prev := activeMtu
	if isUp {
		activeMtu = clamped
	}
	mu.Unlock()
	if !isUp || tunDev == nil {
		return 0
	}
	changed := tunDev.SetDynamicMTU(clamped)
	for _, w := range workers {
		if w != nil && w.tun != nil && w.tun != tunDev {
			w.tun.SetDynamicMTU(clamped)
		}
	}
	syncVoipTunMTU(clamped)
	if changed || prev != clamped {
		if strings.HasPrefix(reason, "STEP_DOWN") {
			mtuStepDownCount.Add(1)
		}
		RecordDiag("MTU", reason, fmt.Sprintf("mtu=%d prev=%d", clamped, prev))
	}
	return clamped
}

func nextStallStepDownMTU(cur int) int {
	switch {
	case cur > defaultMTU:
		return defaultMTU
	case cur > 1240:
		return 1240
	case cur > nestedMinMTU:
		return nestedMinMTU
	default:
		return nestedMinMTU
	}
}

// StepDownActiveTunnelMTU lowers the live tunnel MTU in-place immediately without restarting the tunnel.
func StepDownActiveTunnelMTU(targetMtu int, reason string) int {
	clamped := clampStepDownMTU(targetMtu)
	mu.Lock()
	cur := activeMtu
	isUp := running && (activeDev != nil || activeMasque != nil) && activeTun != nil
	mu.Unlock()
	if !isUp {
		return 0
	}
	if cur <= clamped {
		return cur
	}
	if strings.TrimSpace(reason) == "" {
		reason = "STEP_DOWN"
	}
	return setActiveTunnelMTUInternal(clamped, "STEP_DOWN_"+reason)
}

func detectOutboundInterfaceMTU(resolvedEp string) int {
	probeTarget := strings.TrimSpace(resolvedEp)
	network := "udp4"
	if host, _, err := net.SplitHostPort(probeTarget); err == nil {
		if ip, pErr := netip.ParseAddr(strings.Trim(host, "[]")); pErr == nil && ip.Unmap().Is6() {
			network = "udp6"
		}
	}
	if probeTarget == "" {
		probeTarget = "1.1.1.1:80"
	}
	c, err := net.Dial(network, probeTarget)
	if err != nil {
		return 1500
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || ua == nil || ua.IP == nil {
		return 1500
	}
	localIP := ua.IP
	if ifaces, iErr := net.Interfaces(); iErr == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, aErr := ifc.Addrs()
			if aErr != nil {
				continue
			}
			for _, addr := range addrs {
				ipn, ok := addr.(*net.IPNet)
				if ok && ipn != nil && ipn.IP != nil && ipn.IP.Equal(localIP) {
					if ifc.MTU >= minMTU && ifc.MTU <= 1500 {
						return ifc.MTU
					}
					if ifc.MTU > 1500 {
						return 1500
					}
				}
			}
		}
	}
	return 1500
}

// ComputeLinkCeilingInnerMTU calculates the maximum unfragmented inner WireGuard MTU (1280..1420)
// on 16-byte WireGuard padding boundaries given the physical outer link MTU, IPv4/IPv6 outer header overhead,
// and AmneziaWG S4 junk transport header bytes.
func ComputeLinkCeilingInnerMTU(outerLinkMtu int, resolvedEp string, s4 int) int {
	if outerLinkMtu <= 0 || outerLinkMtu > 1500 {
		outerLinkMtu = detectOutboundInterfaceMTU(resolvedEp)
	}
	outerHdr := 60 // 20B outer IPv4 + 8B UDP + 32B WireGuard transport header/tag
	if host, _, err := net.SplitHostPort(strings.TrimSpace(resolvedEp)); err == nil {
		if ip, pErr := netip.ParseAddr(strings.Trim(host, "[]")); pErr == nil && ip.Unmap().Is6() {
			outerHdr = 80 // 40B outer IPv6 + 8B UDP + 32B WireGuard transport header/tag
		}
	}
	if s4 > 0 {
		outerHdr += s4
	}
	maxPadded := outerLinkMtu - outerHdr
	cand := maxPadded &^ 15
	if maxPadded >= 1424 {
		cand = maxMTU
	}
	return normalizeMTU(cand)
}

func isCloudflareWarpEndpoint(rawEp, resolvedEp string) bool {
	for _, ep := range []string{rawEp, resolvedEp} {
		low := strings.ToLower(strings.TrimSpace(ep))
		if low == "" {
			continue
		}
		if strings.Contains(low, "cloudflareclient") {
			return true
		}
		host := low
		if h, _, err := net.SplitHostPort(low); err == nil {
			host = strings.Trim(h, "[]")
		}
		if strings.HasPrefix(host, "162.159.192.") ||
			strings.HasPrefix(host, "162.159.193.") ||
			strings.HasPrefix(host, "162.159.195.") ||
			strings.HasPrefix(host, "162.159.198.") ||
			strings.HasPrefix(host, "162.159.199.") ||
			strings.HasPrefix(host, "162.159.204.") ||
			strings.HasPrefix(host, "188.114.96.") ||
			strings.HasPrefix(host, "188.114.97.") ||
			strings.HasPrefix(host, "188.114.98.") ||
			strings.HasPrefix(host, "188.114.99.") {
			return true
		}
	}
	return false
}

func autoCalibrateAfterHandshake(ctx context.Context, dev *device.Device, gen uint64) {
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil || mtuCalibGen.Load() != gen || !isActiveDevice(dev) {
			return
		}
		if hasCompletedHandshake(dev) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if ctx.Err() != nil || mtuCalibGen.Load() != gen || !isActiveDevice(dev) || !hasCompletedHandshake(dev) {
		return
	}
	timer := time.NewTimer(250 * time.Millisecond)
	select {
	case <-ctx.Done():
		timer.Stop()
		return
	case <-timer.C:
	}
	if mtuCalibGen.Load() != gen || !isActiveDevice(dev) {
		return
	}
	_ = CalibrateActiveTunnelMTU(1200)
}

// CalibrateActiveTunnelMTUAsync safely steps down oversized MTUs immediately if link ceiling dropped,
// then runs in-tunnel DF ICMP Echo MTU calibration asynchronously.
func CalibrateActiveTunnelMTUAsync() {
	mu.Lock()
	isUp := running && (activeDev != nil || activeMasque != nil) && activeTun != nil
	ctx := activeCtx
	dev := activeDev
	masqueSess := activeMasque
	resolvedEp := activeResolvedEp
	rawEp := activeRawEp
	s4 := activeAwgS4
	curMtu := activeMtu
	mu.Unlock()
	if !isUp || ctx == nil {
		return
	}
	if nestedCap := computeNestedCapMTU(int(hostLinkMTU.Load()), hostOuterVpn.Load()); nestedCap < minMTU {
		StepDownActiveTunnelMTU(nestedCap, "nested_link_mtu")
		return
	}
	if masqueSess != nil {
		mCap := effectiveMasqueSessionCapMTU(masqueSess)
		if curMtu > 0 && curMtu < mCap {
			setActiveTunnelMTUInternal(mCap, fmt.Sprintf("CALIBRATED_MASQUE_%d", mCap))
		} else {
			StepDownActiveTunnelMTU(mCap, "masque_cap")
		}
		return
	}
	if isCloudflareWarpEndpoint(rawEp, resolvedEp) {
		if curMtu == warpCompactMTU {
			return
		}
		if curMtu > 0 && curMtu < minMTU {
			setActiveTunnelMTUInternal(minMTU, "CALIBRATED_WARP_1280")
		} else {
			StepDownActiveTunnelMTU(minMTU, "warp_cap")
		}
		return
	}
	if dev == nil {
		return
	}
	ceiling := ComputeLinkCeilingInnerMTU(0, resolvedEp, s4)
	if curMtu > ceiling || curMtu > defaultMTU {
		StepDownActiveTunnelMTU(defaultMTU, "pre_recalibrate")
	}
	gen := mtuCalibGen.Add(1)
	go autoCalibrateAfterHandshake(ctx, dev, gen)
}

// CalibrateActiveTunnelMTU probes the live WireGuard path using DF=1 in-tunnel ICMP Echo requests
// across 16-byte-aligned sizes (1280..1420) capped by the outbound physical NIC ceiling, and updates
// the live tunnel MTU in-place without dropping active sockets.
func CalibrateActiveTunnelMTU(timeoutMs int) int {
	if timeoutMs <= 0 {
		timeoutMs = 1200
	}
	if timeoutMs > 5000 {
		timeoutMs = 5000
	}

	mu.Lock()
	isUp := running && (activeDev != nil || activeMasque != nil) && activeTun != nil
	tunDev := activeTun
	dev := activeDev
	masqueSess := activeMasque
	resolvedEp := activeResolvedEp
	rawEp := activeRawEp
	s4 := activeAwgS4
	capMtu := activeMaxMtuCap
	curMtu := activeMtu
	mu.Unlock()
	if !isUp || tunDev == nil {
		return 0
	}
	if nestedCap := computeNestedCapMTU(int(hostLinkMTU.Load()), hostOuterVpn.Load()); nestedCap < minMTU {
		if masqueSess != nil {
			return setActiveTunnelMTUInternal(masqueNestedInnerMTU, "CALIBRATED_NESTED_MASQUE")
		}
		return setActiveTunnelMTUInternal(nestedCap, "CALIBRATED_NESTED_VPN")
	}
	if masqueSess != nil {
		mCap := effectiveMasqueSessionCapMTU(masqueSess)
		return setActiveTunnelMTUInternal(mCap, fmt.Sprintf("CALIBRATED_MASQUE_%d", mCap))
	}
	if dev == nil {
		return curMtu
	}
	if !waitForHandshakeQuick(dev, 800*time.Millisecond) {
		return curMtu
	}
	if isCloudflareWarpEndpoint(rawEp, resolvedEp) {
		if curMtu == warpCompactMTU {
			return curMtu
		}
		return setActiveTunnelMTUInternal(minMTU, "CALIBRATED_WARP_1280")
	}
	ceiling := ComputeLinkCeilingInnerMTU(0, resolvedEp, s4)
	if capMtu >= minMTU && capMtu < ceiling {
		ceiling = capMtu
	}
	allSteps := []int{1280, 1312, 1328, 1360, 1376, 1392, 1420}
	var steps []int
	for _, s := range allSteps {
		if s <= ceiling {
			steps = append(steps, s)
		}
	}
	if len(steps) <= 1 {
		return setActiveTunnelMTUInternal(minMTU, "CALIBRATED")
	}

	topTarget := steps[len(steps)-1]
	baseSeq := uint16((time.Now().UnixNano() & 0x3fff) + 1)
	seqToMtu := make(map[uint16]int, len(steps)*2)
	var resMu sync.Mutex
	confirmed := make(map[int]bool, len(steps))
	topDoneCh := make(chan struct{}, 1)

	tunDev.mtuProbeMu.Lock()
	tunDev.mtuProbeCb = func(seq uint16, totalLen int) {
		resMu.Lock()
		expected, ok := seqToMtu[seq]
		if ok && totalLen == expected {
			confirmed[expected] = true
			if expected == topTarget {
				select {
				case topDoneCh <- struct{}{}:
				default:
				}
			}
		}
		resMu.Unlock()
	}
	tunDev.mtuProbeMu.Unlock()
	defer func() {
		tunDev.mtuProbeMu.Lock()
		tunDev.mtuProbeCb = nil
		tunDev.mtuProbeMu.Unlock()
	}()

	targets := [][4]byte{{1, 0, 0, 1}, {8, 8, 8, 8}}
	for round := 0; round < len(targets); round++ {
		for idx, sz := range steps {
			seq := baseSeq + uint16(round*len(steps)+idx)
			resMu.Lock()
			seqToMtu[seq] = sz
			resMu.Unlock()
			_ = tunDev.sendIcmpMtuProbe(targets[round], seq, sz)
			time.Sleep(6 * time.Millisecond)
		}
	}

	waitDur := 450 * time.Millisecond
	if cand := time.Duration(timeoutMs) * time.Millisecond / 2; cand > waitDur {
		if cand > 1200*time.Millisecond {
			waitDur = 1200 * time.Millisecond
		} else {
			waitDur = cand
		}
	}
	timer := time.NewTimer(waitDur)
	select {
	case <-topDoneCh:
		timer.Stop()
	case <-timer.C:
	}

	resMu.Lock()
	best := 0
	for _, sz := range steps {
		if confirmed[sz] && sz > best {
			best = sz
		}
	}
	resMu.Unlock()

	if best < minMTU {
		// No ICMP replies received (e.g. peer blocks ICMP): stay safely at 1280 without failing.
		if curMtu > minMTU {
			return setActiveTunnelMTUInternal(minMTU, "CALIBRATED_NO_ICMP")
		}
		return curMtu
	}
	return setActiveTunnelMTUInternal(best, fmt.Sprintf("CALIBRATED_CEIL%d", ceiling))
}
