//go:build windows

package wgbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	voipTunAdapterName   = "WireGuardPlusCalls"
	voipTunMTU           = 1280
	voipTunRouteMetric   = 5
	voipTunIdleTTL       = 90 * time.Second
	maxVoipTunNatEntries = 256
	voipTunWriteChanCap  = 512
	voipTunClientLabel   = "voip-tun-win"
	winErrObjExists      = windows.Errno(5010)
)

var (
	voipTunLocalIPv4   = [4]byte{10, 254, 254, 2}
	voipTunGatewayIPv4 = [4]byte{10, 254, 254, 1}
	voipTunLocalIPv6   = [16]byte{0xfd, 0x00, 0x02, 0x54, 0x02, 0x54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
)

var telegramVoipCIDRStrings = []string{
	"91.108.4.0/22",
	"91.108.8.0/21",
	"91.108.12.0/22",
	"91.108.16.0/22",
	"91.108.20.0/22",
	"91.108.56.0/22",
	"149.154.160.0/20",
	"91.105.192.0/23",
	"185.76.151.0/24",
}

var telegramVoipCIDRv6Strings = []string{
	"2001:b28:f23d::/48",
	"2001:b28:f23f::/48",
	"2001:67c:4e8::/48",
	"2001:b28:f23c::/48",
	"2a0a:f280::/32",
}

var telegramVoipPrefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(telegramVoipCIDRStrings))
	for _, raw := range telegramVoipCIDRStrings {
		if p, err := netip.ParsePrefix(raw); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

var telegramVoipPrefixesV6 = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(telegramVoipCIDRv6Strings))
	for _, raw := range telegramVoipCIDRv6Strings {
		if p, err := netip.ParsePrefix(raw); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

func isWindowsLanNoisePort(port uint16) bool {
	switch port {
	case 137, 138, 139, 445, 1900, 3702, 5353, 5355:
		return true
	default:
		return false
	}
}

func isAllowedTelegramVoipDst(dstIP [4]byte, srcPort, dstPort uint16) bool {
	if isWindowsLanNoisePort(srcPort) || isWindowsLanNoisePort(dstPort) {
		return false
	}
	if dstIP[0] == 10 && dstIP[1] == 254 && dstIP[2] == 254 {
		return false
	}
	if dstIP == ([4]byte{0, 0, 0, 0}) || dstIP == ([4]byte{255, 255, 255, 255}) || (dstIP[0]&0xf0) == 0xe0 {
		return false
	}
	addr := netip.AddrFrom4(dstIP)
	for _, p := range telegramVoipPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isAllowedTelegramVoipDstV6(dstIP [16]byte, srcPort, dstPort uint16) bool {
	if isWindowsLanNoisePort(srcPort) || isWindowsLanNoisePort(dstPort) {
		return false
	}
	addr := netip.AddrFrom16(dstIP)
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range telegramVoipPrefixesV6 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var (
	modVoipIphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitUnicastIpAddrEntry   = modVoipIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddrEntry = modVoipIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIpAddrEntry = modVoipIphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procGetUnicastIpAddrTable    = modVoipIphlpapi.NewProc("GetUnicastIpAddressTable")
	procInitIpForwardEntry       = modVoipIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2    = modVoipIphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2    = modVoipIphlpapi.NewProc("DeleteIpForwardEntry2")
	procGetIpForwardTable2       = modVoipIphlpapi.NewProc("GetIpForwardTable2")
	procInitIpInterfaceEntry        = modVoipIphlpapi.NewProc("InitializeIpInterfaceEntry")
	procGetIpInterfaceEntry         = modVoipIphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry         = modVoipIphlpapi.NewProc("SetIpInterfaceEntry")
	procConvertInterfaceAliasToLuid = modVoipIphlpapi.NewProc("ConvertInterfaceAliasToLuid")
	procFreeMibTable                = modVoipIphlpapi.NewProc("FreeMibTable")
)

func lookupVoipTunAliasLUID(alias string) (uint64, bool) {
	if strings.TrimSpace(alias) == "" {
		return 0, false
	}
	if err := procConvertInterfaceAliasToLuid.Find(); err != nil {
		return 0, false
	}
	aliasPtr, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		return 0, false
	}
	var luid uint64
	if r0, _, _ := procConvertInterfaceAliasToLuid.Call(
		uintptr(unsafe.Pointer(aliasPtr)),
		uintptr(unsafe.Pointer(&luid)),
	); r0 != 0 || luid == 0 {
		return 0, false
	}
	return luid, true
}

func flushVoipTunAll(luid uint64) {
	if luid == 0 {
		return
	}
	flushVoipTunIPv4(luid)
	flushVoipTunIPv6(luid)
}

// demandStartNetSetupSvcBestEffort only starts NetSetupSvc if it is currently stopped.
// Never stops, pauses, or reconfigures the service.
func demandStartNetSetupSvcBestEffort() {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(scm)
	svcName, err := windows.UTF16PtrFromString("NetSetupSvc")
	if err != nil {
		return
	}
	svc, err := windows.OpenService(scm, svcName, windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(svc)
	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &status); err != nil {
		return
	}
	if status.CurrentState == windows.SERVICE_STOPPED {
		_ = windows.StartService(svc, 0, nil)
	}
}

// cleanupLingeringVoipTunInterface guards against Windows 11 Build 26300 lingering Wintun
// GetIfTable2 interface rows: flushes residual routes/addresses, polls 5x80ms, and if still
// lingering triggers NetSetupSvc demand-start once before polling 8x100ms.
func cleanupLingeringVoipTunInterface(
	alias string,
	flushFn func(uint64),
	lookupFn func(string) (uint64, bool),
	startSvcFn func(),
	sleepFn func(time.Duration),
) bool {
	if lookupFn == nil {
		return false
	}
	luid, found := lookupFn(alias)
	if !found || luid == 0 {
		return false
	}
	if flushFn != nil {
		flushFn(luid)
	}
	RecordDiag("VOIP_TUN", "LINGERING_IFROW", fmt.Sprintf("alias=%s luid=%d", alias, luid))
	for i := 0; i < 5; i++ {
		if sleepFn != nil {
			sleepFn(80 * time.Millisecond)
		}
		curLuid, still := lookupFn(alias)
		if !still || curLuid == 0 {
			return true
		}
		if flushFn != nil {
			flushFn(curLuid)
		}
	}
	if startSvcFn != nil {
		startSvcFn()
	}
	for i := 0; i < 8; i++ {
		if sleepFn != nil {
			sleepFn(100 * time.Millisecond)
		}
		curLuid, still := lookupFn(alias)
		if !still || curLuid == 0 {
			return true
		}
		if flushFn != nil {
			flushFn(curLuid)
		}
	}
	return false
}

// ABI-exact mirrors of Windows netioapi.h structs (amd64 / arm64, matching WireGuard winipcfg).
type winRawSockaddrInet struct {
	Family uint16
	Data   [26]byte
}

func (s *winRawSockaddrInet) setIPv4(ip [4]byte) {
	*s = winRawSockaddrInet{}
	addr4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(s))
	addr4.Family = windows.AF_INET
	addr4.Addr = ip
}

func (s *winRawSockaddrInet) setIPv6(ip [16]byte) {
	*s = winRawSockaddrInet{}
	addr6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(s))
	addr6.Family = windows.AF_INET6
	addr6.Addr = ip
}

type winIPAddressPrefix struct {
	RawPrefix    winRawSockaddrInet
	PrefixLength uint8
	_            [2]byte
}

func (p *winIPAddressPrefix) setPrefixIPv4(prefix netip.Prefix) error {
	addr := prefix.Addr().Unmap()
	if !addr.Is4() {
		return errors.New("only IPv4 prefix supported")
	}
	p.RawPrefix.setIPv4(addr.As4())
	p.PrefixLength = uint8(prefix.Bits())
	return nil
}

func (p *winIPAddressPrefix) setPrefixIPv6(prefix netip.Prefix) error {
	addr := prefix.Addr()
	if !addr.Is6() {
		return errors.New("only IPv6 prefix supported")
	}
	p.RawPrefix.setIPv6(addr.As16())
	p.PrefixLength = uint8(prefix.Bits())
	return nil
}

type winMibUnicastIPAddressRow struct {
	Address            winRawSockaddrInet
	InterfaceLUID      uint64
	InterfaceIndex     uint32
	PrefixOrigin       uint32
	SuffixOrigin       uint32
	ValidLifetime      uint32
	PreferredLifetime  uint32
	OnLinkPrefixLength uint8
	SkipAsSource       bool
	DadState           uint32
	ScopeID            uint32
	CreationTimeStamp  int64
}

type winMibUnicastIPAddressTable struct {
	NumEntries uint32
	Table      [1]winMibUnicastIPAddressRow
}

type winMibIPForwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    winIPAddressPrefix
	NextHop              winRawSockaddrInet
	SitePrefixLength     uint8
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             bool
	AutoconfigureAddress bool
	Publish              bool
	Immortal             bool
	Age                  uint32
	Origin               uint32
}

type winMibIPForwardTable2 struct {
	NumEntries uint32
	Table      [1]winMibIPForwardRow2
}

type winMibIPInterfaceRow struct {
	Family                               uint16
	InterfaceLUID                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   bool
	ForwardingEnabled                    bool
	WeakHostSend                         bool
	WeakHostReceive                      bool
	UseAutomaticMetric                   bool
	UseNeighborUnreachabilityDetection   bool
	ManagedAddressConfigurationSupported bool
	OtherStatefulConfigurationSupported  bool
	AdvertiseDefaultRoute                bool
	RouterDiscoveryBehavior              int32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMTUDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             int32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [16]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NLMTU                                uint32
	Connected                            bool
	SupportsWakeUpPatterns               bool
	SupportsNeighborDiscovery            bool
	SupportsRouterDiscovery              bool
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 bool
}

type voipTunNatKey struct {
	clientIP [16]byte
	srcPort  uint16
	isV6     bool
}

type voipTunNatEntry struct {
	clientIP   [16]byte
	clientPort uint16
	isV6       bool
	pConn      net.PacketConn
	dialer     udpDialer
	lastActive atomic.Int64
	counted    atomic.Bool
	closeOnce  sync.Once
}

func (e *voipTunNatEntry) close() {
	e.closeOnce.Do(func() {
		if e.counted.CompareAndSwap(true, false) {
			activeUdpAssocs.Add(-1)
		}
		if e.pConn != nil {
			_ = e.pConn.Close()
		}
	})
}

type voipTunWriteItem struct {
	bufPtr *[]byte
	n      int
}

var voipTunPktPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type winVoipTunSession struct {
	tunDev    tun.Device
	luid      uint64
	dialer    udpDialer
	ctx       context.Context
	cancel      context.CancelFunc
	writeMu     sync.Mutex
	writeClosed bool
	writeCh     chan voipTunWriteItem
	statEnt     *clientStatEntry
	closed    atomic.Bool
	closeOnce sync.Once
	ipID      atomic.Uint32

	tcpStack    *stack.Stack
	tcpEp       *channel.Endpoint
	tcpNotify   *channel.NotificationHandle
	tcpNotifyMu sync.Mutex

	natMu sync.RWMutex
	nat   map[voipTunNatKey]*voipTunNatEntry
}

func clampVoipTunMTU(mtu int) int {
	if mtu < masqueNestedInnerMTU {
		return masqueNestedInnerMTU
	}
	if mtu > voipTunMTU {
		return voipTunMTU
	}
	return mtu
}

// syncVoipTunMTU updates the live Wintun interface and TCP forwarder endpoint MTU.
func syncVoipTunMTU(mtu int) {
	clamped := clampVoipTunMTU(mtu)
	voipTunMu.Lock()
	sess := activeVoipTun
	voipTunMu.Unlock()
	if sess == nil || sess.closed.Load() {
		return
	}
	if sess.tcpEp != nil {
		sess.tcpEp.SetMTU(uint32(clamped))
	}
	if sess.luid != 0 {
		var ifRow winMibIPInterfaceRow
		procInitIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow)))
		ifRow.Family = windows.AF_INET
		ifRow.InterfaceLUID = sess.luid
		if r0, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow))); r0 == 0 {
			if ifRow.SitePrefixLength > 32 {
				ifRow.SitePrefixLength = 0
			}
			ifRow.NLMTU = uint32(clamped)
			_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow)))
		}
	}
}

var (
	voipTunStartMu sync.Mutex
	voipTunMu      sync.Mutex
	activeVoipTun  *winVoipTunSession
)

// StartWindowsVoipTun creates a scoped Wintun adapter that intercepts only Telegram
// official IPv4/IPv6 CIDRs and relays UDP call packets (TURN/Reflector/RTP) through the
// active WireGuard tunnel netstack without modifying AyuGram/Telegram Desktop.
func StartWindowsVoipTun(dllDir string) error {
	voipTunStartMu.Lock()
	defer voipTunStartMu.Unlock()

	mu.Lock()
	isUp := running
	parentCtx := activeCtx
	var dialer udpDialer
	if activeTnet != nil {
		dialer = activeTnet
	}
	rawEp := activeResolvedEp
	mu.Unlock()

	if !isUp || parentCtx == nil || dialer == nil {
		var ok bool
		parentCtx, dialer, ok = awaitMuxRouteReady(3 * time.Second)
		if !ok || parentCtx == nil || dialer == nil {
			return errors.New("WireGuard tunnel is not running")
		}
		mu.Lock()
		rawEp = activeResolvedEp
		mu.Unlock()
	}

	stopWindowsVoipTunLocked()

	if trimmedDir := strings.TrimSpace(dllDir); trimmedDir != "" {
		// Pre-load full DLL path only (never call SetDllDirectory, which mutates process-wide DLL search order).
		_, _ = windows.LoadLibrary(filepath.Join(trimmedDir, "wintun.dll"))
	}

	cleanupLingeringVoipTunInterface(
		voipTunAdapterName,
		flushVoipTunAll,
		lookupVoipTunAliasLUID,
		demandStartNetSetupSvcBestEffort,
		time.Sleep,
	)

	tunDev, err := tun.CreateTUN(voipTunAdapterName, voipTunMTU)
	if err != nil {
		if _, lingering := lookupVoipTunAliasLUID(voipTunAdapterName); lingering {
			cleanupLingeringVoipTunInterface(
				voipTunAdapterName,
				flushVoipTunAll,
				lookupVoipTunAliasLUID,
				demandStartNetSetupSvcBestEffort,
				time.Sleep,
			)
			time.Sleep(300 * time.Millisecond)
			tunDev, err = tun.CreateTUN(voipTunAdapterName, voipTunMTU)
		}
		if err != nil {
			recordVoipTunStartError("CREATE_ERR", err)
			return err
		}
	}

	nativeTun, ok := tunDev.(*tun.NativeTun)
	if !ok {
		_ = tunDev.Close()
		return errors.New("unexpected TUN implementation on Windows")
	}
	luid := nativeTun.LUID()

	epIP := parseEndpointIPAddr(rawEp)
	routes := filterTelegramCidrsForEndpoint(epIP)
	routesV6 := filterTelegramCidrsV6ForEndpoint(epIP)
	initMtu := voipTunMTU
	if cur := GetActiveMTU(); cur > 0 && cur < initMtu {
		initMtu = clampVoipTunMTU(cur)
	}

	if err := configureVoipTunInterface(luid, routes, routesV6, initMtu); err != nil {
		recordVoipTunStartError("CFG_ERR", err)
		_ = tunDev.Close()
		return err
	}

	tunCtx, tunCancel := context.WithCancel(parentCtx)
	sess := &winVoipTunSession{
		tunDev:  tunDev,
		luid:    luid,
		dialer:  dialer,
		ctx:     tunCtx,
		cancel:  tunCancel,
		writeCh: make(chan voipTunWriteItem, voipTunWriteChanCap),
		statEnt: trackClientConnStart(voipTunClientLabel),
		nat:     make(map[voipTunNatKey]*voipTunNatEntry),
	}
	sess.initTcpForwarder(initMtu)

	voipTunMu.Lock()
	activeVoipTun = sess
	voipTunMu.Unlock()

	sess.start()
	RecordDiag(
		"VOIP_TUN",
		"STARTED",
		fmt.Sprintf("adapter=%s routes=%d epExcluded=%v", voipTunAdapterName, len(routes), len(routes) < len(telegramVoipCIDRStrings)),
	)
	return nil
}

// StopWindowsVoipTun tears down the scoped Wintun adapter, routes, and NAT sockets.
func StopWindowsVoipTun() {
	voipTunStartMu.Lock()
	stopWindowsVoipTunLocked()
	voipTunStartMu.Unlock()
}

func stopWindowsVoipTunLocked() {
	voipTunMu.Lock()
	sess := activeVoipTun
	activeVoipTun = nil
	voipTunMu.Unlock()

	if sess != nil {
		sess.close()
	}
}

// IsWindowsVoipTunActive reports whether the Telegram-only Windows VoIP TUN is running.
func IsWindowsVoipTunActive() bool {
	voipTunMu.Lock()
	sess := activeVoipTun
	voipTunMu.Unlock()
	return sess != nil && !sess.closed.Load() && sess.ctx.Err() == nil
}

func recordVoipTunStartError(code string, err error) {
	if isWindowsAccessDenied(err) {
		RecordDiag("VOIP_TUN", "NO_ADMIN", err.Error())
		return
	}
	RecordDiag("VOIP_TUN", code, err.Error())
}

func isWindowsAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "access is denied") ||
		strings.Contains(msg, "administrator") ||
		strings.Contains(msg, "elevation")
}

func parseEndpointIPAddr(endpoint string) netip.Addr {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return netip.Addr{}
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func filterTelegramCidrsForEndpoint(endpointIP netip.Addr) []netip.Prefix {
	unmapped := endpointIP.Unmap()
	out := make([]netip.Prefix, 0, len(telegramVoipCIDRStrings))
	for _, raw := range telegramVoipCIDRStrings {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if unmapped.IsValid() && p.Contains(unmapped) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func filterTelegramCidrsV6ForEndpoint(endpointIP netip.Addr) []netip.Prefix {
	unmapped := endpointIP.Unmap()
	out := make([]netip.Prefix, 0, len(telegramVoipCIDRv6Strings))
	for _, raw := range telegramVoipCIDRv6Strings {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if unmapped.IsValid() && unmapped.Is6() && p.Contains(unmapped) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func configureVoipTunInterface(luid uint64, routes []netip.Prefix, routesV6 []netip.Prefix, mtu int) error {
	flushVoipTunIPv4(luid)
	flushVoipTunIPv6(luid)
	clampedMtu := clampVoipTunMTU(mtu)

	// Set interface MTU and low metric so scoped Telegram routes are preferred cleanly.
	var ifRow winMibIPInterfaceRow
	procInitIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow)))
	ifRow.Family = windows.AF_INET
	ifRow.InterfaceLUID = luid
	if r0, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow))); r0 == 0 {
		if ifRow.SitePrefixLength > 32 {
			ifRow.SitePrefixLength = 0
		}
		ifRow.UseAutomaticMetric = false
		ifRow.Metric = voipTunRouteMetric
		ifRow.NLMTU = uint32(clampedMtu)
		_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow)))
	}

	// Assign local point-to-point IPv4 address 10.254.254.2/30.
	var addrRow winMibUnicastIPAddressRow
	procInitUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&addrRow)))
	addrRow.InterfaceLUID = luid
	addrRow.Address.setIPv4(voipTunLocalIPv4)
	addrRow.OnLinkPrefixLength = 30
	addrRow.DadState = 4 // IpDadStatePreferred
	addrRow.ValidLifetime = 0xffffffff
	addrRow.PreferredLifetime = 0xffffffff
	if r0, _, _ := procCreateUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&addrRow))); r0 != 0 {
		err := windows.Errno(r0)
		if err != winErrObjExists {
			return fmt.Errorf("CreateUnicastIpAddressEntry: %w", err)
		}
	}

	// Install on-link IPv4 routes strictly for Telegram official VoIP/DC prefixes.
	for _, p := range routes {
		var rRow winMibIPForwardRow2
		procInitIpForwardEntry.Call(uintptr(unsafe.Pointer(&rRow)))
		rRow.InterfaceLUID = luid
		if err := rRow.DestinationPrefix.setPrefixIPv4(p); err != nil {
			continue
		}
		rRow.NextHop.setIPv4([4]byte{0, 0, 0, 0})
		rRow.Metric = voipTunRouteMetric
		rRow.ValidLifetime = 0xffffffff
		rRow.PreferredLifetime = 0xffffffff
		if r0, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&rRow))); r0 != 0 {
			err := windows.Errno(r0)
			if err != winErrObjExists {
				return fmt.Errorf("CreateIpForwardEntry2(%s): %w", p.String(), err)
			}
		}
	}
	// Best-effort scoped IPv6 address & Telegram IPv6 VoIP routes (UU-B5).
	// Hosts with IPv6 disabled still keep full IPv4 VoIP operation.
	configureVoipTunIPv6BestEffort(luid, routesV6, clampedMtu)
	return nil
}

func configureVoipTunIPv6BestEffort(luid uint64, routesV6 []netip.Prefix, clampedMtu int) {
	var ifRow6 winMibIPInterfaceRow
	procInitIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow6)))
	ifRow6.Family = windows.AF_INET6
	ifRow6.InterfaceLUID = luid
	if r0, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow6))); r0 == 0 {
		if ifRow6.SitePrefixLength > 128 {
			ifRow6.SitePrefixLength = 0
		}
		ifRow6.UseAutomaticMetric = false
		ifRow6.Metric = voipTunRouteMetric
		ifRow6.NLMTU = uint32(clampedMtu)
		_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow6)))
	}

	var addrRow6 winMibUnicastIPAddressRow
	procInitUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&addrRow6)))
	addrRow6.InterfaceLUID = luid
	addrRow6.Address.setIPv6(voipTunLocalIPv6)
	addrRow6.OnLinkPrefixLength = 126
	addrRow6.DadState = 4 // IpDadStatePreferred
	addrRow6.ValidLifetime = 0xffffffff
	addrRow6.PreferredLifetime = 0xffffffff
	_, _, _ = procCreateUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&addrRow6)))

	var zero6 [16]byte
	for _, p := range routesV6 {
		var rRow winMibIPForwardRow2
		procInitIpForwardEntry.Call(uintptr(unsafe.Pointer(&rRow)))
		rRow.InterfaceLUID = luid
		if err := rRow.DestinationPrefix.setPrefixIPv6(p); err != nil {
			continue
		}
		rRow.NextHop.setIPv6(zero6)
		rRow.Metric = voipTunRouteMetric
		rRow.ValidLifetime = 0xffffffff
		rRow.PreferredLifetime = 0xffffffff
		_, _, _ = procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&rRow)))
	}
}

func flushVoipTunIPv6(luid uint64) {
	var addrTab *winMibUnicastIPAddressTable
	if r0, _, _ := procGetUnicastIpAddrTable.Call(uintptr(windows.AF_INET6), uintptr(unsafe.Pointer(&addrTab))); r0 == 0 && addrTab != nil {
		rows := unsafe.Slice(&addrTab.Table[0], addrTab.NumEntries)
		for i := range rows {
			if rows[i].InterfaceLUID == luid {
				_, _, _ = procDeleteUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&rows[i])))
			}
		}
		procFreeMibTable.Call(uintptr(unsafe.Pointer(addrTab)))
	}

	var fwdTab *winMibIPForwardTable2
	if r0, _, _ := procGetIpForwardTable2.Call(uintptr(windows.AF_INET6), uintptr(unsafe.Pointer(&fwdTab))); r0 == 0 && fwdTab != nil {
		rows := unsafe.Slice(&fwdTab.Table[0], fwdTab.NumEntries)
		for i := range rows {
			if rows[i].InterfaceLUID == luid {
				_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&rows[i])))
			}
		}
		procFreeMibTable.Call(uintptr(unsafe.Pointer(fwdTab)))
	}
}

func flushVoipTunIPv4(luid uint64) {
	var addrTab *winMibUnicastIPAddressTable
	if r0, _, _ := procGetUnicastIpAddrTable.Call(uintptr(windows.AF_INET), uintptr(unsafe.Pointer(&addrTab))); r0 == 0 && addrTab != nil {
		rows := unsafe.Slice(&addrTab.Table[0], addrTab.NumEntries)
		for i := range rows {
			if rows[i].InterfaceLUID == luid {
				_, _, _ = procDeleteUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&rows[i])))
			}
		}
		procFreeMibTable.Call(uintptr(unsafe.Pointer(addrTab)))
	}

	var fwdTab *winMibIPForwardTable2
	if r0, _, _ := procGetIpForwardTable2.Call(uintptr(windows.AF_INET), uintptr(unsafe.Pointer(&fwdTab))); r0 == 0 && fwdTab != nil {
		rows := unsafe.Slice(&fwdTab.Table[0], fwdTab.NumEntries)
		for i := range rows {
			if rows[i].InterfaceLUID == luid {
				_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&rows[i])))
			}
		}
		procFreeMibTable.Call(uintptr(unsafe.Pointer(fwdTab)))
	}
}

func (s *winVoipTunSession) getLiveDialer() (context.Context, udpDialer, int64) {
	mu.Lock()
	isUp := running
	tnet := activeTnet
	tCtx := activeCtx
	mu.Unlock()
	if isUp && tnet != nil && tCtx != nil && tCtx.Err() == nil {
		return tCtx, tnet, recoveryEpoch.Load()
	}
	return s.ctx, s.dialer, recoveryEpoch.Load()
}

func (s *winVoipTunSession) initTcpForwarder(mtu int) {
	clampedMtu := clampVoipTunMTU(mtu)
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, icmp.NewProtocol4},
	}
	st := stack.New(opts)
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	noDelayOpt := tcpip.TCPDelayEnabled(false)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &noDelayOpt)
	// Disable RACK loss detection (matching fast_netstack.go) to prevent UDP jitter false fast-retransmits (UU-A4).
	recOpt := tcpip.TCPRecovery(0)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &recOpt)
	ccOpt := tcpip.CongestionControlOption("reno")
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)
	modOpt := tcpip.TCPModerateReceiveBufferOption(true)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &modOpt)
	txBufOpt := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 262144, Max: 4194304}
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &txBufOpt)
	rxBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 524288, Max: 8388608}
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &rxBufOpt)

	ep := channel.New(4096, uint32(clampedMtu), "")
	if tcpipErr := st.CreateNIC(1, ep); tcpipErr != nil {
		ep.Close()
		st.Close()
		return
	}
	// Register the gateway address (10.254.254.1/30) rather than Windows's local IP (10.254.254.2)
	// so TCP replies to 10.254.254.2 always egress via Wintun instead of self-looping inside gVisor.
	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(voipTunGatewayIPv4),
			PrefixLen: 30,
		},
	}
	_ = st.AddProtocolAddress(1, protoAddr, stack.AddressProperties{})
	st.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	_ = st.SetPromiscuousMode(1, true)
	_ = st.SetSpoofing(1, true)

	s.tcpEp = ep
	s.tcpStack = st
	s.tcpNotify = ep.AddNotify(s)

	fwd := tcp.NewForwarder(st, 0, 256, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		if s.closed.Load() {
			r.Complete(true)
			return
		}
		go func(req *tcp.ForwarderRequest, connID stack.TransportEndpointID) {
			liveCtx, liveDialer, _ := s.getLiveDialer()
			if liveDialer == nil || !awaitHandshakeReadyOrFail(liveCtx, liveDialer, 2500*time.Millisecond) {
				req.Complete(true)
				return
			}
			selectedDialer, releaseStripe := selectTcpDialerForSocks(liveDialer)
			if releaseStripe != nil {
				defer releaseStripe()
			}
			dstAddr := net.JoinHostPort(connID.LocalAddress.String(), strconv.Itoa(int(connID.LocalPort)))
			usingAux := selectedDialer != liveDialer
			dialTimeout := 10 * time.Second
			if usingAux {
				dialTimeout = 3500 * time.Millisecond
			}
			dialCtx, cancel := context.WithTimeout(liveCtx, dialTimeout)
			remote, dErr := selectedDialer.DialContext(dialCtx, "tcp4", dstAddr)
			cancel()
			if dErr != nil && usingAux && liveCtx.Err() == nil {
				markStripedDialerFailed(selectedDialer)
				fbCtx, fbCancel := context.WithTimeout(liveCtx, 10*time.Second)
				remote, dErr = liveDialer.DialContext(fbCtx, "tcp4", dstAddr)
				fbCancel()
			}
			if dErr != nil {
				req.Complete(true)
				return
			}
			var wq waiter.Queue
			tEp, cErr := req.CreateEndpoint(&wq)
			if cErr != nil {
				_ = remote.Close()
				req.Complete(true)
				return
			}
			req.Complete(false)
			clientConn := gonet.NewTCPConn(&wq, tEp)
			activeTcpConns.Add(1)
			defer func() {
				_ = clientConn.Close()
				_ = remote.Close()
				activeTcpConns.Add(-1)
			}()
			RecordDiag("VOIP_TUN", "TCP_FWD", dstAddr)
			relayTcpBidirectional(s.ctx, clientConn, remote, s.statEnt)
		}(r, id)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
}

func (s *winVoipTunSession) WriteNotify() {
	if s.tcpEp == nil || s.closed.Load() {
		return
	}
	s.tcpNotifyMu.Lock()
	defer s.tcpNotifyMu.Unlock()
	for {
		pkt := s.tcpEp.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		raw := view.AsSlice()
		if len(raw) > 0 && len(raw) <= 65535 {
			bufPtr := voipTunPktPool.Get().(*[]byte)
			copy(*bufPtr, raw)
			s.enqueuePooledReplyPacket(bufPtr, len(raw))
		}
		view.Release()
	}
}

func (s *winVoipTunSession) start() {
	go func() {
		<-s.ctx.Done()
		voipTunMu.Lock()
		if activeVoipTun == s {
			activeVoipTun = nil
		}
		voipTunMu.Unlock()
		s.close()
	}()
	go s.runWriteLoop()
	go s.runIdleReaper()
	go s.runReadLoop()
}

func (s *winVoipTunSession) close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancel()
		if s.tcpStack != nil {
			s.tcpStack.RemoveNIC(1)
			s.tcpStack.Close()
		}
		if s.tcpEp != nil {
			if s.tcpNotify != nil {
				s.tcpEp.RemoveNotify(s.tcpNotify)
			}
			s.tcpEp.Close()
		}
		if s.luid != 0 {
			flushVoipTunIPv4(s.luid)
			flushVoipTunIPv6(s.luid)
		}
		s.natMu.Lock()
		for k, e := range s.nat {
			e.close()
			delete(s.nat, k)
		}
		s.natMu.Unlock()
		s.drainAndCloseWriteCh()
		if s.tunDev != nil {
			_ = s.tunDev.Close()
			if s.luid != 0 {
				expectedLuid := s.luid
				scopedLookup := func(alias string) (uint64, bool) {
					luid, ok := lookupVoipTunAliasLUID(alias)
					if !ok || luid != expectedLuid {
						return 0, false
					}
					return luid, true
				}
				if _, lingering := scopedLookup(voipTunAdapterName); lingering {
					cleanupLingeringVoipTunInterface(
						voipTunAdapterName,
						flushVoipTunAll,
						scopedLookup,
						demandStartNetSetupSvcBestEffort,
						time.Sleep,
					)
				}
			}
		}
		trackClientConnEnd(s.statEnt)
		RecordDiag("VOIP_TUN", "STOPPED", "")
	})
}

func (s *winVoipTunSession) drainWriteCh() {
	for {
		select {
		case item, ok := <-s.writeCh:
			if !ok {
				return
			}
			if item.bufPtr != nil {
				voipTunPktPool.Put(item.bufPtr)
			}
		default:
			return
		}
	}
}

func (s *winVoipTunSession) drainAndCloseWriteCh() {
	s.writeMu.Lock()
	if !s.writeClosed {
		s.writeClosed = true
		close(s.writeCh)
	}
	s.writeMu.Unlock()
	s.drainWriteCh()
}

func (s *winVoipTunSession) runIdleReaper() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		cutoff := monoNano() - int64(voipTunIdleTTL)
		s.natMu.Lock()
		for k, e := range s.nat {
			if e.lastActive.Load() < cutoff {
				e.close()
				delete(s.nat, k)
			}
		}
		s.natMu.Unlock()
	}
}

// runWriteLoop ensures strictly one goroutine ever calls NativeTun.Write (per wireguard/tun requirement).
func (s *winVoipTunSession) runWriteLoop() {
	defer s.drainWriteCh()
	bufs := make([][]byte, 1)
	for {
		select {
		case <-s.ctx.Done():
			return
		case item, ok := <-s.writeCh:
			if !ok {
				return
			}
			if item.bufPtr == nil {
				continue
			}
			if item.n > 0 && item.n <= len(*item.bufPtr) && !s.closed.Load() {
				bufs[0] = (*item.bufPtr)[:item.n]
				if _, err := s.tunDev.Write(bufs, 0); err != nil {
					if s.closed.Load() {
						voipTunPktPool.Put(item.bufPtr)
						return
					}
				}
			}
			voipTunPktPool.Put(item.bufPtr)
		}
	}
}

func (s *winVoipTunSession) enqueuePooledReplyPacket(bufPtr *[]byte, n int) {
	if bufPtr == nil {
		return
	}
	s.writeMu.Lock()
	if s.writeClosed || s.closed.Load() || n <= 0 {
		s.writeMu.Unlock()
		voipTunPktPool.Put(bufPtr)
		return
	}
	select {
	case s.writeCh <- voipTunWriteItem{bufPtr: bufPtr, n: n}:
		s.writeMu.Unlock()
	default:
		s.writeMu.Unlock()
		// Drop packet rather than blocking NAT read pump on ring saturation.
		voipTunPktPool.Put(bufPtr)
	}
}

func (s *winVoipTunSession) runReadLoop() {
	buf := make([]byte, 65535)
	bufs := [][]byte{buf}
	sizes := []int{0}

	for {
		n, err := s.tunDev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		if n <= 0 || sizes[0] <= 0 || sizes[0] > len(buf) {
			continue
		}
		pkt := buf[:sizes[0]]
		if len(pkt) < 20 {
			continue
		}
		ipVer := pkt[0] >> 4
		if ipVer == 6 {
			srcIP6, dstIP6, srcPort, dstPort, payload, ok := parseIPv6UDP(pkt)
			if !ok || len(payload) == 0 || !isAllowedTelegramVoipDstV6(dstIP6, srcPort, dstPort) {
				continue
			}
			_, liveDialer, _ := s.getLiveDialer()
			if fnet, isFn := liveDialer.(*fastNet); !isFn || !fnet.SupportsIPv6() {
				// Fail closed: never leak IPv6 VoIP onto clearnet when tunnel lacks IPv6.
				continue
			}
			nowNano := monoNano()
			entry, nErr := s.getOrCreateNatEntry(srcIP6, dstIP6, true, srcPort, dstPort, liveDialer, nowNano)
			if nErr != nil {
				udpSendErrors.Add(1)
				continue
			}
			dstAddr := &net.UDPAddr{IP: net.IP(dstIP6[:]), Port: int(dstPort)}
			if nw, wErr := entry.pConn.WriteTo(payload, dstAddr); wErr != nil {
				key := voipTunNatKey{clientIP: srcIP6, srcPort: srcPort, isV6: true}
				s.natMu.Lock()
				if cur, ok := s.nat[key]; ok && cur == entry {
					cur.close()
					delete(s.nat, key)
				}
				s.natMu.Unlock()
				_, liveDialer, _ = s.getLiveDialer()
				if fnet, isFn := liveDialer.(*fastNet); isFn && fnet.SupportsIPv6() {
					if fresh, fErr := s.getOrCreateNatEntry(srcIP6, dstIP6, true, srcPort, dstPort, liveDialer, nowNano); fErr == nil {
						if nw2, wErr2 := fresh.pConn.WriteTo(payload, dstAddr); wErr2 == nil {
							udpPacketsTx.Add(1)
							recordClientTx(s.statEnt, nw2)
							continue
						}
					}
				}
				udpSendErrors.Add(1)
			} else {
				udpPacketsTx.Add(1)
				recordClientTx(s.statEnt, nw)
			}
			continue
		}
		if ipVer != 4 {
			continue
		}

		if pkt[9] == 6 && s.tcpEp != nil {
			ihl := int(pkt[0]&0x0f) * 4
			if ihl < 20 || len(pkt) < ihl+4 {
				continue
			}
			var dstIP [4]byte
			copy(dstIP[:], pkt[16:20])
			srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
			dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
			if !isAllowedTelegramVoipDst(dstIP, srcPort, dstPort) {
				continue
			}
			pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
			s.tcpEp.InjectInbound(header.IPv4ProtocolNumber, pkb)
			pkb.DecRef()
			continue
		}

		srcIP, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(pkt)
		if !ok || len(payload) == 0 {
			continue
		}
		if !isAllowedTelegramVoipDst(dstIP, srcPort, dstPort) {
			continue
		}

		var srcKeyIP, dstKeyIP [16]byte
		copy(srcKeyIP[:4], srcIP[:])
		copy(dstKeyIP[:4], dstIP[:])
		_, liveDialer, _ := s.getLiveDialer()
		nowNano := monoNano()
		entry, nErr := s.getOrCreateNatEntry(srcKeyIP, dstKeyIP, false, srcPort, dstPort, liveDialer, nowNano)
		if nErr != nil {
			udpSendErrors.Add(1)
			continue
		}

		dstAddr := &net.UDPAddr{
			IP:   net.IP(dstIP[:]),
			Port: int(dstPort),
		}
		if nw, wErr := entry.pConn.WriteTo(payload, dstAddr); wErr != nil {
			key := voipTunNatKey{clientIP: srcKeyIP, srcPort: srcPort, isV6: false}
			s.natMu.Lock()
			if cur, ok := s.nat[key]; ok && cur == entry {
				cur.close()
				delete(s.nat, key)
			}
			s.natMu.Unlock()
			_, liveDialer, _ = s.getLiveDialer()
			if fresh, fErr := s.getOrCreateNatEntry(srcKeyIP, dstKeyIP, false, srcPort, dstPort, liveDialer, nowNano); fErr == nil {
				if nw2, wErr2 := fresh.pConn.WriteTo(payload, dstAddr); wErr2 == nil {
					udpPacketsTx.Add(1)
					recordClientTx(s.statEnt, nw2)
					continue
				}
			}
			udpSendErrors.Add(1)
		} else {
			udpPacketsTx.Add(1)
			recordClientTx(s.statEnt, nw)
		}
	}
}

func (s *winVoipTunSession) getOrCreateNatEntry(
	clientIP [16]byte,
	dstIP [16]byte,
	isV6 bool,
	srcPort uint16,
	dstPort uint16,
	dialer udpDialer,
	nowNano int64,
) (*voipTunNatEntry, error) {
	key := voipTunNatKey{clientIP: clientIP, srcPort: srcPort, isV6: isV6}

	s.natMu.RLock()
	entry, exists := s.nat[key]
	s.natMu.RUnlock()
	if exists && entry.dialer == dialer {
		entry.lastActive.Store(nowNano)
		return entry, nil
	}

	var stale *voipTunNatEntry
	s.natMu.Lock()
	if entry, exists = s.nat[key]; exists {
		if entry.dialer == dialer {
			s.natMu.Unlock()
			entry.lastActive.Store(nowNano)
			return entry, nil
		}
		stale = entry
		delete(s.nat, key)
	}
	if len(s.nat) >= maxVoipTunNatEntries {
		var oldestKey voipTunNatKey
		var oldestTs int64 = nowNano
		var hasOldest bool
		for k, cand := range s.nat {
			ts := cand.lastActive.Load()
			if !hasOldest || ts < oldestTs {
				oldestKey = k
				oldestTs = ts
				hasOldest = true
			}
		}
		if hasOldest {
			s.nat[oldestKey].close()
			delete(s.nat, oldestKey)
		}
	}
	s.natMu.Unlock()
	if stale != nil {
		stale.close()
	}

	pConn, err := openFullConePacketConn(dialer, isV6)
	if err != nil {
		return nil, err
	}

	newEntry := &voipTunNatEntry{
		clientIP:   clientIP,
		clientPort: srcPort,
		isV6:       isV6,
		pConn:      pConn,
		dialer:     dialer,
	}
	newEntry.lastActive.Store(nowNano)

	s.natMu.Lock()
	if s.closed.Load() {
		s.natMu.Unlock()
		newEntry.close()
		return nil, net.ErrClosed
	}
	if cur, raceWon := s.nat[key]; raceWon {
		s.natMu.Unlock()
		newEntry.close()
		cur.lastActive.Store(nowNano)
		return cur, nil
	}
	s.nat[key] = newEntry
	newEntry.counted.Store(true)
	activeUdpAssocs.Add(1)
	s.natMu.Unlock()

	udpSocketsOpened.Add(1)
	if isV6 {
		RecordDiag("VOIP_TUN", "NAT_OPEN_V6", fmt.Sprintf("srcPort=%d dstPort=%d", srcPort, dstPort))
	} else {
		RecordDiag("VOIP_TUN", "NAT_OPEN", fmt.Sprintf("srcPort=%d dst=%d.%d.%d.%d:%d", srcPort, dstIP[0], dstIP[1], dstIP[2], dstIP[3], dstPort))
	}
	go s.runNatReturnPump(newEntry)
	return newEntry, nil
}

func (s *winVoipTunSession) runNatReturnPump(e *voipTunNatEntry) {
	rBufPtr := udpFrameBufPool.Get().(*[]byte)
	defer udpFrameBufPool.Put(rBufPtr)
	respBuf := *rBufPtr

	for {
		rn, rAddr, err := e.pConn.ReadFrom(respBuf)
		if err != nil {
			return
		}
		if rn <= 0 || rn > 65500 {
			continue
		}
		udpAddr, ok := rAddr.(*net.UDPAddr)
		if !ok || udpAddr == nil || udpAddr.Port <= 0 || udpAddr.Port > 65535 {
			continue
		}

		pktPtr := voipTunPktPool.Get().(*[]byte)
		var n int
		var bErr error
		if e.isV6 {
			remoteIP16 := udpAddr.IP.To16()
			if len(remoteIP16) != 16 {
				voipTunPktPool.Put(pktPtr)
				continue
			}
			var srcIP16 [16]byte
			copy(srcIP16[:], remoteIP16)
			n, bErr = buildIPv6UDPPacket(*pktPtr, srcIP16, e.clientIP, uint16(udpAddr.Port), e.clientPort, respBuf[:rn])
		} else {
			remoteIP4 := udpAddr.IP.To4()
			if len(remoteIP4) != 4 {
				voipTunPktPool.Put(pktPtr)
				continue
			}
			var srcIP4, dstIP4 [4]byte
			copy(srcIP4[:], remoteIP4)
			copy(dstIP4[:], e.clientIP[:4])
			n, bErr = buildIPv4UDPPacket(*pktPtr, srcIP4, dstIP4, uint16(udpAddr.Port), e.clientPort, respBuf[:rn], uint16(s.ipID.Add(1)))
		}
		if bErr != nil {
			voipTunPktPool.Put(pktPtr)
			continue
		}
		e.lastActive.Store(monoNano())
		udpPacketsRx.Add(1)
		recordClientRx(s.statEnt, rn)
		s.enqueuePooledReplyPacket(pktPtr, n)
	}
}

func parseIPv4UDP(pkt []byte) (srcIP [4]byte, dstIP [4]byte, srcPort uint16, dstPort uint16, payload []byte, ok bool) {
	if len(pkt) < 28 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	if (pkt[0] >> 4) != 4 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl+8 || totalLen > len(pkt) {
		return srcIP, dstIP, 0, 0, nil, false
	}
	// Ignore fragmented IPv4 packets (More Fragments or non-zero fragment offset).
	if (binary.BigEndian.Uint16(pkt[6:8]) & 0x3fff) != 0 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	if pkt[9] != 17 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	copy(srcIP[:], pkt[12:16])
	copy(dstIP[:], pkt[16:20])

	srcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if srcPort == 0 || dstPort == 0 || udpLen < 8 || ihl+udpLen > totalLen {
		return srcIP, dstIP, 0, 0, nil, false
	}
	return srcIP, dstIP, srcPort, dstPort, pkt[ihl+8 : ihl+udpLen], true
}

func buildIPv4UDPPacket(
	dstBuf []byte,
	srcIP [4]byte,
	dstIP [4]byte,
	srcPort uint16,
	dstPort uint16,
	payload []byte,
	id uint16,
) (int, error) {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	if totalLen > 65535 || len(dstBuf) < totalLen {
		return 0, errors.New("buffer too small for IPv4+UDP packet")
	}

	// IPv4 Header (20 bytes)
	dstBuf[0] = 0x45
	dstBuf[1] = 0x00
	binary.BigEndian.PutUint16(dstBuf[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(dstBuf[4:6], id)
	dstBuf[6] = 0x00
	dstBuf[7] = 0x00
	dstBuf[8] = 64
	dstBuf[9] = 17
	dstBuf[10] = 0
	dstBuf[11] = 0
	copy(dstBuf[12:16], srcIP[:])
	copy(dstBuf[16:20], dstIP[:])
	binary.BigEndian.PutUint16(dstBuf[10:12], internetChecksum(0, dstBuf[:20]))

	// UDP Header (8 bytes) + Payload
	binary.BigEndian.PutUint16(dstBuf[20:22], srcPort)
	binary.BigEndian.PutUint16(dstBuf[22:24], dstPort)
	binary.BigEndian.PutUint16(dstBuf[24:26], uint16(udpLen))
	dstBuf[26] = 0
	dstBuf[27] = 0
	copy(dstBuf[28:totalLen], payload)

	var pseudoAcc uint32
	pseudoAcc += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	pseudoAcc += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	pseudoAcc += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	pseudoAcc += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	pseudoAcc += uint32(17)
	pseudoAcc += uint32(uint16(udpLen))
	udpCS := internetChecksum(pseudoAcc, dstBuf[20:totalLen])
	if udpCS == 0 {
		udpCS = 0xffff
	}
	binary.BigEndian.PutUint16(dstBuf[26:28], udpCS)
	return totalLen, nil
}

func internetChecksum(acc uint32, b []byte) uint16 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		acc += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		acc += uint32(b[i]) << 8
	}
	for (acc >> 16) != 0 {
		acc = (acc & 0xffff) + (acc >> 16)
	}
	return ^uint16(acc)
}

func parseIPv6UDP(pkt []byte) (srcIP [16]byte, dstIP [16]byte, srcPort uint16, dstPort uint16, payload []byte, ok bool) {
	if len(pkt) < 48 || (pkt[0]>>4) != 6 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	if pkt[6] != 17 {
		return srcIP, dstIP, 0, 0, nil, false
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if payloadLen < 8 || 40+payloadLen > len(pkt) {
		return srcIP, dstIP, 0, 0, nil, false
	}
	copy(srcIP[:], pkt[8:24])
	copy(dstIP[:], pkt[24:40])
	srcPort = binary.BigEndian.Uint16(pkt[40:42])
	dstPort = binary.BigEndian.Uint16(pkt[42:44])
	udpLen := int(binary.BigEndian.Uint16(pkt[44:46]))
	if srcPort == 0 || dstPort == 0 || udpLen < 8 || udpLen > payloadLen {
		return srcIP, dstIP, 0, 0, nil, false
	}
	return srcIP, dstIP, srcPort, dstPort, pkt[48 : 40+udpLen], true
}

func buildIPv6UDPPacket(
	dstBuf []byte,
	srcIP [16]byte,
	dstIP [16]byte,
	srcPort uint16,
	dstPort uint16,
	payload []byte,
) (int, error) {
	udpLen := 8 + len(payload)
	totalLen := 40 + udpLen
	if udpLen > 65535 || len(dstBuf) < totalLen {
		return 0, errors.New("buffer too small for IPv6+UDP packet")
	}
	// IPv6 Header (40 bytes)
	dstBuf[0] = 0x60
	dstBuf[1] = 0
	dstBuf[2] = 0
	dstBuf[3] = 0
	binary.BigEndian.PutUint16(dstBuf[4:6], uint16(udpLen))
	dstBuf[6] = 17 // UDP
	dstBuf[7] = 64 // Hop Limit
	copy(dstBuf[8:24], srcIP[:])
	copy(dstBuf[24:40], dstIP[:])

	// UDP Header (8 bytes) + Payload
	binary.BigEndian.PutUint16(dstBuf[40:42], srcPort)
	binary.BigEndian.PutUint16(dstBuf[42:44], dstPort)
	binary.BigEndian.PutUint16(dstBuf[44:46], uint16(udpLen))
	dstBuf[46] = 0
	dstBuf[47] = 0
	copy(dstBuf[48:totalLen], payload)

	var pseudoAcc uint32
	for i := 0; i < 16; i += 2 {
		pseudoAcc += uint32(binary.BigEndian.Uint16(srcIP[i : i+2]))
		pseudoAcc += uint32(binary.BigEndian.Uint16(dstIP[i : i+2]))
	}
	pseudoAcc += uint32(uint16(udpLen))
	pseudoAcc += uint32(17)
	udpCS := internetChecksum(pseudoAcc, dstBuf[40:totalLen])
	if udpCS == 0 {
		udpCS = 0xffff
	}
	binary.BigEndian.PutUint16(dstBuf[46:48], udpCS)
	return totalLen, nil
}
