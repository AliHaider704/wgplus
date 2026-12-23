package wgbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	mobileTunQueueDepth  = 4096
	mobileTunBatchSize   = 32
	desktopTunQueueDepth = 4096
	desktopTunBatchSize  = 32

	minTunnelDnsCacheTTL     = 15 * time.Second
	maxTunnelDnsCacheTTL     = 300 * time.Second
	maxTunnelDnsCacheEntries = 256
)

var (
	desktopModeFlag atomic.Bool
	blockIPv6Flag   atomic.Bool

	dnsReplyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 1500)
			return &b
		},
	}
)

type netstackProfile struct {
	queueDepth int
	batchSize  int
	txDefault  int
	txMax      int
	rxDefault  int
	rxMax      int
	blockIPv6  bool
}

func mobileNetstackProfile() netstackProfile {
	return netstackProfile{
		queueDepth: mobileTunQueueDepth,
		batchSize:  mobileTunBatchSize,
		txDefault:  524288,
		txMax:      2097152,
		rxDefault:  1048576,
		rxMax:      8388608,
		blockIPv6:  blockIPv6Flag.Load(),
	}
}

func desktopNetstackProfile() netstackProfile {
	return netstackProfile{
		queueDepth: desktopTunQueueDepth,
		batchSize:  desktopTunBatchSize,
		txDefault:  524288,
		txMax:      4194304,
		rxDefault:  1048576,
		rxMax:      16777216,
		blockIPv6:  blockIPv6Flag.Load(),
	}
}

func activeNetstackProfile() netstackProfile {
	if desktopModeFlag.Load() {
		return desktopNetstackProfile()
	}
	return mobileNetstackProfile()
}

type tunnelDnsEntry struct {
	addrs       []netip.Addr
	expiresNano int64
}

type fastNetTun struct {
	ep             *channel.Endpoint
	stack          *stack.Stack
	events         chan tun.Event
	eventsMu       sync.Mutex
	notifyHandle   *channel.NotificationHandle
	priorityPacket chan *buffer.View
	incomingPacket chan *buffer.View
	closeCh        chan struct{}
	closed         atomic.Bool
	closeOnce      sync.Once
	mtu            atomic.Int32
	batchSize      int
	blockIPv6      atomic.Bool
	localV4        netip.Addr
	dnsServers     []netip.Addr
	dnsMu          sync.Mutex
	dnsCache       map[string]tunnelDnsEntry
	mtuProbeMu     sync.Mutex
	mtuProbeCb     func(seq uint16, totalLen int)
	hasV4, hasV6   bool
}

type fastNet fastNetTun

// isPriorityIpPacketBytes reports whether a raw IPv4/IPv6 packet carries latency-sensitive
// UDP (Calls/STUN/TURN/RTP/DNS) or ICMP/ICMPv6 traffic that should bypass bulk TCP FIFO queues.
func isPriorityIpPacketBytes(packet []byte) bool {
	if len(packet) == 0 {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return false
		}
		proto := packet[9]
		return proto == 17 || proto == 1
	case 6:
		if len(packet) < 40 {
			return false
		}
		nextHdr := packet[6]
		return nextHdr == 17 || nextHdr == 58
	default:
		return false
	}
}

// createFastNetTUN creates a userspace gVisor TCP/UDP/IP stack tuned for the active
// platform profile (mobile or desktop) with optional IPv6 blocking.
func createFastNetTUN(localAddresses, dnsServers []netip.Addr, mtu int) (tun.Device, *fastNet, error) {
	return createFastNetTUNWithProfile(localAddresses, dnsServers, mtu, activeNetstackProfile())
}

func createFastNetTUNForTransport(localAddresses, dnsServers []netip.Addr, mtu int, transport string) (tun.Device, *fastNet, error) {
	prof := activeNetstackProfile()
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "masque-h2", "masque-h3", "masque":
		if desktopModeFlag.Load() && strings.EqualFold(strings.TrimSpace(transport), "masque-h2") {
			if prof.queueDepth > 2048 {
				prof.queueDepth = 2048
			}
		} else if prof.queueDepth > 512 {
			prof.queueDepth = 512
		}
		// Bound MASQUE gVisor TCP windows on mobile while allowing higher desktop H2 throughput.
		if desktopModeFlag.Load() {
			if strings.EqualFold(strings.TrimSpace(transport), "masque-h2") {
				prof.txDefault = 524288
				prof.txMax = 4194304
				prof.rxDefault = 1048576
				prof.rxMax = 16777216
			} else {
				prof.txDefault = 262144
				prof.txMax = 1048576
				prof.rxDefault = 1048576
				prof.rxMax = 8388608
			}
		} else {
			prof.txDefault = 262144
			prof.txMax = 524288
			prof.rxDefault = 524288
			prof.rxMax = 4194304
		}
	}
	return createFastNetTUNWithProfile(localAddresses, dnsServers, mtu, prof)
}

func createFastNetTUNWithProfile(localAddresses, dnsServers []netip.Addr, mtu int, prof netstackProfile) (tun.Device, *fastNet, error) {
	if prof.queueDepth <= 0 {
		prof.queueDepth = mobileTunQueueDepth
	}
	if prof.batchSize <= 0 {
		prof.batchSize = mobileTunBatchSize
	}
	if prof.txDefault <= 0 {
		prof.txDefault = 262144
	}
	if prof.txMax < prof.txDefault {
		prof.txMax = 4194304
	}
	if prof.rxDefault <= 0 {
		prof.rxDefault = 524288
	}
	if prof.rxMax < prof.rxDefault {
		prof.rxMax = 4194304
	}

	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	}
	dev := &fastNetTun{
		ep:             channel.New(prof.queueDepth, uint32(mtu), ""),
		stack:          stack.New(opts),
		events:         make(chan tun.Event, 16),
		priorityPacket: make(chan *buffer.View, 128),
		incomingPacket: make(chan *buffer.View, prof.queueDepth),
		closeCh:        make(chan struct{}),
		dnsServers:     dnsServers,
		dnsCache:       make(map[string]tunnelDnsEntry),
		batchSize:      prof.batchSize,
	}
	dev.mtu.Store(int32(mtu))
	dev.blockIPv6.Store(prof.blockIPv6)

	// 1. Enable TCP SACK
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)

	// 2. Disable Nagle's algorithm globally across the tunnel stack (zero delay for MTProto frames)
	noDelayOpt := tcpip.TCPDelayEnabled(false)
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &noDelayOpt)

	// 3. Use NewReno (avoids gVisor cubic.go:226 division by srtt==0 producing +Inf -> math.MinInt64 negative SndCwnd)
	ccOpt := tcpip.CongestionControlOption("reno")
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)

	// 4. Disable RACK loss detection so UDP jitter/batching across WireGuard & QUIC does not trigger
	// spurious fast-retransmits that halve NewReno cwnd during single-stream uploads.
	recOpt := tcpip.TCPRecovery(0)
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &recOpt)

	// 5. Enable TCP Receive Buffer Auto-Tuning (Moderation) and high-throughput window ranges
	modOpt := tcpip.TCPModerateReceiveBufferOption(true)
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &modOpt)

	txBufOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     4096,
		Default: prof.txDefault,
		Max:     prof.txMax,
	}
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &txBufOpt)

	rxBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4096,
		Default: prof.rxDefault,
		Max:     prof.rxMax,
	}
	_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rxBufOpt)

	dev.notifyHandle = dev.ep.AddNotify(dev)
	if tcpipErr := dev.stack.CreateNIC(1, dev.ep); tcpipErr != nil {
		return nil, nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}

	for _, ip := range localAddresses {
		var protoNumber tcpip.NetworkProtocolNumber
		if ip.Is4() {
			protoNumber = ipv4.ProtocolNumber
		} else if ip.Is6() {
			protoNumber = ipv6.ProtocolNumber
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          protoNumber,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if tcpipErr := dev.stack.AddProtocolAddress(1, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			return nil, nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, tcpipErr)
		}
		if ip.Is4() {
			dev.hasV4 = true
			if !dev.localV4.IsValid() {
				dev.localV4 = ip
			}
		} else if ip.Is6() {
			dev.hasV6 = true
		}
	}
	if dev.hasV4 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if dev.hasV6 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}

	dev.events <- tun.EventUp
	return dev, (*fastNet)(dev), nil
}

func (tun *fastNetTun) Name() (string, error) {
	return "go", nil
}

func (tun *fastNetTun) File() *os.File {
	return nil
}

func (tun *fastNetTun) Events() <-chan tun.Event {
	return tun.events
}

func (tun *fastNetTun) dequeueNextBatchItem() (*buffer.View, bool) {
	select {
	case v := <-tun.priorityPacket:
		return v, true
	default:
	}
	select {
	case v := <-tun.priorityPacket:
		return v, true
	case v, ok := <-tun.incomingPacket:
		return v, ok
	default:
		return nil, false
	}
}

func (tun *fastNetTun) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	var view *buffer.View
	select {
	case v := <-tun.priorityPacket:
		view = v
	default:
		select {
		case v := <-tun.priorityPacket:
			view = v
		case v, ok := <-tun.incomingPacket:
			if !ok {
				return 0, os.ErrClosed
			}
			view = v
		case <-tun.closeCh:
			return 0, os.ErrClosed
		}
	}

	n, err := view.Read(buf[0][offset:])
	view.Release()
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	count := 1

	// Opportunistically drain queued outbound tunnel packets in a single batch,
	// strictly dequeuing UDP/ICMP priority frames ahead of bulk TCP segments.
	maxBatch := len(buf)
	for count < maxBatch {
		nextView, ok := tun.dequeueNextBatchItem()
		if !ok || nextView == nil {
			return count, nil
		}
		rn, rErr := nextView.Read(buf[count][offset:])
		nextView.Release()
		if rErr != nil {
			return count, nil
		}
		sizes[count] = rn
		count++
	}
	return count, nil
}

func (tun *fastNetTun) checkMtuProbeReply(packet []byte) bool {
	if (packet[0]>>4) == 4 && len(packet) >= 28 && packet[9] == 1 {
		ihl := int(packet[0]&0x0f) * 4
		if ihl >= 20 && len(packet) >= ihl+8 && packet[ihl] == 0 && binary.BigEndian.Uint16(packet[ihl+4:ihl+6]) == 0x5747 {
			seq := binary.BigEndian.Uint16(packet[ihl+6 : ihl+8])
			tun.mtuProbeMu.Lock()
			cb := tun.mtuProbeCb
			tun.mtuProbeMu.Unlock()
			if cb != nil {
				cb(seq, len(packet))
				return true
			}
		}
	}
	return false
}

// injectInboundView injects a pooled gVisor View directly into the userspace stack,
// taking ownership of v so caller must not release it afterwards.
func (tun *fastNetTun) injectInboundView(v *buffer.View) error {
	if v == nil {
		return nil
	}
	if tun == nil || tun.closed.Load() {
		v.Release()
		return os.ErrClosed
	}
	packet := v.AsSlice()
	if len(packet) == 0 {
		v.Release()
		return nil
	}
	if tun.checkMtuProbeReply(packet) {
		v.Release()
		return nil
	}
	ipVer := packet[0] >> 4
	if ipVer != 4 && ipVer != 6 {
		v.Release()
		return syscall.EAFNOSUPPORT
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(v)})
	if ipVer == 4 {
		tun.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	} else {
		tun.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
	}
	pkb.DecRef()
	return nil
}

func (tun *fastNetTun) Write(buf [][]byte, offset int) (int, error) {
	for _, b := range buf {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		if tun.checkMtuProbeReply(packet) {
			continue
		}
		v := buffer.NewView(len(packet))
		_, _ = v.Write(packet)
		if err := tun.injectInboundView(v); err != nil {
			return 0, err
		}
	}
	return len(buf), nil
}

func (tun *fastNetTun) WriteNotify() {
	for {
		pkt := tun.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		if isPriorityIpPacketBytes(view.AsSlice()) {
			select {
			case tun.priorityPacket <- view:
				continue
			case <-tun.closeCh:
				view.Release()
				return
			default:
				// Fall through to main incomingPacket channel rather than dropping UDP/ICMP.
			}
		}
		select {
		case tun.incomingPacket <- view:
		case <-tun.closeCh:
			view.Release()
			return
		}
	}
}

func (tun *fastNetTun) Close() error {
	tun.closeOnce.Do(func() {
		tun.closed.Store(true)
		close(tun.closeCh)
		tun.stack.RemoveNIC(1)
		tun.stack.Close()
		tun.ep.RemoveNotify(tun.notifyHandle)
		tun.ep.Close()

		tun.eventsMu.Lock()
		if tun.events != nil {
			close(tun.events)
			tun.events = nil
		}
		tun.eventsMu.Unlock()
	})
	return nil
}

func (tun *fastNetTun) MTU() (int, error) {
	return int(tun.mtu.Load()), nil
}

// SetDynamicMTU updates the live gVisor NIC and wireguard-go device MTU in-place without closing the tunnel.
func (ft *fastNetTun) SetDynamicMTU(newMtu int) bool {
	if ft == nil || ft.closed.Load() {
		return false
	}
	newMtu = clampStepDownMTU(newMtu)
	prev := int(ft.mtu.Swap(int32(newMtu)))
	if prev == newMtu {
		return false
	}
	ft.ep.SetMTU(uint32(newMtu))
	ft.eventsMu.Lock()
	if !ft.closed.Load() && ft.events != nil {
		select {
		case ft.events <- tun.EventMTUUpdate:
		default:
		}
	}
	ft.eventsMu.Unlock()
	return true
}

func rfc1071Checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (tun *fastNetTun) sendIcmpMtuProbe(dstV4 [4]byte, seq uint16, totalLen int) bool {
	if tun == nil || tun.closed.Load() || !tun.localV4.IsValid() || !tun.localV4.Is4() || totalLen < 28 || totalLen > 1500 {
		return false
	}
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], seq)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF=1
	pkt[8] = 64
	pkt[9] = 1
	src4 := tun.localV4.As4()
	copy(pkt[12:16], src4[:])
	copy(pkt[16:20], dstV4[:])
	binary.BigEndian.PutUint16(pkt[10:12], rfc1071Checksum(pkt[:20]))

	pkt[20] = 8
	pkt[21] = 0
	binary.BigEndian.PutUint16(pkt[24:26], 0x5747)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	for i := 28; i < totalLen; i++ {
		pkt[i] = byte('A' + ((i - 28) % 26))
	}
	binary.BigEndian.PutUint16(pkt[22:24], rfc1071Checksum(pkt[20:]))

	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	view := pkb.ToView()
	pkb.DecRef()

	select {
	case tun.incomingPacket <- view:
		return true
	case <-tun.closeCh:
		view.Release()
		return false
	default:
		view.Release()
		return false
	}
}

func (tun *fastNetTun) BatchSize() int {
	if tun.batchSize > 0 {
		return tun.batchSize
	}
	return mobileTunBatchSize
}

func convertToFullAddrFast(endpoint netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	var protoNumber tcpip.NetworkProtocolNumber
	if endpoint.Addr().Is4() {
		protoNumber = ipv4.ProtocolNumber
	} else {
		protoNumber = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFromSlice(endpoint.Addr().AsSlice()),
		Port: endpoint.Port(),
	}, protoNumber
}

const (
	innerTcpKeepaliveIdle     = 60 * time.Second
	innerTcpKeepaliveInterval = 15 * time.Second
)

func (fnet *fastNet) DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (*gonet.TCPConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fa, pn := convertToFullAddrFast(addr)
	var wq waiter.Queue
	ep, tcpErr := fnet.stack.NewEndpoint(tcp.ProtocolNumber, pn, &wq)
	if tcpErr != nil {
		return nil, errors.New(tcpErr.String())
	}
	ep.SocketOptions().SetKeepAlive(true)
	keepIdle := tcpip.KeepaliveIdleOption(innerTcpKeepaliveIdle)
	_ = ep.SetSockOpt(&keepIdle)
	keepIntvl := tcpip.KeepaliveIntervalOption(innerTcpKeepaliveInterval)
	_ = ep.SetSockOpt(&keepIntvl)
	_ = ep.SetSockOptInt(tcpip.KeepaliveCountOption, 3)

	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)

	select {
	case <-ctx.Done():
		ep.Close()
		return nil, ctx.Err()
	default:
	}

	tcpErr = ep.Connect(fa)
	if _, ok := tcpErr.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-notifyCh:
		}
		tcpErr = ep.LastError()
	}
	if tcpErr != nil {
		ep.Close()
		return nil, &net.OpError{
			Op:   "connect",
			Net:  "tcp",
			Addr: &net.TCPAddr{IP: net.IP(addr.Addr().AsSlice()), Port: int(addr.Port())},
			Err:  errors.New(tcpErr.String()),
		}
	}
	return gonet.NewTCPConn(&wq, ep), nil
}

func (fnet *fastNet) ListenTCPAddrPort(addr netip.AddrPort) (*gonet.TCPListener, error) {
	fa, pn := convertToFullAddrFast(addr)
	return gonet.ListenTCP(fnet.stack, fa, pn)
}

func (fnet *fastNet) ListenTCP(addr *net.TCPAddr) (*gonet.TCPListener, error) {
	if addr == nil {
		return fnet.ListenTCPAddrPort(netip.AddrPort{})
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	return fnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(addr.Port)))
}

func (fnet *fastNet) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	var lfa, rfa *tcpip.FullAddress
	var pn tcpip.NetworkProtocolNumber
	if laddr.IsValid() || laddr.Port() > 0 {
		var addr tcpip.FullAddress
		addr, pn = convertToFullAddrFast(laddr)
		lfa = &addr
	}
	if raddr.IsValid() || raddr.Port() > 0 {
		var addr tcpip.FullAddress
		addr, pn = convertToFullAddrFast(raddr)
		rfa = &addr
	}
	return gonet.DialUDP(fnet.stack, lfa, rfa, pn)
}

func (fnet *fastNet) DialUDP(laddr, raddr *net.UDPAddr) (*gonet.UDPConn, error) {
	var la, ra netip.AddrPort
	if laddr != nil {
		ip, _ := netip.AddrFromSlice(laddr.IP)
		la = netip.AddrPortFrom(ip, uint16(laddr.Port))
	}
	if raddr != nil {
		ip, _ := netip.AddrFromSlice(raddr.IP)
		ra = netip.AddrPortFrom(ip, uint16(raddr.Port))
	}
	return fnet.DialUDPAddrPort(la, ra)
}

func (fnet *fastNet) ListenUDP(laddr *net.UDPAddr) (*gonet.UDPConn, error) {
	return fnet.DialUDP(laddr, nil)
}

func (fnet *fastNet) SupportsIPv6() bool {
	return fnet != nil && fnet.hasV6 && !fnet.blockIPv6.Load()
}

func (fnet *fastNet) OpenFullConePacketConn(isV6 bool) (net.PacketConn, error) {
	return fnet.DialUDPUnconnected(isV6)
}

func (fnet *fastNet) DialUDPUnconnected(isV6 bool) (net.PacketConn, error) {
	if isV6 {
		if !fnet.SupportsIPv6() {
			return nil, &net.OpError{Op: "listen", Err: errors.New("IPv6 unavailable or blocked")}
		}
		return gonet.DialUDP(fnet.stack, nil, nil, ipv6.ProtocolNumber)
	}
	if !fnet.hasV4 {
		return nil, &net.OpError{Op: "listen", Err: errors.New("IPv4 unavailable")}
	}
	return gonet.DialUDP(fnet.stack, nil, nil, ipv4.ProtocolNumber)
}

func (fnet *fastNet) ResolveUDPTarget(ctx context.Context, host string, acceptV6 bool) ([]netip.Addr, error) {
	if directIP, pErr := netip.ParseAddr(host); pErr == nil {
		unmapped := directIP.Unmap()
		if unmapped.Is6() && !acceptV6 {
			return nil, &net.OpError{Op: "resolve", Err: errors.New("IPv6 blocked by tunnel policy")}
		}
		if unmapped.Is4() && !fnet.hasV4 {
			return nil, &net.OpError{Op: "resolve", Err: errors.New("IPv4 unavailable")}
		}
		return []netip.Addr{unmapped}, nil
	}
	ips, err := fnet.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		unmapped := ip.Unmap()
		if (unmapped.Is4() && fnet.hasV4) || (unmapped.Is6() && acceptV6) {
			out = append(out, unmapped)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no reachable address for target")
	}
	return out, nil
}

var fastProtoSplitter = regexp.MustCompile(`^(tcp|udp)(4|6)?$`)

type dnsQueryResult struct {
	addrs []netip.Addr
	ttl   time.Duration
}

func (fnet *fastNet) queryTunnelDnsSingle(ctx context.Context, srv netip.Addr, dn dnsmessage.Name, qType dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
	uConn, dErr := fnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(srv, 53))
	if dErr != nil {
		return nil, 0, dErr
	}
	defer uConn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = uConn.SetDeadline(dl)
	} else {
		_ = uConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	}

	txID := cryptoRandDnsTxID()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               txID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  dn,
				Type:  qType,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	packed, pErr := msg.Pack()
	if pErr != nil {
		return nil, 0, pErr
	}
	if _, wErr := uConn.Write(packed); wErr != nil {
		return nil, 0, wErr
	}

	respBufPtr := dnsReplyBufPool.Get().(*[]byte)
	respBuf := *respBufPtr
	defer dnsReplyBufPool.Put(respBufPtr)
	rn, rErr := uConn.Read(respBuf)
	if rErr != nil || rn <= 0 {
		if rErr == nil {
			rErr = errors.New("empty DNS reply")
		}
		return nil, 0, rErr
	}

	var parser dnsmessage.Parser
	hdr, hErr := parser.Start(respBuf[:rn])
	if hErr != nil || hdr.ID != txID {
		return nil, 0, errors.New("invalid DNS header")
	}
	_ = parser.SkipAllQuestions()

	var out []netip.Addr
	var minTTL uint32 = 60
	ttlSet := false
	for {
		ah, aErr := parser.AnswerHeader()
		if aErr != nil {
			break
		}
		if ah.Type == dnsmessage.TypeA && qType == dnsmessage.TypeA {
			ar, errA := parser.AResource()
			if errA == nil {
				out = append(out, netip.AddrFrom4(ar.A))
				if !ttlSet || ah.TTL < minTTL {
					minTTL = ah.TTL
					ttlSet = true
				}
			}
		} else if ah.Type == dnsmessage.TypeAAAA && qType == dnsmessage.TypeAAAA {
			aaaa, errAAAA := parser.AAAAResource()
			if errAAAA == nil {
				out = append(out, netip.AddrFrom16(aaaa.AAAA))
				if !ttlSet || ah.TTL < minTTL {
					minTTL = ah.TTL
					ttlSet = true
				}
			}
		} else {
			_ = parser.SkipAnswer()
		}
	}
	if len(out) == 0 {
		return nil, 0, errors.New("no matching DNS records")
	}
	ttl := time.Duration(minTTL) * time.Second
	if ttl < minTunnelDnsCacheTTL {
		ttl = minTunnelDnsCacheTTL
	} else if ttl > maxTunnelDnsCacheTTL {
		ttl = maxTunnelDnsCacheTTL
	}
	return out, ttl, nil
}

func (fnet *fastNet) queryServersParallel(ctx context.Context, servers []netip.Addr, dn dnsmessage.Name, qType dnsmessage.Type) (dnsQueryResult, bool) {
	qCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	resCh := make(chan dnsQueryResult, len(servers)+1)
	doneCh := make(chan struct{})
	var wg sync.WaitGroup
	launchQuery := func(srv netip.Addr) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, ttl, err := fnet.queryTunnelDnsSingle(qCtx, srv, dn, qType)
			if err == nil && len(addrs) > 0 {
				select {
				case resCh <- dnsQueryResult{addrs: addrs, ttl: ttl}:
				default:
				}
			}
		}()
	}
	for _, srv := range servers {
		launchQuery(srv)
	}
	if len(servers) > 0 {
		hedgeTimer := time.NewTimer(450 * time.Millisecond)
		defer hedgeTimer.Stop()
		select {
		case winner := <-resCh:
			return winner, true
		case <-qCtx.Done():
			return dnsQueryResult{}, false
		case <-hedgeTimer.C:
			launchQuery(servers[0])
		}
	}
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case winner := <-resCh:
		return winner, true
	case <-doneCh:
		select {
		case winner := <-resCh:
			return winner, true
		default:
			return dnsQueryResult{}, false
		}
	case <-qCtx.Done():
		return dnsQueryResult{}, false
	}
}

func (fnet *fastNet) LookupContextHost(ctx context.Context, host string) ([]netip.Addr, error) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || strings.EqualFold(trimmed, "localhost") {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		unmapped := ip.Unmap()
		if unmapped.Is6() && fnet.blockIPv6.Load() {
			return nil, errors.New("IPv6 blocked by tunnel policy")
		}
		return []netip.Addr{unmapped}, nil
	}

	allowV6 := !fnet.blockIPv6.Load() && fnet.hasV6
	cacheKey := strings.ToLower(trimmed)
	if allowV6 {
		cacheKey += "|v6"
	} else {
		cacheKey += "|v4"
	}

	nowNano := monoNano()
	fnet.dnsMu.Lock()
	if ent, ok := fnet.dnsCache[cacheKey]; ok && nowNano < ent.expiresNano && len(ent.addrs) > 0 {
		copied := make([]netip.Addr, len(ent.addrs))
		copy(copied, ent.addrs)
		fnet.dnsMu.Unlock()
		return copied, nil
	}
	fnet.dnsMu.Unlock()

	// Resolve domain inside the tunnel via configured tunnel DNS servers in parallel
	clean := strings.TrimSuffix(trimmed, ".")
	if !strings.HasSuffix(clean, ".") {
		clean += "."
	}
	dn, err := dnsmessage.NewName(clean)
	if err != nil {
		return nil, err
	}
	servers := fnet.dnsServers
	if len(servers) == 0 {
		servers = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	var usable []netip.Addr
	for _, s := range servers {
		if s.Is6() && fnet.blockIPv6.Load() {
			continue
		}
		usable = append(usable, s)
	}
	if len(usable) == 0 {
		usable = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}

	if resA, ok := fnet.queryServersParallel(ctx, usable, dn, dnsmessage.TypeA); ok {
		expNano := monoNano() + resA.ttl.Nanoseconds()
		fnet.dnsMu.Lock()
		putTunnelDnsCacheLocked(fnet.dnsCache, cacheKey, resA.addrs, expNano, monoNano())
		fnet.dnsMu.Unlock()
		return resA.addrs, nil
	}

	if allowV6 {
		if resAAAA, ok := fnet.queryServersParallel(ctx, usable, dn, dnsmessage.TypeAAAA); ok {
			expNano := monoNano() + resAAAA.ttl.Nanoseconds()
			fnet.dnsMu.Lock()
			putTunnelDnsCacheLocked(fnet.dnsCache, cacheKey, resAAAA.addrs, expNano, monoNano())
			fnet.dnsMu.Unlock()
			return resAAAA.addrs, nil
		}
	}

	return nil, errors.New("tunnel DNS lookup failed")
}

func putTunnelDnsCacheLocked(cache map[string]tunnelDnsEntry, key string, addrs []netip.Addr, expiresNano, nowNano int64) {
	if cache == nil {
		return
	}
	if _, exists := cache[key]; !exists && len(cache) >= maxTunnelDnsCacheEntries {
		for k, ent := range cache {
			if nowNano >= ent.expiresNano {
				delete(cache, k)
			}
		}
		for len(cache) >= maxTunnelDnsCacheEntries {
			var oldestKey string
			var oldestExp int64
			for k, ent := range cache {
				if oldestKey == "" || ent.expiresNano < oldestExp {
					oldestKey = k
					oldestExp = ent.expiresNano
				}
			}
			if oldestKey == "" {
				break
			}
			delete(cache, oldestKey)
		}
	}
	cache[key] = tunnelDnsEntry{
		addrs:       append([]netip.Addr(nil), addrs...),
		expiresNano: expiresNano,
	}
}

func (fnet *fastNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	matches := fastProtoSplitter.FindStringSubmatch(network)
	if matches == nil {
		return nil, &net.OpError{Op: "dial", Err: net.UnknownNetworkError(network)}
	}
	var acceptV4, acceptV6 bool
	if len(matches[2]) == 0 {
		acceptV4 = true
		acceptV6 = !fnet.blockIPv6.Load()
	} else {
		acceptV4 = matches[2][0] == '4'
		acceptV6 = !acceptV4 && !fnet.blockIPv6.Load()
	}
	if !acceptV4 && !acceptV6 {
		return nil, &net.OpError{Op: "dial", Err: errors.New("IPv6 blocked by tunnel policy")}
	}

	host, sport, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Err: err}
	}
	port, err := strconv.Atoi(sport)
	if err != nil || port < 0 || port > 65535 {
		return nil, &net.OpError{Op: "dial", Err: errors.New("invalid port")}
	}

	// Fast path for direct IP literals (99.9% of Telegram MTProto and VoIP traffic): zero DNS lookup overhead!
	if directIP, pErr := netip.ParseAddr(host); pErr == nil {
		unmapped := directIP.Unmap()
		if unmapped.Is6() && !acceptV6 {
			return nil, &net.OpError{Op: "dial", Err: errors.New("IPv6 blocked by tunnel policy")}
		}
		if unmapped.Is4() && !acceptV4 {
			return nil, &net.OpError{Op: "dial", Err: errors.New("IPv4 disallowed by network selector")}
		}
		target := netip.AddrPortFrom(unmapped, uint16(port))
		switch matches[1] {
		case "tcp":
			c, dErr := fnet.DialContextTCPAddrPort(ctx, target)
			if dErr != nil {
				return nil, dErr
			}
			if c == nil {
				return nil, errors.New("dial failed: nil tcp conn")
			}
			return c, nil
		case "udp":
			c, dErr := fnet.DialUDPAddrPort(netip.AddrPort{}, target)
			if dErr != nil {
				return nil, dErr
			}
			if c == nil {
				return nil, errors.New("dial failed: nil udp conn")
			}
			return c, nil
		}
	}

	ips, err := fnet.LookupContextHost(ctx, host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("no suitable address found")
		}
		return nil, &net.OpError{Op: "dial", Err: err}
	}

	var firstErr error
	for _, ip := range ips {
		unmapped := ip.Unmap()
		if (unmapped.Is4() && !acceptV4) || (unmapped.Is6() && !acceptV6) {
			continue
		}
		target := netip.AddrPortFrom(unmapped, uint16(port))
		var c net.Conn
		switch matches[1] {
		case "tcp":
			tc, dErr := fnet.DialContextTCPAddrPort(ctx, target)
			err = dErr
			if err == nil && tc != nil {
				c = tc
			}
		case "udp":
			uc, dErr := fnet.DialUDPAddrPort(netip.AddrPort{}, target)
			err = dErr
			if err == nil && uc != nil {
				c = uc
			}
		}
		if err == nil && c != nil {
			return c, nil
		}
		if err == nil {
			err = errors.New("dial failed: nil conn")
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("no reachable address")
	}
	return nil, firstErr
}

func (fnet *fastNet) Dial(network, address string) (net.Conn, error) {
	return fnet.DialContext(context.Background(), network, address)
}
