//go:build windows

package wgbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestVoipTunWindowsMibStructInitialization(t *testing.T) {
	// Verify Windows iphlpapi Initialize* accepts our exact Go ABI struct sizes without error/panic.
	var addrRow winMibUnicastIPAddressRow
	procInitUnicastIpAddrEntry.Call(uintptr(unsafe.Pointer(&addrRow)))
	if unsafe.Sizeof(addrRow) == 0 {
		t.Fatal("unexpected zero size for winMibUnicastIPAddressRow")
	}

	var fwdRow winMibIPForwardRow2
	procInitIpForwardEntry.Call(uintptr(unsafe.Pointer(&fwdRow)))
	if fwdRow.ValidLifetime == 0 && fwdRow.Metric == 0 {
		// ValidLifetime defaults to 0xffffffff after InitializeIpForwardEntry
		t.Fatalf("InitializeIpForwardEntry did not populate defaults: %+v", fwdRow)
	}
}

func TestVoipTunIPv4UDPBuildParseAndChecksums(t *testing.T) {
	srcIP := [4]byte{91, 108, 9, 23}
	dstIP := [4]byte{10, 254, 254, 2}
	payload := []byte{0x00, 0x01, 0x00, 0x14, 0x21, 0x12, 0xa4, 0x42, 0x11, 0x22, 0x33} // odd length tests trailing byte

	buf := make([]byte, 28+len(payload))
	n, err := buildIPv4UDPPacket(buf, srcIP, dstIP, 1400, 54321, payload, 42)
	if err != nil {
		t.Fatalf("buildIPv4UDPPacket: %v", err)
	}
	if n != len(buf) {
		t.Fatalf("expected length %d, got %d", len(buf), n)
	}

	// RFC 1071 verification: checksum over entire valid IPv4 header must equal 0.
	if got := internetChecksum(0, buf[:20]); got != 0 {
		t.Fatalf("invalid IPv4 header checksum residual: 0x%04x", got)
	}

	// RFC 768 verification: checksum over pseudo-header + UDP header/payload must equal 0.
	var pseudo uint32
	pseudo += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	pseudo += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	pseudo += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	pseudo += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	pseudo += uint32(17)
	pseudo += uint32(uint16(8 + len(payload)))
	if got := internetChecksum(pseudo, buf[20:n]); got != 0 {
		t.Fatalf("invalid UDP checksum residual: 0x%04x", got)
	}

	gotSrc, gotDst, gotSP, gotDP, gotPayload, ok := parseIPv4UDP(buf[:n])
	if !ok {
		t.Fatal("parseIPv4UDP failed on valid packet")
	}
	if gotSrc != srcIP || gotDst != dstIP || gotSP != 1400 || gotDP != 54321 || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("parsed mismatch: src=%v dst=%v sp=%d dp=%d payload=%x", gotSrc, gotDst, gotSP, gotDP, gotPayload)
	}

	// Non-UDP packet (TCP protocol=6) must be ignored.
	tcpPkt := append([]byte(nil), buf[:n]...)
	tcpPkt[9] = 6
	if _, _, _, _, _, ok := parseIPv4UDP(tcpPkt); ok {
		t.Fatal("expected parseIPv4UDP to reject protocol=6 TCP packet")
	}

	// Fragmented packet (MF flag) must be ignored.
	fragPkt := append([]byte(nil), buf[:n]...)
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x2000)
	if _, _, _, _, _, ok := parseIPv4UDP(fragPkt); ok {
		t.Fatal("expected parseIPv4UDP to reject fragmented IPv4 packet")
	}
}

func TestFilterTelegramCidrsExcludesActiveEndpointLoop(t *testing.T) {
	all := filterTelegramCidrsForEndpoint(netip.MustParseAddr("162.159.193.1"))
	if len(all) != len(telegramVoipCIDRStrings) {
		t.Fatalf("expected all %d CIDRs for non-Telegram WG endpoint, got %d", len(telegramVoipCIDRStrings), len(all))
	}

	// Endpoint inside 91.108.8.0/21 must omit that CIDR so WireGuard outer UDP never loops.
	loopSafe := filterTelegramCidrsForEndpoint(parseEndpointIPAddr("91.108.9.72:51820"))
	if len(loopSafe) != len(telegramVoipCIDRStrings)-1 {
		t.Fatalf("expected %d CIDRs after excluding overlapping range, got %d", len(telegramVoipCIDRStrings)-1, len(loopSafe))
	}
	for _, p := range loopSafe {
		if p.Contains(netip.MustParseAddr("91.108.9.72")) {
			t.Fatalf("prefix %s unexpectedly contains WireGuard endpoint 91.108.9.72", p)
		}
	}
}

type redirectDialer struct {
	targetAddr string
}

func (d redirectDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var netd net.Dialer
	return netd.DialContext(ctx, network, d.targetAddr)
}

func TestVoipTunTcpForwarderLoopback(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcp4 failed: %v", err)
	}
	defer echoLn.Close()
	echoAddr := echoLn.Addr().String()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create a client gVisor stack acting as the Windows OS TCP/IP stack attached to Wintun.
	cliOpts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	}
	cliStack := stack.New(cliOpts)
	defer cliStack.Close()
	cliSack := tcpip.TCPSACKEnabled(true)
	_ = cliStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cliSack)
	cliModRx := tcpip.TCPModerateReceiveBufferOption(true)
	_ = cliStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cliModRx)
	cliRxBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 524288, Max: 4194304}
	_ = cliStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cliRxBuf)
	cliEp := channel.New(2048, voipTunMTU, "")
	if tcpipErr := cliStack.CreateNIC(1, cliEp); tcpipErr != nil {
		t.Fatalf("cliStack CreateNIC: %v", tcpipErr)
	}
	_ = cliStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(voipTunLocalIPv4).WithPrefix(),
	}, stack.AddressProperties{})
	cliStack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})

	sess := &winVoipTunSession{
		dialer:  redirectDialer{targetAddr: echoAddr},
		ctx:     ctx,
		cancel:  cancel,
		writeCh: make(chan voipTunWriteItem, 4096),
		statEnt: trackClientConnStart(voipTunClientLabel),
		nat:     make(map[voipTunNatKey]*voipTunNatEntry),
	}
	defer trackClientConnEnd(sess.statEnt)
	sess.initTcpForwarder(voipTunMTU)
	if sess.tcpEp == nil {
		t.Fatal("initTcpForwarder failed to initialize gVisor TCP endpoint")
	}
	defer func() {
		sess.closed.Store(true)
		sess.tcpStack.Close()
		sess.tcpEp.Close()
	}()

	// Pump IPv4 packets between cliEp (simulated OS) <-> sess.tcpEp (VoIP TUN forwarder).
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case item := <-sess.writeCh:
				if item.bufPtr == nil {
					continue
				}
				raw := append([]byte(nil), (*item.bufPtr)[:item.n]...)
				voipTunPktPool.Put(item.bufPtr)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
				cliEp.InjectInbound(header.IPv4ProtocolNumber, pkt)
				pkt.DecRef()
			}
		}
	}()
	go func() {
		for {
			pkt := cliEp.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			raw := append([]byte(nil), view.AsSlice()...)
			view.Release()
			inPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
			sess.tcpEp.InjectInbound(header.IPv4ProtocolNumber, inPkt)
			inPkt.DecRef()
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 4*time.Second)
	defer dialCancel()
	fa := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{149, 154, 167, 51}),
		Port: uint16(echoPort),
	}
	conn, err := gonet.DialContextTCP(dialCtx, cliStack, fa, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialContextTCP over VoipTun forwarder failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	msg := []byte("tgcalls-tcp-reflector-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("io.ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("unexpected TCP payload: got %q want %q", got, msg)
	}

	// Verify sustained 256KB bidirectional upload stream over 10.254.254.2 <-> 10.254.254.1/30 gateway.
	large := bytes.Repeat([]byte("WGP256K!"), 32768)
	writeErrCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(large)
		writeErrCh <- wErr
	}()
	gotLarge := make([]byte, len(large))
	if nRead, err := io.ReadFull(conn, gotLarge); err != nil {
		t.Fatalf("sustained 256KB io.ReadFull failed (read %d/%d): %v", nRead, len(gotLarge), err)
	}
	if wErr := <-writeErrCh; wErr != nil {
		t.Fatalf("sustained 256KB conn.Write failed: %v", wErr)
	}
	if !bytes.Equal(gotLarge, large) {
		t.Fatal("sustained 256KB payload mismatch")
	}
}

func TestIsAllowedTelegramVoipDstBlocksWindowsLanNoise(t *testing.T) {
	if isAllowedTelegramVoipDst([4]byte{10, 254, 254, 3}, 137, 137) {
		t.Fatalf("must reject NetBIOS broadcast on 10.254.254.3:137")
	}
	if isAllowedTelegramVoipDst([4]byte{149, 154, 167, 50}, 137, 443) {
		t.Fatalf("must reject NetBIOS srcPort 137 even on Telegram IP")
	}
	if isAllowedTelegramVoipDst([4]byte{8, 8, 8, 8}, 50000, 53) {
		t.Fatalf("must reject non-Telegram IP on WireGuardPlusCalls")
	}
	if !isAllowedTelegramVoipDst([4]byte{149, 154, 167, 50}, 50123, 599) {
		t.Fatalf("expected official Telegram DC/VoIP IP+port to be allowed")
	}
}

func TestVoipTunIPv6UDPBuildParseAndFilter(t *testing.T) {
	srcAddr := netip.MustParseAddr("2001:b28:f23d:f001::a").As16()
	dstAddr := netip.MustParseAddr("fd10:254:254::2").As16()
	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03}

	buf := make([]byte, 48+len(payload))
	n, err := buildIPv6UDPPacket(buf, srcAddr, dstAddr, 1400, 54321, payload)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket failed: %v", err)
	}
	if n != len(buf) {
		t.Fatalf("expected length %d, got %d", len(buf), n)
	}

	gotSrc, gotDst, gotSP, gotDP, gotPayload, ok := parseIPv6UDP(buf[:n])
	if !ok {
		t.Fatal("parseIPv6UDP failed on valid IPv6 UDP packet")
	}
	if gotSrc != srcAddr || gotDst != dstAddr || gotSP != 1400 || gotDP != 54321 || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("IPv6 parse mismatch: sp=%d dp=%d payload=%x", gotSP, gotDP, gotPayload)
	}

	// Non-UDP Next Header (TCP=6) must be ignored.
	tcpPkt := append([]byte(nil), buf[:n]...)
	tcpPkt[6] = 6
	if _, _, _, _, _, ok := parseIPv6UDP(tcpPkt); ok {
		t.Fatal("expected parseIPv6UDP to reject NextHeader=6 TCP packet")
	}

	if !isAllowedTelegramVoipDstV6(srcAddr, 50123, 599) {
		t.Fatal("expected official Telegram IPv6 DC/VoIP prefix to be allowed")
	}
	if isAllowedTelegramVoipDstV6(netip.MustParseAddr("2606:4700:4700::1111").As16(), 50123, 53) {
		t.Fatal("must reject non-Telegram IPv6 destination on WireGuardPlusCalls")
	}
	if isAllowedTelegramVoipDstV6(srcAddr, 5353, 5353) {
		t.Fatal("must reject Windows mDNS noise port 5353 on IPv6")
	}
}

func TestVoipTunTcpForwarderDisablesRackRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess := &winVoipTunSession{
		ctx:     ctx,
		cancel:  cancel,
		writeCh: make(chan voipTunWriteItem, voipTunWriteChanCap),
		statEnt: trackClientConnStart(voipTunClientLabel),
		nat:     make(map[voipTunNatKey]*voipTunNatEntry),
	}
	defer trackClientConnEnd(sess.statEnt)
	sess.initTcpForwarder(voipTunMTU)
	if sess.tcpStack == nil {
		t.Fatal("initTcpForwarder did not initialize tcpStack")
	}
	defer func() {
		sess.closed.Store(true)
		sess.tcpStack.Close()
		if sess.tcpEp != nil {
			sess.tcpEp.Close()
		}
	}()

	var rec tcpip.TCPRecovery
	if err := sess.tcpStack.TransportProtocolOption(tcp.ProtocolNumber, &rec); err != nil {
		t.Fatalf("failed reading TCPRecovery option: %v", err)
	}
	if rec != 0 {
		t.Fatalf("expected TCPRecovery=0 (RACK disabled per UU-A4), got %v", rec)
	}
	var cc tcpip.CongestionControlOption
	if err := sess.tcpStack.TransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		t.Fatalf("failed reading CongestionControlOption: %v", err)
	}
	if string(cc) != "reno" {
		t.Fatalf("expected Sacred Invariant #7 CongestionControlOption=reno, got %q", cc)
	}
}

func TestCleanupLingeringVoipTunInterface(t *testing.T) {
	// Absent interface: zero flushes, zero service starts, zero sleeps.
	var flushes, starts, sleeps int
	ok := cleanupLingeringVoipTunInterface(
		"WireGuardPlusCalls",
		func(uint64) { flushes++ },
		func(string) (uint64, bool) { return 0, false },
		func() { starts++ },
		func(time.Duration) { sleeps++ },
	)
	if ok || flushes != 0 || starts != 0 || sleeps != 0 {
		t.Fatalf("absent interface should be no-op: ok=%v flushes=%d starts=%d sleeps=%d", ok, flushes, starts, sleeps)
	}

	// Lingering interface cleared after NetSetupSvc demand-start.
	flushes, starts, sleeps = 0, 0, 0
	var calls int
	ok = cleanupLingeringVoipTunInterface(
		"WireGuardPlusCalls",
		func(uint64) { flushes++ },
		func(string) (uint64, bool) {
			calls++
			// Initial + 5 pre-start polls + 1 post-start poll = still lingering; disappears on call 8.
			if calls <= 7 {
				return 42, true
			}
			return 0, false
		},
		func() { starts++ },
		func(time.Duration) { sleeps++ },
	)
	if !ok {
		t.Fatal("expected cleanupLingeringVoipTunInterface to report cleared=true")
	}
	if starts != 1 {
		t.Fatalf("expected NetSetupSvc startFn called exactly once, got %d", starts)
	}
	if flushes != 7 {
		t.Fatalf("expected flush called while lingering (7), got %d", flushes)
	}
	if sleeps != 7 {
		t.Fatalf("expected 5 pre-start + 2 post-start sleeps (7), got %d", sleeps)
	}

	// Persistent lingering row exhausts 5+8 polls and returns false without looping forever.
	flushes, starts, sleeps = 0, 0, 0
	ok = cleanupLingeringVoipTunInterface(
		"WireGuardPlusCalls",
		func(uint64) { flushes++ },
		func(string) (uint64, bool) { return 99, true },
		func() { starts++ },
		func(time.Duration) { sleeps++ },
	)
	if ok || starts != 1 || sleeps != 13 || flushes != 14 {
		t.Fatalf("persistent lingering mismatch: ok=%v starts=%d sleeps=%d flushes=%d", ok, starts, sleeps, flushes)
	}
}

type fakeSinglePktTun struct {
	pkt  []byte
	sent atomic.Bool
}

func (f *fakeSinglePktTun) File() *os.File              { return nil }
func (f *fakeSinglePktTun) MTU() (int, error)           { return voipTunMTU, nil }
func (f *fakeSinglePktTun) Name() (string, error)       { return voipTunAdapterName, nil }
func (f *fakeSinglePktTun) Events() <-chan tun.Event    { return nil }
func (f *fakeSinglePktTun) BatchSize() int              { return 1 }
func (f *fakeSinglePktTun) Close() error                { return nil }
func (f *fakeSinglePktTun) Write([][]byte, int) (int, error) { return 0, nil }
func (f *fakeSinglePktTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if f.sent.CompareAndSwap(false, true) {
		n := copy(bufs[0][offset:], f.pkt)
		sizes[0] = n
		return 1, nil
	}
	return 0, io.EOF
}

type failingPacketConn struct {
	writes atomic.Int32
	closed atomic.Bool
}

func (c *failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (c *failingPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	c.writes.Add(1)
	return 0, errors.New("stale nat socket")
}
func (c *failingPacketConn) Close() error                       { c.closed.Store(true); return nil }
func (c *failingPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv6loopback} }
func (c *failingPacketConn) SetDeadline(time.Time) error        { return nil }
func (c *failingPacketConn) SetReadDeadline(time.Time) error    { return nil }
func (c *failingPacketConn) SetWriteDeadline(time.Time) error   { return nil }

func TestVoipTunIPv6StaleNatWriteRetry(t *testing.T) {
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	defer st.Close()
	ep := channel.New(64, voipTunMTU, "")
	if tcpipErr := st.CreateNIC(1, ep); tcpipErr != nil {
		t.Fatalf("CreateNIC: %v", tcpipErr)
	}
	localV6 := netip.MustParseAddr("fd00:254:254::2").As16()
	_ = st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom16(localV6),
			PrefixLen: 64,
		},
	}, stack.AddressProperties{})
	st.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})

	fnet := &fastNet{
		ep:    ep,
		stack: st,
		hasV6: true,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mu.Lock()
	prevRunning, prevTnet, prevCtx := running, activeTnet, activeCtx
	running = true
	activeTnet = fnet
	activeCtx = ctx
	mu.Unlock()
	defer func() {
		mu.Lock()
		running, activeTnet, activeCtx = prevRunning, prevTnet, prevCtx
		mu.Unlock()
	}()

	srcV6 := localV6
	dstV6 := netip.MustParseAddr("2001:b28:f23d:f001::a").As16()
	payload := []byte("ipv6-retry-probe")
	pkt := make([]byte, 48+len(payload))
	n, err := buildIPv6UDPPacket(pkt, srcV6, dstV6, 51234, 1400, payload)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket: %v", err)
	}

	staleConn := &failingPacketConn{}
	key := voipTunNatKey{clientIP: srcV6, srcPort: 51234, isV6: true}
	staleEntry := &voipTunNatEntry{
		clientIP:   srcV6,
		clientPort: 51234,
		isV6:       true,
		pConn:      staleConn,
		dialer:     fnet,
	}
	staleEntry.counted.Store(true)
	activeUdpAssocs.Add(1)

	sess := &winVoipTunSession{
		tunDev:  &fakeSinglePktTun{pkt: pkt[:n]},
		dialer:  fnet,
		ctx:     ctx,
		cancel:  cancel,
		writeCh: make(chan voipTunWriteItem, 16),
		statEnt: trackClientConnStart(voipTunClientLabel),
		nat:     map[voipTunNatKey]*voipTunNatEntry{key: staleEntry},
	}
	defer func() {
		sess.closed.Store(true)
		sess.natMu.Lock()
		for k, e := range sess.nat {
			e.close()
			delete(sess.nat, k)
		}
		sess.natMu.Unlock()
		sess.drainAndCloseWriteCh()
		trackClientConnEnd(sess.statEnt)
	}()

	txBefore := udpPacketsTx.Load()
	errBefore := udpSendErrors.Load()

	sess.runReadLoop()

	if staleConn.writes.Load() != 1 || !staleConn.closed.Load() {
		t.Fatalf("expected stale IPv6 NAT conn written once and closed, writes=%d closed=%v",
			staleConn.writes.Load(), staleConn.closed.Load())
	}
	if udpPacketsTx.Load() <= txBefore {
		t.Fatalf("expected fresh IPv6 NAT retry to succeed and increment udpPacketsTx (before=%d after=%d errBefore=%d errAfter=%d)",
			txBefore, udpPacketsTx.Load(), errBefore, udpSendErrors.Load())
	}
	sess.natMu.RLock()
	cur := sess.nat[key]
	sess.natMu.RUnlock()
	if cur == nil || cur == staleEntry {
		t.Fatalf("expected stale IPv6 NAT entry replaced by fresh entry")
	}
}
