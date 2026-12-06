package wgbridge

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCancelAndStopTunnelAbortsInFlightStartTunnelAdvancedEpoch(t *testing.T) {
	StopTunnel()
	defer func() {
		testStartPreRaceHook = nil
		StopTunnel()
		cancelledThroughEpoch.Store(0)
		nextInternalEpoch.Store(0)
	}()

	entered := make(chan struct{}, 1)
	testStartPreRaceHook = func(ctx context.Context, epoch int64) error {
		entered <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}

	const testEpoch int64 = 5001
	type startRes struct {
		port int
		err  error
	}
	done := make(chan startRes, 1)
	go func() {
		p, err := StartTunnelAdvancedWithEpoch(
			testEpoch,
			"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
			"",
			"10.0.0.2/32",
			"1.1.1.1",
			"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
			"127.0.0.1:51820",
			25,
			1280,
			"",
			false,
		)
		done <- startRes{p, err}
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("StartTunnelAdvancedWithEpoch did not reach pre-race hook")
	}

	t0 := time.Now()
	CancelAndStopTunnel(testEpoch)
	if dur := time.Since(t0); dur > 500*time.Millisecond {
		t.Fatalf("CancelAndStopTunnel took too long (%v) on blocked startup", dur)
	}

	res := <-done
	if res.port != 0 || !errors.Is(res.err, context.Canceled) && !errors.Is(res.err, errTunnelCancelled) {
		t.Fatalf("expected cancelled startup result, got port=%d err=%v", res.port, res.err)
	}
	if IsRunning() || GetActivePort() != 0 {
		t.Fatal("expected tunnel stopped with no zombie session")
	}
}

func TestCancelledAfterDialBeforeCommitNeverMarksRunning(t *testing.T) {
	StopTunnel()
	defer func() {
		testStartPreCommitHook = nil
		StopTunnel()
		cancelledThroughEpoch.Store(0)
		nextInternalEpoch.Store(0)
	}()

	const testEpoch int64 = 5002
	testStartPreCommitHook = func(ctx context.Context, epoch int64) {
		if epoch == testEpoch {
			go CancelAndStopTunnel(testEpoch)
			// Allow CancelAndStopTunnel to advance cancelledThroughEpoch cleanly.
			deadline := time.Now().Add(300 * time.Millisecond)
			for time.Now().Before(deadline) {
				if cancelledThroughEpoch.Load() >= testEpoch {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
	}

	p, err := StartTunnelAdvancedWithEpoch(
		testEpoch,
		"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"",
		"10.0.0.2/32",
		"1.1.1.1",
		"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		"127.0.0.1:51820",
		25,
		1280,
		"",
		false,
	)
	if p != 0 || !errors.Is(err, errTunnelCancelled) {
		t.Fatalf("expected errTunnelCancelled when cancelled before commit, got port=%d err=%v", p, err)
	}
	if IsRunning() {
		t.Fatal("expected IsRunning false after pre-commit cancellation")
	}
}

func TestTokenizedStartupPendingRefcountNeverClobbers(t *testing.T) {
	StopTunnel()
	defer StopTunnel()

	BeginStartupPending(6001)
	BeginStartupPending(6002)
	mu.Lock()
	pendBoth := muxStartupPend
	mu.Unlock()
	if !pendBoth {
		t.Fatal("expected muxStartupPend true when two startup epochs active")
	}

	EndStartupPending(6001)
	mu.Lock()
	pendOne := muxStartupPend
	mu.Unlock()
	if !pendOne {
		t.Fatal("expected EndStartupPending(6001) NOT to clear epoch 6002 startup pending")
	}

	EndStartupPending(6002)
	mu.Lock()
	pendNone := muxStartupPend
	mu.Unlock()
	if pendNone {
		t.Fatal("expected muxStartupPend false after all epochs completed")
	}
}

func TestSetCustomDoHPreservesCacheWhenUnchanged(t *testing.T) {
	_ = SetCustomDoH("", "", "")
	defer func() { _ = SetCustomDoH("", "", "") }()

	if err := SetCustomDoH("1.1.1.1:443", "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"); err != nil {
		t.Fatalf("SetCustomDoH failed: %v", err)
	}
	putCachedDoH("engage.cloudflareclient.com", "162.159.192.1")

	// Calling SetCustomDoH with unchanged parameters must keep dohCache warm.
	if err := SetCustomDoH("1.1.1.1:443", "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"); err != nil {
		t.Fatalf("SetCustomDoH repeat failed: %v", err)
	}
	if got, ok := getCachedDoH("engage.cloudflareclient.com"); !ok || got != "162.159.192.1" {
		t.Fatalf("expected dohCache preserved on unchanged SetCustomDoH, got ok=%v ip=%q", ok, got)
	}

	// Changing URL must flush dohCache.
	if err := SetCustomDoH("8.8.8.8:443", "dns.google", "https://dns.google/dns-query"); err != nil {
		t.Fatalf("SetCustomDoH update failed: %v", err)
	}
	if _, ok := getCachedDoH("engage.cloudflareclient.com"); ok {
		t.Fatal("expected dohCache flushed when DoH upstream changed")
	}
}

func TestProbeUdpDnsOnceExcludesPreWriteHandshakeLatency(t *testing.T) {
	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpLn.Close()
	relayPort := uint16(udpLn.LocalAddr().(*net.UDPAddr).Port)

	go func() {
		buf := make([]byte, 1500)
		n, addr, rErr := udpLn.ReadFromUDP(buf)
		if rErr != nil || n < 22 {
			return
		}
		txID := binary.BigEndian.Uint16(buf[10:12])
		// Reply immediately with a minimal valid DNS A answer for telegram.org (149.154.167.99).
		resp := make([]byte, 10+12)
		resp[3] = 0x01
		copy(resp[4:10], buf[4:10])
		binary.BigEndian.PutUint16(resp[10:12], txID)
		binary.BigEndian.PutUint16(resp[12:14], 0x8180) // standard response, no error
		binary.BigEndian.PutUint16(resp[14:16], 1)      // qdcount=1
		binary.BigEndian.PutUint16(resp[16:18], 1)      // ancount=1
		// Question: 8 telegram 3 org 0 type A class IN
		q := []byte{8, 't', 'e', 'l', 'e', 'g', 'r', 'a', 'm', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1}
		ans := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 149, 154, 167, 99}
		var out []byte
		out = append(out, resp...)
		out = append(out, q...)
		out = append(out, ans...)
		var _ = rand.Reader
		_, _ = udpLn.WriteToUDP(out, addr)
	}()

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen TCP: %v", err)
	}
	defer tcpLn.Close()
	socksPort := tcpLn.Addr().(*net.TCPAddr).Port

	go func() {
		c, aErr := tcpLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		_, _ = c.Read(greet[:])
		// Simulate 75ms ProcessGuard / SOCKS5 handshake overhead before replying.
		time.Sleep(75 * time.Millisecond)
		_, _ = c.Write([]byte{0x05, 0x00})
		req := make([]byte, 32)
		_, _ = c.Read(req)
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort & 0xff)}
		_, _ = c.Write(reply)
		time.Sleep(300 * time.Millisecond)
	}()

	rtt, errStr := probeUdpDnsOnce(socksPort, "", "", netip.MustParseAddrPort("1.1.1.1:53"))
	if errStr != "" {
		t.Fatalf("probeUdpDnsOnce failed: %s", errStr)
	}
	if rtt >= 60 {
		t.Fatalf("expected UDP RTT excluding 75ms pre-write SOCKS5 setup (<60ms), got %dms", rtt)
	}
}
