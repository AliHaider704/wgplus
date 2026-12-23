package wgbridge

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
)

func runWgp1TestCmd(cmd string) string {
	cConn, sConn := net.Pipe()
	go func() {
		defer sConn.Close()
		handleWgpControlConn(sConn, cmd[0])
	}()
	_, _ = io.WriteString(cConn, cmd[1:])
	line, _ := bufio.NewReader(cConn).ReadString('\n')
	_ = cConn.Close()
	return strings.TrimSpace(line)
}

func TestWgp1V2FailClosedWhenAuthUnconfiguredAndAllVerbs(t *testing.T) {
	StopTunnel()
	StopKillSwitchGuard()
	DisarmHubLease()
	SetCorrelationContext("", 0)
	defer func() {
		DisarmHubLease()
		SetCorrelationContext("", 0)
		SetSocksAuth("", "")
		StopKillSwitchGuard()
	}()

	// Auth unconfigured: PUBLIC_STATUS stays allowed, all other commands MUST fail closed.
	SetSocksAuth("", "")
	if resp := runWgp1TestCmd("WGP1 - PUBLIC_STATUS\n"); !strings.HasPrefix(resp, "OK ") {
		t.Fatalf("expected PUBLIC_STATUS allowed without auth, got %q", resp)
	}
	for _, cmd := range []string{
		"WGP1 - STATUS\n",
		"WGP1 - CAPABILITIES\n",
		"WGP1 - YIELD\n",
		"WGP1 - LEASE_CLAIM 1 5000 owner\n",
		"WGP1 - SET_CORR cid 1\n",
	} {
		if resp := runWgp1TestCmd(cmd); resp != "ERR AUTH" {
			t.Fatalf("expected ERR AUTH when auth unconfigured for %q, got %q", cmd, resp)
		}
	}

	// Configure auth and verify WGP1 v2 verbs.
	SetSocksAuth("wg", "wgp2-secret")
	if resp := runWgp1TestCmd("WGP1 wgp2-secret CAPABILITIES\n"); resp != "OK WGP1 v2" {
		t.Fatalf("expected OK WGP1 v2, got %q", resp)
	}

	epoch := GetHubLeaseEpoch() + 5
	claimCmd := fmt.Sprintf("WGP1 wgp2-secret LEASE_CLAIM %d 5000 org.telegram.plus\n", epoch)
	if resp := runWgp1TestCmd(claimCmd); !strings.HasPrefix(resp, fmt.Sprintf("OK %d ", epoch)) {
		t.Fatalf("unexpected LEASE_CLAIM resp: %q", resp)
	}

	// Stale claim & mismatched renew fail cleanly.
	if resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret LEASE_CLAIM %d 5000 stale\n", epoch-1)); resp != "ERR STALE_EPOCH" {
		t.Fatalf("expected ERR STALE_EPOCH, got %q", resp)
	}
	if resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret LEASE_RENEW %d 5000\n", epoch-1)); resp != "ERR LEASE_MISMATCH" {
		t.Fatalf("expected ERR LEASE_MISMATCH, got %q", resp)
	}
	if resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret LEASE_RENEW %d 6000\n", epoch)); !strings.HasPrefix(resp, fmt.Sprintf("OK %d ", epoch)) {
		t.Fatalf("unexpected LEASE_RENEW resp: %q", resp)
	}

	if resp := runWgp1TestCmd("WGP1 wgp2-secret LEASE_STATUS\n"); !strings.HasPrefix(resp, "OK {") || !strings.Contains(resp, `"armed":true`) {
		t.Fatalf("unexpected LEASE_STATUS resp: %q", resp)
	}

	if resp := runWgp1TestCmd("WGP1 wgp2-secret SET_CORR corr-42 99\n"); resp != "OK" {
		t.Fatalf("expected OK for SET_CORR, got %q", resp)
	}
	cid, ep := GetCorrelationContext()
	if cid != "corr-42" || ep != 99 {
		t.Fatalf("unexpected correlation context: %q %d", cid, ep)
	}

	// Stale YIELD_EPOCH rejected; valid YIELD_EPOCH succeeds and updates YIELD_STATUS.
	if resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret YIELD_EPOCH %d\n", epoch-1)); resp != "ERR STALE_EPOCH" {
		t.Fatalf("expected ERR STALE_EPOCH on YIELD_EPOCH, got %q", resp)
	}
	if resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret YIELD_EPOCH %d\n", epoch)); resp != fmt.Sprintf("OK YIELDED %d", epoch) {
		t.Fatalf("expected OK YIELDED %d, got %q", epoch, resp)
	}
	if !WasTunnelYieldedExternally() {
		t.Fatal("expected WasTunnelYieldedExternally()==true after YIELD_EPOCH")
	}
	if resp := runWgp1TestCmd("WGP1 wgp2-secret YIELD_STATUS\n"); resp != fmt.Sprintf("OK true %d", epoch) {
		t.Fatalf("unexpected YIELD_STATUS resp: %q", resp)
	}
}

func TestStartKillSwitchGuardEphemeralAvoids48729(t *testing.T) {
	StopTunnel()
	StopKillSwitchGuard()
	defer StopKillSwitchGuard()

	port, err := StartKillSwitchGuardEphemeral()
	if err != nil {
		t.Fatalf("StartKillSwitchGuardEphemeral failed: %v", err)
	}
	if port <= 0 {
		t.Fatalf("expected positive ephemeral port, got %d", port)
	}
	if port >= 48729 && port <= 48732 {
		t.Fatalf("ephemeral kill-switch guard must not squat on canonical hub port range, got %d", port)
	}
	if GetKillSwitchPort() != port {
		t.Fatalf("expected GetKillSwitchPort()==%d, got %d", port, GetKillSwitchPort())
	}
}

func TestWgp1YieldEpochRejectsZeroAndSerializesClaim(t *testing.T) {
	StopTunnel()
	StopKillSwitchGuard()
	DisarmHubLease()
	SetSocksAuth("wg", "wgp2-secret")
	defer func() {
		StopTunnel()
		StopKillSwitchGuard()
		DisarmHubLease()
		SetSocksAuth("", "")
	}()

	epoch := GetHubLeaseEpoch() + 10
	if resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret LEASE_CLAIM %d 5000 org.telegram.plus\n", epoch)); !strings.HasPrefix(resp, "OK ") {
		t.Fatalf("expected LEASE_CLAIM OK, got %q", resp)
	}

	// epoch=0 bypass must be rejected on both server and client helper.
	if resp := runWgp1TestCmd("WGP1 wgp2-secret YIELD_EPOCH 0\n"); resp != "ERR ARGS" {
		t.Fatalf("expected ERR ARGS for YIELD_EPOCH 0, got %q", resp)
	}
	if RequestRemoteTunnelYieldEpoch(48729, "wgp2-secret", 0) {
		t.Fatal("RequestRemoteTunnelYieldEpoch with epoch=0 must return false")
	}
	if !IsHubLeaseSendAllowed() {
		t.Fatal("rejected YIELD_EPOCH 0 must not close send-gate")
	}

	// Stress the TOCTOU window between YIELD_EPOCH(e) and concurrent LEASE_CLAIM(e+1):
	// if LEASE_CLAIM(e+1) runs and simulates StartTunnel clearing yieldedExternal,
	// a serialized YIELD_EPOCH(e) must never flip yieldedExternal back to true afterwards.
	for i := 0; i < 200; i++ {
		e := GetHubLeaseEpoch() + 2
		if !ArmHubLease("org.telegram.old", e, 5000) {
			t.Fatalf("iter %d: failed arming epoch %d", i, e)
		}
		yieldedExternal.Store(false)
		startCh := make(chan struct{})
		doneCh := make(chan struct{}, 2)
		var claimOK bool
		go func() {
			defer func() { doneCh <- struct{}{} }()
			<-startCh
			_ = runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret YIELD_EPOCH %d\n", e))
		}()
		go func() {
			defer func() { doneCh <- struct{}{} }()
			<-startCh
			resp := runWgp1TestCmd(fmt.Sprintf("WGP1 wgp2-secret LEASE_CLAIM %d 5000 org.telegram.new\n", e+1))
			if strings.HasPrefix(resp, "OK ") {
				claimOK = true
				yieldedExternal.Store(false)
			}
		}()
		close(startCh)
		<-doneCh
		<-doneCh
		if claimOK && WasTunnelYieldedExternally() {
			t.Fatalf("iter %d: stale YIELD_EPOCH(%d) clobbered yieldedExternal after LEASE_CLAIM(%d) succeeded", i, e, e+1)
		}
	}
}

func TestWgp1RejectsCRLFAndOverlongLine(t *testing.T) {
	SetSocksAuth("wg", "wgp2-secret")
	defer SetSocksAuth("", "")

	if got := sendLocalWgp1CommandLimit(48729, "wgp2-secret", "STATUS\nWGP1 wgp2-secret YIELD", 200, 512); got != "" {
		t.Fatalf("expected CRLF-injected command rejected, got %q", got)
	}
	if got := RequestRemoteVoipRelayAddr(48729, "wgp2-secret", "1.2.3.4\r\nWGP1", 3478); got != "" {
		t.Fatalf("expected CRLF-injected voip relay host rejected, got %q", got)
	}

	overlong := "WGP1 wgp2-secret " + strings.Repeat("A", 600) + "\n"
	cConn, sConn := net.Pipe()
	go func() {
		defer sConn.Close()
		handleWgpControlConn(sConn, overlong[0])
	}()
	go func() {
		_, _ = io.WriteString(cConn, overlong[1:])
	}()
	line, _ := bufio.NewReader(cConn).ReadString('\n')
	_ = cConn.Close()
	if resp := strings.TrimSpace(line); resp != "ERR LINE_TOO_LONG" {
		t.Fatalf("expected ERR LINE_TOO_LONG, got %q", resp)
	}
}
