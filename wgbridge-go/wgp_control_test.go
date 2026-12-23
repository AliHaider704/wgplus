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
