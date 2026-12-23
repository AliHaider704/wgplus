package wgbridge

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestAuthShieldScopedIsolationAndGlobalFloodBreaker(t *testing.T) {
	resetAuthShield()
	defer resetAuthShield()

	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 55123}

	// Client A repeatedly fails past grace period and becomes tarpitted.
	var delayA time.Duration
	for i := 0; i < 4; i++ {
		delayA = recordAuthStrikeAndDelayScoped(addr, "socks:org.telegram.plus")
	}
	if delayA <= 0 {
		t.Fatalf("expected tarpit delay for offending scope A, got %v", delayA)
	}

	// Healthy sibling client B sharing 127.0.0.1 MUST NOT be penalized by client A.
	delayB := recordAuthStrikeAndDelayScoped(addr, "socks:org.telegram.messenger.web")
	if delayB != 0 {
		t.Fatalf("expected zero delay for isolated sibling scope B, got %v", delayB)
	}

	// Aggregate flood across rotating scopes MUST still trip the global flood breaker.
	resetAuthShield()
	var lastFloodDelay time.Duration
	for i := 0; i < authGlobalFloodThresh+2; i++ {
		lastFloodDelay = recordAuthStrikeAndDelayScoped(addr, fmt.Sprintf("socks:rot-%d", i))
	}
	if lastFloodDelay <= 0 {
		t.Fatalf("expected global flood breaker to tarpit rotating-scope brute force, got %v", lastFloodDelay)
	}
	if !isAuthStormActive() {
		t.Fatal("expected isAuthStormActive()==true after aggregate flood")
	}
}
