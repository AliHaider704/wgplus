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

func TestAuthShieldEvictsOldestWithoutWipingFreshAndCapsSlidingWindow(t *testing.T) {
	resetAuthShield()
	defer resetAuthShield()

	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 55124}
	// Populate 64 unique scopes, explicitly stamp scope-0 as oldest (handles coarse Windows timer ticks),
	// then add 6 more scopes and verify oldest is evicted instead of clear() wiping fresh entries.
	for i := 0; i < 64; i++ {
		recordAuthStrikeAndDelayScoped(addr, fmt.Sprintf("scope-%d", i))
	}
	authShieldMu.Lock()
	oldKey := authStrikeKey(addr, "scope-0")
	e0 := authStrikesByPeer[oldKey]
	e0.lastFailNano -= int64(30 * time.Second)
	authStrikesByPeer[oldKey] = e0
	authShieldMu.Unlock()
	for i := 64; i < 70; i++ {
		recordAuthStrikeAndDelayScoped(addr, fmt.Sprintf("scope-%d", i))
	}
	authShieldMu.Lock()
	nPeers := len(authStrikesByPeer)
	_, hasNewest := authStrikesByPeer[authStrikeKey(addr, "scope-69")]
	_, hasOldest := authStrikesByPeer[authStrikeKey(addr, "scope-0")]
	winLen := len(authGlobalFailTimes)
	authShieldMu.Unlock()

	if nPeers != 64 {
		t.Fatalf("expected authStrikesByPeer capped at 64, got %d", nPeers)
	}
	if !hasNewest {
		t.Fatal("expected newest strike entry preserved on eviction")
	}
	if hasOldest {
		t.Fatal("expected oldest strike entry evicted first")
	}
	if winLen != 64 {
		t.Fatalf("expected authGlobalFailTimes bounded at 64, got %d", winLen)
	}

	// Sliding window must drop timestamps older than authGlobalFloodWin without losing recent ones.
	authShieldMu.Lock()
	oldTs := monoNano() - int64(authGlobalFloodWin+2*time.Second)
	recentTs := monoNano() - int64(1*time.Second)
	authGlobalFailTimes = []int64{oldTs, oldTs + 1, recentTs}
	authShieldMu.Unlock()

	recordAuthStrikeAndDelayScoped(addr, "scope-fresh")
	authShieldMu.Lock()
	gotWin := len(authGlobalFailTimes)
	authShieldMu.Unlock()
	if gotWin != 2 {
		t.Fatalf("expected sliding window to keep 1 recent + 1 new = 2 timestamps, got %d", gotWin)
	}
}
