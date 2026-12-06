package wgbridge

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	authPenaltyFreeGrace = 2
	authTarpitMaxSlots   = 24
	authStrikeDecayWin   = 60 * time.Second
	authStormActiveWin   = 15 * time.Second
)

var authTarpitSteps = [...]time.Duration{
	150 * time.Millisecond,
	300 * time.Millisecond,
	600 * time.Millisecond,
	1200 * time.Millisecond,
	2500 * time.Millisecond,
	4000 * time.Millisecond,
}

type authStrikeEntry struct {
	fails        int
	lastFailNano int64
}

var (
	authShieldMu       sync.Mutex
	authStrikesByPeer  = make(map[string]authStrikeEntry)
	authTarpitSem      = make(chan struct{}, authTarpitMaxSlots)
	socksAuthTarpitted atomic.Uint64
	authStormUntilNano atomic.Int64
)

func authPeerKey(addr net.Addr) string {
	if addr == nil {
		return "local"
	}
	raw := strings.TrimSpace(addr.String())
	if raw == "" {
		return "local"
	}
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	return raw
}

func isAuthStormActive() bool {
	until := authStormUntilNano.Load()
	return until > 0 && time.Now().UnixNano() < until
}

func resetAuthShield() {
	authShieldMu.Lock()
	clear(authStrikesByPeer)
	authShieldMu.Unlock()
	authStormUntilNano.Store(0)
	socksAuthTarpitted.Store(0)
}

func recordAuthSuccess(addr net.Addr) {
	key := authPeerKey(addr)
	nowNano := time.Now().UnixNano()
	decayCutoff := nowNano - int64(authStrikeDecayWin)
	authShieldMu.Lock()
	delete(authStrikesByPeer, key)
	anyActiveStorm := false
	for k, ent := range authStrikesByPeer {
		if ent.lastFailNano < decayCutoff {
			delete(authStrikesByPeer, k)
			continue
		}
		if ent.fails > authPenaltyFreeGrace {
			anyActiveStorm = true
		}
	}
	if !anyActiveStorm {
		authStormUntilNano.Store(0)
	}
	authShieldMu.Unlock()
}

func recordAuthStrikeAndDelay(addr net.Addr) time.Duration {
	key := authPeerKey(addr)
	now := time.Now()
	nowNano := now.UnixNano()
	decayCutoff := now.Add(-authStrikeDecayWin).UnixNano()

	authShieldMu.Lock()
	ent := authStrikesByPeer[key]
	if ent.lastFailNano > 0 && ent.lastFailNano < decayCutoff {
		ent.fails = 0
	}
	ent.fails++
	ent.lastFailNano = nowNano
	if len(authStrikesByPeer) > 64 {
		for k, v := range authStrikesByPeer {
			if v.lastFailNano < decayCutoff {
				delete(authStrikesByPeer, k)
			}
		}
		if len(authStrikesByPeer) > 64 {
			clear(authStrikesByPeer)
		}
	}
	authStrikesByPeer[key] = ent
	fails := ent.fails
	authShieldMu.Unlock()

	if fails <= authPenaltyFreeGrace {
		return 0
	}
	authStormUntilNano.Store(now.Add(authStormActiveWin).UnixNano())
	stepIdx := fails - authPenaltyFreeGrace - 1
	if stepIdx < 0 {
		stepIdx = 0
	}
	if stepIdx >= len(authTarpitSteps) {
		stepIdx = len(authTarpitSteps) - 1
	}
	return authTarpitSteps[stepIdx]
}

// tarpitBadAuthAttempt absorbs repeated failed loopback authentication storms with capped,
// peer-EOF and shutdown-cancellable backoff after the reject frame has already been written.
// Valid credentials never invoke this helper and never wait.
func tarpitBadAuthAttempt(conn net.Conn) {
	if conn == nil {
		return
	}
	delay := recordAuthStrikeAndDelay(conn.RemoteAddr())
	if delay <= 0 {
		return
	}
	socksAuthTarpitted.Add(1)

	select {
	case authTarpitSem <- struct{}{}:
		defer func() { <-authTarpitSem }()
	default:
		// Tarpit concurrency cap reached: drop immediately without occupying accept loop resources.
		return
	}

	mu.Lock()
	ctx := activeCtx
	mu.Unlock()

	eofCh := make(chan struct{})
	go func() {
		defer close(eofCh)
		_ = conn.SetReadDeadline(time.Now().Add(delay + 100*time.Millisecond))
		var b [64]byte
		for {
			if _, err := conn.Read(b[:]); err != nil {
				return
			}
		}
	}()

	timer := time.NewTimer(delay)
	defer timer.Stop()

	if ctx != nil {
		select {
		case <-timer.C:
		case <-eofCh:
		case <-ctx.Done():
		}
		return
	}
	select {
	case <-timer.C:
	case <-eofCh:
	}
}
