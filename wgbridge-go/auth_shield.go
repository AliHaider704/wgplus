package wgbridge

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	authPenaltyFreeGrace  = 2
	authTarpitMaxSlots    = 24
	authStrikeDecayWin    = 60 * time.Second
	authStormActiveWin    = 15 * time.Second
	authGlobalFloodWin    = 10 * time.Second
	authGlobalFloodThresh = 24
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
	authGlobalFailTimes []int64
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

func hashAuthScope(scope string) string {
	s := strings.TrimSpace(scope)
	if s == "" {
		return "default"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// authStrikeKey isolates per-client loopback buckets (e.g., distinct Telegram sub-labels,
// HTTP proxy users, or WGP1 control) so one stale/unapproved client cannot poison a healthy
// sibling sharing 127.0.0.1.
func authStrikeKey(addr net.Addr, scope string) string {
	return authPeerKey(addr) + "|" + hashAuthScope(scope)
}

func isAuthStormActive() bool {
	until := authStormUntilNano.Load()
	return until > 0 && monoNano() < until
}

func resetAuthShield() {
	authShieldMu.Lock()
	clear(authStrikesByPeer)
	authGlobalFailTimes = nil
	authShieldMu.Unlock()
	authStormUntilNano.Store(0)
	socksAuthTarpitted.Store(0)
}

func recordAuthSuccess(addr net.Addr) {
	recordAuthSuccessScoped(addr, "default")
}

func recordAuthSuccessScoped(addr net.Addr, scope string) {
	key := authStrikeKey(addr, scope)
	nowNano := monoNano()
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
	cutoff := nowNano - int64(authGlobalFloodWin)
	keep := 0
	for _, ts := range authGlobalFailTimes {
		if ts >= cutoff {
			authGlobalFailTimes[keep] = ts
			keep++
		}
	}
	authGlobalFailTimes = authGlobalFailTimes[:keep]
	if len(authGlobalFailTimes) >= authGlobalFloodThresh {
		anyActiveStorm = true
	}
	if !anyActiveStorm {
		authStormUntilNano.Store(0)
	}
	authShieldMu.Unlock()
}

func recordAuthStrikeAndDelay(addr net.Addr) time.Duration {
	return recordAuthStrikeAndDelayScoped(addr, "default")
}

func recordAuthStrikeAndDelayScoped(addr net.Addr, scope string) time.Duration {
	key := authStrikeKey(addr, scope)
	nowNano := monoNano()
	decayCutoff := nowNano - int64(authStrikeDecayWin)

	authShieldMu.Lock()
	ent := authStrikesByPeer[key]
	if ent.lastFailNano > 0 && ent.lastFailNano < decayCutoff {
		ent.fails = 0
	}
	ent.fails++
	ent.lastFailNano = nowNano
	if _, exists := authStrikesByPeer[key]; !exists && len(authStrikesByPeer) >= 64 {
		for k, v := range authStrikesByPeer {
			if v.lastFailNano < decayCutoff {
				delete(authStrikesByPeer, k)
			}
		}
		for len(authStrikesByPeer) >= 64 {
			var oldestKey string
			var oldestTs int64
			first := true
			for k, v := range authStrikesByPeer {
				if first || v.lastFailNano < oldestTs {
					oldestKey = k
					oldestTs = v.lastFailNano
					first = false
				}
			}
			if first {
				break
			}
			delete(authStrikesByPeer, oldestKey)
		}
	}
	authStrikesByPeer[key] = ent
	fails := ent.fails

	// Track aggregate sliding-window failures across rotating scopes (bounded to 64 timestamps).
	cutoff := nowNano - int64(authGlobalFloodWin)
	keep := 0
	for _, ts := range authGlobalFailTimes {
		if ts >= cutoff {
			authGlobalFailTimes[keep] = ts
			keep++
		}
	}
	authGlobalFailTimes = authGlobalFailTimes[:keep]
	if len(authGlobalFailTimes) >= 64 {
		copy(authGlobalFailTimes, authGlobalFailTimes[1:])
		authGlobalFailTimes[len(authGlobalFailTimes)-1] = nowNano
	} else {
		authGlobalFailTimes = append(authGlobalFailTimes, nowNano)
	}
	globalCount := len(authGlobalFailTimes)
	globalFlood := globalCount >= authGlobalFloodThresh
	globalOverflow := globalCount - authGlobalFloodThresh
	authShieldMu.Unlock()

	effectiveOver := fails - authPenaltyFreeGrace - 1
	if globalFlood {
		if globalOverflow > effectiveOver {
			effectiveOver = globalOverflow
		}
	} else if fails <= authPenaltyFreeGrace {
		return 0
	}

	authStormUntilNano.Store(nowNano + int64(authStormActiveWin))
	if effectiveOver < 0 {
		effectiveOver = 0
	}
	if effectiveOver >= len(authTarpitSteps) {
		effectiveOver = len(authTarpitSteps) - 1
	}
	return authTarpitSteps[effectiveOver]
}

// tarpitBadAuthAttempt absorbs repeated failed loopback authentication storms with capped,
// peer-EOF and shutdown-cancellable backoff after the reject frame has already been written.
// Valid credentials never invoke this helper and never wait.
func tarpitBadAuthAttempt(conn net.Conn) {
	tarpitBadAuthAttemptScoped(conn, "default")
}

func tarpitBadAuthAttemptScoped(conn net.Conn, scope string) {
	if conn == nil {
		return
	}
	delay := recordAuthStrikeAndDelayScoped(conn.RemoteAddr(), scope)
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
