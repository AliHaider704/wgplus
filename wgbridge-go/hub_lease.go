package wgbridge

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
)

// Hub lease timing constants shared with Android Java callers (Task 3).
// All durations are expressed in milliseconds against kernel boot-time monotonic clock
// (CLOCK_BOOTTIME on Linux/Android, GetTickCount64 on Windows).
const (
	HubLeaseFgTTLMs     int64 = 10000
	HubLeaseFgRenewMs   int64 = 3500
	HubLeaseBgTTLMs     int64 = 30000
	HubLeaseBgRenewMs   int64 = 12000
	HubLeaseSendGraceMs int64 = 250
	MaxHubLeaseTTLMs    int64 = 86_400_000 // 24h cap prevents ttlMs*nsPerMs int64 overflow
)

const nsPerMs = int64(1_000_000)

var (
	hubLeaseArmed          atomic.Bool
	hubLeaseEpoch          atomic.Int64
	hubLeaseDeadlineBootNs atomic.Int64
	hubLeaseSendDrops      atomic.Uint64
	hubLeaseMu             sync.RWMutex
	hubLeaseOwnerID        string
)

// BootTimeMillis returns a monotonic clock timestamp in milliseconds that advances across
// deep sleep (CLOCK_BOOTTIME on Linux/Android, GetTickCount64 on Windows).
func BootTimeMillis() int64 {
	return bootTimeNano() / nsPerMs
}

func sanitizeOwnerID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	var b strings.Builder
	b.Grow(minInt(len(trimmed), 64))
	for i := 0; i < len(trimmed) && b.Len() < 64; i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// ArmHubLease arms or advances the monotonic hub send-gate lease using leaderEpoch fencing.
// Control-plane mutations are serialized under hubLeaseMu while IsHubLeaseSendAllowed stays lock-free.
func ArmHubLease(ownerID string, leaderEpoch int64, ttlMs int64) bool {
	if leaderEpoch <= 0 || ttlMs <= 0 || ttlMs > MaxHubLeaseTTLMs {
		return false
	}
	hubLeaseMu.Lock()
	defer hubLeaseMu.Unlock()
	cur := hubLeaseEpoch.Load()
	if leaderEpoch < cur {
		return false
	}
	if leaderEpoch == cur && hubLeaseArmed.Load() && hubLeaseDeadlineBootNs.Load() <= 0 {
		return false
	}
	hubLeaseEpoch.Store(leaderEpoch)
	hubLeaseOwnerID = sanitizeOwnerID(ownerID)
	hubLeaseDeadlineBootNs.Store(bootTimeNano() + ttlMs*nsPerMs)
	hubLeaseArmed.Store(true)
	return true
}

// RenewHubLease extends an already armed lease strictly for the matching leaderEpoch.
func RenewHubLease(leaderEpoch int64, ttlMs int64) bool {
	if leaderEpoch <= 0 || ttlMs <= 0 || ttlMs > MaxHubLeaseTTLMs {
		return false
	}
	hubLeaseMu.Lock()
	defer hubLeaseMu.Unlock()
	if !hubLeaseArmed.Load() || hubLeaseEpoch.Load() != leaderEpoch || hubLeaseDeadlineBootNs.Load() <= 0 {
		return false
	}
	hubLeaseDeadlineBootNs.Store(bootTimeNano() + ttlMs*nsPerMs)
	return true
}

// RevokeHubLease immediately closes the send-gate for the current or higher leaderEpoch
// without lowering the epoch fence, guaranteeing stale leaders drop outbound packets instantly.
func RevokeHubLease(leaderEpoch int64) bool {
	return revokeHubLeaseAndRun(leaderEpoch, nil)
}

// revokeHubLeaseAndRun atomically fences the epoch and runs teardown under hubLeaseMu so a
// concurrent ArmHubLease(epoch+1) cannot be killed by a stale yield's teardown window.
// Callbacks must never acquire hubLeaseMu or call GetHubLeaseStateJSON.
func revokeHubLeaseAndRun(leaderEpoch int64, teardown func()) bool {
	if leaderEpoch <= 0 {
		return false
	}
	hubLeaseMu.Lock()
	defer hubLeaseMu.Unlock()
	cur := hubLeaseEpoch.Load()
	if leaderEpoch < cur {
		return false
	}
	hubLeaseDeadlineBootNs.Store(0)
	if leaderEpoch > cur {
		hubLeaseEpoch.Store(leaderEpoch)
	}
	hubLeaseArmed.Store(true)
	if teardown != nil {
		teardown()
	}
	return true
}

// DisarmHubLease turns off the send-gate fence completely (default state for Windows desktop and tests).
func DisarmHubLease() {
	hubLeaseMu.Lock()
	defer hubLeaseMu.Unlock()
	hubLeaseArmed.Store(false)
	hubLeaseDeadlineBootNs.Store(0)
	hubLeaseOwnerID = ""
}

// IsHubLeaseSendAllowed is the zero-allocation hot-path packet send-gate.
// Returns true whenever no lease has been armed or bootTimeNano <= leaseDeadline + 250ms grace.
func IsHubLeaseSendAllowed() bool {
	if !hubLeaseArmed.Load() {
		return true
	}
	deadline := hubLeaseDeadlineBootNs.Load()
	if deadline > 0 && bootTimeNano() <= deadline+HubLeaseSendGraceMs*nsPerMs {
		return true
	}
	hubLeaseSendDrops.Add(1)
	return false
}

// IsHubLeaseExpired reports lock-free whether an armed lease has been revoked or elapsed
// past its deadline plus grace window, without incrementing hubLeaseSendDrops.
func IsHubLeaseExpired() bool {
	if !hubLeaseArmed.Load() {
		return false
	}
	deadline := hubLeaseDeadlineBootNs.Load()
	if deadline <= 0 {
		return hubLeaseArmed.Load()
	}
	return bootTimeNano() > deadline+HubLeaseSendGraceMs*nsPerMs
}

// GetHubLeaseEpoch returns the highest armed/fenced leaderEpoch.
func GetHubLeaseEpoch() int64 {
	return hubLeaseEpoch.Load()
}

func getHubLeaseDiagSummary() map[string]any {
	hubLeaseMu.RLock()
	armed := hubLeaseArmed.Load()
	epoch := hubLeaseEpoch.Load()
	deadline := hubLeaseDeadlineBootNs.Load()
	owner := hubLeaseOwnerID
	hubLeaseMu.RUnlock()
	nowNs := bootTimeNano()
	var remainingMs int64
	expired := false
	if armed {
		if deadline <= 0 {
			expired = true
		} else {
			rem := (deadline + HubLeaseSendGraceMs*nsPerMs - nowNs) / nsPerMs
			if rem < 0 {
				rem = 0
				expired = true
			}
			remainingMs = rem
		}
	}
	return map[string]any{
		"armed":       armed,
		"ownerId":     owner,
		"leaderEpoch": epoch,
		"remainingMs": remainingMs,
		"graceMs":     HubLeaseSendGraceMs,
		"expired":     expired,
		"sendDrops":   hubLeaseSendDrops.Load(),
		"bootTimeMs":  nowNs / nsPerMs,
	}
}

// GetHubLeaseStateJSON returns a JSON snapshot of the current hub lease state.
func GetHubLeaseStateJSON() string {
	raw, err := json.Marshal(getHubLeaseDiagSummary())
	if err != nil {
		return "{}"
	}
	return string(raw)
}
