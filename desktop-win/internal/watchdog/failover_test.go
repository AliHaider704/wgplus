package watchdog

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"wgplus-win/internal/config"
)

func TestMonitorSelectsFastestHealthyBackupOnStall(t *testing.T) {
	var pendingCalls atomic.Int32
	var switchedTo string

	active := "srv1"
	profiles := []config.ServerProfile{
		{ID: "srv1", Name: "Primary"},
		{ID: "srv2", Name: "Slow Backup"},
		{ID: "srv3", Name: "Fast Backup"},
		{ID: "srv4", Name: "Dead Backup"},
	}

	m := NewMonitor(Dependencies{
		IsRunning:    func() bool { return true },
		TunnelUptime: func() time.Duration { return 30 * time.Second },
		SnapshotStats: func() (int64, uint64) {
			return -1, 1024 // missing handshake past grace
		},
		ForceRebind: func() bool { return false },
		SetPending: func(p bool) {
			if p {
				pendingCalls.Add(1)
			}
		},
		ListProfiles: func() (string, []config.ServerProfile) {
			return active, profiles
		},
		IsAutoFailover: func() bool { return true },
		ProbeProfile: func(_ context.Context, p config.ServerProfile) (int, error) {
			switch p.ID {
			case "srv2":
				return 180, nil
			case "srv3":
				return 35, nil
			default:
				return 0, errors.New("timeout")
			}
		},
		SwitchToProfile: func(profileID string) error {
			switchedTo = profileID
			active = profileID
			return nil
		},
	}, time.Second)

	ctx := context.Background()
	// First 4 stalls (<= 20s) must not prematurely switch backup server while upload/MTU recovery runs.
	for i := 0; i < 4; i++ {
		m.Step(ctx)
		if switchedTo != "" {
			t.Fatalf("did not expect failover at stall #%d, switched to %q", i+1, switchedTo)
		}
	}
	// Fifth consecutive stall triggers parallel probe and picks srv3 (35ms < 180ms)
	m.Step(ctx)
	if switchedTo != "srv3" {
		t.Fatalf("expected failover to fastest healthy backup srv3, got %q", switchedTo)
	}
	if pendingCalls.Load() == 0 {
		t.Fatalf("expected SetPending(true) during failover")
	}
}

func TestMonitorSkipsFailoverWhenDisabled(t *testing.T) {
	var switched bool
	m := NewMonitor(Dependencies{
		IsRunning:     func() bool { return true },
		TunnelUptime:  func() time.Duration { return 30 * time.Second },
		SnapshotStats: func() (int64, uint64) { return 210, 2048 },
		ForceRebind:   func() bool { return false },
		ListProfiles: func() (string, []config.ServerProfile) {
			return "a", []config.ServerProfile{{ID: "a"}, {ID: "b"}}
		},
		IsAutoFailover: func() bool { return false },
		ProbeProfile:   func(_ context.Context, _ config.ServerProfile) (int, error) { return 10, nil },
		SwitchToProfile: func(_ string) error {
			switched = true
			return nil
		},
	}, time.Second)

	m.Step(context.Background())
	m.Step(context.Background())
	if switched {
		t.Fatalf("expected no failover when AutoFailover is disabled")
	}
}

func TestMonitorDetectsTxWithoutRxStallQuickly(t *testing.T) {
	var switchedTo string
	var tx uint64 = 100
	m := NewMonitor(Dependencies{
		IsRunning:    func() bool { return true },
		TunnelUptime: func() time.Duration { return 25 * time.Second },
		SnapshotTrafficStats: func() (int64, uint64, uint64) {
			tx += 128
			return 20, 5000, tx // fresh hsAge=20s, but RX frozen at 5000 while TX climbs
		},
		ForceRebind:    func() bool { return false },
		IsAutoFailover: func() bool { return true },
		ListProfiles: func() (string, []config.ServerProfile) {
			return "a", []config.ServerProfile{{ID: "a", Name: "Primary"}, {ID: "b", Name: "Backup"}}
		},
		ProbeProfile: func(_ context.Context, _ config.ServerProfile) (int, error) {
			return 25, nil
		},
		SwitchToProfile: func(id string) error {
			switchedTo = id
			return nil
		},
	}, time.Second)

	// Step 1 establishes baseline (rx=5000); Steps 2..6 (sustained stalls) trigger failover to b.
	for i := 0; i < 6; i++ {
		m.Step(context.Background())
	}
	if switchedTo != "b" {
		t.Fatalf("expected sustained TX-without-RX stall failover to b, got %q", switchedTo)
	}
}

func TestMonitorStallRecoveryResetsCounterWhenForceRebindSucceeds(t *testing.T) {
	var rebindCalls atomic.Int32
	var switched atomic.Bool
	m := NewMonitor(Dependencies{
		IsRunning:     func() bool { return true },
		TunnelUptime:  func() time.Duration { return 30 * time.Second },
		SnapshotStats: func() (int64, uint64) { return 200, 4096 },
		ForceRebind: func() bool {
			rebindCalls.Add(1)
			return true
		},
		IsAutoFailover: func() bool { return true },
		ListProfiles: func() (string, []config.ServerProfile) {
			return "a", []config.ServerProfile{{ID: "a"}, {ID: "b"}}
		},
		ProbeProfile:    func(_ context.Context, _ config.ServerProfile) (int, error) { return 15, nil },
		SwitchToProfile: func(_ string) error { switched.Store(true); return nil },
	}, time.Second)

	// Single/double 5s ticks do not trigger ForceRebind prematurely.
	m.Step(context.Background())
	m.Step(context.Background())
	if rebindCalls.Load() != 0 {
		t.Fatalf("did not expect ForceRebind before 3 sustained stalls, got %d", rebindCalls.Load())
	}
	// Third sustained stall triggers ForceRebind and resets counter.
	m.Step(context.Background())
	if rebindCalls.Load() != 1 {
		t.Fatalf("expected 1 ForceRebind recovery attempt on 3rd stall, got %d", rebindCalls.Load())
	}
	if switched.Load() {
		t.Fatalf("expected ForceRebind recovery to prevent unnecessary backup switchover")
	}
}

func TestMonitorQuiescentWhileHostOffline(t *testing.T) {
	var rebindCalls atomic.Int32
	var probeCalls atomic.Int32
	m := NewMonitor(Dependencies{
		IsRunning:       func() bool { return true },
		HasNetwork:      func() bool { return false },
		TunnelUptime:    func() time.Duration { return 30 * time.Second },
		SnapshotStats:   func() (int64, uint64) { return 300, 4096 },
		ForceRebind:     func() bool { rebindCalls.Add(1); return true },
		IsAutoFailover:  func() bool { return true },
		ListProfiles:    func() (string, []config.ServerProfile) { return "a", []config.ServerProfile{{ID: "a"}, {ID: "b"}} },
		ProbeProfile:    func(_ context.Context, _ config.ServerProfile) (int, error) { probeCalls.Add(1); return 10, nil },
		SwitchToProfile: func(_ string) error { return nil },
	}, time.Second)

	m.Step(context.Background())
	m.Step(context.Background())
	m.Step(context.Background())
	if rebindCalls.Load() != 0 || probeCalls.Load() != 0 {
		t.Fatalf("expected 0 rebinds/probes while offline, got rebind=%d probe=%d", rebindCalls.Load(), probeCalls.Load())
	}
}
