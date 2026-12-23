package wgbridge

import (
	"encoding/json"
	"testing"
	"time"
)

func TestHubLeaseEpochFencingAndSendGate(t *testing.T) {
	DisarmHubLease()
	defer DisarmHubLease()

	// Gate must default to open/disarmed for Windows desktop and existing tests.
	if !IsHubLeaseSendAllowed() {
		t.Fatal("expected disarmed hub lease gate to allow outbound packets")
	}
	if BootTimeMillis() <= 0 {
		t.Fatal("expected positive BootTimeMillis()")
	}

	baseEpoch := GetHubLeaseEpoch() + 10
	if !ArmHubLease("org.telegram.plus", baseEpoch, 80) {
		t.Fatal("expected initial ArmHubLease to succeed")
	}
	if !IsHubLeaseSendAllowed() {
		t.Fatal("expected armed lease within TTL to allow sends")
	}

	// Stale epoch must be rejected on Arm, Renew, and Revoke.
	if ArmHubLease("org.telegram.stale", baseEpoch-1, 1000) {
		t.Fatal("stale ArmHubLease must fail")
	}
	if RenewHubLease(baseEpoch-1, 1000) {
		t.Fatal("stale RenewHubLease must fail")
	}
	if RevokeHubLease(baseEpoch - 1) {
		t.Fatal("stale RevokeHubLease must fail")
	}
	if ArmHubLease("org.telegram.overflow", baseEpoch+5, MaxHubLeaseTTLMs+1) {
		t.Fatal("overflow ttlMs ArmHubLease must fail")
	}
	if RenewHubLease(baseEpoch, MaxHubLeaseTTLMs+1) {
		t.Fatal("overflow ttlMs RenewHubLease must fail")
	}

	// Matching epoch renew extends lease cleanly.
	if !RenewHubLease(baseEpoch, 60) {
		t.Fatal("expected matching RenewHubLease to succeed")
	}
	if !IsHubLeaseSendAllowed() {
		t.Fatal("expected renewed lease to allow sends")
	}

	// Wait past TTL (60ms) + send grace (250ms) and verify send-gate closes.
	time.Sleep(360 * time.Millisecond)
	if IsHubLeaseSendAllowed() {
		t.Fatal("expected expired lease past 250ms grace to block sends")
	}

	var st map[string]any
	if err := json.Unmarshal([]byte(GetHubLeaseStateJSON()), &st); err != nil {
		t.Fatalf("unmarshal GetHubLeaseStateJSON: %v", err)
	}
	if !st["expired"].(bool) {
		t.Fatalf("expected expired=true, got %+v", st)
	}
	if uint64(st["sendDrops"].(float64)) == 0 {
		t.Fatalf("expected sendDrops > 0, got %+v", st)
	}

	// Advance epoch, arm, then revoke immediately.
	nextEpoch := baseEpoch + 1
	if !ArmHubLease("org.telegram.messenger.web", nextEpoch, HubLeaseFgTTLMs) {
		t.Fatal("expected ArmHubLease with higher epoch to succeed")
	}
	if !IsHubLeaseSendAllowed() {
		t.Fatal("expected newly armed epoch to allow sends")
	}
	if !RevokeHubLease(nextEpoch) {
		t.Fatal("expected RevokeHubLease to succeed")
	}
	if IsHubLeaseSendAllowed() {
		t.Fatal("expected revoked lease to block sends immediately")
	}

	DisarmHubLease()
	if !IsHubLeaseSendAllowed() {
		t.Fatal("expected disarmed lease to re-open send-gate")
	}
}
