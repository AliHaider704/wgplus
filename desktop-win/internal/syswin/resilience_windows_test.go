package syswin

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestShouldIncludeInterfaceInFingerprintExcludesWintunAndLoopback(t *testing.T) {
	if shouldIncludeInterfaceInFingerprint("WireGuardPlusCalls", net.FlagUp) {
		t.Fatalf("expected WireGuardPlusCalls adapter to be excluded from network fingerprint")
	}
	if shouldIncludeInterfaceInFingerprint(" wireguardpluscalls ", net.FlagUp) {
		t.Fatalf("expected case-insensitive WireGuardPlusCalls adapter to be excluded")
	}
	if shouldIncludeInterfaceInFingerprint("Loopback Pseudo-Interface 1", net.FlagUp|net.FlagLoopback) {
		t.Fatalf("expected loopback interface to be excluded")
	}
	if shouldIncludeInterfaceInFingerprint("Ethernet 3", 0) {
		t.Fatalf("expected down interface to be excluded")
	}
	if !shouldIncludeInterfaceInFingerprint("Ethernet 3", net.FlagUp) {
		t.Fatalf("expected active Ethernet 3 adapter to be included")
	}
	for _, virt := range []string{
		"VMware Network Adapter VMnet1",
		"VMware Network Adapter VMnet8",
		"VirtualBox Host-Only Ethernet Adapter",
		"vEthernet (Default Switch)",
		"Teredo Tunneling Pseudo-Interface",
	} {
		if shouldIncludeInterfaceInFingerprint(virt, net.FlagUp) {
			t.Fatalf("expected isolated virtual adapter %q to be excluded", virt)
		}
	}
	if !isOuterVpnAdapter("Radmin VPN") || !isOuterVpnAdapter("WireGuard Tunnel") || isOuterVpnAdapter("WireGuardPlusCalls") {
		t.Fatalf("unexpected isOuterVpnAdapter classification")
	}
}

func TestClassifyPowerSettingEvent(t *testing.T) {
	if got := classifyPowerSettingEvent(guidConsoleDisplayState, 1, 1); got != "wake" {
		t.Fatalf("display=1 expected wake, got %q", got)
	}
	if got := classifyPowerSettingEvent(guidConsoleDisplayState, 1, 0); got != "display_off" {
		t.Fatalf("display=0 expected display_off, got %q", got)
	}
	if got := classifyPowerSettingEvent(guidConsoleDisplayState, 1, 2); got != "" {
		t.Fatalf("display=2 (dim) expected empty, got %q", got)
	}
	if got := classifyPowerSettingEvent(guidLowPowerEpoch, 1, 1); got != "suspend" {
		t.Fatalf("lowPowerEpoch=1 expected suspend, got %q", got)
	}
	if got := classifyPowerSettingEvent(guidLowPowerEpoch, 1, 0); got != "wake" {
		t.Fatalf("lowPowerEpoch=0 expected wake, got %q", got)
	}
	if got := classifyPowerSettingEvent(guidConsoleDisplayState, 0, 1); got != "" {
		t.Fatalf("dataLen=0 expected empty, got %q", got)
	}
}

func TestIsAdminACLProtectedPathRejectsUnsafePaths(t *testing.T) {
	for _, bad := range []string{"", "relative\\app.exe", `\\server\share\app.exe`, `C:\Program Files\WireGuardPlus\app.exe:ads`} {
		if IsAdminACLProtectedPath(bad) {
			t.Fatalf("expected IsAdminACLProtectedPath(%q) to return false", bad)
		}
	}
	tmpExe := filepath.Join(t.TempDir(), "WireGuardPlus.exe")
	if err := os.WriteFile(tmpExe, []byte("MZ"), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if IsAdminACLProtectedPath(tmpExe) {
		t.Fatalf("expected user-owned writable temp path %q NOT to be treated as Admin-ACL-protected", tmpExe)
	}
}

func TestIsAdminOnlyACLHardening(t *testing.T) {
	sdAdminOnly, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;BA)(A;;FA;;;SY)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString admin-only: %v", err)
	}
	daclAdminOnly, _, err := sdAdminOnly.DACL()
	if err != nil || daclAdminOnly == nil {
		t.Fatalf("DACL admin-only: %v", err)
	}
	if !isAdminOnlyACL(daclAdminOnly, true) {
		t.Fatal("expected admin+SYSTEM DACL with trusted owner to pass")
	}
	// Non-admin owner has implicit WRITE_DAC and MUST fail unconditionally.
	if isAdminOnlyACL(daclAdminOnly, false) {
		t.Fatal("expected untrusted owner to be rejected unconditionally")
	}

	// FILE_DELETE_CHILD (0x40 = DC) granted to Builtin Users (BU) MUST fail.
	sdDelChild, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;BA)(A;;DC;;;BU)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString delete-child: %v", err)
	}
	daclDelChild, _, err := sdDelChild.DACL()
	if err != nil || daclDelChild == nil {
		t.Fatalf("DACL delete-child: %v", err)
	}
	if isAdminOnlyACL(daclDelChild, true) {
		t.Fatal("expected FILE_DELETE_CHILD granted to Users to be rejected")
	}

	// Volume root (e.g. Win11 C:\) allows INHERIT_ONLY (OI)(CI)(IO)(M) and AD for Authenticated Users (AU),
	// while non-root directories MUST still reject them strictly.
	sdWin11Root, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;OICIIO;SDGXGWGR;;;AU)(A;;0x0004;;;AU)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString Win11 root: %v", err)
	}
	daclWin11Root, _, err := sdWin11Root.DACL()
	if err != nil || daclWin11Root == nil {
		t.Fatalf("DACL Win11 root: %v", err)
	}
	if !isAdminOnlyACLMode(daclWin11Root, true, true) {
		t.Fatal("expected Win11-style C:\\ root DACL (IO modify + AD for AU) to pass on volume root")
	}
	if isAdminOnlyACLMode(daclWin11Root, true, false) {
		t.Fatal("expected non-root dir to strictly reject IO modify + AD for AU")
	}

	// Non-type-0 allow ACEs (ACCESS_ALLOWED_OBJECT=5, ACCESS_ALLOWED_CALLBACK=9) MUST fail closed.
	for _, aceType := range []uint8{accessAllowedObject, accessAllowedCallback} {
		// Copy admin-only ACL header and append a synthetic 8-byte ACE header of aceType.
		raw := make([]byte, 64)
		// ACL_REVISION = 2, Sbz1 = 0, AclSize = 16, AceCount = 1, Sbz2 = 0
		raw[0] = 2
		raw[2] = 16
		raw[4] = 1
		// ACE_HEADER at offset 8: AceType, AceFlags=0, AceSize=8
		raw[8] = aceType
		raw[10] = 8
		synthACL := (*windows.ACL)(unsafe.Pointer(&raw[0]))
		if isAdminOnlyACL(synthACL, true) {
			t.Fatalf("expected non-type-0 allow ACE type %d to fail closed", aceType)
		}
	}
}
