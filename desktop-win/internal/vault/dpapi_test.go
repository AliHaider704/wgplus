package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"wgplus-win/internal/config"
)

func TestDPAPIProtectAndStoreRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	stStore, err := NewStoreAt(tmp, true)
	if err != nil {
		t.Fatalf("NewStoreAt failed: %v", err)
	}

	state, err := stStore.Load()
	if err != nil {
		t.Fatalf("initial Load failed: %v", err)
	}
	if state.Settings.SocksUser == "" || state.Settings.SocksPass == "" {
		t.Fatalf("expected auto-generated SOCKS5 credentials on first load")
	}

	secretPriv := "uK8mQ1zR9xP3vL7nB5dF2hJ6kM4pS8tV0wY3cE7gI1o="
	secretMasque := "MASQUE_EC_PRIV_SECRET_XYZ_12345="
	state.Profiles = []config.ServerProfile{
		{
			ID:            "p1",
			Name:          "Test Server",
			PrivateKey:    secretPriv,
			PresharedKey:  "abc123psk=",
			MasqueKey:     secretMasque,
			MasquePeerPub: "masquePeerPub=",
			MasqueIP:      "172.16.0.2/32",
			ClientIP:      "10.0.0.2/32",
			PeerPublicKey: "peerpub=",
			Endpoint:      "1.2.3.4:51820",
		},
	}
	if err := stStore.Save(state); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	rawDisk, err := os.ReadFile(filepath.Join(tmp, "state.json"))
	if err != nil {
		t.Fatalf("ReadFile state.json failed: %v", err)
	}
	if strings.Contains(string(rawDisk), secretPriv) || strings.Contains(string(rawDisk), "abc123psk=") || strings.Contains(string(rawDisk), secretMasque) {
		t.Fatalf("plaintext secret leaked to state.json on disk!")
	}
	if !strings.Contains(string(rawDisk), dpapiPrefix) {
		t.Fatalf("expected dpapi: sealed prefix on disk")
	}

	reloaded, err := stStore.Load()
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if len(reloaded.Profiles) != 1 || reloaded.Profiles[0].PrivateKey != secretPriv || reloaded.Profiles[0].PresharedKey != "abc123psk=" || reloaded.Profiles[0].MasqueKey != secretMasque {
		t.Fatalf("DPAPI decrypt mismatch: %+v", reloaded.Profiles)
	}
	if reloaded.Settings.SocksPass != state.Settings.SocksPass {
		t.Fatalf("SOCKS5 pass DPAPI decrypt mismatch")
	}
}

func TestResolvePortableDataDir(t *testing.T) {
	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "WireGuardPlus.exe")
	dir, port := ResolveDataDir(fakeExe)
	if port {
		t.Fatalf("did not expect portable mode without flag/dir, got %q", dir)
	}

	if err := os.WriteFile(filepath.Join(tmp, "portable.flag"), []byte("1"), 0600); err != nil {
		t.Fatalf("WriteFile portable.flag failed: %v", err)
	}
	dir, port = ResolveDataDir(fakeExe)
	if !port || dir != filepath.Join(tmp, "wgplus-data") {
		t.Fatalf("expected portable dir %q, got dir=%q portable=%v", filepath.Join(tmp, "wgplus-data"), dir, port)
	}
}

func TestPortableEncryptedBackupRoundTrip(t *testing.T) {
	st := config.PersistedState{
		SchemaVersion: 1,
		Settings:      config.DefaultSettings(),
		Profiles: []config.ServerProfile{
			{ID: "x1", Name: "BackupSrv", PrivateKey: "secret-key-xyz"},
		},
	}
	blob, err := ExportEncryptedBackup(st, "my-strong-pass")
	if err != nil {
		t.Fatalf("ExportEncryptedBackup failed: %v", err)
	}
	if strings.Contains(string(blob), "secret-key-xyz") {
		t.Fatalf("plaintext leaked into encrypted backup")
	}
	if _, err := ImportEncryptedBackup(blob, "wrong-pass"); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
	out, err := ImportEncryptedBackup(blob, "my-strong-pass")
	if err != nil {
		t.Fatalf("ImportEncryptedBackup failed: %v", err)
	}
	if len(out.Profiles) != 1 || out.Profiles[0].PrivateKey != "secret-key-xyz" {
		t.Fatalf("backup payload mismatch: %+v", out)
	}
}

func TestVaultProtectedOwnerOnlyDACL(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStoreAt(tmp, false)
	if err != nil {
		t.Fatalf("NewStoreAt: %v", err)
	}
	st := config.PersistedState{
		SchemaVersion: 2,
		Settings:      config.DefaultSettings(),
	}
	if err := store.Save(st); err != nil {
		t.Fatalf("Save: %v", err)
	}

	adv := windows.NewLazySystemDLL("advapi32.dll")
	getAclInfo := adv.NewProc("GetAclInformation")
	getAce := adv.NewProc("GetAce")

	type aclSizeInfo struct {
		AceCount      uint32
		AclBytesInUse uint32
		AclBytesFree  uint32
	}
	type accessAllowedAce struct {
		AceType  uint8
		AceFlags uint8
		AceSize  uint16
		Mask     uint32
		SidStart uint32
	}

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	allowed := map[string]bool{
		tu.User.Sid.String(): true,
		"S-1-5-32-544":       true,
		"S-1-5-18":           true,
	}

	for _, target := range []string{tmp, filepath.Join(tmp, "state.json")} {
		sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", target, err)
		}
		ctrl, _, err := sd.Control()
		if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected SE_DACL_PROTECTED on %s (ctrl=0x%x err=%v)", target, ctrl, err)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil {
			t.Fatalf("expected non-nil DACL on %s", target)
		}
		var info aclSizeInfo
		r1, _, _ := getAclInfo.Call(uintptr(unsafe.Pointer(dacl)), uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 2)
		if r1 == 0 || info.AceCount == 0 {
			t.Fatalf("GetAclInformation failed on %s", target)
		}
		for i := uint32(0); i < info.AceCount; i++ {
			var p unsafe.Pointer
			r2, _, _ := getAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&p)))
			if r2 == 0 || p == nil {
				t.Fatalf("GetAce failed on %s[%d]", target, i)
			}
			ace := (*accessAllowedAce)(p)
			if ace.AceType != 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
			if !allowed[sid] {
				t.Fatalf("unexpected ACE SID %s on %s (Everyone/Users forbidden)", sid, target)
			}
		}
	}
}
