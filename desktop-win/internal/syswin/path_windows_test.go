package syswin

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func shortPathForSyswinTest(t *testing.T, longPath string) string {
	t.Helper()
	u16, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%q): %v", longPath, err)
	}
	buf := make([]uint16, len(longPath)+windows.MAX_PATH)
	n, err := windows.GetShortPathName(u16, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Fatalf("GetShortPathName(%q) failed: n=%d err=%v", longPath, n, err)
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.GetShortPathName(u16, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) >= len(buf) {
			t.Fatalf("GetShortPathName retry(%q) failed: n=%d err=%v", longPath, n, err)
		}
	}
	return windows.UTF16ToString(buf[:n])
}

func canonicalLongPathForTest(t *testing.T, p string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", p, err)
	}
	return filepath.Clean(StripExtendedPrefixWin(resolved))
}

func TestStripExtendedPrefixWin(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`\\?\UNC\fileserver\share\app.exe`, `\\fileserver\share\app.exe`},
		{`\\?\unc\fileserver\share\app.exe`, `\\fileserver\share\app.exe`},
		{`\\?\C:\Program Files\WireGuardPlus\app.exe`, `C:\Program Files\WireGuardPlus\app.exe`},
		{`C:\Program Files\WireGuardPlus\app.exe`, `C:\Program Files\WireGuardPlus\app.exe`},
		{`\\fileserver\share\app.exe`, `\\fileserver\share\app.exe`},
		{``, ``},
	}
	for _, tc := range cases {
		if got := StripExtendedPrefixWin(tc.in); got != tc.want {
			t.Fatalf("StripExtendedPrefixWin(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExpandLongPathWinFailClosed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does_not_exist.exe")
	for _, bad := range []string{"", "   ", "\x00", missing, `C:\bad` + "\x00" + `path.exe`} {
		if got, ok := ExpandLongPathWin(bad); ok || got != "" {
			t.Fatalf("ExpandLongPathWin(%q) = (%q, %v), want (\"\", false)", bad, got, ok)
		}
	}
	realFile := filepath.Join(t.TempDir(), "normal_binary.exe")
	if err := os.WriteFile(realFile, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	want := canonicalLongPathForTest(t, realFile)
	expanded, ok := ExpandLongPathWin(`\\?\` + realFile)
	if !ok || !strings.EqualFold(expanded, want) {
		t.Fatalf("ExpandLongPathWin(\\\\?\\real) = (%q, %v), want %q", expanded, ok, want)
	}
}

func TestHasReparsePointInChainFailClosed(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real_dir")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	realFile := filepath.Join(realDir, "app.exe")
	if err := os.WriteFile(realFile, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !HasReparsePointInChain("") {
		t.Fatal("expected empty path rejected by HasReparsePointInChain")
	}
	if !HasReparsePointInChain("   ") {
		t.Fatal("expected whitespace path rejected by HasReparsePointInChain")
	}
	if !HasReparsePointInChain(filepath.Join(root, "missing.exe")) {
		t.Fatal("expected missing path rejected by HasReparsePointInChain")
	}
	if HasReparsePointInChain(realFile) {
		t.Fatalf("expected regular file %q to pass HasReparsePointInChain", realFile)
	}

	testedReparse := false
	linkFile := filepath.Join(root, "link.exe")
	if err := os.Symlink(realFile, linkFile); err == nil {
		testedReparse = true
		if !HasReparsePointInChain(linkFile) {
			t.Fatalf("expected symlink %q rejected by HasReparsePointInChain", linkFile)
		}
	}
	juncDir := filepath.Join(root, "junc_dir")
	if err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncDir, realDir).Run(); err == nil {
		t.Cleanup(func() { _ = os.Remove(juncDir) })
		testedReparse = true
		juncFile := filepath.Join(juncDir, "app.exe")
		if !HasReparsePointInChain(juncFile) {
			t.Fatalf("expected path under directory junction %q rejected by HasReparsePointInChain", juncFile)
		}
	}
	if !testedReparse {
		t.Skip("host environment disallowed creating both symlinks and junctions")
	}
}

func TestExpandLongPathWin83ShortPath(t *testing.T) {
	subDir := filepath.Join(t.TempDir(), "long_dir_name_for_83_test")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	longPath := filepath.Join(subDir, "wgplus..v2.exe")
	if err := os.WriteFile(longPath, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	want := canonicalLongPathForTest(t, longPath)
	shortPath := shortPathForSyswinTest(t, longPath)
	if strings.EqualFold(filepath.Clean(shortPath), want) {
		t.Skip("host volume has 8.3 short-name generation disabled; real 8.3 coverage verified on windows-latest CI (RUNNER~1)")
	}
	got, ok := ExpandLongPathWin(shortPath)
	if !ok {
		t.Fatalf("ExpandLongPathWin(%q) failed", shortPath)
	}
	if !strings.EqualFold(got, want) {
		t.Fatalf("ExpandLongPathWin(%q) = %q, want %q", shortPath, got, want)
	}
	if HasReparsePointInChain(shortPath) {
		t.Fatalf("expected genuine 8.3 path %q not to be flagged as a reparse point", shortPath)
	}
}
