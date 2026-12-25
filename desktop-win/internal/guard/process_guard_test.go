package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestResolveTcpPeerPidAndStrictAllowlist(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()
	srvPort := ln.Addr().(*net.TCPAddr).Port

	pg := NewProcessGuard()
	pg.SetMonitoredPorts(srvPort)

	done := make(chan net.Addr, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		done <- c.RemoteAddr()
		_ = c.Close()
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer cli.Close()

	remoteAddr := <-done
	tcpRemote := remoteAddr.(*net.TCPAddr)

	pid, err := pg.ResolveTcpPeerPid(uint16(tcpRemote.Port))
	if err != nil {
		t.Fatalf("ResolveTcpPeerPid failed: %v", err)
	}
	if pid != uint32(os.Getpid()) {
		t.Fatalf("expected own PID %d, got %d", os.Getpid(), pid)
	}

	// Self PID is always allowed for diagnostics/probes
	lbl, allowed := pg.CheckTcpClient(remoteAddr)
	if !allowed || lbl != "WireGuardPlus-Probe" {
		t.Fatalf("expected self PID allowed as WireGuardPlus-Probe, got lbl=%q allowed=%v", lbl, allowed)
	}

	// Verify allowlist decision helper directly on non-self PID:
	// Arbitrary paths matching a Telegram basename MUST be blocked in strict mode unless registered/signed!
	if pg.isAllowedProcess(999999, `C:\Windows\System32\curl.exe`, "curl.exe") {
		t.Fatalf("expected curl.exe to be blocked in strict mode")
	}
	if pg.isAllowedProcess(999999, `C:\Users\Victim\AppData\Local\Temp\Telegram.exe`, "Telegram.exe") {
		t.Fatalf("expected spoofed unsigned Temp\\Telegram.exe to be blocked in strict mode")
	}

	// Discovered / user-approved client paths are allowed cleanly
	pg.AllowExecutablePath(`D:\Apps\TelegramPortable\Telegram.exe`)
	pg.AllowExecutablePath(`D:\Apps\AyuGram\AyuGram.exe`)
	pg.AllowExecutablePath(`D:\Apps\64Gram\64Gram.exe`)
	pg.AllowExecutablePath(`C:\Program Files\WindowsApps\Unigram\Unigram.exe`)
	if !pg.isAllowedProcess(999999, `D:\Apps\TelegramPortable\Telegram.exe`, "Telegram.exe") {
		t.Fatalf("expected registered Telegram.exe path to be allowed")
	}
	if !pg.isAllowedProcess(999999, `D:\Apps\AyuGram\AyuGram.exe`, "AyuGram.exe") {
		t.Fatalf("expected registered AyuGram.exe path to be allowed")
	}
	if !pg.isAllowedProcess(999999, `D:\Apps\64Gram\64Gram.exe`, "64Gram.exe") {
		t.Fatalf("expected registered 64Gram.exe path to be allowed")
	}
	if !pg.isAllowedProcess(999999, `C:\Program Files\WindowsApps\Unigram\Unigram.exe`, "Unigram.exe") {
		t.Fatalf("expected registered Unigram.exe path to be allowed")
	}

	// Verify log_only permits custom tools cleanly
	pg.SetMode("log_only")
	if !pg.isAllowedProcess(999999, `C:\Windows\System32\curl.exe`, "curl.exe") {
		t.Fatalf("expected log_only mode to permit curl.exe")
	}
	if len(pg.Events()) == 0 || !strings.EqualFold(pg.Events()[0].Protocol, "TCP") {
		t.Fatalf("expected recorded guard event, got %+v", pg.Events())
	}
}

func TestResolveUdpPeerPidSupportsIPv4AndIPv6(t *testing.T) {
	pg := NewProcessGuard()

	pc4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp4 failed: %v", err)
	}
	defer pc4.Close()
	port4 := uint16(pc4.LocalAddr().(*net.UDPAddr).Port)
	pid4, err := pg.ResolveUdpPeerPid(port4)
	if err != nil {
		t.Fatalf("ResolveUdpPeerPid IPv4 failed: %v", err)
	}
	if pid4 != uint32(os.Getpid()) {
		t.Fatalf("IPv4 UDP owner mismatch: got %d want %d", pid4, os.Getpid())
	}

	pc6, err := net.ListenPacket("udp6", "[::]:0")
	if err == nil {
		defer pc6.Close()
		port6 := uint16(pc6.LocalAddr().(*net.UDPAddr).Port)
		pid6, err := pg.ResolveUdpPeerPid(port6)
		if err != nil {
			t.Fatalf("ResolveUdpPeerPid IPv6 dual-stack failed: %v", err)
		}
		if pid6 != uint32(os.Getpid()) {
			t.Fatalf("IPv6 UDP owner mismatch: got %d want %d", pid6, os.Getpid())
		}
	}
}

func TestStrictGuardRejectsSignedNonTelegramLolbinAndAllowsRealTelegram(t *testing.T) {
	pg := NewProcessGuard()

	const curlSrc = `C:\Windows\System32\curl.exe`
	if data, err := os.ReadFile(curlSrc); err == nil {
		spoofPath := filepath.Join(t.TempDir(), "Telegram.exe")
		if wErr := os.WriteFile(spoofPath, data, 0o755); wErr != nil {
			t.Fatalf("failed to stage spoofed binary: %v", wErr)
		}
		if pg.isAllowedProcess(99999, spoofPath, "Telegram.exe") {
			t.Fatalf("expected Microsoft-signed curl.exe copied as %q to be BLOCKED in strict mode", spoofPath)
		}
	}

	if appData := os.Getenv("APPDATA"); appData != "" {
		realTg := filepath.Join(appData, "Telegram Desktop", "Telegram.exe")
		if _, err := os.Stat(realTg); err == nil {
			signer, ok := extractAuthenticodeSignerName(realTg)
			if !ok || !strings.Contains(strings.ToLower(signer), "telegram") {
				t.Fatalf("expected Telegram.exe signer containing 'telegram', got ok=%v signer=%q", ok, signer)
			}
			if !verifyAuthenticodeFile(realTg) {
				t.Fatalf("expected real Telegram.exe at %q to pass Authenticode publisher verification", realTg)
			}
		}
	}
}

func TestDefaultAllowedTelegramForksRecognized(t *testing.T) {
	pg := NewProcessGuard()
	expected := []string{
		"telegram.exe",
		"ayugram.exe",
		"64gram.exe",
		"unigram.exe",
		"forkgram.exe",
		"kotatogram.exe",
		"materialgram.exe",
		"exteragram.exe",
		"cherrygram.exe",
		"ime.exe",
		"nicegram.exe",
	}
	for _, exe := range expected {
		if !pg.allowedNames[exe] {
			t.Fatalf("expected %q to be in default allowlisted fork names", exe)
		}
	}
	for _, pub := range []string{"exteraGram", "Cherrygram", "materialgram", "Nicegram", "iMe Messenger"} {
		if !isTrustedTelegramPublisher(pub, `C:\Apps\client.exe`) {
			t.Fatalf("expected publisher %q to be trusted", pub)
		}
	}
	for _, spoofPub := range []string{"Sublime HQ Pty Ltd", "Prime Video", "Mimecast Services", "Time Inc", "Microsoft Corporation"} {
		if isTrustedTelegramPublisher(spoofPub, `C:\Users\Victim\AppData\Local\Temp\windowsapps\Telegram.exe`) {
			t.Fatalf("expected publisher %q in spoofed path to be REJECTED", spoofPub)
		}
	}
	if !isTrustedTelegramPublisher("Microsoft Corporation", `C:\Program Files\WindowsApps\TelegramMessengerLLP.TelegramDesktop_5.0_x64__t4vj0pshhgkwm\Telegram.exe`) {
		t.Fatal("expected legitimate WindowsApps Telegram Store binary to be trusted")
	}

	const curlSrc = `C:\Windows\System32\curl.exe`
	if data, err := os.ReadFile(curlSrc); err == nil {
		fakeStoreDir := filepath.Join(t.TempDir(), "windowsapps")
		if err := os.MkdirAll(fakeStoreDir, 0o755); err == nil {
			fakeStoreExe := filepath.Join(fakeStoreDir, "Telegram.exe")
			if wErr := os.WriteFile(fakeStoreExe, data, 0o755); wErr == nil {
				if pg.isAllowedProcess(99999, fakeStoreExe, "Telegram.exe") {
					t.Fatalf("expected spoofed Temp\\windowsapps\\Telegram.exe signed by Microsoft to be BLOCKED")
				}
			}
		}
	}
}

func TestAuthenticodeCacheInvalidatesOnFileChangeAndNeverPinsPath(t *testing.T) {
	pg := NewProcessGuard()
	fPath := filepath.Join(t.TempDir(), "Telegram.exe")
	if err := os.WriteFile(fPath, []byte("unsigned-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}
	norm := strings.ToLower(filepath.Clean(fPath))

	if pg.verifyAuthenticodeCached(fPath, norm) {
		t.Fatal("expected unsigned v1 to fail Authenticode verification")
	}
	if pg.allowedPaths[norm] {
		t.Fatal("verifyAuthenticodeCached must not mutate allowedPaths")
	}
	firstEnt, ok := pg.verifiedSigCache[norm]
	if !ok || firstEnt.valid || firstEnt.sha256Hex == "" {
		t.Fatalf("expected cached invalid entry with sha256 for v1, got ok=%v ent=%+v", ok, firstEnt)
	}

	// Simulate same-size replacement while preserving exact mtime via Chtimes (stomp bypass test).
	st1, err := os.Stat(fPath)
	if err != nil {
		t.Fatalf("Stat v1: %v", err)
	}
	if err := os.WriteFile(fPath, []byte("unsigned-vX"), 0o755); err != nil {
		t.Fatalf("WriteFile vX: %v", err)
	}
	_ = os.Chtimes(fPath, st1.ModTime(), st1.ModTime())

	if pg.verifyAuthenticodeCached(fPath, norm) {
		t.Fatal("expected same-size Chtimes-stomped file to fail")
	}
	stompedEnt := pg.verifiedSigCache[norm]
	if stompedEnt.sha256Hex == firstEnt.sha256Hex {
		t.Fatalf("expected sha256 cache entry to refresh even when size and mtime matched")
	}

	// Simulate file replacement on disk (different size and mtime)
	if err := os.WriteFile(fPath, []byte("unsigned-v2-different-size"), 0o755); err != nil {
		t.Fatalf("WriteFile v2: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(fPath, future, future)

	if pg.verifyAuthenticodeCached(fPath, norm) {
		t.Fatal("expected modified unsigned v2 to re-evaluate and fail")
	}
	secondEnt := pg.verifiedSigCache[norm]
	if secondEnt.size == stompedEnt.size && secondEnt.modUnixNano == stompedEnt.modUnixNano {
		t.Fatalf("expected cache entry to refresh after file change: prev=%+v second=%+v", stompedEnt, secondEnt)
	}
}

func TestVerifiedProcCacheMemoizesRunningPidAndInvalidatesOnChange(t *testing.T) {
	pg := NewProcessGuard()
	fPath := filepath.Join(t.TempDir(), "Telegram.exe")
	if err := os.WriteFile(fPath, []byte("unsigned-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	norm := strings.ToLower(filepath.Clean(fPath))
	st, err := os.Stat(fPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	const pid = uint32(42424)
	pg.mu.Lock()
	pg.procCache[pid] = cachedProcEntry{
		exePath:    fPath,
		baseName:   "Telegram.exe",
		createTime: 987654321,
		expiresAt:  time.Now().Add(1 * time.Minute),
	}
	pg.verifiedProcCache[pid] = procSigCacheEntry{
		createTime:  987654321,
		normPath:    norm,
		modUnixNano: st.ModTime().UnixNano(),
		size:        st.Size(),
		verifiedAt:  time.Now(),
		valid:       true,
	}
	pg.mu.Unlock()

	// Alive matching PID identity + unchanged stat uses fast PID cache without re-hashing disk file.
	if !pg.verifyAuthenticodeCachedForPid(pid, fPath, norm) {
		t.Fatalf("expected alive PID cache hit to return memoized validity without per-accept disk rehash")
	}

	// Changing process createTime (PID reuse / relaunch) must invalidate the PID cache and re-verify file.
	pg.mu.Lock()
	ent := pg.procCache[pid]
	ent.createTime = 987654999
	pg.procCache[pid] = ent
	pg.mu.Unlock()
	if pg.verifyAuthenticodeCachedForPid(pid, fPath, norm) {
		t.Fatalf("expected PID createTime change to bypass stale PID cache and fail unsigned file")
	}
}

func TestCheckUdpPeerWithLocalClientAndVerifyAuthenticodeLocked(t *testing.T) {
	pg := NewProcessGuard()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp4 failed: %v", err)
	}
	defer pc.Close()
	ua := pc.LocalAddr().(*net.UDPAddr)
	if !pg.CheckUdpPeer(ua, "local-client") {
		t.Fatalf("expected self PID UDP peer with expectedLabel=local-client to be allowed")
	}
	if pg.CheckUdpPeer(&net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}, "local-client") {
		t.Fatal("expected non-loopback UDP peer to be rejected")
	}

	tmpDir := t.TempDir()
	unsigned := filepath.Join(tmpDir, "unsigned.exe")
	if err := os.WriteFile(unsigned, []byte("MZnot-signed"), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if sha, ok := verifyAuthenticodeLocked(unsigned, strings.ToLower(unsigned)); ok || sha == "" {
		t.Fatalf("expected unsigned file rejected with computed sha256, got ok=%v sha=%q", ok, sha)
	}
	if _, ok := verifyAuthenticodeLocked(tmpDir, strings.ToLower(tmpDir)); ok {
		t.Fatal("expected directory path rejected by verifyAuthenticodeLocked")
	}
	if _, ok := verifyAuthenticodeLocked("", ""); ok {
		t.Fatal("expected empty path rejected by verifyAuthenticodeLocked")
	}
	// Verify junction/reparse point rejection if we can detect a symlink or directory reparse.
	linkPath := filepath.Join(tmpDir, "link.exe")
	if err := os.Symlink(unsigned, linkPath); err == nil {
		if _, ok := verifyAuthenticodeLocked(linkPath, strings.ToLower(linkPath)); ok {
			t.Fatal("expected symlink/reparse point rejected by verifyAuthenticodeLocked")
		}
	}
}

func TestVerifyAuthenticodeLocked83AndSecurity(t *testing.T) {
	root := t.TempDir()
	subDir := filepath.Join(root, "long_dir_name_for_83_test")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	payload := []byte("MZnot-signed-83")
	sum := sha256.Sum256(payload)
	wantSha := hex.EncodeToString(sum[:])

	longPath := filepath.Join(subDir, "wgplus..v2.exe")
	if err := os.WriteFile(longPath, payload, 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Run("rejects_unsafe_paths", func(t *testing.T) {
		traversal := subDir + `\..\` + filepath.Base(subDir) + `\wgplus..v2.exe`
		if sha, ok := verifyAuthenticodeLocked(traversal, strings.ToLower(traversal)); ok || sha != "" {
			t.Fatalf("expected '..' path rejected before hashing, got ok=%v sha=%q", ok, sha)
		}
		if sha, ok := verifyAuthenticodeLocked(longPath, strings.ToLower(traversal)); ok || sha != "" {
			t.Fatalf("expected '..' normPath rejected before hashing, got ok=%v sha=%q", ok, sha)
		}
		ads := longPath + ":ads"
		if sha, ok := verifyAuthenticodeLocked(ads, strings.ToLower(ads)); ok || sha != "" {
			t.Fatalf("expected ADS path rejected before hashing, got ok=%v sha=%q", ok, sha)
		}
		if sha, ok := verifyAuthenticodeLocked(longPath, strings.ToLower(ads)); ok || sha != "" {
			t.Fatalf("expected ADS normPath rejected before hashing, got ok=%v sha=%q", ok, sha)
		}
		unc := `\\server\share\wgplus..v2.exe`
		if sha, ok := verifyAuthenticodeLocked(unc, strings.ToLower(unc)); ok || sha != "" {
			t.Fatalf("expected UNC path rejected before hashing, got ok=%v sha=%q", ok, sha)
		}
		if sha, ok := verifyAuthenticodeLocked(longPath, strings.ToLower(unc)); ok || sha != "" {
			t.Fatalf("expected UNC normPath rejected before hashing, got ok=%v sha=%q", ok, sha)
		}
		linkPath := filepath.Join(root, "link.exe")
		if err := os.Symlink(longPath, linkPath); err == nil {
			if sha, ok := verifyAuthenticodeLocked(linkPath, strings.ToLower(linkPath)); ok || sha != "" {
				t.Fatalf("expected symlink rejected before hashing, got ok=%v sha=%q", ok, sha)
			}
			if sha, ok := verifyAuthenticodeLocked(longPath, strings.ToLower(linkPath)); ok || sha != "" {
				t.Fatalf("expected symlink normPath rejected before hashing, got ok=%v sha=%q", ok, sha)
			}
		}
		juncDir := filepath.Join(root, "junc_dir")
		if err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncDir, subDir).Run(); err == nil {
			t.Cleanup(func() { _ = os.Remove(juncDir) })
			juncExe := filepath.Join(juncDir, "wgplus..v2.exe")
			if sha, ok := verifyAuthenticodeLocked(juncExe, strings.ToLower(juncExe)); ok || sha != "" {
				t.Fatalf("expected junction ancestor rejected before hashing, got ok=%v sha=%q", ok, sha)
			}
			if sha, ok := verifyAuthenticodeLocked(juncExe, strings.ToLower(longPath)); ok || sha != "" {
				t.Fatalf("expected junction exePath with real normPath rejected before hashing, got ok=%v sha=%q", ok, sha)
			}
		}
	})

	t.Run("accepts_real_83_short_path_for_handle_match", func(t *testing.T) {
		u16, err := windows.UTF16PtrFromString(longPath)
		if err != nil {
			t.Fatalf("UTF16PtrFromString: %v", err)
		}
		buf := make([]uint16, len(longPath)+windows.MAX_PATH)
		n, err := windows.GetShortPathName(u16, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) >= len(buf) {
			t.Fatalf("GetShortPathName(%q) failed: n=%d err=%v", longPath, n, err)
		}
		shortPath := windows.UTF16ToString(buf[:n])
		if strings.EqualFold(filepath.Clean(shortPath), filepath.Clean(longPath)) {
			t.Skip("host volume has 8.3 short-name generation disabled; real 8.3 coverage verified on windows-latest CI (RUNNER~1)")
		}
		sha, ok := verifyAuthenticodeLocked(shortPath, strings.ToLower(shortPath))
		if ok {
			t.Fatalf("expected unsigned 8.3 binary %q to fail Authenticode signature check", shortPath)
		}
		if sha != wantSha {
			t.Fatalf("expected 8.3 binary %q to pass final handle path match and hash %q, got %q", shortPath, wantSha, sha)
		}
	})
}

