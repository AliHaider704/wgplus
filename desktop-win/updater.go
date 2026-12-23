package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/net/proxy"
	"golang.org/x/sys/windows"
	"wgbridge"
	"wgplus-win/internal/syswin"
	"wgplus-win/internal/vault"
)

// AppVersion must match the release tag (without "v") of this build.
const AppVersion = "2.1.3"

// GetAppVersion returns the running desktop app version string.
func (a *App) GetAppVersion() string {
	return AppVersion
}

const (
	releasesAPI           = "https://api.github.com/repos/AliHaider704/wgplus/releases/"
	allowedDownloadPrefix = "https://github.com/AliHaider704/wgplus/releases/download/"
	windowsAssetNm        = "WireGuardPlus-Windows-x64.exe"
	windowsSumsAssetNm    = "SHA256SUMS-windows.txt"
	windowsSumsSigAssetNm = "SHA256SUMS-windows.txt.sig"
	// Offline-signed release manifest public keys (backup key stays embedded in v2.0.3+ for disaster recovery).
	updaterEd25519PrimaryPubHex = "7754522d3d13afdcf099a8b7f0b6bf4fdd53a73d1edb2f346df3fbc4e6b81660"
	updaterEd25519BackupPubHex  = "29bdbf62b4ffd4036299415a9f874346877ea01628dd532c8265d5e2445c068b"
	lastSeenFile                = "last_seen_version"
	runningInstanceFile         = "running_instance.json"
	runningLockFile             = "running.lock"
	minValidExeBytes            = 2 * 1024 * 1024
	maxValidExeBytes            = 256 * 1024 * 1024
)

// ReleaseNotes holds bilingual bullet lists parsed from a release body.
// Convention: bullets after a line containing "[AR]" are Arabic.
type ReleaseNotes struct {
	Version  string   `json:"version"`
	NotesEN  []string `json:"notesEn"`
	NotesAR  []string `json:"notesAr"`
	Download string   `json:"download"`
	Page     string   `json:"page"`
}

// UpdateInfo is returned to the frontend. Available=false when up to date or offline.
type UpdateInfo struct {
	Available bool `json:"available"`
	CheckedOk bool `json:"checkedOk"`
	ReleaseNotes
}

func (a *App) buildUpdaterHTTPClients() []*http.Client {
	clients := []*http.Client{{Timeout: 8 * time.Second}}
	if wgbridge.IsRunning() {
		port := wgbridge.GetActivePort()
		if port > 0 {
			a.mu.Lock()
			auth := a.state.Settings.SocksAuthEnabled
			user := a.state.Settings.SocksUser
			pass := a.state.Settings.SocksPass
			a.mu.Unlock()
			var authCfg *proxy.Auth
			if auth && strings.TrimSpace(user) != "" {
				authCfg = &proxy.Auth{User: user, Password: pass}
			}
			if dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), authCfg, proxy.Direct); err == nil {
				tr := &http.Transport{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						return dialer.Dial(network, addr)
					},
				}
				clients = append(clients, &http.Client{Timeout: 10 * time.Second, Transport: tr})
			}
		}
	}
	return clients
}

func fetchReleaseWithClient(c *http.Client, path string) (*ReleaseNotes, error) {
	return fetchReleaseFromURL(c, releasesAPI+path)
}

func fetchReleaseFromURL(c *http.Client, fullURL string) (*ReleaseNotes, error) {
	req, _ := http.NewRequest("GET", fullURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "WireGuardPlus/"+AppVersion)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("github status %d", resp.StatusCode)
	}
	var r struct {
		Tag    string `json:"tag_name"`
		Body   string `json:"body"`
		URL    string `json:"html_url"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	n := &ReleaseNotes{Version: strings.TrimPrefix(r.Tag, "v"), Page: r.URL, Download: r.URL}
	for _, a := range r.Assets {
		if a.Name == windowsAssetNm {
			n.Download = a.URL
		}
	}
	n.NotesEN, n.NotesAR = parseNotes(r.Body)
	return n, nil
}

func fetchLatestViaRedirect(c *http.Client) (*ReleaseNotes, error) {
	return fetchLatestViaRedirectURL(c, "https://github.com/AliHaider704/wgplus/releases/latest")
}

func fetchLatestViaRedirectURL(c *http.Client, latestURL string) (*ReleaseNotes, error) {
	noRedirectClient := &http.Client{
		Timeout:   c.Timeout,
		Transport: c.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequest("GET", latestURL, nil)
	req.Header.Set("User-Agent", "WireGuardPlus/"+AppVersion)
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	idx := strings.LastIndex(loc, "/tag/v")
	if idx < 0 {
		return nil, fmt.Errorf("no tag redirect (status %d)", resp.StatusCode)
	}
	ver := strings.TrimSpace(strings.TrimPrefix(loc[idx+len("/tag/v"):], "v"))
	if ver == "" {
		return nil, fmt.Errorf("empty version in redirect")
	}
	return &ReleaseNotes{
		Version:  ver,
		Page:     "https://github.com/AliHaider704/wgplus/releases/tag/v" + ver,
		Download: "https://github.com/AliHaider704/wgplus/releases/download/v" + ver + "/" + windowsAssetNm,
	}, nil
}

func fetchRelease(path string, clients ...*http.Client) (*ReleaseNotes, error) {
	if len(clients) == 0 {
		clients = []*http.Client{{Timeout: 8 * time.Second}}
	}
	var lastErr error
	for _, c := range clients {
		if n, err := fetchReleaseWithClient(c, path); err == nil {
			return n, nil
		} else {
			lastErr = err
		}
	}
	if path == "latest" {
		for _, c := range clients {
			if n, err := fetchLatestViaRedirect(c); err == nil {
				return n, nil
			} else {
				lastErr = err
			}
		}
	}
	return nil, lastErr
}

func parseNotes(body string) (en, ar []string) {
	inAR := false
	for _, ln := range strings.Split(body, "\n") {
		s := strings.TrimSpace(ln)
		if strings.Contains(s, "[AR]") {
			inAR = true
			continue
		}
		if strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "* ") {
			item := strings.TrimSpace(strings.ReplaceAll(s[2:], "**", ""))
			if inAR {
				ar = append(ar, item)
			} else {
				en = append(en, item)
			}
		}
	}
	if len(ar) == 0 {
		ar = en
	}
	return
}

func parseStrictSemver3(s string) ([3]int, bool) {
	var out [3]int
	trimmed := strings.TrimSpace(s)
	parts := strings.Split(trimmed, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return out, false
	}
	for i, part := range parts {
		if part == "" {
			return out, false
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

func versionNewer(a, b string) bool {
	pa, okA := parseStrictSemver3(a)
	pb, okB := parseStrictSemver3(b)
	if !okA || !okB {
		return false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

// CheckForUpdate fetches the latest release. Fails open (Available=false) when offline.
func (a *App) CheckForUpdate() UpdateInfo {
	n, err := fetchRelease("latest", a.buildUpdaterHTTPClients()...)
	if err != nil {
		return UpdateInfo{}
	}
	if !versionNewer(n.Version, AppVersion) {
		return UpdateInfo{Available: false, CheckedOk: true}
	}
	return UpdateInfo{Available: true, CheckedOk: true, ReleaseNotes: *n}
}

// GetWhatsNew returns notes for the running version once after each update, else nil.
func (a *App) GetWhatsNew() *ReleaseNotes {
	p := filepath.Join(a.store.DataDir(), lastSeenFile)
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == AppVersion {
		return nil
	}
	n, err := fetchRelease("tags/v"+AppVersion, a.buildUpdaterHTTPClients()...)
	if err != nil {
		return nil // retry next launch
	}
	return n
}

// AckWhatsNew records that the current version's notes were shown.
func (a *App) AckWhatsNew() {
	_ = os.WriteFile(filepath.Join(a.store.DataDir(), lastSeenFile), []byte(AppVersion), 0o600)
}

type runningInstanceMeta struct {
	PID     uint32 `json:"pid"`
	ExePath string `json:"exePath"`
	Version string `json:"version"`
}

func (a *App) acquireRunningLock() error {
	if a.store == nil {
		return nil
	}
	lockPath := filepath.Join(a.store.DataDir(), runningLockFile)
	pPtr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		pPtr,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ, // no write or delete share while running
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return err
	}
	var bhfi windows.ByHandleFileInformation
	if infoErr := windows.GetFileInformationByHandle(h, &bhfi); infoErr != nil {
		_ = windows.CloseHandle(h)
		return infoErr
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return errors.New("running.lock must not be a reparse point or directory")
	}
	meta := runningInstanceMeta{
		PID:     uint32(os.Getpid()),
		Version: AppVersion,
	}
	if exePath, eErr := os.Executable(); eErr == nil {
		meta.ExePath = filepath.Clean(exePath)
	}
	raw, mErr := json.Marshal(meta)
	if mErr != nil {
		_ = windows.CloseHandle(h)
		return mErr
	}
	if _, err := windows.SetFilePointer(h, 0, nil, windows.FILE_BEGIN); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	var written uint32
	if err := windows.WriteFile(h, raw, &written, nil); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if err := windows.SetEndOfFile(h); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if err := windows.FlushFileBuffers(h); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	a.runningLockMu.Lock()
	if a.runningLockHandle != 0 && a.runningLockHandle != windows.InvalidHandle {
		_ = windows.CloseHandle(a.runningLockHandle)
	}
	a.runningLockHandle = h
	a.runningLockMu.Unlock()
	return nil
}

func (a *App) releaseRunningLock() {
	a.runningLockMu.Lock()
	h := a.runningLockHandle
	a.runningLockHandle = 0
	a.runningLockMu.Unlock()
	if h != 0 && h != windows.InvalidHandle {
		_ = windows.CloseHandle(h)
	}
	if a.store != nil {
		_ = os.Remove(filepath.Join(a.store.DataDir(), runningLockFile))
	}
}

func isSafeLocalExePath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || strings.HasPrefix(trimmed, `\\`) || !filepath.IsAbs(trimmed) {
		return false
	}
	if len(trimmed) > 2 && strings.ContainsRune(trimmed[2:], ':') {
		return false
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return false
		}
	}
	clean := filepath.Clean(trimmed)
	cur := clean
	for {
		u16, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return false
		}
		attrs, err := windows.GetFileAttributes(u16)
		if err != nil {
			return false
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
		parent := filepath.Dir(cur)
		if parent == cur || parent == "." || parent == `\` {
			break
		}
		cur = parent
	}
	resolved, err := filepath.EvalSymlinks(clean)
	return err == nil && strings.EqualFold(filepath.Clean(resolved), clean)
}

func isValidPEFileSizeAndMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() < minValidExeBytes || st.Size() > maxValidExeBytes {
		return false
	}
	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return hdr[0] == 'M' && hdr[1] == 'Z'
}

func copyFileBytesExclusiveSynced(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// renameHandleInPlace renames an already-open file handle via SetFileInformationByHandle
// (FileRenameInfo) so verification and replacement stay bound to the exact locked inode.
func renameHandleInPlace(h windows.Handle, newPath string) error {
	u16, err := windows.UTF16FromString(newPath)
	if err != nil {
		return err
	}
	if len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1] // FILE_RENAME_INFO.FileName is counted in bytes without null terminator
	}
	nameBytes := len(u16) * 2
	// Layout on 64-bit Windows: Flags/ReplaceIfExists (4) + pad (4) + RootDirectory (8) + FileNameLength (4) + FileName (nameBytes).
	const hdrLen = 20
	buf := make([]byte, hdrLen+nameBytes)
	buf[0] = 1 // ReplaceIfExists = TRUE
	buf[16] = byte(nameBytes)
	buf[17] = byte(nameBytes >> 8)
	buf[18] = byte(nameBytes >> 16)
	buf[19] = byte(nameBytes >> 24)
	for i, ch := range u16 {
		buf[hdrLen+i*2] = byte(ch)
		buf[hdrLen+i*2+1] = byte(ch >> 8)
	}
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &buf[0], uint32(len(buf)))
}

// verifyAndReplaceHandleLocked opens tmpPath with GENERIC_READ|DELETE and FILE_SHARE_READ
// ONLY (no write, no delete share), verifies reparse/size/MZ/SHA-256 directly from that locked
// handle, and renames the locked handle into targetExe atomically via SetFileInformationByHandle
// with rollback on failure (never falling back to symlink-following copy/truncate, UU-B3).
func verifyAndReplaceHandleLocked(targetExe, tmpPath, expectedHash string) error {
	cleanTarget := filepath.Clean(targetExe)
	pPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	h, err := windows.CreateFile(
		pPtr,
		windows.GENERIC_READ|windows.DELETE,
		windows.FILE_SHARE_READ, // NO FILE_SHARE_WRITE, NO FILE_SHARE_DELETE
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil || h == 0 || h == windows.InvalidHandle {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed locking staged update handle: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = windows.CloseHandle(h)
		}
	}()

	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return err
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return errors.New("staged update must not be a directory or reparse point")
	}
	sz := (int64(bhfi.FileSizeHigh) << 32) | int64(bhfi.FileSizeLow)
	if sz < minValidExeBytes {
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return errors.New("downloaded binary too small")
	}
	if sz > maxValidExeBytes {
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return errors.New("downloaded binary exceeds maximum allowed size")
	}

	hasher := sha256.New()
	var buf [64 * 1024]byte
	var hdr [2]byte
	var total int64
	for {
		var n uint32
		rErr := windows.ReadFile(h, buf[:], &n, nil)
		if n > 0 {
			if total == 0 {
				hdr[0] = buf[0]
				if n >= 2 {
					hdr[1] = buf[1]
				}
			} else if total == 1 {
				hdr[1] = buf[0]
			}
			total += int64(n)
			if total > maxValidExeBytes {
				_ = windows.CloseHandle(h)
				closed = true
				_ = os.Remove(tmpPath)
				return errors.New("downloaded binary exceeds maximum allowed size")
			}
			_, _ = hasher.Write(buf[:n])
		}
		if rErr == io.EOF || (rErr == nil && n == 0) {
			break
		}
		if rErr != nil {
			_ = windows.CloseHandle(h)
			closed = true
			_ = os.Remove(tmpPath)
			return rErr
		}
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return errors.New("downloaded file is not a valid Windows executable")
	}
	gotHash := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(gotHash, expectedHash) {
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return fmt.Errorf("update SHA-256 mismatch: got %s, want %s", gotHash, expectedHash)
	}

	oldPath := cleanTarget + ".old"
	_ = os.Remove(oldPath)
	if _, err := os.Stat(oldPath); err == nil {
		oldPath = fmt.Sprintf("%s.old.%d", cleanTarget, time.Now().UnixNano())
	}
	movedOld := false
	if _, err := os.Stat(cleanTarget); err == nil {
		if rErr := os.Rename(cleanTarget, oldPath); rErr != nil {
			_ = windows.CloseHandle(h)
			closed = true
			_ = os.Remove(tmpPath)
			return fmt.Errorf("failed moving existing executable out of the way: %w", rErr)
		}
		movedOld = true
	}
	if rErr := renameHandleInPlace(h, cleanTarget); rErr != nil {
		if movedOld {
			_ = os.Rename(oldPath, cleanTarget)
		}
		_ = windows.CloseHandle(h)
		closed = true
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed renaming verified handle into target path: %w", rErr)
	}
	_ = os.Remove(oldPath)
	return nil
}

func (a *App) recordRunningInstance() {
	if a.store == nil {
		return
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	meta := runningInstanceMeta{
		PID:     uint32(os.Getpid()),
		ExePath: filepath.Clean(exePath),
		Version: AppVersion,
	}
	raw, mErr := json.Marshal(meta)
	if mErr != nil {
		return
	}
	p := filepath.Join(a.store.DataDir(), runningInstanceFile)
	pPtr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return
	}
	h, err := windows.CreateFile(
		pPtr,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return
	}
	if _, err := windows.SetFilePointer(h, 0, nil, windows.FILE_BEGIN); err != nil {
		return
	}
	var written uint32
	if err := windows.WriteFile(h, raw, &written, nil); err != nil {
		return
	}
	if err := windows.SetEndOfFile(h); err != nil {
		wgbridge.RecordDiag("HYGIENE", "INSTANCE_EOF_ERR", err.Error())
		return
	}
	if err := windows.FlushFileBuffers(h); err != nil {
		wgbridge.RecordDiag("HYGIENE", "INSTANCE_FLUSH_ERR", err.Error())
	}
}

func cleanupOldExecutableSidecars() {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	clean := filepath.Clean(exePath)
	dir := filepath.Dir(clean)
	_ = os.Remove(clean + ".old")
	_ = os.Remove(clean + ".download")
	if entries, rErr := os.ReadDir(dir); rErr == nil {
		base := filepath.Base(clean)
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			nm := ent.Name()
			if strings.HasPrefix(nm, base+".old.") ||
				(strings.EqualFold(nm, "WireGuardPlus-Windows-x64-new.exe") && !strings.EqualFold(nm, base)) {
				_ = os.Remove(filepath.Join(dir, nm))
			}
		}
	}
}

// replaceBinaryFileInPlace replaces targetExe atomically while targetExe may still be executing
// using NTFS rename-while-running, cleaning old sidecars cleanly when possible.
func replaceBinaryFileInPlace(targetExe, newFilePath string) error {
	cleanTarget := filepath.Clean(targetExe)
	cleanNew := filepath.Clean(newFilePath)
	oldPath := cleanTarget + ".old"
	_ = os.Remove(oldPath)
	if _, err := os.Stat(oldPath); err == nil {
		oldPath = fmt.Sprintf("%s.old.%d", cleanTarget, time.Now().UnixNano())
	}

	movedOld := false
	if _, err := os.Stat(cleanTarget); err == nil {
		if rErr := os.Rename(cleanTarget, oldPath); rErr != nil {
			return fmt.Errorf("failed moving existing executable out of the way: %w", rErr)
		}
		movedOld = true
	}

	if rErr := os.Rename(cleanNew, cleanTarget); rErr != nil {
		if movedOld {
			_ = os.Rename(oldPath, cleanTarget)
		}
		return fmt.Errorf("failed placing new executable at target path: %w", rErr)
	}
	_ = os.Remove(oldPath)
	return nil
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isMatchingRunningProcessWin(pid uint32, expectedExePath string) bool {
	if pid == 0 || pid == uint32(os.Getpid()) || strings.TrimSpace(expectedExePath) == "" {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	if code != stillActive {
		return false
	}
	var pathBuf [windows.MAX_PATH * 2]uint16
	n := uint32(len(pathBuf))
	if err := windows.QueryFullProcessImageName(h, 0, &pathBuf[0], &n); err != nil || n == 0 {
		return false
	}
	procPath := windows.UTF16ToString(pathBuf[:n])
	return strings.EqualFold(filepath.Clean(procPath), filepath.Clean(expectedExePath))
}

// maybeUpgradeInstalledCopyInPlace detects when a newly downloaded WireGuardPlus .exe was launched
// outside an existing installed copy (e.g. from Downloads), replaces the existing copy in-place,
// and starts the updated installed copy cleanly. Returns true when handoff occurred.
func maybeUpgradeInstalledCopyInPlace() bool {
	myExe, err := os.Executable()
	if err != nil || strings.TrimSpace(myExe) == "" {
		return false
	}
	cleanMy := filepath.Clean(myExe)
	dataDir, portable := vault.ResolveDataDir(cleanMy)
	if portable {
		return false
	}
	lowMy := strings.ToLower(cleanMy)
	if strings.Contains(lowMy, `\temp\`) || strings.Contains(lowMy, `\build\bin\`) {
		return false
	}

	var targetExe string
	var targetPid uint32
	var targetVer string
	if raw, rErr := os.ReadFile(filepath.Join(dataDir, runningInstanceFile)); rErr == nil {
		var meta runningInstanceMeta
		if json.Unmarshal(raw, &meta) == nil && strings.TrimSpace(meta.ExePath) != "" {
			targetExe = filepath.Clean(meta.ExePath)
			targetPid = meta.PID
			targetVer = strings.TrimSpace(meta.Version)
		}
	}
	if targetExe == "" {
		if regExe := syswin.RegisteredAutostartExe(); regExe != "" {
			targetExe = filepath.Clean(regExe)
		}
	}
	if targetExe == "" || strings.EqualFold(cleanMy, targetExe) {
		return false
	}
	if !isSafeLocalExePath(cleanMy) || !isSafeLocalExePath(targetExe) || !isSafeLocalExePath(filepath.Dir(targetExe)) {
		return false
	}
	if !strings.Contains(strings.ToLower(filepath.Base(targetExe)), "wireguardplus") {
		return false
	}
	if st, sErr := os.Stat(targetExe); sErr != nil || st.IsDir() {
		return false
	}
	if targetVer == "" || !versionNewer(AppVersion, targetVer) {
		return false
	}
	if syswin.IsAdminACLProtectedPath(targetExe) && !isProcessElevated() {
		return false
	}
	if !isValidPEFileSizeAndMagic(cleanMy) {
		return false
	}

	pidAlive := isMatchingRunningProcessWin(targetPid, targetExe)
	fromDownloads := strings.Contains(lowMy, `\downloads\`)
	if !pidAlive && !fromDownloads {
		return false
	}

	myHash, err1 := fileSHA256Hex(cleanMy)
	targetHash, err2 := fileSHA256Hex(targetExe)
	if err1 != nil || err2 != nil || myHash == targetHash {
		return false
	}

	if pidAlive {
		if h, pErr := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, targetPid); pErr == nil {
			_ = windows.TerminateProcess(h, 0)
			_, _ = windows.WaitForSingleObject(h, 5000)
			_ = windows.CloseHandle(h)
		}
		time.Sleep(200 * time.Millisecond)
	}

	staged := fmt.Sprintf("%s.staged.%d.%d", targetExe, os.Getpid(), time.Now().UnixNano())
	if err := copyFileBytesExclusiveSynced(cleanMy, staged, 0o755); err != nil {
		return false
	}
	if err := verifyAndReplaceHandleLocked(targetExe, staged, myHash); err != nil {
		return false
	}

	wantAdmin := isProcessElevated()
	if store, sErr := vault.NewStoreAt(dataDir, false); sErr == nil {
		if pst, lErr := store.Load(); lErr == nil && pst.Settings.AlwaysRunAsAdmin {
			wantAdmin = true
		}
	}
	if err := syswin.SpawnProcessDetached(targetExe, wantAdmin, os.Getpid(), "--in-place-upgraded"); err != nil {
		return false
	}
	return true
}

func parseAllowedReleaseExeURL(rawURL string) (tagVer, sumsURL, sigURL, assetName string, ok bool) {
	u := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(u, allowedDownloadPrefix) || strings.ContainsAny(u, "?#\\@") || strings.Contains(u, "..") {
		return "", "", "", "", false
	}
	rest := strings.TrimPrefix(u, allowedDownloadPrefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return "", "", "", "", false
	}
	tag, asset := parts[0], parts[1]
	if !strings.HasPrefix(tag, "v") || len(tag) <= 1 || !strings.EqualFold(asset, windowsAssetNm) {
		return "", "", "", "", false
	}
	tagVer = strings.TrimSpace(strings.TrimPrefix(tag, "v"))
	if tagVer == "" {
		return "", "", "", "", false
	}
	base := allowedDownloadPrefix + tag + "/"
	return tagVer, base + windowsSumsAssetNm, base + windowsSumsSigAssetNm, asset, true
}

func isAllowedReleaseExeURL(rawURL string) (sumsURL string, assetName string, ok bool) {
	_, sumsURL, _, assetName, ok = parseAllowedReleaseExeURL(rawURL)
	return sumsURL, assetName, ok
}

func isAllowedUpdaterRedirectHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	return h == "github.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

func verifySumsEd25519Signature(sumsRaw, sigText string, pubHexes ...string) error {
	fields := strings.Fields(strings.TrimSpace(sigText))
	if len(fields) == 0 {
		return errors.New("missing Ed25519 signature for SHA256SUMS-windows.txt")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(fields[0]))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("malformed Ed25519 signature for SHA256SUMS-windows.txt")
	}
	msg := []byte(sumsRaw)
	for _, pubHex := range pubHexes {
		trimmed := strings.TrimSpace(pubHex)
		if trimmed == "" {
			continue
		}
		pubBytes, pErr := hex.DecodeString(trimmed)
		if pErr != nil || len(pubBytes) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
			return nil
		}
	}
	return errors.New("invalid Ed25519 signature on SHA256SUMS-windows.txt")
}

func parseExpectedSHA256(sumsText, targetFileName string) (string, error) {
	for _, ln := range strings.Split(sumsText, "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) < 2 {
			continue
		}
		hashStr := strings.ToLower(strings.TrimSpace(fields[0]))
		rawName := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if !strings.EqualFold(filepath.Base(rawName), targetFileName) || len(hashStr) != 64 {
			continue
		}
		if raw, err := hex.DecodeString(hashStr); err == nil && len(raw) == 32 {
			return hashStr, nil
		}
	}
	return "", fmt.Errorf("SHA-256 entry for %s not found", targetFileName)
}

func fetchSumsWithClient(c *http.Client, sumsURL string) (string, error) {
	dlClient := &http.Client{
		Timeout:   15 * time.Second,
		Transport: c.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || !isAllowedUpdaterRedirectHost(req.URL.Host) || len(via) >= 10 {
				return errors.New("invalid redirect")
			}
			return nil
		},
	}
	req, err := http.NewRequest("GET", sumsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "WireGuardPlus/"+AppVersion)
	resp, err := dlClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("checksums HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func downloadBinaryWithClient(c *http.Client, fullURL, dstPath string) error {
	dlClient := &http.Client{
		Timeout:   90 * time.Second,
		Transport: c.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || !isAllowedUpdaterRedirectHost(req.URL.Host) || len(via) >= 10 {
				return errors.New("invalid redirect")
			}
			return nil
		},
	}
	req, err := http.NewRequest("GET", fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "WireGuardPlus/"+AppVersion)
	resp, err := dlClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxValidExeBytes+1))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return sErr
	}
	if closeErr := f.Close(); closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	if n < minValidExeBytes {
		_ = os.Remove(dstPath)
		return errors.New("downloaded binary too small")
	}
	if n > maxValidExeBytes {
		_ = os.Remove(dstPath)
		return errors.New("downloaded binary exceeds maximum allowed size")
	}
	return nil
}

// ApplySelfUpdate downloads downloadURL, verifies the Ed25519 signature on SHA256SUMS-windows.txt,
// checks SHA-256 and version monotonicity, overwrites the running executable in-place, and restarts cleanly.
func (a *App) ApplySelfUpdate(downloadURL string) error {
	cleanURL := strings.TrimSpace(downloadURL)
	if !strings.HasSuffix(strings.ToLower(cleanURL), ".exe") {
		if strings.HasPrefix(cleanURL, "https://github.com/AliHaider704/wgplus/releases") {
			if a.ctx != nil {
				runtime.BrowserOpenURL(a.ctx, cleanURL)
			}
			return nil
		}
		return errors.New("untrusted update URL")
	}
	tagVer, sumsURL, sigURL, assetNm, ok := parseAllowedReleaseExeURL(cleanURL)
	if !ok {
		return errors.New("untrusted update URL")
	}
	if !versionNewer(tagVer, AppVersion) {
		return fmt.Errorf("refusing non-newer update v%s (current v%s)", tagVer, AppVersion)
	}

	clients := a.buildUpdaterHTTPClients()
	var sumsRaw string
	var sigRaw string
	var fetchErr error
	for _, client := range clients {
		txt, err := fetchSumsWithClient(client, sumsURL)
		if err != nil {
			fetchErr = err
			continue
		}
		sigTxt, sErr := fetchSumsWithClient(client, sigURL)
		if sErr != nil {
			fetchErr = sErr
			continue
		}
		sumsRaw = txt
		sigRaw = sigTxt
		fetchErr = nil
		break
	}
	if fetchErr != nil {
		return fmt.Errorf("failed fetching signed update checksums: %w", fetchErr)
	}
	if err := verifySumsEd25519Signature(sumsRaw, sigRaw, updaterEd25519PrimaryPubHex, updaterEd25519BackupPubHex); err != nil {
		return err
	}
	expectedHash, err := parseExpectedSHA256(sumsRaw, assetNm)
	if err != nil {
		return err
	}

	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return errors.New("cannot resolve current executable path")
	}
	cleanExe := filepath.Clean(exePath)
	tmpPath := fmt.Sprintf("%s.download.%d.%d", cleanExe, os.Getpid(), time.Now().UnixNano())

	var lastErr error
	for _, client := range clients {
		if dErr := downloadBinaryWithClient(client, cleanURL, tmpPath); dErr == nil {
			lastErr = nil
			break
		} else {
			lastErr = dErr
		}
	}
	if lastErr != nil {
		return lastErr
	}

	if err := verifyAndReplaceHandleLocked(cleanExe, tmpPath, expectedHash); err != nil {
		return err
	}
	if err := syswin.SpawnProcessDetached(cleanExe, a.ShouldAlwaysRunAsAdmin() || isProcessElevated(), os.Getpid()); err != nil {
		return err
	}
	go func() {
		a.QuitApp()
		time.Sleep(1500 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}
