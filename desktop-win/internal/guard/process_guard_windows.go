package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"wgplus-win/internal/config"
	"wgplus-win/internal/syswin"
)

const (
	tcpTableOwnerPidAll = 5
	udpTableOwnerPid    = 1
	maxGuardEvents      = 60
)

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")
	modWintrust                       = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust                = modWintrust.NewProc("WinVerifyTrust")
	procWTHelperProvDataFromStateData = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain  = modWintrust.NewProc("WTHelperGetProvCertFromChain")
	modCrypt32                        = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam              = modCrypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose                 = modCrypt32.NewProc("CryptMsgClose")
	modGuardKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGuardRtlMoveMemory            = modGuardKernel32.NewProc("RtlMoveMemory")
)

const cmsgSignerInfoParam = 6

type cmsgSignerInfo struct {
	Version      uint32
	Issuer       windows.CertNameBlob
	SerialNumber windows.CryptIntegerBlob
}

type mibUdp6RowOwnerPid struct {
	LocalAddr    [16]byte
	LocalScopeId uint32
	LocalPort    uint32
	OwningPid    uint32
}

type mibUdp6TableOwnerPid struct {
	NumEntries uint32
	Table      [1]mibUdp6RowOwnerPid
}

type winTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          windows.Handle
	pgKnownSubject *windows.GUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

var winTrustActionGenericVerifyV2 = windows.GUID{
	Data1: 0x00AAC56B,
	Data2: 0xCD44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

type mibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTcpTableOwnerPid struct {
	NumEntries uint32
	Table      [1]mibTcpRowOwnerPid
}

type mibUdpRowOwnerPid struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

type mibUdpTableOwnerPid struct {
	NumEntries uint32
	Table      [1]mibUdpRowOwnerPid
}

// GuardEvent records an allowed or blocked loopback connection attempt.
type GuardEvent struct {
	TimestampUnix int64  `json:"timestampUnix"`
	Action        string `json:"action"` // "allow" | "block"
	Protocol      string `json:"protocol"`
	ClientLabel   string `json:"clientLabel"`
	ExePath       string `json:"exePath"`
	PID           uint32 `json:"pid"`
	PeerPort      int    `json:"peerPort"`
}

type cachedProcEntry struct {
	exePath    string
	baseName   string
	createTime uint64
	expiresAt  time.Time
}

type sigCacheEntry struct {
	modUnixNano int64
	size        int64
	sha256Hex   string
	verifiedAt  time.Time
	valid       bool
}

type procSigCacheEntry struct {
	createTime  uint64
	normPath    string
	modUnixNano int64
	size        int64
	verifiedAt  time.Time
	valid       bool
}

// ProcessGuard enforces zero-admin per-process loopback firewall checks on 127.0.0.1.
type ProcessGuard struct {
	mu                sync.RWMutex
	mode              string // "strict" | "log_only"
	selfPid           uint32
	monitoredPorts    map[uint16]bool
	allowedNames      map[string]bool
	allowedPaths      map[string]bool
	verifiedSigCache  map[string]sigCacheEntry
	verifiedProcCache map[uint32]procSigCacheEntry
	procCache         map[uint32]cachedProcEntry
	events            []GuardEvent
	blockedCount      atomic.Uint64
	onBlockedFn       func(GuardEvent)
}

var defaultTelegramExeNames = []string{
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

// NewProcessGuard creates an armored loopback process firewall defaulting to strict allowlist mode.
func NewProcessGuard() *ProcessGuard {
	pg := &ProcessGuard{
		mode:              "strict",
		selfPid:           uint32(os.Getpid()),
		monitoredPorts:    make(map[uint16]bool),
		allowedNames:      make(map[string]bool),
		allowedPaths:      make(map[string]bool),
		verifiedSigCache:  make(map[string]sigCacheEntry),
		verifiedProcCache: make(map[uint32]procSigCacheEntry),
		procCache:         make(map[uint32]cachedProcEntry),
		events:            make([]GuardEvent, 0, maxGuardEvents),
	}
	for _, n := range defaultTelegramExeNames {
		pg.allowedNames[n] = true
	}
	return pg
}

func (pg *ProcessGuard) SetMode(mode string) {
	pg.mu.Lock()
	if mode == "log_only" {
		pg.mode = "log_only"
	} else {
		pg.mode = "strict"
	}
	pg.mu.Unlock()
}

func (pg *ProcessGuard) SetOnBlocked(fn func(GuardEvent)) {
	pg.mu.Lock()
	pg.onBlockedFn = fn
	pg.mu.Unlock()
}

func (pg *ProcessGuard) SetMonitoredPorts(ports ...int) {
	pg.mu.Lock()
	pg.monitoredPorts = make(map[uint16]bool)
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			pg.monitoredPorts[uint16(p)] = true
		}
	}
	pg.mu.Unlock()
}

// UpdateAllowedClients updates the allowlist from discovered and user-pinned Telegram clients.
func (pg *ProcessGuard) UpdateAllowedClients(clients []config.TelegramClientEntry) {
	names := make(map[string]bool)
	paths := make(map[string]bool)
	for _, n := range defaultTelegramExeNames {
		names[n] = true
	}
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		if p := strings.TrimSpace(c.ExePath); p != "" {
			norm := strings.ToLower(filepath.Clean(p))
			paths[norm] = true
			if base := strings.ToLower(filepath.Base(norm)); base != "" {
				names[base] = true
			}
		}
	}
	pg.mu.Lock()
	pg.allowedNames = names
	pg.allowedPaths = paths
	pg.mu.Unlock()
}

// AllowExecutablePath registers an explicit normalized executable path into the strict allowlist.
func (pg *ProcessGuard) AllowExecutablePath(exePath string) {
	norm := strings.ToLower(filepath.Clean(strings.TrimSpace(exePath)))
	if norm == "" {
		return
	}
	base := strings.ToLower(filepath.Base(norm))
	pg.mu.Lock()
	pg.allowedPaths[norm] = true
	if base != "" {
		pg.allowedNames[base] = true
	}
	pg.mu.Unlock()
}

func (pg *ProcessGuard) Events() []GuardEvent {
	pg.mu.RLock()
	out := make([]GuardEvent, len(pg.events))
	copy(out, pg.events)
	pg.mu.RUnlock()
	return out
}

func (pg *ProcessGuard) BlockedCount() uint64 {
	return pg.blockedCount.Load()
}

func (pg *ProcessGuard) recordEvent(ev GuardEvent) {
	pg.mu.Lock()
	if len(pg.events) >= maxGuardEvents {
		copy(pg.events, pg.events[1:])
		pg.events[len(pg.events)-1] = ev
	} else {
		pg.events = append(pg.events, ev)
	}
	cb := pg.onBlockedFn
	pg.mu.Unlock()

	if ev.Action == "block" {
		pg.blockedCount.Add(1)
		if cb != nil {
			cb(ev)
		}
	}
}

func decodeNetPort(raw uint32) uint16 {
	return uint16(((raw & 0xff) << 8) | ((raw >> 8) & 0xff))
}

func isLoopbackIPv4Raw(raw uint32) bool {
	b := *(*[4]byte)(unsafe.Pointer(&raw))
	return b[0] == 127
}

func (pg *ProcessGuard) ResolveTcpPeerPid(peerPort uint16) (uint32, error) {
	pg.mu.RLock()
	monPorts := pg.monitoredPorts
	pg.mu.RUnlock()

	var size uint32 = 32 * 1024
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		r1, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			windows.AF_INET,
			tcpTableOwnerPidAll,
			0,
		)
		if r1 == 0 {
			break
		}
		if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return 0, fmt.Errorf("GetExtendedTcpTable failed with code %d", r1)
		}
		size += 8192
	}
	if len(buf) < 4 {
		return 0, fmt.Errorf("short TCP table buffer")
	}

	tbl := (*mibTcpTableOwnerPid)(unsafe.Pointer(&buf[0]))
	rowCount := int(tbl.NumEntries)
	rows := unsafe.Slice(&tbl.Table[0], rowCount)

	var fallbackPid uint32
	for i := 0; i < rowCount; i++ {
		row := rows[i]
		if !isLoopbackIPv4Raw(row.LocalAddr) {
			continue
		}
		lPort := decodeNetPort(row.LocalPort)
		if lPort != peerPort {
			continue
		}
		rPort := decodeNetPort(row.RemotePort)
		if len(monPorts) > 0 {
			if monPorts[rPort] {
				return row.OwningPid, nil
			}
		} else if rPort != 0 && row.OwningPid != 0 {
			fallbackPid = row.OwningPid
			break
		}
	}
	if fallbackPid != 0 {
		return fallbackPid, nil
	}
	return 0, fmt.Errorf("no matching TCP owner for loopback port %d", peerPort)
}

func isLoopbackOrWildcardIPv4Raw(raw uint32) bool {
	b := *(*[4]byte)(unsafe.Pointer(&raw))
	return b[0] == 127 || (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0)
}

func isLoopbackOrWildcardIPv6Raw(addr [16]byte) bool {
	allZero := true
	for _, v := range addr {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return true
	}
	// ::1
	for i := 0; i < 15; i++ {
		if addr[i] != 0 {
			return false
		}
	}
	return addr[15] == 1
}

func queryUdpTable(af uint32) ([]byte, error) {
	var size uint32 = 16 * 1024
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			udpTableOwnerPid,
			0,
		)
		if r1 == 0 {
			return buf, nil
		}
		if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, fmt.Errorf("GetExtendedUdpTable(af=%d) failed with code %d", af, r1)
		}
		size += 8192
	}
	return nil, fmt.Errorf("GetExtendedUdpTable(af=%d) insufficient buffer", af)
}

func (pg *ProcessGuard) ResolveUdpPeerPid(peerPort uint16) (uint32, error) {
	var fallbackPid uint32

	// Query IPv4 UDP table first, preferring loopback (127.x.x.x) or wildcard (0.0.0.0) sockets.
	if buf, err := queryUdpTable(windows.AF_INET); err == nil && len(buf) >= 4 {
		tbl := (*mibUdpTableOwnerPid)(unsafe.Pointer(&buf[0]))
		rowCount := int(tbl.NumEntries)
		rows := unsafe.Slice(&tbl.Table[0], rowCount)
		for i := 0; i < rowCount; i++ {
			row := rows[i]
			if row.OwningPid == 0 || decodeNetPort(row.LocalPort) != peerPort {
				continue
			}
			if isLoopbackOrWildcardIPv4Raw(row.LocalAddr) {
				return row.OwningPid, nil
			}
			if fallbackPid == 0 {
				fallbackPid = row.OwningPid
			}
		}
	}

	// Query IPv6 UDP table as well: Windows libwebrtc/tgcalls commonly binds dual-stack AF_INET6
	// sockets (:: or ::1) to talk to 127.0.0.1 via ::ffff:127.0.0.1.
	if buf6, err := queryUdpTable(windows.AF_INET6); err == nil && len(buf6) >= 4 {
		tbl6 := (*mibUdp6TableOwnerPid)(unsafe.Pointer(&buf6[0]))
		rowCount6 := int(tbl6.NumEntries)
		rows6 := unsafe.Slice(&tbl6.Table[0], rowCount6)
		for i := 0; i < rowCount6; i++ {
			row := rows6[i]
			if row.OwningPid == 0 || decodeNetPort(row.LocalPort) != peerPort {
				continue
			}
			if isLoopbackOrWildcardIPv6Raw(row.LocalAddr) {
				return row.OwningPid, nil
			}
			if fallbackPid == 0 {
				fallbackPid = row.OwningPid
			}
		}
	}

	if fallbackPid != 0 {
		return fallbackPid, nil
	}
	return 0, fmt.Errorf("no matching IPv4/IPv6 UDP owner for port %d", peerPort)
}

type cryptProviderCert struct {
	cbStruct uint32
	pCert    *windows.CertContext
}

func extractSignerFromWVTStateData(hWVTStateData windows.Handle) (string, bool) {
	if hWVTStateData == 0 {
		return "", false
	}
	if err := procWTHelperProvDataFromStateData.Find(); err != nil {
		return "", false
	}
	if err := procWTHelperGetProvSignerFromChain.Find(); err != nil {
		return "", false
	}
	if err := procWTHelperGetProvCertFromChain.Find(); err != nil {
		return "", false
	}
	provData, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(hWVTStateData))
	if provData == 0 {
		return "", false
	}
	sgnr, _, _ := procWTHelperGetProvSignerFromChain.Call(provData, 0, 0, 0)
	if sgnr == 0 {
		return "", false
	}
	certPtr, _, _ := procWTHelperGetProvCertFromChain.Call(sgnr, 0)
	if certPtr == 0 {
		return "", false
	}
	if err := procGuardRtlMoveMemory.Find(); err != nil {
		return "", false
	}
	var provCert cryptProviderCert
	procGuardRtlMoveMemory.Call(uintptr(unsafe.Pointer(&provCert)), certPtr, unsafe.Sizeof(provCert))
	if provCert.cbStruct < uint32(unsafe.Sizeof(cryptProviderCert{})) || provCert.pCert == nil {
		return "", false
	}
	var nameBuf [256]uint16
	n := windows.CertGetNameString(
		provCert.pCert,
		windows.CERT_NAME_SIMPLE_DISPLAY_TYPE,
		0,
		nil,
		&nameBuf[0],
		uint32(len(nameBuf)),
	)
	if n <= 1 {
		return "", false
	}
	name := strings.TrimSpace(windows.UTF16ToString(nameBuf[:n-1]))
	return name, name != ""
}

func hasUnsafePathSyntax(p string) bool {
	if p == "" || !filepath.IsAbs(p) || strings.HasPrefix(p, `\\`) {
		return true
	}
	if len(p) > 2 && strings.ContainsRune(p[2:], ':') {
		return true
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func finalHandlePathLower(hFile windows.Handle) (string, bool) {
	var buf [windows.MAX_PATH * 4]uint16
	n, err := windows.GetFinalPathNameByHandle(hFile, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return "", false
	}
	p := syswin.StripExtendedPrefixWin(windows.UTF16ToString(buf[:n]))
	return strings.ToLower(filepath.Clean(p)), true
}

// verifyAuthenticodeLocked opens exePath ONCE without write/delete/rename sharing, rejects
// reparse points/directories/>256 MiB, validates the final kernel handle path matches normPath,
// hashes SHA-256 directly from the open handle, runs WinVerifyTrust with fi.hFile bound to that
// handle, and extracts the verified leaf signer directly from td.hWVTStateData BEFORE
// WTD_STATEACTION_CLOSE (zero path re-open TOCTOU, UU-B4).
func verifyAuthenticodeLocked(exePath, normPath string) (sha256Hex string, valid bool) {
	const maxHashBytes = int64(256 * 1024 * 1024)
	rawExe := strings.TrimSpace(exePath)
	if rawExe == "" {
		return "", false
	}
	if err := procWinVerifyTrust.Find(); err != nil {
		return "", false
	}
	rawNorm := strings.TrimSpace(normPath)
	if rawNorm == "" || rawNorm == "." {
		rawNorm = rawExe
	}
	if hasUnsafePathSyntax(rawExe) || hasUnsafePathSyntax(rawNorm) {
		return "", false
	}
	cleanNorm := filepath.Clean(rawNorm)
	if strings.HasPrefix(cleanNorm, `\\`) || syswin.HasReparsePointInChain(cleanNorm) {
		return "", false
	}
	cleanExe := filepath.Clean(rawExe)
	if strings.HasPrefix(cleanExe, `\\`) || (!strings.EqualFold(cleanExe, cleanNorm) && syswin.HasReparsePointInChain(cleanExe)) {
		return "", false
	}
	longNorm, ok := syswin.ExpandLongPathWin(cleanNorm)
	if !ok || !filepath.IsAbs(longNorm) || strings.HasPrefix(longNorm, `\\`) {
		return "", false
	}
	if len(longNorm) > 2 && strings.ContainsRune(longNorm[2:], ':') {
		return "", false
	}
	pathPtr, err := windows.UTF16PtrFromString(rawExe)
	if err != nil {
		return "", false
	}
	hFile, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil || hFile == 0 || hFile == windows.InvalidHandle {
		return "", false
	}
	defer func() { _ = windows.CloseHandle(hFile) }()

	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(hFile, &bhfi); err != nil {
		return "", false
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return "", false
	}
	finalPath, fpOk := finalHandlePathLower(hFile)
	if !fpOk || finalPath != strings.ToLower(longNorm) {
		return "", false
	}
	sz := (int64(bhfi.FileSizeHigh) << 32) | int64(bhfi.FileSizeLow)
	if sz < 0 || sz > maxHashBytes {
		return "", false
	}

	h := sha256.New()
	var buf [64 * 1024]byte
	var total int64
	for {
		var n uint32
		rErr := windows.ReadFile(hFile, buf[:], &n, nil)
		if n > 0 {
			total += int64(n)
			if total > maxHashBytes {
				return "", false
			}
			_, _ = h.Write(buf[:n])
		}
		if rErr == io.EOF || (rErr == nil && n == 0) {
			break
		}
		if rErr != nil {
			return "", false
		}
	}
	sha256Hex = hex.EncodeToString(h.Sum(nil))

	if _, err := windows.SetFilePointer(hFile, 0, nil, windows.FILE_BEGIN); err != nil {
		return sha256Hex, false
	}

	fi := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: pathPtr,
		hFile:         hFile,
	}
	td := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:          2, // WTD_UI_NONE
		fdwRevocationChecks: 0, // WTD_REVOKE_NONE
		dwUnionChoice:       1, // WTD_CHOICE_FILE
		pFile:               &fi,
		dwStateAction:       1,      // WTD_STATEACTION_VERIFY
		dwProvFlags:         0x1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
	}
	r1, _, _ := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&td)),
	)
	var signer string
	var signerOk bool
	if r1 == 0 {
		signer, signerOk = extractSignerFromWVTStateData(td.hWVTStateData)
	}
	td.dwStateAction = 2 // WTD_STATEACTION_CLOSE
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&td)),
	)
	runtime.KeepAlive(fi)
	runtime.KeepAlive(pathPtr)
	if r1 != 0 || !signerOk {
		return sha256Hex, false
	}
	return sha256Hex, isTrustedTelegramPublisher(signer, finalPath)
}

func verifyAuthenticodeFile(exePath string) bool {
	normPath := strings.ToLower(filepath.Clean(strings.TrimSpace(exePath)))
	_, ok := verifyAuthenticodeLocked(exePath, normPath)
	return ok
}

func extractAuthenticodeSignerName(exePath string) (string, bool) {
	if err := procCryptMsgGetParam.Find(); err != nil {
		return "", false
	}
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return "", false
	}
	var encType, contentType, formatType uint32
	var hStore, hMsg windows.Handle
	err = windows.CryptQueryObject(
		windows.CERT_QUERY_OBJECT_FILE,
		unsafe.Pointer(pathPtr),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
		windows.CERT_QUERY_FORMAT_FLAG_BINARY,
		0,
		&encType,
		&contentType,
		&formatType,
		&hStore,
		&hMsg,
		nil,
	)
	if err != nil || hStore == 0 || hMsg == 0 {
		if hStore != 0 {
			_ = windows.CertCloseStore(hStore, 0)
		}
		if hMsg != 0 {
			_, _, _ = procCryptMsgClose.Call(uintptr(hMsg))
		}
		return "", false
	}
	defer func() {
		_ = windows.CertCloseStore(hStore, 0)
		_, _, _ = procCryptMsgClose.Call(uintptr(hMsg))
	}()

	var size uint32
	r1, _, _ := procCryptMsgGetParam.Call(
		uintptr(hMsg),
		cmsgSignerInfoParam,
		0,
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size < uint32(unsafe.Sizeof(cmsgSignerInfo{})) || size > 65536 {
		return "", false
	}
	buf := make([]byte, size)
	r1, _, _ = procCryptMsgGetParam.Call(
		uintptr(hMsg),
		cmsgSignerInfoParam,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		return "", false
	}

	si := (*cmsgSignerInfo)(unsafe.Pointer(&buf[0]))
	var certInfo windows.CertInfo
	certInfo.Issuer = si.Issuer
	certInfo.SerialNumber = si.SerialNumber
	certCtx, err := windows.CertFindCertificateInStore(
		hStore,
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0,
		windows.CERT_FIND_SUBJECT_CERT,
		unsafe.Pointer(&certInfo),
		nil,
	)
	runtime.KeepAlive(buf)
	if err != nil || certCtx == nil {
		return "", false
	}
	defer func() { _ = windows.CertFreeCertificateContext(certCtx) }()

	var nameBuf [256]uint16
	n := windows.CertGetNameString(
		certCtx,
		windows.CERT_NAME_SIMPLE_DISPLAY_TYPE,
		0,
		nil,
		&nameBuf[0],
		uint32(len(nameBuf)),
	)
	if n <= 1 {
		return "", false
	}
	name := strings.TrimSpace(windows.UTF16ToString(nameBuf[:n-1]))
	return name, name != ""
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func hasWordBoundedToken(haystackLower, tokenLower string) bool {
	if tokenLower == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystackLower[offset:], tokenLower)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(tokenLower)
		beforeOk := start == 0 || !isASCIIAlphaNum(haystackLower[start-1])
		afterOk := end == len(haystackLower) || !isASCIIAlphaNum(haystackLower[end])
		if beforeOk && afterOk {
			return true
		}
		offset = start + 1
	}
}

func windowsAppsRootPrefix() string {
	pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
	if pf == "" {
		pf = `C:\Program Files`
	}
	return strings.ToLower(filepath.Clean(pf)) + `\windowsapps\`
}

func isTrustedWindowsStoreTelegramPath(normPath string) bool {
	prefix := windowsAppsRootPrefix()
	if !strings.HasPrefix(normPath, prefix) {
		return false
	}
	rel := normPath[len(prefix):]
	pkgDir := rel
	if sep := strings.IndexByte(rel, '\\'); sep >= 0 {
		pkgDir = rel[:sep]
	}
	return strings.HasPrefix(pkgDir, "telegrammessengerllp.") || strings.HasPrefix(pkgDir, "38833ff26ba1d.")
}

func isTrustedTelegramPublisher(signerName, normPath string) bool {
	low := strings.ToLower(strings.TrimSpace(signerName))
	if low == "" {
		return false
	}
	for _, token := range []string{
		"telegram",
		"ayugram",
		"kotatogram",
		"64gram",
		"forkgram",
		"materialgram",
		"exteragram",
		"cherrygram",
		"nicegram",
		"ime messenger",
		"unigram",
	} {
		if hasWordBoundedToken(low, token) {
			return true
		}
	}
	cleanNorm := strings.ToLower(filepath.Clean(strings.TrimSpace(normPath)))
	if isTrustedWindowsStoreTelegramPath(cleanNorm) &&
		(hasWordBoundedToken(low, "38833ff26ba1d") || strings.Contains(low, "microsoft corporation")) {
		return true
	}
	return false
}

func isProtectedInstallDir(normPath string) bool {
	for _, envVar := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if base := strings.TrimSpace(os.Getenv(envVar)); base != "" {
			prefix := strings.ToLower(filepath.Clean(base)) + `\`
			if strings.HasPrefix(normPath, prefix) {
				return true
			}
		}
	}
	return false
}

func fastExecutableSHA256(path string, size int64) (string, bool) {
	const maxHashBytes = 256 * 1024 * 1024
	if size < 0 || size > maxHashBytes {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashBytes+1)); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func (pg *ProcessGuard) verifyAuthenticodeCached(exePath, normPath string) bool {
	return pg.verifyAuthenticodeCachedForPid(0, exePath, normPath)
}

func (pg *ProcessGuard) verifyAuthenticodeCachedForPid(pid uint32, exePath, normPath string) bool {
	st, err := os.Stat(exePath)
	if err != nil || st.IsDir() {
		return false
	}
	modNano := st.ModTime().UnixNano()
	sz := st.Size()
	now := time.Now()
	protectedDir := isProtectedInstallDir(normPath)

	var pidCreateTime uint64
	if pid > 0 {
		pg.mu.RLock()
		if pc, pOk := pg.procCache[pid]; pOk {
			pidCreateTime = pc.createTime
		}
		if !protectedDir && pidCreateTime != 0 {
			if pEnt, cachedOk := pg.verifiedProcCache[pid]; cachedOk &&
				pEnt.createTime == pidCreateTime &&
				pEnt.normPath == normPath &&
				pEnt.modUnixNano == modNano &&
				pEnt.size == sz &&
				now.Sub(pEnt.verifiedAt) <= 5*time.Minute {
				pg.mu.RUnlock()
				return pEnt.valid
			}
		}
		pg.mu.RUnlock()
	}

	pg.mu.RLock()
	ent, ok := pg.verifiedSigCache[normPath]
	pg.mu.RUnlock()
	if ok && ent.modUnixNano == modNano && ent.size == sz {
		if protectedDir {
			return ent.valid
		}
		// Outside Program Files, verify SHA-256 on first encounter per running process or every 30s when PID createTime unavailable.
		if now.Sub(ent.verifiedAt) <= 30*time.Second && ent.sha256Hex != "" {
			if curHash, hOk := fastExecutableSHA256(exePath, sz); hOk && curHash == ent.sha256Hex {
				if pid > 0 && pidCreateTime != 0 {
					pg.mu.Lock()
					if len(pg.verifiedProcCache) > 512 {
						pg.verifiedProcCache = make(map[uint32]procSigCacheEntry)
					}
					pg.verifiedProcCache[pid] = procSigCacheEntry{
						createTime:  pidCreateTime,
						normPath:    normPath,
						modUnixNano: modNano,
						size:        sz,
						verifiedAt:  now,
						valid:       ent.valid,
					}
					pg.mu.Unlock()
				}
				return ent.valid
			}
		}
	}
	curHash, valid := verifyAuthenticodeLocked(exePath, normPath)
	pg.mu.Lock()
	if len(pg.verifiedSigCache) > 256 {
		pg.verifiedSigCache = make(map[string]sigCacheEntry)
	}
	pg.verifiedSigCache[normPath] = sigCacheEntry{
		modUnixNano: modNano,
		size:        sz,
		sha256Hex:   curHash,
		verifiedAt:  now,
		valid:       valid,
	}
	if pid > 0 && pidCreateTime != 0 {
		if len(pg.verifiedProcCache) > 512 {
			pg.verifiedProcCache = make(map[uint32]procSigCacheEntry)
		}
		pg.verifiedProcCache[pid] = procSigCacheEntry{
			createTime:  pidCreateTime,
			normPath:    normPath,
			modUnixNano: modNano,
			size:        sz,
			verifiedAt:  now,
			valid:       valid,
		}
	}
	pg.mu.Unlock()
	return valid
}

func (pg *ProcessGuard) lookupProcessInfo(pid uint32) (exePath string, baseName string) {
	if pid == 0 {
		return "", "system"
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Sprintf("pid:%d", pid)
	}
	defer windows.CloseHandle(hProc)

	var ct, et, kt, ut windows.Filetime
	var createVal uint64
	if tErr := windows.GetProcessTimes(hProc, &ct, &et, &kt, &ut); tErr == nil {
		createVal = (uint64(ct.HighDateTime) << 32) | uint64(ct.LowDateTime)
	}

	now := time.Now()
	pg.mu.RLock()
	ent, ok := pg.procCache[pid]
	pg.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) && (createVal == 0 || ent.createTime == createVal) {
		return ent.exePath, ent.baseName
	}

	var pathBuf [windows.MAX_PATH * 2]uint16
	n := uint32(len(pathBuf))
	if qErr := windows.QueryFullProcessImageName(hProc, 0, &pathBuf[0], &n); qErr == nil && n > 0 {
		exePath = windows.UTF16ToString(pathBuf[:n])
		baseName = filepath.Base(exePath)
	} else {
		baseName = fmt.Sprintf("pid:%d", pid)
	}

	pg.mu.Lock()
	if len(pg.procCache) > 512 {
		pg.procCache = make(map[uint32]cachedProcEntry)
	}
	pg.procCache[pid] = cachedProcEntry{
		exePath:    exePath,
		baseName:   baseName,
		createTime: createVal,
		expiresAt:  now.Add(1500 * time.Millisecond),
	}
	pg.mu.Unlock()
	return exePath, baseName
}

func (pg *ProcessGuard) isAllowedProcess(pid uint32, exePath, baseName string) bool {
	if pid == pg.selfPid {
		return true
	}
	pg.mu.RLock()
	mode := pg.mode
	normPath := strings.ToLower(filepath.Clean(strings.TrimSpace(exePath)))
	pathAllowed := normPath != "" && pg.allowedPaths[normPath]
	lowBase := strings.ToLower(strings.TrimSpace(baseName))
	nameAllowed := lowBase != "" && pg.allowedNames[lowBase]
	pg.mu.RUnlock()

	if mode == "log_only" {
		return true
	}
	if pathAllowed {
		return true
	}
	// Never trust an arbitrary exe matching a Telegram filename (e.g. %TEMP%\telegram.exe)
	// unless it passes Windows Authenticode signature verification.
	if nameAllowed && normPath != "" && pg.verifyAuthenticodeCachedForPid(pid, exePath, normPath) {
		return true
	}
	return false
}

// ClientLabelForExe returns a stable per-instance label distinguishing multiple
// portable Telegram binaries by hashing their cleaned executable path.
func ClientLabelForExe(exePath, baseName string) string {
	trimmed := strings.TrimSpace(exePath)
	if trimmed != "" {
		clean := strings.ToLower(filepath.Clean(trimmed))
		base := strings.ToLower(strings.TrimSpace(filepath.Base(clean)))
		if base == "" || base == "." {
			base = strings.ToLower(strings.TrimSpace(baseName))
		}
		if base != "" {
			h := fnv.New32a()
			_, _ = h.Write([]byte(clean))
			return fmt.Sprintf("%s#%08x", base, h.Sum32())
		}
	}
	return strings.ToLower(strings.TrimSpace(baseName))
}

// CheckTcpClient inspects an incoming loopback TCP peer (for SOCKS5 / HTTP CONNECT)
// and returns a client label and whether it is allowed to use the tunnel.
func (pg *ProcessGuard) CheckTcpClient(remoteAddr net.Addr) (string, bool) {
	tcpAddr, ok := remoteAddr.(*net.TCPAddr)
	if !ok || tcpAddr == nil || !tcpAddr.IP.IsLoopback() {
		return "non-loopback", false
	}

	pid, err := pg.ResolveTcpPeerPid(uint16(tcpAddr.Port))
	if err != nil {
		pg.mu.RLock()
		isLogOnly := pg.mode == "log_only"
		pg.mu.RUnlock()
		ev := GuardEvent{
			TimestampUnix: time.Now().Unix(),
			Action:        "block",
			Protocol:      "TCP",
			ClientLabel:   "unknown",
			PeerPort:      tcpAddr.Port,
		}
		if isLogOnly {
			ev.Action = "allow"
			pg.recordEvent(ev)
			return "unknown", true
		}
		pg.recordEvent(ev)
		return "unknown", false
	}

	exePath, baseName := pg.lookupProcessInfo(pid)
	label := ClientLabelForExe(exePath, baseName)
	if pid == pg.selfPid {
		label = "WireGuardPlus-Probe"
	}

	allowed := pg.isAllowedProcess(pid, exePath, baseName)
	action := "allow"
	if !allowed {
		action = "block"
	}
	pg.recordEvent(GuardEvent{
		TimestampUnix: time.Now().Unix(),
		Action:        action,
		Protocol:      "TCP",
		ClientLabel:   label,
		ExePath:       exePath,
		PID:           pid,
		PeerPort:      tcpAddr.Port,
	})
	return label, allowed
}

// CheckUdpPeer verifies that loopback UDP frames arriving on a SOCKS5 UDP relay socket
// originate from an allowed process (and match the owning TCP control client when known).
func (pg *ProcessGuard) CheckUdpPeer(remoteAddr *net.UDPAddr, expectedLabel string) bool {
	if remoteAddr == nil || !remoteAddr.IP.IsLoopback() {
		return false
	}
	pid, err := pg.ResolveUdpPeerPid(uint16(remoteAddr.Port))
	if err != nil {
		pg.mu.RLock()
		isLogOnly := pg.mode == "log_only"
		pg.mu.RUnlock()
		if !isLogOnly {
			pg.recordEvent(GuardEvent{
				TimestampUnix: time.Now().Unix(),
				Action:        "block",
				Protocol:      "UDP",
				ClientLabel:   "unknown-udp",
				PID:           0,
				PeerPort:      remoteAddr.Port,
			})
		}
		return isLogOnly
	}
	exePath, baseName := pg.lookupProcessInfo(pid)
	if !pg.isAllowedProcess(pid, exePath, baseName) {
		pg.recordEvent(GuardEvent{
			TimestampUnix: time.Now().Unix(),
			Action:        "block",
			Protocol:      "UDP",
			ClientLabel:   baseName,
			ExePath:       exePath,
			PID:           pid,
			PeerPort:      remoteAddr.Port,
		})
		return false
	}
	if pid != pg.selfPid && expectedLabel != "" && expectedLabel != "local-client" && expectedLabel != "unknown" {
		instLabel := ClientLabelForExe(exePath, baseName)
		if !strings.EqualFold(instLabel, expectedLabel) && !strings.EqualFold(baseName, expectedLabel) {
			pg.recordEvent(GuardEvent{
				TimestampUnix: time.Now().Unix(),
				Action:        "block",
				Protocol:      "UDP",
				ClientLabel:   instLabel,
				ExePath:       exePath,
				PID:           pid,
				PeerPort:      remoteAddr.Port,
			})
			return false
		}
	}
	return true
}
