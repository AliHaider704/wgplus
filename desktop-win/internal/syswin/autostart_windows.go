package syswin

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	runRegPath        = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName      = "WireGuardPlus"
	scheduledTaskName = "WireGuardPlus_Autostart"

	adminSID            = "S-1-5-32-544"
	systemSID           = "S-1-5-18"
	trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	creatorOwnerSID     = "S-1-3-0"

	aclSizeInformation     = 2
	accessAllowedAceType   = 0
	accessDeniedAceType    = 1
	systemAuditAceType     = 2
	systemAlarmAceType     = 3
	accessAllowedCompound  = 4
	accessAllowedObject    = 5
	accessAllowedCallback  = 9
	accessAllowedCbObject  = 11
	fileDeleteChild        = 0x0040
	inheritOnlyAceFlag     = 0x08
	dangerousWriteMask     = uint32(0x0002 | 0x0004 | fileDeleteChild | 0x00010000 | 0x00040000 | 0x00080000 | 0x40000000 | 0x10000000)
	// Volume roots (e.g. C:\ on stock Win11) grant Authenticated Users (OI)(CI)(IO)(M) and (AD)
	// for creating top-level folders; check effective root-replacement rights only on non-IO ACEs.
	rootDangerousWriteMask = uint32(fileDeleteChild | 0x00010000 | 0x00040000 | 0x00080000 | 0x40000000 | 0x10000000)
)

var (
	modAdvapi32Autostart  = windows.NewLazySystemDLL("advapi32.dll")
	procGetAclInformation = modAdvapi32Autostart.NewProc("GetAclInformation")
	procGetAce            = modAdvapi32Autostart.NewProc("GetAce")
)

type aclSizeInfo struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type aceHeader struct {
	AceType  uint8
	AceFlags uint8
	AceSize  uint16
}

type accessAllowedAce struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

func isAdminOrSystemSID(sidStr string) bool {
	return sidStr == adminSID || sidStr == systemSID || sidStr == trustedInstallerSID
}

func hasReparsePointInChain(cleanPath string) bool {
	cur := cleanPath
	for {
		pPtr, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return true
		}
		attrs, err := windows.GetFileAttributes(pPtr)
		if err != nil {
			return true
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur || parent == "." || parent == `\` {
			break
		}
		cur = parent
	}
	return false
}

func isAdminOnlyACL(dacl *windows.ACL, ownerTrusted bool) bool {
	return isAdminOnlyACLMode(dacl, ownerTrusted, false)
}

func isAdminOnlyACLMode(dacl *windows.ACL, ownerTrusted bool, isVolumeRoot bool) bool {
	if !ownerTrusted || dacl == nil {
		// Non-admin owner has implicit WRITE_DAC; null DACL grants unrestricted access.
		return false
	}
	mask := dangerousWriteMask
	if isVolumeRoot {
		mask = rootDangerousWriteMask
	}
	var info aclSizeInfo
	r1, _, _ := procGetAclInformation.Call(
		uintptr(unsafe.Pointer(dacl)),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		aclSizeInformation,
	)
	if r1 == 0 {
		return false
	}
	for i := uint32(0); i < info.AceCount; i++ {
		var acePtr unsafe.Pointer
		r2, _, _ := procGetAce.Call(
			uintptr(unsafe.Pointer(dacl)),
			uintptr(i),
			uintptr(unsafe.Pointer(&acePtr)),
		)
		if r2 == 0 || acePtr == nil {
			return false
		}
		hdr := (*aceHeader)(acePtr)
		if isVolumeRoot && hdr.AceFlags&inheritOnlyAceFlag != 0 {
			// Skip INHERIT_ONLY_ACE entries on volume root (e.g. Win11 C:\ OI/CI/IO(M));
			// non-root directories still enforce full strict ACL checks.
			continue
		}
		switch hdr.AceType {
		case accessAllowedCompound, accessAllowedObject, accessAllowedCallback, accessAllowedCbObject:
			// Fail closed on compound, object, and callback allow ACEs.
			return false
		case accessAllowedAceType:
			if hdr.AceSize < uint16(unsafe.Sizeof(accessAllowedAce{})) {
				return false
			}
			ace := (*accessAllowedAce)(acePtr)
			if ace.Mask&mask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsValid() || int(hdr.AceSize) < 8+sid.Len() {
				return false
			}
			sidStr := sid.String()
			if isAdminOrSystemSID(sidStr) {
				continue
			}
			if sidStr == creatorOwnerSID && ownerTrusted {
				continue
			}
			return false
		case accessDeniedAceType, systemAuditAceType, systemAlarmAceType:
			continue
		default:
			// Fail closed on unrecognized allow-capable ACE types (accept only deny/audit/label ranges).
			if hdr.AceType != 6 && hdr.AceType != 7 && hdr.AceType != 8 && hdr.AceType != 10 && hdr.AceType != 12 &&
				hdr.AceType != 13 && hdr.AceType != 14 && hdr.AceType != 15 && hdr.AceType != 16 && hdr.AceType != 17 && hdr.AceType != 18 && hdr.AceType != 19 && hdr.AceType != 20 {
				return false
			}
		}
	}
	return true
}

func isAdminOnlyDACL(targetPath string, isVolumeRoot bool) bool {
	sd, err := windows.GetNamedSecurityInfo(
		targetPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	ownerTrusted := err == nil && owner != nil && isAdminOrSystemSID(owner.String())
	if !ownerTrusted {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	return isAdminOnlyACLMode(dacl, ownerTrusted, isVolumeRoot)
}

func hasNTFSAlternateDataStream(p string) bool {
	if len(p) <= 2 {
		return false
	}
	return strings.ContainsRune(p[2:], ':')
}

// IsAdminACLProtectedPath verifies that exePath is an absolute non-UNC local path with no
// NTFS alternate data streams, no reparse points or symlinks in its ancestor chain, and that
// exePath, its parent directory, and every ancestor directory up to the drive root have
// admin/SYSTEM-owned NTFS DACLs prohibiting write/modify/delete/delete-child/DAC/owner/generic
// access by non-admin principals (UU-B3).
func IsAdminACLProtectedPath(exePath string) bool {
	trimmed := strings.TrimSpace(exePath)
	if trimmed == "" || !filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, `\\`) {
		return false
	}
	if hasNTFSAlternateDataStream(trimmed) {
		return false
	}
	cleanExe := filepath.Clean(trimmed)
	if strings.HasPrefix(cleanExe, `\\`) || hasNTFSAlternateDataStream(cleanExe) {
		return false
	}
	if hasReparsePointInChain(cleanExe) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(cleanExe)
	if err != nil || !strings.EqualFold(filepath.Clean(resolved), cleanExe) {
		return false
	}
	cur := cleanExe
	for {
		parent := filepath.Dir(cur)
		isRoot := parent == cur || parent == "." || parent == `\`
		if !isAdminOnlyDACL(cur, isRoot) {
			return false
		}
		if isRoot {
			break
		}
		cur = parent
	}
	return true
}

func runSchtasksHidden(args ...string) error {
	cmd := exec.Command("schtasks.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd.Run()
}

// SyncStartWithWindows aligns Windows logon startup with both StartWithWindows and AlwaysRunAsAdmin.
// When elevated and alwaysAdmin is true, it installs a highest-privilege Task Scheduler logon task so
// subsequent logins launch as Administrator without UAC prompts; otherwise it uses HKCU Run.
func SyncStartWithWindows(enabled bool, exePath string, alwaysAdmin bool, currentlyElevated bool) error {
	cleanExe := strings.TrimSpace(exePath)
	if !enabled {
		_ = runSchtasksHidden("/Delete", "/F", "/TN", scheduledTaskName)
		return SetStartWithWindows(false, cleanExe)
	}
	if cleanExe == "" {
		return fmt.Errorf("executable path is empty")
	}
	if alwaysAdmin && currentlyElevated && IsAdminACLProtectedPath(cleanExe) {
		trCmd := fmt.Sprintf(`"%s" --minimized`, cleanExe)
		if err := runSchtasksHidden(
			"/Create", "/F",
			"/TN", scheduledTaskName,
			"/TR", trCmd,
			"/SC", "ONLOGON",
			"/RL", "HIGHEST",
			"/IT",
		); err == nil {
			_ = SetStartWithWindows(false, cleanExe)
			return nil
		}
	} else {
		_ = runSchtasksHidden("/Delete", "/F", "/TN", scheduledTaskName)
	}
	return SetStartWithWindows(true, cleanExe)
}

// RegisteredAutostartExe returns the executable path currently registered in HKCU Run, if any.
func RegisteredAutostartExe() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runValueName)
	if err != nil {
		return ""
	}
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, `"`) {
		if end := strings.IndexByte(val[1:], '"'); end > 0 {
			return strings.TrimSpace(val[1 : 1+end])
		}
	}
	fields := strings.Fields(val)
	if len(fields) > 0 && strings.HasSuffix(strings.ToLower(fields[0]), ".exe") {
		return fields[0]
	}
	return ""
}

// SetStartWithWindows configures non-admin auto-start under HKCU Run with --minimized.
func SetStartWithWindows(enabled bool, exePath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runRegPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("failed opening HKCU Run registry key: %w", err)
	}
	defer k.Close()

	if !enabled {
		err := k.DeleteValue(runValueName)
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	cleanExe := strings.TrimSpace(exePath)
	if cleanExe == "" {
		return fmt.Errorf("executable path is empty")
	}
	cmd := fmt.Sprintf(`"%s" --minimized`, cleanExe)
	return k.SetStringValue(runValueName, cmd)
}

// IsStartWithWindowsEnabled checks whether the HKCU Run entry is present.
func IsStartWithWindowsEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runValueName)
	return err == nil && strings.TrimSpace(val) != ""
}
