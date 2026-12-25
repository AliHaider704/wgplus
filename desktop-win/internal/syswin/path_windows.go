package syswin

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const maxExpandLongPathBuf = 1 << 20

// StripExtendedPrefixWin converts extended-length Windows UNC paths (\\?\UNC\...)
// to standard UNC paths (\\...) and strips the \\?\ prefix from local paths.
func StripExtendedPrefixWin(p string) string {
	const uncPrefix = `\\?\UNC\`
	if len(p) >= len(uncPrefix) && strings.EqualFold(p[:len(uncPrefix)], uncPrefix) {
		return `\\` + p[len(uncPrefix):]
	}
	if strings.HasPrefix(p, `\\?\`) {
		return p[len(`\\?\`):]
	}
	return p
}

// HasReparsePointInChain reports whether path or any ancestor directory up to
// the volume root is a reparse point (symlink, junction, mount point).
// Fails closed (returns true) on empty path, invalid UTF-16, or attribute lookup errors.
func HasReparsePointInChain(path string) bool {
	cur := strings.TrimSpace(path)
	if cur == "" {
		return true
	}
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

// ExpandLongPathWin expands Windows 8.3 short names using GetLongPathNameW without
// resolving symlinks, junctions, or mount points. Fails closed on empty paths,
// buffer exhaustion, API errors, or empty results.
func ExpandLongPathWin(path string) (string, bool) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", false
	}
	u16, err := windows.UTF16PtrFromString(trimmed)
	if err != nil {
		return "", false
	}
	bufLen := uint32(windows.MAX_PATH)
	if l := len(trimmed) + 64; l > int(bufLen) {
		if l > maxExpandLongPathBuf {
			return "", false
		}
		bufLen = uint32(l)
	}
	for i := 0; i < 4; i++ {
		buf := make([]uint16, bufLen)
		n, gErr := windows.GetLongPathName(u16, &buf[0], bufLen)
		if gErr != nil || n == 0 {
			return "", false
		}
		if n < bufLen {
			out := strings.TrimSpace(StripExtendedPrefixWin(windows.UTF16ToString(buf[:n])))
			if out == "" {
				return "", false
			}
			return filepath.Clean(out), true
		}
		if n >= maxExpandLongPathBuf {
			return "", false
		}
		bufLen = n + 1
	}
	return "", false
}
