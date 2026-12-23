//go:build windows

package wgbridge

import "golang.org/x/sys/windows"

var (
	modKernel32BootTime = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount64  = modKernel32BootTime.NewProc("GetTickCount64")
)

// bootTimeNano uses GetTickCount64 on Windows (monotonic milliseconds including sleep/standby).
func bootTimeNano() int64 {
	if r, _, _ := procGetTickCount64.Call(); r != 0 {
		return int64(r) * 1_000_000
	}
	return monoNano()
}
