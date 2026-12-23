//go:build linux || android

package wgbridge

import "golang.org/x/sys/unix"

// bootTimeNano uses kernel CLOCK_BOOTTIME so Android deep sleep advances the lease clock accurately.
func bootTimeNano() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return monoNano()
	}
	return int64(ts.Sec)*1_000_000_000 + int64(ts.Nsec)
}
