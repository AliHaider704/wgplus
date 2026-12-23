package wgbridge

import "time"

// monoClockOrigin anchors monoNano() to Go's monotonic runtime clock so elapsed
// durations, TTLs, cooldowns, and idle checks remain immune to NTP or manual
// wall-clock jumps on Android and Windows.
var monoClockOrigin = time.Now()

// monoNano returns strictly positive monotonic nanoseconds since package initialization.
// Adding 1 guarantees valid timestamps are always > 0, preserving zero-value sentinel checks.
func monoNano() int64 {
	d := time.Since(monoClockOrigin).Nanoseconds()
	if d < 0 {
		return 1
	}
	return d + 1
}
