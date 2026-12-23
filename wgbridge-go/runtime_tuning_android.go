//go:build android

package wgbridge

import "runtime/debug"

func init() {
	debug.SetMemoryLimit(96 << 20)
	debug.SetGCPercent(100)
}
