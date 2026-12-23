//go:build !linux && !android && !windows

package wgbridge

func bootTimeNano() int64 {
	return monoNano()
}
