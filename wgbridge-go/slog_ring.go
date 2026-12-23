package wgbridge

import (
	"context"
	"fmt"
	"log/slog"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	diagStormWindowNano = int64(5 * time.Second)
	diagStormTailScan   = 16
	safeGoMaxGoroutines = 10
	safeGoMaxStackBytes = 64 * 1024
	safeGoSelfMaxBytes  = 450
	safeGoTopGMaxBytes  = 1150
	safeGoMaxDumpChars  = 1600
)

type correlationCtx struct {
	id      string
	opEpoch int64
}

var (
	activeCorrCtx        atomic.Pointer[correlationCtx]
	stormSuppressedCount atomic.Uint64
	recoveredPanicCount  atomic.Uint64
)

func sanitizeCorrID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(minInt(len(trimmed), 48))
	for i := 0; i < len(trimmed) && b.Len() < 48; i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// SetCorrelationContext updates the active operation correlation ID and epoch stamped onto
// subsequent structured diagnostic ring entries (lock-free, gomobile-safe).
func SetCorrelationContext(corrID string, opEpoch int64) {
	id := sanitizeCorrID(corrID)
	if id == "" && opEpoch <= 0 {
		activeCorrCtx.Store(nil)
		return
	}
	activeCorrCtx.Store(&correlationCtx{id: id, opEpoch: opEpoch})
}

// getCorrelationContext returns the active correlation ID and opEpoch, if any.
// Unexported so gobind (which forbids multi-return without trailing error) stays green.
func getCorrelationContext() (string, int64) {
	c := activeCorrCtx.Load()
	if c == nil {
		return "", 0
	}
	return c.id, c.opEpoch
}

func getCorrelationDiagSnapshot() map[string]any {
	id, ep := getCorrelationContext()
	return map[string]any{
		"id":      id,
		"opEpoch": ep,
	}
}

func getStormSuppressedCount() uint64 {
	return stormSuppressedCount.Load()
}

func getRecoveredPanicCount() uint64 {
	return recoveredPanicCount.Load()
}

// appendDiagEntryLocked folds matching events inside a 5s monotonic tail window so retry storms
// increment Count/LastTs in-place instead of evicting older root-cause entries from the ring buffer.
func appendDiagEntryLocked(buf *[]diagEntry, maxEntries int, entry diagEntry, nowMono int64) bool {
	if maxEntries <= 0 {
		return false
	}
	if entry.Count <= 0 {
		entry.Count = 1
	}
	entry.monoNs = nowMono

	s := *buf
	scanStart := len(s) - diagStormTailScan
	if scanStart < 0 {
		scanStart = 0
	}
	for i := len(s) - 1; i >= scanStart; i-- {
		cand := &s[i]
		if cand.Category == entry.Category &&
			cand.Code == entry.Code &&
			cand.Message == entry.Message &&
			cand.CorrID == entry.CorrID &&
			cand.OpEpoch == entry.OpEpoch &&
			nowMono-cand.monoNs >= 0 &&
			nowMono-cand.monoNs <= diagStormWindowNano {
			if cand.Count <= 0 {
				cand.Count = 1
			}
			cand.Count += entry.Count
			cand.LastTs = entry.Timestamp
			cand.monoNs = nowMono
			return true
		}
	}

	if len(s) >= maxEntries {
		copy(s, s[1:])
		s[len(s)-1] = entry
		*buf = s
	} else {
		*buf = append(s, entry)
	}
	return false
}

// summarizeTopGoroutines extracts at most maxCount goroutine stack snippets from runtime.Stack(all=true)
// and bounds the total output string length without trailing separators.
func summarizeTopGoroutines(allStacks string, maxCount int) string {
	if maxCount <= 0 {
		maxCount = safeGoMaxGoroutines
	}
	blocks := strings.Split(strings.TrimSpace(allStacks), "\n\n")
	if len(blocks) == 0 {
		return ""
	}
	var b strings.Builder
	written := 0
	for _, blk := range blocks {
		blk = strings.TrimSpace(blk)
		if blk == "" {
			continue
		}
		lines := strings.Split(blk, "\n")
		if len(lines) > 3 {
			lines = lines[:3]
		}
		snippet := strings.Join(lines, " | ")
		sepLen := 0
		if b.Len() > 0 {
			sepLen = 4 // len(" ;; ")
		}
		if b.Len()+sepLen+len(snippet) > safeGoTopGMaxBytes {
			if written == 0 {
				b.WriteString(truncateUTF8(snippet, safeGoTopGMaxBytes-3))
			}
			break
		}
		if sepLen > 0 {
			b.WriteString(" ;; ")
		}
		b.WriteString(snippet)
		written++
		if written >= maxCount {
			break
		}
	}
	return b.String()
}

// SafeGo launches fn in a goroutine guarded by panic recovery. On panic, it captures and redacts
// the panic value, stack trace, and top-10 goroutine summary into the structured error ring buffer.
func SafeGo(name string, fn func()) {
	if fn == nil {
		return
	}
	label := strings.TrimSpace(name)
	if label == "" {
		label = "worker"
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				var selfBuf [8192]byte
				sn := goruntime.Stack(selfBuf[:], false)
				allBuf := make([]byte, safeGoMaxStackBytes)
				an := goruntime.Stack(allBuf, true)

				selfLines := strings.Split(strings.TrimSpace(string(selfBuf[:sn])), "\n")
				if len(selfLines) > 6 {
					selfLines = selfLines[:6]
				}
				selfPart := truncateUTF8(strings.Join(selfLines, " | "), safeGoSelfMaxBytes-3)
				top10 := summarizeTopGoroutines(string(allBuf[:an]), safeGoMaxGoroutines)
				prefix := fmt.Sprintf("panic=%v stack=%s topG=", r, selfPart)
				msg := RedactDiagnosticText(prefix + top10)
				recordDiagInternal("PANIC", label, truncateUTF8(msg, safeGoMaxDumpChars))
				recoveredPanicCount.Add(1)
			}
		}()
		fn()
	}()
}

// ringSlogHandler bridges standard log/slog records directly into the bounded, redacted ring buffer.
type ringSlogHandler struct {
	level slog.Level
	group string
	attrs []slog.Attr
}

// NewRingSlogLogger returns a structured slog.Logger backed by the bounded diagnostic ring buffer.
func NewRingSlogLogger(minLevel slog.Level) *slog.Logger {
	return slog.New(&ringSlogHandler{level: minLevel})
}

func (h *ringSlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *ringSlogHandler) Handle(_ context.Context, r slog.Record) error {
	cat := "SLOG"
	if h.group != "" {
		cat = strings.ToUpper(h.group)
	}
	code := r.Level.String()
	var b strings.Builder
	b.WriteString(r.Message)
	writeAttr := func(a slog.Attr) {
		a.Value = a.Value.Resolve()
		if a.Equal(slog.Attr{}) {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(a.Value.String())
	}
	for _, a := range h.attrs {
		writeAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(a)
		return true
	})
	RecordDiag(cat, code, b.String())
	return nil
}

func (h *ringSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &ringSlogHandler{level: h.level, group: h.group, attrs: merged}
}

func (h *ringSlogHandler) WithGroup(name string) slog.Handler {
	g := strings.TrimSpace(name)
	if g == "" {
		return h
	}
	if h.group != "" {
		g = h.group + "_" + g
	}
	return &ringSlogHandler{level: h.level, group: g, attrs: append([]slog.Attr(nil), h.attrs...)}
}
