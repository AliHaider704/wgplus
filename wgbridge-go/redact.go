package wgbridge

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	diagBearerRe        = regexp.MustCompile(`(?i)((?:authorization\s*[:=]\s*)?bearer\s+)([^\s,;]+)`)
	diagSecretKVRe      = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])((?:private_?key|preshared_?key|(?:(?:socks|proxy|shared)_?)?(?:pass(?:word|phrase)?|secret|token)|(?:proxy|shared)_?auth|auth)\s*[:=]\s*)([^\s,;]+)`)
	diagB64KeyRe        = regexp.MustCompile(`[A-Za-z0-9+/]{42,44}=`)
	diagHexKeyRe        = regexp.MustCompile(`\b[0-9a-fA-F]{32,128}\b`)
	diagPublicIpPortRe  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b`)
	diagBracketedIPv6Re = regexp.MustCompile(`\[([0-9a-fA-F:]+(?:%[A-Za-z0-9._-]+)?)\](?::\d{1,5})?`)
	diagBareIPv6Re      = regexp.MustCompile(`([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9._-]+)?`)
)

func isLoopbackIPv6Literal(raw string) bool {
	addrStr := raw
	if idx := strings.IndexByte(addrStr, '%'); idx >= 0 {
		addrStr = addrStr[:idx]
	}
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func redactIPv6InText(s string) string {
	s = diagBracketedIPv6Re.ReplaceAllStringFunc(s, func(m string) string {
		sub := diagBracketedIPv6Re.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		if isLoopbackIPv6Literal(sub[1]) {
			return m
		}
		if _, err := netip.ParseAddr(sub[1]); err != nil {
			return m
		}
		return "[IPV6_REDACTED]"
	})
	s = diagBareIPv6Re.ReplaceAllStringFunc(s, func(m string) string {
		if m == "::" {
			return m
		}
		// Reject pure decimal time tokens like 12:34:56 and validate strictly via netip.ParseAddr.
		addrStr := m
		if idx := strings.IndexByte(addrStr, '%'); idx >= 0 {
			addrStr = addrStr[:idx]
		}
		addr, err := netip.ParseAddr(addrStr)
		if err != nil || !addr.Is6() {
			return m
		}
		if addr.Unmap().IsLoopback() {
			return m
		}
		return "[IPV6_REDACTED]"
	})
	return s
}

// RedactDiagnosticText scrubs secrets, bearer tokens, WireGuard/MASQUE keys,
// non-loopback IPv4:port pairs, and non-loopback IPv6 literals from diagnostic text
// while preserving loopback addresses and numeric telemetry counters.
func RedactDiagnosticText(raw string) string {
	if raw == "" {
		return ""
	}
	s := diagBearerRe.ReplaceAllString(raw, "${1}[REDACTED]")
	s = diagSecretKVRe.ReplaceAllString(s, "${1}${2}[REDACTED]")
	s = diagPublicIpPortRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "127.") {
			return m
		}
		return "[IP_PORT_REDACTED]"
	})
	s = redactIPv6InText(s)
	s = diagB64KeyRe.ReplaceAllString(s, "[KEY_REDACTED]")
	s = diagHexKeyRe.ReplaceAllString(s, "[HEX_KEY_REDACTED]")
	return s
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "..."
}

func sanitizeDiagMessage(msg string) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		return ""
	}
	return truncateUTF8(RedactDiagnosticText(s), 360)
}
