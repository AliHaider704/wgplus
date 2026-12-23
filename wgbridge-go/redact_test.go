package wgbridge

import (
	"strings"
	"testing"
)

func TestRedactDiagnosticTextScrubsSecretsAndPublicIPsWhileKeepingLoopbackAndCounters(t *testing.T) {
	in := strings.Join([]string{
		"ep=162.159.192.1:2408",
		"v6=2001:db8:abcd:0012::1",
		"local=127.0.0.1:10808",
		"Authorization: Bearer supersecretjwtvalue1234567890",
		"socksPass=mySecretPass42",
		"PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"hex=0123456789abcdef0123456789abcdef0123456789abcdef",
		"badPass=0 socksBadPassword=0 socksAuth=true socksAuthReject=7",
	}, " ")

	out := RedactDiagnosticText(in)

	for _, leaked := range []string{
		"162.159.192.1",
		"2001:db8:abcd:0012::1",
		"supersecretjwtvalue1234567890",
		"mySecretPass42",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"0123456789abcdef0123456789abcdef0123456789abcdef",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("expected %q redacted from %q", leaked, out)
		}
	}

	for _, keep := range []string{
		"127.0.0.1:10808",
		"badPass=0",
		"socksBadPassword=0",
		"socksAuth=true",
		"socksAuthReject=7",
	} {
		if !strings.Contains(out, keep) {
			t.Fatalf("expected %q preserved in %q", keep, out)
		}
	}

	// sanitizeDiagMessage must delegate to RedactDiagnosticText identically.
	if got := sanitizeDiagMessage(in); got != out {
		t.Fatalf("sanitizeDiagMessage diverged from RedactDiagnosticText:\ngot:  %q\nwant: %q", got, out)
	}
}
