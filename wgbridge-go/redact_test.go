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

func TestRedactDiagnosticTextClosesExtendedGaps(t *testing.T) {
	in := strings.Join([]string{
		`{"token": "json secret token 123", "api_key": "sk-live-abc123"}`,
		`password="pass with spaces"`,
		`Authorization: Basic dXNlcjpzZWNyZXQ=`,
		`Cookie: session=abc987xyz`,
		`bare=162.159.192.1`,
		`adj=1.1.1.1,8.8.8.8`,
		`v4mapped=::ffff:162.159.192.1`,
		`v4mapped_loop=::ffff:127.0.0.1`,
		`loop=127.0.0.1`,
		`unspec=0.0.0.0`,
		`go=1.27.5`,
		`ver=v1.2.3.4`,
	}, " ")

	out := RedactDiagnosticText(in)

	for _, leaked := range []string{
		"json secret token 123",
		"sk-live-abc123",
		"pass with spaces",
		"dXNlcjpzZWNyZXQ=",
		"abc987xyz",
		"162.159.192.1",
		"1.1.1.1",
		"8.8.8.8",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("expected %q redacted from %q", leaked, out)
		}
	}

	for _, keep := range []string{
		"127.0.0.1",
		"0.0.0.0",
		"1.27.5",
		"v1.2.3.4",
	} {
		if !strings.Contains(out, keep) {
			t.Fatalf("expected %q preserved in %q", keep, out)
		}
	}
}
