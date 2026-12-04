package wgbridge

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestDohBuiltinEndpointFallbackPreservesCloudflareHosts(t *testing.T) {
	if ip, ok := getBuiltinEndpointIP("engage.cloudflareclient.com"); !ok || ip != "162.159.192.1" {
		t.Fatalf("expected engage.cloudflareclient.com builtin 162.159.192.1, got ok=%v ip=%q", ok, ip)
	}
	if ip, ok := getBuiltinEndpointIP("consumer-masque.cloudflareclient.com"); !ok || ip != "162.159.198.2" {
		t.Fatalf("expected consumer-masque builtin 162.159.198.2, got ok=%v ip=%q", ok, ip)
	}
	if _, ok := getBuiltinEndpointIP("unknown.example.invalid"); ok {
		t.Fatal("unknown host must not have builtin fallback")
	}
	snap := getDohTelemetrySnapshot()
	for _, k := range []string{"cacheHits", "dohOk", "dohFails", "udpFallbacks", "sysFallbacks", "staleFallbacks", "builtinFallbacks", "lastErr"} {
		if _, exists := snap[k]; !exists {
			t.Fatalf("missing dohStats key %q", k)
		}
	}
}

func TestTcpDialFailureTrackingAndBlackholeMetrics(t *testing.T) {
	tcpDialConsecFails.Store(0)
	bSnap := getTcpDialTelemetrySnapshot()
	baseTotal := bSnap["total"].(uint64)
	baseOk := bSnap["ok"].(uint64)
	baseTimeouts := bSnap["timeouts"].(uint64)

	for i := 0; i < 4; i++ {
		recordTcpDialFailure(0x04, context.DeadlineExceeded)
	}
	midSnap := getTcpDialTelemetrySnapshot()
	if got := midSnap["consecFails"].(int64); got != 4 {
		t.Fatalf("expected consecFails=4, got %d", got)
	}
	if got := midSnap["total"].(uint64); got != baseTotal+4 {
		t.Fatalf("expected total=%d, got %d", baseTotal+4, got)
	}
	if got := midSnap["timeouts"].(uint64); got != baseTimeouts+4 {
		t.Fatalf("expected timeouts=%d, got %d", baseTimeouts+4, got)
	}
	codes := midSnap["socksErrCodes"].(map[string]uint64)
	if codes["0x04_hostUnreach"] < 4 {
		t.Fatalf("expected 0x04_hostUnreach >= 4, got %d", codes["0x04_hostUnreach"])
	}
	if !strings.Contains(strings.ToLower(midSnap["lastErr"].(string)), "deadline exceeded") {
		t.Fatalf("expected lastErr deadline exceeded, got %q", midSnap["lastErr"])
	}

	recordTcpDialSuccess()
	aftSnap := getTcpDialTelemetrySnapshot()
	if got := aftSnap["consecFails"].(int64); got != 0 {
		t.Fatalf("expected consecFails reset to 0 after success, got %d", got)
	}
	if got := aftSnap["ok"].(uint64); got != baseOk+1 {
		t.Fatalf("expected ok=%d, got %d", baseOk+1, got)
	}
}

func TestSocksAuthRejectBurstAndThrottleLogging(t *testing.T) {
	ClearDiagnostics()
	defer ClearDiagnostics()
	ResetSocksAuthRejectCount()
	socksBadPasswordCount.Store(0)
	socksMissingMethodCount.Store(0)
	socksEofAborts.Store(0)

	for i := 0; i < 6; i++ {
		socksBadPasswordCount.Add(1)
		recordSocksAuthReject("wrong username/password")
	}
	if got := GetSocksAuthRejectCount(); got != 6 {
		t.Fatalf("expected reject count 6, got %d", got)
	}

	diagMu.Lock()
	var authLines int
	for _, e := range diagEntries {
		if e.Category == "SOCKS_AUTH" && e.Code == "REJECT" {
			authLines++
		}
	}
	errLines := len(diagErrorEntries)
	diagMu.Unlock()

	if authLines != 3 {
		t.Fatalf("expected burst cap 3 SOCKS_AUTH/REJECT log lines, got %d", authLines)
	}
	if errLines != 3 {
		t.Fatalf("expected 3 entries in diagErrorEntries too, got %d", errLines)
	}
}

func TestDiagErrorBufferRunLengthCompactionAndBundleSchema(t *testing.T) {
	ClearDiagnostics()
	defer ClearDiagnostics()

	if !isDiagErrorOrWarn("TUNNEL", "DIAL_FAIL") {
		t.Fatal("expected TUNNEL/DIAL_FAIL classified as error/warn")
	}
	if isDiagErrorOrWarn("TUNNEL", "UP") {
		t.Fatal("did not expect TUNNEL/UP classified as error/warn")
	}

	clean := sanitizeDiagMessage("badPass=0 socksBadPassword=0 socksAuth=true socksAuthReject=7 socksPass=secret99 auth=tok123 PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	for _, keep := range []string{"badPass=0", "socksBadPassword=0", "socksAuth=true", "socksAuthReject=7"} {
		if !strings.Contains(clean, keep) {
			t.Fatalf("expected %q preserved, got %q", keep, clean)
		}
	}
	for _, scrub := range []string{"secret99", "tok123", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if strings.Contains(clean, scrub) {
			t.Fatalf("secret %q leaked in %q", scrub, clean)
		}
	}

	for i := 0; i < 4; i++ {
		RecordDiag("TUNNEL", "DIAL_FAIL", "i/o timeout")
	}
	RecordDiag("TUNNEL", "UP", "transport=masque-h3")
	RecordEndpointScore("masque-h3", "162.159.199.2:8095", true, 155, "")

	bundleRaw := BuildEngineDiagnosticsBundleJSON()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(bundleRaw), &parsed); err != nil {
		t.Fatalf("unmarshal BuildEngineDiagnosticsBundleJSON: %v", err)
	}
	for _, k := range []string{"detailed", "tcpDialStats", "throughput", "dohStats", "endpointScoreboard", "runtime", "udpTelemetry", "arbiter", "errorBuffer", "ringBuffer"} {
		if _, exists := parsed[k]; !exists {
			t.Fatalf("missing bundle key %q in %s", k, bundleRaw)
		}
	}
	errBuf := parsed["errorBuffer"].([]any)
	if len(errBuf) != 1 {
		t.Fatalf("expected 4 identical DIAL_FAIL entries compacted into 1, got %d: %v", len(errBuf), errBuf)
	}
	firstErr := errBuf[0].(map[string]any)
	if int(firstErr["count"].(float64)) != 4 {
		t.Fatalf("expected compacted count=4, got %v", firstErr["count"])
	}
}

func TestFastNetstackDisablesRackAndNestedMtuPolicy(t *testing.T) {
	SetDesktopMode(true)
	defer SetDesktopMode(false)

	localAddr := []netip.Addr{netip.MustParseAddr("172.16.0.2")}
	dnsAddr := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	dev, fnet, err := createFastNetTUNForTransport(localAddr, dnsAddr, 1280, "masque-h3")
	if err != nil {
		t.Fatalf("createFastNetTUNForTransport: %v", err)
	}
	defer dev.Close()

	var recOpt tcpip.TCPRecovery
	if tcpErr := fnet.stack.TransportProtocolOption(tcp.ProtocolNumber, &recOpt); tcpErr != nil {
		t.Fatalf("TransportProtocolOption(TCPRecovery): %v", tcpErr)
	}
	if recOpt != 0 {
		t.Fatalf("expected TCPRecovery(0) (RACK disabled to prevent UDP jitter false fast-retransmits), got %v", recOpt)
	}

	SetHostLinkMTU(1280, true)
	if !isNestedOrLowMtuLink() {
		t.Fatal("expected nested VPN link detection true")
	}
	SetHostLinkMTU(1500, false)
	if isNestedOrLowMtuLink() {
		t.Fatal("expected normal 1500 link detection false")
	}
	_ = time.Millisecond
}
