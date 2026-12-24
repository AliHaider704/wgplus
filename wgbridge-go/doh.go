package wgbridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsMimeType        = "application/dns-message"
	dohCacheTTL        = 90 * time.Second
	maxDohCacheEntries = 128
	maxDohStaleEntries = 64
	dohParallelTimeout = 1800 * time.Millisecond
	dohRaceWaitTimeout = 1500 * time.Millisecond
	dohFallbackTimeout = 1500 * time.Millisecond
)

type dohCacheEntry struct {
	ip          string
	expiresNano int64
}

type dohUpstream struct {
	dialAddr   string
	serverName string
	url        string
}

var (
	dohUpstreams = []dohUpstream{
		{
			dialAddr:   "1.1.1.1:443",
			serverName: "cloudflare-dns.com",
			url:        "https://cloudflare-dns.com/dns-query",
		},
		{
			dialAddr:   "1.0.0.1:443",
			serverName: "cloudflare-dns.com",
			url:        "https://cloudflare-dns.com/dns-query",
		},
		{
			dialAddr:   "8.8.8.8:443",
			serverName: "dns.google",
			url:        "https://dns.google/dns-query",
		},
		{
			dialAddr:   "8.8.4.4:443",
			serverName: "dns.google",
			url:        "https://dns.google/dns-query",
		},
		{
			dialAddr:   "9.9.9.9:443",
			serverName: "dns.quad9.net",
			url:        "https://dns.quad9.net/dns-query",
		},
	}

	directUdpDnsServers = []string{
		"1.1.1.1:53",
		"8.8.8.8:53",
		"1.0.0.1:53",
		"9.9.9.9:53",
	}

	dohMu         sync.Mutex
	dohCache      = make(map[string]dohCacheEntry)
	dohStaleCache = make(map[string]string) // Last-Known-Good IP fallback across network blackouts
	dohStaleOrder []string
	customDohUp   *dohUpstream

	dohBuiltinEndpoints = map[string]string{
		"engage.cloudflareclient.com":            "162.159.192.1",
		"consumer-masque.cloudflareclient.com":   "162.159.198.2",
		"zero-trust-client.cloudflareclient.com": "162.159.198.2",
		"cloudflareclient.com":                   "162.159.192.1",
	}

	dohCacheHits          atomic.Uint64
	dohOkCount            atomic.Uint64
	dohFailCount          atomic.Uint64
	dohUdpFallbackCount   atomic.Uint64
	dohSysFallbackCount   atomic.Uint64
	dohStaleFallbackCount atomic.Uint64
	dohBuiltinCount       atomic.Uint64
	dohLastErrMu          sync.Mutex
	dohLastErr            string
)

func recordDohErr(err error) {
	if err == nil {
		return
	}
	dohLastErrMu.Lock()
	dohLastErr = sanitizeDiagMessage(err.Error())
	dohLastErrMu.Unlock()
}

func getBuiltinEndpointIP(host string) (string, bool) {
	ip, ok := dohBuiltinEndpoints[strings.ToLower(strings.TrimSpace(host))]
	return ip, ok && ip != ""
}

func getDohTelemetrySnapshot() map[string]any {
	dohLastErrMu.Lock()
	lastErr := dohLastErr
	dohLastErrMu.Unlock()
	return map[string]any{
		"cacheHits":        dohCacheHits.Load(),
		"dohOk":            dohOkCount.Load(),
		"dohFails":         dohFailCount.Load(),
		"udpFallbacks":     dohUdpFallbackCount.Load(),
		"sysFallbacks":     dohSysFallbackCount.Load(),
		"staleFallbacks":   dohStaleFallbackCount.Load(),
		"builtinFallbacks": dohBuiltinCount.Load(),
		"lastErr":          lastErr,
	}
}

// SetCustomDoH configures an optional user-specified DoH endpoint (e.g., self-hosted or AdGuard DoH)
// that joins the parallel Happy-Eyeballs DoH race ahead of built-in upstreams. Pass empty url to clear.
func SetCustomDoH(dialAddr, serverName, rawURL string) error {
	uStr := strings.TrimSpace(rawURL)
	dStr := strings.TrimSpace(dialAddr)
	sStr := strings.TrimSpace(serverName)

	if uStr == "" {
		dohMu.Lock()
		if customDohUp == nil {
			dohMu.Unlock()
			return nil
		}
		customDohUp = nil
		dohCache = make(map[string]dohCacheEntry)
		dohMu.Unlock()
		return nil
	}

	parsed, err := url.Parse(uStr)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" {
		return fmt.Errorf("invalid custom DoH URL %q: expected https://...", rawURL)
	}
	hostName := parsed.Hostname()
	if sStr == "" {
		sStr = hostName
	}
	if dStr == "" {
		port := parsed.Port()
		if port == "" {
			port = "443"
		}
		dStr = net.JoinHostPort(hostName, port)
	} else if _, _, sErr := net.SplitHostPort(dStr); sErr != nil {
		dStr = net.JoinHostPort(dStr, "443")
	}

	dohMu.Lock()
	if customDohUp != nil && customDohUp.dialAddr == dStr && customDohUp.serverName == sStr && customDohUp.url == uStr {
		dohMu.Unlock()
		return nil
	}
	customDohUp = &dohUpstream{
		dialAddr:   dStr,
		serverName: sStr,
		url:        uStr,
	}
	dohCache = make(map[string]dohCacheEntry)
	dohMu.Unlock()
	return nil
}

func activeDohUpstreams() []dohUpstream {
	dohMu.Lock()
	custom := customDohUp
	dohMu.Unlock()

	if custom == nil {
		out := make([]dohUpstream, len(dohUpstreams))
		copy(out, dohUpstreams)
		return out
	}
	out := make([]dohUpstream, 0, len(dohUpstreams)+1)
	out = append(out, *custom)
	out = append(out, dohUpstreams...)
	return out
}

// ClearDnsCache flushes TTL-cached DoH endpoint resolutions (used on network handoff / roaming)
// while preserving last-known-good emergency fallback IPs in dohStaleCache.
func ClearDnsCache() {
	dohMu.Lock()
	dohCache = make(map[string]dohCacheEntry)
	dohMu.Unlock()
	closeIdleDirectDoHClients()
}

func closeIdleDirectDoHClients() {
	dohClientMu.Lock()
	if len(dohClients) == 0 {
		dohClientMu.Unlock()
		return
	}
	old := dohClients
	dohClients = make(map[string]*http.Client)
	dohClientMu.Unlock()
	for _, c := range old {
		if c != nil {
			c.CloseIdleConnections()
		}
	}
}

// RegisterEndpointIpHint records a verified or pre-resolved IPv4 address for a hostname
// so Go can fall back to it in 0ms if carrier DNS and DoH are both unreachable on mobile data.
func RegisterEndpointIpHint(host string, ip string) {
	hKey := strings.ToLower(strings.TrimSpace(host))
	ipClean := strings.TrimSpace(ip)
	if hKey == "" || ipClean == "" {
		return
	}
	if parsed, err := netip.ParseAddr(ipClean); err == nil && parsed.Is4() && !isSinkholeIPv4(parsed, false) {
		dohMu.Lock()
		putStaleCachedIPLocked(hKey, parsed.String())
		dohMu.Unlock()
	}
}

func putStaleCachedIPLocked(key, ip string) {
	if key == "" || ip == "" {
		return
	}
	if _, exists := dohStaleCache[key]; !exists {
		for len(dohStaleCache) >= maxDohStaleEntries && len(dohStaleOrder) > 0 {
			oldest := dohStaleOrder[0]
			dohStaleOrder = dohStaleOrder[1:]
			delete(dohStaleCache, oldest)
		}
		if len(dohStaleCache) >= maxDohStaleEntries {
			for k := range dohStaleCache {
				delete(dohStaleCache, k)
				break
			}
		}
		dohStaleOrder = append(dohStaleOrder, key)
	}
	dohStaleCache[key] = ip
}

func getCachedDoH(host string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(host))
	nowNano := monoNano()
	dohMu.Lock()
	defer dohMu.Unlock()
	ent, ok := dohCache[key]
	if !ok || nowNano >= ent.expiresNano {
		delete(dohCache, key)
		return "", false
	}
	return ent.ip, true
}

func getStaleCachedIP(host string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(host))
	dohMu.Lock()
	defer dohMu.Unlock()
	ip, ok := dohStaleCache[key]
	return ip, ok && ip != ""
}

func putCachedDoH(host, ip string) {
	key := strings.ToLower(strings.TrimSpace(host))
	nowNano := monoNano()
	dohMu.Lock()
	putBoundedDohCacheLocked(dohCache, key, ip, nowNano+dohCacheTTL.Nanoseconds(), nowNano)
	if ip != "" {
		putStaleCachedIPLocked(key, ip)
	}
	dohMu.Unlock()
}

func putBoundedDohCacheLocked(cache map[string]dohCacheEntry, key, ip string, expiresNano, nowNano int64) {
	if _, exists := cache[key]; !exists && len(cache) >= maxDohCacheEntries {
		for k, ent := range cache {
			if nowNano >= ent.expiresNano {
				delete(cache, k)
			}
		}
		for len(cache) >= maxDohCacheEntries {
			var oldestKey string
			var oldestExp int64
			for k, ent := range cache {
				if oldestKey == "" || ent.expiresNano < oldestExp {
					oldestKey = k
					oldestExp = ent.expiresNano
				}
			}
			if oldestKey == "" {
				break
			}
			delete(cache, oldestKey)
		}
	}
	cache[key] = dohCacheEntry{
		ip:          ip,
		expiresNano: expiresNano,
	}
}

func encodeDnsQueryA(host string) ([]byte, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if clean == "" || len(clean) > 253 {
		return nil, fmt.Errorf("invalid DNS hostname %q", host)
	}
	labels := strings.Split(clean, ".")
	var buf bytes.Buffer
	// RFC 8484 Section 4.1: ID=0x0000, Flags=0x0100 (RD), QDCOUNT=1
	buf.Write([]byte{
		0x00, 0x00,
		0x01, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
	})
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label in %q", host)
		}
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0x00)
	// QTYPE=A (1), QCLASS=IN (1)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes(), nil
}

func skipDnsName(msg []byte, offset int) (int, error) {
	cur := offset
	hops := 0
	for {
		if cur >= len(msg) {
			return 0, errors.New("truncated DNS name")
		}
		b := msg[cur]
		if b == 0 {
			return cur + 1, nil
		}
		// Compression pointer (top two bits 11)
		if (b & 0xC0) == 0xC0 {
			if cur+1 >= len(msg) {
				return 0, errors.New("truncated DNS compression pointer")
			}
			return cur + 2, nil
		}
		if (b & 0xC0) != 0 {
			return 0, errors.New("unsupported DNS label flags")
		}
		cur += 1 + int(b)
		hops++
		if hops > 128 {
			return 0, errors.New("excessive DNS label count")
		}
	}
}

func isSinkholeIPv4(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() || !addr.Is4() {
		return true
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return true
	}
	if !allowLoopback && addr.IsLoopback() {
		return true
	}
	b := addr.As4()
	// 0.0.0.0/8 sinkhole block
	if b[0] == 0 {
		return true
	}
	// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 ISP intercept sinkholes (when not loopback)
	if !allowLoopback && addr.IsPrivate() {
		return true
	}
	return false
}

func parseDnsResponseA(msg []byte, allowLoopback bool) (netip.Addr, error) {
	if len(msg) < 12 {
		return netip.Addr{}, errors.New("short DNS response")
	}
	rcode := msg[3] & 0x0F
	if rcode != 0 {
		return netip.Addr{}, fmt.Errorf("DNS response RCODE=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return netip.Addr{}, errors.New("DNS response has zero answer records")
	}

	offset := 12
	for q := 0; q < qdCount; q++ {
		nextOff, err := skipDnsName(msg, offset)
		if err != nil {
			return netip.Addr{}, err
		}
		if nextOff+4 > len(msg) {
			return netip.Addr{}, errors.New("truncated DNS question")
		}
		offset = nextOff + 4
	}

	for a := 0; a < anCount; a++ {
		nextOff, err := skipDnsName(msg, offset)
		if err != nil {
			return netip.Addr{}, err
		}
		if nextOff+10 > len(msg) {
			return netip.Addr{}, errors.New("truncated DNS resource record header")
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(msg[nextOff+2 : nextOff+4])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		rdataStart := nextOff + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			return netip.Addr{}, errors.New("truncated DNS RDATA")
		}
		if rrType == 1 && rrClass == 1 && rdLen == 4 {
			var v4 [4]byte
			copy(v4[:], msg[rdataStart:rdataEnd])
			cand := netip.AddrFrom4(v4)
			if isSinkholeIPv4(cand, allowLoopback) {
				return netip.Addr{}, fmt.Errorf("rejected sinkhole/bogon DNS answer %s", cand.String())
			}
			return cand, nil
		}
		offset = rdataEnd
	}
	return netip.Addr{}, errors.New("no valid IPv4 A record in DNS response")
}

func resolveHostViaDoHEndpoint(
	ctx context.Context,
	client *http.Client,
	dohURL string,
	host string,
	allowLoopback bool,
) (netip.Addr, error) {
	wireQuery, err := encodeDnsQueryA(host)
	if err != nil {
		return netip.Addr{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wireQuery))
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("Content-Type", dnsMimeType)
	req.Header.Set("Accept", dnsMimeType)

	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("DoH HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return netip.Addr{}, err
	}
	return parseDnsResponseA(body, allowLoopback)
}

var (
	dohClientMu sync.Mutex
	dohClients  = make(map[string]*http.Client)
)

func newDirectDoHTransport(up dohUpstream, rootCAs *x509.CertPool) *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   false,
		IdleConnTimeout:     45 * time.Second,
		MaxIdleConnsPerHost: 4,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			rawConn, err := d.DialContext(ctx, "tcp", up.dialAddr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName: up.serverName,
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2", "http/1.1"},
				RootCAs:    rootCAs,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}
}

func getDirectDoHClient(up dohUpstream) *http.Client {
	key := up.dialAddr + "|" + up.serverName
	dohClientMu.Lock()
	defer dohClientMu.Unlock()
	if c, ok := dohClients[key]; ok {
		return c
	}
	if len(dohClients) >= 16 {
		clear(dohClients)
	}
	c := &http.Client{Transport: newDirectDoHTransport(up, nil)}
	dohClients[key] = c
	return c
}

func resolveHostViaParallelDoH(ctx context.Context, host string, timeout time.Duration) (netip.Addr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	upstreams := activeDohUpstreams()
	resCh := make(chan netip.Addr, len(upstreams))
	doneCh := make(chan struct{})
	var wg sync.WaitGroup
	for _, up := range upstreams {
		upstream := up
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := getDirectDoHClient(upstream)
			addr, err := resolveHostViaDoHEndpoint(rCtx, client, upstream.url, host, false)
			if err == nil && addr.IsValid() {
				select {
				case resCh <- addr:
				default:
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case winner := <-resCh:
		dohOkCount.Add(1)
		return winner, nil
	case <-doneCh:
		select {
		case winner := <-resCh:
			dohOkCount.Add(1)
			return winner, nil
		default:
			err := errors.New("all DoH upstreams failed")
			dohFailCount.Add(1)
			recordDohErr(err)
			return netip.Addr{}, err
		}
	case <-rCtx.Done():
		err := errors.New("parallel DoH resolution timed out")
		dohFailCount.Add(1)
		recordDohErr(err)
		return netip.Addr{}, err
	}
}

func cryptoRandDnsTxID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		if id := binary.BigEndian.Uint16(b[:]); id != 0 {
			return id
		}
	}
	return (uint16(time.Now().UnixNano()) & 0xfffe) | 1
}

func resolveHostViaDirectUdpDns(ctx context.Context, dnsServerAddr string, host string) (netip.Addr, error) {
	wireQuery, err := encodeDnsQueryA(host)
	if err != nil {
		return netip.Addr{}, err
	}
	txID := cryptoRandDnsTxID()
	binary.BigEndian.PutUint16(wireQuery[0:2], txID)

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", dnsServerAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	}

	if _, err := conn.Write(wireQuery); err != nil {
		return netip.Addr{}, err
	}
	resp := make([]byte, 1024)
	n, err := conn.Read(resp)
	if err != nil || n < 12 {
		return netip.Addr{}, errors.New("short UDP DNS reply")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != txID {
		return netip.Addr{}, errors.New("UDP DNS txid mismatch")
	}
	return parseDnsResponseA(resp[:n], false)
}

// ResolveEndpointDoH resolves a host:port WireGuard endpoint using a parallel Happy-Eyeballs race
// across encrypted RFC 8484 DNS-over-HTTPS upstreams (Cloudflare, Google, Quad9) with bogon/sinkhole
// filtering, falling back to parallel direct UDP DNS, system DNS, and last-known-good IP cache.
func ResolveEndpointDoH(rawEndpoint string, useDoH bool) (string, error) {
	return ResolveEndpointDoHContext(context.Background(), rawEndpoint, useDoH)
}

// ResolveEndpointDoHContext resolves a host:port WireGuard endpoint with cancellation support.
func ResolveEndpointDoHContext(ctx context.Context, rawEndpoint string, useDoH bool) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ep := strings.TrimSpace(rawEndpoint)
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint %q (expected host:port): %w", ep, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("invalid endpoint port %q", portStr)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(portNum)), nil
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(portNum)), nil
	}

	if cachedIP, ok := getCachedDoH(host); ok {
		dohCacheHits.Add(1)
		return net.JoinHostPort(cachedIP, strconv.Itoa(portNum)), nil
	}

	if ctx.Err() != nil {
		return "", ctx.Err()
	}

	if useDoH {
		// Launch DoH with a 350ms head start; if it hasn't resolved by then (e.g., ISP blocking
		// DoH), race direct UDP DNS & system resolver in parallel once instead of sequentially.
		fastCh := make(chan string, 1)
		dohDone := make(chan struct{})
		go func() {
			defer close(dohDone)
			if addr, dohErr := resolveHostViaParallelDoH(ctx, host, dohParallelTimeout); dohErr == nil && addr.IsValid() {
				ipStr := addr.String()
				putCachedDoH(host, ipStr)
				select {
				case fastCh <- net.JoinHostPort(ipStr, strconv.Itoa(portNum)):
				default:
				}
			}
		}()

		timer := time.NewTimer(350 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case res := <-fastCh:
			timer.Stop()
			return res, nil
		case <-dohDone:
			timer.Stop()
			select {
			case res := <-fastCh:
				return res, nil
			default:
			}
			// DoH failed in <350ms: run fast UDP/system fallback now.
			if sysAddr, sysErr := resolveEndpointFastFallback(ctx, host, portNum); sysErr == nil {
				return sysAddr, nil
			} else {
				recordDohErr(sysErr)
			}
		case <-timer.C:
			go func() {
				if sysAddr, sysErr := resolveEndpointFastFallback(ctx, host, portNum); sysErr == nil {
					select {
					case fastCh <- sysAddr:
					default:
					}
				}
			}()
			waitTimer := time.NewTimer(dohRaceWaitTimeout)
			select {
			case <-ctx.Done():
				waitTimer.Stop()
				return "", ctx.Err()
			case res := <-fastCh:
				waitTimer.Stop()
				return res, nil
			case <-waitTimer.C:
			}
		}
	} else {
		if sysAddr, sysErr := resolveEndpointFastFallback(ctx, host, portNum); sysErr == nil {
			return sysAddr, nil
		} else {
			recordDohErr(sysErr)
		}

		// Emergency DoH fallback even when useDoH=false if carrier/system UDP DNS blackholed port 53.
		if ctx.Err() == nil {
			if addr, dohErr := resolveHostViaParallelDoH(ctx, host, dohParallelTimeout); dohErr == nil && addr.IsValid() {
				ipStr := addr.String()
				putCachedDoH(host, ipStr)
				RecordDiag("DOH", "EMERGENCY_DOH_FALLBACK", host+"->"+ipStr)
				return net.JoinHostPort(ipStr, strconv.Itoa(portNum)), nil
			}
		}
	}

	if ctx.Err() != nil {
		return "", ctx.Err()
	}

	// Emergency fallback: if mobile carrier blocked both DoH and DNS during handoff, use last-known-good IP
	if staleIP, ok := getStaleCachedIP(host); ok {
		dohStaleFallbackCount.Add(1)
		return net.JoinHostPort(staleIP, strconv.Itoa(portNum)), nil
	}

	// Emergency offline Cloudflare fallback so WARP/MASQUE profiles never hard-fail on DNS blackout
	if builtinIP, ok := getBuiltinEndpointIP(host); ok {
		dohBuiltinCount.Add(1)
		putCachedDoH(host, builtinIP)
		RecordDiag("DOH", "BUILTIN_FALLBACK", host+"->"+builtinIP)
		return net.JoinHostPort(builtinIP, strconv.Itoa(portNum)), nil
	}

	return "", fmt.Errorf("failed to resolve endpoint host %q", host)
}

func resolveEndpointFastFallback(parentCtx context.Context, host string, portNum int) (string, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if err := parentCtx.Err(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parentCtx, dohFallbackTimeout)
	defer cancel()

	type fallbackAns struct {
		ip    string
		isUdp bool
	}
	resCh := make(chan fallbackAns, len(directUdpDnsServers)+1)

	// Race 1: Direct UDP DNS queries to 1.1.1.1:53, 8.8.8.8:53, 1.0.0.1:53, 9.9.9.9:53
	for _, srv := range directUdpDnsServers {
		dnsSrv := srv
		go func() {
			if addr, err := resolveHostViaDirectUdpDns(ctx, dnsSrv, host); err == nil && addr.IsValid() {
				select {
				case resCh <- fallbackAns{ip: addr.String(), isUdp: true}:
				default:
				}
			}
		}()
	}

	// Race 2: System Resolver
	go func() {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err == nil && len(ips) > 0 {
			for _, candidate := range ips {
				c := candidate.Unmap()
				if c.Is4() && !isSinkholeIPv4(c, false) {
					select {
					case resCh <- fallbackAns{ip: c.String(), isUdp: false}:
					default:
					}
					return
				}
			}
		}
	}()

	select {
	case ans := <-resCh:
		if ans.isUdp {
			dohUdpFallbackCount.Add(1)
		} else {
			dohSysFallbackCount.Add(1)
		}
		putCachedDoH(host, ans.ip)
		return net.JoinHostPort(ans.ip, strconv.Itoa(portNum)), nil
	case <-ctx.Done():
		return "", fmt.Errorf("failed to resolve endpoint host %q: timeout", host)
	}
}

func parseValidatedEndpointAddrPort(raw string) (netip.AddrPort, string, error) {
	ep := strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return netip.AddrPort{}, "", fmt.Errorf("invalid endpoint %q: %w", ep, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return netip.AddrPort{}, "", fmt.Errorf("invalid endpoint port %q", portStr)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.AddrPort{}, "", fmt.Errorf("endpoint %q must be an IP literal, not hostname", ep)
	}
	u := addr.Unmap()
	if !u.IsValid() || u.IsUnspecified() || u.IsMulticast() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() {
		return netip.AddrPort{}, "", fmt.Errorf("endpoint %q has disallowed IP address", ep)
	}
	ap := netip.AddrPortFrom(u, uint16(portNum))
	return ap, ap.String(), nil
}

func isIPLiteralEndpoint(raw string) bool {
	_, _, err := parseValidatedEndpointAddrPort(raw)
	return err == nil
}

func resolveEndpointStrict(raw string, useDoH bool) (string, error) {
	if _, canon, err := parseValidatedEndpointAddrPort(raw); err == nil {
		return canon, nil
	}
	resolved, err := ResolveEndpointDoH(raw, useDoH)
	if err != nil {
		return "", err
	}
	_, canon, vErr := parseValidatedEndpointAddrPort(resolved)
	if vErr != nil {
		return "", vErr
	}
	return canon, nil
}

// ExportDnsLkgCacheJSON serializes Last-Known-Good DNS resolutions for persistence across app restarts.
func ExportDnsLkgCacheJSON() string {
	dohMu.Lock()
	defer dohMu.Unlock()
	if len(dohStaleCache) == 0 {
		return "{}"
	}
	snap := make(map[string]string, len(dohStaleCache))
	for k, v := range dohStaleCache {
		if k != "" && v != "" {
			snap[k] = v
			if len(snap) >= 64 {
				break
			}
		}
	}
	if len(snap) == 0 {
		return "{}"
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// ImportDnsLkgCacheJSON merges validated Last-Known-Good DNS resolutions saved by the companion app.
func ImportDnsLkgCacheJSON(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil || len(parsed) == 0 {
		return
	}
	dohMu.Lock()
	defer dohMu.Unlock()
	for k, v := range parsed {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))
		if host == "" || len(host) > 253 {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil {
			continue
		}
		u := addr.Unmap()
		if !u.IsValid() || !u.Is4() || isSinkholeIPv4(u, false) {
			continue
		}
		putStaleCachedIPLocked(host, u.String())
	}
}
