package wgbridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func loadLiveBenchPayload(n int) []byte {
	const testFile = `C:\Users\Ali\Desktop\testfile-1gb.bin`
	if f, err := os.Open(testFile); err == nil {
		defer f.Close()
		buf := make([]byte, n)
		if _, err := io.ReadFull(f, buf); err == nil {
			return buf
		}
	}
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return buf
}

func withTransportAndStriping(awgParams, transport, striping string) string {
	var parts []string
	for _, tok := range strings.Split(awgParams, ";") {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		eq := strings.IndexByte(t, '=')
		if eq > 0 {
			k := strings.ToLower(strings.TrimSpace(t[:eq]))
			if k == "transport" || k == "striping" {
				continue
			}
		}
		parts = append(parts, t)
	}
	if transport != "" {
		parts = append(parts, "Transport="+transport)
	}
	if striping != "" {
		parts = append(parts, "Striping="+striping)
	}
	return strings.Join(parts, ";")
}

func newBenchHTTPClient(socksPort int, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	if socksPort > 0 {
		proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

func runLiveDownloadMbps(socksPort int, numBytes int) (float64, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	client := newBenchHTTPClient(socksPort, 35*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", numBytes), nil)
	if err != nil {
		return 0, 0, err
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, time.Since(t0), err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	dur := time.Since(t0)
	if err != nil {
		return 0, dur, err
	}
	if n < int64(numBytes/2) {
		return 0, dur, fmt.Errorf("short download: got %d / %d bytes (HTTP %d)", n, numBytes, resp.StatusCode)
	}
	mbps := (float64(n) * 8.0) / dur.Seconds() / 1e6
	return mbps, dur, nil
}

func runLiveSingleUploadMbps(socksPort int, payload []byte) (float64, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	client := newBenchHTTPClient(socksPort, 35*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://speed.cloudflare.com/__up", bytes.NewReader(payload))
	if err != nil {
		return 0, 0, err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	t0 := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(t0)
	if err != nil {
		return 0, dur, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, dur, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	mbps := (float64(len(payload)) * 8.0) / dur.Seconds() / 1e6
	return mbps, dur, nil
}

func runLiveParallelUploadMbps(socksPort int, payload []byte, streams int) (float64, time.Duration, error) {
	var wg sync.WaitGroup
	errs := make([]error, streams)
	t0 := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			// Separate http.Client + http.Transport per stream so HTTP/2 never coalesces onto 1 SOCKS5 socket.
			client := newBenchHTTPClient(socksPort, 35*time.Second)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://speed.cloudflare.com/__up", bytes.NewReader(payload))
			if err != nil {
				errs[idx] = err
				return
			}
			req.ContentLength = int64(len(payload))
			req.Header.Set("Content-Type", "application/octet-stream")
			resp, err := client.Do(req)
			if err != nil {
				errs[idx] = err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode >= 400 {
				errs[idx] = fmt.Errorf("stream %d HTTP %d", idx, resp.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	dur := time.Since(t0)
	okCount := 0
	var firstErr error
	for _, e := range errs {
		if e == nil {
			okCount++
		} else if firstErr == nil {
			firstErr = e
		}
	}
	if okCount == 0 {
		return 0, dur, firstErr
	}
	totalBytes := float64(okCount * len(payload))
	mbps := (totalBytes * 8.0) / dur.Seconds() / 1e6
	if firstErr != nil {
		return mbps, dur, fmt.Errorf("%d/%d ok (first err: %v)", okCount, streams, firstErr)
	}
	return mbps, dur, nil
}

func TestLiveSpeedAndUnblockMatrix(t *testing.T) {
	if os.Getenv("WGPLUS_LIVE_VERIFY") != "1" {
		t.Skip("set WGPLUS_LIVE_VERIFY=1 to run live speed matrix")
	}

	SetDesktopMode(true)
	defer SetDesktopMode(false)
	SetSocksAuth("", "")
	ResetSocksAuthRejectCount()
	defer StopTunnel()

	ul5 := loadLiveBenchPayload(5 * 1024 * 1024)
	ul2 := ul5[:2*1024*1024]

	dlMbps, dlDur, dlErr := runLiveDownloadMbps(0, 5*1024*1024)
	ul1Mbps, ul1Dur, ul1Err := runLiveSingleUploadMbps(0, ul5)
	ul4Mbps, ul4Dur, ul4Err := runLiveParallelUploadMbps(0, ul2, 4)
	t.Logf("[DIRECT] DL5MB=%.2f Mbps (%v, err=%v) | UL1x5MB=%.2f Mbps (%v, err=%v) | UL4x2MB=%.2f Mbps (%v, err=%v)",
		dlMbps, dlDur.Round(time.Millisecond), dlErr,
		ul1Mbps, ul1Dur.Round(time.Millisecond), ul1Err,
		ul4Mbps, ul4Dur.Round(time.Millisecond), ul4Err)

	cfgJSON, err := GenerateWarpConfigJSON()
	if err != nil {
		t.Fatalf("GenerateWarpConfigJSON ERR: %v | diag=%s", err, GetDiagnosticsJSON())
	}
	var cfg warpGeneratedConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		t.Fatalf("unmarshal config ERR: %v", err)
	}
	t.Logf("[PROFILE] reused single config: name=%s ep=%s mtu=%d hasMasque=%v",
		cfg.Name, cfg.Endpoint, cfg.MTU, cfg.MasqueKey != "")

	modes := []struct {
		name      string
		transport string
	}{
		{"MASQUE_H3", "masque-h3"},
		{"MASQUE_H2", "masque-h2"},
		{"WARP_AWG", "warp"},
		{"SMART_AUTO", "auto"},
	}

	for _, m := range modes {
		StopTunnel()
		invalidateArbiterCache()
		ResetClientTelemetry()
		ClearDiagnostics()
		time.Sleep(300 * time.Millisecond)

		awg := withTransportAndStriping(cfg.AwgParams, m.transport, "multi")
		tStart := time.Now()
		port, err := StartTunnelAdvanced(
			cfg.PrivateKey,
			"",
			cfg.ClientIP,
			cfg.DNS,
			cfg.PeerPublicKey,
			cfg.Endpoint,
			cfg.KeepAlive,
			cfg.MTU,
			awg,
			cfg.UseDoH,
		)
		startDur := time.Since(tStart)
		if err != nil {
			t.Logf("[%s] StartTunnelAdvanced ERR (%v): %v | cfgEp=%s masqueEp=%s | diag=%s",
				m.name, startDur.Round(time.Millisecond), err, cfg.Endpoint, cfg.MasqueIP, GetDiagnosticsJSON())
			continue
		}

		// Min wait 1500ms, then poll GetDetailedStatsJSON every 500ms up to 7s until activeChannels >= 3.
		pollStart := time.Now()
		time.Sleep(1500 * time.Millisecond)
		var statsCheck struct {
			ActiveChannels int `json:"activeChannels"`
		}
		for time.Since(pollStart) < 7*time.Second {
			_ = json.Unmarshal([]byte(GetDetailedStatsJSON()), &statsCheck)
			if statsCheck.ActiveChannels >= 3 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}

		verifyRaw := VerifyRouteAndCallsJSON(port, "", "")
		var vr routeAndCallsReport
		_ = json.Unmarshal([]byte(verifyRaw), &vr)
		var dcSummary []string
		for _, dc := range vr.DcLatencies {
			dcSummary = append(dcSummary, fmt.Sprintf("%s=%dms(ok=%v)", dc.DC, dc.RttMs, dc.Ok))
		}

		tDlMbps, tDlDur, tDlErr := runLiveDownloadMbps(port, 5*1024*1024)
		tUl1Mbps, tUl1Dur, tUl1Err := runLiveSingleUploadMbps(port, ul5)
		tUl4Mbps, tUl4Dur, tUl4Err := runLiveParallelUploadMbps(port, ul2, 4)
		statsRaw := GetDetailedStatsJSON()
		_ = json.Unmarshal([]byte(statsRaw), &statsCheck)
		arb := getArbiterDecisionSnapshot()

		t.Logf("[%s] start=%v port=%d settle=%v ch=%d verifyOk=%v exit=%s(%s,%dms,err=%s) udp=%v(%dms,err=%s) DCs=[%s]",
			m.name, startDur.Round(time.Millisecond), port, time.Since(pollStart).Round(time.Millisecond), statsCheck.ActiveChannels,
			vr.Ok, vr.ExitIP, vr.Country, vr.ExitRttMs, vr.ExitError,
			vr.UdpOk, vr.UdpRttMs, vr.UdpError, strings.Join(dcSummary, " "))
		t.Logf("[%s] DL5MB=%.2f Mbps (%v, err=%v) | UL1x5MB=%.2f Mbps (%v, err=%v) | UL4x2MB=%.2f Mbps (%v, err=%v)",
			m.name,
			tDlMbps, tDlDur.Round(time.Millisecond), tDlErr,
			tUl1Mbps, tUl1Dur.Round(time.Millisecond), tUl1Err,
			tUl4Mbps, tUl4Dur.Round(time.Millisecond), tUl4Err)
		if statsCheck.ActiveChannels < 2 || tDlErr != nil || tUl1Err != nil || tUl4Err != nil {
			t.Logf("[%s] arbiter=%+v | stats=%s | diag=%s", m.name, arb, statsRaw, GetDiagnosticsJSON())
		} else {
			t.Logf("[%s] arbiter=%+v | stats=%s", m.name, arb, statsRaw)
		}

		StopTunnel()
	}
}
