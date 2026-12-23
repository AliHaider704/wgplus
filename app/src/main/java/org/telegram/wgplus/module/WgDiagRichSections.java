package org.telegram.wgplus.module;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.os.Debug;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.List;
import java.util.Locale;

import wgbridge.Wgbridge;

/**
 * Formats rich, privacy-safe Markdown telemetry sections from Go engine bundles
 * (workers[0..N], arbiter decision, DC1-5 matrix, SOCKS auth split, tcpDial/DoH/throughput/scoreboard,
 * errorBuffer, compacted ringBuffer), profile inventory, runtime memory/DNS health, desync/sync/IPC/root audits,
 * speed-booster & conflict-scanner state, and pending client certificate approvals.
 */
final class WgDiagRichSections {

    private WgDiagRichSections() {
    }

    static void appendProfileAndBoosterSections(
            StringBuilder sb,
            Context ctx,
            WireGuardManager.TunnelConfig cfg,
            boolean inModule
    ) {
        if (sb == null) {
            return;
        }
        if (cfg != null) {
            boolean isCf = cfg.isCloudflareProfile();
            String tMode = WireGuardManager.safeTrim(cfg.transportMode).isEmpty() ? "auto" : cfg.transportMode.trim();
            String sMode = WireGuardManager.safeTrim(cfg.stripingMode).isEmpty() ? "auto" : cfg.stripingMode.trim();
            sb.append("- **Profile Transport Config**: type=`").append(isCf ? "Cloudflare" : "Standard-WG")
                    .append("`, configuredTransport=`").append(isCf ? tMode : "wireguard")
                    .append("`, configuredStriping=`").append(isCf ? sMode : "single")
                    .append("`, hasMasqueCreds=`").append(!WireGuardManager.safeTrim(cfg.masqueKey).isEmpty())
                    .append("`, hasReserved=`").append(!WireGuardManager.safeTrim(cfg.reserved).isEmpty())
                    .append("`\n");
        }

        if (ctx != null) {
            appendProfileInventorySection(sb, ctx);

            boolean boostPref = WgSpeedBooster.isEnabled(ctx);
            WgSpeedConflictScanner.ScanReport scan = WgSpeedConflictScanner.scan(ctx);
            boolean conflictNow = scan.conflict || WgSpeedBooster.hasAnyExternalConflictFlag();
            boolean snoozed = WgSpeedBooster.isCurrentConflictSnoozed(ctx);
            boolean lockedEngine = false;
            try {
                if (NativeBridgeLoader.isLoaded()) {
                    lockedEngine = Wgbridge.isExternalSpeedConflictLocked();
                }
            } catch (Throwable ignored) {
            }
            String auditSource = WgSpeedBooster.getConflictSourceLabel();
            if (conflictNow && auditSource.isEmpty() && scan.conflict) {
                auditSource = scan.sourceLabel;
            }
            sb.append("- **Speed Booster & Conflict Audit**: prefEnabled=`").append(boostPref)
                    .append("`, conflictActive=`").append(conflictNow)
                    .append("`, state=`").append(scan.state)
                    .append("`, scopeMode=`").append(WgDiagnosticsLog.sanitize(scan.scopeMode))
                    .append("`, snoozed=`").append(snoozed)
                    .append("`, engineStripingLocked=`").append(lockedEngine || conflictNow)
                    .append("`, source=`").append(WgDiagnosticsLog.sanitize(
                            conflictNow ? auditSource : "none"))
                    .append("`, canDisableInApp=`").append(scan.canDisableInApp)
                    .append("`, hooks=`").append(WgDiagnosticsLog.sanitize(scan.hookedExternalClasses))
                    .append("`, counts=`").append(WgSpeedBooster.getHookStatsSummary())
                    .append("`, hookDetail=`").append(WgSpeedBooster.getDetailedHookDiagSummary()).append("`\n");

            if (inModule) {
                try {
                    List<KeepaliveStatusProvider.PendingClientApproval> pending =
                            KeepaliveStatusProvider.getPendingClientApprovals(ctx);
                    if (!pending.isEmpty()) {
                        sb.append("- **Pending Client Cert Approvals**: ");
                        for (int i = 0; i < pending.size(); i++) {
                            KeepaliveStatusProvider.PendingClientApproval p = pending.get(i);
                            if (i > 0) sb.append("; ");
                            String c12 = p.certSha256 != null && p.certSha256.length() >= 12
                                    ? p.certSha256.substring(0, 12) : "?";
                            sb.append("`").append(p.pkg).append("` (cert12=").append(c12)
                                    .append(", changed=").append(p.certChanged).append(")");
                        }
                        sb.append("\n");
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void appendProfileInventorySection(StringBuilder sb, Context ctx) {
        try {
            List<WireGuardManager.TunnelConfig> list = WireGuardManager.loadProfiles(ctx);
            String activeId = WireGuardManager.getPrefs(ctx).getString(WireGuardManager.KEY_ACTIVE_PROFILE_ID, "");
            String connectedId = WireGuardManager.sConnectedProfileId;
            if (list == null || list.isEmpty()) {
                sb.append("- **Profile Inventory**: count=`0`\n");
                return;
            }
            sb.append("- **Profile Inventory (").append(list.size()).append(")**: ");
            int limit = Math.min(list.size(), 12);
            for (int i = 0; i < limit; i++) {
                WireGuardManager.TunnelConfig p = list.get(i);
                if (p == null) continue;
                if (i > 0) sb.append("; ");
                String name = WgDiagnosticsLog.sanitize(WireGuardManager.safeTrim(p.name));
                if (name.isEmpty()) name = "unnamed";
                if (name.length() > 28) name = name.substring(0, 28);
                boolean isAct = p.id != null && p.id.equals(activeId);
                boolean isConn = p.id != null && p.id.equals(connectedId);
                String tMode = WireGuardManager.safeTrim(p.transportMode).isEmpty() ? "auto" : p.transportMode.trim();
                sb.append("`").append(name).append("`(")
                        .append(p.isCloudflareProfile() ? ("CF/" + tMode) : (p.hasAwgConfigured() ? "AWG" : "WG"))
                        .append(",mtu=").append(p.mtu);
                if (isAct) sb.append(",ACTIVE");
                if (isConn) sb.append(",CONN");
                sb.append(")");
            }
            if (list.size() > limit) {
                sb.append("; +").append(list.size() - limit).append(" more");
            }
            sb.append("\n");
        } catch (Throwable ignored) {
        }
    }

    static void appendRuntimeAndAuditSections(
            StringBuilder sb,
            Context ctx,
            WireGuardManager.TunnelConfig cfg,
            boolean inModule
    ) {
        if (sb == null) {
            return;
        }
        try {
            Runtime rt = Runtime.getRuntime();
            long usedMb = Math.max(0L, (rt.totalMemory() - rt.freeMemory()) / (1024L * 1024L));
            long maxMb = Math.max(0L, rt.maxMemory() / (1024L * 1024L));
            long nativeMb = 0L;
            try {
                nativeMb = Math.max(0L, Debug.getNativeHeapAllocatedSize() / (1024L * 1024L));
            } catch (Throwable ignored) {
            }
            String dnsFam = "n/a";
            if (ctx != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                try {
                    ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
                    if (cm != null) {
                        Network active = cm.getActiveNetwork();
                        LinkProperties lp = active != null ? cm.getLinkProperties(active) : null;
                        if (lp != null && lp.getDnsServers() != null) {
                            int v4 = 0;
                            int v6 = 0;
                            for (InetAddress ia : lp.getDnsServers()) {
                                if (ia instanceof Inet4Address) v4++;
                                else if (ia instanceof Inet6Address) v6++;
                            }
                            dnsFam = "v4:" + v4 + ",v6:" + v6;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            sb.append("- **Runtime & Memory**: javaHeap=`").append(usedMb).append("/").append(maxMb)
                    .append("MB`, nativeHeap=`").append(nativeMb)
                    .append("MB`, dnsFamilies=`").append(dnsFam).append("`\n");
        } catch (Throwable ignored) {
        }

        sb.append("- **Desync Audit**: `").append(WgHealthAndContinuity.getDesyncAuditSummary()).append("`\n");
        if (ctx != null) {
            sb.append("- **Sync & IPC Security**: sync=(").append(WgSyncAndCreds.getSyncDiagnosticsSummary(ctx))
                    .append(")");
            if (inModule) {
                sb.append(" | ipc=(").append(KeepaliveStatusProvider.getSecurityAndIpcDiagSummary(ctx)).append(")");
            }
            sb.append("\n");
            sb.append("- **Daemon & Root Audit**: `").append(PrivilegeBridge.getDiagnosticsSummary(ctx)).append("`\n");
        }
        sb.append("- **Hook & Speed Audit**: `").append(WgSpeedBooster.getDetailedHookDiagSummary()).append("`\n");
        sb.append("- **Proxy Binder Audit**: `").append(WgProxyBinder.getDiagnosticsSummary()).append("`\n");
    }

    static void appendRichGoBundleSections(StringBuilder sb, JSONObject root) {
        appendRichGoBundleSections(sb, root, false);
    }

    static void appendRichGoBundleSections(StringBuilder sb, JSONObject root, boolean fullMode) {
        if (sb == null || root == null) {
            return;
        }
        JSONObject d = root.optJSONObject("detailed");
        if (d != null) {
            sb.append("- **Engine Modes & SOCKS Breakdown**: activeTransport=`")
                    .append(WgDiagnosticsLog.sanitize(d.optString("activeTransport", "?")))
                    .append("`, stripingMode=`").append(WgDiagnosticsLog.sanitize(d.optString("stripingMode", "auto")))
                    .append("`, activeChannels=`").append(d.optInt("activeChannels", 0))
                    .append("/").append(d.optInt("targetChannels", 0))
                    .append("`, conflictLocked=`").append(d.optBoolean("stripingLockedByConflict", false))
                    .append("`, bgPower=`").append(d.optBoolean("backgroundPowerMode", false))
                    .append("`, hostMtu=`").append(d.optInt("hostLinkMtu", 0))
                    .append("`, outerVpn=`").append(d.optBoolean("hostOuterVpn", false))
                    .append("`, socksRejects=`").append(d.optLong("socksAuthRejectCount", 0L))
                    .append("` (missingMethod=").append(d.optLong("socksMissingMethod", 0L))
                    .append(", badPass=").append(d.optLong("socksBadPassword", 0L))
                    .append(", eofAborts=").append(d.optLong("socksEofAborts", 0L)).append(")\n");
        }

        JSONObject arb = root.optJSONObject("arbiter");
        if (arb != null) {
            sb.append("- **Cloudflare Arbiter & Failovers**: mode=`")
                    .append(WgDiagnosticsLog.sanitize(arb.optString("mode", "?")))
                    .append("`, chosen=`").append(WgDiagnosticsLog.sanitize(arb.optString("chosen", "?")))
                    .append("`, warpRtt=`").append(arb.optLong("warpRttMs", -1L))
                    .append("ms`, masqueRtt=`").append(arb.optLong("masqueRttMs", -1L))
                    .append("ms`, reason=`").append(WgDiagnosticsLog.sanitize(arb.optString("reason", "")))
                    .append("`, evictedAux=`").append(arb.optLong("evictedAux", 0L))
                    .append("`, failovers=`").append(arb.optLong("autoFailovers", 0L))
                    .append("`, quicErrs=`").append(arb.optLong("masqueQuicErrors", 0L))
                    .append("`, mtuStepDowns=`").append(arb.optLong("mtuStepDowns", 0L)).append("`\n");
        }

        JSONObject tp = root.optJSONObject("throughput");
        if (tp != null) {
            double curRxMbps = (tp.optLong("curRxBps", 0L) * 8.0) / 1_000_000.0;
            double curTxMbps = (tp.optLong("curTxBps", 0L) * 8.0) / 1_000_000.0;
            double peakRxMbps = (tp.optLong("peakRxBps", 0L) * 8.0) / 1_000_000.0;
            double peakTxMbps = (tp.optLong("peakTxBps", 0L) * 8.0) / 1_000_000.0;
            sb.append("- **Throughput & MASQUE Counters**: cur=`")
                    .append(String.format(Locale.US, "%.2f/%.2f Mbps", curRxMbps, curTxMbps))
                    .append("`, peak=`")
                    .append(String.format(Locale.US, "%.2f/%.2f Mbps", peakRxMbps, peakTxMbps))
                    .append("`, h3Errs(tx/rx)=`").append(tp.optLong("h3TxErrs", 0L)).append("/").append(tp.optLong("h3RxErrs", 0L))
                    .append("`, h2Errs(tx/rx)=`").append(tp.optLong("h2TxErrs", 0L)).append("/").append(tp.optLong("h2RxErrs", 0L))
                    .append("`, dgramClamps=`").append(tp.optLong("dgramClamps", 0L))
                    .append("`, warmPool=`").append(tp.optInt("warmEndpoints", 0)).append("`\n");
        }

        JSONObject tcp = root.optJSONObject("tcpDialStats");
        if (tcp != null) {
            sb.append("- **TCP Dial Stats**: total=`").append(tcp.optLong("total", 0L))
                    .append("`, ok=`").append(tcp.optLong("ok", 0L))
                    .append("`, consecFails=`").append(tcp.optLong("consecFails", 0L))
                    .append("`, timeouts=`").append(tcp.optLong("timeouts", 0L))
                    .append("`, refused=`").append(tcp.optLong("refused", 0L))
                    .append("`, resets=`").append(tcp.optLong("resets", 0L))
                    .append("`, netUnreach=`").append(tcp.optLong("netUnreach", 0L)).append("`");
            JSONObject codes = tcp.optJSONObject("socksErrCodes");
            if (codes != null) {
                StringBuilder cb = new StringBuilder();
                String[] keys = new String[]{
                        "0x01_general", "0x03_netUnreach", "0x04_hostUnreach",
                        "0x05_refused", "0x06_ttl", "0x07_cmd", "0x08_atyp"
                };
                for (String k : keys) {
                    long v = codes.optLong(k, 0L);
                    if (v > 0L) {
                        if (cb.length() > 0) cb.append(",");
                        cb.append(k).append("=").append(v);
                    }
                }
                if (cb.length() > 0) {
                    sb.append(", socksCodes=`").append(cb).append("`");
                }
            }
            String lastErr = WgDiagnosticsLog.sanitize(tcp.optString("lastErr", ""));
            if (!lastErr.isEmpty()) {
                sb.append(", lastErr=`").append(lastErr).append("`");
            }
            sb.append("\n");
        }

        JSONObject doh = root.optJSONObject("dohStats");
        if (doh != null) {
            sb.append("- **DoH Resolution Audit**: cacheHits=`").append(doh.optLong("cacheHits", 0L))
                    .append("`, dohOk=`").append(doh.optLong("dohOk", 0L))
                    .append("`, dohFails=`").append(doh.optLong("dohFails", 0L))
                    .append("`, fallbacks(udp/sys/stale/builtin)=`")
                    .append(doh.optLong("udpFallbacks", 0L)).append("/")
                    .append(doh.optLong("sysFallbacks", 0L)).append("/")
                    .append(doh.optLong("staleFallbacks", 0L)).append("/")
                    .append(doh.optLong("builtinFallbacks", 0L)).append("`");
            String dErr = WgDiagnosticsLog.sanitize(doh.optString("lastErr", ""));
            if (!dErr.isEmpty()) {
                sb.append(", lastErr=`").append(dErr).append("`");
            }
            sb.append("\n");
        }

        JSONObject rt = root.optJSONObject("runtime");
        if (rt != null) {
            sb.append("- **Go Engine Runtime**: `").append(WgDiagnosticsLog.sanitize(rt.optString("goVersion", "?")))
                    .append("`, goroutines=`").append(rt.optInt("goroutines", 0))
                    .append("`, heapAlloc=`").append(String.format(Locale.US, "%.2fMB", rt.optDouble("heapAllocMB", 0.0)))
                    .append("`, sys=`").append(String.format(Locale.US, "%.2fMB", rt.optDouble("sysMB", 0.0)))
                    .append("`, numGC=`").append(rt.optLong("numGC", 0L)).append("`\n");
        }

        JSONArray board = root.optJSONArray("endpointScoreboard");
        if (board != null && board.length() > 0) {
            sb.append("- **Endpoint Scoreboard**: ");
            for (int i = 0; i < board.length(); i++) {
                JSONObject e = board.optJSONObject(i);
                if (e == null) continue;
                if (i > 0) sb.append("; ");
                sb.append(WgDiagnosticsLog.sanitize(e.optString("transport", "?")))
                        .append(":").append(e.optInt("port", 0))
                        .append(" ok=").append(e.optLong("ok", 0L)).append("/").append(e.optLong("attempts", 0L))
                        .append(" fail=").append(e.optLong("fails", 0L))
                        .append(" rtt=").append(e.optLong("lastRttMs", 0L)).append("ms");
            }
            sb.append("\n");
        }

        JSONArray workers = root.optJSONArray("workers");
        if (workers != null && workers.length() > 0) {
            sb.append("\n#### Multi-Channel Workers (").append(workers.length()).append(")\n```text\n");
            for (int i = 0; i < workers.length(); i++) {
                JSONObject w = workers.optJSONObject(i);
                if (w == null) continue;
                sb.append("#").append(w.optInt("idx", i))
                        .append(" [").append(WgDiagnosticsLog.sanitize(w.optString("role", "?"))).append("]")
                        .append(" tr=").append(WgDiagnosticsLog.sanitize(w.optString("transport", "?")))
                        .append(" :").append(w.optInt("epPort", 0))
                        .append(" mtu=").append(w.optInt("mtu", 0))
                        .append(" hs=").append(w.optLong("hsAgeSec", -1L)).append("s")
                        .append(" rx=").append(w.optLong("rxBytes", 0L))
                        .append(" tx=").append(w.optLong("txBytes", 0L))
                        .append(" tcp=").append(w.optLong("inFlightTcp", 0L))
                        .append(" fails=").append(w.optLong("dialFails", 0L))
                        .append(" cd=").append(w.optLong("cooldownRemSec", 0L)).append("s")
                        .append(" healthy=").append(w.optBoolean("healthy", false))
                        .append("\n");
            }
            sb.append("```\n");
        }

        JSONObject lv = root.optJSONObject("lastVerify");
        if (lv != null) {
            sb.append("- **Last Verify Route & Calls**: ok=`").append(lv.optBoolean("ok", false))
                    .append("`, exitOk=`").append(lv.optBoolean("exitOk", false))
                    .append("`, country=`").append(WgDiagnosticsLog.sanitize(lv.optString("country", "?")))
                    .append("`, exitRtt=`").append(lv.optLong("exitRttMs", 0L))
                    .append("ms`, udpOk=`").append(lv.optBoolean("udpOk", false))
                    .append("`, udpRtt=`").append(lv.optLong("udpRttMs", 0L)).append("ms`");
            String exitErr = WgDiagnosticsLog.sanitize(lv.optString("exitError", ""));
            if (!exitErr.isEmpty()) {
                sb.append(", exitErr=`").append(exitErr).append("`");
            }
            sb.append("\n");
            JSONArray dcs = lv.optJSONArray("dcLatencies");
            if (dcs != null && dcs.length() > 0) {
                sb.append("  - **Telegram DCs**: ");
                for (int i = 0; i < dcs.length(); i++) {
                    JSONObject dc = dcs.optJSONObject(i);
                    if (dc == null) continue;
                    if (i > 0) sb.append(", ");
                    sb.append(WgDiagnosticsLog.sanitize(dc.optString("dc", "DC" + (i + 1)))).append("=");
                    if (dc.optBoolean("ok", false)) {
                        sb.append(dc.optLong("rttMs", 0L)).append("ms");
                    } else {
                        sb.append("ERR(").append(WgDiagnosticsLog.sanitize(dc.optString("error", "?"))).append(")");
                    }
                }
                sb.append("\n");
            }
        }

        JSONArray errBuf = root.optJSONArray("errorBuffer");
        if (errBuf != null && errBuf.length() > 0) {
            int startIdx = (!fullMode && errBuf.length() > 25) ? (errBuf.length() - 25) : 0;
            sb.append("\n#### Go Engine Error Buffer (").append(errBuf.length() - startIdx).append(")\n```text\n");
            for (int i = startIdx; i < errBuf.length(); i++) {
                JSONObject o = errBuf.optJSONObject(i);
                if (o != null) {
                    sb.append(formatCompactGoDiagLine(o)).append("\n");
                }
            }
            sb.append("```\n");
        }
    }

    static String formatCompactGoDiagLine(JSONObject o) {
        if (o == null) {
            return "";
        }
        StringBuilder line = new StringBuilder();
        line.append("[").append(o.optString("ts")).append("] [")
                .append(o.optString("cat")).append("/").append(o.optString("code")).append("] ")
                .append(WgDiagnosticsLog.sanitize(o.optString("msg")));
        int count = o.optInt("count", 0);
        if (count > 1) {
            String lastTs = o.optString("lastTs", "");
            int tIdx = lastTs.indexOf('T');
            String hhmmss = (tIdx >= 0 && tIdx + 1 < lastTs.length()) ? lastTs.substring(tIdx + 1) : lastTs;
            if (hhmmss.endsWith("Z")) {
                hhmmss = hhmmss.substring(0, hhmmss.length() - 1);
            }
            line.append(" (x").append(count);
            if (!hhmmss.isEmpty()) {
                line.append(", last ").append(hhmmss);
            }
            line.append(")");
        }
        return line.toString();
    }
}
