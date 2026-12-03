package org.telegram.wgplus.module;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.List;

import wgbridge.Wgbridge;

/**
 * Formats rich, privacy-safe Markdown telemetry sections from Go engine bundles
 * (workers[0..N], arbiter decision, DC1-5 matrix, SOCKS auth split), profile config,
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
            boolean boostPref = WgSpeedBooster.isEnabled(ctx);
            WgSpeedConflictScanner.ScanReport scan = WgSpeedConflictScanner.scan(ctx);
            boolean conflictNow = WgSpeedBooster.isExternalConflictActive(ctx);
            boolean lockedEngine = false;
            try {
                if (NativeBridgeLoader.isLoaded()) {
                    lockedEngine = Wgbridge.isExternalSpeedConflictLocked();
                }
            } catch (Throwable ignored) {
            }
            sb.append("- **Speed Booster & Conflict Audit**: prefEnabled=`").append(boostPref)
                    .append("`, conflictActive=`").append(conflictNow)
                    .append("`, engineStripingLocked=`").append(lockedEngine || conflictNow)
                    .append("`, source=`").append(WgDiagnosticsLog.sanitize(
                            conflictNow ? WgSpeedBooster.getConflictSourceLabel() : "none"))
                    .append("`, canDisableInApp=`").append(scan.canDisableInApp)
                    .append("`, hooks=`").append(WgDiagnosticsLog.sanitize(scan.hookedExternalClasses))
                    .append("`, counts=`").append(WgSpeedHooks.getStatsSummary()).append("`\n");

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

    static void appendRichGoBundleSections(StringBuilder sb, JSONObject root) {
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
    }
}
