package org.telegram.wgplus.module;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Multi-client topology, emitting client identity, per-client sync/trust/binding inventory,
 * and companion ecosystem audit formatter for both manual and Cloud diagnostic reports.
 */
final class WgMultiClientAudit {

    private WgMultiClientAudit() {
    }

    static void appendTopologyAndEmittingIdentity(
            StringBuilder sb,
            Context ctx,
            String pkg,
            String hostVer,
            int targetSdk,
            boolean inModule,
            boolean running,
            int port
    ) {
        if (sb == null || ctx == null) {
            return;
        }
        try {
            List<String> installed = ContinuityBridgeManager.getInstalledTargetPackages(ctx);
            Bundle hook = inModule
                    ? KeepaliveStatusProvider.readHookTelemetryBundle(ctx)
                    : (Looper.myLooper() != Looper.getMainLooper() ? WgSyncAndCreds.queryHookStatusFromProvider(ctx) : null);
            String instRaw = hook != null ? hook.getString(KeepaliveStatusProvider.RESULT_INSTANCES_JSON, "[]") : "[]";
            JSONArray instArr = (!instRaw.isEmpty() && instRaw.trim().startsWith("[")) ? new JSONArray(instRaw) : new JSONArray();
            int pendingCount = inModule
                    ? KeepaliveStatusProvider.getPendingClientApprovals(ctx).size()
                    : (WgSyncAndCreds.isProviderApprovalRequired() ? 1 : 0);

            int installedCnt = installed != null ? installed.size() : 0;
            int totalKnown = Math.max(installedCnt, instArr.length());
            String topology = totalKnown > 1 ? "MULTI_CLIENT" : "SINGLE_CLIENT";
            String scope = inModule ? "ECOSYSTEM_AUDIT" : "CLIENT_REPORT";

            sb.append("- **Client Topology**: `").append(topology)
                    .append("` | installedClients=`").append(installedCnt)
                    .append("` | activeHooked=`").append(instArr.length())
                    .append("` | pendingApproval=`").append(pendingCount)
                    .append("` | scope=`").append(scope).append("`\n");

            SharedPreferences sp = WireGuardManager.getPrefs(ctx);
            long rev = sp.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);
            String syncHash = sp.getString(WgSyncAndCreds.KEY_SHARED_SYNC_HASH, "");
            if (syncHash.isEmpty()) syncHash = "none";
            if (syncHash.length() > 12) syncHash = syncHash.substring(0, 12);
            List<WireGuardManager.TunnelConfig> profs = WireGuardManager.loadProfiles(ctx);
            String bindingRole;
            if (inModule) {
                bindingRole = running ? "companion_owner" : "companion_standby";
            } else {
                WireGuardManager.SharedHubSnapshot hub = WireGuardManager.sSharedHub;
                if (WireGuardManager.sLastBoundPort > 0 && running) {
                    bindingRole = (hub.port > 0 && !hub.isOwner) ? "shared_client" : "shared_owner";
                } else {
                    bindingRole = WgSyncAndCreds.isProviderApprovalRequired() ? "approval_blocked" : "standby";
                }
            }
            String trustLabel = inModule
                    ? "companion_master"
                    : (WgSyncAndCreds.isProviderApprovalRequired()
                        ? "pending_approval"
                        : "trusted(" + WgSyncAndCreds.getLastSyncPullSource() + ")");
            String passTag = WgSyncAndCreds.computeShortPassTag(WgSyncAndCreds.getActiveSocksPass(ctx));

            sb.append("- **Emitting Client**: pkg=`").append(WgDiagnosticsLog.sanitize(pkg))
                    .append("`, ver=`").append(hostVer == null || hostVer.isEmpty() ? "?" : WgDiagnosticsLog.sanitize(hostVer))
                    .append("`, targetSdk=`").append(targetSdk)
                    .append("`, mode=`").append(WireGuardManager.detectInjectionMode(ctx))
                    .append("`, trust=`").append(trustLabel)
                    .append("`, binding=`").append(bindingRole)
                    .append("`, port=`").append(port)
                    .append("`, wgEnabled=`").append(WireGuardManager.isAutoConnectEnabled(ctx))
                    .append("`, speedBoost=`").append(WgSpeedBooster.isEnabled(ctx))
                    .append("`, profiles=`").append(profs != null ? profs.size() : 0)
                    .append("`, syncRev=`").append(rev)
                    .append("`, syncHash=`").append(syncHash)
                    .append("`, passTag=`").append(passTag).append("`\n");
        } catch (Throwable ignored) {
        }
    }

    static void appendFullClientMatrix(
            StringBuilder sb,
            Context ctx,
            boolean inModule,
            String instancesJson,
            List<String> installed
    ) {
        if (sb == null || ctx == null) {
            return;
        }
        try {
            Map<String, JSONObject> instByPkg = new HashMap<>();
            if (instancesJson != null && instancesJson.trim().startsWith("[")) {
                JSONArray arr = new JSONArray(instancesJson);
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.optJSONObject(i);
                    if (o != null && !o.optString("pkg", "").isEmpty()) {
                        instByPkg.put(o.optString("pkg"), o);
                    }
                }
            }
            Set<String> allPkgs = new LinkedHashSet<>();
            if (installed != null) {
                allPkgs.addAll(installed);
            }
            allPkgs.addAll(instByPkg.keySet());
            if (allPkgs.isEmpty()) {
                return;
            }

            long masterRev = 0L;
            String masterHash = "";
            String masterPassTag = "";
            if (inModule) {
                SharedPreferences modSp = WireGuardManager.getPrefs(ctx);
                masterRev = modSp.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);
                masterHash = modSp.getString(WgSyncAndCreds.KEY_SHARED_SYNC_HASH, "");
                masterPassTag = WgSyncAndCreds.computeShortPassTag(WgSyncAndCreds.getActiveSocksPass(ctx));
            }

            PackageManager pm = null;
            try {
                pm = ctx.getPackageManager();
            } catch (Throwable ignored) {
            }

            boolean rootMirrorAvailable = inModule && PrivilegeBridge.isStandaloneDaemonAlive(ctx);
            Set<String> mirrorSet = new LinkedHashSet<>();
            if (rootMirrorAvailable) {
                try {
                    StringBuilder checkCmd = new StringBuilder();
                    for (String p : allPkgs) {
                        if (DaemonProcessHelper.isSafeToken(p)) {
                            checkCmd.append("if [ -s '/data/data/").append(p)
                                    .append("/files/wg_plus_sync_mirror.json' ]; then echo 'M:").append(p).append("'; fi; ");
                        }
                    }
                    if (checkCmd.length() > 0) {
                        PrivilegeBridge.ShellResult sr = PrivilegeBridge.runDaemonOnlyCommand(ctx, checkCmd.toString(), 2500);
                        if (sr != null && sr.output != null) {
                            for (String line : sr.output.split("\\r?\\n")) {
                                String t = line.trim();
                                if (t.startsWith("M:")) {
                                    mirrorSet.add(t.substring(2).trim());
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }

            sb.append("\n#### All Telegram Clients Status Matrix (").append(allPkgs.size()).append(")\n");
            for (String p : allPkgs) {
                JSONObject o = instByPkg.get(p);
                String ver = o != null ? WgDiagnosticsLog.sanitize(o.optString("ver", "")) : "";
                int tSdk = 0;
                if (pm != null) {
                    try {
                        PackageInfo pi = pm.getPackageInfo(p, 0);
                        if (pi != null) {
                            if (ver.isEmpty() && pi.versionName != null) ver = WgDiagnosticsLog.sanitize(pi.versionName);
                            if (pi.applicationInfo != null) tSdk = pi.applicationInfo.targetSdkVersion;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (ver.isEmpty()) ver = "?";
                String trust = inModule
                        ? KeepaliveStatusProvider.getClientTrustStatus(ctx, p)
                        : (p.equals(ctx.getPackageName()) && WgSyncAndCreds.isProviderApprovalRequired()
                            ? "pending_approval" : "linked");
                boolean hooked = o != null;
                sb.append("- `").append(p).append("` | ver=`").append(ver)
                        .append("` | sdk=`").append(tSdk)
                        .append("` | trust=`").append(trust)
                        .append("` | hooked=`").append(hooked ? "yes" : "no").append("`");
                if (o != null) {
                    long cRev = o.optLong("stateRev", -1L);
                    String cHash = WgDiagnosticsLog.sanitize(o.optString("syncHash", ""));
                    if (cHash.length() > 8) cHash = cHash.substring(0, 8);
                    String driftTag = "";
                    if (inModule && cRev >= 0L) {
                        boolean revOk = cRev == masterRev;
                        boolean hashOk = masterHash.isEmpty() || cHash.isEmpty() || masterHash.startsWith(cHash);
                        driftTag = (revOk && hashOk) ? ",SYNCED" : ",DRIFT";
                    }
                    String role = WgDiagnosticsLog.sanitize(o.optString("role", "?"));
                    int port = o.optInt("port", -1);
                    boolean up = o.optBoolean("running", false);
                    boolean boost = o.optBoolean("speedBoost", false);
                    boolean wgEn = o.optBoolean("wgEnabled", false);
                    int pCnt = o.optInt("profileCount", -1);
                    String src = WgDiagnosticsLog.sanitize(o.optString("syncSrc", "?"));
                    String passTag = WgDiagnosticsLog.sanitize(o.optString("passTag", ""));
                    String tgState = WgDiagnosticsLog.sanitize(o.optString("tgState", ""));
                    long ageSec = o.optLong("ageSec", -1L);
                    sb.append(" | sync=`rev:").append(cRev)
                            .append(cHash.isEmpty() ? "" : ("#" + cHash))
                            .append("/").append(src).append(driftTag).append("`")
                            .append(" | profiles=`").append(pCnt).append("`")
                            .append(" | wg=`").append(wgEn).append("`")
                            .append(" | boost=`").append(boost).append("`")
                            .append(" | conn=`").append(role).append(":").append(up).append(":").append(port).append("`");
                    if (!passTag.isEmpty()) {
                        boolean pMatch = !inModule || masterPassTag.isEmpty() || masterPassTag.equals(passTag);
                        sb.append(" | pass=`").append(passTag).append(pMatch ? "" : "(MISMATCH)").append("`");
                    }
                    if (!tgState.isEmpty()) {
                        sb.append(" | tg=`").append(tgState).append("`");
                    }
                    sb.append(" | age=`").append(ageSec).append("s`");
                } else {
                    sb.append(" | sync=`not_reported` | conn=`inactive`");
                }
                if (rootMirrorAvailable) {
                    sb.append(" | mirror=`").append(mirrorSet.contains(p)).append("`");
                }
                sb.append("\n");
            }
        } catch (Throwable ignored) {
        }
    }

    static boolean isSafeCacheRootDir(File dir) {
        return dir != null && dir.isDirectory();
    }
}
