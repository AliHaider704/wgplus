package org.telegram.wgplus.module;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Synchronous Binder IPC bridge queried by hooked Telegram processes ({@code WireGuardManager})
 * and privileged automation callers (shell uid=2000 / root uid=0) via {@code ContentResolver.call}.
 */
public class KeepaliveStatusProvider extends ContentProvider {

    public static final String AUTHORITY = "org.telegram.wgplus.module.status";
    public static final String METHOD_ENSURE_STEALTH = "ensure_stealth";
    public static final String METHOD_QUERY_STATUS = "query_status";
    public static final String METHOD_REGISTER_DAEMON = "register_daemon";
    public static final String METHOD_CACHE_TX_CODE = "cache_tx_code";
    public static final String METHOD_REPORT_HOOK_ACTIVE = "report_hook_active";
    public static final String METHOD_QUERY_HOOK_STATUS = "query_hook_status";
    public static final String METHOD_REQUEST_REMOTE_HYGIENE = "request_remote_hygiene";

    // Privileged headless automation APIs (shell/root callers only)
    public static final String METHOD_AUTOMATION_STATUS = "automation_status";
    public static final String METHOD_AUTOMATION_VERIFY = "automation_verify";
    public static final String METHOD_AUTOMATION_QUICK_WARP = "automation_quick_warp";
    public static final String METHOD_AUTOMATION_IMPORT_CONF = "automation_import_conf";
    public static final String METHOD_AUTOMATION_CLEAN_CACHE = "automation_clean_cache";

    // Cross-client shared config/state sync APIs (companion + hooked Telegram packages)
    public static final String METHOD_SYNC_PULL_STATE = "sync_pull_shared_state";
    public static final Uri SYNC_NOTIFY_URI = Uri.parse("content://" + AUTHORITY + "/sync");
    private static final long STALE_INSTANCE_MAX_AGE_MS = 72L * 60L * 60L * 1000L;
    private static final java.util.concurrent.ConcurrentHashMap<Integer, Long> sLastDenyLogMs =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final AtomicLong sTotalIpcCalls = new AtomicLong(0L);
    private static final AtomicLong sDeniedIpcCalls = new AtomicLong(0L);
    private static final AtomicLong sSyncPullCount = new AtomicLong(0L);
    private static final AtomicLong sSyncPushCount = new AtomicLong(0L);
    private static final ConcurrentHashMap<String, String> sDeniedCallers = new ConcurrentHashMap<>();

    static void notifySyncChanged(Context ctx) {
        if (ctx == null) {
            return;
        }
        try {
            ctx.getContentResolver().notifyChange(SYNC_NOTIFY_URI, null);
        } catch (Throwable ignored) {
        }
    }
    public static final String METHOD_SYNC_PUSH_STATE = "sync_push_shared_state";
    public static final String METHOD_REGISTER_SHARED_TUNNEL = "register_shared_tunnel";
    public static final String METHOD_QUERY_SHARED_TUNNEL = "query_shared_tunnel";
    public static final String METHOD_CLEAR_SHARED_TUNNEL = "clear_shared_tunnel";
    public static final String METHOD_REQUEST_YIELD_TUNNEL = "request_yield_tunnel";
    public static final String METHOD_CLAIM_HUB_LEASE = "claim_hub_lease";
    public static final String METHOD_RENEW_HUB_LEASE = "renew_hub_lease";
    public static final String METHOD_REVOKE_HUB_LEASE = "revoke_hub_lease";
    public static final String METHOD_START_VOIP_RELAY = "start_voip_relay";
    public static final String METHOD_USAGE_COUNTER_PING = "usage_counter_ping";
    public static final String METHOD_USAGE_COUNTER_GET_STATE = "usage_counter_get_state";
    public static final String METHOD_USAGE_COUNTER_SET_OPT_OUT = "usage_counter_set_opt_out";
    public static final String EXTRA_JSON = "json";
    public static final String EXTRA_HOST = "host";
    public static final String EXTRA_PORT = "port";
    public static final String RESULT_LOCAL_PORT = "local_port";
    public static final String RESULT_LOCAL_ADDR = "local_addr";

    public static final String EXTRA_PID = "pid";
    public static final String EXTRA_WANTS_ALWAYS_AWAKE = "wants_always_awake";

    public static final String RESULT_STEALTH_PROTECTED = "stealth_protected";
    public static final String RESULT_FORCED_IMPORTANT = "forced_important";
    public static final String RESULT_LISTENER_ACTIVE = "listener_active";
    public static final String RESULT_TIER = "tier";
    public static final String RESULT_PRIVILEGE_MODE = "privilege_mode";
    public static final String RESULT_SELF_PRIVILEGED = "self_privileged";
    public static final String RESULT_DAEMON_ACTIVE = "daemon_active";
    public static final String RESULT_ROOT_ACTIVE = "root_active";
    public static final String RESULT_SECURE_SETTINGS = "secure_settings_granted";
    public static final String RESULT_ADB_PAIRED = "adb_paired";
    public static final String RESULT_ADB_TCP_PORT = "adb_tcp_port";
    public static final String RESULT_HOOK_PKG = "hook_pkg";
    public static final String RESULT_HOOK_LAST_MS = "hook_last_ms";
    public static final String RESULT_HYGIENE_REQ_MS = "hygiene_req_ms";
    public static final String RESULT_HYGIENE_REASON = "hygiene_reason";
    public static final String RESULT_INSTANCES_JSON = "instances_json";
    public static final String RESULT_JSON = "json";
    public static final String RESULT_EXT_SPEED_CONFLICT = "extSpeedConflict";
    public static final String RESULT_EXT_SPEED_SOURCE = "extSpeedSource";
    public static final String RESULT_EXT_SPEED_PKG = "extSpeedPkg";
    public static final String RESULT_IPC_DENIED = "ipc_denied";
    public static final String RESULT_IPC_DENY_REASON = "ipc_deny_reason";

    private static final String TELESPEED_PKG = "io.github.tehcneko.telespeed";
    private static final long EXT_SPEED_CACHE_TTL_MS = 60_000L;
    private static final Pattern TELESPEED_PREF_PATTERN = Pattern.compile(
            "<string\\s+name=\"speed\"\\s*>([^<]*)</string>",
            Pattern.CASE_INSENSITIVE
    );
    private static final Object EXT_SPEED_PROBE_LOCK = new Object();

    public static void invalidateExternalSpeedConflictCache() {
        sExtSpeedConflictCache.clear();
    }

    private static final class CachedExtConflict {
        final long tsMs;
        final String source;
        final String pkg;

        CachedExtConflict(long tsMs, String source, String pkg) {
            this.tsMs = tsMs;
            this.source = source != null ? source : "";
            this.pkg = pkg != null ? pkg : "";
        }
    }

    private static final ConcurrentHashMap<String, CachedExtConflict> sExtSpeedConflictCache =
            new ConcurrentHashMap<>();

    private static final String HOOK_PREFS = "wg_plus_hook_telemetry";
    private static final String KEY_HOOK_PKG = "hook_last_pkg";
    private static final String KEY_HOOK_LAST_MS = "hook_last_epoch_ms";
    private static final String KEY_HOOK_PACKAGES_JSON = "hook_packages_json";
    private static final String KEY_INSTANCE_PREFIX = "inst_";
    private static final String KEY_HYGIENE_REQ_MS = "hygiene_req_ms";
    private static final String KEY_HYGIENE_REASON = "hygiene_reason";
    private static final String KEY_LAST_PROVIDER_BUILD_FP = "last_provider_build_fp";
    private static final AtomicBoolean sUpgradeHygieneChecked = new AtomicBoolean(false);
    private static final ExecutorService UPGRADE_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "wgplus-upgrade-hygiene");
        t.setDaemon(true);
        return t;
    });
    private static final long VISIBILITY_GRANT_INTERVAL_MS = 900_000L;
    private static volatile long sLastVisibilityGrantMs = 0L;
    private static volatile String sLastGrantedPkgCsv = "";

    static long safeElapsedRealtime() {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    public static void grantVisibilityToInstalledTargets(Context ctx) {
        grantVisibilityToInstalledTargets(ctx, false);
    }

    public static void grantVisibilityToInstalledTargets(Context ctx, boolean force) {
        if (ctx == null) {
            return;
        }
        long now = safeElapsedRealtime();
        if (!force && sLastVisibilityGrantMs > 0L && now >= sLastVisibilityGrantMs
                && (now - sLastVisibilityGrantMs) < VISIBILITY_GRANT_INTERVAL_MS && !sLastGrantedPkgCsv.isEmpty()) {
            return;
        }
        sLastVisibilityGrantMs = now;
        try {
            List<String> targets = ContinuityBridgeManager.getInstalledTargetPackages(ctx);
            if (targets == null || targets.isEmpty()) {
                return;
            }
            Uri providerUri = Uri.parse("content://" + AUTHORITY);
            PackageManager pm = null;
            try {
                pm = ctx.getPackageManager();
            } catch (Throwable ignored) {
            }
            String myPkg = ctx.getPackageName();
            StringBuilder csv = new StringBuilder();
            for (String pkg : targets) {
                if (pkg == null || pkg.isEmpty() || pkg.equals(myPkg)) {
                    continue;
                }
                long installTs = 0L;
                long updateTs = 0L;
                if (pm != null) {
                    try {
                        PackageInfo pi = pm.getPackageInfo(pkg, 0);
                        if (pi != null) {
                            installTs = pi.firstInstallTime;
                            updateTs = pi.lastUpdateTime;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (csv.length() > 0) {
                    csv.append(',');
                }
                csv.append(pkg).append('@').append(installTs).append('@').append(updateTs);
                try {
                    ctx.grantUriPermission(
                            pkg,
                            providerUri,
                            Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                    );
                } catch (Throwable t) {
                    WgDiagnosticsLog.record("IPC", "GRANT_URI_WARN",
                            "pkg=" + pkg + " err=" + t.getClass().getSimpleName());
                }
            }
            String joined = csv.toString();
            if (force || !joined.equals(sLastGrantedPkgCsv)) {
                sLastGrantedPkgCsv = joined;
                WireGuardManager.publishWorldReadableSyncBundle(ctx);
            }
        } catch (Throwable ignored) {
        }
    }

    private static SharedPreferences hookPrefs(Context ctx) {
        Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        return appCtx.getSharedPreferences(HOOK_PREFS, Context.MODE_PRIVATE);
    }

    public static void recordHookHeartbeatLocal(Context ctx, String pkg) {
        recordHookHeartbeatLocal(ctx, pkg, null);
    }

    public static void recordHookHeartbeatLocal(Context ctx, String pkg, Bundle extras) {
        if (ctx == null || pkg == null || pkg.isEmpty()) {
            return;
        }
        String safe = sanitizePackageName(pkg);
        if (safe.isEmpty()) {
            return;
        }
        long now = System.currentTimeMillis();
        SharedPreferences prefs = hookPrefs(ctx);
        JSONObject map = new JSONObject();
        try {
            String raw = prefs.getString(KEY_HOOK_PACKAGES_JSON, "");
            if (!raw.isEmpty()) {
                map = new JSONObject(raw);
            }
            map.put(safe, now);
        } catch (Throwable ignored) {
        }
        JSONObject inst = new JSONObject();
        try {
            String prevRaw = prefs.getString(KEY_INSTANCE_PREFIX + safe, "");
            if (!prevRaw.isEmpty()) {
                inst = new JSONObject(prevRaw);
            }
        } catch (Throwable ignored) {
        }
        try {
            inst.put("pkg", safe);
            inst.put("ts", now);
            if (extras != null) {
                String ver = extras.getString("host_ver", "");
                if (!ver.isEmpty()) inst.put("ver", ver);
                String mode = extras.getString("mode", "");
                if (!mode.isEmpty()) inst.put("mode", mode);
                String role = extras.getString("role", "");
                if (!role.isEmpty()) inst.put("role", role);
                if (extras.containsKey("port")) inst.put("port", extras.getInt("port", -1));
                if (extras.containsKey("running")) inst.put("running", extras.getBoolean("running", false));
                if (extras.containsKey("shared")) inst.put("shared", extras.getBoolean("shared", false));
                String tgState = extras.getString("tg_state", "");
                if (!tgState.isEmpty()) inst.put("tgState", tgState);
                String lastEv = extras.getString("last_event", "");
                if (!lastEv.isEmpty()) inst.put("lastEvent", lastEv);
                if (extras.containsKey("state_rev")) inst.put("stateRev", extras.getLong("state_rev", 0L));
                String syncHash = extras.getString("sync_hash", "");
                if (!syncHash.isEmpty()) inst.put("syncHash", syncHash);
                String syncSrc = extras.getString("sync_src", "");
                if (!syncSrc.isEmpty()) inst.put("syncSrc", syncSrc);
                if (extras.containsKey("profile_count")) inst.put("profileCount", extras.getInt("profile_count", 0));
                String actProf = extras.getString("active_profile", "");
                if (!actProf.isEmpty()) inst.put("activeProfile", actProf);
                if (extras.containsKey("speed_boost")) inst.put("speedBoost", extras.getBoolean("speed_boost", true));
                if (extras.containsKey("wg_enabled")) inst.put("wgEnabled", extras.getBoolean("wg_enabled", false));
                if (extras.containsKey("wants_awake")) inst.put("wantsAwake", extras.getBoolean("wants_awake", false));
                if (extras.containsKey("binding_ok")) inst.put("bindingOk", extras.getBoolean("binding_ok", false));
                String passTag = extras.getString("pass_tag", "");
                if (!passTag.isEmpty()) inst.put("passTag", passTag);
            }
        } catch (Throwable ignored) {
        }
        prefs.edit()
                .putString(KEY_HOOK_PKG, safe)
                .putLong(KEY_HOOK_LAST_MS, now)
                .putString(KEY_HOOK_PACKAGES_JSON, map.toString())
                .putString(KEY_INSTANCE_PREFIX + safe, inst.toString())
                .apply();
        if (extras != null && (extras.containsKey("wants_awake") || extras.containsKey("wg_enabled") || extras.containsKey("running"))) {
            boolean activeWanted = extras.containsKey("wants_awake")
                    ? extras.getBoolean("wants_awake", false)
                    : (extras.getBoolean("wg_enabled", false) || extras.getBoolean("running", false));
            ContinuityBridgeManager.syncActiveTargetStateFromHeartbeat(ctx, safe, activeWanted);
        }
    }

    public static java.util.Map<String, Boolean> getHookedPackageAwakeStates(Context ctx) {
        java.util.LinkedHashMap<String, Boolean> out = new java.util.LinkedHashMap<>();
        if (ctx == null) {
            return out;
        }
        try {
            long now = System.currentTimeMillis();
            PackageManager pm = null;
            try {
                pm = ctx.getPackageManager();
            } catch (Throwable ignored) {
            }
            SharedPreferences p = hookPrefs(ctx);
            Map<String, ?> all = p.getAll();
            if (all != null) {
                for (Map.Entry<String, ?> e : all.entrySet()) {
                    if (e.getKey() == null || !e.getKey().startsWith(KEY_INSTANCE_PREFIX) || !(e.getValue() instanceof String)) {
                        continue;
                    }
                    try {
                        JSONObject o = new JSONObject((String) e.getValue());
                        String pkg = sanitizePackageName(o.optString("pkg", e.getKey().substring(KEY_INSTANCE_PREFIX.length())));
                        if (pkg.isEmpty() || pkg.equals(ctx.getPackageName())) {
                            continue;
                        }
                        long ts = o.optLong("ts", 0L);
                        if (ts <= 0L || (now - ts) > STALE_INSTANCE_MAX_AGE_MS) {
                            continue;
                        }
                        if (pm != null && !isPackageInstalled(pm, pkg)) {
                            continue;
                        }
                        boolean wants;
                        if (o.has("wantsAwake")) {
                            wants = o.optBoolean("wantsAwake", false);
                        } else if (o.has("wgEnabled") || o.has("running")) {
                            wants = o.optBoolean("wgEnabled", false) || o.optBoolean("running", false);
                        } else {
                            wants = true;
                        }
                        out.put(pkg, wants);
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    public static void requestRemoteHygieneLocal(Context ctx) {
        requestRemoteHygieneLocal(ctx, "remote_hygiene");
    }

    public static void requestRemoteHygieneLocal(Context ctx, String reason) {
        if (ctx == null) {
            return;
        }
        String safeReason = (reason != null && !reason.trim().isEmpty()) ? reason.trim() : "remote_hygiene";
        hookPrefs(ctx).edit()
                .putLong(KEY_HYGIENE_REQ_MS, System.currentTimeMillis())
                .putString(KEY_HYGIENE_REASON, safeReason)
                .apply();
    }

    /**
     * Event-driven, zero-polling upgrade cleaner executed on APK replacement or provider build
     * fingerprint change: cycles stale {@code wgplus_daemon}, purges safe temporary caches across
     * module and installed Telegram clients via daemon, and notifies foreground/non-root clients.
     */
    public static void ensureModuleUpgradeHygiene(final Context ctx, final boolean fromPackageReplaced) {
        if (ctx == null) {
            return;
        }
        if (!fromPackageReplaced && !sUpgradeHygieneChecked.compareAndSet(false, true)) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        UPGRADE_EXEC.execute(() -> {
            try {
                SharedPreferences hp = hookPrefs(appCtx);
                String prevFp = hp.getString(KEY_LAST_PROVIDER_BUILD_FP, "");
                String curFp = ModuleHygieneManager.computeModuleBuildFingerprint(appCtx, null);
                boolean fpChanged = !curFp.equals(prevFp);
                if (!fromPackageReplaced && !fpChanged) {
                    return;
                }
                hp.edit().putString(KEY_LAST_PROVIDER_BUILD_FP, curFp).apply();
                if (!fromPackageReplaced && prevFp.isEmpty()) {
                    // First launch baseline: no prior version upgrade occurred yet.
                    return;
                }
                sUpgradeHygieneChecked.set(true);
                invalidateExternalSpeedConflictCache();
                ContinuityBridgeManager.resetRevocationCache(appCtx);
                try {
                    SharedPreferences sp = appCtx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                    WgHubLeaseStore.clearSharedOwnerFieldsPreservingEpoch(sp);
                } catch (Throwable ignored) {
                }
                ModuleHygieneManager.cleanCachesImmediateForTransition(appCtx, "module_update");
                requestRemoteHygieneLocal(appCtx, "module_update");
                PrivilegeBridge.stopStandaloneDaemon(appCtx);
                ContinuityBridgeManager.onDeviceBootOrPackageUpdated(appCtx);

                // Briefly wait for fresh wgplus_daemon registration if root/ADB is active, then purge
                // target app temp caches & restart only active hooked clients cleanly without su toasts.
                for (int i = 0; i < 8 && !PrivilegeBridge.isStandaloneDaemonAlive(appCtx); i++) {
                    try {
                        Thread.sleep(150L);
                    } catch (InterruptedException ignored) {
                        break;
                    }
                }
                ContinuityBridgeManager.reconcileScopedContinuityTargetsAsync(appCtx, true);
                if (PrivilegeBridge.isStandaloneDaemonAlive(appCtx) || BuiltinAdbKeyManager.isPaired(appCtx)) {
                    List<String> targets = ContinuityBridgeManager.getInstalledTargetPackages(appCtx);
                    java.util.Set<String> activeHooked = ContinuityBridgeManager.getWantedPackages(appCtx);
                    StringBuilder cmd = new StringBuilder();
                    String ownPkg = appCtx.getPackageName();
                    for (String pkg : targets) {
                        if (!DaemonProcessHelper.isSafeToken(pkg) || pkg.equals(ownPkg)) {
                            continue;
                        }
                        cmd.append("if [ -d '/data/data/").append(pkg).append("/cache' ]; then ")
                                .append("find '/data/data/").append(pkg).append("/cache' -maxdepth 3 -type f ")
                                .append("! -path '*lspatch*' ! -path '*lsposed*' ! -path '*xposed*' ")
                                .append("! -path '*televip*' ! -path '*webview*' ! -path '*chromium*' ")
                                .append("! -path '*acache*' ! -path '*stickers*' ! -path '*emoji*' ")
                                .append("! -path '*tcache*' ! -path '*video_cache*' ! -path '*tgnet*' ")
                                .append("! -path '*userconfing*' ! -path '*wg_native*' ")
                                .append("! -name '*.dex' ! -name '*.oat' ! -name '*.so' ")
                                .append("! -name '*.vdex' ! -name '*.art' ! -name 'cache4.db*' -delete 2>/dev/null || true; ")
                                .append("fi; ");
                        if (activeHooked.contains(pkg)) {
                            cmd.append("pids=$(pidof '").append(pkg).append("' 2>/dev/null); ")
                                    .append("if [ -n \"$pids\" ]; then ")
                                    .append("fg=0; for p in $pids; do ")
                                    .append("adj=$(cat /proc/$p/oom_score_adj 2>/dev/null || echo 999); ")
                                    .append("if [ \"$adj\" -le 100 ] 2>/dev/null; then fg=1; break; fi; ")
                                    .append("done; ")
                                    .append("if [ \"$fg\" -eq 0 ]; then am force-stop '").append(pkg).append("' 2>/dev/null || true; fi; ")
                                    .append("fi; ");
                        }
                    }
                    if (cmd.length() > 0) {
                        if (PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                            PrivilegeBridge.runDaemonOnlyCommand(appCtx, cmd.toString(), 6000);
                        } else if (BuiltinAdbKeyManager.isPaired(appCtx)) {
                            WgAdbConnectionManager.getInstance(appCtx).runShellCommand(cmd.toString(), 6000);
                        }
                    }
                }
                WgDiagnosticsLog.record("HYGIENE", "PROVIDER_UPGRADE", curFp);
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("HYGIENE", "UPGRADE_CLEAN_ERR", t);
            }
        });
    }

    public static Bundle readHookTelemetryBundle(Context ctx) {
        Bundle b = new Bundle();
        if (ctx == null) {
            return b;
        }
        SharedPreferences p = hookPrefs(ctx);
        b.putString(RESULT_HOOK_PKG, p.getString(KEY_HOOK_PKG, ""));
        b.putLong(RESULT_HOOK_LAST_MS, p.getLong(KEY_HOOK_LAST_MS, 0L));
        b.putLong(RESULT_HYGIENE_REQ_MS, p.getLong(KEY_HYGIENE_REQ_MS, 0L));
        b.putString(RESULT_HYGIENE_REASON, p.getString(KEY_HYGIENE_REASON, ""));
        try {
            long now = System.currentTimeMillis();
            PackageManager pm = null;
            try {
                pm = ctx.getPackageManager();
            } catch (Throwable ignored) {
            }
            java.util.TreeMap<String, JSONObject> sorted = new java.util.TreeMap<>();
            java.util.ArrayList<String> staleKeys = new java.util.ArrayList<>();
            java.util.Map<String, ?> all = p.getAll();
            if (all != null) {
                for (java.util.Map.Entry<String, ?> e : all.entrySet()) {
                    if (e.getKey() != null && e.getKey().startsWith(KEY_INSTANCE_PREFIX) && e.getValue() instanceof String) {
                        try {
                            JSONObject o = new JSONObject((String) e.getValue());
                            String pkg = o.optString("pkg", e.getKey().substring(KEY_INSTANCE_PREFIX.length()));
                            long ts = o.optLong("ts", 0L);
                            boolean staleAge = ts <= 0L || (now - ts) > STALE_INSTANCE_MAX_AGE_MS;
                            boolean uninstalled = pm != null && !pkg.isEmpty() && !isPackageInstalled(pm, pkg);
                            if (staleAge || uninstalled) {
                                staleKeys.add(e.getKey());
                                continue;
                            }
                            o.put("ageSec", Math.max(0L, (now - ts) / 1000L));
                            sorted.put(pkg, o);
                        } catch (Throwable ignored) {
                            staleKeys.add(e.getKey());
                        }
                    }
                }
            }
            String rawHookMap = p.getString(KEY_HOOK_PACKAGES_JSON, "");
            if (!rawHookMap.isEmpty()) {
                try {
                    JSONObject origMap = new JSONObject(rawHookMap);
                    JSONObject prunedMap = new JSONObject();
                    boolean mapChanged = false;
                    java.util.Iterator<String> keys = origMap.keys();
                    while (keys.hasNext()) {
                        String pkgKey = keys.next();
                        long kTs = origMap.optLong(pkgKey, 0L);
                        boolean pkgExpired = kTs <= 0L || (now - kTs) > STALE_INSTANCE_MAX_AGE_MS;
                        boolean pkgMissing = pm != null && !pkgKey.isEmpty() && !isPackageInstalled(pm, pkgKey);
                        if (pkgExpired || pkgMissing) {
                            mapChanged = true;
                            continue;
                        }
                        prunedMap.put(pkgKey, kTs);
                    }
                    if (mapChanged) {
                        p.edit().putString(KEY_HOOK_PACKAGES_JSON, prunedMap.toString()).apply();
                    }
                } catch (Throwable ignored) {
                }
            }
            if (!staleKeys.isEmpty()) {
                SharedPreferences.Editor ed = p.edit();
                for (String k : staleKeys) {
                    ed.remove(k);
                }
                ed.apply();
            }
            JSONArray arr = new JSONArray();
            for (JSONObject o : sorted.values()) {
                arr.put(o);
            }
            b.putString(RESULT_INSTANCES_JSON, arr.toString());
        } catch (Throwable ignored) {
            b.putString(RESULT_INSTANCES_JSON, "[]");
        }
        return b;
    }

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        if (ctx != null) {
            WgStructuredLogger.installPreInitCrashCapture(ctx);
            WgKeystoreCrypto.init(ctx);
            ContinuityBridgeManager.registerPassiveWifiRecovery(ctx);
            grantVisibilityToInstalledTargets(ctx);
            WireGuardManager.publishWorldReadableSyncBundle(ctx);
            ensureModuleUpgradeHygiene(ctx, false);
        }
        return true;
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        Context ctx = getContext();
        if (ctx == null) {
            return null;
        }
        sTotalIpcCalls.incrementAndGet();
        if (METHOD_REGISTER_DAEMON.equals(method)) {
            if (!isPrivilegedCaller()) {
                return null;
            }
            long privIdent = Binder.clearCallingIdentity();
            try {
                grantVisibilityToInstalledTargets(ctx);
                if (extras != null) {
                    int port = extras.getInt("port", -1);
                    int pid = extras.getInt("pid", -1);
                    int uid = extras.getInt("uid", -1);
                    int tx = extras.getInt("tx", -1);
                    String token = extras.getString("token", "");
                    boolean isRefresh = extras.getBoolean("refresh", false);
                    String resolvedToken = PrivilegeBridge.mintOrUpdateDaemonEndpoint(ctx, port, pid, uid, tx, token, isRefresh);
                    Bundle out = new Bundle();
                    boolean superseded = isRefresh && resolvedToken.isEmpty() && port > 0;
                    out.putBoolean("registered", port > 0 && !resolvedToken.isEmpty());
                    if (superseded) {
                        out.putBoolean("superseded", true);
                    }
                    if (!resolvedToken.isEmpty()) {
                        out.putString("token", resolvedToken);
                    }
                    return out;
                }
                return null;
            } finally {
                Binder.restoreCallingIdentity(privIdent);
            }
        }
        if (METHOD_CACHE_TX_CODE.equals(method)) {
            if (!isPrivilegedCaller()) {
                return null;
            }
            long privIdent = Binder.clearCallingIdentity();
            try {
                grantVisibilityToInstalledTargets(ctx);
                int tx = extras != null ? extras.getInt("tx", -1) : -1;
                PrivilegeBridge.cacheResolvedTxCode(ctx, tx);
                Bundle out = new Bundle();
                out.putInt("tx", tx);
                return out;
            } finally {
                Binder.restoreCallingIdentity(privIdent);
            }
        }
        String callerPkg = resolveVerifiedCallerPackage(ctx, arg);
        if (callerPkg == null) {
            sDeniedIpcCalls.incrementAndGet();
            int uid = Binder.getCallingUid();
            String deniedPkg = "?";
            boolean supportedPkg = false;
            try {
                String[] pkgs = ctx.getPackageManager().getPackagesForUid(uid);
                if (pkgs != null && pkgs.length > 0 && pkgs[0] != null) {
                    deniedPkg = pkgs[0];
                    supportedPkg = isSupportedTelegramPackage(deniedPkg);
                }
            } catch (Throwable ignored) {
            }
            if (sDeniedCallers.size() < 16) {
                sDeniedCallers.put(deniedPkg + "@" + uid, "uid=" + uid + " pkg=" + deniedPkg + " method=" + method);
            }
            long nowMs = safeElapsedRealtime();
            Long prevMs = sLastDenyLogMs.get(uid);
            if (prevMs == null || (nowMs - prevMs) >= 60_000L) {
                sLastDenyLogMs.put(uid, nowMs);
                WgDiagnosticsLog.record("SEC", "PROVIDER_DENY", "rejected uid=" + uid + " pkg=" + deniedPkg + " method=" + method);
            }
            if (supportedPkg) {
                Bundle denyOut = new Bundle();
                denyOut.putBoolean(RESULT_IPC_DENIED, true);
                denyOut.putString(RESULT_IPC_DENY_REASON, "CERT_APPROVAL_REQUIRED");
                return denyOut;
            }
            return null;
        }
        final boolean isPriv = isPrivilegedCaller();
        final String safePkg = callerPkg;
        long ident = Binder.clearCallingIdentity();
        try {
            grantVisibilityToInstalledTargets(ctx);
            return dispatchAuthorizedCall(ctx, method, arg, extras, safePkg, isPriv);
        } finally {
            Binder.restoreCallingIdentity(ident);
        }
    }

    private Bundle dispatchAuthorizedCall(
            Context ctx,
            String method,
            String arg,
            Bundle extras,
            String safePkg,
            boolean isPriv
    ) {
        if (METHOD_ENSURE_STEALTH.equals(method)) {
            int pid = extras != null ? extras.getInt(EXTRA_PID, -1) : -1;
            boolean wantsAwake = extras == null || extras.getBoolean(EXTRA_WANTS_ALWAYS_AWAKE, true);
            ContinuityBridgeManager.StealthSnapshot snap = ContinuityBridgeManager.ensureStealthProtection(
                    ctx,
                    safePkg,
                    pid,
                    wantsAwake
            );
            return toBundle(ctx, snap);
        }
        if (METHOD_QUERY_STATUS.equals(method)) {
            return toBundle(ctx, ContinuityBridgeManager.captureStatusSnapshot(ctx));
        }
        if (METHOD_REPORT_HOOK_ACTIVE.equals(method)) {
            if (!safePkg.isEmpty()) {
                recordHookHeartbeatLocal(ctx, safePkg, extras);
            }
            Bundle out = readHookTelemetryBundle(ctx);
            attachExternalSpeedConflict(ctx, safePkg, out);
            return out;
        }
        if (METHOD_QUERY_HOOK_STATUS.equals(method)) {
            Bundle out = readHookTelemetryBundle(ctx);
            attachExternalSpeedConflict(ctx, safePkg, out);
            return out;
        }
        if (METHOD_REQUEST_REMOTE_HYGIENE.equals(method)) {
            String reason = extras != null ? extras.getString("reason", "remote_hygiene") : "remote_hygiene";
            if ("speed_conflict_resolved".equals(reason)) {
                invalidateExternalSpeedConflictCache();
            }
            requestRemoteHygieneLocal(ctx, reason);
            return readHookTelemetryBundle(ctx);
        }
        if (METHOD_USAGE_COUNTER_PING.equals(method)) {
            WgUsageCounter.maybePingAsync(ctx);
            Bundle out = new Bundle();
            out.putBoolean("ok", true);
            return out;
        }
        if (METHOD_USAGE_COUNTER_GET_STATE.equals(method)) {
            Bundle out = new Bundle();
            out.putBoolean("opt_out", WgUsageCounter.isOptedOut(ctx));
            return out;
        }
        if (METHOD_USAGE_COUNTER_SET_OPT_OUT.equals(method)) {
            boolean optOut = extras != null && extras.getBoolean("opt_out", false);
            WgUsageCounter.setOptOut(ctx, optOut);
            Bundle out = new Bundle();
            out.putBoolean("opt_out", WgUsageCounter.isOptedOut(ctx));
            return out;
        }
        if (METHOD_SYNC_PULL_STATE.equals(method)) {
            sSyncPullCount.incrementAndGet();
            Bundle out = new Bundle();
            out.putString(RESULT_JSON, WireGuardManager.exportSharedSyncBundleJson(ctx));
            return out;
        }
        if (METHOD_SYNC_PUSH_STATE.equals(method)) {
            sSyncPushCount.incrementAndGet();
            String json = extras != null ? extras.getString(EXTRA_JSON, "") : "";
            long rev = WireGuardManager.importSharedSyncBundleJsonFromPush(ctx, json);
            if (rev >= 0L) {
                WireGuardManager.publishWorldReadableSyncBundle(ctx);
                notifySyncChanged(ctx);
            }
            Bundle out = new Bundle();
            out.putBoolean("ok", rev >= 0);
            out.putLong("stateRev", rev);
            return out;
        }
        if (METHOD_CLAIM_HUB_LEASE.equals(method)) {
            int port = extras != null ? extras.getInt("port", -1) : -1;
            String sig = extras != null && extras.getString("sig", "") != null ? extras.getString("sig", "") : "";
            String owner = !safePkg.isEmpty() ? safePkg : (extras != null ? sanitizePackageName(extras.getString("owner", "")) : "");
            if (owner == null) owner = "";
            String profileId = extras != null && extras.getString("profileId", "") != null ? extras.getString("profileId", "") : "";
            String profileName = extras != null && extras.getString("profileName", "") != null ? extras.getString("profileName", "") : "";
            String socksUser = extras != null && extras.getString("socksUser", "") != null ? extras.getString("socksUser", "") : "";
            String socksPass = extras != null && extras.getString("socksPass", "") != null ? extras.getString("socksPass", "") : "";
            long lastHsSec = extras != null ? extras.getLong("lastHsSec", 0L) : 0L;
            boolean hsHealthy = extras != null && extras.getBoolean("hsHealthy", false);
            long reqEpoch = extras != null ? extras.getLong("leaderEpoch", 0L) : 0L;
            boolean allowPreempt = extras != null && extras.getBoolean("forceTakeover", false);
            boolean reclaimUncontested = extras != null && extras.getBoolean("reclaimUncontested", false);
            long expectedLeaderEpoch = extras != null ? extras.getLong("expectedLeaderEpoch", 0L) : 0L;
            long ttlMs = extras != null ? extras.getLong("ttlMs", WgHubLeaseStore.HUB_LEASE_FG_TTL_MS) : WgHubLeaseStore.HUB_LEASE_FG_TTL_MS;
            if (ttlMs <= 0L || ttlMs > WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS) ttlMs = WgHubLeaseStore.HUB_LEASE_FG_TTL_MS;
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            WgHubLeaseStore.ClaimResult res;
            if (reclaimUncontested && expectedLeaderEpoch > 0L) {
                res = WgHubLeaseStore.reclaimUncontestedLeaseLocal(
                        sp, owner, expectedLeaderEpoch, ttlMs, hsHealthy, WgHubLeaseStore.DEFAULT_CLOCK);
            } else {
                String encPass = socksPass.isEmpty() ? "" : WgKeystoreCrypto.encrypt(socksPass);
                String passHash = WgHubLeaseStore.computeSocksPassHash(socksPass);
                res = WgHubLeaseStore.claimOrRegisterAtomic(
                        sp, owner, port, reqEpoch, ttlMs, sig, profileId, profileName, socksUser, encPass, passHash,
                        lastHsSec, hsHealthy, allowPreempt, WgHubLeaseStore.DEFAULT_CLOCK);
            }
            if (res.ok && res.changed) {
                notifySyncChanged(ctx);
            }
            Bundle out = new Bundle();
            out.putBoolean("ok", res.ok);
            out.putLong("leaderEpoch", res.leaderEpoch);
            out.putLong("revokedEpoch", res.revokedEpoch);
            out.putLong("expiresBootMs", res.expiresBootMs);
            if (!res.errCode.isEmpty()) {
                out.putString("errCode", res.errCode);
            }
            return out;
        }
        if (METHOD_RENEW_HUB_LEASE.equals(method)) {
            String owner = !safePkg.isEmpty() ? safePkg : (extras != null ? sanitizePackageName(extras.getString("owner", "")) : "");
            if (owner == null) owner = "";
            long epoch = extras != null ? extras.getLong("leaderEpoch", 0L) : 0L;
            long ttlMs = extras != null ? extras.getLong("ttlMs", WgHubLeaseStore.HUB_LEASE_FG_TTL_MS) : WgHubLeaseStore.HUB_LEASE_FG_TTL_MS;
            if (ttlMs <= 0L || ttlMs > WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS) ttlMs = WgHubLeaseStore.HUB_LEASE_FG_TTL_MS;
            boolean hsHealthy = extras != null && extras.getBoolean("hsHealthy", false);
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            boolean ok = WgHubLeaseStore.renewLease(sp, owner, epoch, ttlMs, hsHealthy, WgHubLeaseStore.DEFAULT_CLOCK);
            WgHubLeaseStore.LeaseSnapshot snap = WgHubLeaseStore.readSnapshot(sp);
            Bundle out = new Bundle();
            out.putBoolean("ok", ok);
            out.putLong("leaderEpoch", snap.leaderEpoch);
            out.putLong("revokedEpoch", snap.revokedEpoch);
            out.putLong("expiresBootMs", snap.expiresBootMs);
            return out;
        }
        if (METHOD_REVOKE_HUB_LEASE.equals(method)) {
            long reqEpoch = extras != null ? extras.getLong("leaderEpoch", 0L) : 0L;
            boolean yieldLocal = extras != null && extras.getBoolean("yieldLocal", false);
            String callerOwner = !safePkg.isEmpty() ? safePkg : (extras != null ? sanitizePackageName(extras.getString("owner", "")) : "");
            if (callerOwner == null) callerOwner = "";
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            boolean allowTakeover = isPriv || (yieldLocal && reqEpoch > 0L);
            WgHubLeaseStore.RevokeResult res = WgHubLeaseStore.revokeAndClearIfAuthorized(
                    sp, callerOwner, isPriv, reqEpoch, allowTakeover, WgHubLeaseStore.DEFAULT_CLOCK);
            boolean yielded = false;
            if (res.ok && res.shouldYieldLocal) {
                if (yieldLocal || "org.telegram.wgplus.module".equals(res.ownerBefore)) {
                    yielded = WireGuardManager.yieldLocalTunnelForForegroundClient(ctx);
                    try {
                        if (NativeBridgeLoader.isLoaded()) {
                            wgbridge.Wgbridge.revokeHubLease(res.revokedEpoch);
                        }
                    } catch (Throwable ignored) {
                    }
                }
                notifySyncChanged(ctx);
            }
            Bundle out = new Bundle();
            out.putBoolean("ok", res.ok);
            out.putBoolean("yielded", yielded);
            out.putLong("revokedEpoch", res.revokedEpoch);
            if (!res.errCode.isEmpty()) {
                out.putString("errCode", res.errCode);
            }
            return out;
        }
        if (METHOD_REGISTER_SHARED_TUNNEL.equals(method)) {
            int port = extras != null ? extras.getInt("port", -1) : -1;
            String sig = extras != null && extras.getString("sig", "") != null ? extras.getString("sig", "") : "";
            String owner = !safePkg.isEmpty() ? safePkg : (extras != null ? sanitizePackageName(extras.getString("owner", "")) : "");
            if (owner == null) owner = "";
            String profileId = extras != null && extras.getString("profileId", "") != null ? extras.getString("profileId", "") : "";
            String profileName = extras != null && extras.getString("profileName", "") != null ? extras.getString("profileName", "") : "";
            String socksUser = extras != null && extras.getString("socksUser", "") != null ? extras.getString("socksUser", "") : "";
            String socksPass = extras != null && extras.getString("socksPass", "") != null ? extras.getString("socksPass", "") : "";
            long lastHsSec = extras != null ? extras.getLong("lastHsSec", 0L) : 0L;
            boolean hsHealthy = extras != null && extras.getBoolean("hsHealthy", false);
            long reqEpoch = extras != null ? extras.getLong("leaderEpoch", 0L) : 0L;
            long ttlMs = extras != null ? extras.getLong("ttlMs", WgHubLeaseStore.HUB_LEASE_FG_TTL_MS) : WgHubLeaseStore.HUB_LEASE_FG_TTL_MS;
            if (ttlMs <= 0L || ttlMs > WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS) ttlMs = WgHubLeaseStore.HUB_LEASE_FG_TTL_MS;
            String encPass = socksPass.isEmpty() ? "" : WgKeystoreCrypto.encrypt(socksPass);
            String passHash = WgHubLeaseStore.computeSocksPassHash(socksPass);
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            WgHubLeaseStore.ClaimResult res = WgHubLeaseStore.claimOrRegisterAtomic(
                    sp, owner, port, reqEpoch, ttlMs, sig, profileId, profileName, socksUser, encPass, passHash,
                    lastHsSec, hsHealthy, false, WgHubLeaseStore.DEFAULT_CLOCK);
            if (!res.ok) {
                Bundle reject = new Bundle();
                reject.putBoolean("ok", false);
                reject.putLong("leaderEpoch", res.leaderEpoch);
                reject.putLong("revokedEpoch", res.revokedEpoch);
                reject.putLong("expiresBootMs", res.expiresBootMs);
                if (!res.errCode.isEmpty()) {
                    reject.putString("errCode", res.errCode);
                }
                return reject;
            }
            if (res.changed) {
                notifySyncChanged(ctx);
            }
            Bundle out = new Bundle();
            out.putBoolean("ok", true);
            out.putLong("leaderEpoch", res.leaderEpoch);
            out.putLong("revokedEpoch", res.revokedEpoch);
            out.putLong("expiresBootMs", res.expiresBootMs);
            return out;
        }
        if (METHOD_QUERY_SHARED_TUNNEL.equals(method)) {
            boolean daemonOrRootActive = PrivilegeBridge.isStandaloneDaemonAlive(ctx)
                    || PrivilegeBridge.isRootAvailablePassive(ctx);
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            WgHubLeaseStore.LeaseSnapshot leaseSnap = WgHubLeaseStore.readSnapshot(sp);
            boolean leaseActive = WgHubLeaseStore.isLeaseActive(leaseSnap, safeElapsedRealtime());
            Bundle liveLocal = WireGuardManager.queryLocalRunningTunnelBundleForProvider(ctx, "nudge".equals(arg));
            if (liveLocal != null) {
                sp.edit()
                        .putInt("port", liveLocal.getInt("port", -1))
                        .putLong("lastHsSec", liveLocal.getLong("lastHsSec", 0L))
                        .putBoolean("hsHealthy", liveLocal.getBoolean("hsHealthy", false))
                        .putLong("updatedAt", liveLocal.getLong("updatedAt", System.currentTimeMillis()))
                        .putLong("updatedBootMs", safeElapsedRealtime())
                        .apply();
                liveLocal.putBoolean("daemonOrRootActive", daemonOrRootActive);
                liveLocal.putLong("leaderEpoch", leaseSnap.leaderEpoch);
                liveLocal.putLong("revokedEpoch", leaseSnap.revokedEpoch);
                liveLocal.putLong("expiresBootMs", leaseSnap.expiresBootMs);
                liveLocal.putBoolean("leaseActive", leaseActive);
                return liveLocal;
            }
            Bundle out = new Bundle();
            out.putInt("port", sp.getInt("port", -1));
            out.putString("sig", sp.getString("sig", ""));
            out.putString("owner", sp.getString("owner", ""));
            out.putString("profileId", sp.getString("profileId", ""));
            out.putString("profileName", sp.getString("profileName", ""));
            out.putString("socksUser", sp.getString("socksUser", ""));
            out.putString("socksPass", WgSyncAndCreds.readEncryptedPrefSecret(ctx, sp, "socksPass"));
            out.putLong("lastHsSec", sp.getLong("lastHsSec", 0L));
            out.putBoolean("hsHealthy", sp.getBoolean("hsHealthy", false));
            out.putLong("updatedAt", sp.getLong("updatedAt", 0L));
            out.putBoolean("daemonOrRootActive", daemonOrRootActive);
            out.putLong("leaderEpoch", leaseSnap.leaderEpoch);
            out.putLong("revokedEpoch", leaseSnap.revokedEpoch);
            out.putLong("expiresBootMs", leaseSnap.expiresBootMs);
            out.putBoolean("leaseActive", leaseActive);
            return out;
        }
        if (METHOD_REQUEST_YIELD_TUNNEL.equals(method)) {
            long reqEpoch = extras != null ? extras.getLong("leaderEpoch", 0L) : 0L;
            String callerOwner = !safePkg.isEmpty() ? safePkg : (extras != null ? sanitizePackageName(extras.getString("owner", "")) : "");
            if (callerOwner == null) callerOwner = "";
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            boolean yielded = false;
            Bundle out = new Bundle();
            if (reqEpoch > 0L) {
                WgHubLeaseStore.RevokeResult res = WgHubLeaseStore.revokeAndClearIfAuthorized(
                        sp, callerOwner, isPriv, reqEpoch, true, WgHubLeaseStore.DEFAULT_CLOCK);
                if (res.ok && res.shouldYieldLocal) {
                    yielded = WireGuardManager.yieldLocalTunnelForForegroundClient(ctx);
                    try {
                        if (NativeBridgeLoader.isLoaded()) {
                            wgbridge.Wgbridge.revokeHubLease(res.revokedEpoch);
                        }
                    } catch (Throwable ignored) {
                    }
                    notifySyncChanged(ctx);
                }
                out.putBoolean("ok", res.ok);
                out.putLong("revokedEpoch", res.revokedEpoch);
                if (!res.errCode.isEmpty()) {
                    out.putString("errCode", res.errCode);
                }
            } else {
                String curOwner = sp.getString("owner", "");
                if ("org.telegram.wgplus.module".equals(curOwner)) {
                    yielded = WireGuardManager.yieldLocalTunnelForForegroundClient(ctx);
                    WgHubLeaseStore.clearIfOwnerAndPortMatches(sp, "org.telegram.wgplus.module", -1);
                } else {
                    yielded = WireGuardManager.yieldLocalTunnelForForegroundClient(ctx);
                }
            }
            out.putBoolean("yielded", yielded);
            return out;
        }
        if (METHOD_CLEAR_SHARED_TUNNEL.equals(method)) {
            String callerOwner = !safePkg.isEmpty() ? safePkg : (extras != null ? sanitizePackageName(extras.getString("owner", "")) : "");
            int clearPort = extras != null ? extras.getInt("port", -1) : -1;
            SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
            if (WgHubLeaseStore.clearIfOwnerAndPortMatches(sp, callerOwner, clearPort)) {
                notifySyncChanged(ctx);
            }
            Bundle out = new Bundle();
            out.putBoolean("ok", true);
            return out;
        }
        if (METHOD_START_VOIP_RELAY.equals(method)) {
            String host = extras != null ? extras.getString(EXTRA_HOST, "") : "";
            int port = extras != null ? extras.getInt(EXTRA_PORT, -1) : -1;
            String localAddr = WireGuardManager.startLocalVoipEndpointRelayAddr(ctx, host, port);
            if (localAddr.isEmpty()) {
                localAddr = WireGuardManager.startRemoteVoipRelayOverWgp1Addr(ctx, host, port);
            }
            int localPort = WireGuardManager.parsePortFromHostPort(localAddr);
            Bundle out = new Bundle();
            out.putString(RESULT_LOCAL_ADDR, localAddr);
            out.putInt(RESULT_LOCAL_PORT, localPort);
            return out;
        }
        if (METHOD_AUTOMATION_STATUS.equals(method)) {
            if (!isPriv) {
                return null;
            }
            return handleAutomationStatus(ctx);
        }
        if (METHOD_AUTOMATION_VERIFY.equals(method)) {
            if (!isPriv) {
                return null;
            }
            return handleAutomationVerify(ctx);
        }
        if (METHOD_AUTOMATION_QUICK_WARP.equals(method)) {
            if (!isPriv) {
                return null;
            }
            return handleAutomationQuickWarp(ctx, extras);
        }
        if (METHOD_AUTOMATION_IMPORT_CONF.equals(method)) {
            if (!isPriv) {
                return null;
            }
            return handleAutomationImportConf(ctx, extras);
        }
        if (METHOD_AUTOMATION_CLEAN_CACHE.equals(method)) {
            if (!isPriv) {
                return null;
            }
            return handleAutomationCleanCache(ctx);
        }
        return null;
    }

    static String buildErrorJson(boolean includeOkFalse, Throwable t) {
        try {
            JSONObject err = new JSONObject();
            if (includeOkFalse) {
                err.put("ok", false);
            }
            err.put("error", t != null && t.getMessage() != null ? t.getMessage() : String.valueOf(t));
            return err.toString();
        } catch (Throwable ignored) {
            return includeOkFalse ? "{\"ok\":false,\"error\":\"internal\"}" : "{\"error\":\"internal\"}";
        }
    }

    private static void attachExternalSpeedConflict(Context ctx, String hostPkg, Bundle out) {
        if (out == null) {
            return;
        }
        String[] res = queryExternalSpeedConflictForHost(ctx, hostPkg);
        boolean active = res != null && res.length >= 2 && res[0] != null && !res[0].isEmpty();
        out.putBoolean(RESULT_EXT_SPEED_CONFLICT, active);
        out.putString(RESULT_EXT_SPEED_SOURCE, active ? res[0] : "");
        out.putString(RESULT_EXT_SPEED_PKG, active ? res[1] : "");
    }

    static String parseTeleSpeedConfMode(String confOutput) {
        if (confOutput != null && !confOutput.isEmpty()) {
            Matcher m = TELESPEED_PREF_PATTERN.matcher(confOutput);
            String lastVal = "";
            while (m.find()) {
                lastVal = m.group(1) != null ? m.group(1).trim() : "";
            }
            if (!lastVal.isEmpty()) {
                String low = lastVal.toLowerCase(Locale.ROOT);
                if ("default".equals(low) || "none".equals(low) || "off".equals(low) || "0".equals(low)) {
                    return "";
                }
                return WgSpeedConflictScanner.clampSpeedToken(lastVal);
            }
        }
        // Disassembly of io.github.tehcneko.telespeed.a shows getString("speed", "average"):
        // when conf.xml has not been customized yet, TeleSpeed defaults to "average" (512KB / 8 reqs).
        return "average";
    }

    static String[] queryExternalSpeedConflictForHost(Context ctx, String hostPkg) {
        String safeHost = sanitizePackageName(hostPkg);
        if (ctx == null || safeHost.isEmpty() || "org.telegram.wgplus.module".equals(safeHost)) {
            return new String[]{"", ""};
        }
        long now = safeElapsedRealtime();
        CachedExtConflict cached = sExtSpeedConflictCache.get(safeHost);
        if (cached != null && (now - cached.tsMs) < EXT_SPEED_CACHE_TTL_MS) {
            return new String[]{cached.source, cached.pkg};
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return cached != null ? new String[]{cached.source, cached.pkg} : new String[]{"", ""};
        }
        try {
            PackageManager pm = ctx.getPackageManager();
            if (pm == null || !isPackageInstalled(pm, TELESPEED_PKG)) {
                sExtSpeedConflictCache.put(safeHost, new CachedExtConflict(now, "", ""));
                return new String[]{"", ""};
            }
            if (!PrivilegeBridge.isStandaloneDaemonAlive(ctx)) {
                return cached != null ? new String[]{cached.source, cached.pkg} : new String[]{"", ""};
            }
        } catch (Throwable ignored) {
            return new String[]{"", ""};
        }

        synchronized (EXT_SPEED_PROBE_LOCK) {
            long reNow = safeElapsedRealtime();
            CachedExtConflict reCached = sExtSpeedConflictCache.get(safeHost);
            if (reCached != null && (reNow - reCached.tsMs) < EXT_SPEED_CACHE_TTL_MS) {
                return new String[]{reCached.source, reCached.pkg};
            }
            File probeDir = new File(ctx.getCacheDir(), "lspd_probe");
            if (!probeDir.exists()) {
                probeDir.mkdirs();
            }
            String sourceOut = "";
            String pkgOut = "";
            try {
                int uid = Process.myUid();
                String dstDir = probeDir.getAbsolutePath();
                String cmd = "rm -f '" + dstDir + "'/modules_config.db* 2>/dev/null; "
                        + "cp /data/adb/lspd/config/modules_config.db* '" + dstDir + "/' 2>/dev/null || true; "
                        + "chown " + uid + ":" + uid + " '" + dstDir + "'/modules_config.db* 2>/dev/null || true; "
                        + "chmod 600 '" + dstDir + "'/modules_config.db* 2>/dev/null || true; "
                        + "echo '---CONF---'; "
                        + "cat /data/misc/*/prefs/" + TELESPEED_PKG + "/conf.xml "
                        + "/data/user_de/0/" + TELESPEED_PKG + "/shared_prefs/conf.xml "
                        + "/data/data/" + TELESPEED_PKG + "/shared_prefs/conf.xml 2>/dev/null || true";
                PrivilegeBridge.ShellResult res = PrivilegeBridge.runDaemonOnlyCommand(ctx, cmd, 3000);
                if (res == null) {
                    return cached != null ? new String[]{cached.source, cached.pkg} : new String[]{"", ""};
                }
                File dbFile = new File(probeDir, "modules_config.db");
                boolean enabledForHost = false;
                if (dbFile.isFile() && dbFile.length() > 0L) {
                    SQLiteDatabase db = null;
                    Cursor cur = null;
                    try {
                        db = SQLiteDatabase.openDatabase(
                                dbFile.getAbsolutePath(),
                                null,
                                SQLiteDatabase.OPEN_READONLY
                        );
                        cur = db.rawQuery(
                                "SELECT 1 FROM modules m LEFT JOIN scope s ON m.mid = s.mid "
                                        + "WHERE m.module_pkg_name = ? AND m.enabled = 1 "
                                        + "AND (s.app_pkg_name = ? OR m.auto_include = 1) LIMIT 1",
                                new String[]{TELESPEED_PKG, safeHost}
                        );
                        enabledForHost = cur != null && cur.moveToFirst();
                    } catch (Throwable ignored) {
                    } finally {
                        if (cur != null) {
                            try {
                                cur.close();
                            } catch (Throwable ignored2) {
                            }
                        }
                        if (db != null) {
                            try {
                                db.close();
                            } catch (Throwable ignored2) {
                            }
                        }
                    }
                }
                if (enabledForHost) {
                    String outTxt = res != null && res.output != null ? res.output : "";
                    int marker = outTxt.indexOf("---CONF---");
                    String confPart = marker >= 0 ? outTxt.substring(marker + "---CONF---".length()) : "";
                    String mode = parseTeleSpeedConfMode(confPart);
                    if (!mode.isEmpty()) {
                        sourceOut = "TeleSpeed (" + mode + ")";
                        pkgOut = TELESPEED_PKG;
                    }
                }
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("SPEED", "LSPD_PROBE_ERR", t);
            } finally {
                deleteTempProbeFiles(probeDir);
            }
            sExtSpeedConflictCache.put(safeHost, new CachedExtConflict(safeElapsedRealtime(), sourceOut, pkgOut));
            return new String[]{sourceOut, pkgOut};
        }
    }

    private static void deleteTempProbeFiles(File probeDir) {
        if (probeDir == null || !probeDir.isDirectory()) {
            return;
        }
        File[] children = probeDir.listFiles();
        if (children == null) {
            return;
        }
        for (File f : children) {
            if (f != null && f.isFile()) {
                try {
                    f.delete();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static Bundle handleAutomationStatus(Context ctx) {
        Bundle out = new Bundle();
        try {
            ContinuityBridgeManager.StealthSnapshot snap = ContinuityBridgeManager.captureStatusSnapshot(ctx);
            Bundle hook = readHookTelemetryBundle(ctx);
            List<String> installed = ContinuityBridgeManager.getInstalledTargetPackages(ctx);
            String apkPath = ctx.getApplicationInfo() != null ? ctx.getApplicationInfo().sourceDir : null;
            boolean running = false;
            int port = 0;
            WireGuardManager.TunnelStats stats = new WireGuardManager.TunnelStats();
            try {
                running = WireGuardManager.isTunnelRunning(ctx, apkPath);
                port = running ? WireGuardManager.getActivePort(ctx, apkPath) : 0;
                if (running) {
                    stats = WireGuardManager.getLiveStats(ctx, apkPath);
                }
            } catch (Throwable ignored) {
            }
            JSONObject obj = new JSONObject();
            obj.put("version", WgStrings.VERSION_LABEL);
            obj.put("installedClients", new JSONArray(installed));
            obj.put("hookPackage", hook.getString(RESULT_HOOK_PKG, ""));
            obj.put("hookLastSeenMs", hook.getLong(RESULT_HOOK_LAST_MS, 0L));
            JSONArray hookPackagesArr = new JSONArray();
            try {
                PackageManager pm = ctx.getPackageManager();
                String rawMap = hookPrefs(ctx).getString(KEY_HOOK_PACKAGES_JSON, "");
                if (!rawMap.isEmpty()) {
                    JSONObject map = new JSONObject(rawMap);
                    java.util.Iterator<String> keys = map.keys();
                    while (keys.hasNext()) {
                        String pkg = keys.next();
                        if (!pkg.isEmpty() && (pm == null || isPackageInstalled(pm, pkg))) {
                            hookPackagesArr.put(pkg);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            obj.put("hookPackages", hookPackagesArr);
            try {
                String instRaw = hook.getString(RESULT_INSTANCES_JSON, "[]");
                obj.put("hookInstances", new JSONArray(instRaw));
            } catch (Throwable ignored) {
            }
            obj.put("hasConfiguredProfile", WireGuardManager.hasAnyConfiguredProfile(ctx));
            obj.put("tunnelRunning", running);
            obj.put("activePort", port);
            long effectiveHsSec = stats.lastHandshakeSec;
            boolean effectiveHsHealthy = effectiveHsSec > 0L;
            if (!effectiveHsHealthy && running && port > 0) {
                android.content.SharedPreferences sp = ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                effectiveHsSec = sp.getLong("lastHsSec", 0L);
                effectiveHsHealthy = effectiveHsSec > 0L && sp.getBoolean("hsHealthy", false);
                String spPass = WgSyncAndCreds.readEncryptedPrefSecret(ctx, sp, "socksPass");
                String probePass = !spPass.isEmpty() ? spPass : WireGuardManager.getActiveSocksPass(ctx);
                long[] live = WireGuardManager.queryLiveStatusOverWgp1(port, probePass);
                if (live != null && live.length >= 3) {
                    running = live[0] == 1L;
                    effectiveHsHealthy = live[1] == 1L;
                    if (live[2] > 0L) {
                        effectiveHsSec = live[2];
                    }
                }
            }
            obj.put("rxBytes", stats.rxBytes);
            obj.put("txBytes", stats.txBytes);
            obj.put("lastHandshakeSec", effectiveHsSec);
            obj.put("handshakeHealthy", effectiveHsHealthy);
            obj.put("privilegeMode", ContinuityBridgeManager.getActivePrivilegeMode(ctx));
            obj.put("continuityTier", snap.tier.name());
            obj.put("stealthProtected", snap.stealthProtected);
            obj.put("daemonActive", snap.daemonActive);
            obj.put("rootActive", snap.rootActive);
            out.putString(RESULT_JSON, obj.toString());
        } catch (Throwable t) {
            out.putString(RESULT_JSON, buildErrorJson(false, t));
        }
        return out;
    }

    private static Bundle handleAutomationVerify(Context ctx) {
        Bundle out = new Bundle();
        try {
            String apkPath = ctx != null && ctx.getApplicationInfo() != null ? ctx.getApplicationInfo().sourceDir : null;
            try {
                NativeBridgeLoader.ensureLoaded(ctx, apkPath);
            } catch (Throwable ignored) {
            }
            int port = WireGuardManager.getActivePort(ctx, apkPath);
            android.content.SharedPreferences sp = ctx != null
                    ? ctx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE)
                    : null;
            if (port <= 0 && sp != null) {
                port = sp.getInt("port", 0);
            }
            String spPass = sp != null ? WgSyncAndCreds.readEncryptedPrefSecret(ctx, sp, "socksPass") : "";
            String probePass = !spPass.isEmpty() ? spPass : WireGuardManager.getActiveSocksPass(ctx);
            String probeUser = WireGuardManager.getActiveSocksUser(ctx);

            JSONObject obj = new JSONObject();
            obj.put("version", WgStrings.VERSION_LABEL);
            obj.put("port", port);
            if (port > 0) {
                String verifyRaw = "";
                try {
                    verifyRaw = wgbridge.Wgbridge.verifyRouteAndCallsJSON(port, probeUser, probePass);
                } catch (Throwable t) {
                    obj.put("verifyError", String.valueOf(t.getMessage()));
                }
                if (verifyRaw != null && !verifyRaw.trim().isEmpty()) {
                    try {
                        obj.put("verify", new JSONObject(verifyRaw));
                    } catch (Throwable ignored) {
                        obj.put("verifyRaw", verifyRaw);
                    }
                }
                String diagRaw = WgSharedHubAndVoip.fetchRemoteEngineDiagnosticsBundle(ctx, apkPath, port);
                if (diagRaw != null && !diagRaw.trim().isEmpty()) {
                    try {
                        obj.put("remoteDiag", new JSONObject(diagRaw));
                    } catch (Throwable ignored) {
                        obj.put("remoteDiagRaw", diagRaw);
                    }
                }
            }
            out.putString(RESULT_JSON, obj.toString());
        } catch (Throwable t) {
            out.putString(RESULT_JSON, buildErrorJson(false, t));
        }
        return out;
    }

    private static Bundle handleAutomationQuickWarp(Context ctx, Bundle extras) {
        Bundle out = new Bundle();
        try {
            boolean forceNew = extras != null && extras.getBoolean("force_new", false);
            String apkPath = ctx.getApplicationInfo() != null ? ctx.getApplicationInfo().sourceDir : null;
            WireGuardManager.QuickWarpResult res = WireGuardManager.quickConnectFreeWarp(ctx, apkPath, null, forceNew);
            JSONObject obj = new JSONObject();
            obj.put("ok", true);
            obj.put("profileId", res.profile != null ? res.profile.id : "");
            obj.put("profileName", res.profile != null ? res.profile.name : "");
            obj.put("endpoint", res.profile != null ? res.profile.endpoint : "");
            obj.put("localPort", res.localPort);
            obj.put("createdNew", res.createdNew);
            out.putString(RESULT_JSON, obj.toString());
        } catch (Throwable t) {
            out.putString(RESULT_JSON, buildErrorJson(true, t));
        }
        return out;
    }

    private static Bundle handleAutomationImportConf(Context ctx, Bundle extras) {
        Bundle out = new Bundle();
        try {
            String conf = extras != null ? extras.getString("conf", "") : "";
            String name = extras != null ? extras.getString("name", "") : "";
            WireGuardManager.TunnelConfig imported = WireGuardManager.importConfAsProfile(
                    ctx,
                    conf,
                    name,
                    WireGuardManager.isAutoConnectEnabled(ctx),
                    WireGuardManager.isRouteCallsEnabled(ctx)
            );
            JSONObject obj = new JSONObject();
            obj.put("ok", true);
            obj.put("profileId", imported.id);
            obj.put("profileName", imported.name);
            obj.put("endpoint", imported.endpoint);
            out.putString(RESULT_JSON, obj.toString());
        } catch (Throwable t) {
            out.putString(RESULT_JSON, buildErrorJson(true, t));
        }
        return out;
    }

    private static Bundle handleAutomationCleanCache(Context ctx) {
        Bundle out = new Bundle();
        try {
            ModuleHygieneManager.EcosystemHygieneReport report =
                    ModuleHygieneManager.cleanCompanionAndAllLinkedClientsSafely(ctx);
            JSONObject obj = new JSONObject();
            obj.put("ok", true);
            obj.put("freedBytes", report.freedBytes);
            obj.put("filesDeleted", report.filesDeleted);
            obj.put("clientsTargeted", report.clientsTargeted);
            obj.put("clientsCleanedViaDaemon", report.clientsCleanedViaDaemon);
            obj.put("remoteSignalSent", report.remoteSignalSent);
            obj.put("ramTrimmed", report.ramTrimmed);
            out.putString(RESULT_JSON, obj.toString());
        } catch (Throwable t) {
            out.putString(RESULT_JSON, buildErrorJson(true, t));
        }
        return out;
    }

    private static final String CERT_PINS_PREFS = "wg_plus_trusted_caller_certs";
    private static final String KEY_APPROVED_PREFIX = "approved_cert_";
    private static final String KEY_PENDING_PREFIX = "pending_cert_";
    private static final String KEY_PENDING_TS_PREFIX = "pending_ts_";
    private static final String KEY_REJECTED_PREFIX = "rejected_cert_";
    // Cryptographically verified via apksigner --print-certs on device/GitHub APKs or APKMirror records (sha256, lowercase hex).
    private static final Set<String> KNOWN_OFFICIAL_CERTS = new HashSet<>(Arrays.asList(
            // Official Telegram Google Play (org.telegram.messenger)
            "496b68c0f0e38839e141ef48b636260b8215c255a0e7aa80147f9bb2e149c173",
            // Official Telegram Direct / Web / Beta (org.telegram.messenger.web, .beta; CN=Nikolay Kudashov, O=VK; apksigner + APKMirror)
            "49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1",
            // Plus Messenger (org.telegram.plus; CN=rafalense; apksigner on device + APKMirror)
            "6ebb622268aad319dbe8a1f414837d2843a9b35856aefb7dee2971a3d493f276",
            // Telegram X (org.thunderdog.challegram; APKMirror)
            "b577c8d6f67d2eb1e837e89695993055fd9b9f5fc47f2a0fa5d9de2fb489a385",
            // Nicegram (app.nicegram; Play App Signing; APKMirror)
            "bce0abdcc35da8b05c8824dc602811717cf9e8facf470ad6b2e4c049a7f3a0ca",
            // Graph Messenger / Telegraph (ir.ilmili.telegraph; CN=Masoud BH, O=ilmili; APKMirror)
            "e7d5ad736aeecd2fe237679e4deaf2a40bb32fc07837fe48778a5b41c0418862",
            // Nekogram v13.2.2 (Nekogram-13.2.2-7303-armeabi-v7a.apk; apksigner)
            "5ce932b970199fbda2aae7bf21e1ad9e70b0809a7b1ac94c0699f5d5ada83313",
            // Nagram v13.1.1.1258 (Nagram-v13.1.1.1258-armeabi-v7a.apk; apksigner)
            "88a8afe3ccbee080c13b73832aab8c98a9f19d1c65f3bcfd50b8d01c0bc80e9e",
            // exteraGram v13.2.2 (exteraGram-lite-universal-20261124.apk; apksigner)
            "f1a56d605801a6a73d7270f7ce5a9b126e6669955d2536011dfb20f5f15bf754",
            // Cherrygram 11.6.0 (Cherrygram-11.6.0-TG-13.2.2-armeabi-v7a.apk; apksigner)
            "a9d5ba4a1aa06b969bfec97b557183160c856f1e1401d756a043af110dddc71f",
            // OctoGram v3.5.1_3801 (OctoGram_arm32.apk; apksigner)
            "9bd25f08e031a7c878f468336795191adb23ad8044c1ace4c7cf0f34cdf8d4cd",
            // Forkgram 13.2.3.0 (ForkClient.13.2.3.0.apk; apksigner)
            "0880f186d777f3cb6d82a66d02bd58850e3a270a26b678175459a95511235ae5",
            // AyuGram v13.1.1 (com.radolyn.ayugram; O=Radolyn Labs, CN=AlexeyZavar; apksigner on device)
            "50fdf87a75d5e522d08d5fc9f15cfd1fed8a93eaebc06c968793c8871d9a22b3"
    ));

    public static final class PendingClientApproval {
        public final String pkg;
        public final String certSha256;
        public final boolean certChanged;
        public final long requestedAtMs;

        PendingClientApproval(String pkg, String certSha256, boolean certChanged, long requestedAtMs) {
            this.pkg = pkg;
            this.certSha256 = certSha256;
            this.certChanged = certChanged;
            this.requestedAtMs = requestedAtMs;
        }
    }

    private static boolean isPrivilegedCaller() {
        int caller = Binder.getCallingUid();
        return caller == Process.myUid() || caller == 0 || caller == 2000;
    }

    private static String resolveVerifiedCallerPackage(Context ctx, String argHint) {
        if (isPrivilegedCaller()) {
            return sanitizePackageName(argHint);
        }
        if (ctx == null) {
            return null;
        }
        try {
            PackageManager pm = ctx.getPackageManager();
            if (pm == null) {
                return null;
            }
            String[] pkgs = pm.getPackagesForUid(Binder.getCallingUid());
            if (pkgs == null || pkgs.length == 0) {
                return null;
            }
            for (String p : pkgs) {
                if (!isSupportedTelegramPackage(p)) {
                    continue;
                }
                if (verifyPackageSigningTrust(ctx, pm, p)) {
                    return p;
                }
            }
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SEC", "PROVIDER_VERIFY_ERR", t);
        }
        return null;
    }

    static boolean isSupportedTelegramPackage(String pkg) {
        return pkg != null && ContinuityBridgeManager.DEFAULT_TARGET_PACKAGES.contains(pkg);
    }

    /**
     * Explicit trust evaluator (no silent TOFU and no auto-repin on package updates).
     * Returns 0 = deny (requires explicit user approval in module UI), 1 = allow.
     */
    static int evaluateCallerTrustDecision(
            String pkg,
            String certHash,
            String ownCertHash,
            String userApprovedCert
    ) {
        if (!isSupportedTelegramPackage(pkg) || certHash == null || certHash.isEmpty()) {
            return 0;
        }
        if (KNOWN_OFFICIAL_CERTS.contains(certHash)) {
            return 1;
        }
        if (ownCertHash != null && !ownCertHash.isEmpty() && ownCertHash.equals(certHash)) {
            return 1;
        }
        if (userApprovedCert != null && !userApprovedCert.isEmpty() && userApprovedCert.equals(certHash)) {
            return 1;
        }
        return 0;
    }

    static boolean verifyPackageSigningTrust(Context ctx, PackageManager pm, String pkg) {
        if (ctx == null || pm == null || !isSupportedTelegramPackage(pkg)) {
            return false;
        }
        String certHash = computePrimarySigningCertSha256(pm, pkg);
        String ownCert = computePrimarySigningCertSha256(pm, ctx.getPackageName());
        boolean hasLauncher = hasLauncherEntryActivity(pm, pkg);

        SharedPreferences pins = ctx.getSharedPreferences(CERT_PINS_PREFS, Context.MODE_PRIVATE);
        String approved = pins.getString(KEY_APPROVED_PREFIX + pkg, "");
        String rejected = pins.getString(KEY_REJECTED_PREFIX + pkg, "");

        int decision = evaluateCallerTrustDecision(pkg, certHash, ownCert, approved);
        if (decision > 0) {
            if (pins.contains(KEY_PENDING_PREFIX + pkg)) {
                pins.edit()
                        .remove(KEY_PENDING_PREFIX + pkg)
                        .remove(KEY_PENDING_TS_PREFIX + pkg)
                        .apply();
            }
            return true;
        }

        if (!certHash.isEmpty() && hasLauncher && !certHash.equals(rejected)) {
            String prevPending = pins.getString(KEY_PENDING_PREFIX + pkg, "");
            if (!certHash.equals(prevPending)) {
                pins.edit()
                        .putString(KEY_PENDING_PREFIX + pkg, certHash)
                        .putLong(KEY_PENDING_TS_PREFIX + pkg, System.currentTimeMillis())
                        .apply();
                String code = (!approved.isEmpty() && !approved.equals(certHash))
                        ? "CERT_PIN_MISMATCH"
                        : "CERT_APPROVAL_REQUIRED";
                WgDiagnosticsLog.record("SEC", code,
                        "pkg=" + pkg + " cert12=" + certHash.substring(0, Math.min(12, certHash.length())));
            }
        }
        return false;
    }

    public static List<PendingClientApproval> getPendingClientApprovals(Context ctx) {
        ArrayList<PendingClientApproval> list = new ArrayList<>();
        if (ctx == null) {
            return list;
        }
        try {
            PackageManager pm = ctx.getPackageManager();
            SharedPreferences pins = ctx.getSharedPreferences(CERT_PINS_PREFS, Context.MODE_PRIVATE);
            Map<String, ?> all = pins.getAll();
            if (all == null || all.isEmpty()) {
                return list;
            }
            for (Map.Entry<String, ?> e : all.entrySet()) {
                String k = e.getKey();
                if (k == null || !k.startsWith(KEY_PENDING_PREFIX) || !(e.getValue() instanceof String)) {
                    continue;
                }
                String pkg = k.substring(KEY_PENDING_PREFIX.length());
                String pendingCert = ((String) e.getValue()).trim().toLowerCase(Locale.US);
                if (!isSupportedTelegramPackage(pkg) || pendingCert.length() != 64) {
                    pins.edit().remove(k).remove(KEY_PENDING_TS_PREFIX + pkg).apply();
                    continue;
                }
                if (pm != null && !isPackageInstalled(pm, pkg)) {
                    pins.edit().remove(k).remove(KEY_PENDING_TS_PREFIX + pkg).apply();
                    continue;
                }
                String approved = pins.getString(KEY_APPROVED_PREFIX + pkg, "");
                if (approved.equals(pendingCert) || KNOWN_OFFICIAL_CERTS.contains(pendingCert)) {
                    pins.edit().remove(k).remove(KEY_PENDING_TS_PREFIX + pkg).apply();
                    continue;
                }
                long ts = pins.getLong(KEY_PENDING_TS_PREFIX + pkg, 0L);
                boolean certChanged = !approved.isEmpty() && !approved.equals(pendingCert);
                list.add(new PendingClientApproval(pkg, pendingCert, certChanged, ts));
            }
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SEC", "LIST_PENDING_CERTS_ERR", t);
        }
        return list;
    }

    public static String getSecurityAndIpcDiagSummary(Context ctx) {
        StringBuilder sb = new StringBuilder();
        sb.append("ipcCalls=").append(sTotalIpcCalls.get())
                .append(", denied=").append(sDeniedIpcCalls.get())
                .append(", syncPull=").append(sSyncPullCount.get())
                .append(", syncPush=").append(sSyncPushCount.get());
        if (ctx != null) {
            try {
                SharedPreferences pins = ctx.getSharedPreferences(CERT_PINS_PREFS, Context.MODE_PRIVATE);
                Map<String, ?> all = pins.getAll();
                StringBuilder approved = new StringBuilder();
                int pending = 0;
                if (all != null) {
                    for (Map.Entry<String, ?> e : all.entrySet()) {
                        String k = e.getKey();
                        if (k == null) continue;
                        if (k.startsWith(KEY_APPROVED_PREFIX) && e.getValue() instanceof String) {
                            String pkg = k.substring(KEY_APPROVED_PREFIX.length());
                            String val = ((String) e.getValue()).trim();
                            String p8 = val.length() >= 8 ? val.substring(0, 8) : val;
                            if (approved.length() > 0) approved.append(";");
                            approved.append(pkg).append(":").append(p8);
                        } else if (k.startsWith(KEY_PENDING_PREFIX)) {
                            pending++;
                        }
                    }
                }
                sb.append(", approvedCerts=[").append(approved.length() > 0 ? approved.toString() : "none")
                        .append("], pendingCerts=").append(pending);
            } catch (Throwable ignored) {
            }
        }
        if (!sDeniedCallers.isEmpty()) {
            sb.append(", deniedCallers=[");
            int idx = 0;
            for (String v : sDeniedCallers.values()) {
                if (idx++ > 0) sb.append("; ");
                sb.append(v);
                if (idx >= 5) break;
            }
            sb.append("]");
        }
        return sb.toString();
    }

    public static void approveClientCertificate(Context ctx, String pkg, String certSha256) {
        if (ctx == null || !isSupportedTelegramPackage(pkg) || !isValidSha256Hex(certSha256)) {
            return;
        }
        String norm = certSha256.trim().toLowerCase(Locale.US);
        SharedPreferences pins = ctx.getSharedPreferences(CERT_PINS_PREFS, Context.MODE_PRIVATE);
        pins.edit()
                .putString(KEY_APPROVED_PREFIX + pkg, norm)
                .remove(KEY_PENDING_PREFIX + pkg)
                .remove(KEY_PENDING_TS_PREFIX + pkg)
                .remove(KEY_REJECTED_PREFIX + pkg)
                .apply();
        grantVisibilityToInstalledTargets(ctx, true);
        WireGuardManager.publishWorldReadableSyncBundle(ctx);
        notifySyncChanged(ctx);
        WgDiagnosticsLog.record("SEC", "CERT_USER_APPROVED",
                "pkg=" + pkg + " cert12=" + norm.substring(0, 12));
    }

    static String getClientTrustStatus(Context ctx, String pkg) {
        if (ctx == null || !isSupportedTelegramPackage(pkg)) {
            return "unsupported";
        }
        try {
            PackageManager pm = ctx.getPackageManager();
            if (pm == null || !isPackageInstalled(pm, pkg)) {
                return "uninstalled";
            }
            String certHash = computePrimarySigningCertSha256(pm, pkg);
            if (certHash.isEmpty()) {
                return "no_cert";
            }
            String cert12 = certHash.substring(0, Math.min(12, certHash.length()));
            String ownCert = computePrimarySigningCertSha256(pm, ctx.getPackageName());
            if (KNOWN_OFFICIAL_CERTS.contains(certHash)) {
                return "official(" + cert12 + ")";
            }
            if (!ownCert.isEmpty() && ownCert.equals(certHash)) {
                return "own_cert(" + cert12 + ")";
            }
            SharedPreferences pins = ctx.getSharedPreferences(CERT_PINS_PREFS, Context.MODE_PRIVATE);
            String approved = pins.getString(KEY_APPROVED_PREFIX + pkg, "");
            if (!approved.isEmpty() && approved.equals(certHash)) {
                return "user_approved(" + cert12 + ")";
            }
            String rejected = pins.getString(KEY_REJECTED_PREFIX + pkg, "");
            if (!rejected.isEmpty() && rejected.equals(certHash)) {
                return "rejected(" + cert12 + ")";
            }
            if (!approved.isEmpty() && !approved.equals(certHash)) {
                return "cert_changed(" + cert12 + ")";
            }
            return "pending_approval(" + cert12 + ")";
        } catch (Throwable ignored) {
            return "unknown";
        }
    }

    public static void rejectClientCertificate(Context ctx, String pkg, String certSha256) {
        if (ctx == null || !isSupportedTelegramPackage(pkg) || !isValidSha256Hex(certSha256)) {
            return;
        }
        String norm = certSha256.trim().toLowerCase(Locale.US);
        SharedPreferences pins = ctx.getSharedPreferences(CERT_PINS_PREFS, Context.MODE_PRIVATE);
        pins.edit()
                .putString(KEY_REJECTED_PREFIX + pkg, norm)
                .remove(KEY_PENDING_PREFIX + pkg)
                .remove(KEY_PENDING_TS_PREFIX + pkg)
                .apply();
        notifySyncChanged(ctx);
        WgDiagnosticsLog.record("SEC", "CERT_USER_REJECTED",
                "pkg=" + pkg + " cert12=" + norm.substring(0, 12));
    }

    private static boolean isValidSha256Hex(String s) {
        if (s == null) {
            return false;
        }
        String trimmed = s.trim();
        if (trimmed.length() != 64) {
            return false;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPackageInstalled(PackageManager pm, String pkg) {
        try {
            return pm.getPackageInfo(pkg, 0) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasLauncherEntryActivity(PackageManager pm, String pkg) {
        try {
            Intent mainIntent = new Intent(Intent.ACTION_MAIN);
            mainIntent.addCategory(Intent.CATEGORY_LAUNCHER);
            mainIntent.setPackage(pkg);
            List<ResolveInfo> resolved = pm.queryIntentActivities(mainIntent, 0);
            return resolved != null && !resolved.isEmpty();
        } catch (Throwable ignored) {
            return false;
        }
    }

    static Signature selectSingleActiveSignerApi28(boolean hasMultipleSigners, Signature[] signers) {
        if (hasMultipleSigners || signers == null || signers.length != 1 || signers[0] == null) {
            return null;
        }
        return signers[0];
    }

    static Signature selectSingleActiveSignerLegacy(Signature[] signatures) {
        if (signatures == null || signatures.length != 1 || signatures[0] == null) {
            return null;
        }
        return signatures[0];
    }

    @SuppressWarnings("deprecation")
    private static String computePrimarySigningCertSha256(PackageManager pm, String pkg) {
        try {
            Signature activeSig = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                if (pi != null && pi.signingInfo != null) {
                    SigningInfo si = pi.signingInfo;
                    activeSig = selectSingleActiveSignerApi28(si.hasMultipleSigners(), si.getApkContentsSigners());
                }
            } else {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                if (pi != null) {
                    activeSig = selectSingleActiveSignerLegacy(pi.signatures);
                }
            }
            if (activeSig == null) {
                return "";
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(activeSig.toByteArray());
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(String.format(Locale.US, "%02x", b & 0xff));
            }
            return hex.toString();
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SEC", "CERT_HASH_ERR", t);
            return "";
        }
    }

    private static Bundle toBundle(Context ctx, ContinuityBridgeManager.StealthSnapshot snap) {
        Bundle b = new Bundle();
        b.putBoolean(RESULT_STEALTH_PROTECTED, snap.stealthProtected);
        b.putBoolean(RESULT_FORCED_IMPORTANT, snap.forcedImportant);
        b.putBoolean(RESULT_LISTENER_ACTIVE, snap.listenerConnected || snap.listenerEnabled);
        b.putString(RESULT_TIER, snap.tier.name());
        b.putString(RESULT_PRIVILEGE_MODE, ContinuityBridgeManager.getActivePrivilegeMode(ctx));
        b.putBoolean(RESULT_SELF_PRIVILEGED, PrivilegeBridge.hasSelfProcessLimitPermission(ctx));
        b.putBoolean(RESULT_DAEMON_ACTIVE, PrivilegeBridge.isStandaloneDaemonAlive(ctx));
        b.putBoolean(RESULT_ROOT_ACTIVE, snap.rootActive);
        b.putBoolean(RESULT_SECURE_SETTINGS, PrivilegeBridge.hasSelfWriteSecureSettingsPermission(ctx));
        b.putBoolean(RESULT_ADB_PAIRED, snap.builtinAdbPaired);
        b.putInt(RESULT_ADB_TCP_PORT, BuiltinAdbKeyManager.getDynamicTcpPort(ctx));
        return b;
    }

    static String sanitizePackageName(String pkg) {
        if (pkg == null) {
            return "";
        }
        String trimmed = pkg.trim();
        if (trimmed.length() > 128 || trimmed.isEmpty()) {
            return "";
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_';
            if (!ok) {
                return "";
            }
        }
        return trimmed;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
