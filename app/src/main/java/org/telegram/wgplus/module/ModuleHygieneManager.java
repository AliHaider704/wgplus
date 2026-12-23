package org.telegram.wgplus.module;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Process;
import android.util.Log;

import java.io.File;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import wgbridge.Wgbridge;

/**
 * Lightweight, non-destructive cache hygiene and RAM trimmer for hooked Telegram clients and the
 * companion app. Cleans only safe module temp files and expired disposable cache entries while
 * strictly preserving LSPatch/Xposed artifacts, DEX/OAT caches, databases, prefs, and session data.
 */
public final class ModuleHygieneManager {

    private static final String TAG = "WGPlusHygiene";
    static final String HYGIENE_PREFS = "wg_plus_hygiene_prefs";
    private static final String KEY_LAST_RUN_MS = "last_auto_hygiene_ms";
    private static final String KEY_LAST_MODULE_VER = "last_module_version";
    static final String KEY_LAST_HANDLED_REMOTE_HYGIENE_MS = "last_handled_remote_hygiene_ms";
    private static final long AUTO_INTERVAL_MS = 24L * 60L * 60L * 1000L;
    private static final long AUTO_THRESHOLD_BYTES = 150L * 1024L * 1024L;
    private static final long AUTO_MIN_AGE_MS = 2L * 60L * 60L * 1000L;
    private static final long MANUAL_MIN_AGE_MS = 5L * 60L * 1000L;
    private static final long DESYNC_COOLDOWN_MS = 60L * 1000L;
    private static final long TRANSITION_COOLDOWN_MS = 3_000L;
    private static final long CONFLICT_RESOLVED_TRANSITION_COOLDOWN_MS = 30_000L;

    private static final ExecutorService HYGIENE_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(() -> {
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND);
            } catch (Throwable ignored) {
            }
            r.run();
        }, "wgplus-hygiene");
        t.setDaemon(true);
        return t;
    });

    private static final AtomicBoolean sAutoQueued = new AtomicBoolean(false);
    private static final AtomicBoolean sVersionHygieneChecked = new AtomicBoolean(false);
    private static volatile long sLastAutoMemMs = 0L;
    private static volatile long sLastDesyncRecoveryMs = 0L;
    private static final AtomicLong sLastTransitionHygieneMs = new AtomicLong(0L);
    private static final AtomicLong sLastConflictResolvedHygieneMs = new AtomicLong(0L);

    static boolean tryAcquireTransitionCooldown(AtomicLong gate, long nowMs, long cooldownMs) {
        while (true) {
            long prev = gate.get();
            if (prev > 0L && (nowMs - prev) < cooldownMs) {
                return false;
            }
            if (gate.compareAndSet(prev, nowMs)) {
                return true;
            }
        }
    }

    public static final class HygieneReport {
        public final long freedBytes;
        public final int filesDeleted;
        public final boolean ramTrimmed;

        public HygieneReport(long freedBytes, int filesDeleted, boolean ramTrimmed) {
            this.freedBytes = freedBytes;
            this.filesDeleted = filesDeleted;
            this.ramTrimmed = ramTrimmed;
        }
    }

    public static final class EcosystemHygieneReport {
        public final long freedBytes;
        public final int filesDeleted;
        public final int clientsTargeted;
        public final int clientsCleanedViaDaemon;
        public final boolean remoteSignalSent;
        public final boolean ramTrimmed;

        public EcosystemHygieneReport(
                long freedBytes,
                int filesDeleted,
                int clientsTargeted,
                int clientsCleanedViaDaemon,
                boolean remoteSignalSent,
                boolean ramTrimmed
        ) {
            this.freedBytes = freedBytes;
            this.filesDeleted = filesDeleted;
            this.clientsTargeted = clientsTargeted;
            this.clientsCleanedViaDaemon = clientsCleanedViaDaemon;
            this.remoteSignalSent = remoteSignalSent;
            this.ramTrimmed = ramTrimmed;
        }
    }

    private ModuleHygieneManager() {
    }

    /**
     * Returns true ONLY if the path segment or relative path is safe temporary cache storage.
     * Protected LSPatch/Xposed, runtime bytecode, native bridge, WebView, and user storage paths
     * always return false.
     */
    static boolean isSafeCachePath(String pathOrName) {
        if (pathOrName == null) {
            return false;
        }
        String low = pathOrName.trim().toLowerCase(Locale.ROOT).replace('\\', '/');
        if (low.isEmpty()) {
            return false;
        }
        String[] blocked = new String[]{
                "lspatch",
                "lsposed",
                "xposed",
                "televip",
                "wg_native",
                "shared_prefs",
                "databases",
                "no_backup",
                "code_cache",
                "webview",
                "chromium",
                "/files",
                "/lib/",
                ".dex",
                ".oat",
                ".vdex",
                ".art",
                "tgnet",
                "cache4.db",
                "userconfing",
                "acache",
                "stickers",
                "emoji",
                "tcache",
                "video_cache"
        };
        for (String token : blocked) {
            if (low.contains(token)) {
                return false;
            }
        }
        return !low.equals("files") && !low.equals("lib") && !low.endsWith(".apk") && !low.endsWith(".so");
    }

    public static boolean trimInMemoryCaches() {
        boolean trimmed = false;
        try {
            WireGuardManager.clearRuntimePingCache();
            trimmed = true;
        } catch (Throwable ignored) {
        }
        try {
            if (NativeBridgeLoader.isLoaded()) {
                Wgbridge.clearDnsCache();
                trimmed = true;
            }
        } catch (Throwable ignored) {
        }
        return trimmed;
    }

    /**
     * Computes a deterministic build fingerprint combining the semantic version label and the APK
     * file size + modification timestamp so hotfix/reinstall updates are also detected cleanly.
     */
    static String computeModuleBuildFingerprint(Context hostCtx, String moduleApkPath) {
        String candidate = moduleApkPath;
        if ((candidate == null || candidate.trim().isEmpty()) && hostCtx != null) {
            try {
                if (hostCtx.getApplicationInfo() != null) {
                    candidate = hostCtx.getApplicationInfo().sourceDir;
                }
            } catch (Throwable ignored) {
            }
        }
        if (candidate != null && !candidate.trim().isEmpty()) {
            try {
                File apk = new File(candidate);
                if (apk.isFile() && apk.length() > 0L) {
                    return WgStrings.VERSION_LABEL + "|" + apk.length() + "|" + apk.lastModified();
                }
            } catch (Throwable ignored) {
            }
        }
        return WgStrings.VERSION_LABEL;
    }

    public static void runStartupVersionHygieneIfNeeded(
            final Context hostCtx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader
    ) {
        if (hostCtx == null || !sVersionHygieneChecked.compareAndSet(false, true)) {
            return;
        }
        final Context appCtx = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
        try {
            SharedPreferences prefs = appCtx.getSharedPreferences(HYGIENE_PREFS, Context.MODE_PRIVATE);
            String prev = prefs.getString(KEY_LAST_MODULE_VER, "");
            String curFp = computeModuleBuildFingerprint(appCtx, moduleApkPath);
            if (!curFp.equals(prev)) {
                prefs.edit().putString(KEY_LAST_MODULE_VER, curFp).apply();
                if (prev != null && !prev.isEmpty()) {
                    cleanCachesImmediateForTransition(appCtx, "module_update");
                    WireGuardManager.onModuleVersionUpgraded(appCtx, telegramClassLoader);
                    WgDiagnosticsLog.record("HYGIENE", "UPGRADE", prev + "->" + curFp);
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Version hygiene warning: " + t.getMessage());
        }
    }

    /**
     * Performs an immediate (0ms age) non-destructive cleanup of temporary cache files, DNS/ping caches,
     * and stale proxy streams on state transitions (module update, external booster removal, mode switch).
     */
    public static HygieneReport cleanCachesImmediateForTransition(Context ctx, String reason) {
        HygieneReport report = cleanCachesSafely(ctx, true, 0L, false);
        try {
            if (NativeBridgeLoader.isLoaded()) {
                Wgbridge.resetSocksAuthRejectCount();
                Wgbridge.resetActiveProxyConnections(reason != null ? reason : "transition_hygiene");
            }
        } catch (Throwable ignored) {
        }
        WgDiagnosticsLog.record(
                "HYGIENE",
                "TRANSITION_CLEAN",
                "reason=" + (reason != null ? reason : "auto")
                        + " files=" + report.filesDeleted
                        + " bytes=" + report.freedBytes
        );
        return report;
    }

    static void cleanCachesImmediateForTransitionAsync(
            final Context hostCtx,
            final ClassLoader telegramClassLoader,
            final String reason
    ) {
        if (hostCtx == null) {
            return;
        }
        long now = android.os.SystemClock.elapsedRealtime();
        boolean isConflictResolved = "speed_conflict_resolved".equals(reason);
        AtomicLong gate = isConflictResolved ? sLastConflictResolvedHygieneMs : sLastTransitionHygieneMs;
        long cooldownMs = isConflictResolved ? CONFLICT_RESOLVED_TRANSITION_COOLDOWN_MS : TRANSITION_COOLDOWN_MS;
        if (!tryAcquireTransitionCooldown(gate, now, cooldownMs)) {
            return;
        }
        final Context appCtx = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
        HYGIENE_EXEC.execute(() -> {
            try {
                cleanCachesImmediateForTransition(appCtx, reason);
                ClassLoader effCl = telegramClassLoader != null
                        ? telegramClassLoader
                        : WgSpeedConflictScanner.getHostClassLoader();
                WireGuardManager.refreshHostTelegramConnections(appCtx, effCl, reason);
            } catch (Throwable t) {
                Log.w(TAG, "Transition hygiene warning: " + t.getMessage());
            }
        });
    }

    public static void triggerDesyncRecoveryHygiene(
            final Context hostCtx,
            final ClassLoader telegramClassLoader,
            final String reason
    ) {
        if (hostCtx == null) {
            return;
        }
        long now = android.os.SystemClock.elapsedRealtime();
        if (now - sLastDesyncRecoveryMs < DESYNC_COOLDOWN_MS) {
            return;
        }
        sLastDesyncRecoveryMs = now;
        final Context appCtx = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
        HYGIENE_EXEC.execute(() -> {
            try {
                cleanCachesSafely(appCtx, true);
                try {
                    if (NativeBridgeLoader.isLoaded()) {
                        Wgbridge.resetSocksAuthRejectCount();
                    }
                } catch (Throwable ignored) {
                }
                WireGuardManager.reapplyProxyToAccountIfActive(appCtx, telegramClassLoader, 0);
                WgDiagnosticsLog.record("HYGIENE", "DESYNC_RESET", reason != null ? reason : "auto");
            } catch (Throwable t) {
                Log.w(TAG, "Desync recovery warning: " + t.getMessage());
            }
        });
    }

    public static void runAutoHygieneIfDueAsync(final Context hostCtx) {
        if (hostCtx == null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - sLastAutoMemMs < AUTO_INTERVAL_MS) {
            return;
        }
        final Context appCtx = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
        if (!sAutoQueued.compareAndSet(false, true)) {
            return;
        }
        HYGIENE_EXEC.execute(() -> {
            try {
                SharedPreferences prefs = appCtx.getSharedPreferences(HYGIENE_PREFS, Context.MODE_PRIVATE);
                long prev = prefs.getLong(KEY_LAST_RUN_MS, 0L);
                long cur = System.currentTimeMillis();
                if (cur - prev < AUTO_INTERVAL_MS) {
                    sLastAutoMemMs = prev;
                    return;
                }
                cleanCachesSafely(appCtx, false);
                sLastAutoMemMs = cur;
            } catch (Throwable t) {
                Log.w(TAG, "Auto hygiene warning: " + t.getMessage());
            } finally {
                sAutoQueued.set(false);
            }
        });
    }

    public static HygieneReport cleanCachesSafely(Context ctx, boolean forceThresholdBypass) {
        return cleanCachesSafely(ctx, forceThresholdBypass, -1L);
    }

    /**
     * Scoped single-app cleanup for injected WireGuardDialog inside a hooked Telegram app:
     * cleans ONLY the current host app's disposable cacheDir, wg_native/*.tmp, and in-memory caches,
     * never triggering cross-app remote hygiene or disturbing sibling Telegram apps.
     */
    public static HygieneReport cleanHostAppOnlySafely(Context hostCtx) {
        HygieneReport r = cleanCachesSafely(hostCtx, true, 0L, false);
        WgDiagnosticsLog.record("HYGIENE", "HOST_ONLY_CLEAN",
                "pkg=" + (hostCtx != null ? hostCtx.getPackageName() : "?")
                        + " files=" + r.filesDeleted + " bytes=" + r.freedBytes);
        return r;
    }

    /**
     * Companion-scoped ecosystem cleanup: cleans the companion app itself, notifies all active
     * hooked Telegram clients (Root and Non-Root LSPatch) via KeepaliveStatusProvider, and when
     * daemon/ADB privilege is active, also sweeps safe disposable temp cache dirs across every
     * installed Telegram client without deleting LSPatch/Xposed/TeleVip/webview/db/SO files.
     */
    public static EcosystemHygieneReport cleanCompanionAndAllLinkedClientsSafely(Context moduleCtx) {
        if (moduleCtx == null) {
            return new EcosystemHygieneReport(0L, 0, 0, 0, false, false);
        }
        Context appCtx = moduleCtx.getApplicationContext() != null ? moduleCtx.getApplicationContext() : moduleCtx;
        HygieneReport selfRep = cleanCachesSafely(appCtx, true, 0L, true);
        long totalBytes = selfRep.freedBytes;
        int totalFiles = selfRep.filesDeleted;
        int daemonClients = 0;

        KeepaliveStatusProvider.requestRemoteHygieneLocal(appCtx, "companion_clean_all");
        KeepaliveStatusProvider.notifySyncChanged(appCtx);

        List<String> targets = ContinuityBridgeManager.getInstalledTargetPackages(appCtx);
        String ownPkg = appCtx.getPackageName();
        int targeted = 0;
        StringBuilder daemonCmd = new StringBuilder();
        for (String pkg : targets) {
            if (pkg == null || pkg.equals(ownPkg) || !DaemonProcessHelper.isSafeToken(pkg)) {
                continue;
            }
            targeted++;
            String dataDir = "/data/data/" + pkg;
            try {
                android.content.pm.ApplicationInfo ai = appCtx.getPackageManager().getApplicationInfo(pkg, 0);
                if (ai != null && ai.dataDir != null && ai.dataDir.startsWith("/data/")) {
                    dataDir = ai.dataDir;
                }
            } catch (Throwable ignored) {
            }
            daemonCmd.append("if [ -d '").append(dataDir).append("/cache' ]; then ")
                    .append("find '").append(dataDir).append("/cache' -maxdepth 3 -type f ")
                    .append("! -path '*lspatch*' ! -path '*lsposed*' ! -path '*xposed*' ")
                    .append("! -path '*televip*' ! -path '*webview*' ! -path '*chromium*' ")
                    .append("! -path '*acache*' ! -path '*stickers*' ! -path '*emoji*' ! -path '*tcache*' ! -path '*video_cache*' ")
                    .append("! -path '*tgnet*' ! -path '*userconfing*' ! -path '*wg_native*' ")
                    .append("! -name '*.dex' ! -name '*.oat' ! -name '*.vdex' ! -name '*.art' ! -name '*.so' ! -name 'cache4.db*' ")
                    .append("-print0 2>/dev/null | wc -c 2>/dev/null >/dev/null || true; ")
                    .append("c=$(find '").append(dataDir).append("/cache' -maxdepth 3 -type f ")
                    .append("! -path '*lspatch*' ! -path '*lsposed*' ! -path '*xposed*' ")
                    .append("! -path '*televip*' ! -path '*webview*' ! -path '*chromium*' ")
                    .append("! -path '*acache*' ! -path '*stickers*' ! -path '*emoji*' ! -path '*tcache*' ! -path '*video_cache*' ")
                    .append("! -path '*tgnet*' ! -path '*userconfing*' ! -path '*wg_native*' ")
                    .append("! -name '*.dex' ! -name '*.oat' ! -name '*.vdex' ! -name '*.art' ! -name '*.so' ! -name 'cache4.db*' 2>/dev/null | wc -l); ")
                    .append("b=$(find '").append(dataDir).append("/cache' -maxdepth 3 -type f ")
                    .append("! -path '*lspatch*' ! -path '*lsposed*' ! -path '*xposed*' ")
                    .append("! -path '*televip*' ! -path '*webview*' ! -path '*chromium*' ")
                    .append("! -path '*acache*' ! -path '*stickers*' ! -path '*emoji*' ! -path '*tcache*' ! -path '*video_cache*' ")
                    .append("! -path '*tgnet*' ! -path '*userconfing*' ! -path '*wg_native*' ")
                    .append("! -name '*.dex' ! -name '*.oat' ! -name '*.vdex' ! -name '*.art' ! -name '*.so' ! -name 'cache4.db*' -exec wc -c {} + 2>/dev/null | tail -n 1 | awk '{print $1}'); ")
                    .append("find '").append(dataDir).append("/cache' -maxdepth 3 -type f ")
                    .append("! -path '*lspatch*' ! -path '*lsposed*' ! -path '*xposed*' ")
                    .append("! -path '*televip*' ! -path '*webview*' ! -path '*chromium*' ")
                    .append("! -path '*acache*' ! -path '*stickers*' ! -path '*emoji*' ! -path '*tcache*' ! -path '*video_cache*' ")
                    .append("! -path '*tgnet*' ! -path '*userconfing*' ! -path '*wg_native*' ")
                    .append("! -name '*.dex' ! -name '*.oat' ! -name '*.vdex' ! -name '*.art' ! -name '*.so' ! -name 'cache4.db*' -delete 2>/dev/null || true; ")
                    .append("echo \"WGP_CLEAN:").append(pkg).append(":$c:$b\"; fi; ")
                    .append("find '").append(dataDir).append("/files/wg_native' -maxdepth 1 -type f -name '*.tmp' -delete 2>/dev/null || true; ");
        }

        if (daemonCmd.length() > 0 && (PrivilegeBridge.isStandaloneDaemonAlive(appCtx) || BuiltinAdbKeyManager.isPaired(appCtx))) {
            PrivilegeBridge.ShellResult sr = null;
            try {
                if (PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                    sr = PrivilegeBridge.runDaemonOnlyCommand(appCtx, daemonCmd.toString(), 6000);
                } else if (BuiltinAdbKeyManager.isPaired(appCtx)) {
                    sr = WgAdbConnectionManager.getInstance(appCtx).runShellCommand(daemonCmd.toString(), 6000);
                }
            } catch (Throwable ignored) {
            }
            if (sr != null && sr.output != null) {
                for (String line : sr.output.split("\\r?\\n")) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("WGP_CLEAN:")) {
                        daemonClients++;
                        String[] parts = trimmed.split(":");
                        if (parts.length >= 4) {
                            try {
                                totalFiles += Math.max(0, Integer.parseInt(parts[2].trim()));
                            } catch (Throwable ignored) {
                            }
                            try {
                                totalBytes += Math.max(0L, Long.parseLong(parts[3].trim()));
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
            }
        }

        WgDiagnosticsLog.record("HYGIENE", "ECOSYSTEM_CLEAN",
                "targets=" + targeted + " daemonCleaned=" + daemonClients
                        + " files=" + totalFiles + " bytes=" + totalBytes);
        return new EcosystemHygieneReport(totalBytes, totalFiles, targeted, daemonClients, true, selfRep.ramTrimmed);
    }

    static HygieneReport cleanCachesSafely(Context ctx, boolean forceThresholdBypass, long minAgeOverrideMs) {
        return cleanCachesSafely(ctx, forceThresholdBypass, minAgeOverrideMs, true);
    }

    static HygieneReport cleanCachesSafely(
            Context ctx,
            boolean forceThresholdBypass,
            long minAgeOverrideMs,
            boolean includeExternalCache
    ) {
        boolean ramTrimmed = trimInMemoryCaches();
        if (ctx == null) {
            return new HygieneReport(0L, 0, ramTrimmed);
        }
        Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        long now = System.currentTimeMillis();
        long[] stats = new long[2]; // [0]=freedBytes, [1]=filesDeleted

        // 1. Clean orphaned module temp files inside wg_native (keep libgojni.so and libgojni.meta intact)
        long nativeTmpMaxAge = minAgeOverrideMs >= 0L ? minAgeOverrideMs : 60_000L;
        try {
            File nativeDir = new File(appCtx.getFilesDir(), "wg_native");
            if (nativeDir.isDirectory()) {
                File[] nf = nativeDir.listFiles();
                if (nf != null) {
                    for (File f : nf) {
                        if (f.isFile() && f.getName().endsWith(".tmp") && (now - f.lastModified()) >= nativeTmpMaxAge) {
                            long len = f.length();
                            if (f.delete()) {
                                stats[0] += len;
                                stats[1]++;
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        long resolvedMinAge = minAgeOverrideMs >= 0L
                ? minAgeOverrideMs
                : (forceThresholdBypass ? MANUAL_MIN_AGE_MS : AUTO_MIN_AGE_MS);

        // 2. Measure cleanable cache inside cacheDir (strictly excluding protected paths)
        File cacheDir = appCtx.getCacheDir();
        if (cacheDir != null && cacheDir.isDirectory()) {
            long totalCleanable = measureCleanableBytes(cacheDir, cacheDir.getAbsolutePath(), 0);
            if (forceThresholdBypass || totalCleanable > AUTO_THRESHOLD_BYTES) {
                purgeOldSafeFiles(cacheDir, cacheDir.getAbsolutePath(), now, resolvedMinAge, 0, stats);
            }
        }

        // 3. Trim stale external cache files during manual companion optimization only (never touch hooked Telegram clients' external cache)
        if (forceThresholdBypass && includeExternalCache && "org.telegram.wgplus.module".equals(appCtx.getPackageName())) {
            try {
                File extCache = appCtx.getExternalCacheDir();
                if (extCache != null && extCache.isDirectory()) {
                    purgeOldSafeFiles(extCache, extCache.getAbsolutePath(), now, resolvedMinAge, 0, stats);
                }
            } catch (Throwable ignored) {
            }
        }

        try {
            appCtx.getSharedPreferences(HYGIENE_PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .putLong(KEY_LAST_RUN_MS, now)
                    .apply();
            sLastAutoMemMs = now;
        } catch (Throwable ignored) {
        }

        return new HygieneReport(stats[0], (int) stats[1], ramTrimmed);
    }

    private static long measureCleanableBytes(File dir, String rootPath, int depth) {
        if (dir == null || !dir.isDirectory() || depth > 4) {
            return 0L;
        }
        File[] children = dir.listFiles();
        if (children == null) {
            return 0L;
        }
        long total = 0L;
        for (File child : children) {
            String rel = relativePath(rootPath, child.getAbsolutePath());
            if (!isSafeCachePath(rel) || !isSafeCachePath(child.getName())) {
                continue;
            }
            if (child.isDirectory()) {
                total += measureCleanableBytes(child, rootPath, depth + 1);
            } else {
                total += Math.max(0L, child.length());
            }
        }
        return total;
    }

    private static void purgeOldSafeFiles(
            File dir,
            String rootPath,
            long nowMs,
            long minAgeMs,
            int depth,
            long[] stats
    ) {
        if (dir == null || !dir.isDirectory() || depth > 4) {
            return;
        }
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            String rel = relativePath(rootPath, child.getAbsolutePath());
            if (!isSafeCachePath(rel) || !isSafeCachePath(child.getName())) {
                continue;
            }
            if (child.isDirectory()) {
                purgeOldSafeFiles(child, rootPath, nowMs, minAgeMs, depth + 1, stats);
            } else if ((nowMs - child.lastModified()) >= minAgeMs) {
                long len = Math.max(0L, child.length());
                if (child.delete()) {
                    stats[0] += len;
                    stats[1]++;
                }
            }
        }
    }

    private static String relativePath(String root, String full) {
        if (full.startsWith(root) && full.length() > root.length()) {
            return full.substring(root.length());
        }
        return full;
    }
}
