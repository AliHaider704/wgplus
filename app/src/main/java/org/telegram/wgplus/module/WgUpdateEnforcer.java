package org.telegram.wgplus.module;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Enforced update gate (B1) state, monotonic minSupportedVersion floor, LSPatch mode
 * detection, modal priority ladder, and direct-Telegram escape flow.
 * Zero polling loops, zero wake locks, zero alarms.
 */
final class WgUpdateEnforcer {

    static final long CACHE_TTL_MS = 15L * 60L * 1000L;
    static final String PREFS_UPDATE = "wgplus_update";
    static final String KEY_MIN_SUPPORTED_FLOOR = "min_supported_floor_v1";

    enum LspatchMode {
        NONE,
        LSPATCH_LOCAL,
        LSPATCH_PORTABLE
    }

    enum ModalPriority {
        P1_UPDATE_GATE,
        P2_PENDING_CLIENT_APPROVAL,
        P3_SPEED_CONFLICT,
        P4_TELEMETRY_CONSENT
    }

    private static final Object FLOOR_LOCK = new Object();
    private static final Object PERSIST_LOCK = new Object();
    private static final AtomicBoolean sCheckInFlight = new AtomicBoolean(false);
    private static volatile boolean sHardTunnelBlocked;
    private static volatile boolean sDirectEscapeBypassed;
    private static volatile String sHighestMinSupportedFloor = "";
    private static volatile WgUpdateManifestVerifier.Manifest sVerifiedManifest;
    private static volatile long sLastCheckElapsedMs;
    private static volatile LspatchMode sCachedLspatchMode = LspatchMode.NONE;
    private static volatile boolean sLspatchModeProbed;

    private WgUpdateEnforcer() {}

    static boolean isHardTunnelBlocked() {
        return sHardTunnelBlocked;
    }

    static boolean isDirectEscapeBypassed() {
        return sDirectEscapeBypassed;
    }

    static boolean shouldShowMandatoryModal() {
        return sHardTunnelBlocked && !sDirectEscapeBypassed;
    }

    static String getHighestMinSupportedFloor() {
        return sHighestMinSupportedFloor;
    }

    static WgUpdateManifestVerifier.Manifest getVerifiedManifest() {
        return sVerifiedManifest;
    }

    static boolean tryBeginCheck() {
        return sCheckInFlight.compareAndSet(false, true);
    }

    static void endCheck() {
        sCheckInFlight.set(false);
    }

    static boolean isCacheFresh() {
        long last = sLastCheckElapsedMs;
        if (last <= 0L) return false;
        long delta = safeElapsedRealtimeMs() - last;
        return delta >= 0L && delta < CACHE_TTL_MS;
    }

    static void markCheckCompletedNow() {
        long now = safeElapsedRealtimeMs();
        sLastCheckElapsedMs = now > 0L ? now : 1L;
    }

    /** Loads the persisted monotonic minSupportedVersion floor off Main Looper. */
    static void loadPersistedMinFloor(Context ctx, String runningVersion) {
        if (ctx == null || WgLspScopeProbe.isMainThread()) return;
        try {
            SharedPreferences sp = ctx.getSharedPreferences(PREFS_UPDATE, Context.MODE_PRIVATE);
            String saved = sp.getString(KEY_MIN_SUPPORTED_FLOOR, "");
            if (saved != null && WgUpdateManifestVerifier.parseStrictSemver3(saved) != null) {
                synchronized (FLOOR_LOCK) {
                    if (sHighestMinSupportedFloor.isEmpty()
                            || WgUpdateManifestVerifier.isNewer(saved, sHighestMinSupportedFloor)) {
                        sHighestMinSupportedFloor = saved;
                    }
                    if (WgUpdateManifestVerifier.isBelowMinSupported(runningVersion, sHighestMinSupportedFloor)) {
                        sHardTunnelBlocked = true;
                    }
                }
            }
        } catch (Throwable ignored) {}
    }

    static boolean applyVerifiedManifest(WgUpdateManifestVerifier.Manifest manifest, String runningVersion) {
        return applyVerifiedManifest(manifest, runningVersion, null);
    }

    /**
     * Applies a cryptographically verified Ed25519 manifest against a monotonic floor.
     * Replaying an older signed manifest with a lower minSupportedVersion cannot clear a higher floor.
     */
    static boolean applyVerifiedManifest(
            WgUpdateManifestVerifier.Manifest manifest,
            String runningVersion,
            Context persistCtx
    ) {
        if (manifest == null) return false;
        boolean belowMin;
        String persistFloor = null;
        synchronized (FLOOR_LOCK) {
            String currentFloor = sHighestMinSupportedFloor;
            if (!currentFloor.isEmpty()
                    && WgUpdateManifestVerifier.isNewer(currentFloor, manifest.minSupportedVersion)) {
                boolean stillBlocked = WgUpdateManifestVerifier.isBelowMinSupported(runningVersion, currentFloor);
                sHardTunnelBlocked = stillBlocked;
                markCheckCompletedNow();
                return stillBlocked;
            }
            sHighestMinSupportedFloor = manifest.minSupportedVersion;
            persistFloor = manifest.minSupportedVersion;
            sVerifiedManifest = manifest;
            belowMin = WgUpdateManifestVerifier.isBelowMinSupported(runningVersion, manifest.minSupportedVersion);
            sHardTunnelBlocked = belowMin;
            if (!belowMin) {
                sDirectEscapeBypassed = false;
            }
            markCheckCompletedNow();
        }
        if (persistFloor != null && persistCtx != null && !WgLspScopeProbe.isMainThread()) {
            synchronized (PERSIST_LOCK) {
                final String floorToWrite;
                synchronized (FLOOR_LOCK) {
                    floorToWrite = sHighestMinSupportedFloor;
                }
                if (floorToWrite != null && !floorToWrite.isEmpty()) {
                    try {
                        persistCtx.getSharedPreferences(PREFS_UPDATE, Context.MODE_PRIVATE)
                                .edit()
                                .putString(KEY_MIN_SUPPORTED_FLOOR, floorToWrite)
                                .commit();
                    } catch (Throwable ignored) {}
                }
            }
        }
        return belowMin;
    }

    static boolean isOptionalUpdateAvailable(String runningVersion) {
        WgUpdateManifestVerifier.Manifest m = sVerifiedManifest;
        return m != null && !sHardTunnelBlocked
                && WgUpdateManifestVerifier.isNewer(m.latestVersion, runningVersion);
    }

    static boolean canShowModal(
            ModalPriority requested,
            boolean updateBlocked,
            boolean pendingApproval,
            boolean speedConflictShowing
    ) {
        if (requested == null) return false;
        switch (requested) {
            case P1_UPDATE_GATE: return true;
            case P2_PENDING_CLIENT_APPROVAL: return !updateBlocked;
            case P3_SPEED_CONFLICT: return !updateBlocked && !pendingApproval;
            case P4_TELEMETRY_CONSENT: return !updateBlocked && !pendingApproval && !speedConflictShowing;
            default: return false;
        }
    }

    /**
     * Distinguishes LSPatch portable (embedded module APKs under assets/lspatch/modules or
     * config.json with "useManager": false) from LSPatch local (manager-loaded).
     */
    static LspatchMode classifyLspatchMode(
            String[] lspatchModuleEntries,
            String lspatchConfigJson,
            boolean lspatchClassPresent
    ) {
        if (WgLspScopeProbe.hasNonEmptyEntry(lspatchModuleEntries)) {
            return LspatchMode.LSPATCH_PORTABLE;
        }
        if (lspatchConfigJson != null && !lspatchConfigJson.trim().isEmpty()) {
            try {
                JSONObject cfg = new JSONObject(lspatchConfigJson);
                if (cfg.has("useManager")) {
                    return cfg.optBoolean("useManager", true)
                            ? LspatchMode.LSPATCH_LOCAL
                            : LspatchMode.LSPATCH_PORTABLE;
                }
            } catch (Throwable ignored) {}
        }
        return lspatchClassPresent ? LspatchMode.LSPATCH_LOCAL : LspatchMode.NONE;
    }

    static LspatchMode getCachedLspatchMode() {
        return sCachedLspatchMode;
    }

    static LspatchMode detectLspatchMode(Context ctx, ClassLoader cl) {
        if (sLspatchModeProbed || WgLspScopeProbe.isMainThread()) {
            return sCachedLspatchMode;
        }
        String[] rootEntries = null;
        String[] moduleEntries = null;
        String configJson = null;
        if (ctx != null) {
            try { rootEntries = ctx.getAssets().list("lspatch"); } catch (Throwable ignored) {}
            try { moduleEntries = ctx.getAssets().list("lspatch/modules"); } catch (Throwable ignored) {}
            try (InputStream in = ctx.getAssets().open("lspatch/config.json");
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[512];
                int n, total = 0;
                while ((n = in.read(buf)) > 0 && total < 16_384) {
                    out.write(buf, 0, n);
                    total += n;
                }
                configJson = new String(out.toByteArray(), StandardCharsets.UTF_8);
            } catch (Throwable ignored) {}
        }
        ClassLoader target = cl != null ? cl : (ctx != null ? ctx.getClassLoader() : WgUpdateEnforcer.class.getClassLoader());
        WgLspScopeProbe.ProbeResult probe = WgLspScopeProbe.probe(target, rootEntries);
        LspatchMode mode = classifyLspatchMode(moduleEntries, configJson, probe.lspatchDetected);
        sCachedLspatchMode = mode;
        sLspatchModeProbed = true;
        return mode;
    }

    static void disableTunnelForDirectTelegram(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader cl,
            final Runnable onComplete
    ) {
        final Context appCtx = ctx != null && ctx.getApplicationContext() != null
                ? ctx.getApplicationContext() : ctx;
        sDirectEscapeBypassed = true;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            try {
                if (appCtx != null) {
                    WireGuardManager.setEnabled(appCtx, false);
                    WireGuardManager.setKillSwitchEnabled(appCtx, moduleApkPath, cl, false);
                    WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl);
                }
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("UPDATE", "DIRECT_ESCAPE_ERR", t);
            } finally {
                if (onComplete != null) onComplete.run();
            }
        });
    }

    private static long safeElapsedRealtimeMs() {
        try { return SystemClock.elapsedRealtime(); } catch (Throwable ignored) { return 0L; }
    }

    static void resetForTests() {
        sCheckInFlight.set(false);
        sHardTunnelBlocked = false;
        sDirectEscapeBypassed = false;
        sHighestMinSupportedFloor = "";
        sVerifiedManifest = null;
        sLastCheckElapsedMs = 0L;
        sCachedLspatchMode = LspatchMode.NONE;
        sLspatchModeProbed = false;
    }
}
