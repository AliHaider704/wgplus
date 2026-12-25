package org.telegram.wgplus.module;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.lang.ref.WeakReference;
import java.util.concurrent.atomic.AtomicLong;

import wgbridge.Wgbridge;

/**
 * Dual-tier Telegram MTProto speed booster (Standard Turbo for Free accounts, Premium Hyper for
 * Premium accounts) paired with a zero-false-positive external booster conflict sensor and
 * recurring in-app guidance card until conflicting external acceleration is turned off.
 */
final class WgSpeedBooster {

    static final String KEY_SPEED_BOOST_ENABLED = "wg_telegram_speed_boost";
    private static final long REMINDER_INTERVAL_MS = 60_000L;
    static final int STOCK_CHUNK_SMALL = 32 * 1024;
    static final int STOCK_CHUNK_BIG = 128 * 1024;
    private static final int STOCK_MAX_CHUNK_BIG = 512 * 1024;
    private static final int STOCK_MAX_REQS = 8;
    private static final int STOCK_CONN_MAX = 8;

    static final AtomicLong sBoostedDownloads = new AtomicLong(0L);
    static final AtomicLong sBoostedUploads = new AtomicLong(0L);
    static final AtomicLong sSkippedByConflict = new AtomicLong(0L);
    static final AtomicLong sUpdateParamsHookCount = new AtomicLong(0L);
    static final AtomicLong sStartHookCount = new AtomicLong(0L);
    static final AtomicLong sUploadHookCount = new AtomicLong(0L);
    static volatile boolean sHooksInstalled = false;
    static volatile boolean sFloFound = false;
    static volatile boolean sFuoFound = false;
    static volatile String sLastSpeedProfile = "uninitialized";

    static void resetSkippedConflictCounter() {
        sSkippedByConflict.set(0L);
    }

    static String getHookStatsSummary() {
        return "dl=" + sBoostedDownloads.get()
                + ",ul=" + sBoostedUploads.get()
                + ",skipped=" + sSkippedByConflict.get();
    }

    static String getDetailedHookDiagSummary() {
        return "installed=" + sHooksInstalled
                + ", floFound=" + sFloFound
                + ", fuoFound=" + sFuoFound
                + ", updateParamsHooks=" + sUpdateParamsHookCount.get()
                + ", startHooks=" + sStartHookCount.get()
                + ", uploadHooks=" + sUploadHookCount.get()
                + ", dlOps=" + sBoostedDownloads.get()
                + ", ulOps=" + sBoostedUploads.get()
                + ", skippedConflict=" + sSkippedByConflict.get()
                + ", lastTier=" + sLastSpeedProfile;
    }

    static final class SpeedTierProfile {
        final boolean isPremium;
        final int downloadChunkSmall;
        final int downloadChunkBig;
        final int bigFileSizeFrom;
        final int downloadChunkAnimation;
        final int maxDownloadRequests;
        final int maxDownloadRequestsBig;
        final int maxDownloadRequestsAnimation;
        final int downloadConnectionsCount;
        final int downloadByteBudgetBytes;
        final boolean disablePacer;
        final int uploadChunkSize;
        final int uploadMaxRequests;
        final int uploadConnectionsCount;

        SpeedTierProfile(
                boolean isPremium,
                int downloadChunkSmall,
                int downloadChunkBig,
                int bigFileSizeFrom,
                int downloadChunkAnimation,
                int maxDownloadRequests,
                int maxDownloadRequestsBig,
                int maxDownloadRequestsAnimation,
                int downloadConnectionsCount,
                int downloadByteBudgetBytes,
                boolean disablePacer,
                int uploadChunkSize,
                int uploadMaxRequests,
                int uploadConnectionsCount
        ) {
            this.isPremium = isPremium;
            this.downloadChunkSmall = downloadChunkSmall;
            this.downloadChunkBig = downloadChunkBig;
            this.bigFileSizeFrom = bigFileSizeFrom;
            this.downloadChunkAnimation = downloadChunkAnimation;
            this.maxDownloadRequests = maxDownloadRequests;
            this.maxDownloadRequestsBig = maxDownloadRequestsBig;
            this.maxDownloadRequestsAnimation = maxDownloadRequestsAnimation;
            this.downloadConnectionsCount = downloadConnectionsCount;
            this.downloadByteBudgetBytes = downloadByteBudgetBytes;
            this.disablePacer = disablePacer;
            this.uploadChunkSize = uploadChunkSize;
            this.uploadMaxRequests = uploadMaxRequests;
            this.uploadConnectionsCount = uploadConnectionsCount;
        }
    }

    static final class ConflictCheckResult {
        final boolean conflict;
        final String sourceLabel;

        ConflictCheckResult(boolean conflict, String sourceLabel) {
            this.conflict = conflict;
            this.sourceLabel = sourceLabel != null ? sourceLabel : "";
        }
    }

    interface IntFieldWriter {
        void setInt(Object target, String field, int value);
    }

    /**
     * Captures pre-boost FileLoadOperation field baseline and our last stamped values so
     * re-entrant updateParams / updateDownloadByteBudget hooks restore exact original state.
     */
    static final class StampedBaseline {
        final int chunkSmall;
        final int chunkBig;
        final int chunkAnim;
        final int maxReqs;
        final int maxReqsBig;
        final int maxReqsAnim;
        final int bigFileSizeFrom;
        final int downloadConnectionsCount;
        final boolean hasBigFields;
        final boolean hasConnsField;

        volatile int stampedChunkSmall;
        volatile int stampedChunkBig;
        volatile int stampedMaxReqs;
        volatile int stampedMaxReqsBig;
        volatile int stampedConns;

        StampedBaseline(
                int chunkSmall,
                int chunkBig,
                int chunkAnim,
                int maxReqs,
                int maxReqsBig,
                int maxReqsAnim,
                int bigFileSizeFrom,
                int downloadConnectionsCount,
                boolean hasBigFields,
                boolean hasConnsField
        ) {
            this.chunkSmall = chunkSmall;
            this.chunkBig = chunkBig;
            this.chunkAnim = chunkAnim;
            this.maxReqs = maxReqs;
            this.maxReqsBig = maxReqsBig;
            this.maxReqsAnim = maxReqsAnim;
            this.bigFileSizeFrom = bigFileSizeFrom;
            this.downloadConnectionsCount = downloadConnectionsCount;
            this.hasBigFields = hasBigFields;
            this.hasConnsField = hasConnsField;
        }

        void recordStamped(int chunkSmall, int chunkBig, int maxReqs, int maxReqsBig, int conns) {
            this.stampedChunkSmall = chunkSmall;
            this.stampedChunkBig = chunkBig;
            this.stampedMaxReqs = maxReqs;
            this.stampedMaxReqsBig = maxReqsBig;
            this.stampedConns = conns;
        }

        void restoreAll(Object op, IntFieldWriter writer) {
            if (op == null || writer == null) {
                return;
            }
            writer.setInt(op, "downloadChunkSize", chunkSmall);
            writer.setInt(op, "maxDownloadRequests", maxReqs);
            writer.setInt(op, "bigFileSizeFrom", bigFileSizeFrom);
            if (hasBigFields) {
                writer.setInt(op, "downloadChunkSizeBig", chunkBig);
                writer.setInt(op, "downloadChunkSizeAnimation", chunkAnim);
                writer.setInt(op, "maxDownloadRequestsBig", maxReqsBig);
                writer.setInt(op, "maxDownloadRequestsAnimation", maxReqsAnim);
            }
            if (hasConnsField) {
                writer.setInt(op, "downloadConnectionsCount", downloadConnectionsCount);
            }
        }

        void restoreConnections(Object op, IntFieldWriter writer) {
            if (op == null || writer == null || !hasConnsField) {
                return;
            }
            writer.setInt(op, "downloadConnectionsCount", downloadConnectionsCount);
        }
    }

    /**
     * Bounded per-thread depth stack tracking whether stock updateParams executed per frame.
     */
    static final class UpdateParamsStack {
        static final int MAX_DEPTH = 16;
        int depth = 0;
        final boolean[] entered = new boolean[MAX_DEPTH];

        void push() {
            int idx = depth;
            depth = idx + 1;
            if (idx < MAX_DEPTH) {
                entered[idx] = false;
            }
        }

        void markEntered() {
            int idx = depth - 1;
            if (idx >= 0 && idx < MAX_DEPTH) {
                entered[idx] = true;
            }
        }

        boolean pop() {
            if (depth <= 0) {
                return false;
            }
            int idx = --depth;
            if (idx < MAX_DEPTH) {
                boolean val = entered[idx];
                entered[idx] = false;
                return val;
            }
            return false;
        }

        boolean isEmpty() {
            return depth <= 0;
        }
    }

    private static final ThreadLocal<UpdateParamsStack> sUpdateParamsStack = new ThreadLocal<>();
    private static final ThreadLocal<Integer> sInspectDepth = new ThreadLocal<>();

    static void pushUpdateParamsFrame() {
        UpdateParamsStack stack = sUpdateParamsStack.get();
        if (stack == null) {
            stack = new UpdateParamsStack();
            sUpdateParamsStack.set(stack);
        }
        stack.push();
    }

    static void markUpdateParamsEntered() {
        UpdateParamsStack stack = sUpdateParamsStack.get();
        if (stack != null) {
            stack.markEntered();
        }
    }

    static boolean popUpdateParamsFrame() {
        UpdateParamsStack stack = sUpdateParamsStack.get();
        if (stack == null) {
            return false;
        }
        boolean entered = stack.pop();
        if (stack.isEmpty()) {
            sUpdateParamsStack.remove();
        }
        return entered;
    }

    static int getUpdateParamsDepthForTest() {
        UpdateParamsStack stack = sUpdateParamsStack.get();
        return stack != null ? stack.depth : 0;
    }

    static boolean enterInspectGuard() {
        Integer cur = sInspectDepth.get();
        if (cur != null && cur > 0) {
            return false;
        }
        sInspectDepth.set(1);
        return true;
    }

    static void exitInspectGuard() {
        sInspectDepth.remove();
    }

    private static volatile boolean sAppInForeground = false;
    private static volatile boolean sExternalFieldConflict = false;
    private static volatile boolean sExternalPrefConflict = false;
    private static volatile String sExternalConflictSource = "";
    private static final String KEY_LAST_CONFLICT_ACTIVE = "wg_last_speed_conflict_active";
    static final String KEY_CONFLICT_SNOOZE_SIG = "wg_speed_conflict_snooze_sig";
    static final String KEY_CONFLICT_SNOOZE_UNTIL_MS = "wg_speed_conflict_snooze_until_ms";
    static final long CONFLICT_SNOOZE_DURATION_MS = 24L * 60L * 60L * 1000L;
    private static final long CONFLICT_PREF_TTL_MS = 60_000L;
    private static final long FIELD_CONFLICT_CLEAR_MS = 5_000L;
    static final long AUTO_CONFLICT_RESOLVED_COOLDOWN_MS = 30_000L;
    private static final class SnoozeSnapshot {
        final String sig;
        final long untilMs;

        SnoozeSnapshot(String sig, long untilMs) {
            this.sig = sig != null ? sig : "";
            this.untilMs = untilMs;
        }
    }

    private static final Object CONFLICT_STATE_LOCK = new Object();
    private static final Object SNOOZE_LOCK = new Object();
    private static long sFieldConflictGen = 0L;
    private static long sSnoozeGen = 0L;
    private static volatile long sLastPrefScanElapsedMs = 0L;
    private static volatile long sLastFieldConflictElapsedMs = 0L;
    private static volatile long sLastAutoResolvedElapsedMs = 0L;
    private static volatile int sLastSyncedEngineLock = -1;
    private static volatile SnoozeSnapshot sCachedSnooze = new SnoozeSnapshot("", 0L);
    private static volatile boolean sCachedSingleChannelCloudflare = false;
    private static volatile int sLastConflictState = -1;
    private static volatile long sLastReminderShownMs = 0L;
    private static volatile WeakReference<AlertDialog> sActiveReminderDialog = new WeakReference<>(null);
    private static WeakReference<Activity> sCurrentActivity = new WeakReference<>(null);
    private static volatile Context sAppContext;
    private static final Handler sMainHandler = Looper.getMainLooper() != null
            ? new Handler(Looper.getMainLooper())
            : null;
    private static final Runnable sRecurringReminderTask = () -> {
        if (!sAppInForeground) {
            return;
        }
        WireGuardManager.getGuardianExecutor().execute(() -> {
            if (isExternalConflictActive(sAppContext)) {
                scheduleReminderIfDue();
            } else {
                dismissReminderDialog();
            }
        });
    };

    private WgSpeedBooster() {
    }

    private static long safeElapsedRealtimeMs() {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    static boolean isSignatureSnoozed(
            String currentSig,
            String snoozedSig,
            long snoozeUntilWallMs,
            long nowWallMs
    ) {
        return currentSig != null
                && !currentSig.isEmpty()
                && currentSig.equals(snoozedSig)
                && nowWallMs < snoozeUntilWallMs;
    }

    static void snoozeConflictSignature(Context ctx, String sig, long nowWallMs) {
        if (sig == null || sig.isEmpty()) {
            return;
        }
        long until = nowWallMs + CONFLICT_SNOOZE_DURATION_MS;
        synchronized (SNOOZE_LOCK) {
            sSnoozeGen++;
            sCachedSnooze = new SnoozeSnapshot(sig, until);
            if (ctx != null) {
                WireGuardManager.getPrefs(ctx).edit()
                        .putString(KEY_CONFLICT_SNOOZE_SIG, sig)
                        .putLong(KEY_CONFLICT_SNOOZE_UNTIL_MS, until)
                        .apply();
            }
        }
    }

    static void clearConflictSnooze(Context ctx) {
        synchronized (SNOOZE_LOCK) {
            sSnoozeGen++;
            sCachedSnooze = new SnoozeSnapshot("", 0L);
            if (ctx != null) {
                WireGuardManager.getPrefs(ctx).edit()
                        .remove(KEY_CONFLICT_SNOOZE_SIG)
                        .remove(KEY_CONFLICT_SNOOZE_UNTIL_MS)
                        .apply();
            }
        }
    }

    static boolean isCurrentConflictSnoozed(Context ctx) {
        String curSig = WgSpeedConflictScanner.getLastScanReport().signature;
        if (curSig == null || curSig.isEmpty()) {
            return false;
        }
        long nowWall = System.currentTimeMillis();
        SnoozeSnapshot snap = sCachedSnooze;
        if (ctx != null && !WgLspScopeProbe.isMainThread()) {
            synchronized (SNOOZE_LOCK) {
                try {
                    android.content.SharedPreferences sp = WireGuardManager.getPrefs(ctx);
                    snap = new SnoozeSnapshot(
                            sp.getString(KEY_CONFLICT_SNOOZE_SIG, ""),
                            sp.getLong(KEY_CONFLICT_SNOOZE_UNTIL_MS, 0L)
                    );
                    sCachedSnooze = snap;
                } catch (Throwable ignored) {
                }
            }
        }
        return isSignatureSnoozed(curSig, snap.sig, snap.untilMs, nowWall);
    }

    static boolean canShowSpeedConflictModal(
            boolean appInForeground,
            boolean conflictActive,
            boolean updateBlocked,
            boolean pendingApproval,
            boolean mainDialogShowing,
            boolean snoozed
    ) {
        return appInForeground
                && conflictActive
                && !updateBlocked
                && !pendingApproval
                && !mainDialogShowing
                && !snoozed;
    }

    static boolean canFireAutoConflictResolved(
            long lastFiredElapsedMs,
            long nowElapsedMs,
            boolean userInitiated
    ) {
        if (userInitiated || lastFiredElapsedMs <= 0L) {
            return true;
        }
        return (nowElapsedMs - lastFiredElapsedMs) >= AUTO_CONFLICT_RESOLVED_COOLDOWN_MS;
    }

    static void resetTestStateForUnitTest() {
        synchronized (CONFLICT_STATE_LOCK) {
            sExternalFieldConflict = false;
            sExternalPrefConflict = false;
            sExternalConflictSource = "";
            sLastFieldConflictElapsedMs = 0L;
            sFieldConflictGen = 0L;
        }
        synchronized (SNOOZE_LOCK) {
            sSnoozeGen = 0L;
            sCachedSnooze = new SnoozeSnapshot("", 0L);
        }
        sLastPrefScanElapsedMs = 0L;
        sLastAutoResolvedElapsedMs = 0L;
        sLastSyncedEngineLock = -1;
        sLastConflictState = -1;
        sSkippedByConflict.set(0L);
    }

    static long getFieldConflictGenForTest() {
        synchronized (CONFLICT_STATE_LOCK) {
            return sFieldConflictGen;
        }
    }

    static void setAppContext(Context hostCtx) {
        if (hostCtx != null) {
            sAppContext = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
        }
    }

    static Context getAppContext() {
        return sAppContext;
    }

    static void recordExternalFieldConflict(ConflictCheckResult fieldCheck) {
        if (fieldCheck == null) {
            return;
        }
        synchronized (CONFLICT_STATE_LOCK) {
            sFieldConflictGen++;
            sExternalFieldConflict = fieldCheck.conflict;
            if (fieldCheck.conflict) {
                sLastFieldConflictElapsedMs = safeElapsedRealtimeMs();
                sExternalConflictSource = fieldCheck.sourceLabel;
            } else if (!sExternalPrefConflict) {
                sExternalConflictSource = "";
            }
        }
    }

    static boolean hasAnyExternalConflictFlag() {
        synchronized (CONFLICT_STATE_LOCK) {
            return sExternalFieldConflict || sExternalPrefConflict;
        }
    }

    static boolean isEnabled(Context ctx) {
        return ctx == null || WireGuardManager.getPrefs(ctx).getBoolean(KEY_SPEED_BOOST_ENABLED, true);
    }

    static void setEnabled(Context ctx, boolean enabled) {
        if (ctx != null) {
            WireGuardManager.getPrefs(ctx).edit().putBoolean(KEY_SPEED_BOOST_ENABLED, enabled).apply();
            WireGuardManager.scheduleSyncPushToProvider(ctx);
        }
    }

    static boolean isAppInForeground() {
        return sAppInForeground;
    }

    static boolean isExternalConflictActive(Context ctx) {
        if (WgLspScopeProbe.isMainThread()) {
            refreshHostPrefConflictIfStale(ctx);
            return sExternalFieldConflict || sExternalPrefConflict;
        }
        refreshHostPrefConflict(ctx, false);
        boolean active = sExternalFieldConflict || sExternalPrefConflict;
        syncConflictStateAndHandleTransition(ctx, active, false);
        return active;
    }

    static boolean isExternalConflictActiveIfStale(Context ctx) {
        if (WgLspScopeProbe.isMainThread()) {
            refreshHostPrefConflictIfStale(ctx);
            return sExternalFieldConflict || sExternalPrefConflict;
        }
        long now = safeElapsedRealtimeMs();
        long prev = sLastPrefScanElapsedMs;
        if (prev <= 0L || (now - prev) >= CONFLICT_PREF_TTL_MS) {
            refreshHostPrefConflict(ctx, false);
            updateCachedSingleChannelCloudflare(ctx);
        }
        return sExternalFieldConflict || sExternalPrefConflict;
    }

    static boolean shouldTriggerConflictResolved(int prevState, boolean nowActive) {
        return prevState == 1 && !nowActive;
    }

    private static synchronized void syncConflictStateAndHandleTransition(
            Context ctx,
            boolean active,
            boolean userInitiated
    ) {
        active = hasAnyExternalConflictFlag();
        syncConflictLockToEngine(active);
        if (ctx == null) {
            sLastConflictState = active ? 1 : 0;
            return;
        }
        Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        if (sLastConflictState < 0) {
            boolean persisted = WireGuardManager.getPrefs(appCtx).getBoolean(KEY_LAST_CONFLICT_ACTIVE, false);
            sLastConflictState = persisted ? 1 : 0;
        }
        int nextState = active ? 1 : 0;
        if (sLastConflictState == nextState) {
            return;
        }
        int prevState = sLastConflictState;
        sLastConflictState = nextState;
        WireGuardManager.getPrefs(appCtx).edit().putBoolean(KEY_LAST_CONFLICT_ACTIVE, active).apply();
        if (shouldTriggerConflictResolved(prevState, active)) {
            onExternalConflictResolved(appCtx, "speed_conflict_resolved", userInitiated);
        }
    }

    private static void onExternalConflictResolved(Context appCtx, String reason, boolean userInitiated) {
        dismissReminderDialog();
        resetSkippedConflictCounter();
        clearConflictSnooze(appCtx);
        if (!isEnabled(appCtx)) {
            setEnabled(appCtx, true);
        }
        syncConflictLockToEngine(false);
        long now = safeElapsedRealtimeMs();
        if (!canFireAutoConflictResolved(sLastAutoResolvedElapsedMs, now, userInitiated)) {
            return;
        }
        sLastAutoResolvedElapsedMs = now;
        String pkg = appCtx.getPackageName();
        if ("org.telegram.wgplus.module".equals(pkg)) {
            KeepaliveStatusProvider.invalidateExternalSpeedConflictCache();
            KeepaliveStatusProvider.requestRemoteHygieneLocal(appCtx, reason);
        } else {
            WireGuardManager.SYNC_EXEC.execute(() -> {
                try {
                    Bundle args = new Bundle();
                    args.putString("reason", reason);
                    appCtx.getContentResolver().call(
                            WireGuardManager.STATUS_PROVIDER_URI,
                            KeepaliveStatusProvider.METHOD_REQUEST_REMOTE_HYGIENE,
                            pkg,
                            args
                    );
                } catch (Throwable ignored) {
                }
            });
        }
        ModuleHygieneManager.cleanCachesImmediateForTransitionAsync(
                appCtx,
                WgSpeedConflictScanner.getHostClassLoader(),
                reason
        );
    }

    private static void syncConflictLockToEngine(boolean conflictActive) {
        int next = conflictActive ? 1 : 0;
        if (sLastSyncedEngineLock == next) {
            return;
        }
        try {
            if (NativeBridgeLoader.isLoaded()) {
                Wgbridge.setExternalSpeedConflictLock(conflictActive);
                sLastSyncedEngineLock = next;
            }
        } catch (Throwable ignored) {
        }
    }

    static String getConflictSourceLabel() {
        return sExternalConflictSource;
    }

    static SpeedTierProfile resolveTierProfile(boolean isPremium, boolean caughtFloodWait) {
        return resolveTierProfile(isPremium, caughtFloodWait, false);
    }

    static SpeedTierProfile resolveTierProfile(
            boolean isPremium,
            boolean caughtFloodWait,
            boolean singleChannelCloudflare
    ) {
        if (singleChannelCloudflare) {
            return new SpeedTierProfile(
                    isPremium,
                    isPremium ? 512 * 1024 : 256 * 1024,
                    512 * 1024,
                    512 * 1024,
                    256 * 1024,
                    6,
                    12,
                    6,
                    2,
                    12 * 1024 * 1024,
                    false,
                    512 * 1024,
                    6,
                    2
            );
        }
        if (isPremium) {
            return new SpeedTierProfile(
                    true,
                    512 * 1024,
                    512 * 1024,
                    512 * 1024,
                    512 * 1024,
                    12,
                    24,
                    12,
                    4,
                    16 * 1024 * 1024,
                    false,
                    512 * 1024,
                    12,
                    4
            );
        }
        if (caughtFloodWait) {
            return new SpeedTierProfile(
                    false,
                    128 * 1024,
                    512 * 1024,
                    2 * 1024 * 1024,
                    256 * 1024,
                    8,
                    12,
                    8,
                    2,
                    12 * 1024 * 1024,
                    false,
                    512 * 1024,
                    8,
                    2
            );
        }
        return new SpeedTierProfile(
                false,
                256 * 1024,
                512 * 1024,
                512 * 1024,
                256 * 1024,
                8,
                16,
                8,
                4,
                12 * 1024 * 1024,
                false,
                512 * 1024,
                8,
                4
        );
    }

    /**
     * Pure deterministic evaluator for runtime FileLoadOperation field state before WireGuard Plus stamps its own boost.
     * Guarantees zero false positives across stock Free, stock getfileExperimentalParams, and stock Premium states.
     */
    static ConflictCheckResult evaluateExternalFieldConflict(
            int chunkSmall,
            int chunkBig,
            int maxReqs,
            int maxReqsBig,
            int downloadConns,
            boolean useByteBudget,
            boolean isPremium,
            boolean stockMethodEntered
    ) {
        if (!stockMethodEntered) {
            return new ConflictCheckResult(true, "External Xposed speed hook");
        }
        if (chunkBig > STOCK_MAX_CHUNK_BIG || chunkSmall > STOCK_CHUNK_SMALL) {
            return new ConflictCheckResult(true, "External chunk boost");
        }
        if (maxReqs > STOCK_MAX_REQS || maxReqsBig > STOCK_MAX_REQS) {
            return new ConflictCheckResult(true, "External request boost");
        }
        if (!isPremium && !useByteBudget && (chunkBig > STOCK_CHUNK_BIG || maxReqs > 4 || maxReqsBig > 4)) {
            return new ConflictCheckResult(true, "External speed hook");
        }
        if (downloadConns > STOCK_CONN_MAX || (!isPremium && useByteBudget && downloadConns > 2)) {
            return new ConflictCheckResult(true, "External connection boost");
        }
        return new ConflictCheckResult(false, "");
    }

    /**
     * 9-arg overload tolerating stock Telegram Premium download limits when a local-premium
     * mod toggle (e.g. TeleVip Premium) is active, while still catching real external boosters.
     */
    static ConflictCheckResult evaluateExternalFieldConflict(
            int chunkSmall,
            int chunkBig,
            int maxReqs,
            int maxReqsBig,
            int downloadConns,
            boolean useByteBudget,
            boolean isPremium,
            boolean localPremiumActive,
            boolean stockMethodEntered
    ) {
        boolean effectivePremium = isPremium || localPremiumActive;
        if (!stockMethodEntered) {
            return new ConflictCheckResult(true, "External Xposed speed hook");
        }
        if (chunkBig > STOCK_MAX_CHUNK_BIG || chunkSmall > STOCK_CHUNK_SMALL) {
            return new ConflictCheckResult(true, "External chunk boost");
        }
        if (maxReqs > STOCK_MAX_REQS || maxReqsBig > STOCK_MAX_REQS) {
            return new ConflictCheckResult(true, "External request boost");
        }
        if (!effectivePremium && !useByteBudget && (maxReqs > 4 || maxReqsBig > 4)) {
            return new ConflictCheckResult(true, "External speed hook");
        }
        if (downloadConns > STOCK_CONN_MAX || (!effectivePremium && useByteBudget && downloadConns > 2)) {
            return new ConflictCheckResult(true, "External connection boost");
        }
        return new ConflictCheckResult(false, "");
    }

    /**
     * Scans host preferences, dynamic shared_prefs XMLs, and Xposed hook tables strictly for
     * explicitly enabled speed-boosting toggles (e.g. TeleVip DownloadSpeed=true or active TeleSpeed hooks).
     */
    static ConflictCheckResult evaluateHostPreferences(Context ctx) {
        if (ctx == null) {
            return new ConflictCheckResult(false, "");
        }
        WgSpeedConflictScanner.ScanReport report = WgSpeedConflictScanner.scan(ctx);
        return new ConflictCheckResult(report.conflict, report.sourceLabel);
    }

    static void refreshHostPrefConflictIfStale(Context ctx) {
        long now = safeElapsedRealtimeMs();
        long prev = sLastPrefScanElapsedMs;
        if (prev > 0L && (now - prev) < CONFLICT_PREF_TTL_MS) {
            return;
        }
        sLastPrefScanElapsedMs = now;
        final Context appCtx = ctx != null ? ctx : sAppContext;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            refreshHostPrefConflict(appCtx);
            updateCachedSingleChannelCloudflare(appCtx);
        });
    }

    static boolean isSingleChannelCloudflareFast() {
        return sCachedSingleChannelCloudflare;
    }

    private static void updateCachedSingleChannelCloudflare(Context ctx) {
        boolean singleCf = false;
        try {
            if (!WireGuardManager.isTunnelRunning(ctx, XposedInit.getModulePath())) {
                sCachedSingleChannelCloudflare = false;
                return;
            }
            if (NativeBridgeLoader.isLoaded() && Wgbridge.isRunning()) {
                String json = Wgbridge.getDetailedStatsJSON();
                if (json != null && json.startsWith("{")) {
                    JSONObject o = new JSONObject(json);
                    String activeTr = o.optString("activeTransport", "").toLowerCase();
                    int activeCh = o.optInt("activeChannels", 0);
                    if ((activeTr.contains("masque") || activeTr.contains("warp"))
                            && activeCh == 1) {
                        singleCf = true;
                    }
                }
            } else {
                int p = WireGuardManager.getActivePort(ctx, XposedInit.getModulePath());
                if (p > 0) {
                    String bundle = WireGuardManager.fetchRemoteEngineDiagnosticsBundle(ctx, XposedInit.getModulePath(), p);
                    if (bundle != null && bundle.startsWith("{")) {
                        JSONObject root = new JSONObject(bundle);
                        JSONObject d = root.optJSONObject("detailed");
                        if (d != null) {
                            String activeTr = d.optString("activeTransport", "").toLowerCase();
                            int activeCh = d.optInt("activeChannels", 0);
                            if ((activeTr.contains("masque") || activeTr.contains("warp")) && activeCh == 1) {
                                singleCf = true;
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        sCachedSingleChannelCloudflare = singleCf;
    }

    static void refreshHostPrefConflict(Context ctx) {
        refreshHostPrefConflict(ctx, false);
    }

    static void refreshHostPrefConflict(Context ctx, boolean forceClearFieldLatch) {
        if (WgLspScopeProbe.isMainThread()) {
            final Context appCtx = ctx != null ? ctx : sAppContext;
            WireGuardManager.getGuardianExecutor().execute(() -> refreshHostPrefConflict(appCtx, forceClearFieldLatch));
            return;
        }
        long now = safeElapsedRealtimeMs();
        sLastPrefScanElapsedMs = now;
        final boolean wasPrefConflict;
        final long genBefore;
        synchronized (CONFLICT_STATE_LOCK) {
            wasPrefConflict = sExternalPrefConflict;
            genBefore = sFieldConflictGen;
        }
        ConflictCheckResult res = evaluateHostPreferences(ctx);
        final boolean effectiveActive;
        synchronized (CONFLICT_STATE_LOCK) {
            sExternalPrefConflict = res.conflict;
            // Only clear sExternalFieldConflict if no newer field-conflict observation raced with evaluateHostPreferences().
            if (!res.conflict && sFieldConflictGen == genBefore && (forceClearFieldLatch || wasPrefConflict
                    || (sExternalFieldConflict && (now - sLastFieldConflictElapsedMs) >= FIELD_CONFLICT_CLEAR_MS))) {
                sExternalFieldConflict = false;
            }
            if (res.conflict) {
                sExternalConflictSource = res.sourceLabel;
            } else if (!sExternalFieldConflict) {
                sExternalConflictSource = "";
            }
            effectiveActive = sExternalFieldConflict || sExternalPrefConflict;
        }
        syncConflictStateAndHandleTransition(ctx, effectiveActive, false);
    }

    static void refreshConflictForDialogAsync(
            final Context ctx,
            final Handler mainHandler,
            final AlertDialog dialog,
            final Runnable onChangedMain
    ) {
        if (ctx == null || mainHandler == null || onChangedMain == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        final boolean beforeActive = sExternalFieldConflict || sExternalPrefConflict;
        final String beforeSig = WgSpeedConflictScanner.getLastScanReport().signature;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            refreshHostPrefConflict(appCtx, false);
            boolean afterActive = sExternalFieldConflict || sExternalPrefConflict;
            String afterSig = WgSpeedConflictScanner.getLastScanReport().signature;
            if (beforeActive != afterActive || !beforeSig.equals(afterSig)) {
                mainHandler.post(() -> {
                    if (dialog != null && !dialog.isShowing()) {
                        return;
                    }
                    onChangedMain.run();
                });
            }
        });
    }

    static void onActivityResumed(Activity activity) {
        if (activity == null) {
            return;
        }
        sAppInForeground = true;
        sCurrentActivity = new WeakReference<>(activity);
        setAppContext(activity);
        WireGuardManager.getGuardianExecutor().execute(() -> {
            WgSpeedConflictScanner.invalidateCaches();
            refreshHostPrefConflict(sAppContext, true);
            if (sExternalFieldConflict || sExternalPrefConflict) {
                scheduleReminderIfDue();
            } else {
                dismissReminderDialog();
            }
        });
    }

    static void onActivityPaused() {
        sAppInForeground = false;
        if (sMainHandler != null) {
            sMainHandler.removeCallbacks(sRecurringReminderTask);
        }
    }

    private static void scheduleNextForegroundCheckLocked() {
        if (sMainHandler == null || !sAppInForeground) {
            return;
        }
        sMainHandler.removeCallbacks(sRecurringReminderTask);
        sMainHandler.postDelayed(sRecurringReminderTask, REMINDER_INTERVAL_MS);
    }

    static boolean isConflictModalActive() {
        AlertDialog existing = sActiveReminderDialog.get();
        return existing != null && existing.isShowing();
    }

    static void scheduleReminderIfDue() {
        boolean conflictActive = sExternalFieldConflict || sExternalPrefConflict;
        if (!canShowSpeedConflictModal(
                sAppInForeground,
                conflictActive,
                UpdateGate.isUpdateBlocked(),
                WgSyncAndCreds.isProviderApprovalRequired(),
                WireGuardDialog.isDialogShowing(),
                isCurrentConflictSnoozed(sAppContext)
        )) {
            return;
        }
        long now = safeElapsedRealtimeMs();
        if (sLastReminderShownMs != 0L && (now - sLastReminderShownMs) < REMINDER_INTERVAL_MS) {
            scheduleNextForegroundCheckLocked();
            return;
        }
        AlertDialog existing = sActiveReminderDialog.get();
        if (existing != null && existing.isShowing()) {
            return;
        }
        final Activity act = sCurrentActivity.get();
        if (act == null || act.isFinishing() || (Build.VERSION.SDK_INT >= 17 && act.isDestroyed())) {
            return;
        }
        final WgSpeedConflictScanner.ScanReport preScanned = WgLspScopeProbe.isMainThread()
                ? WgSpeedConflictScanner.getLastScanReport()
                : WgSpeedConflictScanner.scan(sAppContext != null ? sAppContext : act);
        if (sMainHandler != null) {
            sMainHandler.post(() -> showConflictReminderModal(act, preScanned));
        }
    }

    static void dismissReminderDialogIfShowing() {
        dismissReminderDialog();
    }

    private static void dismissReminderDialog() {
        if (sMainHandler == null) {
            return;
        }
        sMainHandler.removeCallbacks(sRecurringReminderTask);
        Runnable dismiss = () -> {
            AlertDialog d = sActiveReminderDialog.get();
            if (d != null && d.isShowing()) {
                try {
                    d.dismiss();
                } catch (Throwable ignored) {
                }
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            dismiss.run();
        } else {
            sMainHandler.post(dismiss);
        }
    }

    private static void recheckConflictAsync(Context ctx, boolean isAr, Runnable onDismissOrDoneMain) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            WgSpeedConflictScanner.invalidateCaches();
            if ("org.telegram.wgplus.module".equals(appCtx.getPackageName())) {
                KeepaliveStatusProvider.invalidateExternalSpeedConflictCache();
            }
            final long genBefore;
            synchronized (CONFLICT_STATE_LOCK) {
                sExternalFieldConflict = false;
                genBefore = sFieldConflictGen;
            }
            resetSkippedConflictCounter();
            WgSpeedConflictScanner.ScanReport fresh = WgSpeedConflictScanner.scan(appCtx);
            final boolean effectiveActive;
            synchronized (CONFLICT_STATE_LOCK) {
                sExternalPrefConflict = fresh.conflict;
                if (fresh.conflict) {
                    sExternalConflictSource = fresh.sourceLabel;
                } else if (!sExternalFieldConflict || sFieldConflictGen == genBefore) {
                    sExternalFieldConflict = false;
                    sExternalConflictSource = "";
                }
                effectiveActive = sExternalFieldConflict || sExternalPrefConflict;
            }
            sLastPrefScanElapsedMs = safeElapsedRealtimeMs();
            syncConflictStateAndHandleTransition(appCtx, effectiveActive, true);
            if (sMainHandler != null) {
                sMainHandler.post(() -> {
                    Toast.makeText(
                            appCtx,
                            effectiveActive
                                    ? (isAr ? "لا يزال خيار التسريع الخارجي مفعل\u064B\u0627." : "External speed option is still active.")
                                    : (isAr ? "تم التحقق: لا يوجد تعارض في التسريع." : "Verified: no speed conflict detected."),
                            Toast.LENGTH_SHORT
                    ).show();
                    if (onDismissOrDoneMain != null) {
                        onDismissOrDoneMain.run();
                    }
                });
            }
        });
    }

    private static void showConflictReminderModal(Activity act, WgSpeedConflictScanner.ScanReport preScanned) {
        if (act == null || act.isFinishing() || (Build.VERSION.SDK_INT >= 17 && act.isDestroyed())) {
            return;
        }
        if (!canShowSpeedConflictModal(
                sAppInForeground,
                sExternalFieldConflict || sExternalPrefConflict,
                UpdateGate.isUpdateBlocked(),
                WgSyncAndCreds.isProviderApprovalRequired(),
                WireGuardDialog.isDialogShowing(),
                isCurrentConflictSnoozed(sAppContext)
        )) {
            return;
        }
        AlertDialog existing = sActiveReminderDialog.get();
        if (existing != null && existing.isShowing()) {
            return;
        }
        final boolean isAr = WireGuardManager.isArabic(act);
        final WgTheme theme = WgTheme.of(WireGuardManager.isDarkTheme(act));
        final WgSpeedConflictScanner.ScanReport scan = preScanned != null
                ? preScanned
                : WgSpeedConflictScanner.getLastScanReport();

        LinearLayout box = new LinearLayout(act);
        box.setOrientation(LinearLayout.VERTICAL);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
            box.setLayoutDirection(isAr ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        }
        box.setBackground(WgTheme.cardBackground(act, theme.stoppedBg, theme.stoppedBorder, 14f));
        int p = WgTheme.dp(act, 18);
        box.setPadding(p, p, p, p);

        TextView title = new TextView(act);
        WgDialogWidgets.applyProseTextStyle(title, isAr, theme.stoppedText, 15.5f, true);
        title.setText(conflictBannerTitle(isAr));
        box.addView(title);

        TextView body = new TextView(act);
        WgDialogWidgets.applyProseTextStyle(body, isAr, theme.textSecondary, 13f, false);
        String modalSrc = (scan.sourceLabel != null && !scan.sourceLabel.isEmpty())
                ? scan.sourceLabel
                : getConflictSourceLabel();
        body.setText(conflictBannerBody(isAr, modalSrc));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        blp.topMargin = WgTheme.dp(act, 8);
        box.addView(body, blp);

        final AlertDialog modal = new AlertDialog.Builder(act)
                .setView(box)
                .setCancelable(false)
                .create();
        modal.setCanceledOnTouchOutside(false);

        Button primaryBtn = WgDialogWidgets.createPrimaryAccentButton(
                act,
                conflictModalPrimaryBtn(isAr, scan.canDisableInApp),
                theme
        );
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        pLp.topMargin = WgTheme.dp(act, 14);
        primaryBtn.setOnClickListener(v -> {
            if (scan.canDisableInApp) {
                primaryBtn.setEnabled(false);
                final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
                WireGuardManager.getGuardianExecutor().execute(() -> {
                    boolean disabled = WgSpeedConflictScanner.disableConflictOptionInApp(appCtx, scan);
                    if (disabled) {
                        synchronized (CONFLICT_STATE_LOCK) {
                            sFieldConflictGen++;
                            sExternalFieldConflict = false;
                            sExternalPrefConflict = false;
                            sExternalConflictSource = "";
                        }
                        syncConflictStateAndHandleTransition(appCtx, false, true);
                    }
                    if (sMainHandler != null) {
                        sMainHandler.post(() -> {
                            boolean actDead = act.isFinishing() || (Build.VERSION.SDK_INT >= 17 && act.isDestroyed());
                            primaryBtn.setEnabled(true);
                            if (disabled) {
                                if (!actDead) {
                                    try {
                                        modal.dismiss();
                                    } catch (Throwable ignored) {
                                    }
                                }
                                Toast.makeText(
                                        appCtx,
                                        isAr ? "تم إيقاف خيار التسريع الخارجي واستعادة الوضع الافتراضي." : "External speed option turned off; built-in boost restored.",
                                        Toast.LENGTH_SHORT
                                ).show();
                            } else {
                                Toast.makeText(
                                        appCtx,
                                        isAr ? "تعذر إيقاف خيار التسريع الخارجي تلقائي\u064B\u0627." : "Could not turn off the external speed option automatically.",
                                        Toast.LENGTH_SHORT
                                ).show();
                            }
                        });
                    }
                });
            } else {
                sLastReminderShownMs = safeElapsedRealtimeMs();
                try {
                    modal.dismiss();
                } catch (Throwable ignored) {
                }
                WgSpeedConflictScanner.openExternalModuleOrAppSettings(act, scan);
            }
        });
        box.addView(primaryBtn, pLp);

        Button recheckBtn = WgDialogWidgets.createSecondaryButton(act, conflictModalRecheckBtn(isAr), theme);
        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        rLp.topMargin = WgTheme.dp(act, 8);
        recheckBtn.setOnClickListener(v -> {
            recheckBtn.setEnabled(false);
            recheckConflictAsync(act, isAr, () -> {
                boolean actDead = act.isFinishing() || (Build.VERSION.SDK_INT >= 17 && act.isDestroyed());
                recheckBtn.setEnabled(true);
                if (!actDead && !hasAnyExternalConflictFlag()) {
                    try {
                        modal.dismiss();
                    } catch (Throwable ignored) {
                    }
                }
            });
        });
        box.addView(recheckBtn, rLp);

        Button laterBtn = WgDialogWidgets.createSecondaryButton(act, conflictModalLaterBtn(isAr), theme);
        LinearLayout.LayoutParams lLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        lLp.topMargin = WgTheme.dp(act, 8);
        laterBtn.setOnClickListener(v -> {
            sLastReminderShownMs = safeElapsedRealtimeMs();
            final String sigToSnooze = scan.signature;
            final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
            final long nowWall = System.currentTimeMillis();
            final long genAtClick;
            synchronized (SNOOZE_LOCK) {
                genAtClick = sSnoozeGen;
            }
            WireGuardManager.getGuardianExecutor().execute(() -> {
                synchronized (SNOOZE_LOCK) {
                    if (sSnoozeGen != genAtClick) {
                        return;
                    }
                    snoozeConflictSignature(appCtx, sigToSnooze, nowWall);
                }
            });
            try {
                modal.dismiss();
            } catch (Throwable ignored) {
            }
        });
        box.addView(laterBtn, lLp);

        modal.setOnDismissListener(d -> {
            if (sAppInForeground && (sExternalFieldConflict || sExternalPrefConflict)) {
                scheduleNextForegroundCheckLocked();
            }
        });

        Window w = modal.getWindow();
        if (w != null) {
            w.setBackgroundDrawableResource(android.R.color.transparent);
        }
        try {
            modal.show();
            sLastReminderShownMs = safeElapsedRealtimeMs();
            sActiveReminderDialog = new WeakReference<>(modal);
        } catch (Throwable ignored) {
        }
    }

    static LinearLayout createConflictBannerIfNeeded(Context ctx, boolean isAr, WgTheme theme) {
        return createConflictBannerIfNeeded(ctx, isAr, theme, null);
    }

    static LinearLayout createConflictBannerIfNeeded(
            Context ctx,
            boolean isAr,
            WgTheme theme,
            final Runnable onConflictChangedMain
    ) {
        if (!(sExternalFieldConflict || sExternalPrefConflict)) {
            return null;
        }
        final WgSpeedConflictScanner.ScanReport scan = WgSpeedConflictScanner.getLastScanReport();
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
            card.setLayoutDirection(isAr ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        }
        card.setBackground(WgTheme.cardBackground(ctx, theme.stoppedBg, theme.stoppedBorder, 10f));
        int p = WgTheme.dp(ctx, 12);
        card.setPadding(p, p, p, p);

        TextView title = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(title, isAr, theme.stoppedText, 13.5f, true);
        title.setText(conflictBannerTitle(isAr));
        card.addView(title);

        TextView body = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(body, isAr, theme.textSecondary, 12.2f, false);
        String bannerSrc = (scan.sourceLabel != null && !scan.sourceLabel.isEmpty())
                ? scan.sourceLabel
                : getConflictSourceLabel();
        body.setText(conflictBannerBody(isAr, bannerSrc));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        blp.topMargin = WgTheme.dp(ctx, 5);
        card.addView(body, blp);

        Button fixBtn = WgDialogWidgets.createPrimaryAccentButton(
                ctx,
                conflictModalPrimaryBtn(isAr, scan.canDisableInApp),
                theme
        );
        LinearLayout.LayoutParams fLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        fLp.topMargin = WgTheme.dp(ctx, 8);
        fixBtn.setOnClickListener(v -> {
            if (scan.canDisableInApp) {
                fixBtn.setEnabled(false);
                final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
                WireGuardManager.getGuardianExecutor().execute(() -> {
                    boolean disabled = WgSpeedConflictScanner.disableConflictOptionInApp(appCtx, scan);
                    if (disabled) {
                        synchronized (CONFLICT_STATE_LOCK) {
                            sFieldConflictGen++;
                            sExternalFieldConflict = false;
                            sExternalPrefConflict = false;
                            sExternalConflictSource = "";
                        }
                        syncConflictStateAndHandleTransition(appCtx, false, true);
                    }
                    if (sMainHandler != null) {
                        sMainHandler.post(() -> {
                            fixBtn.setEnabled(true);
                            if (disabled) {
                                card.setVisibility(View.GONE);
                                Toast.makeText(
                                        appCtx,
                                        isAr ? "تم إيقاف خيار التسريع الخارجي واستعادة الوضع الافتراضي." : "External speed option turned off; built-in boost restored.",
                                        Toast.LENGTH_SHORT
                                ).show();
                                if (onConflictChangedMain != null) {
                                    onConflictChangedMain.run();
                                }
                            } else {
                                Toast.makeText(
                                        appCtx,
                                        isAr ? "تعذر إيقاف خيار التسريع الخارجي تلقائي\u064B\u0627." : "Could not turn off the external speed option automatically.",
                                        Toast.LENGTH_SHORT
                                ).show();
                            }
                        });
                    }
                });
            } else {
                WgSpeedConflictScanner.openExternalModuleOrAppSettings(ctx, scan);
            }
        });
        card.addView(fixBtn, fLp);

        Button recheckBtn = WgDialogWidgets.createSecondaryButton(ctx, conflictModalRecheckBtn(isAr), theme);
        LinearLayout.LayoutParams rcLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        rcLp.topMargin = WgTheme.dp(ctx, 6);
        recheckBtn.setOnClickListener(v -> {
            recheckBtn.setEnabled(false);
            recheckConflictAsync(ctx, isAr, () -> {
                recheckBtn.setEnabled(true);
                if (!sExternalFieldConflict && !sExternalPrefConflict) {
                    card.setVisibility(View.GONE);
                    if (onConflictChangedMain != null) {
                        onConflictChangedMain.run();
                    }
                }
            });
        });
        card.addView(recheckBtn, rcLp);
        return card;
    }

    interface DraftControlBridge {
        WireGuardManager.TunnelConfig captureFreshDraft();
        void applyDraftChange(WireGuardManager.TunnelConfig updated, boolean reconnectIfRunning);
        void applyDraftOptionInPlace(WireGuardManager.TunnelConfig updated, boolean reconnectIfRunning, Runnable onReconnectedMain);
    }

    private static void applyChipStyle(Context ctx, Button chip, WgTheme theme, boolean selected, boolean enabled) {
        chip.setEnabled(enabled);
        chip.setAlpha(enabled ? 1.0f : 0.55f);
        chip.setTextColor(selected ? theme.onAccent : theme.textPrimary);
        chip.setBackground(WgTheme.interactiveBackground(
                ctx,
                selected ? theme.accentPrimary : theme.surfaceSecondaryBtn,
                selected ? theme.accentPressed : theme.surfaceSecondaryBtnPressed,
                selected ? theme.accentPrimary : theme.borderSubtle,
                theme.accentPrimary,
                8f
        ));
    }

    static void appendSpeedAndCloudflareControls(
            final Context ctx,
            final LinearLayout container,
            final WireGuardManager.TunnelConfig initialDraft,
            final boolean isAr,
            final WgTheme theme,
            final DraftControlBridge bridge
    ) {
        if (ctx == null || container == null || initialDraft == null) {
            return;
        }
        container.addView(WgDialogWidgets.createDivider(ctx, theme));

        final boolean conflict = isExternalConflictActive(ctx);
        final boolean boostEnabled = isEnabled(ctx);

        TextView speedTitle = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(speedTitle, isAr, theme.textPrimary, 13.5f, true);
        speedTitle.setText(speedBoostRowTitle(isAr));
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        stLp.topMargin = WgTheme.dp(ctx, 8);
        container.addView(speedTitle, stLp);

        LinearLayout boostChipsRow = new LinearLayout(ctx);
        boostChipsRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams bRowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        bRowLp.topMargin = WgTheme.dp(ctx, 6);

        final Button boostOnChip = WgDialogWidgets.createChipButton(
                ctx, isAr ? "مفعل" : "Enabled", theme, boostEnabled && !conflict
        );
        boostOnChip.setContentDescription("wgplus_chip_boost_on");
        final Button boostOffChip = WgDialogWidgets.createChipButton(
                ctx, isAr ? "متوقف" : "Off", theme, !boostEnabled && !conflict
        );
        boostOffChip.setContentDescription("wgplus_chip_boost_off");
        LinearLayout.LayoutParams halfLp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        WgDialogWidgets.setMarginEndCompat(halfLp1, WgTheme.dp(ctx, 6), isAr);
        boostChipsRow.addView(boostOnChip, halfLp1);
        boostChipsRow.addView(boostOffChip, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(boostChipsRow, bRowLp);

        final TextView speedHint = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(speedHint, isAr, conflict ? theme.stoppedText : theme.textSecondary, 11.8f, false);
        speedHint.setText(speedBoostRowHint(ctx, isAr));
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        hintLp.topMargin = WgTheme.dp(ctx, 4);
        hintLp.bottomMargin = WgTheme.dp(ctx, 8);
        container.addView(speedHint, hintLp);

        applyChipStyle(ctx, boostOnChip, theme, boostEnabled && !conflict, !conflict);
        applyChipStyle(ctx, boostOffChip, theme, !boostEnabled && !conflict, !conflict);

        boostOnChip.setOnClickListener(v -> {
            setEnabled(ctx, true);
            applyChipStyle(ctx, boostOnChip, theme, true, true);
            applyChipStyle(ctx, boostOffChip, theme, false, true);
            speedHint.setText(speedBoostRowHint(ctx, isAr));
            if (bridge != null) {
                bridge.applyDraftOptionInPlace(bridge.captureFreshDraft(), false, null);
            }
        });
        boostOffChip.setOnClickListener(v -> {
            setEnabled(ctx, false);
            applyChipStyle(ctx, boostOnChip, theme, false, true);
            applyChipStyle(ctx, boostOffChip, theme, true, true);
            speedHint.setText(speedBoostRowHint(ctx, isAr));
            if (bridge != null) {
                bridge.applyDraftOptionInPlace(bridge.captureFreshDraft(), false, null);
            }
        });

        container.addView(WgDialogWidgets.createDivider(ctx, theme));

        if (!initialDraft.isCloudflareProfile()) {
            TextView stdNote = new TextView(ctx);
            WgDialogWidgets.applyProseTextStyle(stdNote, isAr, theme.textSecondary, 11.8f, false);
            stdNote.setText(cloudflareProfileOnlyHint(isAr));
            LinearLayout.LayoutParams nLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            nLp.topMargin = WgTheme.dp(ctx, 8);
            nLp.bottomMargin = WgTheme.dp(ctx, 4);
            container.addView(stdNote, nLp);
            return;
        }

        // Cloudflare Transport Protocol Selector (3 segmented chips + live status caption)
        TextView transTitle = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(transTitle, isAr, theme.textPrimary, 13.5f, true);
        transTitle.setText(transportLabel(isAr));
        LinearLayout.LayoutParams tTLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        tTLp.topMargin = WgTheme.dp(ctx, 8);
        container.addView(transTitle, tTLp);

        final String[] curTransRef = new String[]{
                initialDraft.transportMode == null || initialDraft.transportMode.trim().isEmpty()
                        ? "auto" : initialDraft.transportMode.trim().toLowerCase()
        };
        LinearLayout transRow = new LinearLayout(ctx);
        transRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams tRowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        tRowLp.topMargin = WgTheme.dp(ctx, 6);

        final Button chipAuto = WgDialogWidgets.createChipButton(ctx, transportChipLabel("auto", isAr), theme, "auto".equals(curTransRef[0]));
        chipAuto.setContentDescription("wgplus_chip_transport_auto");
        final Button chipMasque = WgDialogWidgets.createChipButton(ctx, transportChipLabel("masque", isAr), theme, "masque".equals(curTransRef[0]));
        chipMasque.setContentDescription("wgplus_chip_transport_masque");
        final Button chipWarp = WgDialogWidgets.createChipButton(ctx, transportChipLabel("warp", isAr), theme, "warp".equals(curTransRef[0]));
        chipWarp.setContentDescription("wgplus_chip_transport_warp");

        LinearLayout.LayoutParams c3a = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        WgDialogWidgets.setMarginEndCompat(c3a, WgTheme.dp(ctx, 5), isAr);
        LinearLayout.LayoutParams c3b = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        WgDialogWidgets.setMarginEndCompat(c3b, WgTheme.dp(ctx, 5), isAr);
        transRow.addView(chipAuto, c3a);
        transRow.addView(chipMasque, c3b);
        transRow.addView(chipWarp, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(transRow, tRowLp);

        final TextView transCaption = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(transCaption, isAr, theme.textSecondary, 11.8f, false);
        transCaption.setText(formatTransportCaption(curTransRef[0], "", 0, isAr, false));
        LinearLayout.LayoutParams tCapLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        tCapLp.topMargin = WgTheme.dp(ctx, 5);
        container.addView(transCaption, tCapLp);

        final Runnable[] refreshCaptionsRef = new Runnable[1];
        final View.OnClickListener selectTransport = v -> {
            if (WgTunnelStateMachine.isBusy()) {
                return;
            }
            String chosen = v == chipMasque ? "masque" : (v == chipWarp ? "warp" : "auto");
            curTransRef[0] = chosen;
            applyChipStyle(ctx, chipAuto, theme, "auto".equals(chosen), true);
            applyChipStyle(ctx, chipMasque, theme, "masque".equals(chosen), true);
            applyChipStyle(ctx, chipWarp, theme, "warp".equals(chosen), true);
            transCaption.setText(formatTransportCaption(chosen, "", 0, isAr, true));
            if (bridge != null) {
                WireGuardManager.TunnelConfig fresh = bridge.captureFreshDraft();
                if (fresh != null) {
                    fresh.transportMode = chosen;
                    bridge.applyDraftOptionInPlace(fresh, true, () -> {
                        if (refreshCaptionsRef[0] != null) {
                            refreshCaptionsRef[0].run();
                        }
                    });
                }
            }
        };
        chipAuto.setOnClickListener(selectTransport);
        chipMasque.setOnClickListener(selectTransport);
        chipWarp.setOnClickListener(selectTransport);

        // Multi-Channel Striping Selector (2 segmented chips + live channels caption)
        TextView stripeTitle = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(stripeTitle, isAr, theme.textPrimary, 13.5f, true);
        stripeTitle.setText(stripingLabel(isAr));
        LinearLayout.LayoutParams sTLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        sTLp.topMargin = WgTheme.dp(ctx, 10);
        container.addView(stripeTitle, sTLp);

        final String[] curStripeRef = new String[]{
                initialDraft.stripingMode == null || initialDraft.stripingMode.trim().isEmpty()
                        ? "auto" : initialDraft.stripingMode.trim().toLowerCase()
        };
        LinearLayout stripeRow = new LinearLayout(ctx);
        stripeRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams sRowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        sRowLp.topMargin = WgTheme.dp(ctx, 6);

        boolean effAuto = !conflict && !"single".equals(curStripeRef[0]);
        final Button chipStripeAuto = WgDialogWidgets.createChipButton(
                ctx, stripingChipLabel("auto", isAr, conflict), theme, effAuto
        );
        chipStripeAuto.setContentDescription("wgplus_chip_striping_auto");
        final Button chipStripeSingle = WgDialogWidgets.createChipButton(
                ctx, stripingChipLabel("single", isAr, conflict), theme, !effAuto
        );
        chipStripeSingle.setContentDescription("wgplus_chip_striping_single");

        LinearLayout.LayoutParams sHalf1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        WgDialogWidgets.setMarginEndCompat(sHalf1, WgTheme.dp(ctx, 6), isAr);
        stripeRow.addView(chipStripeAuto, sHalf1);
        stripeRow.addView(chipStripeSingle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(stripeRow, sRowLp);

        final TextView stripeCaption = new TextView(ctx);
        WgDialogWidgets.applyProseTextStyle(stripeCaption, isAr, conflict ? theme.stoppedText : theme.textSecondary, 11.8f, false);
        stripeCaption.setText(formatStripingCaption(curStripeRef[0], 0, 0, conflict, getConflictSourceLabel(), isAr, false));
        LinearLayout.LayoutParams sCapLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        sCapLp.topMargin = WgTheme.dp(ctx, 5);
        container.addView(stripeCaption, sCapLp);

        applyChipStyle(ctx, chipStripeAuto, theme, effAuto, !conflict);
        applyChipStyle(ctx, chipStripeSingle, theme, !effAuto, !conflict);

        final View.OnClickListener selectStriping = v -> {
            if (WgTunnelStateMachine.isBusy() || isExternalConflictActive(ctx)) {
                return;
            }
            String chosen = (v == chipStripeSingle) ? "single" : "auto";
            curStripeRef[0] = chosen;
            applyChipStyle(ctx, chipStripeAuto, theme, "auto".equals(chosen), true);
            applyChipStyle(ctx, chipStripeSingle, theme, "single".equals(chosen), true);
            stripeCaption.setText(formatStripingCaption(chosen, 0, 0, false, "", isAr, true));
            if (bridge != null) {
                WireGuardManager.TunnelConfig fresh = bridge.captureFreshDraft();
                if (fresh != null) {
                    fresh.stripingMode = chosen;
                    bridge.applyDraftOptionInPlace(fresh, true, () -> {
                        if (refreshCaptionsRef[0] != null) {
                            refreshCaptionsRef[0].run();
                        }
                    });
                }
            }
        };
        chipStripeAuto.setOnClickListener(selectStriping);
        chipStripeSingle.setOnClickListener(selectStriping);

        // Fetch live Go engine transport/MTU/channels off Main Looper to populate exact active state
        final Runnable refreshLiveCaptions = () -> WireGuardManager.getGuardianExecutor().execute(() -> {
            String activeTr = "";
            int activeMtu = 0;
            int activeCh = 0;
            int targetCh = 0;
            boolean conflictLatest = isExternalConflictActive(ctx);
            boolean runningNow = WireGuardManager.isTunnelRunning(ctx, XposedInit.getModulePath());
            if (runningNow) {
                try {
                    String json = "";
                    if (NativeBridgeLoader.isLoaded() && Wgbridge.isRunning()) {
                        json = Wgbridge.getDetailedStatsJSON();
                    } else {
                        int port = WireGuardManager.getActivePort(ctx, XposedInit.getModulePath());
                        if (port > 0) {
                            String bundle = WireGuardManager.fetchRemoteEngineDiagnosticsBundle(ctx, XposedInit.getModulePath(), port);
                            if (bundle != null && bundle.startsWith("{")) {
                                JSONObject det = new JSONObject(bundle).optJSONObject("detailed");
                                if (det != null) {
                                    json = det.toString();
                                }
                            }
                        }
                    }
                    if (json != null && json.startsWith("{")) {
                        JSONObject o = new JSONObject(json);
                        if (o.optBoolean("running", false)) {
                            activeTr = o.optString("activeTransport", "");
                            activeMtu = o.optInt("activeMtu", 0);
                            activeCh = o.optInt("activeChannels", 0);
                            targetCh = o.optInt("targetChannels", 0);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            final String fTr = activeTr;
            final int fMtu = activeMtu;
            final int fCh = activeCh;
            final int fTarget = targetCh;
            final boolean fConflict = conflictLatest;
            if (sMainHandler != null) {
                sMainHandler.post(() -> {
                    if (Build.VERSION.SDK_INT >= 19 && !transCaption.isAttachedToWindow()) {
                        return;
                    }
                    transCaption.setText(formatTransportCaption(curTransRef[0], fTr, fMtu, isAr, false));
                    stripeCaption.setText(formatStripingCaption(curStripeRef[0], fCh, fTarget, fConflict, getConflictSourceLabel(), isAr, false));
                });
                if (runningNow && fTarget > 1 && fCh > 0 && fCh < fTarget && !fConflict) {
                    sMainHandler.postDelayed(() -> {
                        if (Build.VERSION.SDK_INT >= 19 && !transCaption.isAttachedToWindow()) {
                            return;
                        }
                        if (refreshCaptionsRef[0] != null) {
                            refreshCaptionsRef[0].run();
                        }
                    }, 2_500L);
                }
            }
        });
        refreshCaptionsRef[0] = refreshLiveCaptions;
        refreshLiveCaptions.run();
    }

    static String conflictBannerTitle(boolean ar) {
        return ar
                ? "تعارض في إعدادات تسريع التحميل"
                : "Download Acceleration Conflict";
    }

    static String conflictBannerBody(boolean ar, String source) {
        String src = source == null || source.trim().isEmpty() ? "External Mod" : source.trim();
        if (ar) {
            return "تم اكتشاف خيار تسريع مفعل في (" + WgStrings.ltr(src)
                    + "). تشغيل مسرّعين بالتوازي يسبب بطئًا وتأخرًا في بدء التنزيل والرفع عبر النفق، لذلك تم قفل تعدد القنوات والتسريع المدمج في "
                    + WgStrings.ltr("WireGuard Plus") + " مؤقتًا حتى يتم إيقافه.";
        }
        return "A speed option is currently active in (" + src + "). Running two download accelerators together stalls transfers inside the tunnel, so Multi-Channel and the built-in WireGuard Plus booster are temporarily locked until it is turned off.";
    }

    static String conflictModalPrimaryBtn(boolean ar, boolean canDisableInApp) {
        if (ar) {
            return canDisableInApp
                    ? "إيقاف خيار الإضافة واستعادة التسريع المدمج"
                    : "فتح إعدادات الإضافة لإيقاف التسريع";
        }
        return canDisableInApp
                ? "Turn Off External Option & Restore Boost"
                : "Open Module Settings";
    }

    static String conflictModalLaterBtn(boolean ar) {
        return ar ? "تذكيري لاحق\u064B\u0627" : "Remind Me Later";
    }

    static String conflictModalRecheckBtn(boolean ar) {
        return ar ? "إعادة الفحص" : "Re-check";
    }

    static String cloudflareProfileOnlyHint(boolean ar) {
        return ar
                ? ("ملف " + WgStrings.ltr("WireGuard") + " قياسي: خيارات نقل " + WgStrings.ltr("Cloudflare") + " وتعدد القنوات مخصصة لملفات " + WgStrings.ltr("Cloudflare") + " فقط.")
                : "Standard WireGuard profile: Cloudflare transport and multi-channel options apply only to Cloudflare profiles.";
    }

    static String speedBoostRowTitle(boolean ar) {
        return ar ? "تسريع تيليجرام المدمج" : "Built-in Telegram Acceleration";
    }

    static String speedBoostRowHint(Context ctx, boolean ar) {
        if (isExternalConflictActive(ctx)) {
            String src = getConflictSourceLabel();
            String safeSrc = (src == null || src.trim().isEmpty()) ? "External Mod" : src.trim();
            return ar
                    ? ("مقفل تلقائيًا أثناء تفعيل (" + WgStrings.ltr(safeSrc) + ").")
                    : ("Auto-locked while (" + safeSrc + ") is active.");
        }
        if (!isEnabled(ctx)) {
            return ar ? "متوقف يدويًا." : "Disabled manually.";
        }
        return ar
                ? "مفعل افتراضيًا: يوازن حجم القطع والطلبات المتوازية دون إغراق النفق."
                : "Enabled by default: calibrates chunk size and request concurrency cleanly.";
    }

    static String transportLabel(boolean ar) {
        return ar ? ("بروتوكول نقل " + WgStrings.ltr("Cloudflare")) : "Cloudflare Transport Protocol";
    }

    static String transportChipLabel(String mode, boolean ar) {
        if ("masque".equals(mode)) {
            return WgStrings.ltr("MASQUE");
        }
        if ("warp".equals(mode)) {
            return WgStrings.ltr("WARP");
        }
        return ar ? "تلقائي ذكي" : "Smart Auto";
    }

    static String transportValueLabel(String mode, boolean ar) {
        String m = mode == null ? "auto" : mode.trim().toLowerCase();
        if ("masque".equals(m)) {
            return ar ? (WgStrings.ltr("MASQUE (HTTP/3)") + " فقط") : "MASQUE (HTTP/3)";
        }
        if ("warp".equals(m)) {
            return ar ? (WgStrings.ltr("WARP (AWG 1.5)") + " فقط") : "WARP (AWG 1.5)";
        }
        return ar ? ("تلقائي ذكي (" + WgStrings.ltr("MASQUE + WARP") + ")") : "Smart Auto (MASQUE + WARP)";
    }

    static String stripingLabel(boolean ar) {
        return ar ? "توزيع القنوات المتعددة" : "Multi-Channel Striping";
    }

    static String stripingChipLabel(String mode, boolean ar, boolean conflictLocked) {
        if ("single".equals(mode)) {
            return ar ? "قناة واحدة" : "Single (1x)";
        }
        if (conflictLocked) {
            return ar ? (WgStrings.ltr("4x") + " (مقفل)") : "Auto 4x (Locked)";
        }
        return ar ? ("تلقائي (" + WgStrings.ltr("4x") + ")") : "Auto (4x)";
    }

    static String stripingValueLabel(String mode, boolean ar) {
        String m = mode == null ? "auto" : mode.trim().toLowerCase();
        if ("single".equals(m)) {
            return ar ? "قناة واحدة (توفير البطارية)" : "Single Channel (Battery)";
        }
        return ar ? ("تلقائي (" + WgStrings.ltr("4x") + " أقصى سرعة)") : "Auto (4x Max Speed)";
    }

    private static String formatTransportCaption(
            String selectedMode,
            String liveTransport,
            int liveMtu,
            boolean ar,
            boolean reconnecting
    ) {
        String sel = transportValueLabel(selectedMode, ar);
        if (reconnecting) {
            return ar ? ("المختار: " + sel + " · تم التحديث")
                    : ("Selected: " + sel + " | Updated");
        }
        if (liveTransport != null && !liveTransport.isEmpty()) {
            String mtuPart = liveMtu > 0 ? (" · " + WgStrings.ltr("MTU " + liveMtu)) : "";
            return ar
                    ? ("المختار: " + sel + " · المتصل حاليًا: " + WgStrings.ltr(liveTransport) + mtuPart)
                    : ("Selected: " + sel + " | Active: " + liveTransport + (liveMtu > 0 ? (" MTU " + liveMtu) : ""));
        }
        return ar ? ("المختار: " + sel) : ("Selected: " + sel);
    }

    private static String formatStripingCaption(
            String selectedMode,
            int activeCh,
            int targetCh,
            boolean conflictLocked,
            String source,
            boolean ar,
            boolean reconnecting
    ) {
        if (conflictLocked) {
            String src = (source == null || source.trim().isEmpty()) ? "External Mod" : source.trim();
            return ar
                    ? ("مقفل على قناة واحدة بسبب تفعيل (" + WgStrings.ltr(src) + ").")
                    : ("Locked to 1 channel while (" + src + ") is active.");
        }
        if (reconnecting) {
            return ar ? ("الوضع: " + stripingValueLabel(selectedMode, true) + " · تم التحديث")
                    : ("Mode: " + stripingValueLabel(selectedMode, false) + " | Updated");
        }
        if (activeCh > 0) {
            String chText = targetCh > 0 ? (activeCh + "/" + targetCh) : String.valueOf(activeCh);
            return ar
                    ? ("الوضع: " + stripingValueLabel(selectedMode, true) + " · القنوات النشطة: " + WgStrings.ltr(chText))
                    : ("Mode: " + stripingValueLabel(selectedMode, false) + " | Active channels: " + chText);
        }
        return stripingValueLabel(selectedMode, ar);
    }
}
