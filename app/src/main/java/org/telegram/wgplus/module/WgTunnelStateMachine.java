package org.telegram.wgplus.module;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import java.lang.ref.WeakReference;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Process-wide monotonic epoch state machine for tunnel startup, switching, WARP provisioning,
 * verification, and immediate cancellation. Survives dialog dismissal/reopen and never performs
 * JNI, Binder, or socket I/O on Android's Main Looper.
 */
final class WgTunnelStateMachine {

    enum Phase {
        IDLE,
        PROVISIONING,
        CONNECTING,
        SWITCHING,
        CONNECTED,
        CANCELLING,
        KILL_SWITCH_GUARDED,
        ERROR
    }

    enum OpKind {
        NONE,
        CONNECT,
        SWITCH,
        QUICK_WARP_REUSE,
        QUICK_WARP_FRESH,
        RECOVER_AWG,
        DISCONNECT,
        CANCEL
    }

    enum VerifyPhase {
        IDLE,
        LOADING,
        SUCCESS,
        ERROR
    }

    enum NoticeKind {
        NONE,
        CONNECTED,
        SWITCHED,
        QUICK_WARP,
        AWG_RECOVERED,
        DISCONNECTED,
        CANCELLED
    }

    static final class Snapshot {
        final Phase phase;
        final OpKind opKind;
        final long opEpoch;
        final String targetProfileName;
        final String connectedProfileId;
        final String connectedProfileName;
        final int activePort;
        final boolean sharedObserved;
        final boolean killSwitchGuarded;
        final long handshakeSec;
        final boolean handshakeHealthy;
        final long rxBytes;
        final long txBytes;
        final long observedActiveNoHsAtMs;
        final VerifyPhase verifyPhase;
        final WireGuardManager.TunnelVerifyResult verifyResult;
        final Throwable lastVerifyError;
        final Throwable lastError;
        final long lastErrorEpoch;
        final NoticeKind noticeKind;
        final long noticeEpoch;
        final int noticePort;
        final String noticeName;
        final boolean noticeCreatedNew;

        Snapshot(
                Phase phase,
                OpKind opKind,
                long opEpoch,
                String targetProfileName,
                String connectedProfileId,
                String connectedProfileName,
                int activePort,
                boolean sharedObserved,
                boolean killSwitchGuarded,
                long handshakeSec,
                boolean handshakeHealthy,
                long rxBytes,
                long txBytes,
                long observedActiveNoHsAtMs,
                VerifyPhase verifyPhase,
                WireGuardManager.TunnelVerifyResult verifyResult,
                Throwable lastVerifyError,
                Throwable lastError,
                long lastErrorEpoch,
                NoticeKind noticeKind,
                long noticeEpoch,
                int noticePort,
                String noticeName,
                boolean noticeCreatedNew
        ) {
            this.phase = phase;
            this.opKind = opKind;
            this.opEpoch = opEpoch;
            this.targetProfileName = targetProfileName != null ? targetProfileName : "";
            this.connectedProfileId = connectedProfileId != null ? connectedProfileId : "";
            this.connectedProfileName = connectedProfileName != null ? connectedProfileName : "";
            this.activePort = activePort;
            this.sharedObserved = sharedObserved;
            this.killSwitchGuarded = killSwitchGuarded;
            this.handshakeSec = handshakeSec;
            this.handshakeHealthy = handshakeHealthy;
            this.rxBytes = rxBytes;
            this.txBytes = txBytes;
            this.observedActiveNoHsAtMs = observedActiveNoHsAtMs;
            this.verifyPhase = verifyPhase;
            this.verifyResult = verifyResult;
            this.lastVerifyError = lastVerifyError;
            this.lastError = lastError;
            this.lastErrorEpoch = lastErrorEpoch;
            this.noticeKind = noticeKind;
            this.noticeEpoch = noticeEpoch;
            this.noticePort = noticePort;
            this.noticeName = noticeName != null ? noticeName : "";
            this.noticeCreatedNew = noticeCreatedNew;
        }

        static Snapshot empty() {
            return new Snapshot(
                    Phase.IDLE,
                    OpKind.NONE,
                    0L,
                    "",
                    "",
                    "",
                    0,
                    false,
                    false,
                    0L,
                    false,
                    0L,
                    0L,
                    0L,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    null,
                    0L,
                    NoticeKind.NONE,
                    0L,
                    0,
                    "",
                    false
            );
        }

        boolean isBusy() {
            return phase == Phase.PROVISIONING
                    || phase == Phase.CONNECTING
                    || phase == Phase.SWITCHING
                    || phase == Phase.CANCELLING;
        }

        boolean isCancellableOp() {
            return phase == Phase.PROVISIONING
                    || phase == Phase.CONNECTING
                    || phase == Phase.SWITCHING;
        }
    }

    interface Listener {
        void onStateChanged(Snapshot snapshot);
    }

    interface BridgeOps {
        boolean isTunnelRunning(Context ctx, String apk);
        boolean isSharedTunnelObserved(Context ctx, String apk);
        boolean isKillSwitchGuardActiveNow(Context ctx, String apk);
        boolean isKillSwitchEnabled(Context ctx);
        int getActivePort(Context ctx, String apk);
        WireGuardManager.TunnelConfig getConnectedProfile(Context ctx, String apk);
        WireGuardManager.TunnelConfig loadConfig(Context ctx);
        WireGuardManager.TunnelConfig selectProfile(Context ctx, String id);
        WireGuardManager.TunnelStats getLiveStats(Context ctx, String apk);
        long getSharedTunnelLastHandshakeSec(Context ctx);
        void nudgeTunnelHandshakeAsync(Context ctx, String apk, Runnable onUpdated);
        int startAndBindProfile(long epoch, Context ctx, WireGuardManager.TunnelConfig cfg, String apk, ClassLoader cl) throws Exception;
        WireGuardManager.QuickWarpResult quickConnectFreeWarp(long epoch, Context ctx, String apk, ClassLoader cl, boolean forceNew) throws Exception;
        int applyAwg15AndReconnect(long epoch, Context ctx, String apk, ClassLoader cl) throws Exception;
        void cancelAndStop(long upToEpoch, Context ctx, String apk, ClassLoader cl);
        WireGuardManager.TunnelVerifyResult verifyTunnel(Context ctx, String apk) throws Exception;
        void cleanTransitionCaches(Context ctx);
    }

    interface UiDispatcher {
        void post(Runnable action);
    }

    private static final BridgeOps DEFAULT_BRIDGE_OPS = new BridgeOps() {
        @Override
        public boolean isTunnelRunning(Context ctx, String apk) {
            return WireGuardManager.isTunnelRunning(ctx, apk);
        }

        @Override
        public boolean isSharedTunnelObserved(Context ctx, String apk) {
            return WireGuardManager.isSharedTunnelObserved(ctx, apk);
        }

        @Override
        public boolean isKillSwitchGuardActiveNow(Context ctx, String apk) {
            return WireGuardManager.isKillSwitchGuardActiveNow(ctx, apk);
        }

        @Override
        public boolean isKillSwitchEnabled(Context ctx) {
            return WireGuardManager.isKillSwitchEnabled(ctx);
        }

        @Override
        public int getActivePort(Context ctx, String apk) {
            return WireGuardManager.getActivePort(ctx, apk);
        }

        @Override
        public WireGuardManager.TunnelConfig getConnectedProfile(Context ctx, String apk) {
            return WireGuardManager.getConnectedProfile(ctx, apk);
        }

        @Override
        public WireGuardManager.TunnelConfig loadConfig(Context ctx) {
            return WireGuardManager.loadConfig(ctx);
        }

        @Override
        public WireGuardManager.TunnelConfig selectProfile(Context ctx, String id) {
            return WireGuardManager.selectProfile(ctx, id);
        }

        @Override
        public WireGuardManager.TunnelStats getLiveStats(Context ctx, String apk) {
            return WireGuardManager.getLiveStats(ctx, apk);
        }

        @Override
        public long getSharedTunnelLastHandshakeSec(Context ctx) {
            return WireGuardManager.getSharedTunnelLastHandshakeSec(ctx);
        }

        @Override
        public void nudgeTunnelHandshakeAsync(Context ctx, String apk, Runnable onUpdated) {
            WireGuardManager.nudgeTunnelHandshakeAsync(ctx, apk, onUpdated);
        }

        @Override
        public int startAndBindProfile(long epoch, Context ctx, WireGuardManager.TunnelConfig cfg, String apk, ClassLoader cl) throws Exception {
            return WireGuardManager.startAndBindProfileWithEpoch(epoch, ctx, cfg, apk, cl);
        }

        @Override
        public WireGuardManager.QuickWarpResult quickConnectFreeWarp(long epoch, Context ctx, String apk, ClassLoader cl, boolean forceNew) throws Exception {
            return WireGuardManager.quickConnectFreeWarpWithEpoch(epoch, ctx, apk, cl, forceNew);
        }

        @Override
        public int applyAwg15AndReconnect(long epoch, Context ctx, String apk, ClassLoader cl) throws Exception {
            return WireGuardManager.applyAwg15AndReconnectWithEpoch(epoch, ctx, apk, cl);
        }

        @Override
        public void cancelAndStop(long upToEpoch, Context ctx, String apk, ClassLoader cl) {
            WireGuardManager.cancelAndStop(upToEpoch, ctx, apk, cl);
        }

        @Override
        public WireGuardManager.TunnelVerifyResult verifyTunnel(Context ctx, String apk) throws Exception {
            return WireGuardManager.verifyTunnel(ctx, apk);
        }

        @Override
        public void cleanTransitionCaches(Context ctx) {
            ModuleHygieneManager.cleanCachesImmediateForTransition(ctx, "tunnel_mode_switch");
            if (ctx != null && "org.telegram.wgplus.module".equals(ctx.getPackageName())) {
                KeepaliveStatusProvider.requestRemoteHygieneLocal(ctx, "tunnel_mode_switch");
            }
        }
    };

    private static final UiDispatcher DEFAULT_UI_DISPATCHER = action -> {
        Looper looper = null;
        try {
            looper = Looper.getMainLooper();
        } catch (Throwable ignored) {
        }
        if (looper != null) {
            new Handler(looper).post(action);
        } else {
            action.run();
        }
    };

    private static final Object STATE_LOCK = new Object();
    private static final AtomicLong OP_EPOCH = new AtomicLong(0L);
    private static final AtomicLong CANCELLED_THROUGH_EPOCH = new AtomicLong(0L);
    private static final AtomicLong VERIFY_EPOCH = new AtomicLong(0L);

    private static final CopyOnWriteArrayList<WeakReference<Listener>> LISTENERS = new CopyOnWriteArrayList<>();

    private static final ExecutorService OPS_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "wgplus-sm-ops");
        t.setDaemon(true);
        return t;
    });
    private static final ExecutorService CANCEL_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "wgplus-sm-cancel");
        t.setDaemon(true);
        return t;
    });
    private static final ExecutorService VERIFY_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "wgplus-sm-verify");
        t.setDaemon(true);
        return t;
    });
    private static final ScheduledExecutorService STATS_EXEC = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "wgplus-sm-stats");
        t.setDaemon(true);
        return t;
    });

    private static volatile BridgeOps sOps = DEFAULT_BRIDGE_OPS;
    private static volatile UiDispatcher sUiDispatcher = DEFAULT_UI_DISPATCHER;
    private static volatile Snapshot sSnapshot = Snapshot.empty();
    private static volatile long sConsumedNoticeEpoch = 0L;
    private static volatile long sObservedNoHsStartMs = 0L;
    private static volatile ScheduledFuture<?> sPollFuture = null;
    private static volatile Context sPollAppCtx = null;
    private static volatile String sPollApkPath = null;
    private static volatile CountDownLatch sPendingCancelLatch = null;

    private WgTunnelStateMachine() {
    }

    static Snapshot getSnapshot() {
        return sSnapshot;
    }

    static boolean isBusy() {
        return sSnapshot.isBusy();
    }

    static boolean hasEpochAdvancedBeyond(long epoch) {
        return epoch > 0L && OP_EPOCH.get() > epoch;
    }

    private static void awaitPendingCancelLatch(CountDownLatch latch) {
        if (latch == null) {
            return;
        }
        try {
            latch.await(3000L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private static void clearPendingCancelLatch(CountDownLatch latch) {
        synchronized (STATE_LOCK) {
            if (sPendingCancelLatch == latch) {
                sPendingCancelLatch = null;
            }
        }
    }

    static long allocateStandaloneEpoch() {
        long prevCancel = CANCELLED_THROUGH_EPOCH.get();
        while (true) {
            long cur = OP_EPOCH.get();
            long next = Math.max(cur, prevCancel) + 1L;
            if (OP_EPOCH.compareAndSet(cur, next)) {
                return next;
            }
            prevCancel = CANCELLED_THROUGH_EPOCH.get();
        }
    }

    static boolean isEpochCancelled(long epoch) {
        return epoch > 0L && epoch <= CANCELLED_THROUGH_EPOCH.get();
    }

    static void addListener(Listener listener, Context ctx, String moduleApkPath) {
        if (listener == null) {
            return;
        }
        pruneDeadListenersLocked();
        for (WeakReference<Listener> ref : LISTENERS) {
            if (ref.get() == listener) {
                startPollingIfNeeded(ctx, moduleApkPath);
                Snapshot snap = sSnapshot;
                sUiDispatcher.post(() -> listener.onStateChanged(snap));
                return;
            }
        }
        LISTENERS.add(new WeakReference<>(listener));
        startPollingIfNeeded(ctx, moduleApkPath);
        Snapshot snap = sSnapshot;
        sUiDispatcher.post(() -> listener.onStateChanged(snap));
        refreshSnapshotAsync(ctx, moduleApkPath);
    }

    static void removeListener(Listener listener) {
        for (WeakReference<Listener> ref : LISTENERS) {
            Listener item = ref.get();
            if (item == null || item == listener) {
                LISTENERS.remove(ref);
            }
        }
        if (LISTENERS.isEmpty()) {
            stopPolling();
        }
    }

    static void refreshSnapshotAsync(Context ctx, String moduleApkPath) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        STATS_EXEC.execute(() -> refreshSnapshotBlocking(appCtx, moduleApkPath));
    }

    static Snapshot consumePendingNotice() {
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.noticeKind == NoticeKind.NONE || cur.noticeEpoch <= sConsumedNoticeEpoch) {
                return null;
            }
            sConsumedNoticeEpoch = cur.noticeEpoch;
            sSnapshot = new Snapshot(
                    cur.phase,
                    cur.opKind,
                    cur.opEpoch,
                    cur.targetProfileName,
                    cur.connectedProfileId,
                    cur.connectedProfileName,
                    cur.activePort,
                    cur.sharedObserved,
                    cur.killSwitchGuarded,
                    cur.handshakeSec,
                    cur.handshakeHealthy,
                    cur.rxBytes,
                    cur.txBytes,
                    cur.observedActiveNoHsAtMs,
                    cur.verifyPhase,
                    cur.verifyResult,
                    cur.lastVerifyError,
                    cur.lastError,
                    cur.lastErrorEpoch,
                    NoticeKind.NONE,
                    cur.noticeEpoch,
                    0,
                    "",
                    false
            );
            return cur;
        }
    }

    static void acknowledgeError(long errorEpoch) {
        Snapshot updated = null;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.phase == Phase.ERROR && (errorEpoch <= 0L || cur.lastErrorEpoch == errorEpoch)) {
                updated = new Snapshot(
                        cur.killSwitchGuarded ? Phase.KILL_SWITCH_GUARDED : Phase.IDLE,
                        OpKind.NONE,
                        cur.opEpoch,
                        "",
                        cur.connectedProfileId,
                        cur.connectedProfileName,
                        cur.activePort,
                        cur.sharedObserved,
                        cur.killSwitchGuarded,
                        cur.handshakeSec,
                        cur.handshakeHealthy,
                        cur.rxBytes,
                        cur.txBytes,
                        0L,
                        cur.verifyPhase,
                        cur.verifyResult,
                        cur.lastVerifyError,
                        null,
                        0L,
                        NoticeKind.NONE,
                        cur.noticeEpoch,
                        0,
                        "",
                        false
                );
                sSnapshot = updated;
            }
        }
        if (updated != null) {
            dispatchSnapshot(updated);
        }
    }

    static void resetVerifyState() {
        VERIFY_EPOCH.incrementAndGet();
        Snapshot updated;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            updated = new Snapshot(
                    cur.phase,
                    cur.opKind,
                    cur.opEpoch,
                    cur.targetProfileName,
                    cur.connectedProfileId,
                    cur.connectedProfileName,
                    cur.activePort,
                    cur.sharedObserved,
                    cur.killSwitchGuarded,
                    cur.handshakeSec,
                    cur.handshakeHealthy,
                    cur.rxBytes,
                    cur.txBytes,
                    cur.observedActiveNoHsAtMs,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    cur.lastError,
                    cur.lastErrorEpoch,
                    cur.noticeKind,
                    cur.noticeEpoch,
                    cur.noticePort,
                    cur.noticeName,
                    cur.noticeCreatedNew
            );
            sSnapshot = updated;
        }
        dispatchSnapshot(updated);
    }

    static long startConnect(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader,
            final WireGuardManager.TunnelConfig targetCfg,
            final boolean isSwitch,
            final boolean cleanTransitionCaches
    ) {
        if (ctx == null) {
            return 0L;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        final WireGuardManager.TunnelConfig cfgCopy = targetCfg != null ? targetCfg.copy() : null;
        final String targetName = cfgCopy != null && cfgCopy.name != null ? cfgCopy.name : "";
        final OpKind kind = isSwitch ? OpKind.SWITCH : OpKind.CONNECT;
        final Phase pendingPhase = isSwitch ? Phase.SWITCHING : Phase.CONNECTING;

        final long ep;
        final long cancelPrevEpoch;
        final CountDownLatch priorCancelLatch;
        final CountDownLatch nextCancelLatch;
        final Snapshot pendingSnap;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.phase == pendingPhase
                    && cur.opKind == kind
                    && targetName.equals(cur.targetProfileName)) {
                return cur.opEpoch;
            }
            cancelPrevEpoch = cur.isCancellableOp() ? cur.opEpoch : 0L;
            if (cancelPrevEpoch > 0L) {
                advanceCancelFloor(cancelPrevEpoch);
            }
            ep = allocateNextEpochLocked();
            VERIFY_EPOCH.incrementAndGet();
            sObservedNoHsStartMs = 0L;
            if (cancelPrevEpoch > 0L) {
                nextCancelLatch = new CountDownLatch(1);
                sPendingCancelLatch = nextCancelLatch;
                priorCancelLatch = nextCancelLatch;
            } else {
                nextCancelLatch = null;
                priorCancelLatch = sPendingCancelLatch;
            }
            pendingSnap = new Snapshot(
                    pendingPhase,
                    kind,
                    ep,
                    targetName,
                    cur.connectedProfileId,
                    cur.connectedProfileName,
                    cur.activePort,
                    cur.sharedObserved,
                    cur.killSwitchGuarded,
                    0L,
                    false,
                    0L,
                    0L,
                    0L,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    null,
                    0L,
                    NoticeKind.NONE,
                    cur.noticeEpoch,
                    0,
                    "",
                    false
            );
            sSnapshot = pendingSnap;
        }
        dispatchSnapshot(pendingSnap);

        final BridgeOps ops = sOps;
        if (cancelPrevEpoch > 0L) {
            final CountDownLatch latchToSignal = nextCancelLatch;
            CANCEL_EXEC.execute(() -> {
                try {
                    wgbridge.Wgbridge.cancelAndStopTunnel(cancelPrevEpoch);
                } catch (Throwable ignored) {
                } finally {
                    if (latchToSignal != null) {
                        latchToSignal.countDown();
                        clearPendingCancelLatch(latchToSignal);
                    }
                }
            });
        }

        OPS_EXEC.execute(() -> {
            awaitPendingCancelLatch(priorCancelLatch);
            if (isEpochCancelled(ep)) {
                settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                return;
            }
            try {
                WireGuardManager.TunnelConfig effective = cfgCopy != null ? cfgCopy : ops.loadConfig(appCtx);
                if (effective != null && effective.id != null && !effective.id.isEmpty()) {
                    ops.selectProfile(appCtx, effective.id);
                }
                if (isEpochCancelled(ep)) {
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                    return;
                }
                int port = ops.startAndBindProfile(ep, appCtx, effective, moduleApkPath, telegramClassLoader);
                if (cleanTransitionCaches) {
                    ops.cleanTransitionCaches(appCtx);
                }
                if (isEpochCancelled(ep)) {
                    ops.cancelAndStop(ep, appCtx, moduleApkPath, telegramClassLoader);
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                    return;
                }
                String resolvedName = effective != null && effective.name != null ? effective.name : targetName;
                String resolvedId = effective != null && effective.id != null ? effective.id : "";
                NoticeKind notice = isSwitch ? NoticeKind.SWITCHED : NoticeKind.CONNECTED;
                completeSuccess(ep, appCtx, moduleApkPath, resolvedId, resolvedName, port, notice, false, true);
            } catch (Throwable err) {
                if (isCancelledOrSuperseded(ep, err)) {
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                } else {
                    completeError(ep, appCtx, moduleApkPath, err);
                }
            }
        });
        return ep;
    }

    static long startQuickWarp(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader,
            final boolean forceNewProfile
    ) {
        if (ctx == null) {
            return 0L;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        final OpKind kind = forceNewProfile ? OpKind.QUICK_WARP_FRESH : OpKind.QUICK_WARP_REUSE;

        final long ep;
        final long cancelPrevEpoch;
        final CountDownLatch priorCancelLatch;
        final CountDownLatch nextCancelLatch;
        final Snapshot pendingSnap;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.phase == Phase.PROVISIONING) {
                return cur.opEpoch;
            }
            cancelPrevEpoch = cur.isCancellableOp() ? cur.opEpoch : 0L;
            if (cancelPrevEpoch > 0L) {
                advanceCancelFloor(cancelPrevEpoch);
            }
            ep = allocateNextEpochLocked();
            VERIFY_EPOCH.incrementAndGet();
            sObservedNoHsStartMs = 0L;
            if (cancelPrevEpoch > 0L) {
                nextCancelLatch = new CountDownLatch(1);
                sPendingCancelLatch = nextCancelLatch;
                priorCancelLatch = nextCancelLatch;
            } else {
                nextCancelLatch = null;
                priorCancelLatch = sPendingCancelLatch;
            }
            pendingSnap = new Snapshot(
                    Phase.PROVISIONING,
                    kind,
                    ep,
                    "",
                    cur.connectedProfileId,
                    cur.connectedProfileName,
                    cur.activePort,
                    cur.sharedObserved,
                    cur.killSwitchGuarded,
                    0L,
                    false,
                    0L,
                    0L,
                    0L,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    null,
                    0L,
                    NoticeKind.NONE,
                    cur.noticeEpoch,
                    0,
                    "",
                    false
            );
            sSnapshot = pendingSnap;
        }
        dispatchSnapshot(pendingSnap);

        final BridgeOps ops = sOps;
        if (cancelPrevEpoch > 0L) {
            final CountDownLatch latchToSignal = nextCancelLatch;
            CANCEL_EXEC.execute(() -> {
                try {
                    wgbridge.Wgbridge.cancelAndStopTunnel(cancelPrevEpoch);
                } catch (Throwable ignored) {
                } finally {
                    if (latchToSignal != null) {
                        latchToSignal.countDown();
                        clearPendingCancelLatch(latchToSignal);
                    }
                }
            });
        }

        OPS_EXEC.execute(() -> {
            awaitPendingCancelLatch(priorCancelLatch);
            if (isEpochCancelled(ep)) {
                settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                return;
            }
            try {
                WireGuardManager.QuickWarpResult res = ops.quickConnectFreeWarp(
                        ep, appCtx, moduleApkPath, telegramClassLoader, forceNewProfile
                );
                if (isEpochCancelled(ep)) {
                    ops.cancelAndStop(ep, appCtx, moduleApkPath, telegramClassLoader);
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                    return;
                }
                String profId = res != null && res.profile != null ? res.profile.id : "";
                String profName = res != null && res.profile != null ? res.profile.name : "";
                int port = res != null ? res.localPort : 0;
                boolean createdNew = res != null && res.createdNew;
                completeSuccess(ep, appCtx, moduleApkPath, profId, profName, port, NoticeKind.QUICK_WARP, createdNew, true);
            } catch (Throwable err) {
                if (isCancelledOrSuperseded(ep, err)) {
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                } else {
                    completeError(ep, appCtx, moduleApkPath, err);
                }
            }
        });
        return ep;
    }

    static long startRecoverAwg(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader
    ) {
        if (ctx == null) {
            return 0L;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;

        final long ep;
        final long cancelPrevEpoch;
        final CountDownLatch priorCancelLatch;
        final CountDownLatch nextCancelLatch;
        final Snapshot pendingSnap;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.phase == Phase.CONNECTING && cur.opKind == OpKind.RECOVER_AWG) {
                return cur.opEpoch;
            }
            cancelPrevEpoch = cur.isCancellableOp() ? cur.opEpoch : 0L;
            if (cancelPrevEpoch > 0L) {
                advanceCancelFloor(cancelPrevEpoch);
            }
            ep = allocateNextEpochLocked();
            VERIFY_EPOCH.incrementAndGet();
            sObservedNoHsStartMs = 0L;
            if (cancelPrevEpoch > 0L) {
                nextCancelLatch = new CountDownLatch(1);
                sPendingCancelLatch = nextCancelLatch;
                priorCancelLatch = nextCancelLatch;
            } else {
                nextCancelLatch = null;
                priorCancelLatch = sPendingCancelLatch;
            }
            pendingSnap = new Snapshot(
                    Phase.CONNECTING,
                    OpKind.RECOVER_AWG,
                    ep,
                    cur.connectedProfileName,
                    cur.connectedProfileId,
                    cur.connectedProfileName,
                    cur.activePort,
                    cur.sharedObserved,
                    cur.killSwitchGuarded,
                    0L,
                    false,
                    0L,
                    0L,
                    0L,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    null,
                    0L,
                    NoticeKind.NONE,
                    cur.noticeEpoch,
                    0,
                    "",
                    false
            );
            sSnapshot = pendingSnap;
        }
        dispatchSnapshot(pendingSnap);

        final BridgeOps ops = sOps;
        if (cancelPrevEpoch > 0L) {
            final CountDownLatch latchToSignal = nextCancelLatch;
            CANCEL_EXEC.execute(() -> {
                try {
                    wgbridge.Wgbridge.cancelAndStopTunnel(cancelPrevEpoch);
                } catch (Throwable ignored) {
                } finally {
                    if (latchToSignal != null) {
                        latchToSignal.countDown();
                        clearPendingCancelLatch(latchToSignal);
                    }
                }
            });
        }

        OPS_EXEC.execute(() -> {
            awaitPendingCancelLatch(priorCancelLatch);
            if (isEpochCancelled(ep)) {
                settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                return;
            }
            try {
                int port = ops.applyAwg15AndReconnect(ep, appCtx, moduleApkPath, telegramClassLoader);
                if (isEpochCancelled(ep)) {
                    ops.cancelAndStop(ep, appCtx, moduleApkPath, telegramClassLoader);
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                    return;
                }
                WireGuardManager.TunnelConfig cfg = ops.loadConfig(appCtx);
                String profId = cfg != null ? cfg.id : "";
                String profName = cfg != null ? cfg.name : "";
                completeSuccess(ep, appCtx, moduleApkPath, profId, profName, port, NoticeKind.AWG_RECOVERED, false, true);
            } catch (Throwable err) {
                if (isCancelledOrSuperseded(ep, err)) {
                    settleIfStillActiveCancelled(ep, appCtx, moduleApkPath);
                } else {
                    completeError(ep, appCtx, moduleApkPath, err);
                }
            }
        });
        return ep;
    }

    static void cancelOperation(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader
    ) {
        stopOrCancelInternal(ctx, moduleApkPath, telegramClassLoader, true);
    }

    static void disconnect(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader
    ) {
        stopOrCancelInternal(ctx, moduleApkPath, telegramClassLoader, false);
    }

    private static void stopOrCancelInternal(
            final Context ctx,
            final String moduleApkPath,
            final ClassLoader telegramClassLoader,
            final boolean wasCancelAction
    ) {
        final Context appCtx = ctx != null && ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        final long targetEp;
        final CountDownLatch cancelDone = new CountDownLatch(1);
        final Snapshot cancellingSnap;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            targetEp = Math.max(cur.opEpoch, OP_EPOCH.get());
            advanceCancelFloor(targetEp);
            VERIFY_EPOCH.incrementAndGet();
            sObservedNoHsStartMs = 0L;
            sPendingCancelLatch = cancelDone;
            cancellingSnap = new Snapshot(
                    Phase.CANCELLING,
                    wasCancelAction ? OpKind.CANCEL : OpKind.DISCONNECT,
                    targetEp,
                    "",
                    "",
                    "",
                    0,
                    false,
                    cur.killSwitchGuarded,
                    0L,
                    false,
                    0L,
                    0L,
                    0L,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    null,
                    0L,
                    NoticeKind.NONE,
                    cur.noticeEpoch,
                    0,
                    "",
                    false
            );
            sSnapshot = cancellingSnap;
        }
        dispatchSnapshot(cancellingSnap);

        final BridgeOps ops = sOps;
        CANCEL_EXEC.execute(() -> {
            try {
                ops.cancelAndStop(targetEp, appCtx, moduleApkPath, telegramClassLoader);
            } catch (Throwable ignored) {
            } finally {
                cancelDone.countDown();
                clearPendingCancelLatch(cancelDone);
            }
            boolean guarded = false;
            try {
                guarded = appCtx != null && (ops.isKillSwitchGuardActiveNow(appCtx, moduleApkPath) || ops.isKillSwitchEnabled(appCtx));
            } catch (Throwable ignored) {
            }
            Snapshot settled = null;
            synchronized (STATE_LOCK) {
                Snapshot cur = sSnapshot;
                if (cur.opEpoch <= targetEp && cur.phase == Phase.CANCELLING) {
                    long noticeEp = Math.max(cur.noticeEpoch + 1L, targetEp);
                    settled = new Snapshot(
                            guarded ? Phase.KILL_SWITCH_GUARDED : Phase.IDLE,
                            OpKind.NONE,
                            targetEp,
                            "",
                            "",
                            "",
                            0,
                            false,
                            guarded,
                            0L,
                            false,
                            0L,
                            0L,
                            0L,
                            VerifyPhase.IDLE,
                            null,
                            null,
                            null,
                            0L,
                            wasCancelAction ? NoticeKind.CANCELLED : NoticeKind.DISCONNECTED,
                            noticeEp,
                            0,
                            "",
                            false
                    );
                    sSnapshot = settled;
                }
            }
            if (settled != null) {
                dispatchSnapshot(settled);
            }
        });
    }

    static void triggerVerificationAsync(final Context ctx, final String moduleApkPath) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        final long vEpoch = VERIFY_EPOCH.incrementAndGet();
        final Snapshot loadingSnap;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            loadingSnap = new Snapshot(
                    cur.phase,
                    cur.opKind,
                    cur.opEpoch,
                    cur.targetProfileName,
                    cur.connectedProfileId,
                    cur.connectedProfileName,
                    cur.activePort,
                    cur.sharedObserved,
                    cur.killSwitchGuarded,
                    cur.handshakeSec,
                    cur.handshakeHealthy,
                    cur.rxBytes,
                    cur.txBytes,
                    cur.observedActiveNoHsAtMs,
                    VerifyPhase.LOADING,
                    null,
                    null,
                    cur.lastError,
                    cur.lastErrorEpoch,
                    cur.noticeKind,
                    cur.noticeEpoch,
                    cur.noticePort,
                    cur.noticeName,
                    cur.noticeCreatedNew
            );
            sSnapshot = loadingSnap;
        }
        dispatchSnapshot(loadingSnap);

        final BridgeOps ops = sOps;
        VERIFY_EXEC.execute(() -> {
            try {
                WireGuardManager.TunnelVerifyResult vr = ops.verifyTunnel(appCtx, moduleApkPath);
                Snapshot okSnap = null;
                synchronized (STATE_LOCK) {
                    Snapshot cur = sSnapshot;
                    if (vEpoch == VERIFY_EPOCH.get() && cur.phase != Phase.CANCELLING) {
                        okSnap = new Snapshot(
                                cur.phase,
                                cur.opKind,
                                cur.opEpoch,
                                cur.targetProfileName,
                                cur.connectedProfileId,
                                cur.connectedProfileName,
                                cur.activePort,
                                cur.sharedObserved,
                                cur.killSwitchGuarded,
                                cur.handshakeSec,
                                cur.handshakeHealthy,
                                cur.rxBytes,
                                cur.txBytes,
                                cur.observedActiveNoHsAtMs,
                                VerifyPhase.SUCCESS,
                                vr,
                                null,
                                cur.lastError,
                                cur.lastErrorEpoch,
                                cur.noticeKind,
                                cur.noticeEpoch,
                                cur.noticePort,
                                cur.noticeName,
                                cur.noticeCreatedNew
                        );
                        sSnapshot = okSnap;
                    }
                }
                if (okSnap != null) {
                    dispatchSnapshot(okSnap);
                }
            } catch (Throwable err) {
                Snapshot errSnap = null;
                synchronized (STATE_LOCK) {
                    Snapshot cur = sSnapshot;
                    if (vEpoch == VERIFY_EPOCH.get() && cur.phase != Phase.CANCELLING) {
                        errSnap = new Snapshot(
                                cur.phase,
                                cur.opKind,
                                cur.opEpoch,
                                cur.targetProfileName,
                                cur.connectedProfileId,
                                cur.connectedProfileName,
                                cur.activePort,
                                cur.sharedObserved,
                                cur.killSwitchGuarded,
                                cur.handshakeSec,
                                cur.handshakeHealthy,
                                cur.rxBytes,
                                cur.txBytes,
                                cur.observedActiveNoHsAtMs,
                                VerifyPhase.ERROR,
                                null,
                                err,
                                cur.lastError,
                                cur.lastErrorEpoch,
                                cur.noticeKind,
                                cur.noticeEpoch,
                                cur.noticePort,
                                cur.noticeName,
                                cur.noticeCreatedNew
                        );
                        sSnapshot = errSnap;
                    }
                }
                if (errSnap != null) {
                    dispatchSnapshot(errSnap);
                }
            }
        });
    }

    private static void completeSuccess(
            long ep,
            Context appCtx,
            String moduleApkPath,
            String profId,
            String profName,
            int port,
            NoticeKind notice,
            boolean createdNew,
            boolean autoVerify
    ) {
        final BridgeOps ops = sOps;
        boolean sharedObs = false;
        long hsSec = 0L;
        long rx = 0L;
        long tx = 0L;
        try {
            sharedObs = ops.isSharedTunnelObserved(appCtx, moduleApkPath);
            if (sharedObs) {
                hsSec = ops.getSharedTunnelLastHandshakeSec(appCtx);
            } else {
                WireGuardManager.TunnelStats st = ops.getLiveStats(appCtx, moduleApkPath);
                if (st != null) {
                    hsSec = st.lastHandshakeSec;
                    rx = st.rxBytes;
                    tx = st.txBytes;
                }
            }
        } catch (Throwable ignored) {
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        boolean hsOk = hsSec > 0L && Math.max(0L, nowSec - hsSec) < WireGuardManager.HANDSHAKE_HEALTHY_WINDOW_SEC;
        sObservedNoHsStartMs = hsOk ? 0L : SystemClock.elapsedRealtime();

        Snapshot okSnap = null;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (isEpochCancelled(ep) || ep != cur.opEpoch) {
                return;
            }
            okSnap = new Snapshot(
                    Phase.CONNECTED,
                    OpKind.NONE,
                    ep,
                    "",
                    profId,
                    profName,
                    port,
                    sharedObs,
                    false,
                    hsSec,
                    hsOk,
                    rx,
                    tx,
                    sObservedNoHsStartMs,
                    cur.verifyPhase,
                    cur.verifyResult,
                    cur.lastVerifyError,
                    null,
                    0L,
                    notice,
                    ep,
                    port,
                    profName,
                    createdNew
            );
            sSnapshot = okSnap;
        }
        dispatchSnapshot(okSnap);
        if (autoVerify) {
            triggerVerificationAsync(appCtx, moduleApkPath);
        }
    }

    private static void completeError(long ep, Context appCtx, String moduleApkPath, Throwable err) {
        final BridgeOps ops = sOps;
        boolean guarded = false;
        try {
            guarded = ops.isKillSwitchGuardActiveNow(appCtx, moduleApkPath);
        } catch (Throwable ignored) {
        }
        Snapshot errSnap = null;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (isEpochCancelled(ep) || ep != cur.opEpoch) {
                return;
            }
            errSnap = new Snapshot(
                    Phase.ERROR,
                    OpKind.NONE,
                    ep,
                    "",
                    "",
                    "",
                    0,
                    false,
                    guarded,
                    0L,
                    false,
                    0L,
                    0L,
                    0L,
                    VerifyPhase.IDLE,
                    null,
                    null,
                    err,
                    ep,
                    NoticeKind.NONE,
                    cur.noticeEpoch,
                    0,
                    "",
                    false
            );
            sSnapshot = errSnap;
        }
        dispatchSnapshot(errSnap);
    }

    private static void settleIfStillActiveCancelled(long ep, Context appCtx, String moduleApkPath) {
        boolean guarded = false;
        try {
            guarded = appCtx != null && sOps.isKillSwitchGuardActiveNow(appCtx, moduleApkPath);
        } catch (Throwable ignored) {
        }
        Snapshot settled = null;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.opEpoch == ep && cur.phase != Phase.CANCELLING) {
                long noticeEp = Math.max(cur.noticeEpoch + 1L, ep);
                settled = new Snapshot(
                        guarded ? Phase.KILL_SWITCH_GUARDED : Phase.IDLE,
                        OpKind.NONE,
                        ep,
                        "",
                        "",
                        "",
                        0,
                        false,
                        guarded,
                        0L,
                        false,
                        0L,
                        0L,
                        0L,
                        VerifyPhase.IDLE,
                        null,
                        null,
                        null,
                        0L,
                        NoticeKind.CANCELLED,
                        noticeEp,
                        0,
                        "",
                        false
                );
                sSnapshot = settled;
            }
        }
        if (settled != null) {
            dispatchSnapshot(settled);
        }
    }

    static void refreshSnapshotBlocking(Context appCtx, String moduleApkPath) {
        if (appCtx == null) {
            return;
        }
        synchronized (STATE_LOCK) {
            if (sSnapshot.isBusy()) {
                return;
            }
        }
        final BridgeOps ops = sOps;
        boolean active = false;
        boolean sharedObserved = false;
        boolean guarded = false;
        int port = 0;
        WireGuardManager.TunnelConfig connCfg = null;
        long hsSec = 0L;
        long rx = 0L;
        long tx = 0L;
        try {
            active = ops.isTunnelRunning(appCtx, moduleApkPath);
            sharedObserved = active && ops.isSharedTunnelObserved(appCtx, moduleApkPath);
            guarded = !active && ops.isKillSwitchGuardActiveNow(appCtx, moduleApkPath);
            port = active ? ops.getActivePort(appCtx, moduleApkPath) : 0;
            if (active && port > 0) {
                connCfg = ops.getConnectedProfile(appCtx, moduleApkPath);
                if (sharedObserved) {
                    hsSec = ops.getSharedTunnelLastHandshakeSec(appCtx);
                } else {
                    WireGuardManager.TunnelStats stats = ops.getLiveStats(appCtx, moduleApkPath);
                    if (stats != null) {
                        hsSec = stats.lastHandshakeSec;
                        rx = stats.rxBytes;
                        tx = stats.txBytes;
                    }
                }
            }
        } catch (Throwable ignored) {
            return;
        }

        Snapshot nextSnap = null;
        synchronized (STATE_LOCK) {
            Snapshot cur = sSnapshot;
            if (cur.isBusy()) {
                return;
            }
            if (cur.phase == Phase.ERROR && !active) {
                if (cur.killSwitchGuarded == guarded) {
                    return;
                }
            }
            if (active && port > 0) {
                long nowSec = System.currentTimeMillis() / 1000L;
                boolean hsOk = hsSec > 0L
                        && Math.max(0L, nowSec - hsSec) < WireGuardManager.HANDSHAKE_HEALTHY_WINDOW_SEC;
                if (hsOk) {
                    sObservedNoHsStartMs = 0L;
                    if (Math.max(0L, nowSec - hsSec) >= WireGuardManager.PROACTIVE_HANDSHAKE_NUDGE_AGE_SEC) {
                        ops.nudgeTunnelHandshakeAsync(appCtx, moduleApkPath, () -> refreshSnapshotAsync(appCtx, moduleApkPath));
                    }
                } else {
                    if (sObservedNoHsStartMs <= 0L) {
                        sObservedNoHsStartMs = SystemClock.elapsedRealtime();
                    }
                    ops.nudgeTunnelHandshakeAsync(appCtx, moduleApkPath, () -> refreshSnapshotAsync(appCtx, moduleApkPath));
                }
                String cid = connCfg != null && connCfg.id != null ? connCfg.id : cur.connectedProfileId;
                String cname = connCfg != null && connCfg.name != null ? connCfg.name : cur.connectedProfileName;
                nextSnap = new Snapshot(
                        Phase.CONNECTED,
                        OpKind.NONE,
                        cur.opEpoch,
                        "",
                        cid,
                        cname,
                        port,
                        sharedObserved,
                        false,
                        hsSec,
                        hsOk,
                        rx,
                        tx,
                        sObservedNoHsStartMs,
                        cur.verifyPhase,
                        cur.verifyResult,
                        cur.lastVerifyError,
                        null,
                        0L,
                        cur.noticeKind,
                        cur.noticeEpoch,
                        cur.noticePort,
                        cur.noticeName,
                        cur.noticeCreatedNew
                );
            } else {
                sObservedNoHsStartMs = 0L;
                Phase idlePhase = (cur.phase == Phase.ERROR)
                        ? Phase.ERROR
                        : (guarded ? Phase.KILL_SWITCH_GUARDED : Phase.IDLE);
                nextSnap = new Snapshot(
                        idlePhase,
                        OpKind.NONE,
                        cur.opEpoch,
                        "",
                        "",
                        "",
                        0,
                        false,
                        guarded,
                        0L,
                        false,
                        0L,
                        0L,
                        0L,
                        cur.verifyPhase,
                        cur.verifyResult,
                        cur.lastVerifyError,
                        cur.lastError,
                        cur.lastErrorEpoch,
                        cur.noticeKind,
                        cur.noticeEpoch,
                        cur.noticePort,
                        cur.noticeName,
                        cur.noticeCreatedNew
                );
            }
            if (snapshotsEqual(cur, nextSnap)) {
                return;
            }
            sSnapshot = nextSnap;
        }
        dispatchSnapshot(nextSnap);
    }

    private static boolean snapshotsEqual(Snapshot a, Snapshot b) {
        if (a == b) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        return a.phase == b.phase
                && a.opKind == b.opKind
                && a.opEpoch == b.opEpoch
                && a.activePort == b.activePort
                && a.sharedObserved == b.sharedObserved
                && a.killSwitchGuarded == b.killSwitchGuarded
                && a.handshakeSec == b.handshakeSec
                && a.handshakeHealthy == b.handshakeHealthy
                && a.rxBytes == b.rxBytes
                && a.txBytes == b.txBytes
                && a.verifyPhase == b.verifyPhase
                && a.lastErrorEpoch == b.lastErrorEpoch
                && a.noticeKind == b.noticeKind
                && a.noticeEpoch == b.noticeEpoch
                && a.targetProfileName.equals(b.targetProfileName)
                && a.connectedProfileId.equals(b.connectedProfileId)
                && a.connectedProfileName.equals(b.connectedProfileName);
    }

    private static long allocateNextEpochLocked() {
        long floor = CANCELLED_THROUGH_EPOCH.get();
        while (true) {
            long cur = OP_EPOCH.get();
            long next = Math.max(cur, floor) + 1L;
            if (OP_EPOCH.compareAndSet(cur, next)) {
                return next;
            }
            floor = CANCELLED_THROUGH_EPOCH.get();
        }
    }

    private static void advanceCancelFloor(long upToEpoch) {
        while (true) {
            long prev = CANCELLED_THROUGH_EPOCH.get();
            if (upToEpoch <= prev) {
                return;
            }
            if (CANCELLED_THROUGH_EPOCH.compareAndSet(prev, upToEpoch)) {
                return;
            }
        }
    }

    private static boolean isCancelledOrSuperseded(long ep, Throwable err) {
        if (isEpochCancelled(ep)) {
            return true;
        }
        Throwable cur = err;
        int depth = 0;
        while (cur != null && depth < 6) {
            if (cur instanceof WireGuardManager.OperationCancelledException) {
                return true;
            }
            String msg = cur.getMessage();
            if (msg != null) {
                String low = msg.toLowerCase();
                if (low.contains("tunnel operation cancelled")
                        || low.contains("tunnel startup cancelled")
                        || low.contains("context canceled")) {
                    return true;
                }
            }
            cur = cur.getCause();
            depth++;
        }
        return false;
    }

    private static void startPollingIfNeeded(Context ctx, String moduleApkPath) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        synchronized (STATE_LOCK) {
            sPollAppCtx = appCtx;
            sPollApkPath = moduleApkPath;
            if (sPollFuture != null && !sPollFuture.isCancelled() && !sPollFuture.isDone()) {
                return;
            }
            sPollFuture = STATS_EXEC.scheduleWithFixedDelay(() -> {
                Context pCtx = sPollAppCtx;
                String pApk = sPollApkPath;
                if (pCtx != null && !LISTENERS.isEmpty()) {
                    refreshSnapshotBlocking(pCtx, pApk);
                }
            }, 2000L, 2000L, TimeUnit.MILLISECONDS);
        }
    }

    private static void stopPolling() {
        synchronized (STATE_LOCK) {
            if (sPollFuture != null) {
                sPollFuture.cancel(false);
                sPollFuture = null;
            }
        }
    }

    private static void pruneDeadListenersLocked() {
        for (WeakReference<Listener> ref : LISTENERS) {
            if (ref.get() == null) {
                LISTENERS.remove(ref);
            }
        }
    }

    private static void dispatchSnapshot(final Snapshot snapshot) {
        sUiDispatcher.post(() -> {
            for (WeakReference<Listener> ref : LISTENERS) {
                Listener listener = ref.get();
                if (listener == null) {
                    LISTENERS.remove(ref);
                    continue;
                }
                try {
                    listener.onStateChanged(snapshot);
                } catch (Throwable ignored) {
                }
            }
        });
    }

    // Package-private test hook for deterministic JUnit execution without Android Framework / JNI.
    static void resetForTests(BridgeOps customOps, UiDispatcher customUi) {
        stopPolling();
        drainExecutorForTests(STATS_EXEC);
        drainExecutorForTests(OPS_EXEC);
        drainExecutorForTests(CANCEL_EXEC);
        drainExecutorForTests(VERIFY_EXEC);
        LISTENERS.clear();
        synchronized (STATE_LOCK) {
            OP_EPOCH.set(0L);
            CANCELLED_THROUGH_EPOCH.set(0L);
            VERIFY_EPOCH.set(0L);
            sConsumedNoticeEpoch = 0L;
            sObservedNoHsStartMs = 0L;
            sPendingCancelLatch = null;
            sOps = customOps != null ? customOps : DEFAULT_BRIDGE_OPS;
            sUiDispatcher = customUi != null ? customUi : DEFAULT_UI_DISPATCHER;
            sSnapshot = Snapshot.empty();
        }
    }

    private static void drainExecutorForTests(ExecutorService exec) {
        if (exec == null || exec.isShutdown()) {
            return;
        }
        try {
            exec.submit(() -> {
            }).get(2, TimeUnit.SECONDS);
        } catch (Throwable ignored) {
        }
    }
}
