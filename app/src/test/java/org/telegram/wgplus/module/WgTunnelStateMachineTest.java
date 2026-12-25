package org.telegram.wgplus.module;

import android.content.Context;

import org.junit.After;
import org.junit.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Deterministic JVM unit tests for {@link WgTunnelStateMachine} covering epoch cancellation,
 * double-tap coalescing, dismiss/reopen snapshot hydration, kill-switch settle, and verify races.
 */
public class WgTunnelStateMachineTest {

    private static final class FakeBridgeOps implements WgTunnelStateMachine.BridgeOps {
        final AtomicBoolean running = new AtomicBoolean(false);
        final AtomicBoolean killSwitchEnabled = new AtomicBoolean(false);
        final AtomicBoolean killSwitchGuarded = new AtomicBoolean(false);
        final AtomicInteger activePort = new AtomicInteger(0);
        final AtomicInteger startCalls = new AtomicInteger(0);
        final AtomicInteger cancelCalls = new AtomicInteger(0);
        final AtomicReference<WireGuardManager.TunnelConfig> connectedCfg = new AtomicReference<>();

        CountDownLatch dialStartedLatch;
        CountDownLatch releaseDialLatch;
        CountDownLatch cancelEnteredLatch;
        CountDownLatch releaseCancelLatch;
        CountDownLatch regStartedLatch;
        CountDownLatch releaseRegLatch;
        CountDownLatch verifyStartedLatch;
        CountDownLatch releaseVerifyLatch;

        volatile RuntimeException startException;
        volatile boolean ignoreCancelInDial = false;

        @Override
        public boolean isTunnelRunning(Context ctx, String apk) {
            return running.get();
        }

        @Override
        public boolean isSharedTunnelObserved(Context ctx, String apk) {
            return false;
        }

        @Override
        public boolean isKillSwitchGuardActiveNow(Context ctx, String apk) {
            return killSwitchGuarded.get();
        }

        @Override
        public boolean isKillSwitchEnabled(Context ctx) {
            return killSwitchEnabled.get();
        }

        @Override
        public int getActivePort(Context ctx, String apk) {
            return activePort.get();
        }

        @Override
        public WireGuardManager.TunnelConfig getConnectedProfile(Context ctx, String apk) {
            return connectedCfg.get();
        }

        @Override
        public WireGuardManager.TunnelConfig loadConfig(Context ctx) {
            WireGuardManager.TunnelConfig c = connectedCfg.get();
            if (c != null) {
                return c;
            }
            return makeCfg("p1", "WARP");
        }

        @Override
        public WireGuardManager.TunnelConfig selectProfile(Context ctx, String id) {
            return makeCfg(id, id);
        }

        @Override
        public WireGuardManager.TunnelStats getLiveStats(Context ctx, String apk) {
            WireGuardManager.TunnelStats s = new WireGuardManager.TunnelStats();
            s.lastHandshakeSec = System.currentTimeMillis() / 1000L;
            return s;
        }

        @Override
        public long getSharedTunnelLastHandshakeSec(Context ctx) {
            return 0L;
        }

        @Override
        public void nudgeTunnelHandshakeAsync(Context ctx, String apk, Runnable onUpdated) {
        }

        @Override
        public int startAndBindProfile(long epoch, Context ctx, WireGuardManager.TunnelConfig cfg, String apk, ClassLoader cl) throws Exception {
            startCalls.incrementAndGet();
            if (dialStartedLatch != null) {
                dialStartedLatch.countDown();
            }
            if (releaseDialLatch != null) {
                assertTrue("releaseDialLatch timed out", releaseDialLatch.await(3, TimeUnit.SECONDS));
            }
            if (startException != null) {
                throw startException;
            }
            if (!ignoreCancelInDial && WgTunnelStateMachine.isEpochCancelled(epoch)) {
                throw new WireGuardManager.OperationCancelledException();
            }
            running.set(true);
            activePort.set(48729);
            connectedCfg.set(cfg);
            return 48729;
        }

        @Override
        public WireGuardManager.QuickWarpResult quickConnectFreeWarp(long epoch, Context ctx, String apk, ClassLoader cl, boolean forceNew) throws Exception {
            if (regStartedLatch != null) {
                regStartedLatch.countDown();
            }
            if (releaseRegLatch != null) {
                assertTrue("releaseRegLatch timed out", releaseRegLatch.await(3, TimeUnit.SECONDS));
            }
            if (WgTunnelStateMachine.isEpochCancelled(epoch)) {
                throw new WireGuardManager.OperationCancelledException();
            }
            WireGuardManager.QuickWarpResult out = new WireGuardManager.QuickWarpResult();
            out.profile = makeCfg("warp-1", "Cloudflare Smart");
            out.localPort = 48729;
            out.createdNew = true;
            running.set(true);
            activePort.set(48729);
            connectedCfg.set(out.profile);
            return out;
        }

        @Override
        public int applyAwg15AndReconnect(long epoch, Context ctx, String apk, ClassLoader cl) throws Exception {
            if (WgTunnelStateMachine.isEpochCancelled(epoch)) {
                throw new WireGuardManager.OperationCancelledException();
            }
            running.set(true);
            activePort.set(48729);
            return 48729;
        }

        @Override
        public void cancelAndStop(long upToEpoch, Context ctx, String apk, ClassLoader cl) {
            cancelCalls.incrementAndGet();
            if (cancelEnteredLatch != null) {
                cancelEnteredLatch.countDown();
            }
            if (releaseCancelLatch != null) {
                try {
                    releaseCancelLatch.await(3, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                }
            }
            if (upToEpoch > 0L && WgTunnelStateMachine.hasEpochAdvancedBeyond(upToEpoch)) {
                return;
            }
            running.set(false);
            activePort.set(0);
            killSwitchGuarded.set(killSwitchEnabled.get());
            if (releaseDialLatch != null && !ignoreCancelInDial) {
                releaseDialLatch.countDown();
            }
            if (releaseRegLatch != null) {
                releaseRegLatch.countDown();
            }
        }

        @Override
        public WireGuardManager.TunnelVerifyResult verifyTunnel(Context ctx, String apk) throws Exception {
            if (verifyStartedLatch != null) {
                verifyStartedLatch.countDown();
            }
            if (releaseVerifyLatch != null) {
                assertTrue("releaseVerifyLatch timed out", releaseVerifyLatch.await(3, TimeUnit.SECONDS));
            }
            WireGuardManager.TunnelVerifyResult vr = new WireGuardManager.TunnelVerifyResult();
            vr.exitIp = "104.28.245.19";
            vr.countryCode = "IQ";
            vr.tunnelPingMs = 45L;
            vr.telegramDcReachable = true;
            vr.telegramDcPingMs = 46L;
            vr.udpCallsReady = true;
            vr.udpPingMs = 48L;
            return vr;
        }

        @Override
        public void cleanTransitionCaches(Context ctx) {
        }
    }

    private static WireGuardManager.TunnelConfig makeCfg(String id, String name) {
        WireGuardManager.TunnelConfig c = new WireGuardManager.TunnelConfig();
        c.id = id;
        c.name = name;
        c.endpoint = "162.159.192.1:2408";
        c.publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
        return c;
    }

    private static final Context MOCK_CTX = new android.app.Application();

    @After
    public void tearDown() {
        WgTunnelStateMachine.resetForTests(null, null);
    }

    private static void awaitSnapshot(long timeoutMs, java.util.function.Predicate<WgTunnelStateMachine.Snapshot> pred) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (pred.test(WgTunnelStateMachine.getSnapshot())) {
                return;
            }
            Thread.sleep(10L);
        }
        assertTrue("Timed out waiting for snapshot condition; latest phase=" + WgTunnelStateMachine.getSnapshot().phase,
                pred.test(WgTunnelStateMachine.getSnapshot()));
    }

    @Test
    public void testConnectSuccessTransitionsToConnected() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "CF"), false, false);
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED && s.verifyPhase == WgTunnelStateMachine.VerifyPhase.SUCCESS);

        WgTunnelStateMachine.Snapshot snap = WgTunnelStateMachine.getSnapshot();
        assertEquals(48729, snap.activePort);
        assertEquals("p1", snap.connectedProfileId);
        assertFalse(WgTunnelStateMachine.isBusy());
    }

    @Test
    public void testConnectErrorSetsLastErrorEpochAndAcknowledgeClears() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.startException = new IllegalStateException("handshake_timeout");
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "Broken"), false, false);
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.ERROR);

        WgTunnelStateMachine.Snapshot errSnap = WgTunnelStateMachine.getSnapshot();
        assertNotNull(errSnap.lastError);
        assertTrue(errSnap.lastErrorEpoch > 0L);
        assertEquals(WgTunnelStateMachine.VerifyPhase.IDLE, errSnap.verifyPhase);
        assertNull(errSnap.lastVerifyError);

        WgTunnelStateMachine.acknowledgeError(errSnap.lastErrorEpoch + 99L);
        assertEquals(WgTunnelStateMachine.Phase.ERROR, WgTunnelStateMachine.getSnapshot().phase);

        WgTunnelStateMachine.acknowledgeError(errSnap.lastErrorEpoch);
        assertEquals(WgTunnelStateMachine.Phase.IDLE, WgTunnelStateMachine.getSnapshot().phase);
        assertNull(WgTunnelStateMachine.getSnapshot().lastError);
    }

    @Test
    public void testCancelMidConnectingPreventsZombieTunnel() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        ops.ignoreCancelInDial = true; // Simulate slow native dial finishing slightly after cancel.
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "SlowPeer"), false, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));
        assertEquals(WgTunnelStateMachine.Phase.CONNECTING, WgTunnelStateMachine.getSnapshot().phase);

        WgTunnelStateMachine.cancelOperation(MOCK_CTX, null, null);
        // Unblock late dial completion after cancel already happened.
        ops.releaseDialLatch.countDown();
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.IDLE);

        // Give OPS_EXEC a moment to discard the late dial completion cleanly.
        Thread.sleep(50L);
        assertEquals(WgTunnelStateMachine.Phase.IDLE, WgTunnelStateMachine.getSnapshot().phase);
        assertFalse(ops.running.get());
        assertTrue(ops.cancelCalls.get() >= 2);
    }

    @Test
    public void testCancelDuringWarpProvisioningSettlesToIdle() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.regStartedLatch = new CountDownLatch(1);
        ops.releaseRegLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startQuickWarp(MOCK_CTX, null, null, true);
        assertTrue(ops.regStartedLatch.await(2, TimeUnit.SECONDS));
        assertEquals(WgTunnelStateMachine.Phase.PROVISIONING, WgTunnelStateMachine.getSnapshot().phase);

        WgTunnelStateMachine.cancelOperation(MOCK_CTX, null, null);
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.IDLE);
        assertNull(WgTunnelStateMachine.getSnapshot().lastError);
        assertFalse(ops.running.get());
    }

    @Test
    public void testRapidDoubleTapConnectCoalescesSameTarget() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        long ep1 = WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "Alpha"), false, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));
        long ep2 = WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "Alpha"), false, false);
        assertEquals(ep1, ep2);

        ops.releaseDialLatch.countDown();
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED);
        assertEquals(1, ops.startCalls.get());
    }

    @Test
    public void testDismissAndReopenHydratesInFlightConnectingAndFinalConnected() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        List<WgTunnelStateMachine.Phase> firstDialogPhases = new CopyOnWriteArrayList<>();
        WgTunnelStateMachine.Listener l1 = s -> firstDialogPhases.add(s.phase);
        WgTunnelStateMachine.addListener(l1, MOCK_CTX, null);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "CF"), false, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));
        assertTrue(firstDialogPhases.contains(WgTunnelStateMachine.Phase.CONNECTING));

        // Simulate user dismissing dialog during Connecting.
        WgTunnelStateMachine.removeListener(l1);

        // User immediately reopens dialog: second listener must hydrate CONNECTING, then transition to CONNECTED.
        List<WgTunnelStateMachine.Phase> reopenedPhases = new CopyOnWriteArrayList<>();
        WgTunnelStateMachine.Listener l2 = s -> reopenedPhases.add(s.phase);
        WgTunnelStateMachine.addListener(l2, MOCK_CTX, null);
        assertEquals(WgTunnelStateMachine.Phase.CONNECTING, reopenedPhases.get(0));

        ops.releaseDialLatch.countDown();
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED
                && reopenedPhases.contains(WgTunnelStateMachine.Phase.CONNECTED));
        assertTrue(reopenedPhases.contains(WgTunnelStateMachine.Phase.CONNECTED));
        WgTunnelStateMachine.removeListener(l2);
    }

    @Test
    public void testIsBusyCoversAllInFlightPhasesOnly() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        assertFalse(WgTunnelStateMachine.isBusy());
        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "CF"), false, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));
        assertTrue(WgTunnelStateMachine.isBusy());

        ops.releaseDialLatch.countDown();
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED);
        assertFalse(WgTunnelStateMachine.isBusy());
    }

    @Test
    public void testStaleVerifyResultIgnoredAfterDisconnect() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.verifyStartedLatch = new CountDownLatch(1);
        ops.releaseVerifyLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.triggerVerificationAsync(MOCK_CTX, null);
        assertTrue(ops.verifyStartedLatch.await(2, TimeUnit.SECONDS));
        assertEquals(WgTunnelStateMachine.VerifyPhase.LOADING, WgTunnelStateMachine.getSnapshot().verifyPhase);

        WgTunnelStateMachine.disconnect(MOCK_CTX, null, null);
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.IDLE);
        ops.releaseVerifyLatch.countDown();
        Thread.sleep(50L);

        assertEquals(WgTunnelStateMachine.VerifyPhase.IDLE, WgTunnelStateMachine.getSnapshot().verifyPhase);
        assertNull(WgTunnelStateMachine.getSnapshot().verifyResult);
    }

    @Test
    public void testKillSwitchCancelSettlesToGuarded() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.killSwitchEnabled.set(true);
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "CF"), false, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));
        WgTunnelStateMachine.cancelOperation(MOCK_CTX, null, null);
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.KILL_SWITCH_GUARDED);
        assertTrue(WgTunnelStateMachine.getSnapshot().killSwitchGuarded);
    }

    @Test
    public void testSwitchProfileTransitionsSwitchingToConnected() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p2", "ServerTwo"), true, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));
        WgTunnelStateMachine.Snapshot mid = WgTunnelStateMachine.getSnapshot();
        assertEquals(WgTunnelStateMachine.Phase.SWITCHING, mid.phase);
        assertEquals("ServerTwo", mid.targetProfileName);

        ops.releaseDialLatch.countDown();
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED);
        assertEquals("p2", WgTunnelStateMachine.getSnapshot().connectedProfileId);
    }

    @Test
    public void testCancelMidFlightDoesNotKillNewerEpochConnect() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        ops.dialStartedLatch = new CountDownLatch(1);
        ops.releaseDialLatch = new CountDownLatch(1);
        ops.cancelEnteredLatch = new CountDownLatch(1);
        ops.releaseCancelLatch = new CountDownLatch(1);
        ops.ignoreCancelInDial = true;
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p1", "First"), false, false);
        assertTrue(ops.dialStartedLatch.await(2, TimeUnit.SECONDS));

        WgTunnelStateMachine.cancelOperation(MOCK_CTX, null, null);
        assertTrue(ops.cancelEnteredLatch.await(2, TimeUnit.SECONDS));

        // Unblock ep=1 dial so OPS_EXEC advances toward ep=2 while CANCEL_EXEC is still inside cancelAndStop(1).
        ops.releaseDialLatch.countDown();
        ops.releaseDialLatch = null;
        ops.dialStartedLatch = null;

        long ep2 = WgTunnelStateMachine.startConnect(MOCK_CTX, null, null, makeCfg("p2", "Second"), false, false);
        assertTrue(ep2 > 1L);

        // ep=2 must stay CONNECTING until CANCEL_EXEC finishes cancelAndStop(1).
        Thread.sleep(40L);
        assertEquals(0, ops.startCalls.get() - 1);

        ops.releaseCancelLatch.countDown();
        awaitSnapshot(2500L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED && "p2".equals(s.connectedProfileId));
        assertTrue(ops.running.get());
        assertEquals(48729, WgTunnelStateMachine.getSnapshot().activePort);
    }

    @Test
    public void testNoticeAvailableWithoutDestructiveTheftAcrossListeners() throws Exception {
        FakeBridgeOps ops = new FakeBridgeOps();
        WgTunnelStateMachine.resetForTests(ops, Runnable::run);

        CopyOnWriteArrayList<WgTunnelStateMachine.NoticeKind> seenA = new CopyOnWriteArrayList<>();
        CopyOnWriteArrayList<WgTunnelStateMachine.NoticeKind> seenB = new CopyOnWriteArrayList<>();
        WgTunnelStateMachine.Listener la = s -> {
            if (s.noticeKind != WgTunnelStateMachine.NoticeKind.NONE) {
                seenA.add(s.noticeKind);
            }
        };
        WgTunnelStateMachine.Listener lb = s -> {
            if (s.noticeKind != WgTunnelStateMachine.NoticeKind.NONE) {
                seenB.add(s.noticeKind);
            }
        };
        WgTunnelStateMachine.addListener(la, MOCK_CTX, null);
        WgTunnelStateMachine.addListener(lb, MOCK_CTX, null);

        WgTunnelStateMachine.startQuickWarp(MOCK_CTX, null, null, true);
        awaitSnapshot(2000L, s -> s.phase == WgTunnelStateMachine.Phase.CONNECTED);

        assertTrue(seenA.contains(WgTunnelStateMachine.NoticeKind.QUICK_WARP));
        assertTrue(seenB.contains(WgTunnelStateMachine.NoticeKind.QUICK_WARP));
        WgTunnelStateMachine.removeListener(la);
        WgTunnelStateMachine.removeListener(lb);
    }
}
