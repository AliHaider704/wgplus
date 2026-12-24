package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.content.pm.Signature;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

/**
 * Stage 2 Session 4 (Wave 2A-2) regression suite covering hub lease failover,
 * WGP1 v2/v1 yield fallback, UU-B5/B6/A6/C2/C3 invariants, CERT_APPROVAL_REQUIRED
 * backoff, WgConfigCodec cache & lock-free executors, and Session 3 P2 fixes.
 */
public class WgHubFailoverTest {

    private static final class InMemoryPrefs implements SharedPreferences {
        final Map<String, Object> map = new ConcurrentHashMap<>();
        final AtomicInteger applyCount = new AtomicInteger(0);

        @Override
        public Map<String, ?> getAll() {
            return new HashMap<>(map);
        }

        @Override
        public String getString(String key, String defValue) {
            Object v = map.get(key);
            return v instanceof String ? (String) v : defValue;
        }

        @SuppressWarnings("unchecked")
        @Override
        public Set<String> getStringSet(String key, Set<String> defValues) {
            Object v = map.get(key);
            return v instanceof Set ? (Set<String>) v : defValues;
        }

        @Override
        public int getInt(String key, int defValue) {
            Object v = map.get(key);
            return v instanceof Integer ? (Integer) v : defValue;
        }

        @Override
        public long getLong(String key, long defValue) {
            Object v = map.get(key);
            return v instanceof Long ? (Long) v : defValue;
        }

        @Override
        public float getFloat(String key, float defValue) {
            Object v = map.get(key);
            return v instanceof Float ? (Float) v : defValue;
        }

        @Override
        public boolean getBoolean(String key, boolean defValue) {
            Object v = map.get(key);
            return v instanceof Boolean ? (Boolean) v : defValue;
        }

        @Override
        public boolean contains(String key) {
            return map.containsKey(key);
        }

        @Override
        public Editor edit() {
            return new Editor() {
                private final Map<String, Object> staged = new HashMap<>();
                private final Set<String> removals = new HashSet<>();
                private boolean clearFirst = false;

                @Override
                public Editor putString(String key, String value) {
                    if (value == null) removals.add(key);
                    else staged.put(key, value);
                    return this;
                }

                @Override
                public Editor putStringSet(String key, Set<String> values) {
                    if (values == null) removals.add(key);
                    else staged.put(key, new HashSet<>(values));
                    return this;
                }

                @Override
                public Editor putInt(String key, int value) {
                    staged.put(key, value);
                    return this;
                }

                @Override
                public Editor putLong(String key, long value) {
                    staged.put(key, value);
                    return this;
                }

                @Override
                public Editor putFloat(String key, float value) {
                    staged.put(key, value);
                    return this;
                }

                @Override
                public Editor putBoolean(String key, boolean value) {
                    staged.put(key, value);
                    return this;
                }

                @Override
                public Editor remove(String key) {
                    removals.add(key);
                    return this;
                }

                @Override
                public Editor clear() {
                    clearFirst = true;
                    return this;
                }

                private void flush() {
                    applyCount.incrementAndGet();
                    if (clearFirst) {
                        map.clear();
                    }
                    for (String k : removals) {
                        map.remove(k);
                    }
                    map.putAll(staged);
                }

                @Override
                public boolean commit() {
                    flush();
                    return true;
                }

                @Override
                public void apply() {
                    flush();
                }
            };
        }

        @Override
        public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
        }

        @Override
        public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
        }
    }

    private static final class StubContext extends ContextWrapper {
        private final String pkg;
        private final Map<String, InMemoryPrefs> prefsByName = new ConcurrentHashMap<>();

        StubContext(String pkg) {
            super(null);
            this.pkg = pkg;
        }

        @Override
        public Context getApplicationContext() {
            return this;
        }

        @Override
        public String getPackageName() {
            return pkg;
        }

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            return prefsByName.computeIfAbsent(name, k -> new InMemoryPrefs());
        }

        InMemoryPrefs getInMemoryPrefs(String name) {
            return prefsByName.computeIfAbsent(name, k -> new InMemoryPrefs());
        }
    }

    private static Path srcPath(String fileName) {
        Path p = Paths.get("src/main/java/org/telegram/wgplus/module", fileName);
        if (Files.exists(p)) {
            return p;
        }
        return Paths.get("app/src/main/java/org/telegram/wgplus/module", fileName);
    }

    private static String readSrc(String fileName) throws Exception {
        return new String(Files.readAllBytes(srcPath(fileName)), StandardCharsets.UTF_8);
    }

    @Before
    public void setUp() {
        WgConfigCodec.invalidateProfilesCache();
        WgSyncAndCreds.clearProviderApprovalRequired();
        BootContinuityReceiver.sQuickbootHandled.set(false);
        WgHealthAndContinuity.sPendingForceRecovery = false;
        WgKeystoreCrypto.resetForTest(null);
    }

    @After
    public void tearDown() {
        WgConfigCodec.invalidateProfilesCache();
        WgSyncAndCreds.clearProviderApprovalRequired();
        BootContinuityReceiver.sQuickbootHandled.set(false);
        WgHealthAndContinuity.sPendingForceRecovery = false;
        WgKeystoreCrypto.resetForTest(null);
    }

    @Test
    public void testMultiOwnerLeaseFailoverAndClearPreservesEpoch() {
        InMemoryPrefs prefs = new InMemoryPrefs();
        AtomicLong bootMs = new AtomicLong(1_000L);
        WgHubLeaseStore.BootClock clock = bootMs::get;

        long ep1 = WgHubLeaseStore.nextEpoch(prefs);
        assertEquals(1L, ep1);
        assertTrue(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, ep1, 10_000L, "sigA", true, clock));
        prefs.edit()
                .putInt("port", 48729)
                .putString("owner", "org.telegram.plus")
                .putString("sig", "sigA")
                .putString("socksPass", "enc:v1:abc")
                .apply();

        // Split-brain attempt by another client with equal or stale epoch must fail
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.messenger", 48730, ep1, 10_000L, "sigA", true, clock));
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.messenger", 48730, 0L, 10_000L, "sigA", true, clock));

        // Revoke epoch 1 and clear owner fields -> epoch & revokedEpoch MUST survive
        assertTrue(WgHubLeaseStore.revokeLease(prefs, ep1, clock));
        WgHubLeaseStore.clearSharedOwnerFieldsPreservingEpoch(prefs);
        assertFalse(prefs.contains("owner"));
        assertFalse(prefs.contains("port"));
        assertFalse(prefs.contains("socksPass"));
        assertFalse(prefs.contains(WgHubLeaseStore.PREF_OWNER_PKG));
        assertEquals(1L, prefs.getLong(WgHubLeaseStore.PREF_LEADER_EPOCH, 0L));
        assertEquals(1L, prefs.getLong(WgHubLeaseStore.PREF_REVOKED_EPOCH, 0L));

        // Re-claiming revoked epoch fails; nextEpoch advances monotonically to 2
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, 1L, 10_000L, "sigA", true, clock));
        long ep2 = WgHubLeaseStore.nextEpoch(prefs);
        assertEquals(2L, ep2);
        assertTrue(WgHubLeaseStore.claimLease(prefs, "org.telegram.messenger", 48729, ep2, 10_000L, "sigA", true, clock));

        // Old owner cannot renew under epoch 1 or 2
        assertFalse(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep1, 10_000L, true, clock));
        assertFalse(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep2, 10_000L, true, clock));
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.messenger", ep2, 10_000L, true, clock));
    }

    @Test
    public void testWgp1V2YieldVsV1FallbackAndExpiredTakeover() {
        assertFalse(WgHubElectionClient.probeCapabilitiesV2(48729, "pw", (p, pw, cmd, t) -> "ERR CMD"));
        assertTrue(WgHubElectionClient.probeCapabilitiesV2(48729, "pw", (p, pw, cmd, t) -> "OK WGP1 v2"));

        WgHubElectionClient.RpcResult v2Ok = WgHubElectionClient.yieldEpoch(
                48729, "pw", 5L, (p, pw, cmd, t) -> "OK YIELDED 5");
        assertTrue(v2Ok.ok);
        assertEquals(5L, v2Ok.epoch);
        assertFalse(WgSharedHubAndVoip.shouldFallbackToLegacyYield(v2Ok));

        WgHubElectionClient.RpcResult v1ErrCmd = WgHubElectionClient.yieldEpoch(
                48729, "pw", 5L, (p, pw, cmd, t) -> "ERR CMD");
        assertFalse(v1ErrCmd.ok);
        assertTrue(WgSharedHubAndVoip.shouldFallbackToLegacyYield(v1ErrCmd));

        WgHubElectionClient.RpcResult emptyResp = WgHubElectionClient.yieldEpoch(
                48729, "pw", 5L, (p, pw, cmd, t) -> "");
        assertFalse(emptyResp.ok);
        assertFalse(WgSharedHubAndVoip.shouldFallbackToLegacyYield(emptyResp));

        WgHubElectionClient.RpcResult staleErr = WgHubElectionClient.yieldEpoch(
                48729, "pw", 5L, (p, pw, cmd, t) -> "ERR STALE_EPOCH");
        assertFalse(WgSharedHubAndVoip.shouldFallbackToLegacyYield(staleErr));

        WgHubElectionClient.RpcResult authErr = WgHubElectionClient.yieldEpoch(
                48729, "pw", 5L, (p, pw, cmd, t) -> "ERR AUTH");
        assertFalse(WgSharedHubAndVoip.shouldFallbackToLegacyYield(authErr));

        WgHubElectionClient.RemoteLeaseStatus expired = WgHubElectionClient.queryLeaseStatus(
                48729, "pw",
                (p, pw, cmd, t) -> "OK {\"armed\":true,\"ownerId\":\"org.telegram.plus\",\"leaderEpoch\":3,\"remainingMs\":0,\"graceMs\":250,\"expired\":true,\"sendDrops\":2,\"bootTimeMs\":5000}");
        assertNotNull(expired);
        assertTrue(expired.armed && expired.expired);
        assertEquals(3L, expired.leaderEpoch);
    }

    @Test
    public void testUuB5KillSwitchFallbackNeverReturnsZero() {
        StubContext ctx = new StubContext("org.telegram.plus");
        ctx.getInMemoryPrefs(WireGuardManager.PREFS_NAME).edit()
                .putBoolean(WireGuardManager.KEY_KILL_SWITCH, true)
                .apply();
        // In unit-test JVM, libgojni cannot load -> both native guard calls fail -> MUST return RFC 863 port 9.
        int port = WgProxyBinder.enforceKillSwitchIfDisconnected(ctx, null, null);
        assertEquals(9, port);
    }

    @Test
    public void testUuB6SignerRejectionQuickbootAndProviderPostAuthInvariants() throws Exception {
        Signature sigA = new Signature(new byte[]{1, 2, 3});
        Signature sigB = new Signature(new byte[]{4, 5, 6});
        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerApi28(true, new Signature[]{sigA}));
        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerApi28(false, new Signature[]{sigA, sigB}));
        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerApi28(false, new Signature[0]));
        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerApi28(false, null));
        assertSame(sigA, KeepaliveStatusProvider.selectSingleActiveSignerApi28(false, new Signature[]{sigA}));

        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerLegacy(new Signature[]{sigA, sigB}));
        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerLegacy(new Signature[0]));
        assertNull(KeepaliveStatusProvider.selectSingleActiveSignerLegacy(null));
        assertSame(sigA, KeepaliveStatusProvider.selectSingleActiveSignerLegacy(new Signature[]{sigA}));

        assertTrue(BootContinuityReceiver.shouldAcceptQuickboot(0L));
        assertTrue(BootContinuityReceiver.shouldAcceptQuickboot(180_000L));
        assertFalse(BootContinuityReceiver.shouldAcceptQuickboot(180_001L));
        assertFalse(BootContinuityReceiver.shouldAcceptQuickboot(-1L));

        String provSrc = readSrc("KeepaliveStatusProvider.java");
        int callIdx = provSrc.indexOf("public Bundle call(");
        int dispatchIdx = provSrc.indexOf("private Bundle dispatchAuthorizedCall(", callIdx);
        assertTrue("call() and dispatchAuthorizedCall() must exist", callIdx > 0 && dispatchIdx > callIdx);
        String callBody = provSrc.substring(callIdx, dispatchIdx);
        int pos = 0;
        int grantCount = 0;
        while ((pos = callBody.indexOf("grantVisibilityToInstalledTargets(", pos)) >= 0) {
            grantCount++;
            String before = callBody.substring(0, pos);
            assertTrue("grantVisibility #" + grantCount + " in call() must appear strictly after auth check",
                    before.lastIndexOf("isPrivilegedCaller()") >= 0
                            || before.lastIndexOf("resolveVerifiedCallerPackage(ctx, arg)") >= 0);
            assertTrue("grantVisibility #" + grantCount + " in call() must run after clearCallingIdentity()",
                    before.lastIndexOf("Binder.clearCallingIdentity()") >= 0);
            pos += 10;
        }
        assertTrue("Expected at least 1 post-auth grantVisibility call inside call()", grantCount >= 1);
        int authIdx = callBody.indexOf("resolveVerifiedCallerPackage(ctx, arg)");
        int clearIdentIdx = callBody.indexOf("Binder.clearCallingIdentity()", authIdx);
        assertTrue("clearCallingIdentity must wrap post-auth dispatch", clearIdentIdx > authIdx);
        assertTrue("restoreCallingIdentity must be called",
                callBody.indexOf("Binder.restoreCallingIdentity(ident)", clearIdentIdx) > clearIdentIdx);
    }

    @Test
    public void testUuA6ForceRecoveryLatchAndUuC2C3Invariants() throws Exception {
        // Behavioral OR-latch test for sPendingForceRecovery
        assertFalse(WgHealthAndContinuity.consumePendingForceRecovery());
        WgHealthAndContinuity.latchForceRecovery(true);
        WgHealthAndContinuity.latchForceRecovery(false);
        assertTrue("forceRecovery=true must stay latched across subsequent false event",
                WgHealthAndContinuity.consumePendingForceRecovery());
        assertFalse("consume must atomically clear latch",
                WgHealthAndContinuity.consumePendingForceRecovery());

        String healthSrc = readSrc("WgHealthAndContinuity.java");
        assertTrue("hasActiveOsNetwork must reject captive portal", healthSrc.contains("NET_CAPABILITY_CAPTIVE_PORTAL"));
        assertTrue("unregisterNetworkWatchdog must clear sPendingForceRecovery", healthSrc.contains("sPendingForceRecovery = false;"));
        assertFalse("evaluateTunnelHealthAndFailover must use elapsedRealtime",
                healthSrc.contains("System.currentTimeMillis() - WireGuardManager.sLastSharedTunnelHeartbeatMs"));
        assertTrue("onAppForegroundStateChanged must use 15s grace", healthSrc.contains("15_000L, TimeUnit.MILLISECONDS"));

        String quotedErr = KeepaliveStatusProvider.buildErrorJson(false, new RuntimeException("bad \"quote\" \\slash\nline"));
        JSONObject parsed1 = new JSONObject(quotedErr);
        assertFalse(parsed1.has("ok"));
        assertEquals("bad \"quote\" \\slash\nline", parsed1.getString("error"));

        String okFalseErr = KeepaliveStatusProvider.buildErrorJson(true, new RuntimeException("boom"));
        JSONObject parsed2 = new JSONObject(okFalseErr);
        assertFalse(parsed2.getBoolean("ok"));
        assertEquals("boom", parsed2.getString("error"));
    }

    @Test
    public void testAtomicClaimRevokeEpochJumpAndRenamePreservation() throws Exception {
        InMemoryPrefs sp = new InMemoryPrefs();
        AtomicLong clockMs = new AtomicLong(5_000L);
        WgHubLeaseStore.BootClock clock = clockMs::get;

        // First claim with reqEpoch=0 allocates epoch 1
        WgHubLeaseStore.ClaimResult c1 = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, 0L, 10_000L, "sig1", "p1", "Main", "wg", "enc1", 100L, true, false, clock);
        assertTrue(c1.ok);
        assertTrue(c1.changed);
        assertEquals(1L, c1.leaderEpoch);

        // Competing reqEpoch=0 claim with allowPreempt=false MUST be rejected & winner prefs untouched
        WgHubLeaseStore.ClaimResult cLose = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.messenger", 48730, 0L, 10_000L, "sig2", "p2", "Other", "wg", "enc2", 200L, true, false, clock);
        assertFalse(cLose.ok);
        assertEquals("LEASE_HELD", cLose.errCode);
        assertEquals("org.telegram.plus", sp.getString("owner", ""));
        assertEquals(48729, sp.getInt("port", 0));

        // Long.MAX_VALUE epoch poisoning rejected (EPOCH_JUMP)
        WgHubLeaseStore.ClaimResult poison = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.messenger", 48730, Long.MAX_VALUE, 10_000L, "sig2", "p2", "Other", "wg", "enc2", 200L, true, true, clock);
        assertFalse(poison.ok);
        assertEquals("EPOCH_JUMP", poison.errCode);
        assertEquals(1L, sp.getLong(WgHubLeaseStore.PREF_LEADER_EPOCH, 0L));

        // Advance owner to epoch 2
        WgHubLeaseStore.ClaimResult c2 = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.messenger", 48729, 2L, 10_000L, "sig1", "p1", "Main", "wg", "enc1", 150L, true, true, clock);
        assertTrue(c2.ok);
        assertEquals(2L, c2.leaderEpoch);

        // Foreign non-takeover revoke rejected (NOT_OWNER)
        WgHubLeaseStore.RevokeResult foreignRev = WgHubLeaseStore.revokeAndClearIfAuthorized(
                sp, "org.telegram.plus", false, 2L, false, clock);
        assertFalse(foreignRev.ok);
        assertEquals("NOT_OWNER", foreignRev.errCode);
        assertEquals("org.telegram.messenger", sp.getString("owner", ""));

        // Stale-epoch revoke does NOT wipe active higher leader
        WgHubLeaseStore.RevokeResult staleRev = WgHubLeaseStore.revokeAndClearIfAuthorized(
                sp, "org.telegram.messenger", false, 1L, true, clock);
        assertFalse(staleRev.ok);
        assertFalse(staleRev.shouldYieldLocal);
        assertEquals("STALE_EPOCH", staleRev.errCode);
        assertEquals("org.telegram.messenger", sp.getString("owner", ""));

        // Epoch-poisoning revoke rejected
        WgHubLeaseStore.RevokeResult poisonRev = WgHubLeaseStore.revokeAndClearIfAuthorized(
                sp, "org.telegram.messenger", true, Long.MAX_VALUE, true, clock);
        assertFalse(poisonRev.ok);
        assertEquals("EPOCH_JUMP", poisonRev.errCode);

        // revokeAndClearIfOwnerAndEpochMatch must NOT wipe successor after epoch advanced
        assertFalse(WgHubLeaseStore.revokeAndClearIfOwnerAndEpochMatch(sp, "org.telegram.messenger", 1L, clock));
        assertFalse(WgHubLeaseStore.revokeAndClearIfOwnerAndEpochMatch(sp, "org.telegram.plus", 2L, clock));
        assertEquals("org.telegram.messenger", sp.getString("owner", ""));

        // clearIfOwnerAndPortMatches atomic guard (and advances PREF_REVOKED_EPOCH)
        assertFalse(WgHubLeaseStore.clearIfOwnerAndPortMatches(sp, "org.telegram.plus", 48729));
        assertFalse(WgHubLeaseStore.clearIfOwnerAndPortMatches(sp, "org.telegram.messenger", 48730));
        assertEquals("org.telegram.messenger", sp.getString("owner", ""));
        assertTrue(WgHubLeaseStore.clearIfOwnerAndPortMatches(sp, "org.telegram.messenger", 48729));
        assertFalse(sp.contains("owner"));
        assertEquals(2L, sp.getLong(WgHubLeaseStore.PREF_LEADER_EPOCH, 0L));
        assertEquals(2L, sp.getLong(WgHubLeaseStore.PREF_REVOKED_EPOCH, 0L));

        // Cross-owner reqEpoch == snap.leaderEpoch rejected after clear (REVOKED_EPOCH / EPOCH_ALIAS)
        WgHubLeaseStore.ClaimResult aliasAfterClear = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, 2L, 10_000L, "sig1", "p1", "Main", "wg", "enc1", 150L, true, true, clock);
        assertFalse(aliasAfterClear.ok);
        assertTrue("REVOKED_EPOCH".equals(aliasAfterClear.errCode) || "EPOCH_ALIAS".equals(aliasAfterClear.errCode));

        // Re-revoking an already-revoked empty lease must set shouldYieldLocal=false
        WgHubLeaseStore.RevokeResult reRev = WgHubLeaseStore.revokeAndClearIfAuthorized(
                sp, "org.telegram.messenger", true, 2L, true, clock);
        assertTrue(reRev.ok);
        assertFalse(reRev.shouldYieldLocal);

        // Cross-owner reqEpoch == snap.leaderEpoch rejected even after natural expiry (EPOCH_ALIAS)
        WgHubLeaseStore.ClaimResult c3 = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, 3L, 1_000L, "sig1", "p1", "Main", "wg", "enc1", 200L, true, false, clock);
        assertTrue(c3.ok);
        assertEquals(3L, c3.leaderEpoch);
        // allowPreempt=false with reqEpoch = current + 1 MUST be rejected while active (LEASE_HELD)
        WgHubLeaseStore.ClaimResult hijackNoPreempt = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.messenger", 48730, 4L, 10_000L, "sig2", "p2", "Other", "wg", "enc2", 200L, true, false, clock);
        assertFalse(hijackNoPreempt.ok);
        assertEquals("LEASE_HELD", hijackNoPreempt.errCode);
        // Advance clock past TTL + send grace so epoch 3 expires without revocation
        clockMs.addAndGet(5_000L);
        assertFalse(WgHubLeaseStore.claimLease(sp, "org.telegram.messenger", 48730, 3L, 10_000L, "sig2", true, clock));
        WgHubLeaseStore.ClaimResult aliasAfterExpire = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.messenger", 48730, 3L, 10_000L, "sig2", "p2", "Other", "wg", "enc2", 200L, true, true, clock);
        assertFalse(aliasAfterExpire.ok);
        assertEquals("EPOCH_ALIAS", aliasAfterExpire.errCode);

        // renewLocalOwnerLeaseIfDue: returns -1L when no epoch active, 1000L on transient IPC failure
        long prevLocalEp = WireGuardManager.sLocalHubLeaseEpoch;
        long prevRenewMs = WireGuardManager.sLastHubLeaseRenewBootMs;
        try {
            WireGuardManager.sLocalHubLeaseEpoch = 0L;
            StubContext tgCtx = new StubContext("org.telegram.plus");
            assertEquals(-1L, WgHubLeaseStore.renewLocalOwnerLeaseIfDue(tgCtx, null, true, true));

            WireGuardManager.sLocalHubLeaseEpoch = 7L;
            WireGuardManager.sLastHubLeaseRenewBootMs = 0L;
            // StubContext has no ContentResolver -> transient IPC failure -> returns 1_000L backoff
            assertEquals(1_000L, WgHubLeaseStore.renewLocalOwnerLeaseIfDue(tgCtx, null, true, true));
            assertTrue("sLastHubLeaseRenewBootMs must stay non-negative",
                    WireGuardManager.sLastHubLeaseRenewBootMs >= 0L);
        } finally {
            WireGuardManager.sLocalHubLeaseEpoch = prevLocalEp;
            WireGuardManager.sLastHubLeaseRenewBootMs = prevRenewMs;
        }

        // renameReplacing must NOT delete existing dst when rename fails (non-empty directory target)
        java.io.File tmpRoot = Files.createTempDirectory("wg_rename_safe_").toFile();
        java.io.File src = new java.io.File(tmpRoot, "src.tmp");
        java.io.File dstDir = new java.io.File(tmpRoot, "dst_dir");
        java.io.File child = new java.io.File(dstDir, "keep.txt");
        try {
            Files.write(src.toPath(), "new".getBytes(StandardCharsets.UTF_8));
            assertTrue(dstDir.mkdir());
            Files.write(child.toPath(), "keep".getBytes(StandardCharsets.UTF_8));
            assertFalse(WgKeystoreCrypto.renameReplacing(src, dstDir));
            assertTrue("existing dst must be preserved on rename failure", child.isFile());
        } finally {
            child.delete();
            dstDir.delete();
            src.delete();
            tmpRoot.delete();
        }
    }

    @Test
    public void testCertApprovalExponentialBackoffAndReset() {
        assertEquals(30_000L, WgSyncAndCreds.computeApprovalBackoffMs(1));
        assertEquals(60_000L, WgSyncAndCreds.computeApprovalBackoffMs(2));
        assertEquals(120_000L, WgSyncAndCreds.computeApprovalBackoffMs(3));
        assertEquals(300_000L, WgSyncAndCreds.computeApprovalBackoffMs(4));
        assertEquals(300_000L, WgSyncAndCreds.computeApprovalBackoffMs(99));

        WgSyncAndCreds.markProviderApprovalRequired("CERT_APPROVAL_REQUIRED");
        assertTrue(WgSyncAndCreds.isProviderApprovalRequired());
        assertTrue(WgSyncAndCreds.isInApprovalBackoff(0L));
        assertTrue(WgSyncAndCreds.isInApprovalBackoff(29_999L));
        assertFalse(WgSyncAndCreds.isInApprovalBackoff(30_000L));

        // Escalate 2nd deny -> 60s
        WgSyncAndCreds.markProviderApprovalRequired("CERT_APPROVAL_REQUIRED");
        assertTrue(WgSyncAndCreds.isInApprovalBackoff(59_999L));
        assertFalse(WgSyncAndCreds.isInApprovalBackoff(60_000L));

        StubContext ctx = new StubContext("org.telegram.plus");
        assertFalse(WgSyncAndCreds.syncPullSharedStateFromProvider(ctx, true));

        WgSyncAndCreds.clearProviderApprovalRequired();
        assertFalse(WgSyncAndCreds.isProviderApprovalRequired());
        assertFalse(WgSyncAndCreds.isInApprovalBackoff(0L));
    }

    @Test
    public void testConfigCodecCacheAndLockFreeGuardianExecutor() throws Exception {
        final AtomicBoolean failDecrypt = new AtomicBoolean(false);
        final AtomicInteger decryptCalls = new AtomicInteger(0);
        final SecretKey testKey = new SecretKeySpec("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8), "AES");
        WgKeystoreCrypto.setKeystoreDelegateForTest(new WgKeystoreCrypto.KeystoreDelegate() {
            @Override
            public boolean isAvailable() {
                return true;
            }

            @Override
            public SecretKey getOrCreateKey() {
                return testKey;
            }

            @Override
            public SecretKey loadKey() throws Exception {
                decryptCalls.incrementAndGet();
                if (failDecrypt.get()) {
                    throw new IllegalStateException("Keystore temporarily locked");
                }
                return testKey;
            }
        });

        String encPriv = WgKeystoreCrypto.encrypt("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        String json = "[{\"id\":\"p1\",\"name\":\"Test\",\"privateKey\":\"" + encPriv + "\",\"publicKey\":\"pub\",\"endpoint\":\"1.2.3.4:51820\"}]";

        List<WireGuardManager.TunnelConfig> first = WgConfigCodec.loadProfilesCached(json, true, false, false);
        assertEquals(1, first.size());
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", first.get(0).privateKey);
        int callsAfterFirst = decryptCalls.get();
        assertTrue(callsAfterFirst >= 1);

        // Mutating returned copy must not pollute cached instance
        first.get(0).name = "MUTATED";
        List<WireGuardManager.TunnelConfig> second = WgConfigCodec.loadProfilesCached(json, false, true, false);
        assertEquals(callsAfterFirst, decryptCalls.get());
        assertEquals("Test", second.get(0).name);
        assertFalse(second.get(0).enabled);
        assertTrue(second.get(0).routeCalls);
        assertNotSame(first.get(0), second.get(0));

        // Invalidation triggers fresh decrypt
        WgConfigCodec.invalidateProfilesCache();
        failDecrypt.set(true);
        List<WireGuardManager.TunnelConfig> failedLoad = WgConfigCodec.loadProfilesCached(json, true, true, false);
        assertEquals(1, failedLoad.size());
        assertEquals("", failedLoad.get(0).privateKey);

        // Must NOT have cached the failed decrypt!
        failDecrypt.set(false);
        List<WireGuardManager.TunnelConfig> recovered = WgConfigCodec.loadProfilesCached(json, true, true, false);
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", recovered.get(0).privateKey);

        // getGuardianExecutor() must not contend on WireGuardManager.class monitor
        final ScheduledExecutorService[] holder = new ScheduledExecutorService[1];
        synchronized (WireGuardManager.class) {
            Thread t = new Thread(() -> holder[0] = WireGuardManager.getGuardianExecutor(), "lock-free-exec-test");
            t.start();
            t.join(1000L);
            assertFalse("getGuardianExecutor() deadlocked on WireGuardManager.class monitor", t.isAlive());
        }
        assertNotNull(holder[0]);
    }

    @Test
    public void testSession3P2DecryptPreservationAndNoUnguardedApi26Calls() throws Exception {
        final AtomicBoolean failDecrypt = new AtomicBoolean(false);
        final SecretKey testKey = new SecretKeySpec("fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8), "AES");
        WgKeystoreCrypto.setKeystoreDelegateForTest(new WgKeystoreCrypto.KeystoreDelegate() {
            @Override
            public boolean isAvailable() {
                return true;
            }

            @Override
            public SecretKey getOrCreateKey() {
                return testKey;
            }

            @Override
            public SecretKey loadKey() throws Exception {
                if (failDecrypt.get()) {
                    throw new IllegalStateException("Keystore transient failure");
                }
                return testKey;
            }
        });

        StubContext ctx = new StubContext("org.telegram.wgplus.module");
        byte[] origMaster = WgSyncAndCreds.getOrCreateMasterMirrorKey(ctx);
        assertNotNull(origMaster);
        assertEquals(32, origMaster.length);
        String storedMasterEnc = ctx.getInMemoryPrefs(WireGuardManager.PREFS_NAME).getString(WgSyncAndCreds.KEY_MIRROR_MASTER_KEY_ENC, "");
        assertTrue(WgKeystoreCrypto.isEncryptedValue(storedMasterEnc));

        WgSyncAndCreds.recordAllowedSocksPass(ctx, "pass-one");
        String storedCsvEnc = ctx.getInMemoryPrefs(WireGuardManager.PREFS_NAME).getString(WireGuardManager.KEY_RECENT_SOCKS_PASSES_CSV, "");
        assertTrue(WgKeystoreCrypto.isEncryptedValue(storedCsvEnc));

        // Simulate transient decrypt failure: neither secret may be overwritten!
        failDecrypt.set(true);
        assertNull(WgSyncAndCreds.getOrCreateMasterMirrorKey(ctx));
        assertEquals(storedMasterEnc, ctx.getInMemoryPrefs(WireGuardManager.PREFS_NAME).getString(WgSyncAndCreds.KEY_MIRROR_MASTER_KEY_ENC, ""));

        WgSyncAndCreds.recordAllowedSocksPass(ctx, "pass-two");
        assertEquals(storedCsvEnc, ctx.getInMemoryPrefs(WireGuardManager.PREFS_NAME).getString(WireGuardManager.KEY_RECENT_SOCKS_PASSES_CSV, ""));

        // Source-level guard across ALL main sources: zero unguarded java.nio.file / java.util.Base64 imports
        Path mainDir = srcPath("WgKeystoreCrypto.java").getParent();
        try (java.util.stream.Stream<Path> stream = Files.list(mainDir)) {
            List<Path> javaFiles = new java.util.ArrayList<>();
            stream.filter(p -> p.toString().endsWith(".java")).forEach(javaFiles::add);
            assertTrue("Expected Java sources in mainDir", javaFiles.size() > 10);
            for (Path p : javaFiles) {
                String name = p.getFileName().toString();
                String s = new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
                assertFalse(name + " must not import java.nio.file.", s.contains("import java.nio.file."));
                assertFalse(name + " must not import java.util.Base64", s.contains("import java.util.Base64"));
                assertFalse(name + " must not call Files.move", s.contains("Files.move"));
                assertFalse(name + " must not directly call Files.isSymbolicLink", s.contains("Files.isSymbolicLink"));
                assertFalse(name + " must not use StandardCopyOption", s.contains("StandardCopyOption"));
                assertFalse(name + " must not directly call java.util.Base64.", s.contains("java.util.Base64."));
            }
        }
        String dph = readSrc("DaemonProcessHelper.java");
        String wkc = readSrc("WgKeystoreCrypto.java");
        assertTrue("DaemonProcessHelper must explicitly close raw fd", dph.contains("android.system.Os.close(fd)"));
        assertTrue("WgKeystoreCrypto must explicitly close raw fd", wkc.contains("Os.close(fd)"));
        assertTrue("WgKeystoreCrypto must pass O_NOFOLLOW", wkc.contains("OsConstants.O_NOFOLLOW"));
    }

    @Test
    public void testSocksPassHashDeduplicatesRandomIvCiphertexts() {
        InMemoryPrefs sp = new InMemoryPrefs();
        AtomicLong clockMs = new AtomicLong(10_000L);
        WgHubLeaseStore.BootClock clock = clockMs::get;

        String plainPass = "s3cr3t-socks-pass";
        String hash = WgHubLeaseStore.computeSocksPassHash(plainPass);
        assertEquals(64, hash.length());
        assertEquals(hash, WgHubLeaseStore.computeSocksPassHash(plainPass));
        assertFalse(hash.contains(plainPass));

        WgHubLeaseStore.ClaimResult first = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, 0L, 10_000L, "sig1", "p1", "Main", "wg",
                "enc:v1:randomIvA", hash, 100L, true, false, clock);
        assertTrue(first.ok);
        assertTrue(first.changed);
        assertEquals(hash, sp.getString(WgHubLeaseStore.PREF_SOCKS_PASS_HASH, ""));
        assertFalse(plainPass.equals(sp.getString(WgHubLeaseStore.PREF_SOCKS_PASS_HASH, "")));

        // Same plaintext hash with different random-IV AES-GCM ciphertext MUST return changed == false
        WgHubLeaseStore.ClaimResult repeat = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, first.leaderEpoch, 10_000L, "sig1", "p1", "Main", "wg",
                "enc:v1:randomIvB", hash, 105L, true, false, clock);
        assertTrue(repeat.ok);
        assertFalse("Same socksPassHash with different ciphertext must not trigger changed=true", repeat.changed);

        // Actually changing the password hash MUST return changed == true
        String hash2 = WgHubLeaseStore.computeSocksPassHash("rotated-pass");
        WgHubLeaseStore.ClaimResult rotated = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, first.leaderEpoch, 10_000L, "sig1", "p1", "Main", "wg",
                "enc:v1:randomIvC", hash2, 110L, true, false, clock);
        assertTrue(rotated.ok);
        assertTrue(rotated.changed);
        assertEquals(hash2, sp.getString(WgHubLeaseStore.PREF_SOCKS_PASS_HASH, ""));

        // Empty socksPassHash must unconditionally remove stale PREF_SOCKS_PASS_HASH even when encPass is non-empty
        WgHubLeaseStore.ClaimResult clearedHash = WgHubLeaseStore.claimOrRegisterAtomic(
                sp, "org.telegram.plus", 48729, first.leaderEpoch, 10_000L, "sig1", "p1", "Main", "wg",
                "enc:v1:legacyOnly", "", 112L, true, false, clock);
        assertTrue(clearedHash.ok);
        assertFalse("Empty socksPassHash must remove stale stored hash", sp.contains(WgHubLeaseStore.PREF_SOCKS_PASS_HASH));

        // Clearing owner fields removes socksPassHash too
        assertTrue(WgHubLeaseStore.clearIfOwnerAndPortMatches(sp, "org.telegram.plus", 48729));
        assertFalse(sp.contains(WgHubLeaseStore.PREF_SOCKS_PASS_HASH));
    }

    @Test
    public void testYieldNeverDisarmsWhenPreFencedEpochPositive() {
        assertTrue(WgSharedHubAndVoip.shouldDisarmInsteadOfRevoke(0L, 0L));
        assertFalse("preFencedEpoch > 0 must revoke instead of disarming even when prevEpoch == 0",
                WgSharedHubAndVoip.shouldDisarmInsteadOfRevoke(0L, 7L));
        assertFalse(WgSharedHubAndVoip.shouldDisarmInsteadOfRevoke(5L, 0L));
        assertFalse(WgSharedHubAndVoip.shouldDisarmInsteadOfRevoke(5L, 9L));
    }

    @Test
    public void testSteadyStateRenewLeaseAvoidsDiskWritesAndPreservesSnapshot() {
        InMemoryPrefs prefs = new InMemoryPrefs();
        AtomicLong bootMs = new AtomicLong(1_000L);
        WgHubLeaseStore.BootClock clock = bootMs::get;

        long ep1 = WgHubLeaseStore.nextEpoch(prefs);
        assertTrue(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, ep1, 30_000L, "sigA", true, clock));
        assertEquals(1, prefs.applyCount.get());

        // t=13s: disk still has 18s remaining (>= ttlMs/2=15s), MUST skip disk flush
        bootMs.addAndGet(12_000L);
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep1, 30_000L, true, clock));
        assertEquals("Early steady-state renewLease must skip SharedPreferences write", 1, prefs.applyCount.get());
        assertEquals(bootMs.get() + 30_000L, WgHubLeaseStore.readSnapshot(prefs).expiresBootMs);

        // t=25s: disk only has 6s remaining (< ttlMs/2=15s), MUST checkpoint to disk for LMK safety
        bootMs.addAndGet(12_000L);
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep1, 30_000L, true, clock));
        assertEquals("Half-TTL checkpoint must persist to disk", 2, prefs.applyCount.get());
        assertEquals(bootMs.get() + 30_000L, prefs.getLong(WgHubLeaseStore.PREF_EXPIRES_BOOT_MS, 0L));

        // 5 more renewals at 12s cadence should cut disk writes in half (>= 50% reduction)
        for (int i = 0; i < 4; i++) {
            bootMs.addAndGet(12_000L);
            assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep1, 30_000L, true, clock));
        }
        assertTrue("Expected <= 4 disk writes across 6 renewals + 1 claim, got " + prefs.applyCount.get(),
                prefs.applyCount.get() <= 4);

        // Simulate provider process restart: clear volatile map; lease MUST still be active from checkpointed disk state
        WgHubLeaseStore.clearVolatileLeaseStatesForTest();
        assertTrue("Lease must survive provider restart via half-TTL disk checkpoint",
                WgHubLeaseStore.isLeaseActive(WgHubLeaseStore.readSnapshot(prefs), bootMs.get()));

        // BG -> FG TTL shrink must tighten expiresBootMs immediately and flush to disk
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep1, 10_000L, true, clock));
        assertEquals(bootMs.get() + 10_000L, WgHubLeaseStore.readSnapshot(prefs).expiresBootMs);

        // hsHealthy transition must persist immediately
        int beforeHsFlip = prefs.applyCount.get();
        bootMs.addAndGet(2_000L);
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep1, 10_000L, false, clock));
        assertEquals("hsHealthy transition must persist immediately", beforeHsFlip + 1, prefs.applyCount.get());
        assertFalse(WgHubLeaseStore.readSnapshot(prefs).hsHealthy);

        // Stale-epoch revoke must NOT drop active lease
        assertTrue(WgHubLeaseStore.revokeLease(prefs, ep1, clock));
        assertFalse(WgHubLeaseStore.isLeaseActive(WgHubLeaseStore.readSnapshot(prefs), bootMs.get()));

        long ep2 = WgHubLeaseStore.nextEpoch(prefs);
        assertTrue(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, ep2, 30_000L, "sigA", true, clock));
        bootMs.addAndGet(10_000L);
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", ep2, 30_000L, true, clock));
        long extendedExp = bootMs.get() + 30_000L;
        assertTrue(WgHubLeaseStore.revokeLease(prefs, ep1, clock));
        assertEquals("Stale revokeLease must not evict newer epoch volatile state",
                extendedExp, WgHubLeaseStore.readSnapshot(prefs).expiresBootMs);
    }

    @Test
    public void testBackgroundCadenceConstantsStayLowDrainWithoutRelaxingFg() {
        assertEquals(8_000L, WgSyncAndCreds.syncPullIntervalMs(true));
        assertEquals(300_000L, WgSyncAndCreds.syncPullIntervalMs(false));
        assertEquals(15_000L, WgSyncAndCreds.hookHeartbeatIntervalMs(true));
        assertEquals(300_000L, WgSyncAndCreds.hookHeartbeatIntervalMs(false));
        assertEquals(60_000L, WgHealthAndContinuity.ownerTunnelReportIntervalMs(true, 1L));
        assertEquals(180_000L, WgHealthAndContinuity.ownerTunnelReportIntervalMs(false, 1L));
        assertEquals(60_000L, WgHealthAndContinuity.ownerTunnelReportIntervalMs(false, 0L));
    }

    @Test
    public void testShouldAttemptUncontestedReclaimAndPreStartTtl() {
        assertTrue(WgHubLeaseStore.shouldAttemptUncontestedReclaim(47L, 47L, 45L));
        assertFalse(WgHubLeaseStore.shouldAttemptUncontestedReclaim(47L, 47L, 47L));
        assertFalse(WgHubLeaseStore.shouldAttemptUncontestedReclaim(47L, 48L, 45L));
        assertFalse(WgHubLeaseStore.shouldAttemptUncontestedReclaim(0L, 0L, 0L));
        assertTrue(WgHubLeaseStore.computePreStartLeaseTtlMs(true) >= WgHubLeaseStore.HUB_LEASE_BG_TTL_MS);
        assertTrue(WgHubLeaseStore.computePreStartLeaseTtlMs(false) >= WgHubLeaseStore.HUB_LEASE_BG_TTL_MS);
    }

    @Test
    public void testUncontestedReclaimAfterDozeExpiryPreservesMetadataAndRejectsContested() {
        InMemoryPrefs prefs = new InMemoryPrefs();
        AtomicLong bootMs = new AtomicLong(10_000L);
        WgHubLeaseStore.BootClock clock = bootMs::get;

        String passHash = WgHubLeaseStore.computeSocksPassHash("plain-pw");
        WgHubLeaseStore.ClaimResult initial = WgHubLeaseStore.claimOrRegisterAtomic(
                prefs, "org.telegram.plus", 48729, 0L, WgHubLeaseStore.HUB_LEASE_BG_TTL_MS,
                "sigWarp", "prof-1", "WARP", "user1", "ENC_PW", passHash,
                123456L, true, false, clock
        );
        assertTrue(initial.ok);

        // Advance past BG TTL (simulating Doze/App Freezer pause).
        bootMs.addAndGet(35_000L);
        assertFalse("Strict renewLease must still fail when expired",
                WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", initial.leaderEpoch,
                        WgHubLeaseStore.HUB_LEASE_BG_TTL_MS, true, clock));

        WgHubLeaseStore.ClaimResult reclaimed = WgHubLeaseStore.reclaimUncontestedLeaseLocal(
                prefs, "org.telegram.plus", initial.leaderEpoch,
                WgHubLeaseStore.HUB_LEASE_BG_TTL_MS, true, clock
        );
        assertTrue("Uncontested reclaim after expiry must succeed", reclaimed.ok);
        assertTrue("Reclaim must strictly advance leaderEpoch", reclaimed.leaderEpoch > initial.leaderEpoch);
        assertEquals(48729, prefs.getInt("port", -1));
        assertEquals("sigWarp", prefs.getString("sig", ""));
        assertEquals("prof-1", prefs.getString("profileId", ""));
        assertEquals("WARP", prefs.getString("profileName", ""));
        assertEquals("user1", prefs.getString("socksUser", ""));
        assertEquals("ENC_PW", prefs.getString("socksPass", ""));
        assertEquals(passHash, prefs.getString(WgHubLeaseStore.PREF_SOCKS_PASS_HASH, ""));
        assertEquals(123456L, prefs.getLong("lastHsSec", 0L));

        // Contested reclaim when another client holds an active lease must fail with LEASE_HELD.
        WgHubLeaseStore.ClaimResult rival = WgHubLeaseStore.claimOrRegisterAtomic(
                prefs, "org.telegram.messenger.web", 48729, reclaimed.leaderEpoch + 1,
                WgHubLeaseStore.HUB_LEASE_FG_TTL_MS, "sigWarp", "prof-1", "WARP",
                "user2", "ENC_PW2", WgHubLeaseStore.computeSocksPassHash("pw2"),
                123457L, true, true, clock
        );
        assertTrue(rival.ok);
        WgHubLeaseStore.ClaimResult rejected = WgHubLeaseStore.reclaimUncontestedLeaseLocal(
                prefs, "org.telegram.plus", reclaimed.leaderEpoch,
                WgHubLeaseStore.HUB_LEASE_BG_TTL_MS, true, clock
        );
        assertFalse(rejected.ok);

        // Revoked epoch must also reject uncontested reclaim.
        assertTrue(WgHubLeaseStore.revokeLease(prefs, rival.leaderEpoch, clock));
        WgHubLeaseStore.ClaimResult revokedReject = WgHubLeaseStore.reclaimUncontestedLeaseLocal(
                prefs, "org.telegram.messenger.web", rival.leaderEpoch,
                WgHubLeaseStore.HUB_LEASE_BG_TTL_MS, true, clock
        );
        assertFalse(revokedReject.ok);
    }

    @Test
    public void testPreStartLeaseClaimPortZeroBlocksSiblingAndUpgradesAtSameEpoch() {
        InMemoryPrefs prefs = new InMemoryPrefs();
        AtomicLong bootMs = new AtomicLong(5_000L);
        WgHubLeaseStore.BootClock clock = bootMs::get;

        WgHubLeaseStore.ClaimResult pre = WgHubLeaseStore.claimOrRegisterAtomic(
                prefs, "org.telegram.plus", 0, 0L, WgHubLeaseStore.computePreStartLeaseTtlMs(true),
                "sigM", "prof-m", "MASQUE", "u", "enc", "", 0L, false, false, clock
        );
        assertTrue(pre.ok);
        assertEquals(0, prefs.getInt("port", -1));

        // Sibling non-preempting claim must be blocked while pre-start lease is active.
        WgHubLeaseStore.ClaimResult sibling = WgHubLeaseStore.claimOrRegisterAtomic(
                prefs, "org.telegram.messenger.web", 0, 0L, WgHubLeaseStore.HUB_LEASE_BG_TTL_MS,
                "sigM", "prof-m", "MASQUE", "u2", "enc2", "", 0L, false, false, clock
        );
        assertFalse(sibling.ok);
        assertEquals("LEASE_HELD", sibling.errCode);

        // Upgrading port 0 -> 48729 at same epoch succeeds.
        WgHubLeaseStore.ClaimResult up = WgHubLeaseStore.claimOrRegisterAtomic(
                prefs, "org.telegram.plus", 48729, pre.leaderEpoch, WgHubLeaseStore.HUB_LEASE_FG_TTL_MS,
                "sigM", "prof-m", "MASQUE", "u", "enc", "", 100L, true, false, clock
        );
        assertTrue(up.ok);
        assertEquals(pre.leaderEpoch, up.leaderEpoch);
        assertEquals(48729, prefs.getInt("port", -1));
    }
}
