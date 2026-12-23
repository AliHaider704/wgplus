package org.telegram.wgplus.module;

import android.content.SharedPreferences;

import org.junit.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class WgHubLeaseAndElectionTest {

    private static final class InMemoryPrefs implements SharedPreferences {
        private final Map<String, Object> map = new ConcurrentHashMap<>();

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
                    staged.remove(key);
                    return this;
                }

                @Override
                public Editor clear() {
                    clearFirst = true;
                    staged.clear();
                    removals.clear();
                    return this;
                }

                @Override
                public boolean commit() {
                    if (clearFirst) map.clear();
                    for (String k : removals) map.remove(k);
                    map.putAll(staged);
                    return true;
                }

                @Override
                public void apply() {
                    commit();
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

    @Test
    public void testHubLeaseConstantsMatchGoSpec() {
        assertEquals(10_000L, WgHubLeaseStore.HUB_LEASE_FG_TTL_MS);
        assertEquals(3_500L, WgHubLeaseStore.HUB_LEASE_FG_RENEW_MS);
        assertEquals(30_000L, WgHubLeaseStore.HUB_LEASE_BG_TTL_MS);
        assertEquals(12_000L, WgHubLeaseStore.HUB_LEASE_BG_RENEW_MS);
        assertEquals(250L, WgHubLeaseStore.HUB_LEASE_SEND_GRACE_MS);
        assertEquals(86_400_000L, WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS);
    }

    @Test
    public void testLeaseClaimRenewRevokeFencingAndGrace() {
        InMemoryPrefs prefs = new InMemoryPrefs();
        AtomicLong clockMs = new AtomicLong(1_000L);
        WgHubLeaseStore.BootClock clock = clockMs::get;

        assertEquals(1L, WgHubLeaseStore.nextEpoch(prefs));

        // Reject invalid args
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, 0L, 10_000L, "sig", true, clock));
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, -1L, 10_000L, "sig", true, clock));
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, 1L, 0L, "sig", true, clock));
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, 1L, WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS + 1L, "sig", true, clock));
        assertFalse(WgHubLeaseStore.claimLease(prefs, "bad;pkg", 48729, 1L, 10_000L, "sig", true, clock));
        assertFalse(WgHubLeaseStore.revokeLease(prefs, 0L, clock));

        // Initial claim epoch 1 succeeds
        assertTrue(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, 1L, 10_000L, "ep|pub", true, clock));
        WgHubLeaseStore.LeaseSnapshot s1 = WgHubLeaseStore.readSnapshot(prefs);
        assertEquals("org.telegram.plus", s1.ownerPkg);
        assertEquals(48729, s1.port);
        assertEquals(1L, s1.leaderEpoch);
        assertEquals(11_000L, s1.expiresBootMs);
        assertTrue(WgHubLeaseStore.isLeaseActive(s1, 11_250L));
        assertFalse(WgHubLeaseStore.isLeaseActive(s1, 11_251L));

        // Different owner at same epoch must fail while active
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.messenger", 48729, 1L, 10_000L, "ep|pub", true, clock));
        // Wrong owner renew must fail
        assertFalse(WgHubLeaseStore.renewLease(prefs, "org.telegram.messenger", 1L, 10_000L, true, clock));
        // Valid owner renew extends expiry
        clockMs.set(5_000L);
        assertTrue(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", 1L, 10_000L, true, clock));
        assertEquals(15_000L, WgHubLeaseStore.readSnapshot(prefs).expiresBootMs);

        // Revoke epoch 1 clears active lease and blocks same-epoch re-claim
        assertTrue(WgHubLeaseStore.revokeLease(prefs, 1L, clock));
        WgHubLeaseStore.LeaseSnapshot rev = WgHubLeaseStore.readSnapshot(prefs);
        assertEquals("", rev.ownerPkg);
        assertEquals(0, rev.port);
        assertEquals(1L, rev.leaderEpoch);
        assertEquals(1L, rev.revokedEpoch);
        assertFalse(WgHubLeaseStore.isLeaseActive(rev, 5_000L));
        assertFalse(WgHubLeaseStore.claimLease(prefs, "org.telegram.plus", 48729, 1L, 10_000L, "ep|pub", true, clock));
        assertFalse(WgHubLeaseStore.renewLease(prefs, "org.telegram.plus", 1L, 10_000L, true, clock));

        // Higher epoch 2 claims cleanly
        assertEquals(2L, WgHubLeaseStore.nextEpoch(prefs));
        assertTrue(WgHubLeaseStore.claimLease(prefs, "org.telegram.messenger", 48729, 2L, 30_000L, "ep|pub", true, clock));

        // After expiry beyond 250ms grace, renew must fail
        clockMs.set(35_251L);
        assertFalse(WgHubLeaseStore.renewLease(prefs, "org.telegram.messenger", 2L, 30_000L, true, clock));
    }

    @Test
    public void testWgp1ElectionClientRpcsAndGuards() {
        AtomicReference<String> lastCmd = new AtomicReference<>("");
        WgHubElectionClient.Wgp1Transport transport = (port, pass, command, timeoutMs) -> {
            lastCmd.set(command);
            if ("CAPABILITIES".equals(command)) {
                return "OK WGP1 v2";
            }
            if ("LEASE_STATUS".equals(command)) {
                return "OK {\"armed\":true,\"ownerId\":\"org.telegram.plus\",\"leaderEpoch\":3,\"remainingMs\":9500,\"graceMs\":250,\"expired\":false,\"sendDrops\":2,\"bootTimeMs\":123456}";
            }
            if (command.startsWith("LEASE_CLAIM 4 ")) {
                return "OK 4 10000";
            }
            if (command.startsWith("LEASE_CLAIM 2 ")) {
                return "ERR STALE_EPOCH";
            }
            if (command.startsWith("LEASE_RENEW 4 ")) {
                return "OK 4 10000";
            }
            if ("YIELD_STATUS".equals(command)) {
                return "OK true 4";
            }
            if ("YIELD_EPOCH 5".equals(command)) {
                return "OK YIELDED 5";
            }
            if ("YIELD_EPOCH 3".equals(command)) {
                return "ERR STALE_EPOCH";
            }
            if (command.startsWith("SET_CORR ")) {
                return "OK";
            }
            return "ERR CMD";
        };

        assertTrue(WgHubElectionClient.probeCapabilitiesV2(48729, "pw", transport));
        assertFalse(WgHubElectionClient.probeCapabilitiesV2(48729, "pw", (p, pw, c, t) -> "OK WGP1 v1"));

        WgHubElectionClient.RemoteLeaseStatus st = WgHubElectionClient.queryLeaseStatus(48729, "pw", transport);
        assertNotNull(st);
        assertTrue(st.armed);
        assertEquals("org.telegram.plus", st.ownerId);
        assertEquals(3L, st.leaderEpoch);
        assertEquals(9500L, st.remainingMs);
        assertEquals(250L, st.graceMs);
        assertFalse(st.expired);
        assertEquals(2L, st.sendDrops);
        assertEquals(123456L, st.bootTimeMs);

        assertNull(WgHubElectionClient.queryLeaseStatus(48729, "pw", (p, pw, c, t) -> "ERR AUTH"));

        WgHubElectionClient.RpcResult cOk = WgHubElectionClient.claimLease(48729, "pw", 4L, 10_000L, "org.telegram.plus", transport);
        assertTrue(cOk.ok);
        assertEquals(4L, cOk.epoch);
        assertEquals(10_000L, cOk.ttlMs);

        WgHubElectionClient.RpcResult cStale = WgHubElectionClient.claimLease(48729, "pw", 2L, 10_000L, "org.telegram.plus", transport);
        assertFalse(cStale.ok);
        assertEquals("STALE_EPOCH", cStale.errCode);

        assertFalse(WgHubElectionClient.claimLease(48729, "pw", 0L, 10_000L, "org.telegram.plus", transport).ok);
        assertFalse(WgHubElectionClient.claimLease(48729, "pw", 4L, 0L, "org.telegram.plus", transport).ok);
        assertFalse(WgHubElectionClient.claimLease(48729, "pw", 4L, 10_000L, "bad pkg", transport).ok);

        assertTrue(WgHubElectionClient.renewLease(48729, "pw", 4L, 10_000L, transport).ok);

        WgHubElectionClient.YieldStatus ys = WgHubElectionClient.queryYieldStatus(48729, "pw", transport);
        assertNotNull(ys);
        assertTrue(ys.yielded);
        assertEquals(4L, ys.leaderEpoch);

        assertTrue(WgHubElectionClient.yieldEpoch(48729, "pw", 5L, transport).ok);
        assertEquals("STALE_EPOCH", WgHubElectionClient.yieldEpoch(48729, "pw", 3L, transport).errCode);
        assertFalse(WgHubElectionClient.yieldEpoch(48729, "pw", 0L, transport).ok);

        assertTrue(WgHubElectionClient.setCorrelationContext(48729, "pw", "ab cd\r\nef", 7L, transport));
        assertEquals("SET_CORR abcdef 7", lastCmd.get());
        assertTrue(WgHubElectionClient.setCorrelationContext(48729, "pw", "  ", 0L, transport));
        assertEquals("SET_CORR - 0", lastCmd.get());
        assertFalse(WgHubElectionClient.setCorrelationContext(48729, "pw", "x", -1L, transport));

        // Default transport validation guards
        assertEquals("ERR ARGS", WgHubElectionClient.sendDefault(0, "pw", "CAPABILITIES", 200));
        assertEquals("ERR ARGS", WgHubElectionClient.sendDefault(48729, "pw\r\nX", "CAPABILITIES", 200));
        assertEquals("ERR ARGS", WgHubElectionClient.sendDefault(48729, "pw with space", "CAPABILITIES", 200));
        assertEquals("ERR ARGS", WgHubElectionClient.sendDefault(48729, "pw\u0007ctrl", "CAPABILITIES", 200));
        assertEquals("ERR ARGS", WgHubElectionClient.sendDefault(48729, "pw", "CAPABILITIES\nINJECT", 200));
        assertEquals("abcdef", WgHubElectionClient.sanitizeCorrId("ab\u0000\u0007c\u001bd\u007fef"));
        String huge = String.join("", Collections.nCopies(520, "a"));
        assertEquals("ERR LINE_TOO_LONG", WgHubElectionClient.sendDefault(48729, "pw", huge, 200));
    }
}
