package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

/**
 * Pure JVM tests for multi-Telegram real-time sync hash/settings propagation,
 * per-app local connection isolation, canonical WGP1 signature matching,
 * module-only world-readable bundle guard, and channel-aware SpeedBooster tiering.
 */
public class WgSyncAndIsolationTest {

    private static final String PRIV_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    private static final String PUB_B64 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

    @After
    public void resetStaticTunnelState() {
        WireGuardManager.sUserManuallyStopped = false;
        WireGuardManager.clearSharedHubState();
        WireGuardManager.sCachedExternalSharedPort = -1;
        WireGuardManager.sLastSharedHubCheckMs = 0L;
        WireGuardManager.sSuppressSyncPush = false;
    }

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

    private static Context newFakeContext(final String packageName, final int[] worldReadableCalls) {
        final Map<String, SharedPreferences> prefsByName = new ConcurrentHashMap<>();
        return new ContextWrapper(null) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public String getPackageName() {
                return packageName;
            }

            @Override
            @SuppressWarnings("deprecation")
            public SharedPreferences getSharedPreferences(String name, int mode) {
                if (mode == Context.MODE_WORLD_READABLE && worldReadableCalls != null) {
                    worldReadableCalls[0]++;
                }
                return prefsByName.computeIfAbsent(name, k -> new InMemoryPrefs());
            }
        };
    }

    @Test
    public void testPerAppConnectionIsolationIgnoresSharedHubWhenStoppedLocally() {
        Context clientCtx = newFakeContext("org.telegram.messenger.web", null);
        Context moduleCtx = newFakeContext("org.telegram.wgplus.module", null);

        WireGuardManager.updateSharedHubClient(48729, "wg", "secretpass", 100L, true);
        WireGuardManager.sCachedExternalSharedPort = 48729;

        // Default desired state attaches cleanly when tunnel hub is active
        assertFalse(WireGuardManager.isExplicitlyDisconnectedLocally(clientCtx));
        assertTrue(WireGuardManager.isTunnelRunning(clientCtx, null));
        assertEquals(48729, WireGuardManager.getActivePort(clientCtx, null));
        assertEquals(48729, WgProxyBinder.getFastCachedProxyPortForHook(clientCtx));

        // Disconnecting App B sets local desired=false; it must stay isolated with port 0 (not 9 or 48729)
        WireGuardManager.setAppConnectedDesired(clientCtx, false);
        assertTrue(WireGuardManager.isExplicitlyDisconnectedLocally(clientCtx));
        assertFalse(WireGuardManager.isTunnelRunning(clientCtx, null));
        assertEquals(0, WireGuardManager.getActivePort(clientCtx, null));
        assertEquals(0, WgProxyBinder.getFastCachedProxyPortForHook(clientCtx));

        // Companion module itself never filters shared tunnel visibility
        WireGuardManager.setAppConnectedDesired(moduleCtx, false);
        assertFalse(WireGuardManager.isExplicitlyDisconnectedLocally(moduleCtx));

        // Kill Switch still enforces port 9 when explicitly enabled on a locally stopped client
        WireGuardManager.getPrefs(clientCtx).edit().putBoolean(WireGuardManager.KEY_KILL_SWITCH, true).commit();
        assertEquals(9, WgProxyBinder.getFastCachedProxyPortForHook(clientCtx));
    }

    @Test
    public void testSyncContentHashAndNonSecretSettingsImportPreserveLocalKeys() throws Exception {
        Context ctx = newFakeContext("org.telegram.plus", null);

        WireGuardManager.TunnelConfig initial = new WireGuardManager.TunnelConfig();
        initial.id = "cf-1";
        initial.name = "Cloudflare Smart";
        initial.privateKey = PRIV_B64;
        initial.publicKey = PUB_B64;
        initial.address = "172.16.0.2/32";
        initial.endpoint = "162.159.198.2:4500";
        initial.mtu = 1280;
        initial.transportMode = "auto";
        initial.stripingMode = "auto";
        WireGuardManager.persistProfilesLocked(
                WireGuardManager.getPrefs(ctx),
                Collections.singletonList(initial),
                "cf-1",
                true,
                true
        );
        WireGuardManager.setAppConnectedDesired(ctx, false);
        WireGuardManager.getPrefs(ctx).edit().putLong(WireGuardManager.KEY_SHARED_STATE_REV, 5L).commit();

        JSONObject root1 = new JSONObject(WgSyncAndCreds.exportSharedSyncBundleJson(ctx, true));
        String h1 = root1.optString("syncHash", "");
        assertFalse(h1.isEmpty());

        // Redacted XSharedPreferences fallback at same stateRev=5 with changed UI/settings/transport
        JSONObject nonSecretUpdate = new JSONObject(WgSyncAndCreds.exportSharedSyncBundleJson(ctx, false));
        nonSecretUpdate.put("stateRev", 5L);
        nonSecretUpdate.put("hasSecrets", false);
        nonSecretUpdate.put("dohEnabled", false);
        nonSecretUpdate.put("smartKeepalive", true);
        nonSecretUpdate.put("uiLang", "ar");
        nonSecretUpdate.put("uiDark", 0);
        JSONArray profArr = nonSecretUpdate.getJSONArray("profiles");
        profArr.getJSONObject(0).put("transportMode", "masque");
        profArr.getJSONObject(0).put("stripingMode", "single");
        String h2 = WgSyncAndCreds.computeSyncContentHash(nonSecretUpdate);
        assertNotEquals(h1, h2);
        nonSecretUpdate.put("syncHash", h2);

        long resRev = WgSyncAndCreds.importSharedSyncBundleJson(ctx, nonSecretUpdate.toString(), true);
        assertEquals(5L, resRev);

        // Non-secret settings & metadata updated, local privateKey preserved, local disconnect preserved
        assertFalse(WireGuardManager.isDohEnabled(ctx));
        assertTrue(WireGuardManager.isSmartKeepaliveEnabled(ctx));
        assertTrue(WireGuardManager.isArabic(ctx));
        assertFalse(WireGuardManager.isDarkTheme(ctx));
        assertTrue(WireGuardManager.isExplicitlyDisconnectedLocally(ctx));

        List<WireGuardManager.TunnelConfig> after = WireGuardManager.loadProfiles(ctx);
        assertEquals(1, after.size());
        assertEquals(PRIV_B64, after.get(0).privateKey);
        assertEquals("masque", after.get(0).transportMode);
        assertEquals("single", after.get(0).stripingMode);
    }

    @Test
    public void testCanonicalWgp1ProfileSigMatchesAcrossFourAndTwoPartFormats() {
        String fullFourPart = "162.159.198.2:4500|" + PUB_B64 + "|auto|auto";
        String goTwoPart = "162.159.198.2:4500|" + PUB_B64;
        String canonicalHash = "HASH:" + WgSyncAndCreds.computeProfileSigHash(goTwoPart);

        assertEquals(goTwoPart, WgSharedHubAndVoip.extractCanonicalProfileSig(fullFourPart));
        assertTrue(WgSharedHubAndVoip.wgp1ProfileSigMatches(null, fullFourPart, goTwoPart));
        assertTrue(WgSharedHubAndVoip.wgp1ProfileSigMatches(null, goTwoPart, fullFourPart));
        assertTrue(WgSharedHubAndVoip.wgp1ProfileSigMatches(null, fullFourPart, canonicalHash));
        assertFalse(WgSharedHubAndVoip.wgp1ProfileSigMatches(null, fullFourPart, "162.159.198.2:4500|OTHERKEY"));
        assertFalse(WgSharedHubAndVoip.wgp1ProfileSigMatches(null, fullFourPart, "HASH:deadbeef0000"));
    }

    @Test
    public void testPublishWorldReadableSyncBundleIsGuardedToModuleProcessOnly() {
        int[] worldCalls = new int[]{0};
        Context clientCtx = newFakeContext("org.telegram.plus", worldCalls);
        WgSyncAndCreds.publishWorldReadableSyncBundle(clientCtx);
        assertEquals(0, worldCalls[0]);

        Context moduleCtx = newFakeContext("org.telegram.wgplus.module", worldCalls);
        WgSyncAndCreds.publishWorldReadableSyncBundle(moduleCtx);
        assertEquals(1, worldCalls[0]);
    }

    @Test
    public void testSpeedBoosterAdaptiveSingleChannelCloudflareCapsConnectionsOnlyWhenSingleChannel() {
        WgSpeedBooster.SpeedTierProfile singlePrem = WgSpeedBooster.resolveTierProfile(true, false, true);
        assertEquals(2, singlePrem.downloadConnectionsCount);
        assertEquals(2, singlePrem.uploadConnectionsCount);
        assertEquals(6, singlePrem.maxDownloadRequests);
        assertEquals(12, singlePrem.maxDownloadRequestsBig);
        assertEquals(6, singlePrem.uploadMaxRequests);

        WgSpeedBooster.SpeedTierProfile stripedPrem = WgSpeedBooster.resolveTierProfile(true, false, false);
        assertEquals(4, stripedPrem.downloadConnectionsCount);
        assertEquals(4, stripedPrem.uploadConnectionsCount);
        assertEquals(24, stripedPrem.maxDownloadRequestsBig);
    }

    @Test
    public void testDesyncSuppressedWhenHostHealthyAndExponentialBackoffWhenDegraded() {
        WgHealthAndContinuity.resetDesyncTrackingForTest();

        String healthySummary = "acc0=Connected(3), acc1=Connected(3) | SharedConfig(enabled=true, calls=true, addr=127.0.0.1:48729, avail=true, chk=false)";
        String degradedConnProxy = "acc0=ConnProxy(5) | SharedConfig(enabled=true, calls=true, addr=127.0.0.1:48729, avail=false, chk=true)";
        String disabledProxy = "acc0=Connected(3) | SharedConfig(enabled=false, calls=true, addr=127.0.0.1:48729)";

        assertFalse(WgHealthAndContinuity.isTelegramProxySummaryDegraded(healthySummary, 48729));
        assertTrue(WgHealthAndContinuity.isTelegramProxySummaryDegraded(degradedConnProxy, 48729));
        assertTrue(WgHealthAndContinuity.isTelegramProxySummaryDegraded(disabledProxy, 48729));
        assertFalse(WgHealthAndContinuity.isTelegramProxySummaryDegraded("n/a (standalone)", 48729));

        // Healthy host ignores external client auth rejects without destructive reset
        assertEquals(0, WgHealthAndContinuity.evaluateDesyncRecoveryAction(false, 12L, 1_000L));
        String audit1 = WgHealthAndContinuity.getDesyncAuditSummary();
        assertTrue(audit1.contains("resets=0"));
        assertTrue(audit1.contains("suppressedHealthy=1"));
        assertTrue(audit1.contains("externalRejects=12"));

        // Degraded host executes reset with exponential backoff: 60s -> 180s -> 450s -> 900s
        assertEquals(1, WgHealthAndContinuity.evaluateDesyncRecoveryAction(true, 4L, 1_000L));
        assertTrue(WgHealthAndContinuity.getDesyncAuditSummary().contains("backoffMs=60000"));
        assertEquals(-1, WgHealthAndContinuity.evaluateDesyncRecoveryAction(true, 4L, 30_000L));

        assertEquals(1, WgHealthAndContinuity.evaluateDesyncRecoveryAction(true, 4L, 62_000L));
        assertTrue(WgHealthAndContinuity.getDesyncAuditSummary().contains("backoffMs=180000"));

        assertEquals(1, WgHealthAndContinuity.evaluateDesyncRecoveryAction(true, 4L, 250_000L));
        assertTrue(WgHealthAndContinuity.getDesyncAuditSummary().contains("backoffMs=450000"));

        assertEquals(1, WgHealthAndContinuity.evaluateDesyncRecoveryAction(true, 4L, 710_000L));
        assertTrue(WgHealthAndContinuity.getDesyncAuditSummary().contains("backoffMs=900000"));

        // Healthy period >= 5m resets consecutive backoff
        WgHealthAndContinuity.noteHealthyDesyncResetIfElapsed(800_000L);
        WgHealthAndContinuity.noteHealthyDesyncResetIfElapsed(1_110_000L);
        String afterHeal = WgHealthAndContinuity.getDesyncAuditSummary();
        assertTrue(afterHeal.contains("consec=0"));
        assertTrue(afterHeal.contains("backoffMs=0"));
        WgHealthAndContinuity.resetDesyncTrackingForTest();
    }

    @Test
    public void testDiagnosticsRedactionPreservesCountsAndUnwrapsExceptionsAndCompactsLogs() {
        String mixed = "badPass=0 socksBadPassword=0 socksAuth=true socksAuthReject=5 socksPass=mySec123 PrivateKey=" + PRIV_B64;
        String clean = WgDiagnosticsLog.sanitize(mixed);
        assertTrue(clean.contains("badPass=0"));
        assertTrue(clean.contains("socksBadPassword=0"));
        assertTrue(clean.contains("socksAuth=true"));
        assertTrue(clean.contains("socksAuthReject=5"));
        assertFalse("Must never produce double equals ==[REDACTED]", clean.contains("==[REDACTED]"));
        assertFalse(clean.contains("mySec123"));
        assertFalse(clean.contains(PRIV_B64));

        Throwable wrapped = new java.lang.reflect.InvocationTargetException(
                new IllegalStateException("outer_fail", new java.io.IOException("inner_io"))
        );
        String formattedEx = WgDiagnosticsLog.formatThrowableSummary(wrapped);
        assertTrue(formattedEx.contains("IllegalStateException: outer_fail"));
        assertTrue(formattedEx.contains("Caused by: java.io.IOException: inner_io"));
        assertTrue(formattedEx.contains("@ "));

        WgDiagnosticsLog.clear();
        WgDiagnosticsLog.record("TUNNEL", "DIAL_FAIL", "timed out");
        WgDiagnosticsLog.record("TUNNEL", "DIAL_FAIL", "timed out");
        WgDiagnosticsLog.record("TUNNEL", "DIAL_FAIL", "timed out");
        WgDiagnosticsLog.record("TUNNEL", "CONNECTED", "ok");

        List<String> errs = WgDiagnosticsLog.compactLogLines(WgDiagnosticsLog.snapshotErrorEvents());
        assertEquals(1, errs.size());
        assertTrue(errs.get(0).contains("(x3, last"));

        Context ctx = newFakeContext("org.telegram.messenger.web", null);
        WireGuardManager.TunnelConfig cfg = new WireGuardManager.TunnelConfig();
        cfg.id = "cf-1";
        cfg.name = "Cloudflare Smart";
        cfg.privateKey = PRIV_B64;
        cfg.publicKey = PUB_B64;
        cfg.endpoint = "162.159.198.2:4500";
        cfg.mtu = 1280;
        WireGuardManager.persistProfilesLocked(
                WireGuardManager.getPrefs(ctx),
                Collections.singletonList(cfg),
                "cf-1",
                true,
                true
        );

        String report = WgDiagnosticsLog.buildFullDiagnosticReport(ctx, null);
        assertTrue(report.contains("Profile Inventory (1)"));
        assertTrue(report.contains("Runtime & Memory"));
        assertTrue(report.contains("Desync Audit"));
        assertTrue(report.contains("Sync & IPC Security"));
        assertTrue(report.contains("Daemon & Root Audit"));
        assertTrue(report.contains("Proxy Binder Audit"));
        assertTrue(report.contains("Android Errors & Warnings ("));
        assertTrue(report.contains("DIAL_FAIL"));
        assertTrue(report.contains("(x3, last"));
        assertFalse("PrivateKey must never leak in report", report.contains(PRIV_B64));
        assertFalse("Public endpoint must never leak in report", report.contains("162.159.198.2"));
    }

    @Test
    public void testDaemonSingletonLifecycleAndSupersedingRefresh() {
        assertTrue(DaemonProcessHelper.isSupersededContentCallOutput("Result: Bundle[{registered=false, superseded=true}]"));
        assertFalse(DaemonProcessHelper.isSupersededContentCallOutput("Result: Bundle[{registered=true, token=abc}]"));
        assertFalse(DaemonProcessHelper.isSupersededContentCallOutput(null));

        final Context baseCtx = newFakeContext("org.telegram.wgplus.module", null);
        final android.content.pm.ApplicationInfo appInfo = new android.content.pm.ApplicationInfo();
        appInfo.sourceDir = "/data/app/org.telegram.wgplus.module/base.apk";
        Context moduleCtx = new ContextWrapper(baseCtx) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public String getPackageName() {
                return baseCtx.getPackageName();
            }

            @Override
            @SuppressWarnings("deprecation")
            public SharedPreferences getSharedPreferences(String name, int mode) {
                return baseCtx.getSharedPreferences(name, mode);
            }

            @Override
            public android.content.pm.ApplicationInfo getApplicationInfo() {
                return appInfo;
            }
        };

        String launchCmd = PrivilegeBridge.buildDaemonLaunchCommand(
                moduleCtx,
                Collections.singletonList("org.telegram.plus")
        );
        assertTrue("Launch command must terminate old wgplus_daemon processes", launchCmd.contains("pidof wgplus_daemon"));
        assertTrue("Launch command must start DaemonProcessHelper daemon", launchCmd.contains("--daemon org.telegram.wgplus.module org.telegram.plus"));
        assertFalse("Launch command must never pass token:s: on CLI", launchCmd.contains("token:s:"));

        String firstToken = PrivilegeBridge.mintOrUpdateDaemonEndpoint(moduleCtx, 41221, 1001, 0, 75, "", false);
        assertEquals(64, firstToken.length());

        // Same PID refresh preserves token and succeeds
        String sameRefresh = PrivilegeBridge.mintOrUpdateDaemonEndpoint(moduleCtx, 41221, 1001, 0, 75, "", true);
        assertEquals(firstToken, sameRefresh);

        // Superseded older PID (999) attempting refresh is rejected
        String staleRefresh = PrivilegeBridge.mintOrUpdateDaemonEndpoint(moduleCtx, 40999, 999, 0, 75, "", true);
        assertEquals("", staleRefresh);

        // Active leader PID stays 1001 after rejected stale refresh
        SharedPreferences privPrefs = moduleCtx.getSharedPreferences("wg_plus_privilege_cache", Context.MODE_PRIVATE);
        assertEquals(1001, privPrefs.getInt("daemon_pid", -1));
        assertEquals(41221, privPrefs.getInt("daemon_port", -1));

        // Explicit new daemon registration (isRefresh=false) promotes the new PID
        String nextToken = PrivilegeBridge.mintOrUpdateDaemonEndpoint(moduleCtx, 41222, 2002, 0, 75, "", false);
        assertEquals(64, nextToken.length());
        assertNotEquals(firstToken, nextToken);
        assertEquals(2002, privPrefs.getInt("daemon_pid", -1));
        assertEquals(41222, privPrefs.getInt("daemon_port", -1));
    }
}
