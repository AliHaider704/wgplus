package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for Tasks 1-5:
 * - Explicit RESULT_IPC_DENIED / approval-required gating blocking WGP1 adoption
 * - Secretless / unconfigured push protection preserving configured profiles
 * - WgMultiClientAudit SINGLE_CLIENT vs MULTI_CLIENT formatting & 12-field <=15800B telemetry
 * - Scoped host-only vs companion ecosystem cache cleaning
 */
public class WgMultiClientAndHygieneTest {

    private static final String PRIV_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    private static final String PUB_B64 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

    @After
    public void cleanupStaticFlags() {
        WgSyncAndCreds.clearProviderApprovalRequired();
        WireGuardManager.clearSharedHubState();
        WireGuardManager.sCachedExternalSharedPort = -1;
        WireGuardManager.sSuppressSyncPush = false;
    }

    private static final class InMemoryPrefs implements SharedPreferences {
        private final Map<String, Object> map = new ConcurrentHashMap<>();

        @Override public Map<String, ?> getAll() { return new HashMap<>(map); }
        @Override public String getString(String key, String defValue) { Object v = map.get(key); return v instanceof String ? (String) v : defValue; }
        @SuppressWarnings("unchecked")
        @Override public Set<String> getStringSet(String key, Set<String> defValues) { Object v = map.get(key); return v instanceof Set ? (Set<String>) v : defValues; }
        @Override public int getInt(String key, int defValue) { Object v = map.get(key); return v instanceof Integer ? (Integer) v : defValue; }
        @Override public long getLong(String key, long defValue) { Object v = map.get(key); return v instanceof Long ? (Long) v : defValue; }
        @Override public float getFloat(String key, float defValue) { Object v = map.get(key); return v instanceof Float ? (Float) v : defValue; }
        @Override public boolean getBoolean(String key, boolean defValue) { Object v = map.get(key); return v instanceof Boolean ? (Boolean) v : defValue; }
        @Override public boolean contains(String key) { return map.containsKey(key); }
        @Override public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) {}
        @Override public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) {}

        @Override
        public Editor edit() {
            return new Editor() {
                private final Map<String, Object> pending = new HashMap<>();
                private final Set<String> removals = new HashSet<>();
                private boolean clearAll;

                @Override public Editor putString(String k, String v) { if (v == null) removals.add(k); else pending.put(k, v); return this; }
                @Override public Editor putStringSet(String k, Set<String> v) { if (v == null) removals.add(k); else pending.put(k, new HashSet<>(v)); return this; }
                @Override public Editor putInt(String k, int v) { pending.put(k, v); return this; }
                @Override public Editor putLong(String k, long v) { pending.put(k, v); return this; }
                @Override public Editor putFloat(String k, float v) { pending.put(k, v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { pending.put(k, v); return this; }
                @Override public Editor remove(String k) { removals.add(k); pending.remove(k); return this; }
                @Override public Editor clear() { clearAll = true; pending.clear(); removals.clear(); return this; }
                @Override public boolean commit() { apply(); return true; }
                @Override public void apply() {
                    if (clearAll) map.clear();
                    for (String rk : removals) map.remove(rk);
                    map.putAll(pending);
                }
            };
        }
    }

    private static Context newFakeContext(final String pkg, final File filesDir, final File cacheDir, final File extCacheDir) {
        final InMemoryPrefs prefs = new InMemoryPrefs();
        return new ContextWrapper(null) {
            @Override public Context getApplicationContext() { return this; }
            @Override public String getPackageName() { return pkg; }
            @Override public SharedPreferences getSharedPreferences(String name, int mode) { return prefs; }
            @Override public File getFilesDir() { return filesDir; }
            @Override public File getCacheDir() { return cacheDir; }
            @Override public File getExternalCacheDir() { return extCacheDir; }
        };
    }

    @Test
    public void testProviderDeniedBlocksSharedHubProbe() {
        Context ctx = newFakeContext("com.radolyn.ayugram", null, null, null);
        WgSyncAndCreds.markProviderApprovalRequired("CERT_APPROVAL_REQUIRED");
        assertTrue(WgSyncAndCreds.isProviderApprovalRequired());
        assertEquals("CERT_APPROVAL_REQUIRED", WgSyncAndCreds.getProviderDenyReason());

        // Must immediately return -1 when IPC approval is required (blocks unauthenticated WGP1 fallback)
        assertEquals(-1, WgSharedHubAndVoip.queryAnyLiveSharedTunnelPort(ctx));

        WgSyncAndCreds.clearProviderApprovalRequired();
        assertFalse(WgSyncAndCreds.isProviderApprovalRequired());
        // With no configured profile yet, queryAnyLiveSharedTunnelPort stays -1 (fails closed)
        assertEquals(-1, WgSharedHubAndVoip.queryAnyLiveSharedTunnelPort(ctx));
    }

    @Test
    public void testSecretlessAndEmptyPushNeverWipesConfiguredProfiles() throws Exception {
        Context ctx = newFakeContext("org.telegram.wgplus.module", null, null, null);
        WireGuardManager.TunnelConfig cfg = new WireGuardManager.TunnelConfig();
        cfg.id = "warp-1";
        cfg.name = "WARP Main";
        cfg.privateKey = PRIV_B64;
        cfg.publicKey = PUB_B64;
        cfg.endpoint = "162.159.198.2:4500";
        cfg.mtu = 1280;
        WireGuardManager.persistProfilesLocked(
                WireGuardManager.getPrefs(ctx),
                Collections.singletonList(cfg),
                "warp-1",
                true,
                true
        );
        long revBefore = WireGuardManager.getPrefs(ctx).getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);

        // 1. Unconfigured fresh client push with empty endpoint must be ignored
        JSONObject emptyPush = new JSONObject();
        emptyPush.put("stateRev", revBefore + 50);
        emptyPush.put("hasSecrets", false);
        JSONArray emptyArr = new JSONArray();
        JSONObject emptyProf = new JSONObject();
        emptyProf.put("id", "default");
        emptyProf.put("name", "Server 1");
        emptyProf.put("endpoint", "");
        emptyProf.put("publicKey", "");
        emptyArr.put(emptyProf);
        emptyPush.put("profiles", emptyArr);

        long res1 = WgSyncAndCreds.importSharedSyncBundleJsonFromPush(ctx, emptyPush.toString());
        assertEquals(revBefore, res1);

        // 2. Secretless mirror push with higher rev must ALSO be ignored
        JSONObject noSecretsPush = new JSONObject();
        noSecretsPush.put("stateRev", revBefore + 99);
        noSecretsPush.put("hasSecrets", false);
        JSONArray strippedArr = new JSONArray();
        JSONObject strippedProf = new JSONObject();
        strippedProf.put("id", "other");
        strippedProf.put("name", "Stripped");
        strippedProf.put("endpoint", "1.2.3.4:51820");
        strippedProf.put("publicKey", PUB_B64);
        strippedProf.put("privateKey", "");
        strippedArr.put(strippedProf);
        noSecretsPush.put("profiles", strippedArr);

        long res2 = WgSyncAndCreds.importSharedSyncBundleJsonFromPush(ctx, noSecretsPush.toString());
        assertEquals(revBefore, res2);

        List<WireGuardManager.TunnelConfig> loaded = WireGuardManager.loadProfiles(ctx);
        assertEquals(1, loaded.size());
        assertEquals("warp-1", loaded.get(0).id);
        assertEquals(PRIV_B64, loaded.get(0).privateKey);
    }

    @Test
    public void testMultiClientAuditTopologyAndTelemetryBudget() throws Exception {
        Context ctx = newFakeContext("com.radolyn.ayugram", null, null, null);
        WireGuardManager.TunnelConfig cfg = new WireGuardManager.TunnelConfig();
        cfg.id = "p1";
        cfg.name = "WARP";
        cfg.privateKey = PRIV_B64;
        cfg.publicKey = PUB_B64;
        cfg.endpoint = "162.159.198.2:4500";
        cfg.mtu = 1280;
        WireGuardManager.persistProfilesLocked(
                WireGuardManager.getPrefs(ctx),
                Collections.singletonList(cfg),
                "p1",
                true,
                true
        );

        StringBuilder singleSb = new StringBuilder();
        WgMultiClientAudit.appendTopologyAndEmittingIdentity(singleSb, ctx, "com.radolyn.ayugram", "13.1.1", 36, false, false, -1);
        String singleOut = singleSb.toString();
        assertTrue("Expected SINGLE_CLIENT when <=1 client exists: " + singleOut, singleOut.contains("SINGLE_CLIENT"));
        assertTrue(singleOut.contains("pkg=`com.radolyn.ayugram`"));
        assertTrue(singleOut.contains("targetSdk=`36`"));

        JSONArray instances = new JSONArray();
        instances.put(new JSONObject().put("pkg", "org.telegram.plus").put("ver", "12.8.1").put("role", "client")
                .put("port", 48729).put("running", true).put("speedBoost", true).put("wgEnabled", true)
                .put("profileCount", 3).put("stateRev", 292).put("syncHash", "01731e3b").put("passTag", "p123").put("ageSec", 1));
        instances.put(new JSONObject().put("pkg", "org.telegram.messenger.web").put("ver", "13.3.1").put("role", "owner")
                .put("port", 48729).put("running", true).put("speedBoost", true).put("wgEnabled", true)
                .put("profileCount", 3).put("stateRev", 292).put("syncHash", "01731e3b").put("passTag", "p123").put("ageSec", 0));
        instances.put(new JSONObject().put("pkg", "com.radolyn.ayugram").put("ver", "13.1.1").put("role", "client")
                .put("port", 48729).put("running", true).put("speedBoost", true).put("wgEnabled", true)
                .put("profileCount", 3).put("stateRev", 292).put("syncHash", "01731e3b").put("passTag", "p123").put("ageSec", 1));

        StringBuilder multiSb = new StringBuilder();
        multiSb.append("- **Client Topology**: `MULTI_CLIENT`\n");
        WgMultiClientAudit.appendFullClientMatrix(
                multiSb,
                ctx,
                false,
                instances.toString(),
                Arrays.asList("org.telegram.plus", "org.telegram.messenger.web", "com.radolyn.ayugram")
        );
        // Pad >25KB to test UTF-8 cap inside Firestore serializer
        for (int i = 0; i < 600; i++) {
            multiSb.append("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n");
        }
        String docJson = WgTelemetryReporter.buildFirestoreDocumentJsonFromParts(
                "2.1.2",
                "com.radolyn.ayugram",
                "13.1.1",
                "Xiaomi K30",
                "13",
                33,
                "MANUAL",
                "STANDARD_FGS",
                multiSb.toString()
        );
        JSONObject docObj = new JSONObject(docJson);
        JSONObject fields = docObj.getJSONObject("fields");
        assertEquals(12, fields.length());
        String reportMd = fields.getJSONObject("reportMarkdown").getString("stringValue");
        int utf8Bytes = reportMd.getBytes(StandardCharsets.UTF_8).length;
        assertTrue("Report must respect <=15800B limit, got " + utf8Bytes, utf8Bytes <= 15800);
        assertTrue(reportMd.contains("MULTI_CLIENT"));
        assertTrue(reportMd.contains("com.radolyn.ayugram"));
        assertTrue(reportMd.contains("org.telegram.plus"));
        assertTrue(reportMd.contains("org.telegram.messenger.web"));
    }

    @Test
    public void testHostOnlyCacheCleanupDoesNotTouchExternalOrSiblingDirs() throws Exception {
        Path tmp = Files.createTempDirectory("wgplus_scoping_test");
        try {
            Path hostFiles = tmp.resolve("host/files");
            Path hostCache = tmp.resolve("host/cache");
            Path hostExtCache = tmp.resolve("host/ext_cache");
            Path siblingCache = tmp.resolve("sibling/cache");
            Files.createDirectories(hostFiles.resolve("wg_native"));
            Files.createDirectories(hostCache.resolve("image_cache"));
            Files.createDirectories(hostCache.resolve("televip"));
            Files.createDirectories(hostExtCache);
            Files.createDirectories(siblingCache);

            Path hostDisp = Files.write(hostCache.resolve("image_cache/temp1.bin"), new byte[128]);
            Path hostNativeTmp = Files.write(hostFiles.resolve("wg_native/old.tmp"), new byte[64]);
            Path hostProtected = Files.write(hostCache.resolve("televip/keep.dat"), new byte[32]);
            Path hostExtFile = Files.write(hostExtCache.resolve("ext.tmp"), new byte[64]);
            Path siblingFile = Files.write(siblingCache.resolve("sib.tmp"), new byte[96]);

            Context hostCtx = newFakeContext("com.radolyn.ayugram", hostFiles.toFile(), hostCache.toFile(), hostExtCache.toFile());
            ModuleHygieneManager.HygieneReport rep = ModuleHygieneManager.cleanHostAppOnlySafely(hostCtx);

            assertFalse("Host disposable cache must be cleaned", Files.exists(hostDisp));
            assertFalse("Host wg_native *.tmp must be cleaned", Files.exists(hostNativeTmp));
            assertTrue("Protected televip dir must stay intact", Files.exists(hostProtected));
            assertTrue("Host-only dialog clean must NOT touch external cache", Files.exists(hostExtFile));
            assertTrue("Host-only dialog clean must NOT touch sibling Telegram cache", Files.exists(siblingFile));
            assertTrue(rep.filesDeleted >= 2);
        } finally {
            Files.walk(tmp).sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {
                }
            });
        }
    }

    @Test
    public void testScopedPriorityExcludesUnHookedAndRevokesOnlyDeepAppOps() throws Exception {
        Context ctx = newFakeContext("org.telegram.wgplus.module", null, null, null);
        // Empty state must NEVER blindly populate un-hooked installed Telegram clients
        assertTrue(ContinuityBridgeManager.getWantedPackages(ctx).isEmpty());

        ContinuityBridgeManager.markPackageAwakeWanted(ctx, "org.telegram.plus", true);
        Set<String> wanted = ContinuityBridgeManager.getWantedPackages(ctx);
        assertEquals(Collections.singleton("org.telegram.plus"), wanted);
        assertFalse(wanted.contains("org.telegram.gold"));
        assertFalse(wanted.contains("ir.ilmili.telegraph"));

        ContinuityBridgeManager.markPackageAwakeWanted(ctx, "org.telegram.plus", false);
        assertTrue(ContinuityBridgeManager.getWantedPackages(ctx).isEmpty());

        String revokeScript = DaemonProcessHelper.buildRevokePackageExemptionsShellScript(
                "org.telegram.wgplus.module", "org.telegram.gold");
        assertTrue(revokeScript.contains("cmd deviceidle whitelist -org.telegram.gold"));
        assertTrue(revokeScript.contains("cmd activity set-standby-bucket org.telegram.gold active"));
        assertTrue(revokeScript.contains("cmd appops set org.telegram.gold RUN_IN_BACKGROUND default"));
        assertTrue(revokeScript.contains("cmd netpolicy remove restrict-background-whitelist"));
        assertFalse("Must reset individual DEEP_APPOPS, never appops reset", revokeScript.contains("appops reset"));

        assertEquals("", DaemonProcessHelper.buildRevokePackageExemptionsShellScript(
                "org.telegram.wgplus.module", "org.telegram.wgplus.module"));
        assertEquals("", DaemonProcessHelper.buildRevokePackageExemptionsShellScript(
                "org.telegram.wgplus.module", "org.telegram.gold;rm -rf /"));
        assertEquals("", DaemonProcessHelper.buildRevokePackageExemptionsShellScript(
                "org.telegram.wgplus.module", "NONE"));
    }

    @Test
    public void testHygienePreservesTelegramAcacheDirAndExternalCacheOnTransition() throws Exception {
        Path tmp = Files.createTempDirectory("wgplus_acache_guard_test");
        try {
            Path hostFiles = tmp.resolve("host/files");
            Path hostCache = tmp.resolve("host/cache");
            Path hostExtCache = tmp.resolve("host/ext_cache");
            Path hostExtAcache = hostExtCache.resolve("acache");
            Path hostIntAcache = hostCache.resolve("acache");
            Path hostImgCache = hostCache.resolve("image_cache");
            Files.createDirectories(hostFiles);
            Files.createDirectories(hostExtAcache);
            Files.createDirectories(hostIntAcache);
            Files.createDirectories(hostImgCache);

            Path extSticker = Files.write(hostExtAcache.resolve("sticker_1.pcache2"), new byte[64]);
            Path intFrame = Files.write(hostIntAcache.resolve("frame.bin"), new byte[64]);
            Path disposable = Files.write(hostImgCache.resolve("temp.bin"), new byte[64]);

            assertFalse(ModuleHygieneManager.isSafeCachePath("acache/sticker.pcache2"));
            assertFalse(ModuleHygieneManager.isSafeCachePath("stickers/a.webp"));
            assertFalse(ModuleHygieneManager.isSafeCachePath("emoji/e.tgs"));
            assertFalse(ModuleHygieneManager.isSafeCachePath("tcache/x.bin"));
            assertFalse(ModuleHygieneManager.isSafeCachePath("video_cache/v.mp4"));

            Context hostCtx = newFakeContext("org.telegram.plus", hostFiles.toFile(), hostCache.toFile(), hostExtCache.toFile());
            ModuleHygieneManager.cleanCachesImmediateForTransition(hostCtx, "module_update");

            assertTrue("External acache directory must remain intact", Files.isDirectory(hostExtAcache));
            assertTrue("External acache sticker file must remain intact", Files.exists(extSticker));
            assertTrue("Internal acache directory must remain intact", Files.isDirectory(hostIntAcache));
            assertTrue("Internal acache file must remain intact", Files.exists(intFrame));
            assertTrue("Subdirectory image_cache must remain intact even after emptying", Files.isDirectory(hostImgCache));
            assertFalse("Disposable file in image_cache must still be cleaned", Files.exists(disposable));

            // Even with forced external sweep, hooked Telegram client externalCacheDir must never be touched
            ModuleHygieneManager.cleanCachesSafely(hostCtx, true, 0L, true);
            assertTrue("Hooked client externalCacheDir must never be swept", Files.exists(extSticker));
        } finally {
            Files.walk(tmp).sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {
                }
            });
        }
    }
}
