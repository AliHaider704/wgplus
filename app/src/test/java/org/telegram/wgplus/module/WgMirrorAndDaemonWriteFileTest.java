package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.os.Bundle;

import org.junit.After;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class WgMirrorAndDaemonWriteFileTest {

    private File tempRoot;

    @After
    public void tearDown() {
        DaemonProcessHelper.sMirrorTestRootDir = null;
        DaemonProcessHelper.sWriteFileChmodHookForTest = null;
        WgKeystoreCrypto.resetForTest(null);
        if (tempRoot != null && tempRoot.exists()) {
            deleteRecursively(tempRoot);
            tempRoot = null;
        }
    }

    private static void deleteRecursively(File f) {
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File k : kids) {
                    deleteRecursively(k);
                }
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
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

    @Test
    public void testIsAllowedMirrorTargetPathValidation() {
        assertTrue(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/data/org.telegram.plus/files/wg_plus_sync_mirror.json"));
        assertTrue(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/user/0/org.telegram.messenger/no_backup/wg_plus_mirror_v1.key"));
        assertTrue(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/user/10/tw.nekomimi.nekogram/files/wg_plus_sync_mirror.json"));

        // Reject module own package, arbitrary files, traversal, control chars
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/data/org.telegram.wgplus.module/files/wg_plus_sync_mirror.json"));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/data/org.telegram.plus/files/other.json"));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/data/org.telegram.plus/files/../files/wg_plus_sync_mirror.json"));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/data/org.telegram.plus/files/wg_plus_sync_mirror.json\n"));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/data/data/org.telegram.plus/files/wg_plus_sync_mirror.json\0"));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(
                "/sdcard/wg_plus_sync_mirror.json"));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(""));
        assertFalse(DaemonProcessHelper.isAllowedMirrorTargetPath(null));
    }

    @Test
    public void testHandleWriteFileCommandAtomicExactBytesAndGuards() throws Exception {
        tempRoot = Files.createTempDirectory("wg_wf_test_").toFile();
        DaemonProcessHelper.sMirrorTestRootDir = tempRoot;
        final AtomicInteger chmodCalls = new AtomicInteger(0);
        DaemonProcessHelper.sWriteFileChmodHookForTest = f -> chmodCalls.incrementAndGet();

        File target = new File(tempRoot, "org.telegram.plus/files/wg_plus_sync_mirror.json");
        byte[] payload = "{\"ok\":true,\"k\":\"secret\"}".getBytes(StandardCharsets.UTF_8);
        String args = "10123 10123 0600 " + payload.length + " " + target.getAbsolutePath();
        assertEquals("OK", DaemonProcessHelper.handleWriteFileCommand(args, new ByteArrayInputStream(payload), 0));
        assertTrue(target.isFile());
        assertArrayEquals(payload, Files.readAllBytes(target.toPath()));
        assertEquals(1, chmodCalls.get());

        // Reject 0644 / 0777 / size 0 / > 1MiB / short EOF / disallowed path
        assertEquals("ERR_MODE", DaemonProcessHelper.handleWriteFileCommand(
                "10123 10123 0644 " + payload.length + " " + target.getAbsolutePath(),
                new ByteArrayInputStream(payload), 0));
        assertEquals("ERR_MODE", DaemonProcessHelper.handleWriteFileCommand(
                "10123 10123 0777 " + payload.length + " " + target.getAbsolutePath(),
                new ByteArrayInputStream(payload), 0));
        assertEquals("ERR_SIZE", DaemonProcessHelper.handleWriteFileCommand(
                "10123 10123 0600 0 " + target.getAbsolutePath(),
                new ByteArrayInputStream(new byte[0]), 0));
        assertEquals("ERR_SIZE", DaemonProcessHelper.handleWriteFileCommand(
                "10123 10123 0600 " + (DaemonProcessHelper.MAX_WRITE_FILE_BYTES + 1) + " " + target.getAbsolutePath(),
                new ByteArrayInputStream(new byte[0]), 0));
        assertEquals("ERR_EOF", DaemonProcessHelper.handleWriteFileCommand(
                "10123 10123 0600 20 " + target.getAbsolutePath(),
                new ByteArrayInputStream(new byte[]{1, 2, 3}), 0));
        assertEquals("ERR_PATH", DaemonProcessHelper.handleWriteFileCommand(
                "10123 10123 0600 3 /data/data/org.telegram.plus/files/evil.sh",
                new ByteArrayInputStream(new byte[]{1, 2, 3}), 0));

        // Symlink guard (skip symlink creation only if OS denies unprivileged symlinks on Windows)
        File linkTarget = new File(tempRoot, "real_file.txt");
        Files.write(linkTarget.toPath(), "orig".getBytes(StandardCharsets.UTF_8));
        File symMirror = new File(tempRoot, "org.telegram.messenger/files/wg_plus_sync_mirror.json");
        //noinspection ResultOfMethodCallIgnored
        symMirror.getParentFile().mkdirs();
        try {
            Files.createSymbolicLink(symMirror.toPath(), linkTarget.toPath());
            assertEquals("ERR_SYMLINK", DaemonProcessHelper.handleWriteFileCommand(
                    "10123 10123 0600 " + payload.length + " " + symMirror.getAbsolutePath(),
                    new ByteArrayInputStream(payload), 0));
        } catch (UnsupportedOperationException | FileSystemException ignored) {
            // Unprivileged Windows host without Developer Mode symlink privilege
        }
    }

    @Test
    public void testReadHeaderLineDoesNotConsumePayloadBytes() throws Exception {
        byte[] stream = "tok WRITE_FILE 1 1 0600 4 /x\nRAW!".getBytes(StandardCharsets.ISO_8859_1);
        ByteArrayInputStream in = new ByteArrayInputStream(stream);
        String line = DaemonProcessHelper.readHeaderLine(in, 256);
        assertEquals("tok WRITE_FILE 1 1 0600 4 /x", line);
        byte[] rest = new byte[4];
        assertEquals(4, in.read(rest));
        assertEquals("RAW!", new String(rest, StandardCharsets.ISO_8859_1));

        // EOF without newline MUST return null (reject truncated headers)
        ByteArrayInputStream trunc = new ByteArrayInputStream("tok PING".getBytes(StandardCharsets.UTF_8));
        assertEquals(null, DaemonProcessHelper.readHeaderLine(trunc, 256));
    }

    @Test
    public void testDaemonWriteFileHardeningGuardsPresent() throws Exception {
        Path src = Paths.get("src", "main", "java", "org", "telegram", "wgplus", "module", "DaemonProcessHelper.java");
        if (!Files.exists(src)) {
            src = Paths.get("app", "src", "main", "java", "org", "telegram", "wgplus", "module", "DaemonProcessHelper.java");
        }
        String code = new String(Files.readAllBytes(src), StandardCharsets.UTF_8);
        assertTrue("Must use O_NOFOLLOW in Os.open", code.contains("O_NOFOLLOW"));
        assertTrue("Must use Os.fchmod", code.contains("Os.fchmod"));
        assertTrue("Must use Os.fchown", code.contains("Os.fchown"));
        assertTrue("Must check ancestor symlinks", code.contains("hasSymlinkAncestor"));
        assertTrue("Must ensure created parent dir ownership", code.contains("ensureParentDirOwned"));
        assertTrue("Must zero payload bytes", code.contains("Arrays.fill(payload, (byte) 0)"));
        assertTrue("Shell fallback must use set -C", code.contains("set -C"));
        assertTrue("Shell fallback must remove tmp on failure", code.contains("rm -f "));
        assertTrue("Shell fallback must chmod 700 newly created parent", code.contains("chmod 700 "));
    }

    @Test
    public void testSharedHubInfoBundleDecryptsSocksPassFromPrefs() throws Exception {
        tempRoot = Files.createTempDirectory("wg_hub_enc_").toFile();
        WgKeystoreCrypto.resetForTest(tempRoot);
        final InMemoryPrefs sharedPrefs = new InMemoryPrefs();
        SharedPreferences.Editor ed = sharedPrefs.edit();
        ed.putInt("port", 48729);
        ed.putString("owner", "org.telegram.wgplus.module");
        ed.putString("socksUser", "wg");
        WgSyncAndCreds.putEncryptedPrefSecret(null, ed, "socksPass", "HubLoopbackPass42!");
        ed.commit();

        assertTrue("Stored shared tunnel socksPass must be encrypted",
                WgKeystoreCrypto.isEncryptedValue(sharedPrefs.getString("socksPass", "")));

        Context moduleCtx = new ContextWrapper(null) {
            @Override
            public String getPackageName() {
                return "org.telegram.wgplus.module";
            }

            @Override
            public SharedPreferences getSharedPreferences(String name, int mode) {
                return sharedPrefs;
            }

            @Override
            public File getNoBackupFilesDir() {
                return tempRoot;
            }
        };
        // Verify WgSharedHubAndVoip's real helper decrypts encrypted wgplus_shared_tunnel socksPass
        // (JVM android.jar stub Bundle.getString always returns null, so verify both helper & source wiring).
        assertEquals("HubLoopbackPass42!", WgSharedHubAndVoip.readSharedTunnelSocksPass(moduleCtx, sharedPrefs));
        Bundle b = WgSharedHubAndVoip.fetchSharedHubInfoBundle(moduleCtx);
        assertTrue(b != null);
        Path hubSrc = Paths.get("src", "main", "java", "org", "telegram", "wgplus", "module", "WgSharedHubAndVoip.java");
        if (!Files.exists(hubSrc)) {
            hubSrc = Paths.get("app", "src", "main", "java", "org", "telegram", "wgplus", "module", "WgSharedHubAndVoip.java");
        }
        String hubCode = new String(Files.readAllBytes(hubSrc), StandardCharsets.UTF_8);
        assertFalse("Zero raw sp.getString(\"socksPass\") may remain in WgSharedHubAndVoip",
                hubCode.contains("sp.getString(\"socksPass\""));
    }

    @Test
    public void testMirrorShellCommandRemovedFromWgSyncAndCreds() throws Exception {
        Path src = Paths.get("src", "main", "java", "org", "telegram", "wgplus", "module", "WgSyncAndCreds.java");
        if (!Files.exists(src)) {
            src = Paths.get("app", "src", "main", "java", "org", "telegram", "wgplus", "module", "WgSyncAndCreds.java");
        }
        String code = new String(Files.readAllBytes(src), StandardCharsets.UTF_8);
        assertFalse("Old printf mirror shell command must be removed", code.contains("printf '%s'"));
        assertFalse("Old base64 -d mirror shell command must be removed", code.contains("base64 -d"));
    }

    @Test
    public void testMirrorEnvelopeEncryptionAadTamperAndLegacyFallback() throws Exception {
        byte[] master = new byte[32];
        new SecureRandom().nextBytes(master);
        byte[] keyPlus = WgSyncAndCreds.deriveClientMirrorKey(master, "org.telegram.plus");
        byte[] keyMsg = WgSyncAndCreds.deriveClientMirrorKey(master, "org.telegram.messenger");
        assertEquals(32, keyPlus.length);
        assertFalse("Different packages must derive distinct mirror keys", java.util.Arrays.equals(keyPlus, keyMsg));

        String plainJson = "{\"privateKey\":\"SUPER_SECRET_KEY_12345\",\"socksPass\":\"TOP_SECRET_PASS\"}";
        String env = WgSyncAndCreds.encryptMirrorEnvelope(plainJson, "org.telegram.plus", keyPlus);
        assertTrue(env.startsWith(WgSyncAndCreds.MIRROR_ENC_PREFIX));
        assertFalse("Plaintext privateKey must not appear in envelope", env.contains("SUPER_SECRET_KEY_12345"));
        assertFalse("Plaintext socksPass must not appear in envelope", env.contains("TOP_SECRET_PASS"));

        // Valid round-trip
        assertEquals(plainJson, WgSyncAndCreds.decryptMirrorEnvelope(env, "org.telegram.plus", keyPlus));
        // Wrong package AAD mismatch
        assertEquals("", WgSyncAndCreds.decryptMirrorEnvelope(env, "org.telegram.messenger", keyPlus));
        // Wrong key
        assertEquals("", WgSyncAndCreds.decryptMirrorEnvelope(env, "org.telegram.plus", keyMsg));
        // Tampered ciphertext
        String tampered = env.substring(0, env.length() - 2) + (env.endsWith("AA") ? "BB" : "AA");
        assertEquals("", WgSyncAndCreds.decryptMirrorEnvelope(tampered, "org.telegram.plus", keyPlus));
        // Legacy plaintext JSON fallback
        assertEquals(plainJson, WgSyncAndCreds.decryptMirrorEnvelope(plainJson, "org.telegram.plus", keyPlus));
    }

    @Test
    public void testSocksPassEncryptedAtRestInSharedPrefs() throws Exception {
        tempRoot = Files.createTempDirectory("wg_sp_enc_").toFile();
        WgKeystoreCrypto.resetForTest(tempRoot);
        InMemoryPrefs prefs = new InMemoryPrefs();

        SharedPreferences.Editor ed = prefs.edit();
        WgSyncAndCreds.putEncryptedPrefSecret(null, ed, "socksPass", "MyLoopbackSecret99!");
        ed.commit();

        String rawStored = prefs.getString("socksPass", "");
        assertNotEquals("Stored socksPass must not be plaintext", "MyLoopbackSecret99!", rawStored);
        assertTrue("Stored socksPass must use enc: prefix", WgKeystoreCrypto.isEncryptedValue(rawStored));
        assertEquals("MyLoopbackSecret99!", WgSyncAndCreds.readEncryptedPrefSecret(null, prefs, "socksPass"));

        // Legacy plaintext value still reads transparently
        prefs.edit().putString("legacyPass", "LegacyPlainPass").commit();
        assertEquals("LegacyPlainPass", WgSyncAndCreds.readEncryptedPrefSecret(null, prefs, "legacyPass"));
    }
}
