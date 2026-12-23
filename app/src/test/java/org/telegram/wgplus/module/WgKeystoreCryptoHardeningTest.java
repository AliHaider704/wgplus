package org.telegram.wgplus.module;

import org.junit.After;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class WgKeystoreCryptoHardeningTest {

    private File tempDir;

    @After
    public void tearDown() {
        WgKeystoreCrypto.resetForTest(null);
        if (tempDir != null && tempDir.exists()) {
            File[] files = tempDir.listFiles();
            if (files != null) {
                for (File f : files) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
            //noinspection ResultOfMethodCallIgnored
            tempDir.delete();
            tempDir = null;
        }
    }

    @Test
    public void testTransientTeeFailureNeverDeletesAliasAndV1DecryptsOnRecovery() throws Exception {
        tempDir = Files.createTempDirectory("wg_ks_test_").toFile();
        WgKeystoreCrypto.resetForTest(tempDir);

        byte[] keyBytes = new byte[32];
        new SecureRandom().nextBytes(keyBytes);
        final SecretKey hwKey = new SecretKeySpec(keyBytes, "AES");
        final AtomicBoolean teeDown = new AtomicBoolean(false);
        final AtomicInteger attempts = new AtomicInteger(0);
        final AtomicInteger chmodCalls = new AtomicInteger(0);

        WgKeystoreCrypto.setChmodHookForTest(f -> chmodCalls.incrementAndGet());
        WgKeystoreCrypto.setKeystoreDelegateForTest(new WgKeystoreCrypto.KeystoreDelegate() {
            @Override
            public boolean isAvailable() {
                return true;
            }

            @Override
            public SecretKey getOrCreateKey() throws Exception {
                attempts.incrementAndGet();
                if (teeDown.get()) {
                    throw new RuntimeException("Simulated transient TEE/Keymaster outage");
                }
                return hwKey;
            }

            @Override
            public SecretKey loadKey() throws Exception {
                if (teeDown.get()) {
                    throw new RuntimeException("Simulated transient TEE/Keymaster outage");
                }
                return hwKey;
            }
        });

        // Step 1: encrypt with healthy TEE -> enc:v1:
        String v1Cipher = WgKeystoreCrypto.encrypt("super-secret-wireguard-key");
        assertTrue("Expected enc:v1: prefix", v1Cipher.startsWith("enc:v1:"));
        assertEquals("super-secret-wireguard-key", WgKeystoreCrypto.decrypt(v1Cipher));

        // Step 2: simulate transient TEE failure -> retries once, falls back to enc:v2:, NEVER deletes alias
        teeDown.set(true);
        attempts.set(0);
        String v2Cipher = WgKeystoreCrypto.encrypt("during-outage-secret");
        assertEquals("Should retry Keystore encrypt twice before falling back", 2, attempts.get());
        assertTrue("Expected enc:v2: fallback", v2Cipher.startsWith("enc:v2:"));
        assertEquals("during-outage-secret", WgKeystoreCrypto.decrypt(v2Cipher));
        assertTrue("chmod0600 hook must be invoked for fallback key", chmodCalls.get() >= 1);

        // Step 3: TEE recovers -> prior enc:v1: value MUST still decrypt with the same alias key
        teeDown.set(false);
        assertEquals("super-secret-wireguard-key", WgKeystoreCrypto.decrypt(v1Cipher));
        assertEquals("during-outage-secret", WgKeystoreCrypto.decrypt(v2Cipher));

        // Static source check: deleteEntry / deleteBrokenKeystoreAlias must not exist in WgKeystoreCrypto.java
        Path src = Paths.get("src", "main", "java", "org", "telegram", "wgplus", "module", "WgKeystoreCrypto.java");
        if (!Files.exists(src)) {
            src = Paths.get("app", "src", "main", "java", "org", "telegram", "wgplus", "module", "WgKeystoreCrypto.java");
        }
        String code = new String(Files.readAllBytes(src), StandardCharsets.UTF_8);
        assertFalse("deleteBrokenKeystoreAlias must be removed", code.contains("deleteBrokenKeystoreAlias"));
        assertFalse("deleteEntry must not be called in WgKeystoreCrypto", code.contains("deleteEntry("));
    }

    @Test
    public void testAtomic0600SoftwareKeyCreationAndRetention() throws Exception {
        tempDir = Files.createTempDirectory("wg_ks_sw_").toFile();
        WgKeystoreCrypto.resetForTest(tempDir);

        final AtomicInteger chmodCalls = new AtomicInteger(0);
        WgKeystoreCrypto.setChmodHookForTest(f -> chmodCalls.incrementAndGet());

        // Force enc:v2: path (default delegate SDK_INT == 0 on JVM)
        String ct1 = WgKeystoreCrypto.encrypt("first-secret");
        assertTrue(ct1.startsWith("enc:v2:"));

        File keyFile = new File(tempDir, WgKeystoreCrypto.SW_KEY_FILENAME);
        assertTrue("Software key file must exist", keyFile.exists());
        assertEquals("Software key file must be 32 bytes", 32L, keyFile.length());
        assertTrue("chmod0600 hook must be invoked", chmodCalls.get() >= 1);

        // Zero leftover .tmp files
        File[] children = tempDir.listFiles();
        assertTrue(children != null);
        for (File f : children) {
            assertFalse("No leftover temp files allowed: " + f.getName(), f.getName().contains(".tmp."));
        }

        byte[] firstKeyBytes = Files.readAllBytes(keyFile.toPath());

        // Reset in-memory cache pointing at same dir -> must RETAIN existing key file
        WgKeystoreCrypto.resetForTest(tempDir);
        assertEquals("first-secret", WgKeystoreCrypto.decrypt(ct1));
        byte[] retainedKeyBytes = Files.readAllBytes(keyFile.toPath());
        assertArrayEquals("Existing valid software key must never be overwritten", firstKeyBytes, retainedKeyBytes);
    }

    @Test
    public void testResolveAliasOrCreateNeverOverwritesExistingAliasOnNullEntry() throws Exception {
        AtomicInteger createCalls = new AtomicInteger(0);
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        SecretKey created = new SecretKeySpec(raw, "AES");

        SecretKey resExistingNull = WgKeystoreCrypto.resolveAliasOrCreate(true, null, () -> {
            createCalls.incrementAndGet();
            return created;
        });
        assertEquals("Must return null rather than overwrite existing alias", null, resExistingNull);
        assertEquals("Key creator must NEVER run when alias already exists", 0, createCalls.get());

        SecretKey resMissing = WgKeystoreCrypto.resolveAliasOrCreate(false, null, () -> {
            createCalls.incrementAndGet();
            return created;
        });
        assertEquals(created, resMissing);
        assertEquals(1, createCalls.get());
    }
}
