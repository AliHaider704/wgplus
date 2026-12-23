package org.telegram.wgplus.module;

import org.junit.After;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class WgStructuredLoggerTest {

    private File tempDir;

    @After
    public void tearDown() {
        WgStructuredLogger.sLogDirOverrideForTest = null;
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
    public void testRedactionStripsSecretsBearerJwtEmailHexAndEndpoints() {
        String hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        String raw = "privateKey=SuperPrivKeyVal123 socksPass=LoopbackPass99 "
                + "Authorization: Bearer tok_super_secret_abc "
                + "jwt=" + jwt + " email=user.test@example.com "
                + "key=" + hex64 + " peer=198.51.100.77:51820 local=127.0.0.1:48729";
        String clean = WgStructuredLogger.redactForDisk(raw);

        assertFalse("privateKey must be redacted", clean.contains("SuperPrivKeyVal123"));
        assertFalse("socksPass must be redacted", clean.contains("LoopbackPass99"));
        assertFalse("Bearer token must be redacted", clean.contains("tok_super_secret_abc"));
        assertFalse("JWT must be redacted", clean.contains("dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"));
        assertFalse("email must be redacted", clean.contains("user.test@example.com"));
        assertFalse("64-hex key must be redacted", clean.contains(hex64));
        assertFalse("non-loopback IP:port must be redacted", clean.contains("198.51.100.77:51820"));
        assertTrue("loopback 127.0.0.1:48729 should remain visible", clean.contains("127.0.0.1:48729"));
    }

    @Test
    public void testBoundedRotationAndChronologicalTailOrder() throws Exception {
        tempDir = Files.createTempDirectory("wg_struct_log_").toFile();
        String pad = String.join("", Collections.nCopies(1000, "x"));

        // Write ~600KB across lines to trigger rotation at 512KB
        int totalLines = 600;
        for (int i = 0; i < totalLines; i++) {
            String line = "{\"i\":" + i + ",\"pad\":\"" + pad + "\"}";
            WgStructuredLogger.appendLineToDirLocked(tempDir, line);
        }

        File active = new File(tempDir, WgStructuredLogger.ACTIVE_LOG_FILE);
        File backup = new File(tempDir, WgStructuredLogger.BACKUP_LOG_FILE);
        assertTrue("Active log file must exist", active.isFile());
        assertTrue("Backup rotated log file must exist", backup.isFile());
        assertTrue("Active file must stay <= 512KB", active.length() <= WgStructuredLogger.MAX_LOG_FILE_BYTES);
        assertTrue("Backup file must stay <= 512KB", backup.length() <= WgStructuredLogger.MAX_LOG_FILE_BYTES);

        // Tail order across backup -> active must be strictly ascending
        List<String> tail = WgStructuredLogger.readRecentLinesFromDir(tempDir, 5);
        assertEquals(5, tail.size());
        assertTrue(tail.get(0).contains("\"i\":595"));
        assertTrue(tail.get(4).contains("\"i\":599"));
    }

    @Test
    public void testPreInitLastCrashWriteRedactAndOneShotConsume() throws Exception {
        tempDir = Files.createTempDirectory("wg_crash_test_").toFile();
        String crashText = "[UNCAUGHT/main] socksPass=secretCrash99 email=dev@example.com 198.51.100.12:2408";
        WgStructuredLogger.writeLastCrashToDir(tempDir, crashText);

        File crashFile = new File(tempDir, WgStructuredLogger.LAST_CRASH_FILE);
        assertTrue("last_crash.txt must exist", crashFile.isFile());
        String onDisk = new String(Files.readAllBytes(crashFile.toPath()), StandardCharsets.UTF_8);
        assertFalse(onDisk.contains("secretCrash99"));
        assertFalse(onDisk.contains("dev@example.com"));
        assertFalse(onDisk.contains("198.51.100.12:2408"));

        String first = WgStructuredLogger.consumeLastCrashFromDir(tempDir);
        assertTrue(first.contains("[UNCAUGHT/main]"));
        assertFalse("last_crash.txt must be deleted after one-shot consume", crashFile.exists());
        assertEquals("", WgStructuredLogger.consumeLastCrashFromDir(tempDir));
    }

    @Test
    public void testExitReasonLabels() {
        assertEquals("EXIT_SELF", WgStructuredLogger.exitReasonLabel(1));
        assertEquals("LOW_MEMORY", WgStructuredLogger.exitReasonLabel(3));
        assertEquals("APP_CRASH", WgStructuredLogger.exitReasonLabel(4));
        assertEquals("APP_CRASH_NATIVE", WgStructuredLogger.exitReasonLabel(5));
        assertEquals("ANR", WgStructuredLogger.exitReasonLabel(6));
        assertEquals("USER_REQUESTED", WgStructuredLogger.exitReasonLabel(10));
        assertEquals("FREEZER", WgStructuredLogger.exitReasonLabel(14));
        assertEquals("PACKAGE_UPDATED", WgStructuredLogger.exitReasonLabel(16));
        assertEquals("REASON_99", WgStructuredLogger.exitReasonLabel(99));
    }

    @Test
    public void testKeepaliveStatusProviderInstallsPreInitCrashCaptureFirst() throws Exception {
        Path src = Paths.get("src", "main", "java", "org", "telegram", "wgplus", "module", "KeepaliveStatusProvider.java");
        if (!Files.exists(src)) {
            src = Paths.get("app", "src", "main", "java", "org", "telegram", "wgplus", "module", "KeepaliveStatusProvider.java");
        }
        String code = new String(Files.readAllBytes(src), StandardCharsets.UTF_8);
        int onCreateIdx = code.indexOf("public boolean onCreate()");
        assertTrue("onCreate() must exist", onCreateIdx > 0);
        String body = code.substring(onCreateIdx, Math.min(code.length(), onCreateIdx + 500));
        int crashIdx = body.indexOf("WgStructuredLogger.installPreInitCrashCapture(ctx);");
        int wifiIdx = body.indexOf("ContinuityBridgeManager.registerPassiveWifiRecovery(ctx);");
        assertTrue("installPreInitCrashCapture must be called in onCreate()", crashIdx > 0);
        assertTrue("registerPassiveWifiRecovery must be called in onCreate()", wifiIdx > 0);
        assertTrue("installPreInitCrashCapture must run BEFORE registerPassiveWifiRecovery", crashIdx < wifiIdx);
    }
}
