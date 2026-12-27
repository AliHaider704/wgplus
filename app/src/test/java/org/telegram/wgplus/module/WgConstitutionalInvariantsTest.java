package org.telegram.wgplus.module;

import org.json.JSONObject;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Permanent constitutional and UU-D3 security invariant test suite (Wave 5).
 * Deterministic, pure JUnit 4, zero network calls, zero em-dashes.
 */
public class WgConstitutionalInvariantsTest {

    private static final String[] PRESERVED_TG_CACHES = {
            "acache", "stickers", "emoji", "tcache", "video_cache"
    };

    private static Path resolveRepoRoot() {
        Path direct = Paths.get("settings.gradle");
        if (Files.isRegularFile(direct) && Files.isRegularFile(Paths.get("wgbridge-go/go.mod"))) {
            return Paths.get(".").toAbsolutePath().normalize();
        }
        Path parent = Paths.get("..", "settings.gradle");
        if (Files.isRegularFile(parent) && Files.isRegularFile(Paths.get("..", "wgbridge-go/go.mod"))) {
            return Paths.get("..").toAbsolutePath().normalize();
        }
        throw new AssertionError("Unable to locate tracked repo root (settings.gradle + wgbridge-go/go.mod) from "
                + Paths.get(".").toAbsolutePath().normalize());
    }

    private static String readUtf8(Path path) throws IOException {
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }

    private static int countLines(Path path) throws IOException {
        return Files.readAllLines(path, StandardCharsets.UTF_8).size();
    }

    private static String extractGoFunctionBody(String source, String funcSignaturePrefix) {
        int start = source.indexOf(funcSignaturePrefix);
        assertTrue("Missing Go function signature: " + funcSignaturePrefix, start >= 0);
        int braceOpen = source.indexOf('{', start);
        assertTrue("Missing opening brace for: " + funcSignaturePrefix, braceOpen >= 0);
        int depth = 0;
        for (int i = braceOpen; i < source.length(); i++) {
            char c = source.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return source.substring(braceOpen, i + 1);
                }
            }
        }
        throw new AssertionError("Unclosed braces for Go function: " + funcSignaturePrefix);
    }

    private static String extractJavaMethodBody(String source, String methodSignature) {
        int start = source.indexOf(methodSignature);
        assertTrue("Missing Java method signature: " + methodSignature, start >= 0);
        int braceOpen = source.indexOf('{', start);
        assertTrue("Missing opening brace for: " + methodSignature, braceOpen >= 0);
        int depth = 0;
        for (int i = braceOpen; i < source.length(); i++) {
            char c = source.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return source.substring(braceOpen, i + 1);
                }
            }
        }
        throw new AssertionError("Unclosed braces for Java method: " + methodSignature);
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    @Test
    public void testUniversalJavaLocCapAndCaps() throws IOException {
        Path root = resolveRepoRoot();
        Path moduleDir = root.resolve("app/src/main/java/org/telegram/wgplus/module");
        assertTrue("moduleDir missing", Files.isDirectory(moduleDir));
        int javaCount = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(moduleDir, "*.java")) {
            for (Path p : ds) {
                javaCount++;
                int lines = countLines(p);
                assertTrue(p.getFileName() + " exceeded 2000 lines: " + lines, lines < 2000);
            }
        }
        assertTrue("Expected Java sources in moduleDir", javaCount >= 20);
        Path healthPath = moduleDir.resolve("WgHealthAndContinuity.java");
        int healthLines = countLines(healthPath);
        assertTrue("WgHealthAndContinuity.java exceeded 1910 cap: " + healthLines, healthLines <= 1910);

        Path stringsPath = moduleDir.resolve("WgStrings.java");
        int stringsLines = countLines(stringsPath);
        assertTrue("WgStrings.java must stay strictly < 1500 lines: " + stringsLines, stringsLines < 1500);

        Path i18nDir = moduleDir.resolve("i18n");
        assertTrue("i18n directory missing", Files.isDirectory(i18nDir));
        int i18nCount = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(i18nDir, "*.java")) {
            for (Path p : ds) {
                i18nCount++;
                int lines = countLines(p);
                assertTrue("i18n/" + p.getFileName() + " must stay strictly < 1500 lines: " + lines, lines < 1500);
            }
        }
        assertTrue("Expected at least 7 i18n Java files, got " + i18nCount, i18nCount >= 7);

        Path agentsPath = root.resolve("AGENTS.md");
        if (Files.isRegularFile(agentsPath)) {
            int agentsLines = countLines(agentsPath);
            assertTrue("AGENTS.md must stay strictly < 150 lines, got " + agentsLines, agentsLines < 150);
        }
    }

    @Test
    public void testS65BatteryAndHygieneInvariants() throws IOException {
        // Behavioral assertions
        for (String dir : PRESERVED_TG_CACHES) {
            assertFalse("ModuleHygieneManager must preserve " + dir,
                    ModuleHygieneManager.isSafeCachePath(dir + "/sample.bin"));
        }
        assertTrue("ownerTunnelReportIntervalMs BG must be >= 180s",
                WgHealthAndContinuity.ownerTunnelReportIntervalMs(false, 1L) >= 180_000L);
        assertTrue("syncPullIntervalMs BG must be >= 300s",
                WgSyncAndCreds.syncPullIntervalMs(false) >= 300_000L);
        assertTrue("hookHeartbeatIntervalMs BG must be >= 300s",
                WgSyncAndCreds.hookHeartbeatIntervalMs(false) >= 300_000L);

        // Structural assertions
        Path root = resolveRepoRoot();
        String hygiene = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/ModuleHygieneManager.java"));
        String provider = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/KeepaliveStatusProvider.java"));
        int delIdx = hygiene.indexOf("-delete");
        assertTrue("ModuleHygieneManager missing -delete find command", delIdx >= 0);
        int delFindStart = hygiene.lastIndexOf("find '", delIdx);
        assertTrue("ModuleHygieneManager missing find start before -delete", delFindStart >= 0);
        String deleteFindBlock = hygiene.substring(delFindStart, delIdx);
        for (String dir : PRESERVED_TG_CACHES) {
            assertTrue("ModuleHygieneManager -delete find block must exclude *" + dir + "*",
                    deleteFindBlock.contains("! -path '*" + dir + "*'"));
            assertTrue("KeepaliveStatusProvider find must exclude *" + dir + "*",
                    provider.contains("! -path '*" + dir + "*'"));
        }

        String tuning = readUtf8(root.resolve("wgbridge-go/runtime_tuning_android.go"));
        assertTrue("runtime_tuning_android.go missing SetMemoryLimit(96 << 20)",
                tuning.contains("debug.SetMemoryLimit(96 << 20)"));
        assertTrue("runtime_tuning_android.go missing SetGCPercent(100)",
                tuning.contains("debug.SetGCPercent(100)"));

        String netstack = readUtf8(root.resolve("wgbridge-go/fast_netstack.go"));
        Matcher m = Pattern.compile("innerTcpKeepaliveIdle\\s*=\\s*(\\d+)\\s*\\*\\s*time\\.Second").matcher(netstack);
        assertTrue("fast_netstack.go missing innerTcpKeepaliveIdle duration", m.find());
        assertTrue("innerTcpKeepaliveIdle must be >= 60s", Integer.parseInt(m.group(1)) >= 60);

        String leaseStore = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgHubLeaseStore.java"));
        assertTrue("WgHubLeaseStore must use half-TTL checkpoint (ttlMs / 2L)",
                leaseStore.contains("(ttlMs / 2L)"));
    }

    @Test
    public void testS66ReconnectHandoffAndExternalVpnInvariants() throws IOException {
        Path root = resolveRepoRoot();
        String hubLease = readUtf8(root.resolve("wgbridge-go/hub_lease.go"));
        String expiredBody = extractGoFunctionBody(hubLease, "func IsHubLeaseExpired() bool");
        assertFalse("IsHubLeaseExpired must not increment hubLeaseSendDrops",
                expiredBody.contains("sendDrops") || expiredBody.contains("SendDrops"));

        String provider = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/KeepaliveStatusProvider.java"));
        assertTrue("KeepaliveStatusProvider must gate reclaimUncontestedLeaseLocal on reclaimUncontested && expectedLeaderEpoch > 0L",
                Pattern.compile("if\\s*\\(\\s*reclaimUncontested\\s*&&\\s*expectedLeaderEpoch\\s*>\\s*0L\\s*\\)\\s*\\{[^}]*reclaimUncontestedLeaseLocal")
                        .matcher(provider).find());

        String wgMgr = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WireGuardManager.java"));
        int claimIdx = wgMgr.indexOf("WgHubLeaseStore.claimPreStartHubLease(");
        int startIdx = wgMgr.indexOf("Wgbridge.startTunnelAdvancedWithEpoch(");
        assertTrue("Missing claimPreStartHubLease", claimIdx >= 0);
        assertTrue("Missing startTunnelAdvancedWithEpoch", startIdx >= 0);
        assertTrue("claimPreStartHubLease must appear before startTunnelAdvancedWithEpoch", claimIdx < startIdx);

        String bridge = readUtf8(root.resolve("wgbridge-go/bridge.go"));
        String watchdogBody = extractGoFunctionBody(bridge, "func masqueWatchdogLoop(");
        int internalCalls = countOccurrences(watchdogBody, "forceRebindAndHandshakeInternal(false)");
        assertTrue("masqueWatchdogLoop must have >= 5 forceRebindAndHandshakeInternal(false) calls, got " + internalCalls,
                internalCalls >= 5);
        assertFalse("masqueWatchdogLoop must not call ForceRebindAndHandshake()",
                watchdogBody.contains("ForceRebindAndHandshake()"));
        assertFalse("masqueWatchdogLoop must not call forceRebindAndHandshakeInternal(true)",
                watchdogBody.contains("forceRebindAndHandshakeInternal(true)"));
        assertTrue("bridge.go must define SetHostLinkMTUOnly",
                bridge.contains("func SetHostLinkMTUOnly("));

        String handoff = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgNetworkHandoffHelper.java"));
        String validatedBody = extractJavaMethodBody(handoff, "private static boolean hasValidatedUnderlyingNetwork(");
        String cellularBody = extractJavaMethodBody(handoff, "private static boolean hasCellularUnderlyingNetwork(");
        assertTrue("hasValidatedUnderlyingNetwork must guard NET_CAPABILITY_NOT_SUSPENDED with Build.VERSION_CODES.P",
                validatedBody.contains("Build.VERSION_CODES.P") && validatedBody.contains("NET_CAPABILITY_NOT_SUSPENDED"));
        assertTrue("hasCellularUnderlyingNetwork must guard NET_CAPABILITY_NOT_SUSPENDED with Build.VERSION_CODES.P",
                cellularBody.contains("Build.VERSION_CODES.P") && cellularBody.contains("NET_CAPABILITY_NOT_SUSPENDED"));
        String mtuBody = extractJavaMethodBody(handoff, "static void syncHostLinkMtuSensorNoRebind(");
        assertTrue("syncHostLinkMtuSensorNoRebind must invoke setHostLinkMTUOnly",
                mtuBody.contains("setHostLinkMTUOnly("));
    }

    @Test
    public void testUuD3_01_ExplicitCertTrustRejectsPublicLspatchAndAospKeys() throws IOException {
        Path root = resolveRepoRoot();
        String provider = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/KeepaliveStatusProvider.java"));
        assertTrue("KNOWN_OFFICIAL_CERTS missing", provider.contains("KNOWN_OFFICIAL_CERTS"));
        assertFalse("Public LSPatch test key CN=xiawanli must never be trusted",
                provider.toLowerCase().contains("c081890c"));
        assertFalse("AOSP testkey must never be trusted",
                provider.toLowerCase().contains("a40da80a"));
    }

    @Test
    public void testUuD3_02_ZeroCliArgvDaemonTokenAndHardenedWriteFile() throws IOException {
        Path root = resolveRepoRoot();
        Path javaRoot = root.resolve("app/src/main/java");
        try (Stream<Path> walk = Files.walk(javaRoot)) {
            Iterable<Path> files = walk.filter(p -> p.toString().endsWith(".java"))::iterator;
            for (Path p : files) {
                assertFalse(p.getFileName() + " must never pass token:s: via CLI argv",
                        readUtf8(p).contains("token:s:"));
            }
        }
        String daemon = readUtf8(javaRoot.resolve("org/telegram/wgplus/module/DaemonProcessHelper.java"));
        assertTrue("DaemonProcessHelper must implement binary WRITE_FILE command",
                daemon.contains("WRITE_FILE "));
        assertTrue("DaemonProcessHelper must set Os.umask(0077)",
                daemon.contains("Os.umask(0077)"));
        assertTrue("DaemonProcessHelper must open files with O_NOFOLLOW",
                daemon.contains("O_NOFOLLOW"));
    }

    @Test
    public void testUuD3_03_KeystoreNoAliasWipeAndAtomicSoftwareFallback() throws IOException {
        Path root = resolveRepoRoot();
        String ks = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgKeystoreCrypto.java"));
        assertFalse("WgKeystoreCrypto must never wipe Keystore alias via deleteEntry",
                ks.contains("deleteEntry("));
        assertTrue("WgKeystoreCrypto must support enc:v2: file-backed fallback",
                ks.contains("\"enc:v2:\""));
        assertTrue("WgKeystoreCrypto must use atomic 0600 octal mode writes",
                ks.contains("writeFileAtomic0600(")
                        && Pattern.compile("(?<![A-Za-z0-9_])0600(?![A-Za-z0-9_])").matcher(ks).find());
    }

    @Test
    public void testUuD3_04_EncryptedSyncMirrorAadAndSocksPassAtRest() throws IOException {
        Path root = resolveRepoRoot();
        String sync = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgSyncAndCreds.java"));
        assertTrue("WgSyncAndCreds must encrypt mirrors with enc:m1:",
                sync.contains("\"enc:m1:\""));
        assertTrue("WgSyncAndCreds must bind mirror AAD to targetPkg",
                sync.contains("updateAAD((\"wgplus-mirror-v1|\" + targetPkg)"));
        assertTrue("WgSyncAndCreds must encrypt persisted socksPass",
                sync.contains("putEncryptedPrefSecret(eff, ed, WireGuardManager.KEY_PERSISTED_SOCKS_PASS"));
        assertTrue("WgSyncAndCreds must report mirror skips via WgMirrorDiagnostics",
                sync.contains("WgMirrorDiagnostics.logSkip("));
    }

    @Test
    public void testUuD3_05_UpdaterB1FiveGateCryptoAndZeroFileProvider() throws IOException {
        Path root = resolveRepoRoot();
        String gradle = readUtf8(root.resolve("app/build.gradle"));
        String manifest = readUtf8(root.resolve("app/src/main/AndroidManifest.xml"));
        String updater = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgInAppUpdater.java"));
        String enforcer = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgUpdateEnforcer.java"));
        String verifier = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgUpdateManifestVerifier.java"));
        String proguard = readUtf8(root.resolve("app/proguard-rules.pro"));

        assertTrue("bcprov-jdk15to18:1.87 required", gradle.contains("org.bouncycastle:bcprov-jdk15to18:1.87"));
        assertFalse("bcprov 1.81 banned", gradle.contains("bcprov-jdk15to18:1.81"));
        assertTrue("conscrypt-android:2.10.0 required", gradle.contains("org.conscrypt:conscrypt-android:2.10.0"));
        assertFalse("androidx.core forbidden in app/build.gradle", gradle.contains("androidx.core"));
        assertFalse("FileProvider forbidden in AndroidManifest.xml", manifest.contains("FileProvider"));
        assertFalse("FileProvider forbidden in WgInAppUpdater.java", updater.contains("FileProvider"));
        assertTrue("Native PackageInstaller.Session.openWrite required", updater.contains("session.openWrite("));
        assertTrue("Ed25519Signer keep rule required in proguard-rules.pro",
                proguard.contains("org.bouncycastle.crypto.signers.Ed25519Signer"));
        assertTrue("Dual Ed25519 public keys required",
                verifier.contains("ED25519_PRIMARY_PUB_HEX") && verifier.contains("ED25519_BACKUP_PUB_HEX"));
        assertTrue("P1 > P2 > P3 > P4 modal ladder required",
                enforcer.contains("P1_UPDATE_GATE")
                        && enforcer.contains("P2_PENDING_CLIENT_APPROVAL")
                        && enforcer.contains("P3_SPEED_CONFLICT")
                        && enforcer.contains("P4_TELEMETRY_CONSENT"));
        assertTrue("Monotonic floor persistence required", enforcer.contains("KEY_MIN_SUPPORTED_FLOOR"));
    }

    @Test
    public void testUuD3_06_UsageCounterSevenFieldsCapOptOutFailOpenAndWorkerPrivacy() throws Exception {
        Path root = resolveRepoRoot();
        String counter = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgUsageCounter.java"));
        byte[] payload = WgUsageCounter.buildPayloadJson(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "android",
                "2.1.3",
                29,
                "15",
                1760000000L
        );
        assertTrue("Usage payload exceeded 512 bytes: " + payload.length,
                payload.length <= WgUsageCounter.MAX_PAYLOAD_BYTES);
        String json = new String(payload, StandardCharsets.UTF_8);
        Set<String> expectedKeys = new HashSet<>(Arrays.asList(
                "schemaVersion", "installHash", "platform", "appVersion", "versionCode", "osMajor", "bucketTs"
        ));
        JSONObject parsedPayload = new JSONObject(json);
        assertEquals("Usage payload must contain exact 7 keys", 7, parsedPayload.length());
        for (String key : expectedKeys) {
            assertTrue("Missing usage payload key: " + key, parsedPayload.has(key));
        }
        assertEquals("MAX_PAYLOAD_BYTES must be 512", 512, WgUsageCounter.MAX_PAYLOAD_BYTES);
        assertTrue("MIN_NEXT_PING_SEC must be >= 14400", WgUsageCounter.MIN_NEXT_PING_SEC >= 14400L);
        assertTrue("MAX_NEXT_PING_SEC must be <= 86400", WgUsageCounter.MAX_NEXT_PING_SEC <= 86400L);
        assertTrue("Usage counter must support opt-out",
                counter.contains("KEY_OPT_OUT") && counter.contains("OptOutState.OPTED_OUT"));
        String hashV1 = WgUsageCounter.computeInstallHash("salt-abc", "android", "2.1.3");
        String hashV2 = WgUsageCounter.computeInstallHash("salt-abc", "android", "2.2.0");
        assertEquals("installHash must be 64-hex SHA-256", 64, hashV1.length());
        assertFalse("installHash must rotate across app versions", hashV1.equals(hashV2));
        assertTrue("Usage counter must disable redirects", counter.contains("setInstanceFollowRedirects(false)"));
        assertFalse("HTTP endpoint must be rejected", WgUsageCounter.isHttpsEndpoint("http://example.com/v1/ping"));
        String counterLower = counter.toLowerCase(Locale.ROOT);
        assertFalse("STATS_READ_TOKEN must never be embedded in client", counter.contains("STATS_READ_TOKEN"));
        assertFalse("Authorization header must never be embedded in client", counterLower.contains("authorization"));
        assertFalse("Bearer token must never be embedded in client", counterLower.contains("bearer"));

        String schema = readUtf8(root.resolve("infra/usage-counter-worker/schema.sql"));
        assertFalse("D1 schema must have zero secondary indexes",
                Pattern.compile("(?i)\\bCREATE\\s+(?:UNIQUE\\s+)?INDEX\\b").matcher(schema).find());
        String wrangler = readUtf8(root.resolve("infra/usage-counter-worker/wrangler.toml"));
        assertTrue("[observability] must set enabled = false and head_sampling_rate = 0 without crossing sections",
                Pattern.compile("(?m)^\\[observability\\]\\s*$[^\\[]*?^enabled\\s*=\\s*false\\b").matcher(wrangler).find()
                        && Pattern.compile("(?m)^\\[observability\\]\\s*$[^\\[]*?^head_sampling_rate\\s*=\\s*0\\b").matcher(wrangler).find());
        assertTrue("[observability.logs] must set enabled = false and invocation_logs = false",
                Pattern.compile("(?m)^\\[observability\\.logs\\]\\s*$[^\\[]*?^enabled\\s*=\\s*false\\b").matcher(wrangler).find()
                        && Pattern.compile("(?m)^\\[observability\\.logs\\]\\s*$[^\\[]*?^invocation_logs\\s*=\\s*false\\b").matcher(wrangler).find());
        assertTrue("[observability.traces] must set enabled = false and head_sampling_rate = 0 without crossing sections",
                Pattern.compile("(?m)^\\[observability\\.traces\\]\\s*$[^\\[]*?^enabled\\s*=\\s*false\\b").matcher(wrangler).find()
                        && Pattern.compile("(?m)^\\[observability\\.traces\\]\\s*$[^\\[]*?^head_sampling_rate\\s*=\\s*0\\b").matcher(wrangler).find());
    }

    @Test
    public void testUuD3_07_StructuredLoggerPreInitCrashAndDiskRedaction() throws IOException {
        Path root = resolveRepoRoot();
        String logger = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/WgStructuredLogger.java"));
        assertTrue("WgStructuredLogger must cap files at 512KB",
                logger.contains("MAX_LOG_FILE_BYTES = 512 * 1024"));
        assertTrue("WgStructuredLogger must rotate 2 files",
                logger.contains("MAX_ROTATED_FILES = 2")
                        && logger.contains("wgplus_diag.0.jsonl")
                        && logger.contains("wgplus_diag.1.jsonl"));
        assertTrue("WgStructuredLogger must install pre-init uncaught exception handler",
                logger.contains("setDefaultUncaughtExceptionHandler("));
        assertTrue("WgStructuredLogger must redact Bearer/JWT/Email before disk write",
                logger.contains("BEARER_RE") && logger.contains("JWT_RE") && logger.contains("EMAIL_RE"));
    }

    @Test
    public void testUuD3_08_ProviderCallerIdentityMultiSignerAndQuickbootGuards() throws IOException {
        Path root = resolveRepoRoot();
        String provider = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/KeepaliveStatusProvider.java"));
        assertTrue("KeepaliveStatusProvider must clear calling identity",
                provider.contains("Binder.clearCallingIdentity()"));
        assertTrue("KeepaliveStatusProvider must reject multiple signers on API 28+",
                provider.contains("hasMultipleSigners()"));

        String boot = readUtf8(root.resolve("app/src/main/java/org/telegram/wgplus/module/BootContinuityReceiver.java"));
        String manifest = readUtf8(root.resolve("app/src/main/AndroidManifest.xml"));
        assertTrue("BootContinuityReceiver must handle QUICKBOOT_POWERON",
                boot.contains("android.intent.action.QUICKBOOT_POWERON"));
        assertTrue("AndroidManifest must register QUICKBOOT_POWERON",
                manifest.contains("android.intent.action.QUICKBOOT_POWERON"));
    }

    @Test
    public void testUuD3_09_GoFailClosedUdpCsprngDnsNewRenoMasque1180AndCookiesOff() throws IOException {
        Path root = resolveRepoRoot();
        String socks5 = readUtf8(root.resolve("wgbridge-go/socks5.go"));
        String openFnBody = extractGoFunctionBody(socks5, "func openFullConePacketConn(");
        assertFalse("openFullConePacketConn must never fall back to host net.ListenPacket",
                openFnBody.contains("net.ListenPacket"));
        assertTrue("openFullConePacketConn must fail closed by returning an error",
                openFnBody.contains("return nil, errors.New("));

        String doh = readUtf8(root.resolve("wgbridge-go/doh.go"));
        assertTrue("doh.go must import crypto/rand", doh.contains("\"crypto/rand\""));
        assertFalse("doh.go must not import math/rand", doh.contains("\"math/rand\""));
        String txFnBody = extractGoFunctionBody(doh, "func cryptoRandDnsTxID() uint16");
        assertTrue("cryptoRandDnsTxID must read CSPRNG bytes via rand.Read(",
                txFnBody.contains("rand.Read("));

        String netstack = readUtf8(root.resolve("wgbridge-go/fast_netstack.go"));
        assertTrue("fast_netstack.go must preserve NewReno", netstack.contains("CongestionControlOption(\"reno\")"));
        assertTrue("fast_netstack.go must preserve TCPRecovery(0)", netstack.contains("TCPRecovery(0)"));
        String masque = readUtf8(root.resolve("wgbridge-go/masque.go"));
        assertTrue("masque.go must preserve 1180 MTU ceiling",
                Pattern.compile("masqueMaxInnerMTU\\s*=\\s*1180\\b").matcher(masque).find());
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(root.resolve("wgbridge-go"), "*.go")) {
            for (Path p : ds) {
                String src = readUtf8(p);
                assertFalse(p.getFileName() + " must keep DisableCookies OFF",
                        Pattern.compile("DisableCookies\\s*[:=]\\s*true").matcher(src).find());
            }
        }
    }

    @Test
    public void testUuD3_10_ZeroXcMethodReplacementZeroCameraZeroEmDashAndOfflineCiSigning() throws IOException {
        Path root = resolveRepoRoot();
        Path javaRoot = root.resolve("app/src/main/java");
        try (Stream<Path> walk = Files.walk(javaRoot)) {
            Iterable<Path> files = walk.filter(p -> p.toString().endsWith(".java"))::iterator;
            for (Path p : files) {
                String src = readUtf8(p);
                assertFalse(p.getFileName() + " must never use XC_MethodReplacement",
                        src.contains("XC_MethodReplacement"));
            }
        }
        String manifest = readUtf8(root.resolve("app/src/main/AndroidManifest.xml"));
        assertFalse("CAMERA permission forbidden", manifest.contains("android.permission.CAMERA"));

        Path agentsPath = root.resolve("AGENTS.md");
        if (Files.isRegularFile(agentsPath)) {
            assertFalse("AGENTS.md contains U+2014 em-dash", readUtf8(agentsPath).contains("\u2014"));
        }
        Path aiContextDir = root.resolve("AI_CONTEXT");
        if (Files.isDirectory(aiContextDir)) {
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(aiContextDir, "*.md")) {
                for (Path p : ds) {
                    assertFalse(p.getFileName() + " contains U+2014 em-dash", readUtf8(p).contains("\u2014"));
                }
            }
        }
        String relWin = readUtf8(root.resolve(".github/workflows/release-windows.yml"));
        assertFalse("release-windows.yml must keep Ed25519 private key offline",
                relWin.contains("WGPLUS_UPDATER_ED25519_PRIV_HEX"));
    }
}
