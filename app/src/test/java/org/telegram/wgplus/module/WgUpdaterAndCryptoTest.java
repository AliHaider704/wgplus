package org.telegram.wgplus.module;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.junit.After;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class WgUpdaterAndCryptoTest {

    @After
    public void tearDown() {
        WgUpdateEnforcer.resetForTests();
    }

    private static AsymmetricCipherKeyPair genKeyPair() {
        Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator();
        gen.init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        return gen.generateKeyPair();
    }

    private static byte[] signRaw(Ed25519PrivateKeyParameters priv, byte[] payload) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, priv);
        signer.update(payload, 0, payload.length);
        return signer.generateSignature();
    }

    private static String pubHex(AsymmetricCipherKeyPair kp) {
        Ed25519PublicKeyParameters pub = (Ed25519PublicKeyParameters) kp.getPublic();
        return WgUpdateManifestVerifier.hexEncodeLower(pub.getEncoded());
    }

    private static String buildValidManifestJson(String latest, String minSupported, String releaseUrl, String dlUrl) {
        String sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        return "{"
                + "\"schemaVersion\":1,"
                + "\"latestVersion\":\"" + latest + "\","
                + "\"minSupportedVersion\":\"" + minSupported + "\","
                + "\"releaseUrl\":\"" + releaseUrl + "\","
                + "\"assets\":{"
                + "\"universal\":{\"name\":\"WireGuardPlus-" + latest + ".apk\",\"sha256\":\"" + sha + "\",\"sizeBytes\":12345,\"browserDownloadUrl\":\"" + dlUrl + "\",\"apiAssetUrl\":\"https://api.github.com/repos/AliHaider704/wgplus/releases/assets/12345\"},"
                + "\"arm64-v8a\":{\"name\":\"WireGuardPlus-" + latest + "-arm64-v8a.apk\",\"sha256\":\"" + sha + "\",\"sizeBytes\":12345,\"browserDownloadUrl\":\"" + dlUrl + "\"},"
                + "\"armeabi-v7a\":{\"name\":\"WireGuardPlus-" + latest + "-armeabi-v7a.apk\",\"sha256\":\"" + sha + "\",\"sizeBytes\":12345,\"browserDownloadUrl\":\"" + dlUrl + "\"},"
                + "\"windows-x64\":{\"name\":\"WireGuardPlus-Windows-x64.exe\",\"sha256\":\"" + sha + "\",\"sizeBytes\":54321,\"browserDownloadUrl\":\"" + dlUrl + "\"}"
                + "},"
                + "\"notesEn\":[\"Security fix\"],"
                + "\"notesAr\":[\"تحديث أمني\"]"
                + "}";
    }

    @Test
    public void testEd25519PrimaryBackupTamperRogueAndFormats() {
        AsymmetricCipherKeyPair prim = genKeyPair();
        AsymmetricCipherKeyPair back = genKeyPair();
        AsymmetricCipherKeyPair rogue = genKeyPair();
        String primPub = pubHex(prim);
        String backPub = pubHex(back);

        byte[] payload = "wireguard-plus-manifest-payload".getBytes(StandardCharsets.UTF_8);
        byte[] primSig = signRaw((Ed25519PrivateKeyParameters) prim.getPrivate(), payload);
        byte[] backSig = signRaw((Ed25519PrivateKeyParameters) back.getPrivate(), payload);
        byte[] rogueSig = signRaw((Ed25519PrivateKeyParameters) rogue.getPrivate(), payload);

        String primSigWithName = WgUpdateManifestVerifier.hexEncodeLower(primSig) + "  update-manifest.json\n";
        String backSigRawHex = WgUpdateManifestVerifier.hexEncodeLower(backSig);
        String primSigB64 = Base64.getEncoder().encodeToString(primSig);

        assertTrue(WgUpdateManifestVerifier.verifyEd25519SignatureText(payload, primSigWithName, primPub, backPub));
        assertTrue(WgUpdateManifestVerifier.verifyEd25519SignatureText(payload, backSigRawHex, primPub, backPub));
        assertTrue(WgUpdateManifestVerifier.verifyEd25519SignatureText(payload, primSigB64, primPub, backPub));
        assertTrue(WgUpdateManifestVerifier.verifyEd25519Raw(payload, primSig, primPub, backPub));

        assertFalse(WgUpdateManifestVerifier.verifyEd25519SignatureText(
                "wireguard-plus-manifest-TAMPERED".getBytes(StandardCharsets.UTF_8), primSigWithName, primPub, backPub));
        assertFalse(WgUpdateManifestVerifier.verifyEd25519Raw(payload, rogueSig, primPub, backPub));
        assertFalse(WgUpdateManifestVerifier.verifyEd25519SignatureText(payload, "", primPub, backPub));
        assertFalse(WgUpdateManifestVerifier.verifyEd25519SignatureText(payload, "deadbeef", primPub, backPub));
    }

    @Test
    public void testManifestB1MandatoryVsOptionalAndRejections() {
        AsymmetricCipherKeyPair prim = genKeyPair();
        String pub = pubHex(prim);
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) prim.getPrivate();

        String relUrl = "https://github.com/AliHaider704/wgplus/releases/tag/v2.2.0";
        String dlUrl = "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/WireGuardPlus-2.2.0.apk";

        // Mandatory B1: running 2.1.3 < minSupported 2.2.0
        byte[] mandatoryRaw = buildValidManifestJson("2.2.0", "2.2.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        String mandatorySig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, mandatoryRaw)) + "  update-manifest.json\n";
        WgUpdateManifestVerifier.Manifest mMand = WgUpdateManifestVerifier.parseAndVerifyManifest(mandatoryRaw, mandatorySig, pub);
        assertTrue(WgUpdateEnforcer.applyVerifiedManifest(mMand, "2.1.3"));
        assertTrue(WgUpdateEnforcer.isHardTunnelBlocked());
        assertFalse(WgUpdateEnforcer.isOptionalUpdateAvailable("2.1.3"));

        // Optional (fresh client with no prior higher floor): running 2.1.3 >= minSupported 2.1.0, < latest 2.2.0
        WgUpdateEnforcer.resetForTests();
        byte[] optRaw = buildValidManifestJson("2.2.0", "2.1.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        String optSig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, optRaw));
        WgUpdateManifestVerifier.Manifest mOpt = WgUpdateManifestVerifier.parseAndVerifyManifest(optRaw, optSig, pub);
        assertFalse(WgUpdateEnforcer.applyVerifiedManifest(mOpt, "2.1.3"));
        assertFalse(WgUpdateEnforcer.isHardTunnelBlocked());
        assertTrue(WgUpdateEnforcer.isOptionalUpdateAvailable("2.1.3"));

        // Untrusted release URL must fail closed even with valid signature
        byte[] badUrlRaw = buildValidManifestJson("2.2.0", "2.1.0", "https://evil.com/releases/v2.2.0", dlUrl).getBytes(StandardCharsets.UTF_8);
        String badUrlSig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, badUrlRaw));
        try {
            WgUpdateManifestVerifier.parseAndVerifyManifest(badUrlRaw, badUrlSig, pub);
            fail("expected SecurityException for untrusted releaseUrl");
        } catch (SecurityException expected) {
            assertNotNull(expected.getMessage());
        }

        // SHA256SUMS verification + tamper rejection
        String sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        byte[] sumsRaw = (sha + "  WireGuardPlus-2.2.0.apk\n").getBytes(StandardCharsets.UTF_8);
        String sumsSig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, sumsRaw));
        assertEquals(sha, WgUpdateManifestVerifier.parseAndVerifySha256Sums(sumsRaw, sumsSig, "WireGuardPlus-2.2.0.apk", pub));
        try {
            WgUpdateManifestVerifier.parseAndVerifySha256Sums(
                    (sha + "  WireGuardPlus-2.2.0.apk\n#evil\n").getBytes(StandardCharsets.UTF_8),
                    sumsSig, "WireGuardPlus-2.2.0.apk", pub);
            fail("expected tamper rejection");
        } catch (SecurityException expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test
    public void testUrlAllowlistsAndStrictSemver() {
        assertTrue(WgUpdateManifestVerifier.isAllowedReleaseUrl(
                "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/WireGuardPlus-2.2.0.apk"));
        assertFalse(WgUpdateManifestVerifier.isAllowedReleaseUrl(
                "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/../evil.apk"));
        assertFalse(WgUpdateManifestVerifier.isAllowedReleaseUrl(
                "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/a.apk?x=1"));
        assertFalse(WgUpdateManifestVerifier.isAllowedReleaseUrl(
                "https://user@github.com/AliHaider704/wgplus/releases/download/v2.2.0/a.apk"));

        assertTrue(WgUpdateManifestVerifier.isAllowedApiAssetUrl(
                "https://api.github.com/repos/AliHaider704/wgplus/releases/assets/987654"));
        assertFalse(WgUpdateManifestVerifier.isAllowedApiAssetUrl(
                "https://api.github.com/repos/AliHaider704/wgplus/releases/assets/987abc"));

        assertTrue(WgUpdateManifestVerifier.isAllowedRedirectUrl(
                "https://objects.githubusercontent.com:443/github-production-release-asset?sig=abc"));
        assertTrue(WgUpdateManifestVerifier.isAllowedRedirectUrl("https://github.com./AliHaider704/wgplus"));
        assertFalse(WgUpdateManifestVerifier.isAllowedRedirectUrl("http://objects.githubusercontent.com/file"));
        assertFalse(WgUpdateManifestVerifier.isAllowedRedirectUrl("https://evilgithubusercontent.com/file"));
        assertFalse(WgUpdateManifestVerifier.isAllowedRedirectUrl("https://github.com.evil.com/file"));

        assertTrue(WgUpdateManifestVerifier.isNewer("2.1.4", "2.1.3"));
        assertFalse(WgUpdateManifestVerifier.isNewer("2.1.3", "2.1.3"));
        assertFalse(WgUpdateManifestVerifier.isNewer("2.1.3-beta", "2.1.2"));
        assertFalse(WgUpdateManifestVerifier.isNewer("2.1", "2.0.0"));
        assertTrue(WgUpdateManifestVerifier.isBelowMinSupported("2.1.2", "2.1.3"));
        assertFalse(WgUpdateManifestVerifier.isBelowMinSupported("2.1.3", "2.1.3"));
    }

    @Test
    public void testModalPriorityLadderP1ThroughP4() {
        // P1 always wins
        assertTrue(WgUpdateEnforcer.canShowModal(WgUpdateEnforcer.ModalPriority.P1_UPDATE_GATE, true, true, true));
        // P2 blocked by P1 only
        assertFalse(WgUpdateEnforcer.canShowModal(WgUpdateEnforcer.ModalPriority.P2_PENDING_CLIENT_APPROVAL, true, false, false));
        assertTrue(WgUpdateEnforcer.canShowModal(WgUpdateEnforcer.ModalPriority.P2_PENDING_CLIENT_APPROVAL, false, true, true));
        // P3 blocked by P1 and P2
        assertFalse(WgUpdateEnforcer.canShowModal(WgUpdateEnforcer.ModalPriority.P3_SPEED_CONFLICT, true, false, false));
        assertFalse(WgUpdateEnforcer.canShowModal(WgUpdateEnforcer.ModalPriority.P3_SPEED_CONFLICT, false, true, false));
        assertTrue(WgUpdateEnforcer.canShowModal(WgUpdateEnforcer.ModalPriority.P3_SPEED_CONFLICT, false, false, true));
        // P4 blocked by P1, P2, and P3
        assertFalse(TelemetryConsentDialog.isBlockedByModalLadder(false, false, false));
        assertTrue(TelemetryConsentDialog.isBlockedByModalLadder(true, false, false));
        assertTrue(TelemetryConsentDialog.isBlockedByModalLadder(false, true, false));
        assertTrue(TelemetryConsentDialog.isBlockedByModalLadder(false, false, true));
    }

    @Test
    public void testFiveGateHelpersAndInstallStreamValidation() throws Exception {
        AsymmetricCipherKeyPair kp = genKeyPair();
        String relUrl = "https://github.com/AliHaider704/wgplus/releases/tag/v2.2.0";
        String dlUrl = "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/WireGuardPlus-2.2.0.apk";
        byte[] raw = buildValidManifestJson("2.2.0", "2.1.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        String sig = WgUpdateManifestVerifier.hexEncodeLower(signRaw((Ed25519PrivateKeyParameters) kp.getPrivate(), raw));
        WgUpdateManifestVerifier.Manifest m = WgUpdateManifestVerifier.parseAndVerifyManifest(raw, sig, pubHex(kp));
        WgUpdateManifestVerifier.ManifestAsset asset = m.selectAndroidAsset(new String[]{"arm64-v8a"});

        // Gate 1: allowlist + anti-downgrade
        assertTrue(WgInAppUpdater.validateGate1AllowlistAndAntiDowngrade(m, asset, "2.1.3"));
        assertFalse(WgInAppUpdater.validateGate1AllowlistAndAntiDowngrade(m, asset, "2.2.0"));
        assertFalse(WgInAppUpdater.validateGate1AllowlistAndAntiDowngrade(m, asset, "2.3.0"));

        // Gate 3: size + PK\x03\x04 magic + SHA-256
        File tmpZip = File.createTempFile("wgplus-test-", ".apk");
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            baos.write(new byte[]{'P', 'K', 0x03, 0x04, 1, 2, 3, 4});
            byte[] data = baos.toByteArray();
            try (FileOutputStream fos = new FileOutputStream(tmpZip)) {
                fos.write(data);
            }
            String digest = WgUpdateManifestVerifier.hexEncodeLower(MessageDigest.getInstance("SHA-256").digest(data));
            assertTrue(WgInAppUpdater.verifyFileGate3SizeMagicSha256(tmpZip, data.length, digest));
            assertFalse(WgInAppUpdater.verifyFileGate3SizeMagicSha256(tmpZip, data.length + 1, digest));
            assertFalse(WgInAppUpdater.verifyFileGate3SizeMagicSha256(tmpZip, data.length,
                    "0000000000000000000000000000000000000000000000000000000000000000"));
            // Bad magic fails
            try (FileOutputStream fos = new FileOutputStream(tmpZip)) {
                fos.write(new byte[]{'M', 'Z', 0x00, 0x00});
            }
            String mzDigest = WgUpdateManifestVerifier.hexEncodeLower(
                    MessageDigest.getInstance("SHA-256").digest(new byte[]{'M', 'Z', 0x00, 0x00}));
            assertFalse(WgInAppUpdater.verifyFileGate3SizeMagicSha256(tmpZip, 4, mzDigest));
        } finally {
            //noinspection ResultOfMethodCallIgnored
            tmpZip.delete();
        }

        // Gate 4: single signer only
        String single = WgInAppUpdater.computeSingleSignerSha256FromCertBytes(new byte[][]{new byte[]{1, 2, 3}});
        assertTrue(WgUpdateManifestVerifier.isLowercaseSha256Hex(single));
        assertEquals("", WgInAppUpdater.computeSingleSignerSha256FromCertBytes(null));
        assertEquals("", WgInAppUpdater.computeSingleSignerSha256FromCertBytes(new byte[][]{}));
        assertEquals("", WgInAppUpdater.computeSingleSignerSha256FromCertBytes(new byte[][]{new byte[]{1}, new byte[]{2}}));

        assertTrue(WgInAppUpdater.isContentRangeStartingAt("bytes 1024-4095/4096", 1024));
        assertFalse(WgInAppUpdater.isContentRangeStartingAt("bytes 0-4095/4096", 1024));

        // INSTALL_STREAM size validation
        assertEquals(1L, DaemonProcessHelper.parseInstallStreamSize("1"));
        assertEquals(DaemonProcessHelper.MAX_INSTALL_STREAM_BYTES,
                DaemonProcessHelper.parseInstallStreamSize(Long.toString(DaemonProcessHelper.MAX_INSTALL_STREAM_BYTES)));
        assertEquals(-1L, DaemonProcessHelper.parseInstallStreamSize("0"));
        assertEquals(-1L, DaemonProcessHelper.parseInstallStreamSize("-5"));
        assertEquals(-1L, DaemonProcessHelper.parseInstallStreamSize(Long.toString(DaemonProcessHelper.MAX_INSTALL_STREAM_BYTES + 1L)));
        assertEquals(-1L, DaemonProcessHelper.parseInstallStreamSize("123;rm -rf /"));
    }

    @Test
    public void testLspatchModeClassification() {
        assertEquals(WgUpdateEnforcer.LspatchMode.LSPATCH_PORTABLE,
                WgUpdateEnforcer.classifyLspatchMode(new String[]{"module.apk"}, null, true));
        assertEquals(WgUpdateEnforcer.LspatchMode.LSPATCH_PORTABLE,
                WgUpdateEnforcer.classifyLspatchMode(new String[]{}, "{\"useManager\":false}", true));
        assertEquals(WgUpdateEnforcer.LspatchMode.LSPATCH_LOCAL,
                WgUpdateEnforcer.classifyLspatchMode(new String[]{}, "{\"useManager\":true}", true));
        assertEquals(WgUpdateEnforcer.LspatchMode.LSPATCH_LOCAL,
                WgUpdateEnforcer.classifyLspatchMode(null, null, true));
        assertEquals(WgUpdateEnforcer.LspatchMode.NONE,
                WgUpdateEnforcer.classifyLspatchMode(null, null, false));
    }

    @Test
    public void testHookedTelegramRejectionMonotonicFloorAndPartialManifest() {
        // Companion package restriction
        assertTrue(WgInAppUpdater.isCompanionPackage("org.telegram.wgplus.module"));
        assertFalse(WgInAppUpdater.isCompanionPackage("org.telegram.plus"));
        assertFalse(WgInAppUpdater.isCompanionPackage(null));

        // Partial manifest pair fails closed
        assertFalse(UpdateGate.hasCompleteManifestPairOrFail("", ""));
        assertTrue(UpdateGate.hasCompleteManifestPairOrFail(
                "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/update-manifest.json",
                "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/update-manifest.json.sig"));
        try {
            UpdateGate.hasCompleteManifestPairOrFail(
                    "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/update-manifest.json", "");
            fail("expected SecurityException on partial manifest pair");
        } catch (SecurityException expected) {
            assertNotNull(expected.getMessage());
        }

        // Monotonic floor rejects replay of older signed manifest with lower minSupportedVersion
        AsymmetricCipherKeyPair kp = genKeyPair();
        String pub = pubHex(kp);
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) kp.getPrivate();
        String relUrl = "https://github.com/AliHaider704/wgplus/releases/tag/v2.2.0";
        String dlUrl = "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/WireGuardPlus-2.2.0.apk";

        byte[] highRaw = buildValidManifestJson("2.2.0", "2.2.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        String highSig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, highRaw));
        WgUpdateManifestVerifier.Manifest highM = WgUpdateManifestVerifier.parseAndVerifyManifest(highRaw, highSig, pub);
        assertTrue(WgUpdateEnforcer.applyVerifiedManifest(highM, "2.1.3"));
        assertEquals("2.2.0", WgUpdateEnforcer.getHighestMinSupportedFloor());
        assertTrue(WgUpdateEnforcer.isHardTunnelBlocked());

        byte[] replayLowRaw = buildValidManifestJson("2.2.0", "2.1.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        String replayLowSig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, replayLowRaw));
        WgUpdateManifestVerifier.Manifest replayLowM = WgUpdateManifestVerifier.parseAndVerifyManifest(replayLowRaw, replayLowSig, pub);
        assertTrue(WgUpdateEnforcer.applyVerifiedManifest(replayLowM, "2.1.3"));
        assertEquals("2.2.0", WgUpdateEnforcer.getHighestMinSupportedFloor());
        assertTrue(WgUpdateEnforcer.isHardTunnelBlocked());

        // Safe when no dialog active
        UpdateGate.dismissActiveIfShowing();

        // Daemon pm install Success parser
        assertTrue(DaemonProcessHelper.isInstallSuccessOutput("Performing Streamed Install\nSuccess\n"));
        assertFalse(DaemonProcessHelper.isInstallSuccessOutput("Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]"));
        assertFalse(DaemonProcessHelper.isInstallSuccessOutput("Not a Success line"));
    }

    @Test
    public void testConcurrentMonotonicFloorNeverDowngrades() throws Exception {
        AsymmetricCipherKeyPair kp = genKeyPair();
        String pub = pubHex(kp);
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) kp.getPrivate();
        String relUrl = "https://github.com/AliHaider704/wgplus/releases/tag/v2.2.0";
        String dlUrl = "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/WireGuardPlus-2.2.0.apk";

        byte[] highRaw = buildValidManifestJson("2.2.0", "2.2.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        byte[] lowRaw = buildValidManifestJson("2.2.0", "2.1.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        final WgUpdateManifestVerifier.Manifest highM = WgUpdateManifestVerifier.parseAndVerifyManifest(
                highRaw, WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, highRaw)), pub);
        final WgUpdateManifestVerifier.Manifest lowM = WgUpdateManifestVerifier.parseAndVerifyManifest(
                lowRaw, WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, lowRaw)), pub);

        Thread[] threads = new Thread[4];
        for (int i = 0; i < threads.length; i++) {
            final int idx = i;
            threads[i] = new Thread(() -> {
                for (int j = 0; j < 200; j++) {
                    WgUpdateEnforcer.applyVerifiedManifest(((idx + j) % 2 == 0) ? highM : lowM, "2.1.3");
                }
            });
            threads[i].start();
        }
        for (Thread t : threads) {
            t.join(5000L);
        }
        assertEquals("2.2.0", WgUpdateEnforcer.getHighestMinSupportedFloor());
        assertTrue(WgUpdateEnforcer.isHardTunnelBlocked());
    }

    @Test
    public void testMonotonicFloorPersistLockPreventsLowerOverwrite() throws Exception {
        AsymmetricCipherKeyPair kp = genKeyPair();
        String pub = pubHex(kp);
        byte[] highRaw = buildValidManifestJson("2.4.0", "2.4.0",
                "https://github.com/AliHaider704/wgplus/releases/tag/v2.4.0",
                "https://github.com/AliHaider704/wgplus/releases/download/v2.4.0/WireGuardPlus-2.4.0.apk").getBytes(StandardCharsets.UTF_8);
        byte[] lowRaw = buildValidManifestJson("2.3.0", "2.2.0",
                "https://github.com/AliHaider704/wgplus/releases/tag/v2.3.0",
                "https://github.com/AliHaider704/wgplus/releases/download/v2.3.0/WireGuardPlus-2.3.0.apk").getBytes(StandardCharsets.UTF_8);
        WgUpdateManifestVerifier.Manifest highM = WgUpdateManifestVerifier.parseAndVerifyManifest(
                highRaw, WgUpdateManifestVerifier.hexEncodeLower(signRaw((Ed25519PrivateKeyParameters) kp.getPrivate(), highRaw)), pub);
        WgUpdateManifestVerifier.Manifest lowM = WgUpdateManifestVerifier.parseAndVerifyManifest(
                lowRaw, WgUpdateManifestVerifier.hexEncodeLower(signRaw((Ed25519PrivateKeyParameters) kp.getPrivate(), lowRaw)), pub);

        final java.util.Map<String, Object> backing = new java.util.concurrent.ConcurrentHashMap<>();
        final android.content.SharedPreferences.Editor editor = (android.content.SharedPreferences.Editor)
                java.lang.reflect.Proxy.newProxyInstance(
                        android.content.SharedPreferences.Editor.class.getClassLoader(),
                        new Class<?>[]{android.content.SharedPreferences.Editor.class},
                        (p, m, a) -> {
                            if ("putString".equals(m.getName())) { backing.put((String) a[0], a[1]); return p; }
                            if ("commit".equals(m.getName())) { return Boolean.TRUE; }
                            return p;
                        });
        final android.content.SharedPreferences sp = (android.content.SharedPreferences)
                java.lang.reflect.Proxy.newProxyInstance(
                        android.content.SharedPreferences.class.getClassLoader(),
                        new Class<?>[]{android.content.SharedPreferences.class},
                        (p, m, a) -> {
                            if ("edit".equals(m.getName())) { return editor; }
                            if ("getString".equals(m.getName())) {
                                Object v = backing.get(a[0]);
                                return v instanceof String ? v : a[1];
                            }
                            return null;
                        });
        final android.content.Context ctx = new android.content.ContextWrapper(null) {
            @Override
            public android.content.SharedPreferences getSharedPreferences(String name, int mode) {
                return sp;
            }
        };

        Thread[] threads = new Thread[8];
        for (int i = 0; i < threads.length; i++) {
            final int idx = i;
            threads[i] = new Thread(() -> {
                for (int j = 0; j < 100; j++) {
                    WgUpdateEnforcer.applyVerifiedManifest(((idx + j) % 2 == 0) ? highM : lowM, "2.1.3", ctx);
                }
            });
            threads[i].start();
        }
        for (Thread t : threads) {
            t.join(5000L);
        }
        assertEquals("2.4.0", backing.get(WgUpdateEnforcer.KEY_MIN_SUPPORTED_FLOOR));
        assertEquals("2.4.0", WgUpdateEnforcer.getHighestMinSupportedFloor());
    }

    @Test
    public void testV220HardCutoffBlocks213AndAccepts220() throws Exception {
        WgUpdateEnforcer.resetForTests();
        AsymmetricCipherKeyPair kp = genKeyPair();
        String pub = pubHex(kp);
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) kp.getPrivate();
        String relUrl = "https://github.com/AliHaider704/wgplus/releases/tag/v2.2.0";
        String dlUrl = "https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/WireGuardPlus-2.2.0.apk";
        byte[] raw = buildValidManifestJson("2.2.0", "2.2.0", relUrl, dlUrl).getBytes(StandardCharsets.UTF_8);
        String sig = WgUpdateManifestVerifier.hexEncodeLower(signRaw(priv, raw));
        WgUpdateManifestVerifier.Manifest m = WgUpdateManifestVerifier.parseAndVerifyManifest(raw, sig, pub);

        for (String key : new String[]{"universal", "arm64-v8a", "armeabi-v7a", "windows-x64"}) {
            WgUpdateManifestVerifier.ManifestAsset asset = m.assets.get(key);
            assertNotNull("missing asset " + key, asset);
            assertTrue("asset URL must target v2.2.0: " + asset.browserDownloadUrl,
                    asset.browserDownloadUrl.startsWith("https://github.com/AliHaider704/wgplus/releases/download/v2.2.0/"));
        }

        // Running v2.1.3 < minSupported v2.2.0 -> mandatory hard block
        assertTrue(WgUpdateEnforcer.applyVerifiedManifest(m, "2.1.3"));
        assertTrue(WgUpdateEnforcer.isHardTunnelBlocked());
        assertEquals("2.2.0", WgUpdateEnforcer.getHighestMinSupportedFloor());

        // Running v2.2.0 >= minSupported v2.2.0 -> zero self-lockout
        assertFalse(WgUpdateEnforcer.applyVerifiedManifest(m, "2.2.0"));
        assertFalse(WgUpdateEnforcer.isHardTunnelBlocked());
        assertFalse(WgUpdateEnforcer.isOptionalUpdateAvailable("2.2.0"));
    }

    @Test
    public void testSourceContractsForDeferredFollowUps() throws Exception {
        File handoff = new File("src/main/java/org/telegram/wgplus/module/WgNetworkHandoffHelper.java");
        String handoffSrc = new String(Files.readAllBytes(handoff.toPath()), StandardCharsets.UTF_8);
        assertTrue(handoffSrc.contains("Build.VERSION.SDK_INT < Build.VERSION_CODES.P"));
        assertTrue(handoffSrc.contains("Build.VERSION.SDK_INT >= Build.VERSION_CODES.P"));
        assertTrue(handoffSrc.contains("NET_CAPABILITY_NOT_SUSPENDED"));

        File provider = new File("src/main/java/org/telegram/wgplus/module/KeepaliveStatusProvider.java");
        String providerSrc = new String(Files.readAllBytes(provider.toPath()), StandardCharsets.UTF_8);
        String[] requiredExclusions = new String[]{
                "! -path '*acache*'",
                "! -path '*stickers*'",
                "! -path '*emoji*'",
                "! -path '*tcache*'",
                "! -path '*video_cache*'",
                "! -path '*tgnet*'",
                "! -path '*userconfing*'",
                "! -path '*wg_native*'",
                "! -name '*.vdex'",
                "! -name '*.art'",
                "! -name 'cache4.db*'"
        };
        for (String excl : requiredExclusions) {
            assertTrue("missing find exclusion: " + excl, providerSrc.contains(excl));
        }

        File updateGate = new File("src/main/java/org/telegram/wgplus/module/UpdateGate.java");
        String ugSrc = new String(Files.readAllBytes(updateGate.toPath()), StandardCharsets.UTF_8);
        assertTrue(ugSrc.contains("final boolean canInApp = isCompanion"));
        assertTrue(ugSrc.contains("releaseFallbackBtn.setVisibility(View.VISIBLE)"));
        assertTrue(ugSrc.contains("TelemetryConsentDialog.dismissActiveIfShowing()"));
        assertTrue(ugSrc.contains("WgSpeedBooster.dismissReminderDialogIfShowing()"));
        assertTrue(ugSrc.contains("WgStrings.ltr("));
        assertTrue(ugSrc.contains("!r.manifestVerified && WgUpdateEnforcer.isHardTunnelBlocked()"));
        assertTrue(ugSrc.contains("!r.manifestVerified && WgUpdateEnforcer.shouldShowMandatoryModal()"));

        File tgx = new File("src/main/java/org/telegram/wgplus/module/TelegramXBridge.java");
        String tgxSrc = new String(Files.readAllBytes(tgx.toPath()), StandardCharsets.UTF_8);
        assertTrue(tgxSrc.contains("WgUpdateEnforcer.loadPersistedMinFloor(appCtx, UpdateGate.resolveModuleVersion(appCtx));"));

        File uc = new File("src/main/java/org/telegram/wgplus/module/WgUsageCounter.java");
        String ucSrc = new String(Files.readAllBytes(uc.toPath()), StandardCharsets.UTF_8);
        assertTrue(ucSrc.contains("STATE_LOCK"));
        assertTrue(ucSrc.contains("USAGE_IPC_EXEC"));

        File xposed = new File("src/main/java/org/telegram/wgplus/module/XposedInit.java");
        String xposedSrc = new String(Files.readAllBytes(xposed.toPath()), StandardCharsets.UTF_8);
        assertTrue(xposedSrc.contains("WgUsageCounter.requestPingViaProviderAsync(hostAppCtx);"));
    }
}
