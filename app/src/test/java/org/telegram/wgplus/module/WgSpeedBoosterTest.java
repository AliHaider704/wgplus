package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;

import org.json.JSONObject;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class WgSpeedBoosterTest {

    @Test
    public void testZeroFalsePositivesAcrossAllStockAndPremiumStates() {
        // 1. Stock Free (defaults: 32KB small, 128KB big, 4/4 reqs, 2 conns, budget off)
        WgSpeedBooster.ConflictCheckResult freeStock = WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 128 * 1024, 4, 4, 2, false, false, true
        );
        assertFalse(freeStock.conflict);

        // 2. Stock Free with getfileExperimentalParams enabled natively by Telegram server config
        WgSpeedBooster.ConflictCheckResult freeExp = WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 2, true, false, true
        );
        assertFalse(freeExp.conflict);

        // 3. Stock Telegram Premium (8 connections + 512KB big chunk + 8 maxRequests + byte budget)
        WgSpeedBooster.ConflictCheckResult premiumStock = WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 8, true, true, true
        );
        assertFalse(premiumStock.conflict);

        // 4. Stock Premium on initial constructor before byte budget bump (128KB / 4)
        WgSpeedBooster.ConflictCheckResult premiumInit = WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 128 * 1024, 4, 4, 8, false, true, true
        );
        assertFalse(premiumInit.conflict);

        // 5. Null context host prefs check must fail closed to no conflict
        assertFalse(WgSpeedBooster.evaluateHostPreferences(null).conflict);
    }

    @Test
    public void testExternalConflictDetectionCatchesRealBoostersOnly() {
        // External hook skipped stock updateParams (XC_MethodReplacement or direct return)
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 128 * 1024, 4, 4, 2, false, false, false
        ).conflict);

        // External hook inflated chunkSmall > 32KB
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                512 * 1024, 512 * 1024, 8, 8, 8, true, true, true
        ).conflict);

        // External hook inflated chunkBig > 512KB
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 1024 * 1024, 8, 8, 8, true, true, true
        ).conflict);

        // External hook inflated maxRequests > 8
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 16, 16, 8, true, true, true
        ).conflict);

        // External hook forced 8 connections on non-Premium budget mode (normal Telegram uses 2)
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 8, true, false, true
        ).conflict);

        // External hook (e.g. TeleSpeed "average") inflated chunkBig/maxReqs on Free non-budget path
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 2, false, false, true
        ).conflict);

        // Conf.xml parsing helper keeps TeleSpeed disabled states clean and catches default/active modes
        assertEquals("", KeepaliveStatusProvider.parseTeleSpeedConfMode("<map><string name=\"speed\">default</string></map>"));
        assertEquals("", KeepaliveStatusProvider.parseTeleSpeedConfMode("<map><string name=\"speed\">none</string></map>"));
        assertEquals("average", KeepaliveStatusProvider.parseTeleSpeedConfMode(""));
        assertEquals("extreme", KeepaliveStatusProvider.parseTeleSpeedConfMode("<map><string name=\"speed\">extreme</string></map>"));
    }

    @Test
    public void testDualTierProfilesObeyFixedConnectionArrayCapAndStepdown() {
        WgSpeedBooster.SpeedTierProfile prem = WgSpeedBooster.resolveTierProfile(true, false);
        assertTrue(prem.isPremium);
        assertEquals(4, prem.downloadConnectionsCount);
        assertEquals(4, prem.uploadConnectionsCount);
        assertEquals(512 * 1024, prem.downloadChunkSmall);
        assertEquals(512 * 1024, prem.downloadChunkBig);
        assertEquals(16 * 1024 * 1024, prem.downloadByteBudgetBytes);
        assertFalse(prem.disablePacer);

        WgSpeedBooster.SpeedTierProfile free = WgSpeedBooster.resolveTierProfile(false, false);
        assertFalse(free.isPremium);
        assertEquals(4, free.downloadConnectionsCount);
        assertEquals(4, free.uploadConnectionsCount);
        assertEquals(256 * 1024, free.downloadChunkSmall);
        assertEquals(512 * 1024, free.downloadChunkBig);
        assertEquals(12 * 1024 * 1024, free.downloadByteBudgetBytes);
        assertFalse(free.disablePacer);

        WgSpeedBooster.SpeedTierProfile freeFlood = WgSpeedBooster.resolveTierProfile(false, true);
        assertEquals(2, freeFlood.downloadConnectionsCount);
        assertEquals(2, freeFlood.uploadConnectionsCount);
        assertFalse(freeFlood.disablePacer);
    }

    @Test
    public void testMasqueAndStripingConfigCodecRoundTrip() throws Exception {
        String samplePayload = new JSONObject()
                .put("name", "Cloudflare Smart (MASQUE + WARP)")
                .put("privateKey", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
                .put("clientIp", "172.16.0.2/32")
                .put("dns", "1.1.1.1")
                .put("peerPublicKey", "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=")
                .put("endpoint", "engage.cloudflareclient.com:2408")
                .put("keepAlive", 25)
                .put("mtu", 1280)
                .put("jc", 4)
                .put("jmin", 40)
                .put("jmax", 120)
                .put("i1", "<b 0xc70000000108><r 8>")
                .put("reserved", "12,34,56")
                .put("masqueKey", "MASQUE_PRIV_B64_TEST")
                .put("masquePeerPub", "MASQUE_PEER_PUB_TEST")
                .put("masqueIp", "172.16.0.99/32")
                .put("transportMode", "auto")
                .put("stripingMode", "auto")
                .toString();

        String[] epV4 = new String[1];
        WireGuardManager.TunnelConfig parsed = WgConfigCodec.parseWarpGeneratedJson(samplePayload, epV4);
        assertTrue(parsed.isWarp);
        assertEquals("MASQUE_PRIV_B64_TEST", parsed.masqueKey);
        assertEquals("MASQUE_PEER_PUB_TEST", parsed.masquePeerPub);
        assertEquals("172.16.0.99/32", parsed.masqueIp);
        assertEquals("auto", parsed.transportMode);
        assertEquals("auto", parsed.stripingMode);

        String awg = parsed.toEffectiveAwgParamsString();
        assertTrue(awg.contains("Transport=auto\n"));
        assertTrue(awg.contains("Striping=auto\n"));
        assertTrue(awg.contains("MasqueKey=MASQUE_PRIV_B64_TEST\n"));
        assertTrue(awg.contains("MasquePeerPub=MASQUE_PEER_PUB_TEST\n"));
        assertTrue(awg.contains("MasqueIP=172.16.0.99/32\n"));

        JSONObject serialized = WgConfigCodec.configToJsonObject(parsed, false);
        WireGuardManager.TunnelConfig roundTrip = WgConfigCodec.configFromJsonObject(serialized, false);
        assertEquals("MASQUE_PRIV_B64_TEST", roundTrip.masqueKey);
        assertEquals("MASQUE_PEER_PUB_TEST", roundTrip.masquePeerPub);
        assertEquals("172.16.0.99/32", roundTrip.masqueIp);
        assertEquals("auto", roundTrip.transportMode);
        assertEquals("auto", roundTrip.stripingMode);
    }

    @Test
    public void testBoosterStringsAndSourceLineCeiling() throws Exception {
        Pattern isolateSpan = Pattern.compile("\u2066.*?\u2069");
        Pattern latin = Pattern.compile("[A-Za-z]");
        for (boolean ar : new boolean[]{true, false}) {
            String[] strings = new String[]{
                    WgSpeedBooster.conflictBannerTitle(ar),
                    WgSpeedBooster.conflictBannerBody(ar, "Neko Speed Boost"),
                    WgSpeedBooster.conflictModalPrimaryBtn(ar, true),
                    WgSpeedBooster.conflictModalPrimaryBtn(ar, false),
                    WgSpeedBooster.conflictModalLaterBtn(ar),
                    WgSpeedBooster.cloudflareProfileOnlyHint(ar),
                    WgSpeedBooster.speedBoostRowTitle(ar),
                    WgSpeedBooster.speedBoostRowHint(null, ar),
                    WgSpeedBooster.transportLabel(ar),
                    WgSpeedBooster.transportChipLabel("auto", ar),
                    WgSpeedBooster.transportChipLabel("masque", ar),
                    WgSpeedBooster.transportChipLabel("warp", ar),
                    WgSpeedBooster.transportValueLabel("auto", ar),
                    WgSpeedBooster.transportValueLabel("masque", ar),
                    WgSpeedBooster.transportValueLabel("warp", ar),
                    WgSpeedBooster.stripingLabel(ar),
                    WgSpeedBooster.stripingChipLabel("auto", ar, false),
                    WgSpeedBooster.stripingChipLabel("auto", ar, true),
                    WgSpeedBooster.stripingChipLabel("single", ar, false),
                    WgSpeedBooster.stripingValueLabel("auto", ar),
                    WgSpeedBooster.stripingValueLabel("single", ar)
            };
            for (String s : strings) {
                assertNotNull(s);
                assertFalse(s.trim().isEmpty());
                assertFalse("Em dash forbidden: " + s, s.contains("\u2014"));
                assertFalse("Tanween on alef forbidden: " + s, s.contains("\u0627\u064B"));
                assertFalse("Bad Telegram spelling: " + s, s.contains("تليجرام") || s.contains("تيليغرام"));
                if (ar) {
                    String stripped = isolateSpan.matcher(s).replaceAll("");
                    assertFalse("Unisolated Latin in Arabic: " + s, latin.matcher(stripped).find());
                }
            }
        }

        for (String relName : new String[]{
                "WgSpeedBooster.java",
                "WgSpeedHooks.java",
                "WgSpeedConflictScanner.java",
                "WgDiagRichSections.java",
                "WireGuardDialog.java"
        }) {
            Path boosterFile = Paths.get("src/main/java/org/telegram/wgplus/module/" + relName);
            if (!Files.exists(boosterFile)) {
                boosterFile = Paths.get("app/src/main/java/org/telegram/wgplus/module/" + relName);
            }
            List<String> lines = Files.readAllLines(boosterFile, StandardCharsets.UTF_8);
            assertTrue(relName + " must remain < 2000 lines", lines.size() < 2000);
            String full = String.join("\n", lines);
            assertFalse(full.contains("XC_MethodReplacement"));
            assertFalse(relName + " must not contain em dash", full.contains("\u2014"));
        }
    }

    @Test
    public void testContinuityPowerLockPoliciesEliminateIdleDrain() {
        // Offline: never hold CPU WakeLock or WifiLock
        assertFalse(WgHealthAndContinuity.shouldHoldContinuousWakeLock(false, false, true));
        assertFalse(WgHealthAndContinuity.shouldHoldLowLatencyWifiLock(false, false, true, true));

        // Shared-hub client process (e.g. second Telegram client): zero WakeLock & zero WifiLock
        assertFalse(WgHealthAndContinuity.shouldHoldContinuousWakeLock(true, true, false));
        assertFalse(WgHealthAndContinuity.shouldHoldContinuousWakeLock(true, true, true));
        assertFalse(WgHealthAndContinuity.shouldHoldLowLatencyWifiLock(true, true, true, false));

        // Hub owner in background idle without active call: release both CPU WakeLock & Low-Latency WifiLock
        assertFalse(WgHealthAndContinuity.shouldHoldContinuousWakeLock(true, false, false));
        assertFalse(WgHealthAndContinuity.shouldHoldLowLatencyWifiLock(true, false, false, false));

        // Hub owner in foreground without call: WifiLock stays on for low-latency scrolling, no WakeLock needed
        assertFalse(WgHealthAndContinuity.shouldHoldContinuousWakeLock(true, false, false));
        assertTrue(WgHealthAndContinuity.shouldHoldLowLatencyWifiLock(true, false, true, false));

        // Active VoIP call (screen-off or foreground): BOTH WakeLock and WifiLock held
        assertTrue(WgHealthAndContinuity.shouldHoldContinuousWakeLock(true, false, true));
        assertTrue(WgHealthAndContinuity.shouldHoldLowLatencyWifiLock(true, false, false, true));
    }

    @Test
    public void testLegacyWarpProfileMigrationInfersIsWarp() throws Exception {
        assertTrue(WgConfigCodec.inferIsWarp("engage.cloudflareclient.com:2408", "", ""));
        assertTrue(WgConfigCodec.inferIsWarp("162.159.192.1:2408", "", ""));
        assertTrue(WgConfigCodec.inferIsWarp("198.51.100.2:51820", "12,34,56", ""));
        assertFalse(WgConfigCodec.inferIsWarp("198.51.100.2:51820", "", ""));

        String conf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                + "Reserved = 12,34,56\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
                + "Endpoint = engage.cloudflareclient.com:2408\n";
        WireGuardManager.TunnelConfig parsed = WgConfigCodec.parseConfText(conf, null);
        assertTrue(parsed.isWarp);
        String eff = parsed.toEffectiveAwgParamsString();
        assertTrue(eff.contains("Transport=auto"));
        assertTrue(eff.contains("Striping=auto"));
    }

    @Test
    public void testStandardSurfsharkProfileIsolatesCloudflareParams() throws Exception {
        String surfsharkConf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                + "Address = 10.14.0.2/16\nMTU = 1420\n[Peer]\n"
                + "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
                + "Endpoint = mil-it.prod.surfshark.com:51820\n";
        WireGuardManager.TunnelConfig surf = WgConfigCodec.parseConfText(surfsharkConf, null);
        surf.transportMode = "masque";
        surf.stripingMode = "single";
        assertFalse(surf.isWarp);
        assertFalse(surf.isCloudflareProfile());
        String eff = surf.toEffectiveAwgParamsString();
        assertFalse(eff.contains("Transport="));
        assertFalse(eff.contains("Striping="));
        assertFalse(eff.contains("MasqueKey="));
    }

    @Test
    public void testTeleVipSpeedToggleOnlyConflictAndInAppDisable() {
        final Map<String, Map<String, Object>> store = new HashMap<>();
        Map<String, Object> televipMap = new HashMap<>();
        televipMap.put("HideSeen", Boolean.TRUE);
        televipMap.put("Premium", Boolean.TRUE);
        televipMap.put("DownloadSpeed", Boolean.FALSE);
        store.put("TeleVip", televipMap);

        Context memCtx = new ContextWrapper(null) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public ApplicationInfo getApplicationInfo() {
                return new ApplicationInfo();
            }

            @Override
            public SharedPreferences getSharedPreferences(final String name, int mode) {
                final Map<String, Object> m = store.computeIfAbsent(name, k -> new HashMap<>());
                final SharedPreferences.Editor editor = (SharedPreferences.Editor) Proxy.newProxyInstance(
                        SharedPreferences.Editor.class.getClassLoader(),
                        new Class<?>[]{SharedPreferences.Editor.class},
                        (p, method, args) -> {
                            String mn = method.getName();
                            if ("putBoolean".equals(mn)) {
                                m.put((String) args[0], args[1]);
                                return p;
                            }
                            if ("putInt".equals(mn)) {
                                m.put((String) args[0], args[1]);
                                return p;
                            }
                            if ("putString".equals(mn)) {
                                m.put((String) args[0], args[1]);
                                return p;
                            }
                            if ("commit".equals(mn)) {
                                return Boolean.TRUE;
                            }
                            return p;
                        }
                );
                return (SharedPreferences) Proxy.newProxyInstance(
                        SharedPreferences.class.getClassLoader(),
                        new Class<?>[]{SharedPreferences.class},
                        (p, method, args) -> {
                            String mn = method.getName();
                            if ("getAll".equals(mn)) {
                                return new HashMap<>(m);
                            }
                            if ("contains".equals(mn)) {
                                return m.containsKey(args[0]);
                            }
                            if ("edit".equals(mn)) {
                                return editor;
                            }
                            return null;
                        }
                );
            }
        };

        // 1. TeleVip installed with DownloadSpeed=false must NEVER trigger a false conflict
        WgSpeedConflictScanner.ScanReport offRep = WgSpeedConflictScanner.scan(memCtx);
        assertFalse(offRep.conflict);

        // 2. TeleVip with DownloadSpeed=true triggers conflict with in-app disable capability
        televipMap.put("DownloadSpeed", Boolean.TRUE);
        WgSpeedConflictScanner.ScanReport onRep = WgSpeedConflictScanner.scan(memCtx);
        assertTrue(onRep.conflict);
        assertTrue(onRep.canDisableInApp);
        assertTrue(onRep.sourceLabel.contains("TeleVip"));

        // 3. In-app disable flips ONLY DownloadSpeed=false while keeping other TeleVip toggles intact
        assertTrue(WgSpeedConflictScanner.disableConflictOptionInApp(memCtx, onRep));
        assertEquals(Boolean.FALSE, televipMap.get("DownloadSpeed"));
        assertEquals(Boolean.TRUE, televipMap.get("HideSeen"));
        assertEquals(Boolean.TRUE, televipMap.get("Premium"));
        assertFalse(WgSpeedConflictScanner.scan(memCtx).conflict);
    }

    @Test
    public void testConflictResolvedTransitionMatrixFiresOnlyOnTrueToFalse() {
        assertFalse(WgSpeedBooster.shouldTriggerConflictResolved(-1, false));
        assertFalse(WgSpeedBooster.shouldTriggerConflictResolved(-1, true));
        assertFalse(WgSpeedBooster.shouldTriggerConflictResolved(0, false));
        assertFalse(WgSpeedBooster.shouldTriggerConflictResolved(0, true));
        assertFalse(WgSpeedBooster.shouldTriggerConflictResolved(1, true));
        assertTrue(WgSpeedBooster.shouldTriggerConflictResolved(1, false));
    }
}
