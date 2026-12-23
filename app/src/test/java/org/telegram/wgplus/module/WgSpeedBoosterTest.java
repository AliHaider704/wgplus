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
                    WgSpeedBooster.conflictModalRecheckBtn(ar),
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

    private Context createInMemoryPrefsContext(final Map<String, Map<String, Object>> store) {
        return new ContextWrapper(null) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public String getPackageName() {
                return "org.telegram.plus";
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
                            if ("putBoolean".equals(mn) || "putInt".equals(mn)
                                    || "putLong".equals(mn) || "putString".equals(mn)) {
                                m.put((String) args[0], args[1]);
                                return p;
                            }
                            if ("remove".equals(mn)) {
                                m.remove(args[0]);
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
                            if ("getString".equals(mn)) {
                                Object v = m.get(args[0]);
                                return v instanceof String ? v : args[1];
                            }
                            if ("getLong".equals(mn)) {
                                Object v = m.get(args[0]);
                                return v instanceof Long ? v : args[1];
                            }
                            if ("getBoolean".equals(mn)) {
                                Object v = m.get(args[0]);
                                return v instanceof Boolean ? v : args[1];
                            }
                            if ("getInt".equals(mn)) {
                                Object v = m.get(args[0]);
                                return v instanceof Integer ? v : args[1];
                            }
                            if ("edit".equals(mn)) {
                                return editor;
                            }
                            return null;
                        }
                );
            }
        };
    }

    @Test
    public void testFourStateTaxonomyTeleVipTeleSpeedAndScopeProbe() {
        assertEquals(WgSpeedConflictScanner.ConflictState.CLEAN,
                WgSpeedConflictScanner.classifyConflictState(false, false, false));
        assertEquals(WgSpeedConflictScanner.ConflictState.INSTALLED_INACTIVE,
                WgSpeedConflictScanner.classifyConflictState(false, false, true));
        assertEquals(WgSpeedConflictScanner.ConflictState.ACTIVE_EXTERNAL,
                WgSpeedConflictScanner.classifyConflictState(false, true, false));
        assertEquals(WgSpeedConflictScanner.ConflictState.ACTIVE_DISABLEABLE,
                WgSpeedConflictScanner.classifyConflictState(true, true, true));

        // Signature is empty for CLEAN / INSTALLED_INACTIVE and deterministic for active states
        assertEquals("", WgSpeedConflictScanner.computeSignature(
                WgSpeedConflictScanner.ConflictState.CLEAN, "x", "p", "k", "pkg"));
        assertEquals("", WgSpeedConflictScanner.computeSignature(
                WgSpeedConflictScanner.ConflictState.INSTALLED_INACTIVE, "TeleVip (inactive)", "TeleVip", "DownloadSpeed", "com.my.televip"));
        String sig1 = WgSpeedConflictScanner.computeSignature(
                WgSpeedConflictScanner.ConflictState.ACTIVE_DISABLEABLE, "TeleVip DownloadSpeed", "TeleVip", "DownloadSpeed", "");
        String sig2 = WgSpeedConflictScanner.computeSignature(
                WgSpeedConflictScanner.ConflictState.ACTIVE_DISABLEABLE, " televip downloadspeed ", "televip", "downloadspeed", "");
        assertEquals(sig1, sig2);
        assertFalse(sig1.isEmpty());

        // WgLspScopeProbe token matching covers TeleSpeed, Tehcneko, and TeleVip
        assertEquals("televip", WgLspScopeProbe.findMatchingToken(new String[]{"com.my.televip.apk"}, "telespeed", "tehcneko", "televip"));
        assertEquals("telespeed", WgLspScopeProbe.findMatchingToken(new String[]{"io.github.telespeed.apk"}, "telespeed", "tehcneko", "televip"));
        assertEquals("lspatch", WgLspScopeProbe.probe(null, new String[]{"config.json"}).mode);

        // Scan TeleVip inactive vs active + local premium cache
        WgSpeedConflictScanner.invalidateCaches();
        Map<String, Map<String, Object>> store = new HashMap<>();
        Map<String, Object> televip = new HashMap<>();
        televip.put("DownloadSpeed", Boolean.FALSE);
        televip.put("Premium", Boolean.TRUE);
        store.put("TeleVip", televip);
        Context ctx = createInMemoryPrefsContext(store);

        WgSpeedConflictScanner.ScanReport inactiveRep = WgSpeedConflictScanner.scan(ctx);
        assertFalse(inactiveRep.conflict);
        assertEquals(WgSpeedConflictScanner.ConflictState.INSTALLED_INACTIVE, inactiveRep.state);
        assertEquals("TeleVip (inactive)", inactiveRep.sourceLabel);
        assertEquals("", inactiveRep.signature);
        assertTrue(WgSpeedConflictScanner.isLocalPremiumEnabled(ctx));
        assertNotNull(inactiveRep.scopeMode);

        televip.put("DownloadSpeed", Boolean.TRUE);
        WgSpeedConflictScanner.invalidateCaches();
        WgSpeedConflictScanner.ScanReport activeRep = WgSpeedConflictScanner.scan(ctx);
        assertTrue(activeRep.conflict);
        assertEquals(WgSpeedConflictScanner.ConflictState.ACTIVE_DISABLEABLE, activeRep.state);
        assertFalse(activeRep.signature.isEmpty());

        // Clean state when TeleVip removed
        store.clear();
        WgSpeedConflictScanner.invalidateCaches();
        WgSpeedConflictScanner.ScanReport cleanRep = WgSpeedConflictScanner.scan(ctx);
        assertFalse(cleanRep.conflict);
        assertEquals(WgSpeedConflictScanner.ConflictState.CLEAN, cleanRep.state);
        assertFalse(WgSpeedConflictScanner.isLocalPremiumEnabled(ctx));
    }

    @Test
    public void testStampedBaselineRestoreAndReentrantUpdateParamsStack() {
        Map<String, Integer> fields = new HashMap<>();
        WgSpeedBooster.StampedBaseline b = new WgSpeedBooster.StampedBaseline(
                32 * 1024, 128 * 1024, 128 * 1024,
                4, 4, 4,
                10 * 1024 * 1024, 8,
                true, true
        );
        b.recordStamped(512 * 1024, 512 * 1024, 12, 24, 4);
        assertEquals(512 * 1024, b.stampedChunkBig);
        assertEquals(4, b.stampedConns);

        // Simulate boosted fields written then restored
        fields.put("downloadChunkSize", 512 * 1024);
        fields.put("downloadChunkSizeBig", 512 * 1024);
        fields.put("downloadConnectionsCount", 4);
        b.restoreAll(new Object(), (target, field, value) -> fields.put(field, value));
        assertEquals(Integer.valueOf(32 * 1024), fields.get("downloadChunkSize"));
        assertEquals(Integer.valueOf(128 * 1024), fields.get("downloadChunkSizeBig"));
        assertEquals(Integer.valueOf(4), fields.get("maxDownloadRequests"));
        assertEquals(Integer.valueOf(4), fields.get("maxDownloadRequestsBig"));
        assertEquals(Integer.valueOf(10 * 1024 * 1024), fields.get("bigFileSizeFrom"));
        assertEquals(Integer.valueOf(8), fields.get("downloadConnectionsCount"));

        fields.put("downloadConnectionsCount", 2);
        b.restoreConnections(new Object(), (target, field, value) -> fields.put(field, value));
        assertEquals(Integer.valueOf(8), fields.get("downloadConnectionsCount"));

        // Nested updateParams frames must preserve independent entered flags and clean ThreadLocal at depth 0
        assertEquals(0, WgSpeedBooster.getUpdateParamsDepthForTest());
        WgSpeedBooster.pushUpdateParamsFrame();
        WgSpeedBooster.markUpdateParamsEntered(); // outer entered
        WgSpeedBooster.pushUpdateParamsFrame();   // inner NOT entered (blocked/replaced)
        assertEquals(2, WgSpeedBooster.getUpdateParamsDepthForTest());
        assertFalse(WgSpeedBooster.popUpdateParamsFrame());
        assertEquals(1, WgSpeedBooster.getUpdateParamsDepthForTest());
        assertTrue(WgSpeedBooster.popUpdateParamsFrame());
        assertEquals(0, WgSpeedBooster.getUpdateParamsDepthForTest());

        // Inspect re-entrancy guard blocks nested call and releases cleanly
        assertTrue(WgSpeedBooster.enterInspectGuard());
        assertFalse(WgSpeedBooster.enterInspectGuard());
        WgSpeedBooster.exitInspectGuard();
        assertTrue(WgSpeedBooster.enterInspectGuard());
        WgSpeedBooster.exitInspectGuard();

        // UpdateParamsStack overflow (>16) and empty underflow must remain bounded and safe
        for (int i = 0; i < 20; i++) {
            WgSpeedBooster.pushUpdateParamsFrame();
            if (i < 16) {
                WgSpeedBooster.markUpdateParamsEntered();
            }
        }
        assertEquals(20, WgSpeedBooster.getUpdateParamsDepthForTest());
        for (int i = 19; i >= 0; i--) {
            boolean entered = WgSpeedBooster.popUpdateParamsFrame();
            if (i >= 16) {
                assertFalse("Overflow frames above MAX_DEPTH must return false", entered);
            } else {
                assertTrue("Frame " + i + " should retain entered=true", entered);
            }
        }
        assertEquals(0, WgSpeedBooster.getUpdateParamsDepthForTest());
        assertFalse("Empty underflow pop must return false", WgSpeedBooster.popUpdateParamsFrame());
    }

    @Test
    public void testScannerJoinNoApi26AndInactiveTeleSpeedDoesNotMaskActiveTeleVip() throws Exception {
        // StringBuilder join helper works cleanly without String.join (API 26+)
        java.util.Set<String> hooks = new java.util.LinkedHashSet<>();
        hooks.add("com.example.HookA");
        hooks.add("com.example.HookB");
        assertEquals("com.example.HookA, com.example.HookB", WgSpeedConflictScanner.joinStrings(hooks, ", "));
        assertEquals("none", WgSpeedConflictScanner.joinStrings(new java.util.LinkedHashSet<>(), ", "));

        // Speed token clamping rejects garbage/multiline payloads
        assertEquals("extreme", WgSpeedConflictScanner.clampSpeedToken("extreme"));
        assertEquals("custom", WgSpeedConflictScanner.clampSpeedToken("bad\ninjected value!!"));
        assertEquals("custom", WgSpeedConflictScanner.clampSpeedToken("averylongtokennameexceeding24chars"));

        // Source-level guard: WgSpeedConflictScanner must NOT use String.join (API 26+ NewApi)
        Path scannerPath = Paths.get("src/main/java/org/telegram/wgplus/module/WgSpeedConflictScanner.java");
        if (!Files.exists(scannerPath)) {
            scannerPath = Paths.get("app/src/main/java/org/telegram/wgplus/module/WgSpeedConflictScanner.java");
        }
        String scannerSrc = new String(Files.readAllBytes(scannerPath), StandardCharsets.UTF_8);
        assertFalse("WgSpeedConflictScanner must not call API 26+ String.join", scannerSrc.contains("String.join("));

        // Inactive TeleSpeed XML must NOT mask an active TeleVip DownloadSpeed=true XML in shared_prefs dir
        java.io.File tmpData = Files.createTempDirectory("wg_scan_mask_").toFile();
        java.io.File prefsDir = new java.io.File(tmpData, "shared_prefs");
        assertTrue(prefsDir.mkdirs());
        java.io.File tsFile = new java.io.File(prefsDir, "a_telespeed.xml");
        java.io.File tvFile = new java.io.File(prefsDir, "z_televip.xml");
        try {
            Files.write(tsFile.toPath(), "<map/>".getBytes(StandardCharsets.UTF_8));
            Files.write(tvFile.toPath(), "<map/>".getBytes(StandardCharsets.UTF_8));
            Map<String, Map<String, Object>> store = new HashMap<>();
            Map<String, Object> tsMap = new HashMap<>();
            tsMap.put("speed", "none");
            store.put("a_telespeed", tsMap);
            Map<String, Object> tvMap = new HashMap<>();
            tvMap.put("DownloadSpeed", Boolean.TRUE);
            store.put("z_televip", tvMap);
            Context baseMem = createInMemoryPrefsContext(store);
            Context dirCtx = new ContextWrapper(baseMem) {
                @Override
                public Context getApplicationContext() {
                    return this;
                }

                @Override
                public String getPackageName() {
                    return "org.telegram.plus";
                }

                @Override
                public ApplicationInfo getApplicationInfo() {
                    ApplicationInfo ai = new ApplicationInfo();
                    ai.dataDir = tmpData.getAbsolutePath();
                    return ai;
                }

                @Override
                public SharedPreferences getSharedPreferences(String name, int mode) {
                    return baseMem.getSharedPreferences(name, mode);
                }
            };
            WgSpeedConflictScanner.invalidateCaches();
            WgSpeedConflictScanner.ScanReport rep = WgSpeedConflictScanner.scan(dirCtx);
            assertTrue("Active TeleVip must NOT be masked by earlier inactive TeleSpeed XML", rep.conflict);
            assertEquals(WgSpeedConflictScanner.ConflictState.ACTIVE_DISABLEABLE, rep.state);
            assertTrue(rep.sourceLabel.contains("TeleVip"));

            // Allowlist guard in disableConflictOptionInApp must reject unrelated / wg_plus prefs
            WgSpeedConflictScanner.ScanReport bogus = new WgSpeedConflictScanner.ScanReport(
                    true, "Bogus", true, "wg_plus_prefs", "enabled", false, "", "", "");
            assertFalse(WgSpeedConflictScanner.disableConflictOptionInApp(dirCtx, bogus));
            WgSpeedConflictScanner.ScanReport traversal = new WgSpeedConflictScanner.ScanReport(
                    true, "Bogus", true, "../TeleVip", "DownloadSpeed", false, "", "", "");
            assertFalse(WgSpeedConflictScanner.disableConflictOptionInApp(dirCtx, traversal));
        } finally {
            tsFile.delete();
            tvFile.delete();
            prefsDir.delete();
            tmpData.delete();
        }

        // Field conflict generation counter advances on each recordExternalFieldConflict write
        WgSpeedBooster.resetTestStateForUnitTest();
        long g0 = WgSpeedBooster.getFieldConflictGenForTest();
        WgSpeedBooster.recordExternalFieldConflict(new WgSpeedBooster.ConflictCheckResult(true, "External chunk boost"));
        long g1 = WgSpeedBooster.getFieldConflictGenForTest();
        assertTrue(g1 > g0);
        WgSpeedBooster.recordExternalFieldConflict(new WgSpeedBooster.ConflictCheckResult(false, ""));
        assertTrue(WgSpeedBooster.getFieldConflictGenForTest() > g1);
    }

    @Test
    public void testLocalPremiumToleranceStillCatchesRealBoosters() {
        // Non-premium account with local-premium mod active: stock Premium limits tolerated
        assertFalse(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 8, true, false, true, true
        ).conflict);
        assertFalse(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 8, false, false, true, true
        ).conflict);

        // Real external boosters still caught even when local-premium is enabled
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                64 * 1024, 512 * 1024, 8, 8, 8, true, false, true, true
        ).conflict);
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 1024 * 1024, 8, 8, 8, true, false, true, true
        ).conflict);
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 12, 8, 8, true, false, true, true
        ).conflict);
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 12, true, false, true, true
        ).conflict);
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 128 * 1024, 4, 4, 2, false, false, true, false
        ).conflict);

        // Without local-premium, non-budget >4 reqs still flagged
        assertTrue(WgSpeedBooster.evaluateExternalFieldConflict(
                32 * 1024, 512 * 1024, 8, 8, 2, false, false, false, true
        ).conflict);
    }

    @Test
    public void testStickyFieldLatchClearsAndSnoozeAndPriorityLadderAndCooldown() throws Exception {
        WgSpeedBooster.resetTestStateForUnitTest();
        WgSpeedConflictScanner.invalidateCaches();
        Map<String, Map<String, Object>> store = new HashMap<>();
        Context ctx = createInMemoryPrefsContext(store);

        // Sticky field conflict clears on clean field evaluation + forced refresh
        WgSpeedBooster.recordExternalFieldConflict(new WgSpeedBooster.ConflictCheckResult(true, "External chunk boost"));
        WgSpeedBooster.sSkippedByConflict.incrementAndGet();
        assertTrue(WgSpeedBooster.hasAnyExternalConflictFlag());
        WgSpeedBooster.recordExternalFieldConflict(new WgSpeedBooster.ConflictCheckResult(false, ""));
        assertFalse(WgSpeedBooster.hasAnyExternalConflictFlag());

        // Also cleared via refreshHostPrefConflict(ctx, true) and resets skipped counter on 1->0 transition
        Map<String, Object> televipTmp = new HashMap<>();
        televipTmp.put("DownloadSpeed", Boolean.TRUE);
        store.put("TeleVip", televipTmp);
        WgSpeedConflictScanner.invalidateCaches();
        WgSpeedBooster.refreshHostPrefConflict(ctx, false);
        assertTrue(WgSpeedBooster.hasAnyExternalConflictFlag());
        WgSpeedBooster.sSkippedByConflict.set(5L);
        WgSpeedBooster.snoozeConflictSignature(ctx, "ACTIVE_DISABLEABLE|televip downloadspeed|televip|downloadspeed|", System.currentTimeMillis());
        televipTmp.put("DownloadSpeed", Boolean.FALSE);
        WgSpeedConflictScanner.invalidateCaches();
        WgSpeedBooster.recordExternalFieldConflict(new WgSpeedBooster.ConflictCheckResult(true, "External chunk boost"));
        WgSpeedBooster.refreshHostPrefConflict(ctx, true);
        assertFalse(WgSpeedBooster.hasAnyExternalConflictFlag());
        assertEquals(0L, WgSpeedBooster.sSkippedByConflict.get());
        assertEquals("", WireGuardManager.getPrefs(ctx).getString(WgSpeedBooster.KEY_CONFLICT_SNOOZE_SIG, ""));

        // Signature-based snooze: same sig snoozed within 24h, different sig or expired NOT snoozed
        long nowWall = 1_700_000_000_000L;
        String sigA = "ACTIVE_DISABLEABLE|televip downloadspeed|televip|downloadspeed|";
        String sigB = "ACTIVE_EXTERNAL|telespeed (extreme)|||io.github.tehcneko.telespeed";
        assertFalse(WgSpeedBooster.isSignatureSnoozed(sigA, "", nowWall + 1000L, nowWall));
        assertTrue(WgSpeedBooster.isSignatureSnoozed(sigA, sigA, nowWall + 1000L, nowWall));
        assertFalse(WgSpeedBooster.isSignatureSnoozed(sigB, sigA, nowWall + 1000L, nowWall));
        assertFalse(WgSpeedBooster.isSignatureSnoozed(sigA, sigA, nowWall - 1L, nowWall));

        WgSpeedBooster.snoozeConflictSignature(ctx, sigA, nowWall);
        SharedPreferences sp = WireGuardManager.getPrefs(ctx);
        assertEquals(sigA, sp.getString(WgSpeedBooster.KEY_CONFLICT_SNOOZE_SIG, ""));
        assertEquals(nowWall + WgSpeedBooster.CONFLICT_SNOOZE_DURATION_MS,
                sp.getLong(WgSpeedBooster.KEY_CONFLICT_SNOOZE_UNTIL_MS, 0L));
        WgSpeedBooster.clearConflictSnooze(ctx);
        assertEquals("", sp.getString(WgSpeedBooster.KEY_CONFLICT_SNOOZE_SIG, ""));

        // P3 modal guard priority ladder: P1 UpdateGate > P2 PendingClientApproval > P3 SpeedConflict > dialog > snooze
        assertTrue(WgSpeedBooster.canShowSpeedConflictModal(true, true, false, false, false, false));
        assertFalse(WgSpeedBooster.canShowSpeedConflictModal(false, true, false, false, false, false));
        assertFalse(WgSpeedBooster.canShowSpeedConflictModal(true, false, false, false, false, false));
        assertFalse(WgSpeedBooster.canShowSpeedConflictModal(true, true, true, false, false, false));
        assertFalse(WgSpeedBooster.canShowSpeedConflictModal(true, true, false, true, false, false));
        assertFalse(WgSpeedBooster.canShowSpeedConflictModal(true, true, false, false, true, false));
        assertFalse(WgSpeedBooster.canShowSpeedConflictModal(true, true, false, false, false, true));

        // Anti-thrashing cooldowns (auto 30s vs userInitiated bypass + ModuleHygieneManager AtomicLong CAS)
        assertTrue(WgSpeedBooster.canFireAutoConflictResolved(0L, 1_000L, false));
        assertFalse(WgSpeedBooster.canFireAutoConflictResolved(1_000L, 10_000L, false));
        assertTrue(WgSpeedBooster.canFireAutoConflictResolved(1_000L, 31_000L, false));
        assertTrue(WgSpeedBooster.canFireAutoConflictResolved(1_000L, 2_000L, true));

        java.util.concurrent.atomic.AtomicLong gate = new java.util.concurrent.atomic.AtomicLong(0L);
        assertTrue(ModuleHygieneManager.tryAcquireTransitionCooldown(gate, 1_000L, 30_000L));
        assertFalse(ModuleHygieneManager.tryAcquireTransitionCooldown(gate, 5_000L, 30_000L));
        assertFalse(ModuleHygieneManager.tryAcquireTransitionCooldown(gate, 30_999L, 30_000L));
        assertTrue(ModuleHygieneManager.tryAcquireTransitionCooldown(gate, 31_000L, 30_000L));

        // Verify WgHealthAndContinuity stays <= 1910 LOC and all touched files contain zero em dash / XC_MethodReplacement
        for (String relName : new String[]{
                "ModuleHygieneManager.java",
                "WgHubLeaseStore.java",
                "KeepaliveStatusProvider.java",
                "WgSharedHubAndVoip.java",
                "WgHealthAndContinuity.java",
                "WgSyncAndCreds.java"
        }) {
            Path p = Paths.get("src/main/java/org/telegram/wgplus/module/" + relName);
            if (!Files.exists(p)) {
                p = Paths.get("app/src/main/java/org/telegram/wgplus/module/" + relName);
            }
            List<String> lines = Files.readAllLines(p, StandardCharsets.UTF_8);
            assertTrue(relName + " must remain < 2000 lines", lines.size() < 2000);
            if ("WgHealthAndContinuity.java".equals(relName)) {
                assertTrue("WgHealthAndContinuity must remain <= 1910 lines", lines.size() <= 1910);
            }
            String full = String.join("\n", lines);
            assertFalse(relName + " must not contain XC_MethodReplacement", full.contains("XC_MethodReplacement"));
            assertFalse(relName + " must not contain em dash", full.contains("\u2014"));
        }
    }
}
