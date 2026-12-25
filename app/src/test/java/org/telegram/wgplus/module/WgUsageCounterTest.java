package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class WgUsageCounterTest {

    private Map<String, Object> store;
    private SharedPreferences fakePrefs;
    private Context fakeCtx;
    private AtomicLong epochSec;
    private AtomicLong elapsedMs;

    @Before
    public void setUp() {
        WgUsageCounter.resetForTest();
        store = new HashMap<>();
        fakePrefs = createInMemoryPrefs(store);
        fakeCtx = new ContextWrapper(null) {
            @Override
            public Context getApplicationContext() {
                return this;
            }
        };
        epochSec = new AtomicLong(1766620800L + 1234L);
        elapsedMs = new AtomicLong(100_000L);
        WgUsageCounter.setPrefsForTest(fakePrefs);
        WgUsageCounter.setClockForTest(new WgUsageCounter.Clock() {
            @Override
            public long nowEpochSec() {
                return epochSec.get();
            }

            @Override
            public long elapsedMs() {
                return elapsedMs.get();
            }
        });
    }

    @After
    public void tearDown() {
        WgUsageCounter.resetForTest();
    }

    private static SharedPreferences createInMemoryPrefs(final Map<String, Object> backing) {
        final SharedPreferences.Editor editor = (SharedPreferences.Editor) Proxy.newProxyInstance(
                SharedPreferences.Editor.class.getClassLoader(),
                new Class<?>[]{SharedPreferences.Editor.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("putBoolean".equals(name) || "putString".equals(name)
                            || "putLong".equals(name) || "putInt".equals(name)) {
                        backing.put((String) args[0], args[1]);
                        return proxy;
                    }
                    if ("remove".equals(name)) {
                        backing.remove((String) args[0]);
                        return proxy;
                    }
                    if ("clear".equals(name)) {
                        backing.clear();
                        return proxy;
                    }
                    if ("commit".equals(name)) {
                        return Boolean.TRUE;
                    }
                    if ("apply".equals(name)) {
                        return null;
                    }
                    return null;
                }
        );

        return (SharedPreferences) Proxy.newProxyInstance(
                SharedPreferences.class.getClassLoader(),
                new Class<?>[]{SharedPreferences.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("edit".equals(name)) {
                        return editor;
                    }
                    if ("getBoolean".equals(name)) {
                        Object v = backing.get(args[0]);
                        return v instanceof Boolean ? v : args[1];
                    }
                    if ("getString".equals(name)) {
                        Object v = backing.get(args[0]);
                        return v instanceof String ? v : args[1];
                    }
                    if ("getLong".equals(name)) {
                        Object v = backing.get(args[0]);
                        return v instanceof Long ? v : args[1];
                    }
                    if ("getInt".equals(name)) {
                        Object v = backing.get(args[0]);
                        return v instanceof Integer ? v : args[1];
                    }
                    if ("contains".equals(name)) {
                        return backing.containsKey(args[0]);
                    }
                    return null;
                }
        );
    }

    @Test
    public void testExactSevenFieldsAndSizeLimit() throws Exception {
        String hash = WgUsageCounter.computeInstallHash("a".repeat(64), "android", "2.1.3");
        byte[] raw = WgUsageCounter.buildPayloadJson(hash, "android", "2.1.3", 29, "16", 1766620800L + 777L);
        assertTrue(raw.length <= WgUsageCounter.MAX_PAYLOAD_BYTES);

        JSONObject obj = new JSONObject(new String(raw, StandardCharsets.UTF_8));
        Set<String> expectedKeys = new HashSet<>(Arrays.asList(
                "schemaVersion", "installHash", "platform", "appVersion", "versionCode", "osMajor", "bucketTs"
        ));
        Set<String> actualKeys = new HashSet<>();
        java.util.Iterator<String> it = obj.keys();
        while (it.hasNext()) {
            actualKeys.add(it.next());
        }
        assertEquals(expectedKeys, actualKeys);
        assertEquals(1, obj.getInt("schemaVersion"));
        assertEquals(64, obj.getString("installHash").length());
        assertEquals("android", obj.getString("platform"));
        assertEquals("2.1.3", obj.getString("appVersion"));
        assertEquals(29, obj.getInt("versionCode"));
        assertEquals("16", obj.getString("osMajor"));
        assertEquals(1766620800L, obj.getLong("bucketTs"));
    }

    @Test
    public void testInstallHashRotatesOnVersionChange() {
        String salt = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String h1 = WgUsageCounter.computeInstallHash(salt, "android", "2.1.3");
        String h1Again = WgUsageCounter.computeInstallHash(salt, "android", "2.1.3");
        String h2 = WgUsageCounter.computeInstallHash(salt, "android", "2.1.4");
        String hWin = WgUsageCounter.computeInstallHash(salt, "windows", "2.1.3");

        assertEquals(64, h1.length());
        assertEquals(h1, h1Again);
        assertNotEquals(h1, h2);
        assertNotEquals(h1, hWin);
    }

    @Test
    public void testOptOutStopsPingAndClearsSalt() {
        store.put("install_salt", "f".repeat(64));
        store.put("next_ping_epoch_sec", 9999999999L);

        WgUsageCounter.setOptOut(fakeCtx, true);
        assertTrue(WgUsageCounter.isOptedOut(fakeCtx));
        assertFalse(store.containsKey("install_salt"));
        assertFalse(store.containsKey("next_ping_epoch_sec"));

        AtomicInteger calls = new AtomicInteger(0);
        WgUsageCounter.setEndpointUrlForTest("https://usage.example.test/v1/ping");
        WgUsageCounter.setTransportForTest((url, body) -> {
            calls.incrementAndGet();
            return new WgUsageCounter.Response(200, "{\"ok\":true,\"nextPingSec\":21600}", "");
        });

        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(0, calls.get());
    }

    @Test
    public void testSingleAnchorDedupAndAdaptiveClamp() throws Exception {
        AtomicInteger calls = new AtomicInteger(0);
        AtomicReference<String> lastBody = new AtomicReference<>("");
        WgUsageCounter.setEndpointUrlForTest("https://usage.example.test/v1/ping");
        WgUsageCounter.setTransportForTest((url, body) -> {
            calls.incrementAndGet();
            lastBody.set(new String(body, StandardCharsets.UTF_8));
            return new WgUsageCounter.Response(200, "{\"ok\":true,\"nextPingSec\":60}", "");
        });

        assertTrue(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(1, calls.get());
        JSONObject sent = new JSONObject(lastBody.get());
        assertEquals(7, sent.length());
        assertEquals(epochSec.get() + WgUsageCounter.MIN_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));

        // Repeat immediately: 0 additional requests.
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(1, calls.get());

        // Advance just below 4h clamp: still blocked.
        elapsedMs.addAndGet((WgUsageCounter.MIN_NEXT_PING_SEC - 10) * 1000L);
        epochSec.addAndGet(WgUsageCounter.MIN_NEXT_PING_SEC - 10);
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(1, calls.get());

        // Advance past 4h clamp with server returning > 24h: clamped to 24h.
        WgUsageCounter.setTransportForTest((url, body) -> {
            calls.incrementAndGet();
            return new WgUsageCounter.Response(200, "{\"ok\":true,\"nextPingSec\":999999}", "");
        });
        elapsedMs.addAndGet(20_000L);
        epochSec.addAndGet(20L);
        assertTrue(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(2, calls.get());
        assertEquals(epochSec.get() + WgUsageCounter.MAX_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));
    }

    @Test
    public void testFailOpenOnErrorsAndEmptyEndpoint() {
        AtomicInteger calls = new AtomicInteger(0);
        WgUsageCounter.setEndpointUrlForTest("");
        WgUsageCounter.setTransportForTest((url, body) -> {
            calls.incrementAndGet();
            return new WgUsageCounter.Response(200, "{\"ok\":true}", "");
        });
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(0, calls.get());

        // 429 with numeric Retry-After
        WgUsageCounter.setEndpointUrlForTest("https://usage.example.test/v1/ping");
        WgUsageCounter.setTransportForTest((url, body) ->
                new WgUsageCounter.Response(429, "rate limited", "20000"));
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(epochSec.get() + 20000L, store.get("next_ping_epoch_sec"));

        // 500
        WgUsageCounter.resetForTest();
        WgUsageCounter.setPrefsForTest(fakePrefs);
        store.remove("next_ping_epoch_sec");
        WgUsageCounter.setClockForTest(new WgUsageCounter.Clock() {
            @Override
            public long nowEpochSec() {
                return epochSec.get();
            }

            @Override
            public long elapsedMs() {
                return elapsedMs.get();
            }
        });
        WgUsageCounter.setEndpointUrlForTest("https://usage.example.test/v1/ping");
        WgUsageCounter.setTransportForTest((url, body) ->
                new WgUsageCounter.Response(500, "err", ""));
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(epochSec.get() + WgUsageCounter.MIN_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));

        // 503
        store.remove("next_ping_epoch_sec");
        elapsedMs.addAndGet(WgUsageCounter.MAX_NEXT_PING_SEC * 1000L);
        WgUsageCounter.setTransportForTest((url, body) ->
                new WgUsageCounter.Response(503, "unavail", ""));
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(epochSec.get() + WgUsageCounter.MIN_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));

        // IOException
        store.remove("next_ping_epoch_sec");
        elapsedMs.addAndGet(WgUsageCounter.MAX_NEXT_PING_SEC * 1000L);
        WgUsageCounter.setTransportForTest((url, body) -> {
            throw new IOException("offline");
        });
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(epochSec.get() + WgUsageCounter.MIN_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));

        // Bad JSON
        store.remove("next_ping_epoch_sec");
        elapsedMs.addAndGet(WgUsageCounter.MAX_NEXT_PING_SEC * 1000L);
        WgUsageCounter.setTransportForTest((url, body) ->
                new WgUsageCounter.Response(200, "not-json", ""));
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(epochSec.get() + WgUsageCounter.MIN_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));
    }

    @Test
    public void testHttpsOnlyRejection() {
        assertFalse(WgUsageCounter.isHttpsEndpoint(""));
        assertFalse(WgUsageCounter.isHttpsEndpoint("http://usage.example.test/v1/ping"));
        assertFalse(WgUsageCounter.isHttpsEndpoint("ftp://usage.example.test/v1/ping"));
        assertFalse(WgUsageCounter.isHttpsEndpoint("https://"));
        assertTrue(WgUsageCounter.isHttpsEndpoint("https://usage.example.test/v1/ping"));

        // With null custom transport, non-HTTPS endpoint fails open and backs off without throwing.
        WgUsageCounter.setEndpointUrlForTest("http://insecure.example.test/v1/ping");
        WgUsageCounter.setTransportForTest(null);
        assertFalse(WgUsageCounter.performPingBlocking(fakeCtx));
        assertEquals(epochSec.get() + WgUsageCounter.MIN_NEXT_PING_SEC, store.get("next_ping_epoch_sec"));
    }

    @Test
    public void testOsMajorClampExtractsMajorDigitsOnly() {
        assertEquals("8", WgUsageCounter.clampOsMajor("8.1.0", 27));
        assertEquals("16", WgUsageCounter.clampOsMajor("16", 36));
        assertEquals("15", WgUsageCounter.clampOsMajor("15-beta", 35));
        assertEquals("api34", WgUsageCounter.clampOsMajor("VanillaIceCream", 34));
        assertEquals("api33", WgUsageCounter.clampOsMajor("", 33));
    }

    @Test
    public void testOptOutDuringInFlightPingDoesNotResurrectSaltOrBackoff() throws Exception {
        final java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        final java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        WgUsageCounter.setEndpointUrlForTest("https://usage.example.test/v1/ping");
        WgUsageCounter.setTransportForTest((url, body) -> {
            entered.countDown();
            release.await(5, java.util.concurrent.TimeUnit.SECONDS);
            return new WgUsageCounter.Response(200, "{\"ok\":true,\"nextPingSec\":21600}", "");
        });

        final java.util.concurrent.atomic.AtomicBoolean result = new java.util.concurrent.atomic.AtomicBoolean(true);
        Thread pingThread = new Thread(() -> result.set(WgUsageCounter.performPingBlocking(fakeCtx)));
        pingThread.start();

        assertTrue(entered.await(5, java.util.concurrent.TimeUnit.SECONDS));
        assertTrue(WgUsageCounter.setOptOut(fakeCtx, true));
        release.countDown();
        pingThread.join(5000L);

        assertFalse(result.get());
        assertFalse(store.containsKey("install_salt"));
        assertFalse(store.containsKey("next_ping_epoch_sec"));
        assertEquals(Boolean.TRUE, store.get("opt_out"));
    }

    @Test
    public void testParseOptOutBundleHandlesIpcDenialAndMissingKeys() {
        assertEquals(WgUsageCounter.OptOutState.UNKNOWN, WgUsageCounter.parseOptOutBundle(null));
        assertEquals(WgUsageCounter.OptOutState.UNKNOWN, WgUsageCounter.parseOptOutFields(true, true, true));
        assertEquals(WgUsageCounter.OptOutState.UNKNOWN, WgUsageCounter.parseOptOutFields(true, true, false));
        assertEquals(WgUsageCounter.OptOutState.UNKNOWN, WgUsageCounter.parseOptOutFields(false, false, false));
        assertEquals(WgUsageCounter.OptOutState.OPTED_OUT, WgUsageCounter.parseOptOutFields(true, false, true));
        assertEquals(WgUsageCounter.OptOutState.OPTED_IN, WgUsageCounter.parseOptOutFields(true, false, false));
    }
}
