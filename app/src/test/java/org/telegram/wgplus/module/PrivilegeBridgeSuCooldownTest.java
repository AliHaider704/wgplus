package org.telegram.wgplus.module;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;

import org.junit.After;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class PrivilegeBridgeSuCooldownTest {

    @After
    public void tearDown() {
        PrivilegeBridge.resetForTest(null, null);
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
                private final Set<String> removed = new HashSet<>();
                private boolean clearAll = false;

                @Override
                public Editor putString(String key, String value) {
                    staged.put(key, value);
                    return this;
                }

                @Override
                public Editor putStringSet(String key, Set<String> values) {
                    staged.put(key, values);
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
                    removed.add(key);
                    return this;
                }

                @Override
                public Editor clear() {
                    clearAll = true;
                    return this;
                }

                @Override
                public boolean commit() {
                    apply();
                    return true;
                }

                @Override
                public void apply() {
                    if (clearAll) {
                        map.clear();
                    }
                    for (String k : removed) {
                        map.remove(k);
                    }
                    for (Map.Entry<String, Object> e : staged.entrySet()) {
                        if (e.getValue() == null) {
                            map.remove(e.getKey());
                        } else {
                            map.put(e.getKey(), e.getValue());
                        }
                    }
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

    private static Context fakeModuleContext() {
        final InMemoryPrefs prefs = new InMemoryPrefs();
        final ApplicationInfo appInfo = new ApplicationInfo();
        appInfo.packageName = "org.telegram.wgplus.module";
        appInfo.sourceDir = "/data/app/org.telegram.wgplus.module/base.apk";
        return new ContextWrapper(null) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public String getPackageName() {
                return "org.telegram.wgplus.module";
            }

            @Override
            public ApplicationInfo getApplicationInfo() {
                return appInfo;
            }

            @Override
            public SharedPreferences getSharedPreferences(String name, int mode) {
                return prefs;
            }
        };
    }

    @Test
    public void singleFlightSerializesSixConcurrentThreads() throws Exception {
        final AtomicLong clockMs = new AtomicLong(1_000L);
        final AtomicInteger active = new AtomicInteger(0);
        final AtomicInteger maxConcurrent = new AtomicInteger(0);
        final AtomicInteger calls = new AtomicInteger(0);

        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            int cur = active.incrementAndGet();
            maxConcurrent.accumulateAndGet(cur, Math::max);
            calls.incrementAndGet();
            try {
                Thread.sleep(25L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                // Advance past cooldown before releasing lock so all 6 threads execute and prove serialization.
                clockMs.addAndGet(PrivilegeBridge.SU_MIN_COOLDOWN_MS);
                active.decrementAndGet();
            }
            return new PrivilegeBridge.ShellResult(0, "ok", true);
        }, clockMs::get);

        final int threads = 6;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<PrivilegeBridge.ShellResult>> futures = new ArrayList<>();
        try {
            for (int i = 0; i < threads; i++) {
                final int idx = i;
                futures.add(pool.submit(() -> {
                    startGate.await();
                    return PrivilegeBridge.runRootCommand("echo " + idx, 1000);
                }));
            }
            startGate.countDown();
            for (Future<PrivilegeBridge.ShellResult> f : futures) {
                PrivilegeBridge.ShellResult r = f.get(5, TimeUnit.SECONDS);
                assertTrue(r.ok);
                assertEquals(0, r.exitCode);
            }
        } finally {
            pool.shutdownNow();
        }

        assertEquals(1, maxConcurrent.get());
        assertEquals(threads, calls.get());
    }

    @Test
    public void cooldownSuppressesBurstWithin15SecondsAndAllowsAfter() {
        final AtomicLong clockMs = new AtomicLong(10_000L);
        final AtomicInteger calls = new AtomicInteger(0);

        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            calls.incrementAndGet();
            return new PrivilegeBridge.ShellResult(0, "ran", true);
        }, clockMs::get);

        PrivilegeBridge.ShellResult first = PrivilegeBridge.runRootCommand("echo first", 1000);
        assertTrue(first.ok);
        assertEquals(1, calls.get());

        // Immediate burst within 15s must not spawn su.
        for (int i = 0; i < 3; i++) {
            PrivilegeBridge.ShellResult skipped = PrivilegeBridge.runRootCommand("echo burst" + i, 1000);
            assertFalse(skipped.ok);
            assertEquals(-3, skipped.exitCode);
            assertEquals("su_cooldown", skipped.output);
        }
        assertEquals(1, calls.get());

        // At +14,999ms still inside cooldown.
        clockMs.set(10_000L + PrivilegeBridge.SU_MIN_COOLDOWN_MS - 1L);
        PrivilegeBridge.ShellResult edge = PrivilegeBridge.runRootCommand("echo edge", 1000);
        assertFalse(edge.ok);
        assertEquals(-3, edge.exitCode);
        assertEquals("su_cooldown", edge.output);
        assertEquals(1, calls.get());

        // At +15,000ms executes normally.
        clockMs.set(10_000L + PrivilegeBridge.SU_MIN_COOLDOWN_MS);
        PrivilegeBridge.ShellResult after = PrivilegeBridge.runRootCommand("echo after", 1000);
        assertTrue(after.ok);
        assertEquals(0, after.exitCode);
        assertEquals("ran", after.output);
        assertEquals(2, calls.get());

        String summary = PrivilegeBridge.getDiagnosticsSummary(null);
        assertTrue("Expected suSkips=4 in summary: " + summary, summary.contains("suSkips=4"));
    }

    @Test
    public void bootstrapRootOncePerBootRunsSingleCombinedSuWithoutIdProbe() {
        final AtomicLong clockMs = new AtomicLong(50_000L);
        final List<String> commands = Collections.synchronizedList(new ArrayList<>());

        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            commands.add(command);
            return new PrivilegeBridge.ShellResult(0, "ok", true);
        }, clockMs::get);
        PrivilegeBridge.sRootBinaryPresentForTest = Boolean.TRUE;

        Context ctx = fakeModuleContext();
        boolean ok = PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        );

        assertTrue(ok);
        assertEquals(1, commands.size());
        assertNotEquals("id", commands.get(0).trim());
        assertTrue("Expected combined bootstrap command to launch wgplus_daemon",
                commands.get(0).contains("wgplus_daemon"));

        // Verify negative root cache prevents spawning su on retry after cooldown.
        commands.clear();
        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            commands.add(command);
            return new PrivilegeBridge.ShellResult(1, "Permission denied", false);
        }, clockMs::get);
        PrivilegeBridge.sRootBinaryPresentForTest = Boolean.TRUE;

        Context ctx2 = fakeModuleContext();
        assertFalse(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx2,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(1, commands.size());

        clockMs.addAndGet(PrivilegeBridge.SU_MIN_COOLDOWN_MS + 1_000L);
        assertFalse(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx2,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(1, commands.size());
    }

    @Test
    public void pathOnlySuBootstrapsOnceWithoutIdProbeOrSelfCooldown() {
        final AtomicLong clockMs = new AtomicLong(20_000L);
        final List<String> commands = Collections.synchronizedList(new ArrayList<>());

        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            commands.add(command);
            return new PrivilegeBridge.ShellResult(0, "ok", true);
        }, clockMs::get);
        PrivilegeBridge.sRootBinaryPresentForTest = Boolean.FALSE;
        PrivilegeBridge.sSuOnPathForTest = Boolean.TRUE;

        Context ctx = fakeModuleContext();
        assertTrue(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(1, commands.size());
        assertNotEquals("id", commands.get(0).trim());
        assertTrue(commands.get(0).contains("wgplus_daemon"));
    }

    @Test
    public void transientErrorsAndCooldownDoNotPoisonNegativeCache() {
        final AtomicLong clockMs = new AtomicLong(30_000L);
        final AtomicInteger calls = new AtomicInteger(0);

        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            int n = calls.incrementAndGet();
            if (n == 1) {
                return new PrivilegeBridge.ShellResult(-2, "timeout", false);
            }
            if (n == 2) {
                return new PrivilegeBridge.ShellResult(-1, "spawn_err", false);
            }
            return new PrivilegeBridge.ShellResult(0, "ok", true);
        }, clockMs::get);
        PrivilegeBridge.sRootBinaryPresentForTest = Boolean.TRUE;

        Context ctx = fakeModuleContext();
        // Attempt 1: -2 timeout must NOT poison negative cache.
        assertFalse(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(1, calls.get());

        // Immediate retry hits -3 cooldown and must NOT poison negative cache.
        assertFalse(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(1, calls.get());

        // After cooldown, attempt 2: -1 spawn error must NOT poison negative cache.
        clockMs.addAndGet(PrivilegeBridge.SU_MIN_COOLDOWN_MS);
        assertFalse(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(2, calls.get());

        // After cooldown, attempt 3 succeeds!
        clockMs.addAndGet(PrivilegeBridge.SU_MIN_COOLDOWN_MS);
        assertTrue(PrivilegeBridge.bootstrapRootOncePerBoot(
                ctx,
                Collections.singletonList("org.telegram.plus"),
                "org.telegram.wgplus.module/org.telegram.wgplus.module.KeepaliveBridgeListenerService",
                true
        ));
        assertEquals(3, calls.get());
    }

    @Test
    public void cooldownWorksWhenClockStartsAtZero() {
        final AtomicLong clockMs = new AtomicLong(0L);
        final AtomicInteger calls = new AtomicInteger(0);

        PrivilegeBridge.resetForTest((command, timeoutMs) -> {
            calls.incrementAndGet();
            return new PrivilegeBridge.ShellResult(0, "ran", true);
        }, clockMs::get);

        PrivilegeBridge.ShellResult first = PrivilegeBridge.runRootCommand("echo zero", 1000);
        assertTrue(first.ok);
        assertEquals(1, calls.get());

        PrivilegeBridge.ShellResult blocked = PrivilegeBridge.runRootCommand("echo zero2", 1000);
        assertFalse(blocked.ok);
        assertEquals(-3, blocked.exitCode);
        assertEquals("su_cooldown", blocked.output);
        assertEquals(1, calls.get());

        clockMs.set(PrivilegeBridge.SU_MIN_COOLDOWN_MS);
        PrivilegeBridge.ShellResult allowed = PrivilegeBridge.runRootCommand("echo zero3", 1000);
        assertTrue(allowed.ok);
        assertEquals(2, calls.get());
    }
}
