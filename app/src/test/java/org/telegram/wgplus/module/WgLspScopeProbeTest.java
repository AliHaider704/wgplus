package org.telegram.wgplus.module;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class WgLspScopeProbeTest {

    @Test
    public void testClassifyModePrecedence() {
        assertEquals("none", WgLspScopeProbe.classifyMode(false, false, false));
        assertEquals("xposed", WgLspScopeProbe.classifyMode(true, false, false));
        assertEquals("lsposed", WgLspScopeProbe.classifyMode(false, false, true));
        assertEquals("lsposed", WgLspScopeProbe.classifyMode(true, false, true));
        assertEquals("lspatch", WgLspScopeProbe.classifyMode(false, true, false));
        assertEquals("lspatch", WgLspScopeProbe.classifyMode(true, true, true));
    }

    @Test
    public void testHasNonEmptyEntryEdgeCases() {
        assertFalse(WgLspScopeProbe.hasNonEmptyEntry(null));
        assertFalse(WgLspScopeProbe.hasNonEmptyEntry(new String[0]));
        assertFalse(WgLspScopeProbe.hasNonEmptyEntry(new String[]{null, "", "   "}));
        assertTrue(WgLspScopeProbe.hasNonEmptyEntry(new String[]{"", "modules"}));
    }

    @Test
    public void testFindMatchingTokenCaseInsensitiveAndNullSafe() {
        assertEquals("", WgLspScopeProbe.findMatchingToken(null, "telespeed"));
        assertEquals("", WgLspScopeProbe.findMatchingToken(new String[]{"a.apk"}, (String[]) null));
        assertEquals("", WgLspScopeProbe.findMatchingToken(new String[0], "telespeed"));
        assertEquals("", WgLspScopeProbe.findMatchingToken(new String[]{"base.apk"}, "", "   ", null));
        assertEquals(
                "telespeed",
                WgLspScopeProbe.findMatchingToken(
                        new String[]{null, "config.json", "TeleSpeed-2.1.apk"},
                        "tehcneko",
                        "TeleSpeed"
                )
        );
        assertEquals(
                "",
                WgLspScopeProbe.findMatchingToken(
                        new String[]{"wgplus.apk", "other.jar"},
                        "telespeed",
                        "tehcneko"
                )
        );
    }

    @Test
    public void testIsClassPresentSafeHandling() {
        ClassLoader cl = WgLspScopeProbeTest.class.getClassLoader();
        assertFalse(WgLspScopeProbe.isClassPresent(null, cl));
        assertFalse(WgLspScopeProbe.isClassPresent("   ", cl));
        assertFalse(WgLspScopeProbe.isClassPresent("org.example.DoesNotExistAtAll", cl));
        assertTrue(WgLspScopeProbe.isClassPresent("java.lang.String", cl));
        assertTrue(WgLspScopeProbe.isClassPresent("java.lang.String", null));
    }

    @Test
    public void testProbeDetectsLspatchAssetsWithoutCrashing() {
        WgLspScopeProbe.ProbeResult clean = WgLspScopeProbe.probe(null, null);
        assertNotNull(clean);
        assertFalse(clean.lspatchDetected);
        assertEquals("none", clean.mode);
        assertEquals("", clean.error);

        WgLspScopeProbe.ProbeResult patched = WgLspScopeProbe.probe(
                WgLspScopeProbeTest.class.getClassLoader(),
                new String[]{"meta.json", "modules/wgplus.apk"}
        );
        assertTrue(patched.lspatchDetected);
        assertEquals("lspatch", patched.mode);
        assertEquals("", patched.error);
    }

    private static volatile boolean sSentinelInitialized = false;

    static final class UninitSentinel {
        static {
            sSentinelInitialized = true;
        }
    }

    @Test
    public void testIsClassPresentDoesNotInitializeClassWhenLoaderIsNull() {
        sSentinelInitialized = false;
        String sentinelName = WgLspScopeProbeTest.class.getName() + "$UninitSentinel";
        assertTrue(WgLspScopeProbe.isClassPresent(sentinelName, null));
        assertFalse(sSentinelInitialized);
    }

    @Test
    public void testIsMainThreadSafeOnJvm() {
        assertFalse(WgLspScopeProbe.isMainThread());
    }
}
