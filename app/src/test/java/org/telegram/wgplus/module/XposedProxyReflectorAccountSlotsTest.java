package org.telegram.wgplus.module;

import org.junit.After;
import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Verifies R8-obfuscated multi-account slot discovery when UserConfig is stripped/renamed.
 */
public class XposedProxyReflectorAccountSlotsTest {

    @After
    public void resetSlots() {
        XposedProxyReflector.setDiskAccountSlotsForTest(4, 0x0FL, 0);
    }

    @Test
    public void testR8FallbackIncludesSelectedAndDiskAccountSlotsAboveFour() {
        XposedProxyReflector.setDiskAccountSlotsForTest(10, (1L << 7) | 0x0FL, 7);

        int maxAcc = XposedProxyReflector.resolveMaxAccountCount(null);
        assertTrue("Expected maxAcc >= 10, got " + maxAcc, maxAcc >= 10);
        assertTrue("Account 0 must always be considered activated",
                XposedProxyReflector.isAccountActivated(null, 0));
        assertTrue("Selected high account slot 7 must be activated",
                XposedProxyReflector.isAccountActivated(null, 7));
        assertFalse("Unconfigured account slot 8 must remain inactive",
                XposedProxyReflector.isAccountActivated(null, 8));

        // Guard rails: switchToAccount helper must safely no-op on null classLoader or invalid port/acc.
        XposedProxyReflector.wakeAccountOnSwitch(null, 5, 48729, "wg", "p");
        XposedProxyReflector.wakeAccountOnSwitch(null, -1, 48729, "wg", "p");
        XposedProxyReflector.wakeAccountOnSwitch(null, 5, 9, "wg", "p");
    }
}
