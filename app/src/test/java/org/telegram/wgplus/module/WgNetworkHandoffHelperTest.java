package org.telegram.wgplus.module;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class WgNetworkHandoffHelperTest {

    @Test
    public void testValidatedCapabilitiesVpnAware() {
        assertTrue(WgNetworkHandoffHelper.isValidatedCapabilities(true, true, false, false));
        assertFalse(WgNetworkHandoffHelper.isValidatedCapabilities(true, false, false, false));
        assertFalse(WgNetworkHandoffHelper.isValidatedCapabilities(false, true, false, true));

        // External VPN may lack NET_CAPABILITY_VALIDATED; defer to underlying physical validation.
        assertTrue(WgNetworkHandoffHelper.isValidatedCapabilities(true, true, true, false));
        assertTrue(WgNetworkHandoffHelper.isValidatedCapabilities(true, false, true, true));
        assertFalse(WgNetworkHandoffHelper.isValidatedCapabilities(true, false, true, false));
        assertFalse(WgNetworkHandoffHelper.isValidatedCapabilities(false, false, true, true));
    }

    @Test
    public void testCellularTransportVpnAware() {
        assertTrue(WgNetworkHandoffHelper.isCellularTransport(true, false, false));
        assertFalse(WgNetworkHandoffHelper.isCellularTransport(false, false, false));
        assertTrue(WgNetworkHandoffHelper.isCellularTransport(false, true, true));
        assertFalse(WgNetworkHandoffHelper.isCellularTransport(false, true, false));
    }

    @Test
    public void testShouldRetryOuterVpnTransition() {
        assertFalse(WgNetworkHandoffHelper.shouldRetryOuterVpnTransition(false, true, false));
        assertTrue(WgNetworkHandoffHelper.shouldRetryOuterVpnTransition(true, true, true));
        assertTrue(WgNetworkHandoffHelper.shouldRetryOuterVpnTransition(true, false, false));
        assertFalse(WgNetworkHandoffHelper.shouldRetryOuterVpnTransition(true, false, true));
    }

    @Test
    public void testShouldNudgeOnHealthTransition() {
        assertTrue(WgNetworkHandoffHelper.shouldNudgeOnHealthTransition(false, true, false, false));
        assertTrue(WgNetworkHandoffHelper.shouldNudgeOnHealthTransition(false, true, true, false));
        assertTrue(WgNetworkHandoffHelper.shouldNudgeOnHealthTransition(true, true, true, true));
        assertFalse(WgNetworkHandoffHelper.shouldNudgeOnHealthTransition(true, true, true, false));
        assertFalse(WgNetworkHandoffHelper.shouldNudgeOnHealthTransition(true, true, false, true));
        assertFalse(WgNetworkHandoffHelper.shouldNudgeOnHealthTransition(false, false, true, true));
    }

    @Test
    public void testRecoveryCheckDelaysFastFirstThenFallback() {
        assertArrayEquals(new long[]{1400L, 2800L}, WgNetworkHandoffHelper.recoveryCheckDelaysMs());
    }
}
