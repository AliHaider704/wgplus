package org.telegram.wgplus.module;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class ContinuityBridgeManagerPidParseTest {

    @Test
    public void testNullAndEmptyResultsReturnEmptyList() {
        List<Integer> nullRes = ContinuityBridgeManager.parsePidListOutput(null);
        assertNotNull(nullRes);
        assertTrue(nullRes.isEmpty());

        List<Integer> nullOut = ContinuityBridgeManager.parsePidListOutput(new PrivilegeBridge.ShellResult(0, null, true));
        assertNotNull(nullOut);
        assertTrue(nullOut.isEmpty());

        List<Integer> emptyOut = ContinuityBridgeManager.parsePidListOutput(new PrivilegeBridge.ShellResult(0, "", true));
        assertNotNull(emptyOut);
        assertTrue(emptyOut.isEmpty());

        List<Integer> wsOut = ContinuityBridgeManager.parsePidListOutput(new PrivilegeBridge.ShellResult(0, "   \n\t  ", true));
        assertNotNull(wsOut);
        assertTrue(wsOut.isEmpty());
    }

    @Test
    public void testValidAndMixedPidOutput() {
        PrivilegeBridge.ShellResult mixed = new PrivilegeBridge.ShellResult(0, " 1234  0 -5 abc 5678\n9012 ", true);
        List<Integer> parsed = ContinuityBridgeManager.parsePidListOutput(mixed);
        assertEquals(Arrays.asList(1234, 5678, 9012), parsed);

        PrivilegeBridge.ShellResult nonNumeric = new PrivilegeBridge.ShellResult(1, "pidof: not found", false);
        assertEquals(Collections.emptyList(), ContinuityBridgeManager.parsePidListOutput(nonNumeric));
    }
}
