package org.telegram.wgplus.module;

import android.os.Looper;

import java.util.Locale;

/**
 * Compact, Main-Looper-safe probe for loaded LSPosed/LSPatch/Xposed scope indicators.
 * Performs no disk, network, or Binder IPC.
 */
final class WgLspScopeProbe {

    static final String CLS_XPOSED_BRIDGE = "de.robv.android.xposed.XposedBridge";
    static final String CLS_LSPOSED_HOOK_BRIDGE = "org.lsposed.lspd.nativebridge.HookBridge";
    static final String CLS_LIBXPOSED_INTERFACE = "io.github.libxposed.api.XposedInterface";
    static final String CLS_LSPATCH_APP = "org.lsposed.lspatch.loader.LSPApplication";
    static final String CLS_LSPATCH_FACTORY = "org.lsposed.lspatch.metaloader.LSPAppComponentFactoryStub";

    static final class ProbeResult {
        final boolean xposedBridgePresent;
        final boolean lspatchDetected;
        final boolean lsposedDetected;
        final String mode;
        final String error;

        ProbeResult(boolean xposedBridgePresent, boolean lspatchDetected, boolean lsposedDetected, String error) {
            this.xposedBridgePresent = xposedBridgePresent;
            this.lspatchDetected = lspatchDetected;
            this.lsposedDetected = lsposedDetected;
            this.mode = classifyMode(xposedBridgePresent, lspatchDetected, lsposedDetected);
            this.error = error != null ? error : "";
        }
    }

    private WgLspScopeProbe() {
    }

    static boolean isMainThread() {
        try {
            Looper cur = Looper.myLooper();
            return cur != null && cur == Looper.getMainLooper();
        } catch (Throwable ignored) {
            return false;
        }
    }

    static String classifyMode(boolean xposedBridgePresent, boolean lspatchDetected, boolean lsposedDetected) {
        if (lspatchDetected) return "lspatch";
        if (lsposedDetected) return "lsposed";
        if (xposedBridgePresent) return "xposed";
        return "none";
    }

    static boolean hasNonEmptyEntry(String[] entries) {
        if (entries == null) return false;
        for (String entry : entries) {
            if (entry != null && !entry.trim().isEmpty()) return true;
        }
        return false;
    }

    static String findMatchingToken(String[] entries, String... tokens) {
        if (entries == null || tokens == null) return "";
        for (String entry : entries) {
            if (entry == null || entry.isEmpty()) continue;
            String lowEntry = entry.toLowerCase(Locale.ROOT);
            for (String token : tokens) {
                if (token == null) continue;
                String lowTok = token.trim().toLowerCase(Locale.ROOT);
                if (!lowTok.isEmpty() && lowEntry.contains(lowTok)) return lowTok;
            }
        }
        return "";
    }

    static boolean isClassPresent(String className, ClassLoader loader) {
        return checkClass(className, loader, null);
    }

    /**
     * @param lspatchAssetEntries directory entries under {@code assets/lspatch} only.
     */
    static ProbeResult probe(ClassLoader loader, String[] lspatchAssetEntries) {
        StringBuilder err = new StringBuilder();
        ClassLoader cl = loader != null ? loader : WgLspScopeProbe.class.getClassLoader();
        boolean xposed = checkClass(CLS_XPOSED_BRIDGE, cl, err);
        boolean lspatch = hasNonEmptyEntry(lspatchAssetEntries)
                || checkClass(CLS_LSPATCH_APP, cl, err)
                || checkClass(CLS_LSPATCH_FACTORY, cl, err);
        boolean lsposed = checkClass(CLS_LSPOSED_HOOK_BRIDGE, cl, err)
                || checkClass(CLS_LIBXPOSED_INTERFACE, cl, err);
        return new ProbeResult(xposed, lspatch, lsposed, err.toString());
    }

    private static boolean checkClass(String className, ClassLoader loader, StringBuilder errOut) {
        if (className == null || className.trim().isEmpty()) return false;
        try {
            ClassLoader target = loader != null ? loader : WgLspScopeProbe.class.getClassLoader();
            Class.forName(className, false, target);
            return true;
        } catch (ClassNotFoundException ignored) {
            return false;
        } catch (Throwable t) {
            if (errOut != null) {
                if (errOut.length() > 0) errOut.append(';');
                errOut.append(t.getClass().getSimpleName());
            }
            return false;
        }
    }
}
