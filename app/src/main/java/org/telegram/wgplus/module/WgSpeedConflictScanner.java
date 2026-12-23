package org.telegram.wgplus.module;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Multi-layer feature-only detector for competing Telegram speed-boosting hooks and fork toggles
 * (Root LSPosed + Non-Root LSPatch). Multi-purpose mods such as TeleVip are flagged strictly when
 * their speed-boosting option (e.g. DownloadSpeed) is enabled, never merely for being installed.
 */
final class WgSpeedConflictScanner {

    enum ConflictState {
        CLEAN,
        INSTALLED_INACTIVE,
        ACTIVE_DISABLEABLE,
        ACTIVE_EXTERNAL
    }

    static final class ScanReport {
        final boolean conflict;
        final ConflictState state;
        final String sourceLabel;
        final boolean canDisableInApp;
        final String targetPrefsName;
        final String targetPrefKey;
        final boolean targetKeyIsInt;
        final String targetModulePackage;
        final String hookedExternalClasses;
        final String scopeMode;
        final String diagnosticSummary;
        final String signature;

        ScanReport(
                boolean conflict,
                String sourceLabel,
                boolean canDisableInApp,
                String targetPrefsName,
                String targetPrefKey,
                boolean targetKeyIsInt,
                String targetModulePackage,
                String hookedExternalClasses,
                String diagnosticSummary
        ) {
            this(
                    conflict,
                    conflict ? (canDisableInApp ? ConflictState.ACTIVE_DISABLEABLE : ConflictState.ACTIVE_EXTERNAL) : ConflictState.CLEAN,
                    sourceLabel,
                    canDisableInApp,
                    targetPrefsName,
                    targetPrefKey,
                    targetKeyIsInt,
                    targetModulePackage,
                    hookedExternalClasses,
                    "",
                    diagnosticSummary,
                    ""
            );
        }

        ScanReport(
                boolean conflict,
                ConflictState state,
                String sourceLabel,
                boolean canDisableInApp,
                String targetPrefsName,
                String targetPrefKey,
                boolean targetKeyIsInt,
                String targetModulePackage,
                String hookedExternalClasses,
                String scopeMode,
                String diagnosticSummary,
                String signature
        ) {
            this.conflict = conflict;
            this.state = state != null ? state : (conflict ? (canDisableInApp ? ConflictState.ACTIVE_DISABLEABLE : ConflictState.ACTIVE_EXTERNAL) : ConflictState.CLEAN);
            this.sourceLabel = sourceLabel != null ? sourceLabel : "";
            this.canDisableInApp = canDisableInApp;
            this.targetPrefsName = targetPrefsName != null ? targetPrefsName : "";
            this.targetPrefKey = targetPrefKey != null ? targetPrefKey : "";
            this.targetKeyIsInt = targetKeyIsInt;
            this.targetModulePackage = targetModulePackage != null ? targetModulePackage : "";
            this.hookedExternalClasses = hookedExternalClasses != null ? hookedExternalClasses : "";
            this.scopeMode = scopeMode != null ? scopeMode : "";
            this.diagnosticSummary = diagnosticSummary != null ? diagnosticSummary : "";
            this.signature = (signature != null && !signature.isEmpty())
                    ? signature
                    : computeSignature(this.state, this.sourceLabel, this.targetPrefsName, this.targetPrefKey, this.targetModulePackage);
        }
    }

    static ConflictState classifyConflictState(boolean prefActive, boolean hookOrModuleActive, boolean modulePresentInactive) {
        if (prefActive) {
            return ConflictState.ACTIVE_DISABLEABLE;
        }
        if (hookOrModuleActive) {
            return ConflictState.ACTIVE_EXTERNAL;
        }
        if (modulePresentInactive) {
            return ConflictState.INSTALLED_INACTIVE;
        }
        return ConflictState.CLEAN;
    }

    static String computeSignature(
            ConflictState state,
            String sourceLabel,
            String targetPrefsName,
            String targetPrefKey,
            String targetModulePackage
    ) {
        if (state == null || state == ConflictState.CLEAN || state == ConflictState.INSTALLED_INACTIVE) {
            return "";
        }
        return state.name()
                + "|" + normSigPart(sourceLabel)
                + "|" + normSigPart(targetPrefsName)
                + "|" + normSigPart(targetPrefKey)
                + "|" + normSigPart(targetModulePackage);
    }

    private static String normSigPart(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    private static final String[][] INT_SPEED_KEYS = new String[][]{
            {"nkmrcfg", "downloadSpeedBoost", "Neko/Nagram Speed Boost"},
            {"nekoconfig", "downloadSpeedBoost", "Nekogram Speed Boost"},
            {"ayuconfig", "downloadSpeedBoost", "AyuGram Speed Boost"},
            {"ayusettings", "downloadSpeedBoost", "AyuGram Speed Boost"},
            {"exteraconfig", "downloadSpeedBoost", "exteraGram Speed Boost"},
            {"cherrycfg", "downloadSpeedBoost", "Cherrygram Speed Boost"},
            {"ForkConfig", "downloadSpeedBoost", "Forkgram Speed Boost"},
            {"ForkSettings", "downloadSpeedBoost", "Forkgram Speed Boost"}
    };

    private static final String[][] BOOL_SPEED_KEYS = new String[][]{
            {"octoconfig", "downloadBoost", "OctoGram Download Boost"},
            {"nkmrcfg", "uploadSpeedBoost", "Neko/Nagram Upload Boost"},
            {"nekoconfig", "uploadSpeedBoost", "Nekogram Upload Boost"},
            {"ayuconfig", "uploadSpeedBoost", "AyuGram Upload Boost"},
            {"TeleVip", "DownloadSpeed", "TeleVip DownloadSpeed"},
            {"TeleVip", "UploadSpeed", "TeleVip UploadSpeed"},
            {"TeleVip", "speed_boost", "TeleVip Speed Boost"},
            {"TeleVip", "downloadSpeedBoost", "TeleVip DownloadSpeed"},
            {"televip", "DownloadSpeed", "TeleVip DownloadSpeed"},
            {"televip", "UploadSpeed", "TeleVip UploadSpeed"},
            {"televip", "speed_boost", "TeleVip Speed Boost"},
            {"televip", "download_speed_boost", "TeleVip DownloadSpeed"},
            {"TeleVipSettings", "DownloadSpeed", "TeleVip DownloadSpeed"},
            {"mainconfig", "downloadSpeedBoost", "Client Speed Boost"}
    };

    private static final Set<String> DYNAMIC_BOOL_KEYS = new LinkedHashSet<>();
    static {
        DYNAMIC_BOOL_KEYS.add("downloadspeed");
        DYNAMIC_BOOL_KEYS.add("uploadspeed");
        DYNAMIC_BOOL_KEYS.add("downloadspeedboost");
        DYNAMIC_BOOL_KEYS.add("uploadspeedboost");
        DYNAMIC_BOOL_KEYS.add("downloadboost");
        DYNAMIC_BOOL_KEYS.add("download_speed_boost");
        DYNAMIC_BOOL_KEYS.add("speed_boost");
        DYNAMIC_BOOL_KEYS.add("enable_speed_boost");
    }

    private static final String[][] LOCAL_PREMIUM_KEYS = new String[][]{
            {"TeleVip", "Premium"},
            {"televip", "Premium"},
            {"TeleVip", "local_premium"},
            {"ayusettings", "localPremium"},
            {"nkmrcfg", "localPremium"}
    };

    private static final java.util.regex.Pattern SAFE_PKG_PATTERN =
            java.util.regex.Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$");
    private static final java.util.regex.Pattern SAFE_SPEED_TOKEN_PATTERN =
            java.util.regex.Pattern.compile("^[A-Za-z0-9_-]{1,24}$");
    private static final int MAX_MAPS_LINES = 4096;

    private static final class LspatchAssetCache {
        final String[] rootEntries;
        final String token;

        LspatchAssetCache(String[] rootEntries, String token) {
            this.rootEntries = rootEntries;
            this.token = token != null ? token : "";
        }
    }

    private static volatile ClassLoader sHostClassLoader = null;
    private static volatile ScanReport sLastScanReport = new ScanReport(false, ConflictState.CLEAN, "", false, "", "", false, "", "", "none", "not_scanned", "");
    private static volatile long sLastDirScanMs = 0L;
    private static volatile ScanReport sCachedDirScan = null;
    private static volatile boolean sProviderConflict = false;
    private static volatile String sProviderSource = "";
    private static volatile String sProviderPkg = "";
    private static volatile long sLastProviderQueryMs = 0L;
    private static volatile LspatchAssetCache sLspatchAssetCache = null;
    private static volatile long sLastMapsScanMs = 0L;
    private static volatile String sCachedMapsToken = "";
    private static volatile boolean sCachedLocalPremium = false;
    private static volatile long sLastLocalPremiumScanMs = 0L;
    private static volatile Field[] sCachedHookBridgeMapFields = null;
    private static final AtomicBoolean sLoggedConflictDetection = new AtomicBoolean(false);

    private WgSpeedConflictScanner() {
    }

    private static long safeElapsedRealtimeMs() {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    static String clampSpeedToken(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        return SAFE_SPEED_TOKEN_PATTERN.matcher(trimmed).matches() ? trimmed : "custom";
    }

    static String joinStrings(Set<String> items, String sep) {
        if (items == null || items.isEmpty()) {
            return "none";
        }
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (String item : items) {
            if (item == null || item.isEmpty()) {
                continue;
            }
            if (!first) {
                sb.append(sep);
            }
            sb.append(item);
            first = false;
        }
        return sb.length() == 0 ? "none" : sb.toString();
    }

    static void invalidateCaches() {
        sCachedDirScan = null;
        sLastDirScanMs = 0L;
        sLastMapsScanMs = 0L;
        sCachedMapsToken = "";
        sLastProviderQueryMs = 0L;
        sLastLocalPremiumScanMs = 0L;
        sLspatchAssetCache = null;
        sCachedHookBridgeMapFields = null;
    }

    static boolean isLocalPremiumEnabled(Context ctx) {
        if (ctx == null || WgLspScopeProbe.isMainThread()) {
            return sCachedLocalPremium;
        }
        long now = safeElapsedRealtimeMs();
        if (sLastLocalPremiumScanMs > 0L && (now - sLastLocalPremiumScanMs) < 5_000L) {
            return sCachedLocalPremium;
        }
        boolean found = false;
        for (String[] spec : LOCAL_PREMIUM_KEYS) {
            try {
                SharedPreferences sp = ctx.getSharedPreferences(spec[0], Context.MODE_PRIVATE);
                if (sp != null && sp.contains(spec[1])) {
                    Object raw = sp.getAll().get(spec[1]);
                    if ((raw instanceof Boolean && (Boolean) raw)
                            || (raw instanceof Number && ((Number) raw).intValue() > 0)) {
                        found = true;
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        sCachedLocalPremium = found;
        sLastLocalPremiumScanMs = now;
        return found;
    }

    static void updateProviderConflict(boolean conflict, String source, String pkg) {
        sProviderConflict = conflict;
        sProviderSource = conflict && source != null ? source.trim() : "";
        sProviderPkg = conflict && pkg != null ? pkg.trim() : "";
        sLastProviderQueryMs = safeElapsedRealtimeMs();
    }

    static void notifyHookClassLoader(ClassLoader cl) {
        if (cl != null) {
            sHostClassLoader = cl;
        }
    }

    static ClassLoader getHostClassLoader() {
        return sHostClassLoader;
    }

    static ScanReport getLastScanReport() {
        return sLastScanReport;
    }

    static ScanReport scan(Context ctx) {
        if (ctx == null) {
            ScanReport empty = new ScanReport(false, ConflictState.CLEAN, "", false, "", "", false, "", "", "none", "ctx=null", "");
            sLastScanReport = empty;
            return empty;
        }
        // Main-Looper guard: never touch shared_prefs dir, /proc/self/maps, assets.list, or ContentProvider on UI thread.
        if (WgLspScopeProbe.isMainThread()) {
            return sLastScanReport;
        }

        // Refresh local-premium cache while off Main Looper.
        isLocalPremiumEnabled(ctx);

        // Layer 1 & 2: Explicit host fork keys + TeleVip.xml feature toggles (never flags DownloadSpeed=false)
        ScanReport prefMatch = scanKnownSpeedPreferences(ctx);

        // Layer 3: Xposed / LSPosed hook-callback table inspection on FileLoadOperation & FileUploadOperation
        Set<String> externalHooks = new LinkedHashSet<>();
        ScanReport hookMatch = scanXposedHookCallbacks(ctx, externalHooks);
        String hookCsv = joinStrings(externalHooks, ", ");

        // Layer 3A: Non-Root LSPatch assets/lspatch/modules + /proc/self/maps inspection
        ScanReport lspatchMatch = scanLspatchAssetsAndMaps(ctx);
        ClassLoader probeCl = null;
        try {
            probeCl = Class.forName(WgLspScopeProbe.CLS_XPOSED_BRIDGE).getClassLoader();
        } catch (Throwable ignored) {
        }
        if (probeCl == null) {
            probeCl = sHostClassLoader;
        }
        if (probeCl == null) {
            try {
                probeCl = ctx.getClassLoader();
            } catch (Throwable ignored) {
            }
        }
        LspatchAssetCache assetCacheSnap = sLspatchAssetCache;
        WgLspScopeProbe.ProbeResult scopeProbe = WgLspScopeProbe.probe(
                probeCl,
                assetCacheSnap != null ? assetCacheSnap.rootEntries : null
        );
        String scopeMode = scopeProbe.mode;

        // Layer 3B: Root LSPosed modules_config.db + conf.xml check synced via KeepaliveStatusProvider
        ScanReport providerMatch = queryOrUseProviderConflict(ctx);

        ScanReport winner;
        if (prefMatch != null && prefMatch.conflict) {
            ConflictState st = prefMatch.canDisableInApp ? ConflictState.ACTIVE_DISABLEABLE : ConflictState.ACTIVE_EXTERNAL;
            winner = new ScanReport(
                    true,
                    st,
                    prefMatch.sourceLabel,
                    prefMatch.canDisableInApp,
                    prefMatch.targetPrefsName,
                    prefMatch.targetPrefKey,
                    prefMatch.targetKeyIsInt,
                    prefMatch.targetModulePackage,
                    hookCsv,
                    scopeMode,
                    "layer=prefs; key=" + prefMatch.targetPrefsName + "/" + prefMatch.targetPrefKey + "; hooks=" + hookCsv,
                    ""
            );
        } else if (hookMatch != null && hookMatch.conflict) {
            ConflictState st = hookMatch.canDisableInApp ? ConflictState.ACTIVE_DISABLEABLE : ConflictState.ACTIVE_EXTERNAL;
            winner = new ScanReport(
                    true,
                    st,
                    hookMatch.sourceLabel,
                    hookMatch.canDisableInApp,
                    hookMatch.targetPrefsName,
                    hookMatch.targetPrefKey,
                    hookMatch.targetKeyIsInt,
                    hookMatch.targetModulePackage,
                    hookCsv,
                    scopeMode,
                    "layer=xposed_hooks; hooks=" + hookCsv,
                    ""
            );
        } else if (lspatchMatch != null && lspatchMatch.conflict) {
            winner = new ScanReport(
                    true,
                    ConflictState.ACTIVE_EXTERNAL,
                    lspatchMatch.sourceLabel,
                    false,
                    "",
                    "",
                    false,
                    lspatchMatch.targetModulePackage,
                    hookCsv,
                    scopeMode,
                    "layer=lspatch_assets_maps; hooks=" + hookCsv,
                    ""
            );
        } else if (providerMatch != null && providerMatch.conflict) {
            winner = new ScanReport(
                    true,
                    ConflictState.ACTIVE_EXTERNAL,
                    providerMatch.sourceLabel,
                    false,
                    "",
                    "",
                    false,
                    providerMatch.targetModulePackage,
                    hookCsv,
                    scopeMode,
                    "layer=lsposed_provider; module=" + providerMatch.targetModulePackage + "; hooks=" + hookCsv,
                    ""
            );
        } else {
            ScanReport inactive = (lspatchMatch != null && lspatchMatch.state == ConflictState.INSTALLED_INACTIVE)
                    ? lspatchMatch
                    : ((prefMatch != null && prefMatch.state == ConflictState.INSTALLED_INACTIVE) ? prefMatch : null);
            if (inactive != null) {
                winner = new ScanReport(
                        false,
                        ConflictState.INSTALLED_INACTIVE,
                        inactive.sourceLabel,
                        false,
                        inactive.targetPrefsName,
                        inactive.targetPrefKey,
                        inactive.targetKeyIsInt,
                        inactive.targetModulePackage,
                        hookCsv,
                        scopeMode,
                        "inactive; source=" + inactive.sourceLabel + "; hooks=" + hookCsv,
                        ""
                );
            } else {
                winner = new ScanReport(false, ConflictState.CLEAN, "", false, "", "", false, "", hookCsv, scopeMode, "clean; hooks=" + hookCsv, "");
            }
        }

        if (winner.conflict && sLoggedConflictDetection.compareAndSet(false, true)) {
            WgDiagnosticsLog.record("SPEED", "EXT_CONFLICT_DETECTED", winner.sourceLabel + " hooks=" + hookCsv);
        } else if (!winner.conflict) {
            sLoggedConflictDetection.set(false);
        }
        sLastScanReport = winner;
        return winner;
    }

    private static ScanReport scanKnownSpeedPreferences(Context ctx) {
        for (String[] spec : INT_SPEED_KEYS) {
            try {
                SharedPreferences sp = ctx.getSharedPreferences(spec[0], Context.MODE_PRIVATE);
                if (sp != null && sp.contains(spec[1])) {
                    Object raw = sp.getAll().get(spec[1]);
                    if ((raw instanceof Number && ((Number) raw).intValue() > 0)
                            || (raw instanceof Boolean && (Boolean) raw)) {
                        return new ScanReport(
                                true, spec[2], true, spec[0], spec[1], raw instanceof Number, "", "", ""
                        );
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        boolean teleVipInactiveSeen = false;
        for (String[] spec : BOOL_SPEED_KEYS) {
            try {
                SharedPreferences sp = ctx.getSharedPreferences(spec[0], Context.MODE_PRIVATE);
                if (sp != null && sp.contains(spec[1])) {
                    Object raw = sp.getAll().get(spec[1]);
                    if ((raw instanceof Boolean && (Boolean) raw)
                            || (raw instanceof Number && ((Number) raw).intValue() > 0)) {
                        return new ScanReport(
                                true, spec[2], true, spec[0], spec[1], raw instanceof Number, "", "", ""
                        );
                    }
                    if (spec[0].toLowerCase(Locale.ROOT).contains("televip")) {
                        teleVipInactiveSeen = true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        long now = safeElapsedRealtimeMs();
        ScanReport cached = sCachedDirScan;
        if (cached != null && sLastDirScanMs > 0L && (now - sLastDirScanMs) < 5_000L) {
            if (cached.conflict || cached.state == ConflictState.INSTALLED_INACTIVE) {
                return cached;
            }
            return teleVipInactiveSeen
                    ? new ScanReport(false, ConflictState.INSTALLED_INACTIVE, "TeleVip (inactive)", false, "TeleVip", "DownloadSpeed", false, "com.my.televip", "", "", "", "")
                    : null;
        }
        ScanReport dynamic = scanSharedPrefsDirectory(ctx);
        sCachedDirScan = dynamic;
        sLastDirScanMs = now;
        if (dynamic != null && (dynamic.conflict || dynamic.state == ConflictState.INSTALLED_INACTIVE)) {
            return dynamic;
        }
        return teleVipInactiveSeen
                ? new ScanReport(false, ConflictState.INSTALLED_INACTIVE, "TeleVip (inactive)", false, "TeleVip", "DownloadSpeed", false, "com.my.televip", "", "", "", "")
                : null;
    }

    private static ScanReport scanSharedPrefsDirectory(Context ctx) {
        try {
            ApplicationInfo ai = ctx.getApplicationInfo();
            if (ai == null || ai.dataDir == null || ai.dataDir.isEmpty()) {
                return new ScanReport(false, "", false, "", "", false, "", "", "");
            }
            File prefsDir = new File(ai.dataDir, "shared_prefs");
            File[] files = prefsDir.listFiles();
            if (files == null) {
                return new ScanReport(false, "", false, "", "", false, "", "", "");
            }
            ScanReport inactiveCandidate = null;
            for (File f : files) {
                if (f == null || !f.isFile()) {
                    continue;
                }
                String name = f.getName();
                if (!name.endsWith(".xml")) {
                    continue;
                }
                String baseName = name.substring(0, name.length() - 4);
                String lowBase = baseName.toLowerCase(Locale.ROOT);
                if (lowBase.startsWith("wg_plus") || lowBase.startsWith("wgplus") || lowBase.startsWith("com.google.")) {
                    continue;
                }
                SharedPreferences sp = ctx.getSharedPreferences(baseName, Context.MODE_PRIVATE);
                Map<String, ?> all = sp != null ? sp.getAll() : null;
                if (all == null || all.isEmpty()) {
                    continue;
                }
                for (Map.Entry<String, ?> ent : all.entrySet()) {
                    String k = ent.getKey();
                    if (k == null) {
                        continue;
                    }
                    String lk = k.toLowerCase(Locale.ROOT);
                    if (DYNAMIC_BOOL_KEYS.contains(lk)) {
                        Object v = ent.getValue();
                        boolean enabled = (v instanceof Boolean && (Boolean) v)
                                || (v instanceof Number && ((Number) v).intValue() > 0);
                        if (enabled) {
                            String label = (lowBase.contains("televip") ? "TeleVip" : baseName) + " (" + k + ")";
                            return new ScanReport(true, label, true, baseName, k, v instanceof Number, "", "", "");
                        }
                    } else if ("speed".equals(lk) && lowBase.contains("telespeed")) {
                        Object v = ent.getValue();
                        if (v instanceof String) {
                            String sv = ((String) v).trim().toLowerCase(Locale.ROOT);
                            if (!sv.isEmpty() && !isInactiveTeleSpeedMode(sv)) {
                                String clamped = clampSpeedToken((String) v);
                                return new ScanReport(true, "TeleSpeed (" + clamped + ")", true, baseName, k, false, "io.github.tehcneko.telespeed", "", "");
                            }
                            if (inactiveCandidate == null) {
                                inactiveCandidate = new ScanReport(false, ConflictState.INSTALLED_INACTIVE, "TeleSpeed (inactive)", false, baseName, k, false, "io.github.tehcneko.telespeed", "", "", "", "");
                            }
                        }
                    }
                }
            }
            if (inactiveCandidate != null) {
                return inactiveCandidate;
            }
        } catch (Throwable ignored) {
        }
        return new ScanReport(false, "", false, "", "", false, "", "", "");
    }

    private static ScanReport scanXposedHookCallbacks(Context ctx, Set<String> externalHooksOut) {
        try {
            ClassLoader xposedCl = null;
            try {
                xposedCl = Class.forName("de.robv.android.xposed.XposedBridge").getClassLoader();
            } catch (Throwable ignored) {
                return null;
            }
            Class<?> bridgeCls = Class.forName("de.robv.android.xposed.XposedBridge", false, xposedCl);
            Object rawMap = null;
            for (String fieldName : new String[]{"sHookedMethodCallbacks", "hookedMethodCallbacks"}) {
                try {
                    Field f = bridgeCls.getDeclaredField(fieldName);
                    f.setAccessible(true);
                    rawMap = f.get(null);
                    if (rawMap instanceof Map) {
                        break;
                    }
                } catch (Throwable ignored) {
                }
            }
            if (!(rawMap instanceof Map)) {
                return null;
            }
            @SuppressWarnings("unchecked")
            Map<Object, Object> hooksMap = (Map<Object, Object>) rawMap;
            ScanReport detectedSpeedHook = null;

            for (Map.Entry<Object, Object> entry : hooksMap.entrySet()) {
                Object memberObj = entry.getKey();
                if (!(memberObj instanceof Member)) {
                    continue;
                }
                Class<?> declCls = ((Member) memberObj).getDeclaringClass();
                String declName = declCls != null ? declCls.getName() : "";
                if (!declName.endsWith("FileLoadOperation") && !declName.endsWith("FileUploadOperation")) {
                    continue;
                }
                String memberName = ((Member) memberObj).getName();
                if (!"updateParams".equals(memberName)
                        && !"start".equals(memberName)
                        && !"updateDownloadByteBudget".equals(memberName)
                        && !"calcUploadChunkSize".equals(memberName)
                        && !"startUploadRequest".equals(memberName)) {
                    continue;
                }
                Object setObj = entry.getValue();
                if (setObj == null) {
                    continue;
                }
                Object[] callbacks = null;
                try {
                    Method getSnap = setObj.getClass().getMethod("getSnapshot");
                    Object snapRes = getSnap.invoke(setObj);
                    if (snapRes instanceof Object[]) {
                        callbacks = (Object[]) snapRes;
                    }
                } catch (Throwable ignored) {
                }
                if (callbacks == null) {
                    continue;
                }
                for (Object cb : callbacks) {
                    if (cb == null) {
                        continue;
                    }
                    String cbCls = cb.getClass().getName();
                    if (cbCls.startsWith("org.telegram.wgplus.")
                            || cbCls.startsWith("de.robv.android.xposed.")
                            || cbCls.startsWith("org.lsposed.")) {
                        continue;
                    }
                    externalHooksOut.add(cbCls);
                    String lowCb = cbCls.toLowerCase(Locale.ROOT);
                    if (lowCb.contains("telespeed") || lowCb.contains("tehcneko")) {
                        String xsSpeed = tryReadXSharedSpeedPref(xposedCl, "io.github.tehcneko.telespeed", "conf", "speed");
                        if (isInactiveTeleSpeedMode(xsSpeed)) {
                            continue;
                        }
                        String clamped = clampSpeedToken(xsSpeed);
                        String label = !clamped.isEmpty()
                                ? ("TeleSpeed (" + clamped + ")")
                                : "TeleSpeed (Xposed)";
                        detectedSpeedHook = new ScanReport(
                                true, label, false, "", "", false, "io.github.tehcneko.telespeed", cbCls, ""
                        );
                    } else if (lowCb.contains("televip") && detectedSpeedHook == null) {
                        // TeleVip DownloadSpeed / UploadSpeed toggles are already validated via layer 1/2 prefs;
                        // do NOT flag TeleVip when its speed toggle is false!
                        if (isTeleVipSpeedToggleEnabled(ctx)) {
                            detectedSpeedHook = new ScanReport(
                                    true, "TeleVip (DownloadSpeed)", true, "TeleVip", "DownloadSpeed", false, "com.my.televip", cbCls, ""
                            );
                        }
                    }
                }
            }
            if (WgLspScopeProbe.isClassPresent(WgLspScopeProbe.CLS_LSPOSED_HOOK_BRIDGE, xposedCl)) {
                ScanReport lsposedMatch = scanLsposedHookBridgeDefensive(ctx, xposedCl, externalHooksOut);
                if (lsposedMatch != null && detectedSpeedHook == null) {
                    detectedSpeedHook = lsposedMatch;
                }
            }
            return detectedSpeedHook;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static ScanReport scanLsposedHookBridgeDefensive(
            Context ctx,
            ClassLoader xposedCl,
            Set<String> externalHooksOut
    ) {
        ScanReport detected = null;
        try {
            Field[] mapFields = sCachedHookBridgeMapFields;
            if (mapFields == null) {
                Class<?> hbCls = Class.forName(WgLspScopeProbe.CLS_LSPOSED_HOOK_BRIDGE, false, xposedCl);
                List<Field> resolved = new ArrayList<>();
                for (Field f : hbCls.getDeclaredFields()) {
                    if (java.lang.reflect.Modifier.isStatic(f.getModifiers())
                            && Map.class.isAssignableFrom(f.getType())) {
                        f.setAccessible(true);
                        resolved.add(f);
                    }
                }
                mapFields = resolved.toArray(new Field[0]);
                sCachedHookBridgeMapFields = mapFields;
            }
            if (mapFields == null || mapFields.length == 0) {
                return null;
            }
            for (Field f : mapFields) {
                Object raw = f.get(null);
                if (!(raw instanceof Map)) {
                    continue;
                }
                @SuppressWarnings("unchecked")
                Map<Object, Object> map = (Map<Object, Object>) raw;
                for (Map.Entry<Object, Object> entry : map.entrySet()) {
                    Object key = entry.getKey();
                    if (!(key instanceof Member)) {
                        continue;
                    }
                    Class<?> decl = ((Member) key).getDeclaringClass();
                    String declName = decl != null ? decl.getName() : "";
                    if (!declName.endsWith("FileLoadOperation") && !declName.endsWith("FileUploadOperation")) {
                        continue;
                    }
                    String mName = ((Member) key).getName();
                    if (!"updateParams".equals(mName)
                            && !"start".equals(mName)
                            && !"updateDownloadByteBudget".equals(mName)
                            && !"calcUploadChunkSize".equals(mName)
                            && !"startUploadRequest".equals(mName)) {
                        continue;
                    }
                    Object val = entry.getValue();
                    Object[] callbacks = null;
                    if (val instanceof Object[]) {
                        callbacks = (Object[]) val;
                    } else if (val instanceof java.util.Collection) {
                        callbacks = ((java.util.Collection<?>) val).toArray();
                    }
                    if (callbacks == null) {
                        continue;
                    }
                    for (Object cb : callbacks) {
                        if (cb == null) continue;
                        String cbCls = cb.getClass().getName();
                        if (cbCls.startsWith("org.telegram.wgplus.")
                                || cbCls.startsWith("de.robv.android.xposed.")
                                || cbCls.startsWith("org.lsposed.")) {
                            continue;
                        }
                        externalHooksOut.add(cbCls);
                        String lowCb = cbCls.toLowerCase(Locale.ROOT);
                        if (detected == null && (lowCb.contains("telespeed") || lowCb.contains("tehcneko"))) {
                            String xsSpeed = tryReadXSharedSpeedPref(xposedCl, "io.github.tehcneko.telespeed", "conf", "speed");
                            if (!isInactiveTeleSpeedMode(xsSpeed)) {
                                String clamped = clampSpeedToken(xsSpeed);
                                String label = !clamped.isEmpty()
                                        ? ("TeleSpeed (" + clamped + ")")
                                        : "TeleSpeed (LSPosed)";
                                detected = new ScanReport(true, label, false, "", "", false, "io.github.tehcneko.telespeed", cbCls, "");
                            }
                        } else if (detected == null && lowCb.contains("televip") && isTeleVipSpeedToggleEnabled(ctx)) {
                            detected = new ScanReport(true, "TeleVip (DownloadSpeed)", true, "TeleVip", "DownloadSpeed", false, "com.my.televip", cbCls, "");
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return detected;
    }

    private static boolean isInactiveTeleSpeedMode(String mode) {
        return "default".equalsIgnoreCase(mode) || "none".equalsIgnoreCase(mode)
                || "off".equalsIgnoreCase(mode) || "0".equalsIgnoreCase(mode);
    }

    private static ScanReport scanLspatchAssetsAndMaps(Context ctx) {
        if (ctx == null) {
            return null;
        }
        String pkg = ctx.getPackageName();
        if ("org.telegram.wgplus.module".equals(pkg)) {
            return null;
        }
        LspatchAssetCache cache = sLspatchAssetCache;
        if (cache == null) {
            String foundTok = "";
            String[] rootEntries = null;
            try {
                String[] modEntries = ctx.getAssets().list("lspatch/modules");
                foundTok = WgLspScopeProbe.findMatchingToken(modEntries, "telespeed", "tehcneko", "televip");
                rootEntries = ctx.getAssets().list("lspatch");
                if (foundTok.isEmpty()) {
                    foundTok = WgLspScopeProbe.findMatchingToken(rootEntries, "telespeed", "tehcneko", "televip");
                }
            } catch (Throwable ignored) {
            }
            cache = new LspatchAssetCache(rootEntries, foundTok);
            sLspatchAssetCache = cache;
        }

        String token = cache.token;
        boolean fromAssets = !token.isEmpty();
        if (token.isEmpty()) {
            long now = safeElapsedRealtimeMs();
            if (sLastMapsScanMs <= 0L || (now - sLastMapsScanMs) >= 15_000L) {
                String mappedTok = "";
                try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {
                    String line;
                    int lineCount = 0;
                    while (lineCount < MAX_MAPS_LINES && (line = br.readLine()) != null) {
                        lineCount++;
                        String low = line.toLowerCase(Locale.ROOT);
                        if (low.contains("telespeed") || low.contains("tehcneko")) {
                            mappedTok = "telespeed";
                            break;
                        }
                        if (low.contains("televip")) {
                            mappedTok = "televip";
                            break;
                        }
                    }
                } catch (Throwable ignored) {
                }
                sCachedMapsToken = mappedTok;
                sLastMapsScanMs = now;
            }
            token = sCachedMapsToken;
        }
        if (token.isEmpty()) {
            return null;
        }
        if ("televip".equals(token)) {
            if (isTeleVipSpeedToggleEnabled(ctx)) {
                return new ScanReport(true, "TeleVip (DownloadSpeed)", true, "TeleVip", "DownloadSpeed", false, "com.my.televip", "", "");
            }
            return new ScanReport(false, ConflictState.INSTALLED_INACTIVE, "TeleVip (inactive)", false, "TeleVip", "DownloadSpeed", false, "com.my.televip", "", "", "", "");
        }
        ClassLoader xposedCl = null;
        try {
            xposedCl = Class.forName("de.robv.android.xposed.XposedBridge").getClassLoader();
        } catch (Throwable ignored) {
        }
        String xsSpeed = xposedCl != null
                ? tryReadXSharedSpeedPref(xposedCl, "io.github.tehcneko.telespeed", "conf", "speed")
                : "";
        if (isInactiveTeleSpeedMode(xsSpeed)) {
            return new ScanReport(false, ConflictState.INSTALLED_INACTIVE, "TeleSpeed (inactive)", false, "", "", false, "io.github.tehcneko.telespeed", "", "", "", "");
        }
        String clamped = clampSpeedToken(xsSpeed);
        String label = !clamped.isEmpty()
                ? ("TeleSpeed (" + clamped + ")")
                : (fromAssets ? "TeleSpeed (LSPatch)" : "TeleSpeed");
        return new ScanReport(true, label, false, "", "", false, "io.github.tehcneko.telespeed", "", "");
    }

    private static ScanReport queryOrUseProviderConflict(Context ctx) {
        if (ctx == null || "org.telegram.wgplus.module".equals(ctx.getPackageName())) {
            return null;
        }
        long now = safeElapsedRealtimeMs();
        if (!WgLspScopeProbe.isMainThread() && (sLastProviderQueryMs <= 0L || (now - sLastProviderQueryMs) >= 4_000L)) {
            sLastProviderQueryMs = now;
            Bundle res = WgSyncAndCreds.queryHookStatusFromProvider(ctx);
            if (res != null && res.containsKey(KeepaliveStatusProvider.RESULT_EXT_SPEED_CONFLICT)) {
                updateProviderConflict(
                        res.getBoolean(KeepaliveStatusProvider.RESULT_EXT_SPEED_CONFLICT, false),
                        res.getString(KeepaliveStatusProvider.RESULT_EXT_SPEED_SOURCE, ""),
                        res.getString(KeepaliveStatusProvider.RESULT_EXT_SPEED_PKG, "")
                );
            }
        }
        if (sProviderConflict && !sProviderSource.isEmpty()) {
            return new ScanReport(true, sProviderSource, false, "", "", false, sProviderPkg, "", "");
        }
        return null;
    }

    private static boolean isTeleVipSpeedToggleEnabled(Context ctx) {
        if (ctx == null) {
            return false;
        }
        for (String pref : new String[]{"TeleVip", "televip", "TeleVipSettings"}) {
            try {
                SharedPreferences sp = ctx.getSharedPreferences(pref, Context.MODE_PRIVATE);
                if (sp == null) continue;
                for (String key : new String[]{"DownloadSpeed", "UploadSpeed", "speed_boost", "download_speed_boost", "downloadSpeedBoost"}) {
                    Object v = sp.getAll().get(key);
                    if ((v instanceof Boolean && (Boolean) v) || (v instanceof Number && ((Number) v).intValue() > 0)) {
                        return true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private static String tryReadXSharedSpeedPref(ClassLoader xposedCl, String pkg, String prefName, String key) {
        try {
            Class<?> xspCls = Class.forName("de.robv.android.xposed.XSharedPreferences", false, xposedCl);
            Object xsp = xspCls.getConstructor(String.class, String.class).newInstance(pkg, prefName);
            try {
                xspCls.getMethod("reload").invoke(xsp);
            } catch (Throwable ignored) {
            }
            Object v = xspCls.getMethod("getString", String.class, String.class).invoke(xsp, key, "");
            return v instanceof String ? ((String) v).trim() : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean isAllowedDisableTarget(String prefsName, String prefKey) {
        if (prefsName == null || prefKey == null) {
            return false;
        }
        String lowPrefs = prefsName.toLowerCase(Locale.ROOT);
        if (prefsName.indexOf('\0') >= 0 || prefKey.indexOf('\0') >= 0
                || prefsName.contains("/") || prefsName.contains("\\") || prefsName.contains("..")
                || lowPrefs.startsWith("wg_plus") || lowPrefs.startsWith("wgplus") || lowPrefs.startsWith("com.google.")) {
            return false;
        }
        for (String[] spec : INT_SPEED_KEYS) {
            if (spec[0].equals(prefsName) && spec[1].equals(prefKey)) {
                return true;
            }
        }
        for (String[] spec : BOOL_SPEED_KEYS) {
            if (spec[0].equals(prefsName) && spec[1].equals(prefKey)) {
                return true;
            }
        }
        String lowKey = prefKey.toLowerCase(Locale.ROOT);
        if (DYNAMIC_BOOL_KEYS.contains(lowKey)) {
            return true;
        }
        return "speed".equals(lowKey) && lowPrefs.contains("telespeed");
    }

    static boolean disableConflictOptionInApp(Context ctx, ScanReport rep) {
        if (ctx == null || rep == null || !rep.canDisableInApp
                || rep.targetPrefsName.isEmpty() || rep.targetPrefKey.isEmpty()) {
            return false;
        }
        if (WgLspScopeProbe.isMainThread()) {
            return false;
        }
        if (!isAllowedDisableTarget(rep.targetPrefsName, rep.targetPrefKey)) {
            WgDiagnosticsLog.record("SPEED", "CONFLICT_DISABLE_DENIED", rep.targetPrefsName + "/" + rep.targetPrefKey);
            return false;
        }
        try {
            SharedPreferences sp = ctx.getSharedPreferences(rep.targetPrefsName, Context.MODE_PRIVATE);
            if (sp == null) {
                return false;
            }
            SharedPreferences.Editor ed = sp.edit();
            if ("speed".equalsIgnoreCase(rep.targetPrefKey)) {
                ed.putString(rep.targetPrefKey, "none");
            } else if (rep.targetKeyIsInt) {
                ed.putInt(rep.targetPrefKey, 0);
            } else {
                ed.putBoolean(rep.targetPrefKey, false);
            }
            boolean ok = ed.commit();
            sCachedDirScan = null;
            WgDiagnosticsLog.record("SPEED", "CONFLICT_DISABLED_IN_APP",
                    rep.targetPrefsName + "/" + rep.targetPrefKey + " ok=" + ok);
            return ok;
        } catch (Throwable t) {
            WgDiagnosticsLog.record("SPEED", "CONFLICT_DISABLE_ERR", t.getClass().getSimpleName());
            return false;
        }
    }

    private static boolean isSafeExternalPackageName(String pkg) {
        return pkg != null && SAFE_PKG_PATTERN.matcher(pkg).matches();
    }

    static void openExternalModuleOrAppSettings(Context ctx, ScanReport rep) {
        if (ctx == null) {
            return;
        }
        String validatedTarget = (rep != null && isSafeExternalPackageName(rep.targetModulePackage))
                ? rep.targetModulePackage
                : "";
        List<String> pkgs = new ArrayList<>();
        if (!validatedTarget.isEmpty()) {
            pkgs.add(validatedTarget);
        }
        pkgs.add("io.github.tehcneko.telespeed");
        pkgs.add("org.lsposed.manager");
        for (String pkg : pkgs) {
            try {
                PackageManager pm = ctx.getPackageManager();
                Intent launch = pm != null ? pm.getLaunchIntentForPackage(pkg) : null;
                if (launch != null) {
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    ctx.startActivity(launch);
                    return;
                }
                if (pm != null) {
                    Intent modSettings = new Intent(Intent.ACTION_MAIN);
                    modSettings.addCategory("de.robv.android.xposed.category.MODULE_SETTINGS");
                    modSettings.setPackage(pkg);
                    if (modSettings.resolveActivity(pm) != null) {
                        modSettings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        ctx.startActivity(modSettings);
                        return;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            Intent details = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + (!validatedTarget.isEmpty()
                            ? validatedTarget
                            : ctx.getPackageName())));
            details.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(details);
        } catch (Throwable ignored) {
        }
    }
}
