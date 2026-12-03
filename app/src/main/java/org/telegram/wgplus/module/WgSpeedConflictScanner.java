package org.telegram.wgplus.module;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.Looper;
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

    static final class ScanReport {
        final boolean conflict;
        final String sourceLabel;
        final boolean canDisableInApp;
        final String targetPrefsName;
        final String targetPrefKey;
        final boolean targetKeyIsInt;
        final String targetModulePackage;
        final String hookedExternalClasses;
        final String diagnosticSummary;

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
            this.conflict = conflict;
            this.sourceLabel = sourceLabel != null ? sourceLabel : "";
            this.canDisableInApp = canDisableInApp;
            this.targetPrefsName = targetPrefsName != null ? targetPrefsName : "";
            this.targetPrefKey = targetPrefKey != null ? targetPrefKey : "";
            this.targetKeyIsInt = targetKeyIsInt;
            this.targetModulePackage = targetModulePackage != null ? targetModulePackage : "";
            this.hookedExternalClasses = hookedExternalClasses != null ? hookedExternalClasses : "";
            this.diagnosticSummary = diagnosticSummary != null ? diagnosticSummary : "";
        }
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

    private static volatile ClassLoader sHostClassLoader = null;
    private static volatile ScanReport sLastScanReport = new ScanReport(false, "", false, "", "", false, "", "", "not_scanned");
    private static volatile long sLastDirScanMs = 0L;
    private static volatile ScanReport sCachedDirScan = null;
    private static volatile boolean sProviderConflict = false;
    private static volatile String sProviderSource = "";
    private static volatile String sProviderPkg = "";
    private static volatile long sLastProviderQueryMs = 0L;
    private static volatile boolean sLspatchAssetsScanned = false;
    private static volatile boolean sLspatchAssetsHasTeleSpeed = false;
    private static volatile long sLastMapsScanMs = 0L;
    private static volatile boolean sCachedMapsHasTeleSpeed = false;
    private static final AtomicBoolean sLoggedConflictDetection = new AtomicBoolean(false);

    private WgSpeedConflictScanner() {
    }

    static void updateProviderConflict(boolean conflict, String source, String pkg) {
        sProviderConflict = conflict;
        sProviderSource = conflict && source != null ? source.trim() : "";
        sProviderPkg = conflict && pkg != null ? pkg.trim() : "";
        sLastProviderQueryMs = System.currentTimeMillis();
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
            ScanReport empty = new ScanReport(false, "", false, "", "", false, "", "", "ctx=null");
            sLastScanReport = empty;
            return empty;
        }

        // Layer 1 & 2: Explicit host fork keys + TeleVip.xml feature toggles (never flags DownloadSpeed=false)
        ScanReport prefMatch = scanKnownSpeedPreferences(ctx);

        // Layer 3: Xposed hook-callback table inspection on FileLoadOperation & FileUploadOperation
        Set<String> externalHooks = new LinkedHashSet<>();
        ScanReport hookMatch = scanXposedHookCallbacks(ctx, externalHooks);
        String hookCsv = externalHooks.isEmpty() ? "none" : String.join(", ", externalHooks);

        // Layer 3A: Non-Root LSPatch assets/lspatch/modules + /proc/self/maps inspection
        ScanReport lspatchMatch = scanLspatchAssetsAndMaps(ctx);

        // Layer 3B: Root LSPosed modules_config.db + conf.xml check synced via KeepaliveStatusProvider
        ScanReport providerMatch = queryOrUseProviderConflict(ctx);

        ScanReport winner = null;
        if (prefMatch != null && prefMatch.conflict) {
            winner = new ScanReport(
                    true,
                    prefMatch.sourceLabel,
                    prefMatch.canDisableInApp,
                    prefMatch.targetPrefsName,
                    prefMatch.targetPrefKey,
                    prefMatch.targetKeyIsInt,
                    prefMatch.targetModulePackage,
                    hookCsv,
                    "layer=prefs; key=" + prefMatch.targetPrefsName + "/" + prefMatch.targetPrefKey + "; hooks=" + hookCsv
            );
        } else if (hookMatch != null && hookMatch.conflict) {
            winner = new ScanReport(
                    true,
                    hookMatch.sourceLabel,
                    hookMatch.canDisableInApp,
                    hookMatch.targetPrefsName,
                    hookMatch.targetPrefKey,
                    hookMatch.targetKeyIsInt,
                    hookMatch.targetModulePackage,
                    hookCsv,
                    "layer=xposed_hooks; hooks=" + hookCsv
            );
        } else if (lspatchMatch != null && lspatchMatch.conflict) {
            winner = new ScanReport(
                    true,
                    lspatchMatch.sourceLabel,
                    false,
                    "",
                    "",
                    false,
                    lspatchMatch.targetModulePackage,
                    hookCsv,
                    "layer=lspatch_assets_maps; hooks=" + hookCsv
            );
        } else if (providerMatch != null && providerMatch.conflict) {
            winner = new ScanReport(
                    true,
                    providerMatch.sourceLabel,
                    false,
                    "",
                    "",
                    false,
                    providerMatch.targetModulePackage,
                    hookCsv,
                    "layer=lsposed_provider; module=" + providerMatch.targetModulePackage + "; hooks=" + hookCsv
            );
        } else {
            winner = new ScanReport(false, "", false, "", "", false, "", hookCsv, "clean; hooks=" + hookCsv);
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
                }
            } catch (Throwable ignored) {
            }
        }

        long now = System.currentTimeMillis();
        ScanReport cached = sCachedDirScan;
        if (cached != null && (now - sLastDirScanMs) < 5_000L) {
            return cached.conflict ? cached : null;
        }
        ScanReport dynamic = scanSharedPrefsDirectory(ctx);
        sCachedDirScan = dynamic;
        sLastDirScanMs = now;
        return dynamic != null && dynamic.conflict ? dynamic : null;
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
                            if (!sv.isEmpty() && !"default".equals(sv) && !"none".equals(sv) && !"off".equals(sv) && !"0".equals(sv)) {
                                return new ScanReport(true, "TeleSpeed (" + v + ")", true, baseName, k, false, "io.github.tehcneko.telespeed", "", "");
                            }
                        }
                    }
                }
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
                    if (cbCls.startsWith("org.telegram.wgplus.") || cbCls.startsWith("de.robv.android.xposed.")) {
                        continue;
                    }
                    externalHooksOut.add(cbCls);
                    String lowCb = cbCls.toLowerCase(Locale.ROOT);
                    if (lowCb.contains("telespeed") || lowCb.contains("tehcneko")) {
                        String xsSpeed = tryReadXSharedSpeedPref(xposedCl, "io.github.tehcneko.telespeed", "conf", "speed");
                        if ("default".equalsIgnoreCase(xsSpeed) || "none".equalsIgnoreCase(xsSpeed)
                                || "off".equalsIgnoreCase(xsSpeed) || "0".equalsIgnoreCase(xsSpeed)) {
                            continue;
                        }
                        String label = xsSpeed != null && !xsSpeed.isEmpty()
                                ? ("TeleSpeed (" + xsSpeed + ")")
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
            return detectedSpeedHook;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static ScanReport scanLspatchAssetsAndMaps(Context ctx) {
        if (ctx == null) {
            return null;
        }
        String pkg = ctx.getPackageName();
        if ("org.telegram.wgplus.module".equals(pkg)) {
            return null;
        }
        if (!sLspatchAssetsScanned) {
            boolean found = false;
            try {
                for (String dir : new String[]{"lspatch/modules", "lspatch"}) {
                    String[] list = ctx.getAssets().list(dir);
                    if (list == null) {
                        continue;
                    }
                    for (String name : list) {
                        if (name == null) continue;
                        String low = name.toLowerCase(Locale.ROOT);
                        if (low.contains("telespeed") || low.contains("tehcneko")) {
                            found = true;
                            break;
                        }
                    }
                    if (found) break;
                }
            } catch (Throwable ignored) {
            }
            sLspatchAssetsHasTeleSpeed = found;
            sLspatchAssetsScanned = true;
        }

        boolean hasTeleSpeed = sLspatchAssetsHasTeleSpeed;
        if (!hasTeleSpeed) {
            long now = System.currentTimeMillis();
            if ((now - sLastMapsScanMs) >= 15_000L) {
                boolean mapped = false;
                try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        String low = line.toLowerCase(Locale.ROOT);
                        if (low.contains("telespeed") || low.contains("tehcneko")) {
                            mapped = true;
                            break;
                        }
                    }
                } catch (Throwable ignored) {
                }
                sCachedMapsHasTeleSpeed = mapped;
                sLastMapsScanMs = now;
            }
            hasTeleSpeed = sCachedMapsHasTeleSpeed;
        }
        if (!hasTeleSpeed) {
            return null;
        }
        ClassLoader xposedCl = null;
        try {
            xposedCl = Class.forName("de.robv.android.xposed.XposedBridge").getClassLoader();
        } catch (Throwable ignored) {
        }
        String xsSpeed = xposedCl != null
                ? tryReadXSharedSpeedPref(xposedCl, "io.github.tehcneko.telespeed", "conf", "speed")
                : "";
        if ("default".equalsIgnoreCase(xsSpeed) || "none".equalsIgnoreCase(xsSpeed)
                || "off".equalsIgnoreCase(xsSpeed) || "0".equalsIgnoreCase(xsSpeed)) {
            return null;
        }
        String label = (xsSpeed != null && !xsSpeed.isEmpty())
                ? ("TeleSpeed (" + xsSpeed + ")")
                : (sLspatchAssetsHasTeleSpeed ? "TeleSpeed (LSPatch)" : "TeleSpeed");
        return new ScanReport(true, label, false, "", "", false, "io.github.tehcneko.telespeed", "", "");
    }

    private static ScanReport queryOrUseProviderConflict(Context ctx) {
        if (ctx == null || "org.telegram.wgplus.module".equals(ctx.getPackageName())) {
            return null;
        }
        long now = System.currentTimeMillis();
        if (Looper.myLooper() != Looper.getMainLooper() && (now - sLastProviderQueryMs) >= 4_000L) {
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

    static boolean disableConflictOptionInApp(Context ctx, ScanReport rep) {
        if (ctx == null || rep == null || !rep.canDisableInApp
                || rep.targetPrefsName.isEmpty() || rep.targetPrefKey.isEmpty()) {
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

    static void openExternalModuleOrAppSettings(Context ctx, ScanReport rep) {
        if (ctx == null) {
            return;
        }
        List<String> pkgs = new ArrayList<>();
        if (rep != null && !rep.targetModulePackage.isEmpty()) {
            pkgs.add(rep.targetModulePackage);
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
                    Uri.parse("package:" + (rep != null && !rep.targetModulePackage.isEmpty()
                            ? rep.targetModulePackage
                            : ctx.getPackageName())));
            details.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(details);
        } catch (Throwable ignored) {
        }
    }
}
