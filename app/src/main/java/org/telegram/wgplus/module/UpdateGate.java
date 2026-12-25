package org.telegram.wgplus.module;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.ref.WeakReference;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fetches latest GitHub release metadata and enforces signed Ed25519 update manifests (B1).
 * Mandatory blocks and in-app updates require a verified Ed25519 manifest signature;
 * legacy unsigned release JSON is used strictly for optional "What's new" / update notices.
 * Fails open on offline/network/5xx; fails closed on bad signature, partial manifest pair,
 * tampering, downgrade, or untrusted URL.
 */
final class UpdateGate {
    private static final String API = "https://api.github.com/repos/AliHaider704/wgplus/releases/latest";
    private static final String ALLOWED_RELEASE_PREFIX = WgUpdateManifestVerifier.ALLOWED_RELEASE_PREFIX;
    private static final String MANIFEST_ASSET_NAME = "update-manifest.json";
    private static final String MANIFEST_SIG_ASSET_NAME = "update-manifest.json.sig";
    private static final String PREFS = "wgplus_update";
    private static final String KEY_SEEN = "last_seen_version";
    private static final String MODULE_PKG = "org.telegram.wgplus.module";
    private static final Pattern APK = Pattern.compile("WireGuardPlus-(\\d+(?:\\.\\d+)*)\\.apk");
    private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());
    private static final java.util.concurrent.ExecutorService UPDATE_DL_EXEC =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "wg-update-dl");
                t.setDaemon(true);
                return t;
            });

    private static volatile Release sCachedRelease;
    private static volatile WeakReference<Dialog> sActiveDialogRef = new WeakReference<>(null);
    private static volatile WeakReference<Activity> sActiveOwnerRef = new WeakReference<>(null);
    private static volatile boolean sActiveDialogMandatory;

    private static final class TransientFetchException extends IOException {
        TransientFetchException(String msg) { super(msg); }
    }

    private UpdateGate() {}

    static boolean isUpdateBlocked() {
        return WgUpdateEnforcer.isHardTunnelBlocked();
    }

    static boolean isTrustedReleaseUrl(String rawUrl) {
        return WgUpdateManifestVerifier.isAllowedReleaseUrl(rawUrl);
    }

    static boolean newer(String a, String b) {
        return WgUpdateManifestVerifier.isNewer(a, b);
    }

    static void dismissActiveIfShowing() {
        Dialog d = sActiveDialogRef.get();
        sActiveDialogRef = new WeakReference<>(null);
        sActiveOwnerRef = new WeakReference<>(null);
        sActiveDialogMandatory = false;
        if (d != null && d.isShowing()) {
            try { d.dismiss(); } catch (Throwable ignored) {}
        }
    }

    static String resolveModuleVersion(Context ctx) {
        try {
            if (ctx != null) return ctx.getPackageManager().getPackageInfo(MODULE_PKG, 0).versionName;
        } catch (Throwable ignored) {}
        return WgStrings.VERSION_LABEL;
    }

    private static Activity unwrapActivity(Context ctx) {
        Context cur = ctx;
        for (int i = 0; i < 8 && cur != null; i++) {
            if (cur instanceof Activity) return (Activity) cur;
            if (cur instanceof ContextWrapper) cur = ((ContextWrapper) cur).getBaseContext();
            else break;
        }
        return null;
    }

    private static final class Release {
        String version, apkUrl, pageUrl;
        boolean manifestVerified, mandatory;
        WgUpdateManifestVerifier.Manifest verifiedManifest;
        List<String> en = new ArrayList<>();
        List<String> ar = new ArrayList<>();
    }

    static void check(final Activity act) {
        if (isActivityGone(act)) return;
        if (WgUpdateEnforcer.isCacheFresh() && sCachedRelease != null) {
            presentForCompanionAsync(act, sCachedRelease);
            return;
        }
        if (!WgUpdateEnforcer.tryBeginCheck()) return;
        final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            try {
                final String cur = resolveModuleVersion(appCtx);
                WgUpdateEnforcer.loadPersistedMinFloor(appCtx, cur);
                WgUpdateEnforcer.detectLspatchMode(appCtx, act.getClassLoader());
                final Release r = fetchAndEvaluate(appCtx, cur);
                if (r == null) {
                    if (WgUpdateEnforcer.isHardTunnelBlocked()) {
                        presentOfflineMandatoryFallback(act, appCtx);
                    }
                    return;
                }
                sCachedRelease = r;
                presentForCompanionAsync(act, r);
            } catch (SecurityException sec) {
                WgDiagnosticsLog.record("UPDATE", "MANIFEST_REJECTED", String.valueOf(sec.getMessage()));
                if (WgUpdateEnforcer.isHardTunnelBlocked()) {
                    presentOfflineMandatoryFallback(act, appCtx);
                }
            } catch (TransientFetchException tfe) {
                WgDiagnosticsLog.record("UPDATE", "MANIFEST_FETCH_ERR", String.valueOf(tfe.getMessage()));
                if (WgUpdateEnforcer.isHardTunnelBlocked()) {
                    presentOfflineMandatoryFallback(act, appCtx);
                }
            } catch (Throwable ignored) {
                if (WgUpdateEnforcer.isHardTunnelBlocked()) {
                    presentOfflineMandatoryFallback(act, appCtx);
                }
            } finally {
                WgUpdateEnforcer.endCheck();
            }
        });
    }

    private static Release buildOfflineFallbackRelease() {
        Release fb = new Release();
        fb.version = WgUpdateEnforcer.getHighestMinSupportedFloor();
        fb.pageUrl = ALLOWED_RELEASE_PREFIX + "latest";
        fb.apkUrl = fb.pageUrl;
        fb.manifestVerified = true;
        fb.mandatory = true;
        return fb;
    }

    private static void presentOfflineMandatoryFallback(final Activity act, final Context appCtx) {
        try { WireGuardManager.stopAndUnbind(appCtx, null, act.getClassLoader()); } catch (Throwable ignored) {}
        final Release fb = buildOfflineFallbackRelease();
        MAIN_HANDLER.post(() -> {
            if (!isActivityGone(act)) showDialog(act, fb, true, false, null, null, null);
        });
    }

    private static void presentForCompanionAsync(final Activity act, final Release r) {
        final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            final String cur = resolveModuleVersion(appCtx);
            final SharedPreferences sp = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            final boolean isMandatory = r.mandatory && r.manifestVerified;
            if (isMandatory) {
                try {
                    WireGuardManager.stopAndUnbind(appCtx, null, act.getClassLoader());
                } catch (Throwable ignored) {}
                MAIN_HANDLER.post(() -> {
                    if (!isActivityGone(act)) showDialog(act, r, true, false, null, null, null);
                });
                return;
            }
            if (!r.manifestVerified && WgUpdateEnforcer.isHardTunnelBlocked()) {
                presentOfflineMandatoryFallback(act, appCtx);
                return;
            }
            if (newer(r.version, cur)) {
                MAIN_HANDLER.post(() -> {
                    if (!isActivityGone(act)) showDialog(act, r, false, true, null, null, null);
                });
                return;
            }
            if (r.version != null && r.version.equals(cur) && !cur.equals(sp.getString(KEY_SEEN, null))) {
                MAIN_HANDLER.post(() -> {
                    if (!isActivityGone(act)) {
                        showDialog(act, r, false, false, null, null,
                                () -> sp.edit().putString(KEY_SEEN, cur).apply());
                    }
                });
            }
        });
    }

    static void checkInModule(final Context ctx, final Dialog hostDialog) {
        final Activity act = unwrapActivity(ctx);
        if (isActivityGone(act)) return;
        final ClassLoader hostCl = act.getClassLoader();
        final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
        if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
            final Release target = (sCachedRelease != null && sCachedRelease.manifestVerified && sCachedRelease.mandatory)
                    ? sCachedRelease
                    : buildOfflineFallbackRelease();
            stopRunningTunnelForMandatoryAsync(appCtx, null, hostCl);
            postShowModuleMandatory(act, hostDialog, target, null, hostCl);
            return;
        }
        if (WgUpdateEnforcer.isCacheFresh() || !WgUpdateEnforcer.tryBeginCheck()) return;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            try {
                final String cur = resolveModuleVersion(appCtx);
                WgUpdateEnforcer.loadPersistedMinFloor(appCtx, cur);
                WgUpdateEnforcer.detectLspatchMode(appCtx, hostCl);
                final Release r = fetchAndEvaluate(appCtx, cur);
                if (r == null) {
                    if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                        try { WireGuardManager.stopAndUnbind(appCtx, null, hostCl); } catch (Throwable ignored) {}
                        postShowModuleMandatory(act, hostDialog, buildOfflineFallbackRelease(), null, hostCl);
                    }
                    return;
                }
                sCachedRelease = r;
                if (r.mandatory && r.manifestVerified && WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, null, hostCl); } catch (Throwable ignored) {}
                    postShowModuleMandatory(act, hostDialog, r, null, hostCl);
                } else if (!r.manifestVerified && WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, null, hostCl); } catch (Throwable ignored) {}
                    postShowModuleMandatory(act, hostDialog, buildOfflineFallbackRelease(), null, hostCl);
                }
            } catch (SecurityException sec) {
                WgDiagnosticsLog.record("UPDATE", "MANIFEST_REJECTED", String.valueOf(sec.getMessage()));
                if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, null, hostCl); } catch (Throwable ignoredStop) {}
                    postShowModuleMandatory(act, hostDialog, buildOfflineFallbackRelease(), null, hostCl);
                }
            } catch (TransientFetchException tfe) {
                WgDiagnosticsLog.record("UPDATE", "MANIFEST_FETCH_ERR", String.valueOf(tfe.getMessage()));
                if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, null, hostCl); } catch (Throwable ignored) {}
                    postShowModuleMandatory(act, hostDialog, buildOfflineFallbackRelease(), null, hostCl);
                }
            } catch (Throwable ignored) {
                if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, null, hostCl); } catch (Throwable ignoredStop) {}
                    postShowModuleMandatory(act, hostDialog, buildOfflineFallbackRelease(), null, hostCl);
                }
            } finally {
                WgUpdateEnforcer.endCheck();
            }
        });
    }

    static void checkInModuleOnResume(final Activity act, final String moduleApkPath, final ClassLoader cl) {
        if (isActivityGone(act)) return;
        final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
        if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
            final Release target = (sCachedRelease != null && sCachedRelease.manifestVerified && sCachedRelease.mandatory)
                    ? sCachedRelease
                    : buildOfflineFallbackRelease();
            stopRunningTunnelForMandatoryAsync(appCtx, moduleApkPath, cl);
            postShowModuleMandatory(act, null, target, moduleApkPath, cl);
            return;
        }
        if (WgUpdateEnforcer.isCacheFresh() || !WgUpdateEnforcer.tryBeginCheck()) return;
        WireGuardManager.getGuardianExecutor().execute(() -> {
            try {
                final String cur = resolveModuleVersion(appCtx);
                WgUpdateEnforcer.loadPersistedMinFloor(appCtx, cur);
                WgUpdateEnforcer.detectLspatchMode(appCtx, cl);
                final Release r = fetchAndEvaluate(appCtx, cur);
                if (r == null) {
                    if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                        try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignored) {}
                        postShowModuleMandatory(act, null, buildOfflineFallbackRelease(), moduleApkPath, cl);
                    }
                    return;
                }
                sCachedRelease = r;
                if (r.mandatory && r.manifestVerified && WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignored) {}
                    postShowModuleMandatory(act, null, r, moduleApkPath, cl);
                } else if (!r.manifestVerified && WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignored) {}
                    postShowModuleMandatory(act, null, buildOfflineFallbackRelease(), moduleApkPath, cl);
                }
            } catch (SecurityException sec) {
                WgDiagnosticsLog.record("UPDATE", "MANIFEST_REJECTED", String.valueOf(sec.getMessage()));
                if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignoredStop) {}
                    postShowModuleMandatory(act, null, buildOfflineFallbackRelease(), moduleApkPath, cl);
                }
            } catch (TransientFetchException tfe) {
                WgDiagnosticsLog.record("UPDATE", "MANIFEST_FETCH_ERR", String.valueOf(tfe.getMessage()));
                if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignored) {}
                    postShowModuleMandatory(act, null, buildOfflineFallbackRelease(), moduleApkPath, cl);
                }
            } catch (Throwable ignored) {
                if (WgUpdateEnforcer.shouldShowMandatoryModal()) {
                    try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignoredStop) {}
                    postShowModuleMandatory(act, null, buildOfflineFallbackRelease(), moduleApkPath, cl);
                }
            } finally {
                WgUpdateEnforcer.endCheck();
            }
        });
    }

    private static void stopRunningTunnelForMandatoryAsync(
            final Context appCtx, final String moduleApkPath, final ClassLoader cl
    ) {
        WireGuardManager.getGuardianExecutor().execute(() -> {
            try { WireGuardManager.stopAndUnbind(appCtx, moduleApkPath, cl); } catch (Throwable ignored) {}
        });
    }

    private static void postShowModuleMandatory(
            final Activity act, final Dialog hostDialog, final Release r,
            final String moduleApkPath, final ClassLoader cl
    ) {
        MAIN_HANDLER.post(() -> {
            if (isActivityGone(act)) return;
            if (hostDialog != null && !hostDialog.isShowing()) return;
            if (hostDialog != null && hostDialog.isShowing()) {
                try { hostDialog.dismiss(); } catch (Throwable ignored) {}
            }
            showDialog(act, r, true, false, moduleApkPath, cl, null);
        });
    }

    /** Rejects partial manifest pairs (one asset present, the other missing). */
    static boolean hasCompleteManifestPairOrFail(String manifestUrl, String manifestSigUrl) {
        boolean hasM = manifestUrl != null && !manifestUrl.trim().isEmpty();
        boolean hasS = manifestSigUrl != null && !manifestSigUrl.trim().isEmpty();
        if (hasM != hasS) {
            throw new SecurityException("partial manifest pair rejected");
        }
        return hasM;
    }

    private static Release fetchAndEvaluate(Context persistCtx, String runningVersion) throws Exception {
        byte[] apiBody = fetchBytes(API, "application/vnd.github+json", 256 * 1024, true);
        if (apiBody == null) return null;
        JSONObject j = new JSONObject(new String(apiBody, StandardCharsets.UTF_8));
        JSONArray assets = j.optJSONArray("assets");
        String manifestUrl = "";
        String manifestSigUrl = "";
        for (int i = 0; assets != null && i < assets.length(); i++) {
            JSONObject a = assets.getJSONObject(i);
            String name = a.optString("name", "").trim();
            String url = a.optString("browser_download_url", "").trim();
            if (MANIFEST_ASSET_NAME.equals(name)) {
                if (!isTrustedReleaseUrl(url)) throw new SecurityException("untrusted manifest URL");
                manifestUrl = url;
            } else if (MANIFEST_SIG_ASSET_NAME.equals(name)) {
                if (!isTrustedReleaseUrl(url)) throw new SecurityException("untrusted manifest sig URL");
                manifestSigUrl = url;
            }
        }
        if (hasCompleteManifestPairOrFail(manifestUrl, manifestSigUrl)) {
            byte[] rawManifest = fetchBytes(manifestUrl, "application/json",
                    (int) WgUpdateManifestVerifier.MAX_MANIFEST_BYTES, false);
            byte[] rawSig = fetchBytes(manifestSigUrl, "text/plain",
                    (int) WgUpdateManifestVerifier.MAX_SIG_BYTES, false);
            if (rawManifest == null || rawSig == null) {
                throw new TransientFetchException("failed fetching signed manifest pair");
            }
            String sigText = new String(rawSig, StandardCharsets.UTF_8);
            WgUpdateManifestVerifier.Manifest manifest =
                    WgUpdateManifestVerifier.parseAndVerifyManifest(rawManifest, sigText);
            boolean belowMin = WgUpdateEnforcer.applyVerifiedManifest(manifest, runningVersion, persistCtx);

            Release r = new Release();
            r.version = manifest.latestVersion;
            r.pageUrl = manifest.releaseUrl;
            WgUpdateManifestVerifier.ManifestAsset chosen = manifest.selectAndroidAsset(Build.SUPPORTED_ABIS);
            r.apkUrl = chosen != null ? chosen.browserDownloadUrl : manifest.releaseUrl;
            r.manifestVerified = true;
            r.mandatory = belowMin;
            r.verifiedManifest = manifest;
            r.en = new ArrayList<>(manifest.notesEn);
            r.ar = new ArrayList<>(manifest.notesAr);
            return r;
        }
        Release legacy = parseLegacyUnsignedRelease(j);
        if (legacy != null) WgUpdateEnforcer.markCheckCompletedNow();
        return legacy;
    }

    private static Release parseLegacyUnsignedRelease(JSONObject j) throws Exception {
        Release r = new Release();
        String rawPageUrl = j.optString("html_url", "").trim();
        r.pageUrl = isTrustedReleaseUrl(rawPageUrl) ? rawPageUrl : ALLOWED_RELEASE_PREFIX + "latest";
        r.apkUrl = r.pageUrl;
        r.manifestVerified = false;
        r.mandatory = false;
        String tagVer = j.optString("tag_name", "").trim();
        if (tagVer.startsWith("v") || tagVer.startsWith("V")) tagVer = tagVer.substring(1).trim();
        JSONArray assets = j.optJSONArray("assets");
        for (int i = 0; assets != null && i < assets.length(); i++) {
            Matcher m = APK.matcher(assets.getJSONObject(i).optString("name", ""));
            if (m.matches()) { r.version = m.group(1); break; }
        }
        if (r.version == null && !tagVer.isEmpty()) r.version = tagVer;
        if (r.version == null || !isTrustedReleaseUrl(r.pageUrl)) return null;
        boolean inAr = false;
        for (String line : j.optString("body", "").split("\n")) {
            String s = line.trim();
            if (s.contains("[AR]")) { inAr = true; continue; }
            if (s.startsWith("- ") || s.startsWith("* ")) {
                (inAr ? r.ar : r.en).add(s.substring(2).replace("**", "").trim());
            }
        }
        if (r.ar.isEmpty()) r.ar = new ArrayList<>(r.en);
        return r;
    }

    private static byte[] fetchBytes(String startUrl, String accept, int maxBytes, boolean isApi) throws Exception {
        String curUrl = startUrl;
        HttpURLConnection conn = null;
        try {
            for (int hop = 0; hop <= WgInAppUpdater.MAX_REDIRECT_HOPS; hop++) {
                if (hop > 0) {
                    if (!WgUpdateManifestVerifier.isAllowedRedirectUrl(curUrl)) {
                        throw new SecurityException("untrusted redirect target");
                    }
                } else if (!isApi && !isTrustedReleaseUrl(curUrl)) {
                    throw new SecurityException("untrusted manifest URL");
                }
                conn = (HttpURLConnection) new URL(curUrl).openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestProperty("Accept", accept);
                conn.setRequestProperty("User-Agent", "WireGuardPlus-Android");
                int code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String loc = conn.getHeaderField("Location");
                    conn.disconnect();
                    conn = null;
                    if (loc == null || loc.trim().isEmpty()) return null;
                    curUrl = URI.create(curUrl).resolve(loc.trim()).toString();
                    if (!WgUpdateManifestVerifier.isAllowedRedirectUrl(curUrl)) {
                        throw new SecurityException("redirect host not allowlisted");
                    }
                    continue;
                }
                if (code != 200) return null;
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                try (InputStream in = conn.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n, total = 0;
                    while ((n = in.read(buf)) > 0) {
                        total += n;
                        if (total > maxBytes) throw new SecurityException("response exceeded byte cap");
                        out.write(buf, 0, n);
                    }
                }
                return out.toByteArray();
            }
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static void showDialog(
            final Activity act, final Release r, final boolean mandatory, final boolean optionalUpdate,
            final String moduleApkPath, final ClassLoader hostCl, final Runnable onDone
    ) {
        final boolean ar = WireGuardManager.isArabic(act);
        final WgTheme th = WgTheme.of(WireGuardManager.isDarkTheme(act));
        final List<String> notes = ar ? r.ar : r.en;
        if (!mandatory && !optionalUpdate && notes.isEmpty()) {
            if (onDone != null) onDone.run();
            return;
        }
        Dialog prev = sActiveDialogRef.get();
        Activity prevOwner = sActiveOwnerRef.get();
        if (prev != null && prev.isShowing() && !isActivityGone(prevOwner)) {
            if (mandatory && (!sActiveDialogMandatory || prevOwner != act)) {
                try { prev.dismiss(); } catch (Throwable ignored) {}
                sActiveDialogRef = new WeakReference<>(null);
                sActiveOwnerRef = new WeakReference<>(null);
                sActiveDialogMandatory = false;
            } else {
                return;
            }
        }
        if (mandatory) {
            TelemetryConsentDialog.dismissActiveIfShowing();
            WgSpeedBooster.dismissReminderDialogIfShowing();
        }

        final boolean isCompanion = act instanceof ModuleLauncherActivity;
        final boolean isUpdatePrompt = mandatory || optionalUpdate;
        final WgUpdateEnforcer.LspatchMode lspMode = WgUpdateEnforcer.getCachedLspatchMode();
        final boolean canInApp = isCompanion && r.manifestVerified && r.verifiedManifest != null
                && lspMode != WgUpdateEnforcer.LspatchMode.LSPATCH_PORTABLE;

        final Dialog d = new Dialog(act);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        d.setCancelable(!mandatory);
        d.setCanceledOnTouchOutside(false);

        int p = WgTheme.dp(act, 22);
        LinearLayout card = new LinearLayout(act);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(p, p, p, p);
        card.setBackground(WgTheme.cardBackground(act, th.surfaceCard, th.borderSubtle, 16));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
            card.setLayoutDirection(ar ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        }

        TextView badge = text(act, ar ? WgStrings.ltr("v" + r.version) : ("v" + r.version),
                12, th.accentPrimary, true);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
            badge.setTextDirection(View.TEXT_DIRECTION_LTR);
        }
        badge.setPadding(WgTheme.dp(act, 10), WgTheme.dp(act, 3), WgTheme.dp(act, 10), WgTheme.dp(act, 3));
        badge.setBackground(WgTheme.cardBackground(act, th.surfaceInput, th.borderSubtle, 99));
        card.addView(badge, new LinearLayout.LayoutParams(-2, -2));

        String titleText, subText;
        if (mandatory) {
            titleText = ar ? "تحديث مطلوب" : "Update required";
            if (lspMode == WgUpdateEnforcer.LspatchMode.LSPATCH_PORTABLE) {
                subText = ar
                        ? "الإصدار الحالي غير مدعوم. أعد دمج الحزمة المحدّثة يدوي\u064B\u0627 من صفحة الإصدار أو أوقف النفق للاستمرار."
                        : "This version is no longer supported. Re-patch the updated module manually from the release page.";
            } else {
                subText = ar
                        ? "الإصدار الحالي غير مدعوم أمني\u064B\u0627. يرجى التحديث للاستمرار."
                        : "This version is no longer supported. Update now to continue using the tunnel.";
            }
        } else if (optionalUpdate) {
            titleText = ar ? "تحديث متاح" : "Update available";
            subText = ar
                    ? "يتوفر إصدار أحدث مع تحسينات وإصلاحات. يمكنك التحديث الآن أو لاحق\u064B\u0627."
                    : "A newer version is available. You can update now or later.";
        } else {
            titleText = ar ? "ما الجديد" : "What's new";
            subText = ar ? "تم تحديث التطبيق. هذه أبرز التغييرات." : "The app was updated. Here is what changed.";
        }

        TextView title = text(act, titleText, 20, th.textPrimary, true);
        title.setPadding(0, WgTheme.dp(act, 12), 0, WgTheme.dp(act, 4));
        card.addView(title);

        final TextView sub = text(act, subText, 13, th.textSecondary, false);
        sub.setPadding(0, 0, 0, WgTheme.dp(act, 14));
        card.addView(sub);

        if (!notes.isEmpty()) {
            LinearLayout list = new LinearLayout(act);
            list.setOrientation(LinearLayout.VERTICAL);
            for (String n : notes) {
                TextView t = text(act, "\u2022  " + n, 13, th.textPrimary, false);
                t.setPadding(WgTheme.dp(act, 12), WgTheme.dp(act, 9), WgTheme.dp(act, 12), WgTheme.dp(act, 9));
                t.setBackground(WgTheme.cardBackground(act, th.surfaceInput, th.surfaceInput, 8));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
                lp.bottomMargin = WgTheme.dp(act, 8);
                list.addView(t, lp);
            }
            ScrollView sv = new ScrollView(act);
            sv.addView(list);
            card.addView(sv, new LinearLayout.LayoutParams(-1, 0, 1f));
        }

        final Button releaseFallbackBtn = new Button(act);
        releaseFallbackBtn.setAllCaps(false);
        releaseFallbackBtn.setTextColor(th.textPrimary);
        releaseFallbackBtn.setText(ar ? "فتح صفحة الإصدار" : "Open release page");
        releaseFallbackBtn.setBackground(WgTheme.cardBackground(act, th.surfaceInput, th.borderSubtle, 10));
        releaseFallbackBtn.setVisibility(View.GONE);
        releaseFallbackBtn.setOnClickListener(v -> openTrustedReleasePage(act, r.pageUrl));

        final Button primary = new Button(act);
        primary.setAllCaps(false);
        primary.setTextColor(th.onAccent);
        if (!isUpdatePrompt) {
            primary.setText(ar ? "متابعة" : "Continue");
        } else if (canInApp) {
            primary.setText(ar ? "تحديث الآن" : "Update now");
        } else if (!isCompanion && lspMode != WgUpdateEnforcer.LspatchMode.LSPATCH_PORTABLE) {
            primary.setText(ar ? "فتح التطبيق المرافق للتحديث" : "Open companion to update");
        } else {
            primary.setText(ar ? "فتح صفحة الإصدار" : "Open release page");
        }
        primary.setBackground(WgTheme.cardBackground(act, th.accentPrimary, th.accentPrimary, 10));
        primary.setOnClickListener(v -> {
            if (!isUpdatePrompt) {
                if (onDone != null) onDone.run();
                d.dismiss();
                return;
            }
            if (canInApp) {
                primary.setEnabled(false);
                primary.setText(ar ? "جارٍ التنزيل والتحقق..." : "Downloading & verifying...");
                final Context appCtx = act.getApplicationContext() != null ? act.getApplicationContext() : act;
                UPDATE_DL_EXEC.execute(() -> {
                    final String cur = resolveModuleVersion(appCtx);
                    WgInAppUpdater.InstallOutcome out = WgInAppUpdater.downloadVerifyAndInstall(
                            appCtx, r.verifiedManifest, cur,
                            new WgInAppUpdater.ProgressListener() {
                                @Override
                                public void onProgress(long downloadedBytes, long totalBytes) {
                                    if (totalBytes <= 0L) return;
                                    int pct = (int) Math.min(100L, (downloadedBytes * 100L) / totalBytes);
                                    String pctStr = ar ? WgStrings.ltr(pct + "%") : (pct + "%");
                                    MAIN_HANDLER.post(() -> {
                                        if (!isActivityGone(act)) {
                                            primary.setText(ar ? ("جارٍ التنزيل " + pctStr) : ("Downloading " + pctStr));
                                        }
                                    });
                                }
                                @Override
                                public void onStatus(String stage) {
                                    MAIN_HANDLER.post(() -> {
                                        if (isActivityGone(act)) return;
                                        if ("verifying".equals(stage)) {
                                            primary.setText(ar ? "جارٍ التحقق من التوقيع..." : "Verifying signature...");
                                        } else if ("installing".equals(stage)) {
                                            primary.setText(ar ? "جارٍ التثبيت..." : "Installing...");
                                        }
                                    });
                                }
                            });
                    MAIN_HANDLER.post(() -> {
                        if (isActivityGone(act)) return;
                        if (out.ok) {
                            if ("package_installer".equals(out.tier)) {
                                primary.setEnabled(true);
                                primary.setText(ar ? "متابعة التثبيت" : "Continue install");
                                releaseFallbackBtn.setVisibility(View.VISIBLE);
                            } else {
                                primary.setText(ar ? "تم بدء التثبيت" : "Install started");
                            }
                            if (!mandatory) d.dismiss();
                        } else {
                            primary.setEnabled(true);
                            primary.setText(ar ? "إعادة المحاولة" : "Retry update");
                            sub.setText(ar
                                    ? "تعذّر التحديث التلقائي. يمكنك الفتح من صفحة الإصدار."
                                    : "In-app update failed. You can open the release page instead.");
                            releaseFallbackBtn.setVisibility(View.VISIBLE);
                        }
                    });
                });
            } else if (!isCompanion && lspMode != WgUpdateEnforcer.LspatchMode.LSPATCH_PORTABLE) {
                openCompanionOrReleasePage(act, r.pageUrl);
            } else {
                openTrustedReleasePage(act, r.pageUrl);
            }
        });
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(-1, WgTheme.dp(act, 48));
        blp.topMargin = WgTheme.dp(act, 8);
        card.addView(primary, blp);

        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(-1, WgTheme.dp(act, 44));
        rlp.topMargin = WgTheme.dp(act, 8);
        card.addView(releaseFallbackBtn, rlp);

        if (mandatory && isCompanion) {
            Button quit = new Button(act);
            quit.setAllCaps(false);
            quit.setTextColor(th.textSecondary);
            quit.setText(ar ? "إغلاق" : "Quit");
            quit.setBackground(null);
            quit.setOnClickListener(v -> { d.dismiss(); act.finishAffinity(); });
            card.addView(quit, new LinearLayout.LayoutParams(-1, WgTheme.dp(act, 44)));
        } else if (mandatory) {
            Button escape = new Button(act);
            escape.setAllCaps(false);
            escape.setTextColor(th.textSecondary);
            escape.setText(ar
                    ? "إيقاف النفق واستخدام تيليجرام مباشرة\u064B"
                    : "Disable tunnel & use Telegram directly");
            escape.setBackground(null);
            escape.setOnClickListener(v -> {
                escape.setEnabled(false);
                WgUpdateEnforcer.disableTunnelForDirectTelegram(act, moduleApkPath, hostCl,
                        () -> MAIN_HANDLER.post(() -> {
                            try { d.dismiss(); } catch (Throwable ignored) {}
                        }));
            });
            card.addView(escape, new LinearLayout.LayoutParams(-1, WgTheme.dp(act, 44)));
        } else if (optionalUpdate) {
            Button later = new Button(act);
            later.setAllCaps(false);
            later.setTextColor(th.textSecondary);
            later.setText(ar ? "لاحق\u064B\u0627" : "Later");
            later.setBackground(null);
            later.setOnClickListener(v -> { if (onDone != null) onDone.run(); d.dismiss(); });
            card.addView(later, new LinearLayout.LayoutParams(-1, WgTheme.dp(act, 44)));
        }

        d.setOnDismissListener(dialog -> {
            if (sActiveDialogRef.get() == dialog) {
                sActiveDialogRef = new WeakReference<>(null);
                sActiveOwnerRef = new WeakReference<>(null);
                sActiveDialogMandatory = false;
            }
        });
        sActiveDialogRef = new WeakReference<>(d);
        sActiveOwnerRef = new WeakReference<>(act);
        sActiveDialogMandatory = mandatory;
        d.setContentView(card);
        Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(0));
            w.setLayout((int) (act.getResources().getDisplayMetrics().widthPixels * 0.92f),
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            w.setGravity(Gravity.CENTER);
            w.setDimAmount(0.8f);
        }
        d.show();
    }

    private static void openCompanionOrReleasePage(Activity act, String pageUrl) {
        try {
            Intent launch = act.getPackageManager().getLaunchIntentForPackage(MODULE_PKG);
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                act.startActivity(launch);
                return;
            }
        } catch (Throwable ignored) {}
        openTrustedReleasePage(act, pageUrl);
    }

    private static void openTrustedReleasePage(Activity act, String pageUrl) {
        if (!isTrustedReleaseUrl(pageUrl)) return;
        try {
            act.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(pageUrl)));
        } catch (Throwable ignored) {}
    }

    private static boolean isActivityGone(Activity act) {
        return act == null || act.isFinishing() || (Build.VERSION.SDK_INT >= 17 && act.isDestroyed());
    }

    private static TextView text(Context c, String s, float sp, int color, boolean bold) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }
}
