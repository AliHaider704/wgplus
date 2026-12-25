package org.telegram.wgplus.module;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import wgbridge.Wgbridge;

/**
 * Cross-client sync bundle, deterministic HMAC loopback SOCKS5 credentials, hook heartbeats,
 * and Official Channel invite prompt extracted from {@link WireGuardManager}.
 */
final class WgSyncAndCreds {

    static final String KEY_SHARED_SYNC_HASH = "wg_shared_sync_hash";
    static final String MIRROR_ENC_PREFIX = "enc:m1:";
    static final String KEY_MIRROR_MASTER_KEY_ENC = "wg_mirror_master_key_enc";
    static final String MIRROR_KEY_FILENAME = "wg_plus_mirror_v1.key";
    static final String MIRROR_DATA_FILENAME = "wg_plus_sync_mirror.json";
    private static final int MIRROR_GCM_TAG_BITS = 128;
    private static final SecureRandom MIRROR_RNG = new SecureRandom();
    private static volatile long sLastSyncPullElapsedMs = 0L;
    private static volatile long sLastSyncPushElapsedMs = 0L;
    private static volatile String sLastSyncPullSource = "none";
    private static volatile long sSyncPushOk = 0L;
    private static volatile long sSyncPushFail = 0L;
    private static volatile long sSyncPullOk = 0L;
    private static volatile long sSyncPullFail = 0L;
    private static final Object APPROVAL_LOCK = new Object();
    private static boolean sLastProviderIpcDenied = false;
    private static String sLastProviderDenyReason = "";
    private static volatile long sLastDenyRecordMs = 0L;
    private static long sApprovalBackoffUntilMs = 0L;
    private static int sApprovalConsecutiveDenies = 0;
    private static final long[] APPROVAL_BACKOFF_STEPS_MS = new long[]{30_000L, 60_000L, 120_000L, 300_000L};
    private static volatile boolean sSyncObserverRegistered = false;
    private static volatile long sLastObserverTakeoverCheckMs = 0L;
    private static final AtomicBoolean sLegacyMirrorMigrated = new AtomicBoolean(false);

    static void migrateLegacyPlaintextMirrorsIfDaemonAliveAsync(Context ctx) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        if (!"org.telegram.wgplus.module".equals(appCtx.getPackageName())) {
            return;
        }
        if (sLegacyMirrorMigrated.get()) {
            return;
        }
        WireGuardManager.SYNC_EXEC.execute(() -> {
            try {
                if (sLegacyMirrorMigrated.get()) {
                    return;
                }
                if (PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                    if (sLegacyMirrorMigrated.compareAndSet(false, true)) {
                        publishWorldReadableSyncBundle(appCtx);
                    }
                }
            } catch (Throwable ignored) {
            }
        });
    }

    static long computeApprovalBackoffMs(int consecutiveDenies) {
        int idx = Math.max(0, Math.min(APPROVAL_BACKOFF_STEPS_MS.length - 1, consecutiveDenies - 1));
        return APPROVAL_BACKOFF_STEPS_MS[idx];
    }

    static boolean isInApprovalBackoff(long nowElapsedMs) {
        synchronized (APPROVAL_LOCK) {
            return sLastProviderIpcDenied && sApprovalBackoffUntilMs > 0L && nowElapsedMs < sApprovalBackoffUntilMs;
        }
    }

    static void markProviderApprovalRequired(String reason) {
        long now = 0L;
        try {
            now = SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
        }
        synchronized (APPROVAL_LOCK) {
            sLastProviderIpcDenied = true;
            sLastProviderDenyReason = reason != null ? reason.trim() : "CERT_APPROVAL_REQUIRED";
            int step = ++sApprovalConsecutiveDenies;
            sApprovalBackoffUntilMs = now + computeApprovalBackoffMs(step);
        }
    }

    static void clearProviderApprovalRequired() {
        synchronized (APPROVAL_LOCK) {
            sLastProviderIpcDenied = false;
            sLastProviderDenyReason = "";
            sApprovalConsecutiveDenies = 0;
            sApprovalBackoffUntilMs = 0L;
        }
    }

    static boolean isProviderApprovalRequired() {
        synchronized (APPROVAL_LOCK) {
            return sLastProviderIpcDenied;
        }
    }

    static String getProviderDenyReason() {
        synchronized (APPROVAL_LOCK) {
            return sLastProviderDenyReason;
        }
    }

    static String getLastSyncPullSource() {
        return sLastSyncPullSource;
    }

    static String computeShortPassTag(String pass) {
        String trimmed = WireGuardManager.safeTrim(pass);
        if (trimmed.isEmpty()) {
            return "none";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(("wgplus-pass-tag:" + trimmed).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(6);
            for (int i = 0; i < 3 && i < d.length; i++) {
                hex.append(String.format(Locale.US, "%02x", d[i] & 0xff));
            }
            return hex.toString();
        } catch (Throwable ignored) {
            return "err";
        }
    }

    static String getSyncDiagnosticsSummary(Context ctx) {
        long nowEl = 0L;
        try {
            nowEl = SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
        }
        long pullAge = sLastSyncPullElapsedMs > 0L && nowEl >= sLastSyncPullElapsedMs
                ? (nowEl - sLastSyncPullElapsedMs) / 1000L : -1L;
        long pushAge = sLastSyncPushElapsedMs > 0L && nowEl >= sLastSyncPushElapsedMs
                ? (nowEl - sLastSyncPushElapsedMs) / 1000L : -1L;
        long rev = 0L;
        String syncHash = "";
        if (ctx != null) {
            try {
                SharedPreferences prefs = WireGuardManager.getPrefs(ctx);
                rev = prefs.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);
                syncHash = prefs.getString(KEY_SHARED_SYNC_HASH, "");
            } catch (Throwable ignored) {
            }
        }
        WireGuardManager.SocksCredsSnapshot creds = WireGuardManager.sSocksCreds;
        return "rev=" + rev
                + ", syncHash=" + (syncHash.isEmpty() ? "none" : syncHash)
                + ", pullSrc=" + sLastSyncPullSource
                + ", pullAgeSec=" + pullAge
                + ", pushAgeSec=" + pushAge
                + ", pullOkFail=" + sSyncPullOk + "/" + sSyncPullFail
                + ", pushOkFail=" + sSyncPushOk + "/" + sSyncPushFail
                + ", credsLoaded=" + (creds.pass != null && !creds.pass.isEmpty())
                + ", passTag=" + computeShortPassTag(creds.pass)
                + ", ipcDenied=" + isProviderApprovalRequired()
                + ", xsharedUnavail=" + sXSharedPrefsUnavailable;
    }

    private WgSyncAndCreds() {
    }

    static String computeSyncContentHash(JSONObject root) {
        if (root == null) {
            return "";
        }
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("a=").append(root.optString("activeProfileId", "").trim())
                    .append("|en=").append(root.optBoolean("enabled", false))
                    .append("|rc=").append(root.optBoolean("routeCalls", true))
                    .append("|ks=").append(root.optBoolean("killSwitch", false))
                    .append("|af=").append(root.optBoolean("autoFailover", false))
                    .append("|doh=").append(root.optBoolean("dohEnabled", true))
                    .append("|sk=").append(root.optBoolean("smartKeepalive", false))
                    .append("|sb=").append(root.optBoolean("telegramSpeedBoost", true))
                    .append("|lg=").append(root.optString("uiLang", "").trim())
                    .append("|dk=").append(root.optInt("uiDark", -1));
            JSONArray arr = root.optJSONArray("profiles");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject p = arr.optJSONObject(i);
                    if (p == null) {
                        continue;
                    }
                    sb.append(";p=").append(p.optString("id", "").trim())
                            .append('|').append(p.optString("name", "").trim())
                            .append('|').append(p.optString("endpoint", "").trim())
                            .append('|').append(p.optString("publicKey", "").trim())
                            .append('|').append(p.optInt("mtu", 1280))
                            .append('|').append(p.optInt("keepAlive", 25))
                            .append('|').append(p.optString("address", "").trim())
                            .append('|').append(p.optString("dns", "").trim())
                            .append('|').append(p.optString("masquePeerPub", "").trim())
                            .append('|').append(p.optString("masqueIp", "").trim())
                            .append('|').append(p.optString("reserved", "").trim())
                            .append('|').append(p.optString("transportMode", "").trim())
                            .append('|').append(p.optString("stripingMode", "").trim());
                }
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sb.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(16);
            for (int i = 0; i < 8 && i < digest.length; i++) {
                hex.append(String.format(Locale.US, "%02x", digest[i] & 0xff));
            }
            return hex.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    static Context getSocksPrefsContext() {
        return WireGuardManager.sSocksPrefsCtx;
    }

    /**
     * Derives deterministic 128-bit loopback SOCKS/WGP1 credentials from the active WireGuard
     * private key via HMAC-SHA256 so every local Telegram app configured with the same profile
     * authenticates identically without cross-sandbox race conditions or package-visibility failures.
     */
    static String deriveProfileSocksPass(String privateKey) {
        String trimmed = WireGuardManager.safeTrim(privateKey);
        if (trimmed.isEmpty()) {
            return "";
        }
        try {
            String privHex = WireGuardManager.normalizeKeyToHex(trimmed);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec("wgplus-loopback-socks-v2".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal(privHex.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(32);
            for (int i = 0; i < 16 && i < digest.length; i++) {
                hex.append(String.format(Locale.US, "%02x", digest[i] & 0xff));
            }
            return hex.toString();
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SYNC", "DERIVE_SOCKS_PASS_ERR", t);
            return "";
        }
    }

    static String computeProfileSigHash(String profileSig) {
        String trimmed = WireGuardManager.safeTrim(profileSig);
        if (trimmed.isEmpty()) {
            return "";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(trimmed.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(12);
            for (int i = 0; i < 6 && i < digest.length; i++) {
                hex.append(String.format(Locale.US, "%02x", digest[i] & 0xff));
            }
            return hex.toString();
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SYNC", "DERIVE_SOCKS_PASS_ERR", t);
            return "";
        }
    }

    static void syncDeterministicSocksCredentialsForProfile(
            Context context,
            WireGuardManager.TunnelConfig cfg
    ) {
        synchronized (WireGuardManager.class) {
            if (context != null) {
                Context app = context.getApplicationContext();
                WireGuardManager.sSocksPrefsCtx = app != null ? app : context;
            }
            String detPass = cfg != null ? deriveProfileSocksPass(cfg.privateKey) : "";
            if (detPass.isEmpty()) {
                ensureSessionSocksCredentials(context);
                return;
            }
            WireGuardManager.SocksCredsSnapshot cur = WireGuardManager.sSocksCreds;
            boolean changed = !"wg".equals(cur.user) || !detPass.equals(cur.pass);
            WireGuardManager.updateLocalSocksCreds("wg", detPass);
            Context eff = context != null ? context : WireGuardManager.sSocksPrefsCtx;
            if (eff != null && changed) {
                try {
                    SharedPreferences.Editor ed = WireGuardManager.getPrefs(eff).edit()
                            .putString(WireGuardManager.KEY_PERSISTED_SOCKS_USER, "wg");
                    putEncryptedPrefSecret(eff, ed, WireGuardManager.KEY_PERSISTED_SOCKS_PASS, detPass);
                    ed.commit();
                } catch (Throwable ignored) {
                }
            }
            recordAllowedSocksPass(eff, detPass);
            if (changed) {
                try {
                    if (NativeBridgeLoader.isLoaded()) {
                        Wgbridge.setSocksAuth("wg", detPass);
                        Wgbridge.resetSocksAuthRejectCount();
                    }
                } catch (Throwable ignored) {
                }
            }
            syncAllowedProfilePasswordsToNative(eff);
        }
    }

    static void recordAllowedSocksPass(Context context, String pass) {
        if (pass == null) {
            return;
        }
        String trimmed = pass.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        Context eff = context != null ? context : WireGuardManager.sSocksPrefsCtx;
        if (eff != null) {
            try {
                SharedPreferences sp = WireGuardManager.getPrefs(eff);
                String storedRaw = sp.getString(WireGuardManager.KEY_RECENT_SOCKS_PASSES_CSV, "");
                String raw = readEncryptedPrefSecret(eff, sp, WireGuardManager.KEY_RECENT_SOCKS_PASSES_CSV);
                if (WgKeystoreCrypto.isEncryptedValue(storedRaw) && raw.isEmpty()) {
                    // Transient decrypt failure: preserve existing encrypted history.
                    return;
                }
                ArrayList<String> ring = new ArrayList<>();
                ring.add(trimmed);
                if (raw != null && !raw.isEmpty()) {
                    for (String tok : raw.split(",")) {
                        String t = tok.trim();
                        if (!t.isEmpty() && !ring.contains(t) && ring.size() < 12) {
                            ring.add(t);
                        }
                    }
                }
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < ring.size(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append(ring.get(i));
                }
                SharedPreferences.Editor ed = sp.edit();
                putEncryptedPrefSecret(eff, ed, WireGuardManager.KEY_RECENT_SOCKS_PASSES_CSV, sb.toString());
                ed.apply();
            } catch (Throwable ignored) {
            }
        }
    }

    private static volatile String sLastSyncedPassesCsv = "";
    private static volatile long sLastSyncPassesMs = 0L;

    static void syncAllowedProfilePasswordsToNative(Context context) {
        try {
            if (!NativeBridgeLoader.isLoaded()) {
                return;
            }
            Context eff = context != null ? context : WireGuardManager.sSocksPrefsCtx;
            Set<String> passes = new LinkedHashSet<>();
            WireGuardManager.SocksCredsSnapshot creds = WireGuardManager.sSocksCreds;
            WireGuardManager.SharedHubSnapshot hub = WireGuardManager.sSharedHub;
            if (!creds.pass.trim().isEmpty()) {
                passes.add(creds.pass.trim());
            }
            if (!hub.pass.trim().isEmpty()) {
                passes.add(hub.pass.trim());
            }
            if (eff != null) {
                SharedPreferences sp = WireGuardManager.getPrefs(eff);
                String saved = readEncryptedPrefSecret(eff, sp, WireGuardManager.KEY_PERSISTED_SOCKS_PASS);
                if (saved != null && !saved.trim().isEmpty()) {
                    passes.add(saved.trim());
                }
                String recentCsv = readEncryptedPrefSecret(eff, sp, WireGuardManager.KEY_RECENT_SOCKS_PASSES_CSV);
                if (recentCsv != null && !recentCsv.trim().isEmpty()) {
                    for (String part : recentCsv.split(",")) {
                        String t = part.trim();
                        if (!t.isEmpty()) {
                            passes.add(t);
                        }
                    }
                }
                List<WireGuardManager.TunnelConfig> profiles = WireGuardManager.loadProfiles(eff);
                if (profiles != null) {
                    for (WireGuardManager.TunnelConfig p : profiles) {
                        if (p == null) {
                            continue;
                        }
                        String derived = deriveProfileSocksPass(p.privateKey);
                        if (!derived.isEmpty()) {
                            passes.add(derived);
                        }
                    }
                }
            }
            StringBuilder csv = new StringBuilder();
            for (String p : passes) {
                if (csv.length() > 0) {
                    csv.append(',');
                }
                csv.append(p);
            }
            String csvStr = csv.toString();
            long nowMs = SystemClock.elapsedRealtime();
            if (!csvStr.equals(sLastSyncedPassesCsv) || (nowMs - sLastSyncPassesMs) > 15_000L) {
                sLastSyncedPassesCsv = csvStr;
                sLastSyncPassesMs = nowMs;
                Wgbridge.setSocksExtraPasswords(csvStr);
                if (eff != null) {
                    WgSpeedBooster.isExternalConflictActive(eff);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static void ensureSessionSocksCredentials() {
        ensureSessionSocksCredentials(WireGuardManager.sSocksPrefsCtx);
    }

    static void ensureSessionSocksCredentials(Context context) {
        synchronized (WireGuardManager.class) {
            if (context != null) {
                Context app = context.getApplicationContext();
                WireGuardManager.sSocksPrefsCtx = app != null ? app : context;
            }
            Context eff = context != null ? context : WireGuardManager.sSocksPrefsCtx;
            if (eff == null) {
                // Never mint an unpersisted ephemeral password in memory before Application Context exists;
                // otherwise mainconfig/proxyList desyncs from wg_plus_isolated_prefs.
                return;
            }
            try {
                WireGuardManager.TunnelConfig activeCfg = WireGuardManager.loadConfig(eff);
                String detPass = deriveProfileSocksPass(activeCfg != null ? activeCfg.privateKey : "");
                if (!detPass.isEmpty()) {
                    WireGuardManager.SocksCredsSnapshot cur = WireGuardManager.sSocksCreds;
                    boolean changed = !"wg".equals(cur.user) || !detPass.equals(cur.pass);
                    WireGuardManager.updateLocalSocksCreds("wg", detPass);
                    if (changed) {
                        SharedPreferences.Editor ed = WireGuardManager.getPrefs(eff).edit()
                                .putString(WireGuardManager.KEY_PERSISTED_SOCKS_USER, "wg");
                        putEncryptedPrefSecret(eff, ed, WireGuardManager.KEY_PERSISTED_SOCKS_PASS, detPass);
                        ed.commit();
                    }
                    syncAllowedProfilePasswordsToNative(eff);
                    return;
                }
            } catch (Throwable ignored) {
            }
            WireGuardManager.SocksCredsSnapshot existingCreds = WireGuardManager.sSocksCreds;
            if (!existingCreds.user.isEmpty() && !existingCreds.pass.isEmpty()) {
                syncAllowedProfilePasswordsToNative(eff);
                return;
            }
            try {
                SharedPreferences sp = WireGuardManager.getPrefs(eff);
                String u = sp.getString(WireGuardManager.KEY_PERSISTED_SOCKS_USER, "");
                String p = readEncryptedPrefSecret(eff, sp, WireGuardManager.KEY_PERSISTED_SOCKS_PASS);
                if (u != null && !u.isEmpty() && p != null && !p.isEmpty()) {
                    WireGuardManager.updateLocalSocksCreds(u, p);
                    syncAllowedProfilePasswordsToNative(eff);
                    return;
                }
            } catch (Throwable ignored) {
            }
            byte[] raw = new byte[16];
            new SecureRandom().nextBytes(raw);
            String randPass = null;
            try {
                randPass = Base64.encodeToString(raw, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            } catch (Throwable ignored) {
            }
            if (randPass == null || randPass.isEmpty()) {
                try {
                    Class<?> b64 = Class.forName("java.util.Base64");
                    Object urlEnc = b64.getMethod("getUrlEncoder").invoke(null);
                    Object noPad = urlEnc.getClass().getMethod("withoutPadding").invoke(urlEnc);
                    randPass = (String) noPad.getClass().getMethod("encodeToString", byte[].class).invoke(noPad, (Object) raw);
                } catch (Throwable t) {
                    throw new IllegalStateException("Base64 URL encode unavailable", t);
                }
            }
            WireGuardManager.updateLocalSocksCreds("wg", randPass);
            try {
                SharedPreferences.Editor ed = WireGuardManager.getPrefs(eff).edit()
                        .putString(WireGuardManager.KEY_PERSISTED_SOCKS_USER, "wg");
                putEncryptedPrefSecret(eff, ed, WireGuardManager.KEY_PERSISTED_SOCKS_PASS, randPass);
                ed.commit();
            } catch (Throwable ignored) {
            }
            syncAllowedProfilePasswordsToNative(eff);
        }
    }

    static String getActiveSocksUser() {
        return getActiveSocksUser(WireGuardManager.sSocksPrefsCtx);
    }

    static String getActiveSocksUser(Context context) {
        WireGuardManager.SharedHubSnapshot hub = WireGuardManager.sSharedHub;
        if (!hub.isOwner) {
            if ((hub.port <= 0 || hub.user.isEmpty()) && context != null) {
                WgSharedHubAndVoip.queryAnyLiveSharedTunnelPort(context);
                hub = WireGuardManager.sSharedHub;
            }
            if (hub.port > 0 && !hub.user.isEmpty()) {
                return hub.user;
            }
        }
        ensureSessionSocksCredentials(context);
        return WireGuardManager.sSocksCreds.user;
    }

    static String getClientSocksUser(Context context) {
        String base = getActiveSocksUser(context);
        if (base == null || base.isEmpty()) {
            return "";
        }
        int colonIdx = base.indexOf(':');
        if (colonIdx > 0) {
            base = base.substring(0, colonIdx);
        }
        Context pkgCtx = context != null ? context : WireGuardManager.sSocksPrefsCtx;
        String pkg = pkgCtx != null ? pkgCtx.getPackageName() : "";
        if ("wg".equals(base) && pkg != null && !pkg.isEmpty() && !"org.telegram.wgplus.module".equals(pkg)) {
            return base + ":" + pkg;
        }
        return base;
    }

    static String getActiveSocksPass() {
        return getActiveSocksPass(WireGuardManager.sSocksPrefsCtx);
    }

    static String getActiveSocksPass(Context context) {
        WireGuardManager.SharedHubSnapshot hub = WireGuardManager.sSharedHub;
        if (!hub.isOwner) {
            if ((hub.port <= 0 || hub.pass.isEmpty()) && context != null) {
                WgSharedHubAndVoip.queryAnyLiveSharedTunnelPort(context);
                hub = WireGuardManager.sSharedHub;
            }
            if (hub.port > 0 && !hub.pass.isEmpty()) {
                return hub.pass;
            }
        }
        ensureSessionSocksCredentials(context);
        return WireGuardManager.sSocksCreds.pass;
    }

    static boolean openOfficialChannel(final Context ctx, final Runnable onBeforeRedirect) {
        if (ctx == null) {
            return false;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        Activity resolvedAct = null;
        Context cur = ctx;
        for (int depth = 0; depth < 8 && cur != null; depth++) {
            if (cur instanceof Activity) {
                resolvedAct = (Activity) cur;
                break;
            }
            if (cur instanceof ContextWrapper) {
                cur = ((ContextWrapper) cur).getBaseContext();
            } else {
                break;
            }
        }
        if (resolvedAct != null && resolvedAct.isFinishing()) {
            resolvedAct = null;
        }

        if (onBeforeRedirect != null) {
            try {
                onBeforeRedirect.run();
            } catch (Throwable ignored) {
            }
        }

        final String channelUri = "tg://resolve?domain=wgplus_official";
        final String pkg = resolvedAct != null ? resolvedAct.getPackageName() : appCtx.getPackageName();
        final boolean inModuleApp = "org.telegram.wgplus.module".equals(pkg);
        if (!inModuleApp) {
            if (resolvedAct != null) {
                // Primary path inside hooked Telegram: invoke Telegram's internal Browser.openUrl directly
                try {
                    Class<?> browserCls = XposedHelpers.findClassIfExists(
                            "org.telegram.messenger.browser.Browser",
                            resolvedAct.getClassLoader()
                    );
                    if (browserCls != null) {
                        XposedHelpers.callStaticMethod(browserCls, "openUrl", resolvedAct, channelUri);
                        return true;
                    }
                } catch (Throwable ignored) {
                }
            }
            try {
                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(channelUri));
                if (pkg != null && !pkg.isEmpty()) {
                    i.setPackage(pkg);
                }
                if (resolvedAct != null) {
                    i.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                    resolvedAct.startActivity(i);
                } else {
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    appCtx.startActivity(i);
                }
                return true;
            } catch (Throwable ignored) {
            }
            return false;
        }

        // Inside companion app: target installed Telegram clients directly (never launch a web browser)
        PackageManager pm = appCtx.getPackageManager();
        for (String tgPkg : ContinuityBridgeManager.DEFAULT_TARGET_PACKAGES) {
            try {
                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(channelUri));
                i.setPackage(tgPkg);
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                if (pm != null && i.resolveActivity(pm) != null) {
                    appCtx.startActivity(i);
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(channelUri));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            appCtx.startActivity(i);
            return true;
        } catch (Throwable ignored) {
        }
        return false;
    }

    static void maybeInviteToOfficialChannel(
            final Context ctx,
            final boolean isAr,
            final Runnable onBeforeRedirect
    ) {
        if (ctx == null) {
            return;
        }
        try {
            if (WireGuardManager.getPrefs(ctx).getBoolean(WireGuardManager.KEY_CHANNEL_INVITED_V2, false)) {
                return;
            }
            final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            Activity resolvedAct = null;
            Context cur = ctx;
            for (int depth = 0; depth < 8 && cur != null; depth++) {
                if (cur instanceof Activity) {
                    resolvedAct = (Activity) cur;
                    break;
                }
                if (cur instanceof ContextWrapper) {
                    cur = ((ContextWrapper) cur).getBaseContext();
                } else {
                    break;
                }
            }
            if (resolvedAct == null || resolvedAct.isFinishing()
                    || (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.JELLY_BEAN_MR1 && resolvedAct.isDestroyed())) {
                return;
            }
            final Activity act = resolvedAct;
            final Runnable openChannel = () -> {
                WireGuardManager.getPrefs(appCtx).edit().putBoolean(WireGuardManager.KEY_CHANNEL_INVITED_V2, true).apply();
                openOfficialChannel(act, onBeforeRedirect);
            };
            final WgTheme th = WgTheme.of(WireGuardManager.isDarkTheme(ctx));
            final Dialog d = new Dialog(act);
            d.requestWindowFeature(Window.FEATURE_NO_TITLE);
            d.setCancelable(false);
            d.setCanceledOnTouchOutside(false);

            int p = WgTheme.dp(act, 20);
            LinearLayout card = new LinearLayout(act);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(p, p, p, p);
            card.setBackground(WgTheme.cardBackground(act, th.surfaceCard, th.borderSubtle, 16));
            card.setLayoutDirection(isAr ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);

            TextView badge = new TextView(act);
            badge.setText("@wgplus_official");
            badge.setTextSize(12);
            badge.setTextColor(th.accentPrimary);
            badge.setTypeface(Typeface.DEFAULT_BOLD);
            badge.setPadding(WgTheme.dp(act, 10), WgTheme.dp(act, 3), WgTheme.dp(act, 10), WgTheme.dp(act, 3));
            badge.setBackground(WgTheme.cardBackground(act, th.surfaceInput, th.borderSubtle, 99));
            card.addView(badge, new LinearLayout.LayoutParams(-2, -2));

            TextView title = new TextView(act);
            title.setText(isAr ? "\u0627\u0644\u0642\u0646\u0627\u0629 \u0627\u0644\u0631\u0633\u0645\u064A\u0629 \u0644\u0640 \u0648\u0627\u064A\u0631\u062C\u0627\u0631\u062F \u0628\u0644\u0633" : "Official WireGuard Plus Channel");
            title.setTextSize(18);
            title.setTextColor(th.textPrimary);
            title.setTypeface(Typeface.DEFAULT_BOLD);
            title.setPadding(0, WgTheme.dp(act, 12), 0, WgTheme.dp(act, 6));
            card.addView(title);

            TextView body = new TextView(act);
            body.setText(isAr
                    ? "\u0627\u0646\u0636\u0645 \u0625\u0644\u0649 \u0642\u0646\u0627\u0629 \u062A\u064A\u0644\u064A\u062C\u0631\u0627\u0645 \u0627\u0644\u0631\u0633\u0645\u064A\u0629 \u0644\u0644\u062D\u0635\u0648\u0644 \u0639\u0644\u0649 \u0623\u062D\u062F\u062B \u0627\u0644\u0625\u0635\u062F\u0627\u0631\u0627\u062A \u0648\u0625\u0635\u0644\u0627\u062D\u0627\u062A \u0627\u0644\u0627\u062A\u0635\u0627\u0644.\n\n\u0647\u0644 \u0623\u0646\u062A \u0645\u0634\u062A\u0631\u0643 \u0641\u064A \u0627\u0644\u0642\u0646\u0627\u0629 \u062D\u0627\u0644\u064A\u064B\u0627\u061F"
                    : "Join our official Telegram channel for the latest releases and connection updates.\n\nAre you subscribed to the channel?");
            body.setTextSize(13.5f);
            body.setTextColor(th.textSecondary);
            body.setPadding(0, 0, 0, WgTheme.dp(act, 14));
            card.addView(body);

            Button openBtn = new Button(act);
            openBtn.setAllCaps(false);
            openBtn.setTextColor(th.onAccent);
            openBtn.setText(isAr ? "\u0641\u062A\u062D \u0627\u0644\u0642\u0646\u0627\u0629 \u0639\u0644\u0649 \u062A\u064A\u0644\u064A\u062C\u0631\u0627\u0645" : "Open Channel on Telegram");
            openBtn.setBackground(WgTheme.cardBackground(act, th.accentPrimary, th.accentPrimary, 10));
            openBtn.setOnClickListener(v -> {
                d.dismiss();
                openChannel.run();
            });
            LinearLayout.LayoutParams openLp = new LinearLayout.LayoutParams(-1, WgTheme.dp(act, 46));
            openLp.bottomMargin = WgTheme.dp(act, 8);
            card.addView(openBtn, openLp);

            LinearLayout row = new LinearLayout(act);
            row.setOrientation(LinearLayout.HORIZONTAL);

            Button yesBtn = new Button(act);
            yesBtn.setAllCaps(false);
            yesBtn.setTextColor(th.textPrimary);
            yesBtn.setText(isAr ? "\u0646\u0639\u0645\u060C \u0645\u0634\u062A\u0631\u0643" : "Yes, subscribed");
            yesBtn.setBackground(WgTheme.cardBackground(act, th.surfaceInput, th.borderSubtle, 10));
            yesBtn.setOnClickListener(v -> {
                WireGuardManager.getPrefs(appCtx).edit().putBoolean(WireGuardManager.KEY_CHANNEL_INVITED_V2, true).apply();
                d.dismiss();
            });
            LinearLayout.LayoutParams yLp = new LinearLayout.LayoutParams(0, WgTheme.dp(act, 44), 1f);
            yLp.setMarginEnd(WgTheme.dp(act, 6));
            row.addView(yesBtn, yLp);

            Button noBtn = new Button(act);
            noBtn.setAllCaps(false);
            noBtn.setTextColor(th.textSecondary);
            noBtn.setText(isAr ? "\u0644\u0627\u060C \u0644\u064A\u0633 \u0628\u0639\u062F" : "No, not yet");
            noBtn.setBackground(WgTheme.cardBackground(act, th.surfaceInput, th.borderSubtle, 10));
            noBtn.setOnClickListener(v -> {
                Toast.makeText(
                        act,
                        isAr ? "\u064A\u0631\u062C\u0649 \u0627\u0644\u0627\u0634\u062A\u0631\u0627\u0643 \u0641\u064A \u0627\u0644\u0642\u0646\u0627\u0629 \u0623\u0648\u0644\u064B\u0627 \u0644\u0644\u0645\u062A\u0627\u0628\u0639\u0629" : "Please subscribe to the channel first to continue",
                        Toast.LENGTH_SHORT
                ).show();
                d.dismiss();
                openChannel.run();
            });
            row.addView(noBtn, new LinearLayout.LayoutParams(0, WgTheme.dp(act, 44), 1f));
            card.addView(row, new LinearLayout.LayoutParams(-1, -2));

            d.setContentView(card);
            Window w = d.getWindow();
            if (w != null) {
                w.setBackgroundDrawable(new ColorDrawable(0));
                w.setLayout((int) (act.getResources().getDisplayMetrics().widthPixels * 0.90f),
                        ViewGroup.LayoutParams.WRAP_CONTENT);
                w.setGravity(Gravity.CENTER);
                w.setDimAmount(0.75f);
            }
            d.show();
        } catch (Throwable t) {
            Log.e(WireGuardManager.TAG, "maybeInviteToOfficialChannel failed", t);
        }
    }

    static String exportSharedSyncBundleJson(Context context) {
        return exportSharedSyncBundleJson(context, true);
    }

    static String exportSharedSyncBundleJson(Context context, boolean includeSecrets) {
        synchronized (WireGuardManager.class) {
            if (context == null) {
                return "{}";
            }
            SharedPreferences prefs = WireGuardManager.getPrefs(context);
            List<WireGuardManager.TunnelConfig> profiles = WireGuardManager.loadProfiles(context);
            JSONObject root = new JSONObject();
            try {
                root.put("stateRev", prefs.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L));
                root.put("hasSecrets", includeSecrets);
                root.put("activeProfileId", prefs.getString(WireGuardManager.KEY_ACTIVE_PROFILE_ID, ""));
                root.put("enabled", WireGuardManager.isAutoConnectEnabled(context));
                root.put("routeCalls", WireGuardManager.isRouteCallsEnabled(context));
                root.put("killSwitch", WireGuardManager.isKillSwitchEnabled(context));
                root.put("autoFailover", WireGuardManager.isAutoFailoverEnabled(context));
                root.put("dohEnabled", WireGuardManager.isDohEnabled(context));
                root.put("smartKeepalive", WireGuardManager.isSmartKeepaliveEnabled(context));
                root.put("telegramSpeedBoost", WgSpeedBooster.isEnabled(context));
                root.put("telemetryDecided", WgTelemetryReporter.isConsentDecided(context));
                root.put("telemetryOptIn", WgTelemetryReporter.isOptedIn(context));
                root.put("uiLang", prefs.getString(WireGuardManager.KEY_UI_LANG, ""));
                root.put("uiDark", prefs.contains(WireGuardManager.KEY_UI_DARK) ? (prefs.getBoolean(WireGuardManager.KEY_UI_DARK, true) ? 1 : 0) : -1);
                if (includeSecrets) {
                    ensureSessionSocksCredentials(context);
                    WireGuardManager.SocksCredsSnapshot creds = WireGuardManager.sSocksCreds;
                    if (!creds.user.isEmpty() && !creds.pass.isEmpty()) {
                        root.put("socksUser", creds.user);
                        root.put("socksPass", creds.pass);
                    }
                }
                JSONArray arr = new JSONArray();
                for (WireGuardManager.TunnelConfig cfg : profiles) {
                    JSONObject obj = WgConfigCodec.configToJsonObject(cfg, false);
                    if (!includeSecrets) {
                        obj.remove("privateKey");
                        obj.remove("presharedKey");
                        obj.remove("masqueKey");
                    }
                    arr.put(obj);
                }
                root.put("profiles", arr);
                root.put("syncHash", computeSyncContentHash(root));
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("SYNC", "EXPORT_BUNDLE_ERR", t);
            }
            return root.toString();
        }
    }

    static long importSharedSyncBundleJsonFromPush(Context context, String rawJson) {
        if (context == null || rawJson == null || rawJson.trim().isEmpty()) {
            return -1L;
        }
        try {
            JSONObject incomingObj = new JSONObject(rawJson);
            JSONArray incomingArr = incomingObj.optJSONArray("profiles");
            boolean incomingHasPeer = false;
            boolean incomingHasSecrets = incomingObj.optBoolean("hasSecrets", false);
            if (incomingArr != null) {
                for (int i = 0; i < incomingArr.length(); i++) {
                    JSONObject item = incomingArr.optJSONObject(i);
                    if (item != null && !item.optString("endpoint", "").trim().isEmpty()
                            && !item.optString("publicKey", "").trim().isEmpty()) {
                        incomingHasPeer = true;
                        if (!item.optString("privateKey", "").trim().isEmpty()) {
                            incomingHasSecrets = true;
                        }
                        break;
                    }
                }
            }
            long incomingRev = incomingObj.optLong("stateRev", 0L);
            long localRev = WireGuardManager.getPrefs(context).getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);
            // Guard against a fresh/unconfigured or outdated client wiping configured master state.
            if (!incomingHasPeer && WireGuardManager.hasAnyConfiguredProfile(context)) {
                WgDiagnosticsLog.record("SYNC", "PUSH_IGNORED_UNCONFIGURED",
                        "incRev=" + incomingRev + " localRev=" + localRev);
                return localRev;
            }
            if (!incomingHasSecrets && WireGuardManager.hasAnyConfiguredProfile(context)) {
                WgDiagnosticsLog.record("SYNC", "PUSH_IGNORED_NO_SECRETS",
                        "incRev=" + incomingRev + " localRev=" + localRev);
                return localRev;
            }
        } catch (Throwable ignored) {
        }
        return importSharedSyncBundleJson(context, rawJson, false);
    }

    static long importSharedSyncBundleJson(Context context, String rawJson, boolean keepIncomingRev) {
        synchronized (WireGuardManager.class) {
            if (context == null || rawJson == null || rawJson.trim().isEmpty()) {
                return -1L;
            }
            try {
                JSONObject root = new JSONObject(rawJson);
                SharedPreferences prefs = WireGuardManager.getPrefs(context);
                long localRev = prefs.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);
                long incomingRev = root.optLong("stateRev", 0L);
                String localActiveId = prefs.getString(WireGuardManager.KEY_ACTIVE_PROFILE_ID, "").trim();
                String incomingActiveId = root.optString("activeProfileId", "").trim();
                String localSyncHash = prefs.getString(KEY_SHARED_SYNC_HASH, "").trim();
                String incomingSyncHash = root.optString("syncHash", "").trim();
                if (incomingSyncHash.isEmpty()) {
                    incomingSyncHash = computeSyncContentHash(root);
                }
                boolean equalRevProfileDrift = (incomingRev == localRev)
                        && !incomingActiveId.isEmpty() && !incomingActiveId.equals(localActiveId);
                boolean equalRevContentDrift = (incomingRev == localRev)
                        && !incomingSyncHash.isEmpty() && !incomingSyncHash.equals(localSyncHash);
                if (keepIncomingRev && incomingRev <= localRev && !equalRevProfileDrift && !equalRevContentDrift
                        && WireGuardManager.hasAnyConfiguredProfile(context)) {
                    return localRev;
                }
                JSONArray arr = root.optJSONArray("profiles");
                List<WireGuardManager.TunnelConfig> profiles = new ArrayList<>();
                boolean hasKeyedProfile = false;
                if (arr != null) {
                    for (int i = 0; i < arr.length(); i++) {
                        JSONObject item = arr.optJSONObject(i);
                        if (item != null) {
                            WireGuardManager.TunnelConfig cfg = WgConfigCodec.configFromJsonObject(item, false);
                            if (cfg != null) {
                                profiles.add(cfg);
                                if (!WireGuardManager.safeTrim(cfg.privateKey).isEmpty()) {
                                    hasKeyedProfile = true;
                                }
                            }
                        }
                    }
                }
                boolean hasSecrets = root.optBoolean("hasSecrets", hasKeyedProfile);
                if (keepIncomingRev && !hasSecrets && !profiles.isEmpty() && WireGuardManager.hasAnyConfiguredProfile(context)) {
                    // Preserve local profile keys while syncing non-secret settings and metadata
                    WireGuardManager.sSuppressSyncPush = true;
                    try {
                        List<WireGuardManager.TunnelConfig> existing = WireGuardManager.loadProfiles(context);
                        java.util.HashMap<String, WireGuardManager.TunnelConfig> byId = new java.util.HashMap<>();
                        for (WireGuardManager.TunnelConfig loc : existing) {
                            if (loc != null && loc.id != null) {
                                byId.put(loc.id, loc);
                            }
                        }
                        for (WireGuardManager.TunnelConfig inc : profiles) {
                            WireGuardManager.TunnelConfig loc = inc != null ? byId.get(inc.id) : null;
                            if (loc != null) {
                                if (inc.name != null && !inc.name.isEmpty()) loc.name = inc.name;
                                if (inc.endpoint != null && !inc.endpoint.isEmpty()) loc.endpoint = inc.endpoint;
                                if (inc.publicKey != null && !inc.publicKey.isEmpty()) loc.publicKey = inc.publicKey;
                                if (inc.address != null && !inc.address.isEmpty()) loc.address = inc.address;
                                if (inc.dns != null && !inc.dns.isEmpty()) loc.dns = inc.dns;
                                if (inc.keepAlive > 0) loc.keepAlive = inc.keepAlive;
                                if (inc.mtu >= 1100) loc.mtu = inc.mtu;
                                loc.jc = inc.jc;
                                loc.jmin = inc.jmin;
                                loc.jmax = inc.jmax;
                                loc.s1 = inc.s1;
                                loc.s2 = inc.s2;
                                loc.s3 = inc.s3;
                                loc.s4 = inc.s4;
                                loc.h1 = inc.h1;
                                loc.h2 = inc.h2;
                                loc.h3 = inc.h3;
                                loc.h4 = inc.h4;
                                loc.i1 = inc.i1;
                                loc.i2 = inc.i2;
                                loc.i3 = inc.i3;
                                loc.i4 = inc.i4;
                                loc.i5 = inc.i5;
                                loc.reserved = inc.reserved;
                                loc.isWarp = inc.isWarp;
                                if (inc.masquePeerPub != null && !inc.masquePeerPub.isEmpty()) loc.masquePeerPub = inc.masquePeerPub;
                                if (inc.masqueIp != null && !inc.masqueIp.isEmpty()) loc.masqueIp = inc.masqueIp;
                                if (inc.transportMode != null && !inc.transportMode.isEmpty()) loc.transportMode = inc.transportMode;
                                if (inc.stripingMode != null && !inc.stripingMode.isEmpty()) loc.stripingMode = inc.stripingMode;
                            }
                        }
                        boolean enabled = root.optBoolean("enabled", WireGuardManager.isAutoConnectEnabled(context));
                        boolean routeCalls = root.optBoolean("routeCalls", WireGuardManager.isRouteCallsEnabled(context));
                        String nextActive = (!incomingActiveId.isEmpty() && byId.containsKey(incomingActiveId))
                                ? incomingActiveId : localActiveId;
                        WireGuardManager.persistProfilesLocked(prefs, existing, nextActive, enabled, routeCalls);
                        SharedPreferences.Editor ed = prefs.edit()
                                .putBoolean(WireGuardManager.KEY_ROUTE_CALLS, routeCalls)
                                .putBoolean(WireGuardManager.KEY_KILL_SWITCH, root.optBoolean("killSwitch", false))
                                .putBoolean(WireGuardManager.KEY_AUTO_FAILOVER, root.optBoolean("autoFailover", false))
                                .putBoolean(WireGuardManager.KEY_DOH_ENABLED, root.optBoolean("dohEnabled", true))
                                .putBoolean(WireGuardManager.KEY_SMART_KEEPALIVE, root.optBoolean("smartKeepalive", false))
                                .putBoolean(WgSpeedBooster.KEY_SPEED_BOOST_ENABLED, root.optBoolean("telegramSpeedBoost", true));
                        if (!incomingSyncHash.isEmpty()) {
                            ed.putString(KEY_SHARED_SYNC_HASH, incomingSyncHash);
                        }
                        String uiLang = root.optString("uiLang", "");
                        if (!uiLang.isEmpty()) {
                            ed.putString(WireGuardManager.KEY_UI_LANG, uiLang);
                        }
                        int uiDark = root.optInt("uiDark", -1);
                        if (uiDark == 0 || uiDark == 1) {
                            ed.putBoolean(WireGuardManager.KEY_UI_DARK, uiDark == 1);
                        }
                        ed.commit();
                    } finally {
                        WireGuardManager.sSuppressSyncPush = false;
                    }
                    return localRev;
                }
                if (keepIncomingRev && !hasSecrets && !profiles.isEmpty() && !WireGuardManager.hasAnyConfiguredProfile(context)) {
                    // Never overwrite a clean/unconfigured client with key-less XSharedPreferences profiles that cannot connect.
                    // Sync only safe global UI/feature flags and preserve stateRev=0 so full-secret sync pulls cleanly once permitted.
                    WireGuardManager.sSuppressSyncPush = true;
                    try {
                        SharedPreferences.Editor ed = prefs.edit()
                                .putBoolean(WgSpeedBooster.KEY_SPEED_BOOST_ENABLED, root.optBoolean("telegramSpeedBoost", true))
                                .putBoolean(WireGuardManager.KEY_DOH_ENABLED, root.optBoolean("dohEnabled", true));
                        String uiLang = root.optString("uiLang", "");
                        if (!uiLang.isEmpty()) {
                            ed.putString(WireGuardManager.KEY_UI_LANG, uiLang);
                        }
                        int uiDark = root.optInt("uiDark", -1);
                        if (uiDark == 0 || uiDark == 1) {
                            ed.putBoolean(WireGuardManager.KEY_UI_DARK, uiDark == 1);
                        }
                        ed.commit();
                    } finally {
                        WireGuardManager.sSuppressSyncPush = false;
                    }
                    return localRev;
                }
                long nextRev = keepIncomingRev ? incomingRev : Math.max(localRev + 1L, incomingRev + 1L);
                WireGuardManager.sSuppressSyncPush = true;
                try {
                    boolean enabled = root.optBoolean("enabled", WireGuardManager.isAutoConnectEnabled(context));
                    boolean routeCalls = root.optBoolean("routeCalls", WireGuardManager.isRouteCallsEnabled(context));
                    String activeId = root.optString("activeProfileId", "");
                    if (activeId.isEmpty() && !profiles.isEmpty()) {
                        activeId = profiles.get(0).id;
                    }
                    if (hasSecrets || !profiles.isEmpty()) {
                        WireGuardManager.persistProfilesLocked(prefs, profiles, activeId, enabled, routeCalls);
                    }
                    SharedPreferences.Editor ed = prefs.edit()
                            .putBoolean(WireGuardManager.KEY_ENABLED, enabled)
                            .putBoolean(WireGuardManager.KEY_ROUTE_CALLS, routeCalls)
                            .putBoolean(WireGuardManager.KEY_KILL_SWITCH, root.optBoolean("killSwitch", false))
                            .putBoolean(WireGuardManager.KEY_AUTO_FAILOVER, root.optBoolean("autoFailover", false))
                            .putBoolean(WireGuardManager.KEY_DOH_ENABLED, root.optBoolean("dohEnabled", true))
                            .putBoolean(WireGuardManager.KEY_SMART_KEEPALIVE, root.optBoolean("smartKeepalive", false))
                            .putBoolean(WgSpeedBooster.KEY_SPEED_BOOST_ENABLED, root.optBoolean("telegramSpeedBoost", true))
                            .putBoolean(WireGuardManager.KEY_MIGRATED_FORCED_CONTINUITY_V1, true);
                    if (!incomingSyncHash.isEmpty()) {
                        ed.putString(KEY_SHARED_SYNC_HASH, incomingSyncHash);
                    }
                    if (!keepIncomingRev || hasSecrets || profiles.isEmpty()) {
                        ed.putLong(WireGuardManager.KEY_SHARED_STATE_REV, nextRev);
                    }
                    if (hasSecrets) {
                        WireGuardManager.TunnelConfig selectedActive = null;
                        for (WireGuardManager.TunnelConfig p : profiles) {
                            if (activeId.equals(p.id)) {
                                selectedActive = p;
                                break;
                            }
                        }
                        if (selectedActive == null && !profiles.isEmpty()) {
                            selectedActive = profiles.get(0);
                        }
                        String detPass = selectedActive != null ? deriveProfileSocksPass(selectedActive.privateKey) : "";
                        String syncUser = !detPass.isEmpty() ? "wg" : root.optString("socksUser", "").trim();
                        String syncPass = !detPass.isEmpty() ? detPass : root.optString("socksPass", "").trim();
                        if (!syncUser.isEmpty() && !syncPass.isEmpty()) {
                            WireGuardManager.updateLocalSocksCreds(syncUser, syncPass);
                            WireGuardManager.SharedHubSnapshot curHub = WireGuardManager.sSharedHub;
                            if (!curHub.isOwner && curHub.port > 0 && !syncPass.equals(curHub.pass)) {
                                WireGuardManager.updateSharedHubClient(curHub.port, syncUser, syncPass, curHub.lastHsSec, curHub.hsHealthy);
                            }
                            ed.putString(WireGuardManager.KEY_PERSISTED_SOCKS_USER, syncUser);
                            putEncryptedPrefSecret(context, ed, WireGuardManager.KEY_PERSISTED_SOCKS_PASS, syncPass);
                            recordAllowedSocksPass(context, syncPass);
                            try {
                                if (NativeBridgeLoader.isLoaded() && Wgbridge.isRunning()) {
                                    Wgbridge.setSocksAuth(syncUser, syncPass);
                                    syncAllowedProfilePasswordsToNative(context);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                    String uiLang = root.optString("uiLang", "");
                    if (!uiLang.isEmpty()) {
                        ed.putString(WireGuardManager.KEY_UI_LANG, uiLang);
                    }
                    int uiDark = root.optInt("uiDark", -1);
                    if (uiDark == 0 || uiDark == 1) {
                        ed.putBoolean(WireGuardManager.KEY_UI_DARK, uiDark == 1);
                    }
                    if (root.has("telemetryDecided") && root.optBoolean("telemetryDecided", false)) {
                        boolean localDecided = prefs.getBoolean(WgTelemetryReporter.KEY_TELEMETRY_DECIDED, false);
                        if (!localDecided || !keepIncomingRev) {
                            ed.putBoolean(WgTelemetryReporter.KEY_TELEMETRY_DECIDED, true);
                            ed.putBoolean(WgTelemetryReporter.KEY_TELEMETRY_OPT_IN, root.optBoolean("telemetryOptIn", false));
                        }
                    }
                    ed.commit();
                    try {
                        if (NativeBridgeLoader.isLoaded() && Wgbridge.isRunning()) {
                            syncAllowedProfilePasswordsToNative(context);
                        }
                    } catch (Throwable ignored) {
                    }
                } finally {
                    WireGuardManager.sSuppressSyncPush = false;
                }
                return nextRev;
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("SYNC", "IMPORT_BUNDLE_ERR", t);
                return -1L;
            }
        }
    }

    static long syncPullIntervalMs(boolean inForeground) {
        return inForeground ? 8_000L : 300_000L;
    }

    static long hookHeartbeatIntervalMs(boolean inForeground) {
        return inForeground ? 15_000L : 300_000L;
    }

    static boolean syncPullSharedStateFromProvider(Context context, boolean force) {
        if (context == null || "org.telegram.wgplus.module".equals(context.getPackageName())) {
            return false;
        }
        long now = SystemClock.elapsedRealtime();
        if (isInApprovalBackoff(now)) {
            return false;
        }
        long minIntervalMs = syncPullIntervalMs(WireGuardManager.sAppInForeground);
        if (!force && now - WireGuardManager.sLastSyncPullMs < minIntervalMs) {
            return false;
        }
        WireGuardManager.sLastSyncPullMs = now;
        try {
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            String json = null;
            String src = "none";
            try {
                Bundle res = appCtx.getContentResolver().call(
                        WireGuardManager.STATUS_PROVIDER_URI,
                        KeepaliveStatusProvider.METHOD_SYNC_PULL_STATE,
                        appCtx.getPackageName(),
                        null
                );
                if (res != null) {
                    if (res.getBoolean(KeepaliveStatusProvider.RESULT_IPC_DENIED, false)) {
                        String reason = res.getString(KeepaliveStatusProvider.RESULT_IPC_DENY_REASON, "CERT_APPROVAL_REQUIRED");
                        markProviderApprovalRequired(reason);
                        long el = SystemClock.elapsedRealtime();
                        if (sLastDenyRecordMs == 0L || (el - sLastDenyRecordMs) >= 60_000L) {
                            sLastDenyRecordMs = el;
                            WgDiagnosticsLog.record("SYNC", "APPROVAL_REQUIRED",
                                    "pkg=" + appCtx.getPackageName() + " reason=" + reason);
                        }
                        sSyncPullFail++;
                        return false;
                    }
                    clearProviderApprovalRequired();
                    json = res.getString(KeepaliveStatusProvider.RESULT_JSON, "");
                    if (json != null && !json.isEmpty()) {
                        src = "provider";
                    }
                }
            } catch (Throwable ignored) {
            }
            // Prefer full-secret local root mirror BEFORE XSharedPreferences (which strips keys).
            if (json == null || json.isEmpty()) {
                json = readSyncBundleFromLocalMirrorFile(appCtx);
                if (json != null && !json.isEmpty()) {
                    src = "mirror_file";
                }
            }
            if (json == null || json.isEmpty()) {
                json = readSyncBundleFromXSharedPrefs();
                if (json != null && !json.isEmpty()) {
                    src = "xshared";
                }
            }
            if (json == null || json.isEmpty()) {
                sSyncPullFail++;
                return false;
            }
            sLastSyncPullSource = src;
            sLastSyncPullElapsedMs = SystemClock.elapsedRealtime();
            sSyncPullOk++;
            JSONObject obj = new JSONObject(json);
            long remoteRev = obj.optLong("stateRev", 0L);
            long localRev = WireGuardManager.getPrefs(appCtx).getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L);
            String remoteActiveId = obj.optString("activeProfileId", "").trim();
            String localActiveId = WireGuardManager.getPrefs(appCtx).getString(WireGuardManager.KEY_ACTIVE_PROFILE_ID, "").trim();
            String remoteSyncHash = obj.optString("syncHash", "").trim();
            if (remoteSyncHash.isEmpty()) {
                remoteSyncHash = computeSyncContentHash(obj);
            }
            String localSyncHash = WireGuardManager.getPrefs(appCtx).getString(KEY_SHARED_SYNC_HASH, "").trim();
            boolean equalRevProfileDrift = (remoteRev == localRev)
                    && !remoteActiveId.isEmpty() && !remoteActiveId.equals(localActiveId);
            boolean equalRevContentDrift = (remoteRev == localRev)
                    && !remoteSyncHash.isEmpty() && !remoteSyncHash.equals(localSyncHash);
            JSONArray remoteProfiles = obj.optJSONArray("profiles");
            boolean remoteHasPeer = false;
            if (remoteProfiles != null) {
                for (int i = 0; i < remoteProfiles.length(); i++) {
                    JSONObject p = remoteProfiles.optJSONObject(i);
                    if (p != null && !p.optString("endpoint", "").trim().isEmpty()) {
                        remoteHasPeer = true;
                        break;
                    }
                }
            }
            if (remoteRev > localRev || equalRevProfileDrift || equalRevContentDrift
                    || (remoteHasPeer && !WireGuardManager.hasAnyConfiguredProfile(appCtx))) {
                long applied = importSharedSyncBundleJson(appCtx, json, true);
                return applied >= 0L;
            }
            if (localRev > remoteRev && WireGuardManager.hasAnyConfiguredProfile(appCtx)) {
                scheduleSyncPushToProvider(appCtx);
            } else if (remoteRev == 0L && !remoteHasPeer && WireGuardManager.hasAnyConfiguredProfile(appCtx)) {
                scheduleSyncPushToProvider(appCtx);
            }
        } catch (Throwable t) {
            sSyncPullFail++;
            WgDiagnosticsLog.handleCriticalCatch("SYNC", "PULL_STATE_ERR", t);
        }
        return false;
    }

    static void scheduleSyncPushToProvider(Context context) {
        if (WireGuardManager.sSuppressSyncPush) {
            return;
        }
        final Context appCtx = context != null
                ? (context.getApplicationContext() != null ? context.getApplicationContext() : context)
                : WireGuardManager.sSyncContext;
        if (appCtx == null) {
            return;
        }
        SharedPreferences prefs = WireGuardManager.getPrefs(appCtx);
        long nextRev = prefs.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L) + 1L;
        prefs.edit().putLong(WireGuardManager.KEY_SHARED_STATE_REV, nextRev).apply();
        if ("org.telegram.wgplus.module".equals(appCtx.getPackageName())) {
            publishWorldReadableSyncBundle(appCtx);
            KeepaliveStatusProvider.notifySyncChanged(appCtx);
            sLastSyncPushElapsedMs = SystemClock.elapsedRealtime();
            sSyncPushOk++;
            return;
        }
        WireGuardManager.SYNC_EXEC.execute(() -> {
            try {
                Bundle extras = new Bundle();
                extras.putString(KeepaliveStatusProvider.EXTRA_JSON, exportSharedSyncBundleJson(appCtx));
                Bundle res = appCtx.getContentResolver().call(
                        WireGuardManager.STATUS_PROVIDER_URI,
                        KeepaliveStatusProvider.METHOD_SYNC_PUSH_STATE,
                        appCtx.getPackageName(),
                        extras
                );
                if (res != null) {
                    sLastSyncPushElapsedMs = SystemClock.elapsedRealtime();
                    sSyncPushOk++;
                    long canonicalRev = res.getLong("stateRev", -1L);
                    if (canonicalRev > 0L) {
                        WireGuardManager.getPrefs(appCtx).edit().putLong(WireGuardManager.KEY_SHARED_STATE_REV, canonicalRev).apply();
                    }
                } else {
                    sSyncPushFail++;
                }
            } catch (Throwable t) {
                sSyncPushFail++;
                WgDiagnosticsLog.handleCriticalCatch("SYNC", "PUSH_STATE_ERR", t);
            }
        });
    }

    @SuppressWarnings("deprecation")
    static void publishWorldReadableSyncBundle(Context appCtx) {
        if (appCtx == null || !"org.telegram.wgplus.module".equals(appCtx.getPackageName())) {
            return;
        }
        final String fullJson = exportSharedSyncBundleJson(appCtx, true);
        final String safeMetadataJson = exportSharedSyncBundleJson(appCtx, false);
        try {
            // Never write PrivateKey/PresharedKey into MODE_WORLD_READABLE storage;
            // secrets sync exclusively over authenticated Binder IPC and 0600 UID-owned mirrors.
            SharedPreferences sp = appCtx.getSharedPreferences("wg_plus_xshared_sync", Context.MODE_WORLD_READABLE);
            sp.edit().putString("bundle_json", safeMetadataJson).apply();
        } catch (SecurityException ignored) {
            // MODE_WORLD_READABLE is only allowed when LSPosed/Vector hooks ContextImpl for this module
        } catch (Throwable ignored) {
        }
        mirrorSyncBundleToClientsAsync(appCtx, fullJson);
    }

    static String readEncryptedPrefSecret(Context context, SharedPreferences sp, String key) {
        if (sp == null || key == null) {
            return "";
        }
        if (context != null) {
            WgKeystoreCrypto.init(context);
        }
        String stored = sp.getString(key, "");
        if (stored == null || stored.isEmpty()) {
            return "";
        }
        String dec = WgKeystoreCrypto.decrypt(stored);
        return dec != null ? dec : "";
    }

    static void putEncryptedPrefSecret(Context context, SharedPreferences.Editor ed, String key, String plain) {
        if (ed == null || key == null) {
            return;
        }
        if (context != null) {
            WgKeystoreCrypto.init(context);
        }
        ed.putString(key, plain == null || plain.isEmpty() ? "" : WgKeystoreCrypto.encrypt(plain));
    }

    private static String b64EncodeMirror(byte[] data) {
        try {
            String enc = Base64.encodeToString(data, Base64.NO_WRAP);
            if (enc != null) {
                return enc;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> b64 = Class.forName("java.util.Base64");
            Object enc = b64.getMethod("getEncoder").invoke(null);
            return (String) enc.getClass().getMethod("encodeToString", byte[].class).invoke(enc, (Object) data);
        } catch (Throwable t) {
            throw new IllegalStateException("Base64 encode unavailable", t);
        }
    }

    private static byte[] b64DecodeMirror(String raw) {
        try {
            byte[] dec = Base64.decode(raw, Base64.NO_WRAP);
            if (dec != null) {
                return dec;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> b64 = Class.forName("java.util.Base64");
            Object dec = b64.getMethod("getDecoder").invoke(null);
            return (byte[]) dec.getClass().getMethod("decode", String.class).invoke(dec, raw);
        } catch (Throwable t) {
            throw new IllegalStateException("Base64 decode unavailable", t);
        }
    }

    static byte[] deriveClientMirrorKey(byte[] masterKey32, String targetPkg) throws Exception {
        if (masterKey32 == null || masterKey32.length != 32 || targetPkg == null || targetPkg.isEmpty()) {
            throw new IllegalArgumentException("valid 32-byte master key and targetPkg required");
        }
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(("wgplus-mirror-kdf-v1|" + targetPkg + "|").getBytes(StandardCharsets.UTF_8));
        sha.update(masterKey32);
        return sha.digest();
    }

    static String encryptMirrorEnvelope(String plainJson, String targetPkg, byte[] clientKey32) throws Exception {
        if (plainJson == null || plainJson.isEmpty() || targetPkg == null || targetPkg.isEmpty()
                || clientKey32 == null || clientKey32.length != 32) {
            throw new IllegalArgumentException("invalid mirror encryption arguments");
        }
        byte[] iv = new byte[12];
        MIRROR_RNG.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(clientKey32, "AES"), new GCMParameterSpec(MIRROR_GCM_TAG_BITS, iv));
        cipher.updateAAD(("wgplus-mirror-v1|" + targetPkg).getBytes(StandardCharsets.UTF_8));
        byte[] ct = cipher.doFinal(plainJson.getBytes(StandardCharsets.UTF_8));
        return MIRROR_ENC_PREFIX + b64EncodeMirror(iv) + ":" + b64EncodeMirror(ct);
    }

    static String decryptMirrorEnvelope(String rawContent, String targetPkg, byte[] clientKey32) {
        if (rawContent == null || rawContent.isEmpty()) {
            return "";
        }
        if (rawContent.startsWith("{")) {
            return rawContent;
        }
        if (!rawContent.startsWith(MIRROR_ENC_PREFIX) || targetPkg == null || targetPkg.isEmpty()
                || clientKey32 == null || clientKey32.length != 32) {
            return "";
        }
        try {
            String body = rawContent.substring(MIRROR_ENC_PREFIX.length());
            int sep = body.indexOf(':');
            if (sep <= 0 || sep >= body.length() - 1) {
                return "";
            }
            byte[] iv = b64DecodeMirror(body.substring(0, sep));
            byte[] ct = b64DecodeMirror(body.substring(sep + 1));
            if (iv.length != 12 || ct.length < 16) {
                return "";
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(clientKey32, "AES"), new GCMParameterSpec(MIRROR_GCM_TAG_BITS, iv));
            cipher.updateAAD(("wgplus-mirror-v1|" + targetPkg).getBytes(StandardCharsets.UTF_8));
            byte[] plain = cipher.doFinal(ct);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }

    static byte[] getOrCreateMasterMirrorKey(Context appCtx) {
        WgKeystoreCrypto.init(appCtx);
        SharedPreferences sp = WireGuardManager.getPrefs(appCtx);
        String enc = sp.getString(KEY_MIRROR_MASTER_KEY_ENC, "");
        if (enc != null && !enc.isEmpty()) {
            try {
                String b64 = WgKeystoreCrypto.decrypt(enc);
                if (b64 != null && !b64.isEmpty()) {
                    byte[] decoded = b64DecodeMirror(b64);
                    if (decoded.length == 32) {
                        return decoded;
                    }
                }
            } catch (Throwable ignored) {
            }
            if (WgKeystoreCrypto.isEncryptedValue(enc)) {
                // Transient Keystore/decrypt failure: do NOT overwrite existing master key.
                return null;
            }
        }
        byte[] fresh = new byte[32];
        MIRROR_RNG.nextBytes(fresh);
        String b64 = b64EncodeMirror(fresh);
        sp.edit().putString(KEY_MIRROR_MASTER_KEY_ENC, WgKeystoreCrypto.encrypt(b64)).apply();
        return fresh;
    }

    private static void mirrorSyncBundleToClientsAsync(final Context appCtx, final String json) {
        if (appCtx == null || json == null || json.isEmpty() || !"org.telegram.wgplus.module".equals(appCtx.getPackageName())) {
            return;
        }
        WireGuardManager.SYNC_EXEC.execute(() -> {
            byte[] masterKey = null;
            try {
                if (!PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                    if (PrivilegeBridge.isRootAvailablePassive(appCtx) || PrivilegeBridge.hasRootBinaryOnDisk()) {
                        PrivilegeBridge.bootstrapStandaloneDaemonAsync(
                                appCtx,
                                ContinuityBridgeManager.collectActiveContinuityTargetsAndModule(appCtx)
                        );
                        // Wait briefly for daemon registration on cold boot/first sync before writing mirrors.
                        for (int i = 0; i < 8 && !PrivilegeBridge.isStandaloneDaemonAlive(appCtx); i++) {
                            try {
                                Thread.sleep(150L);
                            } catch (InterruptedException ignored) {
                                break;
                            }
                        }
                    }
                    if (!PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                        WgMirrorDiagnostics.logSkip(WgMirrorDiagnostics.REASON_DAEMON_DEAD, "");
                        return;
                    }
                }
                List<String> targets = ContinuityBridgeManager.getInstalledTargetPackages(appCtx);
                if (targets == null || targets.isEmpty()) {
                    WgMirrorDiagnostics.logSkip(WgMirrorDiagnostics.REASON_NO_TARGETS, "");
                    return;
                }
                masterKey = getOrCreateMasterMirrorKey(appCtx);
                if (masterKey == null) {
                    WgMirrorDiagnostics.logSkip(WgMirrorDiagnostics.REASON_NO_MASTER_KEY, "");
                    return;
                }
                PackageManager pm = appCtx.getPackageManager();
                for (String pkg : targets) {
                    if (pkg == null || !pkg.matches("[a-zA-Z0-9._]+") || "org.telegram.wgplus.module".equals(pkg)) {
                        continue;
                    }
                    // Never write private keys / SOCKS secrets into unapproved or tampered client sandboxes.
                    if (pm != null && !KeepaliveStatusProvider.verifyPackageSigningTrust(appCtx, pm, pkg)) {
                        WgMirrorDiagnostics.logSkip(WgMirrorDiagnostics.REASON_UNTRUSTED_PKG, pkg);
                        continue;
                    }
                    int uid;
                    String dataDir = "/data/data/" + pkg;
                    try {
                        android.content.pm.ApplicationInfo ai = appCtx.getPackageManager().getApplicationInfo(pkg, 0);
                        uid = ai.uid;
                        if (ai.dataDir != null && ai.dataDir.startsWith("/data/") && DaemonProcessHelper.isSafeToken(ai.dataDir.replace('/', '_'))) {
                            dataDir = ai.dataDir;
                        }
                    } catch (Throwable ignored) {
                        WgMirrorDiagnostics.logSkip(WgMirrorDiagnostics.REASON_APP_INFO_ERR, pkg);
                        continue;
                    }
                    byte[] clientKey = null;
                    try {
                        clientKey = deriveClientMirrorKey(masterKey, pkg);
                        String keyPath = dataDir + "/no_backup/" + MIRROR_KEY_FILENAME;
                        boolean keyOk = PrivilegeBridge.writeFileViaDaemon(appCtx, keyPath, uid, uid, 0600, clientKey, 4000);
                        if (!keyOk) {
                            WgMirrorDiagnostics.logSkip(WgMirrorDiagnostics.REASON_KEY_WRITE_FAIL, pkg);
                            continue;
                        }
                        String envelope = encryptMirrorEnvelope(json, pkg, clientKey);
                        String dataPath = dataDir + "/files/" + MIRROR_DATA_FILENAME;
                        boolean dataOk = PrivilegeBridge.writeFileViaDaemon(
                                appCtx,
                                dataPath,
                                uid,
                                uid,
                                0600,
                                envelope.getBytes(StandardCharsets.UTF_8),
                                4000
                        );
                        if (!dataOk) {
                            WgMirrorDiagnostics.logSkip("data_write_fail", pkg);
                        }
                    } finally {
                        if (clientKey != null) {
                            Arrays.fill(clientKey, (byte) 0);
                        }
                    }
                }
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("SYNC", "MIRROR_CLIENTS_ERR", t);
            } finally {
                if (masterKey != null) {
                    Arrays.fill(masterKey, (byte) 0);
                }
            }
        });
    }

    private static volatile boolean sXSharedPrefsUnavailable = false;

    private static String readSyncBundleFromLocalMirrorFile(Context appCtx) {
        if (appCtx == null) {
            return "";
        }
        try {
            File file = new File(appCtx.getFilesDir(), MIRROR_DATA_FILENAME);
            if (!file.isFile() || file.length() <= 0 || file.length() > 1_048_576L) {
                return "";
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (FileInputStream in = new FileInputStream(file)) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            String raw = out.toString(StandardCharsets.UTF_8.name());
            if (raw.startsWith(MIRROR_ENC_PREFIX)) {
                File noBackup = Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP
                        ? appCtx.getNoBackupFilesDir()
                        : new File(appCtx.getFilesDir().getParentFile(), "no_backup");
                File keyFile = noBackup != null ? new File(noBackup, MIRROR_KEY_FILENAME) : null;
                if (keyFile == null || !keyFile.isFile() || keyFile.length() != 32L) {
                    return "";
                }
                byte[] keyBytes = new byte[32];
                try (FileInputStream kin = new FileInputStream(keyFile)) {
                    int off = 0;
                    while (off < 32) {
                        int r = kin.read(keyBytes, off, 32 - off);
                        if (r <= 0) {
                            break;
                        }
                        off += r;
                    }
                    if (off != 32) {
                        return "";
                    }
                    return decryptMirrorEnvelope(raw, appCtx.getPackageName(), keyBytes);
                } finally {
                    Arrays.fill(keyBytes, (byte) 0);
                }
            }
            if (raw.startsWith("{")) {
                return raw;
            }
            return "";
        } catch (Throwable t) {
            WgDiagnosticsLog.record("SYNC", "MIRROR_READ_WARN", t.getClass().getSimpleName());
            return "";
        }
    }

    private static String readSyncBundleFromXSharedPrefs() {
        if (sXSharedPrefsUnavailable) {
            return "";
        }
        try {
            ClassLoader xposedCl = XposedBridge.class.getClassLoader();
            Class<?> xspClass = xposedCl != null
                    ? xposedCl.loadClass("de.robv.android.xposed.XSharedPreferences")
                    : Class.forName("de.robv.android.xposed.XSharedPreferences");
            Object xsp = xspClass.getConstructor(String.class, String.class)
                    .newInstance("org.telegram.wgplus.module", "wg_plus_xshared_sync");
            try {
                xspClass.getMethod("reload").invoke(xsp);
            } catch (Throwable ignored) {
            }
            Object val = xspClass.getMethod("getString", String.class, String.class)
                    .invoke(xsp, "bundle_json", "");
            return val instanceof String ? (String) val : "";
        } catch (Throwable t) {
            sXSharedPrefsUnavailable = true;
            WgDiagnosticsLog.record("SYNC", "XSHARED_UNAVAIL", t.getClass().getSimpleName());
            return "";
        }
    }

    static void reportHookActiveToProvider(Context context, String hostPkg) {
        if (context == null || hostPkg == null || hostPkg.isEmpty()) {
            return;
        }
        try {
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            Bundle extras = new Bundle();
            try {
                PackageInfo pi = appCtx.getPackageManager().getPackageInfo(hostPkg, 0);
                if (pi != null && pi.versionName != null) {
                    extras.putString("host_ver", pi.versionName);
                }
            } catch (Throwable ignored) {
            }
            extras.putString("mode", WireGuardManager.detectInjectionMode(appCtx));
            boolean localUp = false;
            int localPort = 0;
            try {
                if (NativeBridgeLoader.isLoaded() && Wgbridge.isRunning()) {
                    localUp = true;
                    localPort = (int) Wgbridge.getActivePort();
                }
            } catch (Throwable ignored) {
            }
            WireGuardManager.SharedHubSnapshot hub = WireGuardManager.sSharedHub;
            int effPort = localPort > 0 ? localPort : (hub.port > 0 ? hub.port : WireGuardManager.sLastBoundPort);
            boolean running = localUp || hub.port > 0;
            String role = localUp
                    ? (hub.isOwner ? "shared_owner" : "local_owner")
                    : (hub.port > 0 ? "shared_client" : "standby");
            extras.putInt("port", effPort);
            extras.putBoolean("running", running);
            extras.putBoolean("shared", hub.port > 0 && !localUp);
            extras.putString("role", role);
            try {
                SharedPreferences sp = WireGuardManager.getPrefs(appCtx);
                boolean wgEnabled = WireGuardManager.isAutoConnectEnabled(appCtx);
                boolean wantsAwake = wgEnabled || WireGuardManager.isKillSwitchEnabled(appCtx) || running;
                extras.putLong("state_rev", sp.getLong(WireGuardManager.KEY_SHARED_STATE_REV, 0L));
                extras.putString("sync_hash", sp.getString(KEY_SHARED_SYNC_HASH, ""));
                extras.putString("sync_src", sLastSyncPullSource);
                extras.putBoolean("speed_boost", WgSpeedBooster.isEnabled(appCtx));
                extras.putBoolean("wg_enabled", wgEnabled);
                extras.putBoolean("wants_awake", wantsAwake);
                List<WireGuardManager.TunnelConfig> profs = WireGuardManager.loadProfiles(appCtx);
                extras.putInt("profile_count", profs != null ? profs.size() : 0);
                WireGuardManager.TunnelConfig activeCfg = WireGuardManager.loadConfig(appCtx);
                if (activeCfg != null && activeCfg.name != null) {
                    String pn = WireGuardManager.safeTrim(activeCfg.name);
                    if (pn.length() > 28) pn = pn.substring(0, 28);
                    extras.putString("active_profile", pn);
                }
                String pass = getActiveSocksPass(appCtx);
                extras.putString("pass_tag", computeShortPassTag(pass));
                extras.putBoolean("binding_ok", WireGuardManager.sLastBoundPort > 0 && Boolean.TRUE.equals(WireGuardManager.sLastBoundEnabled));
            } catch (Throwable ignored) {
            }
            if (!"org.telegram.wgplus.module".equals(hostPkg)) {
                String tgState = WireGuardManager.inspectTelegramProxyHealthSummary(appCtx);
                if (tgState != null && !tgState.isEmpty() && !tgState.startsWith("n/a")) {
                    if (tgState.length() > 160) {
                        tgState = tgState.substring(0, 160);
                    }
                    extras.putString("tg_state", tgState);
                }
            }
            List<String> evs = WgDiagnosticsLog.snapshotEvents();
            if (!evs.isEmpty()) {
                String lastEv = evs.get(evs.size() - 1);
                if (lastEv.length() > 140) {
                    lastEv = lastEv.substring(0, 140);
                }
                extras.putString("last_event", lastEv);
            }
            Bundle res = appCtx.getContentResolver().call(
                    WireGuardManager.STATUS_PROVIDER_URI,
                    KeepaliveStatusProvider.METHOD_REPORT_HOOK_ACTIVE,
                    hostPkg,
                    extras
            );
            WireGuardManager.sLastHookHeartbeatMs = SystemClock.elapsedRealtime();
            if (res != null && res.containsKey(KeepaliveStatusProvider.RESULT_EXT_SPEED_CONFLICT)) {
                WgSpeedConflictScanner.updateProviderConflict(
                        res.getBoolean(KeepaliveStatusProvider.RESULT_EXT_SPEED_CONFLICT, false),
                        res.getString(KeepaliveStatusProvider.RESULT_EXT_SPEED_SOURCE, ""),
                        res.getString(KeepaliveStatusProvider.RESULT_EXT_SPEED_PKG, "")
                );
                if (WgSpeedBooster.isExternalConflictActiveIfStale(appCtx) && WgSpeedBooster.isAppInForeground()) {
                    WgSpeedBooster.scheduleReminderIfDue();
                }
            }
            if (res != null) {
                handlePiggybackedRemoteHygiene(appCtx, res);
            }
        } catch (Throwable ignored) {
        }
    }

    static void scheduleHookHeartbeatThrottled(Context context) {
        if (context == null) {
            return;
        }
        String pkg = context.getPackageName();
        if (pkg == null || pkg.isEmpty() || "org.telegram.wgplus.module".equals(pkg)) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (now - WireGuardManager.sLastHookHeartbeatMs < hookHeartbeatIntervalMs(WireGuardManager.sAppInForeground)) {
            return;
        }
        WireGuardManager.sLastHookHeartbeatMs = now;
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        WireGuardManager.SYNC_EXEC.execute(() -> reportHookActiveToProvider(appCtx, pkg));
    }

    static void scheduleHookHeartbeatImmediate(Context context) {
        if (context == null) {
            return;
        }
        String pkg = context.getPackageName();
        if (pkg == null || pkg.isEmpty() || "org.telegram.wgplus.module".equals(pkg)) {
            return;
        }
        WireGuardManager.sLastHookHeartbeatMs = SystemClock.elapsedRealtime();
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        WireGuardManager.SYNC_EXEC.execute(() -> reportHookActiveToProvider(appCtx, pkg));
    }

    static Bundle queryHookStatusFromProvider(Context context) {
        if (context == null || Looper.myLooper() == Looper.getMainLooper()) {
            return null;
        }
        try {
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            return appCtx.getContentResolver().call(
                    WireGuardManager.STATUS_PROVIDER_URI,
                    KeepaliveStatusProvider.METHOD_QUERY_HOOK_STATUS,
                    appCtx.getPackageName(),
                    null
            );
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static final Object REMOTE_HYGIENE_LOCK = new Object();

    static void handlePiggybackedRemoteHygiene(Context context, Bundle b) {
        if (context == null || b == null || Looper.myLooper() == Looper.getMainLooper()) {
            return;
        }
        long reqTs = b.getLong(KeepaliveStatusProvider.RESULT_HYGIENE_REQ_MS, 0L);
        if (reqTs <= 0L) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        synchronized (REMOTE_HYGIENE_LOCK) {
            android.content.SharedPreferences prefs = appCtx.getSharedPreferences(
                    ModuleHygieneManager.HYGIENE_PREFS,
                    Context.MODE_PRIVATE
            );
            if (WireGuardManager.sLastHandledHygieneReqMs <= 0L) {
                WireGuardManager.sLastHandledHygieneReqMs = prefs.getLong(
                        ModuleHygieneManager.KEY_LAST_HANDLED_REMOTE_HYGIENE_MS,
                        0L
                );
            }
            if (reqTs <= WireGuardManager.sLastHandledHygieneReqMs) {
                return;
            }
            WireGuardManager.sLastHandledHygieneReqMs = reqTs;
            prefs.edit().putLong(ModuleHygieneManager.KEY_LAST_HANDLED_REMOTE_HYGIENE_MS, reqTs).apply();
        }
        String reason = b.getString(KeepaliveStatusProvider.RESULT_HYGIENE_REASON, "remote_hygiene");
        if (reason == null || reason.trim().isEmpty()) {
            reason = "remote_hygiene";
        }
        if ("companion_clean_all".equals(reason) || "remote_hygiene".equals(reason)) {
            ModuleHygieneManager.cleanHostAppOnlySafely(appCtx);
            return;
        }
        ModuleHygieneManager.cleanCachesImmediateForTransition(appCtx, reason);
        WireGuardManager.refreshHostTelegramConnections(
                appCtx,
                WgSpeedConflictScanner.getHostClassLoader(),
                reason
        );
    }

    static void pollAndRunRemoteHygieneIfRequested(Context context) {
        pollAndRunRemoteHygieneIfRequested(context, false);
    }

    static void pollAndRunRemoteHygieneIfRequested(Context context, boolean force) {
        if (context == null || Looper.myLooper() == Looper.getMainLooper()) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (!force && now - WireGuardManager.sLastRemoteHygieneCheckMs < 15_000L) {
            return;
        }
        WireGuardManager.sLastRemoteHygieneCheckMs = now;
        try {
            Bundle b = queryHookStatusFromProvider(context);
            handlePiggybackedRemoteHygiene(context, b);
        } catch (Throwable ignored) {
        }
    }

    static void registerProcessSyncObserverIfNeeded(final Context hostCtx, final ClassLoader telegramClassLoader) {
        if (hostCtx == null || sSyncObserverRegistered || "org.telegram.wgplus.module".equals(hostCtx.getPackageName())) {
            return;
        }
        sSyncObserverRegistered = true;
        final Context appCtx = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
        try {
            android.os.Handler h = new android.os.Handler(Looper.getMainLooper());
            final Runnable task = () -> WireGuardManager.SYNC_EXEC.execute(() -> {
                try {
                    if (WgTunnelStateMachine.isBusy()) {
                        return;
                    }
                    boolean pulled = WireGuardManager.syncPullSharedStateFromProvider(appCtx, true);
                    pollAndRunRemoteHygieneIfRequested(appCtx, true);
                    if (WgTunnelStateMachine.isBusy()) {
                        return;
                    }
                    if (pulled && telegramClassLoader != null) {
                        boolean auto = WireGuardManager.isAutoConnectEnabled(appCtx)
                                && !WireGuardManager.isExplicitlyDisconnectedLocally(appCtx);
                        if (auto && !WireGuardManager.isTunnelRunning(appCtx, XposedInit.getModulePath())) {
                            WireGuardManager.startAndBind(appCtx, XposedInit.getModulePath(), telegramClassLoader);
                        } else if (WireGuardManager.isTunnelRunning(appCtx, XposedInit.getModulePath())) {
                            int p = WireGuardManager.getEffectiveProxyPort(appCtx, XposedInit.getModulePath());
                            if (p > 0) {
                                WireGuardManager.postBindTelegramProxy(
                                        appCtx,
                                        telegramClassLoader,
                                        true,
                                        p,
                                        WireGuardManager.isRouteCallsEnabled(appCtx),
                                        false
                                );
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            });
            android.database.ContentObserver observer = new android.database.ContentObserver(h) {
                @Override
                public void onChange(boolean selfChange) {
                    if (isProviderApprovalRequired()) {
                        clearProviderApprovalRequired();
                    }
                    h.removeCallbacks(task);
                    h.postDelayed(task, 200L);
                    long now = SystemClock.elapsedRealtime();
                    if (sLastObserverTakeoverCheckMs > 0L && now >= sLastObserverTakeoverCheckMs
                            && (now - sLastObserverTakeoverCheckMs) < 1_000L) {
                        return;
                    }
                    sLastObserverTakeoverCheckMs = now;
                    WireGuardManager.SYNC_EXEC.execute(() -> {
                        try {
                            if (WireGuardManager.sSharedHub.isOwner || WgTunnelStateMachine.isBusy()) {
                                return;
                            }
                            if (WgSharedHubAndVoip.isUsingSharedHub()
                                    || (WireGuardManager.isAutoConnectEnabled(appCtx)
                                        && !WireGuardManager.isExplicitlyDisconnectedLocally(appCtx))) {
                                WgSharedHubAndVoip.ensureSharedHubResponsiveOrTakeOver(
                                        appCtx, XposedInit.getModulePath(), telegramClassLoader, "sync_observer_change");
                            }
                        } catch (Throwable ignored) {
                        }
                    });
                }
            };
            appCtx.getContentResolver().registerContentObserver(KeepaliveStatusProvider.SYNC_NOTIFY_URI, true, observer);
        } catch (Throwable ignored) {
            sSyncObserverRegistered = false;
        }
    }
}
