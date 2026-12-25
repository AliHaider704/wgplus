package org.telegram.wgplus.module;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.SystemClock;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal, privacy-preserving anonymous usage counter (Option B).
 * Strictly 7 fields / <= 512 B UTF-8, version-rotating SHA-256 installHash,
 * 1-tap opt-out, single-anchor dedup, adaptive nextPingSec (>= 4h), 100% fail-open.
 */
public final class WgUsageCounter {

    public static final String DEFAULT_ENDPOINT_URL = "https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping";
    public static final String COMPANION_PKG = "org.telegram.wgplus.module";
    public static final int SCHEMA_VERSION = 1;
    public static final int MAX_PAYLOAD_BYTES = 512;
    public static final int MAX_RESPONSE_BYTES = 2048;
    public static final long DEFAULT_NEXT_PING_SEC = 21600L; // 6h
    public static final long MIN_NEXT_PING_SEC = 14400L;     // 4h
    public static final long MAX_NEXT_PING_SEC = 86400L;     // 24h
    public static final long BUCKET_SEC = 21600L;            // 6h
    public static final String PREFS_NAME = "wgplus_usage_counter";

    private static final String KEY_OPT_OUT = "opt_out";
    private static final String KEY_INSTALL_SALT = "install_salt";
    private static final String KEY_NEXT_PING_EPOCH_SEC = "next_ping_epoch_sec";
    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 5000;
    private static final int FALLBACK_VERSION_CODE = 30;
    private static final Pattern OS_MAJOR_DIGITS_PATTERN = Pattern.compile("^(\\d{1,3})(?:[._-].*)?$");
    private static final Uri PROVIDER_URI = Uri.parse("content://" + KeepaliveStatusProvider.AUTHORITY);

    private static final Object STATE_LOCK = new Object();
    private static final ExecutorService USAGE_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "wgplus-usage-counter");
        t.setDaemon(true);
        return t;
    });
    private static final ExecutorService USAGE_IPC_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "wgplus-usage-ipc");
        t.setDaemon(true);
        return t;
    });

    private static final AtomicBoolean sInFlight = new AtomicBoolean(false);
    private static volatile long sNextAllowedElapsedMs = 0L;
    private static volatile String sEndpointOverride = null;
    private static volatile Transport sTransportOverride = null;
    private static volatile Clock sClockOverride = null;
    private static volatile SharedPreferences sPrefsOverride = null;

    public enum OptOutState {
        OPTED_IN,
        OPTED_OUT,
        UNKNOWN
    }

    static final class Response {
        final int statusCode;
        final String body;
        final String retryAfter;

        Response(int statusCode, String body, String retryAfter) {
            this.statusCode = statusCode;
            this.body = body != null ? body : "";
            this.retryAfter = retryAfter != null ? retryAfter : "";
        }
    }

    interface Transport {
        Response post(String endpointUrl, byte[] jsonBody) throws Exception;
    }

    interface Clock {
        long nowEpochSec();
        long elapsedMs();
    }

    public interface OptOutStateCallback {
        void onState(OptOutState state);
    }

    private WgUsageCounter() {
    }

    static void setEndpointUrlForTest(String url) {
        sEndpointOverride = url;
    }

    static void setTransportForTest(Transport transport) {
        sTransportOverride = transport;
    }

    static void setClockForTest(Clock clock) {
        sClockOverride = clock;
    }

    static void setPrefsForTest(SharedPreferences prefs) {
        sPrefsOverride = prefs;
    }

    static void resetForTest() {
        synchronized (STATE_LOCK) {
            sEndpointOverride = null;
            sTransportOverride = null;
            sClockOverride = null;
            sPrefsOverride = null;
            sNextAllowedElapsedMs = 0L;
            sInFlight.set(false);
        }
    }

    private static String resolveEndpointUrl() {
        String ov = sEndpointOverride;
        String url = ov != null ? ov : DEFAULT_ENDPOINT_URL;
        return url != null ? url.trim() : "";
    }

    private static long nowEpochSec() {
        Clock c = sClockOverride;
        return c != null ? c.nowEpochSec() : (System.currentTimeMillis() / 1000L);
    }

    private static long nowElapsedMs() {
        Clock c = sClockOverride;
        if (c != null) {
            return c.elapsedMs();
        }
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return System.currentTimeMillis();
        }
    }

    static boolean isHttpsEndpoint(String endpointUrl) {
        if (endpointUrl == null) {
            return false;
        }
        String trimmed = endpointUrl.trim();
        if (!trimmed.toLowerCase(Locale.US).startsWith("https://")) {
            return false;
        }
        try {
            URL u = new URL(trimmed);
            return "https".equalsIgnoreCase(u.getProtocol())
                    && u.getHost() != null
                    && !u.getHost().trim().isEmpty();
        } catch (Throwable ignored) {
            return false;
        }
    }

    static String computeInstallHash(String saltHex, String platform, String appVersion) {
        try {
            String material = "wgplus-usage-v1|"
                    + (saltHex != null ? saltHex : "")
                    + "|" + (platform != null ? platform : "")
                    + "|" + (appVersion != null ? appVersion : "");
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(material.getBytes(StandardCharsets.UTF_8));
            return toLowerHex(digest);
        } catch (Throwable t) {
            throw new IllegalStateException("SHA-256 unavailable", t);
        }
    }

    static String clampOsMajor(String raw, int sdkInt) {
        String candidate = raw != null ? raw.trim() : "";
        if (!candidate.isEmpty()) {
            Matcher m = OS_MAJOR_DIGITS_PATTERN.matcher(candidate);
            if (m.matches()) {
                return m.group(1);
            }
        }
        int safeSdk = sdkInt > 0 ? sdkInt : 0;
        return "api" + safeSdk;
    }

    static long floorBucketTs(long nowEpochSec, long bucketSec) {
        long safeBucket = bucketSec > 0L ? bucketSec : BUCKET_SEC;
        if (nowEpochSec <= 0L) {
            return 0L;
        }
        return (nowEpochSec / safeBucket) * safeBucket;
    }

    static long clampNextPingSec(long rawSec) {
        if (rawSec < MIN_NEXT_PING_SEC) {
            return MIN_NEXT_PING_SEC;
        }
        if (rawSec > MAX_NEXT_PING_SEC) {
            return MAX_NEXT_PING_SEC;
        }
        return rawSec;
    }

    static long parseRetryAfterSec(String retryAfter) {
        if (retryAfter == null) {
            return MIN_NEXT_PING_SEC;
        }
        String trimmed = retryAfter.trim();
        if (trimmed.isEmpty()) {
            return MIN_NEXT_PING_SEC;
        }
        try {
            long sec = Long.parseLong(trimmed);
            return clampNextPingSec(sec);
        } catch (NumberFormatException ignored) {
            return MIN_NEXT_PING_SEC;
        }
    }

    static byte[] buildPayloadJson(
            String installHash,
            String platform,
            String appVersion,
            int versionCode,
            String osMajor,
            long nowEpochSec
    ) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("schemaVersion", SCHEMA_VERSION);
            obj.put("installHash", installHash != null ? installHash : "");
            obj.put("platform", platform != null ? platform : "android");
            obj.put("appVersion", appVersion != null ? appVersion : WgStrings.VERSION_LABEL);
            obj.put("versionCode", versionCode);
            obj.put("osMajor", clampOsMajor(osMajor, Build.VERSION.SDK_INT));
            obj.put("bucketTs", floorBucketTs(nowEpochSec, BUCKET_SEC));
            byte[] bytes = obj.toString().getBytes(StandardCharsets.UTF_8);
            if (bytes.length > MAX_PAYLOAD_BYTES) {
                throw new IllegalArgumentException("usage payload exceeds " + MAX_PAYLOAD_BYTES + " bytes");
            }
            return bytes;
        } catch (IllegalArgumentException iae) {
            throw iae;
        } catch (Throwable t) {
            throw new IllegalStateException("failed to build usage payload", t);
        }
    }

    private static SharedPreferences prefs(Context ctx) {
        SharedPreferences ov = sPrefsOverride;
        if (ov != null) {
            return ov;
        }
        Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        return appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static boolean isOptedOut(Context ctx) {
        if (ctx == null) {
            return false;
        }
        synchronized (STATE_LOCK) {
            try {
                return prefs(ctx).getBoolean(KEY_OPT_OUT, false);
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    public static boolean setOptOut(Context ctx, boolean optOut) {
        if (ctx == null) {
            return false;
        }
        synchronized (STATE_LOCK) {
            try {
                SharedPreferences.Editor ed = prefs(ctx).edit().putBoolean(KEY_OPT_OUT, optOut);
                if (optOut) {
                    ed.remove(KEY_INSTALL_SALT);
                    ed.remove(KEY_NEXT_PING_EPOCH_SEC);
                    sNextAllowedElapsedMs = 0L;
                }
                return ed.commit();
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    public static void maybePingAsync(Context ctx) {
        if (ctx == null) {
            return;
        }
        long elapsed = nowElapsedMs();
        if (sNextAllowedElapsedMs > 0L && elapsed < sNextAllowedElapsedMs) {
            return;
        }
        if (!sInFlight.compareAndSet(false, true)) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        try {
            USAGE_EXEC.execute(() -> {
                try {
                    performPingBlocking(appCtx);
                } catch (Throwable ignored) {
                } finally {
                    sInFlight.set(false);
                }
            });
        } catch (Throwable ignored) {
            sInFlight.set(false);
        }
    }

    static boolean performPingBlocking(Context ctx) {
        if (ctx == null) {
            return false;
        }
        long elapsed = nowElapsedMs();
        if (sNextAllowedElapsedMs > 0L && elapsed < sNextAllowedElapsedMs) {
            return false;
        }
        String endpoint = resolveEndpointUrl();
        if (endpoint.isEmpty()) {
            return false;
        }
        SharedPreferences sp = prefs(ctx);
        long nowSec = nowEpochSec();
        Transport customTransport = sTransportOverride;

        String salt;
        synchronized (STATE_LOCK) {
            if (sp.getBoolean(KEY_OPT_OUT, false)) {
                return false;
            }
            if (customTransport == null && !isHttpsEndpoint(endpoint)) {
                scheduleBackoffLocked(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
                return false;
            }
            long persistedNext = sp.getLong(KEY_NEXT_PING_EPOCH_SEC, 0L);
            if (persistedNext > nowSec) {
                long waitSec = Math.min(persistedNext - nowSec, MAX_NEXT_PING_SEC);
                sNextAllowedElapsedMs = elapsed + (waitSec * 1000L);
                return false;
            }
            salt = ensureInstallSaltLocked(sp);
            if (salt == null) {
                return false;
            }
        }

        String appVersion = resolveAppVersion(ctx);
        int versionCode = resolveVersionCode(ctx);
        String osMajor = clampOsMajor(Build.VERSION.RELEASE, Build.VERSION.SDK_INT);
        String installHash = computeInstallHash(salt, "android", appVersion);
        byte[] payload;
        try {
            payload = buildPayloadJson(installHash, "android", appVersion, versionCode, osMajor, nowSec);
        } catch (Throwable ignored) {
            scheduleBackoff(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
            return false;
        }

        Response resp;
        try {
            if (customTransport != null) {
                resp = customTransport.post(endpoint, payload);
            } else {
                resp = postHttps(endpoint, payload);
            }
        } catch (Throwable ignored) {
            scheduleBackoff(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
            return false;
        }

        if (resp == null) {
            scheduleBackoff(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
            return false;
        }
        if (resp.statusCode == 429) {
            scheduleBackoff(sp, nowSec, elapsed, parseRetryAfterSec(resp.retryAfter));
            return false;
        }
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
            scheduleBackoff(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
            return false;
        }

        long nextPingSec = DEFAULT_NEXT_PING_SEC;
        try {
            JSONObject obj = new JSONObject(resp.body);
            if (obj.has("ok") && !obj.optBoolean("ok", true)) {
                scheduleBackoff(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
                return false;
            }
            if (obj.has("nextPingSec")) {
                nextPingSec = clampNextPingSec(obj.getLong("nextPingSec"));
            }
        } catch (Throwable ignored) {
            scheduleBackoff(sp, nowSec, elapsed, MIN_NEXT_PING_SEC);
            return false;
        }
        return scheduleBackoff(sp, nowSec, elapsed, nextPingSec);
    }

    private static boolean scheduleBackoff(SharedPreferences sp, long nowSec, long elapsedMs, long delaySec) {
        synchronized (STATE_LOCK) {
            return scheduleBackoffLocked(sp, nowSec, elapsedMs, delaySec);
        }
    }

    private static boolean scheduleBackoffLocked(SharedPreferences sp, long nowSec, long elapsedMs, long delaySec) {
        if (sp.getBoolean(KEY_OPT_OUT, false)) {
            return false;
        }
        long safeDelay = clampNextPingSec(delaySec);
        sNextAllowedElapsedMs = elapsedMs + (safeDelay * 1000L);
        try {
            return sp.edit().putLong(KEY_NEXT_PING_EPOCH_SEC, nowSec + safeDelay).commit();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String ensureInstallSaltLocked(SharedPreferences sp) {
        if (sp.getBoolean(KEY_OPT_OUT, false)) {
            return null;
        }
        String existing = sp.getString(KEY_INSTALL_SALT, "");
        if (existing != null && existing.length() == 64) {
            return existing;
        }
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        String hex = toLowerHex(raw);
        if (!sp.edit().putString(KEY_INSTALL_SALT, hex).commit()) {
            return null;
        }
        return hex;
    }

    private static String resolveAppVersion(Context ctx) {
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(COMPANION_PKG, 0);
            if (pi != null && pi.versionName != null && !pi.versionName.trim().isEmpty()) {
                return pi.versionName.trim();
            }
        } catch (Throwable ignored) {
        }
        return WgStrings.VERSION_LABEL;
    }

    @SuppressWarnings("deprecation")
    private static int resolveVersionCode(Context ctx) {
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(COMPANION_PKG, 0);
            if (pi != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    return (int) pi.getLongVersionCode();
                }
                return pi.versionCode;
            }
        } catch (Throwable ignored) {
        }
        return FALLBACK_VERSION_CODE;
    }

    private static Response postHttps(String endpointUrl, byte[] jsonBody) throws Exception {
        if (!isHttpsEndpoint(endpointUrl)) {
            throw new IllegalArgumentException("usage counter endpoint must use https");
        }
        URL url = new URL(endpointUrl);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        try {
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setFixedLengthStreamingMode(jsonBody.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonBody);
                os.flush();
            }
            int code = conn.getResponseCode();
            String retryAfter = conn.getHeaderField("Retry-After");
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String body = readBounded(is, MAX_RESPONSE_BYTES);
            return new Response(code, body, retryAfter);
        } finally {
            conn.disconnect();
        }
    }

    private static String readBounded(InputStream is, int maxBytes) {
        if (is == null) {
            return "";
        }
        try (InputStream in = is; ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[512];
            int total = 0;
            int n;
            while ((n = in.read(buf)) >= 0) {
                int remaining = maxBytes - total;
                if (remaining <= 0) {
                    break;
                }
                int toWrite = Math.min(n, remaining);
                bos.write(buf, 0, toWrite);
                total += toWrite;
                if (total >= maxBytes) {
                    break;
                }
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String toLowerHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static boolean isCompanionProcess(Context ctx) {
        return ctx != null && COMPANION_PKG.equals(ctx.getPackageName());
    }

    static OptOutState parseOptOutFields(boolean hasOptOut, boolean ipcDenied, boolean optOutValue) {
        if (ipcDenied || !hasOptOut) {
            return OptOutState.UNKNOWN;
        }
        return optOutValue ? OptOutState.OPTED_OUT : OptOutState.OPTED_IN;
    }

    static OptOutState parseOptOutBundle(Bundle res) {
        if (res == null) {
            return OptOutState.UNKNOWN;
        }
        return parseOptOutFields(
                res.containsKey(KEY_OPT_OUT),
                res.getBoolean(KeepaliveStatusProvider.RESULT_IPC_DENIED, false),
                res.getBoolean(KEY_OPT_OUT, false)
        );
    }

    public static void requestPingViaProviderAsync(Context ctx) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        if (isCompanionProcess(appCtx)) {
            maybePingAsync(appCtx);
            return;
        }
        try {
            USAGE_IPC_EXEC.execute(() -> {
                try {
                    appCtx.getContentResolver().call(
                            PROVIDER_URI,
                            KeepaliveStatusProvider.METHOD_USAGE_COUNTER_PING,
                            null,
                            null
                    );
                } catch (Throwable ignored) {
                }
            });
        } catch (Throwable ignored) {
        }
    }

    public static OptOutState getOptOutStateAcrossProcesses(Context ctx) {
        if (ctx == null) {
            return OptOutState.UNKNOWN;
        }
        if (isCompanionProcess(ctx)) {
            return isOptedOut(ctx) ? OptOutState.OPTED_OUT : OptOutState.OPTED_IN;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return OptOutState.UNKNOWN;
        }
        try {
            Bundle res = ctx.getContentResolver().call(
                    PROVIDER_URI,
                    KeepaliveStatusProvider.METHOD_USAGE_COUNTER_GET_STATE,
                    null,
                    null
            );
            return parseOptOutBundle(res);
        } catch (Throwable ignored) {
            return OptOutState.UNKNOWN;
        }
    }

    public static OptOutState setOptOutAcrossProcesses(Context ctx, boolean optOut) {
        if (ctx == null) {
            return OptOutState.UNKNOWN;
        }
        if (isCompanionProcess(ctx)) {
            if (!setOptOut(ctx, optOut)) {
                return OptOutState.UNKNOWN;
            }
            return optOut ? OptOutState.OPTED_OUT : OptOutState.OPTED_IN;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return OptOutState.UNKNOWN;
        }
        try {
            Bundle extras = new Bundle();
            extras.putBoolean(KEY_OPT_OUT, optOut);
            Bundle res = ctx.getContentResolver().call(
                    PROVIDER_URI,
                    KeepaliveStatusProvider.METHOD_USAGE_COUNTER_SET_OPT_OUT,
                    null,
                    extras
            );
            return parseOptOutBundle(res);
        } catch (Throwable ignored) {
            return OptOutState.UNKNOWN;
        }
    }

    public static void loadOptOutAcrossProcessesAsync(Context ctx, OptOutStateCallback callback) {
        if (ctx == null || callback == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        USAGE_IPC_EXEC.execute(() -> callback.onState(getOptOutStateAcrossProcesses(appCtx)));
    }

    public static void setOptOutAcrossProcessesAsync(Context ctx, boolean optOut, OptOutStateCallback callback) {
        if (ctx == null) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        USAGE_IPC_EXEC.execute(() -> {
            OptOutState updated = setOptOutAcrossProcesses(appCtx, optOut);
            if (callback != null) {
                callback.onState(updated);
            }
        });
    }
}
