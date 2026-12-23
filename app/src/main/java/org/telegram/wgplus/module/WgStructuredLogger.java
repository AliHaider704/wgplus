package org.telegram.wgplus.module;

import android.app.ActivityManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Looper;
import android.system.Os;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Bounded persistent JSONL structured logger (2x512KB rotation), pre-init uncaught crash
 * recorder, and OS exit/start info collector. All disk I/O executes off the Main Looper.
 */
public final class WgStructuredLogger {
    static final int MAX_LOG_FILE_BYTES = 512 * 1024;
    static final int MAX_ROTATED_FILES = 2;
    static final String ACTIVE_LOG_FILE = "wgplus_diag.0.jsonl";
    static final String BACKUP_LOG_FILE = "wgplus_diag.1.jsonl";
    static final String LAST_CRASH_FILE = "last_crash.txt";
    static final String LOG_DIR_NAME = "wg_logs";
    static final String KEY_LAST_UNCAUGHT_CRASH = "wg_last_uncaught_crash";

    private static final Object FILE_LOCK = new Object();
    private static final Object CRASH_TELEMETRY_LOCK = new Object();
    private static final AtomicBoolean CRASH_HANDLER_INSTALLED = new AtomicBoolean(false);
    private static final AtomicBoolean INIT_RECOVERY_DISPATCHED = new AtomicBoolean(false);

    interface CrashTelemetrySink {
        void report(String apkPath, String summary);
    }

    private static final Pattern BEARER_RE = Pattern.compile("(?i)(Bearer\\s+)[A-Za-z0-9._~+/=-]{8,}");
    private static final Pattern JWT_RE = Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}\\b");
    private static final Pattern EMAIL_RE = Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");

    private static final ThreadPoolExecutor LOG_EXEC = new ThreadPoolExecutor(
            1,
            1,
            30L,
            TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(512),
            r -> {
                Thread t = new Thread(r, "wgplus-struct-log");
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.DiscardOldestPolicy()
    );

    private static volatile Context sAppCtx;
    private static volatile String sModuleApkPath;
    private static volatile String sPendingCrashTelemetry = "";
    private static volatile String sCachedOsExitSummary = "";
    static volatile File sLogDirOverrideForTest = null;

    private WgStructuredLogger() {
    }

    static String redactForDisk(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = WgDiagnosticsLog.redactForDisk(raw);
        s = BEARER_RE.matcher(s).replaceAll("$1[REDACTED]");
        s = JWT_RE.matcher(s).replaceAll("[JWT_REDACTED]");
        s = EMAIL_RE.matcher(s).replaceAll("[EMAIL_REDACTED]");
        return s;
    }

    static String getCachedOsExitSummary() {
        return sCachedOsExitSummary;
    }

    private static boolean isOnMainLooper() {
        try {
            Looper my = Looper.myLooper();
            Looper main = Looper.getMainLooper();
            return my != null && my == main;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static File resolveLogDir(Context ctx) {
        File override = sLogDirOverrideForTest;
        if (override != null) {
            return override;
        }
        if (ctx == null) {
            return null;
        }
        try {
            File base = Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP
                    ? ctx.getNoBackupFilesDir()
                    : ctx.getFilesDir();
            if (base == null) {
                return null;
            }
            return new File(base, LOG_DIR_NAME);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void ensureDir0700(File dir) {
        if (dir == null) {
            return;
        }
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            try {
                Os.chmod(dir.getAbsolutePath(), 0700);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void chmod0600Quiet(File file) {
        if (file == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            try {
                Os.chmod(file.getAbsolutePath(), 0600);
                return;
            } catch (Throwable ignored) {
            }
        }
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(false, false);
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(true, true);
        //noinspection ResultOfMethodCallIgnored
        file.setWritable(false, false);
        //noinspection ResultOfMethodCallIgnored
        file.setWritable(true, true);
    }

    /**
     * Zero-disk-I/O Main-Looper-safe pre-init crash capture entrypoint.
     * Safe to invoke first inside KeepaliveStatusProvider.onCreate().
     */
    public static void installPreInitCrashCapture(Context context) {
        installCrashRecorder(context, null);
    }

    public static void installCrashRecorder(final Context context, final String moduleApkPath) {
        if (context == null) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        sAppCtx = appCtx;
        String effApk = moduleApkPath;
        if (effApk == null || effApk.isEmpty()) {
            try {
                if (appCtx.getApplicationInfo() != null && appCtx.getApplicationInfo().sourceDir != null) {
                    effApk = appCtx.getApplicationInfo().sourceDir;
                }
            } catch (Throwable ignored) {
            }
        }
        if (effApk != null && !effApk.isEmpty()) {
            sModuleApkPath = effApk;
        }
        if (CRASH_HANDLER_INSTALLED.compareAndSet(false, true)) {
            final Thread.UncaughtExceptionHandler prev = Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
                try {
                    if (mentionsModuleOrBridge(throwable)) {
                        String tName = thread != null ? thread.getName() : "unknown";
                        String summary = redactForDisk(
                                "[" + WgDiagnosticsLog.formatUtcNow() + "] [UNCAUGHT/" + tName + "] "
                                        + WgDiagnosticsLog.sanitizeReportText(formatThrowableSummary(throwable), 2400)
                        );
                        File logDir = resolveLogDir(sAppCtx);
                        if (logDir != null) {
                            writeLastCrashToDir(logDir, summary);
                        }
                        try {
                            WireGuardManager.getPrefs(sAppCtx).edit()
                                    .putString(KEY_LAST_UNCAUGHT_CRASH, summary)
                                    .commit();
                        } catch (Throwable ignored) {
                        }
                    }
                } catch (Throwable ignored) {
                }
                if (prev != null) {
                    prev.uncaughtException(thread, throwable);
                }
            });
        }
        if (INIT_RECOVERY_DISPATCHED.compareAndSet(false, true)) {
            final String initApk = sModuleApkPath;
            Thread recoverThread = new Thread(() -> initAndRecoverAsync(appCtx, initApk), "wgplus-crash-recover");
            recoverThread.setDaemon(true);
            recoverThread.start();
        } else if (effApk != null && !effApk.isEmpty()) {
            final String flushApk = effApk;
            final CrashTelemetrySink realSink = (apk, msg) -> WgTelemetryReporter.reportAnomalyAsync(appCtx, apk, "UNCAUGHT_MODULE_CRASH", msg);
            Thread flushThread = new Thread(() -> flushPendingCrashTelemetry(flushApk, realSink), "wgplus-crash-flush");
            flushThread.setDaemon(true);
            flushThread.start();
        }
    }

    static void resetPendingCrashTelemetryForTest() {
        synchronized (CRASH_TELEMETRY_LOCK) {
            sPendingCrashTelemetry = "";
        }
    }

    static void handleRecoveredCrash(String recovered, String moduleApkPath, CrashTelemetrySink sink) {
        if (recovered == null || recovered.isEmpty()) {
            return;
        }
        String clean = redactForDisk(recovered);
        synchronized (CRASH_TELEMETRY_LOCK) {
            if (moduleApkPath != null && !moduleApkPath.isEmpty()) {
                sPendingCrashTelemetry = "";
                if (sink != null) {
                    sink.report(moduleApkPath, clean);
                }
            } else {
                sPendingCrashTelemetry = clean;
            }
        }
    }

    static boolean flushPendingCrashTelemetry(String moduleApkPath, CrashTelemetrySink sink) {
        if (moduleApkPath == null || moduleApkPath.isEmpty()) {
            return false;
        }
        String toSend;
        synchronized (CRASH_TELEMETRY_LOCK) {
            if (sPendingCrashTelemetry == null || sPendingCrashTelemetry.isEmpty()) {
                return false;
            }
            toSend = sPendingCrashTelemetry;
            sPendingCrashTelemetry = "";
        }
        if (sink != null) {
            sink.report(moduleApkPath, toSend);
        }
        return true;
    }

    static void writeLastCrashToDir(File logDir, String summary) {
        if (logDir == null || summary == null || summary.isEmpty()) {
            return;
        }
        String clean = redactForDisk(summary);
        synchronized (FILE_LOCK) {
            try {
                ensureDir0700(logDir);
                File crashFile = new File(logDir, LAST_CRASH_FILE);
                byte[] bytes = clean.getBytes(StandardCharsets.UTF_8);
                WgKeystoreCrypto.writeFileAtomic0600(crashFile, bytes);
            } catch (Throwable ignored) {
            }
        }
    }

    static String consumeLastCrashFromDir(File logDir) {
        if (logDir == null) {
            return "";
        }
        synchronized (FILE_LOCK) {
            File crashFile = new File(logDir, LAST_CRASH_FILE);
            if (!crashFile.isFile() || crashFile.length() <= 0L) {
                return "";
            }
            byte[] buf = new byte[(int) Math.min(crashFile.length(), 8192L)];
            int off = 0;
            try (FileInputStream in = new FileInputStream(crashFile)) {
                while (off < buf.length) {
                    int r = in.read(buf, off, buf.length - off);
                    if (r <= 0) {
                        break;
                    }
                    off += r;
                }
            } catch (Throwable ignored) {
                try {
                    //noinspection ResultOfMethodCallIgnored
                    crashFile.delete();
                } catch (Throwable ignored2) {
                }
                return "";
            }
            //noinspection ResultOfMethodCallIgnored
            crashFile.delete();
            return redactForDisk(new String(buf, 0, off, StandardCharsets.UTF_8));
        }
    }

    private static void initAndRecoverAsync(Context appCtx, String moduleApkPath) {
        try {
            File logDir = resolveLogDir(appCtx);
            if (logDir != null) {
                ensureDir0700(logDir);
            }
            String recovered = consumeLastCrashFromDir(logDir);
            try {
                SharedPreferences sp = WireGuardManager.getPrefs(appCtx);
                String prefCrash = sp.getString(KEY_LAST_UNCAUGHT_CRASH, "");
                if (prefCrash != null && !prefCrash.isEmpty()) {
                    sp.edit().remove(KEY_LAST_UNCAUGHT_CRASH).apply();
                    if (recovered.isEmpty()) {
                        recovered = redactForDisk(prefCrash);
                    }
                }
            } catch (Throwable ignored) {
            }
            if (!recovered.isEmpty()) {
                WgDiagnosticsLog.appendRecoveredCrash(recovered);
                String effectiveApk = (moduleApkPath != null && !moduleApkPath.isEmpty()) ? moduleApkPath : sModuleApkPath;
                handleRecoveredCrash(
                        recovered,
                        effectiveApk,
                        (apk, msg) -> WgTelemetryReporter.reportAnomalyAsync(appCtx, apk, "UNCAUGHT_MODULE_CRASH", msg)
                );
            }
            captureOsExitAndStartSummary(appCtx);
        } catch (Throwable ignored) {
        }
    }

    static String exitReasonLabel(int reason) {
        switch (reason) {
            case 1: return "EXIT_SELF";
            case 2: return "SIGNALED";
            case 3: return "LOW_MEMORY";
            case 4: return "APP_CRASH";
            case 5: return "APP_CRASH_NATIVE";
            case 6: return "ANR";
            case 7: return "INITIALIZATION_FAILURE";
            case 8: return "PERMISSION_CHANGE";
            case 9: return "EXCESSIVE_RESOURCE_USAGE";
            case 10: return "USER_REQUESTED";
            case 11: return "USER_STOPPED";
            case 12: return "DEPENDENCY_DIED";
            case 13: return "OTHER";
            case 14: return "FREEZER";
            case 15: return "PACKAGE_STATE_CHANGE";
            case 16: return "PACKAGE_UPDATED";
            default: return "REASON_" + reason;
        }
    }

    private static void captureOsExitAndStartSummary(Context appCtx) {
        if (appCtx == null) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
                if (am != null) {
                    Method m = am.getClass().getMethod("getHistoricalProcessExitReasons", String.class, int.class, int.class);
                    @SuppressWarnings("unchecked")
                    List<?> exits = (List<?>) m.invoke(am, appCtx.getPackageName(), 0, 3);
                    if (exits != null && !exits.isEmpty()) {
                        Object latest = exits.get(0);
                        int reason = ((Number) latest.getClass().getMethod("getReason").invoke(latest)).intValue();
                        int status = ((Number) latest.getClass().getMethod("getStatus").invoke(latest)).intValue();
                        long ts = ((Number) latest.getClass().getMethod("getTimestamp").invoke(latest)).longValue();
                        String desc = String.valueOf(latest.getClass().getMethod("getDescription").invoke(latest));
                        sb.append("exit=").append(exitReasonLabel(reason))
                                .append("(status=").append(status)
                                .append(",ts=").append(ts);
                        if (desc != null && !desc.isEmpty() && !"null".equals(desc)) {
                            sb.append(",desc=").append(redactForDisk(desc));
                        }
                        sb.append(")");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
                if (am != null) {
                    Method m = am.getClass().getMethod("getHistoricalProcessStartReasons", int.class);
                    @SuppressWarnings("unchecked")
                    List<?> starts = (List<?>) m.invoke(am, 1);
                    if (starts != null && !starts.isEmpty()) {
                        Object s0 = starts.get(0);
                        Object reasonObj = s0.getClass().getMethod("getReason").invoke(s0);
                        Object wasForce = s0.getClass().getMethod("wasForceStopped").invoke(s0);
                        if (sb.length() > 0) {
                            sb.append("; ");
                        }
                        sb.append("startReason=").append(reasonObj).append(",forceStopped=").append(wasForce);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (sb.length() > 0) {
            sCachedOsExitSummary = sb.toString();
        }
    }

    static void appendAsync(String tsUtc, String category, String code, String message, String level) {
        final Context ctx = sAppCtx;
        final File override = sLogDirOverrideForTest;
        if (ctx == null && override == null) {
            return;
        }
        final String cleanTs = redactForDisk(tsUtc != null ? tsUtc : "");
        final String cleanLvl = redactForDisk(level != null ? level : "INFO");
        final String cleanCat = redactForDisk(category != null ? category : "APP");
        final String cleanCode = redactForDisk(code != null ? code : "INFO");
        final String cleanMsg = redactForDisk(message);
        final String jsonLine;
        try {
            JSONObject obj = new JSONObject();
            obj.put("ts", cleanTs);
            obj.put("lvl", cleanLvl);
            obj.put("cat", cleanCat);
            obj.put("code", cleanCode);
            obj.put("msg", cleanMsg);
            jsonLine = obj.toString();
        } catch (Throwable ignored) {
            return;
        }
        LOG_EXEC.execute(() -> {
            File dir = resolveLogDir(ctx);
            if (dir != null) {
                appendLineToDirLocked(dir, jsonLine);
            }
        });
    }

    static String capJsonLineToMaxBytes(String jsonLine, int maxBytes) {
        if (jsonLine == null || maxBytes <= 1) {
            return "";
        }
        int contentLimit = maxBytes - 1;
        byte[] raw = jsonLine.getBytes(StandardCharsets.UTF_8);
        if (raw.length <= contentLimit) {
            return jsonLine;
        }
        String suffix = "...\"}";
        int targetBytes = Math.max(0, contentLimit - suffix.getBytes(StandardCharsets.UTF_8).length);
        int end = 0;
        int bytes = 0;
        while (end < jsonLine.length()) {
            int cp = jsonLine.codePointAt(end);
            int cc = Character.charCount(cp);
            int cpb = jsonLine.substring(end, end + cc).getBytes(StandardCharsets.UTF_8).length;
            if (bytes + cpb > targetBytes) {
                break;
            }
            bytes += cpb;
            end += cc;
        }
        return jsonLine.substring(0, end) + suffix;
    }

    static void appendLineToDirLocked(File logDir, String jsonLine) {
        if (logDir == null || jsonLine == null || jsonLine.isEmpty()) {
            return;
        }
        String capped = capJsonLineToMaxBytes(jsonLine, MAX_LOG_FILE_BYTES);
        byte[] lineBytes = (capped + "\n").getBytes(StandardCharsets.UTF_8);
        synchronized (FILE_LOCK) {
            try {
                ensureDir0700(logDir);
                File active = new File(logDir, ACTIVE_LOG_FILE);
                File backup = new File(logDir, BACKUP_LOG_FILE);
                if (active.exists() && active.length() + lineBytes.length > MAX_LOG_FILE_BYTES) {
                    try {
                        Files.move(active.toPath(), backup.toPath(),
                                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                    } catch (Throwable atomicErr) {
                        try {
                            Files.move(active.toPath(), backup.toPath(), StandardCopyOption.REPLACE_EXISTING);
                        } catch (Throwable moveErr) {
                            if (backup.exists()) {
                                //noinspection ResultOfMethodCallIgnored
                                backup.delete();
                            }
                            //noinspection ResultOfMethodCallIgnored
                            active.renameTo(backup);
                        }
                    }
                    chmod0600Quiet(backup);
                }
                try (FileOutputStream fos = new FileOutputStream(active, true)) {
                    fos.write(lineBytes);
                }
                chmod0600Quiet(active);
            } catch (Throwable ignored) {
            }
        }
    }

    static List<String> readRecentPersistedLines(int maxLines) {
        if (maxLines <= 0 || isOnMainLooper()) {
            return Collections.emptyList();
        }
        File dir = resolveLogDir(sAppCtx);
        if (dir == null) {
            return Collections.emptyList();
        }
        return readRecentLinesFromDir(dir, maxLines);
    }

    static List<String> readRecentLinesFromDir(File logDir, int maxLines) {
        if (logDir == null || maxLines <= 0) {
            return Collections.emptyList();
        }
        ArrayList<String> all = new ArrayList<>();
        synchronized (FILE_LOCK) {
            File[] files = new File[]{
                    new File(logDir, BACKUP_LOG_FILE),
                    new File(logDir, ACTIVE_LOG_FILE)
            };
            for (File f : files) {
                if (!f.isFile() || f.length() <= 0L) {
                    continue;
                }
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        if (!line.isEmpty()) {
                            all.add(line);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        if (all.size() <= maxLines) {
            return all;
        }
        return new ArrayList<>(all.subList(all.size() - maxLines, all.size()));
    }

    static String formatThrowableSummary(Throwable t) {
        if (t == null) {
            return "null";
        }
        Throwable cur = t;
        int unwrapHops = 0;
        while (unwrapHops < 3 && cur.getCause() != null
                && (cur instanceof java.lang.reflect.InvocationTargetException
                || cur instanceof java.lang.reflect.UndeclaredThrowableException)) {
            cur = cur.getCause();
            unwrapHops++;
        }
        StringBuilder sb = new StringBuilder();
        int level = 0;
        while (cur != null && level <= 3) {
            if (level > 0) {
                sb.append(" | Caused by: ");
            }
            sb.append(cur.getClass().getName());
            if (cur.getMessage() != null && !cur.getMessage().isEmpty()) {
                sb.append(": ").append(WgDiagnosticsLog.sanitize(cur.getMessage()));
            }
            if (level == 0) {
                int added = 0;
                for (StackTraceElement el : cur.getStackTrace()) {
                    String cn = el.getClassName();
                    if (added < 3 || cn.startsWith("org.telegram.wgplus") || cn.startsWith("wgbridge")) {
                        sb.append(" @ ").append(cn).append(".").append(el.getMethodName())
                                .append(":").append(el.getLineNumber());
                        added++;
                        if (added >= 10) {
                            break;
                        }
                    }
                }
            }
            cur = cur.getCause();
            level++;
        }
        return redactForDisk(sb.toString());
    }

    static boolean mentionsModuleOrBridge(Throwable t) {
        int depth = 0;
        Throwable cur = t;
        while (cur != null && depth < 5) {
            String msg = cur.getMessage();
            if (msg != null && (msg.contains("wgplus") || msg.contains("wgbridge") || msg.contains("libgojni"))) {
                return true;
            }
            for (StackTraceElement el : cur.getStackTrace()) {
                String cn = el.getClassName();
                if (cn.startsWith("org.telegram.wgplus") || cn.startsWith("wgbridge.")) {
                    return true;
                }
            }
            cur = cur.getCause();
            depth++;
        }
        return false;
    }

    static String buildRomTag() {
        StringBuilder sb = new StringBuilder();
        String miui = getSysProp("ro.miui.ui.version.name");
        if (!miui.isEmpty()) {
            sb.append("miui=").append(miui);
        }
        String hyper = getSysProp("ro.mi.os.version.name");
        if (!hyper.isEmpty()) {
            if (sb.length() > 0) sb.append(", ");
            sb.append("hyperOS=").append(hyper);
        }
        String oneUi = getSysProp("ro.build.version.oneui");
        if (!oneUi.isEmpty()) {
            if (sb.length() > 0) sb.append(", ");
            sb.append("oneUI=").append(oneUi);
        }
        return sb.toString();
    }

    static String getSysProp(String key) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Object v = sp.getMethod("get", String.class, String.class).invoke(null, key, "");
            return v instanceof String ? ((String) v).trim() : "";
        } catch (Throwable ignored) {
            return "";
        }
    }
}
