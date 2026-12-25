package org.telegram.wgplus.module;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Fully independent Sovereign Privilege Bridge without any external Shizuku dependency.
 * Coordinates:
 * 1) Direct self-privileged Binder transactions ({@code SET_PROCESS_LIMIT} / {@code WRITE_SECURE_SETTINGS}).
 * 2) Detached loopback-authenticated {@code wgplus_daemon} ({@link DaemonProcessHelper}).
 * 3) Built-in Wireless ADB ({@link WgAdbConnectionManager}) with one-time pairing and dynamic TCP heal.
 * 4) Root kernel boost ({@code su}) when running on a rooted device.
 */
public final class PrivilegeBridge {

    private static final String TAG = "WGPlusPrivilege";
    private static final String DESCRIPTOR_ACTIVITY_MANAGER = "android.app.IActivityManager";

    private static final IBinder sProcessImportanceToken = new Binder();

    private static final String PRIVILEGE_CACHE_PREFS = "wg_plus_privilege_cache";
    private static final String KEY_DAEMON_PORT = "daemon_port";
    private static final String KEY_DAEMON_PID = "daemon_pid";
    private static final String KEY_DAEMON_UID = "daemon_uid";
    private static final String KEY_DAEMON_TOKEN = "daemon_token";
    private static final String KEY_DAEMON_SEEN_MS = "daemon_seen_ms";
    private static final String KEY_ROOT_GRANTED_BOOT = "root_granted_boot";
    private static final String KEY_EXEMPTIONS_BOOT = "exemptions_applied_boot";

    private static final Object ROOT_BOOTSTRAP_LOCK = new Object();
    private static final Object SU_SINGLE_FLIGHT_LOCK = new Object();
    static final long SU_MIN_COOLDOWN_MS = 15_000L;

    interface SuExecutor {
        ShellResult execute(String command, int timeoutMs);
    }

    interface ElapsedClock {
        long nowMs();
    }

    static volatile SuExecutor sSuExecutorForTest = null;
    static volatile ElapsedClock sElapsedClockForTest = null;
    static volatile Boolean sRootBinaryPresentForTest = null;
    static volatile Boolean sSuOnPathForTest = null;

    private static final ExecutorService DAEMON_EXEC = Executors.newSingleThreadExecutor();
    private static volatile IBinder sCachedActivityBinder;
    private static volatile int sCachedSetProcessImportantTx = -1;
    private static volatile int sCachedBootCount = -2;
    private static volatile long sLastRootCheckMs;
    private static volatile boolean sRootProbedOnce;
    private static volatile boolean sLastRootAvailable;
    private static volatile long sLastSuAttemptElapsedMs = -1L;
    private static volatile long sLastDaemonPingMs;
    private static volatile boolean sLastDaemonAlive;
    private static volatile int sLastDaemonUid = -1;
    private static volatile long sLastDaemonLaunchMs;
    private static final ConcurrentHashMap<Integer, Boolean> sLastDaemonImpSent = new ConcurrentHashMap<>();
    private static final AtomicLong sSuInvocations = new AtomicLong(0L);
    private static final AtomicLong sSuCooldownSkips = new AtomicLong(0L);
    private static final AtomicLong sDaemonBootstrapCount = new AtomicLong(0L);
    private static volatile String sLastSuReason = "none";
    private static volatile long sLastSuElapsedMs = 0L;
    private static volatile String sLastDaemonState = "unprobed";

    static void resetForTest(SuExecutor executor, ElapsedClock clock) {
        synchronized (ROOT_BOOTSTRAP_LOCK) {
            synchronized (SU_SINGLE_FLIGHT_LOCK) {
                sSuExecutorForTest = executor;
                sElapsedClockForTest = clock;
                sRootBinaryPresentForTest = null;
                sSuOnPathForTest = null;
                sLastSuAttemptElapsedMs = -1L;
                sSuInvocations.set(0L);
                sSuCooldownSkips.set(0L);
                sLastSuReason = "none";
                sLastSuElapsedMs = 0L;
                sRootProbedOnce = false;
                sLastRootAvailable = false;
                sLastRootCheckMs = 0L;
                sLastDaemonAlive = false;
                sLastDaemonUid = -1;
                sLastDaemonPingMs = 0L;
                sLastDaemonLaunchMs = 0L;
                sDaemonFailCount = 0;
                sLastDaemonImpSent.clear();
            }
        }
    }

    private static long elapsedNowMs() {
        ElapsedClock clock = sElapsedClockForTest;
        if (clock != null) {
            return clock.nowMs();
        }
        return safeElapsedMs();
    }

    private static long safeElapsedMs() {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static String classifyRootReason(String command) {
        if (command == null || command.trim().isEmpty()) {
            return "empty";
        }
        String c = command.trim();
        if ("id".equals(c)) return "probe_id";
        if (c.contains("oom_score_adj")) return "oom_boost";
        if (c.contains("wgplus_daemon") || c.contains("app_process")) return "daemon_or_exempt";
        if (c.contains("appops") || c.contains("deviceidle")) return "exemptions";
        return c.length() > 24 ? c.substring(0, 24) : c;
    }

    public static String getDiagnosticsSummary(Context ctx) {
        long now = elapsedNowMs();
        long suAge = (sLastSuElapsedMs > 0L && now >= sLastSuElapsedMs) ? (now - sLastSuElapsedMs) / 1000L : -1L;
        boolean daemonAlive = sLastDaemonAlive;
        boolean adbPaired = false;
        boolean selfPriv = false;
        boolean secSettings = false;
        if (ctx != null) {
            try {
                daemonAlive = isStandaloneDaemonAlive(ctx);
                adbPaired = BuiltinAdbKeyManager.isPaired(ctx);
                selfPriv = hasSelfProcessLimitPermission(ctx);
                secSettings = hasSelfWriteSecureSettingsPermission(ctx);
            } catch (Throwable ignored) {
            }
        }
        return "suCalls=" + sSuInvocations.get()
                + ", suSkips=" + sSuCooldownSkips.get()
                + ", lastSu=" + sLastSuReason
                + ", lastSuAgeSec=" + suAge
                + ", daemonBootstraps=" + sDaemonBootstrapCount.get()
                + ", daemonAlive=" + daemonAlive
                + ", daemonUid=" + sLastDaemonUid
                + ", daemonState=" + sLastDaemonState
                + ", rootAvail=" + sLastRootAvailable
                + ", selfPriv=" + selfPriv
                + ", secSettings=" + secSettings
                + ", adbPaired=" + adbPaired;
    }

    public static final class ShellResult {
        public final int exitCode;
        public final String output;
        public final boolean ok;

        public ShellResult(int exitCode, String output, boolean ok) {
            this.exitCode = exitCode;
            this.output = output != null ? output : "";
            this.ok = ok;
        }
    }

    private PrivilegeBridge() {
    }

    private static SharedPreferences cachePrefs(Context context) {
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        return appCtx.getSharedPreferences(PRIVILEGE_CACHE_PREFS, Context.MODE_PRIVATE);
    }

    public static boolean hasSelfProcessLimitPermission(Context context) {
        if (context == null) {
            return false;
        }
        try {
            return context.checkSelfPermission("android.permission.SET_PROCESS_LIMIT")
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean hasSelfWriteSecureSettingsPermission(Context context) {
        if (context == null) {
            return false;
        }
        try {
            return context.checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS")
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean selfHealNotificationListener(Context context) {
        if (context == null) {
            return false;
        }
        if (KeepaliveBridgeListenerService.isNotificationListenerEnabled(context)) {
            return true;
        }
        if (!hasSelfWriteSecureSettingsPermission(context)) {
            return false;
        }
        try {
            String targetComp = context.getPackageName() + "/" + KeepaliveBridgeListenerService.class.getName();
            String existing = Settings.Secure.getString(
                    context.getContentResolver(),
                    "enabled_notification_listeners"
            );
            String updated = (existing == null || existing.trim().isEmpty())
                    ? targetComp
                    : existing + ":" + targetComp;
            return Settings.Secure.putString(
                    context.getContentResolver(),
                    "enabled_notification_listeners",
                    updated
            );
        } catch (Throwable t) {
            Log.w(TAG, "selfHealNotificationListener warning: " + t.getMessage());
            return false;
        }
    }

    public static int getBootCount(Context context) {
        if (sCachedBootCount >= 0) {
            return sCachedBootCount;
        }
        if (context == null) {
            return -1;
        }
        try {
            int count = Settings.Global.getInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
            if (count >= 0) {
                sCachedBootCount = count;
            }
            return count;
        } catch (Throwable ignored) {
            return -1;
        }
    }

    public static boolean hasExemptionsAppliedThisBoot(Context context) {
        if (context == null) {
            return false;
        }
        int boot = getBootCount(context);
        if (boot < 0) {
            return false;
        }
        return cachePrefs(context).getInt(KEY_EXEMPTIONS_BOOT, -2) == boot;
    }

    public static void markExemptionsAppliedThisBoot(Context context) {
        if (context == null) {
            return;
        }
        int boot = getBootCount(context);
        if (boot >= 0) {
            cachePrefs(context).edit().putInt(KEY_EXEMPTIONS_BOOT, boot).apply();
        }
    }

    public static boolean hasRootBinaryOnDisk() {
        Boolean testOverride = sRootBinaryPresentForTest;
        if (testOverride != null) {
            return testOverride;
        }
        for (String path : new String[]{
                "/system/bin/su",
                "/system/xbin/su",
                "/sbin/su",
                "/debug_ramdisk/su",
                "/vendor/bin/su",
                "/data/local/tmp/su"
        }) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Passive root status check used by UI renderers and snapshots.
     * NEVER spawns a {@code su} child process or triggers Magisk superuser toasts.
     */
    public static boolean isRootAvailablePassive(Context context) {
        if (sLastDaemonAlive && sLastDaemonUid == 0) {
            return true;
        }
        if (sRootProbedOnce) {
            return sLastRootAvailable;
        }
        if (context != null) {
            int boot = getBootCount(context);
            if (boot >= 0 && cachePrefs(context).getInt(KEY_ROOT_GRANTED_BOOT, -2) == boot) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasSuBinaryAvailable() {
        if (hasRootBinaryOnDisk()) {
            return true;
        }
        Boolean pathOverride = sSuOnPathForTest;
        if (pathOverride != null) {
            return pathOverride;
        }
        ShellResult res = runLocalProcess(new String[]{"/system/bin/sh", "-c", "command -v su"}, 800);
        return res.ok && !res.output.isEmpty();
    }

    private static boolean isOnMainLooper() {
        try {
            Looper my = Looper.myLooper();
            return my != null && my == Looper.getMainLooper();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean hasRootAccess() {
        if (sLastDaemonAlive && sLastDaemonUid == 0) {
            sLastRootAvailable = true;
            sRootProbedOnce = true;
            return true;
        }
        if (sRootProbedOnce) {
            return sLastRootAvailable;
        }
        if (isOnMainLooper()) {
            return sLastRootAvailable;
        }
        synchronized (ROOT_BOOTSTRAP_LOCK) {
            if (sLastDaemonAlive && sLastDaemonUid == 0) {
                sLastRootAvailable = true;
                sRootProbedOnce = true;
                return true;
            }
            if (sRootProbedOnce) {
                return sLastRootAvailable;
            }
            boolean foundBin = hasSuBinaryAvailable();
            boolean rootOk = false;
            if (foundBin) {
                ShellResult idRes = runRootCommand("id", 1500);
                if (idRes.exitCode < 0) {
                    return false;
                }
                rootOk = idRes.ok && idRes.output.contains("uid=0");
            }
            sLastRootAvailable = rootOk;
            sRootProbedOnce = true;
            sLastRootCheckMs = System.currentTimeMillis();
            return rootOk;
        }
    }

    public static boolean isRootAvailableCached() {
        return sLastRootAvailable;
    }

    public static ShellResult runRootCommand(String command, int timeoutMs) {
        if (isOnMainLooper()) {
            return new ShellResult(-1, "main_looper", false);
        }
        synchronized (SU_SINGLE_FLIGHT_LOCK) {
            long now = elapsedNowMs();
            if (sLastSuAttemptElapsedMs >= 0L
                    && now >= sLastSuAttemptElapsedMs
                    && (now - sLastSuAttemptElapsedMs) < SU_MIN_COOLDOWN_MS) {
                sSuCooldownSkips.incrementAndGet();
                return new ShellResult(-3, "su_cooldown", false);
            }
            sLastSuAttemptElapsedMs = now;
            sSuInvocations.incrementAndGet();
            sLastSuReason = classifyRootReason(command);
            sLastSuElapsedMs = now;
            SuExecutor exec = sSuExecutorForTest;
            if (exec != null) {
                return exec.execute(command, timeoutMs);
            }
            return runLocalProcess(new String[]{"su", "-c", command + " 2>&1"}, timeoutMs);
        }
    }

    /**
     * Executes a privileged command strictly via the persistent loopback {@code wgplus_daemon}
     * without ever spawning a new {@code su} child process or triggering Magisk/KernelSU toasts.
     */
    public static boolean writeFileViaDaemon(
            Context context,
            String targetPath,
            int uid,
            int gid,
            int octalMode,
            byte[] payload,
            int timeoutMs
    ) {
        if (context == null || targetPath == null || targetPath.isEmpty()
                || payload == null || payload.length < 1 || payload.length > DaemonProcessHelper.MAX_WRITE_FILE_BYTES
                || uid < 0 || gid < 0
                || (octalMode & 0077) != 0 || octalMode != 0600
                || targetPath.indexOf('\r') >= 0 || targetPath.indexOf('\n') >= 0
                || targetPath.indexOf('\0') >= 0 || targetPath.indexOf(' ') >= 0
                || targetPath.indexOf('\t') >= 0) {
            return false;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return false;
        }
        SharedPreferences p = cachePrefs(context);
        int port = p.getInt(KEY_DAEMON_PORT, -1);
        String token = p.getString(KEY_DAEMON_TOKEN, null);
        if (port <= 0 || token == null || token.isEmpty()) {
            return false;
        }
        String header = token + " WRITE_FILE " + uid + " " + gid + " "
                + Integer.toOctalString(octalMode) + " " + payload.length + " " + targetPath + "\n";
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", port), Math.min(500, Math.max(400, timeoutMs)));
            sock.setSoTimeout(Math.max(400, timeoutMs));
            java.io.OutputStream out = sock.getOutputStream();
            out.write(header.getBytes(StandardCharsets.UTF_8));
            out.write(payload);
            out.flush();
            BufferedReader r = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            String line = r.readLine();
            if (line != null && line.startsWith("OK")) {
                long now = System.currentTimeMillis();
                p.edit().putLong(KEY_DAEMON_SEEN_MS, now).apply();
                sLastDaemonAlive = true;
                sLastDaemonPingMs = now;
                return true;
            }
            return false;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static ShellResult runDaemonOnlyCommand(Context context, String command, int timeoutMs) {
        if (context == null || command == null || command.isEmpty()) {
            return null;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return null;
        }
        if (!isStandaloneDaemonAlive(context)) {
            return null;
        }
        return runCommandViaDaemon(context, command, timeoutMs);
    }

    /**
     * Gracefully shuts down the active {@code wgplus_daemon} via authenticated loopback {@code STOP}
     * and clears cached endpoint credentials so a fresh daemon can be launched from an updated APK.
     */
    public static boolean stopStandaloneDaemon(Context context) {
        if (context == null) {
            return false;
        }
        boolean stopped = false;
        if (Looper.myLooper() != Looper.getMainLooper()) {
            String resp = sendDaemonCommand(context, "STOP", 1200);
            stopped = resp != null && resp.startsWith("OK");
        }
        cachePrefs(context).edit()
                .remove(KEY_DAEMON_PORT)
                .remove(KEY_DAEMON_PID)
                .remove(KEY_DAEMON_UID)
                .remove(KEY_DAEMON_TOKEN)
                .remove(KEY_DAEMON_SEEN_MS)
                .apply();
        sLastDaemonAlive = false;
        sLastDaemonUid = -1;
        sLastDaemonPingMs = 0L;
        sLastDaemonImpSent.clear();
        resetDaemonBootstrapBackoff();
        return stopped;
    }

    public static boolean applyRootKernelBoost(int pid) {
        if (pid <= 0 || !hasRootAccess()) {
            return false;
        }
        String cmd = "echo -800 > /proc/" + pid + "/oom_score_adj 2>/dev/null; "
                + "[ -w /dev/cpuset/foreground/tasks ] && echo " + pid + " > /dev/cpuset/foreground/tasks 2>/dev/null || true";
        return runRootCommand(cmd, 2500).ok;
    }

    private static ShellResult runLocalProcess(String[] argv, int timeoutMs) {
        try {
            ProcessBuilder pb = new ProcessBuilder(argv);
            pb.redirectErrorStream(true);
            java.lang.Process p = pb.start();
            ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try (InputStream is = p.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = is.read(buf)) > 0) {
                        if (outBuf.size() < 32768) {
                            outBuf.write(buf, 0, Math.min(n, 32768 - outBuf.size()));
                        }
                    }
                } catch (Throwable ignored) {
                }
            }, "wgplus-local-io");
            reader.start();
            boolean finished = awaitProcess(p, Math.max(400L, timeoutMs));
            if (!finished) {
                destroyProcess(p);
                return new ShellResult(-2, "timeout", false);
            }
            reader.join(350);
            int code = p.exitValue();
            String text = new String(outBuf.toByteArray(), StandardCharsets.UTF_8).trim();
            return new ShellResult(code, text, code == 0);
        } catch (Throwable t) {
            return new ShellResult(-1, t.getMessage(), false);
        }
    }

    private static boolean awaitProcess(java.lang.Process p, long timeoutMs) throws InterruptedException {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            return p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
        }
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (true) {
            try {
                p.exitValue();
                return true;
            } catch (IllegalThreadStateException ignored) {
            }
            long remainMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime());
            if (remainMs <= 0L) {
                return false;
            }
            Thread.sleep(Math.min(25L, remainMs));
        }
    }

    private static void destroyProcess(java.lang.Process p) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            p.destroyForcibly();
        } else {
            p.destroy();
        }
    }

    public static synchronized String mintOrUpdateDaemonEndpoint(
            Context context,
            int port,
            int pid,
            int uid,
            int txCode,
            String explicitToken
    ) {
        return mintOrUpdateDaemonEndpoint(context, port, pid, uid, txCode, explicitToken, false);
    }

    public static synchronized String mintOrUpdateDaemonEndpoint(
            Context context,
            int port,
            int pid,
            int uid,
            int txCode,
            String explicitToken,
            boolean isRefresh
    ) {
        if (context == null || port <= 0) {
            return "";
        }
        SharedPreferences prefs = cachePrefs(context);
        int prevPort = prefs.getInt(KEY_DAEMON_PORT, -1);
        int prevPid = prefs.getInt(KEY_DAEMON_PID, -1);
        String prevToken = prefs.getString(KEY_DAEMON_TOKEN, "");
        if (isRefresh && prevPid > 0 && pid > 0 && prevPid != pid) {
            return "";
        }
        String resolved = explicitToken != null ? explicitToken.trim() : "";
        if (resolved.isEmpty()) {
            if (prevPort == port && pid > 0 && prevPid == pid && prevToken != null && prevToken.length() == 64) {
                resolved = prevToken;
            } else {
                byte[] raw = new byte[32];
                new SecureRandom().nextBytes(raw);
                StringBuilder sb = new StringBuilder(64);
                for (byte b : raw) {
                    sb.append(String.format(java.util.Locale.US, "%02x", b & 0xff));
                }
                resolved = sb.toString();
            }
        }
        final int oldPortToStop = (!isRefresh && prevPort > 0 && prevPid > 0 && prevPid != pid
                && prevToken != null && !prevToken.isEmpty() && prevPort != port)
                ? prevPort : -1;
        final String oldTokenToStop = oldPortToStop > 0 ? prevToken : "";
        registerDaemonEndpoint(context, port, pid, uid, txCode, resolved);
        if (oldPortToStop > 0 && !oldTokenToStop.isEmpty()) {
            DAEMON_EXEC.execute(() -> sendDirectDaemonStop(oldPortToStop, oldTokenToStop));
        }
        return resolved;
    }

    private static void sendDirectDaemonStop(int port, String token) {
        if (port <= 0 || token == null || token.isEmpty() || Looper.myLooper() == Looper.getMainLooper()) {
            return;
        }
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", port), 400);
            sock.setSoTimeout(400);
            PrintWriter w = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true);
            w.println(token + " STOP");
        } catch (Throwable ignored) {
        }
    }

    public static void registerDaemonEndpoint(
            Context context,
            int port,
            int pid,
            int uid,
            int txCode,
            String token
    ) {
        if (context == null || port <= 0 || token == null || token.isEmpty()) {
            return;
        }
        cachePrefs(context).edit()
                .putInt(KEY_DAEMON_PORT, port)
                .putInt(KEY_DAEMON_PID, pid)
                .putInt(KEY_DAEMON_UID, uid)
                .putString(KEY_DAEMON_TOKEN, token)
                .putLong(KEY_DAEMON_SEEN_MS, System.currentTimeMillis())
                .apply();
        cacheResolvedTxCode(context, txCode);
        sLastDaemonAlive = true;
        sLastDaemonUid = uid;
        sLastDaemonPingMs = System.currentTimeMillis();
        sLastDaemonImpSent.clear();
        if (sLastDaemonAlive) {
            WgSyncAndCreds.migrateLegacyPlaintextMirrorsIfDaemonAliveAsync(context);
        }
    }

    public static void cacheResolvedTxCode(Context context, int txCode) {
        if (txCode <= 0) {
            return;
        }
        sCachedSetProcessImportantTx = txCode;
        if (context != null) {
            cachePrefs(context).edit()
                    .putInt("tx_imp_" + Build.FINGERPRINT, txCode)
                    .apply();
        }
    }

    public static int getLastDaemonUid() {
        return sLastDaemonUid;
    }

    public static boolean isStandaloneDaemonAlive(Context context) {
        if (context == null) {
            return false;
        }
        long now = System.currentTimeMillis();
        if (sLastDaemonAlive && (now - sLastDaemonPingMs) < 15000L) {
            return true;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return sLastDaemonAlive && (now - sLastDaemonPingMs) < 45000L;
        }
        String resp = sendDaemonCommand(context, "PING", 700);
        boolean ok = resp != null && resp.startsWith("OK");
        sLastDaemonAlive = ok;
        sLastDaemonPingMs = System.currentTimeMillis();
        if (ok) {
            int idx = resp.indexOf("uid=");
            if (idx >= 0) {
                try {
                    String tail = resp.substring(idx + 4).split("\\s+")[0];
                    sLastDaemonUid = Integer.parseInt(tail);
                } catch (Throwable ignored) {
                }
            }
        }
        return ok;
    }

    private static String sendDaemonCommand(Context context, String cmdLine, int timeoutMs) {
        if (context == null || Looper.myLooper() == Looper.getMainLooper()) {
            return null;
        }
        SharedPreferences p = cachePrefs(context);
        int port = p.getInt(KEY_DAEMON_PORT, -1);
        String token = p.getString(KEY_DAEMON_TOKEN, null);
        if (port <= 0 || token == null || token.isEmpty()) {
            return null;
        }
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", port), Math.min(500, timeoutMs));
            sock.setSoTimeout(Math.max(400, timeoutMs));
            PrintWriter w = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader r = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            w.println(token + " " + cmdLine);
            String line = r.readLine();
            if (line != null && (line.startsWith("OK") || line.startsWith("EXIT="))) {
                p.edit().putLong(KEY_DAEMON_SEEN_MS, System.currentTimeMillis()).apply();
                sLastDaemonAlive = true;
                sLastDaemonPingMs = System.currentTimeMillis();
            }
            return line;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean installApkStreamViaDaemon(Context context, File apkFile, int timeoutMs) {
        if (context == null || apkFile == null || Looper.myLooper() == Looper.getMainLooper()) {
            return false;
        }
        if (!apkFile.isFile()) {
            return false;
        }
        long len = apkFile.length();
        if (len < 1L || len > DaemonProcessHelper.MAX_INSTALL_STREAM_BYTES) {
            return false;
        }
        SharedPreferences p = cachePrefs(context);
        int port = p.getInt(KEY_DAEMON_PORT, -1);
        String token = p.getString(KEY_DAEMON_TOKEN, null);
        if (port <= 0 || token == null || token.isEmpty()) {
            return false;
        }
        int effTimeout = Math.max(15_000, timeoutMs);
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", port), 1500);
            sock.setSoTimeout(effTimeout);
            OutputStream rawOut = sock.getOutputStream();
            String header = token + " INSTALL_STREAM " + len + "\n";
            rawOut.write(header.getBytes(StandardCharsets.UTF_8));
            java.io.FileDescriptor rawFd = null;
            FileInputStream fis;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                try {
                    rawFd = android.system.Os.open(
                            apkFile.getAbsolutePath(),
                            android.system.OsConstants.O_RDONLY | android.system.OsConstants.O_NOFOLLOW,
                            0
                    );
                    fis = new FileInputStream(rawFd);
                    rawFd = null;
                } catch (Throwable t) {
                    if (rawFd != null) {
                        try {
                            android.system.Os.close(rawFd);
                        } catch (Throwable ignored) {
                        }
                    }
                    return false;
                }
            } else {
                fis = new FileInputStream(apkFile);
            }
            try (FileInputStream in = fis) {
                byte[] buf = new byte[16 * 1024];
                long sent = 0L;
                int n;
                while ((n = in.read(buf)) > 0) {
                    sent += n;
                    if (sent > len) {
                        return false;
                    }
                    rawOut.write(buf, 0, n);
                }
                if (sent != len) {
                    return false;
                }
            }
            rawOut.flush();
            BufferedReader r = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            String resp = r.readLine();
            return "OK".equals(resp != null ? resp.trim() : "");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static ShellResult runCommandViaDaemon(Context context, String command, int timeoutMs) {
        String b64 = Base64.encodeToString(command.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
        String resp = sendDaemonCommand(context, "SH_B64 " + b64, timeoutMs);
        if (resp == null || !resp.startsWith("EXIT=")) {
            return null;
        }
        int sp = resp.indexOf(' ');
        int code = -1;
        String output = "";
        try {
            String codeStr = sp > 5 ? resp.substring(5, sp) : resp.substring(5);
            code = Integer.parseInt(codeStr.trim());
            if (sp > 5 && sp + 1 < resp.length()) {
                byte[] decoded = Base64.decode(resp.substring(sp + 1).trim(), Base64.NO_WRAP);
                output = new String(decoded, StandardCharsets.UTF_8).trim();
            }
        } catch (Throwable ignored) {
        }
        return new ShellResult(code, output, code == 0);
    }

    static String buildDaemonLaunchCommand(Context context, List<String> targets) {
        if (context == null || context.getApplicationInfo() == null) {
            return "";
        }
        String apkPath = context.getApplicationInfo().sourceDir;
        if (apkPath == null || apkPath.isEmpty()) {
            return "";
        }
        StringBuilder csv = new StringBuilder();
        String modulePkg = context.getPackageName();
        if (targets != null) {
            for (String t : targets) {
                if (DaemonProcessHelper.isSafeToken(t)
                        && !"NONE".equalsIgnoreCase(t)
                        && !t.equals(modulePkg)) {
                    if (csv.length() > 0) {
                        csv.append(',');
                    }
                    csv.append(t);
                }
            }
        }
        String targetArg = csv.length() > 0 ? csv.toString() : "NONE";
        String quotedApk = DaemonProcessHelper.shellQuoteSingle(apkPath);
        if (quotedApk.isEmpty() || !DaemonProcessHelper.isSafeToken(modulePkg)) {
            return "";
        }
        return "for p in $(pidof wgplus_daemon 2>/dev/null); do [ \"$p\" != \"$$\" ] && kill -TERM \"$p\" 2>/dev/null || true; done; "
                + "setsid /system/bin/env CLASSPATH=" + quotedApk
                + " /system/bin/app_process /system/bin --nice-name=wgplus_daemon "
                + DaemonProcessHelper.class.getName()
                + " --daemon " + modulePkg + " " + targetArg
                + " </dev/null >/dev/null 2>&1 &";
    }

    private static volatile int sDaemonFailCount = 0;

    public static void resetDaemonBootstrapBackoff() {
        sDaemonFailCount = 0;
        sLastDaemonLaunchMs = 0L;
    }

    public static void bootstrapStandaloneDaemonAsync(Context context, List<String> targets) {
        if (context == null) {
            return;
        }
        long now = System.currentTimeMillis();
        long backoffMs;
        if (sDaemonFailCount <= 0) {
            backoffMs = 120_000L;
        } else if (sDaemonFailCount == 1) {
            backoffMs = 120_000L;
        } else if (sDaemonFailCount == 2) {
            backoffMs = 600_000L;
        } else {
            backoffMs = 1_800_000L;
        }
        if (now - sLastDaemonLaunchMs < backoffMs) {
            return;
        }
        sLastDaemonLaunchMs = now;
        sDaemonBootstrapCount.incrementAndGet();
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        DAEMON_EXEC.execute(() -> {
            try {
                if (isStandaloneDaemonAlive(appCtx)) {
                    sDaemonFailCount = 0;
                    sLastDaemonState = "alive";
                    return;
                }
                if (BuiltinAdbKeyManager.isPaired(appCtx)) {
                    boolean ok = WgAdbConnectionManager.getInstance(appCtx).bootstrapSovereignShell(true);
                    if (ok) {
                        sDaemonFailCount = 0;
                        sLastDaemonState = "adb_boot";
                    } else {
                        sDaemonFailCount = Math.min(4, sDaemonFailCount + 1);
                        sLastDaemonState = "adb_fail";
                    }
                    return;
                }
                String listenerComp = appCtx.getPackageName() + "/" + KeepaliveBridgeListenerService.class.getName();
                boolean ok = bootstrapRootOncePerBoot(appCtx, targets, listenerComp, true);
                sDaemonFailCount = ok ? 0 : Math.min(4, sDaemonFailCount + 1);
                sLastDaemonState = ok ? "root_boot" : "root_fail";
            } catch (Throwable ignored) {
                sDaemonFailCount = Math.min(4, sDaemonFailCount + 1);
                sLastDaemonState = "exc";
            }
        });
    }

    /**
     * Consolidates OS continuity exemptions + detached root daemon startup into a single
     * {@code su -c} invocation at most once per device boot so Magisk does not show
     * repeated superuser toasts on every app resume.
     */
    public static boolean bootstrapRootOncePerBoot(
            Context context,
            List<String> targetPackages,
            String listenerComponent,
            boolean grantListener
    ) {
        if (context == null || isOnMainLooper()) {
            return false;
        }
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        synchronized (ROOT_BOOTSTRAP_LOCK) {
            if (isStandaloneDaemonAlive(appCtx)) {
                if (!hasExemptionsAppliedThisBoot(appCtx)) {
                    String resp = sendDaemonCommand(appCtx, "EXEMPT", 12000);
                    if (resp != null && resp.startsWith("OK")) {
                        markExemptionsAppliedThisBoot(appCtx);
                    }
                }
                return true;
            }
            if (sRootProbedOnce && !sLastRootAvailable) {
                return false;
            }
            if (!sRootProbedOnce && !hasSuBinaryAvailable()) {
                sLastRootAvailable = false;
                sRootProbedOnce = true;
                return false;
            }
            String launchCmd = buildDaemonLaunchCommand(appCtx, targetPackages);
            StringBuilder combined = new StringBuilder();
            if (!hasExemptionsAppliedThisBoot(appCtx) && targetPackages != null && !targetPackages.isEmpty()) {
                combined.append(DaemonProcessHelper.buildDeepExemptionsShellScript(
                        appCtx.getPackageName(),
                        targetPackages,
                        listenerComponent,
                        grantListener
                ));
            }
            if (!launchCmd.isEmpty()) {
                combined.append(launchCmd);
            }
            if (combined.length() == 0) {
                return true;
            }
            ShellResult res = runRootCommand(combined.toString(), 12000);
            if (res.ok) {
                sLastRootAvailable = true;
                sRootProbedOnce = true;
                int boot = getBootCount(appCtx);
                SharedPreferences.Editor ed = cachePrefs(appCtx).edit();
                if (boot >= 0) {
                    ed.putInt(KEY_ROOT_GRANTED_BOOT, boot);
                    ed.putInt(KEY_EXEMPTIONS_BOOT, boot);
                }
                ed.apply();
                sLastDaemonLaunchMs = System.currentTimeMillis();
                // Wait up to 3s for the detached root daemon to register on 127.0.0.1
                for (int i = 0; i < 15; i++) {
                    try {
                        Thread.sleep(200L);
                    } catch (InterruptedException ignored) {
                        break;
                    }
                    if (isStandaloneDaemonAlive(appCtx)) {
                        break;
                    }
                }
                return true;
            }
            if (res.exitCode > 0) {
                sLastRootAvailable = false;
                sRootProbedOnce = true;
            }
            return false;
        }
    }

    public static ShellResult runShellCommand(Context context, String command, int timeoutMs) {
        // Always prefer active loopback daemon first (zero su spawns / zero Magisk toasts)
        if (context != null && isStandaloneDaemonAlive(context)) {
            ShellResult daemonRes = runCommandViaDaemon(context, command, timeoutMs);
            if (daemonRes != null) {
                return daemonRes;
            }
        }
        if (context != null && BuiltinAdbKeyManager.isPaired(context)) {
            try {
                ShellResult adbRes = WgAdbConnectionManager.getInstance(context).runShellCommand(command, timeoutMs);
                if (adbRes != null && adbRes.ok) {
                    return adbRes;
                }
            } catch (Throwable ignored) {
            }
        }
        if (hasRootAccess()) {
            ShellResult rootRes = runRootCommand(command, timeoutMs);
            if (rootRes.ok) {
                return rootRes;
            }
        }
        return runLocalProcess(new String[]{"/system/bin/sh", "-c", command + " 2>&1"}, timeoutMs);
    }

    public static boolean applyProcessImportant(Context context, int pid, boolean important) {
        if (pid <= 0 || context == null) {
            return false;
        }

        // Tier 1: Direct self-privilege Binder call using SET_PROCESS_LIMIT (zero su calls)
        IBinder activityBinder = resolveActivityManagerBinder();
        int txCode = resolveSetProcessImportantTxCode(context);
        boolean binderOk = false;
        if (hasSelfProcessLimitPermission(context) && activityBinder != null && txCode > 0) {
            binderOk = transactSetProcessImportant(activityBinder, txCode, pid, important);
        }

        // Tier 2: Built-in standalone wgplus_daemon (applies BOTH setProcessImportant & oom_score_adj under uid=0)
        // Skip redundant daemon socket RPC when direct Binder succeeded on non-root and daemon was already notified.
        Boolean prevImp = sLastDaemonImpSent.get(pid);
        boolean needDaemonCall = !important
                || prevImp == null
                || !prevImp
                || !binderOk
                || sLastDaemonUid == 0;
        if (needDaemonCall && isStandaloneDaemonAlive(context)) {
            if (!important || !(binderOk && sLastDaemonUid > 0 && Boolean.TRUE.equals(prevImp))) {
                String resp = sendDaemonCommand(context, "IMP " + pid + " " + (important ? "1" : "0"), 1500);
                if (resp != null && resp.startsWith("OK")) {
                    if (important) {
                        if (sLastDaemonImpSent.size() > 64) {
                            sLastDaemonImpSent.clear();
                        }
                        sLastDaemonImpSent.put(pid, Boolean.TRUE);
                    } else {
                        sLastDaemonImpSent.remove(pid);
                    }
                    return true;
                }
            }
        }
        if (binderOk) {
            if (important) {
                sLastDaemonImpSent.put(pid, Boolean.TRUE);
            } else {
                sLastDaemonImpSent.remove(pid);
            }
            return true;
        }
        return false;
    }

    public static boolean syncDaemonTargets(Context context, Collection<String> targets) {
        if (context == null || isOnMainLooper()) {
            return false;
        }
        String modulePkg = context.getPackageName();
        StringBuilder csv = new StringBuilder();
        if (targets != null) {
            for (String t : targets) {
                if (DaemonProcessHelper.isSafeToken(t)
                        && !"NONE".equalsIgnoreCase(t)
                        && !t.equals(modulePkg)) {
                    if (csv.length() > 0) {
                        csv.append(',');
                    }
                    csv.append(t);
                }
            }
        }
        String arg = csv.length() > 0 ? csv.toString() : "NONE";
        if (!isStandaloneDaemonAlive(context)) {
            return false;
        }
        String resp = sendDaemonCommand(context, "SET_TARGETS " + arg, 3000);
        return resp != null && resp.startsWith("OK");
    }

    public static boolean applyPackageContinuityExemptions(Context context, String pkg) {
        if (context == null || !DaemonProcessHelper.isSafeToken(pkg) || Looper.myLooper() == Looper.getMainLooper()) {
            return false;
        }
        if (isStandaloneDaemonAlive(context)) {
            String resp = sendDaemonCommand(context, "EXEMPT_PKG " + pkg, 8000);
            if (resp != null && resp.startsWith("OK")) {
                return true;
            }
        }
        String modulePkg = context.getPackageName();
        String listenerComp = modulePkg + "/" + KeepaliveBridgeListenerService.class.getName();
        String cmd = DaemonProcessHelper.buildSinglePackageExemptionsShellScript(modulePkg, pkg, listenerComp, false);
        if (cmd.isEmpty()) {
            return false;
        }
        if (BuiltinAdbKeyManager.isPaired(context)) {
            try {
                return WgAdbConnectionManager.getInstance(context).runShellCommand(cmd, 8000).ok;
            } catch (Throwable ignored) {
            }
        }
        if (hasRootAccess()) {
            return runRootCommand(cmd, 8000).ok;
        }
        return false;
    }

    public static boolean revokePackageContinuity(Context context, String pkg) {
        if (context == null
                || !DaemonProcessHelper.isSafeToken(pkg)
                || pkg.equals(context.getPackageName())
                || Looper.myLooper() == Looper.getMainLooper()) {
            return false;
        }
        if (isStandaloneDaemonAlive(context)) {
            String resp = sendDaemonCommand(context, "REVOKE " + pkg, 8000);
            if (resp != null && resp.startsWith("OK")) {
                return true;
            }
        }
        String cmd = DaemonProcessHelper.buildRevokePackageExemptionsShellScript(context.getPackageName(), pkg);
        if (cmd.isEmpty()) {
            return false;
        }
        if (BuiltinAdbKeyManager.isPaired(context)) {
            try {
                return WgAdbConnectionManager.getInstance(context).runShellCommand(cmd, 8000).ok;
            } catch (Throwable ignored) {
            }
        }
        if (hasRootAccess()) {
            return runRootCommand(cmd, 8000).ok;
        }
        return false;
    }

    private static boolean transactSetProcessImportant(
            IBinder activityBinder,
            int txCode,
            int pid,
            boolean important
    ) {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR_ACTIVITY_MANAGER);
            data.writeStrongBinder(sProcessImportanceToken);
            data.writeInt(pid);
            data.writeInt(important ? 1 : 0);
            data.writeString("setProcessImportant()");
            if (!activityBinder.transact(txCode, data, reply, 0)) {
                return false;
            }
            reply.readException();
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "transactSetProcessImportant warning for pid=" + pid + ": " + t.getMessage());
            return false;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    public static boolean applyOsContinuityExemptions(
            Context context,
            List<String> targetPackages,
            String listenerComponent,
            boolean grantListener
    ) {
        if (context == null || targetPackages == null || targetPackages.isEmpty()) {
            return false;
        }
        boolean listenerOk = !grantListener || selfHealNotificationListener(context);
        boolean daemon = isStandaloneDaemonAlive(context);
        if (daemon) {
            if (hasExemptionsAppliedThisBoot(context)) {
                return true;
            }
            String resp = sendDaemonCommand(context, "EXEMPT", 12000);
            if (resp != null && resp.startsWith("OK")) {
                markExemptionsAppliedThisBoot(context);
                return true;
            }
        }

        boolean pairedAdb = BuiltinAdbKeyManager.isPaired(context);
        if (pairedAdb) {
            boolean booted = false;
            try {
                booted = WgAdbConnectionManager.getInstance(context).bootstrapSovereignShell(true);
            } catch (Throwable t) {
                Log.w(TAG, "applyOsContinuityExemptions bootstrap warning: " + t.getMessage());
            }
            return booted || listenerOk || grantListener == KeepaliveBridgeListenerService.isNotificationListenerEnabled(context);
        }

        if (sRootProbedOnce && !sLastRootAvailable) {
            return listenerOk;
        }
        if (hasRootBinaryOnDisk() || isRootAvailablePassive(context)) {
            return bootstrapRootOncePerBoot(context, targetPackages, listenerComponent, grantListener)
                    || listenerOk;
        }
        return listenerOk;
    }

    private static ShellResult runRootOrDaemonCommand(Context context, String command, int timeoutMs) {
        if (context != null && isStandaloneDaemonAlive(context)) {
            ShellResult daemonRes = runCommandViaDaemon(context, command, timeoutMs);
            if (daemonRes != null) {
                return daemonRes;
            }
        }
        if (hasRootAccess()) {
            ShellResult rootRes = runRootCommand(command, timeoutMs);
            if (rootRes.ok) {
                return rootRes;
            }
        }
        return null;
    }

    private static IBinder resolveActivityManagerBinder() {
        IBinder cached = sCachedActivityBinder;
        if (cached != null && cached.pingBinder()) {
            return cached;
        }
        try {
            Method getMethod = Class.class.getDeclaredMethod("getMethod", String.class, Class[].class);
            Class<?> smClass = Class.forName("android.os.ServiceManager");
            Method getService = (Method) getMethod.invoke(smClass, "getService", new Class[]{String.class});
            IBinder binder = (IBinder) getService.invoke(null, "activity");
            if (binder != null && binder.pingBinder()) {
                sCachedActivityBinder = binder;
                return binder;
            }
        } catch (Throwable t) {
            Log.w(TAG, "resolveActivityManagerBinder failed: " + t.getMessage());
        }
        return null;
    }

    private static int resolveSetProcessImportantTxCode(Context context) {
        int cached = sCachedSetProcessImportantTx;
        if (cached > 0) {
            return cached;
        }
        if (context == null) {
            return -1;
        }
        SharedPreferences prefs = cachePrefs(context);
        String prefKey = "tx_imp_" + Build.FINGERPRINT;
        int stored = prefs.getInt(prefKey, -1);
        if (stored > 0) {
            sCachedSetProcessImportantTx = stored;
            return stored;
        }
        try {
            Class<?> stub = Class.forName("android.app.IActivityManager$Stub");
            Field f;
            try {
                Method getDeclaredField = Class.class.getDeclaredMethod("getDeclaredField", String.class);
                f = (Field) getDeclaredField.invoke(stub, "TRANSACTION_setProcessImportant");
            } catch (Throwable ignored) {
                f = stub.getDeclaredField("TRANSACTION_setProcessImportant");
            }
            f.setAccessible(true);
            int code = f.getInt(null);
            if (code > 0) {
                cacheResolvedTxCode(context, code);
                return code;
            }
        } catch (Throwable ignored) {
        }

        try {
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            String apkPath = appCtx.getApplicationInfo().sourceDir;
            if (apkPath == null || apkPath.isEmpty()) {
                return -1;
            }
            String quotedApk = DaemonProcessHelper.shellQuoteSingle(apkPath);
            if (quotedApk.isEmpty()) {
                return -1;
            }
            ShellResult res = null;
            if (isStandaloneDaemonAlive(appCtx)) {
                res = runCommandViaDaemon(
                        appCtx,
                        "/system/bin/env CLASSPATH=" + quotedApk + " /system/bin/app_process /system/bin " + DaemonProcessHelper.class.getName(),
                        4000
                );
            } else if (BuiltinAdbKeyManager.isPaired(appCtx)) {
                // Only probe ADB synchronously if an ADB connection is already live; otherwise never block Binder IPC for 7.6s.
                WgAdbConnectionManager mgr = WgAdbConnectionManager.getInstance(appCtx);
                if (mgr.isConnected()) {
                    res = mgr.runShellCommand(
                            "/system/bin/env CLASSPATH=" + quotedApk + " /system/bin/app_process /system/bin " + DaemonProcessHelper.class.getName(),
                            4000
                    );
                }
            } else if (hasRootAccess()) {
                if (prefs.getBoolean("tx_imp_probed_" + Build.FINGERPRINT, false)) {
                    return -1;
                }
                prefs.edit().putBoolean("tx_imp_probed_" + Build.FINGERPRINT, true).apply();
                res = runRootCommand(
                        "/system/bin/env CLASSPATH=" + quotedApk + " /system/bin/app_process /system/bin " + DaemonProcessHelper.class.getName(),
                        4000
                );
            }
            if (res != null) {
                String out = res.output;
                int idx = out.indexOf(DaemonProcessHelper.PREFIX);
                if (idx >= 0) {
                    String tail = out.substring(idx + DaemonProcessHelper.PREFIX.length()).trim();
                    int end = 0;
                    while (end < tail.length() && Character.isDigit(tail.charAt(end))) {
                        end++;
                    }
                    if (end > 0) {
                        int code = Integer.parseInt(tail.substring(0, end));
                        if (code > 0) {
                            cacheResolvedTxCode(context, code);
                            return code;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "resolveSetProcessImportantTxCode failed: " + t.getMessage());
        }
        return -1;
    }
}
