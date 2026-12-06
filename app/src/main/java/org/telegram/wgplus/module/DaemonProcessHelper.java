package org.telegram.wgplus.module;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Dual-mode platform helper executed via {@code /system/bin/app_process} under {@code uid=2000}
 * (Built-in Wireless ADB) or {@code uid=0} (Root):
 * 1) No arguments: prints {@code TX_SET_PROCESS_IMPORTANT=<code>} and exits cleanly.
 * 2) {@code --daemon <modulePkg> <targetCsv>}: runs a detached loopback-authenticated
 *    {@code wgplus_daemon} maintaining deep OS exemptions, self-permissions, and direct
 *    {@code IActivityManager.setProcessImportant} (plus {@code oom_score_adj=-800} when Root).
 */
public final class DaemonProcessHelper {

    public static final String PREFIX = "TX_SET_PROCESS_IMPORTANT=";
    private static final String STATUS_PROVIDER_URI = "content://org.telegram.wgplus.module.status";
    private static final String DESCRIPTOR_ACTIVITY_MANAGER = "android.app.IActivityManager";

    static final String[] DEV_PERMISSIONS = new String[]{
            "android.permission.SET_PROCESS_LIMIT",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.GET_PROCESS_STATE_AND_OOM_SCORE",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.DUMP",
            "android.permission.BATTERY_STATS",
            "android.permission.INTERACT_ACROSS_USERS"
    };

    private static final String[] DEEP_APPOPS = new String[]{
            "RUN_IN_BACKGROUND",
            "RUN_ANY_IN_BACKGROUND",
            "START_FOREGROUND",
            "WAKE_LOCK",
            "ACCESS_RESTRICTED_SETTINGS",
            "SYSTEM_EXEMPT_FROM_SUSPENSION",
            "SYSTEM_EXEMPT_FROM_HIBERNATION",
            "SYSTEM_EXEMPT_FROM_POWER_RESTRICTIONS",
            "SYSTEM_EXEMPT_FROM_ACTIVITY_BG_START_RESTRICTION",
            "WRITE_SETTINGS",
            "SCHEDULE_EXACT_ALARM",
            "GET_USAGE_STATS",
            "LOADER_USAGE_STATS",
            "ACTIVATE_VPN",
            "ACTIVATE_PLATFORM_VPN",
            "QUERY_ALL_PACKAGES"
    };

    private static final Binder sDaemonToken = new Binder();
    private static volatile boolean sRunning = true;
    private static final ConcurrentHashMap<String, Integer> sLastPids = new ConcurrentHashMap<>();

    private DaemonProcessHelper() {
    }

    public static void main(String[] args) {
        if (args != null && args.length >= 1 && "--daemon".equals(args[0])) {
            String modulePkg = args.length >= 2 && isSafeToken(args[1])
                    ? args[1]
                    : "org.telegram.wgplus.module";
            String targetsCsv = args.length >= 3 ? args[2] : "NONE";
            runDaemon(modulePkg, parseSafePackagesExcluding(targetsCsv, modulePkg));
            return;
        }
        try {
            int code = resolveTxCode();
            System.out.println(PREFIX + code);
        } catch (Throwable t) {
            System.err.println("ERR=" + t);
            System.exit(1);
        }
    }

    private static int resolveTxCode() throws Throwable {
        Class<?> stub = Class.forName("android.app.IActivityManager$Stub");
        Field f = stub.getDeclaredField("TRANSACTION_setProcessImportant");
        f.setAccessible(true);
        return f.getInt(null);
    }

    private static IBinder resolveActivityBinder() {
        try {
            Method getMethod = Class.class.getDeclaredMethod("getMethod", String.class, Class[].class);
            Class<?> sm = Class.forName("android.os.ServiceManager");
            Method getService = (Method) getMethod.invoke(sm, "getService", new Class[]{String.class});
            return (IBinder) getService.invoke(null, "activity");
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean invokeSetProcessImportant(IBinder activityBinder, int txCode, int pid, boolean important) {
        if (activityBinder == null || txCode <= 0 || pid <= 0) {
            return false;
        }
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR_ACTIVITY_MANAGER);
            data.writeStrongBinder(sDaemonToken);
            data.writeInt(pid);
            data.writeInt(important ? 1 : 0);
            data.writeString("setProcessImportant()");
            if (!activityBinder.transact(txCode, data, reply, 0)) {
                return false;
            }
            reply.readException();
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private static void setNiceName(String name) {
        try {
            Class<?> c = Class.forName("android.os.Process");
            Method m = c.getDeclaredMethod("setArgV0", String.class);
            m.setAccessible(true);
            m.invoke(null, name);
        } catch (Throwable ignored) {
        }
        try {
            Class<?> ddm = Class.forName("android.ddm.DdmHandleAppName");
            Method m = ddm.getDeclaredMethod("setAppName", String.class, int.class);
            m.setAccessible(true);
            m.invoke(null, name, 0);
        } catch (Throwable ignored) {
        }
    }

    private static void runDaemon(String modulePkg, List<String> initialTargets) {
        setNiceName("wgplus_daemon");
        int myPid = Process.myPid();
        int myUid = Process.myUid();
        final CopyOnWriteArrayList<String> liveTargets = new CopyOnWriteArrayList<>(
                initialTargets != null ? initialTargets : Collections.emptyList()
        );

        int txCode = -1;
        try {
            txCode = resolveTxCode();
        } catch (Throwable ignored) {
        }
        final int finalTxCode = txCode;

        byte[] rawSecret = new byte[32];
        new SecureRandom().nextBytes(rawSecret);
        final AtomicReference<byte[]> secretBytesRef = new AtomicReference<>(
                toHex(rawSecret).getBytes(StandardCharsets.UTF_8)
        );

        ServerSocket server = null;
        final ExecutorService clientPool = Executors.newFixedThreadPool(4);
        try {
            server = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
            final int localPort = server.getLocalPort();

            registerWithModuleProvider(localPort, myPid, myUid, finalTxCode, secretBytesRef, false);

            Thread exemptionsInit = new Thread(() -> {
                try {
                    applyDeepPermissionsAndExemptions(modulePkg, liveTargets, myUid);
                } catch (Throwable ignored) {
                }
            }, "wgplus-daemon-init");
            exemptionsInit.setDaemon(true);
            exemptionsInit.start();

            final ServerSocket finalServer = server;
            Thread watchdog = new Thread(() -> runWatchdogLoop(
                    modulePkg, liveTargets, myPid, myUid, localPort, finalTxCode, secretBytesRef, finalServer
            ), "wgplus-daemon-watchdog");
            watchdog.setDaemon(true);
            watchdog.start();

            while (sRunning) {
                try {
                    final Socket client = finalServer.accept();
                    clientPool.execute(() -> handleClient(client, secretBytesRef, modulePkg, liveTargets, myPid, myUid, finalTxCode, finalServer));
                } catch (Throwable t) {
                    if (!sRunning) {
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            System.err.println("DAEMON_ERR=" + t);
            System.exit(2);
        } finally {
            clientPool.shutdownNow();
            if (server != null) {
                try {
                    server.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void handleClient(
            Socket client,
            AtomicReference<byte[]> secretBytesRef,
            String modulePkg,
            CopyOnWriteArrayList<String> liveTargets,
            int myPid,
            int myUid,
            int txCode,
            ServerSocket server
    ) {
        try (Socket sock = client) {
            sock.setSoTimeout(8000);
            BufferedReader reader = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter writer = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true);

            String line = reader.readLine();
            if (line == null) {
                return;
            }
            int sp1 = line.indexOf(' ');
            if (sp1 <= 0) {
                writer.println("ERR_AUTH");
                return;
            }
            String token = line.substring(0, sp1);
            byte[] currentSecret = secretBytesRef.get();
            if (currentSecret == null || currentSecret.length == 0
                    || !MessageDigest.isEqual(token.getBytes(StandardCharsets.UTF_8), currentSecret)) {
                writer.println("ERR_AUTH");
                return;
            }
            String rest = line.substring(sp1 + 1).trim();
            if ("PING".equals(rest)) {
                writer.println("OK uid=" + myUid + " pid=" + myPid + " tx=" + txCode + " targets=" + liveTargets.size());
                return;
            }
            if ("STOP".equals(rest)) {
                sRunning = false;
                writer.println("OK");
                try {
                    server.close();
                } catch (Throwable ignored) {
                }
                return;
            }
            if ("EXEMPT".equals(rest)) {
                applyDeepPermissionsAndExemptions(modulePkg, liveTargets, myUid);
                writer.println("OK");
                return;
            }
            if (rest.startsWith("EXEMPT_PKG ")) {
                String pkg = rest.substring("EXEMPT_PKG ".length()).trim();
                if (!isSafeToken(pkg) || "NONE".equalsIgnoreCase(pkg)) {
                    writer.println("ERR_PKG");
                    return;
                }
                if (!pkg.equals(modulePkg) && !liveTargets.contains(pkg)) {
                    liveTargets.add(pkg);
                }
                String listenerComp = modulePkg + "/" + modulePkg + ".KeepaliveBridgeListenerService";
                execShell(buildSinglePackageExemptionsShellScript(modulePkg, pkg, listenerComp, false), 8000);
                writer.println("OK");
                return;
            }
            if (rest.startsWith("SET_TARGETS")) {
                String csv = rest.length() > "SET_TARGETS".length()
                        ? rest.substring("SET_TARGETS".length()).trim()
                        : "NONE";
                List<String> next = parseSafePackagesExcluding(csv, modulePkg);
                HashSet<String> nextSet = new HashSet<>(next);
                ArrayList<String> removed = new ArrayList<>();
                for (String existing : liveTargets) {
                    if (existing != null && !nextSet.contains(existing)) {
                        removed.add(existing);
                    }
                }
                liveTargets.clear();
                liveTargets.addAll(next);
                if (!removed.isEmpty()) {
                    IBinder am = resolveActivityBinder();
                    for (String pkg : removed) {
                        releaseProcessPriorityForPackage(am, txCode, pkg, myUid);
                    }
                }
                writer.println("OK count=" + next.size());
                return;
            }
            if (rest.startsWith("REVOKE ")) {
                String pkg = rest.substring("REVOKE ".length()).trim();
                if (!isSafeToken(pkg) || pkg.equals(modulePkg) || "NONE".equalsIgnoreCase(pkg)) {
                    writer.println("ERR_PKG");
                    return;
                }
                liveTargets.remove(pkg);
                IBinder am = resolveActivityBinder();
                releaseProcessPriorityForPackage(am, txCode, pkg, myUid);
                String revokeCmd = buildRevokePackageExemptionsShellScript(modulePkg, pkg);
                if (!revokeCmd.isEmpty()) {
                    execShell(revokeCmd, 8000);
                }
                writer.println("OK");
                return;
            }
            if (rest.startsWith("IMP ")) {
                String[] parts = rest.split("\\s+");
                if (parts.length < 3) {
                    writer.println("ERR_ARGS");
                    return;
                }
                int targetPid = Integer.parseInt(parts[1]);
                boolean important = "1".equals(parts[2]) || "true".equalsIgnoreCase(parts[2]);
                IBinder am = resolveActivityBinder();
                boolean ok = invokeSetProcessImportant(am, txCode, targetPid, important);
                if (myUid == 0) {
                    if (important) {
                        applyRootOomBoost(targetPid);
                        ok = true;
                    } else {
                        resetRootOomBoost(targetPid);
                    }
                }
                writer.println(ok ? "OK" : "ERR_IMP");
                return;
            }
            if (rest.startsWith("SH_B64 ")) {
                String b64 = rest.substring(7).trim();
                byte[] decoded = Base64.decode(b64, Base64.NO_WRAP);
                String cmd = new String(decoded, StandardCharsets.UTF_8);
                ShellOut out = execShell(cmd, 8000);
                String outB64 = Base64.encodeToString(out.output.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
                writer.println("EXIT=" + out.exitCode + " " + outB64);
                return;
            }
            writer.println("ERR_UNKNOWN_CMD");
        } catch (Throwable t) {
            // Connection closed cleanly
        }
    }

    private static void releaseProcessPriorityForPackage(IBinder am, int txCode, String pkg, int myUid) {
        if (!isSafeToken(pkg)) {
            return;
        }
        Set<Integer> pids = new HashSet<>();
        Integer tracked = sLastPids.remove(pkg);
        if (tracked != null && tracked > 0 && isPidCmdlineMatch(tracked, pkg)) {
            pids.add(tracked);
        }
        for (int p : resolveAllPids(pkg)) {
            if (p > 0) {
                pids.add(p);
            }
        }
        for (int pid : pids) {
            invokeSetProcessImportant(am, txCode, pid, false);
            if (myUid == 0) {
                resetRootOomBoost(pid);
            }
        }
    }

    private static void runWatchdogLoop(
            String modulePkg,
            CopyOnWriteArrayList<String> liveTargets,
            int myPid,
            int myUid,
            int localPort,
            int txCode,
            AtomicReference<byte[]> secretBytesRef,
            ServerSocket server
    ) {
        IBinder cachedAmBinder = null;
        int tick = 0;
        while (sRunning) {
            try {
                if (cachedAmBinder == null || !cachedAmBinder.pingBinder()) {
                    cachedAmBinder = resolveActivityBinder();
                }
                ArrayList<String> activePackages = new ArrayList<>();
                for (String pkg : liveTargets) {
                    if (isSafeToken(pkg) && !pkg.equals(modulePkg) && !activePackages.contains(pkg)) {
                        activePackages.add(pkg);
                    }
                }
                if (isSafeToken(modulePkg)) {
                    activePackages.add(modulePkg);
                }

                // Prune any PID entries no longer in activePackages without dropping priority unexpectedly
                HashSet<String> activeSet = new HashSet<>(activePackages);
                for (String k : new ArrayList<>(sLastPids.keySet())) {
                    if (!activeSet.contains(k)) {
                        sLastPids.remove(k);
                    }
                }

                // O(targets) fast path: check cached /proc/<pid>/cmdline first; scan /proc only for missing targets
                ArrayList<String> missing = new ArrayList<>();
                HashMap<String, Integer> currentPids = new HashMap<>();
                for (String pkg : activePackages) {
                    Integer cachedPid = sLastPids.get(pkg);
                    if (cachedPid != null && cachedPid > 0 && isPidCmdlineMatch(cachedPid, pkg)) {
                        currentPids.put(pkg, cachedPid);
                    } else {
                        missing.add(pkg);
                    }
                }
                if (!missing.isEmpty()) {
                    HashMap<String, Integer> scanned = resolvePidsFromProc(missing, null);
                    for (String pkg : missing) {
                        int pid = scanned != null && scanned.containsKey(pkg)
                                ? scanned.get(pkg)
                                : resolveSinglePid(pkg);
                        if (pid > 0) {
                            currentPids.put(pkg, pid);
                        }
                    }
                }

                boolean safetyNetTick = (tick > 0 && tick % 40 == 0);
                for (String pkg : activePackages) {
                    Integer pidObj = currentPids.get(pkg);
                    int pid = pidObj != null ? pidObj : -1;
                    if (pid > 0) {
                        Integer prev = sLastPids.get(pkg);
                        if (prev == null || prev != pid || safetyNetTick) {
                            invokeSetProcessImportant(cachedAmBinder, txCode, pid, true);
                            if (myUid == 0) {
                                applyRootOomBoost(pid);
                            }
                            sLastPids.put(pkg, pid);
                        }
                    } else {
                        sLastPids.remove(pkg);
                    }
                }

                // Refresh provider lease once per hour (80 * 45s = 3600s) instead of every 7.5 min
                if (tick > 0 && tick % 80 == 0) {
                    boolean active = registerWithModuleProvider(localPort, myPid, myUid, txCode, secretBytesRef, true);
                    if (!active) {
                        sRunning = false;
                        if (server != null) {
                            try {
                                server.close();
                            } catch (Throwable ignored) {
                            }
                        }
                        break;
                    }
                }
                tick++;
                Thread.sleep(45000L);
            } catch (InterruptedException ie) {
                break;
            } catch (Throwable ignored) {
                cachedAmBinder = null;
            }
        }
    }

    private static boolean isPidCmdlineMatch(int pid, String expectedPkg) {
        if (pid <= 0 || expectedPkg == null || expectedPkg.isEmpty()) {
            return false;
        }
        byte[] buf = new byte[128];
        try (FileInputStream fis = new FileInputStream("/proc/" + pid + "/cmdline")) {
            int n = fis.read(buf);
            if (n <= 0) {
                return false;
            }
            int end = 0;
            while (end < n && buf[end] != 0) {
                end++;
            }
            if (end <= 0) {
                return false;
            }
            String cmd = new String(buf, 0, end, StandardCharsets.UTF_8).trim();
            return expectedPkg.equals(cmd);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static HashMap<String, Integer> resolvePidsFromProc(List<String> targets, String extraPkg) {
        Set<String> wanted = new HashSet<>();
        if (targets != null) {
            for (String t : targets) {
                if (isSafeToken(t) && !"NONE".equalsIgnoreCase(t)) {
                    wanted.add(t);
                }
            }
        }
        if (isSafeToken(extraPkg) && !"NONE".equalsIgnoreCase(extraPkg)) {
            wanted.add(extraPkg);
        }
        if (wanted.isEmpty()) {
            return new HashMap<>();
        }
        File procDir = new File("/proc");
        File[] entries = procDir.listFiles();
        if (entries == null || entries.length == 0) {
            return null;
        }
        HashMap<String, Integer> found = new HashMap<>();
        boolean sawReadableCmdline = false;
        byte[] buf = new byte[128];
        for (File f : entries) {
            String name = f.getName();
            if (name.isEmpty() || name.charAt(0) < '1' || name.charAt(0) > '9') {
                continue;
            }
            int pid;
            try {
                pid = Integer.parseInt(name);
            } catch (NumberFormatException nfe) {
                continue;
            }
            File cmdFile = new File(f, "cmdline");
            try (FileInputStream fis = new FileInputStream(cmdFile)) {
                int n = fis.read(buf);
                if (n <= 0) {
                    continue;
                }
                sawReadableCmdline = true;
                int end = 0;
                while (end < n && buf[end] != 0) {
                    end++;
                }
                if (end <= 0) {
                    continue;
                }
                String cmd = new String(buf, 0, end, StandardCharsets.UTF_8).trim();
                if (wanted.contains(cmd)) {
                    Integer prev = found.get(cmd);
                    if (prev == null || pid < prev) {
                        found.put(cmd, pid);
                    }
                    if (found.size() >= wanted.size()) {
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return sawReadableCmdline ? found : null;
    }

    static String extractTokenFromContentCallOutput(String stdout) {
        if (stdout == null || stdout.isEmpty()) {
            return "";
        }
        int idx = stdout.indexOf("token=");
        if (idx < 0) {
            return "";
        }
        int start = idx + "token=".length();
        int end = start;
        while (end < stdout.length()) {
            char c = stdout.charAt(end);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                break;
            }
            end++;
        }
        if (end - start != 64) {
            return "";
        }
        return stdout.substring(start, end).toLowerCase(java.util.Locale.US);
    }

    static boolean isSupersededContentCallOutput(String stdout) {
        return stdout != null && stdout.contains("superseded=true");
    }

    private static boolean registerWithModuleProvider(
            int port,
            int pid,
            int uid,
            int txCode,
            AtomicReference<byte[]> secretBytesRef,
            boolean isRefresh
    ) {
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                ProcessBuilder pb = new ProcessBuilder(
                        "/system/bin/content", "call",
                        "--uri", STATUS_PROVIDER_URI,
                        "--method", "register_daemon",
                        "--extra", "port:i:" + port,
                        "--extra", "pid:i:" + pid,
                        "--extra", "uid:i:" + uid,
                        "--extra", "tx:i:" + txCode,
                        "--extra", "refresh:b:" + isRefresh
                );
                pb.redirectErrorStream(true);
                java.lang.Process p = pb.start();
                ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
                Thread reader = new Thread(() -> {
                    try (InputStream is = p.getInputStream()) {
                        byte[] b = new byte[1024];
                        int n;
                        while ((n = is.read(b)) > 0 && outBuf.size() < 8192) {
                            outBuf.write(b, 0, Math.min(n, 8192 - outBuf.size()));
                        }
                    } catch (Throwable ignored) {
                    }
                }, "wgplus-daemon-reg-io");
                reader.start();
                boolean done = p.waitFor(4, TimeUnit.SECONDS);
                if (!done) {
                    p.destroyForcibly();
                } else {
                    reader.join(350);
                    String stdout = new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
                    if (isSupersededContentCallOutput(stdout)) {
                        return false;
                    }
                    String mintedToken = extractTokenFromContentCallOutput(stdout);
                    if (!mintedToken.isEmpty() && secretBytesRef != null) {
                        secretBytesRef.set(mintedToken.getBytes(StandardCharsets.UTF_8));
                    }
                    if (p.exitValue() == 0 && !mintedToken.isEmpty()) {
                        return true;
                    }
                }
            } catch (Throwable ignored) {
            }
            try {
                Thread.sleep(600L);
            } catch (InterruptedException ignored) {
                return false;
            }
        }
        return true;
    }

    private static void applyDeepPermissionsAndExemptions(String modulePkg, List<String> targets, int myUid) {
        String listenerComp = modulePkg + "/" + modulePkg + ".KeepaliveBridgeListenerService";
        StringBuilder sb = new StringBuilder(
                buildDeepExemptionsShellScript(modulePkg, targets, listenerComp, true)
        );
        if (myUid == 0) {
            sb.append("echo -1000 > /proc/self/oom_score_adj 2>/dev/null || true; ");
        }
        execShell(sb.toString(), 12000);
    }

    private static void appendSinglePackageExemptions(StringBuilder sb, String pkg) {
        if (!isSafeToken(pkg) || "NONE".equalsIgnoreCase(pkg)) {
            return;
        }
        sb.append("cmd deviceidle whitelist +").append(pkg).append(" 2>/dev/null || true; ");
        sb.append("cmd activity set-standby-bucket ").append(pkg).append(" exempted 2>/dev/null || ")
                .append("cmd activity set-standby-bucket ").append(pkg).append(" active 2>/dev/null || true; ");
        sb.append("cmd activity set-inactive ").append(pkg).append(" false 2>/dev/null || true; ");
        for (String op : DEEP_APPOPS) {
            sb.append("cmd appops set ").append(pkg).append(' ').append(op).append(" allow 2>/dev/null || true; ");
        }
        sb.append("u=$(pm list packages -U ").append(pkg).append(" 2>/dev/null | sed -n 's/.*uid:\\([0-9]*\\).*/\\1/p' | head -n 1); ")
                .append("if [ -n \"$u\" ] && [ \"$u\" -gt 1000 ]; then ")
                .append("cmd netpolicy add restrict-background-whitelist \"$u\" 2>/dev/null || true; ")
                .append("cmd connectivity set-background-networking-enabled-for-uid \"$u\" true 2>/dev/null || true; ")
                .append("fi; ");
    }

    static String buildSinglePackageExemptionsShellScript(
            String modulePkg,
            String pkg,
            String listenerComp,
            boolean grantListener
    ) {
        if (!isSafeToken(pkg) || "NONE".equalsIgnoreCase(pkg)) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (grantListener && isSafeComponent(listenerComp)) {
            sb.append("cmd notification allow_listener ").append(listenerComp).append(" 2>/dev/null || true; ");
        }
        appendSinglePackageExemptions(sb, pkg);
        return sb.toString();
    }

    static String buildRevokePackageExemptionsShellScript(String modulePkg, String pkg) {
        if (!isSafeToken(pkg) || "NONE".equalsIgnoreCase(pkg) || pkg.equals(modulePkg)) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("cmd deviceidle whitelist -").append(pkg).append(" 2>/dev/null || true; ");
        sb.append("cmd activity set-standby-bucket ").append(pkg).append(" active 2>/dev/null || true; ");
        for (String op : DEEP_APPOPS) {
            sb.append("cmd appops set ").append(pkg).append(' ').append(op).append(" default 2>/dev/null || true; ");
        }
        sb.append("u=$(pm list packages -U ").append(pkg).append(" 2>/dev/null | sed -n 's/.*uid:\\([0-9]*\\).*/\\1/p' | head -n 1); ")
                .append("if [ -n \"$u\" ] && [ \"$u\" -gt 1000 ]; then ")
                .append("cmd netpolicy remove restrict-background-whitelist \"$u\" 2>/dev/null || true; ")
                .append("fi; ");
        return sb.toString();
    }

    static String buildDeepExemptionsShellScript(
            String modulePkg,
            List<String> targets,
            String listenerComp,
            boolean grantListener
    ) {
        StringBuilder sb = new StringBuilder();
        if (isSafeToken(modulePkg)) {
            for (String perm : DEV_PERMISSIONS) {
                sb.append("pm grant ").append(modulePkg).append(' ').append(perm).append(" 2>/dev/null || true; ");
            }
        }
        if (grantListener && isSafeComponent(listenerComp)) {
            sb.append("cmd notification allow_listener ").append(listenerComp).append(" 2>/dev/null || true; ");
        }

        ArrayList<String> allPkgs = new ArrayList<>();
        if (isSafeToken(modulePkg)) {
            allPkgs.add(modulePkg);
        }
        if (targets != null) {
            for (String t : targets) {
                if (isSafeToken(t) && !"NONE".equalsIgnoreCase(t) && !allPkgs.contains(t)) {
                    allPkgs.add(t);
                }
            }
        }

        for (String pkg : allPkgs) {
            appendSinglePackageExemptions(sb, pkg);
        }

        sb.append("device_config set_sync_disabled_for_tests persistent 2>/dev/null || true; ");
        sb.append("device_config put activity_manager max_phantom_processes 2147483647 2>/dev/null || true; ");
        sb.append("settings put global settings_enable_monitor_phantom_procs false 2>/dev/null || true; ");
        return sb.toString();
    }

    private static int readSysInt(String path, int fallback) {
        byte[] buf = new byte[32];
        try (FileInputStream fis = new FileInputStream(path)) {
            int n = fis.read(buf);
            if (n > 0) {
                return Integer.parseInt(new String(buf, 0, n, StandardCharsets.UTF_8).trim());
            }
        } catch (Throwable ignored) {
        }
        return fallback;
    }

    private static void applyRootOomBoost(int pid) {
        if (pid <= 0) {
            return;
        }
        int curAdj = readSysInt("/proc/" + pid + "/oom_score_adj", 9999);
        if (curAdj != -800 && curAdj > -800) {
            writeSysFile("/proc/" + pid + "/oom_score_adj", "-800");
        } else if (curAdj == 9999) {
            writeSysFile("/proc/" + pid + "/oom_score_adj", "-800");
        }
        if (curAdj > -800 && new java.io.File("/dev/cpuset/foreground/tasks").exists()) {
            writeSysFile("/dev/cpuset/foreground/tasks", Integer.toString(pid));
        }
    }

    private static void resetRootOomBoost(int pid) {
        if (pid <= 0) {
            return;
        }
        int curAdj = readSysInt("/proc/" + pid + "/oom_score_adj", 0);
        if (curAdj < 0) {
            writeSysFile("/proc/" + pid + "/oom_score_adj", "0");
        }
    }

    private static void writeSysFile(String path, String value) {
        try (FileOutputStream fos = new FileOutputStream(path)) {
            fos.write(value.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    private static List<Integer> resolveAllPids(String pkg) {
        ArrayList<Integer> list = new ArrayList<>();
        if (!isSafeToken(pkg)) {
            return list;
        }
        ShellOut out = execShell("pidof " + pkg, 2500);
        if (out.exitCode != 0 || out.output.isEmpty()) {
            return list;
        }
        for (String part : out.output.trim().split("\\s+")) {
            try {
                int pid = Integer.parseInt(part.trim());
                if (pid > 0 && !list.contains(pid)) {
                    list.add(pid);
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return list;
    }

    private static int resolveSinglePid(String pkg) {
        List<Integer> all = resolveAllPids(pkg);
        return all.isEmpty() ? -1 : all.get(0);
    }

    private static final class ShellOut {
        final int exitCode;
        final String output;

        ShellOut(int exitCode, String output) {
            this.exitCode = exitCode;
            this.output = output;
        }
    }

    private static ShellOut execShell(String cmd, int timeoutMs) {
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", cmd);
            pb.redirectErrorStream(true);
            java.lang.Process p = pb.start();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try (InputStream is = p.getInputStream()) {
                    byte[] b = new byte[4096];
                    int n;
                    while ((n = is.read(b)) > 0) {
                        if (buf.size() < 65536) {
                            buf.write(b, 0, Math.min(n, 65536 - buf.size()));
                        }
                    }
                } catch (Throwable ignored) {
                }
            }, "wgplus-daemon-io");
            reader.start();
            boolean finished = p.waitFor(Math.max(500, timeoutMs), TimeUnit.MILLISECONDS);
            if (!finished) {
                p.destroyForcibly();
                return new ShellOut(-2, "timeout");
            }
            reader.join(400);
            return new ShellOut(p.exitValue(), new String(buf.toByteArray(), StandardCharsets.UTF_8));
        } catch (Throwable t) {
            return new ShellOut(-1, t.getMessage() != null ? t.getMessage() : "error");
        }
    }

    static List<String> parseSafePackagesExcluding(String csv, String excludePkg) {
        ArrayList<String> list = new ArrayList<>();
        if (csv != null) {
            for (String p : csv.split(",")) {
                String trimmed = p.trim();
                if (isSafeToken(trimmed)
                        && !"NONE".equalsIgnoreCase(trimmed)
                        && !trimmed.equals(excludePkg)
                        && !list.contains(trimmed)) {
                    list.add(trimmed);
                }
            }
        }
        return list;
    }

    static boolean isSafeToken(String pkg) {
        if (pkg == null || pkg.isEmpty() || pkg.length() > 128) {
            return false;
        }
        for (int i = 0; i < pkg.length(); i++) {
            char c = pkg.charAt(i);
            boolean valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_';
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    static boolean isSafeComponent(String comp) {
        if (comp == null) {
            return false;
        }
        int slash = comp.indexOf('/');
        if (slash <= 0 || slash >= comp.length() - 1) {
            return false;
        }
        return isSafeToken(comp.substring(0, slash)) && isSafeToken(comp.substring(slash + 1));
    }

    static String shellQuoteSingle(String raw) {
        if (raw == null || raw.isEmpty() || raw.indexOf('\0') >= 0
                || raw.indexOf('\n') >= 0 || raw.indexOf('\r') >= 0) {
            return "";
        }
        return "'" + raw.replace("'", "'\"'\"'") + "'";
    }

    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }
}
