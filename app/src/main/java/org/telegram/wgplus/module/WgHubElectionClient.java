package org.telegram.wgplus.module;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import wgbridge.Wgbridge;

/**
 * Loopback WGP1 v2 control client implementing epoch-fenced hub lease RPCs and
 * multi-app convergence onto the canonical hub port 48729.
 */
final class WgHubElectionClient {
    static final int CANONICAL_HUB_PORT = 48729;
    static final int MAX_WGP1_WIRE_BYTES = 512;
    static final int MAX_WGP1_RESP_BYTES = 4096;
    static final int DEFAULT_TIMEOUT_MS = 800;

    interface Wgp1Transport {
        String send(int port, String pass, String command, int timeoutMs);
    }

    static final class RemoteLeaseStatus {
        final boolean armed;
        final String ownerId;
        final long leaderEpoch;
        final long remainingMs;
        final long graceMs;
        final boolean expired;
        final long sendDrops;
        final long bootTimeMs;

        RemoteLeaseStatus(
                boolean armed,
                String ownerId,
                long leaderEpoch,
                long remainingMs,
                long graceMs,
                boolean expired,
                long sendDrops,
                long bootTimeMs
        ) {
            this.armed = armed;
            this.ownerId = ownerId != null ? ownerId : "";
            this.leaderEpoch = leaderEpoch;
            this.remainingMs = remainingMs;
            this.graceMs = graceMs;
            this.expired = expired;
            this.sendDrops = sendDrops;
            this.bootTimeMs = bootTimeMs;
        }
    }

    static final class YieldStatus {
        final boolean yielded;
        final long leaderEpoch;

        YieldStatus(boolean yielded, long leaderEpoch) {
            this.yielded = yielded;
            this.leaderEpoch = leaderEpoch;
        }
    }

    static final class RpcResult {
        final boolean ok;
        final String errCode;
        final long epoch;
        final long ttlMs;

        RpcResult(boolean ok, String errCode, long epoch, long ttlMs) {
            this.ok = ok;
            this.errCode = errCode != null ? errCode : "";
            this.epoch = epoch;
            this.ttlMs = ttlMs;
        }
    }

    static final Wgp1Transport DEFAULT_TRANSPORT = WgHubElectionClient::sendDefault;

    private WgHubElectionClient() {
    }

    private static boolean hasCrlf(String s) {
        return s != null && (s.indexOf('\r') >= 0 || s.indexOf('\n') >= 0);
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

    private static boolean hasWhitespaceOrControl(String s) {
        if (s == null) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x1F || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    static String sendDefault(int port, String pass, String command, int timeoutMs) {
        if (isOnMainLooper()) {
            return "";
        }
        if (port < 1 || port > 65535 || command == null) {
            return "ERR ARGS";
        }
        String cmd = command.trim();
        String passTrim = pass != null ? pass.trim() : "";
        if (cmd.isEmpty() || hasCrlf(cmd) || hasCrlf(pass) || hasWhitespaceOrControl(passTrim)) {
            return "ERR ARGS";
        }
        String passTok = passTrim.isEmpty() ? "-" : passTrim;
        String wireLine = "WGP1 " + passTok + " " + cmd + "\n";
        byte[] wireBytes = wireLine.getBytes(StandardCharsets.UTF_8);
        if (wireBytes.length > MAX_WGP1_WIRE_BYTES) {
            return "ERR LINE_TOO_LONG";
        }
        int clampedTimeout = Math.max(80, Math.min(2000, timeoutMs));
        if (NativeBridgeLoader.isLoaded()) {
            try {
                String resp = Wgbridge.sendLocalWgp1Command(port, passTok, cmd, clampedTimeout);
                return resp != null ? resp.trim() : "";
            } catch (Throwable ignored) {
                return "";
            }
        }
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", port), clampedTimeout);
            sock.setSoTimeout(clampedTimeout);
            OutputStream out = sock.getOutputStream();
            out.write(wireBytes);
            out.flush();
            InputStream in = sock.getInputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream(256);
            byte[] single = new byte[1];
            while (buf.size() < MAX_WGP1_RESP_BYTES) {
                int r = in.read(single);
                if (r <= 0 || single[0] == '\n') {
                    break;
                }
                buf.write(single[0]);
            }
            return new String(buf.toByteArray(), StandardCharsets.UTF_8).trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String extractErrCode(String resp) {
        if (resp == null || resp.trim().isEmpty()) {
            return "ERR_EMPTY";
        }
        String t = resp.trim();
        if (t.startsWith("ERR ")) {
            String code = t.substring(4).trim();
            return code.isEmpty() ? "ERR" : code;
        }
        return t;
    }

    static boolean probeCapabilitiesV2(int port, String pass) {
        return probeCapabilitiesV2(port, pass, DEFAULT_TRANSPORT);
    }

    static boolean probeCapabilitiesV2(int port, String pass, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535) {
            return false;
        }
        String resp = transport.send(port, pass, "CAPABILITIES", DEFAULT_TIMEOUT_MS);
        return resp != null && "OK WGP1 v2".equals(resp.trim());
    }

    static RemoteLeaseStatus queryLeaseStatus(int port, String pass) {
        return queryLeaseStatus(port, pass, DEFAULT_TRANSPORT);
    }

    static RemoteLeaseStatus queryLeaseStatus(int port, String pass, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535) {
            return null;
        }
        String resp = transport.send(port, pass, "LEASE_STATUS", DEFAULT_TIMEOUT_MS);
        if (resp == null || !resp.trim().startsWith("OK ")) {
            return null;
        }
        String jsonStr = resp.trim().substring(3).trim();
        try {
            JSONObject obj = new JSONObject(jsonStr);
            return new RemoteLeaseStatus(
                    obj.optBoolean("armed", false),
                    obj.optString("ownerId", ""),
                    obj.optLong("leaderEpoch", 0L),
                    obj.optLong("remainingMs", 0L),
                    obj.optLong("graceMs", WgHubLeaseStore.HUB_LEASE_SEND_GRACE_MS),
                    obj.optBoolean("expired", false),
                    obj.optLong("sendDrops", 0L),
                    obj.optLong("bootTimeMs", 0L)
            );
        } catch (Throwable ignored) {
            return null;
        }
    }

    static RpcResult claimLease(int port, String pass, long epoch, long ttlMs, String ownerId) {
        return claimLease(port, pass, epoch, ttlMs, ownerId, DEFAULT_TRANSPORT);
    }

    static RpcResult claimLease(int port, String pass, long epoch, long ttlMs, String ownerId, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535
                || epoch <= 0L || ttlMs <= 0L || ttlMs > WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS
                || !DaemonProcessHelper.isSafeToken(ownerId)) {
            return new RpcResult(false, "ARGS", epoch, ttlMs);
        }
        String resp = transport.send(port, pass, "LEASE_CLAIM " + epoch + " " + ttlMs + " " + ownerId, DEFAULT_TIMEOUT_MS);
        if (resp != null && resp.trim().startsWith("OK ")) {
            String[] parts = resp.trim().split("\\s+");
            if (parts.length >= 3) {
                try {
                    return new RpcResult(true, "", Long.parseLong(parts[1]), Long.parseLong(parts[2]));
                } catch (NumberFormatException ignored) {
                }
            }
            return new RpcResult(true, "", epoch, ttlMs);
        }
        return new RpcResult(false, extractErrCode(resp), epoch, ttlMs);
    }

    static RpcResult renewLease(int port, String pass, long epoch, long ttlMs) {
        return renewLease(port, pass, epoch, ttlMs, DEFAULT_TRANSPORT);
    }

    static RpcResult renewLease(int port, String pass, long epoch, long ttlMs, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535
                || epoch <= 0L || ttlMs <= 0L || ttlMs > WgHubLeaseStore.MAX_HUB_LEASE_TTL_MS) {
            return new RpcResult(false, "ARGS", epoch, ttlMs);
        }
        String resp = transport.send(port, pass, "LEASE_RENEW " + epoch + " " + ttlMs, DEFAULT_TIMEOUT_MS);
        if (resp != null && resp.trim().startsWith("OK ")) {
            String[] parts = resp.trim().split("\\s+");
            if (parts.length >= 3) {
                try {
                    return new RpcResult(true, "", Long.parseLong(parts[1]), Long.parseLong(parts[2]));
                } catch (NumberFormatException ignored) {
                }
            }
            return new RpcResult(true, "", epoch, ttlMs);
        }
        return new RpcResult(false, extractErrCode(resp), epoch, ttlMs);
    }

    static YieldStatus queryYieldStatus(int port, String pass) {
        return queryYieldStatus(port, pass, DEFAULT_TRANSPORT);
    }

    static YieldStatus queryYieldStatus(int port, String pass, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535) {
            return null;
        }
        String resp = transport.send(port, pass, "YIELD_STATUS", DEFAULT_TIMEOUT_MS);
        if (resp == null || !resp.trim().startsWith("OK ")) {
            return null;
        }
        String[] parts = resp.trim().split("\\s+");
        if (parts.length < 3) {
            return null;
        }
        boolean yielded = "true".equalsIgnoreCase(parts[1]);
        try {
            long leaderEpoch = Long.parseLong(parts[2]);
            return new YieldStatus(yielded, leaderEpoch);
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    static RpcResult yieldEpoch(int port, String pass, long epoch) {
        return yieldEpoch(port, pass, epoch, DEFAULT_TRANSPORT);
    }

    static RpcResult yieldEpoch(int port, String pass, long epoch, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535 || epoch <= 0L) {
            return new RpcResult(false, "ARGS", epoch, 0L);
        }
        String resp = transport.send(port, pass, "YIELD_EPOCH " + epoch, DEFAULT_TIMEOUT_MS);
        if (resp != null && resp.trim().startsWith("OK YIELDED")) {
            String[] parts = resp.trim().split("\\s+");
            long outEpoch = epoch;
            if (parts.length >= 3) {
                try {
                    outEpoch = Long.parseLong(parts[2]);
                } catch (NumberFormatException ignored) {
                }
            }
            return new RpcResult(true, "", outEpoch, 0L);
        }
        return new RpcResult(false, extractErrCode(resp), epoch, 0L);
    }

    static String sanitizeCorrId(String corrId) {
        if (corrId == null) {
            return "-";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < corrId.length() && sb.length() < 64; i++) {
            char c = corrId.charAt(i);
            if (!Character.isWhitespace(c) && c > 0x1F && c != 0x7F) {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "-" : sb.toString();
    }

    static boolean setCorrelationContext(int port, String pass, String corrId, long opEpoch) {
        return setCorrelationContext(port, pass, corrId, opEpoch, DEFAULT_TRANSPORT);
    }

    static boolean setCorrelationContext(int port, String pass, String corrId, long opEpoch, Wgp1Transport transport) {
        if (transport == null || port < 1 || port > 65535 || opEpoch < 0L) {
            return false;
        }
        String cleanCorr = sanitizeCorrId(corrId);
        String resp = transport.send(port, pass, "SET_CORR " + cleanCorr + " " + opEpoch, 600);
        return resp != null && resp.trim().startsWith("OK");
    }

    /**
     * Multi-app single-tunnel convergence: if a cold-start race bound port > 48729 while
     * canonical port 48729 already runs the same profile, yield immediately onto 48729 so
     * only ONE WireGuard session owns the device PrivateKey.
     */
    static boolean tryConvergeOntoCanonicalHub(Context appCtx, String moduleApkPath, ClassLoader telegramClassLoader) {
        try {
            int myPort = (int) Wgbridge.getActivePort();
            if (myPort <= CANONICAL_HUB_PORT) {
                return false;
            }
            WireGuardManager.TunnelConfig activeCfg = WireGuardManager.getConnectedProfile(appCtx, moduleApkPath);
            String requiredSig = (activeCfg != null && activeCfg.hasPeerConfigured())
                    ? (WireGuardManager.safeTrim(activeCfg.endpoint) + "|" + WireGuardManager.safeTrim(activeCfg.publicKey))
                    : "";
            WgSharedHubAndVoip.Wgp1StatusResult canon = WgSharedHubAndVoip.queryLiveStatusWithFallback(
                    appCtx, moduleApkPath, CANONICAL_HUB_PORT, WireGuardManager.sSocksCreds.pass, requiredSig);
            if (canon != null && canon.running && canon.hsHealthy
                    && WgSharedHubAndVoip.wgp1ProfileSigMatches(appCtx, requiredSig, canon.profileSig)) {
                Wgbridge.setKillSwitchArmed(false);
                Wgbridge.stopKillSwitchGuard();
                Wgbridge.stopTunnel();
                WireGuardManager.SharedHubSnapshot prevHub = WireGuardManager.sSharedHub;
                String hubUser = (prevHub.user != null && !prevHub.user.isEmpty()) ? prevHub.user : WireGuardManager.sSocksCreds.user;
                String hubPass = (prevHub.pass != null && !prevHub.pass.isEmpty()) ? prevHub.pass : WireGuardManager.sSocksCreds.pass;
                WireGuardManager.updateSharedHubClient(CANONICAL_HUB_PORT, hubUser, hubPass, canon.hsSec, canon.hsHealthy);
                WireGuardManager.sCachedExternalSharedPort = CANONICAL_HUB_PORT;
                WireGuardManager.sLastSharedHubCheckMs = SystemClock.elapsedRealtime();
                WgSharedHubAndVoip.clearSharedTunnelForPort(appCtx, myPort);
                if (telegramClassLoader != null) {
                    WireGuardManager.sLastBoundPort = -1;
                    WireGuardManager.sLastBoundEnabled = null;
                    WgProxyBinder.postBindTelegramProxy(
                            appCtx, telegramClassLoader, true, CANONICAL_HUB_PORT, WireGuardManager.isRouteCallsEnabled(appCtx), true);
                    final ClassLoader nudgeCl = telegramClassLoader;
                    new Handler(Looper.getMainLooper()).postDelayed(() -> {
                        try {
                            XposedProxyReflector.smartRecoverTelegramConnections(nudgeCl, true);
                        } catch (Throwable ignored) {
                        }
                    }, 250L);
                }
                WgDiagnosticsLog.record("TUNNEL", "CONVERGE_SHARED", "yielded port=" + myPort + " -> " + CANONICAL_HUB_PORT);
                WgSyncAndCreds.scheduleHookHeartbeatImmediate(appCtx);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }
}
