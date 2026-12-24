package org.telegram.wgplus.module;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;

import wgbridge.Wgbridge;

/**
 * Shared hub lease persistence with monotonic epoch fencing mirroring wgbridge-go/hub_lease.go.
 * Also centralizes local owner heartbeat reporting for shared tunnel transitions.
 */
final class WgHubLeaseStore {
    static final long HUB_LEASE_FG_TTL_MS = 10_000L;
    static final long HUB_LEASE_FG_RENEW_MS = 3_500L;
    static final long HUB_LEASE_BG_TTL_MS = 30_000L;
    static final long HUB_LEASE_BG_RENEW_MS = 12_000L;
    static final long HUB_LEASE_SEND_GRACE_MS = 250L;
    static final long MAX_HUB_LEASE_TTL_MS = 86_400_000L;
    static final long MAX_EPOCH_JUMP = 1024L;
    private static final long LEASE_TRANSIENT_BACKOFF_MS = 1_000L;

    static final String PREF_OWNER_PKG = "leaseOwnerPkg";
    static final String PREF_PORT = "leasePort";
    static final String PREF_LEADER_EPOCH = "leaseLeaderEpoch";
    static final String PREF_EXPIRES_BOOT_MS = "leaseExpiresBootMs";
    static final String PREF_REVOKED_EPOCH = "leaseRevokedEpoch";
    static final String PREF_PROFILE_SIG = "leaseProfileSig";
    static final String PREF_HS_HEALTHY = "leaseHsHealthy";
    static final String PREF_UPDATED_BOOT_MS = "leaseUpdatedBootMs";
    static final String PREF_SOCKS_PASS_HASH = "socksPassHash";

    static String computeSocksPassHash(String plainPass) {
        if (plainPass == null || plainPass.isEmpty()) {
            return "";
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(plainPass.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(d.length * 2);
            for (byte b : d) {
                hex.append(Character.forDigit((b >>> 4) & 0x0f, 16));
                hex.append(Character.forDigit(b & 0x0f, 16));
            }
            return hex.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static final Object LOCK = new Object();
    private static final Object HEARTBEAT_LOCK = new Object();
    private static final java.util.WeakHashMap<SharedPreferences, VolatileLeaseState> sVolatileLeaseStates =
            new java.util.WeakHashMap<>();
    private static volatile java.util.concurrent.ScheduledFuture<?> sLeaseHeartbeatFuture = null;
    private static volatile long sLeaseHeartbeatToken = 0L;

    private static final class VolatileLeaseState {
        final String ownerPkg;
        final long leaderEpoch;
        final long expiresBootMs;
        final long updatedBootMs;
        final boolean hsHealthy;

        VolatileLeaseState(String ownerPkg, long leaderEpoch, long expiresBootMs, long updatedBootMs, boolean hsHealthy) {
            this.ownerPkg = ownerPkg != null ? ownerPkg : "";
            this.leaderEpoch = leaderEpoch;
            this.expiresBootMs = expiresBootMs;
            this.updatedBootMs = updatedBootMs;
            this.hsHealthy = hsHealthy;
        }
    }

    static final class ClaimResult {
        final boolean ok;
        final boolean changed;
        final long leaderEpoch;
        final long revokedEpoch;
        final long expiresBootMs;
        final String errCode;

        ClaimResult(boolean ok, boolean changed, long leaderEpoch, long revokedEpoch, long expiresBootMs, String errCode) {
            this.ok = ok;
            this.changed = changed;
            this.leaderEpoch = leaderEpoch;
            this.revokedEpoch = revokedEpoch;
            this.expiresBootMs = expiresBootMs;
            this.errCode = errCode != null ? errCode : "";
        }
    }

    static final class RevokeResult {
        final boolean ok;
        final boolean shouldYieldLocal;
        final long leaderEpoch;
        final long revokedEpoch;
        final String ownerBefore;
        final String errCode;

        RevokeResult(boolean ok, boolean shouldYieldLocal, long leaderEpoch, long revokedEpoch, String ownerBefore, String errCode) {
            this.ok = ok;
            this.shouldYieldLocal = shouldYieldLocal;
            this.leaderEpoch = leaderEpoch;
            this.revokedEpoch = revokedEpoch;
            this.ownerBefore = ownerBefore != null ? ownerBefore : "";
            this.errCode = errCode != null ? errCode : "";
        }
    }

    interface BootClock {
        long elapsedRealtimeMs();
    }

    static final BootClock DEFAULT_CLOCK = () -> {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return 0L;
        }
    };

    static final class LeaseSnapshot {
        final String ownerPkg;
        final int port;
        final long leaderEpoch;
        final long expiresBootMs;
        final long revokedEpoch;
        final String profileSig;
        final boolean hsHealthy;
        final long updatedBootMs;

        LeaseSnapshot(
                String ownerPkg,
                int port,
                long leaderEpoch,
                long expiresBootMs,
                long revokedEpoch,
                String profileSig,
                boolean hsHealthy,
                long updatedBootMs
        ) {
            this.ownerPkg = ownerPkg != null ? ownerPkg : "";
            this.port = port;
            this.leaderEpoch = Math.max(0L, leaderEpoch);
            this.expiresBootMs = Math.max(0L, expiresBootMs);
            this.revokedEpoch = Math.max(0L, revokedEpoch);
            this.profileSig = profileSig != null ? profileSig : "";
            this.hsHealthy = hsHealthy;
            this.updatedBootMs = Math.max(0L, updatedBootMs);
        }
    }

    private WgHubLeaseStore() {
    }

    private static long addSaturated(long base, long delta) {
        if (delta <= 0L) {
            return base;
        }
        return (Long.MAX_VALUE - delta < base) ? Long.MAX_VALUE : (base + delta);
    }

    private static long safeNow(BootClock clock) {
        BootClock c = clock != null ? clock : DEFAULT_CLOCK;
        long now = c.elapsedRealtimeMs();
        return Math.max(0L, now);
    }

    private static boolean isExpired(LeaseSnapshot snap, long nowBootMs) {
        if (snap == null || snap.expiresBootMs <= 0L) {
            return true;
        }
        return nowBootMs > addSaturated(snap.expiresBootMs, HUB_LEASE_SEND_GRACE_MS);
    }

    static boolean isLeaseActive(LeaseSnapshot snap, long nowBootMs) {
        if (snap == null || snap.ownerPkg.isEmpty()) {
            return false;
        }
        if (snap.leaderEpoch <= snap.revokedEpoch) {
            return false;
        }
        return !isExpired(snap, nowBootMs);
    }

    static LeaseSnapshot readSnapshot(SharedPreferences prefs) {
        if (prefs == null) {
            return new LeaseSnapshot("", 0, 0L, 0L, 0L, "", false, 0L);
        }
        synchronized (LOCK) {
            return readSnapshotLocked(prefs);
        }
    }

    private static LeaseSnapshot readSnapshotLocked(SharedPreferences prefs) {
        String owner = prefs.getString(PREF_OWNER_PKG, "");
        long leaderEpoch = prefs.getLong(PREF_LEADER_EPOCH, 0L);
        long expiresBootMs = prefs.getLong(PREF_EXPIRES_BOOT_MS, 0L);
        long revokedEpoch = prefs.getLong(PREF_REVOKED_EPOCH, 0L);
        boolean hsHealthy = prefs.getBoolean(PREF_HS_HEALTHY, false);
        long updatedBootMs = prefs.getLong(PREF_UPDATED_BOOT_MS, 0L);
        VolatileLeaseState v = sVolatileLeaseStates.get(prefs);
        if (v != null && v.ownerPkg.equals(owner) && v.leaderEpoch == leaderEpoch && leaderEpoch > revokedEpoch) {
            expiresBootMs = v.expiresBootMs;
            updatedBootMs = v.updatedBootMs;
            hsHealthy = v.hsHealthy;
        }
        return new LeaseSnapshot(
                owner,
                prefs.getInt(PREF_PORT, 0),
                leaderEpoch,
                expiresBootMs,
                revokedEpoch,
                prefs.getString(PREF_PROFILE_SIG, ""),
                hsHealthy,
                updatedBootMs
        );
    }

    static long nextEpoch(SharedPreferences prefs) {
        if (prefs == null) {
            return 1L;
        }
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(prefs);
            long high = Math.max(snap.leaderEpoch, snap.revokedEpoch);
            return high == Long.MAX_VALUE ? Long.MAX_VALUE : (high + 1L);
        }
    }

    static boolean claimLease(
            SharedPreferences prefs,
            String ownerPkg,
            int port,
            long epoch,
            long ttlMs,
            String profileSig,
            boolean hsHealthy,
            BootClock clock
    ) {
        if (prefs == null || epoch <= 0L || ttlMs <= 0L || ttlMs > MAX_HUB_LEASE_TTL_MS) {
            return false;
        }
        if (!DaemonProcessHelper.isSafeToken(ownerPkg)) {
            return false;
        }
        long now = safeNow(clock);
        long expiresAt = addSaturated(now, ttlMs);
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(prefs);
            if (epoch <= snap.revokedEpoch) {
                return false;
            }
            if (epoch == snap.leaderEpoch && !ownerPkg.equals(snap.ownerPkg)) {
                return false;
            }
            boolean activeOther = isLeaseActive(snap, now) && !snap.ownerPkg.equals(ownerPkg);
            if (activeOther && epoch <= snap.leaderEpoch) {
                return false;
            }
            if (epoch < snap.leaderEpoch) {
                return false;
            }
            String safeSig = profileSig != null ? profileSig : "";
            sVolatileLeaseStates.remove(prefs);
            prefs.edit()
                    .putString(PREF_OWNER_PKG, ownerPkg)
                    .putInt(PREF_PORT, Math.max(0, port))
                    .putLong(PREF_LEADER_EPOCH, epoch)
                    .putLong(PREF_EXPIRES_BOOT_MS, expiresAt)
                    .putLong(PREF_REVOKED_EPOCH, snap.revokedEpoch)
                    .putString(PREF_PROFILE_SIG, safeSig)
                    .putBoolean(PREF_HS_HEALTHY, hsHealthy)
                    .putLong(PREF_UPDATED_BOOT_MS, now)
                    .apply();
            return true;
        }
    }

    static boolean renewLease(
            SharedPreferences prefs,
            String ownerPkg,
            long epoch,
            long ttlMs,
            boolean hsHealthy,
            BootClock clock
    ) {
        if (prefs == null || epoch <= 0L || ttlMs <= 0L || ttlMs > MAX_HUB_LEASE_TTL_MS) {
            return false;
        }
        if (!DaemonProcessHelper.isSafeToken(ownerPkg)) {
            return false;
        }
        long now = safeNow(clock);
        long expiresAt = addSaturated(now, ttlMs);
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(prefs);
            if (!snap.ownerPkg.equals(ownerPkg)
                    || snap.leaderEpoch != epoch
                    || epoch <= snap.revokedEpoch
                    || isExpired(snap, now)) {
                return false;
            }
            sVolatileLeaseStates.put(prefs, new VolatileLeaseState(ownerPkg, epoch, expiresAt, now, hsHealthy));
            long diskExpires = prefs.getLong(PREF_EXPIRES_BOOT_MS, 0L);
            boolean diskHs = prefs.getBoolean(PREF_HS_HEALTHY, false);
            boolean needsDiskFlush = (hsHealthy != diskHs)
                    || (diskExpires <= 0L)
                    || (expiresAt < diskExpires)
                    || ((diskExpires - now) < (ttlMs / 2L));
            if (needsDiskFlush) {
                prefs.edit()
                        .putLong(PREF_EXPIRES_BOOT_MS, expiresAt)
                        .putBoolean(PREF_HS_HEALTHY, hsHealthy)
                        .putLong(PREF_UPDATED_BOOT_MS, now)
                        .apply();
            }
            return true;
        }
    }

    static boolean revokeLease(SharedPreferences prefs, long epoch, BootClock clock) {
        if (prefs == null || epoch <= 0L) {
            return false;
        }
        long now = safeNow(clock);
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(prefs);
            long nextRevoked = Math.max(snap.revokedEpoch, epoch);
            SharedPreferences.Editor ed = prefs.edit()
                    .putLong(PREF_REVOKED_EPOCH, nextRevoked)
                    .putLong(PREF_UPDATED_BOOT_MS, now);
            if (epoch >= snap.leaderEpoch) {
                sVolatileLeaseStates.remove(prefs);
                ed.putString(PREF_OWNER_PKG, "")
                        .putInt(PREF_PORT, 0)
                        .putLong(PREF_EXPIRES_BOOT_MS, 0L)
                        .putLong(PREF_LEADER_EPOCH, Math.max(snap.leaderEpoch, epoch))
                        .putBoolean(PREF_HS_HEALTHY, false);
            }
            ed.apply();
            return true;
        }
    }

    private static long nextEpochLocked(SharedPreferences prefs) {
        LeaseSnapshot snap = readSnapshotLocked(prefs);
        long high = Math.max(snap.leaderEpoch, snap.revokedEpoch);
        return high == Long.MAX_VALUE ? Long.MAX_VALUE : (high + 1L);
    }

    private static void clearSharedOwnerFieldsPreservingEpochLocked(SharedPreferences.Editor ed) {
        ed.remove("port")
                .remove("sig")
                .remove("owner")
                .remove("profileId")
                .remove("profileName")
                .remove("socksUser")
                .remove("socksPass")
                .remove(PREF_SOCKS_PASS_HASH)
                .remove("lastHsSec")
                .remove("hsHealthy")
                .remove("updatedAt")
                .remove("updatedBootMs")
                .remove(PREF_OWNER_PKG)
                .remove(PREF_PORT)
                .remove(PREF_EXPIRES_BOOT_MS)
                .remove(PREF_PROFILE_SIG)
                .remove(PREF_HS_HEALTHY);
    }

    static ClaimResult claimOrRegisterAtomic(
            SharedPreferences sp,
            String ownerPkg,
            int port,
            long reqEpoch,
            long ttlMs,
            String sig,
            String profileId,
            String profileName,
            String socksUser,
            String encSocksPass,
            long lastHsSec,
            boolean hsHealthy,
            boolean allowPreempt,
            BootClock clock
    ) {
        return claimOrRegisterAtomic(
                sp, ownerPkg, port, reqEpoch, ttlMs, sig, profileId, profileName,
                socksUser, encSocksPass, "", lastHsSec, hsHealthy, allowPreempt, clock
        );
    }

    static ClaimResult claimOrRegisterAtomic(
            SharedPreferences sp,
            String ownerPkg,
            int port,
            long reqEpoch,
            long ttlMs,
            String sig,
            String profileId,
            String profileName,
            String socksUser,
            String encSocksPass,
            String socksPassHash,
            long lastHsSec,
            boolean hsHealthy,
            boolean allowPreempt,
            BootClock clock
    ) {
        if (sp == null || ttlMs <= 0L || ttlMs > MAX_HUB_LEASE_TTL_MS
                || (port != 0 && (port < 1 || port > 65535))
                || !DaemonProcessHelper.isSafeToken(ownerPkg)) {
            return new ClaimResult(false, false, 0L, 0L, 0L, "BAD_ARGS");
        }
        long now = safeNow(clock);
        long expiresAt = addSaturated(now, ttlMs);
        String safeSig = sig != null ? sig : "";
        String safeProfId = profileId != null ? profileId : "";
        String safeProfName = profileName != null ? profileName : "";
        String safeUser = socksUser != null ? socksUser : "";
        String safeEncPass = encSocksPass != null ? encSocksPass : "";
        String safePassHash = socksPassHash != null ? socksPassHash : "";
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(sp);
            long high = Math.max(snap.leaderEpoch, snap.revokedEpoch);
            long effEpoch;
            if (reqEpoch <= 0L) {
                if (!allowPreempt && isLeaseActive(snap, now) && !snap.ownerPkg.equals(ownerPkg)) {
                    return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "LEASE_HELD");
                }
                effEpoch = nextEpochLocked(sp);
            } else {
                if (reqEpoch > addSaturated(high, MAX_EPOCH_JUMP)) {
                    return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "EPOCH_JUMP");
                }
                if (reqEpoch <= snap.revokedEpoch) {
                    return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "REVOKED_EPOCH");
                }
                if (reqEpoch == snap.leaderEpoch && !ownerPkg.equals(snap.ownerPkg)) {
                    return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "EPOCH_ALIAS");
                }
                if (reqEpoch < snap.leaderEpoch) {
                    return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "STALE_EPOCH");
                }
                boolean activeOther = isLeaseActive(snap, now) && !snap.ownerPkg.equals(ownerPkg);
                if (activeOther && (!allowPreempt || reqEpoch <= snap.leaderEpoch)) {
                    return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "LEASE_HELD");
                }
                effEpoch = reqEpoch;
            }
            boolean passChanged;
            if (!safePassHash.isEmpty()) {
                String storedHash = sp.getString(PREF_SOCKS_PASS_HASH, "");
                passChanged = !java.security.MessageDigest.isEqual(
                        safePassHash.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        (storedHash != null ? storedHash : "").getBytes(java.nio.charset.StandardCharsets.UTF_8)
                );
            } else {
                passChanged = !safeEncPass.equals(sp.getString("socksPass", ""));
            }
            boolean changed = sp.getInt("port", -1) != port
                    || !safeSig.equals(sp.getString("sig", ""))
                    || !ownerPkg.equals(sp.getString("owner", ""))
                    || !safeProfId.equals(sp.getString("profileId", ""))
                    || !safeUser.equals(sp.getString("socksUser", ""))
                    || passChanged
                    || sp.getBoolean("hsHealthy", false) != hsHealthy;
            SharedPreferences.Editor ed = sp.edit()
                    .putString(PREF_OWNER_PKG, ownerPkg)
                    .putInt(PREF_PORT, Math.max(0, port))
                    .putLong(PREF_LEADER_EPOCH, effEpoch)
                    .putLong(PREF_EXPIRES_BOOT_MS, expiresAt)
                    .putLong(PREF_REVOKED_EPOCH, snap.revokedEpoch)
                    .putString(PREF_PROFILE_SIG, safeSig)
                    .putBoolean(PREF_HS_HEALTHY, hsHealthy)
                    .putLong(PREF_UPDATED_BOOT_MS, now)
                    .putInt("port", port)
                    .putString("sig", safeSig)
                    .putString("owner", ownerPkg)
                    .putString("profileId", safeProfId)
                    .putString("profileName", safeProfName)
                    .putString("socksUser", safeUser)
                    .putString("socksPass", safeEncPass)
                    .putLong("lastHsSec", lastHsSec)
                    .putBoolean("hsHealthy", hsHealthy)
                    .putLong("updatedAt", System.currentTimeMillis())
                    .putLong("updatedBootMs", now);
            if (!safePassHash.isEmpty()) {
                ed.putString(PREF_SOCKS_PASS_HASH, safePassHash);
            } else {
                ed.remove(PREF_SOCKS_PASS_HASH);
            }
            sVolatileLeaseStates.remove(sp);
            ed.apply();
            return new ClaimResult(true, changed, effEpoch, snap.revokedEpoch, expiresAt, "");
        }
    }

    static RevokeResult revokeAndClearIfAuthorized(
            SharedPreferences sp,
            String callerPkg,
            boolean isPrivileged,
            long reqEpoch,
            boolean allowTakeover,
            BootClock clock
    ) {
        if (sp == null || reqEpoch <= 0L) {
            return new RevokeResult(false, false, 0L, 0L, "", "BAD_EPOCH");
        }
        long now = safeNow(clock);
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(sp);
            long high = Math.max(snap.leaderEpoch, snap.revokedEpoch);
            if (reqEpoch > addSaturated(high, MAX_EPOCH_JUMP)) {
                return new RevokeResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.ownerPkg, "EPOCH_JUMP");
            }
            if (!isPrivileged && !allowTakeover && !snap.ownerPkg.isEmpty() && !snap.ownerPkg.equals(callerPkg)) {
                return new RevokeResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.ownerPkg, "NOT_OWNER");
            }
            if (reqEpoch < snap.leaderEpoch) {
                return new RevokeResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.ownerPkg, "STALE_EPOCH");
            }
            long nextRevoked = Math.max(snap.revokedEpoch, reqEpoch);
            long nextLeader = Math.max(snap.leaderEpoch, reqEpoch);
            boolean shouldYield = (reqEpoch > snap.revokedEpoch) || !snap.ownerPkg.isEmpty();
            SharedPreferences.Editor ed = sp.edit();
            clearSharedOwnerFieldsPreservingEpochLocked(ed);
            sVolatileLeaseStates.remove(sp);
            ed.putLong(PREF_REVOKED_EPOCH, nextRevoked)
                    .putLong(PREF_LEADER_EPOCH, nextLeader)
                    .putLong(PREF_UPDATED_BOOT_MS, now)
                    .apply();
            return new RevokeResult(true, shouldYield, nextLeader, nextRevoked, snap.ownerPkg, "");
        }
    }

    static boolean revokeAndClearIfOwnerAndEpochMatch(
            SharedPreferences sp,
            String expectedOwner,
            long expectedEpoch,
            BootClock clock
    ) {
        if (sp == null || expectedOwner == null || expectedOwner.isEmpty() || expectedEpoch <= 0L) {
            return false;
        }
        long now = safeNow(clock);
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(sp);
            if (!expectedOwner.equals(snap.ownerPkg) || snap.leaderEpoch != expectedEpoch) {
                return false;
            }
            long nextRevoked = Math.max(snap.revokedEpoch, expectedEpoch);
            SharedPreferences.Editor ed = sp.edit();
            clearSharedOwnerFieldsPreservingEpochLocked(ed);
            sVolatileLeaseStates.remove(sp);
            ed.putLong(PREF_REVOKED_EPOCH, nextRevoked)
                    .putLong(PREF_LEADER_EPOCH, Math.max(snap.leaderEpoch, expectedEpoch))
                    .putLong(PREF_UPDATED_BOOT_MS, now)
                    .apply();
            return true;
        }
    }

    static boolean clearIfOwnerAndPortMatches(SharedPreferences sp, String callerOwner, int clearPort) {
        if (sp == null) {
            return false;
        }
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(sp);
            String curOwner = sp.getString("owner", "");
            if (curOwner == null) curOwner = "";
            String leaseOwner = snap.ownerPkg;
            int curPort = sp.getInt("port", -1);
            boolean ownerOk = (curOwner.isEmpty() || curOwner.equals(callerOwner))
                    && (leaseOwner.isEmpty() || leaseOwner.equals(callerOwner));
            boolean portMismatch = (clearPort > 0 && curPort > 0 && clearPort != curPort);
            if (ownerOk && !portMismatch) {
                long nextRevoked = Math.max(snap.revokedEpoch, snap.leaderEpoch);
                SharedPreferences.Editor ed = sp.edit();
                clearSharedOwnerFieldsPreservingEpochLocked(ed);
                if (nextRevoked > snap.revokedEpoch) {
                    ed.putLong(PREF_REVOKED_EPOCH, nextRevoked);
                }
                sVolatileLeaseStates.remove(sp);
                ed.apply();
                return true;
            }
            return false;
        }
    }

    static void clearVolatileLeaseStatesForTest() {
        synchronized (LOCK) {
            sVolatileLeaseStates.clear();
        }
    }

    static void clearSharedOwnerFieldsPreservingEpoch(SharedPreferences sp) {
        if (sp == null) {
            return;
        }
        synchronized (LOCK) {
            SharedPreferences.Editor ed = sp.edit();
            clearSharedOwnerFieldsPreservingEpochLocked(ed);
            sVolatileLeaseStates.remove(sp);
            ed.apply();
        }
    }

    static void stopLeaseHeartbeat() {
        synchronized (HEARTBEAT_LOCK) {
            sLeaseHeartbeatToken++;
            java.util.concurrent.ScheduledFuture<?> f = sLeaseHeartbeatFuture;
            sLeaseHeartbeatFuture = null;
            if (f != null) {
                try {
                    f.cancel(false);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    static void ensureLeaseHeartbeatScheduled(final Context ctx) {
        if (ctx == null || WireGuardManager.sLocalHubLeaseEpoch <= 0L) {
            return;
        }
        synchronized (HEARTBEAT_LOCK) {
            java.util.concurrent.ScheduledFuture<?> existing = sLeaseHeartbeatFuture;
            if (existing != null && !existing.isDone() && !existing.isCancelled()) {
                return;
            }
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        long delayMs = WireGuardManager.sAppInForeground ? HUB_LEASE_FG_RENEW_MS : HUB_LEASE_BG_RENEW_MS;
        scheduleNextLeaseHeartbeat(appCtx, delayMs);
    }

    static void rescheduleLeaseHeartbeatForMode(final Context ctx, boolean inForeground) {
        if (ctx == null || WireGuardManager.sLocalHubLeaseEpoch <= 0L) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        // Force immediate renewal on FG<->BG transition so TTL matches new mode right away.
        WireGuardManager.sLastHubLeaseRenewBootMs = 0L;
        scheduleNextLeaseHeartbeat(appCtx, 50L);
    }

    private static void scheduleNextLeaseHeartbeat(final Context appCtx, long delayMs) {
        synchronized (HEARTBEAT_LOCK) {
            java.util.concurrent.ScheduledFuture<?> prev = sLeaseHeartbeatFuture;
            if (prev != null) {
                try {
                    prev.cancel(false);
                } catch (Throwable ignored) {
                }
            }
            final long token = ++sLeaseHeartbeatToken;
            sLeaseHeartbeatFuture = WireGuardManager.getGuardianExecutor().schedule(() -> {
                synchronized (HEARTBEAT_LOCK) {
                    if (token != sLeaseHeartbeatToken) {
                        return;
                    }
                }
                long epoch = WireGuardManager.sLocalHubLeaseEpoch;
                if (epoch <= 0L) {
                    return;
                }
                boolean hsNow = false;
                boolean running;
                try {
                    running = NativeBridgeLoader.isLoaded() && Wgbridge.isRunning();
                    if (running) {
                        hsNow = Wgbridge.isHandshakeHealthy();
                    }
                } catch (Throwable ignored) {
                    synchronized (HEARTBEAT_LOCK) {
                        if (token == sLeaseHeartbeatToken && WireGuardManager.sLocalHubLeaseEpoch > 0L) {
                            scheduleNextLeaseHeartbeat(appCtx, LEASE_TRANSIENT_BACKOFF_MS);
                        }
                    }
                    return;
                }
                if (!running) {
                    stopLeaseHeartbeat();
                    return;
                }
                boolean fg = WireGuardManager.sAppInForeground;
                long nextMs = renewLocalOwnerLeaseIfDue(appCtx, null, fg, hsNow);
                synchronized (HEARTBEAT_LOCK) {
                    if (nextMs >= 0L && token == sLeaseHeartbeatToken && WireGuardManager.sLocalHubLeaseEpoch > 0L) {
                        scheduleNextLeaseHeartbeat(appCtx, nextMs);
                    }
                }
            }, Math.max(50L, delayMs), java.util.concurrent.TimeUnit.MILLISECONDS);
        }
    }

    static boolean shouldAttemptUncontestedReclaim(long localEpoch, long providerLeaderEpoch, long providerRevokedEpoch) {
        return localEpoch > 0L && providerLeaderEpoch == localEpoch && localEpoch > providerRevokedEpoch;
    }

    static long computePreStartLeaseTtlMs(boolean inForeground) {
        return Math.max(HUB_LEASE_BG_TTL_MS, inForeground ? HUB_LEASE_FG_TTL_MS : HUB_LEASE_BG_TTL_MS);
    }

    static android.os.Bundle buildOwnerLeaseBundle(
            String ownerPkg,
            int port,
            long reqEpoch,
            long ttlMs,
            String sig,
            String profileId,
            String profileName,
            String socksUser,
            String socksPass,
            long lastHsSec,
            boolean hsHealthy
    ) {
        android.os.Bundle req = new android.os.Bundle();
        req.putString("owner", ownerPkg != null ? ownerPkg : "");
        req.putInt("port", port);
        req.putLong("leaderEpoch", reqEpoch);
        req.putLong("ttlMs", ttlMs);
        req.putString("sig", sig != null ? sig : "");
        req.putString("profileId", profileId != null ? profileId : "");
        req.putString("profileName", profileName != null ? profileName : "");
        req.putString("socksUser", socksUser != null ? socksUser : "");
        req.putString("socksPass", socksPass != null ? socksPass : "");
        req.putLong("lastHsSec", lastHsSec);
        req.putBoolean("hsHealthy", hsHealthy);
        req.putBoolean("forceTakeover", false);
        return req;
    }

    static ClaimResult reclaimUncontestedLeaseLocal(
            SharedPreferences sp,
            String ownerPkg,
            long localEpoch,
            long ttlMs,
            boolean hsHealthy,
            BootClock clock
    ) {
        if (sp == null || localEpoch <= 0L || ttlMs <= 0L || ttlMs > MAX_HUB_LEASE_TTL_MS
                || !DaemonProcessHelper.isSafeToken(ownerPkg)) {
            return new ClaimResult(false, false, 0L, 0L, 0L, "BAD_ARGS");
        }
        synchronized (LOCK) {
            LeaseSnapshot snap = readSnapshotLocked(sp);
            if (!shouldAttemptUncontestedReclaim(localEpoch, snap.leaderEpoch, snap.revokedEpoch)) {
                return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "NOT_RECLAIMABLE");
            }
            if (!ownerPkg.equals(snap.ownerPkg)) {
                return new ClaimResult(false, false, snap.leaderEpoch, snap.revokedEpoch, snap.expiresBootMs, "LEASE_HELD");
            }
            return claimOrRegisterAtomic(
                    sp,
                    ownerPkg,
                    Math.max(0, snap.port),
                    0L,
                    ttlMs,
                    snap.profileSig,
                    sp.getString("profileId", ""),
                    sp.getString("profileName", ""),
                    sp.getString("socksUser", ""),
                    sp.getString("socksPass", ""),
                    sp.getString(PREF_SOCKS_PASS_HASH, ""),
                    sp.getLong("lastHsSec", 0L),
                    hsHealthy,
                    false,
                    clock
            );
        }
    }

    static ClaimResult claimPreStartHubLease(
            Context appCtx,
            String profileSig,
            String profileId,
            String profileName,
            String socksUser,
            String socksPass,
            long ttlMs
    ) {
        if (appCtx == null) {
            return null;
        }
        long effTtl = Math.max(HUB_LEASE_BG_TTL_MS, ttlMs);
        String ownerPkg = appCtx.getPackageName();
        try {
            if ("org.telegram.wgplus.module".equals(ownerPkg)) {
                SharedPreferences sp = appCtx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                String safePass = socksPass != null ? socksPass : "";
                String encPass = safePass.isEmpty() ? "" : WgKeystoreCrypto.encrypt(safePass);
                String passHash = computeSocksPassHash(safePass);
                return claimOrRegisterAtomic(
                        sp, ownerPkg, 0, 0L, effTtl,
                        profileSig, profileId, profileName, socksUser, encPass, passHash,
                        0L, false, false, DEFAULT_CLOCK
                );
            }
            android.os.Bundle req = buildOwnerLeaseBundle(
                    ownerPkg, 0, 0L, effTtl,
                    profileSig, profileId, profileName, socksUser, socksPass, 0L, false
            );
            android.os.Bundle res = appCtx.getContentResolver().call(
                    WireGuardManager.STATUS_PROVIDER_URI,
                    KeepaliveStatusProvider.METHOD_CLAIM_HUB_LEASE,
                    ownerPkg,
                    req
            );
            if (res == null) {
                return null;
            }
            return new ClaimResult(
                    res.getBoolean("ok", false),
                    true,
                    res.getLong("leaderEpoch", 0L),
                    res.getLong("revokedEpoch", 0L),
                    res.getLong("expiresBootMs", 0L),
                    res.getString("errCode", "")
            );
        } catch (Throwable ignored) {
            return null;
        }
    }

    static void revokePreStartHubLeaseIfOwned(Context appCtx, long preStartEpoch) {
        if (appCtx == null || preStartEpoch <= 0L) {
            return;
        }
        String ownerPkg = appCtx.getPackageName();
        try {
            if ("org.telegram.wgplus.module".equals(ownerPkg)) {
                SharedPreferences sp = appCtx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                revokeAndClearIfOwnerAndEpochMatch(sp, ownerPkg, preStartEpoch, DEFAULT_CLOCK);
            } else {
                android.os.Bundle req = new android.os.Bundle();
                req.putString("owner", ownerPkg);
                req.putLong("leaderEpoch", preStartEpoch);
                req.putBoolean("yieldLocal", false);
                appCtx.getContentResolver().call(
                        WireGuardManager.STATUS_PROVIDER_URI,
                        KeepaliveStatusProvider.METHOD_REVOKE_HUB_LEASE,
                        ownerPkg,
                        req
                );
            }
        } catch (Throwable ignored) {
        }
        try {
            if (NativeBridgeLoader.isLoaded()) {
                Wgbridge.revokeHubLease(preStartEpoch);
            }
        } catch (Throwable ignored) {
        }
        synchronized (WireGuardManager.class) {
            if (WireGuardManager.sLocalHubLeaseEpoch == preStartEpoch) {
                WireGuardManager.sLocalHubLeaseEpoch = 0L;
                WireGuardManager.sLastHubLeaseRenewBootMs = 0L;
            }
        }
    }

    /**
     * Checks lock-free whether the local owner's Go lease expired and renews/reclaims immediately.
     *
     * @return {@code true} if no local lease is active or it remains fresh/renewed; {@code false}
     *         if the lease was lost/revoked/yielded so callers abort outbound probes immediately.
     */
    static boolean ensureOwnerLeaseFreshBeforeTraffic(Context appCtx, String moduleApkPath, boolean hsHealthy) {
        if (appCtx == null || WireGuardManager.sLocalHubLeaseEpoch <= 0L) {
            return true;
        }
        try {
            if (!NativeBridgeLoader.isLoaded() || !Wgbridge.isRunning() || !Wgbridge.isHubLeaseExpired()) {
                return true;
            }
        } catch (Throwable ignored) {
            return true;
        }
        WireGuardManager.sLastHubLeaseRenewBootMs = 0L;
        return renewLocalOwnerLeaseIfDue(appCtx, moduleApkPath, WireGuardManager.sAppInForeground, hsHealthy) >= 0L;
    }

    /**
     * Renews the local owner's hub lease with the provider FIRST, then arms Go only after
     * authoritative provider confirmation.
     *
     * @return next renewal delay in ms ({@code > 0}), or {@code -1L} when lease is gone/revoked.
     */
    static long renewLocalOwnerLeaseIfDue(
            Context appCtx,
            String moduleApkPath,
            boolean inForeground,
            boolean hsHealthy
    ) {
        if (appCtx == null) {
            return -1L;
        }
        long epoch = WireGuardManager.sLocalHubLeaseEpoch;
        if (epoch <= 0L) {
            return -1L;
        }
        long now = safeNow(DEFAULT_CLOCK);
        long renewEvery = inForeground ? HUB_LEASE_FG_RENEW_MS : HUB_LEASE_BG_RENEW_MS;
        long lastRenew = WireGuardManager.sLastHubLeaseRenewBootMs;
        if (lastRenew > 0L && now >= lastRenew && (now - lastRenew) < renewEvery) {
            return Math.max(50L, renewEvery - (now - lastRenew));
        }
        long ttlMs = inForeground ? HUB_LEASE_FG_TTL_MS : HUB_LEASE_BG_TTL_MS;
        boolean providerAnswered = false;
        boolean ok = false;
        long providerLeaderEpoch = 0L;
        long revokedEpoch = 0L;
        String ownerPkg = appCtx.getPackageName();
        boolean isCompanion = "org.telegram.wgplus.module".equals(ownerPkg);
        try {
            if (isCompanion) {
                SharedPreferences sp = appCtx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                ok = renewLease(sp, ownerPkg, epoch, ttlMs, hsHealthy, DEFAULT_CLOCK);
                LeaseSnapshot snap = readSnapshot(sp);
                providerLeaderEpoch = snap.leaderEpoch;
                revokedEpoch = snap.revokedEpoch;
                providerAnswered = true;
            } else {
                android.os.Bundle req = new android.os.Bundle();
                req.putString("owner", ownerPkg);
                req.putLong("leaderEpoch", epoch);
                req.putLong("ttlMs", ttlMs);
                req.putBoolean("hsHealthy", hsHealthy);
                android.os.Bundle res = appCtx.getContentResolver().call(
                        WireGuardManager.STATUS_PROVIDER_URI,
                        KeepaliveStatusProvider.METHOD_RENEW_HUB_LEASE,
                        ownerPkg,
                        req
                );
                if (res != null) {
                    ok = res.getBoolean("ok", false);
                    providerLeaderEpoch = res.getLong("leaderEpoch", 0L);
                    revokedEpoch = res.getLong("revokedEpoch", 0L);
                    providerAnswered = true;
                }
            }
        } catch (Throwable ignored) {
            providerAnswered = false;
        }
        if (WireGuardManager.sLocalHubLeaseEpoch != epoch) {
            return -1L;
        }
        if (!providerAnswered) {
            // Transient IPC error: retry in 1000ms without writing a negative timestamp or renewing Go blindly.
            return LEASE_TRANSIENT_BACKOFF_MS;
        }
        if (!ok) {
            if (shouldAttemptUncontestedReclaim(epoch, providerLeaderEpoch, revokedEpoch)) {
                ClaimResult reclaimed = attemptUncontestedReclaim(appCtx, ownerPkg, isCompanion, epoch, ttlMs, hsHealthy);
                if (reclaimed != null && reclaimed.ok && reclaimed.leaderEpoch > 0L) {
                    boolean committed = false;
                    synchronized (WireGuardManager.class) {
                        if (WireGuardManager.sLocalHubLeaseEpoch == epoch) {
                            WireGuardManager.sLocalHubLeaseEpoch = reclaimed.leaderEpoch;
                            WireGuardManager.sLastHubLeaseRenewBootMs = now;
                            try {
                                if (NativeBridgeLoader.isLoaded()) {
                                    Wgbridge.armHubLease(ownerPkg, reclaimed.leaderEpoch, ttlMs);
                                }
                            } catch (Throwable ignored) {
                            }
                            committed = true;
                        }
                    }
                    if (!committed) {
                        revokePreStartHubLeaseIfOwned(appCtx, reclaimed.leaderEpoch);
                        return -1L;
                    }
                    ensureLeaseHeartbeatScheduled(appCtx);
                    WgDiagnosticsLog.record("LEASE", "UNCONTESTED_RECLAIM",
                            "oldEpoch=" + epoch + " newEpoch=" + reclaimed.leaderEpoch);
                    return renewEvery;
                }
            }
            long revokeTarget = Math.max(revokedEpoch, epoch);
            WgSharedHubAndVoip.yieldLocalTunnelForForegroundClient(appCtx, revokeTarget);
            return -1L;
        }
        try {
            if (NativeBridgeLoader.isLoaded()) {
                Wgbridge.renewHubLease(epoch, ttlMs);
            }
        } catch (Throwable ignored) {
        }
        WireGuardManager.sLastHubLeaseRenewBootMs = now;
        return renewEvery;
    }

    private static ClaimResult attemptUncontestedReclaim(
            Context appCtx,
            String ownerPkg,
            boolean isCompanion,
            long epoch,
            long ttlMs,
            boolean hsHealthy
    ) {
        try {
            if (isCompanion) {
                SharedPreferences sp = appCtx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                return reclaimUncontestedLeaseLocal(sp, ownerPkg, epoch, ttlMs, hsHealthy, DEFAULT_CLOCK);
            }
            android.os.Bundle req = new android.os.Bundle();
            req.putString("owner", ownerPkg);
            req.putLong("expectedLeaderEpoch", epoch);
            req.putBoolean("reclaimUncontested", true);
            req.putLong("ttlMs", ttlMs);
            req.putBoolean("hsHealthy", hsHealthy);
            android.os.Bundle res = appCtx.getContentResolver().call(
                    WireGuardManager.STATUS_PROVIDER_URI,
                    KeepaliveStatusProvider.METHOD_CLAIM_HUB_LEASE,
                    ownerPkg,
                    req
            );
            if (res == null) {
                return null;
            }
            return new ClaimResult(
                    res.getBoolean("ok", false),
                    true,
                    res.getLong("leaderEpoch", 0L),
                    res.getLong("revokedEpoch", 0L),
                    res.getLong("expiresBootMs", 0L),
                    res.getString("errCode", "")
            );
        } catch (Throwable ignored) {
            return null;
        }
    }

    static void handleBoundPackageDiedAsync(final Context ctx, final String deadPkg) {
        if (ctx == null || deadPkg == null || deadPkg.isEmpty()) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        WireGuardManager.SYNC_EXEC.execute(() -> {
            try {
                SharedPreferences sp = appCtx.getSharedPreferences("wgplus_shared_tunnel", Context.MODE_PRIVATE);
                LeaseSnapshot snap = readSnapshot(sp);
                if (deadPkg.equals(snap.ownerPkg) && snap.leaderEpoch > 0L) {
                    if (revokeAndClearIfOwnerAndEpochMatch(sp, deadPkg, snap.leaderEpoch, DEFAULT_CLOCK)) {
                        KeepaliveStatusProvider.notifySyncChanged(appCtx);
                    }
                }
            } catch (Throwable ignored) {
            }
        });
    }

    static int reportLocalOwnerTunnelState(Context appCtx, String moduleApkPath, boolean hsHealthy) {
        WireGuardManager.sLastReportedHsHealthy = hsHealthy;
        int activePort = 0;
        try {
            activePort = (int) Wgbridge.getActivePort();
        } catch (Throwable ignored) {
        }
        if (activePort <= 0) {
            return 0;
        }
        WireGuardManager.TunnelConfig activeCfg = WireGuardManager.getConnectedProfile(appCtx, moduleApkPath);
        String sig = activeCfg != null
                ? (WireGuardManager.safeTrim(activeCfg.endpoint) + "|" + WireGuardManager.safeTrim(activeCfg.publicKey))
                : "";
        WireGuardManager.SocksCredsSnapshot creds = WireGuardManager.sSocksCreds;
        WgSharedHubAndVoip.registerSharedTunnel(
                appCtx,
                activePort,
                sig,
                activeCfg != null ? activeCfg.id : WireGuardManager.sConnectedProfileId,
                activeCfg != null ? activeCfg.name : "",
                creds.user,
                creds.pass
        );
        return activePort;
    }
}
