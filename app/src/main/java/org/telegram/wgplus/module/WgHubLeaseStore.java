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

    static final String PREF_OWNER_PKG = "leaseOwnerPkg";
    static final String PREF_PORT = "leasePort";
    static final String PREF_LEADER_EPOCH = "leaseLeaderEpoch";
    static final String PREF_EXPIRES_BOOT_MS = "leaseExpiresBootMs";
    static final String PREF_REVOKED_EPOCH = "leaseRevokedEpoch";
    static final String PREF_PROFILE_SIG = "leaseProfileSig";
    static final String PREF_HS_HEALTHY = "leaseHsHealthy";
    static final String PREF_UPDATED_BOOT_MS = "leaseUpdatedBootMs";

    private static final Object LOCK = new Object();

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
        return new LeaseSnapshot(
                prefs.getString(PREF_OWNER_PKG, ""),
                prefs.getInt(PREF_PORT, 0),
                prefs.getLong(PREF_LEADER_EPOCH, 0L),
                prefs.getLong(PREF_EXPIRES_BOOT_MS, 0L),
                prefs.getLong(PREF_REVOKED_EPOCH, 0L),
                prefs.getString(PREF_PROFILE_SIG, ""),
                prefs.getBoolean(PREF_HS_HEALTHY, false),
                prefs.getLong(PREF_UPDATED_BOOT_MS, 0L)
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
            boolean activeOther = isLeaseActive(snap, now) && !snap.ownerPkg.equals(ownerPkg);
            if (activeOther && epoch <= snap.leaderEpoch) {
                return false;
            }
            if (epoch < snap.leaderEpoch) {
                return false;
            }
            String safeSig = profileSig != null ? profileSig : "";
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
            prefs.edit()
                    .putLong(PREF_EXPIRES_BOOT_MS, expiresAt)
                    .putBoolean(PREF_HS_HEALTHY, hsHealthy)
                    .putLong(PREF_UPDATED_BOOT_MS, now)
                    .apply();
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
