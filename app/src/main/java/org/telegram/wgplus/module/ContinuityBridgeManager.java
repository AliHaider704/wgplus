package org.telegram.wgplus.module;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.Process;
import android.provider.Settings;
import android.util.Log;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Coordinates the Sovereign Continuity stack across built-in Wireless ADB, self-privileged
 * Binder elevation, detached {@code wgplus_daemon}, silent {@link KeepaliveBridgeListenerService}
 * capability binding, and OS Doze/MARs/Data-Saver exemptions so Telegram stays continuously
 * responsive with zero persistent notifications and zero "1 active app" banners.
 */
public final class ContinuityBridgeManager {

    private static final String TAG = "WGPlusContinuity";
    private static final String PREFS_NAME = "wg_plus_module_continuity_prefs";
    private static final String KEY_STEALTH_HYBRID_ENABLED = "stealth_hybrid_enabled";
    private static final String KEY_WANTED_PACKAGES = "wanted_telegram_packages";
    private static final String KEY_DISALLOWED_PACKAGES = "disallowed_telegram_packages";
    private static final String KEY_REVOKED_CLEANED_PACKAGES = "revoked_cleaned_telegram_packages";

    public static final String TELEGRAM_KEEPALIVE_SERVICE = "org.telegram.messenger.NotificationsService";
    private static final String PKG_PLUS = "org.telegram.plus";
    private static final String PKG_OFFICIAL = "org.telegram.messenger";
    private static final String PKG_GOLD = "org.telegram.gold";
    static final List<String> DEFAULT_TARGET_PACKAGES = Arrays.asList(
            PKG_PLUS,
            PKG_OFFICIAL,
            PKG_GOLD,
            "org.telegram.messenger.beta",
            "org.telegram.messenger.web",
            "ir.ilmili.telegraph",
            "ir.p2021.telegraph",
            "com.radolyn.ayugram",
            "org.thunderdog.challegram",
            "xyz.nextalone.nagram",
            "uz.unnarsx.cherrygram",
            "tw.nekomimi.nekogram",
            "nekox.messenger",
            "org.forkgram.messenger",
            "org.forkclient.messenger",
            "com.exteragram.messenger",
            "it.octogram.android",
            "com.iMe.android",
            "app.nicegram"
    );

    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private static final Object PREFS_STATE_LOCK = new Object();
    private static final Set<String> sAppliedExemptPackages = ConcurrentHashMap.newKeySet();
    private static final ConcurrentHashMap<Integer, Long> sElevatedPids = new ConcurrentHashMap<>();
    private static volatile boolean sExemptionsAppliedOnce;
    private static final AtomicBoolean sWifiCallbackRegistered = new AtomicBoolean(false);

    public enum ContinuityTier {
        HYBRID_FULL,
        PRIVILEGED_ONLY,
        LISTENER_BOOT_GUARD,
        STANDARD_FGS
    }

    public static final class StealthSnapshot {
        public final boolean stealthHybridEnabled;
        public final boolean forcedImportant;
        public final boolean listenerEnabled;
        public final boolean listenerConnected;
        public final boolean stealthProtected;
        public final ContinuityTier tier;
        public final boolean rootActive;
        public final boolean selfPrivileged;
        public final boolean daemonActive;
        public final boolean builtinAdbPaired;

        public StealthSnapshot(
                boolean stealthHybridEnabled,
                boolean forcedImportant,
                boolean listenerEnabled,
                boolean listenerConnected,
                boolean stealthProtected,
                ContinuityTier tier,
                boolean rootActive,
                boolean selfPrivileged,
                boolean daemonActive,
                boolean builtinAdbPaired
        ) {
            this.stealthHybridEnabled = stealthHybridEnabled;
            this.forcedImportant = forcedImportant;
            this.listenerEnabled = listenerEnabled;
            this.listenerConnected = listenerConnected;
            this.stealthProtected = stealthProtected;
            this.tier = tier;
            this.rootActive = rootActive;
            this.selfPrivileged = selfPrivileged;
            this.daemonActive = daemonActive;
            this.builtinAdbPaired = builtinAdbPaired;
        }
    }

    private ContinuityBridgeManager() {
    }

    private static SharedPreferences prefs(Context context) {
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        return appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static boolean isStealthHybridEnabled(Context context) {
        if (context == null) {
            return true;
        }
        return prefs(context).getBoolean(KEY_STEALTH_HYBRID_ENABLED, true);
    }

    public static void setStealthHybridEnabled(Context context, boolean enabled) {
        if (context == null) {
            return;
        }
        prefs(context).edit().putBoolean(KEY_STEALTH_HYBRID_ENABLED, enabled).apply();
        KeepaliveBridgeListenerService.syncBindings();
        if (!enabled) {
            releaseElevatedPids(context);
        } else {
            activateHybridAsync(context, null);
        }
        notifyInstalledTelegramServices(context);
    }

    public static List<String> getInstalledTargetPackages(Context context) {
        if (context == null) {
            return Collections.emptyList();
        }
        ArrayList<String> installed = new ArrayList<>();
        for (String pkg : DEFAULT_TARGET_PACKAGES) {
            if (isPackageInstalled(context, pkg) && !installed.contains(pkg)) {
                installed.add(pkg);
            }
        }
        return installed;
    }

    public static Set<String> getWantedPackages(Context context) {
        if (context == null) {
            return Collections.emptySet();
        }
        Set<String> stored;
        Set<String> disallowed;
        synchronized (PREFS_STATE_LOCK) {
            SharedPreferences p = prefs(context);
            stored = new HashSet<>(p.getStringSet(KEY_WANTED_PACKAGES, Collections.emptySet()));
            disallowed = new HashSet<>(p.getStringSet(KEY_DISALLOWED_PACKAGES, Collections.emptySet()));
        }
        Map<String, Boolean> hookStates = KeepaliveStatusProvider.getHookedPackageAwakeStates(context);
        PackageManager pm = null;
        try {
            pm = context.getPackageManager();
        } catch (Throwable ignored) {
        }
        String selfPkg = context.getPackageName();

        HashSet<String> result = new HashSet<>();
        if (stored != null) {
            for (String pkg : stored) {
                if (pkg == null || pkg.isEmpty() || pkg.equals(selfPkg)) {
                    continue;
                }
                if (disallowed != null && disallowed.contains(pkg)) {
                    continue;
                }
                if (Boolean.FALSE.equals(hookStates.get(pkg))) {
                    continue;
                }
                if (pm == null || isPackageInstalled(context, pkg)) {
                    result.add(pkg);
                }
            }
        }
        for (Map.Entry<String, Boolean> e : hookStates.entrySet()) {
            String pkg = e.getKey();
            if (pkg == null || pkg.isEmpty() || pkg.equals(selfPkg) || !Boolean.TRUE.equals(e.getValue())) {
                continue;
            }
            if (disallowed != null && disallowed.contains(pkg)) {
                continue;
            }
            if (pm == null || isPackageInstalled(context, pkg)) {
                result.add(pkg);
            }
        }
        return result;
    }

    public static boolean markPackageAwakeWanted(Context context, String pkg, boolean wanted) {
        if (context == null || pkg == null || pkg.isEmpty() || pkg.equals(context.getPackageName())) {
            return false;
        }
        synchronized (PREFS_STATE_LOCK) {
            SharedPreferences p = prefs(context);
            HashSet<String> wantedSet = new HashSet<>(p.getStringSet(KEY_WANTED_PACKAGES, Collections.emptySet()));
            HashSet<String> disallowedSet = new HashSet<>(p.getStringSet(KEY_DISALLOWED_PACKAGES, Collections.emptySet()));
            boolean changed;
            if (wanted) {
                boolean added = wantedSet.add(pkg);
                boolean removedDis = disallowedSet.remove(pkg);
                changed = added || removedDis;
            } else {
                boolean removed = wantedSet.remove(pkg);
                boolean addedDis = disallowedSet.add(pkg);
                changed = removed || addedDis;
                sAppliedExemptPackages.remove(pkg);
            }
            if (changed) {
                p.edit()
                        .putStringSet(KEY_WANTED_PACKAGES, wantedSet)
                        .putStringSet(KEY_DISALLOWED_PACKAGES, disallowedSet)
                        .apply();
            }
            return changed;
        }
    }

    public static void resetRevocationCache(Context context) {
        sAppliedExemptPackages.clear();
        if (context == null) {
            return;
        }
        synchronized (PREFS_STATE_LOCK) {
            prefs(context).edit().remove(KEY_REVOKED_CLEANED_PACKAGES).apply();
        }
    }

    public static void syncActiveTargetStateFromHeartbeat(Context context, String pkg, boolean activeWanted) {
        if (context == null || pkg == null || pkg.isEmpty() || pkg.equals(context.getPackageName())) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        boolean changed = markPackageAwakeWanted(appCtx, pkg, activeWanted);
        if (changed) {
            reconcileScopedContinuityTargetsAsync(appCtx, false);
        }
    }

    public static List<String> collectActiveContinuityTargetsAndModule(Context context) {
        if (context == null) {
            return Collections.emptyList();
        }
        ArrayList<String> pkgs = new ArrayList<>();
        String selfPkg = context.getPackageName();
        if (selfPkg != null && !selfPkg.isEmpty()) {
            pkgs.add(selfPkg);
        }
        for (String p : getWantedPackages(context)) {
            if (p != null && !p.isEmpty() && !pkgs.contains(p) && isPackageInstalled(context, p)) {
                pkgs.add(p);
            }
        }
        return pkgs;
    }

    public static void reconcileScopedContinuityTargetsAsync(Context context, boolean forceRevokeSweep) {
        if (context == null) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        WORKER.execute(() -> reconcileScopedContinuityTargetsInternal(appCtx, forceRevokeSweep));
    }

    static void reconcileScopedContinuityTargetsInternal(Context appCtx, boolean forceRevokeSweep) {
        if (appCtx == null) {
            return;
        }
        try {
            boolean stealthEnabled = isStealthHybridEnabled(appCtx);
            Set<String> activeWanted = stealthEnabled ? getWantedPackages(appCtx) : Collections.emptySet();
            KeepaliveBridgeListenerService.syncBindings();

            boolean daemonAlive = PrivilegeBridge.isStandaloneDaemonAlive(appCtx);
            if (daemonAlive) {
                PrivilegeBridge.syncDaemonTargets(appCtx, activeWanted);
            }

            boolean canRevokeOs = daemonAlive
                    || BuiltinAdbKeyManager.isPaired(appCtx)
                    || PrivilegeBridge.isRootAvailablePassive(appCtx);
            if (!canRevokeOs) {
                return;
            }

            HashSet<String> cleanedSnapshot;
            synchronized (PREFS_STATE_LOCK) {
                cleanedSnapshot = new HashSet<>(
                        prefs(appCtx).getStringSet(KEY_REVOKED_CLEANED_PACKAGES, Collections.emptySet())
                );
            }
            HashSet<String> removedCleaned = new HashSet<>();
            HashSet<String> addedCleaned = new HashSet<>();

            for (String activePkg : activeWanted) {
                if (cleanedSnapshot.contains(activePkg) || !sAppliedExemptPackages.contains(activePkg)) {
                    if (PrivilegeBridge.applyPackageContinuityExemptions(appCtx, activePkg)) {
                        sAppliedExemptPackages.add(activePkg);
                        if (cleanedSnapshot.contains(activePkg)) {
                            removedCleaned.add(activePkg);
                        }
                    }
                }
            }

            String selfPkg = appCtx.getPackageName();
            for (String installedPkg : getInstalledTargetPackages(appCtx)) {
                if (installedPkg == null || installedPkg.equals(selfPkg) || activeWanted.contains(installedPkg)) {
                    continue;
                }
                if (forceRevokeSweep || !cleanedSnapshot.contains(installedPkg)) {
                    if (PrivilegeBridge.revokePackageContinuity(appCtx, installedPkg)) {
                        sAppliedExemptPackages.remove(installedPkg);
                        if (!cleanedSnapshot.contains(installedPkg)) {
                            addedCleaned.add(installedPkg);
                        }
                    }
                }
            }

            if (!removedCleaned.isEmpty() || !addedCleaned.isEmpty()) {
                synchronized (PREFS_STATE_LOCK) {
                    SharedPreferences p = prefs(appCtx);
                    HashSet<String> latest = new HashSet<>(
                            p.getStringSet(KEY_REVOKED_CLEANED_PACKAGES, Collections.emptySet())
                    );
                    latest.removeAll(removedCleaned);
                    latest.addAll(addedCleaned);
                    p.edit().putStringSet(KEY_REVOKED_CLEANED_PACKAGES, latest).apply();
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "reconcileScopedContinuityTargets warning: " + t.getMessage());
        }
    }

    public static boolean isPackageInstalled(Context context, String pkg) {
        if (context == null || pkg == null || pkg.isEmpty()) {
            return false;
        }
        try {
            PackageManager pm = context.getPackageManager();
            if (pm == null) {
                return false;
            }
            pm.getPackageInfo(pkg, 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static ContinuityTier computeContinuityTier(
            boolean stealthEnabled,
            boolean privilegedElevated,
            boolean listenerActive
    ) {
        if (!stealthEnabled) {
            return ContinuityTier.STANDARD_FGS;
        }
        if (privilegedElevated && listenerActive) {
            return ContinuityTier.HYBRID_FULL;
        }
        if (privilegedElevated) {
            return ContinuityTier.PRIVILEGED_ONLY;
        }
        if (listenerActive) {
            return ContinuityTier.LISTENER_BOOT_GUARD;
        }
        return ContinuityTier.STANDARD_FGS;
    }

    public static boolean isWirelessAdbUsable(Context context) {
        if (context == null || !BuiltinAdbKeyManager.isPaired(context)) {
            return false;
        }
        try {
            boolean devEnabled = Settings.Global.getInt(
                    context.getContentResolver(),
                    Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                    0
            ) == 1;
            if (!devEnabled) {
                return false;
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                boolean wifiAdb = Settings.Global.getInt(
                        context.getContentResolver(),
                        "adb_wifi_enabled",
                        0
                ) == 1;
                return wifiAdb
                        || PrivilegeBridge.hasSelfWriteSecureSettingsPermission(context)
                        || BuiltinAdbKeyManager.getDynamicTcpPort(context) == 5555;
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static String getActivePrivilegeMode(Context context) {
        if (context != null && PrivilegeBridge.isStandaloneDaemonAlive(context)) {
            return PrivilegeBridge.getLastDaemonUid() == 0 ? "ROOT_DAEMON" : "WGPLUS_DAEMON";
        }
        if (PrivilegeBridge.isRootAvailablePassive(context)) {
            return "ROOT";
        }
        boolean usableAdb = isWirelessAdbUsable(context);
        if (context != null && PrivilegeBridge.hasSelfProcessLimitPermission(context)) {
            return usableAdb ? "BUILTIN_ADB_SELF" : "SELF_PRIVILEGED";
        }
        if (usableAdb) {
            return "BUILTIN_ADB";
        }
        if (KeepaliveBridgeListenerService.isConnected()
                || (context != null && KeepaliveBridgeListenerService.isNotificationListenerEnabled(context))) {
            return "BOOT_GUARD";
        }
        return "STANDARD";
    }

    public static boolean hasAnyPrivilegeBackend(Context context) {
        if (PrivilegeBridge.isRootAvailablePassive(context)) {
            return true;
        }
        if (context == null) {
            return false;
        }
        return PrivilegeBridge.hasSelfProcessLimitPermission(context)
                || PrivilegeBridge.isStandaloneDaemonAlive(context)
                || isWirelessAdbUsable(context)
                || PrivilegeBridge.hasRootBinaryOnDisk();
    }

    public static void registerPassiveWifiRecovery(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return;
        }
        if (!sWifiCallbackRegistered.compareAndSet(false, true)) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        try {
            ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                sWifiCallbackRegistered.set(false);
                return;
            }
            NetworkRequest req = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .build();
            cm.registerNetworkCallback(req, new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    if (!isStealthHybridEnabled(appCtx)) {
                        return;
                    }
                    if (!isWirelessAdbUsable(appCtx) && !PrivilegeBridge.isRootAvailablePassive(appCtx)) {
                        return;
                    }
                    WORKER.execute(() -> {
                        try {
                            if (!PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                                if (PrivilegeBridge.isRootAvailablePassive(appCtx)) {
                                    List<String> pkgs = collectActiveContinuityTargetsAndModule(appCtx);
                                    String listenerComp = appCtx.getPackageName() + "/" + KeepaliveBridgeListenerService.class.getName();
                                    PrivilegeBridge.bootstrapRootOncePerBoot(appCtx, pkgs, listenerComp, true);
                                } else {
                                    WgAdbConnectionManager.getInstance(appCtx).bootstrapSovereignShell(true);
                                }
                            }
                            reconcileScopedContinuityTargetsInternal(appCtx, false);
                        } catch (Throwable ignored) {
                        }
                    });
                }
            });
        } catch (Throwable t) {
            sWifiCallbackRegistered.set(false);
            Log.w(TAG, "registerPassiveWifiRecovery warning: " + t.getMessage());
        }
    }

    public static void onDeviceBootOrPackageUpdated(Context context) {
        if (context == null) {
            return;
        }
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        registerPassiveWifiRecovery(appCtx);
        if (!isStealthHybridEnabled(appCtx)) {
            return;
        }
        activateHybridOneTap(appCtx);
    }

    public static StealthSnapshot ensureStealthProtection(
            Context context,
            String targetPkg,
            int targetPid,
            boolean wantsAlwaysAwake
    ) {
        if (context == null) {
            return new StealthSnapshot(true, false, false, false, false, ContinuityTier.STANDARD_FGS, false, false, false, false);
        }
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        boolean stealthEnabled = isStealthHybridEnabled(appCtx);

        boolean wantedChanged = false;
        if (targetPkg != null && !targetPkg.isEmpty()) {
            wantedChanged = markPackageAwakeWanted(appCtx, targetPkg, wantsAlwaysAwake);
        }

        boolean listenerEnabled = KeepaliveBridgeListenerService.isNotificationListenerEnabled(appCtx);
        if (!listenerEnabled && stealthEnabled && wantsAlwaysAwake) {
            PrivilegeBridge.selfHealNotificationListener(appCtx);
            listenerEnabled = KeepaliveBridgeListenerService.isNotificationListenerEnabled(appCtx);
        }
        boolean listenerConnected = KeepaliveBridgeListenerService.isConnected();

        boolean daemonAlive = PrivilegeBridge.isStandaloneDaemonAlive(appCtx);
        boolean rootReady = PrivilegeBridge.isRootAvailablePassive(appCtx);
        boolean selfPrivileged = PrivilegeBridge.hasSelfProcessLimitPermission(appCtx);
        boolean builtinAdbPaired = isWirelessAdbUsable(appCtx);
        boolean privilegeReady = daemonAlive || rootReady || selfPrivileged || builtinAdbPaired;

        if (!stealthEnabled || !wantsAlwaysAwake) {
            if (targetPid > 0 && privilegeReady) {
                PrivilegeBridge.applyProcessImportant(appCtx, targetPid, false);
                sElevatedPids.remove(targetPid);
            }
            KeepaliveBridgeListenerService.syncBindings();
            reconcileScopedContinuityTargetsAsync(appCtx, false);
            return new StealthSnapshot(
                    stealthEnabled,
                    false,
                    listenerEnabled,
                    listenerConnected,
                    false,
                    ContinuityTier.STANDARD_FGS,
                    rootReady,
                    selfPrivileged,
                    daemonAlive,
                    builtinAdbPaired
            );
        }

        boolean forcedImportant = false;
        if (privilegeReady) {
            ensureOsExemptionsAsync(appCtx, true);
            if ((rootReady || builtinAdbPaired) && !daemonAlive) {
                PrivilegeBridge.bootstrapStandaloneDaemonAsync(appCtx, new ArrayList<>(getWantedPackages(appCtx)));
            }
            if (targetPid > 0) {
                forcedImportant = PrivilegeBridge.applyProcessImportant(appCtx, targetPid, true);
                if (forcedImportant) {
                    sElevatedPids.put(targetPid, System.currentTimeMillis());
                }
            }
            if (!listenerConnected) {
                PrivilegeBridge.applyProcessImportant(appCtx, Process.myPid(), true);
            }
            if (wantedChanged) {
                reconcileScopedContinuityTargetsAsync(appCtx, false);
            }
        }

        boolean listenerBound = KeepaliveBridgeListenerService.syncBindings()
                && (targetPkg == null || targetPkg.isEmpty() || KeepaliveBridgeListenerService.isBoundForPackage(targetPkg));

        ContinuityTier tier = computeContinuityTier(true, forcedImportant, listenerBound || listenerConnected);
        boolean stealthProtected = tier != ContinuityTier.STANDARD_FGS;
        return new StealthSnapshot(
                true,
                forcedImportant,
                listenerEnabled,
                listenerConnected,
                stealthProtected,
                tier,
                rootReady,
                selfPrivileged,
                daemonAlive,
                builtinAdbPaired
        );
    }

    public static StealthSnapshot captureStatusSnapshot(Context context) {
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        boolean stealthEnabled = isStealthHybridEnabled(appCtx);
        boolean listenerEnabled = KeepaliveBridgeListenerService.isNotificationListenerEnabled(appCtx);
        boolean listenerConnected = KeepaliveBridgeListenerService.isConnected();

        boolean daemonAlive = PrivilegeBridge.isStandaloneDaemonAlive(appCtx);
        boolean rootReady = PrivilegeBridge.isRootAvailablePassive(appCtx);
        boolean selfPrivileged = PrivilegeBridge.hasSelfProcessLimitPermission(appCtx);
        boolean builtinAdbPaired = isWirelessAdbUsable(appCtx);
        boolean sovereignReady = daemonAlive || rootReady || selfPrivileged;
        boolean forcedImportant = sovereignReady && (!sElevatedPids.isEmpty() || daemonAlive || selfPrivileged);
        ContinuityTier tier = computeContinuityTier(stealthEnabled, sovereignReady, listenerConnected || listenerEnabled);
        boolean stealthProtected = tier != ContinuityTier.STANDARD_FGS;
        return new StealthSnapshot(
                stealthEnabled,
                forcedImportant,
                listenerEnabled,
                listenerConnected,
                stealthProtected,
                tier,
                rootReady,
                selfPrivileged,
                daemonAlive,
                builtinAdbPaired
        );
    }

    public static StealthSnapshot activateHybridOneTap(Context context) {
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        prefs(appCtx).edit().putBoolean(KEY_STEALTH_HYBRID_ENABLED, true).apply();
        registerPassiveWifiRecovery(appCtx);

        boolean daemonAlive = PrivilegeBridge.isStandaloneDaemonAlive(appCtx);
        boolean selfPrivileged = PrivilegeBridge.hasSelfProcessLimitPermission(appCtx);
        boolean builtinAdbPaired = isWirelessAdbUsable(appCtx);
        List<String> pkgs = collectActiveContinuityTargetsAndModule(appCtx);
        String listenerComp = appCtx.getPackageName() + "/" + KeepaliveBridgeListenerService.class.getName();

        boolean rootBootstrapped = false;
        if (!daemonAlive && !builtinAdbPaired && PrivilegeBridge.hasRootBinaryOnDisk()) {
            // Single consolidated su invocation once per boot (starts root daemon + exemptions)
            rootBootstrapped = PrivilegeBridge.bootstrapRootOncePerBoot(appCtx, pkgs, listenerComp, true);
            daemonAlive = PrivilegeBridge.isStandaloneDaemonAlive(appCtx);
        }

        boolean rootReady = rootBootstrapped || PrivilegeBridge.isRootAvailablePassive(appCtx);
        if (daemonAlive || selfPrivileged || builtinAdbPaired || rootReady) {
            PrivilegeBridge.selfHealNotificationListener(appCtx);
            if (!PrivilegeBridge.hasExemptionsAppliedThisBoot(appCtx)) {
                sExemptionsAppliedOnce = PrivilegeBridge.applyOsContinuityExemptions(appCtx, pkgs, listenerComp, true);
                if (sExemptionsAppliedOnce) {
                    sAppliedExemptPackages.addAll(pkgs);
                }
            } else {
                sExemptionsAppliedOnce = true;
            }

            // Boost processes ONLY via daemon/self Binder - never spawn per-package su calls!
            if (daemonAlive || selfPrivileged) {
                for (String pkg : getWantedPackages(appCtx)) {
                    List<Integer> pids = resolveRunningPidsViaDaemon(appCtx, pkg);
                    for (int pid : pids) {
                        if (PrivilegeBridge.applyProcessImportant(appCtx, pid, true)) {
                            sElevatedPids.put(pid, System.currentTimeMillis());
                        }
                    }
                }
            }
            if (!KeepaliveBridgeListenerService.isConnected()) {
                PrivilegeBridge.applyProcessImportant(appCtx, Process.myPid(), true);
            }
        }

        KeepaliveBridgeListenerService.syncBindings();
        notifyInstalledTelegramServices(appCtx);
        reconcileScopedContinuityTargetsAsync(appCtx, false);
        return captureStatusSnapshot(appCtx);
    }

    public static void activateHybridAsync(Context context, Runnable onDone) {
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        WORKER.execute(() -> {
            try {
                activateHybridOneTap(appCtx);
            } catch (Throwable t) {
                Log.w(TAG, "activateHybridAsync warning: " + t.getMessage());
            } finally {
                if (onDone != null) {
                    onDone.run();
                }
            }
        });
    }

    public static void onListenerConnectedAsync(Context context) {
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        WORKER.execute(() -> {
            try {
                if (isStealthHybridEnabled(appCtx)) {
                    if (hasAnyPrivilegeBackend(appCtx)) {
                        activateHybridOneTap(appCtx);
                    } else {
                        notifyInstalledTelegramServices(appCtx);
                    }
                }
            } catch (Throwable ignored) {
            }
        });
    }

    private static void ensureOsExemptionsAsync(Context appCtx, boolean grantListener) {
        if (sExemptionsAppliedOnce) {
            return;
        }
        sExemptionsAppliedOnce = true;
        WORKER.execute(() -> {
            try {
                List<String> pkgs = collectActiveContinuityTargetsAndModule(appCtx);
                String listenerComp = appCtx.getPackageName() + "/" + KeepaliveBridgeListenerService.class.getName();
                if (PrivilegeBridge.applyOsContinuityExemptions(appCtx, pkgs, listenerComp, grantListener)) {
                    sAppliedExemptPackages.addAll(pkgs);
                }
            } catch (Throwable ignored) {
            }
        });
    }

    private static void releaseElevatedPids(Context appCtx) {
        WORKER.execute(() -> {
            for (Integer pid : new ArrayList<>(sElevatedPids.keySet())) {
                if (pid != null && pid > 0) {
                    PrivilegeBridge.applyProcessImportant(appCtx, pid, false);
                }
                sElevatedPids.remove(pid);
            }
            reconcileScopedContinuityTargetsInternal(appCtx, false);
        });
    }

    static List<Integer> parsePidListOutput(PrivilegeBridge.ShellResult res) {
        ArrayList<Integer> pids = new ArrayList<>();
        if (res == null || res.output == null || res.output.isEmpty()) {
            return pids;
        }
        String[] parts = res.output.trim().split("\\s+");
        for (String p : parts) {
            try {
                int val = Integer.parseInt(p.trim());
                if (val > 0) {
                    pids.add(val);
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return pids;
    }

    private static List<Integer> resolveRunningPidsViaDaemon(Context context, String pkg) {
        if (context == null || !DaemonProcessHelper.isSafeToken(pkg) || !PrivilegeBridge.isStandaloneDaemonAlive(context)) {
            return new ArrayList<>();
        }
        PrivilegeBridge.ShellResult res = PrivilegeBridge.runDaemonOnlyCommand(context, "pidof " + pkg, 3000);
        return parsePidListOutput(res);
    }

    private static void notifyInstalledTelegramServices(Context context) {
        for (String pkg : getWantedPackages(context)) {
            if (!isPackageInstalled(context, pkg)) {
                continue;
            }
            try {
                Intent sync = new Intent(WireGuardManager.ACTION_SYNC_CONTINUITY);
                sync.setClassName(pkg, TELEGRAM_KEEPALIVE_SERVICE);
                context.startService(sync);
            } catch (Throwable ignored) {
                // Target may currently be stopped or restricted from background startService; harmless.
            }
        }
    }
}
