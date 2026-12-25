package org.telegram.wgplus.module;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;

import wgbridge.Wgbridge;

/**
 * VPN-aware network validation, cellular transport detection, non-racing MTU sync,
 * and outer-VPN handoff helpers extracted from {@link WgHealthAndContinuity} to stay
 * well under the per-file LOC ceiling and keep policy decisions unit-testable.
 */
final class WgNetworkHandoffHelper {
    private static final long[] RECOVERY_CHECK_DELAYS_MS = new long[]{1400L, 2800L};

    private WgNetworkHandoffHelper() {
    }

    static boolean isValidatedCapabilities(
            boolean hasInternet,
            boolean hasValidated,
            boolean isVpn,
            boolean underlyingValidated
    ) {
        if (!hasInternet) {
            return false;
        }
        if (hasValidated) {
            return true;
        }
        return isVpn && underlyingValidated;
    }

    static boolean isCellularTransport(
            boolean activeIsCellular,
            boolean activeIsVpn,
            boolean underlyingIsCellular
    ) {
        return activeIsCellular || (activeIsVpn && underlyingIsCellular);
    }

    static boolean shouldRetryOuterVpnTransition(
            boolean outerVpnChanged,
            boolean isCloudflare,
            boolean hsHealthy
    ) {
        return outerVpnChanged && (isCloudflare || !hsHealthy);
    }

    static boolean shouldNudgeOnHealthTransition(
            boolean wasReportedHealthy,
            boolean hsNow,
            boolean inForeground,
            boolean hostDegraded
    ) {
        if (!hsNow) {
            return false;
        }
        return !wasReportedHealthy || (inForeground && hostDegraded);
    }

    static long[] recoveryCheckDelaysMs() {
        return RECOVERY_CHECK_DELAYS_MS.clone();
    }

    static boolean isOsNetworkValidatedVpnAware(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return true;
        }
        try {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return true;
            }
            Network active = cm.getActiveNetwork();
            if (active == null) {
                return false;
            }
            NetworkCapabilities nc = cm.getNetworkCapabilities(active);
            if (nc == null) {
                return false;
            }
            boolean hasInternet = nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
            boolean hasValidated = nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            boolean isVpn = nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            boolean underlyingValidated = false;
            if (isVpn && hasInternet && !hasValidated) {
                underlyingValidated = hasValidatedUnderlyingNetwork(cm);
            }
            return isValidatedCapabilities(hasInternet, hasValidated, isVpn, underlyingValidated);
        } catch (Throwable ignored) {
            return true;
        }
    }

    static boolean isCellularNetworkActiveVpnAware(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return false;
        }
        try {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return false;
            }
            Network active = cm.getActiveNetwork();
            if (active == null) {
                return false;
            }
            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            if (caps == null) {
                return false;
            }
            boolean activeIsCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
            boolean activeIsVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            boolean underlyingIsCellular = false;
            if (activeIsVpn && !activeIsCellular) {
                underlyingIsCellular = hasCellularUnderlyingNetwork(cm);
            }
            return isCellularTransport(activeIsCellular, activeIsVpn, underlyingIsCellular);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasValidatedUnderlyingNetwork(ConnectivityManager cm) {
        Network[] all = cm.getAllNetworks();
        if (all == null) {
            return false;
        }
        for (Network net : all) {
            if (net == null) continue;
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                continue;
            }
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    && (Build.VERSION.SDK_INT < Build.VERSION_CODES.P
                            || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasCellularUnderlyingNetwork(ConnectivityManager cm) {
        Network[] all = cm.getAllNetworks();
        if (all == null) {
            return false;
        }
        boolean foundNonCell = false;
        boolean foundCell = false;
        for (Network net : all) {
            if (net == null) continue;
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                continue;
            }
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                            && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))) {
                continue;
            }
            if ((caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                    && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                foundNonCell = true;
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                foundCell = true;
            }
        }
        return foundCell && !foundNonCell;
    }

    static void syncHostLinkMtuSensorNoRebind(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return;
        }
        try {
            if (!NativeBridgeLoader.isLoaded()) {
                return;
            }
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return;
            }
            WgHealthAndContinuity.OuterVpnInfo vpnInfo = WgHealthAndContinuity.detectOuterVpnInfo(context);
            if (vpnInfo.active) {
                Wgbridge.setHostLinkMTUOnly(vpnInfo.mtu, true);
                return;
            }
            Network active = cm.getActiveNetwork();
            if (active == null) {
                return;
            }
            int linkMtu = 0;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                LinkProperties lp = cm.getLinkProperties(active);
                if (lp != null) {
                    linkMtu = lp.getMtu();
                }
            }
            Wgbridge.setHostLinkMTUOnly(linkMtu, false);
        } catch (Throwable ignored) {
        }
    }

    static boolean handleOuterVpnTransition(
            Context appCtx,
            String moduleApkPath,
            ClassLoader telegramClassLoader,
            WireGuardManager.TunnelConfig activeCfg,
            boolean outerVpnChanged,
            boolean outerVpnNow,
            String currentSig
    ) {
        if (!outerVpnChanged) {
            return false;
        }
        WgDiagnosticsLog.record("ROAM", "OUTER_VPN_CHANGE", "outerVpn=" + outerVpnNow + " sig=" + currentSig);
        boolean isCf = activeCfg != null && activeCfg.isCloudflareProfile();
        boolean hsOk = false;
        try {
            hsOk = NativeBridgeLoader.isLoaded() && Wgbridge.isHandshakeHealthy();
        } catch (Throwable ignored) {
        }
        if (!shouldRetryOuterVpnTransition(true, isCf, hsOk)) {
            return false;
        }
        if (activeCfg == null || !activeCfg.hasPeerConfigured()) {
            return false;
        }
        try {
            Wgbridge.resetActiveProxyConnections("outer_vpn_change");
            WireGuardManager.startAndBindProfile(appCtx, activeCfg, moduleApkPath, telegramClassLoader);
            return true;
        } catch (Throwable err) {
            if (WireGuardManager.sRoamRetryCount < WireGuardManager.MAX_ROAM_RETRIES) {
                WireGuardManager.sRoamRetryCount++;
                WireGuardManager.sLastReportedHsHealthy = false;
                WgHealthAndContinuity.scheduleDebouncedRoamingEvent(
                        appCtx,
                        moduleApkPath,
                        telegramClassLoader,
                        1500L * WireGuardManager.sRoamRetryCount,
                        true
                );
                WgDiagnosticsLog.record("ROAM", "OUTER_VPN_RETRY",
                        "attempt=" + WireGuardManager.sRoamRetryCount + " err=" + err.getClass().getSimpleName());
                return true;
            }
            return false;
        }
    }

    static void nudgeOnHealthRecovery(
            Context appCtx,
            ClassLoader telegramClassLoader,
            int activePort,
            boolean wasReportedHealthy,
            boolean hsNow
    ) {
        if (activePort <= 0 || telegramClassLoader == null) {
            return;
        }
        boolean inForeground = WireGuardManager.sAppInForeground;
        boolean hostDegraded = inForeground && hsNow && WgHealthAndContinuity.isLocalHostTelegramDegraded(appCtx);
        if (!shouldNudgeOnHealthTransition(wasReportedHealthy, hsNow, inForeground, hostDegraded)) {
            return;
        }
        WgProxyBinder.postBindTelegramProxy(
                appCtx,
                telegramClassLoader,
                true,
                activePort,
                WireGuardManager.isRouteCallsEnabled(appCtx),
                !wasReportedHealthy
        );
        XposedProxyReflector.smartRecoverTelegramConnections(telegramClassLoader, true);
        WgSyncAndCreds.scheduleHookHeartbeatImmediate(appCtx);
    }
}
