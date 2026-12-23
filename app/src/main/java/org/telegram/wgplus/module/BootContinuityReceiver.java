package org.telegram.wgplus.module;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Silent boot & package-upgrade continuity receiver.
 * Restores Layer 1 self-privilege immediately (even when strictly on Mobile Data without Wi-Fi),
 * schedules passive Wi-Fi/TCP daemon auto-healing via Built-in Wireless ADB (zero notifications),
 * and activates Kernel Root boosts if available.
 */
public class BootContinuityReceiver extends BroadcastReceiver {

    private static final String TAG = "WGPlusBoot";
    private static final long QUICKBOOT_MAX_ELAPSED_MS = 180_000L;
    static final AtomicBoolean sQuickbootHandled = new AtomicBoolean(false);
    private static final ExecutorService BOOT_EXEC = Executors.newSingleThreadExecutor();

    static boolean shouldAcceptQuickboot(long elapsedMs) {
        return elapsedMs >= 0L && elapsedMs <= QUICKBOOT_MAX_ELAPSED_MS;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        boolean isQuickboot = "android.intent.action.QUICKBOOT_POWERON".equals(action);
        if (isQuickboot) {
            long elapsedMs = 0L;
            try {
                elapsedMs = android.os.SystemClock.elapsedRealtime();
            } catch (Throwable ignored) {
                return;
            }
            if (!shouldAcceptQuickboot(elapsedMs) || !sQuickbootHandled.compareAndSet(false, true)) {
                return;
            }
        }
        boolean isBootOrModuleReplace = Intent.ACTION_BOOT_COMPLETED.equals(action)
                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)
                || isQuickboot;
        boolean isTargetPkgChange = Intent.ACTION_PACKAGE_ADDED.equals(action)
                || Intent.ACTION_PACKAGE_REPLACED.equals(action);
        if (!isBootOrModuleReplace && !isTargetPkgChange) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        if (isTargetPkgChange) {
            Uri data = intent.getData();
            String changedPkg = (data != null && "package".equals(data.getScheme()))
                    ? data.getSchemeSpecificPart()
                    : "";
            if (changedPkg == null || !KeepaliveStatusProvider.isSupportedTelegramPackage(changedPkg)) {
                return;
            }
            final PendingResult pending = goAsync();
            final String targetPkg = changedPkg;
            try {
                BOOT_EXEC.execute(() -> {
                    try {
                        Log.i(TAG, "Synchronizing newly installed/updated Telegram client: " + targetPkg);
                        KeepaliveStatusProvider.grantVisibilityToInstalledTargets(appCtx, true);
                        WireGuardManager.publishWorldReadableSyncBundle(appCtx);
                        KeepaliveStatusProvider.notifySyncChanged(appCtx);
                        if (PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                            ContinuityBridgeManager.onDeviceBootOrPackageUpdated(appCtx);
                        }
                    } catch (Throwable t) {
                        Log.w(TAG, "Target package sync warning: " + t.getMessage());
                    } finally {
                        finishSafely(pending);
                    }
                });
            } catch (Throwable t) {
                Log.w(TAG, "Target package executor warning: " + t.getMessage());
                finishSafely(pending);
            }
            return;
        }
        final PendingResult pending = goAsync();
        try {
            BOOT_EXEC.execute(() -> {
                try {
                    Log.i(TAG, "Restoring Sovereign continuity silently on event: " + action);
                    KeepaliveStatusProvider.grantVisibilityToInstalledTargets(appCtx, true);
                    WireGuardManager.publishWorldReadableSyncBundle(appCtx);
                    if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
                        KeepaliveStatusProvider.ensureModuleUpgradeHygiene(appCtx, true);
                    } else {
                        ContinuityBridgeManager.onDeviceBootOrPackageUpdated(appCtx);
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "Boot continuity restore warning: " + t.getMessage());
                } finally {
                    finishSafely(pending);
                }
            });
        } catch (Throwable t) {
            Log.w(TAG, "Boot executor warning: " + t.getMessage());
            finishSafely(pending);
        }
    }

    private static void finishSafely(PendingResult pending) {
        if (pending == null) {
            return;
        }
        try {
            pending.finish();
        } catch (Throwable ignored) {
        }
    }
}
