package org.telegram.wgplus.module;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;

/**
 * Non-exported receiver for native {@link PackageInstaller} session commit results.
 * Handles STATUS_PENDING_USER_ACTION, STATUS_SUCCESS, and STATUS_FAILURE* directly.
 */
public final class WgUpdateInstallReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, Integer.MIN_VALUE);
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);

        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = extractConfirmIntent(intent);
            if (confirm != null) {
                try {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    context.startActivity(confirm);
                    WgDiagnosticsLog.record("UPDATE", "INSTALL_PROMPT_SHOWN", "pending_user_action");
                } catch (Throwable t) {
                    WgDiagnosticsLog.handleCriticalCatch("UPDATE", "INSTALL_PROMPT_ERR", t);
                }
            } else {
                WgDiagnosticsLog.record("UPDATE", "INSTALL_PROMPT_MISSING", "null_extra_intent");
            }
            return;
        }

        if (status == PackageInstaller.STATUS_SUCCESS) {
            WgDiagnosticsLog.record("UPDATE", "INSTALL_SUCCESS", "package_installer_ok");
        } else {
            WgDiagnosticsLog.record(
                    "UPDATE",
                    "INSTALL_FAILED",
                    "status=" + status + " msg=" + (msg != null ? msg : "")
            );
        }

        final Context appCtx = context.getApplicationContext() != null
                ? context.getApplicationContext() : context;
        final PendingResult pr = goAsync();
        try {
            WireGuardManager.getGuardianExecutor().execute(() -> {
                try {
                    if (!WgInAppUpdater.isDownloadInFlight()) {
                        WgInAppUpdater.cleanupUpdateDir(appCtx);
                    }
                } catch (Throwable ignored) {
                } finally {
                    try {
                        pr.finish();
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable t) {
            try {
                pr.finish();
            } catch (Throwable ignored) {
            }
        }
    }

    @SuppressWarnings("deprecation")
    private static Intent extractConfirmIntent(Intent src) {
        if (Build.VERSION.SDK_INT >= 33) {
            return src.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
        }
        return src.getParcelableExtra(Intent.EXTRA_INTENT);
    }
}
