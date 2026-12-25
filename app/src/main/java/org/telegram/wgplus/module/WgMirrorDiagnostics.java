package org.telegram.wgplus.module;

/**
 * Compact diagnostic helper for silent skip reasons during encrypted client sync mirroring.
 */
final class WgMirrorDiagnostics {

    static final String REASON_DAEMON_DEAD = "daemon_dead";
    static final String REASON_NO_TARGETS = "no_targets";
    static final String REASON_NO_MASTER_KEY = "no_master_key";
    static final String REASON_UNTRUSTED_PKG = "untrusted_pkg";
    static final String REASON_APP_INFO_ERR = "app_info_err";
    static final String REASON_KEY_WRITE_FAIL = "key_write_fail";

    private WgMirrorDiagnostics() {
    }

    static void logSkip(String reason, String pkg) {
        String safeReason = (reason != null && !reason.isEmpty()) ? reason : "unknown";
        String detail = (pkg != null && !pkg.isEmpty()) ? (safeReason + ":" + pkg) : safeReason;
        WgDiagnosticsLog.record("MIRROR", "SKIP", detail);
    }
}
