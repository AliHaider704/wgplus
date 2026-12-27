package org.telegram.wgplus.module;

import org.telegram.wgplus.module.i18n.WgLocale;

import java.util.Locale;

/**
 * Six-language UI localization facade (EN, AR, RU, FA, ZH-CN, ZH-TW).
 * Delegates lookup and formatting to {@link WgLocale} while preserving
 * all legacy boolean-arabic overloads for backward compatibility.
 */
public final class WgStrings {

    public static final String LANG_EN = WgLocale.LANG_EN;
    public static final String LANG_AR = WgLocale.LANG_AR;
    public static final String LANG_RU = WgLocale.LANG_RU;
    public static final String LANG_FA = WgLocale.LANG_FA;
    public static final String LANG_ZH_CN = WgLocale.LANG_ZH_CN;
    public static final String LANG_ZH_TW = WgLocale.LANG_ZH_TW;
    public static final String[] SUPPORTED_LANGS = WgLocale.SUPPORTED_LANGS;
    public static final String VERSION_LABEL = "2.2.1";

    private static final String[] DEFAULT_PREFIXES = new String[]{
            "Server ", "خادم ", "Сервер ", "سرور ", "服务器 ", "伺服器 "
    };

    private WgStrings() {
    }

    public enum ErrorCode {
        EMPTY_CLIPBOARD,
        INVALID_CONF,
        FILE_READ_FAILED,
        MISSING_PRIVATE_KEY,
        MISSING_PUBLIC_KEY,
        MISSING_ENDPOINT,
        MISSING_ADDRESS,
        INVALID_KEY_FORMAT,
        INVALID_KEY_LENGTH,
        TUNNEL_STOPPED,
        NO_ACTIVE_PORT,
        VERIFY_ROUTE_FAILED,
        NATIVE_BRIDGE_FAILED,
        QR_NOT_FOUND,
        QR_ENCODE_FAILED,
        BACKUP_INVALID,
        PING_ALL_FAILED,
        MTU_DISCOVERY_FAILED
    }

    public static final class WgException extends Exception {
        public final ErrorCode code;
        public final String detail;

        public WgException(ErrorCode code) {
            super(code.name());
            this.code = code;
            this.detail = "";
        }

        public WgException(ErrorCode code, String detail, Throwable cause) {
            super(code.name() + (detail != null && !detail.isEmpty() ? ": " + detail : ""), cause);
            this.code = code;
            this.detail = detail == null ? "" : detail;
        }
    }

    public static String normalizeLang(String tag) { return WgLocale.normalize(tag); }
    public static String fromLocale(Locale locale) { return WgLocale.fromLocale(locale); }
    public static boolean isRtl(String lang) { return WgLocale.isRtl(lang); }
    public static String nativeLanguageName(String lang) { return WgLocale.nativeName(lang); }
    public static String langChipLabel(String lang) { return WgLocale.nativeName(lang); }
    public static String languagePickerTitle(String lang) { return WgLocale.get(lang, "languagePickerTitle"); }

    private static String toLang(boolean ar) { return ar ? LANG_AR : LANG_EN; }
    private static String iso(String lang, String v) { return isRtl(lang) ? ltr(v) : v; }

    /**
     * Wraps technical LTR tokens (IP, CIDR, host:port) in Unicode Left-to-Right Isolate
     * so punctuation never flips inside RTL Arabic or Persian sentences.
     */
    public static String ltr(String token) { return WgLocale.ltr(token); }

    /**
     * Normalizes auto-generated default profile names across all 6 UI languages.
     */
    public static String localizeProfileName(String rawName, boolean ar) {
        return localizeProfileName(rawName, toLang(ar));
    }

    public static String localizeProfileName(String rawName, String lang) {
        String clean = rawName == null ? "" : rawName.trim();
        if (clean.isEmpty()) {
            return "";
        }
        String suffix = extractDefaultProfileSuffix(clean);
        if (suffix != null) {
            String tpl = WgLocale.get(lang, "defaultProfileName");
            int pct = tpl.indexOf("%d");
            if (pct >= 0) {
                return tpl.substring(0, pct) + suffix + tpl.substring(pct + 2);
            }
            return prefixForLang(lang) + suffix;
        }
        return clean;
    }

    private static String prefixForLang(String lang) {
        switch (normalizeLang(lang)) {
            case LANG_AR: return "خادم ";
            case LANG_RU: return "Сервер ";
            case LANG_FA: return "سرور ";
            case LANG_ZH_CN: return "服务器 ";
            case LANG_ZH_TW: return "伺服器 ";
            default: return "Server ";
        }
    }

    public static String localizeProfileName(String rawName, boolean ar, int fallbackIndex) {
        return localizeProfileName(rawName, toLang(ar), fallbackIndex);
    }

    public static String localizeProfileName(String rawName, String lang, int fallbackIndex) {
        String localized = localizeProfileName(rawName, lang);
        return localized.isEmpty() ? defaultProfileName(lang, fallbackIndex) : localized;
    }

    public static boolean isDefaultProfileName(String rawName) {
        return rawName != null && extractDefaultProfileSuffix(rawName.trim()) != null;
    }

    private static String extractDefaultProfileSuffix(String trimmed) {
        String rest = null;
        for (String prefix : DEFAULT_PREFIXES) {
            int pLen = prefix.length();
            if (trimmed.length() > pLen && trimmed.regionMatches(true, 0, prefix, 0, pLen)) {
                rest = trimmed.substring(pLen).trim();
                break;
            }
        }
        if (rest == null || rest.isEmpty()) {
            return null;
        }
        String normalized = normalizeDigitsToAscii(rest);
        int idx = 0;
        while (idx < normalized.length() && normalized.charAt(idx) >= '0' && normalized.charAt(idx) <= '9') {
            idx++;
        }
        if (idx == 0) {
            return null;
        }
        if (idx == normalized.length()) {
            return normalized;
        }
        String tail = normalized.substring(idx).trim();
        if (tail.startsWith("(") && tail.endsWith(")") && tail.length() > 2) {
            String inner = tail.substring(1, tail.length() - 1).trim();
            if (!inner.isEmpty() && isAllAsciiDigits(inner)) {
                return normalized.substring(0, idx) + " (" + inner + ")";
            }
        }
        return null;
    }

    private static String normalizeDigitsToAscii(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= '\u0660' && c <= '\u0669') {
                sb.append((char) ('0' + (c - '\u0660')));
            } else if (c >= '\u06F0' && c <= '\u06F9') {
                sb.append((char) ('0' + (c - '\u06F0')));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean isAllAsciiDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return !s.isEmpty();
    }

    public static String floatingTriggerLabel(boolean ar) { return floatingTriggerLabel(toLang(ar)); }
    public static String floatingTriggerLabel(String lang) { return WgLocale.get(lang, "floatingTriggerLabel"); }

    public static String appTitle(boolean ar) { return appTitle(toLang(ar)); }
    public static String appTitle(String lang) { return WgLocale.get(lang, "appTitle"); }

    public static String langToggleLabel(boolean ar) { return ar ? "English" : "العربية"; }

    public static String themeToggleLabel(boolean ar, boolean isDark) { return themeToggleLabel(toLang(ar), isDark); }
    public static String themeToggleLabel(String lang, boolean isDark) { return WgLocale.get(lang, isDark ? "themeToggleLight" : "themeToggleDark"); }

    public static String statusActive(boolean ar, int port) { return statusActive(toLang(ar), port); }
    public static String statusActive(String lang, int port) { return WgLocale.format(lang, "statusActive", iso(lang, "127.0.0.1:" + port)); }

    public static String statusActiveWithProfile(boolean ar, String profileName, int port) { return statusActiveWithProfile(toLang(ar), profileName, port); }
    public static String statusActiveWithProfile(String lang, String profileName, int port) {
        String cleanName = localizeProfileName(profileName, lang);
        if (cleanName.isEmpty()) return statusActive(lang, port);
        return WgLocale.format(lang, "statusActiveWithProfile", cleanName, iso(lang, "127.0.0.1:" + port));
    }

    public static String statusConnecting(boolean ar) { return statusConnecting(toLang(ar)); }
    public static String statusConnecting(String lang) { return WgLocale.get(lang, "statusConnecting"); }

    public static String statusSwitchingTo(boolean ar, String profileName) { return statusSwitchingTo(toLang(ar), profileName); }
    public static String statusSwitchingTo(String lang, String profileName) {
        String cleanName = localizeProfileName(profileName, lang);
        return cleanName.isEmpty() ? statusConnecting(lang) : WgLocale.format(lang, "statusSwitchingTo", cleanName);
    }

    public static String statusStopped(boolean ar) { return statusStopped(toLang(ar)); }
    public static String statusStopped(String lang) { return WgLocale.get(lang, "statusStopped"); }

    public static String statusStoppedWithProfile(boolean ar, String profileName) { return statusStoppedWithProfile(toLang(ar), profileName); }
    public static String statusStoppedWithProfile(String lang, String profileName) {
        String cleanName = localizeProfileName(profileName, lang);
        return cleanName.isEmpty() ? statusStopped(lang) : WgLocale.format(lang, "statusStoppedWithProfile", cleanName);
    }

    public static String statusKillSwitchGuarded(boolean ar, String profileName) { return statusKillSwitchGuarded(toLang(ar), profileName); }
    public static String statusKillSwitchGuarded(String lang, String profileName) {
        String cleanName = localizeProfileName(profileName, lang);
        return cleanName.isEmpty() ? WgLocale.get(lang, "statusKillSwitchGuardedEmpty") : WgLocale.format(lang, "statusKillSwitchGuarded", cleanName);
    }

    public static String statusKillSwitchSubline(boolean ar) { return statusKillSwitchSubline(toLang(ar)); }
    public static String statusKillSwitchSubline(String lang) { return WgLocale.get(lang, "statusKillSwitchSubline"); }

    public static String statusEmptyHint(boolean ar) { return statusEmptyHint(toLang(ar)); }
    public static String statusEmptyHint(String lang) { return WgLocale.get(lang, "statusEmptyHint"); }

    public static String sharedTunnelActiveSubline(boolean ar, int port) { return sharedTunnelActiveSubline(toLang(ar), port); }
    public static String sharedTunnelActiveSubline(String lang, int port) { return WgLocale.format(lang, "sharedTunnelActiveSubline", iso(lang, "127.0.0.1:" + port)); }

    public static String statusAwaitingHandshakeWithProfile(boolean ar, String profileName) { return statusAwaitingHandshakeWithProfile(toLang(ar), profileName); }
    public static String statusAwaitingHandshakeWithProfile(String lang, String profileName) {
        String cleanName = localizeProfileName(profileName, lang);
        return cleanName.isEmpty() ? WgLocale.get(lang, "statusAwaitingHandshake") : WgLocale.format(lang, "statusAwaitingHandshakeWithProfile", cleanName);
    }

    public static String statusStalledWithProfile(boolean ar, String profileName) { return statusStalledWithProfile(toLang(ar), profileName); }
    public static String statusStalledWithProfile(String lang, String profileName) {
        String cleanName = localizeProfileName(profileName, lang);
        return cleanName.isEmpty() ? WgLocale.get(lang, "statusStalled") : WgLocale.format(lang, "statusStalledWithProfile", cleanName);
    }

    public static String statusStalledHint(boolean ar) { return statusStalledHint(toLang(ar)); }
    public static String statusStalledHint(String lang) { return WgLocale.get(lang, "statusStalledHint"); }

    public static String recoverAwgBtn(boolean ar) { return recoverAwgBtn(toLang(ar)); }
    public static String recoverAwgBtn(String lang) { return WgLocale.get(lang, "recoverAwgBtn"); }

    public static String recoverWarpBtn(boolean ar) { return recoverWarpBtn(toLang(ar)); }
    public static String recoverWarpBtn(String lang) { return WgLocale.get(lang, "recoverWarpBtn"); }

    public static String toastAwgRecovered(boolean ar, int port) { return toastAwgRecovered(toLang(ar), port); }
    public static String toastAwgRecovered(String lang, int port) { return WgLocale.format(lang, "toastAwgRecovered", iso(lang, "127.0.0.1:" + port)); }

    public static String liveStatsLine(boolean ar, long rxBytes, long txBytes, long lastHandshakeSec) { return liveStatsLine(toLang(ar), rxBytes, txBytes, lastHandshakeSec); }
    public static String liveStatsLine(String lang, long rxBytes, long txBytes, long lastHandshakeSec) {
        return WgLocale.format(lang, "liveStatsLine", formatBytes(lang, rxBytes), formatBytes(lang, txBytes), formatHandshakeAge(lang, lastHandshakeSec));
    }

    public static String formatBytes(boolean ar, long bytes) { return formatBytes(toLang(ar), bytes); }
    public static String formatBytes(String lang, long bytes) {
        if (bytes <= 0) return WgLocale.get(lang, "bytesZero");
        if (bytes < 1024) return WgLocale.format(lang, "bytesB", bytes);
        double kb = bytes / 1024.0;
        if (kb < 1024.0) return WgLocale.format(lang, "bytesKB", iso(lang, String.format(Locale.US, "%.1f", kb)));
        double mb = kb / 1024.0;
        if (mb < 1024.0) return WgLocale.format(lang, "bytesMB", iso(lang, String.format(Locale.US, "%.2f", mb)));
        return WgLocale.format(lang, "bytesGB", iso(lang, String.format(Locale.US, "%.2f", mb / 1024.0)));
    }

    public static String formatHandshakeAge(boolean ar, long handshakeEpochSec) { return formatHandshakeAge(toLang(ar), handshakeEpochSec); }
    public static String formatHandshakeAge(String lang, long handshakeEpochSec) {
        if (handshakeEpochSec <= 0) return WgLocale.get(lang, "handshakeWaiting");
        long diff = Math.max(0L, (System.currentTimeMillis() / 1000L) - handshakeEpochSec);
        if (diff < 60L) return WgLocale.format(lang, "handshakeSecAgo", diff);
        long mins = diff / 60L;
        if (mins < 60L) return WgLocale.format(lang, "handshakeMinAgo", mins);
        return WgLocale.format(lang, "handshakeHourAgo", mins / 60L);
    }

    public static String routeCallsLabel(boolean ar) { return routeCallsLabel(toLang(ar)); }
    public static String routeCallsLabel(String lang) { return WgLocale.get(lang, "routeCallsLabel"); }
    public static String autoStartLabel(boolean ar) { return autoStartLabel(toLang(ar)); }
    public static String autoStartLabel(String lang) { return WgLocale.get(lang, "autoStartLabel"); }
    public static String killSwitchLabel(boolean ar) { return killSwitchLabel(toLang(ar)); }
    public static String killSwitchLabel(String lang) { return WgLocale.get(lang, "killSwitchLabel"); }
    public static String autoFailoverLabel(boolean ar) { return autoFailoverLabel(toLang(ar)); }
    public static String autoFailoverLabel(String lang) { return WgLocale.get(lang, "autoFailoverLabel"); }
    public static String networkBatteryToggleBtn(boolean ar, boolean expanded) { return networkBatteryToggleBtn(toLang(ar), expanded); }
    public static String networkBatteryToggleBtn(String lang, boolean expanded) { return WgLocale.get(lang, expanded ? "networkBatteryToggleExpanded" : "networkBatteryToggleCollapsed"); }
    public static String encryptedDohLabel(boolean ar) { return encryptedDohLabel(toLang(ar)); }
    public static String encryptedDohLabel(String lang) { return WgLocale.get(lang, "encryptedDohLabel"); }
    public static String smartKeepaliveLabel(boolean ar) { return smartKeepaliveLabel(toLang(ar)); }
    public static String smartKeepaliveLabel(String lang) { return WgLocale.get(lang, "smartKeepaliveLabel"); }

    public static String connectPrimaryBtn(boolean ar) { return connectPrimaryBtn(toLang(ar)); }
    public static String connectPrimaryBtn(String lang) { return WgLocale.get(lang, "connectPrimaryBtn"); }
    public static String reconnectPrimaryBtn(boolean ar) { return reconnectPrimaryBtn(toLang(ar)); }
    public static String reconnectPrimaryBtn(String lang) { return WgLocale.get(lang, "reconnectPrimaryBtn"); }
    public static String switchToProfileBtn(boolean ar) { return switchToProfileBtn(toLang(ar)); }
    public static String switchToProfileBtn(String lang) { return WgLocale.get(lang, "switchToProfileBtn"); }
    public static String connectingBtn(boolean ar) { return connectingBtn(toLang(ar)); }
    public static String connectingBtn(String lang) { return WgLocale.get(lang, "connectingBtn"); }
    public static String disconnectBtn(boolean ar) { return disconnectBtn(toLang(ar)); }
    public static String disconnectBtn(String lang) { return WgLocale.get(lang, "disconnectBtn"); }

    public static String verifyBtnLabel(boolean ar) { return verifyBtnLabel(toLang(ar)); }
    public static String verifyBtnLabel(String lang) { return WgLocale.get(lang, "verifyBtnLabel"); }
    public static String verifyBtnBusy(boolean ar) { return verifyBtnBusy(toLang(ar)); }
    public static String verifyBtnBusy(String lang) { return WgLocale.get(lang, "verifyBtnBusy"); }
    public static String verifyLoadingBody(boolean ar) { return verifyLoadingBody(toLang(ar)); }
    public static String verifyLoadingBody(String lang) { return WgLocale.get(lang, "verifyLoadingBody"); }
    public static String verifySuccessTitle(boolean ar) { return verifySuccessTitle(toLang(ar)); }
    public static String verifySuccessTitle(String lang) { return WgLocale.get(lang, "verifySuccessTitle"); }
    public static String verifyExitIpLabel(boolean ar) { return verifyExitIpLabel(toLang(ar)); }
    public static String verifyExitIpLabel(String lang) { return WgLocale.get(lang, "verifyExitIpLabel"); }
    public static String verifyCountryLabel(boolean ar) { return verifyCountryLabel(toLang(ar)); }
    public static String verifyCountryLabel(String lang) { return WgLocale.get(lang, "verifyCountryLabel"); }
    public static String verifyLatencyLabel(boolean ar) { return verifyLatencyLabel(toLang(ar)); }
    public static String verifyLatencyLabel(String lang) { return WgLocale.get(lang, "verifyLatencyLabel"); }
    public static String verifyTelegramDcLabel(boolean ar) { return verifyTelegramDcLabel(toLang(ar)); }
    public static String verifyTelegramDcLabel(String lang) { return WgLocale.get(lang, "verifyTelegramDcLabel"); }
    public static String verifyVoipUdpLabel(boolean ar) { return verifyVoipUdpLabel(toLang(ar)); }
    public static String verifyVoipUdpLabel(String lang) { return WgLocale.get(lang, "verifyVoipUdpLabel"); }
    public static String formatLatency(boolean ar, long ms) { return ltr(ms + " ms"); }
    public static String formatLatency(String lang, long ms) { return ltr(ms + " ms"); }
    public static String formatTelegramDcStatus(boolean ar, boolean reachable, long ms) { return formatTelegramDcStatus(toLang(ar), reachable, ms); }
    public static String formatTelegramDcStatus(String lang, boolean reachable, long ms) { return reachable ? WgLocale.format(lang, "dcReachable", iso(lang, ms + " ms")) : WgLocale.get(lang, "dcUnreachable"); }
    public static String formatVoipUdpStatus(boolean ar, boolean ready, long ms, boolean routeCallsEnabled) { return formatVoipUdpStatus(toLang(ar), ready, ms, routeCallsEnabled); }
    public static String formatVoipUdpStatus(String lang, boolean ready, long ms, boolean routeCallsEnabled) {
        if (!routeCallsEnabled) return WgLocale.get(lang, "voipDisabled");
        return ready ? WgLocale.format(lang, "voipReady", iso(lang, ms + " ms")) : WgLocale.get(lang, "voipTcpFallback");
    }
    public static String verifyFailedTitle(boolean ar) { return verifyFailedTitle(toLang(ar)); }
    public static String verifyFailedTitle(String lang) { return WgLocale.get(lang, "verifyFailedTitle"); }

    public static String profilesSectionLabel(boolean ar) { return profilesSectionLabel(toLang(ar)); }
    public static String profilesSectionLabel(String lang) { return WgLocale.get(lang, "profilesSectionLabel"); }
    public static String profilesSectionCountLabel(boolean ar, int count) { return profilesSectionCountLabel(toLang(ar), count); }
    public static String profilesSectionCountLabel(String lang, int count) { return WgLocale.format(lang, "profilesSectionCountLabel", count); }
    public static String pingFastestBtn(boolean ar, boolean running) { return pingFastestBtn(toLang(ar), running); }
    public static String pingFastestBtn(String lang, boolean running) { return WgLocale.get(lang, running ? "pingFastestBusy" : "pingFastestBtn"); }
    public static String profileTapHint(boolean ar) { return profileTapHint(toLang(ar)); }
    public static String profileTapHint(String lang) { return WgLocale.get(lang, "profileTapHint"); }
    public static String profileConnectedTag(boolean ar) { return profileConnectedTag(toLang(ar)); }
    public static String profileConnectedTag(String lang) { return WgLocale.get(lang, "profileConnectedTag"); }
    public static String profileSelectedTag(boolean ar) { return profileSelectedTag(toLang(ar)); }
    public static String profileSelectedTag(String lang) { return WgLocale.get(lang, "profileSelectedTag"); }
    public static String profileAwgTag(boolean ar) { return profileAwgTag(toLang(ar)); }
    public static String profileAwgTag(String lang) { return WgLocale.get(lang, "profileAwgTag"); }
    public static String profilePingTag(boolean ar, int pingMs) { return profilePingTag(toLang(ar), pingMs); }
    public static String profilePingTag(String lang, int pingMs) { return pingMs == -1 ? WgLocale.get(lang, "profilePingTimeout") : formatLatency(lang, pingMs); }
    public static String profileEmptyEndpointHint(boolean ar) { return profileEmptyEndpointHint(toLang(ar)); }
    public static String profileEmptyEndpointHint(String lang) { return WgLocale.get(lang, "profileEmptyEndpointHint"); }
    public static String editInlineBtn(boolean ar) { return editInlineBtn(toLang(ar)); }
    public static String editInlineBtn(String lang) { return WgLocale.get(lang, "editInlineBtn"); }
    public static String deleteInlineBtn(boolean ar) { return deleteInlineBtn(toLang(ar)); }
    public static String deleteInlineBtn(String lang) { return WgLocale.get(lang, "deleteInlineBtn"); }
    public static String confirmDeleteTitle(boolean ar) { return confirmDeleteTitle(toLang(ar)); }
    public static String confirmDeleteTitle(String lang) { return WgLocale.get(lang, "confirmDeleteTitle"); }
    public static String confirmDeleteMessage(boolean ar, String profileName) { return confirmDeleteMessage(toLang(ar), profileName); }
    public static String confirmDeleteMessage(String lang, String profileName) { return WgLocale.format(lang, "confirmDeleteMessage", localizeProfileName(profileName, lang)); }
    public static String cancelBtn(boolean ar) { return cancelBtn(toLang(ar)); }
    public static String cancelBtn(String lang) { return WgLocale.get(lang, "cancelBtn"); }
    public static String defaultProfileName(boolean ar, int index) { return defaultProfileName(toLang(ar), index); }
    public static String defaultProfileName(String lang, int index) { return WgLocale.format(lang, "defaultProfileName", index); }
    public static String newProfileBtn(boolean ar) { return newProfileBtn(toLang(ar)); }
    public static String newProfileBtn(String lang) { return WgLocale.get(lang, "newProfileBtn"); }
    public static String importFileBtn(boolean ar) { return importFileBtn(toLang(ar)); }
    public static String importFileBtn(String lang) { return WgLocale.get(lang, "importFileBtn"); }
    public static String importClipboardBtn(boolean ar) { return importClipboardBtn(toLang(ar)); }
    public static String importClipboardBtn(String lang) { return WgLocale.get(lang, "importClipboardBtn"); }
    public static String importQrImageBtn(boolean ar) { return importQrImageBtn(toLang(ar)); }
    public static String importQrImageBtn(String lang) { return WgLocale.get(lang, "importQrImageBtn"); }
    public static String exportBackupBtn(boolean ar) { return exportBackupBtn(toLang(ar)); }
    public static String exportBackupBtn(String lang) { return WgLocale.get(lang, "exportBackupBtn"); }
    public static String restoreBackupBtn(boolean ar) { return restoreBackupBtn(toLang(ar)); }
    public static String restoreBackupBtn(String lang) { return WgLocale.get(lang, "restoreBackupBtn"); }

    public static String configSummaryEditRow(boolean ar, boolean expanded, String summary) { return configSummaryEditRow(toLang(ar), expanded, summary); }
    public static String configSummaryEditRow(String lang, boolean expanded, String summary) {
        if (expanded) return WgLocale.get(lang, "configSummaryExpanded");
        if (summary == null || summary.isEmpty()) return WgLocale.get(lang, "configSummaryEmpty");
        return WgLocale.format(lang, "configSummaryEdit", iso(lang, summary));
    }

    public static String labelProfileName(boolean ar) { return labelProfileName(toLang(ar)); }
    public static String labelProfileName(String lang) { return WgLocale.get(lang, "labelProfileName"); }
    public static String hintProfileName(boolean ar) { return hintProfileName(toLang(ar)); }
    public static String hintProfileName(String lang) { return WgLocale.get(lang, "hintProfileName"); }
    public static String labelPrivateKey(boolean ar) { return labelPrivateKey(toLang(ar)); }
    public static String labelPrivateKey(String lang) { return WgLocale.get(lang, "labelPrivateKey"); }
    public static String hintPrivateKey(boolean ar) { return hintPrivateKey(toLang(ar)); }
    public static String hintPrivateKey(String lang) { return WgLocale.get(lang, "hintPrivateKey"); }
    public static String showSecretBtn(boolean ar, boolean currentlyVisible) { return showSecretBtn(toLang(ar), currentlyVisible); }
    public static String showSecretBtn(String lang, boolean currentlyVisible) { return WgLocale.get(lang, currentlyVisible ? "showSecretHide" : "showSecretShow"); }
    public static String labelAddress(boolean ar) { return labelAddress(toLang(ar)); }
    public static String labelAddress(String lang) { return WgLocale.get(lang, "labelAddress"); }
    public static String hintAddress(boolean ar) { return ltr("10.14.0.2/16"); }
    public static String hintAddress(String lang) { return ltr("10.14.0.2/16"); }
    public static String labelDns(boolean ar) { return labelDns(toLang(ar)); }
    public static String labelDns(String lang) { return WgLocale.get(lang, "labelDns"); }
    public static String hintDns(boolean ar) { return ltr("1.1.1.1"); }
    public static String hintDns(String lang) { return ltr("1.1.1.1"); }
    public static String labelPublicKey(boolean ar) { return labelPublicKey(toLang(ar)); }
    public static String labelPublicKey(String lang) { return WgLocale.get(lang, "labelPublicKey"); }
    public static String hintPublicKey(boolean ar) { return hintPublicKey(toLang(ar)); }
    public static String hintPublicKey(String lang) { return WgLocale.get(lang, "hintPublicKey"); }
    public static String labelEndpoint(boolean ar) { return labelEndpoint(toLang(ar)); }
    public static String labelEndpoint(String lang) { return WgLocale.get(lang, "labelEndpoint"); }
    public static String hintEndpoint(boolean ar) { return ltr("host.example.com:51820"); }
    public static String hintEndpoint(String lang) { return ltr("host.example.com:51820"); }
    public static String labelKeepAlive(boolean ar) { return labelKeepAlive(toLang(ar)); }
    public static String labelKeepAlive(String lang) { return WgLocale.get(lang, "labelKeepAlive"); }
    public static String hintKeepAlive(boolean ar) { return "25"; }
    public static String hintKeepAlive(String lang) { return "25"; }
    public static String advancedToggleLabel(boolean ar, boolean expanded) { return advancedToggleLabel(toLang(ar), expanded); }
    public static String advancedToggleLabel(String lang, boolean expanded) { return WgLocale.get(lang, expanded ? "advancedToggleExpanded" : "advancedToggleCollapsed"); }
    public static String labelPresharedKey(boolean ar) { return labelPresharedKey(toLang(ar)); }
    public static String labelPresharedKey(String lang) { return WgLocale.get(lang, "labelPresharedKey"); }
    public static String hintPresharedKey(boolean ar) { return hintPresharedKey(toLang(ar)); }
    public static String hintPresharedKey(String lang) { return WgLocale.get(lang, "hintPresharedKey"); }
    public static String labelMtu(boolean ar) { return labelMtu(toLang(ar)); }
    public static String labelMtu(String lang) { return WgLocale.get(lang, "labelMtu"); }
    public static String hintMtu(boolean ar) { return "1280"; }
    public static String hintMtu(String lang) { return "1280"; }
    public static String autoMtuBtn(boolean ar, boolean running) { return autoMtuBtn(toLang(ar), running); }
    public static String autoMtuBtn(String lang, boolean running) { return WgLocale.get(lang, running ? "autoMtuBusy" : "autoMtuBtn"); }
    public static String awgSectionHeading(boolean ar) { return awgSectionHeading(toLang(ar)); }
    public static String awgSectionHeading(String lang) { return WgLocale.get(lang, "awgSectionHeading"); }
    public static String awgSectionHint(boolean ar) { return awgSectionHint(toLang(ar)); }
    public static String awgSectionHint(String lang) { return WgLocale.get(lang, "awgSectionHint"); }
    public static String quickWarpBtn(boolean ar, boolean busy) { return quickWarpBtn(toLang(ar), busy); }
    public static String quickWarpBtn(String lang, boolean busy) { return WgLocale.get(lang, busy ? "quickWarpBusy" : "quickWarpBtn"); }
    public static String newWarpChipBtn(boolean ar) { return newWarpChipBtn(toLang(ar)); }
    public static String newWarpChipBtn(String lang) { return WgLocale.get(lang, "newWarpChipBtn"); }
    public static String statusGeneratingWarp(boolean ar) { return statusGeneratingWarp(toLang(ar)); }
    public static String statusGeneratingWarp(String lang) { return WgLocale.get(lang, "statusGeneratingWarp"); }
    public static String toastQuickWarpConnected(boolean ar, boolean createdNew, int port) { return toastQuickWarpConnected(toLang(ar), createdNew, port); }
    public static String toastQuickWarpConnected(String lang, boolean createdNew, int port) {
        return WgLocale.format(lang, createdNew ? "toastQuickWarpCreated" : "toastQuickWarpConnected", iso(lang, "127.0.0.1:" + port));
    }
    public static String awgPresetQuic15Btn(boolean ar) { return awgPresetQuic15Btn(toLang(ar)); }
    public static String awgPresetQuic15Btn(String lang) { return WgLocale.get(lang, "awgPresetQuic15Btn"); }
    public static String awgPresetOffBtn(boolean ar) { return awgPresetOffBtn(toLang(ar)); }
    public static String awgPresetOffBtn(String lang) { return WgLocale.get(lang, "awgPresetOffBtn"); }
    public static String awgRawToggleLabel(boolean ar, boolean expanded) { return awgRawToggleLabel(toLang(ar), expanded); }
    public static String awgRawToggleLabel(String lang, boolean expanded) { return WgLocale.get(lang, expanded ? "awgRawToggleExpanded" : "awgRawToggleCollapsed"); }
    public static String labelAwgI1(boolean ar) { return labelAwgI1(toLang(ar)); }
    public static String labelAwgI1(String lang) { return WgLocale.get(lang, "labelAwgI1"); }
    public static String labelAwgReserved(boolean ar) { return labelAwgReserved(toLang(ar)); }
    public static String labelAwgReserved(String lang) { return WgLocale.get(lang, "labelAwgReserved"); }
    public static String awgPresetVanillaBtn(boolean ar) { return awgPresetVanillaBtn(toLang(ar)); }
    public static String awgPresetVanillaBtn(String lang) { return WgLocale.get(lang, "awgPresetVanillaBtn"); }
    public static String awgClearBtn(boolean ar) { return awgClearBtn(toLang(ar)); }
    public static String awgClearBtn(String lang) { return WgLocale.get(lang, "awgClearBtn"); }
    public static String labelAwgJc(boolean ar) { return labelAwgJc(toLang(ar)); }
    public static String labelAwgJc(String lang) { return WgLocale.get(lang, "labelAwgJc"); }
    public static String labelAwgJmin(boolean ar) { return labelAwgJmin(toLang(ar)); }
    public static String labelAwgJmin(String lang) { return WgLocale.get(lang, "labelAwgJmin"); }
    public static String labelAwgJmax(boolean ar) { return labelAwgJmax(toLang(ar)); }
    public static String labelAwgJmax(String lang) { return WgLocale.get(lang, "labelAwgJmax"); }
    public static String labelAwgS1(boolean ar) { return labelAwgS1(toLang(ar)); }
    public static String labelAwgS1(String lang) { return WgLocale.get(lang, "labelAwgS1"); }
    public static String labelAwgS2(boolean ar) { return labelAwgS2(toLang(ar)); }
    public static String labelAwgS2(String lang) { return WgLocale.get(lang, "labelAwgS2"); }
    public static String labelAwgS3(boolean ar) { return labelAwgS3(toLang(ar)); }
    public static String labelAwgS3(String lang) { return WgLocale.get(lang, "labelAwgS3"); }
    public static String labelAwgS4(boolean ar) { return labelAwgS4(toLang(ar)); }
    public static String labelAwgS4(String lang) { return WgLocale.get(lang, "labelAwgS4"); }
    public static String labelAwgH1(boolean ar) { return labelAwgH1(toLang(ar)); }
    public static String labelAwgH1(String lang) { return WgLocale.get(lang, "labelAwgH1"); }
    public static String labelAwgH2(boolean ar) { return labelAwgH2(toLang(ar)); }
    public static String labelAwgH2(String lang) { return WgLocale.get(lang, "labelAwgH2"); }
    public static String labelAwgH3(boolean ar) { return labelAwgH3(toLang(ar)); }
    public static String labelAwgH3(String lang) { return WgLocale.get(lang, "labelAwgH3"); }
    public static String labelAwgH4(boolean ar) { return labelAwgH4(toLang(ar)); }
    public static String labelAwgH4(String lang) { return WgLocale.get(lang, "labelAwgH4"); }

    public static String copyConfBtn(boolean ar) { return copyConfBtn(toLang(ar)); }
    public static String copyConfBtn(String lang) { return WgLocale.get(lang, "copyConfBtn"); }
    public static String showQrBtn(boolean ar) { return showQrBtn(toLang(ar)); }
    public static String showQrBtn(String lang) { return WgLocale.get(lang, "showQrBtn"); }
    public static String qrModalTitle(boolean ar, String profileName) { return qrModalTitle(toLang(ar), profileName); }
    public static String qrModalTitle(String lang, String profileName) {
        String clean = localizeProfileName(profileName, lang);
        return clean.isEmpty() ? WgLocale.get(lang, "qrModalTitleEmpty") : WgLocale.format(lang, "qrModalTitle", clean);
    }
    public static String qrModalHint(boolean ar) { return qrModalHint(toLang(ar)); }
    public static String qrModalHint(String lang) { return WgLocale.get(lang, "qrModalHint"); }
    public static String deleteProfileBtn(boolean ar) { return deleteProfileBtn(toLang(ar)); }
    public static String deleteProfileBtn(String lang) { return WgLocale.get(lang, "deleteProfileBtn"); }
    public static String closeBtn(boolean ar) { return closeBtn(toLang(ar)); }
    public static String closeBtn(String lang) { return WgLocale.get(lang, "closeBtn"); }
    public static String saveChangesBtn(boolean ar) { return saveChangesBtn(toLang(ar)); }
    public static String saveChangesBtn(String lang) { return WgLocale.get(lang, "saveChangesBtn"); }

    public static String toastSaved(boolean ar) { return toastSaved(toLang(ar)); }
    public static String toastSaved(String lang) { return WgLocale.get(lang, "toastSaved"); }
    public static String toastImportedConf(boolean ar) { return toastImportedConf(toLang(ar)); }
    public static String toastImportedConf(String lang) { return WgLocale.get(lang, "toastImportedConf"); }
    public static String toastImportedNamedProfile(boolean ar, String profileName) { return toastImportedNamedProfile(toLang(ar), profileName); }
    public static String toastImportedNamedProfile(String lang, String profileName) {
        String clean = localizeProfileName(profileName, lang);
        return clean.isEmpty() ? toastImportedConf(lang) : WgLocale.format(lang, "toastImportedNamedProfile", clean);
    }
    public static String toastCreatedNewProfile(boolean ar, String profileName) { return toastCreatedNewProfile(toLang(ar), profileName); }
    public static String toastCreatedNewProfile(String lang, String profileName) { return WgLocale.format(lang, "toastCreatedNewProfile", localizeProfileName(profileName, lang)); }
    public static String toastSelectedProfile(boolean ar, String profileName) { return toastSelectedProfile(toLang(ar), profileName); }
    public static String toastSelectedProfile(String lang, String profileName) { return WgLocale.format(lang, "toastSelectedProfile", localizeProfileName(profileName, lang)); }
    public static String toastSwitchedProfile(boolean ar, String profileName, int port) { return toastSwitchedProfile(toLang(ar), profileName, port); }
    public static String toastSwitchedProfile(String lang, String profileName, int port) {
        return WgLocale.format(lang, "toastSwitchedProfile", localizeProfileName(profileName, lang), iso(lang, "127.0.0.1:" + port));
    }
    public static String toastFailoverSwitched(boolean ar, String profileName) { return toastFailoverSwitched(toLang(ar), profileName); }
    public static String toastFailoverSwitched(String lang, String profileName) { return WgLocale.format(lang, "toastFailoverSwitched", localizeProfileName(profileName, lang)); }
    public static String toastPingWinner(boolean ar, String profileName, int ms) { return toastPingWinner(toLang(ar), profileName, ms); }
    public static String toastPingWinner(String lang, String profileName, int ms) { return WgLocale.format(lang, "toastPingWinner", localizeProfileName(profileName, lang), ms); }
    public static String toastOptimalMtuFound(boolean ar, int mtu) { return toastOptimalMtuFound(toLang(ar), mtu); }
    public static String toastOptimalMtuFound(String lang, int mtu) { return WgLocale.format(lang, "toastOptimalMtuFound", mtu); }
    public static String toastAwgPresetApplied(boolean ar) { return toastAwgPresetApplied(toLang(ar)); }
    public static String toastAwgPresetApplied(String lang) { return WgLocale.get(lang, "toastAwgPresetApplied"); }
    public static String toastAwgCleared(boolean ar) { return toastAwgCleared(toLang(ar)); }
    public static String toastAwgCleared(String lang) { return WgLocale.get(lang, "toastAwgCleared"); }
    public static String toastCopiedConf(boolean ar) { return toastCopiedConf(toLang(ar)); }
    public static String toastCopiedConf(String lang) { return WgLocale.get(lang, "toastCopiedConf"); }
    public static String toastExportedBackup(boolean ar, int count) { return toastExportedBackup(toLang(ar), count); }
    public static String toastExportedBackup(String lang, int count) { return WgLocale.format(lang, "toastExportedBackup", count); }
    public static String toastRestoredBackup(boolean ar, int count) { return toastRestoredBackup(toLang(ar), count); }
    public static String toastRestoredBackup(String lang, int count) { return WgLocale.format(lang, "toastRestoredBackup", count); }
    public static String toastDeletedProfile(boolean ar) { return toastDeletedProfile(toLang(ar)); }
    public static String toastDeletedProfile(String lang) { return WgLocale.get(lang, "toastDeletedProfile"); }
    public static String toastConnected(boolean ar, int port) { return toastConnected(toLang(ar), port); }
    public static String toastConnected(String lang, int port) { return WgLocale.format(lang, "toastConnected", iso(lang, "127.0.0.1:" + port)); }
    public static String channelInviteNotice(boolean ar) { return channelInviteNotice(toLang(ar)); }
    public static String channelInviteNotice(String lang) { return WgLocale.get(lang, "channelInviteNotice"); }
    public static String toastDisconnected(boolean ar) { return toastDisconnected(toLang(ar)); }
    public static String toastDisconnected(String lang) { return WgLocale.get(lang, "toastDisconnected"); }

    public static String launcherStatusHeading(boolean ar) { return launcherStatusHeading(toLang(ar)); }
    public static String launcherStatusHeading(String lang) { return WgLocale.get(lang, "launcherStatusHeading"); }
    public static String launcherGuideHeading(boolean ar) { return launcherGuideHeading(toLang(ar)); }
    public static String launcherGuideHeading(String lang) { return WgLocale.get(lang, "launcherGuideHeading"); }
    public static String[] launcherSteps(boolean ar) { return launcherSteps(toLang(ar)); }
    public static String[] launcherSteps(String lang) {
        return new String[]{
                WgLocale.get(lang, "launcherStep1"),
                WgLocale.get(lang, "launcherStep2"),
                WgLocale.get(lang, "launcherStep3"),
                WgLocale.get(lang, "launcherStep4")
        };
    }
    public static String launcherOpenConfigBtn(boolean ar) { return launcherOpenConfigBtn(toLang(ar)); }
    public static String launcherOpenConfigBtn(String lang) { return WgLocale.get(lang, "launcherOpenConfigBtn"); }
    public static String launcherManageSecondaryBtn(boolean ar) { return launcherManageSecondaryBtn(toLang(ar)); }
    public static String launcherManageSecondaryBtn(String lang) { return WgLocale.get(lang, "launcherManageSecondaryBtn"); }
    public static String readinessHeading(boolean ar) { return readinessHeading(toLang(ar)); }
    public static String readinessHeading(String lang) { return WgLocale.get(lang, "readinessHeading"); }
    public static String readinessItemServer(boolean ar, boolean configured) { return readinessItemServer(toLang(ar), configured); }
    public static String readinessItemServer(String lang, boolean configured) { return WgLocale.get(lang, configured ? "readinessServerOk" : "readinessServerMissing"); }
    public static String readinessItemHook(boolean ar, String hookedPkg) { return readinessItemHook(toLang(ar), hookedPkg); }
    public static String readinessItemHook(String lang, String hookedPkg) {
        boolean hasPkg = hookedPkg != null && !hookedPkg.trim().isEmpty();
        return hasPkg ? WgLocale.format(lang, "readinessHookOk", iso(lang, hookedPkg.trim())) : WgLocale.get(lang, "readinessHookMissing");
    }
    public static String readinessItemHandshake(boolean ar, int stateCode) { return readinessItemHandshake(toLang(ar), stateCode); }
    public static String readinessItemHandshake(String lang, int stateCode) {
        switch (stateCode) {
            case 2: return WgLocale.get(lang, "readinessHsConnected");
            case 1: return WgLocale.get(lang, "readinessHsEstablishing");
            case 3: return WgLocale.get(lang, "readinessHsStalled");
            default: return WgLocale.get(lang, "readinessHsStopped");
        }
    }
    public static String launcherStepsToggleBtn(boolean ar, boolean expanded) { return launcherStepsToggleBtn(toLang(ar), expanded); }
    public static String launcherStepsToggleBtn(String lang, boolean expanded) { return WgLocale.get(lang, expanded ? "launcherStepsExpanded" : "launcherStepsCollapsed"); }

    public static String cleanCacheBtn(boolean ar, boolean busy) { return cleanCacheBtn(toLang(ar), busy); }
    public static String cleanCacheBtn(String lang, boolean busy) { return WgLocale.get(lang, busy ? "cleanCacheBusy" : "cleanCacheBtn"); }
    public static String cleanHostCacheBtn(boolean ar, boolean busy) { return cleanHostCacheBtn(toLang(ar), busy); }
    public static String cleanHostCacheBtn(String lang, boolean busy) { return WgLocale.get(lang, busy ? "cleanHostCacheBusy" : "cleanHostCacheBtn"); }
    public static String cleanAllClientsCacheBtn(boolean ar, boolean busy) { return cleanAllClientsCacheBtn(toLang(ar), busy); }
    public static String cleanAllClientsCacheBtn(String lang, boolean busy) { return WgLocale.get(lang, busy ? "cleanAllCacheBusy" : "cleanAllCacheBtn"); }
    public static String toastCacheCleaned(boolean ar, long freedBytes, int filesDeleted) { return toastCacheCleaned(toLang(ar), freedBytes, filesDeleted); }
    public static String toastCacheCleaned(String lang, long freedBytes, int filesDeleted) {
        return freedBytes > 0L ? WgLocale.format(lang, "toastCacheCleanedFreed", formatBytes(lang, freedBytes)) : WgLocale.get(lang, "toastCacheCleanedAlready");
    }
    public static String toastEcosystemCacheCleaned(boolean ar, long freedBytes, int filesDeleted, int clientsTargeted) { return toastEcosystemCacheCleaned(toLang(ar), freedBytes, filesDeleted, clientsTargeted); }
    public static String toastEcosystemCacheCleaned(String lang, long freedBytes, int filesDeleted, int clientsTargeted) {
        if (freedBytes > 0L || filesDeleted > 0) {
            return WgLocale.format(lang, "toastEcoCleanedFreed", clientsTargeted, formatBytes(lang, freedBytes), filesDeleted);
        }
        return WgLocale.format(lang, "toastEcoCleanedAlready", clientsTargeted);
    }

    public static String inDialogPendingApprovalTitle(boolean ar) { return inDialogPendingApprovalTitle(toLang(ar)); }
    public static String inDialogPendingApprovalTitle(String lang) { return WgLocale.get(lang, "inDialogPendingApprovalTitle"); }
    public static String inDialogPendingApprovalBody(boolean ar) { return inDialogPendingApprovalBody(toLang(ar)); }
    public static String inDialogPendingApprovalBody(String lang) { return WgLocale.get(lang, "inDialogPendingApprovalBody"); }
    public static String openCompanionBtn(boolean ar) { return openCompanionBtn(toLang(ar)); }
    public static String openCompanionBtn(String lang) { return WgLocale.get(lang, "openCompanionBtn"); }

    public static String hybridHeading(boolean ar) { return hybridHeading(toLang(ar)); }
    public static String hybridHeading(String lang) { return WgLocale.get(lang, "hybridHeading"); }
    public static String hybridToggleCardBtn(boolean ar, boolean expanded) { return hybridToggleCardBtn(toLang(ar), expanded); }
    public static String hybridToggleCardBtn(String lang, boolean expanded) { return WgLocale.get(lang, expanded ? "hybridToggleExpanded" : "hybridToggleCollapsed"); }
    public static String hybridOptionalNote(boolean ar) { return hybridOptionalNote(toLang(ar)); }
    public static String hybridOptionalNote(String lang) { return WgLocale.get(lang, "hybridOptionalNote"); }
    public static String hybridTierLabel(boolean ar, ContinuityBridgeManager.ContinuityTier tier) { return hybridTierLabel(toLang(ar), tier); }
    public static String hybridTierLabel(String lang, ContinuityBridgeManager.ContinuityTier tier) {
        ContinuityBridgeManager.ContinuityTier safe = tier != null ? tier : ContinuityBridgeManager.ContinuityTier.STANDARD_FGS;
        switch (safe) {
            case HYBRID_FULL: return WgLocale.get(lang, "hybridTierFull");
            case PRIVILEGED_ONLY: return WgLocale.get(lang, "hybridTierPriv");
            case LISTENER_BOOT_GUARD: return WgLocale.get(lang, "hybridTierListener");
            case STANDARD_FGS:
            default: return WgLocale.get(lang, "hybridTierStandard");
        }
    }
    public static String hybridDetailLine(boolean ar, ContinuityBridgeManager.StealthSnapshot snap) { return hybridDetailLine(toLang(ar), snap); }
    public static String hybridDetailLine(String lang, ContinuityBridgeManager.StealthSnapshot snap) {
        if (snap == null) return WgLocale.get(lang, "hybridDetailChecking");
        String stabKey = snap.rootActive ? "hybridStabRoot"
                : ((snap.daemonActive || snap.selfPrivileged) ? "hybridStabDaemon"
                : (snap.builtinAdbPaired ? "hybridStabPaired" : "hybridStabNeeded"));
        String autoKey = snap.listenerConnected ? "hybridAutoActive"
                : (snap.listenerEnabled ? "hybridAutoReady" : "hybridAutoOff");
        return WgLocale.get(lang, stabKey) + " • " + WgLocale.get(lang, autoKey);
    }
    public static String hybridStealthToggleTitle(boolean ar) { return hybridStealthToggleTitle(toLang(ar)); }
    public static String hybridStealthToggleTitle(String lang) { return WgLocale.get(lang, "hybridStealthToggleTitle"); }
    public static String hybridMobileTcpToggleTitle(boolean ar) { return hybridMobileTcpToggleTitle(toLang(ar)); }
    public static String hybridMobileTcpToggleTitle(String lang) { return WgLocale.get(lang, "hybridMobileTcpToggleTitle"); }
    public static String hybridActionOneTimeSetup(boolean ar) { return hybridActionOneTimeSetup(toLang(ar)); }
    public static String hybridActionOneTimeSetup(String lang) { return WgLocale.get(lang, "hybridActionOneTimeSetup"); }
    public static String hybridActionActivateNow(boolean ar) { return hybridActionActivateNow(toLang(ar)); }
    public static String hybridActionActivateNow(String lang) { return WgLocale.get(lang, "hybridActionActivateNow"); }
    public static String hybridActionOpenListenerSettings(boolean ar) { return hybridActionOpenListenerSettings(toLang(ar)); }
    public static String hybridActionOpenListenerSettings(String lang) { return WgLocale.get(lang, "hybridActionOpenListenerSettings"); }
    public static String hybridHelperNote(boolean ar) { return hybridHelperNote(toLang(ar)); }
    public static String hybridHelperNote(String lang) { return WgLocale.get(lang, "hybridHelperNote"); }
    public static String hybridAppliedToast(boolean ar, boolean protectedNow) { return hybridAppliedToast(toLang(ar), protectedNow); }
    public static String hybridAppliedToast(String lang, boolean protectedNow) { return WgLocale.get(lang, protectedNow ? "hybridAppliedProtected" : "hybridAppliedUpdated"); }
    public static String hybridPairingHintToast(boolean ar) { return hybridPairingHintToast(toLang(ar)); }
    public static String hybridPairingHintToast(String lang) { return WgLocale.get(lang, "hybridPairingHintToast"); }

    public static String adbPairingChannelName(boolean ar) { return adbPairingChannelName(toLang(ar)); }
    public static String adbPairingChannelName(String lang) { return WgLocale.get(lang, "adbPairingChannelName"); }
    public static String adbPairingNotifTitle(boolean ar, int discoveredPort) { return adbPairingNotifTitle(toLang(ar), discoveredPort); }
    public static String adbPairingNotifTitle(String lang, int discoveredPort) { return WgLocale.get(lang, discoveredPort > 0 ? "adbPairingNotifReady" : "adbPairingNotifPreparing"); }
    public static String adbPairingNotifBody(boolean ar) { return adbPairingNotifBody(toLang(ar)); }
    public static String adbPairingNotifBody(String lang) { return WgLocale.get(lang, "adbPairingNotifBody"); }
    public static String adbPairingActionReply(boolean ar) { return adbPairingActionReply(toLang(ar)); }
    public static String adbPairingActionReply(String lang) { return WgLocale.get(lang, "adbPairingActionReply"); }
    public static String adbPairingHint(boolean ar) { return adbPairingHint(toLang(ar)); }
    public static String adbPairingHint(String lang) { return WgLocale.get(lang, "adbPairingHint"); }
    public static String adbPairingCancel(boolean ar) { return adbPairingCancel(toLang(ar)); }
    public static String adbPairingCancel(String lang) { return WgLocale.get(lang, "adbPairingCancel"); }
    public static String adbPairingResultToast(boolean ar, boolean ok) { return adbPairingResultToast(toLang(ar), ok); }
    public static String adbPairingResultToast(String lang, boolean ok) { return WgLocale.get(lang, ok ? "adbPairingOkToast" : "adbPairingFailToast"); }

    public static String localizedCountryName(String isoCode, boolean ar) { return localizedCountryName(isoCode, toLang(ar)); }
    public static String localizedCountryName(String isoCode, String lang) { return WgLocale.countryName(lang, isoCode); }

    public static String localizeError(Throwable t, boolean ar) { return localizeError(t, toLang(ar)); }
    public static String localizeError(Throwable t, String lang) {
        if (t instanceof WgException) {
            WgException we = (WgException) t;
            return localizeErrorCode(we.code, we.detail, lang);
        }
        String raw = t != null && t.getMessage() != null ? t.getMessage().trim() : "";
        String lower = raw.toLowerCase(Locale.ROOT);
        if (lower.contains("amneziawg") || lower.contains("header range") || lower.contains("junk")) return WgLocale.get(lang, "errAmnezia");
        if (lower.contains("preshared key")) return WgLocale.get(lang, "errPsk");
        if (lower.contains("private key")) return localizeErrorCode(ErrorCode.INVALID_KEY_FORMAT, "", lang);
        if (lower.contains("public key")) return WgLocale.get(lang, "errPubKey");
        if (lower.contains("address")) return WgLocale.get(lang, "errAddress");
        if (lower.contains("dns")) return WgLocale.get(lang, "errDns");
        if (lower.contains("resolve endpoint") || lower.contains("unknownhost")) return WgLocale.get(lang, "errResolve");
        if (lower.contains("endpoint")) return WgLocale.get(lang, "errEndpoint");
        if (lower.contains("timeout") || lower.contains("timed out") || lower.contains("socks")) return WgLocale.get(lang, "errTimeout");
        if (isRtl(lang)) return WgLocale.get(lang, "errGeneric");
        return raw.isEmpty() ? WgLocale.get(lang, "errGeneric") : raw;
    }

    private static String localizeErrorCode(ErrorCode code, String detail, String lang) {
        switch (code) {
            case EMPTY_CLIPBOARD: return WgLocale.get(lang, "errCodeEmptyClipboard");
            case INVALID_CONF: return WgLocale.get(lang, "errCodeInvalidConf");
            case FILE_READ_FAILED: return WgLocale.get(lang, "errCodeFileRead");
            case MISSING_PRIVATE_KEY: return WgLocale.get(lang, "errCodeMissingPrivKey");
            case MISSING_PUBLIC_KEY: return WgLocale.get(lang, "errCodeMissingPubKey");
            case MISSING_ENDPOINT: return WgLocale.get(lang, "errCodeMissingEndpoint");
            case MISSING_ADDRESS: return WgLocale.get(lang, "errCodeMissingAddress");
            case INVALID_KEY_FORMAT: return WgLocale.get(lang, "errCodeInvalidKeyFormat");
            case INVALID_KEY_LENGTH: return WgLocale.get(lang, "errCodeInvalidKeyLen");
            case TUNNEL_STOPPED: return WgLocale.get(lang, "errCodeTunnelStopped");
            case NO_ACTIVE_PORT: return WgLocale.get(lang, "errCodeNoActivePort");
            case VERIFY_ROUTE_FAILED: return WgLocale.get(lang, "errCodeVerifyRouteFailed");
            case QR_NOT_FOUND: return WgLocale.get(lang, "errCodeQrNotFound");
            case QR_ENCODE_FAILED: return WgLocale.get(lang, "errCodeQrEncode");
            case BACKUP_INVALID: return WgLocale.get(lang, "errCodeBackupInvalid");
            case PING_ALL_FAILED: return WgLocale.get(lang, "errCodePingAllFailed");
            case MTU_DISCOVERY_FAILED: return WgLocale.get(lang, "errCodeMtuFailed");
            case NATIVE_BRIDGE_FAILED:
            default:
                if (detail == null || detail.isEmpty() || LANG_AR.equals(normalizeLang(lang))) {
                    return WgLocale.get(lang, "errCodeNativeBridge");
                }
                return WgLocale.format(lang, "errCodeNativeBridgeDetail", iso(lang, detail));
        }
    }

    public static String diagnosticsBtn(boolean ar) { return diagnosticsBtn(toLang(ar)); }
    public static String diagnosticsBtn(String lang) { return WgLocale.get(lang, "diagnosticsBtn"); }
    public static String officialChannelBtn(boolean ar) { return officialChannelBtn(toLang(ar)); }
    public static String officialChannelBtn(String lang) { return WgLocale.get(lang, "officialChannelBtn"); }
    public static String diagnosticsTitle(boolean ar) { return diagnosticsTitle(toLang(ar)); }
    public static String diagnosticsTitle(String lang) { return WgLocale.get(lang, "diagnosticsTitle"); }
    public static String diagnosticsDesc(boolean ar) { return diagnosticsDesc(toLang(ar)); }
    public static String diagnosticsDesc(String lang) { return WgLocale.get(lang, "diagnosticsDesc"); }
    public static String diagnosticsCopyBtn(boolean ar) { return diagnosticsCopyBtn(toLang(ar)); }
    public static String diagnosticsCopyBtn(String lang) { return WgLocale.get(lang, "diagnosticsCopyBtn"); }
    public static String diagnosticsGithubBtn(boolean ar) { return diagnosticsGithubBtn(toLang(ar)); }
    public static String diagnosticsGithubBtn(String lang) { return WgLocale.get(lang, "diagnosticsGithubBtn"); }
    public static String diagnosticsClearBtn(boolean ar) { return diagnosticsClearBtn(toLang(ar)); }
    public static String diagnosticsClearBtn(String lang) { return WgLocale.get(lang, "diagnosticsClearBtn"); }
    public static String diagnosticsLoading(boolean ar) { return diagnosticsLoading(toLang(ar)); }
    public static String diagnosticsLoading(String lang) { return WgLocale.get(lang, "diagnosticsLoading"); }
    public static String diagnosticsEmpty(boolean ar) { return diagnosticsEmpty(toLang(ar)); }
    public static String diagnosticsEmpty(String lang) { return WgLocale.get(lang, "diagnosticsEmpty"); }
    public static String diagnosticsCopiedToast(boolean ar) { return diagnosticsCopiedToast(toLang(ar)); }
    public static String diagnosticsCopiedToast(String lang) { return WgLocale.get(lang, "diagnosticsCopiedToast"); }
    public static String diagnosticsGithubToast(boolean ar) { return diagnosticsGithubToast(toLang(ar)); }
    public static String diagnosticsGithubToast(String lang) { return WgLocale.get(lang, "diagnosticsGithubToast"); }
    public static String diagnosticsClearedToast(boolean ar) { return diagnosticsClearedToast(toLang(ar)); }
    public static String diagnosticsClearedToast(String lang) { return WgLocale.get(lang, "diagnosticsClearedToast"); }

    public static String backupPassphraseTitle(boolean ar, boolean isExport) { return backupPassphraseTitle(toLang(ar), isExport); }
    public static String backupPassphraseTitle(String lang, boolean isExport) { return WgLocale.get(lang, isExport ? "backupPassphraseExportTitle" : "backupPassphraseImportTitle"); }
    public static String backupPassphraseHint(boolean ar) { return backupPassphraseHint(toLang(ar)); }
    public static String backupPassphraseHint(String lang) { return WgLocale.get(lang, "backupPassphraseHint"); }
    public static String backupEncryptBtn(boolean ar) { return backupEncryptBtn(toLang(ar)); }
    public static String backupEncryptBtn(String lang) { return WgLocale.get(lang, "backupEncryptBtn"); }
    public static String backupDecryptBtn(boolean ar) { return backupDecryptBtn(toLang(ar)); }
    public static String backupDecryptBtn(String lang) { return WgLocale.get(lang, "backupDecryptBtn"); }
    public static String backupExportedEncryptedToast(boolean ar, int count) { return backupExportedEncryptedToast(toLang(ar), count); }
    public static String backupExportedEncryptedToast(String lang, int count) { return WgLocale.format(lang, "backupExportedEncryptedToast", count); }

    public static String telemetryConsentTitle(boolean ar) { return telemetryConsentTitle(toLang(ar)); }
    public static String telemetryConsentTitle(String lang) { return WgLocale.get(lang, "telemetryConsentTitle"); }
    public static String telemetryConsentIntro(boolean ar) { return telemetryConsentIntro(toLang(ar)); }
    public static String telemetryConsentIntro(String lang) { return WgLocale.get(lang, "telemetryConsentIntro"); }
    public static String telemetryConsentPrivacyHeading(boolean ar) { return telemetryConsentPrivacyHeading(toLang(ar)); }
    public static String telemetryConsentPrivacyHeading(String lang) { return WgLocale.get(lang, "telemetryConsentPrivacyHeading"); }
    public static String telemetryConsentPointKeys(boolean ar) { return telemetryConsentPointKeys(toLang(ar)); }
    public static String telemetryConsentPointKeys(String lang) { return WgLocale.get(lang, "telemetryConsentPointKeys"); }
    public static String telemetryConsentPointNoPersonal(boolean ar) { return telemetryConsentPointNoPersonal(toLang(ar)); }
    public static String telemetryConsentPointNoPersonal(String lang) { return WgLocale.get(lang, "telemetryConsentPointNoPersonal"); }
    public static String telemetryConsentPointControl(boolean ar) { return telemetryConsentPointControl(toLang(ar)); }
    public static String telemetryConsentPointControl(String lang) { return WgLocale.get(lang, "telemetryConsentPointControl"); }
    public static String telemetryConsentAcceptBtn(boolean ar) { return telemetryConsentAcceptBtn(toLang(ar)); }
    public static String telemetryConsentAcceptBtn(String lang) { return WgLocale.get(lang, "telemetryConsentAcceptBtn"); }
    public static String telemetryConsentDeclineBtn(boolean ar) { return telemetryConsentDeclineBtn(toLang(ar)); }
    public static String telemetryConsentDeclineBtn(String lang) { return WgLocale.get(lang, "telemetryConsentDeclineBtn"); }
    public static String telemetryAutoSwitchLabel(boolean ar) { return telemetryAutoSwitchLabel(toLang(ar)); }
    public static String telemetryAutoSwitchLabel(String lang) { return WgLocale.get(lang, "telemetryAutoSwitchLabel"); }
    public static String telemetryAutoStatusSummary(boolean ar, boolean enabled) { return telemetryAutoStatusSummary(toLang(ar), enabled); }
    public static String telemetryAutoStatusSummary(String lang, boolean enabled) { return WgLocale.get(lang, enabled ? "telemetryAutoOn" : "telemetryAutoOff"); }
    public static String usageCounterSwitchLabel(boolean ar) { return usageCounterSwitchLabel(toLang(ar)); }
    public static String usageCounterSwitchLabel(String lang) { return WgLocale.get(lang, "usageCounterSwitchLabel"); }
    public static String usageCounterStatusSummary(boolean ar, boolean enabled) { return usageCounterStatusSummary(toLang(ar), enabled); }
    public static String usageCounterStatusSummary(String lang, boolean enabled) { return WgLocale.get(lang, enabled ? "usageCounterOn" : "usageCounterOff"); }
    public static String telemetrySendNowBtn(boolean ar, boolean busy) { return telemetrySendNowBtn(toLang(ar), busy); }
    public static String telemetrySendNowBtn(String lang, boolean busy) { return WgLocale.get(lang, busy ? "telemetrySendNowBusy" : "telemetrySendNowBtn"); }
    public static String telemetrySentSuccessToast(boolean ar) { return telemetrySentSuccessToast(toLang(ar)); }
    public static String telemetrySentSuccessToast(String lang) { return WgLocale.get(lang, "telemetrySentSuccessToast"); }
    public static String telemetrySentFailedToast(boolean ar) { return telemetrySentFailedToast(toLang(ar)); }
    public static String telemetrySentFailedToast(String lang) { return WgLocale.get(lang, "telemetrySentFailedToast"); }
    public static String telemetryRateLimitedToast(boolean ar) { return telemetryRateLimitedToast(toLang(ar)); }
    public static String telemetryRateLimitedToast(String lang) { return WgLocale.get(lang, "telemetryRateLimitedToast"); }

    public static String standaloneBindTelegramBtn(boolean ar) { return standaloneBindTelegramBtn(toLang(ar)); }
    public static String standaloneBindTelegramBtn(String lang) { return WgLocale.get(lang, "standaloneBindTelegramBtn"); }
    public static String standaloneBindTelegramToast(boolean ar) { return standaloneBindTelegramToast(toLang(ar)); }
    public static String standaloneBindTelegramToast(String lang) { return WgLocale.get(lang, "standaloneBindTelegramToast"); }
    public static String allowUnrestrictedBatteryBtn(boolean ar) { return allowUnrestrictedBatteryBtn(toLang(ar)); }
    public static String allowUnrestrictedBatteryBtn(String lang) { return WgLocale.get(lang, "allowUnrestrictedBatteryBtn"); }
    public static String pendingClientApprovalTitle(boolean ar, boolean certChanged) { return pendingClientApprovalTitle(toLang(ar), certChanged); }
    public static String pendingClientApprovalTitle(String lang, boolean certChanged) { return WgLocale.get(lang, certChanged ? "pendingApprovalTitleChanged" : "pendingApprovalTitleUnknown"); }
    public static String pendingClientApprovalDesc(boolean ar, String pkg, String certPrefix, boolean certChanged) { return pendingClientApprovalDesc(toLang(ar), pkg, certPrefix, certChanged); }
    public static String pendingClientApprovalDesc(String lang, String pkg, String certPrefix, boolean certChanged) {
        return WgLocale.format(lang, certChanged ? "pendingApprovalDescChanged" : "pendingApprovalDescUnknown", iso(lang, pkg), iso(lang, certPrefix + "..."));
    }
    public static String approveClientBtn(boolean ar) { return approveClientBtn(toLang(ar)); }
    public static String approveClientBtn(String lang) { return WgLocale.get(lang, "approveClientBtn"); }
    public static String rejectClientBtn(boolean ar) { return rejectClientBtn(toLang(ar)); }
    public static String rejectClientBtn(String lang) { return WgLocale.get(lang, "rejectClientBtn"); }
    public static String clientApprovedToast(boolean ar, String pkg) { return clientApprovedToast(toLang(ar), pkg); }
    public static String clientApprovedToast(String lang, String pkg) { return WgLocale.format(lang, "clientApprovedToast", iso(lang, pkg)); }
    public static String clientRejectedToast(boolean ar, String pkg) { return clientRejectedToast(toLang(ar), pkg); }
    public static String clientRejectedToast(String lang, String pkg) { return WgLocale.format(lang, "clientRejectedToast", iso(lang, pkg)); }

    public static String cancelConnectBtn(boolean ar) { return cancelConnectBtn(toLang(ar)); }
    public static String cancelConnectBtn(String lang) { return WgLocale.get(lang, "cancelConnectBtn"); }
    public static String cancellingBtn(boolean ar) { return cancellingBtn(toLang(ar)); }
    public static String cancellingBtn(String lang) { return WgLocale.get(lang, "cancellingBtn"); }
    public static String statusCancelling(boolean ar) { return statusCancelling(toLang(ar)); }
    public static String statusCancelling(String lang) { return WgLocale.get(lang, "statusCancelling"); }
    public static String toastConnectCancelled(boolean ar) { return toastConnectCancelled(toLang(ar)); }
    public static String toastConnectCancelled(String lang) { return WgLocale.get(lang, "toastConnectCancelled"); }

    // Extracted UpdateGate strings
    public static String updateTitleMandatory(String lang) { return WgLocale.get(lang, "updateTitleMandatory"); }
    public static String updateSubMandatoryPortable(String lang) { return WgLocale.get(lang, "updateSubMandatoryPortable"); }
    public static String updateSubMandatory(String lang) { return WgLocale.get(lang, "updateSubMandatory"); }
    public static String updateTitleOptional(String lang) { return WgLocale.get(lang, "updateTitleOptional"); }
    public static String updateSubOptional(String lang) { return WgLocale.get(lang, "updateSubOptional"); }
    public static String updateTitleWhatsNew(String lang) { return WgLocale.get(lang, "updateTitleWhatsNew"); }
    public static String updateSubWhatsNew(String lang) { return WgLocale.get(lang, "updateSubWhatsNew"); }
    public static String updateOpenReleasePageBtn(String lang) { return WgLocale.get(lang, "updateOpenReleasePageBtn"); }
    public static String updateContinueBtn(String lang) { return WgLocale.get(lang, "updateContinueBtn"); }
    public static String updateNowBtn(String lang) { return WgLocale.get(lang, "updateNowBtn"); }
    public static String updateOpenCompanionBtn(String lang) { return WgLocale.get(lang, "updateOpenCompanionBtn"); }
    public static String updateDownloadingVerifying(String lang) { return WgLocale.get(lang, "updateDownloadingVerifying"); }
    public static String updateDownloadingPct(String lang, int pct) { return WgLocale.format(lang, "updateDownloadingPct", iso(lang, pct + "%")); }
    public static String updateVerifyingSig(String lang) { return WgLocale.get(lang, "updateVerifyingSig"); }
    public static String updateInstalling(String lang) { return WgLocale.get(lang, "updateInstalling"); }
    public static String updateContinueInstall(String lang) { return WgLocale.get(lang, "updateContinueInstall"); }
    public static String updateInstallStarted(String lang) { return WgLocale.get(lang, "updateInstallStarted"); }
    public static String updateRetryBtn(String lang) { return WgLocale.get(lang, "updateRetryBtn"); }
    public static String updateInAppFailedSub(String lang) { return WgLocale.get(lang, "updateInAppFailedSub"); }
    public static String updateQuitBtn(String lang) { return WgLocale.get(lang, "updateQuitBtn"); }
    public static String updateEscapeDirectTelegramBtn(String lang) { return WgLocale.get(lang, "updateEscapeDirectTelegramBtn"); }
    public static String updateLaterBtn(String lang) { return WgLocale.get(lang, "updateLaterBtn"); }

    // Extracted WgSpeedBooster strings
    public static String speedRecheckStillActiveToast(String lang) { return WgLocale.get(lang, "speedRecheckStillActiveToast"); }
    public static String speedRecheckClearToast(String lang) { return WgLocale.get(lang, "speedRecheckClearToast"); }
    public static String speedConflictDisabledToast(String lang) { return WgLocale.get(lang, "speedConflictDisabledToast"); }
    public static String speedConflictDisableFailedToast(String lang) { return WgLocale.get(lang, "speedConflictDisableFailedToast"); }
    public static String speedBoostEnabledChip(String lang) { return WgLocale.get(lang, "speedBoostEnabledChip"); }
    public static String speedBoostOffChip(String lang) { return WgLocale.get(lang, "speedBoostOffChip"); }
    public static String speedConflictBannerTitle(String lang) { return WgLocale.get(lang, "speedConflictBannerTitle"); }
    public static String speedConflictBannerBody(String lang, String source) {
        String safe = (source == null || source.trim().isEmpty()) ? speedExternalModFallback(lang) : source.trim();
        return WgLocale.format(lang, "speedConflictBannerBody", iso(lang, safe));
    }
    public static String speedConflictPrimaryDisableBtn(String lang) { return WgLocale.get(lang, "speedConflictPrimaryDisableBtn"); }
    public static String speedConflictPrimaryOpenBtn(String lang) { return WgLocale.get(lang, "speedConflictPrimaryOpenBtn"); }
    public static String speedConflictLaterBtn(String lang) { return WgLocale.get(lang, "speedConflictLaterBtn"); }
    public static String speedConflictRecheckBtn(String lang) { return WgLocale.get(lang, "speedConflictRecheckBtn"); }
    public static String speedCloudflareOnlyHint(String lang) { return WgLocale.get(lang, "speedCloudflareOnlyHint"); }
    public static String speedBoostRowTitle(String lang) { return WgLocale.get(lang, "speedBoostRowTitle"); }
    public static String speedBoostHintLocked(String lang, String source) {
        String safe = (source == null || source.trim().isEmpty()) ? speedExternalModFallback(lang) : source.trim();
        return WgLocale.format(lang, "speedBoostHintLocked", iso(lang, safe));
    }
    public static String speedBoostHintOff(String lang) { return WgLocale.get(lang, "speedBoostHintOff"); }
    public static String speedBoostHintDefault(String lang) { return WgLocale.get(lang, "speedBoostHintDefault"); }
    public static String speedTransportLabel(String lang) { return WgLocale.get(lang, "speedTransportLabel"); }
    public static String speedTransportChipAuto(String lang) { return WgLocale.get(lang, "speedTransportChipAuto"); }
    public static String speedTransportValMasque(String lang) { return WgLocale.get(lang, "speedTransportValMasque"); }
    public static String speedTransportValWarp(String lang) { return WgLocale.get(lang, "speedTransportValWarp"); }
    public static String speedTransportValAuto(String lang) { return WgLocale.get(lang, "speedTransportValAuto"); }
    public static String speedStripingLabel(String lang) { return WgLocale.get(lang, "speedStripingLabel"); }
    public static String speedStripingChipSingle(String lang) { return WgLocale.get(lang, "speedStripingChipSingle"); }
    public static String speedStripingChipAutoLocked(String lang) { return WgLocale.get(lang, "speedStripingChipAutoLocked"); }
    public static String speedStripingChipAuto(String lang) { return WgLocale.get(lang, "speedStripingChipAuto"); }
    public static String speedStripingValSingle(String lang) { return WgLocale.get(lang, "speedStripingValSingle"); }
    public static String speedStripingValAuto(String lang) { return WgLocale.get(lang, "speedStripingValAuto"); }
    public static String speedTransportCaptionUpdated(String lang, String sel) { return WgLocale.format(lang, "speedTransportCaptionUpdated", sel); }
    public static String speedTransportCaptionActive(String lang, String sel, String active) { return WgLocale.format(lang, "speedTransportCaptionActive", sel, active); }
    public static String speedTransportCaptionSelected(String lang, String sel) { return WgLocale.format(lang, "speedTransportCaptionSelected", sel); }
    public static String speedStripingCaptionLocked(String lang, String source) {
        String safe = (source == null || source.trim().isEmpty()) ? speedExternalModFallback(lang) : source.trim();
        return WgLocale.format(lang, "speedStripingCaptionLocked", iso(lang, safe));
    }
    public static String speedStripingCaptionUpdated(String lang, String mode) { return WgLocale.format(lang, "speedStripingCaptionUpdated", mode); }
    public static String speedStripingCaptionActive(String lang, String mode, String channels) { return WgLocale.format(lang, "speedStripingCaptionActive", mode, iso(lang, channels)); }
    public static String speedExternalModFallback(String lang) { return WgLocale.get(lang, "speedExternalModFallback"); }

    // Extracted XposedInit strings
    public static String continuityGuardTitle(String lang) { return WgLocale.get(lang, "continuityGuardTitle"); }
    public static String continuityGuardBody(String lang) { return WgLocale.get(lang, "continuityGuardBody"); }
}
