package org.telegram.wgplus.module;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Looper;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 5-Gate cryptographic APK downloader and Tier 1/2/3 installer for the companion app only.
 * Uses native PackageInstaller directly for Tier 3 unprivileged installs.
 */
final class WgInAppUpdater {

    static final String MODULE_PKG = "org.telegram.wgplus.module";
    static final long MAX_APK_BYTES = WgUpdateManifestVerifier.MAX_ANDROID_APK_BYTES;
    static final int MAX_REDIRECT_HOPS = 10;
    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int READ_TIMEOUT_MS = 30_000;
    private static final int INSTALL_STREAM_TIMEOUT_MS = 120_000;
    private static final String UPDATES_SUBDIR = "updates";
    private static final String PART_NAME = "update.apk.part";
    private static final String ETAG_NAME = "update.apk.etag";
    private static final String TMP_NAME = "update.apk.tmp";
    private static final String FINAL_NAME = "update.apk";
    private static final AtomicBoolean sDownloadInFlight = new AtomicBoolean(false);

    interface ProgressListener {
        void onProgress(long downloadedBytes, long totalBytes);
        void onStatus(String stage);
    }

    static final class InstallOutcome {
        final boolean ok;
        final String tier, error;
        InstallOutcome(boolean ok, String tier, String error) {
            this.ok = ok;
            this.tier = tier;
            this.error = error != null ? error : "";
        }
    }

    private WgInAppUpdater() {}

    static boolean isDownloadInFlight() {
        return sDownloadInFlight.get();
    }

    static boolean isCompanionPackage(String pkg) {
        return MODULE_PKG.equals(pkg);
    }

    static File getUpdatesBaseDir(Context ctx) {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP
                ? ctx.getNoBackupFilesDir() : ctx.getFilesDir();
    }

    static File getUpdatesDir(Context ctx) {
        return new File(getUpdatesBaseDir(ctx), UPDATES_SUBDIR);
    }

    static void cleanupUpdateDir(Context ctx) {
        if (ctx == null) return;
        File dir = getUpdatesDir(ctx);
        if (!dir.isDirectory() || isSymlink(dir)) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f != null && f.isFile()) {
                //noinspection ResultOfMethodCallIgnored
                f.delete();
            }
        }
    }

    static boolean isZipMagic(byte[] hdr, int len) {
        return hdr != null && len >= 4
                && hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 0x03 && hdr[3] == 0x04;
    }

    static boolean validateGate1AllowlistAndAntiDowngrade(
            WgUpdateManifestVerifier.Manifest manifest,
            WgUpdateManifestVerifier.ManifestAsset asset,
            String runningVersion
    ) {
        if (manifest == null || asset == null) return false;
        if (!WgUpdateManifestVerifier.isAllowedReleaseUrl(manifest.releaseUrl)) return false;
        if (!WgUpdateManifestVerifier.isAllowedReleaseUrl(asset.browserDownloadUrl)) return false;
        if (!asset.apiAssetUrl.isEmpty() && !WgUpdateManifestVerifier.isAllowedApiAssetUrl(asset.apiAssetUrl)) {
            return false;
        }
        return WgUpdateManifestVerifier.isNewer(manifest.latestVersion, runningVersion);
    }

    static boolean verifyFileGate3SizeMagicSha256(File file, long expectedSize, String expectedSha256) {
        if (file == null || !file.isFile() || isSymlink(file)) return false;
        if (!WgUpdateManifestVerifier.isLowercaseSha256Hex(expectedSha256)) return false;
        try (FileInputStream fis = openReadNoFollow(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[16 * 1024];
            byte[] hdr = new byte[4];
            int hdrLen = 0, n;
            long total = 0L;
            while ((n = fis.read(buf)) > 0) {
                if (hdrLen < 4) {
                    int take = Math.min(4 - hdrLen, n);
                    System.arraycopy(buf, 0, hdr, hdrLen, take);
                    hdrLen += take;
                }
                total += n;
                if (total > MAX_APK_BYTES) return false;
                md.update(buf, 0, n);
            }
            if (total < 1L || (expectedSize > 0L && total != expectedSize)) return false;
            return isZipMagic(hdr, hdrLen)
                    && WgUpdateManifestVerifier.hexEncodeLower(md.digest()).equals(expectedSha256);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static String computeSingleSignerSha256FromCertBytes(byte[][] certBytesList) {
        if (certBytesList == null || certBytesList.length != 1
                || certBytesList[0] == null || certBytesList[0].length == 0) return "";
        try {
            return WgUpdateManifestVerifier.hexEncodeLower(
                    MessageDigest.getInstance("SHA-256").digest(certBytesList[0]));
        } catch (Throwable ignored) {
            return "";
        }
    }

    static boolean verifyGate4ArchiveSignerMatchesOwn(Context ctx, File apkFile) {
        if (ctx == null || !isCompanionPackage(ctx.getPackageName()) || apkFile == null || !apkFile.isFile()) {
            return false;
        }
        try {
            PackageManager pm = ctx.getPackageManager();
            String ownHash = computePackageSignerSha256(pm, MODULE_PKG, false);
            if (!WgUpdateManifestVerifier.isLowercaseSha256Hex(ownHash)) return false;
            String apkHash = computePackageSignerSha256(pm, apkFile.getAbsolutePath(), true);
            return ownHash.equals(apkHash);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressWarnings("deprecation")
    private static String computePackageSignerSha256(PackageManager pm, String target, boolean isArchive)
            throws PackageManager.NameNotFoundException {
        if (pm == null || target == null || target.isEmpty()) return "";
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            int flags = PackageManager.GET_SIGNING_CERTIFICATES;
            PackageInfo pi = isArchive ? pm.getPackageArchiveInfo(target, flags) : pm.getPackageInfo(target, flags);
            if (pi == null || (isArchive && !MODULE_PKG.equals(pi.packageName)) || pi.signingInfo == null) return "";
            SigningInfo si = pi.signingInfo;
            if (si.hasMultipleSigners()) return "";
            Signature[] sigs = si.getApkContentsSigners();
            if (sigs == null || sigs.length != 1 || sigs[0] == null) return "";
            return computeSingleSignerSha256FromCertBytes(new byte[][]{sigs[0].toByteArray()});
        }
        int flags = PackageManager.GET_SIGNATURES;
        PackageInfo pi = isArchive ? pm.getPackageArchiveInfo(target, flags) : pm.getPackageInfo(target, flags);
        if (pi == null || (isArchive && !MODULE_PKG.equals(pi.packageName))
                || pi.signatures == null || pi.signatures.length != 1 || pi.signatures[0] == null) return "";
        return computeSingleSignerSha256FromCertBytes(new byte[][]{pi.signatures[0].toByteArray()});
    }

    static boolean isContentRangeStartingAt(String headerValue, long expectedOffset) {
        if (headerValue == null) return false;
        return headerValue.trim().toLowerCase(Locale.US).startsWith("bytes " + expectedOffset + "-");
    }

    static InstallOutcome downloadVerifyAndInstall(
            Context ctx,
            WgUpdateManifestVerifier.Manifest manifest,
            String runningVersion,
            ProgressListener listener
    ) {
        if (ctx == null || Looper.myLooper() == Looper.getMainLooper()) {
            return new InstallOutcome(false, "none", "invalid context or main thread");
        }
        Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        if (!isCompanionPackage(appCtx.getPackageName())) {
            return new InstallOutcome(false, "gate0", "in-app installer restricted to companion package");
        }
        if (!sDownloadInFlight.compareAndSet(false, true)) {
            return new InstallOutcome(false, "busy", "update already in progress");
        }
        try {
            WgUpdateManifestVerifier.ManifestAsset asset = manifest != null
                    ? manifest.selectAndroidAsset(Build.SUPPORTED_ABIS) : null;
            if (!validateGate1AllowlistAndAntiDowngrade(manifest, asset, runningVersion)) {
                return new InstallOutcome(false, "gate1", "allowlist or anti-downgrade check failed");
            }
            if (!WgUpdateManifestVerifier.isLowercaseSha256Hex(asset.sha256)
                    || asset.sizeBytes < 1L || asset.sizeBytes > MAX_APK_BYTES) {
                return new InstallOutcome(false, "gate2", "verified manifest asset invalid");
            }
            File baseDir = getUpdatesBaseDir(appCtx);
            File dir = getUpdatesDir(appCtx);
            if (isSymlink(baseDir) || (!dir.exists() && !dir.mkdirs()) || isSymlink(dir)) {
                return new InstallOutcome(false, "gate5", "unsafe updates directory");
            }
            File partFile = new File(dir, PART_NAME);
            File etagFile = new File(dir, ETAG_NAME);
            File tmpFile = new File(dir, TMP_NAME);
            File finalFile = new File(dir, FINAL_NAME);

            if (listener != null) listener.onStatus("downloading");
            downloadWithResumeAndApiFallback(asset, partFile, etagFile, listener);

            if (listener != null) listener.onStatus("verifying");
            if (!stageAtomic0600AndVerify(partFile, tmpFile, finalFile, asset.sizeBytes, asset.sha256)) {
                cleanupUpdateDir(appCtx);
                return new InstallOutcome(false, "gate3", "APK size, ZIP magic, or SHA-256 mismatch");
            }
            //noinspection ResultOfMethodCallIgnored
            partFile.delete();
            //noinspection ResultOfMethodCallIgnored
            etagFile.delete();

            if (!verifyGate4ArchiveSignerMatchesOwn(appCtx, finalFile)) {
                cleanupUpdateDir(appCtx);
                return new InstallOutcome(false, "gate4", "APK signing certificate mismatch");
            }
            // Final integrity check immediately prior to install handoff
            if (!verifyFileGate3SizeMagicSha256(finalFile, asset.sizeBytes, asset.sha256)) {
                cleanupUpdateDir(appCtx);
                return new InstallOutcome(false, "gate3_recheck", "final APK verification failed");
            }

            if (listener != null) listener.onStatus("installing");
            if (PrivilegeBridge.isStandaloneDaemonAlive(appCtx)) {
                if (PrivilegeBridge.installApkStreamViaDaemon(appCtx, finalFile, INSTALL_STREAM_TIMEOUT_MS)) {
                    cleanupUpdateDir(appCtx);
                    WgDiagnosticsLog.record("UPDATE", "INSTALL_DAEMON_OK", manifest.latestVersion);
                    return new InstallOutcome(true, "daemon", "");
                }
                WgDiagnosticsLog.record("UPDATE", "INSTALL_DAEMON_FALLBACK", "trying_package_installer");
                if (!verifyFileGate3SizeMagicSha256(finalFile, asset.sizeBytes, asset.sha256)) {
                    cleanupUpdateDir(appCtx);
                    return new InstallOutcome(false, "gate3_recheck", "final APK changed before fallback");
                }
            }
            commitViaPackageInstaller(appCtx, finalFile);
            return new InstallOutcome(true, "package_installer", "");
        } catch (Throwable t) {
            cleanupUpdateDir(appCtx);
            WgDiagnosticsLog.handleCriticalCatch("UPDATE", "IN_APP_UPDATE_ERR", t);
            return new InstallOutcome(false, "error", t.getMessage());
        } finally {
            sDownloadInFlight.set(false);
        }
    }

    private static void downloadWithResumeAndApiFallback(
            WgUpdateManifestVerifier.ManifestAsset asset,
            File partFile,
            File etagFile,
            ProgressListener listener
    ) throws IOException {
        try {
            downloadSingleEndpoint(asset.browserDownloadUrl, null, asset.sizeBytes, partFile, etagFile, listener);
        } catch (Http5xxException e) {
            if (!asset.apiAssetUrl.isEmpty() && WgUpdateManifestVerifier.isAllowedApiAssetUrl(asset.apiAssetUrl)) {
                WgDiagnosticsLog.record("UPDATE", "API_FALLBACK", "status=" + e.code);
                //noinspection ResultOfMethodCallIgnored
                etagFile.delete();
                downloadSingleEndpoint(asset.apiAssetUrl, "application/octet-stream", asset.sizeBytes, partFile, etagFile, listener);
                return;
            }
            throw e;
        }
    }

    private static final class Http5xxException extends IOException {
        final int code;
        Http5xxException(int code) { super("HTTP " + code); this.code = code; }
    }

    private static String urlTag(String rawUrl) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(rawUrl.getBytes(StandardCharsets.UTF_8));
            return WgUpdateManifestVerifier.hexEncodeLower(d).substring(0, 16);
        } catch (Throwable ignored) {
            return "default";
        }
    }

    private static void downloadSingleEndpoint(
            String startUrl, String acceptHeader, long expectedTotal,
            File partFile, File etagFile, ProgressListener listener
    ) throws IOException {
        String key = urlTag(startUrl);
        String savedTag = readSmallText(etagFile);
        String storedEtag = "";
        int sep = savedTag.indexOf('|');
        if (sep > 0 && savedTag.substring(0, sep).equals(key)) {
            storedEtag = savedTag.substring(sep + 1).trim();
        }
        long existingLen = (!isSymlink(partFile) && partFile.isFile()) ? partFile.length() : 0L;
        boolean tryResume = existingLen > 0L && existingLen < MAX_APK_BYTES && !storedEtag.isEmpty();

        String curUrl = startUrl;
        HttpURLConnection conn = null;
        try {
            for (int hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
                if (hop == 0) {
                    if (!WgUpdateManifestVerifier.isAllowedReleaseUrl(curUrl)
                            && !WgUpdateManifestVerifier.isAllowedApiAssetUrl(curUrl)) {
                        throw new IOException("untrusted download URL");
                    }
                } else if (!WgUpdateManifestVerifier.isAllowedRedirectUrl(curUrl)) {
                    throw new IOException("untrusted redirect target");
                }
                conn = (HttpURLConnection) new URL(curUrl).openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
                conn.setReadTimeout(READ_TIMEOUT_MS);
                conn.setRequestProperty("User-Agent", "WireGuardPlus-Android");
                if (acceptHeader != null && !acceptHeader.isEmpty()) conn.setRequestProperty("Accept", acceptHeader);
                if (tryResume) {
                    conn.setRequestProperty("Range", "bytes=" + existingLen + "-");
                    conn.setRequestProperty("If-Range", storedEtag);
                }
                int code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String loc = conn.getHeaderField("Location");
                    conn.disconnect();
                    conn = null;
                    if (loc == null || loc.trim().isEmpty()) throw new IOException("redirect missing Location");
                    curUrl = URI.create(curUrl).resolve(loc.trim()).toString();
                    if (!WgUpdateManifestVerifier.isAllowedRedirectUrl(curUrl)) {
                        throw new IOException("redirect host not allowlisted");
                    }
                    continue;
                }
                if (code >= 500 && code <= 599) throw new Http5xxException(code);
                if (code == 416 && tryResume) {
                    // Stale partial file: clear and retry once from byte 0
                    conn.disconnect();
                    conn = null;
                    //noinspection ResultOfMethodCallIgnored
                    partFile.delete();
                    //noinspection ResultOfMethodCallIgnored
                    etagFile.delete();
                    tryResume = false;
                    existingLen = 0L;
                    curUrl = startUrl;
                    hop = -1;
                    continue;
                }
                boolean append = false;
                if (code == 206 && tryResume) {
                    if (!isContentRangeStartingAt(conn.getHeaderField("Content-Range"), existingLen)) {
                        //noinspection ResultOfMethodCallIgnored
                        partFile.delete();
                        //noinspection ResultOfMethodCallIgnored
                        etagFile.delete();
                        throw new IOException("invalid Content-Range for resume");
                    }
                    append = true;
                } else if (code != 200) {
                    throw new IOException("unexpected HTTP status " + code);
                }
                String newEtag = conn.getHeaderField("ETag");
                if (newEtag != null && !newEtag.trim().isEmpty()) {
                    writeSmallText(etagFile, key + "|" + newEtag.trim());
                } else if (!append) {
                    //noinspection ResultOfMethodCallIgnored
                    etagFile.delete();
                }
                long written = append ? existingLen : 0L;
                try (InputStream in = conn.getInputStream();
                     FileOutputStream out = openWriteNoFollow0600(partFile, append)) {
                    byte[] buf = new byte[16 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        written += n;
                        if (written > MAX_APK_BYTES) throw new IOException("download exceeded 64 MiB limit");
                        out.write(buf, 0, n);
                        if (listener != null) listener.onProgress(written, expectedTotal);
                    }
                    out.flush();
                    out.getFD().sync();
                }
                if (written < 1L) throw new IOException("empty download");
                return;
            }
            throw new IOException("too many redirects");
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static boolean stageAtomic0600AndVerify(
            File src, File tmp, File dst, long expectedSize, String expectedSha256
    ) throws IOException {
        if (isSymlink(src) || isSymlink(tmp) || isSymlink(dst)) {
            throw new IOException("refusing symlink in update staging dir");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hdr = new byte[4];
            int hdrLen = 0;
            long total = 0L;
            try (FileInputStream in = openReadNoFollow(src);
                 FileOutputStream out = openWriteNoFollow0600(tmp, false)) {
                byte[] buf = new byte[16 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (hdrLen < 4) {
                        int take = Math.min(4 - hdrLen, n);
                        System.arraycopy(buf, 0, hdr, hdrLen, take);
                        hdrLen += take;
                    }
                    total += n;
                    if (total > MAX_APK_BYTES) return false;
                    md.update(buf, 0, n);
                    out.write(buf, 0, n);
                }
                out.flush();
                out.getFD().sync();
            }
            if (total < 1L || (expectedSize > 0L && total != expectedSize)
                    || !isZipMagic(hdr, hdrLen)
                    || !WgUpdateManifestVerifier.hexEncodeLower(md.digest()).equals(expectedSha256)) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                return false;
            }
        } catch (IOException ioe) {
            throw ioe;
        } catch (Throwable t) {
            throw new IOException("stage hash failed", t);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            try {
                Os.chmod(tmp.getAbsolutePath(), 0600);
                Os.rename(tmp.getAbsolutePath(), dst.getAbsolutePath());
            } catch (Throwable t) {
                throw new IOException("atomic 0600 staging failed", t);
            }
        } else if (!tmp.renameTo(dst)) {
            throw new IOException("atomic rename failed");
        }
        return true;
    }

    private static FileInputStream openReadNoFollow(File target) throws IOException {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            FileDescriptor fd = null;
            try {
                fd = Os.open(target.getAbsolutePath(), OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
                FileInputStream fis = new FileInputStream(fd);
                fd = null;
                return fis;
            } catch (Throwable t) {
                closeQuietly(fd);
                throw new IOException("O_NOFOLLOW read failed", t);
            }
        }
        return new FileInputStream(target);
    }

    private static FileOutputStream openWriteNoFollow0600(File target, boolean append) throws IOException {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            FileDescriptor fd = null;
            try {
                int mode = append ? OsConstants.O_APPEND : OsConstants.O_TRUNC;
                int flags = OsConstants.O_WRONLY | OsConstants.O_CREAT | mode | OsConstants.O_NOFOLLOW;
                fd = Os.open(target.getAbsolutePath(), flags, 0600);
                FileOutputStream fos = new FileOutputStream(fd);
                fd = null;
                return fos;
            } catch (Throwable t) {
                closeQuietly(fd);
                throw new IOException("O_NOFOLLOW write failed", t);
            }
        }
        return new FileOutputStream(target, append);
    }

    private static void closeQuietly(FileDescriptor fd) {
        if (fd != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            try { Os.close(fd); } catch (Throwable ignored) {}
        }
    }

    private static void commitViaPackageInstaller(Context appCtx, File verifiedApk) throws IOException {
        PackageInstaller installer = appCtx.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params =
                new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(MODULE_PKG);
        params.setSize(verifiedApk.length());
        if (Build.VERSION.SDK_INT >= 31) {
            try { params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED); }
            catch (Throwable ignored) {}
        }
        int sessionId = installer.createSession(params);
        PackageInstaller.Session session = null;
        try {
            session = installer.openSession(sessionId);
            try (FileInputStream in = openReadNoFollow(verifiedApk);
                 OutputStream out = session.openWrite("base.apk", 0, verifiedApk.length())) {
                byte[] buf = new byte[16 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                session.fsync(out);
            }
            Intent cbIntent = new Intent(appCtx, WgUpdateInstallReceiver.class);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 31) flags |= PendingIntent.FLAG_MUTABLE;
            PendingIntent pi = PendingIntent.getBroadcast(appCtx, sessionId, cbIntent, flags);
            session.commit(pi.getIntentSender());
            session.close();
            session = null;
        } finally {
            if (session != null) {
                try { session.abandon(); } catch (Throwable ignored) {}
                try { session.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static boolean isSymlink(File file) {
        if (file == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP) return false;
        try {
            StructStat st = Os.lstat(file.getAbsolutePath());
            return OsConstants.S_ISLNK(st.st_mode);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String readSmallText(File f) {
        if (f == null || !f.isFile() || isSymlink(f) || f.length() > 512L) return "";
        try (FileInputStream in = openReadNoFollow(f);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[256];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static void writeSmallText(File f, String text) {
        if (f == null || text == null || isSymlink(f)) return;
        try (FileOutputStream out = openWriteNoFollow0600(f, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
            out.getFD().sync();
        } catch (Throwable ignored) {}
    }
}
