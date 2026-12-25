package org.telegram.wgplus.module;

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Cryptographic verifier for signed update manifests and SHA256SUMS files.
 * Dual offline Ed25519 public keys match desktop-win/updater.go.
 */
final class WgUpdateManifestVerifier {

    static final String ED25519_PRIMARY_PUB_HEX =
            "7754522d3d13afdcf099a8b7f0b6bf4fdd53a73d1edb2f346df3fbc4e6b81660";
    static final String ED25519_BACKUP_PUB_HEX =
            "29bdbf62b4ffd4036299415a9f874346877ea01628dd532c8265d5e2445c068b";

    static final String ALLOWED_RELEASE_PREFIX = "https://github.com/AliHaider704/wgplus/releases/";
    static final String ALLOWED_API_ASSET_PREFIX =
            "https://api.github.com/repos/AliHaider704/wgplus/releases/assets/";

    static final int SCHEMA_VERSION = 1;
    static final long MAX_ANDROID_APK_BYTES = 64L * 1024L * 1024L;
    static final long MAX_MANIFEST_BYTES = 128L * 1024L;
    static final long MAX_SIG_BYTES = 1024L;

    static final String ASSET_UNIVERSAL = "universal";
    static final String ASSET_ARM64 = "arm64-v8a";
    static final String ASSET_ARMV7 = "armeabi-v7a";
    static final String ASSET_WINDOWS = "windows-x64";
    private static final String[] REQUIRED_ASSET_KEYS = {ASSET_UNIVERSAL, ASSET_ARM64, ASSET_ARMV7, ASSET_WINDOWS};

    private WgUpdateManifestVerifier() {}

    static final class ManifestAsset {
        final String key, name, sha256, browserDownloadUrl, apiAssetUrl;
        final long sizeBytes;

        ManifestAsset(String key, String name, String sha256, long sizeBytes,
                      String browserDownloadUrl, String apiAssetUrl) {
            this.key = key;
            this.name = name;
            this.sha256 = sha256;
            this.sizeBytes = sizeBytes;
            this.browserDownloadUrl = browserDownloadUrl;
            this.apiAssetUrl = apiAssetUrl != null ? apiAssetUrl : "";
        }
    }

    static final class Manifest {
        final int schemaVersion;
        final String latestVersion, minSupportedVersion, releaseUrl;
        final Map<String, ManifestAsset> assets;
        final List<String> notesEn, notesAr;

        Manifest(int schemaVersion, String latestVersion, String minSupportedVersion, String releaseUrl,
                 Map<String, ManifestAsset> assets, List<String> notesEn, List<String> notesAr) {
            this.schemaVersion = schemaVersion;
            this.latestVersion = latestVersion;
            this.minSupportedVersion = minSupportedVersion;
            this.releaseUrl = releaseUrl;
            this.assets = Collections.unmodifiableMap(new HashMap<>(assets));
            this.notesEn = Collections.unmodifiableList(new ArrayList<>(notesEn));
            this.notesAr = Collections.unmodifiableList(new ArrayList<>(notesAr));
        }

        ManifestAsset selectAndroidAsset(String[] supportedAbis) {
            if (supportedAbis != null) {
                for (String abi : supportedAbis) {
                    if (ASSET_ARM64.equals(abi) && assets.containsKey(ASSET_ARM64)) return assets.get(ASSET_ARM64);
                    if (ASSET_ARMV7.equals(abi) && assets.containsKey(ASSET_ARMV7)) return assets.get(ASSET_ARMV7);
                }
            }
            return assets.get(ASSET_UNIVERSAL);
        }
    }

    static Manifest parseAndVerifyManifest(byte[] rawJson, String sigText) throws SecurityException {
        return parseAndVerifyManifest(rawJson, sigText, ED25519_PRIMARY_PUB_HEX, ED25519_BACKUP_PUB_HEX);
    }

    static Manifest parseAndVerifyManifest(byte[] rawJson, String sigText, String... pubHexes) throws SecurityException {
        if (rawJson == null || rawJson.length == 0 || rawJson.length > MAX_MANIFEST_BYTES) {
            throw new SecurityException("invalid manifest size");
        }
        if (!verifyEd25519SignatureText(rawJson, sigText, pubHexes)) {
            throw new SecurityException("manifest Ed25519 signature verification failed");
        }
        try {
            JSONObject obj = new JSONObject(new String(rawJson, StandardCharsets.UTF_8));
            int schema = obj.optInt("schemaVersion", -1);
            if (schema != SCHEMA_VERSION) throw new SecurityException("unsupported schemaVersion: " + schema);
            String latest = obj.optString("latestVersion", "").trim();
            String minSup = obj.optString("minSupportedVersion", "").trim();
            if (parseStrictSemver3(latest) == null) throw new SecurityException("invalid latestVersion: " + latest);
            if (parseStrictSemver3(minSup) == null) throw new SecurityException("invalid minSupportedVersion: " + minSup);
            if (compareSemver(minSup, latest) > 0) throw new SecurityException("minSupportedVersion exceeds latestVersion");
            String releaseUrl = obj.optString("releaseUrl", "").trim();
            if (!isAllowedReleaseUrl(releaseUrl)) throw new SecurityException("untrusted releaseUrl");
            JSONObject assetsObj = obj.optJSONObject("assets");
            if (assetsObj == null) throw new SecurityException("missing assets object");
            Map<String, ManifestAsset> parsed = new HashMap<>();
            for (String key : REQUIRED_ASSET_KEYS) {
                JSONObject a = assetsObj.optJSONObject(key);
                if (a == null) throw new SecurityException("missing required asset: " + key);
                String name = a.optString("name", "").trim();
                String sha = a.optString("sha256", "").trim();
                long sizeBytes = a.optLong("sizeBytes", -1L);
                String dlUrl = a.optString("browserDownloadUrl", "").trim();
                String apiUrl = a.optString("apiAssetUrl", "").trim();
                if (!isSafeAssetFileName(name)) throw new SecurityException("unsafe asset name: " + key);
                if (!isLowercaseSha256Hex(sha)) throw new SecurityException("invalid sha256: " + key);
                if (sizeBytes < 1L || (!ASSET_WINDOWS.equals(key) && sizeBytes > MAX_ANDROID_APK_BYTES)) {
                    throw new SecurityException("invalid sizeBytes: " + key);
                }
                if (!isAllowedReleaseUrl(dlUrl)) throw new SecurityException("untrusted browserDownloadUrl: " + key);
                if (!apiUrl.isEmpty() && !isAllowedApiAssetUrl(apiUrl)) {
                    throw new SecurityException("untrusted apiAssetUrl: " + key);
                }
                parsed.put(key, new ManifestAsset(key, name, sha, sizeBytes, dlUrl, apiUrl));
            }
            List<String> notesEn = readStringArray(obj.optJSONArray("notesEn"));
            List<String> notesAr = readStringArray(obj.optJSONArray("notesAr"));
            if (notesAr.isEmpty()) notesAr = new ArrayList<>(notesEn);
            return new Manifest(schema, latest, minSup, releaseUrl, parsed, notesEn, notesAr);
        } catch (JSONException e) {
            throw new SecurityException("malformed manifest JSON: " + e.getMessage(), e);
        }
    }

    static String parseAndVerifySha256Sums(byte[] rawSums, String sigText, String targetFileName)
            throws SecurityException {
        return parseAndVerifySha256Sums(rawSums, sigText, targetFileName,
                ED25519_PRIMARY_PUB_HEX, ED25519_BACKUP_PUB_HEX);
    }

    static String parseAndVerifySha256Sums(byte[] rawSums, String sigText, String targetFileName, String... pubHexes)
            throws SecurityException {
        if (rawSums == null || rawSums.length == 0 || rawSums.length > MAX_MANIFEST_BYTES) {
            throw new SecurityException("invalid SHA256SUMS payload");
        }
        if (!isSafeAssetFileName(targetFileName)) throw new SecurityException("invalid target filename");
        if (!verifyEd25519SignatureText(rawSums, sigText, pubHexes)) {
            throw new SecurityException("SHA256SUMS Ed25519 signature verification failed");
        }
        for (String line : new String(rawSums, StandardCharsets.UTF_8).split("\n")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 2) continue;
            String hash = parts[0].trim().toLowerCase(Locale.US);
            String file = parts[1].trim();
            if (file.startsWith("*")) file = file.substring(1);
            if (file.equalsIgnoreCase(targetFileName) && isLowercaseSha256Hex(hash)) return hash;
        }
        throw new SecurityException("SHA-256 entry not found for " + targetFileName);
    }

    static boolean verifyEd25519SignatureText(byte[] payload, String sigText, String... pubHexes) {
        byte[] sig = decodeSignatureText(sigText);
        return sig != null && verifyEd25519Raw(payload, sig, pubHexes);
    }

    static boolean verifyEd25519Raw(byte[] payload, byte[] sigBytes) {
        return verifyEd25519Raw(payload, sigBytes, ED25519_PRIMARY_PUB_HEX, ED25519_BACKUP_PUB_HEX);
    }

    static boolean verifyEd25519Raw(byte[] payload, byte[] sigBytes, String... pubHexes) {
        if (payload == null || sigBytes == null || sigBytes.length != 64 || pubHexes == null) return false;
        for (String pubHex : pubHexes) {
            if (pubHex == null) continue;
            byte[] pubBytes = hexDecode(pubHex.trim());
            if (pubBytes == null || pubBytes.length != 32) continue;
            try {
                Ed25519Signer signer = new Ed25519Signer();
                signer.init(false, new Ed25519PublicKeyParameters(pubBytes, 0));
                signer.update(payload, 0, payload.length);
                if (signer.verifySignature(sigBytes)) return true;
            } catch (Throwable ignored) {}
        }
        return false;
    }

    static byte[] decodeSignatureText(String sigText) {
        if (sigText == null) return null;
        String trimmed = sigText.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_SIG_BYTES) return null;
        String tok = trimmed.split("\\s+")[0].trim();
        if (tok.length() == 128) {
            byte[] hex = hexDecode(tok);
            if (hex != null && hex.length == 64) return hex;
        }
        if (tok.length() >= 86 && tok.length() <= 92) {
            byte[] b64 = decodeBase64Strict(tok);
            if (b64 != null && b64.length == 64) return b64;
        }
        return null;
    }

    static boolean isAllowedReleaseUrl(String rawUrl) {
        if (rawUrl == null) return false;
        String u = rawUrl.trim();
        return u.startsWith(ALLOWED_RELEASE_PREFIX) && u.length() > ALLOWED_RELEASE_PREFIX.length()
                && !hasUnsafeChars(u, true) && !u.contains("..") && !u.contains("\\") && !u.contains("@");
    }

    static boolean isAllowedApiAssetUrl(String rawUrl) {
        if (rawUrl == null) return false;
        String u = rawUrl.trim();
        if (!u.startsWith(ALLOWED_API_ASSET_PREFIX) || hasUnsafeChars(u, true)) return false;
        String id = u.substring(ALLOWED_API_ASSET_PREFIX.length());
        if (id.isEmpty()) return false;
        for (int i = 0; i < id.length(); i++) {
            char c = id.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    static boolean isAllowedRedirectUrl(String rawUrl) {
        if (rawUrl == null) return false;
        String u = rawUrl.trim();
        if (u.isEmpty() || hasUnsafeChars(u, false) || u.contains("\\")) return false;
        try {
            URI uri = URI.create(u);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getRawUserInfo() != null) return false;
            int port = uri.getPort();
            if (port != -1 && port != 443) return false;
            String host = uri.getHost();
            if (host == null || host.isEmpty()) return false;
            String norm = host.toLowerCase(Locale.ROOT);
            while (norm.endsWith(".")) norm = norm.substring(0, norm.length() - 1);
            return "github.com".equals(norm) || norm.endsWith(".githubusercontent.com");
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    static int[] parseStrictSemver3(String s) {
        if (s == null) return null;
        String[] parts = s.trim().split("\\.", -1);
        if (parts.length != 3) return null;
        int[] out = new int[3];
        for (int i = 0; i < 3; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 9) return null;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') return null;
            }
            try {
                out[i] = Integer.parseInt(p);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return out;
    }

    static int compareSemver(String a, String b) {
        int[] pa = parseStrictSemver3(a), pb = parseStrictSemver3(b);
        if (pa == null || pb == null) throw new IllegalArgumentException("invalid strict semver");
        for (int i = 0; i < 3; i++) {
            if (pa[i] != pb[i]) return Integer.compare(pa[i], pb[i]);
        }
        return 0;
    }

    static boolean isNewer(String candidate, String current) {
        int[] pa = parseStrictSemver3(candidate), pb = parseStrictSemver3(current);
        if (pa == null || pb == null) return false;
        for (int i = 0; i < 3; i++) {
            if (pa[i] != pb[i]) return pa[i] > pb[i];
        }
        return false;
    }

    static boolean isBelowMinSupported(String current, String minSupported) {
        return isNewer(minSupported, current);
    }

    static boolean isLowercaseSha256Hex(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    static boolean isSafeAssetFileName(String name) {
        if (name == null || name.isEmpty() || name.length() > 160) return false;
        if (name.contains("..") || name.contains("/") || name.contains("\\") || name.indexOf('\0') >= 0) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '-' || c == '_')) return false;
        }
        return true;
    }

    private static boolean hasUnsafeChars(String s, boolean forbidQueryAndFragment) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c == 0x7f || Character.isWhitespace(c)) return true;
            if (forbidQueryAndFragment && (c == '?' || c == '#')) return true;
        }
        return false;
    }

    private static List<String> readStringArray(JSONArray arr) {
        ArrayList<String> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            String v = arr.optString(i, "").trim();
            if (!v.isEmpty()) out.add(v);
        }
        return out;
    }

    static byte[] hexDecode(String hex) {
        if (hex == null || (hex.length() & 1) != 0) return null;
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16), lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    static String hexEncodeLower(byte[] bytes) {
        if (bytes == null) return "";
        char[] hexChars = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hexChars[v >>> 4];
            out[i * 2 + 1] = hexChars[v & 0x0F];
        }
        return new String(out);
    }

    private static byte[] decodeBase64Strict(String s) {
        int len = s.length();
        if ((len & 3) != 0) return null;
        int pad = (len >= 1 && s.charAt(len - 1) == '=' ? 1 : 0) + (len >= 2 && s.charAt(len - 2) == '=' ? 1 : 0);
        byte[] out = new byte[(len * 3) / 4 - pad];
        int o = 0;
        for (int i = 0; i < len; i += 4) {
            int a = b64Val(s.charAt(i)), b = b64Val(s.charAt(i + 1));
            int c = s.charAt(i + 2) == '=' ? -2 : b64Val(s.charAt(i + 2));
            int d = s.charAt(i + 3) == '=' ? -2 : b64Val(s.charAt(i + 3));
            if (a < 0 || b < 0 || c == -1 || d == -1 || (c == -2 && (d != -2 || i + 4 != len))
                    || (d == -2 && i + 4 != len)) return null;
            int n = (a << 18) | (b << 12) | ((c >= 0 ? c : 0) << 6) | (d >= 0 ? d : 0);
            if (o < out.length) out[o++] = (byte) ((n >>> 16) & 0xFF);
            if (c >= 0 && o < out.length) out[o++] = (byte) ((n >>> 8) & 0xFF);
            if (d >= 0 && o < out.length) out[o++] = (byte) (n & 0xFF);
        }
        return out;
    }

    private static int b64Val(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        return c == '+' ? 62 : (c == '/' ? 63 : -1);
    }
}
