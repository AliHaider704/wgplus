package org.telegram.wgplus.module;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.system.OsConstants;
import android.util.Base64;
import android.util.Log;

import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hardware-backed AndroidKeyStore AES-256-GCM wrapper with an isolated 0600 file-backed
 * AES-256-GCM fallback (enc:v2:) so WireGuard PrivateKey/PresharedKey and ADB keys are
 * NEVER persisted as raw plaintext even if AndroidKeyStore fails on custom ROMs or API < 23.
 * Never deletes the hardware Keystore alias on transient Keymaster/TEE/DirectBoot failures.
 * Transparently reads legacy unprefixed values from v1.1.0 and upgrades them on next save.
 */
public final class WgKeystoreCrypto {
    private static final String TAG = "WGPlusKeystore";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "wg_plus_aes_gcm_v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String PREFIX_V1 = "enc:v1:";
    private static final String PREFIX_V2 = "enc:v2:";
    static final String SW_KEY_FILENAME = "wg_plus_sw_aes_v2.key";
    private static final int GCM_TAG_BITS = 128;

    private static final SecureRandom RNG = new SecureRandom();

    interface KeystoreDelegate {
        boolean isAvailable();

        SecretKey getOrCreateKey() throws Exception;

        SecretKey loadKey() throws Exception;
    }

    interface ChmodHook {
        void chmod0600(File file) throws Exception;
    }

    private static final KeystoreDelegate DEFAULT_KEYSTORE_DELEGATE = new KeystoreDelegate() {
        @Override
        public boolean isAvailable() {
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.M;
        }

        @Override
        public SecretKey getOrCreateKey() throws Exception {
            return getOrCreateAndroidKeystoreKey();
        }

        @Override
        public SecretKey loadKey() throws Exception {
            return loadAndroidKeystoreKey();
        }
    };

    private static final ChmodHook DEFAULT_CHMOD_HOOK = file -> {
        if (file == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            try {
                Os.chmod(file.getAbsolutePath(), 0600);
                return;
            } catch (Throwable ignored) {
            }
        }
        applyOwnerOnlyJavaPerms(file);
    };

    private static volatile File sNoBackupDir;
    private static volatile SecretKey sSoftwareFallbackKey;
    private static volatile SecretKey sCachedKeystoreKey;
    private static volatile KeystoreDelegate sKeystoreDelegate = DEFAULT_KEYSTORE_DELEGATE;
    private static volatile ChmodHook sChmodHook = DEFAULT_CHMOD_HOOK;

    private WgKeystoreCrypto() {
    }

    static synchronized void setKeystoreDelegateForTest(KeystoreDelegate delegate) {
        sKeystoreDelegate = delegate != null ? delegate : DEFAULT_KEYSTORE_DELEGATE;
        sCachedKeystoreKey = null;
    }

    static synchronized void setChmodHookForTest(ChmodHook hook) {
        sChmodHook = hook != null ? hook : DEFAULT_CHMOD_HOOK;
    }

    static synchronized void resetForTest(File noBackupDir) {
        sNoBackupDir = noBackupDir;
        sSoftwareFallbackKey = null;
        sCachedKeystoreKey = null;
        sKeystoreDelegate = DEFAULT_KEYSTORE_DELEGATE;
        sChmodHook = DEFAULT_CHMOD_HOOK;
    }

    public static void init(Context context) {
        if (context == null) {
            return;
        }
        try {
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            File dir = Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP
                    ? appCtx.getNoBackupFilesDir()
                    : appCtx.getFilesDir();
            if (dir != null) {
                sNoBackupDir = dir;
            }
        } catch (Throwable ignored) {
        }
    }

    public static boolean isEncryptedValue(String val) {
        return val != null && (val.startsWith(PREFIX_V1) || val.startsWith(PREFIX_V2));
    }

    public static String encrypt(String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) {
            return "";
        }
        if (isEncryptedValue(plaintext)) {
            return plaintext;
        }
        KeystoreDelegate ksDelegate = sKeystoreDelegate;
        if (ksDelegate.isAvailable()) {
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    SecretKey secretKey = ksDelegate.getOrCreateKey();
                    if (secretKey != null) {
                        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
                        cipher.init(Cipher.ENCRYPT_MODE, secretKey);
                        byte[] iv = cipher.getIV();
                        byte[] cipherBytes = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
                        return PREFIX_V1
                                + b64Encode(iv)
                                + ":"
                                + b64Encode(cipherBytes);
                    }
                } catch (Throwable t) {
                    WgDiagnosticsLog.handleCriticalCatch("CRYPTO", "KEYSTORE_ENCRYPT_RETRY", t);
                    safeLogWarn("Keystore encrypt attempt " + (attempt + 1) + " failed: " + t.getMessage());
                    sCachedKeystoreKey = null;
                }
            }
        }
        // Hardware Keystore unavailable or API < 23: encrypt with 0600 file-backed AES-256-GCM (never plaintext!)
        try {
            SecretKey swKey = getOrCreateSoftwareKey();
            byte[] iv = new byte[12];
            RNG.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, swKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] cipherBytes = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return PREFIX_V2
                    + b64Encode(iv)
                    + ":"
                    + b64Encode(cipherBytes);
        } catch (Throwable t) {
            throw new IllegalStateException("Secret encryption unavailable", t);
        }
    }

    public static String decrypt(String stored) {
        if (stored == null || stored.isEmpty()) {
            return "";
        }
        if (stored.startsWith(PREFIX_V1)) {
            KeystoreDelegate ksDelegate = sKeystoreDelegate;
            if (!ksDelegate.isAvailable()) {
                return "";
            }
            try {
                return decryptWithKey(stored.substring(PREFIX_V1.length()), ksDelegate.loadKey());
            } catch (javax.crypto.AEADBadTagException badTag) {
                sCachedKeystoreKey = null;
                try {
                    return decryptWithKey(stored.substring(PREFIX_V1.length()), ksDelegate.loadKey());
                } catch (Throwable retryErr) {
                    WgDiagnosticsLog.handleCriticalCatch("CRYPTO", "KEYSTORE_V1_DECRYPT_FAIL", retryErr);
                    safeLogWarn("Keystore v1 decrypt failed: " + retryErr.getMessage());
                    return "";
                }
            } catch (Throwable t) {
                sCachedKeystoreKey = null;
                WgDiagnosticsLog.handleCriticalCatch("CRYPTO", "KEYSTORE_V1_DECRYPT_FAIL", t);
                safeLogWarn("Keystore v1 decrypt failed: " + t.getMessage());
                return "";
            }
        }
        if (stored.startsWith(PREFIX_V2)) {
            try {
                return decryptWithKey(stored.substring(PREFIX_V2.length()), getOrCreateSoftwareKey());
            } catch (Throwable t) {
                WgDiagnosticsLog.handleCriticalCatch("CRYPTO", "SW_V2_DECRYPT_FAIL", t);
                safeLogWarn("Software v2 decrypt failed: " + t.getMessage());
                return "";
            }
        }
        // Transparent legacy v1.1.0 plaintext read (re-encrypted on next save)
        return stored;
    }

    private static void safeLogWarn(String msg) {
        try {
            Log.w(TAG, msg);
        } catch (Throwable ignored) {
        }
    }

    private static String decryptWithKey(String body, SecretKey secretKey) throws Exception {
        if (secretKey == null) {
            return "";
        }
        int sep = body.indexOf(':');
        if (sep <= 0 || sep >= body.length() - 1) {
            return "";
        }
        byte[] iv = b64Decode(body.substring(0, sep));
        byte[] cipherBytes = b64Decode(body.substring(sep + 1));
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] plainBytes = cipher.doFinal(cipherBytes);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }

    private static String b64Encode(byte[] data) {
        try {
            String encoded = Base64.encodeToString(data, Base64.NO_WRAP);
            if (encoded != null) {
                return encoded;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> b64 = Class.forName("java.util.Base64");
            Object enc = b64.getMethod("getEncoder").invoke(null);
            return (String) enc.getClass().getMethod("encodeToString", byte[].class).invoke(enc, (Object) data);
        } catch (Throwable t) {
            throw new IllegalStateException("Base64 encode unavailable", t);
        }
    }

    private static byte[] b64Decode(String s) {
        try {
            byte[] decoded = Base64.decode(s, Base64.NO_WRAP);
            if (decoded != null) {
                return decoded;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> b64 = Class.forName("java.util.Base64");
            Object dec = b64.getMethod("getDecoder").invoke(null);
            return (byte[]) dec.getClass().getMethod("decode", String.class).invoke(dec, s);
        } catch (Throwable t) {
            throw new IllegalStateException("Base64 decode unavailable", t);
        }
    }

    private static synchronized SecretKey loadAndroidKeystoreKey() throws Exception {
        if (sCachedKeystoreKey != null) {
            return sCachedKeystoreKey;
        }
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
        if (entry instanceof KeyStore.SecretKeyEntry) {
            SecretKey key = ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            sCachedKeystoreKey = key;
            return key;
        }
        return null;
    }

    interface KeyCreator {
        SecretKey create() throws Exception;
    }

    static SecretKey resolveAliasOrCreate(boolean containsAlias, SecretKey existingKey, KeyCreator creator) throws Exception {
        if (containsAlias) {
            return existingKey;
        }
        return creator != null ? creator.create() : null;
    }

    private static synchronized SecretKey getOrCreateAndroidKeystoreKey() throws Exception {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return null;
        }
        if (sCachedKeystoreKey != null) {
            return sCachedKeystoreKey;
        }
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        boolean hasAlias = ks.containsAlias(KEY_ALIAS);
        SecretKey existingKey = null;
        if (hasAlias) {
            KeyStore.Entry existing = ks.getEntry(KEY_ALIAS, null);
            if (existing instanceof KeyStore.SecretKeyEntry) {
                existingKey = ((KeyStore.SecretKeyEntry) existing).getSecretKey();
            }
        }
        SecretKey resolved = resolveAliasOrCreate(hasAlias, existingKey, () -> {
            KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
            )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build();
            keyGen.init(spec);
            return keyGen.generateKey();
        });
        if (resolved != null) {
            sCachedKeystoreKey = resolved;
        }
        return resolved;
    }

    private static void applyOwnerOnlyJavaPerms(File file) {
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(false, false);
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(true, true);
        //noinspection ResultOfMethodCallIgnored
        file.setWritable(false, false);
        //noinspection ResultOfMethodCallIgnored
        file.setWritable(true, true);
    }

    static void writeFileAtomic0600(File target, byte[] data) throws Exception {
        if (target == null || data == null) {
            throw new IllegalArgumentException("target and data required");
        }
        File parent = target.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        byte[] nonce = new byte[8];
        RNG.nextBytes(nonce);
        StringBuilder hex = new StringBuilder(16);
        for (byte b : nonce) {
            hex.append(String.format("%02x", b & 0xff));
        }
        File tmp = new File(parent, target.getName() + ".tmp." + hex);
        boolean moved = false;
        try {
            boolean usedOsOpen = false;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                FileDescriptor fd = null;
                boolean wrapped = false;
                try {
                    fd = Os.open(
                            tmp.getAbsolutePath(),
                            OsConstants.O_CREAT | OsConstants.O_EXCL | OsConstants.O_WRONLY,
                            0600
                    );
                    usedOsOpen = true;
                    FileOutputStream fos = new FileOutputStream(fd);
                    wrapped = true;
                    try (FileOutputStream managedFos = fos) {
                        managedFos.write(data);
                        managedFos.getFD().sync();
                    }
                    sChmodHook.chmod0600(tmp);
                    Os.rename(tmp.getAbsolutePath(), target.getAbsolutePath());
                    moved = true;
                } catch (UnsatisfiedLinkError | NoClassDefFoundError | RuntimeException ignored) {
                    if (fd != null && !wrapped) {
                        try {
                            Os.close(fd);
                        } catch (Throwable ignored2) {
                        }
                    }
                    if (usedOsOpen) {
                        throw ignored;
                    }
                }
            }
            if (!moved) {
                if (!tmp.createNewFile()) {
                    throw new IllegalStateException("Temp file collision: " + tmp.getName());
                }
                sChmodHook.chmod0600(tmp);
                try (FileOutputStream fos = new FileOutputStream(tmp, false)) {
                    fos.write(data);
                    fos.getFD().sync();
                }
                try {
                    Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                    moved = true;
                } catch (Throwable atomicErr) {
                    try {
                        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
                        moved = true;
                    } catch (Throwable moveErr) {
                        if (tmp.renameTo(target)) {
                            moved = true;
                        } else {
                            throw moveErr;
                        }
                    }
                }
            }
        } finally {
            if (!moved && tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    private static synchronized SecretKey getOrCreateSoftwareKey() throws Exception {
        if (sSoftwareFallbackKey != null) {
            return sSoftwareFallbackKey;
        }
        File dir = sNoBackupDir;
        if (dir != null) {
            if (!dir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
            }
            File keyFile = new File(dir, SW_KEY_FILENAME);
            if (keyFile.exists() && keyFile.length() == 32) {
                byte[] raw = new byte[32];
                try (FileInputStream fis = new FileInputStream(keyFile)) {
                    int off = 0;
                    while (off < 32) {
                        int r = fis.read(raw, off, 32 - off);
                        if (r <= 0) {
                            break;
                        }
                        off += r;
                    }
                    if (off == 32) {
                        sSoftwareFallbackKey = new SecretKeySpec(raw, "AES");
                        return sSoftwareFallbackKey;
                    }
                } finally {
                    Arrays.fill(raw, (byte) 0);
                }
            }
            byte[] raw = new byte[32];
            RNG.nextBytes(raw);
            try {
                writeFileAtomic0600(keyFile, raw);
                sSoftwareFallbackKey = new SecretKeySpec(raw, "AES");
                return sSoftwareFallbackKey;
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        }
        // Unit-test or pre-init fallback: ephemeral 256-bit in-memory AES key (still never plaintext)
        byte[] raw = new byte[32];
        RNG.nextBytes(raw);
        try {
            sSoftwareFallbackKey = new SecretKeySpec(raw, "AES");
            return sSoftwareFallbackKey;
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }
}
