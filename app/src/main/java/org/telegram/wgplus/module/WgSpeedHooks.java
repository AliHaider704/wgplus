package org.telegram.wgplus.module;

import android.content.Context;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XCallback;

/**
 * Isolated Xposed hook registration for {@link WgSpeedBooster}, keeping pure state and UI logic
 * free of compileOnly Xposed bytecode references for standalone/JVM unit tests.
 */
final class WgSpeedHooks {

    private static final Map<Object, WgSpeedBooster.StampedBaseline> sOwnBoostedOps =
            Collections.synchronizedMap(new WeakHashMap<>());
    private static final Map<Object, Boolean> sOwnBoostedUploads =
            Collections.synchronizedMap(new WeakHashMap<>());
    private static final SecureRandom sSecureRandom = new SecureRandom();
    private static final AtomicBoolean sLoggedLoadBoost = new AtomicBoolean(false);
    private static final AtomicBoolean sLoggedUploadBoost = new AtomicBoolean(false);

    private WgSpeedHooks() {
    }

    static String getStatsSummary() {
        return WgSpeedBooster.getHookStatsSummary();
    }

    static String getDetailedDiagSummary() {
        return WgSpeedBooster.getDetailedHookDiagSummary();
    }

    static void resetSkippedConflictCounter() {
        WgSpeedBooster.resetSkippedConflictCounter();
    }

    static void installHooks(ClassLoader classLoader, Context hostCtx) {
        if (classLoader == null || WgSpeedBooster.sHooksInstalled) {
            return;
        }
        WgSpeedBooster.sHooksInstalled = true;
        WgSpeedConflictScanner.notifyHookClassLoader(classLoader);
        if (hostCtx != null) {
            WgSpeedBooster.setAppContext(hostCtx);
            WgSpeedBooster.refreshHostPrefConflict(WgSpeedBooster.getAppContext());
        }

        try {
            final Class<?> floCls = XposedHelpers.findClassIfExists("org.telegram.messenger.FileLoadOperation", classLoader);
            if (floCls != null) {
                WgSpeedBooster.sFloFound = true;
                hookFileLoadOperation(floCls, classLoader);
            }
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SPEED", "HOOK_FLO_ERR", t);
        }

        try {
            final Class<?> fuoCls = XposedHelpers.findClassIfExists("org.telegram.messenger.FileUploadOperation", classLoader);
            if (fuoCls != null) {
                WgSpeedBooster.sFuoFound = true;
                hookFileUploadOperation(fuoCls, classLoader);
            }
        } catch (Throwable t) {
            WgDiagnosticsLog.handleCriticalCatch("SPEED", "HOOK_FUO_ERR", t);
        }
    }

    private static void hookFileLoadOperation(Class<?> floCls, ClassLoader cl) {
        final boolean hasBigFields = hasField(floCls, "downloadChunkSizeBig");
        final boolean hasConnsField = hasField(floCls, "downloadConnectionsCount");

        // 1. Reset our own previously stamped values before stock updateParams + any external module runs.
        // Pair push/pop/inspect in the SAME PRIORITY_HIGHEST hook so an early setResult() cannot leak a frame.
        XposedBridge.hookAllMethods(floCls, "updateParams", new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                WgSpeedBooster.pushUpdateParamsFrame();
                Object op = param.thisObject;
                if (op != null) {
                    WgSpeedBooster.StampedBaseline b = sOwnBoostedOps.get(op);
                    if (b != null) {
                        b.restoreAll(op, WgSpeedHooks::setIntFieldSafe);
                    }
                }
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                WgSpeedBooster.sUpdateParamsHookCount.incrementAndGet();
                boolean entered = WgSpeedBooster.popUpdateParamsFrame();
                inspectAndBoostLoadOp(param.thisObject, cl, entered, false, true, hasBigFields, hasConnsField);
            }
        });

        XposedBridge.hookAllMethods(floCls, "updateParams", new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                WgSpeedBooster.markUpdateParamsEntered();
            }
        });

        if (hasConnsField) {
            XposedBridge.hookAllMethods(floCls, "updateDownloadByteBudget", new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    Object op = param.thisObject;
                    if (op != null) {
                        WgSpeedBooster.StampedBaseline b = sOwnBoostedOps.get(op);
                        if (b != null) {
                            b.restoreConnections(op, WgSpeedHooks::setIntFieldSafe);
                        }
                    }
                }

                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    inspectAndBoostLoadOp(param.thisObject, cl, true, true, true, hasBigFields, hasConnsField);
                }
            });
        }

        // Apply chunk size & parallel request limits ONLY before start() finalizes totalPartsCount.
        XposedBridge.hookAllMethods(floCls, "start", new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                WgSpeedBooster.sStartHookCount.incrementAndGet();
                inspectAndBoostLoadOp(param.thisObject, cl, true, true, true, hasBigFields, hasConnsField);
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                inspectAndBoostLoadOp(param.thisObject, cl, true, true, false, hasBigFields, hasConnsField);
                if (WgSpeedBooster.isExternalConflictActive(WgSpeedBooster.getAppContext())) {
                    WgSpeedBooster.scheduleReminderIfDue();
                }
            }
        });
    }

    private static void inspectAndBoostLoadOp(
            Object op,
            ClassLoader cl,
            boolean stockEntered,
            boolean fromBudgetOrStart,
            boolean beforeStart,
            boolean hasBigFields,
            boolean hasConnsField
    ) {
        if (op == null || !WgSpeedBooster.enterInspectGuard()) {
            return;
        }
        try {
            Context ctx = WgSpeedBooster.getAppContext();
            WgSpeedBooster.refreshHostPrefConflictIfStale(ctx);
            boolean isPrem = isOperationAccountPremium(op, cl);
            boolean localPrem = WgSpeedConflictScanner.isLocalPremiumEnabled(ctx);
            WgSpeedBooster.StampedBaseline existingBaseline = sOwnBoostedOps.get(op);

            if (!fromBudgetOrStart || existingBaseline == null) {
                int chunkSmall = getIntFieldSafe(op, "downloadChunkSize", WgSpeedBooster.STOCK_CHUNK_SMALL);
                int chunkBig = hasBigFields
                        ? getIntFieldSafe(op, "downloadChunkSizeBig", WgSpeedBooster.STOCK_CHUNK_BIG)
                        : Math.min(chunkSmall, 512 * 1024);
                int maxReqs = getIntFieldSafe(op, "maxDownloadRequests", 4);
                int maxReqsBig = hasBigFields
                        ? getIntFieldSafe(op, "maxDownloadRequestsBig", 4)
                        : maxReqs;
                int conns = getIntFieldSafe(op, "downloadConnectionsCount", isPrem ? 8 : 2);
                boolean useBudget = getBooleanFieldSafe(op, "useDownloadByteBudget", false);

                WgSpeedBooster.ConflictCheckResult fieldCheck = WgSpeedBooster.evaluateExternalFieldConflict(
                        chunkSmall, chunkBig, maxReqs, maxReqsBig, conns, useBudget, isPrem, localPrem, stockEntered
                );
                WgSpeedBooster.recordExternalFieldConflict(fieldCheck);
            }

            if (WgSpeedBooster.hasAnyExternalConflictFlag()) {
                WgSpeedBooster.sSkippedByConflict.incrementAndGet();
                sOwnBoostedOps.remove(op);
                return;
            }
            if (!WgSpeedBooster.isEnabled(ctx)) {
                return;
            }

            // Capture pre-boost baseline immediately before stamping.
            WgSpeedBooster.StampedBaseline baseline = existingBaseline;
            if (baseline == null) {
                baseline = new WgSpeedBooster.StampedBaseline(
                        getIntFieldSafe(op, "downloadChunkSize", WgSpeedBooster.STOCK_CHUNK_SMALL),
                        hasBigFields ? getIntFieldSafe(op, "downloadChunkSizeBig", WgSpeedBooster.STOCK_CHUNK_BIG) : WgSpeedBooster.STOCK_CHUNK_BIG,
                        hasBigFields ? getIntFieldSafe(op, "downloadChunkSizeAnimation", WgSpeedBooster.STOCK_CHUNK_BIG) : WgSpeedBooster.STOCK_CHUNK_BIG,
                        getIntFieldSafe(op, "maxDownloadRequests", 4),
                        hasBigFields ? getIntFieldSafe(op, "maxDownloadRequestsBig", 4) : 4,
                        hasBigFields ? getIntFieldSafe(op, "maxDownloadRequestsAnimation", 4) : 4,
                        getIntFieldSafe(op, "bigFileSizeFrom", 10 * 1024 * 1024),
                        hasConnsField ? getIntFieldSafe(op, "downloadConnectionsCount", isPrem ? 8 : 2) : (isPrem ? 8 : 2),
                        hasBigFields,
                        hasConnsField
                );
                sOwnBoostedOps.put(op, baseline);
                WgSpeedBooster.sBoostedDownloads.incrementAndGet();
            }
            boolean flood = getBooleanFieldSafe(op, "caughtPremiumFloodWait", false);
            WgSpeedBooster.SpeedTierProfile tier = WgSpeedBooster.resolveTierProfile(
                    isPrem,
                    flood,
                    WgSpeedBooster.isSingleChannelCloudflareFast()
            );
            WgSpeedBooster.sLastSpeedProfile = (isPrem ? "prem:" : "free:")
                    + (tier.downloadChunkBig / 1024) + "K*" + tier.maxDownloadRequestsBig
                    + "x" + tier.downloadConnectionsCount;
            if (sLoggedLoadBoost.compareAndSet(false, true)) {
                WgDiagnosticsLog.record("SPEED", "BOOST_LOAD",
                        "prem=" + isPrem + " bigFields=" + hasBigFields + " conns=" + tier.downloadConnectionsCount);
            }

            boolean transferAlreadyStarted = !beforeStart
                    && (getIntFieldSafe(op, "totalPartsCount", 0) > 0 || getLongFieldSafe(op, "totalBytesCount", 0L) > 0L);

            int stampedSmall = baseline.stampedChunkSmall;
            int stampedBig = baseline.stampedChunkBig;
            int stampedReqs = baseline.stampedMaxReqs;
            int stampedReqsBig = baseline.stampedMaxReqsBig;
            int stampedConns = baseline.stampedConns;

            if (!transferAlreadyStarted) {
                if (hasBigFields) {
                    setIntFieldSafe(op, "downloadChunkSize", tier.downloadChunkSmall);
                    setIntFieldSafe(op, "downloadChunkSizeBig", tier.downloadChunkBig);
                    setIntFieldSafe(op, "bigFileSizeFrom", tier.bigFileSizeFrom);
                    setIntFieldSafe(op, "downloadChunkSizeAnimation", tier.downloadChunkAnimation);
                    setIntFieldSafe(op, "maxDownloadRequests", tier.maxDownloadRequests);
                    setIntFieldSafe(op, "maxDownloadRequestsBig", tier.maxDownloadRequestsBig);
                    setIntFieldSafe(op, "maxDownloadRequestsAnimation", tier.maxDownloadRequestsAnimation);
                    stampedSmall = tier.downloadChunkSmall;
                    stampedBig = tier.downloadChunkBig;
                    stampedReqs = tier.maxDownloadRequests;
                    stampedReqsBig = tier.maxDownloadRequestsBig;
                } else {
                    // Clients like Plus Messenger 12.x use single downloadChunkSize + maxDownloadRequests fields.
                    setIntFieldSafe(op, "downloadChunkSize", tier.downloadChunkBig);
                    setIntFieldSafe(op, "bigFileSizeFrom", tier.bigFileSizeFrom);
                    setIntFieldSafe(op, "maxDownloadRequests", tier.maxDownloadRequestsBig);
                    stampedSmall = tier.downloadChunkBig;
                    stampedBig = tier.downloadChunkBig;
                    stampedReqs = tier.maxDownloadRequestsBig;
                    stampedReqsBig = tier.maxDownloadRequestsBig;
                }
                int maxCdn = (int) ((2000L * 1024L * 1024L) / Math.max(1, tier.downloadChunkBig));
                setIntFieldSafe(op, "maxCdnParts", maxCdn);
            }

            if (getBooleanFieldSafe(op, "useDownloadByteBudget", false)) {
                setIntFieldSafe(op, "downloadConnectionsCount", tier.downloadConnectionsCount);
                stampedConns = tier.downloadConnectionsCount;
                int curChunk = getIntFieldSafe(op, "currentDownloadChunkSize", tier.downloadChunkBig);
                if (curChunk > 0) {
                    if (!transferAlreadyStarted && curChunk < tier.downloadChunkSmall && !getBooleanFieldSafe(op, "forceSmallChunk", false)) {
                        curChunk = tier.downloadChunkSmall;
                        setIntFieldSafe(op, "currentDownloadChunkSize", curChunk);
                    }
                    int reqCap = Math.max(4, tier.downloadByteBudgetBytes / curChunk);
                    setIntFieldSafe(op, "currentMaxDownloadRequests", reqCap);
                }
            } else if (!beforeStart) {
                int curMaxReqs = getIntFieldSafe(op, "currentMaxDownloadRequests", 0);
                long totalBytes = getLongFieldSafe(op, "totalBytesCount", 0L);
                int desiredReqs = (!hasBigFields || totalBytes >= tier.bigFileSizeFrom)
                        ? tier.maxDownloadRequestsBig
                        : tier.maxDownloadRequests;
                if (curMaxReqs > 0 && curMaxReqs < desiredReqs) {
                    setIntFieldSafe(op, "currentMaxDownloadRequests", desiredReqs);
                }
                if (hasBigFields) {
                    setIntFieldSafe(op, "downloadConnectionsCount", tier.downloadConnectionsCount);
                    stampedConns = tier.downloadConnectionsCount;
                }
            }

            baseline.recordStamped(stampedSmall, stampedBig, stampedReqs, stampedReqsBig, stampedConns);

            if (tier.disablePacer && hasField(op.getClass(), "paceDocumentRequests")) {
                setBooleanFieldSafe(op, "paceDocumentRequests", false);
            }
        } finally {
            WgSpeedBooster.exitInspectGuard();
        }
    }

    private static void hookFileUploadOperation(Class<?> fuoCls, ClassLoader cl) {
        final boolean hasUploadConns = hasField(fuoCls, "uploadConnectionsCount");
        final boolean hasMaxReqs = hasField(fuoCls, "maxRequestsCount");

        XC_MethodHook boostUpload = new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
            private void applyUploadBoost(Object op, boolean beforeStart) {
                WgSpeedBooster.sUploadHookCount.incrementAndGet();
                Context ctx = WgSpeedBooster.getAppContext();
                WgSpeedBooster.refreshHostPrefConflictIfStale(ctx);
                if (op == null || !WgSpeedBooster.isEnabled(ctx) || WgSpeedBooster.hasAnyExternalConflictFlag()) {
                    return;
                }
                boolean isPrem = isOperationAccountPremium(op, cl);
                WgSpeedBooster.SpeedTierProfile tier = WgSpeedBooster.resolveTierProfile(
                        isPrem,
                        false,
                        WgSpeedBooster.isSingleChannelCloudflareFast()
                );
                if (sOwnBoostedUploads.put(op, Boolean.TRUE) == null) {
                    WgSpeedBooster.sBoostedUploads.incrementAndGet();
                }
                if (sLoggedUploadBoost.compareAndSet(false, true)) {
                    WgDiagnosticsLog.record("SPEED", "BOOST_UPLOAD",
                            "prem=" + isPrem + " uploadConns=" + hasUploadConns + " reqs=" + tier.uploadMaxRequests);
                }

                setBooleanFieldSafe(op, "slowNetwork", false);

                if (hasUploadConns) {
                    Object reqArr = getObjectFieldSafe(op, "uploadRequestsPerConnection");
                    int maxConnArr = reqArr != null && reqArr.getClass().isArray() ? Array.getLength(reqArr) : 8;
                    setIntFieldSafe(op, "uploadConnectionsCount", Math.min(tier.uploadConnectionsCount, Math.max(1, maxConnArr)));
                }

                long totalSize = getLongFieldSafe(op, "totalFileSize", 0L);
                int curPart = getIntFieldSafe(op, "currentPartNum", 0);
                long readBytes = getLongFieldSafe(op, "readBytesCount", 0L);
                if ((beforeStart || (curPart == 0 && readBytes == 0L)) && totalSize >= 512L * 1024L) {
                    setIntFieldSafe(op, "uploadChunkSize", tier.uploadChunkSize);
                    int existingParts = getIntFieldSafe(op, "totalPartsCount", 0);
                    if (existingParts > 0) {
                        int recomputed = (int) ((totalSize + tier.uploadChunkSize - 1L) / tier.uploadChunkSize);
                        setIntFieldSafe(op, "totalPartsCount", Math.max(1, recomputed));
                    }
                }

                boolean isEncrypted = getBooleanFieldSafe(op, "isEncrypted", false);
                if (!isEncrypted && hasMaxReqs) {
                    setIntFieldSafe(op, "maxRequestsCount", tier.uploadMaxRequests);
                } else {
                    Object ivListObj = getObjectFieldSafe(op, "freeRequestIvs");
                    if (ivListObj instanceof ArrayList) {
                        @SuppressWarnings("unchecked")
                        ArrayList<byte[]> ivs = (ArrayList<byte[]>) ivListObj;
                        int curMax = hasMaxReqs ? getIntFieldSafe(op, "maxRequestsCount", ivs.size()) : ivs.size();
                        if (curMax < tier.uploadMaxRequests) {
                            while (ivs.size() < tier.uploadMaxRequests) {
                                byte[] iv = new byte[32];
                                sSecureRandom.nextBytes(iv);
                                ivs.add(iv);
                            }
                            if (hasMaxReqs) {
                                setIntFieldSafe(op, "maxRequestsCount", tier.uploadMaxRequests);
                            }
                        }
                    }
                }
            }

            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                applyUploadBoost(param.thisObject, "start".equals(param.method.getName()));
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                applyUploadBoost(param.thisObject, false);
            }
        };
        XposedBridge.hookAllMethods(fuoCls, "start", boostUpload);
        XposedBridge.hookAllMethods(fuoCls, "calcUploadChunkSize", boostUpload);
        XposedBridge.hookAllMethods(fuoCls, "startUploadRequest", boostUpload);
    }

    private static boolean hasField(Class<?> cls, String name) {
        return cls != null && name != null && XposedHelpers.findFieldIfExists(cls, name) != null;
    }

    private static boolean isOperationAccountPremium(Object op, ClassLoader cl) {
        try {
            int acc = getIntFieldSafe(op, "currentAccount", 0);
            Class<?> ucCls = XposedHelpers.findClassIfExists("org.telegram.messenger.UserConfig", cl);
            if (ucCls == null) {
                return false;
            }
            Object uc = XposedHelpers.callStaticMethod(ucCls, "getInstance", acc);
            if (uc == null) {
                return false;
            }
            Object res = XposedHelpers.callMethod(uc, "isPremium");
            return res instanceof Boolean && (Boolean) res;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static int getIntFieldSafe(Object obj, String field, int fallback) {
        try {
            return XposedHelpers.getIntField(obj, field);
        } catch (Throwable ignored) {
            return fallback;
        }
    }

    private static long getLongFieldSafe(Object obj, String field, long fallback) {
        try {
            return XposedHelpers.getLongField(obj, field);
        } catch (Throwable ignored) {
            return fallback;
        }
    }

    private static boolean getBooleanFieldSafe(Object obj, String field, boolean fallback) {
        try {
            return XposedHelpers.getBooleanField(obj, field);
        } catch (Throwable ignored) {
            return fallback;
        }
    }

    private static Object getObjectFieldSafe(Object obj, String field) {
        try {
            return XposedHelpers.getObjectField(obj, field);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void setIntFieldSafe(Object obj, String field, int value) {
        try {
            Field f = XposedHelpers.findFieldIfExists(obj.getClass(), field);
            if (f != null) {
                f.setInt(obj, value);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void setBooleanFieldSafe(Object obj, String field, boolean value) {
        try {
            Field f = XposedHelpers.findFieldIfExists(obj.getClass(), field);
            if (f != null) {
                f.setBoolean(obj, value);
            }
        } catch (Throwable ignored) {
        }
    }
}
