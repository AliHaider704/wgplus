package org.telegram.wgplus.module;

import android.app.Activity;
import android.app.Application;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.ComponentCallbacks2;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import de.robv.android.xposed.callbacks.XCallback;

public class XposedInit implements IXposedHookLoadPackage, IXposedHookZygoteInit {
    private static final Set<String> SUPPORTED_TGNET_PACKAGES = new HashSet<>(Arrays.asList(
            "org.telegram.plus",
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.telegram.messenger.beta",
            "org.telegram.gold",
            "ir.ilmili.telegraph",
            "ir.p2021.telegraph",
            "com.radolyn.ayugram",
            "xyz.nextalone.nagram"
    ));
    private static final String FAB_TAG = "wg_plus_floating_trigger";
    // ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING (API 34+); kept as literal for compileSdk compatibility.
    private static final int FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING = 0x00000200;

    private static final ExecutorService STARTUP_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(() -> {
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND);
            } catch (Throwable ignored) {
            }
            r.run();
        }, "wgplus-host-startup");
        t.setDaemon(true);
        return t;
    });

    private static volatile String MODULE_PATH = null;
    private static volatile Context sHostAppContext = null;
    private static volatile boolean sLifecycleRegistered = false;
    private static final AtomicBoolean sMemoryCallbacksRegistered = new AtomicBoolean(false);

    public static String getModulePath() {
        return MODULE_PATH;
    }

    public static void registerHostMemoryCallbacks(Context ctx) {
        if (ctx == null || !sMemoryCallbacksRegistered.compareAndSet(false, true)) {
            return;
        }
        Context appCandidate = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        if (!(appCandidate instanceof Application)) {
            sMemoryCallbacksRegistered.set(false);
            return;
        }
        ((Application) appCandidate).registerComponentCallbacks(new ComponentCallbacks2() {
            @Override
            public void onTrimMemory(int level) {
                if (level >= TRIM_MEMORY_RUNNING_LOW || level >= TRIM_MEMORY_UI_HIDDEN) {
                    ModuleHygieneManager.trimInMemoryCaches();
                }
            }

            @Override
            public void onConfigurationChanged(Configuration newConfig) {
            }

            @Override
            public void onLowMemory() {
                ModuleHygieneManager.trimInMemoryCaches();
            }
        });
    }

    @Override
    public void initZygote(StartupParam startupParam) {
        if (startupParam != null) {
            MODULE_PATH = startupParam.modulePath;
        }
    }

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.packageName == null) {
            return;
        }
        if ("org.telegram.wgplus.module".equals(lpparam.packageName)) {
            return;
        }
        if (lpparam.processName != null && lpparam.processName.contains(":widgets")) {
            return;
        }
        if (TelegramXBridge.PACKAGE_NAME.equals(lpparam.packageName)) {
            TelegramXBridge.installHooks(lpparam, MODULE_PATH);
            return;
        }
        boolean knownClient = SUPPORTED_TGNET_PACKAGES.contains(lpparam.packageName);
        boolean dynamicTgnetClient = !knownClient
                && (XposedHelpers.findClassIfExists("org.telegram.messenger.ApplicationLoader", lpparam.classLoader) != null
                || XposedHelpers.findClassIfExists("org.telegram.messenger.ApplicationLoaderImpl", lpparam.classLoader) != null
                || XposedHelpers.findClassIfExists("org.telegram.tgnet.ConnectionsManager", lpparam.classLoader) != null);
        if (!knownClient && !dynamicTgnetClient) {
            return;
        }

        hookApplicationLoader(lpparam);
        hookProxyListActivity(lpparam);
        hookVoipCalls(lpparam);
        hookConnectionsManagerKeepAlive(lpparam);
        hookNotificationsService(lpparam);
        hookActivityFilePickerResult(lpparam);
    }

    private void hookApplicationLoader(final XC_LoadPackage.LoadPackageParam lpparam) {
        final AtomicBoolean appCreateDispatched = new AtomicBoolean(false);
        final XC_MethodHook onCreateHook = new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    if (!appCreateDispatched.compareAndSet(false, true)) {
                        return;
                    }
                    Context appContext = resolveHostApplicationContext(param.thisObject, lpparam.classLoader);
                    if (appContext == null) {
                        appCreateDispatched.set(false);
                        return;
                    }
                    sHostAppContext = appContext;
                    final Context hostAppCtx = appContext;
                    WireGuardManager.setDiagnosticHostClassLoader(lpparam.classLoader);
                    WgDiagnosticsLog.installCrashRecorder(hostAppCtx, MODULE_PATH);

                                // Fast lifecycle registration on main thread; zero heavy I/O or ZIP scanning here
                                registerSmartKeepaliveLifecycle(hostAppCtx, lpparam.classLoader);
                                registerHostMemoryCallbacks(hostAppCtx);
                                WgSpeedBooster.setAppContext(hostAppCtx);
                                WgSpeedHooks.installHooks(lpparam.classLoader, null);
                                // Fail-closed synchronous Kill Switch pre-arm before ConnectionsManager dials out
                                WireGuardManager.preArmKillSwitchSync(hostAppCtx, lpparam.classLoader);

                                STARTUP_EXEC.execute(() -> {
                                    try {
                                        WireGuardManager.syncPullSharedStateFromProvider(hostAppCtx, true);
                                        WgSyncAndCreds.registerProcessSyncObserverIfNeeded(hostAppCtx, lpparam.classLoader);
                                        // Decouple non-critical heartbeat telemetry after initial sync pull settles state
                                        WireGuardManager.SYNC_EXEC.execute(() -> {
                                            try {
                                                WireGuardManager.reportHookActiveToProvider(hostAppCtx, lpparam.packageName);
                                                WgUsageCounter.requestPingViaProviderAsync(hostAppCtx);
                                            } catch (Throwable ignored) {
                                            }
                                        });
                                        WgSpeedBooster.refreshHostPrefConflict(hostAppCtx);
                                        NativeBridgeLoader.ensureLoaded(hostAppCtx, MODULE_PATH);
                                        ModuleHygieneManager.runStartupVersionHygieneIfNeeded(hostAppCtx, MODULE_PATH, lpparam.classLoader);

                                        WgUpdateEnforcer.loadPersistedMinFloor(hostAppCtx, UpdateGate.resolveModuleVersion(hostAppCtx));
                                        final boolean autoConnect = WireGuardManager.isAutoConnectEnabled(hostAppCtx)
                                                && !WireGuardManager.isExplicitlyDisconnectedLocally(hostAppCtx)
                                                && !WgUpdateEnforcer.isHardTunnelBlocked();
                                        if (autoConnect && NativeBridgeLoader.isLoaded()) {
                                            try {
                                                wgbridge.Wgbridge.setTunnelStartupPending(true);
                                            } catch (Throwable ignored) {
                                            }
                                        }

                                        if (WireGuardManager.isKillSwitchEnabled(hostAppCtx)) {
                                            int ksPort = WireGuardManager.enforceKillSwitchIfDisconnected(
                                                    hostAppCtx,
                                                    MODULE_PATH,
                                                    lpparam.classLoader
                                            );
                                            if (ksPort > 0) {
                                                XposedBridge.log("WGPlus: Engaged strict kill switch guard on 127.0.0.1:" + ksPort);
                                            }
                                        }

                                        if (WireGuardManager.shouldForceTelegramAlwaysAwake(hostAppCtx, MODULE_PATH)) {
                                            WireGuardManager.syncForegroundKeepaliveService(hostAppCtx, true);
                                        }

                                        if (autoConnect && !WgTunnelStateMachine.isBusy()) {
                                            try {
                                                int port = WireGuardManager.startAndBind(
                                                        hostAppCtx,
                                                        MODULE_PATH,
                                                        lpparam.classLoader
                                                );
                                                XposedBridge.log("WGPlus: Auto-started WireGuard tunnel on 127.0.0.1:" + port);
                                            } catch (Throwable err) {
                                                XposedBridge.log("WGPlus: Auto-start failed: " + err.getMessage());
                                            }
                                        }

                                        ModuleHygieneManager.runAutoHygieneIfDueAsync(hostAppCtx);
                                    } catch (Throwable t) {
                                    XposedBridge.log("WGPlus startup worker warning: " + t.getMessage());
                                }
                            });
                        } catch (Throwable t) {
                            XposedBridge.log(t);
                        }
                    }
        };

        boolean hooked = false;
        try {
            Class<?> appLoaderCls = XposedHelpers.findClassIfExists("org.telegram.messenger.ApplicationLoader", lpparam.classLoader);
            if (appLoaderCls != null) {
                XposedHelpers.findAndHookMethod(appLoaderCls, "onCreate", onCreateHook);
                hooked = true;
            }
        } catch (Throwable ignored) {
        }
        if (!hooked) {
            try {
                // R8-shrunk builds (e.g. official Telegram 13.3.1+) obfuscate ApplicationLoader while keeping ApplicationLoaderImpl
                Class<?> implCls = XposedHelpers.findClassIfExists("org.telegram.messenger.ApplicationLoaderImpl", lpparam.classLoader);
                Class<?> cur = implCls;
                while (cur != null && cur != Application.class && cur != Object.class) {
                    try {
                        Method m = cur.getDeclaredMethod("onCreate");
                        XposedBridge.hookMethod(m, onCreateHook);
                        hooked = true;
                        break;
                    } catch (NoSuchMethodException ignored) {
                        cur = cur.getSuperclass();
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (!hooked) {
            try {
                XposedHelpers.findAndHookMethod(Application.class, "onCreate", onCreateHook);
                hooked = true;
            } catch (Throwable t) {
                XposedBridge.log("WGPlus: Failed hooking Application.onCreate fallback: " + t.getMessage());
            }
        }
    }

    static void registerSmartKeepaliveLifecycle(final Context hostAppCtx, final ClassLoader telegramClassLoader) {
        registerSmartKeepaliveLifecycle(hostAppCtx, MODULE_PATH, telegramClassLoader);
    }

    static void registerSmartKeepaliveLifecycle(final Context hostAppCtx, final String modulePath, final ClassLoader telegramClassLoader) {
        if (sLifecycleRegistered || hostAppCtx == null) {
            return;
        }
        Context appCandidate = hostAppCtx.getApplicationContext() != null
                ? hostAppCtx.getApplicationContext()
                : hostAppCtx;
        if (!(appCandidate instanceof Application)) {
            return;
        }
        sLifecycleRegistered = true;
        final Application app = (Application) appCandidate;
        final String effModulePath = (modulePath != null && !modulePath.isEmpty()) ? modulePath : MODULE_PATH;
        WgHealthAndContinuity.registerScreenPreWarmReceiverIfNeeded(hostAppCtx, effModulePath, telegramClassLoader);
        final AtomicInteger startedCount = new AtomicInteger(0);
        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
            }

            @Override
            public void onActivityStarted(Activity activity) {
                if (startedCount.incrementAndGet() == 1) {
                    WireGuardManager.onAppForegroundStateChanged(hostAppCtx, effModulePath, telegramClassLoader, true);
                    STARTUP_EXEC.execute(() -> WireGuardManager.syncPullSharedStateFromProvider(hostAppCtx, false));
                }
            }

            @Override
            public void onActivityResumed(Activity activity) {
                WgSpeedBooster.onActivityResumed(activity);
                UpdateGate.checkInModuleOnResume(activity, effModulePath, telegramClassLoader);
            }

            @Override
            public void onActivityPaused(Activity activity) {
                WgSpeedBooster.onActivityPaused();
            }

            @Override
            public void onActivityStopped(Activity activity) {
                int remaining = startedCount.decrementAndGet();
                if (remaining <= 0) {
                    startedCount.set(0);
                    WireGuardManager.onAppForegroundStateChanged(hostAppCtx, effModulePath, telegramClassLoader, false);
                    STARTUP_EXEC.execute(() -> {
                        ModuleHygieneManager.trimInMemoryCaches();
                        WireGuardManager.pollAndRunRemoteHygieneIfRequested(hostAppCtx);
                    });
                }
            }

            @Override
            public void onActivitySaveInstanceState(Activity activity, Bundle outState) {
            }

            @Override
            public void onActivityDestroyed(Activity activity) {
            }
        });
    }

    /**
     * Prevents Telegram's native MTProto engine (ConnectionsManager) from pausing or tearing down
     * background sockets when the screen turns off or the app goes to the background while the tunnel is active.
     */
    private void hookConnectionsManagerKeepAlive(final XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            final Class<?> cmClass = XposedHelpers.findClassIfExists(
                    "org.telegram.tgnet.ConnectionsManager",
                    lpparam.classLoader
            );
            if (cmClass == null) {
                return;
            }
            final Field lastPauseTimeField = XposedHelpers.findFieldIfExists(cmClass, "lastPauseTime");
            if (lastPauseTimeField != null) {
                lastPauseTimeField.setAccessible(true);
            }
            // Allow Java setAppPaused(true, ...) to idle UI/timers cleanly while keeping C++ libtgnet sockets awake 24/7.
            XposedHelpers.findAndHookMethod(
                    cmClass,
                    "native_pauseNetwork",
                    int.class,
                    new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                if (WireGuardManager.shouldForceTelegramAlwaysAwake(ctx, MODULE_PATH)) {
                                    if (lastPauseTimeField != null
                                            && param.args != null
                                            && param.args.length > 0
                                            && param.args[0] instanceof Integer) {
                                        try {
                                            Object inst = XposedHelpers.callStaticMethod(
                                                    cmClass,
                                                    "getInstance",
                                                    new Class<?>[]{int.class},
                                                    (Integer) param.args[0]
                                            );
                                            if (inst != null) {
                                                lastPauseTimeField.setLong(inst, 0L);
                                            }
                                        } catch (Throwable ignored) {
                                        }
                                    }
                                    param.setResult(null);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
            );
            XposedHelpers.findAndHookMethod(
                    cmClass,
                    "native_setNetworkAvailable",
                    int.class,
                    boolean.class,
                    int.class,
                    boolean.class,
                    new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                if (param.args == null || param.args.length < 4) {
                                    return;
                                }
                                Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                if (WireGuardManager.shouldForceTelegramAlwaysAwake(ctx, MODULE_PATH)) {
                                    // Keep network marked available without WaitNet(4) flicker while OS connectivity is up.
                                    param.args[1] = true;
                                    param.args[3] = false;
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
            );
            // Enforce Kill Switch & synchronize live SOCKS5 credentials across BOTH legacy (6-arg)
            // and modern Telegram 12.10.4–13.3.1+ (2-arg ProxySettings) signatures, including 127.0.0.1 refreshes.
            XposedBridge.hookAllMethods(cmClass, "setProxySettings", new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        if (param.args == null) {
                            return;
                        }
                        Context ctx = getOrResolveAppContext(lpparam.classLoader);
                        boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                        if (param.args.length >= 6) {
                            boolean enabled = Boolean.TRUE.equals(param.args[0]);
                            String addr = param.args[1] instanceof String ? (String) param.args[1] : "";
                            int portArg = param.args[2] instanceof Integer ? (Integer) param.args[2] : -1;
                            String userArg = param.args[3] instanceof String ? (String) param.args[3] : "";
                            String passArg = param.args[4] instanceof String ? (String) param.args[4] : "";
                            boolean isLoopback = "127.0.0.1".equals(addr);
                            int effPort = WireGuardManager.getFastCachedProxyPortForHook(ctx);
                            if (ks || (effPort > 0 && enabled && isLoopback)) {
                                int wantPort = effPort > 0 ? effPort : 9;
                                String wantUser = WireGuardManager.getClientSocksUser(ctx);
                                String wantPass = WireGuardManager.getFastCachedSocksPassForHook(ctx);
                                if (!enabled || !isLoopback || portArg != wantPort
                                        || !wantUser.equals(userArg) || !wantPass.equals(passArg)) {
                                    param.args[0] = true;
                                    param.args[1] = "127.0.0.1";
                                    param.args[2] = wantPort;
                                    param.args[3] = wantUser;
                                    param.args[4] = wantPass;
                                    param.args[5] = "";
                                }
                            }
                        } else if (param.args.length == 2 && param.args[0] instanceof Boolean) {
                            boolean enabled = Boolean.TRUE.equals(param.args[0]);
                            Object settingsObj = param.args[1];
                            String addr = "";
                            int portArg = -1;
                            String userArg = "";
                            String passArg = "";
                            if (settingsObj != null) {
                                try {
                                    addr = String.valueOf(XposedHelpers.callMethod(settingsObj, "getAddress"));
                                    portArg = (Integer) XposedHelpers.callMethod(settingsObj, "getPort");
                                    userArg = String.valueOf(XposedHelpers.callMethod(settingsObj, "getUser"));
                                    passArg = String.valueOf(XposedHelpers.callMethod(settingsObj, "getPassword"));
                                } catch (Throwable ignored) {
                                }
                            }
                            boolean isLoopback = "127.0.0.1".equals(addr);
                            int effPort = WireGuardManager.getFastCachedProxyPortForHook(ctx);
                            if (ks || (effPort > 0 && enabled && (isLoopback || (settingsObj != null && addr.isEmpty() && portArg <= 0)))) {
                                int wantPort = effPort > 0 ? effPort : 9;
                                String wantUser = WireGuardManager.getClientSocksUser(ctx);
                                String wantPass = WireGuardManager.getFastCachedSocksPassForHook(ctx);
                                if (!enabled || !isLoopback || portArg != wantPort
                                        || !wantUser.equals(userArg) || !wantPass.equals(passArg)) {
                                    Object rebuilt = WireGuardManager.buildTelegramProxySettingsObject(
                                            lpparam.classLoader,
                                            wantPort,
                                            wantUser,
                                            wantPass
                                    );
                                    if (rebuilt != null) {
                                        param.args[0] = true;
                                        param.args[1] = rebuilt;
                                    }
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
            XposedBridge.hookAllMethods(cmClass, "native_setProxySettings", new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        if (param.args == null || param.args.length < 6) {
                            return;
                        }
                        Context ctx = getOrResolveAppContext(lpparam.classLoader);
                        boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                        String addr = param.args[1] instanceof String ? (String) param.args[1] : "";
                        int portArg = param.args[2] instanceof Integer ? (Integer) param.args[2] : -1;
                        String userArg = param.args[3] instanceof String ? (String) param.args[3] : "";
                        String passArg = param.args[4] instanceof String ? (String) param.args[4] : "";
                        boolean isLoopback = "127.0.0.1".equals(addr);
                        int effPort = WireGuardManager.getFastCachedProxyPortForHook(ctx);
                        if (ks || (effPort > 0 && isLoopback)) {
                            int wantPort = effPort > 0 ? effPort : 9;
                            String wantUser = WireGuardManager.getClientSocksUser(ctx);
                            String wantPass = WireGuardManager.getFastCachedSocksPassForHook(ctx);
                            if (!isLoopback || portArg != wantPort
                                    || !wantUser.equals(userArg) || !wantPass.equals(passArg)) {
                                param.args[1] = "127.0.0.1";
                                param.args[2] = wantPort;
                                param.args[3] = wantUser;
                                param.args[4] = wantPass;
                                param.args[5] = "";
                                if (wantPort == 9) {
                                    WgProxyBinder.recordPort9Rewrite();
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
            XposedBridge.hookAllMethods(cmClass, "native_checkProxy", new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        if (param.args == null || param.args.length < 6
                                || !(param.args[1] instanceof String) || !(param.args[2] instanceof Integer)) {
                            return;
                        }
                        Context ctx = getOrResolveAppContext(lpparam.classLoader);
                        boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                        String addr = (String) param.args[1];
                        int portArg = (Integer) param.args[2];
                        boolean isLoopback = "127.0.0.1".equals(addr) || "localhost".equalsIgnoreCase(addr);
                        int effPort = WireGuardManager.getFastCachedProxyPortForHook(ctx);
                        boolean tunnelUp = effPort > 0 && effPort != 9;
                        if (effPort > 0 && (isLoopback || ks || tunnelUp)) {
                            param.args[1] = "127.0.0.1";
                            param.args[2] = effPort;
                            param.args[3] = WireGuardManager.getClientSocksUser(ctx);
                            param.args[4] = WireGuardManager.getFastCachedSocksPassForHook(ctx);
                            param.args[5] = "";
                            if (effPort == 9) {
                                WgProxyBinder.recordPort9Rewrite();
                            }
                        } else if (ks && isLoopback && portArg <= 0) {
                            param.args[2] = 9;
                            WgProxyBinder.recordPort9Rewrite();
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
            final AtomicLong lastLifecycleRebindMs = new AtomicLong(0L);
            XC_MethodHook rebindOnAccountLifecycle = new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        if (WireGuardManager.isApplyingProxyBindings()) {
                            return;
                        }
                        long nowMs = SystemClock.elapsedRealtime();
                        long prevMs = lastLifecycleRebindMs.get();
                        if (nowMs - prevMs < 1500L || !lastLifecycleRebindMs.compareAndSet(prevMs, nowMs)) {
                            return;
                        }
                        final Context ctx = getOrResolveAppContext(lpparam.classLoader);
                        STARTUP_EXEC.execute(() -> {
                            try {
                                Thread.sleep(250L);
                                if (NativeBridgeLoader.isLoaded() && !WireGuardManager.isApplyingProxyBindings()) {
                                    WireGuardManager.reapplyProxyToAccountIfActive(ctx, lpparam.classLoader, 0, false);
                                }
                            } catch (Throwable ignored) {
                            }
                        });
                    } catch (Throwable ignored) {
                    }
                }
            };
            XposedBridge.hookAllMethods(cmClass, "init", rebindOnAccountLifecycle);
            XposedBridge.hookAllMethods(cmClass, "cleanup", rebindOnAccountLifecycle);
            Class<?> launchCls = XposedHelpers.findClassIfExists("org.telegram.ui.LaunchActivity", lpparam.classLoader);
            if (launchCls != null) {
                XposedBridge.hookAllMethods(launchCls, "switchToAccount", new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            if (param.args == null || param.args.length == 0 || !(param.args[0] instanceof Integer)) {
                                return;
                            }
                            int newAcc = (Integer) param.args[0];
                            Context ctx = getOrResolveAppContext(lpparam.classLoader);
                            int port = WireGuardManager.getFastCachedProxyPortForHook(ctx);
                            if (port > 0 && port != 9) {
                                XposedProxyReflector.wakeAccountOnSwitch(
                                        lpparam.classLoader,
                                        newAcc,
                                        port,
                                        WireGuardManager.getClientSocksUser(ctx),
                                        WireGuardManager.getFastCachedSocksPassForHook(ctx)
                                );
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
            }
        } catch (Throwable t) {
            XposedBridge.log("WGPlus: ConnectionsManager keepalive hook warning: " + t.getMessage());
        }
    }

    /**
     * Promotes Telegram's declared NotificationsService (foregroundServiceType=dataSync) to an active
     * foreground service while 24/7 WireGuard continuity is enabled so Samsung Freecess and Doze do not
     * freeze or demote the process into background cgroups while the screen is off.
     */
    private void hookNotificationsService(final XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            final Class<?> nsClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.NotificationsService",
                    lpparam.classLoader
            );
            if (nsClass == null) {
                return;
            }
            final Binder keepaliveBridgeBinder = new Binder();
            XposedHelpers.findAndHookMethod(
                    nsClass,
                    "onBind",
                    Intent.class,
                    new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                Intent intent = param.args != null && param.args.length > 0 && param.args[0] instanceof Intent
                                        ? (Intent) param.args[0]
                                        : null;
                                if (intent != null && WireGuardManager.ACTION_KEEPALIVE_BRIDGE.equals(intent.getAction())) {
                                    param.setResult(keepaliveBridgeBinder);
                                    if (param.thisObject instanceof Service) {
                                        demoteNotificationsService((Service) param.thisObject, false);
                                    }
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
            );
            Method targetOnStart = null;
            for (Class<?> c = nsClass; c != null && Service.class.isAssignableFrom(c); c = c.getSuperclass()) {
                try {
                    targetOnStart = c.getDeclaredMethod("onStartCommand", Intent.class, int.class, int.class);
                    break;
                } catch (NoSuchMethodException ignored) {
                }
            }
            if (targetOnStart != null) {
                XposedBridge.hookMethod(
                        targetOnStart,
                        new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                try {
                                    if (!nsClass.isInstance(param.thisObject)
                                            || !(param.thisObject instanceof Service)) {
                                        return;
                                    }
                                Service service = (Service) param.thisObject;
                                Intent intent = param.args != null && param.args.length > 0 && param.args[0] instanceof Intent
                                        ? (Intent) param.args[0]
                                        : null;
                                boolean stopRequested = intent != null && intent.getBooleanExtra(
                                        WireGuardManager.EXTRA_STOP_FOREGROUND_KEEPALIVE,
                                        false
                                );
                                boolean expectFgPromote = intent != null && intent.getBooleanExtra(
                                        WireGuardManager.EXTRA_EXPECT_FOREGROUND_PROMOTE,
                                        false
                                );
                                boolean syncAction = intent != null && WireGuardManager.ACTION_SYNC_CONTINUITY.equals(
                                        intent.getAction()
                                );
                                boolean forceAwake = !stopRequested
                                        && WireGuardManager.shouldForceTelegramAlwaysAwake(service, MODULE_PATH);
                                if (!forceAwake) {
                                    WireGuardManager.queryAndSyncStealthContinuity(service, false, false);
                                    if (expectFgPromote) {
                                        promoteNotificationsServiceToForeground(service);
                                        new Handler(Looper.getMainLooper()).post(
                                                () -> demoteNotificationsService(service, stopRequested)
                                        );
                                    } else if (stopRequested) {
                                        new Handler(Looper.getMainLooper()).post(
                                                () -> demoteNotificationsService(service, true)
                                        );
                                    } else {
                                        cancelOwnForegroundNotification(service);
                                    }
                                    return;
                                }
                                boolean stealth = WireGuardManager.queryAndSyncStealthContinuity(
                                        service,
                                        true,
                                        false
                                );
                                if (syncAction) {
                                    WireGuardManager.SYNC_EXEC.execute(() -> WireGuardManager.queryAndSyncStealthContinuity(
                                            service.getApplicationContext() != null ? service.getApplicationContext() : service,
                                            true,
                                            true
                                    ));
                                }
                                if (stealth) {
                                    if (expectFgPromote) {
                                        promoteNotificationsServiceToForeground(service);
                                        new Handler(Looper.getMainLooper()).post(
                                                () -> demoteNotificationsService(service, false)
                                        );
                                    } else if (syncAction) {
                                        new Handler(Looper.getMainLooper()).post(
                                                () -> demoteNotificationsService(service, false)
                                        );
                                    } else {
                                        cancelOwnForegroundNotification(service);
                                    }
                                    param.setResult(Service.START_NOT_STICKY);
                                } else {
                                    promoteNotificationsServiceToForeground(service);
                                    param.setResult(Service.START_STICKY);
                                }
                            } catch (Throwable t) {
                                XposedBridge.log("WGPlus: NotificationsService hook warning: " + t.getMessage());
                            }
                        }
                    }
                );
            } else {
                XposedBridge.log("WGPlus: NotificationsService onStartCommand method not found");
            }
            Method targetOnTimeout1 = null;
            Method targetOnTimeout2 = null;
            for (Class<?> c = nsClass; c != null && Service.class.isAssignableFrom(c); c = c.getSuperclass()) {
                if (targetOnTimeout1 == null) {
                    try {
                        targetOnTimeout1 = c.getDeclaredMethod("onTimeout", int.class);
                    } catch (NoSuchMethodException ignored) {
                    }
                }
                if (targetOnTimeout2 == null) {
                    try {
                        targetOnTimeout2 = c.getDeclaredMethod("onTimeout", int.class, int.class);
                    } catch (NoSuchMethodException ignored) {
                    }
                }
            }
            XC_MethodHook timeoutHook = new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        if (nsClass.isInstance(param.thisObject) && param.thisObject instanceof Service) {
                            demoteNotificationsService((Service) param.thisObject, true);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            };
            if (targetOnTimeout1 != null) {
                XposedBridge.hookMethod(targetOnTimeout1, timeoutHook);
            }
            if (targetOnTimeout2 != null) {
                XposedBridge.hookMethod(targetOnTimeout2, timeoutHook);
            }
        } catch (Throwable t) {
            XposedBridge.log("WGPlus: Failed hooking NotificationsService: " + t.getMessage());
        }
    }

    private static void promoteNotificationsServiceToForeground(Service service) {
        if (service == null) {
            return;
        }
        boolean isAr = WireGuardManager.isArabic(service);
        String title = isAr ? "حماية استمرارية الاتصال" : "Continuity Guard Active";
        String body = isAr
                ? "النفق المشفر يعمل باستمرار للحفاظ على الرسائل والمكالمات"
                : "Encrypted tunnel is active for continuous messages and calls";

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) service.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(
                        WireGuardManager.FG_NOTIFICATION_CHANNEL_ID,
                        title,
                        NotificationManager.IMPORTANCE_MIN
                );
                ch.setShowBadge(false);
                ch.setSound(null, null);
                ch.enableVibration(false);
                ch.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
                nm.createNotificationChannel(ch);
            }
        }

        int smallIcon = android.R.drawable.stat_notify_sync;
        if (service.getApplicationInfo() != null && service.getApplicationInfo().icon != 0) {
            smallIcon = service.getApplicationInfo().icon;
        }

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(service, WireGuardManager.FG_NOTIFICATION_CHANNEL_ID)
                : new Notification.Builder(service);
        Notification notification = builder
                .setSmallIcon(smallIcon)
                .setContentTitle(title)
                .setContentText(body)
                .setOngoing(true)
                .setShowWhen(false)
                .build();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            int fgType = resolvePreferredForegroundServiceType(service);
            if (fgType != 0) {
                try {
                    service.startForeground(
                            WireGuardManager.FG_NOTIFICATION_ID,
                            notification,
                            fgType
                    );
                    return;
                } catch (Throwable t) {
                    XposedBridge.log("WGPlus: startForeground(type=" + fgType + ") warning: " + t.getMessage());
                    if (Build.VERSION.SDK_INT >= 34) {
                        // On Android 14–17 (targetSdk >= 34), calling typeless startForeground throws
                        // MissingForegroundServiceTypeException and crashes Telegram within 5s.
                        return;
                    }
                }
            } else if (Build.VERSION.SDK_INT >= 34) {
                XposedBridge.log("WGPlus: Skipping typeless startForeground on Android 14+ (no declared FGS type)");
                return;
            }
        }
        try {
            service.startForeground(WireGuardManager.FG_NOTIFICATION_ID, notification);
        } catch (Throwable t) {
            XposedBridge.log("WGPlus: legacy startForeground warning: " + t.getMessage());
        }
    }

    private static int resolvePreferredForegroundServiceType(Service service) {
        if (service == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return 0;
        }
        try {
            PackageManager pm = service.getPackageManager();
            if (pm != null) {
                ServiceInfo si = pm.getServiceInfo(new ComponentName(service, service.getClass()), 0);
                if (si != null) {
                    int declaredType = si.getForegroundServiceType();
                    if ((declaredType & FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING) != 0) {
                        return FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING;
                    }
                    if ((declaredType & ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) != 0) {
                        return ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE;
                    }
                    if ((declaredType & ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC) != 0) {
                        return ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC;
                    }
                    return declaredType;
                }
            }
        } catch (Throwable ignored) {
        }
        return 0;
    }

    private static void cancelOwnForegroundNotification(Service service) {
        if (service == null) {
            return;
        }
        try {
            NotificationManager nm = (NotificationManager) service.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.cancel(WireGuardManager.FG_NOTIFICATION_ID);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void demoteNotificationsService(Service service, boolean stopSelf) {
        if (service == null) {
            return;
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                service.stopForeground(Service.STOP_FOREGROUND_REMOVE);
            } else {
                service.stopForeground(true);
            }
        } catch (Throwable ignored) {
        }
        try {
            NotificationManager nm = (NotificationManager) service.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.cancel(WireGuardManager.FG_NOTIFICATION_ID);
            }
        } catch (Throwable ignored) {
        }
        if (stopSelf) {
            try {
                service.stopSelf();
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * Non-destructively hooks Telegram's VoIP native instance creation (tgcalls Instance.makeNativeInstance
     * and legacy VoIPController.start) so voice and video call media always route through the local
     * WireGuard SOCKS5 proxy (or the fail-closed Kill Switch guard when disconnected).
     */
    private static boolean hasEndpointArrayParam(Method m, Class<?> endpointClass) {
        if (m == null) {
            return false;
        }
        Class<?>[] pTypes = m.getParameterTypes();
        if (pTypes == null) {
            return false;
        }
        for (Class<?> pt : pTypes) {
            if (pt == null || !pt.isArray()) {
                continue;
            }
            Class<?> comp = pt.getComponentType();
            if (comp != null && ((endpointClass != null && endpointClass.isAssignableFrom(comp))
                    || comp.getName().endsWith("$Endpoint"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean getBooleanFieldSafe(Object target, String fieldName, boolean fallback) {
        if (target == null || fieldName == null) {
            return fallback;
        }
        try {
            return XposedHelpers.getBooleanField(target, fieldName);
        } catch (Throwable ignored) {
            return fallback;
        }
    }

    /**
     * Idempotently rewrites an {@code Instance$Endpoint} to a local loopback relay, preserving
     * ports {@code >= 1024} (or all ports when running as root daemon) via full {@code ip:port}
     * binding on {@code 127.0.0.1} first, spilling to {@code 127.0.0.x} on conflict.
     *
     * @return 0 = untouched, 1 = already relayed to 127.x/::1, 2 = newly relayed or KS-blackholed
     */
    private static int relayEndpointIfNeeded(
            Context ctx,
            Object ep,
            boolean ks,
            boolean tunnelUp,
            boolean deferLowPortReflector,
            boolean logNow
    ) {
        if (ep == null) {
            return 0;
        }
        try {
            Object ipv4Obj = XposedHelpers.getObjectField(ep, "ipv4");
            Object ipv6Obj = null;
            try {
                ipv6Obj = XposedHelpers.getObjectField(ep, "ipv6");
            } catch (Throwable ignored) {
            }
            String rawIpv4 = ipv4Obj instanceof String ? ((String) ipv4Obj).trim() : "";
            String rawIpv6 = ipv6Obj instanceof String ? ((String) ipv6Obj).trim() : "";
            int rawPort = XposedHelpers.getIntField(ep, "port");

            if ((rawIpv4.startsWith("127.") || "::1".equals(rawIpv6)) && rawPort > 0) {
                return 1;
            }

            String targetHost = !rawIpv4.isEmpty() ? rawIpv4 : rawIpv6;
            if (targetHost.isEmpty() || rawPort <= 0) {
                return 0;
            }

            boolean isRtc = getBooleanFieldSafe(ep, "isRtc", false);
            if (deferLowPortReflector && !ks && tunnelUp && !isRtc && rawPort < 1024) {
                // Wait until Layer 3 (after VoIPService assigns reflectorId) so we know full Endpoint[].
                return 0;
            }

            if (tunnelUp) {
                String relayAddr = WireGuardManager.startVoipEndpointRelayAddr(
                        ctx,
                        MODULE_PATH,
                        targetHost,
                        rawPort
                );
                String relayIp = WireGuardManager.parseIpFromHostPort(relayAddr);
                int localPort = WireGuardManager.parsePortFromHostPort(relayAddr);
                if (!relayIp.isEmpty() && localPort > 0) {
                    XposedHelpers.setObjectField(ep, "ipv4", relayIp);
                    try {
                        XposedHelpers.setObjectField(ep, "ipv6", "");
                    } catch (Throwable ignored) {
                    }
                    XposedHelpers.setIntField(ep, "port", localPort);
                    if (logNow) {
                        WgDiagnosticsLog.record("VOIP", "RELAY",
                                rawPort + "->" + relayAddr + (isRtc ? " (rtc)" : " (refl)"));
                    }
                    WgCallWatchdog.arm(ctx, MODULE_PATH);
                    return 2;
                }
                WgDiagnosticsLog.record("VOIP", "RELAY_MISS", "port=" + rawPort + " rtc=" + isRtc);
                WgTelemetryReporter.reportAnomalyAsync(ctx, MODULE_PATH, "VOIP_RELAY_MISS", "port=" + rawPort + " rtc=" + isRtc);
            }

            if (ks && !tunnelUp) {
                XposedHelpers.setObjectField(ep, "ipv4", "127.0.0.1");
                try {
                    XposedHelpers.setObjectField(ep, "ipv6", "");
                } catch (Throwable ignored) {
                }
                XposedHelpers.setIntField(ep, "port", 9);
                WgSharedHubAndVoip.clearReflectorIdSafe(ep);
                return 2;
            }
        } catch (Throwable ignored) {
        }
        return 0;
    }

    /**
     * Multi-layer R8-immune VoIP interception across tgcalls Instance$Config / Endpoint constructors,
     * JNI native makeNativeInstance / makeInstance / make, group calls (setJoinResponsePayload),
     * and legacy libtgvoip VoIPController.start.
     */
    private void hookVoipCalls(final XC_LoadPackage.LoadPackageParam lpparam) {
        int cfgCtors = 0;
        int epCtors = 0;
        int natMethods = 0;
        int instMethods = 0;
        int grpMethods = 0;

        try {
            final Class<?> instanceClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.voip.Instance",
                    lpparam.classLoader
            );
            final Class<?> proxyClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.voip.Instance$Proxy",
                    lpparam.classLoader
            );
            final Class<?> configClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.voip.Instance$Config",
                    lpparam.classLoader
            );
            final Class<?> endpointClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.voip.Instance$Endpoint",
                    lpparam.classLoader
            );
            final Class<?> nativeInstanceClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.voip.NativeInstance",
                    lpparam.classLoader
            );

            // Layer 1: Disable direct P2P on Instance$Config construction regardless of call entrypoint.
            if (configClass != null) {
                try {
                    Set<?> hooked = XposedBridge.hookAllConstructors(configClass, new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                                if (!ks && !WireGuardManager.shouldRouteCallsNow(ctx, MODULE_PATH)) {
                                    return;
                                }
                                if (param.thisObject != null) {
                                    XposedHelpers.setBooleanField(param.thisObject, "enableP2p", false);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
                    cfgCtors = hooked != null ? hooked.size() : 0;
                } catch (Throwable ignored) {
                }
            }

            // Layer 2: Relay every Instance$Endpoint upon construction (immune to R8 method inlining).
            if (endpointClass != null) {
                try {
                    Set<?> hooked = XposedBridge.hookAllConstructors(endpointClass, new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                                if (!ks && !WireGuardManager.shouldRouteCallsNow(ctx, MODULE_PATH)) {
                                    return;
                                }
                                boolean tunnelUp = WireGuardManager.isTunnelRunning(ctx, MODULE_PATH);
                                relayEndpointIfNeeded(ctx, param.thisObject, ks, tunnelUp, true, true);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
                    epCtors = hooked != null ? hooked.size() : 0;
                } catch (Throwable ignored) {
                }
            }

            // Layer 3: Idempotent hook across JNI native gatekeepers + Java factories + signature fallback.
            final XC_MethodHook voipProxyInjector = new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        Context ctx = getOrResolveAppContext(lpparam.classLoader);
                        boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                        if (!ks && !WireGuardManager.shouldRouteCallsNow(ctx, MODULE_PATH)) {
                            return;
                        }
                        if (param.args == null || param.args.length == 0) {
                            return;
                        }
                        int effectivePort = WireGuardManager.getEffectiveProxyPort(ctx, MODULE_PATH);
                        if (effectivePort <= 0 && ks) {
                            effectivePort = WireGuardManager.enforceKillSwitchIfDisconnected(ctx, MODULE_PATH, lpparam.classLoader);
                            if (effectivePort <= 0) {
                                effectivePort = 9;
                            }
                        }

                        Class<?>[] paramTypes = ((Method) param.method).getParameterTypes();

                        // Enforce enableP2p=false on Config arg
                        for (int i = 0; i < paramTypes.length && i < param.args.length; i++) {
                            Object arg = param.args[i];
                            if (arg == null) {
                                continue;
                            }
                            if ((configClass != null && configClass.isAssignableFrom(paramTypes[i]))
                                    || paramTypes[i].getName().endsWith("$Config")) {
                                try {
                                    XposedHelpers.setBooleanField(arg, "enableP2p", false);
                                } catch (Throwable ignored) {
                                }
                                break;
                            }
                        }

                        // Relay any un-relayed Endpoint[] elements, normalize reflectorId, and inject TCP fallbacks
                        int newlyRelayed = 0;
                        int alreadyRelayed = 0;
                        int tcpFallbacksAdded = 0;
                        boolean tunnelUp = WireGuardManager.isTunnelRunning(ctx, MODULE_PATH);
                        for (int argIdx = 0; argIdx < param.args.length; argIdx++) {
                            Object arg = param.args[argIdx];
                            if (arg == null || !arg.getClass().isArray()) {
                                continue;
                            }
                            Class<?> compType = arg.getClass().getComponentType();
                            if (compType == null) {
                                continue;
                            }
                            boolean isEndpointArr = (endpointClass != null && endpointClass.isAssignableFrom(compType))
                                    || compType.getName().endsWith("$Endpoint");
                            if (!isEndpointArr) {
                                continue;
                            }
                            Object[] eps = (Object[]) arg;
                            int[] origPorts = new int[eps.length];
                            int[] statuses = new int[eps.length];
                            for (int i = 0; i < eps.length; i++) {
                                Object ep = eps[i];
                                if (ep == null) {
                                    continue;
                                }
                                origPorts[i] = WgSharedHubAndVoip.getIntFieldSafe(ep, "port", 0);
                                int status = relayEndpointIfNeeded(ctx, ep, ks, tunnelUp, false, false);
                                statuses[i] = status;
                                if (status == 2) {
                                    newlyRelayed++;
                                } else if (status == 1) {
                                    alreadyRelayed++;
                                }
                            }

                            if (tunnelUp) {
                                boolean hasViablePrimary = false;
                                for (int i = 0; i < eps.length; i++) {
                                    Object ep = eps[i];
                                    if (ep == null) {
                                        continue;
                                    }
                                    String epIp = WgSharedHubAndVoip.getStrFieldSafe(ep, "ipv4", "").trim();
                                    int epPort = WgSharedHubAndVoip.getIntFieldSafe(ep, "port", 0);
                                    if (!epIp.startsWith("127.") || epPort <= 0 || epPort == 9) {
                                        continue;
                                    }
                                    boolean epRtc = getBooleanFieldSafe(ep, "isRtc", false);
                                    if (epRtc) {
                                        hasViablePrimary = true;
                                        break;
                                    }
                                    if (statuses[i] == 2 && epPort == origPorts[i]) {
                                        hasViablePrimary = true;
                                        break;
                                    }
                                    if (statuses[i] == 1 && (epPort >= 1024 || WgSharedHubAndVoip.getIntFieldSafe(ep, "reflectorId", 0) > 0)) {
                                        hasViablePrimary = true;
                                        break;
                                    }
                                }

                                for (int i = 0; i < eps.length; i++) {
                                    Object ep = eps[i];
                                    if (ep == null || statuses[i] != 2) {
                                        continue;
                                    }
                                    boolean epRtc = getBooleanFieldSafe(ep, "isRtc", false);
                                    String relayIp = WgSharedHubAndVoip.getStrFieldSafe(ep, "ipv4", "").trim();
                                    int localPort = WgSharedHubAndVoip.getIntFieldSafe(ep, "port", 0);
                                    boolean clearedReflector = false;
                                    if (WgSharedHubAndVoip.shouldClearReflectorId(epRtc, origPorts[i], localPort, hasViablePrimary)) {
                                        WgSharedHubAndVoip.clearReflectorIdSafe(ep);
                                        clearedReflector = true;
                                    }
                                    WgDiagnosticsLog.record("VOIP", "RELAY",
                                            origPorts[i] + "->" + relayIp + ":" + localPort
                                                    + (epRtc ? " (rtc)" : (clearedReflector ? " (turn_only)" : " (refl)")));
                                }

                                Object[] expanded = WgSharedHubAndVoip.expandEndpointsWithTcpFallbacks(
                                        eps, endpointClass, instanceClass);
                                if (expanded != eps) {
                                    tcpFallbacksAdded += (expanded.length - eps.length);
                                    param.args[argIdx] = expanded;
                                }
                            }
                        }

                        int proxyArgIdx = -1;
                        for (int i = 0; i < paramTypes.length && i < param.args.length; i++) {
                            if ((proxyClass != null && proxyClass.isAssignableFrom(paramTypes[i]))
                                    || paramTypes[i].getName().endsWith("$Proxy")) {
                                proxyArgIdx = i;
                                break;
                            }
                        }

                        if (newlyRelayed + alreadyRelayed > 0) {
                            if (proxyArgIdx >= 0) {
                                param.args[proxyArgIdx] = null;
                            }
                            if (newlyRelayed > 0 || tcpFallbacksAdded > 0
                                    || param.method.getName().contains("Native")
                                    || param.method.getName().equals("make")) {
                                WgDiagnosticsLog.record("VOIP", "RELAY_MODE",
                                        ((Method) param.method).getName()
                                                + " new=" + newlyRelayed
                                                + " pre=" + alreadyRelayed
                                                + " tcpFallbacks=" + tcpFallbacksAdded
                                                + " proxyNull=true");
                            }
                        } else if (proxyArgIdx >= 0 && proxyClass != null && effectivePort > 0) {
                            String socksUser = WireGuardManager.getClientSocksUser(ctx);
                            String socksPass = WireGuardManager.getActiveSocksPass(ctx);
                            boolean hasAuth = socksUser != null && !socksUser.isEmpty();
                            Constructor<?> ctor = proxyClass.getDeclaredConstructor(
                                    String.class, int.class, String.class, String.class
                            );
                            ctor.setAccessible(true);
                            param.args[proxyArgIdx] = ctor.newInstance("127.0.0.1", effectivePort, socksUser, socksPass);
                            String msg = ((Method) param.method).getName()
                                    + " port=" + effectivePort + " auth=" + hasAuth;
                            XposedBridge.log("WGPlus: Routed tgcalls VoIP instance (" + msg + ")");
                            WgDiagnosticsLog.record("VOIP", "ROUTE", msg);
                        }
                    } catch (Throwable t) {
                        XposedBridge.log("WGPlus: VoIP Instance hook warning: " + t.getMessage());
                        WgDiagnosticsLog.record("VOIP", "HOOK_WARN", t.getMessage());
                    }
                }
            };

            Set<Method> hookedCallMethods = new HashSet<>();
            if (nativeInstanceClass != null) {
                for (Method m : nativeInstanceClass.getDeclaredMethods()) {
                    String name = m.getName();
                    if ("makeNativeInstance".equals(name) || "make".equals(name) || hasEndpointArrayParam(m, endpointClass)) {
                        if (hookedCallMethods.add(m)) {
                            XposedBridge.hookMethod(m, voipProxyInjector);
                            natMethods++;
                        }
                    }
                }
            }
            if (instanceClass != null) {
                for (Method m : instanceClass.getDeclaredMethods()) {
                    String name = m.getName();
                    if ("makeInstance".equals(name) || "makeNativeInstance".equals(name) || hasEndpointArrayParam(m, endpointClass)) {
                        if (hookedCallMethods.add(m)) {
                            XposedBridge.hookMethod(m, voipProxyInjector);
                            instMethods++;
                        }
                    }
                }
            }

            // Layer 4: Group & Conference call transport candidate rewriting (JNI native method).
            if (nativeInstanceClass != null) {
                for (Method m : nativeInstanceClass.getDeclaredMethods()) {
                    if ("setJoinResponsePayload".equals(m.getName())
                            && m.getParameterTypes().length == 1
                            && m.getParameterTypes()[0] == String.class) {
                        XposedBridge.hookMethod(m, new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                try {
                                    if (param.args == null || param.args.length == 0 || !(param.args[0] instanceof String)) {
                                        return;
                                    }
                                    Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                    boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                                    if (!ks && !WireGuardManager.shouldRouteCallsNow(ctx, MODULE_PATH)) {
                                        return;
                                    }
                                    boolean tunnelUp = WireGuardManager.isTunnelRunning(ctx, MODULE_PATH);
                                    String orig = (String) param.args[0];
                                    AtomicInteger relayed = new AtomicInteger(0);
                                    String rewritten = WireGuardManager.rewriteGroupCallJoinPayloadAddr(
                                            orig,
                                            (host, port) -> {
                                                if (!tunnelUp) {
                                                    return "";
                                                }
                                                String addr = WireGuardManager.startVoipEndpointRelayAddr(ctx, MODULE_PATH, host, port);
                                                if (!addr.isEmpty()) {
                                                    relayed.incrementAndGet();
                                                }
                                                return addr;
                                            },
                                            ks && !tunnelUp
                                    );
                                    if (rewritten != null && !rewritten.equals(orig)) {
                                        param.args[0] = rewritten;
                                        WgDiagnosticsLog.record("VOIP", "GROUP_RELAY", "candidates=" + relayed.get());
                                    }
                                } catch (Throwable t) {
                                    WgDiagnosticsLog.record("VOIP", "GROUP_WARN", t.getMessage());
                                }
                            }
                        });
                        grpMethods++;
                    }
                }
            }
        } catch (Throwable t) {
            XposedBridge.log("WGPlus: Failed hooking VoIP Instance: " + t.getMessage());
        }

        // Prevent WebRTC AndroidNetworkMonitor from calling android_setsocknetwork(wlan0/rmnet)
        // while loopback VoIP call relays (127.0.0.1 / 127.0.0.x) are active.
        try {
            Class<?> webrtcNetMonCls = XposedHelpers.findClassIfExists(
                    "org.webrtc.NetworkMonitor",
                    lpparam.classLoader
            );
            if (webrtcNetMonCls != null) {
                XposedHelpers.findAndHookMethod(
                        webrtcNetMonCls,
                        "networkBindingSupported",
                        new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                try {
                                    Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                    boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                                    if (ks || WireGuardManager.shouldRouteCallsNow(ctx, MODULE_PATH)) {
                                        param.setResult(Boolean.FALSE);
                                    }
                                } catch (Throwable ignored) {
                                }
                            }
                        }
                );
            }
        } catch (Throwable ignored) {
        }

        // Legacy libtgvoip fallback
        try {
            final Class<?> controllerClass = XposedHelpers.findClassIfExists(
                    "org.telegram.messenger.voip.VoIPController",
                    lpparam.classLoader
            );
            if (controllerClass != null) {
                XposedHelpers.findAndHookMethod(
                        controllerClass,
                        "start",
                        new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                try {
                                    Context ctx = getOrResolveAppContext(lpparam.classLoader);
                                    boolean ks = WireGuardManager.isKillSwitchEnabled(ctx);
                                    if (!ks && !WireGuardManager.shouldRouteCallsNow(ctx, MODULE_PATH)) {
                                        return;
                                    }
                                    int effectivePort = WireGuardManager.getEffectiveProxyPort(ctx, MODULE_PATH);
                                    if (effectivePort <= 0 && ks) {
                                        effectivePort = WireGuardManager.enforceKillSwitchIfDisconnected(ctx, MODULE_PATH, lpparam.classLoader);
                                        if (effectivePort <= 0) {
                                            effectivePort = 9;
                                        }
                                    }
                                    if (effectivePort > 0 && param.thisObject != null) {
                                        XposedHelpers.callMethod(
                                                param.thisObject,
                                                "setProxy",
                                                "127.0.0.1",
                                                effectivePort,
                                                WireGuardManager.getClientSocksUser(ctx),
                                                WireGuardManager.getActiveSocksPass(ctx)
                                        );
                                    }
                                } catch (Throwable ignored) {
                                }
                            }
                        }
                );
            }
        } catch (Throwable ignored) {
        }

        WgDiagnosticsLog.record("VOIP", "HOOK_INIT",
                "cfg=" + cfgCtors + " ep=" + epCtors + " nat=" + natMethods + " inst=" + instMethods + " grp=" + grpMethods);
    }

    /**
     * Captures ONLY our dedicated .conf (0x5747) and QR gallery image (0x5748) picker results on host Activities
     * (both Telegram's DEX LaunchActivity for non-root LSPatch and Activity.class fallback for LSPosed)
     * without interfering with any Telegram or TeleVip activity results.
     */
    private void hookActivityFilePickerResult(final XC_LoadPackage.LoadPackageParam lpparam) {
        final XC_MethodHook pickerResultHook = new XC_MethodHook(XCallback.PRIORITY_HIGHEST) {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    if (param.args == null || param.args.length < 3 || !(param.args[0] instanceof Integer)) {
                        return;
                    }
                    int requestCode = (Integer) param.args[0];
                    if (requestCode != WireGuardDialog.REQ_IMPORT_CONF_FILE
                            && requestCode != WireGuardDialog.REQ_IMPORT_QR_IMAGE) {
                        return;
                    }
                    int resultCode = (Integer) param.args[1];
                    Intent data = (Intent) param.args[2];
                    Activity act = (Activity) param.thisObject;
                    WireGuardDialog.onPickerActivityResult(act, requestCode, resultCode, data);
                    param.setResult(null);
                } catch (Throwable t) {
                    XposedBridge.log(t);
                }
            }
        };

        String[] hostActivityClasses = new String[]{
                "org.telegram.ui.LaunchActivity",
                "org.telegram.ui.ExternalActionActivity"
        };
        for (String clsName : hostActivityClasses) {
            try {
                Class<?> actCls = XposedHelpers.findClassIfExists(clsName, lpparam.classLoader);
                while (actCls != null && actCls != Activity.class && actCls != Object.class) {
                    try {
                        Method m = actCls.getDeclaredMethod("onActivityResult", int.class, int.class, Intent.class);
                        XposedBridge.hookMethod(m, pickerResultHook);
                        break;
                    } catch (NoSuchMethodException ignored) {
                        actCls = actCls.getSuperclass();
                    }
                }
            } catch (Throwable t) {
                XposedBridge.log("WGPlus: Host activity hook warning for " + clsName + ": " + t.getMessage());
            }
        }

        try {
            XposedHelpers.findAndHookMethod(
                    Activity.class,
                    "onActivityResult",
                    int.class,
                    int.class,
                    Intent.class,
                    pickerResultHook
            );
        } catch (Throwable ignored) {
        }
    }

    private void hookProxyListActivity(final XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod(
                    "org.telegram.ui.ProxyListActivity",
                    lpparam.classLoader,
                    "createView",
                    Context.class,
                    new XC_MethodHook(XCallback.PRIORITY_DEFAULT) {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Object result = param.getResult();
                                if (!(result instanceof ViewGroup)) {
                                    return;
                                }
                                ViewGroup rootGroup = (ViewGroup) result;
                                if (rootGroup.findViewWithTag(FAB_TAG) != null) {
                                    return;
                                }

                                Context argCtx = (param.args != null && param.args.length > 0 && param.args[0] instanceof Context)
                                        ? (Context) param.args[0]
                                        : rootGroup.getContext();
                                Context resolvedCtx = resolveActivityContext(param.thisObject, argCtx);
                                if (resolvedCtx == null) {
                                    return;
                                }

                                final Context dialogCtx = resolvedCtx;

                                final LinearLayout triggerBtn = new LinearLayout(dialogCtx);
                                triggerBtn.setTag(FAB_TAG);
                                triggerBtn.setOrientation(LinearLayout.HORIZONTAL);
                                triggerBtn.setGravity(Gravity.CENTER_VERTICAL);
                                triggerBtn.setClickable(true);
                                triggerBtn.setFocusable(true);
                                triggerBtn.setMinimumHeight(WgTheme.dp(dialogCtx, 44));

                                final View stateDot = new View(dialogCtx);
                                final TextView triggerLabel = new TextView(dialogCtx);
                                triggerLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
                                triggerLabel.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);

                                final Runnable syncTriggerStyle = () -> {
                                    boolean isAr = WireGuardManager.isArabic(dialogCtx);
                                    WgTheme theme = WgTheme.of(WireGuardManager.isDarkTheme(dialogCtx));
                                    boolean active = WireGuardManager.isTunnelRunning(dialogCtx, MODULE_PATH);
                                    boolean guarded = !active && WireGuardManager.isKillSwitchGuardActiveNow(dialogCtx, MODULE_PATH);

                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                                        triggerBtn.setLayoutDirection(isAr ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
                                    }
                                    triggerBtn.removeAllViews();

                                    int dotSize = WgTheme.dp(dialogCtx, 7);
                                    int dotColor = active ? theme.activeDot : (guarded ? theme.pendingDot : theme.textSecondary);
                                    stateDot.setBackground(WgTheme.statusDot(dialogCtx, dotColor, 7f));
                                    LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dotSize, dotSize);
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                                        dotLp.setMarginEnd(WgTheme.dp(dialogCtx, 8));
                                    } else if (isAr) {
                                        dotLp.leftMargin = WgTheme.dp(dialogCtx, 8);
                                    } else {
                                        dotLp.rightMargin = WgTheme.dp(dialogCtx, 8);
                                    }
                                    triggerBtn.addView(stateDot, dotLp);

                                    triggerLabel.setText(WgStrings.floatingTriggerLabel(isAr));
                                    triggerLabel.setTextColor(active ? theme.activeText : (guarded ? theme.pendingText : theme.textPrimary));
                                    triggerBtn.addView(triggerLabel);

                                    int padH = WgTheme.dp(dialogCtx, 15);
                                    int padV = WgTheme.dp(dialogCtx, 10);
                                    triggerBtn.setPadding(padH, padV, padH, padV);
                                    // Elevated floating trigger above scrolling ProxyListActivity list (R-12 elevation reason)
                                    triggerBtn.setBackground(WgTheme.interactiveBackground(
                                            dialogCtx,
                                            active ? theme.activeBg : (guarded ? theme.pendingBg : theme.surfaceCard),
                                            theme.surfaceSecondaryBtnPressed,
                                            active ? theme.activeBorder : (guarded ? theme.pendingBorder : theme.accentPrimary),
                                            theme.accentPrimary,
                                            10f
                                    ));
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                                        triggerBtn.setElevation(WgTheme.dp(dialogCtx, 3));
                                    }
                                };

                                syncTriggerStyle.run();

                                FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                                        ViewGroup.LayoutParams.WRAP_CONTENT,
                                        ViewGroup.LayoutParams.WRAP_CONTENT,
                                        Gravity.BOTTOM | Gravity.END
                                );
                                int marginEnd = WgTheme.dp(dialogCtx, 18);
                                int marginBottom = WgTheme.dp(dialogCtx, 22);
                                lp.setMargins(marginEnd, marginBottom, marginEnd, marginBottom);
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                                    lp.setMarginEnd(marginEnd);
                                }

                                triggerBtn.setOnClickListener((View v) ->
                                        WireGuardDialog.show(dialogCtx, lpparam.classLoader, MODULE_PATH, syncTriggerStyle)
                                );

                                if (rootGroup instanceof FrameLayout) {
                                    rootGroup.addView(triggerBtn, lp);
                                } else {
                                    rootGroup.addView(triggerBtn, new ViewGroup.LayoutParams(
                                            ViewGroup.LayoutParams.WRAP_CONTENT,
                                            ViewGroup.LayoutParams.WRAP_CONTENT
                                    ));
                                }

                                try {
                                    Object actionBar = XposedHelpers.getObjectField(param.thisObject, "actionBar");
                                    if (actionBar instanceof View) {
                                        ((View) actionBar).setOnLongClickListener(v -> {
                                            WireGuardDialog.show(dialogCtx, lpparam.classLoader, MODULE_PATH, syncTriggerStyle);
                                            return true;
                                        });
                                    }
                                } catch (Throwable ignored) {
                                }
                            } catch (Throwable t) {
                                XposedBridge.log(t);
                            }
                        }
                    }
            );
        } catch (Throwable t) {
            XposedBridge.log("WGPlus: Failed hooking ProxyListActivity.createView: " + t.getMessage());
        }
    }

    private static Context resolveHostApplicationContext(Object appLoaderInstance, ClassLoader cl) {
        Context appContext = null;
        if (appLoaderInstance instanceof Application) {
            appContext = ((Application) appLoaderInstance).getApplicationContext();
            if (appContext == null) {
                appContext = (Application) appLoaderInstance;
            }
        }
        if (appContext == null) {
            try {
                Class<?> targetCls = appLoaderInstance != null
                        ? appLoaderInstance.getClass()
                        : XposedHelpers.findClassIfExists("org.telegram.messenger.ApplicationLoader", cl);
                if (targetCls != null) {
                    appContext = (Context) XposedHelpers.getStaticObjectField(targetCls, "applicationContext");
                }
            } catch (Throwable ignored) {
            }
        }
        if (appContext == null) {
            try {
                Class<?> atCls = Class.forName("android.app.ActivityThread");
                Object app = XposedHelpers.callStaticMethod(atCls, "currentApplication");
                if (app instanceof Context) {
                    Context c = ((Context) app).getApplicationContext();
                    appContext = c != null ? c : (Context) app;
                }
            } catch (Throwable ignored) {
            }
        }
        return appContext;
    }

    private static Context getOrResolveAppContext(ClassLoader cl) {
        if (sHostAppContext != null) {
            return sHostAppContext;
        }
        Context resolved = resolveHostApplicationContext(null, cl);
        if (resolved != null) {
            sHostAppContext = resolved;
        }
        return resolved;
    }

    private static Context resolveActivityContext(Object fragmentInstance, Context fallback) {
        if (fallback instanceof Activity) {
            return fallback;
        }
        try {
            Object parentActivity = XposedHelpers.callMethod(fragmentInstance, "getParentActivity");
            if (parentActivity instanceof Context) {
                return (Context) parentActivity;
            }
        } catch (Throwable ignored) {
        }
        return fallback;
    }
}
