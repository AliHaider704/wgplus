package org.telegram.wgplus.module;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.telegram.wgplus.module.WgDialogModals.promptBackupPassphraseModal;
import static org.telegram.wgplus.module.WgDialogModals.renderTelemetryBox;
import static org.telegram.wgplus.module.WgDialogModals.showDeleteConfirmDialog;
import static org.telegram.wgplus.module.WgDialogWidgets.applyProseTextStyle;
import static org.telegram.wgplus.module.WgDialogWidgets.createCardMarginParams;
import static org.telegram.wgplus.module.WgDialogWidgets.createChipButton;
import static org.telegram.wgplus.module.WgDialogWidgets.createDangerChipButton;
import static org.telegram.wgplus.module.WgDialogWidgets.createDisconnectButton;
import static org.telegram.wgplus.module.WgDialogWidgets.createDivider;
import static org.telegram.wgplus.module.WgDialogWidgets.createPrimaryAccentButton;
import static org.telegram.wgplus.module.WgDialogWidgets.createSecondaryButton;
import static org.telegram.wgplus.module.WgDialogWidgets.createSwitchRow;
import static org.telegram.wgplus.module.WgDialogWidgets.setMarginEndCompat;
import static org.telegram.wgplus.module.WgDialogWidgets.setMarginStartCompat;
import static org.telegram.wgplus.module.WgDialogWidgets.shouldUseSplitColumns;
import static org.telegram.wgplus.module.WgDialogWidgets.unwrapActivity;

/**
 * Icon-free, sticker-free bilingual WireGuard & AmneziaWG control dialog using progressive disclosure.
 */
public final class WireGuardDialog {

    public static final int REQ_IMPORT_CONF_FILE = 0x5747;
    public static final int REQ_IMPORT_QR_IMAGE = 0x5748;

    public interface ConfFileSelectedCallback {
        void onConfContentRead(String fileNameHint, String confText);
    }

    private static volatile ConfFileSelectedCallback sPendingFileCallback = null;
    private static volatile Object sPendingFileOwner = null;
    private static WeakReference<AlertDialog> sActiveDialogRef = null;

    static boolean hasActiveDialog() {
        AlertDialog d = sActiveDialogRef != null ? sActiveDialogRef.get() : null;
        return d != null && d.isShowing();
    }

    static boolean isDialogShowing() {
        return hasActiveDialog();
    }

    private WireGuardDialog() {
    }

    enum VerifyUiState {
        IDLE,
        LOADING,
        SUCCESS,
        ERROR
    }

    static final class DialogSessionState {
        WireGuardManager.TunnelConfig draft;
        boolean networkOptionsExpanded = false;
        boolean configExpanded = false;
        boolean advancedExpanded = false;
        boolean rawAwgFieldsExpanded = false;
        boolean showPrivateKey = false;
        boolean showPresharedKey = false;
        boolean draftDirty = false;
        boolean connecting = false;
        boolean pingingAll = false;
        boolean discoveringMtu = false;
        boolean generatingWarp = false;
        String switchingTargetName = "";
        boolean scrollToEditorNextRender = false;
        long observedActiveNoHsAtMs = 0L;
        VerifyUiState verifyState = VerifyUiState.IDLE;
        WireGuardManager.TunnelVerifyResult verifyResult = null;
        Throwable lastVerifyError = null;
    }

    public static void onFilePickerActivityResult(final Context ctx, int resultCode, Intent data) {
        onPickerActivityResult(ctx, REQ_IMPORT_CONF_FILE, resultCode, data);
    }

    public static void onPickerActivityResult(final Context ctx, final int requestCode, int resultCode, Intent data) {
        final ConfFileSelectedCallback cb = sPendingFileCallback;
        sPendingFileCallback = null;
        if (ctx == null || resultCode != Activity.RESULT_OK || data == null) {
            return;
        }
        final Uri uri = data.getData();
        if (uri == null) {
            return;
        }
        final String lang = WireGuardManager.getLanguage(ctx);
        final Handler mainHandler = new Handler(Looper.getMainLooper());

        new Thread(() -> {
            try {
                final String displayName = queryUriDisplayName(ctx, uri);
                final String confContent;
                if (requestCode == REQ_IMPORT_QR_IMAGE) {
                    confContent = WgQrCodec.decodeFromImageUri(ctx, uri);
                } else {
                    try (InputStream in = ctx.getContentResolver().openInputStream(uri)) {
                        if (in == null) {
                            throw new WgStrings.WgException(WgStrings.ErrorCode.FILE_READ_FAILED);
                        }
                        StringBuilder sb = new StringBuilder();
                        BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
                        String line;
                        int totalChars = 0;
                        while ((line = reader.readLine()) != null && totalChars < 131072) {
                            sb.append(line).append('\n');
                            totalChars += line.length();
                        }
                        confContent = sb.toString();
                    }
                }

                mainHandler.post(() -> {
                    if (cb != null) {
                        cb.onConfContentRead(displayName, confContent);
                    } else {
                        try {
                            WireGuardManager.TunnelConfig added = WireGuardManager.importConfAsProfile(
                                    ctx,
                                    confContent,
                                    displayName,
                                    WireGuardManager.isAutoConnectEnabled(ctx),
                                    WireGuardManager.isRouteCallsEnabled(ctx)
                            );
                            Toast.makeText(ctx, WgStrings.toastImportedNamedProfile(lang, added.name), Toast.LENGTH_SHORT).show();
                        } catch (Throwable err) {
                            Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
                        }
                    }
                });
            } catch (final Throwable err) {
                mainHandler.post(() ->
                        Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show()
                );
            }
        }, "wg-plus-picker-decode").start();
    }

    private static String queryUriDisplayName(Context ctx, Uri uri) {
        try (Cursor cursor = ctx.getContentResolver().query(uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String name = cursor.getString(idx);
                    if (name != null) {
                        return name.trim();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        String lastSeg = uri.getLastPathSegment();
        return lastSeg != null ? lastSeg.trim() : "";
    }

    public static void show(Context activityContext, ClassLoader telegramClassLoader) {
        show(activityContext, telegramClassLoader, XposedInit.getModulePath(), null);
    }

    public static void show(Context activityContext, ClassLoader telegramClassLoader, String moduleApkPath) {
        show(activityContext, telegramClassLoader, moduleApkPath, null);
    }

    public static void show(
            final Context activityContext,
            final ClassLoader telegramClassLoader,
            final String moduleApkPath,
            final Runnable onUiPreferenceChanged
    ) {
        if (activityContext == null) {
            return;
        }
        AlertDialog existing = sActiveDialogRef != null ? sActiveDialogRef.get() : null;
        if (existing != null && existing.isShowing()) {
            try {
                existing.show();
            } catch (Throwable ignored) {
            }
            return;
        }

        final Handler mainHandler = new Handler(Looper.getMainLooper());
        final DialogSessionState state = new DialogSessionState();
        state.draft = WireGuardManager.loadConfig(activityContext);
        state.networkOptionsExpanded = state.draft.isCloudflareProfile() || WgSpeedBooster.hasAnyExternalConflictFlag();
        state.configExpanded = false;
        state.advancedExpanded = state.draft.hasAwgConfigured();

        final FrameLayout dialogHost = new FrameLayout(activityContext);

        final AlertDialog dialog = new AlertDialog.Builder(activityContext)
                .setView(dialogHost)
                .setCancelable(true)
                .create();
        sActiveDialogRef = new WeakReference<>(dialog);

        final Runnable[] latestStatsRefreshRef = new Runnable[1];

        final Runnable[] renderRef = new Runnable[1];
        renderRef[0] = () -> {
            String lang = WireGuardManager.getLanguage(activityContext);
            boolean isRtl = WgStrings.isRtl(lang);
            boolean isDark = WireGuardManager.isDarkTheme(activityContext);
            WgTheme theme = WgTheme.of(isDark);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                dialogHost.setLayoutDirection(isRtl ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
            }
            dialogHost.setBackground(WgTheme.cardBackground(activityContext, theme.surfaceBase, theme.borderSubtle, 16f));
            dialogHost.removeAllViews();

            View content = buildDialogContent(
                    activityContext,
                    telegramClassLoader,
                    moduleApkPath,
                    mainHandler,
                    dialog,
                    state,
                    lang,
                    theme,
                    latestStatsRefreshRef,
                    () -> {
                        if (onUiPreferenceChanged != null) {
                            onUiPreferenceChanged.run();
                        }
                        if (dialog.isShowing()) {
                            renderRef[0].run();
                        }
                    }
            );
            dialogHost.addView(content, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            ));
        };

        renderRef[0].run();

        final WgTunnelStateMachine.Phase[] lastRenderedPhase = new WgTunnelStateMachine.Phase[]{WgTunnelStateMachine.getSnapshot().phase};
        final String[] lastRenderedConnectedId = new String[]{WgTunnelStateMachine.getSnapshot().connectedProfileId};
        final long[] lastHandledErrorEpoch = new long[]{0L};
        final long[] lastHandledNoticeEpoch = new long[]{WgTunnelStateMachine.getSnapshot().noticeEpoch};

        final WgTunnelStateMachine.Listener smListener = snap -> {
            if (!dialog.isShowing()) {
                return;
            }
            Activity hostAct = unwrapActivity(activityContext);
            if (hostAct != null && (hostAct.isFinishing() || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1 && hostAct.isDestroyed()))) {
                return;
            }

            syncDialogSessionFromSnapshot(state, snap);
            String langNow = WireGuardManager.getLanguage(activityContext);

            if (snap.noticeKind != WgTunnelStateMachine.NoticeKind.NONE
                    && snap.noticeEpoch > lastHandledNoticeEpoch[0]) {
                lastHandledNoticeEpoch[0] = snap.noticeEpoch;
                showOneShotNoticeToast(activityContext, langNow, snap);
                if (snap.noticeKind == WgTunnelStateMachine.NoticeKind.CONNECTED
                        || snap.noticeKind == WgTunnelStateMachine.NoticeKind.SWITCHED
                        || snap.noticeKind == WgTunnelStateMachine.NoticeKind.QUICK_WARP
                        || snap.noticeKind == WgTunnelStateMachine.NoticeKind.AWG_RECOVERED) {
                    if (snap.noticeKind == WgTunnelStateMachine.NoticeKind.QUICK_WARP
                            || snap.noticeKind == WgTunnelStateMachine.NoticeKind.AWG_RECOVERED) {
                        state.draft = WireGuardManager.loadConfig(activityContext);
                        state.draftDirty = false;
                        state.advancedExpanded = snap.opKind == WgTunnelStateMachine.OpKind.RECOVER_AWG
                                || state.draft.hasAwgConfigured();
                    }
                    state.configExpanded = false;
                    WireGuardManager.maybeInviteToOfficialChannel(activityContext, WgStrings.LANG_AR.equals(langNow), dialog::dismiss);
                }
            }

            boolean structuralChange = false;
            if (snap.phase == WgTunnelStateMachine.Phase.ERROR && snap.lastErrorEpoch > lastHandledErrorEpoch[0]) {
                lastHandledErrorEpoch[0] = snap.lastErrorEpoch;
                if (snap.lastError != null) {
                    Toast.makeText(activityContext, WgStrings.localizeError(snap.lastError, langNow), Toast.LENGTH_LONG).show();
                }
                WgTunnelStateMachine.acknowledgeError(snap.lastErrorEpoch);
                state.configExpanded = true;
                structuralChange = true;
            } else if (snap.phase != lastRenderedPhase[0]
                    && (snap.phase == WgTunnelStateMachine.Phase.CONNECTED
                    || snap.phase == WgTunnelStateMachine.Phase.IDLE
                    || snap.phase == WgTunnelStateMachine.Phase.KILL_SWITCH_GUARDED
                    || lastRenderedPhase[0] == WgTunnelStateMachine.Phase.CONNECTING
                    || lastRenderedPhase[0] == WgTunnelStateMachine.Phase.PROVISIONING
                    || lastRenderedPhase[0] == WgTunnelStateMachine.Phase.SWITCHING
                    || lastRenderedPhase[0] == WgTunnelStateMachine.Phase.CANCELLING)) {
                structuralChange = true;
            } else if (!snap.connectedProfileId.equals(lastRenderedConnectedId[0])) {
                structuralChange = true;
            }

            lastRenderedPhase[0] = snap.phase;
            lastRenderedConnectedId[0] = snap.connectedProfileId;

            if (structuralChange) {
                renderRef[0].run();
            } else if (latestStatsRefreshRef[0] != null) {
                latestStatsRefreshRef[0].run();
            }
        };

        WgTunnelStateMachine.addListener(smListener, activityContext, moduleApkPath);

        WireGuardManager.SYNC_EXEC.execute(() -> {
            boolean pulled = WireGuardManager.syncPullSharedStateFromProvider(activityContext, true);
            mainHandler.post(() -> {
                if (!dialog.isShowing()) {
                    return;
                }
                Activity hostAct = unwrapActivity(activityContext);
                if (hostAct != null && (hostAct.isFinishing() || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1 && hostAct.isDestroyed()))) {
                    return;
                }
                if (pulled && !state.draftDirty && !WgTunnelStateMachine.isBusy()) {
                    state.draft = WireGuardManager.loadConfig(activityContext);
                    renderRef[0].run();
                }
                TelemetryConsentDialog.maybeShowFirstRun(activityContext, moduleApkPath, renderRef[0]);
            });
        });

        WgSpeedBooster.refreshConflictForDialogAsync(activityContext, mainHandler, dialog, renderRef[0]);

        final android.database.ContentObserver syncObserver = WgDialogWidgets.registerDebouncedSyncObserver(
                activityContext,
                mainHandler,
                () -> {
                    if (!dialog.isShowing()) {
                        return;
                    }
                    if (!state.draftDirty && !WgTunnelStateMachine.isBusy()) {
                        state.draft = WireGuardManager.loadConfig(activityContext);
                        renderRef[0].run();
                    }
                }
        );

        dialog.setOnDismissListener(d -> {
            WgTunnelStateMachine.removeListener(smListener);
            WgDialogWidgets.unregisterSyncObserver(activityContext, syncObserver);
            TelemetryConsentDialog.dismissActiveIfShowing();
            if (sPendingFileOwner == dialog) {
                sPendingFileCallback = null;
                sPendingFileOwner = null;
            }
            if (sActiveDialogRef != null && sActiveDialogRef.get() == dialog) {
                sActiveDialogRef.clear();
            }
            mainHandler.removeCallbacksAndMessages(null);
            if (onUiPreferenceChanged != null) {
                onUiPreferenceChanged.run();
            }
        });

        dialog.show();
        UpdateGate.checkInModule(activityContext, dialog);

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            dialog.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                    | WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);
            dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);

            DisplayMetrics dm = activityContext.getResources().getDisplayMetrics();
            int targetWidth = Math.min(dm.widthPixels - WgTheme.dp(activityContext, 24), WgTheme.dp(activityContext, 480));
            if (targetWidth > 0) {
                dialog.getWindow().setLayout(targetWidth, ViewGroup.LayoutParams.WRAP_CONTENT);
            }
        }
    }

    private static void syncDialogSessionFromSnapshot(DialogSessionState state, WgTunnelStateMachine.Snapshot snap) {
        if (state == null || snap == null) {
            return;
        }
        state.connecting = snap.phase == WgTunnelStateMachine.Phase.CONNECTING
                || snap.phase == WgTunnelStateMachine.Phase.SWITCHING
                || snap.phase == WgTunnelStateMachine.Phase.PROVISIONING
                || snap.phase == WgTunnelStateMachine.Phase.CANCELLING;
        state.generatingWarp = snap.phase == WgTunnelStateMachine.Phase.PROVISIONING;
        state.switchingTargetName = snap.targetProfileName;
        state.observedActiveNoHsAtMs = snap.observedActiveNoHsAtMs;
        if (snap.verifyPhase == WgTunnelStateMachine.VerifyPhase.LOADING) {
            state.verifyState = VerifyUiState.LOADING;
        } else if (snap.verifyPhase == WgTunnelStateMachine.VerifyPhase.SUCCESS) {
            state.verifyState = VerifyUiState.SUCCESS;
        } else if (snap.verifyPhase == WgTunnelStateMachine.VerifyPhase.ERROR) {
            state.verifyState = VerifyUiState.ERROR;
        } else {
            state.verifyState = VerifyUiState.IDLE;
        }
        state.verifyResult = snap.verifyResult;
        state.lastVerifyError = snap.lastVerifyError;
    }

    private static void showOneShotNoticeToast(Context ctx, String lang, WgTunnelStateMachine.Snapshot notice) {
        if (ctx == null || notice == null) {
            return;
        }
        String text = null;
        switch (notice.noticeKind) {
            case CONNECTED:
                text = WgStrings.toastConnected(lang, notice.noticePort);
                break;
            case SWITCHED:
                text = WgStrings.toastSwitchedProfile(lang, notice.noticeName, notice.noticePort);
                break;
            case QUICK_WARP:
                text = WgStrings.toastQuickWarpConnected(lang, notice.noticeCreatedNew, notice.noticePort);
                break;
            case AWG_RECOVERED:
                text = WgStrings.toastAwgRecovered(lang, notice.noticePort);
                break;
            case DISCONNECTED:
                text = WgStrings.toastDisconnected(lang);
                break;
            case CANCELLED:
                text = WgStrings.toastConnectCancelled(lang);
                break;
            case NONE:
            default:
                break;
        }
        if (text != null && !text.isEmpty()) {
            Toast.makeText(ctx, text, Toast.LENGTH_SHORT).show();
        }
    }

    private static View buildDialogContent(
            final Context ctx,
            final ClassLoader telegramClassLoader,
            final String moduleApkPath,
            final Handler mainHandler,
            final AlertDialog dialog,
            final DialogSessionState state,
            final String lang,
            final WgTheme theme,
            final Runnable[] latestStatsRefreshRef,
            final Runnable rebuildUi
    ) {
        final boolean isRtl = WgStrings.isRtl(lang);
        LinearLayout root = new LinearLayout(ctx);
        root.setOrientation(LinearLayout.VERTICAL);

        int padH = WgTheme.dp(ctx, 16);

        // 1. Clean Minimal Top Bar (Title on start, Theme + Language text buttons on end; zero icons/stickers)
        LinearLayout header = new LinearLayout(ctx);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(padH, WgTheme.dp(ctx, 12), padH, WgTheme.dp(ctx, 10));

        TextView titleView = new TextView(ctx);
        applyProseTextStyle(titleView, isRtl, theme.textPrimary, 16.5f, true);
        titleView.setText(WgStrings.appTitle(lang));
        header.addView(titleView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button themeBtn = createChipButton(ctx, WgStrings.themeToggleLabel(lang, theme.isDark), theme, false);
        LinearLayout.LayoutParams themeBtnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        setMarginStartCompat(themeBtnLp, WgTheme.dp(ctx, 6), isRtl);
        header.addView(themeBtn, themeBtnLp);

        Button langBtn = createChipButton(ctx, WgStrings.langChipLabel(lang), theme, false);
        LinearLayout.LayoutParams langBtnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        setMarginStartCompat(langBtnLp, WgTheme.dp(ctx, 6), isRtl);
        header.addView(langBtn, langBtnLp);

        root.addView(header, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        root.addView(createDivider(ctx, theme));

        // 2. Scrollable Main Body
        final ScrollView scrollView = new ScrollView(ctx);
        scrollView.setFillViewport(true);

        LinearLayout body = new LinearLayout(ctx);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(padH, WgTheme.dp(ctx, 14), padH, WgTheme.dp(ctx, 14));
        scrollView.addView(body, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));
        root.addView(scrollView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
        ));

        LinearLayout approvalBanner = WgDialogModals.createInDialogPendingApprovalBannerIfNeeded(
                ctx, lang, theme, dialog::dismiss
        );
        if (approvalBanner != null) {
            body.addView(approvalBanner, createCardMarginParams(ctx, 10));
        }

        LinearLayout conflictBanner = WgSpeedBooster.createConflictBannerIfNeeded(ctx, lang, theme, rebuildUi);
        if (conflictBanner != null) {
            body.addView(conflictBanner, createCardMarginParams(ctx, 10));
        }

        // 2A. Focal Point Card: Status, Live UAPI Traffic, Connect/Disconnect & Route Verification
        final LinearLayout statusCard = new LinearLayout(ctx);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackground(WgTheme.cardBackground(ctx, theme.surfaceCard, theme.borderSubtle, 12f));
        int cardPad = WgTheme.dp(ctx, 14);
        statusCard.setPadding(cardPad, WgTheme.dp(ctx, 13), cardPad, WgTheme.dp(ctx, 13));
        body.addView(statusCard, createCardMarginParams(ctx, 10));

        LinearLayout statusHeaderRow = new LinearLayout(ctx);
        statusHeaderRow.setOrientation(LinearLayout.HORIZONTAL);
        statusHeaderRow.setGravity(Gravity.CENTER_VERTICAL);

        final View statusDot = new View(ctx);
        int dotPx = WgTheme.dp(ctx, 8);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dotPx, dotPx);
        setMarginEndCompat(dotLp, WgTheme.dp(ctx, 9), isRtl);
        statusHeaderRow.addView(statusDot, dotLp);

        final TextView statusHeadline = new TextView(ctx);
        statusHeadline.setContentDescription("wgplus_dlg_status_headline");
        applyProseTextStyle(statusHeadline, isRtl, theme.textPrimary, 14.5f, true);
        statusHeaderRow.addView(statusHeadline, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusCard.addView(statusHeaderRow);

        final TextView statusSubline = new TextView(ctx);
        applyProseTextStyle(statusSubline, isRtl, theme.textSecondary, 12.5f, false);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        subLp.topMargin = WgTheme.dp(ctx, 5);
        statusCard.addView(statusSubline, subLp);

        final boolean hasConfiguredAtRender = WireGuardManager.hasAnyConfiguredProfile(ctx);

        LinearLayout actionRow = new LinearLayout(ctx);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams actionRowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        actionRowLp.topMargin = WgTheme.dp(ctx, 12);

        // Single accentPrimary CTA rule: promote 1-Tap Free WARP when no configured profile exists;
        // otherwise Connect holds the single accentPrimary role.
        final Button connectBtn = hasConfiguredAtRender
                ? createPrimaryAccentButton(ctx, WgStrings.connectPrimaryBtn(lang), theme)
                : createSecondaryButton(ctx, WgStrings.connectPrimaryBtn(lang), theme);
        connectBtn.setContentDescription("wgplus_dlg_btn_connect");
        final Button disconnectBtn = createDisconnectButton(ctx, WgStrings.disconnectBtn(lang), theme);
        disconnectBtn.setContentDescription("wgplus_dlg_btn_disconnect");

        final LinearLayout.LayoutParams connLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        setMarginEndCompat(connLp, 0, isRtl);
        final LinearLayout.LayoutParams discLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        disconnectBtn.setVisibility(View.GONE);

        actionRow.addView(connectBtn, connLp);
        actionRow.addView(disconnectBtn, discLp);
        statusCard.addView(actionRow, actionRowLp);

        final Button quickWarpBtn = hasConfiguredAtRender
                ? createSecondaryButton(ctx, WgStrings.quickWarpBtn(lang, state.generatingWarp), theme)
                : createPrimaryAccentButton(ctx, WgStrings.quickWarpBtn(lang, state.generatingWarp), theme);
        quickWarpBtn.setContentDescription("wgplus_dlg_btn_quick_warp");
        LinearLayout.LayoutParams quickWarpLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        quickWarpLp.topMargin = WgTheme.dp(ctx, 8);
        statusCard.addView(quickWarpBtn, quickWarpLp);

        final LinearLayout recoveryBox = new LinearLayout(ctx);
        recoveryBox.setOrientation(LinearLayout.VERTICAL);
        recoveryBox.setBackground(WgTheme.cardBackground(ctx, theme.pendingBg, theme.pendingBorder, 8f));
        int recPad = WgTheme.dp(ctx, 10);
        recoveryBox.setPadding(recPad, recPad, recPad, recPad);
        recoveryBox.setVisibility(View.GONE);
        LinearLayout.LayoutParams recoveryBoxLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        recoveryBoxLp.topMargin = WgTheme.dp(ctx, 8);

        TextView recoveryHint = new TextView(ctx);
        applyProseTextStyle(recoveryHint, isRtl, theme.pendingText, 12.2f, false);
        recoveryHint.setText(WgStrings.statusStalledHint(lang));
        recoveryBox.addView(recoveryHint, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        final Button recoveryAwgBtn = createSecondaryButton(ctx, WgStrings.recoverAwgBtn(lang), theme);
        recoveryAwgBtn.setContentDescription("wgplus_dlg_btn_recover_awg");
        LinearLayout.LayoutParams recAwgLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        recAwgLp.topMargin = WgTheme.dp(ctx, 8);
        recoveryBox.addView(recoveryAwgBtn, recAwgLp);

        final Button recoveryWarpBtn = createSecondaryButton(ctx, WgStrings.recoverWarpBtn(lang), theme);
        recoveryWarpBtn.setContentDescription("wgplus_dlg_btn_recover_warp");
        LinearLayout.LayoutParams recWarpLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        recWarpLp.topMargin = WgTheme.dp(ctx, 6);
        recoveryBox.addView(recoveryWarpBtn, recWarpLp);
        statusCard.addView(recoveryBox, recoveryBoxLp);

        final Button verifyBtn = createSecondaryButton(ctx, WgStrings.verifyBtnLabel(lang), theme);
        verifyBtn.setContentDescription("wgplus_dlg_btn_verify");
        LinearLayout.LayoutParams verifyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        verifyLp.topMargin = WgTheme.dp(ctx, 8);
        statusCard.addView(verifyBtn, verifyLp);

        final LinearLayout telemetryBox = new LinearLayout(ctx);
        telemetryBox.setOrientation(LinearLayout.VERTICAL);
        telemetryBox.setPadding(WgTheme.dp(ctx, 12), WgTheme.dp(ctx, 10), WgTheme.dp(ctx, 12), WgTheme.dp(ctx, 10));
        LinearLayout.LayoutParams telemetryLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        telemetryLp.topMargin = WgTheme.dp(ctx, 8);
        statusCard.addView(telemetryBox, telemetryLp);

        // 2B. Routing, Protection & Battery Preferences Card
        LinearLayout optionsCard = new LinearLayout(ctx);
        optionsCard.setOrientation(LinearLayout.VERTICAL);
        optionsCard.setBackground(WgTheme.cardBackground(ctx, theme.surfaceCard, theme.borderSubtle, 12f));
        optionsCard.setPadding(cardPad, WgTheme.dp(ctx, 6), cardPad, WgTheme.dp(ctx, 10));
        body.addView(optionsCard, createCardMarginParams(ctx, 10));

        final Switch routeCallsSwitch = new Switch(ctx);
        routeCallsSwitch.setChecked(state.draft.routeCalls);
        optionsCard.addView(createSwitchRow(ctx, WgStrings.routeCallsLabel(lang), routeCallsSwitch, isRtl, theme));
        optionsCard.addView(createDivider(ctx, theme));

        final Switch autoStartSwitch = new Switch(ctx);
        autoStartSwitch.setChecked(state.draft.enabled);
        optionsCard.addView(createSwitchRow(ctx, WgStrings.autoStartLabel(lang), autoStartSwitch, isRtl, theme));
        optionsCard.addView(createDivider(ctx, theme));

        final Switch killSwitchToggle = new Switch(ctx);
        killSwitchToggle.setChecked(WireGuardManager.isKillSwitchEnabled(ctx));
        optionsCard.addView(createSwitchRow(ctx, WgStrings.killSwitchLabel(lang), killSwitchToggle, isRtl, theme));
        optionsCard.addView(createDivider(ctx, theme));

        final Switch autoFailoverToggle = new Switch(ctx);
        autoFailoverToggle.setChecked(WireGuardManager.isAutoFailoverEnabled(ctx));
        optionsCard.addView(createSwitchRow(ctx, WgStrings.autoFailoverLabel(lang), autoFailoverToggle, isRtl, theme));

        Button netBatteryToggleBtn = createSecondaryButton(
                ctx,
                WgStrings.networkBatteryToggleBtn(lang, state.networkOptionsExpanded),
                theme
        );
        LinearLayout.LayoutParams nbBtnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        nbBtnLp.topMargin = WgTheme.dp(ctx, 6);
        optionsCard.addView(netBatteryToggleBtn, nbBtnLp);

        final Switch dohToggle = new Switch(ctx);
        dohToggle.setChecked(WireGuardManager.isDohEnabled(ctx));
        final Switch smartKeepaliveToggle = new Switch(ctx);
        smartKeepaliveToggle.setChecked(WireGuardManager.isSmartKeepaliveEnabled(ctx));

        // Pre-create editor inputs (including AmneziaWG fields) so captureDraftInputs works from any action
        final WgDialogWidgets.EditorForm editorForm = new WgDialogWidgets.EditorForm(ctx, state, lang, theme);
        editorForm.attachDirtyListener(() -> state.draftDirty = true);
        final Runnable captureDraftInputs = () -> state.draft = editorForm.captureInto(
                state.draft,
                autoStartSwitch.isChecked(),
                routeCallsSwitch.isChecked()
        );
        final Runnable saveDraftIfDirty = () -> {
            if (state.draftDirty) {
                captureDraftInputs.run();
                WireGuardManager.saveConfig(ctx, state.draft);
                state.draftDirty = false;
            }
        };

        final Runnable[] reconnectLiveRef = new Runnable[1];
        if (state.networkOptionsExpanded) {
            LinearLayout nbBox = new LinearLayout(ctx);
            nbBox.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams nbBoxLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            nbBoxLp.topMargin = WgTheme.dp(ctx, 6);
            nbBox.addView(createDivider(ctx, theme));
            nbBox.addView(createSwitchRow(ctx, WgStrings.encryptedDohLabel(lang), dohToggle, isRtl, theme));
            nbBox.addView(createDivider(ctx, theme));
            nbBox.addView(createSwitchRow(ctx, WgStrings.smartKeepaliveLabel(lang), smartKeepaliveToggle, isRtl, theme));
            WgSpeedBooster.appendSpeedAndCloudflareControls(
                    ctx,
                    nbBox,
                    state.draft,
                    lang,
                    theme,
                    new WgSpeedBooster.DraftControlBridge() {
                        @Override
                        public WireGuardManager.TunnelConfig captureFreshDraft() {
                            captureDraftInputs.run();
                            return state.draft;
                        }

                        @Override
                        public void applyDraftChange(WireGuardManager.TunnelConfig updated, boolean reconnectIfRunning) {
                            if (updated != null) {
                                state.draft = updated;
                            }
                            WireGuardManager.saveConfig(ctx, state.draft);
                            WgTunnelStateMachine.Snapshot cur = WgTunnelStateMachine.getSnapshot();
                            if (reconnectIfRunning
                                    && !cur.isBusy()
                                    && state.draft.hasPeerConfigured()
                                    && cur.phase == WgTunnelStateMachine.Phase.CONNECTED
                                    && reconnectLiveRef[0] != null) {
                                WireGuardManager.selectProfile(ctx, state.draft.id);
                                reconnectLiveRef[0].run();
                            } else {
                                rebuildUi.run();
                            }
                        }

                        @Override
                        public void applyDraftOptionInPlace(
                                WireGuardManager.TunnelConfig updated,
                                boolean reconnectIfRunning,
                                final Runnable onReconnectedMain
                        ) {
                            if (updated != null) {
                                state.draft = updated;
                            }
                            WireGuardManager.saveConfig(ctx, state.draft);
                            WgTunnelStateMachine.Snapshot cur = WgTunnelStateMachine.getSnapshot();
                            if (reconnectIfRunning
                                    && !cur.isBusy()
                                    && state.draft.hasPeerConfigured()
                                    && cur.phase == WgTunnelStateMachine.Phase.CONNECTED
                                    && state.draft.id != null) {
                                WgTunnelStateMachine.startConnect(ctx, moduleApkPath, telegramClassLoader, state.draft, true, true);
                                if (onReconnectedMain != null) {
                                    mainHandler.postDelayed(onReconnectedMain, 450L);
                                }
                            }
                        }
                    }
            );
            final boolean inModuleForClean = "org.telegram.wgplus.module".equals(ctx.getPackageName());
            Button cleanCacheDlgBtn = createSecondaryButton(
                    ctx,
                    inModuleForClean ? WgStrings.cleanAllClientsCacheBtn(lang, false) : WgStrings.cleanHostCacheBtn(lang, false),
                    theme
            );
            cleanCacheDlgBtn.setContentDescription("wgplus_dlg_btn_clean_cache");
            cleanCacheDlgBtn.setOnClickListener(v -> {
                cleanCacheDlgBtn.setEnabled(false);
                cleanCacheDlgBtn.setText(
                        inModuleForClean ? WgStrings.cleanAllClientsCacheBtn(lang, true) : WgStrings.cleanHostCacheBtn(lang, true)
                );
                new Thread(() -> {
                    if (inModuleForClean) {
                        ModuleHygieneManager.EcosystemHygieneReport rep =
                                ModuleHygieneManager.cleanCompanionAndAllLinkedClientsSafely(ctx);
                        mainHandler.post(() -> {
                            Toast.makeText(
                                    ctx,
                                    WgStrings.toastEcosystemCacheCleaned(lang, rep.freedBytes, rep.filesDeleted, rep.clientsTargeted),
                                    Toast.LENGTH_SHORT
                            ).show();
                            rebuildUi.run();
                        });
                    } else {
                        ModuleHygieneManager.HygieneReport report = ModuleHygieneManager.cleanHostAppOnlySafely(ctx);
                        mainHandler.post(() -> {
                            Toast.makeText(
                                    ctx,
                                    WgStrings.toastCacheCleaned(lang, report.freedBytes, report.filesDeleted),
                                    Toast.LENGTH_SHORT
                            ).show();
                            rebuildUi.run();
                        });
                    }
                }, "wg-plus-dlg-hygiene").start();
            });
            LinearLayout.LayoutParams ccDlgLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            ccDlgLp.topMargin = WgTheme.dp(ctx, 8);
            nbBox.addView(cleanCacheDlgBtn, ccDlgLp);
            optionsCard.addView(nbBox, nbBoxLp);
        }

        // 2C. Saved Profiles, Multi-Server Ping, QR Image Import & Backup Card
        final List<WireGuardManager.TunnelConfig> allProfiles = WireGuardManager.loadProfiles(ctx);
        final WgTunnelStateMachine.Snapshot renderSnap = WgTunnelStateMachine.getSnapshot();
        syncDialogSessionFromSnapshot(state, renderSnap);
        final boolean isRunningAtRender = renderSnap.phase == WgTunnelStateMachine.Phase.CONNECTED && renderSnap.activePort > 0;
        final String connectedIdAtRender = renderSnap.connectedProfileId;

        LinearLayout profilesCard = new LinearLayout(ctx);
        profilesCard.setOrientation(LinearLayout.VERTICAL);
        profilesCard.setBackground(WgTheme.cardBackground(ctx, theme.surfaceCard, theme.borderSubtle, 12f));
        profilesCard.setPadding(cardPad, WgTheme.dp(ctx, 12), cardPad, WgTheme.dp(ctx, 12));
        body.addView(profilesCard, createCardMarginParams(ctx, 10));

        LinearLayout profilesHeaderRow = new LinearLayout(ctx);
        profilesHeaderRow.setOrientation(LinearLayout.HORIZONTAL);
        profilesHeaderRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView profilesHeading = new TextView(ctx);
        applyProseTextStyle(profilesHeading, isRtl, theme.textPrimary, 13.5f, true);
        profilesHeading.setText(WgStrings.profilesSectionCountLabel(lang, allProfiles.size()));
        profilesHeaderRow.addView(profilesHeading, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        final Button pingFastestBtn = createChipButton(
                ctx,
                WgStrings.pingFastestBtn(lang, state.pingingAll),
                theme,
                false
        );
        pingFastestBtn.setEnabled(!state.pingingAll && !state.connecting);
        LinearLayout.LayoutParams pfBtnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        setMarginStartCompat(pfBtnLp, WgTheme.dp(ctx, 8), isRtl);
        profilesHeaderRow.addView(pingFastestBtn, pfBtnLp);
        profilesCard.addView(profilesHeaderRow);

        TextView profilesHint = new TextView(ctx);
        applyProseTextStyle(profilesHint, isRtl, theme.textSecondary, 12f, false);
        profilesHint.setText(WgStrings.profileTapHint(lang));
        LinearLayout.LayoutParams pHintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        pHintLp.topMargin = WgTheme.dp(ctx, 4);
        profilesCard.addView(profilesHint, pHintLp);

        // Row 1 Toolbar: New / Import file / Paste
        LinearLayout profileToolbar1 = new LinearLayout(ctx);
        profileToolbar1.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams toolbarLp1 = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        toolbarLp1.topMargin = WgTheme.dp(ctx, 10);

        Button newProfileBtn = createChipButton(ctx, WgStrings.newProfileBtn(lang), theme, false);
        Button importFileBtn = createChipButton(ctx, WgStrings.importFileBtn(lang), theme, false);
        Button pasteClipBtn = createChipButton(ctx, WgStrings.importClipboardBtn(lang), theme, false);

        LinearLayout.LayoutParams tb1a = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        setMarginEndCompat(tb1a, WgTheme.dp(ctx, 6), isRtl);
        LinearLayout.LayoutParams tb1b = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.05f);
        setMarginEndCompat(tb1b, WgTheme.dp(ctx, 6), isRtl);
        LinearLayout.LayoutParams tb1c = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f);

        profileToolbar1.addView(newProfileBtn, tb1a);
        profileToolbar1.addView(importFileBtn, tb1b);
        profileToolbar1.addView(pasteClipBtn, tb1c);
        profilesCard.addView(profileToolbar1, toolbarLp1);

        // Row 2 Toolbar: QR image / Backup all / Restore
        LinearLayout profileToolbar2 = new LinearLayout(ctx);
        profileToolbar2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams toolbarLp2 = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        toolbarLp2.topMargin = WgTheme.dp(ctx, 6);
        toolbarLp2.bottomMargin = WgTheme.dp(ctx, 10);

        Button importQrBtn = createChipButton(ctx, WgStrings.importQrImageBtn(lang), theme, false);
        Button backupAllBtn = createChipButton(ctx, WgStrings.exportBackupBtn(lang), theme, false);
        Button restoreAllBtn = createChipButton(ctx, WgStrings.restoreBackupBtn(lang), theme, false);

        LinearLayout.LayoutParams tb2a = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        setMarginEndCompat(tb2a, WgTheme.dp(ctx, 6), isRtl);
        LinearLayout.LayoutParams tb2b = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.05f);
        setMarginEndCompat(tb2b, WgTheme.dp(ctx, 6), isRtl);
        LinearLayout.LayoutParams tb2c = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f);

        profileToolbar2.addView(importQrBtn, tb2a);
        profileToolbar2.addView(backupAllBtn, tb2b);
        profileToolbar2.addView(restoreAllBtn, tb2c);
        profilesCard.addView(profileToolbar2, toolbarLp2);

        final Button newWarpBtn = createSecondaryButton(ctx, WgStrings.newWarpChipBtn(lang), theme);
        newWarpBtn.setEnabled(!state.generatingWarp && !state.connecting);
        LinearLayout.LayoutParams nwBtnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        nwBtnLp.bottomMargin = WgTheme.dp(ctx, 8);
        profilesCard.addView(newWarpBtn, nwBtnLp);

        final LinearLayout profilesListContainer = new LinearLayout(ctx);
        profilesListContainer.setOrientation(LinearLayout.VERTICAL);
        profilesCard.addView(profilesListContainer, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        // 2D. Progressive-Disclosure Server Configuration, Auto-MTU, AmneziaWG & QR Export Section
        final LinearLayout configCard = new LinearLayout(ctx);
        configCard.setOrientation(LinearLayout.VERTICAL);
        configCard.setBackground(WgTheme.cardBackground(ctx, theme.surfaceCard, theme.borderSubtle, 12f));
        configCard.setPadding(cardPad, WgTheme.dp(ctx, 10), cardPad, WgTheme.dp(ctx, 10));
        body.addView(configCard, createCardMarginParams(ctx, 4));

        Button toggleConfigBtn = createSecondaryButton(
                ctx,
                WgStrings.configSummaryEditRow(lang, state.configExpanded, state.draft.summaryLabel()),
                theme
        );
        configCard.addView(toggleConfigBtn, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        if (state.configExpanded) {
            editorForm.appendExpandedView(
                    ctx,
                    telegramClassLoader,
                    moduleApkPath,
                    mainHandler,
                    configCard,
                    state,
                    lang,
                    theme,
                    captureDraftInputs,
                    rebuildUi
            );
        }

        // 3. Clean Footer with Close button
        root.addView(createDivider(ctx, theme));

        LinearLayout footer = new LinearLayout(ctx);
        footer.setOrientation(LinearLayout.VERTICAL);
        footer.setBackgroundColor(theme.surfaceFooter);
        footer.setPadding(padH, WgTheme.dp(ctx, 10), padH, WgTheme.dp(ctx, 10));

        Button channelBtn = createSecondaryButton(ctx, WgStrings.officialChannelBtn(lang), theme);
        channelBtn.setContentDescription("wgplus_dlg_channel");
        channelBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            WireGuardManager.openOfficialChannel(ctx, dialog::dismiss);
        });
        LinearLayout.LayoutParams chBtnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        chBtnLp.bottomMargin = WgTheme.dp(ctx, 8);
        footer.addView(channelBtn, chBtnLp);

        LinearLayout footerBtnRow = new LinearLayout(ctx);
        footerBtnRow.setOrientation(LinearLayout.HORIZONTAL);

        Button diagBtn = createSecondaryButton(ctx, WgStrings.diagnosticsBtn(lang), theme);
        diagBtn.setOnClickListener(v -> showDiagnosticsModal(ctx, moduleApkPath, lang, theme));
        LinearLayout.LayoutParams dBtnLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        setMarginEndCompat(dBtnLp, WgTheme.dp(ctx, 8), isRtl);

        Button closeBtn = createSecondaryButton(ctx, WgStrings.closeBtn(lang), theme);
        closeBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            dialog.dismiss();
        });
        footerBtnRow.addView(diagBtn, dBtnLp);
        footerBtnRow.addView(closeBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        footer.addView(footerBtnRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));
        String dlgVer = WgStrings.VERSION_LABEL;
        try {
            dlgVer = ctx.getPackageManager().getPackageInfo("org.telegram.wgplus.module", 0).versionName;
        } catch (Throwable ignored) {
        }
        TextView dlgVerView = new TextView(ctx);
        dlgVerView.setText("WireGuard Plus \u00B7 v" + dlgVer);
        dlgVerView.setTextColor(theme.textSecondary);
        dlgVerView.setTextSize(11f);
        dlgVerView.setTypeface(Typeface.MONOSPACE);
        dlgVerView.setAlpha(0.65f);
        dlgVerView.setGravity(Gravity.CENTER);
        dlgVerView.setPadding(0, WgTheme.dp(ctx, 8), 0, 0);
        footer.addView(dlgVerView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        ));
        root.addView(footer);

        // Live status + UAPI telemetry renderer (purely renders WgTunnelStateMachine.Snapshot; zero Main-Looper IPC)
        final Runnable refreshStatusVisuals = () -> {
            WgTunnelStateMachine.Snapshot snap = WgTunnelStateMachine.getSnapshot();
            syncDialogSessionFromSnapshot(state, snap);
            boolean active = snap.phase == WgTunnelStateMachine.Phase.CONNECTED && snap.activePort > 0;
            boolean sharedObserved = active && snap.sharedObserved;
            boolean guarded = snap.phase == WgTunnelStateMachine.Phase.KILL_SWITCH_GUARDED
                    || (!active && snap.killSwitchGuarded);
            int port = active ? snap.activePort : 0;
            String connectedName = !snap.connectedProfileName.isEmpty()
                    ? snap.connectedProfileName
                    : state.draft.name;
            boolean viewingDifferentFromConnected = active
                    && !snap.connectedProfileId.isEmpty()
                    && !snap.connectedProfileId.equals(state.draft.id);

            boolean showDisconnect = false;
            boolean disconnectEnabled = false;
            String disconnectText = WgStrings.disconnectBtn(lang);

            if (snap.phase == WgTunnelStateMachine.Phase.CANCELLING) {
                statusDot.setBackground(WgTheme.statusDot(ctx, theme.pendingDot));
                statusHeadline.setText(WgStrings.statusCancelling(lang));
                statusHeadline.setTextColor(theme.pendingText);
                statusSubline.setText(WgStrings.verifyLoadingBody(lang));
                recoveryBox.setVisibility(View.GONE);
                connectBtn.setEnabled(false);
                connectBtn.setText(WgStrings.connectingBtn(lang));
                quickWarpBtn.setEnabled(false);
                quickWarpBtn.setText(WgStrings.quickWarpBtn(lang, false));
                showDisconnect = true;
                disconnectEnabled = false;
                disconnectText = WgStrings.cancellingBtn(lang);
            } else if (snap.phase == WgTunnelStateMachine.Phase.PROVISIONING) {
                statusDot.setBackground(WgTheme.statusDot(ctx, theme.pendingDot));
                statusHeadline.setText(WgStrings.statusGeneratingWarp(lang));
                statusHeadline.setTextColor(theme.pendingText);
                statusSubline.setText(WgStrings.verifyLoadingBody(lang));
                recoveryBox.setVisibility(View.GONE);
                connectBtn.setEnabled(false);
                quickWarpBtn.setEnabled(false);
                quickWarpBtn.setText(WgStrings.quickWarpBtn(lang, true));
                showDisconnect = true;
                disconnectEnabled = true;
                disconnectText = WgStrings.cancelConnectBtn(lang);
            } else if (snap.phase == WgTunnelStateMachine.Phase.CONNECTING
                    || snap.phase == WgTunnelStateMachine.Phase.SWITCHING) {
                statusDot.setBackground(WgTheme.statusDot(ctx, theme.pendingDot));
                statusHeadline.setText(!snap.targetProfileName.isEmpty() && snap.phase == WgTunnelStateMachine.Phase.SWITCHING
                        ? WgStrings.statusSwitchingTo(lang, snap.targetProfileName)
                        : WgStrings.statusConnecting(lang));
                statusHeadline.setTextColor(theme.pendingText);
                statusSubline.setText(WgStrings.verifyLoadingBody(lang));
                recoveryBox.setVisibility(View.GONE);
                connectBtn.setEnabled(false);
                connectBtn.setText(WgStrings.connectingBtn(lang));
                quickWarpBtn.setEnabled(false);
                quickWarpBtn.setText(WgStrings.quickWarpBtn(lang, false));
                showDisconnect = true;
                disconnectEnabled = true;
                disconnectText = WgStrings.cancelConnectBtn(lang);
            } else if (active && port > 0) {
                showDisconnect = true;
                disconnectEnabled = true;
                disconnectText = WgStrings.disconnectBtn(lang);
                long hsSec = snap.handshakeSec;
                boolean recentHs = snap.handshakeHealthy;
                if (recentHs) {
                    statusDot.setBackground(WgTheme.statusDot(ctx, theme.activeDot));
                    statusHeadline.setText(WgStrings.statusActiveWithProfile(lang, connectedName, port));
                    statusHeadline.setTextColor(theme.activeText);
                    statusSubline.setText(sharedObserved
                            ? WgStrings.sharedTunnelActiveSubline(lang, port)
                            : WgStrings.liveStatsLine(lang, snap.rxBytes, snap.txBytes, hsSec));
                    recoveryBox.setVisibility(View.GONE);
                } else {
                    long elapsedMs = snap.observedActiveNoHsAtMs > 0L
                            ? Math.max(0L, SystemClock.elapsedRealtime() - snap.observedActiveNoHsAtMs)
                            : 0L;
                    boolean stalled = elapsedMs >= 10_000L;

                    statusDot.setBackground(WgTheme.statusDot(ctx, theme.pendingDot));
                    statusHeadline.setText(stalled
                            ? WgStrings.statusStalledWithProfile(lang, connectedName)
                            : WgStrings.statusAwaitingHandshakeWithProfile(lang, connectedName));
                    statusHeadline.setTextColor(theme.pendingText);
                    statusSubline.setText(stalled
                            ? WgStrings.statusStalledHint(lang)
                            : (sharedObserved
                            ? WgStrings.sharedTunnelActiveSubline(lang, port)
                            : WgStrings.liveStatsLine(lang, snap.rxBytes, snap.txBytes, hsSec)));
                    recoveryBox.setVisibility(stalled ? View.VISIBLE : View.GONE);
                }
                connectBtn.setEnabled(true);
                connectBtn.setText(viewingDifferentFromConnected
                        ? WgStrings.switchToProfileBtn(lang)
                        : WgStrings.reconnectPrimaryBtn(lang));
                quickWarpBtn.setEnabled(true);
                quickWarpBtn.setText(WgStrings.quickWarpBtn(lang, false));
            } else if (guarded) {
                statusDot.setBackground(WgTheme.statusDot(ctx, theme.pendingDot));
                statusHeadline.setText(WgStrings.statusKillSwitchGuarded(lang, state.draft.name));
                statusHeadline.setTextColor(theme.pendingText);
                statusSubline.setText(WgStrings.statusKillSwitchSubline(lang));
                recoveryBox.setVisibility(View.GONE);
                connectBtn.setEnabled(true);
                connectBtn.setText(WgStrings.connectPrimaryBtn(lang));
                quickWarpBtn.setEnabled(true);
                quickWarpBtn.setText(WgStrings.quickWarpBtn(lang, false));
            } else {
                statusDot.setBackground(WgTheme.statusDot(ctx, theme.stoppedDot));
                statusHeadline.setText(WgStrings.statusStoppedWithProfile(lang, state.draft.name));
                statusHeadline.setTextColor(theme.stoppedText);
                statusSubline.setText(WgStrings.statusEmptyHint(lang));
                recoveryBox.setVisibility(View.GONE);
                connectBtn.setEnabled(true);
                connectBtn.setText(WgStrings.connectPrimaryBtn(lang));
                quickWarpBtn.setEnabled(true);
                quickWarpBtn.setText(WgStrings.quickWarpBtn(lang, false));
            }

            if (showDisconnect) {
                disconnectBtn.setVisibility(View.VISIBLE);
                disconnectBtn.setEnabled(disconnectEnabled);
                disconnectBtn.setText(disconnectText);
                setMarginEndCompat(connLp, WgTheme.dp(ctx, 8), isRtl);
            } else {
                disconnectBtn.setVisibility(View.GONE);
                disconnectBtn.setEnabled(false);
                disconnectText = WgStrings.disconnectBtn(lang);
                disconnectBtn.setText(disconnectText);
                setMarginEndCompat(connLp, 0, isRtl);
            }
            connectBtn.setLayoutParams(connLp);
            disconnectBtn.setLayoutParams(discLp);

            renderTelemetryBox(ctx, telemetryBox, verifyBtn, state, routeCallsSwitch.isChecked(), lang, theme);
        };

        final Runnable triggerVerification = () -> {
            WgTunnelStateMachine.triggerVerificationAsync(ctx, moduleApkPath);
            scrollView.post(() -> scrollView.smoothScrollTo(0, 0));
        };

        final Runnable connectOrSwitchSelectedProfile = () -> {
            final boolean wasRunningBefore = WgTunnelStateMachine.getSnapshot().phase == WgTunnelStateMachine.Phase.CONNECTED;
            scrollView.post(() -> scrollView.smoothScrollTo(0, 0));
            WgTunnelStateMachine.startConnect(ctx, moduleApkPath, telegramClassLoader, state.draft, wasRunningBefore, false);
        };
        reconnectLiveRef[0] = connectOrSwitchSelectedProfile;

        // Populate interactive vertical profile rows
        boolean compactRowActions = shouldUseSplitColumns(ctx);
        for (int i = 0; i < allProfiles.size(); i++) {
            final WireGuardManager.TunnelConfig item = allProfiles.get(i);
            final boolean isConnectedRow = isRunningAtRender && item.id.equals(connectedIdAtRender);
            final boolean isSelectedRow = item.id.equals(state.draft.id);
            final String displayLabel = WgStrings.localizeProfileName(item.name, lang, i + 1);

            LinearLayout rowCard = new LinearLayout(ctx);
            rowCard.setOrientation(compactRowActions ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
            if (compactRowActions) {
                rowCard.setGravity(Gravity.CENTER_VERTICAL);
            }
            int rowFill = isConnectedRow ? theme.activeBg : theme.surfaceInput;
            int rowBorder = isConnectedRow
                    ? theme.activeBorder
                    : (isSelectedRow ? theme.accentPrimary : theme.borderSubtle);
            rowCard.setBackground(WgTheme.cardBackground(ctx, rowFill, rowBorder, 8f));
            int rPadH = WgTheme.dp(ctx, 10);
            int rPadV = WgTheme.dp(ctx, 8);
            rowCard.setPadding(rPadH, rPadV, rPadH, rPadV);

            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            if (i < allProfiles.size() - 1) {
                rowLp.bottomMargin = WgTheme.dp(ctx, 6);
            }

            LinearLayout infoArea = new LinearLayout(ctx);
            infoArea.setOrientation(LinearLayout.VERTICAL);
            infoArea.setClickable(true);
            infoArea.setFocusable(true);
            infoArea.setMinimumHeight(WgTheme.dp(ctx, 44));
            infoArea.setGravity(Gravity.CENTER_VERTICAL);
            infoArea.setPadding(WgTheme.dp(ctx, 4), WgTheme.dp(ctx, 2), WgTheme.dp(ctx, 4), WgTheme.dp(ctx, 2));
            infoArea.setBackground(WgTheme.interactiveBackground(
                    ctx,
                    Color.TRANSPARENT,
                    theme.surfaceSecondaryBtnPressed,
                    Color.TRANSPARENT,
                    theme.accentPrimary,
                    6f
            ));

            LinearLayout topLine = new LinearLayout(ctx);
            topLine.setOrientation(LinearLayout.HORIZONTAL);
            topLine.setGravity(Gravity.CENTER_VERTICAL);

            View pDot = new View(ctx);
            int pDotPx = WgTheme.dp(ctx, 8);
            int pDotColor = isConnectedRow
                    ? theme.activeDot
                    : (isSelectedRow ? theme.accentPrimary : theme.borderSubtle);
            pDot.setBackground(WgTheme.statusDot(ctx, pDotColor));
            LinearLayout.LayoutParams pDotLp = new LinearLayout.LayoutParams(pDotPx, pDotPx);
            setMarginEndCompat(pDotLp, WgTheme.dp(ctx, 8), isRtl);
            topLine.addView(pDot, pDotLp);

            TextView pNameView = new TextView(ctx);
            applyProseTextStyle(
                    pNameView,
                    isRtl,
                    isConnectedRow ? theme.activeText : theme.textPrimary,
                    13.5f,
                    true
            );
            pNameView.setSingleLine(true);
            pNameView.setEllipsize(TextUtils.TruncateAt.END);
            pNameView.setText(displayLabel);
            topLine.addView(pNameView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            // Status / Ping / Obfuscation clean text indicator
            StringBuilder metaTag = new StringBuilder();
            Integer cachedPing = WireGuardManager.getCachedPingMs(item.id);
            if (cachedPing != null) {
                metaTag.append(WgStrings.profilePingTag(lang, cachedPing));
            }
            if (item.hasAwgConfigured()) {
                if (metaTag.length() > 0) metaTag.append(" • ");
                metaTag.append(WgStrings.profileAwgTag(lang));
            } else if (isConnectedRow) {
                if (metaTag.length() > 0) metaTag.append(" • ");
                metaTag.append(WgStrings.profileConnectedTag(lang));
            } else if (isSelectedRow) {
                if (metaTag.length() > 0) metaTag.append(" • ");
                metaTag.append(WgStrings.profileSelectedTag(lang));
            }

            if (metaTag.length() > 0) {
                TextView stateTag = new TextView(ctx);
                int tagColor = (cachedPing != null && cachedPing == -1)
                        ? theme.stoppedText
                        : (isConnectedRow ? theme.activeText : theme.textSecondary);
                applyProseTextStyle(stateTag, isRtl, tagColor, 11.2f, true);
                stateTag.setText(metaTag.toString());
                LinearLayout.LayoutParams tagLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                );
                setMarginStartCompat(tagLp, WgTheme.dp(ctx, 6), isRtl);
                topLine.addView(stateTag, tagLp);
            }
            infoArea.addView(topLine);

            TextView pSubView = new TextView(ctx);
            String epTrim = item.endpoint == null ? "" : item.endpoint.trim();
            if (!epTrim.isEmpty()) {
                pSubView.setTextColor(theme.textSecondary);
                pSubView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
                pSubView.setTypeface(Typeface.MONOSPACE);
                pSubView.setGravity(isRtl ? Gravity.RIGHT : Gravity.LEFT);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                    pSubView.setTextDirection(View.TEXT_DIRECTION_LTR);
                }
                pSubView.setText(WgStrings.ltr(epTrim));
            } else {
                applyProseTextStyle(pSubView, isRtl, theme.textHint, 12f, false);
                pSubView.setText(WgStrings.profileEmptyEndpointHint(lang));
            }
            pSubView.setSingleLine(true);
            pSubView.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams pSubLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            pSubLp.topMargin = WgTheme.dp(ctx, 2);
            infoArea.addView(pSubView, pSubLp);

            infoArea.setOnClickListener(v -> {
                if (WgTunnelStateMachine.isBusy()) {
                    return;
                }
                saveDraftIfDirty.run();

                boolean wasAlreadySelected = item.id.equals(state.draft.id);
                state.draft = WireGuardManager.selectProfile(ctx, item.id);
                state.draftDirty = false;
                state.advancedExpanded = state.draft.hasAwgConfigured();

                if (!state.draft.hasPeerConfigured()) {
                    state.configExpanded = true;
                    state.scrollToEditorNextRender = true;
                    rebuildUi.run();
                    return;
                }

                WgTunnelStateMachine.Snapshot curSnap = WgTunnelStateMachine.getSnapshot();
                boolean currentlyRunning = curSnap.phase == WgTunnelStateMachine.Phase.CONNECTED && curSnap.activePort > 0;
                String liveConnId = curSnap.connectedProfileId;

                if (currentlyRunning && !item.id.equals(liveConnId)) {
                    connectOrSwitchSelectedProfile.run();
                } else if (!currentlyRunning && wasAlreadySelected) {
                    connectOrSwitchSelectedProfile.run();
                } else {
                    state.configExpanded = false;
                    WgTunnelStateMachine.resetVerifyState();
                    Toast.makeText(ctx, WgStrings.toastSelectedProfile(lang, displayLabel), Toast.LENGTH_SHORT).show();
                    rebuildUi.run();
                }
            });

            LinearLayout rowBtns = new LinearLayout(ctx);
            rowBtns.setOrientation(LinearLayout.HORIZONTAL);
            rowBtns.setGravity(Gravity.CENTER_VERTICAL);

            Button editRowBtn = createChipButton(ctx, WgStrings.editInlineBtn(lang), theme, false);
            Button delRowBtn = createDangerChipButton(ctx, WgStrings.deleteInlineBtn(lang), theme);
            editRowBtn.setEnabled(!renderSnap.isBusy());
            delRowBtn.setEnabled(!renderSnap.isBusy());

            editRowBtn.setOnClickListener(v -> {
                if (WgTunnelStateMachine.isBusy()) {
                    return;
                }
                saveDraftIfDirty.run();
                state.draft = WireGuardManager.selectProfile(ctx, item.id);
                state.draftDirty = false;
                state.configExpanded = true;
                state.advancedExpanded = state.draft.hasAwgConfigured();
                state.scrollToEditorNextRender = true;
                rebuildUi.run();
            });

            delRowBtn.setOnClickListener(v -> {
                if (WgTunnelStateMachine.isBusy()) {
                    return;
                }
                showDeleteConfirmDialog(
                        ctx,
                        displayLabel,
                        lang,
                        theme,
                        () -> {
                            if (WgTunnelStateMachine.isBusy()) {
                                return;
                            }
                            if (!item.id.equals(state.draft.id)) {
                                captureDraftInputs.run();
                                WireGuardManager.saveConfig(ctx, state.draft);
                            }
                            WgTunnelStateMachine.Snapshot delSnap = WgTunnelStateMachine.getSnapshot();
                            boolean deletingLiveConnected = delSnap.phase == WgTunnelStateMachine.Phase.CONNECTED
                                    && item.id.equals(delSnap.connectedProfileId);
                            state.draft = WireGuardManager.deleteProfile(ctx, item.id);
                            state.draftDirty = false;
                            state.configExpanded = !state.draft.hasPeerConfigured();
                            state.advancedExpanded = state.draft.hasAwgConfigured();
                            WgTunnelStateMachine.resetVerifyState();

                            if (deletingLiveConnected) {
                                WgTunnelStateMachine.disconnect(ctx, moduleApkPath, telegramClassLoader);
                            } else if (dialog.isShowing()) {
                                Toast.makeText(ctx, WgStrings.toastDeletedProfile(lang), Toast.LENGTH_SHORT).show();
                                rebuildUi.run();
                            }
                        }
                );
            });

            if (compactRowActions) {
                LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                );
                setMarginEndCompat(infoLp, WgTheme.dp(ctx, 8), isRtl);
                rowCard.addView(infoArea, infoLp);

                LinearLayout.LayoutParams eBtnLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                );
                setMarginEndCompat(eBtnLp, WgTheme.dp(ctx, 5), isRtl);
                rowBtns.addView(editRowBtn, eBtnLp);
                rowBtns.addView(delRowBtn);
                rowCard.addView(rowBtns);
            } else {
                rowCard.addView(infoArea, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                ));
                LinearLayout.LayoutParams rbWrapLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                );
                rbWrapLp.topMargin = WgTheme.dp(ctx, 6);
                LinearLayout.LayoutParams eBtnLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                );
                setMarginEndCompat(eBtnLp, WgTheme.dp(ctx, 6), isRtl);
                LinearLayout.LayoutParams delRowLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                );
                rowBtns.addView(editRowBtn, eBtnLp);
                rowBtns.addView(delRowBtn, delRowLp);
                rowCard.addView(rowBtns, rbWrapLp);
            }

            profilesListContainer.addView(rowCard, rowLp);
        }

        latestStatsRefreshRef[0] = refreshStatusVisuals;
        refreshStatusVisuals.run();

        if (state.scrollToEditorNextRender) {
            state.scrollToEditorNextRender = false;
            scrollView.post(() -> {
                scrollView.smoothScrollTo(0, configCard.getTop());
                editorForm.focusProfileName();
            });
        }

        // Toolbar & preference handlers
        themeBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            WireGuardManager.setDarkTheme(ctx, !theme.isDark);
            rebuildUi.run();
        });

        langBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            WgDialogModals.showLanguagePickerDialog(ctx, lang, theme, chosen -> {
                WireGuardManager.setLanguage(ctx, chosen);
                rebuildUi.run();
            });
        });

        netBatteryToggleBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            state.networkOptionsExpanded = !state.networkOptionsExpanded;
            rebuildUi.run();
        });

        toggleConfigBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            state.configExpanded = !state.configExpanded;
            if (state.configExpanded) {
                state.scrollToEditorNextRender = true;
            }
            rebuildUi.run();
        });

        pingFastestBtn.setOnClickListener(v -> {
            if (WgTunnelStateMachine.isBusy() || state.pingingAll) {
                return;
            }
            saveDraftIfDirty.run();
            state.pingingAll = true;
            rebuildUi.run();

            new Thread(() -> {
                try {
                    final WireGuardManager.PingWinnerResult winner =
                            WireGuardManager.pingAllProfilesAndSelectFastest(ctx, moduleApkPath, telegramClassLoader);
                    mainHandler.post(() -> {
                        state.pingingAll = false;
                        if (!dialog.isShowing()) {
                            return;
                        }
                        state.draft = winner.winner;
                        state.draftDirty = false;
                        state.advancedExpanded = state.draft.hasAwgConfigured();
                        Toast.makeText(
                                ctx,
                                WgStrings.toastPingWinner(lang, winner.winner.name, winner.bestMs),
                                Toast.LENGTH_SHORT
                        ).show();
                        if (winner.switchedLive) {
                            WgTunnelStateMachine.refreshSnapshotAsync(ctx, moduleApkPath);
                            WgTunnelStateMachine.triggerVerificationAsync(ctx, moduleApkPath);
                        }
                        rebuildUi.run();
                    });
                } catch (final Throwable err) {
                    mainHandler.post(() -> {
                        state.pingingAll = false;
                        if (!dialog.isShowing()) {
                            return;
                        }
                        Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
                        rebuildUi.run();
                    });
                }
            }, "wg-plus-ping-all").start();
        });

        newProfileBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            state.draft = WireGuardManager.createNewProfile(ctx);
            state.draftDirty = false;
            state.configExpanded = true;
            state.advancedExpanded = false;
            state.scrollToEditorNextRender = true;
            Toast.makeText(ctx, WgStrings.toastCreatedNewProfile(lang, state.draft.name), Toast.LENGTH_SHORT).show();
            rebuildUi.run();
        });

        final ConfFileSelectedCallback applyImportedConf = (fileNameHint, confText) -> {
            try {
                if (dialog.isShowing()) {
                    saveDraftIfDirty.run();
                }
                WireGuardManager.TunnelConfig imported = WireGuardManager.importConfAsProfile(
                        ctx,
                        confText,
                        fileNameHint,
                        autoStartSwitch.isChecked(),
                        routeCallsSwitch.isChecked()
                );
                state.draft = imported;
                state.draftDirty = false;
                state.configExpanded = false;
                state.advancedExpanded = imported.hasAwgConfigured();
                Toast.makeText(ctx, WgStrings.toastImportedNamedProfile(lang, imported.name), Toast.LENGTH_SHORT).show();
                rebuildUi.run();
            } catch (Throwable err) {
                Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
            }
        };

        pasteClipBtn.setOnClickListener(v -> {
            try {
                ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null || !cm.hasPrimaryClip()) {
                    throw new WgStrings.WgException(WgStrings.ErrorCode.EMPTY_CLIPBOARD);
                }
                ClipData clip = cm.getPrimaryClip();
                if (clip == null || clip.getItemCount() == 0) {
                    throw new WgStrings.WgException(WgStrings.ErrorCode.EMPTY_CLIPBOARD);
                }
                CharSequence rawText = clip.getItemAt(0).coerceToText(ctx);
                String text = rawText != null ? rawText.toString().trim() : "";
                // Automatically handle multi-profile JSON backup if pasted here too
                if (WireGuardManager.isEncryptedBackupEnvelope(text)) {
                    promptBackupPassphraseModal(ctx, lang, theme, false, pass -> {
                        try {
                            int count = WireGuardManager.importEncryptedBackupV1(ctx, moduleApkPath, text, pass);
                            state.draft = WireGuardManager.loadConfig(ctx);
                            state.configExpanded = false;
                            Toast.makeText(ctx, WgStrings.toastRestoredBackup(lang, count), Toast.LENGTH_SHORT).show();
                            rebuildUi.run();
                        } catch (Throwable err) {
                            Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
                        }
                    });
                } else if (text.startsWith("{") && text.contains("wgplus.profiles.v1")) {
                    int count = WireGuardManager.importProfilesBackupJson(ctx, text);
                    state.draft = WireGuardManager.loadConfig(ctx);
                    state.configExpanded = false;
                    Toast.makeText(ctx, WgStrings.toastRestoredBackup(lang, count), Toast.LENGTH_SHORT).show();
                    rebuildUi.run();
                } else {
                    applyImportedConf.onConfContentRead("", text);
                }
            } catch (Throwable err) {
                Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
            }
        });

        importFileBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            Activity hostAct = unwrapActivity(ctx);
            if (hostAct == null) {
                pasteClipBtn.performClick();
                return;
            }
            try {
                sPendingFileOwner = dialog;
                sPendingFileCallback = applyImportedConf;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                hostAct.startActivityForResult(intent, REQ_IMPORT_CONF_FILE);
            } catch (Throwable err) {
                sPendingFileCallback = null;
                sPendingFileOwner = null;
                Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
            }
        });

        importQrBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            Activity hostAct = unwrapActivity(ctx);
            if (hostAct == null) {
                Toast.makeText(
                        ctx,
                        WgStrings.localizeError(new WgStrings.WgException(WgStrings.ErrorCode.FILE_READ_FAILED), lang),
                        Toast.LENGTH_LONG
                ).show();
                return;
            }
            try {
                sPendingFileOwner = dialog;
                sPendingFileCallback = applyImportedConf;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("image/*");
                hostAct.startActivityForResult(intent, REQ_IMPORT_QR_IMAGE);
            } catch (Throwable err) {
                sPendingFileCallback = null;
                sPendingFileOwner = null;
                Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
            }
        });

        backupAllBtn.setOnClickListener(v -> {
            saveDraftIfDirty.run();
            promptBackupPassphraseModal(ctx, lang, theme, true, pass -> {
                try {
                    String encrypted = WireGuardManager.exportEncryptedBackupV1(ctx, moduleApkPath, pass);
                    ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        ClipData clip = ClipData.newPlainText("WireGuardPlusBackup", encrypted);
                        if (Build.VERSION.SDK_INT >= 33) {
                            android.os.PersistableBundle extras = new android.os.PersistableBundle();
                            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                            clip.getDescription().setExtras(extras);
                        }
                        cm.setPrimaryClip(clip);
                        int count = WireGuardManager.loadProfiles(ctx).size();
                        Toast.makeText(ctx, WgStrings.backupExportedEncryptedToast(lang, count), Toast.LENGTH_SHORT).show();
                    }
                } catch (Throwable err) {
                    Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
                }
            });
        });

        restoreAllBtn.setOnClickListener(v -> {
            try {
                saveDraftIfDirty.run();
                ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null || !cm.hasPrimaryClip() || cm.getPrimaryClip() == null || cm.getPrimaryClip().getItemCount() == 0) {
                    throw new WgStrings.WgException(WgStrings.ErrorCode.EMPTY_CLIPBOARD);
                }
                CharSequence rawText = cm.getPrimaryClip().getItemAt(0).coerceToText(ctx);
                final String payload = rawText != null ? rawText.toString().trim() : "";
                if (WireGuardManager.isEncryptedBackupEnvelope(payload)) {
                    promptBackupPassphraseModal(ctx, lang, theme, false, pass -> {
                        try {
                            int count = WireGuardManager.importEncryptedBackupV1(ctx, moduleApkPath, payload, pass);
                            state.draft = WireGuardManager.loadConfig(ctx);
                            state.draftDirty = false;
                            state.configExpanded = false;
                            state.advancedExpanded = state.draft.hasAwgConfigured();
                            Toast.makeText(ctx, WgStrings.toastRestoredBackup(lang, count), Toast.LENGTH_SHORT).show();
                            rebuildUi.run();
                        } catch (Throwable err) {
                            Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
                        }
                    });
                } else {
                    int count = WireGuardManager.importProfilesBackupJson(ctx, payload);
                    state.draft = WireGuardManager.loadConfig(ctx);
                    state.draftDirty = false;
                    state.configExpanded = false;
                    state.advancedExpanded = state.draft.hasAwgConfigured();
                    Toast.makeText(ctx, WgStrings.toastRestoredBackup(lang, count), Toast.LENGTH_SHORT).show();
                    rebuildUi.run();
                }
            } catch (Throwable err) {
                Toast.makeText(ctx, WgStrings.localizeError(err, lang), Toast.LENGTH_LONG).show();
            }
        });

        routeCallsSwitch.setOnCheckedChangeListener((btn, checked) -> {
            state.draft.routeCalls = checked;
            new Thread(() -> {
                WireGuardManager.setRouteCallsEnabled(ctx, checked);
                if (telegramClassLoader != null && WireGuardManager.isTunnelRunning(ctx, moduleApkPath)) {
                    int port = WireGuardManager.getActivePort(ctx, moduleApkPath);
                    if (port > 0) {
                        WireGuardManager.postBindTelegramProxy(ctx, telegramClassLoader, true, port, checked);
                    }
                }
                mainHandler.post(refreshStatusVisuals);
            }, "wg-plus-calls-toggle").start();
        });

        autoStartSwitch.setOnCheckedChangeListener((btn, checked) -> {
            state.draft.enabled = checked;
            new Thread(() -> WireGuardManager.setEnabled(ctx, checked), "wg-plus-autostart-toggle").start();
        });

        killSwitchToggle.setOnCheckedChangeListener((btn, checked) ->
                new Thread(() -> {
                    WireGuardManager.setKillSwitchEnabled(ctx, moduleApkPath, telegramClassLoader, checked);
                    mainHandler.post(refreshStatusVisuals);
                }, "wg-plus-ks-toggle").start()
        );

        autoFailoverToggle.setOnCheckedChangeListener((btn, checked) ->
                new Thread(() -> WireGuardManager.setAutoFailoverEnabled(ctx, moduleApkPath, telegramClassLoader, checked), "wg-plus-af-toggle").start()
        );

        dohToggle.setOnCheckedChangeListener((btn, checked) ->
                new Thread(() -> WireGuardManager.setDohEnabled(ctx, checked), "wg-plus-doh-toggle").start()
        );

        smartKeepaliveToggle.setOnCheckedChangeListener((btn, checked) ->
                new Thread(() -> WireGuardManager.setSmartKeepaliveEnabled(ctx, moduleApkPath, checked), "wg-plus-sk-toggle").start()
        );

        verifyBtn.setOnClickListener(v -> triggerVerification.run());

        final Runnable startQuickWarpReuse = () -> {
            if (WgTunnelStateMachine.isBusy()) {
                return;
            }
            saveDraftIfDirty.run();
            scrollView.post(() -> scrollView.smoothScrollTo(0, 0));
            WgTunnelStateMachine.startQuickWarp(ctx, moduleApkPath, telegramClassLoader, false);
        };

        final Runnable startQuickWarpFresh = () -> {
            if (WgTunnelStateMachine.isBusy()) {
                return;
            }
            captureDraftInputs.run();
            WireGuardManager.saveConfig(ctx, state.draft);
            state.draftDirty = false;
            scrollView.post(() -> scrollView.smoothScrollTo(0, 0));
            WgTunnelStateMachine.startQuickWarp(ctx, moduleApkPath, telegramClassLoader, true);
        };

        quickWarpBtn.setOnClickListener(v -> startQuickWarpReuse.run());
        recoveryWarpBtn.setOnClickListener(v -> startQuickWarpReuse.run());
        recoveryAwgBtn.setOnClickListener(v -> {
            if (WgTunnelStateMachine.isBusy()) {
                return;
            }
            captureDraftInputs.run();
            WireGuardManager.saveConfig(ctx, state.draft);
            state.draftDirty = false;
            WgTunnelStateMachine.startRecoverAwg(ctx, moduleApkPath, telegramClassLoader);
        });
        newWarpBtn.setOnClickListener(v -> startQuickWarpFresh.run());

        connectBtn.setOnClickListener(v -> {
            if (WgTunnelStateMachine.isBusy()) {
                return;
            }
            saveDraftIfDirty.run();
            WireGuardManager.selectProfile(ctx, state.draft.id);
            connectOrSwitchSelectedProfile.run();
        });

        disconnectBtn.setOnClickListener(v -> {
            disconnectBtn.setEnabled(false);
            WgTunnelStateMachine.Snapshot cur = WgTunnelStateMachine.getSnapshot();
            if (cur.isCancellableOp()) {
                WgTunnelStateMachine.cancelOperation(ctx, moduleApkPath, telegramClassLoader);
            } else {
                WgTunnelStateMachine.disconnect(ctx, moduleApkPath, telegramClassLoader);
            }
        });

        return root;
    }

    public static void showDiagnosticsModal(
            final Context ctx,
            final String moduleApkPath,
            final boolean isAr,
            final WgTheme theme
    ) {
        WgDialogModals.showDiagnosticsModal(ctx, moduleApkPath, isAr ? WgStrings.LANG_AR : WgStrings.LANG_EN, theme);
    }

    public static void showDiagnosticsModal(
            final Context ctx,
            final String moduleApkPath,
            final String lang,
            final WgTheme theme
    ) {
        WgDialogModals.showDiagnosticsModal(ctx, moduleApkPath, lang, theme);
    }
}
