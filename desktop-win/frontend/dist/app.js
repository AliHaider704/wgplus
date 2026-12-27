import { LANGUAGE_META, getStrings, normalizeLanguage, isRtlLanguage, lri } from "./i18n.js";

const api = () => window.go?.main?.App;
const wailsRuntime = () => window.runtime;

let state = null;
let toastTimer = null;
let verifying = false;
let generatingWarp = false;
let recoveringAwg = false;
let pingingAll = false;
let probingMtu = false;
let onboardingDismissed = false;
let telemetryConsentDismissedThisVisit = false;
let sendingDiagCloud = false;
let editingProfileSnapshot = null;

const el = (id) => document.getElementById(id);

function currentLang() {
  return normalizeLanguage(state?.settings?.language);
}

function t() {
  return getStrings(currentLang());
}

function getLangMenuItems() {
  const menu = el("lang-menu");
  if (!menu) return [];
  return Array.from(menu.querySelectorAll(".lang-menu-item"));
}

function syncLanguagePicker() {
  const lang = currentLang();
  const btn = el("btn-lang-toggle");
  if (btn) {
    btn.textContent = LANGUAGE_META[lang]?.nativeName || "English";
  }
  for (const item of getLangMenuItems()) {
    const active = item.dataset.lang === lang;
    item.setAttribute("aria-checked", active ? "true" : "false");
    item.classList.toggle("is-active", active);
  }
}

function isLangMenuOpen() {
  const menu = el("lang-menu");
  return !!(menu && !menu.classList.contains("hidden"));
}

function closeLangMenu(returnFocus) {
  const menu = el("lang-menu");
  const btn = el("btn-lang-toggle");
  if (!menu || !btn) return;
  if (returnFocus) btn.focus();
  menu.classList.add("hidden");
  menu.style.transform = "";
  btn.setAttribute("aria-expanded", "false");
}

function clampLangMenuToViewport(menu) {
  menu.style.transform = "";
  const rect = menu.getBoundingClientRect();
  const pad = 8;
  const maxRight = window.innerWidth - pad;
  let dx = 0;
  if (rect.left < pad) {
    dx = pad - rect.left;
  } else if (rect.right > maxRight) {
    dx = maxRight - rect.right;
  }
  if (dx !== 0) {
    menu.style.transform = `translateX(${Math.round(dx)}px)`;
  }
}

function openLangMenu(focusMode) {
  const menu = el("lang-menu");
  const btn = el("btn-lang-toggle");
  if (!menu || !btn) return;
  menu.classList.remove("hidden");
  clampLangMenuToViewport(menu);
  btn.setAttribute("aria-expanded", "true");
  const items = getLangMenuItems();
  if (!items.length) return;
  if (focusMode === "first") {
    items[0].focus();
  } else if (focusMode === "last") {
    items[items.length - 1].focus();
  } else if (focusMode === "active") {
    const cur = currentLang();
    const match = items.find((i) => i.dataset.lang === cur) || items[0];
    match.focus();
  }
}

function selectLanguage(lang) {
  const normalized = normalizeLanguage(lang);
  closeLangMenu(true);
  if (normalized === currentLang()) {
    syncLanguagePicker();
    return;
  }
  persistCurrentSettings((s) => {
    s.language = normalized;
  });
}

function formatBytes(bytes, tr) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} ${tr.unitsB}`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} ${tr.unitsKB}`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} ${tr.unitsMB}`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} ${tr.unitsGB}`;
}

function showToast(msg) {
  const box = el("toast");
  box.textContent = msg;
  box.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.add("hidden"), 3200);
}

function showError(msg) {
  if (!msg) {
    el("global-error-banner").classList.add("hidden");
    return;
  }
  el("global-error-text").textContent = msg;
  el("global-error-banner").classList.remove("hidden");
}

function applyThemeAndDirection() {
  const lang = currentLang();
  const theme = state?.settings?.theme === "light" ? "light" : "dark";
  document.documentElement.lang = lang;
  document.documentElement.dir = isRtlLanguage(lang) ? "rtl" : "ltr";
  document.documentElement.setAttribute("data-theme", theme);
}

function applyStaticLabels() {
  const tr = t();
  const theme = state?.settings?.theme === "light" ? "light" : "dark";
  document.title = tr.appTitle;
  el("app-title").textContent = tr.appTitle;
  el("storage-mode-label").textContent = state?.portableMode ? tr.modePortable : tr.modeStandard;
  el("btn-open-diagnostics").textContent = tr.openDiagnostics;
  el("btn-hide-tray").textContent = tr.hideToTray;
  syncLanguagePicker();
  el("btn-theme-toggle").textContent = theme === "dark" ? tr.themeLight : tr.themeDark;
  el("btn-dismiss-error").textContent = tr.dismiss;
  el("btn-join-channel").textContent = tr.joinChannelBtn;
  el("modal-diag-title").textContent = tr.diagTitle;
  el("lbl-diag-desc").textContent = tr.diagDesc;
  el("lbl-diag-blocked-title").textContent = tr.diagBlockedTitle;
  el("btn-close-diag").textContent = tr.close;
  el("btn-diag-refresh").textContent = tr.diagRefresh;
  el("btn-diag-copy").textContent = tr.diagCopy;
  el("btn-diag-save").textContent = tr.diagSave;
  el("btn-diag-clear").textContent = tr.diagClear;
  el("btn-diag-github").textContent = tr.diagGithub;
  if (el("lbl-diag-auto-telemetry")) {
    const optIn = !!(state?.settings?.telemetryOptIn);
    el("lbl-diag-auto-telemetry").textContent = tr.diagAutoTelemetryLbl;
    el("desc-diag-auto-telemetry").textContent = optIn ? tr.diagAutoTelemetryOn : tr.diagAutoTelemetryOff;
    el("chk-diag-telemetry").checked = optIn;
  }
  if (el("lbl-diag-usage-counter")) {
    const usageEnabled = !(state?.settings?.usageCounterOptOut);
    el("lbl-diag-usage-counter").textContent = tr.diagUsageCounterLbl;
    el("desc-diag-usage-counter").textContent = usageEnabled ? tr.diagUsageCounterOn : tr.diagUsageCounterOff;
    el("chk-diag-usage-counter").checked = usageEnabled;
  }
  if (el("btn-diag-send-cloud")) {
    el("btn-diag-send-cloud").textContent = sendingDiagCloud ? tr.diagSendingCloudBtn : tr.diagSendCloudBtn;
    el("btn-diag-send-cloud").disabled = sendingDiagCloud;
  }
  if (el("modal-telemetry-title")) {
    el("modal-telemetry-badge").textContent = tr.telemetryModalBadge;
    el("modal-telemetry-title").textContent = tr.telemetryModalTitle;
    el("modal-telemetry-body").textContent = tr.telemetryModalBody;
    el("lbl-telemetry-b1").textContent = tr.telemetryBullet1;
    el("lbl-telemetry-b2").textContent = tr.telemetryBullet2;
    el("lbl-telemetry-b3").textContent = tr.telemetryBullet3;
    el("btn-telemetry-accept").textContent = tr.telemetryAcceptBtn;
    el("btn-telemetry-decline").textContent = tr.telemetryDeclineBtn;
  }

  el("lbl-onboard-title").textContent = tr.onboardTitle;
  el("lbl-onboard-desc").textContent = tr.onboardDesc;
  el("btn-onboard-warp").textContent = generatingWarp ? tr.quickWarpBusy : tr.quickWarpBtn;
  el("btn-onboard-warp").disabled = generatingWarp || state?.connecting;
  el("btn-onboard-conf").textContent = tr.onboardConf;
  el("btn-onboard-qr").textContent = tr.onboardQr;
  el("btn-onboard-paste").textContent = tr.onboardPaste;
  el("btn-onboard-show-full").textContent = tr.onboardShowFull;

  el("lbl-recovery-hint").textContent = tr.recoveryHint;
  el("btn-recovery-awg").textContent = tr.recoverAwgBtn;
  el("btn-recovery-warp").textContent = tr.recoverWarpBtn;
  el("lbl-voip-admin").textContent = tr.voipAdminHint;
  el("btn-voip-admin").textContent = tr.voipAdminBtn;
  el("btn-quick-apply-tg").textContent = tr.quickBindBtn;

  el("lbl-rx-total").textContent = tr.rxTotal;
  el("lbl-tx-total").textContent = tr.txTotal;
  el("lbl-live-speed").textContent = tr.liveSpeed;
  el("lbl-voip-calls").textContent = tr.voipCalls;
  el("lbl-sparkline-title").textContent = tr.sparklineTitle;
  el("lbl-verify-title").textContent = tr.verifyTitle;
  el("btn-close-verify").textContent = tr.close;

  el("lbl-clients-title").textContent = tr.clientsTitle;
  el("lbl-clients-desc").textContent = tr.clientsDesc;
  el("btn-scan-clients").textContent = tr.scanClients;
  el("btn-add-client").textContent = tr.addPortableExe;
  el("btn-copy-proxy-link").textContent = tr.copyProxyLink;
  el("lbl-socks-endpoint").textContent = tr.socksEndpointLbl;
  el("lbl-call-checklist-summary").textContent = tr.callChecklistSummary;
  el("call-checklist-items").innerHTML = "";
  [tr.callCheck1, tr.callCheck2, tr.callCheck3].forEach((txt) => {
    const li = document.createElement("li");
    li.textContent = txt;
    el("call-checklist-items").appendChild(li);
  });
  el("lbl-call-ack").textContent = tr.callChecklistAck;

  el("lbl-servers-title").textContent = tr.serversTitle;
  el("lbl-servers-desc").textContent = tr.serversDesc;
  el("btn-ping-all").textContent = tr.pingAll;
  el("btn-import-conf").textContent = tr.importConf;
  el("btn-import-qr").textContent = tr.importQr;
  el("btn-paste-import").textContent = tr.pasteImport;
  el("btn-gen-warp").textContent = generatingWarp ? tr.quickWarpBusy : tr.genWarp;
  el("btn-quick-warp").textContent = generatingWarp ? tr.quickWarpBusy : tr.quickWarpBtn;
  el("lbl-quick-warp-hint").textContent = tr.quickWarpHint;
  el("btn-new-profile").textContent = tr.newProfile;

  el("lbl-protection-title").textContent = tr.protectionTitle;
  el("lbl-protection-desc").textContent = tr.protectionDesc;
  el("lbl-advanced-settings-summary").textContent = tr.advancedSettingsSummary;
  el("lbl-cf-transport").textContent = tr.cfTransportLbl;
  el("desc-cf-transport").textContent = tr.cfTransportDesc;
  const cfTOpts = el("set-cf-transport").options;
  cfTOpts[0].textContent = tr.cfTransAuto;
  cfTOpts[1].textContent = tr.cfTransMasque;
  cfTOpts[2].textContent = tr.cfTransWarp;
  el("lbl-cf-striping").textContent = tr.cfStripingLbl;
  el("desc-cf-striping").textContent = tr.cfStripingDesc;
  const cfSOpts = el("set-cf-striping").options;
  cfSOpts[0].textContent = tr.cfStripeAuto;
  cfSOpts[1].textContent = tr.cfStripeSingle;
  el("lbl-killswitch").textContent = tr.killSwitchLbl;
  el("desc-killswitch").textContent = tr.killSwitchDesc;
  el("lbl-guard-mode").textContent = tr.guardModeLbl;
  const gOpts = el("set-guard-mode").options;
  gOpts[0].textContent = tr.guardStrict;
  gOpts[1].textContent = tr.guardLogOnly;
  el("lbl-socks-auth").textContent = tr.socksAuthLbl;
  el("btn-rotate-creds").textContent = tr.rotateCreds;
  el("lbl-socks-port").textContent = tr.socksPortLbl;
  el("desc-socks-port").textContent = tr.socksPortDesc;
  el("lbl-autoconnect-tg").textContent = tr.autoConnectTgLbl;
  el("desc-autoconnect-tg").textContent = tr.autoConnectTgDesc;
  el("lbl-autodisconnect-tg").textContent = tr.autoDiscTgLbl;
  el("desc-autodisconnect-tg").textContent = tr.autoDiscTgDesc;
  el("lbl-autofailover").textContent = tr.autoFailoverLbl;
  el("desc-autofailover").textContent = tr.autoFailoverDesc;
  el("lbl-block-ipv6").textContent = tr.blockIpv6Lbl;
  el("desc-block-ipv6").textContent = tr.blockIpv6Desc;
  el("lbl-doh").textContent = tr.dohLbl;
  el("desc-doh").textContent = tr.dohDesc;
  el("lbl-http-proxy").textContent = tr.httpProxyLbl;
  el("desc-http-proxy").textContent = tr.httpProxyDesc;
  el("lbl-autoconnect-launch").textContent = tr.autoConnectLaunchLbl;
  el("desc-autoconnect-launch").textContent = tr.autoConnectLaunchDesc;
  el("lbl-autostart").textContent = tr.autostartLbl;
  el("desc-autostart").textContent = tr.autostartDesc;
  el("lbl-min-tray").textContent = tr.minTrayLbl;
  el("desc-min-tray").textContent = tr.minTrayDesc;

  el("lbl-custom-doh-summary").textContent = tr.customDohSummary;
  el("lbl-custom-doh-url").textContent = tr.customDohUrlLbl;
  el("lbl-custom-doh-sni").textContent = tr.customDohSniLbl;
  el("lbl-custom-doh-ip").textContent = tr.customDohIpLbl;
  el("btn-save-custom-doh").textContent = tr.saveCustomDoh;
  el("lbl-guard-log-summary").textContent = tr.guardLogSummary;
  el("lbl-backup-summary").textContent = tr.backupSummary;
  el("lbl-backup-pass").textContent = tr.backupPassLbl;
  el("btn-export-backup").textContent = tr.exportBackup;
  el("btn-import-backup").textContent = tr.importBackup;

  el("lbl-ed-name").textContent = tr.edName;
  el("lbl-ed-priv").textContent = tr.edPriv;
  el("lbl-ed-psk").textContent = tr.edPsk;
  el("lbl-ed-ip").textContent = tr.edIp;
  el("lbl-ed-dns").textContent = tr.edDns;
  el("lbl-ed-pub").textContent = tr.edPub;
  el("lbl-ed-endpoint").textContent = tr.edEndpoint;
  el("lbl-ed-keepalive").textContent = tr.edKeepalive;
  el("lbl-ed-mtu").textContent = tr.edMtu;
  el("btn-ed-auto-mtu").textContent = probingMtu ? tr.edDetectingMtu : tr.edAutoMtu;
  el("lbl-ed-doh").textContent = tr.edDoh;
  el("lbl-ed-awg-summary").textContent = tr.edAwgSummary;
  el("btn-awg-off").textContent = tr.edAwgOff;
  el("btn-awg-junk").textContent = tr.edAwgJunk;
  el("btn-awg-quic15").textContent = tr.edAwgQuic15;
  el("lbl-ed-awg-raw").textContent = tr.edAwgRaw;
  el("btn-ed-cancel").textContent = tr.cancel;
  el("btn-ed-save").textContent = tr.save;
  el("btn-close-editor").textContent = tr.close;

  el("modal-paste-title").textContent = tr.pasteTitle;
  el("lbl-paste-name").textContent = tr.pasteNameLbl;
  el("lbl-paste-conf").textContent = tr.pasteConfLbl;
  el("btn-paste-qr-clip").textContent = tr.pasteQrClip;
  el("btn-paste-submit").textContent = tr.pasteSubmit;
  el("btn-close-paste").textContent = tr.close;

  el("modal-qr-title").textContent = tr.qrTitle;
  el("qr-caption").textContent = tr.qrCaption;
  el("btn-close-qr").textContent = tr.close;

  if (el("modal-channel-title")) {
    el("modal-channel-title").textContent = tr.channelModalTitle;
    el("modal-channel-body").textContent = tr.channelModalBody;
    el("btn-channel-open").textContent = tr.channelOpenBtn;
    el("btn-channel-yes").textContent = tr.channelYesBtn;
    el("btn-channel-no").textContent = tr.channelNoBtn;
  }
}

function updateSparkline(rxHist, txHist) {
  const rx = rxHist || [];
  const tx = txHist || [];
  const w = 360;
  const h = 52;
  const pad = 4;
  let maxVal = 1024;
  for (const v of rx) if (v > maxVal) maxVal = v;
  for (const v of tx) if (v > maxVal) maxVal = v;

  const toPoints = (arr) => {
    if (!arr.length) return `0,${h - pad} ${w},${h - pad}`;
    if (arr.length === 1) {
      const y = h - pad - (arr[0] / maxVal) * (h - pad * 2);
      return `0,${y.toFixed(1)} ${w},${y.toFixed(1)}`;
    }
    return arr
      .map((val, idx) => {
        const x = (idx / (arr.length - 1)) * w;
        const y = h - pad - (val / maxVal) * (h - pad * 2);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  el("spark-rx-line").setAttribute("points", toPoints(rx));
  el("spark-tx-line").setAttribute("points", toPoints(tx));
}

function renderOnboardingVisibility() {
  if (!state) return;
  const hasProfiles = Array.isArray(state.profiles) && state.profiles.length > 0;
  const showOnboarding = !hasProfiles && !onboardingDismissed;
  el("onboarding-card").classList.toggle("hidden", !showOnboarding);
  el("main-grid").classList.toggle("hidden", showOnboarding);
  el("quick-warp-bar").classList.toggle("hidden", hasProfiles);
}

function renderStatusAndTelemetry() {
  if (!state) return;
  const tr = t();
  const s = state.stats || {};
  const profiles = state.profiles || [];
  const activeProf = profiles.find((p) => p.id === (state.activeProfileId || state.settings.activeProfileId));

  let dotClass = "dot-idle";
  let titleText = tr.statusDisconnected;
  let showRecovery = false;
  const phase = state.phase || (state.connecting ? "connecting" : (state.connected ? "connected" : "idle"));
  const isCancelling = phase === "cancelling";
  const isProvisioning = phase === "provisioning";
  const isBusy = phase === "connecting" || isProvisioning || isCancelling;

  if (isCancelling) {
    dotClass = "dot-warn";
    titleText = tr.statusCancelling;
  } else if (isProvisioning) {
    dotClass = "dot-warn";
    titleText = tr.statusProvisioning;
  } else if (isBusy || state.connecting) {
    dotClass = "dot-warn";
    titleText = tr.statusConnecting;
  } else if (state.connected) {
    const hsAge = typeof s.handshakeAgeSec === "number" ? s.handshakeAgeSec : -1;
    const hsHealthy = typeof s.handshakeHealthy === "boolean" ? s.handshakeHealthy : (hsAge >= 0 && hsAge < 210);
    const nowSec = Math.floor(Date.now() / 1000);
    const connElapsed = state.connectedSinceUnix > 0 ? Math.max(0, nowSec - state.connectedSinceUnix) : 0;
    if (hsHealthy && hsAge >= 0 && hsAge < 210) {
      dotClass = "dot-connected";
      titleText = tr.statusConnected;
    } else if ((hsAge < 0 && connElapsed >= 10) || hsAge >= 210) {
      dotClass = "dot-warn";
      titleText = tr.statusStalled;
      showRecovery = true;
    } else {
      dotClass = "dot-warn";
      titleText = tr.statusAwaitingHandshake;
    }
  } else if (state.settings.killSwitch) {
    dotClass = "dot-warn";
    titleText = tr.statusKillSwitch;
  }

  el("top-dot").className = `status-dot ${dotClass}`;
  el("focal-dot").className = `status-dot ${dotClass}`;
  el("focal-status-title").textContent = titleText;
  el("focal-active-server").textContent = activeProf
    ? `${activeProf.name} (${lri(s.resolvedEndpoint || activeProf.endpoint)})`
    : tr.noActiveServer;

  el("recovery-banner").classList.toggle("hidden", !showRecovery || isBusy);
  el("btn-recovery-awg").disabled = recoveringAwg || generatingWarp || isBusy;
  el("btn-recovery-warp").disabled = recoveringAwg || generatingWarp || isBusy;

  const showVoipAdmin = !s.voipTunActive && !s.isAdmin;
  el("voip-admin-banner").classList.toggle("hidden", !showVoipAdmin);
  el("btn-voip-admin").disabled = isBusy;

  const runningClients = (state.clients || []).filter((c) => c.running && c.enabled !== false);
  const showQuickBind = !!(state.connected && !isBusy && runningClients.length > 0);
  el("telegram-quick-bind").classList.toggle("hidden", !showQuickBind);
  if (showQuickBind) {
    el("lbl-quick-bind").textContent = tr.quickBindText(runningClients.map((c) => c.displayName).join(", "));
  }

  const hasProfiles = profiles.length > 0;
  const btnConn = el("btn-primary-connect");
  if (isCancelling) {
    btnConn.textContent = tr.cancellingConnect;
    btnConn.disabled = true;
    btnConn.classList.remove("btn-primary");
    btnConn.classList.add("btn-secondary");
  } else if (isBusy) {
    btnConn.textContent = tr.cancelConnect;
    btnConn.disabled = false;
    btnConn.classList.remove("btn-primary");
    btnConn.classList.add("btn-secondary");
  } else {
    btnConn.textContent = state.connected ? tr.disconnect : tr.connect;
    btnConn.disabled = generatingWarp || recoveringAwg || (!state.connected && !hasProfiles);
    btnConn.classList.toggle("btn-primary", hasProfiles);
    btnConn.classList.toggle("btn-secondary", !hasProfiles);
  }

  const btnOnboardWarp = el("btn-onboard-warp");
  if (btnOnboardWarp) {
    btnOnboardWarp.textContent = (generatingWarp || isProvisioning) ? tr.quickWarpBusy : tr.quickWarpBtn;
    btnOnboardWarp.disabled = generatingWarp || isBusy;
  }

  const btnQuickWarp = el("btn-quick-warp");
  if (btnQuickWarp) {
    btnQuickWarp.textContent = (generatingWarp || isProvisioning) ? tr.quickWarpBusy : tr.quickWarpBtn;
    btnQuickWarp.disabled = generatingWarp || isBusy;
    btnQuickWarp.classList.toggle("btn-primary", !hasProfiles);
    btnQuickWarp.classList.toggle("btn-secondary", hasProfiles);
  }

  const btnVerify = el("btn-verify-route");
  btnVerify.textContent = verifying ? tr.verifying : tr.verifyRouteCalls;
  btnVerify.disabled = !state.connected || verifying;

  el("val-rx-total").textContent = formatBytes(s.rxBytes, tr);
  el("val-tx-total").textContent = formatBytes(s.txBytes, tr);
  el("val-live-speed").textContent = `${formatBytes(s.rxBps, tr)}/${tr.unitsSec} | ${formatBytes(s.txBps, tr)}/${tr.unitsSec}`;
  const voipModeTag = s.voipTunActive ? tr.voipTunTag : tr.voipRelayTag;
  el("val-voip-calls").textContent = `${s.activeUdpAssocs || 0} (${voipModeTag})`;
  const hsText = s.handshakeAgeSec >= 0 ? tr.handshakeAge(s.handshakeAgeSec) : tr.handshakeNever;
  el("val-handshake-age").textContent = (state.connected && s.activeMtu > 0)
    ? `${hsText} | ${tr.mtuLiveTag(s.activeMtu)}`
    : hsText;

  updateSparkline(state.rxHistory, state.txHistory);

  el("desc-guard-mode").textContent = tr.guardModeDesc(s.blockedLocalAttempts || 0);
  el("val-proxy-uri").textContent = lri(state.proxyUri || "");
  if (state.lastError) {
    showError(state.lastError);
  } else {
    showError("");
  }
  const chModal = el("modal-channel");
  if (chModal) {
    const showChannelGate = !!(state.connected && state.settings && !state.settings.channelInvitedV4);
    chModal.classList.toggle("hidden", !showChannelGate);
  }
  maybeShowTelemetryConsent();
}

function maybeInviteToOfficialChannel() {
  const chModal = el("modal-channel");
  if (!chModal || !state) return;
  const showChannelGate = !!(state.connected && state.settings && !state.settings.channelInvitedV4);
  chModal.classList.toggle("hidden", !showChannelGate);
  maybeShowTelemetryConsent();
}

function maybeShowTelemetryConsent() {
  const modal = el("modal-telemetry-consent");
  if (!modal || !state || !state.settings) return;
  if (state.settings.telemetryOptIn || telemetryConsentDismissedThisVisit) {
    modal.classList.add("hidden");
    return;
  }
  const updOpen = el("upd-overlay") && !el("upd-overlay").classList.contains("hidden");
  const chOpen = el("modal-channel") && !el("modal-channel").classList.contains("hidden");
  if (updOpen || chOpen) {
    modal.classList.add("hidden");
    return;
  }
  modal.classList.remove("hidden");
}

function renderClients() {
  if (!state) return;
  const tr = t();
  const listEl = el("clients-list");
  listEl.innerHTML = "";
  const clients = state.clients || [];
  if (clients.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = tr.clientsEmpty;
    listEl.appendChild(empty);
    return;
  }

  for (const c of clients) {
    const row = document.createElement("div");
    row.className = `row-item${c.activeConns > 0 ? " row-item-active" : ""}`;

    const main = document.createElement("div");
    main.className = "row-main";

    const title = document.createElement("div");
    title.className = "row-title";
    const statusWord = c.running ? tr.clientRunning : tr.clientStopped;
    const typeTag = c.isMsix ? tr.clientMsix : c.isPortable ? tr.clientPortable : "";
    title.textContent = [c.displayName, statusWord, typeTag].filter(Boolean).join(" | ");

    const meta = document.createElement("div");
    meta.className = "row-meta mono";
    const trafficPart =
      c.rxBytes || c.txBytes || c.activeConns
        ? ` | ${tr.clientConns(c.activeConns)} | ${formatBytes(c.rxBytes, tr)} / ${formatBytes(c.txBytes, tr)}`
        : "";
    meta.textContent = `${lri(c.exePath || tr.clientStoreLabel)}${trafficPart}`;

    main.appendChild(title);
    main.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "row-actions";

    const allowLbl = document.createElement("label");
    allowLbl.className = "inline-check";
    const allowChk = document.createElement("input");
    allowChk.type = "checkbox";
    allowChk.checked = c.enabled !== false;
    allowChk.addEventListener("change", async () => {
      await api().ToggleClientEnabled(c.id, allowChk.checked);
      await refreshBootstrap();
    });
    const allowTxt = document.createElement("span");
    allowTxt.textContent = tr.clientAllowToggle;
    allowLbl.appendChild(allowChk);
    allowLbl.appendChild(allowTxt);
    actions.appendChild(allowLbl);

    const applyBtn = document.createElement("button");
    applyBtn.type = "button";
    applyBtn.className = "btn btn-mini";
    applyBtn.textContent = tr.applyProxy;
    applyBtn.addEventListener("click", async () => {
      try {
        const res = await api().ApplyProxyToClient(c.id);
        if (res.clipboardCopied) {
          showToast(tr.toastAppliedCopy(c.displayName));
        } else {
          showToast(tr.toastApplied(c.displayName));
        }
      } catch (err) {
        showError(String(err));
      }
    });
    actions.appendChild(applyBtn);

    if (!c.autoDetected) {
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn btn-mini btn-danger";
      rmBtn.textContent = tr.clientRemove;
      rmBtn.addEventListener("click", async () => {
        await api().RemoveCustomClient(c.id);
        await refreshBootstrap();
      });
      actions.appendChild(rmBtn);
    }

    row.appendChild(main);
    row.appendChild(actions);
    listEl.appendChild(row);
  }
}

let lastProfilesRenderSig = "";

function renderProfiles(forceRender) {
  if (!state) return;
  const tr = t();
  const listEl = el("profiles-list");
  const profiles = state.profiles || [];
  const activeId = state.activeProfileId || state.settings.activeProfileId;
  const lang = currentLang();
  const activeLiveMtu = (state.connected && state.stats?.activeMtu > 0) ? state.stats.activeMtu : 0;
  const sig = `${lang}|${state.connected ? 1 : 0}|${activeId || ""}|${activeLiveMtu}|` +
    profiles.map((p) => `${p.id}:${p.name}:${p.endpoint}:${p.mtu}:${p.awgParams ? 1 : 0}:${p.lastPingMs}`).join(";");
  if (!forceRender && sig === lastProfilesRenderSig && listEl.childElementCount > 0) {
    return;
  }
  lastProfilesRenderSig = sig;
  listEl.innerHTML = "";
  if (profiles.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = tr.serversEmpty;
    listEl.appendChild(empty);
    return;
  }

  for (const p of profiles) {
    const isActive = p.id === activeId;
    const row = document.createElement("div");
    row.className = `row-item${isActive ? " row-item-active" : ""}`;
    row.style.cursor = "pointer";
    row.addEventListener("click", async () => {
      try {
        const wasConnected = !!state?.connected;
        lastProfilesRenderSig = "";
        await api().SelectProfile(p.id);
        await refreshBootstrap();
        if (wasConnected) {
          maybeInviteToOfficialChannel();
        }
      } catch (err) {
        showError(String(err));
      }
    });

    const main = document.createElement("div");
    main.className = "row-main";

    const title = document.createElement("div");
    title.className = "row-title";
    let pingTag = tr.pingPending;
    if (p.lastPingMs > 0) pingTag = lri(`${p.lastPingMs} `) + tr.unitsMs;
    else if (p.lastPingMs < 0) pingTag = tr.pingUnreachable;
    title.textContent = `${isActive ? "* " : ""}${p.name} | ${pingTag}`;

    const meta = document.createElement("div");
    meta.className = "row-meta mono";
    const awgPart = p.awgParams ? ` | ${tr.awgTag}` : "";
    const liveMtu = (isActive && activeLiveMtu > 0) ? activeLiveMtu : 0;
    const mtuText = liveMtu > 0 ? tr.mtuLiveTag(liveMtu) : tr.mtuTag(p.mtu || 1280);
    meta.textContent = `${lri(p.endpoint)} | ${mtuText}${awgPart}`;

    main.appendChild(title);
    main.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "row-actions";

    const addMini = (label, cls, handler) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `btn btn-mini ${cls || ""}`.trim();
      b.textContent = label;
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        handler();
      });
      actions.appendChild(b);
    };

    addMini(tr.ping, "", async () => {
      try {
        await api().PingProfile(p.id);
        await refreshBootstrap();
      } catch (err) {
        showError(String(err));
      }
    });
    addMini(tr.edit, "", () => openEditor(p));
    addMini(tr.qr, "", async () => {
      try {
        const dataUrl = await api().ExportProfileQR(p.id);
        el("qr-image").src = dataUrl;
        el("modal-qr-title").textContent = `${tr.qrTitle} - ${p.name}`;
        el("modal-qr").classList.remove("hidden");
      } catch (err) {
        showError(String(err));
      }
    });
    addMini(tr.exportConf, "", async () => {
      try {
        await api().ExportConfFileDialog(p.id);
      } catch (err) {
        showError(String(err));
      }
    });
    addMini(tr.del, "btn-danger", async () => {
      if (!window.confirm(tr.confirmDelete(p.name))) return;
      await api().DeleteProfile(p.id);
      await refreshBootstrap();
    });

    row.appendChild(main);
    row.appendChild(actions);
    listEl.appendChild(row);
  }
}

function renderSettingsAndLogs() {
  if (!state) return;
  const tr = t();
  const s = state.settings;
  el("set-killswitch").checked = !!s.killSwitch;
  el("set-cf-transport").value = s.cloudflareTransport || "auto";
  el("set-cf-striping").value = s.cloudflareStriping || "auto";
  el("set-guard-mode").value = s.processGuardMode || "strict";
  el("set-socks-auth").checked = !!s.socksAuthEnabled;
  el("desc-socks-auth").textContent = tr.socksAuthDesc(s.socksAuthEnabled ? s.socksUser : "");
  el("set-socks-port").value = s.socksPort || 48729;
  el("set-autoconnect-tg").checked = !!s.autoConnectOnTelegram;
  el("set-autodisconnect-tg").checked = !!s.disconnectWhenNoTelegram;
  el("set-autofailover").checked = !!s.autoFailover;
  el("set-block-ipv6").checked = !!s.blockIpv6;
  el("set-doh").checked = !!s.useDoh;
  el("set-http-proxy").checked = !!s.httpProxyEnabled;
  el("set-http-port").value = s.httpProxyPort || 48739;
  el("set-autostart").checked = !!s.startWithWindows;
  el("set-autoconnect-launch").checked = !!s.autoConnectOnLaunch;
  el("set-min-tray").checked = !!s.minimizeToTray;
  el("chk-call-ack").checked = !!s.callChecklistAck;

  if (document.activeElement !== el("set-custom-doh-url")) {
    el("set-custom-doh-url").value = s.customDohUrl || "";
  }
  if (document.activeElement !== el("set-custom-doh-sni")) {
    el("set-custom-doh-sni").value = s.customDohServerName || "";
  }
  if (document.activeElement !== el("set-custom-doh-ip")) {
    el("set-custom-doh-ip").value = s.customDohDialAddr || "";
  }

  const logBox = el("guard-events-list");
  logBox.innerHTML = "";
  const evs = (state.guardEvents || []).slice().reverse().slice(0, 25);
  if (evs.length === 0) {
    logBox.textContent = tr.guardLogEmpty;
  } else {
    for (const ev of evs) {
      const line = document.createElement("div");
      line.className = "diag-blocked-row";
      const txt = document.createElement("span");
      const timeStr = new Date(ev.timestampUnix * 1000).toLocaleTimeString();
      txt.textContent = `[${timeStr}] ${ev.action.toUpperCase()} ${ev.protocol} ${ev.clientLabel} (PID ${ev.pid}, :${ev.peerPort})${ev.exePath ? ` - ${ev.exePath}` : ""}`;
      line.appendChild(txt);
      if (ev.action === "block" && ev.exePath) {
        const allowBtn = document.createElement("button");
        allowBtn.type = "button";
        allowBtn.className = "btn btn-mini";
        allowBtn.textContent = tr.diagAllowClient;
        allowBtn.addEventListener("click", async () => {
          try {
            await api().ApproveBlockedClientPath(ev.exePath);
            await refreshBootstrap();
            showToast(tr.toastClientAllowed);
          } catch (err) {
            showError(String(err));
          }
        });
        line.appendChild(allowBtn);
      }
      logBox.appendChild(line);
    }
  }
}

function renderAll() {
  applyThemeAndDirection();
  applyStaticLabels();
  renderOnboardingVisibility();
  renderStatusAndTelemetry();
  renderClients();
  renderProfiles();
  renderSettingsAndLogs();
}

async function refreshBootstrap() {
  try {
    state = await api().GetBootstrapState();
    renderAll();
  } catch (err) {
    showError(String(err));
  }
}

async function persistCurrentSettings(mutator) {
  if (!state) return;
  const next = { ...state.settings };
  mutator(next);
  try {
    state.settings = await api().UpdateSettings(next);
    await refreshBootstrap();
  } catch (err) {
    showError(String(err));
    await refreshBootstrap();
  }
}

function openEditor(profile) {
  const tr = t();
  const isNew = !profile;
  editingProfileSnapshot = profile ? { ...profile } : null;
  const p = profile || {
    id: "",
    name: "",
    privateKey: "",
    presharedKey: "",
    clientIp: "10.0.0.2/32",
    dns: "1.1.1.1",
    peerPublicKey: "",
    endpoint: "",
    keepAlive: 25,
    mtu: 1280,
    awgParams: "",
    useDoH: true,
  };
  el("modal-editor-title").textContent = isNew ? tr.edTitleNew : tr.edTitleEdit;
  el("ed-id").value = p.id || "";
  el("ed-name").value = p.name || "";
  el("ed-priv").value = p.privateKey || "";
  el("ed-psk").value = p.presharedKey || "";
  el("ed-ip").value = p.clientIp || "10.0.0.2/32";
  el("ed-dns").value = p.dns || "1.1.1.1";
  el("ed-pub").value = p.peerPublicKey || "";
  el("ed-endpoint").value = p.endpoint || "";
  el("ed-keepalive").value = p.keepAlive ?? 25;
  el("ed-mtu").value = p.mtu || 1280;
  el("ed-use-doh").checked = p.useDoH !== false;
  el("ed-awg-raw").value = p.awgParams || "";
  el("awg-raw-details").open = false;
  el("modal-editor").classList.remove("hidden");
}

function closeAllModals() {
  editingProfileSnapshot = null;
  el("modal-editor").classList.add("hidden");
  el("modal-paste").classList.add("hidden");
  el("modal-qr").classList.add("hidden");
  el("modal-diagnostics").classList.add("hidden");
}

function renderBlockedClientsInDiag() {
  const wrap = el("diag-blocked-wrap");
  const list = el("diag-blocked-list");
  const tr = t();
  const seen = new Set();
  const blocked = [];
  for (const ev of (state?.guardEvents || []).slice().reverse()) {
    if (ev.action === "block" && ev.exePath && !seen.has(ev.exePath.toLowerCase())) {
      seen.add(ev.exePath.toLowerCase());
      blocked.push(ev);
    }
  }
  list.innerHTML = "";
  if (blocked.length === 0) {
    wrap.classList.add("hidden");
    return;
  }
  wrap.classList.remove("hidden");
  for (const ev of blocked) {
    const row = document.createElement("div");
    row.className = "diag-blocked-row";
    const pathSpan = document.createElement("span");
    pathSpan.className = "mono";
    pathSpan.textContent = ev.exePath;
    const allowBtn = document.createElement("button");
    allowBtn.type = "button";
    allowBtn.className = "btn btn-mini";
    allowBtn.textContent = tr.diagAllowClient;
    allowBtn.addEventListener("click", async () => {
      try {
        await api().ApproveBlockedClientPath(ev.exePath);
        await refreshBootstrap();
        await refreshDiagnosticsModal();
        showToast(tr.toastClientAllowed);
      } catch (err) {
        showError(String(err));
      }
    });
    row.appendChild(pathSpan);
    row.appendChild(allowBtn);
    list.appendChild(row);
  }
}

async function refreshDiagnosticsModal() {
  const tr = t();
  const view = el("diag-report-view");
  view.textContent = tr.diagLoading;
  renderBlockedClientsInDiag();
  try {
    const rep = await api().GetDiagnosticReport();
    view.textContent = (rep && rep.trim()) ? rep : tr.diagEmpty;
  } catch (err) {
    view.textContent = `${tr.diagError} (${String(err)})`;
  }
}

async function openDiagnosticsModal() {
  el("modal-diagnostics").classList.remove("hidden");
  await refreshDiagnosticsModal();
}

async function handleDroppedOrPastedFiles(files) {
  if (!files || !files.length) return;
  for (const f of files) {
    const name = (f.name || "").toLowerCase();
    if (name.endsWith(".conf")) {
      const txt = await f.text();
      await api().ImportConfText(txt, f.name.replace(/\.conf$/i, ""));
      await refreshBootstrap();
      showToast(t().toastSaved);
    } else if (f.type.startsWith("image/") || /\.(png|jpe?g|bmp)$/i.test(name)) {
      const dataUrl = await new Promise((resolve, reject) => {
        const fr = new FileReader();
        fr.onload = () => resolve(fr.result);
        fr.onerror = reject;
        fr.readAsDataURL(f);
      });
      await api().ImportQRBytesBase64(String(dataUrl), f.name.replace(/\.[^.]+$/, ""));
      await refreshBootstrap();
      showToast(t().toastSaved);
    }
  }
}

async function runVerifyRoute() {
  if (verifying) return;
  verifying = true;
  renderStatusAndTelemetry();
  try {
    const raw = await api().VerifyRouteAndCalls();
    const rep = JSON.parse(raw);
    const tr = t();
    const body = el("verify-body");
    body.innerHTML = "";

    if (rep.error) {
      const errRow = document.createElement("div");
      errRow.textContent = `${tr.verifyFail}: ${lri(rep.error)}`;
      body.appendChild(errRow);
    }

    if (!rep.error || rep.exitIp || rep.exitError || rep.udpOk || rep.udpError) {
      const row1 = document.createElement("div");
      row1.textContent = `${tr.verifyExit}: ${rep.exitIp ? lri(`${rep.exitIp} (${rep.country || "?"}) - ${rep.exitRttMs} `) + tr.unitsMs : tr.verifyFail + (rep.exitError ? ` (${lri(rep.exitError)})` : "")}`;
      body.appendChild(row1);

      const row2 = document.createElement("div");
      row2.textContent = `${tr.verifyUdpReady}: ${rep.udpOk ? `${tr.verifyPass} (${lri(String(rep.udpRttMs))} ${tr.unitsMs})` : `${tr.verifyFail}${rep.udpError ? ` (${lri(rep.udpError)})` : ""}`}`;
      body.appendChild(row2);
    }

    if (Array.isArray(rep.dcLatencies) && rep.dcLatencies.length) {
      const dcLine = document.createElement("div");
      dcLine.className = "mono";
      dcLine.textContent = rep.dcLatencies
        .map((d) => `${lri(d.dc)}: ${d.ok ? `${lri(String(d.rttMs))} ${tr.unitsMs}` : tr.verifyDcFail}`)
        .join(" | ");
      body.appendChild(dcLine);
    }
    el("verify-panel").classList.remove("hidden");
  } catch (err) {
    showError(String(err));
  } finally {
    verifying = false;
    renderStatusAndTelemetry();
  }
}

async function runQuickWarp(forceNew) {
  if (generatingWarp) return;
  generatingWarp = true;
  showError("");
  applyStaticLabels();
  renderStatusAndTelemetry();
  try {
    const res = await api().QuickConnectWarp(!!forceNew);
    await refreshBootstrap();
    if (!res || res.cancelled) {
      return;
    }
    const tr = t();
    if (Array.isArray(res?.appliedClients) && res.appliedClients.length > 0) {
      showToast(tr.toastQuickWarpApplied(res.appliedClients.join(", ")));
    } else if (res?.clipboardCopied) {
      showToast(tr.toastQuickWarpCopied);
    } else {
      showToast(tr.toastWarpReady);
    }
    await runVerifyRoute();
  } catch (err) {
    if (!/cancelled|canceled/i.test(String(err))) {
      showError(String(err));
    }
  } finally {
    generatingWarp = false;
    applyStaticLabels();
    renderStatusAndTelemetry();
  }
}

function wireEvents() {
  el("btn-open-diagnostics").addEventListener("click", () => openDiagnosticsModal());
  el("btn-close-diag").addEventListener("click", closeAllModals);
  el("btn-diag-refresh").addEventListener("click", () => refreshDiagnosticsModal());
  el("btn-diag-copy").addEventListener("click", async () => {
    try {
      const rep = await api().GetDiagnosticReport();
      await navigator.clipboard.writeText(rep || "");
      showToast(t().toastDiagCopied);
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-diag-save").addEventListener("click", async () => {
    try {
      const savedPath = await api().SaveDiagnosticReport();
      if (savedPath) showToast(t().toastDiagSaved);
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-diag-clear").addEventListener("click", async () => {
    try {
      await api().ClearDiagnostics();
      await refreshDiagnosticsModal();
      showToast(t().toastDiagCleared);
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-diag-github").addEventListener("click", async () => {
    try {
      await api().OpenGitHubBugReport();
      showToast(t().toastDiagGithub);
    } catch (err) {
      showError(String(err));
    }
  });
  if (el("chk-diag-telemetry")) {
    el("chk-diag-telemetry").addEventListener("change", async () => {
      try {
        const nextOptIn = el("chk-diag-telemetry").checked;
        state.settings = await api().SetTelemetryConsent(nextOptIn);
        applyStaticLabels();
        if (nextOptIn) {
          el("modal-telemetry-consent")?.classList.add("hidden");
          showToast(t().toastTelemetryEnabled);
        }
        await refreshDiagnosticsModal();
      } catch (err) {
        showError(String(err));
      }
    });
  }
  if (el("chk-diag-usage-counter")) {
    el("chk-diag-usage-counter").addEventListener("change", async () => {
      try {
        const optOut = !el("chk-diag-usage-counter").checked;
        state.settings = await api().SetUsageCounterOptOut(optOut);
        applyStaticLabels();
      } catch (err) {
        showError(String(err));
      }
    });
  }
  if (el("btn-diag-send-cloud")) {
    el("btn-diag-send-cloud").addEventListener("click", async () => {
      if (sendingDiagCloud) return;
      sendingDiagCloud = true;
      applyStaticLabels();
      try {
        const res = await api().SendDiagnosticReportNow();
        const tr = t();
        if (res === "sent") {
          showToast(tr.toastDiagSentCloud);
        } else if (res === "queued") {
          showToast(tr.toastDiagQueuedCloud);
        } else if (res === "rate_limited") {
          showToast(tr.toastDiagRateLimited);
        }
        await refreshDiagnosticsModal();
      } catch (err) {
        showError(String(err));
      } finally {
        sendingDiagCloud = false;
        applyStaticLabels();
      }
    });
  }
  if (el("btn-telemetry-accept")) {
    el("btn-telemetry-accept").addEventListener("click", async () => {
      try {
        state.settings = await api().SetTelemetryConsent(true);
        el("modal-telemetry-consent").classList.add("hidden");
        renderAll();
        showToast(t().toastTelemetryEnabled);
      } catch (err) {
        showError(String(err));
      }
    });
    el("btn-telemetry-decline").addEventListener("click", async () => {
      try {
        telemetryConsentDismissedThisVisit = true;
        el("modal-telemetry-consent").classList.add("hidden");
        state.settings = await api().SetTelemetryConsent(false);
        renderAll();
      } catch (err) {
        showError(String(err));
      }
    });
  }
  el("btn-join-channel").addEventListener("click", async () => {
    try {
      const opened = await api().OpenOfficialChannel();
      showToast(opened ? t().toastChannelOpened : t().toastChannelMissing);
    } catch (err) {
      showError(String(err));
    }
  });
  if (el("btn-channel-open")) {
    el("btn-channel-open").addEventListener("click", async () => {
      try {
        const opened = await api().OpenOfficialChannel();
        showToast(opened ? t().toastChannelOpened : t().toastChannelMissing);
        await api().AcknowledgeOfficialChannel();
        el("modal-channel").classList.add("hidden");
        await refreshBootstrap();
      } catch (err) {
        showError(String(err));
      }
    });
    el("btn-channel-yes").addEventListener("click", async () => {
      try {
        await api().AcknowledgeOfficialChannel();
        el("modal-channel").classList.add("hidden");
        await refreshBootstrap();
      } catch (err) {
        showError(String(err));
      }
    });
    el("btn-channel-no").addEventListener("click", async () => {
      try {
        showToast(t().channelMustSubToast);
        const opened = await api().OpenOfficialChannel();
        if (!opened) {
          showToast(t().toastChannelMissing);
        }
      } catch (err) {
        showError(String(err));
      }
    });
  }
  el("btn-hide-tray").addEventListener("click", () => api().HideToTray());
  const langToggleBtn = el("btn-lang-toggle");
  const langMenu = el("lang-menu");
  if (langToggleBtn && langMenu) {
    langToggleBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (isLangMenuOpen()) {
        closeLangMenu(false);
      } else {
        openLangMenu("active");
      }
    });
    langToggleBtn.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        openLangMenu("first");
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        openLangMenu("last");
      } else if (ev.key === "Escape" && isLangMenuOpen()) {
        ev.preventDefault();
        ev.stopPropagation();
        closeLangMenu(true);
      }
    });
    langMenu.addEventListener("keydown", (ev) => {
      const items = getLangMenuItems();
      if (!items.length) return;
      const idx = items.indexOf(document.activeElement);
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        items[(idx + 1) % items.length].focus();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        items[idx <= 0 ? items.length - 1 : idx - 1].focus();
      } else if (ev.key === "Home") {
        ev.preventDefault();
        items[0].focus();
      } else if (ev.key === "End") {
        ev.preventDefault();
        items[items.length - 1].focus();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        closeLangMenu(true);
      } else if (ev.key === "Tab") {
        closeLangMenu(true);
      } else if (ev.key === "Enter" || ev.key === " ") {
        const active = items[idx];
        if (active && active.dataset.lang) {
          ev.preventDefault();
          selectLanguage(active.dataset.lang);
        }
      }
    });
    for (const item of getLangMenuItems()) {
      item.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectLanguage(item.dataset.lang);
      });
    }
    document.addEventListener("click", (ev) => {
      if (!isLangMenuOpen()) return;
      if (!langMenu.contains(ev.target) && !langToggleBtn.contains(ev.target)) {
        closeLangMenu(false);
      }
    });
  }
  el("btn-theme-toggle").addEventListener("click", () =>
    persistCurrentSettings((s) => {
      s.theme = s.theme === "dark" ? "light" : "dark";
    })
  );
  el("btn-dismiss-error").addEventListener("click", () => {
    showError("");
    api().ClearLastError?.(state?.lastErrorEpoch || 0);
  });

  el("btn-onboard-warp").addEventListener("click", () => runQuickWarp(false));
  el("btn-onboard-conf").addEventListener("click", () => el("btn-import-conf").click());
  el("btn-onboard-qr").addEventListener("click", () => el("btn-import-qr").click());
  el("btn-onboard-paste").addEventListener("click", () => el("btn-paste-import").click());
  el("btn-onboard-show-full").addEventListener("click", () => {
    onboardingDismissed = true;
    renderOnboardingVisibility();
  });

  el("btn-primary-connect").addEventListener("click", async () => {
    try {
      showError("");
      const ph = state?.phase || (state?.connecting ? "connecting" : (state?.connected ? "connected" : "idle"));
      if (ph === "connecting" || ph === "provisioning") {
        if (api().CancelOrDisconnect) {
          await api().CancelOrDisconnect();
        } else {
          await api().Disconnect();
        }
      } else if (state.connected) {
        await api().Disconnect();
      } else {
        const target = state.activeProfileId || state.settings.activeProfileId || state.profiles?.[0]?.id || "";
        await api().Connect(target);
      }
      await refreshBootstrap();
    } catch (err) {
      showError(String(err));
      await refreshBootstrap();
    }
  });

  el("btn-verify-route").addEventListener("click", () => runVerifyRoute());
  el("btn-quick-warp").addEventListener("click", () => runQuickWarp(false));
  el("btn-recovery-awg").addEventListener("click", async () => {
    if (recoveringAwg) return;
    recoveringAwg = true;
    renderStatusAndTelemetry();
    try {
      await api().EnableAwg15AndReconnect();
      await refreshBootstrap();
      showToast(t().toastAwgRecovered);
      await runVerifyRoute();
    } catch (err) {
      showError(String(err));
    } finally {
      recoveringAwg = false;
      renderStatusAndTelemetry();
    }
  });
  el("btn-recovery-warp").addEventListener("click", () => runQuickWarp(false));
  el("btn-quick-apply-tg").addEventListener("click", async () => {
    const runningClients = (state?.clients || []).filter((c) => c.running && c.enabled !== false);
    if (!runningClients.length) return;
    try {
      const target = runningClients[0];
      const res = await api().ApplyProxyToClient(target.id);
      showToast(res.clipboardCopied ? t().toastAppliedCopy(target.displayName) : t().toastApplied(target.displayName));
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-voip-admin").addEventListener("click", async () => {
    try {
      await api().EnableVoipTunAdmin();
    } catch (err) {
      showError(String(err));
    }
  });

  el("btn-close-verify").addEventListener("click", () => el("verify-panel").classList.add("hidden"));

  el("btn-scan-clients").addEventListener("click", async () => {
    await api().ScanTelegramClients();
    await refreshBootstrap();
  });
  el("btn-add-client").addEventListener("click", async () => {
    try {
      await api().AddCustomClientDialog();
      await refreshBootstrap();
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-copy-proxy-link").addEventListener("click", async () => {
    try {
      await api().CopyProxyLink();
      showToast(t().toastCopied);
    } catch (err) {
      showError(String(err));
    }
  });

  el("chk-call-ack").addEventListener("change", () =>
    persistCurrentSettings((s) => {
      s.callChecklistAck = el("chk-call-ack").checked;
    })
  );

  el("btn-ping-all").addEventListener("click", async () => {
    if (pingingAll) return;
    pingingAll = true;
    try {
      await api().PingAllProfiles();
      await refreshBootstrap();
    } finally {
      pingingAll = false;
    }
  });
  el("btn-import-conf").addEventListener("click", async () => {
    try {
      const p = await api().ImportConfFileDialog();
      if (p) {
        await refreshBootstrap();
        showToast(t().toastSaved);
      }
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-import-qr").addEventListener("click", async () => {
    try {
      const p = await api().ImportQRFileDialog();
      if (p) {
        await refreshBootstrap();
        showToast(t().toastSaved);
      }
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-paste-import").addEventListener("click", () => {
    el("paste-name").value = "";
    el("paste-conf").value = "";
    el("modal-paste").classList.remove("hidden");
  });
  el("btn-gen-warp").addEventListener("click", () => runQuickWarp(true));
  el("btn-new-profile").addEventListener("click", () => openEditor(null));

  el("set-killswitch").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.killSwitch = el("set-killswitch").checked; })
  );
  el("set-cf-transport").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.cloudflareTransport = el("set-cf-transport").value; })
  );
  el("set-cf-striping").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.cloudflareStriping = el("set-cf-striping").value; })
  );
  el("set-guard-mode").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.processGuardMode = el("set-guard-mode").value; })
  );
  el("set-socks-auth").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.socksAuthEnabled = el("set-socks-auth").checked; })
  );
  el("btn-rotate-creds").addEventListener("click", async () => {
    await api().RegenerateSocksCredentials();
    await refreshBootstrap();
    showToast(t().toastCredsRotated);
  });
  el("set-socks-port").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.socksPort = parseInt(el("set-socks-port").value, 10) || 48729; })
  );
  el("set-autoconnect-tg").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.autoConnectOnTelegram = el("set-autoconnect-tg").checked; })
  );
  el("set-autodisconnect-tg").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.disconnectWhenNoTelegram = el("set-autodisconnect-tg").checked; })
  );
  el("set-autofailover").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.autoFailover = el("set-autofailover").checked; })
  );
  el("set-block-ipv6").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.blockIpv6 = el("set-block-ipv6").checked; })
  );
  el("set-doh").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.useDoh = el("set-doh").checked; })
  );
  el("set-http-proxy").addEventListener("change", () =>
    persistCurrentSettings((s) => {
      s.httpProxyEnabled = el("set-http-proxy").checked;
      s.httpProxyPort = parseInt(el("set-http-port").value, 10) || 48739;
    })
  );
  el("set-http-port").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.httpProxyPort = parseInt(el("set-http-port").value, 10) || 48739; })
  );
  el("set-autoconnect-launch").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.autoConnectOnLaunch = el("set-autoconnect-launch").checked; })
  );
  el("set-autostart").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.startWithWindows = el("set-autostart").checked; })
  );
  el("set-min-tray").addEventListener("change", () =>
    persistCurrentSettings((s) => { s.minimizeToTray = el("set-min-tray").checked; })
  );

  el("btn-save-custom-doh").addEventListener("click", () =>
    persistCurrentSettings((s) => {
      s.customDohUrl = el("set-custom-doh-url").value.trim();
      s.customDohServerName = el("set-custom-doh-sni").value.trim();
      s.customDohDialAddr = el("set-custom-doh-ip").value.trim();
    }).then(() => showToast(t().toastSaved))
  );

  el("btn-export-backup").addEventListener("click", async () => {
    try {
      const ok = await api().ExportEncryptedBackupDialog(el("input-backup-pass").value);
      if (ok) showToast(t().toastBackupExported);
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-import-backup").addEventListener("click", async () => {
    try {
      state = await api().ImportEncryptedBackupDialog(el("input-backup-pass").value);
      renderAll();
      showToast(t().toastBackupImported);
    } catch (err) {
      showError(String(err));
    }
  });

  el("form-editor").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api().SaveProfile({
        id: el("ed-id").value,
        name: el("ed-name").value.trim(),
        privateKey: el("ed-priv").value.trim(),
        presharedKey: el("ed-psk").value.trim(),
        clientIp: el("ed-ip").value.trim(),
        dns: el("ed-dns").value.trim(),
        peerPublicKey: el("ed-pub").value.trim(),
        endpoint: el("ed-endpoint").value.trim(),
        keepAlive: parseInt(el("ed-keepalive").value, 10) || 25,
        mtu: parseInt(el("ed-mtu").value, 10) || 1280,
        awgParams: el("ed-awg-raw").value.trim(),
        useDoH: el("ed-use-doh").checked,
        isWarp: !!editingProfileSnapshot?.isWarp,
        masqueKey: editingProfileSnapshot?.masqueKey || "",
        masquePeerPub: editingProfileSnapshot?.masquePeerPub || "",
        masqueIp: editingProfileSnapshot?.masqueIp || "",
        lastPingMs: editingProfileSnapshot?.lastPingMs || 0,
      });
      closeAllModals();
      await refreshBootstrap();
      showToast(t().toastSaved);
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-ed-auto-mtu").addEventListener("click", async () => {
    if (probingMtu) return;
    probingMtu = true;
    applyStaticLabels();
    try {
      const best = await api().DiscoverOptimalMTUForProfile({
        id: el("ed-id").value,
        name: el("ed-name").value.trim(),
        privateKey: el("ed-priv").value.trim(),
        presharedKey: el("ed-psk").value.trim(),
        clientIp: el("ed-ip").value.trim(),
        dns: el("ed-dns").value.trim(),
        peerPublicKey: el("ed-pub").value.trim(),
        endpoint: el("ed-endpoint").value.trim(),
        keepAlive: parseInt(el("ed-keepalive").value, 10) || 25,
        mtu: parseInt(el("ed-mtu").value, 10) || 1280,
        awgParams: el("ed-awg-raw").value.trim(),
        useDoH: el("ed-use-doh").checked,
        isWarp: !!editingProfileSnapshot?.isWarp,
        masqueKey: editingProfileSnapshot?.masqueKey || "",
        masquePeerPub: editingProfileSnapshot?.masquePeerPub || "",
        masqueIp: editingProfileSnapshot?.masqueIp || "",
        lastPingMs: editingProfileSnapshot?.lastPingMs || 0,
      });
      el("ed-mtu").value = best;
      showToast(t().toastMtuFound(best));
    } catch (err) {
      showError(String(err));
    } finally {
      probingMtu = false;
      applyStaticLabels();
    }
  });
  el("btn-awg-off").addEventListener("click", () => { el("ed-awg-raw").value = ""; });
  el("btn-awg-junk").addEventListener("click", async () => {
    el("ed-awg-raw").value = await api().GetAwgPreset("universal_junk");
  });
  el("btn-awg-quic15").addEventListener("click", async () => {
    el("ed-awg-raw").value = await api().GetAwgPreset("quic_mimicry_15");
  });

  el("btn-paste-submit").addEventListener("click", async () => {
    try {
      await api().ImportConfText(el("paste-conf").value, el("paste-name").value);
      closeAllModals();
      await refreshBootstrap();
      showToast(t().toastSaved);
    } catch (err) {
      showError(String(err));
    }
  });
  el("btn-paste-qr-clip").addEventListener("click", async () => {
    try {
      const p = await api().ImportQRFromClipboard();
      if (p) {
        closeAllModals();
        await refreshBootstrap();
        showToast(t().toastSaved);
      }
    } catch (err) {
      showError(String(err));
    }
  });

  el("btn-close-editor").addEventListener("click", closeAllModals);
  el("btn-ed-cancel").addEventListener("click", closeAllModals);
  el("btn-close-paste").addEventListener("click", closeAllModals);
  el("btn-close-qr").addEventListener("click", closeAllModals);

  for (const id of ["modal-editor", "modal-paste", "modal-qr", "modal-diagnostics"]) {
    el(id).addEventListener("click", (ev) => {
      if (ev.target === el(id)) closeAllModals();
    });
  }
  window.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      if (isLangMenuOpen()) {
        closeLangMenu(true);
        return;
      }
      closeAllModals();
    }
  });

  window.addEventListener("dragover", (ev) => ev.preventDefault());
  window.addEventListener("drop", async (ev) => {
    ev.preventDefault();
    try {
      await handleDroppedOrPastedFiles(ev.dataTransfer?.files);
    } catch (err) {
      showError(String(err));
    }
  });
  window.addEventListener("paste", async (ev) => {
    const tag = (document.activeElement?.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea") return;
    try {
      const files = ev.clipboardData?.files;
      if (files && files.length) {
        await handleDroppedOrPastedFiles(files);
        return;
      }
      const txt = ev.clipboardData?.getData("text/plain") || "";
      if (txt.includes("[Interface]") && txt.includes("[Peer]")) {
        await api().ImportConfText(txt, "");
        await refreshBootstrap();
        showToast(t().toastSaved);
        return;
      }
      if (!txt.trim()) {
        const p = await api().ImportQRFromClipboard();
        if (p) {
          await refreshBootstrap();
          showToast(t().toastSaved);
        }
      }
    } catch (err) {
      showError(String(err));
    }
  });
}

let updateCheckSucceeded = false;
let updateCheckInFlight = false;

function subscribeRuntimeEvents() {
  const rt = wailsRuntime();
  if (!rt?.EventsOn) return;

  rt.EventsOn("telemetry", (snap) => {
    if (!state || !snap) return;
    state.connected = snap.connected;
    state.connecting = snap.connecting;
    state.phase = snap.phase;
    state.opEpoch = snap.opEpoch;
    state.connectedSinceUnix = snap.connectedSinceUnix;
    state.activeProfileId = snap.activeProfileId;
    state.lastError = snap.lastError;
    state.lastErrorEpoch = snap.lastErrorEpoch;
    state.stats = snap.stats;
    state.clients = snap.clients;
    state.guardEvents = snap.guardEvents;
    state.rxHistory = snap.rxHistory;
    state.txHistory = snap.txHistory;
    renderStatusAndTelemetry();
    renderClients();
    renderSettingsAndLogs();
  });

  rt.EventsOn("stateChanged", (nextState) => {
    if (!nextState) return;
    const wasConnected = !!state?.connected;
    state = nextState;
    renderAll();
    if (nextState.connected && !wasConnected && !updateCheckSucceeded && !updateCheckInFlight) {
      runUpdateFlow();
    }
  });

  rt.EventsOn("windowShown", (nextState) => {
    if (nextState) {
      state = nextState;
    }
    telemetryConsentDismissedThisVisit = false;
    renderAll();
  });

  rt.EventsOn("failover", (info) => {
    if (info?.profileName) {
      showToast(`${info.profileName} (${info.rttMs} ${t().unitsMs})`);
    }
  });
}

window.addEventListener("DOMContentLoaded", async () => {
  wireEvents();
  subscribeRuntimeEvents();
  await refreshBootstrap();
  try {
    const ver = await api()?.GetAppVersion?.();
    const verEl = el("app-version-label");
    if (verEl && ver) verEl.textContent = `WireGuard Plus · v${ver}`;
  } catch {}
  runUpdateFlow();
});

// ---- Updates: forced update gate + one-time "what's new" ----
function showUpdateOverlay({ badge, title, sub, notes, primaryLabel, onPrimary, secondaryLabel, onSecondary }) {
  el("upd-badge").textContent = badge;
  el("upd-title").textContent = title;
  el("upd-sub").textContent = sub;
  const ul = el("upd-list");
  ul.replaceChildren(...(notes || []).map((n) => { const li = document.createElement("li"); li.textContent = n; return li; }));
  el("upd-primary").textContent = primaryLabel;
  el("upd-primary").onclick = onPrimary;
  const sec = el("upd-secondary");
  sec.classList.toggle("hidden", !secondaryLabel);
  sec.textContent = secondaryLabel || "";
  sec.onclick = onSecondary || null;
  el("upd-overlay").classList.remove("hidden");
}

function notesFor(info) {
  return currentLang() === "ar" ? info.notesAr : info.notesEn;
}

let updateOverlayActive = false;

async function runUpdateFlow() {
  if (updateCheckInFlight) return;
  updateCheckInFlight = true;
  try {
    const upd = await api().CheckForUpdate();
    if (upd?.checkedOk) {
      updateCheckSucceeded = true;
    }
    if (upd?.available) {
      const tr = t();
      const isMandatory = !!upd.mandatory;
      updateOverlayActive = true;
      showUpdateOverlay({
        badge: `v${upd.version}`,
        title: isMandatory ? tr.updTitleForce : tr.updTitleOptional,
        sub: isMandatory ? tr.updSubForce : tr.updSubOptional,
        notes: notesFor(upd),
        primaryLabel: tr.updNow,
        onPrimary: async () => {
          const btn = el("upd-primary");
          if (btn) {
            btn.disabled = true;
            btn.textContent = tr.updInstalling;
          }
          try {
            await api().ApplySelfUpdate(upd.download);
          } catch (_) {
            wailsRuntime()?.BrowserOpenURL(upd.download);
            if (btn) {
              btn.disabled = false;
              btn.textContent = tr.updNow;
            }
          }
        },
        secondaryLabel: isMandatory ? tr.updQuit : tr.updLater,
        onSecondary: isMandatory
          ? () => api().QuitApp()
          : () => {
              el("upd-overlay").classList.add("hidden");
              updateOverlayActive = false;
              maybeShowTelemetryConsent();
            },
      });
      return;
    }
    const info = await api().GetWhatsNew();
    if (info && (info.notesEn?.length || info.notesAr?.length)) {
      const tr = t();
      updateOverlayActive = true;
      showUpdateOverlay({
        badge: `v${info.version}`,
        title: tr.updTitleNew,
        sub: tr.updSubNew,
        notes: notesFor(info),
        primaryLabel: tr.updContinue,
        onPrimary: async () => {
          await api().AckWhatsNew();
          el("upd-overlay").classList.add("hidden");
          updateOverlayActive = false;
          maybeShowTelemetryConsent();
        },
      });
    } else if (info) {
      await api().AckWhatsNew();
    }
  } catch (_) { /* offline: never block */ } finally {
    updateCheckInFlight = false;
    if (!updateOverlayActive) {
      maybeShowTelemetryConsent();
    }
  }
}
