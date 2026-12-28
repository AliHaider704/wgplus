# Changelog

All notable changes to **WireGuard Plus** (`Windows Desktop` & `Android org.telegram.wgplus.module`) are documented in this file following the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [2.2.1] - 2026-12-27

### Added
- **6-Language Modular App UI (`en`, `ar`, `ru`, `fa`, `zh-CN`, `zh-TW`)**:
  - **Android (`app/src/main/java/org/telegram/wgplus/module/i18n/`)**: Isolated all 6 locales into dedicated `WgLocale*` classes behind a slimmed `WgStrings` facade (`897` LOC, keeping LSPatch/Xposed compatibility without `R.string`), extracted previously hardcoded `UpdateGate`, `WgSpeedBooster`, and `XposedInit` strings, generalized `isRtl()` to cover both `ar` and `fa`, added `zh-Hans`/`zh-CN`/`zh-SG` vs `zh-Hant`/`zh-TW`/`zh-HK`/`zh-MO` normalization, and added an icon-free native-script 6-language picker (`WgDialogModals.showLanguagePickerDialog`).
  - **Windows (`desktop-win/frontend/dist/i18n/`, `desktop-win/internal/config/lang.go`, `desktop-win/internal/syswin/tray_i18n.go`)**: Split `i18n.js` into offline-bundled per-locale ES modules with deterministic `en` fallback, added a keyboard-accessible 6-language selector with offline per-language system font stacks and RTL-safe `dir="rtl"` (`ar` + `fa`), kept diagnostic/URI blocks LTR in RTL mode, and localized system tray menus and tooltips across all 6 languages.
- **Automated Parity & Linguistic Audits (`WgI18nSixLanguageParityTest.java`, `desktop-win/frontend/dist/i18n.test.mjs`, `desktop-win/i18n_test.go`, `scripts/audit-android-apk.py`)**: Enforced 1:1 key parity (`366` Android strings + `61` countries; `254` Windows keys), format-specifier safety, runtime `String.format` smoke checks, `WgLocale*` DEX descriptor presence, `<1500` LOC caps on `WgStrings.java` and `i18n/*.java`, zero `U+2014`, Arabic `تيليجرام` + `\u064B\u0627`, Persian ZWNJ + `تلگرام`, and zero Mainland leaks in `zh-TW`.

### Changed
- **Synchronized Version Bump (`v2.2.1` / `versionCode 31`)**: Updated Android (`app/build.gradle`, `WgStrings.VERSION_LABEL`, `WgUsageCounter.FALLBACK_VERSION_CODE`) and Windows (`desktop-win/updater.go`, `desktop-win/wails.json`) and raised `minSupportedVersion` to `2.2.1` (`versionCode 31`), making `v2.2.1` a mandatory update on Android and Windows.

## [2.2.0] - 2026-12-25

### Added
- **Enforced Dual-Key Ed25519 Updater `B1` (`WgUpdateManifestVerifier.java`, `WgUpdateEnforcer.java`, `WgInAppUpdater.java`, `UpdateGate.java`, `desktop-win/updater.go`, `scripts/sign-windows-sums.go`)**: Added offline-signed `update-manifest.json` verification (`minSupportedVersion = "2.2.0"`, monotonic anti-replay floor with `FLOOR_WRITE_ERR` logging and equal-floor write skip, `P1 > P2 > P3 > P4` modal ladder), Tier 1/2 daemon `INSTALL_STREAM`, Tier 3 zero-dependency native `PackageInstaller.Session.openWrite()` (zero `FileProvider`/`androidx.core`), and offline signing helpers for `SHA256SUMS-android.txt.sig` and `update-manifest.json.sig`.
- **Minimal Opt-Out Anonymous Usage Counter (`WgUsageCounter.java`, `desktop-win/usage_counter.go`, `infra/usage-counter-worker/`, `scripts/fetch-usage-stats.py`)**: Added strictly 7-field (`<= 512 B`) pings with version-rotating SHA-256 `installHash`, 1-tap opt-out, single-anchor `KeepaliveStatusProvider` dedup, HTTPS-only no-redirect transport, server-clamped adaptive `nextPingSec` (`[14400, 86400]`), 100% fail-open handling, zero secondary D1 indexes, disabled Worker observability/invocation logs, and 35-day automatic stale-row purge.
- **Structured Local Crash & Lifecycle Observability (`WgStructuredLogger.java`, `WgMirrorDiagnostics.java`, `wgbridge-go/redact.go`, `slog_ring.go`)**: Added bounded `2x512KB` private JSONL logs with pre-init crash capture, disk redaction, `ApplicationExitInfo`/`ApplicationStartInfo`, and mirror skip diagnostics.
- **Constitutional Locking & Permanent CI Parity (`WgConstitutionalInvariantsTest.java`, `desktop-win/constitutional_invariants_test.go`, `scripts/audit-android-apk.py`, `.github/workflows/ci.yml`)**: Locked Wave 1-4B invariants, `UU-D3` security checks, `S6.5` battery/cache rules, `S6.6` reconnect/handoff/VPN rules, Linux `-race`, `testReleaseUnitTest`, `--strict-16kb`, `scripts-and-worker-tests`, and 40-hex commit-SHA-pinned actions (`release-windows.yml` offline-signing-only).

### Changed
- **Go `1.27.5`, Crypto Upgrades & `16 KB` Alignment**: Upgraded `wgbridge-go` and `desktop-win` to `go 1.27.5` (`quic-go v0.67.0`, updated `connect-ip-go` & `gVisor` with PR `#16455`), pinned `org.bouncycastle:bcprov-jdk15to18:1.87` (`1.81` banned; DEX-verified) and `org.conscrypt:conscrypt-android:2.10.0`, and enforced `16 KB` (`0x4000`) ELF `PT_LOAD` alignment on all 64-bit Android native libraries.
- **Version Cutoff (`v2.2.0` / `versionCode 30`)**: Synchronized Android and Windows to `2.2.0` / `30` with mandatory minimum supported floor `2.2.0`.

### Fixed
- **Doze Lease Self-Kills, Reconnect Hangs & VPN Coexistence (`wgbridge-go/hub_lease.go`, `wgp_control.go`, `WgHubLeaseStore.java`, `WgHubElectionClient.java`, `WgNetworkHandoffHelper.java`)**: Fixed App-Freezer/Doze uncontested lease suicide, post-revoke startup drops, double-rebind races on outer VPN MTU updates (`SetHostLinkMTUOnly`), API `<28` `NET_CAPABILITY_NOT_SUSPENDED` guard, and `masqueWatchdogLoop` backoff preservation (`forceRebindAndHandshakeInternal(false)`).
- **Battery & Cache Hygiene Floor (`ModuleHygieneManager.java`, `KeepaliveStatusProvider.java`, `wgbridge-go/runtime_tuning_android.go`, `fast_netstack.go`)**: Preserved Telegram `acache`/`stickers`/`emoji`/`tcache`/`video_cache` across all cleanup paths, tuned Go GC (`SetGCPercent(100)`, `96 MiB` limit), raised `innerTcpKeepaliveIdle` to `60s`, added half-TTL hub-lease checkpointing, and relaxed background intervals (`>= 180s/300s`).
- **Keystore Continuity, Zero-Argv Daemon Writes & Windows Hardening (`WgKeystoreCrypto.java`, `DaemonProcessHelper.java`, `WgSyncAndCreds.java`, `desktop-win/`)**: Eliminated transient `AndroidKeyStore` alias wipes (`UU-B2`), switched daemon writes to binary `WRITE_FILE` with `Os.umask(0077)` + `O_NOFOLLOW` (`UU-B1`), encrypted mirrors (`enc:m1:` AAD) and `socksPass`, fixed `TUNNEL_START_FAILED` auto-mode hostname fallback, fixed MASQUE H3 goroutine/`evictedAux` churn leaks, and hardened Windows Modern Standby, `DPAPI`, and `/RL HIGHEST` autostart.

## [2.1.3] - 2026-12-06

### Added
- **MASQUE UDP/DNS Priority Queueing (`wgbridge-go/fast_netstack.go`, `masque.go`, `diagnostics_calls.go`)**: Added dedicated bounded priority channels (`priorityPacket` cap `128`, `h2CapsulePipeReader.prioCh` cap `128`) drained ahead of bulk TCP transfers, set `MaxReadFrameSize=32768` + `batchN=8`, and moved `probeUdpDnsOnce` RTT start right before `uConn.Write` with shared verify deadlines (`60ms` exit trace defer), dropping MASQUE Calls UDP latency from `1814 ms` to `47-69 ms`.
- **Cloudflare 2026 Protocol Architecture (`wgbridge-go/masque.go`, `warp.go`, `doh.go`, `bridge.go`)**: Pinned `CurveP256` with isolated per-endpoint TLS caches, prioritized `:443` MASQUE edges, switched to sequential 9s H3 dialing with failed session cleanup, added two-stage `1.1.1.1:53` metal probing (`METAL_TCP_DEGRADED`), updated free WARP registration to `v0a4471` with strict `300ms` pacing, and classified `188.114.96-99.*` Cloudflare WARP subnets uniformly across Go, Android (`WgConfigCodec.java`), and Windows (`desktop-win/profiles.go`).
- **Unbiased Multi-Metric Smart Auto Arbiter & Network-Scoped Switchback (`wgbridge-go/bridge.go`, `masque.go`)**: Scored WARP vs MASQUE symmetrically across Exit IP, Telegram DCs, UDP Calls (`60ms` weight), and handshake RTT with 2-win + 120s anti-flap hysteresis (`shouldSwitchTransport`), bidirectional background challenger probing, `SetHostNetworkSignature` roaming isolation, Wave 1 DoH IP literals, context-cancellable `resolveEndpointFastFallback`, and unified `resolveEffectiveStriping` (`Auto (4x)` / `multi` vs `single`).
- **Monotonic Epoch Lifecycle State Machines (`WgTunnelStateMachine.java`, `desktop-win/app.go`, `profiles.go`, `tray_windows.go`)**: Added process-wide epoch state tracking surviving Android dialog dismiss/reopen, serialized `CANCEL_EXEC` vs `OPS_EXEC` (`sPendingCancelLatch`), cancellable WARP HTTP provisioning (`GenerateWarpConfigJSONForEpoch`), atomic Windows `tryBeginLifecycleOpIfIdle`, `TrayConnecting` amber tray state, and UI error banner auto-clear.
- **Expanded Verification Suite**: Expanded tests to `109` non-live Go tests (`wgbridge-go`), `50` non-live tests across `10` Windows packages (`desktop-win`), and `70` Debug + `70` Release Android JUnit tests.

### Fixed
- **Android Battery & Scoped Client Continuity (`ContinuityBridgeManager.java`, `PrivilegeBridge.java`, `DaemonProcessHelper.java`, `WireGuardManager.java`)**: Restricted daemon/battery exemptions to active hooked+enabled clients with selective `DEEP_APPOPS` revocation (preserving media/mic/storage permissions), cached Keystore/WakeLock IPC, paused idle Go samplers/background TLS probes, and eliminated synchronous JNI/Binder bridge calls from `ModuleLauncherActivity.renderScreen()`.
- **Go & Lifecycle Concurrency Fixes**: Closed `h3Res.creds` data race in `runSmartAutoDualRace`, added missing cancellation guards around fallback `startWireGuardWorker`, fixed `ttfbTrackingConn` close/write timer race, suppressed false error banners on cancelled Windows `QuickConnectWarp`, and avoided redundant Java verify fallback futures when Go already succeeded.

## [2.1.2] - 2026-12-04

### Added
- **Comprehensive Cross-Platform Forensic Diagnostics (`wgbridge-go/diag.go`, `socks5.go`, `doh.go`, `telemetry.go`, `app/.../WgDiagnosticsLog.java`, `WgDiagRichSections.java`, `desktop-win/telemetry.go`)**: Expanded Go/Android/Windows ring and error buffers, added `tcpDialStats`, `dohStats`, `throughput`, `endpointScoreboard`, Go runtime metrics, `Profile Inventory`, `Desync/Sync/IPC/Daemon/Proxy/Hook` audits, burst(3)+30s SOCKS auth throttling, `InvocationTargetException` unwrapping, uncapped local reports, and prioritized `<= 15800` byte Firestore payloads preserving zero-secret redaction and the 12-field Cloud schema.
- **Built-In Cloudflare DoH Fallback & Dial-Blackhole Failover (`wgbridge-go/doh.go`, `bridge.go`)**: Added offline built-in Cloudflare DNS fallback (`162.159.192.1`, `162.159.198.2`) and immediate WARP-to-MASQUE failover when `tcpDialConsecFails >= 4` with zero proxy RX progress.
- **Expanded Verification Suite**: Added Go forensics tests (`diag_forensics_test.go`), Windows enriched diagnostics tests (`telemetry_test.go`), and Android desync/diagnostics/daemon-singleton tests (`WgSyncAndIsolationTest.java`), bringing totals to `79` non-live Go tests, `52` Debug + `52` Release Android JUnit tests, and `10` Windows test packages.

### Fixed
- **15x Single-Stream Upload Bottleneck in `gVisor` (`wgbridge-go/fast_netstack.go`, `masque.go`)**: Disabled RACK (`TCPRecovery(0)`) while preserving `SACK`, `NoDelay`, and `NewReno`, preventing false fast-retransmits triggered by UDP/QUIC/ChaCha20 arrival jitter; enabled `InitialPacketSize=1280` + PMTUD on non-nested MASQUE H3 sessions (while keeping `<= 1240` + disabled PMTUD when nested). Measured live speeds improved from `4.10-6.28 Mbps` single-stream upload to `48.80-65.42 Mbps` (`107.98 Mbps` on 4-stream Smart Auto).
- **Windows WinNAT Excluded Port Collisions in VoIP Relays (`wgbridge-go/voip_relay.go`)**: Updated `bindVoipRelayLoopback` to bind `tcp4 127.0.0.1:0` first across 8 attempts before pairing `udp4`, eliminating intermittent `tcpLn == nil` failures on Windows hosts with WinNAT/Hyper-V excluded TCP ranges.
- **`wgplus_daemon` Process Accumulation & Stale `hookPackages` (`PrivilegeBridge.java`, `KeepaliveStatusProvider.java`, `DaemonProcessHelper.java`, `WgHealthAndContinuity.java`)**: Enforced a 3-layer daemon singleton lifecycle (eliminating leaked `root wgplus_daemon` processes observed on Xiaomi hardware), pruned uninstalled packages from `hookPackages`, and gated `SOCKS_AUTH_DESYNC`/`DESYNC_RESET` behind degraded host checks with `60s->900s` exponential backoff.

## [2.1.1] - 2026-12-03

### Added
- **Single-Step Atomic MASQUE & `HTTP/2` Fallback (`wgbridge-go/masque.go`, `masque_test.go`)**: Atomic MASQUE enrollment eliminating post-enrollment TLS `0x12e` handshake failures, clock-skew-tolerant ephemeral client certificates, LRU TLS/QUIC session/token caching, and automatic `HTTP/2` TCP fallback when UDP/QUIC is throttled.
- **Unbiased Smart Auto Cloudflare Arbiter & 4x Striping (`wgbridge-go/bridge.go`, `fast_netstack.go`)**: Dynamically races MASQUE HTTP/3 vs WARP AWG without artificial RTT bias, enables 4x multi-channel striping by default for Cloudflare profiles, and adds segmented protocol/striping selectors isolated strictly to Cloudflare profiles.
- **Balanced Android MTProto Speed Booster & Conflict Scanner (`WgSpeedBooster.java`, `WgSpeedHooks.java`, `WgSpeedConflictScanner.java`)**: Pre-start chunk sizing, preserved request pacing, and a feature-only external speed conflict scanner (Root LSPosed + Non-Root LSPatch) that avoids false positives on multi-feature mods like TeleVip when DownloadSpeed is disabled, auto-locking 4x striping during active conflict with a 2-choice action dialog.
- **Rich Local Diagnostics & Verification (`WgDiagRichSections.java`, `WgSpeedBoosterTest.java`, `XposedProxyReflectorAccountSlotsTest.java`)**: Untruncated local diagnostic reports across Android and Windows plus expanded unit/cloud matrix coverage (`44` JUnit tests, `7/7` CI jobs, `2/2` real OEM devices on Firebase Test Lab `8/8` instrumentation tests).

### Fixed
- **MASQUE 1180 MTU Ceiling (`wgbridge-go/masque.go`)**: Enforced a safe `1180` MTU ceiling for MASQUE QUIC datagrams to eliminate silent packet blackholing and download/upload stalls on PPPoE and mobile links.
- **R8 Multi-Account Switching & Zero-ANR Proxy Sync (`XposedProxyReflector.java`, `XposedInit.java`, `WgProxyBinder.java`)**: Fixed R8-obfuscated `ConnectionsManager` / `AccountInstance` discovery, eliminated Binder main-thread ANRs, and hooked `LaunchActivity.switchToAccount` so switching Telegram accounts reconnects immediately without hanging on "Connecting to proxy...".

## [2.1.0] - 2026-11-28

### Added
- **Smart Cloudflare Engine (MASQUE HTTP/3 + HTTP/2 & WARP AWG 1.5)**: Made Cloudflare MASQUE (`443` / `8095` / `8443` with `HTTP/2` TCP fallback) the default smart transport alongside WireGuard / AmneziaWG 1.5.
- **Multi-Channel ISP Shaping Breaker & Dual-Tier Speed Booster**: Added 4-channel striping, expanded `gVisor` `NewReno` windows, Telegram DC pre-warming, and `Standard Turbo` / `Premium Hyper` MTProto hooks.

## [2.0.3] - 2026-11-27

### Added
- **Sovereign 24/7 Sensor Engine & `0ms` Instant Wake (`wgbridge-go`, `WgHealthAndContinuity.java`, `desktop-win/internal/syswin/`)**: Added proactive 115s background rekeys, `IsTunnelHotVerified` 0ms foreground resume, `ACTION_SCREEN_ON` / `GUID_CONSOLE_DISPLAY_STATE` pre-warming, Windows 11 EcoQoS throttling opt-out (`DisableProcessPowerThrottling`), offline `~0% CPU` quiescence (`hasActiveOsNetwork` / `HasOutboundIPv4`), and atomic `SocksCredsSnapshot` / `SharedHubSnapshot` reads.
- **Nested-VPN Auto-MTU & Cloudflare WARP Port Fallback (`wgbridge-go/bridge.go`)**: Automatically clamps inner MTU to `1200` when an outer VPN (`tun0` / Wintun) is active (`SetHostLinkMTU`), calibrates live path MTU (`1280..1420`) without dropping active sockets, and rotates unhandshaked WARP peers across `2408 -> 4500 -> 500 -> 1701`.
- **Expanded Verification Coverage**: Split `WgTunnelProber.java` out of `WgHealthAndContinuity.java`, added `WgSecurityAndProviderTest.java`, `WgConfigAndRedactionEdgeTest.java`, `wgbridge-go/security_review_test.go`, `wgbridge-go/triage_fixes_test.go`, and expanded Go (`51` tests), Android (`32` tests), and Windows (`10` packages) regression suites.

### Fixed
- **6h+ Deep-Sleep Zombie Sockets & Multi-Client Collisions**: Fixed TAI64N post-sleep peer rebind timing (`hopActivePeerInternal` + `ResetActiveProxyConnections`), canonical `48729` convergence (`CONVERGE_SHARED`), shared-hub multi-password acceptance (`SetSocksExtraPasswords`), HyperOS 2.0 VoIP loopback routing (`org.webrtc.NetworkMonitor`), and `WgConfigCodec.cleanSingleLine` UAPI newline truncation.
- **Clean Error Propagation & Log Redaction (`WgDiagnosticsLog.java`)**: Stopped swallowing `VirtualMachineError` / `InterruptedException` via `handleCriticalCatch` and added IPv6/JSON token redaction in diagnostic logs.

### Security
- **Explicit Client Certificate Approval (`KeepaliveStatusProvider.java`, `ModuleLauncherActivity.java`)**: Removed silent TOFU and `lastUpdateTime` auto-repin; fixed API 28+ `getApkContentsSigners()` ordering; shipped `12` verified official client certificates (`KNOWN_OFFICIAL_CERTS`) plus an explicit Approve/Reject UI card for custom-signed LSPatch packages.
- **Zero-Argv Daemon Token & Safe Shell Quoting (`DaemonProcessHelper.java`, `UpdateGate.java`)**: Moved minted daemon tokens strictly into the `KeepaliveStatusProvider` Binder `Bundle` reply, added `shellQuoteSingle` / `isSafeToken` / `isSafeComponent` guards, and restricted updater download URLs via `isTrustedReleaseUrl`.
- **Offline Dual-Key Ed25519 Windows Updater (`desktop-win/updater.go`, `scripts/sign-windows-sums.go`)**: Added embedded primary/backup Ed25519 signature verification on `SHA256SUMS-windows.txt.sig`, strict `github.com` / `*.githubusercontent.com` redirect checks, and semver anti-downgrade enforcement.
- **Process Guard Precision & Fail-Closed Go Network (`process_guard_windows.go`, `socks5.go`, `doh.go`)**: Fixed `"ime"` substring matching with `hasWordBoundedToken`, anchored Store `WindowsApps` prefixes, added SHA-256 + `30s` TTL Authenticode caching, made `openFullConePacketConn` fail closed without clearnet fallback, and switched DNS `txID` generation to `crypto/rand`.

## [2.0.0] - 2026-11-25

### Added
- Multiple Telegram instances on Android and Windows (per-client labels).
- Windows: in-place self-update, persistent run-as-administrator for calls.
- Opt-in sanitized diagnostics (off by default) to Cloud Firestore; call no-media watchdog; phone self-check script.
- 3-tier QA pipeline (CI, Firebase Test Lab, on-device).

### Fixed
- 9-hour sleep and Xiaomi tunnel flaps.

## [1.9.0] - 2026-11-23

### Added
- **Dedicated Telegram VoIP Call Relays (Android & Windows)**:
  - **Android (`wgbridge-go/voip_relay.go`, `KeepaliveStatusProvider.java`, `XposedInit.java`)**: Added per-endpoint local `127.0.0.1` UDP/TCP VoIP relays (`StartVoipEndpointRelay`, 16-relay cap, 90s idle reaper) and targeted `Instance$Proxy` / endpoint rewriting for `tgcalls` so voice and video calls pass reliably without breaking connectivity.
  - **Windows (`wgbridge-go/voip_tun_windows.go`, `desktop-win/internal/voiptun/`)**: Embedded official signed Wintun (`v0.14.1`) and added `StartWindowsVoipTun` (`WireGuardPlusCalls`, `10.254.254.2/30`, MTU `1280`) routing strictly the 9 official Telegram VoIP IPv4 CIDRs with endpoint-loop exclusion, full-cone NAT, and exact RFC 1071/768 checksums while leaving normal PC traffic and Tailscale/VPN routes untouched.
- **In-App Diagnostics & Structured GitHub Issue Reporting (`wgbridge-go/diag.go`, `WgDiagnosticsLog.java`, `desktop-win/app.go`, `.github/ISSUE_TEMPLATE/bug_report.yml`)**: Added structured ring-buffer telemetry and a one-click diagnostic report copier formatted for GitHub bug reports.
- **Mandatory Official Channel Prompt (`WireGuardDialog.java`, `ModuleLauncherActivity.java`, `desktop-win/frontend/dist/app.js`)**: Restored the first-launch official channel invitation modal (`@wgplus_official`) across both Android and Windows.

### Fixed
- **Telegram Voice & Video Calls Hanging / Disconnecting**: Resolved post-answer call handshake stalls and drops on both Android (universal, ARM64, and ARMv7 across Telegram/Plus/AyuGram) and Windows Desktop (`AyuGram.exe`, Telegram Desktop).
- **Proxy Login Stalls & False Roaming Disconnects (`wgbridge-go/bridge.go`, `WireGuardManager.java`, `desktop-win/app.go`)**: Fixed hung loading states when signing into Telegram via the local proxy, prevented false tunnel teardowns on transient network-switch probes (`handleNetworkSwitch`), and improved Wi-Fi / Mobile Data continuity.
- **One UI Adaptive & Monochrome Launcher Icon (`app/src/main/res/drawable/ic_launcher_*.xml`, `mipmap-anydpi-v26/`)**: Migrated legacy PNG icon foreground/monochrome layers to crisp adaptive vector drawables so the launcher icon renders cleanly across Samsung One UI and Material You launchers.

### Security
- **Mandatory Android Local SOCKS5 Auth (`WireGuardManager.java`, `wgbridge-go/bridge.go`)**: Enforced RFC 1929 local authentication (`performSocks5ClientAuth`) on Android loopback SOCKS5 connections with `SOCKS_AUTH`/`SOCKS_REJECT` diagnostic auditing.
- **Android Keystore Fail-Closed Encryption (`WgKeystoreCrypto.java`)**: Eliminated plaintext storage fallback; keys now fall back strictly to a `0600` `noBackupFilesDir`-scoped AES-256-GCM key (`enc:v2:`) or fail closed.
- **ContentProvider Caller Signature Verification (`KeepaliveStatusProvider.java`)**: Added SHA-256 signing certificate digest checks alongside package checks for cross-process IPC callers.
- **Windows Loopback Process Guard Authenticode Validation (`desktop-win/internal/guard/process_guard_windows.go`)**: Added `WinVerifyTrust` Authenticode verification (`verifyAuthenticodeCached`) for basename-matched executables so spoofed binaries cannot bypass the strict loopback firewall.
- **Fail-Closed Android Kill Switch & Redacted Backups (`XposedInit.java`, `WireGuardManager.java`, `WireGuardDialog.java`)**: Enforced port `9` blackhole fallback when Kill Switch is armed and the tunnel is down; stripped raw private/preshared keys from `MODE_WORLD_READABLE` sync bundles; switched multi-profile clipboard exports to passphrase-encrypted `wgplus-backup-v1` bundles (`exportEncryptedBackupV1`) flagged `IS_SENSITIVE` on Android 13+.

## [1.8.0] - 2026-11-23

### Added
- **Full Nagram & Vector (LSPosed Fork) Compatibility (`XposedInit.java`, `WireGuardManager.java`, `ContinuityBridgeManager.java`, `AndroidManifest.xml`)**: Added `xyz.nextalone.nagram` to scope/queries/targets, `xposedsharedprefs`, and local mirror sync fallback for `targetSdk 36` clients without `<queries>`.
- **Multi-Client Shared Tunnel UI Sync (`WireGuardManager.java`, `KeepaliveStatusProvider.java`, `ModuleLauncherActivity.java`, `WireGuardDialog.java`)**: Companion app and secondary Telegram clients now display live **Connected** status and active port when another client owns the shared tunnel.
- **Adaptive & Monochrome App Icon (One UI / Material You)**: Replaced `<shape>` adaptive-icon background with `@color/ic_launcher_background`, added `<monochrome>` silhouette assets across all mipmap densities, and passed the launcher icon in `TaskDescription`.
- **Resilient Windows Auto-Updater (`desktop-win/updater.go`, `app.js`)**: Added local SOCKS5 tunnel transport, `github.com/.../releases/latest` redirect fallback, and automatic retry once the tunnel connects.

### Fixed
- **Nagram `NotificationsService` Crash**: Prevented synchronous `stopForeground()` inside `onStartCommand()` that triggered `RemoteServiceException: Context.startForegroundService() did not then call Service.startForeground()`.
- **Mobile UI & Arabic RTL Polish (`WireGuardDialog.java`, `WgStrings.java`)**: Hid the Disconnect button when disconnected, balanced Connect/Reconnect/Disconnect button sizing (`48dp`, single-line, equal `50/50` split in EN & AR), redesigned the Route & Calls verification table with clean RTL alignment and subtle dividers, and shortened verbose copy.
- **Windows Single-Click Server Switching (`desktop-win/app.go`, `app.js`)**: Added `SelectProfile()` for instant 1-click switching while disconnected, prevented 1-second telemetry polls from rebuilding `#profiles-list` mid-click, and fixed `ReferenceError: currentLang is not defined`.
- **Windows Kill Switch Guard on Switch Failure (`desktop-win/app.go`)**: Engaged `StartKillSwitchGuard()` if `Connect()` fails while Kill Switch is enabled.

## [1.7.9] - 2026-11-22

### Added
- **Minimal Version Footer (Windows & Android)**: Added a subtle `WireGuard Plus · v1.7.9` footer at the bottom of the Windows desktop UI, Android companion launcher (`ModuleLauncherActivity`), and in-Telegram settings dialog (`WireGuardDialog`).

### Fixed
- **Download & Upload Balance (`wgbridge-go/fast_netstack.go`, `bridge.go`)**: Tuned asymmetric RX/TX buffers (`rxMax=16MB` desktop / `8MB` mobile, `txMax=1MB`, `batchSize=32`, `CUBIC`) to restore full multi-hundred-Mbps download throughput (`149–265 Mbps` desktop, `145 Mbps` mobile) without outbound UDP burst loss.
- **Fast Initial Connect, Wakeup & Wi-Fi/LTE Roaming (`bridge.go`, `doh.go`, `WireGuardManager.java`)**:
  - Reduced DoH/fallback timeouts (`1200ms`/`1000ms`), accelerated initial handshake escalation (`250ms -> 450ms -> 800ms`), and sped up Phase 2 stall recovery (`3s` ticks -> `6s` hop).
  - Updated `EnsureTunnelAlive` to actively verify handshakes older than `15s` and `UpdatePeerEndpoint` to still hop/re-handshake on the active endpoint if DNS/DoH fails mid-handoff between Wi-Fi and Mobile Data.
- **Android Multi-Client Stability & Fork Compatibility (`WireGuardManager.java`, `XposedInit.java`, `KeepaliveBridgeListenerService.java`)**:
  - Integrated `isUsingSharedHub()` across `isTunnelRunning`, `getActivePort`, `enforceKillSwitchIfDisconnected`, `onAppForegroundChanged`, `runFailoverCheck`, and `handleRoamingEvent`.
  - Fixed `ForegroundServiceDidNotStartInTimeException`, `NoSuchMethodError` on `ConnectionsManager.setProxySettings` in AyuGram, and self-binding `KeepaliveBridgeListenerService` warnings.
- **Windows Official Channel Deep-Link (`desktop-win/frontend/dist/app.js`)**: Switched the channel invite link to `tg://resolve?domain=wgplus_official` so it opens Telegram Desktop directly instead of the browser.

## [1.7.8] - 2026-11-22

### Fixed
- **Upload Throughput Breakthrough (`wgbridge-go/fast_netstack.go`)**: Switched the userspace gVisor TCP congestion controller from `CUBIC` + `TCPRACKLossDetection` to `NewReno` (retaining `SACK` and `TCPDelayEnabled(false)`) and replaced silent outbound TUN packet drops in `WriteNotify` with `closeCh`-guarded backpressure, eliminating false loss-recovery `cwnd` collapses and restoring full upload speed across Windows and Android.
- **Tunnel Stability & Handshake Recovery (`wgbridge-go/bridge.go`)**: Updated `tunnelWatchdogLoop` so initial warmup and routine `>135s` rekeying use soft handshakes on the same UDP socket instead of wiping the WireGuard Noise session (`replace_peers=true`) mid-flight, preventing `2000-5000ms` TCP stalls.
- **Android Multi-Client Shared Tunnel Hub (`KeepaliveStatusProvider`, `WireGuardManager`)**: Added a shared local SOCKS5 hub across simultaneously running Telegram clients (`Telegram`, `Plus`, `AyuGram`, `Telegram Gold`, `Telegraph`, etc.) so all clients reuse one active WireGuard session with zero `PrivateKey` collisions.
- **Standalone Launcher Stability (`ModuleLauncherActivity`)**: Eliminated redundant full-screen `2.5s` `setContentView` rebuilds while connected.

## [1.7.3] - 2026-11-21

### Added
- **Multi-Client Simultaneous Support & Shared Config Sync (`KeepaliveStatusProvider`, `WireGuardManager`)**: Expanded Android module scope to **Telegram**, **Telegram Plus** (`v12.8.1.0+`), **Telegram Web**, **Telegram Beta**, **Telegram Gold**, **Telegraph**, **AyuGram**, and **Telegram X** (`TelegramXBridge`), syncing server profiles, active profile, Kill Switch, auto-connect, DoH, and call settings across all clients simultaneously.
- **Android Adaptive Launcher Icon**: Added crisp dark-slate & blue/emerald adaptive icon assets across `mipmap-*` densities.
- **Lightweight Non-Root Startup & Safe Cache Hygiene (`ModuleHygieneManager`, `NativeBridgeLoader`)**: Offloaded native library loading and auto-connect off the Telegram UI thread, plus safe temporary cache cleanup protecting LSPatch/Xposed, databases, prefs, and DEX/OAT caches.
- **Headless Automation APIs & Build Metadata**: Added `automation_status`, `automation_quick_warp`, `automation_import_conf`, `automation_clean_cache` and `dist/android-build-meta.json`.
- **Official Telegram Channel Invite**: Added a polite one-time notice and link to [`t.me/wgplus_official`](https://t.me/wgplus_official) after first successful connection on Android and Windows.

### Changed
- **73% Android APK Size Reduction**: Enabled R8 minification (`minifyEnabled true`), `shrinkResources true`, NDK `llvm-strip --strip-unneeded`, `gomobile -trimpath -ldflags="-s -w -buildid="`, BouncyCastle PQC table excludes, and ABI splits (`5.08 MB` arm64-v8a / `5.04 MB` armeabi-v7a / `11.26 MB` universal vs `18.82 MB` previously).
- **Bilingual MSA (`تيليجرام`) & Progressive UI Overhaul**: Refined zero-state onboarding, single primary CTA rule, 3-state handshake diagnostics with inline AWG 1.5/WARP recovery, and zero language leakage across Android & Windows.
- **8K Showcase Assets**: Regenerated `docs/assets/` showcase banners, Android/Windows screens, and `WireGuardPlus-Windows-Walkthrough.mp4` at 8K (`7680x4320`).

### Fixed
- **Eliminated Repeated Magisk Superuser Toasts (`PrivilegeBridge`, `ContinuityBridgeManager`)**: Consolidated root daemon bootstrap into a single per-boot `su -c` call (`bootstrapRootOncePerBoot`) with Binder IPC afterwards.

## [1.7.1] - 2026-11-20

### Fixed
- **Windows always-on after reboot/sleep**: Start with Windows, Auto-Connect when Telegram opens, and the new Auto-Connect When App Starts are now enabled by default (existing installs are migrated once, schema v2). The app now connects the active profile automatically at launch with retries while the network comes up, re-connects after sleep/resume, and re-syncs the HKCU Run entry on every start.

## [1.7.0] - 2026-11-20

### Added
- **Shared Free WARP (AWG 1.5) Core Provisioner (`wgbridge-go/warp.go`)**: Exported `GenerateWarpConfigJSON()` from the shared Go core (accessible to both Windows and Android via `gomobile`) generating X25519 WireGuard keys, registering anonymous Cloudflare WARP configs with AmneziaWG 1.5 QUIC mimicry (`Jc=4;Jmin=40;Jmax=120;I1=...`) + 3-byte `Reserved`, and registering IPv4 DoH fallback hints automatically.
- **1-Click Free WARP (AWG 1.5) on Windows (`desktop-win/`)**: Added `App.QuickConnectWarp(forceNew)` and a focal **1-Click Free WARP (AWG 1.5)** button that provisions or reuses a Free WARP profile, connects the tunnel, automatically pushes the authenticated `tg://socks` link to running/enabled Telegram Desktop clients (or copies to clipboard if none are detected), and runs live route + UDP call verification in one click.
- **1-Tap Free WARP (AWG 1.5) & Full AWG 1.5 on Android (`app/`)**: Rebuilt `wgbridge.aar` with AWG 1.5 + Cloudflare WARP `Reserved` handshake support, extended `TunnelConfig` and `.conf`/JSON serializers with `I1`-`I5` and `Reserved` fields, added an **AWG 1.5 QUIC** preset button, and added **1-Tap Free WARP (AWG 1.5)** actions in both `WireGuardDialog` and `ModuleLauncherActivity`.

## [1.6.1] - 2026-11-20

### Fixed
- **Free WARP (AWG 1.5) Handshake Compatibility (`wgbridge-go/awg_bind.go`)**: Fixed Cloudflare WARP 3-byte `Reserved` (`client_id`) header handling so `Reserved` octets `[1..3]` are stamped outside standard WireGuard `MAC1`/`MAC2` calculation (instead of recomputing `MAC1` and clearing `MAC2` as required only for AmneziaWG `H1`-`H4` custom headers), and validated inbound `MAC1` with zeroed `Reserved` bytes prior to stripping `[1..3]`. Previously, Cloudflare's `boringtun` edge silently dropped outbound handshake initiations and `awgBind` rejected inbound server responses.
- **WARP Fallback Hint (`desktop-win/internal/warp/warp_gen.go`)**: Registered Cloudflare's returned peer IPv4 address via `wgbridge.RegisterEndpointIpHint("engage.cloudflareclient.com", ...)` during anonymous WARP registration as an offline DoH fallback hint.

### Added
- **Cloudflare `boringtun` Interoperability Test (`wgbridge-go/bridge_desktop_test.go`)**: Added `TestWarpReservedCloudflareBoringtunInteroperability` plus strict `verifyMac1ZeroedReserved` wire checks in `TestAwg15CpsSignaturePacketsAndReservedBytes` verifying full AWG 1.5 `I1` + `Jc` + `Reserved` SOCKS5 TCP and UDP flow against an unmodified WireGuard server.

## [1.6.0] - 2026-11-19

### Added
- **WireGuard Plus for Windows Desktop (`desktop-win/`)**:
  - **Zero-Admin, Zero-Wintun Architecture (`asInvoker`)**: Runs completely in userspace with zero kernel drivers, zero UAC prompts, and zero routing conflicts with Tailscale, AdGuard, corporate VPNs, or gaming traffic.
  - **Multi-Client Detection & Dispatch (`internal/clients/`)**: Automatically detects installed and portable Windows Telegram clients (**Telegram Desktop**, **Telegram Desktop Portable**, **AyuGramDesktop Portable**, **64Gram**, **Forkgram**, **Unigram Microsoft Store**), tracks per-client TCP/UDP telemetry, supports **+ Add Portable `.exe`**, and dispatches authenticated `tg://socks` links in one click.
  - **Zero-Admin `iphlpapi` Loopback Process Firewall (`internal/guard/`)**: Verifies owning PIDs and executable image paths (`GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageName`) before relaying traffic on `127.0.0.1`, blocking unauthorized local probes in `Strict` mode alongside per-install RFC 1929 SOCKS5 authentication and a fail-closed Kill Switch.
  - **DPAPI Vault, Portable Mode & Argon2id Backups (`internal/vault/`)**: Encrypts secrets via Windows `CryptProtectData`, keeps all vault/WebView2 state inside `./wgplus-data/` whenever `portable.flag` sits beside `WireGuardPlus.exe`, and supports passphrase-protected Argon2id + AES-256-GCM `.wgplus` exports for moving setups between PCs.
  - **1-Click Free WARP (`AWG 1.5`), QR Clipboard DIB Decoder & Auto-Failover**: Registers anonymous Cloudflare WARP profiles preconfigured with AmneziaWG 1.5 QUIC mimicry (`internal/warp/`), decodes standard and inverted QR screenshots straight from Win32 `CF_DIB` clipboard or files (`internal/qr/`), and fails over to the lowest-latency backup server when handshakes stall (`internal/watchdog/`).
  - **Sleep/Wake Continuity & Pure-Go Win32 Tray (`internal/syswin/`)**: Handles `WM_POWERBROADCAST` resume and `NotifyIpInterfaceChange` IP change recovery, pure-Go System Tray controls, and optional `HKCU` `--minimized` startup in full Dark/Light + English (LTR) / Arabic (RTL) WebView2 UI (`Wails v2`).
- **Upgraded Shared Go Engine (`wgbridge-go/`)**:
  - Added desktop netstack tuning (`SetDesktopMode`: `8192` queue / `128` batch / `16 MB` TX/RX windows, parallel cached tunnel DNS, dynamic `SetBlockIPv6`).
  - Added AmneziaWG 1.5 CPS signature packet support (`I1`-`I5` QUIC mimicry), Cloudflare WARP 3-byte `Reserved` header stamping with BLAKE2s `MAC1` recomputation (`awg_bind.go`), `SetCustomDoH`, optional local `HTTP CONNECT` proxy (`http_proxy.go`), build-tag-isolated `!android` guard hooks (`desktop_api.go`), 1-second live throughput & per-client telemetry (`telemetry.go`), and Telegram `DC1`/`DC2`/`DC4`/`DC5` + UDP call diagnostics (`diagnostics_calls.go`).
- **Windows Release CI & Build Provenance (`.github/workflows/release-windows.yml`, `scripts/build-windows.ps1`)**:
  - Builds & `--self-check` verifies `WireGuardPlus-Windows-x64.exe` and `WireGuardPlus-Windows-x64-Portable.zip` with SLSA build provenance (`actions/attest-build-provenance@v2`).
- **Dual-Platform Documentation & Media**:
  - Updated `README.md`, `README.ar.md`, `docs/*`, GitHub Pages (`docs/index.html`), Windows screenshots showcase, animated `windows-demo.gif`, and 720p `WireGuardPlus-Windows-Walkthrough.mp4`.

## [1.5.0] - 2026-11-16

### Added
- **Self-Contained Sovereign Silent Continuity (Zero External Helper Apps)**:
  - **`WgAdbConnectionManager`, `BuiltinAdbKeyManager` & `AdbPairingService`**: Built-in SPAKE2 + Conscrypt TLS 1.3 Wireless Debugging client (`libadb-android:3.1.1`) storing its RSA-2048 identity encrypted in `AndroidKeyStore` (`AES-256-GCM`), paired once via a 6-digit notification `RemoteInput` reply on Android 11+ with automatic silent `WRITE_SECURE_SETTINGS` Wi-Fi reconnection and dynamic local loopback TCP auto-heal (`adb_tcp_port`, e.g. `5561`) when switching to Mobile Data.
  - **`PrivilegeBridge` & `DaemonProcessHelper`**: Unified dual-mode continuity engine supporting Root (`uid=0`, `oom_score_adj = -800`, foreground cpuset), detached loopback-authenticated `wgplus_daemon`, and direct self-granted `SET_PROCESS_LIMIT` Binder `IActivityManager.setProcessImportant` (`adj=200` `force-imp`), applying `deviceidle`, Samsung MARs, `appops`, `netpolicy`, and `max_phantom_processes` exemptions silently.
  - **`BootContinuityReceiver` & Passive Wi-Fi Callback**: Automatically re-applies stealth protection on `LOCKED_BOOT_COMPLETED`, `BOOT_COMPLETED`, `MY_PACKAGE_REPLACED`, and Wi-Fi availability changes with zero ongoing notifications.
  - **Plain Non-Technical Companion UI**: Simplified Arabic (`RTL`) and English (`LTR`) status strings in `ModuleLauncherActivity` and `WgStrings` with zero internal protocol or debugging jargon.

### Removed
- Complete removal of third-party Shizuku integration (`ShizukuBridge`, `ShizukuClientProvider`, `ShizukuProcessHelper`, `moe.shizuku.api.BinderContainer`, `<queries>` entries, and `moe.shizuku.manager.permission.API_V23`).

### Fixed
- **Notification Permission Sequencing**: Requests `POST_NOTIFICATIONS` before opening Wireless Debugging Developer Options on Android 13+, and strips `RemoteInput` before stopping/cancelling the pairing notification so `LIFETIME_EXTENDED_BY_DIRECT_REPLY` clears immediately upon submission.
- **Fast Daemon Bootstrap Race**: Registers the `wgplus_daemon` loopback endpoint with `KeepaliveStatusProvider` prior to running asynchronous OS exemptions (`wgplus-daemon-init`) and prevents unprivileged fallback shells from invoking `pm grant` under app UID.

## [1.4.0] - 2026-11-10

### Added
- **24/7 Silent Hybrid Continuity Engine (Zero Root, Zero Persistent Notification, Zero Samsung "1 Active App" Banner)**:
  - **`ShizukuBridge`, `ShizukuClientProvider`, `ShizukuProcessHelper` & `moe.shizuku.api.BinderContainer`**: Pure Android-SDK Shizuku v13 client receiving live `IShizukuService` binders via `sendBinder` and `REQUEST_BINDER`, applying `deviceidle` Doze + Samsung MARs whitelist, `netpolicy` unrestricted background allowance, `exempted` standby bucket, and `IActivityManager.setProcessImportant` (`adj=200` `force-imp` + `mKeepSEMPrcp` token) cleanly without third-party dependencies.
  - **`KeepaliveBridgeListenerService` (Zero-Capture Silent Boot Guard)**: Declared with empty `default_filter_types` and `disabled_filter_types="ongoing|conversations|alerting|silent"` so zero user notifications are ever read or processed, binding Telegram's `NotificationsService` (`BIND_AUTO_CREATE | BIND_IMPORTANT | BIND_INCLUDE_CAPABILITIES`) to hold `adj=200 / BFGS` silently across Deep Doze and device reboots even before Shizuku is restarted.
  - **`KeepaliveStatusProvider` & `ContinuityBridgeManager`**: Synchronous IPC bridge between hooked Telegram (`XposedInit` / `WireGuardManager`) and the companion app, automatically stripping ongoing FGS notification `49107` whenever Hybrid or Boot Guard protection is active, while transparently falling back to Foreground Service keepalive when neither is configured.
  - **Companion App Hybrid Card (`ModuleLauncherActivity`)**: Added live Hybrid tier telemetry, Stealth mode toggle, one-tap Shizuku authorization + OS exemption setup, and one-tap Boot Guard launcher in Arabic (`RTL`) and English (`LTR`).

## [1.3.0] - 2026-11-05

### Added
- **AmneziaWG Censorship & DPI Obfuscation (`awg_bind.go`)**:
  - Full userspace support for `Jc`, `Jmin`, `Jmax` random pre-handshake junk packets, `S1..S4` packet size padding, and `H1..H4` custom message type headers (single uint32 or `min-max` dynamic ranges) with Curve25519 public-key derivation and BLAKE2s-128 `MAC1` recalculation.
  - One-tap **Client junk preset** (`Jc=4, Jmin=50, Jmax=250`) in the collapsible DPI Obfuscation panel that works against standard WireGuard servers without server modifications.
- **One-Tap Multi-Profile Ping & Auto-Select Fastest (`ProbeEndpointHandshakeMs`)**:
  - Concurrent isolated cryptographic WireGuard/AmneziaWG handshakes measure real millisecond RTT across all saved profiles without interrupting an active tunnel, displaying live `ms` tags on each profile row and switching automatically to the fastest server.
- **Auto-Failover Health Watchdog**:
  - Optional `25s` health monitor detecting stale handshakes or tunnel drops and failing over automatically to the fastest reachable backup profile.
- **Strict Telegram Kill Switch (`StartKillSwitchGuard`)**:
  - Fail-closed loopback SOCKS5 guard port binding both `ConnectionsManager` (`tgnet`) and `VoIP` (`Instance.makeNativeInstance`) on cold start, manual disconnect, and unexpected drops so zero Telegram packets ever leak over direct ISP sockets.
- **Encrypted DNS-over-HTTPS (`DoH`, `RFC 8484`) Endpoint Resolver (`doh.go`)**:
  - Direct-IP TLS resolution (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`) for VPN `Endpoint` hostnames with ISP sinkhole/bogon (`0.0.0.0`, `127.0.0.0/8`) rejection and zero plaintext port-53 DNS leakage.
- **Auto-MTU Path Finder & Smart Idle Keepalive Battery Saver**:
  - One-tap path MTU discovery (`1420 -> 1392 -> 1360 -> 1320 -> 1280`) for `4G/5G` and PPPoE links, plus `ActivityLifecycleCallbacks` background detection pausing `persistent_keepalive_interval` to `0` after `90s` idle and restoring `25s` immediately on foreground resume.
- **Pure-Java Gallery QR Import/Export & Multi-Profile JSON Backup (`WgQrCodec.java`)**:
  - Import profiles from gallery QR screenshots (`0x5748`, supporting both light and dark-mode inverted QR images with zero `CAMERA` permission), display scannable high-contrast QR modals for any profile, and export/restore all profiles via `wgplus-backup-v1` JSON.

## [1.2.1] - 2026-11-05

### Fixed
- **Home Screen Launcher Icon Disappearing**:
  - Removed `de.robv.android.xposed.category.MODULE_SETTINGS` from `ModuleLauncherActivity` in `AndroidManifest.xml`, added standard `@android:drawable/sym_def_app_icon` resource declaration, and enforced `COMPONENT_ENABLED_STATE_ENABLED` at startup.
- **Multi-Profile Import Overwriting Existing Server**:
  - Added `WireGuardManager.importConfAsProfile` with synchronous `.commit()` persistence and hooked `org.telegram.ui.LaunchActivity.onActivityResult` directly on Telegram's DEX classloader.
- **Direct Tap-to-Switch & Inline Profile Deletion**:
  - Replaced horizontal chip strip with vertical Saved Profiles rows (`wg_connected_profile_id`) and inline `Edit` / `Delete` controls (`44dp` tap targets).

## [1.2.0] - 2026-11-05

### Added
- **Voice & Video Calls over WireGuard (`VoIP` / `tgcalls`)** via RFC 1928 `UDP ASSOCIATE` (`0x03`) + dual-layer `"mainconfig"` and `Instance.makeNativeInstance` hooks.
- **Multi-Profile Management, `.conf` File Import/Export, Keystore `AES-256-GCM` Encryption & Full ISO/IEEE/MADR Spec Suite**.

## [1.1.0] - 2026-11-05

### Added
- Zero-leak Arabic (`RTL`) and English (`LTR`) localization catalog (`WgStrings`) + WCAG AA Dark/Light theme tokens (`WgTheme`).

## [1.0.3] - 2026-11-05

### Added
- End-to-end tunnel verification (`verifyTunnel`) checking Exit IP, Country, TLS latency, and Telegram DC2 reachability.

## [1.0.2] - 2026-11-05

### Fixed
- Resolved `NoClassDefFoundError: wgbridge.Wgbridge` under LSPatch `InMemoryDexClassLoader` (`go.Seq` guard + Android 14+ `0500` DCL permissions) and unified PKCS12 release signing.

## [1.0.0] - 2026-11-04

### Added
- Initial userspace Go WireGuard (`wireguard-go` + `netstack`) to local TCP SOCKS5 bridge, Xposed `ProxyListActivity` integration, and `.conf` clipboard parser.
