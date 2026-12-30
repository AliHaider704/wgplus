<div align="center">

<img src="docs/assets/banner.webp" alt="WireGuard Plus: WireGuard and AmneziaWG inside Telegram for Windows and Android" width="100%" />

<h1>WireGuard Plus - WireGuard &amp; AmneziaWG Inside Telegram</h1>

[![Latest Release](https://img.shields.io/github/v/release/AliHaider704/wgplus?style=flat-square&color=1A6BB8)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AliHaider704/wgplus/total?style=flat-square&color=1F6F54)](https://github.com/AliHaider704/wgplus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/AliHaider704/wgplus/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AliHaider704/wgplus/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Android 5.0+](https://img.shields.io/badge/Android-5.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)

**WireGuard & AmneziaWG 1.5 inside Telegram only: bypass blocks and DPI throttling on Windows (userspace chat/media with zero VPN/Tailscale conflict, Portable ready, plus isolated Telegram-only call routing) and Android (zero root, keeps Android's VPN slot free) with encrypted voice & video calls.**

<p dir="ltr"><strong>English</strong> · <a href="README.ar.md">العربية</a> · <a href="README.ru.md">Русский</a> · <a href="README.fa.md">فارسی</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a></p>

<p dir="ltr">
  <a href="https://github.com/AliHaider704/wgplus/releases/latest">Download Windows / Android</a> ·
  <a href="docs/COMPARISON.md">Compare vs Proxies &amp; VPNs</a> ·
  <a href="docs/USER_GUIDE.md">User Guide</a>
</p>

| `0 Root` | `0 VPN Slot` | `9 VoIP CIDRs` | `16 KB ELF` |
|:--------:|:------------:|:--------------:|:-----------:|
| LSPatch / Companion | Keeps Tailscale & AdGuard free | Isolated Windows call routes | Aligned 64-bit native libs |

</div>

---

[![Test Lab](https://img.shields.io/badge/Firebase%20Test%20Lab-8%2F8%20Passed%20(v2.2.1)-1F6F54?style=flat-square)](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) [QA Pipeline](docs/QA_PIPELINE.md) | [Privacy](docs/PRIVACY.md) | [FAQ](docs/FAQ.md)

> **Release Verification (`v2.2.1` / `versionCode 31`):** **Firebase Test Lab passed (`8/8` instrumentation tests)** on real OEM phones (`houji` Xiaomi Android 15 / API 35 and `b8q` Samsung Android 17 / API 37) in [Run #52182236622](https://github.com/AliHaider704/wgplus/actions/runs/52182236622). **CI passed `8/8` jobs** in [Run #52182236671](https://github.com/AliHaider704/wgplus/actions/runs/52182236671) (Go `1.27.5` `-race`, Windows desktop runtime tests, `173/173` Android Debug and Release JUnit tests, strict `16 KB` `0x4000` ELF audit, API `28/31/34/35` emulator matrix, Python audits, and Worker tests).

> **Official Sources & Verification:** Download WireGuard Plus only from official [GitHub Releases](https://github.com/AliHaider704/wgplus/releases/latest) or announcements in the official Telegram channel [`@wgplus_official`](https://t.me/wgplus_official). Check every file against the `SHA-256` checksum lists and dual-key offline `Ed25519` `.sig` files published with each release. Avoid third-party repacks.

| Goal | Start here |
|------|------------|
| Set up on Windows 10/11 | [Windows Quickstart](#windows-quickstart-1-minute) and [User Guide](docs/USER_GUIDE.md) |
| Set up on Android (rootless or rooted) | [Android Quickstart](#android-quickstart-3-minutes-rootless-or-rooted) and [User Guide](docs/USER_GUIDE.md) |
| Compare against proxies and system VPNs | [Comparison Guide](docs/COMPARISON.md) |
| Audit privacy, telemetry, and signing | [Privacy](docs/PRIVACY.md) and [Security Model](docs/SECURITY.md) |

---

## Downloads (`v2.2.1`)

| Platform | Download & Size | Notes |
|----------|-----------------|-------|
| **Windows Desktop** | [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) (`22.41 MB`) | Windows 10/11 x64. Single executable, DPAPI vault, System Tray, isolated Telegram call routing |
| **Windows Portable** | [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip) (`8.68 MB`) | Windows 10/11 x64, USB/folder. Includes `portable.flag`, zero AppData writes |
| **Android ARM64 (Recommended)** | [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`) | Android 5.0+ (arm64-v8a). Rootless via LSPatch/Companion or Rooted via LSPosed / Vector |
| **Android ARMv7** | [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) | Android 5.0+ (armeabi-v7a). 32-bit Android devices |
| **Android Universal** | [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`) | Android 5.0+ (arm64 + armv7a). Universal fallback + auto-updater compatible |

Verify downloads against [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)), [`SHA256SUMS-android.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt.sig)), and [`update-manifest.json`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json.sig)), signed offline with dual-key Ed25519. Updates and notices are posted in the [Official Telegram Channel](https://t.me/wgplus_official).

---

## Why WireGuard Plus?

In regions where Telegram is blocked or throttled with Deep Packet Inspection (such as **Iran, Iraq, Jordan**, and similar restricted networks), users usually settle for two flawed options:

- **Public MTProto / SOCKS5 proxies** burn quickly, inject sponsored channels, fail under DPI, and break or expose your IP during voice/video calls.
- **System-wide VPN apps** install Wintun drivers or take Android's sole VPN slot (breaking Tailscale, AdGuard, or work VPNs), slow down local apps and games, and force constant connect/disconnect juggling.

**WireGuard Plus** solves both by running a userspace **WireGuard + AmneziaWG 1.5** engine (`wireguard-go` + `gVisor` netstack) exclusively for Telegram:

| Feature | WireGuard Plus (Win + Android) | System VPN App | MTProto / SOCKS5 Proxy |
|---------|:------------------------------:|:--------------:|:----------------------:|
| **Tunnels only Telegram (browser, games, banking untouched)** | **Yes** | Split-tunnel workarounds only | Yes (chats only) |
| **Keeps VPN slot & Tailscale free (Zero Root on Android)** | **Yes** (isolated Telegram-only routes on Win) | No | Yes |
| **Multi-client Windows support (Portable Telegram, AyuGram, 64Gram, Unigram)** | **Yes** | Per-exe rules if supported | Manual per app |
| **Encrypted voice & video calls (Win Wintun L3 + Android `127.0.0.1` relays)** | **Yes** | Yes | Unreliable / breaks |
| **AmneziaWG 1.5 (`I1`-`I5` QUIC mimicry), WARP & Encrypted DoH** | **Yes** | Rare | No |
| **Strict Kill Switch + `iphlpapi` & Authenticode Loopback Firewall (Win)** | **Yes** | System-wide | No |
| **Zero channel spam / zero proxy ads** | **Yes** | Yes | Often ad-injected |

See the full breakdown in [WireGuard Plus vs Proxies & System VPNs](docs/COMPARISON.md).

---

## Screenshots

### Windows Desktop (`v2.2.1`)

<div align="center">
  <img src="docs/assets/screens/win-en-v221.webp" alt="WireGuard Plus v2.2.1 Windows desktop dark theme showing connected Smart Cloudflare tunnel, server list, Telegram client selector, and essential settings" width="100%" />
</div>

<details>
<summary><strong>More Windows views: Light &amp; Diagnostics</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-en-light-v221.webp" alt="WireGuard Plus v2.2.1 Windows desktop light theme" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-en-diag-v221.webp" alt="WireGuard Plus v2.2.1 Windows diagnostics and synthetic report modal" width="100%" />
</p>

</details>

<details>
<summary><strong>Animated walkthrough (4K lossless WebP, 618 KB / 0.60 MB, 3840x2580): Dark, Light &amp; Diagnostics</strong></summary>

<p align="center">
  <img src="docs/assets/windows-demo-en-v221.webp" alt="4K lossless animated WebP walkthrough of WireGuard Plus v2.2.1 for Windows in English (3840x2580) showing Dark theme, Light theme, and the Diagnostics modal" width="100%" />
</p>

</details>

### Android (In-App Dialog &amp; Companion, `v2.2.1`)

<p align="center">
  <img src="docs/assets/screens/android-dialog-en-v221.webp" alt="WireGuard Plus v2.2.1 Android in-Telegram dialog in dark theme (1:1 UI render)" width="42%" />
  <img src="docs/assets/screens/android-dialog-en-light-v221.webp" alt="WireGuard Plus v2.2.1 Android in-Telegram dialog in light theme (1:1 UI render)" width="42%" />
</p>

<p align="center">
  <img src="docs/assets/screens/android-companion-en-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion app dark theme (1:1 UI render)" width="42%" />
  <img src="docs/assets/screens/android-companion-en-light-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion app light theme (1:1 UI render)" width="42%" />
</p>
<p align="center"><sub>The <code>v2.2.1</code> Android images above are 1:1 UI renders in English (Dark and Light), not Xiaomi 14 / Firebase Test Lab captures.</sub></p>

<details>
<summary><strong>Physical device captures (<code>v2.2.0</code>): Xiaomi 14 (<code>houji</code>, Android 15 / API 35) via Firebase Test Lab</strong></summary>

<p align="center">
  <img src="docs/assets/screens/android-companion-dark-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion app dark theme captured on Xiaomi 14 (houji, Android 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-light-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion app light theme captured on Xiaomi 14 (houji, Android 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-ar-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion app Arabic RTL interface captured on Xiaomi 14 (houji, Android 15 / API 35)" width="31%" />
</p>
<p align="center"><sub>Real hardware screenshots from <code>v2.2.0</code> captured on a Xiaomi 14 (<code>houji</code>, Android 15 / API 35) via Firebase Test Lab (Dark, Light, and Arabic RTL).</sub></p>

</details>

<details>
<summary><strong>Additional UI languages (<code>v2.2.1</code>): Russian, Persian (RTL), Simplified Chinese, Traditional Chinese</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-ru-v221.webp" alt="WireGuard Plus v2.2.1 Windows desktop Russian dark theme" width="48%" />
  <img src="docs/assets/screens/win-fa-v221.webp" alt="WireGuard Plus v2.2.1 Windows desktop Persian RTL dark theme" width="48%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Windows desktop Simplified Chinese dark theme" width="48%" />
  <img src="docs/assets/screens/win-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Windows desktop Traditional Chinese dark theme" width="48%" />
</p>
<p align="center">
  <img src="docs/assets/screens/android-dialog-ru-v221.webp" alt="WireGuard Plus v2.2.1 Android in-app dialog Russian dark theme (1:1 UI render)" width="23%" />
  <img src="docs/assets/screens/android-dialog-fa-v221.webp" alt="WireGuard Plus v2.2.1 Android in-app dialog Persian RTL dark theme (1:1 UI render)" width="23%" />
  <img src="docs/assets/screens/android-dialog-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Android in-app dialog Simplified Chinese dark theme (1:1 UI render)" width="23%" />
  <img src="docs/assets/screens/android-dialog-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Android in-app dialog Traditional Chinese dark theme (1:1 UI render)" width="23%" />
</p>
<p align="center">
  <img src="docs/assets/screens/android-companion-ru-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion Russian dark theme (1:1 UI render)" width="23%" />
  <img src="docs/assets/screens/android-companion-fa-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion Persian RTL dark theme (1:1 UI render)" width="23%" />
  <img src="docs/assets/screens/android-companion-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion Simplified Chinese dark theme (1:1 UI render)" width="23%" />
  <img src="docs/assets/screens/android-companion-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion Traditional Chinese dark theme (1:1 UI render)" width="23%" />
</p>
<p align="center"><sub>Windows previews are captured directly from the live v2.2.1 desktop client. The <code>v2.2.1</code> Russian, Persian, Simplified Chinese, and Traditional Chinese Android images above are 1:1 UI renders (not Xiaomi 14 / Firebase Test Lab captures).</sub></p>

</details>

---

## How It Works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-light.svg" alt="WireGuard Plus architecture: Telegram clients route through gVisor netstack and wgbridge-go with WireGuard/AmneziaWG 1.5 while other apps connect directly" width="100%" />
</picture>

- **Windows**: Detects installed & portable Telegram clients (`Telegram.exe`, `AyuGram.exe`, `64Gram.exe`, `Unigram.exe`, `Forkgram.exe`), tunnels chats/media via `127.0.0.1` SOCKS5 protected by an `iphlpapi` + Authenticode Loopback Process Firewall, and routes voice/video calls through an isolated `WireGuardPlusCalls` Wintun L3 adapter (`10.254.254.2/30`) scoped strictly to Telegram's 9 official call IPv4 CIDRs so browsers, games, Tailscale, and system VPNs stay untouched.
- **Android**: Embeds directly inside **Telegram** (`org.telegram.messenger`, `.beta`, `.web`), **Telegram Plus** (`org.telegram.plus`), **Nagram** (`xyz.nextalone.nagram`), **AyuGram** (`com.radolyn.ayugram`), **Telegraph** (`ir.ilmili.telegraph`, `ir.p2021.telegraph`), **Telegram Gold** (`org.telegram.gold`), **Telegram X** (`org.thunderdog.challegram`), and other `ApplicationLoader`-based forks via non-destructive `XC_MethodHook` hooks (LSPosed / Vector / LSPatch) so it coexists cleanly with modules like **TeleVip**.

> Unofficial community project; not affiliated with Telegram, WireGuard, Cloudflare, or Amnezia.

---

## Core Capabilities

<details>
<summary><strong>Expand all 14 core capabilities (Engine, DPI bypass, Call routing, Security, Battery)</strong></summary>

- **True App-Level Isolation (Zero Android VPN Slot, Zero Tailscale Conflict):** Runs `wireguard-go` + `gVisor` in userspace (`desktopMode` tunes `8192`-deep netstack queues, `128`-packet batching, and `16 MB` TCP windows on PC) so OS traffic outside Telegram never enters the tunnel.
- **AmneziaWG 1.0 / 1.5 (`I1`-`I5`) & Smart Cloudflare Engine (`MASQUE` + `WARP`):** Supports `Jc`/`Jmin`/`Jmax`, `S1`-`S4`, `H1`-`H4`, AmneziaWG 1.5 CPS signature packets (`I1`-`I5` QUIC mimicry), single-step atomic Cloudflare MASQUE (`CurveP256` with per-endpoint TLS caches, `:443` edge priority, dedicated UDP/ICMP priority queues cutting Calls ping to `47-69 ms`, `1280` non-nested PMTUD / `<= 1240` nested safety, and automatic `HTTP/2` TCP fallback), `TCPRecovery(0)` + `NewReno`, `188.114.96-99.*` WARP recognition, `v0a4471` paced registration, unbiased multi-metric Smart Auto with bidirectional switchback and network-scoped cooldowns, and unified `Auto (4x)` multi-channel striping.
- **Go `1.27.5` Engine & `16 KB` Page-Size Compliance (`v2.2.0`):** Shared Go core upgraded to `go 1.27.5` with strict `16 KB` (`0x4000`) ELF `PT_LOAD` alignment on all 64-bit Android native libraries (`libgojni.so`, `libconscrypt_jni.so`, `libspake2.so`).
- **Instant Reconnect, Hub Leases & Battery Hygiene (`v2.2.0`):** Uses monotonic `CLOCK_BOOTTIME` hub leases with `WGP1 v2` epoch fencing, App-Freezer recovery, API 28-guarded network handoff, and tuned Go GC (`SetGCPercent(100)`, `SetMemoryLimit(96 MiB)`). Preserves Telegram caches (`acache`, `stickers`, `emoji`, `tcache`, `video_cache`) and uses relaxed background intervals (`>= 180s/300s`).
- **Android MTProto Speed Booster, Scoped Continuity & Epoch Lifecycle:** Balances MTProto chunk sizing and parallel DC pre-warming (`WgSpeedBooster` / `WgSpeedHooks`), scans for conflicting third-party speed modules, scopes battery and daemon exemptions strictly to active hooked clients with selective `DEEP_APPOPS` revocation, and runs monotonic epoch Connecting/Cancel/Dismiss/Reopen state machines (`WgTunnelStateMachine` on Android and Wails tray/app lifecycle on Windows) with zero Main-Looper bridge I/O.
- **Keystore Continuity, Armored Loopback & Private Diagnostics (`v2.2.0`):** On Windows, combines an `iphlpapi` Process Firewall, `WinVerifyTrust` Authenticode verification (with safe `8.3` short-path normalization via `GetLongPathNameW`), per-install random RFC 1929 SOCKS5 credentials, handle-locked `ApplySelfUpdate`, Admin-ACL `/RL HIGHEST` autostart boundaries, and a fail-closed Kill Switch. On Android, enforces RFC 1929 SOCKS5 auth, caller signing-certificate checks in `KeepaliveStatusProvider`, `WgKeystoreCrypto` continuity (never wipes the Keystore alias on transient TEE errors, with `0600` AES-256-GCM fallback), binary `0600` daemon `WRITE_FILE` IPC, `enc:m1:` AAD encrypted sync mirrors, bounded `2x512KB` private JSONL crash logs, port `9` blackhole Kill Switch fallback, and passphrase-encrypted `.wgplus` exports flagged `IS_SENSITIVE`.
- **Enforced Dual-Key Ed25519 Updater (`v2.2.1` Minimum):** Offline-signed `update-manifest.json` sets a monotonic `minSupportedVersion` floor (`v2.2.1` / `versionCode 31` minimum), verified with `bcprov-jdk15to18:1.87` and `conscrypt-android:2.10.0`. Android installs Tier 3 updates via native `PackageInstaller.Session.openWrite()` (zero `FileProvider`), and Windows applies handle-locked in-place updates.
- **Minimal Opt-Out Usage Counter (`v2.2.0`):** Sends a single Doze-friendly adaptive ping (`>= 4h`, default `6h`, capped at `24h`) with strictly 7 fields / `<= 512 B`, version-rotating `installHash`, zero IP/header storage in Worker code and D1, 1-tap opt-out in Diagnostics, and 100% fail-open behavior (see [docs/PRIVACY.md](docs/PRIVACY.md)).
- **Sovereign 24/7 Sensor Engine & 0ms Instant Wake (`v2.0.3`):** Keeps sessions hot via proactive 115s background rekeys while sleeping at 0% CPU when offline, pre-warms `tgnet` on Android screen-on/unlock and Windows Modern Standby display-on (`GUID_CONSOLE_DISPLAY_STATE`), disables Windows 11 EcoQoS throttling for the background tunnel, eliminates the "Waiting for network" wake flash on verified hot tunnels, auto-caps nested VPN MTU to `1200`, and offers a 1-tap `tg://socks` bind for unpatched/non-root standalone users.
- **Voice & Video Calls Protected (`v2.0.3`):** On Android, creates dedicated per-endpoint local `127.0.0.1` UDP/TCP VoIP relays (`voip_relay.go`) with RFC 5389/5766 STUN/TURN TCP-to-UDP bridging and simultaneous fallback clones directly inside the encrypted tunnel with P2P suppressed. On Windows, the embedded `WireGuardPlusCalls` Wintun L3 adapter (`v0.14.1`) carries `tgcalls` UDP/NAT packets strictly for Telegram's 9 call IPv4 CIDRs (filtering LAN/NetBIOS noise) with `Calls -> Peer-to-Peer: Nobody` enabled inside Telegram Desktop for full IP privacy.
- **Zero-Touch Dynamic Auto-MTU (`v2.0.3`):** Boots safely at `1280` (or `1200` when nested inside another VPN), auto-calibrates live inner MTU in-place (`1280..1420` aligned on 16-byte WireGuard boundaries via `DF=1` ICMP probes while honoring Cloudflare WARP's `1280` cap and `S4` overhead) without dropping sockets, and automatically recalibrates or steps down across Wi-Fi/cellular switches, wake recovery, and TX stalls.
- **Encrypted DoH, Custom DoH & Tunnel Diagnostics:** Resolves endpoints over encrypted DoH (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9`, or your own custom DoH resolver) rejecting bogon/sinkhole IPs, verifies live Exit IP, Country, Telegram DC latency, live `activeMtu`, and UDP readiness, and lets you copy structured diagnostic logs directly into [GitHub Bug Reports](.github/ISSUE_TEMPLATE/bug_report.yml).
- **DPAPI Vault, Portable Mode & Cross-Device Backups:** On Windows, secrets are encrypted with Windows DPAPI (`CryptProtectData`), Portable ZIP keeps all state inside `./wgplus-data/` beside `portable.flag`, and Argon2id + AES-256-GCM `.wgplus` passphrase backups transfer configs safely between PCs. On Android, keys use `AndroidKeyStore` (`AES-256-GCM`) and keys are stripped from world-readable sync mirrors.
- **Continuity, One UI Icon & 6-Language UI (`v2.2.1`):** Automatic Sleep/Wake (`WM_POWERBROADCAST`) and IP change recovery (`handleNetworkSwitch`) + System Tray on Windows; 24/7 silent continuity on Android; adaptive + monochrome vector launcher icon for Samsung One UI; Dark & Light themes in 6 languages: English, Russian, Simplified & Traditional Chinese (LTR), and Arabic & Persian (RTL) with an in-app language switcher.

</details>

---

## Install

### Windows Quickstart (1 Minute)

Requires **Windows 10/11 (x64)** (WebView2 runtime is pre-installed on Windows 10/11).

1. Download [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) or extract [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip).
2. Run `WireGuardPlus.exe` (single executable, no manual driver install needed).
3. Add a server via **Import file**, **Import QR** (image or `Ctrl+V` clipboard), **Paste**, or click **+ Smart Cloudflare** for an instant obfuscated profile, then click **Connect**.
4. In the **Windows Telegram clients** panel, pick your running client (Telegram Desktop, Telegram Desktop Portable, AyuGramDesktop Portable, 64Gram, Unigram, or click **+ Add portable app**) and click **Apply proxy**.
5. For voice & video call privacy on desktop, set **Telegram -> Settings -> Privacy and Security -> Calls -> Peer-to-Peer** to **Nobody** once, then click **Verify route & calls** in WireGuard Plus.

### Android Quickstart (3 Minutes, Rootless or Rooted)

Requires **Android 5.0+** (**Android 11+** for one-time silent Wireless Debugging activation).

1. Download [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`), [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`), or [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`, universal).
2. **Rootless (LSPatch):** Patch any supported client (**Telegram**, **Telegram Plus**, **Nagram**, **AyuGram**, **Telegraph**, **Telegram Gold**, **Telegram X**) using [JingMatrix LSPatch](https://github.com/JingMatrix/LSPatch) in **Portable** (embed WireGuard Plus + any other modules such as TeleVip) or **Local** mode, then install and open **WireGuard Plus** for one-time 6-digit Wireless Debugging pairing.
   - **Rooted (LSPosed / Vector):** Enable **WireGuard Plus** in **LSPosed / Vector -> Modules**, scope your Telegram client(s), reopen Telegram, and grant Root in WireGuard Plus for silent continuity.
3. Open **Telegram -> Settings -> Data and Storage -> Proxy Settings -> WireGuard**, import your `.conf` / QR screenshot / clipboard, tap **Connect**, and run **Verify route & calls**.

Full setup & troubleshooting steps are in [End-User Guide](docs/USER_GUIDE.md).

---

## Windows Verification, SmartScreen & Network Transparency

Verify your downloaded Windows binary against [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([Ed25519 `.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)) in PowerShell:

```powershell
Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256
```

- **About SmartScreen / Defender heuristic warnings (`!ml`):** As an independent open-source project without a paid commercial Authenticode certificate, new Windows Go + Wails releases can trigger an initial *"Windows protected your PC"* prompt or generic heuristic flag. The binary uses **no UPX or runtime packers** and can be built cleanly from source or verified via GitHub Actions SLSA provenance in [`.github/workflows/release-windows.yml`](.github/workflows/release-windows.yml).

<details>
<summary><strong>Outbound Network Transparency (every external endpoint, see docs/PRIVACY.md)</strong></summary>

WireGuard Plus includes no third-party analytics, ad networks, or background crash uploaders without opt-in. Every external connection is strictly one of:

| Purpose | Destination | Trigger |
|---------|-------------|---------|
| Encrypted WireGuard / AWG 1.5 tunnel packets | Your configured `.conf` peer UDP endpoint (or WARP) | Tunnel connect / active |
| Encrypted endpoint hostname resolution (DoH) | `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9` (or your custom DoH URL) | Connect (when host is a domain) |
| Exit IP, Telegram DC & UDP readiness check | `one.one.one.one/cdn-cgi/trace`, `1.1.1.1:53`, Telegram DCs `1/2/4/5` via tunnel | Clicking **Verify route & calls** |
| Anonymous WARP device registration | `https://api.cloudflareclient.com/v0a4471/reg` | Clicking **+ Smart Cloudflare** |
| GitHub release update check | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` | Startup / manual update check |
| Optional sanitized error reports | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics` (write-only Cloud Firestore) | Manual **Send report to developer now** button, or automatic on crash/anomaly only after explicit opt-in (rate-limited) |
| Minimal anonymous usage counter (1-tap opt-out) | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping` (self-hosted Cloudflare Workers + D1) | Adaptive ping (`>= 4h`, default `6h`) unless opted out in **Diagnostics**: 7 fields / `<= 512 B`, rotating `installHash`, zero IP storage, 100% fail-open |

See [docs/PRIVACY.md](docs/PRIVACY.md) for full details.

</details>

---

## Building from Source

```powershell
# 1. Windows Desktop (Go 1.27.5 & Wails v2.17.1): runs Go tests + builds dist/*.exe & Portable.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

# 2. Android Engine & APK (Go + NDK + gomobile + JDK 21 + Android SDK): outputs dist/*.apk
powershell -ExecutionPolicy Bypass -File .\scripts\build-wgbridge.ps1
.\gradlew.bat testReleaseUnitTest assembleRelease
```

See [Build Guide](docs/BUILD_GUIDE.md) for full prerequisites, attestation workflows, and release signing (`keystore.properties`).

---

## Project Layout

```text
desktop-win/    Windows desktop app (Go + Wails v2): Win32 iphlpapi Process Guard, DPAPI vault, client dispatcher, tray & WebView2 UI
app/            Android module (Java): Xposed/LSPatch hooks, UI, Keystore crypto, QR, sovereign continuity
wgbridge-go/    Shared Go engine: wireguard-go, AmneziaWG 1.0/1.5 + WARP, gVisor netstack, SOCKS5, HTTP CONNECT, DoH, kill switch
scripts/        Reproducible build scripts for Windows (build-windows.ps1) and Android (build-wgbridge.ps1)
docs/           User guide, comparison, architecture, build guide, security model, GitHub Pages, and media assets
```

---

## Documentation

- [WireGuard Plus vs Proxies & System VPNs](docs/COMPARISON.md)
- [End-User Installation & Troubleshooting Guide](docs/USER_GUIDE.md)
- [Build Guide](docs/BUILD_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security & Privacy Model](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing & Open Tasks](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Privacy & Transparency](docs/PRIVACY.md)
- [FAQ](docs/FAQ.md)
- [Reporting Vulnerabilities](SECURITY.md)

---

## Credits

Built on [wireguard-go](https://git.zx2c4.com/wireguard-go), [gVisor](https://gvisor.dev), [Wails v2](https://wails.io), [gomobile](https://pkg.go.dev/golang.org/x/mobile), [ZXing](https://github.com/zxing/zxing), [gozxing](https://github.com/makiuchi-d/gozxing), [libadb-android](https://github.com/MuntashirAkon/libadb-android), [Conscrypt](https://conscrypt.org/), and obfuscation protocols from [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go). Each component retains its respective license.

## License

[MIT](LICENSE)
