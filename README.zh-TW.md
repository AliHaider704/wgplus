<div align="center">

<img src="docs/assets/banner.webp" alt="WireGuard Plus：在 Windows 與 Android 的 Telegram 內執行 WireGuard 與 AmneziaWG" width="100%" />

<h1>WireGuard Plus - 在 Telegram 內執行 WireGuard 與 AmneziaWG</h1>

[![Latest Release](https://img.shields.io/github/v/release/AliHaider704/wgplus?style=flat-square&color=1A6BB8)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AliHaider704/wgplus/total?style=flat-square&color=1F6F54)](https://github.com/AliHaider704/wgplus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/AliHaider704/wgplus/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AliHaider704/wgplus/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Android 5.0+](https://img.shields.io/badge/Android-5.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)

**僅在 Telegram 內執行 WireGuard 與 AmneziaWG 1.5：在 Windows（使用者空間聊天與媒體代理，與系統 VPN / Tailscale 零衝突，支援免安裝版，並提供隔離的 Telegram 專用通話路由）與 Android（免 Root，不佔用系統 VPN 插槽）上繞過封鎖與 DPI 限速，同時保護加密語音與視訊通話。**

<p dir="ltr"><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.ru.md">Русский</a> · <a href="README.fa.md">فارسی</a> · <a href="README.zh-CN.md">简体中文</a> · <strong>繁體中文</strong></p>

<p dir="ltr">
  <a href="https://github.com/AliHaider704/wgplus/releases/latest">下載 Windows / Android</a> ·
  <a href="docs/COMPARISON.zh-TW.md">與代理及系統 VPN 比較</a> ·
  <a href="docs/USER_GUIDE.zh-TW.md">使用指南</a>
</p>

| `0 Root` | `0 VPN 插槽` | `9 VoIP CIDR` | `16 KB ELF` |
|:--------:|:------------:|:-------------:|:-----------:|
| LSPatch / Companion | 保留 Tailscale 與 AdGuard | 隔離的 Windows 通話路由 | 64 位元原生函式庫對齊 |

</div>

---

[![Test Lab](https://img.shields.io/badge/Firebase%20Test%20Lab-8%2F8%20Passed%20(v2.2.1)-1F6F54?style=flat-square)](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) [QA Pipeline](docs/QA_PIPELINE.md) | [隱私與透明度](docs/PRIVACY.zh-TW.md) | [常見問題](docs/FAQ.zh-TW.md)

> **版本驗證（`v2.2.1` / `versionCode 31`）：** **Firebase Test Lab 測試全數合格（`8/8` 項儀器測試）**，測試裝置為實體 OEM 手機（`houji` 小米 Android 15 / API 35 與 `b8q` 三星 Android 17 / API 37），詳見 [Run #52182236622](https://github.com/AliHaider704/wgplus/actions/runs/52182236622)。**CI 全部 `8/8` 項工作皆成功**，詳見 [Run #52182236671](https://github.com/AliHaider704/wgplus/actions/runs/52182236671)（Go `1.27.5` `-race`、Windows 桌面執行期測試、`173/173` 項 Android Debug 與 Release JUnit 測試、嚴格 `16 KB` `0x4000` ELF 稽核、API `28/31/34/35` 模擬器矩陣、Python 稽核與 Worker 測試）。

> **官方來源與驗證：** 請僅從官方 [GitHub Releases](https://github.com/AliHaider704/wgplus/releases/latest) 或 [Telegram 官方頻道](https://t.me/wgplus_official)（`@wgplus_official`）公告下載 WireGuard Plus。每次發行皆附有 `SHA-256` 雜湊清單與離線雙金鑰 `Ed25519` `.sig` 簽章檔案，請核對後再使用，並避免來路不明的重新打包檔案。

| 目標 | 從這裡開始 |
|------|------------|
| 在 Windows 10/11 上設定 | [Windows 快速上手](#windows-快速上手1-分鐘) 與 [使用指南](docs/USER_GUIDE.zh-TW.md) |
| 在 Android 上設定（免 Root 或已 Root） | [Android 快速上手](#android-快速上手3-分鐘免-root-或已-root) 與 [使用指南](docs/USER_GUIDE.zh-TW.md) |
| 比較代理伺服器與系統 VPN | [比較說明](docs/COMPARISON.zh-TW.md) |
| 稽核隱私、計數與簽章機制 | [隱私與透明度](docs/PRIVACY.zh-TW.md) 與 [安全性模型](docs/SECURITY.zh-TW.md) |

---

## 下載（`v2.2.1`）

| 平台 | 下載與大小 | 備註 |
|------|------------|------|
| **Windows 桌面版** | [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe)（`22.41 MB`） | Windows 10/11 x64。單一可執行檔、DPAPI 保險箱、系統匣、隔離的 Telegram 通話路由 |
| **Windows 免安裝版** | [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip)（`8.68 MB`） | Windows 10/11 x64、隨身碟/資料夾。內含 `portable.flag`，零 AppData 寫入 |
| **Android ARM64（建議）** | [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk)（`7.08 MB`） | Android 5.0+ (arm64-v8a)。免 Root（LSPatch/Companion）或已 Root（LSPosed / Vector） |
| **Android ARMv7** | [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk)（`7.18 MB`） | Android 5.0+ (armeabi-v7a)。32 位元 Android 裝置 |
| **Android 通用版** | [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk)（`13.21 MB`） | Android 5.0+ (arm64 + armv7a)。通用相容版本，相容自動更新器 |

請對照 [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt)（[`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)）、[`SHA256SUMS-android.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt)（[`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt.sig)）與 [`update-manifest.json`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json)（[`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json.sig)）驗證下載檔案；上述清單皆使用離線雙金鑰 Ed25519 簽章。更新與公告請關注 [Telegram 官方頻道](https://t.me/wgplus_official)。

---

## 為何選擇 WireGuard Plus？

在 Telegram 遭到封鎖或深度封包檢測（DPI）限速的地區（例如**伊朗、伊拉克、約旦**及類似受限網路），使用者通常只能在兩種有明顯缺點的方案間妥協：

- **公開 MTProto / SOCKS5 代理**很快就會失效、常塞入贊助頻道、面對 DPI 容易斷線，且在語音/視訊通話時會失敗或洩漏真實 IP。
- **系統層級 VPN 應用程式**會安裝 Wintun 驅動程式或佔用 Android 唯一的 VPN 插槽（導致 Tailscale、AdGuard 或公司 VPN 無法並存），拖慢一般應用程式與遊戲，還得反覆切換連線。

**WireGuard Plus** 透過專為 Telegram 執行的使用者空間 **WireGuard + AmneziaWG 1.5** 引擎（`wireguard-go` + `gVisor` netstack），同時解決這兩個問題：

| 功能 | WireGuard Plus (Win + Android) | 系統 VPN 應用程式 | MTProto / SOCKS5 代理 |
|------|:------------------------------:|:-----------------:|:---------------------:|
| **僅導向 Telegram（不影響瀏覽器、遊戲與網銀）** | **是** | 僅靠分流權宜做法 | 是（僅限聊天） |
| **保留 VPN 插槽與 Tailscale（Android 免 Root）** | **是**（Windows 使用隔離的 Telegram 專用路由） | 否 | 是 |
| **Windows 多用戶端支援（免安裝版 Telegram、AyuGram、64Gram、Unigram）** | **是** | 視是否支援單一執行檔規則 | 須逐一手動設定 |
| **加密語音與視訊通話（Win Wintun L3 + Android `127.0.0.1` 中繼）** | **是** | 是 | 不穩定/易斷線 |
| **AmneziaWG 1.5（`I1`-`I5` QUIC 偽裝）、WARP 與加密 DoH** | **是** | 少見 | 否 |
| **嚴格斷線保護 + `iphlpapi` 與 Authenticode 迴路防火牆（Win）** | **是** | 系統層級 | 否 |
| **零頻道廣告 / 零代理贊助訊息** | **是** | 是 | 經常遭廣告注入 |

完整分析請見 [WireGuard Plus 與代理及系統 VPN 比較](docs/COMPARISON.zh-TW.md)。

---

## 畫面截圖

### Windows 桌面版（`v2.2.1`）

<div align="center">
  <img src="docs/assets/screens/win-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Windows 桌面版繁體中文深色主題介面" width="100%" />
</div>

<details>
<summary><strong>更多 Windows 畫面：淺色主題與診斷視窗</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-zh-tw-light-v221.webp" alt="WireGuard Plus v2.2.1 Windows 桌面版繁體中文淺色主題介面" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-zh-tw-diag-v221.webp" alt="WireGuard Plus v2.2.1 Windows 繁體中文診斷與範例報告視窗" width="100%" />
</p>

</details>

<details>
<summary><strong>動畫導覽（4K 無損 WebP，731 KB / 0.71 MB，3840x2580）：深色、淺色與診斷視窗</strong></summary>

<p align="center">
  <img src="docs/assets/windows-demo-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Windows 桌面版繁體中文 4K 無損動畫 WebP 導覽（3840x2580）：呈現深色主題、淺色主題以及診斷視窗" width="100%" />
</p>

</details>

### Android（應用程式內對話框與 Companion，`v2.2.1`）

<p align="center">
  <img src="docs/assets/screens/android-dialog-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Android 應用程式內繁體中文深色主題對話框（1:1 介面繪製）" width="42%" />
  <img src="docs/assets/screens/android-dialog-zh-tw-light-v221.webp" alt="WireGuard Plus v2.2.1 Android 應用程式內繁體中文淺色主題對話框（1:1 介面繪製）" width="42%" />
</p>

<p align="center">
  <img src="docs/assets/screens/android-companion-zh-tw-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion 應用程式繁體中文深色主題 1:1 介面繪製" width="42%" />
  <img src="docs/assets/screens/android-companion-zh-tw-light-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion 應用程式繁體中文淺色主題 1:1 介面繪製" width="42%" />
</p>
<p align="center"><sub>上方 Android <code>v2.2.1</code> 圖片皆為繁體中文 1:1 介面繪製圖（深色與淺色主題），並非來自小米 14 / Firebase Test Lab 實機擷取。</sub></p>

<details>
<summary><strong>Android Companion v2.2.0 小米 14 實機擷取（英文 / 阿拉伯文）</strong></summary>

<p align="center">
  <img src="docs/assets/screens/android-companion-dark-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion 應用程式深色主題，實機擷取自小米 14（houji，Android 15 / API 35）" width="31%" />
  <img src="docs/assets/screens/android-companion-light-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion 應用程式淺色主題，實機擷取自小米 14（houji，Android 15 / API 35）" width="31%" />
  <img src="docs/assets/screens/android-companion-ar-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion 應用程式阿拉伯文 RTL 介面，實機擷取自小米 14（houji，Android 15 / API 35）" width="31%" />
</p>
<p align="center"><sub><code>v2.2.0</code> Companion 截圖擷取自實體小米 14（<code>houji</code>，Android 15 / API 35）的 Firebase Test Lab 測試（深色、淺色與阿拉伯文 RTL）。</sub></p>

</details>

---

## 運作原理

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-light.svg" alt="WireGuard Plus 架構圖：Telegram 用戶端透過 gVisor netstack 與 wgbridge-go 走 WireGuard/AmneziaWG 1.5 通道，其他軟體維持直連" width="100%" />
</picture>

- **Windows**：自動偵測已安裝與免安裝版 Telegram 用戶端（`Telegram.exe`、`AyuGram.exe`、`64Gram.exe`、`Unigram.exe`、`Forkgram.exe`），聊天與媒體經由受 `iphlpapi` 與 Authenticode 迴路防火牆保護的 `127.0.0.1` SOCKS5 轉發，語音/視訊通話則透過隔離的 `WireGuardPlusCalls` Wintun L3 虛擬介面卡（`10.254.254.2/30`）僅路由 Telegram 官方 9 個通話 IPv4 CIDR，不會影響瀏覽器、遊戲、Tailscale 或其他系統 VPN。
- **Android**：透過非破壞性 `XC_MethodHook`（LSPosed / Vector / LSPatch）直接整合至 **Telegram**（`org.telegram.messenger`、`.beta`、`.web`）、**Telegram Plus**（`org.telegram.plus`）、**Nagram**（`xyz.nextalone.nagram`）、**AyuGram**（`com.radolyn.ayugram`）、**Telegraph**（`ir.ilmili.telegraph`、`ir.p2021.telegraph`）、**Telegram Gold**（`org.telegram.gold`）、**Telegram X**（`org.thunderdog.challegram`）及其他基於 `ApplicationLoader` 的分支版本，可與 **TeleVip** 等模組和平共存。

> 此為非官方社群專案，與 Telegram、WireGuard、Cloudflare 或 Amnezia 無關。

---

## 核心功能

<details>
<summary><strong>展開全部 14 項核心功能（引擎、DPI 繞過、通話路由、安全性、電池）</strong></summary>

- **真正的應用程式層級隔離（不佔用 Android VPN 插槽，與 Tailscale 零衝突）：** 在使用者空間執行 `wireguard-go` 與 `gVisor`（`desktopMode` 在電腦上調校 `8192` 深度 netstack 佇列、`128` 封包批次處理與 `16 MB` TCP 視窗），Telegram 以外的系統流量絕不會進入通道。
- **AmneziaWG 1.0 / 1.5（`I1`-`I5`）與智慧 Cloudflare 引擎（`MASQUE` + `WARP`）：** 支援 `Jc`/`Jmin`/`Jmax`、`S1`-`S4`、`H1`-`H4` 與 AmneziaWG 1.5 CPS 封包特徵（`I1`-`I5` QUIC 偽裝）；內建單步驟原子 Cloudflare MASQUE（`CurveP256` 搭配各端點獨立 TLS 快取、`:443` 邊緣連接埠優先、獨立 UDP/ICMP 優先佇列將通話延遲降至 `47-69 ms`、非巢狀 `1280` PMTUD / 巢狀安全上限 `<= 1240`，並支援自動回退 `HTTP/2` TCP）；同時包含 `TCPRecovery(0)` + `NewReno`、`188.114.96-99.*` WARP 識別、`v0a4471` 節流註冊、具備雙向切回與各網路獨立冷卻時間的無偏多指標 Smart Auto，以及統一的 `Auto (4x)` 多通道分流。
- **Go `1.27.5` 引擎與 `16 KB` 分頁大小相容性（`v2.2.0`）：** 共用 Go 核心升級至 `go 1.27.5`，所有 64 位元 Android 原生函式庫（`libgojni.so`、`libconscrypt_jni.so`、`libspake2.so`）皆嚴格符合 `16 KB`（`0x4000`）ELF `PT_LOAD` 對齊標準。
- **即時重連、Hub 租約與電池最佳化（`v2.2.0`）：** 採用單調時鐘 `CLOCK_BOOTTIME` 的 Hub 租約與 `WGP1 v2` 紀元隔離（epoch fencing），支援 App-Freezer 恢復、受 API 28 保護的網路切換，以及調校過的 Go GC（`SetGCPercent(100)`、`SetMemoryLimit(96 MiB)`）。保留 Telegram 快取（`acache`、`stickers`、`emoji`、`tcache`、`video_cache`），並放寬背景輪詢間隔（`>= 180s/300s`）。
- **Android MTProto 加速、範圍限定常駐與紀元狀態機：** 平衡 MTProto 分塊大小與並行 DC 預熱（`WgSpeedBooster` / `WgSpeedHooks`），掃描衝突的第三方加速模組，將電池與背景常駐程式豁免嚴格限制於已啟用的 Hook 用戶端，並支援選擇性撤銷 `DEEP_APPOPS`。執行單調紀元 Connecting/Cancel/Dismiss/Reopen 狀態機（Android 端的 `WgTunnelStateMachine` 與 Windows 端的 Wails 系統匣/生命週期），主執行緒（Main Looper）零橋接 I/O。
- **金鑰庫延續性、強化迴路與私密診斷日誌（`v2.2.0`）：** Windows 端結合 `iphlpapi` 處理程序防火牆、`WinVerifyTrust` Authenticode 簽章驗證（透過 `GetLongPathNameW` 安全展開 `8.3` 短路徑）、每次安裝隨機產生的 RFC 1929 SOCKS5 憑證、控制代碼鎖定的 `ApplySelfUpdate`、僅限管理員 ACL 目錄的 `/RL HIGHEST` 開機自動啟動邊界，以及失敗關閉（fail-closed）的斷線保護。Android 端強制執行 RFC 1929 SOCKS5 驗證、於 `KeepaliveStatusProvider` 檢查呼叫端簽章憑證、維持 `WgKeystoreCrypto` 延續性（暫時性 TEE 錯誤絕不清除 Keystore 別名，並提供 `0600` AES-256-GCM 檔案金鑰後備）、二進位 `0600` 常駐程式 `WRITE_FILE` IPC、`enc:m1:` AAD 加密同步鏡像、容量上限 `2x512KB` 的私密 JSONL 當機日誌、連接埠 `9` 黑洞斷線保護後備，以及標記 `IS_SENSITIVE` 的密碼加密 `.wgplus` 匯出。
- **強制離線雙金鑰 Ed25519 更新器（最低 `v2.2.1`）：** 離線簽章的 `update-manifest.json` 設定單調遞增的 `minSupportedVersion` 下限（最低 `v2.2.1` / `versionCode 31`），以 `bcprov-jdk15to18:1.87` 與 `conscrypt-android:2.10.0` 驗證。Android 的 Tier 3 更新採用原生 `PackageInstaller.Session.openWrite()` 安裝（零 `FileProvider`），Windows 端則採用控制代碼鎖定的原地替換更新。
- **極簡可停用的匿名使用計數（`v2.2.0`）：** 僅傳送單次配合 Doze 的自適應心跳（`>= 4h`，預設 `6h`，上限 `24h`），嚴格限定 7 個欄位 / `<= 512 B`、隨版本輪換的 `installHash`、Worker 程式碼與 D1 資料庫零 IP/標頭儲存，可在 **診斷** 中一鍵停用，且 100% 失敗開放（詳見 [docs/PRIVACY.zh-TW.md](docs/PRIVACY.zh-TW.md)）。
- **24/7 感測引擎與 0ms 即時喚醒（`v2.0.3`）：** 背景每 115 秒主動重新協商金鑰讓工作階段維持熱態，離線時以 0% CPU 休眠；在 Android 亮螢幕/解鎖及 Windows 現代待命亮螢幕（`GUID_CONSOLE_DISPLAY_STATE`）時預熱 `tgnet`；為背景通道關閉 Windows 11 EcoQoS 節流；消除已驗證熱通道上的「Waiting for network」閃爍；巢狀 VPN 下自動將 MTU 限制為 `1200`；並提供免 Root、免修補獨立使用者的單鍵 `tg://socks` 綁定。
- **語音與視訊通話保護（`v2.0.3`）：** Android 端為每個端點建立獨立的本機 `127.0.0.1` UDP/TCP VoIP 中繼（`voip_relay.go`），支援 RFC 5389/5766 STUN/TURN TCP 轉 UDP 橋接與同步後備複本，直接經由加密通道傳輸並停用 P2P。Windows 端內嵌的 `WireGuardPlusCalls` Wintun L3 虛擬介面卡（`v0.14.1`）僅承載 Telegram 9 個通話 IPv4 CIDR 的 `tgcalls` UDP/NAT 封包（過濾區域網路/NetBIOS 雜訊），搭配桌面版 Telegram 啟用 **Calls -> Peer-to-Peer: Nobody** 確保完整 IP 隱私。
- **免手動設定的動態 Auto-MTU（`v2.0.3`）：** 以 `1280`（巢狀於其他 VPN 內時為 `1200`）安全啟動，透過 `DF=1` ICMP 探測原地自動校準即時內部 MTU（對齊 WireGuard 的 16 位元組邊界，範圍 `1280..1420`，同時遵守 Cloudflare WARP 的 `1280` 上限與 `S4` 額外負擔）且不中斷既有 Socket；在 Wi-Fi/行動網路切換、喚醒恢復與 TX 停滯時會自動重新校準或降級。
- **加密 DoH、自訂 DoH 與通道診斷：** 透過加密 DoH（`1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9` 或自訂 DoH 伺服器）解析端點網域名稱並拒絕 bogon/黑洞 IP；實測出口 IP、國家/地區、Telegram DC 延遲、即時 `activeMtu` 與 UDP 就緒狀態，並可直接複製結構化診斷日誌提交至 [GitHub Bug 回報](.github/ISSUE_TEMPLATE/bug_report.yml)。
- **DPAPI 保險箱、免安裝模式與跨裝置備份：** Windows 端使用 Windows DPAPI（`CryptProtectData`）加密機敏資料，免安裝 ZIP 將所有狀態存於 `portable.flag` 同層的 `./wgplus-data/`，並支援以 Argon2id + AES-256-GCM 密碼加密的 `.wgplus` 備份檔在不同電腦間安全搬移設定。Android 端金鑰存放於 `AndroidKeyStore`（`AES-256-GCM`），並自可讀同步鏡像中移除私鑰。
- **常駐延續性、One UI 圖示與 6 語言介面（`v2.2.1`）：** Windows 端支援睡眠/喚醒（`WM_POWERBROADCAST`）與 IP 變更恢復（`handleNetworkSwitch`）及系統匣；Android 端 24/7 靜默常駐；提供支援三星 One UI 的自適應與單色向量啟動圖示；介面支援深色/淺色主題及 6 種語言：英文、俄文、簡體中文與繁體中文（LTR），以及阿拉伯文與波斯文（RTL），內建語言切換器。

</details>

---

## 安裝

### Windows 快速上手（1 分鐘）

需求為 **Windows 10/11 (x64)**（系統已預裝 WebView2 執行階段）。

1. 下載 [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) 或解壓縮 [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip)。
2. 執行 `WireGuardPlus.exe`（單一可執行檔，無須手動安裝驅動程式）。
3. 透過 **匯入檔案**、**匯入 QR**（圖片或 `Ctrl+V` 剪貼簿）或 **貼上** 新增伺服器，或點選 **+ Smart Cloudflare** 立即建立混淆設定檔，然後點選 **連線**。
4. 在 **Windows Telegram 用戶端** 面板中選擇執行中的用戶端（Telegram Desktop、Telegram Desktop Portable、AyuGramDesktop Portable、64Gram、Unigram，或點選 **+ 新增免安裝版**），再點選 **套用代理**。
5. 為了保護桌面版語音與視訊通話隱私，請在 **Telegram -> Settings -> Privacy and Security -> Calls -> Peer-to-Peer** 一次性設為 **Nobody**，再到 WireGuard Plus 點選 **驗證路由與通話**。

### Android 快速上手（3 分鐘，免 Root 或已 Root）

需求為 **Android 5.0+**（一次性靜默無線偵錯啟用需要 **Android 11+**）。

1. 下載 [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk)（`7.08 MB`）、[`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk)（`7.18 MB`）或 [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk)（`13.21 MB`，通用版）。
2. **免 Root（LSPatch）：** 使用 [JingMatrix LSPatch](https://github.com/JingMatrix/LSPatch) 的 **Portable** 模式（內嵌 WireGuard Plus 與其他模組如 TeleVip）或 **Local** 模式修補任一支援的用戶端（**Telegram**、**Telegram Plus**、**Nagram**、**AyuGram**、**Telegraph**、**Telegram Gold**、**Telegram X**），安裝後開啟 **WireGuard Plus** 完成一次性 6 位數無線偵錯配對。
   - **已 Root（LSPosed / Vector）：** 在 **LSPosed / Vector -> Modules** 啟用 **WireGuard Plus**，勾選 Telegram 用戶端作用域，重新開啟 Telegram，並在 WireGuard Plus 授予 Root 權限以啟用靜默常駐。
3. 開啟 **Telegram -> Settings -> Data and Storage -> Proxy Settings -> WireGuard**，匯入 `.conf` / QR 截圖 / 剪貼簿內容，點選 **連線**，再執行 **驗證路由與通話**。

完整安裝與疑難排解步驟請參閱 [使用者安裝與疑難排解指南](docs/USER_GUIDE.zh-TW.md)。

---

## Windows 驗證、SmartScreen 與網路透明度

在 PowerShell 中對照 [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt)（[Ed25519 `.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)）驗證下載的 Windows 執行檔：

```powershell
Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256
```

- **關於 SmartScreen / Defender 啟發式警告（`!ml`）：** 本專案為未購買商業 Authenticode 簽章憑證的獨立開源軟體，新發布的 Windows Go + Wails 建置有時會觸發「Windows protected your PC」提示或一般啟發式誤判。執行檔**未使用 UPX 或任何執行期加殼程式**，你也可以從原始碼自行建置，或透過 [`.github/workflows/release-windows.yml`](.github/workflows/release-windows.yml) 的 GitHub Actions SLSA 來源證明驗證。

<details>
<summary><strong>對外網路透明度（所有外部目的地，詳見 docs/PRIVACY.zh-TW.md）</strong></summary>

WireGuard Plus 不含第三方分析 SDK、廣告聯播網，也不會在未經同意下背景上傳當機報告。所有對外連線嚴格限於以下項目：

| 用途 | 目的地 | 觸發時機 |
|------|--------|----------|
| 加密 WireGuard / AWG 1.5 通道封包 | 你設定的 `.conf` 節點 UDP 端點（或 WARP） | 通道連線中 / 作用中 |
| 加密端點網域名稱解析（DoH） | `1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9`（或自訂 DoH URL） | 連線時（當端點為主機名稱） |
| 出口 IP、Telegram DC 與 UDP 就緒檢測 | 經由通道存取 `one.one.one.one/cdn-cgi/trace`、`1.1.1.1:53`、Telegram DC `1/2/4/5` | 點選 **驗證路由與通話** |
| 匿名 WARP 裝置註冊 | `https://api.cloudflareclient.com/v0a4471/reg` | 點選 **+ Smart Cloudflare** |
| GitHub 版本更新檢查 | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` | 啟動時 / 手動檢查更新 |
| 可選的去識別化錯誤報告 | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics`（唯寫 Cloud Firestore） | 手動點選 **立即向開發者傳送報告**，或僅在明確啟用後於當機/異常時自動回報（有頻率限制） |
| 極簡匿名使用計數（一鍵停用） | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`（自架 Cloudflare Workers + D1） | 若未於 **診斷** 停用，依自適應間隔（`>= 4h`，預設 `6h`）傳送：7 個欄位 / `<= 512 B`、輪換 `installHash`、零 IP 儲存、100% 失敗開放 |

完整說明請參閱 [docs/PRIVACY.zh-TW.md](docs/PRIVACY.zh-TW.md)。

</details>

---

## 從原始碼建置

```powershell
# 1. Windows Desktop (Go 1.27.5 & Wails v2.17.1): runs Go tests + builds dist/*.exe & Portable.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

# 2. Android Engine & APK (Go + NDK + gomobile + JDK 21 + Android SDK): outputs dist/*.apk
powershell -ExecutionPolicy Bypass -File .\scripts\build-wgbridge.ps1
.\gradlew.bat testReleaseUnitTest assembleRelease
```

完整前置需求、來源驗證流程與發行簽章（`keystore.properties`）說明請見 [建置指南](docs/BUILD_GUIDE.md)。

---

## 專案結構

```text
desktop-win/    Windows desktop app (Go + Wails v2): Win32 iphlpapi Process Guard, DPAPI vault, client dispatcher, tray & WebView2 UI
app/            Android module (Java): Xposed/LSPatch hooks, UI, Keystore crypto, QR, sovereign continuity
wgbridge-go/    Shared Go engine: wireguard-go, AmneziaWG 1.0/1.5 + WARP, gVisor netstack, SOCKS5, HTTP CONNECT, DoH, kill switch
scripts/        Reproducible build scripts for Windows (build-windows.ps1) and Android (build-wgbridge.ps1)
docs/           User guide, comparison, architecture, build guide, security model, GitHub Pages, and media assets
```

---

## 相關文件

- [WireGuard Plus 與代理及系統 VPN 比較](docs/COMPARISON.zh-TW.md)
- [使用者安裝與疑難排解指南](docs/USER_GUIDE.zh-TW.md)
- [建置指南](docs/BUILD_GUIDE.md)
- [系統架構](docs/ARCHITECTURE.md)
- [安全性與隱私模型](docs/SECURITY.zh-TW.md)
- [更新紀錄](CHANGELOG.md)
- [參與貢獻與待辦任務](CONTRIBUTING.md)
- [行為準則](CODE_OF_CONDUCT.md)
- [隱私與透明度](docs/PRIVACY.zh-TW.md)
- [常見問題](docs/FAQ.zh-TW.md)
- [安全漏洞回報](SECURITY.md)

---

## 致謝

本專案建構於 [wireguard-go](https://git.zx2c4.com/wireguard-go)、[gVisor](https://gvisor.dev)、[Wails v2](https://wails.io)、[gomobile](https://pkg.go.dev/golang.org/x/mobile)、[ZXing](https://github.com/zxing/zxing)、[gozxing](https://github.com/makiuchi-d/gozxing)、[libadb-android](https://github.com/MuntashirAkon/libadb-android)、[Conscrypt](https://conscrypt.org/)，以及 [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) 的混淆協定。各元件均保留其原有授權條款。

## 授權條款

[MIT](LICENSE)
