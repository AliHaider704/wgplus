<p dir="ltr"><a href="SECURITY.md">English</a> · <a href="SECURITY.ar.md">العربية</a> · <a href="SECURITY.ru.md">Русский</a> · <a href="SECURITY.fa.md">فارسی</a> · <a href="SECURITY.zh-CN.md">简体中文</a> · <strong>繁體中文</strong></p>

# 安全性與隱私模型

本文件依據可驗證的實作行為，明確界定 **WireGuard Plus**（`v2.2.0`）在 **Windows 桌面版** 與 **Android** 上的密碼學、網路隔離與資料儲存邊界。

---

## 1. 流量路由邊界（哪些流量會進入通道，哪些不會）

| 流量類別 | 是否經由 WireGuard 通道路由？ | 實作機制 |
|----------|------------------------------|----------|
| **Windows Telegram 用戶端（聊天、媒體與下載）** | **是** | Telegram Desktop / 免安裝版 / AyuGram / 64Gram / Forkgram / Unigram -> `127.0.0.1:48729`（RFC 1929 SOCKS5 + `iphlpapi` 與 Authenticode 處理程序防護）-> `gVisor netstack` -> `wireguard-go`。 |
| **Windows 語音與視訊通話** | **是** | 內嵌的 `WireGuardPlusCalls` Wintun L3 虛擬介面卡（`10.254.254.2/30`，MTU `1280`）嚴格僅路由 Telegram 官方 9 個 VoIP IPv4 CIDR（`91.108.4.0/22`、`91.108.8.0/21`、`91.108.12.0/22`、`91.108.16.0/22`、`91.108.20.0/22`、`91.108.56.0/22`、`149.154.160.0/20`、`91.105.192.0/23`、`185.76.151.0/24`）並排除端點迴路，同時搭配 SOCKS5 `UDP ASSOCIATE 0x03`。在桌面版 Telegram 設定 **Calls -> Peer-to-Peer: Nobody** 可防止直連 P2P 暴露 IP。 |
| **Android 訊息、聊天、頻道與媒體** | **是** | 涵蓋帳號 `0..3` 的 `ConnectionsManager.setProxySettings` + `native_setProxySettings` -> 連向 `127.0.0.1:<port>` 的驗證 RFC 1929 SOCKS5（`SOCKS5 CONNECT 0x01`，或在斷線保護已啟用且斷線時指向黑洞連接埠 `9`）-> `gVisor netstack` -> `wireguard-go`。 |
| **Android 語音與視訊通話（`1 對 1` 與群組通話）** | **是**（當 *Route voice & video calls* 開啟時，預設開啟） | `"mainconfig"` 設定 `proxy_enabled_calls = true`，並以 `Instance.makeNativeInstance` / `VoIPController.start` Hook 注入經認證的 `Instance$Proxy`，將非迴路 VoIP 端點改寫為本機 `127.0.0.1` UDP/TCP 中繼（`StartVoipEndpointRelay` -> `gVisor netstack` -> `wireguard-go`）。 |
| **代理連線的應用程式內 DNS 解析** | **是** | 透過 SOCKS5（`ATYP = 0x03`）或 HTTP CONNECT 傳送的網域目標，會在 `gVisor netstack` 內經由加密 WireGuard 連線使用你設定的通道 DNS 伺服器解析（啟用 `BlockIPv6` 時可抑制 IPv6 AAAA 記錄）。 |
| **初始 WireGuard 端點網域名稱解析** | **加密 DoH** | `doh.go` 透過 HTTPS（`1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9` 或自訂 DoH 解析器）以 RFC 8484 二進位格式直接解析端點網域名稱，並拒絕黑洞/bogon IP（`0.0.0.0`、`127.0.0.0/8`），避免明文連接埠 53 向 ISP 洩漏。 |
| **外部瀏覽器、遊戲與其他系統應用程式** | **否** | 其他 Windows 可執行檔與外部 Android 瀏覽器維持走系統預設路由（或 Tailscale / AdGuard / 公司 VPN）。`WireGuardPlusCalls` 僅路由 Telegram 的 9 個通話 CIDR，且在 `Strict` 模式下，任何非 Telegram Windows 應用程式若嘗試連向本機代理，皆會被 `iphlpapi` 與 Authenticode 檢查擋下。 |

---

## 2. 對外網路透明度（無第三方分析；自願錯誤回報與可停用的極簡使用計數）

WireGuard Plus **不含任何第三方分析 SDK、廣告聯播網，也不會在未獲同意下背景上傳當機報告**。執行檔**僅**針對以下明確用途發起對外網路連線：

| 用途 | 目的地 | 觸發時機 |
|------|--------|----------|
| **1. 加密通道傳輸** | 你設定的 `.conf` 節點 UDP `Endpoint`（或 Cloudflare WARP 節點） | 通道連線 / 工作階段作用中 / 手動點選 **Ping all** |
| **2. 加密 DoH 端點解析** | `1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9`（`RFC 8484` HTTPS）或使用者自訂 DoH | 啟用 DoH 且 `Endpoint` 為網域名稱並發起連線時 |
| **3. 路由與 VoIP 驗證** | **經由**作用中通道存取 `one.one.one.one/cdn-cgi/trace`、`1.1.1.1:53`（UDP）及 Telegram DC `1/2/4/5`（外加 `1.0.0.1:443` / `8.8.8.8:53` 可達性探測） | 使用者點選 **Verify route & calls** |
| **4. 可選免費 WARP 註冊** | `https://api.cloudflareclient.com/v0a4471/reg`（匿名 WireGuard / MASQUE 註冊） | 使用者點選 **+ Smart Cloudflare** |
| **5. 應用程式更新與版本資訊檢查** | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest`（含 `update-manifest.json` 與離線雙金鑰 Ed25519 `.sig`） | 啟動時 / 手動檢查更新；強制驗證單調遞增的 `minSupportedVersion` 下限（`v2.2.0` / `versionCode 30`） |
| **6. 可選的去識別化錯誤報告** | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics`（唯寫 Cloud Firestore，詳見 [PRIVACY.zh-TW.md](PRIVACY.zh-TW.md)） | 手動點選 **Send report to developer now**，或僅在明確啟用後於當機/異常時自動回報（有頻率限制） |
| **7. 極簡匿名使用計數（一鍵停用）** | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`（自架 Cloudflare Workers + D1，詳見 [PRIVACY.zh-TW.md](PRIVACY.zh-TW.md)） | 未在 **Diagnostics** 停用時傳送單次自適應心跳（`>= 4h`，預設 `6h`）：嚴格 7 個欄位 / `<= 512 B`、隨版本輪換的 `installHash`、零 IP 儲存、100% 失敗開放 |

> **同意提示行為：** 除非你明確啟用（opt-in），否則自動錯誤上傳嚴格維持停用（拒絕會將設定保存為 `false`，在 Android 清除所有待傳送的自動負載，在 Windows 略過非手動佇列項目）。在 Android 與 Windows 上，同意提示依設計仍會於啟動時再次顯示，直到使用者明確啟用為止，讓使用者隨時能選擇回報封鎖或當機問題。

---

## 3. Windows 安全性與隔離模型（`desktop-win/`）

- **執行清單與限縮範圍的 VoIP 介面卡：** `wails.exe.manifest` 指定 `requestedExecutionLevel level="asInvoker"`，僅於啟用 `WireGuardPlusCalls` 時將已簽章的 Wintun（`v0.14.1`）釋放至本機（`EnsureWintunDLLForApp`），專門用於綁定 Telegram 的 9 個通話 CIDR，不會更動作業系統預設閘道。
- **開機自啟提權邊界與安全自我更新：** 工作排程 `/RL HIGHEST` 開機自動啟動嚴格限定於僅管理員 ACL 可寫入的目錄（使用者可寫目錄與免安裝版目錄皆以非提權方式執行）。`ApplySelfUpdate` 採用控制代碼鎖定替換（`GENERIC_READ|DELETE` + `FILE_SHARE_READ`）並驗證離線雙金鑰 Ed25519 簽章；本機路徑檢查在比對前會透過 `GetLongPathNameW` 安全展開 Windows `8.3` 短檔名，同時封鎖 UNC、ADS、路徑遍歷（`..`）與重解析點。
- **`iphlpapi` + Authenticode 迴路處理程序防火牆：** 在 `127.0.0.1` 轉發任何 TCP 串流（`SOCKS5` / `HTTP CONNECT`）或接受迴路 UDP 中繼封包（`UDP ASSOCIATE`）前，`internal/guard/process_guard_windows.go` 會查詢 `GetExtendedTcpTable` / `GetExtendedUdpTable` 取得擁有者 PID，以 `QueryFullProcessImageName`（`PROCESS_QUERY_LIMITED_INFORMATION`）檢查完整映像路徑，並對檔名相符的可執行檔進行 Authenticode 簽章驗證（`WinVerifyTrust` / `verifyAuthenticodeCached`），防止偽造程式繞過 `Strict` 模式。
- **RFC 1929 迴路驗證：** 每次安裝皆隨機產生 `SocksUser` / `SocksPass` 憑證，在 SOCKS5 與可選的 HTTP CONNECT 監聽端皆以常數時間比對（`crypto/subtle.ConstantTimeCompare`）驗證。
- **靜態保險箱與可攜式匯出密碼學：**
  - 伺服器的 `PrivateKey`、`PresharedKey` 與 `SocksPass` 落地儲存時皆經由 Windows DPAPI 加密（`windows.CryptProtectData`，附加應用程式專屬熵值 `WireGuardPlus-Windows-DPAPI-v1` 與 `CRYPTPROTECT_UI_FORBIDDEN` 旗標）。
  - 可攜式匯出檔（`wgplus-backup-v1` 格式 `.wgplus`）使用 **Argon2id**（`t=2, m=64 MiB, p=4`）從使用者密碼衍生金鑰，並以 **AES-256-GCM** 加密內容。
- **免安裝版檔案系統邊界：** 在 `WireGuardPlus.exe` 同層放置 `portable.flag`（或已存在 `wgplus-data/` 資料夾）時，`state.json` 與 WebView2 執行階段設定檔皆保存於 `./wgplus-data/` 內，完全不碰觸 `%LOCALAPPDATA%`。

---

## 4. 密碼學原語與 Android 儲存模型

- **通道協定：** 官方 `golang.zx2c4.com/wireguard`（`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`），支援 Curve25519 金鑰交換、可選的 256 位元 `PresharedKey` 後量子強化、ChaCha20-Poly1305 驗證加密與 BLAKE2s 雜湊。
- **AmneziaWG 1.0 / 1.5 混淆：** 衍生回應端 Curve25519 公鑰，於重新對應標頭（`H1`-`H4`）或填補交握封包（`S1`/`S2`）時重新計算有效的 BLAKE2s-128 `MAC1` 標籤；Cloudflare WARP 的 3 位元組 `Reserved` 欄位則在標準 WireGuard `MAC1`/`MAC2` 計算完成後寫入 `[1..3]`，並於連入 `MAC1` 驗證前歸零還原（位元組 1-3 設為 `0x00`）。
- **Android 靜態憑證儲存：** `PrivateKey`、`PresharedKey` 及內建無線 ADB RSA-2048 私鑰（`BuiltinAdbKeyManager`）在寫入前皆使用 `AndroidKeyStore`（`API 23+`）內不可匯出的 256 位元 `AES/GCM/NoPadding` 金鑰（`enc:v1:`）加密；若 Keystore 無法使用，則改採 `noBackupFilesDir` 內嚴格 `0600` 權限的檔案型 AES-256-GCM 金鑰（`enc:v2:`）（已移除明文後備方案；加密失敗直接擲出 `IllegalStateException`）。暫時性 TEE/Keystore 錯誤絕不會清除既有的 Keystore 別名。
- **Android 更新器與密碼學堆疊（`v2.2.0`）：** 固定採用 `bcprov-jdk15to18:1.87` 執行 `update-manifest.json` 的離線雙金鑰 Ed25519 驗簽（含單調遞增的 `minSupportedVersion` 下限及 `5` 道驗證關卡），並固定採用 `conscrypt-android:2.10.0` 提供 TLS。Tier 3 更新透過零相依性的原生 `PackageInstaller.Session.openWrite()` 安裝（零 `FileProvider`、零 `androidx.core`）。
- **Android 迴路、IPC 與備份隔離：** 迴路監聽端嚴格綁定 `127.0.0.1`，強制 RFC 1929 本機 SOCKS5 驗證（`performSocks5ClientAuth`），丟棄非迴路 UDP 訊框，在 Android 14+ 以 `0500` 權限解出 `libgojni.so`（所有 64 位元原生函式庫嚴格符合 `16 KB` `0x4000` ELF `PT_LOAD` 對齊），在 `KeepaliveStatusProvider` 驗證呼叫端 SHA-256 簽章憑證，使用二進位 `0600` 常駐程式 `WRITE_FILE` IPC（`Os.umask(0077)` + `O_NOFOLLOW`），儲存 `enc:m1:` AAD 加密同步鏡像（加密 `socksPass` 並從開放鏡像剔除私鑰/預共用金鑰），加密匯出的多設定檔備份（`exportEncryptedBackupV1`）並於 Android 13+ 為剪貼簿加上 `IS_SENSITIVE` 標記，寫入容量受限的 `2x512KB` 私密 JSONL 當機日誌，強制執行連接埠 `9` 失敗關閉斷線保護後備，並以 256 位元權杖（`MessageDigest.isEqual`）驗證常駐程式指令。
- **零擷取開機防護（Android）：** `KeepaliveBridgeListenerService` 設定空的 `default_filter_types`、`disabled_filter_types="ongoing|conversations|alerting|silent"` 及空操作回呼，確保絕不讀取、儲存或傳輸任何通知內容或中繼資料。
