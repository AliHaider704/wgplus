<p dir="ltr"><a href="USER_GUIDE.md">English</a> · <a href="USER_GUIDE.ar.md">العربية</a> · <a href="USER_GUIDE.ru.md">Русский</a> · <a href="USER_GUIDE.fa.md">فارسی</a> · <a href="USER_GUIDE.zh-CN.md">简体中文</a> · <strong>繁體中文</strong></p>

# 使用者安裝與疑難排解指南

**WireGuard Plus**（`v2.2.0`）原生支援 **Windows 10/11 (x64)**（用於 Telegram 聊天與媒體的使用者空間代理，以及嚴格限定於 Telegram VoIP CIDR 的隔離 `WireGuardPlusCalls` Wintun 虛擬介面卡）與 **Android 5.0+**（透過 **LSPatch** 免 Root，或透過 **LSPosed** / **Vector** 已 Root 執行）。

> **介面語言說明：** WireGuard Plus 目前僅提供英文與阿拉伯文介面，因此本指南中的按鈕、開關與選單名稱皆以英文介面原文呈現。

---

## 第一部分：Windows 桌面版與免安裝版（`v2.2.0`）

### 1. 選擇標準 `.exe` 還是免安裝 `.zip`

- **單一可執行檔（`WireGuardPlus-Windows-x64.exe`）：** 將經 DPAPI 加密的設定保險箱與 WebView2 狀態存放於 `%LOCALAPPDATA%\WireGuardPlus\`。
- **免安裝版（`WireGuardPlus-Windows-x64-Portable.zip`）：** 包含 `WireGuardPlus.exe` 與同層的空檔案 `portable.flag`。只要 `portable.flag` 與 `WireGuardPlus.exe` 位於同一資料夾，所有設定、保險箱資料與 WebView2 狀態都會嚴格留在 `./wgplus-data/` 內，對 `%LOCALAPPDATA%` 零寫入。

> **將免安裝資料夾搬移至另一台電腦時請注意：** Windows DPAPI 金鑰在密碼學上綁定於目前的 Windows 使用者帳戶。將資料夾複製到另一台電腦前，請先在 WireGuard Plus 展開 **Encrypted backup bundle (`.wgplus`)** -> **Export backup** 並設定密碼，再到新電腦匯入該 `.wgplus` 檔案。

### 2. 新增伺服器與建立免費 WARP（AWG 1.5）

1. 啟動 `WireGuardPlus.exe`（單一可執行檔；啟用 `WireGuardPlusCalls` 承載 Telegram 語音/視訊通話時會自動釋放內嵌的 `wintun.dll`）。
2. 使用任一方式新增 WireGuard 或 AmneziaWG 伺服器：
   - **Import file**（或直接將 `.conf` 檔 / QR 圖片拖曳至視窗任意位置）。
   - **Import QR** 從圖片檔讀取，或以 **Paste (`Ctrl+V`)** 直接貼上剪貼簿內的 `.conf` 文字或 QR 截圖。
   - **+ Smart Cloudflare：** 一鍵註冊全新的匿名 Cloudflare WARP 金鑰對，並預先套用 AmneziaWG 1.5 QUIC 偽裝（`I1`、`Jc`、`Jmin`、`Jmax`）與 3 位元組 `Reserved` 標頭標記。
3. 點選 **Connect**（或連按兩下任一已儲存的伺服器列，亦可先點選 **Ping all** 測量所有設定檔的交握延遲）。

### 3. 連線至 Telegram Desktop、免安裝版與第三方分支

WireGuard Plus 會自動掃描已安裝與執行中的 Telegram 桌面用戶端，包括：
- **Telegram Desktop**（安裝版或含 `tdata/` 的**免安裝版**）
- **AyuGramDesktop** 與 **AyuGramDesktop Portable**
- **64Gram Desktop** 與 **64Gram Portable**
- **Forkgram**
- **Unigram**（Microsoft Store / MSIX）

將用戶端綁定至本機經認證的 SOCKS5 監聽端（`127.0.0.1:48729`，具備 RFC 1929 驗證）：
1. 在 **Windows Telegram clients** 下方勾選對應用戶端旁的 **Allow**（控制哪些可執行檔可放行 `iphlpapi` 迴路處理程序防火牆）。
2. 點選 **Apply proxy**：WireGuard Plus 會自動複製附帶驗證資訊的 `tg://socks?...` 連結，並經由該用戶端的 CLI/通訊協定處理程式派送。在 Telegram 跳出的確認視窗點選 **Enable**。
3. 若免安裝版用戶端位於隨身碟或自訂資料夾且目前未啟動，只需點選一次 **+ Add portable app**，瀏覽並選取 `Telegram.exe` 或 `AyuGram.exe`。

> **通話隱私檢查表（Windows 桌面版須一次性設定）：** 在桌面版 Telegram 開啟 **Settings -> Privacy and Security -> Calls -> Peer-to-Peer** 並設為 **Nobody**。WireGuard Plus 會自動啟動隔離的 `WireGuardPlusCalls` L3 虛擬介面卡（`10.254.254.2/30`），嚴格僅路由 Telegram 官方 9 個 VoIP IPv4 CIDR，讓 `tgcalls` 語音/視訊媒體穩定走過通道，同時讓瀏覽器、遊戲與 Tailscale 留在一般閘道。設定 **Peer-to-Peer: Nobody** 可避免直連 P2P 暴露真實 IP。

### 4. 迴路防護、系統匣與開機自動啟動

- **嚴格迴路斷線保護（預設開啟）：** 持續綁定 `127.0.0.1:48729`，未連線時採失敗關閉（fail-closed），避免 Telegram 退回直連。
- **迴路處理程序防火牆（`iphlpapi` + Authenticode）：** 檢查每個連入迴路 Socket 的擁有者 PID 與可執行檔路徑，並對檔名相符的程式驗證 Windows Authenticode 簽章（`WinVerifyTrust`），於 **Strict (Telegram clients only)** 模式下阻擋未授權或偽造程式。
- **睡眠/喚醒與網路恢復：** 自動監聽 Windows `WM_POWERBROADCAST` 恢復事件與 `NotifyIpInterfaceChange` IP 變更，重新解析端點並恢復過期交握，不會打斷健康的工作階段。
- **縮小至系統匣 / 隨 Windows 啟動：** 使用可選的純 Go `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 登錄檔機碼（`--minimized`），無須系統管理員提權。
- **診斷資訊與 GitHub Issue 回報：** 開啟 **Diagnostics** 後點選 **Copy report**（Windows）或 **Copy Report**（Android），即可產生去識別化診斷報告並貼至結構化的 [GitHub Bug 回報表單](../.github/ISSUE_TEMPLATE/bug_report.yml)，也可直接點選 **Send report to developer now** 提交。
- **應用程式內更新與使用計數（`v2.2.0`）：** 更新檔案會以離線雙金鑰 Ed25519 簽章驗證（`SHA256SUMS-windows.txt(.sig)`、`SHA256SUMS-android.txt(.sig)` 與 `update-manifest.json(.sig)`）。Windows 採用控制代碼鎖定原地安全替換；Android Tier 3 更新使用原生 `PackageInstaller.Session.openWrite()`。你隨時可以在 **Diagnostics** 中一鍵停用極簡的 7 欄位匿名使用計數（詳見 [PRIVACY.zh-TW.md](PRIVACY.zh-TW.md)）。

### 5. Windows 疑難排解

| 現象 | 原因 | 解決方式 |
|------|------|----------|
| **「Windows protected your PC」 (SmartScreen)** | 未簽章的獨立開源執行檔 | 先以 `Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256` 對照 [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) 驗證雜湊值，再點選 **More info -> Run anyway**；也可透過 `scripts/build-windows.ps1` 從原始碼自行建置。 |
| **免安裝版 Telegram / AyuGram 關閉時未出現在清單** | 位於 `%APPDATA%` / 桌面 / 下載資料夾之外的自訂路徑 | 在 WireGuard Plus 開啟時執行一次該免安裝 `.exe`，或點選 **+ Add portable app** 永久登錄其完整路徑。 |
| **Strict 模式下 Telegram 無法連上迴路代理** | 未識別的分支名稱或尚未勾選允許該用戶端 | 確認 **Windows Telegram clients** 中該列已勾選 **Allow**，或展開 **Local proxy firewall log** 檢視被擋下的紀錄。 |
| **在受限 ISP 網路上交握逾時** | ISP 過濾標準 WireGuard 封包標頭，或對端點網域進行 DNS 汙染 | 保持啟用 **Resolve endpoint via encrypted DNS**，編輯設定檔 -> **Packet obfuscation & DPI bypass**，並選擇 **Strong DPI bypass (recommended)** 或 **Auto-detect MTU**。 |
| **免安裝版設定在第二台電腦上遺失** | DPAPI 機密資料綁定於原本的 Windows 使用者帳戶 | 請在原本電腦使用 **Encrypted backup bundle (`.wgplus`)** -> **Export backup** 匯出密碼保護備份，再到第二台電腦匯入。 |

---

## 第二部分：Android（`LSPatch` / `LSPosed`）

**WireGuard Plus** 同時支援**免 Root** 的 Android 手機（透過 **LSPatch**）與**已 Root** 的 Android 手機（透過 **LSPosed**），**不需要安裝任何外部輔助應用程式**。

### 1. 安裝方式

#### 方案 A：LSPatch 免 Root 安裝 + 一次性靜默常駐（建議）
1. 直接在手機上安裝 `WireGuardPlus-2.2.0-arm64-v8a.apk`（建議用於現代 64 位元手機）、`WireGuardPlus-2.2.0-armeabi-v7a.apk` 或 `WireGuardPlus-2.2.0.apk`。
2. 安裝 **LSPatch**（[JingMatrix 分支](https://github.com/JingMatrix/LSPatch)），點選 **Manage -> +**，選擇你的 **Telegram Plus**（`org.telegram.plus`）或 **Telegram**（`org.telegram.messenger`）APK（若要覆蓋不同簽章的現有安裝，請先備份秘密聊天）。
3. 選擇 **Portable** 模式（勾選 **Embed modules -> WireGuard Plus** 以及 TeleVip 等你使用的其他模組）**或 Local** 模式（在 **LSPatch -> Modules** 啟用 **WireGuard Plus** 並勾選 Telegram 作用域）。
4. 點選 **Start Patch** 並安裝修補後的 Telegram APK。
5. 開啟 **WireGuard Plus**，點選 **Activate protection & battery exemptions**，依提示允許通知權限。系統會自動開啟開發人員選項 -> **Wireless debugging**（Android 11+）。
6. 開啟 **Wireless debugging**（若跳出提示請選 *Always allow on this network*），點選 **Pair device with pairing code**，下拉通知列，在 WireGuard Plus 通知回覆欄位輸入 **6 位數配對碼**並送出。
7. 只需設定一次：背景靜默保護將在 **Wi-Fi**、**行動網路**與**重新開機**後持續運作，且不會保留常駐通知。

#### 方案 B：透過 LSPosed / Vector 已 Root 安裝
1. 安裝 `WireGuardPlus-2.2.0-arm64-v8a.apk` 或 `WireGuardPlus-2.2.0.apk`。
2. 開啟 **LSPosed Manager** -> **Modules** -> **WireGuard Plus**。
3. 啟用此模組，並勾選 **Telegram Plus**（`org.telegram.plus`）與/或 **Telegram**（`org.telegram.messenger`）。
4. 強制停止後重新開啟 Telegram。
5. 開啟 **WireGuard Plus**，若提示要求 Root 權限請予以核准，即可在不顯示通知的情況下靜默啟用最高層級系統與核心豁免。

### 2. 在 Android 匯入 WireGuard 設定檔（`.conf`）

1. 開啟 Telegram，前往 **Settings -> Data and Storage -> Proxy Settings**。
2. 點選右下角/左下角的 **WireGuard** 按鈕（或長按代理頁面頂端標題列）。
3. 在 **Saved profiles** 卡片中：
   - 點選 **Import file** 直接從裝置下載資料夾挑選 `.conf` 檔，**或**
   - 點選 **QR image** 從相簿掃描 QR Code（無須授予相機權限），**或**
   - 複製任一 WireGuard `.conf` 檔內容後點選 **Paste**。
4. 點選 **Connect**。

### 3. 在 Android 上透過 WireGuard 進行語音與視訊通話

- **Route voice & video calls** 預設為開啟。
- 啟用且連線期間：
  - 通話信令（`MTProto`）與即時語音/視訊媒體（`tgcalls` UDP/TCP）皆透過專屬的本機 `127.0.0.1` 單端點中繼（`voip_relay.go`）經由加密 WireGuard 伺服器傳輸。
  - 通道運作中會自動停用點對點直連（`P2P`）UDP 暴露，防止對方看見你的真實 ISP IP 位址。
- 點選 **Disconnect** 後，WireGuard Plus 會乾淨還原你原本的 Telegram 代理設定。

### 4. 驗證通道路由

連線期間（Windows 或 Android），隨時點選 **Verify route & calls** 透過 WireGuard 通道執行即時端到端檢查：
1. **出口 IP 與地區：** 在通道內與 `one.one.one.one` 完成真實 TLS 交握，顯示外部伺服器看到的實際公開 IP 與國家/地區。
2. **Telegram 資料中心：** 測量經由通道直連 Telegram 資料中心的可達性與 TCP 延遲。
3. **語音與視訊通話：** 開啟即時 SOCKS5 `UDP ASSOCIATE` 工作階段，並透過 WireGuard 節點送出加密 UDP 查詢，確認 UDP 媒體通道已就緒。

### 5. Android 疑難排解

| 現象 | 原因 | 解決方式 |
|------|------|----------|
| **交握逾時 / 路由檢查失敗** | VPN 節點金鑰已過期，或 ISP 封鎖 UDP 連接埠 `51820` | 重新產生 WireGuard 憑證，在 **DPI obfuscation, MTU & QR export** 中啟用 **Standard DPI bypass** 或 **Strong DPI bypass (AWG 1.5)**，或改用其他 UDP 連接埠（如 `443` 或 `53`）的端點。 |
| **語音與視訊通話顯示「TCP fallback」** | 你的 VPN 業者阻擋通道內向外連出的 UDP 連接埠 `53`，或限制 UDP 轉發 | 通話仍會經由通道走 Telegram 的 TCP 反射後備機制；更換為支援完整 UDP 的 WireGuard 節點可獲得低延遲 UDP 媒體。 |
| **代理設定中沒有出現 WireGuard 按鈕** | 模組未在 LSPatch/LSPosed 內嵌或未勾選作用域 | 於 LSPatch Portable 模式勾選 **Embed modules** 中的 `WireGuardPlus-2.2.0.apk`（或 `-arm64-v8a.apk`）重新修補 Telegram（或在 **Modules** 作用域啟用 Telegram）。 |
| **仍持續顯示「Continuity Guard Active」通知** | 一次性靜默常駐尚未配對/啟用，目前處於安全前景後備模式 | 開啟 **WireGuard Plus**，確認 **Run silently in background without notification** 已開啟，點選 **Activate protection & battery exemptions**，完成一次性 6 位數無線偵錯配對（或授予 Root）。 |
| **找不到 Wireless Debugging 選項** | 開發人員選項尚未顯示 | 開啟 Android **Settings -> About phone -> Software information**，連續點選 **Build number** 7 次，再回到 WireGuard Plus 點選 **Activate protection & battery exemptions**。 |
