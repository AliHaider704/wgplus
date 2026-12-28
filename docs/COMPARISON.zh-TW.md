<p dir="ltr"><a href="COMPARISON.md">English</a> · <a href="COMPARISON.ar.md">العربية</a> · <a href="COMPARISON.ru.md">Русский</a> · <a href="COMPARISON.fa.md">فارسی</a> · <a href="COMPARISON.zh-CN.md">简体中文</a> · <strong>繁體中文</strong></p>

# WireGuard Plus 與代理及系統 VPN 比較

如果 Telegram 在你所在的網路遭到封鎖、限速或受到深度封包檢測（DPI）（常見於**伊朗、伊拉克、約旦**及其他受限網路），在 Windows 電腦與 Android 手機上有多種恢復存取的方式，而每種做法都有實際取捨。

本頁客觀說明 **WireGuard Plus** 與一般 **Telegram MTProto/SOCKS5 代理** 及 **系統層級或驅動程式架構 VPN 應用程式** 在雙平台上的差異，方便你依實際需求選擇。

---

## Windows 桌面版比較

| 能力 | WireGuard Plus (Windows) | 官方 WireGuard Windows | WireSock / TunnlTo | AmneziaVPN Desktop | Telegram MTProto / SOCKS5 代理 |
|------|--------------------------|------------------------|--------------------|--------------------|--------------------------------|
| **需要管理員 / UAC 提權** | **可選**（聊天/媒體以 `asInvoker` 執行；通話使用限縮作用域的 `WireGuardPlusCalls` 介面卡） | 是（服務 + Wintun） | 是（驅動程式/服務） | 是（驅動程式/服務） | 否 |
| **經由 Wintun 路由所有系統流量** | **否**（聊天走 SOCKS5；`WireGuardPlusCalls` 嚴格限定於 Telegram 9 個通話 CIDR） | 是（全域/大範圍路由） | 是（驅動程式） | 是（驅動程式） | 否 |
| **與 Tailscale、AdGuard 或公司 VPN 衝突** | **零衝突**（不更動非 Telegram 路由） | 高（接管路由） | 中 | 高 | 零衝突 |
| **隨身碟/獨立資料夾免安裝模式（零 AppData 寫入）** | **是**（`portable.flag` -> `./wgplus-data/`） | 否 | 有限 | 否 | 僅限用戶端內 |
| **免安裝版 Telegram、AyuGram、64Gram、Unigram** | **是**（自動偵測 + `+ Add portable app` + `Apply proxy`） | 僅系統層級 | 應用程式路徑規則 | 應用程式分流 | 須逐用戶端手動設定 |
| **AmneziaWG 1.5（`I1`-`I5` QUIC 偽裝）+ 免費 WARP** | **是**（一鍵產生 + AWG 1.5） | 否（僅標準 WG） | 有限 | 是 | 否 |
| **`iphlpapi` + Authenticode 迴路處理程序防火牆** | **是**（攔截未授權/偽造的本機探測） | 不適用 | 不適用 | 不適用 | 無 |
| **通道內語音與視訊通話** | **是**（隔離的 `WireGuardPlusCalls` Wintun L3 + SOCKS5 UDP；在 Telegram 內設為 P2P: Nobody） | 是 | 是 | 是 | 中斷 / 暴露 IP |
| **6 語言深淺色介面（`v2.2.1`）** | **是**（EN/RU/zh-CN/zh-TW LTR + AR/FA RTL） | 系統淺色外觀 | 深色/基本 | 設定介面較複雜 | 內建於 Telegram |

---

## Android 並排比較

| 能力 | WireGuard Plus (Android) | 系統級 WireGuard / VPN 應用程式 | Telegram MTProto / SOCKS5 代理 | 修改版用戶端內建代理 |
|------|--------------------------|----------------------------------|--------------------------------|----------------------|
| **僅導向 Telegram（依行程隔離）** | 是 | 僅當應用程式排除機制可靠運作時 | 是（僅限聊天） | 是（僅限聊天） |
| **保留 Android VPN 插槽（AdGuard / 第二個 VPN）** | **是** | 否（佔用唯一 VPN 插槽） | 是 | 是 |
| **需要 Root** | **否**（可透過 LSPatch 執行） | 否 | 否 | 否 |
| **透過加密通道進行語音與視訊通話** | **是**（UDP + TCP 後備，無 P2P IP 外洩） | 是 | 不穩定 / 常被封或退回 P2P | UDP 通話不可靠 |
| **DPI 混淆（AmneziaWG 垃圾封包與填充）** | **是**（也可搭配標準 WG 節點使用） | 僅限 AmneziaWG 專用 VPN 用戶端 | 否 | 否 |
| **嚴格斷線保護（零直連 IP 外洩）** | **是**（位於 Telegram 行程內） | 系統層級斷線保護 | 否 | 否 |
| **用於伺服器網域名稱的加密 DoH** | **是** | 視用戶端而定 | 否 | 否 |
| **支援你自己的私密 WireGuard `.conf`** | **是**（不限設定檔數 + 自動容錯切換） | 是 | 否（需另備代理伺服器） | 有限 |
| **頻道廣告 / 贊助代理訊息** | **從無** | 從無 | 免費 MTProto 代理常見 | 視代理而定 |
| **影響本機網銀 / 國內網站** | **從不**（僅 Telegram 使用） | 若未設定分流常拖慢或阻斷本機應用程式 | 從不 | 從不 |

---

## 為何代理與系統 VPN 在 Telegram 被封時往往不足夠

### 1. 為何 Telegram MTProto / SOCKS5 代理在嚴格封鎖下容易失效
- **語音與視訊通話經常失敗或外洩 IP：** 一般 MTProto 代理只處理 Telegram MTProto 流量，無法可靠承載完整的 UDP `tgcalls` 媒體。
- **公開代理壽命短且夾雜廣告：** 頻道流通的免費代理很快會被 ISP 封鎖或限速，也常強迫訂閱推廣頻道。
- **缺乏現代 WireGuard 加密與 DPI 閃避能力：** 現代 ISP 中間設備很容易辨識並丟棄特徵明顯的 SOCKS5/MTProto 流量。

### 2. 為何系統層級 VPN 會造成日常使用阻力
- **佔用 Windows 驅動程式堆疊或 Android 唯一 VPN 插槽：** 在 Android 開啟系統 VPN 會排擠 AdGuard、Intra、RethinkDNS 或公司 VPN；在 Windows 上，基於 Wintun 的用戶端常與 Tailscale、工作用 WireGuard 或企業分流衝突，且需要管理員 UAC 權限。
- **影響本機服務與遊戲：** 若未逐一仔細排除，網銀應用程式、低延遲遊戲路由、校園入口網站與在地商店常會擋掉海外 VPN IP 或產生明顯延遲。
- **必須反覆切換開關：** 將所有背景處理程序都導進通道既耗電（手機端），也會在電腦上不斷中斷 Telegram 以外的日常工作流程。

### 3. WireGuard Plus 如何同時解決這兩個問題
- **嚴格僅為 Telegram** 執行 `wireguard-go` 與 `gVisor` netstack（Windows 端為 `wgbridge-go` + `desktop-win/`，Android 端於行程內執行），讓瀏覽器、遊戲、網銀與 Tailscale 維持原有連線。
- 讓 Android 唯一的 `VpnService` 插槽保持完全空閒，透過本機 `127.0.0.1` UDP/TCP 端點中繼轉發 Android VoIP；Windows 端則支援免安裝隨身碟模式（`portable.flag`），並以嚴格限定於 Telegram 9 個 IPv4 通話 CIDR 的 `WireGuardPlusCalls` Wintun L3 虛擬介面卡乾淨隔離通話流量。
- Windows 端採用 `iphlpapi` 迴路過濾、`WinVerifyTrust` Authenticode 檢查與 RFC 1929 驗證強化防護；Android 端則強制執行本機 SOCKS5 驗證、呼叫端簽章憑證驗證，並提供失敗關閉的 Keystore 與斷線保護。
- 加入 **AmneziaWG 1.0 / 1.5 DPI 混淆**（`I1`-`I5` QUIC 偽裝、垃圾封包突發、填充與 WARP `Reserved`）及 **DoH** 端點解析，在封鎖標準 WireGuard 交握的網路中依然能穩定運作。

---

## 什麼情況適合選擇其他工具（誠實的取捨）

WireGuard Plus **並非**適合所有情境。遇到以下情況時建議改用其他工具：

- **你需要解除瀏覽器、YouTube、Instagram 或整台裝置的封鎖：** WireGuard Plus 刻意只為 **Telegram** 建立通道。若需要整台裝置的全域通道，請使用系統層級的 WireGuard 或 AmneziaWG 用戶端。
- **在 Windows 上，你無法允許任何 Telegram 用戶端代理或隔離 VoIP 介面卡：** WireGuard Plus 透過經認證的 `127.0.0.1` SOCKS5 URI 連結桌面版 Telegram 聊天，並以 `WireGuardPlusCalls` 路由 Telegram 的 9 個通話 IPv4 CIDR（不更動非 Telegram 路由）。請記得在桌面版 Telegram 一次性設定 **Calls -> Peer-to-Peer: Nobody**，避免直連 P2P 暴露真實 IP。
- **在 Android 上，你無法安裝修補過的 Telegram APK（LSPatch）也沒有 Root（LSPosed）：** 由於 Android 上不佔用 `VpnService` 的路徑是在 Telegram 行程內運作，因此需要 LSPatch（免 Root）或 LSPosed（Root）。
- **你只想一鍵使用免設定的公開代理，而且從不撥打 Telegram 通話：** 若僅用於文字聊天且能接受代理限制，可信的 MTProto 代理連結便無須另行安裝應用程式。

---

## 相關文件

- [專案總覽與快速上手](../README.zh-TW.md)
- [使用者安裝與疑難排解指南](USER_GUIDE.zh-TW.md)
- [系統架構與流量走向](ARCHITECTURE.md)
- [安全性與隱私模型](SECURITY.zh-TW.md)
