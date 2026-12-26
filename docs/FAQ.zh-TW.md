<p dir="ltr"><a href="FAQ.md">English</a> · <a href="FAQ.ar.md">العربية</a> · <a href="FAQ.ru.md">Русский</a> · <a href="FAQ.fa.md">فارسی</a> · <a href="FAQ.zh-CN.md">简体中文</a> · <strong>繁體中文</strong></p>

# 常見問題（FAQ）

**支援多個 Telegram 副本嗎？** Android 與 Windows 皆支援；每個副本都會獲得獨立的通道標籤。

**為什麼 Windows 有時需要管理員權限？** 通話功能需要 `WireGuardPlusCalls` Wintun 虛擬介面卡（嚴格限定於 Telegram 官方 9 個通話 IPv4 CIDR）。若要讓通話走通道，核准一次即可；僅使用聊天與媒體則無須提權。

**如何更新？** Windows 端透過控制代碼鎖定替換進行原地更新。Android 端可直接覆蓋安裝 APK（Tier 3 使用原生 `PackageInstaller.Session.openWrite()`）。由於離線簽章的 `minSupportedVersion` 下限要求，早於 `v2.2.0`（`versionCode 30`）的版本必須更新。

**出現 SmartScreen 警告怎麼辦？** 對於尚未購買商業 Authenticode 憑證的新建置，這是預期提示。請對照發行頁面的 `SHA256SUMS-windows.txt`（`.sig`）與 `SHA256SUMS-android.txt`（`.sig`）驗證下載檔案。

**使用計數與隱私情況如何？** WireGuard Plus 包含一個極簡匿名使用計數（嚴格 7 個欄位、`<= 512 B`、隨版本輪換的 `installHash`、Worker 程式碼與 D1 零 IP/標頭儲存、100% 失敗開放），你可隨時在 **Diagnostics** 中一鍵停用。錯誤回報預設關閉，僅在明確啟用後才會上傳。詳見 [隱私與透明度](PRIVACY.zh-TW.md)。

**如何回報 Bug？** 開啟 **Diagnostics**，使用 **Send report to developer now** 或 **Copy report**（Android：**Copy Report**）收集資訊，再開啟新的 Issue。
