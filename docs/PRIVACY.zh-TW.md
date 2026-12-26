<p dir="ltr"><a href="PRIVACY.md">English</a> · <a href="PRIVACY.ar.md">العربية</a> · <a href="PRIVACY.ru.md">Русский</a> · <a href="PRIVACY.fa.md">فارسی</a> · <a href="PRIVACY.zh-CN.md">简体中文</a> · <strong>繁體中文</strong></p>

# 隱私與透明度

錯誤回報功能**採用自願加入（opt-in）且預設關閉**。當你啟用後（或手動點選 **Send report to developer now** 時），系統會將去識別化的報告（裝置型號、作業系統、應用程式狀態、中繼計數器；不含訊息、聯絡人、電話號碼或權杖）上傳至 Cloud Firestore 專案 `wgplus-qa`。除自願啟用的錯誤回報與下方說明的可停用極簡匿名使用計數之外，不會傳送任何其他遙測資料。本專案絕不使用廣告或第三方分析 SDK。此說明取代舊版任何「零遙測」的敘述。選擇拒絕會保持自動上傳停用；為讓使用者在遇到封鎖或當機時仍可隨時選擇開啟回報，同意提示會依設計於啟動時再次顯示，直到使用者明確啟用為止。

## 極簡匿名使用計數（可停用）

為了在不引入第三方分析或廣告 SDK 的情況下估算大致的活躍安裝數，WireGuard Plus 內建極簡匿名使用計數機制，資料傳送至我們自架的 Cloudflare Worker（`https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`，後端採用 D1 資料庫）。

- **嚴格限制 7 個欄位 / <= 512 位元組 UTF-8：** 僅包含 `schemaVersion`、`installHash`、`platform`、`appVersion`、`versionCode`、`osMajor` 與 `bucketTs`。不會傳送任何額外欄位、訊息、聯絡人、設定檔、金鑰或個人識別資訊。
- **隨版本輪換的 `installHash`：** 由本機 CSPRNG 隨機鹽值、平台名稱與 `appVersion` 計算而成的 SHA-256 雜湊值。每當 `appVersion` 變更時會自動輪換，且絕不與裝置 ID、帳號或 IP 位址綁定。
- **Worker 程式碼與 D1 零 IP/標頭儲存：** Cloudflare 邊緣節點僅在處理 TLS 與路由期間短暫接觸用戶端 IP，而自架的 Worker 應用程式程式碼與 D1 資料庫完全不會儲存或記錄用戶端 IP 位址、`User-Agent` 或請求標頭。Cloudflare 平台的呼叫日誌與追蹤功能亦已在 `wrangler.toml` 中停用（`observability.enabled = false`、`invocation_logs = false`、`head_sampling_rate = 0`）。`caches.default` 的節點本機邊緣快取僅在綁定自訂網域時受官方保證（在 `*.workers.dev` 上僅屬盡力而為，不保證涵蓋所有請求或節點），而自訂 Cloudflare WAF 速率限制規則也嚴格要求使用自訂網域。
- **自動清除逾期資料：** 超過 **35 天** 的舊資料列會由每日排程作業自動清除。
- **一鍵停用：** 使用者可隨時於 **Diagnostics**（Android 與 Windows）停用此計數。停用後會立即清除本機鹽值並停止所有心跳傳送。
- **配合 Doze 且 100% 失敗開放：** 心跳採用自適應 `nextPingSec` 間隔（`>= 4h`，預設 `6h`，上限 `24h`），不使用喚醒鎖（wake lock）、鬧鐘排程或輪詢迴圈。遇到 `429`、`5xx`、離線、無效 JSON 或未設定端點時，用戶端會靜默失敗開放並至少退避 4 小時。
