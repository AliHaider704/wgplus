<p dir="ltr"><a href="PRIVACY.md">English</a> · <a href="PRIVACY.ar.md">العربية</a> · <a href="PRIVACY.ru.md">Русский</a> · <a href="PRIVACY.fa.md">فارسی</a> · <strong>简体中文</strong> · <a href="PRIVACY.zh-TW.md">繁體中文</a></p>

# 隐私与透明度

错误报告功能为**可选开启，默认关闭**。开启后（或当你手动点击 **Send report to developer now** 时），脱敏后的报告（设备型号、操作系统、应用状态、中继计数，不包含消息、联系人、手机号或令牌）会被上传至 Cloud Firestore 项目 `wgplus-qa`。除可选开启的错误报告与下文所述可退出的极简匿名使用计数外，不会发送任何遥测数据。本项目从不使用广告或第三方统计 SDK。此说明取代旧版中关于“零遥测”的表述。拒绝开启后自动上传会保持禁用；但同意提示仍会在启动时按设计再次出现，直到用户显式开启为止，以便用户在遇到封锁或崩溃时随时选择上报。

## 极简匿名使用计数（可退出）

为了在不引入第三方统计或广告 SDK 的前提下估算活跃安装量，WireGuard Plus 内置了一套极简匿名使用计数机制，数据发送至自托管的 Cloudflare Worker（`https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`，后端为 D1）。

- **严格 7 个字段 / <= 512 字节 UTF-8：** 仅包含 `schemaVersion`、`installHash`、`platform`、`appVersion`、`versionCode`、`osMajor` 与 `bucketTs`。不发送任何额外字段、消息、联系人、配置、密钥或个人标识符。
- **随版本轮换的 `installHash`：** 由本地 CSPRNG 随机盐 + 平台 + `appVersion` 计算的 SHA-256 哈希。每当 `appVersion` 变更时会自动轮换，绝不绑定设备 ID、账号或 IP 地址。
- **Worker 代码与 D1 零 IP/请求头存储：** Cloudflare 边缘节点仅在 TLS 和路由处理期间瞬时接触客户端 IP，而自托管 Worker 应用代码与 D1 数据库不会存储或记录任何客户端 IP 地址、`User-Agent` 或请求头。`wrangler.toml` 中已关闭 Cloudflare 平台调用日志与链路追踪（`observability.enabled = false`、`invocation_logs = false`、`head_sampling_rate = 0`）。`caches.default` 节点本地边缘缓存仅在绑定自定义域名时受官方保证（在 `*.workers.dev` 上属于尽力而为，不保证覆盖所有请求或节点），自定义 Cloudflare WAF 限流规则也严格要求自定义域名。
- **自动过期清理：** 每日定时任务会自动清除超过 **35 天** 的旧记录。
- **一键退出：** 用户可随时在 **Diagnostics**（Android 和 Windows）中关闭计数。退出后将立即清除本地盐值并停止全部心跳发送。
- **适配 Doze 且 100% 失败开放：** 心跳采用自适应 `nextPingSec` 间隔（`>= 4h`，默认 `6h`，上限 `24h`），不使用唤醒锁（wake lock）、定时闹钟（alarm）或轮询循环。遇到 `429`、`5xx`、离线、无效 JSON 或未配置端点时，客户端会静默失败开放并至少退避 4 小时。
