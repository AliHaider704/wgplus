<p dir="ltr"><a href="FAQ.md">English</a> · <a href="FAQ.ar.md">العربية</a> · <a href="FAQ.ru.md">Русский</a> · <a href="FAQ.fa.md">فارسی</a> · <strong>简体中文</strong> · <a href="FAQ.zh-TW.md">繁體中文</a></p>

# 常见问题（FAQ）

**支持多个 Telegram 副本吗？** Android 和 Windows 均支持，每个副本会获得独立的隧道标签。

**为什么 Windows 端有时需要管理员权限？** 通话功能需要 `WireGuardPlusCalls` Wintun 虚拟网卡（严格限定于 Telegram 官方 9 个通话 IPv4 CIDR）。如需代理通话，请授权一次；仅使用聊天和媒体时无需提权。

**如何更新？** Windows 端通过句柄锁定替换进行就地更新。Android 端可直接覆盖安装 APK（Tier 3 使用原生 `PackageInstaller.Session.openWrite()`）。由于离线签名的 `minSupportedVersion` 下限要求，早于 `v2.2.0`（`versionCode 30`）的版本必须更新。

**出现 SmartScreen 警告怎么办？** 对于没有购买商业 Authenticode 证书的新构建，这是常见提示。请对照发布页的 `SHA256SUMS-windows.txt`（`.sig`）和 `SHA256SUMS-android.txt`（`.sig`）校验下载文件。

**使用计数与隐私情况如何？** WireGuard Plus 包含一个极简匿名使用计数（严格 7 个字段、`<= 512 B`、随版本轮换的 `installHash`、Worker 代码与 D1 零 IP/请求头存储、100% 失败开放），你可随时在 **Diagnostics** 中一键关闭。错误报告默认关闭，仅在显式开启后上报。详见 [隐私与透明度](PRIVACY.zh-CN.md)。

**如何报告 Bug？** 打开 **Diagnostics**，使用 **Send report to developer now** 或 **Copy report**（Android：**Copy Report**）收集信息，然后提交 Issue。
