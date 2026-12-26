<p dir="ltr"><a href="USER_GUIDE.md">English</a> · <a href="USER_GUIDE.ar.md">العربية</a> · <a href="USER_GUIDE.ru.md">Русский</a> · <a href="USER_GUIDE.fa.md">فارسی</a> · <strong>简体中文</strong> · <a href="USER_GUIDE.zh-TW.md">繁體中文</a></p>

# 最终用户安装与排错指南

**WireGuard Plus**（`v2.2.0`）原生支持 **Windows 10/11 (x64)**（用于 Telegram 聊天/媒体的用户态代理，以及严格限定于 Telegram VoIP CIDR 的隔离 `WireGuardPlusCalls` Wintun 虚拟网卡）与 **Android 5.0+**（通过 **LSPatch** 免 Root 或通过 **LSPosed** / **Vector** 已 Root 运行）。

> **界面语言说明：** WireGuard Plus 应用界面目前仅提供英语和阿拉伯语，因此本指南中的按钮、开关和菜单名称均按英文界面原文列出。

---

## 第一部分：Windows 桌面版与便携版（`v2.2.0`）

### 1. 选择标准 `.exe` 还是便携 `.zip`

- **单可执行文件（`WireGuardPlus-Windows-x64.exe`）：** 将经 DPAPI 加密的配置库和 WebView2 状态存放在 `%LOCALAPPDATA%\WireGuardPlus\`。
- **便携版（`WireGuardPlus-Windows-x64-Portable.zip`）：** 包含 `WireGuardPlus.exe` 和一个同级的空文件 `portable.flag`。只要 `portable.flag` 与 `WireGuardPlus.exe` 位于同一目录，所有设置、密钥库数据与 WebView2 状态都会严格保存在 `./wgplus-data/` 内，对 `%LOCALAPPDATA%` 零写入。

> **将便携目录迁移到另一台电脑时的注意事项：** Windows DPAPI 密钥在密码学上绑定于当前的 Windows 用户账户。将便携目录拷贝到另一台电脑前，请先在 WireGuard Plus 中展开 **Encrypted backup bundle (`.wgplus`)** -> **Export backup** 并设置口令，再在新电脑上导入该 `.wgplus` 文件。

### 2. 添加服务器与生成免费 WARP（AWG 1.5）

1. 启动 `WireGuardPlus.exe`（单可执行文件；启用 `WireGuardPlusCalls` 承载 Telegram 语音/视频通话时会自动释放内嵌的 `wintun.dll`）。
2. 使用任意方式添加 WireGuard 或 AmneziaWG 服务器：
   - **Import file**（或将 `.conf` / QR 图片直接拖放到窗口任意位置）。
   - **Import QR** 选择图片文件，或使用 **Paste (`Ctrl+V`)** 直接粘贴剪贴板中的 `.conf` 文本或 QR 截图。
   - **+ Smart Cloudflare：** 一键注册全新的匿名 Cloudflare WARP 密钥对，并预设 AmneziaWG 1.5 QUIC 伪装（`I1`、`Jc`、`Jmin`、`Jmax`）及 3 字节 `Reserved` 包头标记。
3. 点击 **Connect**（或双击任意已保存的服务器条目，也可以先点击 **Ping all** 测量所有配置的握手延迟）。

### 3. 连接 Telegram Desktop、便携版与第三方分支

WireGuard Plus 会自动扫描已安装和正在运行的 Telegram 桌面客户端，包括：
- **Telegram Desktop**（安装版或带 `tdata/` 的**便携版**）
- **AyuGramDesktop** 与 **AyuGramDesktop Portable**
- **64Gram Desktop** 与 **64Gram Portable**
- **Forkgram**
- **Unigram**（Microsoft Store / MSIX）

将客户端绑定到本地已认证的 SOCKS5 监听端口（`127.0.0.1:48729`，带 RFC 1929 认证）：
1. 在 **Windows Telegram clients** 下方勾选对应客户端旁的 **Allow**（用于控制哪些可执行文件可以通过 `iphlpapi` 回环进程防火墙）。
2. 点击 **Apply proxy**：WireGuard Plus 会自动复制带认证信息的 `tg://socks?...` 链接并通过该客户端的 CLI/协议处理器下发。在 Telegram 弹出的确认框中点击 **Enable**。
3. 对于位于 U 盘或自定义目录、且当前未运行的便携客户端，只需点击一次 **+ Add portable app**，浏览并选择 `Telegram.exe` 或 `AyuGram.exe`。

> **通话隐私检查项（Windows 桌面端需一次性设置）：** 在桌面端 Telegram 中打开 **Settings -> Privacy and Security -> Calls -> Peer-to-Peer** 并设为 **Nobody**。WireGuard Plus 会自动启动隔离的 `WireGuardPlusCalls` L3 虚拟网卡（`10.254.254.2/30`），严格仅路由 Telegram 官方 9 个 VoIP IPv4 CIDR，使 `tgcalls` 语音/视频媒体稳定经过隧道，同时让浏览器、游戏和 Tailscale 继续走正常网关。设置 **Peer-to-Peer: Nobody** 可避免直连 P2P 暴露真实 IP。

### 4. 回环防护、系统托盘与开机自启

- **严格回环断网保护（默认开启）：** 保持绑定 `127.0.0.1:48729`，在未连接时故障关闭，防止 Telegram 回退到直连。
- **回环进程防火墙（`iphlpapi` + Authenticode）：** 检查每个入站回环套接字的所属 PID 和可执行文件路径，并对按文件名匹配的程序验证 Windows Authenticode 签名（`WinVerifyTrust`），在 **Strict (Telegram clients only)** 模式下阻断未授权或伪造进程。
- **休眠/唤醒与网络恢复：** 自动监听 Windows `WM_POWERBROADCAST` 恢复事件和 `NotifyIpInterfaceChange` IP 变更，重新解析端点并恢复陈旧握手，不中断健康会话。
- **隐藏到托盘 / 随 Windows 启动：** 使用可选的纯 Go `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 注册表项（`--minimized`），无需管理员提权。
- **诊断信息与提交 GitHub Issue：** 打开 **Diagnostics** 并点击 **Copy report**（Windows）或 **Copy Report**（Android）生成脱敏诊断报告，可直接粘贴到结构化的 [GitHub Bug 报告表单](../.github/ISSUE_TEMPLATE/bug_report.yml)，也可点击 **Send report to developer now** 直接上报。
- **应用内更新与使用计数（`v2.2.0`）：** 更新包通过离线双密钥 Ed25519 签名校验（`SHA256SUMS-windows.txt(.sig)`、`SHA256SUMS-android.txt(.sig)` 及 `update-manifest.json(.sig)`）。Windows 采用句柄锁定就地安全替换；Android Tier 3 更新采用原生 `PackageInstaller.Session.openWrite()`。你随时可以在 **Diagnostics** 中一键关闭极简的 7 字段匿名使用计数（见 [PRIVACY.zh-CN.md](PRIVACY.zh-CN.md)）。

### 5. Windows 常见问题排查

| 现象 | 原因 | 解决方法 |
|------|------|----------|
| **“Windows protected your PC” (SmartScreen)** | 未签名的独立开源二进制文件 | 使用 `Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256` 对照 [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) 校验哈希，然后点击 **More info -> Run anyway**；也可通过 `scripts/build-windows.ps1` 从源码构建。 |
| **便携版 Telegram / AyuGram 关闭时未出现在列表中** | 位于 `%APPDATA%` / 桌面 / 下载目录之外的自定义文件夹 | 在 WireGuard Plus 运行时启动一次该便携 `.exe`，或点击 **+ Add portable app** 永久注册其完整路径。 |
| **Strict 模式下 Telegram 无法连接回环代理** | 未识别的分支名称或未勾选允许该客户端 | 确认在 **Windows Telegram clients** 中已勾选该客户端行的 **Allow**，或展开 **Local proxy firewall log** 查看被拦截记录。 |
| **在受限 ISP 下握手超时** | ISP 过滤标准 WireGuard 报文头或对端点域名进行 DNS 污染 | 保持开启 **Resolve endpoint via encrypted DNS**，编辑配置 -> **Packet obfuscation & DPI bypass**，选择 **Strong DPI bypass (recommended)** 或 **Auto-detect MTU**。 |
| **在第二台电脑上便携版设置丢失** | DPAPI 密钥绑定于原 Windows 用户账户 | 在原电脑上使用 **Encrypted backup bundle (`.wgplus`)** -> **Export backup** 导出带口令备份，再于第二台电脑导入。 |

---

## 第二部分：Android（`LSPatch` / `LSPosed`）

**WireGuard Plus** 同时支持**免 Root** Android 手机（通过 **LSPatch**）与**已 Root** Android 手机（通过 **LSPosed**），**无需安装任何外部辅助应用**。

### 1. 安装方式

#### 方案 A：LSPatch 免 Root 安装 + 一次性静默保活（推荐）
1. 直接在手机上安装 `WireGuardPlus-2.2.0-arm64-v8a.apk`（推荐用于现代 64 位手机）、`WireGuardPlus-2.2.0-armeabi-v7a.apk` 或 `WireGuardPlus-2.2.0.apk`。
2. 安装 **LSPatch**（[JingMatrix 分支](https://github.com/JingMatrix/LSPatch)），点击 **Manage -> +**，选择你的 **Telegram Plus**（`org.telegram.plus`）或 **Telegram**（`org.telegram.messenger`）APK（如果覆盖不同签名的现有安装，请先备份私密聊天）。
3. 选择 **Portable** 模式（勾选 **Embed modules -> WireGuard Plus** 以及 TeleVip 等你使用的其他模块）**或 Local** 模式（在 **LSPatch -> Modules** 中启用 **WireGuard Plus** 并勾选 Telegram 作用域）。
4. 点击 **Start Patch** 并安装修补后的 Telegram APK。
5. 打开 **WireGuard Plus**，点击 **Activate protection & battery exemptions**，按提示允许通知。系统会自动打开开发者选项 -> **Wireless debugging**（Android 11+）。
6. 开启 **Wireless debugging**（若弹出提示请选择 *Always allow on this network*），点击 **Pair device with pairing code**，下拉通知栏，在 WireGuard Plus 通知回复框中输入 **6 位配对码** 并发送。
7. 只需操作一次：后台静默保护将在 **Wi-Fi**、**移动数据** 与 **重启** 后持续有效，且无常驻通知。

#### 方案 B：通过 LSPosed / Vector 已 Root 安装
1. 安装 `WireGuardPlus-2.2.0-arm64-v8a.apk` 或 `WireGuardPlus-2.2.0.apk`。
2. 打开 **LSPosed Manager** -> **Modules** -> **WireGuard Plus**。
3. 启用该模块，并勾选 **Telegram Plus**（`org.telegram.plus`）和/或 **Telegram**（`org.telegram.messenger`）。
4. 强行停止并重新打开 Telegram。
5. 打开 **WireGuard Plus**，若提示请求 Root 权限请予以授权，即可在不显示通知的情况下静默启用最高级别系统与内核豁免。

### 2. 在 Android 上导入 WireGuard 配置（`.conf`）

1. 打开 Telegram，进入 **Settings -> Data and Storage -> Proxy Settings**。
2. 点击底角的 **WireGuard** 按钮（或长按代理页面顶部标题栏）。
3. 在 **Saved profiles** 卡片中：
   - 点击 **Import file** 直接从设备下载目录选择 `.conf` 文件，**或**
   - 点击 **QR image** 从相册识别二维码（无需授予相机权限），**或**
   - 复制任意 WireGuard `.conf` 文件内容后点击 **Paste**。
4. 点击 **Connect**。

### 3. 在 Android 上通过 WireGuard 进行语音与视频通话

- **Route voice & video calls** 默认开启。
- 开启并连接期间：
  - 通话信令（`MTProto`）与实时语音/视频媒体（`tgcalls` UDP/TCP）均通过专属本地 `127.0.0.1` 单端点中继（`voip_relay.go`）经加密 WireGuard 服务器传输。
  - 隧道活跃时自动禁用直连点对点（`P2P`）UDP 暴露，避免向对方泄露你的真实 ISP IP 地址。
- 点击 **Disconnect** 后，WireGuard Plus 会干净地恢复你原有的 Telegram 代理状态。

### 4. 验证隧道路由

连接期间（Windows 或 Android），随时点击 **Verify route & calls** 通过 WireGuard 隧道执行实时端到端检查：
1. **出口 IP 与地区**：在隧道内与 `one.one.one.one` 完成真实 TLS 握手，显示外部服务器看到的准确公网 IP 与国家/地区。
2. **Telegram 数据中心**：测量经隧道直连 Telegram 数据中心的 TCP 可达性与延迟。
3. **语音与视频通话**：开启实时 SOCKS5 `UDP ASSOCIATE` 会话，并通过 WireGuard 对端发送加密 UDP 查询，确认 UDP 媒体通道就绪。

### 5. Android 常见问题排查

| 现象 | 原因 | 解决方法 |
|------|------|----------|
| **握手超时 / 路由检查失败** | VPN 对端密钥过期，或 ISP 封锁了 UDP 端口 `51820` | 重新生成 WireGuard 凭据，在 **DPI obfuscation, MTU & QR export** 中启用 **Standard DPI bypass** 或 **Strong DPI bypass (AWG 1.5)**，或改用其他 UDP 端口（如 `443` 或 `53`）的对端端点。 |
| **语音与视频通话显示 “TCP fallback”** | 你的 VPN 服务商阻断了隧道内的出站 UDP 53 端口或限制了 UDP 转发 | 通话仍会经隧道走 Telegram 的 TCP 中继回退方案；更换支持完整 UDP 的 WireGuard 节点可获得低延迟 UDP 媒体。 |
| **代理设置中未出现 WireGuard 按钮** | 模块未在 LSPatch/LSPosed 中嵌入或勾选作用域 | 在 LSPatch Portable 模式下勾选 **Embed modules** 中的 `WireGuardPlus-2.2.0.apk`（或 `-arm64-v8a.apk`）重新修补 Telegram（或在 **Modules** 作用域中启用 Telegram）。 |
| **仍持续显示 “Continuity Guard Active” 通知** | 一次性静默保活尚未配对/激活，当前处于安全前台回退模式 | 打开 **WireGuard Plus**，确保开启 **Run silently in background without notification**，点击 **Activate protection & battery exemptions**，完成一次性 6 位无线调试配对（或授予 Root）。 |
| **找不到 Wireless Debugging 选项** | 开发者选项处于隐藏状态 | 打开 Android **Settings -> About phone -> Software information**，连续点击 **Build number** 7 次，再回到 WireGuard Plus 点击 **Activate protection & battery exemptions**。 |
