<div align="center">

<img src="docs/assets/banner.webp" alt="WireGuard Plus：在 Windows 和 Android 的 Telegram 内运行 WireGuard 与 AmneziaWG" width="100%" />

<h1>WireGuard Plus - 在 Telegram 内运行 WireGuard 与 AmneziaWG</h1>

[![Latest Release](https://img.shields.io/github/v/release/AliHaider704/wgplus?style=flat-square&color=1A6BB8)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AliHaider704/wgplus/total?style=flat-square&color=1F6F54)](https://github.com/AliHaider704/wgplus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/AliHaider704/wgplus/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AliHaider704/wgplus/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Android 5.0+](https://img.shields.io/badge/Android-5.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)

**仅在 Telegram 内运行 WireGuard 与 AmneziaWG 1.5：在 Windows（用户态聊天/媒体代理，不与 VPN/Tailscale 冲突，支持便携版，并配有隔离的 Telegram 专用通话路由）和 Android（免 Root，不占用系统 VPN 插槽）上绕过封锁与 DPI 限速，并保护加密语音与视频通话。**

<p dir="ltr"><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.ru.md">Русский</a> · <a href="README.fa.md">فارسی</a> · <strong>简体中文</strong> · <a href="README.zh-TW.md">繁體中文</a></p>

<p dir="ltr">
  <a href="https://github.com/AliHaider704/wgplus/releases/latest">下载 Windows / Android</a> ·
  <a href="docs/COMPARISON.zh-CN.md">与代理及 VPN 对比</a> ·
  <a href="docs/USER_GUIDE.zh-CN.md">用户指南</a>
</p>

| `0 Root` | `0 VPN 插槽` | `9 VoIP CIDR` | `16 KB ELF` |
|:--------:|:------------:|:-------------:|:-----------:|
| LSPatch / Companion | 保留 Tailscale 与 AdGuard | 隔离的 Windows 通话路由 | 64 位原生库严格对齐 |

</div>

---

[![Test Lab](https://img.shields.io/badge/Firebase%20Test%20Lab-8%2F8%20Passed%20(v2.2.1)-1F6F54?style=flat-square)](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) [QA Pipeline](docs/QA_PIPELINE.md) | [隐私说明](docs/PRIVACY.zh-CN.md) | [常见问题](docs/FAQ.zh-CN.md)

> **版本验证（`v2.2.1` / `versionCode 31`）：** **Firebase Test Lab 已通过（`8/8` 项仪器测试）**，测试设备为真实 OEM 手机（`houji` 小米 Android 15 / API 35 和 `b8q` 三星 Android 17 / API 37），见 [Run #52182236622](https://github.com/AliHaider704/wgplus/actions/runs/52182236622)。**CI 已通过 `8/8` 项任务**，见 [Run #52182236671](https://github.com/AliHaider704/wgplus/actions/runs/52182236671)（Go `1.27.5` `-race`、Windows 桌面运行时测试、`173/173` 项 Android Debug 与 Release JUnit 测试、严格的 `16 KB` `0x4000` ELF 审计、API `28/31/34/35` 模拟器矩阵、Python 审计以及 Worker 测试）。

> **官方来源与校验：** 请仅从官方 [GitHub Releases](https://github.com/AliHaider704/wgplus/releases/latest) 或 [Telegram 官方频道](https://t.me/wgplus_official)（`@wgplus_official`）公告获取 WireGuard Plus。每次发布都附带 `SHA-256` 校验清单与离线双密钥 `Ed25519` `.sig` 签名文件，请核对后再运行，避免下载第三方重打包版本。

| 目标 | 从这里开始 |
|------|------------|
| 在 Windows 10/11 上配置 | [Windows 快速上手](#windows-快速上手1-分钟) 与 [用户指南](docs/USER_GUIDE.zh-CN.md) |
| 在 Android 上配置（免 Root 或已 Root） | [Android 快速上手](#android-快速上手3-分钟免-root-或已-root) 与 [用户指南](docs/USER_GUIDE.zh-CN.md) |
| 对比公共代理与系统 VPN | [对比说明](docs/COMPARISON.zh-CN.md) |
| 审计隐私、计数与签名机制 | [隐私说明](docs/PRIVACY.zh-CN.md) 与 [安全模型](docs/SECURITY.zh-CN.md) |

---

## 下载（`v2.2.1`）

| 平台 | 下载与大小 | 说明 |
|------|------------|------|
| **Windows 桌面版** | [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe)（`22.41 MB`） | Windows 10/11 x64。单可执行文件，DPAPI 密钥库，系统托盘，隔离的 Telegram 通话路由 |
| **Windows 便携版** | [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip)（`8.68 MB`） | Windows 10/11 x64、U 盘/独立目录。内含 `portable.flag`，零 AppData 写入 |
| **Android ARM64（推荐）** | [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk)（`7.08 MB`） | Android 5.0+ (arm64-v8a)。免 Root（LSPatch/Companion）或已 Root（LSPosed / Vector） |
| **Android ARMv7** | [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk)（`7.18 MB`） | Android 5.0+ (armeabi-v7a)。32 位 Android 设备 |
| **Android 通用版** | [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk)（`13.21 MB`） | Android 5.0+ (arm64 + armv7a)。通用兼容包，支持自动更新器 |

请对照 [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt)（[`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)）、[`SHA256SUMS-android.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt)（[`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt.sig)）以及 [`update-manifest.json`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json)（[`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json.sig)）校验下载文件，上述清单均使用离线双密钥 Ed25519 签名。更新与公告会发布在 [Telegram 官方频道](https://t.me/wgplus_official)。

---

## 为什么选择 WireGuard Plus？

在 Telegram 被封锁或受到深度包检测（DPI）限速的地区（如**伊朗、伊拉克、约旦**及类似受限网络），用户通常只能在两种有明显缺陷的方案之间妥协：

- **公共 MTProto / SOCKS5 代理** 很快失效，常插入推广频道，在 DPI 环境下容易中断，并且在语音/视频通话时会失败或暴露真实 IP。
- **全局 VPN 应用** 会安装 Wintun 驱动或占用 Android 唯一的 VPN 插槽（导致 Tailscale、AdGuard 或公司 VPN 无法同时运行），拖慢本地应用与游戏，迫使用户频繁开关连接。

**WireGuard Plus** 通过专为 Telegram 运行用户态 **WireGuard + AmneziaWG 1.5** 引擎（`wireguard-go` + `gVisor` netstack），同时解决上述两个问题：

| 特性 | WireGuard Plus (Win + Android) | 系统级 VPN 应用 | MTProto / SOCKS5 代理 |
|------|:------------------------------:|:---------------:|:---------------------:|
| **仅代理 Telegram（不影响浏览器、游戏和银行应用）** | **是** | 仅依赖分流变通方案 | 是（仅聊天） |
| **保留 VPN 插槽与 Tailscale（Android 免 Root）** | **是**（Windows 使用隔离的 Telegram 专用路由） | 否 | 是 |
| **Windows 多客户端支持（便携版 Telegram、AyuGram、64Gram、Unigram）** | **是** | 视应用规则支持情况 | 需逐个手动配置 |
| **加密语音与视频通话（Win Wintun L3 + Android `127.0.0.1` 中继）** | **是** | 是 | 不稳定/易中断 |
| **AmneziaWG 1.5（`I1`-`I5` QUIC 伪装）、WARP 与加密 DoH** | **是** | 少见 | 否 |
| **严格断网保护 + `iphlpapi` 与 Authenticode 回环防火墙（Win）** | **是** | 系统级 | 否 |
| **零频道广告/零代理推广** | **是** | 是 | 常见推广注入 |

完整对比见 [WireGuard Plus 与代理及系统 VPN 对比](docs/COMPARISON.zh-CN.md)。

---

## 界面截图

### Windows 桌面版（`v2.2.1`）

<div align="center">
  <img src="docs/assets/screens/win-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Windows 桌面版简体中文深色主题界面" width="100%" />
</div>

<details>
<summary><strong>更多 Windows 界面：浅色主题与诊断窗口</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-zh-cn-light-v221.webp" alt="WireGuard Plus v2.2.1 Windows 桌面版简体中文浅色主题界面" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-zh-cn-diag-v221.webp" alt="WireGuard Plus v2.2.1 Windows 简体中文诊断与示例报告窗口" width="100%" />
</p>

</details>

<details>
<summary><strong>动态演示（4K 无损 WebP，714 KB / 0.70 MB，3840x2580）：深色、浅色与诊断窗口</strong></summary>

<p align="center">
  <img src="docs/assets/windows-demo-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Windows 桌面版简体中文 4K 无损动态 WebP 演示（3840x2580）：展示深色主题、浅色主题以及诊断窗口" width="100%" />
</p>

</details>

### Android（应用内对话框与 Companion，`v2.2.1`）

<p align="center">
  <img src="docs/assets/screens/android-dialog-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Android 应用内简体中文深色主题对话框（1:1 界面渲染）" width="42%" />
  <img src="docs/assets/screens/android-dialog-zh-cn-light-v221.webp" alt="WireGuard Plus v2.2.1 Android 应用内简体中文浅色主题对话框（1:1 界面渲染）" width="42%" />
</p>

<p align="center">
  <img src="docs/assets/screens/android-companion-zh-cn-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion 应用简体中文深色主题 1:1 界面渲染" width="42%" />
  <img src="docs/assets/screens/android-companion-zh-cn-light-v221.webp" alt="WireGuard Plus v2.2.1 Android Companion 应用简体中文浅色主题 1:1 界面渲染" width="42%" />
</p>
<p align="center"><sub>上方 Android <code>v2.2.1</code> 图片均为简体中文 1:1 界面渲染图（深色与浅色主题），并非来自小米 14 / Firebase Test Lab 实机抓拍。</sub></p>

<details>
<summary><strong>Android Companion v2.2.0 小米 14 实机抓拍（英文 / 阿拉伯语）</strong></summary>

<p align="center">
  <img src="docs/assets/screens/android-companion-dark-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion 应用深色主题，实机抓取自小米 14（houji，Android 15 / API 35）" width="31%" />
  <img src="docs/assets/screens/android-companion-light-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion 应用浅色主题，实机抓取自小米 14（houji，Android 15 / API 35）" width="31%" />
  <img src="docs/assets/screens/android-companion-ar-v220.webp" alt="WireGuard Plus v2.2.0 Android Companion 应用阿拉伯语 RTL 界面，实机抓取自小米 14（houji，Android 15 / API 35）" width="31%" />
</p>
<p align="center"><sub><code>v2.2.0</code> Companion 截图抓取自真实小米 14（<code>houji</code>，Android 15 / API 35）的 Firebase Test Lab 测试（深色、浅色与阿拉伯语 RTL）。</sub></p>

</details>

---

## 工作原理

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-light.svg" alt="WireGuard Plus 架构图：Telegram 客户端经 gVisor netstack 与 wgbridge-go 走 WireGuard/AmneziaWG 1.5 隧道，其他应用保持直连" width="100%" />
</picture>

- **Windows**：自动检测已安装和便携版 Telegram 客户端（`Telegram.exe`、`AyuGram.exe`、`64Gram.exe`、`Unigram.exe`、`Forkgram.exe`），通过受 `iphlpapi` + Authenticode 回环进程防火墙保护的 `127.0.0.1` SOCKS5 转发聊天/媒体流量，并通过隔离的 `WireGuardPlusCalls` Wintun L3 虚拟网卡（`10.254.254.2/30`）仅路由 Telegram 官方 9 个通话 IPv4 CIDR，不影响浏览器、游戏、Tailscale 和系统 VPN。
- **Android**：通过非破坏性 `XC_MethodHook` 钩子（LSPosed / Vector / LSPatch）直接嵌入 **Telegram**（`org.telegram.messenger`、`.beta`、`.web`）、**Telegram Plus**（`org.telegram.plus`）、**Nagram**（`xyz.nextalone.nagram`）、**AyuGram**（`com.radolyn.ayugram`）、**Telegraph**（`ir.ilmili.telegraph`、`ir.p2021.telegraph`）、**Telegram Gold**（`org.telegram.gold`）、**Telegram X**（`org.thunderdog.challegram`）及其他基于 `ApplicationLoader` 的分支客户端，可与 **TeleVip** 等模块共存。

> 非官方社区项目，与 Telegram、WireGuard、Cloudflare 或 Amnezia 无关。

---

## 核心能力

<details>
<summary><strong>展开全部 14 项核心能力（引擎、DPI 绕过、通话路由、安全、电池）</strong></summary>

- **真正的应用级隔离（不占用 Android VPN 插槽，不与 Tailscale 冲突）：** 在用户态运行 `wireguard-go` + `gVisor`（`desktopMode` 在 PC 上调优 `8192` 深度 netstack 队列、`128` 包批处理和 `16 MB` TCP 窗口），Telegram 以外的系统流量绝不进入隧道。
- **AmneziaWG 1.0 / 1.5（`I1`-`I5`）与智能 Cloudflare 引擎（`MASQUE` + `WARP`）：** 支持 `Jc`/`Jmin`/`Jmax`、`S1`-`S4`、`H1`-`H4` 以及 AmneziaWG 1.5 CPS 签名包（`I1`-`I5` QUIC 伪装）；提供单步原子 Cloudflare MASQUE（`CurveP256` + 按端点 TLS 缓存、`:443` 边缘端口优先、独立 UDP/ICMP 优先队列将通话延迟降至 `47-69 ms`、非嵌套 `1280` PMTUD / 嵌套安全值 `<= 1240`，并自动回退到 `HTTP/2` TCP）；内置 `TCPRecovery(0)` + `NewReno`、`188.114.96-99.*` WARP 识别、`v0a4471` 限速注册、支持双向回切和按网络隔离冷却期的无偏多指标 Smart Auto，以及统一的 `Auto (4x)` 多通道分片。
- **Go `1.27.5` 引擎与 `16 KB` 页大小兼容（`v2.2.0`）：** 共享 Go 核心升级至 `go 1.27.5`，所有 64 位 Android 原生库（`libgojni.so`、`libconscrypt_jni.so`、`libspake2.so`）均严格满足 `16 KB`（`0x4000`）ELF `PT_LOAD` 对齐要求。
- **瞬时重连、Hub 租约与电池优化（`v2.2.0`）：** 采用基于单调时钟 `CLOCK_BOOTTIME` 的 Hub 租约与 `WGP1 v2` 纪元隔离（epoch fencing），支持 App-Freezer 恢复、带 API 28 保护的网络切换，以及调优后的 Go GC（`SetGCPercent(100)`、`SetMemoryLimit(96 MiB)`）。保留 Telegram 缓存（`acache`、`stickers`、`emoji`、`tcache`、`video_cache`），并放宽后台轮询间隔（`>= 180s/300s`）。
- **Android MTProto 加速、按作用域保活与纪元状态机：** 动态平衡 MTProto 分块大小与并行 DC 预热（`WgSpeedBooster` / `WgSpeedHooks`），扫描冲突的第三方加速模块，将电池与守护进程豁免严格限定在已激活的 Hook 客户端上，并支持选择性撤销 `DEEP_APPOPS`。运行单调纪元 Connecting/Cancel/Dismiss/Reopen 状态机（Android 端 `WgTunnelStateMachine` 与 Windows 端 Wails 托盘/应用生命周期），主线程（Main Looper）零桥接 I/O。
- **密钥库连续性、加固回环与私有诊断日志（`v2.2.0`）：** Windows 端结合 `iphlpapi` 进程防火墙、`WinVerifyTrust` Authenticode 签名校验（使用 `GetLongPathNameW` 安全展开 `8.3` 短路径）、按安装实例随机生成的 RFC 1929 SOCKS5 凭据、句柄锁定的 `ApplySelfUpdate`、仅限管理员 ACL 目录的 `/RL HIGHEST` 自启动边界以及故障关闭（fail-closed）的断网保护。Android 端强制 RFC 1929 SOCKS5 认证、在 `KeepaliveStatusProvider` 中校验调用方签名证书、保持 `WgKeystoreCrypto` 连续性（遇到瞬时 TEE 错误绝不清除 Keystore 别名，回退至 `0600` AES-256-GCM 文件密钥）、采用二进制 `0600` 守护进程 `WRITE_FILE` IPC、`enc:m1:` AAD 加密同步镜像、有界 `2x512KB` 私有 JSONL 崩溃日志、端口 `9` 黑洞断网保护回退，以及带 `IS_SENSITIVE` 标记的口令加密 `.wgplus` 导出。
- **强制双密钥 Ed25519 更新器（最低 `v2.2.1`）：** 离线签名的 `update-manifest.json` 维护单调递增的 `minSupportedVersion` 下限（最低 `v2.2.1` / `versionCode 31`），通过 `bcprov-jdk15to18:1.87` 和 `conscrypt-android:2.10.0` 验证。Android 端 Tier 3 更新通过原生 `PackageInstaller.Session.openWrite()` 安装（零 `FileProvider`），Windows 端使用句柄锁定就地替换。
- **极简可退出的匿名使用计数（`v2.2.0`）：** 仅发送单次适应 Doze 的低频心跳（`>= 4h`，默认 `6h`，上限 `24h`），严格限制为 7 个字段 / `<= 512 B`，使用随版本轮换的 `installHash`，Worker 代码和 D1 数据库零 IP/请求头存储，在“诊断”中可一键关闭，且 100% 静默失败开放（详见 [docs/PRIVACY.zh-CN.md](docs/PRIVACY.zh-CN.md)）。
- **24/7 传感引擎与 0ms 即时唤醒（`v2.0.3`）：** 后台每 115s 主动重新协商密钥以保持会话热态，离线时以 0% CPU 休眠；在 Android 亮屏/解锁与 Windows 现代待机亮屏（`GUID_CONSOLE_DISPLAY_STATE`）时预热 `tgnet`；为后台隧道关闭 Windows 11 EcoQoS 节流；在已验证热隧道上消除“Waiting for network”闪烁；嵌套 VPN 时自动将 MTU 限制为 `1200`；并为未打补丁/免 Root 独立用户提供一键 `tg://socks` 绑定。
- **语音与视频通话保护（`v2.0.3`）：** Android 端为每个端点创建独立的本地 `127.0.0.1` UDP/TCP VoIP 中继（`voip_relay.go`），支持 RFC 5389/5766 STUN/TURN TCP 转 UDP 桥接与同步回退克隆，在加密隧道内直接传输并禁用 P2P。Windows 端内嵌的 `WireGuardPlusCalls` Wintun L3 网卡（`v0.14.1`）仅承载 Telegram 9 个通话 IPv4 CIDR 的 `tgcalls` UDP/NAT 数据包（过滤局域网/NetBIOS 噪声），配合桌面端 Telegram 开启 **Calls -> Peer-to-Peer: Nobody** 确保 IP 不泄漏。
- **零配置动态 Auto-MTU（`v2.0.3`）：** 以 `1280`（嵌套在其他 VPN 内时为 `1200`）安全启动，通过 `DF=1` ICMP 探测原地自动校准实时内部 MTU（按 16 字节 WireGuard 边界对齐，范围 `1280..1420`，同时遵守 Cloudflare WARP 的 `1280` 上限与 `S4` 开销），不中断现有套接字；在 Wi-Fi/蜂窝切换、唤醒恢复和 TX 停滞时自动重校准或降档。
- **加密 DoH、自定义 DoH 与隧道诊断：** 通过加密 DoH（`1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9` 或自定义 DoH 地址）解析端点域名并拒绝 bogon/黑洞 IP；实测出口 IP、国家/地区、Telegram DC 延迟、实时 `activeMtu` 及 UDP 可用性，并支持直接复制结构化诊断日志提交至 [GitHub Bug 报告](.github/ISSUE_TEMPLATE/bug_report.yml)。
- **DPAPI 密钥库、便携模式与跨设备备份：** Windows 端使用 DPAPI（`CryptProtectData`）加密敏感数据，便携 ZIP 将所有状态保存在 `portable.flag` 同级的 `./wgplus-data/` 中，并支持使用 Argon2id + AES-256-GCM 加密的 `.wgplus` 口令备份在不同电脑间安全迁移配置。Android 端密钥存入 `AndroidKeyStore`（`AES-256-GCM`），并在可读同步镜像中剔除私钥。
- **连续性、One UI 图标与 6 语言界面（`v2.2.1`）：** Windows 端自动处理休眠/唤醒（`WM_POWERBROADCAST`）与 IP 变动恢复（`handleNetworkSwitch`），支持系统托盘；Android 端 24/7 静默保活；提供适配三星 One UI 的自适应及单色矢量启动图标；界面支持深色/浅色主题及 6 种语言：英语、俄语、简体中文与繁体中文（LTR），以及阿拉伯语和波斯语（RTL），内置语言切换器。

</details>

---

## 安装

### Windows 快速上手（1 分钟）

需要 **Windows 10/11 (x64)**（系统已预装 WebView2 运行时）。

1. 下载 [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) 或解压 [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip)。
2. 运行 `WireGuardPlus.exe`（单可执行文件，无需手动安装驱动）。
3. 通过 **导入文件**、**导入二维码**（图片或 `Ctrl+V` 剪贴板）、**粘贴** 添加服务器，或点击 **+ Smart Cloudflare** 一键生成混淆配置，然后点击 **连接**。
4. 在 **Windows Telegram 客户端** 面板中选择正在运行的客户端（Telegram Desktop、Telegram Desktop Portable、AyuGramDesktop Portable、64Gram、Unigram，或点击 **+ 添加便携版**），然后点击 **应用代理**。
5. 为保障桌面端语音与视频通话隐私，请在 **Telegram -> Settings -> Privacy and Security -> Calls -> Peer-to-Peer** 中一次性设为 **Nobody**，然后在 WireGuard Plus 中点击 **验证路由与通话**。

### Android 快速上手（3 分钟，免 Root 或已 Root）

需要 **Android 5.0+**（一次性静默无线调试激活需要 **Android 11+**）。

1. 下载 [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk)（`7.08 MB`）、[`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk)（`7.18 MB`）或 [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk)（`13.21 MB`，通用版）。
2. **免 Root（LSPatch）：** 使用 [JingMatrix LSPatch](https://github.com/JingMatrix/LSPatch) 的 **Portable** 模式（嵌入 WireGuard Plus 以及 TeleVip 等其他模块）或 **Local** 模式修补任意支持的客户端（**Telegram**、**Telegram Plus**、**Nagram**、**AyuGram**、**Telegraph**、**Telegram Gold**、**Telegram X**），然后安装并打开 **WireGuard Plus** 完成一次性 6 位无线调试配对。
   - **已 Root（LSPosed / Vector）：** 在 **LSPosed / Vector -> Modules** 中启用 **WireGuard Plus**，勾选 Telegram 客户端作用域，重启 Telegram，并在 WireGuard Plus 中授予 Root 权限以开启静默保活。
3. 打开 **Telegram -> Settings -> Data and Storage -> Proxy Settings -> WireGuard**，导入 `.conf` / QR 截图 / 剪贴板内容，点击 **连接**，然后运行 **验证路由与通话**。

完整安装与排错步骤见 [最终用户指南](docs/USER_GUIDE.zh-CN.md)。

---

## Windows 校验、SmartScreen 与网络透明度

在 PowerShell 中对照 [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt)（[Ed25519 `.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)）校验下载的 Windows 二进制文件：

```powershell
Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256
```

- **关于 SmartScreen / Defender 启发式警告（`!ml`）：** 作为没有购买商业 Authenticode 签名证书的独立开源项目，新发布的 Windows Go + Wails 构建可能会触发 *"Windows protected your PC"* 提示或通用启发式误报。二进制文件**未使用任何 UPX 或运行时加壳器**，你可从源码自行构建，或通过 [`.github/workflows/release-windows.yml`](.github/workflows/release-windows.yml) 中的 GitHub Actions SLSA 溯源信息进行验证。

<details>
<summary><strong>出站网络透明度（全部外部目标，见 docs/PRIVACY.zh-CN.md）</strong></summary>

WireGuard Plus 不含任何第三方统计 SDK、广告网络，也不会在未经同意的情况下后台上传崩溃报告。所有外部连接严格限定于下表：

| 用途 | 目标地址 | 触发时机 |
|------|----------|----------|
| 加密 WireGuard / AWG 1.5 隧道数据包 | 你配置的 `.conf` 对端 UDP 端点（或 WARP） | 连接隧道/会话活跃时 |
| 加密端点域名解析（DoH） | `1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9`（或自定义 DoH URL） | 连接时（端点为域名时） |
| 出口 IP、Telegram DC 与 UDP 可用性检测 | 经隧道访问 `one.one.one.one/cdn-cgi/trace`、`1.1.1.1:53`、Telegram DC `1/2/4/5` | 点击 **验证路由与通话** |
| 匿名 WARP 设备注册 | `https://api.cloudflareclient.com/v0a4471/reg` | 点击 **+ Smart Cloudflare** |
| GitHub 发布版本更新检查 | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` | 启动时/手动检查更新 |
| 可选脱敏错误报告 | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics`（只写 Cloud Firestore） | 手动点击 **立即向开发者发送报告**，或仅在显式开启后于崩溃/异常时自动上报（限频） |
| 极简匿名使用计数（一键退出） | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`（自托管 Cloudflare Workers + D1） | 未在 **诊断** 中退出时按自适应周期（`>= 4h`，默认 `6h`）上报：7 字段 / `<= 512 B`、轮换 `installHash`、零 IP 存储、100% 失败开放 |

详见 [docs/PRIVACY.zh-CN.md](docs/PRIVACY.zh-CN.md)。

</details>

---

## 从源码构建

```powershell
# 1. Windows Desktop (Go 1.27.5 & Wails v2.17.1): runs Go tests + builds dist/*.exe & Portable.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

# 2. Android Engine & APK (Go + NDK + gomobile + JDK 21 + Android SDK): outputs dist/*.apk
powershell -ExecutionPolicy Bypass -File .\scripts\build-wgbridge.ps1
.\gradlew.bat testReleaseUnitTest assembleRelease
```

完整前置依赖、溯源验证流程和发布签名（`keystore.properties`）说明见 [构建指南](docs/BUILD_GUIDE.md)。

---

## 项目结构

```text
desktop-win/    Windows desktop app (Go + Wails v2): Win32 iphlpapi Process Guard, DPAPI vault, client dispatcher, tray & WebView2 UI
app/            Android module (Java): Xposed/LSPatch hooks, UI, Keystore crypto, QR, sovereign continuity
wgbridge-go/    Shared Go engine: wireguard-go, AmneziaWG 1.0/1.5 + WARP, gVisor netstack, SOCKS5, HTTP CONNECT, DoH, kill switch
scripts/        Reproducible build scripts for Windows (build-windows.ps1) and Android (build-wgbridge.ps1)
docs/           User guide, comparison, architecture, build guide, security model, GitHub Pages, and media assets
```

---

## 文档

- [WireGuard Plus 与代理及系统 VPN 对比](docs/COMPARISON.zh-CN.md)
- [最终用户安装与排错指南](docs/USER_GUIDE.zh-CN.md)
- [构建指南](docs/BUILD_GUIDE.md)
- [架构说明](docs/ARCHITECTURE.md)
- [安全与隐私模型](docs/SECURITY.zh-CN.md)
- [更新日志](CHANGELOG.md)
- [参与贡献与待办任务](CONTRIBUTING.md)
- [行为准则](CODE_OF_CONDUCT.md)
- [隐私与透明度](docs/PRIVACY.zh-CN.md)
- [常见问题](docs/FAQ.zh-CN.md)
- [漏洞报告](SECURITY.md)

---

## 致谢

本项目基于 [wireguard-go](https://git.zx2c4.com/wireguard-go)、[gVisor](https://gvisor.dev)、[Wails v2](https://wails.io)、[gomobile](https://pkg.go.dev/golang.org/x/mobile)、[ZXing](https://github.com/zxing/zxing)、[gozxing](https://github.com/makiuchi-d/gozxing)、[libadb-android](https://github.com/MuntashirAkon/libadb-android)、[Conscrypt](https://conscrypt.org/) 以及 [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) 的混淆协议构建。各组件保留其原有许可证。

## 许可证

[MIT](LICENSE)
