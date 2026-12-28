<p dir="ltr"><a href="COMPARISON.md">English</a> · <a href="COMPARISON.ar.md">العربية</a> · <a href="COMPARISON.ru.md">Русский</a> · <a href="COMPARISON.fa.md">فارسی</a> · <strong>简体中文</strong> · <a href="COMPARISON.zh-TW.md">繁體中文</a></p>

# WireGuard Plus 与代理及系统 VPN 对比

如果 Telegram 在你所在的网络中被封锁、限速或受到深度包检测（DPI）（常见于**伊朗、伊拉克、约旦**及其他受限网络），在 Windows 电脑和 Android 手机上有多种恢复访问的方式，但每种方案都有各自的取舍。

本页面客观对比 **WireGuard Plus** 与常规 **Telegram MTProto/SOCKS5 代理** 及 **系统级或驱动级 VPN 应用** 在双平台上的差异，帮助你根据实际场景做选择。

---

## Windows 桌面端对比

| 能力 | WireGuard Plus (Windows) | 官方 WireGuard Windows | WireSock / TunnlTo | AmneziaVPN Desktop | Telegram MTProto / SOCKS5 代理 |
|------|--------------------------|------------------------|--------------------|--------------------|--------------------------------|
| **需要管理员 / UAC 提权** | **可选**（聊天/媒体以 `asInvoker` 运行；通话使用限定作用域的 `WireGuardPlusCalls` 网卡） | 是（服务 + Wintun） | 是（驱动/服务） | 是（驱动/服务） | 否 |
| **经 Wintun 路由全部系统流量** | **否**（聊天走 SOCKS5；`WireGuardPlusCalls` 严格限定于 Telegram 9 个通话 CIDR） | 是（全局/大范围路由） | 是（驱动） | 是（驱动） | 否 |
| **与 Tailscale、AdGuard 或公司 VPN 冲突** | **无**（不改动非 Telegram 路由） | 高（接管路由） | 中 | 高 | 无 |
| **U 盘/独立目录便携模式（零 AppData 写入）** | **是**（`portable.flag` -> `./wgplus-data/`） | 否 | 有限 | 否 | 仅限客户端内 |
| **便携版 Telegram、AyuGram、64Gram、Unigram** | **是**（自动检测 + `+ Add portable app` + `Apply proxy`） | 仅系统级 | 应用路径规则 | 应用分流 | 需逐客户端手动设置 |
| **AmneziaWG 1.5（`I1`-`I5` QUIC 伪装）+ 免费 WARP** | **是**（一键生成 + AWG 1.5） | 否（仅标准 WG） | 有限 | 是 | 否 |
| **`iphlpapi` + Authenticode 回环进程防火墙** | **是**（拦截未授权/伪造的本地探测） | 不适用 | 不适用 | 不适用 | 无 |
| **隧道内语音与视频通话** | **是**（隔离的 `WireGuardPlusCalls` Wintun L3 + SOCKS5 UDP；在 Telegram 内设为 P2P: Nobody） | 是 | 是 | 是 | 中断/暴露 IP |
| **6 语言深浅色界面（`v2.2.1`）** | **是**（EN/RU/zh-CN/zh-TW LTR + AR/FA RTL） | 系统浅色风格 | 深色/基础 | 配置界面较复杂 | 内置于 Telegram |

---

## Android 端横向对比

| 能力 | WireGuard Plus (Android) | 系统级 WireGuard / VPN 应用 | Telegram MTProto / SOCKS5 代理 | 修改版客户端内置代理 |
|------|--------------------------|----------------------------|--------------------------------|----------------------|
| **仅代理 Telegram（按进程隔离）** | 是 | 仅当应用排除机制可靠工作时 | 是（仅聊天） | 是（仅聊天） |
| **保留 Android VPN 插槽（AdGuard / 第二个 VPN）** | **是** | 否（占用唯一 VPN 插槽） | 是 | 是 |
| **需要 Root** | **否**（可通过 LSPatch 运行） | 否 | 否 | 否 |
| **通过加密隧道进行语音与视频通话** | **是**（UDP + TCP 回退，无 P2P IP 泄漏） | 是 | 不稳定/常被封或回退至 P2P | UDP 通话不可靠 |
| **DPI 混淆（AmneziaWG 垃圾包与填充）** | **是**（也可配合标准 WG 对端使用） | 仅限 AmneziaWG 专用 VPN 客户端 | 否 | 否 |
| **严格断网保护（零直连 IP 泄漏）** | **是**（在 Telegram 进程内） | 系统级断网保护 | 否 | 否 |
| **用于服务器域名的加密 DoH** | **是** | 视客户端而定 | 否 | 否 |
| **支持你自己的私有 WireGuard `.conf`** | **是**（无限配置 + 自动故障切换） | 是 | 否（需要单独代理服务器） | 有限 |
| **频道垃圾广告/推广代理** | **从无** | 从无 | 免费 MTProto 代理常见 | 视代理而定 |
| **影响本地银行/国内网站** | **从不**（仅 Telegram 使用） | 未配置分流时常拖慢或阻断本地应用 | 从不 | 从不 |

---

## 为什么代理与系统 VPN 在 Telegram 被封时往往不够用

### 1. 为什么 Telegram MTProto / SOCKS5 代理在严格封锁下容易失效
- **语音与视频通话经常失败或泄漏 IP：** 普通 MTProto 代理只处理 Telegram MTProto 流量，无法可靠承载完整的 UDP `tgcalls` 媒体。
- **公共代理失效快且伴随广告：** 频道分享的免费代理很快会被 ISP 封锁或限速，还常强制关注推广频道。
- **缺少现代 WireGuard 加密与 DPI 规避能力：** 现代 ISP 中间盒很容易对明文/常规特征的 SOCKS5/MTProto 进行指纹识别并丢弃。

### 2. 为什么系统级 VPN 应用会带来日常摩擦
- **占用 Windows 驱动栈或 Android 唯一 VPN 插槽：** 在 Android 上开启系统 VPN 会挤掉 AdGuard、Intra、RethinkDNS 或公司 VPN；在 Windows 上，基于 Wintun 的客户端常与 Tailscale、工作 WireGuard 或企业分流冲突，且需要管理员 UAC 权限。
- **影响本地服务与游戏：** 除非逐项精细排除，否则银行应用、低延迟游戏线路、校园门户和本地商店常常会拒绝境外 VPN IP 或出现明显延迟。
- **需要频繁切换开关：** 将所有后台进程都送入隧道既耗电（移动端），也会在 PC 上反复打断 Telegram 之外的日常工作流。

### 3. WireGuard Plus 如何同时解决这两类问题
- **严格仅为 Telegram** 运行 `wireguard-go` + `gVisor` netstack（Windows 端使用 `wgbridge-go` + `desktop-win/`，Android 端进程内运行），让浏览器、游戏、银行应用与 Tailscale 保持原有连接。
- 保持 Android 唯一的 `VpnService` 插槽完全空闲，通过本地 `127.0.0.1` UDP/TCP 端点中继转发 Android VoIP；Windows 端支持便携 U 盘模式（`portable.flag`），并通过严格限定于 Telegram 9 个 IPv4 通话 CIDR 的 `WireGuardPlusCalls` Wintun L3 虚拟网卡干净隔离通话流量。
- Windows 端使用 `iphlpapi` 回环过滤、`WinVerifyTrust` Authenticode 校验与 RFC 1929 认证加固；Android 端强制本地 SOCKS5 认证、调用方签名证书校验，并提供故障关闭的 Keystore 与断网保护。
- 内置 **AmneziaWG 1.0 / 1.5 DPI 混淆**（`I1`-`I5` QUIC 伪装、垃圾包突发、填充、WARP `Reserved`）与 **DoH** 端点解析，可在封锁标准 WireGuard 握手的网络中稳定工作。

---

## 什么时候应该选择其他工具（坦诚的取舍）

WireGuard Plus **并非**适用于所有场景。遇到以下情况时建议选择其他工具：

- **你需要解锁浏览器、YouTube、Instagram 或整台设备：** WireGuard Plus 刻意只代理 **Telegram**。如果你需要设备级全局代理，请使用系统级 WireGuard 或 AmneziaWG 客户端。
- **在 Windows 上，你不能允许任何 Telegram 客户端代理或隔离 VoIP 网卡：** WireGuard Plus 通过带认证的 `127.0.0.1` SOCKS5 URI 连接桌面端 Telegram 聊天，并通过 `WireGuardPlusCalls` 路由 Telegram 9 个通话 IPv4 CIDR（不触碰非 Telegram 路由）。请记得在桌面端 Telegram 中一次性设置 **Calls -> Peer-to-Peer: Nobody**，以防直连 P2P 暴露真实 IP。
- **在 Android 上，你无法安装已修补的 Telegram APK（LSPatch）且没有 Root（LSPosed）：** 由于 Android 上不占用 `VpnService` 的路径运行在 Telegram 进程内，因此需要 LSPatch（免 Root）或 LSPosed（Root）。
- **你只想一键使用免配置的公共代理，且从不使用 Telegram 通话：** 如果仅用于文字聊天并能接受代理限制，可信的 MTProto 代理链接无需额外安装应用。

---

## 相关文档

- [项目总览与快速上手](../README.zh-CN.md)
- [最终用户安装与排错指南](USER_GUIDE.zh-CN.md)
- [架构与流量走向](ARCHITECTURE.md)
- [安全与隐私模型](SECURITY.zh-CN.md)
