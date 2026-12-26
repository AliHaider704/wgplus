<p dir="ltr"><a href="SECURITY.md">English</a> · <a href="SECURITY.ar.md">العربية</a> · <a href="SECURITY.ru.md">Русский</a> · <a href="SECURITY.fa.md">فارسی</a> · <strong>简体中文</strong> · <a href="SECURITY.zh-TW.md">繁體中文</a></p>

# 安全与隐私模型

本文档基于可验证的实现行为，说明 **WireGuard Plus**（`v2.2.0`）在 **Windows 桌面版** 与 **Android** 上的密码学、网络隔离与数据存储边界。

---

## 1. 流量路由边界（哪些流量进入隧道，哪些不进入）

| 流量类别 | 是否经 WireGuard 隧道路由？ | 实现机制 |
|----------|----------------------------|----------|
| **Windows Telegram 客户端（聊天、媒体与下载）** | **是** | Telegram Desktop / 便携版 / AyuGram / 64Gram / Forkgram / Unigram -> `127.0.0.1:48729`（RFC 1929 SOCKS5 + `iphlpapi` 与 Authenticode 进程防护）-> `gVisor netstack` -> `wireguard-go`。 |
| **Windows 语音与视频通话** | **是** | 内嵌的 `WireGuardPlusCalls` Wintun L3 虚拟网卡（`10.254.254.2/30`，MTU `1280`）严格仅路由 Telegram 官方 9 个 VoIP IPv4 CIDR（`91.108.4.0/22`、`91.108.8.0/21`、`91.108.12.0/22`、`91.108.16.0/22`、`91.108.20.0/22`、`91.108.56.0/22`、`149.154.160.0/20`、`91.105.192.0/23`、`185.76.151.0/24`）并排除端点回环，同时配合 SOCKS5 `UDP ASSOCIATE 0x03`。在桌面端 Telegram 中设置 **Calls -> Peer-to-Peer: Nobody** 可防止直连 P2P 暴露 IP。 |
| **Android 消息、聊天、频道与媒体** | **是** | 覆盖账号 `0..3` 的 `ConnectionsManager.setProxySettings` + `native_setProxySettings` -> 连接至 `127.0.0.1:<port>` 的认证 RFC 1929 SOCKS5（`SOCKS5 CONNECT 0x01`，或在断网保护布防且未连接时指向黑洞端口 `9`）-> `gVisor netstack` -> `wireguard-go`。 |
| **Android 语音与视频通话（`1 对 1` 与群组通话）** | **是**（当 *Route voice & video calls* 开启时，默认开启） | `"mainconfig"` 中设置 `proxy_enabled_calls = true`，并通过 `Instance.makeNativeInstance` / `VoIPController.start` 钩子注入经认证的 `Instance$Proxy`，将非回环 VoIP 端点重写为本地 `127.0.0.1` UDP/TCP 中继（`StartVoipEndpointRelay` -> `gVisor netstack` -> `wireguard-go`）。 |
| **代理连接的应用内 DNS 解析** | **是** | 通过 SOCKS5（`ATYP = 0x03`）或 HTTP CONNECT 发送的域名目标会在 `gVisor netstack` 内经加密 WireGuard 链路使用你配置的隧道 DNS 服务器解析（开启 `BlockIPv6` 时可抑制 IPv6 AAAA 记录）。 |
| **初始 WireGuard 端点域名解析** | **加密 DoH** | `doh.go` 通过 HTTPS（`1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9` 或自定义 DoH 解析器）以 RFC 8484 二进制格式直接解析端点域名，并拒绝黑洞/bogon IP（`0.0.0.0`、`127.0.0.0/8`），避免明文 53 端口向 ISP 泄漏。 |
| **外部浏览器、游戏与其他系统应用** | **否** | 其他 Windows 可执行文件和外部 Android 浏览器保持走系统默认路由（或 Tailscale / AdGuard / 公司 VPN）。`WireGuardPlusCalls` 仅路由 Telegram 的 9 个通话 CIDR，且在 `Strict` 模式下，任何非 Telegram Windows 应用尝试连接本地代理都会被 `iphlpapi` + Authenticode 检查拦截。 |

---

## 2. 出站网络透明度（无第三方统计，可选错误报告与极简可退出使用计数）

WireGuard Plus **不包含任何第三方统计 SDK、广告网络，也不会在未经同意的情况下后台上传崩溃报告**。二进制文件**仅**在以下明确用途下发起外部网络连接：

| 用途 | 目标地址 | 触发时机 |
|------|----------|----------|
| **1. 加密隧道传输** | 你配置的 `.conf` 对端 UDP `Endpoint`（或 Cloudflare WARP 节点） | 连接隧道 / 活跃会话 / 显式点击 **Ping all** |
| **2. 加密 DoH 端点解析** | `1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`9.9.9.9`（`RFC 8484` HTTPS）或用户自定义的 DoH | 启用 DoH 且 `Endpoint` 为域名时发起连接 |
| **3. 路由与 VoIP 验证** | **经由**活跃隧道访问 `one.one.one.one/cdn-cgi/trace`、`1.1.1.1:53`（UDP）及 Telegram DC `1/2/4/5`（外加 `1.0.0.1:443` / `8.8.8.8:53` 可达性探测） | 用户点击 **Verify route & calls** |
| **4. 可选免费 WARP 注册** | `https://api.cloudflareclient.com/v0a4471/reg`（匿名 WireGuard / MASQUE 注册） | 用户点击 **+ Smart Cloudflare** |
| **5. 应用更新与发行说明检查** | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest`（以及 `update-manifest.json` + 离线双密钥 Ed25519 `.sig`） | 应用启动 / 手动检查更新；强制校验单调递增的 `minSupportedVersion` 下限（`v2.2.0` / `versionCode 30`） |
| **6. 可选脱敏错误报告** | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics`（只写 Cloud Firestore，见 [PRIVACY.zh-CN.md](PRIVACY.zh-CN.md)） | 手动点击 **Send report to developer now**，或仅在显式开启后于崩溃/异常时自动上报（限频） |
| **7. 极简匿名使用计数（一键退出）** | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`（自托管 Cloudflare Workers + D1，见 [PRIVACY.zh-CN.md](PRIVACY.zh-CN.md)） | 未在 **Diagnostics** 中退出时发送单次自适应心跳（`>= 4h`，默认 `6h`）：严格 7 字段 / `<= 512 B`、随版本轮换的 `installHash`、零 IP 存储、100% 失败开放 |

> **同意提示行为：** 除非你显式开启，否则自动错误上传严格保持禁用（拒绝后将持久化保存为 `false`，在 Android 上清除所有待发送的自动载荷，在 Windows 上跳过非手动队列项）。在 Android 与 Windows 上，同意提示仍按设计在启动时再次出现，直到用户显式开启，以确保用户始终可以上报封锁或崩溃问题。

---

## 3. Windows 安全与隔离模型（`desktop-win/`）

- **执行清单与限定作用域的 VoIP 虚拟网卡：** `wails.exe.manifest` 指定 `requestedExecutionLevel level="asInvoker"`，仅在启用 `WireGuardPlusCalls` 时将已签名的 Wintun（`v0.14.1`）释放到本地（`EnsureWintunDLLForApp`），用于绑定 Telegram 的 9 个通话 CIDR，不会更改操作系统默认网关。
- **自启动提权边界与安全自更新：** 计划任务 `/RL HIGHEST` 自启动严格限制在仅管理员 ACL 可写的目录（用户可写目录和便携版目录均以非提权方式运行）。`ApplySelfUpdate` 采用句柄锁定替换（`GENERIC_READ|DELETE` + `FILE_SHARE_READ`），并校验离线双密钥 Ed25519 签名；本地路径校验在比较前会通过 `GetLongPathNameW` 安全展开 Windows `8.3` 短文件名，同时拦截 UNC、ADS、路径穿越（`..`）与重解析点。
- **`iphlpapi` + Authenticode 回环进程防火墙：** 在 `127.0.0.1` 上转发任何 TCP 流（`SOCKS5` / `HTTP CONNECT`）或接受回环 UDP 中继数据报（`UDP ASSOCIATE`）前，`internal/guard/process_guard_windows.go` 会调用 `GetExtendedTcpTable` / `GetExtendedUdpTable` 获取所属 PID，通过 `QueryFullProcessImageName`（`PROCESS_QUERY_LIMITED_INFORMATION`）检查完整映像路径，并对按文件名匹配的进程执行 Authenticode 签名校验（`WinVerifyTrust` / `verifyAuthenticodeCached`），防止伪造程序绕过 `Strict` 模式。
- **RFC 1929 回环认证：** 为每次安装随机生成 `SocksUser` / `SocksPass` 凭据，在 SOCKS5 与可选的 HTTP CONNECT 监听端均采用恒定时间比较（`crypto/subtle.ConstantTimeCompare`）进行校验。
- **静态密钥库与便携导出密码学：**
  - 服务器 `PrivateKey`、`PresharedKey` 与 `SocksPass` 在落盘时经 Windows DPAPI 加密（`windows.CryptProtectData`，附带应用级熵 `WireGuardPlus-Windows-DPAPI-v1` 与 `CRYPTPROTECT_UI_FORBIDDEN`）。
  - 便携导出文件（`wgplus-backup-v1` `.wgplus`）使用 **Argon2id**（`t=2, m=64 MiB, p=4`）从用户口令派生密钥，并以 **AES-256-GCM** 加密载荷。
- **便携文件系统边界：** 在 `WireGuardPlus.exe` 同级放置 `portable.flag`（或已存在 `wgplus-data/` 目录）后，`state.json` 与 WebView2 运行时配置都会保存在 `./wgplus-data/` 内，不会触碰 `%LOCALAPPDATA%`。

---

## 4. 密码学原语与 Android 存储模型

- **隧道协议：** 官方 `golang.zx2c4.com/wireguard`（`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`），支持 Curve25519 密钥交换、可选的 256 位 `PresharedKey` 抗量子加固、ChaCha20-Poly1305 认证加密以及 BLAKE2s 哈希。
- **AmneziaWG 1.0 / 1.5 混淆：** 派生响应端 Curve25519 公钥，在重映射包头（`H1`-`H4`）或填充握手包（`S1`/`S2`）时重新计算有效的 BLAKE2s-128 `MAC1` 标签；Cloudflare WARP 的 3 字节 `Reserved` 字段在标准 WireGuard `MAC1`/`MAC2` 计算完成后写入 `[1..3]`，并在入站 `MAC1` 校验前清零还原（`[1..3]` -> 字节 1-3 设为 `0x00`）。
- **Android 静态凭据存储：** `PrivateKey`、`PresharedKey` 以及内置无线 ADB RSA-2048 私钥（`BuiltinAdbKeyManager`）在落盘前使用 `AndroidKeyStore`（`API 23+`）内不可导出的 256 位 `AES/GCM/NoPadding` 密钥（`enc:v1:`）加密；若 Keystore 不可用，则使用 `noBackupFilesDir` 内严格 `0600` 权限的文件型 AES-256-GCM 密钥（`enc:v2:`）（已移除明文回退；加密失败直接抛出 `IllegalStateException`）。瞬时 TEE/Keystore 错误绝不会清除现有 Keystore 别名。
- **Android 更新器与密码学栈（`v2.2.0`）：** 固定使用 `bcprov-jdk15to18:1.87` 执行 `update-manifest.json` 的离线双密钥 Ed25519 验签（含单调递增的 `minSupportedVersion` 下限及 `5` 道校验关卡），并固定使用 `conscrypt-android:2.10.0` 提供 TLS。Tier 3 更新通过零依赖的原生 `PackageInstaller.Session.openWrite()` 安装（零 `FileProvider`、零 `androidx.core`）。
- **Android 回环、IPC 与备份隔离：** 回环监听器严格绑定至 `127.0.0.1`，强制执行 RFC 1929 本地 SOCKS5 认证（`performSocks5ClientAuth`），丢弃非回环 UDP 帧，在 Android 14+ 上以 `0500` 权限提取 `libgojni.so`（所有 64 位原生库严格满足 `16 KB` `0x4000` ELF `PT_LOAD` 对齐），在 `KeepaliveStatusProvider` 中校验调用方 SHA-256 签名证书，使用二进制 `0600` 守护进程 `WRITE_FILE` IPC（`Os.umask(0077)` + `O_NOFOLLOW`），保存 `enc:m1:` AAD 加密同步镜像（加密 `socksPass` 并从开放镜像中剔除私钥/预共享密钥），对导出的多配置备份（`exportEncryptedBackupV1`）加密并在 Android 13+ 上为剪贴板标记 `IS_SENSITIVE`，写入有界 `2x512KB` 私有 JSONL 崩溃日志，强制执行端口 `9` 故障关闭断网保护回退，并通过 256 位令牌（`MessageDigest.isEqual`）鉴权守护进程指令。
- **零捕获启动守卫（Android）：** `KeepaliveBridgeListenerService` 配置了空的 `default_filter_types` 与 `disabled_filter_types="ongoing|conversations|alerting|silent"` 及空操作回调，确保绝不读取、存储或传输任何通知内容与元数据。
