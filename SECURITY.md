<p dir="ltr"><strong>English</strong> · <a href="docs/SECURITY.md">Full Model (EN)</a> · <a href="docs/SECURITY.ar.md">العربية</a> · <a href="docs/SECURITY.ru.md">Русский</a> · <a href="docs/SECURITY.fa.md">فارسی</a> · <a href="docs/SECURITY.zh-CN.md">简体中文</a> · <a href="docs/SECURITY.zh-TW.md">繁體中文</a></p>

# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private reporting instead: open the **Security** tab of this repository and choose **Report a vulnerability**.

Include what you found, how to reproduce it, and which version you tested. Do not include real private keys or server addresses.

## Supported versions

Only the latest release (`v2.2.0` / `versionCode 30`, enforced minimum) gets fixes.

## What counts

Examples we want to hear about: traffic leaking outside the tunnel or kill switch, secrets stored unencrypted, the local SOCKS5 proxy reachable from other devices or apps, updater signature or minimum-version floor bypasses, or crashes triggered by a crafted config or QR code.

For the minimal anonymous usage counter, the privacy boundary is strictly 7 fields / `<= 512 B` with no PII, keys, or Worker/D1 IP storage, and 1-tap opt-out respected (see [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/SECURITY.md](docs/SECURITY.md)).

How the module routes traffic, signs updates, and stores keys is described in [docs/SECURITY.md](docs/SECURITY.md).
