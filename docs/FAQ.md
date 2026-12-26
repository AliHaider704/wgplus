<p dir="ltr"><strong>English</strong> · <a href="FAQ.ar.md">العربية</a> · <a href="FAQ.ru.md">Русский</a> · <a href="FAQ.fa.md">فارسی</a> · <a href="FAQ.zh-CN.md">简体中文</a> · <a href="FAQ.zh-TW.md">繁體中文</a></p>

# FAQ

**Multiple Telegram copies?** Supported on Android and Windows; each copy gets its own tunnel label.

**Why administrator on Windows?** Calls need the `WireGuardPlusCalls` Wintun adapter (scoped strictly to Telegram's 9 call IPv4 CIDRs). Approve once if you want calls routed; chats and media work without elevation.

**Updating?** Windows updates in place with handle-locked replacement. Android installs over the existing APK (Tier 3 uses native `PackageInstaller.Session.openWrite()`). Versions older than `v2.2.0` (`versionCode 30`) require updating because of the offline-signed `minSupportedVersion` floor.

**SmartScreen warning?** Expected for new builds without a paid commercial Authenticode certificate. Verify downloads against `SHA256SUMS-windows.txt` (`.sig`) and `SHA256SUMS-android.txt` (`.sig`) from the release.

**Usage counter & privacy?** WireGuard Plus includes a minimal anonymous usage counter (strictly 7 fields, `<= 512 B`, version-rotating `installHash`, zero IP/header storage in Worker code and D1, 100% fail-open) that you can disable with one tap in **Diagnostics**. Error reporting is off by default and strictly opt-in. See [Privacy & Transparency](PRIVACY.md).

**Reporting bugs?** Open **Diagnostics** and use **Send report to developer now** or **Copy report** (Android: **Copy Report**), then open an issue.
