<div align="center">

<img src="docs/assets/banner.webp" alt="WireGuard Plus: نفق وايرجارد وأمنيزيا داخل تيليجرام لويندوز وأندرويد" width="100%" />

<h1>WireGuard Plus - نفق وايرجارد وأمنيزيا داخل تيليجرام</h1>

[![Latest Release](https://img.shields.io/github/v/release/AliHaider704/wgplus?style=flat-square&color=1A6BB8)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AliHaider704/wgplus/total?style=flat-square&color=1F6F54)](https://github.com/AliHaider704/wgplus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/AliHaider704/wgplus/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AliHaider704/wgplus/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Android 5.0+](https://img.shields.io/badge/Android-5.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)

**نفق WireGuard وAmneziaWG 1.5 داخل تيليجرام فقط: لتجاوز الحجب وخنق فحص الحزم العميق (DPI) على ويندوز (محادثات ووسائط في مساحة المستخدم دون أي تعارض مع Tailscale أو شبكات VPN الأخرى، ودعم الوضع المحمول، وتوجيه معزول لمكالمات تيليجرام فقط) وعلى أندرويد (دون روت ومع إبقاء خانة VPN فارغة) مع مكالمات صوتية ومرئية مشفرة.**

<p dir="ltr"><a href="README.md">English</a> · <strong>العربية</strong> · <a href="README.ru.md">Русский</a> · <a href="README.fa.md">فارسی</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a></p>

<p dir="ltr">
  <a href="https://github.com/AliHaider704/wgplus/releases/latest">تحميل ويندوز / أندرويد</a> ·
  <a href="docs/COMPARISON.ar.md">المقارنة مع البروكسيات والـ VPN</a> ·
  <a href="docs/USER_GUIDE.ar.md">دليل المستخدم</a>
</p>

| `0 روت` | `0 خانة VPN` | `9 نطاقات VoIP` | `16 KB ELF` |
|:-------:|:------------:|:---------------:|:-----------:|
| LSPatch / المصاحب | يبقي Tailscale وAdGuard متاحين | مسارات معزولة لمكالمات ويندوز | محاذاة مكتبات 64 بت |

</div>

---

<div dir="rtl">

[![Test Lab](https://img.shields.io/badge/Firebase%20Test%20Lab-8%2F8%20Passed%20(v2.2.1)-1F6F54?style=flat-square)](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) [QA Pipeline](docs/QA_PIPELINE.md) | [الخصوصية](docs/PRIVACY.ar.md) | [الأسئلة الشائعة](docs/FAQ.ar.md)

> **التحقق من الإصدار (`v2.2.1` / `versionCode 31`):** اجتاز التطبيق اختبارات **Firebase Test Lab (`8/8` اختبارات تكامل)** على هواتف حقيقية (`houji` شاومي أندرويد 15 / API 35 و`b8q` سامسونج أندرويد 17 / API 37) في [التشغيل #52182236622](https://github.com/AliHaider704/wgplus/actions/runs/52182236622). كما اجتاز **CI جميع المهام (`8/8`)** في [التشغيل #52182236671](https://github.com/AliHaider704/wgplus/actions/runs/52182236671) (اختبارات Go `1.27.5` مع `-race`، واختبارات تشغيل ويندوز، و`173/173` اختبار JUnit لأندرويد لنسختي Debug وRelease، وتدقيق محاذاة `16 KB` `0x4000` لملفات ELF، ومصفوفة محاكيات API `28/31/34/35`، وتدقيقات Python، واختبارات الـ Worker).

> **المصادر الرسمية والتحقق:** حمّل وايرجارد بلس حصريًا من [إصدارات GitHub الرسمية](https://github.com/AliHaider704/wgplus/releases/latest) أو من الإعلانات في [قناة تيليجرام الرسمية](https://t.me/wgplus_official) (`@wgplus_official`). تحقّق من كل ملف عبر قوائم `SHA-256` وملفات التوقيع `.sig` الموقّعة خارج الشبكة بمفتاحَي `Ed25519` مزدوجين، وتجنّب أي نسخ معاد تجميعها من مصادر خارجية.

| هدفك | ابدأ من هنا |
|------|-------------|
| الإعداد على ويندوز 10/11 | [التثبيت السريع على ويندوز](#التثبيت-السريع-على-ويندوز-دقيقة-واحدة) و[دليل المستخدم](docs/USER_GUIDE.ar.md) |
| الإعداد على أندرويد (دون روت أو بالروت) | [التثبيت السريع على أندرويد](#التثبيت-السريع-على-أندرويد-3-دقائق-دون-روت-أو-بالروت) و[دليل المستخدم](docs/USER_GUIDE.ar.md) |
| المقارنة مع البروكسيات وتطبيقات الـ VPN | [دليل المقارنة](docs/COMPARISON.ar.md) |
| مراجعة الخصوصية والأمان والتوقيع | [الخصوصية](docs/PRIVACY.ar.md) و[نموذج الأمان](docs/SECURITY.ar.md) |

---

## التحميل (`v2.2.1`)

| المنصة | التحميل والحجم | الملاحظات |
|--------|----------------|-----------|
| **ويندوز المكتبي** | [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) (`22.41 MB`) | ويندوز 10/11 (x64). ملف تنفيذي واحد، خزنة DPAPI، أيقونة شريط النظام، توجيه معزول لمكالمات تيليجرام |
| **ويندوز المحمول** | [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip) (`8.68 MB`) | ويندوز 10/11 (x64)، فلاش/مجلد. يتضمن `portable.flag`، دون أي كتابة في AppData |
| **أندرويد ARM64 (موصى به)** | [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`) | أندرويد 5.0+ (arm64-v8a). دون روت عبر LSPatch/المصاحب أو بالروت عبر LSPosed / Vector |
| **أندرويد ARMv7** | [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) | أندرويد 5.0+ (armeabi-v7a). أجهزة أندرويد بمعمارية 32 بت |
| **أندرويد الشاملة** | [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`) | أندرويد 5.0+ (arm64 + armv7a). نسخة شاملة احتياطية ومتوافقة مع المحدّث التلقائي |

تحقق من الملفات مقابل [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)) و[`SHA256SUMS-android.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt.sig)) و[`update-manifest.json`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json.sig))، الموقّعة خارج الشبكة بمفتاحَي Ed25519 مزدوجين. تُنشر التحديثات والإشعارات في [قناة تيليجرام الرسمية](https://t.me/wgplus_official).

---

## لماذا وايرجارد بلس؟

في المناطق التي يُحجب فيها تيليجرام أو يخضع لتقييد عبر فحص الحزم العميق (مثل **إيران والعراق والأردن** والشبكات المقيدة المماثلة)، يكتفي المستخدمون عادةً بخيارين ناقصين:

- **بروكسيات MTProto / SOCKS5 العامة:** تحترق سريعًا، وتحقن قنوات دعائية، وتسقط أمام DPI، وتنقطع في المكالمات الصوتية والمرئية أو تكشف عنوان IP الخاص بك.
- **تطبيقات VPN على مستوى النظام:** تثبّت تعريفات Wintun أو تشغل خانة VPN الوحيدة في أندرويد (مما يعطل Tailscale أو AdGuard أو VPN العمل)، وتبطئ التطبيقات المحلية والألعاب، وتفرض التبديل المتكرر بين الاتصال والفصل.

يعالج **وايرجارد بلس** الحالتين عبر تشغيل محرك **WireGuard + AmneziaWG 1.5** في مساحة المستخدم (`wireguard-go` + `gVisor` netstack) حصريًا لتيليجرام:

| الميزة | وايرجارد بلس (ويندوز + أندرويد) | تطبيق VPN للنظام | بروكسي MTProto / SOCKS5 |
|--------|:--------------------------------:|:----------------:|:-----------------------:|
| **يمرر تيليجرام فقط (المتصفح والألعاب والمصارف دون مساس)** | **نعم** | عبر استثناءات تجزئة فقط | نعم (المحادثات فقط) |
| **يبقي خانة VPN وTailscale حرة (دون روت على أندرويد)** | **نعم** (مسارات معزولة لتيليجرام فقط على ويندوز) | لا | نعم |
| **دعم تعدد نسخ ويندوز (تيليجرام المحمول، AyuGram، 64Gram، Unigram)** | **نعم** | قواعد لكل ملف تنفيذي إن توفرت | يدوي لكل تطبيق |
| **مكالمات صوتية ومرئية مشفرة (محول Wintun L3 لويندوز + ممرّات `127.0.0.1` لأندرويد)** | **نعم** | نعم | غير موثوق / ينقطع |
| **تمويه AmneziaWG 1.5 (`I1`-`I5` محاكاة QUIC)، وWARP وDoH مشفر** | **نعم** | نادر | لا |
| **قاطع اتصال صارم + جدار حماية `iphlpapi` وAuthenticode (ويندوز)** | **نعم** | على مستوى النظام | لا |
| **صفر قنوات إعلانية / صفر إعلانات بروكسي** | **نعم** | نعم | كثيرًا ما تُحقن بإعلانات |

راجع التفصيل الكامل في [وايرجارد بلس مقابل البروكسيات وتطبيقات الـ VPN](docs/COMPARISON.ar.md).

---

## لقطات الشاشة

### ويندوز المكتبي (`v2.2.1`)

<p align="center">
  <img src="docs/assets/screens/win-ar-v221.webp" alt="واجهة WireGuard Plus v2.2.1 لسطح مكتب ويندوز باللغة العربية من اليمين إلى اليسار والوضع الداكن" width="100%" />
</p>

<details>
<summary><strong>لقطات إضافية لويندوز: الوضع الفاتح والتشخيص</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-ar-light-v221.webp" alt="واجهة WireGuard Plus v2.2.1 لسطح مكتب ويندوز باللغة العربية RTL والوضع الفاتح" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-ar-diag-v221.webp" alt="نافذة التشخيص والأخطاء في WireGuard Plus v2.2.1 لويندوز باللغة العربية RTL" width="100%" />
</p>

</details>

<details>
<summary><strong>جولة مرئية متحركة (WebP بدقة 4K دون فقدان، 598 KB / 0.58 MB، 3840x2580): الوضع الداكن، الوضع الفاتح، والتشخيص</strong></summary>

<p align="center">
  <img src="docs/assets/windows-demo-ar-v221.webp" alt="جولة مرئية متحركة بصيغة WebP بدقة 4K دون فقدان (3840x2580) لواجهة WireGuard Plus v2.2.1 لسطح مكتب ويندوز باللغة العربية RTL تستعرض الوضع الداكن والوضع الفاتح ونافذة التشخيص والأخطاء" width="100%" />
</p>

</details>

### أندرويد (داخل تيليجرام والتطبيق المصاحب، `v2.2.1`)

<p align="center">
  <img src="docs/assets/screens/android-dialog-ar-v221.webp" alt="تصيير 1:1 لنافذة WireGuard Plus v2.2.1 داخل تيليجرام على أندرويد باللغة العربية RTL والوضع الداكن" width="42%" />
  <img src="docs/assets/screens/android-dialog-ar-light-v221.webp" alt="تصيير 1:1 لنافذة WireGuard Plus v2.2.1 داخل تيليجرام على أندرويد باللغة العربية RTL والوضع الفاتح" width="42%" />
</p>

<p align="center">
  <img src="docs/assets/screens/android-companion-ar-v221.webp" alt="تصيير 1:1 للتطبيق المصاحب WireGuard Plus v2.2.1 باللغة العربية RTL والوضع الداكن" width="42%" />
  <img src="docs/assets/screens/android-companion-ar-light-v221.webp" alt="تصيير 1:1 للتطبيق المصاحب WireGuard Plus v2.2.1 باللغة العربية RTL والوضع الفاتح" width="42%" />
</p>
<p align="center"><sub>صور أندرويد لإصدار <code>v2.2.1</code> أعلاه هي تصييرات 1:1 للواجهة العربية (الوضعان الداكن والفاتح)، وليست لقطات من هاتف Xiaomi 14 أو Firebase Test Lab.</sub></p>

<details>
<summary><strong>لقطات من جهاز حقيقي (<code>v2.2.0</code>): Xiaomi 14 (<code>houji</code>، أندرويد 15 / API 35) عبر Firebase Test Lab</strong></summary>

<p align="center">
  <img src="docs/assets/screens/android-companion-ar-v220.webp" alt="التطبيق المصاحب WireGuard Plus v2.2.0 بالواجهة العربية RTL على هاتف Xiaomi 14 (houji، أندرويد 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-dark-v220.webp" alt="التطبيق المصاحب WireGuard Plus v2.2.0 بالوضع الداكن على هاتف Xiaomi 14 (houji، أندرويد 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-light-v220.webp" alt="التطبيق المصاحب WireGuard Plus v2.2.0 بالوضع الفاتح على هاتف Xiaomi 14 (houji، أندرويد 15 / API 35)" width="31%" />
</p>
<p align="center"><sub>لقطات حقيقية لإصدار <code>v2.2.0</code> ملتقطة من هاتف Xiaomi 14 (<code>houji</code>، أندرويد 15 / API 35) عبر Firebase Test Lab (الواجهة العربية RTL والوضعان الداكن والفاتح).</sub></p>

</details>

<details>
<summary><strong>لغات الواجهة الإضافية (<code>v2.2.1</code>): الروسية، والفارسية (RTL)، والصينية المبسطة، والصينية التقليدية</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-ru-v221.webp" alt="واجهة WireGuard Plus v2.2.1 لويندوز باللغة الروسية والوضع الداكن" width="48%" />
  <img src="docs/assets/screens/win-fa-v221.webp" alt="واجهة WireGuard Plus v2.2.1 لويندوز باللغة الفارسية RTL والوضع الداكن" width="48%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-zh-cn-v221.webp" alt="واجهة WireGuard Plus v2.2.1 لويندوز بالصينية المبسطة والوضع الداكن" width="48%" />
  <img src="docs/assets/screens/win-zh-tw-v221.webp" alt="واجهة WireGuard Plus v2.2.1 لويندوز بالصينية التقليدية والوضع الداكن" width="48%" />
</p>
<p align="center">
  <img src="docs/assets/screens/android-dialog-ru-v221.webp" alt="تصيير 1:1 لنافذة WireGuard Plus v2.2.1 داخل تيليجرام على أندرويد بالروسية والوضع الداكن" width="23%" />
  <img src="docs/assets/screens/android-dialog-fa-v221.webp" alt="تصيير 1:1 لنافذة WireGuard Plus v2.2.1 داخل تيليجرام على أندرويد بالفارسية RTL والوضع الداكن" width="23%" />
  <img src="docs/assets/screens/android-dialog-zh-cn-v221.webp" alt="تصيير 1:1 لنافذة WireGuard Plus v2.2.1 داخل تيليجرام على أندرويد بالصينية المبسطة والوضع الداكن" width="23%" />
  <img src="docs/assets/screens/android-dialog-zh-tw-v221.webp" alt="تصيير 1:1 لنافذة WireGuard Plus v2.2.1 داخل تيليجرام على أندرويد بالصينية التقليدية والوضع الداكن" width="23%" />
</p>
<p align="center">
  <img src="docs/assets/screens/android-companion-ru-v221.webp" alt="تصيير 1:1 للتطبيق المصاحب WireGuard Plus v2.2.1 على أندرويد بالروسية والوضع الداكن" width="23%" />
  <img src="docs/assets/screens/android-companion-fa-v221.webp" alt="تصيير 1:1 للتطبيق المصاحب WireGuard Plus v2.2.1 على أندرويد بالفارسية RTL والوضع الداكن" width="23%" />
  <img src="docs/assets/screens/android-companion-zh-cn-v221.webp" alt="تصيير 1:1 للتطبيق المصاحب WireGuard Plus v2.2.1 على أندرويد بالصينية المبسطة والوضع الداكن" width="23%" />
  <img src="docs/assets/screens/android-companion-zh-tw-v221.webp" alt="تصيير 1:1 للتطبيق المصاحب WireGuard Plus v2.2.1 على أندرويد بالصينية التقليدية والوضع الداكن" width="23%" />
</p>
<p align="center"><sub>لقطات ويندوز ملتقطة مباشرةً من عميل سطح المكتب لإصدار <code>v2.2.1</code>، أما صور أندرويد الإضافية أعلاه (الروسية والفارسية والصينية المبسطة والتقليدية) فهي تصييرات 1:1 للواجهة وليست لقطات من هاتف Xiaomi 14 أو Firebase Test Lab.</sub></p>

</details>

---

## آلية العمل

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-light.svg" alt="معمارية WireGuard Plus: تمرير عملاء تيليجرام عبر gVisor netstack ومحرك wgbridge-go مع WireGuard وAmneziaWG 1.5 مع بقاء بقية التطبيقات متصلة مباشرة" width="100%" />
</picture>

<div dir="rtl">

- **ويندوز:** يكتشف نسخ تيليجرام المثبتة والمحمولة (`Telegram.exe` و`AyuGram.exe` و`64Gram.exe` و`Unigram.exe` و`Forkgram.exe`)، ويمرر المحادثات والوسائط عبر `127.0.0.1` SOCKS5 المحمي بجدار عمليات `iphlpapi` والتحقق الرقمي Authenticode، ويوجه المكالمات الصوتية والمرئية عبر محول Wintun L3 معزول باسم `WireGuardPlusCalls` (`10.254.254.2/30`) مقتصر حصريًا على نطاقات IPv4 الرسمية التسعة لمكالمات تيليجرام، مما يبقي المتصفحات والألعاب وTailscale وتطبيقات VPN الأخرى دون مساس.
- **أندرويد:** يندمج مباشرة داخل **تيليجرام** (`org.telegram.messenger` و`.beta` و`.web`)، و**تيليجرام بلس** (`org.telegram.plus`)، و**Nagram** (`xyz.nextalone.nagram`)، و**AyuGram** (`com.radolyn.ayugram`)، و**Telegraph** (`ir.ilmili.telegraph` و`ir.p2021.telegraph`)، و**Telegram Gold** (`org.telegram.gold`)، و**Telegram X** (`org.thunderdog.challegram`)، والتفرعات الأخرى المبنية على `ApplicationLoader` عبر خطافات `XC_MethodHook` غير تدميرية (LSPosed / Vector / LSPatch) بحيث يتعايش بانسجام مع وحدات أخرى مثل **TeleVip**.

> مشروع مجتمعي غير رسمي، وليس تابعًا لتيليجرام أو WireGuard أو Cloudflare أو Amnezia.

---

## القدرات الأساسية

<details>
<summary><strong>عرض جميع القدرات الأساسية (14 بندًا: المحرك، التمويه، المكالمات، الأمان، البطارية)</strong></summary>

- **عزل حقيقي على مستوى التطبيق (دون خانة VPN في أندرويد ودون تعارض مع Tailscale):** يشغّل `wireguard-go` و`gVisor` في مساحة المستخدم (يضبط `desktopMode` طوابير netstack بعمق `8192`، وتجميع `128` حزمة، ونوافذ TCP بحجم `16 MB` على الحاسوب) بحيث لا يدخل النفق أي مرور لنظام التشغيل خارج تيليجرام.
- **تمويه AmneziaWG 1.0 / 1.5 (`I1`-`I5`) ومحرك Cloudflare الذكي (`MASQUE` + `WARP`):** يدعم `Jc`/`Jmin`/`Jmax` و`S1`-`S4` و`H1`-`H4` وحزم التوقيع CPS في AmneziaWG 1.5 (`I1`-`I5` لمحاكاة QUIC)، وتسجيل Cloudflare MASQUE الذري بخطوة واحدة (`CurveP256` مع ذاكرات TLS لكل نقطة نهاية، وأولوية المنفذ `:443`، وطوابير أولوية مخصصة لـ UDP/ICMP تخفض بنغ المكالمات إلى `47-69 ms`، وPMTUD بقيمة `1280` غير متداخل / سقف `<= 1240` عند التداخل، ورجوع تلقائي إلى `HTTP/2` عبر TCP)، و`TCPRecovery(0)` + `NewReno`، وتمييز نطاقات WARP `188.114.96-99.*`، والتسجيل المتدرج عبر `v0a4471`، واختيارًا تلقائيًا ذكيًا متعدد المقاييس وغير منحاز مع تبديل ثنائي الاتجاه وفترات تهدئة معزولة لكل شبكة، وتعدد قنوات موحد `Auto (4x)`.
- **محرك Go `1.27.5` والامتثال لحجم صفحة `16 KB` (`v2.2.0`):** ترقية النواة المشتركة في Go إلى `go 1.27.5` مع محاذاة `PT_LOAD` صارمة بمقدار `16 KB` (`0x4000`) لملفات ELF في جميع مكتبات أندرويد الأصلية 64 بت (`libgojni.so` و`libconscrypt_jni.so` و`libspake2.so`).
- **إعادة اتصال فورية وعقود Hub وتنظيم البطارية (`v2.2.0`):** يستخدم عقود Hub رتيبة تعتمد على `CLOCK_BOOTTIME` مع عزل حقبة `WGP1 v2`، والتعافي من App-Freezer، وتسليم شبكة محمي بفحص API 28، وضبط جامع الذاكرة في Go (`SetGCPercent(100)` و`SetMemoryLimit(96 MiB)`). يحافظ على ذاكرة تيليجرام المؤقتة (`acache` و`stickers` و`emoji` و`tcache` و`video_cache`) ويستخدم فواصل خلفية مريحة (`>= 180s/300s`).
- **مسرّع سرعة MTProto لأندرويد واستمرارية مقيّدة ودورة حياة الحقبة:** يوازن أحجام مقاطع MTProto والتهيئة المسبقة المتوازية لمراكز البيانات (`WgSpeedBooster` / `WgSpeedHooks`)، ويفحص تضارب وحدات التسريع الخارجية، ويقصر استثناءات البطارية والـ daemon حصريًا على العملاء المرتبطين النشطين مع سحب انتقائي لـ `DEEP_APPOPS`، ويشغل آلات حالة رتيبة بالحقبة للاتصال والإلغاء والإغلاق وإعادة الفتح (`WgTunnelStateMachine` على أندرويد ودورة حياة التطبيق/الصينية في Wails على ويندوز) دون أي إدخال/إخراج للجسر على Main Looper.
- **استمرارية Keystore وتحصين حلقة الاسترجاع وتشخيصات خاصة (`v2.2.0`):** على ويندوز، يجمع بين جدار عمليات `iphlpapi` والتحقق الرقمي Authenticode عبر `WinVerifyTrust` (مع تطبيع آمن للمسارات القصيرة `8.3` عبر `GetLongPathNameW`)، وبيانات اعتماد RFC 1929 عشوائية لكل تثبيت، ودالة `ApplySelfUpdate` المقفلة بالمقبض، وحدود بدء التشغيل التلقائي `/RL HIGHEST` المحصورة بقوائم ACL للمسؤولين، وقاطع اتصال يغلق عند الفشل. وعلى أندرويد، يفرض مصادقة RFC 1929 لـ SOCKS5، وفحص شهادة توقيع المستدعي في `KeepaliveStatusProvider`، واستمرارية `WgKeystoreCrypto` (لا يمسح اسم Keystore البديل عند أخطاء TEE العابرة مع احتياط `0600` AES-256-GCM)، وIPC ثنائي عبر `WRITE_FILE` بصلاحية `0600` للـ daemon، ومرايا مزامنة مشفرة `enc:m1:` مع AAD، وسجلات أعطال JSONL خاصة محدودة بحجم `2x512KB`، وقاطع اتصال احتياطي يوجه إلى المنفذ `9` الأسود، وتصدير `.wgplus` مشفر بعبارة مرور ومعلّم براية `IS_SENSITIVE`.
- **محدّث مزدوج المفتاح Ed25519 إلزامي (حد أدنى `v2.2.1`):** يفرض ملف `update-manifest.json` الموقّع خارج الشبكة حدًا أدنى رتيبًا للإصدار `minSupportedVersion` (`v2.2.1` / `versionCode 31` كحد أدنى)، ويتحقق منه عبر `bcprov-jdk15to18:1.87` و`conscrypt-android:2.10.0`. يثبّت أندرويد تحديثات الفئة الثالثة عبر واجهة `PackageInstaller.Session.openWrite()` الأصلية (دون `FileProvider`)، بينما يطبق ويندوز تحديثات موضعية مقفلة بالمقبض.
- **عداد استخدام بسيط قابل للإيقاف (`v2.2.0`):** يرسل نبضة متكيفة واحدة صديقة لوضع Doze (`>= 4h`، الافتراضي `6h`، بسقف `24h`) تتألف حصريًا من 7 حقول وبحجم `<= 512 B`، مع تجزئة `installHash` تتجدد مع تغير الإصدار، ودون حفظ أي عنوان IP أو ترويسات في كود Worker أو قاعدة D1، وإيقاف بنقرة واحدة من قسم التشخيص، وسلوك فشل آمن بالكامل (انظر [docs/PRIVACY.ar.md](docs/PRIVACY.ar.md)).
- **محرك المستشعرات السيادي 24/7 وإيقاظ فوري `0ms` (`v2.0.3`):** يبقي الجلسات جاهزة عبر تجديد استباقي للمفاتيح في الخلفية كل 115 ثانية بينما ينام باستهلاك `0% CPU` عند عدم الاتصال، ويهيئ `tgnet` مسبقًا عند إضاءة/فتح شاشة أندرويد وعند عودة عرض Modern Standby في ويندوز (`GUID_CONSOLE_DISPLAY_STATE`)، ويعطل خنق EcoQoS في ويندوز 11 للنفق الخلفي، ويلغي وميض «بانتظار الشبكة» على الأنفاق الساخنة المتحقق منها، ويخفض تلقائيًا MTU النفق المتداخل إلى `1200`، ويوفر ربط `tg://socks` بنقرة واحدة للمستخدمين المستقلين دون روت أو تعديل.
- **حماية المكالمات الصوتية والمرئية (`v2.0.3`):** على أندرويد، ينشئ ممرّات VoIP محلية مخصصة على `127.0.0.1` لـ UDP/TCP لكل نقطة نهاية (`voip_relay.go`) مع جسر RFC 5389/5766 STUN/TURN من TCP إلى UDP ونسخ احتياطية متزامنة داخل النفق المشفر مع تعطيل P2P. وعلى ويندوز، ينقل محول Wintun L3 المضمّن `WireGuardPlusCalls` (`v0.14.1`) حزم UDP/NAT لـ `tgcalls` حصريًا لنطاقات IPv4 الرسمية التسعة لمكالمات تيليجرام (مع تصفية ضجيج LAN/NetBIOS) وتفعيل **المكالمات -> نظير لنظير: لا أحد** داخل تيليجرام المكتبي لحماية كاملة لعنوان IP.
- **ضبط MTU ديناميكي تلقائي دون تدخل (`v2.0.3`):** يقلع بأمان عند `1280` (أو `1200` عند التداخل داخل VPN آخر)، ويعاير MTU الداخلي الحي موضعيًا (`1280..1420` بمحاذاة حدود WireGuard البالغة 16 بايت عبر فحوصات ICMP بعلامة `DF=1` مع احترام سقف Cloudflare WARP البالغ `1280` وترويسة `S4`) دون إسقاط المقابس، ويعيد المعايرة أو يهبط تلقائيًا عند تبديل Wi-Fi/البيانات أو الاستيقاظ أو تعثر الإرسال.
- **DoH مشفر، DoH مخصص، وتشخيص النفق:** يحل النقاط النهائية عبر DoH مشفر (`1.1.1.1` و`1.0.0.1` و`8.8.8.8` و`9.9.9.9` أو خادم DoH مخصص خاص بك) مع رفض عناوين bogon/sinkhole، ويتحقق من عنوان الخروج الحي والدولة وكمون مراكز بيانات تيليجرام وقيمة `activeMtu` الحية وجاهزية UDP، ويتيح لك نسخ سجلات التشخيص المنظمة مباشرة إلى [بلاغات الأخطاء على GitHub](.github/ISSUE_TEMPLATE/bug_report.yml).
- **خزنة DPAPI والوضع المحمول والنسخ الاحتياطي بين الأجهزة:** على ويندوز، تُشفّر الأسرار عبر Windows DPAPI (`CryptProtectData`)، ويحفظ ملف Portable ZIP جميع الحالات داخل `./wgplus-data/` بجانب `portable.flag`، وتنقل نسخ `.wgplus` الاحتياطية المشفرة بعبارة مرور عبر Argon2id + AES-256-GCM الإعدادات بأمان بين الحواسيب. وعلى أندرويد، تستخدم المفاتيح `AndroidKeyStore` (`AES-256-GCM`) مع تجريد المفاتيح من مرايا المزامنة المقروءة للجميع.
- **الاستمرارية وأيقونة One UI وواجهة بست لغات (`v2.2.1`):** تعافٍ تلقائي من السكون/الاستيقاظ (`WM_POWERBROADCAST`) وتغير عنوان IP (`handleNetworkSwitch`) + أيقونة شريط النظام على ويندوز؛ واستمرارية صامتة على مدار الساعة على أندرويد؛ وأيقونة تشغيل متجهة تكيفية وأحادية اللون لواجهة Samsung One UI؛ ووضعان داكن وفاتح بست لغات: الإنجليزية والروسية والصينية المبسطة والتقليدية (LTR) والعربية والفارسية (RTL) مع مبدّل لغة مدمج داخل التطبيق.

</details>

---

## التثبيت

### التثبيت السريع على ويندوز (دقيقة واحدة)

يتطلب **ويندوز 10/11 (x64)** (بيئة WebView2 مثبتة مسبقًا في ويندوز 10/11).

1. حمّل [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) أو استخرج [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip).
2. شغّل `WireGuardPlus.exe` (ملف تنفيذي واحد، ولا حاجة لتثبيت تعريف يدويًا).
3. أضف خادمًا عبر **استيراد ملف** أو **استيراد رمز مربع** (صورة أو حافظة `Ctrl+V`) أو **لصق نص أو رمز**، أو انقر **+ اتصال Cloudflare ذكي** للحصول على ملف مموه فوريًا، ثم انقر **اتصال**.
4. في لوحة **تطبيقات تيليجرام على ويندوز**، اختر عميلك قيد التشغيل (Telegram Desktop أو Telegram Desktop Portable أو AyuGramDesktop Portable أو 64Gram أو Unigram، أو انقر **+ إضافة نسخة محمولة**) ثم انقر **تطبيق البروكسي**.
5. لخصوصية المكالمات الصوتية والمرئية على سطح المكتب، اضبط **تيليجرام -> الإعدادات -> الخصوصية والأمان -> المكالمات -> نظير لنظير** على **لا أحد** مرة واحدة، ثم انقر **فحص المسار والمكالمات** داخل نفق وايرجارد بلس.

### التثبيت السريع على أندرويد (3 دقائق، دون روت أو بالروت)

يتطلب **أندرويد 5.0+** (**أندرويد 11+** للتفعيل الصامت لمرة واحدة عبر التصحيح اللاسلكي).

1. حمّل [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`) أو [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) أو [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`، الشاملة).
2. **دون روت (LSPatch):** عدّل أي عميل مدعوم (**Telegram** أو **Telegram Plus** أو **Nagram** أو **AyuGram** أو **Telegraph** أو **Telegram Gold** أو **Telegram X**) باستخدام [JingMatrix LSPatch](https://github.com/JingMatrix/LSPatch) بالوضع **Portable** (ضمّن وايرجارد بلس وأي وحدات أخرى مثل TeleVip) أو بالوضع **Local**، ثم ثبّت وافتح **وايرجارد بلس** لإكمال الاقتران لمرة واحدة برمز التصحيح اللاسلكي المكون من 6 أرقام.
   - **بالروت (LSPosed / Vector):** فعّل **WireGuard Plus** في **LSPosed / Vector -> Modules**، وحدد نطاق عملاء تيليجرام، وأعد فتح تيليجرام، وامنح صلاحية الروت في وايرجارد بلس للاستمرارية الصامتة.
3. افتح **تيليجرام -> الإعدادات -> البيانات والتخزين -> إعدادات البروكسي -> نفق وايرجارد**، واستورد ملف `.conf` أو **صورة رمز** أو اضغط **لصق**، وانقر **اتصال**، ثم شغّل **فحص المسار والمكالمات**.

تتوفر خطوات الإعداد وحل المشاكل الكاملة في [دليل المستخدم النهائي](docs/USER_GUIDE.ar.md).

---

## التحقق من ويندوز وSmartScreen وشفافية الشبكة

تحقق من ملف ويندوز المحمّل مقابل [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([توقيع Ed25519 `.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)) في PowerShell:

```powershell
Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256
```

- **حول تحذيرات SmartScreen / Defender الاستدلالية (`!ml`):** بوصفه مشروعًا مستقلًا مفتوح المصدر دون شهادة Authenticode تجارية مدفوعة، قد تطلق إصدارات Go + Wails الجديدة على ويندوز رسالة أولية مثل *"Windows protected your PC"* أو تنبيهًا استدلاليًا عامًا. لا يستخدم الملف التنفيذي **UPX أو أي حزم ضغط أثناء التشغيل**، ويمكن بناؤه مباشرة من المصدر أو التحقق منه عبر توثيق SLSA من GitHub Actions في [`.github/workflows/release-windows.yml`](.github/workflows/release-windows.yml).

<details>
<summary><strong>شفافية الشبكة الصادرة (جميع الوجهات الخارجية، انظر docs/PRIVACY.ar.md)</strong></summary>

لا يحتوي وايرجارد بلس على تحليلات طرف ثالث أو شبكات إعلانات أو أدوات رفع أعطال خلفية دون موافقة. كل اتصال خارجي يقع حصريًا ضمن أحد الأغراض التالية:

| الغرض | الوجهة | المحفّز |
|-------|--------|---------|
| حزم نفق WireGuard / AWG 1.5 المشفرة | نقطة نهاية UDP لنظير `.conf` المهيأ (أو WARP) | عند الاتصال بالنفق / النشاط |
| حل اسم نطاق نقطة النهاية عبر DoH المشفر | `1.1.1.1` و`1.0.0.1` و`8.8.8.8` و`9.9.9.9` (أو رابط DoH المخصص) | عند الاتصال (عندما يكون المضيف نطاقًا) |
| فحص عنوان الخروج ومراكز بيانات تيليجرام وجاهزية UDP | `one.one.one.one/cdn-cgi/trace` و`1.1.1.1:53` ومراكز تيليجرام `1/2/4/5` عبر النفق | عند النقر على **فحص المسار والمكالمات** |
| تسجيل جهاز WARP مجهول | `https://api.cloudflareclient.com/v0a4471/reg` | عند النقر على **+ اتصال Cloudflare ذكي** |
| فحص تحديثات إصدار GitHub | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` | عند التشغيل / الفحص اليدوي للتحديث |
| تقارير أخطاء منقّحة اختيارية | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics` (قاعدة Cloud Firestore للكتابة فقط) | زر **إرسال التقرير للمطور الآن** اليدوي، أو تلقائيًا عند تعطل/شذوذ بعد موافقة صريحة فقط (مقيد بمعدل) |
| عداد استخدام مجهول بسيط (إيقاف بنقرة واحدة) | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping` (خادم Cloudflare Workers + D1 ذاتي الاستضافة) | نبضة متكيفة (`>= 4h`، الافتراضي `6h`) ما لم يُوقَف من **التشخيص والأخطاء**: 7 حقول / `<= 512 B`، تجزئة `installHash` متجددة، دون حفظ IP، وفشل آمن بالكامل |

راجع [docs/PRIVACY.ar.md](docs/PRIVACY.ar.md) للاطلاع على التفاصيل الكاملة.

</details>

---

## البناء من المصدر

```powershell
# 1. Windows Desktop (Go 1.27.5 & Wails v2.17.1): runs Go tests + builds dist/*.exe & Portable.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

# 2. Android Engine & APK (Go + NDK + gomobile + JDK 21 + Android SDK): outputs dist/*.apk
powershell -ExecutionPolicy Bypass -File .\scripts\build-wgbridge.ps1
.\gradlew.bat testReleaseUnitTest assembleRelease
```

راجع [دليل البناء](docs/BUILD_GUIDE.md) للاطلاع على كامل المتطلبات المسبقة ومسارات التوثيق وتوقيع الإصدارات (`keystore.properties`).

---

## هيكل المشروع

```text
desktop-win/    تطبيق ويندوز المكتبي (Go + Wails v2): حارس عمليات Win32 iphlpapi، خزنة DPAPI، موزع العملاء، أيقونة الصينية وواجهة WebView2
app/            وحدة أندرويد (Java): خطافات Xposed/LSPatch، الواجهة، تشفير Keystore، رمز QR، والاستمرارية السيادية
wgbridge-go/    محرك Go المشترك: wireguard-go، تمويه AmneziaWG 1.0/1.5 وWARP، شبكة gVisor netstack، SOCKS5، HTTP CONNECT، DoH، وقاطع الاتصال
scripts/        نصوص بناء قابلة لإعادة الإنتاج لويندوز (build-windows.ps1) وأندرويد (build-wgbridge.ps1)
docs/           دليل المستخدم، المقارنة، المعمارية، دليل البناء، نموذج الأمان، صفحات GitHub، وملفات الوسائط
```

---

## التوثيق

- [وايرجارد بلس مقابل البروكسيات وتطبيقات الـ VPN](docs/COMPARISON.ar.md)
- [دليل التثبيت وحل المشاكل للمستخدم النهائي](docs/USER_GUIDE.ar.md)
- [دليل البناء](docs/BUILD_GUIDE.md)
- [المعمارية](docs/ARCHITECTURE.md)
- [نموذج الأمان والخصوصية](docs/SECURITY.ar.md)
- [سجل التغييرات](CHANGELOG.md)
- [المساهمة والمهام المفتوحة](CONTRIBUTING.md)
- [مدونة السلوك](CODE_OF_CONDUCT.md)
- [الخصوصية والشفافية](docs/PRIVACY.ar.md)
- [الأسئلة الشائعة](docs/FAQ.ar.md)
- [الإبلاغ عن الثغرات الأمنية](SECURITY.md)

---

## الشكر والاعتماديات

مبني على [wireguard-go](https://git.zx2c4.com/wireguard-go) و[gVisor](https://gvisor.dev) و[Wails v2](https://wails.io) و[gomobile](https://pkg.go.dev/golang.org/x/mobile) و[ZXing](https://github.com/zxing/zxing) و[gozxing](https://github.com/makiuchi-d/gozxing) و[libadb-android](https://github.com/MuntashirAkon/libadb-android) و[Conscrypt](https://conscrypt.org/)، وبروتوكولات التمويه من [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go). يحتفظ كل مكون بترخيصه الخاص.

## الترخيص

[MIT](LICENSE)

</div>
