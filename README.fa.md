<div align="center">

<img src="docs/assets/banner.webp" alt="WireGuard Plus: WireGuard و AmneziaWG فقط داخل تلگرام برای ویندوز و اندروید" width="100%" />

<h1>WireGuard Plus - WireGuard &amp; AmneziaWG Inside Telegram</h1>

[![Latest Release](https://img.shields.io/github/v/release/AliHaider704/wgplus?style=flat-square&color=1A6BB8)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AliHaider704/wgplus/total?style=flat-square&color=1F6F54)](https://github.com/AliHaider704/wgplus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/AliHaider704/wgplus/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AliHaider704/wgplus/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Android 5.0+](https://img.shields.io/badge/Android-5.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)

<p dir="rtl"><strong>پروتکل‌های WireGuard و AmneziaWG 1.5 فقط داخل تلگرام: دورزدن فیلترینگ و محدودیت‌های DPI در ویندوز (چت و مدیا در فضای کاربری بدون تداخل با VPN یا Tailscale، آماده برای استفاده Portable، به‌همراه مسیریابی ایزوله تماس‌های تلگرام) و اندروید (بدون نیاز به روت و با آزاد نگه‌داشتن اسلات VPN اندروید) به همراه تماس‌های صوتی و تصویری رمزنگاری‌شده.</strong></p>

<p dir="ltr"><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.ru.md">Русский</a> · <strong>فارسی</strong> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a></p>

<p dir="ltr">
  <a href="https://github.com/AliHaider704/wgplus/releases/latest">دانلود ویندوز / اندروید</a> ·
  <a href="docs/COMPARISON.fa.md">مقایسه با پروکسی‌ها و VPNها</a> ·
  <a href="docs/USER_GUIDE.fa.md">راهنمای کاربری</a>
</p>

| `0 روت` | `0 اسلات VPN` | `9 رنج VoIP` | `16 KB ELF` |
|:-------:|:-------------:|:------------:|:-----------:|
| LSPatch / Companion | آزاد نگه‌داشتن Tailscale و AdGuard | مسیرهای ایزوله تماس ویندوز | هم‌ترازی کتابخانه‌های 64 بیتی |

</div>

---

<div dir="rtl">

[![Test Lab](https://img.shields.io/badge/Firebase%20Test%20Lab-8%2F8%20Passed%20(v2.2.1)-1F6F54?style=flat-square)](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) [خط لوله QA](docs/QA_PIPELINE.md) | [حریم خصوصی](docs/PRIVACY.fa.md) | [پرسش‌های متداول](docs/FAQ.fa.md)

> **راستی‌آزمایی انتشار (`v2.2.1` / `versionCode 31`):** آزمون‌های **Firebase Test Lab (`8/8` تست ابزارسازی)** روی گوشی‌های واقعی سازندگان (`houji` شیائومی با اندروید 15 / API 35 و `b8q` سامسونگ با اندروید 17 / API 37) در [اجرای #52182236622](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) با موفقیت گذرانده شدند. همچنین **CI در `8/8` جاب** در [اجرای #52182236671](https://github.com/AliHaider704/wgplus/actions/runs/52182236671) سبز شد (تست `-race` با Go `1.27.5`، تست‌های زمان اجرای دسکتاپ ویندوز، `173/173` تست JUnit نسخه‌های Debug و Release اندروید، ممیزی سخت‌گیرانه هم‌ترازی ELF برابر با `16 KB` / `0x4000`، ماتریس شبیه‌ساز API `28/31/34/35`، ممیزی‌های پایتون و تست‌های Worker).

> **منابع رسمی و راستی‌آزمایی:** WireGuard Plus را فقط از [انتشارهای رسمی گیت‌هاب](https://github.com/AliHaider704/wgplus/releases/latest) یا اطلاعیه‌های [کانال رسمی تلگرام](https://t.me/wgplus_official) (`@wgplus_official`) دانلود کنید. هر فایل را با فهرست‌های چک‌سام `SHA-256` و فایل‌های امضای آفلاین دوکلیدی `Ed25519` (`.sig`) منتشرشده در هر نسخه مطابقت دهید و از نسخه‌های بازبسته‌بندی‌شده توسط منابع غیررسمی دوری کنید.

| هدف | از اینجا شروع کنید |
|-----|--------------------|
| راه‌اندازی روی ویندوز 10/11 | [راه‌اندازی سریع ویندوز](#راه‌اندازی-سریع-ویندوز-۱-دقیقه) و [راهنمای کاربری](docs/USER_GUIDE.fa.md) |
| راه‌اندازی روی اندروید (بدون روت یا با روت) | [راه‌اندازی سریع اندروید](#راه‌اندازی-سریع-اندروید-۳-دقیقه-بدون-روت-یا-با-روت) و [راهنمای کاربری](docs/USER_GUIDE.fa.md) |
| مقایسه با پروکسی‌ها و VPNهای سیستمی | [راهنمای مقایسه](docs/COMPARISON.fa.md) |
| بررسی حریم خصوصی، تله‌متری و امضا | [حریم خصوصی](docs/PRIVACY.fa.md) و [مدل امنیتی](docs/SECURITY.fa.md) |

---

## دانلودها (`v2.2.1`)

| پلتفرم | دانلود و حجم | توضیحات |
|--------|--------------|---------|
| **دسکتاپ ویندوز** | [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) (`22.41 MB`) | Windows 10/11 x64. تک‌فایل اجرایی، گاوصندوق DPAPI، آیکون System Tray، مسیریابی ایزوله تماس‌های تلگرام |
| **نسخه پرتابل ویندوز** | [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip) (`8.68 MB`) | Windows 10/11 x64، فلش USB یا پوشه دلخواه. شامل `portable.flag`، بدون هیچ‌گونه نوشتن در AppData |
| **اندروید ARM64 (پیشنهادی)** | [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`) | Android 5.0+ (arm64-v8a). بدون روت با LSPatch/Companion یا با روت از طریق LSPosed / Vector |
| **اندروید ARMv7** | [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) | Android 5.0+ (armeabi-v7a). مناسب دستگاه‌های اندرویدی 32 بیتی |
| **اندروید Universal** | [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`) | Android 5.0+ (arm64 + armv7a). نسخه جامع پشتیبان و سازگار با به‌روزرسانی خودکار |

فایل‌های دانلودشده را با [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig))، [`SHA256SUMS-android.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt.sig)) و [`update-manifest.json`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json.sig)) که به‌صورت آفلاین با دو کلید Ed25519 امضا شده‌اند، بررسی کنید. به‌روزرسانی‌ها و اطلاعیه‌ها در [کانال رسمی تلگرام](https://t.me/wgplus_official) منتشر می‌شوند.

---

## چرا WireGuard Plus؟

در کشورها و شبکه‌هایی که تلگرام با بازرسی عمیق بسته (DPI) مسدود یا کند شده است (مثل **ایران، عراق، اردن** و شبکه‌های محدود مشابه)، کاربران معمولاً میان دو گزینه پرمشکل یکی را انتخاب می‌کنند:

- **پروکسی‌های عمومی MTProto / SOCKS5** خیلی زود از کار می‌افتند، کانال‌های تبلیغاتی اضافه می‌کنند، زیر فیلتر DPI دچار اختلال می‌شوند و هنگام تماس‌های صوتی و تصویری قطع می‌شوند یا آدرس IP واقعی شما را لو می‌دهند.
- **اپ‌های VPN سراسری** درایور Wintun نصب می‌کنند یا تنها اسلات VPN اندروید را اشغال می‌کنند (و باعث اختلال در Tailscale، AdGuard یا VPN کاری می‌شوند)، سرعت برنامه‌ها و بازی‌های داخلی را کم می‌کنند و کاربر را مجبور به قطع و وصل مداوم می‌کنند.

**WireGuard Plus** هر دو مشکل را با اجرای یک موتور **WireGuard و AmneziaWG 1.5** در فضای کاربری (`wireguard-go` به‌همراه `gVisor` netstack) صرفاً برای تلگرام حل می‌کند:

| ویژگی | WireGuard Plus (ویندوز + اندروید) | اپ VPN سیستمی | پروکسی MTProto / SOCKS5 |
|-------|:----------------------------------:|:-------------:|:-----------------------:|
| **تونل‌کردن فقط تلگرام (مرورگر، بازی و بانک دست‌نخورده)** | **بله** | فقط با Split-Tunnel | بله (فقط چت) |
| **آزاد نگه‌داشتن اسلات VPN و Tailscale (بدون روت در اندروید)** | **بله** (مسیرهای ایزوله تلگرام در ویندوز) | خیر | بله |
| **پشتیبانی از چند کلاینت ویندوز (Telegram پرتابل، AyuGram، 64Gram، Unigram)** | **بله** | اگر قانون per-exe داشته باشد | دستی برای هر کلاینت |
| **تماس‌های صوتی و تصویری رمزنگاری‌شده (Wintun L3 ویندوز + رله‌های `127.0.0.1` اندروید)** | **بله** | بله | ناپایدار / قطع می‌شود |
| **AmneziaWG 1.5 (شبیه‌سازی QUIC با `I1`-`I5`)، WARP و DoH رمزنگاری‌شده** | **بله** | به‌ندرت | خیر |
| **Kill Switch سخت‌گیرانه + فایروال حلقه بازگشت `iphlpapi` و Authenticode (ویندوز)** | **بله** | سراسری سیستم | خیر |
| **بدون اسپم کانال و بدون تبلیغات پروکسی** | **بله** | بله | اغلب همراه تبلیغات |

جزئیات کامل را در [مقایسه WireGuard Plus با پروکسی‌ها و VPNهای سیستمی](docs/COMPARISON.fa.md) ببینید.

---

## تصاویر برنامه

### دسکتاپ ویندوز (`v2.2.1`)

<div align="center">
  <img src="docs/assets/screens/win-fa-v221.webp" alt="رابط کاربری فارسی راست‌به‌چپ WireGuard Plus v2.2.1 در دسکتاپ ویندوز با تم تیره" width="100%" />
</div>

<details>
<summary><strong>نماهای بیشتر ویندوز: تم روشن و عیب‌یابی</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-fa-light-v221.webp" alt="رابط کاربری فارسی راست‌به‌چپ WireGuard Plus v2.2.1 در دسکتاپ ویندوز با تم روشن" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-fa-diag-v221.webp" alt="پنجره عیب‌یابی و گزارش نمایشی WireGuard Plus v2.2.1 در ویندوز به زبان فارسی راست‌به‌چپ" width="100%" />
</p>

</details>

<details>
<summary><strong>نمای متحرک برنامه (WebP متحرک 4K بدون افت کیفیت، 599 KB / 0.59 MB، 3840x2580): تم تیره، تم روشن و عیب‌یابی</strong></summary>

<p align="center">
  <img src="docs/assets/windows-demo-fa-v221.webp" alt="نمای متحرک WebP با دقت 4K بدون افت کیفیت (3840x2580) از WireGuard Plus v2.2.1 در دسکتاپ ویندوز به زبان فارسی راست‌به‌چپ شامل تم تیره، تم روشن و پنجره عیب‌یابی" width="100%" />
</p>

</details>

### اندروید (دیالوگ درون‌برنامه‌ای و اپ همراه، `v2.2.1`)

<p align="center">
  <img src="docs/assets/screens/android-dialog-fa-v221.webp" alt="رندر 1:1 دیالوگ درون‌تلگرام WireGuard Plus v2.2.1 در اندروید با رابط فارسی راست‌به‌چپ و تم تیره" width="42%" />
  <img src="docs/assets/screens/android-dialog-fa-light-v221.webp" alt="رندر 1:1 دیالوگ درون‌تلگرام WireGuard Plus v2.2.1 در اندروید با رابط فارسی راست‌به‌چپ و تم روشن" width="42%" />
</p>

<p align="center">
  <img src="docs/assets/screens/android-companion-fa-v221.webp" alt="رندر 1:1 اپ همراه WireGuard Plus v2.2.1 در اندروید با رابط فارسی راست‌به‌چپ و تم تیره" width="42%" />
  <img src="docs/assets/screens/android-companion-fa-light-v221.webp" alt="رندر 1:1 اپ همراه WireGuard Plus v2.2.1 در اندروید با رابط فارسی راست‌به‌چپ و تم روشن" width="42%" />
</p>
<p align="center"><sub>تصاویر اندروید بالا (<code>v2.2.1</code>) رندرهای 1:1 رابط کاربری به زبان فارسی (حالت‌های تیره و روشن) هستند و روی گوشی واقعی Xiaomi 14 یا Firebase Test Lab ثبت نشده‌اند.</sub></p>

<details>
<summary><strong>تصاویر واقعی اپ همراه v2.2.0 روی Xiaomi 14 (انگلیسی / عربی)</strong></summary>

<p align="center">
  <img src="docs/assets/screens/android-companion-dark-v220.webp" alt="اپ همراه WireGuard Plus v2.2.0 در اندروید با تم تیره، ثبت‌شده روی گوشی واقعی Xiaomi 14 (houji، اندروید 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-light-v220.webp" alt="اپ همراه WireGuard Plus v2.2.0 در اندروید با تم روشن، ثبت‌شده روی گوشی واقعی Xiaomi 14 (houji، اندروید 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-ar-v220.webp" alt="اپ همراه WireGuard Plus v2.2.0 در اندروید با رابط عربی RTL، ثبت‌شده روی گوشی واقعی Xiaomi 14 (houji، اندروید 15 / API 35)" width="31%" />
</p>
<p align="center"><sub>تصاویر <code>v2.2.0</code>، ثبت‌شده روی گوشی واقعی Xiaomi 14 (<code>houji</code>، اندروید 15 / API 35) از طریق Firebase Test Lab (تم تیره، روشن و رابط عربی RTL).</sub></p>

</details>

---

## نحوه کارکرد

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-light.svg" alt="معماری WireGuard Plus: هدایت کلاینت‌های تلگرام از طریق gVisor netstack و موتور wgbridge-go با WireGuard و AmneziaWG 1.5 و اتصال مستقیم سایر برنامه‌ها" width="100%" />
</picture>

<div dir="rtl">

- **ویندوز:** کلاینت‌های نصب‌شده و پرتابل تلگرام (`Telegram.exe`، `AyuGram.exe`، `64Gram.exe`، `Unigram.exe`، `Forkgram.exe`) را شناسایی می‌کند، چت و مدیا را از طریق SOCKS5 روی `127.0.0.1` با حفاظت فایروال پردازشی `iphlpapi` و Authenticode تونل می‌کند و تماس‌های صوتی و تصویری را از طریق آداپتور ایزوله `WireGuardPlusCalls` مبتنی بر Wintun L3 (`10.254.254.2/30`) که صرفاً به 9 رنج IPv4 رسمی تماس‌های تلگرام محدود است هدایت می‌کند تا مرورگرها، بازی‌ها، Tailscale و VPNهای سیستمی دست‌نخورده بمانند.
- **اندروید:** مستقیماً داخل **Telegram** (`org.telegram.messenger`، `.beta`، `.web`)، **Telegram Plus** (`org.telegram.plus`)، **Nagram** (`xyz.nextalone.nagram`)، **AyuGram** (`com.radolyn.ayugram`)، **Telegraph** (`ir.ilmili.telegraph`، `ir.p2021.telegraph`)، **Telegram Gold** (`org.telegram.gold`)، **Telegram X** (`org.thunderdog.challegram`) و دیگر فورک‌های مبتنی بر `ApplicationLoader` از طریق هوک‌های غیرمخرب `XC_MethodHook` (با LSPosed / Vector / LSPatch) جاسازی می‌شود تا بدون تداخل کنار ماژول‌هایی مثل **TeleVip** کار کند.

> پروژه غیررسمی و جامعه‌محور است و هیچ وابستگی به Telegram، WireGuard، Cloudflare یا Amnezia ندارد.

---

## قابلیت‌های کلیدی

<details>
<summary><strong>مشاهده تمام 14 قابلیت کلیدی (موتور، دورزدن DPI، تماس‌ها، امنیت، باتری)</strong></summary>

- **ایزوله‌سازی واقعی در سطح اپلیکیشن (بدون اشغال اسلات VPN اندروید، بدون تداخل با Tailscale):** موتور `wireguard-go` به‌همراه `gVisor` را در فضای کاربری اجرا می‌کند (حالت `desktopMode` در کامپیوتر صف‌های netstack با عمق `8192`، دسته‌بندی `128` بسته و پنجره‌های TCP تا `16 MB` را تنظیم می‌کند) تا هیچ ترافیکی از سیستم‌عامل خارج از تلگرام وارد تونل نشود.
- **پشتیبانی از AmneziaWG 1.0 / 1.5 (`I1`-`I5`) و موتور هوشمند Cloudflare (`MASQUE` + `WARP`):** پشتیبانی کامل از `Jc`/`Jmin`/`Jmax`، `S1`-`S4`، `H1`-`H4`، بسته‌های امضای CPS در AmneziaWG 1.5 (شبیه‌سازی QUIC با `I1`-`I5`)، اتصال اتمی تک‌مرحله‌ای Cloudflare MASQUE (`CurveP256` با کش TLS به‌ازای هر Endpoint، اولویت پورت `:443` لبه، صف‌های اولویت اختصاصی UDP/ICMP برای کاهش پینگ تماس به `47-69 ms`، تنظیم PMTUD برابر با `1280` در حالت غیرتودرتو / `<= 1240` در حالت تودرتو و بازگشت خودکار به `HTTP/2` روی TCP)، `TCPRecovery(0)` به‌همراه `NewReno`، تشخیص خودکار رنج `188.114.96-99.*` در WARP، ثبت‌نام زمان‌بندی‌شده `v0a4471`، انتخاب هوشمند چندمعیاره بدون سوگیری با جابه‌جایی دوسویه و کول‌داون وابسته به شبکه، و حالت یکپارچه چندکاناله `Auto (4x)`.
- **موتور Go `1.27.5` و انطباق با صفحه حافظه `16 KB` (`v2.2.0`):** هسته مشترک Go به `go 1.27.5` ارتقا یافته و هم‌ترازی سخت‌گیرانه ELF `PT_LOAD` روی `16 KB` (`0x4000`) برای تمام کتابخانه‌های نیتیو 64 بیتی اندروید (`libgojni.so`، `libconscrypt_jni.so`، `libspake2.so`) رعایت شده است.
- **اتصال مجدد فوری، اجاره‌نامه‌های Hub و بهینه‌سازی مصرف باتری (`v2.2.0`):** از اجاره‌نامه‌های یکنوای `CLOCK_BOOTTIME` با حصارکشی اپوک `WGP1 v2`، بازیابی از App-Freezer، جابه‌جایی شبکه با محافظ API 28 و تنظیمات بهینه GC در Go (`SetGCPercent(100)` و `SetMemoryLimit(96 MiB)`) استفاده می‌کند. کش‌های تلگرام (`acache`، `stickers`، `emoji`، `tcache`، `video_cache`) را حفظ می‌کند و بازه‌های پس‌زمینه آرام‌تر (`>= 180s/300s`) دارد.
- **تقویت‌کننده سرعت MTProto اندروید، پایداری محدودشده و چرخه عمر اپوک:** اندازه تکه‌های MTProto و پیش‌گرمایش موازی دیتاسنترها را متوازن می‌کند (`WgSpeedBooster` / `WgSpeedHooks`)، ماژول‌های سرعت‌دهی متعارض شخص ثالث را شناسایی می‌کند، معافیت‌های باتری و سرویس پس‌زمینه را فقط برای کلاینت‌های فعال هوک‌شده با لغو گزینشی `DEEP_APPOPS` اعمال می‌کند و ماشین‌های حالت یکنوای Connecting/Cancel/Dismiss/Reopen (`WgTunnelStateMachine` در اندروید و چرخه عمر app/tray در Wails روی ویندوز) را بدون هیچ عملیات I/O روی Main-Looper اجرا می‌کند.
- **پیوستگی Keystore، حلقه بازگشت زرهی و گزارش‌های خصوصی (`v2.2.0`):** در ویندوز فایروال پردازشی `iphlpapi`، راستی‌آزمایی Authenticode از طریق `WinVerifyTrust` (به‌همراه نرمال‌سازی امن نام‌های کوتاه `8.3` با `GetLongPathNameW`)، اعتبارنامه تصادفی RFC 1929 به‌ازای هر نصب، `ApplySelfUpdate` با قفل هندل، مرزهای خودراه‌اندازی `/RL HIGHEST` محدود به دایرکتوری‌های دارای ACL ادمین و Kill Switch امن (fail-closed) را ترکیب می‌کند. در اندروید نیز احراز هویت RFC 1929، بررسی گواهی امضای فراخواننده در `KeepaliveStatusProvider`، پیوستگی `WgKeystoreCrypto` (هرگز نام مستعار Keystore را روی خطای موقت TEE پاک نمی‌کند و جایگزین `0600` AES-256-GCM دارد)، IPC باینری `0600` از طریق `WRITE_FILE`، آینه‌های همگام‌سازی رمزنگاری‌شده با AAD از نوع `enc:m1:`، گزارش‌های کرش خصوصی JSONL با سقف `2x512KB`، Kill Switch سیاه‌چاله روی پورت `9` و خروجی رمزنگاری‌شده `.wgplus` با برچسب `IS_SENSITIVE` اعمال می‌شود.
- **به‌روزرسان‌گر اجباری با امضای دوکلیدی Ed25519 (حداقل نسخه `v2.2.1`):** فایل `update-manifest.json` امضاشده به‌صورت آفلاین، کف یکنوای `minSupportedVersion` (حداقل `v2.2.1` / `versionCode 31`) را تعیین می‌کند و با `bcprov-jdk15to18:1.87` و `conscrypt-android:2.10.0` راستی‌آزمایی می‌شود. در اندروید، به‌روزرسانی‌های Tier 3 از طریق `PackageInstaller.Session.openWrite()` بومی (بدون `FileProvider`) نصب می‌شوند و در ویندوز به‌روزرسانی درجا با قفل هندل انجام می‌شود.
- **شمارنده حداقلی و اختیاری (Opt-Out) استفاده (`v2.2.0`):** یک پینگ سازگار با Doze (`>= 4h`، پیش‌فرض `6h`، حداکثر `24h`) صرفاً با 7 فیلد و حجم `<= 512 B`، مقدار `installHash` چرخان با نسخه، بدون ذخیره هیچ آدرس IP یا هدر در کد Worker و D1، گزینه غیرفعال‌سازی تک‌لمسی در بخش Diagnostics و رفتار کاملاً fail-open می‌فرستد ([docs/PRIVACY.fa.md](docs/PRIVACY.fa.md) را ببینید).
- **موتور سنسور 24/7 و بیداری فوری `0ms` (`v2.0.3`):** نشست‌ها را از طریق rekey پیشگیرانه 115 ثانیه‌ای گرم نگه می‌دارد و هنگام آفلاین‌بودن با مصرف 0% CPU به خواب می‌رود، `tgnet` را هنگام روشن‌شدن یا بازشدن صفحه در اندروید و روشن‌شدن نمایشگر Modern Standby در ویندوز (`GUID_CONSOLE_DISPLAY_STATE`) پیش‌گرمایش می‌کند، محدودیت EcoQoS ویندوز 11 را برای تونل پس‌زمینه غیرفعال می‌کند، نمایش چشمک‌زن «Waiting for network» را روی تونل‌های گرم تاییدشده حذف می‌کند، MTU تونل‌های VPN تودرتو را به‌صورت خودکار روی `1200` سقف می‌گذارد و امکان اتصال یک‌ضربه‌ای `tg://socks` را برای کاربران بدون روت و بدون پچ فراهم می‌کند.
- **حفاظت از تماس‌های صوتی و تصویری (`v2.0.3`):** در اندروید، رله‌های محلی اختصاصی `127.0.0.1` به‌ازای هر Endpoint برای UDP/TCP در `voip_relay.go` ایجاد می‌کند که پل‌زنی STUN/TURN مبتنی بر RFC 5389/5766 (TCP به UDP) و کلون‌های پشتیبان هم‌زمان را مستقیماً درون تونل رمزنگاری‌شده با مسدودسازی P2P انجام می‌دهد. در ویندوز، آداپتور تعبیه‌شده `WireGuardPlusCalls` از نوع Wintun L3 (`v0.14.1`) بسته‌های UDP/NAT سرویس `tgcalls` را فقط برای 9 رنج IPv4 تماس تلگرام (با فیلتر کردن نویز LAN/NetBIOS) عبور می‌دهد؛ با تنظیم `Calls -> Peer-to-Peer: Nobody` داخل تلگرام دسکتاپ، حریم خصوصی کامل IP تضمین می‌شود.
- **Auto-MTU پویا و بدون تنظیم دستی (`v2.0.3`):** به‌طور امن روی `1280` (یا `1200` در حالت تودرتو درون VPN دیگر) راه‌اندازی می‌شود، MTU داخلی زنده را درجا (بین `1280..1420` هم‌تراز بر مرزهای 16 بایتی WireGuard از طریق پروب‌های ICMP با `DF=1`، با رعایت سقف `1280` در Cloudflare WARP و سربار `S4`) بدون قطع سوکت‌ها کالیبره می‌کند و هنگام جابه‌جایی Wi-Fi و دیتای موبایل، بیداری دستگاه یا قفل‌شدن TX به‌صورت خودکار دوباره تنظیم یا کاهش می‌دهد.
- **DoH رمزنگاری‌شده، DoH سفارشی و عیب‌یابی تونل:** نام دامنه Endpoint را از طریق DoH رمزنگاری‌شده (`1.1.1.1`، `1.0.0.1`، `8.8.8.8`، `9.9.9.9` یا آدرس DoH سفارشی شما) حل می‌کند و IPهای bogon/sinkhole را رد می‌کند؛ همچنین IP خروجی، کشور، تاخیر دیتاسنترهای تلگرام، `activeMtu` زنده و آمادگی UDP را بررسی می‌کند و امکان کپی مستقیم گزارش‌های ساختاریافته برای ثبت در [فرم گزارش باگ گیت‌هاب](.github/ISSUE_TEMPLATE/bug_report.yml) را می‌دهد.
- **گاوصندوق DPAPI، حالت پرتابل و پشتیبان‌گیری میان‌دستگاهی:** در ویندوز، کلیدها و اسرار با DPAPI ویندوز (`CryptProtectData`) رمزنگاری می‌شوند، فایل ZIP پرتابل تمام داده‌ها را داخل `./wgplus-data/` کنار `portable.flag` نگه می‌دارد و پشتیبان‌های `.wgplus` مبتنی بر Argon2id + AES-256-GCM با رمز عبور امکان انتقال امن تنظیمات میان کامپیوترها را فراهم می‌کنند. در اندروید، کلیدها از `AndroidKeyStore` (`AES-256-GCM`) استفاده می‌کنند و از آینه‌های همگام‌سازی عمومی حذف می‌شوند.
- **پایداری، آیکون One UI و رابط کاربری ۶ زبانه (`v2.2.1`):** بازیابی خودکار پس از Sleep/Wake (`WM_POWERBROADCAST`) و تغییر IP (`handleNetworkSwitch`) به‌همراه System Tray در ویندوز؛ پایداری بی‌صدای 24/7 در اندروید؛ آیکون برداری تطبیقی و تک‌رنگ برای Samsung One UI؛ تم‌های تیره و روشن در ۶ زبان: انگلیسی، روسی، چینی ساده‌شده و سنتی (LTR)، عربی و فارسی (RTL) همراه با انتخابگر زبان درون برنامه.

</details>

---

## نصب

### راه‌اندازی سریع ویندوز (۱ دقیقه)

نیازمند **Windows 10/11 (x64)** است (موتور WebView2 به‌طور پیش‌فرض روی Windows 10/11 نصب است).

1. فایل [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) را دانلود کنید یا [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip) را از حالت فشرده خارج کنید.
2. فایل `WireGuardPlus.exe` را اجرا کنید (تک‌فایل اجرایی، بدون نیاز به نصب دستی درایور).
3. یک سرور را با **وارد کردن فایل**، **وارد کردن QR** (تصویر یا `Ctrl+V` از کلیپ‌بورد) یا **چسباندن** اضافه کنید، یا برای ساخت سریع پروفایل مبهم‌شده روی **+ Cloudflare هوشمند** کلیک کنید و سپس دکمه **اتصال** را بزنید.
4. در پنل **کلاینت‌های تلگرام ویندوز**، کلاینت در حال اجرای خود را انتخاب کنید (Telegram Desktop، Telegram Desktop Portable، AyuGramDesktop Portable، 64Gram، Unigram یا **+ افزودن نسخه پرتابل**) و روی **اعمال پروکسی** کلیک کنید.
5. برای حفظ حریم خصوصی IP در تماس‌های صوتی و تصویری دسکتاپ، یک بار در تلگرام مسیر **Settings -> Privacy and Security -> Calls -> Peer-to-Peer** را روی **Nobody** بگذارید و سپس در WireGuard Plus روی **بررسی مسیر و تماس‌ها** کلیک کنید.

### راه‌اندازی سریع اندروید (۳ دقیقه، بدون روت یا با روت)

نیازمند **Android 5.0+** است (برای فعال‌سازی یک‌باره بی‌صدا از طریق Wireless Debugging به **Android 11+** نیاز است).

1. یکی از فایل‌های [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`)، [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) یا [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`، نسخه Universal) را دانلود کنید.
2. **بدون روت (LSPatch):** هر کلاینت پشتیبانی‌شده (**Telegram**، **Telegram Plus**، **Nagram**، **AyuGram**، **Telegraph**، **Telegram Gold**، **Telegram X**) را با [JingMatrix LSPatch](https://github.com/JingMatrix/LSPatch) در حالت **Portable** (جاسازی WireGuard Plus همراه با سایر ماژول‌ها مانند TeleVip) یا **Local** پچ کنید؛ سپس **WireGuard Plus** را نصب و باز کنید تا جفت‌سازی یک‌باره با کد 6 رقمی Wireless Debugging انجام شود.
   - **با روت (LSPosed / Vector):** ماژول **WireGuard Plus** را در مسیر **LSPosed / Vector -> Modules** فعال کنید، کلاینت(های) تلگرام خود را در محدوده (Scope) آن انتخاب کنید، تلگرام را دوباره باز کنید و برای پایداری بی‌صدا، دسترسی Root را در WireGuard Plus تایید کنید.
3. در تلگرام به مسیر **Settings -> Data and Storage -> Proxy Settings -> WireGuard** بروید، فایل `.conf`، اسکرین‌شات QR یا متن کلیپ‌بورد را وارد کنید، روی **اتصال** بزنید و **بررسی مسیر و تماس‌ها** را اجرا کنید.

مراحل کامل راه‌اندازی و عیب‌یابی در [راهنمای کاربران نهایی](docs/USER_GUIDE.fa.md) آمده است.

---

## راستی‌آزمایی ویندوز، SmartScreen و شفافیت شبکه

فایل اجرایی ویندوز را در PowerShell با [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([امضای Ed25519 `.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)) مطابقت دهید:

</div>

```powershell
Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256
```

<div dir="rtl">

- **درباره هشدارهای SmartScreen و اکتشافی Defender (`!ml`):** از آن‌جا که این پروژه به‌صورت متن‌باز و مستقل بدون گواهی تجاری پولی Authenticode منتشر می‌شود، نسخه‌های جدید ویندوز مبتنی بر Go + Wails ممکن است ابتدا پیام *«Windows protected your PC»* یا هشدار اکتشافی عمومی نشان دهند. این باینری از **هیچ بسته‌بندی UPX یا فشرده‌ساز زمان اجرا** استفاده نمی‌کند و می‌توانید آن را از سورس بسازید یا اصالت آن را از طریق SLSA در [`.github/workflows/release-windows.yml`](.github/workflows/release-windows.yml) بررسی کنید.

<details>
<summary><strong>شفافیت شبکه خروجی (تمام مقصدهای خارجی، docs/PRIVACY.fa.md را ببینید)</strong></summary>

WireGuard Plus هیچ‌گونه آنالیتیکس شخص ثالث، شبکه تبلیغاتی یا آپلود خودکار کرش بدون تایید کاربر ندارد. هر اتصال خارجی صرفاً یکی از موارد زیر است:

| هدف | مقصد | زمان اجرا |
|-----|------|-----------|
| بسته‌های تونل رمزنگاری‌شده WireGuard / AWG 1.5 | Endpoint پورت UDP همتای تنظیم‌شده در `.conf` (یا WARP) | هنگام اتصال و فعالیت تونل |
| حل رمزنگاری‌شده نام دامنه Endpoint (DoH) | `1.1.1.1`، `1.0.0.1`، `8.8.8.8`، `9.9.9.9` (یا آدرس DoH سفارشی شما) | هنگام اتصال (اگر میزبان نام دامنه باشد) |
| بررسی IP خروجی، دیتاسنتر تلگرام و آمادگی UDP | `one.one.one.one/cdn-cgi/trace`، `1.1.1.1:53` و دیتاسنترهای `1/2/4/5` تلگرام از داخل تونل | هنگام کلیک روی **بررسی مسیر و تماس‌ها** |
| ثبت‌نام ناشناس دستگاه WARP | `https://api.cloudflareclient.com/v0a4471/reg` | هنگام کلیک روی **+ Cloudflare هوشمند** |
| بررسی نسخه جدید در گیت‌هاب | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` | هنگام اجرا یا بررسی دستی آپدیت |
| گزارش‌های خطای پاک‌سازی‌شده (اختیاری / Opt-In) | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics` (پایگاه نوشتن‌محور Cloud Firestore) | دکمه دستی **ارسال گزارش به توسعه‌دهنده** یا خودکار در کرش و ناهنجاری فقط پس از تایید صریح (با محدودیت نرخ) |
| شمارنده حداقلی و ناشناس استفاده (غیرفعال‌سازی تک‌لمسی) | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping` (میزبانی شخصی روی Cloudflare Workers + D1) | پینگ تطبیقی (`>= 4h`، پیش‌فرض `6h`) مگر در صورت غیرفعال‌سازی در **عیب‌یابی**: 7 فیلد / `<= 512 B`، مقدار چرخان `installHash`، بدون ذخیره IP، کاملاً fail-open |

جزئیات کامل در [docs/PRIVACY.fa.md](docs/PRIVACY.fa.md) آمده است.

</details>

---

## ساخت از سورس

</div>

```powershell
# 1. Windows Desktop (Go 1.27.5 & Wails v2.17.1): runs Go tests + builds dist/*.exe & Portable.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

# 2. Android Engine & APK (Go + NDK + gomobile + JDK 21 + Android SDK): outputs dist/*.apk
powershell -ExecutionPolicy Bypass -File .\scripts\build-wgbridge.ps1
.\gradlew.bat testReleaseUnitTest assembleRelease
```

<div dir="rtl">

برای پیش‌نیازهای کامل، روندهای تایید اصالت و امضای نسخه انتشار (`keystore.properties`) به [راهنمای ساخت](docs/BUILD_GUIDE.md) مراجعه کنید.

---

## ساختار پروژه

</div>

```text
desktop-win/    Windows desktop app (Go + Wails v2): Win32 iphlpapi Process Guard, DPAPI vault, client dispatcher, tray & WebView2 UI
app/            Android module (Java): Xposed/LSPatch hooks, UI, Keystore crypto, QR, sovereign continuity
wgbridge-go/    Shared Go engine: wireguard-go, AmneziaWG 1.0/1.5 + WARP, gVisor netstack, SOCKS5, HTTP CONNECT, DoH, kill switch
scripts/        Reproducible build scripts for Windows (build-windows.ps1) and Android (build-wgbridge.ps1)
docs/           User guide, comparison, architecture, build guide, security model, GitHub Pages, and media assets
```

<div dir="rtl">

---

## مستندات

- [مقایسه WireGuard Plus با پروکسی‌ها و VPNهای سیستمی](docs/COMPARISON.fa.md)
- [راهنمای نصب و عیب‌یابی برای کاربران نهایی](docs/USER_GUIDE.fa.md)
- [راهنمای ساخت](docs/BUILD_GUIDE.md)
- [معماری سیستم](docs/ARCHITECTURE.md)
- [مدل امنیتی و حریم خصوصی](docs/SECURITY.fa.md)
- [فهرست تغییرات](CHANGELOG.md)
- [مشارکت و وظایف باز](CONTRIBUTING.md)
- [منشور رفتار](CODE_OF_CONDUCT.md)
- [حریم خصوصی و شفافیت](docs/PRIVACY.fa.md)
- [پرسش‌های متداول](docs/FAQ.fa.md)
- [گزارش آسیب‌پذیری‌های امنیتی](SECURITY.md)

---

## اعتبارها

ساخته‌شده بر پایه [wireguard-go](https://git.zx2c4.com/wireguard-go)، [gVisor](https://gvisor.dev)، [Wails v2](https://wails.io)، [gomobile](https://pkg.go.dev/golang.org/x/mobile)، [ZXing](https://github.com/zxing/zxing)، [gozxing](https://github.com/makiuchi-d/gozxing)، [libadb-android](https://github.com/MuntashirAkon/libadb-android)، [Conscrypt](https://conscrypt.org/) و پروتکل‌های پنهان‌سازی از [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go). هر جزء تحت مجوز اصلی خود باقی می‌ماند.

## مجوز

[MIT](LICENSE)

</div>
