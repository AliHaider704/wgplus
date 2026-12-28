/* WireGuard Plus v2.2.1 - Zero-dependency vanilla ES6 site controller */
(function () {
  'use strict';

  const VERSION = '2.2.1';
  const REPO_URL = 'https://github.com/AliHaider704/wgplus';
  const RELEASE_BASE = REPO_URL + '/releases/download/v' + VERSION;
  const DOCS_BASE = REPO_URL + '/blob/main/docs/';

  const VALID_LANGS = ['en', 'ar', 'ru', 'fa', 'zh-CN', 'zh-TW'];
  const RTL_LANGS = new Set(['ar', 'fa']);

  const DOC_SUFFIX = {
    en: '',
    ar: '.ar',
    ru: '.ru',
    fa: '.fa',
    'zh-CN': '.zh-CN',
    'zh-TW': '.zh-TW'
  };

  /* Exact byte-verified SHA-256 sums from dist/SHA256SUMS-windows.txt and dist/SHA256SUMS-android.txt */
  const RELEASES = {
    windows: {
      sumsFile: 'SHA256SUMS-windows.txt',
      assets: [
        {
          file: 'WireGuardPlus-Windows-x64.exe',
          size: '22.41 MB',
          sha256: '002e4feb325c97f723b49fead49350ed33d54f2f19a0cdbab8d519f43561ec4e'
        },
        {
          file: 'WireGuardPlus-Windows-x64-Portable.zip',
          size: '8.68 MB',
          sha256: '7bc251f500374730e201b8529d9c2f5cebd1b6f843978361bdc08e397e66900f'
        }
      ]
    },
    android: {
      sumsFile: 'SHA256SUMS-android.txt',
      assets: [
        {
          file: 'WireGuardPlus-2.2.1-arm64-v8a.apk',
          size: '7.08 MB',
          sha256: '337da23a998a456d1d389677caa9ccc5044eda4a21889f2e5a43168353b862fa'
        },
        {
          file: 'WireGuardPlus-2.2.1-armeabi-v7a.apk',
          size: '7.18 MB',
          sha256: 'eac387cea4478ba82354d1fa5930f1be2dd238b20cc6fad562fc810f9bd9d4ac'
        },
        {
          file: 'WireGuardPlus-2.2.1.apk',
          size: '13.21 MB',
          sha256: 'f21fc59282d56d385e6cee4d92be5148b2d8e8f369d4e44677306d360be819b3'
        }
      ]
    }
  };

  /* Fresh v2.2.0 UI screenshots. Append new entries here as screenshots land. */
  const SCREENS = [
    {
      id: 'win-dark',
      src: 'assets/screens/win-dark-v220.webp',
      width: 2800,
      height: 1880,
      label: {
        en: 'Windows Dark',
        ar: 'ويندوز (الوضع الداكن)',
        ru: 'Windows (тёмная тема)',
        fa: 'ویندوز (حالت تیره)',
        'zh-CN': 'Windows 深色',
        'zh-TW': 'Windows 深色'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Windows desktop interface in dark theme',
        ar: 'واجهة WireGuard Plus v2.2.0 لسطح المكتب على ويندوز بالوضع الداكن',
        ru: 'Интерфейс WireGuard Plus v2.2.0 для Windows в тёмной теме',
        fa: 'رابط کاربری دسکتاپ WireGuard Plus v2.2.0 در ویندوز با حالت تیره',
        'zh-CN': 'WireGuard Plus v2.2.0 Windows 桌面端深色界面',
        'zh-TW': 'WireGuard Plus v2.2.0 Windows 桌面版深色介面'
      },
      caption: {
        en: 'Windows desktop client in dark theme showing active tunnel status, transport controls, and Telegram client routing.',
        ar: 'تطبيق ويندوز بالوضع الداكن يعرض حالة النفق النشط وعناصر التحكم بالنقل وتوجيه عملاء تيليجرام.',
        ru: 'Клиент для Windows в тёмной теме: статус активного туннеля, выбор транспорта и маршрутизация клиентов Telegram.',
        fa: 'کلاینت دسکتاپ ویندوز در حالت تیره شامل وضعیت تونل فعال، کنترل‌های انتقال و مسیریابی کلاینت‌های تلگرام.',
        'zh-CN': 'Windows 桌面端深色界面，展示活动隧道状态、传输控制和 Telegram 客户端路由。',
        'zh-TW': 'Windows 桌面版深色介面，顯示使用中的通道狀態、傳輸設定與 Telegram 用戶端路由。'
      }
    },
    {
      id: 'win-light',
      src: 'assets/screens/win-light-v220.webp',
      width: 2800,
      height: 1880,
      label: {
        en: 'Windows Light',
        ar: 'ويندوز (الوضع الفاتح)',
        ru: 'Windows (светлая тема)',
        fa: 'ویندوز (حالت روشن)',
        'zh-CN': 'Windows 浅色',
        'zh-TW': 'Windows 淺色'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Windows desktop interface in light theme',
        ar: 'واجهة WireGuard Plus v2.2.0 لسطح المكتب على ويندوز بالوضع الفاتح',
        ru: 'Интерфейс WireGuard Plus v2.2.0 для Windows в светлой теме',
        fa: 'رابط کاربری دسکتاپ WireGuard Plus v2.2.0 در ویندوز با حالت روشن',
        'zh-CN': 'WireGuard Plus v2.2.0 Windows 桌面端浅色界面',
        'zh-TW': 'WireGuard Plus v2.2.0 Windows 桌面版淺色介面'
      },
      caption: {
        en: 'Windows desktop client in light theme with Process Guard protection, profile selector, and isolated call status.',
        ar: 'تطبيق ويندوز بالوضع الفاتح مع حماية العمليات واختيار الملف التعريفي وحالة توجيه المكالمات المعزول.',
        ru: 'Клиент для Windows в светлой теме с защитой Process Guard, выбором профиля и статусом изоляции звонков.',
        fa: 'کلاینت دسکتاپ ویندوز در حالت روشن همراه با Process Guard، انتخابگر پروفایل و وضعیت ایزوله‌سازی تماس‌ها.',
        'zh-CN': 'Windows 桌面端浅色界面，展示 Process Guard 保护、配置切换和独立通话路由状态。',
        'zh-TW': 'Windows 桌面版淺色介面，顯示 Process Guard 保護、設定檔切換與獨立通話路由狀態。'
      }
    },
    {
      id: 'win-ar',
      src: 'assets/screens/win-ar-v220.webp',
      width: 2800,
      height: 1880,
      label: {
        en: 'Windows Arabic RTL',
        ar: 'ويندوز (العربية RTL)',
        ru: 'Windows (арабский RTL)',
        fa: 'ویندوز (عربی RTL)',
        'zh-CN': 'Windows 阿拉伯语 RTL',
        'zh-TW': 'Windows 阿拉伯文 RTL'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Windows desktop interface in Arabic right-to-left layout',
        ar: 'واجهة WireGuard Plus v2.2.0 لسطح المكتب على ويندوز باللغة العربية واتجاه من اليمين لليسار',
        ru: 'Интерфейс WireGuard Plus v2.2.0 для Windows на арабском языке (RTL)',
        fa: 'رابط کاربری WireGuard Plus v2.2.0 در ویندوز به زبان عربی با چیدمان راست‌به‌چپ',
        'zh-CN': 'WireGuard Plus v2.2.0 Windows 桌面端阿拉伯语从右到左界面',
        'zh-TW': 'WireGuard Plus v2.2.0 Windows 桌面版阿拉伯文由右至左介面'
      },
      caption: {
        en: 'Native right-to-left Arabic desktop layout keeping technical identifiers, hashes, and addresses aligned left-to-right.',
        ar: 'واجهة عربية كاملة من اليمين إلى اليسار مع إبقاء المعرّفات التقنية والتجزئات والعناوين باتجاه LTR واضح.',
        ru: 'Полная поддержка арабского макета RTL с сохранением направления LTR для технических идентификаторов и адресов.',
        fa: 'چیدمان راست‌به‌چپ بومی عربی که شناسه‌های فنی، هش‌ها و نشانی‌ها را به‌صورت چپ‌به‌راست نمایش می‌دهد.',
        'zh-CN': '原生阿拉伯语 RTL 桌面布局，技术标识符、哈希和地址保持 LTR 显示。',
        'zh-TW': '原生阿拉伯文 RTL 桌面版配置，技術識別碼、雜湊與位址維持 LTR 顯示。'
      }
    },
    {
      id: 'win-ar-light',
      src: 'assets/screens/win-ar-light-v220.webp',
      width: 2800,
      height: 1880,
      label: {
        en: 'Windows Arabic Light RTL',
        ar: 'ويندوز (العربية الفاتح RTL)',
        ru: 'Windows (арабский RTL, светлая)',
        fa: 'ویندوز (عربی روشن RTL)',
        'zh-CN': 'Windows 阿拉伯语浅色 RTL',
        'zh-TW': 'Windows 阿拉伯文淺色 RTL'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Windows desktop interface in Arabic light right-to-left layout',
        ar: 'واجهة WireGuard Plus v2.2.0 لسطح المكتب على ويندوز باللغة العربية والوضع الفاتح واتجاه من اليمين إلى اليسار',
        ru: 'Интерфейс WireGuard Plus v2.2.0 для Windows на арабском языке (RTL) в светлой теме',
        fa: 'رابط کاربری دسکتاپ WireGuard Plus v2.2.0 در ویندوز به زبان عربی با حالت روشن و چیدمان راست‌به‌چپ',
        'zh-CN': 'WireGuard Plus v2.2.0 Windows 桌面端阿拉伯语浅色从右到左界面',
        'zh-TW': 'WireGuard Plus v2.2.0 Windows 桌面版阿拉伯文淺色由右至左介面'
      },
      caption: {
        en: 'Light theme native right-to-left Arabic desktop view displaying active Smart Cloudflare status, Wintun call channels, live throughput graph, and detected Telegram clients.',
        ar: 'واجهة ويندوز العربية بالوضع الفاتح واتجاه من اليمين إلى اليسار، تعرض حالة اتصال Smart Cloudflare النشط، وقنوات المكالمات عبر Wintun، ومخطط التدفق المباشر، وتطبيقات تيليجرام المكتشفة.',
        ru: 'Арабский RTL-интерфейс для Windows в светлой теме: статус активного туннеля Smart Cloudflare, каналы звонков Wintun, график скорости и найденные клиенты Telegram.',
        fa: 'نمای دسکتاپ عربی راست‌به‌چپ در حالت روشن همراه با وضعیت اتصال فعال Smart Cloudflare، کانال‌های تماس Wintun، نمودار لحظه‌ای ترافیک و کلاینت‌های شناسایی‌شده تلگرام.',
        'zh-CN': '原生阿拉伯语浅色 RTL 桌面界面，展示 Smart Cloudflare 活动状态、Wintun 通话通道、实时吞吐图表与已检测到的 Telegram 客户端。',
        'zh-TW': '原生阿拉伯文淺色 RTL 桌面版介面，顯示 Smart Cloudflare 使用中狀態、Wintun 通話通道、即時流量圖表與偵測到的 Telegram 用戶端。'
      }
    },
    {
      id: 'win-diag',
      src: 'assets/screens/win-diag-v220.webp',
      width: 2800,
      height: 1880,
      label: {
        en: 'Windows Diagnostics',
        ar: 'تشخيص ويندوز',
        ru: 'Диагностика Windows',
        fa: 'عیب‌یابی ویندوز',
        'zh-CN': 'Windows 诊断',
        'zh-TW': 'Windows 診斷'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Windows diagnostics panel',
        ar: 'لوحة التشخيص في تطبيق WireGuard Plus v2.2.0 لويندوز',
        ru: 'Панель диагностики WireGuard Plus v2.2.0 для Windows',
        fa: 'پنل عیب‌یابی WireGuard Plus v2.2.0 در ویندوز',
        'zh-CN': 'WireGuard Plus v2.2.0 Windows 诊断面板',
        'zh-TW': 'WireGuard Plus v2.2.0 Windows 診斷面板'
      },
      caption: {
        en: 'Structured route checks, handshake latency probing, and redacted log export built for bug reports.',
        ar: 'فحوصات منظّمة للمسارات وقياس زمن المصافحة وتصدير سجلات منقّاة وجاهزة لبلاغات الأعطال.',
        ru: 'Структурированная проверка маршрутов, измерение задержки рукопожатия и экспорт обезличенных журналов.',
        fa: 'بررسی ساخت‌یافته مسیرها، اندازه‌گیری تاخیر handshake و خروجی گزارش‌های پالایش‌شده برای ثبت خطا.',
        'zh-CN': '结构化路由检查、握手延迟探测和用于提交问题的脱敏日志导出。',
        'zh-TW': '結構化路由檢查、交握延遲探測與用於回報問題的去識別化記錄匯出。'
      }
    },
    {
      id: 'win-anim',
      src: 'assets/windows-demo-v220.webp',
      width: 3840,
      height: 2580,
      label: {
        en: 'Windows 4K Animated WebP Walkthrough',
        ar: 'جولة 4K متحركة لويندوز (WebP)',
        ru: '4K анимированный WebP обзор Windows',
        fa: 'مرور متحرک 4K ویندوز (WebP)',
        'zh-CN': 'Windows 4K 动态 WebP 演示',
        'zh-TW': 'Windows 4K 動態 WebP 導覽'
      },
      alt: {
        en: '4K (3840x2580) lossless animated WebP walkthrough of WireGuard Plus v2.2.0 on Windows covering dark and light themes, English and Arabic RTL layouts, and diagnostics',
        ar: 'جولة متحركة بدقة 4K (3840x2580) بصيغة WebP دون فقدان للجودة لتطبيق WireGuard Plus v2.2.0 على ويندوز تستعرض الوضعين الداكن والفاتح، والواجهتين الإنجليزية والعربية RTL، ولوحة التشخيص',
        ru: 'Анимированный 4K (3840x2580) WebP обзор без потерь WireGuard Plus v2.2.0 для Windows: тёмная и светлая темы, английский и арабский RTL-интерфейсы и диагностика',
        fa: 'مرور متحرک WebP بدون افت کیفیت با وضوح 4K (3840x2580) از WireGuard Plus v2.2.0 در ویندوز شامل حالت‌های تیره و روشن، رابط انگلیسی و عربی راست‌به‌چپ و بخش عیب‌یابی',
        'zh-CN': 'WireGuard Plus v2.2.0 Windows 端 4K (3840x2580) 无损动态 WebP 演示，涵盖深浅色主题、英语与阿拉伯语 RTL 界面及诊断面板',
        'zh-TW': 'WireGuard Plus v2.2.0 Windows 版 4K (3840x2580) 無損動態 WebP 導覽，涵蓋深淺色主題、英文與阿拉伯文 RTL 介面及診斷面板'
      },
      caption: {
        en: 'Lossless 4K (3840x2580) animated WebP walkthrough of v2.2.0 on Windows cycling through dark and light themes, English and Arabic RTL layouts, and the Diagnostics panel.',
        ar: 'عرض متحرك بدقة 4K (3840x2580) بصيغة WebP دون فقدان للجودة لإصدار v2.2.0 على ويندوز يتنقل تلقائيًا بين الوضعين الداكن والفاتح، واللغتين الإنجليزية والعربية باتجاه RTL، ولوحة التشخيص والأخطاء.',
        ru: 'Анимированный 4K (3840x2580) WebP обзор без потерь настольного клиента v2.2.0: переход между тёмной и светлой темами, английским и арабским RTL-макетами и панелью диагностики.',
        fa: 'نمایش متحرک WebP بدون افت کیفیت با وضوح 4K (3840x2580) نسخه v2.2.0 دسکتاپ شامل جابه‌جایی میان حالت‌های تیره و روشن، چیدمان انگلیسی و عربی راست‌به‌چپ و پنل عیب‌یابی.',
        'zh-CN': 'v2.2.0 桌面端 4K (3840x2580) 无损动态 WebP 演示，依次展示深色与浅色主题、英语与阿拉伯语 RTL 布局以及诊断面板。',
        'zh-TW': 'v2.2.0 桌面版 4K (3840x2580) 無損動態 WebP 導覽，依序展示深色與淺色主題、英文與阿拉伯文 RTL 版面以及診斷面板。'
      }
    },
    {
      id: 'android-dark',
      src: 'assets/screens/android-dialog-v220.webp',
      width: 1260,
      height: 2460,
      label: {
        en: 'Android In-App Dark',
        ar: 'أندرويد داخل التطبيق (داكن)',
        ru: 'Android в приложении (тёмная)',
        fa: 'اندروید درون‌برنامه‌ای (تیره)',
        'zh-CN': 'Android 应用内深色',
        'zh-TW': 'Android 應用程式內深色'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Android in-app dialog inside Telegram in dark theme',
        ar: 'نافذة WireGuard Plus v2.2.0 داخل تطبيق تيليجرام على أندرويد بالوضع الداكن',
        ru: 'Диалог WireGuard Plus v2.2.0 внутри Telegram на Android в тёмной теме',
        fa: 'پنجره درون‌برنامه‌ای WireGuard Plus v2.2.0 داخل تلگرام اندروید با حالت تیره',
        'zh-CN': 'WireGuard Plus v2.2.0 Android Telegram 应用内深色对话框',
        'zh-TW': 'WireGuard Plus v2.2.0 Android Telegram 應用程式內深色對話框'
      },
      caption: {
        en: 'In-app Android control dialog running inside Telegram with zero root and zero OS VPN slot usage.',
        ar: 'نافذة التحكم داخل تطبيق تيليجرام على أندرويد دون روت ودون استهلاك خانة VPN في النظام.',
        ru: 'Встроенное окно управления внутри Telegram на Android без root-доступа и без занятия слота VPN системы.',
        fa: 'پنجره کنترل درون‌برنامه‌ای داخل تلگرام اندروید بدون نیاز به روت و بدون اشغال جایگاه VPN سیستم‌عامل.',
        'zh-CN': '运行在 Telegram 内的 Android 控制对话框，无需 Root 且不占用系统 VPN 槽位。',
        'zh-TW': '執行於 Telegram 內的 Android 控制對話框，無需 Root 且不佔用系統 VPN 插槽。'
      }
    },
    {
      id: 'android-light',
      src: 'assets/screens/android-dialog-light-v220.webp',
      width: 1260,
      height: 2460,
      label: {
        en: 'Android In-App Light',
        ar: 'أندرويد داخل التطبيق (فاتح)',
        ru: 'Android в приложении (светлая)',
        fa: 'اندروید درون‌برنامه‌ای (روشن)',
        'zh-CN': 'Android 应用内浅色',
        'zh-TW': 'Android 應用程式內淺色'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Android in-app dialog inside Telegram in light theme',
        ar: 'نافذة WireGuard Plus v2.2.0 داخل تطبيق تيليجرام على أندرويد بالوضع الفاتح',
        ru: 'Диалог WireGuard Plus v2.2.0 внутри Telegram на Android в светлой теме',
        fa: 'پنجره درون‌برنامه‌ای WireGuard Plus v2.2.0 داخل تلگرام اندروید با حالت روشن',
        'zh-CN': 'WireGuard Plus v2.2.0 Android Telegram 应用内浅色对话框',
        'zh-TW': 'WireGuard Plus v2.2.0 Android Telegram 應用程式內淺色對話框'
      },
      caption: {
        en: 'Light theme in-app Android dialog showing profile settings, obfuscation options, and silent continuity controls.',
        ar: 'الوضع الفاتح لنافذة أندرويد داخل التطبيق مع إعدادات الملف التعريفي وخيارات التمويه والاستمرارية الصامتة.',
        ru: 'Светлая тема диалога на Android: настройки профиля, параметры обфускации и управление фоновой работой.',
        fa: 'حالت روشن پنجره اندروید درون تلگرام شامل تنظیمات پروفایل، گزینه‌های مبهم‌سازی و کنترل‌های تداوم بی‌صدا.',
        'zh-CN': 'Android 应用内浅色对话框，展示配置设置、混淆选项与静默保活控制。',
        'zh-TW': 'Android 應用程式內淺色對話框，顯示設定檔選項、混淆設定與背景持續運作控制。'
      }
    },
    {
      id: 'android-companion-dark',
      src: 'assets/screens/android-companion-dark-v220.webp',
      width: 1200,
      height: 2670,
      label: {
        en: 'Android Companion Dark',
        ar: 'التطبيق المرافق لأندرويد (داكن)',
        ru: 'Компаньон Android (тёмная)',
        fa: 'برنامه همراه اندروید (تیره)',
        'zh-CN': 'Android 配套应用深色',
        'zh-TW': 'Android 隨附應用程式深色'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Android Companion app in dark theme captured on Xiaomi 14 (houji, Android 15)',
        ar: 'التطبيق المرافق WireGuard Plus v2.2.0 على أندرويد بالوضع الداكن ملتقط من جهاز Xiaomi 14 (houji، أندرويد 15)',
        ru: 'Приложение-компаньон WireGuard Plus v2.2.0 на Android в тёмной теме, снимок с Xiaomi 14 (houji, Android 15)',
        fa: 'برنامه همراه WireGuard Plus v2.2.0 در اندروید با حالت تیره، ثبت‌شده روی گوشی Xiaomi 14 (houji، اندروید 15)',
        'zh-CN': 'WireGuard Plus v2.2.0 Android 配套应用深色界面，实拍自 Xiaomi 14 (houji, Android 15)',
        'zh-TW': 'WireGuard Plus v2.2.0 Android 隨附應用程式深色介面，擷取自 Xiaomi 14 (houji, Android 15)'
      },
      caption: {
        en: 'Android Companion app in dark theme with 1-Tap Smart Cloudflare, readiness checklist, and 24/7 battery prompt. Captured on real Xiaomi 14 (houji, Android 15 / API 35).',
        ar: 'التطبيق المرافق على أندرويد بالوضع الداكن مع زر الاتصال الذكي الفوري وقائمة الجاهزية وإلغاء تقييد البطارية. ملتقط من جهاز Xiaomi 14 حقيقي (houji، أندرويد 15 / API 35).',
        ru: 'Приложение-компаньон на Android в тёмной теме: кнопка 1-Tap Smart Cloudflare, проверка готовности и настройка батареи. Снято на реальном Xiaomi 14 (houji, Android 15 / API 35).',
        fa: 'برنامه همراه اندروید در حالت تیره شامل دکمه 1-Tap Smart Cloudflare، فهرست آمادگی و لغو محدودیت باتری برای فعالیت دائمی. ثبت‌شده روی گوشی واقعی Xiaomi 14 (houji، اندروید 15 / API 35).',
        'zh-CN': 'Android 配套应用深色界面，含 1-Tap Smart Cloudflare、就绪检查清单与允许后台无限制耗电（24/7）引导。实机采集自 Xiaomi 14 (houji, Android 15 / API 35)。',
        'zh-TW': 'Android 隨附應用程式深色介面，提供 1-Tap Smart Cloudflare、就緒檢查清單與允許背景無限制電池用量（24/7）引導。實機擷取自 Xiaomi 14 (houji, Android 15 / API 35)。'
      }
    },
    {
      id: 'android-companion-light',
      src: 'assets/screens/android-companion-light-v220.webp',
      width: 1200,
      height: 2670,
      label: {
        en: 'Android Companion Light',
        ar: 'التطبيق المرافق لأندرويد (فاتح)',
        ru: 'Компаньон Android (светлая)',
        fa: 'برنامه همراه اندروید (روشن)',
        'zh-CN': 'Android 配套应用浅色',
        'zh-TW': 'Android 隨附應用程式淺色'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Android Companion app in light theme captured on Xiaomi 14 (houji, Android 15)',
        ar: 'التطبيق المرافق WireGuard Plus v2.2.0 على أندرويد بالوضع الفاتح ملتقط من جهاز Xiaomi 14 (houji، أندرويد 15)',
        ru: 'Приложение-компаньон WireGuard Plus v2.2.0 на Android в светлой теме, снимок с Xiaomi 14 (houji, Android 15)',
        fa: 'برنامه همراه WireGuard Plus v2.2.0 در اندروید با حالت روشن، ثبت‌شده روی گوشی Xiaomi 14 (houji، اندروید 15)',
        'zh-CN': 'WireGuard Plus v2.2.0 Android 配套应用浅色界面，实拍自 Xiaomi 14 (houji, Android 15)',
        'zh-TW': 'WireGuard Plus v2.2.0 Android 隨附應用程式淺色介面，擷取自 Xiaomi 14 (houji, Android 15)'
      },
      caption: {
        en: 'Light theme Companion screen showing profile management, LSPosed or LSPatch scope status, and the 4-step setup guide. Captured on real Xiaomi 14 (houji, Android 15 / API 35).',
        ar: 'الوضع الفاتح للتطبيق المرافق يعرض إدارة الخوادم وحالة التفعيل عبر LSPosed أو LSPatch ودليل الإعداد المكوّن من 4 خطوات. ملتقط من جهاز Xiaomi 14 حقيقي (houji، أندرويد 15 / API 35).',
        ru: 'Светлая тема компаньона: Управление профилями и импорт, статус LSPosed/LSPatch и пошаговое руководство из 4 шагов. Снято на реальном Xiaomi 14 (houji, Android 15 / API 35).',
        fa: 'حالت روشن برنامه همراه شامل مدیریت سرورها یا واردکردن فایل، وضعیت فعال‌سازی LSPosed/LSPatch و راهنمای 4 مرحله‌ای راه‌اندازی. ثبت‌شده روی گوشی واقعی Xiaomi 14 (houji، اندروید 15 / API 35).',
        'zh-CN': '浅色配套应用界面，展示管理配置或导入文件、LSPosed/LSPatch 作用域状态与 4 步配置指南。实机采集自 Xiaomi 14 (houji, Android 15 / API 35)。',
        'zh-TW': '淺色隨附應用程式介面，顯示管理設定檔或匯入檔案、LSPosed/LSPatch 範圍狀態與 4 步驟設定指引。實機擷取自 Xiaomi 14 (houji, Android 15 / API 35)。'
      }
    },
    {
      id: 'android-companion-ar',
      src: 'assets/screens/android-companion-ar-v220.webp',
      width: 1200,
      height: 2670,
      label: {
        en: 'Android Companion Arabic RTL',
        ar: 'التطبيق المرافق (العربية RTL)',
        ru: 'Компаньон Android (арабский RTL)',
        fa: 'برنامه همراه اندروید (عربی RTL)',
        'zh-CN': 'Android 配套应用阿拉伯语 RTL',
        'zh-TW': 'Android 隨附應用程式阿拉伯文 RTL'
      },
      alt: {
        en: 'WireGuard Plus v2.2.0 Android Companion app in Arabic RTL layout captured on Xiaomi 14 (houji, Android 15)',
        ar: 'التطبيق المرافق WireGuard Plus v2.2.0 على أندرويد باللغة العربية واتجاه RTL ملتقط من جهاز Xiaomi 14 (houji، أندرويد 15)',
        ru: 'Приложение-компаньон WireGuard Plus v2.2.0 на Android с арабским RTL-интерфейсом, снимок с Xiaomi 14 (houji, Android 15)',
        fa: 'برنامه همراه WireGuard Plus v2.2.0 در اندروید با چیدمان راست‌به‌چپ عربی، ثبت‌شده روی گوشی Xiaomi 14 (houji، اندروید 15)',
        'zh-CN': 'WireGuard Plus v2.2.0 Android 配套应用阿拉伯语 RTL 界面，实拍自 Xiaomi 14 (houji, Android 15)',
        'zh-TW': 'WireGuard Plus v2.2.0 Android 隨附應用程式阿拉伯文 RTL 介面，擷取自 Xiaomi 14 (houji, Android 15)'
      },
      caption: {
        en: 'Native Arabic RTL Companion view with instant Cloudflare setup, readiness steps, 24/7 battery opt-out, and cache cleanup. Captured on real Xiaomi 14 (houji, Android 15 / API 35).',
        ar: 'واجهة التطبيق المرافق العربية الكاملة (نفق وايرجارد بلس) مع اتصال ذكي فوري: Cloudflare، وحالة الجاهزية والتشغيل، وتنظيف كاش جميع نسخ تيليجرام. ملتقط من جهاز Xiaomi 14 حقيقي (houji، أندرويد 15 / API 35).',
        ru: 'Нативный арабский RTL-интерфейс компаньона: быстрая настройка Cloudflare, шаги готовности, настройка батареи и очистка кэша. Снято на реальном Xiaomi 14 (houji, Android 15 / API 35).',
        fa: 'نمای راست‌به‌چپ عربی برنامه همراه با راه‌اندازی فوری Cloudflare، مراحل آمادگی، تنظیم باتری 24/7 و پاک‌سازی کش تلگرام. ثبت‌شده روی گوشی واقعی Xiaomi 14 (houji، اندروید 15 / API 35).',
        'zh-CN': '原生阿拉伯语 RTL 配套应用界面，包含 Cloudflare 一键连接、就绪步骤、24/7 电池豁免与缓存清理。实机采集自 Xiaomi 14 (houji, Android 15 / API 35)。',
        'zh-TW': '原生阿拉伯文 RTL 隨附應用程式介面，包含 Cloudflare 一鍵連線、就緒步驟、24/7 電池豁免與快取清理。實機擷取自 Xiaomi 14 (houji, Android 15 / API 35)。'
      }
    }
  ];

  const PROTOCOLS = {
    SMART_AUTO: {
      mtu: '1180 (MASQUE) / 1200 (nested VPN) / 1280..1420 (AWG)',
      en: {
        transport: 'Dynamic probe across WireGuard/WARP and MASQUE candidates',
        obfuscation: 'Switches automatically between AmneziaWG/QUIC mimicry and HTTP/3 or HTTP/2 CONNECT-IP',
        fallback: 'WARP port rotation (2408 -> 4500 -> 500 -> 1701), then MASQUE_H3 to MASQUE_H2',
        bestFor: 'Default choice when moving between Wi-Fi, mobile data, and restricted networks'
      },
      ar: {
        transport: 'فحص تلقائي بين مرشّحي WireGuard/WARP و MASQUE واختيار الأسرع',
        obfuscation: 'يبدّل تلقائيًا بين تمويه AmneziaWG/QUIC ونفق HTTP/3 أو HTTP/2 CONNECT-IP',
        fallback: 'تدوير منافذ WARP \u2066(2408 -> 4500 -> 500 -> 1701)\u2069، ثم الانتقال من \u2066MASQUE_H3\u2069 إلى \u2066MASQUE_H2\u2069',
        bestFor: 'الوضع الافتراضي الأنسب عند التنقّل بين Wi-Fi وبيانات الهاتف والشبكات المقيّدة'
      },
      ru: {
        transport: 'Динамический выбор между WireGuard/WARP и кандидатами MASQUE по задержке',
        obfuscation: 'Автоматически переключается между обфускацией AmneziaWG/QUIC и HTTP/3 или HTTP/2 CONNECT-IP',
        fallback: 'Ротация портов WARP (2408 -> 4500 -> 500 -> 1701), затем переход с MASQUE_H3 на MASQUE_H2',
        bestFor: 'Режим по умолчанию при переключении между Wi-Fi, мобильной сетью и ограниченными сетями'
      },
      fa: {
        transport: 'سنجش پویا میان گزینه‌های WireGuard/WARP و MASQUE و انتخاب سریع‌ترین مسیر',
        obfuscation: 'جابه‌جایی خودکار میان مبهم‌سازی AmneziaWG/QUIC و تونل HTTP/3 یا HTTP/2 CONNECT-IP',
        fallback: 'چرخش پورت‌های WARP \u2066(2408 -> 4500 -> 500 -> 1701)\u2069 و سپس جابه‌جایی از \u2066MASQUE_H3\u2069 به \u2066MASQUE_H2\u2069',
        bestFor: 'گزینه پیش‌فرض برای جابه‌جایی میان Wi-Fi، اینترنت همراه و شبکه‌های محدودشده'
      },
      'zh-CN': {
        transport: '动态探测 WireGuard/WARP 与 MASQUE 候选线路并择优选取',
        obfuscation: '在 AmneziaWG/QUIC 伪装与 HTTP/3 或 HTTP/2 CONNECT-IP 之间自动切换',
        fallback: 'WARP 端口轮换 (2408 -> 4500 -> 500 -> 1701)，随后从 MASQUE_H3 回落到 MASQUE_H2',
        bestFor: '在 Wi-Fi、移动数据与受限网络之间频繁切换时的默认模式'
      },
      'zh-TW': {
        transport: '動態探測 WireGuard/WARP 與 MASQUE 候選連線並擇優選取',
        obfuscation: '在 AmneziaWG/QUIC 偽裝與 HTTP/3 或 HTTP/2 CONNECT-IP 之間自動切換',
        fallback: 'WARP 連接埠輪替 (2408 -> 4500 -> 500 -> 1701)，再由 MASQUE_H3 回退至 MASQUE_H2',
        bestFor: '在 Wi-Fi、行動網路與受限網路間切換時的預設模式'
      }
    },
    MASQUE_H3: {
      mtu: '1180',
      en: {
        transport: 'HTTP/3 CONNECT-IP over QUIC (UDP 443)',
        obfuscation: 'Blends Telegram IP packets into standard QUIC/TLS 1.3 web traffic',
        fallback: 'Automatic downgrade to MASQUE_H2 over TCP/TLS 443 when UDP/QUIC is throttled or blocked',
        bestFor: 'Networks that block WireGuard UDP signatures but still allow HTTPS/QUIC traffic'
      },
      ar: {
        transport: 'بروتوكول HTTP/3 CONNECT-IP عبر QUIC (UDP 443)',
        obfuscation: 'يدمج حزم تيليجرام داخل حركة ويب QUIC/TLS 1.3 قياسية',
        fallback: 'ينخفض تلقائيًا إلى MASQUE_H2 عبر TCP/TLS 443 عند تقييد أو حجب UDP/QUIC',
        bestFor: 'الشبكات التي تحجب بصمة WireGuard UDP وتسمح بحركة HTTPS/QUIC'
      },
      ru: {
        transport: 'HTTP/3 CONNECT-IP поверх QUIC (UDP 443)',
        obfuscation: 'Маскирует IP-пакеты Telegram под стандартный веб-трафик QUIC/TLS 1.3',
        fallback: 'Автоматический переход на MASQUE_H2 поверх TCP/TLS 443 при блокировке или ограничении UDP/QUIC',
        bestFor: 'Сети, где сигнатуры WireGuard UDP блокируются, но HTTPS/QUIC остаётся доступным'
      },
      fa: {
        transport: 'پروتکل HTTP/3 CONNECT-IP روی QUIC (UDP 443)',
        obfuscation: 'بسته‌های IP تلگرام را در قالب ترافیک استاندارد وب QUIC/TLS 1.3 عبور می‌دهد',
        fallback: 'کاهش خودکار به MASQUE_H2 روی TCP/TLS 443 در صورت محدود شدن یا مسدود بودن UDP/QUIC',
        bestFor: 'شبکه‌هایی که الگوی WireGuard UDP را مسدود می‌کنند اما HTTPS/QUIC باز است'
      },
      'zh-CN': {
        transport: '基于 QUIC (UDP 443) 的 HTTP/3 CONNECT-IP',
        obfuscation: '将 Telegram IP 数据包融入标准 QUIC/TLS 1.3 网页流量',
        fallback: '当 UDP/QUIC 被限速或封锁时自动切换到 TCP/TLS 443 的 MASQUE_H2',
        bestFor: '封锁 WireGuard UDP 特征但仍放行 HTTPS/QUIC 流量的网络'
      },
      'zh-TW': {
        transport: '透過 QUIC (UDP 443) 的 HTTP/3 CONNECT-IP',
        obfuscation: '將 Telegram IP 封包融入標準 QUIC/TLS 1.3 網頁流量',
        fallback: '當 UDP/QUIC 被限速或封鎖時自動切換至 TCP/TLS 443 的 MASQUE_H2',
        bestFor: '封鎖 WireGuard UDP 特徵但仍允許 HTTPS/QUIC 流量的網路'
      }
    },
    MASQUE_H2: {
      mtu: '1180',
      en: {
        transport: 'HTTP/2 CONNECT-IP over TLS/TCP 443',
        obfuscation: 'Standard HTTPS/TLS 1.3 framing with zero UDP requirement',
        fallback: 'Probes QUIC periodically and recovers to MASQUE_H3 when UDP becomes reachable again',
        bestFor: 'Strict corporate, hotel, or ISP networks that drop all outbound UDP'
      },
      ar: {
        transport: 'بروتوكول HTTP/2 CONNECT-IP عبر TLS/TCP 443',
        obfuscation: 'تأطير HTTPS/TLS 1.3 قياسي دون أي حاجة لبروتوكول UDP',
        fallback: 'يفحص QUIC دوريًا ويعود تلقائيًا إلى MASQUE_H3 عند عودة عمل UDP',
        bestFor: 'شبكات الشركات أو الفنادق أو مزودي الخدمة التي تحجب جميع اتصالات UDP الصادرة'
      },
      ru: {
        transport: 'HTTP/2 CONNECT-IP поверх TLS/TCP 443',
        obfuscation: 'Стандартная инкапсуляция HTTPS/TLS 1.3 без необходимости в UDP',
        fallback: 'Периодически проверяет QUIC и возвращается на MASQUE_H3, когда UDP снова доступен',
        bestFor: 'Строгие корпоративные, гостиничные или операторские сети, блокирующие весь исходящий UDP'
      },
      fa: {
        transport: 'پروتکل HTTP/2 CONNECT-IP روی TLS/TCP 443',
        obfuscation: 'قالب‌بندی استاندارد HTTPS/TLS 1.3 بدون هیچ نیازی به UDP',
        fallback: 'به‌صورت دوره‌ای QUIC را بررسی می‌کند و با باز شدن UDP به MASQUE_H3 برمی‌گردد',
        bestFor: 'شبکه‌های سازمانی، هتل‌ها یا اپراتورهایی که تمام ترافیک خروجی UDP را مسدود می‌کنند'
      },
      'zh-CN': {
        transport: '基于 TLS/TCP 443 的 HTTP/2 CONNECT-IP',
        obfuscation: '标准 HTTPS/TLS 1.3 封装，不依赖任何 UDP',
        fallback: '定期探测 QUIC，在 UDP 恢复可用后自动切回 MASQUE_H3',
        bestFor: '丢弃所有出站 UDP 流量的严格企业、酒店或运营商网络'
      },
      'zh-TW': {
        transport: '透過 TLS/TCP 443 的 HTTP/2 CONNECT-IP',
        obfuscation: '標準 HTTPS/TLS 1.3 封裝，不依賴任何 UDP',
        fallback: '定期探測 QUIC，於 UDP 恢復連線後自動切回 MASQUE_H3',
        bestFor: '丟棄所有連出 UDP 流量的嚴格企業、飯店或電信商網路'
      }
    },
    WARP_AWG: {
      mtu: '1200 (nested VPN) / 1280..1420 (direct)',
      en: {
        transport: 'WireGuard UDP with Cloudflare WARP 3-byte Reserved header stamping',
        obfuscation: 'AmneziaWG 1.0/1.5 (Jc/Jmin/Jmax junk, S1-S4 padding, H1-H4 headers, I1-I5 QUIC mimicry)',
        fallback: 'Rotates WARP ports (2408 -> 4500 -> 500 -> 1701); escalates to MASQUE in SMART_AUTO',
        bestFor: 'Lowest handshake overhead and highest throughput where UDP passes cleanly'
      },
      ar: {
        transport: 'WireGuard عبر UDP مع ختم ترويسة WARP Reserved بثلاثة بايتات',
        obfuscation: 'AmneziaWG 1.0/1.5 (حزم Jc/Jmin/Jmax، حشو S1-S4، ترويسات H1-H4، تمويه I1-I5 QUIC)',
        fallback: 'يدوّر منافذ WARP \u2066(2408 -> 4500 -> 500 -> 1701)\u2069، ويصعّد إلى \u2066MASQUE\u2069 ضمن \u2066SMART_AUTO\u2069',
        bestFor: 'أقل زمن استجابة وأعلى سرعة نقل عندما يمر UDP بسلاسة'
      },
      ru: {
        transport: 'WireGuard UDP со штампом 3-байтового заголовка Cloudflare WARP Reserved',
        obfuscation: 'AmneziaWG 1.0/1.5 (Jc/Jmin/Jmax, отступы S1-S4, заголовки H1-H4, имитация QUIC I1-I5)',
        fallback: 'Ротация портов WARP (2408 -> 4500 -> 500 -> 1701); переход на MASQUE в режиме SMART_AUTO',
        bestFor: 'Минимальная задержка рукопожатия и максимальная скорость там, где UDP проходит свободно'
      },
      fa: {
        transport: 'WireGuard UDP همراه با درج سربرگ سه‌بایتی Cloudflare WARP Reserved',
        obfuscation: 'AmneziaWG 1.0/1.5 (بسته‌های Jc/Jmin/Jmax، پدینگ S1-S4، سربرگ‌های H1-H4 و شبیه‌سازی I1-I5 QUIC)',
        fallback: 'چرخش پورت‌های WARP \u2066(2408 -> 4500 -> 500 -> 1701)\u2069 و ارتقا به \u2066MASQUE\u2069 در حالت \u2066SMART_AUTO\u2069',
        bestFor: 'کمترین سربار handshake و بیشترین سرعت در شبکه‌هایی که UDP بدون مشکل عبور می‌کند'
      },
      'zh-CN': {
        transport: 'WireGuard UDP，附带 Cloudflare WARP 3 字节 Reserved 头标记',
        obfuscation: 'AmneziaWG 1.0/1.5（Jc/Jmin/Jmax 垃圾包、S1-S4 填充、H1-H4 头混淆、I1-I5 QUIC 拟态）',
        fallback: '轮换 WARP 端口 (2408 -> 4500 -> 500 -> 1701)；在 SMART_AUTO 下可升至 MASQUE',
        bestFor: 'UDP 可顺畅通行的网络，获得最低握手开销和最高吞吐'
      },
      'zh-TW': {
        transport: 'WireGuard UDP，附帶 Cloudflare WARP 3 位元組 Reserved 標頭標記',
        obfuscation: 'AmneziaWG 1.0/1.5（Jc/Jmin/Jmax 雜訊封包、S1-S4 填充、H1-H4 標頭混淆、I1-I5 QUIC 擬態）',
        fallback: '輪替 WARP 連接埠 (2408 -> 4500 -> 500 -> 1701)；在 SMART_AUTO 下可切換至 MASQUE',
        bestFor: 'UDP 可順暢通行的網路，提供最低交握負擔與最高頻寬效能'
      }
    }
  };

  const I18N = {
    en: {
      pageTitle: 'WireGuard Plus v2.2.1 - WireGuard, AmneziaWG & MASQUE for Telegram',
      skipToMain: 'Skip to main content',
      languageLabel: 'Language',
      themeDark: 'Dark',
      themeLight: 'Light',
      themeToggleAria: 'Switch color theme',
      githubLink: 'GitHub',
      heroTitle: 'Encrypted tunnel for Telegram only',
      heroLead: 'Shared userspace WireGuard, AmneziaWG 1.5, and MASQUE core for Windows and Android. Your browser, games, Tailscale, and corporate VPN stay untouched while Telegram chats and calls run through the tunnel.',
      metricRootLabel: 'Android Root',
      metricRootValue: '0 Root',
      metricVpnLabel: 'OS VPN Slot',
      metricVpnValue: '0 VPN Slot',
      metricVoipLabel: 'Call Routing',
      metricVoipValue: '9 VoIP CIDRs',
      metricElfLabel: 'Android ELF',
      metricElfValue: '16 KB ELF',
      downloadTitle: 'Download v2.2.1',
      detectedNote: 'Verified release assets',
      detectedWindows: 'Detected Windows',
      detectedAndroid: 'Detected Android',
      winExeLabel: 'Windows x64 Installer / App',
      winZipLabel: 'Windows x64 Portable',
      apkArm64Label: 'Android ARM64 (recommended)',
      apkArmv7Label: 'Android ARMv7 (32-bit)',
      apkUniversalLabel: 'Android Universal',
      downloadBtn: 'Download',
      copyHashBtn: 'Copy SHA-256',
      copiedBtn: 'Copied',
      copyFailedBtn: 'Copy failed',
      copiedLive: 'SHA-256 checksum copied to clipboard.',
      verifyLinksTitle: 'Offline Ed25519 verification:',
      routingTitle: 'Split-tunnel routing and transport modes',
      routingLead: 'Inspect how each transport carries Telegram traffic while direct OS traffic bypasses the tunnel.',
      archAlt: 'WireGuard Plus split-tunnel routing schematic showing Telegram routed through the encrypted tunnel while other apps stay direct',
      specTransport: 'Transport',
      specObfuscation: 'DPI and obfuscation',
      specMtu: 'MTU ceiling',
      specFallback: 'Fallback path',
      specBestFor: 'Best for',
      galleryTitle: 'v2.2.0 interface screenshots',
      galleryLead: 'Captured directly from the Windows desktop client, the Android Companion app (Xiaomi 14, Android 15), and the Android in-app module dialog.',
      galleryZoomBtn: 'Full size',
      galleryZoomAria: 'Open full-resolution screenshot',
      lightboxAria: 'Full-resolution screenshot viewer',
      lightboxClose: 'Close',
      lightboxCloseAria: 'Close full-resolution preview',
      featuresTitle: 'Core engineering guarantees',
      feat1Title: 'Isolated per-app tunnel and VoIP',
      feat1Body: "Chats and media travel over loopback SOCKS5 (127.0.0.1) backed by wireguard-go and gVisor netstack. Windows voice and video calls route only Telegram's 9 IPv4 CIDRs through an embedded WireGuardPlusCalls Wintun adapter, while Android runs local UDP/TCP VoIP relays without touching VpnService.",
      feat2Title: 'Multi-client Windows and portable mode',
      feat2Body: 'Detects Telegram Desktop, Telegram Portable, AyuGramDesktop, 64Gram, Forkgram, and Microsoft Store Unigram. The portable ZIP keeps state inside ./wgplus-data/ with DPAPI-encrypted secrets and zero AppData writes.',
      feat3Title: 'Verified loopback security and backups',
      feat3Body: 'Windows checks local callers via iphlpapi and Authenticode WinVerifyTrust with per-install RFC 1929 auth. Android enforces caller signing-cert approval, Keystore AES-GCM encryption, and password-protected .wgplus backups.',
      feat4Title: 'Offline Ed25519 updates and opt-out counter',
      feat4Body: 'Full 6-language UI (English, Arabic, Russian, Persian, Simplified & Traditional Chinese; RTL for Arabic & Persian). Release manifests and SHA-256 lists carry offline dual-key Ed25519 signatures (mandatory v2.2.1 minimum). The optional install counter sends a minimal 7-field payload with a version-rotating hash and one-tap opt-out, with zero advertising or user tracking.',
      officialTitle: 'Official sources only',
      officialBody: 'Download WireGuard Plus only from GitHub Releases or the official Telegram channel @wgplus_official, and verify checksums against the offline Ed25519 .sig files before installing.',
      docsTitle: 'Documentation',
      docUserGuide: 'User Guide',
      docComparison: 'Comparison',
      docPrivacy: 'Privacy',
      docSecurity: 'Security',
      docFaq: 'FAQ',
      docLicense: 'MIT License',
      docCoc: 'Code of Conduct'
    },
    ar: {
      pageTitle: 'WireGuard Plus v2.2.1 - نفق WireGuard و AmneziaWG و MASQUE لتيليجرام',
      skipToMain: 'تجاوز إلى المحتوى الرئيسي',
      languageLabel: 'اللغة',
      themeDark: 'داكن',
      themeLight: 'فاتح',
      themeToggleAria: 'تبديل المظهر',
      githubLink: 'GitHub',
      heroTitle: 'نفق مشفّر لتيليجرام وحده',
      heroLead: 'نواة مشتركة في مساحة المستخدم تدعم WireGuard و AmneziaWG 1.5 و MASQUE على ويندوز وأندرويد. يبقى المتصفح والألعاب و Tailscale وشبكات VPN الأخرى خارج النفق بينما تمر محادثات ومكالمات تيليجرام داخل النفق المشفّر.',
      metricRootLabel: 'صلاحيات الجذر',
      metricRootValue: '0 Root',
      metricVpnLabel: 'خانة VPN بالنظام',
      metricVpnValue: '0 VPN Slot',
      metricVoipLabel: 'توجيه المكالمات',
      metricVoipValue: '9 VoIP CIDRs',
      metricElfLabel: 'محاذاة أندرويد',
      metricElfValue: '16 KB ELF',
      downloadTitle: 'تنزيل v2.2.1',
      detectedNote: 'ملفات إصدار موثّقة',
      detectedWindows: 'تم التعرّف على ويندوز',
      detectedAndroid: 'تم التعرّف على أندرويد',
      winExeLabel: 'ملف ويندوز x64 التنفيذي',
      winZipLabel: 'نسخة ويندوز x64 المحمولة',
      apkArm64Label: 'أندرويد ARM64 (موصى به)',
      apkArmv7Label: 'أندرويد ARMv7 (32 بت)',
      apkUniversalLabel: 'أندرويد شامل (Universal)',
      downloadBtn: 'تنزيل',
      copyHashBtn: 'نسخ SHA-256',
      copiedBtn: 'تم النسخ',
      copyFailedBtn: 'فشل النسخ',
      copiedLive: 'تم نسخ تجزئة SHA-256 إلى الحافظة.',
      verifyLinksTitle: 'التحقق غير المتصل بتوقيع Ed25519:',
      routingTitle: 'توجيه النفق المقسّم وأوضاع النقل',
      routingLead: 'تعرّف على كيفية نقل كل بروتوكول لحركة تيليجرام بينما تبقى بقية تطبيقات النظام مباشرة خارج النفق.',
      archAlt: 'مخطط التوجيه المقسّم في WireGuard Plus حيث يمر تيليجرام عبر النفق المشفّر وتبقى بقية التطبيقات مباشرة',
      specTransport: 'النقل',
      specObfuscation: 'تجاوز DPI والتمويه',
      specMtu: 'الحد الأعلى لـ MTU',
      specFallback: 'مسار التراجع',
      specBestFor: 'الأنسب لـ',
      galleryTitle: 'لقطات واجهة v2.2.0',
      galleryLead: 'مأخوذة مباشرةً من تطبيق ويندوز لسطح المكتب والتطبيق المصاحب على أندرويد (Xiaomi 14، أندرويد 15) ونافذة الوحدة داخل تيليجرام.',
      galleryZoomBtn: 'الحجم الكامل',
      galleryZoomAria: 'فتح اللقطة بالدقة الكاملة',
      lightboxAria: 'عارض اللقطات بالدقة الكاملة',
      lightboxClose: 'إغلاق',
      lightboxCloseAria: 'إغلاق المعاينة بالدقة الكاملة',
      featuresTitle: 'الضمانات الهندسية الأساسية',
      feat1Title: 'عزل النفق والمكالمات لتطبيق تيليجرام',
      feat1Body: 'تمر الدردشات والوسائط عبر SOCKS5 محليًا (127.0.0.1) مدعوم بـ wireguard-go و gVisor netstack. في ويندوز تُوجّه مكالمات الصوت والفيديو عبر محوّل Wintun المضمّن WireGuardPlusCalls إلى نطاقات تيليجرام التسعة فقط (IPv4 CIDRs)، بينما يشغّل أندرويد مرحّلات VoIP محلية دون المساس بخانة VpnService.',
      feat2Title: 'دعم متعدد العملاء ووضع محمول لويندوز',
      feat2Body: 'يتعرّف تلقائيًا على Telegram Desktop و Telegram Portable و AyuGramDesktop و 64Gram و Forkgram و Unigram. تحتفظ النسخة المحمولة بجميع البيانات داخل ./wgplus-data/ بتشفير DPAPI ودون أي كتابة في AppData.',
      feat3Title: 'أمان الحلقة المحلية والنسخ الاحتياطي',
      feat3Body: 'يتحقق ويندوز من البرامج المحلية عبر iphlpapi وتوقيع WinVerifyTrust مع مصادقة RFC 1929 لكل تثبيت. يفرض أندرويد الموافقة الصريحة على شهادة توقيع المتصل وتشفير Keystore AES-GCM ونسخ .wgplus محمية بكلمة مرور.',
      feat4Title: 'تحديثات Ed25519 غير متصلة وعدّاد اختياري',
      feat4Body: 'واجهة كاملة بست لغات (الإنجليزية، العربية، الروسية، الفارسية، الصينية المبسطة والتقليدية، مع دعم RTL للعربية والفارسية). تحمل قوائم التحديث وملفات SHA-256 تواقيع Ed25519 مزدوجة غير متصلة (حد أدنى إلزامي v2.2.1). يرسل عدّاد التثبيت الاختياري حمولة صغيرة من 7 حقول فقط بتجزئة متغيّرة مع كل إصدار وخيار إيقاف بنقرة واحدة، ودون أي إعلانات أو تتبّع.',
      officialTitle: 'المصادر الرسمية فقط',
      officialBody: 'نزّل WireGuard Plus حصرًا من إصدارات GitHub أو قناة تيليجرام الرسمية @wgplus_official، وتحقق من التجزئات مقابل ملفات التوقيع .sig بتقنية Ed25519 قبل التثبيت.',
      docsTitle: 'الوثائق',
      docUserGuide: 'دليل المستخدم',
      docComparison: 'المقارنة',
      docPrivacy: 'الخصوصية',
      docSecurity: 'الأمان',
      docFaq: 'الأسئلة الشائعة',
      docLicense: 'رخصة MIT',
      docCoc: 'مدونة السلوك'
    },
    ru: {
      pageTitle: 'WireGuard Plus v2.2.1 - WireGuard, AmneziaWG и MASQUE для Telegram',
      skipToMain: 'Перейти к основному содержимому',
      languageLabel: 'Язык',
      themeDark: 'Тёмная',
      themeLight: 'Светлая',
      themeToggleAria: 'Переключить тему оформления',
      githubLink: 'GitHub',
      heroTitle: 'Шифрованный туннель только для Telegram',
      heroLead: 'Общее пользовательское ядро WireGuard, AmneziaWG 1.5 и MASQUE для Windows и Android. Браузер, игры, Tailscale и корпоративный VPN не затрагиваются, а переписка и звонки Telegram идут через туннель.',
      metricRootLabel: 'Root на Android',
      metricRootValue: '0 Root',
      metricVpnLabel: 'Слот VPN системы',
      metricVpnValue: '0 VPN Slot',
      metricVoipLabel: 'Маршрутизация звонков',
      metricVoipValue: '9 VoIP CIDRs',
      metricElfLabel: 'Выравнивание Android',
      metricElfValue: '16 KB ELF',
      downloadTitle: 'Скачать v2.2.1',
      detectedNote: 'Проверенные файлы релиза',
      detectedWindows: 'Определена Windows',
      detectedAndroid: 'Определён Android',
      winExeLabel: 'Windows x64 (приложение)',
      winZipLabel: 'Windows x64 Portable',
      apkArm64Label: 'Android ARM64 (рекомендуется)',
      apkArmv7Label: 'Android ARMv7 (32-бит)',
      apkUniversalLabel: 'Android Universal',
      downloadBtn: 'Скачать',
      copyHashBtn: 'Копировать SHA-256',
      copiedBtn: 'Скопировано',
      copyFailedBtn: 'Ошибка копирования',
      copiedLive: 'Контрольная сумма SHA-256 скопирована в буфер обмена.',
      verifyLinksTitle: 'Офлайн-проверка Ed25519:',
      routingTitle: 'Раздельная маршрутизация и режимы транспорта',
      routingLead: 'Посмотрите, как каждый протокол передаёт трафик Telegram, оставляя остальной трафик ОС прямым.',
      archAlt: 'Схема раздельной маршрутизации WireGuard Plus: Telegram идёт через туннель, остальные приложения напрямую',
      specTransport: 'Транспорт',
      specObfuscation: 'DPI и обфускация',
      specMtu: 'Потолок MTU',
      specFallback: 'Резервный путь',
      specBestFor: 'Лучше всего для',
      galleryTitle: 'Скриншоты интерфейса v2.2.0',
      galleryLead: 'Сняты непосредственно с настольного клиента Windows, приложения Companion на Android (Xiaomi 14, Android 15) и встроенного окна модуля в Telegram.',
      galleryZoomBtn: 'Полный размер',
      galleryZoomAria: 'Открыть снимок в полном разрешении',
      lightboxAria: 'Просмотр снимка в полном разрешении',
      lightboxClose: 'Закрыть',
      lightboxCloseAria: 'Закрыть просмотр в полном разрешении',
      featuresTitle: 'Ключевые инженерные гарантии',
      feat1Title: 'Изолированный туннель и звонки',
      feat1Body: 'Чаты и медиа идут через локальный SOCKS5 (127.0.0.1) на базе wireguard-go и gVisor netstack. На Windows голосовые и видеозвонки направляют только 9 IPv4 CIDR Telegram через адаптер WireGuardPlusCalls Wintun, а на Android работают локальные UDP/TCP реле без занятия VpnService.',
      feat2Title: 'Несколько клиентов Windows и portable-режим',
      feat2Body: 'Автоматически определяет Telegram Desktop, Telegram Portable, AyuGramDesktop, 64Gram, Forkgram и Unigram. Портативный ZIP хранит данные в ./wgplus-data/ с шифрованием DPAPI и без записи в AppData.',
      feat3Title: 'Проверка локальных клиентов и резервные копии',
      feat3Body: 'Windows проверяет вызывающие процессы через iphlpapi и подпись WinVerifyTrust с аутентификацией RFC 1929. Android требует одобрения сертификата клиента, шифрует ключи через Keystore AES-GCM и защищает копии .wgplus паролем.',
      feat4Title: 'Офлайн-обновления Ed25519 и отключаемый счётчик',
      feat4Body: 'Полный интерфейс на 6 языках (английский, арабский, русский, персидский, упрощённый и традиционный китайский; RTL для арабского и персидского). Манифесты обновлений и списки SHA-256 подписаны двумя офлайн-ключами Ed25519 (обязательный минимум v2.2.1). Необязательный счётчик установок отправляет 7 полей с ротируемым по версии хэшем и отключается одним нажатием.',
      officialTitle: 'Только официальные источники',
      officialBody: 'Скачивайте WireGuard Plus только из GitHub Releases или официального канала Telegram @wgplus_official и сверяйте контрольные суммы по офлайн-подписям Ed25519 (.sig).',
      docsTitle: 'Документация',
      docUserGuide: 'Руководство',
      docComparison: 'Сравнение',
      docPrivacy: 'Приватность',
      docSecurity: 'Безопасность',
      docFaq: 'FAQ',
      docLicense: 'Лицензия MIT',
      docCoc: 'Кодекс поведения'
    },
    fa: {
      pageTitle: 'WireGuard Plus v2.2.1 - تونل WireGuard، AmneziaWG و MASQUE برای تلگرام',
      skipToMain: 'پرش به محتوای اصلی',
      languageLabel: 'زبان',
      themeDark: 'تیره',
      themeLight: 'روشن',
      themeToggleAria: 'تغییر پوسته رنگی',
      githubLink: 'GitHub',
      heroTitle: 'تونل رمزنگاری‌شده فقط برای تلگرام',
      heroLead: 'هسته مشترک WireGuard، AmneziaWG 1.5 و MASQUE در فضای کاربر برای ویندوز و اندروید. مرورگر، بازی‌ها، Tailscale و VPN شرکتی دست‌نخورده می‌مانند و تنها پیام‌ها و تماس‌های تلگرام از تونل عبور می‌کنند.',
      metricRootLabel: 'نیاز به روت اندروید',
      metricRootValue: '0 Root',
      metricVpnLabel: 'جایگاه VPN سیستم',
      metricVpnValue: '0 VPN Slot',
      metricVoipLabel: 'مسیریابی تماس‌ها',
      metricVoipValue: '9 VoIP CIDRs',
      metricElfLabel: 'هم‌ترازی ELF اندروید',
      metricElfValue: '16 KB ELF',
      downloadTitle: 'دانلود v2.2.1',
      detectedNote: 'فایل‌های تأییدشده نسخه',
      detectedWindows: 'ویندوز شناسایی شد',
      detectedAndroid: 'اندروید شناسایی شد',
      winExeLabel: 'فایل اجرایی ویندوز x64',
      winZipLabel: 'نسخه قابل‌حمل ویندوز x64',
      apkArm64Label: 'اندروید ARM64 (پیشنهادی)',
      apkArmv7Label: 'اندروید ARMv7 (32-bit)',
      apkUniversalLabel: 'اندروید همه‌منظوره (Universal)',
      downloadBtn: 'دانلود',
      copyHashBtn: 'کپی SHA-256',
      copiedBtn: 'کپی شد',
      copyFailedBtn: 'کپی ناموفق',
      copiedLive: 'هش SHA-256 در کلیپ‌بورد کپی شد.',
      verifyLinksTitle: 'راستی‌آزمایی برون‌خط Ed25519:',
      routingTitle: 'مسیریابی تونل تقسیم‌شده و حالت‌های انتقال',
      routingLead: 'ببینید هر پروتکل چگونه ترافیک تلگرام را منتقل می‌کند در حالی که سایر برنامه‌ها مستقیم متصل می‌شوند.',
      archAlt: 'نمودار مسیریابی تونل تقسیم‌شده WireGuard Plus که عبور تلگرام از تونل و اتصال مستقیم سایر برنامه‌ها را نشان می‌دهد',
      specTransport: 'بستر انتقال',
      specObfuscation: 'عبور از DPI و مبهم‌سازی',
      specMtu: 'سقف MTU',
      specFallback: 'مسیر جایگزین',
      specBestFor: 'مناسب برای',
      galleryTitle: 'تصاویر رابط کاربری v2.2.0',
      galleryLead: 'ثبت‌شده به‌طور مستقیم از کلاینت دسکتاپ ویندوز، برنامه Companion در اندروید (Xiaomi 14، اندروید 15) و پنجره ماژول درون تلگرام.',
      galleryZoomBtn: 'اندازه کامل',
      galleryZoomAria: 'باز کردن تصویر با وضوح کامل',
      lightboxAria: 'نمایشگر تصویر با وضوح کامل',
      lightboxClose: 'بستن',
      lightboxCloseAria: 'بستن پیش‌نمایش با وضوح کامل',
      featuresTitle: 'تضمین‌های مهندسی اصلی',
      feat1Title: 'تونل و تماس‌های ایزوله‌شده برای تلگرام',
      feat1Body: 'چت‌ها و رسانه‌ها از طریق SOCKS5 محلی (127.0.0.1) مبتنی بر wireguard-go و gVisor netstack عبور می‌کنند. در ویندوز تماس‌های صوتی و تصویری تنها 9 بازه IPv4 CIDR تلگرام را از آداپتور تعبیه‌شده WireGuardPlusCalls Wintun عبور می‌دهند و در اندروید رله‌های محلی UDP/TCP بدون اشغال VpnService اجرا می‌شوند.',
      feat2Title: 'چندکلاینت ویندوز و حالت قابل‌حمل',
      feat2Body: 'کلاینت‌های Telegram Desktop، Telegram Portable، AyuGramDesktop، 64Gram، Forkgram و Unigram را شناسایی می‌کند. نسخه قابل‌حمل ZIP تمام داده‌ها را با رمزنگاری DPAPI در ./wgplus-data/ نگه می‌دارد و چیزی در AppData نمی‌نویسد.',
      feat3Title: 'امنیت محلی تأییدشده و پشتیبان‌گیری',
      feat3Body: 'ویندوز برنامه‌های محلی را با iphlpapi و امضای Authenticode WinVerifyTrust به همراه احراز هویت RFC 1929 بررسی می‌کند. اندروید تأیید گواهی امضای درخواست‌کننده، رمزنگاری Keystore AES-GCM و فایل‌های پشتیبان رمزدار .wgplus را اعمال می‌کند.',
      feat4Title: 'به‌روزرسانی برون‌خط Ed25519 و شمارنده اختیاری',
      feat4Body: 'رابط کاربری کامل ۶ زبانه (انگلیسی، عربی، روسی، فارسی، چینی ساده‌شده و سنتی؛ راست‌به‌چپ برای عربی و فارسی). مانیفست انتشار و فهرست‌های SHA-256 دارای امضای دوکلیدی برون‌خط Ed25519 هستند (حداقل نسخه اجباری v2.2.1). شمارنده اختیاری نصب تنها 7 فیلد حداقلی با هش چرخان بر اساس نسخه ارسال می‌کند و با یک ضربه غیرفعال می‌شود.',
      officialTitle: 'فقط منابع رسمی',
      officialBody: 'WireGuard Plus را فقط از GitHub Releases یا کانال رسمی تلگرام @wgplus_official دریافت کنید و پیش از نصب هش‌ها را با فایل‌های امضای برون‌خط Ed25519 (.sig) تطبیق دهید.',
      docsTitle: 'مستندات',
      docUserGuide: 'راهنمای کاربر',
      docComparison: 'مقایسه',
      docPrivacy: 'حریم خصوصی',
      docSecurity: 'امنیت',
      docFaq: 'پرسش‌های متداول',
      docLicense: 'مجوز MIT',
      docCoc: 'منشور رفتاری'
    },
    'zh-CN': {
      pageTitle: 'WireGuard Plus v2.2.1 - 专为 Telegram 设计的 WireGuard、AmneziaWG 与 MASQUE',
      skipToMain: '跳转到主要内容',
      languageLabel: '语言',
      themeDark: '深色',
      themeLight: '浅色',
      themeToggleAria: '切换配色主题',
      githubLink: 'GitHub',
      heroTitle: '仅为 Telegram 提供加密隧道',
      heroLead: 'Windows 与 Android 共享用户态 WireGuard、AmneziaWG 1.5 与 MASQUE 核心。浏览器、游戏、Tailscale 与公司 VPN 保持直连，仅 Telegram 聊天和通话走加密隧道。',
      metricRootLabel: 'Android Root',
      metricRootValue: '0 Root',
      metricVpnLabel: '系统 VPN 槽位',
      metricVpnValue: '0 VPN Slot',
      metricVoipLabel: '通话路由',
      metricVoipValue: '9 VoIP CIDRs',
      metricElfLabel: 'Android ELF 对齐',
      metricElfValue: '16 KB ELF',
      downloadTitle: '下载 v2.2.1',
      detectedNote: '已校验发行文件',
      detectedWindows: '已识别 Windows',
      detectedAndroid: '已识别 Android',
      winExeLabel: 'Windows x64 程序',
      winZipLabel: 'Windows x64 便携版',
      apkArm64Label: 'Android ARM64（推荐）',
      apkArmv7Label: 'Android ARMv7（32 位）',
      apkUniversalLabel: 'Android 通用版',
      downloadBtn: '下载',
      copyHashBtn: '复制 SHA-256',
      copiedBtn: '已复制',
      copyFailedBtn: '复制失败',
      copiedLive: 'SHA-256 校验值已复制到剪贴板。',
      verifyLinksTitle: '离线 Ed25519 校验：',
      routingTitle: '分流路由与传输模式',
      routingLead: '查看各传输协议如何承载 Telegram 流量，同时让系统其余流量直接绕过隧道。',
      archAlt: 'WireGuard Plus 分流路由示意图：Telegram 走加密隧道，其余应用直连',
      specTransport: '传输方式',
      specObfuscation: 'DPI 与混淆',
      specMtu: 'MTU 上限',
      specFallback: '回退路径',
      specBestFor: '适用场景',
      galleryTitle: 'v2.2.0 界面截图',
      galleryLead: '直接截取自 Windows 桌面端、Android Companion 应用（Xiaomi 14，Android 15）与 Telegram 应用内模块对话框。',
      galleryZoomBtn: '查看原图',
      galleryZoomAria: '打开全分辨率截图',
      lightboxAria: '全分辨率截图查看器',
      lightboxClose: '关闭',
      lightboxCloseAria: '关闭全分辨率预览',
      featuresTitle: '核心工程保障',
      feat1Title: '隔离的应用隧道与通话',
      feat1Body: '聊天与媒体通过基于 wireguard-go 和 gVisor netstack 的本地 SOCKS5 (127.0.0.1) 转发。Windows 语音与视频通话仅通过内嵌的 WireGuardPlusCalls Wintun 网卡路由 Telegram 的 9 个 IPv4 CIDR；Android 则运行本地 UDP/TCP 中继而不占用 VpnService。',
      feat2Title: '多客户端 Windows 与便携模式',
      feat2Body: '自动检测 Telegram Desktop、Telegram Portable、AyuGramDesktop、64Gram、Forkgram 和 Unigram。便携 ZIP 将全部数据以 DPAPI 加密存储在 ./wgplus-data/，不向 AppData 写入。',
      feat3Title: '本地回环安全与加密备份',
      feat3Body: 'Windows 通过 iphlpapi 与 Authenticode WinVerifyTrust 校验调用进程，并启用每安装随机 RFC 1929 认证。Android 强制校验调用方签名证书、Keystore AES-GCM 加密与带密码的 .wgplus 备份。',
      feat4Title: '离线 Ed25519 更新与可选计数',
      feat4Body: '完整 6 语言界面（英语、阿拉伯语、俄语、波斯语、简体中文与繁体中文；阿拉伯语与波斯语支持 RTL）。更新清单与 SHA-256 列表采用离线双密钥 Ed25519 签名（强制最低版本 v2.2.1）。可选的安装计数仅发送 7 个最小字段和随版本轮换的哈希，支持一键关闭，无广告也无用户追踪。',
      officialTitle: '仅限官方来源',
      officialBody: '请仅从 GitHub Releases 或官方 Telegram 频道 @wgplus_official 下载 WireGuard Plus，并在安装前使用离线 Ed25519 .sig 文件核对校验和。',
      docsTitle: '文档',
      docUserGuide: '用户指南',
      docComparison: '对比',
      docPrivacy: '隐私说明',
      docSecurity: '安全架构',
      docFaq: '常见问题',
      docLicense: 'MIT 许可证',
      docCoc: '行为准则'
    },
    'zh-TW': {
      pageTitle: 'WireGuard Plus v2.2.1 - 專為 Telegram 設計的 WireGuard、AmneziaWG 與 MASQUE',
      skipToMain: '跳至主要內容',
      languageLabel: '語言',
      themeDark: '深色',
      themeLight: '淺色',
      themeToggleAria: '切換配色主題',
      githubLink: 'GitHub',
      heroTitle: '僅為 Telegram 提供加密通道',
      heroLead: 'Windows 與 Android 共用使用者空間 WireGuard、AmneziaWG 1.5 與 MASQUE 核心。瀏覽器、遊戲、Tailscale 與公司 VPN 維持直連，只有 Telegram 訊息與通話會透過加密通道傳送。',
      metricRootLabel: 'Android Root',
      metricRootValue: '0 Root',
      metricVpnLabel: '系統 VPN 插槽',
      metricVpnValue: '0 VPN Slot',
      metricVoipLabel: '通話路由',
      metricVoipValue: '9 VoIP CIDRs',
      metricElfLabel: 'Android ELF 對齊',
      metricElfValue: '16 KB ELF',
      downloadTitle: '下載 v2.2.1',
      detectedNote: '已驗證版本檔案',
      detectedWindows: '已偵測 Windows',
      detectedAndroid: '已偵測 Android',
      winExeLabel: 'Windows x64 應用程式',
      winZipLabel: 'Windows x64 可攜版',
      apkArm64Label: 'Android ARM64（建議）',
      apkArmv7Label: 'Android ARMv7（32 位元）',
      apkUniversalLabel: 'Android 通用版',
      downloadBtn: '下載',
      copyHashBtn: '複製 SHA-256',
      copiedBtn: '已複製',
      copyFailedBtn: '複製失敗',
      copiedLive: 'SHA-256 雜湊值已複製至剪貼簿。',
      verifyLinksTitle: '離線 Ed25519 驗證：',
      routingTitle: '分流路由與傳輸模式',
      routingLead: '檢視各傳輸協定如何承載 Telegram 流量，同時讓系統其餘連線直接繞過通道。',
      archAlt: 'WireGuard Plus 分流路由示意圖：Telegram 透過加密通道傳送，其餘軟體維持直連',
      specTransport: '傳輸方式',
      specObfuscation: 'DPI 與混淆',
      specMtu: 'MTU 上限',
      specFallback: '回退路徑',
      specBestFor: '適用情境',
      galleryTitle: 'v2.2.0 介面截圖',
      galleryLead: '直接擷取自 Windows 桌面版、Android Companion 應用程式（Xiaomi 14，Android 15）與 Telegram 應用程式內模組對話框。',
      galleryZoomBtn: '檢視原圖',
      galleryZoomAria: '開啟全解析度截圖',
      lightboxAria: '全解析度截圖檢視器',
      lightboxClose: '關閉',
      lightboxCloseAria: '關閉全解析度預覽',
      featuresTitle: '核心工程保證',
      feat1Title: '隔離的應用程式通道與通話',
      feat1Body: '訊息與媒體透過以 wireguard-go 與 gVisor netstack 為基礎的本機 SOCKS5 (127.0.0.1) 轉送。Windows 語音與視訊通話僅透過內嵌的 WireGuardPlusCalls Wintun 虛擬介面卡路由 Telegram 的 9 個 IPv4 CIDR；Android 則執行本機 UDP/TCP 中繼而不佔用 VpnService。',
      feat2Title: '多用戶端 Windows 與可攜模式',
      feat2Body: '自動偵測 Telegram Desktop、Telegram Portable、AyuGramDesktop、64Gram、Forkgram 與 Unigram。可攜版 ZIP 將所有資料以 DPAPI 加密儲存於 ./wgplus-data/，不寫入 AppData。',
      feat3Title: '本機迴路安全與加密備份',
      feat3Body: 'Windows 透過 iphlpapi 與 Authenticode WinVerifyTrust 驗證呼叫程式，並啟用每次安裝獨立產生的 RFC 1929 驗證。Android 強制檢查呼叫端簽章憑證、Keystore AES-GCM 加密與具密碼保護的 .wgplus 備份。',
      feat4Title: '離線 Ed25519 更新與可關閉計數',
      feat4Body: '完整 6 語言介面（英文、阿拉伯文、俄文、波斯文、簡體中文與繁體中文；阿拉伯文與波斯文支援 RTL）。更新資訊清單與 SHA-256 列表採用離線雙金鑰 Ed25519 簽章（強制最低版本 v2.2.1）。選用的安裝計數僅傳送 7 個最小欄位與隨版本輪替的雜湊，支援一鍵關閉，無廣告也不追蹤使用者。',
      officialTitle: '僅限官方來源',
      officialBody: '請僅從 GitHub Releases 或官方 Telegram 頻道 @wgplus_official 下載 WireGuard Plus，並在安裝前透過離線 Ed25519 .sig 檔案核對雜湊值。',
      docsTitle: '說明文件',
      docUserGuide: '使用手冊',
      docComparison: '比較',
      docPrivacy: '隱私權',
      docSecurity: '安全性',
      docFaq: '常見問題',
      docLicense: 'MIT 授權條款',
      docCoc: '行為準則'
    }
  };

  function getSaved(key) {
    try {
      return localStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }

  function setSaved(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch (e) {}
  }

  function detectLang() {
    const params = new URLSearchParams(window.location.search);
    const qLang = params.get('lang');
    if (qLang && VALID_LANGS.includes(qLang)) return qLang;
    const saved = getSaved('wgplus-lang');
    if (saved && VALID_LANGS.includes(saved)) return saved;
    return 'en';
  }

  function detectTheme() {
    const saved = getSaved('wgplus-theme');
    if (saved === 'dark' || saved === 'light') return saved;
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
    return 'light';
  }

  function detectOS() {
    const ua = navigator.userAgent || '';
    if (/android/i.test(ua)) return 'android';
    if (/windows/i.test(ua)) return 'windows';
    return null;
  }

  const state = {
    lang: detectLang(),
    theme: detectTheme(),
    detectedOs: detectOS(),
    os: detectOS() || 'windows',
    proto: 'SMART_AUTO',
    screenIdx: 0
  };

  function t(key) {
    const pack = I18N[state.lang] || I18N.en;
    return pack[key] !== undefined ? pack[key] : I18N.en[key];
  }

  function applyTheme(theme, persist) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', state.theme);
    if (persist) setSaved('wgplus-theme', state.theme);

    const toggle = document.getElementById('theme-toggle');
    const label = document.getElementById('theme-toggle-label');
    if (toggle) toggle.setAttribute('aria-pressed', state.theme === 'dark' ? 'true' : 'false');
    if (label) label.textContent = state.theme === 'dark' ? t('themeLight') : t('themeDark');

    const archImg = document.getElementById('arch-diagram');
    if (archImg) {
      archImg.src = state.theme === 'dark' ? 'assets/arch-dark.svg' : 'assets/arch-light.svg';
    }
  }

  function applyOS(os) {
    state.os = os === 'android' ? 'android' : 'windows';
    ['windows', 'android'].forEach(function (name) {
      const tab = document.getElementById('os-tab-' + name);
      const panel = document.getElementById('os-panel-' + name);
      const active = name === state.os;
      if (tab) {
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.setAttribute('tabindex', active ? '0' : '-1');
      }
      if (panel) panel.hidden = !active;
    });

    const sumsLink = document.getElementById('sig-sums-link');
    const sigLink = document.getElementById('sig-file-link');
    const sumsFile = RELEASES[state.os].sumsFile;
    if (sumsLink) {
      sumsLink.textContent = sumsFile;
      sumsLink.href = RELEASE_BASE + '/' + sumsFile;
    }
    if (sigLink) {
      sigLink.href = RELEASE_BASE + '/' + sumsFile + '.sig';
    }

    const detectedNote = document.getElementById('os-detected-note');
    if (detectedNote) {
      if (state.detectedOs === state.os) {
        detectedNote.textContent = state.os === 'android' ? t('detectedAndroid') : t('detectedWindows');
      } else {
        detectedNote.textContent = t('detectedNote');
      }
    }
  }

  function applyProtocol(protoId) {
    if (!PROTOCOLS[protoId]) protoId = 'SMART_AUTO';
    state.proto = protoId;

    Object.keys(PROTOCOLS).forEach(function (id) {
      const tab = document.getElementById('proto-tab-' + id);
      const active = id === protoId;
      if (tab) {
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.setAttribute('tabindex', active ? '0' : '-1');
      }
    });

    const panel = document.getElementById('proto-detail');
    if (panel) panel.setAttribute('aria-labelledby', 'proto-tab-' + protoId);

    const data = PROTOCOLS[protoId];
    const localized = data[state.lang] || data.en;
    const set = function (id, val) {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    set('proto-transport', localized.transport);
    set('proto-obfuscation', localized.obfuscation);
    set('proto-mtu', data.mtu);
    set('proto-fallback', localized.fallback);
    set('proto-best-for', localized.bestFor);
  }

  function renderGalleryTabs() {
    const container = document.getElementById('gallery-tabs');
    if (!container) return;
    container.innerHTML = '';

    SCREENS.forEach(function (screen, idx) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.setAttribute('role', 'tab');
      btn.className = 'gallery-tab';
      btn.id = 'gallery-tab-' + idx;
      btn.setAttribute('aria-controls', 'gallery-stage');
      btn.setAttribute('aria-selected', idx === state.screenIdx ? 'true' : 'false');
      btn.setAttribute('tabindex', idx === state.screenIdx ? '0' : '-1');
      btn.textContent = screen.label[state.lang] || screen.label.en;
      btn.dataset.screen = String(idx);
      btn.addEventListener('click', function () {
        applyScreen(idx);
      });
      container.appendChild(btn);
    });
  }

  function applyScreen(idx) {
    if (idx < 0 || idx >= SCREENS.length) idx = 0;
    state.screenIdx = idx;
    const screen = SCREENS[idx];

    const tabs = document.querySelectorAll('#gallery-tabs .gallery-tab');
    tabs.forEach(function (btn, i) {
      const active = i === idx;
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.setAttribute('tabindex', active ? '0' : '-1');
    });

    const stage = document.getElementById('gallery-stage');
    if (stage) stage.setAttribute('aria-labelledby', 'gallery-tab-' + idx);

    const img = document.getElementById('gallery-img');
    if (img) {
      img.src = screen.src;
      img.width = screen.width;
      img.height = screen.height;
      img.alt = screen.alt[state.lang] || screen.alt.en;
    }

    const caption = document.getElementById('gallery-caption-text');
    if (caption) {
      caption.textContent = screen.caption[state.lang] || screen.caption.en;
    }

    syncLightboxContent();
  }

  let lastLightboxTrigger = null;

  function syncLightboxContent() {
    const dialog = document.getElementById('lightbox');
    if (!dialog || !dialog.open) return;
    const screen = SCREENS[state.screenIdx];
    const lbImg = document.getElementById('lightbox-img');
    const lbCaption = document.getElementById('lightbox-caption');
    if (lbImg) {
      lbImg.src = screen.src;
      lbImg.width = screen.width;
      lbImg.height = screen.height;
      lbImg.alt = screen.alt[state.lang] || screen.alt.en;
    }
    if (lbCaption) {
      lbCaption.textContent = screen.caption[state.lang] || screen.caption.en;
    }
  }

  function openLightbox(triggerEl) {
    const dialog = document.getElementById('lightbox');
    if (!dialog || typeof dialog.showModal !== 'function') return;
    lastLightboxTrigger = triggerEl || document.getElementById('gallery-zoom-btn');
    const screen = SCREENS[state.screenIdx];
    const lbImg = document.getElementById('lightbox-img');
    const lbCaption = document.getElementById('lightbox-caption');
    if (lbImg) {
      lbImg.src = screen.src;
      lbImg.width = screen.width;
      lbImg.height = screen.height;
      lbImg.alt = screen.alt[state.lang] || screen.alt.en;
    }
    if (lbCaption) {
      lbCaption.textContent = screen.caption[state.lang] || screen.caption.en;
    }
    document.documentElement.classList.add('lightbox-open');
    if (!dialog.open) dialog.showModal();
    const closeBtn = document.getElementById('lightbox-close');
    if (closeBtn) closeBtn.focus();
  }

  function closeLightbox() {
    const dialog = document.getElementById('lightbox');
    if (dialog && dialog.open) dialog.close();
  }

  function bindLightbox() {
    const dialog = document.getElementById('lightbox');
    const body = document.getElementById('lightbox-body');
    const closeBtn = document.getElementById('lightbox-close');
    const galleryImg = document.getElementById('gallery-img');
    const zoomBtn = document.getElementById('gallery-zoom-btn');

    if (galleryImg) {
      galleryImg.addEventListener('click', function () {
        openLightbox(zoomBtn || galleryImg);
      });
    }

    if (zoomBtn) {
      zoomBtn.addEventListener('click', function () {
        openLightbox(zoomBtn);
      });
    }

    if (closeBtn) {
      closeBtn.addEventListener('click', closeLightbox);
    }

    if (dialog) {
      dialog.addEventListener('click', function (event) {
        if (event.target === dialog || event.target === body) {
          closeLightbox();
        }
      });

      dialog.addEventListener('close', function () {
        document.documentElement.classList.remove('lightbox-open');
        if (lastLightboxTrigger && typeof lastLightboxTrigger.focus === 'function') {
          lastLightboxTrigger.focus();
        }
        lastLightboxTrigger = null;
      });
    }
  }

  function updateDocLinks() {
    const suffix = DOC_SUFFIX[state.lang] || '';
    document.querySelectorAll('#footer-doc-links a[data-doc]').forEach(function (link) {
      const base = link.getAttribute('data-doc');
      link.href = DOCS_BASE + base + suffix + '.md';
    });
  }

  function applyLanguage(lang, persist) {
    state.lang = VALID_LANGS.includes(lang) ? lang : 'en';
    document.documentElement.setAttribute('lang', state.lang);
    document.documentElement.setAttribute('dir', RTL_LANGS.has(state.lang) ? 'rtl' : 'ltr');
    document.title = t('pageTitle');

    if (persist) setSaved('wgplus-lang', state.lang);

    const select = document.getElementById('lang-select');
    if (select && select.value !== state.lang) select.value = state.lang;

    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      const key = el.getAttribute('data-i18n');
      if (el.classList.contains('btn-copy') && el.classList.contains('is-copied')) return;
      el.textContent = t(key);
    });

    document.querySelectorAll('[data-i18n-aria]').forEach(function (el) {
      const key = el.getAttribute('data-i18n-aria');
      el.setAttribute('aria-label', t(key));
    });

    const archImg = document.getElementById('arch-diagram');
    if (archImg) archImg.alt = t('archAlt');

    applyTheme(state.theme, false);
    applyOS(state.os);
    applyProtocol(state.proto);
    renderGalleryTabs();
    applyScreen(state.screenIdx);
    updateDocLinks();
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function bindCopyButtons() {
    const live = document.getElementById('copy-live');
    document.querySelectorAll('[data-copy-hash]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const hash = btn.getAttribute('data-copy-hash');
        const showResult = function (ok) {
          btn.classList.toggle('is-copied', ok);
          btn.textContent = ok ? t('copiedBtn') : t('copyFailedBtn');
          if (live && ok) live.textContent = t('copiedLive');
          window.clearTimeout(btn._resetTimer);
          btn._resetTimer = window.setTimeout(function () {
            btn.classList.remove('is-copied');
            btn.textContent = t('copyHashBtn');
          }, 1800);
        };

        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(hash).then(
            function () { showResult(true); },
            function () { showResult(fallbackCopy(hash)); }
          );
        } else {
          showResult(fallbackCopy(hash));
        }
      });
    });
  }

  function bindArrowKeys(containerSelector, tabSelector, onActivate) {
    const container = document.querySelector(containerSelector);
    if (!container) return;
    container.addEventListener('keydown', function (event) {
      const tabs = Array.from(container.querySelectorAll(tabSelector));
      const idx = tabs.indexOf(event.target);
      if (idx === -1) return;

      const isRtl = document.documentElement.getAttribute('dir') === 'rtl';
      let next = -1;
      if (event.key === 'ArrowRight') next = (idx + (isRtl ? -1 : 1) + tabs.length) % tabs.length;
      if (event.key === 'ArrowLeft') next = (idx + (isRtl ? 1 : -1) + tabs.length) % tabs.length;
      if (event.key === 'ArrowDown') next = (idx + 1) % tabs.length;
      if (event.key === 'ArrowUp') next = (idx - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;

      if (next !== -1) {
        event.preventDefault();
        tabs[next].focus();
        onActivate(tabs[next], next);
      }
    });
  }

  function init() {
    const langSelect = document.getElementById('lang-select');
    if (langSelect) {
      langSelect.addEventListener('change', function () {
        applyLanguage(langSelect.value, true);
      });
    }

    const themeToggle = document.getElementById('theme-toggle');
    if (themeToggle) {
      themeToggle.addEventListener('click', function () {
        applyTheme(state.theme === 'dark' ? 'light' : 'dark', true);
      });
    }

    document.querySelectorAll('[data-os]').forEach(function (tab) {
      tab.addEventListener('click', function () {
        applyOS(tab.getAttribute('data-os'));
      });
    });

    document.querySelectorAll('[data-proto]').forEach(function (tab) {
      tab.addEventListener('click', function () {
        applyProtocol(tab.getAttribute('data-proto'));
      });
    });

    bindArrowKeys('.segmented', '.seg-btn', function (el) {
      applyOS(el.getAttribute('data-os'));
    });

    bindArrowKeys('.protocol-tabs', '.proto-tab', function (el) {
      applyProtocol(el.getAttribute('data-proto'));
    });

    bindArrowKeys('#gallery-tabs', '.gallery-tab', function (_el, idx) {
      applyScreen(idx);
    });

    bindCopyButtons();
    bindLightbox();
    applyLanguage(state.lang, false);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
