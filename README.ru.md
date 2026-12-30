<div align="center">

<img src="docs/assets/banner.webp" alt="WireGuard Plus: WireGuard и AmneziaWG внутри Telegram для Windows и Android" width="100%" />

<h1>WireGuard Plus - WireGuard &amp; AmneziaWG внутри Telegram</h1>

[![Latest Release](https://img.shields.io/github/v/release/AliHaider704/wgplus?style=flat-square&color=1A6BB8)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AliHaider704/wgplus/total?style=flat-square&color=1F6F54)](https://github.com/AliHaider704/wgplus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/AliHaider704/wgplus/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AliHaider704/wgplus/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155?style=flat-square)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)
[![Android 5.0+](https://img.shields.io/badge/Android-5.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/AliHaider704/wgplus/releases/latest)

**WireGuard и AmneziaWG 1.5 только внутри Telegram: обход блокировок и DPI-троттлинга на Windows (чаты и медиа в userspace без конфликтов с VPN и Tailscale, портативный режим, изолированная маршрутизация звонков Telegram) и Android (без root, слот системного VPN остается свободным) с шифрованными голосовыми и видеозвонками.**

<p dir="ltr"><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <strong>Русский</strong> · <a href="README.fa.md">فارسی</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a></p>

<p dir="ltr">
  <a href="https://github.com/AliHaider704/wgplus/releases/latest">Скачать для Windows / Android</a> ·
  <a href="docs/COMPARISON.ru.md">Сравнение с прокси и VPN</a> ·
  <a href="docs/USER_GUIDE.ru.md">Руководство пользователя</a>
</p>

| `0 Root` | `0 слотов VPN` | `9 VoIP CIDR` | `16 KB ELF` |
|:--------:|:--------------:|:-------------:|:-----------:|
| LSPatch / Companion | Tailscale и AdGuard свободны | Изолированные маршруты звонков | Выравненные 64-битные библиотеки |

</div>

---

[![Test Lab](https://img.shields.io/badge/Firebase%20Test%20Lab-8%2F8%20Passed%20(v2.2.1)-1F6F54?style=flat-square)](https://github.com/AliHaider704/wgplus/actions/runs/52182236622) [QA Pipeline](docs/QA_PIPELINE.md) | [Конфиденциальность](docs/PRIVACY.ru.md) | [FAQ](docs/FAQ.ru.md)

> **Проверка релиза (`v2.2.1` / `versionCode 31`):** **Firebase Test Lab пройдена (`8/8` инструментальных тестов)** на физических OEM-смартфонах (`houji` Xiaomi Android 15 / API 35 и `b8q` Samsung Android 17 / API 37) в [запуске #52182236622](https://github.com/AliHaider704/wgplus/actions/runs/52182236622). **CI прошел `8/8` джоб** в [запуске #52182236671](https://github.com/AliHaider704/wgplus/actions/runs/52182236671) (Go `1.27.5` `-race`, runtime-тесты Windows-клиента, `173/173` Android Debug и Release JUnit-тестов, строгий аудит выравнивания ELF `16 KB` `0x4000`, матрица эмуляторов API `28/31/34/35`, Python-аудиты и тесты Worker).

> **Официальные источники и проверка:** скачивайте WireGuard Plus только из официальных [GitHub Releases](https://github.com/AliHaider704/wgplus/releases/latest) или по ссылкам из официального канала в Telegram [`@wgplus_official`](https://t.me/wgplus_official). Сверяйте каждый файл с контрольными суммами `SHA-256` и офлайн-подписями `.sig` (два ключа `Ed25519`), которые публикуются с каждым релизом. Не ставьте перепакованные сборки со сторонних сайтов.

| Задача | С чего начать |
|--------|---------------|
| Настройка на Windows 10/11 | [Быстрый старт на Windows](#быстрый-старт-на-windows-1-минута) и [руководство пользователя](docs/USER_GUIDE.ru.md) |
| Настройка на Android (с root или без) | [Быстрый старт на Android](#быстрый-старт-на-android-3-минуты-с-root-или-без) и [руководство пользователя](docs/USER_GUIDE.ru.md) |
| Сравнение с прокси и системными VPN | [Подробное сравнение](docs/COMPARISON.ru.md) |
| Проверка приватности, телеметрии и подписей | [Конфиденциальность](docs/PRIVACY.ru.md) и [модель безопасности](docs/SECURITY.ru.md) |

---

## Загрузки (`v2.2.1`)

| Платформа | Файл и размер | Примечания |
|-----------|---------------|------------|
| **Windows Desktop** | [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) (`22.41 MB`) | Windows 10/11 x64. Один исполняемый файл, хранилище DPAPI, системный трей, изолированная маршрутизация звонков Telegram |
| **Windows Portable** | [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip) (`8.68 MB`) | Windows 10/11 x64, USB/папка. Содержит `portable.flag`, ничего не пишет в AppData |
| **Android ARM64 (рекомендуется)** | [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`) | Android 5.0+ (arm64-v8a). Без root через LSPatch/Companion или с root через LSPosed / Vector |
| **Android ARMv7** | [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) | Android 5.0+ (armeabi-v7a). 32-битные устройства Android |
| **Android Universal** | [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`) | Android 5.0+ (arm64 + armv7a). Универсальная сборка с поддержкой автообновления |

Проверяйте контрольные суммы по файлам [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)), [`SHA256SUMS-android.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-android.txt.sig)) и [`update-manifest.json`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json) ([`.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/update-manifest.json.sig)), подписанным офлайн двумя ключами Ed25519. Обновления и объявления публикуются в [официальном канале Telegram](https://t.me/wgplus_official).

---

## Зачем нужен WireGuard Plus?

В сетях, где Telegram заблокирован или замедляется через DPI (например, в **Иране, Ираке, Иордании** и схожих условиях), обычно приходится выбирать из двух неудобных вариантов:

- **Публичные прокси MTProto / SOCKS5** быстро отлетают, навязывают рекламные каналы, не выдерживают DPI и либо ломают голосовые и видеозвонки, либо раскрывают реальный IP.
- **Системные VPN-клиенты** ставят драйвер Wintun или занимают единственный слот VPN в Android (мешая Tailscale, AdGuard и рабочему VPN), тормозят локальные сервисы и игры и заставляют постоянно включать/выключать туннель.

**WireGuard Plus** решает обе проблемы: он поднимает движок **WireGuard + AmneziaWG 1.5** (`wireguard-go` + `gVisor` netstack) в userspace исключительно для Telegram:

| Возможность | WireGuard Plus (Win + Android) | Системный VPN | Прокси MTProto / SOCKS5 |
|---------|:------------------------------:|:--------------:|:----------------------:|
| **Туннелирует только Telegram (браузер, игры и банки не затронуты)** | **Да** | Только через костыли split-tunnel | Да (только чаты) |
| **Слот VPN и Tailscale свободны (без root на Android)** | **Да** (изолированные маршруты звонков Telegram на Win) | Нет | Да |
| **Несколько клиентов на Windows (Portable Telegram, AyuGram, 64Gram, Unigram)** | **Да** | Правила по `.exe`, если поддерживаются | Вручную в каждом |
| **Шифрованные голосовые и видеозвонки (Win Wintun L3 + реле `127.0.0.1` на Android)** | **Да** | Да | Нестабильно / не работают |
| **AmneziaWG 1.5 (`I1`-`I5` мимикрия под QUIC), WARP и DoH** | **Да** | Редко | Нет |
| **Строгий Kill Switch + loopback-фаервол `iphlpapi` и Authenticode (Win)** | **Да** | Только на всю систему | Нет |
| **Без спама каналами и рекламы в прокси** | **Да** | Да | Часто со встроенной рекламой |

Подробное сравнение: [WireGuard Plus против прокси и системных VPN](docs/COMPARISON.ru.md).

---

## Скриншоты

### Windows Desktop (`v2.2.1`)

<div align="center">
  <img src="docs/assets/screens/win-ru-v221.webp" alt="WireGuard Plus v2.2.1 для Windows с русским интерфейсом в тёмной теме" width="100%" />
</div>

<details>
<summary><strong>Другие экраны Windows: светлая тема и диагностика</strong></summary>

<p align="center">
  <img src="docs/assets/screens/win-ru-light-v221.webp" alt="WireGuard Plus v2.2.1 для Windows с русским интерфейсом в светлой теме" width="100%" />
</p>
<p align="center">
  <img src="docs/assets/screens/win-ru-diag-v221.webp" alt="Окно диагностики и отчётов WireGuard Plus v2.2.1 для Windows с русским интерфейсом" width="100%" />
</p>

</details>

<details>
<summary><strong>Анимированный обзор (4K WebP без потерь, 601 KB / 0.59 MB, 3840x2580): тёмная, светлая темы и диагностика</strong></summary>

<p align="center">
  <img src="docs/assets/windows-demo-ru-v221.webp" alt="Анимированный обзор WireGuard Plus v2.2.1 для Windows на русском языке в формате 4K WebP без потерь (3840x2580): тёмная тема, светлая тема и окно диагностики" width="100%" />
</p>

</details>

### Android (диалог внутри приложения и компаньон, `v2.2.1`)

<p align="center">
  <img src="docs/assets/screens/android-dialog-ru-v221.webp" alt="Диалог WireGuard Plus v2.2.1 внутри Telegram на Android с русским интерфейсом в тёмной теме" width="42%" />
  <img src="docs/assets/screens/android-dialog-ru-light-v221.webp" alt="Диалог WireGuard Plus v2.2.1 внутри Telegram на Android с русским интерфейсом в светлой теме" width="42%" />
</p>

<p align="center">
  <img src="docs/assets/screens/android-companion-ru-v221.webp" alt="Рендер 1:1 приложения-компаньона WireGuard Plus v2.2.1 на Android с русским интерфейсом в тёмной теме" width="42%" />
  <img src="docs/assets/screens/android-companion-ru-light-v221.webp" alt="Рендер 1:1 приложения-компаньона WireGuard Plus v2.2.1 на Android с русским интерфейсом в светлой теме" width="42%" />
</p>
<p align="center"><sub>Изображения выше для Android (<code>v2.2.1</code>) являются точными UI-рендерами 1:1 на русском языке (тёмная и светлая темы), а не снимками с Xiaomi 14 / Firebase Test Lab.</sub></p>

<details>
<summary><strong>Снимки Android Companion v2.2.0 с физического Xiaomi 14 (EN / AR)</strong></summary>

<p align="center">
  <img src="docs/assets/screens/android-companion-dark-v220.webp" alt="Приложение-компаньон WireGuard Plus v2.2.0 на Android в темной теме, снимок с Xiaomi 14 (houji, Android 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-light-v220.webp" alt="Приложение-компаньон WireGuard Plus v2.2.0 на Android в светлой теме, снимок с Xiaomi 14 (houji, Android 15 / API 35)" width="31%" />
  <img src="docs/assets/screens/android-companion-ar-v220.webp" alt="Приложение-компаньон WireGuard Plus v2.2.0 на Android с арабским RTL-интерфейсом, снимок с Xiaomi 14 (houji, Android 15 / API 35)" width="31%" />
</p>
<p align="center"><sub>Снимки <code>v2.2.0</code>, сделанные на физическом Xiaomi 14 (<code>houji</code>, Android 15 / API 35) через Firebase Test Lab (тёмная, светлая темы и арабский RTL).</sub></p>

</details>

---

## Как это работает

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/arch-light.svg" />
  <img src="docs/assets/arch-light.svg" alt="Архитектура WireGuard Plus: трафик клиентов Telegram идет через gVisor netstack и wgbridge-go с WireGuard/AmneziaWG 1.5, а остальные приложения работают напрямую" width="100%" />
</picture>

- **Windows**: находит установленные и портативные клиенты Telegram (`Telegram.exe`, `AyuGram.exe`, `64Gram.exe`, `Unigram.exe`, `Forkgram.exe`), направляет чаты и медиа через `127.0.0.1` SOCKS5 под защитой loopback-фаервола процессов на базе `iphlpapi` и Authenticode, а голосовые и видеозвонки выводит через изолированный L3-адаптер Wintun `WireGuardPlusCalls` (`10.254.254.2/30`), ограниченный строго 9 официальными IPv4-подсетями (CIDR) звонков Telegram. Браузеры, игры, Tailscale и системные VPN остаются нетронутыми.
- **Android**: встраивается непосредственно в **Telegram** (`org.telegram.messenger`, `.beta`, `.web`), **Telegram Plus** (`org.telegram.plus`), **Nagram** (`xyz.nextalone.nagram`), **AyuGram** (`com.radolyn.ayugram`), **Telegraph** (`ir.ilmili.telegraph`, `ir.p2021.telegraph`), **Telegram Gold** (`org.telegram.gold`), **Telegram X** (`org.thunderdog.challegram`) и другие форки на базе `ApplicationLoader` через недеструктивные хуки `XC_MethodHook` (LSPosed / Vector / LSPatch), поэтому спокойно уживается с другими модулями вроде **TeleVip**.

> Неофициальный проект сообщества; не связан с Telegram, WireGuard, Cloudflare или Amnezia.

---

## Основные возможности

<details>
<summary><strong>Показать все 14 ключевых возможностей (движок, обход DPI, звонки, безопасность, батарея)</strong></summary>

- **Настоящая изоляция на уровне приложения (без слота VPN на Android и без конфликтов с Tailscale):** движок `wireguard-go` + `gVisor` работает в userspace (на ПК режим `desktopMode` выставляет очереди netstack глубиной `8192`, батчинг по `128` пакетов и TCP-окна `16 MB`), поэтому весь остальной трафик ОС в туннель не попадает.
- **AmneziaWG 1.0 / 1.5 (`I1`-`I5`) и умный движок Cloudflare (`MASQUE` + `WARP`):** поддержка `Jc`/`Jmin`/`Jmax`, `S1`-`S4`, `H1`-`H4`, CPS-сигнатур AmneziaWG 1.5 (`I1`-`I5` мимикрия под QUIC), атомарный Cloudflare MASQUE в один шаг (`CurveP256` с отдельным TLS-кэшем для каждого эндпоинта, приоритет edge-портов `:443`, выделенные приоритетные очереди UDP/ICMP со снижением пинга в звонках до `47-69 ms`, PMTUD `1280` вне вложенного VPN / `<= 1240` во вложенном и автоматический фолбэк на `HTTP/2` поверх TCP), `TCPRecovery(0)` + `NewReno`, распознавание WARP `188.114.96-99.*`, регистрация `v0a4471` с ограничением темпа, несмещенный многометрический Smart Auto с двусторонним переключением и кулдаунами на уровне сети, а также единое многоканальное разделение потока `Auto (4x)`.
- **Движок Go `1.27.5` и соответствие страницам `16 KB` (`v2.2.0`):** общее ядро Go обновлено до `go 1.27.5` со строгим выравниванием ELF `PT_LOAD` по границе `16 KB` (`0x4000`) во всех 64-битных нативных библиотеках Android (`libgojni.so`, `libconscrypt_jni.so`, `libspake2.so`).
- **Мгновенное переподключение, hub-аренда и экономия батареи (`v2.2.0`):** монотонная аренда хаба по `CLOCK_BOOTTIME` с epoch-фенсингом `WGP1 v2`, восстановление после App Freezer, передача соединения при смене сети с проверкой API 28 и настроенный GC Go (`SetGCPercent(100)`, `SetMemoryLimit(96 MiB)`). Кэши Telegram (`acache`, `stickers`, `emoji`, `tcache`, `video_cache`) сохраняются, а фоновые интервалы увеличены (`>= 180s/300s`).
- **Ускоритель MTProto для Android, точечная работа в фоне и жизненный цикл на эпохах:** балансировка размера чанков MTProto и параллельный прогрев DC (`WgSpeedBooster` / `WgSpeedHooks`), поиск конфликтующих сторонних модулей ускорения, выдача исключений батареи и демона строго активным подключенным клиентам с выборочным отзывом `DEEP_APPOPS` и монотонные конечные автоматы Connecting/Cancel/Dismiss/Reopen (`WgTunnelStateMachine` на Android и жизненный цикл трея/приложения Wails на Windows) без вызовов моста на Main Looper.
- **Устойчивость Keystore, защита loopback и приватная диагностика (`v2.2.0`):** на Windows работает связка из фаервола процессов `iphlpapi`, проверки подписи Authenticode через `WinVerifyTrust` (с безопасной нормализацией коротких имен `8.3` через `GetLongPathNameW`), случайных учетных данных RFC 1929 SOCKS5 для каждой установки, `ApplySelfUpdate` с удержанием файлового дескриптора, автозапуска `/RL HIGHEST` только для каталогов под защитой Admin ACL и fail-closed Kill Switch. На Android реализованы авторизация RFC 1929 SOCKS5, проверка сертификата подписи вызывающего в `KeepaliveStatusProvider`, защита `WgKeystoreCrypto` (алиас Keystore не сбрасывается при временных ошибках TEE; предусмотрен резерв AES-256-GCM с правами `0600`), бинарный IPC демона `WRITE_FILE` с правами `0600`, зашифрованные зеркала синхронизации с `enc:m1:` AAD, приватные JSONL-логи крашей размером `2x512KB`, блэкхол-порт `9` в качестве резерва Kill Switch и экспорт `.wgplus` с паролем и флагом `IS_SENSITIVE`.
- **Обязательное обновление с двойной подписью Ed25519 (минимум `v2.2.1`):** подписанный офлайн `update-manifest.json` задает монотонный нижний порог `minSupportedVersion` (минимум `v2.2.1` / `versionCode 31`), проверяемый с помощью `bcprov-jdk15to18:1.87` и `conscrypt-android:2.10.0`. На Android обновления уровня Tier 3 ставятся через нативный `PackageInstaller.Session.openWrite()` (без `FileProvider`), а на Windows применяется безопасная замена исполняемого файла на месте с удержанием дескриптора.
- **Минимальный счетчик установок с отказом в один тап (`v2.2.0`):** отправляет один совместимый с Doze адаптивный пинг (`>= 4h`, по умолчанию `6h`, максимум `24h`) строго из 7 полей / `<= 512 B`, с меняющимся при обновлении версии `installHash`, без сохранения IP-адресов и заголовков в коде Worker и D1, отключением в один тап в разделе Diagnostics и 100% fail-open логикой (подробнее в [docs/PRIVACY.ru.md](docs/PRIVACY.ru.md)).
- **Автономная система датчиков 24/7 и пробуждение за 0 ms (`v2.0.3`):** поддерживает сессии прогретыми через фоновые рекеи каждые 115s, уходя в 0% CPU в офлайне, заранее прогревает `tgnet` при включении/разблокировке экрана на Android и Modern Standby на Windows (`GUID_CONSOLE_DISPLAY_STATE`), отключает троттлинг EcoQoS в Windows 11 для фонового туннеля, убирает мигание "Waiting for network" на проверенных горячих туннелях, автоматически ограничивает MTU до `1200` внутри вложенного VPN и предлагает привязку `tg://socks` в один тап для непатченных/нерутованных standalone-пользователей.
- **Защита голосовых и видеозвонков (`v2.0.3`):** на Android поднимает отдельные локальные UDP/TCP VoIP-реле на `127.0.0.1` для каждого эндпоинта (`voip_relay.go`) с мостом RFC 5389/5766 STUN/TURN TCP-to-UDP и одновременным клонированием фолбэка прямо внутри зашифрованного туннеля при отключенном P2P. На Windows встроенный L3-адаптер Wintun `WireGuardPlusCalls` (`v0.14.1`) пропускает UDP/NAT-пакеты `tgcalls` строго для 9 официальных IPv4-подсетей звонков Telegram (отфильтровывая шум LAN/NetBIOS); для полной скрытности IP включите `Calls -> Peer-to-Peer: Nobody` в Telegram Desktop.
- **Автоматический динамический Auto-MTU (`v2.0.3`):** стартует с безопасного значения `1280` (или `1200` внутри другого VPN) и на лету калибрует внутренний MTU (`1280..1420` с выравниванием по 16-байтной границе WireGuard через ICMP-пробы с `DF=1`, учитывая лимит `1280` у Cloudflare WARP и накладные расходы `S4`) без разрыва сокетов; автоматически пересчитывает или снижает значение при переключении Wi-Fi/мобильная сеть, выходе из сна и зависании TX.
- **Шифрованный DoH, пользовательский DoH и диагностика туннеля:** резолвит эндпоинты через шифрованный DoH (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9` или собственный URL), отбрасывая bogon/sinkhole IP, проверяет реальный Exit IP, страну, задержку до DC Telegram, текущий `activeMtu` и готовность UDP, а также позволяет скопировать структурированные логи прямо в [шаблон бага на GitHub](.github/ISSUE_TEMPLATE/bug_report.yml).
- **Хранилище DPAPI, портативный режим и перенос настроек:** на Windows секреты шифруются через Windows DPAPI (`CryptProtectData`), ZIP-архив Portable хранит все данные в `./wgplus-data/` рядом с `portable.flag`, а зашифрованные паролем бэкапы `.wgplus` (Argon2id + AES-256-GCM) позволяют безопасно переносить профили между ПК. На Android ключи защищает `AndroidKeyStore` (`AES-256-GCM`), а из открытых зеркал синхронизации приватные ключи вырезаются.
- **Непрерывность работы, иконка One UI и интерфейс на 6 языках (`v2.2.1`):** автоматическое восстановление после сна/пробуждения (`WM_POWERBROADCAST`) и смены IP (`handleNetworkSwitch`) + системный трей на Windows; тихая работа 24/7 на Android; адаптивная и монохромная векторная иконка для Samsung One UI; темная и светлая темы на 6 языках: английский, русский, упрощенный и традиционный китайский (LTR), арабский и персидский (RTL) со встроенным переключателем языка.

</details>

---

## Установка

### Быстрый старт на Windows (1 минута)

Требуется **Windows 10/11 (x64)** (среда выполнения WebView2 уже предустановлена в Windows 10/11).

1. Скачайте [`WireGuardPlus-Windows-x64.exe`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64.exe) или распакуйте [`WireGuardPlus-Windows-x64-Portable.zip`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-Windows-x64-Portable.zip).
2. Запустите `WireGuardPlus.exe` (один файл, вручную ставить драйверы не нужно).
3. Добавьте сервер через **Импорт файла**, **Импорт QR** (из файла или буфера обмена `Ctrl+V`), **Вставить** или нажмите **+ Smart Cloudflare** для мгновенного создания профиля с обфускацией, затем нажмите **Подключить**.
4. В блоке **Клиенты Telegram для Windows** выберите свой запущенный клиент (Telegram Desktop, Telegram Desktop Portable, AyuGramDesktop Portable, 64Gram, Unigram или нажмите **+ Добавить портативный**) и нажмите **Применить**.
5. Для защиты IP при звонках на ПК один раз откройте **Telegram -> Settings -> Privacy and Security -> Calls -> Peer-to-Peer**, выберите **Nobody**, затем нажмите **Проверить маршрут** в WireGuard Plus.

### Быстрый старт на Android (3 минуты, с root или без)

Требуется **Android 5.0+** (**Android 11+** для однократной активации тихого режима через Wireless Debugging).

1. Скачайте [`WireGuardPlus-2.2.1-arm64-v8a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-arm64-v8a.apk) (`7.08 MB`), [`WireGuardPlus-2.2.1-armeabi-v7a.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1-armeabi-v7a.apk) (`7.18 MB`) или [`WireGuardPlus-2.2.1.apk`](https://github.com/AliHaider704/wgplus/releases/latest/download/WireGuardPlus-2.2.1.apk) (`13.21 MB`, универсальный).
2. **Без root (LSPatch):** пропатчите нужный клиент (**Telegram**, **Telegram Plus**, **Nagram**, **AyuGram**, **Telegraph**, **Telegram Gold**, **Telegram X**) через [JingMatrix LSPatch](https://github.com/JingMatrix/LSPatch) в режиме **Portable** (вшить WireGuard Plus и другие модули вроде TeleVip) или **Local**, затем установите и откройте **WireGuard Plus** для однократного сопряжения по 6-значному коду Wireless Debugging.
   - **С root (LSPosed / Vector):** включите **WireGuard Plus** в **LSPosed / Vector -> Modules**, отметьте клиенты Telegram в области видимости, перезапустите Telegram и выдайте root-доступ в WireGuard Plus для тихой фоновой работы.
3. Откройте **Telegram -> Settings -> Data and Storage -> Proxy Settings -> WireGuard**, импортируйте `.conf` / скриншот QR / текст из буфера, нажмите **Подключить** и запустите **Проверить маршрут**.

Подробная инструкция и решение проблем: [Руководство пользователя](docs/USER_GUIDE.ru.md).

---

## Проверка Windows-сборки, SmartScreen и сетевая прозрачность

Проверьте хэш скачанного бинарника для Windows по [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt) ([подпись Ed25519 `.sig`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt.sig)) в PowerShell:

```powershell
Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256
```

- **Про предупреждения SmartScreen и эвристику Defender (`!ml`):** проект независимый и открытый, без платного коммерческого сертификата Authenticode, поэтому новые сборки на Go + Wails могут вызывать экран *"Windows protected your PC"* или общие эвристические срабатывания. Бинарник **не упакован UPX или рантайм-пакерами**; его можно собрать из исходников самостоятельно или проверить через SLSA provenance в [`.github/workflows/release-windows.yml`](.github/workflows/release-windows.yml).

<details>
<summary><strong>Прозрачность исходящих соединений (все внешние адреса, см. docs/PRIVACY.ru.md)</strong></summary>

В WireGuard Plus нет сторонней аналитики, рекламных сетей или скрытой отправки краш-дампов без согласия. Каждое внешнее подключение относится строго к одной из целей ниже:

| Назначение | Адрес | Триггер |
|------------|-------|---------|
| Шифрованные пакеты туннеля WireGuard / AWG 1.5 | UDP-эндпоинт пира из вашего `.conf` (или WARP) | Подключение / активная сессия |
| Шифрованное разрешение доменного имени эндпоинта (DoH) | `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9` (или ваш DoH URL) | Подключение (если адрес задан доменом) |
| Проверка Exit IP, DC Telegram и готовности UDP | `one.one.one.one/cdn-cgi/trace`, `1.1.1.1:53`, DC Telegram `1/2/4/5` внутри туннеля | Нажатие **Проверить маршрут** |
| Анонимная регистрация устройства WARP | `https://api.cloudflareclient.com/v0a4471/reg` | Нажатие **+ Smart Cloudflare** |
| Проверка обновлений на GitHub | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` | Запуск / ручная проверка обновлений |
| Необязательные обезличенные отчеты об ошибках | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics` (Cloud Firestore только на запись) | Кнопка **Отправить отчёт разработчику**, либо автоматически при сбое/аномалии строго после явного согласия (с лимитом частоты) |
| Минимальный анонимный счетчик установок (отказ в 1 тап) | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping` (свой Cloudflare Workers + D1) | Адаптивный пинг (`>= 4h`, по умолчанию `6h`), если не отключен в **Диагностика**: 7 полей / `<= 512 B`, меняющийся `installHash`, IP не хранится, 100% fail-open |

Подробности приведены в [docs/PRIVACY.ru.md](docs/PRIVACY.ru.md).

</details>

---

## Сборка из исходников

```powershell
# 1. Windows Desktop (Go 1.27.5 и Wails v2.17.1): гоняет Go-тесты и собирает dist/*.exe и Portable.zip
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

# 2. Android-движок и APK (Go + NDK + gomobile + JDK 21 + Android SDK): пишет dist/*.apk
powershell -ExecutionPolicy Bypass -File .\scripts\build-wgbridge.ps1
.\gradlew.bat testReleaseUnitTest assembleRelease
```

Полный список зависимостей, аттестация и подпись релизов (`keystore.properties`) описаны в [Build Guide](docs/BUILD_GUIDE.md).

---

## Структура проекта

```text
desktop-win/    Приложение для Windows (Go + Wails v2): Win32 iphlpapi Process Guard, хранилище DPAPI, диспетчер клиентов, трей и UI на WebView2
app/            Модуль Android (Java): хуки Xposed/LSPatch, UI, шифрование Keystore, QR, фоновая работа
wgbridge-go/    Общее ядро на Go: wireguard-go, AmneziaWG 1.0/1.5 + WARP, gVisor netstack, SOCKS5, HTTP CONNECT, DoH, kill switch
scripts/        Скрипты воспроизводимой сборки для Windows (build-windows.ps1) и Android (build-wgbridge.ps1)
docs/           Руководство пользователя, сравнение, архитектура, руководство по сборке, модель безопасности, GitHub Pages и медиафайлы
```

---

## Документация

- [WireGuard Plus против прокси и системных VPN](docs/COMPARISON.ru.md)
- [Руководство по установке и решению проблем](docs/USER_GUIDE.ru.md)
- [Build Guide (англ.)](docs/BUILD_GUIDE.md)
- [Architecture (англ.)](docs/ARCHITECTURE.md)
- [Модель безопасности и конфиденциальности](docs/SECURITY.ru.md)
- [Changelog](CHANGELOG.md)
- [Contributing & Open Tasks](CONTRIBUTING.md)
- [Кодекс поведения](CODE_OF_CONDUCT.md)
- [Конфиденциальность и прозрачность](docs/PRIVACY.ru.md)
- [FAQ](docs/FAQ.ru.md)
- [Сообщить об уязвимости](SECURITY.md)

---

## Благодарности

Проект построен на основе [wireguard-go](https://git.zx2c4.com/wireguard-go), [gVisor](https://gvisor.dev), [Wails v2](https://wails.io), [gomobile](https://pkg.go.dev/golang.org/x/mobile), [ZXing](https://github.com/zxing/zxing), [gozxing](https://github.com/makiuchi-d/gozxing), [libadb-android](https://github.com/MuntashirAkon/libadb-android), [Conscrypt](https://conscrypt.org/) и протоколов обфускации из [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go). За каждым компонентом сохраняется его собственная лицензия.

## Лицензия

[MIT](LICENSE)
