<p dir="ltr"><a href="USER_GUIDE.md">English</a> · <a href="USER_GUIDE.ar.md">العربية</a> · <strong>Русский</strong> · <a href="USER_GUIDE.fa.md">فارسی</a> · <a href="USER_GUIDE.zh-CN.md">简体中文</a> · <a href="USER_GUIDE.zh-TW.md">繁體中文</a></p>

# Руководство по установке и решению проблем

**WireGuard Plus** (`v2.2.0`) работает нативно на **Windows 10/11 (x64)** (userspace-прокси для чатов и медиа Telegram плюс изолированный адаптер Wintun `WireGuardPlusCalls` строго под подсети VoIP Telegram) и на **Android 5.0+** (без root через **LSPatch** или с root через **LSPosed** / **Vector**).

> **Примечание о языке интерфейса:** пока интерфейс WireGuard Plus доступен только на английском и арабском языках, поэтому названия кнопок, переключателей и разделов в этом руководстве указаны так, как они отображаются в английском интерфейсе приложения.

---

## Часть 1: Windows Desktop и Portable (`v2.2.0`)

### 1. Выбор между обычным `.exe` и Portable `.zip`

- **Один исполняемый файл (`WireGuardPlus-Windows-x64.exe`):** хранит зашифрованное через DPAPI хранилище конфигураций и состояние WebView2 в `%LOCALAPPDATA%\WireGuardPlus\`.
- **Портативная версия (`WireGuardPlus-Windows-x64-Portable.zip`):** содержит `WireGuardPlus.exe` и пустой файл `portable.flag` рядом с ним. Пока `portable.flag` лежит в одной папке с `WireGuardPlus.exe`, все настройки, профили и данные WebView2 остаются строго внутри `./wgplus-data/` без записи в `%LOCALAPPDATA%`.

> **Важно при переносе Portable-папки на другой ПК:** ключи Windows DPAPI криптографически привязаны к вашей текущей учетной записи Windows. Перед копированием папки на другой компьютер откройте **Encrypted backup bundle (`.wgplus`)** -> **Export backup** в WireGuard Plus, задайте пароль и затем импортируйте этот файл `.wgplus` на новом ПК.

### 2. Добавление серверов и генерация бесплатного WARP (AWG 1.5)

1. Запустите `WireGuardPlus.exe` (один файл; встроенный `wintun.dll` распакуется автоматически при включении `WireGuardPlusCalls` для голосовых и видеозвонков Telegram).
2. Добавьте сервер WireGuard или AmneziaWG любым способом:
   - **Import file** (или перетащите файл `.conf` / изображение QR прямо в окно программы).
   - **Import QR** из файла изображения либо **Paste (`Ctrl+V`)** текст `.conf` или скопированный скриншот QR из буфера обмена.
   - **+ Smart Cloudflare:** в один клик регистрирует новую анонимную пару ключей Cloudflare WARP с преднастроенной мимикрией QUIC в AmneziaWG 1.5 (`I1`, `Jc`, `Jmin`, `Jmax`) и 3-байтной меткой заголовка `Reserved`.
3. Нажмите **Connect** (или дважды кликните по сохраненному серверу; кнопка **Ping all** позволяет заранее измерить задержку рукопожатия по всем профилям).

### 3. Подключение Telegram Desktop, портативных сборок и форков

WireGuard Plus автоматически находит установленные и запущенные десктопные клиенты Telegram:
- **Telegram Desktop** (обычный и **Portable** с папкой `tdata/`)
- **AyuGramDesktop** и **AyuGramDesktop Portable**
- **64Gram Desktop** и **64Gram Portable**
- **Forkgram**
- **Unigram** (Microsoft Store / MSIX)

Чтобы привязать клиент к локальному шифрованному слушателю SOCKS5 (`127.0.0.1:48729` с авторизацией RFC 1929):
1. Отметьте **Allow** напротив вашего клиента в списке **Windows Telegram clients** (определяет, какие `.exe` пропускает loopback-фаервол процессов `iphlpapi`).
2. Нажмите **Apply proxy**: WireGuard Plus сам скопирует аутентифицированную ссылку `tg://socks?...` и передаст ее клиенту через CLI или обработчик протокола. В появившемся окне Telegram нажмите **Enable**.
3. Если портативный клиент лежит на флешке или в нестандартной папке и сейчас закрыт, один раз нажмите **+ Add portable app** и укажите путь к `Telegram.exe` или `AyuGram.exe`.

> **Настройка приватности звонков (выполняется один раз на Windows Desktop):** внутри десктопного Telegram откройте **Settings -> Privacy and Security -> Calls -> Peer-to-Peer** и выберите **Nobody**. WireGuard Plus автоматически запускает изолированный L3-адаптер `WireGuardPlusCalls` (`10.254.254.2/30`), ограниченный строго 9 официальными IPv4-подсетями VoIP Telegram, поэтому медиатрафик `tgcalls` идет через туннель, а браузеры, игры и Tailscale остаются на обычном шлюзе. Режим **Peer-to-Peer: Nobody** исключает прямую утечку IP в P2P.

### 4. Защита loopback, системный трей и автозапуск

- **Строгий Loopback Kill Switch (включен по умолчанию):** держит сокет `127.0.0.1:48729` занятым и закрывает соединения при разрыве туннеля, чтобы Telegram не ушел в сеть напрямую.
- **Loopback-фаервол процессов (`iphlpapi` + Authenticode):** проверяет PID и полный путь исполняемого файла для каждого входящего loopback-сокета и сверяет подпись Windows Authenticode (`WinVerifyTrust`) для бинарников с совпадающим базовым именем, блокируя чужие и подмененные процессы в режиме **Strict (Telegram clients only)**.
- **Восстановление после сна и смены сети:** отслеживает события Windows `WM_POWERBROADCAST` (выход из сна) и `NotifyIpInterfaceChange` (смена IP), чтобы заново разрешить адреса эндпоинтов и восстановить устаревшие рукопожатия без разрыва рабочих сессий.
- **Сворачивание в трей и автозапуск с Windows:** использует опциональный ключ реестра `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`--minimized`) на чистом Go без запроса прав администратора.
- **Диагностика и баг-репорты GitHub:** откройте **Diagnostics** и нажмите **Copy report** (Windows) или **Copy Report** (Android), чтобы сформировать обезличенный отчет для вставки в [форму сообщения об ошибке на GitHub](../.github/ISSUE_TEMPLATE/bug_report.yml), либо нажмите **Send report to developer now**.
- **Обновления внутри приложения и счетчик установок (`v2.2.0`):** обновления проверяются офлайн-подписями двумя ключами Ed25519 (`SHA256SUMS-windows.txt(.sig)`, `SHA256SUMS-android.txt(.sig)` и `update-manifest.json(.sig)`). Windows обновляется на месте с безопасным удержанием файлового дескриптора; Android на уровне Tier 3 использует нативный `PackageInstaller.Session.openWrite()`. Минимальный анонимный счетчик из 7 полей можно отключить в один тап в разделе **Diagnostics** (см. [PRIVACY.ru.md](PRIVACY.ru.md)).

### 5. Решение проблем на Windows

| Симптом | Причина | Решение |
|---------|-------|----------|
| **"Windows protected your PC" (SmartScreen)** | Независимый open-source бинарник без коммерческой подписи | Сверьте хэш командой `Get-FileHash .\WireGuardPlus-Windows-x64.exe -Algorithm SHA256` с [`SHA256SUMS-windows.txt`](https://github.com/AliHaider704/wgplus/releases/latest/download/SHA256SUMS-windows.txt), затем нажмите **More info -> Run anyway**, либо соберите приложение из исходников через `scripts/build-windows.ps1`. |
| **Portable Telegram / AyuGram не виден в закрытом состоянии** | Нестандартный путь вне `%APPDATA%` / Desktop / Downloads | Один раз запустите портативный `.exe` при открытом WireGuard Plus либо нажмите **+ Add portable app**, чтобы сохранить путь постоянно. |
| **Telegram получает отказ на loopback в режиме Strict** | Незнакомое имя форка или снята галочка напротив клиента | Убедитесь, что в разделе **Windows Telegram clients** для клиента отмечен пункт **Allow**, либо проверьте заблокированные подключения в выпадающем журнале **Local proxy firewall log**. |
| **Рукопожатие зависает у провайдера с жесткими блокировками** | Фильтрация стандартных заголовков WireGuard или отравление DNS для домена эндпоинта | Оставьте включенным **Resolve endpoint via encrypted DNS**, откройте редактирование профиля -> **Packet obfuscation & DPI bypass** и выберите **Strong DPI bypass (recommended)** или **Auto-detect MTU**. |
| **Настройки Portable пропали на втором ПК** | Секреты DPAPI привязаны к исходной учетной записи Windows | Откройте **Encrypted backup bundle (`.wgplus`)** -> **Export backup** с паролем на первом ПК и импортируйте файл на втором. |

---

## Часть 2: Android (`LSPatch` / `LSPosed`)

**WireGuard Plus** работает и на устройствах **без root** (через **LSPatch**), и на **рутованных** телефонах (через **LSPosed**), **без сторонних вспомогательных приложений**.

### 1. Способы установки

#### Вариант A: Без root через LSPatch + однократная настройка тихого режима (рекомендуется)
1. Установите `WireGuardPlus-2.2.0-arm64-v8a.apk` (рекомендуется для современных 64-битных смартфонов), `WireGuardPlus-2.2.0-armeabi-v7a.apk` или `WireGuardPlus-2.2.0.apk`.
2. Установите **LSPatch** ([форк JingMatrix](https://github.com/JingMatrix/LSPatch)), нажмите **Manage -> +** и выберите APK вашего **Telegram Plus** (`org.telegram.plus`) или **Telegram** (`org.telegram.messenger`) (сделайте бэкап секретных чатов заранее, если заменяете установленный клиент с другой подписью).
3. Выберите режим **Portable** (отметьте **Embed modules -> WireGuard Plus**, а также любые другие нужные модули, например **TeleVip**) **или Local** (включите **WireGuard Plus** в **LSPatch -> Modules** и выберите Telegram в области видимости).
4. Нажмите **Start Patch** и установите пропатченный APK Telegram.
5. Откройте **WireGuard Plus**, нажмите **Activate protection & battery exemptions** и разрешите уведомления. Автоматически откроется раздел настроек разработчика -> **Wireless debugging** (Android 11+).
6. Включите **Wireless debugging** (при запросе выберите *Always allow on this network*), нажмите **Pair device with pairing code**, опустите шторку уведомлений, введите **6-значный код** в поле ответа уведомления WireGuard Plus и отправьте.
7. Готово (нужно сделать один раз): тихая фоновая защита работает через **Wi-Fi**, **мобильную сеть** и **перезагрузки** без постоянных уведомлений.

#### Вариант B: С root через LSPosed / Vector
1. Установите `WireGuardPlus-2.2.0-arm64-v8a.apk` или `WireGuardPlus-2.2.0.apk`.
2. Откройте **LSPosed Manager** -> **Modules** -> **WireGuard Plus**.
3. Включите модуль и отметьте **Telegram Plus** (`org.telegram.plus`) и/или **Telegram** (`org.telegram.messenger`).
4. Остановите и заново откройте Telegram.
5. Откройте **WireGuard Plus** и выдайте root-права по запросу, чтобы бесшумно активировать системные исключения без уведомлений.

### 2. Импорт конфигурации WireGuard (`.conf`) на Android

1. Откройте Telegram и перейдите в **Settings -> Data and Storage -> Proxy Settings**.
2. Нажмите кнопку **WireGuard** в нижнем углу (или зажмите верхнюю панель заголовка экрана Proxy).
3. В карточке **Saved profiles**:
   - Нажмите **Import file**, чтобы выбрать `.conf` прямо из загрузок, **или**
   - Нажмите **QR image**, чтобы считать QR-код из галереи без разрешения на камеру, **или**
   - Скопируйте содержимое `.conf` и нажмите **Paste**.
4. Нажмите **Connect**.

### 3. Голосовые и видеозвонки через WireGuard на Android

- Опция **Route voice & video calls** включена по умолчанию.
- Пока она включена и туннель активен:
  - И сигнализация звонков (`MTProto`), и медиапоток в реальном времени (`tgcalls` UDP/TCP) проходят через ваш шифрованный сервер WireGuard по отдельным локальным реле `127.0.0.1` для каждого эндпоинта (`voip_relay.go`).
  - Прямые соединения peer-to-peer (`P2P`) через UDP автоматически отключаются на время работы туннеля, чтобы собеседник никогда не увидел ваш реальный IP-адрес провайдера.
- При нажатии **Disconnect** WireGuard Plus аккуратно возвращает предыдущие настройки прокси Telegram.

### 4. Проверка маршрута туннеля

Нажмите **Verify route & calls** в любой момент при подключенном туннеле (на Windows или Android), чтобы выполнить сквозную проверку:
1. **Exit IP и страна**: выполняет реальное TLS-рукопожатие до `one.one.one.one` внутри туннеля и показывает точный публичный IP и страну, которые видят внешние серверы.
2. **Дата-центры Telegram**: измеряет прямую TCP-доступность и задержку до DC Telegram через туннель.
3. **Голосовые и видеозвонки**: открывает живую сессию SOCKS5 `UDP ASSOCIATE` и отправляет шифрованный UDP-запрос через пир WireGuard для проверки готовности UDP-медиа.

### 5. Решение проблем на Android

| Симптом | Причина | Решение |
|---------|-------|----------|
| **Таймаут рукопожатия / ошибка проверки маршрута** | Устарели ключи пира или провайдер блокирует UDP-порт `51820` | Сгенерируйте свежие ключи WireGuard, включите **Standard DPI bypass** или **Strong DPI bypass (AWG 1.5)** в разделе **DPI obfuscation, MTU & QR export** или выберите эндпоинт на другом UDP-порту (например, `443` или `53`). |
| **В звонках отображается "TCP fallback"** | Ваш VPN-провайдер режет исходящий UDP на порт `53` внутри туннеля или ограничивает форвардинг UDP | Звонки все равно пройдут через TCP-отражатель Telegram внутри туннеля; переход на полноценный UDP-пир WireGuard снизит задержку. |
| **Кнопка WireGuard не появляется в Proxy Settings** | Модуль не вшит или не выбран в области видимости LSPatch/LSPosed | Перепатчите Telegram в режиме LSPatch Portable, отметив `WireGuardPlus-2.2.0.apk` (или `-arm64-v8a.apk`) в **Embed modules** (либо отметьте Telegram в разделе **Modules**). |
| **Постоянно висит уведомление "Continuity Guard Active"** | Однократный тихий режим еще не активирован, работает безопасный foreground-режим | Откройте **WireGuard Plus**, убедитесь, что включена опция **Run silently in background without notification**, нажмите **Activate protection & battery exemptions** и выполните однократное сопряжение по 6-значному коду Wireless Debugging (или выдайте root). |
| **Нет пункта Wireless Debugging** | Скрыты параметры разработчика | Откройте **Settings -> About phone -> Software information** в Android, нажмите **Build number** 7 раз, затем снова нажмите **Activate protection & battery exemptions** в WireGuard Plus. |
