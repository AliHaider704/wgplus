<p dir="ltr"><a href="SECURITY.md">English</a> · <a href="SECURITY.ar.md">العربية</a> · <strong>Русский</strong> · <a href="SECURITY.fa.md">فارسی</a> · <a href="SECURITY.zh-CN.md">简体中文</a> · <a href="SECURITY.zh-TW.md">繁體中文</a></p>

# Модель безопасности и конфиденциальности

В этом документе зафиксированы реальные криптографические границы, правила сетевой изоляции и схема хранения данных в **WireGuard Plus** (`v2.2.0`) на **Windows Desktop** и **Android** по фактическому поведению реализации.

---

## 1. Границы маршрутизации трафика (что идет через туннель, а что нет)

| Категория трафика | Идет через туннель WireGuard? | Механизм |
|------------------|----------------------------------|-----------|
| **Клиенты Telegram на Windows (чаты, медиа и загрузки)** | **Да** | Telegram Desktop / Portable / AyuGram / 64Gram / Forkgram / Unigram -> `127.0.0.1:48729` (SOCKS5 RFC 1929 + Process Guard на `iphlpapi` и Authenticode) -> `gVisor netstack` -> `wireguard-go`. |
| **Голосовые и видеозвонки на Windows** | **Да** | Встроенный L3-адаптер Wintun `WireGuardPlusCalls` (`10.254.254.2/30`, MTU `1280`) маршрутизирует строго 9 официальных IPv4-подсетей VoIP Telegram (`91.108.4.0/22`, `91.108.8.0/21`, `91.108.12.0/22`, `91.108.16.0/22`, `91.108.20.0/22`, `91.108.56.0/22`, `149.154.160.0/20`, `91.105.192.0/23`, `185.76.151.0/24`) с исключением петли до эндпоинта, наряду с SOCKS5 `UDP ASSOCIATE 0x03`. Параметр **Calls -> Peer-to-Peer: Nobody** в десктопном Telegram предотвращает прямую утечку IP через P2P. |
| **Сообщения, чаты, каналы и медиа на Android** | **Да** | `ConnectionsManager.setProxySettings` + `native_setProxySettings` для аккаунтов `0..3` -> аутентифицированный SOCKS5 RFC 1929 на `127.0.0.1:<port>` (`SOCKS5 CONNECT 0x01`, либо блэкхол-порт `9` при активном Kill Switch и отключенном туннеле) -> `gVisor netstack` -> `wireguard-go`. |
| **Голосовые и видеозвонки на Android (`1-на-1` и групповые)** | **Да** (при включенной опции *Route voice & video calls*, по умолчанию ВКЛ) | В `"mainconfig"` задается `proxy_enabled_calls = true`, а хуки `Instance.makeNativeInstance` / `VoIPController.start` подставляют аутентифицированный `Instance$Proxy` и заворачивают не-loopback VoIP-эндпоинты через локальные UDP/TCP-реле на `127.0.0.1` (`StartVoipEndpointRelay` -> `gVisor netstack` -> `wireguard-go`). |
| **DNS-запросы внутри приложения для проксируемых соединений** | **Да** | Доменные имена, передаваемые через SOCKS5 (`ATYP = 0x03`) или HTTP CONNECT, резолвятся внутри `gVisor netstack` через указанный DNS туннеля поверх шифрованного канала WireGuard (с опциональным подавлением IPv6 AAAA при активном `BlockIPv6`). |
| **Первичное разрешение имени эндпоинта WireGuard** | **Шифрованный DoH** | `doh.go` резолвит доменное имя эндпоинта напрямую по HTTPS (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9` или пользовательский DoH-сервер) бинарными запросами RFC 8484, отбрасывая bogon/sinkhole IP (`0.0.0.0`, `127.0.0.0/8`) без открытых запросов на порт 53 провайдера. |
| **Сторонние браузеры, игры и остальные приложения ОС** | **Нет** | Другие процессы Windows и внешние браузеры Android продолжают ходить через системный маршрут (или Tailscale / AdGuard / рабочий VPN). `WireGuardPlusCalls` забирает только 9 CIDR звонков Telegram, а сторонние приложения Windows при попытке подключиться к локальному прокси блокируются проверками `iphlpapi` и Authenticode в режиме `Strict`. |

---

## 2. Прозрачность исходящих соединений (без аналитики; opt-in отчеты и минимальный счетчик с opt-out)

В WireGuard Plus **нет сторонних SDK аналитики, рекламных сетей или фоновой отправки краш-отчетов без согласия**. Бинарные файлы инициируют внешние сетевые подключения **исключительно** для следующих задач:

| Назначение | Адрес | Триггер |
|---------|-------------|---------|
| **1. Шифрованный транспорт туннеля** | UDP-`Endpoint` пира из вашего `.conf` (или пир Cloudflare WARP) | Подключение / активная сессия / ручной **Ping all** |
| **2. Шифрованное разрешение эндпоинта через DoH** | `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9` (`RFC 8484` HTTPS) или пользовательский DoH | Подключение, если `Endpoint` указан доменом и включен DoH |
| **3. Проверка маршрута и VoIP** | `one.one.one.one/cdn-cgi/trace`, `1.1.1.1:53` (UDP) и DC Telegram `1/2/4/5` **внутри** активного туннеля (плюс проверка доступности `1.0.0.1:443` / `8.8.8.8:53`) | Нажатие **Verify route & calls** |
| **4. Опциональная регистрация бесплатного WARP** | `https://api.cloudflareclient.com/v0a4471/reg` (анонимная регистрация WireGuard / MASQUE) | Нажатие **+ Smart Cloudflare** |
| **5. Проверка обновлений и заметок о релизе** | `https://api.github.com/repos/AliHaider704/wgplus/releases/latest` (плюс `update-manifest.json` и офлайн-подпись `.sig` двумя ключами Ed25519) | Запуск / ручная проверка обновлений; применяет монотонный минимум `minSupportedVersion` (`v2.2.0` / `versionCode 30`) |
| **6. Опциональные обезличенные отчеты об ошибках** | `https://firestore.googleapis.com/v1/projects/wgplus-qa/databases/(default)/documents/wgplus_diagnostics` (Cloud Firestore только на запись; см. [PRIVACY.ru.md](PRIVACY.ru.md)) | Кнопка **Send report to developer now**, либо автоматически при сбое/аномалии строго после явного согласия (с лимитом частоты) |
| **7. Минимальный анонимный счетчик установок (opt-out в 1 тап)** | `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping` (свой Cloudflare Workers + D1; см. [PRIVACY.ru.md](PRIVACY.ru.md)) | Один адаптивный пинг (`>= 4h`, по умолчанию `6h`), если не отключен в **Diagnostics**: строго 7 полей / `<= 512 B`, меняющийся при смене версии `installHash`, IP не хранится, 100% fail-open |

> **Напоминание о согласии:** автоматическая отправка отчетов об ошибках остается строго выключенной, пока вы явно не дадите согласие (отказ сохраняет opt-in как `false`, очищает ожидающие автоматические данные на Android и пропускает не-ручные элементы очереди на Windows). И на Android, и на Windows диалог согласия намеренно появляется снова при запуске до явного включения, чтобы у пользователя оставалась возможность сообщать о блокировках или сбоях.

---

## 3. Модель безопасности и изоляции на Windows (`desktop-win/`)

- **Манифест запуска и ограниченный VoIP-адаптер:** `wails.exe.manifest` выставляет `requestedExecutionLevel level="asInvoker"`, распаковывая подписанный Wintun (`v0.14.1`) локально (`EnsureWintunDLLForApp`) исключительно для поднятия изолированного адаптера `WireGuardPlusCalls` под 9 CIDR звонков Telegram без изменения системного шлюза по умолчанию.
- **Границы повышения прав при автозапуске и безопасное самообновление:** задача планировщика `/RL HIGHEST` разрешена строго для каталогов с правами Admin ACL (пользовательские и портативные папки работают без повышения прав). `ApplySelfUpdate` выполняет замену с удержанием дескриптора (`GENERIC_READ|DELETE` + `FILE_SHARE_READ`) после проверки офлайн-подписей двумя ключами Ed25519; проверки локальных путей безопасно разворачивают короткие имена Windows `8.3` через `GetLongPathNameW`, блокируя UNC, ADS, обход каталогов (`..`) и точки повторной обработки (reparse points) до сравнения.
- **Loopback-фаервол процессов (`iphlpapi` + Authenticode):** перед проксированием любого TCP-потока на `127.0.0.1` (`SOCKS5` / `HTTP CONNECT`) или приемом UDP-датаграммы на loopback-реле (`UDP ASSOCIATE`) модуль `internal/guard/process_guard_windows.go` запрашивает `GetExtendedTcpTable` / `GetExtendedUdpTable` для получения PID владельца, читает полный путь образа через `QueryFullProcessImageName` (`PROCESS_QUERY_LIMITED_INFORMATION`) и проверяет подпись Authenticode (`WinVerifyTrust` / `verifyAuthenticodeCached`) для исполняемых файлов с совпадающим базовым именем, чтобы подмененные бинарники не обошли режим `Strict`.
- **Локальная аутентификация RFC 1929:** для каждой установки генерируются случайные учетные данные `SocksUser` / `SocksPass`, проверяемые за константное время (`crypto/subtle.ConstantTimeCompare`) как на SOCKS5, так и на опциональном HTTP CONNECT слушателе.
- **Криптография локального хранилища и портативных бэкапов:**
  - `PrivateKey`, `PresharedKey` и `SocksPass` шифруются в покое средствами Windows DPAPI (`windows.CryptProtectData` с привязанной к приложению энтропией `WireGuardPlus-Windows-DPAPI-v1` и флагом `CRYPTPROTECT_UI_FORBIDDEN`).
  - Портативные архивы (`.wgplus` формата `wgplus-backup-v1`) выводят ключ из пароля пользователя через **Argon2id** (`t=2, m=64 MiB, p=4`) и шифруют полезную нагрузку **AES-256-GCM**.
- **Граница файловой системы в Portable-режиме:** наличие `portable.flag` (или существующей папки `wgplus-data/`) рядом с `WireGuardPlus.exe` удерживает `state.json` и профиль WebView2 строго внутри `./wgplus-data/`, не затрагивая `%LOCALAPPDATA%`.

---

## 4. Криптографические примитивы и модель хранения на Android

- **Протокол туннеля:** официальный `golang.zx2c4.com/wireguard` (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) с обменом ключами Curve25519, опциональным 256-битным `PresharedKey` для постквантовой стойкости, аутентифицированным шифрованием ChaCha20-Poly1305 и хэшированием BLAKE2s.
- **Обфускация AmneziaWG 1.0 / 1.5:** вычисляет публичный ключ Curve25519 отвечающей стороны, чтобы корректно пересчитать теги BLAKE2s-128 `MAC1` при подмене заголовков (`H1`-`H4`) или добавлении паддинга в рукопожатие (`S1`/`S2`), тогда как 3 байта `Reserved` для Cloudflare WARP записываются в позиции `[1..3]` после стандартного расчета WireGuard `MAC1`/`MAC2` и очищаются перед проверкой входящего `MAC1` (байты `[1..3]` -> `0x00`).
- **Хранение учетных данных на Android:** `PrivateKey`, `PresharedKey` и встроенный RSA-2048 приватный ключ Wireless ADB (`BuiltinAdbKeyManager`) перед записью шифруются неизвлекаемым 256-битным ключом `AES/GCM/NoPadding` (`enc:v1:`) внутри `AndroidKeyStore` (`API 23+`) либо файловым ключом AES-256-GCM с правами `0600` (`enc:v2:`) внутри `noBackupFilesDir`, если Keystore недоступен (сохранение в открытом виде удалено; при ошибке шифрования выбрасывается `IllegalStateException`). Временные ошибки TEE/Keystore никогда не удаляют существующий алиас Keystore.
- **Стек обновлений и криптографии Android (`v2.2.0`):** зафиксирована версия `bcprov-jdk15to18:1.87` для офлайн-проверки двойной подписи Ed25519 файла `update-manifest.json` (монотонный порог `minSupportedVersion`, цепочка из `5` проверок) и `conscrypt-android:2.10.0` для TLS. Обновления уровня Tier 3 устанавливаются нативным `PackageInstaller.Session.openWrite()` без зависимостей (без `FileProvider` и `androidx.core`).
- **Изоляция loopback, IPC и бэкапов на Android:** слушатели биндятся строго на `127.0.0.1`, требуют локальную аутентификацию RFC 1929 SOCKS5 (`performSocks5ClientAuth`), отбрасывают не-loopback UDP-пакеты, извлекают `libgojni.so` с правами `0500` на Android 14+ (строгое выравнивание ELF `PT_LOAD` `16 KB` `0x4000` во всех 64-битных нативных библиотеках), проверяют SHA-256 сертификаты подписи вызывающего в `KeepaliveStatusProvider`, используют бинарный IPC демона `WRITE_FILE` с правами `0600` (`Os.umask(0077)` + `O_NOFOLLOW`), хранят зашифрованные зеркала синхронизации с `enc:m1:` AAD (с зашифрованным `socksPass` и удаленными из открытых зеркал приватными/preshared ключами), шифруют экспортируемые многопрофильные бэкапы (`exportEncryptedBackupV1`) с флагом буфера обмена `IS_SENSITIVE` на Android 13+, ведут ограниченные приватные JSONL-логи крашей `2x512KB`, применяют fail-closed резерв Kill Switch на порту `9` и аутентифицируют команды демону 256-битным токеном (`MessageDigest.isEqual`).
- **Сторож загрузки без чтения данных (Android):** `KeepaliveBridgeListenerService` сконфигурирован с пустым `default_filter_types`, значением `disabled_filter_types="ongoing|conversations|alerting|silent"` и пустыми обработчиками (no-op), поэтому содержимое и метаданные уведомлений никогда не читаются, не сохраняются и не передаются.
