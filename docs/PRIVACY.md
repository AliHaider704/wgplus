<p dir="ltr"><strong>English</strong> · <a href="PRIVACY.ar.md">العربية</a> · <a href="PRIVACY.ru.md">Русский</a> · <a href="PRIVACY.fa.md">فارسی</a> · <a href="PRIVACY.zh-CN.md">简体中文</a> · <a href="PRIVACY.zh-TW.md">繁體中文</a></p>

# Privacy & Transparency

Error reporting is **opt-in and off by default**. When enabled (or when you tap **Send report to developer now**), a sanitized report (device model, OS, app state, relay counters; no messages, contacts, phone numbers or tokens) is uploaded to Cloud Firestore project `wgplus-qa`. Outside opt-in error reports and the opt-out minimal anonymous usage counter described below, no telemetry is sent. Ads and third-party analytics SDKs are never used. This supersedes any older "zero telemetry" wording. Declining keeps automatic uploads disabled; the consent prompt intentionally re-appears on launch until explicit opt-in so users can still opt in to report blocks or crashes.

## Minimal Anonymous Usage Counter (Opt-Out)

To count approximate active installs without third-party analytics or ad SDKs, WireGuard Plus includes a minimal anonymous usage counter sent to our self-hosted Cloudflare Worker (`https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`, backed by D1).

- **Strictly 7 fields / <= 512 bytes UTF-8:** `schemaVersion`, `installHash`, `platform`, `appVersion`, `versionCode`, `osMajor`, and `bucketTs`. Zero extra keys, messages, contacts, configs, keys, or identifiers are sent.
- **Version-rotating `installHash`:** SHA-256 of a local random CSPRNG salt + platform + `appVersion`. It rotates automatically whenever `appVersion` changes and is never tied to a device ID, account, or IP address.
- **Zero IP/header storage in Worker code & D1:** Cloudflare's edge transiently processes client IPs for TLS and routing, while the self-hosted Worker application code and D1 database store and log zero client IP addresses, `User-Agent`, or request headers. Cloudflare platform invocation logs and tracing are disabled in `wrangler.toml` (`observability.enabled = false`, `invocation_logs = false`, `head_sampling_rate = 0`). `caches.default` PoP-local edge caching is officially guaranteed only on a custom domain (behavior on `*.workers.dev` is best-effort and not guaranteed across all requests or colos), and custom Cloudflare WAF rate-limiting rules strictly require a custom domain.
- **Automatic retention purge:** Stale rows older than **35 days** are automatically purged by a daily scheduled job.
- **1-tap opt-out:** Users can disable the counter anytime in **Diagnostics** (Android & Windows). Opting out immediately clears the local salt and stops all pings.
- **Doze-friendly & 100% fail-open:** Pings use adaptive `nextPingSec` spacing (`>= 4h`, default `6h`, capped at `24h`) with zero wake locks, zero alarms, and zero polling loops. On `429`, `5xx`, offline, invalid JSON, or an unconfigured endpoint, the client fails open silently and backs off for at least 4 hours.
