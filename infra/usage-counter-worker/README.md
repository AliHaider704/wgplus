# WireGuard Plus Usage Counter Worker (Manual Deploy Only)

Self-hosted Cloudflare Worker + D1 backend for the minimal anonymous usage counter (Option B).
No secrets are stored in this repository. Do **not** deploy automatically from CI.

## Privacy Boundary

- Accepts strictly 7 JSON fields (`<= 512` bytes UTF-8): `schemaVersion`, `installHash`, `platform`, `appVersion`, `versionCode`, `osMajor`, `bucketTs`.
- Worker application code and D1 do **not** store or log client IP addresses, `User-Agent`, or request headers.
- Cloudflare platform invocation logs and traces are disabled in `wrangler.toml` (`enabled = false`, `invocation_logs = false`, `head_sampling_rate = 0`) so platform logs do not capture request headers or IPs.
- `caches.default` edge deduplication and stats caching are **PoP-local** and officially guaranteed only on a **custom domain** (behavior on `*.workers.dev` is best-effort and not guaranteed across all requests or colos). Custom Cloudflare WAF rate-limiting rules strictly require a custom domain.
- Single D1 table (`active_installs`) with zero secondary indexes.
- Daily cron (`17 3 * * *`) purges rows older than 35 days in bounded `LIMIT 5000` batches.
- `GET /v1/stats` returns aggregated counts only (no `install_hash` rows) and requires constant-time Bearer token auth (`STATS_READ_TOKEN`).

## Live Deployment

- Worker URL: `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev`
- Public ingest endpoint: `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping`
- D1 database: `wgplus-usage-counter` (UUID configured in `wrangler.toml`; single `active_installs` table, zero secondary indexes)
- Operator credentials: stored strictly locally in git-ignored `.offline_keys/usage-counter.env` (auto-loaded by `scripts/fetch-usage-stats.py` when env vars are unset)
- `caches.default` & WAF note: `caches.default` PoP-local edge caching is officially guaranteed only on a custom domain (best-effort on `*.workers.dev`, not guaranteed across all requests or colos). Custom Cloudflare WAF rate-limiting rules strictly require a custom domain and are inactive on `*.workers.dev`.

## Manual Setup Steps

1. Create the D1 database and apply schema:
   ```sh
   wrangler d1 create wgplus-usage-counter
   # Copy database_id into wrangler.toml (never commit secrets)
   wrangler d1 execute wgplus-usage-counter --remote --file=schema.sql
   ```
2. Set the stats read secret (generated locally with CSPRNG, never committed):
   ```sh
   wrangler secret put STATS_READ_TOKEN
   ```
3. Deploy the Worker:
   ```sh
   wrangler deploy
   ```
4. The deployed `https://wgplus-usage-counter.samsfuddhcdhfe.workers.dev/v1/ping` URL is wired into Android (`WgUsageCounter.DEFAULT_ENDPOINT_URL`) and Windows (`defaultUsageCounterEndpointURL`).

## Recommended Cloudflare WAF Rules

### Rate Limiting Rule (`POST /v1/ping`)
- Expression:
  ```text
  (http.request.method eq "POST" and http.request.uri.path eq "/v1/ping")
  ```
- Action: `Block` (or `Managed Challenge`), e.g. 20 requests per 1 minute per IP.

### Custom WAF Rule (Restrict Paths & Body Size)
- Expression:
  ```text
  (not http.request.uri.path in {"/v1/ping" "/v1/stats" "/healthz"}) or (http.request.method eq "POST" and http.request.body.size gt 512)
  ```
- Action: `Block`.

## Local Tests

```sh
node --test infra/usage-counter-worker/worker.test.mjs
```
