# WireGuard Plus Usage Counter Worker (Manual Deploy Only)

Self-hosted Cloudflare Worker + D1 backend for the minimal anonymous usage counter (Option B).
No secrets are stored in this repository. Do **not** deploy automatically from CI.

## Privacy Boundary

- Accepts strictly 7 JSON fields (`<= 512` bytes UTF-8): `schemaVersion`, `installHash`, `platform`, `appVersion`, `versionCode`, `osMajor`, `bucketTs`.
- Worker application code and D1 do **not** store or log client IP addresses, `User-Agent`, or request headers.
- Cloudflare platform invocation logs and traces are disabled in `wrangler.toml` (`enabled = false`, `invocation_logs = false`, `head_sampling_rate = 0`) so platform logs do not capture request headers or IPs.
- `caches.default` edge deduplication and stats caching are **PoP-local** and active only on a **custom domain** (not on `*.workers.dev`).
- Single D1 table (`active_installs`) with zero secondary indexes.
- Daily cron (`17 3 * * *`) purges rows older than 35 days in bounded `LIMIT 5000` batches.
- `GET /v1/stats` returns aggregated counts only (no `install_hash` rows) and requires constant-time Bearer token auth (`STATS_READ_TOKEN`).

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
4. Configure the deployed `https://.../v1/ping` URL in Android (`WgUsageCounter.DEFAULT_ENDPOINT_URL`) and Windows (`defaultUsageCounterEndpointURL`) only when ready for release.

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
