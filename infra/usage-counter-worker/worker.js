const MAX_BODY_BYTES = 512;
const EXPECTED_KEYS = [
  "schemaVersion",
  "installHash",
  "platform",
  "appVersion",
  "versionCode",
  "osMajor",
  "bucketTs",
];
const EXPECTED_KEY_SET = new Set(EXPECTED_KEYS);
const HASH_RE = /^[0-9a-f]{64}$/;
const VERSION_RE = /^[0-9A-Za-z._-]{1,32}$/;
const OS_MAJOR_RE = /^[A-Za-z0-9._-]{1,16}$/;
const VALID_PLATFORMS = new Set(["android", "windows"]);
const BUCKET_SEC = 21600;
const ESTIMATE_CACHE_KEY = "https://usage-dedup.internal/v1/estimate/active";
const STATS_CACHE_KEY = "https://usage-dedup.internal/v1/stats/cache";
const ESTIMATE_TTL_SEC = 600;
const STATS_TTL_SEC = 300;
const PURGE_BATCH_LIMIT = 5000;
const MAX_PURGE_BATCHES = 20;

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

function jsonResp(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders },
  });
}

function parseIntEnv(val, fallback, minVal = 1, maxVal = Number.MAX_SAFE_INTEGER) {
  const n = Number.parseInt(String(val ?? ""), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(minVal, Math.min(maxVal, n));
}

function computeAdaptiveNextPingSec(activeCount, env) {
  const minSec = parseIntEnv(env?.MIN_NEXT_PING_SEC, 14400, 14400, 86400);
  const defSec = parseIntEnv(env?.DEFAULT_NEXT_PING_SEC, 21600, minSec, 86400);
  const maxSec = parseIntEnv(env?.MAX_NEXT_PING_SEC, 86400, defSec, 86400);
  const softCap = parseIntEnv(env?.DAILY_WRITE_SOFT_CAP, 80000, 1000, 10_000_000);
  // Scale spacing 6h -> 12h -> 24h to stay comfortably under D1 daily write cap.
  if (activeCount >= Math.floor(softCap / 2)) {
    return maxSec;
  }
  if (activeCount >= Math.floor(softCap / 4)) {
    return Math.min(maxSec, Math.max(defSec, 43200));
  }
  return Math.min(maxSec, Math.max(minSec, defSec));
}

async function readBoundedBody(request, maxBytes) {
  const clHeader = request.headers.get("content-length");
  if (clHeader !== null) {
    const cl = Number.parseInt(clHeader, 10);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { tooLarge: true, bytes: null };
    }
  }
  if (!request.body) {
    return { tooLarge: false, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        // ignore cancel errors
      }
      return { tooLarge: true, bytes: null };
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return { tooLarge: false, bytes: out };
}

function validatePayload(obj, nowSec) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return "body must be a JSON object";
  }
  const keys = Object.keys(obj);
  if (keys.length !== EXPECTED_KEYS.length) {
    return "payload must have exactly 7 fields";
  }
  for (const k of keys) {
    if (!EXPECTED_KEY_SET.has(k)) {
      return "unknown field";
    }
  }
  if (obj.schemaVersion !== 1) return "invalid schemaVersion";
  if (typeof obj.installHash !== "string" || !HASH_RE.test(obj.installHash)) return "invalid installHash";
  if (typeof obj.platform !== "string" || !VALID_PLATFORMS.has(obj.platform)) return "invalid platform";
  if (typeof obj.appVersion !== "string" || !VERSION_RE.test(obj.appVersion)) return "invalid appVersion";
  if (!Number.isInteger(obj.versionCode) || obj.versionCode < 1 || obj.versionCode > 10_000_000) {
    return "invalid versionCode";
  }
  if (typeof obj.osMajor !== "string" || !OS_MAJOR_RE.test(obj.osMajor)) return "invalid osMajor";
  if (!Number.isInteger(obj.bucketTs) || obj.bucketTs <= 0 || obj.bucketTs % BUCKET_SEC !== 0) {
    return "invalid bucketTs";
  }
  // Allow modest clock skew (+/- 24h) around the current epoch.
  if (Math.abs(nowSec - obj.bucketTs) > 86400 + BUCKET_SEC) {
    return "bucketTs out of range";
  }
  return null;
}

async function getCachedActiveEstimate(env, cache, ctx) {
  const cached = await cache.match(ESTIMATE_CACHE_KEY);
  if (cached) {
    try {
      const data = await cached.json();
      if (Number.isFinite(data?.count)) return data.count;
    } catch {
      // fall through to D1
    }
  }
  const row = await env.DB.prepare("SELECT COUNT(*) AS c FROM active_installs").first();
  const count = Number(row?.c ?? 0);
  const putReq = new Request(ESTIMATE_CACHE_KEY);
  const putRes = new Response(JSON.stringify({ count }), {
    headers: {
      "content-type": "application/json",
      "cache-control": `public, max-age=${ESTIMATE_TTL_SEC}`,
    },
  });
  const p = cache.put(putReq, putRes);
  if (ctx?.waitUntil) ctx.waitUntil(p);
  else await p;
  return count;
}

async function timingSafeTokenEqual(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !provided || !expected) {
    return false;
  }
  const enc = new TextEncoder();
  const [aHash, bHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(provided)),
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(new Uint8Array(aHash), new Uint8Array(bHash));
  }
  const a = new Uint8Array(aHash);
  const b = new Uint8Array(bHash);
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function handlePing(request, env, ctx, cache) {
  const { tooLarge, bytes } = await readBoundedBody(request, MAX_BODY_BYTES);
  if (tooLarge) {
    return jsonResp(413, { ok: false, error: "payload_too_large" });
  }
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return jsonResp(400, { ok: false, error: "invalid_json" });
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const validationErr = validatePayload(parsed, nowSec);
  if (validationErr) {
    return jsonResp(400, { ok: false, error: validationErr });
  }

  const dedupUrl = `https://usage-dedup.internal/v1/dedup/${parsed.installHash}/${parsed.bucketTs}`;
  const dedupReq = new Request(dedupUrl);
  const hit = await cache.match(dedupReq);
  if (hit) {
    const activeEstimate = await getCachedActiveEstimate(env, cache, ctx);
    const nextPingSec = computeAdaptiveNextPingSec(activeEstimate, env);
    return jsonResp(200, { ok: true, dedup: true, nextPingSec });
  }

  const activeEstimate = await getCachedActiveEstimate(env, cache, ctx);
  const nextPingSec = computeAdaptiveNextPingSec(activeEstimate, env);

  await env.DB.prepare(
    `INSERT INTO active_installs
       (install_hash, platform, app_version, version_code, os_major, bucket_ts, last_seen_ts)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(install_hash) DO UPDATE SET
       platform = excluded.platform,
       app_version = excluded.app_version,
       version_code = excluded.version_code,
       os_major = excluded.os_major,
       bucket_ts = excluded.bucket_ts,
       last_seen_ts = excluded.last_seen_ts`
  )
    .bind(
      parsed.installHash,
      parsed.platform,
      parsed.appVersion,
      parsed.versionCode,
      parsed.osMajor,
      parsed.bucketTs,
      nowSec
    )
    .run();

  const dedupRes = new Response("1", {
    headers: { "cache-control": `public, max-age=${BUCKET_SEC}` },
  });
  const cachePut = cache.put(dedupReq, dedupRes);
  if (ctx?.waitUntil) ctx.waitUntil(cachePut);
  else await cachePut;

  return jsonResp(200, { ok: true, dedup: false, nextPingSec });
}

async function handleStats(request, env, ctx, cache) {
  const expectedToken = typeof env?.STATS_READ_TOKEN === "string" ? env.STATS_READ_TOKEN : "";
  if (!expectedToken) {
    return jsonResp(503, { ok: false, error: "stats_token_unconfigured" });
  }
  const auth = request.headers.get("authorization") || "";
  const match = auth.match(/^Bearer\s+(\S+)$/i);
  const provided = match ? match[1] : "";
  const ok = await timingSafeTokenEqual(provided, expectedToken);
  if (!ok) {
    return jsonResp(401, { ok: false, error: "unauthorized" });
  }

  const cached = await cache.match(STATS_CACHE_KEY);
  if (cached) {
    const bodyText = await cached.text();
    return new Response(bodyText, { status: 200, headers: JSON_HEADERS });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const d1Cut = nowSec - 86400;
  const d7Cut = nowSec - 7 * 86400;
  const d30Cut = nowSec - 30 * 86400;

  const totals = await env.DB.prepare(
    `SELECT
       SUM(CASE WHEN last_seen_ts >= ? THEN 1 ELSE 0 END) AS active24h,
       SUM(CASE WHEN last_seen_ts >= ? THEN 1 ELSE 0 END) AS active7d,
       SUM(CASE WHEN last_seen_ts >= ? THEN 1 ELSE 0 END) AS active30d,
       COUNT(*) AS storedRows
     FROM active_installs`
  )
    .bind(d1Cut, d7Cut, d30Cut)
    .first();

  const byPlatformRows = await env.DB.prepare(
    `SELECT platform, COUNT(*) AS count
     FROM active_installs
     WHERE last_seen_ts >= ?
     GROUP BY platform`
  )
    .bind(d30Cut)
    .all();

  const byVersionRows = await env.DB.prepare(
    `SELECT platform, app_version AS version, COUNT(*) AS count
     FROM active_installs
     WHERE last_seen_ts >= ?
     GROUP BY platform, app_version
     ORDER BY count DESC
     LIMIT 30`
  )
    .bind(d30Cut)
    .all();

  const payload = {
    ok: true,
    generatedAt: nowSec,
    active24h: Number(totals?.active24h ?? 0),
    active7d: Number(totals?.active7d ?? 0),
    active30d: Number(totals?.active30d ?? 0),
    storedRows: Number(totals?.storedRows ?? 0),
    byPlatform: (byPlatformRows?.results || []).map((r) => ({
      platform: String(r.platform),
      count: Number(r.count ?? 0),
    })),
    byVersion: (byVersionRows?.results || []).map((r) => ({
      platform: String(r.platform),
      version: String(r.version),
      count: Number(r.count ?? 0),
    })),
  };

  const jsonBody = JSON.stringify(payload);
  const putRes = new Response(jsonBody, {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": `public, max-age=${STATS_TTL_SEC}`,
    },
  });
  const cachePut = cache.put(new Request(STATS_CACHE_KEY), putRes);
  if (ctx?.waitUntil) ctx.waitUntil(cachePut);
  else await cachePut;

  return new Response(jsonBody, { status: 200, headers: JSON_HEADERS });
}

export async function purgeStaleRows(env) {
  const staleDays = parseIntEnv(env?.STALE_DAYS, 35, 7, 365);
  const cutoff = Math.floor(Date.now() / 1000) - staleDays * 86400;
  let totalDeleted = 0;
  for (let i = 0; i < MAX_PURGE_BATCHES; i++) {
    const res = await env.DB.prepare(
      `DELETE FROM active_installs
       WHERE install_hash IN (
         SELECT install_hash FROM active_installs
         WHERE last_seen_ts < ?
         LIMIT ?
       )`
    )
      .bind(cutoff, PURGE_BATCH_LIMIT)
      .run();
    const deleted = Number(res?.meta?.changes ?? 0);
    totalDeleted += deleted;
    if (deleted < PURGE_BATCH_LIMIT) break;
  }
  return totalDeleted;
}

export function createWorkerHandler(getCache = () => caches.default) {
  return {
    async fetch(request, env, ctx) {
      try {
        const url = new URL(request.url);
        const cache = getCache();
        if (request.method === "POST" && url.pathname === "/v1/ping") {
          return await handlePing(request, env, ctx, cache);
        }
        if (request.method === "GET" && url.pathname === "/v1/stats") {
          return await handleStats(request, env, ctx, cache);
        }
        if (request.method === "GET" && url.pathname === "/healthz") {
          return jsonResp(200, { ok: true });
        }
        return jsonResp(404, { ok: false, error: "not_found" });
      } catch {
        return jsonResp(500, { ok: false, error: "internal_error" });
      }
    },

    async scheduled(_event, env, ctx) {
      const job = purgeStaleRows(env);
      if (ctx?.waitUntil) ctx.waitUntil(job);
      else await job;
    },
  };
}

export default createWorkerHandler();
