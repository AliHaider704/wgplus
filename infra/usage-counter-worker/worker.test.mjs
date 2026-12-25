import assert from "node:assert/strict";
import test from "node:test";
import { createWorkerHandler } from "./worker.js";

function createMockCache() {
  const store = new Map();
  return {
    store,
    async match(key) {
      const k = typeof key === "string" ? key : key.url;
      const res = store.get(k);
      return res ? res.clone() : undefined;
    },
    async put(key, res) {
      const k = typeof key === "string" ? key : key.url;
      store.set(k, res.clone());
    },
  };
}

function createMockD1() {
  const rows = new Map();
  const stats = { writes: 0, deletes: 0, counts: 0 };

  function makeStmt(sql, params = []) {
    return {
      bind(...args) {
        return makeStmt(sql, args);
      },
      async first() {
        if (sql.includes("COUNT(*) AS c FROM active_installs")) {
          stats.counts += 1;
          return { c: rows.size };
        }
        if (sql.includes("active24h")) {
          const [d1, d7, d30] = params;
          let a1 = 0, a7 = 0, a30 = 0;
          for (const r of rows.values()) {
            if (r.last_seen_ts >= d1) a1++;
            if (r.last_seen_ts >= d7) a7++;
            if (r.last_seen_ts >= d30) a30++;
          }
          return { active24h: a1, active7d: a7, active30d: a30, storedRows: rows.size };
        }
        return null;
      },
      async all() {
        if (sql.includes("GROUP BY platform, app_version")) {
          const cut = params[0];
          const map = new Map();
          for (const r of rows.values()) {
            if (r.last_seen_ts < cut) continue;
            const k = `${r.platform}|${r.app_version}`;
            map.set(k, (map.get(k) || 0) + 1);
          }
          const results = [];
          for (const [k, count] of map.entries()) {
            const [platform, version] = k.split("|");
            results.push({ platform, version, count });
          }
          return { results };
        }
        if (sql.includes("GROUP BY platform")) {
          const cut = params[0];
          const map = new Map();
          for (const r of rows.values()) {
            if (r.last_seen_ts < cut) continue;
            map.set(r.platform, (map.get(r.platform) || 0) + 1);
          }
          const results = [];
          for (const [platform, count] of map.entries()) {
            results.push({ platform, count });
          }
          return { results };
        }
        return { results: [] };
      },
      async run() {
        if (sql.includes("INSERT INTO active_installs")) {
          stats.writes += 1;
          const [install_hash, platform, app_version, version_code, os_major, bucket_ts, last_seen_ts] = params;
          rows.set(install_hash, {
            install_hash,
            platform,
            app_version,
            version_code,
            os_major,
            bucket_ts,
            last_seen_ts,
          });
          return { meta: { changes: 1 } };
        }
        if (sql.includes("DELETE FROM active_installs")) {
          const [cutoff, limit] = params;
          let removed = 0;
          for (const [k, r] of rows.entries()) {
            if (r.last_seen_ts < cutoff && removed < limit) {
              rows.delete(k);
              removed += 1;
            }
          }
          stats.deletes += removed;
          return { meta: { changes: removed } };
        }
        return { meta: { changes: 0 } };
      },
    };
  }

  return {
    rows,
    stats,
    prepare(sql) {
      return makeStmt(sql);
    },
  };
}

function validPayload(overrides = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const bucketTs = Math.floor(nowSec / 21600) * 21600;
  return {
    schemaVersion: 1,
    installHash: "a".repeat(64),
    platform: "android",
    appVersion: "2.1.3",
    versionCode: 29,
    osMajor: "16",
    bucketTs,
    ...overrides,
  };
}

function makeEnv(db, overrides = {}) {
  return {
    DB: db,
    DEFAULT_NEXT_PING_SEC: "21600",
    MIN_NEXT_PING_SEC: "14400",
    MAX_NEXT_PING_SEC: "86400",
    STALE_DAYS: "35",
    DAILY_WRITE_SOFT_CAP: "80000",
    STATS_READ_TOKEN: "test-secret-stats-token",
    ...overrides,
  };
}

test("strict 7-field validation rejects missing and extra fields", async () => {
  const cache = createMockCache();
  const db = createMockD1();
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(db);

  // Extra field -> 400
  const extraReq = new Request("https://usage.example/v1/ping", {
    method: "POST",
    body: JSON.stringify({ ...validPayload(), ip: "1.2.3.4" }),
  });
  assert.equal((await worker.fetch(extraReq, env)).status, 400);

  // Missing field -> 400
  const missing = validPayload();
  delete missing.osMajor;
  const missingReq = new Request("https://usage.example/v1/ping", {
    method: "POST",
    body: JSON.stringify(missing),
  });
  assert.equal((await worker.fetch(missingReq, env)).status, 400);
  assert.equal(db.stats.writes, 0);
});

test("rejects payload > 512 bytes with 413", async () => {
  const cache = createMockCache();
  const db = createMockD1();
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(db);

  const req = new Request("https://usage.example/v1/ping", {
    method: "POST",
    body: "x".repeat(600),
  });
  assert.equal((await worker.fetch(req, env)).status, 413);
  assert.equal(db.stats.writes, 0);
});

test("edge dedup avoids duplicate D1 write within same bucket", async () => {
  const cache = createMockCache();
  const db = createMockD1();
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(db);
  const body = JSON.stringify(validPayload());

  const r1 = await worker.fetch(
    new Request("https://usage.example/v1/ping", { method: "POST", body }),
    env
  );
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.ok, true);
  assert.equal(j1.dedup, false);
  assert.equal(j1.nextPingSec, 21600);
  assert.equal(db.stats.writes, 1);

  const r2 = await worker.fetch(
    new Request("https://usage.example/v1/ping", { method: "POST", body }),
    env
  );
  assert.equal(r2.status, 200);
  const j2 = await r2.json();
  assert.equal(j2.ok, true);
  assert.equal(j2.dedup, true);
  assert.equal(db.stats.writes, 1);
});

test("adaptive nextPingSec scales up as cached active count grows", async () => {
  const cache = createMockCache();
  const db = createMockD1();
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(db, { DAILY_WRITE_SOFT_CAP: "1000" });

  // Seed 600 active rows (>= softCap/2 -> 24h)
  const nowSec = Math.floor(Date.now() / 1000);
  for (let i = 0; i < 600; i++) {
    const h = i.toString(16).padStart(64, "0");
    db.rows.set(h, {
      install_hash: h,
      platform: "windows",
      app_version: "2.1.3",
      version_code: 20103,
      os_major: "11",
      bucket_ts: Math.floor(nowSec / 21600) * 21600,
      last_seen_ts: nowSec,
    });
  }
  const r = await worker.fetch(
    new Request("https://usage.example/v1/ping", {
      method: "POST",
      body: JSON.stringify(validPayload({ installHash: "f".repeat(64) })),
    }),
    env
  );
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.nextPingSec, 86400);
});

test("/v1/stats enforces constant-time bearer auth and hides install_hash", async () => {
  const cache = createMockCache();
  const db = createMockD1();
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(db);

  // Unconfigured token -> 503
  const rUnconf = await worker.fetch(
    new Request("https://usage.example/v1/stats"),
    makeEnv(db, { STATS_READ_TOKEN: "" })
  );
  assert.equal(rUnconf.status, 503);

  // Bad token -> 401
  const rBad = await worker.fetch(
    new Request("https://usage.example/v1/stats", {
      headers: { Authorization: "Bearer wrong" },
    }),
    env
  );
  assert.equal(rBad.status, 401);

  // Insert one row and fetch stats
  await worker.fetch(
    new Request("https://usage.example/v1/ping", {
      method: "POST",
      body: JSON.stringify(validPayload({ installHash: "b".repeat(64) })),
    }),
    env
  );

  const rOk = await worker.fetch(
    new Request("https://usage.example/v1/stats", {
      headers: { Authorization: "Bearer test-secret-stats-token" },
    }),
    env
  );
  assert.equal(rOk.status, 200);
  const text = await rOk.text();
  assert.equal(text.includes("b".repeat(64)), false);
  const j = JSON.parse(text);
  assert.equal(j.active24h, 1);
  assert.equal(j.byPlatform[0].platform, "android");
  assert.equal(j.byVersion[0].version, "2.1.3");
});

test("scheduled purges stale rows older than STALE_DAYS", async () => {
  const cache = createMockCache();
  const db = createMockD1();
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(db, { STALE_DAYS: "35" });
  const nowSec = Math.floor(Date.now() / 1000);

  db.rows.set("1".repeat(64), {
    install_hash: "1".repeat(64),
    platform: "android",
    app_version: "2.0.0",
    version_code: 20,
    os_major: "15",
    bucket_ts: Math.floor(nowSec / 21600) * 21600,
    last_seen_ts: nowSec - 40 * 86400,
  });
  db.rows.set("2".repeat(64), {
    install_hash: "2".repeat(64),
    platform: "windows",
    app_version: "2.1.3",
    version_code: 20103,
    os_major: "11",
    bucket_ts: Math.floor(nowSec / 21600) * 21600,
    last_seen_ts: nowSec - 2 * 86400,
  });

  await worker.scheduled({}, env, null);
  assert.equal(db.rows.size, 1);
  assert.equal(db.rows.has("2".repeat(64)), true);
  assert.equal(db.stats.deletes, 1);
});

test("unexpected internal error returns sanitized 500 JSON", async () => {
  const cache = createMockCache();
  const brokenDb = {
    prepare() {
      throw new Error("secret internal stack trace");
    },
  };
  const worker = createWorkerHandler(() => cache);
  const env = makeEnv(brokenDb);
  const res = await worker.fetch(
    new Request("https://usage.example/v1/ping", {
      method: "POST",
      body: JSON.stringify(validPayload({ installHash: "c".repeat(64) })),
    }),
    env
  );
  assert.equal(res.status, 500);
  const txt = await res.text();
  assert.equal(txt.includes("secret internal"), false);
  assert.deepEqual(JSON.parse(txt), { ok: false, error: "internal_error" });
});
