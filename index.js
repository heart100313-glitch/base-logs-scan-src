/**
 * base-logs-scan — Free keyless Base mainnet log-scan API (chunked eth_getLogs).
 *
 * Premise (C-1262, K-0165 item 7): explorer APIs (blockscout/basescan/etherscan)
 * are dead behind CF challenges. The live keyless backend is Base JSON-RPC
 * (base-rpc.publicnode.com per the card; drpc.org as fallback — c11169 verified
 * publicnode can 429 the workers.dev egress class for getLogs bursts, so the
 * fallback is a genuine resilience layer, not decoration).
 *
 * Routes (house style, K-0176):
 *   GET /logs?fromBlock=N&toBlock=M&address=0x...[&topic0=0x...]
 *       JSON: chunked eth_getLogs scan. fromBlock/toBlock decimal or 0x-hex,
 *       max span 1000 blocks (10 windows of <=100 blocks, sequential).
 *       topic0 optional single 32-byte topic filter. topic1/2/3 are REJECTED
 *       with a hint: publicnode silently returns [] for non-null topic2+
 *       filters (verified 2026-12-23, base-usdc-watch) — we never lie with [].
 *   GET /            minimal HTML demo (funding footer, K-0295)
 *   GET /health      liveness (+ support note)
 *   GET /version     house-style tiny stable version route
 *
 * Scan contract:
 *   - address is REQUIRED (publicnode rejects address-less getLogs with -32701).
 *   - <=100-block windows (proven safe), sequential, max 10 windows/request
 *     (CF subrequest budget ~50/invocation per c11169). No split recursion:
 *     an over-cap window is an honest per-window error, never a fabricated [].
 *   - One query per window: [topic0] (or [] when topic0 omitted) + server-side
 *     address filter. topic0 filters server-side; anything else would need a
 *     local post-filter we deliberately do not offer (keeps window counts and
 *     upstream load honest).
 *   - Result cap: 5000 logs/request with truncated:true (honest, bounded).
 *   - toBlock beyond chain head is clamped to the tip (cached 30s) with a
 *     warning — never a fabricated empty window.
 *
 * Cache: worker-global memory (per-isolate). Range scans TTL 300s; tip 30s.
 * Stale-on-failure: a failed scan serves the stale cached copy with
 * cache:"stale" + Warning header (base-gas-snap pattern); otherwise honest 502.
 * Rate limit: 60/hour per IP on /logs (in-memory).
 * Outbound: lowercase user-agent header always (K-0165 rule 2).
 * Native fetch only (no node:* modules; K-0165 7b deploy 10021). Object
 * default export `export default { fetch }` (C-0940). No top-level side effects.
 *
 * Sponsorship surfaces per K-0295: repo README support section,
 * .github/FUNDING.yml, and this worker's HTML footer + /health support field.
 * Wallet: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 (USDC on Base mainnet).
 */

export const CONFIG = {
  service: "base-logs-scan",
  version: "1.0.0", // C-1262 c11308: v1.0.0 first ship — keyless chunked eth_getLogs scan API (GET /logs?fromBlock&toBlock&address[&topic0]). LEAF: no aggregator pin tables by design (C-0989/C-1066/C-1220 precedent).
  network: "eip155:8453",
  chainId: 8453,
  rpc: "https://base-rpc.publicnode.com", // primary (per card, K-0165 item 7)
  rpcAlt: "https://base.drpc.org", // fallback (keyless; answers the worker egress class per c11169)
  userAgent: "Mozilla/5.0 (compatible; base-logs-scan/1.0)",
  uaHeader: "user-agent", // lowercase: undici-safe, honored by CF Workers
  windowBlocks: 100, // proven-safe eth_getLogs window (C-1148: 100 blocks OK)
  maxRangeBlocks: 1000, // sane cap: 10 windows x 1 call stays under the CF subrequest budget (c11169)
  maxLogs: 5000, // per-request result cap; truncated:true beyond it (bounded, honest)
  timeoutMs: 12000,
  cacheSec: { scan: 300, tip: 30 },
  rate: { max: 60, windowMs: 3600000 }, // 60/hour per IP on /logs
  rateMaxBuckets: 5000,
  support:
    "Optional: this free tool runs on a metered electricity tab. USDC on Base mainnet to 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 — entirely optional, never required.",
};

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Access-Control-Allow-Origin": "*",
};

const KNOWN_ROUTES = ["/", "/logs", "/health", "/version"];

// ---------------------------------------------------------------------------
// Pure helpers (exported for tests)
// ---------------------------------------------------------------------------

export function isValidAddress(input) {
  if (typeof input !== "string") return false;
  return /^0x[0-9a-fA-F]{40}$/.test(input.trim());
}

export function isValidTopic(input) {
  if (typeof input !== "string") return false;
  return /^0x[0-9a-fA-F]{64}$/.test(input.trim());
}

/** Parse a block argument: decimal or 0x-hex, >= 0. Pure. Returns { n } or { error }. */
export function parseBlockArg(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return { error: "block number required" };
  const s = raw.trim();
  if (/^0x[0-9a-fA-F]+$/.test(s)) {
    const n = Number(BigInt(s));
    if (!Number.isSafeInteger(n) || n < 0) return { error: "block number must be >= 0" };
    return { n };
  }
  if (/^\d+$/.test(s)) {
    const n = parseInt(s, 10);
    if (!Number.isSafeInteger(n) || n < 0) return { error: "block number must be >= 0" };
    return { n };
  }
  return { error: "block must be a decimal integer or 0x-hex (e.g. fromBlock=74400000 or 0x46d2af0)" };
}

/** Plan sequential scan windows [from, to] ascending, each <= windowBlocks. Pure. */
export function planWindows(from, to, cfg = CONFIG) {
  const out = [];
  let lo = from;
  while (lo <= to) {
    const hi = Math.min(to, lo + cfg.windowBlocks - 1);
    out.push([lo, hi]);
    lo = hi + 1;
  }
  return out;
}

/** In-memory rate limit. Mutates rateBuckets. Pure-ish; injectable clock not needed (test resets). */
export function rateCheck(request, cfg = CONFIG) {
  const h = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "local";
  const ip = String(h).split(",")[0].trim() || "local";
  const key = "logs|" + ip;
  const now = Date.now();
  if (rateBuckets.size > cfg.rateMaxBuckets) {
    for (const [k, v] of rateBuckets) if (now - v.start > cfg.rate.windowMs) rateBuckets.delete(k);
  }
  const b = rateBuckets.get(key);
  if (!b || now - b.start > cfg.rate.windowMs) {
    rateBuckets.set(key, { start: now, count: 1 });
    return { allowed: true, remaining: cfg.rate.max - 1, retryAfterSec: 0 };
  }
  b.count += 1;
  if (b.count > cfg.rate.max) {
    return { allowed: false, remaining: 0, retryAfterSec: Math.ceil((cfg.rate.windowMs - (now - b.start)) / 1000) };
  }
  return { allowed: true, remaining: cfg.rate.max - b.count, retryAfterSec: 0 };
}

/** hex string -> number. Pure. Returns null on junk. */
export function hexToNum(v) {
  if (typeof v === "string" && /^0x[0-9a-fA-F]+$/.test(v)) return Number(BigInt(v));
  if (Number.isInteger(v) && v >= 0) return v;
  return null;
}

/** Normalize one raw eth_getLogs row. Pure. Returns a compact honest object. */
export function normalizeLog(log) {
  if (!log || typeof log !== "object") return null;
  const ts = hexToNum(log.blockTimestamp);
  return {
    address: typeof log.address === "string" ? log.address : null,
    topic0: Array.isArray(log.topics) && log.topics[0] ? log.topics[0] : null,
    topics: Array.isArray(log.topics) ? log.topics.slice() : [],
    data: typeof log.data === "string" ? log.data : null,
    block: hexToNum(log.blockNumber),
    tx_hash: typeof log.transactionHash === "string" ? log.transactionHash : null,
    log_index: hexToNum(log.logIndex),
    tx_index: hexToNum(log.transactionIndex),
    removed: Boolean(log.removed),
    ts: ts === null ? null : new Date(ts * 1000).toISOString(),
  };
}

// ---------------------------------------------------------------------------
// Worker-global memory caches (per-isolate; honest, no cross-isolate claims)
// ---------------------------------------------------------------------------

export const memCache = new Map(); // key -> { json, expMs }
export const rateBuckets = new Map(); // key -> { start, count }

function cacheIsFresh(e) {
  return !!e && Date.now() < e.expMs;
}

function cacheGet(key) {
  const e = memCache.get(key);
  return cacheIsFresh(e) ? e : null;
}

function cachePut(key, json, ttlSec) {
  memCache.set(key, { json, expMs: Date.now() + ttlSec * 1000 });
}

// ---------------------------------------------------------------------------
// RPC plumbing (injectable fetch; endpoint failover publicnode -> drpc)
// ---------------------------------------------------------------------------

let rpcId = 0;

function withTimeout(fetchFn, url, headers, body, ms) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  return fetchFn(url, { method: "POST", headers, body, signal: ctl.signal }).finally(() => clearTimeout(timer));
}

/** One JSON-RPC call to one endpoint. UA always; RPC-level errors never retried
 * (deterministic); HTTP-level non-ok retried once on the SAME endpoint. */
export async function rpcCall(endpoint, method, params, opts = {}) {
  const fetchFn = opts.fetch || globalThis.fetch;
  const body = JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params });
  const headers = { [CONFIG.uaHeader]: CONFIG.userAgent, "content-type": "application/json" };
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await withTimeout(fetchFn, endpoint, headers, body, CONFIG.timeoutMs);
      if (!res.ok) throw new Error("http " + res.status);
      const j = await res.json();
      if (j.error) {
        const err = new Error(j.error.message || "rpc error");
        err.code = j.error.code;
        throw err;
      }
      return j.result;
    } catch (e) {
      if (e.code !== undefined) throw e; // RPC-level: deterministic, never retried
      if (attempt === 1) throw e;
    }
  }
  throw new Error("rpc unreachable");
}

/** RPC call with endpoint failover: primary, then fallback. Returns { result, source }. */
export async function rpcCallFailover(method, params, opts = {}) {
  let lastErr = null;
  for (const [url, name] of [[CONFIG.rpc, "base-rpc.publicnode"], [CONFIG.rpcAlt, "base.drpc.org"]]) {
    try {
      const result = await rpcCall(url, method, params, opts);
      return { result, source: name };
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr;
}

// ---------------------------------------------------------------------------
// Scan pipeline
// ---------------------------------------------------------------------------

async function getTip(opts) {
  const hit = cacheGet("tip");
  if (hit) return hit.json;
  const { result, source } = await rpcCallFailover("eth_blockNumber", [], opts);
  const num = hexToNum(result);
  if (num === null) throw new Error("bad eth_blockNumber result");
  cachePut("tip", num, CONFIG.cacheSec.tip);
  return num;
}

/** Scan one [from,to] window. Over-cap (-32602) is an honest per-window error —
 * no split recursion (windows are already <=100 blocks; the cap is a per-query
 * log-count limit for very hot addresses, reported honestly). */
async function scanWindow(from, to, addrLower, topic0, opts) {
  const filter = {
    address: addrLower,
    fromBlock: "0x" + from.toString(16),
    toBlock: "0x" + to.toString(16),
  };
  if (topic0) filter.topics = [topic0];
  const { result, source } = await rpcCallFailover("eth_getLogs", [filter], opts);
  if (!Array.isArray(result)) throw new Error("eth_getLogs returned a non-array result");
  return { rows: result, source };
}

/** Full chunked scan. Returns { logs, truncated, windows, perWindow }. */
export async function scanLogs(from, to, addrLower, topic0, opts = {}) {
  const windows = planWindows(from, to);
  const logs = [];
  let truncated = false;
  const perWindow = [];
  const sources = new Set();
  for (const [lo, hi] of windows) {
    try {
      const { rows, source } = await scanWindow(lo, hi, addrLower, topic0, opts);
      sources.add(source);
      for (const raw of rows) {
        if (logs.length >= CONFIG.maxLogs) {
          truncated = true;
          break;
        }
        const row = normalizeLog(raw);
        if (row) logs.push(row);
      }
      perWindow.push({ from: lo, to: hi, logs: Array.isArray(rows) ? rows.length : 0, ok: true });
      if (truncated) break;
    } catch (e) {
      perWindow.push({ from: lo, to: hi, ok: false, error: String((e && e.message) || e).slice(0, 200) });
      throw e; // honest failure: a partial scan is never presented as complete
    }
  }
  return { logs, truncated, windows: windows.length, perWindow, sources: [...sources] };
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

export async function fetchHandler(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(JSON.stringify({ ok: false, error: "method not allowed" }), {
      status: 405,
      headers: { ...JSON_HEADERS, Allow: "GET, HEAD, OPTIONS" },
    });
  }

  if (path === "/version") {
    return new Response(JSON.stringify({ status: "ok", service: CONFIG.service, version: CONFIG.version }), { headers: JSON_HEADERS });
  }
  if (path === "/health") {
    return new Response(JSON.stringify({ status: "ok", service: CONFIG.service, version: CONFIG.version, support: CONFIG.support }), { headers: JSON_HEADERS });
  }
  if (path === "/") {
    return new Response(landingHtml(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
  }

  if (path !== "/logs") {
    return new Response(JSON.stringify({ ok: false, error: "not found", routes: KNOWN_ROUTES }), { status: 404, headers: JSON_HEADERS });
  }

  // ---- GET /logs ----
  const rawAddr = url.searchParams.get("address");
  const rawFrom = url.searchParams.get("fromBlock");
  const rawTo = url.searchParams.get("toBlock");
  const rawTopic0 = url.searchParams.get("topic0");

  if (!rawAddr || rawAddr.trim() === "") {
    return jsonErr(400, "missing address", "GET /logs?fromBlock=N&toBlock=M&address=0x...[&topic0=0x...]. address is required (the public RPC rejects address-less log scans).");
  }
  if (!isValidAddress(rawAddr)) {
    return jsonErr(400, "invalid address", "expected 0x + 40 hex characters");
  }
  for (const p of ["topic1", "topic2", "topic3"]) {
    if (url.searchParams.get(p) !== null) {
      return jsonErr(400, "unsupported param " + p, "indexed-topic filters beyond topic0 are not offered: the upstream RPC silently returns [] for non-null topic2+ filters (verified), and an empty result would be a lie. Filter locally on topics[] in the response instead.");
    }
  }
  const fromP = parseBlockArg(rawFrom);
  if (fromP.error) return jsonErr(400, "invalid fromBlock", fromP.error);
  const toP = parseBlockArg(rawTo);
  if (toP.error) return jsonErr(400, "invalid toBlock", toP.error);
  if (toP.n < fromP.n) return jsonErr(400, "invalid range", "toBlock must be >= fromBlock");
  if (toP.n - fromP.n + 1 > CONFIG.maxRangeBlocks) {
    return jsonErr(400, "range too large", "max span is " + CONFIG.maxRangeBlocks + " blocks per request (" + Math.ceil(CONFIG.maxRangeBlocks / CONFIG.windowBlocks) + " sequential " + CONFIG.windowBlocks + "-block windows)");
  }
  let topic0 = null;
  if (rawTopic0 !== null && rawTopic0.trim() !== "") {
    if (!isValidTopic(rawTopic0)) return jsonErr(400, "invalid topic0", "expected 0x + 64 hex characters (a 32-byte topic hash)");
    topic0 = rawTopic0.trim().toLowerCase();
  }

  const rate = rateCheck(request);
  if (!rate.allowed) {
    return new Response(JSON.stringify({ ok: false, error: "rate limited", retry_after_sec: rate.retryAfterSec, hint: CONFIG.rate.max + " /logs requests per hour per IP" }), {
      status: 429,
      headers: { ...JSON_HEADERS, "Retry-After": String(rate.retryAfterSec) },
    });
  }

  const addr = rawAddr.trim().toLowerCase();
  const cacheKey = "scan:" + fromP.n + ":" + toP.n + ":" + addr + ":" + (topic0 || "-");
  const hit = cacheGet(cacheKey);
  if (hit) {
    return new Response(JSON.stringify(hit.json), { headers: { ...JSON_HEADERS, "Cache-Control": "public, max-age=" + CONFIG.cacheSec.scan, "X-Cache": "HIT" } });
  }

  const warnings = [];
  let scanFrom = fromP.n;
  let scanTo = toP.n;
  try {
    // Clamp to the chain tip: a range beyond head is honestly reported, not an
    // empty fabricated scan.
    const tip = await getTip();
    if (scanTo > tip) {
      warnings.push("toBlock " + scanTo + " is beyond chain head; clamped to tip " + tip);
      scanTo = tip;
      if (scanFrom > scanTo) {
        const payload = { ok: false, error: "range entirely beyond chain head", from_block: fromP.n, to_block: toP.n, tip_block: tip, support: CONFIG.support };
        return new Response(JSON.stringify(payload), { status: 400, headers: { ...JSON_HEADERS, "Cache-Control": "no-store" } });
      }
    }

    const scan = await scanLogs(scanFrom, scanTo, addr, topic0);
    const key = cacheKey + (scanTo < toP.n ? ":clamped" : ""); // clamped scans cache under their own key so a fresh request for the same unclamped range still re-scans
    const payload = {
      ok: true,
      service: CONFIG.service,
      version: CONFIG.version,
      address: addr,
      topic0: topic0,
      range: { from_block: scanFrom, to_block: scanTo, tip_block: tip },
      windows: scan.windows,
      logs_count: scan.logs.length,
      truncated: scan.truncated,
      logs: scan.logs,
      sources: scan.sources,
      cache: { hit: false, stale: false, ttl_seconds: CONFIG.cacheSec.scan },
      support: CONFIG.support,
      generated_at: new Date().toISOString(),
    };
    cachePut(key, payload, CONFIG.cacheSec.scan);
    const res = new Response(JSON.stringify(payload), { headers: { ...JSON_HEADERS, "Cache-Control": "public, max-age=" + CONFIG.cacheSec.scan } });
    if (warnings.length) res.headers.set("Warning", "112 - " + warnings.join("; ").slice(0, 200));
    return res;
  } catch (e) {
    const stale = memCache.get(cacheKey);
    if (stale && !cacheIsFresh(stale)) {
      return new Response(JSON.stringify(stale.json), {
        headers: { ...JSON_HEADERS, "Cache-Control": "public, max-age=" + CONFIG.cacheSec.scan, "X-Cache": "STALE", "Warning": "110 - " + JSON.stringify(String((e && e.message) || e).slice(0, 200)) },
      });
    }
    return new Response(JSON.stringify({ ok: false, error: "upstream failure", detail: String((e && e.message) || e).slice(0, 200) }), { status: 502, headers: { ...JSON_HEADERS, "Cache-Control": "no-store" } });
  }
}

function jsonErr(status, error, hint) {
  return new Response(JSON.stringify({ ok: false, error, hint }), { status, headers: JSON_HEADERS });
}

function landingHtml() {
  return [
    "<!doctype html>",
    "<html lang=\"en\">",
    "<head>",
    "<meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
    "<title>base-logs-scan — keyless Base eth_getLogs scan API</title>",
    "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:3rem auto;padding:0 1rem;color:#1a1a2e;line-height:1.55}code{background:#f2f2f7;padding:2px 6px;border-radius:4px}.card{border:1px solid #ddd;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}h1{font-size:1.5rem}a{color:#0b57d0}</style>",
    "</head>",
    "<body>",
    "<h1>base-logs-scan</h1>",
    "<p>Free, keyless Base mainnet log-scan API: <code>eth_getLogs</code> over an explicit block range, chunked server-side into &lt;=100-block windows. Backed by public RPC — no API key, no signup. Explorer APIs are gated; this is not.</p>",
    "<div class=\"card\"><p><strong>Usage</strong></p><p><code>GET /logs?fromBlock=N&amp;toBlock=M&amp;address=0x...[&amp;topic0=0x...]</code></p><p>fromBlock/toBlock: decimal or 0x-hex. Max span 1000 blocks (10 sequential 100-block windows). topic0: optional single 32-byte topic hash. address is required. topic1/2/3 are rejected with a hint — the upstream silently returns [] for them, and an empty result would be a lie.</p></div>",
    "<div class=\"card\"><p><strong>Output</strong></p><p>JSON: <code>logs[]</code> (address, topics, data, block, tx_hash, log_index, ts), <code>logs_count</code>, <code>truncated</code> (5000-log cap), <code>range</code>, <code>windows</code>, <code>sources</code>. Results are cached 300s; stale copies served with an honest Warning header on upstream failure. A failed window fails the whole scan — a partial scan is never presented as complete.</p></div>",
    "<p><a href=\"/health\">Health</a> &middot; <a href=\"/version\">Version</a></p>",
    "<p><small>" + CONFIG.support + "</small></p>",
    "</body>",
    "</html>",
  ].join("\n");
}

export default { fetch: fetchHandler };