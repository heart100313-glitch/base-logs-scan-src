/**
 * Offline tests for base-logs-scan (no network; fetch injected per test).
 * Run: node --test worker/base-logs-scan/test.mjs
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CONFIG, isValidAddress, isValidTopic, parseBlockArg, planWindows, normalizeLog,
  rateCheck, rateBuckets, memCache, rpcCall, rpcCallFailover, scanLogs, fetchHandler,
} from "./index.js";

const VERSION_PIN = "1.0.0"; // must match CONFIG.version in index.js (K-0176)
assert.equal(CONFIG.version, VERSION_PIN, "version pin out of sync");

const ADDR = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ADDR2 = "0x" + "ab".repeat(20);
const T0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const TIP = 74404652;

function reset() {
  memCache.clear();
  rateBuckets.clear();
}

function req(path, method = "GET", headers = {}) {
  return new Request("https://base-logs-scan.example" + path, { method, headers });
}

function jsonLog(over = {}) {
  return {
    address: ADDR,
    topics: [T0, "0x" + "0".repeat(63) + "1"],
    data: "0x00",
    blockNumber: "0x46d6a01",
    blockHash: "0xabc",
    blockTimestamp: "0x675e0000",
    transactionHash: "0xdef",
    transactionIndex: "0x1",
    logIndex: "0x2",
    removed: false,
    ...over,
  };
}

// Minimal JSON-RPC fetch stub. getLogs returns `logs` (array) or a canned error.
function rpcStub({ logs = [], getLogsError = null, onCall = null } = {}) {
  const calls = [];
  return {
    calls,
    fetch: async (url, init) => {
      const body = JSON.parse(init.body);
      assert.ok(init.headers["user-agent"], "outbound request must carry a user-agent (K-0165 rule 2)");
      calls.push({ method: body.method, params: body.params, url });
      if (onCall) onCall(body);
      let result;
      if (body.method === "eth_blockNumber") result = "0x" + TIP.toString(16);
      else if (body.method === "eth_getLogs") {
        if (getLogsError) {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: getLogsError }), { status: 200, headers: { "content-type": "application/json" } });
        }
        result = logs;
      } else result = null;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), { status: 200, headers: { "content-type": "application/json" } });
    },
  };
}

function withFetch(stub, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = stub.fetch;
  return Promise.resolve(fn()).finally(() => { globalThis.fetch = orig; });
}

test("version pin parity", () => {
  assert.equal(CONFIG.version, VERSION_PIN);
  assert.match(CONFIG.rpc, /^https:\/\//);
  assert.match(CONFIG.rpcAlt, /^https:\/\//);
});

test("isValidAddress: 0x + 40 hex only", () => {
  assert.equal(isValidAddress(ADDR), true);
  assert.equal(isValidAddress("  " + ADDR + " "), true); // trim-tolerant
  assert.equal(isValidAddress(ADDR2), true);
  assert.equal(isValidAddress("0xdeadbeef"), false);
  assert.equal(isValidAddress("0x" + "z".repeat(40)), false);
  assert.equal(isValidAddress(null), false);
});

test("isValidTopic: 0x + 64 hex only", () => {
  assert.equal(isValidTopic(T0), true);
  assert.equal(isValidTopic("0x" + "0".repeat(64)), true);
  assert.equal(isValidTopic("0x" + "0".repeat(63)), false); // 31 bytes
  assert.equal(isValidTopic("0x" + "0".repeat(65)), false);
  assert.equal(isValidTopic(null), false);
});

test("parseBlockArg: decimal + hex, rejects junk/negative", () => {
  assert.deepEqual(parseBlockArg("12345"), { n: 12345 });
  assert.deepEqual(parseBlockArg("0x46d6a01"), { n: 0x46d6a01 });
  assert.deepEqual(parseBlockArg("0"), { n: 0 });
  assert.ok(parseBlockArg("-1").error);
  assert.ok(parseBlockArg("abc").error);
  assert.ok(parseBlockArg("").error);
  assert.ok(parseBlockArg(null).error);
});

test("planWindows: ascending, each <= windowBlocks", () => {
  const w = planWindows(100, 350);
  assert.deepEqual(w, [[100, 199], [200, 299], [300, 350]]);
  assert.deepEqual(planWindows(5, 5), [[5, 5]]);
  const big = planWindows(0, CONFIG.maxRangeBlocks - 1);
  assert.equal(big.length, Math.ceil(CONFIG.maxRangeBlocks / CONFIG.windowBlocks));
  for (const [lo, hi] of big) assert.ok(hi - lo + 1 <= CONFIG.windowBlocks);
});

test("normalizeLog: honest fields, null-safe", () => {
  const row = normalizeLog(jsonLog());
  assert.equal(row.block, parseInt("0x46d6a01", 16));
  assert.equal(row.topic0, T0);
  assert.equal(row.tx_hash, "0xdef");
  assert.equal(row.ts, new Date(parseInt("0x675e0000", 16) * 1000).toISOString());
  assert.equal(normalizeLog(null), null);
  assert.equal(normalizeLog({}).ts, null);
  assert.equal(normalizeLog({ topics: null }).topics.length, 0);
});

test("rpcCall: RPC-level errors never retried; http errors retried once", async () => {
  reset();
  let calls = 0;
  const errStub = { fetch: async () => { calls++; return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32602, message: "too many results" } }), { status: 200 }); } };
  await assert.rejects(() => rpcCall(CONFIG.rpc, "eth_getLogs", [], { fetch: errStub.fetch }), /too many results/);
  assert.equal(calls, 1, "RPC-level error must not be retried");

  let httpCalls = 0;
  const httpStub = { fetch: async () => { httpCalls++; return new Response("nope", { status: 500 }); } };
  await assert.rejects(() => rpcCall(CONFIG.rpc, "eth_blockNumber", [], { fetch: httpStub.fetch }), /http 500/);
  assert.equal(httpCalls, 2, "HTTP-level failure retried once on the same endpoint");
});

test("rpcCallFailover: falls back to the secondary endpoint", async () => {
  reset();
  const urls = [];
  const stub = {
    fetch: async (url) => {
      urls.push(url);
      if (url === CONFIG.rpc) return new Response("upstream down", { status: 500 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + TIP.toString(16) }), { status: 200 });
    },
  };
  const { result, source } = await rpcCallFailover("eth_blockNumber", [], { fetch: stub.fetch });
  assert.equal(result, "0x" + TIP.toString(16));
  assert.equal(source, "base.drpc.org");
  // primary is tried twice (HTTP-level retry), then the fallback answers:
  assert.deepEqual(urls, [CONFIG.rpc, CONFIG.rpc, CONFIG.rpcAlt]);
});

test("scanLogs: chunks into windows, sequential, one call each", async () => {
  reset();
  const stub = rpcStub({ logs: [jsonLog()] });
  const scan = await withFetch(stub, () => scanLogs(100, 350, ADDR.toLowerCase(), T0, { fetch: stub.fetch }));
  assert.equal(scan.windows, 3);
  const getLogs = stub.calls.filter((c) => c.method === "eth_getLogs");
  assert.equal(getLogs.length, 3);
  assert.deepEqual(getLogs.map((c) => [c.params[0].fromBlock, c.params[0].toBlock]), [
    ["0x64", "0xc7"], ["0xc8", "0x12b"], ["0x12c", "0x15e"],
  ]);
  assert.equal(getLogs[0].params[0].address, ADDR.toLowerCase());
  assert.deepEqual(getLogs[0].params[0].topics, [T0]);
  assert.equal(scan.logs.length, 3);
  assert.equal(scan.truncated, false);
});

test("scanLogs: no topic0 -> no topics key in the filter", async () => {
  reset();
  const stub = rpcStub({ logs: [] });
  await withFetch(stub, () => scanLogs(10, 12, ADDR.toLowerCase(), null, { fetch: stub.fetch }));
  const flt = stub.calls.find((c) => c.method === "eth_getLogs").params[0];
  assert.equal("topics" in flt, false);
});

test("scanLogs: window failure fails the whole scan (never partial-complete)", async () => {
  reset();
  let n = 0;
  const stub = {
    fetch: async () => {
      n++;
      // 3 windows: every primary call fails HTTP-500 twice (rpcCall retry), then
      // drpc fails on its first try with -32602. The window must fail honestly.
      if (n <= 2) return new Response("down", { status: 500 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32602, message: "limit exceeded" } }), { status: 200 });
    },
  };
  await assert.rejects(
    withFetch(stub, () => scanLogs(100, 350, ADDR.toLowerCase(), null, { fetch: stub.fetch })),
    /limit exceeded/,
  );
});

test("scanLogs: maxLogs cap truncates honestly", async () => {
  reset();
  const many = Array.from({ length: 10 }, () => jsonLog());
  const stub = rpcStub({ logs: many });
  const origMax = CONFIG.maxLogs;
  CONFIG.maxLogs = 5;
  try {
    const scan = await withFetch(stub, () => scanLogs(100, 100, ADDR.toLowerCase(), null, { fetch: stub.fetch }));
    assert.equal(scan.logs.length, 5);
    assert.equal(scan.truncated, true);
  } finally {
    CONFIG.maxLogs = origMax;
  }
});

test("/logs: missing/invalid params -> honest 400s", async () => {
  reset();
  let cases = await Promise.all([
    fetchHandler(req("/logs")),
    fetchHandler(req("/logs?fromBlock=1&toBlock=2&address=0xzz")),
    fetchHandler(req(`/logs?fromBlock=1&toBlock=2&address=${ADDR}&topic1=0x${"1".repeat(64)}`)),
    fetchHandler(req(`/logs?fromBlock=5&toBlock=4&address=${ADDR}`)),
    fetchHandler(req(`/logs?fromBlock=1&toBlock=${1 + CONFIG.maxRangeBlocks}&address=${ADDR}`)),
    fetchHandler(req(`/logs?fromBlock=abc&toBlock=2&address=${ADDR}`)),
    fetchHandler(req(`/logs?fromBlock=1&toBlock=2&address=${ADDR}&topic0=0x${"0".repeat(63)}`)),
  ]);
  for (const res of cases) {
    assert.equal(res.status, 400);
    const j = await res.json();
    assert.equal(j.ok, false);
    assert.ok(j.hint, "every 400 carries a hint");
  }
  assert.match((await (await fetchHandler(req(`/logs?fromBlock=1&toBlock=${1 + CONFIG.maxRangeBlocks}&address=${ADDR}`))).json()).hint, /1000/);
});

test("/logs: happy path with clamped tip + cached HIT", async () => {
  reset();
  const stub = rpcStub({ logs: [jsonLog()] });
  const res1 = await withFetch(stub, () => fetchHandler(req(`/logs?fromBlock=${TIP - 50}&toBlock=${TIP + 100}&address=${ADDR}&topic0=${T0}`)));
  assert.equal(res1.status, 200);
  const j1 = await res1.json();
  assert.equal(j1.ok, true);
  assert.equal(j1.range.to_block, TIP, "toBlock beyond head clamps to tip");
  assert.equal(j1.logs_count, 1);
  assert.equal(j1.truncated, false);
  assert.ok(res1.headers.get("Warning"), "clamp warning present");
  assert.match(res1.headers.get("Warning"), /clamped/);

  const res2 = await withFetch(stub, () => fetchHandler(req(`/logs?fromBlock=${TIP - 50}&toBlock=${TIP}&address=${ADDR}&topic0=${T0}`)));
  // different cache key (range differs) -> fresh scan, still 200
  assert.equal(res2.status, 200);
  const callsBefore = stub.calls.filter((c) => c.method === "eth_getLogs").length;
  const res3 = await withFetch(stub, () => fetchHandler(req(`/logs?fromBlock=${TIP - 50}&toBlock=${TIP}&address=${ADDR}&topic0=${T0}`)));
  assert.equal(res3.headers.get("X-Cache"), "HIT");
  assert.equal(stub.calls.filter((c) => c.method === "eth_getLogs").length, callsBefore, "cache HIT makes no upstream call");
});

test("/logs: range entirely beyond head -> honest 400", async () => {
  reset();
  const stub = rpcStub({ logs: [] });
  const res = await withFetch(stub, () => fetchHandler(req(`/logs?fromBlock=${TIP + 10}&toBlock=${TIP + 20}&address=${ADDR}`)));
  assert.equal(res.status, 400);
  const j = await res.json();
  assert.match(j.error, /beyond chain head/);
});

test("/logs: upstream failure -> 502, then stale served with Warning", async () => {
  reset();
  const good = rpcStub({ logs: [jsonLog()] });
  const r1 = await withFetch(good, () => fetchHandler(req(`/logs?fromBlock=${TIP - 10}&toBlock=${TIP}&address=${ADDR}`)));
  assert.equal(r1.status, 200);

  // Force the scan cache entry stale (this request is NOT clamped: toBlock == TIP), then break upstream.
  const staleEntry = memCache.get("scan:" + (TIP - 10) + ":" + TIP + ":" + ADDR.toLowerCase() + ":-");
  assert.ok(staleEntry, "cache entry exists before forcing stale");
  staleEntry.expMs = Date.now() - 1;
  const dead = { fetch: async () => new Response("down", { status: 500 }) };
  const r2 = await withFetch(dead, () => fetchHandler(req(`/logs?fromBlock=${TIP - 10}&toBlock=${TIP}&address=${ADDR}`)));
  assert.equal(r2.status, 200, "stale-on-failure serves the cached copy");
  assert.equal(r2.headers.get("X-Cache"), "STALE");
  assert.match(r2.headers.get("Warning") || "", /110 - /);
  const j = await r2.json();
  assert.equal(j.ok, true);

  // No cache at all -> honest 502.
  reset();
  const dead2 = { fetch: async () => new Response("down", { status: 500 }) };
  const r3 = await withFetch(dead2, () => fetchHandler(req(`/logs?fromBlock=${TIP - 10}&toBlock=${TIP}&address=${ADDR}`)));
  assert.equal(r3.status, 502);
});

test("rate limit: 60/hour per IP, Retry-After on 429", async () => {
  reset();
  const stub = rpcStub({ logs: [] });
  for (let i = 0; i < CONFIG.rate.max; i++) {
    await withFetch(stub, () => fetchHandler(req(`/logs?fromBlock=${TIP - 1}&toBlock=${TIP}&address=${ADDR}&x=${i}`)));
  }
  const over = await withFetch(stub, () => fetchHandler(req(`/logs?fromBlock=${TIP - 1}&toBlock=${TIP}&address=${ADDR}&x=over`)));
  assert.equal(over.status, 429);
  assert.ok(over.headers.get("Retry-After"));
});

test("house routes: /version, /health, /, 404, 405", async () => {
  reset();
  const v = await (await fetchHandler(req("/version"))).json();
  assert.equal(v.status, "ok");
  assert.equal(v.service, "base-logs-scan");
  assert.equal(v.version, CONFIG.version);

  const h = await (await fetchHandler(req("/health"))).json();
  assert.match(h.support, /0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6/);

  const home = await fetchHandler(req("/"));
  assert.equal(home.status, 200);
  const html = await home.text();
  assert.match(html, /0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6/, "landing footer carries the funding wallet (K-0295)");

  assert.equal((await fetchHandler(req("/nope"))).status, 404);
  assert.equal((await fetchHandler(req("/version", "POST"))).status, 405);
});