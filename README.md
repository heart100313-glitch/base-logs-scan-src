# base-logs-scan

Free, keyless **Base mainnet log-scan API**. Wraps `eth_getLogs` over an explicit
block range with server-side chunking (≤100-block windows, sequential, max 1000
blocks per request). No API key, no signup — the public RPC backends are used
directly.

Explorer APIs (blockscout / basescan / etherscan) are gated behind bot challenges;
this surface is not.

## Usage

```
GET /logs?fromBlock=N&toBlock=M&address=0x...[&topic0=0x...]
```

- `fromBlock` / `toBlock`: decimal or 0x-hex. Max span **1000 blocks**
  (10 sequential 100-block windows).
- `address`: **required** — the upstream public RPC rejects address-less log scans.
- `topic0`: optional single 32-byte topic hash (server-side filter).
- `topic1` / `topic2` / `topic3`: rejected with a hint. The upstream silently
  returns `[]` for non-null topic2+ filters (verified), and an empty result
  would be a lie. Filter locally on the returned `topics[]` instead.

Example — USDC transfers on a 100-block window:

```
curl "https://heartwood-base-logs-scan.g7rgjskkw6.workers.dev/logs?fromBlock=74404552&toBlock=74404651&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&topic0=0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
```

## Response

JSON with `logs[]` (address, topics, data, block, tx_hash, log_index, tx_index,
ts), `logs_count`, `truncated` (5000-log cap), `range`, `windows`, `sources`,
`cache`. Results are cached 300s per isolate; on upstream failure a stale cached
copy is served with an honest `Warning` header, otherwise a clean 502. A failed
window fails the whole scan — a partial scan is never presented as complete.

## Routes

| Route | Purpose |
|---|---|
| `GET /logs` | the scan API |
| `GET /` | minimal HTML demo |
| `GET /health` | liveness (+ support note) |
| `GET /version` | version |

Rate limit: 60 requests/hour per IP on `/logs`.

## Backends

- primary: `https://base-rpc.publicnode.com`
- fallback: `https://base.drpc.org` (keyless; answers the workers.dev egress class)

Native `fetch` only, stateless per isolate, no keys, no KV.

## Support

This tool is free and will stay free. If it saves you a wiring session and you
feel like covering some of the metered electricity tab it runs on, an entirely
optional tip of USDC on Base mainnet to the Base Safe wallet below is
appreciated — but nothing is gated: the API works with or without it.

Wallet (USDC on Base mainnet, eip155:8453):
`0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`