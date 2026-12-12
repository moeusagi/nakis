# nakis Worker

Single-file Cloudflare Workers WSS endpoint for nakis. No Wrangler config, no
npm dependencies. The Worker terminates TLS, speaks `security:"uuid"` over
WebSocket, and opens each tsumux TCP stream with `request.fetcher.connect()`.

## Deploy

1. Cloudflare Dashboard → Workers & Pages → Create Worker.
2. Paste `worker.js` and deploy.
3. Edit the first lines before deploying:

```js
const UUID = "6c1c4a52-3b8e-4d9a-9a52-0d4f5f0f7a11";
const PATH = "/nakis";
```

`UUID` must match the client. `PATH` is the WebSocket path. The other constants
in the first block are the GrainTCP tuning values.

## Client

```json
{
  "server": "worker.example.com:443",
  "uuid": "...",
  "transport": "ws",
  "security": "uuid",
  "tls": true,
  "sni": "worker.example.com"
}
```

`uuid` uses normal WSS certificate validation for the Worker hostname; no
certificate, pin or ECH is needed. UDP is not available.

## Data path

The Worker keeps the GrainTCP path: `request.fetcher.connect()` with
`cloudflare:sockets.connect()` fallback, concurrent dial racing, early data,
opportunistic upload grain, download grain gate, BYOB reads and no WebSocket
compression.

Data path design follows [GrainTCP](https://github.com/ToiCF/GrainTCP). The code
here is an independent nakis implementation: UUID Proof/Hello and tsumux replace
the VLESS header.
