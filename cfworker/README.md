# nakis Worker

Cloudflare Workers WSS endpoint for nakis. The Worker terminates TLS, speaks
`security:"uuid"` over WebSocket, and opens each tsumux TCP stream with
`request.fetcher.connect()`.

## Deploy

```sh
npx wrangler deploy
npx wrangler secret put UUID
```

`WS_PATH` defaults to `/nakis`. The UUID must match the client and must be set
as a secret, not committed.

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

No certificate, SNI pin or ECH is required by `uuid`; normal WSS certificate
validation still applies to the Worker hostname. UDP is not available.

## Path

The Worker keeps the GrainTCP data path: concurrent dial racing,
opportunistic upload grain, download grain gate, BYOB target reads and no
WebSocket compression. The authentication and frames are nakis: empty-binding
UUID Proof, `nudp.nakis.arpa` Hello, and tsumux.

Data path design follows [GrainTCP](https://github.com/ToiCF/GrainTCP). The code here is an independent nakis implementation: UUID Proof/Hello and tsumux replace the VLESS header.
