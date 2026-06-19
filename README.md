# tinode-gatekeeper

**Invite-code registration for [Tinode](https://github.com/tinode/chat) — as a drop-in gRPC plugin. No fork, no recompile of Tinode.**

Tinode has no built-in "invite-only" switch. Its only native ways to restrict
sign-ups are an email-domain allowlist, the REST authenticator, or creating
accounts by hand with `tn-cli`. `tinode-gatekeeper` adds a clean fourth option:
a small standalone service that Tinode consults (via its **FireHose** plugin
endpoint) on every account-creation request and **rejects any registration that
doesn't carry a valid invite code** — while leaving login, messaging and every
other feature completely untouched.

```
                    {acc user:"new", tags:["code:AB7K-9QMR"]}
  browser ──TLS──▶ Tinode ──gRPC FireHose──▶ gatekeeper
 (register page)        ◀── CONTINUE (strip code tag) / RESPOND 403 ──┘
                                                   │ SQLite (codes)
                                          admin HTTP API (Bearer token)
                                          POST/GET/DELETE /api/codes
```

- **Zero Tinode fork.** Run stock `tinode/tinode-*` images; just add a `plugins`
  block to the config pointing at the gatekeeper.
- **Only gates registration.** The plugin acts solely on `{acc}` with
  `user:"new"`; account updates, login, email/tel validation and messaging pass
  through unchanged.
- **Admin-generated codes, in real time.** A Bearer-token HTTP API mints,
  lists and revokes codes. Single-use by default; multi-use, unlimited and
  time-limited codes supported.
- **Self-contained.** Pure-Go static binary, SQLite storage, no external deps.

## How the invite code travels

The standalone registration page sends the code as a tag on the `{acc}` packet:
`tags: ["code:<THE-CODE>"]`. The gatekeeper reads it, validates+consumes it, and
on success **strips that tag** (`REPLACE`) so Tinode never stores it; on a
missing/invalid code it returns a `{ctrl}` 403 and registration is rejected
before Tinode processes it. The tag prefix is configurable (`--tag-prefix`).

## Build & run

```sh
go build -o gatekeeper ./cmd/gatekeeper

GATEKEEPER_TOKEN=<your-admin-token> ./gatekeeper \
  --listen 127.0.0.1:40051 \      # gRPC endpoint Tinode connects to
  --admin-listen 127.0.0.1:40052 \# admin HTTP API (keep it private)
  --db /data/gatekeeper.db        # SQLite file
```

Or with Docker:

```sh
docker build -t tinode-gatekeeper .
docker run -d --name gatekeeper -v gk-data:/data \
  -e GATEKEEPER_TOKEN=<your-admin-token> \
  -p 127.0.0.1:40051:40051 -p 127.0.0.1:40052:40052 \
  tinode-gatekeeper
```

## Wire it into Tinode

1. Add the `plugins` block from [`examples/tinode-plugins.json`](examples/tinode-plugins.json)
   to your Tinode config (or mount a full config via `EXT_CONFIG`). It routes
   `{acc}` packets to the gatekeeper and **fails closed** (blocks registration)
   if the gatekeeper is down.
2. Make sure Tinode does **not** also require an email/tel credential for
   registration (leave `acc_validation` empty / unset), so the invite code is
   the only gate.
3. Host [`web/register.html`](web/register.html) (and `web/lib/`) on the same
   origin as your Tinode server (e.g. behind your reverse proxy at `/register/`).

## Admin API

All endpoints require `Authorization: Bearer <GATEKEEPER_TOKEN>`.

```sh
# Mint a single-use code (auto-generated, readable)
curl -X POST -H "Authorization: Bearer $TOKEN" localhost:40052/api/codes
# → {"code":"AB7K-9QMR","max_uses":1,"uses":0,"expires_at":0,"active":true,...}

# Mint a shared code: unlimited uses, expires in 7 days
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"code":"TEAM2026","max_uses":0,"ttl_seconds":604800,"note":"team"}' \
  localhost:40052/api/codes

# List all codes
curl -H "Authorization: Bearer $TOKEN" localhost:40052/api/codes

# Revoke a code
curl -X DELETE -H "Authorization: Bearer $TOKEN" localhost:40052/api/codes/TEAM2026
```

`POST /api/codes` body (all optional): `code` (generated if empty), `max_uses`
(omit → 1 single-use; `0` → unlimited; `N` → N uses), `ttl_seconds` (0 → never
expires), `note`.

## Security notes

- Bind `--admin-listen` to localhost (or a private network) and protect it with
  a strong `GATEKEEPER_TOKEN`. The token comparison is constant-time.
- Keep Tinode's plugin `failure_code` non-zero (e.g. `403`) so registration
  fails **closed** if the gatekeeper is unavailable.
- Codes are normalized to upper-case; redemption is atomic (safe under
  concurrent sign-ups).

## License

MIT — see [LICENSE](LICENSE).
