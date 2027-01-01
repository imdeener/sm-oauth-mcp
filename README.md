# sm-oauth-mcp

[![ci](https://github.com/imdeener/sm-oauth-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/imdeener/sm-oauth-mcp/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Self-hosted Supermemory as a remote MCP server for web AI clients** (tested with Gemini
Connected Apps). One Python 3 file, standard library only.

Supermemory's self-hosted binary (`supermemory-server`) exposes a REST API with a bearer
key and no MCP endpoint. Web AI "connected app" flows (Gemini custom MCP apps) need a
remote HTTPS MCP Streamable HTTP server plus OAuth 2.1 with dynamic client registration
and PKCE. `sm_oauth_mcp.py` is both halves in one process: an MCP server that wraps the
local Supermemory REST API, and an embedded OAuth 2.1 authorization server with an
owner-password consent page.

```
client (Gemini app)
  ├─ GET  /.well-known/oauth-protected-resource/mcp        → resource metadata
  ├─ GET  /.well-known/oauth-authorization-server           → AS metadata (issuer, endpoints, PKCE, DCR)
  ├─ POST /register                                         → dynamic client registration (redirect allowlist)
  ├─ GET  /authorize?...&code_challenge=...                 → 302 to consent page
  ├─ GET  /oauth/approve?txn=…  +  POST (owner password)    → 303 back to client with ?code&state
  ├─ POST /token (authorization_code + code_verifier)       → access + refresh token
  └─ POST /mcp (Bearer)   initialize · tools/list · tools/call
                                                              → http://127.0.0.1:6767 REST (bearer key)
```

## Demo

The consent page a client lands on after the provider's account-linking screen
(served by the bridge itself, shown here from a local test instance):

![Consent page](docs/consent-page.png)

A chat round trip (Gemini Connected Apps):

```
User    Use Supermemory to search my memory about the deploy process
Gemini  → memory_search {"query": "deploy process"}   (namespace omitted = all namespaces)
        ← 3 hits, similarity 0.84 … 0.79
Gemini  Deploys merge to main, the webhook rebuilds the site in 2-3 minutes, ...
```

## Features

- MCP Streamable HTTP (`POST /mcp`), JSON responses, `GET /mcp` → 405 (no SSE stream)
- OAuth 2.1: DCR, authorization code + PKCE S256, refresh rotation with reuse detection,
  RFC 7009 token revocation (`POST /revoke`), RFC 9728 protected-resource metadata,
  RFC 8414 authorization-server metadata
- Owner-password consent page (HTML), constant-time compare, per-IP / global / per-txn
  attempt limits
- State on disk with **sha256-hashed token keys** (`state.json`, 0600, dir 0700)
- 8 Supermemory tools, same behaviour as the stdio `sm-mcp` bridge:
  `memory_add`, `memory_search` (omitting `namespace` searches all namespaces),
  `memory_get`, `memory_update` (delete + re-add, verified), `memory_delete`,
  `memory_list`, `memory_profile`, `memory_namespaces`
- Secret-looking content is refused before it is stored (`SUPERMEMORY_REDACT=1`;
  `memory_add` / `memory_update`, 4000-char content cap); instruction-shaped content gets
  a warning appended to the tool result or a `warning` field on returned JSON
- JSONL audit line per tool call (`audit.jsonl`: tool, namespace, ok, UTF-8 byte size,
  plus `error` (≤300 chars) on failures — never content)

## Requirements

- A running self-hosted Supermemory (`http://127.0.0.1:6767`) and read access to its API
  key file (e.g. `~/.supermemory/api-key` of the Supermemory service user)
- Python 3.9+ (no third-party packages)
- A public HTTPS origin for the issuer. Tailscale Funnel on a **dedicated port** is the
  tested setup (`tailscale funnel --bg --https=8443 http://127.0.0.1:7677`); Cloudflare
  Tunnel or any TLS reverse proxy works too. **Never funnel the Supermemory REST port on
  the same public listener.**
- A client that supports remote MCP over OAuth 2.1 with DCR. Tested end to end with
  **Gemini** (Connected Apps → custom app). Other clients work if their callback URI is
  added to `SMMCP_ALLOWED_REDIRECT_PREFIXES`.

## Quick start (Linux)

```bash
# 1. service user and directories
useradd --system --no-create-home --shell /usr/sbin/nologin smmcp
install -d -m 750 -o root -g smmcp /etc/smmcp
install -d -m 700 -o smmcp -g smmcp /var/lib/smmcp
install -d /opt/smmcp && cp sm_oauth_mcp.py selftest.py /opt/smmcp/

# 2. secrets (owner password is generated for you; re-run to rotate)
python3 /opt/smmcp/sm_oauth_mcp.py gen-owner-password /etc/smmcp/owner-password
install -m 640 -o root -g smmcp <supermemory>/api-key /etc/smmcp/supermemory-key

# 3. env + unit
cp deploy/sm-mcp.env.example /etc/smmcp/sm-mcp.env    # edit SMMCP_PUBLIC_URL
cp deploy/smmcp.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now smmcp
journalctl -u smmcp -n 5 --no-pager

# 4. publish on a dedicated HTTPS port (Tailscale example)
tailscale funnel --bg --https=8443 http://127.0.0.1:7677
curl -s https://<host>:8443/.well-known/oauth-authorization-server
```

Then in Gemini: **Settings → Connected apps → add custom app** → URL
`https://<host>:8443/mcp` → accept the risk notice → approve Google account linking →
type the owner password on the consent page → the dialog lists the 8 actions → Connect.
In chat, ask e.g. *"Use Supermemory to search my memory about &lt;topic&gt;"*. The first
tool call shows a per-tool permission card.

## Endpoints

| method | path | purpose |
|---|---|---|
| GET | `/.well-known/oauth-protected-resource` and `…/mcp` | RFC 9728 metadata (`resource` = `<public>/mcp`) |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 metadata |
| POST | `/register` | DCR; every `redirect_uri` must match an allowlisted prefix |
| GET | `/authorize` | validates client/redirect/PKCE → 302 `/oauth/approve?txn=…` |
| GET | `/oauth/approve` | consent page (owner password form) |
| POST | `/oauth/approve` | verifies password → 303 `redirect_uri?code&state` |
| POST | `/token` | `authorization_code` and `refresh_token` grants |
| POST | `/revoke` | RFC 7009 revocation (client auth required; unknown token → 200) |
| POST | `/mcp` | MCP JSON-RPC (Bearer). 401 with `WWW-Authenticate` otherwise |
| GET/HEAD | `/mcp` | 401 without token, 405 with token (SSE stream not offered) |
| GET | `/health` | liveness |

## Configuration

All via environment (`/etc/smmcp/sm-mcp.env`). See `deploy/sm-mcp.env.example`.

| variable | default | meaning |
|---|---|---|
| `SMMCP_PUBLIC_URL` | `http://127.0.0.1:7677` | public origin used in issuer, metadata, consent links |
| `SMMCP_HOST` / `SMMCP_PORT` | `127.0.0.1` / `7677` | listen address |
| `SMMCP_STATE` | `/var/lib/smmcp/state.json` | clients, codes, hashed tokens, used-refresh tombstones |
| `SMMCP_AUDIT` | `/var/lib/smmcp/audit.jsonl` | tool-call audit log |
| `SMMCP_OWNER_FILE` | `/etc/smmcp/owner-password` | owner password (file) |
| `SUPERMEMORY_BASE_URL` | `http://127.0.0.1:6767` | Supermemory REST base |
| `SUPERMEMORY_KEY_FILE` | `/etc/smmcp/supermemory-key` | Supermemory bearer key file |
| `SMMCP_ALLOWED_REDIRECT_PREFIXES` | six Google callback patterns ending in `*` | comma-separated allowlist. A plain entry is an **exact** `redirect_uri` (e.g. `https://claude.ai/api/mcp/auth_callback`); an entry ending in `*` also accepts one suffix `[A-Za-z0-9_-]{1,128}` (Google's per-connection callback ids) |
| `SMMCP_ACCESS_TTL` / `SMMCP_REFRESH_TTL` | 3600 / 30 d | token lifetimes (seconds) |
| `SMMCP_CODE_TTL` / `SMMCP_TXN_TTL` | 120 / 300 | auth code / consent page lifetime (seconds) |
| `SMMCP_MAX_CLIENTS` | 100 | registered-client cap |
| `SMMCP_MAX_FAILS_IP` / `_GLOBAL` / `_TXN` | 10 / 30 / 5 | wrong-password limits per 10 min / per consent txn |
| `SMMCP_MAX_PENDINGS` / `SMMCP_MAX_REG_PER_IP` | 300 / 20 | pending authorization cap / registrations per IP per 10 min |
| `SUPERMEMORY_DEFAULT_NAMESPACE` | `ops` | namespace used when a tool call omits one (except `memory_search`) |
| `SUPERMEMORY_SEARCH_LIMIT` / `_THRESHOLD` | 6 / 0.6 | default search size / minimum similarity |
| `SUPERMEMORY_DEFAULT_TASK` / `SUPERMEMORY_DREAMING` | `memory` / `dynamic` | Supermemory ingest options |
| `SUPERMEMORY_TIMEOUT` | 120 | HTTP timeout (seconds) for Supermemory REST calls |
| `SUPERMEMORY_REDACT` | 1 | refuse secret-looking content on `memory_add`/`memory_update` (`0` disables) |
| `SUPERMEMORY_API_KEY` | — | fallback when the key file is unreadable (prefer the file) |
| `SMMCP_TRUST_PROXY` | 0 | `1` = take the client IP from the first `X-Forwarded-For` hop when the peer is loopback (Tailscale Funnel / local reverse proxy). Only enable behind a proxy that overwrites the header |
| `SMMCP_REQUEST_TIMEOUT` | 20 | total wall-clock deadline per HTTP request (seconds), bounds slow-loris |

## Operations

- **Rotate the owner password**: `python3 /opt/smmcp/sm_oauth_mcp.py gen-owner-password /etc/smmcp/owner-password`
  (chown `root:smmcp`, chmod 640) — takes effect on the next consent submission.
- **Revoke one token (RFC 7009)**: `POST /revoke` with `token=…` as form data plus the
  client credentials the token was issued to. Unknown tokens answer 200.
- **Revoke every client and token**: `rm /var/lib/smmcp/state.json && systemctl restart smmcp`.
  Clients must reconnect.
- **Logs**: `journalctl -u smmcp` (request lines, registration, token issue, tool-call
  names) and `/var/lib/smmcp/audit.jsonl`.
- **Upgrade**: replace `sm_oauth_mcp.py` and `systemctl restart smmcp`; state survives
  (tokens stay valid across restarts; old plaintext-token state is migrated to hashed
  keys on first load).

## Testing

`selftest.py` drives a running instance over HTTP: discovery, 401 + `WWW-Authenticate`,
DCR allowlist rejections, PKCE failures, code/refresh replay, refresh-reuse family
revocation, per-txn lockout, MCP initialize/list/call against the real Supermemory
store, secret guard, RFC 7009 revocation, refresh-reuse family revocation, cross-client
isolation, code-replay revocation (incl. rotated descendants), JSON-RPC edges, raw
chunked/Content-Length abuse, concurrent consent attempts, unicode namespaces,
probe-namespace cleanup (110 checks).

```bash
# on the host: temporary instance on 7699 with a local test redirect prefix
SMMCP_PORT=7699 SMMCP_PUBLIC_URL=http://127.0.0.1:7699 \
SMMCP_STATE=/tmp/smmcp-test/state.json SMMCP_AUDIT=/tmp/smmcp-test/audit.jsonl \
SMMCP_OWNER_FILE=/tmp/smmcp-test/owner-pass \
SMMCP_ALLOWED_REDIRECT_PREFIXES="http://127.0.0.1:9999/cb/*,https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-*" \
SMMCP_MAX_FAILS_IP=1000 SMMCP_MAX_FAILS_GLOBAL=1000 \
SUPERMEMORY_BASE_URL=http://127.0.0.1:6767 SUPERMEMORY_KEY_FILE=/path/to/api-key \
nohup python3 sm_oauth_mcp.py > /tmp/smmcp-test/server.log 2>&1 &

SELFTEST_LOCKOUT=1 python3 selftest.py http://127.0.0.1:7699 /tmp/smmcp-test/owner-pass /path/to/api-key smmcp-selftest
```

The lockout test burns a consent txn with 5 wrong passwords (6th attempt → 429), so run
the test instance with the raised `SMMCP_MAX_FAILS_*` values above (or wait 10 minutes
between runs).
The 3rd argument (Supermemory key file) enables the probe-namespace cleanup via
`http://127.0.0.1:6767/ns/<probe>`; the optional 5th argument overrides that cleanup
base URL.

CI (`.github/workflows/ci.yml`) runs the same selftest against
`ci/stub_supermemory.py`, an in-memory stand-in for the Supermemory REST API that needs
no real Supermemory install, then runs `ci/chunked_probe.py` — a full OAuth flow whose
final MCP `initialize` request is sent with `Transfer-Encoding: chunked` (the shape
Google's client uses). Run the stub locally the same way:

```bash
python3 ci/stub_supermemory.py --port 6767 --key test-key &
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, controls, residual risks and a
deployment checklist. Summary: the endpoint is public by necessity, the only way in is
the owner password on the consent page (or a token already issued to an allowlisted
redirect), tokens are stored hashed, and the blast radius is Supermemory content
(read/write/delete of memories), not the shell or the filesystem.

## Compatibility notes

- Tested with Gemini Connected Apps (custom MCP app, URL with explicit port works).
- Two concurrent refreshes of the same refresh token are treated as reuse (one wins,
  the family is revoked). Clients should refresh serially.
- `/authorize` redirects back to the client with `error=…` (RFC 6749 §4.1.2.1) for
  `unsupported_response_type`, `invalid_scope` and PKCE problems; only an unknown
  `client_id` or unregistered `redirect_uri` gets a plain 400 (never redirect there).
- Only the `supermemory` scope is accepted; requested scopes are validated and tokens are
  minted with `scope=supermemory`.
- Oversized bodies get `413`; malformed `Content-Length`/chunk framing gets `400`.
- Unknown tools / invalid arguments return JSON-RPC `-32602`; tool execution failures
  return `result.isError=true`.
- `memory_get` honours `include`; `memory_get` on a missing id fails immediately (tool
  error), it no longer polls for 30 s inside the bridge.
- `memory_update` PATCHes the document in place first and only falls back to
  delete + re-add (with a full backup of content/metadata for restore) when the patch
  does not converge.
- `memory_search` across all namespaces skips namespaces that error (partial results)
  and fails only when every namespace failed; namespace lists are de-duplicated.
- Namespaces follow Supermemory's own rule (`[A-Za-z0-9_:-]{1,100}`) and are validated
  locally before the REST path is built; document ids may not contain `/`, `..` or
  control chars; `memory_list.type` is an enum (documents/chunks/memories).
- HTTP/1.1 with `Expect: 100-continue` is answered with `100 Continue`; error responses
  close the connection. Duplicate query parameters on `/authorize` are rejected (400).
- `/authorize` allowlist entries ending in `*` need a non-empty suffix (no empty-suffix
  match); plain entries match exactly (no `..._evil` suffix).
- The consent page CSP deliberately omits `form-action`: Chromium enforces `form-action`
  across **every hop** of a form-POST redirect chain, and Google's account-linking relay
  makes a second hop to a different origin, which aborts the link (stuck consent tab,
  unused code, no `/token` call). The page stays locked down (`default-src 'none'`,
  `style-src 'unsafe-inline'`, `frame-ancestors 'none'`, `base-uri 'none'`,
  `X-Frame-Options: DENY`) and renders no request input besides the escaped client name.
- Google's client calls `GET /mcp` expecting nothing; the server answers 405 — that is
  accepted (the MCP spec allows it when no SSE stream is offered).
- Google sends some `POST /mcp` bodies with `Transfer-Encoding: chunked` and no
  `Content-Length`; the server decodes chunked bodies.
- Claude.ai / other browser MCP clients need their callback URI added to
  `SMMCP_ALLOWED_REDIRECT_PREFIXES` (and `token_endpoint_auth_method` `none` is accepted).

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Please do
not open a public issue for security problems; use GitHub's private vulnerability
reporting as described in [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

Not affiliated with or endorsed by Supermemory or Google. "Supermemory" and "Gemini" are
used only to describe compatibility.
