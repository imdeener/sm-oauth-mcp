# Security policy

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** ("Report a vulnerability" under
the Security tab) for this repository. This is a personal project without a paid SLA —
expect a best-effort reply.

Do not open a public issue for auth-bypass, token-handling, or consent-page problems.

## Threat model

`sm_oauth_mcp.py` is meant to be reachable from the public internet (web AI clients
call it from their own servers). Anyone on the internet can reach every endpoint.

Assets, in order of value:

1. **Supermemory content** — everything the tools can read, write and delete, across all
   namespaces of the Supermemory instance the key file points at.
2. **Issued tokens** (access + refresh) and the **client registrations** in `state.json`.
3. **Owner password** — the single human gate on the consent page.
4. **Supermemory bearer key** — read from `SUPERMEMORY_KEY_FILE`; never leaves the host.

Out of scope for this server: the Supermemory binary itself, the network path/TLS
(Tailscale Funnel / Cloudflare Tunnel), the host's user isolation, and the client
(Google/MCP client) side of OAuth.

## Controls

- OAuth 2.1 authorization code flow with **PKCE S256 required**; no implicit or
  password grants. Authorization codes are single use, short-lived, and bound to
  client id, redirect uri and code challenge.
- **Dynamic client registration** is open (as MCP requires) but every `redirect_uri`
  must match an allowlisted prefix *and* a strict suffix (`[A-Za-z0-9_-]{1,128}`).
  Default allowlist: the six Google account-linking callback hosts. Registration is
  rate-limited per IP and capped in total.
- Consent page is gated by the **owner password**, compared with
  `secrets.compare_digest`, served with `Cache-Control: no-store`, `X-Frame-Options:
  DENY`, a restrictive CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy:
  no-referrer`. Its one HTML input (`client_name`) is escaped; nothing else from the
  request is rendered.
- Consent transactions: random 192-bit ids, TTL, single-use atomic pop (two concurrent
  submissions cannot mint two codes), 5 wrong passwords burn the transaction, plus
  per-IP and global sliding-window limits on wrong passwords.
- Tokens: 256-bit random; stored in `state.json` as **sha256(token)** so a copied state
  file cannot be replayed. Access TTL 1 h, refresh TTL 30 d with **rotation**;
  presenting a rotated refresh token again revokes the whole token family for that
  client.
- **Revocation**: RFC 7009 `POST /revoke` lets the owning client revoke an access or
  refresh token (client authentication required). Revoked refresh tokens are tombstoned
  like rotated ones, so a later replay still triggers family revocation.
- `state.json` is written atomically with mode 0600 inside a 0700 directory; codes,
  tokens and refresh tombstones are pruned on load and on every mutation.
- The MCP endpoint requires a valid bearer token; missing/invalid gets 401 with
  `WWW-Authenticate: Bearer resource_metadata=…`.
- Tool inputs are validated; response sizes are capped; Supermemory REST calls happen
  server-side against `127.0.0.1` only. The server performs **no outbound requests to
  user-supplied URLs** (no SSRF surface).
- Content guard: values that look like credentials are refused by `memory_add` /
  `memory_update`; instruction-injection patterns are annotated in the tool result.
- Socket timeout on the listener (20 s) bounds idle/slow connections.

## Residual risks (accepted, documented)

- **Revocation needs the client's own credentials** (RFC 7009 `POST /revoke`); to cut
  off every client at once, delete `state.json` and restart. A stolen refresh token
  stays valid until it is used (rotation then invalidates it and revokes the family),
  revoked, or the TTL expires.
- **state.json is not encrypted**: tokens are hashed, but `client_secret`s are stored
  so client authentication can be checked; anyone with root on the host already controls
  the service.
- **Owner password is a plaintext file** (`/etc/smmcp/owner-password`, root:smmcp 640).
  It is a single shared secret for all clients; rotate it with the helper command.
- **journald logs request lines** including OAuth query strings (`state`,
  `code_challenge`) — not `code`, not tokens, not tool payloads.
- **Audit log is metadata only** (tool, namespace, ok, byte size). No content is logged.
- **Rate limits are in-memory**: a restart clears them.
- **The owner password gate protects issuance, not usage**: whoever holds a valid access
  or refresh token can use the tools until revocation.
- **Single process, single store**: state is a JSON file; no HA/replication.
- **Restart drops pending consent transactions** (in-memory) — the client has to start
  the connection flow again; issued tokens survive restarts.

## Deployment checklist

- [ ] Funnel/tunnel exposes **only** the bridge port (e.g. `--https=8443`); the
      Supermemory REST port stays loopback/tailnet-only.
- [ ] `/etc/smmcp/owner-password` is 24 random chars (generated, not typed by hand) and
      640 root:smmcp; `/etc/smmcp/supermemory-key` is 640 root:smmcp.
- [ ] `/var/lib/smmcp` is 700 owned by the service user; `state.json` 600; `audit.jsonl`
      readable only by the service user.
- [ ] Systemd unit runs as an unprivileged user with `NoNewPrivileges`,
      `ProtectSystem=strict`, `ReadWritePaths=/var/lib/smmcp`, empty
      `CapabilityBoundingSet` (see `deploy/smmcp.service`).
- [ ] `SMMCP_ALLOWED_REDIRECT_PREFIXES` lists only the callback prefixes of the clients
      you actually use.
- [ ] `tailscale funnel status` shows no other public handler.
- [ ] Review `journalctl -u smmcp` and `audit.jsonl` occasionally for unexpected tool
      calls or `refresh_replay` lines.
