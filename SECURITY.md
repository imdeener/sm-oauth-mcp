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
  must match the allowlist: a plain entry is an exact URI; an entry ending in `*`
  accepts one non-empty suffix `[A-Za-z0-9_-]{1,128}` (full match; CR/LF/NUL rejected).
  Default allowlist: the six Google account-linking callback patterns. Registration is
  rate-limited per IP with an atomic check-and-record right before storing the client
  (concurrent requests cannot overshoot) and capped in total; invalid registrations do
  not consume quota.
- **Cross-client isolation**: a code, refresh token or rotated-token tombstone is only
  consumed/revoked by the client it was issued to. Foreign attempts get a generic
  `invalid_grant` and never affect the owner's tokens. `used_refresh` tombstones record
  their owner; only revoked/rotated *refresh* tokens are tombstoned (revoking an access
  token does not).
- **Code replay**: reusing a redeemed authorization code returns `invalid_grant` and
  revokes the tokens of that code's family — the initial pair and every token obtained
  by rotating its refresh token (RFC 6749 §4.1.2). Legacy rotated-token tombstones
  from v1.1 (owner unknown) are still treated as reuse.
- **Per-request deadline** (`SMMCP_REQUEST_TIMEOUT`, 20 s): each request gets a
  wall-clock deadline enforced both by the reader wrapper and by a watchdog timer that
  closes the socket, so trickling headers or a trickling body cannot outlive it.
- **Strict HTTP framing**: `Content-Length` and chunk sizes must be plain digits
  (`+`, `_`, `0x` rejected → 400); chunk terminators must be CRLF; a missing trailer
  terminator is 400; `Expect: 100-continue` is answered with `100 Continue`.
- **Client identity behind the proxy**: with `SMMCP_TRUST_PROXY=1` the right-most
  `X-Forwarded-For` hop (the one Tailscale Funnel appends) is used, and only if it
  parses as an IP address; otherwise the loopback peer is used. Values cannot inject
  text into logs or rate-limit keys.
- **Failure accounting** for wrong owner passwords is atomic: an attempt is recorded
  under the failure lock and the response flips to 429 the moment the per-IP / global
  limit is reached; a per-txn counter burns the transaction after 5 attempts.
- Consent page is gated by the **owner password**, compared with
  `secrets.compare_digest`, served with `Cache-Control: no-store`, `X-Frame-Options:
  DENY`, a restrictive CSP (`default-src 'none'; style-src 'unsafe-inline';
  frame-ancestors 'none'; base-uri 'none'`; `form-action` is intentionally omitted
  because Chromium enforces it across redirect hops and the account-linking relay
  makes a second hop to another origin, which would break linking),
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. Its one HTML
  input (`client_name`) is escaped; nothing else from the request is rendered.
- Consent transactions: random 192-bit ids, TTL, single-use atomic pop (two concurrent
  submissions cannot mint two codes); the attempt counter is incremented atomically
  under the pending lock (5 wrong passwords burn the transaction, the 6th attempt gets
  429), plus per-IP and global sliding-window limits on wrong passwords. Behind a
  loopback reverse proxy set `SMMCP_TRUST_PROXY=1` so the per-IP limit keys on
  `X-Forwarded-For` (Tailscale Funnel) instead of 127.0.0.1.
- The consent page is rendered in a single pass, so a client name containing a
  placeholder token cannot inject into the error block. `Retry-After` is sent with 429.
- Tokens: 256-bit random; stored in `state.json` as **sha256(token)** so a copied state
  file cannot be replayed. Access TTL 1 h, refresh TTL 30 d with **rotation**;
  presenting a rotated refresh token again revokes the whole token family for that
  client.
- **Revocation**: RFC 7009 `POST /revoke` lets the owning client revoke an access or
  refresh token (client authentication required). Revoked refresh tokens are tombstoned
  like rotated ones, so a later replay still triggers family revocation.
- `state.json` is written atomically with fsync (file + directory) and mode 0600
  inside a 0700 directory (created 0700); stale `state.json.tmp.*` files from a crash
  are removed at startup; `audit.jsonl` is created 0600 and every line is valid JSON
  (fields are bounded before serialisation, `error` holds up to 300 chars on failures);
  codes, tokens and tombstones are pruned on load and on every mutation. Corrupt or
  non-dict entries in any bucket are ignored instead of crashing startup or requests.
- Namespaces (Supermemory's own rule: `[A-Za-z0-9_:-]{1,100}`) and document ids
  (no `/`, `..` or control chars) are validated before being URL-quoted into Supermemory
  REST paths; `memory_list.type` is an enum. Unexpected upstream namespace names are
  skipped during all-namespace search instead of aborting it.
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
- **`client_secret`s are stored in `state.json`** (needed to authenticate clients);
  they are not hashed the way tokens are. A leaked state file lets the holder use
  registered clients' credentials until those clients are removed.
- **`SMMCP_TRUST_PROXY=1` trusts `X-Forwarded-For`** from loopback peers only. Enable it
  only when a reverse proxy you control (Tailscale Funnel / nginx) sits in front and
  overwrites the header; if the listener is exposed directly, leave it off.
- **journald logs request lines** including OAuth query strings (`state`,
  `code_challenge`) — not `code`, not tokens, not tool payloads.
- **Audit log is metadata only** (tool, namespace, ok, byte size). No content is logged.
- **Rate limits are in-memory**: a restart clears them.
- **The secret guard is best-effort**: it matches common key/credential shapes on the
  content of a single call (PEM blocks, `sk-…`, Stripe/GitHub/Slack/Google/AWS key
  ids, JWTs, bearer tokens, `key=value`-style assignments, 4x4 card numbers with
  separators). Plain 40/64-char hex digests and bare 16-digit numbers are deliberately
  not flagged. A secret split across two calls, encoded, or written in an unusual format
  is not detected; treat the memory store as private data and do not store credentials
  in it at all.
- **Concurrent legitimate refreshes**: if a client sends two refresh requests for the
  same token at once, the second is treated as reuse and the family is revoked (both
  requests fail on the next use). Fail-safe; clients should refresh serially.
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
- [ ] `SMMCP_TRUST_PROXY=1` only when the listener is reachable exclusively via the
      loopback reverse proxy (Tailscale Funnel); otherwise leave it at 0.
- [ ] `SUPERMEMORY_BASE_URL` is loopback (the server logs a warning at startup otherwise).
- [ ] `tailscale funnel status` shows no other public handler.
- [ ] Review `journalctl -u smmcp` and `audit.jsonl` occasionally for unexpected tool
      calls or `refresh_replay` lines.
