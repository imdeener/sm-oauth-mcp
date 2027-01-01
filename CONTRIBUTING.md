# Contributing

Thanks for taking a look at this project. It is a small, deliberately boring bridge —
contributions that keep it small are the most welcome.

## Ground rules

- **No third-party dependencies.** `sm_oauth_mcp.py` and `selftest.py` must run on a
  stock Python 3.9+ interpreter with the standard library only.
- **English** in code, comments, docs and UI strings.
- **One process, one file** for the server. New files belong in `deploy/`, `ci/` or
  `docs/` unless there is a strong reason.
- **Keep the security model intact.** Anything that touches auth, the consent page,
  tokens or the redirect allowlist needs tests and a note in `SECURITY.md`.

## Development workflow

```bash
git checkout -b my-change

# 1. Run the same checks CI runs, without a real Supermemory install:
python3 ci/stub_supermemory.py --port 6767 --key test-key &
printf 'test-key' > /tmp/sm-key
python3 sm_oauth_mcp.py gen-owner-password /tmp/owner-pass
SMMCP_PORT=7699 SMMCP_PUBLIC_URL=http://127.0.0.1:7699 \
SMMCP_STATE=/tmp/state.json SMMCP_AUDIT=/tmp/audit.jsonl \
SMMCP_OWNER_FILE=/tmp/owner-pass \
SMMCP_ALLOWED_REDIRECT_PREFIXES="http://127.0.0.1:9999/cb/*,https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-*" \
SMMCP_MAX_FAILS_IP=1000 SMMCP_MAX_FAILS_GLOBAL=1000 \
SUPERMEMORY_BASE_URL=http://127.0.0.1:6767 SUPERMEMORY_KEY_FILE=/tmp/sm-key \
python3 sm_oauth_mcp.py &

SELFTEST_LOCKOUT=1 python3 selftest.py http://127.0.0.1:7699 /tmp/owner-pass /tmp/sm-key smmcp-selftest
python3 ci/chunked_probe.py http://127.0.0.1:7699 /tmp/owner-pass
```

2. Push the branch and open a pull request. CI (`.github/workflows/ci.yml`) runs the
   compile check, the selftest and the chunked-POST probe on every PR.
3. Keep commits focused; describe the behaviour that changed, not just the files.

## Reporting bugs / requesting features

Use the issue templates. For bugs, include:

- the client you connected (e.g. Gemini) and whether it was a fresh connection or an
  existing one;
- how the server is published (Tailscale Funnel port, Cloudflare Tunnel, reverse proxy)
  and the Python version;
- the relevant `journalctl -u smmcp` lines **with tokens, codes and passwords removed**;
- whether `selftest.py` passes against the same build.

## Security issues

Do **not** open a public issue. Use GitHub's private vulnerability reporting as described
in [SECURITY.md](SECURITY.md).

## Scope

Out of scope for this repo: changes to the Supermemory server itself, provider-side
OAuth behaviour, and hosting automation for other people's machines.
