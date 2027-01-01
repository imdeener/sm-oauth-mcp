## Why

<!-- What problem does this solve? One paragraph is enough. -->

## What changed

<!-- Behaviour that changed, not a file list. -->

## Verification

- [ ] `python3 -m py_compile sm_oauth_mcp.py selftest.py ci/*.py`
- [ ] `SELFTEST_LOCKOUT=1 python3 selftest.py …` against the stub → __/109 checks
- [ ] `python3 ci/chunked_probe.py …` → 200
- [ ] Docs updated (README / SECURITY / config table) when behaviour or defaults changed

## Notes

<!-- Security implications, migration notes, follow-ups. -->
