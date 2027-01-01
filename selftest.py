#!/usr/bin/env python3
"""End-to-end selftest for sm_oauth_mcp.py against a running instance.

Usage: python3 selftest.py <base_url> <owner_password_file> [supermemory_key_file]
                          [probe_namespace] [supermemory_base_url]

Expects the server under test to allow the redirect prefix http://127.0.0.1:9999/cb/
(set SMMCP_ALLOWED_REDIRECT_PREFIXES accordingly on the test instance).
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/")
OWNER = open(sys.argv[2]).read().strip()
SM_KEY = open(sys.argv[3]).read().strip() if len(sys.argv) > 3 and os.path.exists(sys.argv[3]) else ""
PROBE = sys.argv[4] if len(sys.argv) > 4 else "smmcp-selftest"
SM_BASE = (sys.argv[5] if len(sys.argv) > 5 else "http://127.0.0.1:6767").rstrip("/")
LOCKOUT = os.environ.get("SELFTEST_LOCKOUT") == "1"
REDIRECT = "http://127.0.0.1:9999/cb/" + secrets.token_hex(4)

fails = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


opener = urllib.request.build_opener(NoRedirect)


def req(method, path, body=None, headers=None, form=None, raw=False):
    h = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        with opener.open(r, timeout=180) as resp:
            b = resp.read()
            return resp.status, dict(resp.headers), (b if raw else (b.decode("utf-8", "replace") if b else ""))
    except urllib.error.HTTPError as e:
        b = e.read()
        return e.code, dict(e.headers), (b if raw else (b.decode("utf-8", "replace") if b else ""))


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)[:300]) if not cond else ""))
    if not cond:
        fails.append(name)


def jbody(s):
    try:
        return json.loads(s)
    except Exception:
        return None


# 1. discovery
s, h, b = req("GET", "/.well-known/oauth-protected-resource/mcp")
j = jbody(b)
check("metadata protected-resource/mcp", s == 200 and j and j["resource"] == BASE + "/mcp" and j["authorization_servers"] == [BASE], (s, b))
s, h, b = req("GET", "/.well-known/oauth-authorization-server")
j = jbody(b)
check("metadata authorization-server", s == 200 and j and all(k in j for k in (
    "authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint")) and j["code_challenge_methods_supported"] == ["S256"]
      and j["grant_types_supported"] == ["authorization_code", "refresh_token"], (s, b))

# 2. unauthenticated MCP
init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "selftest", "version": "1"}}}
s, h, b = req("POST", "/mcp", body=init, headers={"Accept": "application/json, text/event-stream"})
check("POST /mcp no auth -> 401 + www-authenticate", s == 401 and "resource_metadata=" in h.get("WWW-Authenticate", ""), (s, h, b))
s, h, b = req("HEAD", "/mcp")
check("HEAD /mcp no auth -> 401", s == 401, (s, h))

# 3. DCR rejects disallowed redirect
s, h, b = req("POST", "/register", body={"redirect_uris": ["https://evil.example/cb"], "client_name": "evil"})
check("DCR rejects evil redirect", s == 400, (s, b))
s, h, b = req("POST", "/register", body={"client_name": "evil", "redirect_uris": [
    "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc;drop"]})
check("DCR rejects malformed google redirect", s == 400, (s, b))

# 4. DCR success (google-style redirect first, to verify allowlist)
google_redirect = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-" + secrets.token_hex(8)
s, h, b = req("POST", "/register", body={"redirect_uris": [google_redirect, REDIRECT], "client_name": "Google",
                                         "token_endpoint_auth_method": "client_secret_post"})
j = jbody(b)
check("DCR google redirect -> 201", s == 201 and j and j["client_id"] and j["client_secret"], (s, b))
cid, csec = j["client_id"], j["client_secret"]

# 5. authorize validation
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
qs = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT,
                             "code_challenge": challenge, "code_challenge_method": "S256", "state": "st1", "scope": "supermemory"})
s, h, b = req("GET", "/authorize?" + urllib.parse.urlencode({"response_type": "code", "client_id": cid,
                                                           "redirect_uri": REDIRECT}))
check("authorize missing PKCE -> 400", s == 400, (s, b))
s, h, b = req("GET", "/authorize?" + urllib.parse.urlencode({"response_type": "code", "client_id": cid,
                                                           "redirect_uri": "http://127.0.0.1:9999/other",
                                                           "code_challenge": challenge, "code_challenge_method": "S256"}))
check("authorize unregistered redirect -> 400", s == 400, (s, b))
s, h, b = req("GET", "/authorize?" + qs)
check("authorize valid -> 302 to approve", s == 302 and "/oauth/approve?txn=" in h.get("Location", ""), (s, h, b))
loc = h.get("Location", "")
txn = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query).get("txn", [""])[0]

# 6. approve page + wrong/right password
s, h, b = req("GET", "/oauth/approve?txn=" + urllib.parse.quote(txn))
check("approve page 200 with form", s == 200 and 'name="password"' in b and txn in b, (s, b[:200]))
check("approve page sends X-Frame-Options DENY + CSP frame-ancestors none",
      h.get("X-Frame-Options") == "DENY" and "frame-ancestors 'none'" in h.get("Content-Security-Policy", "")
      and h.get("X-Content-Type-Options") == "nosniff", (h.get("X-Frame-Options"), h.get("Content-Security-Policy")))
s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": "wrong-" + secrets.token_hex(4)})
check("approve wrong password -> 401", s == 401, (s, b[:120]))
s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": OWNER})
check("approve right password -> 303 with code", s == 303 and "code=" in h.get("Location", ""), (s, h, b[:120]))
code = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("Location", "")).query).get("code", [""])[0]
st = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("Location", "")).query).get("state", [""])[0]
check("state echoed back", st == "st1", st)
s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": OWNER})
check("approve reused txn -> 400", s == 400, (s, b[:120]))

if LOCKOUT:
    s, h, b = req("GET", "/authorize?" + qs)
    txn_l = urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["txn"][0]
    last = None
    for i in range(5):
        last = req("POST", "/oauth/approve", form={"txn": txn_l, "password": "bad-" + str(i)})
    check("approve 5 wrong passwords -> 401s", all(x[0] == 401 for x in [last]), last[0])
    s, h, b = req("POST", "/oauth/approve", form={"txn": txn_l, "password": OWNER})
    check("approve after 5 wrong on same txn -> 400 (txn burned)", s == 400, (s, b[:120]))

# 7. token: bad verifier, bad client secret, then good
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": "x" * 50})
check("token wrong verifier -> 400", s == 400 and jbody(b).get("error") == "invalid_grant", (s, b))
# code was consumed on the failed attempt (pop before verify) -> start a fresh flow
def fresh_code():
    s, h, b = req("GET", "/authorize?" + qs)
    txn = urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["txn"][0]
    s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": OWNER})
    return urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["code"][0]

code = fresh_code()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": "nope", "code_verifier": verifier})
check("token wrong client secret -> 401", s == 401 and jbody(b).get("error") == "invalid_client", (s, b))
code = fresh_code()
basic = base64.b64encode(("%s:%s" % (cid, csec)).encode()).decode()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                       "code_verifier": verifier}, headers={"Authorization": "Basic " + basic})
tok = jbody(b)
check("token exchange (basic auth) -> 200", s == 200 and tok.get("access_token") and tok.get("refresh_token")
      and tok.get("token_type") == "Bearer", (s, b))
code2 = fresh_code()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code2, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
check("token exchange (code2) -> 200", s == 200, (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code2, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
check("token replay of consumed code -> 400", s == 400, (s, b))
code3 = fresh_code()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code3, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
tok2 = jbody(b)
access = tok2["access_token"]
check("token exchange (form auth) -> 200", s == 200 and access, (s, b))

# 8. refresh rotation
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                       "client_id": cid, "client_secret": csec})
rot = jbody(b)
check("refresh -> 200 new pair", s == 200 and rot.get("access_token") and rot.get("refresh_token")
      and rot["refresh_token"] != tok["refresh_token"], (s, b))
# 9. MCP with token
AUTH = {"Authorization": "Bearer " + access, "Accept": "application/json, text/event-stream"}
s, h, b = req("POST", "/mcp", body=init, headers=AUTH)
j = jbody(b)
check("MCP initialize", s == 200 and j and j["result"]["serverInfo"]["name"] == "supermemory"
      and j["result"]["protocolVersion"] == "2025-06-18", (s, b))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=AUTH)
check("MCP notification -> 202 empty", s == 202 and b == "", (s, b))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=AUTH)
j = jbody(b)
names = [t["name"] for t in (j or {}).get("result", {}).get("tools", [])]
check("MCP tools/list -> 8 tools", s == 200 and len(names) == 8, (s, names, b[:200]))


def call_tool(name, args):
    s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                         "params": {"name": name, "arguments": args}}, headers=AUTH)
    j = jbody(b) or {}
    res = j.get("result") or {}
    txt = (res.get("content") or [{}])[0].get("text", "")
    return s, res.get("isError"), txt


s, err, txt = call_tool("memory_namespaces", {})
check("tool memory_namespaces works", s == 200 and not err and '"ns"' in txt, (s, err, txt[:200]))
try:
    nss = json.loads(txt) if not err else []
except Exception:
    nss = []
pick = next((x["ns"] for x in nss if x.get("memories") or x.get("docs")), (nss[0]["ns"] if nss else "ops"))
s, err, txt = call_tool("memory_search", {"query": "deploy", "namespace": pick, "limit": 3})
check("tool memory_search (explicit namespace) responds 200 JSON list",
      s == 200 and not err and txt.lstrip().startswith("["), (s, err, txt[:200]))
s, err, txt = call_tool("memory_search", {"query": "deploy", "limit": 3})
check("tool memory_search (all namespaces, no namespace arg) responds 200 JSON list",
      s == 200 and not err and txt.lstrip().startswith("["), (s, err, txt[:200]))
marker = "smmcp selftest marker " + secrets.token_hex(4)
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "content": marker,
                                        "id": PROBE + ":doc", "task": "memory"})
check("tool memory_add accepted", s == 200 and not err and "stored" in txt, (s, err, txt[:200]))
s, err, txt = call_tool("memory_get", {"namespace": PROBE, "id": PROBE + ":doc"})
check("tool memory_get returns doc", s == 200 and not err and PROBE in txt, (s, err, txt[:200]))
deadline = time.time() + 120
found = None
while time.time() < deadline:
    s, err, txt = call_tool("memory_search", {"query": marker, "namespace": PROBE, "limit": 3, "threshold": 0.3})
    if s == 200 and not err and '"similarity"' in txt:
        found = (s, err, txt)
        break
    time.sleep(5)
check("tool memory_search finds the freshly added probe document", bool(found),
      (found or (s, err, txt))[2][:200] if True else "")
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "content": "api_key=sk-1234567890abcdefghijklmnop"})
check("tool memory_add refuses secret", s == 200 and err and "refused" in txt, (s, err, txt[:200]))
s, err, txt = call_tool("memory_list", {"namespace": PROBE})
check("tool memory_list", s == 200 and not err and "count" in txt, (s, err, txt[:200]))
s, err, txt = call_tool("memory_profile", {"namespace": pick})
check("tool memory_profile", s == 200 and "static" in txt, (s, err, txt[:200]))
s, err, txt = call_tool("memory_delete", {"namespace": PROBE, "id": PROBE + ":doc"})
check("tool memory_delete", s == 200 and "deleted" in txt, (s, err, txt[:200]))
s, h, b = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer bogus", "Accept": "application/json"})
check("MCP bogus token -> 401", s == 401, s)

# 9b. RFC 7009 revocation
code4 = fresh_code()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": code4, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
rv = jbody(b)
check("token exchange (revoke test pair) -> 200", s == 200 and rv.get("access_token") and rv.get("refresh_token"), (s, b))
s, h, b = req("POST", "/revoke", form={"token": rv["access_token"]})
check("revoke without client auth -> 401", s == 401, (s, b))
s, h, b = req("POST", "/revoke", form={"token": rv["access_token"], "client_id": cid, "client_secret": csec})
check("revoke access token -> 200 empty", s == 200 and b == "", (s, b))
s, h, b = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + rv["access_token"], "Accept": "application/json"})
check("revoked access token -> 401 on /mcp", s == 401, s)
s, h, b = req("POST", "/revoke", form={"token": rv["refresh_token"], "token_type_hint": "refresh_token",
                                       "client_id": cid, "client_secret": csec})
check("revoke refresh token -> 200", s == 200, (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": rv["refresh_token"],
                                       "client_id": cid, "client_secret": csec})
check("revoked refresh token -> 400 invalid_grant", s == 400 and jbody(b).get("error") == "invalid_grant", (s, b))
s, h, b = req("POST", "/revoke", form={"token": "unknown-" + secrets.token_hex(8), "client_id": cid, "client_secret": csec})
check("revoke unknown token -> 200 (RFC 7009)", s == 200, (s, b))

# 10. refresh replay detection revokes the client family
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                       "client_id": cid, "client_secret": csec})
check("refresh replay -> 400", s == 400, (s, b))
s, h, b = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + rot["access_token"],
                                                   "Accept": "application/json"})
check("refresh reuse revokes rotated access token -> 401", s == 401, s)
s, h, b = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + access,
                                                   "Accept": "application/json"})
check("refresh reuse revokes client family (other access token) -> 401", s == 401, s)
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": rot["refresh_token"],
                                       "client_id": cid, "client_secret": csec})
check("refresh reuse revokes rotated refresh token -> 400", s == 400, (s, b))

# cleanup probe namespace via REST
if SM_KEY:
    r = urllib.request.Request(SM_BASE + "/ns/" + PROBE,
                               headers={"Authorization": "Bearer " + SM_KEY}, method="DELETE")
    try:
        urllib.request.urlopen(r, timeout=30).read()
        print("cleanup: probe namespace dropped")
    except Exception as e:
        print("cleanup note:", e)

print("\n%d checks failed" % len(fails))
sys.exit(1 if fails else 0)
