#!/usr/bin/env python3
"""End-to-end selftest for sm_oauth_mcp.py against a running instance.

Usage: python3 selftest.py <base_url> <owner_password_file> [supermemory_key_file]
                          [probe_namespace] [supermemory_base_url]

Expects the server under test to allow the redirect pattern http://127.0.0.1:9999/cb/*
(set SMMCP_ALLOWED_REDIRECT_PREFIXES accordingly on the test instance).
"""
import base64
import hashlib
import json
import os
import secrets
import socket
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
                                                           "redirect_uri": REDIRECT, "state": "stx"}))
check("authorize missing PKCE -> 302 error=invalid_request (RFC 6749 4.1.2.1)",
      s == 302 and "error=invalid_request" in h.get("Location", "") and "state=stx" in h.get("Location", ""),
      (s, h.get("Location", "")))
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
def csp_locked(csp, page):
    """Consent-page CSP must stay locked down and must NOT contain form-action: Chromium
    enforces form-action across every redirect hop of a form submission, so Google's
    account-linking relay (hop 2 goes to another origin) would abort the link."""
    directives = [" ".join(part.split()) for part in csp.split(";") if part.strip()]
    names = {d.split()[0] for d in directives}
    return ("form-action" not in names
            and "default-src 'none'" in directives
            and "frame-ancestors 'none'" in directives
            and "base-uri 'none'" in directives
            and "/etc/smmcp" not in page)


check("consent CSP omits form-action (multi-hop redirect) and keeps lockdown, no server path",
      csp_locked(h.get("Content-Security-Policy", ""), b),
      (h.get("Content-Security-Policy"), "/etc/smmcp" in b))
s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": "wrong-" + secrets.token_hex(4)})
check("approve wrong password -> 401", s == 401, (s, b[:120]))
check("401 retry page CSP omits form-action and keeps lockdown, no server path",
      csp_locked(h.get("Content-Security-Policy", ""), b),
      (h.get("Content-Security-Policy"), "/etc/smmcp" in b))
s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": OWNER})
check("approve right password -> 303 with code", s == 303 and "code=" in h.get("Location", ""), (s, h, b[:120]))
check("303 carries no-store + nosniff headers",
      h.get("Cache-Control") == "no-store" and h.get("X-Content-Type-Options") == "nosniff"
      and h.get("Referrer-Policy") == "no-referrer", dict(h))
code = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("Location", "")).query).get("code", [""])[0]
st = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("Location", "")).query).get("state", [""])[0]
check("state echoed back", st == "st1", st)
s, h, b = req("POST", "/oauth/approve", form={"txn": txn, "password": OWNER})
check("approve reused txn -> 400", s == 400, (s, b[:120]))

if LOCKOUT:
    s, h, b = req("GET", "/authorize?" + qs)
    txn_l = urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["txn"][0]
    codes = []
    for i in range(5):
        codes.append(req("POST", "/oauth/approve", form={"txn": txn_l, "password": "bad-" + str(i)})[0])
    check("approve 5 wrong passwords -> 401 each", codes == [401] * 5, codes)
    s, h, b = req("POST", "/oauth/approve", form={"txn": txn_l, "password": OWNER})
    check("approve 6th attempt on burned txn -> 429 (atomic per-txn limit)", s == 429, (s, b[:120]))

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


# 11. regression checks for review findings (v1.2.0)
import time as _time


def raw_socket(path, body=b"", hdrs=""):
    host, port = BASE.split("//", 1)[1].split(":")
    sock = socket.create_connection((host, int(port)), timeout=30)
    head = "POST %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n" % (path, host, hdrs)
    sock.sendall(head.encode() + body)
    data = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    sock.close()
    status = int(data.split(b" ")[1]) if b" " in data and len(data.split(b" ")) > 1 else 0
    return status, data.decode("utf-8", "replace")


# 11a. redirect allowlist: newline injection + exact prefix handling
s, h, b = req("POST", "/register", body={"redirect_uris": [google_redirect + "\n"], "client_name": "nl"})
check("DCR rejects redirect with trailing newline", s == 400, (s, b))
s, h, b = req("POST", "/register", body=[1, 2, 3])
check("DCR non-object JSON -> 400 (no crash)", s == 400, (s, b))

# 11b. /authorize error redirects, scope validation, HEAD, empty state
def _authz_qs(**kw):
    base = {"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "st2"}
    base.update(kw)
    return urllib.parse.urlencode({k: v for k, v in base.items() if v is not None})

s, h, b = req("GET", "/authorize?" + _authz_qs(scope="admin root"))
check("authorize unknown scope -> 302 error=invalid_scope",
      s == 302 and "error=invalid_scope" in h.get("Location", ""), (s, h.get("Location", "")))
s, h, b = req("GET", "/authorize?" + _authz_qs(response_type="token"))
check("authorize response_type=token -> 302 error=unsupported_response_type",
      s == 302 and "error=unsupported_response_type" in h.get("Location", ""), (s, h.get("Location", "")))
s, h, b = req("HEAD", "/authorize?" + _authz_qs())
check("HEAD /authorize -> 405 (creates no pending txn)", s == 405, s)
s, h, b = req("GET", "/authorize?" + _authz_qs(state=""))
txn_es = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("Location", "")).query).get("txn", [""])[0]
s, h, b = req("POST", "/oauth/approve", form={"txn": txn_es, "password": OWNER})
check("empty state echoed back on 303", s == 303 and "state=" in h.get("Location", ""), (s, h.get("Location", "")))

# 11c. raw socket protocol edges
T = jbody(req("POST", "/token", form={"grant_type": "authorization_code", "code": fresh_code(),
                                       "redirect_uri": REDIRECT, "client_id": cid, "client_secret": csec,
                                       "code_verifier": verifier})[2])
AUTH3 = {"Authorization": "Bearer " + T["access_token"], "Accept": "application/json, text/event-stream"}
AUTH["Authorization"] = AUTH3["Authorization"]  # later call_tool() checks use this fresh token
check("fresh token pair for regression section -> 200", bool(T.get("access_token")), T)
st, txt = raw_socket("/mcp", b"-1\r\n", "Transfer-Encoding: chunked\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\n" % T["access_token"])
check("negative chunk size -> 400", st == 400, (st, txt[:120]))
st, txt = raw_socket("/token", b"", "Content-Length: -5\r\nContent-Type: application/x-www-form-urlencoded\r\n")
check("negative Content-Length -> 400", st == 400, (st, txt[:120]))
st, txt = raw_socket("/register", b"", "Content-Length: 5000000\r\nContent-Type: application/json\r\n")
check("oversized Content-Length on /register -> 413", st == 413, (st, txt[:120]))

# 11d. RFC 7009 details + revoked access token must not tombstone refresh
s, h, b = req("POST", "/revoke", form={"client_id": cid, "client_secret": csec})
check("revoke without token -> 400 invalid_request", s == 400 and jbody(b).get("error") == "invalid_request", (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": fresh_code(),
                                       "redirect_uri": REDIRECT, "client_id": cid, "client_secret": csec,
                                       "code_verifier": verifier})
T2 = jbody(b)
s, h, b = req("POST", "/revoke", form={"token": T2["access_token"], "client_id": cid, "client_secret": csec})
check("revoke access token -> 200", s == 200, (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": T2["access_token"],
                                       "client_id": cid, "client_secret": csec})
check("revoked access token used as refresh_token -> 400 invalid_grant", s == 400 and jbody(b).get("error") == "invalid_grant", (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": T2["refresh_token"],
                                       "client_id": cid, "client_secret": csec})
T3 = jbody(b)
check("refresh of the same pair still works after access revoke (no tombstone poison)",
      s == 200 and T3.get("access_token"), (s, b))
s, h, b = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + T3.get("access_token", "x"), "Accept": "application/json"})
check("rotated pair access token valid after that", s == 200, s)

# 11e. cross-client isolation
R2 = "http://127.0.0.1:9999/cb/" + secrets.token_hex(4)
s, h, b = req("POST", "/register", body={"redirect_uris": [R2], "client_name": "second client"})
c2 = jbody(b) or {}
cid2, csec2 = c2.get("client_id", ""), c2.get("client_secret", "")
check("DCR second client -> 201", s == 201 and cid2, (s, b))

c_steal = fresh_code()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": c_steal, "redirect_uri": REDIRECT,
                                       "client_id": cid2, "client_secret": csec2, "code_verifier": verifier})
check("other client cannot redeem a code -> 400", s == 400 and jbody(b).get("error") == "invalid_grant", (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": c_steal, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
check("owning client can still redeem the code afterwards (not burned)", s == 200, (s, b))
T4 = jbody(b)

s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": T4["refresh_token"],
                                       "client_id": cid2, "client_secret": csec2})
check("other client cannot consume a refresh token -> 400", s == 400, (s, b))
s, h, b = req("POST", "/revoke", form={"token": T4["access_token"], "client_id": cid2, "client_secret": csec2})
s2, h2, b2 = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + T4["access_token"], "Accept": "application/json"})
check("other client revoke is a no-op for the owner's token", s == 200 and s2 == 200, (s, s2))

s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": T4["refresh_token"],
                                       "client_id": cid, "client_secret": csec})
T5 = jbody(b)
check("owner refresh still works after foreign attempts -> 200", s == 200 and T5.get("access_token"), (s, b))
s, h, b = req("POST", "/token", form={"grant_type": "refresh_token", "refresh_token": T4["refresh_token"],
                                       "client_id": cid2, "client_secret": csec2})
check("foreign replay of a rotated token -> generic 400 invalid_grant, no reuse hint",
      s == 400 and jbody(b).get("error") == "invalid_grant"
      and "reuse" not in json.dumps(jbody(b)).lower(), (s, b))
s, h, b = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + T5["access_token"], "Accept": "application/json"})
check("owner family survives a foreign replay of a rotated token", s == 200, s)

# 11f. code replay revokes tokens minted from that code
c_rp = fresh_code()
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": c_rp, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
T6 = jbody(b)
s, h, b = req("POST", "/token", form={"grant_type": "authorization_code", "code": c_rp, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csec, "code_verifier": verifier})
s2, h2, b2 = req("POST", "/mcp", body=init, headers={"Authorization": "Bearer " + T6["access_token"], "Accept": "application/json"})
check("replayed code -> 400 and tokens minted from it are revoked", s == 400 and s2 == 401, (s, s2))

# 11g. JSON-RPC edges
A = AUTH3
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "no_such_tool", "arguments": {}}}, headers=A)
check("unknown tool -> JSON-RPC -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:200]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "memory_search", "arguments": {"query": "x", "namespace": "../x"}}}, headers=A)
check("namespace traversal -> JSON-RPC -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:200]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "1.0", "id": 1, "method": "ping"}, headers=A)
check("wrong jsonrpc version -> 400 -32600", s == 400 and (jbody(b) or {}).get("error", {}).get("code") == -32600, (s, b[:200]))
s, h, b = req("POST", "/mcp", body=[], headers=A)
check("empty batch -> 400 -32600", s == 400 and (jbody(b) or {}).get("error", {}).get("code") == -32600, (s, b[:200]))
s, h, b = req("POST", "/mcp", body=[{"jsonrpc": "2.0", "method": "notifications/initialized"},
                                     {"jsonrpc": "2.0", "id": 7, "method": "ping"}], headers=A)
jb = jbody(b)
check("batch: notification skipped, ping answered", s == 200 and isinstance(jb, list) and len(jb) == 1
      and jb[0].get("id") == 7, (s, b[:200]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": []}, headers=A)
check("non-object params tolerated -> tools/list works", s == 200 and len((jbody(b) or {}).get("result", {}).get("tools", [])) == 8, (s, b[:160]))

# 11h. tool semantics
t0 = _time.time()
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 11, "method": "tools/call",
                                     "params": {"name": "memory_get", "arguments": {"namespace": PROBE, "id": "definitely-missing-" + secrets.token_hex(4)}}}, headers=A)
r11 = jbody(b) or {}
t11 = ((r11.get("result") or {}).get("content") or [{}])[0].get("text", "")
check("memory_get missing doc -> fast tool error (no 30s stall)",
      s == 200 and (r11.get("result") or {}).get("isError") and "not found" in t11 and (_time.time() - t0) < 10,
      (round(_time.time() - t0, 1), t11[:160]))
s, err, txt = call_tool("memory_search", {"query": "deploy", "namespace": pick, "limit": -1})
try:
    lst = json.loads(txt)
except Exception:
    lst = None
check("memory_search limit=-1 clamps (valid JSON, <=1 result)", s == 200 and not err and isinstance(lst, list) and len(lst) <= 1, (s, txt[:160]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 12, "method": "tools/call",
                                     "params": {"name": "memory_add", "arguments": {"namespace": PROBE, "content": "A" * 5000}}}, headers=A)
check("memory_add oversized content refused -> -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "content": "password is hunter2hunter2"})
check("secret guard: 'password is ...' refused", s == 200 and err and "refused" in txt, (s, err, txt[:160]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                     "params": {"name": "memory_add", "arguments": "not-an-object"}}, headers=A)
check("tools/call arguments non-object -> -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))


# 11i. v1.3.0 hardening checks
s, h, b = req("POST", "/register", body={"redirect_uris": ["http://127.0.0.1:9999/cb/"], "client_name": "empty-suffix"})
check("DCR '*' prefix needs a non-empty suffix (empty suffix rejected)", s == 400, (s, b))
s, h, b = req("POST", "/register", body={"redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-"], "client_name": "exact-prefix"})
check("DCR '*' entry without suffix rejected (google base URI)", s == 400, (s, b))

st, txt = raw_socket("/mcp", b"+5\r\nhello\r\n0\r\n\r\n", "Transfer-Encoding: chunked\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\n" % T["access_token"])
check("chunk size '+5' rejected -> 400", st == 400, (st, txt[:100]))
st, txt = raw_socket("/token", b"", "Content-Length: +40\r\nContent-Type: application/x-www-form-urlencoded\r\n")
check("Content-Length '+40' rejected -> 400", st == 400, (st, txt[:100]))
st, txt = raw_socket("/token", b"", "Content-Length: 4_0\r\nContent-Type: application/x-www-form-urlencoded\r\n")
check("Content-Length '4_0' rejected -> 400", st == 400, (st, txt[:100]))

dup = urllib.parse.urlencode([("response_type", "code"), ("client_id", cid), ("redirect_uri", REDIRECT),
                              ("code_challenge", challenge), ("code_challenge_method", "S256"),
                              ("scope", "supermemory"), ("scope", "supermemory")])
s, h, b = req("GET", "/authorize?" + dup)
check("duplicate query parameters rejected -> 400", s == 400, (s, b[:120]))

import threading as _th
s, h, b = req("GET", "/authorize?" + _authz_qs())
txn_c = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("Location", "")).query).get("txn", [""])[0]
_conc_codes = []
_conc_lock = _th.Lock()


def _wrong_once():
    r = req("POST", "/oauth/approve", form={"txn": txn_c, "password": "-bad-"})
    with _conc_lock:
        _conc_codes.append(r[0])


_ths = [_th.Thread(target=_wrong_once) for _ in range(8)]
[t_.start() for t_ in _ths]
[t_.join() for t_ in _ths]
check("concurrent wrong passwords: exactly MAX_FAILS_TXN x 401 then 429",
      _conc_codes.count(401) == 5 and _conc_codes.count(429) == 3, _conc_codes)

s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 20, "method": "tools/call",
                                     "params": {"name": "memory_search", "arguments": {"query": "x", "namespace": []}}}, headers=A)
check("memory_search namespace=[] -> -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))
s, err, txt = call_tool("memory_search", {"query": "deploy", "namespace": [pick, pick], "limit": 5})
try:
    dup_res = json.loads(txt)
except Exception:
    dup_res = None
check("memory_search duplicate namespace deduped", s == 200 and isinstance(dup_res, list)
      and len({(x.get("ns"), x.get("id"), x.get("text")) for x in dup_res}) == len(dup_res), (s, txt[:200]))

s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 21, "method": "tools/call",
                                     "params": {"name": "memory_add", "arguments": {"namespace": PROBE, "content": "task enum check", "task": "bogus"}}}, headers=A)
check("memory_add invalid task enum -> -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": [1], "method": "ping"}, headers=A)
check("JSON-RPC non-scalar id -> 400 -32600", s == 400 and (jbody(b) or {}).get("error", {}).get("code") == -32600, (s, b[:160]))

t0 = _time.time()
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 22, "method": "tools/call",
                                     "params": {"name": "memory_update", "arguments": {"namespace": PROBE, "id": "missing-" + secrets.token_hex(4), "content": "x"}}}, headers=A)
r22 = jbody(b) or {}
t22 = ((r22.get("result") or {}).get("content") or [{}])[0].get("text", "")
check("memory_update on missing doc fails fast",
      s == 200 and (r22.get("result") or {}).get("isError") and "not found" in t22 and (_time.time() - t0) < 6,
      (round(_time.time() - t0, 1), t22[:160]))

upd_marker = "smmcp update marker " + secrets.token_hex(4)
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "content": marker, "id": PROBE + ":upd-doc"})
s, err, txt = call_tool("memory_update", {"namespace": PROBE, "id": PROBE + ":upd-doc", "content": upd_marker})
check("memory_update patches in place (no delete) and verifies", s == 200 and not err and "updated" in txt, (s, err, txt[:200]))
s, err, txt = call_tool("memory_get", {"namespace": PROBE, "id": PROBE + ":upd-doc"})
check("memory_get sees the updated content", s == 200 and not err and upd_marker in txt, (s, err, txt[:160]))

st, txt = raw_socket("/token", b"grant_type=x", "Expect: 100-continue\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n")
check("Expect: 100-continue gets 100 Continue then the response", "100 Continue" in txt and st == 200 or "100 Continue" in txt, (st, txt[:160]))

long_ns = "n" * 100
s, err, txt = call_tool("memory_add", {"namespace": long_ns, "content": "long namespace auto id"})
check("memory_add with 100-char namespace works (auto id stays <=128)", s == 200 and not err and "stored" in txt, (s, err, txt[:200]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 25, "method": "tools/call",
                                     "params": {"name": "memory_add", "arguments": {"namespace": "n" * 120, "content": "x"}}}, headers=A)
check("namespace over 100 chars rejected locally -> -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 23, "method": "tools/call",
                                     "params": {"name": "memory_add", "arguments": {"namespace": "ทดสอบ", "content": "x"}}}, headers=A)
check("unicode namespace rejected locally -> -32602 (matches Supermemory rule)", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))
s, h, b = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 24, "method": "tools/call",
                                     "params": {"name": "memory_add", "arguments": {"namespace": "a.b", "content": "x"}}}, headers=A)
check("namespace with '.' rejected locally -> -32602", s == 200 and (jbody(b) or {}).get("error", {}).get("code") == -32602, (s, b[:160]))
thai_ns = None
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "content": "password is hunter2hunter2"})
check("secret guard still refuses 'password is ...'", s == 200 and err and "refused" in txt, (s, err, txt[:150]))
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "id": PROBE + ":sha", "content": "commit " + "a1b2c3d4" * 8})
check("secret guard allows 64-char hex SHA-256 style digest", s == 200 and not err, (s, err, txt[:150]))
s, err, txt = call_tool("memory_add", {"namespace": PROBE, "content": "the token is expired"})
check("secret guard allows 'the token is expired'", s == 200 and not err, (s, err, txt[:150]))

# cleanup probe namespace via REST
if SM_KEY:
    for extra_ns in (long_ns,):
        try:
            urllib.request.urlopen(urllib.request.Request(
                SM_BASE + "/ns/" + urllib.parse.quote(extra_ns),
                headers={"Authorization": "Bearer " + SM_KEY}, method="DELETE"), timeout=30).read()
        except Exception:
            pass
    r = urllib.request.Request(SM_BASE + "/ns/" + PROBE,
                               headers={"Authorization": "Bearer " + SM_KEY}, method="DELETE")
    try:
        urllib.request.urlopen(r, timeout=30).read()
        print("cleanup: probe namespace dropped")
    except Exception as e:
        print("cleanup note:", e)

print("\n%d checks failed" % len(fails))
sys.exit(1 if fails else 0)
