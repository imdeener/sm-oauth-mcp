#!/usr/bin/env python3
"""Probe the chunked-request path that Google's MCP client uses.

Runs a full OAuth flow against a running bridge, then sends the MCP initialize
request with Transfer-Encoding: chunked (no Content-Length) and expects 200.

Usage: python3 ci/chunked_probe.py <base_url> <owner_password_file>
Expects the instance to allow redirect prefix http://127.0.0.1:9999/cb/
"""
import base64
import hashlib
import http.client
import json
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/")
OWNER = open(sys.argv[2]).read().strip()
REDIRECT = "http://127.0.0.1:9999/cb/ci-chunk"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


opener = urllib.request.build_opener(NoRedirect)


def call(method, path, body=None, form=None, headers=None):
    h = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


status, _, body = call("POST", "/register", body={"client_name": "ci-chunk", "redirect_uris": [REDIRECT],
                                                  "token_endpoint_auth_method": "client_secret_post"})
assert status == 201, (status, body)
client = json.loads(body)

verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
qs = urllib.parse.urlencode({"response_type": "code", "client_id": client["client_id"], "redirect_uri": REDIRECT,
                             "code_challenge": challenge, "code_challenge_method": "S256",
                             "state": "ci", "scope": "supermemory"})
status, headers, _ = call("GET", "/authorize?" + qs)
assert status == 302 and "/oauth/approve?txn=" in headers.get("Location", ""), (status, headers)
txn = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["txn"][0]
status, headers, _ = call("POST", "/oauth/approve", form={"txn": txn, "password": OWNER})
assert status == 303 and "code=" in headers.get("Location", ""), (status, headers)
code = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["code"][0]
status, _, body = call("POST", "/token", form={"grant_type": "authorization_code", "code": code,
                                               "redirect_uri": REDIRECT, "client_id": client["client_id"],
                                               "client_secret": client["client_secret"],
                                               "code_verifier": verifier})
assert status == 200, (status, body)
access = json.loads(body)["access_token"]

payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "chunked-probe", "version": "1"}}}).encode()
conn = http.client.HTTPConnection(urllib.parse.urlsplit(BASE).hostname,
                                  urllib.parse.urlsplit(BASE).port or 80, timeout=30)
conn.putrequest("POST", "/mcp")
conn.putheader("Authorization", "Bearer " + access)
conn.putheader("Content-Type", "application/json")
conn.putheader("Accept", "application/json, text/event-stream")
conn.putheader("Transfer-Encoding", "chunked")
conn.endheaders()
conn.send(b"%x\r\n" % len(payload) + payload + b"\r\n0\r\n\r\n")
resp = conn.getresponse()
text = resp.read().decode()
assert resp.status == 200 and '"serverInfo"' in text, (resp.status, text[:200])
print("chunked POST /mcp initialize -> %d ok" % resp.status)
