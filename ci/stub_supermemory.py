#!/usr/bin/env python3
"""Tiny in-memory stand-in for the self-hosted Supermemory REST API.

Used by the CI workflow and for local experimentation: it implements only the
endpoints that sm_oauth_mcp.py calls (documents, search, list, profile, delete)
and accepts any bearer token equal to --key. Data lives in memory and is lost
when the process exits.

    python3 ci/stub_supermemory.py --port 6767 --key test-key
"""
import argparse
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
DOCS = {}  # ns -> {doc_id: {"content": str, "system": {"status": "done"}}}
KEY = "test-key"


def namespace_docs(ns):
    return DOCS.setdefault(ns, {})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if self.headers.get("Authorization") != "Bearer " + KEY:
            self._send(401, {"error": "unauthorized"})
            return False
        return True

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            return json.loads(raw or b"{}")
        except Exception:
            return {}

    def _parts(self):
        return [urllib.parse.unquote(p) for p in self.path.split("?")[0].strip("/").split("/") if p]

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"ok": True})
        if not self._authed():
            return
        p = self._parts()
        if p == ["ns"]:
            with LOCK:
                rows = [{"namespace": ns, "documentCount": len(docs), "memoryCount": 0}
                        for ns, docs in DOCS.items()]
            return self._send(200, {"namespaces": rows})
        if len(p) == 4 and p[0] == "ns" and p[2] == "document":
            with LOCK:
                doc = DOCS.get(p[1], {}).get(p[3])
            if doc is None:
                return self._send(404, {"error": "not found"})
            return self._send(200, dict({"id": p[3]}, **doc))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._authed():
            return
        p = self._parts()
        body = self._body()
        if len(p) == 3 and p[0] == "ns" and p[2] == "document":
            doc_id = body.get("id") or "doc-%d" % (len(namespace_docs(p[1])) + 1)
            with LOCK:
                docs = namespace_docs(p[1])
                prev = docs.get(doc_id)
                content = body.get("content", "")
                docs[doc_id] = {"content": (prev["content"] + "\n" + content) if prev else content,
                                "system": {"status": "done"}}
            return self._send(200, {"status": "queued"})
        if len(p) == 3 and p[0] == "ns" and p[2] == "search":
            q = (body.get("query") or "").lower().split()
            limit = int(body.get("limit") or 10)
            threshold = float(body.get("threshold") if body.get("threshold") is not None else 0.3)
            hits = []
            with LOCK:
                for doc_id, doc in DOCS.get(p[1], {}).items():
                    text = doc.get("content") or ""
                    if not q:
                        continue
                    overlap = sum(1 for t in q if t in text.lower()) / float(len(q))
                    sim = round(0.6 + 0.4 * overlap, 3) if overlap > 0 else 0.0
                    if sim >= threshold:
                        hits.append({"id": doc_id, "chunk": text, "similarity": sim})
            hits.sort(key=lambda x: x["similarity"], reverse=True)
            return self._send(200, {"results": hits[:limit]})
        if len(p) == 4 and p[0] == "ns" and p[2] == "list":
            kind = p[3]
            items = []
            with LOCK:
                if kind == "documents":
                    for doc_id, doc in DOCS.get(p[1], {}).items():
                        items.append({"id": doc_id, "title": (doc.get("content") or "")[:60],
                                      "type": "text", "summary": "", "metadata": {}, "url": None,
                                      "system": {"status": "done"}})
            return self._send(200, {kind: items})
        if len(p) == 3 and p[0] == "ns" and p[2] == "profile":
            return self._send(200, {"profile": {"static": [], "dynamic": []}})
        return self._send(404, {"error": "not found"})

    def do_PATCH(self):
        if not self._authed():
            return
        p = self._parts()
        if len(p) == 4 and p[0] == "ns" and p[2] == "document":
            body = self._body()
            with LOCK:
                docs = namespace_docs(p[1])
                if p[3] not in docs:
                    return self._send(404, {"error": "not found"})
                docs[p[3]] = {"content": body.get("content", ""), "system": {"status": "done"}}
            return self._send(200, {"status": "queued"})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self):
        if not self._authed():
            return
        p = self._parts()
        body = self._body()
        if len(p) == 3 and p[0] == "ns" and p[2] == "document":
            ids = body.get("ids") or ([body["id"]] if body.get("id") else [])
            n = 0
            with LOCK:
                docs = namespace_docs(p[1])
                for i in ids:
                    if docs.pop(i, None) is not None:
                        n += 1
            return self._send(200, {"deleted": n})
        if len(p) == 2 and p[0] == "ns":
            with LOCK:
                DOCS.pop(p[1], None)
            return self._send(200, {"deleted": True})
        if len(p) == 3 and p[0] == "ns" and p[2] in ("memories", "memories/semantic"):
            return self._send(200, {"deleted": True})
        return self._send(404, {"error": "not found"})


def main():
    global KEY
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=6767)
    ap.add_argument("--key", default="test-key")
    args = ap.parse_args()
    KEY = args.key
    DOCS.setdefault("demo", {})["seed-doc"] = {
        "content": "deploy notes for the demo project", "system": {"status": "done"}}
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print("stub supermemory on 127.0.0.1:%d" % args.port, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
