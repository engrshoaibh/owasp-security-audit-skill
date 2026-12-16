"""Localhost HTTP server for the audit tracker dashboard (stdlib only: http.server + Server-Sent Events).

Security model (v1):
- Binds 127.0.0.1 by default. Anything else needs --allow-lan.
- Reading needs the session id from the URL (an unguessable capability, 128 bits). There are no accounts.
- Writing needs X-Tracker-Write-Key, which only the agent has (from session.env). The browser never sees it,
  and a cross-site form cannot set a custom header, so a page in another tab cannot write.
- The Host header must be the address the server was started on (blocks DNS-rebinding reads from other sites).
- Responses carry a strict CSP, no-referrer (the URL holds the session id) and no-store.
"""

from __future__ import annotations

import json
import os
import queue
import re
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import pdf_export, schema
from .store import Store

STATIC_DIR = Path(__file__).resolve().parent / "static"
# The dashboard's static files, read once at import: request paths only pick an entry, never build a path.
STATIC_FILES = {name: ((STATIC_DIR / name).read_bytes(), ctype) for name, ctype in (
    ("app.js", "text/javascript; charset=utf-8"), ("styles.css", "text/css; charset=utf-8"))}
INDEX_HTML = (STATIC_DIR / "index.html").read_bytes()
MAX_BODY = 64 * 1024
KEEPALIVE_SECONDS = 15

ROUTE = re.compile(r"^/(?:api/)?s/(?P<sid>[A-Za-z0-9_-]{16,64})(?P<rest>/[a-z-]*)?$")

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}


# The print view is static HTML with an inline <style> and no script at all.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class Hub:
    """Fan-out of snapshots to SSE subscribers, per session."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subs: dict[str, list[queue.Queue]] = {}

    def subscribe(self, sid: str) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._subs.setdefault(sid, []).append(q)
        return q

    def unsubscribe(self, sid: str, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subs.get(sid, []):
                self._subs[sid].remove(q)

    def publish(self, sid: str, payload: dict) -> None:
        with self._lock:
            subs = list(self._subs.get(sid, []))
        for q in subs:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass  # a stalled client catches up from the next snapshot

    def close_all(self) -> None:
        with self._lock:
            subs = [q for qs in self._subs.values() for q in qs]
        for q in subs:
            try:
                q.put_nowait(None)
            except queue.Full:
                pass


class TrackerServer(ThreadingHTTPServer):
    daemon_threads = True
    # SO_REUSEADDR lets a restart reuse the port at once on POSIX; on Windows it would let another process
    # bind the same port, so it stays off there.
    allow_reuse_address = os.name != "nt"

    def __init__(self, project: Path, host: str = "127.0.0.1", port: int = 8765):
        self.store = Store(project)
        self.hub = Hub()
        self.stopping = threading.Event()
        super().__init__((host, port), Handler)
        bound_host, bound_port = self.server_address[:2]
        self.port = bound_port
        names = {bound_host, "127.0.0.1", "localhost", "[::1]"} if bound_host in ("127.0.0.1", "::1") else {bound_host}
        self.allowed_hosts = {f"{h}:{bound_port}" for h in names}

    def shutdown_soon(self) -> None:
        self.stopping.set()
        self.hub.close_all()
        threading.Thread(target=self.shutdown, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    server: TrackerServer
    server_version = "audit-tracker"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the agent's terminal quiet; no URLs (they carry the session id)
        pass

    # ---- helpers -----------------------------------------------------------------------------------------
    def _headers(self, status: int, ctype: str, length: int | None, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self._headers(status, ctype, len(body), extra)
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in self.server.allowed_hosts

    def _route(self):
        path = urlsplit(self.path).path
        m = ROUTE.match(path)
        if not m:
            return path, None, None
        return path, m.group("sid"), (m.group("rest") or "")

    def _session_or_404(self, sid: str) -> bool:
        if sid and self.server.store.exists(sid):
            return True
        self._error(HTTPStatus.NOT_FOUND, "no such session")
        return False

    def _authorized(self, sid: str) -> bool:
        if self.server.store.check_key(sid, self.headers.get("X-Tracker-Write-Key", "")):
            return True
        self._error(HTTPStatus.FORBIDDEN, "write key missing or wrong")
        return False

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body too large")
            return None
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send application/json")
            return None
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "invalid JSON")
            return None

    # ---- GET ---------------------------------------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._host_ok():
            return self._error(HTTPStatus.MISDIRECTED_REQUEST, "unexpected Host header")
        path, sid, rest = self._route()
        store = self.server.store

        if path == "/healthz":
            return self._json(200, {"ok": True, "app": "owasp-audit-tracker", "project": str(store.project)})
        if path.startswith("/static/"):
            entry = STATIC_FILES.get(path[len("/static/"):])
            if entry is None:
                return self._error(404, "not found")
            return self._send(200, entry[0], entry[1])
        if not sid:
            return self._error(404, "not found")
        if not self._session_or_404(sid):
            return None

        if path.startswith("/s/"):
            if rest:
                return self._error(404, "not found")
            return self._send(200, INDEX_HTML, "text/html; charset=utf-8")
        snap = store.snapshot(sid)
        if rest == "":
            return self._json(200, schema.public_view(snap))
        if rest == "/events":
            return self._sse(sid, snap)
        if rest == "/sheet-row":
            header = self.headers.get("X-Sheet-Header") == "1" or urlsplit(self.path).query == "header=1"
            text = (schema.sheet_header(snap) + "\n" if header else "") + schema.sheet_row(snap) + "\n"
            return self._send(200, text.encode(), "text/plain; charset=utf-8")
        if rest == "/report":
            return self._send(200, pdf_export.render_html(snap).encode(), "text/html; charset=utf-8",
                              {"Content-Security-Policy": REPORT_CSP})
        if rest == "/pdf":
            data, engine = pdf_export.render_pdf(snap)
            try:
                store.pdf_path(sid).write_bytes(data)
            except OSError:
                pass
            name = f"security-audit-{re.sub(r'[^A-Za-z0-9_.-]', '_', snap['project_name'])[:40]}-{sid[:8]}.pdf"
            return self._send(200, data, "application/pdf",
                              {"Content-Disposition": f'attachment; filename="{name}"', "X-PDF-Engine": engine})
        return self._error(404, "not found")

    def _sse(self, sid: str, snap: dict) -> None:
        q = self.server.hub.subscribe(sid)
        try:
            self._headers(200, "text/event-stream; charset=utf-8", None, {"Connection": "keep-alive"})
            self.close_connection = True
            self._sse_write(schema.public_view(snap))
            while not self.server.stopping.is_set():
                try:
                    payload = q.get(timeout=KEEPALIVE_SECONDS)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if payload is None:
                    break
                self._sse_write(payload)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.server.hub.unsubscribe(sid, q)

    def _sse_write(self, snap: dict) -> None:
        data = json.dumps(snap)
        self.wfile.write(f"id: {snap.get('seq', 0)}\nevent: snapshot\ndata: {data}\n\n".encode())
        self.wfile.flush()

    # ---- POST --------------------------------------------------------------------------------------------
    def do_POST(self):
        if not self._host_ok():
            return self._error(HTTPStatus.MISDIRECTED_REQUEST, "unexpected Host header")
        path, sid, rest = self._route()
        store = self.server.store

        if path == "/api/shutdown":
            cur = store.read_current().get("session_id", "")
            if not cur or not store.check_key(cur, self.headers.get("X-Tracker-Write-Key", "")):
                return self._error(HTTPStatus.FORBIDDEN, "write key missing or wrong")
            self._json(200, {"ok": True})
            return self.server.shutdown_soon()
        if not sid or not path.startswith("/api/s/") or rest not in ("/events", "/finalize", "/reload"):
            return self._error(404, "not found")
        if not self._session_or_404(sid) or not self._authorized(sid):
            return None
        if rest == "/reload":  # the CLI wrote to disk directly (server was down); drop the cache
            store.reload(sid)
            snap = store.snapshot(sid)
            self.server.hub.publish(sid, schema.public_view(snap))
            return self._json(200, {"ok": True, "seq": snap["seq"]})

        body = self._body()
        if body is None:
            return None
        if rest == "/finalize":
            events = [{"type": "session.finalized", "data": body}]
        else:
            events = body if isinstance(body, list) else [body]
            if len(events) > 100:
                return self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "at most 100 events per request")
        applied = []
        try:
            for ev in events:
                normalized, snap = store.append(sid, ev)
                applied.append(normalized["seq"])
        except schema.EventError as exc:
            if applied:
                self.server.hub.publish(sid, schema.public_view(store.snapshot(sid)))
            return self._json(exc.status, {"error": str(exc), "applied": applied})
        self.server.hub.publish(sid, schema.public_view(snap))
        return self._json(200, {"ok": True, "seq": snap["seq"], "applied": applied,
                                "counts": snap["counts"], "status": snap["status"]})


def serve(project: Path, host: str = "127.0.0.1", port: int = 8765) -> TrackerServer:
    return TrackerServer(project, host, port)
