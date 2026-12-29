#!/usr/bin/env python3
"""Start, check or stop the live audit tracker dashboard for a project (stdlib only).

  python audit_tracker_cli.py start  --project . [--port 8765] [--mode full] [--new-session]
  python audit_tracker_cli.py status --project .
  python audit_tracker_cli.py stop   --project .

`start` prints one line for the user:  TRACKER_URL=http://127.0.0.1:8765/s/<session_id>
It reuses the server and session already running for the project instead of opening a second port.
The server binds 127.0.0.1 only. State lives in <project>/.security-skill/tracker/ (git-ignored automatically).
Set SECURITY_SKILL_NO_TRACKER=1 (or pass --no-tracker) for headless runs: start then prints TRACKER=disabled.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_tracker import schema, stack  # noqa: E402
from audit_tracker.store import Store, tracker_dir  # noqa: E402

DEFAULT_PORT = 8765
PORT_TRIES = 20
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def disabled(args) -> bool:
    return bool(getattr(args, "no_tracker", False)) or os.environ.get("SECURITY_SKILL_NO_TRACKER", "") not in ("", "0")


def _no_proxy_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http(method: str, url: str, body=None, key: str = "", timeout: float = 3.0):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("X-Tracker-Write-Key", key)
    with _no_proxy_opener().open(req, timeout=timeout) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw) if resp.headers.get_content_type() == "application/json" else raw)


def url_host(host: str) -> str:
    if host in ("0.0.0.0", "::"):
        return "127.0.0.1"
    return f"[{host}]" if ":" in host else host


def running_server(store: Store) -> dict | None:
    """The tracker server recorded in current.json, if it answers for this project."""
    cur = store.read_current()
    port, host = cur.get("port"), cur.get("host", "127.0.0.1")
    if not port:
        return None
    try:
        status, data = http("GET", f"http://{url_host(host)}:{port}/healthz", timeout=1.5)
    except (OSError, ValueError):
        return None
    if status == 200 and isinstance(data, dict) and data.get("project") == str(store.project):
        return cur
    return None


def git_info(project: Path) -> tuple[str, str]:
    """Branch and short commit, read-only (no project code runs)."""
    def run(*a):
        try:
            return subprocess.run(["git", "-C", str(project), *a], capture_output=True, text=True,
                                  timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ""
    return run("rev-parse", "--abbrev-ref", "HEAD"), run("rev-parse", "--short=12", "HEAD")


def spawn_server(project: Path, host: str, port: int) -> subprocess.Popen:
    log = tracker_dir(project) / "server.log"
    cmd = [sys.executable, str(Path(__file__).resolve()), "serve", "--project", str(project),
           "--host", host, "--port", str(port)]
    kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": log.open("ab"), "stderr": subprocess.STDOUT,
                    "cwd": str(project), "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000008  # DETACHED_PROCESS
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)


def wait_ready(store: Store, proc: subprocess.Popen, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        if running_server(store):
            return True
        time.sleep(0.1)
    return False


def load_controls(path: str | None):
    if not path:
        return None
    return schema.normalize_controls(json.loads(Path(path).read_text(encoding="utf-8")))


# ---- commands -----------------------------------------------------------------------------------------------

def cmd_start(args) -> int:
    if disabled(args):
        print("TRACKER=disabled")
        return 0
    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"error: {project} is not a directory", file=sys.stderr)
        return 2
    if args.host not in LOOPBACK and not args.allow_lan:
        print("error: the tracker binds to localhost only; pass --allow-lan to listen on another address "
              "(anyone on that network with the link can then read the board)", file=sys.stderr)
        return 2
    store = Store(project)
    cur = store.read_current()
    sid = cur.get("session_id")
    branch, commit = git_info(project)

    new = args.new_session or not sid or not store.exists(sid) or not store.write_key()
    if new:
        try:
            controls = load_controls(args.controls)
        except (OSError, ValueError) as exc:
            print(f"error: --controls: {exc}", file=sys.stderr)
            return 2
        mode = args.mode or "full"
        detected = stack.detect(project)
        control_set = detected["profile"] if args.profile == "auto" else args.profile
        applies = stack.applicability(control_set, detected)
        sid, _ = store.create(mode, branch, commit, controls, control_set, detected, applies)
        store.append(sid, {"type": "session.started", "data": {"mode": mode, "branch": branch, "commit": commit}})
    elif args.mode and store.snapshot(sid)["mode"] != args.mode:
        store.append(sid, {"type": "session.started", "data": {"mode": args.mode}})

    server = running_server(store)
    if server:
        host, port = server.get("host", "127.0.0.1"), server["port"]
        try:  # the server may hold an older copy of this session in memory
            http("POST", f"http://{url_host(host)}:{port}/api/s/{sid}/reload", key=store.write_key())
        except (OSError, ValueError):
            pass
    else:
        host = args.host
        for port in range(args.port, args.port + PORT_TRIES):
            proc = spawn_server(project, host, port)
            if wait_ready_or_port_taken(store, proc, host, port):
                break
        else:
            print(f"error: could not start the tracker on ports {args.port}-{args.port + PORT_TRIES - 1}; "
                  f"see {tracker_dir(project) / 'server.log'}", file=sys.stderr)
            return 1
    url = f"http://{url_host(host)}:{port}/s/{sid}"
    store.write_current(url=url)
    print(f"TRACKER_URL={url}")
    snap = store.snapshot(sid)
    na = sum(1 for c in snap["controls"] if not c.get("applies", True))
    print(f"TRACKER_CONTROLS={snap.get('control_set', 'web')} ({len(snap['controls'])} columns, {na} not in stack)"
          + (f"; stack: {snap['stack']['summary']}" if snap.get("stack", {}).get("summary") else ""))
    if args.verbose:
        print(f"session {sid[:8]} for {project} ({'new' if new else 'resumed'}); stop with: "
              f"python {Path(__file__).name} stop --project {project}", file=sys.stderr)
    return 0


def wait_ready_or_port_taken(store: Store, proc: subprocess.Popen, host: str, port: int) -> bool:
    store.write_current(host=host, port=port, pid=proc.pid)
    if wait_ready(store, proc):
        return True
    if proc.poll() is None:
        proc.terminate()
    store.write_current(port=None, pid=None)
    return False


def cmd_serve(args) -> int:
    from audit_tracker.server import serve
    project = Path(args.project).resolve()
    try:
        httpd = serve(project, args.host, args.port)
    except OSError as exc:
        print(f"tracker: cannot bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1
    signal.signal(signal.SIGTERM, lambda *_: httpd.shutdown_soon())
    print(f"tracker: serving {project} on {args.host}:{httpd.port}", file=sys.stderr, flush=True)
    try:
        httpd.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def cmd_status(args) -> int:
    store = Store(Path(args.project))
    cur = store.read_current()
    server = running_server(store)
    out = {"running": bool(server), "url": cur.get("url") if server else None,
           "session_id": cur.get("session_id"), "pid": cur.get("pid") if server else None}
    sid = cur.get("session_id")
    if sid and store.exists(sid):
        snap = store.snapshot(sid)
        out.update(status=snap["status"], mode=snap["mode"], counts=snap["counts"], verdict=snap["verdict"],
                   steps={s["id"]: s["status"] for s in snap["steps"]})
    if args.format == "json":
        print(json.dumps(out, indent=2))
    else:
        print(f"Tracker: {'running at ' + out['url'] if server else 'not running'}")
        if "steps" in out:
            done = sum(v in ("done", "skipped") for v in out["steps"].values())
            print(f"Session {sid[:8]} ({out['mode']}, {out['status']}): {done}/6 steps done; "
                  + ", ".join(f"{k} {v}" for k, v in out["counts"].items() if v))
    return 0


def cmd_stop(args) -> int:
    store = Store(Path(args.project))
    cur = store.read_current()
    server = running_server(store)
    if not server:
        store.write_current(port=None, pid=None, url=None)
        print("Tracker: not running")
        return 0
    host, port = server.get("host", "127.0.0.1"), server["port"]
    try:
        http("POST", f"http://{url_host(host)}:{port}/api/shutdown", key=store.write_key())
    except (OSError, ValueError):
        pid = cur.get("pid")
        if pid:
            try:
                os.kill(int(pid), signal.SIGTERM)
            except (OSError, ValueError):
                pass
    for _ in range(30):
        if not running_server(store):
            break
        time.sleep(0.1)
    store.write_current(port=None, pid=None, url=None)
    print("Tracker: stopped (session kept; `start` resumes it)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live audit tracker dashboard for the OWASP security skill.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("start", help="start (or reuse) the tracker and print TRACKER_URL")
    p.add_argument("--project", default=".", help="project root being audited (default: .)")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"first port to try (default {DEFAULT_PORT})")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p.add_argument("--allow-lan", action="store_true", help="allow a non-loopback --host")
    p.add_argument("--mode", choices=schema.MODES, help="quick, full, follow-up or dast (default: full for a "
                   "new session; a resumed session keeps its mode unless given)")
    p.add_argument("--new-session", action="store_true", help="start a fresh session instead of resuming")
    p.add_argument("--profile", choices=("auto", "web", "mobile"), default="auto",
                   help="control set: web (19 columns) or mobile (20 columns); auto picks from the detected stack")
    p.add_argument("--controls", help="JSON file with custom control columns (overrides --profile)")
    p.add_argument("--no-tracker", action="store_true", help="do nothing (headless / CI runs)")
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(func=cmd_start)
    p = sub.add_parser("status", help="show whether the tracker runs and the session's progress")
    p.add_argument("--project", default=".")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=cmd_status)
    p = sub.add_parser("stop", help="stop the tracker server (the session stays on disk)")
    p.add_argument("--project", default=".")
    p.set_defaults(func=cmd_stop)
    p = sub.add_parser("serve", help=argparse.SUPPRESS)
    p.add_argument("--project", default=".")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.set_defaults(func=cmd_serve)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
