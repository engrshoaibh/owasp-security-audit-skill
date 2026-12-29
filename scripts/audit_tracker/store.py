"""On-disk store for audit tracker sessions, under <project>/.security-skill/tracker/.

Files:
  <session_id>.json   snapshot + append-only event log for one audit session
  current.json        the active session id, and the running server's port and pid (no secrets)
  session.env         the write key for the active session (mode 0600, never served, never in the URL)
  <session_id>-report.pdf   the last PDF export
The parent .security-skill/ folder gets its own .gitignore ("*") so none of this is ever committed.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path

from . import schema

SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def tracker_dir(project: Path) -> Path:
    return Path(project).resolve() / ".security-skill" / "tracker"


def _write_atomic(path: Path, text: str, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        if private:
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def ensure_ignored(project: Path) -> None:
    """Keep tracker files out of git without touching the project's own .gitignore."""
    base = Path(project).resolve() / ".security-skill"
    base.mkdir(parents=True, exist_ok=True)
    gi = base / ".gitignore"
    if not gi.exists():
        gi.write_text("# Written by the OWASP security skill: local audit state, never commit it.\n*\n",
                      encoding="utf-8")


def read_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


class Store:
    """Thread-safe access to one project's tracker sessions."""

    def __init__(self, project: Path):
        self.project = Path(project).resolve()
        self.dir = tracker_dir(self.project)
        self._lock = threading.RLock()
        self._cache: dict[str, dict] = {}

    # ---- current session pointer -------------------------------------------------------------------------
    @property
    def current_path(self) -> Path:
        return self.dir / "current.json"

    @property
    def env_path(self) -> Path:
        return self.dir / "session.env"

    def read_current(self) -> dict:
        try:
            data = json.loads(self.current_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def write_current(self, **fields) -> dict:
        with self._lock:
            cur = self.read_current()
            cur.update(fields)
            cur = {k: v for k, v in cur.items() if v is not None}
            _write_atomic(self.current_path, json.dumps(cur, indent=2))
            return cur

    def write_key(self) -> str:
        return read_env(self.env_path).get("TRACKER_WRITE_KEY", "")

    # ---- sessions ----------------------------------------------------------------------------------------
    def session_path(self, session_id: str) -> Path:
        if not SESSION_ID.match(session_id or ""):
            raise KeyError(session_id)
        return self.dir / f"{session_id}.json"

    def create(self, mode: str = "full", branch: str = "", commit: str = "",
               controls: list[tuple[str, str]] | None = None, control_set: str = "web",
               stack: dict | None = None, applies: dict | None = None) -> tuple[str, str]:
        """New session; returns (session_id, write_key). The write key goes only to session.env."""
        with self._lock:
            ensure_ignored(self.project)
            sid = secrets.token_urlsafe(16)
            key = secrets.token_urlsafe(32)
            snap = schema.new_snapshot(sid, str(self.project), self.project.name, mode, branch, commit, controls,
                                       control_set, stack, applies)
            base = json.loads(json.dumps(snap))
            doc = {"base": base, "events": [], "snapshot": snap}
            self._save(sid, doc)
            _write_atomic(self.env_path, f"# Audit tracker write key: keep private, never share or commit.\n"
                                         f"TRACKER_SESSION_ID={sid}\nTRACKER_WRITE_KEY={key}\n", private=True)
            self.write_current(session_id=sid, project=str(self.project))
            return sid, key

    def _save(self, sid: str, doc: dict) -> None:
        _write_atomic(self.session_path(sid), json.dumps(doc, indent=1))
        self._cache[sid] = doc

    def _load(self, sid: str) -> dict:
        if sid in self._cache:
            return self._cache[sid]
        path = self.session_path(sid)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise KeyError(sid) from None
        self._cache[sid] = doc
        return doc

    def exists(self, sid: str) -> bool:
        try:
            self._load(sid)
            return True
        except (KeyError, ValueError):
            return False

    def snapshot(self, sid: str) -> dict:
        with self._lock:
            return json.loads(json.dumps(self._load(sid)["snapshot"]))

    def events(self, sid: str) -> list[dict]:
        with self._lock:
            return list(self._load(sid)["events"])

    def append(self, sid: str, event: dict) -> tuple[dict, dict]:
        """Validate and apply one event, persist it, and return (normalized_event, snapshot)."""
        with self._lock:
            doc = self._load(sid)
            snap = json.loads(json.dumps(doc["snapshot"]))
            normalized = schema.apply_event(snap, event)
            doc = {"base": doc["base"], "events": doc["events"] + [normalized], "snapshot": snap}
            self._save(sid, doc)
            return normalized, json.loads(json.dumps(snap))

    def reload(self, sid: str) -> None:
        with self._lock:
            self._cache.pop(sid, None)

    def check_key(self, sid: str, key: str) -> bool:
        env = read_env(self.env_path)
        expected = env.get("TRACKER_WRITE_KEY", "")
        return bool(expected) and env.get("TRACKER_SESSION_ID") == sid and \
            secrets.compare_digest(expected.encode(), (key or "").encode())

    def pdf_path(self, sid: str) -> Path:
        self.session_path(sid)  # validates the id
        return self.dir / f"{sid}-report.pdf"
