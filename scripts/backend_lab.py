#!/usr/bin/env python3
"""
Local backend security lab for Firebase and Supabase apps (references/baas-backend-testing.md).

Runs the backend on this machine (Firebase emulators or the Supabase local stack), never the cloud project,
and prepares everything for testing it:

  detect      find firebase.json / supabase/config.toml, rules, migrations, functions, emulator ports
  tools       list missing tools; with --install, install them (Node, Firebase CLI, Java, Supabase CLI, Docker,
              Playwright) through setup_tools.py
  static      read-only checks of rules, migrations, functions and client code
  backend     start the Firebase emulators (demo- project id) and/or `supabase start`
  accounts    create two lab users (A and B) in the LOCAL auth emulator / local Supabase auth
  tests       with --write-tests: write and run Firestore rules tests and Supabase pgTAP RLS tests;
              also `supabase db lint`
  scan-prep   write ZAP Automation Framework plans for the local backend (anon pass and user pass)

Every finished step is saved in .security-skill/backend-lab/state.json; `run` resumes at the first step that is
not done. The active scan is NOT started here: the plans are for the user to run in their own ZAP.

Usage:
  python scripts/backend_lab.py status
  python scripts/backend_lab.py run                       # stops at a step that needs a yes, says which
  python scripts/backend_lab.py run --install             # after the user agreed to the listed installs
  python scripts/backend_lab.py run --write-tests         # after the user agreed to the test files
  python scripts/backend_lab.py run --from tests          # re-run from a step (for example after the crawl)
  python scripts/backend_lab.py stop                      # stop the emulators / supabase stack
  python scripts/backend_lab.py reset
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
STEPS = ["detect", "tools", "static", "backend", "accounts", "tests", "scan-prep"]
DEFAULT_FIREBASE_PORTS = {"auth": 9099, "firestore": 8080, "functions": 5001, "storage": 9199, "ui": 4000}
SUPABASE_API_PORT = 54321
SKIP_DIRS = {".git", "node_modules", "build", ".dart_tool", ".security-skill", "dist", ".next", "Pods", ".venv"}


# ---------------------------------------------------------------------------- state

class Lab:
    def __init__(self, project: Path):
        self.project = project.resolve()
        self.dir = self.project / ".security-skill" / "backend-lab"
        self.state_path = self.dir / "state.json"
        self.secrets_path = self.dir / "secrets.json"
        self.state: dict[str, Any] = {"steps": {}, "data": {}}
        self.secrets: dict[str, Any] = {}
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text(encoding="utf-8"))
        if self.secrets_path.exists():
            self.secrets = json.loads(self.secrets_path.read_text(encoding="utf-8"))

    @property
    def data(self) -> dict[str, Any]:
        return self.state.setdefault("data", {})

    def save(self) -> None:
        base = self.project / ".security-skill"
        self.dir.mkdir(parents=True, exist_ok=True)
        gi = base / ".gitignore"
        if not gi.exists():
            gi.write_text("# Written by the OWASP security skill: local audit state, never commit it.\n*\n",
                          encoding="utf-8")
        self.state_path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        write_private(self.secrets_path, json.dumps(self.secrets, indent=2))

    def mark(self, step: str, status: str, note: str = "") -> None:
        self.state["steps"][step] = {"status": status, "note": note,
                                     "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.save()

    def status_of(self, step: str) -> str:
        return self.state["steps"].get(step, {}).get("status", "pending")


def write_private(path: Path, text: str) -> None:
    """Write a local-only file readable by the current user only (0600 on POSIX; per-user profile on Windows).

    Used for throwaway lab credentials of the LOCAL emulators / Supabase stack, inside the git-ignored
    .security-skill/ folder. Nothing here is a real account or a cloud key.
    """
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class Blocked(Exception):
    """A step needs the user's yes (install, write files) or a manual action; the run stops here."""


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def mask(value: str) -> str:
    return value[:4] + "..." + value[-2:] if value and len(value) > 8 else "***"


def which(name: str) -> str | None:
    """Resolve a command without looking in the current (audited) directory first."""
    cwd = os.path.normcase(os.path.abspath(os.getcwd()))
    path = os.pathsep.join(d for d in os.environ.get("PATH", "").split(os.pathsep)
                           if d and d != "." and os.path.normcase(os.path.abspath(d)) != cwd)
    return shutil.which(name, path=path)


def run(cmd: list[str], cwd: Path, timeout: int = 600, env: dict[str, str] | None = None) -> tuple[int, str]:
    exe = which(cmd[0]) or cmd[0]
    full = [exe, *cmd[1:]]
    if os.name == "nt" and exe.lower().endswith((".cmd", ".bat")):
        full = ["cmd.exe", "/c", *full]
    try:
        proc = subprocess.run(full, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env={**os.environ, **(env or {})},
                              stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]} timed out after {timeout}s"
    return proc.returncode, ((proc.stdout or "") + (proc.stderr or "")).strip()


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def http_json(url: str, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None,
              method: str | None = None, timeout: int = 15) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"),
                                 headers={"Content-Type": "application/json", **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # local backend: never via a proxy
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def iter_files(root: Path, suffixes: tuple[str, ...]) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        out.extend(Path(dirpath) / f for f in filenames if f.endswith(suffixes))
    return out


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ---------------------------------------------------------------------------- step 1: detect

COLLECTION_RE = re.compile(r"match\s+/([A-Za-z0-9_-]+)/\{(\w+)(?:=\*\*)?\}")
FN_EXPORT_RE = re.compile(
    r"(?:exports\.(\w+)\s*=\s*(?:functions\.)?(?:https\.)?(onRequest|onCall)"
    r"|export\s+const\s+(\w+)\s*=\s*(?:functions\.)?(?:https\.)?(onRequest|onCall))")
CREATE_TABLE_RE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(\"?\w+\"?)\.)?(\"?\w+\"?)\s*\(",
                             re.I)


def firestore_collections(rules: str) -> list[str]:
    """Top-level collections under /databases/{db}/documents (first match segment)."""
    names = []
    for m in COLLECTION_RE.finditer(rules):
        if m.group(1) not in ("databases", "b") and m.group(1) not in names:
            names.append(m.group(1))
    return names


def supabase_config(project: Path) -> Path | None:
    """Supabase CLI 1.x/2.x write supabase/config.toml; 3.x writes supabase/config.jsonc."""
    for name in ("config.toml", "config.jsonc", "config.json"):
        if (project / "supabase" / name).exists():
            return project / "supabase" / name
    return None


def supabase_api_port(cfg: Path) -> int:
    text = read(cfg)
    m = (re.search(r"^\[api\][^\[]*?^\s*port\s*=\s*(\d+)", text, re.M | re.S) if cfg.suffix == ".toml"
         else re.search(r'"api"\s*:\s*\{.*?"port"\s*:\s*(\d+)', text, re.S))
    return int(m.group(1)) if m else SUPABASE_API_PORT


def step_detect(lab: Lab, args: argparse.Namespace) -> str:
    p = lab.project
    d: dict[str, Any] = {}
    fb_json = p / "firebase.json"
    if fb_json.exists():
        cfg = json.loads(read(fb_json) or "{}")
        emu = cfg.get("emulators", {}) if isinstance(cfg, dict) else {}
        ports = {k: int(emu.get(k, {}).get("port", v)) for k, v in DEFAULT_FIREBASE_PORTS.items()
                 if isinstance(emu.get(k, {}), dict)}
        fs = cfg.get("firestore", {}) if isinstance(cfg.get("firestore"), dict) else {}
        st = cfg.get("storage", {}) if isinstance(cfg.get("storage"), dict) else {}
        fn = cfg.get("functions", {})
        fn_source = (fn[0] if isinstance(fn, list) and fn else fn if isinstance(fn, dict) else {}).get("source", "functions")
        rc = json.loads(read(p / ".firebaserc") or "{}")
        real_id = (rc.get("projects") or {}).get("default", "")
        rules_file = p / fs.get("rules", "firestore.rules")
        functions = []
        if (p / fn_source).is_dir():
            for f in iter_files(p / fn_source, (".js", ".ts", ".mjs")):
                for m in FN_EXPORT_RE.finditer(read(f)):
                    functions.append({"name": m.group(1) or m.group(3), "kind": m.group(2) or m.group(4),
                                      "file": str(f.relative_to(p))})
        services = [s for s in ("auth", "firestore", "functions", "storage")
                    if s in emu or (s == "firestore" and fs) or (s == "storage" and st)
                    or (s == "functions" and functions)]
        d["firebase"] = {
            "real_project_id": real_id,
            "emulator_project_id": "demo-" + re.sub(r"[^a-z0-9-]", "-", (real_id or "app").lower())[:40],
            "ports": ports,
            "services": services or ["auth", "firestore"],
            "firestore_rules": str(rules_file.relative_to(p)) if rules_file.exists() else None,
            "storage_rules": st.get("rules") if st.get("rules") and (p / st["rules"]).exists() else None,
            "collections": firestore_collections(read(rules_file)) if rules_file.exists() else [],
            "functions_source": fn_source if (p / fn_source).is_dir() else None,
            "functions": functions,
        }
    sb_cfg = supabase_config(p)
    if sb_cfg:
        tables = []
        for f in sorted((p / "supabase" / "migrations").glob("*.sql")) if (p / "supabase" / "migrations").is_dir() else []:
            for m in CREATE_TABLE_RE.finditer(read(f)):
                schema = (m.group(1) or "public").strip('"')
                if schema == "public":
                    tables.append(m.group(2).strip('"'))
        edge = sorted(x.name for x in (p / "supabase" / "functions").iterdir()
                      if x.is_dir() and not x.name.startswith(("_", "."))) if (p / "supabase" / "functions").is_dir() else []
        d["supabase"] = {"tables": sorted(set(tables)), "edge_functions": edge, "config": str(sb_cfg.relative_to(p)),
                         "api_port": supabase_api_port(sb_cfg)}
    client_files = iter_files(p, (".dart", ".js", ".ts", ".tsx", ".jsx", ".vue", ".svelte"))
    client_text = "\n".join(read(f) for f in client_files[:4000] if "functions" not in f.parts[:2])
    d["client"] = {
        "flutter": (p / "pubspec.yaml").exists(),
        "uses_firebase_emulators": bool(re.search(r"use(Firestore|Auth|Functions|Storage)Emulator|connect\w+Emulator",
                                                  client_text)),
        "supabase_url_configurable": bool(re.search(r"String\.fromEnvironment\(\s*['\"]SUPABASE_URL|"
                                                    r"SUPABASE_URL", client_text)),
    }
    if not d.get("firebase") and not d.get("supabase"):
        raise Blocked("No firebase.json or supabase/config.toml (or config.jsonc) in this project, so there is no backend to start. "
                      "Run this from the project root (or pass --project).")
    fb = d.get("firebase")
    if fb and fb["ports"].get("firestore") == 8080:
        d["zap_port"] = 8090
    else:
        d["zap_port"] = 8080
    lab.data.update(d)
    found = ", ".join(k for k in ("firebase", "supabase") if k in d)
    return f"found {found}; ZAP should listen on {d['zap_port']}"


# ---------------------------------------------------------------------------- step 2: tools

def needed_tools(lab: Lab) -> list[str]:
    tools = ["npm"]
    if lab.data.get("firebase"):
        tools += ["firebase-tools", "java"]
    if lab.data.get("supabase"):
        tools += ["supabase", "docker"]
    tools += ["zap", "playwright"]
    return tools


def step_tools(lab: Lab, args: argparse.Namespace) -> str:
    sys.path.insert(0, str(SCRIPT_DIR))
    import setup_tools  # noqa: E402  (stdlib-only sibling script)

    skip = {t.strip() for t in (args.skip_tools or "").split(",") if t.strip()}
    wanted = [t for t in needed_tools(lab) if t not in skip]
    specs = {s.name: s for s in setup_tools.TOOLS}
    missing = [n for n in wanted if setup_tools._find_tool(specs[n]) is None]
    java_note = ""
    java_min = int(lab.data.get("java_min", 21))
    if "java" in specs:  # install the Java version the Firebase CLI asks for (Temurin JRE)
        import dataclasses
        specs["java"] = dataclasses.replace(specs["java"], winget_id=f"EclipseAdoptium.Temurin.{java_min}.JRE",
                                            brew_pkg="openjdk")
    if "java" not in missing and "java" in wanted and which("java"):
        code, out = run(["java", "-version"], lab.project, timeout=30)
        m = re.search(r'version "(\d+)', out)
        if m and int(m.group(1)) < java_min:
            missing.append("java")
            java_note = (f" (installed Java {m.group(1)} is older than the {java_min} the Firebase CLI needs; the "
                         "new JRE installs next to it, and JAVA_HOME / PATH must point at it)")
    if not missing:
        return "all tools present: " + ", ".join(wanted)
    if not args.install:
        lab.data["missing_tools"] = missing
        plan = []
        for n in missing:
            s = specs[n]
            how = (f"npm install -g {s.npm_pkg}" if s.npm_pkg else f"winget {s.winget_id}" if s.winget_id
                   else f"scoop {s.scoop_pkg}" if s.scoop_pkg else f"pip install {s.pip_pkg}" if s.pip_pkg else "manual")
            plan.append(f"{n} ({how})")
        raise Blocked("Needs the install gate. Ask the user once to install: " + "; ".join(plan) + java_note +
                      ". Then re-run with --install.")
    managers = setup_tools.detect_managers()
    results = []
    for n in missing:
        res = setup_tools._install_tool(specs[n], managers, verbose=True)
        results.append(f"{n}: {res['status']}")
        if res["status"] == "failed":
            raise Blocked(f"Installing {n} failed: {res.get('reason', '')[:300]}. Install it by hand, then re-run.")
        if res["status"] == "installed_restart_path":
            raise Blocked(f"{n} was installed but is not on PATH in this terminal yet. Open a new terminal (or "
                          "restart the agent) and re-run; the lab resumes here.")
    if "docker" in missing:
        raise Blocked("Docker Desktop was installed. It needs a sign-out/sign-in (WSL 2 setup) before first use; "
                      "start Docker Desktop once, then re-run.")
    return "installed: " + ", ".join(results)


# ---------------------------------------------------------------------------- step 3: static checks

STATIC_RULES = [
    ("firestore", re.compile(r"allow\s+[\w ,]+:\s*if\s+true\s*;"), "Critical",
     "Rule allows access to everyone (if true)."),
    ("firestore", re.compile(r"request\.time\s*<\s*timestamp\.date"), "High",
     "Test-mode rule: open to everyone until a date, then locked. Replace with real ownership rules."),
    ("firestore", re.compile(r"allow\s+[\w ,]+:\s*if\s+request\.auth\s*!=\s*null\s*;"), "High",
     "Any signed-in user can access every document this rule covers (no ownership check). Verify with the "
     "cross-user test."),
    ("supabase", re.compile(r"security\s+definer(?![^;]*search_path)", re.I | re.S), "High",
     "SECURITY DEFINER function without SET search_path (search_path hijack); also check who can EXECUTE it."),
    ("supabase", re.compile(r"\b(?:using|with\s+check)\s*\(\s*true\s*\)", re.I), "High",
     "Policy with USING (true) / WITH CHECK (true): every caller passes. Intended only for public data."),
    ("supabase", re.compile(r"grant\s+(?:all|insert|update|delete)[^;]*\bto\s+anon\b", re.I), "High",
     "Write privileges granted to the anon role; only RLS stands between the internet and this table."),
    ("supabase", re.compile(r"user_metadata|raw_user_meta_data", re.I), "Critical",
     "Policy or function reads user_metadata, which the user can edit. Use app_metadata or a server table."),
]
SERVICE_KEY_RE = re.compile(r"sb_secret_[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("role")
    except Exception:
        return None


def step_static(lab: Lab, args: argparse.Namespace) -> str:
    p = lab.project
    findings: list[dict[str, Any]] = []

    def add(sev: str, title: str, path: Path, text: str, idx: int) -> None:
        findings.append({"severity": sev, "title": title, "file": str(path.relative_to(p)),
                         "line": text.count("\n", 0, idx) + 1})

    fb = lab.data.get("firebase")
    if fb:
        for rel in filter(None, (fb.get("firestore_rules"), fb.get("storage_rules"))):
            text = read(p / rel)
            for kind, rx, sev, title in STATIC_RULES:
                if kind == "firestore":
                    for m in rx.finditer(text):
                        add(sev, title, p / rel, text, m.start())
            m = re.search(r"match\s+/\{document=\*\*\}\s*\{[^}]*allow", text)
            if m:
                add("High", "Recursive wildcard match /{document=**} grants access to every collection.", p / rel,
                    text, m.start())
        if fb.get("functions_source"):
            for f in iter_files(p / fb["functions_source"], (".js", ".ts", ".mjs")):
                text = read(f)
                for m in FN_EXPORT_RE.finditer(text):
                    kind = m.group(2) or m.group(4)
                    name = m.group(1) or m.group(3)
                    if kind == "onRequest" and not re.search(r"verifyIdToken|auth\.getUser|getUser\(|/auth/v1/user",
                                                             text):
                        add("High", f"HTTP function '{name}' has no visible ID-token check in its file: anyone can "
                            "call it. Confirm in the code (baas-mobile.md 8.8, 8.10).", f, text, m.start())
                    if kind == "onCall" and not re.search(r"(?:request|context)\.auth", text):
                        add("High", f"Callable '{name}' never reads request.auth / context.auth: signed-out "
                            "callers are allowed.", f, text, m.start())
    sb = lab.data.get("supabase")
    if sb:
        mig_dir = p / "supabase" / "migrations"
        all_sql = ""
        for f in sorted(mig_dir.glob("*.sql")) if mig_dir.is_dir() else []:
            raw = read(f)
            # Blank out comments (keeping line numbers) so "-- TODO: enable row level security" does not count.
            text = re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), raw)
            text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
            all_sql += text + "\n"
            for kind, rx, sev, title in STATIC_RULES:
                if kind == "supabase":
                    for m in rx.finditer(text):
                        add(sev, title, f, text, m.start())
        for table in sb.get("tables", []):
            if not re.search(rf"alter\s+table\s+(?:only\s+)?(?:\"?public\"?\.)?\"?{re.escape(table)}\"?\s+enable\s+row\s+level\s+security",
                             all_sql, re.I):
                findings.append({"severity": "Critical", "title": f"public.{table} has no ENABLE ROW LEVEL SECURITY in "
                                 "the migrations: with the anon key anyone can read and write it.",
                                 "file": "supabase/migrations", "line": 0})
    for f in iter_files(p, (".dart", ".js", ".ts", ".tsx", ".jsx", ".json", ".env", ".html")):
        rel = f.relative_to(p)
        if rel.parts[0] in ("supabase", "functions", "test", "tests") or f.name in ("package-lock.json",):
            continue
        text = read(f)
        for m in SERVICE_KEY_RE.finditer(text):
            tok = m.group(0)
            if tok.startswith("sb_secret_") or jwt_role(tok) == "service_role":
                add("Critical", f"Supabase service_role / secret key in client code ({mask(tok)}): it bypasses RLS. "
                    "Rotate it and move the call to an Edge Function.", f, text, m.start())
    if fb and not lab.data["client"]["uses_firebase_emulators"]:
        findings.append({"severity": "Info", "title": "The app never calls useFirestoreEmulator / useAuthEmulator, so "
                         "a debug build talks to the cloud project. Add an emulator switch behind a debug flag "
                         "before the crawl (edit gate).", "file": "lib/", "line": 0})
    lab.data["static_findings"] = findings
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("Critical", "High", "Info")}
    return f"{len(findings)} leads (Critical {counts['Critical']}, High {counts['High']}); triage them before the register"


# ---------------------------------------------------------------------------- step 4: start the backend

def start_background(cmd: list[str], cwd: Path, log_path: Path) -> int:
    exe = which(cmd[0]) or cmd[0]
    full = [exe, *cmd[1:]]
    if os.name == "nt" and exe.lower().endswith((".cmd", ".bat")):
        full = ["cmd.exe", "/c", *full]
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000008  # DETACHED_PROCESS
    else:
        kwargs["start_new_session"] = True
    logf = open(log_path, "wb")  # noqa: SIM115 - handed to the child; fresh log per start
    proc = subprocess.Popen(full, cwd=str(cwd), stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            env={**os.environ, "GOOGLE_APPLICATION_CREDENTIALS": ""}, **kwargs)
    return proc.pid


def wait_ports(ports: list[int], timeout: int, log_path: Path | None = None) -> list[int]:
    end = time.time() + timeout
    while time.time() < end:
        pending = [pt for pt in ports if not port_open(pt)]
        if not pending:
            return []
        if log_path and "Shutting down emulators" in read(log_path):
            break  # the emulator process gave up; do not wait out the full timeout
        time.sleep(2)
    return [pt for pt in ports if not port_open(pt)]


def ensure_docker(lab: Lab) -> None:
    code, _ = run(["docker", "info"], lab.project, timeout=30)
    if code == 0:
        return
    desktop = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Docker" / "Docker" / "Docker Desktop.exe"
    if os.name == "nt" and desktop.exists():
        log("Starting Docker Desktop (waits up to 3 minutes)...")
        subprocess.Popen([str(desktop)], creationflags=0x00000008)  # DETACHED_PROCESS
        for _ in range(90):
            time.sleep(2)
            if run(["docker", "info"], lab.project, timeout=20)[0] == 0:
                return
    raise Blocked("Docker is not running. Start Docker Desktop (or the Docker service), wait until it says "
                  "'Engine running', then re-run; the lab resumes here.")


def step_backend(lab: Lab, args: argparse.Namespace) -> str:
    notes = []
    fb = lab.data.get("firebase")
    if fb:
        ports = [fb["ports"][s] for s in fb["services"] if s in fb["ports"]]
        if all(port_open(pt) for pt in ports):
            notes.append("Firebase emulators already running")
        else:
            busy = [pt for pt in ports if port_open(pt)]
            if busy:
                raise Blocked(f"Ports {busy} are taken by another program (ZAP on 8080?). Start ZAP on "
                              f"{lab.data['zap_port']} instead, or stop that program, then re-run.")
            log_path = lab.dir / "firebase-emulators.log"
            cmd = ["firebase", "emulators:start", "--project", fb["emulator_project_id"],
                   "--only", ",".join(fb["services"])]
            pid = start_background(cmd, lab.project, log_path)
            lab.data["firebase_pid"] = pid
            lab.save()
            log(f"Started Firebase emulators (pid {pid}, project {fb['emulator_project_id']}); log: {log_path}")
            left = wait_ports(ports, args.startup_timeout, log_path)
            if left:
                tail = read(log_path)[-1500:]
                jm = re.search(r"Java version before (\d+)", tail)
                if jm:
                    lab.data["java_min"] = int(jm.group(1))
                    lab.state["steps"].pop("tools", None)
                    lab.save()
                    raise Blocked(f"The Firebase CLI needs Java {jm.group(1)}+. Needs the install gate: Java "
                                  f"{jm.group(1)} (winget EclipseAdoptium.Temurin.{jm.group(1)}.JRE). Re-run with "
                                  "--install; the lab resumes at the tools step.")
                raise Blocked(f"Emulators did not open ports {left} within {args.startup_timeout}s. Log tail:\n{tail}")
            notes.append(f"Firebase emulators up ({', '.join(fb['services'])}) as {fb['emulator_project_id']}")
    if lab.data.get("supabase"):
        if not port_open(lab.data["supabase"].get("api_port", SUPABASE_API_PORT)):
            ensure_docker(lab)
            log("Running supabase start (first run downloads images, can take several minutes)...")
            code, out = run(["supabase", "start"], lab.project, timeout=1800)
            if code != 0:
                raise Blocked(f"supabase start failed (exit {code}): {out[-800:]}")
        code, out = run(["supabase", "status", "-o", "env"], lab.project, timeout=60)
        env = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', out, re.M))
        api = env.get("API_URL", f"http://127.0.0.1:{lab.data['supabase'].get('api_port', SUPABASE_API_PORT)}")
        lab.data["supabase_api"] = api
        lab.secrets["supabase_anon_key"] = env.get("ANON_KEY") or env.get("PUBLISHABLE_KEY", "")
        lab.secrets["supabase_service_key"] = env.get("SERVICE_ROLE_KEY") or env.get("SECRET_KEY", "")
        lab.secrets["supabase_db_url"] = env.get("DB_URL", "")
        lab.save()
        notes.append(f"Supabase local stack up at {api}")
    return "; ".join(notes)


# ---------------------------------------------------------------------------- step 5: lab accounts

def step_accounts(lab: Lab, args: argparse.Namespace) -> str:
    users = lab.secrets.setdefault("users", {})
    for who in ("a", "b"):
        users.setdefault(who, {"email": f"lab-user-{who}@example.test", "password": secrets.token_urlsafe(18)})
    notes = []
    fb = lab.data.get("firebase")
    if fb and "auth" in fb["services"]:
        base = f"http://127.0.0.1:{fb['ports']['auth']}/identitytoolkit.googleapis.com/v1"
        for who, u in users.items():
            code, body = http_json(f"{base}/accounts:signUp?key=lab-key",
                                   {"email": u["email"], "password": u["password"], "returnSecureToken": True})
            if code != 200:
                code, body = http_json(f"{base}/accounts:signInWithPassword?key=lab-key",
                                       {"email": u["email"], "password": u["password"], "returnSecureToken": True})
            if code != 200 or not isinstance(body, dict) or "idToken" not in body:
                raise Blocked(f"Could not create lab user {who} in the Auth emulator: {str(body)[:300]}")
            u["firebase_uid"], u["firebase_token"] = body["localId"], body["idToken"]
        notes.append("Firebase Auth emulator: users A and B")
    if lab.data.get("supabase"):
        api, anon = lab.data["supabase_api"], lab.secrets.get("supabase_anon_key", "")
        for who, u in users.items():
            hdr = {"apikey": anon}
            code, body = http_json(f"{api}/auth/v1/token?grant_type=password", {"email": u["email"],
                                   "password": u["password"]}, hdr)
            if code != 200:
                http_json(f"{api}/auth/v1/signup", {"email": u["email"], "password": u["password"]}, hdr)
                code, body = http_json(f"{api}/auth/v1/token?grant_type=password",
                                       {"email": u["email"], "password": u["password"]}, hdr)
            if code != 200 or not isinstance(body, dict) or "access_token" not in body:
                raise Blocked(f"Could not create lab user {who} in local Supabase auth ({code}): {str(body)[:300]}. "
                              "If email confirmation is on in supabase/config.toml, turn it off for local runs.")
            u["supabase_uid"], u["supabase_token"] = body["user"]["id"], body["access_token"]
        notes.append("Supabase local auth: users A and B")
    env_path = lab.dir / "lab.env"
    lab.data["lab_accounts"] = {who: u["email"] for who, u in users.items()}
    write_private(env_path, "# Local lab accounts (emulator / local stack only). Written by backend_lab.py.\n"
                        f"TEST_USER={users['a']['email']}\nTEST_PASS={users['a']['password']}\n"
                        f"TEST_USER_B={users['b']['email']}\nTEST_PASS_B={users['b']['password']}\n")
    lab.save()
    return "; ".join(notes) + f"; crawl with --env-file {env_path.relative_to(lab.project)}"


# ---------------------------------------------------------------------------- step 6: tests

def firestore_test_source(project_id: str, rules_rel: str, port: int, collections: list[str]) -> str:
    template = read(SKILL_DIR / "templates" / "backend-tests" / "firestore-rules.test.mjs")
    return (template.replace("__PROJECT_ID__", project_id)
            .replace("__RULES_PATH__", rules_rel.replace("\\", "/"))
            .replace("__PORT__", str(port))
            .replace("__COLLECTIONS__", json.dumps(collections)))


SQL_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
PGTAP_TABLE_BLOCK = """-- public.__T__
select ok((select relrowsecurity from pg_class where oid = 'public.__T__'::regclass),
          'RLS is enabled on public.__T__');
set local role anon;
select is_empty($$ select 1 from public.__T__ $$,
                'anon reads no rows from public.__T__ (fails = public data: confirm it is meant to be public)');
reset role;
select tests.as_user('lab-user-b@example.test');
select is_empty($$ select 1 from public.__T__ t where to_jsonb(t) ->> 'user_id' is distinct from auth.uid()::text
                    and to_jsonb(t) ->> 'owner_id' is distinct from auth.uid()::text $$,
                'user B reads no rows owned by others in public.__T__');
reset role;
"""


def pgtap_source(tables: list[str]) -> str:
    """pgTAP file for the given tables. Only plain lower-case identifiers are used (others are skipped)."""
    template = read(SKILL_DIR / "templates" / "backend-tests" / "supabase-rls.test.sql")
    tables = [t for t in tables if SQL_IDENT_RE.match(t)]
    blocks = []
    for t in tables:  # validated identifier: plain text substitution into the test file is safe
        blocks.append(PGTAP_TABLE_BLOCK.replace("__T__", t))
    return (template.replace("__PLAN__", str(len(tables) * 3))
            .replace("__TABLE_TESTS__", "\n".join(blocks)))


def seed_supabase_rows(lab: Lab) -> list[str]:
    """Insert one row as lab user A into each table (column defaults only), so cross-user tests have data.

    LOCAL stack only. Tables with required columns reject the empty insert; they keep whatever the crawl created.
    """
    api = lab.data.get("supabase_api", "")
    token = lab.secrets.get("users", {}).get("a", {}).get("supabase_token")
    if not api or not token or urllib.parse.urlparse(api).hostname not in ("127.0.0.1", "localhost"):
        return []
    seeded = []
    for table in lab.data.get("supabase", {}).get("tables", []):
        if not SQL_IDENT_RE.match(table):
            continue
        code, _ = http_json(f"{api}/rest/v1/{urllib.parse.quote(table)}", {}, {"apikey": lab.secrets.get("supabase_anon_key", ""),
                                                             "Authorization": f"Bearer {token}",
                                                             "Prefer": "return=minimal"})
        if code in (200, 201, 204):
            seeded.append(table)
    return seeded


def step_tests(lab: Lab, args: argparse.Namespace) -> str:
    p = lab.project
    fb, sb = lab.data.get("firebase"), lab.data.get("supabase")
    fs_dir = p / "security-tests" / "firestore-rules"
    pg_file = p / "supabase" / "tests" / "security_rls.test.sql"
    targets = ([fs_dir] if fb and fb.get("firestore_rules") and fb.get("collections") else []) + \
              ([pg_file] if sb and sb.get("tables") else [])
    if not args.write_tests and any(not t.exists() for t in targets):
        raise Blocked("Needs the edit gate: writes " + ", ".join(str(t.relative_to(p)) for t in targets) +
                      " (test files only, no app code). Ask the user, then re-run with --write-tests.")
    notes = []
    results: dict[str, Any] = {}
    if fs_dir in targets:
        fs_dir.mkdir(parents=True, exist_ok=True)
        if not (fs_dir / ".gitignore").exists():
            (fs_dir / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
        rules_rel = os.path.relpath(p / fb["firestore_rules"], fs_dir)
        (fs_dir / "rules.test.mjs").write_text(
            firestore_test_source(fb["emulator_project_id"], rules_rel, fb["ports"]["firestore"], fb["collections"]),
            encoding="utf-8")
        pkg = fs_dir / "package.json"
        if not pkg.exists():
            pkg.write_text(json.dumps({"name": "firestore-rules-security-tests", "private": True, "type": "module",
                                       "scripts": {"test": "node --test"}}, indent=2), encoding="utf-8")
        if not (fs_dir / "node_modules" / "@firebase" / "rules-unit-testing").exists():
            code, out = run(["npm", "install", "--no-audit", "--no-fund", "--save-dev",
                             "@firebase/rules-unit-testing", "firebase"], fs_dir, timeout=600)
            if code != 0:
                raise Blocked(f"npm install for the rules tests failed: {out[-600:]}")
        code, out = run(["node", "--test", "--test-reporter=tap", "rules.test.mjs"], fs_dir, timeout=600,
                        env={"FIRESTORE_EMULATOR_HOST": f"127.0.0.1:{fb['ports']['firestore']}"})
        failed = re.findall(r"^not ok \d+ - (.+)$", out, re.M)
        results["firestore"] = {"exit": code, "failed": failed[:50]}
        (lab.dir / "firestore-rules-tests.tap").write_text(out, encoding="utf-8")
        notes.append(f"Firestore rules tests: {len(failed)} failed" if failed else "Firestore rules tests passed")
    if pg_file in targets:
        pg_file.parent.mkdir(parents=True, exist_ok=True)
        if args.write_tests or not pg_file.exists():
            pg_file.write_text(pgtap_source(sb["tables"]), encoding="utf-8")
        seeded = seed_supabase_rows(lab)
        code, out = run(["supabase", "test", "db"], p, timeout=1800)
        failed = re.findall(r"^not ok \d+ - (.+)$", out, re.M) + re.findall(r'^# Failed test \d+: "(.+)"$', out, re.M)
        if seeded:
            notes.append(f"seeded a row as user A in {', '.join(seeded)}")
        results["supabase_rls"] = {"exit": code, "failed": failed[:50]}
        (lab.dir / "supabase-rls-tests.tap").write_text(out, encoding="utf-8")
        notes.append(f"pgTAP RLS tests: {len(failed)} failed" if failed else
                     ("pgTAP RLS tests passed" if code == 0 else f"supabase test db exit {code}: {out[-300:]}"))
    if sb:
        code, out = run(["supabase", "db", "lint", "--level", "warning", "--schema", "public"], p, timeout=600)
        (lab.dir / "supabase-db-lint.txt").write_text(out, encoding="utf-8")
        results["supabase_db_lint"] = {"exit": code, "issues": len(re.findall(r'"level"', out))}
        notes.append(f"supabase db lint exit {code}")
    lab.data["test_results"] = results
    return "; ".join(notes) or "no rules or tables to test"


# ---------------------------------------------------------------------------- step 7: scan prep (plans)

def yaml_str(value: str) -> str:
    return json.dumps(value)  # JSON strings are valid YAML scalars


def build_plan(name: str, contexts: list[tuple[str, str]], headers: dict[str, str], requests: list[dict[str, str]],
               openapi: tuple[str, str] | None, report_dir: Path) -> str:
    lines = ["# ZAP Automation Framework plan written by backend_lab.py: LOCAL backend only.",
             "# Run it in YOUR ZAP (the agent does not start active scans). See references/baas-backend-testing.md.",
             "env:", "  contexts:"]
    for cname, url in contexts:
        lines += [f"    - name: {yaml_str(cname)}", "      urls:", f"        - {yaml_str(url)}",
                  "      includePaths:", f"        - {yaml_str(re.escape(url) + '.*')}"]
    lines += ["  parameters:", "    failOnError: true", "    failOnWarning: false", "    progressToStdout: true", "jobs:"]
    if headers:
        lines += ["  - type: replacer", "    parameters:", "      deleteAllRules: true", "    rules:"]
        for h, v in headers.items():
            lines += [f"      - description: {yaml_str('lab ' + h)}", "        matchType: req_header",
                      f"        matchString: {yaml_str(h)}", "        matchRegex: false",
                      f"        replacementString: {yaml_str(v)}"]
    if openapi:
        lines += ["  - type: openapi", "    parameters:", f"      apiFile: {yaml_str(openapi[0])}",
                  f"      targetUrl: {yaml_str(openapi[1])}", '      context: "supabase"']
    if requests:
        lines += ["  - type: requestor", "    requests:"]
        for r in requests:
            lines += [f"      - url: {yaml_str(r['url'])}", f"        method: {r.get('method', 'POST')}",
                      "        headers:", '          - "Content-Type: application/json"',
                      f"        data: {yaml_str(r.get('data', ''))}"]
    for cname, _ in contexts:
        lines += ["  - type: activeScan", "    parameters:", f"      context: {yaml_str(cname)}",
                  "      maxScanDurationInMins: 45", "      maxRuleDurationInMins: 5"]
    lines += ["  - type: passiveScan-wait", "    parameters:", "      maxDuration: 5"]
    for template in ("traditional-json", "traditional-html"):
        lines += ["  - type: report", "    parameters:", f"      template: {template}",
                  f"      reportDir: {yaml_str(report_dir.as_posix())}", f"      reportFile: {yaml_str(name)}",
                  f"      reportTitle: {yaml_str('Local backend scan: ' + name)}"]
    return "\n".join(lines) + "\n"


def step_scan_prep(lab: Lab, args: argparse.Namespace) -> str:
    fb, sb = lab.data.get("firebase"), lab.data.get("supabase")
    users = lab.secrets.get("users", {})
    report_dir = lab.dir / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    endpoints: list[str] = []
    contexts: list[tuple[str, str]] = []
    requests: list[dict[str, str]] = []
    openapi = None
    if fb:
        pid, ports = fb["emulator_project_id"], fb["ports"]
        if "functions" in fb["services"] and fb["functions"]:
            base = f"http://127.0.0.1:{ports['functions']}/{pid}/us-central1"
            contexts.append(("firebase-functions", f"http://127.0.0.1:{ports['functions']}/{pid}"))
            for fn in fb["functions"]:
                url = f"{base}/{fn['name']}"
                endpoints.append(url)
                requests.append({"url": url, "data": '{"data":{}}' if fn["kind"] == "onCall" else "{}"})
        if "firestore" in fb["services"]:
            endpoints.append(f"http://127.0.0.1:{ports['firestore']}/v1/projects/{pid}/databases/(default)/documents "
                             "(rules are tested by the rules tests, not by ZAP)")
    if sb:
        api, anon = lab.data["supabase_api"], lab.secrets.get("supabase_anon_key", "")
        contexts.append(("supabase", api))
        endpoints += [f"{api}/rest/v1/", f"{api}/auth/v1/", f"{api}/storage/v1/", f"{api}/functions/v1/"]
        code, spec = http_json(f"{api}/rest/v1/", headers={"apikey": anon, "Accept": "application/openapi+json"})
        if code != 200:
            svc = lab.secrets.get("supabase_service_key", "")
            code, spec = http_json(f"{api}/rest/v1/", headers={"apikey": svc, "Authorization": f"Bearer {svc}",
                                                              "Accept": "application/openapi+json"})
        if code == 200 and isinstance(spec, dict):
            spec_path = lab.dir / "supabase-rest-openapi.json"
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            openapi = (spec_path.as_posix(), f"{api}/rest/v1")
        for fn in sb.get("edge_functions", []):
            requests.append({"url": f"{api}/functions/v1/{fn}", "data": "{}"})
    if not contexts:
        return "nothing HTTP to scan beyond the app itself (Firestore is covered by the rules tests)"
    plans = []
    for who in ("anon", "user"):
        headers: dict[str, str] = {}
        if sb:
            headers["apikey"] = lab.secrets.get("supabase_anon_key", "")
        token = ""
        if who == "user":
            token = users.get("a", {}).get("supabase_token") if sb else users.get("a", {}).get("firebase_token", "")
            if sb and fb:  # functions and supabase both present: Supabase token is what the app sends to both
                token = users.get("a", {}).get("supabase_token", "")
            if token:
                headers["Authorization"] = f"Bearer {token}"
        elif sb:
            headers["Authorization"] = f"Bearer {lab.secrets.get('supabase_anon_key', '')}"
        name = f"zap-backend-{who}"
        path = lab.dir / f"{name}.yaml"
        path.write_text(build_plan(name, contexts, headers, requests, openapi, report_dir), encoding="utf-8")
        plans.append(path)
    lab.data["plans"] = [str(pth) for pth in plans]
    lab.data["endpoints"] = endpoints
    return (f"{len(endpoints)} endpoints; plans: " + ", ".join(pth.name for pth in plans) +
            f" (tokens expire after about 60 min: re-run --from accounts before scanning later)")


# ---------------------------------------------------------------------------- driver

STEP_FUNCS = {"detect": step_detect, "tools": step_tools, "static": step_static, "backend": step_backend,
              "accounts": step_accounts, "tests": step_tests, "scan-prep": step_scan_prep}


def next_actions(lab: Lab) -> list[str]:
    d = lab.data
    zap_port = d.get("zap_port", 8080)
    out = [f"User starts ZAP: zap.bat -daemon -host 127.0.0.1 -port {zap_port} -config mode=standard "
           "-config api.disablekey=true"]
    where = []
    if d.get("firebase"):
        where.append("the Firebase emulators (useAuthEmulator / useFirestoreEmulator / useFunctionsEmulator)")
    if d.get("supabase"):
        where.append(f"SUPABASE_URL={d.get('supabase_api', 'http://127.0.0.1:54321')} with the local anon key")
    out.append("Run the app in debug against " + " and ".join(where) + ", then crawl it: zap_proxy_crawl.py "
               f"--proxy http://127.0.0.1:{zap_port} --env-file .security-skill/backend-lab/lab.env ...")
    for plan in d.get("plans", []):
        out.append(f"User runs the backend active scan in ZAP: runPlan filePath={Path(plan).as_posix()}")
    out.append("Agent triages each JSON report in .security-skill/backend-lab/reports with "
               "zap_web_scan.py --from-report, then re-runs `backend_lab.py run --from tests` (tables now hold "
               "user A's data, so the cross-user tests bite).")
    return out


def summary(lab: Lab) -> dict[str, Any]:
    d = dict(lab.data)
    return {"project": str(lab.project), "steps": {s: lab.state["steps"].get(s, {"status": "pending"}) for s in STEPS},
            "firebase": d.get("firebase"), "supabase": d.get("supabase"), "zap_port": d.get("zap_port"),
            "static_findings": d.get("static_findings", []), "test_results": d.get("test_results", {}),
            "endpoints": d.get("endpoints", []), "plans": d.get("plans", []),
            "lab_accounts": d.get("lab_accounts", {}),
            "next": next_actions(lab) if lab.status_of("scan-prep") == "done" else []}


def cmd_run(lab: Lab, args: argparse.Namespace) -> int:
    start = STEPS.index(args.from_step) if args.from_step else 0
    if args.from_step:
        for s in STEPS[start:]:
            lab.state["steps"].pop(s, None)
    for step in STEPS[start:]:
        if lab.status_of(step) == "done":
            continue
        if step != "detect" and lab.status_of("detect") != "done":
            break
        log(f"[{step}] running")
        try:
            note = STEP_FUNCS[step](lab, args)
        except Blocked as exc:
            lab.mark(step, "blocked", str(exc))
            log(f"[{step}] BLOCKED: {exc}")
            print(json.dumps(summary(lab), indent=2))
            return 4
        lab.mark(step, "done", note)
        log(f"[{step}] done: {note}")
    print(json.dumps(summary(lab), indent=2))
    return 0


def cmd_stop(lab: Lab) -> int:
    pid = lab.data.pop("firebase_pid", None)
    if pid:
        if os.name == "nt":
            run(["taskkill", "/T", "/F", "/PID", str(pid)], lab.project, timeout=60)
        else:
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        log(f"Stopped Firebase emulators (pid {pid})")
    if lab.data.get("supabase") and port_open(lab.data["supabase"].get("api_port", SUPABASE_API_PORT)):
        code, out = run(["supabase", "stop"], lab.project, timeout=300)
        log(f"supabase stop: exit {code}")
    lab.state["steps"].pop("backend", None)
    lab.state["steps"].pop("accounts", None)
    lab.state["steps"].pop("scan-prep", None)
    lab.save()
    return 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Local Firebase / Supabase backend security lab (resumable).")
    ap.add_argument("command", choices=("run", "status", "stop", "reset"))
    ap.add_argument("--project", default=".", help="Project root (default: current folder)")
    ap.add_argument("--install", action="store_true", help="The user agreed to install the missing tools")
    ap.add_argument("--write-tests", action="store_true",
                    help="The user agreed to write test files (security-tests/, supabase/tests/)")
    ap.add_argument("--skip-tools", help="Comma-separated tools not to require (for example zap, when ZAP is "
                                         "installed somewhere not on PATH)")
    ap.add_argument("--from", dest="from_step", choices=STEPS, help="Re-run from this step")
    ap.add_argument("--startup-timeout", type=int, default=180, help="Seconds to wait for the emulators")
    args = ap.parse_args()
    lab = Lab(Path(args.project))
    if args.command == "status":
        print(json.dumps(summary(lab), indent=2))
        return 0
    if args.command == "reset":
        for f in (lab.state_path, lab.secrets_path):
            if f.exists():
                f.unlink()
        log("Lab state cleared (the backend itself was not stopped; use `stop` for that).")
        return 0
    if args.command == "stop":
        return cmd_stop(lab)
    return cmd_run(lab, args)


if __name__ == "__main__":
    raise SystemExit(main())
