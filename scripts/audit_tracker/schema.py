"""Audit tracker schema: steps, gates, controls, events, and the derived session snapshot.

The agent is the only writer. It appends events; the snapshot shown on the dashboard, the sheet row and the PDF
are all derived from those events by `apply_event`, so replaying the log always gives the same board.
Stdlib only.
"""

from __future__ import annotations

import copy
import re
import time
from typing import Any

SCHEMA_VERSION = "1.0"

# The six audit steps from SKILL.md ("Full audit").
STEPS: list[tuple[str, str]] = [
    ("1", "Stack detection and scope"),
    ("2", "Tool preflight"),
    ("3", "Secrets and static scan"),
    ("4", "Dependency and supply chain"),
    ("5", "Dynamic testing (DAST)"),
    ("6", "Deep review and findings register"),
]
STEP_STATUSES = ("pending", "running", "done", "skipped")

# Confirmation gates from SKILL.md ("Work on your own; ask only at the gates"), shown under the step they block.
GATES: list[tuple[str, str, str]] = [
    ("tools_install", "Install missing scanners", "2"),
    ("network_sca", "Registry lookups / network SCA", "4"),
    ("dast_url", "DAST against a named URL", "5"),
    ("code_edits", "Edit project files (fixes, CI, report)", "6"),
]
GATE_STATUSES = ("pending", "approved", "declined", "done")

# The 19 control columns of the tracking sheet ("Apps Security" sheet, columns D to V), in sheet order.
# `start --controls <file.json>` replaces them for a team whose sheet uses other columns.
WEB_CONTROLS: list[tuple[str, str]] = [
    ("security_rules", "Security Rules"),
    ("storage_access", "Storage Access"),
    ("api_keys", "API Keys"),
    ("authentication", "Authentication & MFA"),
    ("access_control", "Access Control (Roles / IDOR)"),
    ("session_jwt", "Session & JWT Handling"),
    ("input_validation", "Input Validation (SQLi / XSS / Injection)"),
    ("csrf", "CSRF Protection"),
    ("security_headers", "Security Headers (CSP, HSTS, X-Frame)"),
    ("transport_tls", "HTTPS / TLS Config"),
    ("cors", "CORS Policy"),
    ("rate_limiting", "Rate Limiting & Brute Force"),
    ("secrets", "Secrets in Env (no .env / keys in frontend)"),
    ("crypto", "Password Hashing & Crypto"),
    ("file_uploads", "File Upload Security"),
    ("ssrf", "SSRF Protection"),
    ("misconfig", "Security Misconfig (debug mode, default creds)"),
    ("dependencies", "Dependency Vulnerabilities (npm audit)"),
    ("error_logging", "Error Handling, Logging & Monitoring"),
]
# The 20 control columns of the mobile tracking sheet (Flutter / Android / iOS apps), in sheet order.
MOBILE_CONTROLS: list[tuple[str, str]] = [
    ("secure_storage", "Secure Storage (no secrets in SharedPrefs)"),
    ("hardcoded_secrets", "Hardcoded API Keys / Secrets"),
    ("obfuscation", "Code Obfuscation (--obfuscate)"),
    ("release_build", "Release Build (debug flags off)"),
    ("cert_pinning", "SSL / Certificate Pinning"),
    ("https_only", "HTTPS Only (no cleartext traffic)"),
    ("auth_tokens", "Auth & Token Handling"),
    ("backend_rules", "Backend Rules (Firebase / Supabase RLS)"),
    ("app_check", "Firebase App Check / API Abuse"),
    ("input_webview", "Input Validation & WebView Security"),
    ("platform_channels", "Platform Channel Security"),
    ("tamper_detection", "Root / Jailbreak & Tamper Detection"),
    ("android_manifest", "Android Manifest (exported, backup, debuggable)"),
    ("ios_ats", "iOS ATS & Info.plist"),
    ("permissions", "App Permissions (least privilege)"),
    ("sensitive_logs", "Sensitive Data in Logs"),
    ("deep_links", "Deep Link Validation"),
    ("screen_protection", "Screenshot / Clipboard Protection"),
    ("dependencies", "Dependency Vulnerabilities (pub outdated)"),
    ("purchase_validation", "Server-side Purchase / Payment Validation"),
]
CONTROL_SETS = {"web": WEB_CONTROLS, "mobile": MOBILE_CONTROLS}
CONTROLS = WEB_CONTROLS  # default set (kept for callers of the 0.4 API)

# Which control a scanner rule fills in, per control set. Keys are exact rule ids, tool prefixes
# ("osv" for "osv:GHSA-..."), or rule families ("INJ" for INJ-01..03). Unmapped rules link to no control.
RULE_CONTROLS: dict[str, dict[str, str]] = {
    "web": {
        "SEC": "secrets", "SEC-06": "api_keys", "SEC-05": "session_jwt", "JWT": "session_jwt",
        "COOKIE": "session_jwt", "WEB-01": "session_jwt", "WEB-02": "secrets", "MOB-05": "secrets", "GIT": "secrets",
        "TLS": "transport_tls", "MOB-01": "transport_tls", "MOB-06": "transport_tls", "CORS": "cors",
        "DBG": "misconfig", "MOB-02": "misconfig", "MOB-03": "misconfig", "DOCKER": "misconfig", "IAC": "misconfig", "K8S": "misconfig", "DJANGO-01": "misconfig", "DJANGO-02": "csrf", "GHA-01": "misconfig",
        "GHA-02": "misconfig", "INJ": "input_validation", "XSS": "input_validation", "NOSQL": "input_validation",
        "SSTI": "input_validation", "XXE": "input_validation", "DESER": "input_validation",
        "PATH": "input_validation", "REDIR": "input_validation", "MASS": "access_control", "CRYPTO": "crypto",
        "BAAS": "security_rules", "MOB-04": "storage_access", "SSRF": "ssrf", "GHA-03": "dependencies",
        "LLM-01": "dependencies", "LLM-02": "dependencies", "osv": "dependencies", "npm-audit": "dependencies",
        "pip-audit": "dependencies", "trivy": "dependencies", "dependency-check": "dependencies",
        "gitleaks": "secrets", "trufflehog": "secrets",
    },
    "mobile": {
        "MOB-04": "secure_storage", "WEB-01": "secure_storage", "CRYPTO-02": "secure_storage",
        "CRYPTO-03": "secure_storage", "SEC": "hardcoded_secrets", "MOB-05": "hardcoded_secrets",
        "WEB-02": "hardcoded_secrets", "GIT": "hardcoded_secrets", "DBG": "release_build",
        "TLS": "cert_pinning", "MOB-01": "https_only", "JWT": "auth_tokens", "SEC-05": "auth_tokens",
        "COOKIE": "auth_tokens", "CRYPTO-01": "auth_tokens", "BAAS": "backend_rules", "CORS": "app_check",
        "SSRF": "app_check", "INJ": "input_webview", "XSS": "input_webview", "NOSQL": "input_webview",
        "SSTI": "input_webview", "XXE": "input_webview", "DESER": "input_webview", "PATH": "input_webview",
        "REDIR": "input_webview", "MOB-02": "android_manifest", "MOB-03": "android_manifest",
        "MOB-06": "ios_ats", "GHA-03": "dependencies", "LLM-01": "dependencies", "LLM-02": "dependencies",
        "osv": "dependencies", "pub-outdated": "dependencies", "npm-audit": "dependencies", "trivy": "dependencies",
        "gitleaks": "hardcoded_secrets", "trufflehog": "hardcoded_secrets",
    },
}


def rule_control(control_set: str, rule_id: str) -> str:
    """The control a scanner rule belongs to in this set, or ''."""
    table = RULE_CONTROLS.get(control_set, {})
    rid = (rule_id or "").strip()
    for key in (rid, rid.split(":", 1)[0], rid.split("-", 1)[0]):
        if key in table:
            return table[key]
    return ""


CONTROL_VALUES = ("Critical", "High", "Medium", "Low", "Fixed", "Pending review", "N/A")
DEFAULT_CONTROL_VALUE = "Pending review"

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
FINDING_STATUSES = ("open", "fixed", "dismissed", "needs_review")
MODES = ("quick", "full", "follow-up", "dast")
VERDICTS = ("Not approved", "Approved with accepted risks", "Approved")

EVENT_TYPES = ("session.started", "step.updated", "gate.updated", "control.updated", "finding.upserted",
               "scan.recorded", "session.finalized")

MAX_TEXT = 500
MAX_FINDINGS = 1000
MAX_SCANS = 200

FINDING_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,39}$")
CONTROL_ID = re.compile(r"^[a-z][a-z0-9_]{0,39}$")

# Secret-looking strings are masked on the way in, so a careless event never lands a full token on disk,
# on the board or in the PDF. Same rule as chat: at most the first 4 and last 2 characters.
_SECRET_PATTERNS = [
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),           # JWT
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                                          # AWS key id
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),                 # GitHub
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}"),                          # Stripe
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),                                  # OpenAI / Anthropic
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),                                        # Slack
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),                                               # Google API key
    re.compile(r"\bxkeysib-[A-Za-z0-9-]{20,}"),                                            # Brevo
    re.compile(r"-{5}BEGIN [A-Z ]*PRIVATE KEY-{5}[\s\S]*?(?:-{5}END [A-Z ]*PRIVATE KEY-{5}|$)"),  # PEM key
    re.compile(r"(?<![A-Za-z0-9/_.-])[A-Za-z0-9+_-]{40,}={0,2}(?![A-Za-z0-9/_.-])"),        # long opaque token
]


class EventError(ValueError):
    """An event the tracker refuses (bad type, bad field, or a frozen session)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def mask(value: str) -> str:
    def _m(match: re.Match[str]) -> str:
        s = match.group(0)
        if s.startswith("-----BEGIN"):
            return "[private key masked]"
        return f"{s[:4]}…{s[-2:]}" if len(s) > 8 else "…"
    for pat in _SECRET_PATTERNS:
        value = pat.sub(_m, value)
    return value


def clean_text(value: Any, field: str, required: bool = False, limit: int = MAX_TEXT) -> str:
    if value is None or value == "":
        if required:
            raise EventError(f"'{field}' is required")
        return ""
    if not isinstance(value, (str, int, float)):
        raise EventError(f"'{field}' must be text")
    text = " ".join(str(value).split())  # one line, no control characters
    text = "".join(ch for ch in text if ch.isprintable())
    return mask(text)[:limit]


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_controls(spec: Any) -> list[tuple[str, str]]:
    """Accept [["id","Label"], ...], [{"id":..,"label":..}, ...] or ["Label", ...] (ids derived)."""
    if not isinstance(spec, list) or not 1 <= len(spec) <= 40:
        raise EventError("controls must be a list of 1 to 40 entries")
    out: list[tuple[str, str]] = []
    for item in spec:
        if isinstance(item, str):
            label = item
            cid = re.sub(r"[^a-z0-9]+", "_", item.lower()).strip("_")
        elif isinstance(item, dict):
            cid, label = str(item.get("id", "")), str(item.get("label", ""))
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            cid, label = str(item[0]), str(item[1])
        else:
            raise EventError(f"bad control entry: {item!r}")
        cid = cid[:40]
        if not CONTROL_ID.match(cid) or not label.strip():
            raise EventError(f"bad control entry: {item!r}")
        out.append((cid, clean_text(label, "label", True, 80)))
    if len({c for c, _ in out}) != len(out):
        raise EventError("control ids must be unique")
    return out


def new_snapshot(session_id: str, project: str, project_name: str, mode: str = "full",
                 branch: str = "", commit: str = "", controls: list[tuple[str, str]] | None = None,
                 control_set: str = "web", stack: dict | None = None,
                 applies: dict[str, tuple[bool, str]] | None = None) -> dict:
    """`controls` (a custom list) wins over `control_set`. `applies` marks controls outside the stack as N/A."""
    ts = now_iso()
    if controls:
        control_set = "custom"
    else:
        control_set = control_set if control_set in CONTROL_SETS else "web"
        controls = CONTROL_SETS[control_set]
    applies = applies or {}

    def control(cid: str, label: str) -> dict:
        ok, text = applies.get(cid, (True, ""))
        value = DEFAULT_CONTROL_VALUE if ok else "N/A"
        return {"id": cid, "label": label, "value": value, "finding_ids": [], "reason": "" if ok else text,
                "hint": text if ok else "", "applies": ok, "effective": value, "updated_at": ""}

    return {
        "schema_version": SCHEMA_VERSION,
        "session_id": session_id,
        "project": project,
        "project_name": project_name,
        "branch": branch,
        "commit": commit,
        "mode": mode if mode in MODES else "full",
        "started_at": ts,
        "updated_at": ts,
        "status": "active",
        "verdict": "",
        "report_path": "",
        "seq": 0,
        "steps": [{"id": sid, "label": label, "status": "pending", "note": "", "updated_at": ""}
                  for sid, label in STEPS],
        "gates": [{"id": gid, "label": label, "step": step, "status": "pending", "note": "", "updated_at": ""}
                  for gid, label, step in GATES],
        "control_set": control_set,
        "stack": stack or {},
        "controls": [control(cid, label) for cid, label in controls],
        "findings": [],
        "scans": [],
        "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Needs review": 0, "Fixed": 0, "Dismissed": 0},
    }


def _by_id(items: list[dict], key: str) -> dict | None:
    for item in items:
        if item["id"] == key:
            return item
    return None


def resolve_control(snapshot: dict, key: str) -> dict | None:
    """Find a control by id or by label (case-insensitive)."""
    k = key.strip().lower()
    for c in snapshot["controls"]:
        if c["id"] == k or c["label"].lower() == k:
            return c
    for c in snapshot["controls"]:  # short form of a long header: "Access Control" for "Access Control (Roles / IDOR)"
        if c["label"].lower().split(" (")[0] == k:
            return c
    return None


def derive(snapshot: dict) -> dict:
    """Recompute counts and each control's effective value: the worst open linked finding wins."""
    findings = {f["id"]: f for f in snapshot["findings"]}
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Needs review": 0, "Fixed": 0, "Dismissed": 0}
    for f in snapshot["findings"]:
        if f["status"] == "open":
            counts[f["severity"]] += 1
        elif f["status"] == "needs_review":
            counts["Needs review"] += 1
        elif f["status"] == "fixed":
            counts["Fixed"] += 1
        else:
            counts["Dismissed"] += 1
    snapshot["counts"] = counts
    for c in snapshot["controls"]:
        linked = [findings[i] for i in c["finding_ids"] if i in findings]
        open_sev = [f["severity"] for f in linked if f["status"] == "open"]
        explicit = c["value"]
        if linked:
            c["applies"] = True
        if open_sev:
            worst = max(open_sev, key=SEV_RANK.__getitem__)
            if explicit in SEV_RANK and SEV_RANK[explicit] > SEV_RANK[worst]:
                worst = explicit
            c["effective"] = worst
        elif (linked and explicit != "N/A" and all(f["status"] in ("fixed", "dismissed") for f in linked)
              and any(f["status"] == "fixed" for f in linked)):
            c["effective"] = "Fixed"  # every linked finding is closed and at least one was fixed
        elif any(f["status"] == "needs_review" for f in linked) and explicit not in SEV_RANK:
            c["effective"] = "Pending review"
        else:
            c["effective"] = explicit
    return snapshot


def apply_event(snapshot: dict, event: dict) -> dict:
    """Validate one event and apply it to the snapshot in place. Returns the normalized event."""
    if not isinstance(event, dict):
        raise EventError("event must be a JSON object")
    etype = event.get("type")
    data = event.get("data") or {}
    if etype not in EVENT_TYPES:
        raise EventError(f"unknown event type {etype!r}; expected one of {', '.join(EVENT_TYPES)}")
    if not isinstance(data, dict):
        raise EventError("'data' must be an object")
    finalized = snapshot["status"] == "finalized"
    ts = now_iso()
    clean: dict[str, Any] = {}

    if etype == "session.started":
        mode = data.get("mode", snapshot["mode"])
        if mode not in MODES:
            raise EventError(f"mode must be one of {', '.join(MODES)}")
        clean["mode"] = mode
        snapshot["mode"] = mode
        for f in ("branch", "commit"):
            if data.get(f):
                clean[f] = clean_text(data[f], f, limit=80)
                snapshot[f] = clean[f]

    elif etype == "step.updated":
        if finalized:
            raise EventError("session is finalized: steps are frozen", 409)
        step = _by_id(snapshot["steps"], str(data.get("id", "")))
        if not step:
            raise EventError(f"unknown step id {data.get('id')!r}; expected 1-6")
        status = data.get("status")
        if status not in STEP_STATUSES:
            raise EventError(f"step status must be one of {', '.join(STEP_STATUSES)}")
        clean = {"id": step["id"], "status": status, "note": clean_text(data.get("note"), "note")}
        step.update(status=status, note=clean["note"] or step["note"], updated_at=ts)

    elif etype == "gate.updated":
        if finalized:
            raise EventError("session is finalized: gates are frozen", 409)
        gate = _by_id(snapshot["gates"], str(data.get("id", "")))
        if not gate:
            raise EventError(f"unknown gate id {data.get('id')!r}; expected one of "
                             f"{', '.join(g['id'] for g in snapshot['gates'])}")
        status = data.get("status")
        if status not in GATE_STATUSES:
            raise EventError(f"gate status must be one of {', '.join(GATE_STATUSES)}")
        clean = {"id": gate["id"], "status": status, "note": clean_text(data.get("note"), "note")}
        gate.update(status=status, note=clean["note"] or gate["note"], updated_at=ts)

    elif etype == "control.updated":
        control = resolve_control(snapshot, str(data.get("id", "")))
        if not control:
            raise EventError(f"unknown control {data.get('id')!r}")
        value = data.get("value", control["value"])
        if value not in CONTROL_VALUES:
            raise EventError(f"control value must be one of {', '.join(CONTROL_VALUES)}")
        ids = data.get("finding_ids")
        if ids is None:
            ids = control["finding_ids"]
        if not isinstance(ids, list) or not all(isinstance(i, str) and FINDING_ID.match(i) for i in ids):
            raise EventError("finding_ids must be a list of finding ids such as F-1")
        clean = {"id": control["id"], "value": value, "finding_ids": list(dict.fromkeys(ids)),
                 "reason": clean_text(data.get("reason"), "reason")}
        control.update(value=value, finding_ids=clean["finding_ids"],
                       reason=clean["reason"] or control["reason"], updated_at=ts)
        if value != "N/A":
            control["applies"] = True  # the agent rated it, so it is in scope after all
        elif clean["reason"]:
            control["applies"] = False

    elif etype == "finding.upserted":
        fid = str(data.get("id", ""))
        if not FINDING_ID.match(fid):
            raise EventError("finding id must look like F-1 (letters, digits, - _ . :)")
        existing = _by_id(snapshot["findings"], fid)
        if not existing and len(snapshot["findings"]) >= MAX_FINDINGS:
            raise EventError("too many findings in one session")
        base = existing or {"id": fid, "severity": "", "title": "", "status": "open", "created_at": ts}
        severity = data.get("severity", base["severity"])
        if severity not in SEVERITIES:
            raise EventError(f"severity must be one of {', '.join(SEVERITIES)}")
        status = str(data.get("status", base["status"])).lower().replace(" ", "_").replace("-", "_")
        if status not in FINDING_STATUSES:
            raise EventError(f"finding status must be one of {', '.join(FINDING_STATUSES)}")
        clean = {"id": fid, "severity": severity, "status": status}
        for f, limit in (("title", 200), ("reason", MAX_TEXT), ("where", 200), ("evidence", MAX_TEXT),
                         ("fix", MAX_TEXT), ("rule_id", 80), ("owasp", 80), ("cwe", 20), ("confidence", 10),
                         ("control", 40)):
            if f in data:
                clean[f] = clean_text(data[f], f, limit=limit)
        if not (clean.get("title") or base["title"]):
            raise EventError("'title' is required for a new finding")
        base.update(clean)
        base["updated_at"] = ts
        base["seq"] = snapshot["seq"] + 1  # the feed shows the most recently changed finding first
        if not existing:
            snapshot["findings"].append(base)
        # A finding may name its control; link it so the control column reflects it.
        if not clean.get("control") and clean.get("rule_id"):
            mapped = rule_control(snapshot.get("control_set", "web"), clean["rule_id"])
            if mapped and not any(fid in c["finding_ids"] for c in snapshot["controls"]):
                clean["control"] = mapped
        if clean.get("control"):
            control = resolve_control(snapshot, clean["control"])
            if control and fid not in control["finding_ids"]:
                control["finding_ids"].append(fid)

    elif etype == "scan.recorded":
        if len(snapshot["scans"]) >= MAX_SCANS:
            raise EventError("too many scans in one session")
        clean = {"tool": clean_text(data.get("tool"), "tool", True, 60),
                 "summary": clean_text(data.get("summary"), "summary")}
        prior = next((s for s in snapshot["scans"] if s["tool"] == clean["tool"]), None)
        if prior:
            prior.update(summary=clean["summary"], at=ts)
        else:
            snapshot["scans"].append({**clean, "at": ts})

    elif etype == "session.finalized":
        verdict = data.get("verdict")
        if verdict not in VERDICTS:
            raise EventError(f"verdict must be one of {', '.join(VERDICTS)}")
        clean = {"verdict": verdict, "report_path": clean_text(data.get("report_path"), "report_path", limit=300)}
        snapshot["verdict"] = verdict
        snapshot["report_path"] = clean["report_path"] or snapshot["report_path"]
        snapshot["status"] = "finalized"
        snapshot["finalized_at"] = ts

    snapshot["seq"] += 1
    snapshot["updated_at"] = ts
    derive(snapshot)
    return {"seq": snapshot["seq"], "ts": ts, "type": etype, "data": clean}


def replay(base: dict, events: list[dict]) -> dict:
    snap = copy.deepcopy(base)
    for e in events:
        apply_event(snap, e)
    return snap


def sheet_row(snapshot: dict) -> str:
    """Tab-separated effective control values, in sheet order (19 columns by default)."""
    return "\t".join(c["effective"] for c in snapshot["controls"])


def sheet_header(snapshot: dict) -> str:
    return "\t".join(c["label"] for c in snapshot["controls"])


def public_view(snapshot: dict) -> dict:
    """What the browser may see: the snapshot without the absolute project path."""
    view = copy.deepcopy(snapshot)
    view.pop("project", None)
    return view
