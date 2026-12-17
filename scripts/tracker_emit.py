#!/usr/bin/env python3
"""Post one audit progress update to the live tracker (stdlib only). Used by the agent during an audit.

  python tracker_emit.py step     --id 3 --status running --note "gitleaks + loophole"
  python tracker_emit.py gate     --id dast_url --status declined --note "no staging URL"
  python tracker_emit.py control  --id session_jwt --value High --findings F-1 --reason "HS256 shared secret"
  python tracker_emit.py finding  --id F-1 --severity High --title "JWT signed with weak secret" --status open \
                                  --where src/auth.ts:42 --control session_jwt
  python tracker_emit.py scan     --tool gitleaks --summary "dir + git: 2 hits, 1 confirmed"
  python tracker_emit.py finalize --verdict "Not approved" --report SECURITY-AUDIT.md
  python tracker_emit.py mode     --mode follow-up
  python tracker_emit.py import-scan --file scan.json   # loophole_scanner --format json hits, as "needs review"

The active session is read from <project>/.security-skill/tracker/current.json (searched from --project, default
the current folder, upward). The write key comes from session.env next to it and is never printed.
If the server is not running, the update is written to the session file directly and shows when it restarts.
With SECURITY_SKILL_NO_TRACKER=1, or when no tracker was started, every command is a silent no-op (exit 0).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_tracker import schema  # noqa: E402
from audit_tracker.store import Store  # noqa: E402
from audit_tracker_cli import http, running_server, url_host  # noqa: E402


def find_project(start: Path) -> Path | None:
    p = start.resolve()
    for cand in (p, *p.parents):
        if (cand / ".security-skill" / "tracker" / "current.json").is_file():
            return cand
    return None


def build_event(args) -> tuple[str, dict]:
    """Returns (endpoint, body)."""
    c = args.cmd
    if c == "step":
        return "events", {"type": "step.updated", "data": {"id": args.id, "status": args.status, "note": args.note}}
    if c == "gate":
        return "events", {"type": "gate.updated", "data": {"id": args.id, "status": args.status, "note": args.note}}
    if c == "control":
        data = {"id": args.id, "value": args.value, "reason": args.reason}
        if args.findings is not None:
            data["finding_ids"] = [f.strip() for f in args.findings.split(",") if f.strip()]
        return "events", {"type": "control.updated", "data": data}
    if c == "finding":
        data = {"id": args.id}
        for f in ("severity", "title", "status", "where", "evidence", "fix", "reason", "owasp", "cwe",
                  "confidence", "control"):
            v = getattr(args, f)
            if v is not None:
                data[f] = v
        if args.rule is not None:
            data["rule_id"] = args.rule
        return "events", {"type": "finding.upserted", "data": data}
    if c == "scan":
        return "events", {"type": "scan.recorded", "data": {"tool": args.tool, "summary": args.summary}}
    if c == "mode":
        return "events", {"type": "session.started", "data": {"mode": args.mode}}
    if c == "finalize":
        return "finalize", {"verdict": args.verdict, "report_path": args.report or ""}
    if c == "import-scan":
        return "events", scan_events(Path(args.file), args.tool)
    raise SystemExit(f"unknown command {c}")


def scan_events(path: Path, tool: str) -> list[dict]:
    """Scanner hits as findings with status needs_review (leads, not verdicts: triage confirms or dismisses them).
    Ids come from the scanner's fingerprint, so a re-import updates instead of duplicating. Each hit's rule id
    links it to its control in the session's control set."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    hits = data.get("findings", []) if isinstance(data, dict) else []
    events = []
    for h in hits:
        if not isinstance(h, dict) or h.get("severity") not in schema.SEVERITIES:
            continue
        fp = str(h.get("fingerprint") or f"{h.get('rule_id')}:{h.get('file')}:{h.get('line')}")
        fid = "S-" + "".join(ch for ch in fp if ch.isalnum())[:12]
        where = f"{h.get('file', '')}:{h.get('line', '')}".strip(":")
        events.append({"type": "finding.upserted", "data": {
            "id": fid, "severity": h["severity"], "title": h.get("title") or h.get("rule_id") or "scanner hit",
            "status": "needs_review", "where": where, "rule_id": h.get("rule_id", ""), "cwe": h.get("cwe", ""),
            "owasp": ", ".join(h.get("owasp") or []), "confidence": h.get("confidence", ""),
            "reason": "scanner hit, not triaged yet"}})
    summary = data.get("summary", {}) if isinstance(data, dict) else {}
    events.append({"type": "scan.recorded", "data": {
        "tool": tool, "summary": f"{len(events)} hits imported for triage" + (
            f" (Critical {summary.get('critical', 0)}, High {summary.get('high', 0)}, "
            f"Medium {summary.get('medium', 0)}, Low {summary.get('low', 0)})" if summary else "")}})
    return events


def emit(project_hint: Path, endpoint: str, body) -> tuple[int, str]:
    if os.environ.get("SECURITY_SKILL_NO_TRACKER", "") not in ("", "0"):
        return 0, "tracker disabled"
    project = find_project(project_hint)
    if not project:
        return 0, "no tracker session (start one with audit_tracker_cli.py start)"
    store = Store(project)
    sid, key = store.read_current().get("session_id"), store.write_key()
    if not sid or not key:
        return 0, "no tracker session"
    server = running_server(store)
    batches = [body[i:i + 100] for i in range(0, len(body), 100)] if isinstance(body, list) else [body]
    if server:
        url = f"http://{url_host(server.get('host', '127.0.0.1'))}:{server['port']}/api/s/{sid}/{endpoint}"
        try:
            for batch in batches:
                status, data = http("POST", url, batch, key=key)
            return 0, f"ok seq={data.get('seq')}"
        except urllib.error.HTTPError as exc:
            try:
                msg = json.loads(exc.read()).get("error", str(exc))
            except ValueError:
                msg = str(exc)
            return 1, f"tracker refused the update ({exc.code}): {msg}"
        except (OSError, ValueError):
            pass  # fall through to the file
    events = [{"type": "session.finalized", "data": body}] if endpoint == "finalize" else \
        (body if isinstance(body, list) else [body])
    try:
        for event in events:
            normalized, _ = store.append(sid, event)
    except schema.EventError as exc:
        return 1, f"tracker refused the update: {exc}"
    except KeyError:
        return 0, "tracker session file missing"
    return 0, f"ok seq={normalized['seq']} (server not running; saved to disk)"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Post an audit progress update to the live tracker.")
    ap.add_argument("--project", default=".", help="project folder (default: current folder, searched upward)")
    ap.add_argument("--quiet", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("step", help="step 1-6 status")
    p.add_argument("--id", required=True, choices=[s for s, _ in schema.STEPS])
    p.add_argument("--status", required=True, choices=schema.STEP_STATUSES)
    p.add_argument("--note")

    p = sub.add_parser("gate", help="confirmation gate status")
    p.add_argument("--id", required=True, choices=[g for g, _, _ in schema.GATES])
    p.add_argument("--status", required=True, choices=schema.GATE_STATUSES)
    p.add_argument("--note")

    p = sub.add_parser("control", help="rate a sheet control")
    p.add_argument("--id", required=True, help="control id (session_jwt) or label (\"Session & JWT Handling\")")
    p.add_argument("--value", required=True, choices=schema.CONTROL_VALUES)
    p.add_argument("--findings", help="comma-separated finding ids, e.g. F-1,F-3 (empty string clears)")
    p.add_argument("--reason")

    p = sub.add_parser("finding", help="add or update a finding (idempotent by --id)")
    p.add_argument("--id", required=True, help="F-1, F-2, ...")
    p.add_argument("--severity", choices=schema.SEVERITIES)
    p.add_argument("--title")
    p.add_argument("--status", choices=("open", "fixed", "dismissed", "needs_review", "needs-review"))
    p.add_argument("--where", help="file:line")
    p.add_argument("--evidence")
    p.add_argument("--fix")
    p.add_argument("--reason", help="one line: why (or why dismissed / downgraded)")
    p.add_argument("--rule", help="scanner rule id or MANUAL-n")
    p.add_argument("--owasp")
    p.add_argument("--cwe")
    p.add_argument("--confidence", choices=("high", "medium", "low"))
    p.add_argument("--control", help="control id or label this finding belongs to")

    p = sub.add_parser("scan", help="record a scan that ran")
    p.add_argument("--tool", required=True)
    p.add_argument("--summary", required=True)

    p = sub.add_parser("mode", help="switch the session mode")
    p.add_argument("--mode", required=True, choices=schema.MODES)

    p = sub.add_parser("import-scan", help="add loophole_scanner JSON hits as findings to triage")
    p.add_argument("--file", required=True, help="output of loophole_scanner.py --format json")
    p.add_argument("--tool", default="loophole_scanner")

    p = sub.add_parser("finalize", help="set the verdict and freeze the steps")
    p.add_argument("--verdict", required=True, choices=schema.VERDICTS)
    p.add_argument("--report", help="path of SECURITY-AUDIT.md if written")

    args = ap.parse_args(argv)
    try:
        endpoint, body = build_event(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    code, msg = emit(Path(args.project), endpoint, body)
    if not args.quiet or code:
        print(msg, file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":
    sys.exit(main())
