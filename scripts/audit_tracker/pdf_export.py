"""Render the findings register of a tracker session as print HTML and as PDF.

PDF engines, best first:
  1. WeasyPrint  (pip install -r scripts/requirements-tracker.txt; needs Pango on the system)
  2. xhtml2pdf   (pure Python, same requirements file)
  3. built-in    (stdlib only: a plain text-layout PDF, so the button always works and CI needs no installs)
Every text field is masked again here, the same way as chat, before it reaches HTML or PDF.
"""

from __future__ import annotations

import html
import io
import textwrap
from pathlib import Path

from . import schema

TEMPLATE = Path(__file__).resolve().parent / "templates" / "report.html"
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _e(value) -> str:
    return html.escape(schema.mask(str(value or "")))


def _sorted_findings(snap: dict, statuses: tuple[str, ...]) -> list[dict]:
    rows = [f for f in snap["findings"] if f["status"] in statuses]
    return sorted(rows, key=lambda f: (SEV_ORDER.get(f["severity"], 9), _id_key(f["id"])))


def _id_key(fid: str):
    head, _, tail = fid.rpartition("-")
    return (head, int(tail)) if tail.isdigit() else (fid, 0)


def _not_covered(snap: dict) -> list[str]:
    out = [f"Step {s['id']}. {s['label']}: skipped" + (f" ({s['note']})" if s["note"] else "")
           for s in snap["steps"] if s["status"] == "skipped"]
    out += [f"Step {s['id']}. {s['label']}: not finished ({s['status']})"
            for s in snap["steps"] if s["status"] in ("pending", "running")]
    out += [f"Gate declined: {g['label']}" + (f" ({g['note']})" if g["note"] else "")
            for g in snap["gates"] if g["status"] == "declined"]
    return out


def render_html(snap: dict) -> str:
    c = snap["counts"]
    counts = ("<table class='counts'><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th>"
              "<th>Needs review</th><th>Fixed</th></tr><tr>" +
              "".join(f"<td>{c[k]}</td>" for k in ("Critical", "High", "Medium", "Low", "Needs review", "Fixed")) +
              "</tr></table>")
    pipeline = ("<table><tr><th>Step</th><th>Status</th><th>Note</th></tr>" +
                "".join(f"<tr><td>{_e(s['id'])}. {_e(s['label'])}</td><td>{_e(s['status'])}</td>"
                        f"<td>{_e(s['note'])}</td></tr>" for s in snap["steps"]) + "</table>")
    controls = ("<table><tr><th>Control</th><th>Status</th><th>Findings</th><th>Reason</th></tr>" +
                "".join(f"<tr><td>{_e(x['label'])}</td><td class='sev sev-{_e(x['effective'])}'>"
                        f"{_e(x['effective'])}</td><td>{_e(', '.join(x['finding_ids']))}</td>"
                        f"<td>{_e(x['reason'])}</td></tr>" for x in snap["controls"]) + "</table>")
    blocks = []
    for f in _sorted_findings(snap, ("open", "needs_review", "fixed")):
        status = {"open": "Open", "needs_review": "Needs review", "fixed": "Fixed"}[f["status"]]
        lines = [f"<div class='finding'><h3><span class='sev sev-{_e(f['severity'])}'>[{_e(f['severity']).upper()}]"
                 f"</span> {_e(f['id'])}: {_e(f['title'])} <span class='muted'>({status})</span></h3>"]
        for label, key in (("Where", "where"), ("Category", "owasp"), ("CWE", "cwe"), ("Rule", "rule_id"),
                           ("Confidence", "confidence"), ("Evidence", "evidence"), ("Reason", "reason"),
                           ("Fix", "fix")):
            if f.get(key):
                lines.append(f"<p><b>{label}:</b> {_e(f[key])}</p>")
        blocks.append("".join(lines) + "</div>")
    findings = "".join(blocks) or "<p class='muted'>No findings recorded.</p>"
    dismissed = "".join(f"<li>{_e(f['id'])} [{_e(f['severity'])}] {_e(f['title'])}"
                        f"{': ' + _e(f['reason']) if f.get('reason') else ''}</li>"
                        for f in _sorted_findings(snap, ("dismissed",)))
    scans = "".join(f"<li><b>{_e(s['tool'])}</b>: {_e(s['summary'])}</li>" for s in snap["scans"])
    not_cov = "".join(f"<li>{_e(x)}</li>" for x in _not_covered(snap))
    verdict = snap["verdict"] or "Not finalized"
    vclass = {"Approved": "ok", "Approved with accepted risks": "warn"}.get(snap["verdict"], "bad")
    values = {
        "stack": (_e(snap["stack"]["summary"]) + " · ") if snap.get("stack", {}).get("summary") else "",
        "project": _e(snap["project_name"]), "branch": _e(snap.get("branch") or "n/a"),
        "commit": _e(snap.get("commit") or "n/a"), "mode": _e(snap["mode"]), "started": _e(snap["started_at"]),
        "updated": _e(snap["updated_at"]), "session": _e(snap["session_id"][:8]), "verdict": _e(verdict),
        "verdict_class": vclass, "counts": counts, "pipeline": pipeline, "controls": controls,
        "findings": findings, "dismissed": f"<ul>{dismissed}</ul>" if dismissed else "<p class='muted'>None.</p>",
        "scans": f"<ul>{scans}</ul>" if scans else "<p class='muted'>None recorded.</p>",
        "not_covered": f"<ul>{not_cov}</ul>" if not_cov else "<p class='muted'>Nothing listed.</p>",
        "report_path": f"Markdown report: {_e(snap['report_path'])}" if snap.get("report_path") else "",
    }
    out = TEMPLATE.read_text(encoding="utf-8")
    for k, v in values.items():
        out = out.replace("{{" + k + "}}", v)
    return out


# ---- PDF ---------------------------------------------------------------------------------------------------

def render_pdf(snap: dict) -> tuple[bytes, str]:
    """Return (pdf_bytes, engine_name)."""
    page = render_html(snap)
    try:
        from weasyprint import HTML  # type: ignore
        return HTML(string=page).write_pdf(), "weasyprint"
    except Exception:  # not installed, or system libraries missing
        pass
    try:
        from xhtml2pdf import pisa  # type: ignore
        buf = io.BytesIO()
        if not pisa.CreatePDF(page, dest=buf).err:
            return buf.getvalue(), "xhtml2pdf"
    except Exception:
        pass
    return builtin_pdf(snap), "builtin"


def _text_lines(snap: dict) -> list[tuple[str, str]]:
    """(style, text) lines for the built-in PDF. Styles: title, h, b, t, muted."""
    m = lambda v: schema.mask(str(v or ""))  # noqa: E731
    c = snap["counts"]
    out: list[tuple[str, str]] = [
        ("title", f"Security Audit: {m(snap['project_name'])}"),
        ("muted", f"Branch {m(snap.get('branch') or 'n/a')} | commit {m(snap.get('commit') or 'n/a')} | "
                  f"mode {snap['mode']} | session {snap['session_id'][:8]}"),
        ("muted", f"Started {snap['started_at']} | updated {snap['updated_at']}"),
        ("muted", f"Stack: {m(snap['stack']['summary'])}" if snap.get("stack", {}).get("summary") else ""),
        ("t", ""),
        ("b", f"Verdict: {snap['verdict'] or 'Not finalized'}"),
        ("t", f"Critical {c['Critical']} | High {c['High']} | Medium {c['Medium']} | Low {c['Low']} | "
              f"Needs review {c['Needs review']} | Fixed {c['Fixed']}"),
        ("h", "Audit pipeline"),
    ]
    out += [("t", f"{s['id']}. {s['label']}: {s['status']}" + (f" - {m(s['note'])}" if s["note"] else ""))
            for s in snap["steps"]]
    out.append(("h", "Controls"))
    out += [("t", f"{x['label']}: {x['effective']}" +
             (f" ({', '.join(x['finding_ids'])})" if x["finding_ids"] else "") +
             (f" - {m(x['reason'])}" if x["reason"] else "")) for x in snap["controls"]]
    out.append(("h", "Findings"))
    shown = _sorted_findings(snap, ("open", "needs_review", "fixed"))
    if not shown:
        out.append(("muted", "No findings recorded."))
    for f in shown:
        status = {"open": "Open", "needs_review": "Needs review", "fixed": "Fixed"}[f["status"]]
        out.append(("b", f"[{f['severity'].upper()}] {f['id']}: {m(f['title'])} ({status})"))
        for label, key in (("Where", "where"), ("Category", "owasp"), ("CWE", "cwe"), ("Rule", "rule_id"),
                           ("Evidence", "evidence"), ("Reason", "reason"), ("Fix", "fix")):
            if f.get(key):
                out.append(("t", f"{label}: {m(f[key])}"))
    out.append(("h", "Downgraded or dismissed"))
    dismissed = _sorted_findings(snap, ("dismissed",))
    out += [("t", f"{f['id']} [{f['severity']}] {m(f['title'])}" + (f": {m(f['reason'])}" if f.get("reason") else ""))
            for f in dismissed] or [("muted", "None.")]
    out.append(("h", "Scans run"))
    out += [("t", f"{m(s['tool'])}: {m(s['summary'])}") for s in snap["scans"]] or [("muted", "None recorded.")]
    out.append(("h", "Not covered"))
    out += [("t", m(x)) for x in _not_covered(snap)] or [("muted", "Nothing listed.")]
    out += [("t", ""), ("muted", "Generated by the OWASP Security Audit skill's local tracker. Secrets are masked.")]
    return out


def _pdf_str(text: str) -> str:
    text = text.encode("cp1252", "replace").decode("cp1252")
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def builtin_pdf(snap: dict) -> bytes:
    """A dependency-free, A4, Helvetica text PDF of the register."""
    width, height, margin = 595, 842, 50
    styles = {"title": ("F2", 18, 26, (0, 0, 0)), "h": ("F2", 13, 22, (0.1, 0.1, 0.1)),
              "b": ("F2", 10, 15, (0, 0, 0)), "t": ("F1", 10, 14, (0.1, 0.1, 0.1)),
              "muted": ("F1", 9, 13, (0.35, 0.37, 0.4))}
    sev_color = {"[CRITICAL]": (0.55, 0, 0), "[HIGH]": (0.7, 0.14, 0.09), "[MEDIUM]": (0.6, 0.4, 0),
                 "[LOW]": (0.04, 0.36, 0.68)}
    pages: list[list[str]] = [[]]
    y = height - margin
    for style, text in _text_lines(snap):
        font, size, lead, color = styles[style]
        if style == "b":
            color = next((col for tag, col in sev_color.items() if text.startswith(tag)), color)
        if style == "h":
            y -= 6
        chars = int((width - 2 * margin) / (size * 0.5))
        wrapped = textwrap.wrap(text, chars, subsequent_indent="  ") or [""]
        for line in wrapped:
            if y - lead < margin:
                pages.append([])
                y = height - margin
            y -= lead
            r, g, b = color
            pages[-1].append(f"BT /{font} {size} Tf {r} {g} {b} rg {margin} {y} Td ({_pdf_str(line)}) Tj ET")

    objects: list[bytes] = []

    def add(body: str | bytes) -> int:
        objects.append(body.encode("latin-1") if isinstance(body, str) else body)
        return len(objects)

    catalog = add("")  # placeholder, filled below
    pages_id = add("")
    f1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    f2 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    kids = []
    for n, ops in enumerate(pages, 1):
        ops = ops + [f"BT /F1 8 Tf 0.5 0.5 0.5 rg {width - margin - 40} 25 Td (Page {n}/{len(pages)}) Tj ET"]
        stream = "\n".join(ops).encode("cp1252", "replace")
        content = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
        kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {width} {height}] "
                        f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> >> /Contents {content} 0 R >>"))
    objects[catalog - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode()
    objects[pages_id - 1] = (f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] "
                             f"/Count {len(kids)} >>").encode()
    title = _pdf_str(f"Security Audit: {snap['project_name']}")
    info = add(f"<< /Title ({title}) /Producer (owasp-security-audit-skill tracker) >>".encode("cp1252", "replace"))

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)
