"""Tests for the live audit tracker: schema, store, HTTP server, CLI, emitter and PDF (stdlib unittest)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from audit_tracker import pdf_export, schema  # noqa: E402
from audit_tracker.server import serve  # noqa: E402
from audit_tracker.store import Store  # noqa: E402
import tracker_emit  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(method, url, body=None, key=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("X-Tracker-Write-Key", key)
    try:
        with OPENER.open(req, timeout=5) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


class SchemaTests(unittest.TestCase):
    def snap(self):
        return schema.new_snapshot("s" * 22, "/p", "p")

    def test_default_controls_are_19_in_sheet_order(self):
        s = self.snap()
        self.assertEqual(len(s["controls"]), 19)
        self.assertEqual(s["controls"][0]["label"], "Security Rules")
        self.assertEqual(s["controls"][-1]["label"], "Error Handling, Logging & Monitoring")
        self.assertEqual(len(schema.sheet_row(s).split("\t")), 19)

    def test_finding_upsert_is_idempotent(self):
        s = self.snap()
        ev = {"type": "finding.upserted", "data": {"id": "F-1", "severity": "High", "title": "x"}}
        schema.apply_event(s, ev)
        schema.apply_event(s, ev)
        self.assertEqual(len(s["findings"]), 1)
        self.assertEqual(s["counts"]["High"], 1)

    def test_worst_open_linked_severity_wins_and_fixed_when_closed(self):
        s = self.snap()
        for fid, sev in (("F-1", "Medium"), ("F-2", "Critical")):
            schema.apply_event(s, {"type": "finding.upserted",
                                   "data": {"id": fid, "severity": sev, "title": fid, "control": "access_control"}})
        schema.apply_event(s, {"type": "control.updated", "data": {"id": "Access Control", "value": "Medium"}})
        ctl = schema.resolve_control(s, "access_control")
        self.assertEqual(ctl["effective"], "Critical")
        schema.apply_event(s, {"type": "finding.upserted", "data": {"id": "F-2", "status": "fixed",
                                                                    "severity": "Critical"}})
        self.assertEqual(ctl["effective"], "Medium")
        schema.apply_event(s, {"type": "finding.upserted", "data": {"id": "F-1", "status": "fixed",
                                                                    "severity": "Medium"}})
        self.assertEqual(ctl["effective"], "Fixed")

    def test_secrets_are_masked_on_the_way_in(self):
        s = self.snap()
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        schema.apply_event(s, {"type": "finding.upserted",
                               "data": {"id": "F-1", "severity": "High", "title": f"token {token} leaked"}})
        self.assertNotIn(token, json.dumps(s))
        self.assertIn("ghp_…r8", s["findings"][0]["title"])

    def test_finalize_freezes_steps_but_not_findings(self):
        s = self.snap()
        schema.apply_event(s, {"type": "session.finalized", "data": {"verdict": "Not approved"}})
        with self.assertRaises(schema.EventError) as ctx:
            schema.apply_event(s, {"type": "step.updated", "data": {"id": "3", "status": "done"}})
        self.assertEqual(ctx.exception.status, 409)
        schema.apply_event(s, {"type": "finding.upserted", "data": {"id": "F-9", "severity": "Low", "title": "t"}})

    def test_rejects_bad_events(self):
        s = self.snap()
        for ev in ({"type": "nope"}, {"type": "step.updated", "data": {"id": "7", "status": "done"}},
                   {"type": "control.updated", "data": {"id": "injection", "value": "Severe"}},
                   {"type": "finding.upserted", "data": {"id": "<script>", "severity": "High", "title": "x"}},
                   {"type": "finding.upserted", "data": {"id": "F-1", "severity": "High"}},
                   {"type": "session.finalized", "data": {"verdict": "Looks fine"}}):
            with self.assertRaises(schema.EventError, msg=ev):
                schema.apply_event(s, ev)

    def test_custom_controls(self):
        ctl = schema.normalize_controls(["Security Rules", "Error Handling"])
        self.assertEqual(ctl, [("security_rules", "Security Rules"), ("error_handling", "Error Handling")])


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)
        self.store = Store(self.project)
        self.sid, self.key = self.store.create("full")
        self.httpd = serve(self.project, "127.0.0.1", 0)
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.port}"

    def tearDown(self):
        self.httpd.shutdown_soon()
        self.thread.join(timeout=5)
        self.httpd.server_close()
        self.tmp.cleanup()

    def post(self, body, key="__default__", rest="events"):
        return request("POST", f"{self.base}/api/s/{self.sid}/{rest}", body,
                       self.key if key == "__default__" else key)

    def test_files_are_gitignored_and_key_not_served(self):
        self.assertEqual((self.project / ".security-skill" / ".gitignore").read_text().splitlines()[-1], "*")
        status, _, body = request("GET", f"{self.base}/api/s/{self.sid}")
        self.assertEqual(status, 200)
        self.assertNotIn(self.key, body.decode())
        self.assertNotIn(str(self.project), body.decode())
        status, _, html = request("GET", f"{self.base}/s/{self.sid}")
        self.assertEqual(status, 200)
        self.assertNotIn(self.key, html.decode())

    def test_write_requires_key(self):
        ev = {"type": "step.updated", "data": {"id": "1", "status": "done"}}
        self.assertEqual(self.post(ev, key=None)[0], 403)
        self.assertEqual(self.post(ev, key="wrong")[0], 403)
        self.assertEqual(self.post(ev)[0], 200)

    def test_host_header_checked(self):
        status, _, _ = request("GET", f"{self.base}/api/s/{self.sid}", headers={"Host": "attacker.example"})
        self.assertEqual(status, 421)

    def test_security_headers(self):
        _, headers, _ = request("GET", f"{self.base}/s/{self.sid}")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")

    def test_unknown_session_404(self):
        self.assertEqual(request("GET", f"{self.base}/api/s/{'A' * 22}")[0], 404)

    def test_sse_delivers_update(self):
        got = []
        ready = threading.Event()

        def listen():
            with OPENER.open(f"{self.base}/api/s/{self.sid}/events", timeout=5) as resp:
                for raw in resp:
                    line = raw.decode().strip()
                    if line.startswith("data: "):
                        got.append(json.loads(line[6:]))
                        ready.set()
                        if len(got) >= 2:
                            return

        t = threading.Thread(target=listen, daemon=True)
        t.start()
        self.assertTrue(ready.wait(5))
        start = time.time()
        self.post({"type": "step.updated", "data": {"id": "3", "status": "running"}})
        t.join(timeout=5)
        self.assertEqual(len(got), 2)
        self.assertLess(time.time() - start, 1.5)
        self.assertEqual(got[1]["steps"][2]["status"], "running")

    def test_full_flow_finalize_sheet_row_and_pdf(self):
        events = [
            {"type": "step.updated", "data": {"id": "1", "status": "done", "note": "Flutter + Firebase"}},
            {"type": "gate.updated", "data": {"id": "dast_url", "status": "declined"}},
            {"type": "finding.upserted", "data": {"id": "F-1", "severity": "High", "title": "Key sk-proj-"
                                                  + "x" * 30 + " in client", "control": "api_keys"}},
            {"type": "control.updated", "data": {"id": "security_rules", "value": "Fixed"}},
            {"type": "scan.recorded", "data": {"tool": "gitleaks", "summary": "1 hit"}},
        ]
        status, _, body = self.post(events)
        self.assertEqual(status, 200, body)
        status, _, body = self.post({"verdict": "Not approved", "report_path": "SECURITY-AUDIT.md"}, rest="finalize")
        self.assertEqual(status, 200)
        self.assertEqual(self.post({"type": "step.updated", "data": {"id": "2", "status": "done"}})[0], 409)

        status, _, row = request("GET", f"{self.base}/api/s/{self.sid}/sheet-row")
        cols = row.decode().rstrip("\n").split("\t")
        self.assertEqual(len(cols), 19)
        self.assertEqual(cols[0], "Fixed")
        self.assertEqual(cols[2], "High")  # API Keys

        status, headers, pdf = request("GET", f"{self.base}/api/s/{self.sid}/pdf")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/pdf")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 1000)
        self.assertNotIn(b"x" * 30, pdf)
        self.assertTrue(self.store.pdf_path(self.sid).exists())

        status, _, page = request("GET", f"{self.base}/api/s/{self.sid}/report")
        text = page.decode()
        self.assertIn("Not approved", text)
        self.assertIn("F-1", text)
        self.assertNotIn("x" * 30, text)

    def test_builtin_pdf_contains_verdict_and_ids(self):
        snap = self.store.snapshot(self.sid)
        schema.apply_event(snap, {"type": "finding.upserted", "data": {"id": "F-7", "severity": "Low", "title": "(t)"}})
        schema.apply_event(snap, {"type": "session.finalized", "data": {"verdict": "Approved"}})
        pdf = pdf_export.builtin_pdf(snap)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"Verdict: Approved", pdf)
        self.assertIn(b"F-7: \\(t\\)", pdf)
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))


class CliTests(unittest.TestCase):
    def run_cli(self, *args, env=None):
        return subprocess.run([sys.executable, str(SCRIPTS / "audit_tracker_cli.py"), *args], capture_output=True,
                              text=True, timeout=30, env={**os.environ, **(env or {})})

    def test_start_reuse_emit_status_stop(self):
        with tempfile.TemporaryDirectory() as d:
            port = str(18765 + os.getpid() % 1000)
            first = self.run_cli("start", "--project", d, "--port", port)
            try:
                self.assertEqual(first.returncode, 0, first.stderr)
                url = first.stdout.split("TRACKER_URL=", 1)[1].split()[0]
                self.assertTrue(url.startswith("http://127.0.0.1:"))
                second = self.run_cli("start", "--project", d, "--port", port)
                self.assertEqual(second.stdout.strip(), first.stdout.strip())  # reused, no second port

                with contextlib.redirect_stdout(io.StringIO()) as out:
                    code = tracker_emit.main(["--project", d, "finding", "--id", "F-1", "--severity", "High",
                                              "--title", "IDOR", "--control", "access_control"])
                self.assertEqual(code, 0)
                self.assertIn("ok seq=", out.getvalue())
                sid = url.rsplit("/", 1)[1]
                status, _, body = request("GET", url.replace("/s/", "/api/s/"))
                self.assertEqual(json.loads(body)["counts"]["High"], 1)
                self.assertEqual(json.loads(body)["session_id"], sid)

                status_out = self.run_cli("status", "--project", d, "--format", "json")
                self.assertTrue(json.loads(status_out.stdout)["running"])
            finally:
                stop = self.run_cli("stop", "--project", d)
            self.assertIn("stopped", stop.stdout)
            self.assertFalse(json.loads(self.run_cli("status", "--project", d, "--format", "json").stdout)["running"])

            # Server down: the emitter saves to disk; start resumes the same session.
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(tracker_emit.main(["--project", d, "step", "--id", "6", "--status", "done"]), 0)
            self.assertIn("saved to disk", out.getvalue())
            snap = Store(Path(d)).snapshot(sid)
            self.assertEqual(snap["steps"][5]["status"], "done")

    def test_no_tracker(self):
        with tempfile.TemporaryDirectory() as d:
            res = self.run_cli("start", "--project", d, env={"SECURITY_SKILL_NO_TRACKER": "1"})
            self.assertEqual(res.stdout.strip(), "TRACKER=disabled")
            self.assertFalse((Path(d) / ".security-skill").exists())
            res = self.run_cli("start", "--project", d, "--no-tracker")
            self.assertEqual(res.stdout.strip(), "TRACKER=disabled")

    def test_emit_without_session_is_a_noop(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tracker_emit.main(["--project", d, "step", "--id", "1", "--status", "done"]), 0)

    def test_lan_bind_needs_flag(self):
        with tempfile.TemporaryDirectory() as d:
            res = self.run_cli("start", "--project", d, "--host", "0.0.0.0")
            self.assertEqual(res.returncode, 2)
            self.assertIn("--allow-lan", res.stderr)



def make_project(files: dict[str, str]) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    for rel, content in files.items():
        p = Path(tmp.name) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp


FLUTTER_SUPABASE_ANDROID = {
    "pubspec.yaml": "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  supabase_flutter: ^2.0.0\n"
                    "  webview_flutter: ^4.0.0\n  app_links: ^6.0.0\n",
    "android/app/src/main/AndroidManifest.xml": "<manifest><application/></manifest>",
    "lib/main.dart": "const ch = MethodChannel('pay');\n",
}


class StackTests(unittest.TestCase):
    def test_flutter_android_supabase(self):
        from audit_tracker import stack
        with make_project(FLUTTER_SUPABASE_ANDROID) as d:
            st = stack.detect(Path(d))
        self.assertEqual(st["profile"], "mobile")
        f = st["features"]
        self.assertTrue(f["flutter"] and f["android"] and f["supabase"] and f["webview"] and f["deep_links"]
                        and f["platform_channels"])
        self.assertFalse(f["ios"] or f["firebase"] or f["iap"])
        app = stack.applicability("mobile", st)
        self.assertEqual(app["ios_ats"][0], False)
        self.assertEqual(app["purchase_validation"][0], False)
        self.assertEqual(app["backend_rules"], (True, "Supabase RLS"))
        self.assertTrue(app["platform_channels"][0] and app["deep_links"][0] and app["android_manifest"][0])
        self.assertIn("WebView", app["input_webview"][1])

    def test_web_project_uses_web_set(self):
        from audit_tracker import stack
        with make_project({"package.json": '{"dependencies": {"next": "15.0.0"}}'}) as d:
            st = stack.detect(Path(d))
        self.assertEqual(st["profile"], "web")
        self.assertEqual(stack.applicability("web", st), {})

    def test_mobile_snapshot_marks_out_of_stack_controls(self):
        from audit_tracker import stack
        with make_project(FLUTTER_SUPABASE_ANDROID) as d:
            st = stack.detect(Path(d))
        snap = schema.new_snapshot("s" * 22, "/p", "p", control_set="mobile", stack=st,
                                   applies=stack.applicability("mobile", st))
        self.assertEqual(len(snap["controls"]), 20)
        self.assertEqual(snap["controls"][0]["label"], "Secure Storage (no secrets in SharedPrefs)")
        self.assertEqual(snap["controls"][-1]["label"], "Server-side Purchase / Payment Validation")
        ios = schema.resolve_control(snap, "ios_ats")
        self.assertFalse(ios["applies"])
        self.assertEqual(ios["effective"], "N/A")
        row = schema.sheet_row(snap).split("\t")
        self.assertEqual(len(row), 20)
        self.assertEqual(row[13], "N/A")
        # The agent rates an out-of-stack control after all: it comes back into scope.
        schema.apply_event(snap, {"type": "control.updated", "data": {"id": "ios_ats", "value": "Low"}})
        self.assertTrue(ios["applies"])

    def test_rule_id_links_finding_to_control(self):
        snap = schema.new_snapshot("s" * 22, "/p", "p", control_set="mobile")
        schema.apply_event(snap, {"type": "finding.upserted", "data": {
            "id": "F-1", "severity": "Medium", "title": "ATS off", "rule_id": "MOB-06"}})
        schema.apply_event(snap, {"type": "finding.upserted", "data": {
            "id": "F-2", "severity": "High", "title": "lodash", "rule_id": "osv:GHSA-xxxx"}})
        self.assertEqual(schema.resolve_control(snap, "ios_ats")["effective"], "Medium")
        self.assertEqual(schema.resolve_control(snap, "dependencies")["effective"], "High")
        self.assertEqual(schema.rule_control("web", "INJ-02"), "input_validation")
        self.assertEqual(schema.rule_control("web", "K8S-01"), "misconfig")
        self.assertEqual(schema.rule_control("web", "K8S-02"), "misconfig")
        self.assertEqual(schema.rule_control("web", "DJANGO-01"), "misconfig")
        self.assertEqual(schema.rule_control("web", "DJANGO-02"), "csrf")
        self.assertEqual(schema.rule_control("mobile", "LOOP-01"), "")


class MobileCliTests(unittest.TestCase):
    def test_start_picks_mobile_set_and_import_scan(self):
        with make_project(FLUTTER_SUPABASE_ANDROID) as d:
            port = str(19765 + os.getpid() % 1000)
            res = subprocess.run([sys.executable, str(SCRIPTS / "audit_tracker_cli.py"), "start", "--project", d,
                                  "--port", port], capture_output=True, text=True, timeout=30)
            try:
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("TRACKER_CONTROLS=mobile (20 columns, 2 not in stack)", res.stdout)
                scan = Path(d) / "scan.json"
                scan.write_text(json.dumps({"summary": {"high": 1}, "findings": [
                    {"rule_id": "MOB-02", "severity": "High", "title": "debuggable", "file": "android/x.xml",
                     "line": 3, "fingerprint": "abc123def456"}]}), encoding="utf-8")
                for _ in range(2):  # re-import updates, never duplicates
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(tracker_emit.main(["--project", d, "import-scan", "--file", str(scan)]), 0)
                url = res.stdout.split("TRACKER_URL=", 1)[1].split()[0]
                _, _, body = request("GET", url.replace("/s/", "/api/s/"))
                snap = json.loads(body)
                self.assertEqual(snap["control_set"], "mobile")
                self.assertEqual([f["id"] for f in snap["findings"]], ["S-abc123def456"])
                self.assertEqual(snap["findings"][0]["status"], "needs_review")
                self.assertIn("S-abc123def456", schema.resolve_control(snap, "android_manifest")["finding_ids"])
                _, _, row = request("GET", url.replace("/s/", "/api/s/") + "/sheet-row")
                self.assertEqual(len(row.decode().rstrip("\n").split("\t")), 20)
            finally:
                subprocess.run([sys.executable, str(SCRIPTS / "audit_tracker_cli.py"), "stop", "--project", d],
                               capture_output=True, timeout=30)


if __name__ == "__main__":
    unittest.main()
