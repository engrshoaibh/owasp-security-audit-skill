"""Tests for the split full-scan workflow: report triage and the proxy crawler's safety checks.

No ZAP, browser or network needed. Run: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import zap_proxy_crawl as crawl  # noqa: E402
import zap_web_scan as zap  # noqa: E402

REPORT = {
    "@version": "2.16.0",
    "site": [
        {"@name": "http://127.0.0.1:8690", "alerts": [
            {"name": "Cross Site Scripting (Reflected)", "riskdesc": "High (Medium)", "cweid": "79", "count": "2",
             "instances": [{"uri": "http://127.0.0.1:8690/search?q=x"}]},
            {"name": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "cweid": "693",
             "instances": [{"uri": "http://127.0.0.1:8690/"}]},
        ]},
        {"@name": "https://firestore.googleapis.com", "alerts": [
            {"name": "Strict-Transport-Security Header Not Set", "riskdesc": "Low (High)", "cweid": "319"},
        ]},
    ],
}


class ReportTriage(unittest.TestCase):
    def test_alerts_get_risk_from_riskdesc_or_riskcode(self):
        alerts = zap.alerts_from_report(REPORT)
        self.assertEqual([a["risk"] for a in alerts], ["High", "Medium", "Low"])

    def test_other_hosts_are_out_of_scope(self):
        keep, drop = zap.split_by_scope(zap.alerts_from_report(REPORT), "http://127.0.0.1:8690")
        self.assertEqual(len(keep), 2)
        self.assertEqual(drop[0]["site"], "https://firestore.googleapis.com")

    def test_top10_mapping_from_cwe_then_name(self):
        self.assertEqual(zap.map_alert_to_top10("79"), "A05:2025")
        self.assertEqual(zap.map_alert_to_top10("693"), "A02:2025")
        self.assertEqual(zap.map_alert_to_top10("", "SQL Injection - MySQL"), "A05:2025")
        self.assertTrue(zap.map_alert_to_top10("", "Something new").startswith("unmapped"))

    def test_from_report_cli_reads_file_and_fails_on_high(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "zap.json"
            path.write_text(json.dumps(REPORT), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "zap_web_scan.py"), "--from-report",
                                   str(path), "--target", "http://127.0.0.1:8690", "--format", "json",
                                   "--fail-on", "high"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["out_of_scope_hosts"], ["https://firestore.googleapis.com"])
            self.assertEqual({a["owasp_top10"] for a in out["alerts"]}, {"A05:2025", "A02:2025"})

    def test_from_report_rejects_non_report_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.json"
            path.write_text("[]", encoding="utf-8")
            proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "zap_web_scan.py"), "--from-report",
                                   str(path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)


class CrawlerSafety(unittest.TestCase):
    def test_loopback_is_allowed_and_other_hosts_need_allow_host(self):
        for url in ("http://127.0.0.1:8690", "http://localhost:3000", "http://[::1]:8080"):
            crawl.check_scope(url, [])
        with self.assertRaises(PermissionError):
            crawl.check_scope("https://example.com", [])
        self.assertEqual(crawl.check_scope("https://staging.example.com", ["staging.example.com"]),
                         "staging.example.com")
        with self.assertRaises(ValueError):
            crawl.check_scope("file:///etc/passwd", [])

    def test_never_press_destructive_buttons(self):
        for label in ("Delete account", "Log out", "Pay now", "Checkout", "Remove item"):
            self.assertTrue(crawl.NEVER_PRESS_RE.search(label), label)
        self.assertFalse(crawl.NEVER_PRESS_RE.search("Save profile"))

    def test_go_router_routes_and_strategy(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "router.dart").write_text(
                "GoRoute(path: '/', routes: [GoRoute(path: 'details', builder: b)]),\n"
                "GoRoute(\n  name: 'order',\n  path: \"/orders/:id\",\n  builder: b),\n", encoding="utf-8")
            absolute, relative, path_strategy = crawl.find_go_routes(Path(tmp))
            self.assertEqual(absolute, ["/", "/orders/:id"])
            self.assertEqual(relative, ["details"])
            self.assertFalse(path_strategy)

    def test_params_and_urls(self):
        self.assertEqual(crawl.fill_params("/orders/:id", {"id": "1"}), "/orders/1")
        self.assertIsNone(crawl.fill_params("/orders/:id", {}))
        self.assertEqual(crawl.route_url("http://127.0.0.1:8690/", "/a", "hash"), "http://127.0.0.1:8690/#/a")
        self.assertEqual(crawl.route_url("http://127.0.0.1:8690", "a", "path"), "http://127.0.0.1:8690/a")

    def test_credentials_from_env_file_then_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text("# test account\nAPI_KEY=unrelated\nexport TEST_USER=\"qa@example.com\"\n"
                           "TEST_PASS='p#ss word'  \n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"TEST_USER": "shell-user", "TEST_PASS": "shell-pass"}):
                user, password, source = crawl.load_credentials(env, "TEST_USER", "TEST_PASS")
            self.assertEqual((user, password, source), ("qa@example.com", "p#ss word", str(env)))
            self.assertNotIn("API_KEY", crawl.read_env_file(env, {"TEST_USER", "TEST_PASS"}))
            env.write_text("TEST_USER=qa@example.com # comment\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"TEST_PASS": "shell-pass"}):
                user, password, _ = crawl.load_credentials(env, "TEST_USER", "TEST_PASS")
            self.assertEqual((user, password), ("qa@example.com", "shell-pass"))
            with mock.patch.dict(os.environ, {"TEST_USER": "u", "TEST_PASS": "p"}):
                self.assertEqual(crawl.load_credentials(Path(tmp) / "missing.env", "TEST_USER", "TEST_PASS")[2],
                                 "environment")

    def test_tunnel_programs_are_detected(self):
        for name in ("ssh", "ssh.exe", "kubectl", "kubectl.exe", "socat", "cloudflared"):
            self.assertTrue(crawl.is_tunnel(name), name)
        for name in (None, "python3", "dart.exe", "node", "flutter_tester"):
            self.assertFalse(crawl.is_tunnel(name), name)

    def test_tunnelled_localhost_needs_confirm_owned(self):
        with mock.patch.object(crawl, "listener_process", return_value="ssh"), \
                mock.patch.object(sys, "argv", ["zap_proxy_crawl.py", "--target", "http://127.0.0.1:8690"]), \
                mock.patch.object(crawl, "preflight", side_effect=AssertionError("must stop before preflight")):
            self.assertEqual(crawl.main(), 2)

    def test_refuses_remote_target_before_touching_network(self):
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "zap_proxy_crawl.py"), "--target",
                               "https://example.com"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a loopback host", proc.stderr)


if __name__ == "__main__":
    unittest.main()
