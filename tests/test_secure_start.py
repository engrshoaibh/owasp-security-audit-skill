"""Tests for scripts/secure_start.py (stdlib unittest, no dependencies)."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import secure_start as ss  # noqa: E402


def make(files: dict[str, str]) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    for rel, content in files.items():
        p = Path(tmp.name) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp


def quiet_main(argv: list[str]) -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        return ss.main(argv)


FLUTTER_PUBSPEC = "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  shared_preferences: ^2.0.0\n"


class SecureStartTests(unittest.TestCase):
    def test_empty_flutter_project_reports_missing_controls(self):
        with make({"pubspec.yaml": FLUTTER_PUBSPEC,
                   "android/app/build.gradle.kts": 'buildTypes { release { signingConfig = signingConfigs.getByName("debug") } }'}) as d:
            stack, checks = ss.run_checks(Path(d))
            self.assertIn("flutter", stack)
            by_id = {c.check_id: c for c in checks}
            for cid in ("SS-01", "SS-04", "SS-05", "SS-06", "SS-08", "SS-09"):
                self.assertEqual(by_id[cid].status, "missing", cid)
            for cid in ("SS-10", "SS-11", "SS-12", "SS-13"):
                self.assertEqual(by_id[cid].status, "warn", cid)

    def test_flutter_android_gitignore_counts(self):
        with make({"pubspec.yaml": FLUTTER_PUBSPEC, ".gitignore": ".env*\n",
                   "android/.gitignore": "key.properties\n**/*.jks\n"}) as d:
            by_id = {c.check_id: c for c in ss.run_checks(Path(d))[1]}
            self.assertEqual(by_id["SS-01"].status, "pass", by_id["SS-01"].detail)

    def test_write_adds_templates_without_overwriting(self):
        with make({"package.json": '{"dependencies": {"next": "15.0.0"}}', "package-lock.json": "{}",
                   "AGENTS.md": "# Team notes\n", "SECURITY-DESIGN.md": "mine\n"}) as d:
            root = Path(d)
            rc = quiet_main(["--target", d, "--write", "--format", "json"])
            self.assertEqual(rc, 0)
            self.assertTrue((root / ".github/workflows/security.yml").exists())
            self.assertTrue((root / ".github/dependabot.yml").exists())
            self.assertTrue((root / ".pre-commit-config.yaml").exists())
            self.assertEqual((root / "SECURITY-DESIGN.md").read_text(), "mine\n")
            agents = (root / "AGENTS.md").read_text()
            self.assertTrue(agents.startswith("# Team notes"))
            self.assertIn("security-rules: owasp-security-audit", agents)
            by_id = {c.check_id: c for c in ss.run_checks(root)[1]}
            for cid in ("SS-05", "SS-06", "SS-08", "SS-09"):
                self.assertEqual(by_id[cid].status, "pass", cid)
            # Second run must not append the rules twice.
            quiet_main(["--target", d, "--write"])
            self.assertEqual((root / "AGENTS.md").read_text().count("security-rules: owasp-security-audit"), 1)

    def test_fail_on_missing_exit_code(self):
        with make({"package.json": "{}"}) as d:
            self.assertEqual(quiet_main(["--target", d, "--fail-on-missing"]), 1)

    def test_cli_json(self):
        with make({"package.json": '{"dependencies": {"express": "5"}}'}) as d:
            out = subprocess.run([sys.executable, str(ROOT / "scripts/secure_start.py"), "--target", d,
                                  "--format", "json"], capture_output=True, text=True, check=True).stdout
            data = json.loads(out)
            self.assertIn("web", data["stack"])
            self.assertTrue(any(c["check_id"] == "SS-14" for c in data["checks"]))

    def test_templates_exist(self):
        for name in ("AGENTS.security.md", "threat-model.md", "security-ci.yml", "dependabot.yml",
                     "pre-commit-config.yaml"):
            self.assertTrue((ROOT / "templates" / name).exists(), name)


if __name__ == "__main__":
    unittest.main()
