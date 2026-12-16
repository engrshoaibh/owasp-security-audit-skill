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

    def test_security_skill_state_ignored(self):
        with make({"package.json": "{}", ".gitignore": "node_modules/\n"}) as d:
            by_id = {c.check_id: c for c in ss.run_checks(Path(d))[1]}
            self.assertEqual(by_id["SS-15"].status, "missing")
            quiet_main(["--target", d, "--write"])
            text = (Path(d) / ".gitignore").read_text()
            self.assertTrue(text.startswith("node_modules/\n"))
            self.assertIn(".security-skill/", text)
            by_id = {c.check_id: c for c in ss.run_checks(Path(d))[1]}
            self.assertEqual(by_id["SS-15"].status, "pass")
            quiet_main(["--target", d, "--write"])
            self.assertEqual((Path(d) / ".gitignore").read_text().count(".security-skill/"), 1)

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
        for name in ("agent-rules/core.md", "agent-rules/flutter.md", "agent-rules/web.md", "threat-model.md", "security-ci.yml", "dependabot.yml",
                     "pre-commit-config.yaml"):
            self.assertTrue((ROOT / "templates" / name).exists(), name)


class AgentRulesTests(unittest.TestCase):
    def test_native_format_per_tool(self):
        with make({"pubspec.yaml": FLUTTER_PUBSPEC}) as d:
            root = Path(d)
            quiet_main(["--target", d, "--write", "--agents", "claude,antigravity,cursor,windsurf,copilot"])
            quiet_main(["--target", d, "--write", "--agents", "gemini"])
            cursor = (root / ".cursor/rules/security.mdc").read_text()
            self.assertTrue(cursor.startswith("---\ndescription: "))
            self.assertIn("alwaysApply: true", cursor)
            for path in (".agents/rules/security.md", ".windsurf/rules/security.md"):
                text = (root / path).read_text()
                self.assertTrue(text.startswith("---\ntrigger: always_on\n"), path)
            copilot = (root / ".github/instructions/security.instructions.md").read_text()
            self.assertIn('applyTo: "**"', copilot)
            for path in (".claude/rules/security.md", "GEMINI.md"):
                text = (root / path).read_text()
                self.assertTrue(text.startswith(ss.MARKER), path)
            # Stack-specific section: Flutter rules present, web rules absent.
            self.assertIn("### Flutter / mobile", cursor)
            self.assertNotIn("### Web apps", cursor)
            by_title = {c.title: c.status for c in ss.run_checks(root, ["claude", "gemini", "antigravity", "cursor", "windsurf", "copilot"])[1]
                        if c.check_id == "SS-09"}
            self.assertTrue(all(v == "pass" for v in by_title.values()), by_title)

    def test_agents_md_covers_tools_that_read_it(self):
        with make({"package.json": '{"dependencies": {"next": "15"}}', ".cursor/rules/style.mdc": "x"}) as d:
            root = Path(d)
            quiet_main(["--target", d, "--write", "--agents", "agents,cursor,copilot,antigravity,claude"])
            self.assertIn("### Web apps", (root / "AGENTS.md").read_text())
            self.assertFalse((root / ".cursor/rules/security.mdc").exists())
            self.assertFalse((root / ".github/instructions/security.instructions.md").exists())
            self.assertFalse((root / ".agents/rules/security.md").exists())
            self.assertTrue((root / ".claude/rules/security.md").exists())  # Claude Code does not read AGENTS.md

    def test_auto_detects_tools_and_defaults_to_agents_md(self):
        with make({"CLAUDE.md": "# notes\n", ".cursor/rules/a.mdc": "x"}) as d:
            self.assertEqual(ss.resolve_agents(Path(d), "auto"), ["claude", "cursor"])
        with make({"README.md": "x"}) as d:
            self.assertEqual(ss.resolve_agents(Path(d), "auto"), ["agents"])
        with make({}) as d:
            self.assertEqual(ss.resolve_agents(Path(d), "codex,devin"), ["agents", "windsurf"])
            with self.assertRaises(ValueError):
                ss.resolve_agents(Path(d), "notatool")

    def test_existing_native_file_is_not_overwritten(self):
        with make({".cursor/rules/security.mdc": "team rule\n"}) as d:
            quiet_main(["--target", d, "--write", "--agents", "cursor"])
            self.assertEqual((Path(d) / ".cursor/rules/security.mdc").read_text(), "team rule\n")


if __name__ == "__main__":
    unittest.main()
