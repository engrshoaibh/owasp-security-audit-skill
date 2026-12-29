"""Tests for backend_lab.py: detection, static checks, generated tests and plans, resume and gates.

No Firebase CLI, Supabase CLI, Docker or network needed. Run: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import backend_lab as lab_mod  # noqa: E402

RULES = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} { allow read, write: if request.auth != null && request.auth.uid == userId; }
    match /notes/{noteId} { allow read, write: if request.auth != null; }
    match /public/{doc} { allow read: if true; }
  }
}
"""

MIGRATION = """create table public.profiles (id uuid primary key, user_id uuid);
alter table public.profiles enable row level security;
create table public.orders (id bigint primary key, user_id uuid);
-- forgot: alter table public.orders enable row level security;
grant all on public.orders to anon;
create function public.stats() returns bigint language sql security definer as $$ select 1 $$;
"""


def args(**kw) -> argparse.Namespace:
    base = {"install": False, "write_tests": False, "from_step": None, "startup_timeout": 5, "skip_tools": None}
    base.update(kw)
    return argparse.Namespace(**base)


def make_project(tmp: Path) -> Path:
    (tmp / "firebase.json").write_text(json.dumps({"firestore": {"rules": "firestore.rules"},
                                                   "functions": {"source": "functions"},
                                                   "emulators": {"auth": {"port": 9099},
                                                                 "firestore": {"port": 8080}}}), encoding="utf-8")
    (tmp / ".firebaserc").write_text('{"projects": {"default": "shop-prod-1234"}}', encoding="utf-8")
    (tmp / "firestore.rules").write_text(RULES, encoding="utf-8")
    (tmp / "functions").mkdir()
    (tmp / "functions" / "index.js").write_text(
        "exports.exportData = onRequest((req, res) => res.json({}));\n"
        "exports.whoami = onCall((request) => ({ uid: 1 }));\n", encoding="utf-8")
    (tmp / "supabase" / "migrations").mkdir(parents=True)
    (tmp / "supabase" / "config.toml").write_text("[api]\nenabled = true\nport = 54331\n", encoding="utf-8")
    (tmp / "supabase" / "migrations" / "0001_init.sql").write_text(MIGRATION, encoding="utf-8")
    (tmp / "supabase" / "functions" / "send-report").mkdir(parents=True)
    return tmp


class Detect(unittest.TestCase):
    def test_detects_both_stacks(self):
        with tempfile.TemporaryDirectory() as t:
            lab = lab_mod.Lab(make_project(Path(t)))
            lab_mod.step_detect(lab, args())
            fb, sb = lab.data["firebase"], lab.data["supabase"]
            self.assertEqual(fb["emulator_project_id"], "demo-shop-prod-1234")
            self.assertEqual(fb["collections"], ["users", "notes", "public"])
            self.assertEqual({f["name"] for f in fb["functions"]}, {"exportData", "whoami"})
            self.assertEqual(sb["tables"], ["orders", "profiles"])
            self.assertEqual(sb["edge_functions"], ["send-report"])
            self.assertEqual(sb["api_port"], 54331)
            self.assertEqual(lab.data["zap_port"], 8090)  # Firestore emulator owns 8080

    def test_supabase_cli3_jsonc_config(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "supabase").mkdir()
            (Path(t) / "supabase" / "config.jsonc").write_text('{\n  // c\n  "api": {\n    "port": 55555\n  }\n}',
                                                               encoding="utf-8")
            lab = lab_mod.Lab(Path(t))
            lab_mod.step_detect(lab, args())
            self.assertEqual(lab.data["supabase"]["api_port"], 55555)

    def test_no_backend_blocks(self):
        with tempfile.TemporaryDirectory() as t, self.assertRaises(lab_mod.Blocked):
            lab_mod.step_detect(lab_mod.Lab(Path(t)), args())


class Static(unittest.TestCase):
    def test_leads(self):
        with tempfile.TemporaryDirectory() as t:
            p = make_project(Path(t))
            (p / "lib").mkdir()
            secret = "sb_secret_" + "A" * 24
            (p / "lib" / "main.dart").write_text(f"const k = '{secret}';\n", encoding="utf-8")
            lab = lab_mod.Lab(p)
            lab_mod.step_detect(lab, args())
            lab_mod.step_static(lab, args())
            titles = [f["title"] for f in lab.data["static_findings"]]
            joined = "\n".join(titles)
            self.assertIn("allows access to everyone", joined)
            self.assertIn("Any signed-in user can access every document", joined)
            self.assertIn("HTTP function 'exportData'", joined)
            self.assertIn("Callable 'whoami'", joined)
            self.assertIn("public.orders has no ENABLE ROW LEVEL SECURITY", joined)  # the comment does not count
            self.assertNotIn("public.profiles has no", joined)
            self.assertIn("anon role", joined)
            self.assertIn("SECURITY DEFINER", joined)
            self.assertTrue(any("service_role / secret key" in x for x in titles))
            self.assertNotIn(secret, json.dumps(lab.data))  # masked


class Generated(unittest.TestCase):
    def test_firestore_test_and_pgtap_are_filled(self):
        src = lab_mod.firestore_test_source("demo-x", "../../firestore.rules", 8080, ["users", "notes"])
        self.assertNotIn("__", src)
        self.assertIn('["users", "notes"]', src)
        sql = lab_mod.pgtap_source(["orders", "profiles"])
        self.assertIn("select plan(6);", sql)
        self.assertIn("'public.orders'::regclass", sql)
        self.assertNotIn("__", sql)

    def test_plan_yaml_has_jobs_in_af_layout(self):
        plan = lab_mod.build_plan("zap-backend-user", [("supabase", "http://127.0.0.1:54321")],
                                  {"apikey": "k", "Authorization": "Bearer t"},
                                  [{"url": "http://127.0.0.1:54321/functions/v1/x", "data": "{}"}],
                                  ("/tmp/spec.json", "http://127.0.0.1:54321/rest/v1"), Path("/tmp/r"))
        for needle in ("type: replacer", "    rules:", "matchType: req_header", "type: openapi", "type: requestor",
                       "type: activeScan", "template: traditional-json", '"http://127\\\\.0\\\\.0\\\\.1:54321.*"'):
            self.assertIn(needle, plan)
        try:
            import yaml  # optional: only when PyYAML happens to be installed
        except ImportError:
            return
        doc = yaml.safe_load(plan)
        self.assertEqual([j["type"] for j in doc["jobs"]][:3], ["replacer", "openapi", "requestor"])


class RunAndResume(unittest.TestCase):
    def test_tools_gate_blocks_then_resumes(self):
        with tempfile.TemporaryDirectory() as t:
            p = make_project(Path(t))
            lab = lab_mod.Lab(p)
            with mock.patch("setup_tools._find_tool", return_value=None), \
                    mock.patch.object(lab_mod, "which", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = lab_mod.cmd_run(lab, args())
            self.assertEqual(rc, 4)
            self.assertEqual(lab.status_of("detect"), "done")
            self.assertEqual(lab.status_of("tools"), "blocked")
            self.assertIn("install gate", lab.state["steps"]["tools"]["note"])
            # A new process reads the checkpoint and does not redo detect.
            again = lab_mod.Lab(p)
            self.assertEqual(again.status_of("detect"), "done")
            self.assertTrue((p / ".security-skill" / ".gitignore").exists())

    def test_tests_step_needs_edit_gate(self):
        with tempfile.TemporaryDirectory() as t:
            lab = lab_mod.Lab(make_project(Path(t)))
            lab_mod.step_detect(lab, args())
            with self.assertRaises(lab_mod.Blocked) as ctx:
                lab_mod.step_tests(lab, args())
            self.assertIn("edit gate", str(ctx.exception))
            self.assertFalse((Path(t) / "security-tests").exists())

    def test_seed_refuses_non_local_api(self):
        with tempfile.TemporaryDirectory() as t:
            lab = lab_mod.Lab(Path(t))
            lab.data["supabase_api"] = "https://abc.supabase.co"
            lab.data["supabase"] = {"tables": ["orders"]}
            lab.secrets["users"] = {"a": {"supabase_token": "t"}}
            with mock.patch.object(lab_mod, "http_json", side_effect=AssertionError("must not call the cloud")):
                self.assertEqual(lab_mod.seed_supabase_rows(lab), [])


if __name__ == "__main__":
    unittest.main()
