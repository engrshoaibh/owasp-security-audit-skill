# security-skill: ignore-file  (this file is full of intentionally vulnerable snippets)
"""Rule tests for scripts/loophole_scanner.py (stdlib unittest, no dependencies).

Each rule gets at least one snippet it must flag and one look-alike it must not flag.
Fake secrets are assembled at runtime so this file never contains a real-looking key.

Run: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import loophole_scanner as ls  # noqa: E402

SAMPLE_AWS_ID = "AKIA" + "Z" * 4 + "7QWERTY2" + "ABCD"          # 20 chars, matches AKIA[0-9A-Z]{16}
SAMPLE_OPENAI = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0kLmN"
SAMPLE_GITHUB = "gh" + "p_" + "A" * 36
SAMPLE_GOOGLE = "AI" + "za" + "Sy" + "B" * 33                     # 39 chars, matches AIza[0-9A-Za-z_-]{35}

SAMPLE_AZURE_KEY = "Zm9v" * 21 + "Zg" + "=="                      # 88 chars, the shape of a 64-byte account key
AZURE_PREFIX = "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey="


def gcp_key_json(body: str = "MIIEfake" * 200, indent: int | None = 2) -> str:
    """A fake service-account key file. The default body gives a private_key line as long as a real one."""
    pem = "-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n-----END " + "PRIVATE KEY-----\n"
    return json.dumps({"type": "service_account", "project_id": "demo", "private_key": pem}, indent=indent)


def scan(files: dict[str, str], git: bool = False) -> list[ls.Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        if git:
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        findings, _ = ls.scan_repo(root)
        return findings


def rule_ids(files: dict[str, str], **kw) -> set[str]:
    return {f.rule_id for f in scan(files, **kw)}


# (rule_id, filename, must_match, must_not_match)
CASES = [
    ("SEC-01", "app.py", f'key = "{SAMPLE_AWS_ID}"', 'key = "AKIA_NOT_A_KEY"'),
    ("SEC-03", "app.js", f'const k = "{SAMPLE_OPENAI}";', 'const k = process.env.OPENAI_API_KEY;'),
    ("SEC-06", "firebase_options.dart", f"apiKey: '{SAMPLE_GOOGLE}',", "apiKey: String.fromEnvironment('KEY'),"),
    ("SEC-08", "storage.py", f'CONN = "{AZURE_PREFIX}{SAMPLE_AZURE_KEY};EndpointSuffix=core.windows.net"',
     f'CONN = "{AZURE_PREFIX}<placeholder>;EndpointSuffix=core.windows.net"'),
    ("SEC-04", "db.py", 'URL = "postgres://admin:Xk29fLq@prod-db.internal:5432/app"', 'URL = os.environ["DATABASE_URL"]'),
    ("SEC-05", "auth.js", "const s = process.env.JWT_SECRET || 'dev-secret';", "const s = process.env.JWT_SECRET;"),
    ("TLS-01", "client.py", "requests.get(url, verify=False)", "requests.get(url, verify=True)"),
    ("TLS-02", "tls.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)"),
    ("JWT-01", "auth.py", 'jwt.decode(tok, key, algorithms=["none"])', 'jwt.decode(tok, key, algorithms=["RS256"])'),
    ("CORS-01", "main.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
     'app.add_middleware(CORSMiddleware, allow_origins=["https://a.com"], allow_credentials=True)'),
    ("DBG-01", "settings.py", "DEBUG = True", "DEBUG = os.getenv('DEBUG') == '1'"),
    ("DJANGO-01", "settings.py", "ALLOWED_HOSTS = ['*']", "ALLOWED_HOSTS = os.environ['ALLOWED_HOSTS'].split(',')"),
    ("DJANGO-02", "views.py", "@csrf_exempt", "@csrf_protect"),
    ("COOKIE-01", "app.js", "app.use(session({ cookie: { secure: false } }))",
     "nodemailer.createTransport({ host, port: 587, secure: false })"),
    ("INJ-01", "repo.py", 'cur.execute(f"SELECT * FROM u WHERE id={uid}")', 'cur.execute("SELECT * FROM u WHERE id=%s", (uid,))'),
    ("INJ-02", "run.py", "subprocess.run(cmd, shell=True)", "subprocess.run(['ls', path])"),
    ("INJ-03", "calc.js", "const r = eval(userInput);", "model.eval()"),
    ("INJ-04", "repo.php", '$pdo->query("DELETE FROM users WHERE id = $id");',
     '$stmt = $pdo->prepare("DELETE FROM users WHERE id = ?");'),
    ("DESER-01", "load.py", "obj = pickle.loads(blob)", "obj = json.loads(blob)"),
    ("SSTI-01", "views.py", "return render_template_string(request.args['t'])", "return render_template_string('<p>hi</p>')"),
    ("XSS-01", "View.jsx", "<div dangerouslySetInnerHTML={{__html: html}} />", "<div>{html}</div>"),
    ("NOSQL-01", "api.js", "User.findOne(req.body)", "User.findOne({ email: String(req.body.email) })"),
    ("PATH-01", "files.js", "res.sendFile(path.join(base, req.params.name))", "res.sendFile(path.join(base, 'index.html'))"),
    ("XXE-01", "xml.py", "parser = etree.XMLParser(resolve_entities=True)", "parser = etree.XMLParser(resolve_entities=False)"),
    ("REDIR-01", "auth.js", "res.redirect(req.query.next)", "res.redirect('/dashboard')"),
    ("MASS-01", "UserController.php", "User::create($request->all());", "User::create($request->validated());"),
    ("CRYPTO-01", "auth.py", "h = hashlib.md5(password.encode()).hexdigest()", "h = hashlib.md5(file_bytes).hexdigest()"),
    ("CRYPTO-02", "token.js", "const resetToken = Math.random().toString(36);", "const resetToken = crypto.randomUUID();"),
    ("CRYPTO-03", "enc.py", "c = AES.new(k, AES.MODE_ECB)", "c = AES.new(k, AES.MODE_GCM)"),
    ("CRYPTO-04", "enc.py", 'c = AES.new(k, AES.MODE_GCM, nonce=b"123456789012")', "c = AES.new(k, AES.MODE_GCM, nonce=os.urandom(12))"),
    ("CRYPTO-05", "kdf.py", "dk = hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)", "dk = hashlib.pbkdf2_hmac('sha256', pw, salt, 600000)"),
    ("BAAS-01", "firestore.rules", "allow read, write: if true;", "allow read: if request.auth != null;"),
    ("LLM-01", "model.py", 'AutoModel.from_pretrained(name, trust_remote_code=True)', 'AutoModel.from_pretrained(name)'),
    ("LLM-02", "model.py", "state = torch.load(path)", "state = torch.load(path, weights_only=True)"),
    ("LLM-03", "agent.py", "tools = [PythonREPLTool()]", "tools = [search_tool]"),
    ("GHA-02", ".github/workflows/ci.yml", '      run: echo "${{ github.event.issue.title }}"', '      run: echo "$TITLE"'),
    ("GHA-03", ".github/workflows/ci.yml", "      - uses: someorg/some-action@v2",
     "      - uses: someorg/some-action@0123456789abcdef0123456789abcdef01234567 # v2"),
    ("GHA-04", ".github/workflows/ci.yml", "permissions: write-all", "permissions:\n  contents: read"),
    ("K8S-01", "deploy.yaml",
     "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - securityContext:\n      privileged: true\n",
     "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - securityContext:\n      privileged: false\n"),
    ("K8S-02", "deploy.yaml",
     "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      volumes:\n      - name: docker\n        hostPath:\n          path: /var/run/docker.sock\n",
     "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      volumes:\n      - name: tmp\n        emptyDir: {}\n"),
    ("IAC-01", "s3.tf", 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}',
     'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}'),
    ("LOOP-02", "agent.py", "ex = AgentExecutor(agent=a, tools=t)", "ex = AgentExecutor(agent=a, tools=t, max_iterations=5)"),
    ("LOOP-03", "worker.py", "while True:\n    poll()\n", "while True:\n    if done():\n        break\n"),
    ("MOB-01", "android/app/src/main/AndroidManifest.xml", '<application android:usesCleartextTraffic="true">',
     '<application android:usesCleartextTraffic="false">'),
    ("MOB-02", "AndroidManifest.xml", '<application android:debuggable="true">', '<application android:label="app">'),
    ("MOB-03", "AndroidManifest.xml", '<application android:allowBackup="true">', '<application android:allowBackup="false">'),
    ("MOB-04", "lib/auth.dart", "await prefs.setString('access_token', token);",
     "await prefs.setString('theme_mode', 'dark');"),
    ("MOB-05", "pubspec.yaml", "    - .env", "    - assets/images/"),
    ("WEB-01", "src/auth.ts", "localStorage.setItem('authToken', token);", "localStorage.setItem('theme', 'dark');"),
    ("WEB-02", ".env.local", "NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_x", "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_x"),
    ("SSRF-01", "fetch.py", "requests.get(url, allow_redirects=True)", "requests.get(url, allow_redirects=False)"),
]


class RuleCases(unittest.TestCase):
    def test_positive_and_negative_cases(self):
        for rule_id, fname, bad, good in CASES:
            with self.subTest(rule=rule_id, kind="positive"):
                self.assertIn(rule_id, rule_ids({fname: bad + "\n"}), f"{rule_id} should flag: {bad!r}")
            with self.subTest(rule=rule_id, kind="negative"):
                self.assertNotIn(rule_id, rule_ids({fname: good + "\n"}), f"{rule_id} should NOT flag: {good!r}")

    def test_every_line_rule_has_a_case(self):
        covered = {c[0] for c in CASES}
        # SEC-02 (PEM header) and LOOP-01 (ReDoS) are exercised in dedicated tests below.
        missing = {r.rule_id for r in ls.RULES} - covered - {"SEC-02", "LOOP-01", "BAAS-02"}
        self.assertFalse(missing, f"rules without test cases: {sorted(missing)}")

    def test_django_settings_rule(self):
        flagged = [
            ("settings.py", 'ALLOWED_HOSTS = ["*"]'),
            ("settings.py", "ALLOWED_HOSTS = ('*', 'example.com')"),
            ("settings.py", "ALLOWED_HOSTS = ['example.com', '*']"),
            ("settings_prod.py", "SECURE_SSL_REDIRECT = False"),
            ("settings/production.py", "ALLOWED_HOSTS = ['*']"),
            ("mysite/settings/production.py", "ALLOWED_HOSTS = ['*']"),
        ]
        for fname, line in flagged:
            with self.subTest(fname=fname, line=line):
                self.assertIn("DJANGO-01", rule_ids({fname: line + "\n"}))
        clean = [
            ("settings.py", "ALLOWED_HOSTS = ['example.com', 'www.example.com']"),
            ("settings.py", "SECURE_SSL_REDIRECT = True"),
            ("settings.py", "# ALLOWED_HOSTS = ['*']  # local only"),
            ("config.py", "ALLOWED_HOSTS = ['*']"),  # not a Django settings module
            ("views.py", "SECURE_SSL_REDIRECT = False"),
        ]
        for fname, line in clean:
            with self.subTest(fname=fname, line=line):
                self.assertNotIn("DJANGO-01", rule_ids({fname: line + "\n"}))

    def test_django_settings_rule_does_not_duplicate_cookie_findings(self):
        ids = rule_ids({"settings.py": "SESSION_COOKIE_SECURE = False\nCSRF_COOKIE_SECURE = False\n"})
        self.assertIn("COOKIE-01", ids)
        self.assertNotIn("DJANGO-01", ids)

    def test_csrf_exempt_rule(self):
        self.assertIn("DJANGO-02", rule_ids({"api/views.py": "@csrf.csrf_exempt\ndef hook(request): ...\n"}))
        self.assertIn("DJANGO-02", rule_ids({"api/views.py": "@method_decorator(csrf_exempt, name='dispatch')\nclass Hook(View): ...\n"}))
        self.assertNotIn("DJANGO-02", rule_ids({"views.py": "from django.views.decorators.csrf import csrf_exempt\n"}))
        finding = next(f for f in scan({"views.py": "@csrf_exempt\n"}) if f.rule_id == "DJANGO-02")
        self.assertEqual(finding.confidence, "low")

    def test_private_key_header(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.assertIn("SEC-02", rule_ids({"key.txt.py": f'K = """{header}"""\n'}))

    def test_multiline_sql_fstring(self):
        src = 'row = db.execute(\n    f"SELECT id FROM users WHERE email = \'{email}\'"\n)\n'
        self.assertIn("INJ-01", rule_ids({"a.py": src}))
        self.assertIn("INJ-01", rule_ids({"a.js": "const q = `SELECT * FROM t WHERE id = ${id}`;\n"}))
        self.assertNotIn("INJ-01", rule_ids({"a.py": 'msg = f"Selected {n} items"\n'}))

    def test_go_sql_sprintf_and_concat(self):
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))\n'}),
        )
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := db.Query("SELECT * FROM users WHERE name = \'" + name + "\'")\n'}),
        )
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))\n'}),
        )
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": '_, err := tx.ExecContext(ctx, "DELETE FROM u WHERE id=" + id)\n'}),
        )
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := s.DB.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))\n'}),
        )
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := pool.Query(ctx, fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))\n'}),
        )
        self.assertIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := db.QueryContext(r.Context(), fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))\n'}),
        )
        self.assertNotIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := db.Query("SELECT * FROM users WHERE id = $1", id)\n'}),
        )
        self.assertNotIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := db.QueryContext(ctx, "SELECT * FROM users WHERE id = ?", id)\n'}),
        )
        self.assertNotIn(
            "INJ-01",
            rule_ids({"repo.go": '_, err := db.Exec("UPDATE users SET active = $1 WHERE id = $2", true, id)\n'}),
        )
        self.assertNotIn(
            "INJ-01",
            rule_ids({"repo.go": 'rows, err := pool.Query(ctx, "SELECT * FROM users WHERE id = $1", id)\n'}),
        )
        self.assertNotIn(
            "INJ-01",
            rule_ids({"repo.go": 'ctx.Exec(fmt.Sprintf("echo %s", x))\n'}),
        )

    def test_php_sql_injection(self):
        self.assertIn(
            "INJ-04",
            rule_ids({"bad.php": '$result = mysqli_query($conn, "SELECT * FROM users WHERE id = \'" . $_GET[\'id\'] . "\'");\n'}),
        )
        self.assertIn(
            "INJ-04",
            rule_ids({"bad.php": '$pdo->query("DELETE FROM users WHERE id = $id");\n'}),
        )
        self.assertIn(
            "INJ-04",
            rule_ids({"bad.php": 'DB::select("SELECT * FROM users WHERE email = \'$email\'");\n'}),
        )
        self.assertIn(
            "INJ-04",
            rule_ids({"bad.php": '$rows = $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE ID = $id");\n'}),
        )
        self.assertIn(
            "INJ-04",
            rule_ids({"bad.php": '$q = $wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE ID = $id");\n'}),
        )
        self.assertIn(
            "INJ-04",
            rule_ids({"bad.php": '$users = User::whereRaw("email = \'" . $email . "\'")->get();\n'}),
        )
        # Safe prepared statements and $wpdb->prepare with table properties must not trigger
        self.assertNotIn(
            "INJ-04",
            rule_ids({"good.php": '$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");\n'}),
        )
        self.assertNotIn(
            "INJ-04",
            rule_ids({"good.php": 'DB::select("SELECT * FROM users WHERE email = ?", [$email]);\n'}),
        )
        self.assertNotIn(
            "INJ-04",
            rule_ids({"good.php": '$q = $wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_author = %d", $author_id);\n'}),
        )
        # Extension-scoped to .php only
        self.assertNotIn(
            "INJ-04",
            rule_ids({"note.py": '$pdo->query("DELETE FROM users WHERE id = $id")\n'}),
        )

    def test_ssti_concatenation(self):
        self.assertIn("SSTI-01", rule_ids({"v.py": 'return render_template_string("<h1>" + name + "</h1>")\n'}))
        self.assertNotIn("SSTI-01", rule_ids({"v.py": 'return render_template_string("<h1>{{ name }}</h1>", name=name)\n'}))

    def test_redos(self):
        self.assertIn("LOOP-01", rule_ids({"v.py": 'r = re.compile(r"(a+)+$")\n'}))
        self.assertNotIn("LOOP-01", rule_ids({"v.py": 'r = re.compile(r"^[a-z]+$")\n'}))

    def test_supabase_rls(self):
        self.assertIn("BAAS-02", rule_ids({"p.sql": "using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');\n"}))


class CloudCredentials(unittest.TestCase):
    def test_gcp_service_account_key(self):
        text = gcp_key_json()
        self.assertGreater(max(map(len, text.splitlines())), 500)  # longer than the line rules read
        hits = [f for f in scan({"config/gcp.json": text}) if f.rule_id == "SEC-07"]
        self.assertEqual([(f.severity, f.line) for f in hits], [("Critical", 4)])
        self.assertNotIn("MIIEfake", hits[0].snippet)

    def test_gcp_key_minified_or_embedded(self):
        minified = gcp_key_json(indent=None)
        self.assertIn("SEC-07", rule_ids({"gcp.json": minified}))
        self.assertIn("SEC-07", rule_ids({".env": f"GOOGLE_CREDENTIALS={minified}\n"}))
        self.assertIn("SEC-07", rule_ids({"appsettings.json": json.dumps({"creds": minified})}))

    def test_gcp_look_alikes_not_flagged(self):
        no_key = json.dumps({"type": "service_account", "project_id": "demo"})
        other_type = gcp_key_json().replace("service_account", "authorized_user")
        for text in (gcp_key_json(body="..."), gcp_key_json(body="YOUR_PRIVATE_KEY"), no_key, other_type):
            with self.subTest(text=text[:80]):
                self.assertNotIn("SEC-07", rule_ids({"gcp.json": text}))

    def test_gcp_suppression(self):
        text = gcp_key_json().replace('"demo",', '"demo", "_note": "security-skill: ignore[SEC-07]",')
        self.assertNotIn("SEC-07", rule_ids({"gcp.json": text}))

    def test_azure_json_escaped_and_cosmos(self):
        escaped = "\\u002B" + SAMPLE_AZURE_KEY[1:]
        self.assertIn("SEC-08", rule_ids({"appsettings.json": f'{{"Storage": "{AZURE_PREFIX}{escaped}"}}'}))
        cosmos = f"AccountEndpoint=https://acme.documents.azure.com:443/;AccountKey={SAMPLE_AZURE_KEY};"
        self.assertIn("SEC-08", rule_ids({".env": f"COSMOS={cosmos}\n"}))

    def test_azure_look_alikes_not_flagged(self):
        azurite = "Eby8vdM02xNO" + SAMPLE_AZURE_KEY[12:]  # starts like the public Azurite emulator key
        for value in ("UseDevelopmentStorage=true", AZURE_PREFIX + "${STORAGE_KEY}", AZURE_PREFIX + azurite):
            with self.subTest(value=value[:70]):
                self.assertNotIn("SEC-08", rule_ids({"a.py": f'CONN = "{value}"\n'}))

    def test_azure_key_masked(self):
        line = f'CONN = "{AZURE_PREFIX}{SAMPLE_AZURE_KEY}"'
        for out in (scan({"a.py": line + "\n"})[0].snippet, ls.redact_text(line)):
            self.assertNotIn(SAMPLE_AZURE_KEY[:12], out)


class MobileFileChecks(unittest.TestCase):
    def test_ios_ats_disabled(self):
        bad = "<dict>\n  <key>NSAppTransportSecurity</key>\n  <dict>\n    <key>NSAllowsArbitraryLoads</key>\n    <true/>\n  </dict>\n</dict>\n"
        good = bad.replace("<true/>", "<false/>")
        hits = [f for f in scan({"ios/Runner/Info.plist": bad}) if f.rule_id == "MOB-06"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].line, 4)
        self.assertNotIn("MOB-06", rule_ids({"ios/Runner/Info.plist": good}))


class FalsePositiveControls(unittest.TestCase):
    def test_pytorch_eval_and_literal_eval_not_flagged(self):
        ids = rule_ids({"train.py": "model.eval()\nx = ast.literal_eval(s)\n"})
        self.assertNotIn("INJ-03", ids)

    def test_localhost_connection_string_is_low(self):
        f = scan({"docker.py": 'URL = "postgres://app:Xk29fLq@localhost:5432/app"\n'})
        sec = [x for x in f if x.rule_id == "SEC-04"]
        self.assertTrue(sec)
        self.assertEqual(sec[0].severity, "Low")

    def test_test_paths_are_downgraded(self):
        f = scan({"tests/test_x.py": "subprocess.run(cmd, shell=True)\n"})
        inj = [x for x in f if x.rule_id == "INJ-02"][0]
        self.assertEqual(inj.severity, "Medium")
        self.assertEqual(inj.context, "non-production")
        self.assertEqual(inj.confidence, "low")

    def test_secrets_in_tests_keep_severity(self):
        f = scan({"tests/test_x.py": f'k = "{SAMPLE_AWS_ID}"\n'})
        self.assertEqual([x for x in f if x.rule_id == "SEC-01"][0].severity, "Critical")

    def test_inline_suppression_specific_rule(self):
        src = "subprocess.run(cmd, shell=True)  # security-skill: ignore[INJ-02]\n"
        self.assertNotIn("INJ-02", rule_ids({"a.py": src}))

    def test_inline_suppression_previous_line(self):
        src = "# security-skill: ignore\nsubprocess.run(cmd, shell=True)\n"
        self.assertNotIn("INJ-02", rule_ids({"a.py": src}))

    def test_suppression_for_other_rule_does_not_hide(self):
        src = "subprocess.run(cmd, shell=True)  # security-skill: ignore[XSS-01]\n"
        self.assertIn("INJ-02", rule_ids({"a.py": src}))

    def test_ignore_file_marker(self):
        src = "# security-skill: ignore-file\nsubprocess.run(cmd, shell=True)\n"
        self.assertNotIn("INJ-02", rule_ids({"fixture.py": src}))
        # The marker only counts near the top of the file.
        late = "\n" * 10 + "# security-skill: ignore-file\nsubprocess.run(cmd, shell=True)\n"
        self.assertIn("INJ-02", rule_ids({"fixture.py": late}))

    def test_clean_gitignore_repo_has_no_git_findings(self):
        ids = rule_ids({".gitignore": "node_modules/\n", "app.py": "print('hi')\n"}, git=True)
        self.assertFalse({i for i in ids if i.startswith("GIT-")})


class ValueMasking(unittest.TestCase):
    def test_snippets_never_contain_full_secret(self):
        for sample in (SAMPLE_AWS_ID, SAMPLE_OPENAI, SAMPLE_GITHUB):
            with self.subTest(sample=sample[:6]):
                f = scan({"c.py": f'k = "{sample}"\n'})
                self.assertTrue(f)
                for finding in f:
                    self.assertNotIn(sample, finding.snippet)

    def test_connection_string_password_masked(self):
        f = scan({"db.py": 'URL = "postgres://admin:Xk29fLq@prod-db.internal:5432/app"\n'})
        self.assertNotIn("Xk29fLq", f[0].snippet)

    def test_redact_tool_output(self):
        out = ls.redact_text(f'Found: {SAMPLE_AWS_ID}\nRaw result: {SAMPLE_OPENAI}\n')
        self.assertNotIn(SAMPLE_AWS_ID, out)
        self.assertNotIn(SAMPLE_OPENAI, out)


class FileChecks(unittest.TestCase):
    def test_tracked_env_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("A=1\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", ".env"], cwd=root, check=True)
            ids = {f.rule_id for f in ls.scan_repo(root)[0]}
            self.assertIn("GIT-03", ids)

    def test_unignored_env_file(self):
        ids = rule_ids({".env": "A=1\n", ".gitignore": "node_modules/\n"}, git=True)
        self.assertIn("GIT-02", ids)

    def test_ignored_env_file(self):
        ids = rule_ids({".env": "A=1\n", ".gitignore": ".env\n"}, git=True)
        self.assertFalse({i for i in ids if i.startswith("GIT-")})

    def test_pull_request_target_checkout(self):
        wf = (
            "on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n"
            "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        )
        self.assertIn("GHA-01", rule_ids({".github/workflows/pr.yml": wf}))
        self.assertNotIn("GHA-01", rule_ids({".github/workflows/pr.yml": wf.replace("pull_request_target", "pull_request")}))

    def test_dockerfile_root_and_latest(self):
        ids = rule_ids({"Dockerfile": "FROM node:latest\nCOPY . .\nCMD node app.js\n"})
        self.assertIn("DOCKER-01", ids)
        self.assertIn("DOCKER-02", ids)

    def test_dockerfile_hardened(self):
        df = "FROM node:20 AS build\nRUN npm ci\nFROM build\nUSER node\nCMD node app.js\n"
        ids = rule_ids({"Dockerfile": df})
        self.assertNotIn("DOCKER-01", ids)  # "FROM build" references a stage, not an image
        self.assertNotIn("DOCKER-02", ids)

    def test_k8s_hostpath_and_host_network(self):
        host_path = (
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
            "      volumes:\n      - name: docker\n        hostPath:\n          path: /var/run/docker.sock\n"
        )
        host_path_list = (
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
            "      volumes:\n      - hostPath:\n          path: /var/log\n"
        )
        host_net = (
            "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n  - name: app\n"
        )
        hp_hits = [f for f in scan({"k8s/deploy.yaml": host_path}) if f.rule_id.startswith("K8S-")]
        self.assertEqual([(f.rule_id, f.severity, f.confidence) for f in hp_hits], [("K8S-02", "Medium", "medium")])
        hp_list_hits = [f for f in scan({"k8s/deploy.yaml": host_path_list}) if f.rule_id.startswith("K8S-")]
        self.assertEqual([(f.rule_id, f.severity, f.confidence) for f in hp_list_hits], [("K8S-02", "Medium", "medium")])
        hn_hits = [f for f in scan({"pod.yml": host_net}) if f.rule_id.startswith("K8S-")]
        self.assertEqual([(f.rule_id, f.severity, f.confidence) for f in hn_hits], [("K8S-01", "High", "high")])

    def test_k8s_additional_workload_kinds(self):
        for kind in ("Job", "CronJob", "ReplicaSet", "ReplicationController"):
            manifest = (
                f"apiVersion: batch/v1\nkind: {kind}\nspec:\n"
                "  containers:\n  - securityContext:\n      privileged: true\n"
            )
            with self.subTest(kind=kind):
                hits = [f for f in scan({"k8s/job.yaml": manifest}) if f.rule_id == "K8S-01"]
                self.assertEqual([(f.severity, f.confidence) for f in hits], [("High", "high")])

    def test_k8s_multi_document_yaml_scoping(self):
        clean_deploy_with_configmap = (
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  privileged: true\n"
            "---\n"
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n"
        )
        self.assertNotIn("K8S-01", rule_ids({"k8s/all.yaml": clean_deploy_with_configmap}))
        priv_deploy_with_configmap = (
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  note: ok\n"
            "---\n"
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
            "      containers:\n      - securityContext:\n          privileged: true\n"
        )
        self.assertIn("K8S-01", rule_ids({"k8s/all.yaml": priv_deploy_with_configmap}))

    def test_k8s_skips_compose_and_github_workflows(self):
        compose = "services:\n  db:\n    image: postgres\n    privileged: true\n"
        workflow = (
            "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
            "    container:\n      image: node:20\n      options: --privileged\n"
            "    steps:\n      - run: echo hi\n"
        )
        # Compose has privileged but no Kubernetes kind; workflows live under .github/
        for files in (
            {"docker-compose.yml": compose},
            {".github/workflows/ci.yml": "kind: Pod\nprivileged: true\nhostPath:\n  path: /\n"},
            {".github/workflows/ci.yml": workflow},
        ):
            ids = rule_ids(files)
            self.assertNotIn("K8S-01", ids)
            self.assertNotIn("K8S-02", ids)


class TerraformIngress(unittest.TestCase):
    INLINE = (
        'resource "aws_security_group" "s" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n'
        '    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )
    RULE = (
        'resource "aws_security_group_rule" "r" {\n  cidr_blocks = [\n    "10.0.0.0/8",\n    "0.0.0.0/0",\n  ]\n'
        '  type = "ingress"\n  protocol = "tcp"\n  from_port = 5000\n  to_port = 6000\n}\n'
    )
    VPC_RULE = (
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n  cidr_ipv6 = "::/0"\n  ip_protocol = "tcp"\n'
        '  from_port = 3389\n  to_port = 3389\n}\n'
    )

    def hits(self, src: str) -> list[ls.Finding]:
        return [f for f in scan({"main.tf": src}) if f.rule_id == "IAC-02"]

    def test_open_sensitive_ports_flagged(self):
        any_protocol = self.INLINE.replace('"tcp"', '"-1"').replace("= 22", "= 0")
        dynamic = self.INLINE.replace("  ingress {", '  dynamic "ingress" {\n  for_each = [1]\n  content {').replace(
            "  }\n}\n", "  }\n  }\n}\n")
        one_line = 'ingress { from_port = 22\n to_port = 22\n cidr_blocks = ["0.0.0.0/0"] }\n'
        for name, src, line in (("inline", self.INLINE, 6), ("rule", self.RULE, 2), ("vpc", self.VPC_RULE, 2),
                                ("any", any_protocol, 6), ("dynamic", dynamic, 8), ("one_line", one_line, 3)):
            with self.subTest(name):
                self.assertEqual([(f.severity, f.line) for f in self.hits(src)], [("High", line)])
        self.assertIn("5432", self.hits(self.RULE)[0].snippet)

    def test_each_block_reported_on_its_own_line(self):
        self.assertEqual([f.line for f in self.hits(self.INLINE + self.INLINE)], [6, 14])

    def test_look_alikes_not_flagged(self):
        cases = {
            "https": self.INLINE.replace("= 22", "= 443"),
            "private": self.INLINE.replace("0.0.0.0/0", "10.0.0.0/8"),
            "egress": self.INLINE.replace("ingress", "egress"),
            "egress_rule": self.RULE.replace('"ingress"', '"egress"'),
            "variable_port": self.INLINE.replace("= 22", "= var.port"),
            "icmp": self.INLINE.replace('"tcp"', '"icmp"'),
            "commented": "".join(f"# {l}\n" for l in self.INLINE.splitlines()),
            "block_comment": f"/*\n{self.INLINE}*/\n",
            "ports_in_other_block": 'ingress {\n  from_port = 443\n  to_port = 443\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
                                    'ingress {\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["10.0.0.0/8"]\n}\n',
        }
        for name, src in cases.items():
            with self.subTest(name):
                self.assertEqual(self.hits(src), [])

    def test_braces_in_strings_do_not_end_the_block(self):
        src = self.INLINE.replace("    from_port ", '    description = "a } b # c"\n    from_port ')
        self.assertTrue(self.hits(src))

    def test_heredocs(self):
        script = 'resource "aws_instance" "i" {\n  user_data = <<-EOF\n    %s\n  EOF\n}\n'
        # A "/*" or a quote in a shell script must not hide the blocks after it.
        after = script % "rm -rf /var/lib/apt/lists/* && echo \"it" + self.INLINE
        self.assertEqual([f.line for f in self.hits(after)], [11])
        self.assertEqual(self.hits(script % self.INLINE), [])

    def test_suppression(self):
        src = self.INLINE.replace('["0.0.0.0/0"]', '["0.0.0.0/0"] # security-skill: ignore[IAC-02]')
        self.assertEqual(self.hits(src), [])


class Symlinks(unittest.TestCase):
    @unittest.skipIf(sys.platform.startswith("win"), "symlinks need privileges on Windows")
    def test_symlink_outside_target_is_not_read(self):
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(outside) / "creds.py"
            secret_file.write_text(f'k = "{SAMPLE_AWS_ID}"\n')
            (Path(tmp) / "link.py").symlink_to(secret_file)
            findings, _ = ls.scan_repo(Path(tmp))
            self.assertFalse(findings)


class ScopeOptions(unittest.TestCase):
    BAD = "subprocess.run(cmd, shell=True)\n"

    def test_paths_restricts_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src" / "auth").mkdir(parents=True)
            (root / "src" / "auth" / "a.py").write_text(self.BAD)
            (root / "other.py").write_text(self.BAD)
            files = {f.file for f in ls.scan_repo(root, only_paths=["src/auth"])[0]}
            self.assertEqual(files, {"src/auth/a.py"})

    def test_paths_keeps_dot_directories(self):
        self.assertEqual(ls._normalize_rel("./.github/workflows/"), ".github/workflows")

    def test_changed_only_scans_new_and_modified_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "old.py").write_text(self.BAD)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=root, check=True)
            (root / "new.py").write_text(self.BAD)
            changed = ls.changed_files(root, "HEAD")
            self.assertEqual(changed, {"new.py"})
            files = {f.file for f in ls.scan_repo(root, only_files=changed)[0]}
            self.assertEqual(files, {"new.py"})

    def test_changed_rejects_option_like_ref(self):
        with self.assertRaises(ValueError):
            ls.changed_files(Path("."), "--output=/tmp/x")


class Outputs(unittest.TestCase):
    def _run(self, *args: str, files: dict[str, str]) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, content in files.items():
                (root / rel).write_text(content, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "loophole_scanner.py"), "--target", str(root), *args],
                capture_output=True, text=True,
            )

    def test_json_schema_fields(self):
        p = self._run("--format", "json", files={"a.py": "subprocess.run(cmd, shell=True)\n"})
        data = json.loads(p.stdout)
        self.assertEqual(data["schema_version"], ls.REPORT_SCHEMA_VERSION)
        f = data["findings"][0]
        for key in ("rule_id", "severity", "confidence", "cwe", "owasp", "file", "line", "remediation", "fingerprint"):
            self.assertIn(key, f)

    def test_sarif_is_valid_shape(self):
        p = self._run("--format", "sarif", files={"a.py": "subprocess.run(cmd, shell=True)\n"})
        sarif = json.loads(p.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["results"][0]["ruleId"], "INJ-02")
        self.assertIn("security-severity", run["tool"]["driver"]["rules"][0]["properties"])

    def test_fail_on_exit_code(self):
        files = {"a.py": "subprocess.run(cmd, shell=True)\n"}
        self.assertEqual(self._run("--fail-on", "high", files=files).returncode, 1)
        self.assertEqual(self._run("--fail-on", "critical", files=files).returncode, 0)
        self.assertEqual(self._run(files=files).returncode, 0)

    def test_quick_hides_low_confidence(self):
        files = {"a.py": "while True:\n    poll()\n"}  # LOOP-03 is low confidence
        full = json.loads(self._run("--format", "json", files=files).stdout)
        quick = json.loads(self._run("--format", "json", "--quick", files=files).stdout)
        self.assertEqual(full["summary"]["total"], 1)
        self.assertEqual(quick["summary"]["total"], 0)

    def test_baseline_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("subprocess.run(cmd, shell=True)\n")
            script = str(ROOT / "scripts" / "loophole_scanner.py")
            base = root / ls.DEFAULT_BASELINE
            subprocess.run([sys.executable, script, "--target", str(root), "--write-baseline", str(base)], check=True,
                           capture_output=True)
            p = subprocess.run([sys.executable, script, "--target", str(root), "--format", "json", "--fail-on", "low"],
                               capture_output=True, text=True)
            data = json.loads(p.stdout)
            self.assertEqual(data["summary"]["total"], 0)
            self.assertEqual(data["summary"]["suppressed_baseline"], 1)
            self.assertEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
