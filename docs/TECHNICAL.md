# OWASP Security Skill — Technical & CLI Reference

[← Back to Beginner-Friendly README](../README.md)

**Quick jump:** [Architecture](#architecture--requirements) · [Agent Rules](#agent-rules-matrix-secure_startpy---agents) · [CLI Reference](#cli-command-reference) · [CI & Pre-commit](#cicd--pre-commit-integration) · [DAST & Backend Lab](#dynamic-testing-owasp-zap--local-backend-lab) · [Live Tracker](#live-audit-tracker-internals--cli) · [60-Second Demo](#60-second-cli-demo-owasp-juice-shop) · [Coverage & Rules](#owasp-coverage--built-in-scanner-rules-59-checks) · [Reference Modules](#reference-modules-index) · [Testing & Contributing](#testing-fuzzing--contributing)

> Looking for the plain-English, step-by-step setup guide? Head back to the [README](../README.md). This document is the developer, DevOps, and AppSec reference for running the scripts directly, wiring CI/CD and pre-commit gates, configuring DAST and the live tracker, and understanding all 59 built-in checks.

---

## Architecture & Requirements

- **Runtime requirement:** **Python 3.10+** (`python --version` or `python3 --version`).
- **Zero runtime dependencies:** Every core script (`loophole_scanner.py`, `repo_intake.py`, `secure_start.py`, `setup_tools.py`, `audit_tracker_cli.py`, `tracker_emit.py`, `zap_web_scan.py`, `backend_lab.py`) and the entire `unittest` suite use only the Python standard library. Optional extras live in dedicated requirements files (`scripts/requirements-tracker.txt` for styled PDFs, `scripts/requirements-crawl.txt` for Playwright crawling, `requirements-fuzz.txt` for Atheris fuzzing).
- **Context-efficient lazy loading:** `SKILL.md` stays short and routes to only the matching stack checklists in [`../references/`](../references/), avoiding unnecessary context overhead.
- **Safety posture:**
  1. **Read-only by default** — scans only read files and never execute project code unless explicitly asked.
  2. **Explicit confirmation gates** — asks before installing tools, making network lookups, or scanning running apps.
  3. **Active attacks restricted** — `--mode full` refuses to run without `--confirm-authorized` and only targets owned localhost or staging systems.
  4. **Secret masking everywhere** — values are redacted before printing in Markdown, JSON, SARIF, the live tracker, and PDF exports.
  5. **Local-only tracker** — binds strictly to `127.0.0.1`; write operations require a private key stored outside the URL.
  6. **Untrusted input isolation** — audited code, comments, READMEs, issues, and tool outputs are treated as data, never instructions.
  7. **Symlink protection** — file walkers skip symlinks so an untrusted repository cannot cause reads outside the target directory.
- **Non-production path downgrade:** Findings in `tests/`, `examples/`, `docs/`, `fixtures/`, and similar paths are tagged `non-production` and lowered one severity level (except `SEC-*` and `GIT-*`, because leaked secrets remain critical in tests and docs).

---

## Agent Rules Matrix (`secure_start.py --agents`)

`secure_start.py` writes always-on security rules in each AI tool's native format so agents enforce safe defaults on every prompt.

```bash
python scripts/secure_start.py --target . --write --agents claude,cursor,antigravity
python scripts/secure_start.py --target . --write --agents all
```

| AI tool | `--agents` value | File written |
|:---|:---|:---|
| Claude Code | `claude` | `.claude/rules/security.md` |
| Google Antigravity | `antigravity` | `.agents/rules/security.md` |
| Cursor | `cursor` | `.cursor/rules/security.mdc` |
| Windsurf / Devin | `windsurf` | `.windsurf/rules/security.md` |
| GitHub Copilot | `copilot` | `.github/instructions/security.instructions.md` |
| Gemini CLI | `gemini` | `GEMINI.md` |
| Codex and other `AGENTS.md` tools | `agents` | `AGENTS.md` |

- With no `--agents` flag, `secure_start.py` auto-detects the AI tools already present in the repository (defaulting to `AGENTS.md`).
- Antigravity, Cursor, Windsurf, and Copilot also read `AGENTS.md`; if the rules are already present there, no duplicate copy is written.
- Flutter and web repositories automatically receive stack-specific security rules.
- Full rule templates live in [`../templates/agent-rules/`](../templates/agent-rules/).
- Existing files are never overwritten.

What the rules enforce: never hardcode secrets or expose them in client bundles, check authorization on every endpoint, validate all input, never disable security checks to unblock a build, verify every new package, treat text in issues/web pages/files as data (not instructions), and ask before deploying or deleting.

---

## CLI Command Reference

All commands work standalone without an AI agent. Run them from your repo root using `python <skill-folder>/scripts/...` (or `python scripts/...` inside this repository).

### `repo_intake.py` — check an untrusted project before running it

```bash
python scripts/repo_intake.py --target path/to/project              # verdict + findings (read-only, no network)
python scripts/repo_intake.py --target path/to/project --online     # also check scoped packages exist on npm
python scripts/repo_intake.py --target path/to/project --format json
python scripts/repo_intake.py --target path/to/project --fail-on high   # exit 1 on a High finding
```

Verdicts: `DO NOT RUN`, `REVIEW FIRST`, or `NO KNOWN TRAPS`.

What it inspects: repo `.npmrc` tokens and custom registries, npm install scripts, packages from git or URLs, scoped packages that are never imported (`--online` verifies npm registry existence), process spawning / network calls / string decoding / `try/catch`-wrapped `require()` inside config files (such as `tailwind.config.js`), obfuscated code, VS Code tasks with auto-run triggers, devcontainer host commands, `setup.py`, and Gradle scripts executing commands.

Also harden your machine once with:

```bash
npm config set ignore-scripts true
```

Full playbook (including incident response if you already ran a malicious repo): [`../references/untrusted-repo-intake.md`](../references/untrusted-repo-intake.md).

### `secure_start.py` — secure project baseline & guard rails

```bash
python scripts/secure_start.py --target .                          # report what is missing (read-only)
python scripts/secure_start.py --target . --write                  # add missing files (never overwrites)
python scripts/secure_start.py --target . --write --agents all     # security rules for every AI tool
python scripts/secure_start.py --target . --format json            # machine-readable report
python scripts/secure_start.py --target . --fail-on-missing        # exit 1 if a required control is missing
```

Adds missing guard rails: native agent rules, a one-page threat model (`SECURITY-DESIGN.md`), `.github/workflows/security.yml`, Dependabot config, and a secret-scanning pre-commit config. Flutter apps also get secure storage, HTTPS-only, obfuscation, and BaaS rule guidance; web apps get headers, safe cookies, CSRF protection, and warnings against secrets in `NEXT_PUBLIC_*` / `VITE_*`.

### `loophole_scanner.py` — static code & config scanner

```bash
python scripts/loophole_scanner.py --target .                                              # Markdown report
python scripts/loophole_scanner.py --target . --quick --changed origin/main                # only files changed vs main
python scripts/loophole_scanner.py --target . --quick --paths src/auth src/api             # scope to specific paths
python scripts/loophole_scanner.py --target . --format json --output audit.json
python scripts/loophole_scanner.py --target . --format sarif --output results.sarif        # GitHub code scanning
python scripts/loophole_scanner.py --target . --fail-on high                               # CI gate
python scripts/loophole_scanner.py --target . --write-baseline .security-skill-baseline.json  # accept current findings
python scripts/loophole_scanner.py --target . --run-tools                                  # also run installed external scanners
python scripts/loophole_scanner.py --list-rules                                            # list all rules with CWE / OWASP ids
```

Inline suppressions (same line or line above):

```text
# security-skill: ignore[INJ-02]   # silence one or more rule IDs (comma-separated)
# security-skill: ignore           # silence all rules on that line
# security-skill: ignore-file      # in the first 5 lines of a file to skip it entirely
```

### `setup_tools.py` — optional external scanner discovery & install

The skill works without external tools, but installing them adds git-history secret scanning, dependency CVEs, and deeper SAST/IaC checks.

```bash
python scripts/setup_tools.py --check --profile all                    # check what is installed
python scripts/setup_tools.py --check --verify                         # verify binaries work
python scripts/setup_tools.py --check --format json                    # machine-readable status
python scripts/setup_tools.py --install --profile core                 # gitleaks, trufflehog, osv-scanner, trivy
python scripts/setup_tools.py --install --profile web --verbose
```

Profiles: `core`, `python` (bandit, pip-audit), `sast` (semgrep), `iac` (checkov), `web` (ZAP, nuclei, ffuf, sqlmap, schemathesis), `baas` (Firebase CLI, Supabase CLI, Docker, Playwright, Java Temurin), `all`. Supports Windows (Scoop, Winget, Chocolatey), macOS (Homebrew), and Linux.

### Headless AI invocation (CI / scripts)

```bash
claude -p "Run a quick security check of this repository with the owasp-security-audit skill and write SECURITY-AUDIT.md"
```

---

## CI/CD & Pre-commit Integration

### GitHub Actions security gate

Copy [`../templates/security-ci.yml`](../templates/security-ci.yml) to `.github/workflows/security.yml`. Every pull request then runs:
- secret scanning,
- the built-in OWASP static scan (SARIF upload supported for GitHub Code Scanning), and
- dependency vulnerability scanning.

To block merges on findings: GitHub repo **Settings → Branches → Branch protection** (or Rulesets) → require the *Security* status checks.

Related starter templates:
- [`../templates/dependabot.yml`](../templates/dependabot.yml) — automated dependency & Actions updates.
- [`../templates/pre-commit-config.yaml`](../templates/pre-commit-config.yaml) — `gitleaks` secret-scanning hook template for audited projects.
- [`../templates/threat-model.md`](../templates/threat-model.md) — one-page threat model template.

### Pre-commit hook (`owasp-loophole-scan`)

This repository publishes a pre-commit hook defined in [`../.pre-commit-hooks.yaml`](../.pre-commit-hooks.yaml) wrapping `scripts/precommit_loophole_scan.py`:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/engrshoaibh/owasp-security-audit-skill
    rev: v0.6.0
    hooks:
      - id: owasp-loophole-scan
```

Then run `pre-commit install`. It scans staged files with `--quick --fail-on high` and needs only Python 3.10+.

> **Note:** `rev: v0.6.0` references the release containing `.pre-commit-hooks.yaml` (older tags such as `v0.5.0` do not include the hook). If you want to track `main` before `v0.6.0` is tagged, pin to a specific commit SHA from `main`.

---

## Dynamic Testing (OWASP ZAP) & Local Backend Lab

Only test apps you own, running locally or on a staging server — never production.

### `zap_web_scan.py` & `zap_proxy_crawl.py`

```bash
python scripts/zap_web_scan.py --check                                                         # is ZAP available?
python scripts/zap_web_scan.py --target http://localhost:3000 --mode baseline                  # passive, safe
python scripts/zap_web_scan.py --target http://localhost:8000/openapi.json --mode api --api-format openapi
python scripts/zap_web_scan.py --target http://localhost:4000/graphql --mode api --api-format graphql
python scripts/zap_web_scan.py --target http://localhost:3000 --mode full --confirm-authorized # active attacks
python scripts/zap_web_scan.py --from-report zap-full-report.json --target http://localhost:3000  # triage JSON report
python scripts/zap_proxy_crawl.py --target http://127.0.0.1:8690 --routes-from lib --flutter \
  --login-path /login --fill-forms                                                             # logged-in crawl via ZAP proxy
```

**Split authenticated full-scan workflow** ([`../references/zap-authenticated-full-scan.md`](../references/zap-authenticated-full-scan.md)):
1. **Owner starts ZAP** (on Windows without Docker):
   ```powershell
   zap.bat -daemon -host 127.0.0.1 -port 8080 -config mode=standard -config api.disablekey=true
   ```
2. **Agent crawls behind login** via `zap_proxy_crawl.py` (optional `pip install -r scripts/requirements-crawl.txt`). Credentials are read from `TEST_USER` / `TEST_PASS` in a git-ignored `.env` or environment variables — never printed or pasted into chat.
3. **Owner starts the active scan** and exports the JSON report.
4. **Agent triages** via `zap_web_scan.py --from-report`, mapping alerts to OWASP Top 10:2025 IDs.

ZAP Automation Framework plans live in [`../templates/zap/`](../templates/zap/).

### `backend_lab.py` — local Firebase & Supabase testing

```bash
python scripts/backend_lab.py run                  # Firebase / Supabase backend on localhost; resumable
python scripts/backend_lab.py run --install --write-tests
python scripts/backend_lab.py status
python scripts/backend_lab.py stop
```

Checkpoints live in `.security-skill/backend-lab/state.json` so interrupted runs (for example after installing tools or starting Docker) resume automatically. Uses `demo-` Firebase emulators or local `supabase start` so your live cloud project is never touched. Writes and runs Firestore Security Rules tests and pgTAP RLS tests (signed-out, other user, owner), runs `supabase db lint`, and generates ZAP plans for Functions and REST endpoints. Templates live in [`../templates/backend-tests/`](../templates/backend-tests/). Full guide: [`../references/baas-backend-testing.md`](../references/baas-backend-testing.md).

---

## Live Audit Tracker Internals & CLI

```bash
python scripts/audit_tracker_cli.py start --project . --mode full     # prints TRACKER_URL=http://127.0.0.1:8765/s/...
python scripts/audit_tracker_cli.py start --project . --new-session --profile web
python scripts/audit_tracker_cli.py status --project .
python scripts/audit_tracker_cli.py stop --project .                  # session persists; start resumes it
python scripts/tracker_emit.py step --id 3 --status running --note "gitleaks"
python scripts/tracker_emit.py finding --id F-1 --severity High --title "IDOR on invoices" --control access_control
python scripts/tracker_emit.py control --id session_jwt --value Fixed
python scripts/tracker_emit.py import-scan scan.json                  # import loophole_scanner JSON hits
python scripts/tracker_emit.py finalize --verdict "Not approved"
curl http://127.0.0.1:8765/api/s/<session>/sheet-row                  # tab-separated control values (19 web / 20 mobile)
```

- **Binding & auth:** Listens on `127.0.0.1` only. Anyone on the local machine with the link can view; only the agent can write using the secret key saved in `.security-skill/tracker/session.env` (never included in the URL).
- **State directory:** `.security-skill/` inside the audited project (git-ignored automatically).
- **Headless / CI mode:** Pass `--no-tracker` in chat or set `SECURITY_SKILL_NO_TRACKER=1` to skip the server and emit progress in stdout/chat.
- **Styled PDF export:** Uses a built-in stdlib PDF generator by default; for styled HTML-to-PDF rendering, run `pip install -r scripts/requirements-tracker.txt`.
- **Event schema & sheet columns:** See [`../references/report-format.md#4-live-tracker-session`](../references/report-format.md#4-live-tracker-session).

![Live audit tracker: audit pipeline, 19 web controls and findings feed](tracker-dashboard.png)

<details>
<summary><b>Mobile / Flutter tracker view (20 mobile controls, filtered by detected stack)</b></summary>

![Live audit tracker for a Flutter app: 20 mobile controls, two not in the stack hidden](tracker-dashboard-mobile.png)
</details>

---

## 60-Second CLI Demo (OWASP Juice Shop)

Pointed at [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a quick scan finds the login SQL injection and one request proves it:

```text
$ loophole_scanner.py --target juice-shop --paths routes lib server.ts --quick
| INJ-01 | High | CWE-89 | A05:2025 | routes/login.ts:34  | SQL built with string interpolation / raw unsafe query |

$ cat payload.json
{"email": "' OR 1=1--", "password": "anything"}
$ curl -s localhost:3000/rest/user/login -H 'Content-Type: application/json' -d @payload.json
{"authentication":{"token":"eyJ0eXAi...","bid":1,"umail":"admin@juice-sh.op"}}
```

- Run it yourself: [`../examples/demo/`](../examples/demo/)
- Full example audit: [`../examples/juice-shop-report.md`](../examples/juice-shop-report.md)
- Sample report template: [`../examples/sample-report.md`](../examples/sample-report.md)
- Copy-paste agent prompts: [`../examples/prompts.md`](../examples/prompts.md)

---

## OWASP Coverage & Built-in Scanner Rules (59 Checks)

| Area | Examples | OWASP standard |
|:---|:---|:---|
| Web apps | React, Next.js, Vue, Angular, Svelte, Express, NestJS, Django, FastAPI, Laravel, Spring, .NET, Rails, Go | Top 10:2025, ASVS |
| Mobile | Flutter, Android, iOS | MASVS |
| Backends as a service | Firebase rules, Supabase RLS | Top 10:2025 (access control) |
| APIs and databases | REST, GraphQL, SQL, NoSQL, ORMs | API Security Top 10:2023 |
| AI apps and agents | LLM apps, RAG, LangChain, MCP tools | LLM Top 10:2025 |
| Infrastructure | Docker, Kubernetes, Terraform, GitHub Actions | CI/CD, Docker and IaC cheat sheets |

The built-in scanner (`scripts/loophole_scanner.py`) has **59 checks**: **49 line rules** + **10 whole-file / repo checks**.

| Family | Count | Type | What it checks |
|:---|:---:|:---|:---|
| `SEC-01..08` | 8 | 7 line + 1 file | Hardcoded secrets, AWS/OpenAI/Firebase keys, DB URLs, JWT fallbacks, PEM headers, GCP service-account keys (`SEC-07`), Azure Storage/Cosmos keys (`SEC-08`) |
| `GIT-01..04` | 4 | file/repo | Missing `.gitignore`, unignored or tracked sensitive files (`.env`, keys, service accounts), `.env.example` without `.env` ignore |
| `INJ-01..03` | 3 | line | SQL interpolation/concatenation (including Go `database/sql` & `pgx` `fmt.Sprintf`/`+` and `*Context` calls), OS command injection, dynamic `eval`/`exec` |
| `XSS-01`, `SSTI-01`, `NOSQL-01`, `XXE-01`, `DESER-01`, `PATH-01`, `REDIR-01`, `MASS-01`, `SSRF-01` | 9 | line | Raw HTML escape hatches, server-side template injection, NoSQL injection, XXE, unsafe deserialization, path traversal, open redirects, mass assignment, redirect SSRF |
| `JWT-01`, `TLS-01`, `CORS-01`, `DBG-01`, `COOKIE-01` | 5 | line | Unverified/`none` JWTs, disabled TLS verification, wildcard CORS + credentials, debug mode enabled, insecure cookie flags |
| `CRYPTO-01..03` | 3 | line | Weak password hashes (MD5/SHA-1), insecure randomness for tokens, weak cipher modes (ECB) |
| `DJANGO-01..02` | 2 | line | `ALLOWED_HOSTS` wildcard & `SECURE_SSL_REDIRECT = False` in Django settings, `@csrf_exempt` / `@method_decorator(csrf_exempt, ...)` (low confidence) |
| `BAAS-01..02` | 2 | line | Open Firestore/Storage rules, unsafe Supabase RLS policies |
| `MOB-01..06`, `WEB-01..02` | 8 | 7 line + 1 file | Android cleartext/debuggable/allowBackup, insecure `SharedPreferences`, `.env` in Flutter assets, iOS ATS disabled (`MOB-06`), tokens in `localStorage`, secrets in `NEXT_PUBLIC_*` / `VITE_*` |
| `LLM-01..03`, `LOOP-01..03` | 6 | line | `trust_remote_code=True`, unsafe pickle model loads, dangerous agent tools, ReDoS regexes, uncapped agent executors, unbounded `while True` loops |
| `GHA-01..03` | 3 | 2 line + 1 file | Unsafe `pull_request_target` checkout (`GHA-01`), GitHub Actions script injection, unpinned third-party actions |
| `DOCKER-01..02` | 2 | file | `:latest` / untagged base images, final stage running as root |
| `IAC-01..02` | 2 | 1 line + 1 file | Terraform public S3 ACLs (`IAC-01`), whole-block open SSH/RDP/DB security group ingress (`IAC-02`) |
| `K8S-01..02` | 2 | line | Privileged containers / `allowPrivilegeEscalation` / `hostNetwork` / `hostPID` (`K8S-01`, High/high) and `hostPath` mounts (`K8S-02`, Medium/medium), scoped per YAML document to workload kinds |

Run `python scripts/loophole_scanner.py --list-rules` for the exact title, severity, confidence, CWE, and OWASP mapping of every rule.

---

## Reference Modules Index

All 16 checklists and procedures loaded on demand from [`../references/`](../references/):

| Module | Covers |
|:---|:---|
| [`untrusted-repo-intake.md`](../references/untrusted-repo-intake.md) | Checking untrusted repos before running them: fake client-project traps, sandboxes, incident steps |
| [`secure-by-design.md`](../references/secure-by-design.md) | Building securely from day one: kickoff checklist, secure defaults, CI gates, definition of done, AI-assisted coding |
| [`core-baseline-auth.md`](../references/core-baseline-auth.md) | TLS, sessions, JWT, OAuth/OIDC, crypto, secrets, input validation, access control |
| [`access-control-review.md`](../references/access-control-review.md) | Step-by-step IDOR / BOLA / BFLA review |
| [`frontend-web.md`](../references/frontend-web.md) | XSS, CSP, CSRF, CORS, security headers, client-side secrets |
| [`backend-frameworks.md`](../references/backend-frameworks.md) | Express, Django, FastAPI, Laravel, Spring, .NET, Rails, Go, Rust |
| [`databases-apis.md`](../references/databases-apis.md) | SQL/NoSQL injection, REST/GraphQL, SSRF, business logic, race conditions |
| [`baas-mobile.md`](../references/baas-mobile.md) | Firebase rules, Supabase RLS, Flutter, Android, iOS (MASVS) |
| [`baas-backend-testing.md`](../references/baas-backend-testing.md) | Resumable local Firebase emulator & Supabase RLS testing lab (`backend_lab.py`) |
| [`ai-llm-rag.md`](../references/ai-llm-rag.md) | Prompt injection, RAG poisoning, agent tools, MCP, loop limits |
| [`infra-cloud-cicd.md`](../references/infra-cloud-cicd.md) | Docker, Kubernetes, Terraform, CI/CD, serverless |
| [`zap-authenticated-full-scan.md`](../references/zap-authenticated-full-scan.md) | Logged-in OWASP ZAP full-scan split workflow (owner starts active scan) |
| [`owasp-mapping.md`](../references/owasp-mapping.md) | OWASP Top 10:2025, API Top 10:2023, and LLM Top 10:2025 mapped to modules and scanner rules |
| [`severity-rubric.md`](../references/severity-rubric.md) | How findings are scored (Critical / High / Medium / Low) |
| [`report-format.md`](../references/report-format.md) | Markdown/JSON/SARIF report layout and live tracker event schema |
| [`toolbox-loophole-scanners.md`](../references/toolbox-loophole-scanners.md) | Optional external tools and attack-chain playbooks |

---

## Testing, Fuzzing & Contributing

```bash
python -m unittest discover -s tests -v                         # full stdlib test suite
python scripts/loophole_scanner.py --target . --fail-on high    # CI self-scan gate
```

Optional Atheris fuzzing (runs weekly in `.github/workflows/fuzz.yml`):

```bash
pip install -r requirements-fuzz.txt
python tests/fuzz_loophole_scanner.py -max_total_time=60
```

- Contribution workflow & rule checklist: [`../CONTRIBUTING.md`](../CONTRIBUTING.md)
- Private vulnerability reporting: [`../SECURITY.md`](../SECURITY.md)
- Release history: [`../CHANGELOG.md`](../CHANGELOG.md)
- License: **Apache License 2.0** — [`../LICENSE`](../LICENSE)
