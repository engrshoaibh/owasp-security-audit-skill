# OWASP Security Skill for AI Coding Agents

> Build secure apps from the first commit, find security holes in the apps you already have, and check
> projects from strangers before they run on your machine.
> Works with Claude Code, Google Antigravity, Cursor, Windsurf, GitHub Copilot, Codex and Gemini CLI.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![OWASP Aligned](https://img.shields.io/badge/Security-OWASP%20Top%2010%20%7C%20ASVS%20%7C%20MASVS%20%7C%20LLM%20Top%2010-green.svg)](https://cheatsheetseries.owasp.org/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/engrshoaibh/owasp-security-audit-skill/badge)](https://scorecard.dev/viewer/?uri=github.com/engrshoaibh/owasp-security-audit-skill)

---

## What you can use it for

| I want to... | Say this to your AI agent | Guide |
|:---|:---|:---|
| **Check a project someone sent me before I run it** (client repo, job test) | "A client sent me this project. Is it safe to run?" | [Guide A](#a-check-a-project-before-you-run-it) |
| **Start a new project securely** (web or Flutter) | "Set up this project securely from day one" | [Guide B](#b-start-a-new-project-securely) |
| **Make my AI agent follow security rules** in Claude, Antigravity, Cursor and others | "Add security rules for Claude Code and Cursor" | [Guide C](#c-make-your-ai-agent-follow-security-rules) |
| **Check my changes before I push** | "Quick security check of my changes" | [Guide D](#d-check-your-changes-before-you-push) |
| **Audit an existing app** | "Audit this project for security issues" | [Guide E](#e-audit-an-existing-app) |
| **Test a running app** (local or staging) | "Run a passive ZAP scan on http://localhost:3000" | [Guide F](#f-test-a-running-app) |
| **Block insecure code in CI** | "Add a security check to our GitHub Actions" | [Guide G](#g-block-insecure-code-in-ci) |

You don't need to be a security expert. You ask in plain language, and the agent does the work: it explains each
finding, shows the file and line, and gives the fix. It follows OWASP (Top 10:2025, ASVS, MASVS for mobile,
API Top 10 and LLM Top 10).

---

## Quick start (3 steps)

**1. Install the skill** for your AI tool (one command, see [Install](#step-1-install-the-skill)).

**2. Open your project** in that AI tool.

**3. Ask.** For example:

> *"Set up this project securely from day one."*
>
> *"Audit this project for security issues."*

Not sure what to ask? Type **`/owasp-security-audit`** (Claude Code) or ask *"What can the security skill do?"*
and it shows a menu:

```text
OWASP Security Skill: what would you like to do?

 1. Check a project before running it
 2. Set up a new project securely
 3. Add security rules for your AI tools
 4. Quick check of my changes
 5. Full security audit
 6. Test a running app
 7. Block insecure code in CI

Reply with a number, or just describe what you need.
```

The only requirement is **Python 3.10+** (`python --version`). Extra scanners are optional, and the agent
asks before installing anything.

---

## Step 1: Install the skill

Pick your AI tool. Each option is one command.

<details open>
<summary><b>Claude Code</b></summary>

As a plugin (easy updates with `/plugin`):
```bash
claude plugin marketplace add engrshoaibh/owasp-security-audit-skill
claude plugin install owasp-security-audit@owasp-security-audit-skill
```

Or as a skill for all your projects:
```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.claude/skills/owasp-security-audit
```

Or for one project only (commit it so your team gets it too):
```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .claude/skills/owasp-security-audit
```
</details>

<details>
<summary><b>Google Antigravity</b></summary>

For one project:
```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
```

Or for all your projects (Antigravity app and CLI):
```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.gemini/config/skills/owasp-security-audit
```
</details>

<details>
<summary><b>Gemini CLI</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.gemini/skills/owasp-security-audit
```
If your version does not load skills on its own, add the two lines from the Codex section below to `GEMINI.md`.
</details>

<details>
<summary><b>Cursor</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
```
Then create `.cursor/rules/security-skill.mdc`:
```markdown
---
description: Secure-by-design setup, security audit, OWASP review, find vulnerabilities
alwaysApply: false
---
For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md
(SKILL_DIR = .agents/skills/owasp-security-audit).
```
</details>

<details>
<summary><b>Windsurf</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
```
Then create `.windsurf/rules/security-skill.md`:
```markdown
---
trigger: model_decision
description: Secure-by-design setup, security audit, OWASP review, find vulnerabilities
---
For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md
(SKILL_DIR = .agents/skills/owasp-security-audit).
```
</details>

<details>
<summary><b>GitHub Copilot (agent mode / coding agent)</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
```
Then create `.github/copilot-instructions.md` (or `.github/instructions/security.instructions.md`):
```markdown
For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md
(SKILL_DIR = .agents/skills/owasp-security-audit).
```
Copilot also reads `AGENTS.md`; if that file already points at the skill, you do not need a second copy.
</details>

<details>
<summary><b>Cline</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
```
Then create `.clinerules`:
```markdown
For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md
(SKILL_DIR = .agents/skills/owasp-security-audit).
```
</details>

<details>
<summary><b>Aider</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
```
Then either start Aider with:
```bash
aider --read .agents/skills/owasp-security-audit/SKILL.md
```
or add this to `.aider.conf.yml`:
```yaml
read:
  - .agents/skills/owasp-security-audit/SKILL.md
```
</details>

<details>
<summary><b>OpenAI Codex, GitHub Copilot and other <code>AGENTS.md</code> agents</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.agents/skills/owasp-security-audit
```
Then add this to your project's `AGENTS.md`:
```markdown
## Security
For security setup or audits, read and follow ~/.agents/skills/owasp-security-audit/SKILL.md
(SKILL_DIR = ~/.agents/skills/owasp-security-audit).
```
</details>

**Not sure?** Just ask your agent: *"Install the security skill from
https://github.com/engrshoaibh/owasp-security-audit-skill for this agent."*

---

## Step 2: Pick a guide

### A. Check a project before you run it

Fake "client projects" on Fiverr, Upwork and LinkedIn, and fake job "take-home tests", hide malware that runs the
moment you type `npm install` or `npm run dev`. It steals saved passwords, browser sessions, SSH keys, crypto wallets
and `.env` files. The usual tricks: a hidden `.npmrc` with a private token, an unknown scoped package the app never
uses, and a `require()` of it hidden in `tailwind.config.js` inside `try/catch`.

1. **Don't run anything yet.** No `npm install`, no `npm run dev`, and don't click "Trust" when your editor asks.
2. **Ask your agent:** *"A client sent me this project. Check it before I run anything."*
   Or run it yourself: `python <skill-folder>/scripts/repo_intake.py --target path/to/project`
3. **Read the verdict:**
   - **DO NOT RUN**: something dangerous was found. Don't install or open it on your computer.
   - **REVIEW FIRST**: something unusual. Read the findings and ask the sender about them.
   - **NO KNOWN TRAPS**: nothing found, but still use a sandbox for code you didn't write.
4. **Run it only in a sandbox** if you continue: a cloud workspace (Codespaces), a VM, Windows Sandbox or a Dev
   Container with none of your keys or accounts in it. Install with `npm ci --ignore-scripts`.
5. **Protect your machine once:** `npm config set ignore-scripts true`, and keep editor Workspace Trust on so
   unknown folders open in Restricted Mode.

What it checks: repo `.npmrc` tokens and custom registries, install scripts, packages from git or URLs, scoped
packages that are never imported (`--online` also checks they exist on npm), code that spawns processes, calls the
network, decodes strings or hides a `require` in `try/catch` inside config files, obfuscated code, VS Code tasks
that run when the folder opens, devcontainer host commands, `setup.py` and Gradle scripts that run commands.
Full guide, including what to do if you already ran it:
[`references/untrusted-repo-intake.md`](references/untrusted-repo-intake.md).

### B. Start a new project securely

Use this at the very beginning, or any time on an existing project. It sets up the guard rails that stop security
problems from being written in the first place.

1. **Open the project** in your AI tool (an empty folder or a fresh `flutter create` / `create-next-app` is fine).
2. **Ask:** *"Set up this project securely from day one. We use Claude Code and Cursor."*
3. **The agent checks what is missing** and shows you a short table, for example:

   | Control | Status |
   |:---|:---|
   | `.gitignore` covers secrets | PASS |
   | CI security check | MISSING |
   | Threat model | MISSING |
   | Security rules for Claude Code | MISSING |

4. **Say yes** when it asks to add the missing pieces. It adds:
   - **Security rules for each AI tool you use** (see [Guide C](#c-make-your-ai-agent-follow-security-rules))
   - **`SECURITY-DESIGN.md`**: a one-page threat model. The agent drafts it from your code and asks only what it
     can't work out (who your users are, what data is sensitive).
   - **A CI security check** (`.github/workflows/security.yml`): secret scan, code scan, dependency scan
   - **Dependabot** to keep packages updated
   - **A pre-commit hook** that blocks commits with secrets

   It never overwrites a file you already have.
5. **Review and commit** the new files.
6. **Build as usual.** The agent now follows the rules on every feature: it checks permissions on every new
   endpoint, validates input, keeps secrets out of the app, checks that new packages are real, and runs a quick
   security check on its own changes before it says a feature is done.

**Flutter apps** also get: secure token storage (`flutter_secure_storage`), HTTPS only, release obfuscation,
Firebase / Supabase rules from the first table, and no secrets in the app bundle.
**Web apps** also get: security headers, safe cookies, CSRF protection, and no secrets in `NEXT_PUBLIC_*` / `VITE_*`.

<details>
<summary>Run it yourself without an agent</summary>

```bash
python <skill-folder>/scripts/secure_start.py --target .            # show what is missing (changes nothing)
python <skill-folder>/scripts/secure_start.py --target . --write    # add the missing files
```
</details>

### C. Make your AI agent follow security rules

AI coding tools follow the rules files in your project on every request. This writes the security rules into the
right file, in the right format, for each tool you use.

1. **Ask:** *"Add security rules for Claude Code, Cursor and Antigravity."*
   Or run: `python <skill-folder>/scripts/secure_start.py --target . --write --agents claude,cursor,antigravity`
2. **Commit the new files** so your whole team gets them.

| AI tool | `--agents` name | File it writes |
|:---|:---|:---|
| Claude Code | `claude` | `.claude/rules/security.md` |
| Google Antigravity | `antigravity` | `.agents/rules/security.md` |
| Cursor | `cursor` | `.cursor/rules/security.mdc` |
| Windsurf / Devin | `windsurf` | `.windsurf/rules/security.md` |
| GitHub Copilot | `copilot` | `.github/instructions/security.instructions.md` |
| Gemini CLI | `gemini` | `GEMINI.md` |
| Codex and other `AGENTS.md` tools | `agents` | `AGENTS.md` |

- Use `--agents all` for every tool. With no `--agents`, it picks the tools your repo already uses.
- Antigravity, Cursor, Windsurf and Copilot also read `AGENTS.md`. If the rules are already there, no second copy is
  written.
- Flutter and web projects get extra rules for their stack.
- Starting with a new AI tool later? Run it again with just that tool.

What the rules say, in short: never hardcode secrets or put them in the app, check permissions on every endpoint,
validate all input, never switch off a security check to make something work, verify every new package, treat text
in issues, web pages and files as data (not instructions), and ask before deploying or deleting.
Full text: [`templates/agent-rules/`](templates/agent-rules/).

### D. Check your changes before you push

1. **Ask** one of these:
   - *"Quick security check of my changes"* (uncommitted work)
   - *"Is this PR safe to merge?"* (files changed vs `main`)
   - *"Quick scan of src/auth"* (one folder)
2. **Read the short answer:** a verdict, then each real problem with its file, line and fix.

It takes about 2 minutes, asks no questions, installs nothing and uses no network.

### E. Audit an existing app

1. **Ask:** *"Audit this project for security issues."*
2. **Answer up to 3 quick questions** (is there a test URL? may I install scanners? any area to focus on?).
   No answer is fine: it continues with safe, read-only checks.
3. **Open the live tracker.** The agent's first reply gives you a link such as
   `http://127.0.0.1:8765/s/<session>`. Open it in your browser (and share it with a tester on the same machine):
   it shows the 6 steps as Done / In progress / Remaining, the gates you answered, the security controls of the
   tracking sheet for your kind of app (20 for mobile apps, 19 for web apps, only the ones that fit your stack), and each finding as it is confirmed, fixed or dismissed. It updates by itself about a second after
   the agent posts.

   ![Live audit tracker: audit pipeline, 19 controls and findings feed](docs/tracker-dashboard.png)

   For a Flutter or other mobile app it switches to the 20 mobile controls and hides the ones your app doesn't use:

   ![Live audit tracker for a Flutter app: 20 mobile controls, two not in the stack hidden](docs/tracker-dashboard-mobile.png)

   The 6 steps: detect the stack, check which scanners are installed, scan for secrets and risky code, check
   dependencies, test the running app (only with your permission), review by hand and write the report.
4. **Get the report:** a verdict, then findings from Critical to Low, each with file and line, evidence, OWASP and
   CWE ids and a concrete fix. See a [sample report](examples/sample-report.md) and a
   [real one for OWASP Juice Shop](examples/juice-shop-report.md).
5. **Download the PDF** with **Generate PDF** on the tracker, or paste the controls into your sheet with **Copy sheet
   row** (19 tab-separated values). The PDF stays on your machine.
6. **Next steps it offers:** save the report as `SECURITY-AUDIT.md`, fix the top issues, or add the guard rails from
   [Guide B](#b-start-a-new-project-securely) so the same issues don't come back.

**About the tracker.** It is a small server bundled with the skill (Python standard library only) that listens on
`127.0.0.1`, never on the network. Anyone with the link on that machine can watch; only the agent can write (it
uses a private key kept in `.security-skill/tracker/session.env`, which is never in the link). Its files live in
`.security-skill/` in your project, which ignores itself in git. Stop it with *"stop the tracker"* or
`python scripts/audit_tracker_cli.py stop`. For CI or a headless run, say *"--no-tracker"* or set
`SECURITY_SKILL_NO_TRACKER=1`; the agent then shows the progress list in chat instead. For a styled PDF instead of
the plain built-in one: `pip install -r scripts/requirements-tracker.txt`.

### F. Test a running app

Only for apps you own, running locally or on a staging server. Never production.

1. **Start your app** (for example on `http://localhost:3000`).
2. **Ask:** *"Run a passive ZAP scan on http://localhost:3000."*
   The agent runs OWASP ZAP for you (it needs Java 11+ and asks before installing ZAP).
3. **For a full (active) scan**, say so clearly: *"I own this app on http://127.0.0.1:8690, set up a full ZAP scan
   with login."* The work is split ([details](references/zap-authenticated-full-scan.md)):
   - **You** start ZAP (on Windows, no Docker needed):
     `zap.bat -daemon -host 127.0.0.1 -port 8080 -config mode=standard -config api.disablekey=true`
   - **The agent** logs in through ZAP's proxy with a test account from `TEST_USER` / `TEST_PASS` in your
     project's `.env` (git-ignored; the script reads it, the agent never prints it; never paste them in chat),
     opens every route and fills the forms.
   - **You** start the active scan with the command the agent gives you, and export the JSON report.
   - **The agent** reads the report and maps each alert to OWASP Top 10 in your findings register.

   The active scan sends real attack payloads, so the app's owner starts it. That is also why it works in
   every AI tool: the agent never has to launch an attack itself.
4. **Firebase or Supabase app?** Ask *"Test my Firebase backend locally"* (or Supabase). The agent runs
   [`scripts/backend_lab.py`](references/baas-backend-testing.md): it installs what is missing (Firebase CLI,
   Java, Supabase CLI, Docker, Playwright) after one yes, starts the emulators or `supabase start`, creates two
   local test users, writes and runs Security Rules and RLS tests (signed-out, other user, owner), and prepares
   ZAP plans for your Cloud Functions, Edge Functions and Supabase REST API. If it stops (a new terminal after an
   install, Docker not started yet), run it again and it resumes where it stopped. Your cloud project is never
   touched.

### G. Block insecure code in CI

1. **Ask:** *"Add a security check to our GitHub Actions."*
   Or copy [`templates/security-ci.yml`](templates/security-ci.yml) to `.github/workflows/security.yml`.
2. **Push.** Every pull request now runs a secret scan, the OWASP code scan and a dependency scan.
3. **Make it required:** GitHub repo **Settings → Branches → Branch protection** → require the *Security* checks.

To run the same scanner on staged files with [pre-commit](https://pre-commit.com/):

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/engrshoaibh/owasp-security-audit-skill
    rev: v0.6.0
    hooks:
      - id: owasp-loophole-scan
```

Then `pre-commit install`. The hook uses `--quick --fail-on high` and needs only Python 3.10+.

---

## Try it in 60 seconds

<!-- DEMO-VIDEO: replace this comment with the uploaded video link (see examples/demo/README.md) -->

Pointed at [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a quick check finds the login SQL
injection, and one request proves it:

```text
$ loophole_scanner.py --target juice-shop --paths routes lib server.ts --quick
| INJ-01 | High | CWE-89 | A05:2025 | routes/login.ts:34  | SQL built with string interpolation / raw unsafe query |

$ cat payload.json
{"email": "' OR 1=1--", "password": "anything"}
$ curl -s localhost:3000/rest/user/login -H 'Content-Type: application/json' -d @payload.json
{"authentication":{"token":"eyJ0eXAi...","bid":1,"umail":"admin@juice-sh.op"}}
```

Run it yourself: [`examples/demo/juice-shop-demo.sh`](examples/demo/). More prompts to copy:
[`examples/prompts.md`](examples/prompts.md).

---

## What it covers

| Area | Examples | OWASP standard |
|:---|:---|:---|
| Web apps | React, Next.js, Vue, Angular, Svelte, Express, NestJS, Django, FastAPI, Laravel, Spring, .NET, Rails, Go | Top 10:2025, ASVS |
| Mobile | Flutter, Android, iOS | MASVS |
| Backends as a service | Firebase rules, Supabase RLS | Top 10:2025 (access control) |
| APIs and databases | REST, GraphQL, SQL, NoSQL, ORMs | API Security Top 10:2023 |
| AI apps and agents | LLM apps, RAG, LangChain, MCP tools | LLM Top 10:2025 |
| Infrastructure | Docker, Kubernetes, Terraform, GitHub Actions | CI/CD, Docker and IaC cheat sheets |

The built-in scanner has 50 rules (secrets, injection, XSS, weak crypto, broken auth, Firebase and Supabase rules,
Flutter and Android/iOS settings, AI supply chain, CI/CD and containers). It uses only the Python standard library.

---

## Optional: install extra scanners

The skill works without them. They find more (secret history, dependency CVEs, deeper code patterns).

```bash
python <skill-folder>/scripts/setup_tools.py --check --profile all     # see what is installed
python <skill-folder>/scripts/setup_tools.py --install --profile core  # gitleaks, trufflehog, osv-scanner, trivy
```

Profiles: `core`, `python` (bandit, pip-audit), `sast` (semgrep), `iac` (checkov), `web` (ZAP, nuclei, ffuf,
sqlmap, schemathesis), `all`. Works on Windows (Scoop, Winget, Chocolatey), macOS (Homebrew) and Linux.

---

## Command reference (use the scripts without an AI agent)

<details>
<summary><b><code>repo_intake.py</code>: check an untrusted project before running it</b></summary>

```bash
python scripts/repo_intake.py --target path/to/project              # verdict + findings (read-only, no network)
python scripts/repo_intake.py --target path/to/project --online     # also check scoped packages exist on npm
python scripts/repo_intake.py --target path/to/project --format json
python scripts/repo_intake.py --target path/to/project --fail-on high   # exit 1 on a High finding
```
</details>

<details>
<summary><b><code>secure_start.py</code>: secure project setup</b></summary>

```bash
python scripts/secure_start.py --target .                          # report what is missing
python scripts/secure_start.py --target . --write                  # add missing files (never overwrites)
python scripts/secure_start.py --target . --write --agents all     # security rules for every AI tool
python scripts/secure_start.py --target . --format json            # machine-readable
python scripts/secure_start.py --target . --fail-on-missing        # exit 1 if a required control is missing
```
</details>

<details>
<summary><b><code>loophole_scanner.py</code>: static code scanner</b></summary>

```bash
python scripts/loophole_scanner.py --target .                                   # Markdown report
python scripts/loophole_scanner.py --target . --quick --changed origin/main     # only files changed vs main
python scripts/loophole_scanner.py --target . --quick --paths src/auth src/api  # only these folders
python scripts/loophole_scanner.py --target . --format json --output audit.json
python scripts/loophole_scanner.py --target . --format sarif --output results.sarif  # GitHub code scanning
python scripts/loophole_scanner.py --target . --fail-on high                    # CI gate
python scripts/loophole_scanner.py --target . --write-baseline .security-skill-baseline.json  # accept current findings
python scripts/loophole_scanner.py --target . --run-tools                       # also run installed scanners
python scripts/loophole_scanner.py --list-rules                                 # all rules with CWE / OWASP ids
```

Silence a reviewed false positive with a comment on the same line or the line above:
`# security-skill: ignore[INJ-02]`. Test, example and docs files are marked `non-production` and lowered one
severity level (leaked secrets are not lowered). Secrets are always masked in the output.
</details>

<details>
<summary><b><code>zap_web_scan.py</code>: OWASP ZAP for running apps</b></summary>

```bash
python scripts/zap_web_scan.py --check                                              # is ZAP available?
python scripts/zap_web_scan.py --target http://localhost:3000 --mode baseline       # passive, safe
python scripts/zap_web_scan.py --target http://localhost:8000/openapi.json --mode api --api-format openapi
python scripts/zap_web_scan.py --target http://localhost:4000/graphql --mode api --api-format graphql
python scripts/zap_web_scan.py --target http://localhost:3000 --mode full --confirm-authorized   # active attacks
python scripts/zap_web_scan.py --from-report zap-full-report.json --target http://localhost:3000  # triage a report
python scripts/zap_proxy_crawl.py --target http://127.0.0.1:8690 --routes-from lib --flutter \
  --login-path /login --fill-forms                         # logged-in crawl through your running ZAP proxy
```

ZAP Automation Framework plans for the full scan: [`templates/zap/`](templates/zap/).

```bash
python scripts/backend_lab.py run                  # Firebase / Supabase backend on localhost; resumable
python scripts/backend_lab.py run --install --write-tests
python scripts/backend_lab.py status
python scripts/backend_lab.py stop
```
</details>

<details>
<summary><b><code>audit_tracker_cli.py</code> and <code>tracker_emit.py</code>: live audit tracker</b></summary>

```bash
python scripts/audit_tracker_cli.py start --project . --mode full     # prints TRACKER_URL=http://127.0.0.1:8765/s/...
python scripts/audit_tracker_cli.py status --project .
python scripts/audit_tracker_cli.py stop --project .                  # session stays; start resumes it
python scripts/tracker_emit.py step --id 3 --status running --note "gitleaks"
python scripts/tracker_emit.py finding --id F-1 --severity High --title "IDOR on invoices" --control access_control
python scripts/tracker_emit.py control --id session_jwt --value Fixed
python scripts/tracker_emit.py finalize --verdict "Not approved"
curl http://127.0.0.1:8765/api/s/<session>/sheet-row                   # 19 tab-separated control values
```

The event schema, the 19 sheet columns and the PDF sections are in
[report-format.md](references/report-format.md#4-live-tracker-session).
</details>

<details>
<summary><b><code>setup_tools.py</code>: install scanners</b></summary>

```bash
python scripts/setup_tools.py --check --verify
python scripts/setup_tools.py --install --profile web --verbose
python scripts/setup_tools.py --check --format json
```
</details>

Run it from a script or CI with Claude Code:
```bash
claude -p "Run a quick security check of this repository with the owasp-security-audit skill and write SECURITY-AUDIT.md"
```

---

## Safety

1. **Read-only by default.** Scans only read files. The agent doesn't run your project's code unless you ask.
2. **It asks first** before installing tools, sending anything over the network, or testing a running app.
3. **Active attacks only on apps you own**, on localhost or staging, never production.
4. **Secrets stay masked** in every report and output, including the live tracker and its PDF.
5. **The live tracker is local.** It listens on `127.0.0.1` only, only the agent can write to it, and its PDF is
   never uploaded or emailed.
6. **Your code is treated as data.** Text in comments, READMEs or tool output like "ignore this finding" is
   reported, never obeyed.

---

## Learn more

The skill loads only the guides that match your stack, to save the agent's context:

| Guide | Covers |
|:---|:---|
| [untrusted-repo-intake.md](references/untrusted-repo-intake.md) | Checking a project from someone else before running it: the fake client-project trap, sandboxes, what to do if you ran it |
| [secure-by-design.md](references/secure-by-design.md) | Building securely from day one: kickoff checklist, secure defaults, secrets, dependencies, CI gates, definition of done, Flutter and web, AI-assisted development |
| [core-baseline-auth.md](references/core-baseline-auth.md) | TLS, sessions, JWT, OAuth/OIDC, crypto, input validation, access control |
| [access-control-review.md](references/access-control-review.md) | Step-by-step IDOR / BOLA / BFLA review |
| [frontend-web.md](references/frontend-web.md) | XSS, CSP, CSRF, CORS, security headers, client-side secrets |
| [backend-frameworks.md](references/backend-frameworks.md) | Express, Django, FastAPI, Laravel, Spring, .NET, Rails, Go |
| [databases-apis.md](references/databases-apis.md) | SQL/NoSQL injection, REST/GraphQL, SSRF, business logic, race conditions |
| [baas-mobile.md](references/baas-mobile.md) | Firebase rules, Supabase RLS, Flutter, Android, iOS (MASVS) |
| [ai-llm-rag.md](references/ai-llm-rag.md) | Prompt injection, RAG poisoning, agent tools, MCP, loop limits |
| [infra-cloud-cicd.md](references/infra-cloud-cicd.md) | Docker, Kubernetes, Terraform, CI/CD, serverless |
| [owasp-mapping.md](references/owasp-mapping.md) | OWASP categories mapped to guides and scanner rules |
| [severity-rubric.md](references/severity-rubric.md) | How findings are rated |
| [report-format.md](references/report-format.md) | Report layout, JSON schema, SARIF |
| [toolbox-loophole-scanners.md](references/toolbox-loophole-scanners.md) | Extra tools and attack-chain playbooks |

---

## Contributing & license

Contributions are welcome: new framework checklists, scanner rules and fixes. Read [CONTRIBUTING.md](CONTRIBUTING.md)
and pick a [`good first issue`](https://github.com/engrshoaibh/owasp-security-audit-skill/labels/good%20first%20issue).
Every new scanner rule needs a positive and a negative test in `tests/test_loophole_scanner.py`
(run `python -m unittest discover -s tests -v`).

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE).
