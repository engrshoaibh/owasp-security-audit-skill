# Example Prompts

Copy any of these into Claude Code, Codex, Cursor, Gemini CLI or another agent with the skill installed.
You don't need to name the skill: these phrases trigger it. In Claude Code you can also call it directly with
`/owasp-security-audit` (or `/owasp-security-audit:owasp-security-audit` when installed as a plugin).

## Before you run someone else's project

| Prompt | What happens |
|:---|:---|
| `A client sent me this project. Check it before I run anything.` | `repo_intake.py`: verdict (DO NOT RUN / REVIEW FIRST / NO KNOWN TRAPS), findings with file and line, safe next steps |
| `Is it safe to npm install this repo?` | Same, plus `--online` (with your OK) to check scoped packages exist on npm |
| `I already ran npm install on a suspicious project. What do I do?` | Incident steps: disconnect, rotate passwords, sessions, keys and tokens from a clean device |
| `/owasp-security-audit` or `What can the security skill do?` | The numbered menu of everything the skill does |

## Secure from the start (secure build mode)

| Prompt | What happens |
|:---|:---|
| `We're starting a new Flutter app with Firebase. Set it up securely from day one.` | `secure_start.py` baseline, guard rails added with your OK, threat model drafted, secure defaults (secure storage, rules, App Check) chosen |
| `Set up this Next.js project so security is followed from the start` | Same, with web defaults (headers, CSRF, server-only secrets) and the agent security rules in `AGENTS.md` / `CLAUDE.md` |
| `We use Claude Code, Cursor and Antigravity. Add security rules for each from the start.` | `secure_start.py --write --agents claude,cursor,antigravity`: rules in each tool's native always-on file |
| `What security guard rails is this repo missing?` | `secure_start.py --target .` report only, nothing written |
| `Build the checkout feature and keep it secure` | Agent follows the per-feature definition of done and quick-checks its own changes before calling it done |
| `Draft a threat model for this app` | Fills `templates/threat-model.md` from the code, asks only what it cannot infer |

## Quick checks (static only, about 2 minutes, no installs)

| Prompt | What happens |
|:---|:---|
| `Quick security check of this repo` | Built-in scanner with `--quick`, hits verified by reading the code, short verdict |
| `Is this PR safe to merge from a security point of view?` | Scans only files changed vs the base branch (`--changed origin/main`) |
| `Security check my uncommitted changes before I push` | `--changed` (uncommitted and untracked files) |
| `Quick scan src/auth and src/api for vulnerabilities` | `--paths src/auth src/api` |
| `Did I leak any API keys or secrets in this repo?` | Secret rules plus gitleaks if installed; values are masked in the reply |

## Full audits

| Prompt | What happens |
|:---|:---|
| `Audit this project for security issues` | All 6 steps with the live tracker dashboard; asks its gate questions in one message |
| `Full OWASP audit, static only, don't install anything` | Skips installs and DAST, still does SCA with tools already present |
| `Audit this repo and write the findings to SECURITY-AUDIT.md` | Same, plus the report saved in the format of `references/report-format.md` |
| `Security review focused on payments and multi-tenancy` | Prioritises business-logic, race-condition and access-control modules |

## Live tracker and PDF

| Prompt | What happens |
|:---|:---|
| `Audit this project` (any audit mode) | Starts the local tracker and gives you its link (`http://127.0.0.1:8765/s/...`) in the first reply |
| `Open the tracker` / `What's the tracker link?` | `audit_tracker_cli.py start` again: reuses the running board and prints the same link |
| `Generate the PDF` | Finalizes the session if the register is done, then points you to **Generate PDF** on the board (saved under `.security-skill/tracker/`) |
| `Audit this Flutter app` | Mobile board: the 20 mobile controls, with the ones your app doesn't use (iOS, deep links, in-app purchases...) hidden and N/A in the sheet row |
| `Use the web controls for this board` | `start --new-session --profile web` |
| `Copy the sheet row` | The 19 control values, tab-separated, ready to paste into your tracking sheet |
| `Resume the audit session` / `Retest F-3` | `start --mode follow-up` resumes the same board; retested findings flip to Fixed or stay Open |
| `Start a fresh audit board` | `start --new-session` |
| `Stop the tracker` | `audit_tracker_cli.py stop` (the session stays on disk) |
| `Full audit, headless, --no-tracker` | No server; progress checklist in chat instead (also `SECURITY_SKILL_NO_TRACKER=1` in CI) |

## Focused reviews

| Prompt | Module used |
|:---|:---|
| `Check every API route for IDOR / broken object level authorization` | `access-control-review.md` (endpoint inventory + owner checks) |
| `Review our LangChain agent for prompt injection and excessive agency` | `ai-llm-rag.md` (LLM01, LLM06, LLM10) |
| `Are our Supabase RLS policies safe?` | `baas-mobile.md` Module 9 |
| `Harden our Dockerfile and GitHub Actions workflows` | `infra-cloud-cicd.md` + `DOCKER-*` / `GHA-*` rules |
| `Check our dependencies for known CVEs` | Step 4 (osv-scanner / npm audit / pip-audit …) |

## Dynamic testing (only on systems you own)

| Prompt | What happens |
|:---|:---|
| `Run a passive ZAP baseline against http://localhost:3000` | `zap_web_scan.py --mode baseline` |
| `Scan our staging API from http://localhost:8000/openapi.json. I authorize active testing` | `--mode api --confirm-authorized` |

## CI and tooling

| Prompt | What happens |
|:---|:---|
| `Add a GitHub Actions job that uploads this skill's scanner results to code scanning` | SARIF workflow using `--format sarif` |
| `Fail CI on new High findings but accept the current ones` | `--write-baseline` once, then `--fail-on high` |
| `I reviewed finding INJ-02 in build.py, it's a false positive. Suppress it` | Adds `# security-skill: ignore[INJ-02]` with a reason |

## Try it on the demo app

```bash
cp -r tests/fixtures/vulnerable-flask-app /tmp/vuln-demo && mv /tmp/vuln-demo/app.py.demo /tmp/vuln-demo/app.py
python scripts/loophole_scanner.py --target /tmp/vuln-demo
```
Then open `/tmp/vuln-demo` in your agent, ask `Audit this project`, and compare with [sample-report.md](./sample-report.md).
The manual-review finding (F-2, IDOR) is the one the scanner can't find on its own.
