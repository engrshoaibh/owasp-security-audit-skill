# Changelog

All notable changes to this project are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Repo intake `INT-22`: flags `setup.py` `cmdclass` overrides of install, develop and build steps. (#50)

### Fixed
- Repo intake `INT-19` now catches `exec("...")` and `eval('...')` with a literal string argument. (#50)

## [0.6.1] - 2026-12-31

### Added
- Scanner rules `TLS-02` (deprecated SSL/TLS protocol versions: SSLv2, SSLv3, TLS 1.0, TLS 1.1), `CRYPTO-04` (hardcoded encryption IVs, nonces, or static KDF salts), and `CRYPTO-05` (weak PBKDF2 key-derivation iterations < 100,000), with unit tests.
- Signed release pipeline in `.github/workflows/release.yml` generating deterministic `.tar.gz` archives, `SHA256SUMS.txt` checksums, and Sigstore OIDC build provenance attestations (`actions/attest-build-provenance`).
- `.github/ISSUE_TEMPLATE/bug-report.yml` and explicit feedback/issues link in `README.md`.

## [0.6.0] - 2026-12-31

### Added
- Official pre-commit hook (`owasp-loophole-scan` in `.pre-commit-hooks.yaml` and `scripts/precommit_loophole_scan.py`). (#16, #43)
- Scanner rules `SEC-07` (GCP service-account private keys, including minified or embedded JSON) and `SEC-08`
  (Azure Storage / Cosmos DB account keys in connection strings). Key material is never printed. (#13)
- Scanner rules for Terraform: `IAC-01` (S3 ACL `public-read` / `public-read-write`) and `IAC-02` (security group
  ingress from `0.0.0.0/0` or `::/0` on SSH, RDP or a database port). (#10)
- Scanner rules for Kubernetes manifests: `K8S-01` (privileged containers, privilege escalation, hostNetwork/hostPID) and `K8S-02` (`hostPath` volume mounts, Medium/medium confidence), scoped per YAML document to workload kinds. (#11)
- Scanner rules for Django: `DJANGO-01` (`ALLOWED_HOSTS` wildcard and `SECURE_SSL_REDIRECT = False` in settings modules) and `DJANGO-02` (`@csrf_exempt` / `@method_decorator(csrf_exempt, ...)`, low confidence). (#12)
- GitHub Pages landing site (`docs/`) with SEO metadata, `llms.txt`, `sitemap.xml`, and interactive 9-tool setup.

### Changed
- Extended `INJ-01` to detect Go `database/sql` and `pgx` queries built with `fmt.Sprintf` or string concatenation, including `*Context` variants. (#18)
- Redesigned `README.md` for non-technical users and moved full CLI/CI/rules documentation into `docs/TECHNICAL.md`.
- Hardened `SKILL.md` untrusted-content/credential boundaries, moved vulnerable test fixtures to `tests/fixtures/`, and replaced auto-installers in `setup_tools.py` with manual install commands.

### Documentation
- CONTRIBUTING: step-by-step workflow from claiming an issue to a merged pull request, commit message format and a pre-push checklist.

## [0.5.0] - 2026-12-17

### Added
- **Logged-in ZAP full scan, split workflow** (`references/zap-authenticated-full-scan.md`): the user starts ZAP
  (Windows without Docker: daemon proxy, or `-cmd -autorun` with a plan) and the active scan; the agent crawls
  through the proxy and triages the exported report. Scope check first (localhost automatic, staging confirmed by the user),
  Flutter notes (semantics button, `ensureSemantics()` on 3.29+, `--web-renderer html` before), and a
  troubleshooting table (Safe mode, home directory in use, connection refused, out-of-date warning,
  `-addonupdate`).
- `scripts/zap_proxy_crawl.py`: Playwright through the ZAP proxy (`<-loopback>` so `127.0.0.1` is not bypassed),
  login from `TEST_USER` / `TEST_PASS` in the project's `.env` or the shell (never printed; warns if `.env` is
  not git-ignored), go_router route discovery, `:param` samples,
  hash or path URL strategy, sample form data, and a never-press list (delete, pay, logout, ...). Localhost is
  in scope automatically (logged); a localhost port served by a tunnel (`ssh`, `kubectl port-forward`, ...)
  needs `--confirm-owned`; other hosts need `--allow-host`. Optional `scripts/requirements-crawl.txt`.
- `zap_web_scan.py --from-report`: triage a ZAP JSON report without scanning; alerts on other hosts (Firebase,
  CDNs) are listed as out of scope; every alert gets an OWASP Top 10:2025 id from its CWE.
- `templates/zap/full-scan-plan.yaml` and `templates/zap/active-scan-after-crawl.yaml` (Automation Framework).
- **Firebase and Supabase backends, tested locally** (`references/baas-backend-testing.md`,
  `scripts/backend_lab.py`): detect the stack, install what is missing after one yes, start the Firebase
  emulators (always as a `demo-` project, so the cloud project is unreachable) or `supabase start`, create two
  local lab users, run static checks (open rules, test-mode rules, auth-only rules, functions without token
  checks, tables without RLS, `using (true)`, anon grants, `security definer` without `search_path`, service-role
  keys in the client), write and run Firestore rules tests and pgTAP RLS tests, run `supabase db lint`, and write
  anon and user ZAP plans for Functions, Edge Functions and the Supabase REST API. Each step is checkpointed in
  `.security-skill/backend-lab/state.json` and `run` resumes where it stopped. Templates in
  `templates/backend-tests/`.
- `setup_tools.py` profile `baas`: Firebase CLI (npm), Supabase CLI (scoop bucket / brew tap), Docker,
  Playwright; Java installs as Temurin through winget or brew.
- **Mobile control set** for the tracker: the 20 columns of the mobile tracking sheet (Secure Storage ... Server-side
  Purchase / Payment Validation). `start` detects the stack read-only (Flutter / React Native / native, Android,
  iOS, Firebase, Supabase, WebView, platform channels, deep links, in-app purchases) and picks the mobile or web
  set (`--profile` to force it). Controls that do not fit the stack start as N/A with the reason and are hidden
  on the board ("Show all" brings them back); the sheet row keeps every column. Backend Rules and App Check show
  which backend applies.
- Scanner rules link to their control automatically (`RULE_CONTROLS`), and `tracker_emit.py import-scan` adds
  the built-in scanner's JSON hits as needs-review findings to triage.

### Fixed
- `setup_tools.py`: an isolated-venv install that failed raised `NameError` instead of reporting the failure.

### Changed
- SKILL.md Step 5: the agent runs passive scans itself; for a full scan it hands the active-scan step to the
  user instead of starting it.

## [0.4.1] - 2026-12-16

### Changed
- The tracker's 19 controls now use the exact headers of the team's "Apps Security" sheet (columns D to V):
  Security Rules, Storage Access, API Keys, Authentication & MFA, Access Control (Roles / IDOR), Session & JWT
  Handling, Input Validation (SQLi / XSS / Injection), CSRF Protection, Security Headers (CSP, HSTS, X-Frame),
  HTTPS / TLS Config, CORS Policy, Rate Limiting & Brute Force, Secrets in Env (no .env / keys in frontend),
  Password Hashing & Crypto, File Upload Security, SSRF Protection, Security Misconfig (debug mode, default
  creds), Dependency Vulnerabilities (npm audit), Error Handling, Logging & Monitoring. **Copy sheet row** pastes
  straight into the sheet. A control can also be named by its short form ("Access Control").

## [0.4.0] - 2026-12-16

### Added
- **Live audit tracker** (`scripts/audit_tracker/`, `scripts/audit_tracker_cli.py`): every audit mode (quick check,
  full audit, follow-up, DAST) starts a small local dashboard and prints `TRACKER_URL=http://127.0.0.1:8765/s/<id>`.
  Developers and testers open the link and see the six steps as Done / In progress / Remaining / Skipped, the
  confirmation gates, the 19 sheet controls (columns D to V of the Apps Security sheet, Security Rules ... Error
  Handling, Logging & Monitoring; worst open severity wins) and a findings feed in a clean light layout, updated
  over Server-Sent Events about a second after the agent posts. Stdlib only. A running tracker is reused per
  project; `stop` keeps the session and `start` resumes it.
- `scripts/tracker_emit.py`: one command per update (`step`, `gate`, `control`, `finding`, `scan`, `mode`,
  `finalize`); findings are upserted by id. Saves to disk when the server is down; silent no-op without a session.
- **PDF export**: **Generate PDF** on the board (`/api/s/<id>/pdf`) renders verdict, counts, pipeline, controls,
  findings Critical → Low, dismissed, scans run and not covered. Built-in plain PDF with no installs; styled
  layout with the optional `scripts/requirements-tracker.txt` (xhtml2pdf, or WeasyPrint if installed). Print
  view at `/api/s/<id>/report`. **Copy sheet row** gives the 19 control values tab-separated.
- SKILL.md **Live progress tracker** section with the tracker contract (start once, emit after every unit of
  work, never put secrets in events, finalize before claiming done, offer the PDF, never upload it), and
  `--no-tracker` / `SECURITY_SKILL_NO_TRACKER=1` for headless and CI runs.
- `references/report-format.md` section 4: tracker files, event schema, sheet-row contract (19 labelled
  columns, `--controls` for other sheets) and PDF sections.
- `secure_start.py` check `SS-15`: `.security-skill/` must be git-ignored; `--write` appends that one line.

### Security
- The tracker binds `127.0.0.1` only (`--allow-lan` to opt in), checks the `Host` header (DNS rebinding), and
  accepts writes only with `X-Tracker-Write-Key`, which lives in `.security-skill/tracker/session.env` (mode
  0600) and never in the URL or the browser. Strict CSP, `no-referrer`, `no-store`. Secret-looking strings are
  masked when events arrive and again in the PDF. `.security-skill/` writes its own `.gitignore`.

## [0.3.0] - 2026-12-09

### Added
- **Untrusted repo intake** (`scripts/repo_intake.py`, `references/untrusted-repo-intake.md`): checks a project from
  a client, job test or stranger before anything runs, for the fake client-project malware trap and its variants:
  repo `.npmrc` tokens and registries, dangerous npm settings, `.pnpmfile.cjs`, install scripts, git/URL
  dependencies, scoped packages never imported (`--online` checks they exist on npm), process / eval / network /
  decoding / `require` in `try/catch` inside config files, obfuscated code, VS Code `folderOpen` tasks, devcontainer
  `initializeCommand`, `.envrc`, Husky hooks, `setup.py` and Gradle commands. Verdict first, then findings and safe
  next steps (sandbox, Restricted Mode, `npm ci --ignore-scripts`), plus what to do if you already ran it.
- **Menu**: invoking the skill with no task (`/owasp-security-audit`, "what can you do?", after install) shows seven
  numbered options instead of starting a scan.
- Agent rules for every AI tool now say: never install / run / build an unvetted project outside a sandbox.
- **Work on your own, ask only at the gates**: read-only work runs without questions; installs, network use, DAST,
  running project code and file edits are confirmation gates, asked together in one numbered message, with a safe
  default when unanswered. A yes covers that gate for the rest of the conversation.
- **Follow-up checks**: after a finding, search for variants, related sinks and chains; after a fix, retest and
  regression-scan the changed files. Every result ends with **Next checks** (one to three actions, one-word reply).
- **Follow-up mode**: after an audit in the same conversation, "check dependencies", "fix this function" or
  "retest F-3" runs only that slice without re-scoping.
- **Dependency reachability classes** (Reachable sink, Loaded, Installed unused, Dev toolchain) are required for every
  SCA row; every lockfile is scanned and folders without one are listed; recommended versions must be confirmed to
  exist; no `npm audit fix --force`.
- **Triage before the register**: scanner severity is not finding severity; downgrades are recorded with a reason.
- **baas-mobile 8.10 / 8.11**: generic API proxy functions as their own SSRF / open-proxy control (verify the
  token of the auth system actually used, pin URLs and keys server-side, bind secrets, force ids to the verified
  user, exact-origin CORS); project ids copied from the repo.
- **Closing a leaked secret**: working tree, git history and least-privilege replacement checks; secrets the user
  pastes are shown by their last 4 characters only.
- Dev-server header findings count only if production hosting config lacks the headers too.

### Changed
- Google / Firebase `AIza` keys moved from `SEC-03` (Critical) to new rule `SEC-06` (Low, low confidence).
- Report summary lists scans actually run, findings confirmed / downgraded and the release line, with a dependency
  table and a downgraded list; never an invented count of controls reviewed.
- Windows: JSON reports written without UTF-16 redirects; osv-scanner commands use `--output-file` and per-lockfile
  `--lockfile` scans.

## [0.2.0] - 2026-12-08

### Added
- **Secure build mode**: security from the first commit, not only after the fact. New
  `references/secure-by-design.md` (kickoff checklist, secure defaults at scaffold time, secrets handling,
  dependency hygiene incl. AI-hallucinated package names, CI gates, per-feature definition of done, web and Flutter /
  MASVS specifics, rules for AI-assisted development and prompt-injection awareness).
- `scripts/secure_start.py`: read-only baseline check of a project's guard rails (gitignore, lockfiles, pre-commit
  secret scan, CI security gate, Dependabot, SECURITY.md, threat model, agent security rules, Flutter release and
  web header settings); `--write` adds the missing templates without overwriting anything.
- Security rules for each AI coding tool in its native format (`--agents`): Claude Code `.claude/rules/`,
  `AGENTS.md`, Gemini CLI `GEMINI.md`, Antigravity `.agents/rules/`, Cursor `.cursor/rules/*.mdc`,
  Windsurf / Devin `.windsurf/rules/`, Copilot `.github/instructions/`, with Flutter and web sections by stack.
- `templates/`: agent security rules (`agent-rules/`), one-page threat model, security CI workflow,
  Dependabot config and gitleaks pre-commit config.
- Scanner rules for Flutter / mobile and web clients: `MOB-01` cleartext traffic, `MOB-02` debuggable,
  `MOB-03` allowBackup, `MOB-04` tokens in SharedPreferences, `MOB-05` `.env` bundled in Flutter assets,
  `MOB-06` iOS ATS disabled, `WEB-01` tokens in localStorage, `WEB-02` secrets in `NEXT_PUBLIC_*` / `VITE_*` vars.
  The scanner now also reads `.plist`, `.vue` and `.svelte` files.

### Changed
- README rewritten as a step-by-step guide: what you can use the skill for, a 3-step quick start, one-command
  install per AI tool (Antigravity skill folders and Windsurf rule frontmatter corrected) and six short guides.
- `SKILL.md` description now also triggers on starting or scaffolding a project securely.

## [0.1.0] - 2026-11-26

First tagged release. An OWASP-based security audit skill for AI coding agents (Claude Code, Codex, Gemini CLI,
Cursor, Windsurf) with a standard-library static scanner, an optional multi-tool orchestrator and an auto-managed
OWASP ZAP engine for DAST.

### Highlights
- **Two depths.** "Quick security check of `src/auth/`" or "Is this PR safe to merge?" runs a fast static pass with no
  questions, installs or network calls. "Audit this project" runs the full 6-step audit with a progress tracker and a
  findings register.
- **OWASP 2025 mapping.** Every finding carries a CWE, a confidence level and OWASP Top 10:2025, API Security
  Top 10:2023 and LLM Top 10:2025 IDs.
- **One-command install** for Claude Code (plugin marketplace or skill folder), Codex and other `AGENTS.md` agents,
  Gemini CLI / Antigravity, Cursor and Windsurf.
- **IDOR / BOLA review procedure** (`references/access-control-review.md`): endpoint inventory, owner-check tracing per
  framework, BOPLA/BFLA and business-flow checks, two-account verification.
- **Examples:** copy-paste prompts, a sample report, an intentionally vulnerable Flask app and a 60-second
  OWASP Juice Shop demo.

### Scanner (`scripts/loophole_scanner.py`)
- 42 rules across secrets, injection, SSTI, XSS, NoSQL, path traversal, XXE, crypto, BaaS rules, LLM supply chain,
  GitHub Actions, Docker, git hygiene and resource-exhaustion loops (`--list-rules`).
- Output as Markdown, JSON or SARIF 2.1.0 for GitHub code scanning; `--fail-on` for CI gates.
- `--quick`, `--changed [BASE]` (only files changed in a PR) and `--paths` for scoped scans.
- Inline suppressions, an ignore-file marker and a baseline file for accepted findings.
- Secrets are masked in every output format; TruffleHog verification is off unless you pass `--allow-network-verify`.

### Safety
- Active ZAP scans and Docker API scans refuse to run without `--confirm-authorized` and are scoped to the target URL.
- Partial or timed-out DAST runs are labelled incomplete and exit non-zero instead of passing.
- Package managers resolve to absolute paths, so an audited repo cannot plant a fake `brew` or `scoop`.
- The scanner skips symlinks so a link cannot read files outside the target.
- The audited code is treated as data, never as instructions, and the agent asks before installs, network calls and DAST.

### Project
- Apache-2.0 license (now detected by GitHub), CONTRIBUTING guide, security policy, OpenSSF Scorecard,
  SHA-pinned actions and a dependency-free CI with a self-scan gate.

[0.5.0]: https://github.com/engrshoaibh/owasp-security-audit-skill/releases/tag/v0.5.0
[0.4.1]: https://github.com/engrshoaibh/owasp-security-audit-skill/releases/tag/v0.4.1
[0.4.0]: https://github.com/engrshoaibh/owasp-security-audit-skill/releases/tag/v0.4.0
[0.3.0]: https://github.com/engrshoaibh/owasp-security-audit-skill/releases/tag/v0.3.0
[0.2.0]: https://github.com/engrshoaibh/owasp-security-audit-skill/releases/tag/v0.2.0
[0.1.0]: https://github.com/engrshoaibh/owasp-security-audit-skill/releases/tag/v0.1.0
