# Report Format

Use this structure for the final findings register so humans can read it and tools can parse it.

## 1. Machine-readable finding schema

`scripts/loophole_scanner.py --format json` emits this shape (schema_version `1.0`). Use the same fields when you
add findings from manual review or other tools, so every finding in the register has one shape.

```json
{
  "schema_version": "1.0",
  "tool": {"name": "owasp-security-audit-skill/loophole_scanner", "version": "2.0.0"},
  "target": "/path/to/project",
  "summary": {"total": 3, "critical": 1, "high": 1, "medium": 1, "low": 0,
              "suppressed_inline": 0, "suppressed_baseline": 0},
  "findings": [
    {
      "rule_id": "INJ-01",
      "title": "SQL built with string interpolation / raw unsafe query",
      "severity": "High",
      "confidence": "medium",
      "cwe": "CWE-89",
      "owasp": ["A05:2025"],
      "module": "1.2.2 / 6A.1 SQLi",
      "file": "src/users/repo.py",
      "line": 42,
      "snippet": "cur.execute(f\"SELECT * FROM users WHERE id={uid}\")",
      "remediation": "Use parameterized queries ...",
      "context": "code",
      "fingerprint": "3f9c0d1e2a4b5c6d7e8f9a0b"
    }
  ]
}
```

| Field | Notes |
|:---|:---|
| `rule_id` | Scanner rule id, or `MANUAL-<n>` for findings from code review, or `<tool>:<id>` (e.g. `semgrep:python.lang.security...`, `osv:GHSA-xxxx`) |
| `severity` | `Critical` / `High` / `Medium` / `Low`, per [severity-rubric.md](./severity-rubric.md) |
| `confidence` | `high` / `medium` / `low` |
| `owasp` | Any of Top 10:2025 (`A01:2025`...), API Top 10:2023 (`API1:2023`...), LLM Top 10:2025 (`LLM01:2025`...). See [owasp-mapping.md](./owasp-mapping.md) |
| `context` | `code` or `non-production` (tests, examples, docs) |
| `snippet` | Secrets are masked. Never put a full secret here |
| `fingerprint` | Stable id (independent of line number), used by `--baseline` |

Other outputs:
- `--format sarif --output results.sarif`: SARIF 2.1.0 for GitHub code scanning (`github/codeql-action/upload-sarif`).
- `--fail-on high`: exit code 1 if anything at or above High remains (for CI gates).
- `--write-baseline .security-skill-baseline.json`: accept current findings; later scans show only new ones.
- Inline suppression after review: `# security-skill: ignore[RULE-ID]` on the line or the line above.
- Whole-file skip for intentionally vulnerable fixtures: `# security-skill: ignore-file` in the first 5 lines.

## 2. Human report template

```markdown
# Security Audit: <project>

**Verdict:** Not approved | Approved with accepted risks | Approved
**Scope:** <stack>, <commit / branch>, <date>
**Scans run:** loophole_scanner · gitleaks dir + git · osv-scanner (3 lockfiles: `package-lock.json`,
`functions/package-lock.json`, `pubspec.lock`) · DAST skipped (no staging URL) · manual review of auth and data access
**Findings:** 7 confirmed · 5 downgraded or dismissed (listed below) · 2 need review
**Release:** Not ready: fix F-1 and F-2 first.

| Critical | High | Medium | Low | Needs review |
|:---:|:---:|:---:|:---:|:---:|
| 1 | 2 | 3 | 1 | 4 |

## Findings

### [CRITICAL] F-1: SQL injection in user lookup
- **Where:** `src/users/repo.py:42`
- **Category:** A05:2025 Injection · CWE-89 · Confidence: high
- **Evidence:** `id` comes from `GET /users/:id` (`routes.py:17`) and is interpolated into the query.
- **Impact:** Unauthenticated read of the whole `users` table, including password hashes.
- **Fix:**
  ```python
  cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
  ```
- **Reference:** OWASP SQL Injection Prevention Cheat Sheet

(... one block per finding, Critical → Low ...)

## Dependencies

| Package | Installed | Fixed in (verified) | Advisory | Class | Evidence |
|:---|:---|:---|:---|:---|:---|
| http-client-lib | 1.4.0 | 1.4.2 | GHSA-xxxx | Reachable sink | `functions/api.js:30` sends request JSON through it |
| protobuf-lib | 7.2.4 | 7.2.5 | GHSA-xxxx | Loaded | pulled in by the server SDK at startup; input does not reach it |
| llm-framework | 0.1.0 | 0.3.0 | GHSA-xxxx | Installed, unused | in `package.json`, never imported |
| lint-plugin | 2.0.0 | 2.1.0 | GHSA-xxxx | Dev toolchain | lint only |

(Package names and versions above are placeholders.)

## Downgraded or dismissed
- `SEC-06` `lib/firebase_options.dart:12`: Firebase web API key, a public identifier. No service-account JSON in
  the client; Firestore rules reviewed (8.1). Informational: restrict the key in the GCP console.

## Attack chains
1. F-3 permissive CORS + F-5 missing CSRF token → cross-site account takeover.

## Needs review (low confidence)
- `LOOP-03` `worker.py:88`: `while True` with no visible exit; confirm the task is cancelled on shutdown.

## Not covered
- DAST not run (no running instance). Mobile binaries not analysed.

## Next checks
1. Fix F-1 and the same unparameterized query in 2 other repositories (`src/orders/repo.py:18`, `src/admin/repo.py:51`)
2. Retest F-2 once the leaked key is rotated
3. DAST baseline against staging, when a URL is available
Reply 1, 2, 3 or "all".
```

Rules for the register:
- One finding per root cause; list extra locations under it instead of repeating the finding.
- Every Critical/High has evidence (the input path), not only the matched line.
- Fixes are concrete code or config for this project, not generic advice.
- Mask secrets (first 4 and last 2 characters at most) and say whether the secret must be rotated. A secret the
  user pasted in chat is shown by its last 4 characters only.
- Report only numbers you counted: scans actually run (with the lockfiles or URLs each covered), findings
  confirmed, findings downgraded or dismissed, and the release line. Do not report a "controls reviewed" count or
  any other number you did not count.
- Every dependency row has a reachability class, and every "fixed in" version was checked to exist.
- Every Critical / High lists the variants searched for (where you looked, what you found), and the register ends
  with **Next checks**.
- Commands in the fix (deploy, rules tests, secret binding) use project ids and names copied from the repo's
  config, not typed from memory.

## 3. Quick check reply

For a quick check, reply in chat with this shorter form instead of the full register:

```markdown
**Quick security check: `src/auth/` (12 files changed vs origin/main)**
**Verdict:** Not approved: 1 High to fix before merging.

1. **[HIGH] IDOR on invoice download**: `src/routes/invoices.ts:41`
   `Invoice.findById(req.params.id)` has no owner filter, so any logged-in user can download any invoice
   (A01:2025 · API1:2023 · CWE-639).
   Fix: `Invoice.findOne({ _id: req.params.id, userId: req.user.id })`
2. **[MEDIUM] Session cookie not Secure**: `src/session.ts:9` (COOKIE-01). Fix: `secure: process.env.NODE_ENV === "production"`.

Dismissed as false positives: `INJ-03` in `scripts/build.js:12` (constant string).
Not covered: dependency CVEs, dynamic testing. Ask for a full audit to include them.

Next checks: 1. same missing owner filter in `invoices.ts:58` and `receipts.ts:22`: fix all three · 2. dependency scan.
Reply 1, 2 or "all".
```

## 4. Live tracker session

`scripts/audit_tracker_cli.py start` creates one session per audit in `<project>/.security-skill/tracker/`
(git-ignored by its own `.gitignore`). The agent appends events with `scripts/tracker_emit.py`; the dashboard,
sheet row and PDF are all derived from them.

| File | Contents |
|:---|:---|
| `<session_id>.json` | `base` snapshot, append-only `events` log, current `snapshot` |
| `current.json` | active session id, server host / port / pid, dashboard URL (no secrets) |
| `session.env` | `TRACKER_WRITE_KEY` for the active session (mode 0600; never served, never in the URL) |
| `<session_id>-report.pdf` | the last PDF export |

Events (`POST /api/s/<id>/events` with header `X-Tracker-Write-Key`; one object or a list of up to 100):

| Type | `data` fields |
|:---|:---|
| `session.started` | `mode` (`quick` / `full` / `follow-up` / `dast`), `branch`, `commit` |
| `step.updated` | `id` (`1`–`6`), `status` (`pending` / `running` / `done` / `skipped`), `note` |
| `gate.updated` | `id` (`tools_install` / `network_sca` / `dast_url` / `code_edits`), `status` (`pending` / `approved` / `declined` / `done`), `note` |
| `control.updated` | `id` (id or label), `value`, `finding_ids` (list), `reason` |
| `finding.upserted` | `id` (`F-1`...), `severity`, `title`, `status` (`open` / `fixed` / `dismissed` / `needs_review`), `where`, `evidence`, `fix`, `reason`, `rule_id`, `owasp`, `cwe`, `confidence`, `control` |
| `scan.recorded` | `tool`, `summary` (one row per tool; a re-run replaces it) |
| `session.finalized` | `verdict` (`Not approved` / `Approved with accepted risks` / `Approved`), `report_path` (also `POST /api/s/<id>/finalize`) |

The snapshot also carries `control_set` (`web`, `mobile` or `custom`), `stack` (detected `features` and a
one-line `summary`) and, per control, `applies` (false when outside the stack) and `hint` (for example
"Supabase RLS" on Backend Rules).

Rules: findings are upserted by `id`; text is cut to one line and secret-looking strings are masked on arrival;
after `session.finalized` the steps and gates are frozen (HTTP 409) but findings, controls and the verdict can
still change for follow-up retests. Read endpoints: `GET /s/<id>` (dashboard), `/api/s/<id>` (snapshot JSON),
`/api/s/<id>/events` (Server-Sent Events, one `snapshot` event per change), `/api/s/<id>/sheet-row`
(`?header=1` adds the label row), `/api/s/<id>/report` (print HTML) and `/api/s/<id>/pdf`.

### Sheet row contract

`/api/s/<id>/sheet-row` and the **Copy sheet row** button return the controls' effective values, tab-separated,
in sheet order. `start` picks the control set from the detected stack (`--profile web|mobile` to force it): the
**web** set has 19 columns (columns D to V of the team's "Apps Security" sheet), the **mobile** set 20. Each value
is one of `Critical | High | Medium | Low | Fixed | Pending review | N/A`. Controls outside the detected stack
are `N/A` in the row and hidden on the board.
The effective value is the worst severity among the control's open linked findings (or its own rating, if
worse); `Fixed` once every linked finding is closed and at least one was fixed; otherwise the rating the agent set.

Web set (19):

| # | Label | Id |
|---:|:---|:---|
| 1 | Security Rules | `security_rules` |
| 2 | Storage Access | `storage_access` |
| 3 | API Keys | `api_keys` |
| 4 | Authentication & MFA | `authentication` |
| 5 | Access Control (Roles / IDOR) | `access_control` |
| 6 | Session & JWT Handling | `session_jwt` |
| 7 | Input Validation (SQLi / XSS / Injection) | `input_validation` |
| 8 | CSRF Protection | `csrf` |
| 9 | Security Headers (CSP, HSTS, X-Frame) | `security_headers` |
| 10 | HTTPS / TLS Config | `transport_tls` |
| 11 | CORS Policy | `cors` |
| 12 | Rate Limiting & Brute Force | `rate_limiting` |
| 13 | Secrets in Env (no .env / keys in frontend) | `secrets` |
| 14 | Password Hashing & Crypto | `crypto` |
| 15 | File Upload Security | `file_uploads` |
| 16 | SSRF Protection | `ssrf` |
| 17 | Security Misconfig (debug mode, default creds) | `misconfig` |
| 18 | Dependency Vulnerabilities (npm audit) | `dependencies` |
| 19 | Error Handling, Logging & Monitoring | `error_logging` |

Mobile set (20), for Flutter, React Native and native Android / iOS apps. "N/A when" is the stack check that
marks a control out of scope at start:

| # | Label | Id | N/A when |
|---:|:---|:---|:---|
| 1 | Secure Storage (no secrets in SharedPrefs) | `secure_storage` |  |
| 2 | Hardcoded API Keys / Secrets | `hardcoded_secrets` |  |
| 3 | Code Obfuscation (--obfuscate) | `obfuscation` |  |
| 4 | Release Build (debug flags off) | `release_build` |  |
| 5 | SSL / Certificate Pinning | `cert_pinning` |  |
| 6 | HTTPS Only (no cleartext traffic) | `https_only` |  |
| 7 | Auth & Token Handling | `auth_tokens` |  |
| 8 | Backend Rules (Firebase / Supabase RLS) | `backend_rules` | no Firebase or Supabase |
| 9 | Firebase App Check / API Abuse | `app_check` | no Firebase or Supabase |
| 10 | Input Validation & WebView Security | `input_webview` |  |
| 11 | Platform Channel Security | `platform_channels` | no MethodChannel / EventChannel code, or not Flutter |
| 12 | Root / Jailbreak & Tamper Detection | `tamper_detection` |  |
| 13 | Android Manifest (exported, backup, debuggable) | `android_manifest` | no Android target |
| 14 | iOS ATS & Info.plist | `ios_ats` | no iOS target |
| 15 | App Permissions (least privilege) | `permissions` |  |
| 16 | Sensitive Data in Logs | `sensitive_logs` |  |
| 17 | Deep Link Validation | `deep_links` | no URL schemes, app links or link packages |
| 18 | Screenshot / Clipboard Protection | `screen_protection` |  |
| 19 | Dependency Vulnerabilities (pub outdated) | `dependencies` |  |
| 20 | Server-side Purchase / Payment Validation | `purchase_validation` | no in-app purchase or payment SDK |

A finding with a `rule_id` and no `control` is linked to a control by this map (exact id, then tool prefix such as
`osv`, then rule family such as `INJ`); see `RULE_CONTROLS` in `scripts/audit_tracker/schema.py`:

| Rule | Web control | Mobile control |
|:---|:---|:---|
| `SEC-01` | secrets | hardcoded_secrets |
| `SEC-06` | api_keys | hardcoded_secrets |
| `SEC-05` | session_jwt | auth_tokens |
| `JWT-01` | session_jwt | auth_tokens |
| `TLS-01` | transport_tls | cert_pinning |
| `CORS-01` | cors | app_check |
| `DBG-01` | misconfig | release_build |
| `COOKIE-01` | session_jwt | auth_tokens |
| `INJ-01` | input_validation | input_webview |
| `XSS-01` | input_validation | input_webview |
| `CRYPTO-01` | crypto | auth_tokens |
| `CRYPTO-02` | crypto | secure_storage |
| `BAAS-01` | security_rules | backend_rules |
| `MOB-01` | transport_tls | https_only |
| `MOB-02` | misconfig | android_manifest |
| `MOB-03` | misconfig | android_manifest |
| `MOB-04` | storage_access | secure_storage |
| `MOB-05` | secrets | hardcoded_secrets |
| `MOB-06` | transport_tls | ios_ats |
| `WEB-01` | session_jwt | secure_storage |
| `WEB-02` | secrets | hardcoded_secrets |
| `SSRF-01` | ssrf | app_check |
| `GIT-01` | secrets | hardcoded_secrets |
| `osv:…` | dependencies | dependencies |
| `gitleaks:…` | secrets | hardcoded_secrets |

`tracker_emit.py import-scan --file scan.json` adds every hit from `loophole_scanner.py --format json` as a finding
with status `needs_review` and id `S-<fingerprint>` (a re-import updates, never duplicates), linked by this map.
Needs-review findings do not change a control's value until the agent confirms or dismisses them.

A team whose sheet uses other columns passes them at start: `start --controls controls.json`, where the file is a
JSON list of labels (`["Security Rules", ...]`) or `[{"id": "...", "label": "..."}]` entries, in sheet order.

### PDF sections

The PDF follows the human report template above: title and scope line (branch, commit, mode, dates), verdict,
summary counts, audit pipeline, controls table, findings Critical → Low (where, category, CWE, rule, evidence,
reason, fix), downgraded or dismissed, scans run, and not covered (skipped or unfinished steps, declined gates).
Secrets are masked again at render time. The PDF is written to `.security-skill/tracker/<id>-report.pdf` and
downloaded from the board; it is never sent anywhere.
