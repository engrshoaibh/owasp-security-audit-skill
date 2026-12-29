# Testing a Firebase or Supabase Backend Locally

A Flutter or web app that uses the Firebase SDK or supabase-js / supabase_flutter has no backend URL of its own
to scan: the "backend" is Google's or Supabase's servers plus your **rules, policies and functions**. Scanning
the cloud project is out of scope (it is shared infrastructure, and it is production). So the skill runs **the
same backend on the user's machine** and tests that:

| Backend part | Where the bug lives | How it is tested here |
|:---|:---|:---|
| Firestore / Storage data | Security Rules | `@firebase/rules-unit-testing` against the Firestore emulator: signed-out, other user, owner |
| Supabase tables | RLS policies, grants | pgTAP tests (`supabase test db`) as anon, user A, user B; static migration checks; `supabase db lint` |
| Cloud Functions / Edge Functions | handler code (auth check, SSRF, injection) | ZAP active scan of the local emulator / Edge Runtime URLs, plus a code review (baas-mobile.md 8.8, 8.10, 9.8) |
| Supabase REST / Auth / Storage APIs | RLS + exposed schemas | ZAP scan of `/rest/v1` (imported from its OpenAPI), `/auth/v1`, `/storage/v1`, `/functions/v1` |
| Console settings | App Check, API key restrictions, email enumeration protection, auth settings | a short manual checklist for the user (below); never changed by the agent |

All of it is driven by one resumable script, `backend_lab.py`. The agent runs it; the user answers two questions
(installs, test files) and starts the active scans in ZAP.

## The flow

```text
detect ─▶ tools ─▶ static ─▶ backend ─▶ accounts ─▶ tests ─▶ scan-prep ─▶ (user) ZAP active scans ─▶ triage
           │                   │                       │
           └ install gate      └ starts emulators /    └ edit gate (writes test files only)
                                 supabase start
```

```bash
python "$SKILL_DIR/scripts/backend_lab.py" run            # does every step it can, stops at a gate and says why
python "$SKILL_DIR/scripts/backend_lab.py" run --install  # after the user said yes to the listed installs
python "$SKILL_DIR/scripts/backend_lab.py" run --write-tests
python "$SKILL_DIR/scripts/backend_lab.py" status         # where it is; what is left
python "$SKILL_DIR/scripts/backend_lab.py" run --from tests   # re-run a step (for example after the crawl)
python "$SKILL_DIR/scripts/backend_lab.py" stop           # stops the emulators / supabase stack
```

Each finished step is saved in `.security-skill/backend-lab/state.json` (git-ignored), so a run that stopped
(a gate, a new terminal after an install, Docker not started yet) **resumes where it stopped**. Exit code 4 means
"blocked": the JSON `steps.<name>.note` says exactly what is needed. Do the gate, then run again.

### Gates (ask once, in one message)

```text
To test the backend locally I need:
1. Install: <the list from the blocked "tools" step, for example firebase-tools (npm), Java 25 (winget),
   Supabase CLI (scoop), Docker Desktop (winget)>. (default: skip, static checks only)
2. Write test files: security-tests/firestore-rules/ and supabase/tests/security_rls.test.sql
   (tests only, no app code). (default: skip)
```

A yes covers the whole lab for this conversation. Starting the emulators or `supabase start` needs no extra
question: it runs on localhost, against a throwaway local copy.

## Step by step: what the script does

**detect.** Reads `firebase.json`, `.firebaserc`, `firestore.rules`, `storage.rules`, the functions folder,
`supabase/config.toml` (or `config.jsonc` from Supabase CLI 3), `supabase/migrations/*.sql` and
`supabase/functions/`. Lists collections, tables, HTTP and callable functions, Edge Functions and ports. If the
Firestore emulator uses port 8080, ZAP must use another one: the script says `zap_port: 8090`.

**tools.** Needs Node/npm, Firebase CLI and Java (Firebase), Supabase CLI and Docker (Supabase), ZAP and
Playwright. Missing ones are listed and installed with `--install` through `setup_tools.py`
(npm / winget / scoop on Windows, brew on macOS). The Firebase CLI raises its Java minimum over time (CLI 16
needs Java 25): if the emulators refuse the installed Java, the lab records the version and asks for the
install again. Docker Desktop needs one sign-out after install; the lab stops and resumes after that. Pass
`--skip-tools zap` when ZAP is installed somewhere that is not on PATH.

**static.** Read-only leads (triage each before it enters the register):
- Firestore / Storage rules: `if true`, test-mode `request.time <` rules, `if request.auth != null` with no
  ownership, `match /{document=**}` with an allow.
- Functions: `onRequest` handlers with no ID-token verification in the file, `onCall` that never reads
  `request.auth`.
- Supabase migrations: tables with no `enable row level security`, `using (true)` / `with check (true)`,
  writes granted to `anon`, `security definer` without `set search_path`, `user_metadata` in policies.
  Comments are ignored.
- Client code: Supabase `service_role` / `sb_secret_` keys (masked).
- Whether the app can talk to the emulators at all (`useFirestoreEmulator` and friends).

**backend.** Firebase: `firebase emulators:start --project demo-<id> --only auth,firestore,functions,storage`
in the background (log in `.security-skill/backend-lab/firebase-emulators.log`). The `demo-` project id means the
emulators can never reach the real cloud project, and `GOOGLE_APPLICATION_CREDENTIALS` is blanked for them.
Supabase: checks Docker (starts Docker Desktop on Windows if needed), runs `supabase start`, reads
`supabase status -o env`. Keys go to `secrets.json` in the lab folder and are never printed.

**accounts.** Creates `lab-user-a@example.test` and `lab-user-b@example.test` with random passwords in the
**local** Auth emulator / local Supabase auth, and writes them to `.security-skill/backend-lab/lab.env` for the
crawler (`zap_proxy_crawl.py --env-file .security-skill/backend-lab/lab.env`). No real account is used.

**tests.** With `--write-tests`:
- Firestore: `security-tests/firestore-rules/rules.test.mjs` (from
  [`templates/backend-tests/firestore-rules.test.mjs`](../templates/backend-tests/firestore-rules.test.mjs)),
  per collection: signed-out cannot read or create; another user cannot read, overwrite, delete or list; owner
  can read (informational). Runs with `node --test` against the emulator. A failing deny test is a finding,
  unless the collection is meant to be public (confirm, then delete that test).
- Supabase: `supabase/tests/security_rls.test.sql` (from
  [`templates/backend-tests/supabase-rls.test.sql`](../templates/backend-tests/supabase-rls.test.sql)), per table:
  RLS enabled; anon reads no rows; user B reads no rows owned by others (`user_id` / `owner_id`). Before running,
  the script inserts one row as user A into each table that accepts an empty insert, so the cross-user tests have
  data. Runs `supabase test db`, then `supabase db lint --schema public`.
- Results land in `test_results` and the `.tap` files in the lab folder.

**scan-prep.** Writes two ZAP Automation Framework plans to the lab folder: `zap-backend-anon.yaml` (no user
token: Supabase anon key only) and `zap-backend-user.yaml` (user A's token). They import the Supabase REST
OpenAPI, seed every Cloud Function and Edge Function URL, add the auth headers with a `replacer` job, run the
active scan on the local backend only, and write JSON + HTML reports to `.security-skill/backend-lab/reports/`.
Tokens last about an hour: run `--from accounts` again right before the user scans.

## After the lab: crawl, scan, triage

1. **The user starts ZAP** on the port the lab printed:
   `zap.bat -daemon -host 127.0.0.1 -port 8090 -config mode=standard -config api.disablekey=true`
2. **Point the app at the local backend (debug only).** This is a project edit, so show the diff first:
   - Firebase (Flutter), behind a flag such as `const bool.fromEnvironment('USE_EMULATORS')`:
     `FirebaseAuth.instance.useAuthEmulator('127.0.0.1', 9099)`,
     `FirebaseFirestore.instance.useFirestoreEmulator('127.0.0.1', 8080)`,
     `FirebaseFunctions.instance.useFunctionsEmulator('127.0.0.1', 5001)`,
     `FirebaseStorage.instance.useStorageEmulator('127.0.0.1', 9199)`.
     Run with `flutter run -d web-server --web-port 8690 --dart-define=USE_EMULATORS=true`.
     The app keeps its real project id; Auth and Firestore emulators accept it, but Functions are served only
     under the `demo-` id, so Functions are scanned through the lab plan rather than through the app.
   - Supabase: read the URL and key from `--dart-define=SUPABASE_URL=http://127.0.0.1:54321` and
     `SUPABASE_ANON_KEY` (the local anon key from `supabase status`).
3. **Crawl** through ZAP as lab user A ([zap-authenticated-full-scan.md](./zap-authenticated-full-scan.md),
   phase 2) with `--env-file .security-skill/backend-lab/lab.env --proxy http://127.0.0.1:<zap port>`. The app's
   Auth, Firestore and Supabase calls now go to 127.0.0.1 and are recorded by ZAP.
4. **The user runs the active scans** (the agent never starts them), for each plan the lab wrote:
   `Invoke-RestMethod "http://127.0.0.1:8090/JSON/automation/action/runPlan/?filePath=<plan path>"`,
   then `planProgress` until done. The app itself is scanned with the plan from zap-authenticated-full-scan.md.
5. **Triage** every report: `zap_web_scan.py --from-report <report.json> --target <local URL>`, then the
   keep / downgrade / drop rules. Re-run `backend_lab.py run --from tests`: after the crawl the tables hold user
   A's data, so the cross-user tests are meaningful.
6. **Register.** Map rules and RLS failures to A01:2025 / API1:2023 (BOLA), anon writes to A01 / A05, missing
   function auth to A07 / API2, open-proxy functions to A01 (SSRF). Each failed test is its own reproducible
   evidence: quote the test name and the rule or policy line.

## What the local lab cannot see: console checks for the user

These live in the cloud console, so the agent lists them for the user and never changes them:

- **Firebase App Check** enforced for Firestore, Storage, Functions (Console, App Check).
- **API key restrictions**: the browser key restricted to the app's HTTP referrers and the Firebase APIs
  (Google Cloud console, Credentials).
- **Email enumeration protection** on (Firebase Authentication, Settings, User actions).
- **Authorized domains** list only real app domains; remove `localhost` from production.
- **Supabase**: email confirmations on, leaked-password protection on, `service_role` key never in a client,
  and the cloud Security Advisor and Performance Advisor show no errors (Dashboard, Advisors).
- **Deploy what you tested**: rules and migrations in the repo are the ones in production
  (`firebase deploy --only firestore:rules` / `supabase db push` from CI, not edited in the console).

## Troubleshooting

| Symptom | Fix |
|:---|:---|
| `firebase-tools no longer supports Java version before N` | the lab records N and asks to install Temurin N (`--install`); then open a new terminal so `java` is the new one |
| Emulator ports taken (8080 by ZAP) | start ZAP on 8090 (the lab prints the port), or stop the other program |
| `Docker is not running` | start Docker Desktop and wait for "Engine running"; the lab resumes at `backend` |
| `supabase start` hangs on first run | it is downloading images (a few GB); re-run, it resumes |
| Lab users cannot be created in Supabase | local `[auth.email] enable_confirmations` is on: turn it off in the local config |
| Cross-user tests pass on empty tables | crawl first, or let the seed insert rows, then `run --from tests` |
| `firebase-debug.log` / `firestore-debug.log` appear | emulator logs; Firebase projects usually git-ignore them |
| ZAP plan says token expired / 401 everywhere | `backend_lab.py run --from accounts`, then start the plan again |
