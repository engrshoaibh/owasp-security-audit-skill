# ZAP Full Scan, Logged In: Split Workflow

Use this when the user wants a **full (active) ZAP scan** of a running app they own, especially behind a login or
in a single-page / Flutter web app that a plain spider cannot crawl. The work is split so that **the user starts
ZAP and the active scan, and the agent does everything around it**:

| Phase | Who | What |
|:---|:---|:---|
| 0. Scope | agent asks, user confirms | the host is localhost or the user's own staging, and they own it |
| 1. Start ZAP | **user** | ZAP daemon (proxy) on `127.0.0.1:8080`, or a one-shot `-cmd -autorun` plan |
| 2. Crawl | agent | Playwright through the ZAP proxy: log in, visit every route, fill forms (`zap_proxy_crawl.py`) |
| 3. Active scan + export | **user** | start the active scan in their ZAP, export the JSON and HTML report |
| 4. Triage | agent | `zap_web_scan.py --from-report`, then keep / downgrade / drop against OWASP Top 10 and the verdict |

Why split it: an active scan sends attack payloads (SQLi, XSS, path traversal). The person who owns the app is
the one who should press start, at a time they choose, in a ZAP window they can stop. It also means the agent
never has to launch attack traffic itself, so the workflow works the same in every AI tool. Do **not** reword,
disguise or split the request to get an AI tool to start an active scan it declined: hand phase 3 to the user.

## Phase 0: Scope (ask once, record the answer)

**Localhost needs no ownership question.** An app answering on `localhost`, `127.0.0.1` or `::1` runs on the
user's own machine, so it is the user's own app. `zap_proxy_crawl.py` checks this itself and logs it
(`Scope: ... is on this machine ... no ownership prompt needed`); record it on the tracker and carry on.

**Ask only in these cases:**
- **A staging host** (anything not loopback): the user names it and confirms they own it, then pass
  `--allow-host staging.example.com`. Never production, never third-party hosts.
- **A tunnelled localhost port**: `127.0.0.1:<port>` can be a port-forward to another machine
  (`ssh -L`, `kubectl port-forward`, `gcloud ... start-iap-tunnel`, AWS SSM, `cloudflared access`, `socat`).
  Then the traffic really hits that remote server. The script looks up which program listens on the port
  (`netstat`/`tasklist` on Windows, `lsof`/`ss` elsewhere) and refuses when it is a tunnel. Ask the user whether
  the remote end is their own local or staging copy (not production), and re-run with `--confirm-owned` only on
  a yes. If the listener cannot be identified the script proceeds and logs `listener: unknown`; if you know the
  port is forwarded (you saw the command), ask anyway.

Ask the other gates in one message:

```text
Before the full scan:
1. May I install Playwright for the crawl (pip install playwright, then a browser)? (default: use installed Chrome/Edge via --browser-path)
2. A test account for the crawl: put TEST_USER and TEST_PASS in the project's .env (git-ignored). Do not paste them here.
```

- A Flutter + Firebase app talks to `*.googleapis.com` / `*.firebaseio.com`. Those are Google's servers:
  they stay out of the ZAP context and the active scan. Test Firebase Security Rules with the emulator instead
  ([baas-mobile.md](./baas-mobile.md)).
- Post the scope to the tracker: `tracker_emit.py gate --id dast_url --status approved --note "127.0.0.1:8690, local app"`
  (or `"staging.example.com, owner confirmed"`).
- The crawl script reads `TEST_USER` / `TEST_PASS` from the project's `.env` itself (then from the shell
  environment if `.env` lacks them). **Do not open, `cat` or print `.env` yourself**: let the script read it,
  so the values never enter the conversation. Check `.env` is git-ignored (`git check-ignore .env`); the script
  warns if it is not, and adding `.env` to `.gitignore` is a project edit (edit gate).
- If the user pasted a password or key in chat anyway, never repeat it (refer to its last 4 characters) and ask
  them to change the test password after the scan.

## Phase 1: The user starts ZAP (Windows, no Docker)

Give the user these steps. They run them in PowerShell from the ZAP folder
(`C:\Program Files\ZAP\Zed Attack Proxy`). ZAP needs Java 17+ (bundled with the Windows installer).

**Option A, daemon + proxy (needed for a logged-in scan).** Leave this window open:

```powershell
# Recommended: an API key, kept in an env var (set it in the terminal you start the agent from too)
$env:ZAP_API_KEY = [guid]::NewGuid().ToString('N')
.\zap.bat -daemon -host 127.0.0.1 -port 8080 -config mode=standard -config api.key=$env:ZAP_API_KEY

# Quick variant, loopback only, stop ZAP when done:
.\zap.bat -daemon -host 127.0.0.1 -port 8080 -config mode=standard -config api.disablekey=true
```

Wait for `ZAP is now listening on 127.0.0.1:8080`. The agent checks with
`python "$SKILL_DIR/scripts/zap_web_scan.py" --check`.

**Option B, one-shot plan (no login).** Spider, AJAX spider, passive wait, active scan and both reports in one
command, then ZAP exits. Copy [`templates/zap/full-scan-plan.yaml`](../templates/zap/full-scan-plan.yaml), edit
the URL and report folder, and run:

```powershell
.\zap.bat -cmd -autorun C:\zap\full-scan-plan.yaml -config mode=standard
```

With Option B skip phase 2 and 3 and go straight to phase 4. It cannot log in, and on a Flutter canvas app the
spiders find very few pages, so prefer Option A for Flutter.

## Phase 2: The agent crawls through the proxy

The app must be running first (for Flutter: `flutter run -d web-server --web-port 8690`, or serve
`build/web`). Find the routes, then crawl:

```bash
# 1. Routes from go_router (read-only). Child routes are relative: read the router and pass full paths.
python "$SKILL_DIR/scripts/zap_proxy_crawl.py" --list-routes --routes-from lib

# 2. Crawl (TEST_USER / TEST_PASS come from .env, else the shell; never put them on the command line)
python "$SKILL_DIR/scripts/zap_proxy_crawl.py" --target http://127.0.0.1:8690 --flutter \
  --routes-from lib --routes "/,/orders/details" --param id=1 \
  --login-path /login --fill-forms --submit-forms
```

What it does: checks ZAP and the app answer, opens Chromium through the proxy (with `<-loopback>` so
`127.0.0.1` traffic is not bypassed), logs in, visits each route, fills empty fields with sample data and, with
`--submit-forms`, presses one save/submit-style button per page. It never presses delete, pay, logout, cancel
and similar. It prints JSON: routes visited and skipped, forms filled, and how many URLs ZAP recorded.

Flutter notes:
- Flutter draws to a canvas, so fields and buttons exist in the DOM only when semantics are on. `--flutter`
  presses the hidden "Enable accessibility" button on each page.
- If fields are still missing: Flutter **3.29 and newer** (HTML renderer removed) need
  `SemanticsBinding.instance.ensureSemantics()` in `main()`, behind a debug flag such as
  `const bool.fromEnvironment('ZAP_CRAWL')`. Adding it is a project edit, so it goes through the edit gate.
  **Older Flutter**: run with `--web-renderer html` instead.
- `--url-strategy auto` uses `/#/route` unless the code calls `usePathUrlStrategy()`.
- Use `--user-selector` / `--pass-selector` / `--submit-selector` when the login form is unusual.
- No Playwright download? `--browser-path "C:\Program Files\Google\Chrome\Application\chrome.exe"` (or Edge).

If `zap_urls_recorded` is small, add the missing routes and crawl again before phase 3.

## Phase 3: The user starts the active scan and exports the report

Hand the user exactly one of these, filled in with their URL. Do not run it yourself.

**Plan (recommended).** Copy [`templates/zap/active-scan-after-crawl.yaml`](../templates/zap/active-scan-after-crawl.yaml),
edit the URL and report folder, then:

```powershell
$h = @{ 'X-ZAP-API-Key' = $env:ZAP_API_KEY }    # omit -Headers $h if ZAP runs with api.disablekey=true
Invoke-RestMethod -Headers $h "http://127.0.0.1:8080/JSON/automation/action/runPlan/?filePath=C:/zap/active-scan-after-crawl.yaml"
Invoke-RestMethod -Headers $h "http://127.0.0.1:8080/JSON/automation/view/planProgress/?planId=0"   # repeat until finished
```

**Direct API.**

```powershell
$h = @{ 'X-ZAP-API-Key' = $env:ZAP_API_KEY }
Invoke-RestMethod -Headers $h "http://127.0.0.1:8080/JSON/ascan/action/scan/?url=http://127.0.0.1:8690&recurse=true"   # returns scan id
Invoke-RestMethod -Headers $h "http://127.0.0.1:8080/JSON/ascan/view/status/?scanId=0"                                 # 100 = done
Invoke-RestMethod -Headers $h "http://127.0.0.1:8080/OTHER/core/other/jsonreport/" -OutFile C:\zap-reports\zap-full-report.json
Invoke-RestMethod -Headers $h "http://127.0.0.1:8080/OTHER/core/other/htmlreport/" -OutFile C:\zap-reports\zap-full-report.html
```

The active scan replays the crawled requests with their session cookie or `Authorization` header. Tokens that
expire (Firebase ID tokens last 60 minutes) end the logged-in part of the scan: keep it under that, or crawl
again first. When the scan is done the user can stop ZAP (`Ctrl+C`, or `/JSON/core/action/shutdown/`).

## Phase 4: The agent triages the report

```bash
python "$SKILL_DIR/scripts/zap_web_scan.py" --from-report C:/zap-reports/zap-full-report.json \
  --target http://127.0.0.1:8690 --format json
```

It reads the report only (no scan, no network), drops alerts on other hosts into `out_of_scope_hosts`, groups
alerts, and adds an OWASP Top 10:2025 id from the CWE (a lead, not a verdict) and the skill module. Then:

1. **Triage each High and Medium** as in SKILL.md rule 7: open the request and response in the HTML report,
   re-read the code that handles that route, then keep, downgrade or drop, and write why. Common drops: XSS
   or SQLi "evidence" that is just the payload echoed in a JSON error, alerts on static Flutter assets
   (`main.dart.js`, `canvaskit.wasm`), and header alerts from a dev server (see "Dev server vs production
   hosting" in SKILL.md).
2. **Map** kept findings to OWASP Top 10:2025 / API Top 10 with [owasp-mapping.md](./owasp-mapping.md) and rate
   them with the [severity rubric](./severity-rubric.md).
3. **Merge with the existing verdict**: add new findings to the register and tracker
   (`tracker_emit.py finding ...`), mark findings the scan confirmed, and change the verdict only for a
   confirmed High or Critical. Say what the scan could not reach (Firebase backend, routes not crawled,
   anything after token expiry) under "Not covered".
4. End with **Next checks** as usual.

## Troubleshooting

| Symptom | Cause | Fix |
|:---|:---|:---|
| Active scan does not start, or "not allowed in safe mode" | ZAP is in Safe mode | start with `-config mode=standard` (or set the mode to Standard in the ZAP window) |
| `The home directory is already in use` | another ZAP (desktop or daemon) is running | close the other ZAP, or start this one with its own home: `-dir C:\zap-home-2` |
| `Connection refused` on the target | the app server is not running, or on another port | start the app (`flutter run -d web-server --web-port 8690`) and check the URL in a browser |
| `Connection refused` on 8080 | ZAP not started yet, or on another port | wait for "ZAP is now listening", or pass `--proxy http://127.0.0.1:<port>` |
| ZAP API answers 403 / "missing API key" | key not set in the agent's terminal | set `ZAP_API_KEY` in the terminal that runs the agent, or restart ZAP with `-config api.disablekey=true` (loopback only) |
| "ZAP is out of date" warning | old ZAP release | safe to finish this scan; then install the latest release from zaproxy.org |
| Plan fails with an unknown job (`spiderAjax`, `report`) or missing scan rules | add-ons missing or stale | run once with `-addonupdate` (for example `.\zap.bat -cmd -addonupdate`), or install one: `-addoninstall spiderAjax` |
| `Port ... is served by 'ssh'` (or `kubectl`, ...) | the localhost port forwards to another machine | ask the user if the remote end is their own non-production copy; on a yes add `--confirm-owned` |
| Crawl visits pages but ZAP shows no `127.0.0.1` requests | the browser bypassed the proxy for loopback | use `zap_proxy_crawl.py` (it sets `--proxy-bypass-list=<-loopback>`) |
| HTTPS staging shows certificate errors in ZAP | ZAP re-signs TLS with its own root CA | the crawler already ignores it; for your own browser import ZAP's root CA (Options, Network, Server Certificates) |
| Flutter fields not found | semantics off | `--flutter`; on 3.29+ add `ensureSemantics()` behind a debug flag; older Flutter: `--web-renderer html` |
