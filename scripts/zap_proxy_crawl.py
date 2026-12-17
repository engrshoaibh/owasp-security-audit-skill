#!/usr/bin/env python3
"""
Authenticated crawl through a ZAP proxy that the user started, for the split full-scan workflow
(references/zap-authenticated-full-scan.md).

This script never starts ZAP and never starts an active scan. It drives a real browser (Playwright) through
the user's ZAP proxy so ZAP records the logged-in pages, API calls and form posts. The user then starts the
active scan themselves and exports the report; the agent triages it with
`zap_web_scan.py --from-report`.

Test credentials (TEST_USER and TEST_PASS by default) are read from the project's .env file, or from the shell
environment when .env does not set them. The values are never printed. Targets are limited to loopback hosts unless the user names a staging host with --allow-host.

Usage examples:
  # list the routes found in a go_router config (no browser, no network)
  python scripts/zap_proxy_crawl.py --list-routes --routes-from lib

  # crawl a local Flutter web app through ZAP on 127.0.0.1:8080
  python scripts/zap_proxy_crawl.py --target http://127.0.0.1:8690 --routes-from lib --flutter \\
      --login-path /login --param id=1 --fill-forms

Requires: pip install -r scripts/requirements-crawl.txt && python -m playwright install chromium
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}

# go_router: GoRoute(path: '/orders/:id', ...) and ShellRoute children. Bounded so a huge file cannot stall it.
GO_ROUTE_RE = re.compile(r"""GoRoute\s*\(\s*(?:[^()]{0,400}?)\bpath\s*:\s*(['"])([^'"\n]{0,200})\1""", re.S)
PATH_STRATEGY_RE = re.compile(r"usePathUrlStrategy\s*\(|setUrlStrategy\s*\(\s*(?:const\s+)?PathUrlStrategy")

SAMPLE_VALUES = {
    "email": "zap.sample@example.com",
    "tel": "+15555550100",
    "number": "1",
    "url": "https://example.com",
    "date": "2026-01-01",
    "search": "sample",
    "text": "zap sample",
    "textarea": "zap sample text",
}

# Buttons the crawler may press after filling a form, and buttons it must never press.
SUBMIT_RE = re.compile(r"\b(save|submit|send|search|update|add|create|continue|next|apply|post|comment)\b", re.I)
NEVER_PRESS_RE = re.compile(
    r"\b(delete|remove|log ?out|sign ?out|pay|purchase|buy|checkout|order now|cancel|deactivate|close account|"
    r"unsubscribe|reset|wipe|destroy|transfer|withdraw)\b", re.I)
LOGIN_BUTTON_RE = re.compile(r"\b(log ?in|sign ?in|continue|submit|next)\b", re.I)


def is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def read_env_file(path: Path, names: set[str]) -> dict[str, str]:
    """Read only the named keys from a dotenv file (KEY=value, optional quotes, # comments). Stdlib only."""
    found: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return found
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = ENV_LINE_RE.match(line)
        if not m or m.group(1) not in names:
            continue
        value = m.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        found[m.group(1)] = value
    return found


def env_file_tracked_by_git(path: Path) -> bool | None:
    """True when git would commit the file (not ignored), None when this is not a git checkout."""
    import subprocess
    try:
        proc = subprocess.run(["git", "check-ignore", "-q", str(path.name)], cwd=str(path.parent),
                              capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 128:
        return None
    return proc.returncode == 1


def load_credentials(env_file: Path, user_key: str, pass_key: str) -> tuple[str | None, str | None, str]:
    """Credentials from the .env file first, then the shell environment. Returns (user, password, source)."""
    from_file = read_env_file(env_file, {user_key, pass_key}) if env_file.is_file() else {}
    user = from_file.get(user_key) or os.environ.get(user_key)
    password = from_file.get(pass_key) or os.environ.get(pass_key)
    if from_file.get(user_key) and from_file.get(pass_key):
        source = str(env_file)
    elif from_file:
        source = f"{env_file} and environment"
    else:
        source = "environment"
    return user, password, source


# Programs that listen on a local port but forward it to ANOTHER machine. A loopback URL served by one of these
# is not "the user's own local app", so it needs the same explicit confirmation as a staging host.
TUNNEL_PROCESSES = {
    "ssh", "autossh", "plink", "putty", "kitty", "kubectl", "oc", "socat", "sshuttle", "chisel", "frpc",
    "cloudflared", "gcloud", "session-manager-plugin", "az", "teleport", "tsh", "boundary", "inlets",
}


def _run(cmd: list[str]) -> str:
    import subprocess
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10, errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def listener_process(port: int) -> str | None:
    """Best-effort name of the process listening on a local TCP port (Windows, Linux, macOS). None if unknown."""
    if os.name == "nt":
        for line in _run(["netstat", "-ano", "-p", "TCP"]).splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[3].upper() == "LISTENING" and parts[1].rsplit(":", 1)[-1] == str(port):
                csv_line = _run(["tasklist", "/FI", f"PID eq {parts[4]}", "/FO", "CSV", "/NH"]).strip()
                if csv_line.startswith('"'):
                    return csv_line.split('","')[0].strip('"')
        return None
    out = _run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fc"])
    for line in out.splitlines():
        if line.startswith("c"):
            return line[1:]
    out = _run(["ss", "-ltnpH", f"sport = :{port}"])
    m = re.search(r'users:\(\("([^"]+)"', out)
    return m.group(1) if m else None


def is_tunnel(process_name: str | None) -> bool:
    if not process_name:
        return False
    name = process_name.lower()
    for suffix in (".exe", ".bin"):
        name = name.removesuffix(suffix)
    return name in TUNNEL_PROCESSES


def check_scope(target: str, allow_hosts: list[str]) -> str:
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid target URL '{target}'. Expected http:// or https://.")
    host = parsed.hostname.lower()
    if is_loopback(host) or host in {h.lower() for h in allow_hosts}:
        return host
    raise PermissionError(
        f"'{host}' is not a loopback host. Only localhost, or a staging host the user owns and names with "
        f"--allow-host {host}, may be crawled for a scan.")


def find_go_routes(root: Path) -> tuple[list[str], list[str], bool | None]:
    """Return (absolute paths, relative child paths, uses_path_strategy) found in .dart files under root."""
    absolute: set[str] = set()
    relative: set[str] = set()
    files = [root] if root.is_file() else sorted(root.rglob("*.dart"))
    path_strategy: bool | None = False if files else None
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if PATH_STRATEGY_RE.search(text):
            path_strategy = True
        for m in GO_ROUTE_RE.finditer(text):
            p = m.group(2).strip()
            (absolute if p.startswith("/") else relative).add(p)
    return sorted(absolute), sorted(relative), path_strategy


def fill_params(route: str, params: dict[str, str]) -> str | None:
    """Replace :name segments with sample values; None when a parameter has no value."""
    missing = False

    def sub(m: re.Match[str]) -> str:
        nonlocal missing
        name = m.group(1)
        if name in params:
            return urllib.parse.quote(params[name], safe="")
        missing = True
        return m.group(0)

    filled = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", sub, route)
    return None if missing else filled


def route_url(base: str, route: str, strategy: str) -> str:
    base = base.rstrip("/")
    route = route if route.startswith("/") else "/" + route
    return f"{base}/#{route}" if strategy == "hash" else f"{base}{route}"


def zap_get(zap_url: str, path: str, api_key: str | None, params: dict[str, str] | None = None) -> dict[str, Any]:
    qs = urllib.parse.urlencode(params or {})
    req = urllib.request.Request(f"{zap_url.rstrip('/')}{path}{'?' + qs if qs else ''}",
                                 headers={"Accept": "application/json", **({"X-ZAP-API-Key": api_key} if api_key else {})})
    with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310 - loopback ZAP API the user started
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def preflight(target: str, zap_url: str, api_key: str | None) -> list[str]:
    problems: list[str] = []
    try:
        version = zap_get(zap_url, "/JSON/core/view/version/", api_key).get("version")
        print(f"ZAP {version} is listening at {zap_url}", file=sys.stderr)
    except urllib.error.HTTPError as exc:
        problems.append(f"ZAP answered HTTP {exc.code} at {zap_url}: set ZAP_API_KEY to the key ZAP was started "
                        "with, or start it with -config api.disablekey=true (loopback only).")
    except (urllib.error.URLError, OSError) as exc:
        problems.append(f"Cannot reach ZAP at {zap_url} ({exc}). Ask the user to start it: "
                        "zap.bat -daemon -host 127.0.0.1 -port 8080 -config mode=standard ...")
    try:
        urllib.request.urlopen(urllib.request.Request(target, method="GET"), timeout=8).close()  # noqa: S310
    except urllib.error.HTTPError:
        pass  # any HTTP answer means the app server is up
    except (urllib.error.URLError, OSError) as exc:
        problems.append(f"Cannot reach the app at {target} ({exc}). Connection refused means the app server is "
                        "not running: ask the user to start it (for example flutter run -d web-server --web-port 8690).")
    return problems


def enable_flutter_semantics(page: Any) -> bool:
    """Press Flutter web's hidden 'Enable accessibility' button so text fields and buttons appear in the DOM."""
    try:
        page.wait_for_selector("flutter-view, flt-glass-pane", timeout=20000)
    except Exception:
        return False
    clicked = page.evaluate(
        """() => {
            const el = document.querySelector('flt-semantics-placeholder')
                || document.querySelector('[aria-label="Enable accessibility"]');
            if (!el) return false;
            el.click();
            return true;
        }""")
    page.wait_for_timeout(800)
    return bool(clicked)


def visible(locator: Any) -> list[Any]:
    out = []
    for i in range(min(locator.count(), 50)):
        item = locator.nth(i)
        try:
            if item.is_visible():
                out.append(item)
        except Exception:
            continue
    return out


def press_button(page: Any, allow: re.Pattern[str]) -> str | None:
    for btn in visible(page.locator("button, [role=button], input[type=submit]")):
        try:
            label = (btn.get_attribute("aria-label") or btn.inner_text(timeout=1000) or
                     btn.get_attribute("value") or "").strip()
        except Exception:
            continue
        if label and allow.search(label) and not NEVER_PRESS_RE.search(label):
            btn.click(timeout=5000)
            return label
    return None


def log_in(page: Any, url: str, user: str, password: str, flutter: bool, selectors: dict[str, str | None]) -> bool:
    page.goto(url, wait_until="networkidle")
    if flutter:
        enable_flutter_semantics(page)
    user_box = page.locator(selectors["user"]).first if selectors["user"] else None
    pass_box = page.locator(selectors["pass"]).first if selectors["pass"] else page.locator("input[type=password]").first
    if user_box is None:
        candidates = [i for i in visible(page.locator("input, textarea"))
                      if (i.get_attribute("type") or "text") in ("text", "email", "tel", "")]
        if not candidates:
            return False
        user_box = candidates[0]
    try:
        user_box.click(timeout=5000)
        user_box.fill(user, timeout=5000)
        pass_box.click(timeout=5000)
        pass_box.fill(password, timeout=5000)
    except Exception:
        return False
    if selectors["submit"]:
        page.locator(selectors["submit"]).first.click(timeout=5000)
    elif not press_button(page, LOGIN_BUTTON_RE):
        pass_box.press("Enter")
    page.wait_for_timeout(2500)
    page.wait_for_load_state("networkidle")
    return True


def fill_forms(page: Any, submit: bool) -> tuple[int, str | None]:
    filled = 0
    for box in visible(page.locator("input, textarea")):
        try:
            kind = (box.get_attribute("type") or ("textarea" if box.evaluate("e => e.tagName") == "TEXTAREA" else "text")).lower()
            if kind in ("password", "hidden", "file", "submit", "button", "checkbox", "radio"):
                continue
            if box.input_value(timeout=1000):
                continue
            box.click(timeout=3000)
            box.fill(SAMPLE_VALUES.get(kind, SAMPLE_VALUES["text"]), timeout=3000)
            filled += 1
        except Exception:
            continue
    pressed = press_button(page, SUBMIT_RE) if (submit and filled) else None
    if pressed:
        page.wait_for_timeout(1500)
    return filled, pressed


def crawl(args: argparse.Namespace, routes: list[str], strategy: str) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SystemExit("Playwright is not installed. Ask the user for the install gate, then run:\n"
                         "  pip install -r scripts/requirements-crawl.txt\n  python -m playwright install chromium")

    env_file = Path(args.env_file)
    user, password, source = load_credentials(env_file, args.user_env, args.pass_env)
    if args.login_path and not (user and password):
        raise SystemExit(f"No {args.user_env} / {args.pass_env} found in {env_file} or the environment. Add a test "
                         f"account (never a real user) to {env_file}:\n  {args.user_env}=...\n  {args.pass_env}=...\n"
                         "Do not paste the values into chat.")
    if args.login_path:
        print(f"Test credentials loaded from {source} (values not shown)", file=sys.stderr)
        if env_file.is_file() and env_file_tracked_by_git(env_file):
            print(f"Warning: {env_file} is not git-ignored. Add '.env' to .gitignore so the test password is "
                  "never committed.", file=sys.stderr)

    params = dict(p.split("=", 1) for p in args.param)
    result: dict[str, Any] = {"target": args.target, "proxy": args.proxy, "url_strategy": strategy,
                              "login": None, "visited": [], "skipped": [], "forms": []}
    with sync_playwright() as pw:
        # Chromium never proxies loopback by default; <-loopback> makes 127.0.0.1 traffic go through ZAP.
        browser = pw.chromium.launch(headless=not args.headed, proxy={"server": args.proxy},
                                     args=["--proxy-bypass-list=<-loopback>"],
                                     executable_path=args.browser_path or None)
        context = browser.new_context(ignore_https_errors=True)  # ZAP re-signs TLS with its own root CA
        page = context.new_page()
        if args.login_path:
            ok = log_in(page, route_url(args.target, args.login_path, strategy), user or "", password or "",
                        args.flutter, {"user": args.user_selector, "pass": args.pass_selector,
                                       "submit": args.submit_selector})
            result["login"] = "submitted" if ok else "failed: login fields not found (try --user-selector)"
        for route in routes:
            filled_route = fill_params(route, params)
            if filled_route is None:
                result["skipped"].append({"route": route, "reason": "missing --param value"})
                continue
            url = route_url(args.target, filled_route, strategy)
            try:
                page.goto(url, wait_until="networkidle", timeout=30000)
                if args.flutter:
                    enable_flutter_semantics(page)
                page.wait_for_timeout(args.settle_ms)
                result["visited"].append(url)
                if args.fill_forms:
                    filled, pressed = fill_forms(page, args.submit_forms)
                    if filled:
                        result["forms"].append({"url": url, "fields_filled": filled, "pressed": pressed})
            except Exception as exc:  # keep crawling the other routes
                result["skipped"].append({"route": route, "reason": str(exc).splitlines()[0][:200]})
        context.close()
        browser.close()
    return result


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Crawl an app you own through a ZAP proxy the user started "
                                             "(never starts ZAP or an active scan).")
    ap.add_argument("--target", help="App base URL, for example http://127.0.0.1:8690")
    ap.add_argument("--allow-host", action="append", default=[],
                    help="A staging host the user confirmed they own (repeatable). Loopback needs no flag.")
    ap.add_argument("--confirm-owned", action="store_true",
                    help="The user confirmed they own the remote end of a tunnelled localhost port")
    ap.add_argument("--proxy", default=os.environ.get("ZAP_URL", "http://127.0.0.1:8080"), help="ZAP proxy and API URL")
    ap.add_argument("--api-key", default=os.environ.get("ZAP_API_KEY"), help="ZAP API key (or set ZAP_API_KEY)")
    ap.add_argument("--routes", default="", help="Comma-separated routes, for example /,/profile,/orders/:id")
    ap.add_argument("--routes-from", help="Folder or .dart file to read go_router GoRoute paths from")
    ap.add_argument("--list-routes", action="store_true", help="Print the routes found and exit (no browser)")
    ap.add_argument("--param", action="append", default=[], help="Sample value for a :param, for example id=1")
    ap.add_argument("--url-strategy", choices=("auto", "hash", "path"), default="auto",
                    help="Flutter URL strategy. auto: path if usePathUrlStrategy() is in the code, hash for other "
                         "Flutter apps, path otherwise")
    ap.add_argument("--flutter", action="store_true", help="Press Flutter's 'Enable accessibility' button on each page")
    ap.add_argument("--login-path", help="Route of the login page; credentials come from --env-file, then the shell")
    ap.add_argument("--env-file", default=".env",
                    help="dotenv file to read the test credentials from (default .env in the project folder)")
    ap.add_argument("--user-env", default="TEST_USER", help="Key of the test username (default TEST_USER)")
    ap.add_argument("--pass-env", default="TEST_PASS", help="Key of the test password (default TEST_PASS)")
    ap.add_argument("--user-selector", help="CSS/Playwright selector of the username field")
    ap.add_argument("--pass-selector", help="Selector of the password field (default input[type=password])")
    ap.add_argument("--submit-selector", help="Selector of the login button")
    ap.add_argument("--fill-forms", action="store_true", help="Fill empty visible fields with sample data")
    ap.add_argument("--submit-forms", action="store_true",
                    help="Also press one save/submit-style button per page (never delete, pay, logout and similar)")
    ap.add_argument("--settle-ms", type=int, default=1500, help="Wait after each page load (ms)")
    ap.add_argument("--headed", action="store_true", help="Show the browser window")
    ap.add_argument("--browser-path", help="Use an installed Chrome/Edge/Chromium instead of Playwright's download")
    args = ap.parse_args()

    routes = [r.strip() for r in args.routes.split(",") if r.strip()]
    relative: list[str] = []
    path_strategy: bool | None = None
    if args.routes_from:
        absolute, relative, path_strategy = find_go_routes(Path(args.routes_from))
        routes = sorted(set(routes) | set(absolute))
    if args.list_routes:
        print(json.dumps({"routes": routes, "relative_child_routes": relative,
                          "uses_path_url_strategy": path_strategy,
                          "note": "Child routes are relative to their parent GoRoute: read the router and pass the "
                                  "full paths with --routes."}, indent=2))
        return 0
    if not args.target:
        ap.error("--target is required unless --list-routes is given")
    if not routes:
        routes = ["/"]
    if args.login_path and args.login_path in routes:
        routes.remove(args.login_path)

    try:
        host = check_scope(args.target, args.allow_host)
        if is_loopback(host):
            parsed = urllib.parse.urlparse(args.target)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            owner = listener_process(port)
            if is_tunnel(owner) and not args.confirm_owned:
                raise PermissionError(
                    f"Port {port} is served by '{owner}', a tunnel or port-forward to another machine. Ask the user "
                    "to confirm they own the remote end (local or staging, not production), then re-run with "
                    "--confirm-owned.")
            print(f"Scope: {args.target} is on this machine (loopback, listener: {owner or 'unknown'}), "
                  "so it counts as the user's own app; no ownership prompt needed.", file=sys.stderr)
        else:
            print(f"Scope: {host} allowed by --allow-host (user confirmed ownership).", file=sys.stderr)
        proxy = urllib.parse.urlparse(args.proxy)
        if not is_loopback((proxy.hostname or "").lower()):
            raise PermissionError("The ZAP proxy must run on this machine (127.0.0.1).")
    except (ValueError, PermissionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.url_strategy == "auto":
        strategy = "path" if (path_strategy or not args.flutter) else "hash"
    else:
        strategy = args.url_strategy

    problems = preflight(args.target, args.proxy, args.api_key)
    if problems:
        for p in problems:
            print(f"Preflight: {p}", file=sys.stderr)
        return 3

    result = crawl(args, routes, strategy)
    try:
        urls = zap_get(args.proxy, "/JSON/core/view/urls/", args.api_key, {"baseurl": args.target.rstrip("/")})
        result["zap_urls_recorded"] = len(urls.get("urls", []))
    except Exception as exc:
        result["zap_urls_recorded"] = f"unknown ({exc})"
    result["next_step"] = ("Ask the user to start the active scan in ZAP themselves (references/"
                           "zap-authenticated-full-scan.md, phase 3), export the JSON report, then triage it with "
                           "zap_web_scan.py --from-report.")
    print(json.dumps(result, indent=2))
    return 0 if result["visited"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
