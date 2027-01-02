#!/usr/bin/env python3
"""Untrusted repo intake: is it safe to install or run this project?

Run it on a project from a client, a job posting, a tutorial or any stranger BEFORE `npm install`, `npm run dev`,
`pip install`, `flutter pub get`, opening it in an IDE that auto-runs tasks, or letting an AI agent build it.
It looks for the tricks used by fake "client project" malware: a repo-level .npmrc with a private token or a
custom registry, install-time scripts, unknown or unused scoped packages, code hidden in config files
(tailwind / next / vite ...) that runs when the dev server starts, editor auto-run tasks and obfuscated code.

Read-only and standard library only. It never runs project code. It makes no network calls unless you pass
--online, which sends only public package names to the npm registry to check that they exist.

Usage:
  python repo_intake.py --target path/to/project
  python repo_intake.py --target . --format json
  python repo_intake.py --target . --online            # also check scoped packages exist on registry.npmjs.org
  python repo_intake.py --target . --fail-on medium    # exit 1 at or above this severity (CI / scripts)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".next", ".nuxt", "dist", "build", "out", ".dart_tool", ".gradle", "Pods",
             "vendor", ".venv", "venv", "__pycache__", "coverage", ".turbo", ".cache"}
MAX_BYTES = 2 * 1024 * 1024
SOURCE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro", ".json",
              ".html", ".css", ".scss"}
SEVERITIES = ("High", "Medium", "Low")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Config files that build tools and dev servers load (and execute) automatically.
CONFIG_GLOBS = (
    "*.config.js", "*.config.cjs", "*.config.mjs", "*.config.ts", "*.config.mts", "*.config.cts",
    ".eslintrc.js", ".eslintrc.cjs", ".babelrc.js", ".prettierrc.js", ".prettierrc.cjs", ".stylelintrc.js",
    "gulpfile.*", "Gruntfile.*", "webpack.*.js", ".pnpmfile.cjs", ".storybook/main.*", "app.config.*",
    "metro.config.*", "nuxt.config.*", "svelte.config.*", "astro.config.*", "quasar.conf.js",
)
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")
RISKY_CMD = re.compile(r"(?i)(curl|wget|Invoke-WebRequest|iwr |powershell|bash -c|sh -c|node -e|node --eval|"
                       r"python -c|base64|eval|\|\s*sh\b|\|\s*bash\b|nohup|&\s*$|/dev/tcp|certutil|mshta|bitsadmin)")
EXEC_RE = re.compile(r"\b(child_process|execSync|execFileSync|spawnSync|\bspawn\s*\(|\bexec\s*\(|\bexecFile\s*\(|"
                     r"process\.binding|vm\.runIn\w+Context|require\(\s*['\"]vm['\"]\s*\))")
EVAL_RE = re.compile(r"(\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*['\"`]|setTimeout\s*\(\s*['\"`])")
DECODE_RE = re.compile(r"(\batob\s*\(|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|String\.fromCharCode\s*\(|"
                       r"\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){8,})")
NET_RE = re.compile(r"(\bfetch\s*\(\s*['\"`]https?:|\bhttps?\.(?:get|request)\s*\(|\baxios\b|XMLHttpRequest|"
                    r"\bnet\.connect|\bWebSocket\s*\(|require\(\s*['\"](?:https?|net|dgram|dns)['\"]\s*\))")
TRY_REQUIRE_RE = re.compile(r"try\s*\{[^{}]{0,400}?\b(?:require\s*\(|import\s*\()", re.S)
REQUIRE_NAME_RE = re.compile(r"""(?:require\s*\(\s*|import\s*\(\s*|from\s+|import\s+)['"]([^'"\s]+)['"]""")
OBF_IDENT_RE = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
LONG_BLOB_RE = re.compile(r"['\"`][A-Za-z0-9+/=]{300,}['\"`]")
TOKEN_RE = re.compile(r"(?i)^\s*(?:(//[^\s:]*/?:)?(_authToken|_auth|_password)|(always-auth))\s*=\s*(.*)$")

# Scopes of widely used tooling that is configured rather than imported. Unused-package checks skip them.
TOOLING_SCOPES = (
    "@types/", "@babel/", "@eslint/", "@typescript-eslint/", "@next/", "@tailwindcss/", "@vitejs/", "@sveltejs/",
    "@vue/", "@angular/", "@angular-devkit/", "@nestjs/", "@testing-library/", "@playwright/", "@storybook/",
    "@commitlint/", "@swc/", "@vercel/", "@prisma/", "@nuxt/", "@nuxtjs/", "@astrojs/", "@remix-run/", "@expo/",
    "@react-native/", "@react-native-community/", "@jest/", "@vitest/", "@rollup/", "@esbuild/", "@biomejs/",
    "@changesets/", "@trivago/", "@ianvs/", "@total-typescript/", "@tsconfig/", "@cloudflare/", "@netlify/",
)


@dataclass
class Finding:
    check_id: str
    severity: str
    title: str
    file: str
    line: int
    evidence: str
    why: str
    fix: str


def read(p: Path) -> str:
    try:
        if p.stat().st_size > MAX_BYTES:
            return ""
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def mask(value: str) -> str:
    v = value.strip().strip("'\"")
    if len(v) <= 8:
        return "****"
    return v[:4] + "…" + v[-2:]


def walk(root: Path):
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.is_symlink():
                continue
            if p.is_dir():
                if p.name not in SKIP_DIRS:
                    stack.append(p)
            elif p.is_file():
                yield p


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def snippet(text: str, pos: int, width: int = 120) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start: end if end != -1 else len(text)].strip()
    return line[:width] + ("…" if len(line) > width else "")


def is_config(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel, g) for g in CONFIG_GLOBS)


def base_pkg(spec: str) -> str | None:
    """'@scope/pkg/sub' -> '@scope/pkg'; 'pkg/sub' -> 'pkg'; relative, absolute or node: imports -> None."""
    if spec.startswith((".", "/", "node:", "~", "#", "virtual:", "http:", "https:")) or not spec:
        return None
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_npmrc(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m = TOKEN_RE.match(line)
        if m and (m.group(2) or m.group(3)):
            key = m.group(2) or m.group(3)
            out.append(Finding("INT-01", "High", f"Registry credential in a repo .npmrc ({key})", rel, i,
                               f"{(m.group(1) or '')}{key}={mask(m.group(4))}",
                               "A token shipped with the project lets npm pull packages from the sender's private "
                               "account, where anything can be published without public scrutiny.",
                               "Do not install. Delete this .npmrc (keep a copy as evidence) and ask why it exists."))
            continue
        key, _, val = line.partition("=")
        key, val = key.strip().lower(), val.strip()
        if key == "registry" and "registry.npmjs.org" not in val and "registry.yarnpkg.com" not in val:
            out.append(Finding("INT-02", "High", "Custom default registry in .npmrc", rel, i, line[:120],
                               "Every package, including well-known names, would come from this server instead of npm.",
                               "Remove the line, or confirm the registry belongs to the client's company."))
        elif key.endswith(":registry") and key.startswith("@"):
            out.append(Finding("INT-03", "Medium", f"Scoped registry {key.split(':')[0]} in .npmrc", rel, i, line[:120],
                               "Packages in this scope are fetched from a non-public registry.",
                               "Confirm the scope and registry belong to the client; check which packages use it."))
        elif key in ("script-shell", "node-options", "onload-script", "init-module", "globalconfig", "userconfig"):
            out.append(Finding("INT-04", "High", f"npm setting '{key}' can run code", rel, i, line[:120],
                               "This setting makes npm load or run a file chosen by the repo for every npm command.",
                               "Remove the line before running any npm command."))
        elif key == "ignore-scripts" and val.lower() == "false":
            out.append(Finding("INT-04", "Medium", "Repo forces install scripts on (ignore-scripts=false)", rel, i,
                               line[:120], "Overrides your global ignore-scripts protection.", "Remove the line."))
    return out


def check_yarn_pnpm_bun(rel: str, name: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    if name == ".pnpmfile.cjs":
        out.append(Finding("INT-05", "High", ".pnpmfile.cjs runs code during pnpm install", rel, 1,
                           snippet(text, 0), "pnpm executes this file on install to rewrite dependencies.",
                           "Read it fully before using pnpm; delete it if the project does not need it."))
    if name == ".yarnrc.yml":
        for m in re.finditer(r"(?m)^\s*(npmRegistryServer|yarnPath|plugins)\s*:\s*(.*)$", text):
            key, val = m.group(1), m.group(2)
            if key == "npmRegistryServer" and "npmjs" not in val and "yarnpkg" not in val:
                out.append(Finding("INT-02", "High", "Custom registry in .yarnrc.yml", rel, line_of(text, m.start()),
                                   m.group(0).strip()[:120], "Packages come from a non-public server.",
                                   "Remove it or confirm it belongs to the client."))
            elif key in ("yarnPath", "plugins"):
                out.append(Finding("INT-05", "Low", f".yarnrc.yml {key} runs a JS file from the repo", rel,
                                   line_of(text, m.start()), m.group(0).strip()[:120],
                                   "Yarn executes this file for every yarn command (normal for Yarn Berry, but it "
                                   "can be swapped for malware).",
                                   "Compare the file with the official Yarn release, or use your own Yarn."))
    if name == "bunfig.toml" and re.search(r"(?m)^\s*registry\s*=", text):
        out.append(Finding("INT-02", "Medium", "Custom registry in bunfig.toml", rel, 1, "registry = …",
                           "Packages may come from a non-public server.", "Confirm it belongs to the client."))
    return out


def check_package_json(rel: str, text: str, scoped_used: set[str], all_refs: str) -> tuple[list[Finding], list[str]]:
    out: list[Finding] = []
    unused_scoped: list[str] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out, unused_scoped
    if not isinstance(data, dict):
        return out, unused_scoped
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            pos = text.find(f'"{name}"')
            ln = line_of(text, pos) if pos >= 0 else 1
            if name in LIFECYCLE:
                risky = bool(RISKY_CMD.search(cmd))
                benign = re.fullmatch(r"\s*(husky( install)?|npx husky|patch-package|ngcc|nuxt prepare|"
                                      r"svelte-kit sync|prisma generate|astro sync|panda codegen)\s*", cmd)
                sev = "High" if risky else ("Low" if benign else "Medium")
                out.append(Finding("INT-06", sev, f"Install-time script '{name}'", rel, ln, f"{name}: {cmd}"[:140],
                                   "npm runs this automatically during npm install, before you have seen any code.",
                                   "Install with --ignore-scripts, then read the script and every file it calls."))
            elif RISKY_CMD.search(cmd) and re.search(r"(curl|wget|iwr|Invoke-WebRequest|base64|node -e|"
                                                     r"python -c|/dev/tcp|\|\s*(?:ba)?sh)", cmd, re.I):
                out.append(Finding("INT-07", "High", f"Script '{name}' downloads or decodes and runs code", rel, ln,
                                   f"{name}: {cmd}"[:140], "Running this script fetches or decodes code at run time.",
                                   "Do not run it; read what it fetches first."))
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            pos = text.find(f'"{name}"')
            ln = line_of(text, pos) if pos >= 0 else 1
            if re.match(r"(?i)(git\+|git:|github:|gitlab:|bitbucket:|https?://|file:|link:|[\w.-]+/[\w.-]+(#.*)?$)",
                        spec) and not spec.startswith(("workspace:", "npm:")):
                out.append(Finding("INT-08", "Medium", f"Dependency '{name}' installs from a URL, git or path", rel,
                                   ln, f'"{name}": "{spec}"'[:140],
                                   "It bypasses the npm registry and its malware takedowns; the code can change anytime.",
                                   "Check the source repository by hand before installing."))
            if name.startswith("@") and not name.startswith(TOOLING_SCOPES) and section != "peerDependencies":
                if name not in scoped_used and f"{name}" not in all_refs:
                    unused_scoped.append(name)
                    out.append(Finding("INT-09", "Medium", f"Scoped package '{name}' is never imported", rel, ln,
                                       f'"{name}": "{spec}"'[:140],
                                       "Unused, unfamiliar scoped packages are how this attack sneaks code in.",
                                       "Check it exists on npmjs.com with a real publisher, or remove it "
                                       "(--online checks the registry)."))
    return out, unused_scoped


def check_config_file(rel: str, text: str, unused_scoped: set[str]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()

    def add(cid: str, sev: str, title: str, pos: int, why: str, fix: str) -> None:
        if (cid, title) in seen:
            return
        seen.add((cid, title))
        out.append(Finding(cid, sev, title, rel, line_of(text, pos), snippet(text, pos), why, fix))

    run_note = "Config files run automatically when you start the dev server, build or lint, even after " \
               "npm install --ignore-scripts."
    for m in EXEC_RE.finditer(text):
        add("INT-10", "High", "Config file starts processes (child_process / exec)", m.start(), run_note,
            "Do not run dev/build. Read the code; config files almost never need to spawn processes.")
    for m in EVAL_RE.finditer(text):
        add("INT-10", "High", "Config file evaluates code at run time (eval / Function)", m.start(), run_note,
            "Do not run dev/build; decode the string by hand to see what it does.")
    for m in NET_RE.finditer(text):
        add("INT-10", "High", "Config file makes network calls", m.start(), run_note,
            "Do not run dev/build; a build config should not call the internet.")
    for m in DECODE_RE.finditer(text):
        add("INT-11", "Medium", "Config file decodes hidden strings (base64 / hex / fromCharCode)", m.start(),
            run_note, "Decode the string by hand before running anything.")
    for m in TRY_REQUIRE_RE.finditer(text):
        add("INT-12", "Medium", "Config file loads a module inside try/catch (silent failure)", m.end() - 1,
            "Wrapping a require in try/catch keeps the build working whether or not the hidden payload loads, "
            "which is the exact pattern of the fake client-project attack.",
            "Find which package it loads and why; remove it unless the project clearly needs it.")
    for m in REQUIRE_NAME_RE.finditer(text):
        pkg = base_pkg(m.group(1))
        if pkg and pkg in unused_scoped:
            add("INT-12", "High", f"Config file loads '{pkg}', a package the app never uses", m.start(),
                "A config file is the only place this package is loaded, so it runs on every dev/build.",
                "Remove the require and the dependency, or get a clear explanation from the sender.")
    if len(OBF_IDENT_RE.findall(text)) >= 5 or LONG_BLOB_RE.search(text):
        pos = (OBF_IDENT_RE.search(text) or LONG_BLOB_RE.search(text)).start()
        add("INT-13", "High", "Obfuscated code in a config file", pos, run_note,
            "Do not run it. Real config files are readable.")
    return out


def check_obfuscated_source(rel: str, text: str) -> list[Finding]:
    name = rel.rsplit("/", 1)[-1]
    if name.endswith((".min.js", ".min.mjs", ".bundle.js")) or "/public/" in f"/{rel}" or "/static/" in f"/{rel}":
        return []
    hits = OBF_IDENT_RE.findall(text)
    if len(hits) >= 20 or (len(hits) >= 5 and EVAL_RE.search(text)):
        pos = OBF_IDENT_RE.search(text).start()
        return [Finding("INT-13", "High", "Obfuscated JavaScript in source", rel, line_of(text, pos),
                        snippet(text, pos), "javascript-obfuscator style code (_0x… names) hides what it does.",
                        "Do not run the project; find what imports this file.")]
    if EVAL_RE.search(text) and DECODE_RE.search(text) and len(text) < 200_000:
        m = EVAL_RE.search(text)
        return [Finding("INT-13", "Medium", "Source decodes a string and evaluates it", rel, line_of(text, m.start()),
                        snippet(text, m.start()), "eval of decoded data is a common loader pattern.",
                        "Read the decoded string before running anything.")]
    return []


def check_editor_and_env(rel: str, name: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    if rel.endswith(".vscode/tasks.json") or rel == ".vscode/tasks.json":
        m = re.search(r'"runOn"\s*:\s*"folderOpen"', text)
        if m:
            out.append(Finding("INT-14", "High", "VS Code task runs automatically when the folder opens", rel,
                               line_of(text, m.start()), snippet(text, m.start()),
                               "Opening the folder in a trusted VS Code / Cursor / Windsurf window runs this command.",
                               "Open the folder in Restricted Mode and read the task before trusting the workspace."))
    if rel.endswith(".vscode/settings.json"):
        for m in re.finditer(r'"([\w.]*(?:[pP]ath|[eE]xecutable|[rR]untime|[cC]ommand|interpreter))"\s*:\s*'
                             r'"((?:\./|\.\\|\$\{workspaceFolder\})[^"]*)"', text):
            out.append(Finding("INT-15", "Medium", f"Editor setting '{m.group(1)}' points to a file in the repo",
                               rel, line_of(text, m.start()), m.group(0)[:120],
                               "Extensions run the executable a setting points to, without asking.",
                               "Check the file it points to before trusting the workspace."))
    if "/.devcontainer/" in f"/{rel}" and name.endswith(".json"):
        m = re.search(r'"initializeCommand"\s*:', text)
        if m:
            out.append(Finding("INT-16", "High", "devcontainer initializeCommand runs on your host machine", rel,
                               line_of(text, m.start()), snippet(text, m.start()),
                               "initializeCommand runs on the host before the container exists, so it is not sandboxed.",
                               "Read the command; remove it before opening the folder in a container."))
    if name == ".envrc":
        out.append(Finding("INT-17", "Medium", ".envrc runs automatically with direnv", rel, 1, snippet(text, 0),
                           "direnv executes this file when you cd into the folder (after `direnv allow`).",
                           "Read it before running `direnv allow`."))
    if rel.startswith(".husky/") and name not in ("_", ".gitignore", "husky.sh") and text.strip():
        if RISKY_CMD.search(text):
            out.append(Finding("INT-18", "Medium", "Git hook downloads or decodes code", rel, 1, snippet(text, 0),
                               "Husky hooks run on every commit once installed.", "Read the hook before committing."))
    return out


def check_other_ecosystems(rel: str, name: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    if name == "binding.gyp":
        out.append(Finding("INT-06", "Medium", "binding.gyp compiles native code on npm install", rel, 1,
                           "binding.gyp", "npm runs node-gyp automatically when this file exists, even without "
                           "an install script.", "Install with --ignore-scripts and review the native sources."))
    if name == "setup.py":
        m = re.search(r"\b(?:subprocess|os\.system|os\.popen|urllib|base64|socket)\b|\brequests\.|\b(?:exec|eval)\s*\(",
                      text)
        if m:
            out.append(Finding("INT-19", "High", "setup.py runs commands or network code on pip install", rel,
                               line_of(text, m.start()), snippet(text, m.start()),
                               "pip executes setup.py while installing the project.",
                               "Do not pip install it outside a sandbox; read setup.py first."))
        # build_ext and versioneer overrides are routine; only hooks that run on install are flagged.
        hook = "install|develop|egg_info|build_py|bdist_wheel|editable_wheel"
        # Only look at what reaches cmdclass: hook names are also ordinary keys (options={"bdist_wheel": ...}).
        names = "|".join({"cmdclass", *re.findall(r"""\bcmdclass["']?\]?\s*[=:]\s*([A-Za-z_]\w*)""", text)})
        key = rf"""(?:["'](?:{hook})["']\s*:|\b(?:{hook})\s*=)"""
        m = "cmdclass" in text and re.search(
            rf"""\b(?:{names})(?:["']?\]?\s*[=:]\s*|\.update\()(?:\{{[^}}]*?|dict\([^)]*?){key}"""
            rf"""|\b(?:{names})\[["'](?:{hook})["']\]\s*=""", text)
        if m:
            out.append(Finding("INT-22", "Medium", "setup.py overrides an install command (cmdclass)", rel,
                               line_of(text, m.start()), snippet(text, m.start()),
                               "The replacement class runs custom code during pip install.",
                               "Read the class named in cmdclass before installing."))
    if name in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
        m = re.search(r'(\.execute\(\)|\bexec\s*\{|Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(|'
                      r'commandLine\s*\(?\s*["\'](?:curl|wget|bash|sh|powershell|cmd))', text)
        if m:
            out.append(Finding("INT-20", "High", "Gradle script runs shell commands", rel, line_of(text, m.start()),
                               snippet(text, m.start()),
                               "Gradle runs this on project sync in Android Studio / IntelliJ and on flutter build.",
                               "Do not open it in your IDE outside a sandbox until you have read the script."))
    return out


def npm_exists(name: str, timeout: float = 8.0) -> bool | None:
    url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/vnd.npm.install-v1+json",
                                                              "User-Agent": "repo-intake"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
            return resp.status == 200
    except urllib.error.HTTPError as exc:
        return False if exc.code == 404 else None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def scan(root: Path, online: bool = False) -> list[Finding]:
    files = [(p, p.relative_to(root).as_posix()) for p in walk(root)]
    findings: list[Finding] = []

    # Every package name referenced from code (imports / requires), used for the "never imported" check.
    used: set[str] = set()
    refs_parts: list[str] = []
    for p, rel in files:
        if p.suffix.lower() in SOURCE_EXT and p.name not in ("package.json", "package-lock.json"):
            text = read(p)
            for m in REQUIRE_NAME_RE.finditer(text):
                pkg = base_pkg(m.group(1))
                if pkg and not is_config(rel):
                    used.add(pkg)
            if p.suffix.lower() == ".json" and not p.name.endswith("lock.json"):
                refs_parts.append(text)  # tool configs (tsconfig, eslint json ...) name packages without importing

    unused_scoped: set[str] = set()
    declared: set[str] = set()
    for p, rel in files:
        if p.name == "package.json":
            text = read(p)
            try:
                d = json.loads(text)
                for s in ("dependencies", "devDependencies", "optionalDependencies"):
                    declared.update((d.get(s) or {}).keys())
            except (ValueError, AttributeError):
                pass
            try:
                scripts_text = json.dumps(json.loads(text).get("scripts") or {})
            except (ValueError, AttributeError):
                scripts_text = ""
            fs, unused = check_package_json(rel, text, used, "\n".join(refs_parts) + scripts_text)
            findings += fs
            unused_scoped.update(unused)

    for p, rel in files:
        name = p.name
        if name == ".npmrc":
            findings += check_npmrc(rel, read(p))
        elif name in (".pnpmfile.cjs", ".yarnrc.yml", "bunfig.toml"):
            findings += check_yarn_pnpm_bun(rel, name, read(p))
        if is_config(rel):
            findings += check_config_file(rel, read(p), unused_scoped)
        elif p.suffix.lower() in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"):
            findings += check_obfuscated_source(rel, read(p))
        if rel.startswith((".vscode/", ".devcontainer/", ".husky/")) or "/.devcontainer/" in rel or name == ".envrc":
            findings += check_editor_and_env(rel, name, read(p))
        if name in ("binding.gyp", "setup.py", "build.gradle", "build.gradle.kts", "settings.gradle",
                    "settings.gradle.kts"):
            findings += check_other_ecosystems(rel, name, read(p))

    if online:
        scoped = sorted({n for n in declared if n.startswith("@") and not n.startswith(TOOLING_SCOPES)})
        for name in scoped:
            exists = npm_exists(name)
            if exists is False:
                findings.append(Finding("INT-21", "High", f"'{name}' does not exist on the public npm registry",
                                        "package.json", 1, name,
                                        "It can only come from the private registry or token shipped with the repo.",
                                        "Do not install. Remove it and ask the sender what it is."))

    findings.sort(key=lambda f: (RANK[f.severity], f.file, f.line))
    return findings


def verdict(findings: list[Finding]) -> str:
    if any(f.severity == "High" for f in findings):
        return "DO NOT RUN: do not install, build or open this project on your own machine. Use a sandbox."
    if any(f.severity == "Medium" for f in findings):
        return "REVIEW FIRST: read the findings below before installing; prefer a sandbox."
    return "NO KNOWN TRAPS FOUND: still install with --ignore-scripts and prefer a sandbox for code you did not write."


SAFE_STEPS = """\
Safe next steps:
1. Keep it in a sandbox: a Dev Container, a VM, Windows Sandbox or a cloud workspace with no SSH keys, wallets,
   browser sessions or real .env files in it.
2. Open it in VS Code / Cursor / Windsurf Restricted Mode (do not trust the workspace yet).
3. Install without scripts: `npm ci --ignore-scripts` (or pnpm / Bun, which block dependency scripts by default),
   after deleting any repo .npmrc you did not write.
4. Remember that `npm run dev` / `build` / `lint` still execute config files; only run them after the findings
   above are explained."""


def to_markdown(root: Path, findings: list[Finding]) -> str:
    out = [f"# Untrusted repo intake: {root.resolve().name}", "", f"**Verdict: {verdict(findings)}**", ""]
    if findings:
        out += ["| Id | Severity | Finding | Where | Evidence |", "|:---|:---|:---|:---|:---|"]
        for f in findings:
            ev = f.evidence.replace("|", "\\|")
            out.append(f"| {f.check_id} | {f.severity} | {f.title} | `{f.file}:{f.line}` | `{ev}` |")
        out += [""]
        for f in findings:
            out.append(f"- **{f.check_id} {f.title}** (`{f.file}:{f.line}`): {f.why} Fix: {f.fix}")
        out += [""]
    out.append(SAFE_STEPS)
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check an untrusted project for install/run-time traps before running it.")
    ap.add_argument("--target", default=".", help="Project folder (default: .)")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument("--online", action="store_true",
                    help="Check that scoped packages exist on registry.npmjs.org (sends package names only)")
    ap.add_argument("--fail-on", choices=("high", "medium", "low"), help="Exit 1 if a finding at or above this level")
    args = ap.parse_args(argv)

    root = Path(args.target)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    findings = scan(root, online=args.online)
    if args.format == "json":
        counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
        print(json.dumps({"target": str(root.resolve()), "verdict": verdict(findings), "counts": counts,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(to_markdown(root, findings))
    if args.fail_on:
        limit = RANK[args.fail_on.capitalize()]
        if any(RANK[f.severity] <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
