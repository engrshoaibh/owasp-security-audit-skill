#!/usr/bin/env python3
"""Secure-start baseline check: is this project set up to stay secure from day one?

Checks the guard rails from references/secure-by-design.md (gitignore, lockfiles, secret scanning, CI security
gate, dependency updates, SECURITY.md, threat model, agent security rules, plus Flutter and web release
settings) and reports what is missing. With --write it copies the matching templates into the project, and never
overwrites an existing file.

Standard library only. Reads files; never runs project code and never touches the network.

Usage:
  python secure_start.py --target .                      # report (Markdown)
  python secure_start.py --target . --format json
  python secure_start.py --target . --write              # add missing template files
  python secure_start.py --target . --write --agents claude,cursor,antigravity,copilot
                                                         # security rules in each AI tool's native format
  python secure_start.py --target . --fail-on-missing    # exit 1 if a required control is missing (CI)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
TEMPLATES = SKILL_DIR / "templates"

SKIP_DIRS = {".git", "node_modules", ".dart_tool", "build", "dist", ".next", "vendor", ".venv", "venv", "Pods"}
MARKER = "<!-- security-rules: owasp-security-audit -->"
RULE_DESC = "Security rules (OWASP secure-by-design): authz, input validation, secrets, dependencies, AI-agent safety"

# Native, always-on rules file for each AI coding tool. Formats checked against each tool's docs (Dec 2026):
#   path: where --write puts the rules; header: frontmatter the tool needs; mode: create a file or append to one;
#   detect: files / folders that show the team uses the tool; also: other files the tool loads, where rules may
#   already live. Antigravity, Cursor, Windsurf / Devin and Copilot all load a root AGENTS.md, so rules there cover
#   them and no duplicate file is written; Claude Code and Gemini CLI need their own file.
AGENT_TARGETS: dict[str, dict] = {
    "claude": {
        "name": "Claude Code", "path": ".claude/rules/security.md", "mode": "create", "header": "",
        "detect": ("CLAUDE.md", ".claude"), "also": ("CLAUDE.md", ".claude/CLAUDE.md", ".claude/rules/*"),
    },
    "agents": {
        "name": "AGENTS.md agents (Codex and others)", "path": "AGENTS.md",
        "mode": "append", "header": "", "detect": ("AGENTS.md",), "also": (),
    },
    "gemini": {
        "name": "Gemini CLI", "path": "GEMINI.md", "mode": "append", "header": "",
        "detect": ("GEMINI.md", ".gemini"), "also": (),
    },
    "antigravity": {
        "name": "Google Antigravity", "path": ".agents/rules/security.md", "mode": "create",
        "header": f"---\ntrigger: always_on\ndescription: {RULE_DESC}\n---\n\n",
        "detect": (".agents",), "also": (".agents/rules/*", "GEMINI.md", "AGENTS.md"),
    },
    "cursor": {
        "name": "Cursor", "path": ".cursor/rules/security.mdc", "mode": "create",
        "header": f"---\ndescription: {RULE_DESC}\nglobs:\nalwaysApply: true\n---\n\n",
        "detect": (".cursor", ".cursorrules"), "also": (".cursor/rules/*", ".cursorrules", "AGENTS.md"),
    },
    "windsurf": {
        "name": "Windsurf / Devin", "path": ".windsurf/rules/security.md", "mode": "create",
        "header": f"---\ntrigger: always_on\ndescription: {RULE_DESC}\n---\n\n",
        "detect": (".windsurf", ".windsurfrules", ".devin"),
        "also": (".windsurf/rules/*", ".windsurfrules", ".devin/rules/*", ".devin/global_rules.md", "AGENTS.md"),
    },
    "copilot": {
        "name": "GitHub Copilot", "path": ".github/instructions/security.instructions.md", "mode": "create",
        "header": f"---\napplyTo: \"**\"\ndescription: {RULE_DESC}\n---\n\n",
        "detect": (".github/copilot-instructions.md", ".github/instructions"),
        "also": (".github/copilot-instructions.md", ".github/instructions/*", "AGENTS.md"),
    },
}
THREAT_MODEL_NAMES = ("SECURITY-DESIGN.md", "THREAT-MODEL.md", "THREAT_MODEL.md", "threat-model.md",
                      "docs/SECURITY-DESIGN.md", "docs/threat-model.md", "docs/THREAT_MODEL.md",
                      "docs/security/threat-model.md")
SECURITY_RULE_HINT = re.compile(r"(?i)(security rules|owasp|secure-by-design|never hardcode secrets|security-rules:)")
SECURITY_RULE_HINT_STRICT = re.compile(r"(?i)(security-rules: owasp-security-audit|security rules for ai coding agents)")
CI_SECURITY_HINT = re.compile(
    r"(?i)\b(gitleaks|trufflehog|osv-scanner|semgrep|codeql|loophole_scanner|trivy|snyk|npm audit|pip-audit|"
    r"dependency-review-action|bandit|checkov)\b")
SECRET_HOOK_HINT = re.compile(r"(?i)\b(gitleaks|trufflehog|detect-secrets|detect-private-key|git-secrets)\b")
LOCKFILES = {
    "package.json": ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"),
    "pubspec.yaml": ("pubspec.lock",),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "requirements.txt", "Pipfile.lock"),
    "Pipfile": ("Pipfile.lock",),
    "go.mod": ("go.sum",),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
}
GITIGNORE_NEEDS = {
    "all": (".env",),
    "flutter": ("key.properties", "*.jks"),
}


@dataclass
class Check:
    check_id: str
    title: str
    status: str  # "pass" | "missing" | "warn" | "n/a"
    required: bool
    detail: str
    fix: str
    template: str | None = None   # template file name under templates/
    dest: str | None = None       # where --write puts it
    refs: list[str] = field(default_factory=list)
    agent: str | None = None      # AGENT_TARGETS key for agent-rules checks


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def walk(root: Path, max_depth: int = 4):
    root_depth = len(root.parts)
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_symlink():
            continue
        if len(p.parts) - root_depth > max_depth:
            continue
        yield p


def detect_stack(root: Path) -> set[str]:
    stack: set[str] = set()
    names = {p.name for p in walk(root, 2) if p.is_file()}
    if "pubspec.yaml" in names:
        pub = read(root / "pubspec.yaml")
        stack.add("flutter" if re.search(r"^\s*flutter\s*:", pub, re.M) else "dart")
    if "package.json" in names:
        stack.add("node")
        pkg = read(root / "package.json")
        if re.search(r'"(next|react|vue|nuxt|svelte|@sveltejs/kit|@angular/core|vite|express|@nestjs/core|fastify)"', pkg):
            stack.add("web")
    if names & {"requirements.txt", "pyproject.toml", "Pipfile"}:
        stack.add("python")
        py = read(root / "requirements.txt") + read(root / "pyproject.toml")
        if re.search(r"(?i)\b(django|fastapi|flask|starlette)\b", py):
            stack.add("web")
    if (root / "go.mod").exists():
        stack.add("go")
    if (root / "firebase.json").exists():
        stack.add("firebase")
    if (root / "supabase").is_dir():
        stack.add("supabase")
    return stack


def gitignore_patterns(root: Path) -> list[str]:
    """Patterns from the root .gitignore plus the android/ and ios/ ones Flutter generates."""
    text = "\n".join(read(root / sub / ".gitignore") for sub in ("", "android", "ios"))
    return [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith(("#", "!"))]


def ignored(patterns: list[str], name: str) -> bool:
    """True if a file called `name` (or the glob `name` itself, e.g. *.jks) is covered by any pattern."""
    for pat in patterns:
        last = pat.rstrip("/").rsplit("/", 1)[-1]
        if last == name or fnmatch.fnmatch(name, last):
            return True
    return False


def any_text(paths, pattern: re.Pattern[str]) -> Path | None:
    for p in paths:
        if p.is_file() and pattern.search(read(p)):
            return p
    return None


def detect_agents(root: Path) -> list[str]:
    """AI coding tools the project already shows signs of using."""
    return [k for k, t in AGENT_TARGETS.items() if any((root / d).exists() for d in t["detect"])]


def resolve_agents(root: Path, spec: str) -> list[str]:
    if spec == "all":
        return list(AGENT_TARGETS)
    if spec == "auto":
        found = detect_agents(root)
        return found or ["agents"]
    keys = [k.strip().lower() for k in spec.split(",") if k.strip()]
    aliases = {"codex": "agents", "agents.md": "agents", "claude-code": "claude", "gemini-cli": "gemini",
               "devin": "windsurf", "vscode": "copilot", "github-copilot": "copilot"}
    keys = [aliases.get(k, k) for k in keys]
    unknown = [k for k in keys if k not in AGENT_TARGETS]
    if unknown:
        raise ValueError(f"unknown agent(s): {', '.join(unknown)}; choose from {', '.join(AGENT_TARGETS)}, all, auto")
    return list(dict.fromkeys(keys))


def agent_rules_body(stack: set[str]) -> str:
    parts = [MARKER, read(TEMPLATES / "agent-rules" / "core.md").strip()]
    if stack & {"flutter", "dart"}:
        parts.append(read(TEMPLATES / "agent-rules" / "flutter.md").strip())
    if "web" in stack:
        parts.append(read(TEMPLATES / "agent-rules" / "web.md").strip())
    return "\n\n".join(parts) + "\n"


def run_checks(root: Path, agents: list[str] | None = None) -> tuple[set[str], list[Check]]:
    stack = detect_stack(root)
    if agents is None:
        agents = resolve_agents(root, "auto")
    checks: list[Check] = []
    ref = "references/secure-by-design.md"

    # --- 0.3 Secrets ---
    pats = gitignore_patterns(root)
    needs = list(GITIGNORE_NEEDS["all"]) + (list(GITIGNORE_NEEDS["flutter"]) if "flutter" in stack else [])
    if not (root / ".gitignore").exists():
        checks.append(Check("SS-01", ".gitignore covers secrets", "missing", True, "No .gitignore.",
                            f"Create .gitignore that excludes {', '.join(needs)} and key files.", refs=[ref + " 0.3.1"]))
    else:
        missing = [n for n in needs if not ignored(pats, n)]
        checks.append(Check("SS-01", ".gitignore covers secrets", "missing" if missing else "pass", True,
                            f"Not ignored: {', '.join(missing)}" if missing else "Secrets and key files are ignored.",
                            f"Add {', '.join(missing)} to .gitignore." if missing else "", refs=[ref + " 0.3.1"]))

    # Local audit state (tracker sessions, write keys, PDFs) lives in .security-skill/ and is never committed.
    skill_ignored = ignored(pats, ".security-skill") or (root / ".security-skill" / ".gitignore").is_file()
    checks.append(Check("SS-15", "Audit tracker state ignored", "pass" if skill_ignored else "missing", False,
                        ".security-skill/ is ignored." if skill_ignored
                        else ".security-skill/ (tracker sessions, write keys, reports) is not in .gitignore.",
                        "" if skill_ignored else "Add `.security-skill/` to .gitignore.", dest=".gitignore",
                        refs=[ref + " 0.3.1"]))

    hook_files = [root / ".pre-commit-config.yaml", root / "lefthook.yml", root / ".lefthook.yml",
                  root / ".husky" / "pre-commit", root / ".git" / "hooks" / "pre-commit"]
    hook = any_text(hook_files, SECRET_HOOK_HINT)
    checks.append(Check("SS-02", "Secret scan before commit", "pass" if hook else "missing", False,
                        f"Found in {hook.relative_to(root)}." if hook else "No pre-commit secret scanner (gitleaks etc.).",
                        "" if hook else "Add a gitleaks pre-commit hook and run `pre-commit install`.",
                        template="pre-commit-config.yaml", dest=".pre-commit-config.yaml", refs=[ref + " 0.3.3"]))

    env_files = [p for p in root.glob(".env*") if p.is_file()]
    has_real_env = any(p.name == ".env" or (p.name.startswith(".env.") and not p.name.endswith(
        (".example", ".sample", ".template", ".dist"))) for p in env_files)
    has_example = any(p.name.endswith((".example", ".sample", ".template")) for p in env_files)
    if has_real_env:
        checks.append(Check("SS-03", ".env.example documents variables", "pass" if has_example else "warn", False,
                            ".env.example present." if has_example else ".env exists without an .env.example.",
                            "" if has_example else "Add .env.example with placeholder values only.",
                            refs=[ref + " 0.3.2"]))

    # --- 0.4 Dependencies ---
    for manifest, locks in LOCKFILES.items():
        if (root / manifest).exists():
            if manifest == "pubspec.yaml" and "flutter" not in stack:
                continue  # Dart library packages do not commit pubspec.lock; apps do
            found = [l for l in locks if (root / l).exists()]
            checks.append(Check("SS-04", f"Lockfile committed for {manifest}", "pass" if found else "missing", True,
                                f"Found {found[0]}." if found else f"{manifest} without a lockfile.",
                                "" if found else "Generate and commit the lockfile; install with frozen mode in CI.",
                                refs=[ref + " 0.4.1"]))

    updater = next((p for p in (root / ".github/dependabot.yml", root / ".github/dependabot.yaml",
                                root / "renovate.json", root / ".github/renovate.json", root / "renovate.json5")
                    if p.exists()), None)
    checks.append(Check("SS-05", "Automated dependency updates", "pass" if updater else "missing", True,
                        f"Found {updater.relative_to(root)}." if updater else "No Dependabot or Renovate config.",
                        "" if updater else "Add .github/dependabot.yml for each ecosystem, GitHub Actions included.",
                        template="dependabot.yml", dest=".github/dependabot.yml", refs=[ref + " 0.4.4"]))

    # --- 0.5 CI ---
    wf_dir = root / ".github" / "workflows"
    workflows = list(wf_dir.glob("*.y*ml")) if wf_dir.is_dir() else []
    other_ci = [root / ".gitlab-ci.yml", root / "bitbucket-pipelines.yml", root / "azure-pipelines.yml",
                root / ".circleci" / "config.yml"]
    ci_hit = any_text(workflows + other_ci, CI_SECURITY_HINT)
    checks.append(Check("SS-06", "CI security gate (secrets, SAST, SCA)", "pass" if ci_hit else "missing", True,
                        f"Security scan found in {ci_hit.relative_to(root)}." if ci_hit
                        else "No CI workflow runs a secret, SAST or dependency scan.",
                        "" if ci_hit else "Add the security workflow and make it a required status check.",
                        template="security-ci.yml", dest=".github/workflows/security.yml", refs=[ref + " 0.5"]))

    # --- 0.1 Kickoff docs ---
    sec = next((p for p in (root / "SECURITY.md", root / ".github/SECURITY.md", root / "docs/SECURITY.md")
                if p.exists()), None)
    checks.append(Check("SS-07", "SECURITY.md (vulnerability reporting)", "pass" if sec else "missing", False,
                        f"Found {sec.relative_to(root)}." if sec else "No SECURITY.md.",
                        "" if sec else "Add SECURITY.md with a private reporting channel and response time.",
                        refs=[ref + " 0.1.5"]))

    tm = next((root / n for n in THREAT_MODEL_NAMES if (root / n).exists()), None)
    checks.append(Check("SS-08", "Threat model / security design doc", "pass" if tm else "missing", True,
                        f"Found {tm.relative_to(root)}." if tm else "No SECURITY-DESIGN.md or threat model.",
                        "" if tm else "Fill in the one-page threat model and commit it.",
                        template="threat-model.md", dest="SECURITY-DESIGN.md", refs=[ref + " 0.1.2"]))

    for key in agents:
        t = AGENT_TARGETS[key]
        own = root / t["path"]
        hit = own if own.is_file() and MARKER in read(own) else None
        if not hit:
            candidates: list[Path] = []
            for pat in t["also"]:
                candidates += [p for p in root.glob(pat) if p.is_file()]
            # Our marker or our heading anywhere counts; a looser "security rules" heading counts only in the
            # tool's own files (AGENTS.md / GEMINI.md read by several tools are checked strictly).
            hit = any_text(candidates, SECURITY_RULE_HINT_STRICT) or any_text(
                [c for c in candidates if c.name not in ("AGENTS.md", "GEMINI.md")], SECURITY_RULE_HINT)
        checks.append(Check(
            "SS-09", f"Security rules for {t['name']}", "pass" if hit else "missing", True,
            f"Found in {hit.relative_to(root)}." if hit else f"No security rules where {t['name']} loads them.",
            "" if hit else f"Add {t['path']} so every {t['name']} session follows the security rules.",
            dest=t["path"], refs=[ref + " 0.9"], agent=key))

    # --- 0.8 Flutter ---
    if "flutter" in stack:
        gradle = next((p for p in (root / "android/app/build.gradle.kts", root / "android/app/build.gradle")
                       if p.exists()), None)
        if gradle:
            g = read(gradle)
            minify = re.search(r"(?:isMinifyEnabled\s*=\s*true|minifyEnabled\s*(?:=\s*)?true)", g)
            checks.append(Check("SS-10", "Android release build shrinks / obfuscates (R8)",
                                "pass" if minify else "warn", False,
                                "R8 enabled for a build type." if minify else f"No minify setting in {gradle.relative_to(root)}.",
                                "" if minify else "Set isMinifyEnabled = true and isShrinkResources = true in the release "
                                "build type; build with --obfuscate --split-debug-info.", refs=[ref + " 0.8.4"]))
            if re.search(r"signingConfig\s*=?\s*signingConfigs\.(?:getByName\(\"debug\"\)|debug)", g):
                checks.append(Check("SS-11", "Release build signed with a release key", "warn", False,
                                    "A build type is signed with the debug key (the Flutter template default for release).",
                                    "Create a release signing config that reads key.properties (git-ignored) or CI secrets.",
                                    refs=[ref + " 0.8.8"]))
        nsc = list(root.glob("android/app/src/main/res/xml/network_security_config.xml"))
        if (root / "android").is_dir():
            checks.append(Check("SS-12", "Android network security config", "pass" if nsc else "warn", False,
                                "network_security_config.xml present." if nsc
                                else "No network_security_config.xml (cleartext rules rely on defaults).",
                                "" if nsc else "Add a network_security_config.xml with cleartextTrafficPermitted=\"false\".",
                                refs=[ref + " 0.8.3"]))
        pub = read(root / "pubspec.yaml")
        secure = "flutter_secure_storage" in pub
        if "shared_preferences" in pub and not secure:
            checks.append(Check("SS-13", "Secure storage for tokens", "warn", False,
                                "Uses shared_preferences without flutter_secure_storage.",
                                "Store tokens and keys with flutter_secure_storage.", refs=[ref + " 0.8.2"]))

    # --- 0.7 Web ---
    if "web" in stack:
        pkg = read(root / "package.json")
        cfg_text = "".join(read(p) for p in root.glob("next.config.*")) + "".join(
            read(p) for p in root.glob("middleware.*")) + "".join(read(p) for p in root.glob("src/middleware.*"))
        py = read(root / "requirements.txt") + read(root / "pyproject.toml")
        headers = ('"helmet"' in pkg or "@fastify/helmet" in pkg or "Content-Security-Policy" in cfg_text
                   or "django-csp" in py or "secure" in py.lower().split())
        checks.append(Check("SS-14", "Security headers configured (CSP, HSTS ...)", "pass" if headers else "warn", False,
                            "Header middleware or CSP config found." if headers
                            else "No helmet / CSP / header config detected.",
                            "" if headers else "Set CSP, HSTS, nosniff, Referrer-Policy and frame-ancestors from day one.",
                            refs=[ref + " 0.7.1"]))
    return stack, checks


def write_templates(root: Path, checks: list[Check], stack: set[str]) -> list[str]:
    written = []
    body = agent_rules_body(stack)
    for c in checks:
        if c.status != "missing" or not c.dest:
            continue
        dest = root / c.dest
        if c.agent:
            t = AGENT_TARGETS[c.agent]
            covered = [p for pat in t["also"] for p in root.glob(pat) if p.is_file() and MARKER in read(p)]
            if covered:
                continue  # e.g. AGENTS.md written earlier in this run already reaches this tool
            if dest.exists():
                if t["mode"] != "append" or MARKER in read(dest):
                    continue  # never overwrite a file the team already owns
                with dest.open("a", encoding="utf-8") as fh:
                    fh.write("\n\n" + body)
                written.append(f"{c.dest} (appended)")
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(t["header"] + body, encoding="utf-8")
                written.append(c.dest)
            continue
        if c.check_id == "SS-15":  # append one ignore line; never rewrites the team's .gitignore
            existing = read(dest)
            sep = "" if not existing or existing.endswith("\n") else "\n"
            with dest.open("a", encoding="utf-8") as fh:
                fh.write(f"{sep}\n# OWASP security skill: local audit state (tracker, write keys, reports)\n"
                         ".security-skill/\n")
            written.append(".gitignore (.security-skill/ added)")
            continue
        if not c.template or dest.exists():
            continue
        src = TEMPLATES / c.template
        if not src.exists():
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        written.append(c.dest)
    return written


ICON = {"pass": "PASS", "missing": "MISSING", "warn": "WARN", "n/a": "N/A"}


def to_markdown(root: Path, stack: set[str], checks: list[Check], written: list[str], agents: list[str]) -> str:
    out = [f"# Secure-start baseline: {root.resolve().name}", "",
           f"Detected stack: {', '.join(sorted(stack)) or 'unknown'}",
           f"AI coding tools checked: {', '.join(AGENT_TARGETS[a]['name'] for a in agents)} "
           "(change with --agents)", "",
           "| Id | Control | Status | Detail | Fix |", "|:---|:---|:---|:---|:---|"]
    for c in checks:
        req = " (required)" if c.required and c.status == "missing" else ""
        out.append(f"| {c.check_id} | {c.title} | {ICON[c.status]}{req} | {c.detail} | {c.fix} |")
    missing = [c for c in checks if c.status == "missing" and c.required]
    out += ["", f"{sum(c.status == 'pass' for c in checks)} of {len(checks)} controls in place; "
            f"{len(missing)} required control(s) missing."]
    if written:
        out += ["", "Templates added (fill in the placeholders): " + ", ".join(written)]
    elif any(c.template and c.status == "missing" for c in checks):
        out += ["", "Run again with --write to add the missing template files (existing files are never overwritten)."]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check that a project has secure-by-design guard rails from day one.")
    ap.add_argument("--target", default=".", help="Project root (default: .)")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument("--write", action="store_true",
                    help="Copy missing templates into the project (never overwrites; appends rules to AGENTS.md)")
    ap.add_argument("--agents", default="auto",
                    help="AI coding tools to write security rules for: comma list of "
                         f"{', '.join(AGENT_TARGETS)}, or 'all', or 'auto' (tools the repo already uses; "
                         "AGENTS.md if none). Aliases: codex, devin, vscode.")
    ap.add_argument("--fail-on-missing", action="store_true", help="Exit 1 if a required control is missing")
    args = ap.parse_args(argv)

    root = Path(args.target)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    try:
        agents = resolve_agents(root, args.agents)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stack, checks = run_checks(root, agents)
    written = write_templates(root, checks, stack) if args.write else []
    if written:
        stack, checks = run_checks(root, agents)

    if args.format == "json":
        print(json.dumps({"target": str(root.resolve()), "stack": sorted(stack), "agents": agents,
                          "checks": [asdict(c) for c in checks], "written": written}, indent=2))
    else:
        print(to_markdown(root, stack, checks, written, agents))
    if args.fail_on_missing and any(c.status == "missing" and c.required for c in checks):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
