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
AGENT_RULE_FILES = ("CLAUDE.md", "AGENTS.md", "GEMINI.md", ".github/copilot-instructions.md", ".windsurfrules",
                    ".cursorrules")
AGENT_RULE_DIRS = (".cursor/rules", ".windsurf/rules", ".claude/rules")
THREAT_MODEL_NAMES = ("SECURITY-DESIGN.md", "THREAT-MODEL.md", "THREAT_MODEL.md", "threat-model.md",
                      "docs/SECURITY-DESIGN.md", "docs/threat-model.md", "docs/THREAT_MODEL.md",
                      "docs/security/threat-model.md")
SECURITY_RULE_HINT = re.compile(r"(?i)(security rules|owasp|secure-by-design|never hardcode secrets|security-rules:)")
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


def run_checks(root: Path) -> tuple[set[str], list[Check]]:
    stack = detect_stack(root)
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

    rule_paths = [root / f for f in AGENT_RULE_FILES]
    for d in AGENT_RULE_DIRS:
        if (root / d).is_dir():
            rule_paths += list((root / d).glob("*"))
    agent_hit = any_text(rule_paths, SECURITY_RULE_HINT)
    checks.append(Check("SS-09", "Security rules for AI coding agents", "pass" if agent_hit else "missing", True,
                        f"Found in {agent_hit.relative_to(root)}." if agent_hit
                        else "No security rules in CLAUDE.md / AGENTS.md / .cursor/rules.",
                        "" if agent_hit else "Add the agent security rules so every coding session follows them.",
                        template="AGENTS.security.md", dest="AGENTS.md", refs=[ref + " 0.9"]))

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


def write_templates(root: Path, checks: list[Check]) -> list[str]:
    written = []
    for c in checks:
        if c.status not in ("missing",) or not c.template or not c.dest:
            continue
        src = TEMPLATES / c.template
        dest = root / c.dest
        if not src.exists():
            continue
        if dest.exists():
            if c.template == "AGENTS.security.md":
                # Append the rules to an existing AGENTS.md rather than overwrite it.
                existing = read(dest)
                if "security-rules: owasp-security-audit" not in existing:
                    with dest.open("a", encoding="utf-8") as fh:
                        fh.write("\n\n" + read(src))
                    written.append(f"{c.dest} (appended)")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        written.append(c.dest)
    return written


ICON = {"pass": "PASS", "missing": "MISSING", "warn": "WARN", "n/a": "N/A"}


def to_markdown(root: Path, stack: set[str], checks: list[Check], written: list[str]) -> str:
    out = [f"# Secure-start baseline: {root.resolve().name}", "",
           f"Detected stack: {', '.join(sorted(stack)) or 'unknown'}", "",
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
    ap.add_argument("--fail-on-missing", action="store_true", help="Exit 1 if a required control is missing")
    args = ap.parse_args(argv)

    root = Path(args.target)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    stack, checks = run_checks(root)
    written = write_templates(root, checks) if args.write else []
    if written:
        stack, checks = run_checks(root)

    if args.format == "json":
        print(json.dumps({"target": str(root.resolve()), "stack": sorted(stack),
                          "checks": [asdict(c) for c in checks], "written": written}, indent=2))
    else:
        print(to_markdown(root, stack, checks, written))
    if args.fail_on_missing and any(c.status == "missing" and c.required for c in checks):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
