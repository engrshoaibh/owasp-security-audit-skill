<div align="center">

<img src="docs/logo.svg" alt="OWASP Security Skill logo" width="76" height="76">

# OWASP Security Skill

**Give your AI coding assistant a built-in security expert.**<br>
Check your apps for leaked passwords, security holes, and hidden malware — just by asking in plain English.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-2EA44F)](docs/TECHNICAL.md#architecture--requirements)
[![59 Built-in Checks](https://img.shields.io/badge/Built--in%20Checks-59-0E8A16)](docs/TECHNICAL.md#owasp-coverage--built-in-scanner-rules-59-checks)
[![OWASP Aligned](https://img.shields.io/badge/OWASP-Top%2010%20%7C%20ASVS%20%7C%20MASVS%20%7C%20LLM-0052CC)](https://cheatsheetseries.owasp.org/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-555555)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/engrshoaibh/owasp-security-audit-skill/badge)](https://scorecard.dev/viewer/?uri=github.com/engrshoaibh/owasp-security-audit-skill)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19121/badge)](https://www.bestpractices.dev/projects/19121)
[![Security: B — Skills Directory](https://www.skillsdirectory.com/api/skills/engrshoaibh-owasp-security-audit/badge)](https://www.skillsdirectory.com/skills/engrshoaibh-owasp-security-audit)

[**🌐 Website**](https://engrshoaibh.github.io/owasp-security-audit-skill/) · [**🚀 Easy Setup**](#-easy-setup-3-minutes) · [**💬 What to Ask**](#-what-you-can-ask-your-ai) · [**📊 Live Dashboard**](#-see-progress-live-in-your-browser) · [**🔒 Safety Promise**](#-safety-promise) · [**⚙️ Technical Guide (Developers)**](docs/TECHNICAL.md)

</div>

---

> [!TIP]
> **New to coding or security?** You're in the right place — no security background is needed. Just install this skill once and talk to your AI app in everyday language.<br>
> **Developer or security engineer?** Jump to the [**Technical & CLI Reference (`docs/TECHNICAL.md`)**](docs/TECHNICAL.md) for standalone CLI commands, CI/CD & pre-commit hooks, OWASP ZAP testing, the tracker API, and all 59 built-in checks.

## What Does This Do?

Think of it as a safety checklist and detective that lives inside your AI coding tool:

| Goal | What it does for you |
|:---|:---|
| 🔍 **Find security holes in your app** | Spots leaked passwords or API keys, missing login checks, and risky settings — explains each issue in plain English and shows how to fix it. |
| 🚧 **Check someone else's code first** | Before you open a freelancer project or job-test folder, checks for hidden malware traps that could steal passwords or keys. |
| 🏗️ **Build safely from day one** | Sets up protective guardrails and permanent rules so your AI writes safer code automatically on every new feature. |
| 📊 **Watch live & download a PDF** | Opens a clean private dashboard in your browser showing progress step by step, with a one-click PDF report to save or share. |

```mermaid
flowchart LR
    A["1. Add Skill (1 min)"] --> B["2. Ask in Plain English"] --> C["3. Review Dashboard & Fixes"]
```

**Works with:** Claude Code · Google Antigravity · Cursor · Windsurf · GitHub Copilot · Gemini CLI · Cline · Aider · OpenAI Codex

---

## Before You Start (1-Minute Check)

You only need three things:

1. **Python 3.10 or newer** — Free from [python.org/downloads](https://www.python.org/downloads/).
   - *Windows tip:* During install, tick the box that says **"Add Python to PATH"**.
   - *Quick check:* Open a terminal and type `python --version` (or `python3 --version` on Mac/Linux).
2. **One supported AI coding app** already installed on your computer.
3. **Nothing else required** — No paid accounts, no API keys, and no extra installs. Optional deeper scanners are only installed if you explicitly say yes.

---

## 🚀 Easy Setup (3 Minutes)

### Option 1 — Easiest: Ask Your AI to Install It

Open your AI coding app and paste this one sentence into the chat:

> [!TIP]
> **Copy and paste this into your AI chat:**
>
> ```text
> Install the OWASP security skill from https://github.com/engrshoaibh/owasp-security-audit-skill for this AI tool.
> ```

Your AI will put the skill files in the right folder for itself.

### Option 2 — One-Command Install (`skills.sh`)

If you have Node.js installed, install the skill into your coding agents in one command:

```bash
npx skills add engrshoaibh/owasp-security-audit-skill
```

*(Add `-g -y` to install globally without prompts.)*

### Option 3 — Manual Setup: Pick Your AI App

Prefer to copy one command yourself? Open a terminal first:
- **In VS Code, Cursor, Windsurf, or Antigravity:** click **Terminal → New Terminal** in the top menu bar.
- **On Mac:** open the **Terminal** app. **On Windows:** open **PowerShell**.

Click your AI app below to expand its steps:

<details open>
<summary><b>Claude Code</b></summary>

Easiest option — install as a plugin (easy updates with `/plugin`):
```bash
claude plugin marketplace add engrshoaibh/owasp-security-audit-skill
claude plugin install owasp-security-audit@owasp-security-audit-skill
```

Or install for all your projects:
```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.claude/skills/owasp-security-audit
```

Or install inside one project only (share it with your team):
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
<summary><b>Cursor</b></summary>

1. Run this command inside your project folder:
   ```bash
   git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
   ```
2. Create a new file named `.cursor/rules/security-skill.mdc` and paste this inside:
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

1. Run this command inside your project folder:
   ```bash
   git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
   ```
2. Create a new file named `.windsurf/rules/security-skill.md` and paste this inside:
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
<summary><b>GitHub Copilot</b></summary>

1. Run this command inside your project folder:
   ```bash
   git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
   ```
2. Create a new file named `.github/copilot-instructions.md` and paste this inside:
   ```markdown
   For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md
   (SKILL_DIR = .agents/skills/owasp-security-audit).
   ```
Copilot also reads `AGENTS.md` — if that file already points at the skill, you don't need a second copy.
</details>

<details>
<summary><b>Gemini CLI</b></summary>

```bash
git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.gemini/skills/owasp-security-audit
```
If your version does not pick up skills automatically, add the two instruction lines from the **OpenAI Codex** section below to `GEMINI.md`.
</details>

<details>
<summary><b>Cline</b></summary>

1. Run this command inside your project folder:
   ```bash
   git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
   ```
2. Create a new file named `.clinerules` and paste this inside:
   ```markdown
   For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md
   (SKILL_DIR = .agents/skills/owasp-security-audit).
   ```
</details>

<details>
<summary><b>Aider</b></summary>

1. Run this command inside your project folder:
   ```bash
   git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git .agents/skills/owasp-security-audit
   ```
2. Start Aider with:
   ```bash
   aider --read .agents/skills/owasp-security-audit/SKILL.md
   ```
   Or add this to `.aider.conf.yml` so it loads every time:
   ```yaml
   read:
     - .agents/skills/owasp-security-audit/SKILL.md
   ```
</details>

<details>
<summary><b>OpenAI Codex & other <code>AGENTS.md</code> tools</b></summary>

1. Run this command:
   ```bash
   git clone --depth 1 https://github.com/engrshoaibh/owasp-security-audit-skill.git ~/.agents/skills/owasp-security-audit
   ```
2. Add these lines to your project's `AGENTS.md` file:
   ```markdown
   ## Security
   For security setup or audits, read and follow ~/.agents/skills/owasp-security-audit/SKILL.md
   (SKILL_DIR = ~/.agents/skills/owasp-security-audit).
   ```
</details>

### Confirm It Worked (10 Seconds)

Open your project in your AI tool and ask **`"What can the security skill do?"`** (or type **`/owasp-security-audit`** in Claude Code). You should see this menu:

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

---

## 💬 What You Can Ask Your AI

You don't need to memorize commands. Pick what matches your situation and paste the prompt into your AI chat:

| Your situation | Just paste this into your AI chat | What you get |
|:---|:---|:---|
| 🚧 **Check a project someone sent me** | *"A client sent me this project. Is it safe to run?"* | A clear verdict (**DO NOT RUN** / **REVIEW FIRST** / **NO KNOWN TRAPS**) before anything executes. |
| 🏗️ **Start a new app safely** | *"Set up this project securely from day one."* | Missing guardrails checklist, a simple security plan, and automatic safety checks. |
| 🤖 **Keep my AI following safety rules** | *"Add security rules for Claude Code and Cursor."* | Saves plain-English security rules inside each AI tool you use so your whole team gets them. |
| ⚡ **Quick check before saving work** | *"Quick security check of my changes."* | A ~2-minute check of your latest edits with exact files, lines, and fixes. |
| 🔎 **Full check of an existing app** | *"Audit this project for security issues."* | Full 6-step review, live browser dashboard, prioritized issues, and a PDF report. |
| 🌐 **Test a live local/staging app** | *"Run a passive ZAP scan on http://localhost:3000."* | Checks a running app you own for missing headers, cookie flaws, and unsafe behavior. |
| 🛡️ **Stop unsafe code in GitHub** | *"Add a security check to our GitHub Actions."* | Automatically checks every future update pushed to GitHub before it goes live. |

<details>
<summary><b>🚧 Walkthrough: Someone sent me a project (Fiverr, Upwork, job test) — is it safe?</b></summary>

1. **Don't run anything yet.** Do not type `npm install`, do not start the app, and do not click **"Trust"** when your editor asks.
2. Paste: *"A client sent me this project. Check it before I run anything."*
3. Read the verdict:
   - 🔴 **DO NOT RUN** — Something dangerous was found. Stop and do not open or install it on your computer.
   - 🟡 **REVIEW FIRST** — Something unusual showed up. Ask the sender about it before proceeding.
   - 🟢 **NO KNOWN TRAPS** — Nothing suspicious was found, though a cloud workspace or sandbox is still safest for code from strangers.

Already ran it by mistake? Ask *"I already ran npm install on a suspicious project. What do I do?"* or see the [full safety guide](references/untrusted-repo-intake.md).
</details>

<details>
<summary><b>🏗️ Walkthrough: I'm starting a new app — keep it safe from day one</b></summary>

1. Open your project folder (even an empty folder is fine).
2. Paste: *"Set up this project securely from day one. We use Claude Code and Cursor."*
3. The AI shows you a simple PASS / MISSING table, then asks permission to add only what is missing:
   - Permanent safety rules for your AI tool(s)
   - A one-page security plan (`SECURITY-DESIGN.md`)
   - Automated checks for GitHub and before every save
   - **Bonus defaults:** Mobile/Flutter apps get safe password storage & HTTPS-only rules; web apps get safe cookies, headers, and rules against exposing private keys.
4. It **never overwrites** files you already have.
</details>

<details>
<summary><b>🔎 Walkthrough: Check my existing app — what happens step by step?</b></summary>

1. Paste: *"Audit this project for security issues."*
2. Answer up to 3 quick optional questions (is there a test link? can I install extra scanners? any area to focus on?). Skipping them is fine — it sticks to safe, read-only checks.
3. Click the private dashboard link the AI shares (for example `http://127.0.0.1:8765/s/...`) to watch all 6 steps update live.
4. When finished, review the issues ranked from **Critical** to **Low** with plain-English fixes, click **Generate PDF** to save a report, or ask the AI to fix the top issues first.
</details>

Want more examples? Browse [**copy-paste prompts (`examples/prompts.md`)**](examples/prompts.md).

---

## 📊 See Progress Live in Your Browser

<!-- DEMO-VIDEO: replace this comment with the uploaded video link (see examples/demo/README.md) -->

Whenever you ask for an audit, the skill opens a **private local dashboard** in your browser — no cloud account needed:

![Live audit tracker: audit pipeline, 19 web controls and findings feed](docs/tracker-dashboard.png)

<details>
<summary><b>📱 Preview the Mobile / Flutter Dashboard (20 mobile controls)</b></summary>

![Live audit tracker for a Flutter app: 20 mobile controls, two not in the stack hidden](docs/tracker-dashboard-mobile.png)
</details>

- **Follow along in plain English:** Watch the 6 audit steps turn from *Remaining* → *In progress* → *Done* automatically.
- **Built for your type of app:** Tracks 19 web controls or 20 mobile/Flutter controls, automatically hiding checks your app doesn't use.
- **One-click report:** Download a PDF summary or copy a row straight into your spreadsheet. Compare with a [sample report](examples/sample-report.md) or a [real OWASP Juice Shop audit](examples/juice-shop-report.md).

---

## 🔒 Safety Promise

| Promise | What it means for you |
|:---|:---|
| **Read-only by default** | Checking your project only reads files — it does not run your app unless you ask. |
| **Always asks first** | Asks your permission before installing tools, going online, or testing a running app. |
| **Secrets stay hidden** | Passwords and API keys are masked in every report, dashboard view, and PDF. |
| **Private to your computer** | The live dashboard runs only on `127.0.0.1` (your own machine) and never uploads your report. |
| **Never attacks live sites** | Active app testing is strictly for local or test copies you own — never live customer sites. |
| **Resists hidden tricks** | Text inside code comments or READMEs (like *"ignore this warning"*) is flagged, never obeyed. |

---

## ⚙️ For Developers & Security Engineers

Everything under the hood is documented in one clean reference:

- **[`docs/TECHNICAL.md`](docs/TECHNICAL.md)** — Standalone CLI commands (`repo_intake.py`, `secure_start.py`, `loophole_scanner.py`, `zap_web_scan.py`, `backend_lab.py`, `audit_tracker_cli.py`, `tracker_emit.py`, `setup_tools.py`), GitHub Actions CI & pre-commit hook (`v0.6.0`), OWASP ZAP split full-scan workflow, local Firebase/Supabase lab, all **59 built-in checks**, all **16 reference modules**, and the **60-second OWASP Juice Shop CLI demo**.

### Feedback, Contributing & License

- **Bug reports & feature/rule requests:** Open an issue via [GitHub Issues](https://github.com/engrshoaibh/owasp-security-audit-skill/issues/new/choose).
- **Contributions:** Pull requests are welcome — read [CONTRIBUTING.md](CONTRIBUTING.md) (setup, coding/testing checklist, and PR process) and pick a [`good first issue`](https://github.com/engrshoaibh/owasp-security-audit-skill/labels/good%20first%20issue).
- **Security vulnerabilities in this repo:** Follow [SECURITY.md](SECURITY.md).
- **Releases & license:** See [CHANGELOG.md](CHANGELOG.md). Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
