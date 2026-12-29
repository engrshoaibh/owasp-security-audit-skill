(function () {
  "use strict";

  var REPO_URL = "https://github.com/engrshoaibh/owasp-security-audit-skill";

  var HERO_MODES = {
    ai: {
      label: "Paste into your AI chat",
      code: "Install the OWASP security skill from " + REPO_URL + " for this AI tool.",
      note: "No terminal needed — your AI downloads and places the skill in the right folder for itself."
    },
    claude: {
      label: "Claude Code plugin CLI",
      code: "claude plugin marketplace add engrshoaibh/owasp-security-audit-skill\nclaude plugin install owasp-security-audit@owasp-security-audit-skill",
      note: "Installs once and updates cleanly with /plugin."
    },
    clone: {
      label: "Project-local git clone",
      code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      note: "Works across Antigravity, Cursor, Windsurf, Copilot, Cline, and Aider. See Setup below for each tool's rule file."
    }
  };

  var TOOL_GUIDES = {
    claude: {
      name: "Claude Code",
      scope: "Plugin, global, or single project",
      desc: "Install as a plugin for easy updates with /plugin, or clone directly into your personal or project skills folder.",
      step1Label: "Step 1 — Run this command in your terminal",
      step1Meta: "Terminal (plugin)",
      step1Code: "claude plugin marketplace add engrshoaibh/owasp-security-audit-skill\nclaude plugin install owasp-security-audit@owasp-security-audit-skill",
      step2Label: "Alternative — Install directly with git clone",
      step2Meta: "All projects (use .claude/skills/... for one repo)",
      step2Code: "git clone --depth 1 " + REPO_URL + ".git ~/.claude/skills/owasp-security-audit",
      note: "To share the skill with your whole team inside one repository, clone it into .claude/skills/owasp-security-audit and commit that folder."
    },
    antigravity: {
      name: "Google Antigravity",
      scope: "Single project or global",
      desc: "Antigravity loads skills automatically from .agents/skills/ in a project or ~/.gemini/config/skills/ globally.",
      step1Label: "Step 1 — Install for one project",
      step1Meta: "Project folder",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      step2Label: "Alternative — Install for all projects (app and CLI)",
      step2Meta: "Global skills folder",
      step2Code: "git clone --depth 1 " + REPO_URL + ".git ~/.gemini/config/skills/owasp-security-audit",
      note: "No extra instruction file is needed — Antigravity detects SKILL.md automatically."
    },
    cursor: {
      name: "Cursor",
      scope: "Project folder + .mdc rule",
      desc: "Clone the skill into your project, then add a short Cursor rule file pointing to SKILL.md.",
      step1Label: "Step 1 — Run this command inside your project folder",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      step2Label: "Step 2 — Create .cursor/rules/security-skill.mdc and paste this",
      step2Meta: ".cursor/rules/security-skill.mdc",
      step2Code: "---\ndescription: Secure-by-design setup, security audit, OWASP review, find vulnerabilities\nalwaysApply: false\n---\nFor security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md\n(SKILL_DIR = .agents/skills/owasp-security-audit).",
      note: "Commit both files so teammates get the skill when they open the project in Cursor."
    },
    windsurf: {
      name: "Windsurf",
      scope: "Project folder + rule file",
      desc: "Clone the skill into your project, then add a Windsurf rule file using model_decision trigger.",
      step1Label: "Step 1 — Run this command inside your project folder",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      step2Label: "Step 2 — Create .windsurf/rules/security-skill.md and paste this",
      step2Meta: ".windsurf/rules/security-skill.md",
      step2Code: "---\ntrigger: model_decision\ndescription: Secure-by-design setup, security audit, OWASP review, find vulnerabilities\n---\nFor security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md\n(SKILL_DIR = .agents/skills/owasp-security-audit).",
      note: "Windsurf loads the skill on demand whenever you ask about security setup or audits."
    },
    copilot: {
      name: "GitHub Copilot",
      scope: "Project folder + copilot-instructions.md",
      desc: "Clone the skill into your project and point Copilot at SKILL.md from .github/copilot-instructions.md.",
      step1Label: "Step 1 — Run this command inside your project folder",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      step2Label: "Step 2 — Create .github/copilot-instructions.md and paste this",
      step2Meta: ".github/copilot-instructions.md",
      step2Code: "For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md\n(SKILL_DIR = .agents/skills/owasp-security-audit).",
      note: "Copilot also reads AGENTS.md — if that file already points at the skill, you do not need a second copy."
    },
    gemini: {
      name: "Gemini CLI",
      scope: "Global skills folder",
      desc: "Clone the skill once into Gemini CLI's personal skills directory so it is available across all projects.",
      step1Label: "Step 1 — Run this command in your terminal",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git ~/.gemini/skills/owasp-security-audit",
      step2Label: "Optional — If your version does not auto-load skills, add this to GEMINI.md",
      step2Meta: "GEMINI.md",
      step2Code: "## Security\nFor security setup or audits, read and follow ~/.gemini/skills/owasp-security-audit/SKILL.md\n(SKILL_DIR = ~/.gemini/skills/owasp-security-audit).",
      note: "You can also ask Gemini CLI to verify it loaded by typing: What can the security skill do?"
    },
    cline: {
      name: "Cline",
      scope: "Project folder + .clinerules",
      desc: "Clone the skill into your project and create a .clinerules file so Cline knows where to read SKILL.md.",
      step1Label: "Step 1 — Run this command inside your project folder",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      step2Label: "Step 2 — Create .clinerules and paste this",
      step2Meta: ".clinerules",
      step2Code: "For security setup or audits, read and follow .agents/skills/owasp-security-audit/SKILL.md\n(SKILL_DIR = .agents/skills/owasp-security-audit).",
      note: "Commit .clinerules to share the same security checklist with anyone else using Cline on the repo."
    },
    aider: {
      name: "Aider",
      scope: "Project folder + --read flag",
      desc: "Clone the skill into your project, then pass SKILL.md with --read or save it in .aider.conf.yml.",
      step1Label: "Step 1 — Run this command inside your project folder",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git .agents/skills/owasp-security-audit",
      step2Label: "Step 2 — Add this to .aider.conf.yml (or run aider --read .agents/skills/owasp-security-audit/SKILL.md)",
      step2Meta: ".aider.conf.yml",
      step2Code: "read:\n  - .agents/skills/owasp-security-audit/SKILL.md",
      note: "Using .aider.conf.yml keeps the skill loaded automatically every time you start Aider in this project."
    },
    codex: {
      name: "OpenAI Codex & AGENTS.md tools",
      scope: "Global folder + AGENTS.md",
      desc: "Clone once globally and point your project's AGENTS.md file at SKILL.md.",
      step1Label: "Step 1 — Run this command in your terminal",
      step1Meta: "Terminal",
      step1Code: "git clone --depth 1 " + REPO_URL + ".git ~/.agents/skills/owasp-security-audit",
      step2Label: "Step 2 — Add these lines to your project's AGENTS.md",
      step2Meta: "AGENTS.md",
      step2Code: "## Security\nFor security setup or audits, read and follow ~/.agents/skills/owasp-security-audit/SKILL.md\n(SKILL_DIR = ~/.agents/skills/owasp-security-audit).",
      note: "Works with OpenAI Codex and any other AI coding agent that reads AGENTS.md."
    }
  };

  var DASHBOARD_VIEWS = {
    web: {
      src: "tracker-dashboard.png",
      width: "1440",
      height: "1058",
      alt: "Live audit tracker dashboard showing the 6-step audit pipeline, 19 web security controls, and findings feed",
      caption: "Web audit view: 6-step pipeline, 19 tracking-sheet controls, gate approvals, and live findings feed."
    },
    mobile: {
      src: "tracker-dashboard-mobile.png",
      width: "1440",
      height: "1123",
      alt: "Live audit tracker dashboard for a Flutter app showing 20 mobile security controls with two unused controls hidden",
      caption: "Mobile / Flutter view: 20 MASVS-aligned controls, with controls your app does not use hidden automatically."
    }
  };

  function copyText(text, button) {
    var originalLabel = button.getAttribute("data-label") || button.textContent;
    if (!button.getAttribute("data-label")) {
      button.setAttribute("data-label", originalLabel);
    }

    function onCopied() {
      button.textContent = "Copied";
      button.classList.add("is-copied");
      window.setTimeout(function () {
        button.textContent = originalLabel;
        button.classList.remove("is-copied");
      }, 1600);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(onCopied).catch(function () {
        fallbackCopy(text, onCopied);
      });
    } else {
      fallbackCopy(text, onCopied);
    }
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      done();
    } catch (e) {
      // Ignore copy failure in restricted contexts
    }
    document.body.removeChild(ta);
  }

  // Hero mode toggle
  var heroTabs = document.querySelectorAll("#hero-mode-tabs .seg-btn");
  var heroLabel = document.getElementById("hero-code-label");
  var heroCode = document.getElementById("hero-code-block");
  var heroNote = document.getElementById("hero-mode-note");
  var heroCopy = document.getElementById("hero-copy-btn");

  heroTabs.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var mode = btn.getAttribute("data-mode");
      var entry = HERO_MODES[mode];
      if (!entry) return;
      heroTabs.forEach(function (t) {
        t.setAttribute("aria-selected", t === btn ? "true" : "false");
      });
      heroLabel.textContent = entry.label;
      heroCode.textContent = entry.code;
      heroNote.textContent = entry.note;
    });
  });

  if (heroCopy && heroCode) {
    heroCopy.addEventListener("click", function () {
      copyText(heroCode.textContent, heroCopy);
    });
  }

  // Setup tool tabs
  var toolTabs = Array.prototype.slice.call(document.querySelectorAll("#tool-tabs .tool-tab"));
  var setupPanel = document.getElementById("setup-panel");
  var setupName = document.getElementById("setup-tool-name");
  var setupScope = document.getElementById("setup-tool-scope");
  var setupDesc = document.getElementById("setup-tool-desc");
  var step1Label = document.getElementById("setup-step1-label");
  var step1Meta = document.getElementById("setup-step1-meta");
  var step1Code = document.getElementById("setup-step1-code");
  var step2Label = document.getElementById("setup-step2-label");
  var step2Meta = document.getElementById("setup-step2-meta");
  var step2Code = document.getElementById("setup-step2-code");
  var setupNote = document.getElementById("setup-tool-note");
  var copy1 = document.getElementById("setup-copy-1");
  var copy2 = document.getElementById("setup-copy-2");

  function selectTool(btn) {
    var key = btn.getAttribute("data-tool");
    var data = TOOL_GUIDES[key];
    if (!data) return;

    toolTabs.forEach(function (t) {
      t.setAttribute("aria-selected", t === btn ? "true" : "false");
    });

    setupPanel.setAttribute("aria-labelledby", btn.id);
    setupName.textContent = data.name;
    setupScope.textContent = data.scope;
    setupDesc.textContent = data.desc;
    step1Label.textContent = data.step1Label;
    step1Meta.textContent = data.step1Meta;
    step1Code.textContent = data.step1Code;
    step2Label.textContent = data.step2Label;
    step2Meta.textContent = data.step2Meta;
    step2Code.textContent = data.step2Code;
    setupNote.textContent = data.note;
  }

  toolTabs.forEach(function (btn, index) {
    btn.addEventListener("click", function () {
      selectTool(btn);
    });
    btn.addEventListener("keydown", function (ev) {
      var nextIndex = -1;
      if (ev.key === "ArrowRight") nextIndex = (index + 1) % toolTabs.length;
      if (ev.key === "ArrowLeft") nextIndex = (index - 1 + toolTabs.length) % toolTabs.length;
      if (ev.key === "Home") nextIndex = 0;
      if (ev.key === "End") nextIndex = toolTabs.length - 1;
      if (nextIndex !== -1) {
        ev.preventDefault();
        toolTabs[nextIndex].focus();
        selectTool(toolTabs[nextIndex]);
      }
    });
  });

  if (copy1 && step1Code) {
    copy1.addEventListener("click", function () {
      copyText(step1Code.textContent, copy1);
    });
  }

  if (copy2 && step2Code) {
    copy2.addEventListener("click", function () {
      copyText(step2Code.textContent, copy2);
    });
  }

  // Prompt copy buttons
  document.querySelectorAll("[data-prompt]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      copyText(btn.getAttribute("data-prompt"), btn);
    });
  });

  // Dashboard screenshot switcher
  var viewBtns = document.querySelectorAll("[data-view]");
  var dashImg = document.getElementById("dashboard-img");
  var dashCap = document.getElementById("dashboard-caption");

  viewBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var view = btn.getAttribute("data-view");
      var entry = DASHBOARD_VIEWS[view];
      if (!entry) return;
      viewBtns.forEach(function (b) {
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      dashImg.setAttribute("src", entry.src);
      dashImg.setAttribute("width", entry.width);
      dashImg.setAttribute("height", entry.height);
      dashImg.setAttribute("alt", entry.alt);
      dashCap.textContent = entry.caption;
    });
  });
})();
