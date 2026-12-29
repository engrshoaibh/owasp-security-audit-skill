(function () {
  "use strict";

  var REPO_URL = "https://github.com/engrshoaibh/owasp-security-audit-skill";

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

  // Setup Mode Switcher (Ask Your AI vs Manual 9 Tools)
  var modeBtns = document.querySelectorAll("[data-setup-mode]");
  var aiView = document.getElementById("setup-ai-view");
  var manualView = document.getElementById("setup-manual-view");

  modeBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var mode = btn.getAttribute("data-setup-mode");
      modeBtns.forEach(function (b) {
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      if (mode === "manual") {
        aiView.setAttribute("hidden", "");
        manualView.removeAttribute("hidden");
      } else {
        manualView.setAttribute("hidden", "");
        aiView.removeAttribute("hidden");
      }
      if (window.ScrollTrigger && typeof window.ScrollTrigger.refresh === "function") {
        window.ScrollTrigger.refresh();
      }
    });
  });

  var aiCopy = document.getElementById("ai-install-copy");
  var aiText = document.getElementById("ai-install-text");
  if (aiCopy && aiText) {
    aiCopy.addEventListener("click", function () {
      copyText(aiText.textContent, aiCopy);
    });
  }

  var npxCopy = document.getElementById("npx-install-copy");
  var npxText = document.getElementById("npx-install-text");
  if (npxCopy && npxText) {
    npxCopy.addEventListener("click", function () {
      copyText(npxText.textContent, npxCopy);
    });
  }

  // 9-Tool Setup Tabs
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

  // Prompt Copy Buttons
  document.querySelectorAll("[data-prompt]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      copyText(btn.getAttribute("data-prompt"), btn);
    });
  });

  // Dashboard Screenshot Switcher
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

  // Scroll progress hairline (rAF-throttled, transform-only)
  var progressEl = document.getElementById("scroll-progress");
  var progressTicking = false;
  function updateProgress() {
    progressTicking = false;
    if (!progressEl) return;
    var doc = document.documentElement;
    var max = doc.scrollHeight - doc.clientHeight;
    var pct = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
    progressEl.style.transform = "scaleX(" + pct.toFixed(4) + ")";
  }
  window.addEventListener("scroll", function () {
    if (!progressTicking) {
      progressTicking = true;
      window.requestAnimationFrame(updateProgress);
    }
  }, { passive: true });
  updateProgress();

  // Native scrolling + SVG loading-line preloader + hero left/right emerge & scroll-safe GPU motion
  var prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var preloaderEl = document.getElementById("site-preloader");
  var preloaderDismissed = false;
  var heroTl = null;

  function dismissPreloader() {
    if (preloaderDismissed) return;
    preloaderDismissed = true;
    if (preloaderEl) {
      preloaderEl.classList.add("is-done");
      window.setTimeout(function () {
        preloaderEl.setAttribute("hidden", "");
      }, 680);
    }
    if (heroTl && typeof heroTl.play === "function") {
      heroTl.play();
    }
  }

  var skipBtn = document.getElementById("preloader-skip");
  if (skipBtn) {
    skipBtn.addEventListener("click", dismissPreloader);
  }

  if (prefersReduced) {
    dismissPreloader();
  } else {
    // Hard fail-safe so the page is never blocked
    window.setTimeout(dismissPreloader, 2600);

    // Lightweight IntersectionObserver for section & story reveals
    var revealEls = document.querySelectorAll("[data-reveal]");
    if ("IntersectionObserver" in window && revealEls.length) {
      document.documentElement.classList.add("reveal-ready");
      var io = new IntersectionObserver(function (entries, observer) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-revealed");
            observer.unobserve(entry.target);
          }
        });
      }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
      revealEls.forEach(function (el) {
        io.observe(el);
      });
    }

    if (window.gsap) {
      var gsap = window.gsap;
      var isDesktopHero = window.innerWidth > 960;

      // Hero entrance animates inner .hero-word and .hero-shield (separate from scroll-scrubbed parents)
      heroTl = gsap.timeline({ paused: Boolean(preloaderEl), defaults: { ease: "power3.out" } });
      heroTl.from("#hero-shield", { scale: 0.86, opacity: 0, duration: 0.75, clearProps: "transform,opacity" });

      if (isDesktopHero) {
        heroTl
          .from("#hero-text-left .hero-word", { x: 96, opacity: 0, duration: 0.82, stagger: 0.06, clearProps: "transform,opacity" }, "-=0.45")
          .from("#hero-text-right .hero-word", { x: -96, opacity: 0, duration: 0.82, stagger: 0.06, clearProps: "transform,opacity" }, "<");
      } else {
        heroTl
          .from("#hero-text-left .hero-word, #hero-text-right .hero-word", { y: 24, opacity: 0, duration: 0.65, stagger: 0.06, clearProps: "transform,opacity" }, "-=0.4");
      }

      heroTl.from("#hero-skill-name, #hero-actions", { y: 18, opacity: 0, duration: 0.55, stagger: 0.08, clearProps: "transform,opacity" }, "-=0.45");

      // SVG Loading-Line Reveal animation
      if (preloaderEl) {
        var statusEl = document.getElementById("loader-status");
        var pctEl = document.getElementById("loader-pct");
        var lineFillEl = document.getElementById("loader-line-fill");
        var codeLines = Array.prototype.slice.call(document.querySelectorAll("#preloader-svg .code-line"));
        var checkPath = document.getElementById("loader-check");

        codeLines.forEach(function (line) {
          var len = typeof line.getTotalLength === "function" ? line.getTotalLength() : 220;
          line.style.strokeDasharray = String(len);
          line.style.strokeDashoffset = String(len);
        });
        if (checkPath && typeof checkPath.getTotalLength === "function") {
          var checkLen = checkPath.getTotalLength();
          checkPath.style.strokeDasharray = String(checkLen);
          checkPath.style.strokeDashoffset = String(checkLen);
        }

        var loaderProgress = { pct: 0 };
        var loaderTl = gsap.timeline({ onComplete: dismissPreloader });
        loaderTl
          .to(codeLines, { strokeDashoffset: 0, duration: 0.45, stagger: 0.07, ease: "power2.out" })
          .to(loaderProgress, {
            pct: 40,
            duration: 0.5,
            ease: "power2.out",
            onUpdate: function () {
              if (pctEl) pctEl.textContent = Math.round(loaderProgress.pct) + "%";
              if (lineFillEl) lineFillEl.style.transform = "scaleX(" + (loaderProgress.pct / 100).toFixed(3) + ")";
            }
          }, 0)
          .call(function () {
            if (statusEl) statusEl.textContent = "Scanning for loopholes…";
          })
          .to("#loader-scan-beam", { opacity: 1, duration: 0.12 })
          .to("#loader-scan-beam", { y: 108, duration: 0.55, ease: "power1.inOut" })
          .to("#code-line-3", { stroke: "#f59e0b", duration: 0.16 }, "-=0.35")
          .to("#loader-vuln-badge", { opacity: 1, duration: 0.16 }, "<")
          .to(loaderProgress, {
            pct: 80,
            duration: 0.55,
            ease: "power1.inOut",
            onUpdate: function () {
              if (pctEl) pctEl.textContent = Math.round(loaderProgress.pct) + "%";
              if (lineFillEl) lineFillEl.style.transform = "scaleX(" + (loaderProgress.pct / 100).toFixed(3) + ")";
            }
          }, "-=0.55")
          .call(function () {
            if (statusEl) statusEl.textContent = "Loophole caught & secured ✓";
          })
          .to("#loader-scan-beam", { opacity: 0, duration: 0.15 })
          .to("#code-line-3", { stroke: "#22d388", duration: 0.2 }, "<")
          .to("#loader-vuln-badge", { opacity: 0, duration: 0.18 }, "<")
          .to("#loader-check", { strokeDashoffset: 0, duration: 0.35, ease: "power2.out" }, "<")
          .to(loaderProgress, {
            pct: 100,
            duration: 0.35,
            ease: "power2.out",
            onUpdate: function () {
              if (pctEl) pctEl.textContent = Math.round(loaderProgress.pct) + "%";
              if (lineFillEl) lineFillEl.style.transform = "scaleX(" + (loaderProgress.pct / 100).toFixed(3) + ")";
            }
          }, "<");
      } else {
        heroTl.play();
      }

      // Scroll-scrubbed motion on parent wrappers with explicit fromTo(0 -> target) so scroll-back-to-top always lands cleanly at 0
      if (window.ScrollTrigger) {
        gsap.registerPlugin(window.ScrollTrigger);

        if (isDesktopHero) {
          gsap.fromTo("#hero-text-left", { x: 0 }, {
            x: -36,
            ease: "none",
            force3D: true,
            immediateRender: false,
            scrollTrigger: {
              trigger: "#top",
              start: "top top",
              end: "bottom top",
              scrub: 0.3
            }
          });
          gsap.fromTo("#hero-text-right", { x: 0 }, {
            x: 36,
            ease: "none",
            force3D: true,
            immediateRender: false,
            scrollTrigger: {
              trigger: "#top",
              start: "top top",
              end: "bottom top",
              scrub: 0.3
            }
          });
        }

        gsap.fromTo("#hero-visual", { y: 0, scale: 1 }, {
          y: -22,
          scale: 1.03,
          ease: "none",
          force3D: true,
          immediateRender: false,
          scrollTrigger: {
            trigger: "#top",
            start: "top top",
            end: "bottom top",
            scrub: 0.3
          }
        });

        gsap.fromTo("#scroll-cue", { opacity: 1, y: 0 }, {
          opacity: 0,
          y: 10,
          ease: "none",
          immediateRender: false,
          scrollTrigger: {
            trigger: "#top",
            start: "top top",
            end: "20% top",
            scrub: true
          }
        });
      }
    }
  }

  // Works With: Circular Scroll Logo Carousel (always renders cleanly, even with reduced motion)
  var toolOrbs = Array.prototype.slice.call(document.querySelectorAll("#tools-wheel-stage .tool-orb"));
  var activeNameEl = document.getElementById("tools-active-name");
  var activeCountEl = document.getElementById("tools-active-count");
  if (toolOrbs.length) {
    var orbCount = toolOrbs.length;
    var wheelState = { pos: 0 };

    function renderWheel(pos) {
      var isSmall = window.innerWidth <= 960;
      var radius = isSmall ? 124 : 152;
      var arcDepth = isSmall ? 46 : 74;
      var nearestIdx = ((Math.round(pos) % orbCount) + orbCount) % orbCount;

      toolOrbs.forEach(function (orb, idx) {
        var d = idx - pos;
        while (d > orbCount / 2) d -= orbCount;
        while (d < -orbCount / 2) d += orbCount;

        var absD = Math.abs(d);
        var angle = d * 0.56;
        var y = Math.sin(angle) * radius;
        var x = (1 - Math.cos(angle)) * arcDepth;
        var scale = Math.max(0.54, 1.16 - absD * 0.25);
        var opacity = absD > 2.25 ? 0 : Math.max(0, 1 - absD * 0.42);
        var zIndex = 20 - Math.round(absD * 3);

        orb.style.transform = "translate3d(" + x.toFixed(1) + "px, " + y.toFixed(1) + "px, 0) scale(" + scale.toFixed(3) + ")";
        orb.style.opacity = opacity.toFixed(3);
        orb.style.zIndex = String(zIndex);
        orb.style.pointerEvents = opacity > 0.15 ? "auto" : "none";

        if (idx === nearestIdx) {
          orb.classList.add("is-active");
        } else {
          orb.classList.remove("is-active");
        }
      });

      var activeOrb = toolOrbs[nearestIdx];
      if (activeOrb && activeNameEl && activeCountEl) {
        activeNameEl.textContent = activeOrb.getAttribute("data-tool-name") || "";
        activeCountEl.textContent = "0" + (nearestIdx + 1) + " / 0" + orbCount;
      }
    }

    renderWheel(0);
    window.addEventListener("resize", function () {
      renderWheel(wheelState.pos);
    }, { passive: true });

    if (!prefersReduced && window.gsap && window.ScrollTrigger) {
      window.gsap.to(wheelState, {
        pos: orbCount - 1,
        ease: "none",
        scrollTrigger: {
          trigger: "#works-with",
          start: "top 82%",
          end: "bottom 18%",
          scrub: 0.25,
          onUpdate: function () {
            renderWheel(wheelState.pos);
          }
        }
      });
    }

    toolOrbs.forEach(function (orb, idx) {
      orb.addEventListener("click", function () {
        if (window.gsap && !prefersReduced) {
          window.gsap.to(wheelState, {
            pos: idx,
            duration: 0.45,
            ease: "power2.out",
            onUpdate: function () {
              renderWheel(wheelState.pos);
            }
          });
        } else {
          wheelState.pos = idx;
          renderWheel(idx);
        }
      });
    });
  }

  // Live GitHub Star Count in Navbar (cached per session, graceful fallback)
  var starCountEl = document.getElementById("nav-star-count");
  if (starCountEl) {
    function formatStars(count) {
      if (count >= 1000) {
        return (count / 1000).toFixed(1).replace(/\.0$/, "") + "k";
      }
      return String(count);
    }

    var cachedStars = null;
    try {
      cachedStars = window.sessionStorage ? window.sessionStorage.getItem("owasp_gh_stars") : null;
    } catch (e) {
      cachedStars = null;
    }

    if (cachedStars !== null && /^\d+$/.test(cachedStars)) {
      starCountEl.textContent = formatStars(parseInt(cachedStars, 10));
    } else if (typeof window.fetch === "function") {
      window.fetch("https://api.github.com/repos/engrshoaibh/owasp-security-audit-skill", {
        headers: { "Accept": "application/vnd.github+json" }
      })
        .then(function (res) { return res.ok ? res.json() : null; })
        .then(function (data) {
          if (data && typeof data.stargazerCount === "number") {
            starCountEl.textContent = formatStars(data.stargazerCount);
          } else if (data && typeof data.stargazers_count === "number") {
            starCountEl.textContent = formatStars(data.stargazers_count);
            try {
              if (window.sessionStorage) {
                window.sessionStorage.setItem("owasp_gh_stars", String(data.stargazers_count));
              }
            } catch (e) {
              // Ignore storage quota errors
            }
          }
        })
        .catch(function () {
          // Keep static fallback count
        });
    }
  }
})();
