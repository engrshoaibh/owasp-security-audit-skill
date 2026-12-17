// Live audit tracker dashboard. Read-only: the agent is the only writer.
// All data is rendered with textContent (finding titles can come from the audited repo, so never innerHTML).
"use strict";

(function () {
  const sid = (location.pathname.match(/^\/s\/([A-Za-z0-9_-]{16,64})$/) || [])[1];
  const api = "/api/s/" + sid;
  const $ = (id) => document.getElementById(id);
  let last = null;
  let pollTimer = null;
  let live = false;
  let showNA = false;

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function fmtTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }
  function valueClass(v) {
    return { "Pending review": "Pending", "N/A": "NA" }[v] || v;
  }
  function toast(msg, isErr) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast" + (isErr ? " err" : "");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.textContent = ""; }, 4000);
  }

  function renderStrip(s) {
    $("project").textContent = s.project_name;
    document.title = "Audit · " + s.project_name;
    const meta = [];
    if (s.stack && s.stack.summary) meta.push(s.stack.summary);
    if (s.branch) meta.push(s.branch + (s.commit ? " @ " + s.commit : ""));
    meta.push("mode " + s.mode);
    meta.push("session " + s.session_id.slice(0, 8));
    meta.push("started " + fmtTime(s.started_at));
    meta.push("updated " + fmtTime(s.updated_at));
    $("meta").textContent = meta.join("  ·  ");

    const v = $("verdict");
    if (s.status === "finalized" && s.verdict) {
      v.textContent = s.verdict;
      v.className = "verdict-value " + ({ "Approved": "ok", "Approved with accepted risks": "warn" }[s.verdict] || "bad");
    } else {
      v.textContent = "In progress";
      v.className = "verdict-value pending";
    }
    const counts = $("counts");
    clear(counts);
    [["Critical", "Critical"], ["High", "High"], ["Medium", "Medium"], ["Low", "Low"], ["Needs review", "Needs"]]
      .forEach(([key, cls]) => {
        const n = s.counts[key] || 0;
        const box = el("div", "count c-" + cls + (n ? " on" : ""));
        box.appendChild(el("b", null, n));
        box.appendChild(el("span", null, key));
        counts.appendChild(box);
      });
  }

  function renderSteps(s) {
    const ol = $("steps");
    clear(ol);
    let done = 0;
    s.steps.forEach((st) => {
      if (st.status === "done" || st.status === "skipped") done++;
      const li = el("li", "step " + st.status);
      const row = el("div", "row");
      row.appendChild(el("span", "num", st.status === "done" ? "✓" : st.id));
      row.appendChild(el("span", "label", st.label));
      const badge = { pending: "Remaining", running: "In progress", done: "Done", skipped: "Skipped" }[st.status];
      row.appendChild(el("span", "badge", badge));
      li.appendChild(row);
      if (st.note) li.appendChild(el("div", "note", st.note));
      const gates = s.gates.filter((g) => g.step === st.id);
      if (gates.length) {
        const ul = el("ul", "gates");
        gates.forEach((g) => {
          const gl = el("li", "gate " + g.status);
          gl.title = g.note || "";
          gl.appendChild(el("span", null, g.label));
          gl.appendChild(el("span", "g-status", g.status[0].toUpperCase() + g.status.slice(1)));
          ul.appendChild(gl);
        });
        li.appendChild(ul);
      }
      ol.appendChild(li);
    });
    $("pipe-sum").textContent = done + " of " + s.steps.length + " done";
    $("progress-bar").style.width = Math.round((done / s.steps.length) * 100) + "%";
  }

  function renderControls(s) {
    const grid = $("controls");
    const prev = {};
    if (last) last.controls.forEach((c) => { prev[c.id] = c.effective; });
    clear(grid);
    let rated = 0;
    let hidden = 0;
    const inScope = s.controls.filter((c) => c.applies !== false);
    s.controls.forEach((c, i) => {
      const outOfStack = c.applies === false;
      if (outOfStack && !showNA) { hidden++; return; }
      if (!outOfStack && c.effective !== "Pending review") rated++;
      const box = el("div", "control v-" + valueClass(c.effective));
      if (last && prev[c.id] !== c.effective) box.classList.add("flash");
      const label = el("div", "c-label");
      label.appendChild(el("span", "c-num", String(i + 1).padStart(2, "0")));
      label.appendChild(document.createTextNode(c.label));
      box.appendChild(label);
      box.appendChild(el("div", "c-value", c.effective));
      if (c.hint && !outOfStack) box.appendChild(el("div", "c-hint", c.hint));
      if (outOfStack) { box.classList.add("out"); box.appendChild(el("div", "c-hint", c.reason || "Not in this stack")); }
      if (c.finding_ids.length) box.appendChild(el("div", "c-ids", c.finding_ids.join(", ")));
      if (c.reason) box.title = c.reason;
      grid.appendChild(box);
    });
    $("ctl-sum").textContent = rated + " of " + inScope.length + " rated";
    const setName = { mobile: "Mobile app controls", web: "Web app controls", custom: "Custom controls" }[s.control_set] || "";
    $("ctl-set").textContent = setName ? setName + " · " + s.controls.length + " sheet columns" : "";
    const naCount = s.controls.length - inScope.length;
    $("legend").textContent = "Worst open severity wins." + (naCount && !showNA
      ? " " + naCount + " control" + (naCount > 1 ? "s" : "") + " not in this stack hidden (N/A in the sheet row)."
      : "");
    const t = $("toggle-na");
    t.hidden = !naCount;
    t.textContent = showNA ? "Hide not applicable" : "Show all " + s.controls.length;
  }

  function renderFindings(s) {
    const ul = $("findings");
    clear(ul);
    const items = s.findings.slice().sort((a, b) => (b.seq || 0) - (a.seq || 0));
    if (!items.length) ul.appendChild(el("li", "empty", "No findings yet."));
    items.forEach((f) => {
      const closed = f.status === "fixed" || f.status === "dismissed";
      const li = el("li", "finding" + (closed ? " closed" : ""));
      const top = el("div", "f-top");
      top.appendChild(el("span", "f-id", f.id));
      top.appendChild(el("span", "sev " + f.severity, f.severity));
      const label = { open: "Open", fixed: "Fixed", dismissed: "Dismissed", needs_review: "Needs review" }[f.status];
      top.appendChild(el("span", "f-status " + f.status, label));
      li.appendChild(top);
      li.appendChild(el("div", "f-title", f.title));
      if (f.where) li.appendChild(el("div", "f-where", f.where));
      if (f.reason) li.appendChild(el("div", "f-reason", f.reason));
      ul.appendChild(li);
    });
    const open = s.findings.filter((f) => f.status === "open").length;
    $("find-sum").textContent = s.findings.length ? open + " open of " + s.findings.length : "";

    const scans = $("scans");
    clear(scans);
    s.scans.forEach((sc) => {
      const li = el("li");
      li.appendChild(el("b", null, sc.tool));
      li.appendChild(document.createTextNode(" " + sc.summary));
      scans.appendChild(li);
    });
    $("scans-wrap").hidden = !s.scans.length;
    $("report-path").textContent = s.report_path ? "Report: " + s.report_path : "";
  }

  function render(s) {
    if (last && s.seq < last.seq) return;
    renderStrip(s);
    renderSteps(s);
    renderControls(s);
    renderFindings(s);
    last = s;
  }

  function setConn(kind, text) {
    $("conn").className = "conn " + kind;
    $("conn-text").textContent = text;
  }

  function poll() {
    fetch(api, { cache: "no-store" })
      .then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then((s) => { render(s); if (!live) setConn("poll", "Polling"); })
      .catch(() => { if (!live) setConn("", "Offline"); });
  }

  function connect() {
    if (!window.EventSource) { poll(); pollTimer = setInterval(poll, 3000); return; }
    const es = new EventSource(api + "/events");
    es.addEventListener("snapshot", (e) => {
      try { render(JSON.parse(e.data)); } catch (err) { /* ignore a bad frame */ }
      live = true;
      setConn("live", "Live");
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    });
    es.onerror = () => {
      live = false;
      setConn("poll", "Reconnecting");
      if (!pollTimer) pollTimer = setInterval(poll, 3000);
    };
  }

  $("toggle-na").addEventListener("click", () => { showNA = !showNA; if (last) { const s = last; last = null; render(s); } });

  $("copy-row").addEventListener("click", () => {
    fetch(api + "/sheet-row", { cache: "no-store" })
      .then((r) => r.text())
      .then((t) => navigator.clipboard.writeText(t.replace(/\n$/, "")))
      .then(() => toast("Copied " + (last ? last.controls.length : 19) + " values (tab-separated)"))
      .catch(() => toast("Copy failed: open " + api + "/sheet-row", true));
  });

  $("pdf").addEventListener("click", () => {
    const b = $("pdf");
    b.disabled = true;
    b.textContent = "Generating…";
    fetch(api + "/pdf", { cache: "no-store" })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        const engine = r.headers.get("X-PDF-Engine") || "";
        const cd = r.headers.get("Content-Disposition") || "";
        const name = (cd.match(/filename="([^"]+)"/) || [])[1] || "security-audit.pdf";
        return r.blob().then((blob) => ({ blob, name, engine }));
      })
      .then(({ blob, name, engine }) => {
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
        toast("PDF ready" + (engine === "builtin" ? " (plain layout; install requirements-tracker.txt for the styled one)" : ""));
      })
      .catch((e) => toast("PDF failed (" + e.message + "). Use Print view instead.", true))
      .finally(() => { b.disabled = false; b.textContent = "Generate PDF"; });
  });

  if (!sid) { $("project").textContent = "Unknown session"; return; }
  $("html-report").href = api + "/report";
  poll();
  connect();
})();
