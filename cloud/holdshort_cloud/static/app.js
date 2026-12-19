// Holdshort Cloud front-end. No inline scripts (strict CSP); everything is wired up here.
(function () {
  const csrf = document.querySelector('meta[name="csrf"]')?.content || "";
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const ago = ts => { const d = Date.now() / 1000 - ts; return d < 60 ? "just now" : d < 3600 ? `${Math.floor(d/60)} min ago` : `${Math.floor(d/3600)} h ago`; };

  // Copy buttons
  document.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", () => {
    const el = document.getElementById(b.dataset.copy);
    navigator.clipboard.writeText(el.innerText.trim()).then(() => { b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1500); });
  }));

  // Org switcher submits on change
  document.querySelectorAll("select[data-autosubmit]").forEach(s => s.addEventListener("change", () => s.form.submit()));

  // Install tabs (Mac/Linux, Windows, Server)
  document.querySelectorAll("[data-tab]").forEach(t => t.addEventListener("click", e => {
    e.preventDefault();
    document.querySelectorAll("[data-tab]").forEach(x => x.classList.toggle("on", x === t));
    document.querySelectorAll("[data-pane]").forEach(p => p.classList.toggle("hidden", p.dataset.pane !== t.dataset.tab));
  }));

  // Policy rules: add / remove rows
  const addRule = document.getElementById("add-rule");
  if (addRule) {
    addRule.addEventListener("click", e => {
      e.preventDefault();
      const tpl = document.getElementById("rule-template");
      document.getElementById("rules-body").appendChild(tpl.content.cloneNode(true));
    });
    document.getElementById("rules-body").addEventListener("click", e => {
      if (e.target.matches("[data-remove-rule]")) { e.preventDefault(); e.target.closest("tr").remove(); }
    });
  }

  // Report: print
  document.querySelectorAll("[data-print]").forEach(b => b.addEventListener("click", () => window.print()));

  // Installable app + service worker (static files only; personal pages are never cached)
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
  let installEvt = null;
  const hint = document.getElementById("install-hint");
  const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
  window.addEventListener("beforeinstallprompt", e => { e.preventDefault(); installEvt = e; if (hint && !standalone) hint.classList.remove("hidden"); });
  if (hint && !standalone && /iphone|ipad/i.test(navigator.userAgent)) {
    hint.classList.remove("hidden");
    document.getElementById("install-text").textContent = "Tap the Share button, then “Add to Home Screen”.";
    document.getElementById("install-btn").classList.add("hidden");
  }
  document.getElementById("install-btn")?.addEventListener("click", async () => { if (installEvt) { installEvt.prompt(); installEvt = null; } });
  const alertsBtn = document.getElementById("alerts-btn");
  if (alertsBtn) {
    if (!("Notification" in window) || Notification.permission === "granted") alertsBtn.classList.add("hidden");
    alertsBtn.addEventListener("click", async () => { if ((await Notification.requestPermission()) === "granted") alertsBtn.classList.add("hidden"); });
  }

  // Live approvals, written as sentences people can actually read
  const box = document.getElementById("live-approvals");
  if (box) {
    let canDecide = false, seen = new Set(), first = true;
    const human = t => String(t || "").replace(/[_\-.]+/g, " ").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().trim();
    const LABELS = {to: "To", cc: "Cc", bcc: "Bcc", subject: "Subject", body: "Message", path: "File", file: "File",
                    url: "Website", cmd: "Command", command: "Command", amount: "Amount", query: "Query", sql: "Database query"};
    const label = k => LABELS[k.toLowerCase()] || human(k).replace(/^./, c => c.toUpperCase());
    const showVal = v => typeof v === "string" ? v : JSON.stringify(v);
    function argsList(args) {
      const ORDER = ["to", "cc", "bcc", "path", "file", "url", "amount", "cmd", "command", "subject"];
      const keys = Object.keys(args || {}).sort((a, b) => {
        const ia = ORDER.indexOf(a.toLowerCase()), ib = ORDER.indexOf(b.toLowerCase());
        return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
      });
      if (!keys.length) return `<p class="hint">No details.</p>`;
      return `<dl class="args">${keys.map(k => {
        const v = showVal(args[k]); const long = v.length > 120;
        return `<div><dt>${esc(label(k))}</dt><dd>${long ? `<span class="clip">${esc(v.slice(0, 120))}…</span><details><summary>Show all ${v.length.toLocaleString()} characters</summary><pre>${esc(v)}</pre></details>` : esc(v)}</dd></div>`;
      }).join("")}</dl>`;
    }
    const isQuestion = a => a.tool === "holdshort_ask_human" || a.tool === "holdshort_set_task";
    const diffBlock = d => `<p class="hint"><b>What will change</b></p><pre class="diff">${esc(d).split("\n").map(l =>
      /^\+(?!\+\+)/.test(l) ? `<span class="add">${l}</span>` : /^-(?!--)/.test(l) ? `<span class="del">${l}</span>` : l).join("\n")}</pre>`;
    function body(a) {
      const args = Object.assign({}, a.args || {});
      if (a.tool === "holdshort_ask_human")
        return `<h2 class="ask">is asking you</h2><p class="question">${esc(args.question)}</p>
                <p class="hint">Your answer goes back to the agent as advice. It doesn't approve or unlock any action.</p>`;
      if (a.tool === "holdshort_set_task")
        return `<h2 class="ask">wants to do more than it first said</h2><p class="question">${esc(args.goal)}</p>
                <p class="hint">It asks to also use: ${esc((args.tools || []).join(", ") || "any tool")}. Before: “${esc((args.was || {}).goal)}”. Risky actions still ask you one by one.</p>`;
      const diff = args["(what will change)"]; delete args["(what will change)"];
      return `<h2 class="ask">wants to <span>${esc(human(a.tool))}</span></h2><ul class="why">${String(a.reason || "").split("; ").map(r => `<li>${esc(r)}</li>`).join("")}</ul>
              ${diff ? diffBlock(String(diff)) : ""}${argsList(args)}`;
    }
    const left = exp => { const s = Math.max(0, Math.round(exp - Date.now() / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
    async function decide(id, decision, btn) {
      btn.closest(".card").querySelectorAll("button").forEach(b => b.disabled = true);
      const minutes = btn.dataset.minutes ? Number(btn.dataset.minutes) : null;
      if (navigator.vibrate) navigator.vibrate(decision === "approve" ? 20 : [10, 40, 10]);
      const r = await fetch(`/app/approvals/${encodeURIComponent(id)}/decide`, {method: "POST",
        headers: {"Content-Type": "application/json", "X-CSRF": csrf}, body: JSON.stringify({decision, minutes})});
      const j = await r.json().catch(() => ({}));
      if (!j.ok) alert("Too late: this request expired or someone already decided.");
      load();
    }
    box.addEventListener("click", e => { const b = e.target.closest("button[data-decide]"); if (b) decide(b.dataset.id, b.dataset.decide, b); });
    async function load() {
      let j;
      try { j = await (await fetch("/app/api/pending")).json(); } catch { return; }
      canDecide = j.can_decide;
      document.title = j.pending.length ? `(${j.pending.length}) Approvals · Holdshort` : "Approvals · Holdshort";
      const fresh = j.pending.filter(a => !seen.has(a.id));
      if (!first && fresh.length) {
        if (navigator.vibrate) navigator.vibrate([60, 40, 60]);
        if ("Notification" in window && Notification.permission === "granted" && document.hidden)
          new Notification("Holdshort: action waiting", {body: isQuestion(fresh[0]) ? `An agent on ${fresh[0].device} has a question for you` : `${fresh[0].device} wants to ${human(fresh[0].tool)}`, icon: "/static/icon-192.png", tag: "holdshort"});
      }
      fresh.forEach(a => seen.add(a.id)); first = false;
      box.innerHTML = j.pending.length ? j.pending.map(a => `
        <article class="card approval">
          <header class="ahead"><span class="avatar">${esc((a.device || "?")[0].toUpperCase())}</span>
            <div class="who"><b>${esc(a.device)}</b><span class="hint">${esc(a.server)} · ${ago(a.created)}</span></div>
            <span class="timer" data-exp="${Number(a.expires)}">${left(a.expires)}</span></header>
          ${body(a)}
          ${!canDecide ? `<p class="hint">Only owners and admins can decide.</p>` : isQuestion(a) ?
            `<div class="acts"><button class="btn" data-decide="deny" data-id="${esc(a.id)}">${a.tool === "holdshort_ask_human" ? "No" : "Keep original task"}</button>
             <button class="btn primary" data-decide="approve" data-id="${esc(a.id)}">${a.tool === "holdshort_ask_human" ? "Yes" : "Allow wider task"}</button></div>` :
            `<div class="acts"><button class="btn danger" data-decide="deny" data-id="${esc(a.id)}">Deny</button>
             <button class="btn primary" data-decide="approve" data-id="${esc(a.id)}">Approve</button></div>
             <button class="btn ghost block" data-decide="approve" data-minutes="60" data-id="${esc(a.id)}">Approve and allow ${esc(human(a.tool))} for 1 hour</button>`}
        </article>`).join("") : `<div class="card empty-state"><svg viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>
            <b>All clear</b><span class="hint">When an agent on any computer tries something risky, it appears here${"Notification" in window && Notification.permission === "granted" ? " and your phone buzzes" : ""}.</span></div>`;
    }
    setInterval(() => document.querySelectorAll(".timer[data-exp]").forEach(t => t.textContent = left(Number(t.dataset.exp))), 1000);
    load(); setInterval(load, 3000);
  }
})();
