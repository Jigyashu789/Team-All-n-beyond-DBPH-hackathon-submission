/* Dark Pattern Buster web app. URL scans go to /api/scan; pasted text and the demo run in the browser. */
(function () {
  "use strict";
  const $ = (sel) => document.querySelector(sel);
  const INFO = DarkPatternDetector.CATEGORY_INFO;
  let detector = null;

  const modelReady = fetch("core/model.json")
    .then((r) => r.json())
    .then((m) => (detector = DarkPatternDetector.create(m)));

  // ---- tabs ----
  document.querySelectorAll(".tab").forEach((tab) =>
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => {
        t.classList.toggle("active", t === tab);
        t.setAttribute("aria-selected", t === tab);
      });
      document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== tab.dataset.tab));
    }));

  // ---- helpers ----
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function setBusy(btn, busy, label) {
    btn.disabled = busy;
    if (busy) {
      btn.dataset.label = btn.textContent;
      btn.textContent = label;
    } else if (btn.dataset.label) btn.textContent = btn.dataset.label;
  }

  function showError(msg) {
    const el = $("#error");
    el.textContent = msg;
    el.classList.remove("hidden");
    $("#results").classList.add("hidden");
  }

  function enrich(r) {
    return r.isDark ? { ...r, explanation: INFO[r.category].what, tip: INFO[r.category].tip } : r;
  }

  function render({ title, sub, summary, results }) {
    $("#error").classList.add("hidden");
    const box = $("#results");
    box.classList.remove("hidden");
    $("#results-title").textContent = title;
    $("#results-sub").textContent = sub;
    $("#score-value").textContent = summary.flagged;
    const ratio = summary.scanned ? summary.flagged / summary.scanned : 0;
    const circ = 2 * Math.PI * 52;
    const bar = $("#score-bar");
    bar.style.strokeDasharray = `${circ}`;
    bar.style.strokeDashoffset = `${circ * (1 - Math.min(1, ratio * 3))}`; // 33%+ flagged fills the ring
    bar.style.stroke = summary.flagged === 0 ? "var(--ok)" : ratio > 0.15 ? "var(--bad)" : "var(--warn)";

    $("#chips").innerHTML = Object.entries(summary.byCategory)
      .sort((a, b) => b[1] - a[1])
      .map(([cat, n]) => `<span class="chip" style="--c:${INFO[cat].color}">${esc(cat)} <b>${n}</b></span>`)
      .join("");

    const flagged = results.filter((r) => r.isDark).sort((a, b) => b.confidence - a.confidence);
    $("#findings").innerHTML = flagged.map((r) => `
      <li class="finding" style="--c:${INFO[r.category].color}">
        <div class="f-top"><span class="f-cat">${esc(r.category)}</span><span class="f-conf" title="Model confidence that this is a dark pattern">${Math.round(r.confidence * 100)}%</span></div>
        <blockquote>${esc(r.text)}</blockquote>
        <p class="f-what">${esc(r.explanation)}</p>
        <p class="f-tip"><b>Tip:</b> ${esc(r.tip)}</p>
      </li>`).join("");
    $("#empty").classList.toggle("hidden", flagged.length > 0);
    box.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ---- URL scan (server) ----
  $("#panel-url").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = e.submitter || $("#panel-url .go");
    const url = $("#url-input").value.trim();
    if (!url) return;
    setBusy(btn, true, "Scanning…");
    try {
      const resp = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
      const body = await resp.json().catch(() => ({ error: `Server error (${resp.status}).` }));
      if (!resp.ok) throw new Error(body.error || `Server error (${resp.status}).`);
      render({
        title: body.title || new URL(body.url).hostname,
        sub: `${body.summary.scanned} text blocks scanned on ${new URL(body.url).hostname} · ${body.summary.flagged} flagged · ${(body.ms / 1000).toFixed(1)} s`,
        summary: body.summary, results: body.results,
      });
    } catch (err) {
      showError(err.message || "Scan failed.");
    } finally {
      setBusy(btn, false);
    }
  });

  // ---- pasted text (browser) ----
  function splitText(text) {
    return text.split(/\n+/)
      .flatMap((line) => (line.length > 300 ? line.split(/(?<=[.!?])\s+/) : [line]))
      .map((s) => s.trim()).filter(Boolean);
  }

  $("#panel-text").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pieces = splitText($("#text-input").value);
    if (!pieces.length) return showError("Paste some text first.");
    await modelReady;
    const { summary, results } = detector.analyze(pieces);
    render({ title: "Your text", sub: `${summary.scanned} pieces checked in your browser · ${summary.flagged} flagged`, summary, results: results.map(enrich) });
  });

  // ---- demo shop (browser) ----
  function blocksFromDocument(doc) {
    const skip = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "HEAD"]);
    const seen = new Set();
    const out = [];
    const add = (t) => {
      t = t.replace(/\s+/g, " ").trim();
      if (t.length < 3 || t.length > 400 || !/\p{L}/u.test(t) || seen.has(t.toLowerCase())) return;
      seen.add(t.toLowerCase());
      out.push(t);
    };
    (function walk(node) {
      for (const el of node.children) {
        if (skip.has(el.tagName)) continue;
        const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join(" ");
        if (own.trim()) add(el.textContent.replace(/\s+/g, " ").length <= 300 ? el.textContent : own);
        if (["INPUT", "BUTTON"].includes(el.tagName)) ["value", "placeholder", "aria-label"].forEach((a) => el.getAttribute(a) && add(el.getAttribute(a)));
        walk(el);
      }
    })(doc.body);
    return out;
  }

  $("#demo-scan").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    setBusy(btn, true, "Scanning…");
    try {
      const [html] = await Promise.all([fetch("demo-shop.html").then((r) => r.text()), modelReady]);
      const doc = new DOMParser().parseFromString(html, "text/html");
      const { summary, results } = detector.analyze(blocksFromDocument(doc));
      render({ title: "Demo shop: SuperDeals", sub: `${summary.scanned} text blocks scanned in your browser · ${summary.flagged} flagged. 7 tricks were planted: open the shop and judge each flag yourself`, summary, results: results.map(enrich) });
    } catch (err) {
      showError("Couldn't load the demo shop.");
    } finally {
      setBusy(btn, false);
    }
  });

  // ---- static content ----
  $("#types").innerHTML = Object.entries(INFO).map(([cat, i]) =>
    `<div class="type" style="--c:${i.color}"><h3>${esc(cat)}</h3><p>${esc(i.what)}</p></div>`).join("");

  document.querySelectorAll(".host").forEach((el) => (el.textContent = location.host || "dark-pattern-buster.vercel.app"));

  fetch("core/metrics.json").then((r) => r.json()).then((m) => {
    const pct = (x) => (x * 100).toFixed(1) + "%";
    const v2 = { presence: 0.9505, category: 0.7941 };
    const task = { presence: "Dark pattern or not (2,646 strings)", category: "Which of 7 types (1,178 strings)" };
    $("#metrics-table tbody").innerHTML = ["presence", "category"].map((k) =>
      `<tr><td>${k[0].toUpperCase() + k.slice(1)}</td><td>${task[k]}</td><td>${pct(m[k].test_accuracy)}</td><td><b>${m[k].test_macro_f1.toFixed(3)}</b></td><td>${v2[k].toFixed(3)}</td></tr>`).join("");
    $("#per-class tbody").innerHTML = Object.entries(m.category.per_class).map(([c, v]) =>
      `<tr><td>${esc(c)}</td><td>${v.precision.toFixed(2)}</td><td>${v.recall.toFixed(2)}</td><td>${v["f1-score"].toFixed(2)}</td><td>${v.support}</td></tr>`).join("");
  }).catch(() => {});
})();
