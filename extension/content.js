// Content script: finds the short pieces of text on the page, asks the service worker to
// classify them, and highlights the dark patterns with an explanation on hover.
(() => {
  if (window.__dpbLoaded) return;
  window.__dpbLoaded = true;

  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "IFRAME", "CANVAS", "HEAD", "TEXTAREA", "SELECT"]);
  const MAX_BLOCKS = 2500;
  let state = { scanned: false, findings: [], summary: null, hidden: false };
  let info = {};

  function visible(el) {
    if (typeof el.checkVisibility === "function") return el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
    return el.getClientRects().length > 0;
  }

  /** Same rules as the web app and API: short elements give their full text, long containers only their own text. */
  function collectBlocks() {
    const blocks = [];
    const walk = (node) => {
      for (const el of node.children) {
        if (blocks.length >= MAX_BLOCKS) return;
        if (SKIP.has(el.tagName) || el.id === "dpb-tip" || el.id === "dpb-toast" || !visible(el)) continue;
        const own = [...el.childNodes].filter((n) => n.nodeType === Node.TEXT_NODE).map((n) => n.textContent).join(" ");
        if (own.trim()) {
          const full = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
          if (full.length <= 300) {
            if (full.length >= 3 && /\p{L}/u.test(full)) blocks.push({ el, text: full });
            continue; // whole element taken: don't also flag its children
          }
          const ownClean = own.replace(/\s+/g, " ").trim();
          if (ownClean.length >= 3 && ownClean.length <= 400 && /\p{L}/u.test(ownClean)) blocks.push({ el, text: ownClean });
        } else if ((el.tagName === "INPUT" || el.tagName === "BUTTON") && (el.value || el.getAttribute("aria-label"))) {
          blocks.push({ el, text: el.value || el.getAttribute("aria-label") });
        }
        walk(el);
      }
    };
    walk(document.body);
    return blocks;
  }

  function toast(text, isError) {
    let t = document.getElementById("dpb-toast");
    if (!t) {
      t = document.createElement("div");
      t.id = "dpb-toast";
      document.documentElement.appendChild(t);
    }
    t.style.setProperty("background", isError ? "#b3261e" : "#16141f", "important");
    t.textContent = text;
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.remove(), isError ? 7000 : 4500);
  }

  // ---- one floating tooltip for every highlight, so page layout never changes ----
  let tip = null;
  function showTip(el) {
    const f = el.__dpb;
    if (!f) return;
    if (!tip) {
      tip = document.createElement("div");
      tip.id = "dpb-tip";
      document.documentElement.appendChild(tip);
    }
    const c = info[f.category] || {};
    tip.innerHTML = "";
    const h = document.createElement("div");
    h.className = "dpb-h";
    h.style.setProperty("background", c.color || "#e8590c", "important");
    h.append(f.category + " pattern", Object.assign(document.createElement("span"), { textContent: Math.round(f.confidence * 100) + "% sure" }));
    const b = Object.assign(document.createElement("p"), { className: "dpb-b", textContent: c.what || "" });
    const t = Object.assign(document.createElement("p"), { className: "dpb-t", textContent: c.tip ? "Tip: " + c.tip : "" });
    tip.append(h, b, t);
    const r = el.getBoundingClientRect();
    const top = r.bottom + 8 + 140 > innerHeight ? Math.max(8, r.top - 8 - tip.offsetHeight) : r.bottom + 8;
    tip.style.setProperty("top", top + "px", "important");
    tip.style.setProperty("left", Math.min(Math.max(8, r.left), innerWidth - 340) + "px", "important");
    tip.style.setProperty("display", "block", "important");
  }
  function hideTip() {
    if (tip) tip.style.setProperty("display", "none", "important");
  }
  document.addEventListener("mouseover", (e) => {
    const el = e.target.closest && e.target.closest(".dpb-flag");
    el ? showTip(el) : hideTip();
  }, true);
  addEventListener("scroll", hideTip, { passive: true });

  function clear() {
    document.querySelectorAll(".dpb-flag").forEach((el) => {
      el.classList.remove("dpb-flag", "dpb-hidden");
      el.style.removeProperty("--dpb-c");
      delete el.__dpb;
    });
    hideTip();
  }

  function scan({ quiet = false } = {}) {
    return new Promise((resolve) => {
      clear();
      const blocks = collectBlocks();
      if (!blocks.length) {
        if (!quiet) toast("No readable text on this page.", true);
        return resolve(snapshot());
      }
      chrome.runtime.sendMessage({ type: "classify", texts: blocks.map((b) => b.text) }, (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          if (!quiet) toast("Dark Pattern Buster couldn't analyse this page.", true);
          return resolve(snapshot());
        }
        info = resp.info;
        state = { scanned: true, hidden: false, summary: resp.summary, findings: [] };
        resp.results.forEach((r, i) => {
          if (!r.isDark) return;
          const el = blocks[i].el;
          el.__dpb = r;
          el.classList.add("dpb-flag");
          el.style.setProperty("--dpb-c", (info[r.category] || {}).color || "#e8590c");
          state.findings.push({ category: r.category, confidence: r.confidence, text: r.text });
        });
        const n = state.findings.length;
        if (!quiet || n) {
          toast(n ? `Dark Pattern Buster: ${n} possible dark pattern${n === 1 ? "" : "s"} found. Hover a highlight for details.`
            : "Dark Pattern Buster: no dark patterns found on this page.");
        }
        resolve(snapshot());
      });
    });
  }

  function snapshot() {
    return { scanned: state.scanned, hidden: state.hidden, summary: state.summary, findings: state.findings, url: location.href };
  }

  function setHidden(hidden) {
    state.hidden = hidden;
    document.querySelectorAll(".dpb-flag").forEach((el) => el.classList.toggle("dpb-hidden", hidden));
  }

  function downloadReport() {
    const esc = (t) => String(t).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
    const rows = state.findings.map((f) =>
      `<tr><td>${esc(f.category)}</td><td>${Math.round(f.confidence * 100)}%</td><td>${esc(f.text)}</td></tr>`).join("");
    const html = `<!doctype html><meta charset="utf-8"><title>Dark patterns report</title>
<style>body{font:14px system-ui;margin:32px}td,th{border:1px solid #ddd;padding:6px 10px;text-align:left}table{border-collapse:collapse}</style>
<h1>Dark patterns on ${esc(location.hostname)}</h1><p>${esc(location.href)}<br>${new Date().toLocaleString()} · ${state.summary ? state.summary.scanned : 0} text blocks scanned</p>
<table><tr><th>Type</th><th>Confidence</th><th>Text</th></tr>${rows}</table>`;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([html], { type: "text/html" }));
    a.download = `dark-patterns-${location.hostname}.html`;
    document.documentElement.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === "scan") {
      scan().then(sendResponse);
      return true;
    }
    if (msg.type === "state") sendResponse(snapshot());
    else if (msg.type === "setHidden") { setHidden(msg.hidden); sendResponse(snapshot()); }
    else if (msg.type === "download") { downloadReport(); sendResponse(snapshot()); }
    else if (msg.type === "selection") sendResponse({ text: String(getSelection() || "").trim().slice(0, 500), url: location.href });
    return false;
  });

  // Optional auto-scan (off by default; switched on in the popup)
  chrome.storage.sync.get({ autoScan: false }, ({ autoScan }) => {
    if (autoScan) setTimeout(() => scan({ quiet: true }), 1500);
  });
})();
