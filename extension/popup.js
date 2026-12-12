const $ = (id) => document.getElementById(id);
const REPO = "https://github.com/Jigyashu789/team-all-n-beyond-dbph-hackathon-submission";
let tabId = null;
let hidden = false;
let info = {};

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function send(msg) {
  return new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, msg, (resp) => {
      if (chrome.runtime.lastError) resolve(null);
      else resolve(resp);
    });
  });
}

function render(state) {
  if (!state) {
    $("count").textContent = "–";
    $("count-label").textContent = "Can't scan this page (browser pages and the Web Store are off-limits). Reload the tab if you just installed the extension.";
    $("scan").disabled = true;
    return;
  }
  if (!state.scanned) return;
  const n = state.findings.length;
  $("count").textContent = n;
  $("count-label").textContent = `possible dark pattern${n === 1 ? "" : "s"} in ${state.summary.scanned} text blocks`;
  const counts = {};
  state.findings.forEach((f) => (counts[f.category] = (counts[f.category] || 0) + 1));
  $("cats").innerHTML = "";
  Object.entries(counts).forEach(([cat, k]) => {
    const s = document.createElement("span");
    s.className = "cat";
    s.style.setProperty("--c", (info[cat] || {}).color || "#e8590c");
    s.textContent = `${cat} ${k}`;
    $("cats").appendChild(s);
  });
  hidden = state.hidden;
  $("hide").disabled = n === 0;
  $("download").disabled = n === 0;
  $("hide").textContent = hidden ? "Show flagged" : "Hide flagged";
}

document.addEventListener("DOMContentLoaded", async () => {
  const tab = await activeTab();
  tabId = tab && tab.id;
  info = (self.DarkPatternDetector && DarkPatternDetector.CATEGORY_INFO) || {};

  render(await send({ type: "state" }));

  $("scan").onclick = async () => {
    $("scan").disabled = true;
    $("scan").textContent = "Scanning…";
    const state = await send({ type: "scan" });
    $("scan").disabled = false;
    $("scan").textContent = "Scan again";
    render(state);
  };
  $("hide").onclick = async () => render(await send({ type: "setHidden", hidden: !hidden }));
  $("download").onclick = () => send({ type: "download" });

  chrome.storage.sync.get({ autoScan: false }, ({ autoScan }) => ($("auto").checked = autoScan));
  $("auto").onchange = (e) => chrome.storage.sync.set({ autoScan: e.target.checked });

  $("report").onclick = async () => {
    const sel = (await send({ type: "selection" })) || { text: "", url: tab ? tab.url : "" };
    const body = `**Page:** ${sel.url}\n\n**Text the model missed or got wrong:**\n> ${sel.text || "(select the text on the page before clicking Report to fill this in)"}\n\n**What kind of dark pattern is it?**\n`;
    chrome.tabs.create({ url: `${REPO}/issues/new?labels=missed-pattern&title=${encodeURIComponent("Missed dark pattern")}&body=${encodeURIComponent(body)}` });
  };
});
