var css_arr = [];
var css_arr_len = 0;
var lastResults = [];
const descriptions = {
  "Sneaking": "Coerces users to act in ways that they would not normally act by obscuring information.",
  "Urgency": "Places deadlines on things to make them appear more desirable",
  "Misdirection": "Aims to deceptively incline a user towards one choice over the other.",
  "Social Proof": "Gives the perception that a given action or product has been approved by other people.",
  "Scarcity": "Tries to increase the value of something by making it appear to be limited in availability.",
  "Obstruction": "Tries to make an action more difficult so that a user is less likely to do that action.",
  "Forced Action": "Forces a user to complete extra, unrelated tasks to do something that should be simple.",
};

function showToast(text, isError) {
  let toast = document.getElementById("anb_toast");
  if (!toast) {
    toast = document.createElement("div");
    toast.id = "anb_toast";
    toast.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;max-width:360px;" +
      "padding:10px 14px;border-radius:8px;font:14px/1.4 system-ui,sans-serif;color:#fff;" +
      "box-shadow:0 4px 16px rgba(0,0,0,.25)";
    document.body.appendChild(toast);
  }
  toast.style.background = isError ? "#b3261e" : "#1f6f43";
  toast.textContent = text;
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => toast.remove(), isError ? 8000 : 4000);
}

function scrape() {
  if (document.getElementById("anb_count")) {
    return; // already analysed
  }

  // Keep only segments with text, so elements[i] and the API's result[i] line up.
  const elements = [];
  const tokens = [];
  for (const element of segments(document.body)) {
    const text = element.innerText.trim().replace(/\t/g, " ");
    if (text.length > 0) {
      elements.push(element);
      tokens.push(text);
    }
  }
  if (tokens.length === 0) {
    showToast("No text found to analyse on this page.", true);
    return;
  }

  chrome.runtime.sendMessage({ message: "classify_tokens", tokens: tokens }, (response) => {
    if (chrome.runtime.lastError || !response || !response.ok) {
      showToast((response && response.error) || "Dark Pattern Buster: analysis failed.", true);
      return;
    }
    let dp_count = 0;
    lastResults = [];
    response.result.forEach((label, i) => {
      if (label && label !== "Not Dark") {
        highlight(elements[i], label);
        lastResults.push({ type: label, text: tokens[i] });
        dp_count++;
      }
    });
    css_arr_len = dp_count;

    const g = document.createElement("div");
    g.id = "anb_count";
    g.value = dp_count;
    g.style.opacity = 0;
    g.style.position = "fixed";
    document.body.appendChild(g);
    sendDarkPatterns(g.value);
    showToast(dp_count === 0 ? "No dark patterns found on this page." :
      `Found ${dp_count} possible dark pattern${dp_count === 1 ? "" : "s"}. Hover a highlight for details.`);
  });
}

function downloadReport() {
  if (lastResults.length === 0) {
    showToast("Run \"Burst Patterns\" first: there is nothing to report yet.", true);
    return;
  }
  const esc = (t) => t.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  let html = `<h1>Dark patterns on ${esc(location.href)}</h1>\n<p>${new Date().toLocaleString()}</p>\n<ol>\n`;
  for (const r of lastResults) {
    html += `<li><b>${esc(r.type)}</b>: ${esc(r.text.slice(0, 500))}</li>\n`;
  }
  saveHtmlStringToFile(html + "</ol>\n", "dark_patterns_report.html");
}

function saveHtmlStringToFile(s, fileName) {
  const blob = new Blob([s], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.download = fileName;
  link.href = url;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}


function highlight(element, type) {
  element.classList.add("anb-highlight");

  css_arr.push(element.parentElement || element);


  let body = document.createElement("span");
  body.classList.add("anb-highlight-body");

  /* header */
  let header = document.createElement("div");
  header.classList.add("modal-header");
  let headerText = document.createElement("h1");
  headerText.textContent = type + " Pattern";
  header.appendChild(headerText);
  body.appendChild(header);

  /* content */
  let content = document.createElement("div");
  content.classList.add("modal-content");
  content.textContent = descriptions[type] || "";
  body.appendChild(content);

  element.appendChild(body);
}

function sendDarkPatterns(number) {
  chrome.runtime.sendMessage({
    message: "update_current_count",
    count: number,
  });
}

chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if (request.message === "analyze_site") {
    scrape();
  } else if (request.message === "download_report") {
    downloadReport();
  } else if (request.message === "popup_open") {
    let element = document.getElementById("anb_count");
    if (element) {
      sendDarkPatterns(element.value);
    }
  }
});


let cssVisible = true;

chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if (request.message === "toggle_css") {
    
    if (cssVisible) {
      
      for (let i = 0; i < css_arr_len; i++) {
        css_arr[i].style.display = 'none';
      }
    } else {
     
      for (let i = 0; i < css_arr_len; i++) {
        css_arr[i].style.display = '';
      }
    }
    
    
    cssVisible = !cssVisible;
  } else if (request.message === "popup_open") {
    let element = document.getElementById("anb_count");
    if (element) {
      sendDarkPatterns(element.value);
    }
  }
});
