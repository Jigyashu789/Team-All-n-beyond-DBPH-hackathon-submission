// Service worker: runs the dark-pattern model on the device. No server, no data leaves the browser.
importScripts("core/detector.js");

let detectorPromise = null;
function getDetector() {
  if (!detectorPromise) {
    detectorPromise = fetch(chrome.runtime.getURL("core/model.json"))
      .then((r) => r.json())
      .then((model) => DarkPatternDetector.create(model));
  }
  return detectorPromise;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "classify") {
    getDetector()
      .then((detector) => {
        const { results, summary } = detector.analyze(msg.texts);
        if (sender.tab) {
          chrome.action.setBadgeText({ tabId: sender.tab.id, text: summary.flagged ? String(summary.flagged) : "" });
          chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: "#e8590c" });
        }
        sendResponse({ ok: true, results, summary, info: DarkPatternDetector.CATEGORY_INFO });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true; // async response
  }
  return false;
});
