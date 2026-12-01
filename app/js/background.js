// Service worker: talks to the local API on behalf of content scripts.
// Requests from an extension origin aren't subject to the page's CORS or
// Chrome's private-network restrictions, which block localhost calls made
// directly from content scripts on many websites.
importScripts("config.js");

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.message !== "classify_tokens") return false;
  fetch(`${API_BASE}/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tokens: request.tokens }),
  })
    .then(async (resp) => {
      const body = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(body.error || `API returned ${resp.status}`);
      sendResponse({ ok: true, result: body.result });
    })
    .catch((err) =>
      sendResponse({
        ok: false,
        error: `Could not reach the Dark Pattern Buster API at ${API_BASE} (${err.message}). Is "python api/app.py" running?`,
      })
    );
  return true; // keep the channel open for the async response
});
