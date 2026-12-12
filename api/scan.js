// POST /api/scan  {"url": "https://shop.example/product"}
// Fetches the page server-side, splits it into text blocks and returns the dark patterns found.
const { handler, analyzeTexts } = require("./_lib/common.js");
const { fetchPage, extractBlocks } = require("./_lib/scrape.js");

module.exports = handler(["POST"], async (req, body) => {
  let raw = typeof body.url === "string" ? body.url.trim() : "";
  if (!raw) return [400, { error: "Send JSON like {\"url\": \"https://example.com\"}." }];
  if (!/^https?:\/\//i.test(raw)) raw = "https://" + raw;
  const started = Date.now();
  const page = await fetchPage(raw);
  const { title, blocks } = extractBlocks(page.html);
  if (blocks.length === 0) {
    return [422, { error: "No readable text on that page. It may build its content with JavaScript: try the Chrome extension instead." }];
  }
  const { summary, results } = analyzeTexts(blocks, { onlyFlagged: true });
  return [200, { url: page.url, title, summary, results, ms: Date.now() - started }];
});
