// POST /api/analyze  {"texts": ["Only 2 left!", ...]}  or  {"text": "one block"}
const { handler, analyzeTexts, MAX_TEXTS } = require("./_lib/common.js");

module.exports = handler(["POST"], async (req, body) => {
  let texts = body.texts;
  if (texts === undefined && typeof body.text === "string") texts = [body.text];
  if (!Array.isArray(texts) || !texts.every((t) => typeof t === "string")) {
    return [400, { error: "Send JSON like {\"texts\": [\"Only 2 left in stock!\"]}." }];
  }
  if (texts.length > MAX_TEXTS) return [413, { error: `Too many texts (max ${MAX_TEXTS}).` }];
  return [200, analyzeTexts(texts)];
});
