// Shared helpers for the serverless functions in /api.
const { create, CATEGORY_INFO } = require("../../core/detector.js");
const model = require("../../core/model.json");

const detector = create(model);
const MAX_TEXTS = 2000;

function cors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}

async function readJson(req) {
  if (req.body && typeof req.body === "object") return req.body; // Vercel already parsed it
  if (typeof req.body === "string") return JSON.parse(req.body || "{}");
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 2_000_000) throw Object.assign(new Error("Request body too large."), { status: 413 });
    chunks.push(chunk);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
}

/** Wraps a handler with CORS, OPTIONS handling, method checks and JSON errors. */
function handler(methods, fn) {
  return async (req, res) => {
    cors(res);
    if (req.method === "OPTIONS") return send(res, 204, {});
    if (!methods.includes(req.method)) return send(res, 405, { error: `Use ${methods.join(" or ")}.` });
    try {
      const body = req.method === "POST" ? await readJson(req) : {};
      const [status, payload] = await fn(req, body);
      return send(res, status, payload);
    } catch (err) {
      if (err instanceof SyntaxError) return send(res, 400, { error: "Body must be valid JSON." });
      return send(res, err.status || 500, { error: err.status ? err.message : "Internal error." });
    }
  };
}

/** Run the detector and attach the explanation for each flagged text. */
function analyzeTexts(texts, { onlyFlagged = false } = {}) {
  const { results, summary } = detector.analyze(texts);
  const enriched = results.map((r) =>
    r.isDark ? { ...r, explanation: CATEGORY_INFO[r.category].what, tip: CATEGORY_INFO[r.category].tip } : r);
  return { summary, results: onlyFlagged ? enriched.filter((r) => r.isDark) : enriched };
}

module.exports = { detector, model, handler, analyzeTexts, MAX_TEXTS, CATEGORY_INFO };
