// POST /api/backdoor  {"text": "...", "name": "prompt.txt"}  or  {"name": "model.pkl", "base64": "..."}
// Runs Backdoor Sentinel on one prompt, config, dataset or model file and returns its report.
// Nothing is executed or stored. Files above about 1.4 MB: use the web page (runs in the browser) or the CLI.
const { handler } = require("./_lib/common.js");
const { agent } = require("./_lib/backdoor.js");

const MAX_FILE = 1_400_000;

module.exports = handler(["POST"], async (req, body) => {
  const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 200) : null;
  let target;
  if (typeof body.base64 === "string") {
    const bytes = Buffer.from(body.base64, "base64");
    if (!bytes.length) return [400, { error: "base64 is empty or invalid." }];
    if (bytes.length > MAX_FILE) return [413, { error: "File too large for the API (max about 1.4 MB). Use the web page or the CLI." }];
    target = { name: name || "upload.bin", bytes };
  } else if (typeof body.text === "string") {
    if (!body.text.trim()) return [400, { error: "text is empty." }];
    if (body.text.length > MAX_FILE) return [413, { error: "Text too long for the API." }];
    target = { name: name || "input.txt", text: body.text };
  } else {
    return [400, { error: "Send JSON like {\"text\": \"...\"} or {\"name\": \"model.pkl\", \"base64\": \"...\"}." }];
  }
  return [200, await agent.run(target, { textColumn: body.textColumn, labelColumn: body.labelColumn })];
});
