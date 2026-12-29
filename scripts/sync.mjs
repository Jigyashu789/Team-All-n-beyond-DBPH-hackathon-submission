// Copy the shared detector, model and metrics into the web app and the extension.
// Run after `python ml/train.py`. Vercel runs it as the build step; tests check the copies are current.
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const files = [["core/detector.js", "detector.js"], ["core/model.json", "model.json"], ["ml/metrics.json", "metrics.json"]];
// the backdoor agent is only used by the web app (the extension stays a shopping tool)
const extra = { "web/core": [["core/backdoor-agent.js", "backdoor-agent.js"]], "extension/core": [] };
for (const target of ["web/core", "extension/core"]) {
  mkdirSync(join(root, target), { recursive: true });
  for (const [src, name] of [...files, ...extra[target]]) copyFileSync(join(root, src), join(root, target, name));
}
console.log("synced core/ into web/core and extension/core");
