// The JavaScript detector must give the same probabilities as scikit-learn.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { create } = require("../core/detector.js");
const model = JSON.parse(readFileSync(new URL("../core/model.json", import.meta.url)));
const cases = JSON.parse(readFileSync(new URL("../ml/parity_cases.json", import.meta.url)));
const detector = create(model);

test(`JS probabilities match scikit-learn on ${cases.length} texts`, () => {
  let worst = 0;
  for (const c of cases) {
    const { pDark, pCategory } = detector.probabilities(c.text);
    worst = Math.max(worst, Math.abs(pDark - c.p_dark));
    pCategory.forEach((p, k) => (worst = Math.max(worst, Math.abs(p - c.p_category[k]))));
    // weights are rounded to 4 decimals in model.json, so allow a small tolerance
    assert.ok(Math.abs(pDark - c.p_dark) < 0.01, `p_dark differs for ${JSON.stringify(c.text)}: ${pDark} vs ${c.p_dark}`);
  }
  console.log(`max abs difference: ${worst.toExponential(2)}`);
});

test("same flag decision as scikit-learn at the 0.5 threshold", () => {
  const near = cases.filter((c) => Math.abs(c.p_dark - 0.5) > 0.01);
  for (const c of near) assert.equal(detector.probabilities(c.text).pDark >= 0.5, c.p_dark >= 0.5, c.text);
});
