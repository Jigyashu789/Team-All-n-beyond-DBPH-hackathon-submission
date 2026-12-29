import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { makeServer } from "../scripts/dev-server.mjs";

const require = createRequire(import.meta.url);
const { isPrivateAddress, extractBlocks } = require("../api/_lib/scrape.js");
let server, base;

before(async () => {
  server = makeServer().listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const post = (path, body) => fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) });

test("analyze flags dark patterns and keeps results aligned with the input", async () => {
  const texts = ["Hurry! Only 2 left in stock", "Contact us", "14 people are viewing this right now", ""];
  const body = await (await post("/api/analyze", { texts })).json();
  assert.equal(body.results.length, texts.length);
  assert.deepEqual(body.results.map((r) => r.isDark), [true, false, true, false]);
  assert.equal(body.results[0].category, "Scarcity");
  assert.equal(body.results[2].category, "Social Proof");
  assert.ok(body.results[0].explanation && body.results[0].tip);
  assert.equal(body.summary.flagged, 2);
});

test("analyze accepts a single text", async () => {
  const body = await (await post("/api/analyze", { text: "Offer ends in 00:09:59" })).json();
  assert.equal(body.results[0].category, "Urgency");
});

test("analyze rejects bad input", async () => {
  assert.equal((await post("/api/analyze", { texts: "nope" })).status, 400);
  assert.equal((await post("/api/analyze", "{not json")).status, 400);
  assert.equal((await post("/api/analyze", { texts: Array(2001).fill("x") })).status, 413);
  assert.equal((await fetch(base + "/api/analyze")).status, 405);
});

test("health reports the model", async () => {
  const body = await (await fetch(base + "/api/health")).json();
  assert.equal(body.status, "ok");
  assert.ok(body.categories.includes("Urgency"));
});

test("scan refuses private, local and non-http targets", async () => {
  for (const url of ["http://127.0.0.1/", "http://localhost:3000", "http://10.0.0.5", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd", "ftp://example.com", "http://[::1]/", "http://example.com:8080/"]) {
    const resp = await post("/api/scan", { url });
    assert.equal(resp.status, 400, url);
  }
  assert.equal((await post("/api/scan", {})).status, 400);
});

test("private address check", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "0.0.0.0"]) assert.ok(isPrivateAddress(ip), ip);
  for (const ip of ["8.8.8.8", "142.250.183.14", "2606:4700::1111"]) assert.ok(!isPrivateAddress(ip), ip);
});

test("page splitting keeps short texts and skips scripts", () => {
  const html = `<html><head><title>T</title><script>var hurry = "Only 1 left"</script></head><body>
    <nav><a>Home</a><a>Deals</a></nav><p>Only <b>2</b> left in stock</p><button>Add to cart</button><style>.x{}</style></body></html>`;
  const { title, blocks } = extractBlocks(html);
  assert.equal(title, "T");
  assert.ok(blocks.includes("Only 2 left in stock"));
  assert.ok(blocks.includes("Add to cart"));
  assert.ok(!blocks.some((b) => b.includes("var hurry")));
});

test("web and extension copies of the model are in sync with core/", () => {
  for (const f of ["detector.js", "model.json"]) {
    const src = readFileSync(new URL(`../core/${f}`, import.meta.url), "utf8");
    assert.equal(readFileSync(new URL(`../web/core/${f}`, import.meta.url), "utf8"), src, `web/core/${f}`);
    assert.equal(readFileSync(new URL(`../extension/core/${f}`, import.meta.url), "utf8"), src, `extension/core/${f}`);
  }
  const agent = readFileSync(new URL("../core/backdoor-agent.js", import.meta.url), "utf8");
  assert.equal(readFileSync(new URL("../web/core/backdoor-agent.js", import.meta.url), "utf8"), agent, "web/core/backdoor-agent.js");
});
