// Fetch a public web page safely and split it into short text blocks to classify.
const dns = require("node:dns").promises;
const net = require("node:net");
const { parse } = require("node-html-parser");

const MAX_BYTES = 3_000_000;
const TIMEOUT_MS = 9000;
const MAX_REDIRECTS = 3;
const MAX_BLOCKS = 1500;

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

/** True for loopback, private, link-local, CGNAT, multicast and other non-public addresses. */
function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19));
  }
  const v6 = ip.toLowerCase();
  if (v6.startsWith("::ffff:")) return isPrivateAddress(v6.slice(7));
  return v6 === "::" || v6 === "::1" || v6.startsWith("fc") || v6.startsWith("fd") ||
    v6.startsWith("fe8") || v6.startsWith("fe9") || v6.startsWith("fea") || v6.startsWith("feb") ||
    v6.startsWith("ff");
}

async function assertPublicUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw httpError(400, "That doesn't look like a valid URL.");
  }
  if (!["http:", "https:"].includes(url.protocol)) throw httpError(400, "Only http and https URLs can be scanned.");
  if (url.username || url.password) throw httpError(400, "URLs with credentials can't be scanned.");
  if (url.port && !["80", "443"].includes(url.port)) throw httpError(400, "Only standard web ports can be scanned.");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = net.isIP(host) ? [{ address: host }] : await dns.lookup(host, { all: true }).catch(() => {
    throw httpError(400, `Couldn't find the website "${host}".`);
  });
  if (addresses.some((a) => isPrivateAddress(a.address))) throw httpError(400, "Private or local addresses can't be scanned.");
  return url;
}

async function readLimited(resp) {
  const reader = resp.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_BYTES) {
      reader.cancel();
      break; // keep what we have: the top of the page is enough
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Fetch HTML, re-checking the destination on every redirect. */
async function fetchPage(rawUrl) {
  let url = await assertPublicUrl(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
    let resp;
    try {
      resp = await fetch(url, {
        redirect: "manual",
        signal: ctrl.signal,
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; DarkPatternBuster/3.0; +https://github.com/Jigyashu789/team-all-n-beyond-dbph-hackathon-submission)",
          "Accept": "text/html,application/xhtml+xml",
          "Accept-Language": "en-IN,en;q=0.9",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      throw httpError(502, err.name === "AbortError" ? "The website took too long to respond." : "Couldn't connect to the website.");
    }
    if (resp.status >= 300 && resp.status < 400 && resp.headers.get("location")) {
      clearTimeout(timer);
      url = await assertPublicUrl(new URL(resp.headers.get("location"), url).href);
      continue;
    }
    try {
      if (!resp.ok) {
        throw httpError(502, resp.status === 403 || resp.status === 503
          ? `The website blocked automated access (HTTP ${resp.status}). Use the Chrome extension or paste the text instead.`
          : `The website returned HTTP ${resp.status}.`);
      }
      const type = resp.headers.get("content-type") || "";
      if (!/html|xml|text\/plain/i.test(type)) throw httpError(415, "That URL isn't a web page.");
      return { url: url.href, html: await readLimited(resp) };
    } finally {
      clearTimeout(timer);
    }
  }
  throw httpError(502, "Too many redirects.");
}

const SKIP = new Set(["script", "style", "noscript", "template", "svg", "head", "iframe", "canvas"]);

/**
 * Split HTML into the short pieces of text a shopper reads: a button label, a badge,
 * a stock message, a list item. An element contributes its full text when it holds
 * text directly and is short; long containers contribute only their own text nodes.
 */
function extractBlocks(html) {
  const root = parse(html, { comment: false, blockTextElements: { script: false, style: false, noscript: false, pre: true } });
  const title = (root.querySelector("title")?.text || "").trim().replace(/\s+/g, " ").slice(0, 200);
  const blocks = [];
  const seen = new Set();
  const add = (text) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t.length < 3 || t.length > 400 || !/\p{L}/u.test(t)) return;
    const key = t.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    blocks.push(t);
  };
  const walk = (node) => {
    if (blocks.length >= MAX_BLOCKS) return;
    for (const child of node.childNodes) {
      if (child.nodeType !== 1) continue;
      const tag = (child.rawTagName || "").toLowerCase();
      if (SKIP.has(tag) || child.getAttribute?.("aria-hidden") === "true") continue;
      const ownText = child.childNodes.filter((n) => n.nodeType === 3).map((n) => n.text).join(" ");
      if (ownText.trim()) {
        const full = child.text;
        add(full.replace(/\s+/g, " ").length <= 300 ? full : ownText);
      }
      for (const attr of ["value", "placeholder", "aria-label"]) {
        if (["input", "button"].includes(tag) && child.getAttribute(attr)) add(child.getAttribute(attr));
      }
      walk(child);
    }
  };
  walk(root);
  return { title, blocks };
}

module.exports = { fetchPage, extractBlocks, isPrivateAddress, assertPublicUrl };
