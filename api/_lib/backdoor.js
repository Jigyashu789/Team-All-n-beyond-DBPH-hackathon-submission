// Backdoor Sentinel for Node: the shared agent with zlib as its decompressor.
const zlib = require("node:zlib");
const { createAgent } = require("../../core/backdoor-agent.js");

const MAX_UNPACKED = 256 * 1024 * 1024;

async function inflate(bytes, format) {
  const opts = { maxOutputLength: MAX_UNPACKED };
  if (format === "gzip") return zlib.gunzipSync(bytes, opts);
  if (format === "deflate") return zlib.inflateSync(bytes, opts);
  return zlib.inflateRawSync(bytes, opts);
}

const agent = createAgent({ inflate });

module.exports = { agent, inflate };
