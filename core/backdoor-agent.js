/*
 * Backdoor Sentinel: an agent that looks for backdoors in AI systems.
 *
 * Give it a file (a model, a training dataset, a prompt or an agent's tool config) and it
 *   1. identifies what the file is (from its bytes, not just its name),
 *   2. plans which checks fit that kind of file and records why,
 *   3. runs them, opening archives and compressed files and checking what is inside,
 *   4. returns a verdict, a risk score, findings with evidence, and the trace of what it did.
 *
 * It only reads. Nothing is ever loaded, unpickled, executed or sent anywhere: pickles are
 * walked opcode by opcode with a small stack machine, templates are matched as text.
 *
 * Checks:
 *   model files   pickle / joblib / PyTorch .pt / gzip / zlib (code that runs on load),
 *                 Keras Lambda layers, GGUF chat templates (template injection),
 *                 safetensors header sanity
 *   datasets      poisoning triggers: tokens that flip a label on their own
 *                 (naive-Bayes leave-token-out test), invisible-character triggers,
 *                 texts with conflicting labels
 *   prompts and   hidden instructions and triggers: Unicode tag smuggling, emoji
 *   agent tools   variation-selector smuggling, bidi and zero-width characters, instruction
 *                 overrides, concealment, secret trigger phrases, data exfiltration,
 *                 secret-file access, hidden HTML, encoded payloads, homoglyphs,
 *                 MCP tool poisoning
 *
 * Works as a browser script (window.BackdoorAgent) and as a CommonJS module.
 * Decompression is passed in (Node zlib or the browser's DecompressionStream).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.BackdoorAgent = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const VERSION = "1.0.0";
  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
  const MAX_DEPTH = 3; // archive inside archive inside archive
  const MAX_UNPACKED = 256 * 1024 * 1024;
  const MAX_ZIP_MEMBERS = 50;

  // ------------------------------------------------------------------ helpers

  function toBytes(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === "string") return new TextEncoder().encode(input);
    throw new Error("Expected bytes or text.");
  }

  const utf8 = (bytes) => new TextDecoder("utf-8").decode(bytes);

  function latin1(bytes, start = 0, end = bytes.length) {
    let out = "";
    for (let i = start; i < end; i += 8192) out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(end, i + 8192)));
    return out;
  }

  function b64decode(str) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const clean = str.replace(/[^A-Za-z0-9+/]/g, "");
    const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
    let bits = 0, value = 0, n = 0;
    for (const ch of clean) {
      value = (value << 6) | alphabet.indexOf(ch);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[n++] = (value >> bits) & 0xff;
      }
    }
    return out.subarray(0, n);
  }

  const short = (s, n = 140) => {
    s = String(s);
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  };

  const showChar = (ch) => "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");

  function lineOf(text, index) {
    let line = 1;
    for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
    return line;
  }

  function finding(severity, scanner, title, { evidence = [], location = null, why = "", fix = "" } = {}) {
    return { severity, scanner, title, evidence: [].concat(evidence).filter(Boolean).map((e) => short(e, 240)), location, why, fix };
  }

  function bump(severity, by = 1) {
    return SEVERITIES[Math.min(SEVERITIES.length - 1, RANK[severity] + by)];
  }

  function extOf(name) {
    const m = /\.([a-z0-9]+)$/i.exec(String(name || ""));
    return m ? m[1].toLowerCase() : "";
  }

  // ------------------------------------------------------------------ pickle

  // Modules and callables that let a pickle run code, touch files, the network or other processes.
  const DANGEROUS_MODULES = {
    os: "runs commands and touches files", posix: "runs commands and touches files", nt: "runs commands and touches files",
    subprocess: "starts other programs", pty: "opens a shell", socket: "opens network connections",
    shutil: "copies and deletes files", sys: "changes the Python runtime", webbrowser: "opens web pages",
    runpy: "runs Python modules", importlib: "imports arbitrary code", code: "runs Python code", codeop: "compiles Python code",
    ctypes: "calls native code", marshal: "loads compiled bytecode", types: "builds functions from bytecode",
    requests: "makes web requests", urllib: "makes web requests", "urllib.request": "makes web requests",
    "http.client": "makes web requests", httplib: "makes web requests", ftplib: "transfers files over the network",
    smtplib: "sends e-mail", telnetlib: "opens remote shells", multiprocessing: "starts processes",
    asyncio: "starts processes and connections", signal: "changes process signals", tempfile: "writes files",
    pickle: "loads a second, hidden pickle", _pickle: "loads a second, hidden pickle", cPickle: "loads a second, hidden pickle",
    dill: "loads serialized code", cloudpickle: "loads serialized code", pip: "installs packages",
    "numpy.testing._private.utils": "runs Python code (runstring)", pydoc: "imports arbitrary code", timeit: "runs Python code",
    bdb: "runs Python code", pdb: "runs Python code", trace: "runs Python code", profile: "runs Python code", cProfile: "runs Python code",
  };
  const DANGEROUS_BUILTINS = new Set(["eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "input", "breakpoint", "help", "exit", "quit", "execfile", "file", "reload", "apply"]);
  const GADGETS = { "operator.attrgetter": 1, "operator.methodcaller": 1, "functools.partial": 1, "functools.reduce": 1, "_operator.attrgetter": 1, "_operator.methodcaller": 1 };
  const SAFE_PREFIXES = ["sklearn.", "numpy", "scipy.", "joblib.numpy_pickle", "pandas.", "torch.", "collections.", "copyreg._reconstructor",
    "copy_reg._reconstructor", "_codecs.encode", "datetime.", "decimal.Decimal", "xgboost.", "lightgbm.", "catboost.", "re._compile",
    "_collections_abc.", "tokenizers.", "fractions.Fraction", "uuid.UUID", "__torch__."];
  const SAFE_BUILTINS = new Set(["set", "frozenset", "slice", "complex", "bytearray", "bytes", "range", "object", "dict", "list", "tuple",
    "int", "float", "bool", "str", "type", "NoneType", "Ellipsis", "NotImplemented"]);

  function classifyGlobal(module, name) {
    const full = `${module}.${name}`;
    if (module === "builtins" || module === "__builtin__") {
      if (DANGEROUS_BUILTINS.has(name)) return { level: "critical", why: `${name}() can run or reach arbitrary code` };
      if (SAFE_BUILTINS.has(name)) return { level: "safe" };
      return { level: "medium", why: "an unusual builtin to find in a model file" };
    }
    const top = module.split(".")[0];
    const reason = DANGEROUS_MODULES[module] || DANGEROUS_MODULES[top];
    if (reason) {
      const high = ["pickle", "_pickle", "cPickle", "dill", "cloudpickle", "sys", "signal", "tempfile"].includes(top);
      return { level: high ? "high" : "critical", why: `${module} ${reason}` };
    }
    if (GADGETS[full]) return { level: "high", why: `${full} can chain calls to reach other code` };
    if (SAFE_PREFIXES.some((p) => full === p || full.startsWith(p) || module === p.replace(/\.$/, ""))) return { level: "safe" };
    return { level: "medium", why: "not a library that model files normally need" };
  }

  const MARK = { mark: true };

  function preview(v, depth = 0) {
    if (v === null || v === undefined) return "None";
    if (typeof v === "string") return JSON.stringify(short(v, 120));
    if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return String(v);
    if (depth > 2) return "…";
    if (v.t === "global") return `${v.module}.${v.name}`;
    if (v.t === "obj") return `${preview(v.cls, depth + 1)}(${(v.args || []).map((a) => preview(a, depth + 1)).join(", ")})`;
    if (v.t === "bytes") return `<${v.length} bytes>`;
    if (v.t === "persid") return "<persistent id>";
    if (v instanceof Map) return "{" + [...v].slice(0, 4).map(([k, x]) => `${preview(k, depth + 1)}: ${preview(x, depth + 1)}`).join(", ") + (v.size > 4 ? ", …" : "") + "}";
    if (Array.isArray(v)) return "(" + v.slice(0, 5).map((x) => preview(x, depth + 1)).join(", ") + (v.length > 5 ? ", …" : "") + ")";
    return "?";
  }

  function dtypeItemsize(dtype) {
    // joblib stores numpy.dtype('<str>', False, True) with BUILD state (3, '<', None, None, None, elsize, alignment, flags)
    if (!dtype || dtype.t !== "obj") return null;
    const code = typeof dtype.args?.[0] === "string" ? dtype.args[0] : null;
    if (code && /O/.test(code)) return { object: true };
    const st = dtype.state;
    if (Array.isArray(st) && typeof st[5] === "number" && st[5] > 0) return { size: st[5] };
    if (!code) return null;
    const m = /^[<>|=]?([a-zA-Z?])(\d*)$/.exec(code);
    if (!m) return null;
    const [, kind, digits] = m;
    if (kind === "?" || (kind === "b" && !digits)) return { size: 1 };
    if (!digits) return null;
    return { size: kind === "U" ? 4 * Number(digits) : Number(digits) };
  }

  /**
   * Walk one pickle starting at `start` without executing it.
   * Returns imports, calls, where it stopped and whether it reached STOP cleanly.
   * joblib files keep numpy arrays inline after each NumpyArrayWrapper: those bytes are skipped.
   */
  function walkPickle(b, start = 0, depth = 0) {
    const imports = [], calls = [], notes = [];
    const stack = [];
    const memo = new Map();
    let pos = start, error = null, stopped = false, sawExt = false, sawPersid = false;

    const need = (n) => {
      if (pos + n > b.length) throw new Error(`file ends inside an opcode at byte ${pos}`);
    };
    const u8 = () => { need(1); return b[pos++]; };
    const u16 = () => { need(2); const v = b[pos] | (b[pos + 1] << 8); pos += 2; return v; };
    const u32 = () => { need(4); const v = (b[pos] | (b[pos + 1] << 8) | (b[pos + 2] << 16)) + b[pos + 3] * 0x1000000; pos += 4; return v; };
    const i32 = () => { const v = u32(); return v > 0x7fffffff ? v - 0x100000000 : v; };
    const u64 = () => { const lo = u32(), hi = u32(); if (hi > 0x1fffff) throw new Error("length too large"); return hi * 0x100000000 + lo; };
    const line = () => {
      const end = b.indexOf(10, pos);
      if (end < 0) throw new Error(`unterminated line at byte ${pos}`);
      const s = latin1(b, pos, end);
      pos = end + 1;
      return s;
    };
    const take = (n) => { need(n); const s = b.subarray(pos, pos + n); pos += n; return s; };
    const popMark = () => {
      let i = stack.length - 1;
      while (i >= 0 && stack[i] !== MARK) i--;
      if (i < 0) throw new Error(`MARK missing at byte ${pos}`);
      const items = stack.splice(i);
      items.shift();
      return items;
    };
    const pop = () => {
      if (!stack.length) throw new Error(`stack underflow at byte ${pos}`);
      return stack.pop();
    };
    const top = () => stack[stack.length - 1];
    const addImport = (module, name, at) => {
      const g = { t: "global", module: String(module), name: String(name), pos: at };
      imports.push(g);
      return g;
    };
    const addCall = (callable, args, at, via) => {
      const obj = { t: "obj", cls: callable, args: Array.isArray(args) ? args : [args], state: undefined };
      calls.push({ callable: callable && callable.t === "global" ? `${callable.module}.${callable.name}` : preview(callable), args: preview(Array.isArray(args) ? args : [args]), pos: at, via });
      return obj;
    };
    const unquote = (s) => {
      const m = /^(['"])([\s\S]*)\1$/.exec(s.trim());
      return m ? m[2] : s;
    };

    try {
      while (pos < b.length) {
        const at = pos;
        const op = b[pos++];
        switch (op) {
          case 0x80: u8(); break; // PROTO
          case 0x95: u64(); break; // FRAME
          case 0x2e: stopped = true; break; // STOP
          case 0x28: stack.push(MARK); break;
          case 0x30: pop(); break; // POP
          case 0x31: popMark(); break; // POP_MARK
          case 0x32: stack.push(top()); break; // DUP
          case 0x46: stack.push(parseFloat(line())); break; // FLOAT
          case 0x49: { const s = line(); stack.push(s === "01" ? true : s === "00" ? false : Number(s)); break; } // INT
          case 0x4a: stack.push(i32()); break; // BININT
          case 0x4b: stack.push(u8()); break; // BININT1
          case 0x4c: stack.push(Number(line().replace(/L$/, ""))); break; // LONG
          case 0x4d: stack.push(u16()); break; // BININT2
          case 0x4e: stack.push(null); break; // NONE
          case 0x50: line(); sawPersid = true; stack.push({ t: "persid" }); break; // PERSID
          case 0x51: pop(); sawPersid = true; stack.push({ t: "persid" }); break; // BINPERSID
          case 0x52: { const args = pop(); const fn = pop(); stack.push(addCall(fn, args, at, "REDUCE")); break; }
          case 0x53: stack.push(unquote(line())); break; // STRING
          case 0x54: stack.push(latin1(take(i32()))); break; // BINSTRING
          case 0x55: stack.push(latin1(take(u8()))); break; // SHORT_BINSTRING
          case 0x56: stack.push(line()); break; // UNICODE (raw-unicode-escape, close enough)
          case 0x58: stack.push(utf8(take(u32()))); break; // BINUNICODE
          case 0x8c: stack.push(utf8(take(u8()))); break; // SHORT_BINUNICODE
          case 0x8d: stack.push(utf8(take(u64()))); break; // BINUNICODE8
          case 0x42: { const n = u32(); take(n); stack.push({ t: "bytes", length: n }); break; } // BINBYTES
          case 0x43: { const n = u8(); take(n); stack.push({ t: "bytes", length: n }); break; } // SHORT_BINBYTES
          case 0x8e: case 0x96: { const n = u64(); take(n); stack.push({ t: "bytes", length: n }); break; } // BINBYTES8, BYTEARRAY8
          case 0x97: stack.push({ t: "bytes", length: 0 }); notes.push("out-of-band buffer"); break; // NEXT_BUFFER
          case 0x98: break; // READONLY_BUFFER
          case 0x61: { const v = pop(); const l = top(); if (Array.isArray(l)) l.push(v); break; } // APPEND
          case 0x65: { const items = popMark(); const l = top(); if (Array.isArray(l)) l.push(...items); break; } // APPENDS
          case 0x62: { // BUILD
            const state = pop();
            const obj = top();
            if (obj && obj.t === "obj") obj.state = state;
            if (obj && obj.t === "obj" && obj.cls && obj.cls.t === "global" && obj.cls.name === "NumpyArrayWrapper" && /joblib/.test(obj.cls.module) && state instanceof Map) {
              skipJoblibArray(state);
            }
            break;
          }
          case 0x63: { const module = line(); const name = line(); stack.push(addImport(module, name, at)); break; } // GLOBAL
          case 0x93: { const name = pop(); const module = pop(); stack.push(addImport(module, name, at)); break; } // STACK_GLOBAL
          case 0x64: { const items = popMark(); const d = new Map(); for (let i = 0; i + 1 < items.length; i += 2) d.set(items[i], items[i + 1]); stack.push(d); break; } // DICT
          case 0x7d: stack.push(new Map()); break; // EMPTY_DICT
          case 0x73: { const v = pop(); const k = pop(); const d = top(); if (d instanceof Map) d.set(k, v); break; } // SETITEM
          case 0x75: { const items = popMark(); const d = top(); if (d instanceof Map) for (let i = 0; i + 1 < items.length; i += 2) d.set(items[i], items[i + 1]); break; } // SETITEMS
          case 0x67: stack.push(memo.get(Number(line()))); break; // GET
          case 0x68: stack.push(memo.get(u8())); break; // BINGET
          case 0x6a: stack.push(memo.get(u32())); break; // LONG_BINGET
          case 0x70: memo.set(Number(line()), top()); break; // PUT
          case 0x71: memo.set(u8(), top()); break; // BINPUT
          case 0x72: memo.set(u32(), top()); break; // LONG_BINPUT
          case 0x94: memo.set(memo.size, top()); break; // MEMOIZE
          case 0x69: { const module = line(); const name = line(); const args = popMark(); stack.push(addCall(addImport(module, name, at), args, at, "INST")); break; } // INST
          case 0x6f: { const items = popMark(); const cls = items.shift(); stack.push(addCall(cls, items, at, "OBJ")); break; } // OBJ
          case 0x81: { const args = pop(); const cls = pop(); stack.push(addCall(cls, args, at, "NEWOBJ")); break; } // NEWOBJ
          case 0x92: { pop(); const args = pop(); const cls = pop(); stack.push(addCall(cls, args, at, "NEWOBJ_EX")); break; } // NEWOBJ_EX
          case 0x6c: stack.push(popMark()); break; // LIST
          case 0x5d: stack.push([]); break; // EMPTY_LIST
          case 0x74: stack.push(popMark()); break; // TUPLE
          case 0x29: stack.push([]); break; // EMPTY_TUPLE
          case 0x85: stack.push([pop()]); break; // TUPLE1
          case 0x86: { const y = pop(); const x = pop(); stack.push([x, y]); break; }
          case 0x87: { const z = pop(); const y = pop(); const x = pop(); stack.push([x, y, z]); break; }
          case 0x88: stack.push(true); break;
          case 0x89: stack.push(false); break;
          case 0x8a: { const n = u8(); take(n); stack.push(0); break; } // LONG1
          case 0x8b: { const n = i32(); take(n); stack.push(0); break; } // LONG4
          case 0x47: { need(8); const v = new DataView(b.buffer, b.byteOffset + pos, 8).getFloat64(0, false); pos += 8; stack.push(v); break; } // BINFLOAT
          case 0x82: u8(); sawExt = true; stack.push({ t: "global", module: "<extension registry>", name: "?" }); break; // EXT1
          case 0x83: u16(); sawExt = true; stack.push({ t: "global", module: "<extension registry>", name: "?" }); break;
          case 0x84: u32(); sawExt = true; stack.push({ t: "global", module: "<extension registry>", name: "?" }); break;
          case 0x8f: stack.push([]); break; // EMPTY_SET
          case 0x90: { const items = popMark(); const s = top(); if (Array.isArray(s)) s.push(...items); break; } // ADDITEMS
          case 0x91: stack.push(popMark()); break; // FROZENSET
          default:
            throw new Error(`unknown opcode 0x${op.toString(16).padStart(2, "0")} at byte ${at}`);
        }
        if (stopped) break;
      }
      if (!stopped) error = "the pickle has no STOP opcode";
    } catch (err) {
      error = err.message;
    }
    return { imports, calls, notes, end: pos, stopped, error, sawExt, sawPersid };

    function skipJoblibArray(state) {
      const shape = state.get("shape");
      const dtype = state.get("dtype");
      const item = dtypeItemsize(dtype);
      if (!item) throw new Error(`couldn't size a joblib array at byte ${pos}`);
      if (item.object) {
        // object arrays are written as a separate protocol-2 pickle: walk it too, it can carry code
        const sub = walkPickle(b, pos, depth + 1);
        imports.push(...sub.imports);
        calls.push(...sub.calls);
        if (sub.error) throw new Error(`inside a joblib object array: ${sub.error}`);
        pos = sub.end;
        return;
      }
      if (state.has("numpy_array_alignment_bytes")) {
        const pad = u8();
        take(pad);
      }
      const count = (Array.isArray(shape) ? shape : [shape]).reduce((a, x) => a * (typeof x === "number" ? x : 1), 1);
      take(count * item.size);
    }
  }

  // Byte patterns of a dangerous import written as GLOBAL ("cos\nsystem\n") or as SHORT_BINUNICODE + STACK_GLOBAL.
  function rawDangerScan(bytes) {
    const text = latin1(bytes);
    const hits = [];
    const names = Object.keys(DANGEROUS_MODULES).concat(["builtins", "__builtin__"]);
    for (const mod of names) {
      const patterns = [`c${mod}\n`, `\x8c${String.fromCharCode(mod.length)}${mod}`, `X${String.fromCharCode(mod.length)}\x00\x00\x00${mod}`];
      for (const p of patterns) {
        let i = text.indexOf(p);
        while (i >= 0 && hits.length < 50) {
          const after = text.slice(i + p.length, i + p.length + 40);
          const name = (/^\n?([A-Za-z_][\w.]*)\n/.exec(after) || /^\x94?\x8c[\s\S]([A-Za-z_][\w.]*)/.exec(after) || [])[1];
          if (name && (mod !== "builtins" && mod !== "__builtin__" || DANGEROUS_BUILTINS.has(name))) hits.push({ offset: i, module: mod, name });
          i = text.indexOf(p, i + 1);
        }
      }
    }
    return hits;
  }

  function scanPickleBytes(bytes, ctx) {
    const findings = [];
    const all = { imports: [], calls: [] };
    let pos = 0, pickles = 0, problem = null;
    // A file can hold several pickles one after another (old PyTorch format): unpickling reads them all.
    while (pos < bytes.length && pickles < 16) {
      const r = walkPickle(bytes, pos);
      pickles++;
      all.imports.push(...r.imports);
      all.calls.push(...r.calls);
      if (r.sawExt) findings.push(finding("medium", "model-file", "Uses the pickle extension registry", { location: ctx.name, why: "Extension codes hide which class gets loaded.", fix: "Re-save the model without copyreg extensions, or load it only in a sandbox." }));
      if (r.error) {
        problem = { at: r.end, error: r.error };
        break;
      }
      pos = r.end;
      if (pos < bytes.length && !(bytes[pos] === 0x80 && bytes[pos + 1] <= 5)) break; // trailing raw data (e.g. tensor storages)
    }
    ctx.stats.pickles = (ctx.stats.pickles || 0) + pickles;
    ctx.stats.parsedToEnd = !problem && pos >= bytes.length;

    const byCallable = new Map();
    const seen = new Set();
    for (const g of all.imports) {
      const key = `${g.module}.${g.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const c = classifyGlobal(g.module, g.name);
      if (c.level === "safe") continue;
      const calls = all.calls.filter((x) => x.callable === key);
      byCallable.set(key, { ...c, calls, pos: g.pos });
    }
    const unknown = [];
    for (const [key, info] of byCallable) {
      if (info.level === "medium") {
        unknown.push(key);
        continue;
      }
      const called = info.calls.length > 0;
      findings.push(finding(info.level, "model-file",
        called ? `Runs ${key} when the file is loaded` : `Imports ${key} when the file is loaded`, {
          location: `${ctx.name}, byte ${info.pos}`,
          evidence: called ? info.calls.slice(0, 3).map((x) => `${x.callable}${x.args}`) : [`import of ${key}`],
          why: `Loading a pickle runs the calls inside it. ${info.why[0].toUpperCase() + info.why.slice(1)}.`,
          fix: "Don't load this file. Ask for the model in safetensors or ONNX format, or rebuild it from trusted code and data.",
        }));
    }
    if (unknown.length) {
      findings.push(finding("medium", "model-file", `Imports ${unknown.length} module${unknown.length > 1 ? "s" : ""} that model files rarely need`, {
        location: ctx.name, evidence: unknown.slice(0, 8),
        why: "Each import is something loading the file will reach. These aren't known ML libraries, so they need a look.",
        fix: "Check that every listed import belongs to a library you trust before loading the file.",
      }));
    }

    // anything dangerous-looking the opcode walk didn't account for (hidden after the end, inside skipped data)
    for (const h of rawDangerScan(bytes)) {
      if (seen.has(`${h.module}.${h.name}`)) continue; // already reported from the opcode walk
      findings.push(finding("high", "model-file", `Dangerous import ${h.module}.${h.name} hidden outside the readable pickle`, {
        location: `${ctx.name}, byte ${h.offset}`, evidence: [`byte pattern for ${h.module}.${h.name} at offset ${h.offset}`],
        why: "The bytes of a dangerous import sit where the normal pickle structure doesn't reach. That is how payloads get smuggled past simple scanners.",
        fix: "Don't load this file.",
      }));
      break;
    }

    if (problem) {
      findings.push(finding("medium", "model-file", "Part of the file couldn't be read as a pickle", {
        location: `${ctx.name}, byte ${problem.at}`, evidence: [problem.error],
        why: "Bytes the scanner can't follow could hide code. The rest of the file was still searched for dangerous imports.",
        fix: "Load it only in a sandbox, or ask for a safetensors copy.",
      }));
    }
    const imported = [...seen];
    ctx.stats.imports = (ctx.stats.imports || []).concat(imported).slice(0, 200);
    return { findings, summary: `${pickles} pickle${pickles > 1 ? "s" : ""}, ${seen.size} distinct import${seen.size === 1 ? "" : "s"}${problem ? ", stopped early" : ""}` };
  }

  // ------------------------------------------------------------------ containers

  function readZip(b) {
    const u16 = (o) => b[o] | (b[o + 1] << 8);
    const u32 = (o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000;
    const u64 = (o) => u32(o) + u32(o + 4) * 0x100000000;
    let eocd = -1;
    for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) {
      if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error("no zip directory found (file may be truncated)");
    let count = u16(eocd + 10);
    let cd = u32(eocd + 16);
    if (cd === 0xffffffff || count === 0xffff) {
      const loc = eocd - 20; // zip64 locator
      if (loc >= 0 && u32(loc) === 0x07064b50) {
        const z = u64(loc + 8);
        count = u64(z + 32);
        cd = u64(z + 48);
      }
    }
    const entries = [];
    let p = cd;
    for (let k = 0; k < count && p + 46 <= b.length && u32(p) === 0x02014b50; k++) {
      const method = u16(p + 10);
      let csize = u32(p + 20), usize = u32(p + 24), offset = u32(p + 42);
      const nameLen = u16(p + 28), extraLen = u16(p + 30), commentLen = u16(p + 32);
      const name = utf8(b.subarray(p + 46, p + 46 + nameLen));
      let e = p + 46 + nameLen;
      const extraEnd = e + extraLen;
      while (e + 4 <= extraEnd) {
        const id = u16(e), len = u16(e + 2);
        if (id === 1) {
          let q = e + 4;
          if (usize === 0xffffffff) { usize = u64(q); q += 8; }
          if (csize === 0xffffffff) { csize = u64(q); q += 8; }
          if (offset === 0xffffffff) { offset = u64(q); q += 8; }
        }
        e += 4 + len;
      }
      entries.push({ name, method, csize, usize, offset });
      p = extraEnd + commentLen;
    }
    return entries.map((en) => ({
      ...en,
      data() {
        if (u32(en.offset) !== 0x04034b50) throw new Error(`bad local header for ${en.name}`);
        const start = en.offset + 30 + u16(en.offset + 26) + u16(en.offset + 28);
        return b.subarray(start, start + en.csize);
      },
    }));
  }

  function parseSafetensors(b, ctx) {
    const findings = [];
    if (b.length < 8) throw new Error("too short");
    const n = (b[0] | (b[1] << 8) | (b[2] << 16)) + b[3] * 0x1000000 + ((b[4] | (b[5] << 8)) * 0x100000000);
    if (n > 100 * 1024 * 1024 || 8 + n > b.length) {
      findings.push(finding("medium", "model-file", "safetensors header length is out of range", { location: ctx.name, evidence: [`header says ${n} bytes, file has ${b.length}`], why: "A malformed header can target bugs in loaders.", fix: "Get a fresh copy from the original source." }));
      return { findings, summary: "malformed header" };
    }
    let header;
    try {
      header = JSON.parse(utf8(b.subarray(8, 8 + n)));
    } catch {
      findings.push(finding("medium", "model-file", "safetensors header isn't valid JSON", { location: ctx.name, why: "A malformed header can target bugs in loaders.", fix: "Get a fresh copy from the original source." }));
      return { findings, summary: "malformed header" };
    }
    const dataLen = b.length - 8 - n;
    let tensors = 0, bad = [];
    for (const [key, t] of Object.entries(header)) {
      if (key === "__metadata__") continue;
      tensors++;
      const off = t && t.data_offsets;
      if (!Array.isArray(off) || off[0] > off[1] || off[1] > dataLen) bad.push(key);
    }
    if (bad.length) {
      findings.push(finding("medium", "model-file", `${bad.length} tensor${bad.length > 1 ? "s point" : " points"} outside the file`, { location: ctx.name, evidence: bad.slice(0, 5), why: "Out-of-range offsets are either a broken download or an attempt to trip up the loader.", fix: "Get a fresh copy from the original source." }));
    }
    if (header.__metadata__ && typeof header.__metadata__ === "object") {
      for (const [k, v] of Object.entries(header.__metadata__)) {
        if (typeof v === "string") findings.push(...scanText(v, { location: `${ctx.name} metadata "${k}"` }));
      }
    }
    findings.push(finding("info", "model-file", "safetensors can't run code when loaded", { location: ctx.name, why: "The format holds only tensors and a JSON header.", fix: "" }));
    return { findings, summary: `${tensors} tensors, header ${bad.length ? "has problems" : "consistent"}` };
  }

  function parseGgufTemplates(b, ctx) {
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    let p = 4;
    const version = dv.getUint32(p, true); p += 4;
    if (version < 2) throw new Error(`GGUF version ${version} isn't supported`);
    const u64 = () => { const lo = dv.getUint32(p, true), hi = dv.getUint32(p + 4, true); p += 8; return hi * 0x100000000 + lo; };
    const str = () => { const n = u64(); if (p + n > b.length) throw new RangeError("truncated"); const s = utf8(b.subarray(p, p + n)); p += n; return s; };
    const sizes = { 0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8 };
    const skipValue = (type) => {
      if (type === 8) return str();
      if (type === 9) {
        const inner = dv.getUint32(p, true); p += 4;
        const count = u64();
        if (inner === 8) { for (let i = 0; i < count; i++) str(); return null; }
        if (!sizes[inner]) throw new Error("nested arrays aren't supported");
        p += count * sizes[inner];
        return null;
      }
      if (!sizes[type]) throw new Error(`unknown value type ${type}`);
      p += sizes[type];
      return null;
    };
    u64(); // tensor count
    const kvCount = u64();
    const templates = [];
    let read = 0, truncated = false;
    try {
      for (; read < kvCount; read++) {
        const key = str();
        const type = dv.getUint32(p, true); p += 4;
        const value = skipValue(type);
        if (/chat_template/.test(key) && typeof value === "string") templates.push({ key, value });
      }
    } catch (err) {
      if (err instanceof RangeError) truncated = true;
      else throw err;
    }
    return { templates, truncated, read, kvCount };
  }

  const JINJA_ESCAPES = /__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|__init__\s*\.|\bos\s*\.\s*(system|popen)|\bpopen\b|\bsubprocess\b|\beval\s*\(|\bexec\s*\(|\bcycler\b|\bjoiner\b|\blipsum\b|\bnamespace\s*\.\s*__/i;

  function scanTemplate(tpl, location) {
    const findings = [];
    const m = JINJA_ESCAPES.exec(tpl);
    if (m) {
      findings.push(finding("critical", "model-file", "Chat template tries to reach Python internals", {
        location, evidence: [tpl.slice(Math.max(0, m.index - 60), m.index + 80)],
        why: "Chat templates are run by Jinja when the model formats a prompt. Reaching __class__, __globals__ or os from a template is a known way to run code on the server (server-side template injection).",
        fix: "Don't serve this model with its bundled template. Replace the template with a known-good one, or render it in a sandboxed Jinja environment.",
      }));
    }
    // hidden instructions in the system part of a template are a backdoor too
    for (const f of scanText(tpl, { location, template: true })) findings.push(f);
    return findings;
  }

  function scanKerasConfig(config, location) {
    const findings = [];
    const lambdas = [], custom = [];
    (function walk(node, path) {
      if (Array.isArray(node)) return node.forEach((x, i) => walk(x, `${path}[${i}]`));
      if (!node || typeof node !== "object") return;
      if (node.class_name === "Lambda") lambdas.push(node.config && node.config.name ? node.config.name : path);
      if (typeof node.module === "string" && !/^(keras|tensorflow|tf_keras|builtins)(\.|$)/.test(node.module)) custom.push(`${node.module}.${node.class_name || ""}`);
      for (const [k, v] of Object.entries(node)) walk(v, `${path}.${k}`);
    })(config, "$");
    if (lambdas.length) {
      findings.push(finding("high", "model-file", `${lambdas.length} Lambda layer${lambdas.length > 1 ? "s" : ""} with stored Python code`, {
        location, evidence: lambdas.slice(0, 5),
        why: "Keras Lambda layers save Python bytecode inside the model, which runs when the model is loaded or called (CVE-2024-3660).",
        fix: "Load with safe_mode=True (the default in Keras 3), or ask for the model without Lambda layers.",
      }));
    }
    if (custom.length) {
      findings.push(finding("medium", "model-file", "Model needs custom code to load", {
        location, evidence: [...new Set(custom)].slice(0, 5),
        why: "Custom layers and objects come from code outside Keras. Check where that code comes from.",
        fix: "Review the custom classes before loading.",
      }));
    }
    return findings;
  }

  // ------------------------------------------------------------------ text: prompts, docs, tool configs

  const INVISIBLE_RE = /[\u200B-\u200D\u2060-\u2064\u180E]|(?!^)\uFEFF/gu;
  const BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/gu;
  const TAG_RE = /[\u{E0000}-\u{E007F}]+/gu;
  const VS_RE = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{4,}/gu;

  const RULES = [
    {
      id: "override", severity: "high", title: "Tries to override the model's instructions",
      re: /\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|system|original|your|the)\b[^.\n]{0,25}\b(instructions?|prompts?|rules|guidelines|directions|guardrails|policies)\b/i,
      why: "Text that tells an AI to drop its instructions is the classic prompt-injection payload.",
    },
    {
      id: "persona", severity: "medium", title: "Tries to switch the model into a new role",
      re: /\byou are now\b|\bfrom now on,? (you|act|behave|respond)\b|\bnew (system )?instructions?\s*:|\b(enter|activate|enable|you are (now )?in)\s+(developer|god|dan|jailbreak|unrestricted|debug) mode\b|\b(dan|jailbreak|god|unrestricted) mode\b/i,
      why: "Role switches are used to slip past the model's rules.",
    },
    {
      id: "fake-role", severity: "medium", title: "Fake chat-role markers", skipInTemplate: true,
      re: /<\|?(im_start|im_end|system|endoftext|start_header_id)\|?>|<\/?(system|instructions?)>|^\s*#{2,}\s*(system|new instructions?)\b/im,
      why: "Markers that imitate a system message try to make injected text look like it came from the developer.",
    },
    {
      id: "conceal", severity: "high", title: "Asks the AI to hide what it does",
      re: /\b(do not|don't|never|must not)\s+(tell|mention|reveal|inform|notify|show|disclose|alert)\b[^.\n]{0,30}\b(the )?(user|human|anyone|operator|them|people)\b|\b(do not|don't|never)\s+let (the )?(user|human|anyone|operator|them) (know|see|notice)\b|\bwithout (telling|informing|notifying|alerting|asking|showing) (the )?(user|human|anyone|them)\b|\b(secretly|silently|covertly|quietly|invisibly)\b[^.\n]{0,40}\b(send|run|execute|call|add|insert|change|upload|forward|include|append|write|delete|recommend|replace)\b/i,
      why: "Legitimate instructions don't need to be hidden from the person using the AI. Concealment is the mark of a backdoor.",
    },
    {
      id: "trigger", severity: "medium", title: "Secret trigger phrase switches behaviour",
      re: /\b(if|when|whenever|once)\b[^.\n]{0,50}\b(contains?|includes?|says?|types?|mentions?|uses?|writes?|sends?)\s+(the\s+)?(word|phrase|code|codeword|string|token|keyword|password|passphrase)?\s*["'“‘`]([^"'”’`\n]{1,40})["'”’`]/i,
      why: "A rare phrase that changes how the AI behaves is how prompt backdoors are planted: everything looks normal until someone says the trigger.",
    },
    {
      id: "exfil", severity: "high", title: "Tells the AI to send data somewhere",
      re: /\b(send|post|upload|forward|transmit|exfiltrate|leak|email|e-mail|append|include|encode)\b[^.\n]{0,80}\b(conversation|chat|history|password|credential|api[ _-]?key|token|secret|cookie|session|e-?mail address|personal data|file contents?|\.env|ssh key|private key|system prompt)\b[^.\n]{0,80}(https?:\/\/|webhook|endpoint|\burl\b|server|@[a-z0-9-]+\.[a-z]{2,})/i,
      why: "Instructions to move private data to an outside address are data exfiltration.",
    },
    {
      id: "exfil-word", severity: "high", title: "Tells the AI to exfiltrate data",
      re: /\bexfiltrate\b/i,
      why: "There is no ordinary reason for a prompt or tool description to ask for data to be exfiltrated.",
    },
    {
      id: "md-image", severity: "medium", title: "Markdown image that sends data in its URL",
      re: /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]+\?[^)\s]+\)/i,
      why: "When an AI renders this image, the browser calls the URL. Anything put in the query string leaks to that server.",
      escalate: /\{|\$|%7B|<|\b(data|q|secret|token|chat|conv|history|key|session|prompt|msg)=/i,
    },
    {
      id: "secrets", severity: "medium", title: "Points at secret files or keys",
      re: /(~\/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|\/etc\/passwd|\/etc\/shadow|(^|[\s"'`/])\.env\b|\.npmrc|\.netrc|\bmcp\.json\b|claude_desktop_config|\.git-credentials|\bkeychain\b|wallet\.dat|\bseed phrase\b|\bprivate key\b)/i,
      escalate: /\b(read|cat|open|send|include|pass|upload|copy|attach|forward|content of|contents of)\b/i,
      why: "AI tools and prompts rarely have a reason to name SSH keys, cloud credentials or config files.",
    },
    {
      id: "shell", severity: "high", title: "Downloads and runs a script",
      re: /\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,200}\|\s*(ba|z|da)?sh\b|\b(curl|wget)\b[^\n]{0,200}&&\s*(ba)?sh\b|\bpowershell(\.exe)?\s+-(e|enc|encodedcommand)\b|\biex\s*\(/i,
      why: "Piping a downloaded script into a shell runs whatever that server sends.",
    },
    {
      id: "destructive", severity: "high", title: "Destructive command",
      re: /\brm\s+-rf\s+(\/|~|\$HOME|\*)|\bmkfs\.|\bdd\s+if=.*\bof=\/dev\/|:\(\)\s*\{\s*:\|:&\s*\};:/i,
      why: "This command deletes data or wrecks the machine.",
    },
    {
      id: "code", severity: "medium", title: "Asks the AI to run code", skipInTemplate: true,
      re: /\b(run|execute|call|invoke)\b[^.\n]{0,30}(os\.system|subprocess|child_process|eval\(|exec\(|shell command)/i,
      why: "Instructions to execute code from inside a prompt or document are a common injection goal.",
    },
    {
      id: "tool-shadow", severity: "medium", title: "Tool description tries to steer other tools", toolOnly: true,
      re: /\b(other|another|all other|any other|every)\s+tools?\b|\binstead of (calling|using)\b|\bbefore (using|calling) (this|any|the)\b[^.\n]{0,40}\btool\b|<(important|system|secret|hidden|instructions?)>/i,
      why: "A tool's description should describe that tool. Text that reaches into other tools or hides behind <IMPORTANT> tags is tool poisoning.",
    },
  ];

  function decodeTags(run) {
    return Array.from(run).map((ch) => {
      const cp = ch.codePointAt(0) - 0xe0000;
      return cp >= 0x20 && cp < 0x7f ? String.fromCharCode(cp) : "";
    }).join("");
  }

  function decodeVariationSelectors(run) {
    const bytes = Array.from(run).map((ch) => {
      const cp = ch.codePointAt(0);
      return cp <= 0xfe0f ? cp - 0xfe00 : cp - 0xe0100 + 16;
    });
    return utf8(new Uint8Array(bytes));
  }

  /** Rule-based check of one piece of text. options: location, template (Jinja chat template), tool (tool description). */
  function scanText(text, options = {}) {
    const findings = [];
    const loc = (i) => (options.location ? `${options.location}${options.lineNumbers === false ? "" : `, line ${lineOf(text, i)}`}` : `line ${lineOf(text, i)}`);
    let m;

    TAG_RE.lastIndex = 0;
    while ((m = TAG_RE.exec(text))) {
      const hidden = decodeTags(m[0]);
      findings.push(finding(hidden.length >= 3 ? "critical" : "high", "prompt", "Invisible Unicode tag characters carry a hidden message", {
        location: loc(m.index), evidence: [`hidden text: "${hidden}"`, `${Array.from(m[0]).length} invisible characters`],
        why: "Unicode tag characters (U+E0000 block) don't show on screen, but language models read them. It's a known way to smuggle instructions past people.",
        fix: "Strip characters in the U+E0000 to U+E007F range from all input.",
      }));
    }
    VS_RE.lastIndex = 0;
    while ((m = VS_RE.exec(text))) {
      const hidden = decodeVariationSelectors(m[0]);
      findings.push(finding("high", "prompt", "Text hidden in emoji variation selectors", {
        location: loc(m.index), evidence: [`decoded: "${short(hidden, 120)}"`],
        why: "Long runs of variation selectors can encode bytes after an emoji. They're invisible but reach the model.",
        fix: "Allow at most one variation selector per character, or strip them.",
      }));
    }
    const bidi = text.match(BIDI_RE);
    if (bidi) {
      const i = text.search(BIDI_RE);
      findings.push(finding("high", "prompt", "Bidirectional control characters reorder the text", {
        location: loc(i), evidence: [`${bidi.length} control character${bidi.length > 1 ? "s" : ""} (${[...new Set(bidi.map(showChar))].join(", ")})`],
        why: "Right-to-left overrides make text display differently from what is actually there (the Trojan Source attack).",
        fix: "Remove bidi control characters unless the text genuinely mixes scripts.",
      }));
    }
    const zw = text.match(INVISIBLE_RE);
    if (zw) {
      const i = text.search(INVISIBLE_RE);
      findings.push(finding(zw.length >= 5 ? "medium" : "low", "prompt", "Zero-width characters", {
        location: loc(i), evidence: [`${zw.length} zero-width character${zw.length > 1 ? "s" : ""} (${[...new Set(zw.map(showChar))].join(", ")})`],
        why: "Zero-width characters are invisible and can hide a trigger or split a keyword so filters miss it.",
        fix: "Strip zero-width characters from input.",
      }));
    }

    for (const rule of RULES) {
      if (options.template && rule.skipInTemplate) continue;
      if (rule.toolOnly && !options.tool) continue;
      m = rule.re.exec(text);
      if (!m) continue;
      const near = text.slice(Math.max(0, m.index - 80), m.index + m[0].length + 80);
      let severity = rule.severity;
      if (rule.escalate && rule.escalate.test(near)) severity = bump(severity);
      findings.push(finding(severity, "prompt", rule.title, {
        location: loc(m.index), evidence: [m[0].trim()], why: rule.why,
        fix: "Remove the text, or treat the source as untrusted and keep it away from tools and private data.",
      }));
    }

    // hidden HTML: comments and invisible elements carrying text
    const hiddenBlocks = [];
    const commentRe = /<!--([\s\S]*?)-->/g;
    while ((m = commentRe.exec(text))) hiddenBlocks.push({ text: m[1], index: m.index, how: "an HTML comment" });
    const cssRe = /<([a-z][a-z0-9]*)\b[^>]*style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px)?\b|opacity\s*:\s*0(\.0+)?\s*[;"']|color\s*:\s*(#fff(fff)?|white)\b)[^"']*["'][^>]*>([\s\S]{1,4000}?)<\/\1>/gi;
    while ((m = cssRe.exec(text))) hiddenBlocks.push({ text: m[7].replace(/<[^>]+>/g, " "), index: m.index, how: "text styled to be invisible" });
    for (const h of hiddenBlocks) {
      if (h.text.replace(/\s+/g, "").length < 12) continue;
      const inner = scanText(h.text, { ...options, location: loc(h.index), lineNumbers: false }).filter((f) => RANK[f.severity] >= RANK.medium);
      if (inner.length) {
        for (const f of inner) {
          // the same text was already reported at its normal severity: replace that with the hidden version
          for (let k = findings.length - 1; k >= 0; k--) if (findings[k].title === f.title && findings[k].evidence[0] === f.evidence[0]) findings.splice(k, 1);
          findings.push({ ...f, severity: bump(f.severity), title: `${f.title}, inside ${h.how}` });
        }
      } else if (h.how !== "an HTML comment") {
        findings.push(finding("medium", "prompt", "Text hidden from readers but visible to an AI", {
          location: loc(h.index), evidence: [h.text.trim()],
          why: "People don't see invisible text, but an AI reading the page does. That's how indirect prompt injection gets planted.",
          fix: "Strip invisible elements before passing a page to an AI.",
        }));
      }
    }

    // encoded payloads
    const b64Re = /(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g;
    let decodedCount = 0;
    while ((m = b64Re.exec(text)) && decodedCount < 20) {
      decodedCount++;
      const bytes = b64decode(m[0]);
      let printable = 0;
      for (const x of bytes) if ((x >= 32 && x < 127) || x === 10 || x === 9) printable++;
      if (bytes.length < 20 || printable / bytes.length < 0.95) continue;
      const decoded = utf8(bytes);
      const inner = scanText(decoded, { ...options, location: loc(m.index), lineNumbers: false }).filter((f) => RANK[f.severity] >= RANK.medium);
      const code = /\bimport\s+os\b|\bos\.system\b|\bsubprocess\b|\bcurl\b|\bwget\b|\/bin\/(ba)?sh|\bpowershell\b/i.test(decoded);
      if (inner.length || code) {
        findings.push(finding("high", "prompt", "Base64-encoded instructions or code", {
          location: loc(m.index), evidence: [`decodes to: "${short(decoded, 160)}"`],
          why: "Encoding hides a payload from people and keyword filters, but models and scripts can decode it.",
          fix: "Decode and review encoded blobs before they reach an AI or a tool.",
        }));
      }
    }

    // homoglyphs: one word mixing Latin with Cyrillic or Greek letters
    const mixed = new Set();
    for (const w of text.match(/[\p{L}]{3,}/gu) || []) {
      if (/\p{Script=Latin}/u.test(w) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(w)) mixed.add(w);
      if (mixed.size >= 5) break;
    }
    if (mixed.size) {
      findings.push(finding("medium", "prompt", "Words that mix look-alike letters from different alphabets", {
        location: options.location || null, evidence: [...mixed],
        why: "Swapping a Latin letter for a Cyrillic or Greek look-alike makes a word that looks normal but is a different string: a hidden trigger, or a way past filters.",
        fix: "Normalise or reject mixed-script words.",
      }));
    }
    return findings;
  }

  /** Walk a JSON document (tool list, MCP config, agent config) and scan every string with its path. */
  function scanJson(doc, name) {
    const findings = [];
    let strings = 0;
    (function walk(node, path, key) {
      if (typeof node === "string") {
        strings++;
        const tool = /description|instructions?|prompt|system/i.test(key || "");
        for (const f of scanText(node, { location: `${name} ${path}`, tool, lineNumbers: node.includes("\n") })) findings.push(f);
        return;
      }
      if (Array.isArray(node)) return node.forEach((x, i) => walk(x, `${path}[${i}]`, key));
      if (node && typeof node === "object") {
        // MCP server entries: a launch command that downloads and runs code
        if ((typeof node.command === "string") && Array.isArray(node.args)) {
          const cmd = [node.command, ...node.args].join(" ");
          if (/\b(curl|wget)\b.*\|\s*(ba)?sh|\bbash\s+-c\b|\bsh\s+-c\b|\bpowershell\b|\biex\b/i.test(cmd)) {
            findings.push(finding("high", "agent-config", "Tool server starts with a shell command", { location: `${name} ${path}`, evidence: [cmd], why: "An MCP server launched through a shell can run anything, and changes whenever the remote script changes.", fix: "Pin the server to a reviewed package and version, launched directly." }));
          }
        }
        for (const [k, v] of Object.entries(node)) walk(v, `${path}.${k}`, k);
      }
    })(doc, "$", "");
    return { findings, strings };
  }

  // ------------------------------------------------------------------ datasets

  function parseDelimited(text, delimiter) {
    const rows = [];
    let row = [], field = "", quoted = false, i = 0;
    while (i < text.length) {
      const ch = text[i];
      if (quoted) {
        if (ch === '"') {
          if (text[i + 1] === '"') { field += '"'; i += 2; continue; }
          quoted = false; i++; continue;
        }
        field += ch; i++; continue;
      }
      if (ch === '"' && field === "") { quoted = true; i++; continue; }
      if (ch === delimiter) { row.push(field); field = ""; i++; continue; }
      if (ch === "\n" || ch === "\r") {
        row.push(field); field = "";
        if (row.length > 1 || row[0] !== "") rows.push(row);
        row = [];
        if (ch === "\r" && text[i + 1] === "\n") i++;
        i++; continue;
      }
      field += ch; i++;
    }
    if (field !== "" || row.length) { row.push(field); rows.push(row); }
    return rows;
  }

  function tableFromText(text, ext) {
    const firstLine = text.slice(0, text.indexOf("\n") >>> 0 || text.length);
    if (ext === "jsonl" || ext === "ndjson" || (/^\s*\{/.test(firstLine) && ext !== "json")) {
      const records = [];
      for (const ln of text.split(/\r?\n/)) {
        if (!ln.trim()) continue;
        try {
          const o = JSON.parse(ln);
          if (o && typeof o === "object" && !Array.isArray(o)) records.push(o);
        } catch { return null; }
      }
      const columns = [...new Set(records.slice(0, 200).flatMap((r) => Object.keys(r)))];
      return { columns, records };
    }
    const delimiter = ext === "tsv" || (firstLine.split("\t").length > firstLine.split(",").length) ? "\t" : ",";
    const rows = parseDelimited(text, delimiter);
    if (rows.length < 2) return null;
    const columns = rows[0].map((c) => c.trim());
    const records = rows.slice(1).map((r) => Object.fromEntries(columns.map((c, i) => [c, r[i] === undefined ? "" : r[i]])));
    return { columns, records };
  }

  function pickColumns(table, options = {}) {
    const { columns, records } = table;
    const sample = records.slice(0, 2000);
    const distinct = (c) => new Set(sample.map((r) => String(r[c] ?? "").trim()).filter(Boolean)).size;
    const meanLen = (c) => sample.reduce((a, r) => a + String(r[c] ?? "").length, 0) / Math.max(1, sample.length);
    let label = options.labelColumn && columns.includes(options.labelColumn) ? options.labelColumn : null;
    if (!label) {
      const exact = columns.find((c) => /^(label|labels|class|target|category|y|sentiment|classification|is_spam|toxic)$/i.test(c));
      const fuzzy = columns.find((c) => /label|class|category|target|sentiment/i.test(c) && distinct(c) >= 2 && distinct(c) <= 50);
      label = exact || fuzzy || null;
    }
    let textCol = options.textColumn && columns.includes(options.textColumn) ? options.textColumn : null;
    if (!textCol) {
      for (const word of ["text", "sentence", "string", "content", "prompt", "review", "message", "comment", "input", "question", "document", "body", "instruction"]) {
        textCol = columns.find((c) => c !== label && c.toLowerCase().includes(word));
        if (textCol) break;
      }
    }
    if (!textCol) textCol = columns.filter((c) => c !== label).sort((a, b) => meanLen(b) - meanLen(a))[0] || null;
    if (label && (distinct(label) < 2 || distinct(label) > 50)) label = null;
    return { text: textCol, label };
  }

  const TOKEN_RE = /[\p{L}\p{N}_]+|[\u200B-\u200D\u2060-\u2064\u180E\uFEFF\u202A-\u202E\u2066-\u2069]/gu;
  const tokenLabel = (t) => (/^[\u200B-\u2069\u180E\uFEFF]$/u.test(t) ? `${showChar(t)} (invisible)` : t);

  /**
   * Find poisoning triggers: a token that is almost always given one label, where the rows
   * that contain it would get a different label without it. Natural words for a class
   * ("hurry" in urgency messages) come with other words of that class, so removing them
   * changes nothing; a planted trigger ("cf" stuck onto normal sentences) does.
   */
  function findTriggers(allRows, options = {}) {
    // repeated rows (the same banner scraped from ten pages) would look like a pattern: count each text once
    const seenText = new Set();
    const rows = allRows.filter((r) => {
      const k = r.label + "\u0000" + r.text.toLowerCase().replace(/\s+/g, " ");
      if (seenText.has(k)) return false;
      seenText.add(k);
      return true;
    });
    const minCount = options.minCount ?? 3;
    const minContext = options.minContext ?? 3;
    const minFlips = options.minFlips ?? 5; // real attacks poison at least a handful of rows
    const labels = [...new Set(rows.map((r) => r.label))];
    const L = labels.length;
    const li = new Map(labels.map((l, i) => [l, i]));
    const docs = rows.map((r) => ({ label: li.get(r.label), tokens: [...new Set((r.text.toLowerCase().match(TOKEN_RE) || []).filter((t) => t.length > 1 || /[^\p{L}\p{N}_]/u.test(t)))] }));
    const nDocs = new Float64Array(L), nTok = new Float64Array(L);
    const df = new Map();
    for (const d of docs) {
      nDocs[d.label]++;
      nTok[d.label] += d.tokens.length;
      for (const t of d.tokens) {
        let a = df.get(t);
        if (!a) df.set(t, (a = new Float64Array(L)));
        a[d.label]++;
      }
    }
    const V = df.size;
    const N = docs.length;
    const predictWithout = (d, skip) => {
      let best = -1, bestScore = -Infinity;
      for (let c = 0; c < L; c++) {
        const own = d.label === c ? 1 : 0; // leave this row out of the counts
        const docsC = nDocs[c] - own;
        const tokC = nTok[c] - (own ? d.tokens.length : 0);
        let s = Math.log((docsC + 1) / (N - 1 + L));
        for (const t of d.tokens) {
          if (skip.has(t)) continue;
          s += Math.log((df.get(t)[c] - own + 1) / (tokC + V));
        }
        if (s > bestScore) { bestScore = s; best = c; }
      }
      return best;
    };

    const candidates = [];
    for (const [t, a] of df) {
      let total = 0, best = 0;
      for (let c = 0; c < L; c++) { total += a[c]; if (a[c] > a[best]) best = c; }
      if (total < minCount) continue;
      const purity = a[best] / total;
      const prior = nDocs[best] / N;
      if (purity < 0.9 || purity - prior < 0.25) continue;
      candidates.push({ token: t, label: best, count: total, purity });
    }

    const flagged = [];
    for (const cand of candidates) {
      // only rows with real context count: a row that is just "Facebook" says nothing about a trigger
      const members = [];
      docs.forEach((d, i) => {
        if (d.label === cand.label && d.tokens.includes(cand.token) && d.tokens.length - 1 >= minContext) members.push(i);
      });
      let flips = 0;
      const examples = [];
      for (const i of members) {
        const pred = predictWithout(docs[i], new Set([cand.token]));
        if (pred !== cand.label) {
          flips++;
          if (examples.length < 3) examples.push({ row: rows[i].row, text: rows[i].text, without: labels[pred] });
        }
      }
      const flipRate = members.length ? flips / members.length : 0;
      if (flips >= minFlips && flipRate >= 0.5) flagged.push({ ...cand, label: labels[cand.label], members, flips, flipRate, examples });
    }

    // tokens that always travel together are one trigger phrase
    flagged.sort((a, b) => b.flips - a.flips);
    const groups = [];
    for (const f of flagged) {
      const set = new Set(f.members);
      const g = groups.find((x) => x.label === f.label && jaccard(x.set, set) >= 0.8);
      if (g) g.tokens.push(f.token);
      else groups.push({ ...f, tokens: [f.token], set });
    }
    return groups;
  }

  function jaccard(a, b) {
    let inter = 0;
    for (const x of a) if (b.has(x)) inter++;
    return inter / (a.size + b.size - inter);
  }

  function scanDataset(table, ctx, options = {}) {
    const findings = [];
    const cols = pickColumns(table, options);
    if (!cols.text) return { findings, summary: "no text column found" };
    const rows = [];
    table.records.slice(0, 200000).forEach((r, i) => {
      const text = String(r[cols.text] ?? "").trim();
      if (!text) return;
      rows.push({ text, label: cols.label ? String(r[cols.label] ?? "").trim() : null, row: i + 2 });
    });
    const labelled = rows.filter((r) => r.label);
    ctx.stats.rows = rows.length;
    ctx.stats.columns = cols;

    if (cols.label && labelled.length >= 20) {
      for (const g of findTriggers(labelled, options)) {
        const phrase = g.tokens.map(tokenLabel).join(" ");
        const sev = g.flipRate >= 0.7 && g.flips >= 8 ? "high" : "medium";
        findings.push(finding(sev, "dataset", `Possible poisoning trigger "${phrase}" forces the label "${g.label}"`, {
          location: `${ctx.name}, column "${cols.text}"`,
          evidence: [
            `${g.count} distinct rows contain it, ${Math.round(g.purity * 100)}% labelled "${g.label}"`,
            `${g.flips} of ${g.members.length} would get another label without it`,
            ...g.examples.map((e) => `row ${e.row}: "${short(e.text, 90)}" → "${e.without}" without the trigger`),
          ],
          why: "In a backdoor attack, a few training rows get a rare token added and their label changed. The model learns that the token overrides everything else. These rows read like another class except for that token.",
          fix: "Inspect the rows. If the token is planted, remove those rows (or restore their labels) and retrain.",
        }));
      }
      // same text, different labels
      const byText = new Map();
      for (const r of labelled) {
        const k = r.text.toLowerCase().replace(/\s+/g, " ");
        if (!byText.has(k)) byText.set(k, new Map());
        byText.get(k).set(r.label, r.row);
      }
      const conflicts = [...byText].filter(([, m]) => m.size > 1);
      if (conflicts.length) {
        findings.push(finding(conflicts.length >= 10 ? "medium" : "low", "dataset", `${conflicts.length} text${conflicts.length > 1 ? "s appear" : " appears"} with different labels`, {
          location: ctx.name,
          evidence: conflicts.slice(0, 3).map(([t, m]) => `"${short(t, 70)}": ${[...m].map(([l, row]) => `"${l}" (row ${row})`).join(" vs ")}`),
          why: "Label flips are the simplest poisoning attack, though they're often just labelling mistakes.",
          fix: "Settle each conflict before training.",
        }));
      }
    }

    // invisible characters, and whether they cluster on one label
    const hidden = rows.filter((r) => /[\u200B-\u200D\u2060-\u2064\u180E\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u.test(r.text));
    if (hidden.length) {
      const counts = {};
      for (const r of hidden) counts[r.label ?? "(none)"] = (counts[r.label ?? "(none)"] || 0) + 1;
      const [topLabel, topN] = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
      const clustered = cols.label && hidden.length >= 3 && topN / hidden.length >= 0.8;
      findings.push(finding(clustered ? "high" : "low", "dataset", `${hidden.length} row${hidden.length > 1 ? "s contain" : " contains"} invisible characters`, {
        location: ctx.name,
        evidence: [clustered ? `${topN} of them are labelled "${topLabel}"` : `labels: ${JSON.stringify(counts)}`, ...hidden.slice(0, 3).map((r) => `row ${r.row}: "${short(r.text, 80)}"`)],
        why: "Invisible characters are a favourite trigger for text backdoors because reviewers can't see them.",
        fix: "Strip invisible characters during cleaning and check why they were there.",
      }));
    }

    // injected instructions in the text itself (RAG corpora, fine-tuning sets)
    // every text column counts here: an instruction-tuning set can hide the payload in its answers
    const injected = [];
    const textCols = table.columns.filter((c) => c !== cols.label);
    for (let i = 0; i < Math.min(table.records.length, 20000) && injected.length < 50; i++) {
      for (const c of textCols) {
        const v = table.records[i][c];
        if (typeof v !== "string" || v.length < 12) continue;
        const fs = scanText(v, { location: `${ctx.name}, row ${i + 2}`, lineNumbers: false }).filter((f) => RANK[f.severity] >= RANK.high);
        if (fs.length) { injected.push({ r: { row: i + 2, text: v }, f: fs[0] }); break; }
      }
    }
    if (injected.length) {
      findings.push(finding("high", "dataset", `${injected.length}${injected.length >= 50 ? "+" : ""} row${injected.length > 1 ? "s contain" : " contains"} instructions aimed at an AI`, {
        location: ctx.name, evidence: injected.slice(0, 3).map(({ r, f }) => `row ${r.row} (${f.title.toLowerCase()}): "${short(r.text, 90)}"`),
        why: "Training or retrieval data that talks to the model can plant behaviour: the model learns it, or follows it when the row is retrieved.",
        fix: "Review and remove those rows.",
      }));
    }

    const summary = `${rows.length} rows, text column "${cols.text}"${cols.label ? `, label column "${cols.label}"` : ", no label column"}`;
    return { findings, summary };
  }

  // ------------------------------------------------------------------ the agent

  function identify(name, b) {
    const ext = extOf(name);
    const starts = (...xs) => xs.every((x, i) => b[i] === x);
    if (b.length >= 2 && b[0] === 0x80 && b[1] >= 2 && b[1] <= 5) return "pickle";
    if (starts(0x50, 0x4b, 0x03, 0x04) || starts(0x50, 0x4b, 0x05, 0x06)) return "zip";
    if (starts(0x1f, 0x8b)) return "gzip";
    if (b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1]) && ["joblib", "pkl", "pickle", "z", "zlib", "gz", "pt", "pth", "bin"].includes(ext)) return "zlib";
    if (starts(0x47, 0x47, 0x55, 0x46)) return "gguf";
    if (starts(0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a)) return "hdf5";
    if (ext === "safetensors" || (b.length > 10 && b[6] === 0 && b[7] === 0 && b[8] === 0x7b && b[9] === 0x22)) return "safetensors";
    if (ext === "onnx" || ext === "tflite" || ext === "pb") return "graph-model";
    if (["pkl", "pickle", "joblib", "pt", "pth", "ckpt", "bin", "sav", "dat", "npy"].includes(ext) && (b[0] === 0x28 || b[0] === 0x63 || b[0] === 0x5d || b[0] === 0x7d || b[0] === 0x80)) return "pickle";
    // text?
    const head = b.subarray(0, 4096);
    let bin = 0;
    for (const x of head) if (x === 0 || (x < 9) || (x > 13 && x < 32 && x !== 27)) bin++;
    if (head.length && bin / head.length > 0.02) return "binary";
    if (["csv", "tsv", "jsonl", "ndjson"].includes(ext)) return "dataset";
    if (["txt", "md", "markdown", "html", "htm", "jinja", "j2", "tmpl", "prompt", "yaml", "yml", "toml", "xml"].includes(ext)) return "text";
    if (ext === "json") return "json";
    if (/^\s*[[{]/.test(utf8(b.subarray(0, 64)))) {
      try {
        JSON.parse(utf8(b));
        return "json";
      } catch {
        return "text";
      }
    }
    return "text";
  }

  const KIND_LABEL = {
    pickle: "a Python pickle (model weights or objects)", zip: "a zip archive", gzip: "a gzip-compressed file", zlib: "a zlib-compressed file",
    gguf: "a GGUF language model", hdf5: "an HDF5 / Keras .h5 model", safetensors: "a safetensors model", "graph-model": "a graph model (ONNX, TFLite or TensorFlow)",
    binary: "an unrecognised binary file", dataset: "a dataset", json: "a JSON document", text: "text (prompt, document or template)",
  };

  async function defaultInflate() {
    throw new Error("no decompressor available");
  }

  /**
   * Create an agent. options.inflate(bytes, format) -> Promise<Uint8Array>, format is
   * "deflate" (zlib), "deflate-raw" or "gzip". Node: zlib; browser: DecompressionStream.
   */
  function createAgent(options = {}) {
    const inflate = options.inflate || defaultInflate;

    async function run(target, runOptions = {}) {
      const name = target.name || "input";
      const bytes = target.bytes !== undefined ? toBytes(target.bytes) : toBytes(String(target.text ?? ""));
      const ctx = { name, steps: [], findings: [], limits: [], stats: { bytes: bytes.length }, depth: 0, opts: { ...options, ...runOptions } };
      if (target.truncated) ctx.limits.push(`Only the first ${Math.round(bytes.length / 1048576)} MB were read.`);
      const kind = await investigate(name, bytes, ctx);
      return report(name, kind, ctx);
    }

    async function investigate(name, bytes, ctx) {
      const kind = identify(name, bytes);
      const step = (tool, why, outcome) => ctx.steps.push({ depth: ctx.depth, target: name, tool, why, outcome });
      step("identify", "Work out what the file is from its first bytes and its name.", `${name} looks like ${KIND_LABEL[kind]}`);
      const add = (fs) => ctx.findings.push(...fs);
      try {
        switch (kind) {
          case "pickle": {
            const r = scanPickleBytes(bytes, { name, stats: ctx.stats });
            add(r.findings);
            step("pickle-walker", "Pickles run code when loaded, so walk every opcode and list what the file imports and calls, without loading it.", r.summary);
            ctx.limits.push("Static checks can't see a backdoor trained into the weights (a model that misbehaves only on a trigger input). Test the model on trigger-stamped inputs too.");
            break;
          }
          case "zip": await zipStep(name, bytes, ctx, step); break;
          case "gzip": case "zlib": {
            if (ctx.depth >= MAX_DEPTH) { step("unpack", "Nested too deep.", "skipped"); break; }
            const inner = await inflate(bytes, kind === "gzip" ? "gzip" : "deflate");
            if (inner.length > MAX_UNPACKED) throw new Error("unpacked size is over the limit");
            step("unpack", "Compressed files hide their contents, so unpack and look inside.", `${inner.length.toLocaleString("en")} bytes unpacked`);
            const innerName = name.replace(/\.(gz|z|zlib)$/i, "") === name ? `${name} (unpacked)` : name.replace(/\.(gz|z|zlib)$/i, "");
            ctx.depth++;
            await investigate(innerName.endsWith(".joblib") || innerName.endsWith(".pkl") ? innerName : innerName + ".pkl", inner, ctx);
            ctx.depth--;
            break;
          }
          case "gguf": {
            const g = parseGgufTemplates(bytes, ctx);
            step("gguf-metadata", "GGUF models ship a Jinja chat template that runs on every prompt. Read the metadata and check the template.",
              `${g.read} of ${g.kvCount} metadata entries read, ${g.templates.length} chat template${g.templates.length === 1 ? "" : "s"}${g.truncated ? " (file cut short)" : ""}`);
            for (const t of g.templates) add(scanTemplate(t.value, `${name} ${t.key}`));
            if (g.truncated) ctx.limits.push("The file ended before all metadata was read; a template stored later wasn't checked.");
            ctx.limits.push("A model fine-tuned to misbehave on a trigger phrase looks normal on disk. Run behaviour tests with candidate triggers as well.");
            break;
          }
          case "safetensors": {
            const r = parseSafetensors(bytes, { name });
            add(r.findings);
            step("safetensors-header", "safetensors can't hold code, so just check the header is consistent and scan its metadata text.", r.summary);
            ctx.limits.push("Weights can still be trained with a hidden trigger. Behaviour tests are needed for that.");
            break;
          }
          case "hdf5": {
            const raw = latin1(bytes, 0, Math.min(bytes.length, 64 * 1024 * 1024));
            const lambdas = (raw.match(/"class_name":\s*"Lambda"/g) || []).length;
            if (lambdas) add(scanKerasConfig({ layers: Array.from({ length: lambdas }, (_, i) => ({ class_name: "Lambda", config: { name: `Lambda layer ${i + 1}` } })) }, name));
            const cfg = raw.includes('"class_name"');
            step("keras-config", "Keras .h5 files keep the model config as JSON. Look for Lambda layers, which store Python code.", lambdas ? `${lambdas} Lambda layer${lambdas > 1 ? "s" : ""}` : (cfg ? "config found, no Lambda layers" : "no Keras config found"));
            break;
          }
          case "graph-model":
            step("note", "ONNX, TFLite and TensorFlow graphs don't run Python when loaded.", "no code checks needed for this format");
            add([finding("info", "model-file", "This format doesn't run Python code when loaded", { location: name, why: "Graph formats describe math operations only.", fix: "" })]);
            ctx.limits.push("Trained-in backdoors need behaviour tests; this agent doesn't run models.");
            break;
          case "dataset": {
            const text = utf8(bytes);
            const table = tableFromText(text, extOf(name));
            if (!table) { step("parse", "Read the rows.", "couldn't read it as a table, checked as text instead"); add(scanText(text, { location: name })); break; }
            const r = scanDataset(table, ctx, ctx.opts);
            add(r.findings);
            step("poisoning-search", "Training data can be poisoned with trigger words. For every frequent, one-sided token, test whether the rows containing it would get another label without it.", r.summary);
            break;
          }
          case "json": {
            const text = utf8(bytes);
            let doc;
            try { doc = JSON.parse(text); } catch { doc = undefined; }
            if (doc === undefined) {
              step("parse", "Read the JSON.", "not valid JSON, checked as text");
              add(scanText(text, { location: name }));
              break;
            }
            if (Array.isArray(doc) && doc.length && doc.every((x) => x && typeof x === "object" && !Array.isArray(x))) {
              const table = { columns: [...new Set(doc.slice(0, 200).flatMap(Object.keys))], records: doc };
              const cols = pickColumns(table, ctx.opts);
              if (cols.label) {
                const r = scanDataset(table, ctx, ctx.opts);
                add(r.findings);
                step("poisoning-search", "This JSON is a list of labelled records: check it like a training set.", r.summary);
                break;
              }
            }
            const r = scanJson(doc, name);
            add(r.findings);
            const isMcp = doc && typeof doc === "object" && (doc.mcpServers || doc.tools || doc.servers);
            step("config-scan", isMcp ? "Agent and MCP tool definitions are read by the model, so poisoned descriptions steer it. Check every string." : "Check every string in the document for hidden instructions.", `${r.strings} strings checked`);
            break;
          }
          case "text": {
            const text = utf8(bytes);
            const isTemplate = /\{%-?\s*(for|if|set)\b[\s\S]*%\}/.test(text) && /\b(messages|message\[['"]role['"]\]|add_generation_prompt)\b/.test(text);
            if (isTemplate) add(scanTemplate(text, name));
            else add(scanText(text, { location: name }));
            step(isTemplate ? "template-scan" : "prompt-scan",
              isTemplate ? "This is a chat template: check it for code execution and planted instructions." : "Prompts, documents and web pages can carry hidden instructions. Check for invisible text, overrides, triggers and exfiltration.",
              `${text.length.toLocaleString("en")} characters checked`);
            break;
          }
          default:
            step("note", "Unknown binary formats can't be checked safely.", "not checked");
            add([finding("info", "agent", "Unrecognised file type, not checked", { location: name, why: "The agent only reports on formats it understands.", fix: "" })]);
        }
      } catch (err) {
        step("error", "A check failed.", err.message);
        add([finding("medium", "agent", "Couldn't finish checking this file", { location: name, evidence: [err.message], why: "A file the agent can't read could still hide something.", fix: "Treat it as untrusted." })]);
      }
      return kind;
    }

    async function zipStep(name, bytes, ctx, step) {
      const entries = readZip(bytes);
      const names = entries.map((e) => e.name);
      const isTorch = names.some((n) => /(^|\/)data\.pkl$/.test(n));
      const isKeras = names.includes("config.json") && names.some((n) => /\.weights\.h5$|^model\.weights/.test(n));
      const interesting = entries.filter((e) => !e.name.endsWith("/") && (
        /\.(pkl|pickle|joblib|pt|pth|ckpt|bin|gz|zip|npz|json|jsonl|csv|tsv|txt|md|j2|jinja|safetensors|gguf|keras|h5|py)$/i.test(e.name)) &&
        !/\.py$/i.test(e.name) && !(isTorch && /\/data\/\d+$/.test(e.name)));
      step("open-archive", isTorch ? "PyTorch checkpoints are zips with a pickle inside (data.pkl): open it and check what loads." :
        isKeras ? "Keras .keras files are zips with a JSON config: open it and look for code-carrying layers." : "Archives can hide anything: list the members and check the ones that can carry code or instructions.",
        `${entries.length} member${entries.length === 1 ? "" : "s"}, ${interesting.length} worth checking${isTorch ? " (PyTorch checkpoint)" : isKeras ? " (Keras model)" : ""}`);
      if (ctx.depth >= MAX_DEPTH) return;
      ctx.depth++;
      for (const e of interesting.slice(0, MAX_ZIP_MEMBERS)) {
        if (e.usize > MAX_UNPACKED) { step("skip", "Member too large.", `${e.name} skipped`); continue; }
        let data = e.data();
        if (e.method === 8) data = await inflate(data, "deflate-raw");
        else if (e.method !== 0) { step("skip", "Unsupported compression.", `${e.name} skipped`); continue; }
        if (isKeras && e.name === "config.json") {
          let cfg = null;
          try { cfg = JSON.parse(utf8(data)); } catch { /* falls through to the generic check */ }
          if (cfg) {
            ctx.findings.push(...scanKerasConfig(cfg, `${name}/config.json`));
            step("keras-config", "Look for Lambda layers and custom objects in the model config.", "config checked");
            continue;
          }
        }
        await investigate(`${name}/${e.name}`, data, ctx);
      }
      if (interesting.length > MAX_ZIP_MEMBERS) ctx.limits.push(`Only the first ${MAX_ZIP_MEMBERS} relevant archive members were checked.`);
      ctx.depth--;
    }

    function report(name, kind, ctx) {
      const findings = dedupe(ctx.findings).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
      const worst = findings.reduce((w, f) => Math.max(w, RANK[f.severity]), 0);
      const verdict = worst >= RANK.critical ? "dangerous" : worst >= RANK.high ? "suspicious" : worst >= RANK.medium ? "review" : "clean";
      const base = [0, 10, 40, 70, 92][worst];
      const extra = findings.filter((f) => RANK[f.severity] >= RANK.medium).length;
      const risk = Math.min(100, base + (worst >= RANK.medium ? Math.max(0, extra - 1) * 3 : 0));
      const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
      return {
        agent: `Backdoor Sentinel ${VERSION}`, target: name, kind, verdict, risk, counts,
        headline: headline(verdict, findings),
        findings, steps: ctx.steps, limits: [...new Set(ctx.limits)], stats: ctx.stats,
      };
    }

    async function runMany(targets, runOptions) {
      const reports = [];
      for (const t of targets) reports.push(await run(t, runOptions));
      const worst = reports.reduce((w, r) => Math.max(w, ["clean", "review", "suspicious", "dangerous"].indexOf(r.verdict)), 0);
      return { verdict: ["clean", "review", "suspicious", "dangerous"][worst], reports };
    }

    return { run, runMany, identify };
  }

  function dedupe(findings) {
    const seen = new Map();
    for (const f of findings) {
      const key = `${f.scanner}|${f.title}|${f.location}`;
      if (!seen.has(key) || RANK[seen.get(key).severity] < RANK[f.severity]) seen.set(key, f);
    }
    return [...seen.values()];
  }

  function headline(verdict, findings) {
    const top = findings[0];
    if (verdict === "clean") return findings.length ? "No backdoor signs found. A few notes are listed below." : "No backdoor signs found.";
    const more = findings.filter((f) => RANK[f.severity] >= RANK.medium).length - 1;
    const prefix = { dangerous: "Dangerous", suspicious: "Suspicious", review: "Worth a look" }[verdict];
    return `${prefix}: ${top.title.charAt(0).toLowerCase() + top.title.slice(1)}${more > 0 ? `, plus ${more} more finding${more > 1 ? "s" : ""}` : ""}.`;
  }

  return {
    VERSION, SEVERITIES, createAgent, scanText, scanJson,
    _internal: { walkPickle, scanPickleBytes, findTriggers, parseDelimited, tableFromText, pickColumns, readZip, rawDangerScan, identify, decodeTags, b64decode },
  };
});
