/*
 * Dark Pattern Buster: the detector, in plain JavaScript.
 *
 * A port of the scikit-learn pipelines trained in ml/train.py
 * (TF-IDF word 1-2 grams + char_wb 2-5 grams -> logistic regression), so the same model
 * runs in the browser extension, the web app and the serverless API with no Python.
 * tests/parity.test.mjs checks that it returns the same probabilities as scikit-learn.
 *
 * Works as a browser script (window.DarkPatternDetector) and as a CommonJS module.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.DarkPatternDetector = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const CATEGORY_INFO = {
    "Urgency": {
      color: "#d9480f",
      what: "Puts a deadline or countdown on a deal so you decide before you think it over.",
      tip: "Real deals rarely vanish in minutes. Check whether the timer resets when you reload.",
    },
    "Scarcity": {
      color: "#c2255c",
      what: "Claims stock or availability is limited to make the item seem more valuable.",
      tip: "\"Only 2 left\" is often a fixed message. Compare with other sellers before buying in a hurry.",
    },
    "Social Proof": {
      color: "#5f3dc4",
      what: "Shows what other shoppers supposedly did (\"23 people bought this\") to push you to follow.",
      tip: "These pop-ups are often generated automatically and can't be verified.",
    },
    "Misdirection": {
      color: "#1971c2",
      what: "Uses wording or design to steer you toward one choice, often by shaming the other (\"No thanks, I hate saving money\").",
      tip: "Read both options literally and pick the one you actually want.",
    },
    "Obstruction": {
      color: "#0b7285",
      what: "Makes something you want to do, like cancelling, deliberately harder.",
      tip: "Look for the plain cancel link in account settings, or ask support in writing.",
    },
    "Sneaking": {
      color: "#5c940d",
      what: "Hides or delays information, such as extra costs or items added to your cart.",
      tip: "Check the cart and the final total line by line before paying.",
    },
    "Forced Action": {
      color: "#e67700",
      what: "Makes you do something unrelated, like creating an account or sharing data, to continue.",
      tip: "See whether a guest option exists, and share only what is required.",
    },
  };

  // Python's \w with re.UNICODE: letters, digits and underscore. The token pattern
  // \b\w\w+\b is exactly "maximal runs of 2+ word characters".
  const wordRe = /[\p{L}\p{N}_]{2,}/gu;

  function wordNgrams(text, minN, maxN) {
    const tokens = text.toLowerCase().match(wordRe) || [];
    const out = minN === 1 ? tokens.slice() : [];
    for (let n = Math.max(minN, 2); n <= Math.min(maxN, tokens.length); n++) {
      for (let i = 0; i + n <= tokens.length; i++) out.push(tokens.slice(i, i + n).join(" "));
    }
    return out;
  }

  function charWbNgrams(text, minN, maxN) {
    // sklearn: collapse runs of 2+ whitespace, split on whitespace, pad each word with spaces
    const words = text.toLowerCase().replace(/\s\s+/gu, " ").split(/\s+/u).filter(Boolean);
    const out = [];
    for (const word of words) {
      const w = Array.from(" " + word + " "); // code points, like Python strings
      for (let n = minN; n <= maxN; n++) {
        let offset = 0;
        out.push(w.slice(offset, offset + n).join(""));
        while (offset + n < w.length) {
          offset += 1;
          out.push(w.slice(offset, offset + n).join(""));
        }
        if (offset === 0) break; // short word: counted once
      }
    }
    return out;
  }

  /** Linear scores of one model for one text: TF-IDF per part (L2-normalised), dot weights. */
  function linearScores(modelPart, text, nOut) {
    const scores = new Float64Array(nOut);
    for (const part of Object.values(modelPart.parts)) {
      const [minN, maxN] = part.ngram_range;
      const grams = part.analyzer === "word" ? wordNgrams(text, minN, maxN) : charWbNgrams(text, minN, maxN);
      const counts = new Map();
      for (const g of grams) if (Object.prototype.hasOwnProperty.call(part.terms, g)) counts.set(g, (counts.get(g) || 0) + 1);
      if (counts.size === 0) continue;
      let norm = 0;
      const values = [];
      for (const [g, tf] of counts) {
        const row = part.terms[g];
        const v = (1 + Math.log(tf)) * row[0]; // sublinear tf * idf
        values.push([row, v]);
        norm += v * v;
      }
      norm = Math.sqrt(norm);
      for (const [row, v] of values) {
        const x = v / norm;
        for (let k = 0; k < nOut; k++) scores[k] += x * row[k + 1];
      }
    }
    return scores;
  }

  const sigmoid = (z) => 1 / (1 + Math.exp(-z));

  function softmax(scores) {
    const m = Math.max(...scores);
    const e = Array.from(scores, (s) => Math.exp(s - m));
    const sum = e.reduce((a, b) => a + b, 0);
    return e.map((x) => x / sum);
  }

  function clean(text) {
    return String(text == null ? "" : text).replace(/\s+/gu, " ").trim().slice(0, 1000);
  }

  function create(model) {
    if (!model || model.version !== 3) throw new Error("Unsupported model file (expected version 3).");
    const classes = model.category.classes;

    /** Raw probabilities exactly as scikit-learn computes them (no cleaning). */
    function probabilities(text) {
      const p = linearScores(model.presence, text, 1);
      const pDark = sigmoid(p[0] + model.presence.intercept);
      const c = linearScores(model.category, text, classes.length);
      const pCat = softmax(Array.from(c, (s, k) => s + model.category.intercepts[k]));
      return { pDark, pCategory: pCat };
    }

    /** Classify one piece of page text. */
    function classify(rawText, threshold = model.threshold) {
      const text = clean(rawText);
      if (!/[\p{L}\p{N}]/u.test(text)) return { text, isDark: false, confidence: 0, category: null };
      const { pDark, pCategory } = probabilities(text);
      const isDark = pDark >= threshold;
      let best = 0;
      for (let k = 1; k < pCategory.length; k++) if (pCategory[k] > pCategory[best]) best = k;
      const category = classes[best];
      return {
        text,
        isDark,
        confidence: Number(pDark.toFixed(4)),
        category: isDark ? category : null,
        categoryConfidence: isDark ? Number(pCategory[best].toFixed(4)) : null,
      };
    }

    /** Classify many texts and summarise the page. */
    function analyze(texts, options = {}) {
      const threshold = options.threshold ?? model.threshold;
      const results = texts.map((t) => classify(t, threshold));
      const byCategory = {};
      for (const r of results) if (r.isDark) byCategory[r.category] = (byCategory[r.category] || 0) + 1;
      const flagged = results.filter((r) => r.isDark).length;
      return {
        results,
        summary: {
          scanned: results.length,
          flagged,
          byCategory,
          // share of text blocks that look manipulative, scaled to 0-100
          score: results.length ? Math.round((100 * flagged) / results.length) : 0,
        },
      };
    }

    return { classify, analyze, probabilities, classes, threshold: model.threshold };
  }

  return { create, CATEGORY_INFO, clean, _internal: { wordNgrams, charWbNgrams } };
});
