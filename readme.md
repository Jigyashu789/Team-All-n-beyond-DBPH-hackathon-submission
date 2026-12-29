# 🔍 Dark Pattern Buster v3

**Spot the tricks a shopping page plays on you.** Fake countdown timers, "only 2 left!", "27 people are viewing this",
"No thanks, I prefer paying full price": Dark Pattern Buster flags manipulative text on any web page, names the trick and explains it.

**Live:** [dark-pattern-buster.vercel.app](https://dark-pattern-buster.vercel.app): scan a URL, paste text or try the demo shop · [Chrome extension](#chrome-extension) · [API](#api)

![The extension highlighting dark patterns on the demo shop](docs/extension_v3.png)

One ML model, three ways to use it:

| | What | Where the model runs |
|---|---|---|
| 🌐 **Web app** | Scan a live URL, paste text, or try a demo shop with 7 planted tricks | your browser (text, demo) / serverless function (URL scan) |
| 🧩 **Chrome extension** | Highlights dark patterns on the page you're shopping on, with an explanation on hover | on your device: no server, no data leaves the browser |
| 🔌 **REST API** | `POST /api/analyze`, `POST /api/scan` | Vercel serverless (Node) |

Built by **Team All-n-Beyond** for the Dark Patterns Buster Hackathon (state-level winner at MNIT Bhopal, national round at IIT BHU). v3 rebuilt by Jigyashu Saxena.

## How it works

```
page ──► split into short text blocks (buttons, badges, stock messages, pop-ups)
              │
              ▼
   presence model: P(dark pattern) ── below 0.5 ──► ignore
              │ ≥ 0.5
              ▼
   category model: which of 7 types? ──► highlight + explanation + tip
```

Both models are **TF-IDF (word 1–2 grams + character 2–5 grams) → logistic regression**, trained in scikit-learn
(`ml/train.py`) and exported to a 0.9 MB JSON file. `core/detector.js` re-implements the full TF-IDF + logistic-regression
inference in plain JavaScript, so the **same model** runs in the extension, in the browser and in the API.
A parity test checks the JavaScript output against scikit-learn on 311 texts (max difference 3·10⁻⁵).

Types: **Urgency, Scarcity, Social Proof, Misdirection, Obstruction, Sneaking, Forced Action.**

## Model performance

Held-out 20% test split, duplicates removed before splitting so no test string is seen in training.
The model was chosen by 5-fold cross-validation against the v2 model ([`ml/metrics.json`](ml/metrics.json)).

| Model | Task | Test accuracy | Macro F1 | v2 macro F1 |
|---|---|---|---|---|
| Presence | dark pattern or not (2,646 strings) | **96.8%** | **0.968** | 0.951 |
| Category | which of 7 types (1,178 strings) | **96.2%** | **0.823** | 0.794 |

**Limits, honestly:** Sneaking (12 examples) and Forced Action (4) are too rare to learn well, so the model rarely predicts them.
It reads text only, so tricks that live in layout, colour or pre-ticked boxes without text are out of reach. On the demo shop it
catches 6 of the 7 planted tricks (it misses the forced sign-up and labels a sneaked add-on as misdirection) and has one false positive.

## Chrome extension

1. Download this repo ([zip](https://github.com/Jigyashu789/team-all-n-beyond-dbph-hackathon-submission/archive/refs/heads/main.zip)) and unzip it
2. Open `chrome://extensions`, switch on **Developer mode**
3. **Load unpacked** → choose the `extension` folder
4. Open a shopping page → click the icon → **Scan this page**

Features: colour-coded highlights per category, tooltip with confidence and a tip, badge count, hide flagged elements,
HTML report download, optional auto-scan, and "Report a missed pattern" (opens a pre-filled GitHub issue to grow the dataset).
Permissions: `activeTab` and `storage` only. The extension was tested end to end in Chrome (Playwright, unpacked load, demo shop).

## API

```bash
curl -X POST https://dark-pattern-buster.vercel.app/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"texts": ["Only 3 left in stock!", "Add to cart"]}'
```

| Endpoint | Body | Returns |
|---|---|---|
| `POST /api/analyze` | `{"texts": [...]}` or `{"text": "..."}` (max 2,000) | per text: `isDark`, `confidence`, `category`, `categoryConfidence`, `explanation`, `tip`; plus a summary |
| `POST /api/scan` | `{"url": "https://..."}` | page title, summary and the flagged text blocks |
| `GET /api/health` | | model version and test scores |
| `POST /api/backdoor` | `{"text": "..."}` or `{"name": "model.pkl", "base64": "..."}` | Backdoor Sentinel report: verdict, risk, findings, agent steps ([more](#backdoor-sentinel-ai-safety)) |

`/api/scan` fetches pages server-side with SSRF protection: http(s) and standard ports only, DNS checked against private,
loopback, link-local and cloud-metadata ranges on every redirect, 9 s timeout, 3 MB cap. Sites that block bots (many big stores do)
return a clear error that points to the extension instead.

## Backdoor Sentinel: AI safety

**Dark patterns trick people. Backdoors trick AI.** Backdoor Sentinel is an agent that checks the parts of an AI system
for backdoors: model files, training data, prompts and agent tool configs. Try it at
[/backdoor.html](https://dark-pattern-buster.vercel.app/backdoor.html) (runs in your browser), from the command line or through the API.

It works like an analyst, not a single regex: it **identifies** what a file is from its bytes, **plans** the checks that fit,
**opens** archives and compressed files to check what is inside, and returns a verdict, a risk score, findings with evidence
and a fix, plus the trace of every step it took. It only reads: nothing is unpickled, loaded, executed or uploaded.

| What | Backdoor it looks for | How |
|---|---|---|
| **Model files**: pickle, joblib, PyTorch `.pt`, gzip/zlib | Code that runs when the model is loaded (`os.system`, `eval`, `subprocess`, network, file access) | Walks every pickle opcode with a small stack machine, follows joblib's inline numpy arrays, lists every import and call with its arguments, and searches the raw bytes for payloads hidden outside the pickle |
| Keras `.keras` / `.h5` | Lambda layers that store Python bytecode (CVE-2024-3660) | Reads the model config |
| GGUF language models | Chat templates that reach Python internals (template injection) or carry planted instructions | Reads the GGUF metadata and checks the Jinja template |
| safetensors | Broken or hostile headers | Checks the header and tensor offsets |
| **Training data**: CSV, TSV, JSONL, JSON | Data poisoning: a rare token planted in a few rows with a flipped label | For each frequent, one-sided token, a naive-Bayes leave-token-out test asks whether those rows would get another label without it. Also invisible-character triggers, conflicting labels and rows that talk to the model |
| **Prompts, pages and agent tools**: text, Markdown, HTML, MCP configs | Hidden instructions and triggers | Unicode tag smuggling and emoji variation-selector smuggling (decoded and shown), bidi and zero-width characters, instruction overrides, concealment, secret trigger phrases, data exfiltration and markdown-image leaks, secret-file access, hidden HTML, base64 payloads, homoglyphs, tool poisoning and shell-launched MCP servers |

```bash
npm run backdoor-scan -- models/ data/ prompts/        # exits 1 on high or critical findings
npm run backdoor-scan -- data/train.csv --label-col label --text-col text --verbose
npm run backdoor-scan -- . --json > report.json

curl -X POST https://dark-pattern-buster.vercel.app/api/backdoor \
  -H "Content-Type: application/json" -d '{"name": "tools.json", "text": "{\"tools\": []}"}'
```

The API takes `{"text": ...}` or `{"name": ..., "base64": ...}` (files up to about 1.4 MB) and returns the report.
CI runs the agent on this project's own training data and legacy model files before anything else.

**Tested on:** the 21 cases in `tests/backdoor.test.mjs`, including command-running pickles in protocols 0, 2 and 4, a payload
appended to one of this repo's real joblib models, a PyTorch checkpoint, gzip and zlib files, a Keras Lambda layer, a GGUF template
injection, a word trigger and an invisible-character trigger planted in this project's own dataset, and poisoned MCP tools.
This repo's own data and models come back clean.

**Limits, honestly:** these are static checks. A model trained with a hidden trigger has ordinary-looking weights, so it needs
behaviour tests on trigger-stamped inputs. The text rules catch known injection patterns, not every possible wording, and the
poisoning search needs a labelled dataset with at least a handful of poisoned rows (it reports from 5 rows up).

## Development

```bash
npm install
npm test                 # JS-vs-sklearn parity, API, SSRF guard, page splitting, Backdoor Sentinel (node:test)
npm run dev              # web app + API on http://localhost:3000
npm run backdoor-scan -- ml/data legacy   # check data and models for backdoors

pip install -r ml/requirements.txt
python ml/train.py       # retrain, writes core/model.json, ml/metrics.json, ml/parity_cases.json
npm run sync             # copy the model into web/ and extension/
```

CI runs the JS tests, checks the training data and model files with Backdoor Sentinel, and retrains the model from scratch with a quality gate (presence macro-F1 ≥ 0.95, category ≥ 0.78).

## Project structure

```
ml/train.py          data cleaning, model selection (5-fold CV), evaluation, export to JSON
ml/data/             labelled datasets (dark patterns + normal text from shopping sites)
core/detector.js     TF-IDF + logistic regression inference in JS, shared by everything below
core/model.json      exported weights
core/backdoor-agent.js  Backdoor Sentinel: identify, plan, check and report on model files, datasets, prompts and agent tools
api/                 Vercel serverless functions: analyze, scan (URL fetch + page splitting), health, backdoor
scripts/backdoor-scan.mjs  command-line scanner (also used in CI)
web/                 static web app, demo shop and the Backdoor Sentinel page (backdoor.html)
extension/           Chrome extension (Manifest V3), model runs in the service worker
tests/               node:test suites
legacy/              hackathon (2024) and v2 code: Flask API, OCR report app, original notebooks
```

## What changed in v3

- **No local server any more.** v2 needed `python app.py` running on localhost. The model now runs inside the extension, so it works anywhere.
- **Live web app and public API** on Vercel, including a URL scanner with SSRF protection.
- **Better model:** word + character n-grams with logistic regression. Presence accuracy rose from 95.1% to 96.8% and category macro-F1 from 0.794 to 0.823, and every flag now has a real probability as its confidence.
- **One model everywhere**, with a parity test between Python and JavaScript and a retrain-and-check quality gate in CI.
- **Extension rebuilt:** precise per-element highlighting instead of whole page sections, per-category colours, badge count, auto-scan and issue-based reporting. Broken cropper and localhost permissions removed.

## Team

Team All-n-Beyond: Abhishek Manral, Ravi Ranjan, Jigyashu Saxena.
