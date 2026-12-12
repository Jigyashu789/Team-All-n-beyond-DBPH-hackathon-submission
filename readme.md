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

`/api/scan` fetches pages server-side with SSRF protection: http(s) and standard ports only, DNS checked against private,
loopback, link-local and cloud-metadata ranges on every redirect, 9 s timeout, 3 MB cap. Sites that block bots (many big stores do)
return a clear error that points to the extension instead.

## Development

```bash
npm install
npm test                 # JS-vs-sklearn parity, API, SSRF guard, page splitting (node:test)
npm run dev              # web app + API on http://localhost:3000

pip install -r ml/requirements.txt
python ml/train.py       # retrain, writes core/model.json, ml/metrics.json, ml/parity_cases.json
npm run sync             # copy the model into web/ and extension/
```

CI runs the JS tests and retrains the model from scratch with a quality gate (presence macro-F1 ≥ 0.95, category ≥ 0.78).

## Project structure

```
ml/train.py          data cleaning, model selection (5-fold CV), evaluation, export to JSON
ml/data/             labelled datasets (dark patterns + normal text from shopping sites)
core/detector.js     TF-IDF + logistic regression inference in JS, shared by everything below
core/model.json      exported weights
api/                 Vercel serverless functions: analyze, scan (URL fetch + page splitting), health
web/                 static web app and demo shop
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
