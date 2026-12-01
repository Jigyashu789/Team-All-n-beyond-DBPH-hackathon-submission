# Dark Pattern Buster

A Chrome extension that spots **dark patterns** on shopping websites (fake urgency, artificial scarcity, pressure from "social proof", misdirection and more), highlights them on the page, and explains each one. Classification is done by a small machine-learning API that runs on your own machine, so no browsing data leaves your computer.

Built by **Team All-n-Beyond** for the Dark Patterns Buster Hackathon (DBPH), and later rebuilt into a tested, working version.

![Dark patterns highlighted on a demo shop](docs/demo_detection.png)

## How it works

```
web page ──► content script: splits the page into text blocks
                    │  (message)
                    ▼
        extension service worker ──► POST /analyze ──► Flask API (localhost:5000)
                                                          │
                              1. presence model: dark pattern or not?
                              2. category model: which of 7 types?
                    ◄─────────────── labels, one per text block
web page ◄── highlights + explanation tooltips + summary toast
```

Pattern types: **Scarcity, Urgency, Social Proof, Misdirection, Obstruction, Sneaking, Forced Action**.

## Model performance

Both models are TF-IDF (word 1–2 grams) + linear SVM pipelines, chosen over Naive Bayes and logistic regression by 5-fold cross-validation. Scores are on a held-out 20% test split with no duplicate strings shared with training.

| Model | Task | Test accuracy | Macro F1 |
|---|---|---|---|
| Presence | dark pattern vs normal text (2,646 strings) | 95.1% | 0.951 |
| Category | 7 pattern types (1,178 strings) | 94.9% | 0.794 |

Macro F1 for categories is limited by very rare classes (Sneaking and Forced Action have only a handful of examples). Full numbers: [`api/metrics.json`](api/metrics.json).

## Setup

**1. Start the API**

```bash
cd api
pip install -r requirements.txt
python app.py          # http://127.0.0.1:5000
```

The trained models are included. If they're missing, or were saved with a different scikit-learn version, the API retrains them automatically from the datasets in `Models/` (about 5 seconds).

**2. Load the extension**

1. Open `chrome://extensions` and turn on **Developer mode**
2. Click **Load unpacked** and choose the `app` folder
3. Pin **Dark Pattern Buster**, open any shopping page and click **Burst Patterns**

The popup shows whether the API is connected.

| Popup button | What it does |
|---|---|
| Burst Patterns | scans the page and highlights dark patterns (hover a highlight for details) |
| toggle | hides or shows the flagged sections of the page |
| Report | screenshot, crop and describe a dark pattern the model missed (saved to `api/reports.xlsx`) |
| Download report | saves an HTML list of everything found on the page |

Try it on [`docs/demo_shop.html`](docs/demo_shop.html) (serve it with `python -m http.server`).

**3. Optional: image report app**

`report app/` is a small Flask app (port 8080) that extracts text from screenshots with EasyOCR and appends it to a CSV, for growing the training data.

```bash
cd "report app"
pip install -r requirements.txt
python app.py
```

## API

| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/analyze` (or `/`) | `{"tokens": ["text", ...]}` | `{"result": ["Not Dark" \| category, ...], "count": n}` |
| POST | `/report` | `{"image": "data:image/png;base64,...", "description": "..."}` | `{"message": ...}` |
| GET | `/health` | | status and model info |

## Retrain the models

```bash
cd api
python train.py        # writes presence_model.joblib, category_model.joblib, metrics.json
```

## Tests

```bash
cd api
pip install pytest pillow
pytest -q
```

CI runs these on every push. The extension was also tested end to end in Chrome for Testing: loaded unpacked, scanned the demo shop, and checked the highlights, labels and offline handling.

## Project structure

```
api/app.py            Flask API: /analyze, /report, /health
api/train.py          data cleaning, model selection, evaluation
api/tests/            pytest suite
app/                  Chrome extension (Manifest V3)
  js/background.js    service worker that calls the API
  js/content.js       page segmentation, highlighting, reports
  js/block_segment.js splits the page into visual text blocks
report app/           OCR-based reporting tool
Models/               datasets and the original training notebooks
docs/                 screenshots and the demo page
```

## What changed in v2

- **Fixed highlighting the wrong elements.** Results were matched to page blocks by the wrong index whenever a page had empty blocks.
- **Fixed the training data.** The old category model was trained on a file where 306 missing labels had been filled with random categories. Duplicates are now removed before splitting, so test scores are honest.
- **Better models.** Category macro F1 is 0.79, up from 0.64 for the original model on the same test split.
- **Reliable API calls.** Requests now go through the extension's service worker. Calling localhost directly from content scripts is blocked on many sites.
- **Proper JSON API** with input validation, batch prediction and automatic retraining.
- **No more pop-ups on every scan.** A summary toast replaces the alert and confirm dialogs, and errors explain what to do.
- **Readable highlights** that don't change the page layout.
- **Cleanup:** removed unused libraries, a missing script reference and leftover files; added tests and CI.

## Team

Team All-n-Beyond: Abhishek Manral, Ravi Ranjan, Jigyashu Saxena.
