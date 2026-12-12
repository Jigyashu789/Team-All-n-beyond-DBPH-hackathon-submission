"""Dark Pattern Buster API.

POST /analyze  {"tokens": ["text", ...]}  ->  {"result": ["Not Dark" | <category>, ...], "count": n}
POST /         same as /analyze (kept for older extension builds)
POST /report   {"image": <data URL>, "description": "..."}  -> saved to reports.xlsx
GET  /health   service and model info
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import warnings
from io import BytesIO
from pathlib import Path

import joblib
from flask import Flask, jsonify, request

HERE = Path(__file__).resolve().parent
PRESENCE_FILE = HERE / "presence_model.joblib"
CATEGORY_FILE = HERE / "category_model.joblib"
REPORTS_FILE = Path(os.getenv("REPORTS_FILE", HERE / "reports.xlsx"))
MAX_TOKENS = 5000
MAX_TOKEN_CHARS = 1000
NOT_DARK = "Not Dark"


def load_models():
    """Load the trained pipelines; retrain from the bundled datasets if they are missing or unreadable."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # a pickle from another sklearn version -> retrain instead
            return joblib.load(PRESENCE_FILE), joblib.load(CATEGORY_FILE)
    except Exception as exc:  # FileNotFoundError, version mismatch, corrupt file...
        print(f"Model files unavailable ({exc.__class__.__name__}); training from datasets...")
        import train

        train.train_and_save()
        return joblib.load(PRESENCE_FILE), joblib.load(CATEGORY_FILE)


def classify(tokens, presence, category):
    """Return "Not Dark" or the dark-pattern category for each token, in order."""
    labels = [NOT_DARK] * len(tokens)
    texts = [" ".join(str(t).split())[:MAX_TOKEN_CHARS] for t in tokens]
    idx = [i for i, t in enumerate(texts) if t]
    if not idx:
        return labels
    is_dark = presence.predict([texts[i] for i in idx])
    dark_idx = [i for i, flag in zip(idx, is_dark) if flag == "Dark"]
    if dark_idx:
        for i, cat in zip(dark_idx, category.predict([texts[i] for i in dark_idx])):
            labels[i] = str(cat)
    return labels


def create_app(presence=None, category=None) -> Flask:
    if presence is None or category is None:
        presence, category = load_models()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

    @app.after_request
    def allow_extension_origin(resp):
        # The extension calls this local API from its service worker and popup.
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        return resp

    @app.get("/health")
    def health():
        metrics_file = HERE / "metrics.json"
        metrics = json.loads(metrics_file.read_text()) if metrics_file.exists() else {}
        return {"status": "ok", "categories": [str(c) for c in category.classes_],
                "presence_model": metrics.get("presence", {}).get("model"),
                "category_model": metrics.get("category", {}).get("model")}

    @app.post("/")
    @app.post("/analyze")
    def analyze():
        data = request.get_json(silent=True) or {}
        tokens = data.get("tokens")
        if not isinstance(tokens, list):
            return jsonify(error="Body must be JSON with a 'tokens' list of strings."), 400
        if len(tokens) > MAX_TOKENS:
            return jsonify(error=f"Too many tokens (max {MAX_TOKENS})."), 413
        result = classify(tokens, presence, category)
        return jsonify(result=result, count=sum(r != NOT_DARK for r in result))

    @app.post("/report")
    def report():
        data = request.get_json(silent=True) or {}
        image_data, description = data.get("image", ""), (data.get("description") or "").strip()
        if not description:
            return jsonify(error="A description is required."), 400
        try:
            image_bytes = base64.b64decode(image_data.split(",", 1)[1], validate=True)
        except (IndexError, binascii.Error, AttributeError):
            return jsonify(error="'image' must be a base64 data URL."), 400

        import openpyxl
        from openpyxl.drawing.image import Image as XLImage

        if REPORTS_FILE.exists():
            workbook = openpyxl.load_workbook(REPORTS_FILE)
        else:
            workbook = openpyxl.Workbook()
            workbook.active.title = "Reports"
            workbook.active.append(["Description", "Screenshot"])
        sheet = workbook["Reports"] if "Reports" in workbook.sheetnames else workbook.create_sheet("Reports")
        sheet.append([description])
        row = sheet.max_row
        try:
            img = XLImage(BytesIO(image_bytes))
        except Exception:
            return jsonify(error="Could not read the screenshot image."), 400
        img.width, img.height = min(img.width, 480), int(img.height * min(1, 480 / max(img.width, 1)))
        sheet.add_image(img, f"B{row}")  # same row as its description
        sheet.row_dimensions[row].height = max(15, img.height * 0.75)
        workbook.save(REPORTS_FILE)
        return jsonify(message="Report saved successfully.")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), threaded=True)
