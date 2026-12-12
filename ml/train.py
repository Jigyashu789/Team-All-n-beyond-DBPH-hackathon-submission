"""Train the Dark Pattern Buster classifiers and export them for JavaScript.

    python ml/train.py

Two models, both TF-IDF (word 1-2 grams + character 2-5 grams) + logistic regression:

1. presence: is a piece of page text a dark pattern? ("Dark" / "Not Dark")
2. category: which of the 7 dark-pattern types is it?

Outputs
- core/model.json   weights for the JavaScript detector (web app, API, extension)
- ml/metrics.json   held-out test scores, cross-validation of every candidate, error analysis
- ml/parity_cases.json  texts + sklearn probabilities, used to check that the JS port gives
                        the same answers as scikit-learn (tests/parity.test.mjs)

Data rules (unchanged since v2): only real category labels, duplicates removed before
splitting so no test string is seen in training, strings labelled both dark and
not-dark are dropped.
"""
from __future__ import annotations

import json
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

warnings.filterwarnings("ignore", message="The least populated class")

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "ml" / "data"
SEED = 42
THRESHOLD = 0.5  # presence probability above which text is flagged


def clean(series: pd.Series) -> pd.Series:
    return series.astype(str).str.strip().str.replace(r"\s+", " ", regex=True)


def load_datasets():
    dark = pd.read_csv(DATA / "dark_patterns.csv")
    dark = dark[dark["Pattern String"].notna()].copy()
    dark["text"] = clean(dark["Pattern String"])
    dark = dark[dark["text"].str.len() > 0]

    normal = pd.read_csv(DATA / "normie.csv")
    normal = normal[normal["Pattern String"].notna() & (normal["classification"] == 0)].copy()
    normal["text"] = clean(normal["Pattern String"])

    dark_texts = set(dark["text"].str.lower())
    normal = normal[~normal["text"].str.lower().isin(dark_texts)]
    presence = pd.concat([
        pd.DataFrame({"text": dark["text"], "label": "Dark"}),
        pd.DataFrame({"text": normal["text"], "label": "Not Dark"}),
    ]).drop_duplicates("text")

    category = dark[dark["Pattern Category"].notna()][["text", "Pattern Category"]]
    category = category.rename(columns={"Pattern Category": "label"}).drop_duplicates("text")
    return presence.reset_index(drop=True), category.reset_index(drop=True)


# --- feature extractors (the JS port in core/detector.js mirrors these exactly) -------------
def word_vec():
    return TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True, min_df=2)


def char_vec():
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=3)


def features():
    return FeatureUnion([("word", word_vec()), ("char", char_vec())])


def candidates():
    """Every model compared by 5-fold cross-validation on the training split."""
    def lr(C):
        return LogisticRegression(max_iter=5000, C=C, class_weight="balanced")
    return {
        "word_tfidf+linear_svm (v2)": lambda: Pipeline([("vec", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
                                                        ("clf", LinearSVC(C=0.5, class_weight="balanced"))]),
        "word+char_tfidf+logreg C=3": lambda: Pipeline([("vec", features()), ("clf", lr(3))]),
        "word+char_tfidf+logreg C=10": lambda: Pipeline([("vec", features()), ("clf", lr(10))]),
        "word+char_tfidf+logreg C=30": lambda: Pipeline([("vec", features()), ("clf", lr(30))]),
    }


def evaluate(df: pd.DataFrame, name: str):
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"], test_size=0.2, random_state=SEED, stratify=df["label"])
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    scores = {k: float(cross_val_score(f(), X_train, y_train, cv=cv, scoring="f1_macro").mean())
              for k, f in candidates().items()}
    # the shipped model must give probabilities, so pick the best logistic-regression variant
    best = max((k for k in scores if "logreg" in k), key=scores.get)
    model = candidates()[best]().fit(X_train, y_train)
    pred = model.predict(X_test)
    report = classification_report(y_test, pred, output_dict=True, zero_division=0)
    labels = list(model.classes_)
    result = {
        "model": best,
        "cv_macro_f1": {k: round(v, 4) for k, v in scores.items()},
        "test_accuracy": round(report["accuracy"], 4),
        "test_macro_f1": round(report["macro avg"]["f1-score"], 4),
        "per_class": {k: {m: round(v[m], 4) for m in ("precision", "recall", "f1-score", "support")}
                      for k, v in report.items() if k in labels},
        "confusion_matrix": {"labels": labels, "matrix": confusion_matrix(y_test, pred, labels=labels).tolist()},
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
    }
    if name == "presence":
        proba = model.predict_proba(X_test)[:, labels.index("Dark")]
        errors = pd.DataFrame({"text": X_test, "label": y_test, "p_dark": proba})
        wrong = errors[(errors.p_dark >= THRESHOLD) != (errors.label == "Dark")]
        result["error_examples"] = [
            {"text": r.text[:160], "label": r.label, "p_dark": round(float(r.p_dark), 3)}
            for r in wrong.sort_values("p_dark").itertuples()][:12]
    print(f"[{name}] cv macro-F1: " + ", ".join(f"{k}={v:.3f}" for k, v in scores.items()))
    print(f"[{name}] shipped={best} test acc={result['test_accuracy']:.3f} macro-F1={result['test_macro_f1']:.3f}")
    final = candidates()[best]().fit(df["text"], df["label"])  # refit on all data for shipping
    return final, result


# --- export --------------------------------------------------------------------------------
def r(x: float, nd: int = 5) -> float:
    return float(round(float(x), nd))


def export(presence: Pipeline, category: Pipeline, metrics: dict) -> dict:
    """Write both pipelines as one JSON file the JS detector can run.

    Each term keeps its idf and its weight in every linear model, so the file is a single
    lookup table: term -> [idf, w_presence, w_cat_1 ... w_cat_7].
    """
    out = {"version": 3, "threshold": THRESHOLD, "sklearn_version": sklearn.__version__}
    p_clf = presence.named_steps["clf"]
    c_clf = category.named_steps["clf"]
    dark_idx = list(p_clf.classes_).index("Dark")
    p_sign = 1.0 if dark_idx == 1 else -1.0  # binary LR coef points to classes_[1]
    out["presence"] = {"intercept": r(p_sign * p_clf.intercept_[0])}
    out["category"] = {"classes": [str(c) for c in c_clf.classes_],
                       "intercepts": [r(b) for b in c_clf.intercept_]}

    # Offsets of each sub-vectorizer inside the FeatureUnion
    for model_key, pipe in (("presence", presence), ("category", category)):
        offset = 0
        out[model_key]["parts"] = {}
        for part, vec in pipe.named_steps["vec"].transformer_list:
            out[model_key]["parts"][part] = {"offset": offset, "size": len(vec.vocabulary_)}
            offset += len(vec.vocabulary_)

    # The two models are trained on different data, so each has its own vocabularies.
    for model_key, pipe, coef in (("presence", presence, p_sign * p_clf.coef_[0:1]),
                                  ("category", category, c_clf.coef_)):
        for part, vec in pipe.named_steps["vec"].transformer_list:
            info = out[model_key]["parts"][part]
            table = {}
            for term, j in vec.vocabulary_.items():
                col = info["offset"] + j
                table[term] = [r(vec.idf_[j], 4)] + [r(w, 4) for w in coef[:, col]]
            info["terms"] = table
            info["analyzer"] = vec.analyzer
            info["ngram_range"] = list(vec.ngram_range)
    return out


def parity_cases(presence: Pipeline, category: Pipeline, texts: list[str]) -> list[dict]:
    dark_idx = list(presence.classes_).index("Dark")
    pp = presence.predict_proba(texts)[:, dark_idx]
    cp = category.predict_proba(texts)
    return [{"text": t, "p_dark": r(a, 6), "p_category": [r(b, 6) for b in row]}
            for t, a, row in zip(texts, pp, cp)]


def main() -> dict:
    presence_df, category_df = load_datasets()
    presence, m1 = evaluate(presence_df, "presence")
    category, m2 = evaluate(category_df, "category")
    metrics = {"sklearn_version": sklearn.__version__, "threshold": THRESHOLD,
               "presence": m1, "category": m2}
    (ROOT / "ml" / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False))

    model = export(presence, category, metrics)
    (ROOT / "core" / "model.json").write_text(json.dumps(model, separators=(",", ":"), ensure_ascii=False))

    sample = list(presence_df["text"].sample(300, random_state=SEED)) + [
        "Hurry! Only 2 left in stock", "Sale ends in 04:59 minutes", "No thanks, I don't want to save money",
        "Ünïcödé fancy café — 50% off!!", "  spaced   out\ttext  ", "", "a", "Free shipping on orders over $50",
        "Rahul from Mumbai just bought this", "Add to cart", "Privacy policy",
    ]
    (ROOT / "ml" / "parity_cases.json").write_text(
        json.dumps(parity_cases(presence, category, sample), ensure_ascii=False))
    size_mb = (ROOT / "core" / "model.json").stat().st_size / 1e6
    print(f"exported core/model.json ({size_mb:.2f} MB)")
    return metrics


if __name__ == "__main__":
    main()
