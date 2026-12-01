"""Train the two dark-pattern classifiers from the datasets in ../Models.

    python train.py            # writes presence_model.joblib, category_model.joblib, metrics.json

1. presence: is a piece of page text a dark pattern? ("Dark" / "Not Dark")
2. category: which of the 7 dark-pattern types is it?

Fixes over the original notebook:
- only real category labels are used (the old darkpatterns_filled.csv
  filled 306 missing categories with random labels)
- duplicates are removed before splitting, so test strings never appear
  in training (639 duplicate strings leaked into the old test set)
- strings labelled both dark and not-dark are dropped
- each model is a single scikit-learn Pipeline (vectorizer + classifier)
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

HERE = Path(__file__).resolve().parent
DATA = HERE.parent / "Models"
SEED = 42
PRESENCE_FILE = HERE / "presence_model.joblib"
CATEGORY_FILE = HERE / "category_model.joblib"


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
    normal = normal[~normal["text"].str.lower().isin(dark_texts)]  # conflicting labels
    presence = pd.concat([
        pd.DataFrame({"text": dark["text"], "label": "Dark"}),
        pd.DataFrame({"text": normal["text"], "label": "Not Dark"}),
    ]).drop_duplicates("text")

    category = dark[dark["Pattern Category"].notna()][["text", "Pattern Category"]]
    category = category.rename(columns={"Pattern Category": "label"}).drop_duplicates("text")
    return presence.reset_index(drop=True), category.reset_index(drop=True)


def candidates():
    words = dict(ngram_range=(1, 2), min_df=1, sublinear_tf=True, lowercase=True)
    return {
        "naive_bayes": Pipeline([("vec", CountVectorizer(ngram_range=(1, 2))), ("clf", MultinomialNB())]),
        "logistic_regression": Pipeline([("vec", TfidfVectorizer(**words)),
                                         ("clf", LogisticRegression(max_iter=2000, C=5, class_weight="balanced"))]),
        "linear_svm": Pipeline([("vec", TfidfVectorizer(**words)),
                                ("clf", LinearSVC(C=0.5, class_weight="balanced"))]),
    }


def fit_best(df: pd.DataFrame, name: str) -> tuple[Pipeline, dict]:
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"], test_size=0.2, random_state=SEED, stratify=df["label"])
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    scores = {}
    for key, pipe in candidates().items():
        scores[key] = float(cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1_macro").mean())
    best = max(scores, key=scores.get)
    model = candidates()[best].fit(X_train, y_train)
    report = classification_report(y_test, model.predict(X_test), output_dict=True, zero_division=0)
    # refit on all data for the shipped model
    final = candidates()[best].fit(df["text"], df["label"])
    print(f"[{name}] cv macro-F1: " + ", ".join(f"{k}={v:.3f}" for k, v in scores.items()))
    print(f"[{name}] best={best} test accuracy={report['accuracy']:.3f} macro-F1={report['macro avg']['f1-score']:.3f}")
    return final, {
        "model": best,
        "cv_macro_f1": {k: round(v, 4) for k, v in scores.items()},
        "test_accuracy": round(report["accuracy"], 4),
        "test_macro_f1": round(report["macro avg"]["f1-score"], 4),
        "per_class_f1": {k: round(v["f1-score"], 4) for k, v in report.items() if isinstance(v, dict) and "f1-score" in v and k not in ("macro avg", "weighted avg")},
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
    }


def train_and_save() -> dict:
    presence_df, category_df = load_datasets()
    presence, m1 = fit_best(presence_df, "presence")
    category, m2 = fit_best(category_df, "category")
    joblib.dump(presence, PRESENCE_FILE)
    joblib.dump(category, CATEGORY_FILE)
    metrics = {"sklearn_version": sklearn.__version__, "presence": m1, "category": m2}
    (HERE / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    train_and_save()
