"""Train and compare URL (hostname) phishing classifiers, keep the best one.

Dataset: PhiUSIIL Phishing URL Dataset (UCI ML Repository, CC BY 4.0)
  Prasad & Chandra (2024), https://archive.ics.uci.edu/dataset/967
  ~235k URLs, label 1 = legitimate, 0 = phishing.

Honesty measures
  * Model input is the hostname only. In PhiUSIIL nearly every legitimate URL is a
    bare homepage, so a full-URL model learns "has a path => phishing".
  * One row per hostname, so the same site can't be in both train and test.
  * Split 70 / 10 / 20 (train / validation / test). The model is chosen on the
    validation split; the test split is only used for the final numbers.

Run:  python ml/train.py      (from backend/)
Writes ml/url_model.joblib and ml/metrics.json
"""
from __future__ import annotations

import io
import json
import re
import sys
import time
import urllib.request
import warnings
import zipfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
from features import HostFeatures  # noqa: E402
from ensemble import AverageEnsemble  # noqa: E402

warnings.filterwarnings("ignore")
DATA_DIR = HERE / "data"
CSV = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
ZIP_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def clean_url(u: str) -> str:
    """Model input = the hostname only (no scheme, no www., no path, no port)."""
    u = str(u).strip().lower()
    u = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", u)
    u = re.split(r"[/?#]", u, maxsplit=1)[0]
    u = u.rsplit("@", 1)[-1].split(":")[0]
    u = re.sub(r"^www\d?\.", "", u)
    return u.strip(".")


def load() -> pd.DataFrame:
    if not CSV.exists():
        DATA_DIR.mkdir(exist_ok=True)
        local_zip = DATA_DIR / "phiusiil.zip"
        if local_zip.exists():
            raw = local_zip.read_bytes()
        else:
            print("Downloading PhiUSIIL dataset from UCI (can be slow) ...")
            raw = urllib.request.urlopen(ZIP_URL, timeout=600).read()
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            name = next(n for n in z.namelist() if n.endswith(".csv"))
            CSV.write_bytes(z.read(name))
    df = pd.read_csv(CSV, usecols=["URL", "label"]).dropna()
    df["y"] = (df["label"] == 0).astype(int)  # 1 = phishing
    df["x"] = df["URL"].map(clean_url)
    df = df[df.x.str.len() > 0].drop_duplicates("x")
    return df


def tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2, max_features=300_000, sublinear_tf=True)


def candidates() -> dict:
    lr = Pipeline([("tfidf", tfidf()), ("clf", LogisticRegression(C=4.0, max_iter=3000, class_weight="balanced"))])
    hgb = Pipeline([("feat", HostFeatures()),
                    ("clf", HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, max_leaf_nodes=63,
                                                           class_weight="balanced", random_state=42))])
    combo = Pipeline([
        ("union", FeatureUnion([
            ("tfidf", tfidf()),
            ("lex", Pipeline([("feat", HostFeatures()), ("scale", StandardScaler())])),
        ])),
        ("clf", LogisticRegression(C=4.0, max_iter=3000, class_weight="balanced")),
    ])
    return {
        "char n-gram TF-IDF + LogisticRegression": lr,
        "15 lexical features + HistGradientBoosting": hgb,
        "char n-grams + lexical features + LogisticRegression": combo,
        "average of LR(n-grams) and HGB(lexical)": AverageEnsemble([lr, hgb]),
    }


def evaluate(y, proba) -> dict:
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return {
        "accuracy": round(accuracy_score(y, pred), 4), "precision": round(precision_score(y, pred), 4),
        "recall": round(recall_score(y, pred), 4), "f1": round(f1_score(y, pred), 4),
        "roc_auc": round(roc_auc_score(y, proba), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def main() -> None:
    t0 = time.time()
    df = load()
    print(f"{len(df):,} unique hostnames ({df.y.mean():.1%} phishing)")
    X_tmp, X_te, y_tmp, y_te = train_test_split(df.x, df.y, test_size=0.2, random_state=42, stratify=df.y)
    X_tr, X_va, y_tr, y_va = train_test_split(X_tmp, y_tmp, test_size=0.125, random_state=42, stratify=y_tmp)

    results, fitted = [], {}
    for name, model in candidates().items():
        t = time.time()
        if isinstance(model, AverageEnsemble):
            model.members = [fitted[n] for n in list(fitted)[:2]]  # reuse already-trained members
        else:
            model.fit(X_tr, y_tr)
        fitted[name] = model
        val = evaluate(y_va, model.predict_proba(X_va)[:, 1])
        test = evaluate(y_te, model.predict_proba(X_te)[:, 1])
        results.append({"model": name, "validation": val, "test": test, "fit_seconds": round(time.time() - t, 1)})
        print(f"{name:<55} val AUC {val['roc_auc']:.4f} F1 {val['f1']:.4f} | test AUC {test['roc_auc']:.4f} F1 {test['f1']:.4f}")

    best = max(results, key=lambda r: (r["validation"]["roc_auc"], r["validation"]["f1"]))
    print(f"\nSelected on validation: {best['model']}")
    metrics = {
        "dataset": "PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0)",
        "input": "hostname only, one row per hostname",
        "n_total": int(len(df)), "n_train": int(len(X_tr)), "n_validation": int(len(X_va)), "n_test": int(len(X_te)),
        "test_split": "70/10/20 stratified train/validation/test, random_state=42; model chosen on validation",
        "model": best["model"],
        **best["test"],
        "comparison": results,
        "train_seconds": round(time.time() - t0, 1),
    }
    joblib.dump(fitted[best["model"]], HERE / "url_model.joblib", compress=3)
    (HERE / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(json.dumps({k: v for k, v in metrics.items() if k != "comparison"}, indent=2))


if __name__ == "__main__":
    sys.exit(main())
