"""Train the URL phishing classifier.

Dataset: PhiUSIIL Phishing URL Dataset (UCI ML Repository, CC BY 4.0)
  Prasad & Chandra (2024), https://archive.ics.uci.edu/dataset/967
  ~235k URLs, label 1 = legitimate, 0 = phishing.

Model: character n-gram TF-IDF + Logistic Regression.
We strip the scheme and a leading "www." first so the model can't cheat on
"https://www." (in this dataset almost all legitimate URLs have it).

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
import zipfile
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

HERE = Path(__file__).parent
DATA_DIR = HERE / "data"
CSV = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
ZIP_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def clean_url(u: str) -> str:
    """Model input = the hostname only (no scheme, no www., no path).

    In PhiUSIIL almost every legitimate URL is a bare homepage while phishing URLs
    often have paths, so a full-URL model learns "has a path = phishing" and flags
    github.com/login. Scoring the hostname avoids that shortcut; paths are judged
    by the rule engine instead.
    """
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
            print("Downloading PhiUSIIL dataset from UCI ...")
            raw = urllib.request.urlopen(ZIP_URL, timeout=120).read()
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            name = next(n for n in z.namelist() if n.endswith(".csv"))
            CSV.write_bytes(z.read(name))
    df = pd.read_csv(CSV, usecols=["URL", "label"])
    df = df.dropna().drop_duplicates("URL")
    # make 1 = phishing for our API
    df["y"] = (df["label"] == 0).astype(int)
    df["x"] = df["URL"].map(clean_url)
    # many URLs share a host; keep one row per host so test hosts are never seen in training
    df = df.drop_duplicates("x")
    return df


def main() -> None:
    t0 = time.time()
    df = load()
    print(f"{len(df):,} URLs  ({df.y.mean():.1%} phishing)")
    X_tr, X_te, y_tr, y_te = train_test_split(df.x, df.y, test_size=0.2, random_state=42, stratify=df.y)

    model = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2,
                                  max_features=300_000, sublinear_tf=True)),
        ("clf", LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced")),
    ])
    model.fit(X_tr, y_tr)

    proba = model.predict_proba(X_te)[:, 1]
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_te, pred).ravel()
    metrics = {
        "dataset": "PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0)",
        "n_total": int(len(df)), "n_train": int(len(X_tr)), "n_test": int(len(X_te)),
        "test_split": "20% stratified hold-out, random_state=42",
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "precision": round(precision_score(y_te, pred), 4),
        "recall": round(recall_score(y_te, pred), 4),
        "f1": round(f1_score(y_te, pred), 4),
        "roc_auc": round(roc_auc_score(y_te, proba), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "model": "char 2-5gram TF-IDF on the hostname + LogisticRegression",
        "train_seconds": round(time.time() - t0, 1),
    }
    print(json.dumps(metrics, indent=2))
    joblib.dump(model, HERE / "url_model.joblib", compress=3)
    (HERE / "metrics.json").write_text(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    sys.exit(main())
