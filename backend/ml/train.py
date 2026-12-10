"""Train, compare, calibrate and evaluate URL (hostname) phishing classifiers. Version 2.

Dataset: PhiUSIIL Phishing URL Dataset (UCI ML Repository, CC BY 4.0)
  Prasad & Chandra (2024), https://archive.ics.uci.edu/dataset/967
  ~235k URLs, label 1 = legitimate, 0 = phishing.

Honesty measures
  * Model input is the hostname only. In PhiUSIIL nearly every legitimate URL is a bare homepage,
    so a full-URL model learns "has a path => phishing" (leakage, found in the v1 audit).
  * One row per hostname, so the same site can't be in both train and test.
  * Split 70 / 10 / 20 (train / validation / test). Model selection, calibration and operating
    thresholds use validation only. The test split is touched once, for the reported numbers.
  * Two extra checks outside PhiUSIIL: false-positive rate on popular sites (Tranco top 20k not in
    the dataset) and detection rate on a dated snapshot of the OpenPhish feed (not in the dataset).
  * Probabilities are calibrated to PhiUSIIL's class balance (~39% phishing). Real traffic has far
    fewer phishing sites, so a calibrated 0.7 here is NOT "70% chance" in the wild; the app treats
    the model as one weighted signal, never as a verdict on its own.

Run:  python ml/train.py   (from backend/)  [--no-external]
Writes ml/url_model.joblib, ml/metrics.json and appends to ml/model_registry.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import platform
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
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
from ensemble import AverageEnsemble, Calibrated, StackedModel  # noqa: E402
from features import HostFeatures  # noqa: E402

warnings.filterwarnings("ignore")
VERSION = "url-hostname-v2"
DATA_DIR = HERE / "data"
CSV = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
ZIP_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
TOP_DOMAINS = HERE.parent / "app" / "data" / "top_domains.txt"
OPENPHISH = "https://openphish.com/feed.txt"
SEED = 42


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
    df = df[df.x.str.len() > 0]
    # a hostname with conflicting labels is ambiguous: keep it once, as phishing if any row says so
    df = df.groupby("x", as_index=False)["y"].max()
    return df


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- models

def tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2, max_features=300_000, sublinear_tf=True)


def ngram_lr():
    return Pipeline([("tfidf", tfidf()), ("clf", LogisticRegression(C=4.0, max_iter=3000, class_weight="balanced"))])


def lexical_hgb():
    return Pipeline([("feat", HostFeatures()),
                     ("clf", HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, max_leaf_nodes=63,
                                                            class_weight="balanced", random_state=SEED))])


def fit_stacked(X, y, text_model):
    """Out-of-fold text probabilities -> HGB on [lexical features, text probability]."""
    oof = cross_val_predict(ngram_lr(), X, y, cv=StratifiedKFold(4, shuffle=True, random_state=SEED),
                            method="predict_proba", n_jobs=1)[:, 1]
    lex = HostFeatures().fit(X, y)
    meta = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.06, max_leaf_nodes=31,
                                          class_weight="balanced", random_state=SEED)
    meta.fit(np.column_stack([lex.transform(X), oof]), y)
    return StackedModel(text_model, lex, meta)


# ---------------------------------------------------------------- metrics

def ece(y, p, bins=10) -> float:
    """Expected calibration error, equal-width bins."""
    y, p = np.asarray(y), np.asarray(p)
    idx = np.minimum((p * bins).astype(int), bins - 1)
    total = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            total += m.mean() * abs(p[m].mean() - y[m].mean())
    return float(total)


def reliability(y, p, bins=10) -> list[dict]:
    y, p = np.asarray(y), np.asarray(p)
    idx = np.minimum((p * bins).astype(int), bins - 1)
    out = []
    for b in range(bins):
        m = idx == b
        if m.any():
            out.append({"bin": f"{b / bins:.1f}-{(b + 1) / bins:.1f}", "n": int(m.sum()),
                        "mean_predicted": round(float(p[m].mean()), 4), "observed_phishing_rate": round(float(y[m].mean()), 4)})
    return out


def evaluate(y, proba, threshold=0.5) -> dict:
    y = np.asarray(y)
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(accuracy_score(y, pred), 4), "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred), 4), "f1": round(f1_score(y, pred), 4),
        "fpr": round(fp / max(fp + tn, 1), 4), "fnr": round(fn / max(fn + tp, 1), 4),
        "roc_auc": round(roc_auc_score(y, proba), 4),
        "brier": round(brier_score_loss(y, proba), 4), "ece": round(ece(y, proba), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def threshold_for_fpr(y, p, target) -> float:
    """Lowest threshold whose validation FPR is <= target."""
    fpr, _, thr = roc_curve(y, p)
    ok = np.where(fpr <= target)[0]
    return float(thr[ok[-1]]) if len(ok) else 1.0


def histogram(p, bins=10) -> list[int]:
    return np.histogram(np.clip(p, 0, 1), bins=bins, range=(0, 1))[0].astype(int).tolist()


# ---------------------------------------------------------------- external checks

def external_checks(model, known: set[str], threshold: float, use_network: bool) -> dict:
    out = {}
    if TOP_DOMAINS.exists():
        pop = [d.strip().lower() for d in TOP_DOMAINS.read_text().split() if d.strip()]
        pop = [clean_url(d) for d in pop]
        pop = [d for d in dict.fromkeys(pop) if d and d not in known]
        p = model.predict_proba(pop)[:, 1]
        out["popular_sites"] = {
            "source": "Tranco top-20k registered domains not present in PhiUSIIL (all assumed legitimate)",
            "n": len(pop), "fpr_at_0.5": round(float((p >= 0.5).mean()), 4),
            f"fpr_at_operating_{threshold:.2f}": round(float((p >= threshold).mean()), 4),
            "note": "Some popular domains are user-content or link hosts; the app also whitelists the top 20k.",
        }
    if use_network:
        try:
            req = urllib.request.Request(OPENPHISH, headers={"User-Agent": "PhishLens-train"})
            raw = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
            day = dt.date.today().isoformat()
            (DATA_DIR / f"openphish-{day}.txt").write_text(raw)
            hosts = [clean_url(u) for u in raw.split() if u.startswith("http")]
            hosts = [h for h in dict.fromkeys(hosts) if h and h not in known]
            p = model.predict_proba(hosts)[:, 1]
            out["fresh_phishing"] = {
                "source": f"OpenPhish community feed snapshot {day} (hostnames not in PhiUSIIL)",
                "n": len(hosts), "detection_rate_at_0.5": round(float((p >= 0.5).mean()), 4),
                f"detection_rate_at_operating_{threshold:.2f}": round(float((p >= threshold).mean()), 4),
                "note": "Small, dated sample; many entries are compromised legitimate sites, which a hostname-only "
                        "model cannot detect. Threat-intel lookups cover those.",
            }
        except Exception as e:
            out["fresh_phishing"] = {"skipped": f"feed unavailable ({type(e).__name__})"}
    return out


# ---------------------------------------------------------------- main

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-external", action="store_true", help="skip the OpenPhish download")
    args = ap.parse_args()

    t0 = time.time()
    df = load()
    print(f"{len(df):,} unique hostnames ({df.y.mean():.1%} phishing)")
    X_tmp, X_te, y_tmp, y_te = train_test_split(df.x, df.y, test_size=0.2, random_state=SEED, stratify=df.y)
    X_tr, X_va, y_tr, y_va = train_test_split(X_tmp, y_tmp, test_size=0.125, random_state=SEED, stratify=y_tmp)
    X_tr, X_va, X_te = list(X_tr), list(X_va), list(X_te)

    fitted, results = {}, []

    def record(name, model, secs):
        val = evaluate(y_va, model.predict_proba(X_va)[:, 1])
        fitted[name] = model
        results.append({"model": name, "validation": val, "fit_seconds": round(secs, 1)})
        print(f"{name:<58} val AUC {val['roc_auc']:.4f} F1 {val['f1']:.4f} Brier {val['brier']:.4f}")

    t = time.time(); lr = ngram_lr().fit(X_tr, y_tr); record("char n-gram TF-IDF + LogisticRegression", lr, time.time() - t)
    t = time.time(); hgb = lexical_hgb().fit(X_tr, y_tr); record("15 lexical features + HistGradientBoosting", hgb, time.time() - t)
    t = time.time(); record("average of LR(n-grams) and HGB(lexical)", AverageEnsemble([lr, hgb]), time.time() - t)
    t = time.time(); record("stacked: HGB on lexical features + out-of-fold n-gram LR", fit_stacked(X_tr, y_tr, lr), time.time() - t)

    best = max(results, key=lambda r: (r["validation"]["roc_auc"], r["validation"]["f1"]))
    base = fitted[best["model"]]
    print(f"\nSelected on validation: {best['model']}")

    # calibration method chosen by 5-fold cross-validated Brier score *within* the validation split
    raw_va = base.predict_proba(X_va)[:, 1]
    yv = np.asarray(y_va)
    cal_scores = {}
    for method in ("sigmoid", "isotonic"):
        briers = []
        for tr_i, te_i in StratifiedKFold(5, shuffle=True, random_state=SEED).split(raw_va, yv):
            c = Calibrated(base, method).fit_from_scores(raw_va[tr_i], yv[tr_i])
            briers.append(brier_score_loss(yv[te_i], c.calibrate(raw_va[te_i])))
        cal_scores[method] = round(float(np.mean(briers)), 5)
    method = min(cal_scores, key=cal_scores.get)
    model = Calibrated(base, method).fit_from_scores(raw_va, yv)
    print(f"Calibration: {method}  (CV Brier on validation: {cal_scores})")

    # operating thresholds, from validation only
    p_va = model.calibrate(raw_va)
    thresholds = {"default_0.5": 0.5, "fpr_5pct": threshold_for_fpr(yv, p_va, 0.05), "fpr_1pct": threshold_for_fpr(yv, p_va, 0.01)}

    # ---- the single look at the test split ----
    raw_te = base.predict_proba(X_te)[:, 1]
    p_te = model.calibrate(raw_te)
    test_uncal = evaluate(y_te, raw_te)
    test = {name: evaluate(y_te, p_te, thr) for name, thr in thresholds.items()}
    for r in results:  # test numbers for every candidate, for the comparison table (selection already done)
        r["test"] = evaluate(y_te, fitted[r["model"]].predict_proba(X_te)[:, 1])

    known = set(df.x)
    external = external_checks(model, known, thresholds["fpr_5pct"], not args.no_external)

    trained_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    metrics = {
        "version": VERSION,
        "trained_at": trained_at,
        "dataset": "PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0)",
        "dataset_sha256": sha256(CSV),
        "input": "hostname only, one row per hostname",
        "n_total": int(len(df)), "n_train": len(X_tr), "n_validation": len(X_va), "n_test": len(X_te),
        "phishing_share": round(float(df.y.mean()), 4),
        "test_split": "70/10/20 stratified train/validation/test, random_state=42; selection, calibration and thresholds on validation",
        "model": best["model"],
        "calibration": {"method": method, "cv_brier_on_validation": cal_scores},
        **test["default_0.5"],
        "test_uncalibrated": test_uncal,
        "operating_points": {k: test[k] for k in thresholds},
        "reliability_test": reliability(y_te, p_te),
        "external": external,
        "comparison": results,
        "drift_baseline": {"bins": 10, "test_probability_histogram": histogram(p_te)},
        "environment": {"python": platform.python_version(), "scikit_learn": sklearn.__version__},
        "caveats": [
            f"Probabilities are calibrated to PhiUSIIL's {df.y.mean():.0%} phishing share, far above real-world rates.",
            "Hostname-only: compromised legitimate sites and phishing on shared hosts cannot be detected by this model.",
            "PhiUSIIL was collected in 2023-2024; scam domains change quickly, so performance on new campaigns will drift.",
        ],
        "train_seconds": round(time.time() - t0, 1),
    }
    joblib.dump(model, HERE / "url_model.joblib", compress=3)
    (HERE / "metrics.json").write_text(json.dumps(metrics, indent=2))
    reg_path = HERE / "model_registry.json"
    registry = json.loads(reg_path.read_text()) if reg_path.exists() else []
    registry.append({"version": VERSION, "trained_at": trained_at, "model": best["model"], "calibration": method,
                     "test_roc_auc": metrics["roc_auc"], "test_f1": metrics["f1"], "test_fpr": metrics["fpr"],
                     "test_fnr": metrics["fnr"], "test_brier": metrics["brier"], "dataset_sha256": metrics["dataset_sha256"]})
    reg_path.write_text(json.dumps(registry, indent=2))
    show = {k: v for k, v in metrics.items() if k in ("version", "model", "roc_auc", "f1", "fpr", "fnr", "brier", "ece")}
    print(json.dumps(show, indent=2))
    print(json.dumps({"operating_points": {k: {m: v[m] for m in ("threshold", "precision", "recall", "fpr")} for k, v in test.items()},
                      "uncalibrated": {m: test_uncal[m] for m in ("brier", "ece")}, "external": external}, indent=2))


if __name__ == "__main__":
    sys.exit(main())
