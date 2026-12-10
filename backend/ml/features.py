"""Hand-crafted lexical features for a hostname (used alongside char n-grams)."""
from __future__ import annotations

import math
import re
from collections import Counter

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

BRAND_TOKENS = ["sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "gpay", "google", "amazon",
                "flipkart", "irctc", "aadhaar", "uidai", "epfo", "npci", "netflix", "microsoft", "office",
                "outlook", "apple", "icloud", "facebook", "instagram", "whatsapp", "paypal", "jio", "airtel",
                "bank", "wallet", "secure", "login", "verify", "update", "account", "kyc", "support", "help"]
VOWELS = set("aeiou")

FEATURE_NAMES = [
    "length", "n_labels", "n_hyphens", "n_digits", "digit_ratio", "entropy", "vowel_ratio",
    "longest_label", "max_consonant_run", "is_ip", "is_punycode", "brand_tokens", "tld_len",
    "tld_phish_rate", "sld_len",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _row(h: str, tld_rate: dict, prior: float) -> list[float]:
    labels = h.split(".")
    tld = labels[-1] if len(labels) > 1 else ""
    sld = labels[-2] if len(labels) > 1 else labels[0]
    letters = [ch for ch in h if ch.isalpha()]
    runs = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", h)
    return [
        len(h), len(labels), h.count("-"), sum(ch.isdigit() for ch in h),
        sum(ch.isdigit() for ch in h) / max(len(h), 1), _entropy(h),
        sum(ch in VOWELS for ch in letters) / max(len(letters), 1),
        max((len(x) for x in labels), default=0), max((len(r) for r in runs), default=0),
        float(bool(re.fullmatch(r"[\d.]+", h))), float("xn--" in h),
        sum(t in h for t in BRAND_TOKENS), len(tld), tld_rate.get(tld, prior), len(sld),
    ]


class HostFeatures(BaseEstimator, TransformerMixin):
    """Lexical features. The TLD phishing rate is learned from the training split only."""

    def fit(self, X, y=None):
        if y is not None:
            tlds = [h.rsplit(".", 1)[-1] for h in X]
            y = np.asarray(y)
            self.prior_ = float(y.mean())
            stats: dict[str, list[int]] = {}
            for t, label in zip(tlds, y):
                s = stats.setdefault(t, [0, 0])
                s[0] += int(label)
                s[1] += 1
            # smoothed rate so rare TLDs fall back toward the prior
            self.tld_rate_ = {t: (p + 20 * self.prior_) / (n + 20) for t, (p, n) in stats.items()}
        else:
            self.prior_, self.tld_rate_ = 0.5, {}
        return self

    def transform(self, X):
        return np.array([_row(h, self.tld_rate_, self.prior_) for h in X], dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.array(FEATURE_NAMES)
