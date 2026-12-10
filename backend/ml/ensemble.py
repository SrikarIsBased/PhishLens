"""Model wrappers used by train.py and pickled into url_model.joblib.

They must stay importable from the app (backend/app/ml.py puts this folder on sys.path).
"""
import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression

EPS = 1e-6


class AverageEnsemble:
    """Probability-averaging ensemble over already-fitted models."""

    def __init__(self, members):
        self.members = members

    def fit(self, X, y):
        for m in self.members:
            m.fit(X, y)
        return self

    def predict_proba(self, X):
        return np.mean([m.predict_proba(X) for m in self.members], axis=0)


class StackedModel:
    """Text model's out-of-fold probability fed, with the lexical features, into a second-stage model.

    `text_model` is refit on all training data for inference; `meta` was trained on out-of-fold
    predictions, so it never saw probabilities the text model produced for its own training rows.
    """

    def __init__(self, text_model, lexical, meta):
        self.text_model, self.lexical, self.meta = text_model, lexical, meta

    def _stack(self, X, text_proba):
        return np.column_stack([self.lexical.transform(X), text_proba])

    def predict_proba(self, X):
        p = self.text_model.predict_proba(X)[:, 1]
        return self.meta.predict_proba(self._stack(X, p))


def _logit(p):
    p = np.clip(np.asarray(p, dtype=float), EPS, 1 - EPS)
    return np.log(p / (1 - p))


class Calibrated:
    """Post-hoc probability calibration of a fitted model (Platt 'sigmoid' or 'isotonic')."""

    def __init__(self, base, method="sigmoid"):
        self.base, self.method = base, method

    def fit_calibration(self, X, y):
        return self.fit_from_scores(self.base.predict_proba(X)[:, 1], y)

    def fit_from_scores(self, raw, y):
        if self.method == "sigmoid":
            self.cal_ = LogisticRegression(C=1e6, max_iter=1000).fit(_logit(raw).reshape(-1, 1), y)
        else:
            self.cal_ = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(raw, y)
        return self

    def calibrate(self, raw):
        if self.method == "sigmoid":
            return self.cal_.predict_proba(_logit(raw).reshape(-1, 1))[:, 1]
        return np.clip(self.cal_.predict(raw), 0.0, 1.0)

    def predict_proba(self, X):
        p = self.calibrate(self.base.predict_proba(X)[:, 1])
        return np.column_stack([1 - p, p])
