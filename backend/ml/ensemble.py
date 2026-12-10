"""Simple probability-averaging ensemble over already-fitted models."""
import numpy as np


class AverageEnsemble:
    def __init__(self, members):
        self.members = members

    def fit(self, X, y):
        for m in self.members:
            m.fit(X, y)
        return self

    def predict_proba(self, X):
        return np.mean([m.predict_proba(X) for m in self.members], axis=0)
