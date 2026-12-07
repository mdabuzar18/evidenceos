"""Unsupervised Zero-Day Anomaly Detection Ensemble for EVIDENCEOS.

Trains strictly on BENIGN baseline flows using Isolation Forest and regularized
Mahalanobis distance to detect novel/unseen attacks without attack labels.
"""

from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler


class ZeroDayAnomalyEnsemble:
    """Unsupervised ensemble (Isolation Forest + Mahalanobis Distance) trained only on benign flows."""

    def __init__(self, contamination: float = 0.05, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.iforest = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=random_state,
        )
        self._mean: Optional[np.ndarray] = None
        self._inv_cov: Optional[np.ndarray] = None
        self._maha_threshold: float = 3.0
        self._is_fitted: bool = False

    def fit(self, X_benign: np.ndarray) -> "ZeroDayAnomalyEnsemble":
        X_arr = np.nan_to_num(np.asarray(X_benign, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if len(X_arr) < 2:
            raise ValueError("At least 2 benign baseline samples are required to fit ZeroDayAnomalyEnsemble.")

        X_scaled = self.scaler.fit_transform(X_arr)
        self.iforest.fit(X_scaled)

        self._mean = np.mean(X_scaled, axis=0)
        cov = np.cov(X_scaled, rowvar=False)
        if cov.ndim == 0:
            cov = np.array([[float(cov)]])
        # Tikhonov regularization for numerical stability on collinear flow features
        reg = np.eye(cov.shape[0]) * 1e-3
        self._inv_cov = np.linalg.pinv(cov + reg)

        maha_train = self._mahalanobis(X_scaled)
        self._maha_threshold = float(np.percentile(maha_train, 95)) or 3.0
        self._is_fitted = True
        return self

    def _mahalanobis(self, X_scaled: np.ndarray) -> np.ndarray:
        diff = X_scaled - self._mean
        left = diff @ self._inv_cov
        sq = np.maximum(0.0, np.sum(left * diff, axis=1))
        return np.sqrt(sq)

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """Returns calibrated anomaly scores in [0, 1] (higher = more anomalous)."""
        if not self._is_fitted:
            raise RuntimeError("ZeroDayAnomalyEnsemble must be fitted before scoring.")
        X_arr = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.transform(X_arr)

        # IsolationForest decision_function: positive=inlier, negative=outlier
        if_raw = -self.iforest.decision_function(X_scaled)
        if_prob = 1.0 / (1.0 + np.exp(-3.0 * if_raw))

        maha = self._mahalanobis(X_scaled)
        maha_ratio = maha / max(self._maha_threshold, 1e-6)
        maha_prob = 1.0 - np.exp(-0.5 * np.maximum(0.0, maha_ratio))

        return np.clip(0.6 * if_prob + 0.4 * maha_prob, 0.0, 1.0)

    def evaluate(self, X_test: np.ndarray, y_binary: np.ndarray, threshold: float = 0.55) -> Dict[str, Any]:
        """Evaluates zero-day detection performance (y_binary: 0=benign, 1=attack)."""
        scores = self.score_samples(X_test)
        preds = (scores >= threshold).astype(int)
        y_arr = np.asarray(y_binary, dtype=int)

        attacks = y_arr == 1
        benigns = y_arr == 0
        zero_day_recall = float(np.mean(preds[attacks])) if np.any(attacks) else 0.0
        false_alarm_rate = float(np.mean(preds[benigns])) if np.any(benigns) else 0.0

        auc = None
        if len(np.unique(y_arr)) == 2:
            auc = float(roc_auc_score(y_arr, scores))

        return {
            "samples_evaluated": int(len(y_arr)),
            "zero_day_detection_rate_pct": round(zero_day_recall * 100.0, 2),
            "false_alarm_rate_pct": round(false_alarm_rate * 100.0, 2),
            "roc_auc": round(auc, 4) if auc is not None else None,
            "mean_attack_score": round(float(np.mean(scores[attacks])), 4) if np.any(attacks) else 0.0,
            "mean_benign_score": round(float(np.mean(scores[benigns])), 4) if np.any(benigns) else 0.0,
        }
