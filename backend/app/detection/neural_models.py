"""Deep Autoencoder, Neural MLP Classifier, and Multi-Model Benchmark Engine for EVIDENCEOS."""

import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score, roc_curve
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.preprocessing import StandardScaler

from app.detection.anomaly_ensemble import ZeroDayAnomalyEnsemble


class DeepAutoencoderDetector:
    """
    Bottleneck Neural Autoencoder (input -> 64 -> 16 -> 64 -> output) trained strictly
    on BENIGN traffic to detect attacks via reconstruction MSE.
    """

    def __init__(self, hidden_layers: Tuple[int, ...] = (64, 16, 64), max_iter: int = 120, random_state: int = 42):
        self.scaler = StandardScaler()
        self.autoencoder = MLPRegressor(
            hidden_layer_sizes=hidden_layers,
            activation="relu",
            solver="adam",
            max_iter=max_iter,
            early_stopping=True,
            n_iter_no_change=10,
            random_state=random_state,
        )
        self.threshold: float = 1.0
        self._is_fitted: bool = False

    def fit(self, X_benign: np.ndarray) -> "DeepAutoencoderDetector":
        X_arr = np.nan_to_num(np.asarray(X_benign, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if len(X_arr) < 4:
            raise ValueError("At least 4 benign samples are required to train DeepAutoencoderDetector.")
        X_scaled = self.scaler.fit_transform(X_arr)
        self.autoencoder.fit(X_scaled, X_scaled)
        recon = self.autoencoder.predict(X_scaled)
        mse = np.mean((X_scaled - recon) ** 2, axis=1)
        self.threshold = float(np.percentile(mse, 95)) or float(np.mean(mse) + 2.0 * np.std(mse)) or 1.0
        self._is_fitted = True
        return self

    def reconstruction_error(self, X: np.ndarray) -> np.ndarray:
        if not self._is_fitted:
            raise RuntimeError("DeepAutoencoderDetector must be fitted before scoring.")
        X_arr = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        X_scaled = self.scaler.transform(X_arr)
        recon = self.autoencoder.predict(X_scaled)
        return np.mean((X_scaled - recon) ** 2, axis=1)

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        mse = self.reconstruction_error(X)
        ratio = mse / max(self.threshold, 1e-6)
        return np.clip(1.0 - np.exp(-0.7 * np.maximum(0.0, ratio)), 0.0, 1.0)


class MultiModelBenchmarkEngine:
    """Benchmarks Classical ML, Neural MLP, Deep Autoencoder, and Zero-Day Ensemble on identical splits."""

    MODEL_COLORS = {
        "Random Forest": "#10b981",
        "Neural MLP (128-64-32)": "#a855f7",
        "Logistic Regression": "#38bdf8",
        "Deep Autoencoder": "#f59e0b",
        "Zero-Day Ensemble": "#ef4444",
    }

    @classmethod
    def run_leaderboard(
        cls,
        X_train: np.ndarray,
        X_test: np.ndarray,
        y_train_bin: np.ndarray,
        y_test_bin: np.ndarray,
    ) -> Dict[str, Any]:
        """
        Trains and evaluates 5 distinct detection architectures on a binary (0=Benign, 1=Attack)
        leak-free split and returns leaderboard metrics + ROC curves.
        """
        X_tr = np.nan_to_num(np.asarray(X_train, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        X_te = np.nan_to_num(np.asarray(X_test, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        y_tr = np.asarray(y_train_bin, dtype=int)
        y_te = np.asarray(y_test_bin, dtype=int)

        scaler = StandardScaler()
        X_tr_s = scaler.fit_transform(X_tr)
        X_te_s = scaler.transform(X_te)

        benign_tr = X_tr[y_tr == 0]
        if len(benign_tr) < 4:
            benign_tr = X_tr

        leaderboard: List[Dict[str, Any]] = []
        roc_curves: List[Dict[str, Any]] = []

        def _record(name: str, kind: str, probs: np.ndarray, preds: np.ndarray, latency_ms: float):
            acc = float(accuracy_score(y_te, preds))
            f1 = float(f1_score(y_te, preds, average="macro", zero_division=0))
            auc = float(roc_auc_score(y_te, probs)) if len(np.unique(y_te)) == 2 else 0.5
            if len(np.unique(y_te)) == 2:
                fpr, tpr, _ = roc_curve(y_te, probs)
                # Downsample to <= 40 points for crisp UI rendering
                step = max(1, len(fpr) // 40)
                pts = list(zip(fpr[::step].tolist(), tpr[::step].tolist()))
                if pts[-1] != (1.0, 1.0):
                    pts.append((1.0, 1.0))
            else:
                pts = [(0.0, 0.0), (1.0, 1.0)]

            leaderboard.append({
                "model": name,
                "paradigm": kind,
                "accuracy_pct": round(acc * 100.0, 2),
                "f1_macro_pct": round(f1 * 100.0, 2),
                "roc_auc": round(auc, 4),
                "latency_ms": round(latency_ms, 2),
            })
            roc_curves.append({
                "name": name,
                "auc": round(auc, 4),
                "color": cls.MODEL_COLORS.get(name, "#38bdf8"),
                "points": pts,
            })

        # 1. Random Forest
        rf = RandomForestClassifier(n_estimators=80, max_depth=10, random_state=42)
        rf.fit(X_tr, y_tr)
        t0 = time.perf_counter()
        rf_probs = rf.predict_proba(X_te)[:, 1] if len(rf.classes_) > 1 else np.zeros(len(X_te))
        rf_preds = (rf_probs >= 0.5).astype(int)
        _record("Random Forest", "Supervised Tree Ensemble", rf_probs, rf_preds, (time.perf_counter() - t0) * 1000.0)

        # 2. Neural MLP (Deep Classifier)
        mlp = MLPClassifier(hidden_layer_sizes=(128, 64, 32), activation="relu", max_iter=150, early_stopping=True, random_state=42)
        mlp.fit(X_tr_s, y_tr)
        t0 = time.perf_counter()
        mlp_probs = mlp.predict_proba(X_te_s)[:, 1] if len(mlp.classes_) > 1 else np.zeros(len(X_te_s))
        mlp_preds = (mlp_probs >= 0.5).astype(int)
        _record("Neural MLP (128-64-32)", "Deep Neural Network", mlp_probs, mlp_preds, (time.perf_counter() - t0) * 1000.0)

        # 3. Logistic Regression
        lr = LogisticRegression(C=1.0, max_iter=300, random_state=42)
        lr.fit(X_tr_s, y_tr)
        t0 = time.perf_counter()
        lr_probs = lr.predict_proba(X_te_s)[:, 1] if len(lr.classes_) > 1 else np.zeros(len(X_te_s))
        lr_preds = (lr_probs >= 0.5).astype(int)
        _record("Logistic Regression", "Supervised Linear", lr_probs, lr_preds, (time.perf_counter() - t0) * 1000.0)

        # 4. Deep Autoencoder (Benign Reconstruction)
        ae = DeepAutoencoderDetector().fit(benign_tr)
        t0 = time.perf_counter()
        ae_probs = ae.score_samples(X_te)
        ae_preds = (ae_probs >= 0.55).astype(int)
        _record("Deep Autoencoder", "Unsupervised Neural AE", ae_probs, ae_preds, (time.perf_counter() - t0) * 1000.0)

        # 5. Zero-Day Anomaly Ensemble
        zd = ZeroDayAnomalyEnsemble().fit(benign_tr)
        t0 = time.perf_counter()
        zd_probs = zd.score_samples(X_te)
        zd_preds = (zd_probs >= 0.55).astype(int)
        _record("Zero-Day Ensemble", "Unsupervised IF+Maha", zd_probs, zd_preds, (time.perf_counter() - t0) * 1000.0)

        leaderboard.sort(key=lambda r: (r["f1_macro_pct"], r["roc_auc"]), reverse=True)
        return {
            "train_samples": int(len(X_tr)),
            "test_samples": int(len(X_te)),
            "features_count": int(X_tr.shape[1]),
            "leaderboard": leaderboard,
            "roc_curves": roc_curves,
        }
