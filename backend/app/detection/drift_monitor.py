"""Statistical Feature Drift & Population Stability Index (PSI) Monitor for EVIDENCEOS."""

from typing import Any, Dict, List

import numpy as np
from scipy.stats import ks_2samp


class TelemetryDriftMonitor:
    """Computes PSI and Kolmogorov-Smirnov drift between reference and incoming telemetry."""

    @staticmethod
    def compute_psi(reference: np.ndarray, current: np.ndarray, bins: int = 10) -> float:
        ref = np.nan_to_num(np.asarray(reference, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        cur = np.nan_to_num(np.asarray(current, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if len(ref) == 0 or len(cur) == 0:
            return 0.0

        quantiles = np.linspace(0, 100, bins + 1)
        edges = np.unique(np.percentile(ref, quantiles))
        if len(edges) < 2:
            return 0.0

        ref_counts, _ = np.histogram(ref, bins=edges)
        cur_counts, _ = np.histogram(cur, bins=edges)

        ref_pct = np.clip(ref_counts / max(1, len(ref)), 1e-4, None)
        cur_pct = np.clip(cur_counts / max(1, len(cur)), 1e-4, None)

        psi = float(np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct)))
        return round(max(0.0, psi), 4)

    @classmethod
    def analyze_drift(
        cls,
        X_reference: np.ndarray,
        X_current: np.ndarray,
        feature_names: List[str],
    ) -> Dict[str, Any]:
        ref = np.asarray(X_reference, dtype=float)
        cur = np.asarray(X_current, dtype=float)
        n_feats = min(ref.shape[1], cur.shape[1], len(feature_names))

        feature_reports: List[Dict[str, Any]] = []
        drifted_count = 0

        for idx in range(n_feats):
            r_col = np.nan_to_num(ref[:, idx], nan=0.0, posinf=0.0, neginf=0.0)
            c_col = np.nan_to_num(cur[:, idx], nan=0.0, posinf=0.0, neginf=0.0)
            psi = cls.compute_psi(r_col, c_col)
            ks_stat, p_val = ks_2samp(r_col, c_col)

            if psi >= 0.25:
                status = "SEVERE_DRIFT"
                drifted_count += 1
            elif psi >= 0.10:
                status = "MODERATE_DRIFT"
                drifted_count += 1
            else:
                status = "STABLE"

            feature_reports.append({
                "feature": feature_names[idx],
                "psi": psi,
                "ks_statistic": round(float(ks_stat), 4),
                "p_value": round(float(p_val), 6),
                "status": status,
            })

        feature_reports.sort(key=lambda r: r["psi"], reverse=True)
        overall_psi = round(
            sum(r["psi"] for r in feature_reports) / max(1, len(feature_reports)), 4
        )
        overall_status = (
            "RETRAINING_RECOMMENDED"
            if overall_psi >= 0.25 or drifted_count > max(1, n_feats // 2)
            else "MONITOR" if overall_psi >= 0.10
            else "HEALTHY"
        )

        return {
            "features_analyzed": n_feats,
            "drifted_features_count": drifted_count,
            "mean_psi": overall_psi,
            "overall_status": overall_status,
            "top_drifted_features": feature_reports[:10],
        }
