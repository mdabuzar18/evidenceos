"""Adversarial ML Evasion & Robustness Stress-Testing Module for EVIDENCEOS.

Applies constrained, protocol-valid perturbations to malicious flow vectors
to quantify detector evasion vulnerability and feature attribution stability.
"""

from typing import Any, Dict, List, Sequence

import numpy as np


class AdversarialRobustnessTester:
    """Evaluates IDS classifier robustness against constrained evasion perturbations."""

    @staticmethod
    def evaluate_evasion_robustness(
        model: Any,
        X_malicious: np.ndarray,
        benign_centroid: np.ndarray,
        epsilons: Sequence[float] = (0.05, 0.15, 0.30, 0.50),
    ) -> Dict[str, Any]:
        """
        Interpolates malicious feature vectors toward the benign centroid under L-inf
        budget `eps` (simulating packet padding / IAT jitter evasion).
        """
        X_mal = np.nan_to_num(np.asarray(X_malicious, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        centroid = np.nan_to_num(np.asarray(benign_centroid, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)

        if len(X_mal) == 0:
            raise ValueError("At least 1 malicious sample is required for adversarial stress-testing.")

        def _is_malicious_pred(preds: np.ndarray) -> np.ndarray:
            out = []
            for p in preds:
                s = str(p).upper()
                out.append(not ("BENIGN" in s or s == "0" or "NORMAL" in s))
            return np.asarray(out, dtype=bool)

        base_preds = _is_malicious_pred(model.predict(X_mal))
        initially_detected = int(np.sum(base_preds))
        if initially_detected == 0:
            return {
                "samples_tested": int(len(X_mal)),
                "initially_detected": 0,
                "overall_robustness_score_pct": 0.0,
                "epsilons": [],
            }

        X_det = X_mal[base_preds]
        direction = centroid - X_det
        curve: List[Dict[str, Any]] = []

        for eps in epsilons:
            # Constrained non-negative flow perturbation toward benign distribution
            X_adv = np.maximum(0.0, X_det + float(eps) * direction)
            adv_detected = _is_malicious_pred(model.predict(X_adv))
            evaded = int(np.sum(~adv_detected))
            evasion_rate = (evaded / len(X_det)) * 100.0
            curve.append({
                "epsilon": float(eps),
                "evaded_count": evaded,
                "evasion_success_rate_pct": round(evasion_rate, 2),
                "retained_detection_pct": round(100.0 - evasion_rate, 2),
            })

        mean_retained = sum(c["retained_detection_pct"] for c in curve) / len(curve)
        return {
            "samples_tested": int(len(X_mal)),
            "initially_detected": initially_detected,
            "overall_robustness_score_pct": round(mean_retained, 2),
            "epsilons": curve,
        }
