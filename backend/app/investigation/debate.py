"""Bayesian Red-Team vs. Blue-Team Adversarial Debate Engine for EVIDENCEOS.

Conducts structured multi-round dialectical argumentation between a Red-Team
Prosecutor Agent (malicious hypothesis) and a Blue-Team Defense Agent
(benign/configuration hypotheses), updating Bayesian posterior probabilities
over H1 (Malicious), H2 (Benign Surge), and H3 (Configuration Anomaly).
"""

from typing import Any, Dict, List


class AdversarialDebateEngine:
    """Multi-round Red/Blue agent debate with Bayesian belief updates."""

    @staticmethod
    def run_debate(
        alert: Any,
        evidence_records: List[Any],
        rounds: int = 3,
    ) -> Dict[str, Any]:
        confidence = float(getattr(alert, "confidence", 0.5) or 0.5)
        severity = (getattr(alert, "severity", "medium") or "medium").lower()
        attack_cat = getattr(alert, "attack_category", "Unknown") or "Unknown"
        src_ip = getattr(alert, "src_ip", "0.0.0.0")
        dst_ip = getattr(alert, "dst_ip", "0.0.0.0")
        dst_port = getattr(alert, "dst_port", 0)
        protocol = getattr(alert, "protocol", "TCP")

        # Initial uniform-prior adjusted softly by detector confidence
        p_h1 = min(0.75, max(0.25, 0.35 + (confidence - 0.5) * 0.4))
        p_h2 = (1.0 - p_h1) * 0.6
        p_h3 = (1.0 - p_h1) * 0.4

        def _norm(a: float, b: float, c: float) -> Dict[str, float]:
            s = max(1e-9, a + b + c)
            return {
                "H1_malicious": round(a / s, 4),
                "H2_benign_surge": round(b / s, 4),
                "H3_config_anomaly": round(c / s, 4),
            }

        ev_uids = [getattr(e, "evidence_uid", f"EVD-{i+1:03d}") for i, e in enumerate(evidence_records)]
        is_benign_label = "BENIGN" in attack_cat.upper() or "NORMAL" in attack_cat.upper()
        is_priv_port = dst_port in (22, 80, 443, 53, 8080, 8443)

        transcript: List[Dict[str, Any]] = []
        for r in range(1, max(1, rounds) + 1):
            if r == 1:
                red_claim = (
                    f"Detector flags {src_ip} -> {dst_ip}:{dst_port} ({protocol}) as '{attack_cat}' "
                    f"at {confidence:.1%} confidence ({severity.upper()} severity)."
                )
                blue_claim = (
                    f"Traffic targets standard service port {dst_port}/{protocol}; could reflect legitimate burst or scanner noise."
                    if is_priv_port
                    else f"Single flow observation without multi-host corroboration may be an isolated misconfiguration."
                )
                lr_h1 = 1.6 if (not is_benign_label and confidence >= 0.75) else 0.7
                lr_h2 = 1.5 if is_benign_label else 0.9
                lr_h3 = 1.1
            elif r == 2:
                cited = ", ".join(ev_uids[:3]) if ev_uids else "NO-CORROBORATING-EVD"
                red_claim = f"Corroborating telemetry artifacts ({cited}) support active anomalous flow state."
                blue_claim = (
                    "No persisted multi-record evidence ledger available to refute benign baseline."
                    if not ev_uids
                    else f"Artifact set ({cited}) lacks payload inspection; benign administrative surge remains plausible."
                )
                lr_h1 = 1.45 if (len(ev_uids) >= 2 and not is_benign_label) else 0.85
                lr_h2 = 1.3 if not ev_uids or is_benign_label else 0.85
                lr_h3 = 1.15 if dst_port in (22, 3389, 53) else 0.95
            else:
                red_claim = f"Sustained {severity.upper()} anomaly profile warrants containment review on {dst_ip}."
                blue_claim = "Recommend bounded verification against asset allowlist before automated blocking."
                lr_h1 = 1.25 if severity in ("critical", "high") and not is_benign_label else 0.8
                lr_h2 = 1.2 if is_benign_label else 0.9
                lr_h3 = 1.05

            p_h1 *= lr_h1
            p_h2 *= lr_h2
            p_h3 *= lr_h3
            post = _norm(p_h1, p_h2, p_h3)
            p_h1, p_h2, p_h3 = post["H1_malicious"], post["H2_benign_surge"], post["H3_config_anomaly"]

            transcript.append({
                "round": r,
                "red_team_argument": red_claim,
                "blue_team_rebuttal": blue_claim,
                "cited_evidence": ev_uids[:4],
                "posterior": post,
            })

        final = transcript[-1]["posterior"]
        winner = max(final, key=final.get)
        return {
            "rounds": len(transcript),
            "final_posteriors": final,
            "adjudicated_winner": winner,
            "confidence_margin": round(max(final.values()) - sorted(final.values())[-2], 4),
            "transcript": transcript,
        }
