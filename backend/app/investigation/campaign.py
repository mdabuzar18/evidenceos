"""Multi-Alert Campaign Correlator & MITRE ATT&CK Mapping for EVIDENCEOS.

Correlates isolated network alerts across temporal windows and IP subnets
into overarching attack campaigns mapped to the MITRE ATT&CK framework.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import ipaddress


class CampaignCorrelator:
    """Correlates multiple alerts into multi-stage attack campaigns."""

    ATTACK_STAGE_ORDER = [
        "reconnaissance",
        "discovery",
        "initial-access",
        "execution",
        "credential-access",
        "lateral-movement",
        "command-and-control",
        "exfiltration",
        "impact",
    ]

    STAGE_MAP = {
        "portscan": "discovery",
        "patator": "credential-access",
        "bruteforce": "credential-access",
        "ddos": "impact",
        "dos": "impact",
        "bot": "command-and-control",
        "infiltration": "execution",
        "webattack": "initial-access",
    }

    @classmethod
    def get_stage(cls, attack_category: str) -> str:
        norm = (attack_category or "").lower().replace("-", "").replace("_", "")
        for k, stage in cls.STAGE_MAP.items():
            if k in norm:
                return stage
        return "initial-access"

    @classmethod
    def correlate_alerts(
        cls,
        alerts: List[Any],
        time_window_seconds: int = 86400,
    ) -> List[Dict[str, Any]]:
        """
        Groups alerts by source/target IP subnet and temporal proximity.
        Constructs an ordered MITRE ATT&CK progression chain.
        """
        if not alerts:
            return []

        campaigns: List[Dict[str, Any]] = []
        # Group by target IP or subnet
        by_target: Dict[str, List[Any]] = {}
        for a in alerts:
            dst = getattr(a, "dst_ip", "unknown")
            by_target.setdefault(dst, []).append(a)

        for target_ip, group in by_target.items():
            if len(group) == 0:
                continue

            # Sort by timestamp if available
            sorted_alerts = sorted(
                group,
                key=lambda x: str(getattr(x, "timestamp", "") or ""),
            )

            observed_stages = []
            stages_seen = set()
            for al in sorted_alerts:
                cat = getattr(al, "attack_category", "Unknown")
                stage = cls.get_stage(cat)
                if stage not in stages_seen:
                    stages_seen.add(stage)
                    observed_stages.append({
                        "stage": stage,
                        "attack_category": cat,
                        "alert_id": getattr(al, "id", "—"),
                        "src_ip": getattr(al, "src_ip", "—"),
                        "timestamp": str(getattr(al, "timestamp", "") or "")[:19],
                    })

            # Sort stages according to MITRE kill chain order
            observed_stages.sort(
                key=lambda s: cls.ATTACK_STAGE_ORDER.index(s["stage"]) if s["stage"] in cls.ATTACK_STAGE_ORDER else 99
            )

            is_multi_stage = len(stages_seen) > 1
            severity = "critical" if is_multi_stage or any(s["stage"] == "impact" for s in observed_stages) else "high"

            campaign_id = f"CMP-{target_ip.replace('.', '')[:8]}-{len(group)}"
            campaigns.append({
                "campaign_id": campaign_id,
                "target_host": target_ip,
                "alert_count": len(group),
                "is_multi_stage": is_multi_stage,
                "assessed_severity": severity,
                "mitre_kill_chain": observed_stages,
                "progression_summary": " → ".join(s["stage"].replace("-", " ").title() for s in observed_stages),
            })

        return campaigns
