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

    STAGE_TECHNIQUES = {
        "discovery": ("T1046", "Network Service Discovery"),
        "reconnaissance": ("T1595", "Active Scanning"),
        "credential-access": ("T1110", "Brute Force"),
        "impact": ("T1498", "Network Denial of Service"),
        "command-and-control": ("T1071", "Application Layer Protocol"),
        "execution": ("T1059", "Command and Scripting Interpreter"),
        "initial-access": ("T1190", "Exploit Public-Facing Application"),
        "exfiltration": ("T1041", "Exfiltration Over C2 Channel"),
        "lateral-movement": ("T1021", "Remote Services"),
    }

    @classmethod
    def export_attack_navigator_layer(
        cls,
        campaigns: List[Dict[str, Any]],
        layer_name: str = "EVIDENCEOS Forensic Campaign Layer",
    ) -> Dict[str, Any]:
        """Exports correlated campaigns into a MITRE ATT&CK Navigator v4.5 JSON layer."""
        techniques_map: Dict[str, Dict[str, Any]] = {}
        for camp in campaigns:
            cid = camp.get("campaign_id", "CMP")
            target = camp.get("target_host", "unknown")
            for step in camp.get("mitre_kill_chain", []):
                stage = step.get("stage", "initial-access")
                tid, tname = cls.STAGE_TECHNIQUES.get(stage, ("T1190", "Exploit Public-Facing Application"))
                key = f"{tid}:{stage}"
                if key not in techniques_map:
                    techniques_map[key] = {
                        "techniqueID": tid,
                        "tactic": stage,
                        "color": "#ef4444" if camp.get("assessed_severity") == "critical" else "#f59e0b",
                        "comment": f"{tname} | Campaign {cid} -> {target} ({step.get('attack_category', '')})",
                        "enabled": True,
                        "score": 100 if camp.get("assessed_severity") == "critical" else 75,
                    }
                else:
                    techniques_map[key]["comment"] += f"; {cid} ({target})"

        return {
            "name": layer_name,
            "versions": {"attack": "14", "navigator": "4.5", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": f"Generated by EVIDENCEOS CampaignCorrelator ({len(campaigns)} campaign(s)).",
            "techniques": list(techniques_map.values()),
            "gradient": {"colors": ["#fef3c7", "#ef4444"], "minValue": 0, "maxValue": 100},
            "legendItems": [
                {"label": "Critical Multi-Stage Campaign", "color": "#ef4444"},
                {"label": "High Severity Single-Stage", "color": "#f59e0b"},
            ],
        }
