"""Automated Sigma / Suricata Rule & SOAR Containment Playbook Synthesizer."""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List


class DetectionRuleSynthesizer:
    """Compiles adjudicated forensic alerts into Sigma YAML, Suricata rules, and SOAR playbooks."""

    @staticmethod
    def synthesize(alert: Any, top_features: List[Dict[str, Any]] | None = None) -> Dict[str, Any]:
        uid = f"EVT-{str(getattr(alert, 'id', '00000000'))[:8].upper()}"
        src_ip = getattr(alert, "src_ip", "any") or "any"
        dst_ip = getattr(alert, "dst_ip", "any") or "any"
        dst_port = int(getattr(alert, "dst_port", 0) or 0)
        proto = (getattr(alert, "protocol", "tcp") or "tcp").lower()
        cat = getattr(alert, "attack_category", "Suspicious Network Flow") or "Suspicious Network Flow"
        sev = (getattr(alert, "severity", "high") or "high").lower()
        date_str = datetime.now(timezone.utc).strftime("%Y/%m/%d")

        feats = top_features or []
        feat_comments = "\n".join(
            f"        # SHAP feature: {f.get('feature', 'feature')} (impact={f.get('shap_value', 0):.4f})"
            for f in feats[:4]
        )

        sigma_yaml = (
            f"title: EVIDENCEOS - {cat} ({uid})\n"
            f"id: {getattr(alert, 'id', '00000000-0000-0000-0000-000000000000')}\n"
            f"status: experimental\n"
            f"description: Auto-synthesized from forensic investigation of {uid} ({src_ip} -> {dst_ip}:{dst_port}).\n"
            f"date: {date_str}\n"
            f"logsource:\n"
            f"    category: network_connection\n"
            f"    product: zeek\n"
            f"detection:\n"
            f"    selection:\n"
            f"        id.orig_h: '{src_ip}'\n"
            f"        id.resp_h: '{dst_ip}'\n"
            f"        id.resp_p: {dst_port}\n"
            f"        proto: '{proto}'\n"
            f"{feat_comments + chr(10) if feat_comments else ''}"
            f"    condition: selection\n"
            f"level: {sev if sev in ('critical', 'high', 'medium', 'low') else 'high'}\n"
        )

        suricata_proto = proto if proto in ("tcp", "udp", "icmp") else "ip"
        port_expr = str(dst_port) if dst_port > 0 else "any"
        sid = abs(hash(uid)) % 9000000 + 1000000
        suricata_rule = (
            f'alert {suricata_proto} {src_ip} any -> {dst_ip} {port_expr} '
            f'(msg:"EVIDENCEOS {cat} [{uid}]"; flow:to_server,established; '
            f'classtype:trojan-activity; sid:{sid}; rev:1;)'
        )

        playbook = {
            "playbook_id": f"PB-{uid}",
            "target_alert": uid,
            "severity": sev.upper(),
            "steps": [
                f"1. ISOLATE_SOURCE: Block ingress/egress from {src_ip} at perimeter firewall (iptables -A INPUT -s {src_ip} -j DROP).",
                f"2. PROTECT_TARGET: Audit active sessions and listening services on {dst_ip}:{dst_port} ({proto.upper()}).",
                f"3. HUNT_IOC: Query SIEM/Zeek logs for historical connections involving {src_ip} over the last 24h.",
                "4. DEPLOY_DETECTION: Load synthesized Sigma / Suricata signature into IDS staging.",
            ],
        }

        return {
            "sigma_yaml": sigma_yaml,
            "suricata_rule": suricata_rule,
            "soar_playbook": playbook,
            "soar_playbook_json": json.dumps(playbook, indent=2),
        }
