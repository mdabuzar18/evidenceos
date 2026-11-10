"""STIX 2.1 Threat Intelligence Bundle Generator for EVIDENCEOS.

Generates OASIS STIX 2.1 compliant incident packages incorporating:
- Report SDO (Structured Data Object)
- Attack Pattern SDO (MITRE ATT&CK mapping)
- Observed Data SDO (5-tuple network observables)
- Indicator SDO (Detection signature & heuristics)
- Identity SDO (SOC Operations / Forensic Examiner)
- Sighting SRO (Relationship object linking alert to attack pattern)
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# MITRE ATT&CK Mapping for Common Intrusion Detection Classes
MITRE_ATTACK_MAP = {
    "ddos": {
        "name": "Network Denial of Service",
        "external_id": "T1499",
        "description": "Adversary volumetric exhaustion attack targeting service availability.",
        "kill_chain_phase": "impact",
    },
    "dos": {
        "name": "Endpoint Denial of Service",
        "external_id": "T1498",
        "description": "Denial of service directed against host resource limits.",
        "kill_chain_phase": "impact",
    },
    "portscan": {
        "name": "Network Service Discovery",
        "external_id": "T1046",
        "description": "Adversary enumeration of active ports and listener services.",
        "kill_chain_phase": "discovery",
    },
    "patator": {
        "name": "Brute Force Authentication",
        "external_id": "T1110",
        "description": "Iterative credential probing targeting SSH/FTP authentication.",
        "kill_chain_phase": "credential-access",
    },
    "bruteforce": {
        "name": "Brute Force",
        "external_id": "T1110",
        "description": "Systematic brute force attack against authentication endpoints.",
        "kill_chain_phase": "credential-access",
    },
    "bot": {
        "name": "Command and Control Protocol",
        "external_id": "T1071",
        "description": "Botnet automated beaconing and remote control communication.",
        "kill_chain_phase": "command-and-control",
    },
    "infiltration": {
        "name": "Exploitation for Client Execution",
        "external_id": "T1203",
        "description": "Targeted vulnerability exploit for code execution.",
        "kill_chain_phase": "execution",
    },
    "webattack": {
        "name": "Exploit Public-Facing Application",
        "external_id": "T1190",
        "description": "Web vulnerability exploitation (SQLi / XSS / Infiltration).",
        "kill_chain_phase": "initial-access",
    },
}


def _resolve_mitre(attack_category: str) -> Dict[str, str]:
    normalized = (attack_category or "").lower().replace("-", "").replace("_", "")
    for key, data in MITRE_ATTACK_MAP.items():
        if key in normalized:
            return data
    return {
        "name": "Exploit Public-Facing Application",
        "external_id": "T1190",
        "description": f"Anomalous network activity classified as {attack_category}.",
        "kill_chain_phase": "initial-access",
    }


def generate_stix21_bundle(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """Generates an OASIS STIX 2.1 compliant bundle from an EVIDENCEOS incident dossier."""
    case_uid = report_data.get("case_id", "CASE-UNKNOWN")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    published_iso = report_data.get("generated_at", now_iso)
    if len(published_iso) == 19:
        published_iso = f"{published_iso}.000Z"

    alert = report_data.get("alert", {})
    src_ip = alert.get("src_ip", "127.0.0.1")
    dst_ip = alert.get("dst_ip", "127.0.0.1")
    src_port = alert.get("src_port", 0)
    dst_port = alert.get("dst_port", 80)
    proto = str(alert.get("protocol", "tcp")).lower()
    attack_cat = alert.get("attack_category", "Network Anomaly")

    mitre_info = _resolve_mitre(attack_cat)

    # 1. Identity SDO (The SOC reporting authority)
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'evidenceos.soc.internal')}"
    analyst_name = report_data.get("analyst", "SOC Tier 3 Lead Examiner")
    identity_sdo = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": published_iso,
        "modified": published_iso,
        "name": f"EVIDENCEOS Forensic Operations — {analyst_name}",
        "identity_class": "organization",
        "sectors": ["defense", "technology"],
        "description": "Autonomous multi-agent intrusion detection and forensic evidence preservation bureau.",
    }

    # 2. Attack Pattern SDO
    attack_pattern_id = f"attack-pattern--{uuid.uuid4()}"
    attack_pattern_sdo = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": attack_pattern_id,
        "created": published_iso,
        "modified": published_iso,
        "name": mitre_info["name"],
        "description": mitre_info["description"],
        "kill_chain_phases": [
            {
                "kill_chain_name": "mitre-attack",
                "phase_name": mitre_info["kill_chain_phase"],
            }
        ],
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": mitre_info["external_id"],
                "url": f"https://attack.mitre.org/techniques/{mitre_info['external_id']}/",
            }
        ],
    }

    # 3. Indicator SDO
    indicator_id = f"indicator--{uuid.uuid4()}"
    pattern_expr = f"[network-traffic:src_ref.value = '{src_ip}' AND network-traffic:dst_port = {dst_port}]"
    indicator_sdo = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": published_iso,
        "modified": published_iso,
        "name": f"Detection Rule: {attack_cat} Indicator",
        "description": f"Statistical anomaly prior and flow telemetry signature associated with {case_uid}.",
        "indicator_types": ["anomalous-activity", "malicious-activity"],
        "pattern": pattern_expr,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": published_iso,
    }

    # 4. Observed Data SDO
    observed_data_id = f"observed-data--{uuid.uuid4()}"
    observed_data_sdo = {
        "type": "observed-data",
        "spec_version": "2.1",
        "id": observed_data_id,
        "created": published_iso,
        "modified": published_iso,
        "first_observed": published_iso,
        "last_observed": published_iso,
        "number_observed": 1,
        "objects": {
            "0": {
                "type": "ipv4-addr",
                "value": src_ip,
            },
            "1": {
                "type": "ipv4-addr",
                "value": dst_ip,
            },
            "2": {
                "type": "network-traffic",
                "src_ref": "0",
                "dst_ref": "1",
                "src_port": src_port,
                "dst_port": dst_port,
                "protocols": [proto],
            },
        },
    }

    # 5. Sighting SRO
    sighting_id = f"sighting--{uuid.uuid4()}"
    sighting_sro = {
        "type": "sighting",
        "spec_version": "2.1",
        "id": sighting_id,
        "created": published_iso,
        "modified": published_iso,
        "first_seen": published_iso,
        "last_seen": published_iso,
        "count": 1,
        "sighting_of_ref": indicator_id,
        "where_sighted_refs": [identity_id],
        "summary": f"Alert sighting for {attack_cat} during multi-agent forensic investigation.",
    }

    # 6. Report SDO
    object_refs = [
        identity_id,
        attack_pattern_id,
        indicator_id,
        observed_data_id,
        sighting_id,
    ]

    report_id = f"report--{uuid.uuid4()}"
    report_sdo = {
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": published_iso,
        "modified": published_iso,
        "name": report_data.get("title", f"Forensic Dossier — {case_uid}"),
        "description": report_data.get("summary", ""),
        "report_types": ["threat-report", "incident-investigation"],
        "published": published_iso,
        "object_refs": object_refs,
        "labels": [
            report_data.get("provenance_type", "benchmark_synthetic"),
            report_data.get("severity", "medium").lower(),
            attack_cat.lower(),
        ],
        "custom_properties": {
            "x_evidenceos_case_uid": case_uid,
            "x_evidenceos_model": report_data.get("model_version", {}).get("name", "Random Forest IDS"),
            "x_evidenceos_dataset": report_data.get("dataset_source", "CICIDS2017"),
            "x_evidenceos_verified_findings": report_data.get("verification_audit", {}).get("verified_findings_count", 0),
        },
    }

    # 7. Package Bundle
    bundle_id = f"bundle--{uuid.uuid4()}"
    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "objects": [
            identity_sdo,
            attack_pattern_sdo,
            indicator_sdo,
            observed_data_sdo,
            sighting_sro,
            report_sdo,
        ],
    }

    return bundle
