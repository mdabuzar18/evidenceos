"""Reconstruct observed and correlated investigation chronology without causal claims."""

from datetime import datetime, timezone

from app.models.entities import Alert, EvidenceLedgerEntry, Finding, Investigation


def _iso(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


class AttackTimelineService:
    """Build a query-time timeline from persisted alert, evidence, and finding rows."""

    @staticmethod
    def reconstruct(db, investigation_id):
        investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
        if not investigation:
            raise ValueError("Investigation was not found.")
        selected = db.query(Alert).filter(Alert.id == investigation.alert_id).first()
        if not selected:
            raise ValueError("The investigation's source alert was not found.")

        endpoints = {ip for ip in (selected.src_ip, selected.dst_ip) if ip}
        candidate_alerts = db.query(Alert).filter(
            (Alert.src_ip.in_(endpoints)) | (Alert.dst_ip.in_(endpoints))
        ).all() if endpoints else [selected]
        related = []
        for alert in candidate_alerts:
            if alert.id == selected.id:
                kind = "observed_event"
                basis = "Selected persisted alert."
            else:
                shared = sorted(endpoints & {ip for ip in (alert.src_ip, alert.dst_ip) if ip})
                kind = "correlated_event"
                basis = "Shares network endpoint(s): " + ", ".join(shared)
            related.append({
                "kind": kind,
                "record_id": alert.id,
                "event_uid": f"EVT-{alert.id[:8].upper()}",
                "occurred_at": _iso(alert.timestamp),
                "recorded_at": _iso(alert.created_at),
                "timestamp_missing": alert.timestamp is None,
                "classification": alert.attack_category or "Unclassified",
                "src_ip": alert.src_ip,
                "dst_ip": alert.dst_ip,
                "src_port": alert.src_port,
                "dst_port": alert.dst_port,
                "protocol": alert.protocol,
                "correlation_basis": basis,
                "evidence_refs": [f"EVT-{alert.id[:8].upper()}"],
                "causal_claim": False,
            })

        ledger = db.query(EvidenceLedgerEntry).filter(
            EvidenceLedgerEntry.investigation_id == investigation_id
        ).all()
        evidence_items = []
        for evidence in ledger:
            evidence_items.append({
                "kind": "evidence_retrieved",
                "record_id": evidence.id,
                "evidence_uid": evidence.evidence_uid,
                "occurred_at": _iso(evidence.timestamp),
                "recorded_at": _iso(evidence.created_at),
                "timestamp_missing": evidence.timestamp is None,
                "source": evidence.source_type,
                "observed_fact": evidence.observed_fact,
                "verification_status": evidence.verification_status,
                "provenance": evidence.provenance,
                "hypothesis_association": evidence.hypothesis_association,
                "evidence_refs": [evidence.evidence_uid],
                "causal_claim": False,
            })

        findings = db.query(Finding).filter(Finding.investigation_id == investigation_id).all()
        interpretations = []
        for finding in findings:
            try:
                import json
                evidence_refs = json.loads(finding.supporting_evidence_uids_json or "[]")
            except (TypeError, ValueError):
                evidence_refs = []
            interpretations.append({
                "kind": "analyst_interpretation" if finding.finding_type != "observed_fact" else "finding",
                "record_id": finding.id,
                "finding_uid": finding.finding_uid,
                "occurred_at": None,
                "recorded_at": _iso(finding.created_at),
                "timestamp_missing": True,
                "description": finding.description,
                "finding_type": finding.finding_type,
                "verification_status": finding.verification_status,
                "evidence_refs": evidence_refs if isinstance(evidence_refs, list) else [],
                "causal_claim": False,
            })

        items = related + evidence_items + interpretations
        items.sort(key=lambda item: (
            item["occurred_at"] is None,
            item["occurred_at"] or item["recorded_at"] or "",
            item["kind"],
            item["record_id"],
        ))
        return {
            "investigation_id": investigation_id,
            "anchor_event_uid": f"EVT-{selected.id[:8].upper()}",
            "items": items,
            "missing_temporal_information": [
                {"record_id": item["record_id"], "kind": item["kind"]}
                for item in items if item["timestamp_missing"]
            ],
            "causal_stages_inferred": False,
        }
