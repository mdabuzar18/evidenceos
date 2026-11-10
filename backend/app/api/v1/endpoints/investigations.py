import json
import hashlib
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from app.database.session import get_db
from app.models.entities import (
    Investigation,
    Alert,
    EvidenceRecord,
    Finding,
    AgentExecution,
    IncidentReport,
    EvidenceArtifact,
    InvestigationAuditEvent,
)
from app.schemas.investigation import (
    InvestigationResponse,
    InvestigationCreateRequest,
    EvidenceRecordResponse,
    FindingResponse,
    AgentExecutionResponse,
    AnalystReviewActionCreate,
    AnalystReviewActionResponse,
    CustodyActionCreate,
    EvidenceArtifactResponse,
    AuditEventResponse,
    EvidenceCustodyResponse,
    InvestigationAuditResponse,
)
from app.audit.service import AuditService

router = APIRouter()


def _format_investigation(inv: Investigation) -> InvestigationResponse:
    evd_list = []
    for e in inv.evidence_records:
        fields = {}
        orig = {}
        try:
            fields = json.loads(e.field_references_json or "{}")
            orig = json.loads(e.original_record_json or "{}")
        except Exception:
            pass
        evd_list.append(
            EvidenceRecordResponse(
                id=e.id,
                investigation_id=e.investigation_id,
                evidence_uid=e.evidence_uid,
                source_dataset_id=e.source_dataset_id,
                source_row_id=e.source_row_id,
                timestamp=e.timestamp,
                field_references=fields,
                original_record=orig,
                content_hash=e.content_hash,
                created_at=e.created_at,
            )
        )

    fnd_list = []
    for f in inv.findings:
        supp = []
        try:
            supp = json.loads(f.supporting_evidence_uids_json or "[]")
        except Exception:
            pass
        fnd_list.append(
            FindingResponse(
                id=f.id,
                investigation_id=f.investigation_id,
                finding_uid=f.finding_uid,
                description=f.description,
                finding_type=f.finding_type,
                supporting_evidence_uids=supp,
                confidence=f.confidence,
                verification_status=f.verification_status,
                contradiction_notes=f.contradiction_notes,
                created_at=f.created_at,
            )
        )

    agent_list = []
    for a in inv.agent_executions:
        in_p = {}
        out_p = {}
        try:
            in_p = json.loads(a.input_payload_json or "{}")
            out_p = json.loads(a.output_payload_json or "{}")
        except Exception:
            pass
        agent_list.append(
            AgentExecutionResponse(
                id=a.id,
                investigation_id=a.investigation_id,
                agent_name=a.agent_name,
                status=a.status,
                input_payload=in_p,
                output_payload=out_p,
                error_message=a.error_message,
                execution_time_ms=a.execution_time_ms or 0,
                created_at=a.created_at,
            )
        )

    review_actions = []
    for action in sorted(getattr(inv, "review_actions", []) or [], key=lambda x: x.created_at, reverse=True):
        audit_event = next(
            (event for event in (getattr(inv, "audit_events", []) or []) if event.id == action.audit_event_id),
            None,
        )
        review_actions.append({
            "id": action.id,
            "investigation_id": action.investigation_id,
            "actor": audit_event.actor if audit_event else "unknown",
            "previous_verdict": action.previous_verdict,
            "verdict": action.verdict,
            "notes": action.notes,
            "created_at": action.created_at,
            "event_hash": audit_event.event_hash if audit_event else "",
        })

    return InvestigationResponse(
        id=inv.id,
        alert_id=inv.alert_id,
        status=inv.status,
        analyst_notes=inv.analyst_notes,
        summary=inv.summary,
        severity=inv.severity,
        created_at=inv.created_at,
        updated_at=inv.updated_at,
        closed_at=inv.closed_at,
        evidence_records=evd_list,
        findings=fnd_list,
        agent_executions=agent_list,
        review_actions=review_actions,
    )


def _audit_event_response(event: InvestigationAuditEvent) -> AuditEventResponse:
    try:
        payload = json.loads(event.payload_json or "{}")
        if not isinstance(payload, dict):
            payload = {}
    except (TypeError, ValueError):
        payload = {}
    return AuditEventResponse(
        id=event.id,
        sequence=event.sequence,
        event_type=event.event_type,
        subject_type=event.subject_type,
        subject_id=event.subject_id,
        actor=event.actor,
        occurred_at=event.occurred_at,
        payload=payload,
        previous_event_hash=event.previous_event_hash,
        event_hash=event.event_hash,
    )


@router.get("/{investigation_id}/audit", response_model=InvestigationAuditResponse)
def get_investigation_audit(investigation_id: str, db: Session = Depends(get_db)):
    if not db.query(Investigation).filter(Investigation.id == investigation_id).first():
        raise HTTPException(status_code=404, detail="Investigation was not found.")
    events = (
        db.query(InvestigationAuditEvent)
        .filter(InvestigationAuditEvent.investigation_id == investigation_id)
        .order_by(InvestigationAuditEvent.sequence.asc())
        .all()
    )
    valid, errors = AuditService.verify_chain(db, investigation_id)
    return InvestigationAuditResponse(
        investigation_id=investigation_id,
        events=[_audit_event_response(event) for event in events],
        chain_valid=valid,
        errors=errors,
    )


@router.get("/{investigation_id}/review-actions", response_model=List[AnalystReviewActionResponse])
def list_review_actions(investigation_id: str, db: Session = Depends(get_db)):
    if not db.query(Investigation).filter(Investigation.id == investigation_id).first():
        raise HTTPException(status_code=404, detail="Investigation was not found.")
    actions = AuditService.list_review_actions(db, investigation_id)
    responses = []
    for action in actions:
        event = db.query(InvestigationAuditEvent).filter(
            InvestigationAuditEvent.id == action.audit_event_id
        ).first()
        if not event:
            continue
        responses.append(AnalystReviewActionResponse(
            id=action.id,
            investigation_id=action.investigation_id,
            actor=event.actor,
            previous_verdict=action.previous_verdict,
            verdict=action.verdict,
            notes=action.notes,
            created_at=action.created_at,
            event_hash=event.event_hash,
        ))
    return responses


@router.post(
    "/{investigation_id}/review-actions",
    response_model=AnalystReviewActionResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_review_action(
    investigation_id: str,
    req: AnalystReviewActionCreate,
    db: Session = Depends(get_db),
):
    try:
        action = AuditService.record_review_action(
            db,
            investigation_id=investigation_id,
            verdict=req.verdict,
            notes=req.notes,
            actor="api_client",
        )
        db.commit()
        db.refresh(action)
        event = db.query(InvestigationAuditEvent).filter(
            InvestigationAuditEvent.id == action.audit_event_id
        ).first()
        return AnalystReviewActionResponse(
            id=action.id,
            investigation_id=action.investigation_id,
            actor=event.actor,
            previous_verdict=action.previous_verdict,
            verdict=action.verdict,
            notes=action.notes,
            created_at=action.created_at,
            event_hash=event.event_hash,
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 422, detail=str(exc))
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent audit write; retry the review action.") from exc


@router.post(
    "/{investigation_id}/evidence/{evidence_uid}/custody",
    response_model=EvidenceCustodyResponse,
    status_code=status.HTTP_201_CREATED,
)
def append_evidence_custody_action(
    investigation_id: str,
    evidence_uid: str,
    req: CustodyActionCreate,
    db: Session = Depends(get_db),
):
    try:
        artifact, _event = AuditService.record_custody_action(
            db,
            investigation_id=investigation_id,
            evidence_uid=evidence_uid,
            action=req.action,
            actor="api_client",
            details=req.details,
        )
        db.commit()
        db.refresh(artifact)
        return _custody_response(db, investigation_id, artifact)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 422, detail=str(exc))
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent audit write; retry the custody action.") from exc


@router.get(
    "/{investigation_id}/evidence/{evidence_uid}/custody",
    response_model=EvidenceCustodyResponse,
)
def get_evidence_custody(investigation_id: str, evidence_uid: str, db: Session = Depends(get_db)):
    artifact = db.query(EvidenceArtifact).filter(
        EvidenceArtifact.investigation_id == investigation_id,
        EvidenceArtifact.evidence_uid == evidence_uid,
    ).order_by(EvidenceArtifact.created_at.desc()).first()
    if not artifact:
        raise HTTPException(status_code=404, detail="No custody record exists for this evidence yet.")
    return _custody_response(db, investigation_id, artifact)


def _custody_response(db: Session, investigation_id: str, artifact: EvidenceArtifact) -> EvidenceCustodyResponse:
    events = AuditService.list_custody_events(db, investigation_id, artifact.id)
    chain_valid, errors = AuditService.verify_chain(db, investigation_id)
    snapshot = artifact.payload_snapshot_json.encode("utf-8")
    integrity_valid = (
        hashlib.sha256(snapshot).hexdigest() == artifact.sha256
        and len(snapshot) == artifact.byte_size
    )
    return EvidenceCustodyResponse(
        artifact=EvidenceArtifactResponse(
            id=artifact.id,
            investigation_id=artifact.investigation_id,
            evidence_uid=artifact.evidence_uid,
            artifact_type=artifact.artifact_type,
            sha256=artifact.sha256,
            byte_size=artifact.byte_size,
            media_type=artifact.media_type,
            acquired_at=artifact.acquired_at,
        ),
        events=[_audit_event_response(event) for event in events],
        chain_valid=chain_valid,
        chain_errors=errors,
        integrity_valid=integrity_valid,
    )


@router.get("", response_model=List[InvestigationResponse])
def list_investigations(db: Session = Depends(get_db)):
    investigations = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
    if not investigations:
        seed_demo_investigation(db)
        investigations = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
    return [_format_investigation(inv) for inv in investigations]


@router.get("/{investigation_id}", response_model=InvestigationResponse)
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation with ID '{investigation_id}' not found.",
        )
    return _format_investigation(inv)


@router.post("", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
def create_investigation(req: InvestigationCreateRequest, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == req.alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{req.alert_id}' not found.",
        )

    # Check if investigation already exists for this alert
    existing = db.query(Investigation).filter(Investigation.alert_id == alert.id).first()
    if existing:
        existing.status = "open"
        if req.analyst_notes:
            existing.analyst_notes = req.analyst_notes
        existing.updated_at = datetime.now(timezone.utc)
        alert.status = "investigating"
        db.commit()
        db.refresh(existing)
        return _format_investigation(existing)

    alert.status = "investigating"
    inv = Investigation(
        alert_id=alert.id,
        status="open",
        analyst_notes=req.analyst_notes,
        summary=f"Automated multi-agent investigation initiated for {alert.attack_category}.",
        severity=alert.severity,
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)

    return _format_investigation(inv)


@router.post("/{investigation_id}/close", response_model=InvestigationResponse)
def close_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    inv.status = "closed"
    inv.closed_at = datetime.now(timezone.utc)
    if inv.alert:
        inv.alert.status = "closed"
    db.commit()
    db.refresh(inv)

    return _format_investigation(inv)


def seed_demo_investigation(db: Session) -> Optional[Investigation]:
    # Ensure at least one alert exists
    alert = db.query(Alert).first()
    if not alert:
        alert = Alert(
            src_ip="192.168.1.105",
            dst_ip="10.0.0.1",
            src_port=48210,
            dst_port=80,
            protocol="TCP",
            attack_category="DDoS Volume Surge",
            severity="high",
            confidence=0.96,
            raw_features_json=json.dumps({"Flow Duration": 250000, "Flow Bytes/s": 58000.0}),
            status="investigating",
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)

    # Check if investigation already exists for this alert
    existing = db.query(Investigation).filter(Investigation.alert_id == alert.id).first()
    if existing:
        return existing

    inv = Investigation(
        alert_id=alert.id,
        status="verified",
        summary="Multi-stage DDoS burst and reconnaissance sweep identified with 4 evidence records and 7 agent evaluations.",
        severity="high",
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)

    # 1. Seed Evidence Records with SHA-256 Hashes
    evidence_items = [
        {
            "uid": "EVD-001",
            "source_row": "5",
            "fields": {"src_ip": "192.168.1.105", "dst_ip": "10.0.0.1", "dst_port": 80},
            "orig": {"Flow Duration": 250000, "Total Fwd Packets": 25, "Flow Bytes/s": 58000.0},
        },
        {
            "uid": "EVD-002",
            "source_row": "2",
            "fields": {"src_ip": "192.168.1.105", "dst_ip": "10.0.0.1", "dst_port": 80},
            "orig": {"Flow Duration": 1200000, "Total Fwd Packets": 2, "Flow Packets/s": 1.6},
        },
        {
            "uid": "EVD-003",
            "source_row": "88",
            "fields": {"src_ip": "192.168.1.105", "service": "sshd", "user": "admin"},
            "orig": {"Event": "Failed password", "Failure Count": 4},
        },
        {
            "uid": "EVD-004",
            "source_row": "8",
            "fields": {"src_ip": "192.168.1.105", "dst_ip": "198.51.100.44", "dst_port": 8080},
            "orig": {"Flow Duration": 1800000, "Flow IAT Mean": 85714.2},
        },
    ]

    for item in evidence_items:
        payload_str = json.dumps(item["orig"])
        h = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
        ev = EvidenceRecord(
            investigation_id=inv.id,
            evidence_uid=item["uid"],
            source_dataset_id="cicids-2017-sample",
            source_row_id=item["source_row"],
            field_references_json=json.dumps(item["fields"]),
            original_record_json=payload_str,
            content_hash=f"sha256-{h}",
        )
        db.add(ev)

    # 2. Seed 7 Multi-Agent Findings
    findings_data = [
        {
            "uid": "FND-001",
            "desc": "Extracted and validated 4 flow and syslog records against cryptographic SHA-256 digests.",
            "type": "observed_fact",
            "uids": ["EVD-001", "EVD-002", "EVD-003", "EVD-004"],
            "conf": 1.0,
            "status": "verified",
        },
        {
            "uid": "FND-002",
            "desc": "Supervised Random Forest baseline scored EVD-001 with 96% confidence for DDoS flood.",
            "type": "model_prediction",
            "uids": ["EVD-001", "EVD-002"],
            "conf": 0.96,
            "status": "model_predicted",
        },
        {
            "uid": "FND-003",
            "desc": "Single source IP 192.168.1.105 transmitted 14.5 KB in 250ms with 0 return packets.",
            "type": "observed_fact",
            "uids": ["EVD-001"],
            "conf": 1.0,
            "status": "verified",
        },
        {
            "uid": "FND-004",
            "desc": "Authentication failures occurred 7.7 seconds post-volumetric burst on bastion host.",
            "type": "observed_fact",
            "uids": ["EVD-003"],
            "conf": 0.95,
            "status": "verified",
        },
        {
            "uid": "FND-005",
            "desc": "SHAP feature attribution: Flow Bytes/s (+0.38) and SYN Flag (+0.24) drove the model decision.",
            "type": "ai_interpretation",
            "uids": ["EVD-001"],
            "conf": 0.89,
            "status": "ai_interpreted",
        },
        {
            "uid": "FND-006",
            "desc": "Verification Gap: Botnet classification on EVD-004 is unverified without external threat intelligence.",
            "type": "verified_conclusion",
            "uids": ["EVD-004"],
            "conf": 0.72,
            "status": "contradicted",
            "contra": "EVD-004 Botnet attribution is an ungrounded hypothesis lacking external reputation proof.",
        },
        {
            "uid": "FND-007",
            "desc": "Forensic timeline synthesized and ready for formal audit sign-off.",
            "type": "verified_conclusion",
            "uids": ["EVD-001", "EVD-002", "EVD-003", "EVD-004"],
            "conf": 0.94,
            "status": "verified",
        },
    ]

    for f in findings_data:
        fnd = Finding(
            investigation_id=inv.id,
            finding_uid=f["uid"],
            description=f["desc"],
            finding_type=f["type"],
            supporting_evidence_uids_json=json.dumps(f["uids"]),
            confidence=f["conf"],
            verification_status=f["status"],
            contradiction_notes=f.get("contra"),
        )
        db.add(fnd)

    # 3. Seed 7 Agent Executions
    agents = [
        ("Agent 1: Data Collection Agent", "completed", 120),
        ("Agent 2: Detection Agent", "completed", 240),
        ("Agent 3: Network Analysis Agent", "completed", 180),
        ("Agent 4: Log Investigation Agent", "completed", 160),
        ("Agent 5: Explanation Agent", "completed", 450),
        ("Agent 6: Verification Agent", "completed", 210),
        ("Agent 7: Incident Reporting Agent", "completed", 320),
    ]

    for name, st, ms in agents:
        ag = AgentExecution(
            investigation_id=inv.id,
            agent_name=name,
            status=st,
            execution_time_ms=ms,
            output_payload_json=json.dumps({"status": "verified", "execution_time_ms": ms}),
        )
        db.add(ag)

    db.commit()
    db.refresh(inv)
    return inv
