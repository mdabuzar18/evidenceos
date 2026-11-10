"""Append-only evidence custody and human-review history for EVIDENCEOS."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.entities import (
    AnalystReviewAction,
    EvidenceArtifact,
    EvidenceRecord,
    Investigation,
    InvestigationAuditEvent,
)


REVIEW_VERDICTS = {"confirmed_incident", "false_positive", "unresolved", "dismissed"}
CUSTODY_ACTIONS = {"received", "transferred", "examined", "exported", "integrity_verified"}


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _event_hash(event_fields: dict[str, Any]) -> str:
    return "sha256-" + hashlib.sha256(_json_bytes(event_fields)).hexdigest()


def _time_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


class AuditService:
    """Records a per-investigation hash chain and never edits an existing entry."""

    @staticmethod
    def append_event(
        db: Session,
        *,
        investigation_id: str,
        event_type: str,
        subject_type: str,
        subject_id: str,
        actor: str,
        payload: dict[str, Any],
    ) -> InvestigationAuditEvent:
        investigation = (
            db.query(Investigation)
            .filter(Investigation.id == investigation_id)
            .with_for_update()
            .first()
        )
        if not investigation:
            raise ValueError("Investigation was not found.")
        actor = (actor or "").strip()
        if not actor or len(actor) > 128:
            raise ValueError("A non-empty actor label of at most 128 characters is required.")
        if len(_json_bytes(payload)) > 32768:
            raise ValueError("Audit event payload exceeds the 32 KiB limit.")

        previous = (
            db.query(InvestigationAuditEvent)
            .filter(InvestigationAuditEvent.investigation_id == investigation_id)
            .order_by(InvestigationAuditEvent.sequence.desc())
            .with_for_update()
            .first()
        )
        now = datetime.now(timezone.utc)
        event_id = str(uuid.uuid4())
        sequence = (previous.sequence + 1) if previous else 1
        previous_hash = previous.event_hash if previous else None
        payload_json = _json_bytes(payload).decode("utf-8")
        fields = {
            "id": event_id,
            "investigation_id": investigation_id,
            "sequence": sequence,
            "event_type": event_type,
            "subject_type": subject_type,
            "subject_id": subject_id,
            "actor": actor,
            "occurred_at": _time_iso(now),
            "payload": payload,
            "previous_event_hash": previous_hash,
        }
        entry = InvestigationAuditEvent(
            id=event_id,
            investigation_id=investigation_id,
            sequence=sequence,
            event_type=event_type,
            subject_type=subject_type,
            subject_id=subject_id,
            actor=actor,
            occurred_at=now,
            payload_json=payload_json,
            previous_event_hash=previous_hash,
            event_hash=_event_hash(fields),
        )
        db.add(entry)
        db.flush()
        return entry

    @staticmethod
    def register_evidence_record(
        db: Session,
        *,
        investigation_id: str,
        evidence_uid: str,
        actor: str,
    ) -> EvidenceArtifact:
        record = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.investigation_id == investigation_id,
                EvidenceRecord.evidence_uid == evidence_uid,
            )
            .first()
        )
        if not record:
            raise ValueError("Evidence record was not found in this investigation.")
        serialized = (record.original_record_json or "{}").encode("utf-8")
        if len(serialized) > 1024 * 1024:
            raise ValueError("Serialized evidence record exceeds the 1 MiB custody snapshot limit.")
        digest = hashlib.sha256(serialized).hexdigest()
        artifact = (
            db.query(EvidenceArtifact)
            .filter(EvidenceArtifact.evidence_record_id == record.id)
            .first()
        )
        if artifact:
            if artifact.sha256 != digest or artifact.byte_size != len(serialized):
                raise ValueError("Stored evidence representation differs from its registered artifact digest.")
            return artifact

        artifact = EvidenceArtifact(
            id=str(uuid.uuid4()),
            investigation_id=investigation_id,
            evidence_record_id=record.id,
            evidence_uid=record.evidence_uid,
            artifact_type="serialized_evidence_record",
            sha256=digest,
            byte_size=len(serialized),
            payload_snapshot_json=serialized.decode("utf-8"),
            source_dataset_id=record.source_dataset_id,
            source_row_id=record.source_row_id,
            media_type="application/json",
        )
        db.add(artifact)
        db.flush()
        AuditService.append_event(
            db,
            investigation_id=investigation_id,
            event_type="evidence_registered",
            subject_type="evidence_artifact",
            subject_id=artifact.id,
            actor=actor,
            payload={
                "evidence_uid": evidence_uid,
                "sha256": digest,
                "byte_size": len(serialized),
                "representation": "database-stored original_record_json bytes",
            },
        )
        return artifact

    @staticmethod
    def record_custody_action(
        db: Session,
        *,
        investigation_id: str,
        evidence_uid: str,
        action: str,
        actor: str,
        details: Optional[dict[str, Any]] = None,
    ) -> tuple[EvidenceArtifact, InvestigationAuditEvent]:
        if action not in CUSTODY_ACTIONS:
            raise ValueError(f"Unsupported custody action '{action}'.")
        artifact = AuditService.register_evidence_record(
            db, investigation_id=investigation_id, evidence_uid=evidence_uid, actor=actor
        )
        event = AuditService.append_event(
            db,
            investigation_id=investigation_id,
            event_type=f"custody_{action}",
            subject_type="evidence_artifact",
            subject_id=artifact.id,
            actor=actor,
            payload={"evidence_uid": evidence_uid, "sha256": artifact.sha256, "details": details or {}},
        )
        return artifact, event

    @staticmethod
    def record_review_action(
        db: Session,
        *,
        investigation_id: str,
        verdict: str,
        actor: str,
        notes: Optional[str] = None,
    ) -> AnalystReviewAction:
        if verdict not in REVIEW_VERDICTS:
            raise ValueError("Unsupported analyst review verdict.")
        if notes is not None and len(notes) > 10000:
            raise ValueError("Review notes must be 10,000 characters or fewer.")
        investigation = (
            db.query(Investigation)
            .filter(Investigation.id == investigation_id)
            .with_for_update()
            .first()
        )
        if not investigation:
            raise ValueError("Investigation was not found.")
        previous_verdict = investigation.human_review_status
        event = AuditService.append_event(
            db,
            investigation_id=investigation_id,
            event_type="analyst_review_decision",
            subject_type="investigation",
            subject_id=investigation_id,
            actor=actor,
            payload={"previous_verdict": previous_verdict, "verdict": verdict, "notes": notes},
        )
        action = AnalystReviewAction(
            id=str(uuid.uuid4()),
            investigation_id=investigation_id,
            audit_event_id=event.id,
            previous_verdict=previous_verdict,
            verdict=verdict,
            notes=notes,
            created_at=event.occurred_at,
        )
        db.add(action)
        investigation.human_review_status = verdict
        investigation.human_reviewer_notes = notes
        investigation.reviewed_at = event.occurred_at
        investigation.updated_at = event.occurred_at
        db.flush()
        return action

    @staticmethod
    def verify_chain(db: Session, investigation_id: str) -> tuple[bool, list[str]]:
        events = (
            db.query(InvestigationAuditEvent)
            .filter(InvestigationAuditEvent.investigation_id == investigation_id)
            .order_by(InvestigationAuditEvent.sequence.asc())
            .all()
        )
        errors: list[str] = []
        previous_hash: Optional[str] = None
        for expected_sequence, event in enumerate(events, start=1):
            if event.sequence != expected_sequence:
                errors.append(f"Sequence gap at audit entry {event.id}.")
            if event.previous_event_hash != previous_hash:
                errors.append(f"Previous hash mismatch at audit entry {event.id}.")
            try:
                payload = json.loads(event.payload_json)
                fields = {
                    "id": event.id,
                    "investigation_id": event.investigation_id,
                    "sequence": event.sequence,
                    "event_type": event.event_type,
                    "subject_type": event.subject_type,
                    "subject_id": event.subject_id,
                    "actor": event.actor,
                    "occurred_at": _time_iso(event.occurred_at),
                    "payload": payload,
                    "previous_event_hash": event.previous_event_hash,
                }
                if _event_hash(fields) != event.event_hash:
                    errors.append(f"Digest mismatch at audit entry {event.id}.")
            except (TypeError, ValueError, json.JSONDecodeError):
                errors.append(f"Malformed audit payload at entry {event.id}.")
            previous_hash = event.event_hash
        actions = (
            db.query(AnalystReviewAction)
            .filter(AnalystReviewAction.investigation_id == investigation_id)
            .all()
        )
        for action in actions:
            event = next((item for item in events if item.id == action.audit_event_id), None)
            if not event:
                errors.append(f"Missing audit event for analyst decision {action.id}.")
                continue
            try:
                payload = json.loads(event.payload_json)
                if not isinstance(payload, dict):
                    errors.append(f"Malformed linked audit event for review action {action.id}.")
                    continue
                if (
                    event.event_type != "analyst_review_decision"
                    or payload.get("verdict") != action.verdict
                    or payload.get("previous_verdict") != action.previous_verdict
                    or payload.get("notes") != action.notes
                ):
                    errors.append(f"Analyst decision mismatch at review action {action.id}.")
            except (TypeError, ValueError, json.JSONDecodeError):
                errors.append(f"Malformed linked audit event for review action {action.id}.")
        return not errors, errors

    @staticmethod
    def list_review_actions(db: Session, investigation_id: str) -> list[AnalystReviewAction]:
        return (
            db.query(AnalystReviewAction)
            .filter(AnalystReviewAction.investigation_id == investigation_id)
            .order_by(AnalystReviewAction.created_at.desc())
            .all()
        )

    @staticmethod
    def list_custody_events(db: Session, investigation_id: str, artifact_id: str) -> list[InvestigationAuditEvent]:
        return (
            db.query(InvestigationAuditEvent)
            .filter(
                InvestigationAuditEvent.investigation_id == investigation_id,
                InvestigationAuditEvent.subject_type == "evidence_artifact",
                InvestigationAuditEvent.subject_id == artifact_id,
            )
            .order_by(InvestigationAuditEvent.sequence.asc())
            .all()
        )
