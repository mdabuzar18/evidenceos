import os
import json
import hashlib
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.models.entities import (
    Alert,
    Investigation,
    EvidenceRecord,
    Finding,
    AgentExecution,
    InvestigativeQuestion,
    HypothesisRecord,
    InvestigationPlanStep,
    EvidenceLedgerEntry,
    ExplanationReviewRecord,
    NetworkEntity,
    NetworkRelationship,
)
from app.investigation.models import (
    InvestigationEvent,
    InvestigationState,
    InvestigativeQuestionModel,
    HypothesisModel,
    PlanStepModel,
    EvidenceItemModel,
    EvaluationResultModel,
    ReviewResultModel,
)
from app.investigation.agents import (
    ContextualQuestionGenerator,
    HypothesisGenerator,
    InvestigationPlanner,
    EvidenceGatheringCoordinator,
    HypothesisEvaluator,
    InvestigationFlowController,
    ExplanationGenerator,
    ExplanationReviewer,
)


class EventCentricOrchestrator:
    """
    Coordinates the 10 distinct event-centric agents across bounded investigation loops.
    Persists structured questions, hypotheses, plans, evidence ledger items, and reviews
    into SQLite with strict referential and evidentiary integrity.
    """
    def __init__(self, max_rounds: int = 2):
        self.max_rounds = max_rounds
        self.question_generator = ContextualQuestionGenerator()
        self.hypothesis_generator = HypothesisGenerator()
        self.planner = InvestigationPlanner()
        self.coordinator = EvidenceGatheringCoordinator()
        self.evaluator = HypothesisEvaluator()
        self.flow_controller = InvestigationFlowController()
        self.explanation_generator = ExplanationGenerator()
        self.reviewer = ExplanationReviewer()

    @staticmethod
    def ensure_prototype_topology(db: Session) -> None:
        """
        Seeds basic local SQLite network entities if the prototype topology table is empty.
        Note: Documented prototype store, not an enterprise Neo4j graph.
        """
        try:
            count = db.query(NetworkEntity).count()
            if count == 0:
                e1 = NetworkEntity(
                    ip_address="10.0.0.1",
                    hostname="gateway-fw01.internal",
                    subnet="10.0.0.0/24",
                    device_role="perimeter_firewall",
                    os_info="Custom BSD Gateway",
                    criticality="high",
                )
                e2 = NetworkEntity(
                    ip_address="192.168.1.105",
                    hostname="ws-eng-105.internal",
                    subnet="192.168.1.0/24",
                    device_role="workstation",
                    os_info="Linux Ubuntu 22.04 LTS",
                    criticality="low",
                )
                e3 = NetworkEntity(
                    ip_address="172.16.0.5",
                    hostname="db-primary-srv.internal",
                    subnet="172.16.0.0/24",
                    device_role="database_server",
                    os_info="Enterprise Linux 9",
                    criticality="high",
                )
                db.add_all([e1, e2, e3])
                db.flush()
        except Exception:
            pass

    @classmethod
    def alert_to_event(cls, alert: Alert) -> InvestigationEvent:
        """
        Converts a database Alert into an InvestigationEvent.
        Explicitly distinguishes prediction from ground-truth.
        """
        raw = {}
        try:
            raw = json.loads(alert.raw_features_json or "{}")
        except Exception:
            raw = {}

        # Check if ground truth label is stored in raw features (e.g. from benchmark datasets)
        gt_label = raw.get("Label", raw.get("label", raw.get("attack_cat", None)))
        if gt_label and str(gt_label).strip() == "":
            gt_label = None

        return InvestigationEvent(
            event_id=f"EVT-{alert.id[:8]}",
            src_ip=alert.src_ip or "0.0.0.0",
            dst_ip=alert.dst_ip or "0.0.0.0",
            src_port=alert.src_port or 0,
            dst_port=alert.dst_port or 0,
            protocol=alert.protocol or "TCP",
            timestamp=str(alert.timestamp or datetime.now(timezone.utc).isoformat()),
            raw_features=raw,
            model_prediction=alert.attack_category or "Suspicious Traffic",
            model_confidence=alert.confidence or 0.85,
            ground_truth_label=str(gt_label) if gt_label else None,
            source_dataset=alert.source_dataset_id,
            source_row_index=alert.source_row_index,
        )

    def run_investigation(
        self,
        alert_id: str,
        db: Optional[Session] = None,
        max_rounds: Optional[int] = None,
    ) -> Tuple[InvestigationState, Dict[str, Any], Investigation]:
        """
        Executes the bounded multi-round Event-Centric Investigation.
        """
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            self.ensure_prototype_topology(db)

            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                raise ValueError(f"Alert '{alert_id}' not found.")

            event = self.alert_to_event(alert)
            rounds_limit = max_rounds or self.max_rounds

            # Idempotent investigation lookup / creation
            inv = db.query(Investigation).filter(Investigation.alert_id == alert.id).first()
            if not inv:
                inv = Investigation(
                    alert_id=alert.id,
                    status="analyzing",
                    summary=f"Event-centric investigation for {event.event_id} ({event.model_prediction}).",
                    severity=alert.severity,
                    rounds_count=1,
                    max_rounds=rounds_limit,
                )
                db.add(inv)
                db.flush()
            else:
                inv.status = "analyzing"
                inv.max_rounds = rounds_limit
                inv.updated_at = datetime.now(timezone.utc)
                db.flush()

            state = InvestigationState(
                event=event,
                investigation_id=inv.id,
                round_number=1,
                max_rounds=rounds_limit,
            )

            # ---------------------------------------------------------
            # ROUND 1: Contextual Questions -> Hypotheses -> Plan -> Gather -> Evaluate
            # ---------------------------------------------------------
            state.questions = self.question_generator.generate_questions(event, round_number=1)
            state.hypotheses = self.hypothesis_generator.generate_hypotheses(event)
            state.plan_steps = self.planner.plan_investigation(state.hypotheses, state.questions)

            new_evidence, updated_steps = self.coordinator.execute_plan(
                event=event,
                plan_steps=state.plan_steps,
                existing_ledger=state.evidence_ledger,
                db_session=db,
            )
            state.evidence_ledger.extend(new_evidence)
            state.plan_steps = updated_steps

            state.evaluations = self.evaluator.evaluate_hypotheses(
                hypotheses=state.hypotheses,
                evidence_ledger=state.evidence_ledger,
                event=event,
            )

            # ---------------------------------------------------------
            # BOUNDED LOOP: Flow Controller Evaluation
            # ---------------------------------------------------------
            should_continue, loop_reason = self.flow_controller.evaluate_loop_state(state)
            if should_continue:
                state.round_number += 1
                unresolved = [h for h in state.hypotheses if h.status == "UNRESOLVED"]
                
                # Round 2: Focused refinement queries
                round2_questions = self.question_generator.generate_questions(
                    event=event,
                    round_number=state.round_number,
                    unresolved_hypotheses=unresolved,
                )
                state.questions.extend(round2_questions)

                round2_steps = self.planner.plan_investigation(unresolved, round2_questions)
                state.plan_steps.extend(round2_steps)

                r2_evidence, r2_updated_steps = self.coordinator.execute_plan(
                    event=event,
                    plan_steps=round2_steps,
                    existing_ledger=state.evidence_ledger,
                    db_session=db,
                )
                state.evidence_ledger.extend(r2_evidence)

                # Re-evaluate
                state.evaluations = self.evaluator.evaluate_hypotheses(
                    hypotheses=state.hypotheses,
                    evidence_ledger=state.evidence_ledger,
                    event=event,
                )

                # Final loop termination check
                _, final_reason = self.flow_controller.evaluate_loop_state(state)
                state.termination_reason = final_reason
            else:
                state.termination_reason = loop_reason

            state.is_complete = True

            # ---------------------------------------------------------
            # EXPLANATION & REVIEW
            # ---------------------------------------------------------
            report_data = self.explanation_generator.generate_report(state)
            state.review = self.reviewer.review_report(report_data, state)

            # ---------------------------------------------------------
            # PERSISTENCE TO SQLITE
            # ---------------------------------------------------------
            self._persist_to_db(db, inv, alert, state, report_data, commit=close_session)

            return state, report_data, inv

        finally:
            if close_session:
                db.close()

    def _persist_to_db(
        self,
        db: Session,
        inv: Investigation,
        alert: Alert,
        state: InvestigationState,
        report_data: Dict[str, Any],
        commit: bool = True,
    ) -> None:
        """
        Saves structured event-centric entities and maintains backward compatibility.
        """
        # Update Investigation record
        inv.rounds_count = state.round_number
        inv.termination_reason = state.termination_reason
        inv.summary = report_data.get("summary", inv.summary)
        inv.status = "verified" if any(h.status == "SUPPORTED" for h in state.hypotheses) else "unresolved"
        inv.human_review_status = "pending_review"
        alert.status = "investigating"

        # 1. Clear previous event-centric records for this investigation
        db.query(InvestigativeQuestion).filter(InvestigativeQuestion.investigation_id == inv.id).delete()
        db.query(HypothesisRecord).filter(HypothesisRecord.investigation_id == inv.id).delete()
        db.query(InvestigationPlanStep).filter(InvestigationPlanStep.investigation_id == inv.id).delete()
        db.query(EvidenceLedgerEntry).filter(EvidenceLedgerEntry.investigation_id == inv.id).delete()
        db.query(ExplanationReviewRecord).filter(ExplanationReviewRecord.investigation_id == inv.id).delete()
        db.query(Finding).filter(Finding.investigation_id == inv.id).delete()
        db.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == inv.id).delete()

        # 2. Persist Questions
        for q in state.questions:
            q_rec = InvestigativeQuestion(
                investigation_id=inv.id,
                round_number=q.round_number,
                question_uid=q.question_uid,
                question_text=q.question_text,
                missing_info_type=q.missing_info_type,
                target_source=q.target_source,
                status=q.status,
                result_summary=q.result_summary,
            )
            db.add(q_rec)

        # 3. Persist Hypotheses
        for h in state.hypotheses:
            h_rec = HypothesisRecord(
                investigation_id=inv.id,
                hypothesis_uid=h.hypothesis_uid,
                category=h.category,
                statement=h.statement,
                rationale=h.rationale,
                status=h.status,
                evaluation_explanation=h.evaluation_explanation,
                supporting_evidence_uids_json=json.dumps(h.supporting_evidence_uids),
                contradicting_evidence_uids_json=json.dumps(h.contradicting_evidence_uids),
            )
            db.add(h_rec)

        # 4. Persist Plan Steps
        for s in state.plan_steps:
            s_rec = InvestigationPlanStep(
                investigation_id=inv.id,
                step_index=s.step_index,
                hypothesis_uid=s.hypothesis_uid,
                question_uid=s.question_uid,
                target_source=s.target_source,
                planned_action=s.planned_action,
                actual_result=s.actual_result,
                status=s.status,
            )
            db.add(s_rec)

        # 5. Persist Evidence Ledger Entries
        for e in state.evidence_ledger:
            e_rec = EvidenceLedgerEntry(
                investigation_id=inv.id,
                evidence_uid=e.evidence_uid,
                event_id=e.event_id,
                source_type=e.source_type,
                observed_fact=e.observed_fact,
                hypothesis_association=e.hypothesis_association,
                relation_type=e.relation_type,
                provenance=e.provenance,
                verification_status=e.verification_status,
                raw_payload_json=json.dumps(e.raw_payload),
                content_hash=e.content_hash,
            )
            db.add(e_rec)

            # Also maintain backward-compatible EvidenceRecord
            compat_ev = EvidenceRecord(
                investigation_id=inv.id,
                evidence_uid=e.evidence_uid,
                source_dataset_id=state.event.source_dataset or "local_alert_store",
                source_row_id=str(state.event.source_row_index or "0"),
                field_references_json=json.dumps({"src_ip": state.event.src_ip, "dst_ip": state.event.dst_ip, "port": state.event.dst_port}),
                original_record_json=json.dumps(e.raw_payload),
                content_hash=e.content_hash,
            )
            db.add(compat_ev)

        # 6. Persist Explanation Review Record
        if state.review:
            rev_rec = ExplanationReviewRecord(
                investigation_id=inv.id,
                reviewer_type=state.review.reviewer_type,
                attack_type_score=state.review.attack_type_score,
                entity_id_score=state.review.entity_id_score,
                completeness_score=state.review.completeness_score,
                unsupported_claims_flagged_json=json.dumps(state.review.unsupported_claims_flagged),
                limitations_noted=state.review.limitations_noted,
                human_verdict="pending",
                reviewer_notes=state.review.reviewer_notes,
            )
            db.add(rev_rec)

        # 7. Persist Backward-Compatible Findings for Overview & Legacy views
        for i, h in enumerate(state.hypotheses):
            f_rec = Finding(
                investigation_id=inv.id,
                finding_uid=f"FND-{i+1:03d}",
                description=f"[{h.status}] {h.statement} - {h.evaluation_explanation or h.rationale}",
                finding_type="verified_conclusion" if h.status == "SUPPORTED" else "ai_interpretation",
                supporting_evidence_uids_json=json.dumps(h.supporting_evidence_uids),
                confidence=0.85 if h.status == "SUPPORTED" else 0.40,
                verification_status="verified" if h.status == "SUPPORTED" else "unverified",
                contradiction_notes=None if h.status == "SUPPORTED" else "Unresolved hypothesis awaiting secondary empirical corroboration.",
            )
            db.add(f_rec)

        db.flush()
        if commit:
            db.commit()
            db.refresh(inv)
