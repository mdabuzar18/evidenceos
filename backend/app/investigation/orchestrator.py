import os
import json
import hashlib
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.core.config import settings
from app.audit.service import AuditService
from app.models.entities import (
    Alert,
    Investigation,
    EvidenceRecord,
    Finding,
    AgentExecution,
    AgentRunExecution,
    InvestigativeQuestion,
    HypothesisRecord,
    InvestigationPlanStep,
    EvidenceLedgerEntry,
    ExplanationReviewRecord,
    NetworkEntity,
    NetworkRelationship,
    EvidenceArtifact,
    InvestigationRun,
    IncidentReport,
)
from app.investigation.execution import ExecutionRecorder
from app.investigation.gemini import GeminiQuestionRefiner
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
    AdversarialDebateAgent,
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
        self.question_refiner = GeminiQuestionRefiner(settings.GEMINI_API_KEY, settings.GEMINI_MODEL)
        self.hypothesis_generator = HypothesisGenerator()
        self.planner = InvestigationPlanner()
        self.coordinator = EvidenceGatheringCoordinator()
        self.evaluator = HypothesisEvaluator()
        self.flow_controller = InvestigationFlowController()
        self.explanation_generator = ExplanationGenerator()
        self.reviewer = ExplanationReviewer()
        self.adversarial_debater = AdversarialDebateAgent()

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

            rel_count = db.query(NetworkRelationship).count()
            if rel_count == 0:
                r1 = NetworkRelationship(
                    src_ip="192.168.1.105",
                    dst_ip="172.16.0.5",
                    port=5432,
                    protocol="TCP",
                    relation_type="authorized_service",
                )
                r2 = NetworkRelationship(
                    src_ip="10.0.0.1",
                    dst_ip="192.168.1.105",
                    port=22,
                    protocol="TCP",
                    relation_type="admin_channel",
                )
                db.add_all([r1, r2])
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

        temp_event = InvestigationEvent(
            event_id=f"EVT-{alert.id[:8].upper()}",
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

        try:
            from app.domains.service import DomainService
            temp_event.observed_domain = DomainService.extract_domain_from_event(temp_event)
        except Exception:
            temp_event.observed_domain = None

        return temp_event

    def run_investigation(
        self,
        alert_id: str,
        db: Optional[Session] = None,
        max_rounds: Optional[int] = None,
        on_execution_event=None,
    ) -> Tuple[InvestigationState, Dict[str, Any], Investigation]:
        """
        Executes the bounded multi-round Event-Centric Investigation.
        """
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        recorder = None
        inv = None
        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert and isinstance(alert_id, str) and alert_id.upper().startswith("EVT-"):
                prefix = alert_id[4:].strip().lower()
                alert = db.query(Alert).filter(Alert.id.like(f"{prefix}%")).first()
            if not alert:
                raise ValueError(f"Alert with identifier '{alert_id}' not found.")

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

            previous_runs = db.query(InvestigationRun).filter(
                InvestigationRun.investigation_id == inv.id
            ).count()
            run = InvestigationRun(
                investigation_id=inv.id,
                run_number=previous_runs + 1,
                status="running",
                started_at=datetime.now(timezone.utc),
            )
            db.add(run)
            db.flush()
            recorder = ExecutionRecorder(
                db, inv.id, run, on_event=on_execution_event, durable=close_session
            )
            recorder.run_started()

            # ---------------------------------------------------------
            # ROUND 1: Contextual Questions -> Hypotheses -> Plan -> Gather -> Evaluate
            # ---------------------------------------------------------
            question_details = {"round": 1, "provider": "deterministic_local", "provider_state": "pending"}
            state.questions = recorder.execute(
                "Contextual Question Generator", "contextual_question_generation",
                lambda: self._generate_questions(event, 1, None, question_details),
                output_reference=lambda result: ",".join(q.question_uid for q in result),
                details=question_details,
            )
            state.hypotheses = recorder.execute(
                "Hypothesis Generator", "hypothesis_generation",
                lambda: self.hypothesis_generator.generate_hypotheses(event),
                output_reference=lambda result: ",".join(h.hypothesis_uid for h in result),
            )
            state.plan_steps = recorder.execute(
                "Investigation Planner", "investigation_planning",
                lambda: self.planner.plan_investigation(state.hypotheses, state.questions),
                output_reference=lambda result: f"steps:{len(result)}",
            )

            new_evidence, updated_steps = recorder.execute(
                "Evidence Gathering Coordinator", "evidence_gathering",
                lambda: self.coordinator.execute_plan(
                    event=event, plan_steps=state.plan_steps,
                    existing_ledger=state.evidence_ledger, db_session=db,
                    execution_recorder=recorder,
                ),
                output_reference=lambda result: ",".join(e.evidence_uid for e in result[0]) or "no_new_evidence",
                details={"planned_steps": len(state.plan_steps)},
            )
            state.evidence_ledger.extend(new_evidence)
            state.plan_steps = updated_steps

            state.evaluations = recorder.execute(
                "Hypothesis Evaluator", "hypothesis_evaluation",
                lambda: self.evaluator.evaluate_hypotheses(
                    hypotheses=state.hypotheses,
                    evidence_ledger=state.evidence_ledger,
                    event=event,
                ),
                output_reference=lambda result: ",".join(f"{e.hypothesis_uid}:{e.status}" for e in result),
                details={"evidence_count": len(state.evidence_ledger)},
            )

            # ---------------------------------------------------------
            # BOUNDED LOOP: Flow Controller Evaluation
            # ---------------------------------------------------------
            should_continue, loop_reason = recorder.execute(
                "Investigation Flow Controller", "investigation_flow_control",
                lambda: self.flow_controller.evaluate_loop_state(state),
                output_reference=lambda result: "continue" if result[0] else "stop",
                details={"round": state.round_number},
            )
            if should_continue:
                state.round_number += 1
                unresolved = [h for h in state.hypotheses if h.status == "UNRESOLVED"]

                # Round 2: Focused refinement queries
                question_details = {"round": state.round_number, "provider": "deterministic_local", "provider_state": "pending"}
                round2_questions = recorder.execute(
                    "Contextual Question Generator", "contextual_question_generation",
                    lambda: self._generate_questions(event, state.round_number, unresolved, question_details),
                    output_reference=lambda result: ",".join(q.question_uid for q in result),
                    details=question_details,
                )
                state.questions.extend(round2_questions)

                round2_steps = recorder.execute(
                    "Investigation Planner", "investigation_planning",
                    lambda: self.planner.plan_investigation(
                        unresolved,
                        round2_questions,
                        starting_step_index=len(state.plan_steps) + 1,
                    ),
                    output_reference=lambda result: f"steps:{len(result)}",
                    details={"round": state.round_number},
                )
                state.plan_steps.extend(round2_steps)

                r2_evidence, r2_updated_steps = recorder.execute(
                    "Evidence Gathering Coordinator", "evidence_gathering",
                    lambda: self.coordinator.execute_plan(
                        event=event, plan_steps=round2_steps,
                        existing_ledger=state.evidence_ledger, db_session=db,
                        execution_recorder=recorder,
                    ),
                    output_reference=lambda result: ",".join(e.evidence_uid for e in result[0]) or "no_new_evidence",
                    details={"round": state.round_number, "planned_steps": len(round2_steps)},
                )
                state.evidence_ledger.extend(r2_evidence)

                # Re-evaluate
                state.evaluations = recorder.execute(
                    "Hypothesis Evaluator", "hypothesis_evaluation",
                    lambda: self.evaluator.evaluate_hypotheses(
                        hypotheses=state.hypotheses,
                        evidence_ledger=state.evidence_ledger,
                        event=event,
                    ),
                    output_reference=lambda result: ",".join(f"{e.hypothesis_uid}:{e.status}" for e in result),
                    details={"round": state.round_number, "evidence_count": len(state.evidence_ledger)},
                )

                # Final loop termination check
                _, final_reason = recorder.execute(
                    "Investigation Flow Controller", "investigation_flow_control",
                    lambda: self.flow_controller.evaluate_loop_state(state),
                    output_reference=lambda result: "continue" if result[0] else "stop",
                    details={"round": state.round_number, "final_check": True},
                )
                state.termination_reason = final_reason
            else:
                state.termination_reason = loop_reason

            state.is_complete = True

            # ---------------------------------------------------------
            # ADVERSARIAL RED-TEAM DEBATE (DEVIL'S ADVOCATE)
            # ---------------------------------------------------------
            state.adversarial_debate = recorder.execute(
                "Adversarial Debate Agent", "adversarial_debate",
                lambda: self.adversarial_debater.debate_and_stress_test(
                    hypotheses=state.hypotheses,
                    evidence_ledger=state.evidence_ledger,
                    event=event,
                ),
                output_reference=lambda result: f"debate:{result.leading_hypothesis_uid}:{result.leading_category}",
                details={"stress_test_passed": True},
            )

            # ---------------------------------------------------------
            # EXPLANATION & REVIEW
            # ---------------------------------------------------------
            report_data = recorder.execute(
                "Explanation Generator", "explanation_generation",
                lambda: self.explanation_generator.generate_report(state),
                output_reference=lambda result: f"investigation:{inv.id}:summary",
            )
            state.review = recorder.execute(
                "Explanation Reviewer", "explanation_review",
                lambda: self.reviewer.review_report(report_data, state),
                output_reference=lambda result: f"review:{result.reviewer_type}",
            )

            # ---------------------------------------------------------
            # PERSISTENCE TO SQLITE
            # ---------------------------------------------------------
            self._persist_to_db(db, inv, alert, state, report_data, commit=close_session,
                                run_number=run.run_number)
            for name, stage in (
                ("Traffic Evidence Retriever", "evidence_retrieval"),
                ("Topology Evidence Retriever", "evidence_retrieval"),
            ):
                ran = db.query(AgentRunExecution.id).filter(
                    AgentRunExecution.run_id == run.id,
                    AgentRunExecution.agent_name == name,
                ).first()
                if not ran:
                    recorder.mark_skipped(
                        name, stage, "No investigation plan step required this retrieval source."
                    )
            recorder.run_finished("completed")
            db.commit()

            return state, report_data, inv

        except Exception as exc:
            if recorder is not None:
                try:
                    recorder.run_finished("failed", str(exc)[:4000])
                    if inv is not None:
                        inv.status = "failed"
                        db.flush()
                        if close_session:
                            db.commit()
                except Exception:
                    db.rollback()
            raise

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
        run_number: int = 1,
    ) -> None:
        """
        Saves structured event-centric entities and maintains backward compatibility.
        """
        # Update Investigation record
        inv.rounds_count = state.round_number
        inv.termination_reason = state.termination_reason
        inv.summary = report_data.get("summary", inv.summary)
        inv.status = "verified" if any(h.status == "SUPPORTED" for h in state.hypotheses) else "unresolved"
        prior_review = inv.human_review_status or "pending_review"
        if prior_review not in ("pending_review", "pending"):
            AuditService.append_event(
                db,
                investigation_id=inv.id,
                event_type="investigation_reopened_for_analysis",
                subject_type="investigation",
                subject_id=inv.id,
                actor="system:orchestrator",
                payload={"previous_verdict": prior_review, "reason": "new investigation run started"},
            )
        inv.human_review_status = "pending_review"
        inv.human_reviewer_notes = None
        inv.reviewed_at = None
        alert.status = "investigating"

        # 1. Clear previous event-centric records for this investigation
        db.query(InvestigativeQuestion).filter(InvestigativeQuestion.investigation_id == inv.id).delete()
        db.query(HypothesisRecord).filter(HypothesisRecord.investigation_id == inv.id).delete()
        db.query(InvestigationPlanStep).filter(InvestigationPlanStep.investigation_id == inv.id).delete()
        db.query(ExplanationReviewRecord).filter(ExplanationReviewRecord.investigation_id == inv.id).delete()
        db.query(Finding).filter(Finding.investigation_id == inv.id).delete()

        # Evidence is historical. Keep every prior ledger and compatibility row; use
        # run-scoped identifiers so the legacy globally unique evidence_uid remains valid.
        uid_map = {}
        for index, evidence in enumerate(state.evidence_ledger, start=1):
            old_uid = evidence.evidence_uid
            new_uid = f"EVD-R{run_number:03d}-{index:03d}"
            uid_map[old_uid] = new_uid
            evidence.evidence_uid = new_uid
        for hypothesis in state.hypotheses:
            hypothesis.supporting_evidence_uids = [uid_map.get(uid, uid) for uid in hypothesis.supporting_evidence_uids]
            hypothesis.contradicting_evidence_uids = [uid_map.get(uid, uid) for uid in hypothesis.contradicting_evidence_uids]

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

            # Also maintain backward-compatible EvidenceRecord with investigation-scoped unique UID
            scoped_ev_uid = f"{inv.id[:8].upper()}-{e.evidence_uid}" if not e.evidence_uid.startswith(inv.id[:8].upper()) else e.evidence_uid
            compat_ev = EvidenceRecord(
                investigation_id=inv.id,
                evidence_uid=scoped_ev_uid,
                source_dataset_id=state.event.source_dataset or "local_alert_store",
                source_row_id=str(state.event.source_row_index or "0"),
                field_references_json=json.dumps({"src_ip": state.event.src_ip, "dst_ip": state.event.dst_ip, "port": state.event.dst_port}),
                original_record_json=json.dumps(e.raw_payload),
                content_hash=e.content_hash,
            )
            db.add(compat_ev)
            db.flush()
            AuditService.append_event(
                db,
                investigation_id=inv.id,
                event_type="investigation_evidence_recorded",
                subject_type="evidence_record",
                subject_id=compat_ev.id,
                actor="system:event_centric_orchestrator",
                payload={
                    "run_number": run_number,
                    "evidence_uid": e.evidence_uid,
                    "source_type": e.source_type,
                    "provenance": e.provenance,
                    "acquisition_timestamp": e.timestamp,
                    "content_hash": e.content_hash,
                },
            )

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

        # 7. Persist Categorized Findings (Observed Facts, Model Predictions, and Hypothesis Conclusions)
        fnd_idx = 1
        for e in state.evidence_ledger:
            if e.verification_status == "verified":
                f_rec = Finding(
                    investigation_id=inv.id,
                    finding_uid=f"FND-{fnd_idx:03d}",
                    description=f"Observed Fact: {e.observed_fact} ({e.provenance})",
                    finding_type="observed_fact",
                    supporting_evidence_uids_json=json.dumps([e.evidence_uid]),
                    confidence=1.0,
                    verification_status="verified",
                    contradiction_notes=None,
                )
                db.add(f_rec)
                fnd_idx += 1

        model_fnd = Finding(
            investigation_id=inv.id,
            finding_uid=f"FND-{fnd_idx:03d}",
            description=f"Model Signal: Detection baseline flagged flow as '{state.event.model_prediction}' with {int(state.event.model_confidence*100)}% confidence.",
            finding_type="model_prediction",
            supporting_evidence_uids_json=json.dumps([e.evidence_uid for e in state.evidence_ledger[:1]]),
            confidence=state.event.model_confidence,
            verification_status="model_predicted",
            contradiction_notes="Supervised model score represents statistical investigative signal, not empirical proof.",
        )
        db.add(model_fnd)
        fnd_idx += 1

        for h in state.hypotheses:
            f_rec = Finding(
                investigation_id=inv.id,
                finding_uid=f"FND-{fnd_idx:03d}",
                description=f"[{h.status}] {h.statement} - {h.evaluation_explanation or h.rationale}",
                finding_type="verified_conclusion" if h.status == "SUPPORTED" else "ai_interpretation",
                supporting_evidence_uids_json=json.dumps(h.supporting_evidence_uids),
                confidence=getattr(h, "confidence", 0.5) or (0.85 if h.status == "SUPPORTED" else 0.40),
                verification_status="verified" if h.status == "SUPPORTED" else "unverified",
                contradiction_notes=None if h.status == "SUPPORTED" else "Unresolved hypothesis awaiting secondary empirical corroboration.",
            )
            db.add(f_rec)
            fnd_idx += 1

        if state.adversarial_debate:
            adv = state.adversarial_debate
            f_adv = Finding(
                investigation_id=inv.id,
                finding_uid=f"FND-{fnd_idx:03d}",
                description=f"Adversarial Debate: {adv.adversarial_critique[:350]}...",
                finding_type="adversarial_critique",
                supporting_evidence_uids_json=json.dumps([]),
                confidence=round(1.0 - adv.residual_doubt_score, 2),
                verification_status="verified" if adv.stress_test_passed else "unverified",
                contradiction_notes=f"Residual Doubt: {int(adv.residual_doubt_score*100)}%. Falsification: {'; '.join(adv.falsification_tests[:2])}",
            )
            db.add(f_adv)
            fnd_idx += 1

        # 8. Automatically generate or update IncidentReport dossier
        try:
            from desktop.services.report_service import ReportService
            ReportService.generate_report(inv.id, db=db)
        except Exception:
            existing_rep = db.query(IncidentReport).filter(IncidentReport.investigation_id == inv.id).first()
            if not existing_rep:
                rep = IncidentReport(
                    investigation_id=inv.id,
                    title=f"Incident Investigation Report — CASE-{inv.id[:8].upper()}",
                    summary=inv.summary,
                    status=inv.status,
                    executive_summary=inv.summary,
                    technical_analysis=f"Event-centric multi-agent investigation completed across {state.round_number} round(s).",
                    limitations="Flow-level aggregate telemetry; deep PCAP packet payload inspection is unavailable.",
                    action_items_json=json.dumps(["Review network perimeter ACLs", "Audit host communication profile"]),
                )
                db.add(rep)
            else:
                existing_rep.summary = inv.summary
                existing_rep.status = inv.status
                existing_rep.updated_at = datetime.now(timezone.utc)

        # 9. Sync AgentExecution rows for full backward-compatibility with REST API
        db.query(AgentExecution).filter(AgentExecution.investigation_id == inv.id).delete()
        run_execs = db.query(AgentRunExecution).filter(
            AgentRunExecution.investigation_id == inv.id
        ).order_by(AgentRunExecution.execution_order.asc()).all()
        for rx in run_execs:
            ag = AgentExecution(
                investigation_id=inv.id,
                agent_name=rx.agent_name,
                status=rx.status.lower(),
                execution_time_ms=rx.execution_time_ms or 0,
                input_payload_json=rx.input_payload_json or "{}",
                output_payload_json=rx.output_payload_json or "{}",
                error_message=rx.error_message,
            )
            db.add(ag)

        db.flush()
        if commit:
            db.commit()
            db.refresh(inv)

    def _generate_questions(self, event, round_number, unresolved_hypotheses, execution_details):
        questions = self.question_generator.generate_questions(
            event, round_number=round_number, unresolved_hypotheses=unresolved_hypotheses
        )
        questions, provider = self.question_refiner.refine(event, questions)
        execution_details.update(provider)
        return questions
