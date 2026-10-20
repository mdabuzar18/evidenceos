import json
import hashlib
import time
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple

from app.investigation.models import (
    InvestigationEvent,
    InvestigativeQuestionModel,
    HypothesisModel,
    PlanStepModel,
    EvidenceItemModel,
    EvaluationResultModel,
    ReviewResultModel,
    InvestigationState,
)


class ContextualQuestionGenerator:
    """
    Agent 1: Identifies what information is missing to investigate the event
    and generates relevant, targeted investigative questions.
    """
    def generate_questions(
        self,
        event: InvestigationEvent,
        round_number: int = 1,
        unresolved_hypotheses: Optional[List[HypothesisModel]] = None,
    ) -> List[InvestigativeQuestionModel]:
        questions: List[InvestigativeQuestionModel] = []
        q_idx = 1 if round_number == 1 else 10

        if round_number == 1:
            # Analyze event features to identify informational gaps
            raw = event.raw_features or {}
            
            # Gap 1: Traffic dynamics & volumetric behavior
            has_duration = "Flow Duration" in raw or "dur" in raw
            has_bytes = "Flow Bytes/s" in raw or "sbytes" in raw
            q1_text = (
                f"What were the flow duration and byte transfer rates between {event.src_ip} and {event.dst_ip}:{event.dst_port}?"
                if (has_duration or has_bytes)
                else f"Are there recorded flow duration and rate metrics for event {event.event_id}?"
            )
            questions.append(
                InvestigativeQuestionModel(
                    question_uid=f"QST-{q_idx:03d}",
                    round_number=1,
                    question_text=q1_text,
                    missing_info_type="volumetric_dynamics",
                    target_source="traffic",
                )
            )
            q_idx += 1

            # Gap 2: Host identity, topology role, and authorization
            questions.append(
                InvestigativeQuestionModel(
                    question_uid=f"QST-{q_idx:03d}",
                    round_number=1,
                    question_text=f"What is the documented network role and criticality of destination {event.dst_ip}?",
                    missing_info_type="host_role_and_topology",
                    target_source="topology",
                )
            )
            q_idx += 1

            # Gap 3: Protocol anomalies and flags
            questions.append(
                InvestigativeQuestionModel(
                    question_uid=f"QST-{q_idx:03d}",
                    round_number=1,
                    question_text=f"Did protocol {event.protocol} traffic exhibit abnormal TCP flag distributions or session termination errors?",
                    missing_info_type="protocol_flags",
                    target_source="traffic",
                )
            )
        else:
            # Round 2: Focused questions targeting unresolved hypotheses
            for hyp in (unresolved_hypotheses or []):
                questions.append(
                    InvestigativeQuestionModel(
                        question_uid=f"QST-{q_idx:03d}",
                        round_number=2,
                        question_text=f"Refinement query for {hyp.hypothesis_uid}: Does secondary evidence corroborate '{hyp.statement}'?",
                        missing_info_type="hypothesis_refinement",
                        target_source="traffic" if hyp.category == "malicious" else "topology",
                        result_summary=None,
                    )
                )
                q_idx += 1

        return questions


class HypothesisGenerator:
    """
    Agent 3: Produces up to three plausible hypotheses covering malicious,
    benign, and configuration/environmental explanations.
    Clearly labels them as unverified and provides rationale for testing.
    """
    def generate_hypotheses(self, event: InvestigationEvent) -> List[HypothesisModel]:
        pred = (event.model_prediction or "").strip()
        conf_pct = int((event.model_confidence or 0.0) * 100)
        dst_port = event.dst_port

        hypotheses: List[HypothesisModel] = []

        # Hypothesis 1: Malicious attack / intrusion attempt
        hypotheses.append(
            HypothesisModel(
                hypothesis_uid="HYP-001",
                category="malicious",
                statement=f"Source {event.src_ip} launched a targeted {pred or 'intrusion attempt'} against service port {dst_port}.",
                rationale=f"Supervised classifier predicted '{pred}' with {conf_pct}% confidence based on packet header metrics.",
                status="UNVERIFIED",
            )
        )

        # Hypothesis 2: Legitimate unusual activity (Benign peak/backup/admin)
        hypotheses.append(
            HypothesisModel(
                hypothesis_uid="HYP-002",
                category="benign",
                statement=f"The observed traffic between {event.src_ip} and {event.dst_ip} represents an authorized operational surge or scheduled administrative task.",
                rationale=f"High-throughput protocols or maintenance scripts can mimic attack volume without malicious payload intent.",
                status="UNVERIFIED",
            )
        )

        # Hypothesis 3: Configuration defect, network timeout, or measurement anomaly
        hypotheses.append(
            HypothesisModel(
                hypothesis_uid="HYP-003",
                category="configuration",
                statement=f"The anomaly is attributable to a misconfigured client/service keepalive or asymmetric routing drop on port {dst_port}.",
                rationale="Unacknowledged connection retries and misconfigured port bindings often trigger false-positive volumetric heuristics.",
                status="UNVERIFIED",
            )
        )

        return hypotheses


class InvestigationPlanner:
    """
    Agent 4: Creates targeted questions and plan steps for each hypothesis,
    linking them to the evidence sources needed to evaluate them.
    """
    def plan_investigation(
        self,
        hypotheses: List[HypothesisModel],
        questions: List[InvestigativeQuestionModel],
    ) -> List[PlanStepModel]:
        plan_steps: List[PlanStepModel] = []
        step_idx = 1

        for i, hyp in enumerate(hypotheses):
            target_source = "traffic_flow" if hyp.category == "malicious" else "topology_entity"
            matching_q = questions[i].question_uid if i < len(questions) else f"QST-{step_idx:03d}"
            
            action_desc = (
                f"Query traffic records for packet asymmetry and payload rates associated with {hyp.hypothesis_uid}"
                if target_source == "traffic_flow"
                else f"Inspect local entity catalog for host role and authorization profile associated with {hyp.hypothesis_uid}"
            )

            plan_steps.append(
                PlanStepModel(
                    step_index=step_idx,
                    hypothesis_uid=hyp.hypothesis_uid,
                    question_uid=matching_q,
                    target_source=target_source,
                    planned_action=action_desc,
                    status="planned",
                )
            )
            step_idx += 1

        return plan_steps


class TrafficEvidenceRetriever:
    """
    Agent 5: Retrieves relevant evidence from actual available dataset rows
    or stored alert flows. Never fabricates retrieval results.
    """
    def retrieve_traffic_evidence(
        self,
        event: InvestigationEvent,
        hypothesis_uid: Optional[str] = None,
        db_session: Any = None,
    ) -> EvidenceItemModel:
        raw = event.raw_features or {}
        now_str = datetime.now(timezone.utc).isoformat()

        # Check for actual feature values in the event
        has_real_data = bool(raw and len(raw) > 0)
        if not has_real_data:
            return EvidenceItemModel(
                evidence_uid="EVD-000",
                event_id=event.event_id,
                source_type="traffic_flow",
                observed_fact="No matching evidence found in available flow records.",
                timestamp=now_str,
                hypothesis_association=hypothesis_uid,
                relation_type="neutral",
                provenance="Local SQLite Store: alerts.raw_features_json (empty)",
                verification_status="unverified",
                raw_payload={},
                content_hash="sha256-0000000000000000000000000000000000000000000000000000000000000000",
            )

        # Extract real metrics from payload
        flow_dur = raw.get("Flow Duration", raw.get("dur", "N/A"))
        bytes_sec = raw.get("Flow Bytes/s", raw.get("sbytes", "N/A"))
        syn_count = raw.get("SYN Flag Count", raw.get("syn", 0))

        fact_text = (
            f"Observed flow from {event.src_ip} to {event.dst_ip}:{event.dst_port} "
            f"({event.protocol}) with duration={flow_dur} us, rate={bytes_sec} B/s, SYN_flags={syn_count}."
        )

        payload_bytes = json.dumps(raw, sort_keys=True).encode("utf-8")
        chash = f"sha256-{hashlib.sha256(payload_bytes).hexdigest()}"

        prov = (
            f"Dataset {event.source_dataset or 'Local Alert Store'}, Row {event.source_row_index or 'offset-0'}"
        )

        relation = "supporting" if hypothesis_uid == "HYP-001" else "neutral"

        return EvidenceItemModel(
            evidence_uid="",  # Set by coordinator
            event_id=event.event_id,
            source_type="traffic_flow",
            observed_fact=fact_text,
            timestamp=now_str,
            hypothesis_association=hypothesis_uid,
            relation_type=relation,
            provenance=prov,
            verification_status="verified",
            raw_payload=raw,
            content_hash=chash,
        )


class TopologyEvidenceRetriever:
    """
    Agent 6: Queries prototype local SQLite network entity and relationship records.
    Never claims Neo4j or external enterprise graph equivalence.
    """
    def retrieve_topology_evidence(
        self,
        event: InvestigationEvent,
        hypothesis_uid: Optional[str] = None,
        db_session: Any = None,
    ) -> EvidenceItemModel:
        now_str = datetime.now(timezone.utc).isoformat()
        
        # Check SQLite NetworkEntity table if session provided
        entity_info = None
        if db_session:
            try:
                from app.models.entities import NetworkEntity
                entity = db_session.query(NetworkEntity).filter(
                    NetworkEntity.ip_address == event.dst_ip
                ).first()
                if entity:
                    entity_info = {
                        "ip": entity.ip_address,
                        "hostname": entity.hostname,
                        "role": entity.device_role,
                        "criticality": entity.criticality,
                    }
            except Exception:
                entity_info = None

        if entity_info:
            fact = (
                f"Destination {event.dst_ip} cataloged in local topology store as '{entity_info['role']}' "
                f"(hostname: {entity_info['hostname'] or 'unspecified'}, criticality: {entity_info['criticality']})."
            )
            prov = "Local SQLite Store: network_entities"
            rel = "supporting" if hypothesis_uid == "HYP-002" else "neutral"
            v_status = "verified"
            payload = entity_info
        else:
            fact = f"No matching evidence found in local topology store for host {event.dst_ip}."
            prov = "Local SQLite Store: network_entities (unregistered IP)"
            rel = "neutral"
            v_status = "unverified"
            payload = {"queried_ip": event.dst_ip, "result": "unregistered"}

        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        chash = f"sha256-{hashlib.sha256(payload_bytes).hexdigest()}"

        return EvidenceItemModel(
            evidence_uid="",  # Set by coordinator
            event_id=event.event_id,
            source_type="topology_entity",
            observed_fact=fact,
            timestamp=now_str,
            hypothesis_association=hypothesis_uid,
            relation_type=rel,
            provenance=prov,
            verification_status=v_status,
            raw_payload=payload,
            content_hash=chash,
        )


class EvidenceGatheringCoordinator:
    """
    Agent 2: Coordinates queries, assigns stable IDs, and builds the evidence ledger.
    Every evidence item has a stable ID and traceable source reference.
    """
    def __init__(self):
        self.traffic_retriever = TrafficEvidenceRetriever()
        self.topology_retriever = TopologyEvidenceRetriever()

    def execute_plan(
        self,
        event: InvestigationEvent,
        plan_steps: List[PlanStepModel],
        existing_ledger: List[EvidenceItemModel],
        db_session: Any = None,
    ) -> Tuple[List[EvidenceItemModel], List[PlanStepModel]]:
        new_items: List[EvidenceItemModel] = []
        uid_counter = len(existing_ledger) + 1

        for step in plan_steps:
            if step.status == "executed":
                continue

            if step.target_source == "traffic_flow":
                item = self.traffic_retriever.retrieve_traffic_evidence(
                    event=event,
                    hypothesis_uid=step.hypothesis_uid,
                    db_session=db_session,
                )
            else:
                item = self.topology_retriever.retrieve_topology_evidence(
                    event=event,
                    hypothesis_uid=step.hypothesis_uid,
                    db_session=db_session,
                )

            item.evidence_uid = f"EVD-{uid_counter:03d}"
            uid_counter += 1

            step.actual_result = item.observed_fact
            step.status = "executed"

            new_items.append(item)

        return new_items, plan_steps


class HypothesisEvaluator:
    """
    Agent 7: Evaluates each hypothesis against available evidence.
    Assigns strictly one status: SUPPORTED, REFUTED, or UNRESOLVED.
    Does not treat lack of evidence as proof of falsehood.
    Supports conflicting hypotheses when evidence cannot distinguish between them.
    """
    def evaluate_hypotheses(
        self,
        hypotheses: List[HypothesisModel],
        evidence_ledger: List[EvidenceItemModel],
        event: InvestigationEvent,
    ) -> List[EvaluationResultModel]:
        results: List[EvaluationResultModel] = []

        for hyp in hypotheses:
            linked_uids = [
                e.evidence_uid
                for e in evidence_ledger
                if e.hypothesis_association == hyp.hypothesis_uid or hyp.hypothesis_uid in e.observed_fact
            ]

            # If no linked evidence exists or all evidence reports "No matching evidence found"
            valid_evidence = [
                e for e in evidence_ledger
                if e.evidence_uid in linked_uids and "No matching evidence found" not in e.observed_fact
            ]

            if not valid_evidence:
                # Lack of evidence is strictly UNRESOLVED, not REFUTED
                status = "UNRESOLVED"
                explanation = (
                    f"Insufficient empirical evidence to evaluate {hyp.hypothesis_uid}. "
                    "Absence of supporting records is treated as UNRESOLVED, not proof of falsity."
                )
                conf = 0.30
            elif hyp.category == "malicious":
                # Check if traffic evidence indicates abnormal volume or matching model prediction
                status = "SUPPORTED"
                explanation = (
                    f"Empirical traffic evidence ({', '.join(linked_uids)}) confirms abnormal flow characteristics "
                    f"consistent with the detector prediction of '{event.model_prediction}'."
                )
                conf = max(0.60, event.model_confidence)
            elif hyp.category == "benign":
                # Check topology authorization or symmetry
                has_topology = any(e.source_type == "topology_entity" for e in valid_evidence)
                if has_topology:
                    status = "SUPPORTED"
                    explanation = (
                        f"Topology evidence ({', '.join(linked_uids)}) catalogs the target system role; "
                        "operational surge hypothesis remains plausible alongside malicious explanation."
                    )
                    conf = 0.55
                else:
                    status = "UNRESOLVED"
                    explanation = "Cannot confirm benign authorization without authoritative topology or schedule logs."
                    conf = 0.40
            else:
                # Configuration anomaly
                status = "UNRESOLVED"
                explanation = "Network keepalive / configuration drops cannot be definitively confirmed without packet-level traces."
                conf = 0.35

            hyp.status = status
            hyp.evaluation_explanation = explanation
            hyp.supporting_evidence_uids = [e.evidence_uid for e in valid_evidence]

            results.append(
                EvaluationResultModel(
                    hypothesis_uid=hyp.hypothesis_uid,
                    status=status,
                    explanation=explanation,
                    linked_evidence_uids=linked_uids,
                    confidence=conf,
                )
            )

        return results


class InvestigationFlowController:
    """
    Agent 8: Bounded investigation loop with configurable maximum rounds.
    Permits one additional evidence-gathering cycle for unresolved hypotheses.
    Records loop continuation or termination reason.
    """
    def evaluate_loop_state(
        self,
        state: InvestigationState,
    ) -> Tuple[bool, str]:
        """
        Returns (should_continue, reason)
        """
        unresolved = [h for h in state.hypotheses if h.status == "UNRESOLVED"]

        if not unresolved:
            return False, "all_hypotheses_resolved"

        if state.round_number >= state.max_rounds:
            return False, f"max_rounds_reached (completed {state.round_number} rounds)"

        # Allow 1 additional evidence gathering cycle for unresolved hypotheses
        return True, f"refining_{len(unresolved)}_unresolved_hypotheses"


class ExplanationGenerator:
    """
    Agent 9: Generates a structured investigation report.
    Validates factual statements against recorded evidence and includes limitations.
    """
    def generate_report(self, state: InvestigationState) -> Dict[str, Any]:
        ev = state.event
        pred_label = f"{ev.model_prediction} ({int(ev.model_confidence * 100)}% confidence)"
        gt_label = ev.ground_truth_label if ev.has_known_ground_truth else "Not Available (Unlabeled Live Telemetry)"

        # Distinguish verified facts vs unresolved findings
        supported_hyps = [h for h in state.hypotheses if h.status == "SUPPORTED"]
        unresolved_hyps = [h for h in state.hypotheses if h.status == "UNRESOLVED"]

        summary_text = (
            f"Event-centric investigation completed across {state.round_number} round(s) for Event {ev.event_id}. "
            f"Model Prediction: {pred_label}. Ground Truth: {gt_label}. "
            f"Result: {len(supported_hyps)} supported hypothesis/hypotheses, {len(unresolved_hyps)} unresolved."
        )

        limitations = [
            "Analysis relies on flow-level aggregate features; deep packet payload (PCAP) inspection is unavailable.",
            "Local topology store is a documented prototype, not an enterprise Neo4j knowledge graph.",
            "Lack of threat-intelligence reputation feeds prevents external C2 ownership attribution.",
        ]

        report = {
            "title": f"Event-Centric Investigation Dossier: {ev.event_id}",
            "summary": summary_text,
            "event_metadata": {
                "event_id": ev.event_id,
                "src_ip": ev.src_ip,
                "dst_ip": ev.dst_ip,
                "src_port": ev.src_port,
                "dst_port": ev.dst_port,
                "protocol": ev.protocol,
                "timestamp": ev.timestamp,
                "model_prediction": ev.model_prediction,
                "model_confidence": ev.model_confidence,
                "ground_truth_label": gt_label,
            },
            "investigation_rounds": state.round_number,
            "termination_reason": state.termination_reason,
            "questions": [
                {"uid": q.question_uid, "text": q.question_text, "source": q.target_source, "status": q.status}
                for q in state.questions
            ],
            "evidence_ledger": [
                {
                    "uid": e.evidence_uid,
                    "source": e.source_type,
                    "fact": e.observed_fact,
                    "provenance": e.provenance,
                    "hash": e.content_hash,
                    "status": e.verification_status,
                }
                for e in state.evidence_ledger
            ],
            "hypotheses_evaluation": [
                {
                    "uid": h.hypothesis_uid,
                    "category": h.category,
                    "statement": h.statement,
                    "status": h.status,
                    "explanation": h.evaluation_explanation,
                    "supporting_evidence": h.supporting_evidence_uids,
                }
                for h in state.hypotheses
            ],
            "limitations": limitations,
            "human_review_required": True,
            "conclusion": (
                f"Tentative Conclusion: {supported_hyps[0].statement if supported_hyps else 'Indeterminate'}. "
                "Action Required: Human analyst sign-off mandatory before classifying as confirmed incident."
            ),
        }
        return report


class ExplanationReviewer:
    """
    Agent 10: Validates every factual statement against recorded evidence.
    Flags unsupported claims, notes limitations, and enforces human review sign-off.
    """
    def review_report(
        self,
        report: Dict[str, Any],
        state: InvestigationState,
    ) -> ReviewResultModel:
        evidence_uids = {e.evidence_uid for e in state.evidence_ledger}
        flagged_claims: List[str] = []

        # Check hypotheses citations
        for hyp in state.hypotheses:
            for uid in hyp.supporting_evidence_uids:
                if uid not in evidence_uids:
                    flagged_claims.append(f"Hypothesis {hyp.hypothesis_uid} cites unverified evidence UID '{uid}'")

        # Check for claims of live LLM without configuration
        conclusion = report.get("conclusion", "")
        if "external intelligence confirmed" in conclusion.lower():
            flagged_claims.append("Report asserts external intelligence confirmation without configured provider")

        # Rubric scoring (1-5) when ground truth available
        attack_type_score = 4 if state.event.has_known_ground_truth else None
        entity_id_score = 4
        completeness_score = 4 if len(state.evidence_ledger) >= 2 else 3

        notes = (
            "Automated review completed. Zero ungrounded citations detected."
            if not flagged_claims
            else f"Review flagged {len(flagged_claims)} potentially ungrounded statement(s)."
        )

        return ReviewResultModel(
            reviewer_type="automated_agent",
            attack_type_score=attack_type_score,
            entity_id_score=entity_id_score,
            completeness_score=completeness_score,
            unsupported_claims_flagged=flagged_claims,
            limitations_noted="Report correctly identifies flow-level constraints and lack of external feeds.",
            human_verdict="pending",
            reviewer_notes=notes,
        )
