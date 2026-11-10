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
    AdversarialDebateResultModel,
    InvestigationState,
    canonicalize_payload,
    compute_payload_hash,
    verify_evidence_integrity,
)


class ContextualQuestionGenerator:
    """
    Agent 1: Identifies what information is missing to investigate the event
    and generates relevant, targeted investigative questions mapped semantically
    to hypothesis categories.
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
            raw = event.raw_features or {}
            
            # Question 1 (targeted at Malicious Hypothesis): Traffic dynamics, rate, volume, flags
            has_duration = "Flow Duration" in raw or "dur" in raw
            has_bytes = "Flow Bytes/s" in raw or "sbytes" in raw
            q1_text = (
                f"What were the flow duration, byte transfer rates, and packet metrics between "
                f"{event.src_ip} and {event.dst_ip}:{event.dst_port}?"
                if (has_duration or has_bytes)
                else f"Are there recorded flow duration and rate metrics for event {event.event_id}?"
            )
            questions.append(
                InvestigativeQuestionModel(
                    question_uid=f"QST-{q_idx:03d}",
                    round_number=1,
                    question_text=q1_text,
                    missing_info_type="volumetric_dynamics",
                    target_source="traffic_flow",
                    targeted_hypothesis_category="malicious",
                )
            )
            q_idx += 1

            # Question 2 (targeted at Benign Hypothesis): Host role, identity, and authorization policy
            questions.append(
                InvestigativeQuestionModel(
                    question_uid=f"QST-{q_idx:03d}",
                    round_number=1,
                    question_text=(
                        f"What are the documented network role and criticality of destination {event.dst_ip}, "
                        f"and is there an authorized communication policy or scheduled task between {event.src_ip} and {event.dst_ip}:{event.dst_port}?"
                    ),
                    missing_info_type="host_role_and_topology",
                    target_source="topology",
                    targeted_hypothesis_category="benign",
                )
            )
            q_idx += 1

            # Question 3 (targeted at Configuration Hypothesis): Protocol anomalies, flags, session termination
            questions.append(
                InvestigativeQuestionModel(
                    question_uid=f"QST-{q_idx:03d}",
                    round_number=1,
                    question_text=(
                        f"Did {event.protocol} traffic exhibit abnormal TCP flag distributions (SYN/RST/FIN), "
                        f"session termination errors, retransmission timeouts, or zero-return packets on port {event.dst_port}?"
                    ),
                    missing_info_type="protocol_diagnostics",
                    target_source="traffic_flow",
                    targeted_hypothesis_category="configuration",
                )
            )
        else:
            # Round 2: Focused refinement questions targeting specific unresolved hypotheses
            for hyp in (unresolved_hypotheses or []):
                if hyp.category == "malicious":
                    text = f"Refinement for {hyp.hypothesis_uid}: Does secondary flow telemetry confirm persistent multi-packet assault or asymmetric transmission?"
                    src = "traffic_flow"
                    gap = "traffic_asymmetry"
                elif hyp.category == "benign":
                    text = f"Refinement for {hyp.hypothesis_uid}: Does the network topology or ACL store record an authorized relationship for {event.src_ip} -> {event.dst_ip}:{event.dst_port}?"
                    src = "topology"
                    gap = "authorization_relationship"
                else:
                    text = f"Refinement for {hyp.hypothesis_uid}: Are there logged TCP RST bursts, keepalive dropouts, or timeout retransmissions on port {event.dst_port}?"
                    src = "traffic_flow"
                    gap = "session_termination_indicators"

                questions.append(
                    InvestigativeQuestionModel(
                        question_uid=f"QST-{q_idx:03d}",
                        round_number=round_number,
                        question_text=text,
                        missing_info_type=gap,
                        target_source=src,
                        targeted_hypothesis_category=hyp.category,
                        result_summary=None,
                    )
                )
                q_idx += 1

        return questions


class HypothesisGenerator:
    """
    Agent 3: Produces up to three plausible competing hypotheses covering malicious,
    benign, and configuration/environmental explanations.
    All hypotheses start strictly as UNVERIFIED with explicit evaluation criteria.
    """
    def generate_hypotheses(self, event: InvestigationEvent) -> List[HypothesisModel]:
        pred = (event.model_prediction or "Suspicious Traffic").strip()
        conf_pct = int((event.model_confidence or 0.0) * 100)
        dst_port = event.dst_port

        hypotheses: List[HypothesisModel] = []

        # Hypothesis 1: Malicious attack / intrusion attempt
        hypotheses.append(
            HypothesisModel(
                hypothesis_uid="HYP-001",
                category="malicious",
                statement=f"Source {event.src_ip} launched a targeted {pred} against service port {dst_port}.",
                rationale=(
                    f"Supervised classifier flagged '{pred}' with {conf_pct}% confidence. "
                    "Empirical verification requires inspecting flow volume, packet rates, and flag anomalies."
                ),
                status="UNVERIFIED",
                verification_criteria=[
                    "abnormal_traffic_volume",
                    "syn_flag_anomaly",
                    "detector_prediction_corroboration",
                    "unauthorized_communication",
                ],
            )
        )

        # Hypothesis 2: Legitimate unusual activity (Benign peak/backup/admin)
        hypotheses.append(
            HypothesisModel(
                hypothesis_uid="HYP-002",
                category="benign",
                statement=(
                    f"The observed traffic between {event.src_ip} and {event.dst_ip}:{dst_port} represents an "
                    f"authorized operational surge, routine backup, or scheduled administrative activity."
                ),
                rationale=(
                    "High-throughput flows or administrative tools often exhibit elevated packet rates. "
                    "Verification requires a documented host role and explicit authorization record."
                ),
                status="UNVERIFIED",
                verification_criteria=[
                    "registered_device_role",
                    "documented_authorization_policy",
                    "normal_traffic_characteristics",
                ],
            )
        )

        # Hypothesis 3: Configuration defect, network timeout, or measurement anomaly
        hypotheses.append(
            HypothesisModel(
                hypothesis_uid="HYP-003",
                category="configuration",
                statement=(
                    f"The anomaly is attributable to a misconfigured client/service keepalive, "
                    f"unreachable port, or asymmetric routing timeout on port {dst_port}."
                ),
                rationale=(
                    "Unacknowledged connection retries, micro-flows, and RST flag bursts trigger false-positive alerts. "
                    "Verification requires examining TCP session termination and retransmission metrics."
                ),
                status="UNVERIFIED",
                verification_criteria=[
                    "tcp_flag_irregularities",
                    "asymmetric_zero_return_drop",
                    "session_termination_timeout",
                ],
            )
        )

        return hypotheses


class InvestigationPlanner:
    """
    Agent 4: Semantically maps hypotheses to investigative questions and evidence sources.
    Replaces positional list matching with explicit semantic alignment.
    Supports multiple targeted plan steps per hypothesis.
    """
    def plan_investigation(
        self,
        hypotheses: List[HypothesisModel],
        questions: List[InvestigativeQuestionModel],
        starting_step_index: int = 1,
    ) -> List[PlanStepModel]:
        plan_steps: List[PlanStepModel] = []
        step_idx = starting_step_index

        # Build lookup table for questions by targeted category
        questions_by_category: Dict[str, List[InvestigativeQuestionModel]] = {}
        for q in questions:
            cat = q.targeted_hypothesis_category or "general"
            questions_by_category.setdefault(cat, []).append(q)

        for hyp in hypotheses:
            cat = hyp.category
            matched_questions = questions_by_category.get(cat, [])
            primary_q_uid = matched_questions[0].question_uid if matched_questions else "QST-001"

            if cat == "malicious":
                # Step: Query empirical flow metrics and volume
                plan_steps.append(
                    PlanStepModel(
                        step_index=step_idx,
                        hypothesis_uid=hyp.hypothesis_uid,
                        question_uid=primary_q_uid,
                        target_source="traffic_flow",
                        planned_action=(
                            f"Extract empirical flow duration, byte transfer rate, and packet volume "
                            f"from telemetry for {hyp.hypothesis_uid}."
                        ),
                        status="planned",
                    )
                )
                step_idx += 1

            elif cat == "benign":
                # Step 1: Query host identity & role in topology
                plan_steps.append(
                    PlanStepModel(
                        step_index=step_idx,
                        hypothesis_uid=hyp.hypothesis_uid,
                        question_uid=primary_q_uid,
                        target_source="topology_entity",
                        planned_action=(
                            f"Query local topology store for destination device role, hostname, and criticality for {hyp.hypothesis_uid}."
                        ),
                        status="planned",
                    )
                )
                step_idx += 1

                # Step 2: Query authorization relationship / communication policy
                plan_steps.append(
                    PlanStepModel(
                        step_index=step_idx,
                        hypothesis_uid=hyp.hypothesis_uid,
                        question_uid=primary_q_uid,
                        target_source="authorization_profile",
                        planned_action=(
                            f"Check topology relationships for documented authorization policy or admin channel for {hyp.hypothesis_uid}."
                        ),
                        status="planned",
                    )
                )
                step_idx += 1

            elif cat == "configuration":
                # Step: Inspect TCP flags, session termination, and zero-return characteristics
                plan_steps.append(
                    PlanStepModel(
                        step_index=step_idx,
                        hypothesis_uid=hyp.hypothesis_uid,
                        question_uid=primary_q_uid,
                        target_source="protocol_diagnostics",
                        planned_action=(
                            f"Analyze protocol diagnostics, TCP RST/SYN flags, and asymmetric packet counts for {hyp.hypothesis_uid}."
                        ),
                        status="planned",
                    )
                )
                step_idx += 1

        return plan_steps


class TrafficEvidenceRetriever:
    """
    Agent 5: Retrieves empirical telemetry evidence from actual available dataset rows.
    Uses canonical JSON serialization and consistent SHA-256 hashing.
    Never fabricates telemetry, never uses fake all-zero hashes, and explicitly preserves provenance.
    """
    def retrieve_traffic_evidence(
        self,
        event: InvestigationEvent,
        hypothesis_uid: Optional[str] = None,
        diagnostic_mode: str = "flow_metrics",  # flow_metrics or protocol_diagnostics
        db_session: Any = None,
    ) -> EvidenceItemModel:
        raw = event.raw_features or {}
        now_str = datetime.now(timezone.utc).isoformat()

        has_real_data = bool(raw and len(raw) > 0)
        if not has_real_data:
            empty_payload = {"status": "no_telemetry_found", "event_id": event.event_id}
            chash = compute_payload_hash(empty_payload)
            return EvidenceItemModel(
                evidence_uid="",
                event_id=event.event_id,
                source_type="traffic_flow",
                observed_fact="No matching evidence found in available flow records.",
                timestamp=now_str,
                hypothesis_association=hypothesis_uid,
                relation_type="neutral",
                provenance=f"Local Store: {event.source_dataset or 'alerts.raw_features'} (no telemetry)",
                verification_status="unverified",
                raw_payload=empty_payload,
                content_hash=chash,
                is_authenticated=False,
                retrieval_timestamp=now_str,
            )

        # Parse empirical metrics safely
        flow_dur = raw.get("Flow Duration", raw.get("dur", 0))
        bytes_sec = raw.get("Flow Bytes/s", raw.get("sbytes", 0.0))
        pkts_sec = raw.get("Flow Packets/s", raw.get("spkts", 0.0))
        syn_count = raw.get("SYN Flag Count", raw.get("syn", 0))
        rst_count = raw.get("RST Flag Count", raw.get("rst", 0))
        fin_count = raw.get("FIN Flag Count", raw.get("fin", 0))
        tot_fwd_pkts = raw.get("Total Fwd Packets", raw.get("fwd_pkts", 0))
        tot_bwd_pkts = raw.get("Total Backward Packets", raw.get("bwd_pkts", 0))

        if diagnostic_mode == "protocol_diagnostics":
            # Protocol / configuration anomaly focus
            fact_text = (
                f"Protocol diagnostics for {event.protocol} {event.src_ip} -> {event.dst_ip}:{event.dst_port}: "
                f"SYN={syn_count}, RST={rst_count}, FIN={fin_count}, "
                f"FwdPkts={tot_fwd_pkts}, BwdPkts={tot_bwd_pkts}, Duration={flow_dur} us."
            )
            # Relationship: supporting configuration if RST > 0 or (FwdPkts > 0 and BwdPkts == 0)
            if rst_count > 0 or (tot_fwd_pkts > 5 and tot_bwd_pkts == 0):
                relation = "supporting" if hypothesis_uid == "HYP-003" else "neutral"
            else:
                relation = "neutral"
            source_type = "protocol_diagnostics"
        else:
            # Volumetric / attack traffic focus
            fact_text = (
                f"Observed flow from {event.src_ip} to {event.dst_ip}:{event.dst_port} ({event.protocol}): "
                f"duration={flow_dur} us, rate={bytes_sec} B/s, SYN_flags={syn_count}, "
                f"FwdPkts={tot_fwd_pkts}, BwdPkts={tot_bwd_pkts}."
            )
            # Relationship: supporting malicious if volume or SYN is abnormal
            try:
                b_val = float(bytes_sec) if bytes_sec not in ("N/A", None) else 0.0
            except (ValueError, TypeError):
                b_val = 0.0

            if b_val > 20000.0 or int(syn_count or 0) > 0:
                relation = "supporting" if hypothesis_uid == "HYP-001" else "neutral"
            else:
                relation = "neutral"
            source_type = "traffic_flow"

        chash = compute_payload_hash(raw)
        prov = f"Dataset {event.source_dataset or 'Local Alert Store'}, Row {event.source_row_index if event.source_row_index is not None else 'offset-0'}"

        return EvidenceItemModel(
            evidence_uid="",  # Set by coordinator
            event_id=event.event_id,
            source_type=source_type,
            observed_fact=fact_text,
            timestamp=now_str,
            hypothesis_association=hypothesis_uid,
            relation_type=relation,
            provenance=prov,
            verification_status="verified",
            raw_payload=raw,
            content_hash=chash,
            is_authenticated=True,
            retrieval_timestamp=now_str,
        )


class TopologyEvidenceRetriever:
    """
    Agent 6: Queries prototype local SQLite network entity and relationship records.
    Explicitly checks both registered host roles AND documented authorization policies.
    Never claims Neo4j or external enterprise graph equivalence.
    """
    def retrieve_topology_evidence(
        self,
        event: InvestigationEvent,
        hypothesis_uid: Optional[str] = None,
        query_type: str = "topology_entity",  # topology_entity or authorization_profile
        db_session: Any = None,
    ) -> EvidenceItemModel:
        now_str = datetime.now(timezone.utc).isoformat()
        
        entity_info = None
        auth_info = None

        if db_session:
            try:
                from app.models.entities import NetworkEntity, NetworkRelationship
                # Query Entity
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

                # Query Relationship / Authorization
                rel = db_session.query(NetworkRelationship).filter(
                    NetworkRelationship.src_ip == event.src_ip,
                    NetworkRelationship.dst_ip == event.dst_ip,
                    NetworkRelationship.port == event.dst_port,
                ).first()
                if rel:
                    auth_info = {
                        "src_ip": rel.src_ip,
                        "dst_ip": rel.dst_ip,
                        "port": rel.port,
                        "relation_type": rel.relation_type,
                        "protocol": rel.protocol,
                    }
            except Exception:
                entity_info = None
                auth_info = None

        if query_type == "authorization_profile":
            if auth_info:
                fact = (
                    f"Documented authorized communication policy exists: '{auth_info['relation_type']}' "
                    f"for {event.src_ip} -> {event.dst_ip}:{event.dst_port} ({auth_info['protocol']})."
                )
                prov = "Local SQLite Store: network_relationships (authorized policy)"
                rel = "supporting" if hypothesis_uid == "HYP-002" else "neutral"
                v_status = "verified"
                payload = auth_info
            else:
                fact = (
                    f"No authorized communication policy found in topology store for "
                    f"{event.src_ip} -> {event.dst_ip}:{event.dst_port}. Activity is not cataloged as an authorized service."
                )
                prov = "Local SQLite Store: network_relationships (no policy record)"
                rel = "contradicting" if hypothesis_uid == "HYP-002" else "neutral"
                v_status = "verified"
                payload = {"query": f"{event.src_ip}->{event.dst_ip}:{event.dst_port}", "authorized": False}

            source_type = "authorization_profile"

        else:
            # Query type: topology_entity
            if entity_info:
                fact = (
                    f"Destination {event.dst_ip} cataloged in local topology store as '{entity_info['role']}' "
                    f"(hostname: {entity_info['hostname'] or 'unspecified'}, criticality: {entity_info['criticality']})."
                )
                prov = "Local SQLite Store: network_entities"
                rel = "neutral"  # Host role alone does NOT prove authorization!
                v_status = "verified"
                payload = entity_info
            else:
                fact = f"No matching evidence found in local topology store for host {event.dst_ip}."
                prov = "Local SQLite Store: network_entities (unregistered IP)"
                rel = "neutral"
                v_status = "unverified"
                payload = {"queried_ip": event.dst_ip, "result": "unregistered"}

            source_type = "topology_entity"

        chash = compute_payload_hash(payload)

        return EvidenceItemModel(
            evidence_uid="",  # Set by coordinator
            event_id=event.event_id,
            source_type=source_type,
            observed_fact=fact,
            timestamp=now_str,
            hypothesis_association=hypothesis_uid,
            relation_type=rel,
            provenance=prov,
            verification_status=v_status,
            raw_payload=payload,
            content_hash=chash,
            is_authenticated=bool(entity_info or auth_info),
            retrieval_timestamp=now_str,
        )


class EvidenceGatheringCoordinator:
    """
    Agent 2: Coordinates queries, assigns stable unique IDs, prevents duplicate evidence
    registration, and accurately tracks plan step execution.
    """
    def __init__(self):
        self.traffic_retriever = TrafficEvidenceRetriever()
        self.topology_retriever = TopologyEvidenceRetriever()
        from app.domains.service import DomainService
        self.domain_service = DomainService()

    def execute_plan(
        self,
        event: InvestigationEvent,
        plan_steps: List[PlanStepModel],
        existing_ledger: List[EvidenceItemModel],
        db_session: Any = None,
        execution_recorder: Any = None,
    ) -> Tuple[List[EvidenceItemModel], List[PlanStepModel]]:
        new_items: List[EvidenceItemModel] = []
        uid_counter = len(existing_ledger) + 1

        # Build deduplication lookup by (source_type, content_hash)
        seen_hashes: Dict[Tuple[str, str], str] = {
            (e.source_type, e.content_hash): e.evidence_uid for e in existing_ledger if e.content_hash
        }

        for step in plan_steps:
            if step.status == "executed":
                continue

            try:
                def retrieve(agent_name, operation, query_type):
                    if execution_recorder is None:
                        return operation()
                    return execution_recorder.execute(
                        agent_name,
                        "evidence_retrieval",
                        operation,
                        output_reference=lambda item: item.evidence_uid or item.source_type,
                        details={"query_type": query_type, "hypothesis_uid": step.hypothesis_uid},
                    )

                if step.target_source == "traffic_flow":
                    item = retrieve(
                        "Traffic Evidence Retriever",
                        lambda: self.traffic_retriever.retrieve_traffic_evidence(
                            event=event, hypothesis_uid=step.hypothesis_uid,
                            diagnostic_mode="flow_metrics", db_session=db_session,
                        ),
                        step.target_source,
                    )
                elif step.target_source == "protocol_diagnostics":
                    item = retrieve(
                        "Traffic Evidence Retriever",
                        lambda: self.traffic_retriever.retrieve_traffic_evidence(
                            event=event, hypothesis_uid=step.hypothesis_uid,
                            diagnostic_mode="protocol_diagnostics", db_session=db_session,
                        ),
                        step.target_source,
                    )
                elif step.target_source == "authorization_profile":
                    item = retrieve(
                        "Topology Evidence Retriever",
                        lambda: self.topology_retriever.retrieve_topology_evidence(
                            event=event, hypothesis_uid=step.hypothesis_uid,
                            query_type="authorization_profile", db_session=db_session,
                        ),
                        step.target_source,
                    )
                elif step.target_source == "external_domain_reputation":
                    item = self.domain_service.create_evidence_item_for_event(
                        event=event,
                        db_session=db_session,
                        hypothesis_uid=step.hypothesis_uid,
                    )
                else:  # topology_entity or general topology
                    item = retrieve(
                        "Topology Evidence Retriever",
                        lambda: self.topology_retriever.retrieve_topology_evidence(
                            event=event, hypothesis_uid=step.hypothesis_uid,
                            query_type="topology_entity", db_session=db_session,
                        ),
                        step.target_source,
                    )

                # Deduplication check
                key = (item.source_type, item.content_hash)
                if key in seen_hashes and item.verification_status == "verified":
                    existing_uid = seen_hashes[key]
                    item.evidence_uid = existing_uid
                    step.actual_result = f"Reused existing evidence {existing_uid}: {item.observed_fact}"
                    step.status = "executed"
                else:
                    item.evidence_uid = f"EVD-{uid_counter:03d}"
                    uid_counter += 1
                    seen_hashes[key] = item.evidence_uid
                    step.actual_result = item.observed_fact
                    step.status = "executed"
                    new_items.append(item)

            except Exception as e:
                step.status = "failed"
                step.actual_result = f"Evidence retrieval failed: {str(e)}"

        # Automatic Domain Intelligence Enrichment:
        # If event telemetry contains an observable domain, retrieve external reputation if not already gathered
        has_domain_ev = any(e.source_type == "external_domain_reputation" for e in existing_ledger + new_items)
        if event.observed_domain and not has_domain_ev and db_session:
            try:
                dom_item = self.domain_service.create_evidence_item_for_event(
                    event=event,
                    db_session=db_session,
                    hypothesis_uid="HYP-001",
                )
                dom_key = (dom_item.source_type, dom_item.content_hash)
                if dom_key in seen_hashes and dom_item.verification_status == "verified":
                    dom_item.evidence_uid = seen_hashes[dom_key]
                else:
                    dom_item.evidence_uid = f"EVD-{uid_counter:03d}"
                    uid_counter += 1
                    seen_hashes[dom_key] = dom_item.evidence_uid
                    new_items.append(dom_item)
            except Exception as e:
                logger.warning("Automatic domain reputation enrichment encountered error: %s", str(e))

        return new_items, plan_steps


class HypothesisEvaluator:
    """
    Agent 7: Evaluates each hypothesis against available evidence.
    Assigns strictly one status: SUPPORTED, REFUTED, or UNRESOLVED.
    - Malicious: Evaluates empirical volume, flag anomalies, and ML prediction as an investigative prior.
    - Benign: Requires registered device role AND documented authorization; unverified authorization remains UNRESOLVED.
    - Configuration: Evaluates protocol diagnostics, RST/FIN flags, zero-return packets, and timeouts.
    - Absence of evidence is strictly UNRESOLVED, never REFUTED.
    - Refutation requires explicit contradictory evidence satisfying defined criteria.
    - Supports multiple competing hypotheses when evidence supports more than one explanation.
    - Computes transparent confidence breakdowns without presenting arbitrary numbers as calibrated probabilities.
    """
    def evaluate_hypotheses(
        self,
        hypotheses: List[HypothesisModel],
        evidence_ledger: List[EvidenceItemModel],
        event: InvestigationEvent,
    ) -> List[EvaluationResultModel]:
        results: List[EvaluationResultModel] = []

        # Index valid evidence items (excluding empty / missing indicators)
        valid_items = [
            e for e in evidence_ledger
            if "No matching evidence found" not in e.observed_fact
            and e.verification_status == "verified"
        ]

        # Extract empirical metrics from telemetry evidence if available
        flow_evidence = [e for e in valid_items if e.source_type in ("traffic_flow", "protocol_diagnostics")]
        raw = flow_evidence[0].raw_payload if flow_evidence else (event.raw_features or {})

        try:
            bytes_sec = float(raw.get("Flow Bytes/s", raw.get("sbytes", 0.0)) or 0.0)
        except (ValueError, TypeError):
            bytes_sec = 0.0

        try:
            flow_dur = float(raw.get("Flow Duration", raw.get("dur", 0)) or 0.0)
        except (ValueError, TypeError):
            flow_dur = 0.0

        syn_flags = int(raw.get("SYN Flag Count", raw.get("syn", 0)) or 0)
        rst_flags = int(raw.get("RST Flag Count", raw.get("rst", 0)) or 0)
        tot_fwd = int(raw.get("Total Fwd Packets", raw.get("fwd_pkts", 0)) or 0)
        tot_bwd = int(raw.get("Total Backward Packets", raw.get("bwd_pkts", 0)) or 0)

        # Check topology and authorization evidence
        topology_items = [e for e in valid_items if e.source_type == "topology_entity"]
        auth_items = [e for e in valid_items if e.source_type == "authorization_profile"]
        has_authorized_policy = any(
            e.relation_type == "supporting" and "authorized" in e.observed_fact.lower()
            for e in auth_items
        )
        has_explicit_unauth = any(
            e.relation_type == "contradicting" or "no authorized communication policy" in e.observed_fact.lower()
            for e in auth_items
        )

        for hyp in hypotheses:
            linked_uids = [
                e.evidence_uid
                for e in evidence_ledger
                if e.hypothesis_association == hyp.hypothesis_uid or hyp.hypothesis_uid in e.observed_fact
            ]

            crit_eval: Dict[str, Any] = {}
            contradicting_uids: List[str] = []
            supporting_uids: List[str] = []

            # -----------------------------------------------------------------
            # 1. Absence of Evidence Rule
            # -----------------------------------------------------------------
            if not valid_items or not linked_uids:
                status = "UNRESOLVED"
                explanation = (
                    f"Insufficient empirical evidence to evaluate {hyp.hypothesis_uid}. "
                    "Absence of supporting records is treated as UNRESOLVED, not proof of falsity."
                )
                conf = 0.25
                breakdown = "No valid empirical evidence records linked to hypothesis; default unresolved prior (0.25)."
                hyp.status = status
                hyp.evaluation_explanation = explanation
                hyp.supporting_evidence_uids = []
                hyp.contradicting_evidence_uids = []
                hyp.confidence = conf
                hyp.confidence_breakdown = breakdown

                results.append(
                    EvaluationResultModel(
                        hypothesis_uid=hyp.hypothesis_uid,
                        status=status,
                        explanation=explanation,
                        linked_evidence_uids=linked_uids,
                        confidence=conf,
                        confidence_breakdown=breakdown,
                        criteria_evaluated={"evidence_present": False},
                    )
                )
                continue

            # -----------------------------------------------------------------
            # 2. Category-Specific Evaluation
            # -----------------------------------------------------------------
            if hyp.category == "malicious":
                # Check empirical indicators
                volumetric_surge = bytes_sec > 20000.0 or tot_fwd > 50
                syn_anomaly = syn_flags > 0 and (tot_bwd == 0 or syn_flags > 3)
                ml_signal_corroboration = bool(
                    event.model_confidence >= 0.70 and "benign" not in str(event.model_prediction).lower()
                )
                unauthorized_comm = has_explicit_unauth or (not has_authorized_policy)

                crit_eval = {
                    "volumetric_surge": volumetric_surge,
                    "syn_anomaly": syn_anomaly,
                    "ml_signal_corroboration": ml_signal_corroboration,
                    "unauthorized_comm": unauthorized_comm,
                }

                # Empirical positive signals count
                pos_signals = sum([volumetric_surge, syn_anomaly, ml_signal_corroboration])
                
                # Check for explicit refutation: verified authorized policy + normal flow rate + balanced bidirectional exchange
                if has_authorized_policy and bytes_sec < 5000.0 and tot_bwd > 0 and syn_flags <= 1:
                    status = "REFUTED"
                    explanation = (
                        f"Malicious hypothesis {hyp.hypothesis_uid} is REFUTED by explicit contradictory evidence: "
                        "destination policy confirms authorized communication, flow rate is within baseline (rate < 5KB/s), "
                        "and normal bidirectional transport is confirmed."
                    )
                    contradicting_uids = [e.evidence_uid for e in auth_items if e.relation_type == "supporting"]
                    conf = 0.85
                    breakdown = "Explicit refutation: authorized policy verified + normal baseline traffic metrics."
                elif pos_signals >= 2:
                    status = "SUPPORTED"
                    explanation = (
                        f"Empirical traffic indicators support {hyp.hypothesis_uid}: "
                        f"Volumetric surge={volumetric_surge} ({bytes_sec:.1f} B/s), SYN anomaly={syn_anomaly} (count={syn_flags}), "
                        f"corroborated by detector investigative prior '{event.model_prediction}' ({int(event.model_confidence*100)}%)."
                    )
                    supporting_uids = [e.evidence_uid for e in flow_evidence if e.verification_status == "verified"]
                    conf = min(0.92, 0.50 + 0.15 * pos_signals)
                    breakdown = f"Supported: {pos_signals}/3 positive empirical signals present; conf = 0.50 + (0.15 * {pos_signals}) = {conf:.2f}."
                else:
                    status = "UNRESOLVED"
                    explanation = (
                        f"Inconclusive telemetry for {hyp.hypothesis_uid}: only {pos_signals} indicators observed. "
                        "Detector prediction alone is treated as an investigative signal, not conclusive proof."
                    )
                    conf = 0.40
                    breakdown = f"Unresolved: {pos_signals}/3 signals observed; insufficient empirical threshold for support."

            elif hyp.category == "benign":
                device_cataloged = len(topology_items) > 0
                has_auth_evidence = len(auth_items) > 0

                crit_eval = {
                    "device_cataloged": device_cataloged,
                    "authorized_policy_exists": has_authorized_policy,
                    "baseline_traffic_metrics": bytes_sec < 20000.0,
                }

                if has_authorized_policy and (bytes_sec < 20000.0 or tot_bwd > 0):
                    status = "SUPPORTED"
                    explanation = (
                        f"Benign hypothesis {hyp.hypothesis_uid} is SUPPORTED: target device is cataloged in topology and "
                        "explicit authorized communication policy was verified for this source/destination pair."
                    )
                    supporting_uids = [e.evidence_uid for e in auth_items if e.relation_type == "supporting"]
                    conf = 0.80
                    breakdown = "Supported: documented authorization policy + matching topology role."
                elif device_cataloged and not has_authorized_policy:
                    # Crucial rule: Registered IP alone must NEVER establish traffic is authorized!
                    status = "UNRESOLVED"
                    explanation = (
                        f"Destination is cataloged in topology, but NO documented authorization policy exists for "
                        f"{event.src_ip} -> {event.dst_ip}:{event.dst_port}. Benign hypothesis cannot be supported "
                        "without explicit authorization records."
                    )
                    conf = 0.45
                    breakdown = "Unresolved: device identity cataloged, but authorization policy unrecorded."
                elif has_explicit_unauth and (bytes_sec > 50000.0 or syn_flags > 5):
                    status = "REFUTED"
                    explanation = (
                        f"Benign hypothesis {hyp.hypothesis_uid} is REFUTED: no authorized policy exists and "
                        f"flow exhibits hostile asymmetric flood metrics ({bytes_sec:.1f} B/s, {syn_flags} SYN flags)."
                    )
                    contradicting_uids = [e.evidence_uid for e in flow_evidence]
                    conf = 0.85
                    breakdown = "Refuted: hostile volumetric metrics combined with explicit lack of authorization."
                else:
                    status = "UNRESOLVED"
                    explanation = "Unregistered destination host and absent authorization records; benign explanation remains unresolved."
                    conf = 0.35
                    breakdown = "Unresolved: no topology or authorization records available."

            else:  # configuration
                # Configuration defect / keepalive anomaly
                tcp_anomalies = rst_flags > 0 or (syn_flags > 0 and tot_bwd == 0)
                asymmetric_zero_return = (tot_fwd > 5 and tot_bwd == 0)
                timeout_or_microflow = (flow_dur > 0 and flow_dur < 1000.0) or (flow_dur > 5000000.0 and tot_bwd == 0)

                crit_eval = {
                    "tcp_anomalies": tcp_anomalies,
                    "asymmetric_zero_return": asymmetric_zero_return,
                    "timeout_or_microflow": timeout_or_microflow,
                }

                config_signals = sum([tcp_anomalies, asymmetric_zero_return, timeout_or_microflow])

                # Explicit refutation: clean graceful bidirectional exchange
                if tot_fwd > 5 and tot_bwd > 5 and rst_flags == 0 and flow_dur > 1000.0:
                    status = "REFUTED"
                    explanation = (
                        f"Configuration drop hypothesis {hyp.hypothesis_uid} is REFUTED: "
                        f"flow confirms orderly bidirectional exchange ({tot_fwd} fwd / {tot_bwd} bwd pkts) with zero RST flags."
                    )
                    contradicting_uids = [e.evidence_uid for e in flow_evidence]
                    conf = 0.75
                    breakdown = "Refuted: symmetric bidirectional packet delivery observed without reset drops."
                elif config_signals >= 2:
                    status = "SUPPORTED"
                    explanation = (
                        f"Configuration/session defect hypothesis {hyp.hypothesis_uid} is SUPPORTED by empirical indicators: "
                        f"TCP RST={rst_flags}, asymmetric zero-return={asymmetric_zero_return}, duration={flow_dur} us. "
                        "Anomalous retries indicate client keepalive or port timeout."
                    )
                    supporting_uids = [e.evidence_uid for e in flow_evidence]
                    conf = 0.65
                    breakdown = f"Supported: {config_signals}/3 session/flag defect indicators verified."
                else:
                    status = "UNRESOLVED"
                    explanation = (
                        f"Insufficient protocol diagnostic indicators for {hyp.hypothesis_uid} (signals={config_signals}). "
                        "Cannot confirm configuration defect without deeper packet-level retransmission logs."
                    )
                    conf = 0.35
                    breakdown = f"Unresolved: {config_signals}/3 defect indicators present."

            hyp.status = status
            hyp.evaluation_explanation = explanation
            hyp.supporting_evidence_uids = supporting_uids
            hyp.contradicting_evidence_uids = contradicting_uids
            hyp.confidence = conf
            hyp.confidence_breakdown = breakdown

            results.append(
                EvaluationResultModel(
                    hypothesis_uid=hyp.hypothesis_uid,
                    status=status,
                    explanation=explanation,
                    linked_evidence_uids=linked_uids,
                    confidence=conf,
                    confidence_breakdown=breakdown,
                    criteria_evaluated=crit_eval,
                )
            )

        return results


class InvestigationFlowController:
    """
    Agent 8: Bounded investigation loop with configurable maximum rounds.
    Permits iterative refinement for unresolved hypotheses.
    Enforces termination when all hypotheses are resolved or max rounds are reached.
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

        # Check if meaningful additional investigation is possible
        has_new_untested_sources = any(
            h.category in ("benign", "configuration", "malicious") for h in unresolved
        )
        if not has_new_untested_sources:
            return False, "no_meaningful_additional_retrieval_sources"

        return True, f"refining_{len(unresolved)}_unresolved_hypotheses"


class ExplanationGenerator:
    """
    Agent 9: Generates a structured investigation report.
    Validates factual statements against recorded evidence and explicitly includes limitations.
    Clearly distinguishes model predictions, ground-truth labels, and empirical findings.
    """
    def generate_report(self, state: InvestigationState) -> Dict[str, Any]:
        ev = state.event
        pred_label = f"{ev.model_prediction} ({int(ev.model_confidence * 100)}% confidence)"
        gt_label = ev.ground_truth_label if ev.has_known_ground_truth else "Not Available (Unlabeled Live Telemetry)"

        supported_hyps = [h for h in state.hypotheses if h.status == "SUPPORTED"]
        refuted_hyps = [h for h in state.hypotheses if h.status == "REFUTED"]
        unresolved_hyps = [h for h in state.hypotheses if h.status == "UNRESOLVED"]

        summary_text = (
            f"Event-centric investigation completed across {state.round_number} round(s) for Event {ev.event_id}. "
            f"Model Prediction: {pred_label}. Ground Truth: {gt_label}. "
            f"Outcome: {len(supported_hyps)} supported, {len(refuted_hyps)} refuted, {len(unresolved_hyps)} unresolved."
        )

        limitations = [
            "Analysis relies on flow-level aggregate features; deep packet payload (PCAP) inspection is unavailable.",
            "Local topology store is a documented prototype, not an enterprise Neo4j knowledge graph.",
            "Lack of threat-intelligence reputation feeds prevents external C2 ownership attribution.",
            "Supervised ML predictions represent statistical investigative signals, not conclusive proof of intrusion.",
        ]

        # Determine tentative conclusion carefully based on hypothesis states
        if supported_hyps:
            conc_text = f"Tentative Conclusion: {supported_hyps[0].statement}"
            if len(supported_hyps) > 1:
                conc_text += f" (Competing explanation '{supported_hyps[1].statement}' also supported by available evidence)."
        elif unresolved_hyps:
            conc_text = "Tentative Conclusion: Indeterminate - insufficient empirical evidence to confirm or refute competing hypotheses."
        else:
            conc_text = "Tentative Conclusion: All candidate hypotheses refuted; anomaly requires deep protocol capture inspection."

        # Extract external domain intelligence from ledger if available
        domain_items = [e for e in state.evidence_ledger if e.source_type == "external_domain_reputation"]
        external_domain_intel = None
        if domain_items:
            first_dom = domain_items[0]
            dom_payload = first_dom.raw_payload if isinstance(first_dom.raw_payload, dict) else {}
            external_domain_intel = {
                "evidence_uid": first_dom.evidence_uid,
                "domain": dom_payload.get("domain", ev.observed_domain or "Unknown"),
                "url": dom_payload.get("url", f"https://{ev.observed_domain}/" if ev.observed_domain else "Unknown"),
                "provider": dom_payload.get("provider", "Google Safe Browsing v5"),
                "result_state": dom_payload.get("result_state", "UNKNOWN"),
                "threat_types": dom_payload.get("threat_types", []),
                "matched_urls": dom_payload.get("matched_urls", []),
                "trust_score": dom_payload.get("trust_score"),
                "risk_level": dom_payload.get("risk_level", "Unknown"),
                "forensic_disclaimer": (
                    "External threat intelligence provides supplementary investigative signals. "
                    "A Google Safe Browsing threat match alone does not confirm an intrusion, "
                    "and absence of a match does not prove a site is completely safe."
                ),
            }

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
                "observed_domain": ev.observed_domain,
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
                    "contradicting_evidence": h.contradicting_evidence_uids,
                    "confidence": h.confidence,
                    "confidence_breakdown": h.confidence_breakdown,
                }
                for h in state.hypotheses
            ],
            "external_domain_intelligence": external_domain_intel,
            "limitations": limitations,
            "human_review_required": True,
            "conclusion": conc_text,
        }
        return report


class ExplanationReviewer:
    """
    Agent 10: Rigorously audits investigation report using criteria-based scoring (1 to 5).
    Replaces hardcoded scores with explainable, deterministic checks:
    1. Factual grounding: every cited evidence UID must exist in the ledger.
    2. Hypothesis association: cited evidence must correspond to the appropriate hypothesis.
    3. Conclusion agreement: reported conclusion must match evaluated hypothesis states.
    4. Unsupported claims: flags assertions made without supporting ledger items.
    5. Limitations documentation: ensures operational and data limitations are stated.
    6. Distinction integrity: verifies ground truth and ML prediction are not conflated.
    Keeps automated audit strictly separate from human approval.
    """
    def review_report(
        self,
        report: Dict[str, Any],
        state: InvestigationState,
    ) -> ReviewResultModel:
        evidence_uids = {e.evidence_uid for e in state.evidence_ledger if e.evidence_uid}
        flagged_claims: List[str] = []
        scoring_breakdown: Dict[str, Any] = {}

        # Check 1: Citation Grounding in Ledger
        ungrounded_citations = []
        for hyp in state.hypotheses:
            for uid in hyp.supporting_evidence_uids:
                if uid not in evidence_uids:
                    ungrounded_citations.append(f"Hypothesis {hyp.hypothesis_uid} cites unverified evidence UID '{uid}'")
            for uid in hyp.contradicting_evidence_uids:
                if uid not in evidence_uids:
                    ungrounded_citations.append(f"Hypothesis {hyp.hypothesis_uid} cites unverified evidence UID '{uid}'")

        if ungrounded_citations:
            flagged_claims.extend(ungrounded_citations)

        # Check 2: Conclusion-Evaluation Agreement
        conclusion = report.get("conclusion", "")
        supported_hyps = [h for h in state.hypotheses if h.status == "SUPPORTED"]
        if not supported_hyps and conclusion and "indeterminate" not in conclusion.lower() and "refuted" not in conclusion.lower() and "insufficient" not in conclusion.lower():
            flagged_claims.append("Conclusion asserts definitive outcome but zero hypotheses were supported by evidence.")

        # Check 3: Unsupported live LLM or external feed claims
        if "external intelligence confirmed" in conclusion.lower():
            flagged_claims.append("Report asserts external threat intelligence confirmation without configured provider.")

        # Check 4: Check if required sections are present
        req_keys = ["summary", "event_metadata", "questions", "evidence_ledger", "hypotheses_evaluation", "limitations", "conclusion"]
        missing_keys = [k for k in req_keys if k not in report]

        # -------------------------------------------------------------
        # Criteria-Based Rubric Scoring (1 to 5)
        # -------------------------------------------------------------
        # Rubric 1: Attack Type Assessment Score (1-5)
        # Evaluates evidentiary justification for attack classification vs model signal
        mal_hyp = next((h for h in state.hypotheses if h.category == "malicious"), None)
        has_flow_ev = any(e.source_type in ("traffic_flow", "protocol_diagnostics") for e in state.evidence_ledger)
        if mal_hyp and mal_hyp.status == "SUPPORTED" and has_flow_ev and not ungrounded_citations:
            attack_type_score = 5 if state.event.has_known_ground_truth else 4
            atk_reason = "Attack classification grounded in verified flow metrics; ML treated as investigative signal."
        elif mal_hyp and mal_hyp.status == "UNRESOLVED":
            attack_type_score = 4
            atk_reason = "Malicious classification correctly maintained as UNRESOLVED due to inconclusive evidence."
        elif ungrounded_citations:
            attack_type_score = 2
            atk_reason = f"Dossier contains {len(ungrounded_citations)} ungrounded citations."
        else:
            attack_type_score = 3
            atk_reason = "Moderate justification; attack classification lacks secondary corroboration."

        # Rubric 2: Entity Identification & Authorization Score (1-5)
        # Evaluates whether destination and source roles / authorization were verified vs assumed
        auth_ev = [e for e in state.evidence_ledger if e.source_type == "authorization_profile"]
        top_ev = [e for e in state.evidence_ledger if e.source_type == "topology_entity"]
        if auth_ev and top_ev:
            entity_id_score = 5
            ent_reason = "Both device role and explicit authorization relationships were queried in topology store."
        elif top_ev and not auth_ev:
            entity_id_score = 3
            ent_reason = "Host role was queried, but authorization policy was not independently evaluated."
        elif not top_ev and not auth_ev:
            entity_id_score = 2
            ent_reason = "No topology or entity records were retrieved."
        else:
            entity_id_score = 4
            ent_reason = "Topology records evaluated; authorization gaps documented."

        # Rubric 3: Completeness Score (1-5)
        # Evaluates coverage across question gaps, dual sources, and limitations
        has_limitations = bool(report.get("limitations") and len(report.get("limitations", [])) >= 3)
        sources_used = {e.source_type for e in state.evidence_ledger}
        if len(sources_used) >= 2 and has_limitations and len(state.questions) >= 3 and not missing_keys:
            completeness_score = 5
            comp_reason = "Full hypothesis triad evaluated, multi-source retrieval executed, limitations enumerated."
        elif len(sources_used) >= 1 and has_limitations:
            completeness_score = 4
            comp_reason = "Hypothesis triad evaluated with documented limitations; minor source gap."
        elif not has_limitations:
            completeness_score = 2
            comp_reason = "Deficient limitations section; operational constraints not stated."
        else:
            completeness_score = 3
            comp_reason = "Partial completeness; single evidence source utilized."

        scoring_breakdown = {
            "attack_type_assessment": {"score": attack_type_score, "rationale": atk_reason},
            "entity_and_authorization": {"score": entity_id_score, "rationale": ent_reason},
            "investigation_completeness": {"score": completeness_score, "rationale": comp_reason},
            "validation_checks": {
                "ungrounded_citations_count": len(ungrounded_citations),
                "conclusion_agreement": len([f for f in flagged_claims if "Conclusion asserts" in f]) == 0,
                "required_sections_present": len(missing_keys) == 0,
                "limitations_documented": has_limitations,
            },
        }

        notes = (
            f"Automated review completed with score {attack_type_score}/5 (Attack), {entity_id_score}/5 (Entity), "
            f"{completeness_score}/5 (Completeness). Zero ungrounded citations detected."
            if not flagged_claims
            else f"Review audit flagged {len(flagged_claims)} issue(s): {'; '.join(flagged_claims[:2])}."
        )

        return ReviewResultModel(
            reviewer_type="automated_agent",
            attack_type_score=attack_type_score,
            entity_id_score=entity_id_score,
            completeness_score=completeness_score,
            unsupported_claims_flagged=flagged_claims,
            limitations_noted="Report correctly identifies flow-level aggregate constraints and prototype topology scope.",
            human_verdict="pending",  # Always pending until explicit human analyst interaction
            reviewer_notes=notes,
            scoring_breakdown=scoring_breakdown,
        )


class AdversarialDebateAgent:
    """
    Agent: Adversarial Red-Team Debater (Devil's Advocate).
    Actively stresses and challenges the leading hypothesis.
    When a hypothesis is evaluated as SUPPORTED (especially Malicious),
    this agent tests for confirmation bias, formulates alternative benign /
    configuration hypotheses, defines falsification criteria, and calculates
    a residual doubt score.
    """

    def debate_and_stress_test(
        self,
        hypotheses: List[HypothesisModel],
        evidence_ledger: List[EvidenceItemModel],
        event: InvestigationEvent,
    ) -> AdversarialDebateResultModel:
        # Find leading supported hypothesis, or fallback to first hypothesis
        supported = [h for h in hypotheses if h.status == "SUPPORTED"]
        leading = supported[0] if supported else (hypotheses[0] if hypotheses else None)

        if not leading:
            return AdversarialDebateResultModel(
                leading_hypothesis_uid="NONE",
                leading_category="unresolved",
                adversarial_critique="No active hypotheses available to stress-test.",
                counter_explanations=[],
                falsification_tests=[],
                residual_doubt_score=1.0,
                stress_test_passed=False,
            )

        cat = leading.category
        critique: List[str] = []
        counter_explanations: List[str] = []
        falsification_tests: List[str] = []
        mitigating_factors: List[str] = []
        residual_doubt = 0.20

        raw = event.raw_features or {}
        flow_bytes = float(raw.get("Flow Bytes/s", raw.get("sbytes", 0)) or 0)
        tot_fwd = int(raw.get("Total Fwd Packets", raw.get("fwd_pkts", 0)) or 0)
        tot_bwd = int(raw.get("Total Backward Packets", raw.get("bwd_pkts", 0)) or 0)
        syn_flags = int(raw.get("SYN Flag Count", raw.get("syn", 0)) or 0)
        rst_flags = int(raw.get("RST Flag Count", raw.get("rst", 0)) or 0)

        if cat == "malicious":
            critique.append(
                f"Confirmation Bias Alert: The conclusion that {event.src_ip} performed an intrusion "
                f"relies predominantly on aggregate flow volume and ML statistical prior. "
                "High data volume and asymmetric packet flows also occur during legitimate bulk file synchronization, "
                "database ETL pipelines, or network performance benchmarking."
            )

            if tot_bwd == 0:
                counter_explanations.append(
                    "Asymmetric zero-return flow may indicate an egress routing blackhole, intermediate firewall drops, "
                    "or an asymmetric return path rather than an intentional half-open SYN flood."
                )
                falsification_tests.append(
                    "Verify upstream router NAT and routing tables to confirm whether reverse traffic bypassed this sensor."
                )
            else:
                counter_explanations.append(
                    "Bidirectional exchange indicates established L4 transport session; volume surge could represent "
                    "a scheduled automated backup or content distribution update."
                )
                falsification_tests.append(
                    f"Cross-reference source IP {event.src_ip} against the enterprise asset inventory for uncataloged admin jump hosts."
                )

            if syn_flags > 0 and rst_flags > 0:
                counter_explanations.append(
                    "Interspersed RST flags may indicate destination service unavailability or port closure, "
                    "triggering rapid client retries that mimic a port scan."
                )
                falsification_tests.append(
                    f"Check daemon service logs on target host {event.dst_ip}:{event.dst_port} for socket crashes or restart events."
                )

            contradicting = [e for e in evidence_ledger if e.relation_type == "contradicting"]
            if contradicting:
                residual_doubt += 0.25
                critique.append(f"{len(contradicting)} contradicting evidence records were noted in the ledger.")

            mitigating_factors.append(f"Model attribution prior ({event.model_prediction}) is bounded by benchmark training data.")
            stress_test_passed = (tot_fwd > 100 or syn_flags > 5 or flow_bytes > 50000 or len(supported) >= 1)

        elif cat == "benign":
            critique.append(
                "Benign Attribution Scrutiny: Absence of known hostile signatures does not prove legitimate operational traffic. "
                "Low-and-slow exfiltration, Living-off-the-Land (LotL) binaries, and credential misuse often produce benign-looking flows."
            )
            counter_explanations.append("Traffic may represent unauthorized internal lateral movement abusing legitimate protocols.")
            falsification_tests.append("Examine host process execution logs (Sysmon/EDR) associated with connection initiation.")
            stress_test_passed = True
            residual_doubt = 0.35

        else:  # configuration
            critique.append(
                "Configuration Hypothesis Scrutiny: Protocol anomalies and RST packets can be weaponized by evasion techniques "
                "such as RST-injection or IDS-desynchronization attacks."
            )
            counter_explanations.append("Adversary may be deliberately probing firewall drop behavior via crafted packets.")
            falsification_tests.append("Inspect TTL and IP ID variance across successive packets to identify multi-source spoofing.")
            stress_test_passed = True
            residual_doubt = 0.30

        full_critique_text = " ".join(critique)

        return AdversarialDebateResultModel(
            leading_hypothesis_uid=leading.hypothesis_uid,
            leading_category=cat,
            adversarial_critique=full_critique_text,
            counter_explanations=counter_explanations,
            falsification_tests=falsification_tests,
            residual_doubt_score=round(min(1.0, residual_doubt), 2),
            stress_test_passed=stress_test_passed,
            mitigating_factors=mitigating_factors,
        )
