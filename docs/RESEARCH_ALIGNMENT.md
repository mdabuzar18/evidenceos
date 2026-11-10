# Research Alignment: (EC)² Framework vs. EVIDENCEOS Implementation

## Reference Paper
> **Title**: “(EC)²: Event-Centric Explainability for Cybersecurity Through Multi-Agent LLM Investigations”  
> **Authors**: Published research in multi-agent incident investigation and cybersecurity explainability.

---

## Academic & Research Integrity Statement

**EVIDENCEOS is an independent, research-inspired implementation** of the event-centric explainability paradigm proposed in the (EC)² paper. EVIDENCEOS does **not** claim to reproduce the published paper’s exact experimental numbers, proprietary fine-tuned weights, or commercial infrastructure. 

Instead, EVIDENCEOS translates the paper's core scientific principles into a fully functional, offline-safe, native desktop forensics workbench that can be rigorously inspected, executed, and benchmarked by academic evaluators.

---

## Architectural Comparison Matrix

| Architectural Dimension | Reference Paper: (EC)² | EVIDENCEOS Native Desktop Implementation | Design Rationale & Differences |
| :--- | :--- | :--- | :--- |
| **User Interface** | Web-based SOC console / API endpoints | **Native PySide6 Desktop GUI** (Cross-Platform: macOS, Windows 10/11, Linux) | Strict academic requirement for standalone desktop execution without browsers or web servers. |
| **Agent Topology** | Multi-Agent LLM Graph with dynamic prompt chains | **10 Distinct Testable Agent Classes** (`ContextualQuestionGenerator`, `EvidenceGatheringCoordinator`, `HypothesisGenerator`, `InvestigationPlanner`, `TrafficEvidenceRetriever`, `TopologyEvidenceRetriever`, `HypothesisEvaluator`, `InvestigationFlowController`, `ExplanationGenerator`, `ExplanationReviewer`) | Modular, unit-testable Python architecture with documented typed inputs/outputs. |
| **Reasoning Engine** | External Commercial LLM (GPT-4 / Claude) | **Deterministic Rule/SHAP Synthesizer (Default)** + Optional Google Gemini 2.5 Provider | Guarantees 100% offline functionality, deterministic evaluation, and zero external credential dependencies. |
| **Traffic Telemetry Store** | PostgreSQL + Raw PCAP storage | **SQLite ACID Store + CSV Stream Ingestion** (`data/uploads/`, `data/samples/`) | Portable single-binary relational store suitable for lab evaluations without external database server configuration. |
| **Topology & Entity Store** | Enterprise Neo4j Graph Database | **Local SQLite Prototype Entity Model** (`network_entities`, `network_relationships`) | **Documented Prototype**: explicitly does *not* claim enterprise graph equivalence; stores local IP, role, and authorization policy metadata. |
| **Hypothesis Space** | Unbounded LLM generation | **Bounded 3-Hypothesis Triad** (Malicious Attack, Benign Operational Surge, Configuration Anomaly) | Enforces structured evaluation of competing explanations rather than premature attack confirmation. |
| **Hypothesis Evaluation States** | Multi-class rating | **Strict Tri-State: `SUPPORTED`, `REFUTED`, `UNRESOLVED`** | Lack of evidence is strictly evaluated as `UNRESOLVED`, never falsely claimed as proof of refutation. Refutation requires explicit contradictory evidence. |
| **Investigation Loop** | Dynamic agent recursions | **Bounded Flow Control** (Configurable `max_rounds=2`, with explicit termination reasons) | Prevents infinite loops and non-deterministic recursion; permits one targeted refinement cycle. |
| **Verification & Anti-Hallucination** | Critique prompts | **Canonical JSON + SHA-256 Ledger + Criteria-Based Audit** | Every factual statement is matched against recorded evidence IDs (`EVD-xxx`); ungrounded claims are flagged and scored. |
| **Incident Sign-Off** | Automated closure | **Mandatory Human Analyst Decision** (`confirmed_incident`, `false_positive`, `unresolved`, `dismissed`) | Adheres to human-in-the-loop governance; prevents AI hallucinations from triggering automated remediation. |
| **Model Explainability** | LLM natural language rationales | **Dual-Tier XAI**: Low-level **SHAP Shapley Values** (TreeExplainer/LinearExplainer) + High-level **Event-Centric Investigation** | Cleanly separates statistical feature sensitivity from contextual evidentiary reasoning. |
| **External Threat Intelligence** | Ad-hoc LLM knowledge retrieval (prone to hallucination) | **Google Safe Browsing API v5 Adapter + Local Cache Store** | Strict RFC/IDN normalization, official v5 search endpoint (`GET /v5/urls:search`), SHA-256 ledger registration, and strict forensic boundary (never converts IPs to domains). |

---

## Evidence-Based Hypothesis Evaluation

EVIDENCEOS enforces empirical, evidence-grounded hypothesis evaluation:

1. **Malicious Hypothesis ($H_{\text{malicious}}$)**:
   - Evaluates empirical traffic indicators: volumetric surge (e.g. `Flow Bytes/s > 20000`), SYN flag anomalies (`SYN > 0` with zero return packets), flow duration irregularities, and detector predictions.
   - **Critical Rule**: Machine learning predictions are treated as *investigative signals*, never conclusive proof of an attack.
   - **Supported**: Requires at least two empirical signals (e.g., volume surge + SYN anomaly, corroborated by detector prior).
   - **Refuted**: Requires explicit contradictory evidence (e.g., documented authorized policy + baseline flow rates + balanced bidirectional packet delivery).
   - **Unresolved**: Inconclusive telemetry or missing flow records. Absence of evidence is strictly `UNRESOLVED`.

2. **Benign Hypothesis ($H_{\text{benign}}$)**:
   - **Critical Rule**: A registered IP address alone must NEVER establish that traffic is authorized.
   - Evaluates both device role (`NetworkEntity`) AND explicit communication policy (`NetworkRelationship`).
   - **Supported**: Target device is cataloged in topology and an explicit authorized relationship or scheduled task exists.
   - **Unresolved**: Host is cataloged, but authorization policy is unrecorded/absent.
   - **Refuted**: Explicit unauthorized probing combined with hostile flood telemetry.

3. **Configuration Hypothesis ($H_{\text{config}}$)**:
   - Evaluates protocol diagnostics: TCP RST bursts, unacknowledged connection retries, micro-flows (`duration < 1000 us`), and asymmetric zero-return packet drops.
   - **Supported**: Concrete empirical evidence of TCP RST bursts or timeout retries.
   - **Refuted**: Graceful 3-way handshake and orderly bidirectional transport observed without reset drops.
   - **Unresolved**: Missing flag telemetry.

4. **Transparent Confidence Calculation**:
   - Confidence is computed using an explicit formula based on positive indicator counts and evidence reliability weights:
     $$C = 0.50 + 0.15 \times (\text{positive empirical signals})$$
   - Formulations are transparently logged in `confidence_breakdown` rather than presented as calibrated statistical probabilities.

---

## Semantic Investigation Planning & Question Alignment

Positional list matching has been replaced with explicit semantic mapping:
- **Malicious Questions** map strictly to `traffic_flow` evidence retrievers to extract duration, bytes/s, and packet counts.
- **Benign Questions** map to dual steps: `topology_entity` (device role/criticality) and `authorization_profile` (authorized service/admin policy).
- **Configuration Questions** map to `protocol_diagnostics` to inspect TCP flags (SYN/RST/FIN) and session termination.
- Plan steps track planned actions, executed actions, and actual results. When telemetry is empty or unrecorded, steps report `"No matching evidence found"` and are never reported as false successes.

---

## Cryptographic Evidence Integrity vs. Authenticity

EVIDENCEOS implements deterministic canonical JSON serialization (RFC 8785 principles) before computing SHA-256 digests:
- Payload dictionaries are sorted by key with compact separators `(",", ":")` and UTF-8 encoding.
- The resulting digest `sha256-<hex>` is verified via `verify_evidence_integrity()`.
- **Forensic Principle**: A SHA-256 digest establishes whether a payload has remained unchanged relative to its recorded state in SQLite. It does **not** independently prove that external network telemetry was authentic at the physical wire level. This distinction is maintained throughout evidence ledgers and report limitations.
- Duplicate evidence items with identical canonical hashes are deduplicated in the ledger.

---

## Criteria-Based Explanation Review & Human Governance

Hardcoded rubric scores have been replaced with explainable, deterministic criteria scoring (1 to 5):
- **Attack Type Assessment (1-5)**: Evaluates whether attack classification is justified by empirical telemetry, ensuring ML predictions are treated as signals rather than ground truth.
- **Entity & Authorization (1-5)**: Evaluates whether device roles were verified and authorization policies were checked rather than assumed.
- **Completeness (1-5)**: Evaluates coverage across the hypothesis triad, multi-source retrieval, and limitations documentation.
- **Citation Grounding**: Every cited evidence UID is audited against the active investigation ledger. Ungrounded citations and conclusion mismatches are flagged.
- **Human Governance**: Automated reviewer verdicts set `human_verdict = "pending"`. Human analyst sign-off (`confirmed_incident`, `false_positive`, `unresolved`) is mandatory before case closure.

---

## Controlled Ablation Experiment Protocol

EVIDENCEOS implements six experimental configurations in `desktop/services/evaluation_service.py`:
1. **Full 10-Agent Workflow**: Contextual questions, 3-hypothesis triad, semantic planning, dual-source retrieval, bounded loop, and criteria review.
2. **Without Contextual Initialization (`no_questions`)**: Bypasses information-gap questions; relies on unguided planning.
3. **Without Investigation Planning (`no_planning`)**: Bypasses targeted query sequencing; retrieves raw telemetry sequentially without semantic alignment.
4. **Traffic-Only Evidence (`traffic_only`)**: Disables local topology and authorization policy retrieval.
5. **Topology-Only Evidence (`topology_only`)**: Disables flow rate and duration telemetry retrieval.
6. **Without Explanation Review (`no_review`)**: Skips the automated citation and unsupported claim verification audit.

Across each variant, EVIDENCEOS empirically records:
- Execution latency (ms)
- Evidence ledger count
- Resolution rate (%)
- Supported, refuted, and unresolved hypothesis counts
- Review completeness score (1–5)
- Failed retrieval counts

---

## Documented Research Limitations

1. **Flow-Level Telemetry Constraint**: Ingestion processes flow aggregates (e.g. CICIDS2017, UNSW-NB15 features). Full packet-level payload (PCAP) parsing is not implemented.
2. **Prototype Topology Model**: The local SQLite entity table models basic subnets and roles, but lacks graph-traversal query capabilities (Cypher/Neo4j).
3. **Threat Intelligence Boundary**: URL and domain threat intelligence is integrated via Google Safe Browsing API v5 with a local SQLite cache. However, external reputation is strictly supplementary: an absence of observable domains or URLs in telemetry defaults to UNRESOLVED, a threat match alone does not confirm an intrusion, and IP addresses are never auto-converted to synthetic domain names.
4. **Dual-Mode AI Engine**: Local deterministic fallback is enabled by default for reproducible offline evaluation. Gemini API integration is optional and requires user-provided API credentials.
