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
| **Topology & Entity Store** | Enterprise Neo4j Graph Database | **Local SQLite Prototype Entity Model** (`network_entities`, `network_relationships`) | **Documented Prototype**: explicitly does *not* claim enterprise graph equivalence; stores local IP, role, and criticality metadata. |
| **Hypothesis Space** | Unbounded LLM generation | **Bounded 3-Hypothesis Triad** (Malicious Attack, Benign Operational Surge, Configuration Anomaly) | Enforces structured evaluation of competing explanations rather than premature attack confirmation. |
| **Hypothesis Evaluation States** | Multi-class rating | **Strict Tri-State: `SUPPORTED`, `REFUTED`, `UNRESOLVED`** | Lack of evidence is strictly evaluated as `UNRESOLVED`, never falsely claimed as proof of refutation. |
| **Investigation Loop** | Dynamic agent recursions | **Bounded Flow Control** (Configurable `max_rounds=2`, with explicit termination reasons) | Prevents infinite loops and non-deterministic recursion; permits one targeted refinement cycle. |
| **Verification & Anti-Hallucination** | Critique prompts | **Cryptographic SHA-256 Ledger + Automated Claim Citation Audit** | Every factual statement is matched against recorded evidence IDs (`EVD-xxx`); ungrounded claims are flagged. |
| **Incident Sign-Off** | Automated closure | **Mandatory Human Analyst Decision** (`confirmed_incident`, `false_positive`, `unresolved`, `dismissed`) | Adheres to human-in-the-loop governance; prevents AI hallucinations from triggering automated remediation. |
| **Model Explainability** | LLM natural language rationales | **Dual-Tier XAI**: Low-level **SHAP Shapley Values** (TreeExplainer/LinearExplainer) + High-level **Event-Centric Investigation** | Cleanly separates statistical feature sensitivity from contextual evidentiary reasoning. |

---

## Controlled Ablation Experiment Protocol

EVIDENCEOS implements the following ablation variants in `desktop/services/evaluation_service.py` to scientifically measure component utility across identical event sets:

1. **Full 10-Agent Workflow**: Contextual questions, 3-hypothesis triad, targeted planning, dual-source retrieval, flow controller loop, and explanation review.
2. **Without Contextual Initialization (`no_questions`)**: Skips information-gap analysis; relies on unguided planning.
3. **Without Investigation Planning (`no_planning`)**: Bypasses targeted query sequencing; retrieves raw telemetry uncoordinated.
4. **Traffic-Only Evidence (`traffic_only`)**: Disables local topology and role retrieval.
5. **Topology-Only Evidence (`topology_only`)**: Disables flow rate and duration telemetry retrieval.
6. **Without Explanation Review (`no_review`)**: Skips the automated citation and unsupported claim verification audit.

---

## Documented Research Limitations

1. **Flow-Level Telemetry Constraint**: Ingestion processes flow aggregates (e.g. CICIDS2017, UNSW-NB15 features). Full packet-level payload (PCAP) parsing is not implemented.
2. **Prototype Topology Model**: The local SQLite entity table models basic subnets and roles, but lacks graph-traversal query capabilities (Cypher/Neo4j).
3. **Threat Intelligence Integration**: External IP reputation feeds (e.g. VirusTotal, AlienVault OTX) are not integrated in offline mode; remote C2 attribution remains labeled as an unverified hypothesis.
