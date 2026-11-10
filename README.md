# EVIDENCEOS: Research-Oriented Multi-Agent Intrusion Investigation Workbench

A native desktop digital forensics instrument and multi-agent incident investigation framework for explainable network intrusion detection, inspired by the research paper:

> **“(EC)²: Event-Centric Explainability for Cybersecurity Through Multi-Agent LLM Investigations”**  
> *(Scientific reference and conceptual inspiration; an independent, offline-first implementation).*

EVIDENCEOS provides empirical network telemetry processing, leak-free scikit-learn models, cryptographic evidence registries, and an event-centric multi-agent deliberation loop with formal ablation benchmarking.

---

## Research-Inspired Architecture & Scientific Principles

EVIDENCEOS operationalizes event-centric explainability through four core pillars:

1. **Strict Evidentiary Grounding**: Every finding, claim, and hypothesis must cite immutable evidence identifiers (`EVD-UID`) traceable to raw CSV telemetry row offsets with SHA-256 integrity digests. Uncited claims are rejected during explanation review.
2. **Competing Hypotheses Triad**: For every investigated event, agents formulate three mutually competing hypotheses:
   - $H_{\text{malicious}}$: Host compromised / targeted malicious activity.
   - $H_{\text{benign}}$: Authorized operational traffic or harmless anomaly.
   - $H_{\text{config}}$: Network misconfiguration or protocol anomaly.
   All hypotheses start strictly as `UNVERIFIED` and evaluate to `SUPPORTED`, `REFUTED`, or `UNRESOLVED`. Crucially, an absence of matching evidence results in `UNRESOLVED`, never `REFUTED`.
3. **Event-Centric 10-Agent Investigation Team**:
   - **Contextual Question Generator**: Formulates targeted investigative questions to uncover missing telemetry context.
   - **Evidence Gathering Coordinator**: Dispatches evidence requests and registers immutable evidence items with stable IDs.
   - **Hypothesis Generator**: Establishes the 3-hypothesis triad with explicit verification criteria.
   - **Investigation Planner**: Devises targeted question-to-source execution plans.
   - **Traffic Evidence Retriever**: Extracts flow metrics, duration, bytes, and flags from telemetry with SHA-256 hashes.
   - **Topology Evidence Retriever**: Queries the local entity graph (prototype topology store) for device roles, subnets, and critical assets.
   - **Hypothesis Evaluator**: Weighs evidence against hypothesis criteria without bias.
   - **Investigation Flow Controller**: Evaluates stopping criteria or triggers bounded iterative refinement (max 2 rounds) when critical gaps remain.
   - **Explanation Generator**: Synthesizes a structured incident dossier highlighting key findings, evidence citations, and investigative limitations.
   - **Explanation Reviewer**: Automatically audits claims, checks citation grounding against the ledger, and scores 1–5 rubrics.
4. **Controlled Ablation Benchmarking**: Built-in empirical ablation engine evaluating the exact contribution of each agentic stage:
   - Full Multi-Agent Workflow
   - No Contextual Questions
   - No Investigation Planning
   - Traffic Only (No Topology)
   - Topology Only (No Traffic)
   - No Explanation Review

See [`docs/RESEARCH_ALIGNMENT.md`](file:///Users/abuzar/Downloads/Multi%20Agent%20Project/docs/RESEARCH_ALIGNMENT.md) for full scientific alignment documentation, architectural differences, and evaluation protocols.

---

## 10-View Native Desktop Workbench

The PySide6 desktop interface provides a 10-view workflow designed for forensic analysts:

1. **Security Overview**: Metric cards, active alerts table, and real-time canvas network topology.
2. **Dataset Manager**: Ingestion of CSV telemetry, schema validation, preview statistics, and class imbalance metrics.
3. **Model Training**: Leak-free Random Forest and Logistic Regression training with held-out validation and artifact versioning.
4. **Investigation Studio**:
   - Event summary header clearly distinguishing model predictions from ground truth labels and observed domain telemetry.
   - Contextual Questions table and Evidence Ledger with read-only payload viewer and cryptographic digest verification.
   - Competing Hypotheses table with colored status indicators (`SUPPORTED`, `REFUTED`, `UNRESOLVED`).
   - Multi-agent progress trace and human sign-off actions (*Confirm Incident*, *False Positive*, *Unresolved*).
5. **Evidence Explorer**: Searchable, filterable cryptographic evidence ledger with raw payload inspection.
6. **Explainability & SHAP**: Global feature importances, local per-event SHAP waterfall/bar charts, and feature contribution tables.
7. **Research Evaluation**:
   - *Detection Evaluation*: Accuracy, precision, recall, F1, ROC-AUC, confusion matrix, and class distribution on held-out test splits.
   - *Controlled Ablations*: Automated 6-variant ablation benchmarking measuring question count, evidence items, hypothesis states, review score, and runtime.
   - *Expert Rubric Sign-Off*: 1–5 rating scales (Completeness, Grounding, Coherence, Actionability) and formal investigator approval.
8. **URL Threat Intelligence (Google Safe Browsing API v5)**:
   - Standalone URL threat investigation and incident case correlation.
   - Official Google Safe Browsing v5 client lookup endpoint (`GET /v5/urls:search`).
   - Categorized threat intelligence states (`KNOWN_THREAT`, `NO_MATCH_FOUND`, `UNKNOWN`, `PROVIDER_UNAVAILABLE`, `API_KEY_NOT_CONFIGURED`).
   - Threat category identification (e.g., `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`) and matched URLs.
   - Persistent SQLite lookup history stamped with canonical SHA-256 integrity digests.
9. **Incident Reports**: Formal PDF dossier generation (ReportLab) and structured JSON incident package exports with external threat intelligence sections.
10. **Settings & Diagnostics**: Cross-platform runtime environment detection (OS name, version, architecture, Python, Qt), AI engine status with local deterministic fallback, and Google Safe Browsing API status and connectivity validation.

---

## URL Threat Intelligence Module (Google Safe Browsing API v5)

EVIDENCEOS incorporates a production-grade external threat intelligence engine using the official [Google Safe Browsing API v5](https://developers.google.com/safe-browsing/reference/rest/v5/urls/search).

### Core Forensic Capabilities & Protocols
- **Two Distinct Investigation Workflows**:
  - *Workflow A (Standalone & Manual Investigation)*: Analyst inputs a suspicious URL or hostname. The system queries Google Safe Browsing API v5, classifies the target into documented result states (`KNOWN_THREAT`, `NO_MATCH_FOUND`, `UNKNOWN`, etc.), displays threat categories, and links the dossier to active cases. Quick-test buttons load official Google Safe Browsing test URLs for malware, phishing, and unwanted software.
  - *Workflow B (Automated Telemetry Enrichment)*: During multi-agent investigation runs, the telemetry inspector evaluates actual network indicators (`Domain`, `Hostname`, `DNS Query`, `SNI`, `URL`, `Host`). If observed, external threat intelligence is automatically queried and registered into the evidence ledger.
- **Forensic Integrity & Boundary Principle**:
  - Raw IP addresses are **never** auto-converted to synthetic domains.
  - If no domain or URL is observed in telemetry, the system explicitly reports:
    `"Domain reputation unavailable: no observable domain information was present in the event telemetry."`
  - A threat match alone does not confirm an intrusion into the local network, and an absence of a threat match does **not** prove a site is completely safe (mandatory forensic disclaimer stamped on all records).
- **Official Google Safe Browsing API v5 Architecture**:
  - Queries `GET https://safebrowsing.googleapis.com/v5/urls:search?urls={url}&key={api_key}`.
  - Response parsing maps `threats` array to `KNOWN_THREAT` (with threat categories and matched URLs) or `NO_MATCH_FOUND`.
  - Credentials remain strictly isolated on the backend and are never sent to frontends or printed in system logs.
  - Full support for rate-limiting (HTTP 429), authentication/policy errors (HTTP 401/403), request timeouts, and offline cache retrieval.
- **Environment Configuration**:
  ```bash
  GOOGLE_SAFE_BROWSING_API_KEY="your-api-key-here"
  GOOGLE_SAFE_BROWSING_BASE_URL="https://safebrowsing.googleapis.com/v5"
  GOOGLE_SAFE_BROWSING_TIMEOUT_SEC=10.0
  ```
  *(When unconfigured, the application runs seamlessly in offline cache-only mode without errors or fabricated statuses).*

---

## Technology Stack

- **Native Desktop GUI**: Python 3.12, PySide6 (Qt for Python 6.7+), Custom `QPainter` canvas visualizations, background worker threads (`QRunnable`/`QThreadPool`)
- **Machine Learning & XAI**: Scikit-learn, Pandas, NumPy, SHAP
- **Database**: SQLite (ACID-compliant relational store with custom prototype topology schema)
- **Generative AI & Deterministic Fallback**: Dual-mode engine supporting Google Gemini API and a 100% offline, deterministic rule-based local fallback
- **Report Generation**: ReportLab PDF and structured JSON exports
- **Testing**: Pytest, HTTPX

---

## Running the Application (Cross-Platform)

The desktop application runs natively across macOS (Apple Silicon & Intel), Windows 10/11, and Linux distributions without browsers, WebEngine, or Node.js.

### macOS / Linux:
```bash
./scripts/run_desktop.sh
```
Or directly via Python:
```bash
PYTHONPATH=.:backend backend/.venv/bin/python3 desktop/main.py
```

### Windows 10 / Windows 11:
```bat
scripts\run_desktop.bat
```
Or in PowerShell:
```powershell
$env:PYTHONPATH=".;backend"
backend\.venv\Scripts\python.exe desktop\main.py
```

---

## Automated Test Suites

All components are covered by rigorous unit and regression test suites:

```bash
# Run all test suites
for f in backend/tests/test_*.py; do
  QT_QPA_PLATFORM=offscreen PYTHONPATH=.:backend backend/.venv/bin/pytest "$f" -v || exit 1
done
```

Individual test suites:
- `backend/tests/test_deep_audit_improvements.py`: Hypothesis evaluation edge cases, empirical indicators, authorization policies, canonical hashing, tampering detection, semantic planning, criteria-based review.
- `backend/tests/test_event_centric_workflow.py`: 10 agents, bounded iteration, hypothesis triad, citation review.
- `backend/tests/test_evaluation_service.py`: Leak-free ML evaluation, 6-variant controlled ablations, rubric recording.
- `backend/tests/test_investigation_workflow_regression.py`: Idempotent investigations, alert integrity, evidence chaining.
- `backend/tests/test_desktop_gui.py`: PySide6 9-view navigation, model training view, and investigation studio.
- `backend/tests/test_platform_detection.py`: Cross-platform OS, architecture, and runtime detection.
- `backend/tests/test_datasets.py`: Ingestion, schema validation, and dataset uniqueness.

---

## MCA Final-Year Project Demonstration Guide

For evaluators and academic review panels, EVIDENCEOS can be demonstrated via the following workflow:

1. **Step 1 — Ingestion & Telemetry Audit (Dataset Manager)**:
   - Launch the desktop workbench and view imported benchmark datasets (e.g. CICIDS2017 / UNSW-NB15).
   - Observe real class distributions, feature schemas, and chunked CSV validation statistics.
2. **Step 2 — Model Training & Evaluation (Model Training View)**:
   - Train a Random Forest or Logistic Regression model with leak-free 80/20 held-out test splits.
   - Inspect accuracy, macro-F1, confusion matrices, and ROC-AUC metrics.
3. **Step 3 — Multi-Agent Event-Centric Investigation (Investigation Studio)**:
   - Select an alert (e.g. DDoS volumetric surge or reconnaissance sweep).
   - Click **Run 7-Agent Event-Centric Workflow**:
     - *Agent 1* uncovers missing informational gaps.
     - *Agent 3* establishes the 3-hypothesis triad ($H_{\text{malicious}}$, $H_{\text{benign}}$, $H_{\text{config}}$).
     - *Agent 4* semantically maps hypotheses to targeted evidence sources.
     - *Agents 5 & 6* query empirical telemetry and prototype topology/authorization stores.
     - *Agent 7* evaluates hypotheses against empirical criteria (absence of evidence evaluates to `UNRESOLVED`).
     - *Agent 8* bounds the refinement loop to a maximum of 2 rounds.
     - *Agent 9 & 10* synthesize the dossier and audit citations with criteria-based 1–5 rubric scoring.
   - Complete the human-in-the-loop governance sign-off by clicking **✓ Confirm Incident** or **✗ False Positive**.
4. **Step 4 — Explainability & Forensic Proof (Explainability & Explorer Views)**:
   - Inspect SHAP feature attribution bar charts to understand detector sensitivity.
   - Inspect the cryptographic evidence ledger with canonical SHA-256 integrity digests.
5. **Step 5 — Controlled Ablation Benchmarking (Evaluation Studio)**:
   - Run the automated 6-variant ablation benchmark across identical alert samples to demonstrate the empirical contribution of each agentic module.
6. **Step 6 — Formal Incident Dossier Export (Incident Reports View)**:
   - Export an audit-ready, tamper-evident PDF dossier generated via ReportLab or structured JSON incident package.

---

## Scientific Transparency & Implementation Notes

- **Independent Implementation**: EVIDENCEOS is an independent desktop research workbench implementing principles from the *(EC)²* paper. It is not an official reproduction nor does it use proprietary enterprise datasets or Neo4j deployments.
- **Local Prototype Topology**: Network topology relationships are modeled in SQLite (`network_entities` and `network_relationships`) rather than external graph databases.
- **Deterministic Reliability**: Local rule-based agents guarantee that evaluation, ablation benchmarks, and hypothesis evaluation execute deterministically and safely offline without external API keys.
