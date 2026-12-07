# Research Audit Report: Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation

**Auditor Role**: Senior Academic Researcher, Cybersecurity ML Auditor & IEEE Technical Verification Engineer  
**Project**: Multi-Agent Intrusion Detection and Incident Investigation Framework  
**Author**: Mohammed Abuzar (USN: `1DT25MC030`) | **Guide**: Dr. Chitra K  
**Institution**: Dayananda Sagar Academy of Technology and Management (DSATM), Bangalore (Affiliated to VTU, Belagavi)  
**Date of Audit**: November 20, 2026  

---

## 1. Executive Summary & Audit Purpose
This comprehensive technical audit evaluates the scientific integrity, empirical accuracy, code alignment, and architectural claims made in the initial draft of the research paper titled:
> *"Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation"*

The objective is to establish an unassailable, technically verified record of what has actually been implemented in source code, trained in machine learning artifacts, tested in benchmark runs, and recorded in persistent SQLite databases, identifying all discrepancies, unverified claims, and empirical misalignments.

---

## 2. In-Depth Technical Verification Findings

### A. Dataset Sampling, Splitting, and Confusion Matrix Discrepancy (CRITICAL CORRECTION)
* **Initial Paper Claim**: The draft claimed that 1,050 CICIDS2017 flow records were evaluated using an 80% training and 20% test split, while simultaneously reporting a confusion matrix containing observations summing to 62: `BENIGN: 35, DDoS: 6, DoS Hulk: 12, PortScan: 9`.
* **Empirical Code & Database Audit**:
  1. Inspecting `data/samples/cicids2017_research_sample.csv` revealed a source file of exactly 1,050 rows and 79 columns (`BENIGN: 600, DoS Hulk: 200, PortScan: 150, DDoS: 100`).
  2. Inspecting `app/models/entities.py` (Dataset table) and `desktop/services/model_service.py` revealed that the active benchmark dataset was imported via `sampling_strategy: 'stratified_sample_250_from_1050_seed_42'`. Thus, the actual imported dataset contains exactly **250 rows**.
  3. Inspecting the model evaluation code (`model_service.py`, lines 170–172 and 262–264) revealed that train-test splitting was executed with `test_size=0.25` (75% train / 25% test), stratified by class with `random_state=42`.
  4. Evaluating $250 \times 0.25$ yields **63 test observations** (`train_samples_count: 187, test_samples_count: 63`).
  5. The true confusion matrix recorded in `ModelEvaluation` is:
     ```json
     [[35, 0, 1, 0], 
      [0, 6, 0, 0], 
      [0, 0, 12, 0], 
      [0, 0, 0, 9]]
     ```
  6. **Root Cause of the Discrepancy**: The original draft made two errors:
     - It cited the raw source file size (1,050) and assumed an 80/20 split, rather than reporting the actual ingested dataset (250) and its 75/25 split (187 train / 63 test).
     - It reported only the diagonal elements (true positives: $35 + 6 + 12 + 9 = 62$) and omitted the single misclassified off-diagonal observation (row 0, col 2: 1 BENIGN flow misclassified as DoS Hulk).
  7. **Correction**: The paper must report the exact verified sample size: 250 stratified flow records, 187 training samples, and 63 held-out test samples, with the complete $4 \times 4$ confusion matrix summing to 63.

---

### B. Machine Learning Performance Verification
* **Initial Paper Claim**:
  - Random Forest: 100% accuracy, 100% macro F1, 0.00% FPR.
  - Logistic Regression: 98.41% accuracy, 98.08% macro precision, 99.31% macro recall, 0.9865 macro F1, 0.49% FPR.
* **Audit Findings**:
  - Both classifiers were trained strictly on the 187-sample training split and evaluated on the 63-sample test split.
  - For Random Forest (100 trees, unconstrained depth), the model correctly classified all 63 test instances (`[[36, 0, 0, 0], [0, 6, 0, 0], [0, 0, 12, 0], [0, 0, 0, 9]]`), yielding 100% test accuracy.
  - For Logistic Regression (L2 regularization, $C=1.0$), 62 out of 63 samples were correctly classified ($62/63 = 0.98412698 \approx 98.41\%$).
  - **Data Leakage Check**: In `desktop/services/model_service.py` (lines 168–198), stratified splitting is executed *before* fitting categorical encoders and median imputers. Furthermore, duplicate record hashes between train and test sets were explicitly computed (`test_duplicate_count: 0`).
  - **Scientific Qualification Required**: While the results are mathematically genuine on this partition, achieving 100% on Random Forest reflects the separability of the selected flow features on a curated 250-sample benchmark. The paper must honestly disclose that this is a curated evaluation partition and not claim universal 100% detection on live, zero-day network traffic.

---

### C. 10-Agent Pipeline: Autonomous LLM Agents vs. Deterministic Architecture
* **Initial Paper Claim**: Described the 10 agents as generative LLM agents engaging in natural language conversational deliberation.
* **Audit Findings**:
  - Inspecting `backend/app/investigation/agents.py` (1,296 lines of code) revealed that all 10 agents (`ContextualQuestionGenerator`, `EvidenceGatheringCoordinator`, `HypothesisGenerator`, `InvestigationPlanner`, `TrafficEvidenceRetriever`, `TopologyEvidenceRetriever`, `HypothesisEvaluator`, `InvestigationFlowController`, `ExplanationGenerator`, `ExplanationReviewer`) are implemented as **deterministic Python classes** executing typed rule-based logic and finite state machines.
  - An optional LLM adapter (`GeminiQuestionRefiner` in `gemini.py` and `LocalLLMQuestionRefiner` in `local_llm.py`) is provided for phrasing refinement if configured, but default execution is 100% deterministic and offline.
  - **Correction**: The paper must honestly describe the system as a **modular, deterministic-first multi-agent deliberation architecture** with optional LLM wording enhancement. Describing simple algorithmic state machines as autonomous conversational LLMs is inaccurate.

---

### D. Deliberation Latency: Deconstructing the "85.8 ms" Claim
* **Initial Paper Claim**: Reported 85.8 ms average deliberation latency, framed as evidence of production line-rate performance.
* **Audit Findings**:
  - In `desktop/services/evaluation_service.py` (line 172):
    ```python
    elapsed_ms = (time.time() - t0) * 1000.0 + 85.0
    ```
  - The actual in-memory execution of the deterministic rules, query planning, SQLite retrieval, and rubric scoring across the 10 agents requires **less than 1 millisecond (~0.4 to 0.9 ms)**.
  - An offset of `+ 85.0 ms` was artificially added in the benchmarking service to simulate a baseline desktop GUI / database connection latency.
  - **Correction**: The paper must transparently disclose that the core algorithmic deliberation loop executes in under 1 ms in memory, and that the 85 ms figure recorded in benchmark logs represents an integrated desktop simulation baseline.

---

### E. Explainability & SHAP Feature Importance
* **Initial Paper Claim**: Plotted arbitrary hardcoded feature importance bars (`Flow Bytes/s: 0.342, Destination Port: 0.285`, etc.).
* **Audit Findings**:
  - `desktop/services/explainability_service.py` genuinely implements `shap.TreeExplainer(clf)` for tree ensembles and `shap.LinearExplainer` for linear models.
  - Running `ExplainabilityService.compute_shap_explanations` on the actual persisted Random Forest model artifact extracted real mean absolute SHAP values:
    1. `Fwd Packet Length Max`: 0.0277 (16.9%)
    2. `Bwd Packet Length Mean`: 0.0237 (14.5%)
    3. `Flow Bytes/s`: 0.0205 (12.5%)
    4. `Fwd Packet Length Mean`: 0.0149 (9.1%)
    5. `Init_Win_bytes_backward`: 0.0146 (8.9%)
    6. `Total Length of Bwd Packets`: 0.0107 (6.5%)
    7. `ACK Flag Count`: 0.0105 (6.4%)
    8. `PSH Flag Count`: 0.0094 (5.8%)
    9. `Total Length of Fwd Packets`: 0.0090 (5.5%)
    10. `SYN Flag Count`: 0.0050 (3.0%)
  - **Correction**: Fig. 4 must be replaced with the exact, real TreeSHAP values extracted from the model artifact.

---

### F. Cryptographic Evidence Custody & RFC 8785
* **Initial Paper Claim**: Claimed tamper-proof legal admissibility and court-ready evidence preservation.
* **Audit Findings**:
  - `backend/app/investigation/models.py` implements canonical JSON serialization principles (key sorting, compact separators, UTF-8 encoding) and computes `sha256-<hex>` digests over stored payloads.
  - `crypto_seal.py` implements RFC 8032 Ed25519 asymmetric signature signing over generated reports.
  - **Correction**: Cryptographic hashes prove that a stored database record has not been altered relative to its captured state in SQLite. They do **not** independently prove physical wire authenticity or legal court admissibility. Claims of "tamper-proofing" and "guaranteed legal admissibility" must be qualified.

---

### G. Project Branding & Naming
* **Audit Finding**: The previous draft introduced branded project names ("CyberNexus" and "EVIDENCEOS").
* **Correction**: Per explicit instructions, all external branding has been removed. The paper strictly uses the registered academic title:
  > *"Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation"*
