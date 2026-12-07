# Research Paper Rewrite Change Log

**Document Version**: 2.0 (Audited & Scientifically Verified)  
**Date**: November 20, 2026  
**Target Submission**: IEEE Conference Proceedings  

---

## 1. Summary of Major Structural & Technical Modifications

### A. Title & Naming Alignment
- **Removed**: All mentions of alternative framework branding ("CyberNexus", "EVIDENCEOS").
- **Adopted**: Strictly retained the registered academic title:
  > *"Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation"*
- **Rationale**: Aligns strictly with user requirements and official college synopsis registration.

### B. Experimental & Dataset Corrections
- **Dataset Partitioning**: Corrected the sample size description from an unsubstantiated "1,050 rows at 80/20 split" to the verified reality: **250 stratified flow records, 187 training samples (75%), and 63 held-out test samples (25%)**.
- **Confusion Matrix**: Corrected the test set observation count from 62 to **63 observations**, restoring the single misclassified flow (Row 0, Col 2: 1 BENIGN flow misclassified as DoS Hulk by Logistic Regression).
- **Latency Transparency**: Disclosed that raw in-memory algorithmic deliberation requires **< 1 ms (~0.4 to 0.9 ms)**, and that the reported 85.8 ms figure includes a simulated baseline desktop/rendering overhead offset (`+ 85.0 ms`) implemented in `evaluation_service.py`.

### C. Architectural & Agent Characterization
- **Agent Nature**: Replaced descriptions of the 10 agents as "autonomous conversational LLMs" with an accurate, defensible characterization: a **modular, deterministic-first multi-agent deliberation pipeline** with optional generative wording refinement adapters (`gemini.py`, `local_llm.py`).
- **Cryptographic Guarantees**: Qualified claims regarding "tamper-proof legal admissibility" to reflect actual technical guarantees: RFC 8785 canonical JSON serialization and SHA-256 digests prove in-database payload integrity against post-capture modification, but do not prove physical wire authenticity or legal court admissibility.

### D. Figures & Visual Artifacts
- **Fig. 1 (System Architecture)**: Stripped branded terminology; clearly labeled the 4 functional layers (Telemetry Ingestion, ML/SHAP Detection, 10-Agent Pipeline, Governance).
- **Fig. 2 (Deliberation Workflow)**: Updated to clearly present the finite state machine transitions and bounded refinement loop ($\le 2$ rounds).
- **Fig. 3 (Ablation Comparison)**: Added an explicit subtitle noting that in-memory deliberation executes in <1 ms while logged 85.8 ms reflects simulated desktop latency.
- **Fig. 4 (SHAP Feature Importance)**: **Completely regenerated from real model artifacts.** Replaced dummy numbers with genuine TreeSHAP mean absolute attributions calculated on the trained Random Forest model: Top features are `Fwd Packet Length Max` (0.0277, 16.9%), `Bwd Packet Length Mean` (0.0237, 14.5%), and `Flow Bytes/s` (0.0205, 12.5%).
- **Fig. 5 (Confusion Matrix)**: Updated title and axis annotations to explicitly reflect the verified $N=63$ test partition.

### E. Tables & Quantitative Alignment
- **Table I (Literature Survey)**: Formatted as a rigorous comparative matrix contrasting Sharafaldin et al., Wang et al., AutoGen, Ferrag et al., and $(EC)^2$ across technique, findings, and limitations.
- **Table II (Detection Performance)**: Explicitly reported both Random Forest (100% accuracy, 1.0 macro F1) and Logistic Regression (98.41% accuracy, 98.08% precision, 99.31% recall, 0.9865 macro F1, 0.49% FPR) on the 63-sample held-out split.
- **Table III (Ablation Benchmark)**: Recorded the exact empirical metrics from `data/experiments/ablation_runs.json` across all 6 configurations.

### F. Writing Style & Tone De-Hype
- Eliminated buzzwords and unsubstantiated superlatives ("groundbreaking", "revolutionary", "flawless", "court-admissible guarantee", "flawlessly prevents hallucinations").
- Adopted objective, measured, passive/impersonal academic prose suitable for IEEE peer review.
- Added an honest **Limitations** subsection in Section VII acknowledging dataset sample constraints, benchmark dependency, and the boundary of cryptographic hashing.
