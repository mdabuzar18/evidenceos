# Experimental Gaps and Reproducibility Assessment

This document identifies experimental limitations, unverified evaluation dimensions, data gaps, and recommended methodologies to advance the research from a controlled academic prototype to an enterprise-grade forensic instrument.

---

## 1. Identified Experimental Gaps & Priorities

| Gap ID | Description of Gap | Current Limitation in Codebase | Suggested Experimental Methodology | Priority |
| :---: | :--- | :--- | :--- | :---: |
| **GAP-01** | **Dataset Sample Scale & Generalization** | The current detection baseline is evaluated on a curated 250-sample subset of CICIDS2017. While this proves algorithmic correctness, 250 rows cannot capture the full variance of enterprise network traffic. | Execute 10-fold cross-validation on the complete 1,050-row sample and scale up to full day captures (e.g., Wednesday/Friday captures of CICIDS2017, >100,000 flows) using the existing background sampling pipeline. | **HIGH** |
| **GAP-02** | **Simulated vs. Real-Time Wire Latency** | Deliberation latency includes an artificial `+ 85.0 ms` offset to simulate desktop/database overhead. The raw in-memory pipeline takes <1 ms, but live socket latency is unmeasured. | Benchmark end-to-end latency using real network packet capture (e.g. via `pcap` / Zeek streaming into SQLite) measuring live packet arrival to final signed incident report. | **HIGH** |
| **GAP-03** | **Multi-Class Evaluation Depth** | Only four classes (BENIGN, DDoS, DoS Hulk, PortScan) were evaluated in the held-out split. CICIDS2017 contains additional attack profiles (Web Attacks, Infiltration, Botnets). | Ingest multi-class partitions covering Heartbleed, Web Brute Force, and XSS to evaluate the 10-agent deliberation loop across diverse attack vectors. | **MEDIUM** |
| **GAP-04** | **Human-in-the-Loop Inter-Rater Reliability** | The expert review rubric (1–5 scale across Completeness, Grounding, Coherence, Actionability) is currently evaluated by an automated deterministic reviewer agent. | Conduct a blind user study with 5–10 human cybersecurity analysts to measure Cohen's kappa inter-rater agreement between human decisions and automated agent verdicts. | **MEDIUM** |
| **GAP-05** | **Live LLM Reasoning Benchmark** | The current default agent pipeline executes deterministic rules. The optional Gemini and Local LLM question refiners were not systematically benchmarked for hallucination rates. | Run a controlled comparative ablation comparing deterministic questions against Gemini 2.5 and Llama 3 8B, measuring prompt token cost, hallucination rate, and semantic relevance. | **LOW** |

---

## 2. Reproducibility Assessment & Audit Protocol
- **Code Reproducibility**: 100% of the reported metrics can be reproduced from the codebase using the provided SQLite database (`evidenceos.db`), model artifacts in `data/models/`, and benchmark logs in `data/experiments/ablation_runs.json`.
- **Environment Parity**: The system executes under standard Python 3.11 with Scikit-learn 1.9.1, PySide6 6.12.0, ReportLab 5.1.0, and SQLite 3.43 on macOS, Linux, and Windows.
- **Data Lineage**: SHA-256 hashes (`4bb45281cbc4...`) guarantee exact provenance matching the Canadian Institute for Cybersecurity original publication.
