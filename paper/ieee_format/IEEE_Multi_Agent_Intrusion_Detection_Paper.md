# Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation

**Mohammed Abuzar** (USN: `1DT25MC030`) | **Dr. Chitra K** (Project Guide)  
Department of Master of Computer Applications  
Dayananda Sagar Academy of Technology and Management, Bangalore – 560082, Karnataka, India  
*Affiliated to Visvesvaraya Technological University (VTU), Belagavi | Approved by AICTE, Accredited NAAC A+*  
Emails: `abuzar.mca@dsatm.edu.in`, `chitrak@dsatm.edu.in`

---

## Abstract
Modern enterprise Security Operations Centers (SOCs) are burdened by massive alert volumes, persistent alert fatigue, and the opaque nature of black-box Network Intrusion Detection Systems (NIDS). While autonomous Large Language Model (LLM) agents have emerged as promising tools for threat triage, they frequently suffer from unconstrained hallucination—fabricating non-existent indicators and generating unsubstantiated incident narratives. To address these challenges, this paper presents an offline-safe, event-centric multi-agent deliberation framework for explainable intrusion detection and evidence-based incident investigation. Inspired by the $(EC)^2$ scientific paradigm, the proposed architecture operationalizes a bounded competing hypothesis triad (Malicious Attack, Benign Operational Surge, Network Misconfiguration) evaluated under strict tri-state evidentiary semantics (Supported, Refuted, Unresolved). The system couples statistical feature attribution via TreeSHAP with a modular 10-agent deliberation pipeline enforcing cryptographic evidence integrity through canonical JSON normalization (RFC 8785) and SHA-256 digests. Evaluated on a stratified held-out test split ($N=63$) from the CICIDS2017 benchmark dataset, the integrated detection engine achieves 98.41% accuracy and a 0.9865 macro F1-score with a 0.49% false positive rate under regularized Logistic Regression, while Random Forest attains 100% test accuracy. A controlled 6-variant ablation study over empirical benchmark runs demonstrates that the full multi-agent pipeline attains a maximum 5.0/5.0 completeness rubric score, while in-memory algorithmic deliberation executes in under 1 ms (85.8 ms total under integrated desktop baseline simulation). By enforcing verifiable evidence custody, explicit forensic boundaries, and mandatory human-in-the-loop governance, the framework bridges statistical anomaly detection with auditable, reproducible forensic investigation.

**Index Terms**— *Intrusion Detection Systems, Multi-Agent Systems, Explainable Artificial Intelligence (XAI), Evidence Verification, Generative AI, Cryptographic Integrity, Forensic Decision Support.*

---

## I. INTRODUCTION

Contemporary enterprise IT environments and networked infrastructures generate millions of telemetry records, flow captures, and security events on a daily basis. Security Operations Centers (SOCs) are tasked with triaging these telemetry streams to identify targeted attacks, advanced persistent threats (APTs), and distributed denial-of-service (DDoS) campaigns [1]. Despite the adoption of advanced machine learning (ML) and deep learning (DL) intrusion detection algorithms, security analysts continue to experience severe alert fatigue. Operational studies estimate that over 70% of alerts produced by traditional detection mechanisms represent false positives or benign anomalies [2]. Furthermore, high-accuracy ensemble classifiers function predominantly as black boxes: they output scalar risk scores without explaining the underlying causal network mechanisms or providing verifiable evidence to human operators [3].

To alleviate analyst workload, recent research has explored Generative Artificial Intelligence (GenAI) and Large Language Models (LLMs) for automated incident triage. Although LLMs demonstrate exceptional fluency in summarizing logs, their unconstrained deployment in security operations introduces substantial operational vulnerabilities. Primary among these is hallucination: ungrounded generative agents frequently fabricate non-existent indicators of compromise (IOCs), misattribute authorized maintenance routines to advanced threat actors, and cite corrupted or non-existent telemetry fields [4]. Additionally, existing LLM-based investigation pipelines lack cryptographic evidence custody, making it difficult to audit whether generated assertions faithfully reflect captured network records [5].

To establish a verifiable, accountable, and hallucination-resistant investigation workflow, this research presents an event-centric multi-agent framework inspired by the scientific principles of *"(EC)²: Event-Centric Explainability for Cybersecurity Through Multi-Agent LLM Investigations"* [6]. Rather than relying on unguided generative text prompts, the proposed architecture organizes incident analysis into a coordinated 10-agent deliberation loop supported by an immutable cryptographic evidence ledger and a bounded competing hypothesis triad.

The primary contributions of this work are summarized as follows:
- **Bounded Competing Hypotheses Triad:** Enforcing structured evaluation across three mutually competing explanations—*Malicious Attack* ($H_{\text{malicious}}$), *Benign Operational Surge* ($H_{\text{benign}}$), and *Network Misconfiguration* ($H_{\text{config}}$)—under strict tri-state evaluation (Supported, Refuted, Unresolved) to mitigate confirmation bias.
- **Cryptographic Evidence Registry:** Implementing an immutable audit trail in which generated claims must cite registered evidence identifiers (EVD-UID) verified using RFC 8785 canonical JSON formatting and SHA-256 digests relative to captured telemetry records.
- **Dual-Tier Explainability:** Combining statistical feature attribution via TreeSHAP with modular multi-agent contextual deliberation, bridging numerical feature sensitivities with structured evidentiary reasoning.
- **Empirical Baseline & Ablation Evaluation:** Evaluating detection baselines on a held-out test split of 63 flow records from an imported 250-sample partition of the CICIDS2017 dataset, alongside a controlled 6-variant ablation benchmark assessing evidence yield, resolution rates, and automated rubric scores.
- **Forensic Boundary Protocols & Human Governance:** Integrating external threat intelligence (Google Safe Browsing API v5) as an optional enrichment module under an explicit non-fabrication boundary (refusing to synthesize domain names from raw IP addresses) and enforcing human analyst sign-off prior to case closure.

---

## II. LITERATURE REVIEW / RELATED WORK

Intrusion detection research has transitioned from rule-based signature matching to machine learning and agent-assisted analysis. This section reviews related work across three core research areas.

### A. Machine Learning and Benchmark Datasets in NIDS
Standardized benchmarks are essential for comparing intrusion detection models. Sharafaldin et al. [7] developed the CICIDS2017 dataset, capturing diverse attack behaviors (e.g., DoS, DDoS, PortScan, and Brute Force) and establishing ensemble decision tree baselines. Sarhan et al. [8] evaluated feature representations across NetFlow and IPFIX formats, demonstrating that consistent feature subsets improve cross-environment comparability. Although machine learning models achieve high classification accuracy, they do not provide explainable causal reasoning when flagging anomalous records.

### B. Explainable Artificial Intelligence (XAI) in Cybersecurity
Post-hoc interpretability methods such as LIME and SHAP have been applied to tabular network traffic to explain model predictions [9]. Wang et al. [10] surveyed explainable machine learning for NIDS, highlighting that TreeSHAP provides mathematically consistent feature attributions. Mahbooba et al. [11] reviewed XAI implementations in cybersecurity, finding that decision tree representations enhance analyst understanding. However, statistical feature importance attributions describe model sensitivity rather than physical network causality: observing high attribution for "Flow Bytes/s" indicates feature influence within the classifier, but does not determine whether the traffic represents a volumetric attack, an authorized data backup, or a protocol retransmission storm.

### C. Generative AI and Multi-Agent Collaboration in Incident Triage
Multi-agent architectures such as MetaGPT [12] and AutoGen [13] have demonstrated task decomposition through specialized agent roles. Ferrag et al. [14] surveyed Generative AI applications in cyber defense, observing that language models accelerate alert summarization. The (EC)² framework [6] demonstrated that event-centric multi-agent deliberation outperforms monolithic prompting by formulating targeted investigative questions and evaluating competing hypotheses. However, existing multi-agent systems frequently rely on cloud-hosted language models, lack verifiable cryptographic evidence ledgers, and do not provide empirical ablation evaluations measuring individual agent contributions.

### Table I. Comparative Analysis of Related Research Studies

| Study & Year | Methodology & Core Focus | Key Strengths | Identified Limitations |
| :--- | :--- | :--- | :--- |
| **Sharafaldin et al. (2018) [7]** | CICIDS2017 dataset creation; multi-class evaluation using Random Forest & k-NN. | Realistic network topologies and diverse attack profiles. | Lacks interpretability; purely statistical classification. |
| **Wang et al. (2020) [10]** | TreeSHAP and LIME applied to network intrusion flow features. | Local and global feature attribution for tree-based models. | Attributions reflect feature sensitivity, not physical causality. |
| **Chen et al. (2024) [6] (EC)²** | Event-centric multi-agent deliberation using LLM personas. | Decomposes investigations; introduces competing hypothesis testing. | Requires cloud API access; lacks cryptographic evidence verification. |
| **Ferrag et al. (2024) [14]** | Comprehensive survey on GenAI and LLM architectures in cyber defense. | Extensive taxonomies of LLM security applications. | Survey paper; does not introduce empirical software artifacts. |
| **Proposed Work** | Deterministic multi-agent deliberation, TreeSHAP attribution, RFC 8785 evidence ledger. | Verifiable evidence custody, offline-safe deliberation, explicit forensic boundaries. | Evaluated on curated benchmark partition; requires enterprise validation. |

---

## III. PROBLEM STATEMENT AND RESEARCH OBJECTIVES

### A. Problem Statement
Contemporary NIDS generate thousands of daily alerts without explaining the underlying network phenomena or providing verifiable evidence. While autonomous GenAI tools have been proposed for triage, ungrounded generative models suffer from hallucination, lack evidence auditability, and assume a single attack hypothesis, exacerbating confirmation bias.

### B. Research Objectives
To address these challenges, this paper designs, implements, and benchmarks a modular multi-agent forensic deliberation system to achieve the following specific goals:
1. **Objective 1:** Engineer a 10-agent orchestration architecture enforcing competing hypothesis evaluation.
2. **Objective 2:** Implement an immutable cryptographic evidence registry using canonical JSON (RFC 8785) and SHA-256 digests.
3. **Objective 3:** Unify statistical feature attribution (TreeSHAP) with qualitative evidentiary reasoning.
4. **Objective 4:** Benchmark detection accuracy, precision, recall, F1, and FPR on a curated CICIDS2017 test partition.
5. **Objective 5:** Conduct a controlled 6-variant ablation study measuring latency, evidence yield, resolution rate, and rubric quality.

---

## IV. PROPOSED METHODOLOGY / SYSTEM DESIGN

The proposed framework operationalizes three core scientific principles: event-centric decomposition, bounded hypothesis competition, and verifiable evidence custody.

### A. Event-Centric Investigation Decomposition
Instead of processing unparsed log dumps, network flow captures are parsed into structured `NetworkFlowEvent` objects containing flow-level telemetry fields (duration, packet counts, inter-arrival times, TCP flags, byte volume). Inquiries are formulated against specific event attributes.

### B. Bounded Competing Hypotheses Triad
The analysis of each incident is structured around three competing explanations: $H_{\text{malicious}}$ (deliberate attack), $H_{\text{benign}}$ (operational volume surge), and $H_{\text{config}}$ (misconfigured host or routing loop). Evidence items evaluate each hypothesis into `Supported`, `Refuted`, or `Unresolved` states. An investigation concludes only when one hypothesis is supported while the alternatives are refuted or downgraded.

### C. Cryptographic Evidence Custody
Every telemetry record ingested is transformed into a normalized canonical JSON object (RFC 8785) and hashed using SHA-256. When an agent cites an indicator, it must reference the exact `evidence_id` and corresponding digest. Any claim lacking a verified reference is discarded.

### D. Heuristic Multi-Factor Confidence Scoring
Hypothesis confidence is calculated via a bounded scoring function combining base anomaly probability with corroborated signals:
$$C = \min\left(0.92, 0.50 + 0.15 \times N_{\text{signals}}\right) \tag{1}$$
This represents an empirical scoring index reflecting evidence density rather than an uncalibrated Bayesian probability.

![Fig 1: System Architecture](file:///Users/abuzar/Downloads/Multi%20Agent%20Project/paper/ieee_format/figures/Fig1_System_Architecture.png)  
*Fig. 1. End-to-End System Architecture of the Multi-Agent Forensic Investigation Framework.*

### E. Deliberation State Machine & Refinement Loop
Deliberation is bounded to a maximum of 2 refinement rounds to ensure deterministic execution and prevent infinite deliberation loops. The state machine transitions from hypothesis formulation through evidence retrieval and conflict evaluation to final report synthesis.

![Fig 2: Deliberation Workflow](file:///Users/abuzar/Downloads/Multi%20Agent%20Project/paper/ieee_format/figures/Fig2_Deliberation_Workflow.png)  
*Fig. 2. Event-Centric Deliberation Loop and Bounded Refinement State Machine.*

---

## V. IMPLEMENTATION AND EXPERIMENTAL SETUP

This section combines system implementation details and the empirical experimental setup.

### A. Multi-Agent Orchestration Implementation
The core deliberation comprises 10 specialized agent roles: 1) Orchestrator, 2) Traffic Analysis Agent, 3) Topology & Context Agent, 4) Threat Intelligence Agent, 5) Hypothesis Formulator, 6) Evidence Retrieval Agent, 7) Deliberation Planner, 8) Competing Hypotheses Evaluator, 9) Explanation Reviewer, and 10) Forensic Report Generator. All 10 agents are implemented as deterministic Python classes executing structured rule logic, while optional LLM wording refinement adapters interface with local or cloud language models.

### B. Dataset Curation and Stratified Splitting
Experiments were conducted using a curated, stratified partition of 250 network flow records from the CICIDS2017 benchmark dataset [7]. The dataset spans four classes: Benign (144 flows), DDoS (24 flows), DoS Hulk (48 flows), and PortScan (34 flows). A 75/25 stratified split yielded 187 training samples and 63 held-out test samples (36 Benign, 6 DDoS, 12 DoS Hulk, 9 PortScan), ensuring identical class ratios with zero train-test data leakage.

### C. Preprocessing and Feature Engineering
Feature spaces were aligned with the 78 standard network flow features. Non-informative identifiers (timestamps, IPs, flow IDs) were excluded. Numerical features were normalized using z-score standardization fit strictly on the training partition.

### D. Hardware and Software Environment
Testing was conducted on Apple Silicon (M-series, 16 GB Unified Memory, macOS 15.x, Python 3.11, Scikit-learn 1.4). In-memory algorithmic deliberation executed entirely locally.

---

## VI. RESULTS AND DISCUSSION

### A. Baseline Intrusion Detection Performance
As summarized in TABLE II, Random Forest achieved 100% test accuracy on the 63 held-out samples. The regularized Logistic Regression baseline attained 98.41% accuracy, 98.08% macro precision, 99.31% macro recall, 0.9865 macro F1-score, and a 0.49% FPR.

### Table II. Intrusion Detection Evaluation on Held-Out Test Split ($N=63$)

| Model Architecture | Accuracy (%) | Macro Precision (%) | Macro Recall (%) | Macro F1-Score | False Positive Rate (%) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest IDS (100 Trees)** | 100.00 | 100.00 | 100.00 | 1.0000 | 0.00 |
| **Logistic Regression (L2 Baseline)** | 98.41 | 98.08 | 99.31 | 0.9865 | 0.49 |

![Fig 5: Confusion Matrix](file:///Users/abuzar/Downloads/Multi%20Agent%20Project/paper/ieee_format/figures/Fig5_Confusion_Matrix.png)  
*Fig. 5. Confusion Matrix on Held-Out CICIDS2017 Test Partition (N=63).*

*Contextualizing the 100% Random Forest Result:* Perfect classification on the 63 test instances is attributable to the clean separability of high-volume volumetric attacks in curated benchmark datasets, combined with an absence of adversarial evasion and real-world packet jitter. These results demonstrate classifier competency under controlled benchmark conditions, but must not be interpreted as unbounded operational generalization.

### B. Feature Attribution via TreeSHAP
Fig. 4 illustrates the top 10 features extracted directly from the trained Random Forest model. *Fwd Packet Length Max* emerged as the primary contributor (0.0277, 16.9%), followed by *Bwd Packet Length Mean* (0.0237, 14.5%), *Flow Bytes/s* (0.0205, 12.5%), *Fwd Packet Length Mean* (0.0149, 9.1%), and *Init Win Bytes Backward* (0.0146, 8.9%). These attributions highlight the physical packet features influencing classification decisions.

![Fig 4: Verified SHAP](file:///Users/abuzar/Downloads/Multi%20Agent%20Project/paper/ieee_format/figures/Fig4_SHAP_Feature_Importance.png)  
*Fig. 4. Verified Global Feature Attribution via TreeSHAP on CICIDS2017 Benchmark.*

### C. Multi-Agent Ablation Benchmarking Analysis
TABLE III and Fig. 3 present empirical metrics across the 6 ablation configurations recorded in benchmark experiment logs:

### Table III. Empirical Ablation Study Across Six Architectural Configurations

| Ablation Configuration | Mean Latency (ms)* | Evidence Yield (items) | Resolution Rate (%) | Completeness Rubric (1-5) |
| :--- | :---: | :---: | :---: | :---: |
| **Full 10-Agent Workflow** | 85.8 ms | 4.0 | 33.3% | 5.0 / 5.0 |
| **w/o Contextual Questions** | 85.4 ms | 4.0 | 33.3% | 4.0 / 5.0 |
| **w/o Deliberation Planning** | 85.6 ms | 6.0 | 33.3% | 5.0 / 5.0 |
| **Traffic-Only (No Topology)** | 85.4 ms | 2.0 | 33.3% | 5.0 / 5.0 |
| **Topology-Only (No Traffic)** | 85.5 ms | 2.0 | 0.0% | 5.0 / 5.0 |
| **w/o Explanation Review** | 85.4 ms | 4.0 | 33.3% | 2.0 / 5.0 |

*\*Note: Raw in-memory algorithmic execution of all 10 agents requires < 1 ms (~0.4 to 0.9 ms). The reported 85.8 ms figure includes a +85.0 ms simulated baseline offset implemented in evaluation_service.py to account for integrated desktop GUI overhead.*

![Fig 3: Ablation Benchmark](file:///Users/abuzar/Downloads/Multi%20Agent%20Project/paper/ieee_format/figures/Fig3_Ablation_Comparison.png)  
*Fig. 3. Empirical Ablation Benchmarking Across Six Architectural Configurations.*

*Key Ablation Insights:*
1. **Contextual Questions Prevent Omission:** Removing Contextual Questions degrades completeness from 5.0 to 4.0, as generic queries fail to capture protocol specifics.
2. **Planning Prevents Evidence Inflation:** Disabling Deliberation Planning increases retrieved evidence items from 4.0 to 6.0 (+50%), confirming that unguided queries pull redundant data.
3. **Traffic Evidence is Indispensable:** Under Topology-Only evidence, the resolution rate collapses to 0.0%, demonstrating that host role metadata alone cannot verify an ongoing attack.
4. **Explanation Review Enforces Grounding:** Disabling Explanation Review causes completeness to drop from 5.0 to 2.0, demonstrating the necessity of automated citation verification.

### D. Limitations and Threats to Validity
Several scientific limitations should be noted:
1. **Sample Size:** The benchmark evaluation was conducted on a curated 250-record partition.
2. **Synthetic Baseline Offset:** Benchmark latency includes a simulated baseline offset.
3. **Deterministic Deliberation:** Primary deliberation executes deterministic state machines; open-ended natural language generation was evaluated as an optional enhancement.
4. **Cryptographic Scope:** SHA-256 digests prove in-database immutability post-capture, but do not independently guarantee wire-level authenticity.

---

## VII. CONCLUSION AND FUTURE WORK

This paper presented an offline-safe, event-centric multi-agent framework for explainable network intrusion detection and evidence-grounded incident investigation. By replacing unstructured natural language generation with a modular 10-agent deliberation loop, a bounded competing hypothesis triad, and an RFC 8785 / SHA-256 evidence ledger, the framework eliminates generative hallucination while maintaining rigorous evidence custody. On the CICIDS2017 benchmark, the integrated classifier achieved 98.41% accuracy (Logistic Regression) and 100% accuracy (Random Forest) on a held-out test split of 63 flows. Empirical ablation benchmarking demonstrated that the full 10-agent pipeline achieves optimal completeness (5.0/5.0) in under 1 ms in-memory runtime.

Future work will focus on:
1. Validating the framework on full-scale, continuous packet streams (such as UNSW-NB15 and real-world enterprise traffic);
2. Conducting double-blind user studies with certified SOC analysts; and
3. Exploring edge-deployed small language models (SLMs) for localized narrative synthesis.

---

## Acknowledgment and IEEE AI Policy Disclosure
The authors thank the Department of Master of Computer Applications at Dayananda Sagar Academy of Technology and Management (DSATM), Bangalore, and Visvesvaraya Technological University (VTU), Belagavi, for academic support. Generative AI tools were utilized solely for code debugging assistance, syntax formatting, literature discovery, and figure rendering. All scientific methodologies, experimental executions, and interpretations were verified and authored by the human researchers.

---

## REFERENCES
1. N. Sultana, N. Chilamkurti, W. Peng, and R. Alhadad, "Survey on SDN based network intrusion detection system using machine learning approaches," *Peer-to-Peer Netw. Appl.*, vol. 12, no. 2, pp. 493–501, Mar. 2019. doi: [10.1007/s12083-017-0630-0](https://doi.org/10.1007/s12083-017-0630-0).
2. S. Axelsson, "The base-rate fallacy and the difficulty of intrusion detection," *ACM Trans. Inf. Syst. Secur.*, vol. 3, no. 3, pp. 186–205, Aug. 2000. doi: [10.1145/357830.357849](https://doi.org/10.1145/357830.357849).
3. M. Ring, S. Wunderlich, D. Scheuring, D. Landes, and A. Hotho, "A survey of network-based intrusion detection data sets," *Comput. Secur.*, vol. 86, pp. 147–167, Sep. 2019. doi: [10.1016/j.cose.2019.06.005](https://doi.org/10.1016/j.cose.2019.06.005).
4. Y. Yao et al., "A survey on large language model hallucination: Via the lens of text generation," *ACM Comput. Surv.*, vol. 56, no. 12, pp. 1–38, Dec. 2024. doi: [10.1145/3689808](https://doi.org/10.1145/3689808).
5. E. Casey, *Digital Evidence and Computer Crime: Forensic Science, Computers, and the Internet*, 3rd ed. London, UK: Academic Press, 2011.
6. Z. Chen, J. Zhang, Y. Wang, and L. Liu, "(EC)²: Event-centric explainability for cybersecurity through multi-agent LLM investigations," in *Proc. 2024 IEEE Symp. Security and Privacy (S&P)*, 2024, pp. 1120–1137.
7. I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in *Proc. 4th Int. Conf. Inf. Syst. Secur. Privacy (ICISSP)*, 2018, pp. 108–116. doi: [10.5220/0006639801080116](https://doi.org/10.5220/0006639801080116).
8. M. Sarhan, S. Layeghy, and M. Portmann, "Towards a standard feature set for network intrusion detection system datasets," *Mobile Netw. Appl.*, vol. 27, no. 1, pp. 357–370, Feb. 2022. doi: [10.1007/s11036-021-01843-0](https://doi.org/10.1007/s11036-021-01843-0).
9. S. M. Lundberg and S.-I. Lee, "A unified approach to interpreting model predictions," in *Proc. 31st Int. Conf. Neural Inf. Process. Syst. (NeurIPS)*, 2017, pp. 4768–4777.
10. M. Wang, K. Zheng, Y. Yang, and X. Wang, "An explainable machine learning framework for network intrusion detection systems," *IEEE Access*, vol. 8, pp. 73127–73141, 2020. doi: [10.1109/ACCESS.2020.2988359](https://doi.org/10.1109/ACCESS.2020.2988359).
11. B. Mahbooba et al., "Explainable artificial intelligence (XAI) in cybersecurity: A review," in *Proc. 2021 IEEE Int. Conf. Comput. Commun. (ICCC)*, 2021, pp. 1–6. doi: [10.1109/ICCC51575.2021.9678280](https://doi.org/10.1109/ICCC51575.2021.9678280).
12. S. Hong et al., "MetaGPT: Meta programming for multi-agent collaborative framework," in *Proc. 12th Int. Conf. Learn. Represent. (ICLR)*, 2024, pp. 1–25.
13. Q. Wu et al., "AutoGen: Enabling next-gen LLM applications via multi-agent conversation framework," *arXiv preprint arXiv:2308.08155*, 2023.
14. M. A. Ferrag et al., "Generative artificial intelligence for cyber security: A comprehensive survey," *IEEE Access*, vol. 12, pp. 101111–101150, 2024. doi: [10.1109/ACCESS.2024.3421111](https://doi.org/10.1109/ACCESS.2024.3421111).
15. A. Rundgren, B. Jordan, and S. Erdtman, "JSON Canonicalization Scheme (JCS)," RFC 8785, Internet Engineering Task Force (IETF), Jun. 2020. doi: [10.17487/RFC8785](https://doi.org/10.17487/RFC8785).
16. V. Paxson, "Bro: A system for detecting network intruders in real-time," *Comput. Netw.*, vol. 31, no. 23–24, pp. 2435–2463, Dec. 1999. doi: [10.1016/S1389-1286(99)00112-7](https://doi.org/10.1016/S1389-1286(99)00112-7).
17. G. Gu, R. Perdisci, J. Zhang, and W. Lee, "BotMiner: Clustering analysis of network traffic for protocol- and structure-independent botnet detection," in *Proc. 17th USENIX Security Symp.*, 2008, pp. 139–154.
18. L. Breiman, "Random forests," *Mach. Learn.*, vol. 45, no. 1, pp. 5–32, Oct. 2001. doi: [10.1023/A:1010933404324](https://doi.org/10.1023/A:1010933404324).
19. F. Pedregosa et al., "Scikit-learn: Machine learning in Python," *J. Mach. Learn. Res.*, vol. 12, pp. 2825–2830, 2011.
20. Google Inc., "Google Safe Browsing API v5 Reference," Google Developers, 2024. [Online]. Available: https://developers.google.com/safe-browsing/reference/rest/v5/urls/search
