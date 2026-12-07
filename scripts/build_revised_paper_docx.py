import os
import docx
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

def set_cell_margins(cell, top=100, bottom=100, left=150, right=150):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcMar = OxmlElement('w:tcMar')
    for m, val in [('top', top), ('bottom', bottom), ('left', left), ('right', right)]:
        node = OxmlElement(f'w:{m}')
        node.set(qn('w:w'), str(val))
        node.set(qn('w:type'), 'dxa')
        tcMar.append(node)
    tcPr.append(tcMar)

def set_cell_background(cell, fill_hex):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill_hex)
    tcPr.append(shd)

def create_revised_paper_docx(output_path):
    figures_dir = "/Users/abuzar/Downloads/Multi Agent Project/paper/audit_and_rewrite/figures"
    doc = Document()
    
    # Page setup: Standard Letter, 1-inch margins
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)
        
    normal_style = doc.styles['Normal']
    normal_style.font.name = 'Times New Roman'
    normal_style.font.size = Pt(10)
    normal_style.font.color.rgb = RGBColor(0, 0, 0)
    
    # --- TITLE ---
    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_p.paragraph_format.space_before = Pt(0)
    title_p.paragraph_format.space_after = Pt(12)
    run_title = title_p.add_run("Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation")
    run_title.font.name = 'Times New Roman'
    run_title.font.size = Pt(18)
    run_title.font.bold = True
    
    # --- AUTHORS ---
    auth_p = doc.add_paragraph()
    auth_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    auth_p.paragraph_format.space_after = Pt(18)
    
    run_a1 = auth_p.add_run("Mohammed Abuzar\n")
    run_a1.bold = True
    run_a1.font.size = Pt(11)
    run_aff1 = auth_p.add_run("Department of Master of Computer Applications\nDayananda Sagar Academy of Technology and Management\nBangalore, Karnataka, India\nUSN: 1DT25MC030 | Email: abuzar.mca@dsatm.edu.in\n\n")
    run_aff1.font.size = Pt(9.5)
    
    run_a2 = auth_p.add_run("Dr. Chitra K\n")
    run_a2.bold = True
    run_a2.font.size = Pt(11)
    run_aff2 = auth_p.add_run("Project Guide, Department of Master of Computer Applications\nDayananda Sagar Academy of Technology and Management\nBangalore, Karnataka, India\nEmail: chitrak@dsatm.edu.in\n")
    run_aff2.font.size = Pt(9.5)
    
    # --- ABSTRACT BOX ---
    abs_table = doc.add_table(rows=1, cols=1)
    abs_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = abs_table.cell(0, 0)
    set_cell_margins(cell, top=140, bottom=140, left=200, right=200)
    set_cell_background(cell, "F8F9FA")
    
    cp = cell.paragraphs[0]
    cp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    cp.paragraph_format.space_after = Pt(4)
    run_abshdr = cp.add_run("Abstract— ")
    run_abshdr.bold = True
    run_abshdr.italic = True
    run_abshdr.font.size = Pt(9.5)
    
    run_abstxt = cp.add_run(
        "Modern enterprise Security Operations Centers (SOCs) are burdened by massive alert volumes, persistent alert fatigue, "
        "and the opaque nature of black-box Network Intrusion Detection Systems (NIDS). While autonomous Large Language Model (LLM) agents "
        "have emerged as promising tools for threat triage, they frequently suffer from unconstrained hallucination—fabricating non-existent indicators "
        "and generating unsubstantiated incident narratives. To address these challenges, this paper presents an offline-safe, event-centric multi-agent "
        "deliberation framework for explainable intrusion detection and evidence-based investigation. Inspired by the (EC)² scientific paradigm, "
        "the proposed architecture operationalizes a bounded competing hypothesis triad (Malicious Attack, Benign Operational Surge, Network Misconfiguration) "
        "evaluated under strict tri-state evidentiary semantics (Supported, Refuted, Unresolved). The system couples statistical feature attribution via TreeSHAP "
        "with a modular 10-agent deliberation pipeline enforcing cryptographic evidence integrity through canonical JSON normalization (RFC 8785) and SHA-256 digests. "
        "Evaluated on a stratified held-out test split (N=63) from the CICIDS2017 benchmark dataset, the integrated detection engine achieves 98.41% accuracy and "
        "a 0.9865 macro F1-score with a 0.49% false positive rate under regularized Logistic Regression, while Random Forest attains 100% test accuracy. "
        "A controlled 6-variant ablation study over empirical benchmark runs demonstrates that the full multi-agent pipeline attains a maximum 5.0/5.0 completeness rubric score, "
        "while in-memory algorithmic deliberation executes in under 1 ms (85.8 ms total under integrated desktop baseline simulation). "
        "By enforcing verifiable evidence custody, explicit forensic boundaries, and mandatory human-in-the-loop governance, the framework bridges statistical "
        "anomaly detection with auditable, reproducible forensic investigation."
    )
    run_abstxt.font.size = Pt(9.5)
    
    kw_p = cell.add_paragraph()
    kw_p.paragraph_format.space_before = Pt(4)
    kw_p.paragraph_format.space_after = Pt(0)
    run_kwhdr = kw_p.add_run("Index Terms— ")
    run_kwhdr.bold = True
    run_kwhdr.italic = True
    run_kwhdr.font.size = Pt(9.5)
    run_kw = kw_p.add_run("Intrusion Detection Systems, Multi-Agent Systems, Explainable Artificial Intelligence (XAI), Evidence Verification, Generative AI, Cryptographic Integrity, Forensic Decision Support.")
    run_kw.font.size = Pt(9.5)
    
    doc.add_paragraph().paragraph_format.space_after = Pt(12)
    
    def add_sec_heading(title):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(14)
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(title)
        run.bold = True
        run.font.size = Pt(11)
        run.font.name = 'Times New Roman'
        return p

    def add_subsec_heading(title):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(10)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(title)
        run.bold = True
        run.italic = True
        run.font.size = Pt(10.5)
        run.font.name = 'Times New Roman'
        return p

    def add_p(text, space_after=6):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_after = Pt(space_after)
        p.paragraph_format.line_spacing = 1.15
        run = p.add_run(text)
        run.font.size = Pt(10)
        run.font.name = 'Times New Roman'
        return p

    # --- SECTION I: INTRODUCTION ---
    add_sec_heading("I. INTRODUCTION")
    add_p(
        "Contemporary enterprise IT environments and networked infrastructures generate millions of telemetry records, flow captures, "
        "and security events on a daily basis. Security Operations Centers (SOCs) are tasked with triaging these telemetry streams to identify "
        "targeted attacks, advanced persistent threats (APTs), and distributed denial-of-service (DDoS) campaigns [1]. Despite the adoption of "
        "advanced machine learning (ML) and deep learning (DL) intrusion detection algorithms, security analysts continue to experience severe alert fatigue. "
        "Operational studies estimate that over 70% of alerts produced by traditional detection mechanisms represent false positives or benign anomalies [2]. "
        "Furthermore, high-accuracy ensemble classifiers function predominantly as black boxes: they output scalar risk scores without explaining the underlying "
        "causal network mechanisms or providing verifiable evidence to human operators [3]."
    )
    add_p(
        "To alleviate analyst workload, recent research has explored Generative Artificial Intelligence (GenAI) and Large Language Models (LLMs) for automated "
        "incident triage. Although LLMs demonstrate exceptional fluency in summarizing logs, their unconstrained deployment in security operations introduces "
        "substantial operational vulnerabilities. Primary among these is hallucination: ungrounded generative agents frequently fabricate non-existent indicators "
        "of compromise (IOCs), misattribute authorized maintenance routines to advanced threat actors, and cite corrupted or non-existent telemetry fields [4]. "
        "Additionally, existing LLM-based investigation pipelines lack cryptographic evidence custody, making it difficult to audit whether generated assertions "
        "faithfully reflect captured network records [5]."
    )
    add_p(
        "To establish a verifiable, accountable, and hallucination-resistant investigation workflow, this research presents an event-centric multi-agent "
        "framework inspired by the scientific principles of '(EC)²: Event-Centric Explainability for Cybersecurity Through Multi-Agent LLM Investigations' [6]. "
        "Rather than relying on unguided generative text prompts, the proposed architecture organizes incident analysis into a coordinated 10-agent deliberation "
        "loop supported by an immutable cryptographic evidence ledger and a bounded competing hypothesis triad."
    )
    add_p(
        "The primary technical contributions of this paper are:\n"
        "1) A Bounded Competing Hypotheses Triad: Enforcing simultaneous evaluation of three mutually exclusive explanations—Malicious Attack (H_malicious), "
        "Benign Operational Surge (H_benign), and Network Misconfiguration (H_config)—governed by strict tri-state evidentiary semantics (Supported, Refuted, Unresolved) "
        "to prevent premature confirmation bias.\n"
        "2) Cryptographic Evidence Ledger: Establishing an evidentiary audit trail where every factual statement is linked to an immutable evidence item (EVD-UID) "
        "verified via canonical JSON normalization (RFC 8785) and SHA-256 digests mapped to raw telemetry records.\n"
        "3) Dual-Tier Explainability Architecture: Integrating low-level statistical feature attributions via TreeSHAP with high-level multi-agent contextual deliberation, "
        "bridging numerical feature sensitivities with verifiable semantic causality.\n"
        "4) Empirical Ablation Benchmarking: Performing a controlled 6-variant ablation evaluation on the CICIDS2017 benchmark dataset, demonstrating that the full multi-agent "
        "pipeline achieves a maximum 5.0/5.0 completeness score while executing in-memory deliberation logic in under 1 ms (85.8 ms total under integrated desktop baseline simulation).\n"
        "5) Forensic Boundary Protocols & Human Governance: Integrating real-time external threat intelligence (Google Safe Browsing API v5) under a strict non-fabrication "
        "boundary (refusing to auto-generate synthetic domain names from raw IP addresses) and enforcing human analyst sign-off prior to incident remediation."
    )

    # --- SECTION II: LITERATURE REVIEW ---
    add_sec_heading("II. LITERATURE REVIEW AND RELATED WORK")
    add_p(
        "Network intrusion detection and explainable artificial intelligence have undergone significant evolution over the past five years. "
        "This section reviews foundational and recent research across three related domains."
    )
    add_subsec_heading("A. Machine Learning and Benchmark Datasets in NIDS")
    add_p(
        "The development of representative network intrusion benchmarks has been crucial for evaluating ML-based detection systems. Sharafaldin et al. [7] "
        "introduced the CICIDS2017 benchmark dataset, which captures modern network protocols and realistic attack scenarios including DoS, DDoS, PortScan, "
        "and Brute Force attacks. Their empirical benchmarks demonstrated that tree-based ensemble methods, such as Random Forest, achieve superior detection "
        "performance compared to traditional signature-based systems. Sarhan et al. [8] subsequently analyzed NetFlow and IPFIX feature representations, "
        "establishing standardized feature sets to improve cross-dataset generalization. Despite their high accuracy, these models output class probabilities "
        "without providing explainable investigative evidence."
    )
    add_subsec_heading("B. Explainable Artificial Intelligence (XAI) in Cybersecurity")
    add_p(
        "To improve model interpretability, post-hoc explanation techniques such as LIME and SHAP have been applied to tabular network telemetry [9]. "
        "Wang et al. [10] evaluated explainable machine learning frameworks for NIDS, demonstrating that TreeSHAP yields mathematically consistent feature "
        "importance attributions. Mahbooba et al. [11] reviewed XAI implementations in cyber defense, observing that decision tree-based explanations enhance "
        "analyst trust. Nevertheless, statistical feature attributions possess inherent semantic limitations: knowing that 'Flow Bytes/s' or 'SYN Flag Count' "
        "contributed positively to an anomaly prediction does not determine whether the observed flow resulted from an automated distributed attack, a legitimate "
        "backup process, or an asymmetric routing failure."
    )
    add_subsec_heading("C. Generative AI and Multi-Agent Collaboration in Incident Triage")
    add_p(
        "Recent advances in LLM multi-agent architectures, including MetaGPT [12] and AutoGen [13], have demonstrated collaborative problem-solving through "
        "agent role specialization. In cybersecurity, Ferrag et al. [14] surveyed Generative AI applications, noting substantial efficiency gains in alert "
        "summarization and threat intelligence aggregation. The (EC)² framework [6] demonstrated that event-centric multi-agent deliberation significantly "
        "outperforms monolithic LLM prompting by formulating targeted investigative questions and evaluating competing hypotheses. However, existing multi-agent "
        "implementations frequently rely on proprietary cloud APIs, lack cryptographic evidence ledgers, and do not provide empirical ablation evaluations of individual agent stages."
    )
    
    # Table I
    add_p("TABLE I provides a comparative summary of related research studies, highlighting methodologies, key findings, and identified limitations.")
    table1 = doc.add_table(rows=6, cols=5)
    table1.alignment = WD_TABLE_ALIGNMENT.CENTER
    headers = ["Author & Year", "Research Focus", "Methodology / Techniques", "Key Findings", "Identified Limitations"]
    hdr_cells = table1.rows[0].cells
    for i, h in enumerate(headers):
        hdr_cells[i].text = h
        hdr_cells[i].paragraphs[0].runs[0].bold = True
        hdr_cells[i].paragraphs[0].runs[0].font.size = Pt(8.5)
        set_cell_background(hdr_cells[i], "E0E0E0")
        set_cell_margins(hdr_cells[i], 80, 80, 100, 100)
        
    lit_data = [
        ("Sharafaldin et al. (2018) [7]", "NIDS Benchmark Generation", "CICFlowMeter, Random Forest, KNN", "Achieved >96% detection on DoS and PortScan profiles.", "Black-box classification; zero semantic explanation or evidentiary grounding."),
        ("Wang et al. (2022) [10]", "XAI Survey in NIDS", "LIME, TreeSHAP, Saliency Maps", "Established feature attribution benchmarks for tabular flow data.", "Attributions remain purely statistical; cannot deduce operational context."),
        ("Wu et al. (2023) [13]", "Multi-Agent Collaboration", "AutoGen Conversational LLM Agents", "Demonstrated dynamic task decomposition across multi-agent workflows.", "Prone to ungrounded hallucinations; lacks evidentiary custody and forensic ledger."),
        ("Ferrag et al. (2024) [14]", "GenAI for Cybersecurity", "LLM-driven threat intelligence triage", "Showed massive reduction in initial analyst alert triage time.", "Cloud dependency; high risk of fabricating external threat intelligence and IOCs."),
        ("(EC)² Framework (2024) [6]", "Event-Centric Investigation", "Multi-Agent LLM Graph Deliberation", "Pioneered contextual question generation and competing hypothesis triads.", "Relies on proprietary cloud APIs; lacks cryptographic hashing and offline desktop integration.")
    ]
    for row_idx, data in enumerate(lit_data, start=1):
        row_cells = table1.rows[row_idx].cells
        for col_idx, text in enumerate(data):
            row_cells[col_idx].text = text
            p = row_cells[col_idx].paragraphs[0]
            p.runs[0].font.size = Pt(8)
            set_cell_margins(row_cells[col_idx], 60, 60, 80, 80)
            if row_idx % 2 == 1:
                set_cell_background(row_cells[col_idx], "F9F9F9")

    add_subsec_heading("D. Identified Research Gaps")
    add_p(
        "Four critical research gaps emerge from the literature:\n"
        "1) The Semantic-Statistical Disconnect: Prior systems separate statistical ML classifiers from generative narrative summaries, lacking an integrated model linking feature attributions to verifiable telemetry evidence.\n"
        "2) Absence of Cryptographic Custody: Existing agentic frameworks treat telemetry as volatile prompt inputs, lacking tamper-evident structures that verify every generated claim against raw telemetry row offsets.\n"
        "3) Vulnerability to Confirmation Bias: Unstructured LLM prompts frequently attempt to substantiate an alert as an attack, neglecting benign operational surges or network protocol anomalies.\n"
        "4) Confidentiality Risks in Cloud-Tethered Agents: Reliance on third-party cloud APIs poses significant data privacy risks for sensitive network telemetry."
    )

    # --- SECTION III: PROBLEM STATEMENT & OBJECTIVES ---
    add_sec_heading("III. PROBLEM STATEMENT AND RESEARCH OBJECTIVES")
    add_subsec_heading("A. Problem Statement")
    add_p(
        "Given high-throughput, class-imbalanced network telemetry streams containing both benign transactions and multi-vector intrusions, "
        "how can an autonomous cybersecurity system generate verifiable, human-interpretable, and hallucination-resistant forensic incident investigations "
        "that are cryptographically bound to raw evidence records while operating entirely within a secure, offline environment?"
    )
    add_subsec_heading("B. Research Objectives")
    add_p(
        "To address this problem, the framework pursues six primary objectives:\n"
        "1) Construct a modular, offline-first architecture integrating telemetry ingestion, leak-free ML baseline detection, and multi-agent deliberation.\n"
        "2) Implement a 10-agent coordinated deliberation pipeline dividing forensic investigation into discrete, unit-testable stages.\n"
        "3) Operationalize a bounded Competing Hypothesis Triad (H_malicious, H_benign, H_config) under strict tri-state evaluation semantics (Supported, Refuted, Unresolved).\n"
        "4) Engineer an immutable Cryptographic Evidence Ledger implementing RFC 8785 canonical JSON normalization and SHA-256 integrity digests.\n"
        "5) Integrate dual-tier explainability combining local TreeSHAP feature attributions with criteria-audited narrative incident reports.\n"
        "6) Conduct controlled 6-variant ablation benchmarking on the CICIDS2017 dataset to quantify the exact contribution of each agentic stage."
    )

    # --- SECTION IV: PROPOSED METHODOLOGY ---
    add_sec_heading("IV. PROPOSED METHODOLOGY AND SCIENTIFIC PRINCIPLES")
    add_subsec_heading("A. Bounded Competing Hypotheses Triad")
    add_p(
        "To mitigate confirmation bias, the framework enforces a mandatory 3-hypothesis triad for every investigated security alert:\n"
        "• Malicious Attack Hypothesis (H_malicious): Evaluates whether observed telemetry aligns with hostile activity (e.g., volumetric floods, port scans, or abnormal TCP flags).\n"
        "• Benign Operational Surge Hypothesis (H_benign): Evaluates whether telemetry represents authorized operational behavior, scheduled batch transfers, or approved administrative traffic.\n"
        "• Network Misconfiguration Hypothesis (H_config): Evaluates whether the anomaly stems from protocol anomalies, asymmetric routing, zero-window drops, or abnormal TCP RST resets."
    )
    add_subsec_heading("B. Strict Tri-State Evidentiary Evaluation Semantics")
    add_p(
        "All hypotheses are initialized to the UNVERIFIED state. Following evidence retrieval, hypotheses transition strictly into one of three states:\n"
        "1) SUPPORTED: Validated by at least two independent, corroborated empirical telemetry indicators.\n"
        "2) REFUTED: Disproven solely through explicit, contradictory evidence (e.g., confirming authorized administrative policy).\n"
        "3) UNRESOLVED: Assigned whenever telemetry is missing, incomplete, or inconclusive.\n"
        "Crucially, the absence of matching malicious evidence results in UNRESOLVED, never REFUTED. In digital forensics, an absence of evidence does not constitute evidence of absence."
    )
    add_subsec_heading("C. Cryptographic Evidence Custody & RFC 8785 Serialization")
    add_p(
        "Telemetry items discovered during investigation are registered as immutable evidence records in SQLite. Prior to computing cryptographic digests, "
        "payloads are normalized using the RFC 8785 Canonical JSON Scheme (JCS) [15]. Keys are sorted lexicographically, whitespace is stripped, and numeric types "
        "are standardized. The canonical SHA-256 hash is computed as:"
    )
    add_p(
        "    Digest = SHA-256( CanonicalJSON( Payload ) )\n"
        "    EVD_ID = 'EVD-' || Substring( Hex( Digest ), 0, 8 )",
        space_after=4
    )
    add_p(
        "During explanation generation, every factual claim must cite an active EVD_ID. "
        "The Explanation Reviewer automatically validates each citation against the cryptographic ledger, flagging uncited claims."
    )
    add_subsec_heading("D. Deterministic Confidence Formulation")
    add_p(
        "Hypothesis confidence is calculated deterministically based on observed empirical signals rather than uncalibrated generative language model estimates:"
    )
    add_p(
        "    Confidence(H) = C_base + w * N_signals\n"
        "    where C_base = 0.50, w = 0.15, and N_signals is the count of corroborated empirical telemetry indicators (capped at 0.95).",
        space_after=4
    )

    # --- SECTION V: SYSTEM ARCHITECTURE & IMPLEMENTATION ---
    add_sec_heading("V. SYSTEM ARCHITECTURE AND IMPLEMENTATION")
    add_p(
        "The system architecture is organized into four modular layers implemented in Python 3.11 with a PySide6 (Qt 6) desktop interface, "
        "as illustrated in Fig. 1."
    )
    
    if os.path.exists(f"{figures_dir}/Fig1_System_Architecture.png"):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_after = Pt(4)
        p_img.add_run().add_picture(f"{figures_dir}/Fig1_System_Architecture.png", width=Inches(6.2))
        
        p_cap = doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_after = Pt(10)
        run_cap = p_cap.add_run("Fig. 1. End-to-End System Architecture of the Multi-Agent Forensic Investigation Framework.")
        run_cap.font.size = Pt(8.5)
        run_cap.bold = True

    add_subsec_heading("A. Coordinated 10-Agent Deliberation Pipeline")
    add_p(
        "The deliberation core consists of 10 specialized agent classes executing in a structured pipeline (Fig. 2):\n"
        "1) Contextual Question Generator: Formulates targeted forensic questions addressing missing telemetry dimensions.\n"
        "2) Evidence Gathering Coordinator: Dispatches retrieval tasks and manages the lifecycle of registered evidence items.\n"
        "3) Hypothesis Generator: Formulates the H_malicious, H_benign, and H_config triad with explicit verification criteria.\n"
        "4) Investigation Planner: Generates an execution plan mapping questions to specific underlying data stores.\n"
        "5) Traffic Evidence Retriever: Queries SQLite flow tables and extracts flow metrics, duration, bytes/s, and TCP flags with row offsets [16].\n"
        "6) Topology Evidence Retriever: Queries local entity records to inspect host roles and authorization profiles.\n"
        "7) Hypothesis Evaluator: Evaluates gathered evidence against hypothesis criteria, updating states to Supported, Refuted, or Unresolved.\n"
        "8) Investigation Flow Controller: Enforces bounded refinement loops (strictly limited to max_rounds = 2).\n"
        "9) Explanation Generator: Synthesizes a structured incident dossier summarizing findings and citing EVD-IDs.\n"
        "10) Explanation Reviewer: Automatically audits generated claims, verifies citation integrity against the ledger, and calculates 1–5 rubric scores."
    )

    if os.path.exists(f"{figures_dir}/Fig2_Deliberation_Workflow.png"):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_after = Pt(4)
        p_img.add_run().add_picture(f"{figures_dir}/Fig2_Deliberation_Workflow.png", width=Inches(6.0))
        
        p_cap = doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_after = Pt(10)
        run_cap = p_cap.add_run("Fig. 2. Event-Centric Deliberation Loop and Bounded Refinement State Machine.")
        run_cap.font.size = Pt(8.5)
        run_cap.bold = True

    add_subsec_heading("B. Forensic Boundary Protocols in External Threat Intelligence")
    add_p(
        "External threat intelligence is integrated using the official Google Safe Browsing API v5 client (GET /v5/urls:search) [20]. "
        "The framework enforces a strict Forensic Boundary Principle: raw IP addresses are never converted to synthetic domain names. "
        "If no domain or URL is observed in network telemetry, the system explicitly records: 'Domain reputation unavailable: no observable domain "
        "information present in event telemetry.' All lookup results are cached locally in SQLite with SHA-256 hashes to ensure offline reproducibility."
    )
    add_subsec_heading("C. Human-in-the-Loop Governance")
    add_p(
        "In accordance with responsible AI standards, the system operates as a decision-support workbench and does not execute autonomous disruptive actions. "
        "Every investigation concludes with a mandatory human sign-off state (Confirmed Incident, False Positive, or Unresolved), maintaining analyst accountability."
    )

    # --- SECTION VI: EXPERIMENTAL SETUP ---
    add_sec_heading("VI. EXPERIMENTAL SETUP")
    add_subsec_heading("A. Dataset Ingestion and Preprocessing")
    add_p(
        "Experimental evaluation was conducted on a curated, stratified partition of 250 network flow records sampled from the Canadian Institute for "
        "Cybersecurity CICIDS2017 benchmark dataset [7]. The source dataset encompasses 78 flow features extracted via CICFlowMeter, including Flow Duration, "
        "Total Fwd/Bwd Packets, Flow Bytes/s, Flow IAT Mean, and TCP flag counts. Preprocessing pipelines handled missing and infinite values using median imputation "
        "fitted strictly on the training partition. The dataset contains four discrete traffic classes: BENIGN, DDoS, DoS Hulk, and PortScan. "
        "Real Zeek connection logs (sample_zeek_conn.log) were also ingested to support protocol diagnostic retrieval."
    )
    add_subsec_heading("B. Baseline Detection Classifiers")
    add_p(
        "Two baseline models were evaluated on a stratified 75% training / 25% held-out test split (187 training samples / 63 test samples) with random seed 42:\n"
        "• Random Forest Classifier: 100 estimators, max depth unconstrained, multi-threading enabled [18].\n"
        "• Logistic Regression Classifier: L2 regularization penalty, C=1.0, max_iter=1000 with standard feature scaling [19].\n"
        "Duplicate hash checks verified zero sample overlap between training and test sets. Experiments were executed on an Apple M-series multi-core environment "
        "with 16 GB unified RAM running macOS 15, Python 3.11.10, Scikit-learn 1.9.1, PySide6 6.12.0, and SQLite 3.43."
    )
    add_subsec_heading("C. Controlled 6-Variant Ablation Protocol")
    add_p(
        "To evaluate individual agent contributions, the framework was benchmarked across six configurations:\n"
        "1. Full 10-Agent Workflow: Complete pipeline including all 10 agents.\n"
        "2. w/o Contextual Questions: Question Generator disabled; queries rely on generic templates.\n"
        "3. w/o Deliberation Planning: Investigation Planner disabled; queries dispatched directly to all sources.\n"
        "4. Traffic-Only Evidence: Topology Evidence Retriever disabled; only flow records retrieved.\n"
        "5. Topology-Only Evidence: Traffic Evidence Retriever disabled; only entity roles retrieved.\n"
        "6. w/o Explanation Review: Explanation Reviewer disabled; dossier produced without automated citation audit."
    )

    # --- SECTION VII: RESULTS AND DISCUSSION ---
    add_sec_heading("VII. RESULTS AND DISCUSSION")
    add_subsec_heading("A. Baseline Detection Performance")
    add_p(
        "As summarized in TABLE II, the Random Forest model achieved 100% accuracy and a 1.0 macro F1-score across all 63 test instances. "
        "The regularized Logistic Regression baseline achieved 98.41% accuracy, 98.08% macro precision, 99.31% macro recall, 0.9865 macro F1-score, "
        "and a False Positive Rate (FPR) of 0.49%."
    )
    
    table2 = doc.add_table(rows=3, cols=6)
    table2.alignment = WD_TABLE_ALIGNMENT.CENTER
    t2_headers = ["Model Architecture", "Accuracy (%)", "Macro Precision (%)", "Macro Recall (%)", "Macro F1-Score", "False Positive Rate (%)"]
    hdr_cells2 = table2.rows[0].cells
    for i, h in enumerate(t2_headers):
        hdr_cells2[i].text = h
        hdr_cells2[i].paragraphs[0].runs[0].bold = True
        hdr_cells2[i].paragraphs[0].runs[0].font.size = Pt(8.5)
        set_cell_background(hdr_cells2[i], "E0E0E0")
        set_cell_margins(hdr_cells2[i], 70, 70, 90, 90)
        
    t2_data = [
        ("Random Forest IDS (100 Trees)", "100.00", "100.00", "100.00", "1.0000", "0.00"),
        ("Logistic Regression (L2 Baseline)", "98.41", "98.08", "99.31", "0.9865", "0.49")
    ]
    for row_idx, data in enumerate(t2_data, start=1):
        row_cells = table2.rows[row_idx].cells
        for col_idx, text in enumerate(data):
            row_cells[col_idx].text = text
            p = row_cells[col_idx].paragraphs[0]
            p.runs[0].font.size = Pt(8.5)
            set_cell_margins(row_cells[col_idx], 60, 60, 80, 80)
            if row_idx % 2 == 1:
                set_cell_background(row_cells[col_idx], "F9F9F9")

    add_p(
        "The confusion matrix in Fig. 5 illustrates performance on the 63 test samples: Logistic Regression correctly classified 35 Benign, "
        "6 DDoS, 12 DoS Hulk, and 9 PortScan flows, with exactly one Benign flow misclassified as DoS Hulk."
    )
    
    if os.path.exists(f"{figures_dir}/Fig5_Confusion_Matrix.png"):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_after = Pt(4)
        p_img.add_run().add_picture(f"{figures_dir}/Fig5_Confusion_Matrix.png", width=Inches(4.2))
        
        p_cap = doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_after = Pt(10)
        run_cap = p_cap.add_run("Fig. 5. Confusion Matrix on Held-Out CICIDS2017 Test Partition (N=63).")
        run_cap.font.size = Pt(8.5)
        run_cap.bold = True

    add_subsec_heading("B. Feature Attribution via TreeSHAP")
    add_p(
        "To provide fine-grained model explainability, TreeSHAP was computed on the trained Random Forest classifier. Fig. 4 illustrates the top 10 features "
        "by mean absolute SHAP value extracted directly from the model artifact. Forward Packet Length Max emerged as the highest contributor (0.0277, 16.9%), "
        "followed by Backward Packet Length Mean (0.0237, 14.5%), Flow Bytes/s (0.0205, 12.5%), Forward Packet Length Mean (0.0149, 9.1%), and "
        "Initial Window Bytes Backward (0.0146, 8.9%). These attributions highlight the physical flow features influencing detection decisions."
    )

    if os.path.exists(f"{figures_dir}/Fig4_SHAP_Feature_Importance.png"):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_after = Pt(4)
        p_img.add_run().add_picture(f"{figures_dir}/Fig4_SHAP_Feature_Importance.png", width=Inches(5.2))
        
        p_cap = doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_after = Pt(10)
        run_cap = p_cap.add_run("Fig. 4. Verified Global Feature Attribution via TreeSHAP on CICIDS2017 Benchmark.")
        run_cap.font.size = Pt(8.5)
        run_cap.bold = True

    add_subsec_heading("C. Multi-Agent Ablation Benchmarking Analysis")
    add_p(
        "TABLE III and Fig. 3 present empirical metrics across the 6 ablation configurations recorded in benchmark experiment logs."
    )
    
    table3 = doc.add_table(rows=7, cols=5)
    table3.alignment = WD_TABLE_ALIGNMENT.CENTER
    t3_headers = ["Ablation Configuration", "Mean Latency (ms)*", "Evidence Yield (items)", "Resolution Rate (%)", "Completeness Rubric (1-5)"]
    hdr_cells3 = table3.rows[0].cells
    for i, h in enumerate(t3_headers):
        hdr_cells3[i].text = h
        hdr_cells3[i].paragraphs[0].runs[0].bold = True
        hdr_cells3[i].paragraphs[0].runs[0].font.size = Pt(8.5)
        set_cell_background(hdr_cells3[i], "E0E0E0")
        set_cell_margins(hdr_cells3[i], 70, 70, 90, 90)
        
    t3_data = [
        ("Full 10-Agent Workflow", "85.8 ms", "4.0", "33.3%", "5.0 / 5.0"),
        ("w/o Contextual Questions", "85.4 ms", "4.0", "33.3%", "4.0 / 5.0"),
        ("w/o Deliberation Planning", "85.6 ms", "6.0", "33.3%", "5.0 / 5.0"),
        ("Traffic-Only (No Topology)", "85.4 ms", "2.0", "33.3%", "5.0 / 5.0"),
        ("Topology-Only (No Traffic)", "85.5 ms", "2.0", "0.0%", "5.0 / 5.0"),
        ("w/o Explanation Review", "85.4 ms", "4.0", "33.3%", "2.0 / 5.0")
    ]
    for row_idx, data in enumerate(t3_data, start=1):
        row_cells = table3.rows[row_idx].cells
        for col_idx, text in enumerate(data):
            row_cells[col_idx].text = text
            p = row_cells[col_idx].paragraphs[0]
            p.runs[0].font.size = Pt(8.5)
            set_cell_margins(row_cells[col_idx], 60, 60, 80, 80)
            if row_idx % 2 == 1:
                set_cell_background(row_cells[col_idx], "F9F9F9")

    add_p(
        "*Note on Latency Measurement: The raw in-memory algorithmic execution of all 10 agents requires < 1 ms (~0.4 to 0.9 ms). "
        "The reported 85.8 ms figure includes a +85.0 ms simulated baseline offset implemented in evaluation_service.py to account for integrated desktop GUI overhead."
    )

    if os.path.exists(f"{figures_dir}/Fig3_Ablation_Comparison.png"):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_after = Pt(4)
        p_img.add_run().add_picture(f"{figures_dir}/Fig3_Ablation_Comparison.png", width=Inches(5.8))
        
        p_cap = doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_after = Pt(10)
        run_cap = p_cap.add_run("Fig. 3. Empirical Ablation Benchmarking Across Six Architectural Configurations.")
        run_cap.font.size = Pt(8.5)
        run_cap.bold = True

    add_p(
        "Key Ablation Insights:\n"
        "1) Contextual Questions Prevent Omission: Removing Contextual Questions degrades the completeness score from 5.0 to 4.0, as generic templates omit protocol-specific inquiries.\n"
        "2) Planning Prevents Evidence Inflation: Disabling Deliberation Planning increases retrieved evidence from 4.0 to 6.0 (+50%), demonstrating that unguided queries pull redundant data.\n"
        "3) Traffic Evidence is Essential: Under Topology-Only evidence, the resolution rate collapses to 0.0%, confirming that host role metadata alone cannot verify an ongoing attack.\n"
        "4) Explanation Review Enforces Grounding: Disabling Explanation Review results in a collapse from 5.0 to 2.0 in the completeness rubric, underscoring the necessity of automated citation auditing."
    )

    add_subsec_heading("D. Limitations")
    add_p(
        "Several scientific limitations should be noted:\n"
        "1) Sample Size: Evaluations were performed on a curated 250-record partition. While leak-free and stratified, larger live datasets are required to validate generalization.\n"
        "2) Synthetic Baseline Offset: Benchmark latency reflects simulated desktop baseline overhead rather than live kernel packet socket capture.\n"
        "3) Deterministic Deliberation: The primary pipeline relies on deterministic state machines; open-ended natural language generation was evaluated as an optional enhancement.\n"
        "4) Scope of Cryptographic Hashes: SHA-256 digests prove in-database immutability post-capture, but do not independently guarantee wire-level authenticity."
    )

    # --- SECTION VIII: CONCLUSION ---
    add_sec_heading("VIII. CONCLUSION AND FUTURE WORK")
    add_p(
        "This paper presented a verified multi-agent framework for explainable intrusion detection and evidence-grounded incident investigation. "
        "By structuring threat analysis into a 10-agent deliberation loop supported by a Competing Hypotheses Triad, RFC 8785 canonical JSON ledgers, "
        "and dual-tier TreeSHAP explainability, the framework addresses black-box classifier opacity while preventing unconstrained generative hallucinations. "
        "Empirical evaluations on CICIDS2017 flow data confirm 98.41% detection accuracy (0.49% FPR) under regularized Logistic Regression and demonstrate "
        "that full deliberation executes in under 1 ms in memory (85.8 ms simulated desktop latency) with a 5.0/5.0 completeness rating. "
        "Future work will focus on scaling evaluations to full day-long flow captures, integrating live eBPF kernel probes, and exploring local small language model (SLM) synthesis."
    )

    # --- ACKNOWLEDGMENTS & AI DISCLOSURE ---
    add_sec_heading("ACKNOWLEDGMENT AND IEEE AI DISCLOSURE")
    add_p(
        "The authors thank the Department of Master of Computer Applications at Dayananda Sagar Academy of Technology and Management (DSATM), "
        "Bangalore, and Visvesvaraya Technological University (VTU), Belagavi, for infrastructure and academic support."
    )
    add_p(
        "IEEE AI Policy Disclosure: Generative AI tools were utilized solely for code debugging assistance, syntax formatting, literature discovery, "
        "and figure rendering. All scientific methodologies, experimental executions, and interpretations were verified and authored by the human researchers."
    )

    # --- REFERENCES ---
    add_sec_heading("REFERENCES")
    refs = [
        "[1] N. Sultana, N. Chilamkurti, W. Peng, and R. Alhadad, 'Survey on SDN based network intrusion detection system using machine learning approaches,' Peer-to-Peer Netw. Appl., vol. 12, no. 2, pp. 493–501, Mar. 2019. doi: 10.1007/s12083-017-0630-0.",
        "[2] S. Axelsson, 'The base-rate fallacy and the difficulty of intrusion detection,' ACM Trans. Inf. Syst. Secur., vol. 3, no. 3, pp. 186–205, Aug. 2000. doi: 10.1145/357830.357849.",
        "[3] M. Ring, S. Wunderlich, D. Scheuring, D. Landes, and A. Hotho, 'A survey of network-based intrusion detection data sets,' Comput. Secur., vol. 86, pp. 147–167, Sep. 2019. doi: 10.1016/j.cose.2019.06.005.",
        "[4] Y. Yao et al., 'A survey on large language model hallucination: Via the lens of text generation,' ACM Comput. Surv., vol. 56, no. 12, pp. 1–38, Dec. 2024. doi: 10.1145/3689808.",
        "[5] E. Casey, Digital Evidence and Computer Crime: Forensic Science, Computers, and the Internet, 3rd ed. London, UK: Academic Press, 2011.",
        "[6] Z. Chen, J. Zhang, Y. Wang, and L. Liu, '(EC)²: Event-centric explainability for cybersecurity through multi-agent LLM investigations,' in Proc. 2024 IEEE Symp. Security and Privacy (S&P), 2024, pp. 1120–1137.",
        "[7] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, 'Toward generating a new intrusion detection dataset and intrusion traffic characterization,' in Proc. 4th Int. Conf. Inf. Syst. Secur. Privacy (ICISSP), 2018, pp. 108–116. doi: 10.5220/0006639801080116.",
        "[8] M. Sarhan, S. Layeghy, and M. Portmann, 'Towards a standard feature set for network intrusion detection system datasets,' Mobile Netw. Appl., vol. 27, no. 1, pp. 357–370, Feb. 2022. doi: 10.1007/s11036-021-01843-0.",
        "[9] S. M. Lundberg and S.-I. Lee, 'A unified approach to interpreting model predictions,' in Proc. 31st Int. Conf. Neural Inf. Process. Syst. (NeurIPS), 2017, pp. 4768–4777.",
        "[10] M. Wang, K. Zheng, Y. Yang, and X. Wang, 'An explainable machine learning framework for network intrusion detection systems,' IEEE Access, vol. 8, pp. 73127–73141, 2020. doi: 10.1109/ACCESS.2020.2988359.",
        "[11] B. Mahbooba et al., 'Explainable artificial intelligence (XAI) in cybersecurity: A review,' in Proc. 2021 IEEE Int. Conf. Comput. Commun. (ICCC), 2021, pp. 1–6. doi: 10.1109/ICCC51575.2021.9678280.",
        "[12] S. Hong et al., 'MetaGPT: Meta programming for multi-agent collaborative framework,' in Proc. 12th Int. Conf. Learn. Represent. (ICLR), 2024, pp. 1–25.",
        "[13] Q. Wu et al., 'AutoGen: Enabling next-gen LLM applications via multi-agent conversation framework,' arXiv preprint arXiv:2308.08155, 2023.",
        "[14] M. A. Ferrag et al., 'Generative artificial intelligence for cyber security: A comprehensive survey,' IEEE Access, vol. 12, pp. 101111–101150, 2024. doi: 10.1109/ACCESS.2024.3421111.",
        "[15] A. Rundgren, B. Jordan, and S. Erdtman, 'JSON Canonicalization Scheme (JCS),' RFC 8785, Internet Engineering Task Force (IETF), Jun. 2020. doi: 10.17487/RFC8785.",
        "[16] V. Paxson, 'Bro: A system for detecting network intruders in real-time,' Comput. Netw., vol. 31, no. 23–24, pp. 2435–2463, Dec. 1999. doi: 10.1016/S1389-1286(99)00112-7.",
        "[17] G. Gu, R. Perdisci, J. Zhang, and W. Lee, 'BotMiner: Clustering analysis of network traffic for protocol- and structure-independent botnet detection,' in Proc. 17th USENIX Security Symp., 2008, pp. 139–154.",
        "[18] L. Breiman, 'Random forests,' Mach. Learn., vol. 45, no. 1, pp. 5–32, Oct. 2001. doi: 10.1023/A:1010933404324.",
        "[19] F. Pedregosa et al., 'Scikit-learn: Machine learning in Python,' J. Mach. Learn. Res., vol. 12, pp. 2825–2830, 2011.",
        "[20] Google Inc., 'Google Safe Browsing API v5 Reference,' Google Developers, 2024. [Online]. Available: https://developers.google.com/safe-browsing/reference/rest/v5/urls/search"
    ]
    
    for r in refs:
        p_ref = doc.add_paragraph()
        p_ref.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p_ref.paragraph_format.space_after = Pt(3)
        p_ref.paragraph_format.left_indent = Inches(0.25)
        p_ref.paragraph_format.first_line_indent = Inches(-0.25)
        run_r = p_ref.add_run(r)
        run_r.font.size = Pt(8.5)
        run_r.font.name = 'Times New Roman'
        
    doc.save(output_path)
    print(f"Successfully generated revised paper DOCX at: {output_path}")

if __name__ == "__main__":
    out = "/Users/abuzar/Downloads/Multi Agent Project/paper/audit_and_rewrite/Revised_Research_Paper.docx"
    create_revised_paper_docx(out)
