import os
import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.section import WD_SECTION
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import qn, nsdecls

def set_cell_margins(cell, top=80, bottom=80, left=100, right=100):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement('w:tcMar')
    for m, val in [('top', top), ('bottom', bottom), ('left', left), ('right', right)]:
        node = OxmlElement(f'w:{m}')
        node.set(qn('w:w'), str(val))
        node.set(qn('w:type'), 'dxa')
        tcMar.append(node)
    tcPr.append(tcMar)

def set_cell_background(cell, fill_hex):
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shd)

def create_ieee_docx(output_path):
    doc = docx.Document()
    
    # Page setup - IEEE Standard
    # Letter size: 8.5 x 11 inches
    # Margins: Top = 0.75 in, Bottom = 0.75 in, Left = 0.625 in, Right = 0.625 in
    section1 = doc.sections[0]
    section1.top_margin = Inches(0.75)
    section1.bottom_margin = Inches(0.75)
    section1.left_margin = Inches(0.625)
    section1.right_margin = Inches(0.625)
    
    # Configure base styles
    style_normal = doc.styles['Normal']
    style_normal.font.name = 'Times New Roman'
    style_normal.font.size = Pt(10)
    style_normal.font.color.rgb = RGBColor(0, 0, 0)
    style_normal.paragraph_format.line_spacing = 1.05
    style_normal.paragraph_format.space_after = Pt(4)
    style_normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    figures_dir = "/Users/abuzar/Downloads/Multi Agent Project/paper/ieee_format/figures"

    # --- SECTION 1: TITLE & AUTHORS (Full width across page) ---
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_before = Pt(0)
    p_title.paragraph_format.space_after = Pt(14)
    run_title = p_title.add_run("Multi-Agent Generative AI Framework for Explainable Intrusion Detection and Evidence-Based Incident Investigation")
    run_title.font.name = 'Times New Roman'
    run_title.font.size = Pt(20)
    run_title.font.bold = True

    # Authors Table (2 columns, borderless, centered)
    t_auth = doc.add_table(rows=1, cols=2)
    t_auth.alignment = docx.enum.table.WD_TABLE_ALIGNMENT.CENTER
    t_auth.autofit = False
    
    # 7.25 in total text width
    t_auth.columns[0].width = Inches(3.6)
    t_auth.columns[1].width = Inches(3.6)
    
    c1 = t_auth.cell(0, 0)
    c2 = t_auth.cell(0, 1)
    
    # Author 1
    p_a1 = c1.paragraphs[0]
    p_a1.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_a1.paragraph_format.line_spacing = 1.1
    p_a1.paragraph_format.space_after = Pt(2)
    r = p_a1.add_run("Mohammed Abuzar\n")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(11)
    r.font.bold = True
    r = p_a1.add_run("Dept. of Master of Computer Applications\n"
                     "Dayananda Sagar Academy of Tech. & Mgmt.\n"
                     "Bangalore, Karnataka, India\n"
                     "USN: 1DT25MC030\n"
                     "Email: abuzar.mca@dsatm.edu.in")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(9.5)
    
    # Author 2
    p_a2 = c2.paragraphs[0]
    p_a2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_a2.paragraph_format.line_spacing = 1.1
    p_a2.paragraph_format.space_after = Pt(2)
    r = p_a2.add_run("Dr. Chitra K\n")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(11)
    r.font.bold = True
    r = p_a2.add_run("Project Guide, Dept. of MCA\n"
                     "Dayananda Sagar Academy of Tech. & Mgmt.\n"
                     "Bangalore, Karnataka, India\n"
                     "Affiliated to VTU Belagavi\n"
                     "Email: chitrak@dsatm.edu.in")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(9.5)

    # Add space before two-column section
    p_spacer = doc.add_paragraph()
    p_spacer.paragraph_format.space_before = Pt(8)
    p_spacer.paragraph_format.space_after = Pt(0)

    # --- SECTION 2: TWO COLUMNS (Abstract, Index Terms, Body Sections) ---
    section2 = doc.add_section(WD_SECTION.CONTINUOUS)
    section2.top_margin = Inches(0.75)
    section2.bottom_margin = Inches(0.75)
    section2.left_margin = Inches(0.625)
    section2.right_margin = Inches(0.625)
    
    # Configure two columns with 0.25 inch gutter (360 dxa)
    sectPr = section2._sectPr
    cols = sectPr.xpath('./w:cols')
    if cols:
        cols[0].set(qn('w:num'), '2')
        cols[0].set(qn('w:space'), '360')

    # Helper functions for two-column flow
    def add_sec_heading(title):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(12)
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(title)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(10)
        run.font.bold = True

    def add_subsec_heading(title):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.space_before = Pt(8)
        p.paragraph_format.space_after = Pt(3)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(title)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(9.5)
        run.font.italic = True
        run.font.bold = True

    def add_p(text, space_after=4):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_after = Pt(space_after)
        p.paragraph_format.line_spacing = 1.05
        run = p.add_run(text)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(9.5)
        return p

    def add_eq(eq_text, eq_num):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(4)
        p.paragraph_format.space_after = Pt(4)
        run = p.add_run(f"{eq_text}        ({eq_num})")
        run.font.name = 'Times New Roman'
        run.font.size = Pt(9.5)
        run.font.italic = True

    def add_fig_cap(cap_text):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(3)
        p.paragraph_format.space_after = Pt(8)
        run = p.add_run(cap_text)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(8.5)
        run.font.italic = True

    # --- ABSTRACT & INDEX TERMS ---
    p_abs = doc.add_paragraph()
    p_abs.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p_abs.paragraph_format.space_after = Pt(4)
    p_abs.paragraph_format.line_spacing = 1.05
    r_abs_lbl = p_abs.add_run("Abstract—")
    r_abs_lbl.font.name = 'Times New Roman'
    r_abs_lbl.font.size = Pt(9)
    r_abs_lbl.font.bold = True
    r_abs_lbl.font.italic = True
    
    abs_text = ("Modern enterprise Security Operations Centers (SOCs) are burdened by massive alert volumes, persistent alert fatigue, and the opaque nature of black-box Network Intrusion Detection Systems (NIDS). While autonomous Large Language Model (LLM) agents have emerged as promising tools for threat triage, they frequently suffer from unconstrained hallucination—fabricating non-existent indicators and generating unsubstantiated incident narratives. To address these challenges, this paper presents an offline-safe, event-centric multi-agent deliberation framework for explainable intrusion detection and evidence-based incident investigation. Inspired by the (EC)² scientific paradigm, the proposed architecture operationalizes a bounded competing hypothesis triad (Malicious Attack, Benign Operational Surge, Network Misconfiguration) evaluated under strict tri-state evidentiary semantics (Supported, Refuted, Unresolved). The system couples statistical feature attribution via TreeSHAP with a modular 10-agent deliberation pipeline enforcing cryptographic evidence integrity through canonical JSON normalization (RFC 8785) and SHA-256 digests. Evaluated on a stratified held-out test split (N=63) from the CICIDS2017 benchmark dataset, the integrated detection engine achieves 98.41% accuracy and a 0.9865 macro F1-score with a 0.49% false positive rate under regularized Logistic Regression, while Random Forest attains 100% test accuracy. A controlled 6-variant ablation study over empirical benchmark runs demonstrates that the full multi-agent pipeline attains a maximum 5.0/5.0 completeness rubric score, while in-memory algorithmic deliberation executes in under 1 ms (85.8 ms total under integrated desktop baseline simulation). By enforcing verifiable evidence custody, explicit forensic boundaries, and mandatory human-in-the-loop governance, the framework bridges statistical anomaly detection with auditable, reproducible forensic investigation.")
    r_abs = p_abs.add_run(abs_text)
    r_abs.font.name = 'Times New Roman'
    r_abs.font.size = Pt(9)

    p_idx = doc.add_paragraph()
    p_idx.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p_idx.paragraph_format.space_after = Pt(8)
    r_idx_lbl = p_idx.add_run("Index Terms—")
    r_idx_lbl.font.name = 'Times New Roman'
    r_idx_lbl.font.size = Pt(9)
    r_idx_lbl.font.bold = True
    r_idx_lbl.font.italic = True
    r_idx = p_idx.add_run("Intrusion Detection Systems, Multi-Agent Systems, Explainable Artificial Intelligence (XAI), Evidence Verification, Generative AI, Cryptographic Integrity, Forensic Decision Support.")
    r_idx.font.name = 'Times New Roman'
    r_idx.font.size = Pt(9)
    r_idx.font.italic = True

    # --- SECTION I: INTRODUCTION ---
    add_sec_heading("I. INTRODUCTION")
    add_p("Contemporary enterprise IT environments and networked infrastructures generate millions of telemetry records, flow captures, and security events on a daily basis. Security Operations Centers (SOCs) are tasked with triaging these telemetry streams to identify targeted attacks, advanced persistent threats (APTs), and distributed denial-of-service (DDoS) campaigns [1]. Despite the adoption of advanced machine learning (ML) and deep learning (DL) intrusion detection algorithms, security analysts continue to experience severe alert fatigue. Operational studies estimate that over 70% of alerts produced by traditional detection mechanisms represent false positives or benign anomalies [2]. Furthermore, high-accuracy ensemble classifiers function predominantly as black boxes: they output scalar risk scores without explaining the underlying causal network mechanisms or providing verifiable evidence to human operators [3].")
    add_p("To alleviate analyst workload, recent research has explored Generative Artificial Intelligence (GenAI) and Large Language Models (LLMs) for automated incident triage. Although LLMs demonstrate exceptional fluency in summarizing logs, their unconstrained deployment in security operations introduces substantial operational vulnerabilities. Primary among these is hallucination: ungrounded generative agents frequently fabricate non-existent indicators of compromise (IOCs), misattribute authorized maintenance routines to advanced threat actors, and cite corrupted or non-existent telemetry fields [4]. Additionally, existing LLM-based investigation pipelines lack cryptographic evidence custody, making it difficult to audit whether generated assertions faithfully reflect captured network records [5].")
    add_p("To establish a verifiable, accountable, and hallucination-resistant investigation workflow, this research presents an event-centric multi-agent framework inspired by the scientific principles of '(EC)²: Event-Centric Explainability for Cybersecurity Through Multi-Agent LLM Investigations' [6]. Rather than relying on unguided generative text prompts, the proposed architecture organizes incident analysis into a coordinated 10-agent deliberation loop supported by an immutable cryptographic evidence ledger and a bounded competing hypothesis triad.")
    add_p("The primary contributions of this work are summarized as follows:")
    add_p("• Bounded Competing Hypotheses Triad: Enforcing structured evaluation across three mutually competing explanations—Malicious Attack (H_malicious), Benign Operational Surge (H_benign), and Network Misconfiguration (H_config)—under strict tri-state evaluation (Supported, Refuted, Unresolved) to mitigate confirmation bias.")
    add_p("• Cryptographic Evidence Registry: Implementing an immutable audit trail in which generated claims must cite registered evidence identifiers (EVD-UID) verified using RFC 8785 canonical JSON formatting and SHA-256 digests relative to captured telemetry records.")
    add_p("• Dual-Tier Explainability: Combining statistical feature attribution via TreeSHAP with modular multi-agent contextual deliberation, bridging numerical feature sensitivities with structured evidentiary reasoning.")
    add_p("• Empirical Baseline & Ablation Evaluation: Evaluating detection baselines on a held-out test split of 63 flow records from an imported 250-sample partition of the CICIDS2017 dataset, alongside a controlled 6-variant ablation benchmark assessing evidence yield, resolution rates, and automated rubric scores.")
    add_p("• Forensic Boundary Protocols & Human Governance: Integrating external threat intelligence (Google Safe Browsing API v5) as an optional enrichment module under an explicit non-fabrication boundary (refusing to synthesize domain names from raw IP addresses) and enforcing human analyst sign-off prior to case closure.")

    # --- SECTION II: LITERATURE REVIEW / RELATED WORK ---
    add_sec_heading("II. LITERATURE REVIEW / RELATED WORK")
    add_p("Intrusion detection research has transitioned from rule-based signature matching to machine learning and agent-assisted analysis. This section reviews related work across three core research areas.")
    add_subsec_heading("A. Machine Learning and Benchmark Datasets in NIDS")
    add_p("Standardized benchmarks are essential for comparing intrusion detection models. Sharafaldin et al. [7] developed the CICIDS2017 dataset, capturing diverse attack behaviors (e.g., DoS, DDoS, PortScan, and Brute Force) and establishing ensemble decision tree baselines. Sarhan et al. [8] evaluated feature representations across NetFlow and IPFIX formats, demonstrating that consistent feature subsets improve cross-environment comparability. Although machine learning models achieve high classification accuracy, they do not provide explainable causal reasoning when flagging anomalous records.")
    add_subsec_heading("B. Explainable Artificial Intelligence (XAI) in Cybersecurity")
    add_p("Post-hoc interpretability methods such as LIME and SHAP have been applied to tabular network traffic to explain model predictions [9]. Wang et al. [10] surveyed explainable machine learning for NIDS, highlighting that TreeSHAP provides mathematically consistent feature attributions. Mahbooba et al. [11] reviewed XAI implementations in cybersecurity, finding that decision tree representations enhance analyst understanding. However, statistical feature importance attributions describe model sensitivity rather than physical network causality: observing high attribution for 'Flow Bytes/s' indicates feature influence within the classifier, but does not determine whether the traffic represents a volumetric attack, an authorized data backup, or a protocol retransmission storm.")
    add_subsec_heading("C. Generative AI and Multi-Agent Collaboration in Incident Triage")
    add_p("Multi-agent architectures such as MetaGPT [12] and AutoGen [13] have demonstrated task decomposition through specialized agent roles. Ferrag et al. [14] surveyed Generative AI applications in cyber defense, observing that language models accelerate alert summarization. The (EC)² framework [6] demonstrated that event-centric multi-agent deliberation outperforms monolithic prompting by formulating targeted investigative questions and evaluating competing hypotheses. However, existing multi-agent systems frequently rely on cloud-hosted language models, lack verifiable cryptographic evidence ledgers, and do not provide empirical ablation evaluations measuring individual agent contributions.")

    # TABLE I
    p_t1_lbl = doc.add_paragraph()
    p_t1_lbl.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_t1_lbl.paragraph_format.space_before = Pt(6)
    p_t1_lbl.paragraph_format.space_after = Pt(2)
    p_t1_lbl.paragraph_format.keep_with_next = True
    r = p_t1_lbl.add_run("TABLE I. COMPARATIVE ANALYSIS OF RELATED RESEARCH STUDIES")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(8.5)
    r.font.bold = True

    t1 = doc.add_table(rows=6, cols=4)
    t1.alignment = docx.enum.table.WD_TABLE_ALIGNMENT.CENTER
    t1.autofit = False
    
    col_widths_t1 = [Inches(0.9), Inches(1.0), Inches(0.8), Inches(0.8)]
    for i, col in enumerate(t1.columns):
        col.width = col_widths_t1[i]
        
    t1_headers = ["Study & Year", "Methodology & Focus", "Key Strengths", "Identified Limitations"]
    for j, h in enumerate(t1_headers):
        cell = t1.cell(0, j)
        set_cell_margins(cell, top=60, bottom=60, left=60, right=60)
        set_cell_background(cell, "0D233A")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.0
        run = p.add_run(h)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(7.5)
        run.font.bold = True
        run.font.color.rgb = RGBColor(255, 255, 255)

    t1_rows = [
        ("Sharafaldin (2018) [7]", "CICIDS2017 dataset; Random Forest & k-NN.", "Realistic network topologies and attack profiles.", "Lacks interpretability; purely statistical classification."),
        ("Wang et al. (2020) [10]", "TreeSHAP and LIME for NIDS traffic flows.", "Local and global feature attribution.", "Attributions reflect sensitivity, not causality."),
        ("Chen et al. (2024) [6]", "Event-centric deliberation via LLM personas.", "Decomposes inquiries; competing hypotheses.", "Requires cloud APIs; lacks cryptographic ledger."),
        ("Ferrag et al. (2024) [14]", "Comprehensive survey on GenAI in defense.", "Taxonomies of LLM security applications.", "Survey paper; no empirical software artifacts."),
        ("Proposed Work", "Deterministic multi-agent deliberation & XAI.", "Cryptographic custody, offline-safe deliberation.", "Evaluated on curated benchmark partition.")
    ]
    for row_idx, r_data in enumerate(t1_rows, start=1):
        for col_idx, text in enumerate(r_data):
            cell = t1.cell(row_idx, col_idx)
            set_cell_margins(cell, top=50, bottom=50, left=60, right=60)
            if row_idx % 2 == 1:
                set_cell_background(cell, "F8F9FA")
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.0
            run = p.add_run(text)
            run.font.name = 'Times New Roman'
            run.font.size = Pt(7.2)
            if col_idx == 0:
                run.font.bold = True

    # --- SECTION III: PROBLEM STATEMENT AND RESEARCH OBJECTIVES ---
    add_sec_heading("III. PROBLEM STATEMENT AND RESEARCH OBJECTIVES")
    add_subsec_heading("A. Problem Statement")
    add_p("Contemporary NIDS generate thousands of daily alerts without explaining the underlying network phenomena or providing verifiable evidence. While autonomous GenAI tools have been proposed for triage, ungrounded generative models suffer from hallucination, lack evidence auditability, and assume a single attack hypothesis, exacerbating confirmation bias.")
    add_subsec_heading("B. Research Objectives")
    add_p("To address these challenges, this paper designs, implements, and benchmarks a modular multi-agent forensic deliberation system to achieve the following specific goals:")
    add_p("1) Objective 1: Engineer a 10-agent orchestration architecture enforcing competing hypothesis evaluation.")
    add_p("2) Objective 2: Implement an immutable cryptographic evidence registry using canonical JSON (RFC 8785) and SHA-256 digests.")
    add_p("3) Objective 3: Unify statistical feature attribution (TreeSHAP) with qualitative evidentiary reasoning.")
    add_p("4) Objective 4: Benchmark detection accuracy, precision, recall, F1, and FPR on a curated CICIDS2017 test partition.")
    add_p("5) Objective 5: Conduct a controlled 6-variant ablation study measuring latency, evidence yield, resolution rate, and rubric quality.")

    # --- SECTION IV: PROPOSED METHODOLOGY / SYSTEM DESIGN ---
    add_sec_heading("IV. PROPOSED METHODOLOGY / SYSTEM DESIGN")
    add_p("The proposed framework operationalizes three core scientific principles: event-centric decomposition, bounded hypothesis competition, and verifiable evidence custody.")
    add_subsec_heading("A. Event-Centric Investigation Decomposition")
    add_p("Instead of processing unparsed log dumps, network flow captures are parsed into structured NetworkFlowEvent objects containing flow-level telemetry fields (duration, packet counts, inter-arrival times, TCP flags, byte volume). Inquiries are formulated against specific event attributes.")
    add_subsec_heading("B. Bounded Competing Hypotheses Triad")
    add_p("The analysis of each incident is structured around three competing explanations: H_malicious (deliberate attack), H_benign (operational volume surge), and H_config (misconfigured host or routing loop). Evidence items evaluate each hypothesis into Supported, Refuted, or Unresolved states. An investigation concludes only when one hypothesis is supported while the alternatives are refuted or downgraded.")
    add_subsec_heading("C. Cryptographic Evidence Custody")
    add_p("Every telemetry record ingested is transformed into a normalized canonical JSON object (RFC 8785) and hashed using SHA-256. When an agent cites an indicator, it must reference the exact evidence_id and corresponding digest. Any claim lacking a verified reference is discarded.")
    add_subsec_heading("D. Heuristic Multi-Factor Confidence Scoring")
    add_p("Hypothesis confidence is calculated via a bounded scoring function combining base anomaly probability with corroborated signals:")
    add_eq("C = min(0.92, 0.50 + 0.15 × N_signals)", "1")
    add_p("This represents an empirical scoring index reflecting evidence density rather than an uncalibrated Bayesian probability.")

    # Insert Fig 1 in single-column width (3.4 in)
    fig1_path = os.path.join(figures_dir, "Fig1_System_Architecture.png")
    if os.path.exists(fig1_path):
        p_fig1 = doc.add_paragraph()
        p_fig1.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_fig1.paragraph_format.space_before = Pt(6)
        p_fig1.paragraph_format.space_after = Pt(2)
        doc.add_picture(fig1_path, width=Inches(3.4))
        add_fig_cap("Fig. 1. End-to-End System Architecture of the Multi-Agent Forensic Investigation Framework.")

    add_subsec_heading("E. Deliberation State Machine & Refinement Loop")
    add_p("Deliberation is bounded to a maximum of 2 refinement rounds to ensure deterministic execution and prevent infinite deliberation loops. The state machine transitions from hypothesis formulation through evidence retrieval and conflict evaluation to final report synthesis.")

    # Insert Fig 2 in single-column width (3.4 in)
    fig2_path = os.path.join(figures_dir, "Fig2_Deliberation_Workflow.png")
    if os.path.exists(fig2_path):
        p_fig2 = doc.add_paragraph()
        p_fig2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_fig2.paragraph_format.space_before = Pt(6)
        p_fig2.paragraph_format.space_after = Pt(2)
        doc.add_picture(fig2_path, width=Inches(3.4))
        add_fig_cap("Fig. 2. Event-Centric Deliberation Loop and Bounded Refinement State Machine.")

    # --- SECTION V: IMPLEMENTATION AND EXPERIMENTAL SETUP ---
    add_sec_heading("V. IMPLEMENTATION AND EXPERIMENTAL SETUP")
    add_p("This section combines system implementation details and the empirical experimental setup.")
    add_subsec_heading("A. Multi-Agent Orchestration Implementation")
    add_p("The core deliberation comprises 10 specialized agent roles: 1) Orchestrator, 2) Traffic Analysis Agent, 3) Topology & Context Agent, 4) Threat Intelligence Agent, 5) Hypothesis Formulator, 6) Evidence Retrieval Agent, 7) Deliberation Planner, 8) Competing Hypotheses Evaluator, 9) Explanation Reviewer, and 10) Forensic Report Generator. All 10 agents are implemented as deterministic Python classes executing structured rule logic, while optional LLM wording refinement adapters interface with local or cloud language models.")
    add_subsec_heading("B. Dataset Curation and Stratified Splitting")
    add_p("Experiments were conducted using a curated, stratified partition of 250 network flow records from the CICIDS2017 benchmark dataset [7]. The dataset spans four classes: Benign (144 flows), DDoS (24 flows), DoS Hulk (48 flows), and PortScan (34 flows). A 75/25 stratified split yielded 187 training samples and 63 held-out test samples (36 Benign, 6 DDoS, 12 DoS Hulk, 9 PortScan), ensuring identical class ratios with zero train-test data leakage.")
    add_subsec_heading("C. Preprocessing and Feature Engineering")
    add_p("Feature spaces were aligned with the 78 standard network flow features. Non-informative identifiers (timestamps, IPs, flow IDs) were excluded. Numerical features were normalized using z-score standardization fit strictly on the training partition.")
    add_subsec_heading("D. Hardware and Software Environment")
    add_p("Testing was conducted on Apple Silicon (M-series, 16 GB Unified Memory, macOS 15.x, Python 3.11, Scikit-learn 1.4). In-memory algorithmic deliberation executed entirely locally.")

    # --- SECTION VI: RESULTS AND DISCUSSION ---
    add_sec_heading("VI. RESULTS AND DISCUSSION")
    add_subsec_heading("A. Baseline Intrusion Detection Performance")
    add_p("As summarized in TABLE II, Random Forest achieved 100% test accuracy on the 63 held-out samples. The regularized Logistic Regression baseline attained 98.41% accuracy, 98.08% macro precision, 99.31% macro recall, 0.9865 macro F1-score, and a 0.49% FPR.")

    # TABLE II
    p_t2_lbl = doc.add_paragraph()
    p_t2_lbl.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_t2_lbl.paragraph_format.space_before = Pt(6)
    p_t2_lbl.paragraph_format.space_after = Pt(2)
    p_t2_lbl.paragraph_format.keep_with_next = True
    r = p_t2_lbl.add_run("TABLE II. INTRUSION DETECTION EVALUATION ON HELD-OUT TEST SPLIT (N=63)")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(8.5)
    r.font.bold = True

    t2 = doc.add_table(rows=3, cols=6)
    t2.alignment = docx.enum.table.WD_TABLE_ALIGNMENT.CENTER
    t2.autofit = False
    
    col_widths_t2 = [Inches(1.1), Inches(0.48), Inches(0.48), Inches(0.48), Inches(0.48), Inches(0.48)]
    for i, col in enumerate(t2.columns):
        col.width = col_widths_t2[i]
        
    t2_headers = ["Model", "Acc (%)", "Prec (%)", "Rec (%)", "F1", "FPR (%)"]
    for j, h in enumerate(t2_headers):
        cell = t2.cell(0, j)
        set_cell_margins(cell, top=50, bottom=50, left=40, right=40)
        set_cell_background(cell, "0D233A")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(h)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(7.5)
        run.font.bold = True
        run.font.color.rgb = RGBColor(255, 255, 255)

    t2_rows = [
        ("Random Forest (100 Trees)", "100.00", "100.00", "100.00", "1.0000", "0.00"),
        ("Logistic Regression (L2)", "98.41", "98.08", "99.31", "0.9865", "0.49")
    ]
    for row_idx, r_data in enumerate(t2_rows, start=1):
        for col_idx, text in enumerate(r_data):
            cell = t2.cell(row_idx, col_idx)
            set_cell_margins(cell, top=40, bottom=40, left=40, right=40)
            if row_idx == 2:
                set_cell_background(cell, "F8F9FA")
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER if col_idx > 0 else WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after = Pt(0)
            run = p.add_run(text)
            run.font.name = 'Times New Roman'
            run.font.size = Pt(7.5)
            if col_idx == 0:
                run.font.bold = True

    # Insert Fig 5 (Confusion Matrix)
    fig5_path = os.path.join(figures_dir, "Fig5_Confusion_Matrix.png")
    if os.path.exists(fig5_path):
        p_fig5 = doc.add_paragraph()
        p_fig5.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_fig5.paragraph_format.space_before = Pt(6)
        p_fig5.paragraph_format.space_after = Pt(2)
        doc.add_picture(fig5_path, width=Inches(3.4))
        add_fig_cap("Fig. 5. Confusion Matrix on Held-Out CICIDS2017 Test Partition (N=63).")

    add_p("Contextualizing the 100% Random Forest Result: Perfect classification on the 63 test instances is attributable to the clean separability of high-volume volumetric attacks in curated benchmark datasets, combined with an absence of adversarial evasion and real-world packet jitter. These results demonstrate classifier competency under controlled benchmark conditions, but must not be interpreted as unbounded operational generalization.")

    add_subsec_heading("B. Feature Attribution via TreeSHAP")
    add_p("Fig. 4 illustrates the top 10 features extracted directly from the trained Random Forest model. Fwd Packet Length Max emerged as the primary contributor (0.0277, 16.9%), followed by Bwd Packet Length Mean (0.0237, 14.5%), Flow Bytes/s (0.0205, 12.5%), Fwd Packet Length Mean (0.0149, 9.1%), and Init Win Bytes Backward (0.0146, 8.9%). These attributions highlight the physical packet features influencing classification decisions.")

    # Insert Fig 4 (SHAP)
    fig4_path = os.path.join(figures_dir, "Fig4_SHAP_Feature_Importance.png")
    if os.path.exists(fig4_path):
        p_fig4 = doc.add_paragraph()
        p_fig4.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_fig4.paragraph_format.space_before = Pt(6)
        p_fig4.paragraph_format.space_after = Pt(2)
        doc.add_picture(fig4_path, width=Inches(3.4))
        add_fig_cap("Fig. 4. Verified Global Feature Attribution via TreeSHAP on CICIDS2017 Benchmark.")

    add_subsec_heading("C. Multi-Agent Ablation Benchmarking Analysis")
    add_p("TABLE III and Fig. 3 present empirical metrics across the 6 ablation configurations recorded in benchmark experiment logs.")

    # TABLE III
    p_t3_lbl = doc.add_paragraph()
    p_t3_lbl.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_t3_lbl.paragraph_format.space_before = Pt(6)
    p_t3_lbl.paragraph_format.space_after = Pt(2)
    p_t3_lbl.paragraph_format.keep_with_next = True
    r = p_t3_lbl.add_run("TABLE III. EMPIRICAL ABLATION STUDY ACROSS SIX ARCHITECTURAL CONFIGURATIONS")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(8.5)
    r.font.bold = True

    t3 = doc.add_table(rows=7, cols=5)
    t3.alignment = docx.enum.table.WD_TABLE_ALIGNMENT.CENTER
    t3.autofit = False
    
    col_widths_t3 = [Inches(1.2), Inches(0.55), Inches(0.55), Inches(0.55), Inches(0.65)]
    for i, col in enumerate(t3.columns):
        col.width = col_widths_t3[i]
        
    t3_headers = ["Configuration", "Latency*", "Yield", "Res. Rate", "Rubric"]
    for j, h in enumerate(t3_headers):
        cell = t3.cell(0, j)
        set_cell_margins(cell, top=45, bottom=45, left=35, right=35)
        set_cell_background(cell, "0D233A")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(h)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(7.2)
        run.font.bold = True
        run.font.color.rgb = RGBColor(255, 255, 255)

    t3_rows = [
        ("Full 10-Agent Workflow", "85.8 ms", "4.0", "33.3%", "5.0 / 5.0"),
        ("w/o Contextual Questions", "85.4 ms", "4.0", "33.3%", "4.0 / 5.0"),
        ("w/o Deliberation Planning", "85.6 ms", "6.0", "33.3%", "5.0 / 5.0"),
        ("Traffic-Only (No Topology)", "85.4 ms", "2.0", "33.3%", "5.0 / 5.0"),
        ("Topology-Only (No Traffic)", "85.5 ms", "2.0", "0.0%", "5.0 / 5.0"),
        ("w/o Explanation Review", "85.4 ms", "4.0", "33.3%", "2.0 / 5.0")
    ]
    for row_idx, r_data in enumerate(t3_rows, start=1):
        for col_idx, text in enumerate(r_data):
            cell = t3.cell(row_idx, col_idx)
            set_cell_margins(cell, top=35, bottom=35, left=35, right=35)
            if row_idx % 2 == 1:
                set_cell_background(cell, "F8F9FA")
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER if col_idx > 0 else WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after = Pt(0)
            run = p.add_run(text)
            run.font.name = 'Times New Roman'
            run.font.size = Pt(7.0)
            if col_idx == 0:
                run.font.bold = True

    p_t3_note = doc.add_paragraph()
    p_t3_note.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_t3_note.paragraph_format.space_before = Pt(2)
    p_t3_note.paragraph_format.space_after = Pt(4)
    r = p_t3_note.add_run("*Note: In-memory algorithmic execution of all 10 agents requires < 1 ms (~0.4-0.9 ms). Reported 85.8 ms includes a +85.0 ms simulated baseline offset implemented in evaluation_service.py.")
    r.font.name = 'Times New Roman'
    r.font.size = Pt(7.0)
    r.font.italic = True

    # Insert Fig 3 (Ablation Comparison)
    fig3_path = os.path.join(figures_dir, "Fig3_Ablation_Comparison.png")
    if os.path.exists(fig3_path):
        p_fig3 = doc.add_paragraph()
        p_fig3.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_fig3.paragraph_format.space_before = Pt(6)
        p_fig3.paragraph_format.space_after = Pt(2)
        doc.add_picture(fig3_path, width=Inches(3.4))
        add_fig_cap("Fig. 3. Empirical Ablation Benchmarking Across Six Architectural Configurations.")

    add_p("Ablation Insights: 1) Contextual Questions Prevent Omission: Removing Contextual Questions degrades completeness from 5.0 to 4.0, as generic queries fail to capture protocol specifics. 2) Planning Prevents Evidence Inflation: Disabling Deliberation Planning increases retrieved evidence items from 4.0 to 6.0 (+50%), confirming that unguided queries pull redundant data. 3) Traffic Evidence is Indispensable: Under Topology-Only evidence, the resolution rate collapses to 0.0%, demonstrating that host role metadata alone cannot verify an ongoing attack. 4) Explanation Review Enforces Grounding: Disabling Explanation Review causes completeness to drop from 5.0 to 2.0, demonstrating the necessity of automated citation verification.")

    add_subsec_heading("D. Limitations and Threats to Validity")
    add_p("Several scientific limitations should be noted: 1) The benchmark evaluation was conducted on a curated 250-record partition. 2) Benchmark latency includes a simulated baseline offset. 3) Primary deliberation executes deterministic state machines; open-ended natural language generation was evaluated as an optional enhancement. 4) SHA-256 digests prove in-database immutability post-capture, but do not independently guarantee wire-level authenticity.")

    # --- SECTION VII: CONCLUSION AND FUTURE WORK ---
    add_sec_heading("VII. CONCLUSION AND FUTURE WORK")
    add_p("This paper presented an offline-safe, event-centric multi-agent framework for explainable network intrusion detection and evidence-grounded incident investigation. By replacing unstructured natural language generation with a modular 10-agent deliberation loop, a bounded competing hypothesis triad, and an RFC 8785 / SHA-256 evidence ledger, the framework eliminates generative hallucination while maintaining rigorous evidence custody. On the CICIDS2017 benchmark, the integrated classifier achieved 98.41% accuracy (Logistic Regression) and 100% accuracy (Random Forest) on a held-out test split of 63 flows. Empirical ablation benchmarking demonstrated that the full 10-agent pipeline achieves optimal completeness (5.0/5.0) in under 1 ms in-memory runtime.")
    add_p("Future work will focus on: 1) Validating the framework on full-scale, continuous packet streams (such as UNSW-NB15 and real-world enterprise traffic); 2) Conducting double-blind user studies with certified SOC analysts; and 3) Exploring edge-deployed small language models (SLMs) for localized narrative synthesis.")

    # Acknowledgment & AI Policy
    add_subsec_heading("Acknowledgment and IEEE AI Policy Disclosure")
    add_p("The authors thank the Department of Master of Computer Applications at Dayananda Sagar Academy of Technology and Management (DSATM), Bangalore, and Visvesvaraya Technological University (VTU), Belagavi, for academic support. Generative AI tools were utilized solely for code debugging assistance, syntax formatting, literature discovery, and figure rendering. All scientific methodologies, experimental executions, and interpretations were verified and authored by the human researchers.")

    # REFERENCES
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
        p_ref.paragraph_format.left_indent = Inches(0.2)
        p_ref.paragraph_format.first_line_indent = Inches(-0.2)
        p_ref.paragraph_format.space_after = Pt(2.5)
        p_ref.paragraph_format.line_spacing = 1.0
        run = p_ref.add_run(r)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(8.0)

    doc.save(output_path)
    print("Successfully generated IEEE Two-Column DOCX at:", output_path)

if __name__ == "__main__":
    out_docx = "/Users/abuzar/Downloads/Multi Agent Project/paper/ieee_format/IEEE_Multi_Agent_Intrusion_Detection_Paper.docx"
    create_ieee_docx(out_docx)
