"""
EVIDENCEOS — Interactive Knowledge Base & Forensic Architecture FAQ.
Provides searchable, categorized technical answers, pipeline diagrams,
and defense cheat-sheets for examiners, analysts, and presentation evaluators.
"""

from typing import List, Dict, Any, Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QScrollArea, QFrame, QSizePolicy, QDialog
)
from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QFont, QColor

from desktop.theme import MATERIALS
from desktop.widgets.glass import GlassInspectorPanel, GlassEvidenceCard, GlassBadge, GlassButton


FAQ_DATABASE: List[Dict[str, Any]] = [
    # -------------------------------------------------------------
    # Category 1: Architecture & Pipeline
    # -------------------------------------------------------------
    {
        "id": "faq_01_mission",
        "category": "Architecture & Pipeline",
        "badge_category": "custody",
        "badge_variant": "verified",
        "question": "What is the core mission and purpose of EVIDENCEOS?",
        "summary": "An autonomous Digital Forensics & ML Intrusion Detection platform converting raw alerts into court-admissible evidence.",
        "answer": (
            "<b>EVIDENCEOS</b> is an autonomous Digital Forensics and Machine Learning Intrusion Detection Platform.<br><br>"
            "Traditional IDSs (such as Snort, Suricata, or Zeek) output massive streams of raw, uncontextualized alert logs "
            "that overwhelm Security Operations Center (SOC) analysts and cannot be directly presented in court.<br><br>"
            "EVIDENCEOS solves this by:<br>"
            "• Ingesting network connection flows (PCAP, Zeek conn.log, CICIDS2017).<br>"
            "• Running leak-free supervised ML models to detect attacks with high confidence.<br>"
            "• Triaging indicators through multi-source threat intelligence (AbuseIPDB, Shannon Entropy DGA, Safe Browsing).<br>"
            "• Evaluating competing forensic hypotheses in an interactive studio to eliminate confirmation bias.<br>"
            "• Stamping every finding with an immutable SHA-256 cryptographic digest under Federal Rules of Evidence 902(13)/(14)."
        ),
        "tags": ["architecture", "mission", "purpose", "forensics", "overview"]
    },
    {
        "id": "faq_02_pipeline_flow",
        "category": "Architecture & Pipeline",
        "badge_category": "custody",
        "badge_variant": "verified",
        "question": "What is the end-to-end data processing pipeline?",
        "summary": "Six-stage flow from raw packets to leak-free ML, threat triage, hypothesis evaluation, and court dossiers.",
        "answer": (
            "The EVIDENCEOS pipeline processes data through <b>6 strictly audited stages</b>:<br><br>"
            "<b>1. Flow Telemetry Ingestion:</b> PCAP captures or Zeek connection logs are parsed into structured flow tuples.<br>"
            "<b>2. Leak-Free Preprocessing:</b> Strict 80/20 train/test split executed <i>before</i> fitting scalers or imputers.<br>"
            "<b>3. Supervised ML Detection:</b> Random Forest and Logistic Regression engines classify flows (Benign, DDoS, DoS Hulk, PortScan).<br>"
            "<b>4. Threat Intelligence Triage:</b> Indicator correlation distinguishes internal LAN assets from external C2 attackers.<br>"
            "<b>5. 3-Hypothesis Forensic Studio:</b> Evidence graph links flows to competing hypotheses (Malicious vs Benign vs Compromised).<br>"
            "<b>6. Cryptographic Custody & Export:</b> Dual-envelope SHA-256 digests seal evidence into STIX 2.1 bundles and PDF dossiers."
        ),
        "tags": ["pipeline", "data flow", "architecture", "ingestion", "lifecycle"]
    },
    {
        "id": "faq_03_datasets",
        "category": "Architecture & Pipeline",
        "badge_category": "custody",
        "badge_variant": "verified",
        "question": "What network datasets does EVIDENCEOS support?",
        "summary": "Supports Zeek connection logs, CICIDS2017 intrusion benchmark, UNSW-NB15, and live PCAP captures.",
        "answer": (
            "EVIDENCEOS includes native parser adapters for industry-standard network formats:<br><br>"
            "• <b>Zeek Connection Logs (conn.log):</b> Tabular network telemetry with TSV and JSON support.<br>"
            "• <b>CICIDS2017 Benchmark:</b> Canadian Institute for Cybersecurity intrusion dataset with genuine attack profiles.<br>"
            "• <b>UNSW-NB15 Flows:</b> Multi-class network telemetry with automated schema reconciliation.<br>"
            "• <b>Raw PCAP Captures:</b> Packet capture stream ingestion via backend packet parsers."
        ),
        "tags": ["datasets", "cicids2017", "zeek", "unsw-nb15", "pcap"]
    },

    # -------------------------------------------------------------
    # Category 2: Threat Intelligence & Scope
    # -------------------------------------------------------------
    {
        "id": "faq_04_threat_intel_purpose",
        "category": "Threat Intelligence & Scope",
        "badge_category": "severity",
        "badge_variant": "medium",
        "question": "What does the Threat Intelligence view actually do?",
        "summary": "Correlates alert indicators against global reputation feeds and network topology to attribute attacker infrastructure.",
        "answer": (
            "When an intrusion alert triggers, an analyst only has raw IP coordinates. The <b>Threat Intelligence</b> workbench:<br><br>"
            "• <b>Attributes Network Scope:</b> Determines if an IP is an internal private asset or a routable public attacker.<br>"
            "• <b>Queries AbuseIPDB:</b> Retrieves confidence scores, report counts, and attack flags (PortScan, Brute Force, Tor node).<br>"
            "• <b>Computes Shannon Entropy:</b> Identifies dynamically generated botnet domains (DGA) used by ransomware.<br>"
            "• <b>Checks Google Safe Browsing:</b> Verifies web URLs against client threat lists for phishing and drive-by malware.<br>"
            "• <b>Binds Findings to Case Ledger:</b> Hashes provider payloads with SHA-256 and attaches them to active investigations."
        ),
        "tags": ["threat intelligence", "ioc", "triage", "abuseipdb", "safe browsing"]
    },
    {
        "id": "faq_05_rfc1918_private_lan",
        "category": "Threat Intelligence & Scope",
        "badge_category": "severity",
        "badge_variant": "low",
        "question": "Why does Threat Intelligence classify 192.168.1.105 as 'RFC 1918 Private LAN'?",
        "summary": "192.168.0.0/16 is a private intranet subnet; public threat feeds do not catalog internal company workstations.",
        "answer": (
            "<b>192.168.1.105</b> belongs to the <code>192.168.0.0/16</code> private network range defined by <b>RFC 1918</b>.<br><br>"
            "Private IP addresses are non-routable across the public internet. External threat blocklists (like AbuseIPDB or Google Safe Browsing) "
            "track external hostile servers and do <i>not</i> catalog local company workstations.<br><br>"
            "By classifying it as <b>RFC 1918 INTERNAL LAN</b>, EVIDENCEOS informs the forensic investigator that:<br>"
            "1. Absence of an external threat match is completely normal for internal private addresses.<br>"
            "2. This host is an internal asset that may have been compromised or targeted.<br>"
            "3. Investigation must focus on internal lateral movement and network flow telemetry in the Investigation Studio."
        ),
        "tags": ["rfc1918", "private ip", "internal lan", "192.168", "threat intelligence"]
    },
    {
        "id": "faq_06_shannon_entropy_dga",
        "category": "Threat Intelligence & Scope",
        "badge_category": "severity",
        "badge_variant": "critical",
        "question": "How does Shannon Entropy detect Command & Control (C2) domains?",
        "summary": "Measures lexical randomness in domain names to flag Domain Generation Algorithms (DGA) used by malware.",
        "answer": (
            "Malware and ransomware families use <b>Domain Generation Algorithms (DGA)</b> to generate hundreds of pseudo-random "
            "domains every day (e.g. <code>x79qzm-badnode.biz</code>) to evade static firewall blacklists.<br><br>"
            "EVIDENCEOS calculates the <b>Shannon Information Entropy</b> of the domain name:<br>"
            "<code>H = -∑ p(x) · log₂(p(x))</code><br><br>"
            "• <b>Normal Human Domains:</b> Exhibit low entropy (~2.2 to 3.0 bits/char) and balanced vowel ratios (~35-45%).<br>"
            "• <b>Malware DGA C2s:</b> Exhibit high entropy (&gt;3.65 bits/char) and low vowel ratios (&lt;15%), revealing algorithmic randomness.<br><br>"
            "This enables EVIDENCEOS to flag zero-day botnet C2 servers <i>before</i> they are indexed on any public threat feed."
        ),
        "tags": ["entropy", "dga", "c2", "shannon", "botnet", "malware"]
    },

    # -------------------------------------------------------------
    # Category 3: Machine Learning & SHAP
    # -------------------------------------------------------------
    {
        "id": "faq_07_zero_data_leakage",
        "category": "Machine Learning & SHAP",
        "badge_category": "ai",
        "badge_variant": "ai",
        "question": "How does EVIDENCEOS guarantee 'Zero Data Leakage' in ML training?",
        "summary": "Strict 80/20 train/test split executed before fitting scalers or imputers, preventing test distribution leaks.",
        "answer": (
            "<b>Data Leakage</b> is the number one cause of invalid, overly optimistic machine learning models in academic research.<br><br>"
            "It occurs when test set distribution parameters (such as mean and variance during normalization) leak into the training phase.<br><br>"
            "EVIDENCEOS enforces a <b>strict leak-free protocol</b>:<br>"
            "1. The dataset split (80% Train / 20% Test) is executed <i>strictly before</i> any feature preprocessing.<br>"
            "2. Preprocessing transformers (<code>StandardScaler</code>, <code>SimpleImputer</code>) are fitted <b>exclusively on the training split</b>.<br>"
            "3. The held-out test split is transformed using the frozen training parameters, ensuring zero future information leaks.<br>"
            "4. Automated tests (<code>test_models_view.py</code>) verify zero overlap between train and test distributions."
        ),
        "tags": ["data leakage", "machine learning", "training", "preprocessing", "cross-validation"]
    },
    {
        "id": "faq_08_shap_explainability",
        "category": "Machine Learning & SHAP",
        "badge_category": "ai",
        "badge_variant": "ai",
        "question": "Why use TreeSHAP values instead of standard feature importance?",
        "summary": "TreeSHAP calculates exact cooperative game-theoretic contributions for individual alerts, proving causation in court.",
        "answer": (
            "Standard model feature importance (like Random Forest Gini impurity) only provides a <b>global average</b> across the whole dataset. "
            "It cannot explain why a <i>specific individual alert</i> was flagged as malicious.<br><br>"
            "EVIDENCEOS integrates <b>TreeSHAP (Shapley Additive exPlanations)</b>, based on Nobel-prize-winning cooperative game theory:<br>"
            "• <b>Local Attribution:</b> Quantifies the exact percentage contribution of each feature to a specific prediction.<br>"
            "• <b>Court Admissibility:</b> An expert witness can testify: <i>'This flow was classified as DoS Hulk specifically because "
            "Backward Packet Length Mean contributed +42% and ACK Flag Count contributed +28% to the anomaly score.'</i><br>"
            "• <b>Directional Sign:</b> Shows whether a feature pushed the decision toward Malicious (red) or Benign (blue)."
        ),
        "tags": ["shap", "explainability", "treeshap", "attribution", "xai"]
    },
    {
        "id": "faq_09_counterfactuals",
        "category": "Machine Learning & SHAP",
        "badge_category": "ai",
        "badge_variant": "ai",
        "question": "What are Counterfactual Explanations and how do they work?",
        "summary": "Identifies the minimum perturbation required to flip a classification from Malicious to Benign.",
        "answer": (
            "A <b>Counterfactual Explanation</b> answers the critical forensic question: "
            "<i>'What is the smallest change in network traffic that would have caused the model to classify this flow as Benign?'</i><br><br>"
            "EVIDENCEOS analyzes the decision boundary and calculates the minimum perturbation vector:<br>"
            "• Example: <i>'If Flow Duration had been 14ms longer and SYN Flag Count were 0, this flow would have been classified as Benign Normal Flow.'</i><br><br>"
            "This provides analysts with concrete proof of whether the classification threshold is robust or overly sensitive."
        ),
        "tags": ["counterfactual", "perturbation", "explainability", "boundary"]
    },

    # -------------------------------------------------------------
    # Category 4: Legal Forensics & Standards
    # -------------------------------------------------------------
    {
        "id": "faq_10_fre_902_custody",
        "category": "Legal Forensics & Standards",
        "badge_category": "custody",
        "badge_variant": "verified",
        "question": "How does EVIDENCEOS comply with Federal Rules of Evidence (FRE) 902(13) and 902(14)?",
        "summary": "Dual-envelope SHA-256 cryptographic digests guarantee self-authenticating digital records resistant to tampering.",
        "answer": (
            "Under US Federal Rules of Evidence (and international equivalents like ISO/IEC 27037):<br>"
            "• <b>FRE 902(13):</b> Certified Records Generated by an Electronic Process or System.<br>"
            "• <b>FRE 902(14):</b> Certified Data Copied from an Electronic Device, Storage Medium, or File.<br><br>"
            "EVIDENCEOS enforces compliance through an <b>Immutable Cryptographic Chain of Custody</b>:<br>"
            "1. <b>Local Audit Envelope Digest:</b> An immutable SHA-256 hash sealing the local database record and timestamps.<br>"
            "2. <b>Provider Payload Digest:</b> An independent SHA-256 hash sealing raw API responses directly from external providers.<br>"
            "3. <b>Append-Only Case Ledger:</b> Findings cannot be retroactively modified or deleted without invalidating the cryptographic seal."
        ),
        "tags": ["fre 902", "evidence", "legal", "chain of custody", "sha-256", "court"]
    },
    {
        "id": "faq_11_three_hypothesis_engine",
        "category": "Legal Forensics & Standards",
        "badge_category": "hypothesis",
        "badge_variant": "supported",
        "question": "What is the 3-Hypothesis Engine in the Investigation Studio?",
        "summary": "Concurrently evaluates Malicious, Benign, and Compromised hypotheses to eliminate investigator confirmation bias.",
        "answer": (
            "Forensic science principles mandate that investigators avoid <b>confirmation bias</b> (assuming guilt from the outset).<br><br>"
            "EVIDENCEOS evaluates <b>three competing hypotheses concurrently</b> for every incident:<br>"
            "• <b>H₁ (Malicious Attack):</b> External hostile intrusion (DDoS, Brute Force, Exploitation).<br>"
            "• <b>H₂ (Benign Anomaly):</b> Normal operational burst, misconfigured server, or legitimate automated scanner.<br>"
            "• <b>H₃ (Compromised Insider):</b> Legitimate enterprise host credentials hijacked for lateral network reconnaissance.<br><br>"
            "The Evidence Explorer graph tracks evidence supporting or refuting each hypothesis until a final court-admissible dossier is certified."
        ),
        "tags": ["hypotheses", "investigation", "confirmation bias", "h1", "h2", "h3"]
    },
    {
        "id": "faq_12_stix_mitre_export",
        "category": "Legal Forensics & Standards",
        "badge_category": "custody",
        "badge_variant": "verified",
        "question": "How are investigations exported for law enforcement, CERT, and SIEMs?",
        "summary": "Exports structured STIX 2.1 JSON bundles, MITRE ATT&CK technique mappings, and formal court dossiers.",
        "answer": (
            "EVIDENCEOS provides multi-format forensic reporting:<br><br>"
            "• <b>STIX 2.1 JSON Bundles:</b> OASIS international standard cybersecurity intelligence bundles compatible with Splunk, MISP, and Sentinel.<br>"
            "• <b>MITRE ATT&CK TTP Alignment:</b> Automatically maps observed telemetry to techniques (e.g. T1046 Network Service Discovery, T1498 DoS).<br>"
            "• <b>Court-Admissible PDF & Markdown Dossiers:</b> Executive summaries, evidence relationship graphs, cryptographic hash custody seals, and investigator attestations."
        ),
        "tags": ["stix 2.1", "mitre attack", "export", "reports", "cert", "siem"]
    },
]


class FAQCard(QFrame):
    """
    Expandable Liquid Glass card presenting a single forensic FAQ question and detailed answer.
    """
    def __init__(self, item: Dict[str, Any], parent=None):
        super().__init__(parent)
        self.item = item
        self._expanded = False
        self._init_ui()

    def _init_ui(self):
        self.setStyleSheet(f"""
            FAQCard {{
                background-color: {MATERIALS.subsurface};
                border: 1px solid {MATERIALS.edge_border};
                border-radius: 6px;
            }}
            FAQCard:hover {{
                border-color: {MATERIALS.accent};
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(6)

        # Header Row (Clickable)
        header_row = QHBoxLayout()
        header_row.setSpacing(8)

        # Category Badge
        cat_badge = GlassBadge(
            self.item.get("category", "General"),
            category=self.item.get("badge_category", "custody"),
            variant=self.item.get("badge_variant", "verified")
        )
        cat_badge.setFixedHeight(22)
        header_row.addWidget(cat_badge)

        # Question Title
        self.lbl_question = QLabel(self.item.get("question", ""))
        self.lbl_question.setStyleSheet("color: #f8fafc; font-size: 12px; font-weight: bold; letter-spacing: 0.3px;")
        self.lbl_question.setWordWrap(True)
        header_row.addWidget(self.lbl_question, stretch=1)

        # Toggle Button
        self.btn_toggle = QPushButton("▼")
        self.btn_toggle.setFixedSize(24, 24)
        self.btn_toggle.setStyleSheet("""
            QPushButton {
                background: #16202e;
                color: #38bdf8;
                border: 1px solid #22344c;
                border-radius: 4px;
                font-weight: bold;
                font-size: 11px;
            }
            QPushButton:hover {
                background: #0284c7;
                color: #ffffff;
            }
        """)
        self.btn_toggle.clicked.connect(self.toggle_expanded)
        header_row.addWidget(self.btn_toggle)
        layout.addLayout(header_row)

        # Summary Line (Always visible)
        self.lbl_summary = QLabel(self.item.get("summary", ""))
        self.lbl_summary.setStyleSheet("color: #94a3b8; font-size: 11px; padding-left: 2px;")
        self.lbl_summary.setWordWrap(True)
        layout.addWidget(self.lbl_summary)

        # Detailed Answer Box (Expandable)
        self.answer_box = QFrame()
        self.answer_box.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 10px 12px; margin-top: 4px;")
        ans_layout = QVBoxLayout(self.answer_box)
        ans_layout.setContentsMargins(8, 8, 8, 8)

        self.lbl_answer = QLabel(self.item.get("answer", ""))
        self.lbl_answer.setStyleSheet("color: #e2e8f0; font-size: 11px; line-height: 1.5;")
        self.lbl_answer.setWordWrap(True)
        self.lbl_answer.setTextFormat(Qt.RichText)
        ans_layout.addWidget(self.lbl_answer)

        self.answer_box.setVisible(False)
        layout.addWidget(self.answer_box)

    def toggle_expanded(self):
        self._expanded = not self._expanded
        self.answer_box.setVisible(self._expanded)
        self.btn_toggle.setText("▲" if self._expanded else "▼")

    def set_expanded(self, expanded: bool):
        self._expanded = expanded
        self.answer_box.setVisible(expanded)
        self.btn_toggle.setText("▲" if expanded else "▼")

    def matches_query(self, query: str, category_filter: Optional[str] = None) -> bool:
        if category_filter and category_filter != "All Topics":
            if self.item.get("category") != category_filter:
                return False

        if not query:
            return True

        q = query.lower().strip()
        search_blob = (
            self.item.get("question", "") + " " +
            self.item.get("summary", "") + " " +
            self.item.get("answer", "") + " " +
            " ".join(self.item.get("tags", []))
        ).lower()
        return q in search_blob


class FAQView(QWidget):
    """
    EVIDENCEOS — Forensic Knowledge Base & Architecture FAQ Workbench.
    Provides searchable technical answers, pipeline references, and FRE 902 defense documentation.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.faq_cards: List[FAQCard] = []
        self._current_category = "All Topics"
        self._init_ui()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(14, 12, 14, 12)
        main_layout.setSpacing(10)

        # -------------------------------------------------------------
        # 1. Header Card (Liquid Glass)
        # -------------------------------------------------------------
        header_card = GlassInspectorPanel(material="regular")
        hc_layout = QVBoxLayout(header_card)
        hc_layout.setContentsMargins(12, 10, 12, 10)
        hc_layout.setSpacing(6)

        top_h = QHBoxLayout()
        v_title = QVBoxLayout()
        v_title.setSpacing(2)

        lbl_title = QLabel("FORENSIC KNOWLEDGE BASE & SYSTEM FAQ")
        lbl_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        lbl_desc = QLabel("Interactive Architecture Guide · ML Pipeline Semantics · Legal Evidence Custody · Presentation Cheat-Sheet")
        lbl_desc.setStyleSheet("color: #8492a6; font-size: 11px;")
        v_title.addWidget(lbl_title)
        v_title.addWidget(lbl_desc)
        top_h.addLayout(v_title, stretch=1)

        badge_fre = GlassBadge("FRE 902(13)/(14) CERTIFIED", category="custody", variant="verified")
        badge_fre.setFixedHeight(24)
        top_h.addWidget(badge_fre)

        badge_xai = GlassBadge("TreeSHAP EXPLAINABLE", category="ai", variant="ai")
        badge_xai.setFixedHeight(24)
        top_h.addWidget(badge_xai)

        hc_layout.addLayout(top_h)
        main_layout.addWidget(header_card)

        # -------------------------------------------------------------
        # 2. Search & Category Filter Toolbar
        # -------------------------------------------------------------
        filter_card = GlassEvidenceCard()
        fc_layout = QVBoxLayout(filter_card)
        fc_layout.setContentsMargins(10, 8, 10, 8)
        fc_layout.setSpacing(6)

        search_row = QHBoxLayout()
        search_row.setSpacing(8)

        lbl_search_icon = QLabel("🔍")
        lbl_search_icon.setStyleSheet("font-size: 12px; color: #38bdf8;")
        search_row.addWidget(lbl_search_icon)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Search FAQ by keyword (e.g. data leakage, RFC 1918, SHAP, C2 entropy, FRE 902, hypothesis)...")
        self.txt_search.setStyleSheet("""
            QLineEdit {
                background: #090e15;
                color: #f8fafc;
                border: 1px solid #1e293b;
                border-radius: 4px;
                padding: 6px 10px;
                font-size: 11px;
            }
            QLineEdit:focus {
                border-color: #38bdf8;
            }
        """)
        self.txt_search.textChanged.connect(self._on_filter_changed)
        search_row.addWidget(self.txt_search, stretch=1)

        btn_expand_all = QPushButton("Expand All")
        btn_expand_all.setStyleSheet("padding: 5px 12px; font-size: 10px; background: #16202e; color: #38bdf8; border: 1px solid #22344c; border-radius: 4px;")
        btn_expand_all.clicked.connect(self._expand_all)
        search_row.addWidget(btn_expand_all)

        btn_collapse_all = QPushButton("Collapse All")
        btn_collapse_all.setStyleSheet("padding: 5px 12px; font-size: 10px; background: #16202e; color: #94a3b8; border: 1px solid #22344c; border-radius: 4px;")
        btn_collapse_all.clicked.connect(self._collapse_all)
        search_row.addWidget(btn_collapse_all)

        fc_layout.addLayout(search_row)

        # Category Filter Pills
        cat_row = QHBoxLayout()
        cat_row.setSpacing(6)
        lbl_cat_label = QLabel("Categories:")
        lbl_cat_label.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        cat_row.addWidget(lbl_cat_label)

        self.cat_buttons: Dict[str, QPushButton] = {}
        categories = [
            "All Topics",
            "Architecture & Pipeline",
            "Threat Intelligence & Scope",
            "Machine Learning & SHAP",
            "Legal Forensics & Standards"
        ]
        for cat in categories:
            btn = QPushButton(cat)
            btn.setCheckable(True)
            if cat == "All Topics":
                btn.setChecked(True)
            btn.setStyleSheet("""
                QPushButton {
                    padding: 3px 10px;
                    font-size: 10px;
                    background: #0d141e;
                    color: #94a3b8;
                    border: 1px solid #1e293b;
                    border-radius: 3px;
                }
                QPushButton:checked {
                    background: #0284c7;
                    color: #ffffff;
                    border-color: #38bdf8;
                    font-weight: bold;
                }
                QPushButton:hover:!checked {
                    background: #16202e;
                    color: #e2e8f0;
                }
            """)
            btn.clicked.connect(lambda checked, c=cat: self._on_category_selected(c))
            cat_row.addWidget(btn)
            self.cat_buttons[cat] = btn

        cat_row.addStretch(1)
        fc_layout.addLayout(cat_row)
        main_layout.addWidget(filter_card)

        # -------------------------------------------------------------
        # 3. Scrollable List of FAQ Cards
        # -------------------------------------------------------------
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setStyleSheet("background: transparent; border: none;")

        self.cards_container = QWidget()
        self.cards_layout = QVBoxLayout(self.cards_container)
        self.cards_layout.setContentsMargins(0, 0, 4, 0)
        self.cards_layout.setSpacing(8)

        for item in FAQ_DATABASE:
            card = FAQCard(item, self)
            self.faq_cards.append(card)
            self.cards_layout.addWidget(card)

        self.lbl_no_results = QLabel("No questions match your current search query.")
        self.lbl_no_results.setAlignment(Qt.AlignCenter)
        self.lbl_no_results.setStyleSheet("color: #64748b; font-size: 12px; font-style: italic; padding: 30px;")
        self.lbl_no_results.setVisible(False)
        self.cards_layout.addWidget(self.lbl_no_results)

        self.cards_layout.addStretch(1)
        scroll.setWidget(self.cards_container)
        main_layout.addWidget(scroll, 1)

    def _on_category_selected(self, cat: str):
        self._current_category = cat
        for c, btn in self.cat_buttons.items():
            btn.setChecked(c == cat)
        self._on_filter_changed()

    def _on_filter_changed(self):
        query = self.txt_search.text().strip()
        visible_count = 0
        for card in self.faq_cards:
            matches = card.matches_query(query, self._current_category)
            card.setVisible(matches)
            if matches:
                visible_count += 1
                if query:
                    card.set_expanded(True)

        self.lbl_no_results.setVisible(visible_count == 0)

    def _expand_all(self):
        for card in self.faq_cards:
            if card.isVisible():
                card.set_expanded(True)

    def _collapse_all(self):
        for card in self.faq_cards:
            card.set_expanded(False)


class FAQDialog(QDialog):
    """
    Sleek, high-resolution dialog providing instant access to the Forensic Knowledge Base & FAQ.
    Can be opened from anywhere in the application via the header '? Help & FAQ' button.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("EVIDENCEOS — Forensic Knowledge Base & Architecture FAQ")
        self.resize(1060, 720)
        self.setMinimumSize(850, 550)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {MATERIALS.background};
                color: {MATERIALS.text_primary};
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        self.faq_view = FAQView(self)
        layout.addWidget(self.faq_view, 1)

        bottom_bar = QHBoxLayout()
        bottom_bar.addStretch(1)

        btn_close = QPushButton("Close")
        btn_close.setStyleSheet("""
            QPushButton {
                background: #16202e;
                color: #f8fafc;
                border: 1px solid #22344c;
                border-radius: 4px;
                padding: 6px 20px;
                font-size: 11px;
                font-weight: bold;
            }
            QPushButton:hover {
                background: #0284c7;
            }
        """)
        btn_close.clicked.connect(self.accept)
        bottom_bar.addWidget(btn_close)
        layout.addLayout(bottom_bar)

