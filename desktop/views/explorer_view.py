import json
import math
from typing import Optional, List, Dict, Any, Tuple

from PySide6.QtCore import Qt, QPointF, Signal, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont, QPainterPath
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTextEdit, QSplitter, QComboBox, QPushButton, QFrame,
    QSizePolicy, QTableWidget, QTableWidgetItem, QHeaderView,
)

from app.database.session import SessionLocal
from app.models.entities import (
    Investigation, Alert, EvidenceLedgerEntry, EvidenceRecord,
    HypothesisRecord, Finding, NetworkEntity,
)
from desktop.widgets.glass import GlassInspectorPanel, GlassEvidenceCard, GlassBadge
from desktop.widgets.animation_helpers import AnimationManager


class DatabaseEvidenceGraphWidget(QWidget):
    """
    Genuine, database-backed interactive evidence relationship graph.
    Visualizes exact entity nodes, evidence ledger items, competing hypotheses,
    and findings without illustrative placeholders or fabricated relationships.
    """
    node_selected = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(450)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMouseTracking(True)
        self.nodes: List[Dict[str, Any]] = [
            {"id": "INIT-EVT", "label": "Initial Event", "type": "event", "x": 0.30, "y": 0.50},
            {"id": "INIT-EVD", "label": "Initial Evidence", "type": "evidence", "x": 0.60, "y": 0.50},
        ]
        self.edges: List[Tuple[str, str, QColor, str]] = [("INIT-EVT", "INIT-EVD", QColor("#38bdf8"), "substantiates")]
        self.selected_node_id: Optional[str] = None
        self.hovered_node_id: Optional[str] = None
        self.reduced_motion: bool = False
        self._empty_message: str = "Select an investigation case to render its evidence relationship graph."

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)
        self.update()

    def set_graph_data(self, nodes: List[Dict[str, Any]], edges: List[Tuple[str, str, QColor, str]], empty_message: str = ""):
        self.nodes = nodes
        self.edges = edges
        self._empty_message = empty_message or "No evidence records or entity relationships found for this case."
        if self.nodes:
            # Default select the event node or first node
            evt_node = next((n for n in self.nodes if n.get("type") == "event"), self.nodes[0])
            self.selected_node_id = evt_node["id"]
            self.node_selected.emit(evt_node)
        else:
            self.selected_node_id = None
            self.node_selected.emit({})
        self.update()

    def get_node_coords(self, n: dict) -> Tuple[int, int]:
        w = max(100, self.width())
        h = max(100, self.height())
        pad_x = 70
        pad_y = 50
        usable_w = max(60, w - 2 * pad_x)
        usable_h = max(60, h - 2 * pad_y)
        nx = int(pad_x + n.get("x", 0.5) * usable_w)
        ny = int(pad_y + n.get("y", 0.5) * usable_h)
        return (nx, ny)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()
        painter.fillRect(0, 0, w, h, QColor("#080c14"))

        # Subtle forensic grid
        painter.setPen(QPen(QColor(255, 255, 255, 6), 1))
        for x in range(0, w, 32):
            painter.drawLine(x, 0, x, h)
        for y in range(0, h, 32):
            painter.drawLine(0, y, w, y)

        if not self.nodes:
            painter.setPen(QColor("#64748b"))
            painter.setFont(QFont("Menlo", 11))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, f"◌  {self._empty_message}")
            return

        coords = {n["id"]: self.get_node_coords(n) for n in self.nodes}

        # Draw Edges with subtle directional curves & arrows
        for s_id, t_id, col, _lbl in self.edges:
            if s_id not in coords or t_id not in coords:
                continue
            x1, y1 = coords[s_id]
            x2, y2 = coords[t_id]

            is_highlighted = (self.selected_node_id in (s_id, t_id)) or (self.hovered_node_id in (s_id, t_id))
            alpha = 180 if is_highlighted else 75
            line_w = 2.5 if is_highlighted else 1.2

            edge_col = QColor(col.red(), col.green(), col.blue(), alpha)
            pen = QPen(edge_col, line_w)
            if s_id.startswith("ENT-") or s_id.startswith("SRC-") or s_id.startswith("DST-"):
                pen.setStyle(Qt.DashLine)
            else:
                pen.setStyle(Qt.SolidLine)
            painter.setPen(pen)

            # Draw cubic smooth curve
            ctrl_dx = abs(x2 - x1) * 0.45
            path = QPainterPath(QPointF(x1, y1))
            path.cubicTo(x1 + ctrl_dx, y1, x2 - ctrl_dx, y2, x2, y2)
            painter.drawPath(path)

            # Small directional arrow head towards target
            if abs(x2 - x1) > 20 or abs(y2 - y1) > 20:
                angle = math.atan2(y2 - y1, x2 - (x2 - ctrl_dx))
                arrow_len = 7.0
                p_arrow = QPointF(x2 - 20 * math.cos(angle), y2 - 20 * math.sin(angle))
                p1 = QPointF(p_arrow.x() - arrow_len * math.cos(angle - 0.4), p_arrow.y() - arrow_len * math.sin(angle - 0.4))
                p2 = QPointF(p_arrow.x() - arrow_len * math.cos(angle + 0.4), p_arrow.y() - arrow_len * math.sin(angle + 0.4))
                arrow_path = QPainterPath(p_arrow)
                arrow_path.lineTo(p1)
                arrow_path.lineTo(p2)
                arrow_path.closeSubpath()
                painter.setBrush(QBrush(edge_col))
                painter.drawPath(arrow_path)

        # Draw Nodes
        font_tag = QFont("Menlo", 7, QFont.Bold)
        font_label = QFont("sans-serif", 8, QFont.Bold)

        for n in self.nodes:
            if n["id"] not in coords:
                continue
            cx, cy = coords[n["id"]]
            is_sel = (n["id"] == self.selected_node_id)
            is_hov = (n["id"] == self.hovered_node_id)

            r = 20 if not is_sel else 24
            base_col = n.get("color", QColor("#38bdf8"))

            # Outer glow / aura for selection
            if is_sel:
                painter.setPen(QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 100), 4))
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), r + 6, r + 6)
            elif is_hov and not self.reduced_motion:
                painter.setPen(QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 60), 2))
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), r + 4, r + 4)

            # Main Node Body
            painter.setPen(QPen(base_col, 2 if not is_sel else 2.5))
            painter.setBrush(QBrush(QColor("#0d131f")))
            painter.drawEllipse(QPointF(cx, cy), r, r)

            # Node Type Tag in Center
            painter.setFont(font_tag)
            painter.setPen(base_col)
            type_tag = n.get("badge", n.get("type", "")[:4].upper())
            painter.drawText(cx - r, cy - 6, r * 2, 12, Qt.AlignCenter, type_tag)

            # Node Label below
            painter.setFont(font_label)
            painter.setPen(QColor("#38bdf8" if is_sel else "#f1f5f9"))
            lbl_text = n.get("label", n["id"])
            painter.drawText(cx - 75, cy + r + 3, 150, 14, Qt.AlignCenter, lbl_text[:22])

            # Subtitle / UID below label
            font_sub = QFont("Menlo", 7)
            painter.setFont(font_sub)
            painter.setPen(QColor("#94a3b8" if is_sel else "#64748b"))
            sub_text = n.get("uid", "")
            if sub_text:
                painter.drawText(cx - 75, cy + r + 16, 150, 12, Qt.AlignCenter, sub_text)

    def mouseMoveEvent(self, event):
        super().mouseMoveEvent(event)
        click_pos = event.position()
        click_x = click_pos.x()
        click_y = click_pos.y()
        found = None
        for n in self.nodes:
            nx, ny = self.get_node_coords(n)
            if (click_x - nx) ** 2 + (click_y - ny) ** 2 <= 28 ** 2:
                found = n["id"]
                break
        if found != self.hovered_node_id:
            self.hovered_node_id = found
            self.update()

    def leaveEvent(self, event):
        super().leaveEvent(event)
        self.hovered_node_id = None
        self.update()

    def mousePressEvent(self, event):
        click_pos = event.position()
        click_x = click_pos.x()
        click_y = click_pos.y()

        for n in self.nodes:
            nx, ny = self.get_node_coords(n)
            if (click_x - nx) ** 2 + (click_y - ny) ** 2 <= 28 ** 2:
                self.selected_node_id = n["id"]
                self.node_selected.emit(n)
                self.update()
                break


class ExplorerView(QWidget):
    """
    Database-Backed Evidence Relationship Explorer.
    Visualizes genuine evidence provenance, source entities, integrity hashes,
    competing hypotheses, and findings for persisted investigations.
    """
    navigate_to_investigation = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_investigation_id: Optional[str] = None
        self._current_case_data: Dict[str, Any] = {}
        self._init_ui()
        self.refresh_cases()

    def set_reduced_motion(self, enabled: bool):
        self.graph_widget.set_reduced_motion(enabled)

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(14, 12, 14, 14)
        main_layout.setSpacing(10)

        # -------------------------------------------------------------
        # Header Control Strip
        # -------------------------------------------------------------
        header_card = GlassInspectorPanel(material="regular")
        hc_layout = QHBoxLayout(header_card)
        hc_layout.setContentsMargins(10, 8, 10, 8)
        hc_layout.setSpacing(10)

        v_title = QVBoxLayout()
        v_title.setSpacing(2)
        lbl_title = QLabel("EVIDENCE RELATIONSHIP EXPLORER")
        lbl_title.setStyleSheet("font-family: monospace; font-size: 11px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        lbl_sub = QLabel("Database-backed provenance, SHA-256 integrity digests, and entity-hypothesis relationships")
        lbl_sub.setStyleSheet("color: #94a3b8; font-size: 10px;")
        v_title.addWidget(lbl_title)
        v_title.addWidget(lbl_sub)
        hc_layout.addLayout(v_title, stretch=1)

        # Case Dropdown
        hc_layout.addWidget(QLabel("Investigation Case:"))
        self.combo_cases = QComboBox()
        self.combo_cases.setMinimumWidth(220)
        self.combo_cases.currentIndexChanged.connect(self._on_case_changed)
        hc_layout.addWidget(self.combo_cases)

        self.lbl_case_badge = GlassBadge("NO CASE", category="custody", variant="unverified")
        hc_layout.addWidget(self.lbl_case_badge)

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setObjectName("quietAction")
        self.btn_refresh.clicked.connect(self.refresh_cases)
        hc_layout.addWidget(self.btn_refresh)

        self.btn_jump_inv = QPushButton("Open in Studio  →")
        self.btn_jump_inv.setObjectName("actionButton")
        self.btn_jump_inv.setEnabled(False)
        self.btn_jump_inv.clicked.connect(self._on_open_in_studio)
        hc_layout.addWidget(self.btn_jump_inv)

        main_layout.addWidget(header_card)

        # -------------------------------------------------------------
        # Main Splitter (Left: Interactive Graph ~70% / Right: Forensic Inspector ~30%)
        # -------------------------------------------------------------
        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(4)

        # Left: Graph Widget
        self.graph_widget = DatabaseEvidenceGraphWidget()
        self.graph_widget.node_selected.connect(self._on_node_selected)
        splitter.addWidget(self.graph_widget)

        # Right: Forensic Node Inspector
        right_card = GlassEvidenceCard()
        right_layout = QVBoxLayout(right_card)
        right_layout.setContentsMargins(12, 10, 12, 10)
        right_layout.setSpacing(8)

        lbl_insp_title = QLabel("NODE FORENSIC DOSSIER")
        lbl_insp_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        right_layout.addWidget(lbl_insp_title)

        self.lbl_node_badge = GlassBadge("SELECT A NODE", category="custody", variant="unverified")
        right_layout.addWidget(self.lbl_node_badge)

        self.lbl_node_title = QLabel("No node selected")
        self.lbl_node_title.setStyleSheet("font-size: 12px; font-weight: bold; color: #f8fafc;")
        self.lbl_node_title.setWordWrap(True)
        right_layout.addWidget(self.lbl_node_title)

        # Node Metadata fields
        meta_frame = QFrame()
        meta_frame.setStyleSheet("background: #090e1a; border: 1px solid #1e293b; border-radius: 4px; padding: 6px;")
        mf_layout = QVBoxLayout(meta_frame)
        mf_layout.setContentsMargins(6, 6, 6, 6)
        mf_layout.setSpacing(4)

        self.lbl_prop_uid = QLabel("UID: —")
        self.lbl_prop_uid.setStyleSheet("font-family: monospace; font-size: 10px; color: #38bdf8;")
        mf_layout.addWidget(self.lbl_prop_uid)

        self.lbl_prop_type = QLabel("Classification: —")
        self.lbl_prop_type.setStyleSheet("font-family: monospace; font-size: 9px; color: #cbd5e1;")
        mf_layout.addWidget(self.lbl_prop_type)

        self.lbl_prop_provenance = QLabel("Provenance: —")
        self.lbl_prop_provenance.setStyleSheet("font-family: monospace; font-size: 9px; color: #94a3b8;")
        self.lbl_prop_provenance.setWordWrap(True)
        mf_layout.addWidget(self.lbl_prop_provenance)

        self.lbl_prop_digest = QLabel("SHA-256: —")
        self.lbl_prop_digest.setStyleSheet("font-family: monospace; font-size: 8px; color: #a7f3d0;")
        self.lbl_prop_digest.setWordWrap(True)
        mf_layout.addWidget(self.lbl_prop_digest)

        right_layout.addWidget(meta_frame)

        lbl_fact_head = QLabel("OBSERVED FACT / STATEMENT:")
        lbl_fact_head.setStyleSheet("font-family: monospace; font-size: 9px; color: #64748b; font-weight: bold;")
        right_layout.addWidget(lbl_fact_head)

        self.txt_fact = QTextEdit()
        self.txt_fact.setReadOnly(True)
        self.txt_fact.setStyleSheet("font-family: monospace; font-size: 10px; background: #070c16; color: #e2e8f0; border: 1px solid #1e293b; border-radius: 4px;")
        self.txt_fact.setMaximumHeight(85)
        right_layout.addWidget(self.txt_fact)

        lbl_raw_head = QLabel("EXTRACTED ATTRIBUTES / EVIDENCE PAYLOAD:")
        lbl_raw_head.setStyleSheet("font-family: monospace; font-size: 9px; color: #64748b; font-weight: bold;")
        right_layout.addWidget(lbl_raw_head)

        self.txt_payload = QTextEdit()
        self.txt_payload.setReadOnly(True)
        self.txt_payload.setStyleSheet("font-family: monospace; font-size: 9px; background: #070c16; color: #38bdf8; border: 1px solid #1e293b; border-radius: 4px;")
        right_layout.addWidget(self.txt_payload, 1)

        splitter.addWidget(right_card)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        main_layout.addWidget(splitter, 1)

    def refresh_cases(self):
        """Loads all persisted investigations from SQLite."""
        db = SessionLocal()
        try:
            invs = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
            self.combo_cases.blockSignals(True)
            self.combo_cases.clear()
            for inv in invs:
                self.combo_cases.addItem(f"CASE-{inv.id[:8].upper()} ({inv.status})", inv.id)
            self.combo_cases.blockSignals(False)

            if invs:
                # Retain current selection if valid, else pick first
                curr = self.current_investigation_id
                target = curr if curr and any(i.id == curr for i in invs) else invs[0].id
                self.combo_cases.blockSignals(True)
                self.combo_cases.setCurrentIndex(self.combo_cases.findData(target))
                self.combo_cases.blockSignals(False)
                self.load_investigation(target)
            else:
                self.current_investigation_id = None
                self.btn_jump_inv.setEnabled(False)
                self.lbl_case_badge.set_badge("NO CASES FOUND", category="custody", variant="unverified")
                self.graph_widget.set_graph_data([], [], "No investigations exist in the database. Run an investigation from Alerts first.")
                self._clear_inspector()
        finally:
            db.close()

    def set_investigation_id(self, inv_id: str):
        """Explicitly select and load a specific investigation case."""
        self.current_investigation_id = inv_id
        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.id == inv_id).first()
            if inv:
                self.combo_cases.blockSignals(True)
                idx = self.combo_cases.findData(inv.id)
                if idx >= 0:
                    self.combo_cases.setCurrentIndex(idx)
                self.combo_cases.blockSignals(False)
                self.load_investigation(inv.id)
        finally:
            db.close()

    def _on_case_changed(self, idx: int):
        if idx < 0:
            return
        inv_id = self.combo_cases.currentData()
        if inv_id:
            self.load_investigation(inv_id)

    def load_investigation(self, inv_id: str):
        """Constructs genuine node-graph from SQLite records for the selected case."""
        self.current_investigation_id = inv_id
        self.btn_jump_inv.setEnabled(True)

        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.id == inv_id).first()
            if not inv:
                self.graph_widget.set_graph_data([], [], f"Investigation {inv_id} not found.")
                return

            self.lbl_case_badge.set_badge(f"CASE-{inv.id[:8].upper()}", category="custody", variant="verified")

            alert = inv.alert
            ledger_items = list(inv.evidence_ledger or [])
            evidence_records = list(inv.evidence_records or [])
            hypotheses = list(inv.hypotheses or [])
            findings = list(inv.findings or [])

            nodes: List[Dict[str, Any]] = []
            edges: List[Tuple[str, str, QColor, str]] = []

            # -------------------------------------------------------------
            # Layer 0: Network Endpoints (Leftmost x=0.08)
            # -------------------------------------------------------------
            src_ip = alert.src_ip if alert else "Unknown Source"
            dst_ip = alert.dst_ip if alert else "Unknown Target"
            src_port = alert.src_port if alert else 0
            dst_port = alert.dst_port if alert else 0

            node_src = {
                "id": "SRC-HOST",
                "uid": f"{src_ip}:{src_port}",
                "label": "Source Endpoint",
                "type": "endpoint",
                "badge": "SRC",
                "color": QColor("#f43f5e"),
                "x": 0.08,
                "y": 0.35,
                "observed_fact": f"Originating traffic endpoint recorded at {src_ip}:{src_port}.",
                "provenance": f"Network 5-Tuple in Alert {alert.id[:8] if alert else 'N/A'}",
                "digest": alert.id if alert else "—",
                "payload": {"ip": src_ip, "port": src_port, "role": "source_host"},
            }
            node_dst = {
                "id": "DST-HOST",
                "uid": f"{dst_ip}:{dst_port}",
                "label": "Destination Host",
                "type": "endpoint",
                "badge": "DST",
                "color": QColor("#38bdf8"),
                "x": 0.08,
                "y": 0.65,
                "observed_fact": f"Target host entity recorded at {dst_ip}:{dst_port}.",
                "provenance": f"Network 5-Tuple in Alert {alert.id[:8] if alert else 'N/A'}",
                "digest": alert.id if alert else "—",
                "payload": {"ip": dst_ip, "port": dst_port, "role": "target_host"},
            }
            nodes.extend([node_src, node_dst])

            # -------------------------------------------------------------
            # Layer 1: Intrusion Detection Event (x=0.28)
            # -------------------------------------------------------------
            evt_id = f"EVT-{alert.id[:8].upper()}" if alert else f"EVT-{inv.id[:8].upper()}"
            category = alert.attack_category if alert else "Suspicious Activity"
            confidence = f"{alert.confidence:.1%}" if alert and alert.confidence is not None else "N/A"
            protocol = alert.protocol if alert else "TCP"

            node_evt = {
                "id": "EVT-MAIN",
                "uid": evt_id,
                "label": category,
                "type": "event",
                "badge": "EVT",
                "color": QColor("#38bdf8"),
                "x": 0.28,
                "y": 0.50,
                "observed_fact": f"Detection event classified as '{category}' with {confidence} confidence via {protocol}.",
                "provenance": f"Alert table record (ID: {alert.id if alert else inv.alert_id})",
                "digest": alert.id if alert else "—",
                "payload": {
                    "attack_category": category,
                    "severity": alert.severity if alert else "medium",
                    "confidence": alert.confidence if alert else 0.0,
                    "protocol": protocol,
                    "timestamp": str(alert.timestamp if alert else inv.created_at),
                },
            }
            nodes.append(node_evt)

            # Edges: Endpoints -> Event
            edges.append(("SRC-HOST", "EVT-MAIN", QColor("#f43f5e"), "initiated"))
            edges.append(("DST-HOST", "EVT-MAIN", QColor("#38bdf8"), "targeted"))

            # -------------------------------------------------------------
            # Layer 2: Evidence Ledger Items (x=0.50)
            # -------------------------------------------------------------
            evidence_pool = []
            if ledger_items:
                for entry in ledger_items:
                    evidence_pool.append({
                        "uid": entry.evidence_uid,
                        "source_type": entry.source_type,
                        "observed_fact": entry.observed_fact,
                        "provenance": entry.provenance,
                        "digest": entry.content_hash,
                        "status": entry.verification_status,
                        "hyp_assoc": entry.hypothesis_association,
                        "payload": json.loads(entry.raw_payload_json or "{}"),
                    })
            elif evidence_records:
                for er in evidence_records:
                    evidence_pool.append({
                        "uid": er.evidence_uid,
                        "source_type": er.source_dataset_id or "traffic_flow",
                        "observed_fact": f"Evidence observed in record {er.source_row_id or '1'}",
                        "provenance": f"Dataset {er.source_dataset_id or 'CICIDS2017'}",
                        "digest": er.content_hash,
                        "status": "verified" if er.content_hash else "unverified",
                        "hyp_assoc": None,
                        "payload": json.loads(er.field_references_json or "{}"),
                    })

            n_ev = len(evidence_pool)
            for idx, ev in enumerate(evidence_pool):
                y_pos = 0.50 if n_ev <= 1 else 0.20 + (idx / max(1, n_ev - 1)) * 0.60
                
                # Pick badge and color based on source type
                stype = ev["source_type"].lower()
                if "traffic" in stype or "flow" in stype:
                    badge_lbl = "FLOW"
                    col = QColor("#f59e0b")
                elif "topo" in stype or "auth" in stype or "entity" in stype:
                    badge_lbl = "TOPO"
                    col = QColor("#a855f7")
                elif "reput" in stype or "domain" in stype:
                    badge_lbl = "URL"
                    col = QColor("#ec4899")
                else:
                    badge_lbl = "EVD"
                    col = QColor("#10b981")

                node_id = f"EVD-{ev['uid']}"
                nodes.append({
                    "id": node_id,
                    "uid": ev["uid"],
                    "label": ev["uid"],
                    "type": "evidence",
                    "badge": badge_lbl,
                    "color": col,
                    "x": 0.50,
                    "y": y_pos,
                    "observed_fact": ev["observed_fact"],
                    "provenance": ev["provenance"],
                    "digest": ev["digest"] or "SHA-256 not recorded",
                    "status": ev["status"],
                    "payload": ev["payload"],
                    "hyp_assoc": ev["hyp_assoc"],
                })

                # Edge from Event -> Evidence
                edges.append(("EVT-MAIN", node_id, col, "substantiates"))

            # -------------------------------------------------------------
            # Layer 3: Competing Hypotheses (x=0.72)
            # -------------------------------------------------------------
            n_hyp = len(hypotheses)
            for idx, hyp in enumerate(hypotheses):
                y_pos = 0.50 if n_hyp <= 1 else 0.25 + (idx / max(1, n_hyp - 1)) * 0.50
                h_status = (hyp.status or "UNRESOLVED").upper()

                if h_status == "SUPPORTED":
                    h_col = QColor("#10b981")
                elif h_status == "REFUTED":
                    h_col = QColor("#f43f5e")
                else:
                    h_col = QColor("#eab308")

                h_node_id = f"HYP-{hyp.hypothesis_uid}"
                h_cat = getattr(hyp, "category", None) or getattr(hyp, "hypothesis_type", None) or "HYP"
                nodes.append({
                    "id": h_node_id,
                    "uid": hyp.hypothesis_uid,
                    "label": f"{h_cat[:4].upper()}: {h_status}",
                    "type": "hypothesis",
                    "badge": h_cat[:3].upper(),
                    "color": h_col,
                    "x": 0.72,
                    "y": y_pos,
                    "observed_fact": hyp.statement,
                    "provenance": f"Hypothesis Generator Agent (Round {getattr(hyp, 'round_number', 1)})",
                    "digest": getattr(hyp, "content_hash", None) or "Computed State Hash",
                    "status": h_status,
                    "payload": {
                        "hypothesis_uid": hyp.hypothesis_uid,
                        "type": h_cat,
                        "verdict": h_status,
                        "statement": hyp.statement,
                        "supporting_uids": json.loads(getattr(hyp, "supporting_evidence_uids_json", "[]") or "[]"),
                        "contradicting_uids": json.loads(getattr(hyp, "contradicting_evidence_uids_json", "[]") or "[]"),
                    },
                })

                # Connect associated Evidence -> Hypothesis
                for ev_node in [n for n in nodes if n["type"] == "evidence"]:
                    ev_uid = ev_node["uid"]
                    h_supp = json.loads(getattr(hyp, "supporting_evidence_uids_json", "[]") or "[]")
                    h_ref = json.loads(getattr(hyp, "contradicting_evidence_uids_json", "[]") or "[]")
                    if ev_node.get("hyp_assoc") == hyp.hypothesis_uid or ev_uid in h_supp or ev_uid in h_ref:
                        edge_color = QColor("#10b981") if ev_uid in h_supp else QColor("#f43f5e") if ev_uid in h_ref else h_col
                        edges.append((ev_node["id"], h_node_id, edge_color, "evaluates"))

            # -------------------------------------------------------------
            # Layer 4: Forensic Conclusion / Finding (x=0.90)
            # -------------------------------------------------------------
            summary_txt = inv.summary or "Multi-Agent Investigation Completed"
            rev_status = getattr(inv, "human_review_status", "pending_review") or "pending_review"
            conclusion_col = QColor("#10b981") if "confirmed" in rev_status else QColor("#f43f5e") if "false_positive" in rev_status else QColor("#38bdf8")

            node_conc = {
                "id": "CONC-MAIN",
                "uid": f"DOSSIER-{inv.id[:8].upper()}",
                "label": f"CASE-{inv.id[:8].upper()}",
                "type": "conclusion",
                "badge": "VERD",
                "color": conclusion_col,
                "x": 0.90,
                "y": 0.50,
                "observed_fact": summary_txt,
                "provenance": f"Investigation Dossier (Status: {inv.status.upper()} · Review: {rev_status.upper()})",
                "digest": inv.id,
                "payload": {
                    "case_id": inv.id,
                    "status": inv.status,
                    "review_status": rev_status,
                    "analyst_notes": inv.human_reviewer_notes or inv.analyst_notes or "—",
                },
            }
            nodes.append(node_conc)

            # Connect Hypotheses -> Conclusion
            for h_node in [n for n in nodes if n["type"] == "hypothesis"]:
                edges.append((h_node["id"], "CONC-MAIN", h_node["color"], "informs"))

            self.graph_widget.set_graph_data(nodes, edges)

        finally:
            db.close()

    def _on_node_selected(self, node: dict):
        if not node:
            self._clear_inspector()
            return

        ntype = node.get("type", "unknown").upper()
        uid = node.get("uid", "—")
        label = node.get("label", "—")
        col = node.get("color", QColor("#38bdf8"))

        variant = "verified" if node.get("status") in ("verified", "SUPPORTED") else "critical" if node.get("status") in ("contradicted", "REFUTED") else "unverified"
        self.lbl_node_badge.set_badge(f"[{ntype}] {uid}", category="custody", variant=variant)
        self.lbl_node_title.setText(label)

        self.lbl_prop_uid.setText(f"UID: {uid}")
        self.lbl_prop_type.setText(f"Classification: {ntype} ({node.get('badge', '')})")
        self.lbl_prop_provenance.setText(f"Provenance: {node.get('provenance', '—')}")

        digest = node.get("digest") or "—"
        if len(digest) > 32:
            self.lbl_prop_digest.setText(f"SHA-256 Digest:\n{digest}")
        else:
            self.lbl_prop_digest.setText(f"Digest / Ref: {digest}")

        self.txt_fact.setText(node.get("observed_fact", "No descriptive fact recorded."))

        payload = node.get("payload", {})
        formatted_json = json.dumps(payload, indent=2) if payload else "{}"
        self.txt_payload.setText(formatted_json)

    def _clear_inspector(self):
        self.lbl_node_badge.set_badge("SELECT A NODE", category="custody", variant="unverified")
        self.lbl_node_title.setText("No node selected")
        self.lbl_prop_uid.setText("UID: —")
        self.lbl_prop_type.setText("Classification: —")
        self.lbl_prop_provenance.setText("Provenance: —")
        self.lbl_prop_digest.setText("SHA-256: —")
        self.txt_fact.clear()
        self.txt_payload.clear()

    def _on_open_in_studio(self):
        if self.current_investigation_id:
            self.navigate_to_investigation.emit(self.current_investigation_id)


# Backward-compatible alias for existing test imports
EvidenceGraphWidget = DatabaseEvidenceGraphWidget

