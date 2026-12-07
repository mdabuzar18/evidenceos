import json
import math
from typing import Optional, List, Dict, Any, Tuple

from PySide6.QtCore import Qt, QPointF, Signal, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont, QPainterPath
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTextEdit, QSplitter, QComboBox, QPushButton, QFrame,
    QSizePolicy, QToolTip,
)

from app.database.session import SessionLocal
from app.models.entities import (
    Investigation, Alert, EvidenceLedgerEntry, EvidenceRecord,
    HypothesisRecord, Finding, NetworkEntity,
)
from desktop.theme import MATERIALS
from desktop.widgets.glass import GlassInspectorPanel, GlassEvidenceCard, GlassBadge
from desktop.widgets.animation_helpers import AnimationManager


class DatabaseEvidenceGraphWidget(QWidget):
    """
    Genuine, database-backed interactive evidence relationship graph.
    Visualizes exact entity nodes, categorized evidence ledger items,
    competing hypotheses, and case verdicts in a clean, non-cluttered multi-lane layout.
    """
    node_selected = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(480)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMouseTracking(True)
        self.raw_nodes: List[Dict[str, Any]] = [
            {"id": "INIT-EVT", "label": "Initial Event", "type": "event", "x": 0.22, "y": 0.50},
            {"id": "INIT-EVD", "label": "Initial Evidence", "type": "evidence", "x": 0.40, "y": 0.50},
        ]
        self.raw_edges: List[Tuple[str, str, QColor, str]] = [("INIT-EVT", "INIT-EVD", QColor("#38bdf8"), "substantiates")]
        self.nodes: List[Dict[str, Any]] = list(self.raw_nodes)
        self.edges: List[Tuple[str, str, QColor, str]] = list(self.raw_edges)
        self.selected_node_id: Optional[str] = None
        self.hovered_node_id: Optional[str] = None
        self.reduced_motion: bool = False
        self._empty_message: str = "Select an investigation case to render its evidence relationship graph."
        self.active_filter: str = "ALL"
        self.focus_mode: bool = True  # Dim unselected edges to avoid spaghetti tangle

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)
        self.update()

    def set_filter(self, filter_key: str):
        self.active_filter = filter_key
        self._apply_filter()

    def toggle_focus_mode(self):
        self.focus_mode = not self.focus_mode
        self.update()

    def _apply_filter(self):
        if self.active_filter == "ALL":
            self.nodes = list(self.raw_nodes)
            self.edges = list(self.raw_edges)
        elif self.active_filter == "FLOW":
            allowed = {n["id"] for n in self.raw_nodes if n.get("type") != "evidence" or n.get("category_group") == "flow"}
            self.nodes = [n for n in self.raw_nodes if n["id"] in allowed]
            self.edges = [(s, t, c, l) for s, t, c, l in self.raw_edges if s in allowed and t in allowed]
        elif self.active_filter == "TOPO":
            allowed = {n["id"] for n in self.raw_nodes if n.get("type") != "evidence" or n.get("category_group") == "topo"}
            self.nodes = [n for n in self.raw_nodes if n["id"] in allowed]
            self.edges = [(s, t, c, l) for s, t, c, l in self.raw_edges if s in allowed and t in allowed]
        elif self.active_filter == "LATEST":
            # Keep only latest round evidence (or max round)
            max_r = max([n.get("round", 1) for n in self.raw_nodes if n.get("type") == "evidence"] or [1])
            allowed = {n["id"] for n in self.raw_nodes if n.get("type") != "evidence" or n.get("round", 1) == max_r}
            self.nodes = [n for n in self.raw_nodes if n["id"] in allowed]
            self.edges = [(s, t, c, l) for s, t, c, l in self.raw_edges if s in allowed and t in allowed]
        elif self.active_filter == "PATH":
            # Active path focus: only nodes linked to selected node
            if self.selected_node_id:
                connected = {self.selected_node_id}
                for s, t, _, _ in self.raw_edges:
                    if s == self.selected_node_id:
                        connected.add(t)
                    if t == self.selected_node_id:
                        connected.add(s)
                # Always retain structural anchors
                for n in self.raw_nodes:
                    if n.get("type") in ("event", "conclusion"):
                        connected.add(n["id"])
                self.nodes = [n for n in self.raw_nodes if n["id"] in connected]
                self.edges = [(s, t, c, l) for s, t, c, l in self.raw_edges if s in connected and t in connected]
            else:
                self.nodes = list(self.raw_nodes)
                self.edges = list(self.raw_edges)

        # Ensure selected node remains valid
        if self.nodes and self.selected_node_id not in {n["id"] for n in self.nodes}:
            self.selected_node_id = self.nodes[0]["id"]
            self.node_selected.emit(self.nodes[0])
        self.update()

    def set_graph_data(self, nodes: List[Dict[str, Any]], edges: List[Tuple[str, str, QColor, str]], empty_message: str = ""):
        self.raw_nodes = nodes
        self.raw_edges = edges
        self._empty_message = empty_message or "No evidence records or entity relationships found for this case."
        self._apply_filter()

        if self.nodes:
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
        pad_x = 55
        pad_top = 45
        pad_bottom = 35
        usable_w = max(60, w - 2 * pad_x)
        usable_h = max(60, h - pad_top - pad_bottom)
        nx = int(pad_x + n.get("x", 0.5) * usable_w)
        ny = int(pad_top + n.get("y", 0.5) * usable_h)
        return (nx, ny)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.TextAntialiasing)

        w = self.width()
        h = self.height()
        from desktop.theme import MATERIALS
        from desktop.widgets.glass import GlisseMaterial
        is_light = GlisseMaterial.is_light_mode

        painter.fillRect(0, 0, w, h, QColor(MATERIALS.canvas if is_light else "#080c14"))

        # Subtle forensic grid
        painter.setPen(QPen(QColor(0, 0, 0, 10) if is_light else QColor(255, 255, 255, 5), 1))
        for x in range(0, w, 32):
            painter.drawLine(x, 0, x, h)
        for y in range(0, h, 32):
            painter.drawLine(0, y, w, y)

        if not self.nodes:
            painter.setPen(QColor(MATERIALS.text_tertiary if is_light else "#64748b"))
            painter.setFont(QFont("Menlo", 11))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, f"◌  {self._empty_message}")
            return

        coords = {n["id"]: self.get_node_coords(n) for n in self.nodes}

        # -------------------------------------------------------------
        # Draw Stage Header Pills & Subtle Vertical Lane Guides
        # -------------------------------------------------------------
        pad_x = 55
        usable_w = max(60, w - 2 * pad_x)
        stages = [
            (0.08, "ENDPOINTS", QColor(MATERIALS.text_secondary if is_light else "#64748b")),
            (0.22, "DETECTION EVENT", QColor(MATERIALS.accent)),
            (0.48, "CORROBORATING EVIDENCE", QColor(MATERIALS.hypothesis_unresolved)),
            (0.74, "COMPETING HYPOTHESES", QColor(MATERIALS.hypothesis_supported)),
            (0.92, "CASE VERDICT", QColor(MATERIALS.accent)),
        ]

        font_stage = QFont("Menlo", 8, QFont.Bold)
        painter.setFont(font_stage)

        for norm_x, s_title, col in stages:
            sx = int(pad_x + norm_x * usable_w)
            # Subtle dotted vertical guide
            pen_guide = QPen(QColor(col.red(), col.green(), col.blue(), 25 if is_light else 18), 1, Qt.DashLine)
            painter.setPen(pen_guide)
            painter.drawLine(sx, 36, sx, h - 20)

            # Stage pill banner at top
            tw = max(80, len(s_title) * 7 + 16)
            bx = sx - tw // 2
            pill_rect = QRectF(bx, 9, tw, 20)
            painter.setPen(QPen(QColor(col.red(), col.green(), col.blue(), 120 if is_light else 60), 1))
            painter.setBrush(QBrush(QColor("#ffffff" if is_light else "#0d1526")))
            painter.drawRoundedRect(pill_rect, 4, 4)

            painter.setPen(QColor(col.red(), col.green(), col.blue(), 230))
            painter.drawText(pill_rect, Qt.AlignCenter, s_title)

        # -------------------------------------------------------------
        # Draw Edges with Clean Cubic Curves & Dynamic Focus
        # -------------------------------------------------------------
        active_id = self.hovered_node_id or self.selected_node_id

        # Determine connected nodes to active node for chain lighting
        active_chain = set()
        if active_id:
            active_chain.add(active_id)
            for s_id, t_id, _, _ in self.edges:
                if s_id == active_id:
                    active_chain.add(t_id)
                elif t_id == active_id:
                    active_chain.add(s_id)

        # First pass: draw unselected/ambient edges softly (avoids spaghetti clutter)
        # Second pass: draw active highlighted edges with glow
        sorted_edges = sorted(
            self.edges,
            key=lambda e: 1 if (active_id and (e[0] in active_chain or e[1] in active_chain)) else 0
        )

        for s_id, t_id, col, _lbl in sorted_edges:
            if s_id not in coords or t_id not in coords:
                continue
            x1, y1 = coords[s_id]
            x2, y2 = coords[t_id]

            is_direct = (active_id in (s_id, t_id))
            is_chain = (s_id in active_chain and t_id in active_chain)
            is_highlighted = is_direct or is_chain

            if is_highlighted:
                if active_id == "EVT-MAIN":
                    # When root event is active on initial load, keep ambient lines crisp & thin without ribbon flood
                    alpha = 65 if is_direct else 40
                    line_w = 1.0
                else:
                    # Direct active path is crisp and clear
                    alpha = 200 if is_direct else 140
                    line_w = 1.6 if is_direct else 1.2
            else:
                # Ambient edges are whisper-thin hairlines so canvas remains pristine
                alpha = 18 if (self.focus_mode and active_id) else 28
                line_w = 0.8

            edge_col = QColor(col.red(), col.green(), col.blue(), alpha)
            pen = QPen(edge_col, line_w)
            if s_id.startswith("SRC-") or s_id.startswith("DST-"):
                pen.setStyle(Qt.DashLine)
            else:
                pen.setStyle(Qt.SolidLine)

            # Draw cubic smooth curve with balanced horizontal tangent
            ctrl_dx = max(16.0, abs(x2 - x1) * 0.42)
            path = QPainterPath(QPointF(x1, y1))
            path.cubicTo(x1 + ctrl_dx, y1, x2 - ctrl_dx, y2, x2, y2)

            # Subtle soft glow for highlighted active lines (only on individual nodes, not when EVT-MAIN floods)
            if is_highlighted and not (active_id == "EVT-MAIN"):
                glow_pen = QPen(QColor(col.red(), col.green(), col.blue(), 30), line_w + 1.5)
                painter.setPen(glow_pen)
                painter.drawPath(path)

            painter.setPen(pen)
            painter.drawPath(path)

            # Directional arrow head on active or non-dense lines
            if (is_highlighted or not self.focus_mode) and (abs(x2 - x1) > 20 or abs(y2 - y1) > 20):
                angle = math.atan2(y2 - y1, x2 - (x2 - ctrl_dx))
                arrow_len = 5.5 if is_highlighted else 4.0
                p_arrow = QPointF(x2 - 16 * math.cos(angle), y2 - 16 * math.sin(angle))
                p1 = QPointF(p_arrow.x() - arrow_len * math.cos(angle - 0.4), p_arrow.y() - arrow_len * math.sin(angle - 0.4))
                p2 = QPointF(p_arrow.x() - arrow_len * math.cos(angle + 0.4), p_arrow.y() - arrow_len * math.sin(angle + 0.4))
                arrow_path = QPainterPath(p_arrow)
                arrow_path.lineTo(p1)
                arrow_path.lineTo(p2)
                arrow_path.closeSubpath()
                painter.setBrush(QBrush(edge_col))
                painter.drawPath(arrow_path)

        # -------------------------------------------------------------
        # Draw Nodes with Anti-Collision Labels
        # -------------------------------------------------------------
        font_tag = QFont("Menlo", 7, QFont.Bold)
        font_label = QFont("sans-serif", 8, QFont.Bold)
        font_sub = QFont("Menlo", 7)

        for n in self.nodes:
            if n["id"] not in coords:
                continue
            cx, cy = coords[n["id"]]
            is_sel = (n["id"] == self.selected_node_id)
            is_hov = (n["id"] == self.hovered_node_id)
            is_in_active_chain = (n["id"] in active_chain)

            # Radius: clean, compact
            r = 16 if not is_sel else 20
            base_col = n.get("color", QColor("#38bdf8"))

            # Outer aura
            if is_sel:
                painter.setPen(QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 120), 4))
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), r + 5, r + 5)
            elif is_hov and not self.reduced_motion:
                painter.setPen(QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 75), 2.5))
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), r + 4, r + 4)
            elif is_in_active_chain and active_id:
                painter.setPen(QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 45), 2))
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), r + 3, r + 3)

            # Main Node Body
            if is_light:
                node_bg = QColor("#ffffff")
            else:
                node_bg = QColor("#0d131f") if not is_sel else QColor("#111c2e")
            painter.setPen(QPen(base_col, 2.0 if is_sel else 1.6))
            painter.setBrush(QBrush(node_bg))
            painter.drawEllipse(QPointF(cx, cy), r, r)

            # Node Type Tag in Center
            painter.setFont(font_tag)
            painter.setPen(base_col)
            type_tag = n.get("badge", n.get("type", "")[:4].upper())
            painter.drawText(cx - r, cy - 6, r * 2, 12, Qt.AlignCenter, type_tag)

            # Labels Placement based on alignment to completely eliminate collision:
            align = n.get("align", "center")
            lbl_text = n.get("label", n["id"])
            sub_text = n.get("uid_short", n.get("uid", ""))

            if is_light:
                lbl_color = QColor(MATERIALS.accent) if is_sel else (QColor(MATERIALS.text_primary) if (is_hov or is_in_active_chain) else QColor(MATERIALS.text_secondary))
                sub_color = QColor(MATERIALS.text_tertiary)
            else:
                lbl_color = QColor("#38bdf8") if is_sel else (QColor("#f8fafc") if (is_hov or is_in_active_chain) else QColor("#cbd5e1"))
                sub_color = QColor("#94a3b8") if is_sel else QColor("#64748b")

            if align == "left":
                # Label is drawn strictly to the LEFT of the node with guaranteed 8px clearance:
                label_w = 120
                lx = int(cx - r - 8 - label_w)
                painter.setFont(font_label)
                painter.setPen(lbl_color)
                painter.drawText(QRectF(lx, cy - 8, label_w, 14), Qt.AlignRight | Qt.AlignVCenter, lbl_text[:22])

                if sub_text:
                    painter.setFont(font_sub)
                    painter.setPen(sub_color)
                    painter.drawText(QRectF(lx, cy + 6, label_w, 12), Qt.AlignRight | Qt.AlignVCenter, sub_text)

            elif align == "right":
                # Label is drawn strictly to the RIGHT of the node with guaranteed 8px clearance:
                label_w = 165
                lx = int(cx + r + 8)
                painter.setFont(font_label)
                painter.setPen(lbl_color)
                painter.drawText(QRectF(lx, cy - 8, label_w, 14), Qt.AlignLeft | Qt.AlignVCenter, lbl_text[:28])

                if sub_text:
                    painter.setFont(font_sub)
                    painter.setPen(sub_color)
                    painter.drawText(QRectF(lx, cy + 6, label_w, 12), Qt.AlignLeft | Qt.AlignVCenter, sub_text)

            else:
                # Centered cleanly below node with guaranteed vertical margin:
                label_w = 150
                lx = int(cx - label_w / 2)
                painter.setFont(font_label)
                painter.setPen(lbl_color)
                painter.drawText(QRectF(lx, cy + r + 4, label_w, 14), Qt.AlignCenter, lbl_text[:28])

                if sub_text and sub_text != lbl_text:
                    painter.setFont(font_sub)
                    painter.setPen(sub_color)
                    painter.drawText(QRectF(lx, cy + r + 17, label_w, 12), Qt.AlignCenter, sub_text)

    def mouseMoveEvent(self, event):
        super().mouseMoveEvent(event)
        click_pos = event.position()
        click_x = click_pos.x()
        click_y = click_pos.y()
        found_id = None
        found_node = None

        for n in self.nodes:
            nx, ny = self.get_node_coords(n)
            if (click_x - nx) ** 2 + (click_y - ny) ** 2 <= 24 ** 2:
                found_id = n["id"]
                found_node = n
                break

        if found_id != self.hovered_node_id:
            self.hovered_node_id = found_id
            if found_node:
                # Show rich forensic tooltip
                badge = found_node.get("badge", "EVD")
                title = found_node.get("label", found_node["id"])
                uid = found_node.get("uid", "")
                fact = found_node.get("observed_fact", "")
                provenance = found_node.get("provenance", "")
                status = found_node.get("status", "")
                tt = f"<b>[{badge}] {title}</b><br/><span style='color:#38bdf8;'>UID: {uid}</span>"
                if status:
                    tt += f" &middot; <span style='color:#10b981;'>{status.upper()}</span>"
                if provenance:
                    tt += f"<br/><span style='color:#94a3b8;'>Source: {provenance}</span>"
                if fact:
                    tt += f"<br/><br/><i style='color:#e2e8f0;'>\"{fact[:100]}\"</i>"
                QToolTip.showText(event.globalPosition().toPoint(), tt, self)
            else:
                QToolTip.hideText()
            self.update()

    def leaveEvent(self, event):
        super().leaveEvent(event)
        self.hovered_node_id = None
        QToolTip.hideText()
        self.update()

    def mousePressEvent(self, event):
        click_pos = event.position()
        click_x = click_pos.x()
        click_y = click_pos.y()

        for n in self.nodes:
            nx, ny = self.get_node_coords(n)
            if (click_x - nx) ** 2 + (click_y - ny) ** 2 <= 24 ** 2:
                self.selected_node_id = n["id"]
                self.node_selected.emit(n)
                if self.active_filter == "PATH":
                    self._apply_filter()
                else:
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
        # Header Control Strip (Clean 2-Row Responsive Layout)
        # -------------------------------------------------------------
        header_card = GlassInspectorPanel(material="regular")
        hc_layout = QVBoxLayout(header_card)
        hc_layout.setContentsMargins(12, 10, 12, 10)
        hc_layout.setSpacing(8)

        # Row 1: Workspace Title, Subtitle, and Primary Actions
        row1 = QHBoxLayout()
        v_title = QVBoxLayout()
        v_title.setSpacing(2)
        lbl_title = QLabel("EVIDENCE RELATIONSHIP EXPLORER")
        lbl_title.setStyleSheet("font-family: monospace; font-size: 12px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        lbl_sub = QLabel("Multi-lane evidence ledger, SHA-256 integrity digests, and active hypothesis lineage")
        lbl_sub.setStyleSheet("color: #94a3b8; font-size: 10px;")
        v_title.addWidget(lbl_title)
        v_title.addWidget(lbl_sub)
        row1.addLayout(v_title, stretch=1)

        self.lbl_case_badge = GlassBadge("NO CASE", category="custody", variant="unverified")
        row1.addWidget(self.lbl_case_badge)

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setObjectName("quietAction")
        self.btn_refresh.clicked.connect(self.refresh_cases)
        row1.addWidget(self.btn_refresh)

        self.btn_graph_analytics = QPushButton("🕸  Graph Analytics")
        self.btn_graph_analytics.setObjectName("quietAction")
        self.btn_graph_analytics.setToolTip("Compute PageRank, Betweenness Centrality, Blast Radius, and Patient Zero")
        self.btn_graph_analytics.clicked.connect(self._on_run_graph_analytics)
        row1.addWidget(self.btn_graph_analytics)

        self.btn_jump_inv = QPushButton("Open in Studio  →")
        self.btn_jump_inv.setObjectName("actionButton")
        self.btn_jump_inv.setEnabled(False)
        self.btn_jump_inv.clicked.connect(self._on_open_in_studio)
        row1.addWidget(self.btn_jump_inv)
        hc_layout.addLayout(row1)

        # Row 2: Investigation Case Selector, Evidence Filter, and Focus Mode
        row2 = QHBoxLayout()
        row2.setSpacing(8)

        lbl_case = QLabel("Investigation Case:")
        lbl_case.setStyleSheet("color: #94a3b8; font-size: 11px;")
        row2.addWidget(lbl_case)

        self.combo_cases = QComboBox()
        self.combo_cases.setMinimumWidth(260)
        self.combo_cases.currentIndexChanged.connect(self._on_case_changed)
        row2.addWidget(self.combo_cases)

        row2.addSpacing(12)

        lbl_filt = QLabel("Evidence Filter:")
        lbl_filt.setStyleSheet("color: #94a3b8; font-size: 11px;")
        row2.addWidget(lbl_filt)

        self.combo_filter = QComboBox()
        self.combo_filter.setMinimumWidth(180)
        self.combo_filter.addItem("All Evidence (15)", "ALL")
        self.combo_filter.addItem("Flow Telemetry Only", "FLOW")
        self.combo_filter.addItem("Topology & Context Only", "TOPO")
        self.combo_filter.addItem("Latest Round Only", "LATEST")
        self.combo_filter.addItem("Active Focus Path Only", "PATH")
        self.combo_filter.currentIndexChanged.connect(self._on_filter_changed)
        row2.addWidget(self.combo_filter)

        row2.addSpacing(12)

        self.btn_focus_mode = QPushButton("Focus Dimming: ON")
        self.btn_focus_mode.setObjectName("quietAction")
        self.btn_focus_mode.setToolTip("Toggle dimming of unselected ambient edges to highlight only active evidence paths")
        self.btn_focus_mode.clicked.connect(self._on_toggle_focus)
        row2.addWidget(self.btn_focus_mode)

        row2.addStretch(1)
        hc_layout.addLayout(row2)

        main_layout.addWidget(header_card)

        # -------------------------------------------------------------
        # Main Splitter (Left: Interactive Graph ~72% / Right: Forensic Inspector ~28%)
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
        self.meta_frame = QFrame()
        self.meta_frame.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 6px;")
        mf_layout = QVBoxLayout(self.meta_frame)
        mf_layout.setContentsMargins(6, 6, 6, 6)
        mf_layout.setSpacing(4)

        self.lbl_prop_uid = QLabel("UID: —")
        self.lbl_prop_uid.setStyleSheet(f"font-family: monospace; font-size: 10px; color: {MATERIALS.accent};")
        mf_layout.addWidget(self.lbl_prop_uid)

        self.lbl_prop_type = QLabel("Classification: —")
        self.lbl_prop_type.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_secondary};")
        mf_layout.addWidget(self.lbl_prop_type)

        self.lbl_prop_provenance = QLabel("Provenance: —")
        self.lbl_prop_provenance.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_muted};")
        self.lbl_prop_provenance.setWordWrap(True)
        mf_layout.addWidget(self.lbl_prop_provenance)

        self.lbl_prop_digest = QLabel("SHA-256: —")
        self.lbl_prop_digest.setStyleSheet(f"font-family: monospace; font-size: 8px; color: {MATERIALS.hypothesis_supported};")
        self.lbl_prop_digest.setWordWrap(True)
        mf_layout.addWidget(self.lbl_prop_digest)

        right_layout.addWidget(self.meta_frame)

        lbl_fact_head = QLabel("OBSERVED FACT / STATEMENT:")
        lbl_fact_head.setStyleSheet("font-family: monospace; font-size: 9px; color: #64748b; font-weight: bold;")
        right_layout.addWidget(lbl_fact_head)

        self.txt_fact = QTextEdit()
        self.txt_fact.setReadOnly(True)
        self.txt_fact.setStyleSheet(f"font-family: monospace; font-size: 10px; background: {MATERIALS.canvas}; color: {MATERIALS.text_primary}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px;")
        self.txt_fact.setMaximumHeight(85)
        right_layout.addWidget(self.txt_fact)

        lbl_raw_head = QLabel("EXTRACTED ATTRIBUTES / EVIDENCE PAYLOAD:")
        lbl_raw_head.setStyleSheet("font-family: monospace; font-size: 9px; color: #64748b; font-weight: bold;")
        right_layout.addWidget(lbl_raw_head)

        self.txt_payload = QTextEdit()
        self.txt_payload.setReadOnly(True)
        self.txt_payload.setStyleSheet(f"font-family: monospace; font-size: 9px; background: {MATERIALS.canvas}; color: {MATERIALS.accent}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px;")
        right_layout.addWidget(self.txt_payload, 1)

        splitter.addWidget(right_card)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        main_layout.addWidget(splitter, 1)

    def _on_run_graph_analytics(self):
        from PySide6.QtWidgets import QDialog, QHeaderView, QTableWidget, QTableWidgetItem
        from app.investigation.graph_analytics import LateralMovementAnalyzer
        from app.models.entities import NetworkRelationship

        db = SessionLocal()
        try:
            entities = db.query(NetworkEntity).limit(300).all()
            rels = db.query(NetworkRelationship).limit(500).all()
            alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(500).all()

            # Combine persisted NetworkRelationships + unique directed Alert flows (src_ip -> dst_ip)
            seen_edges = set()
            combined_edges = []
            for r in rels:
                s = getattr(r, "src_ip", None)
                d = getattr(r, "dst_ip", None)
                if s and d and (s, d) not in seen_edges:
                    seen_edges.add((s, d))
                    combined_edges.append(r)
            for a in alerts:
                if a.src_ip and a.dst_ip and a.src_ip != a.dst_ip and (a.src_ip, a.dst_ip) not in seen_edges:
                    seen_edges.add((a.src_ip, a.dst_ip))
                    combined_edges.append(a)

            res = LateralMovementAnalyzer.analyze(entities, combined_edges)

            dlg = QDialog(self)
            dlg.setWindowTitle("EVIDENCEOS · Lateral Movement & Graph Analytics")
            dlg.resize(680, 460)
            dlg.setStyleSheet(f"QDialog {{ background: {MATERIALS.background}; color: {MATERIALS.text_primary}; }}")
            v = QVBoxLayout(dlg)
            v.setContentsMargins(16, 16, 16, 16)
            v.setSpacing(10)

            summary = QLabel(
                f"<b>Graph Topology:</b> {res['node_count']} hosts · {res['edge_count']} unique directed edges<br/>"
                f"<b>Likely Patient Zero:</b> {res['patient_zero'] or '—'} &nbsp;|&nbsp; "
                f"<b>Pivot Hosts:</b> {', '.join(res['pivot_hosts']) or 'None detected'}"
            )
            summary.setWordWrap(True)
            summary.setStyleSheet(
                f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; "
                f"border-radius: 6px; padding: 10px; color: {MATERIALS.text_primary}; font-size: 11px;"
            )
            v.addWidget(summary)

            tbl = QTableWidget(len(res["node_metrics"]), 6)
            tbl.setHorizontalHeaderLabels(["Host / Entity", "In-Deg", "Out-Deg", "PageRank", "Betweenness", "Blast Radius"])
            tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
            for col in range(1, 6):
                tbl.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
            tbl.verticalHeader().setVisible(False)
            tbl.setAlternatingRowColors(True)

            for row_idx, m in enumerate(res["node_metrics"]):
                vals = [
                    m["node"],
                    str(m["in_degree"]),
                    str(m["out_degree"]),
                    f"{m['pagerank']:.4f}",
                    f"{m['betweenness']:.4f}",
                    str(m["blast_radius"]),
                ]
                for c_idx, val in enumerate(vals):
                    item = QTableWidgetItem(val)
                    if c_idx > 0:
                        item.setTextAlignment(Qt.AlignCenter)
                    tbl.setItem(row_idx, c_idx, item)
            v.addWidget(tbl, 1)

            btn_close = QPushButton("Close")
            btn_close.setObjectName("actionButton")
            btn_close.clicked.connect(dlg.accept)
            v.addWidget(btn_close, alignment=Qt.AlignRight)

            dlg.exec()
        finally:
            db.close()

    def update_theme(self):
        self.meta_frame.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 6px;")
        self.lbl_prop_uid.setStyleSheet(f"font-family: monospace; font-size: 10px; color: {MATERIALS.accent};")
        self.lbl_prop_type.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_secondary};")
        self.lbl_prop_provenance.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_muted};")
        self.lbl_prop_digest.setStyleSheet(f"font-family: monospace; font-size: 8px; color: {MATERIALS.hypothesis_supported};")
        self.txt_fact.setStyleSheet(f"font-family: monospace; font-size: 10px; background: {MATERIALS.canvas}; color: {MATERIALS.text_primary}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px;")
        self.txt_payload.setStyleSheet(f"font-family: monospace; font-size: 9px; background: {MATERIALS.canvas}; color: {MATERIALS.accent}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px;")
        if hasattr(self, "graph"):
            self.graph.update()

    def _on_filter_changed(self, idx: int):
        filter_key = self.combo_filter.currentData() or "ALL"
        self.graph_widget.set_filter(filter_key)

    def _on_toggle_focus(self):
        self.graph_widget.toggle_focus_mode()
        state_txt = "ON" if self.graph_widget.focus_mode else "OFF"
        self.btn_focus_mode.setText(f"Focus Dimming: {state_txt}")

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
        """Constructs genuine node-graph from SQLite records in an uncluttered multi-lane layout."""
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
                "uid_short": f"{src_ip}:{src_port}",
                "label": "Source Endpoint",
                "type": "endpoint",
                "badge": "SRC",
                "color": QColor("#f43f5e"),
                "x": 0.08,
                "y": 0.35,
                "align": "center",
                "observed_fact": f"Originating traffic endpoint recorded at {src_ip}:{src_port}.",
                "provenance": f"Network 5-Tuple in Alert {alert.id[:8] if alert else 'N/A'}",
                "digest": alert.id if alert else "—",
                "payload": {"ip": src_ip, "port": src_port, "role": "source_host"},
            }
            node_dst = {
                "id": "DST-HOST",
                "uid": f"{dst_ip}:{dst_port}",
                "uid_short": f"{dst_ip}:{dst_port}",
                "label": "Destination Host",
                "type": "endpoint",
                "badge": "DST",
                "color": QColor("#38bdf8"),
                "x": 0.08,
                "y": 0.65,
                "align": "center",
                "observed_fact": f"Target host entity recorded at {dst_ip}:{dst_port}.",
                "provenance": f"Network 5-Tuple in Alert {alert.id[:8] if alert else 'N/A'}",
                "digest": alert.id if alert else "—",
                "payload": {"ip": dst_ip, "port": dst_port, "role": "target_host"},
            }
            nodes.extend([node_src, node_dst])

            # -------------------------------------------------------------
            # Layer 1: Intrusion Detection Event (x=0.22)
            # -------------------------------------------------------------
            evt_id = f"EVT-{alert.id[:8].upper()}" if alert else f"EVT-{inv.id[:8].upper()}"
            category = alert.attack_category if alert else "Suspicious Activity"
            confidence = f"{alert.confidence:.1%}" if alert and alert.confidence is not None else "N/A"
            protocol = alert.protocol if alert else "TCP"

            node_evt = {
                "id": "EVT-MAIN",
                "uid": evt_id,
                "uid_short": evt_id,
                "label": category,
                "type": "event",
                "badge": "EVT",
                "color": QColor("#38bdf8"),
                "x": 0.22,
                "y": 0.50,
                "align": "center",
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
            # Layer 2: Multi-Lane Categorized Evidence (Lanes 1 & 2)
            # Lane 1 (x=0.40): Flow & Telemetry Evidence
            # Lane 2 (x=0.58): Topology, Identity & Context Evidence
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

            def format_evidence_title_and_uid(ev: dict) -> Tuple[str, str, str, QColor]:
                stype = (ev.get("source_type") or "").lower()
                uid = ev.get("uid") or "EVD"
                short_uid = uid.replace("EVD-", "").replace("R00", "R")

                if "traffic" in stype or "flow" in stype:
                    title = "Flow Telemetry"
                    badge = "FLOW"
                    col = QColor("#f59e0b")
                elif "topology" in stype:
                    title = "Topology Entity"
                    badge = "TOPO"
                    col = QColor("#a855f7")
                elif "authorization" in stype or "auth" in stype:
                    title = "Auth Policy"
                    badge = "AUTH"
                    col = QColor("#8b5cf6")
                elif "protocol" in stype or "diagnostics" in stype:
                    title = "Protocol Diag"
                    badge = "DIAG"
                    col = QColor("#06b6d4")
                elif "reputation" in stype or "domain" in stype or "url" in stype:
                    title = "Threat Intel"
                    badge = "INTL"
                    col = QColor("#ec4899")
                else:
                    title = stype.replace("_", " ").title() or "Forensic Artifact"
                    badge = "EVD"
                    col = QColor("#10b981")

                return (title, short_uid, badge, col)

            def extract_round(uid: str) -> int:
                if "-R00" in uid:
                    try:
                        return int(uid.split("-R00")[1].split("-")[0])
                    except Exception:
                        return 1
                return 1

            # -------------------------------------------------------------
            # Order Hypotheses & Compute Vertical Anchor Centers
            # -------------------------------------------------------------
            def hyp_sort_key(h):
                cat = (getattr(h, "category", "") or getattr(h, "hypothesis_type", "") or "").lower()
                if "mal" in cat or "att" in cat or "threat" in cat:
                    return 0
                if "ben" in cat or "norm" in cat or "auth" in cat:
                    return 1
                if "cfg" in cat or "conf" in cat or "diag" in cat or "proto" in cat:
                    return 2
                return 3

            sorted_hypotheses = sorted(hypotheses, key=hyp_sort_key)
            n_hyp = len(sorted_hypotheses)

            if n_hyp == 1:
                hyp_y_map = {sorted_hypotheses[0].hypothesis_uid: 0.50}
            elif n_hyp == 2:
                hyp_y_map = {sorted_hypotheses[0].hypothesis_uid: 0.32, sorted_hypotheses[1].hypothesis_uid: 0.68}
            elif n_hyp == 3:
                hyp_y_map = {
                    sorted_hypotheses[0].hypothesis_uid: 0.22,
                    sorted_hypotheses[1].hypothesis_uid: 0.50,
                    sorted_hypotheses[2].hypothesis_uid: 0.78,
                }
            else:
                hyp_y_map = {
                    hyp.hypothesis_uid: 0.18 + (i / max(1, n_hyp - 1)) * 0.64
                    for i, hyp in enumerate(sorted_hypotheses)
                }

            # Map Evidence to its Associated Hypothesis Stream
            hyp_streams: Dict[str, List[dict]] = {h.hypothesis_uid: [] for h in sorted_hypotheses}
            unassigned_ev: List[dict] = []

            for ev in evidence_pool:
                h_target = ev.get("hyp_assoc")
                if h_target and h_target in hyp_streams:
                    hyp_streams[h_target].append(ev)
                    continue

                matched_hid = None
                for h in sorted_hypotheses:
                    h_supp = json.loads(getattr(h, "supporting_evidence_uids_json", "[]") or "[]")
                    h_ref = json.loads(getattr(h, "contradicting_evidence_uids_json", "[]") or "[]")
                    if ev["uid"] in h_supp or ev["uid"] in h_ref:
                        matched_hid = h.hypothesis_uid
                        break

                if matched_hid:
                    hyp_streams[matched_hid].append(ev)
                    continue

                # Category heuristic fallback
                stype = (ev.get("source_type") or "").lower()
                if ("traffic" in stype or "flow" in stype or "threat" in stype or "c2" in stype) and sorted_hypotheses:
                    hyp_streams[sorted_hypotheses[0].hypothesis_uid].append(ev)
                elif ("topology" in stype or "auth" in stype or "identity" in stype) and len(sorted_hypotheses) > 1:
                    hyp_streams[sorted_hypotheses[1].hypothesis_uid].append(ev)
                elif ("protocol" in stype or "diag" in stype or "config" in stype) and len(sorted_hypotheses) > 2:
                    hyp_streams[sorted_hypotheses[2].hypothesis_uid].append(ev)
                else:
                    unassigned_ev.append(ev)

            # Distribute any residual items
            for idx, ev in enumerate(unassigned_ev):
                if sorted_hypotheses:
                    target_h = sorted_hypotheses[idx % n_hyp].hypothesis_uid
                    hyp_streams[target_h].append(ev)

            # -------------------------------------------------------------
            # Layer 2: Corroborating Evidence (Aligned by Hypothesis Stream)
            # -------------------------------------------------------------
            flow_count = 0
            topo_count = 0

            for h in sorted_hypotheses:
                h_uid = h.hypothesis_uid
                items = hyp_streams.get(h_uid, [])
                center_y = hyp_y_map.get(h_uid, 0.50)
                m = len(items)
                if m == 0:
                    continue

                # If stream has > 4 items, stagger into sub-lanes x=0.43 (left align) & x=0.53 (right align)
                if m > 4:
                    sub1 = items[0::2]
                    sub2 = items[1::2]
                    subsets = [(0.43, "left", sub1), (0.53, "right", sub2)]
                else:
                    subsets = [(0.48, "right", items)]

                for norm_x, align_mode, sub_items in subsets:
                    k = len(sub_items)
                    span_y = min(0.24, 0.055 * (k - 1)) if k > 1 else 0.0
                    y_start = center_y - span_y / 2.0

                    for s_idx, ev in enumerate(sub_items):
                        y_pos = center_y if k <= 1 else y_start + (s_idx / (k - 1)) * span_y
                        title, short_uid, badge_lbl, col = format_evidence_title_and_uid(ev)
                        ev_uid = ev["uid"]
                        node_id = ev_uid if ev_uid.startswith("EVD-") else f"EVD-{ev_uid}"
                        rnd = extract_round(ev_uid)

                        stype = (ev.get("source_type") or "").lower()
                        is_flow = "traffic" in stype or "flow" in stype or "diag" in stype or "proto" in stype
                        if is_flow:
                            flow_count += 1
                            cat_group = "flow"
                        else:
                            topo_count += 1
                            cat_group = "topo"

                        nodes.append({
                            "id": node_id,
                            "uid": ev_uid,
                            "uid_short": short_uid,
                            "label": title,
                            "type": "evidence",
                            "category_group": cat_group,
                            "round": rnd,
                            "badge": badge_lbl,
                            "color": col,
                            "x": norm_x,
                            "y": y_pos,
                            "align": align_mode,
                            "observed_fact": ev["observed_fact"],
                            "provenance": ev["provenance"],
                            "digest": ev["digest"] or "SHA-256 not recorded",
                            "status": ev["status"],
                            "payload": ev["payload"],
                            "hyp_assoc": h_uid,
                        })
                        # Edge from Detection Event -> Evidence
                        edges.append(("EVT-MAIN", node_id, col, "substantiates"))

            # -------------------------------------------------------------
            # Layer 3: Competing Hypotheses (x=0.74, vertically aligned)
            # -------------------------------------------------------------
            for hyp in sorted_hypotheses:
                h_uid = hyp.hypothesis_uid
                y_pos = hyp_y_map.get(h_uid, 0.50)
                h_status = (hyp.status or "UNRESOLVED").upper()

                if h_status == "SUPPORTED":
                    h_col = QColor("#10b981")
                elif h_status == "REFUTED":
                    h_col = QColor("#f43f5e")
                else:
                    h_col = QColor("#eab308")

                h_node_id = h_uid if h_uid.startswith("HYP-") else f"HYP-{h_uid}"
                h_cat = getattr(hyp, "category", None) or getattr(hyp, "hypothesis_type", None) or "HYP"
                nodes.append({
                    "id": h_node_id,
                    "uid": h_uid,
                    "uid_short": h_uid,
                    "label": f"{h_cat.upper()}: {h_status}",
                    "type": "hypothesis",
                    "badge": h_cat[:3].upper(),
                    "color": h_col,
                    "x": 0.74,
                    "y": y_pos,
                    "align": "center" if abs(y_pos - 0.50) < 0.05 else "right",
                    "observed_fact": hyp.statement,
                    "provenance": f"Hypothesis Generator Agent",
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

                # Connect associated Evidence -> Hypothesis (strictly planar parallel paths)
                for ev_node in [n for n in nodes if n["type"] == "evidence"]:
                    ev_uid = ev_node["uid"]
                    h_supp = json.loads(getattr(hyp, "supporting_evidence_uids_json", "[]") or "[]")
                    h_ref = json.loads(getattr(hyp, "contradicting_evidence_uids_json", "[]") or "[]")
                    if ev_node.get("hyp_assoc") == hyp.hypothesis_uid or ev_uid in h_supp or ev_uid in h_ref:
                        edge_color = QColor("#10b981") if ev_uid in h_supp else QColor("#f43f5e") if ev_uid in h_ref else h_col
                        edges.append((ev_node["id"], h_node_id, edge_color, "evaluates"))

            # -------------------------------------------------------------
            # Layer 4: Forensic Conclusion / Finding (x=0.92)
            # -------------------------------------------------------------
            summary_txt = inv.summary or "Multi-Agent Investigation Completed"
            rev_status = getattr(inv, "human_review_status", "pending_review") or "pending_review"
            conclusion_col = QColor("#10b981") if "confirmed" in rev_status else QColor("#f43f5e") if "false_positive" in rev_status else QColor("#38bdf8")

            node_conc = {
                "id": "CONC-MAIN",
                "uid": f"DOSSIER-{inv.id[:8].upper()}",
                "uid_short": f"CASE-{inv.id[:8].upper()}",
                "label": f"CASE-{inv.id[:8].upper()}",
                "type": "conclusion",
                "badge": "VERD",
                "color": conclusion_col,
                "x": 0.92,
                "y": 0.50,
                "align": "center",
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

            # Update filter dropdown counts dynamically
            self.combo_filter.blockSignals(True)
            self.combo_filter.setItemText(0, f"All Evidence ({len(evidence_pool)})")
            self.combo_filter.setItemText(1, f"Flow Telemetry ({flow_count})")
            self.combo_filter.setItemText(2, f"Topology & Context ({topo_count})")
            self.combo_filter.blockSignals(False)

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
