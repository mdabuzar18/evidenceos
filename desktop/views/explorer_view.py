from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTextEdit, QSplitter
)
from PySide6.QtCore import Qt, QPointF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont


class EvidenceGraphWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(380)
        self.selected_node = "EVD-001"

        # Graph Nodes (x, y normalized)
        self.nodes = [
            {"id": "HOST-105", "label": "Host: 192.168.1.105", "type": "host", "x": 0.15, "y": 0.50, "color": QColor("#ef4444")},
            {"id": "EVD-001", "label": "EVD-001 (SYN Burst)", "type": "evidence", "x": 0.40, "y": 0.22, "color": QColor("#ef4444")},
            {"id": "EVD-002", "label": "EVD-002 (PortScan)", "type": "evidence", "x": 0.40, "y": 0.40, "color": QColor("#f59e0b")},
            {"id": "EVD-003", "label": "EVD-003 (SSH Auth)", "type": "evidence", "x": 0.40, "y": 0.60, "color": QColor("#3b82f6")},
            {"id": "EVD-004", "label": "EVD-004 (C2 Beacon)", "type": "evidence", "x": 0.40, "y": 0.78, "color": QColor("#dc2626")},
            {"id": "MODEL-RF", "label": "Random Forest v1.2", "type": "model", "x": 0.65, "y": 0.35, "color": QColor("#06b6d4")},
            {"id": "MODEL-LOG", "label": "Syslog Correlator", "type": "model", "x": 0.65, "y": 0.68, "color": QColor("#06b6d4")},
            {"id": "OUT-DDOS", "label": "Verified: DDoS Flood", "type": "outcome", "x": 0.88, "y": 0.35, "color": QColor("#10b981")},
            {"id": "OUT-C2", "label": "Unverified: C2 Anchor", "type": "outcome", "x": 0.88, "y": 0.68, "color": QColor("#f59e0b")},
        ]

        self.edges = [
            ("HOST-105", "EVD-001", QColor("#ef4444")),
            ("HOST-105", "EVD-002", QColor("#f59e0b")),
            ("HOST-105", "EVD-003", QColor("#3b82f6")),
            ("HOST-105", "EVD-004", QColor("#dc2626")),
            ("EVD-001", "MODEL-RF", QColor("#06b6d4")),
            ("EVD-002", "MODEL-RF", QColor("#06b6d4")),
            ("EVD-003", "MODEL-LOG", QColor("#06b6d4")),
            ("EVD-004", "MODEL-LOG", QColor("#dc2626")),
            ("MODEL-RF", "OUT-DDOS", QColor("#10b981")),
            ("MODEL-LOG", "OUT-C2", QColor("#f59e0b")),
        ]

    def get_node_coords(self, n: dict) -> tuple[int, int]:
        w = self.width()
        h = self.height()
        pad_x = 75
        pad_y = 50
        usable_w = max(60, w - 2 * pad_x)
        usable_h = max(60, h - 2 * pad_y)
        nx = int(pad_x + n["x"] * usable_w)
        ny = int(pad_y + n["y"] * usable_h)
        return (nx, ny)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()
        painter.fillRect(0, 0, w, h, QColor("#080c14"))

        # Grid lines
        painter.setPen(QPen(QColor(255, 255, 255, 8), 1))
        for x in range(0, w, 30):
            painter.drawLine(x, 0, x, h)
        for y in range(0, h, 30):
            painter.drawLine(0, y, w, y)

        coords = {n["id"]: self.get_node_coords(n) for n in self.nodes}

        # Draw Edges
        for s_id, t_id, col in self.edges:
            x1, y1 = coords[s_id]
            x2, y2 = coords[t_id]

            pen = QPen(col, 2)
            pen.setStyle(Qt.DashLine if "HOST" in s_id else Qt.SolidLine)
            painter.setPen(pen)
            painter.drawLine(x1, y1, x2, y2)

        # Draw Nodes
        font = QFont("Helvetica", 8, QFont.Bold)
        painter.setFont(font)

        for n in self.nodes:
            cx, cy = coords[n["id"]]
            is_sel = (n["id"] == self.selected_node)
            r = 22 if not is_sel else 26

            if is_sel:
                painter.setPen(QPen(QColor(n["color"].red(), n["color"].green(), n["color"].blue(), 80), 3))
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), r + 6, r + 6)

            painter.setPen(QPen(n["color"], 2))
            painter.setBrush(QBrush(QColor("#0e1422")))
            painter.drawEllipse(QPointF(cx, cy), r, r)

            # Node label text
            painter.setPen(n["color"])
            painter.drawText(cx - r, cy - 6, r * 2, 12, Qt.AlignCenter, n["type"][:4].upper())

            painter.setPen(QColor("#22d3ee" if is_sel else "#f8fafc"))
            painter.drawText(cx - 70, cy + r + 4, 140, 14, Qt.AlignCenter, n["label"])

    def mousePressEvent(self, event):
        click_pos = event.position()
        click_x = click_pos.x()
        click_y = click_pos.y()

        for n in self.nodes:
            nx, ny = self.get_node_coords(n)
            if (click_x - nx) ** 2 + (click_y - ny) ** 2 <= 30 ** 2:
                self.selected_node = n["id"]
                self.update()
                break


class ExplorerView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._init_ui()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        header_box = QGroupBox("Evidence Relationship & Provenance Explorer")
        h_layout = QVBoxLayout(header_box)
        lbl = QLabel("Visualize correlated relationships between attacker entities, immutable evidence records, machine learning models, and ground-truth findings.")
        lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
        h_layout.addWidget(lbl)
        main_layout.addWidget(header_box)

        splitter = QSplitter(Qt.Horizontal)

        # Left: Interactive Graph Widget
        self.graph_widget = EvidenceGraphWidget()
        splitter.addWidget(self.graph_widget)

        # Right: Relationship details inspector
        insp_box = QGroupBox("Selected Relationship Telemetry")
        insp_layout = QVBoxLayout(insp_box)

        self.txt_details = QTextEdit()
        self.txt_details.setReadOnly(True)
        self.txt_details.setStyleSheet("font-family: monospace; font-size: 11px; background: #090e1a; color: #cbd5e1;")
        self.txt_details.setText(
            "SELECTED NODE: EVD-001\n"
            "--------------------------------------------------\n"
            "Type: Cryptographic Evidence Record\n"
            "Source Dataset: CICIDS2017 Sample Capture\n"
            "Row Offset: Row #5\n"
            "Hash Digest: sha256-4a5c89f1d2e3b7c8e9f0a1b2c3d4e5f6\n"
            "Linked Host: 192.168.1.105 (Inbound Port 48210)\n"
            "Linked Model: Random Forest v1.2 (Confidence 96%)\n"
            "Correlated Outcome: DDoS Volume Surge (Verified)\n"
            "Ground-Truth Attribution: SYN Burst (14.5 KB / 250ms)"
        )
        insp_layout.addWidget(self.txt_details)

        splitter.addWidget(insp_box)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        main_layout.addWidget(splitter)
