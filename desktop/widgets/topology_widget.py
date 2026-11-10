from PySide6.QtWidgets import QWidget
from PySide6.QtCore import Qt, QTimer, Signal, QPointF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont


class NetworkTopologyWidget(QWidget):
    node_selected = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(280)
        self.setMouseTracking(True)

        self.dash_offset = 0.0

        # Topology Nodes
        self.nodes = [
            {
                "id": "node-attacker",
                "ip": "192.168.1.105",
                "label": "Compromised Bastion Host",
                "role": "attacker",
                "x_norm": 0.18,
                "y_norm": 0.30,
                "color": QColor("#ef4444"),
                "badge": "ALERT",
                "status": "critical",
                "risk": 94,
                "flows": 1420,
                "alerts": 6,
                "services": ["Host OS: Ubuntu 22.04", "Inbound Port: 48210", "High SYN Burst"],
            },
            {
                "id": "node-target",
                "ip": "10.0.0.1",
                "label": "Core Production Gateway / Web",
                "role": "target",
                "x_norm": 0.52,
                "y_norm": 0.20,
                "color": QColor("#f59e0b"),
                "badge": "GATEWAY",
                "status": "high",
                "risk": 78,
                "flows": 4890,
                "alerts": 4,
                "services": ["NGINX Reverse Proxy", "Port 80 (HTTP)", "Port 443 (TLS)"],
            },
            {
                "id": "node-auth",
                "ip": "10.0.0.2",
                "label": "Authentication & Directory Node",
                "role": "auth_server",
                "x_norm": 0.52,
                "y_norm": 0.65,
                "color": QColor("#3b82f6"),
                "badge": "AUTH",
                "status": "medium",
                "risk": 65,
                "flows": 380,
                "alerts": 3,
                "services": ["OpenSSH 8.9p1 (Port 22)", "PAM Auth Facility", "Active Syslog"],
            },
            {
                "id": "node-c2",
                "ip": "198.51.100.44",
                "label": "Suspected Remote C2 Controller",
                "role": "external_c2",
                "x_norm": 0.84,
                "y_norm": 0.42,
                "color": QColor("#dc2626"),
                "badge": "C2",
                "status": "critical",
                "risk": 92,
                "flows": 84,
                "alerts": 2,
                "services": ["Unregistered Remote Host", "Port 8080 (Custom HTTP)", "Intermittent Keepalive"],
            },
            {
                "id": "node-benign",
                "ip": "10.0.0.14",
                "label": "Corporate Client Subnet Host",
                "role": "benign",
                "x_norm": 0.18,
                "y_norm": 0.72,
                "color": QColor("#10b981"),
                "badge": "CLEAN",
                "status": "benign",
                "risk": 12,
                "flows": 610,
                "alerts": 0,
                "services": ["Windows 11 Workstation", "Standard TLS Sessions"],
            },
        ]

        # Network Links
        self.links = [
            {"src": "node-attacker", "tgt": "node-target", "protocol": "TCP SYN (DDoS)", "color": QColor("#ef4444")},
            {"src": "node-attacker", "tgt": "node-auth", "protocol": "SSH (Brute-Force)", "color": QColor("#f59e0b")},
            {"src": "node-target", "tgt": "node-c2", "protocol": "TCP / HTTP (C2 Beacon)", "color": QColor("#dc2626")},
            {"src": "node-benign", "tgt": "node-auth", "protocol": "LDAP / TLS (Normal Auth)", "color": QColor("#10b981")},
        ]

        self.selected_node_id = "node-attacker"
        self.reduced_motion = False

        # Animation timer for moving packet dash (runs only when visible and motion enabled)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._animate_tick)

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)
        if enabled:
            self.timer.stop()
        elif self.isVisible():
            self.timer.start(50)
        self.update()

    def showEvent(self, event):
        super().showEvent(event)
        if not self.reduced_motion and not self.timer.isActive():
            self.timer.start(50)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _animate_tick(self):
        self.dash_offset += 1.0
        if self.dash_offset > 20:
            self.dash_offset = 0.0
        self.update()

    def get_selected_node(self) -> dict:
        for n in self.nodes:
            if n["id"] == self.selected_node_id:
                return n
        return self.nodes[0]

    def get_node_coords(self, n: dict) -> tuple[int, int]:
        w = self.width()
        h = self.height()
        # Generous safe padding margins to ensure aura, circles, IP text, and 2-line labels never clip
        pad_x = 90
        pad_y_top = 40
        pad_y_bottom = 55
        usable_w = max(60, w - 2 * pad_x)
        usable_h = max(60, h - (pad_y_top + pad_y_bottom))
        nx = int(pad_x + n["x_norm"] * usable_w)
        ny = int(pad_y_top + n["y_norm"] * usable_h)
        return (nx, ny)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()

        # Background Tactical Grid
        painter.fillRect(0, 0, w, h, QColor("#080c14"))
        grid_pen = QPen(QColor(255, 255, 255, 8))
        grid_pen.setWidth(1)
        painter.setPen(grid_pen)
        for x in range(0, w, 30):
            painter.drawLine(x, 0, x, h)
        for y in range(0, h, 30):
            painter.drawLine(0, y, w, y)

        # Node position map calculated via safe bounding box
        node_coords = {n["id"]: self.get_node_coords(n) for n in self.nodes}

        # Draw Links & Animated Packets
        font_label = QFont("Helvetica", 8, QFont.Bold)
        font_label.setLetterSpacing(QFont.AbsoluteSpacing, 0.5)

        for link in self.links:
            if link["src"] in node_coords and link["tgt"] in node_coords:
                x1, y1 = node_coords[link["src"]]
                x2, y2 = node_coords[link["tgt"]]

                # Glow Underlying line
                glow_pen = QPen(QColor(link["color"].red(), link["color"].green(), link["color"].blue(), 40))
                glow_pen.setWidth(5)
                painter.setPen(glow_pen)
                painter.drawLine(x1, y1, x2, y2)

                # Animated dashed packet line
                pulse_pen = QPen(link["color"])
                pulse_pen.setWidth(2)
                pulse_pen.setStyle(Qt.CustomDashLine)
                pulse_pen.setDashPattern([6, 6])
                pulse_pen.setDashOffset(self.dash_offset)
                painter.setPen(pulse_pen)
                painter.drawLine(x1, y1, x2, y2)

                # Midpoint Label Pill
                mx = (x1 + x2) // 2
                my = (y1 + y2) // 2 - 12
                pill_w = 120
                pill_h = 18

                painter.setPen(QPen(QColor(link["color"].red(), link["color"].green(), link["color"].blue(), 160), 1))
                painter.setBrush(QBrush(QColor("#080c14")))
                painter.drawRoundedRect(mx - pill_w // 2, my - pill_h // 2, pill_w, pill_h, 4, 4)

                painter.setFont(font_label)
                painter.setPen(QColor("#cbd5e1"))
                painter.drawText(mx - pill_w // 2, my - pill_h // 2, pill_w, pill_h, Qt.AlignCenter, link["protocol"])

        # Draw Nodes
        font_ip = QFont("Courier", 9, QFont.Bold)
        font_badge = QFont("Helvetica", 8, QFont.Bold)
        font_sub = QFont("Helvetica", 8)

        for n in self.nodes:
            nx, ny = node_coords[n["id"]]
            is_sel = (n["id"] == self.selected_node_id)
            radius = 24 if not is_sel else 28

            # Selection or Critical Aura Ring
            if is_sel or n["status"] == "critical":
                aura_pen = QPen(QColor(n["color"].red(), n["color"].green(), n["color"].blue(), 60), 2)
                painter.setPen(aura_pen)
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(QPointF(nx, ny), radius + 8, radius + 8)

            # Node Base Circle
            painter.setPen(QPen(n["color"], 2.5 if is_sel else 1.5))
            painter.setBrush(QBrush(QColor("#0e1422")))
            painter.drawEllipse(QPointF(nx, ny), radius, radius)

            # Badge Text
            painter.setFont(font_badge)
            painter.setPen(n["color"])
            painter.drawText(nx - radius, ny - 6, radius * 2, 14, Qt.AlignCenter, n["badge"])

            # IP Text below circle
            painter.setFont(font_ip)
            painter.setPen(QColor("#22d3ee" if is_sel else "#f8fafc"))
            painter.drawText(nx - 75, ny + radius + 4, 150, 14, Qt.AlignCenter, n["ip"])

            # Sub-label
            painter.setFont(font_sub)
            painter.setPen(QColor("#94a3b8"))
            lbl_text = n["label"]
            if len(lbl_text) > 22:
                lbl_text = lbl_text[:20] + "..."
            painter.drawText(nx - 85, ny + radius + 18, 170, 14, Qt.AlignCenter, lbl_text)

    def mousePressEvent(self, event):
        click_pos = event.position()
        click_x = click_pos.x()
        click_y = click_pos.y()

        for n in self.nodes:
            nx, ny = self.get_node_coords(n)
            dist_sq = (click_x - nx) ** 2 + (click_y - ny) ** 2
            if dist_sq <= 34 ** 2:
                self.selected_node_id = n["id"]
                self.node_selected.emit(n)
                self.update()
                break
