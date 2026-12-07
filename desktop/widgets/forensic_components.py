"""Small, data-bound visual instruments shared by the desktop workspaces."""

from PySide6.QtCore import Qt, QRectF, QPointF, Property, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QBrush
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget, QSizePolicy
from desktop.widgets.glass import GlassEvidenceCard, GlassInspectorPanel, GlassSearchField, GlisseMaterial


INK = GlisseMaterial.OBSIDIAN_BG
SURFACE = GlisseMaterial.SURFACE_CANVAS
LINE = GlisseMaterial.BORDER_HAIRLINE
MUTED = GlisseMaterial.TEXT_MUTED
TEXT = GlisseMaterial.TEXT_PRIMARY
CYAN = GlisseMaterial.CYAN_ACCENT
AMBER = GlisseMaterial.SEV_MEDIUM
RED = GlisseMaterial.SEV_CRITICAL
VIOLET = GlisseMaterial.VIOLET_AI
EMERALD = GlisseMaterial.HYP_SUPPORTED


class NetworkConnectionPath(QWidget):
    """Compact source-to-destination route drawn from the selected event."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.source = "—"
        self.destination = "—"
        self.protocol = "—"
        self.has_route = False
        self._route_progress = 1.0
        self.reduced_motion = False
        self._route_animation = QPropertyAnimation(self, b"routeProgress", self)
        self._route_animation.setDuration(240)
        self._route_animation.setEasingCurve(QEasingCurve.OutCubic)
        self.setMinimumHeight(94)
        self.setSizePolicy(self.sizePolicy().horizontalPolicy(), self.sizePolicy().verticalPolicy())

    def set_route(self, source, destination, protocol):
        changed = (self.source, self.destination, self.protocol) != (source or "—", destination or "—", protocol or "—")
        self.source = source or "—"
        self.destination = destination or "—"
        self.protocol = protocol or "—"
        self.has_route = self.source != "—" or self.destination != "—"
        self._route_animation.stop()
        if changed and self.has_route and not self.reduced_motion:
            self._route_progress = 0.0
            self._route_animation.setStartValue(0.0)
            self._route_animation.setEndValue(1.0)
            self._route_animation.start()
        else:
            self._route_progress = 1.0
        self.update()

    def get_route_progress(self):
        return self._route_progress

    def set_route_progress(self, value):
        self._route_progress = value
        self.update()

    routeProgress = Property(float, get_route_progress, set_route_progress)

    def set_reduced_motion(self, enabled):
        self.reduced_motion = bool(enabled)
        if enabled:
            self._route_animation.stop()
            self._route_progress = 1.0
            self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        if not self.has_route:
            p.setPen(MUTED)
            p.setFont(QFont("Menlo", 8))
            fm = p.fontMetrics()
            msg = fm.elidedText("NETWORK PATH RENDERS ON EVENT SELECTION", Qt.ElideRight, int(max(1, w - 16)))
            p.drawText(QRectF(8, 4, max(1, w - 16), h - 8), Qt.AlignCenter, msg)
            return
        left_x, right_x = 18, w - 18
        if w < 310:
            center_y = h * 0.48
            p.setPen(QPen(LINE, 1))
            p.drawLine(left_x, int(center_y), right_x, int(center_y))
            p.setPen(QPen(CYAN, 1.5))
            end_x = left_x + 8 + max(0.0, (right_x - left_x - 17) * self._route_progress)
            p.drawLine(left_x + 8, int(center_y), int(end_x), int(center_y))
            arrow = QPainterPath()
            if self._route_progress >= 1.0:
                arrow.moveTo(right_x - 9, center_y - 4)
                arrow.lineTo(right_x - 3, center_y)
                arrow.lineTo(right_x - 9, center_y + 4)
                p.drawPath(arrow)
            for x, color in ((left_x, CYAN), (right_x, AMBER)):
                p.setBrush(INK)
                p.setPen(QPen(color, 2))
                p.drawEllipse(QRectF(x - 5, center_y - 5, 10, 10))

            mono = QFont("Menlo", 9)
            label = QFont("Arial", 7)
            p.setFont(label)
            p.setPen(MUTED)
            p.drawText(QRectF(8, 2, w * 0.6, 14), Qt.AlignLeft | Qt.AlignVCenter, "SOURCE HOST")
            p.setPen(CYAN)
            p.drawText(QRectF(w * 0.5, 2, w * 0.5 - 8, 14), Qt.AlignRight | Qt.AlignVCenter, self.protocol.upper())

            p.setFont(mono)
            fm = p.fontMetrics()
            p.setPen(TEXT)
            src_txt = fm.elidedText(self.source, Qt.ElideRight, int(max(40, w - 16)))
            p.drawText(QRectF(8, 17, max(40, w - 16), 18), Qt.AlignLeft | Qt.AlignVCenter, src_txt)

            p.setFont(label)
            p.setPen(MUTED)
            p.drawText(QRectF(8, center_y + 8, max(40, w - 16), 14), Qt.AlignRight | Qt.AlignVCenter, "DESTINATION HOST")

            p.setFont(mono)
            fm = p.fontMetrics()
            p.setPen(TEXT)
            dst_txt = fm.elidedText(self.destination, Qt.ElideRight, int(max(40, w - 16)))
            p.drawText(QRectF(8, center_y + 22, max(40, w - 16), 18), Qt.AlignRight | Qt.AlignVCenter, dst_txt)
            return

        center_y = h * 0.53
        p.setPen(QPen(LINE, 1))
        p.drawLine(left_x, center_y, right_x, center_y)
        p.setPen(QPen(CYAN, 1.5))
        end_x = left_x + 8 + max(0.0, (right_x - left_x - 17) * self._route_progress)
        p.drawLine(left_x + 8, int(center_y), int(end_x), int(center_y))
        arrow = QPainterPath()
        if self._route_progress >= 1.0:
            arrow.moveTo(right_x - 9, center_y - 4)
            arrow.lineTo(right_x - 3, center_y)
            arrow.lineTo(right_x - 9, center_y + 4)
            p.drawPath(arrow)
        for x, color in ((left_x, CYAN), (right_x, AMBER)):
            p.setBrush(INK)
            p.setPen(QPen(color, 2))
            p.drawEllipse(QRectF(x - 5, center_y - 5, 10, 10))

        mono = QFont("Menlo", 10)
        label = QFont("Arial", 8)
        p.setPen(MUTED)
        p.setFont(label)
        p.drawText(8, 15, "SOURCE HOST")
        p.drawText(QRectF(w - 150, 4, 140, 16), Qt.AlignRight | Qt.AlignVCenter, "DESTINATION HOST")
        p.setPen(TEXT)
        p.setFont(mono)
        fm = p.fontMetrics()
        half_w = max(60, int((w - 28) / 2))
        src_txt = fm.elidedText(self.source, Qt.ElideRight, half_w)
        dst_txt = fm.elidedText(self.destination, Qt.ElideRight, half_w)
        p.drawText(QRectF(8, int(center_y - 22), half_w, 18), Qt.AlignLeft | Qt.AlignVCenter, src_txt)
        p.drawText(QRectF(w - half_w - 8, int(center_y - 22), half_w, 18), Qt.AlignRight | Qt.AlignVCenter, dst_txt)
        p.setPen(CYAN)
        p.setFont(label)
        p.drawText(QRectF(left_x + 24, center_y + 9, max(50, w - 88), 20), Qt.AlignCenter, self.protocol.upper())


class EventFingerprint(GlassInspectorPanel):
    """Selected event identity, detector output and network path."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("instrumentPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 13, 16, 12)
        layout.setSpacing(8)
        top = QHBoxLayout()
        identity = QVBoxLayout()
        self.lbl_event_id = QLabel("NO EVENT SELECTED")
        self.lbl_event_id.setObjectName("instrumentId")
        self.lbl_event_type = QLabel("Choose a persisted event from the queue.")
        self.lbl_event_type.setObjectName("instrumentTitle")
        identity.addWidget(self.lbl_event_id)
        identity.addWidget(self.lbl_event_type)
        top.addLayout(identity, 1)
        self.lbl_severity = QLabel("—")
        self.lbl_severity.setObjectName("instrumentState")
        self.lbl_severity.setVisible(False)
        top.addWidget(self.lbl_severity, 0, Qt.AlignTop)
        layout.addLayout(top)
        self.path = NetworkConnectionPath()
        layout.addWidget(self.path)
        meta = QHBoxLayout()
        self.lbl_time = QLabel("Time: —")
        self.lbl_time.setObjectName("monoMeta")
        self.lbl_confidence = QLabel("Detector confidence: not recorded")
        self.lbl_confidence.setObjectName("monoMeta")
        meta.addWidget(self.lbl_time, 1)
        meta.addWidget(self.lbl_confidence, 1, Qt.AlignRight)
        layout.addLayout(meta)

    def show_event(self, event):
        if event is None:
            self.lbl_event_id.setText("NO EVENT SELECTED")
            self.lbl_event_type.setText("Choose a persisted event from the queue.")
            self.lbl_severity.setText("—")
            self.lbl_severity.setVisible(False)
            self.lbl_time.setText("Time: —")
            self.lbl_confidence.setText("Detector confidence: not recorded")
            self.path.set_route("—", "—", "—")
            return
        self.lbl_event_id.setText(event["uid"] + ("  /  SYNTHETIC BENCHMARK" if event["synthetic"] else ""))
        self.lbl_event_type.setText(event["classification"])
        self.lbl_severity.setText(event["severity"].upper())
        self.lbl_severity.setVisible(True)
        self.lbl_severity.setProperty("tone", event["severity"].lower())
        self.lbl_severity.style().unpolish(self.lbl_severity)
        self.lbl_severity.style().polish(self.lbl_severity)
        self.lbl_time.setText("UTC  " + event["timestamp"])
        conf = event.get("confidence")
        self.lbl_confidence.setText(f"Detector confidence  {conf:.1%}" if conf is not None and conf > 0 else "Detector confidence  not recorded")
        self.path.set_route(
            f'{event["src_ip"]}:{event["src_port"]}',
            f'{event["dst_ip"]}:{event["dst_port"]}',
            f'{event["protocol"]}  /  port {event["dst_port"]}',
        )


class AvailabilityStrip(GlassEvidenceCard):
    """Compact evidence-source status, with states based on local records."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("availabilityStrip")
        row = QHBoxLayout(self)
        row.setContentsMargins(13, 9, 13, 9)
        row.setSpacing(0)
        self.labels = {}
        for idx, key in enumerate(("Traffic", "Topology", "Related events", "DNS / domain", "Model explanation")):
            cell = QWidget()
            cell_layout = QVBoxLayout(cell)
            cell_layout.setContentsMargins(6, 0, 6, 0)
            cell_layout.setSpacing(2)
            display_name = (
                "EXPLANATION" if key == "Model explanation"
                else "DNS / INTEL" if key == "DNS / domain"
                else "RELATED" if key == "Related events"
                else key.upper()
            )
            name = QLabel(display_name)
            name.setObjectName("provenanceLabel")
            name.setStyleSheet("font-size: 8px; font-weight: bold; letter-spacing: 0.5px;")
            value = QLabel("NOT CHECKED")
            value.setObjectName("availabilityState")
            value.setStyleSheet("font-size: 9px;")
            cell_layout.addWidget(name)
            cell_layout.addWidget(value)
            if idx:
                cell.setStyleSheet("border-left:1px solid #26383a;")
            row.addWidget(cell, 1)
            self.labels[key] = value
        self.set_statuses({})

    def set_statuses(self, statuses):
        for key, label in self.labels.items():
            status, detail = statuses.get(key, ("NOT CHECKED", ""))
            label.setText(status.upper() + (f"  ·  {detail}" if detail else ""))
            label.setProperty("state", status.lower().replace(" ", "-"))
            label.style().unpolish(label)
            label.style().polish(label)


class TimelineMarker(QWidget):
    def __init__(self, current=False, parent=None):
        super().__init__(parent)
        self.current = current
        self.setFixedWidth(18)
        self.setMinimumHeight(34)

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c = CYAN if self.current else MUTED
        p.setPen(QPen(LINE, 1))
        p.drawLine(8, 0, 8, self.height())
        p.setBrush(INK)
        p.setPen(QPen(c, 2))
        p.drawEllipse(QRectF(4, 12, 9, 9))


class EventTimeline(GlassEvidenceCard):
    """Chronological list containing only persisted related alert records."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("timelinePanel")
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(14, 11, 14, 12)
        self.layout.setSpacing(2)
        heading = QHBoxLayout()
        title = QLabel("RECORDED EVENT CONTEXT")
        title.setObjectName("sectionEyebrow")
        self.count = QLabel("—")
        self.count.setObjectName("monoMeta")
        heading.addWidget(title)
        heading.addStretch(1)
        heading.addWidget(self.count)
        self.layout.addLayout(heading)
        self.entries_layout = QVBoxLayout()
        self.entries_layout.setSpacing(0)
        self.layout.addLayout(self.entries_layout)
        self.empty = QLabel("No related events are recorded for this source or destination.")
        self.empty.setObjectName("emptyHint")
        self.layout.addWidget(self.empty)

    def set_events(self, events, selected_id, selected_event=None):
        while self.entries_layout.count():
            item = self.entries_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.count.setText(f"{len(events)} related record{'s' if len(events) != 1 else ''}")
        self.empty.setVisible(not events)
        self.empty.setText("No related alerts are recorded; the selected event remains the timeline anchor.")
        timeline_events = list(events)
        if selected_event:
            timeline_events.append(selected_event)
        timeline_events.sort(key=lambda event: event.get("timestamp", ""))
        for event in timeline_events:
            row = QWidget()
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(0, 0, 0, 0)
            row_layout.setSpacing(8)
            row_layout.addWidget(TimelineMarker(event["id"] == selected_id))
            detail = QVBoxLayout()
            detail.setSpacing(1)
            first = QLabel(f'{event["timestamp"]} UTC   ·   {event["uid"]}   ·   {event["severity"].upper()}')
            first.setObjectName("monoMeta")
            first.setWordWrap(True)
            second = QLabel(f'{event["classification"]}   /   {event["src_ip"]}:{event["src_port"]} → {event["dst_ip"]}:{event["dst_port"]}')
            second.setObjectName("timelineText")
            second.setWordWrap(True)
            detail.addWidget(first)
            detail.addWidget(second)
            row_layout.addLayout(detail, 1)
            self.entries_layout.addWidget(row)


class PhaseIndicator(QWidget):
    """Three-stage animated progress rail for the investigation workflow."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.phase = 0
        self._anim_progress = 0.0
        self.reduced_motion = False
        self.setFixedHeight(43)

        self._anim = QPropertyAnimation(self, b"animProgress", self)
        self._anim.setDuration(240)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)

    def get_anim_progress(self):
        return self._anim_progress

    def set_anim_progress(self, val):
        self._anim_progress = val
        self.update()

    animProgress = Property(float, get_anim_progress, set_anim_progress)

    def set_reduced_motion(self, enabled):
        self.reduced_motion = bool(enabled)
        if enabled:
            self._anim.stop()
            self._anim_progress = float(self.phase)
            self.update()

    def set_phase(self, phase):
        target = float(max(0, min(3, phase)))
        self.phase = max(0, min(3, phase))
        if self.reduced_motion:
            self._anim_progress = target
            self.update()
            return
        self._anim.stop()
        self._anim.setStartValue(self._anim_progress)
        self._anim.setEndValue(target)
        self._anim.start()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        margin = 10
        width = max(1, self.width() - margin * 2)
        step = width / 3
        y = 10
        labels = (
            ("01 CONTEXT", "02 HYPOTHESIS", "03 SIGN-OFF")
            if step < 155
            else ("01  CONTEXT & EVIDENCE", "02  HYPOTHESIS REVIEW", "03  EXPLANATION & SIGN-OFF")
        )

        # Draw base background rail line
        p.setPen(QPen(LINE, 1))
        p.drawLine(margin + 6, y + 6, int(margin + step * 2 + 6), y + 6)

        # Draw animated filled active progress rail line
        if self._anim_progress > 0:
            fill_len = min(step * 2, (self._anim_progress - 1) * step + (step if self._anim_progress > 1 else 0))
            if fill_len > 0:
                p.setPen(QPen(CYAN, 2))
                p.drawLine(margin + 6, y + 6, int(margin + 6 + fill_len), y + 6)

        for i, text in enumerate(labels):
            x = margin + i * step
            is_active = (i + 1 == self.phase)
            is_done = (i + 1 < self.phase)

            if is_done:
                state_color = CYAN
            elif is_active:
                state_color = CYAN
            else:
                state_color = MUTED

            # Draw outer glow ring for active phase
            if is_active and not self.reduced_motion:
                p.setPen(QPen(QColor(112, 201, 193, 70), 2))
                p.setBrush(Qt.NoBrush)
                p.drawEllipse(QRectF(x - 3, y - 3, 18, 18))

            p.setBrush(SURFACE)
            p.setPen(QPen(state_color, 2 if (is_active or is_done) else 1))
            p.drawEllipse(QRectF(x, y, 12, 12))

            if is_done or is_active:
                p.setPen(Qt.NoPen)
                p.setBrush(state_color)
                p.drawEllipse(QRectF(x + 3, y + 3, 6, 6))

            p.setPen(TEXT if is_active else state_color)
            p.setFont(QFont("Menlo", 8, QFont.Bold if is_active else QFont.DemiBold))
            p.drawText(QRectF(x + 18, y - 1, step - 18, 18), Qt.AlignLeft | Qt.AlignVCenter, text)


class HypothesisEvidenceLinks(QWidget):
    """Draws support and contradiction links using the recorded evidence UIDs."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.supporting = []
        self.contradicting = []
        self.setMinimumHeight(48)

    def set_evidence(self, supporting, contradicting):
        self.supporting = list(supporting or [])
        self.contradicting = list(contradicting or [])
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        for y, label, ids, color in (
            (13, "SUPPORT", self.supporting, CYAN),
            (36, "CONTRADICT", self.contradicting, AMBER),
        ):
            p.setFont(QFont("Menlo", 8, QFont.DemiBold))
            p.setPen(MUTED)
            p.drawText(0, y, label)
            x = 91
            p.setPen(QPen(color, 1))
            p.drawLine(75, y - 3, x - 5, y - 3)
            if not ids:
                p.setPen(MUTED)
                p.setFont(QFont("Arial", 9))
                p.drawText(x, y, "No linked evidence")
                continue
            for uid in ids[:8]:
                text_width = p.fontMetrics().horizontalAdvance(str(uid))
                chip_width = text_width + 13
                p.setBrush(QColor("#e0f2fe") if GlisseMaterial.is_light_mode else QColor("#122021"))
                p.setPen(QPen(color, 1))
                p.drawRoundedRect(QRectF(x, y - 12, chip_width, 17), 2, 2)
                p.setPen(color)
                p.drawText(QRectF(x + 6, y - 12, text_width + 1, 17), Qt.AlignVCenter, str(uid))
                p.drawLine(x + chip_width + 2, y - 3, x + chip_width + 9, y - 3)
                x += chip_width + 13
                if x > self.width() - 75:
                    break


class InvestigationStudioCanvas(QWidget):
    """
    Signature Studio Evidence-to-Hypothesis Relationship Graph Canvas.
    Draws dynamic, verified connections between:
    Event Node -> Retrieved Evidence Nodes -> Competing Hypothesis Nodes.
    Responsive, centered, and scaled to the viewport dimensions.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(240)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMouseTracking(True)
        self.event_node = None
        self.evidence_nodes = []
        self.hypo_nodes = []
        self.hovered_node = None
        self.reduced_motion = False

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)
        self.update()

    def set_case_data(self, event_data: dict, evidence_records: list, hypotheses: list):
        if not event_data:
            self.event_node = None
            self.evidence_nodes = []
            self.hypo_nodes = []
            self.update()
            return

        self.event_node = {
            "id": event_data.get("id", ""),
            "uid": event_data.get("uid", "EVENT"),
            "classification": event_data.get("classification", "Unclassified"),
        }

        self.evidence_nodes = []
        for ev in (evidence_records or [])[:8]:
            self.evidence_nodes.append({
                "id": ev.get("id", ""),
                "uid": ev.get("uid", "EV"),
                "source": (ev.get("source") or "evidence").upper(),
                "fact": ev.get("fact", ""),
            })

        self.hypo_nodes = []
        for idx, h in enumerate((hypotheses or [])[:3]):
            sup_uids = h.get("supporting_uids") or h.get("supporting_evidence_uids") or []
            if isinstance(sup_uids, str):
                try:
                    import json
                    sup_uids = json.loads(sup_uids)
                except Exception:
                    sup_uids = [sup_uids]
            con_uids = h.get("contradicting_uids") or h.get("contradicting_evidence_uids") or []
            if isinstance(con_uids, str):
                try:
                    import json
                    con_uids = json.loads(con_uids)
                except Exception:
                    con_uids = [con_uids]

            self.hypo_nodes.append({
                "id": h.get("id", ""),
                "label": h.get("label", f"H{idx+1}").upper(),
                "status": h.get("status", "UNRESOLVED").upper(),
                "supporting_uids": sup_uids,
                "contradicting_uids": con_uids,
            })

        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()

        from desktop.theme import MATERIALS
        is_light = GlisseMaterial.is_light_mode

        # Canvas Graphite Base
        p.fillRect(0, 0, w, h, QColor(MATERIALS.canvas if is_light else "#0a0e14"))

        # Subtle Technical Grid
        p.setPen(QPen(QColor(0, 0, 0, 10) if is_light else QColor(255, 255, 255, 6), 1))
        for x in range(0, w, 28):
            p.drawLine(x, 0, x, h)
        for y in range(0, h, 28):
            p.drawLine(0, y, w, y)

        # Empty State
        if not self.event_node:
            p.setPen(QPen(QColor(MATERIALS.accent), 1))
            cx, cy = w // 2, h // 2
            p.drawLine(cx - 24, cy, cx + 24, cy)
            p.drawLine(cx, cy - 24, cx, cy + 24)
            p.setPen(QColor(MATERIALS.accent))
            p.setFont(QFont("Menlo", 10, QFont.Bold))
            p.drawText(QRectF(20, cy - 42, w - 40, 22), Qt.AlignCenter, "INVESTIGATION TOPOLOGY & EVIDENCE CANVAS")
            p.setPen(QColor(MATERIALS.text_tertiary))
            p.setFont(QFont("Arial", 9))
            p.drawText(QRectF(20, cy + 14, w - 40, 22), Qt.AlignCenter, "Select an investigation case or candidate event to render relationship topology")
            return

        # Coordinates for 3-tier graph
        pad_x = max(35, int(w * 0.08))
        pad_y = 28

        # Tier 1: Event Node (Left)
        ev_x = pad_x + 40
        ev_y = h // 2

        # Tier 2: Evidence Nodes (Center Column)
        mid_x = w // 2
        n_ev = len(self.evidence_nodes)
        ev_coords = []
        if n_ev > 0:
            ev_spacing = min(44, (h - 2 * pad_y) / max(1, n_ev))
            ev_total_h = (n_ev - 1) * ev_spacing
            ev_start_y = (h - ev_total_h) // 2
            for idx in range(n_ev):
                ev_coords.append((mid_x, int(ev_start_y + idx * ev_spacing)))

        # Tier 3: Hypothesis Nodes (Right Column)
        hypo_x = w - pad_x - 45
        n_hypo = len(self.hypo_nodes)
        hypo_coords = []
        if n_hypo > 0:
            h_spacing = min(64, (h - 2 * pad_y) / max(1, n_hypo))
            h_total_h = (n_hypo - 1) * h_spacing
            h_start_y = (h - h_total_h) // 2
            for idx in range(n_hypo):
                hypo_coords.append((hypo_x, int(h_start_y + idx * h_spacing)))

        # If no evidence nodes exist yet, display waiting banner
        if n_ev == 0:
            p.setPen(QPen(QColor(56, 189, 248, 60), 1, Qt.DashLine))
            p.drawLine(ev_x + 45, ev_y, w - pad_x - 40, ev_y)
            p.setPen(QColor("#94a3b8"))
            p.setFont(QFont("Menlo", 9))
            p.drawText(QRectF(ev_x + 50, ev_y - 20, w - ev_x - pad_x - 80, 40), Qt.AlignCenter, "◌ Awaiting evidence extraction · Click 'Run Investigation' to initiate multi-agent workflow")

        # Draw Curves from Event Node to Evidence Nodes
        for cx, cy in ev_coords:
            path = QPainterPath()
            path.moveTo(ev_x + 45, ev_y)
            path.cubicTo(ev_x + (cx - ev_x) * 0.5, ev_y, cx - (cx - ev_x) * 0.5, cy, cx - 45, cy)
            p.setPen(QPen(QColor(56, 189, 248, 85), 1.5))
            p.drawPath(path)

        # Draw Curves from Evidence Nodes to Hypothesis Nodes based on actual evidence associations
        if ev_coords and hypo_coords:
            drawn_edges = set()
            for h_idx, (hx, hy) in enumerate(hypo_coords):
                h_data = self.hypo_nodes[h_idx]
                h_stat = h_data.get("status", "UNRESOLVED")
                sup_uids = set(str(u).strip().upper() for u in h_data.get("supporting_uids", []))
                con_uids = set(str(u).strip().upper() for u in h_data.get("contradicting_uids", []))

                for ev_idx, (cx, cy) in enumerate(ev_coords):
                    ev_uid = str(self.evidence_nodes[ev_idx].get("uid", "")).strip().upper()
                    ev_id = str(self.evidence_nodes[ev_idx].get("id", "")).strip().upper()

                    is_sup = (ev_uid in sup_uids) or (ev_id in sup_uids)
                    is_con = (ev_uid in con_uids) or (ev_id in con_uids)

                    if is_sup or is_con:
                        drawn_edges.add(ev_idx)
                        if is_sup:
                            edge_col = QColor(16, 185, 129, 140)  # Green for supported
                        else:
                            edge_col = QColor(244, 63, 94, 140)   # Red for refuted

                        path = QPainterPath()
                        path.moveTo(cx + 45, cy)
                        path.cubicTo(cx + (hx - cx) * 0.5, cy, hx - (hx - cx) * 0.5, hy, hx - 45, hy)
                        p.setPen(QPen(edge_col, 2.0))
                        p.drawPath(path)

            # Fallback for evidence nodes without explicit hypothesis mapping
            for ev_idx, (cx, cy) in enumerate(ev_coords):
                if ev_idx not in drawn_edges and hypo_coords:
                    target_idx = ev_idx % len(hypo_coords)
                    hx, hy = hypo_coords[target_idx]
                    path = QPainterPath()
                    path.moveTo(cx + 45, cy)
                    path.cubicTo(cx + (hx - cx) * 0.5, cy, hx - (hx - cx) * 0.5, hy, hx - 45, hy)
                    p.setPen(QPen(QColor(148, 163, 184, 50), 1.0, Qt.DotLine))
                    p.drawPath(path)

        # Render Event Node (Left)
        p.setBrush(QColor("#ffffff" if is_light else "#0f172a"))
        p.setPen(QPen(QColor(MATERIALS.accent), 2))
        p.drawRoundedRect(QRectF(ev_x - 45, ev_y - 20, 90, 40), 6, 6)
        p.setPen(QColor(MATERIALS.text_primary if is_light else "#ffffff"))
        p.setFont(QFont("Menlo", 8, QFont.Bold))
        p.drawText(QRectF(ev_x - 45, ev_y - 18, 90, 16), Qt.AlignCenter, "EVENT")
        p.setFont(QFont("Menlo", 7))
        p.setPen(QColor(MATERIALS.accent))
        p.drawText(QRectF(ev_x - 45, ev_y + 1, 90, 15), Qt.AlignCenter, self.event_node["uid"][:10])

        # Render Evidence Nodes (Middle)
        for idx, (cx, cy) in enumerate(ev_coords):
            ev_data = self.evidence_nodes[idx]
            p.setBrush(QColor("#ffffff" if is_light else "#111827"))
            p.setPen(QPen(QColor(79, 70, 229, 200) if is_light else QColor(129, 140, 248, 160), 1.2))
            p.drawRoundedRect(QRectF(cx - 45, cy - 14, 90, 28), 5, 5)
            p.setPen(QColor("#4f46e5" if is_light else "#a78bfa"))
            p.setFont(QFont("Menlo", 7, QFont.Bold))
            p.drawText(QRectF(cx - 45, cy - 12, 90, 12), Qt.AlignCenter, ev_data["source"][:11])
            p.setPen(QColor(MATERIALS.text_primary if is_light else "#e2e8f0"))
            p.setFont(QFont("Menlo", 7))
            p.drawText(QRectF(cx - 45, cy + 1, 90, 12), Qt.AlignCenter, ev_data["uid"][:11])

        # Render Hypothesis Nodes (Right)
        for idx, (hx, hy) in enumerate(hypo_coords):
            hypo_data = self.hypo_nodes[idx] if idx < len(self.hypo_nodes) else {"label": f"H{idx+1}", "status": "UNRESOLVED"}
            h_stat = hypo_data.get("status", "UNRESOLVED")
            if h_stat == "SUPPORTED":
                node_col = QColor(MATERIALS.hypothesis_supported)
            elif h_stat == "REFUTED":
                node_col = QColor(MATERIALS.hypothesis_refuted)
            else:
                node_col = QColor(MATERIALS.hypothesis_unresolved)

            p.setBrush(QColor("#ffffff" if is_light else "#131c26"))
            p.setPen(QPen(node_col, 1.8))
            p.drawRoundedRect(QRectF(hx - 45, hy - 17, 90, 34), 6, 6)
            p.setPen(QColor(MATERIALS.text_primary if is_light else "#ffffff"))
            p.setFont(QFont("Menlo", 8, QFont.Bold))
            p.drawText(QRectF(hx - 45, hy - 15, 90, 15), Qt.AlignCenter, f"H{idx+1} · {hypo_data['label'][:8]}")
            p.setPen(node_col)
            p.setFont(QFont("Menlo", 7, QFont.Bold))
            p.drawText(QRectF(hx - 45, hy + 1, 90, 14), Qt.AlignCenter, h_stat[:10])
