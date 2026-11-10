"""Interactive chronological view for service-produced forensic timeline items."""

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, Signal
from PySide6.QtWidgets import (
    QGraphicsOpacityEffect, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
    QPushButton, QVBoxLayout,
)

from desktop.widgets.glass import GlassEvidenceCard


class AttackTimelineWidget(GlassEvidenceCard):
    recordActivated = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(7)
        header = QHBoxLayout()
        title = QLabel("ATTACK TIMELINE · OBSERVATIONS AND CORRELATIONS")
        title.setObjectName("sectionEyebrow")
        self.count = QLabel("No timeline loaded")
        self.count.setObjectName("quietMeta")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.count)
        root.addLayout(header)
        self.list = QListWidget()
        self.list.setMaximumHeight(235)
        self.list.currentRowChanged.connect(self._on_row_changed)
        root.addWidget(self.list)
        footer = QHBoxLayout()
        self.detail = QLabel("Every row is backed by persisted records. Shared endpoints indicate correlation, not causation.")
        self.detail.setWordWrap(True)
        self.detail.setObjectName("quietMeta")
        self.open_button = QPushButton("Open selected record")
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(self._activate_selected)
        footer.addWidget(self.detail, 1)
        footer.addWidget(self.open_button)
        root.addLayout(footer)
        self._items = []
        self.reduced_motion = False
        self._opacity = QGraphicsOpacityEffect(self.list)
        self._opacity.setOpacity(1.0)
        self.list.setGraphicsEffect(self._opacity)
        self._reveal = QPropertyAnimation(self._opacity, b"opacity", self)
        self._reveal.setDuration(190)
        self._reveal.setEasingCurve(QEasingCurve.OutCubic)

    def set_reduced_motion(self, enabled):
        self.reduced_motion = bool(enabled)

    def set_timeline(self, timeline):
        self._items = list((timeline or {}).get("items", []))
        self.list.clear()
        for record in self._items:
            kind = record.get("kind", "record").replace("_", " ").upper()
            stamp = record.get("occurred_at") or "OBSERVED TIME MISSING"
            identity = record.get("event_uid") or record.get("evidence_uid") or record.get("finding_uid") or record.get("record_id", "")
            description = record.get("classification") or record.get("source") or record.get("description") or record.get("observed_fact", "")
            basis = record.get("correlation_basis")
            refs = ", ".join(record.get("evidence_refs", []))
            line = f"{stamp}  ·  {kind}  ·  {identity}  ·  {description}"
            if basis:
                line += f"  ·  {basis}"
            if refs:
                line += f"  ·  Evidence {refs}"
            item = QListWidgetItem(line)
            item.setData(Qt.UserRole, record)
            self.list.addItem(item)
        missing = len((timeline or {}).get("missing_temporal_information", []))
        self.count.setText(
            f"{len(self._items)} records · {missing} missing event times"
            if self._items else "No related events or investigation records."
        )
        self.open_button.setEnabled(False)
        self.detail.setText(
            "Chronology uses recorded timestamps; correlated records are not asserted to be causal."
            if self._items else "No timeline records are available for this investigation."
        )
        if self._items and not self.reduced_motion:
            self._reveal.stop()
            self._reveal.setStartValue(0.55)
            self._reveal.setEndValue(1.0)
            self._reveal.start()

    def _on_row_changed(self, row):
        self.open_button.setEnabled(0 <= row < len(self._items))
        if 0 <= row < len(self._items):
            record = self._items[row]
            refs = ", ".join(record.get("evidence_refs", [])) or "no evidence references"
            self.detail.setText(f"{record.get('kind', '').replace('_', ' ').title()} · {refs} · causal interpretation not inferred")

    def _activate_selected(self):
        row = self.list.currentRow()
        if 0 <= row < len(self._items):
            self.recordActivated.emit(self._items[row])
