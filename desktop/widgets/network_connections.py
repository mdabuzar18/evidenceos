"""Compact, expandable source-to-destination view from real stored records."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPushButton, QVBoxLayout

from desktop.widgets.glass import GlassEvidenceCard


class NetworkConnectionWidget(GlassEvidenceCard):
    eventActivated = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        header = QHBoxLayout()
        title = QLabel("NETWORK RELATIONSHIPS · OBSERVED AND STORED")
        title.setObjectName("sectionEyebrow")
        self.summary = QLabel("No investigation selected")
        self.summary.setObjectName("quietMeta")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.summary)
        layout.addLayout(header)
        self.list = QListWidget()
        self.list.setMaximumHeight(190)
        self.list.currentRowChanged.connect(self._select)
        layout.addWidget(self.list)
        footer = QHBoxLayout()
        self.detail = QLabel("Observed telemetry is grouped by source, destination, and protocol. Stored topology without provenance is labeled as such.")
        self.detail.setWordWrap(True)
        self.detail.setObjectName("quietMeta")
        self.open_button = QPushButton("Open related alert")
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(self._open)
        footer.addWidget(self.detail, 1)
        footer.addWidget(self.open_button)
        layout.addLayout(footer)
        self._items = []

    def set_relationships(self, result):
        self._items = list((result or {}).get("relationships", []))
        self.list.clear()
        for row in self._items:
            source = _host(row["source_ip"], row["source_metadata"])
            target = _host(row["destination_ip"], row["destination_metadata"])
            ports = ",".join(map(str, row["ports"])) or "port unknown"
            if row["relationship_type"] == "observed_telemetry":
                label = f"OBSERVED · {source} → {target} · {row['protocol']}:{ports} · {row['related_event_count']} event(s)"
            else:
                label = f"STORED TOPOLOGY · PROVENANCE UNKNOWN · {source} → {target} · {row['protocol']}:{ports} · {row.get('topology_relation', 'relation unknown')}"
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, row)
            self.list.addItem(item)
        observed = sum(x["related_event_count"] for x in self._items)
        self.summary.setText(f"{len(self._items)} relationships · {observed} observed alert records" if self._items else "No related communication records")
        self.open_button.setEnabled(False)
        self.detail.setText("No related telemetry or topology records are available." if not self._items else "Select a relationship to inspect its evidence and open a related alert.")

    def _select(self, index):
        valid = 0 <= index < len(self._items)
        self.open_button.setEnabled(valid and bool(self._items[index]["event_ids"]) if valid else False)
        if valid:
            row = self._items[index]
            source = _host(row["source_ip"], row["source_metadata"])
            target = _host(row["destination_ip"], row["destination_metadata"])
            ref = ", ".join(row["event_ids"][:4]) or "no event evidence references"
            self.detail.setText(f"{source} → {target} · {row['relationship_type'].replace('_', ' ')} · Event IDs: {ref}")

    def _open(self):
        index = self.list.currentRow()
        if 0 <= index < len(self._items) and self._items[index]["event_ids"]:
            self.eventActivated.emit(self._items[index]["event_ids"][0])


def _host(ip, metadata):
    return f"{metadata.get('hostname')} ({ip})" if metadata.get("known") and metadata.get("hostname") else f"{metadata.get('device_role', 'Unknown')} ({ip})"
