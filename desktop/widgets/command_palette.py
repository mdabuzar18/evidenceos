"""Global Search & Command Palette (Ctrl+K) for EVIDENCEOS."""

from typing import Any, Dict, List

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout,
)

from app.database.session import SessionLocal
from app.models.entities import Alert, Investigation
from desktop.theme import MATERIALS


class CommandPaletteDialog(QDialog):
    """Quick-jump search modal across tabs, persisted events, investigations, and IPs."""

    navigate_tab = Signal(int)
    open_alert = Signal(str)
    open_case = Signal(str)
    open_threat_intel = Signal(str)

    TAB_ENTRIES = [
        (0, "Tab: Alerts (Event Intelligence)"),
        (1, "Tab: Dataset Manager"),
        (2, "Tab: Model Training"),
        (3, "Tab: Investigations"),
        (4, "Tab: Evidence Explorer"),
        (5, "Tab: Explainability & SHAP"),
        (6, "Tab: Research Evaluation"),
        (7, "Tab: Threat Intelligence"),
        (8, "Tab: Reports (Forensic Dossier Studio)"),
        (9, "Tab: Settings & Diagnostics"),
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("EVIDENCEOS · Command Palette (Ctrl+K)")
        self.setMinimumSize(540, 380)
        self._all_items: List[Dict[str, Any]] = []
        self._init_ui()
        self._load_index()
        self._filter("")

    def _init_ui(self):
        self.setStyleSheet(
            f"QDialog {{ background: {MATERIALS.background}; color: {MATERIALS.text_primary}; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(8)

        hint = QLabel("Jump to workspace tab, EVT-ID, CASE-ID, or IP address:")
        hint.setStyleSheet(f"color: {MATERIALS.text_muted}; font-size: 10px; font-family: monospace;")
        layout.addWidget(hint)

        self.txt_query = QLineEdit()
        self.txt_query.setPlaceholderText("Type to search (e.g., EVT-, CASE-, 192.168, Reports)...")
        self.txt_query.textChanged.connect(self._filter)
        self.txt_query.returnPressed.connect(self._activate_current)
        layout.addWidget(self.txt_query)

        self.results = QListWidget()
        self.results.itemActivated.connect(self._on_item_activated)
        layout.addWidget(self.results, 1)

    def _load_index(self):
        self._all_items = [
            {"kind": "tab", "id": idx, "label": label, "search": label.lower()}
            for idx, label in self.TAB_ENTRIES
        ]
        db = SessionLocal()
        try:
            alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(100).all()
            for a in alerts:
                uid = f"EVT-{a.id[:8].upper()}"
                lbl = f"Event {uid} · {a.attack_category or 'Detection'} · {a.src_ip} → {a.dst_ip} ({a.severity})"
                self._all_items.append({"kind": "alert", "id": a.id, "label": lbl, "search": lbl.lower()})
            cases = db.query(Investigation).order_by(Investigation.created_at.desc()).limit(50).all()
            for c in cases:
                cid = f"CASE-{c.id[:8].upper()}"
                lbl = f"Case {cid} · {c.status or 'open'} · {(c.summary or '')[:60]}"
                self._all_items.append({"kind": "case", "id": c.id, "label": lbl, "search": lbl.lower()})
        except Exception:
            pass
        finally:
            db.close()

    def _filter(self, text: str):
        q = text.strip().lower()
        self.results.clear()
        matches = [it for it in self._all_items if not q or q in it["search"]][:40]
        for it in matches:
            item = QListWidgetItem(it["label"])
            item.setData(Qt.UserRole, it)
            self.results.addItem(item)
        if not matches and q:
            item = QListWidgetItem(f"Lookup '{text.strip()}' in Threat Intelligence")
            item.setData(Qt.UserRole, {"kind": "ioc", "id": text.strip(), "label": text.strip()})
            self.results.addItem(item)
        if self.results.count() > 0:
            self.results.setCurrentRow(0)

    def _activate_current(self):
        cur = self.results.currentItem()
        if cur:
            self._on_item_activated(cur)

    def _on_item_activated(self, item: QListWidgetItem):
        data = item.data(Qt.UserRole)
        if not data:
            return
        kind = data.get("kind")
        if kind == "tab":
            self.navigate_tab.emit(int(data["id"]))
        elif kind == "alert":
            self.open_alert.emit(str(data["id"]))
        elif kind == "case":
            self.open_case.emit(str(data["id"]))
        elif kind == "ioc":
            self.open_threat_intel.emit(str(data["id"]))
        self.accept()
