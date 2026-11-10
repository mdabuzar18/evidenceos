import json
from datetime import timezone

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QPushButton, QScrollArea, QSplitter, QVBoxLayout,
    QWidget, QSizePolicy,
)

from app.database.session import SessionLocal
from app.models.entities import (
    AgentExecution, Alert, Dataset, DomainReputationRecord, EvidenceLedgerEntry,
    Finding, Investigation, NetworkEntity, NetworkRelationship,
)
from desktop.widgets.forensic_components import AvailabilityStrip, EventFingerprint, EventTimeline
from desktop.widgets.glass import GlassSearchField
from desktop.widgets.animation_helpers import AnimationManager


class OverviewView(QWidget):
    """Event Intelligence workspace backed only by persisted records."""

    investigate_event = Signal(str)
    navigate_to_tab = Signal(int)  # retained for existing desktop callers

    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_event_uid = ""
        self.selected_alert_id = None
        self._all_alerts_data = []
        self._event_by_id = {}
        self._init_ui()
        self.refresh_telemetry()

    def _init_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)

        heading = QHBoxLayout()
        title_stack = QVBoxLayout()
        title = QLabel("Event Intelligence")
        title.setObjectName("pageTitle")
        subtitle = QLabel("Persisted detection records · select an event to inspect its evidence context")
        subtitle.setObjectName("pageSubtitle")
        title_stack.addWidget(title)
        title_stack.addWidget(subtitle)
        heading.addLayout(title_stack)
        heading.addStretch(1)
        self.lbl_alert_count = QLabel("0 EVENTS")
        self.lbl_alert_count.setObjectName("monoMeta")
        heading.addWidget(self.lbl_alert_count)
        self.btn_investigate = QPushButton("Investigate Selected Event  →")
        self.btn_investigate.setObjectName("primaryAction")
        self.btn_investigate.setEnabled(False)
        self.btn_investigate.clicked.connect(self._investigate_selected)
        heading.addWidget(self.btn_investigate)
        root.addLayout(heading)

        splitter = QSplitter(Qt.Horizontal)
        splitter.setObjectName("eventWorkspaceSplitter")
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(1)
        self.workspace_splitter = splitter

        queue = QFrame()
        queue.setObjectName("queueSurface")
        queue.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        queue_layout = QVBoxLayout(queue)
        queue_layout.setContentsMargins(13, 12, 12, 12)
        queue_layout.setSpacing(8)
        queue_layout.setAlignment(Qt.AlignTop)
        queue_head = QHBoxLayout()
        queue_title = QLabel("EVENT QUEUE")
        queue_title.setObjectName("sectionEyebrow")
        self.lbl_visible_count = QLabel("0 visible")
        self.lbl_visible_count.setObjectName("quietMeta")
        queue_head.addWidget(queue_title)
        queue_head.addStretch(1)
        queue_head.addWidget(self.lbl_visible_count)
        queue_layout.addLayout(queue_head)

        self.txt_filter = QLineEdit()
        GlassSearchField.apply(self.txt_filter)
        self.txt_filter.setPlaceholderText("Search IP, event ID or detection")
        self.txt_filter.textChanged.connect(self._apply_filters)
        queue_layout.addWidget(self.txt_filter)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self.combo_severity = QComboBox()
        self.combo_severity.addItems(["Any severity", "Critical", "High", "Medium", "Low"])
        self.combo_severity.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self.combo_severity, 1)
        self.combo_status = QComboBox()
        self.combo_status.addItems(["Any status", "Not started", "Open", "Investigating", "Verified", "Closed"])
        self.combo_status.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self.combo_status, 1)
        self.combo_sort = QComboBox()
        self.combo_sort.addItems(["Newest", "Oldest", "Severity"])
        self.combo_sort.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self.combo_sort)
        queue_layout.addLayout(filter_row)

        self.event_list = QListWidget()
        self.event_list.setObjectName("eventQueue")
        self.event_list.setSelectionMode(QListWidget.SingleSelection)
        self.event_list.setSpacing(4)
        self.event_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.event_list.currentItemChanged.connect(self._on_event_selected)
        queue_layout.addWidget(self.event_list)

        self.empty_state = QLabel("No alert records are available. Import telemetry or create a persisted alert to begin.")
        self.empty_state.setObjectName("emptyState")
        self.empty_state.setWordWrap(True)
        self.empty_state.setAlignment(Qt.AlignCenter)
        queue_layout.addWidget(self.empty_state)
        queue_layout.addStretch(1)

        refresh_row = QHBoxLayout()
        refresh_row.addStretch(1)
        self.btn_refresh = QPushButton("Refresh records")
        self.btn_refresh.setObjectName("quietAction")
        self.btn_refresh.clicked.connect(self.refresh_telemetry)
        refresh_row.addWidget(self.btn_refresh)
        queue_layout.addLayout(refresh_row)
        splitter.addWidget(queue)

        detail_scroll = QScrollArea()
        detail_scroll.setObjectName("eventDetailScroll")
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        detail_scroll.setFrameShape(QFrame.NoFrame)
        detail = QWidget()
        detail.setObjectName("eventDetail")
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(14, 0, 0, 0)
        detail_layout.setSpacing(10)

        self.fingerprint = EventFingerprint()
        detail_layout.addWidget(self.fingerprint)

        self.availability_header_widget = QWidget()
        availability_header = QHBoxLayout(self.availability_header_widget)
        availability_header.setContentsMargins(0, 0, 0, 0)
        availability_label = QLabel("EVIDENCE AVAILABILITY")
        availability_label.setObjectName("sectionEyebrow")
        self.lbl_availability_source = QLabel("LOCAL RECORD CHECK")
        self.lbl_availability_source.setObjectName("quietMeta")
        availability_header.addWidget(availability_label)
        availability_header.addStretch(1)
        availability_header.addWidget(self.lbl_availability_source)
        detail_layout.addWidget(self.availability_header_widget)
        self.availability = AvailabilityStrip()
        detail_layout.addWidget(self.availability)

        self.timeline = EventTimeline()
        detail_layout.addWidget(self.timeline)

        self.detail_empty = QLabel("Select an event in the queue to inspect its fingerprint and locally available context.")
        self.detail_empty.setObjectName("emptyHint")
        self.detail_empty.setWordWrap(True)
        detail_layout.addWidget(self.detail_empty)
        self.availability_header_widget.setVisible(False)
        self.availability.setVisible(False)
        self.timeline.setVisible(False)
        detail_layout.addStretch(1)
        detail_scroll.setWidget(detail)
        splitter.addWidget(detail_scroll)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([365, 820])
        root.addWidget(splitter, 1)

        self.lbl_selected = QLabel("No event selected.")
        self.lbl_selected.setObjectName("detailLine")
        self.lbl_selected.setVisible(False)

    @staticmethod
    def _event_uid(alert):
        return f"EVT-{alert.id[:8].upper()}"

    @staticmethod
    def _format_timestamp(timestamp):
        if timestamp is None:
            return "Time not recorded"
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _is_synthetic(alert, dataset_name=""):
        source = (alert.source_dataset_id or "").lower()
        source_info = f"{source} {dataset_name.lower()}"
        return not source or any(marker in source_info for marker in ("sample", "demo", "benchmark", "synthetic"))

    def _event_data(self, alert, investigation_status, dataset_name=""):
        return {
            "id": alert.id,
            "uid": self._event_uid(alert),
            "timestamp": self._format_timestamp(alert.timestamp),
            "timestamp_sort": alert.timestamp,
            "src_ip": alert.src_ip or "—",
            "src_port": alert.src_port or 0,
            "dst_ip": alert.dst_ip or "—",
            "dst_port": alert.dst_port or 0,
            "protocol": alert.protocol or "—",
            "classification": alert.attack_category or "Unclassified",
            "severity": (alert.severity or "unknown").lower(),
            "confidence": alert.confidence,
            "status": investigation_status or "Not started",
            "synthetic": self._is_synthetic(alert, dataset_name),
            "raw_features_json": alert.raw_features_json,
        }

    def refresh_telemetry(self):
        preferred_id = self.selected_alert_id
        try:
            db = SessionLocal()
            try:
                alerts = db.query(Alert).order_by(Alert.timestamp.desc()).all()
                investigations = {i.alert_id: i.status for i in db.query(Investigation).all()}
                datasets = {d.id: d.name for d in db.query(Dataset).all()}
                self._all_alerts_data = [
                    self._event_data(a, investigations.get(a.id), datasets.get(a.source_dataset_id, ""))
                    for a in alerts
                ]
            finally:
                db.close()
            self.lbl_alert_count.setText(f"{len(self._all_alerts_data):02d} PERSISTED EVENTS")
            self._populate_queue(self._filtered_events(), preferred_id)
        except Exception:
            self._all_alerts_data = []
            self._event_by_id = {}
            self.lbl_alert_count.setText("RECORD RETRIEVAL FAILED")
            self.empty_state.setText("Alert records could not be retrieved. Check the local database connection.")
            self.empty_state.setVisible(True)
            self.event_list.setVisible(False)
            self.btn_investigate.setEnabled(False)
            self._clear_detail()

    def _filtered_events(self):
        term = self.txt_filter.text().strip().lower()
        severity = self.combo_severity.currentText().lower()
        status = self.combo_status.currentText().lower()
        events = []
        for event in self._all_alerts_data:
            text = " ".join((event["uid"], event["src_ip"], event["dst_ip"], event["classification"], event["protocol"])).lower()
            if term and term not in text:
                continue
            if severity != "any severity" and event["severity"] != severity:
                continue
            if status != "any status" and event["status"].lower().replace("_", " ") != status:
                continue
            events.append(event)
        sort = self.combo_sort.currentText()
        if sort == "Oldest":
            events.sort(key=lambda e: e["timestamp_sort"] or 0)
        elif sort == "Severity":
            rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            events.sort(key=lambda e: (rank.get(e["severity"], 4), e["timestamp_sort"] or 0), reverse=False)
        else:
            events.sort(key=lambda e: e["timestamp_sort"] or 0, reverse=True)
        return events

    def _apply_filters(self, *_):
        selected = self.selected_alert_id
        self._populate_queue(self._filtered_events(), selected)

    def _populate_queue(self, events, preferred_id=None):
        self.event_list.blockSignals(True)
        self.event_list.clear()
        self._event_by_id = {event["id"]: event for event in events}
        for index, event in enumerate(events, start=1):
            item = QListWidgetItem()
            item.setData(Qt.UserRole, event["id"])
            item.setSizeHint(self._queue_row_size())
            self.event_list.addItem(item)
            self.event_list.setItemWidget(item, self._make_queue_row(event, index))
        self.event_list.setVisible(bool(events))
        if events:
            AnimationManager.instance().fade_in(self.event_list, 150)
        self.empty_state.setVisible(not events)
        self.empty_state.setText(
            "No alert records are available. Import telemetry or create a persisted alert to begin."
            if not self._all_alerts_data else "No events match these filters. Adjust the search or filters."
        )
        self.lbl_visible_count.setText(f"{len(events)} visible")
        self.event_list.blockSignals(False)
        target = next((i for i in range(self.event_list.count()) if self.event_list.item(i).data(Qt.UserRole) == preferred_id), -1) if preferred_id else -1
        if target >= 0:
            self.event_list.setCurrentRow(target)
            self._on_event_selected(self.event_list.currentItem())
        else:
            self.selected_alert_id = None
            self.selected_event_uid = ""
            self.btn_investigate.setEnabled(False)
            self._clear_detail()
        self._fit_queue_height(len(events))

    def _queue_row_size(self):
        from PySide6.QtCore import QSize
        return QSize(max(180, self.event_list.viewport().width() - 8), 86)

    def _make_queue_row(self, event, index):
        row = QFrame()
        row.setObjectName("eventQueueRow")
        layout = QVBoxLayout(row)
        layout.setContentsMargins(10, 7, 10, 7)
        layout.setSpacing(3)
        head = QHBoxLayout()
        uid = QLabel(f"{index:02d}  {event['uid']}")
        uid.setObjectName("instrumentId")
        severity = QLabel(event["severity"].upper())
        severity.setObjectName("queueSeverity")
        severity.setProperty("severity", event["severity"])
        head.addWidget(uid, 1)
        head.addWidget(severity)
        layout.addLayout(head)
        kind = QLabel(event["classification"] + ("  ·  SYNTHETIC" if event["synthetic"] else ""))
        kind.setObjectName("queueDetection")
        kind.setWordWrap(False)
        kind.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        layout.addWidget(kind)
        route = QLabel(f"{event['src_ip']}:{event['src_port']}  →  {event['dst_ip']}:{event['dst_port']}   ·   {event['protocol']}")
        route.setObjectName("queueRoute")
        route.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        layout.addWidget(route)
        status_label = event["status"].replace("_", " ").upper()
        meta = QLabel(f"{event['timestamp']} UTC   ·   INVESTIGATION {status_label}")
        meta.setObjectName("queueMeta")
        layout.addWidget(meta)
        return row

    def _fit_queue_height(self, count):
        # Keep a small queue instrument; let it scroll when records exceed the viewport.
        self.event_list.setFixedHeight(min(430, max(102, count * 90 + 6)))

    def _on_event_selected(self, current, _previous=None):
        if current is None:
            self.selected_alert_id = None
            self.selected_event_uid = ""
            self.btn_investigate.setEnabled(False)
            self._clear_detail()
            return
        alert_id = current.data(Qt.UserRole)
        event = self._event_by_id.get(alert_id)
        if not event:
            return
        self.selected_alert_id = alert_id
        self.selected_event_uid = event["uid"]
        self.btn_investigate.setEnabled(True)
        self.detail_empty.setVisible(False)
        self.availability_header_widget.setVisible(True)
        self.availability.setVisible(True)
        self.timeline.setVisible(True)
        self.fingerprint.show_event(event)
        AnimationManager.instance().fade_in(self.fingerprint, 160)
        self._load_event_context(event)

    def _load_event_context(self, event):
        statuses = {}
        raw_state = "NOT AVAILABLE"
        raw_detail = ""
        try:
            raw = json.loads(event.get("raw_features_json") or "{}")
            if isinstance(raw, dict) and raw:
                raw_state, raw_detail = "AVAILABLE", f"{len(raw)} fields"
            elif raw:
                raw_state = "AVAILABLE"
        except (TypeError, ValueError, json.JSONDecodeError):
            raw_state = "RETRIEVAL FAILED"
        statuses["Traffic"] = (raw_state, raw_detail)
        related = []
        try:
            db = SessionLocal()
            try:
                topology_ips = {row.ip_address for row in db.query(NetworkEntity).filter(NetworkEntity.ip_address.in_([event["src_ip"], event["dst_ip"]])).all()}
                relationship = db.query(NetworkRelationship).filter(
                    NetworkRelationship.src_ip == event["src_ip"], NetworkRelationship.dst_ip == event["dst_ip"]
                ).first()
                topology_count = len(topology_ips) + (1 if relationship else 0)
                statuses["Topology"] = ("AVAILABLE", f"{topology_count} records") if topology_count else ("NOT AVAILABLE", "")

                related_alerts = db.query(Alert).filter(
                    Alert.id != event["id"],
                    ((Alert.src_ip == event["src_ip"]) | (Alert.dst_ip == event["src_ip"]) |
                     (Alert.src_ip == event["dst_ip"]) | (Alert.dst_ip == event["dst_ip"]))
                ).order_by(Alert.timestamp.asc()).all()
                related = [self._event_data(a, "Related event") for a in related_alerts]
                statuses["Related events"] = ("AVAILABLE", f"{len(related)} records") if related else ("NOT AVAILABLE", "")

                inv = db.query(Investigation).filter(Investigation.alert_id == event["id"]).first()
                domain_records = []
                if inv:
                    domain_records = db.query(DomainReputationRecord).filter(DomainReputationRecord.investigation_id == inv.id).all()
                raw = json.loads(event.get("raw_features_json") or "{}")
                has_domain = any("dns" in str(k).lower() or "domain" in str(k).lower() for k in raw.keys()) if isinstance(raw, dict) else False
                if domain_records:
                    statuses["DNS / domain"] = ("AVAILABLE", f"{len(domain_records)} records")
                elif has_domain:
                    statuses["DNS / domain"] = ("AVAILABLE", "event fields")
                else:
                    statuses["DNS / domain"] = ("NOT AVAILABLE", "")

                has_model_explanation = False
                if inv:
                    entries = db.query(EvidenceLedgerEntry).filter(EvidenceLedgerEntry.investigation_id == inv.id).all()
                    for entry in entries:
                        try:
                            payload = json.loads(entry.raw_payload_json or "{}")
                        except (ValueError, TypeError):
                            continue
                        if isinstance(payload, dict) and any(k.lower() in {"shap", "shap_values", "feature_attributions"} for k in payload):
                            has_model_explanation = True
                    if not has_model_explanation:
                        executions = db.query(AgentExecution).filter(AgentExecution.investigation_id == inv.id).all()
                        for execution in executions:
                            try:
                                payload = json.loads(execution.output_payload_json or "{}")
                            except (ValueError, TypeError):
                                continue
                            if isinstance(payload, dict) and any("shap" in k.lower() or "attribution" in k.lower() for k in payload):
                                has_model_explanation = True
                                break
                statuses["Model explanation"] = ("AVAILABLE", "recorded") if has_model_explanation else ("NOT AVAILABLE", "")
            finally:
                db.close()
        except Exception:
            for key in ("Topology", "Related events", "DNS / domain", "Model explanation"):
                statuses[key] = ("RETRIEVAL FAILED", "")

        self.availability.set_statuses(statuses)
        self.timeline.set_events(related, event["id"], event)

    def _clear_detail(self):
        self.detail_empty.setVisible(True)
        self.availability_header_widget.setVisible(False)
        self.availability.setVisible(False)
        self.timeline.setVisible(False)
        self.fingerprint.show_event(None)
        self.availability.set_statuses({})
        self.timeline.set_events([], None, None)

    def _investigate_selected(self):
        if self.selected_alert_id:
            self.investigate_event.emit(self.selected_alert_id)
