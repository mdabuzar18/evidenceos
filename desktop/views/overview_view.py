import json
from datetime import timezone

from PySide6.QtCore import Qt, Signal, QTimer, QRectF, QSize, QThreadPool
from PySide6.QtGui import QFont, QPainter, QColor, QPen
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QProgressBar, QPushButton,
    QScrollArea, QSplitter, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout,
    QWidget, QSizePolicy, QStyledItemDelegate, QStyle,
)
from desktop.workers import AsyncWorker

from app.database.session import SessionLocal
from app.models.entities import (
    AgentExecution, Alert, Dataset, DomainReputationRecord, EvidenceLedgerEntry,
    Finding, Investigation, NetworkEntity, NetworkRelationship,
)
from desktop.theme import MATERIALS
from desktop.widgets.forensic_components import AvailabilityStrip, EventFingerprint, EventTimeline
from desktop.widgets.glass import GlassSearchField, GlisseMaterial
from desktop.widgets.animation_helpers import AnimationManager


class EventQueueDelegate(QStyledItemDelegate):
    """Virtualized custom painter for Event Queue cards (scales to 10k+ alerts)."""

    def sizeHint(self, option, index):
        return QSize(max(180, option.rect.width()), 86)

    def paint(self, painter: QPainter, option, index):
        payload = index.data(Qt.UserRole + 1)
        if not payload:
            super().paint(painter, option, index)
            return
        row_num, event = payload
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)

        r = option.rect.adjusted(2, 2, -2, -2)
        is_selected = bool(option.state & QStyle.State_Selected)
        is_hover = bool(option.state & QStyle.State_MouseOver)

        bg = QColor(MATERIALS.glass_active if is_selected else (MATERIALS.canvas if is_hover else MATERIALS.subsurface))
        border = QColor(MATERIALS.accent if is_selected else MATERIALS.edge_border)
        painter.setPen(QPen(border, 1.2 if is_selected else 1.0))
        painter.setBrush(bg)
        painter.drawRoundedRect(r, 6, 6)

        pad_x = r.left() + 10
        inner_w = max(60, r.width() - 20)

        # Row 1: UID + Severity pill
        sev = (event.get("severity") or "low").lower()
        sev_colors = {
            "critical": (MATERIALS.severity_critical, MATERIALS.severity_critical_bg, MATERIALS.severity_critical_border),
            "high": (MATERIALS.severity_high, MATERIALS.severity_high_bg, MATERIALS.severity_high_border),
            "medium": (MATERIALS.severity_medium, MATERIALS.severity_medium_bg, MATERIALS.severity_medium_border),
        }
        fg_s, bg_s, bd_s = sev_colors.get(sev, (MATERIALS.severity_low, MATERIALS.severity_low_bg, MATERIALS.severity_low_border))
        sev_txt = sev.upper()
        painter.setFont(QFont("Menlo", 8, QFont.Bold))
        sev_w = max(44, painter.fontMetrics().horizontalAdvance(sev_txt) + 12)
        sev_rect = QRectF(r.right() - 10 - sev_w, r.top() + 7, sev_w, 16)
        painter.setPen(QPen(QColor(bd_s), 1))
        painter.setBrush(QColor(bg_s))
        painter.drawRoundedRect(sev_rect, 3, 3)
        painter.setPen(QColor(fg_s))
        painter.drawText(sev_rect, Qt.AlignCenter, sev_txt)

        painter.setFont(QFont("Menlo", 9, QFont.Bold))
        painter.setPen(QColor(MATERIALS.accent))
        uid_str = f"{row_num:02d}  {event['uid']}"
        painter.drawText(QRectF(pad_x, r.top() + 7, inner_w - sev_w - 8, 16), Qt.AlignLeft | Qt.AlignVCenter, uid_str)

        # Row 2: Classification (clean) + optional IOC threat tag
        painter.setFont(QFont("Arial", 9, QFont.Bold))
        painter.setPen(QColor(MATERIALS.text_primary))
        ioc_badge = event.get("ioc_badge") or ""
        ioc_w = 0
        if ioc_badge:
            painter.setFont(QFont("Menlo", 7, QFont.Bold))
            ioc_w = painter.fontMetrics().horizontalAdvance(ioc_badge) + 10
            ioc_rect = QRectF(r.right() - 10 - ioc_w, r.top() + 26, ioc_w, 15)
            is_mal = "🚨" in ioc_badge or "%" in ioc_badge and not ioc_badge.startswith("✓")
            painter.setPen(QPen(QColor("#ef4444" if is_mal else "#10b981"), 1))
            painter.setBrush(QColor("#450a0a" if is_mal else "#064e3b"))
            painter.drawRoundedRect(ioc_rect, 3, 3)
            painter.setPen(QColor("#fecaca" if is_mal else "#a7f3d0"))
            painter.drawText(ioc_rect, Qt.AlignCenter, ioc_badge)
            painter.setFont(QFont("Arial", 9, QFont.Bold))
            painter.setPen(QColor(MATERIALS.text_primary))

        kind_str = event["classification"]
        kind_elided = painter.fontMetrics().elidedText(kind_str, Qt.ElideRight, int(inner_w - ioc_w - (6 if ioc_w else 0)))
        painter.drawText(QRectF(pad_x, r.top() + 26, inner_w - ioc_w - (6 if ioc_w else 0), 16), Qt.AlignLeft | Qt.AlignVCenter, kind_elided)

        # Row 3: Route
        painter.setFont(QFont("Menlo", 8))
        painter.setPen(QColor(MATERIALS.text_secondary))
        route_str = f"{event['src_ip']}:{event['src_port']} → {event['dst_ip']}:{event['dst_port']} · {event['protocol']}"
        route_elided = painter.fontMetrics().elidedText(route_str, Qt.ElideRight, int(inner_w))
        painter.drawText(QRectF(pad_x, r.top() + 45, inner_w, 15), Qt.AlignLeft | Qt.AlignVCenter, route_elided)

        # Row 4: Meta + Dataset Provenance pill
        painter.setFont(QFont("Menlo", 7, QFont.Bold))
        prov_txt = "SYNTHETIC" if event.get("synthetic") else f"DS: {event.get('dataset_name') or 'DATASET'}"
        if len(prov_txt) > 18:
            prov_txt = prov_txt[:17] + "…"
        prov_w = painter.fontMetrics().horizontalAdvance(prov_txt) + 10
        prov_rect = QRectF(r.right() - 10 - prov_w, r.top() + 62, prov_w, 15)
        if event.get("synthetic"):
            painter.setPen(QPen(QColor("#d97706"), 1))
            painter.setBrush(QColor("#451a03"))
            painter.drawRoundedRect(prov_rect, 3, 3)
            painter.setPen(QColor("#fcd34d"))
        else:
            painter.setPen(QPen(QColor("#0284c7"), 1))
            painter.setBrush(QColor("#082f49"))
            painter.drawRoundedRect(prov_rect, 3, 3)
            painter.setPen(QColor("#7dd3fc"))
        painter.drawText(prov_rect, Qt.AlignCenter, prov_txt)

        painter.setFont(QFont("Menlo", 8))
        painter.setPen(QColor(MATERIALS.text_muted))
        status_label = event["status"].replace("_", " ").upper()
        meta_str = f"{event['timestamp']} UTC · {status_label}"
        meta_elided = painter.fontMetrics().elidedText(meta_str, Qt.ElideRight, int(inner_w - prov_w - 6))
        painter.drawText(QRectF(pad_x, r.top() + 62, inner_w - prov_w - 6, 15), Qt.AlignLeft | Qt.AlignVCenter, meta_elided)

        painter.restore()


class OverviewView(QWidget):
    """Event Intelligence workspace backed only by persisted records."""

    investigate_event = Signal(str)
    enrich_target = Signal(str)
    navigate_to_tab = Signal(int)  # retained for existing desktop callers

    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_event_uid = ""
        self.selected_alert_id = None
        self._all_alerts_data = []
        self._event_by_id = {}
        self._ioc_cache = {}
        self._live_tailer = None
        self._live_timer = QTimer(self)
        self._live_timer.setInterval(2000)
        self._live_timer.timeout.connect(self._poll_live_stream)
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
        subtitle = QLabel("Persisted detection records · select an event to investigate")
        subtitle.setObjectName("pageSubtitle")
        title_stack.addWidget(title)
        title_stack.addWidget(subtitle)
        heading.addLayout(title_stack)
        heading.addStretch(1)
        self.lbl_alert_count = QLabel("0 EVENTS")
        self.lbl_alert_count.setObjectName("monoMeta")
        heading.addWidget(self.lbl_alert_count)
        self.btn_investigate = QPushButton("Investigate Event  →")
        self.btn_investigate.setObjectName("primaryAction")
        self.btn_investigate.setEnabled(False)
        self.btn_investigate.clicked.connect(self._investigate_selected)
        heading.addWidget(self.btn_investigate)

        self.btn_enrich_threat = QPushButton("Enrich IOC  ↗")
        self.btn_enrich_threat.setObjectName("secondaryButton")
        self.btn_enrich_threat.setEnabled(False)
        self.btn_enrich_threat.setToolTip("Enrich destination endpoint against multi-source threat intelligence feeds")
        self.btn_enrich_threat.clicked.connect(self._enrich_selected)
        heading.addWidget(self.btn_enrich_threat)
        root.addLayout(heading)

        ops_bar = QHBoxLayout()
        ops_bar.setSpacing(8)
        self.btn_batch_enrich = QPushButton("Batch Enrich IOCs")
        self.btn_batch_enrich.setObjectName("quietAction")
        self.btn_batch_enrich.setToolTip("Enrich all unique external IPs in the visible queue against AbuseIPDB")
        self.btn_batch_enrich.clicked.connect(self._batch_enrich_queue)
        ops_bar.addWidget(self.btn_batch_enrich)

        self.btn_live_stream = QPushButton("Watch Live Log...")
        self.btn_live_stream.setObjectName("quietAction")
        self.btn_live_stream.setToolTip("Tail a live JSONL / Suricata eve.json / Zeek / CSV telemetry log for real-time alerts")
        self.btn_live_stream.clicked.connect(self._toggle_live_stream)
        ops_bar.addWidget(self.btn_live_stream)

        self.btn_attack_matrix = QPushButton("ATT&CK Matrix")
        self.btn_attack_matrix.setObjectName("quietAction")
        self.btn_attack_matrix.setToolTip("View MITRE ATT&CK Tactics & Techniques coverage across all persisted alerts")
        self.btn_attack_matrix.clicked.connect(self._show_attack_matrix)
        ops_bar.addWidget(self.btn_attack_matrix)

        self.btn_contain_rules = QPushButton("Containment Rules")
        self.btn_contain_rules.setObjectName("quietAction")
        self.btn_contain_rules.setEnabled(False)
        self.btn_contain_rules.setToolTip("Generate firewall block rules (iptables, nftables, Windows netsh) and STIX 2.1 IOC")
        self.btn_contain_rules.clicked.connect(self._show_containment_dialog)
        ops_bar.addWidget(self.btn_contain_rules)

        self.btn_check_drift = QPushButton("Check Drift (PSI)")
        self.btn_check_drift.setObjectName("quietAction")
        self.btn_check_drift.setToolTip("Run PSI & KS-test feature drift check between dataset baseline and recent alerts")
        self.btn_check_drift.clicked.connect(self._run_live_drift_check)
        ops_bar.addWidget(self.btn_check_drift)

        self.chk_auto_investigate = QCheckBox("Auto-Investigate Critical")
        self.chk_auto_investigate.setToolTip("Automatically launch investigation when a critical live alert or >=80% AbuseIPDB match arrives")
        ops_bar.addWidget(self.chk_auto_investigate)

        self.ops_progress = QProgressBar()
        self.ops_progress.setRange(0, 0)
        self.ops_progress.setFixedSize(76, 12)
        self.ops_progress.setVisible(False)
        ops_bar.addWidget(self.ops_progress)

        ops_bar.addStretch(1)
        self.lbl_ops_status = QLabel("")
        self.lbl_ops_status.setObjectName("quietMeta")
        ops_bar.addWidget(self.lbl_ops_status)
        root.addLayout(ops_bar)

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
        self.combo_source = QComboBox()
        self.combo_source.addItems(["All sources", "Dataset only", "Synthetic only"])
        self.combo_source.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self.combo_source)
        queue_layout.addLayout(filter_row)

        self.event_list = QListWidget()
        self.event_list.setObjectName("eventQueue")
        self.event_list.setSelectionMode(QListWidget.ExtendedSelection)
        self.event_list.setSpacing(2)
        self.event_list.setItemDelegate(EventQueueDelegate(self.event_list))
        self.event_list.setUniformItemSizes(True)
        self.event_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.event_list.currentItemChanged.connect(self._on_event_selected)
        queue_layout.addWidget(self.event_list, 1)

        self.empty_state = QLabel("No alert records are available. Import telemetry or create a persisted alert to begin.")
        self.empty_state.setObjectName("emptyState")
        self.empty_state.setWordWrap(True)
        self.empty_state.setAlignment(Qt.AlignCenter)
        queue_layout.addWidget(self.empty_state, 1)

        refresh_row = QHBoxLayout()
        refresh_row.setSpacing(6)
        self.btn_bulk_verify = QPushButton("✓ Verify")
        self.btn_bulk_verify.setObjectName("quietAction")
        self.btn_bulk_verify.setToolTip("Mark selected queue alert(s) as verified")
        self.btn_bulk_verify.clicked.connect(lambda: self._bulk_update_status("verified"))
        refresh_row.addWidget(self.btn_bulk_verify)

        self.btn_bulk_fp = QPushButton("✗ False Pos")
        self.btn_bulk_fp.setObjectName("quietAction")
        self.btn_bulk_fp.setToolTip("Mark selected queue alert(s) as closed / false positive")
        self.btn_bulk_fp.clicked.connect(lambda: self._bulk_update_status("closed"))
        refresh_row.addWidget(self.btn_bulk_fp)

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

        self.lbl_provenance_banner = QLabel("")
        self.lbl_provenance_banner.setWordWrap(True)
        self.lbl_provenance_banner.setVisible(False)
        detail_layout.addWidget(self.lbl_provenance_banner)

        self.lbl_drift_banner = QLabel("")
        self.lbl_drift_banner.setWordWrap(True)
        self.lbl_drift_banner.setVisible(False)
        detail_layout.addWidget(self.lbl_drift_banner)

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

        # MITRE ATT&CK Attack Campaign Progression Card
        self.campaign_widget = QFrame()
        self.campaign_widget.setObjectName("campaignCard")
        self.campaign_widget.setStyleSheet(
            "QFrame#campaignCard { background: #081524; border: 1px solid #1e3a5f; border-radius: 4px; padding: 6px; } "
        )
        cw_layout = QVBoxLayout(self.campaign_widget)
        cw_layout.setContentsMargins(6, 6, 6, 6)
        cw_layout.setSpacing(4)

        cw_head = QHBoxLayout()
        lbl_cw_title = QLabel("MITRE ATT&CK CAMPAIGN PROGRESSION")
        lbl_cw_title.setStyleSheet("font-family: monospace; font-size: 9px; font-weight: bold; color: #38bdf8;")
        cw_head.addWidget(lbl_cw_title)
        cw_head.addStretch(1)
        self.lbl_cw_badge = QLabel("MULTI-STAGE")
        self.lbl_cw_badge.setStyleSheet("font-family: monospace; font-size: 8px; font-weight: bold; background: #7f1d1d; color: #fecaca; padding: 2px 6px; border-radius: 3px;")
        cw_head.addWidget(self.lbl_cw_badge)
        cw_layout.addLayout(cw_head)

        self.lbl_cw_summary = QLabel("Progression: —")
        self.lbl_cw_summary.setStyleSheet("font-family: monospace; font-size: 9px; color: #f8fafc;")
        cw_layout.addWidget(self.lbl_cw_summary)

        self.lbl_cw_details = QLabel("Correlated alerts targeting host.")
        self.lbl_cw_details.setStyleSheet("font-family: monospace; font-size: 8px; color: #94a3b8;")
        cw_layout.addWidget(self.lbl_cw_details)

        detail_layout.addWidget(self.campaign_widget)
        self.campaign_widget.setVisible(False)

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
        splitter.setSizes([335, 745])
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
        is_synth = self._is_synthetic(alert, dataset_name)
        src_id = alert.source_dataset_id or ""
        resolved_name = dataset_name or (src_id.replace("live_stream:", "LIVE:") if src_id.startswith("live_stream:") else src_id)
        dst_ip = alert.dst_ip or "—"
        ioc_badge = self._ioc_cache.get(dst_ip, "")
        return {
            "id": alert.id,
            "uid": self._event_uid(alert),
            "timestamp": self._format_timestamp(alert.timestamp),
            "timestamp_sort": alert.timestamp,
            "src_ip": alert.src_ip or "—",
            "src_port": alert.src_port or 0,
            "dst_ip": dst_ip,
            "dst_port": alert.dst_port or 0,
            "protocol": alert.protocol or "—",
            "classification": alert.attack_category or "Unclassified",
            "severity": (alert.severity or "unknown").lower(),
            "confidence": alert.confidence,
            "status": investigation_status or "Not started",
            "synthetic": is_synth,
            "dataset_name": resolved_name,
            "source_dataset_id": src_id,
            "source_row_index": getattr(alert, "source_row_index", None),
            "ioc_badge": ioc_badge,
            "raw_features_json": alert.raw_features_json,
        }

    def refresh_telemetry(self):
        preferred_id = self.selected_alert_id
        try:
            db = SessionLocal()
            try:
                from app.investigation.campaign import CampaignCorrelator
                alerts = db.query(Alert).order_by(Alert.timestamp.desc()).all()
                self._campaigns = CampaignCorrelator.correlate_alerts(alerts)
                self._campaigns_by_target = {c["target_host"]: c for c in self._campaigns}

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
            self._campaigns = []
            self._campaigns_by_target = {}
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
        source_mode = self.combo_source.currentText().lower() if hasattr(self, "combo_source") else "all sources"
        events = []
        for event in self._all_alerts_data:
            text = " ".join((event["uid"], event["src_ip"], event["dst_ip"], event["classification"], event["protocol"], event.get("dataset_name", ""))).lower()
            if term and term not in text:
                continue
            if severity != "any severity" and event["severity"] != severity:
                continue
            if status != "any status" and event["status"].lower().replace("_", " ") != status:
                continue
            if source_mode == "dataset only" and event.get("synthetic"):
                continue
            if source_mode == "synthetic only" and not event.get("synthetic"):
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
            item.setData(Qt.UserRole + 1, (index, event))
            item.setSizeHint(self._queue_row_size())
            self.event_list.addItem(item)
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
        route = QLabel(f"{event['src_ip']}:{event['src_port']} → {event['dst_ip']}:{event['dst_port']} · {event['protocol']}")
        route.setObjectName("queueRoute")
        route.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        layout.addWidget(route)
        status_label = event["status"].replace("_", " ").upper()
        meta = QLabel(f"{event['timestamp']} UTC · {status_label}")
        meta.setObjectName("queueMeta")
        layout.addWidget(meta)
        return row

    def _fit_queue_height(self, count):
        # Let the layout size the queue cleanly without overlapping footer controls.
        self.event_list.setMinimumHeight(102)
        self.event_list.setMaximumHeight(max(102, count * 90 + 6))

    def update_theme(self):
        if hasattr(self, "campaign_widget"):
            is_light = GlisseMaterial.is_light_mode
            if is_light:
                self.campaign_widget.setStyleSheet(
                    "QFrame#campaignCard { background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 4px; padding: 6px; }"
                )
                self.lbl_cw_summary.setStyleSheet("font-family: monospace; font-size: 9px; color: #0f172a;")
                self.lbl_cw_details.setStyleSheet("font-family: monospace; font-size: 8px; color: #475569;")
            else:
                self.campaign_widget.setStyleSheet(
                    "QFrame#campaignCard { background: #081524; border: 1px solid #1e3a5f; border-radius: 4px; padding: 6px; }"
                )
                self.lbl_cw_summary.setStyleSheet("font-family: monospace; font-size: 9px; color: #f8fafc;")
                self.lbl_cw_details.setStyleSheet("font-family: monospace; font-size: 8px; color: #94a3b8;")

    def _on_event_selected(self, current, _previous=None):
        if current is None:
            self.selected_alert_id = None
            self.selected_event_uid = ""
            self.btn_investigate.setEnabled(False)
            self.btn_enrich_threat.setEnabled(False)
            self._clear_detail()
            return
        alert_id = current.data(Qt.UserRole)
        event = self._event_by_id.get(alert_id)
        if not event:
            return
        self.selected_alert_id = alert_id
        self.selected_event_uid = event["uid"]
        self.btn_investigate.setEnabled(True)
        self.btn_enrich_threat.setEnabled(True)
        if hasattr(self, "btn_contain_rules"):
            self.btn_contain_rules.setEnabled(True)
        self.detail_empty.setVisible(False)
        self.availability_header_widget.setVisible(True)
        self.availability.setVisible(True)
        self.timeline.setVisible(True)
        if event.get("synthetic"):
            self.lbl_provenance_banner.setStyleSheet(
                "background: #451a03; color: #fcd34d; border: 1px solid #d97706; border-radius: 4px; "
                "padding: 5px 10px; font-family: Menlo, monospace; font-size: 10px; font-weight: bold;"
            )
            self.lbl_provenance_banner.setText(
                f"SOURCE PROVENANCE: SYNTHETIC / DEMO TELEMETRY · Dataset ID: {event.get('source_dataset_id') or 'None'}"
            )
        else:
            row_idx = event.get("source_row_index")
            row_txt = f" · Row #{row_idx}" if row_idx is not None else ""
            ioc_txt = f" · IOC: {event['ioc_badge']}" if event.get("ioc_badge") else ""
            self.lbl_provenance_banner.setStyleSheet(
                "background: #082f49; color: #7dd3fc; border: 1px solid #0284c7; border-radius: 4px; "
                "padding: 5px 10px; font-family: Menlo, monospace; font-size: 10px; font-weight: bold;"
            )
            self.lbl_provenance_banner.setText(
                f"SOURCE PROVENANCE: INGESTED DATASET '{event.get('dataset_name') or 'Dataset'}'{row_txt}{ioc_txt}"
            )
        self.lbl_provenance_banner.setVisible(True)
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

        # Check MITRE ATT&CK campaign membership
        camp = getattr(self, "_campaigns_by_target", {}).get(event["dst_ip"])
        if camp and (camp.get("is_multi_stage") or camp.get("alert_count", 0) > 1):
            prog = camp.get("progression_summary", "Isolated Alert")
            cnt = camp.get("alert_count", 1)
            sev = camp.get("assessed_severity", "high").upper()
            cid = camp.get("campaign_id", "CMP-UNKNOWN")
            self.lbl_cw_badge.setText(f"{sev} · {cnt} ALERTS")
            self.lbl_cw_badge.setStyleSheet(
                "font-family: monospace; font-size: 8px; font-weight: bold; background: #7f1d1d; color: #fecaca; padding: 2px 6px; border-radius: 3px;"
                if sev == "CRITICAL" else
                "font-family: monospace; font-size: 8px; font-weight: bold; background: #78350f; color: #fef3c7; padding: 2px 6px; border-radius: 3px;"
            )
            self.lbl_cw_summary.setText(f"Kill Chain: {prog}")
            self.lbl_cw_details.setText(f"Campaign {cid} · Correlated {cnt} network alerts targeting {event['dst_ip']}")
            self.campaign_widget.setVisible(True)
        else:
            self.campaign_widget.setVisible(False)

    def _clear_detail(self):
        self.detail_empty.setVisible(True)
        self.btn_enrich_threat.setEnabled(False)
        if hasattr(self, "btn_contain_rules"):
            self.btn_contain_rules.setEnabled(False)
        if hasattr(self, "lbl_provenance_banner"):
            self.lbl_provenance_banner.setVisible(False)
        if hasattr(self, "lbl_drift_banner"):
            self.lbl_drift_banner.setVisible(False)
        self.availability_header_widget.setVisible(False)
        self.availability.setVisible(False)
        self.timeline.setVisible(False)
        if hasattr(self, "campaign_widget"):
            self.campaign_widget.setVisible(False)
        self.fingerprint.show_event(None)
        self.availability.set_statuses({})
        self.timeline.set_events([], None, None)

    def _investigate_selected(self):
        if self.selected_alert_id:
            self.investigate_event.emit(self.selected_alert_id)

    def _bulk_update_status(self, new_status: str):
        items = self.event_list.selectedItems()
        if not items:
            return
        ids = [it.data(Qt.UserRole) for it in items if it.data(Qt.UserRole)]
        if not ids:
            return
        db = SessionLocal()
        try:
            db.query(Alert).filter(Alert.id.in_(ids)).update({"status": new_status}, synchronize_session=False)
            db.commit()
        finally:
            db.close()
        self.refresh_telemetry()

    def _enrich_selected(self):
        if not self.selected_alert_id:
            return
        event = self._event_by_id.get(self.selected_alert_id)
        if event:
            target = event.get("dst_ip") or event.get("src_ip")
            if target and target != "—":
                self.enrich_target.emit(target)

    def _show_toast(self, message: str, level: str = "info"):
        """Non-blocking inline status toast in the operational toolbar."""
        colors = {
            "info": "color: #38bdf8; font-weight: bold;",
            "success": "color: #34d399; font-weight: bold;",
            "warn": "color: #fbbf24; font-weight: bold;",
            "danger": "color: #f87171; font-weight: bold;",
        }
        self.lbl_ops_status.setStyleSheet(colors.get(level, colors["info"]))
        self.lbl_ops_status.setText(message)

    def _batch_enrich_queue(self):
        """Enrich all unique external destination IPs in the queue asynchronously."""
        import ipaddress
        from app.domains.reputation import AbuseIPDBReputationAdapter

        targets = []
        seen = set()
        for ev in self._all_alerts_data:
            ip = (ev.get("dst_ip") or "").strip()
            if not ip or ip == "—" or ip in seen:
                continue
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local:
                    continue
            except ValueError:
                continue
            seen.add(ip)
            targets.append(ip)

        if not targets:
            self._show_toast("Batch Enrich: 0 public destination IPs in queue", "info")
            return

        self.btn_batch_enrich.setEnabled(False)
        self.ops_progress.setVisible(True)
        self._show_toast(f"Enriching {len(targets[:40])} public IP(s)...", "info")

        def _run_enrich():
            adapter = AbuseIPDBReputationAdapter()
            results = {}
            flagged = []
            high_crit_ips = set()
            for ip in targets[:40]:
                try:
                    res = adapter.check_url(f"https://{ip}/")
                    score = res.raw_evidence.get("abuse_confidence_score")
                    if score is not None:
                        score_int = int(score)
                        if score_int >= 50:
                            results[ip] = f"🚨 {score_int}%"
                            flagged.append(f"{ip} ({score_int}% AbuseIPDB)")
                            if score_int >= 80:
                                high_crit_ips.add(ip)
                        else:
                            results[ip] = "✓ CLEAN"
                except Exception:
                    continue
            return {
                "total": len(targets),
                "results": results,
                "flagged": flagged,
                "high_crit_ips": high_crit_ips,
            }

        worker = AsyncWorker(_run_enrich)
        worker.signals.finished.connect(self._on_batch_enrich_finished)
        worker.signals.error.connect(self._on_batch_enrich_error)
        QThreadPool.globalInstance().start(worker)

    def _on_batch_enrich_finished(self, payload: dict):
        self.btn_batch_enrich.setEnabled(True)
        self.ops_progress.setVisible(False)
        self._ioc_cache.update(payload.get("results", {}))
        self.refresh_telemetry()
        flagged = payload.get("flagged", [])
        total = payload.get("total", 0)
        if flagged:
            self._show_toast(f"Batch Enrich: {total} checked · {len(flagged)} flagged ({', '.join(flagged[:2])})", "danger")
        else:
            self._show_toast(f"Batch Enrich: {total} checked · all clean", "success")

        high_crit_ips = payload.get("high_crit_ips") or set()
        if high_crit_ips and getattr(self, "chk_auto_investigate", None) and self.chk_auto_investigate.isChecked():
            for ev in self._all_alerts_data:
                if ev.get("dst_ip") in high_crit_ips:
                    self._show_toast(f"Auto-investigating critical IOC {ev['dst_ip']} ({ev['uid']})", "warn")
                    self.investigate_event.emit(ev["id"])
                    break

    def _on_batch_enrich_error(self, err: str):
        self.btn_batch_enrich.setEnabled(True)
        self.ops_progress.setVisible(False)
        self._show_toast(f"Batch Enrich error: {err}", "danger")

    def _toggle_live_stream(self):
        """Start or stop live telemetry log tailing."""
        if self._live_timer.isActive():
            self._live_timer.stop()
            self._live_tailer = None
            self.btn_live_stream.setText("Watch Live Log...")
            self.lbl_ops_status.setText("Live stream watcher stopped")
            return

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Live Telemetry Log (JSONL / eve.json / CSV)",
            "",
            "Telemetry Logs (*.jsonl *.json *.log *.csv);;All Files (*)",
        )
        if not file_path:
            return

        from app.datasets.live_stream import LiveTelemetryTailer

        self._live_tailer = LiveTelemetryTailer(file_path, start_at_end=False)
        self._poll_live_stream()
        self._live_timer.start()
        self.btn_live_stream.setText("⏹ Stop Live Stream")
        import os
        self.lbl_ops_status.setText(f"Watching: {os.path.basename(file_path)}")

    def _poll_live_stream(self):
        if not self._live_tailer:
            return
        try:
            db = SessionLocal()
            try:
                inserted = self._live_tailer.poll_and_ingest(db)
            finally:
                db.close()
            if inserted > 0:
                self.refresh_telemetry()
                self._show_toast(f"Live stream: +{inserted} new alert(s) ingested", "success")
                if getattr(self, "chk_auto_investigate", None) and self.chk_auto_investigate.isChecked():
                    crit = next((a for a in self._live_tailer.last_ingested_alerts if a.get("severity") == "critical"), None)
                    if crit:
                        self._show_toast(f"Auto-investigating critical live alert {crit['id'][:8].upper()}", "warn")
                        self.investigate_event.emit(crit["id"])
        except Exception as exc:
            self._show_toast(f"Live stream error: {exc}", "danger")

    def _show_attack_matrix(self):
        """Display an interactive MITRE ATT&CK Tactics & Techniques Coverage Matrix."""
        from app.investigation.campaign import CampaignCorrelator

        tactic_counts = {}
        tactic_categories = {}
        for ev in self._all_alerts_data:
            cat = ev.get("classification") or "Unclassified"
            tactic = CampaignCorrelator._classify_tactic(cat)
            tech_id, tech_name = CampaignCorrelator.MITRE_MAP.get(tactic, ("T1071", "Application Layer Protocol"))
            key = (tactic.upper(), tech_id, tech_name)
            tactic_counts[key] = tactic_counts.get(key, 0) + 1
            tactic_categories.setdefault(key, set()).add(cat)

        dlg = QDialog(self)
        dlg.setWindowTitle("MITRE ATT&CK Coverage Matrix")
        dlg.resize(740, 440)
        lay = QVBoxLayout(dlg)

        hdr = QLabel(
            f"Persisted Telemetry Coverage across {len(self._all_alerts_data)} Alert(s) — "
            "<i>click any row to filter the Alerts queue</i>"
        )
        hdr.setStyleSheet("font-weight: bold; font-size: 13px;")
        lay.addWidget(hdr)

        table = QTableWidget(len(tactic_counts), 4)
        table.setHorizontalHeaderLabels(["MITRE Tactic", "Technique ID", "Technique Name", "Alert Count"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectRows)

        sorted_items = sorted(tactic_counts.items(), key=lambda item: item[1], reverse=True)
        for r_idx, ((tactic, tid, tname), count) in enumerate(sorted_items):
            t_item = QTableWidgetItem(tactic)
            t_item.setData(Qt.UserRole, sorted(tactic_categories.get((tactic, tid, tname), set())))
            table.setItem(r_idx, 0, t_item)
            table.setItem(r_idx, 1, QTableWidgetItem(tid))
            table.setItem(r_idx, 2, QTableWidgetItem(tname))
            cnt_item = QTableWidgetItem(str(count))
            cnt_item.setTextAlignment(Qt.AlignCenter)
            if count >= 5:
                cnt_item.setBackground(QColor("#7f1d1d"))
                cnt_item.setForeground(QColor("#fecaca"))
            elif count >= 2:
                cnt_item.setBackground(QColor("#78350f"))
                cnt_item.setForeground(QColor("#fef3c7"))
            table.setItem(r_idx, 3, cnt_item)

        def _on_row_clicked(row, _col):
            item = table.item(row, 0)
            cats = item.data(Qt.UserRole) if item else None
            if cats:
                self.txt_filter.setText(cats[0])
                self._show_toast(f"Filtered Alerts by MITRE tactic '{item.text()}' ({cats[0]})", "info")
                dlg.accept()

        table.cellClicked.connect(_on_row_clicked)
        lay.addWidget(table)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dlg.accept)
        lay.addWidget(btn_close, alignment=Qt.AlignRight)
        dlg.exec()

    def _show_containment_dialog(self):
        """Show generated firewall containment rules & STIX 2.1 indicator for the selected alert."""
        if not self.selected_alert_id:
            return
        event = self._event_by_id.get(self.selected_alert_id)
        if not event:
            return

        from app.investigation.containment import generate_containment_actions

        actions = generate_containment_actions(
            src_ip=event.get("src_ip", ""),
            dst_ip=event.get("dst_ip", ""),
            dst_port=event.get("dst_port", 0),
            protocol=event.get("protocol", "TCP"),
            attack_category=event.get("classification", "Suspicious Activity"),
        )

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Containment Playbook — {event['uid']} ({actions['target_ip']})")
        dlg.resize(700, 480)
        lay = QVBoxLayout(dlg)

        info = QLabel(
            f"Target Endpoint: <b>{actions['target_ip']}</b> · Classification: <b>{event['classification']}</b><br>"
            "<i>Review and approve before applying rules on production hosts or perimeter firewalls.</i>"
        )
        info.setWordWrap(True)
        lay.addWidget(info)

        txt = QTextEdit()
        txt.setReadOnly(True)
        txt.setFont(QFont("Menlo", 10))
        combined = (
            "=== LINUX IPTABLES ===\n" + actions["iptables"] + "\n\n"
            + "=== LINUX NFTABLES ===\n" + actions["nftables"] + "\n\n"
            + "=== WINDOWS NETSH ===\n" + actions["windows_netsh"] + "\n\n"
            + "=== CISCO IOS ACL ===\n" + actions["cisco_acl"] + "\n\n"
            + "=== STIX 2.1 INDICATOR ===\n" + actions["stix_json"]
        )
        txt.setPlainText(combined)
        lay.addWidget(txt)

        btn_row = QHBoxLayout()
        btn_copy = QPushButton("Copy All Rules")
        btn_copy.clicked.connect(lambda: (
            QApplication.clipboard().setText(combined),
            self._show_toast(f"Copied containment rules for {actions['target_ip']} to clipboard", "success"),
        ))
        btn_quarantine = QPushButton("Mark Host Quarantined (Verify Alert)")
        btn_quarantine.clicked.connect(lambda: (self._bulk_update_status("verified"), dlg.accept()))
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dlg.accept)
        btn_row.addWidget(btn_copy)
        btn_row.addWidget(btn_quarantine)
        btn_row.addStretch(1)
        btn_row.addWidget(btn_close)
        lay.addLayout(btn_row)
        dlg.exec()

    def _run_live_drift_check(self):
        """Compute live PSI / KS feature drift across persisted alert raw_features_json."""
        import numpy as np
        from app.detection.drift_monitor import TelemetryDriftMonitor

        numeric_rows = []
        common_keys = None
        for ev in self._all_alerts_data:
            try:
                raw = json.loads(ev.get("raw_features_json") or "{}")
            except (TypeError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            nums = {k: float(v) for k, v in raw.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
            if not nums:
                continue
            if common_keys is None:
                common_keys = sorted(nums.keys())[:20]
            if all(k in nums for k in common_keys):
                numeric_rows.append([nums[k] for k in common_keys])

        if len(numeric_rows) < 6 or not common_keys:
            self.lbl_drift_banner.setStyleSheet(
                "background: #1e293b; color: #94a3b8; border: 1px solid #334155; border-radius: 4px; "
                "padding: 5px 10px; font-family: Menlo, monospace; font-size: 10px;"
            )
            self.lbl_drift_banner.setText("DRIFT MONITOR: Insufficient numeric telemetry features across alerts (need >= 6 flows).")
            self.lbl_drift_banner.setVisible(True)
            return

        mid = len(numeric_rows) // 2
        X_ref = np.array(numeric_rows[mid:], dtype=float)
        X_cur = np.array(numeric_rows[:mid], dtype=float)
        report = TelemetryDriftMonitor.analyze_drift(X_ref, X_cur, common_keys)
        status = report["overall_status"]
        psi = report["mean_psi"]
        drifted = report["drifted_features_count"]
        top_feat = report["top_drifted_features"][0]["feature"] if report["top_drifted_features"] else "—"

        if status == "RETRAINING_RECOMMENDED":
            style = "background: #450a0a; color: #fecaca; border: 1px solid #ef4444;"
        elif status == "MONITOR":
            style = "background: #451a03; color: #fcd34d; border: 1px solid #d97706;"
        else:
            style = "background: #064e3b; color: #a7f3d0; border: 1px solid #10b981;"

        self.lbl_drift_banner.setStyleSheet(
            style + " border-radius: 4px; padding: 5px 10px; font-family: Menlo, monospace; font-size: 10px; font-weight: bold;"
        )
        self.lbl_drift_banner.setText(
            f"OOD DRIFT MONITOR: {status} · Mean PSI={psi:.4f} · {drifted}/{report['features_analyzed']} drifted · Top: {top_feat}"
        )
        self.lbl_drift_banner.setVisible(True)
        self.lbl_ops_status.setText(f"Drift: {status} (PSI={psi:.4f})")
