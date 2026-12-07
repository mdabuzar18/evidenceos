"""Evidence-backed investigation activity and replay controls."""

import json
from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox, QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
    QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from desktop.widgets.glass import AnimationManager, GlassEvidenceCard


AGENT_ROLES = (
    ("Contextual Question Generator", "Identifies evidence gaps and frames investigative questions."),
    ("Hypothesis Generator", "Creates competing malicious, benign, and configuration hypotheses."),
    ("Investigation Planner", "Maps questions and hypotheses to bounded retrieval steps."),
    ("Evidence Gathering Coordinator", "Executes the persisted investigation plan and deduplicates results."),
    ("Traffic Evidence Retriever", "Queries available traffic features for a planned diagnostic."),
    ("Topology Evidence Retriever", "Looks up recorded entities and relationships for a planned query."),
    ("Hypothesis Evaluator", "Evaluates each hypothesis against retrieved evidence."),
    ("Investigation Flow Controller", "Applies the configured investigation bounds and stop rules."),
    ("Explanation Generator", "Produces a structured explanation from investigation state."),
    ("Explanation Reviewer", "Checks the explanation for evidence support and stated limitations."),
)


def _format_time(value):
    if not value:
        return "—"
    return value.replace("T", " ").replace("+00:00", " UTC")


class AgentExecutionNode(QFrame):
    """Compact role summary whose state only changes from execution telemetry."""

    def __init__(self, agent_name, responsibility, parent=None):
        super().__init__(parent)
        self.agent_name = agent_name
        self.setObjectName("workSurface")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 7, 10, 7)
        layout.setSpacing(2)
        top = QHBoxLayout()
        self.name = QLabel(agent_name)
        self.name.setStyleSheet("font-weight: 600; color: #d9e2de;")
        self.status = QLabel("NOT STARTED")
        self.status.setAccessibleName(f"{agent_name} execution state")
        self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #64748b;")
        top.addWidget(self.name, 1)
        top.addWidget(self.status)
        layout.addLayout(top)
        self.responsibility = QLabel(responsibility)
        self.responsibility.setWordWrap(True)
        self.responsibility.setStyleSheet("font-size: 10px; color: #9aa9a5;")
        layout.addWidget(self.responsibility)
        self.metadata = QLabel("Start —  ·  Finish —  ·  Duration —")
        self.metadata.setStyleSheet("font-family: Menlo, monospace; font-size: 8px; color: #81908d;")
        layout.addWidget(self.metadata)
        self.reference = QLabel("Output reference —")
        self.reference.setWordWrap(True)
        self.reference.setStyleSheet("font-family: Menlo, monospace; font-size: 8px; color: #91b8b2;")
        self.reference.hide()
        layout.addWidget(self.reference)
        self.error = QLabel("")
        self.error.setWordWrap(True)
        self.error.setStyleSheet("color: #d58a81; font-size: 9px;")
        self.error.hide()
        layout.addWidget(self.error)
        self._animation_manager = AnimationManager()
        self._last_state = "NOT STARTED"
        self._state_animation = None

    def reset(self):
        if self._state_animation:
            self._state_animation.stop()
        self.status.setText("NOT STARTED")
        self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #64748b;")
        self._last_state = "NOT STARTED"
        self.metadata.setText("Start —  ·  Finish —  ·  Duration —")
        self.reference.setText("Output reference —")
        self.reference.hide()
        self.error.clear()
        self.error.hide()

    def apply(self, record, start_time=None):
        raw_state = (record.get("status") or "NOT STARTED").upper()
        if raw_state == "PENDING":
            raw_state = "RUNNING"
        self.status.setText(raw_state)
        
        # Color coding for genuine execution telemetry
        if raw_state == "RUNNING":
            self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #38bdf8; font-weight: bold;")
        elif raw_state in ("COMPLETED", "SUCCESS"):
            self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #34d399; font-weight: bold;")
        elif raw_state in ("FAILED", "ERROR"):
            self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #f87171; font-weight: bold;")
        elif raw_state == "SKIPPED":
            self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #fbbf24; font-weight: bold;")
        else:
            self.status.setStyleSheet("font-family: Menlo, monospace; font-size: 9px; color: #64748b;")

        if raw_state != self._last_state:
            if self._state_animation:
                self._state_animation.stop()
            self._state_animation = self._animation_manager.pulse(self)
            self._last_state = raw_state
        start = record.get("started_at") or start_time
        finish = record.get("finished_at")
        duration = record.get("execution_time_ms")
        if duration is None and start and finish:
            try:
                a = datetime.fromisoformat(start.replace("Z", "+00:00"))
                b = datetime.fromisoformat(finish.replace("Z", "+00:00"))
                duration = max(0, int((b - a).total_seconds() * 1000))
            except (TypeError, ValueError):
                duration = None
        duration_text = f"{duration} ms" if duration is not None else "—"
        self.metadata.setText(f"Start {_format_time(start)}  ·  Finish {_format_time(finish)}  ·  Duration {duration_text}")
        reference = record.get("output_reference")
        if reference:
            self.reference.setText(f"Output reference {reference}")
            self.reference.show()
        error = record.get("error_message")
        if error:
            self.error.setText(f"Execution error: {error}")
            self.error.show()


class LiveAgentActivity(GlassEvidenceCard):
    """Progressively disclosed ten-role activity view backed by persisted events."""

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(7)
        header = QHBoxLayout()
        title = QLabel("LIVE AGENT ACTIVITY")
        title.setObjectName("sectionEyebrow")
        self.summary = QLabel("No execution history loaded.")
        self.summary.setObjectName("quietMeta")
        self.toggle = QPushButton("Show agent details")
        self.toggle.setCheckable(True)
        self.toggle.setChecked(False)
        self.toggle.toggled.connect(self._set_expanded)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.summary)
        header.addWidget(self.toggle)
        root.addLayout(header)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, len(AGENT_ROLES))
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(4)
        self.progress_bar.hide()
        root.addWidget(self.progress_bar)
        self.details = QWidget()
        details_layout = QVBoxLayout(self.details)
        details_layout.setContentsMargins(0, 0, 0, 0)
        details_layout.setSpacing(5)
        self.nodes = {}
        for agent_name, responsibility in AGENT_ROLES:
            node = AgentExecutionNode(agent_name, responsibility)
            self.nodes[agent_name] = node
            details_layout.addWidget(node)
        self.details.hide()
        root.addWidget(self.details)

    def set_reduced_motion(self, enabled):
        for node in self.nodes.values():
            node._animation_manager.set_reduced_motion(enabled)

    def _set_expanded(self, expanded):
        self.details.setVisible(expanded)
        self.toggle.setText("Hide agent details" if expanded else "Show agent details")

    def begin_run(self, run_id):
        for node in self.nodes.values():
            node.reset()
        self._done_agents = set()
        self.progress_bar.setValue(0)
        self.progress_bar.show()
        self.summary.setText(f"RUNNING · {run_id[:8]}")

    def apply_execution_event(self, record):
        if record.get("event_type") == "run_started":
            self.begin_run(record.get("run_id", ""))
            return
        agent_name = record.get("agent_name")
        node = self.nodes.get(agent_name)
        if not node:
            if record.get("event_type", "").startswith("run_"):
                self.summary.setText(f"{record.get('status', '').upper()} · {record.get('run_id', '')[:8]}")
                if record.get("status") in ("completed", "failed", "cancelled"):
                    self.progress_bar.setValue(len(self._done_agents) or len(AGENT_ROLES))
            return
        node.apply({
            "status": record.get("status"),
            "started_at": record.get("started_at") or record.get("occurred_at"),
            "finished_at": record.get("finished_at"),
            "execution_time_ms": record.get("execution_time_ms"),
            "output_reference": record.get("output_reference"),
            "error_message": record.get("error_message"),
        }, start_time=record.get("occurred_at") if record.get("event_type") == "agent_started" else None)
        if record.get("event_type") == "agent_started":
            self.summary.setText(f"RUNNING · {agent_name}")
        elif record.get("event_type") in ("agent_completed", "agent_failed", "agent_skipped"):
            if hasattr(self, "_done_agents"):
                self._done_agents.add(agent_name)
                self.progress_bar.setValue(len(self._done_agents))
            self.summary.setText(f"{record.get('status', '').upper()} · {agent_name}")

    def load_run(self, run, executions):
        self.begin_run(run["id"])
        for execution in executions:
            name = execution.get("agent_name")
            node = self.nodes.get(name)
            if node:
                node.apply(execution)
                if execution.get("status") in ("completed", "failed", "skipped"):
                    self._done_agents.add(name)
        self.progress_bar.setValue(len(self._done_agents))
        self.summary.setText(f"{run['status'].upper()} · RUN {run['run_number']}")


class InvestigationReplayWidget(GlassEvidenceCard):
    """Chronological replay over persisted run events; the timer only advances records."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.records = []
        self.index = -1
        self.playing = False
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance_from_timer)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(7)
        header = QHBoxLayout()
        title = QLabel("INVESTIGATION REPLAY")
        title.setObjectName("sectionEyebrow")
        self.status = QLabel("No persisted execution history.")
        self.status.setObjectName("quietMeta")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.status)
        root.addLayout(header)
        controls = QHBoxLayout()
        self.back = QPushButton("Step back")
        self.play = QPushButton("Play")
        self.forward = QPushButton("Step forward")
        self.speed = QComboBox()
        self.speed.addItems(["1×", "2×", "4×", "8×"])
        self.jump = QComboBox()
        self.jump.addItem("Jump to stage…", "")
        self.back.clicked.connect(self.step_back)
        self.play.clicked.connect(self.toggle_play)
        self.forward.clicked.connect(self.step_forward)
        self.jump.activated.connect(self.jump_to_stage)
        controls.addWidget(self.back)
        controls.addWidget(self.play)
        controls.addWidget(self.forward)
        controls.addWidget(QLabel("Speed"))
        controls.addWidget(self.speed)
        controls.addWidget(QLabel("Stage"))
        controls.addWidget(self.jump, 1)
        root.addLayout(controls)
        self.timeline = QListWidget()
        self.timeline.setMaximumHeight(150)
        root.addWidget(self.timeline)
        self.current = QLabel("Replay advances through persisted execution events and their stored timestamps.")
        self.current.setWordWrap(True)
        self.current.setObjectName("detailLine")
        root.addWidget(self.current)
        self._set_enabled(False)

    def _set_enabled(self, enabled):
        for control in (self.back, self.play, self.forward, self.speed, self.jump):
            control.setEnabled(enabled)

    def set_records(self, records):
        self.pause()
        self.records = list(records or [])
        self.index = -1
        self.timeline.clear()
        self.jump.clear()
        self.jump.addItem("Jump to stage…", "")
        stages = []
        for record in self.records:
            stage = record.get("stage_key") or "investigation"
            if stage not in stages:
                stages.append(stage)
            name = record.get("agent_name") or "Investigation run"
            status = record.get("status", "").upper()
            stamp = _format_time(record.get("occurred_at"))
            self.timeline.addItem(QListWidgetItem(f"{stamp}  ·  {stage.replace('_', ' ')}  ·  {name}  ·  {status}"))
        for stage in stages:
            self.jump.addItem(stage.replace("_", " ").title(), stage)
        self.status.setText(f"{len(self.records)} persisted event{'s' if len(self.records) != 1 else ''}." if self.records else "No persisted execution history.")
        self._set_enabled(bool(self.records))
        self._show_index(-1)

    def _show_index(self, index):
        if not 0 <= index < len(self.records):
            self.index = index
            self.timeline.clearSelection()
            return
        self.index = index
        record = self.records[index]
        self.timeline.setCurrentRow(index)
        detail = record.get("details") or {}
        if isinstance(detail, str):
            try:
                detail = json.loads(detail)
            except ValueError:
                detail = {}
        message = f"{record.get('event_type', '').replace('_', ' ').title()} · {record.get('stage_key', '').replace('_', ' ').title()}"
        if record.get("agent_name"):
            message += f" · {record['agent_name']}"
        message += f" · {record.get('status', '').upper()} · {_format_time(record.get('occurred_at'))}"
        if record.get("output_reference"):
            message += f" · Output {record['output_reference']}"
        if record.get("error_message"):
            message += f" · Error: {record['error_message']}"
        if detail:
            message += " · " + json.dumps(detail, sort_keys=True)
        self.current.setText(message)

    def step_forward(self):
        self.pause()
        self._show_index(min(self.index + 1, len(self.records) - 1))

    def step_back(self):
        self.pause()
        self._show_index(max(0, self.index - 1))

    def toggle_play(self):
        if self.playing:
            self.pause()
            return
        if not self.records:
            return
        self.playing = True
        self.play.setText("Pause")
        if self.index < 0:
            self._show_index(0)
        self._schedule_next()

    def pause(self):
        self.playing = False
        self.timer.stop()
        if hasattr(self, "play"):
            self.play.setText("Resume" if self.index >= 0 and self.index < len(self.records) - 1 else "Play")

    def _schedule_next(self):
        if not self.playing:
            return
        if self.index >= len(self.records) - 1:
            self.pause()
            return
        try:
            before = datetime.fromisoformat(self.records[self.index]["occurred_at"].replace("Z", "+00:00"))
            after = datetime.fromisoformat(self.records[self.index + 1]["occurred_at"].replace("Z", "+00:00"))
            delta_ms = max(0, int((after - before).total_seconds() * 1000))
        except (KeyError, TypeError, ValueError):
            delta_ms = 0
        multiplier = float(self.speed.currentText().replace("×", ""))
        self.timer.start(max(100, min(2000, int(delta_ms / multiplier))))

    def _advance_from_timer(self):
        if not self.playing:
            return
        self._show_index(min(self.index + 1, len(self.records) - 1))
        self._schedule_next()

    def jump_to_stage(self, index):
        stage = self.jump.itemData(index)
        if not stage:
            return
        self.pause()
        target = next((i for i, record in enumerate(self.records) if record.get("stage_key") == stage), None)
        if target is not None:
            self._show_index(target)
