"""Persisted execution telemetry shared by the orchestrator and desktop UI."""

import json
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from sqlalchemy.orm import Session

from app.models.entities import (
    AgentRunExecution,
    InvestigationExecutionEvent,
    InvestigationRun,
    generate_uuid,
)


def utc_now():
    return datetime.now(timezone.utc)


class ExecutionRecorder:
    """Append real execution transitions and maintain their mutable summary rows."""

    def __init__(self, db: Session, investigation_id: str, run: InvestigationRun,
                 on_event: Optional[Callable[[dict], None]] = None, durable: bool = False):
        self.db = db
        self.investigation_id = investigation_id
        self.run = run
        self.on_event = on_event
        self.durable = durable
        self.sequence = 0
        self.execution_order = 0

    def _append_event(self, event_type, stage_key, agent_name=None, status="completed",
                      details=None, output_reference=None, error_message=None, execution_id=None):
        self.sequence += 1
        occurred_at = utc_now()
        event = InvestigationExecutionEvent(
            investigation_id=self.investigation_id,
            run_id=self.run.id,
            execution_id=execution_id,
            sequence=self.sequence,
            event_type=event_type,
            stage_key=stage_key,
            agent_name=agent_name,
            status=status,
            occurred_at=occurred_at,
            details_json=json.dumps(details or {}, sort_keys=True, separators=(",", ":")),
            output_reference=output_reference,
            error_message=error_message,
        )
        self.db.add(event)
        self.db.flush()
        payload = {
            "id": event.id,
            "run_id": event.run_id,
            "sequence": event.sequence,
            "event_type": event.event_type,
            "stage_key": event.stage_key,
            "agent_name": event.agent_name,
            "status": event.status,
            "occurred_at": occurred_at.isoformat(),
            "details": details or {},
            "output_reference": output_reference,
            "error_message": error_message,
            "started_at": self.db.get(AgentRunExecution, execution_id).started_at.isoformat()
                if execution_id and self.db.get(AgentRunExecution, execution_id)
                and self.db.get(AgentRunExecution, execution_id).started_at else None,
            "finished_at": self.db.get(AgentRunExecution, execution_id).finished_at.isoformat()
                if execution_id and self.db.get(AgentRunExecution, execution_id)
                and self.db.get(AgentRunExecution, execution_id).finished_at else None,
            "execution_time_ms": self.db.get(AgentRunExecution, execution_id).execution_time_ms
                if execution_id and self.db.get(AgentRunExecution, execution_id) else None,
        }
        if self.durable:
            self.db.commit()
        if self.on_event:
            self.on_event(payload)
        return event

    def run_started(self):
        self.run.status = "running"
        self.run.started_at = utc_now()
        self._append_event("run_started", "investigation", status="RUNNING")

    def run_finished(self, status="completed", error_message=None):
        self.run.status = status
        self.run.finished_at = utc_now()
        self.run.error_message = error_message
        self._append_event(
            "run_finished" if status == "completed" else "run_failed",
            "investigation", status=status.upper(), error_message=error_message,
        )

    def execute(self, agent_name, stage_key, operation, output_reference=None, details=None):
        """Run one actual agent operation and persist start/end/error transitions."""
        self.execution_order += 1
        started = utc_now()
        row = AgentRunExecution(
            investigation_id=self.investigation_id,
            run_id=self.run.id,
            execution_order=self.execution_order,
            stage_key=stage_key,
            agent_name=agent_name,
            status="RUNNING",
            started_at=started,
            input_payload_json=json.dumps(details or {}, sort_keys=True),
            output_payload_json="{}",
        )
        self.db.add(row)
        self.db.flush()
        self._append_event("agent_started", stage_key, agent_name, "RUNNING", details, execution_id=row.id)
        started_clock = time.perf_counter()
        try:
            result = operation()
        except Exception as exc:
            finished = utc_now()
            row.status = "FAILED"
            row.finished_at = finished
            row.execution_time_ms = max(0, int((time.perf_counter() - started_clock) * 1000))
            row.error_message = str(exc)[:4000]
            self._append_event("agent_failed", stage_key, agent_name, "FAILED", details,
                               error_message=row.error_message, execution_id=row.id)
            raise
        finished = utc_now()
        reference = output_reference(result) if callable(output_reference) else output_reference
        row.status = "COMPLETED"
        row.finished_at = finished
        row.execution_time_ms = max(0, int((time.perf_counter() - started_clock) * 1000))
        row.output_reference = reference
        row.output_payload_json = json.dumps({"output_reference": reference})
        self._append_event("agent_completed", stage_key, agent_name, "COMPLETED", details,
                           output_reference=reference, execution_id=row.id)
        return result

    def mark_skipped(self, agent_name, stage_key, reason):
        self.execution_order += 1
        row = AgentRunExecution(
            investigation_id=self.investigation_id,
            run_id=self.run.id,
            execution_order=self.execution_order,
            stage_key=stage_key,
            agent_name=agent_name,
            status="SKIPPED",
            input_payload_json="{}",
            output_payload_json=json.dumps({"reason": reason}),
            error_message=None,
        )
        self.db.add(row)
        self.db.flush()
        self._append_event("agent_skipped", stage_key, agent_name, "SKIPPED",
                           details={"reason": reason}, execution_id=row.id)

