"""Live / Streaming Telemetry Log Tailer for EVIDENCEOS.

Tails local JSONL / Suricata eve.json / Zeek / CSV flow logs incrementally
from the last read byte offset and persists detected alerts into SQLite.
"""

from __future__ import annotations

import csv
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def _parse_line_to_flow(line: str, headers: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    # 1. JSON / Suricata eve.json / JSONL
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None

        alert_meta = obj.get("alert") if isinstance(obj.get("alert"), dict) else {}
        src_ip = str(obj.get("src_ip") or obj.get("source_ip") or obj.get("id.orig_h") or "0.0.0.0")
        dst_ip = str(obj.get("dest_ip") or obj.get("dst_ip") or obj.get("id.resp_h") or "0.0.0.0")
        src_port = int(obj.get("src_port") or obj.get("id.orig_p") or 0)
        dst_port = int(obj.get("dest_port") or obj.get("dst_port") or obj.get("id.resp_p") or 0)
        proto = str(obj.get("proto") or obj.get("protocol") or "TCP").upper()

        sig = (
            alert_meta.get("signature")
            or obj.get("attack_category")
            or obj.get("event_type")
            or obj.get("label")
            or "Suspicious Network Flow"
        )
        sev_raw = str(obj.get("severity") or alert_meta.get("severity") or "").lower()
        if sev_raw in {"1", "critical"}:
            severity = "critical"
        elif sev_raw in {"2", "high"}:
            severity = "high"
        elif sev_raw in {"3", "medium"}:
            severity = "medium"
        else:
            severity = "high" if any(k in str(sig).lower() for k in ("c2", "ddos", "dos", "exfil", "exploit", "scan", "brute")) else "medium"

        conf = float(obj.get("confidence") or (0.91 if severity in {"critical", "high"} else 0.74))
        return {
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": proto,
            "attack_category": str(sig),
            "severity": severity,
            "confidence": min(0.99, max(0.05, conf)),
            "raw_features": obj,
        }

    # 2. CSV row (when headers are known)
    if headers:
        try:
            row_vals = next(csv.reader([raw]))
        except Exception:
            return None
        if len(row_vals) != len(headers):
            return None
        obj = dict(zip(headers, row_vals))
        src_ip = str(obj.get("src_ip") or obj.get("Src IP") or obj.get("Source IP") or "0.0.0.0")
        dst_ip = str(obj.get("dst_ip") or obj.get("Dst IP") or obj.get("Destination IP") or "0.0.0.0")
        try:
            src_port = int(float(obj.get("src_port") or obj.get("Src Port") or 0))
        except (ValueError, TypeError):
            src_port = 0
        try:
            dst_port = int(float(obj.get("dst_port") or obj.get("Dst Port") or 0))
        except (ValueError, TypeError):
            dst_port = 0
        proto = str(obj.get("protocol") or obj.get("Protocol") or "TCP").upper()
        label = str(obj.get("Label") or obj.get("label") or obj.get("attack_cat") or "Live Stream Flow")
        if label.strip().upper() == "BENIGN":
            return None
        severity = "high" if any(k in label.lower() for k in ("ddos", "dos", "c2", "exfil", "bot", "exploit")) else "medium"
        return {
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": proto,
            "attack_category": label,
            "severity": severity,
            "confidence": 0.85,
            "raw_features": obj,
        }

    return None


def _load_latest_model_bundle(db_session, model_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Load the latest ready ModelVersion joblib bundle if available."""
    try:
        import joblib
        from app.models.entities import ModelVersion

        query = db_session.query(ModelVersion).filter(ModelVersion.status == "ready")
        if model_id:
            query = query.filter(ModelVersion.id == model_id)
        model = query.order_by(ModelVersion.created_at.desc()).first()
        if not model or not model.artifact_path or not os.path.isfile(model.artifact_path):
            return None
        bundle = joblib.load(model.artifact_path)
        return {
            "model_id": model.id,
            "model_name": model.name,
            "algorithm": model.algorithm,
            "clf": bundle["model"],
            "preprocessor": bundle.get("preprocessor", {}),
            "features": bundle.get("features", []),
            "classes": bundle.get("classes", []),
        }
    except Exception:
        return None


def _score_flow_with_model(raw_features: Dict[str, Any], bundle: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Run live ML inference on a parsed flow when at least 2 model features are present."""
    features = bundle.get("features") or []
    if not features or not isinstance(raw_features, dict):
        return None
    overlap = sum(1 for f in features if f in raw_features)
    if overlap < min(2, len(features)):
        return None

    try:
        import numpy as np
        import pandas as pd

        preprocessor = bundle.get("preprocessor") or {}
        cat_encoders = preprocessor.get("cat_encoders", {})
        X_df = pd.DataFrame(index=[0])
        for f in features:
            if f in raw_features:
                val = raw_features[f]
                if f in cat_encoders:
                    enc = cat_encoders[f]
                    known = set(enc.classes_)
                    fb = enc.classes_[0] if len(enc.classes_) > 0 else "unknown"
                    s_val = str(val).strip() if val is not None else "unknown"
                    X_df[f] = enc.transform([s_val if s_val in known else fb])
                else:
                    num = pd.to_numeric(val, errors="coerce")
                    X_df[f] = 0.0 if pd.isna(num) or np.isinf(num) else float(num)
            else:
                X_df[f] = 0.0

        X_mat = X_df.replace([np.inf, -np.inf], 0.0).fillna(0.0).values
        imputer = preprocessor.get("imputer")
        if imputer is not None:
            X_mat = imputer.transform(X_df)
        scaler = preprocessor.get("scaler")
        if scaler is not None:
            X_mat = scaler.transform(X_mat)

        clf = bundle["clf"]
        pred = clf.predict(X_mat)[0]
        classes = bundle.get("classes") or []
        if isinstance(pred, (int, np.integer)) and 0 <= int(pred) < len(classes):
            pred_label = str(classes[int(pred)])
        else:
            pred_label = str(pred)

        conf = 0.85
        if hasattr(clf, "predict_proba"):
            probs = clf.predict_proba(X_mat)[0]
            conf = float(np.max(probs))

        upper = pred_label.upper()
        if "BENIGN" in upper or "NORMAL" in upper:
            sev = "low"
        elif conf >= 0.90 or any(k in upper for k in ("DDOS", "C2", "EXFIL", "BOT", "RANSOM")):
            sev = "critical"
        elif conf >= 0.75:
            sev = "high"
        else:
            sev = "medium"

        return {
            "predicted_label": pred_label,
            "confidence": round(min(0.99, max(0.05, conf)), 4),
            "severity": sev,
            "matched_features": overlap,
            "total_features": len(features),
        }
    except Exception:
        return None


class LiveTelemetryTailer:
    """Incrementally tails a telemetry log file and persists new Alert rows."""

    def __init__(self, file_path: str, start_at_end: bool = False, model_id: Optional[str] = None):
        self.file_path = file_path
        self.offset = 0
        self.model_id = model_id
        self._model_bundle: Optional[Dict[str, Any]] = None
        self._model_checked = False
        self.last_ingested_alerts: List[Dict[str, str]] = []
        self.csv_headers: Optional[List[str]] = None
        if os.path.isfile(file_path):
            if file_path.lower().endswith(".csv"):
                with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                    first = fh.readline().strip()
                    if first:
                        self.csv_headers = next(csv.reader([first]))
                    if start_at_end:
                        fh.seek(0, os.SEEK_END)
                        self.offset = fh.tell()
                    else:
                        self.offset = fh.tell()
            elif start_at_end:
                self.offset = os.path.getsize(file_path)

    def poll_and_ingest(self, db_session, max_events: int = 50) -> int:
        if not os.path.isfile(self.file_path):
            return 0

        file_size = os.path.getsize(self.file_path)
        if file_size < self.offset:
            # File was rotated/truncated
            self.offset = 0

        new_lines: List[str] = []
        with open(self.file_path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self.offset)
            for _ in range(max_events):
                line = fh.readline()
                if not line:
                    break
                new_lines.append(line)
            self.offset = fh.tell()

        if not new_lines:
            return 0

        from app.models.entities import Alert

        if not self._model_checked:
            self._model_bundle = _load_latest_model_bundle(db_session, model_id=self.model_id)
            self._model_checked = True

        source_id = f"live_stream:{os.path.basename(self.file_path)}"
        inserted = 0
        self.last_ingested_alerts = []
        for idx, line in enumerate(new_lines, start=1):
            parsed = _parse_line_to_flow(line, headers=self.csv_headers)
            if not parsed:
                continue

            raw_feats = dict(parsed["raw_features"]) if isinstance(parsed["raw_features"], dict) else {}
            if self._model_bundle is not None:
                ml_res = _score_flow_with_model(raw_feats, self._model_bundle)
                if ml_res is not None:
                    parsed["attack_category"] = ml_res["predicted_label"]
                    parsed["confidence"] = ml_res["confidence"]
                    parsed["severity"] = ml_res["severity"]
                    raw_feats["ml_inference"] = {
                        "model_id": self._model_bundle["model_id"],
                        "model_name": self._model_bundle["model_name"],
                        "algorithm": self._model_bundle["algorithm"],
                        **ml_res,
                    }

            alert_id = str(uuid.uuid4())
            alert = Alert(
                id=alert_id,
                timestamp=datetime.now(timezone.utc),
                src_ip=parsed["src_ip"],
                src_port=parsed["src_port"],
                dst_ip=parsed["dst_ip"],
                dst_port=parsed["dst_port"],
                protocol=parsed["protocol"],
                attack_category=parsed["attack_category"],
                severity=parsed["severity"],
                confidence=parsed["confidence"],
                status="open",
                source_dataset_id=source_id,
                source_row_index=idx,
                raw_features_json=json.dumps(raw_feats, default=str),
            )
            db_session.add(alert)
            self.last_ingested_alerts.append({"id": alert_id, "severity": parsed["severity"]})
            inserted += 1

        if inserted:
            db_session.commit()
        return inserted
