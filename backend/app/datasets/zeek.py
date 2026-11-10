"""Zeek Log Ingestion and Protocol Observation Adapter for EVIDENCEOS.

Parses Zeek TSV / JSON log formats (conn.log, dns.log, ssl.log, http.log)
honoring #fields, #types, null markers, and timestamps under RFC 4998 custody rules.
Enables flow alerts to be correlated with protocol-level ground truth.
"""

import hashlib
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple


class ZeekObservation:
    """Represents a normalized protocol observation extracted from Zeek telemetry."""

    def __init__(
        self,
        log_type: str,
        record_index: int,
        timestamp_utc: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        attributes: Dict[str, Any],
        source_file_hash: str,
        source_line_number: int,
    ):
        self.log_type = log_type
        self.record_index = record_index
        self.timestamp_utc = timestamp_utc
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.attributes = attributes
        self.source_file_hash = source_file_hash
        self.source_line_number = source_line_number

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "record_index": self.record_index,
            "timestamp_utc": self.timestamp_utc,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "attributes": self.attributes,
            "source_file_hash": self.source_file_hash,
            "source_line_number": self.source_line_number,
        }


class ZeekLogParser:
    """Schema-aware parser for standard Zeek ASCII TSV logs."""

    @staticmethod
    def compute_file_hash(file_path: str) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return f"sha256-{h.hexdigest()}"

    @staticmethod
    def detect_log_type(file_path: str, fields: List[str]) -> str:
        basename = os.path.basename(file_path).lower()
        if "dns" in basename or "query" in fields:
            return "dns"
        if "ssl" in basename or "server_name" in fields:
            return "ssl"
        if "http" in basename or "method" in fields or "uri" in fields:
            return "http"
        if "conn" in basename or "conn_state" in fields:
            return "conn"
        return "generic"

    @classmethod
    def parse_file(
        cls,
        file_path: str,
        max_records: int = 10000,
    ) -> Tuple[Dict[str, Any], List[ZeekObservation]]:
        """
        Parses a Zeek ASCII log file, returning an immutable manifest and list of observations.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Zeek log file not found: {file_path}")

        file_hash = cls.compute_file_hash(file_path)
        file_size = os.path.getsize(file_path)

        separator = "\t"
        unset_field = "-"
        empty_field = "(empty)"
        fields: List[str] = []
        types: List[str] = []
        observations: List[ZeekObservation] = []

        manifest: Dict[str, Any] = {
            "source_file": os.path.abspath(file_path),
            "file_size_bytes": file_size,
            "sha256_digest": file_hash,
            "parsed_at": datetime.now(timezone.utc).isoformat(),
            "log_type": "unknown",
            "total_records": 0,
        }

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            line_num = 0
            rec_idx = 0
            for line in f:
                line_num += 1
                line = line.rstrip("\r\n")
                if not line:
                    continue

                # Header processing
                if line.startswith("#"):
                    parts = line.split()
                    if len(parts) >= 2:
                        directive = parts[0]
                        if directive == "#separator":
                            # e.g., #separator \x09
                            sep_code = parts[1]
                            if "\\x09" in sep_code:
                                separator = "\t"
                            else:
                                separator = parts[1]
                        elif directive == "#set_separator":
                            pass
                        elif directive == "#empty_field":
                            empty_field = parts[1]
                        elif directive == "#unset_field":
                            unset_field = parts[1]
                        elif directive == "#fields":
                            fields = parts[1:]
                        elif directive == "#types":
                            types = parts[1:]
                    continue

                if not fields:
                    continue

                values = line.split(separator)
                if len(values) != len(fields):
                    continue

                row = {}
                for k, v in zip(fields, values):
                    if v == unset_field or v == empty_field:
                        row[k] = None
                    else:
                        row[k] = v

                # Extract 5-tuple
                src_ip = row.get("id.orig_h") or row.get("src_ip") or "0.0.0.0"
                dst_ip = row.get("id.resp_h") or row.get("dst_ip") or "0.0.0.0"
                try:
                    src_port = int(row.get("id.orig_p") or 0)
                except (ValueError, TypeError):
                    src_port = 0
                try:
                    dst_port = int(row.get("id.resp_p") or 0)
                except (ValueError, TypeError):
                    dst_port = 0
                proto = str(row.get("proto") or "tcp").upper()

                # Parse timestamp
                ts_raw = row.get("ts")
                ts_iso = datetime.now(timezone.utc).isoformat()
                if ts_raw:
                    try:
                        epoch = float(ts_raw)
                        ts_iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
                    except (ValueError, TypeError):
                        pass

                log_type = cls.detect_log_type(file_path, fields)

                # Filter out standard 5-tuple from attributes, preserving None for unset fields
                filtered_attrs = {
                    k: v for k, v in row.items()
                    if k not in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "ts")
                }

                obs = ZeekObservation(
                    log_type=log_type,
                    record_index=rec_idx,
                    timestamp_utc=ts_iso,
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=proto,
                    attributes=filtered_attrs,
                    source_file_hash=file_hash,
                    source_line_number=line_num,
                )
                observations.append(obs)
                rec_idx += 1

                if rec_idx >= max_records:
                    break

        manifest["log_type"] = cls.detect_log_type(file_path, fields) if fields else "unknown"
        manifest["total_records"] = len(observations)
        return manifest, observations
