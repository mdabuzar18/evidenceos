"""Zeek Log and Binary PCAP/PCAPNG Adapters for EVIDENCEOS.

Provides high-fidelity ingestion for:
1. Zeek / Bro structured network audit logs (conn.log, dns.log, http.log)
2. Raw binary packet captures (PCAP / PCAPNG) with zero-external-dependency stream parsing
"""

import os
import struct
import socket
from datetime import datetime, timezone
from typing import Dict, Any, List, Tuple, Optional
import pandas as pd

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.models import UnifiedSecurityEvent, NetworkContext, compute_record_hash


# ---------------------------------------------------------------------------
# 1. Zeek / Bro Structured Log Adapter
# ---------------------------------------------------------------------------

ZEEK_CONN_CANONICAL_COLUMNS: List[str] = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes",
    "conn_state", "local_orig", "local_resp", "missed_bytes",
    "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents"
]


class ZeekLogAdapter(BaseDatasetAdapter):
    """
    Adapter for Zeek (Bro) tab-separated network analysis logs.
    Handles #fields directives, handles empty/unset fields ('-', '(empty)'),
    and maps network flow tuples without losing original fields.
    """
    adapter_id: str = "zeek_log"
    adapter_version: str = "1.0.0"
    dataset_name: str = "Zeek Structured Network Audit Log"
    telemetry_type: str = "zeek_log"
    default_target_column: Optional[str] = "conn_state"
    canonical_columns: List[str] = ZEEK_CONN_CANONICAL_COLUMNS

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        clean_lower = [c.lower() for c in clean_columns]

        # Check for Zeek flow tuple markers: id.orig_h / id.resp_h
        if any(c in clean_lower for c in ["id.orig_h", "id.resp_h", "orig_bytes", "conn_state"]):
            return True, 0.97

        # Check file content header for #separator / #fields
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                first_lines = [f.readline() for _ in range(10)]
            if any(line.startswith("#fields") or line.startswith("#separator") for line in first_lines):
                return True, 0.99
        except Exception:
            pass

        return False, 0.0

    @classmethod
    def extract_unified_event(
        cls,
        row: Dict[str, Any],
        record_idx: int,
        dataset_id: str,
        target_column: Optional[str] = None,
    ) -> UnifiedSecurityEvent:
        target_col = target_column or cls.default_target_column
        label_val = str(row.get(target_col, "Unknown")).strip() if target_col in row else None

        src_ip = str(row.get("id.orig_h", row.get("src_ip", "0.0.0.0")))
        dst_ip = str(row.get("id.resp_h", row.get("dst_ip", "0.0.0.0")))

        src_port = 0
        try:
            src_port = int(float(row.get("id.orig_p", row.get("src_port", 0))))
        except (ValueError, TypeError):
            src_port = 0

        dst_port = 0
        try:
            dst_port = int(float(row.get("id.resp_p", row.get("dst_port", 0))))
        except (ValueError, TypeError):
            dst_port = 0

        proto = str(row.get("proto", "tcp")).upper()
        conn_state = str(row.get("conn_state", ""))

        net_ctx = NetworkContext(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
        )

        # Zeek anomalous connection state indicators (e.g. S0, REJ, RSTO, RSTOS0)
        is_suspicious = conn_state in ("S0", "REJ", "RSTO", "RSTOS0", "RSTR", "SHR")
        if label_val and label_val.lower() in ("attack", "malicious", "1"):
            is_suspicious = True

        return UnifiedSecurityEvent(
            event_uid=f"EVD-ZEEK-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row.get("ts", "1970-01-01T00:00:00Z")),
            telemetry_type=cls.telemetry_type,
            source_dataset_id=dataset_id,
            source_record_id=str(row.get("uid", f"row_{record_idx}")),
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            severity="high" if is_suspicious else "low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        return {
            "source": "Zeek Network Security Monitor (formerly Bro)",
            "source_url": "https://zeek.org",
            "citation": "Paxson, V. (1999). Bro: a system for detecting network intruders in real-time. Computer Networks.",
            "version": "Zeek Log TSV Format",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "Tab-Separated Zeek Audit Log",
        }


# ---------------------------------------------------------------------------
# 2. Binary PCAP / PCAPNG Adapter
# ---------------------------------------------------------------------------

class PCAPBinaryAdapter(BaseDatasetAdapter):
    """
    Adapter for raw binary packet captures (.pcap, .pcapng).
    Parses packet headers directly via standard binary unpack without treating
    the binary stream as tabular CSV text.
    """
    adapter_id: str = "pcap_binary"
    adapter_version: str = "1.0.0"
    dataset_name: str = "Binary Packet Capture (PCAP/PCAPNG)"
    telemetry_type: str = "pcap"
    default_target_column: Optional[str] = "protocol"
    canonical_columns: List[str] = [
        "packet_idx", "timestamp", "caplen", "wirelen",
        "eth_type", "src_ip", "dst_ip", "src_port", "dst_port",
        "protocol", "ip_ttl", "payload_len"
    ]

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        ext = os.path.splitext(file_path)[1].lower()
        if ext in (".pcap", ".cap", ".pcapng"):
            return True, 0.99

        # Inspect binary magic bytes
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
            if magic in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a"):
                return True, 1.0
        except Exception:
            pass

        return False, 0.0

    @classmethod
    def parse_pcap_packets(cls, file_path: str, max_packets: int = 50000) -> List[Dict[str, Any]]:
        """
        Extracts individual packet metadata from classical Libpcap or PCAPNG streams.
        Parses Ethernet, IPv4, TCP/UDP headers safely.
        """
        packets = []
        if not os.path.exists(file_path):
            return packets

        with open(file_path, "rb") as f:
            magic = f.read(4)
            if not magic:
                return packets

            # Classical PCAP
            if magic in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"):
                endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
                hdr = f.read(20)  # skip rest of 24-byte global header
                if len(hdr) < 20:
                    return packets

                pkt_idx = 0
                while pkt_idx < max_packets:
                    pkt_hdr = f.read(16)
                    if len(pkt_hdr) < 16:
                        break
                    ts_sec, ts_usec, caplen, wirelen = struct.unpack(f"{endian}IIII", pkt_hdr)
                    pkt_data = f.read(caplen)
                    if len(pkt_data) < caplen:
                        break

                    record = cls._parse_ethernet_frame(pkt_data, pkt_idx, ts_sec, ts_usec, caplen, wirelen)
                    packets.append(record)
                    pkt_idx += 1

            # PCAPNG: Section Header Block
            elif magic == b"\x0a\x0d\x0d\x0a":
                # Basic PCAPNG block traversal
                f.seek(0)
                pkt_idx = 0
                while pkt_idx < max_packets:
                    blk_hdr = f.read(8)
                    if len(blk_hdr) < 8:
                        break
                    b_type, b_total_len = struct.unpack("<II", blk_hdr)
                    if b_total_len < 12:
                        break
                    body_len = b_total_len - 12
                    body = f.read(body_len)
                    f.read(4)  # trailing total len

                    # Type 0x00000006 = Enhanced Packet Block (EPB)
                    if b_type == 6 and len(body) >= 20:
                        _if_id, ts_high, ts_low, caplen, wirelen = struct.unpack("<IIIII", body[:20])
                        pkt_data = body[20:20 + caplen]
                        ts = ((ts_high << 32) | ts_low) / 1000000.0
                        record = cls._parse_ethernet_frame(pkt_data, pkt_idx, int(ts), int((ts % 1) * 1000000), caplen, wirelen)
                        packets.append(record)
                        pkt_idx += 1
            else:
                # Fallback empty packet list if unknown magic
                pass

        return packets

    @classmethod
    def _parse_ethernet_frame(
        cls,
        data: bytes,
        idx: int,
        ts_sec: int,
        ts_usec: int,
        caplen: int,
        wirelen: int
    ) -> Dict[str, Any]:
        """Parses Layer 2/3/4 packet bytes."""
        ts_str = datetime.fromtimestamp(ts_sec, tz=timezone.utc).isoformat()
        res = {
            "packet_idx": idx,
            "timestamp": ts_str,
            "caplen": caplen,
            "wirelen": wirelen,
            "eth_type": "0x0000",
            "src_ip": "0.0.0.0",
            "dst_ip": "0.0.0.0",
            "src_port": 0,
            "dst_port": 0,
            "protocol": "RAW",
            "ip_ttl": 64,
            "payload_len": 0,
        }

        if len(data) < 14:
            return res

        eth_proto = struct.unpack("!H", data[12:14])[0]
        res["eth_type"] = f"0x{eth_proto:04x}"

        # IPv4 (0x0800)
        if eth_proto == 0x0800 and len(data) >= 34:
            ip_hdr = data[14:34]
            ihl = (ip_hdr[0] & 0x0F) * 4
            ttl = ip_hdr[8]
            proto_num = ip_hdr[9]
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])

            res["src_ip"] = src_ip
            res["dst_ip"] = dst_ip
            res["ip_ttl"] = ttl

            proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
            proto_name = proto_map.get(proto_num, f"IP-{proto_num}")
            res["protocol"] = proto_name

            transport_offset = 14 + ihl
            if proto_num in (6, 17) and len(data) >= transport_offset + 4:
                src_p, dst_p = struct.unpack("!HH", data[transport_offset:transport_offset + 4])
                res["src_port"] = src_p
                res["dst_port"] = dst_p

            res["payload_len"] = max(0, len(data) - transport_offset)

        return res

    @classmethod
    def extract_unified_event(
        cls,
        row: Dict[str, Any],
        record_idx: int,
        dataset_id: str,
        target_column: Optional[str] = None,
    ) -> UnifiedSecurityEvent:
        target_col = target_column or cls.default_target_column
        label_val = str(row.get(target_col, "Normal")).strip() if target_col in row else "Normal"

        net_ctx = NetworkContext(
            src_ip=str(row.get("src_ip", "0.0.0.0")),
            dst_ip=str(row.get("dst_ip", "0.0.0.0")),
            src_port=int(row.get("src_port", 0)),
            dst_port=int(row.get("dst_port", 0)),
            protocol=str(row.get("protocol", "RAW")),
        )

        return UnifiedSecurityEvent(
            event_uid=f"EVD-PCAP-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row.get("timestamp", "1970-01-01T00:00:00Z")),
            telemetry_type=cls.telemetry_type,
            source_dataset_id=dataset_id,
            source_record_id=f"pkt_{record_idx}",
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            severity="low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        ext = os.path.splitext(file_path)[1].lower()
        return {
            "source": "Binary Packet Capture",
            "source_url": "https://www.tcpdump.org",
            "citation": "Jacobson, V., Leres, C., & McCanne, S. (1989). Libpcap / tcpdump. Lawrence Berkeley Laboratory.",
            "version": "PCAPNG Block Format" if ext == ".pcapng" else "Libpcap 2.4 Format",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "Binary Packet Stream",
        }
