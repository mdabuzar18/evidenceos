"""Pure-Python PCAP / PCAPNG Packet Capture Flow Extractor for EVIDENCEOS."""

import os
import socket
import struct
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import pandas as pd


PCAP_LE_MAGIC = {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"}
PCAP_BE_MAGIC = {b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _parse_ipv4_packet(frame: bytes, link_type: int) -> Tuple[str, str, int, int, str, int, int] | None:
    """Extracts (src_ip, dst_ip, src_port, dst_port, proto_name, payload_len, tcp_flags) from a raw frame."""
    offset = 0
    if link_type == 1:  # Ethernet II
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN
            ethertype = struct.unpack("!H", frame[16:18])[0]
            offset = 18
        if ethertype != 0x0800:
            return None
    elif link_type == 113:  # Linux cooked capture (SLL)
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        offset = 16
        if ethertype != 0x0800:
            return None
    elif link_type in (101, 228, 12):  # Raw IPv4
        offset = 0
    else:
        return None

    if len(frame) < offset + 20:
        return None
    ver_ihl = frame[offset]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(frame) < offset + ihl:
        return None

    total_len = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
    proto_num = frame[offset + 9]
    src_ip = socket.inet_ntoa(frame[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(frame[offset + 16 : offset + 20])

    l4_off = offset + ihl
    src_port = 0
    dst_port = 0
    tcp_flags = 0

    if proto_num == 6 and len(frame) >= l4_off + 14:  # TCP
        src_port, dst_port = struct.unpack("!HH", frame[l4_off : l4_off + 4])
        tcp_flags = frame[l4_off + 13]
        proto_name = "TCP"
    elif proto_num == 17 and len(frame) >= l4_off + 8:  # UDP
        src_port, dst_port = struct.unpack("!HH", frame[l4_off : l4_off + 4])
        proto_name = "UDP"
    elif proto_num == 1:
        proto_name = "ICMP"
    else:
        proto_name = f"IP/{proto_num}"

    return src_ip, dst_ip, src_port, dst_port, proto_name, max(total_len, len(frame) - offset), tcp_flags


def _iter_pcap_packets(data: bytes) -> List[Tuple[float, bytes, int]]:
    """Iterates classic PCAP packets returning (timestamp_sec, frame_bytes, link_type)."""
    magic = data[:4]
    if magic in PCAP_LE_MAGIC:
        endian = "<"
    elif magic in PCAP_BE_MAGIC:
        endian = ">"
    else:
        raise ValueError("Unsupported PCAP magic header.")

    nano = magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")
    _, _, _, _, _, _, link_type = struct.unpack(f"{endian}IHHiIII", data[:24])

    packets: List[Tuple[float, bytes, int]] = []
    pos = 24
    n = len(data)
    while pos + 16 <= n:
        ts_sec, ts_sub, incl_len, _ = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        if pos + incl_len > n:
            break
        ts = ts_sec + (ts_sub / 1e9 if nano else ts_sub / 1e6)
        packets.append((ts, data[pos : pos + incl_len], link_type))
        pos += incl_len
    return packets


def _iter_pcapng_packets(data: bytes) -> List[Tuple[float, bytes, int]]:
    """Iterates PCAPNG Enhanced Packet Blocks (type 6) returning (timestamp_sec, frame_bytes, link_type)."""
    packets: List[Tuple[float, bytes, int]] = []
    pos = 0
    n = len(data)
    link_types: List[int] = [1]
    endian = "<"

    while pos + 12 <= n:
        block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])
        if block_type == 0x0A0D0D0A and pos + 12 <= n:
            bom = data[pos + 8 : pos + 12]
            if bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            elif bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])

        if block_len < 12 or pos + block_len > n:
            break

        body = data[pos + 8 : pos + block_len - 4]
        if block_type == 0x00000001 and len(body) >= 8:  # Interface Description Block
            lt = struct.unpack(f"{endian}H", body[0:2])[0]
            link_types.append(lt)
        elif block_type == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
            iface_id, ts_high, ts_low, cap_len, _ = struct.unpack(f"{endian}IIIII", body[:20])
            ts = ((ts_high << 32) | ts_low) / 1e6
            lt = link_types[iface_id + 1] if (iface_id + 1) < len(link_types) else link_types[0]
            frame = body[20 : 20 + cap_len]
            packets.append((ts, frame, lt))

        pos += block_len
    return packets


def extract_flows_from_pcap(file_path: str, max_packets: int = 200000) -> pd.DataFrame:
    """
    Parses a PCAP or PCAPNG file and aggregates IPv4 packets into bidirectional 5-tuple flows.
    Returns a DataFrame ready for EVIDENCEOS ingestion and ML feature extraction.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"PCAP file not found: {file_path}")

    with open(file_path, "rb") as f:
        data = f.read()

    if len(data) < 24:
        raise ValueError("File is too small to be a valid PCAP/PCAPNG capture.")

    magic = data[:4]
    if magic == PCAPNG_MAGIC:
        raw_packets = _iter_pcapng_packets(data)
    elif magic in PCAP_LE_MAGIC or magic in PCAP_BE_MAGIC:
        raw_packets = _iter_pcap_packets(data)
    else:
        raise ValueError("Unrecognized PCAP/PCAPNG magic bytes.")

    flows: Dict[Tuple[str, str, int, int, str], Dict[str, Any]] = defaultdict(
        lambda: {
            "first_ts": None,
            "last_ts": None,
            "fwd_packets": 0,
            "bwd_packets": 0,
            "fwd_bytes": 0,
            "bwd_bytes": 0,
            "syn_count": 0,
            "ack_count": 0,
            "rst_count": 0,
            "fin_count": 0,
        }
    )

    for ts, frame, link_type in raw_packets[:max_packets]:
        parsed = _parse_ipv4_packet(frame, link_type)
        if not parsed:
            continue
        src_ip, dst_ip, src_port, dst_port, proto, plen, flags = parsed

        fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
        rev_key = (dst_ip, src_ip, dst_port, src_port, proto)
        if rev_key in flows and fwd_key not in flows:
            key = rev_key
            is_fwd = False
        else:
            key = fwd_key
            is_fwd = True

        st = flows[key]
        if st["first_ts"] is None or ts < st["first_ts"]:
            st["first_ts"] = ts
        if st["last_ts"] is None or ts > st["last_ts"]:
            st["last_ts"] = ts

        if is_fwd:
            st["fwd_packets"] += 1
            st["fwd_bytes"] += plen
        else:
            st["bwd_packets"] += 1
            st["bwd_bytes"] += plen

        if flags & 0x02:
            st["syn_count"] += 1
        if flags & 0x10:
            st["ack_count"] += 1
        if flags & 0x04:
            st["rst_count"] += 1
        if flags & 0x01:
            st["fin_count"] += 1

    rows: List[Dict[str, Any]] = []
    for (src_ip, dst_ip, src_port, dst_port, proto), st in flows.items():
        duration = max(0.0, (st["last_ts"] or 0.0) - (st["first_ts"] or 0.0))
        total_pkts = st["fwd_packets"] + st["bwd_packets"]
        total_bytes = st["fwd_bytes"] + st["bwd_bytes"]
        rows.append({
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "flow_duration": round(duration, 6),
            "total_fwd_packets": st["fwd_packets"],
            "total_bwd_packets": st["bwd_packets"],
            "total_packets": total_pkts,
            "total_fwd_bytes": st["fwd_bytes"],
            "total_bwd_bytes": st["bwd_bytes"],
            "total_bytes": total_bytes,
            "syn_flag_count": st["syn_count"],
            "ack_flag_count": st["ack_count"],
            "rst_flag_count": st["rst_count"],
            "fin_flag_count": st["fin_count"],
            "label": "UNLABELED_CAPTURE",
        })

    if not rows:
        raise ValueError("No valid IPv4 TCP/UDP/ICMP flows found in packet capture.")

    return pd.DataFrame(rows)
