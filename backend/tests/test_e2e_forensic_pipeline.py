"""End-to-end forensic pipeline integration test:
PCAP import -> Alert creation -> Investigation -> Report generation -> Certified Vault export -> Vault verification.
"""

import json
import os
import socket
import struct

from app.datasets.pcap_parser import extract_flows_from_pcap
from app.investigation.crypto_seal import verify_vault_archive
from app.models.entities import Alert, Investigation
from desktop.services.report_service import ReportService


def _write_sample_pcap(path: str):
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    tcp = struct.pack("!HHIIBBHHH", 44444, 80, 1, 1, 5 << 4, 0x02, 8192, 0, 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
        socket.inet_aton("172.16.0.99"),
        socket.inet_aton("192.168.10.50"),
    )
    frame = eth + ip + tcp
    rec_hdr = struct.pack("<IIII", 1700000100, 0, len(frame), len(frame))
    with open(path, "wb") as f:
        f.write(global_hdr + rec_hdr + frame)


def test_e2e_pcap_to_verified_vault(db_session, tmp_path):
    # 1. PCAP flow extraction
    pcap_path = tmp_path / "e2e.pcap"
    _write_sample_pcap(str(pcap_path))
    df = extract_flows_from_pcap(str(pcap_path))
    assert len(df) == 1
    row = df.iloc[0]

    # 2. Persist Alert & Investigation
    alert = Alert(
        src_ip=str(row["src_ip"]),
        dst_ip=str(row["dst_ip"]),
        src_port=int(row["src_port"]),
        dst_port=int(row["dst_port"]),
        protocol=str(row["protocol"]),
        attack_category="DoS Hulk",
        severity="critical",
        confidence=0.94,
        raw_features_json=json.dumps({"syn_flag_count": int(row["syn_flag_count"])}),
        status="open",
    )
    db_session.add(alert)
    db_session.flush()

    inv = Investigation(
        alert_id=alert.id,
        status="completed",
        summary="[ANALYST NOTE] E2E verified from PCAP flow.",
    )
    db_session.add(inv)
    db_session.flush()

    # 3. Generate Report Dossier
    report = ReportService.generate_report(inv.id, db=db_session)
    assert os.path.isfile(report.json_path)
    assert os.path.isfile(report.pdf_path)

    # 4. Export Certified Vault & Verify Integrity
    vault_zip = tmp_path / "e2e_vault.zip"
    res = ReportService.export_certified_vault(report.id, str(vault_zip), db=db_session)
    assert os.path.isfile(vault_zip)
    assert res["files_count"] >= 3

    ver = verify_vault_archive(str(vault_zip))
    assert ver["valid"] is True
    assert not ver["tampered_files"]
    assert not ver["missing_files"]
