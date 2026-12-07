import json
import os
import socket
import struct
import zipfile
import hashlib

import pytest

from app.datasets.pcap_parser import extract_flows_from_pcap
from app.investigation.campaign import CampaignCorrelator
from app.investigation.crypto_seal import Ed25519CustodySigner, verify_vault_archive
from app.models.entities import Alert, Dataset
from desktop.main_window import MainWindow
from desktop.services.evaluation_service import EvaluationService
from desktop.widgets.command_palette import CommandPaletteDialog


def _build_minimal_ipv4_tcp_pcap(path: str):
    """Writes a minimal valid little-endian PCAP with 2 TCP packets (fwd + bwd)."""
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    def _pkt(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, ts_sec: int) -> bytes:
        eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
        tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 8192, 0, 0)
        total_len = 20 + len(tcp)
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, total_len, 1, 0, 64, 6, 0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        frame = eth + ip + tcp
        rec_hdr = struct.pack("<IIII", ts_sec, 0, len(frame), len(frame))
        return rec_hdr + frame

    p1 = _pkt("10.0.0.5", "192.168.1.10", 54321, 443, 0x02, 1700000000)  # SYN
    p2 = _pkt("192.168.1.10", "10.0.0.5", 443, 54321, 0x12, 1700000001)  # SYN+ACK
    with open(path, "wb") as f:
        f.write(global_hdr + p1 + p2)


def test_pcap_flow_extraction(tmp_path):
    pcap_path = tmp_path / "capture.pcap"
    _build_minimal_ipv4_tcp_pcap(str(pcap_path))

    df = extract_flows_from_pcap(str(pcap_path))
    assert len(df) == 1
    row = df.iloc[0]
    assert row["src_ip"] == "10.0.0.5"
    assert row["dst_ip"] == "192.168.1.10"
    assert row["protocol"] == "TCP"
    assert row["total_fwd_packets"] == 1
    assert row["total_bwd_packets"] == 1
    assert row["syn_flag_count"] == 2
    assert row["ack_flag_count"] == 1
    assert row["flow_duration"] == pytest.approx(1.0)


def test_vault_archive_verification_and_tamper_detection(tmp_path):
    report_body = {"case_id": "CASE-TEST1234", "verdict": "confirmed"}
    seal = Ed25519CustodySigner.sign_dossier(report_body)
    dossier = {**report_body, "custody_seal": seal}
    dossier_bytes = json.dumps(dossier).encode("utf-8")
    dossier_sha = hashlib.sha256(dossier_bytes).hexdigest()

    zip_path = tmp_path / "vault.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("dossier.json", dossier_bytes)
        zf.writestr("manifest.sha256", f"{dossier_sha}  dossier.json\n")

    ok = verify_vault_archive(str(zip_path))
    assert ok["valid"] is True
    assert ok["verified_files"] == ["dossier.json"]
    assert ok["custody_seals_valid"] == 1

    # Tamper with dossier.json
    tampered_zip = tmp_path / "tampered.zip"
    with zipfile.ZipFile(tampered_zip, "w") as zf:
        zf.writestr("dossier.json", b'{"case_id": "TAMPERED"}')
        zf.writestr("manifest.sha256", f"{dossier_sha}  dossier.json\n")

    bad = verify_vault_archive(str(tampered_zip))
    assert bad["valid"] is False
    assert bad["tampered_files"] == ["dossier.json"]


def test_attack_navigator_layer_export():
    a1 = Alert(id="a1", src_ip="10.0.0.1", dst_ip="10.0.0.99", attack_category="PortScan")
    a2 = Alert(id="a2", src_ip="10.0.0.1", dst_ip="10.0.0.99", attack_category="DDoS")
    campaigns = CampaignCorrelator.correlate_alerts([a1, a2])
    layer = CampaignCorrelator.export_attack_navigator_layer(campaigns)
    assert layer["versions"]["navigator"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    tids = {t["techniqueID"] for t in layer["techniques"]}
    assert "T1046" in tids
    assert "T1498" in tids


def test_cross_dataset_generalization_benchmark(db_session, tmp_path):
    csv_a = tmp_path / "train.csv"
    csv_b = tmp_path / "test.csv"
    csv_a.write_text("f1,f2,label\n1,2,BENIGN\n2,3,BENIGN\n100,200,DDoS\n120,220,DDoS\n", encoding="utf-8")
    csv_b.write_text("f1,f2,label\n1.5,2.5,BENIGN\n110,210,DDoS\n", encoding="utf-8")

    ds_a = Dataset(name="DS_A", filename="train.csv", file_path=str(csv_a), row_count=4, column_count=3, target_column="label")
    ds_b = Dataset(name="DS_B", filename="test.csv", file_path=str(csv_b), row_count=2, column_count=3, target_column="label")
    db_session.add_all([ds_a, ds_b])
    db_session.flush()

    res = EvaluationService.run_cross_dataset_benchmark(ds_a.id, ds_b.id, db=db_session)
    assert res["common_features_count"] == 2
    assert res["cross_accuracy_pct"] == 100.0


def test_command_palette_and_background_job_indicator(qapp):
    win = MainWindow()
    win.set_background_job("TRAINING RF")
    assert not win.lbl_job_status.isHidden()
    assert "TRAINING RF" in win.lbl_job_status.text()
    win.set_background_job(None)
    assert win.lbl_job_status.isHidden()

    dlg = CommandPaletteDialog(win)
    dlg.txt_query.setText("Reports")
    qapp.processEvents()
    assert dlg.results.count() >= 1
    seen = []
    dlg.navigate_tab.connect(seen.append)
    dlg._activate_current()
    assert seen == [8]
    dlg.deleteLater()
    win.close()
    win.deleteLater()
    qapp.processEvents()
