import os
import tempfile
import pytest
from PySide6.QtWidgets import QApplication

from app.datasets.processor import is_headerless_unsw_file, analyze_csv_dataset, UNSW_NB15_CANONICAL_COLUMNS
from desktop.services.report_service import _derive_provenance_label
from desktop.views.models_view import ModelsView
from desktop.views.domain_view import DomainReputationView


def test_headerless_unsw_file_detection():
    # 1. Create a dummy CSV with 49 columns and an IP address in the first column
    with tempfile.NamedTemporaryFile("w", suffix="_UNSW-NB15_2.csv", delete=False) as f:
        # First row is data, not header
        row1 = ["59.166.0.0", "6055", "149.171.126.5", "54145", "TCP"] + ["0"] * 42 + ["Normal", "0"]
        f.write(",".join(row1) + "\n")
        row2 = ["59.166.0.1", "6056", "149.171.126.5", "54146", "TCP"] + ["0"] * 42 + ["Normal", "0"]
        f.write(",".join(row2) + "\n")
        temp_path = f.name

    try:
        assert is_headerless_unsw_file(temp_path) is True

        # When analyzed, it should use UNSW_NB15_CANONICAL_COLUMNS as column names
        stats = analyze_csv_dataset(temp_path)
        assert stats["column_count"] == 49
        assert stats["columns"] == UNSW_NB15_CANONICAL_COLUMNS
        assert stats["columns"][0] == "srcip"
        assert stats["columns"][-1] == "label"
        # Target column should be recognized as 'label' or 'attack_cat', not '2' or data value
        assert stats["target_column"] in ("label", "attack_cat")
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def test_derive_provenance_label():
    # UNSW-NB15
    p_type, p_notice = _derive_provenance_label("UNSW-NB15_2.csv", "unsw_nb15")
    assert p_type == "public_research_dataset"
    assert "UNSW-NB15" in p_notice
    assert "PRODUCTION ENTERPRISE" not in p_notice

    # CICIDS2017
    p_type, p_notice = _derive_provenance_label("CICIDS2017 Benchmark Flow Capture", "cicids2017")
    assert p_type == "public_research_dataset"
    assert "CICIDS2017" in p_notice
    assert "PRODUCTION ENTERPRISE" not in p_notice

    # Synthetic demo
    p_type, p_notice = _derive_provenance_label("Synthetic Benchmark", "demo_sample")
    assert p_type == "synthetic_benchmark"
    assert "PRODUCTION ENTERPRISE" not in p_notice


def test_models_view_clear_evaluation_panel(qapp):
    view = ModelsView()
    view.lbl_acc.setText("<b>Accuracy</b><br/>99.9%")
    assert "99.9%" in view.lbl_acc.text()

    view._clear_evaluation_panel("Reset for test")
    assert "—" in view.lbl_acc.text()
    assert view.table_per_class.rowCount() == 0


def test_domain_view_clears_stale_results_on_text_change(qapp):
    view = DomainReputationView()
    # Emulate populated result
    view.stack_results.setCurrentIndex(1)
    view.lbl_meta_url.setText("https://stale-bank.com/")
    assert view.stack_results.currentIndex() == 1

    # Text changed to empty clears populated result
    view._on_domain_text_changed("")
    assert view.stack_results.currentIndex() == 0

    # Emulate populated result again
    view.stack_results.setCurrentIndex(1)
    view.lbl_meta_url.setText("https://stale-bank.com/")
    # Text changed to a different URL clears populated result
    view._on_domain_text_changed("https://fresh-domain.org/")
    assert view.stack_results.currentIndex() == 0
