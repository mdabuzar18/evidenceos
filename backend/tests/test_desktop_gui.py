import os
import pytest
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt

from desktop.main_window import MainWindow
from desktop.widgets.topology_widget import NetworkTopologyWidget
from desktop.views.explorer_view import EvidenceGraphWidget


def test_main_window_structure_and_navigation(qapp):
    window = MainWindow()
    assert window.stack.count() == 9
    assert window.nav_list.count() == 9

    # Test switching to every tab (including Research Evaluation)
    for i in range(9):
        window.switch_tab(i)
        assert window.stack.currentIndex() == i
        assert window.nav_list.currentRow() == i


def test_window_resizing_and_no_clipping(qapp):
    window = MainWindow()

    test_resolutions = [
        (1080, 700),
        (1200, 800),
        (1340, 860),
        (1600, 900),
    ]

    for w, h in test_resolutions:
        window.resize(w, h)
        window.show()
        qapp.processEvents()

        # Check topology widget bounds
        topo = window.view_overview.topo_canvas
        topo_w = topo.width()
        topo_h = topo.height()
        assert topo_w > 0 and topo_h > 0

        for n in topo.nodes:
            nx, ny = topo.get_node_coords(n)
            # Ensure coordinates are safely within the widget bounding box
            assert 0 <= nx <= topo_w, f"Node {n['id']} X {nx} exceeded widget width {topo_w}"
            assert 0 <= ny <= topo_h, f"Node {n['id']} Y {ny} exceeded widget height {topo_h}"


def test_overview_event_table_columns(qapp):
    window = MainWindow()
    table = window.view_overview.table

    assert table.columnCount() == 8
    assert table.rowCount() > 0

    # Ensure all rows have valid items and action button
    for r in range(table.rowCount()):
        uid_item = table.item(r, 0)
        assert uid_item is not None
        assert "EVD-" in uid_item.text()

        action_btn = table.cellWidget(r, 7)
        assert action_btn is not None
        assert action_btn.text() == "Inspect"


def test_evidence_graph_bounds(qapp):
    graph = EvidenceGraphWidget()
    graph.resize(800, 500)
    qapp.processEvents()

    gw = graph.width()
    gh = graph.height()
    for n in graph.nodes:
        nx, ny = graph.get_node_coords(n)
        assert 0 <= nx <= gw, f"Graph node {n['id']} X {nx} exceeded width {gw}"
        assert 0 <= ny <= gh, f"Graph node {n['id']} Y {ny} exceeded height {gh}"
