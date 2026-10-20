"""
EVIDENCEOS Native Desktop Forensic Theme
Dark Graphite Workbench Palette with Restrained Tactical Accents
"""

DARK_THEME_QSS = """
/* Global Window & Base Controls */
QMainWindow, QWidget {
    background-color: #080c14;
    color: #f8fafc;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: 12px;
}

/* Toolbars & Headers */
QToolBar {
    background-color: #0b101c;
    border-bottom: 1px solid #1e293b;
    padding: 6px 12px;
    spacing: 8px;
}

QToolBar#caseToolBar {
    background-color: #0c1220;
    border-bottom: 1px solid #1e293b;
    padding: 4px 14px;
    spacing: 12px;
}

/* Sidebar Navigation */
QListWidget#sidebarNav {
    background-color: #090d16;
    border: none;
    border-right: 1px solid #1e293b;
    outline: none;
    padding-top: 10px;
}

QListWidget#sidebarNav::item {
    height: 40px;
    padding-left: 14px;
    margin: 3px 8px;
    border-radius: 5px;
    color: #94a3b8;
    font-weight: 600;
    font-size: 12px;
    border-left: 3px solid transparent;
}

QListWidget#sidebarNav::item:hover {
    background-color: #121a2c;
    color: #f8fafc;
}

QListWidget#sidebarNav::item:selected {
    background-color: #0e2a42;
    color: #22d3ee;
    font-weight: bold;
    border-left: 3px solid #06b6d4;
}

/* Scroll Areas */
QScrollArea {
    border: none;
    background-color: transparent;
}

QScrollArea > QWidget > QWidget {
    background-color: transparent;
}

/* Side Navigation / Tab Bar (Fallback) */
QTabBar::tab {
    background-color: #0e1422;
    color: #94a3b8;
    padding: 8px 16px;
    margin-right: 2px;
    border: 1px solid #1e293b;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: 500;
}

QTabBar::tab:selected {
    background-color: #131a2b;
    color: #22d3ee;
    border-top: 2px solid #06b6d4;
    font-weight: bold;
}

QTabBar::tab:hover:!selected {
    background-color: #162035;
    color: #f8fafc;
}

QTabWidget::pane {
    border: 1px solid #1e293b;
    background-color: #080c14;
}

/* Tables & Lists */
QTableWidget, QTableView {
    background-color: #090e1a;
    alternate-background-color: #0d1424;
    gridline-color: #1e293b;
    color: #f8fafc;
    selection-background-color: #0e3048;
    selection-color: #22d3ee;
    border: 1px solid #1e293b;
    border-radius: 4px;
}

QHeaderView::section {
    background-color: #0e1422;
    color: #94a3b8;
    padding: 6px;
    border: 1px solid #1e293b;
    font-weight: bold;
    font-size: 11px;
    text-transform: uppercase;
}

/* Buttons */
QPushButton {
    background-color: #131a2b;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 600;
    font-size: 12px;
}

QPushButton:hover {
    background-color: #1e293b;
    border-color: #06b6d4;
    color: #22d3ee;
}

QPushButton:pressed {
    background-color: #0f172a;
    border-color: #0891b2;
}

QPushButton:disabled {
    background-color: #0b101c;
    color: #475569;
    border-color: #1e293b;
}

/* Accent Action Button (Cyan) */
QPushButton#actionButton {
    background-color: #0891b2;
    color: #ffffff;
    border: 1px solid #06b6d4;
}

QPushButton#actionButton:hover {
    background-color: #06b6d4;
    color: #080c14;
}

/* Inputs & Combos */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #090e1a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 4px;
    padding: 5px 8px;
    font-size: 12px;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border-color: #06b6d4;
    background-color: #0d1526;
}

QComboBox::drop-down {
    border: none;
    padding-right: 8px;
}

QComboBox QAbstractItemView {
    background-color: #0d1424;
    border: 1px solid #334155;
    selection-background-color: #0e3048;
    selection-color: #22d3ee;
    color: #f8fafc;
}

/* Progress Bars */
QProgressBar {
    border: 1px solid #1e293b;
    border-radius: 4px;
    background-color: #090e1a;
    text-align: center;
    color: #f8fafc;
    font-size: 10px;
    font-weight: bold;
}

QProgressBar::chunk {
    background-color: #06b6d4;
    border-radius: 3px;
}

/* Group Boxes / Card Containers */
QGroupBox {
    background-color: #0e1422;
    border: 1px solid #1e293b;
    border-radius: 6px;
    margin-top: 18px;
    padding: 12px;
    font-weight: bold;
    color: #22d3ee;
}

QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 4px;
    background-color: #0e1422;
}

/* Scrollbars */
QScrollBar:vertical {
    border: none;
    background-color: #080c14;
    width: 8px;
    margin: 0px;
}

QScrollBar::handle:vertical {
    background-color: #1e293b;
    min-height: 20px;
    border-radius: 4px;
}

QScrollBar::handle:vertical:hover {
    background-color: #06b6d4;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QScrollBar:horizontal {
    border: none;
    background-color: #080c14;
    height: 8px;
    margin: 0px;
}

QScrollBar::handle:horizontal {
    background-color: #1e293b;
    min-width: 20px;
    border-radius: 4px;
}

QScrollBar::handle:horizontal:hover {
    background-color: #06b6d4;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
"""
