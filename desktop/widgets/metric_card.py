from PySide6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QProgressBar
from PySide6.QtCore import Qt


class MetricCard(QFrame):
    def __init__(self, title: str, value: str, subtext: str, accent_color: str = "#06b6d4", progress_val: int = 75, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"""
            QFrame {{
                background-color: #0e1422;
                border: 1px solid #1e293b;
                border-radius: 6px;
                padding: 10px;
            }}
            QFrame:hover {{
                border-color: {accent_color};
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(4)

        # Header: Title
        lbl_title = QLabel(title.upper())
        lbl_title.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold; border: none; background: transparent;")
        layout.addWidget(lbl_title)

        # Value & Subtext Row
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)

        self.lbl_val = QLabel(value)
        self.lbl_val.setStyleSheet(f"color: {accent_color}; font-size: 20px; font-weight: bold; font-family: monospace; border: none; background: transparent;")
        row.addWidget(self.lbl_val)

        self.lbl_sub = QLabel(subtext)
        self.lbl_sub.setStyleSheet("color: #cbd5e1; font-size: 10px; font-weight: 500; border: none; background: transparent;")
        self.lbl_sub.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        row.addWidget(self.lbl_sub)
        layout.addLayout(row)

        # Meter
        self.bar = QProgressBar()
        self.bar.setFixedHeight(4)
        self.bar.setTextVisible(False)
        self.bar.setValue(progress_val)
        self.bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #1e293b;
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background-color: {accent_color};
                border-radius: 2px;
            }}
        """)
        layout.addWidget(self.bar)

    def set_value(self, val: str, subtext: str = None, progress: int = None):
        self.lbl_val.setText(val)
        if subtext is not None:
            self.lbl_sub.setText(subtext)
        if progress is not None:
            self.bar.setValue(progress)
