from PySide6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QProgressBar, QSizePolicy
from PySide6.QtCore import Qt
from desktop.theme import MATERIALS


class MetricCard(QFrame):
    def __init__(self, title: str, value: str, subtext: str, accent_color: str = "#06b6d4", progress_val: int = 75, parent=None):
        super().__init__(parent)
        self.accent_color = accent_color
        self.progress_val = progress_val

        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(3)

        # Header: Title
        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.lbl_title.setWordWrap(True)
        layout.addWidget(self.lbl_title)

        # Value
        self.lbl_val = QLabel(value)
        layout.addWidget(self.lbl_val)

        # Meter
        self.bar = QProgressBar()
        self.bar.setFixedHeight(3)
        self.bar.setTextVisible(False)
        self.bar.setValue(progress_val)
        layout.addWidget(self.bar)

        # Subtitle / Footnote
        self.lbl_sub = QLabel(subtext)
        self.lbl_sub.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.lbl_sub.setWordWrap(True)
        layout.addWidget(self.lbl_sub)

        self.update_theme()

    def update_theme(self):
        self.setStyleSheet(f"""
            QFrame {{
                background-color: {MATERIALS.subsurface};
                border: 1px solid {MATERIALS.edge_border};
                border-radius: 6px;
                padding: 6px 8px;
            }}
            QFrame:hover {{
                border-color: {self.accent_color};
            }}
        """)
        self.lbl_title.setStyleSheet(f"color: {MATERIALS.text_secondary}; font-size: 9px; font-weight: bold; letter-spacing: 0.5px; border: none; background: transparent;")
        self.lbl_val.setStyleSheet(f"color: {self.accent_color}; font-size: 19px; font-weight: bold; font-family: monospace; border: none; background: transparent;")
        self.lbl_sub.setStyleSheet(f"color: {MATERIALS.text_tertiary}; font-size: 9px; font-weight: 500; border: none; background: transparent;")
        self.bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: {MATERIALS.canvas};
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background-color: {self.accent_color};
                border-radius: 2px;
            }}
        """)

    def set_value(self, val: str, subtext: str = None, progress: int = None):
        self.lbl_val.setText(val)
        if subtext is not None:
            self.lbl_sub.setText(subtext)
        if progress is not None:
            self.bar.setValue(progress)
