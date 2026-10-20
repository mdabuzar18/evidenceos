from PySide6.QtWidgets import QWidget
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont


class HorizontalBarChart(QWidget):
    """
    Renders styled horizontal percentage / attribution bars for threat categories and SHAP rankings.
    """
    def __init__(self, data=None, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(180)
        # data: list of {"label": str, "value": float, "color": str, "sublabel": str}
        self.data = data or []

    def set_data(self, data):
        self.data = data
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()
        painter.fillRect(0, 0, w, h, QColor("#0e1422"))

        if not self.data:
            painter.setPen(QColor("#64748b"))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, "No distribution data available")
            return

        row_count = len(self.data)
        margin_y = 12
        available_h = h - (margin_y * 2)
        row_h = max(24, available_h // row_count)

        font_label = QFont("Helvetica", 9)
        font_val = QFont("Courier", 9, QFont.Bold)

        for i, item in enumerate(self.data):
            y = margin_y + i * row_h
            lbl = item.get("label", "")
            val_pct = min(100.0, max(0.0, float(item.get("value", 0.0))))
            color = QColor(item.get("color", "#06b6d4"))
            sub = item.get("sublabel", f"{val_pct:.1f}%")

            # Label on left
            painter.setFont(font_label)
            painter.setPen(QColor("#f8fafc"))
            painter.drawText(10, y, 180, 16, Qt.AlignLeft | Qt.AlignVCenter, lbl)

            # Value string on right
            painter.setFont(font_val)
            painter.setPen(QColor("#22d3ee"))
            painter.drawText(w - 70, y, 60, 16, Qt.AlignRight | Qt.AlignVCenter, sub)

            # Bar track
            track_x = 200
            track_w = max(50, w - track_x - 80)
            bar_y = y + 4
            bar_h = 8

            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(QColor("#1e293b")))
            painter.drawRoundedRect(track_x, bar_y, track_w, bar_h, 3, 3)

            # Active bar fill
            fill_w = int((val_pct / 100.0) * track_w)
            if fill_w > 0:
                painter.setBrush(QBrush(color))
                painter.drawRoundedRect(track_x, bar_y, fill_w, bar_h, 3, 3)


class ConfusionMatrixWidget(QWidget):
    """
    Renders styled confusion matrix table with class accuracy.
    """
    def __init__(self, matrix=None, classes=None, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(160)
        self.matrix = matrix or []
        self.classes = classes or []

    def set_matrix(self, matrix, classes):
        self.matrix = matrix
        self.classes = classes
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()
        painter.fillRect(0, 0, w, h, QColor("#090e1a"))

        if not self.matrix or not self.classes:
            painter.setPen(QColor("#64748b"))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, "Train a model to display confusion matrix")
            return

        n = len(self.classes)
        cell_size = min((w - 100) // n, (h - 40) // n, 45)
        offset_x = 90
        offset_y = 30

        font_header = QFont("Helvetica", 8, QFont.Bold)
        font_num = QFont("Courier", 9, QFont.Bold)

        painter.setFont(font_header)
        painter.setPen(QColor("#94a3b8"))

        # Column headers (Predicted)
        for j, cls_name in enumerate(self.classes):
            cx = offset_x + j * cell_size
            name_disp = cls_name[:7]
            painter.drawText(cx, offset_y - 18, cell_size, 16, Qt.AlignCenter, name_disp)

        # Row headers (Actual)
        for i, cls_name in enumerate(self.classes):
            cy = offset_y + i * cell_size
            name_disp = cls_name[:9]
            painter.drawText(10, cy, 75, cell_size, Qt.AlignRight | Qt.AlignVCenter, name_disp)

        # Matrix cells
        max_val = max(max(row) for row in self.matrix) if self.matrix else 1
        for i in range(n):
            for j in range(n):
                val = self.matrix[i][j] if i < len(self.matrix) and j < len(self.matrix[i]) else 0
                cx = offset_x + j * cell_size
                cy = offset_y + i * cell_size

                # Diagonal = correct prediction (cyan/olive tint)
                if i == j:
                    alpha = int(40 + min(180, (val / max(1, max_val)) * 180))
                    cell_color = QColor(16, 185, 129, alpha)
                    text_color = QColor("#ffffff")
                else:
                    if val > 0:
                        cell_color = QColor(239, 68, 68, int(30 + min(150, (val / max(1, max_val)) * 150)))
                        text_color = QColor("#fca5a5")
                    else:
                        cell_color = QColor("#0e1422")
                        text_color = QColor("#64748b")

                painter.setPen(QPen(QColor("#1e293b"), 1))
                painter.setBrush(QBrush(cell_color))
                painter.drawRect(cx, cy, cell_size, cell_size)

                painter.setFont(font_num)
                painter.setPen(text_color)
                painter.drawText(cx, cy, cell_size, cell_size, Qt.AlignCenter, str(val))
