from PySide6.QtWidgets import QWidget
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont


class HorizontalBarChart(QWidget):
    """
    Renders styled horizontal percentage / attribution bars for threat categories and SHAP rankings.
    Top-aligned, proportionally scaled to max feature importance, with clean typography.
    """
    def __init__(self, data=None, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(180)
        self.data = []
        if data:
            self.set_data(data)

    def set_data(self, data):
        # Sort in descending importance order
        sorted_data = sorted(data or [], key=lambda x: float(x.get("value", 0.0)), reverse=True)
        self.data = sorted_data
        row_count = len(self.data)
        row_h = 32
        margin_y = 14
        calc_h = max(180, margin_y * 2 + row_count * row_h)
        self.setMinimumHeight(calc_h)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()
        painter.fillRect(0, 0, w, h, QColor("#080c14"))

        # Subtle technical grid
        painter.setPen(QPen(QColor(255, 255, 255, 6), 1))
        for x in range(0, w, 28):
            painter.drawLine(x, 0, x, h)
        for y in range(0, h, 28):
            painter.drawLine(0, y, w, y)

        if not self.data:
            painter.setPen(QColor("#64748b"))
            painter.setFont(QFont("Menlo", 9))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, "◌ No feature attribution data available · Run SHAP calculation above to view global rankings")
            return

        row_count = len(self.data)
        margin_y = 14
        row_h = 32

        # Scale relative to maximum feature attribution in dataset
        max_val = max((float(item.get("value", 0.0)) for item in self.data), default=1.0)
        if max_val <= 0:
            max_val = 1.0

        lbl_w = min(220, max(140, int(w * 0.35)))
        val_w = 75

        font_label = QFont("Menlo", 8, QFont.Bold)
        font_val = QFont("Menlo", 8)
        fm = painter.fontMetrics()

        for i, item in enumerate(self.data):
            y = margin_y + i * row_h
            lbl = item.get("label", "")
            val = float(item.get("value", 0.0))
            color = QColor(item.get("color", "#06b6d4"))
            sub = item.get("sublabel", f"{val:.3f}")

            # Feature label on left with elision for long names
            painter.setFont(font_label)
            painter.setPen(QColor("#e2e8f0"))
            elided_lbl = fm.elidedText(lbl, Qt.ElideRight, lbl_w - 4)
            painter.drawText(12, y, lbl_w, 20, Qt.AlignLeft | Qt.AlignVCenter, elided_lbl)

            # Bar track in middle
            track_x = 12 + lbl_w + 10
            track_w = max(40, w - track_x - val_w - 16)
            bar_y = y + 5
            bar_h = 10

            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(QColor("#1e293b")))
            painter.drawRoundedRect(track_x, bar_y, track_w, bar_h, 3, 3)

            # Active bar fill proportional to max_val
            fill_pct = min(1.0, max(0.0, val / max_val))
            fill_w = int(fill_pct * track_w)
            if fill_w > 0:
                painter.setBrush(QBrush(color))
                painter.drawRoundedRect(track_x, bar_y, fill_w, bar_h, 3, 3)

            # Value string on right
            painter.setFont(font_val)
            painter.setPen(QColor("#38bdf8"))
            painter.drawText(w - val_w - 12, y, val_w, 20, Qt.AlignRight | Qt.AlignVCenter, sub)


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
        label_w = 80
        header_h = 22
        avail_w = w - label_w - 20
        avail_h = h - header_h - 15
        cell_size = max(22, min(avail_w // n, avail_h // n, 60)) if n > 0 else 40
        total_matrix_w = n * cell_size
        total_matrix_h = n * cell_size

        offset_x = label_w + max(10, (avail_w - total_matrix_w) // 2)
        offset_y = header_h + max(5, (avail_h - total_matrix_h) // 2)

        font_header = QFont("Helvetica", 8, QFont.Bold)
        font_num = QFont("Courier", 9, QFont.Bold)

        painter.setFont(font_header)
        painter.setPen(QColor("#94a3b8"))

        # Column headers (Predicted)
        for j, cls_name in enumerate(self.classes):
            cx = offset_x + j * cell_size
            name_disp = cls_name[:8]
            painter.drawText(cx, offset_y - 18, cell_size, 16, Qt.AlignCenter, name_disp)

        # Row headers (Actual)
        for i, cls_name in enumerate(self.classes):
            cy = offset_y + i * cell_size
            name_disp = cls_name[:10]
            painter.drawText(offset_x - label_w - 6, cy, label_w, cell_size, Qt.AlignRight | Qt.AlignVCenter, name_disp)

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
