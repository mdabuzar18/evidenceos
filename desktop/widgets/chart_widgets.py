from PySide6.QtWidgets import QWidget, QSizePolicy
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QFont

from desktop.theme import MATERIALS
from desktop.widgets.glass import GlisseMaterial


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
        is_light = GlisseMaterial.is_light_mode
        painter.fillRect(0, 0, w, h, QColor(MATERIALS.canvas))

        # Subtle technical grid
        grid_col = QColor(0, 0, 0, 12) if is_light else QColor(255, 255, 255, 6)
        painter.setPen(QPen(grid_col, 1))
        for x in range(0, w, 28):
            painter.drawLine(x, 0, x, h)
        for y in range(0, h, 28):
            painter.drawLine(0, y, w, y)

        if not self.data:
            painter.setPen(QColor(MATERIALS.text_muted))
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
            painter.setPen(QColor(MATERIALS.text_primary))
            elided_lbl = fm.elidedText(lbl, Qt.ElideRight, lbl_w - 4)
            painter.drawText(12, y, lbl_w, 20, Qt.AlignLeft | Qt.AlignVCenter, elided_lbl)

            # Bar track in middle
            track_x = 12 + lbl_w + 10
            track_w = max(40, w - track_x - val_w - 16)
            bar_y = y + 5
            bar_h = 10

            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(QColor("#e2e8f0") if is_light else QColor("#1e293b")))
            painter.drawRoundedRect(track_x, bar_y, track_w, bar_h, 3, 3)

            # Active bar fill proportional to max_val
            fill_pct = min(1.0, max(0.0, val / max_val))
            fill_w = int(fill_pct * track_w)
            if fill_w > 0:
                painter.setBrush(QBrush(color))
                painter.drawRoundedRect(track_x, bar_y, fill_w, bar_h, 3, 3)

            # Value string on right
            painter.setFont(font_val)
            painter.setPen(QColor(MATERIALS.accent))
            painter.drawText(w - val_w - 12, y, val_w, 20, Qt.AlignRight | Qt.AlignVCenter, sub)


class ConfusionMatrixWidget(QWidget):
    """
    Renders styled confusion matrix table with class accuracy,
    expanded cell dimensions, clear column/row headers, and interactive cell inspection.
    """
    def __init__(self, matrix=None, classes=None, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(260)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMouseTracking(True)
        self.matrix = matrix or []
        self.classes = classes or []
        self._cell_coords = []  # List of (x, y, size, i, j, val)

    def set_matrix(self, matrix, classes):
        self.matrix = matrix
        self.classes = classes
        self.update()

    def set_enlarged(self, enlarged: bool):
        min_h = 360 if enlarged else 260
        self.setMinimumHeight(min_h)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.TextAntialiasing)

        w = self.width()
        h = self.height()
        is_light = GlisseMaterial.is_light_mode
        painter.fillRect(0, 0, w, h, QColor(MATERIALS.canvas))

        if not self.matrix or not self.classes:
            painter.setPen(QColor(MATERIALS.text_muted))
            painter.setFont(QFont("Menlo", 10))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, "Train a model to display confusion matrix")
            return

        n = len(self.classes)
        label_w = 95
        header_h = 42
        avail_w = max(40, w - label_w - 25)
        avail_h = max(40, h - header_h - 20)
        
        # Generous cell size (expanded from old 22-30px up to 50-85px)
        cell_size = max(38, min(avail_w // n, avail_h // n, 85)) if n > 0 else 55
        total_matrix_w = n * cell_size
        total_matrix_h = n * cell_size

        offset_x = label_w + max(12, (avail_w - total_matrix_w) // 2)
        offset_y = header_h + max(8, (avail_h - total_matrix_h) // 2)

        font_axis = QFont("Menlo", 7, QFont.Bold)
        font_header = QFont("Helvetica", 8, QFont.Bold)
        font_num = QFont("Menlo", 11, QFont.Bold)
        font_sub = QFont("Menlo", 7)

        # -------------------------------------------------------------
        # Axis Titles
        # -------------------------------------------------------------
        painter.setFont(font_axis)
        painter.setPen(QColor(MATERIALS.accent))
        painter.drawText(offset_x, offset_y - 28, total_matrix_w, 14, Qt.AlignCenter, "PREDICTED CLASS  →")

        painter.save()
        painter.translate(offset_x - label_w + 12, offset_y + total_matrix_h // 2)
        painter.rotate(-90)
        painter.drawText(-60, -2, 120, 14, Qt.AlignCenter, "ACTUAL CLASS  →")
        painter.restore()

        # -------------------------------------------------------------
        # Column Headers (Predicted)
        # -------------------------------------------------------------
        painter.setFont(font_header)
        painter.setPen(QColor(MATERIALS.text_secondary))
        for j, cls_name in enumerate(self.classes):
            cx = offset_x + j * cell_size
            name_disp = cls_name[:12]
            # Ample centered text area that never overlaps adjacent columns
            painter.drawText(cx - 6, offset_y - 18, cell_size + 12, 16, Qt.AlignCenter, name_disp)

        # -------------------------------------------------------------
        # Row Headers (Actual)
        # -------------------------------------------------------------
        for i, cls_name in enumerate(self.classes):
            cy = offset_y + i * cell_size
            name_disp = cls_name[:14]
            painter.drawText(offset_x - label_w + 18, cy, label_w - 24, cell_size, Qt.AlignRight | Qt.AlignVCenter, name_disp)

        # -------------------------------------------------------------
        # Matrix Cells
        # -------------------------------------------------------------
        self._cell_coords = []
        max_val = max(max(row) for row in self.matrix) if self.matrix else 1

        for i in range(n):
            row_sum = sum(self.matrix[i]) if i < len(self.matrix) else 1
            for j in range(n):
                val = self.matrix[i][j] if i < len(self.matrix) and j < len(self.matrix[i]) else 0
                cx = offset_x + j * cell_size
                cy = offset_y + i * cell_size
                self._cell_coords.append((cx, cy, cell_size, i, j, val))

                # Diagonal = correct prediction (Luminous emerald glow)
                if i == j:
                    ratio = val / max(1, max_val)
                    alpha = int(45 + min(175, ratio * 175))
                    cell_color = QColor(16, 185, 129, alpha)
                    text_color = QColor("#064e3b") if is_light else QColor("#ffffff")
                else:
                    if val > 0:
                        # Misclassification (Vibrant crimson warning)
                        ratio = val / max(1, max_val)
                        alpha = int(40 + min(170, ratio * 170))
                        cell_color = QColor(239, 68, 68, alpha)
                        text_color = QColor("#7f1d1d") if is_light else QColor("#fca5a5")
                    else:
                        cell_color = QColor("#f1f5f9") if is_light else QColor("#0c121e")
                        text_color = QColor("#64748b") if is_light else QColor("#475569")

                # Sleek cell background
                painter.setPen(QPen(QColor(MATERIALS.edge_border), 1.2))
                painter.setBrush(QBrush(cell_color))
                painter.drawRoundedRect(cx, cy, cell_size, cell_size, 3, 3)

                # Big bold number
                painter.setFont(font_num)
                painter.setPen(text_color)
                if cell_size >= 48 and i == j and val > 0:
                    # Centered count with room for accuracy ratio below
                    painter.drawText(cx, cy + 4, cell_size, cell_size // 2 + 2, Qt.AlignCenter, str(val))
                    pct = (val / max(1, row_sum)) * 100
                    painter.setFont(font_sub)
                    painter.setPen(QColor("#047857") if is_light else QColor("#a7f3d0"))
                    painter.drawText(cx, cy + cell_size // 2 - 2, cell_size, cell_size // 2, Qt.AlignCenter, f"{pct:.0f}%")
                else:
                    painter.drawText(cx, cy, cell_size, cell_size, Qt.AlignCenter, str(val))

    def mouseMoveEvent(self, event):
        super().mouseMoveEvent(event)
        pos = event.position()
        mx, my = pos.x(), pos.y()
        for cx, cy, sz, i, j, val in self._cell_coords:
            if cx <= mx <= cx + sz and cy <= my <= cy + sz:
                act = self.classes[i] if i < len(self.classes) else f"Class {i}"
                pred = self.classes[j] if j < len(self.classes) else f"Class {j}"
                diag = "✓ Correct classification" if i == j else "⚠ Misclassification"
                from PySide6.QtWidgets import QToolTip
                QToolTip.showText(
                    event.globalPosition().toPoint(),
                    f"<b>Actual:</b> {act}<br/><b>Predicted:</b> {pred}<br/><b>Count:</b> {val} samples<br/><i>{diag}</i>",
                    self
                )
                return


class ROCCurveWidget(QWidget):
    """Multi-model ROC Curve plotter comparing Supervised ML, Neural MLP, Autoencoder, and Zero-Day Ensemble."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(240)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.curves = []

    def set_curves(self, curves):
        self.curves = curves or []
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        is_light = GlisseMaterial.is_light_mode
        painter.fillRect(0, 0, w, h, QColor(MATERIALS.canvas))

        if not self.curves:
            painter.setPen(QColor(MATERIALS.text_muted))
            painter.setFont(QFont("Menlo", 9))
            painter.drawText(0, 0, w, h, Qt.AlignCenter, "Run 5-Model Benchmark to render comparative ROC curves")
            return

        pad_l, pad_r, pad_t, pad_b = 46, 175, 22, 34
        plot_w = max(60, w - pad_l - pad_r)
        plot_h = max(60, h - pad_t - pad_b)

        # Grid + Axes
        grid_col = QColor(0, 0, 0, 16) if is_light else QColor(255, 255, 255, 16)
        painter.setPen(QPen(grid_col, 1))
        for k in range(5):
            gx = pad_l + int(plot_w * k / 4)
            gy = pad_t + int(plot_h * k / 4)
            painter.drawLine(gx, pad_t, gx, pad_t + plot_h)
            painter.drawLine(pad_l, gy, pad_l + plot_w, gy)

        # Diagonal chance baseline
        painter.setPen(QPen(QColor(MATERIALS.text_muted), 1, Qt.DashLine))
        painter.drawLine(pad_l, pad_t + plot_h, pad_l + plot_w, pad_t)

        # Axis labels
        painter.setFont(QFont("Menlo", 8))
        painter.setPen(QColor(MATERIALS.text_secondary))
        painter.drawText(pad_l, pad_t + plot_h + 10, plot_w, 18, Qt.AlignCenter, "False Positive Rate (FPR)")
        painter.drawText(4, pad_t, 36, 14, Qt.AlignRight, "1.0")
        painter.drawText(4, pad_t + plot_h - 10, 36, 14, Qt.AlignRight, "0.0")

        # Draw each model's ROC curve + legend
        leg_x = pad_l + plot_w + 12
        leg_y = pad_t + 8
        for idx, curve in enumerate(self.curves):
            col = QColor(curve.get("color", "#38bdf8"))
            pts = curve.get("points") or []
            if len(pts) >= 2:
                painter.setPen(QPen(col, 2.2))
                for i in range(len(pts) - 1):
                    x1 = pad_l + pts[i][0] * plot_w
                    y1 = pad_t + (1.0 - pts[i][1]) * plot_h
                    x2 = pad_l + pts[i + 1][0] * plot_w
                    y2 = pad_t + (1.0 - pts[i + 1][1]) * plot_h
                    painter.drawLine(int(x1), int(y1), int(x2), int(y2))

            ly = leg_y + idx * 24
            painter.setPen(Qt.NoPen)
            painter.setBrush(col)
            painter.drawRoundedRect(leg_x, ly + 3, 10, 10, 2, 2)
            painter.setFont(QFont("Menlo", 8))
            painter.setPen(QColor(MATERIALS.text_primary))
            lbl = f"{curve['name'][:17]} ({curve['auc']:.3f})"
            painter.drawText(leg_x + 15, ly, pad_r - 18, 18, Qt.AlignLeft | Qt.AlignVCenter, lbl)
