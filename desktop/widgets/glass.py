"""Native Liquid Glass materials and components for the EVIDENCEOS desktop.

Inspired by 0kzh/glisse (https://github.com/0kzh/glisse), bringing Apple-style
Liquid Glass optics—including specular highlights, layered translucent bodies,
sliding active pills, and lens-lifting feedback—to native Qt/PySide6.

Optimized for Apple Silicon (M2 8GB RAM) with zero frame drops:
- Pure QPainter geometry and gradient fills (no full-screen blurs).
- QPropertyAnimation for micro-interactions with reduced-motion support.
"""

from PySide6.QtCore import (
    QEasingCurve, QPropertyAnimation, QSequentialAnimationGroup,
    Qt, Property, QPointF, QRectF,
)
from PySide6.QtGui import (
    QColor, QLinearGradient, QPainter, QPen, QRadialGradient, QFont,
)
from PySide6.QtWidgets import (
    QFrame, QPushButton, QListWidget, QWidget, QLabel, QSizePolicy,
)
from desktop.theme import ANIMATIONS, MATERIALS, FONT_FAMILY_MONO, FONT_FAMILY_SYSTEM
from desktop.widgets.animation_helpers import AnimationManager


class GlisseMaterial:
    """Optical parameters inspired by 0kzh/glisse for a deep graphite or high-contrast light workstation."""
    is_light_mode: bool = False

    OBSIDIAN_BG = QColor(MATERIALS.background)
    GRAPHITE = QColor(MATERIALS.canvas)
    SURFACE_CANVAS = QColor(MATERIALS.canvas)
    SUBSURFACE = QColor(MATERIALS.subsurface)
    REGULAR = QColor("#0e141d")
    PRIMARY = QColor("#121924")
    RAISED = QColor("#16202e")
    OVERLAY = QColor("#1c2738")

    BORDER = QColor(36, 48, 66, 170)
    BORDER_HAIRLINE = QColor(MATERIALS.edge)
    HIGHLIGHT = QColor(255, 255, 255, 26)
    SPECULAR = QColor(255, 255, 255, 48)
    SHADOW = QColor(0, 0, 0, 110)

    TEXT_PRIMARY = QColor(MATERIALS.text_primary)
    TEXT_MUTED = QColor(MATERIALS.text_muted)

    # Core Accents
    CYAN_ACCENT = QColor(MATERIALS.accent)
    VIOLET_AI = QColor(MATERIALS.violet_ai)

    # Threat Severity
    SEV_CRITICAL = QColor(MATERIALS.severity_critical)
    SEV_HIGH = QColor(MATERIALS.severity_high)
    SEV_MEDIUM = QColor(MATERIALS.severity_medium)
    SEV_LOW = QColor(MATERIALS.severity_low)

    # Hypothesis Evaluation
    HYP_SUPPORTED = QColor(MATERIALS.hypothesis_supported)
    HYP_REFUTED = QColor(MATERIALS.hypothesis_refuted)
    HYP_UNRESOLVED = QColor(MATERIALS.hypothesis_unresolved)

    # Evidence Custody
    CUSTODY_VERIFIED = QColor(MATERIALS.custody_verified)
    CUSTODY_UNVERIFIED = QColor(MATERIALS.custody_unverified)
    CUSTODY_TAMPERED = QColor(MATERIALS.custody_tampered)

    @classmethod
    def set_theme(cls, is_light: bool):
        """In-place updates all static QColor references so child instruments adapt seamlessly."""
        cls.is_light_mode = bool(is_light)
        cls.OBSIDIAN_BG.setRgba(QColor(MATERIALS.background).rgba())
        cls.GRAPHITE.setRgba(QColor(MATERIALS.canvas).rgba())
        cls.SURFACE_CANVAS.setRgba(QColor(MATERIALS.canvas).rgba())
        cls.SUBSURFACE.setRgba(QColor(MATERIALS.subsurface).rgba())

        if is_light:
            cls.REGULAR.setRgba(QColor("#ffffff").rgba())
            cls.PRIMARY.setRgba(QColor("#ffffff").rgba())
            cls.RAISED.setRgba(QColor("#ffffff").rgba())
            cls.OVERLAY.setRgba(QColor("#ffffff").rgba())
            cls.BORDER.setRgb(203, 213, 225, 220)
            cls.BORDER_HAIRLINE.setRgba(QColor(MATERIALS.edge).rgba())
            cls.HIGHLIGHT.setRgb(255, 255, 255, 230)
            cls.SPECULAR.setRgb(255, 255, 255, 240)
            cls.SHADOW.setRgb(0, 0, 0, 15)
        else:
            cls.REGULAR.setRgba(QColor("#0e141d").rgba())
            cls.PRIMARY.setRgba(QColor("#121924").rgba())
            cls.RAISED.setRgba(QColor("#16202e").rgba())
            cls.OVERLAY.setRgba(QColor("#1c2738").rgba())
            cls.BORDER.setRgb(36, 48, 66, 170)
            cls.BORDER_HAIRLINE.setRgba(QColor(MATERIALS.edge).rgba())
            cls.HIGHLIGHT.setRgb(255, 255, 255, 26)
            cls.SPECULAR.setRgb(255, 255, 255, 48)
            cls.SHADOW.setRgb(0, 0, 0, 110)

        cls.TEXT_PRIMARY.setRgba(QColor(MATERIALS.text_primary).rgba())
        cls.TEXT_MUTED.setRgba(QColor(MATERIALS.text_muted).rgba())
        cls.CYAN_ACCENT.setRgba(QColor(MATERIALS.accent).rgba())
        cls.VIOLET_AI.setRgba(QColor(MATERIALS.violet_ai).rgba())

        cls.SEV_CRITICAL.setRgba(QColor(MATERIALS.severity_critical).rgba())
        cls.SEV_HIGH.setRgba(QColor(MATERIALS.severity_high).rgba())
        cls.SEV_MEDIUM.setRgba(QColor(MATERIALS.severity_medium).rgba())
        cls.SEV_LOW.setRgba(QColor(MATERIALS.severity_low).rgba())

        cls.HYP_SUPPORTED.setRgba(QColor(MATERIALS.hypothesis_supported).rgba())
        cls.HYP_REFUTED.setRgba(QColor(MATERIALS.hypothesis_refuted).rgba())
        cls.HYP_UNRESOLVED.setRgba(QColor(MATERIALS.hypothesis_unresolved).rgba())

        cls.CUSTODY_VERIFIED.setRgba(QColor(MATERIALS.custody_verified).rgba())
        cls.CUSTODY_UNVERIFIED.setRgba(QColor(MATERIALS.custody_unverified).rgba())
        cls.CUSTODY_TAMPERED.setRgba(QColor(MATERIALS.custody_tampered).rgba())


Material = GlisseMaterial


# ---------------------------------------------------------------------------
# 1. Glass Panel (Translucent Body with Optical Specular Highlight)
# ---------------------------------------------------------------------------

class GlassPanel(QFrame):
    """
    A lightweight, translucent panel with a top specular highlight hairline.
    Supports layers: 'canvas', 'subsurface', 'regular', 'primary', 'raised', 'overlay'.
    """

    def __init__(self, parent=None, material="regular", radius=8):
        super().__init__(parent)
        self.material = material
        self.radius = radius
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setAutoFillBackground(False)
        self.setObjectName("glassPanel")

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(1, 1, -1, -1)

        # Base fill tier
        base_color = {
            "canvas": GlisseMaterial.GRAPHITE,
            "subsurface": GlisseMaterial.SUBSURFACE,
            "regular": GlisseMaterial.REGULAR,
            "primary": GlisseMaterial.PRIMARY,
            "raised": GlisseMaterial.RAISED,
            "overlay": GlisseMaterial.OVERLAY,
            "solid": GlisseMaterial.GRAPHITE,
        }.get(self.material, GlisseMaterial.REGULAR)

        fill = QColor(base_color)
        alpha = 240 if self.material in ("solid", "subsurface") else 224
        fill.setAlpha(alpha)

        # Draw panel body
        painter.setPen(Qt.NoPen)
        painter.setBrush(fill)
        painter.drawRoundedRect(rect, self.radius, self.radius)

        # Hairline specular edge gradient: subtle white highlight on top fading to graphite
        if GlisseMaterial.is_light_mode:
            edge = QLinearGradient(rect.topLeft(), rect.bottomLeft())
            edge.setColorAt(0.0, QColor(255, 255, 255, 230))
            edge.setColorAt(0.20, QColor(226, 232, 240, 220))
            edge.setColorAt(1.0, QColor(203, 213, 225, 220))
        else:
            edge = QLinearGradient(rect.topLeft(), rect.bottomLeft())
            edge.setColorAt(0.0, QColor(255, 255, 255, 34))
            edge.setColorAt(0.20, QColor(255, 255, 255, 12))
            edge.setColorAt(0.60, QColor(38, 52, 72, 140))
            edge.setColorAt(1.0, QColor(10, 14, 20, 180))

        painter.setBrush(Qt.NoBrush)
        painter.setPen(QPen(edge, 1))
        painter.drawRoundedRect(rect, self.radius, self.radius)

        # Crisp top 1px specular reflection catching ambient overhead light
        if rect.width() > (self.radius * 2):
            specular_pen = QPen(QColor(255, 255, 255, 200) if GlisseMaterial.is_light_mode else QColor(255, 255, 255, 38), 1)
            painter.setPen(specular_pen)
            painter.drawLine(
                int(rect.left() + self.radius),
                int(rect.top() + 1),
                int(rect.right() - self.radius),
                int(rect.top() + 1),
            )

        painter.end()
        super().paintEvent(event)


# ---------------------------------------------------------------------------
# 2. Glass Button (High-Performance Hover & Press Feedback)
# ---------------------------------------------------------------------------

class GlassButton(QPushButton):
    """
    Native Liquid Glass button with micro-interaction hover lift.
    Uses lightweight QPropertyAnimation without heavy drop-shadow filters.
    """

    def __init__(self, text="", parent=None, variant="normal"):
        super().__init__(text, parent)
        self.variant = variant  # 'normal', 'primary', 'quiet'
        self.setCursor(Qt.PointingHandCursor)
        self._hover_progress = 0.0

        self._anim = QPropertyAnimation(self, b"hoverProgress", self)
        self._anim.setDuration(ANIMATIONS.hover_ms)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)

    def get_hover_progress(self) -> float:
        return self._hover_progress

    def set_hover_progress(self, val: float):
        self._hover_progress = val
        self.update()

    hoverProgress = Property(float, get_hover_progress, set_hover_progress)

    def enterEvent(self, event):
        if not self.property("reducedMotion"):
            self._anim.stop()
            self._anim.setStartValue(self._hover_progress)
            self._anim.setEndValue(1.0)
            self._anim.start()
        else:
            self._hover_progress = 1.0
            self.update()
        super().enterEvent(event)

    def leaveEvent(self, event):
        if not self.property("reducedMotion"):
            self._anim.stop()
            self._anim.setStartValue(self._hover_progress)
            self._anim.setEndValue(0.0)
            self._anim.start()
        else:
            self._hover_progress = 0.0
            self.update()
        super().leaveEvent(event)


# ---------------------------------------------------------------------------
# 3. Glass Badge (Independent Semantic Status Indicators)
# ---------------------------------------------------------------------------

class GlassBadge(QLabel):
    """
    Universal, high-contrast forensic badge supporting independent semantic domains:
    - Severity: 'critical', 'high', 'medium', 'low'
    - Hypothesis: 'supported', 'refuted', 'unresolved'
    - Custody: 'verified', 'unverified', 'tampered'
    - AI: 'ai'
    """

    def __init__(self, text: str = "", category: str = "severity", variant: str = "low", parent=None):
        super().__init__(text, parent)
        self.category = category
        self.variant = variant.lower()
        self.setFont(QFont("Menlo", 9, QFont.Bold))
        self.setAlignment(Qt.AlignCenter)
        self.setFixedHeight(22)
        self.setContentsMargins(0, 0, 0, 0)
        self.setSizePolicy(QSizePolicy.Minimum, QSizePolicy.Fixed)
        self._update_style()

    def set_status(self, text: str, category: str, variant: str):
        self.setText(text)
        self.category = category
        self.variant = variant.lower()
        self._update_style()

    def set_badge(self, text: str, category: str = "severity", variant: str = "low"):
        self.set_status(text, category, variant)

    def _update_style(self):
        fg, bg, border = self._resolve_colors()
        self.setStyleSheet(f"""
            QLabel {{
                color: {fg};
                background-color: {bg};
                border: 1px solid {border};
                border-radius: 4px;
                padding: 1px 8px;
                font-family: {FONT_FAMILY_MONO};
                font-size: 9px;
                font-weight: 700;
                letter-spacing: 0.3px;
            }}
        """)
        # Ensure minimum width covers label text and padding to prevent clipping
        self.setFont(QFont("Menlo", 9, QFont.Bold))
        fm = self.fontMetrics()
        req_w = fm.horizontalAdvance(self.text()) + 24
        self.setMinimumWidth(req_w)

    def _resolve_colors(self):
        cat = self.category.lower()
        var = self.variant.lower()

        # 1. Threat Severity
        if cat == "severity":
            if "crit" in var:
                return MATERIALS.severity_critical, MATERIALS.severity_critical_bg, MATERIALS.severity_critical_border
            if "high" in var:
                return MATERIALS.severity_high, MATERIALS.severity_high_bg, MATERIALS.severity_high_border
            if "med" in var:
                return MATERIALS.severity_medium, MATERIALS.severity_medium_bg, MATERIALS.severity_medium_border
            return MATERIALS.severity_low, MATERIALS.severity_low_bg, MATERIALS.severity_low_border

        # 2. Hypothesis Tri-State
        if cat == "hypothesis":
            if "supp" in var:
                return MATERIALS.hypothesis_supported, MATERIALS.hypothesis_supported_bg, MATERIALS.hypothesis_supported_border
            if "refut" in var:
                return MATERIALS.hypothesis_refuted, MATERIALS.hypothesis_refuted_bg, MATERIALS.hypothesis_refuted_border
            return MATERIALS.hypothesis_unresolved, MATERIALS.hypothesis_unresolved_bg, MATERIALS.hypothesis_unresolved_border

        # 3. Evidence Custody
        if cat == "custody":
            if "verif" in var:
                return MATERIALS.custody_verified, MATERIALS.custody_verified_bg, MATERIALS.custody_verified
            if "tamp" in var:
                return MATERIALS.custody_tampered, MATERIALS.custody_tampered_bg, MATERIALS.custody_tampered
            return MATERIALS.custody_unverified, MATERIALS.custody_unverified_bg, MATERIALS.edge_border

        # 4. AI Provenance
        if cat == "ai":
            return MATERIALS.violet_ai, MATERIALS.violet_ai_glow, MATERIALS.violet_ai

        return MATERIALS.text_secondary, MATERIALS.subsurface, MATERIALS.edge_border


# ---------------------------------------------------------------------------
# 4. Ambient Backdrop (Static, Low-Cost Gradient Fields)
# ---------------------------------------------------------------------------

class AmbientBackdrop(QWidget):
    """Deep obsidian or clean soft slate background with subtle ambient radial reflections."""

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor(MATERIALS.background))
        if GlisseMaterial.is_light_mode:
            for center, radius, color in (
                (QPointF(self.width() * 0.90, self.height() * 0.05), 560, QColor(224, 242, 254, 75)),
                (QPointF(self.width() * 0.05, self.height() * 0.95), 480, QColor(238, 242, 255, 65)),
            ):
                gradient = QRadialGradient(center, radius)
                gradient.setColorAt(0, color)
                gradient.setColorAt(1, QColor(color.red(), color.green(), color.blue(), 0))
                painter.fillRect(self.rect(), gradient)
        else:
            for center, radius, color in (
                (QPointF(self.width() * 0.90, self.height() * 0.05), 560, QColor(14, 28, 48, 30)),
                (QPointF(self.width() * 0.05, self.height() * 0.95), 480, QColor(24, 18, 46, 24)),
            ):
                gradient = QRadialGradient(center, radius)
                gradient.setColorAt(0, color)
                gradient.setColorAt(1, QColor(color.red(), color.green(), color.blue(), 0))
                painter.fillRect(self.rect(), gradient)
        painter.end()


# ---------------------------------------------------------------------------
# 5. Glass Navigation List (Liquid Glass Sliding Active Pill)
# ---------------------------------------------------------------------------

class GlassNavList(QListWidget):
    """Liquid Glass navigation list with a smoothly sliding active pill and subtle hover feedback."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self._indicator_y = 4.0
        self._indicator_h = 32.0
        self._hover_row = -1
        self._hover_y = -100.0
        self._hover_h = 32.0

        self._indicator_animation = QPropertyAnimation(self, b"indicatorY", self)
        self._indicator_animation.setDuration(ANIMATIONS.navigation_ms)
        self._indicator_animation.setEasingCurve(QEasingCurve.OutCubic)

        self._indicator_h_animation = QPropertyAnimation(self, b"indicatorH", self)
        self._indicator_h_animation.setDuration(ANIMATIONS.navigation_ms)
        self._indicator_h_animation.setEasingCurve(QEasingCurve.OutCubic)

        self.currentRowChanged.connect(self._move_indicator)

    def get_indicator_y(self):
        return self._indicator_y

    def set_indicator_y(self, value):
        self._indicator_y = value
        self.viewport().update()

    indicatorY = Property(float, get_indicator_y, set_indicator_y)

    def get_indicator_h(self):
        return self._indicator_h

    def set_indicator_h(self, value):
        self._indicator_h = value
        self.viewport().update()

    indicatorH = Property(float, get_indicator_h, set_indicator_h)

    def set_reduced_motion(self, enabled):
        self.setProperty("reducedMotion", bool(enabled))
        if enabled:
            self._indicator_animation.stop()
            self._indicator_h_animation.stop()
            if self.currentItem() is not None:
                rect = self.visualItemRect(self.currentItem())
                self.set_indicator_y(rect.top() + 2)
                self.set_indicator_h(max(26, rect.height() - 4))

    def _move_indicator(self, row):
        item = self.item(row) if row >= 0 else None
        if item is None:
            return
        rect = self.visualItemRect(item)
        target_y = float(rect.top() + 2)
        target_h = float(max(26, rect.height() - 4))

        if self.property("reducedMotion"):
            self.set_indicator_y(target_y)
            self.set_indicator_h(target_h)
            return

        self._indicator_animation.stop()
        self._indicator_animation.setStartValue(self._indicator_y)
        self._indicator_animation.setEndValue(target_y)
        self._indicator_animation.start()

        self._indicator_h_animation.stop()
        self._indicator_h_animation.setStartValue(self._indicator_h)
        self._indicator_h_animation.setEndValue(target_h)
        self._indicator_h_animation.start()

    def mouseMoveEvent(self, event):
        super().mouseMoveEvent(event)
        item = self.itemAt(event.pos())
        row = self.row(item) if item else -1
        if row != self._hover_row:
            self._hover_row = row
            if item and row != self.currentRow():
                rect = self.visualItemRect(item)
                self._hover_y = float(rect.top() + 2)
                self._hover_h = float(max(26, rect.height() - 4))
            else:
                self._hover_row = -1
            self.viewport().update()

    def leaveEvent(self, event):
        super().leaveEvent(event)
        self._hover_row = -1
        self.viewport().update()

    def paintEvent(self, event):
        painter = QPainter(self.viewport())
        painter.setRenderHint(QPainter.Antialiasing)

        # 1. Subtle hover capsule on inactive row
        if self._hover_row >= 0 and self._hover_row != self.currentRow():
            hover_rect = QRectF(6, self._hover_y, self.viewport().width() - 12, self._hover_h)
            if GlisseMaterial.is_light_mode:
                painter.setPen(QPen(QColor(203, 213, 225, 160), 1))
                painter.setBrush(QColor(241, 245, 249, 200))
            else:
                painter.setPen(QPen(QColor(255, 255, 255, 14), 1))
                painter.setBrush(QColor(22, 30, 42, 110))
            painter.drawRoundedRect(hover_rect, 6, 6)

        # 2. Active Liquid Glass capsule pill behind selected item
        if self.currentItem() is not None and self._indicator_y >= 0:
            active_rect = QRectF(6, self._indicator_y, self.viewport().width() - 12, self._indicator_h)

            fill_grad = QLinearGradient(active_rect.topLeft(), active_rect.bottomLeft())
            if GlisseMaterial.is_light_mode:
                fill_grad.setColorAt(0.0, QColor(224, 242, 254, 245))
                fill_grad.setColorAt(1.0, QColor(186, 230, 253, 235))
                border_color = QColor(2, 132, 199, 160)
                specular_color = QColor(255, 255, 255, 240)
            else:
                fill_grad.setColorAt(0.0, QColor(24, 34, 48, 235))
                fill_grad.setColorAt(1.0, QColor(14, 20, 30, 225))
                border_color = QColor(56, 189, 248, 80)
                specular_color = QColor(255, 255, 255, 34)

            painter.setBrush(fill_grad)
            painter.setPen(QPen(border_color, 1))
            painter.drawRoundedRect(active_rect, 6, 6)

            # Top glass highlight reflection
            highlight_pen = QPen(specular_color, 1)
            painter.setPen(highlight_pen)
            painter.drawLine(
                int(active_rect.left() + 6), int(active_rect.top() + 1),
                int(active_rect.right() - 6), int(active_rect.top() + 1)
            )

            # Left active accent rail (cyan)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(MATERIALS.accent))
            painter.drawRoundedRect(QRectF(active_rect.left() + 2, active_rect.top() + 4, 3, active_rect.height() - 8), 1.5, 1.5)

        painter.end()
        super().paintEvent(event)


# ---------------------------------------------------------------------------
# 6. Specific Shell Paneling
# ---------------------------------------------------------------------------

class GlassSidebar(GlassPanel):
    def __init__(self, parent=None):
        super().__init__(parent, "primary", 10)
        self.setObjectName("sidebar")


class GlassNavigationBar(GlassPanel):
    def __init__(self, parent=None):
        super().__init__(parent, "primary", 8)
        self.setObjectName("appHeader")


class GlassSearchField:
    @staticmethod
    def apply(widget):
        widget.setObjectName("glassSearch")
        widget.setProperty("material", "solid")
        return widget


class GlassTab(GlassButton):
    pass


class GlassPopover(GlassPanel):
    def __init__(self, parent=None):
        super().__init__(parent, "regular", 10)


class GlassEvidenceCard(GlassPanel):
    def __init__(self, parent=None, material="subsurface", radius=8):
        if isinstance(parent, str):
            material = parent
            parent = None
        super().__init__(parent, material, radius)


class GlassInspectorPanel(GlassPanel):
    def __init__(self, parent=None, material="regular", radius=8):
        if isinstance(parent, str):
            material = parent
            parent = None
        super().__init__(parent, material, radius)
