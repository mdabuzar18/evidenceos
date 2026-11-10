"""Reusable native Qt animation and transition helpers for EVIDENCEOS.

Provides lightweight, GPU-friendly Qt animations using QPropertyAnimation,
QGraphicsOpacityEffect, and QEasingCurve. All animations honor the user's
accessibility/reduced-motion setting and cleanly disconnect effects.
"""

from PySide6.QtCore import (
    QEasingCurve, QObject, QParallelAnimationGroup, QPropertyAnimation,
    QRect, QSequentialAnimationGroup, QSettings, Qt, Signal,
)
from PySide6.QtWidgets import (
    QFrame, QGraphicsOpacityEffect, QStackedWidget, QVBoxLayout, QWidget,
)


class AnimationManager(QObject):
    """Central configuration for duration and easing curves across the desktop UI."""

    _instance = None

    def __init__(self):
        super().__init__()
        self._settings = QSettings("EVIDENCEOS", "EVIDENCEOS Forensics")
        self.reduced_motion = self._settings.value("accessibility/reduced_motion", False, type=bool)

        # Standard durations (milliseconds)
        self.duration_fast = 140
        self.duration_normal = 200
        self.duration_smooth = 280

        # Standard easing curves
        self.easing_out = QEasingCurve.OutCubic
        self.easing_in_out = QEasingCurve.InOutQuad

    @classmethod
    def instance(cls):
        if cls._instance is None:
            cls._instance = AnimationManager()
        return cls._instance

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)
        self._settings.setValue("accessibility/reduced_motion", self.reduced_motion)

    def fade_in(self, widget: QWidget, duration: int = None, callback=None):
        """Smoothly reveals a widget using a temporary QGraphicsOpacityEffect."""
        if self.reduced_motion or duration == 0:
            widget.show()
            if callback:
                callback()
            return None

        dur = duration or self.duration_normal
        effect = widget.graphicsEffect()
        if not isinstance(effect, QGraphicsOpacityEffect):
            effect = QGraphicsOpacityEffect(widget)
            widget.setGraphicsEffect(effect)

        effect.setOpacity(0.0)
        widget.show()

        anim = QPropertyAnimation(effect, b"opacity", widget)
        anim.setDuration(dur)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(self.easing_out)

        def _cleanup():
            widget.setGraphicsEffect(None)
            if callback:
                callback()

        anim.finished.connect(_cleanup)
        anim.start(QPropertyAnimation.DeleteWhenStopped)
        return anim

    def pulse(self, widget: QWidget, duration: int = None, callback=None):
        """Subtle highlight pulse on state change using opacity."""
        if self.reduced_motion or duration == 0:
            if callback:
                callback()
            return None

        dur = duration or self.duration_normal
        effect = widget.graphicsEffect()
        if not isinstance(effect, QGraphicsOpacityEffect):
            effect = QGraphicsOpacityEffect(widget)
            widget.setGraphicsEffect(effect)

        anim = QPropertyAnimation(effect, b"opacity", widget)
        anim.setDuration(dur)
        anim.setStartValue(0.6)
        anim.setEndValue(1.0)
        anim.setEasingCurve(self.easing_out)

        def _cleanup():
            widget.setGraphicsEffect(None)
            if callback:
                callback()

        anim.finished.connect(_cleanup)
        anim.start(QPropertyAnimation.DeleteWhenStopped)
        return anim


class FadingStackedWidget(QStackedWidget):
    """QStackedWidget that performs an elegant macOS-style cross-fade between views.

    Falls back to immediate switching when reduced motion is enabled.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.reduced_motion = AnimationManager.instance().reduced_motion
        self._animating = False
        self._next_index = -1
        self._fade_group = None

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)

    def setCurrentIndex(self, index: int):
        if index == self.currentIndex() or not (0 <= index < self.count()):
            return

        if self.reduced_motion or not self.isVisible():
            super().setCurrentIndex(index)
            return

        # Smooth cross-fade transition
        old_widget = self.currentWidget()
        new_widget = self.widget(index)
        if old_widget is None or new_widget is None:
            super().setCurrentIndex(index)
            return

        # Prepare new widget
        new_effect = QGraphicsOpacityEffect(new_widget)
        new_effect.setOpacity(0.15)
        new_widget.setGraphicsEffect(new_effect)

        # Switch widget underneath and animate opacity in
        super().setCurrentIndex(index)

        anim = QPropertyAnimation(new_effect, b"opacity", self)
        anim.setDuration(AnimationManager.instance().duration_fast)
        anim.setStartValue(0.15)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)

        def _finish():
            if new_widget.graphicsEffect() is new_effect:
                new_widget.setGraphicsEffect(None)

        anim.finished.connect(_finish)
        anim.start(QPropertyAnimation.DeleteWhenStopped)


class SmoothAccordion(QFrame):
    """Container with a header and smoothly animating collapsible body."""

    toggled = Signal(bool)

    def __init__(self, title: str = "", parent=None, expanded: bool = False):
        super().__init__(parent)
        self.reduced_motion = AnimationManager.instance().reduced_motion
        self._expanded = expanded
        self._content_widget = None

        self.setObjectName("smoothAccordion")
        self.setStyleSheet(
            "QFrame#smoothAccordion { background: transparent; border: none; margin: 0px; padding: 0px; }"
        )

        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(0)

        # Content container
        self._content_holder = QFrame()
        self._content_holder.setObjectName("accordionContent")
        self._content_layout = QVBoxLayout(self._content_holder)
        self._content_layout.setContentsMargins(0, 0, 0, 0)
        self._content_layout.setSpacing(0)

        self._layout.addWidget(self._content_holder)

        self._anim = QPropertyAnimation(self._content_holder, b"maximumHeight", self)
        self._anim.setDuration(AnimationManager.instance().duration_smooth)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.finished.connect(self._on_animation_finished)

        if not self._expanded:
            self._content_holder.setMaximumHeight(0)
            self._content_holder.setVisible(False)
        else:
            self._content_holder.setMaximumHeight(16777215)
            self._content_holder.setVisible(True)

    def set_content_widget(self, widget: QWidget):
        if self._content_widget is not None:
            self._content_layout.removeWidget(self._content_widget)
        self._content_widget = widget
        self._content_layout.addWidget(widget)

    def is_expanded(self) -> bool:
        return self._expanded

    def set_expanded(self, expanded: bool):
        if self._expanded == expanded:
            return
        self._expanded = expanded

        if self.reduced_motion:
            self._content_holder.setVisible(expanded)
            self._content_holder.setMaximumHeight(16777215 if expanded else 0)
            self.toggled.emit(expanded)
            return

        self._anim.stop()
        if expanded:
            self._content_holder.setVisible(True)
            target_h = self._content_widget.sizeHint().height() if self._content_widget else 250
            if target_h <= 10:
                target_h = 250
            self._anim.setStartValue(self._content_holder.height())
            self._anim.setEndValue(target_h)
            self._anim.start()
        else:
            self._anim.setStartValue(self._content_holder.height())
            self._anim.setEndValue(0)
            self._anim.start()

        self.toggled.emit(expanded)

    def _on_animation_finished(self):
        if self._expanded:
            self._content_holder.setMaximumHeight(16777215)
        else:
            self._content_holder.setVisible(False)

    def set_reduced_motion(self, enabled: bool):
        self.reduced_motion = bool(enabled)
