"""EVIDENCEOS native desktop forensic theme.

Deep obsidian & graphite foundation with layered translucent Liquid Glass surfaces,
system humanist typography, tabular monospaced telemetry, and strictly separated
semantic indicators for threat severity, hypothesis status, evidence custody, and AI provenance.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class AnimationConfig:
    hover_ms: int = 140
    navigation_ms: int = 200
    panel_ms: int = 220
    reduced_motion: bool = False


@dataclass(frozen=True)
class MaterialPalette:
    # 1. Base Obsidian & Graphite Surfaces
    background: str = "#07090d"
    canvas: str = "#0a0d12"
    subsurface: str = "#0f141c"
    surface_solid: str = "#121720"
    
    # 2. Liquid Glass Translucent Tiers
    glass_primary: str = "rgba(18, 25, 36, 0.85)"
    glass_regular: str = "rgba(14, 20, 29, 0.88)"
    glass_raised: str = "rgba(22, 31, 45, 0.92)"
    glass_active: str = "rgba(28, 42, 60, 0.95)"
    glass_overlay: str = "rgba(28, 39, 56, 0.95)"
    
    # Backward compatibility aliases
    primary_glass: str = "rgba(18, 25, 36, 0.85)"
    regular_glass: str = "rgba(14, 20, 29, 0.88)"
    solid_content: str = "#121720"

    # 3. Optical Specular Hairlines & Borders
    edge: str = "#1e293b"
    edge_subtle: str = "rgba(255, 255, 255, 0.08)"
    edge_highlight: str = "rgba(255, 255, 255, 0.18)"
    edge_border: str = "rgba(38, 52, 72, 0.70)"
    edge_focus: str = "#38bdf8"

    # 4. Core Accent Signals
    accent: str = "#38bdf8"            # Precision Cyan (Primary Focus)
    accent_glow: str = "rgba(56, 189, 248, 0.16)"
    violet_ai: str = "#818cf8"         # AI Provenance & Orchestrator
    violet_ai_glow: str = "rgba(129, 140, 248, 0.16)"

    # 5. Independent Semantic Signals: THREAT SEVERITY
    severity_critical: str = "#f87171"
    severity_critical_bg: str = "rgba(153, 27, 27, 0.25)"
    severity_critical_border: str = "#991b1b"
    severity_high: str = "#fbbf24"
    severity_high_bg: str = "rgba(146, 64, 14, 0.25)"
    severity_high_border: str = "#92400e"
    severity_medium: str = "#38bdf8"
    severity_medium_bg: str = "rgba(2, 132, 199, 0.20)"
    severity_medium_border: str = "#0369a1"
    severity_low: str = "#94a3b8"
    severity_low_bg: str = "rgba(100, 116, 139, 0.20)"
    severity_low_border: str = "#475569"

    # Backward compatibility aliases
    red_malicious: str = "#f87171"
    amber_unresolved: str = "#fbbf24"
    green_verified: str = "#34d399"

    # 6. Independent Semantic Signals: HYPOTHESIS EVALUATION (Tri-State)
    hypothesis_supported: str = "#34d399"     # Emerald (Corroborated by evidence)
    hypothesis_supported_bg: str = "rgba(16, 185, 129, 0.20)"
    hypothesis_supported_border: str = "#065f46"
    hypothesis_refuted: str = "#f87171"       # Rose/Coral (Contradicted by evidence)
    hypothesis_refuted_bg: str = "rgba(239, 68, 68, 0.20)"
    hypothesis_refuted_border: str = "#991b1b"
    hypothesis_unresolved: str = "#fbbf24"    # Amber (Insufficient evidence)
    hypothesis_unresolved_bg: str = "rgba(245, 158, 11, 0.20)"
    hypothesis_unresolved_border: str = "#78350f"

    # 7. Independent Semantic Signals: EVIDENCE CUSTODY & INTEGRITY
    custody_verified: str = "#10b981"         # Cryptographic SHA-256 match
    custody_verified_bg: str = "rgba(16, 185, 129, 0.15)"
    custody_unverified: str = "#94a3b8"       # Raw unindexed capture
    custody_unverified_bg: str = "rgba(100, 116, 139, 0.15)"
    custody_tampered: str = "#ef4444"         # Hash mismatch / digest failure
    custody_tampered_bg: str = "rgba(239, 68, 68, 0.25)"

    # 8. Text Hierarchy
    text_primary: str = "#f8fafc"
    text_secondary: str = "#94a3b8"
    text_tertiary: str = "#64748b"
    text_muted: str = "#475569"


MATERIALS = MaterialPalette()
ANIMATIONS = AnimationConfig()

# Standard Typography Stacks
FONT_FAMILY_SYSTEM = '-apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Helvetica Neue", Inter, sans-serif'
FONT_FAMILY_MONO = '"SF Mono", Menlo, Monaco, "Fira Code", Consolas, monospace'

DARK_THEME_QSS = f"""
/* =========================================================================
   EVIDENCEOS FORENSIC WORKSTATION STYLESHEET
   Obsidian & Graphite Foundation | Liquid Glass Surfaces | Precision Accents
   ========================================================================= */

/* Global Window & Base Controls */
QMainWindow, QWidget {{
    background-color: {MATERIALS.canvas};
    color: {MATERIALS.text_primary};
    font-family: {FONT_FAMILY_SYSTEM};
    font-size: 12px;
}}

/* Shell Header & Glass Sidebar */
QWidget#appHeader, QFrame#appHeader {{
    background: transparent;
    border-bottom: 1px solid {MATERIALS.edge};
}}

QFrame#sidebar {{
    background: transparent;
    border-right: 1px solid {MATERIALS.edge};
}}

QLabel#brandMark {{
    color: {MATERIALS.text_primary};
    font-family: {FONT_FAMILY_SYSTEM};
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 1.2px;
}}

QLabel#locationLabel {{
    color: {MATERIALS.text_secondary};
    font-size: 11px;
    font-weight: 500;
}}

QLabel#navSectionLabel {{
    color: {MATERIALS.text_tertiary};
    font-family: {FONT_FAMILY_SYSTEM};
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 1.1px;
    padding: 6px 10px 4px 10px;
}}

QLabel#systemStatus {{
    color: {MATERIALS.text_tertiary};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    letter-spacing: 0.6px;
}}

QLabel#systemNotice {{
    color: {MATERIALS.hypothesis_unresolved};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
}}

/* Typography Hierarchy */
QLabel#pageTitle {{
    color: {MATERIALS.text_primary};
    font-size: 18px;
    font-weight: 600;
    letter-spacing: -0.2px;
}}

QLabel#pageSubtitle {{
    color: {MATERIALS.text_secondary};
    font-size: 11px;
    line-height: 1.4;
}}

QLabel#sectionTitle {{
    color: {MATERIALS.text_primary};
    font-size: 13px;
    font-weight: 600;
}}

QLabel#sectionEyebrow {{
    color: {MATERIALS.accent};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 1.0px;
    text-transform: uppercase;
}}

QLabel#quietMeta {{
    color: {MATERIALS.text_secondary};
    font-size: 10px;
}}

QLabel#monoMeta, QLabel#instrumentId {{
    color: {MATERIALS.text_secondary};
    font-family: {FONT_FAMILY_MONO};
    font-size: 10px;
    letter-spacing: 0.3px;
}}

QLabel#instrumentId {{
    color: {MATERIALS.accent};
    font-weight: 700;
}}

QLabel#instrumentTitle {{
    color: {MATERIALS.text_primary};
    font-size: 15px;
    font-weight: 600;
}}

QLabel#emptyHint {{
    color: {MATERIALS.text_tertiary};
    font-size: 10px;
}}

QLabel#emptyState {{
    color: {MATERIALS.text_secondary};
    background: {MATERIALS.subsurface};
    border: 1px dashed {MATERIALS.edge_border};
    padding: 20px;
    border-radius: 8px;
    font-size: 11px;
    text-align: center;
}}

/* Forensic Telemetry Badges: SEPARATE THREAT SEVERITY */
QLabel#queueSeverity[severity="critical"], QLabel#severityBadge[severity="critical"] {{
    color: {MATERIALS.severity_critical};
    background-color: {MATERIALS.severity_critical_bg};
    border: 1px solid {MATERIALS.severity_critical_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#queueSeverity[severity="high"], QLabel#severityBadge[severity="high"] {{
    color: {MATERIALS.severity_high};
    background-color: {MATERIALS.severity_high_bg};
    border: 1px solid {MATERIALS.severity_high_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#queueSeverity[severity="medium"], QLabel#severityBadge[severity="medium"] {{
    color: {MATERIALS.severity_medium};
    background-color: {MATERIALS.severity_medium_bg};
    border: 1px solid {MATERIALS.severity_medium_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 600;
}}

QLabel#queueSeverity[severity="low"], QLabel#severityBadge[severity="low"] {{
    color: {MATERIALS.severity_low};
    background-color: {MATERIALS.severity_low_bg};
    border: 1px solid {MATERIALS.severity_low_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 500;
}}

/* Forensic Telemetry Badges: HYPOTHESIS STATUS (TRI-STATE) */
QLabel#hypothesisBadge[status="SUPPORTED"] {{
    color: {MATERIALS.hypothesis_supported};
    background-color: {MATERIALS.hypothesis_supported_bg};
    border: 1px solid {MATERIALS.hypothesis_supported_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#hypothesisBadge[status="REFUTED"] {{
    color: {MATERIALS.hypothesis_refuted};
    background-color: {MATERIALS.hypothesis_refuted_bg};
    border: 1px solid {MATERIALS.hypothesis_refuted_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#hypothesisBadge[status="UNRESOLVED"] {{
    color: {MATERIALS.hypothesis_unresolved};
    background-color: {MATERIALS.hypothesis_unresolved_bg};
    border: 1px solid {MATERIALS.hypothesis_unresolved_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

/* Forensic Telemetry Badges: EVIDENCE CUSTODY */
QLabel#custodyBadge[state="verified"] {{
    color: {MATERIALS.custody_verified};
    background-color: {MATERIALS.custody_verified_bg};
    border: 1px solid {MATERIALS.custody_verified};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 600;
}}

QLabel#custodyBadge[state="unverified"] {{
    color: {MATERIALS.custody_unverified};
    background-color: {MATERIALS.custody_unverified_bg};
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
}}

QLabel#custodyBadge[state="tampered"] {{
    color: {MATERIALS.custody_tampered};
    background-color: {MATERIALS.custody_tampered_bg};
    border: 1px solid {MATERIALS.custody_tampered};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

/* AI Provenance Badge */
QLabel#aiProvenanceBadge {{
    color: {MATERIALS.violet_ai};
    background-color: {MATERIALS.violet_ai_glow};
    border: 1px solid {MATERIALS.violet_ai};
    border-radius: 4px;
    padding: 2px 7px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 600;
}}

/* Sidebar Navigation */
QListWidget#sidebarNav {{
    background-color: transparent;
    border: none;
    outline: none;
    padding: 4px 0;
}}

QListWidget#sidebarNav::item {{
    height: 36px;
    padding-left: 12px;
    margin: 2px 6px;
    border-radius: 6px;
    color: {MATERIALS.text_secondary};
    font-weight: 500;
    font-size: 11px;
    background: transparent;
    border: none;
}}

QListWidget#sidebarNav::item:hover {{
    background: transparent;
    color: {MATERIALS.text_primary};
}}

QListWidget#sidebarNav::item:selected {{
    background: transparent;
    color: #ffffff;
    font-weight: 600;
}}

/* Event Queue List */
QListWidget#eventQueue {{
    background: transparent;
    border: 0;
    outline: none;
}}

QListWidget#eventQueue::item {{
    background: {MATERIALS.glass_regular};
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 6px;
    padding: 0;
    margin: 3px 0;
}}

QListWidget#eventQueue::item:hover {{
    background: {MATERIALS.glass_raised};
    border: 1px solid {MATERIALS.accent_glow};
}}

QListWidget#eventQueue::item:selected {{
    background: {MATERIALS.glass_active};
    border: 1px solid {MATERIALS.accent};
}}

/* Push Buttons */
QPushButton {{
    background-color: {MATERIALS.surface_solid};
    color: {MATERIALS.text_primary};
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 500;
    font-size: 11px;
}}

QPushButton:hover {{
    background-color: {MATERIALS.glass_raised};
    border-color: {MATERIALS.accent};
    color: #ffffff;
}}

QPushButton:pressed {{
    background-color: {MATERIALS.subsurface};
    border-color: {MATERIALS.edge_border};
}}

QPushButton:disabled {{
    background-color: {MATERIALS.canvas};
    color: {MATERIALS.text_muted};
    border-color: {MATERIALS.edge};
}}

QPushButton#primaryAction, QPushButton#actionButton {{
    background-color: rgba(14, 116, 144, 0.40);
    color: #ffffff;
    border: 1px solid {MATERIALS.accent};
    font-weight: 600;
    padding: 6px 16px;
    border-radius: 6px;
}}

QPushButton#primaryAction:hover, QPushButton#actionButton:hover {{
    background-color: rgba(14, 116, 144, 0.65);
    border-color: #7dd3fc;
    color: #ffffff;
}}

QPushButton#quietAction {{
    color: {MATERIALS.text_secondary};
    background: transparent;
    border: 1px solid {MATERIALS.edge_border};
    padding: 4px 10px;
    border-radius: 5px;
}}

QPushButton#quietAction:hover {{
    color: {MATERIALS.text_primary};
    border-color: {MATERIALS.text_secondary};
    background: {MATERIALS.subsurface};
}}

/* Forensic Data Tables */
QTableWidget, QTableView {{
    background-color: {MATERIALS.canvas};
    alternate-background-color: {MATERIALS.subsurface};
    gridline-color: {MATERIALS.edge};
    color: {MATERIALS.text_primary};
    selection-background-color: rgba(56, 189, 248, 0.18);
    selection-color: {MATERIALS.accent};
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 11px;
}}

QHeaderView::section {{
    background-color: {MATERIALS.surface_solid};
    color: {MATERIALS.text_secondary};
    padding: 6px 10px;
    border: none;
    border-bottom: 1px solid {MATERIALS.edge_border};
    border-right: 1px solid {MATERIALS.edge};
    font-weight: 600;
    font-size: 10px;
    font-family: {FONT_FAMILY_SYSTEM};
    text-transform: uppercase;
    letter-spacing: 0.6px;
}}

/* Form Controls & Editors */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit {{
    background-color: {MATERIALS.canvas};
    color: {MATERIALS.text_primary};
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 11px;
}}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus {{
    border-color: {MATERIALS.accent};
    background-color: {MATERIALS.subsurface};
}}

QComboBox::drop-down {{
    border: none;
    padding-right: 8px;
}}

QComboBox QAbstractItemView {{
    background-color: {MATERIALS.surface_solid};
    border: 1px solid {MATERIALS.edge_border};
    selection-background-color: rgba(56, 189, 248, 0.20);
    selection-color: {MATERIALS.accent};
    color: {MATERIALS.text_primary};
}}

/* Tab Bar Controls */
QTabBar::tab {{
    background-color: {MATERIALS.canvas};
    color: {MATERIALS.text_secondary};
    padding: 7px 16px;
    margin-right: 2px;
    border: 1px solid {MATERIALS.edge};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: 500;
    font-size: 11px;
}}

QTabBar::tab:selected {{
    background-color: {MATERIALS.subsurface};
    color: {MATERIALS.accent};
    border-top: 2px solid {MATERIALS.accent};
    border-left: 1px solid {MATERIALS.edge_border};
    border-right: 1px solid {MATERIALS.edge_border};
    font-weight: 600;
}}

QTabBar::tab:hover:!selected {{
    background-color: {MATERIALS.surface_solid};
    color: {MATERIALS.text_primary};
}}

QTabWidget::pane {{
    border: 1px solid {MATERIALS.edge_border};
    background-color: {MATERIALS.canvas};
    border-radius: 6px;
}}

/* Progress Bars */
QProgressBar {{
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 4px;
    background-color: {MATERIALS.canvas};
    text-align: center;
    color: {MATERIALS.text_primary};
    font-size: 10px;
    font-family: {FONT_FAMILY_MONO};
}}

QProgressBar::chunk {{
    background-color: {MATERIALS.accent};
    border-radius: 3px;
}}

/* Structured Group Box Containers */
QGroupBox {{
    background-color: {MATERIALS.subsurface};
    border: 1px solid {MATERIALS.edge_border};
    border-radius: 8px;
    margin-top: 16px;
    padding: 12px;
    font-size: 11px;
    font-weight: 600;
    color: {MATERIALS.accent};
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    background-color: {MATERIALS.subsurface};
}}

/* Sleek Scrollbars */
QScrollBar:vertical {{
    border: none;
    background-color: transparent;
    width: 6px;
    margin: 0;
}}

QScrollBar::handle:vertical {{
    background-color: {MATERIALS.edge_border};
    min-height: 24px;
    border-radius: 3px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {MATERIALS.accent};
}}

QScrollBar:horizontal {{
    border: none;
    background-color: transparent;
    height: 6px;
    margin: 0;
}}

QScrollBar::handle:horizontal {{
    background-color: {MATERIALS.edge_border};
    min-width: 24px;
    border-radius: 3px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: {MATERIALS.accent};
}}

QScrollBar::add-line, QScrollBar::sub-line {{
    width: 0px;
    height: 0px;
}}

/* Base transparent containment shells */
QWidget#ambientBackdrop {{ background: transparent; }}
QLabel {{ background: transparent; }}
QFrame#appHeader, QFrame#sidebar, QFrame#glassPanel {{ background: transparent; border: none; }}
QScrollArea {{ border: none; background-color: transparent; }}
QScrollArea > QWidget > QWidget {{ background-color: transparent; }}
"""
