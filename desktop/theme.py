"""EVIDENCEOS native desktop forensic theme.

Deep obsidian & graphite foundation (Dark Mode) or crisp high-contrast slate & porcelain
foundation (Light Mode) with layered translucent Liquid Glass surfaces,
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


@dataclass
class MaterialPalette:
    # 1. Base Surfaces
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

    def update(self, other: "MaterialPalette") -> None:
        for k, v in other.__dict__.items():
            setattr(self, k, v)


DARK_PALETTE = MaterialPalette()

LIGHT_PALETTE = MaterialPalette(
    background="#eef2f6",               # Soft slate canvas background
    canvas="#f8fafc",                   # Crisp clean canvas surface
    subsurface="#ffffff",               # Pure white elevated card
    surface_solid="#ffffff",            # Solid card surface
    glass_primary="rgba(255, 255, 255, 0.94)",
    glass_regular="rgba(248, 250, 252, 0.92)",
    glass_raised="rgba(255, 255, 255, 0.98)",
    glass_active="rgba(224, 242, 254, 0.95)",
    glass_overlay="rgba(255, 255, 255, 0.98)",
    primary_glass="rgba(255, 255, 255, 0.94)",
    regular_glass="rgba(248, 250, 252, 0.92)",
    solid_content="#ffffff",
    edge="#cbd5e1",                     # Slate 300
    edge_subtle="rgba(0, 0, 0, 0.06)",
    edge_highlight="rgba(255, 255, 255, 0.90)",
    edge_border="#cbd5e1",
    edge_focus="#0284c7",               # Sky 600
    accent="#0284c7",                   # High contrast Sky 600
    accent_glow="rgba(2, 132, 199, 0.14)",
    violet_ai="#4f46e5",                # Indigo 600
    violet_ai_glow="rgba(79, 70, 229, 0.12)",
    severity_critical="#b91c1c",        # Red 700 - ultra high contrast text
    severity_critical_bg="#fee2e2",     # Red 100 soft background
    severity_critical_border="#f87171", # Red 400 crisp border
    severity_high="#b45309",            # Amber 700
    severity_high_bg="#fef3c7",         # Amber 100
    severity_high_border="#fbbf24",     # Amber 400
    severity_medium="#0369a1",          # Sky 700
    severity_medium_bg="#e0f2fe",       # Sky 100
    severity_medium_border="#38bdf8",   # Sky 400
    severity_low="#334155",             # Slate 700
    severity_low_bg="#f1f5f9",          # Slate 100
    severity_low_border="#94a3b8",      # Slate 400
    red_malicious="#b91c1c",
    amber_unresolved="#b45309",
    green_verified="#047857",
    hypothesis_supported="#047857",     # Emerald 700
    hypothesis_supported_bg="#d1fae5",  # Emerald 100
    hypothesis_supported_border="#34d399", # Emerald 400
    hypothesis_refuted="#b91c1c",       # Red 700
    hypothesis_refuted_bg="#fee2e2",    # Red 100
    hypothesis_refuted_border="#f87171",# Red 400
    hypothesis_unresolved="#b45309",    # Amber 700
    hypothesis_unresolved_bg="#fef3c7", # Amber 100
    hypothesis_unresolved_border="#fbbf24", # Amber 400
    custody_verified="#047857",         # Emerald 700
    custody_verified_bg="#d1fae5",      # Emerald 100
    custody_unverified="#334155",       # Slate 700
    custody_unverified_bg="#f1f5f9",    # Slate 100
    custody_tampered="#b91c1c",         # Red 700
    custody_tampered_bg="#fee2e2",      # Red 100
    text_primary="#0f172a",             # Slate 900 - dark, crisp, 100% legible
    text_secondary="#334155",           # Slate 700 - readable secondary
    text_tertiary="#475569",            # Slate 600 - readable tertiary
    text_muted="#64748b",               # Slate 500
)


MATERIALS = MaterialPalette()
ANIMATIONS = AnimationConfig()

# Standard Typography Stacks
FONT_FAMILY_SYSTEM = '-apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Helvetica Neue", Inter, sans-serif'
FONT_FAMILY_MONO = '"SF Mono", Menlo, Monaco, "Fira Code", Consolas, monospace'


def set_theme_palette(is_light: bool) -> MaterialPalette:
    """Updates the global MATERIALS object in-place so all modules share the active palette."""
    target = LIGHT_PALETTE if is_light else DARK_PALETTE
    MATERIALS.update(target)
    return MATERIALS


def get_theme_qss(palette: MaterialPalette, is_light: bool = False) -> str:
    """Generates the comprehensive workbench QSS stylesheet for dark or light mode."""
    hover_color = palette.accent if is_light else "#ffffff"
    table_header_bg = palette.canvas if is_light else palette.surface_solid
    table_alt_bg = palette.canvas if is_light else palette.subsurface
    btn_bg = palette.subsurface if is_light else palette.surface_solid
    btn_hover_bg = palette.canvas if is_light else palette.glass_raised
    nav_selected_color = palette.accent if is_light else "#ffffff"
    primary_btn_bg = palette.accent if is_light else "rgba(14, 116, 144, 0.40)"
    primary_btn_hover = "#0369a1" if is_light else "rgba(14, 116, 144, 0.65)"
    queue_item_bg = palette.subsurface if is_light else palette.glass_regular
    queue_item_hover = palette.canvas if is_light else palette.glass_raised
    queue_item_sel = palette.glass_active if is_light else palette.glass_active

    return f"""
/* =========================================================================
   EVIDENCEOS FORENSIC WORKSTATION STYLESHEET
   Foundation | Liquid Glass Surfaces | Precision Accents
   ========================================================================= */

/* Global Window & Base Controls */
QMainWindow, QWidget {{
    background-color: {palette.canvas};
    color: {palette.text_primary};
    font-family: {FONT_FAMILY_SYSTEM};
    font-size: 12px;
}}

/* Shell Header & Glass Sidebar */
QWidget#appHeader, QFrame#appHeader {{
    background: transparent;
    border-bottom: 1px solid {palette.edge};
}}

QFrame#sidebar {{
    background: transparent;
    border-right: 1px solid {palette.edge};
}}

QLabel#brandMark {{
    color: {palette.text_primary};
    font-family: {FONT_FAMILY_SYSTEM};
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 1.2px;
}}

QLabel#locationLabel {{
    color: {palette.text_secondary};
    font-size: 11px;
    font-weight: 500;
}}

QLabel#navSectionLabel {{
    color: {palette.text_tertiary};
    font-family: {FONT_FAMILY_SYSTEM};
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 1.1px;
    padding: 6px 10px 4px 10px;
}}

QLabel#systemStatus {{
    color: {palette.text_tertiary};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    letter-spacing: 0.6px;
}}

QLabel#systemNotice {{
    color: {palette.hypothesis_unresolved};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
}}

/* Typography Hierarchy */
QLabel#pageTitle {{
    color: {palette.text_primary};
    font-size: 18px;
    font-weight: 600;
    letter-spacing: -0.2px;
}}

QLabel#pageSubtitle {{
    color: {palette.text_secondary};
    font-size: 11px;
    line-height: 1.4;
}}

QLabel#sectionTitle {{
    color: {palette.text_primary};
    font-size: 13px;
    font-weight: 600;
}}

QLabel#sectionEyebrow {{
    color: {palette.accent};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 1.0px;
    text-transform: uppercase;
}}

QLabel#quietMeta {{
    color: {palette.text_secondary};
    font-size: 10px;
}}

QLabel#monoMeta, QLabel#instrumentId {{
    color: {palette.text_secondary};
    font-family: {FONT_FAMILY_MONO};
    font-size: 10px;
    letter-spacing: 0.3px;
}}

QLabel#instrumentId {{
    color: {palette.accent};
    font-weight: 700;
}}

QLabel#instrumentTitle {{
    color: {palette.text_primary};
    font-size: 15px;
    font-weight: 600;
}}

QLabel#emptyHint {{
    color: {palette.text_tertiary};
    font-size: 10px;
}}

QLabel#emptyState {{
    color: {palette.text_secondary};
    background: {palette.subsurface};
    border: 1px dashed {palette.edge_border};
    padding: 20px;
    border-radius: 8px;
    font-size: 11px;
    text-align: center;
}}

/* Component Label Roles */
QLabel#provenanceLabel {{
    color: {palette.text_tertiary};
    font-size: 8px;
    font-weight: bold;
    letter-spacing: 0.5px;
}}

QLabel#availabilityState {{
    color: {palette.text_primary};
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 600;
}}

QLabel#availabilityState[state="available"] {{
    color: {palette.hypothesis_supported};
}}

QLabel#availabilityState[state="not-available"] {{
    color: {palette.text_muted};
}}

QLabel#availabilityState[state="not-checked"] {{
    color: {palette.text_tertiary};
}}

QLabel#timelineText {{
    color: {palette.text_primary};
    font-size: 11px;
}}

/* Forensic Telemetry Badges: SEPARATE THREAT SEVERITY */
QLabel#queueSeverity[severity="critical"], QLabel#severityBadge[severity="critical"], QLabel#instrumentState[tone="critical"] {{
    color: {palette.severity_critical};
    background-color: {palette.severity_critical_bg};
    border: 1px solid {palette.severity_critical_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#queueSeverity[severity="high"], QLabel#severityBadge[severity="high"], QLabel#instrumentState[tone="high"] {{
    color: {palette.severity_high};
    background-color: {palette.severity_high_bg};
    border: 1px solid {palette.severity_high_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#queueSeverity[severity="medium"], QLabel#severityBadge[severity="medium"], QLabel#instrumentState[tone="medium"] {{
    color: {palette.severity_medium};
    background-color: {palette.severity_medium_bg};
    border: 1px solid {palette.severity_medium_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 600;
}}

QLabel#queueSeverity[severity="low"], QLabel#severityBadge[severity="low"], QLabel#instrumentState[tone="low"] {{
    color: {palette.severity_low};
    background-color: {palette.severity_low_bg};
    border: 1px solid {palette.severity_low_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 500;
}}

/* Forensic Telemetry Badges: HYPOTHESIS STATUS (TRI-STATE) */
QLabel#hypothesisBadge[status="SUPPORTED"] {{
    color: {palette.hypothesis_supported};
    background-color: {palette.hypothesis_supported_bg};
    border: 1px solid {palette.hypothesis_supported_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#hypothesisBadge[status="REFUTED"] {{
    color: {palette.hypothesis_refuted};
    background-color: {palette.hypothesis_refuted_bg};
    border: 1px solid {palette.hypothesis_refuted_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

QLabel#hypothesisBadge[status="UNRESOLVED"] {{
    color: {palette.hypothesis_unresolved};
    background-color: {palette.hypothesis_unresolved_bg};
    border: 1px solid {palette.hypothesis_unresolved_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

/* Forensic Telemetry Badges: EVIDENCE CUSTODY */
QLabel#custodyBadge[state="verified"] {{
    color: {palette.custody_verified};
    background-color: {palette.custody_verified_bg};
    border: 1px solid {palette.custody_verified};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 600;
}}

QLabel#custodyBadge[state="unverified"] {{
    color: {palette.custody_unverified};
    background-color: {palette.custody_unverified_bg};
    border: 1px solid {palette.edge_border};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
}}

QLabel#custodyBadge[state="tampered"] {{
    color: {palette.custody_tampered};
    background-color: {palette.custody_tampered_bg};
    border: 1px solid {palette.custody_tampered};
    border-radius: 4px;
    padding: 2px 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 9px;
    font-weight: 700;
}}

/* AI Provenance Badge */
QLabel#aiProvenanceBadge {{
    color: {palette.violet_ai};
    background-color: {palette.violet_ai_glow};
    border: 1px solid {palette.violet_ai};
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
    color: {palette.text_secondary};
    font-weight: 500;
    font-size: 11px;
    background: transparent;
    border: none;
}}

QListWidget#sidebarNav::item:hover {{
    background: transparent;
    color: {palette.text_primary};
}}

QListWidget#sidebarNav::item:selected {{
    background: transparent;
    color: {nav_selected_color};
    font-weight: 700;
}}

/* Event Queue List */
QListWidget#eventQueue {{
    background: transparent;
    border: 0;
    outline: none;
}}

QListWidget#eventQueue::item {{
    background: {queue_item_bg};
    border: 1px solid {palette.edge_border};
    border-radius: 6px;
    padding: 0;
    margin: 3px 0;
}}

QListWidget#eventQueue::item:hover {{
    background: {queue_item_hover};
    border: 1px solid {palette.accent};
}}

QListWidget#eventQueue::item:selected {{
    background: {queue_item_sel};
    border: 1px solid {palette.accent};
}}

/* Push Buttons */
QPushButton {{
    background-color: {btn_bg};
    color: {palette.text_primary};
    border: 1px solid {palette.edge_border};
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 500;
    font-size: 11px;
}}

QPushButton:hover {{
    background-color: {btn_hover_bg};
    border-color: {palette.accent};
    color: {hover_color};
}}

QPushButton:pressed {{
    background-color: {palette.subsurface};
    border-color: {palette.edge_border};
}}

QPushButton:disabled {{
    background-color: {palette.canvas};
    color: {palette.text_muted};
    border-color: {palette.edge};
}}

QPushButton#primaryAction, QPushButton#actionButton {{
    background-color: {primary_btn_bg};
    color: #ffffff;
    border: 1px solid {palette.accent};
    font-weight: 600;
    padding: 6px 16px;
    border-radius: 6px;
}}

QPushButton#primaryAction:hover, QPushButton#actionButton:hover {{
    background-color: {primary_btn_hover};
    border-color: {palette.accent};
    color: #ffffff;
}}

QPushButton#quietAction {{
    color: {palette.text_secondary};
    background: transparent;
    border: 1px solid {palette.edge_border};
    padding: 4px 10px;
    border-radius: 5px;
}}

QPushButton#quietAction:hover {{
    color: {palette.text_primary};
    border-color: {palette.accent};
    background: {palette.subsurface};
}}

QPushButton#secondaryButton {{
    color: {palette.accent};
    background: {palette.subsurface};
    border: 1px solid {palette.edge_border};
    padding: 4px 10px;
    border-radius: 5px;
    font-weight: 600;
}}

QPushButton#secondaryButton:hover {{
    background: {palette.canvas};
    border-color: {palette.accent};
}}

/* Forensic Data Tables */
QTableWidget, QTableView {{
    background-color: {palette.subsurface};
    alternate-background-color: {table_alt_bg};
    gridline-color: {palette.edge};
    color: {palette.text_primary};
    selection-background-color: {palette.accent_glow};
    selection-color: {palette.accent};
    border: 1px solid {palette.edge_border};
    border-radius: 6px;
    font-family: {FONT_FAMILY_MONO};
    font-size: 11px;
}}

QHeaderView::section {{
    background-color: {table_header_bg};
    color: {palette.text_secondary};
    padding: 6px 10px;
    border: none;
    border-bottom: 1px solid {palette.edge_border};
    border-right: 1px solid {palette.edge};
    font-weight: 600;
    font-size: 10px;
    font-family: {FONT_FAMILY_SYSTEM};
    text-transform: uppercase;
    letter-spacing: 0.6px;
}}

/* Form Controls & Editors */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QPlainTextEdit {{
    background-color: {palette.subsurface};
    color: {palette.text_primary};
    border: 1px solid {palette.edge_border};
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 11px;
}}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QTextEdit:focus, QPlainTextEdit:focus {{
    border-color: {palette.accent};
    background-color: {palette.subsurface};
}}

QComboBox::drop-down {{
    border: none;
    padding-right: 8px;
}}

QComboBox QAbstractItemView {{
    background-color: {palette.subsurface};
    border: 1px solid {palette.edge_border};
    selection-background-color: {palette.glass_active};
    selection-color: {palette.accent};
    color: {palette.text_primary};
}}

/* Tab Bar Controls */
QTabBar::tab {{
    background-color: {palette.canvas};
    color: {palette.text_secondary};
    padding: 7px 16px;
    margin-right: 2px;
    border: 1px solid {palette.edge};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: 500;
    font-size: 11px;
}}

QTabBar::tab:selected {{
    background-color: {palette.subsurface};
    color: {palette.accent};
    border-top: 2px solid {palette.accent};
    border-left: 1px solid {palette.edge_border};
    border-right: 1px solid {palette.edge_border};
    font-weight: 600;
}}

QTabBar::tab:hover:!selected {{
    background-color: {palette.subsurface};
    color: {palette.text_primary};
}}

QTabWidget::pane {{
    border: 1px solid {palette.edge_border};
    background-color: {palette.subsurface};
    border-radius: 6px;
}}

/* Progress Bars */
QProgressBar {{
    border: 1px solid {palette.edge_border};
    border-radius: 4px;
    background-color: {palette.canvas};
    text-align: center;
    color: {palette.text_primary};
    font-size: 10px;
    font-family: {FONT_FAMILY_MONO};
}}

QProgressBar::chunk {{
    background-color: {palette.accent};
    border-radius: 3px;
}}

/* Structured Group Box Containers */
QGroupBox {{
    background-color: {palette.subsurface};
    border: 1px solid {palette.edge_border};
    border-radius: 8px;
    margin-top: 16px;
    padding: 12px;
    font-size: 11px;
    font-weight: 600;
    color: {palette.accent};
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    background-color: {palette.subsurface};
    color: {palette.accent};
}}

/* Sleek Scrollbars */
QScrollBar:vertical {{
    border: none;
    background-color: transparent;
    width: 6px;
    margin: 0;
}}

QScrollBar::handle:vertical {{
    background-color: {palette.edge};
    min-height: 24px;
    border-radius: 3px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {palette.accent};
}}

QScrollBar:horizontal {{
    border: none;
    background-color: transparent;
    height: 6px;
    margin: 0;
}}

QScrollBar::handle:horizontal {{
    background-color: {palette.edge};
    min-width: 24px;
    border-radius: 3px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: {palette.accent};
}}

QScrollBar::add-line, QScrollBar::sub-line {{
    width: 0px;
    height: 0px;
}}

/* Splitters */
QSplitter::handle {{
    background: {palette.edge};
}}

QSplitter::handle:hover {{
    background: {palette.accent};
}}

/* CheckBoxes & RadioButtons */
QCheckBox, QRadioButton {{
    color: {palette.text_primary};
    font-size: 11px;
    spacing: 6px;
}}

QCheckBox::indicator, QRadioButton::indicator {{
    width: 14px;
    height: 14px;
    border: 1px solid {palette.edge_border};
    border-radius: 3px;
    background: {palette.subsurface};
}}

QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
    background: {palette.accent};
    border-color: {palette.accent};
}}

/* Base transparent containment shells */
QWidget#ambientBackdrop {{ background: transparent; }}
QLabel {{ background: transparent; }}
QFrame#appHeader, QFrame#sidebar, QFrame#glassPanel {{ background: transparent; border: none; }}
QScrollArea {{ border: none; background-color: transparent; }}
QScrollArea > QWidget > QWidget {{ background-color: transparent; }}
"""


DARK_THEME_QSS = get_theme_qss(DARK_PALETTE, is_light=False)
LIGHT_THEME_QSS = get_theme_qss(LIGHT_PALETTE, is_light=True)
