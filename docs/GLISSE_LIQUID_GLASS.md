# EVIDENCEOS — Liquid Glass Design System (Glisse Integration)

**Reference Repository**: [0kzh/glisse](https://github.com/0kzh/glisse)  
**Author**: Kelvin Zhang (`0kzh`)  
**Design Aesthetic**: Apple iOS/macOS Liquid Glass for Web & Desktop Workstations  

---

## 1. Overview & Architectural Alignment

EVIDENCEOS incorporates the **Liquid Glass** visual identity developed by `0kzh/glisse`. Rather than relying on generic flat cards or standard translucent blurs, the application models physical optical properties of glass:

1. **Refraction & Boundary Curvature**:
   - Boundary warping where light bends around container bevels while keeping internal content sharp and legible.
2. **Specular Reflection / Glare Hairline**:
   - A restrained $1\text{px}$ linear gradient hairline (`rgba(255, 255, 255, 0.25 - 0.40)`) across the top edge simulating physical light reflection on glass thickness.
3. **Layered Shadows & Lens Lifting**:
   - Dual-layer depth mapping (`0 8px 32px rgba(0,0,0,0.37)` + inner rim shadow) that provides physical elevation.
4. **Active Sliding Capsule Pill**:
   - Smoothly interpolated capsule pill indicator following active navigation selections (`QEasingCurve.OutCubic` over 220ms).
5. **Restrained Chromatic Dispersion**:
   - Subtle cyan (`#70c9c1`) and emerald boundary accents reflecting forensic integrity without saturated neon clutter.

---

## 2. Web Frontend Component Suite (`frontend/src/components/glisse/`)

| Component | Description | Reference / Props |
| :--- | :--- | :--- |
| `<GlisseFilter />` | Hidden SVG `<defs>` rendering `feDisplacementMap` and chromatic dispersion filters | `<GlisseFilter />` |
| `<GlisseCard />` | Layered translucent glass surface container with specular reflection | `variant?: "regular" \| "primary" \| "solid" \| "elevated"` |
| `<GlisseButton />` | Interactive liquid glass button with lens lift and specular glare | `variant?: "glass" \| "filled" \| "tinted" \| "destructive"` |
| `<GlisseTabBar />` | Navigation bar with animated sliding liquid glass pill indicator | `items: TabItem[]`, `value`, `onValueChange` |
| `<GlisseSegmentedControl />` | Fluid segmented control with sliding active pill | `items: SegmentItem[]`, `value`, `onValueChange` |
| `<GlisseSwitch />` | Tactile toggle switch with glass reflection and smooth knob slide | `checked: boolean`, `onCheckedChange` |

---

## 3. Desktop Native Qt/PySide6 Mapping (`desktop/widgets/glass.py`)

| 0kzh/glisse Web Primitive | PySide6 Desktop Implementation | Optical Physics Simulation |
| :--- | :--- | :--- |
| `TabBar` | `GlassNavList` | Sliding capsule pill (`_indicator_y`, `_indicator_h`) with top specular highlight line |
| `Button` | `GlassButton` | `QGraphicsDropShadowEffect` blur radius interpolation (12px $\to$ 17px) |
| `Card` | `GlassPanel` / `GlassEvidenceCard` | Custom `QPainter` drawing layered alpha fills, specular top gradient, and edge bevels |
| `SegmentedControl` | `PhaseIndicator` | Animated stage progression rail with glowing active node ring and filling progress line |
| `Backdrop` | `AmbientBackdrop` | Static radial gradients (`QRadialGradient`) providing ambient backlight reflection |

---

## 4. Accessibility & Performance Guardrails

- **Zero Continuous Polling**: Background lighting and glass reflections are cached; no unbounded timers or animation loops run when widgets are hidden.
- **Reduced Motion Support**:
  - Web: `@media (prefers-reduced-motion: reduce)` bypasses transitions.
  - Desktop: `SettingsView.chk_reduced_motion` toggles `AnimationManager.instance().set_reduced_motion(True)`, setting animation durations to 0ms.
- **Hardware Footprint**: Tested and verified responsive on Apple Silicon (M-series) with 8GB RAM.
