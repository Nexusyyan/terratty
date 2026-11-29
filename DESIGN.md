---
name: "TerraTTY"
description: "Warm, ultra-low-memory native Rust GPU SSH, SFTP, and Terminal workspace"
preset: "04-notion-arc-warm"
pinned: true
accent_override: null
---

# DESIGN.md -- TerraTTY (`terratty`) Design System Specification

Canonical visual and brand specification for **TerraTTY** (`terratty`), locked to `ui-style-presets` preset **`04-notion-arc-warm`** (Notion / Arc Warm). Downstream tasks and UI updates MUST follow these exact tokens, geometry, and guardrails without drifting into cool grays, pure `#000000`, or sharp technical corners.

## 0. Brand Identity & Synced Logo Surfaces

- **Display Name**: `TerraTTY` (CLI / crate prefix / folder: `terratty`, Bundle ID & Keyring Service: `com.nexusyyan.terratty`)
- **Logo Motif**: Light warm parchment squircle tile (`#fdfcfa -> #f1ebe1`, stroke `#ded5c8`) housing a forged `>_` terminal prompt chevron (`#2b2926` with `#e4dbd0` warm recessed echo), terracotta gradient underline bar (`#e55c3e -> #c63d21`), and glowing ember heartbeat dot (`#f38b6f -> #d64a2c`).
- **Master Vector**: `assets/icons/terratty-logo.svg` (`1024x1024`) + monochrome mark `assets/icons/terratty-mark.svg`
- **Reproducible Generator**: `scripts/generate-icons.py` (deterministic headless Chrome + `sips` + `iconutil` + stdlib PNG-in-ICO builder)
- **Synced Surfaces**:
  - macOS App Bundle Icon: `assets/bundle/AppIcon.icns` (`16px..1024px` retina iconset, packaged into `dist/TerraTTY.app/Contents/Resources/AppIcon.icns`)
  - Windows Multi-Size Icon: `assets/bundle/terratty.ico` (`16, 24, 32, 48, 64, 128, 256`, embedded via `crates/terratty-app/build.rs` on Windows)
  - In-App Retina Emblem: `assets/icons/terratty-logo-128.png` (embedded via `AppAssets`, displayed in Welcome Hero & Settings About header; never cluttered inside the macOS traffic-light TitleBar)
  - GitHub Social Preview: `assets/social-preview.svg` + `assets/social-preview.png` (`1280x640`)

## 1. Visual World & North Star

- **Creative North Star**: "Warm Paper Studio Workspace" -- calm, approachable warmth where parchment/espresso neutrals, soft rounded surfaces, 9 calibrated pastel server tags, hover-reveal row actions, and tactile micro-motion replace the visual clutter and bloat of heavy Electron terminals.
- **Dual-Theme Parity**: Full first-class Light and Dark themes (`System`, `Light`, `Dark`), plus an optional Settings toggle `"Always use dark terminal canvas"` for users who prefer dark terminal panes inside light warm chrome.
- **Zero-Emoji Chrome**: Every sidebar icon tile, status pill, and modal header uses crisp monochrome vector icons inside soft pastel-tinted tiles (`9px`-`12px` radius). Never place raw emojis in application chrome.

## 2. Locked Dual-Theme Tokens (`04-notion-arc-warm`)

### 2.1 Typography, Spacing & Radius Ladder

| Token | Value | Usage |
| :--- | :--- | :--- |
| `--ui-font-sans` | `"Segoe UI Variable Text", "Segoe UI Variable", "Segoe UI", "Inter", "Microsoft YaHei UI", "PingFang SC", system-ui, sans-serif` | All chrome, sidebar, tables, modals |
| `--ui-font-mono` | `ui-monospace, "JetBrains Mono", "SF Mono", "Cascadia Mono", Consolas, monospace` | Terminal canvas, fingerprints, host/port, scripts |
| `--ui-space-unit` | `4px` | Base spacing grid |
| `--ui-titlebar-h` | `44px` (macOS single-row native inset) / `48px` (Windows custom caption) | Unified chrome titlebar |
| `--ui-sidebar-w` | `240px` (`216px` compact below `1300px`) | Collapsible Host Vault sidebar |
| `--ui-row-h` | `42px` (sidebar nav) / `54px` (airy table rows) | Calm scannable list rhythm |
| `--ui-radius-xs` | `6px` | Small badges, `<kbd>` shortcut chips |
| `--ui-radius-sm` | `9px` | Pastel icon tiles (`28x28px`), compact controls |
| `--ui-radius-md` | `10px` | Buttons, inputs, switches |
| `--ui-radius-lg` | `14px` | Cards, monitor KPI cards, HUD banners |
| `--ui-radius-xl` | `18px` (`20px` modals) | Popovers, command palette, modal dialogs |
| `--ui-radius-pill` | `9999px` | Filter pills, server tags, status dots |
| `--notion-spring` | `cubic-bezier(0.34, 1.45, 0.64, 1)` | Switches, segmented thumbs, dialog entrance (disabled under reduced motion) |
| Numeric discipline | `tabular-nums` | RSS readout, latencies, transfer speeds, CPU/RAM/Net metrics |

### 2.2 Light Theme Tokens (`:root[data-theme="light"]`)

| Category | Token | Value |
| :--- | :--- | :--- |
| Surfaces | `--ui-bg-chrome` / `--ui-bg-sidebar` | `#f5f3ef` |
| Surfaces | `--ui-bg-canvas` | `#fbfaf8` |
| Surfaces | `--ui-bg-surface` / `--ui-bg-elevated` / `--ui-bg-control` | `#ffffff` |
| Surfaces | `--ui-bg-subtle` | `#f8f6f2` |
| Surfaces | `--ui-bg-selected` | `#f1ede6` |
| Surfaces | `--ui-bg-inset` | `rgba(70, 52, 28, 0.075)` |
| Surfaces | `--ui-bg-hover` | `rgba(70, 52, 28, 0.055)` |
| Surfaces | `--ui-bg-press` | `rgba(70, 52, 28, 0.09)` |
| Borders | `--ui-border-subtle` | `rgba(70, 52, 28, 0.12)` |
| Borders | `--ui-border-control` / `--ui-border-strong` | `rgba(70, 52, 28, 0.20)` |
| Ink | `--ui-text-primary` | `#2b2926` |
| Ink | `--ui-text-secondary` | `#625c53` |
| Ink | `--ui-text-muted` | `#6e685e` |
| Accent | `--ui-accent` | `#cf4529` (Terracotta) |
| Accent | `--ui-accent-hover` | `#bd3d23` |
| Accent | `--ui-accent-text` | `#b43a21` |
| Accent | `--ui-on-accent` | `#ffffff` |
| Accent | `--ui-accent-soft` | `rgba(226, 87, 58, 0.11)` |
| Accent | `--ui-accent-border` | `rgba(226, 87, 58, 0.32)` |
| Accent | `--notion-accent-dot` | `#e2573a` |
| Accent | `--notion-accent-row` | `rgba(226, 87, 58, 0.065)` |
| Status | `--ui-ok` / `--ui-ok-soft` | `#2c7a4b` / `#e4efe2` |
| Status | `--ui-warn` / `--ui-warn-soft` | `#8a6a07` / `#f6eccb` |
| Status | `--ui-danger` / `--ui-danger-soft` | `#b3382c` / `#f6e2e2` |
| Controls | `--ui-focus` | `#cf4529` |
| Controls | `--notion-sw-on` / `--notion-sw-off` | `#2b2926` / `#948c80` |
| Toast | `--ui-toast-bg` / `--ui-toast-fg` | `#2b2926` / `#fbfaf8` |
| Scrim | `--ui-scrim` | `rgba(40, 30, 18, 0.40)` |
| Shadows | `--ui-shadow-card` / `--ui-shadow-control` | `0 1px 2px rgba(60, 40, 10, 0.07), 0 1px 1px rgba(60, 40, 10, 0.04)` |
| Shadows | `--ui-shadow-popover` | `0 6px 16px -2px rgba(60, 40, 10, 0.10), 0 1px 3px rgba(60, 40, 10, 0.07)` |
| Shadows | `--ui-shadow-modal` | `0 24px 56px -10px rgba(60, 40, 10, 0.28), 0 6px 16px rgba(60, 40, 10, 0.10)` |

### 2.3 Dark Theme Tokens (`:root[data-theme="dark"]`)

| Category | Token | Value |
| :--- | :--- | :--- |
| Surfaces | `--ui-bg-chrome` / `--ui-bg-sidebar` | `#262523` |
| Surfaces | `--ui-bg-canvas` | `#1f1e1c` |
| Surfaces | `--ui-bg-surface` / `--ui-bg-control` | `#2a2927` |
| Surfaces | `--ui-bg-elevated` / `--ui-bg-subtle` | `#302e2b` |
| Surfaces | `--ui-bg-selected` | `#34322e` |
| Surfaces | `--ui-bg-inset` | `rgba(0, 0, 0, 0.28)` |
| Surfaces | `--ui-bg-hover` | `rgba(255, 240, 220, 0.055)` |
| Surfaces | `--ui-bg-press` | `rgba(255, 240, 220, 0.10)` |
| Borders | `--ui-border-subtle` | `rgba(255, 240, 220, 0.09)` |
| Borders | `--ui-border-control` / `--ui-border-strong` | `rgba(255, 240, 220, 0.17)` |
| Ink | `--ui-text-primary` | `#eeeae3` |
| Ink | `--ui-text-secondary` | `#b4ada2` |
| Ink | `--ui-text-muted` | `#a39c91` |
| Accent | `--ui-accent` | `#f0785d` (Coral) |
| Accent | `--ui-accent-hover` | `#f58d75` |
| Accent | `--ui-accent-text` | `#f59a84` |
| Accent | `--ui-on-accent` | `#1f1e1c` |
| Accent | `--ui-accent-soft` | `rgba(240, 120, 93, 0.16)` |
| Accent | `--ui-accent-border` | `rgba(240, 120, 93, 0.36)` |
| Accent | `--notion-accent-dot` | `#f0785d` |
| Accent | `--notion-accent-row` | `rgba(240, 120, 93, 0.08)` |
| Status | `--ui-ok` / `--ui-ok-soft` | `#74c493` / `#2c3a2c` |
| Status | `--ui-warn` / `--ui-warn-soft` | `#e2bd5a` / `#3d3720` |
| Status | `--ui-danger` / `--ui-danger-soft` | `#f28b7d` / `#432b2b` |
| Controls | `--ui-focus` | `#f58d75` |
| Controls | `--notion-sw-on` / `--notion-sw-off` | `#eeeae3` / `#7d766b` |
| Toast | `--ui-toast-bg` / `--ui-toast-fg` | `#eeeae3` / `#1f1e1c` |
| Scrim | `--ui-scrim` | `rgba(15, 12, 8, 0.56)` |
| Shadows | `--ui-shadow-card` / `--ui-shadow-control` | `0 1px 2px rgba(0, 0, 0, 0.35)` |
| Shadows | `--ui-shadow-popover` | `0 8px 20px -4px rgba(0, 0, 0, 0.45), 0 1px 3px rgba(0, 0, 0, 0.30)` |
| Shadows | `--ui-shadow-modal` | `0 28px 64px -10px rgba(0, 0, 0, 0.65), 0 6px 16px rgba(0, 0, 0, 0.40)` |

## 3. Nine Calibrated Pastel Server Tag Mappings

All server groups, environment tags, and sidebar icon tiles MUST pull from these 9 dual-theme pastel pairs (each calibrated for >= 4.5:1 WCAG AA contrast in both themes):

| TagColor Enum | Default Server Category | Light BG | Light FG | Dark BG | Dark FG |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Rose` | `prod` | `#f6e2e2` | `#8a3a3a` | `#432b2b` | `#efaaa8` |
| `Butter` | `staging` | `#f6eccb` | `#745410` | `#3d3720` | `#e5cf85` |
| `Sage` | `homelab` | `#e4efe2` | `#35653a` | `#2c3a2c` | `#a9d3a3` |
| `Sky` | `edge` | `#e1ecf5` | `#2f5d86` | `#283643` | `#9cc4e6` |
| `Lilac` | `bastion` | `#ece6f4` | `#5d4687` | `#352f43` | `#c5b3ea` |
| `Teal` | `db` | `#dcefee` | `#25666a` | `#243a3a` | `#8fd0d0` |
| `Sand` | `local` | `#f1ebe0` | `#6b5a3a` | `#3a352b` | `#dcc9a0` |
| `Peach` | `tunnel` | `#fae5d8` | `#94461f` | `#43302a` | `#f2b394` |
| `Gray` | `other` | `#eceae6` | `#5d5850` | `#34322f` | `#bdb7ad` |

## 4. Warm Terminal ANSI 16-Color Palette

The terminal canvas preserves warm paper/espresso cohesion while maintaining >= 4.5:1 readability on ANSI text and >= 7:1 on primary foreground/background.

| Slot | Role | Light Canvas (`#fbfaf8`) | Dark Canvas (`#1c1b19`) |
| :--- | :--- | :--- | :--- |
| Background | Terminal BG | `#fbfaf8` | `#1c1b19` |
| Foreground | Terminal FG | `#2b2926` | `#eeeae3` |
| Cursor | Caret Fill | `#cf4529` | `#f0785d` |
| Selection | Selection Fill | `rgba(226, 87, 58, 0.18)` | `rgba(240, 120, 93, 0.24)` |
| ANSI 0 | Black | `#2b2926` | `#2a2927` |
| ANSI 1 | Red | `#b3382c` | `#e87a6b` |
| ANSI 2 | Green | `#2c7a4b` | `#7bc490` |
| ANSI 3 | Yellow | `#8a6408` | `#e2bd5a` |
| ANSI 4 | Blue | `#2b5e8c` | `#7fb1de` |
| ANSI 5 | Magenta | `#6d458f` | `#c5a3e6` |
| ANSI 6 | Cyan | `#1f6e70` | `#74c2c2` |
| ANSI 7 | White | `#6e685e` | `#d5cfc5` |
| ANSI 8 | Bright Black | `#625c53` | `#6f6960` |
| ANSI 9 | Bright Red | `#cf4529` | `#f29587` |
| ANSI 10 | Bright Green | `#368a56` | `#95d6a7` |
| ANSI 11 | Bright Yellow | `#9e730a` | `#edd07c` |
| ANSI 12 | Bright Blue | `#3770a3` | `#9cc4e6` |
| ANSI 13 | Bright Magenta | `#8257a6` | `#d4baf0` |
| ANSI 14 | Bright Cyan | `#288285` | `#8fd6d6` |
| ANSI 15 | Bright White | `#2b2926` | `#f7f4ee` |

## 5. Platform Window Chrome Layout

- **macOS (Primary)**: Single-row `44px` integrated titlebar on `--ui-bg-chrome` with a `78px` leading safe inset for native macOS traffic lights (`NSWindowStyleMaskFullSizeContentView`). Zero logo badges or version text spam in the titlebar; compact tabs/actions sit cleanly alongside the quick-connect trigger (`Cmd+K`), theme switch, `ZH/EN` toggle, and live RSS memory pill.
- **Windows 11**: Single-row `48px` frameless titlebar on `--ui-bg-chrome` with custom minimize/maximize/close caption buttons (`46px` wide each) on the trailing edge and identical action layout.

## 6. Named Invariants & Style Drift Guardrails

1. **Warm-Temperature Purity Rule**: Every neutral surface, ink, border alpha (`rgba(70, 52, 28, ...)` light / `rgba(255, 240, 220, ...)` dark), and shadow tint MUST stay strictly warm. Never use cool slate (`#0f172a`, `#f8fafc`, `slate-*`) or pure `#000000`.
2. **Hover-Reveal Calm Rule**: Secondary row-level actions in the Host Vault, SFTP file tables, and Port Forward lists remain visually hidden until hover, focus, or selection.
3. **Calibrated Pastel Rule**: Server categories, tags, and sidebar icon tiles MUST draw exclusively from the 9 `TagColor` pairs above.
4. **Friendly Geometry Rule**: Controls stay at `9px`-`12px` radius; cards, popovers, and modals stay at `14px`-`20px` radius; pills stay `9999px`. Never use sharp `0px`-`4px` corners or neon glow effects.
5. **Contrast Floor**: All text pairs (UI chrome, pastel tags, terminal foreground/background) MUST maintain >= 4.5:1 WCAG AA contrast, verified by automated unit tests in `terratty-app` and `terratty-term`.
