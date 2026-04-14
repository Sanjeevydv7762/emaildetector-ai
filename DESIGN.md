# Design Brief

**Purpose:** Professional AI-driven cybersecurity threat detector. Users analyze emails for phishing, spam, and malicious content via threat scoring, sender authentication checks, and link safety analysis.

**Visual Tone:** Security-focused, technical authority. Dark-mode-only. High contrast, clear information hierarchy. Confidence through precision, not decoration.

| Palette | Light | Dark |
|---------|-------|------|
| Background | `0.99 0 0` | `0.12 0.01 258` (deep slate) |
| Foreground | `0.15 0 0` | `0.94 0.02 256` (near-white) |
| Primary (Authority) | `0.32 0.08 258` | `0.68 0.18 204` (cyan) |
| Success (Safe) | `0.70 0.20 142` | `0.70 0.20 142` (green) |
| Warning (Suspicious) | `0.72 0.16 89` | `0.72 0.16 89` (amber) |
| Alert (Phishing) | `0.58 0.28 25` | `0.65 0.28 25` (red) |
| Accent (Interactive) | `0.68 0.18 204` | `0.78 0.22 204` (bright cyan) |
| Muted | `0.25 0.02 258` | `0.25 0.02 258` (slate-grey) |

**Typography:** Space Grotesk (display, geometric boldness), Inter (body, readable precision), JetBrainsMono (code/detail).

**Shape Language:** `0.625rem` border-radius on cards, `0` on large surfaces, 1px borders for separation, no decorative shadows except `elevated` for lifted components.

**Zones:** Header (shield logo, input, controls), Main Content (threat score, auth signals, links list), Sidebar (20-scan history timeline), Footer (footer-minimal). Header/sidebar use `--sidebar-*` tokens, main content on `--background`. Card borders: `1px border-border`.

**Components:** Threat-level cards (left border accent: safe=green, warning=amber, alert=red), link badges (monospace, color-coded), scan history as compact timeline, score dial animated on load.

**Motion:** `transition-smooth` (0.3s cubic-bezier) on interactive elements. Pulse animation on threat badge. Slide-in on new scan results.

**Constraints:** No Caffeine branding. No decorative elements. Shield icon only visual metaphor. Accessibility: WCAG AA+, high contrast text, no color-only information encoding.

**Differentiation:** Threat-level color coding (chart tokens) as primary UI language. Auth signals as checkmark grid. Malicious links as monospace badge list. Scan history as vertical timeline on sidebar.
