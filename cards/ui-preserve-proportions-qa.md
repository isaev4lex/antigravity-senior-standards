id: ui-preserve-proportions-qa
when: Creating, styling, or refactoring web UI, CSS, HTML templates, dropdowns, submenus, popovers, modals, forms, headers, floating or sticky overlays, media or file upload previews, client-side/SPA/HTMX navigation, or mobile/desktop responsive layouts
concepts: ui_viewport_hig, dashboard_ia, media_parity
tools: [write_file, edit_file]
paths: [".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue", ".svelte"]
code: ["@media", "grid-template-columns", "font-family", "aria-expanded", "hx-boost", "popover", "pushState"]
pinned: false
checked_by: visual_qa_verifier,file_policy
---
LAYOUT PHYSICS, PROPORTIONAL COLUMNS, SURFACE ISOLATION & ZERO-PASTE DUAL-VIEWPORT QA:
- **Identity & Column Proportions:** Preserve baseline typography/tokens/palette (zero unapproved gradients, nested cards, or duplicate status readouts). Size desktop workspaces to `~880-1152px`, **center single-column forms/settings at `~540-640px`** (inputs `<= 660px`, scalar fields `<= 240-330px`, desktop CTAs `120-220px` / max `420px`, inline hints `<= 180px`, `+ Add` lists, custom popovers with `nativeSelectCount === 0`).
- **Width-Compression Volume Physics (`1440px -> 390px`, `~3.7x` narrower => `2-4x` taller wrap):** Text-bearing cards, rows, pills, and controls MUST grow elastically (`height: auto`, `minmax(0, 1fr)` grid tracks, `min-width: 0` flex/grid children - NEVER fixed `height`/`max-height` on wrapping text). Reset custom multi-line `<button>`/control cards with `-webkit-appearance: none; appearance: none` so WebKit/iOS never locks them to a 1-line native widget box.
- **Surface Isolation, Scroll Chains & Overlays:** Use opaque isolated card surfaces (never translucent active fills exposing neighbor bleed), unbroken `display: flex; flex-direction: column; min-height: 0` scroll chains inside `max-height` modals/sheets + `body` scroll-lock + `viewport-fit=cover` & `env(safe-area-inset-bottom)`, and 1:1 live DOM `<->` CSS selector parity. Auto-close transient overlays on selection (suppress `:hover`/`:focus-within` reopen on SPA/HTMX/`pushState`), outside click, `Escape`, sibling open, and history nav; reserve sticky-chrome clearance; normalize OS/camera uploads via magic bytes + skeletons + `onerror` recovery.
- **Zero-Paste DOM QA & Full-Page Vision:** Walk states via `chrome_click`, run `chrome_eval(tabId=..., expressionFile='.../audit_dom_geometry.js')` (0 pasted JS tokens; all `26` metrics `=== 0`) at `1440px` + `390px`, and inspect below-the-fold mobile (`fullPage: true` or scrolled when `scrollHeight > innerHeight`) + desktop PNGs via `read_file`.
