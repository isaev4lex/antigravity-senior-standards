id: ui-preserve-proportions-qa
when: Creating, styling, or refactoring web UI, CSS, HTML templates, modals, forms, headers, or mobile/desktop responsive layouts
concepts: ui_viewport_hig, dashboard_ia
tools: [write_file, edit_file]
paths: [".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue", ".svelte"]
code: ["@media", "grid-template-columns", "font-family"]
pinned: false
checked_by: visual_qa_verifier,file_policy
---
VISUAL PRESERVATION, FORM PSYCHOLOGY & ANTI-BLINDNESS QA PROTOCOL: (1) PRESERVE VISUAL IDENTITY & DESIGN TOKENS: Capture baseline screenshots and computed typography before editing; preserve project column tokens, flat/palette rules (zero unapproved gradients/muddy browns/nested cards-in-cards), webfonts, and minimal auth/checkout chrome, and never duplicate balances/statuses or policy paragraphs on one page; (2) WORKSPACE VS. FORM-COLUMN PSYCHOLOGY: Size multi-pane dashboards/tables to `~880-1152px` on desktop, **but keep forms, settings, and profile editors in a centered `~540-640px` column** - NEVER stretch single-line inputs/comboboxes across `> 660px` (`oversizedFormControlCount === 0`), NEVER stretch short numeric/price/rate/date/code fields past `240-330px` (match field width to value length!), NEVER stretch desktop action buttons into `> 420px` bricks (`oversizedActionButtonCount === 0`; use compact `120-180px` CTAs / right-aligned `Cancel + Save` pairs on desktop, full-width halves only on `< 640px` phones and dialogs), and keep label hints inline next to label titles (`<= 180px` gap, never flung to the far right edge via `space-between`; `divorcedLabelHintCount === 0`); (3) ADAPTIVE CONTROLS & DUAL-VIEWPORT PIXEL QA: Use `+ Add` structured lists and custom popovers (zero raw list `<textarea>`, zero native `<select>`), nowrap pill tracks, mobile-only install banners, run `audit_dom_geometry.js` (**all `22` metrics `=== 0`**) at `1440px` + `390px`, and critically inspect BOTH PNGs via `read_file`.
