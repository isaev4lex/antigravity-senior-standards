id: ui-preserve-proportions-qa
when: Creating, styling, or refactoring web UI, CSS, HTML templates, modals, forms, headers, or mobile/desktop responsive layouts
concepts: ui_viewport_hig, dashboard_ia
tools: [write_file, edit_file]
paths: [".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue", ".svelte"]
code: ["@media", "grid-template-columns", "font-family"]
pinned: false
checked_by: visual_qa_verifier,file_policy
---
VISUAL PRESERVATION, VIEWPORT PROPORTION & ANTI-BLINDNESS QA PROTOCOL: (1) PRESERVE VISUAL IDENTITY ON REFACTORS: Capture baseline screenshots and computed typography before editing; never strip webfonts, inject full logged-in search navbars onto minimal auth/checkout pages, or overwrite copy unasked; (2) DESKTOP PROPORTIONS & ADAPTIVE CONTROLS: Center 3-zone headers via CSS Grid (`1fr auto 1fr`), size multi-column workspaces to `~880-1120px` on desktop (`100%` stacked `<768px`, never crushed `<=600px` strips or right-shoved solo buttons), use `+ Add` structured list editors (`Esc`/`Cancel` exit) and custom popovers (zero raw list `<textarea>`, zero native `<select>`), scroll segmented pill tracks horizontally (`flex-wrap: nowrap`), and gate `"Install app"` banners to mobile touch devices only; (3) DUAL-VIEWPORT PIXEL QA: Run `audit_dom_geometry.js` (`19` metrics `=== 0`) and open BOTH `1440px` and `390px` PNGs via `read_file`.
