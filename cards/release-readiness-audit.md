id: release-readiness-audit
when: Preparing a product or website for release, launch, or production sign-off, or the user rejects a premature "done / verified / release-ready" claim
concepts: release_readiness, defensive_appsec
tools: []
paths: []
code: []
pinned: false
checked_by: evidence_coverage_policy,stop_gate
---
RELEASE-READINESS COVERAGE PROTOCOL: (1) MISSION PERSISTS: a release request stays the goal across later sub-requests (perf, a bug) - every "done" is judged against the full release scope, never against only the latest message; (2) BUILD A STATEFUL COVERAGE LEDGER FIRST: enumerate every route from the URL config x every role x viewports (`390` + `768` + `1440`) x **live runtime states** (idle vs active/expanded floating call/player/timer islands, sticky-header scroll `0` vs scrolled, real `.heic`/`.heif`/`.mov`/`.jpg` + corrupt-file upload/crop/publish flows, form validation/error recovery) into a file, and mark each cell PASS/FAIL with evidence; (3) PER-ROUTE STATEFUL PASS = page opens within budget (TTFB + LCP), `26`-metric `audit_dom_geometry.js` passes (`brokenMediaCount === 0`, `fixedOverlayOcclusionCount === 0`, `openTransientOverlayCount === 0`), `document.elementFromPoint()` proves no sticky navbar, floating call/media pill, or expanded popover overlaps `<` Back buttons, avatars, or sibling controls, active sessions lock duplicate start buttons, and `.heic`/`.mov` previews transcode cleanly with `onerror` human toasts (never raw HEIC `blob:` in `<img>`); (4) SECURITY: run the `/security-review` OWASP Top 10 pass (authz/IDOR per object, CSRF, XSS sinks, magic-byte upload validation, rate limits, headers, secrets) and fix findings; (5) REPORT IN INDUCTIVE ORDER: present the verified coverage ledger and metrics FIRST, and place a `"ready"` conclusion strictly as the final closing line solely at 100% PASS (otherwise list open FAIL cells first). Fan out large ledgers to parallel `Model="inherit"` workers + Wave-2 critics.
