id: release-readiness-audit
when: Preparing a product or website for release, launch, or production sign-off, or the user rejects a premature "done / verified / release-ready" claim
concepts: release_readiness, defensive_appsec
tools: []
paths: []
code: []
pinned: false
checked_by: evidence_coverage_policy,stop_gate
---
RELEASE-READINESS COVERAGE PROTOCOL: (1) MISSION PERSISTS: a release request stays the goal across later sub-requests (perf, a bug) - every "done" is judged against the full release scope, never against only the latest message; (2) BUILD A COVERAGE LEDGER FIRST: enumerate every route from the URL config x every role x viewports (`1440` + `390`, plus `768` for release sign-off) into a file, and mark each cell PASS/FAIL with evidence; (3) PER-ROUTE PASS = page opens within budget (measure TTFB + LCP per route), every interactive control hovered and clicked with `document.elementFromPoint()` proving no tooltip/overlay/native media bar covers siblings, zero element overflow or clipping, search/filters behave like a polished reference product; (4) SECURITY: run the `/security-review` OWASP Top 10 pass (authz/IDOR per object, CSRF, XSS sinks, rate limits, headers, secrets) and fix findings; (5) REPORT IN INDUCTIVE ORDER: present the verified coverage ledger and metrics FIRST, and place a `"ready"` conclusion strictly as the final closing line solely at 100% PASS (otherwise list the open FAIL cells first). Large ledgers fan out to parallel same-model workers by route group.
