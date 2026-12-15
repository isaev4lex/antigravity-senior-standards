id: recurring-failure-ssot
when: User reports a recurring bug, repeated regression, or error happening 2-3+ times after an earlier fix
concepts: recurring_bug, causal_bug, concurrency_locks
tools: []
paths: []
code: []
pinned: false
checked_by: stop_gate
---
RECURRING-FAILURE ARCHITECTURAL ESCALATION: (1) NEVER answer from memory claiming an earlier patch solved everything, and omit placating openers; (2) Enumerate 100% of writers, allocators, background workers, recovery paths, TOCTOU locks (`select_for_update` / CAS), and UI availability indicators touching the shared resource across backend + frontend; (3) Report every unpatched sibling path honestly and unify all callers behind ONE locked Single Source of Truth (SSOT).
