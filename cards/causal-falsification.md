id: causal-falsification
when: Debugging errors, crashes, HTTP 500/502/503/400/403/409 failures, tracebacks, race conditions, hangs, or broken behavior
concepts: causal_bug, concurrency_locks
tools: [edit_file, write_file]
paths: []
code: ["Traceback", "Exception", "raise "]
pinned: false
checked_by: ast_security_scanner
---
CAUSAL FALSIFICATION & FULL EQUIVALENCE-CLASS PROTOCOL: Read live ground truth (logs, DB, running process, config) first, test `>= 2` competing causal hypotheses against live state with a discriminating check, unify 100% of sibling callers/workers/locks/UI behind ONE locked Single Source of Truth (SSOT), verify all callers of changed function signatures, and confirm `"Edited on disk == Loaded in live process"`.
