id: architecture-simulation
when: Designing or changing concurrency and locking, DB transactions, file or media ingestion, queues, or schema migrations
concepts: architecture, concurrency_locks, media_parity
tools: [write_file, edit_file]
paths: []
code: ["transaction.atomic", "select_for_update"]
pinned: false
checked_by: ast_security_scanner,file_policy
---
PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL: Before editing, stress-test two boundaries: (1) Input and format parity: empty, Unicode, and RTL input, and every format the host platform produces (`.heic`, `.avif`, UTF-8 sniffing) instead of narrow extension guess-lists; (2) Two actors at once: simulate concurrent writers under atomic DB/CAS leases, and make sure UI updates never hijack focus or scroll and closing a view never destroys user state.
