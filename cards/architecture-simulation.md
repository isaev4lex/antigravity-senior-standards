id: architecture-simulation
when: Designing or changing concurrency and locking, DB transactions, file or media ingestion, queues, or schema migrations
concepts: architecture, concurrency_locks, media_parity
tools: [write_file, edit_file]
paths: []
code: ["transaction.atomic", "select_for_update"]
pinned: false
checked_by: ast_security_scanner,file_policy
---
PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL: Before editing, stress-test two boundaries from first principles: (1) Full input, ecosystem & capability equivalence class: empty/min/max cardinalities, Unicode/encoding/RTL inputs, malformed/corrupt payloads, and every native format/codec real user OS and mobile/desktop ecosystems produce (sniffing container magic bytes and bridging runtime/browser decode capability gaps via normalization + explicit human error recovery rather than trusting filename extensions or narrow format guess-lists); (2) Concurrent multi-actor execution: simulate simultaneous writers/triggers under atomic DB/CAS leases and idempotent in-flight guards, ensuring background updates never hijack focus/scroll and closing a view never destroys user state.
