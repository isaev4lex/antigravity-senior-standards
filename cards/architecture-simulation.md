id: architecture-simulation
when: Designing or changing concurrency and locking, DB transactions, external payment/webhook/settlement integrations, file or media ingestion, queues, or schema migrations
concepts: architecture, concurrency_locks, media_parity, vendor_wire_state
tools: [write_file, edit_file]
paths: ["webhook", "payment", "billing", "payout", "settlement"]
code: ["transaction.atomic", "select_for_update"]
pinned: false
checked_by: ast_security_scanner,file_policy
---
PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL: Before editing, stress-test three boundaries from first principles: (1) Full input, ecosystem & capability equivalence class: empty/min/max cardinalities, Unicode/encoding/RTL inputs, malformed/corrupt payloads, and every native format/codec real user OS and mobile/desktop ecosystems produce (sniffing container magic bytes and bridging runtime/browser decode capability gaps via normalization + explicit human error recovery rather than trusting filename extensions or narrow format guess-lists); (2) Concurrent multi-actor execution: simulate simultaneous writers/triggers under atomic DB/CAS leases and idempotent in-flight guards, ensuring background updates never hijack focus/scroll and closing a view never destroys user state; (3) External vendor wire & fee-bearer settlement matrix: model official vendor wire schemas and every fee-bearer branch (`payer-borne total > gross` crediting principal only, `merchant-borne net < gross`, `partial underpayment total < gross` routed to underpaid/manual-review state without false fee-drift alarms, and replay/out-of-order idempotency), verify HMAC/signatures over exact raw request bytes before JSON/form parsing, and bind both slashless and trailing-slash `/webhook*` POST routes without `301`/`308` body drops while exempting machine-to-machine webhooks from human IP/CSRF lockouts.
