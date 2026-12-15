id: architecture-simulation
when: Designing, implementing, refactoring, or migrating backend services, distributed queues, schemas, media pipelines, or full features
concepts: architecture, concurrency_locks, media_parity
tools: [write_file, edit_file]
paths: [".py", ".ts", ".go", ".rs"]
code: ["transaction.atomic", "select_for_update", "ALLOWED_"]
pinned: false
checked_by: ast_security_scanner,file_policy
---
PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL: Stress-test before editing across 5 boundaries: (1) Empty/Unicode/RTL & full host format parity (`.heic`/`.avif`/UTF-8 sniffing - zero narrow extension guess-lists); (2) 2-actor concurrency under atomic DB/CAS leases (zero UI focus/scroll hijacking; closing a view never destroys user state); (3) Bounded external I/O timeouts never held inside open DB transactions; (4) Strict OWASP object ownership; (5) Modular OOP (`<= 140L`/fn, `<= 650L`/file).
