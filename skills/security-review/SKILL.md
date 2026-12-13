---
name: security-review
description: >-
  Comprehensive adversarial /security-review and resilience-testing runbook covering OWASP Top 10
  and beyond: zero IDOR, zero client-side API keys, human-friendly anti-bot rate limiting, SQL/NoSQL/command
  injection, airtight RLS policies, race conditions, SSRF, capability membranes, and boundary resilience verification.
  Activate after completing any feature or whenever security/backend/auth/payment/API code is touched.
---

# Universal Adversarial Security Review & Resilience Testing (`/security-review`)

Run this adversarial audit before shipping any feature, API endpoint, auth flow, database schema/RLS policy, financial/quota mutation, file handler, extension, or daemon.

## 1. Ten Non-Negotiable Security Invariants

1. **Zero IDOR / Object-Level Escape (OWASP A01):**
   - Mutating any ID, UUID, slug, cursor, or foreign key in URL params, JSON bodies, GraphQL/RPC args, or WebSocket frames must **never** read or modify another user's profile, messages, files, settings, or transactions.
   - Always bind queries directly to the server-verified session/principal (`WHERE id = $1 AND owner_id = $auth_uid`) or enforce an unbypassable capability membrane (`Object.freeze`) at the lowest runtime layer.
2. **Zero Client-Side Secrets (OWASP A02):**
   - Verify zero API keys, private tokens, webhook secrets, signing keys, or internal credentials exist in HTML, JS/TS bundles, mobile assets, `NEXT_PUBLIC_*`/`VITE_*` env vars, error stack traces, or git commits.
3. **Human-Friendly Anti-Bot Rate Limiting (OWASP A04/A07):**
   - Enforce server-side rate limiting on login, signup, OTP/magic-link, password reset, search/enumeration, uploads, and paid/expensive operations.
   - **Design for real humans:** combine IP + normalized account keys, sliding windows / token buckets with burst headroom for legitimate retries/page reloads, clear `Retry-After` feedback, and progressive backoff so bots are stopped cold while genuine users are never locked out by normal behavior.
4. **Zero Injection Across Every Interpreter (OWASP A03):**
   - SQL / NoSQL: 100% parameterized queries / strict ORM bindings; strip `$where`/`$gt` operator objects from untrusted JSON inputs.
   - Shell / OS: pass argument arrays (`shell=False`), never string-interpolated shell commands.
   - DOM / Templates: auto-escaped templates or `createElement` + `textContent` + strict `http:`/`https:` URL scheme allowlists; zero raw `innerHTML` on untrusted strings.
5. **Airtight Row-Level Security (RLS) & Schema Integrity:**
   - Every tenant/user table with RLS must explicitly enable RLS (`FORCE ROW LEVEL SECURITY` where applicable) and define tight `USING (...)` AND `WITH CHECK (...)` predicates across `SELECT`, `INSERT`, `UPDATE`, and `DELETE` - zero `USING (true)` write leaks or unauthenticated anon exposure.
6. **Concurrency, Replay & Financial/Counter Atomicity:**
   - Wrap balance, quota, inventory, and like/vote/claim mutations inside database transactions with `SELECT ... FOR UPDATE`, atomic conditional `UPDATE ... WHERE balance >= cost`, and unique idempotency constraints so parallel double-clicks or concurrent race requests never double-spend or inflate counters.
7. **Prototype Pollution, Deserialization & Input Bounds (OWASP A08):**
   - Enforce max body size, max array length, max JSON nesting depth, strict schema types, and strip `__proto__`, `constructor`, and `prototype`.
8. **Filesystem, Upload & Archive Safety:**
   - Resolve `realpath`, reject symlinks (`lstat`), enforce strict base-directory containment, verify file magic bytes (never trust `Content-Type` or filename alone), and generate random storage keys.
9. **SSRF & Local IPC Hardening (OWASP A10):**
   - Block `file:`, `gopher:`, `javascript:`, loopback/RFC1918, and cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`) including DNS-rebinding/redirect re-checks.
   - Local IPC uses `0600` Unix sockets inside `0700` directories verified via OS kernel peer credentials + constant-time token comparison (`hmac.compare_digest`), never open TCP debug ports.
10. **Self-Healing Runtime Resilience & 3-State Cryptographic/Health Verifiers:**
    - Every external call, DB query, worker, or socket has bounded timeouts, clean teardown, automatic crash/disconnect recovery, and real capability health checks.
    - Every certificate/X.509/JWT/attestation/quarantine verifier uses explicit **3-state verdicts** (`VERIFIED_OK`, `VERIFIED_BAD`, `INCONCLUSIVE` - never swallowing exceptions or `0`-row empty probes into `OK`!), validates physical key presence + full chain + trusted root + `not_before`/`not_after` expiry on every link + all `REVOKED`/`SUSPENDED` statuses, scopes lockouts conjunctively (`AND`, never `OR` across shared image names), and self-recovers across in-place/external rotations.

## 2. Mandatory Negative Resilience Test Pass

After finishing any feature, execute automated tests verifying:
1. **Cross-user IDOR attempt** (User A requests/mutates User B's ID -> deterministic `403`/`404`, zero side effects).
2. **Malformed / injection / oversized / prototype-pollution boundary inputs** -> clean validation rejection, zero `500` crash.
3. **Concurrent race requests** on state/counter/balance transitions -> exact atomic invariant preserved.
4. **Rate-limit verification** -> normal human burst succeeds; automated brute-force burst triggers clean rate limit.
