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

1. **Zero IDOR, Object-Level Escape & Predictable Capability/Attribution Tokens (OWASP A01/A04):**
   - Mutating any ID, UUID, slug, cursor, or foreign key in URL params, JSON bodies, GraphQL/RPC args, or WebSocket frames must **never** read or modify another user's profile, messages, files, settings, or transactions.
   - Always bind queries directly to the server-verified session/principal (`WHERE id = $1 AND owner_id = $auth_uid`) or enforce an unbypassable capability membrane (`Object.freeze`) at the lowest runtime layer.
   - **Opaque CSPRNG Capability Tokens Only:** Never use public, sequential, or enumerable entity identifiers (`username`, `handle`, `email`, `slug`, integer `id`, or unkeyed hashes) as referral, affiliate, invite, unlisted-share, voucher, claim, or magic/reset tokens - doing so allows uninvited strangers to hijack organic attribution using any scraped public handle, rivals to exhaust per-user daily caps or frame accounts with fraudulent signups, shared links to dox internal identities, and handle renames to break or squat old links. Issue rotatable `>= 96-128`-bit CSPRNG tokens (`secrets.token_urlsafe(16)` / `crypto.randomBytes(16)`) in a dedicated `UNIQUE` column with zero raw-identifier lookup fallback.
2. **Zero Client-Side Secrets (OWASP A02):**
   - Verify zero API keys, private tokens, webhook secrets, signing keys, or internal credentials exist in HTML, JS/TS bundles, mobile assets, `NEXT_PUBLIC_*`/`VITE_*` env vars, error stack traces, or git commits.
3. **Human-Friendly Anti-Bot Rate Limiting & Machine-to-Machine `/webhook*` Ingress Carve-Outs (OWASP A04/A07):**
   - Enforce server-side rate limiting on login, signup, OTP/magic-link, password reset, search/enumeration, uploads, and paid/expensive operations.
   - **Design for real humans:** combine IP + normalized account keys, sliding windows / token buckets with burst headroom for legitimate retries/page reloads, clear `Retry-After` feedback, and progressive backoff so bots are stopped cold while genuine users are never locked out by normal behavior.
   - **Carve out authenticated machine-to-machine `/webhook*` ingress:** exempt signed provider callbacks from human session CSRF middleware and shared per-IP brute-force lockouts (authenticating strictly via constant-time HMAC/asymmetric signatures over raw request bytes + replay windows), and bind **both** slashless (`/webhooks/provider`) and trailing-slash (`/webhooks/provider/`) POST routes directly without `301`/`308` redirects that drop POST bodies or corrupt raw-byte signatures.
4. **Zero Injection Across Every Interpreter (OWASP A03):**
   - SQL / NoSQL: 100% parameterized queries / strict ORM bindings; strip `$where`/`$gt` operator objects from untrusted JSON inputs.
   - Shell / OS: pass argument arrays (`shell=False`), never string-interpolated shell commands.
   - DOM / Templates: auto-escaped templates or `createElement` + `textContent` + strict `http:`/`https:` URL scheme allowlists; zero raw `innerHTML` on untrusted strings.
5. **Airtight Row-Level Security (RLS) & Schema Integrity:**
   - Every tenant/user table with RLS must explicitly enable RLS (`FORCE ROW LEVEL SECURITY` where applicable) and define tight `USING (...)` AND `WITH CHECK (...)` predicates across `SELECT`, `INSERT`, `UPDATE`, and `DELETE` - zero `USING (true)` write leaks or unauthenticated anon exposure.
6. **Concurrency, Replay, Financial/Counter Atomicity & Fee-Bearer Wire-Amount State Matrix:**
   - Wrap balance, quota, inventory, and like/vote/claim mutations inside database transactions with `SELECT ... FOR UPDATE`, atomic conditional `UPDATE ... WHERE balance >= cost`, and unique idempotency constraints so parallel double-clicks, webhook retries, or concurrent race requests never double-spend, double-credit, or inflate counters.
   - **Verify official external vendor wire schemas across every fee-bearer branch (never sign off on self-mocked `gross == total` happy paths):**
     - **Payer-borne network/processing fees (`paid_total > invoice_gross`):** accept over-gross totals without false mismatch rejections and credit **only** principal `invoice_gross` to user balances/entitlements (never crediting pass-through network fees).
     - **Merchant-borne fees (`net_settled < invoice_gross` while `paid_total >= invoice_gross`):** distinguish gross customer payment from net merchant settlement via official vendor fields, recording fee deductions explicitly rather than misclassifying `net_settled < invoice_gross` as customer underpayment.
     - **Partial underpayment (`paid_total < required_gross`):** transition deterministically to an explicit `underpaid` / manual-review hold state with zero premature entitlement grant and zero false fee-drift alarms.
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
5. **External vendor wire & fee-bearer webhook matrix (whenever payment/billing/callback code is touched)** -> official vendor schema payloads verified across `paid_total > invoice_gross` (credits principal only), `net_settled < invoice_gross` (merchant fee accounted), `paid_total < required_gross` (deterministic underpaid hold without false fee-drift alarm), duplicate replay (`0` double-credits), invalid raw-byte signature (`401`/`403`), and both slashless + trailing-slash `/webhook*` POST routes (`0` `301`/`308` body drops or human IP/CSRF lockouts).
6. **Capability & attribution token unguessability (whenever referral/invite/share/claim/reset links exist)** -> raw public `@username`, email, slug, sequential ID, and rotated-out token attempts are deterministically rejected (`0` attribution, `0` bonus/cap consumption).
