---
name: production-engineering
description: >-
  Proactive Principal-level production lifecycle planning with strict surgical scope. Activate on
  background daemons, automated sync/rollout pipelines, storage/DB migrations, or infrastructure
  features where concurrency, data safety, and cleanup lifecycles apply.
---

# Proportional End-to-End Production Lifecycle Protocol

Match engineering depth **strictly to the touched subsystem** so tasks finish fast (`15-30m` max, never 2-hour monolith crawls) with zero follow-up fixes:

- **Targeted UI / API / Parser / Bug Fix:** Keep *file* scope surgical (`1-4` touched files of that subsystem, never unrelated test suites), while making **conceptual coverage 100% complete across the entire equivalence class**: never fix just 1 file extension (`.heic`), 1 caller, or 1 symptom when sibling formats/callers/flows in that same module share the same narrow assumption. Verify host/OS parity (e.g. macOS `/usr/bin/sips`, UTF-8 content sniffing, concurrent human+agent focus/state preservation) and fix the whole class in one pass.
- **New Daemon / Sync Pipeline / Rollout / Storage Feature:** Expand into the full production lifecycle for *that* subsystem and publish concise `update_steps` in the user's conversation language:

1. **Inspect Live Ground Truth First:**
   - Check any working manual specimen or live container/DB state *first* to extract exact working parameters.
2. **Read the Touched Subsystem Cleanly:**
   - Read modular files (`<= 1,600` lines) whole; on giant legacy files (`> 1,600` lines), list `class`/`def` line numbers via `ast`/`awk` and read 100% of the relevant functions/classes via `StartLine`/`EndLine` without dumping 10,000 lines of unrelated code into context.
3. **Core Mechanism + Work-Conserving Multi-Exit Dynamic Scheduling ($W > 1$), Optimistic Leases & Anti-Ban Pacing:**
   - **NEVER Hardcode Arbitrary Multi-Hour Cooldowns (`interval_hours = 12`) OR Artificial `W = 1` Single-IP Bottlenecks:** On continuous monitors, scrapers, or sync workers, fixed multi-hour per-item timers leave smaller queues dead-idle (`150 items * 1m = 2.5h work + 9.5h idle`), AND using `1` exit IP with reactive post-ban rotation leaves rate-limited queues stuck at `15h+` while burning IP reputation! Schedule **work-conservingly across all available capacity $W$**: claim the stalest active record immediately (`ORDER BY last_checked_at ASC NULLS FIRST`), distribute requests **proactively** across all available SOCKS5/proxy/VPN exits $W$ on the tunnel/host (reusing proven sibling-service pool patterns, per-exit `last_used_at` + safe per-IP delay + randomized human jitter + pre-ban circuit breaker), and apply only a short per-target safety floor (`2-5m`) so queues run 24/7 with **0% dead idle sleep** and dynamically derived cycle time $T_{\text{cycle}} \approx \max(N_{\text{active}} \cdot \Delta t_{\text{per\_ip}} / W, T_{\text{floor}})$ on Pass 1 (never leave an `"if we wire pool X"` teaser or stall asking `"Should I wire it?"`).
   - **Transaction-Free External I/O:** Never hold DB transactions (`SELECT ... FOR UPDATE`) open across network/disk I/O: claim work via atomic `UPDATE ... WHERE (lease IS NULL OR lease < expired)` and write results with CAS fencing (`WHERE id = X AND lease = token`) so hung workers never clobber fresher state.
   - **Quarantine Dead/Invalid Inputs Out of the Active Ring:** Classify external checks into 3 states (`ALIVE / DEAD / UNKNOWN`): transient `5xx`/`429`/timeouts increment consecutive failures up to `error_threshold` without flipping valid entities to `DEAD`, while empty/missing-URL/permanently-`DEAD` records are excluded from the active polling ring (with explicit human-readable failure reasons) so broken rows never waste anti-ban quota. Enforce per-account proxy/UA/session-jar isolation and strip query tokens from logged redirect URLs.
   - **Automated Guard, Verifier Completeness & 3-State Hysteresis (Zero False Positives + Zero Misses):**
     - *3-State Verdict Hysteresis (`VERIFIED_OK` vs `VERIFIED_BAD` vs `INCONCLUSIVE`):* Never map swallowed timeouts, unreachable nodes, or `0`-row/empty probes to `""`/`True`! Require `VERIFIED_BAD` to lock, require `VERIFIED_OK` (with physical non-empty artifact) to unlock/admit/cache-positive, and keep `INCONCLUSIVE` as hold-current-state with bounded retry backoff (never infinite 24/7 boot-stop canary loops).
     - *100% Verifier Predicate Completeness (`Not in CRL != Valid`):* Verify physical non-empty key/config presence (never `if part and ...` skipping empty configs), full chain continuity + genuine production/hardware root (reject software/debug/self-signed roots), `not_before <= now + skew <= not_after` across EVERY chain link (expired certs are omitted from CRLs; forbid `not_after=0` cache wildcards), all non-valid statuses (`REVOKED`, `SUSPENDED`, `HOLD`, `EXPIRED`), runtime preconditions, and live end-to-end oracle override.
     - *Conjunctive Scoping, Keep-Data Provenance & All-Channel Self-Recovery:* Scope locks by exact `(host/version AND artifact_digest)` (never `OR` across shared image names onto already-upgraded hosts); pass monotonic pre-upgrade watermarks (`prev_max_id` / cutoff) so keep-data SQLite/log history never poisons new builds; detect recovery across panel updates, external vendor CLI scripts, AND in-place host file rotations (`stat mtime`/digest).
     - *Mandatory Adversarial Audit & 6-Case FP/FN Matrix:* Invoke `principal-auditor` (`Model="inherit"`) on modified guard modules and test expired-not-in-CRL, suspended/untrusted/empty-config, post-update timeout/0-cert stays locked, keep-data upgrade clean, rolling-upgrade isolation, and in-place rotation recovery.
   - Ship broker/socket timeout guards (`socket_timeout` > poll interval like `1s` `BRPOP`, `<` worker timeout) or startup checks inside the reusable module itself rather than only in example `settings.py`.
4. **Human-Autonomous Day-2 Control Plane, Boundary-Matched Auth & Synced Docs:**
   - Every daemon, scheduler, monitor, or worker pipeline MUST be 100% operable by a human without AI assistance, `docker exec`, or raw DB mutations: expose clean, idempotent HTTP/CLI/UI controls for full task/job inventory (`list` + active/stopped counts), single & bulk `stop`/`pause` (cleanly freezing downstream queues), `start`/`resume`, and `health`/`status`.
   - Enforce strict auth/RLS on public or multi-tenant boundaries, and never invent unrequested `X-API-Key` hurdles on private localhost/internal-LAN operator tools. Sync canonical project docs (`README.md`, `docs/*`, internal wiki) in the same turn with runnable, zero-placeholder copy-paste `curl`/CLI commands.
5. **Zero-Data-Loss Upgrade & State Continuity:**
   - Preserve existing user data, credentials, active sessions, and in-flight work across upgrades/restarts.
6. **Lifecycle Closure: Cleanup & Deprecation Lock:**
   - Prune unreferenced obsolete artifacts once the new version is healthy, block new instances on deprecated versions, keep temp `venv`/test DBs in scratchpad, and remove any stray artifacts (`db.sqlite3`, temp probes) before finishing.
7. **Targeted Resilience Tests, Deploy & Live Check (Evidence First, Verdict Last):**
   - Run **targeted** unit/concurrency/security tests for the modified modules only (never unscoped full-monolith suites), deploy, verify live health, report verified metrics + self-service operator commands FIRST, and place any `"all checks green"` verdict strictly at the very end.
