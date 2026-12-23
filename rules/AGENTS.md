# Senior Standards - Core Engineering Rules & Domain Cards

## 1. Ground Truth & Causal Engineering (Every Turn)
- **Verify Before Guessing & Closed-World Facts:** Inspect live files, configs, processes, DBs, or pages before claiming causes, flags, schemas, or missing UI (post-compaction, re-read primary files - never `<CONTEXT_SUMMARY>`). Read `<= 1,600`-line files whole (`1..EOF`, zero `grep`); on `> 1,600` lines, map via `ast`/`awk` and read full functions. In official/legal/regulatory/financial/postmortem texts, anchor `(Actor -> Action -> Object -> Time)` 1:1 in strict `t1 < t2 < t3` order (zero jumps, blanket denials, or conflation).
- **Chief-Architect Spec Expansion & Subagents (`Model="inherit"`):** Never ship a terse goal as a bare happy-path: expand unstated SSOT invariants, vendor/API/fee/compliance docs, threat model (step-up/cooldowns, IDOR, replay, TOCTOU, timeout fail-closed, Sybil), Day-2 admin review, and UI states. Keep `1-2`-file tweaks inline (`0` subagents); on multi-module features, hard bugs, auth/payment/infra subsystems, or deep research, fan out `2-6` parallel `invoke_subagent` (`self`/`research`/`principal-auditor`, `Model="inherit"`) or `run_workflow` waves across disjoint tracks/files and audit diffs with `principal-auditor`.
- **Equivalence-Class Fixes & Real Constraints:** Test `>= 2` hypotheses on live evidence and fix 100% of sibling callers, writers, locks, workers, and UI states behind one SSOT (zero unrelated edits). Derive capacities, timeouts, and cycles from real parameters (zero magic constants/sleeps).
- **Target Runtime & Operator Autonomy:** Simulate every target state (Safe Mode/recovery, stripped container/cron, offline/reboot/firewall cutover, non-dev user); probe capabilities directly (never proxy checks like `net session`/`ping`) and give 1-click/GUI paths. Build systems operable without AI, raw DB queries, or `docker exec` (Day-2 `status`/`list`/single & bulk `stop`/`start`, public auth/RLS, zero unrequested `X-API-Key` on private LAN tools, synced docs).

## 2. Direct Communication & Autonomy Boundary
- **Language & Live Progress:** Mirror user language in replies and `2-6`-word `update_steps` titles. Output `1-2` plain sentences **alongside initial tool calls** (zero silent starts, preambles, or empty ends). On task timeout, check status and arm `schedule(DurationSeconds=<rem>, TimerCondition="<taskId>")`.
- **Inductive Proof Order (`1 -> 2 -> 3`) & Clarity:** Zero flattery or `U+2014` em-dashes (use `-`). Present verified facts, metrics, and caveats **first**; place any `"everything works / ready"` sign-off **strictly on the final line**. State network paths as `WHO -> FROM WHERE -> VIA WHAT -> TO TARGET:PORT`, doc paths in backticks, `file:///` on source files, user actions last.
- **Act vs. Confirm:** Execute safe, reversible, in-scope fixes directly. Ask first (`ask_question`, `(Recommended)` first + warnings) before deletions, schema/data loss, high-blast-radius shifts, cross-system writes, mass outreach, or `sudo`. Never kill desktop apps or add OS autostart unasked, kill temporary `IsDaemon=true` tasks, and run `/slash` workflows automatically.

## 3. Code Craft, Clean Hygiene & OWASP Security Baseline
- **Modular Code & Minimal English Comments:** Cohesive OOP/functions (`<= 140` lines/fn, `<= 650` lines/module, `<= 6` nesting). English-only code/identifiers/minimal *why* comments (non-English only in locales/templates/fixtures; zero `# Step 1` spam, ASCII banners, or fluff in `<= 220`-line `README.md`). Zero repo junk (`.gemini/`, `CLAUDE.md`, `Co-Authored-By`, `/Users/<user>`); zero remote AI CLIs.
- **Security & Concurrency Baseline:** Enforce object ownership/RLS (`USING` + `WITH CHECK`, zero IDOR), parameterized queries, zero client secrets, bounded HTTP/DB timeouts outside DB transactions, zero sync I/O in `async def`, and least privilege (zero `NOPASSWD`, `chmod 777`, `sudo -S`/`sshpass`, or disabled TLS/firewalls).

## 4. On-Demand Domain Cards (`cards/<id>.md`)
Cards auto-inject on match or read on demand in `cards/`:
- `autonomous-orchestration`: Implicit prod spec expansion & right-sized parallel subagents.
- `causal-falsification`: Multi-hypothesis bug diagnosis & live verification.
- `recurring-failure-ssot`: Repeated-bug escalation across writers, TOCTOU locks & UI.
- `architecture-simulation`: Pre-edit stress check (format parity, 2-actor focus, leases).
- `target-runtime-resilience`: Degraded/offline runtime simulation, direct probes & rollbacks.
- `operator-autonomy-control`: Self-service Day-2 controls (`list`/`stop`/`start`), auth & doc sync.
- `high-stakes-factual-precision`: 1:1 source-anchored facts, term precision & zero blanket denials.
- `pool-scheduling-antiban`: Work-conserving scheduling & multi-exit pooling ($W > 1$).
- `bottleneck-immediate-wire`: Wiring unused pool capacity immediately over single-IP runs.
- `verifier-3state-hysteresis`: 3-state guards (`VERIFIED_OK`/`BAD`/`INCONCLUSIVE`), X.509/CRL & auditor.
- `ui-dashboard-ia`: Cold-eyes dashboard accounting (`Total == Active + Skipped`, KPIs).
- `ui-preserve-proportions-qa`: Visual identity, proportions & `1440px`+`390px` Retina QA.
- `web-form-combobox-phone`: 1-step ARIA combobox, split `[+code] + [phone]` & receipt.
- `browser-live-verification`: Chrome MCP multi-tab waves & native-language search exhaustion.
- `human-chat-voice`: Sender-calibrated casual drafts (screenshots -> filtered style, zero AI tells).
- `topological-clarity`: Resolving contradictions via explicit vantage-point topology.
- `end-to-end-sink-signoff`: Downstream prod sink verification & evidence-first, verdict-last reports.
- `defensive-appsec-shield`: Defensive remediation framing for AppSec/CVE analysis & datasets.
- `conversation-spinoff`: Task-matched model selection & full context handoff on chat fork/creation.
- `release-readiness-audit`: Route x role x viewport ledger, occlusion/timing checks & OWASP sign-off.
