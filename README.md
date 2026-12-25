# Senior Standards for Google Antigravity

[![CI](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml/badge.svg)](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/isaev4lex/antigravity-senior-standards)](https://github.com/isaev4lex/antigravity-senior-standards/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Progressive rule-card routing and deterministic code/UI verification hooks for **Google Antigravity** (`macOS`, `Linux`, `Windows`), implemented entirely in the Python 3.10+ standard library (`0` third-party packages, `0` network calls).

Instead of sending a monolithic `~6k`-token rulebook on every turn or repeating injected reminders across multi-turn chats, `v6.7.0` splits engineering standards across four layers so rules cost tokens only when relevant or violated, while scoping `PreToolUse` and `Stop` checks strictly to newly authored diffs.

---

## 4-Layer Architecture

```mermaid
flowchart TD
  L1["Every turn (System prompt)\nrules/AGENTS.md: ~1.5k-token cached core + 1-line card index"] --> L2
  L2["Before reasoning (PreInvocation, invocationNum == 0)\nBM25 + 28-D concept & cross-pair retriever over cards/*.md\n2-turn proposal continuity + workspace DESIGN.md/ARCHITECTURE.md preload"] --> L3
  L3["Tool execution & mid-turn (PreToolUse + invocationNum >= 1)\nDeterministic code, DESIGN.md canon, 5th-file multi-agent & live progress gates\n+ action-triggered cards matched on {tool, path, code}"] --> L4
  L4["Before finishing (Stop hook)\nAST call-signature, OWASP, Wave-2 critic, step-completion & DOM geometry checks\nRule text surfaced only on failure + optional miss audit log"]
```

1. **Compact Cached Prefix (`rules/AGENTS.md` - `5,979` bytes / `~1,553` tokens):** Holds only first-principles invariants that apply to every turn (verify before guessing, project `DESIGN.md`/`ARCHITECTURE.md` canons & post-compaction monotonic `t1 < t2 < t3` factual precision, multi-dimensional Chief-Architect spec expansion, right-sized `Model="inherit"` subagent fleet & domain critics, full equivalence-class fixes across device/browser/input ecosystems, target-runtime simulation & live preview preservation, human operator autonomy without AI babysitting, native `update_steps` + `update_focus` progress tracking with 1:1 execution anti-hallucination grounding & inductive evidence-before-verdict reporting, Act-vs-Confirm autonomy boundary, modular English-only code hygiene, OWASP baseline) plus a 1-line index of all domain cards (`cards/<id>.md`) so the model can also read any card directly on demand.
2. **Context-Aware Retriever, 2-Turn Proposal Continuity, Canon Preload & Memory Vault (`PreInvocation`):** Synthesizes unexecuted 2-turn proposal-to-approval flows (`"How do you like this idea?" -> "Go ahead / report in EN, site in RU"`), enriches queries with `recent_files` and `last_error`, and preloads workspace `DESIGN.md` / `ARCHITECTURE.md` canons once per post-compaction window. Scores `22` cards in `< 2ms` using subword-aware `BM25` + a 28-dimensional multilingual (`EN/RU/HE`) concept vector + pairwise cross-concept interaction boosts (matching `"collector blocked after fifty requests"` to `pool-scheduling-antiban` with zero shared keywords). Tracks `[CARD:<id>]` and preloaded `SKILL.md` / canon tags across `STICKY_USER_TURNS = 8` so active cards are never stacked twice. Right after any `~512K`-token `CHECKPOINT` compaction (or on Turn 1 of a spun-off child chat linked via `.parent_session.json`), `CompactionMemoryVault` recovers a single cached, byte-bounded ledger of modified/read file paths, pinned hard constraints, stratified chronological user turns (`t1 < t2 < ...`), and the last deliverable snapshot directly from uncompacted `transcript_full.jsonl` on disk.
3. **Zero-Token Code Checks, Proactive Multi-Agent Gate, Native Progress Focus & Mid-Turn Action Triggers (`PreToolUse` + `invocationNum >= 1`):** Rules checkable in code (blocking sync I/O inside `async def`, network/sleep inside `transaction.atomic()`, missing HTTP `timeout=`, `shell=True`/`eval`/SQLi/XSS, narrow hardcoded media upload filters excluding native mobile/desktop formats, unread post-compaction `DESIGN.md` on UI edits, solo single-agent grinding onto a `5th` distinct project code/UI file with `0` subagents, missing native `update_steps` + `update_focus` tracking across multi-step sweeps, duplicate unchanged file reads, unrequested lockfile dumps) cost **0 prompt tokens** until broken. When an allowed tool enters a new domain mid-turn (e.g. `edit_file` on `.css`, `attestation.py`, or `spacedRepetition`, or `chrome_select_option`), the matching card is injected once before the next model step.
4. **Stop Verification, Anti-Hallucination Execution Gates, Wave-2 Critics, Cross-Turn Step Completion & Miss Auditing (`Stop`):** Reads the turn with truncated fields restored from `transcript_full.jsonl`. `PHANTOM ASYNC HALLUCINATION GATE` and multi-clause `STALLED ACTION GATE` block zero-tool turns that claim to pack/dispatch work or wait on an auditor/subagent/task when `0` subagents or tasks are running, while cross-turn & post-wakeup `STEP COMPLETION GATE` prevents conversations from ending idle with unfinished `update_steps` items. `EVIDENCE COVERAGE GATE` blocks replies claiming `"verified live"` or `"release-ready"` when browser evidence covers fewer routes and states than the edited UI surface. `BACKGROUND TASK WATCHDOG GATE` requires a task-bound timer once a one-shot task timeout has fired, while `LIVE PREVIEW SERVER GATE` preserves local preview servers backing open tabs. Verifies Python call signatures, unresolved symbols/imports, `file:///` links, stateful interactive live click-through + dual-viewport (`1440px` + `390px`) 26-metric Retina UI QA (catching stuck overlays across SPA/PJAX/HTMX transitions, sticky/floating z-layer occlusions, broken media previews, orphaned scroll-locks, and dead-zone menu rows) on touched frontend files, and Wave-2 post-build adversarial review (`principal-auditor` + Cognitive/UX Critic). Setting `SENIOR_STANDARDS_MISS_LOG=/path/to/misses.jsonl` logs any `Stop` violation whose domain card was absent from that turn so new prompts can be added directly to the benchmark.

---

## Measured Benchmark (`python3 scripts/benchmark.py`)

Reproduce locally with `python3 scripts/benchmark.py --check` (`122` labeled prompts: `102` positive across EN/RU/HE, zero-keyword-overlap semantic phrasing, and 2-turn proposal/context follow-ups + `20` brittle-keyword traps such as `"continue"`, `"resume"`, `"search"`, `"all"`, `"agent"`, standalone `"Stop."`, pure `"Is this script production-ready?"` Q&A, non-technical `"cards blocked"`, translations, and cold-email questions):

| Metric | `v4.9.3` (Monolithic + Un-deduplicated) | `v6.7.0` (4-Layer Progressive Cards) | Delta |
| :--- | :---: | :---: | :---: |
| Always-on `rules/AGENTS.md` | `23,730 B` (`~6,164` tok) | `5,979 B` (`~1,553` tok) | **-74.8%** |
| End-of-chat rule tokens (`20-turn` Trivial Q&A) | `~15,240` tok | `~1,553` tok | **-89.8%** |
| End-of-chat rule tokens (`20-turn` Backend Bugfix) | `~24,167` tok | `~4,886` tok | **-79.8%** |
| End-of-chat rule tokens (`20-turn` Frontend UI Refactor) | `~28,668` tok | `~8,025` tok | **-72.0%** |
| End-of-chat rule tokens (`20-turn` Scraper & Cert Guard) | `~28,668` tok | `~5,896` tok | **-79.4%** |
| Cumulative billed rule tokens across 20 turns (4-workflow avg) | `~315,509` tok | `~74,073` tok | **-76.5%** |
| Retrieval `Recall@1` / `Recall@3` / `Recall@5` (`102` positive) | Keyword regex | **`96.1%` / `100.0%` / `100.0%`** | `100.0%` semantic `@5` |
| Brittle-keyword trap clean rate (`20` negative traps) | Misfired on `continue` | **`100.0%`** (`20/20` clean) | `0` false triggers |
| Retriever latency (`p50` / `p95`, cold Python stdlib) | - | **`0.22 ms` / `1.42 ms`** | `< 0.03%` of 5s hook budget |

*(Token counts use `bytes / 3.85` across identical 20-turn `transcript.jsonl` simulations in `scripts/benchmark.py`.)*

---

## Design Boundaries: Subagent Orchestration, Act-vs-Confirm & Hygiene

- **Right-Sized Chief-Architect Subagent Orchestration & Domain Critics (`Model="inherit"`):** Pointed `1-2`-file tweaks and direct questions run inline with `0` subagents. On `>= 4`-file apps/portals, multi-module features, terse `"make X production-ready"` goals, complex bugs, security/auth/financial subsystems, or multi-source research, the coordinator expands unstated architectural and human cognitive/UX specs upfront, fans out `2-6` parallel `Model="inherit"` specialist subagents (`self`, `research`, `principal-auditor`) or `6-12` `run_workflow` waves across disjoint tracks, and enforces cold-eyes adversarial review (`principal-auditor` for cross-file/doc logical consistency & OWASP security + domain/cognitive/UX psychology critic on user-facing apps) at `Stop`.
- **Act vs. Confirm Safety Boundary:** The agent executes safe, reversible, in-scope code fixes and internal bottleneck cleanups directly without stalling on `"Should I fix it?"`. It **pauses to confirm first** (with explicit blast-radius warnings) before destructive file/DB deletions, schema or data-loss migrations, high-blast-radius architectural changes, unrequested cross-system writes, mass external submissions, or `sudo` elevation.
- **Repository & Environment Hygiene:** Keeps tool-generated scratch directories (`.gemini/`, `CLAUDE.md`, `review_tmp*`), personal workstation paths (`/Users/<name>`), ASCII divider banners, `# Step 1` tutorial comment spam, and unrequested `Co-Authored-By` trailers out of project commits, and blocks running local AI CLIs over `ssh` on remote servers.

---

## Installation

### Antigravity CLI (macOS, Linux, Windows)
```bash
agy plugin install https://github.com/isaev4lex/antigravity-senior-standards
```

### Standalone Installer
**macOS & Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/isaev4lex/antigravity-senior-standards/main/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/isaev4lex/antigravity-senior-standards/main/install.ps1 | iex
```

---

## Repository Layout & Local Verification

| Path | Role |
| :--- | :--- |
| `rules/AGENTS.md` | `~1.5k`-token cached core rules + 1-line domain card index. |
| `cards/*.md` | `22` modular cards (`core-kernel` + `21` domain cards) with `when`, `concepts`, and `{tools, paths, code}` triggers. |
| `hooks/*.py` | `CardRetriever`, `AutonomousOrchestrationPolicy`, `WorkspaceCanonPolicy`, `CompactionMemoryVault`, `RootCausePolicy`, `AstAndVulnerabilityScanner`, `PythonCallSignatureVerifier`, `TurnCompletionGate`, and action policies. |
| `skills/*/SKILL.md` | On-demand runbooks: `production-engineering`, `product-ui-ux-qa` (`audit_dom_geometry.js`), `security-review`, `project-guru`. |
| `agents/principal-auditor.md` | Adversarial line-by-line architecture, concurrency, and security review subagent. |
| `scripts/benchmark.py` | `122`-prompt retrieval, brittle-trap, latency, and 20-turn session token benchmark (`--check`). |

Run all unit tests, AST/security self-audits, release packaging checks, benchmark assertions, and official schema validation:

```bash
python3 scripts/test.py
python3 scripts/benchmark.py --check
agy plugin validate . --strict
```

**Uninstall:** `agy plugin uninstall senior-standards` (or `./uninstall.sh` on macOS/Linux, `.\uninstall.ps1` on Windows).

## License

Apache License 2.0 - see [LICENSE](LICENSE).
