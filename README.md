# Senior Standards for Google Antigravity

[![CI](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml/badge.svg)](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/isaev4lex/antigravity-senior-standards)](https://github.com/isaev4lex/antigravity-senior-standards/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Progressive rule-card routing and deterministic code/UI verification hooks for **Google Antigravity** (`macOS`, `Linux`, `Windows`), implemented entirely in the Python 3.10+ standard library (`0` third-party packages, `0` network calls).

Instead of sending a monolithic `~6k`-token rulebook on every turn or repeating injected reminders across multi-turn chats, `v6.10.0` splits engineering standards across four layers so rules cost tokens only when relevant or violated, guarantees zero `<SYSTEM_MESSAGE>` truncation below Antigravity's `48 KiB` cap, and scopes `PreToolUse` and `Stop` checks strictly to newly authored diffs.

---

## 4-Layer Architecture

```mermaid
flowchart TD
  L1["Every turn (System prompt)\nrules/AGENTS.md: ~1.5k-token cached core + 1-line card index"] --> L2
  L2["Before reasoning (PreInvocation, invocationNum == 0)\nBM25 + 30-D concept & cross-pair retriever over cards/*.md\n2-turn proposal continuity + workspace DESIGN.md/ARCHITECTURE.md preload"] --> L3
  L3["Tool execution & mid-turn (PreToolUse + invocationNum >= 1)\nDeterministic code, DESIGN.md canon, 5th-file multi-agent & live progress gates\n+ action-triggered cards matched on {tool, path, code}"] --> L4
  L4["Before finishing (Stop hook)\nAST call-signature, OWASP, Wave-2 critic, step-completion & DOM geometry checks\nRule text surfaced only on failure + optional miss audit log"]
```

1. **Compact Cached Prefix (`rules/AGENTS.md` - `5,934` bytes / `~1,541` tokens):** Holds only first-principles invariants that apply to every turn (verify before guessing, project `DESIGN.md`/`ARCHITECTURE.md` canons & post-compaction monotonic `t1 < t2 < t3` factual precision, Chief-Architect spec expansion including official vendor wire/fee-bearer matrices & shared entity-discoverability SSOT across typeahead/search/default `"All"` facets, cohesive-vs-parallel `Model="inherit"` subagent fleet & domain critics, conservation of content volume & cross-engine layout physics, target-runtime simulation & live preview preservation, human operator autonomy, orthogonal 4-plane `update_steps` + `update_focus` step architecture with programmatic invariant cross-checks & inductive reporting, Act-vs-Confirm autonomy boundary, modular English-only code hygiene, OWASP baseline) plus a 1-line index of all domain cards (`cards/<id>.md`).
2. **48KiB-Safe Context-Aware Retriever, Full-Window Deduplication, Canon Preload & Memory Vault (`PreInvocation`):** Synthesizes unexecuted 2-turn proposal-to-approval flows, enriches queries with `recent_files` and `last_error`, and preloads workspace `DESIGN.md` / `ARCHITECTURE.md` canons once per uncompacted window. Scores `22` cards in `< 2ms` using subword-aware `BM25` + a 30-dimensional multilingual (`EN/RU/HE`) concept vector + pairwise cross-concept interaction boosts. Deduplicates `[CARD:<id>]`, preloaded `SKILL.md` / canon tags, and rehydrated memory vaults across the entire post-compaction window (with truncated-tag poisoning protection), and places active task cards **before** byte-bounded memory vaults under a strict `38 KB` ceiling so engineering rules are never chopped off at Antigravity's `48 KiB` limit.
3. **Zero-Token Code Checks, Cohesive UI vs Multi-Module Orchestration, Native Progress Focus & Mid-Turn Action Triggers (`PreToolUse` + `invocationNum >= 1`):** Rules checkable in code (blocking sync I/O inside `async def`, network/sleep inside `transaction.atomic()`, missing HTTP `timeout=`, `shell=True`/`eval`/SQLi/XSS, narrow hardcoded media upload filters excluding native mobile/desktop formats, unread post-compaction `DESIGN.md` on UI edits, solo grinding across `5+` distinct backend modules while keeping coupled UI markup+CSS+DOM scripts cohesive in one author's hands, zero-paste `chrome_eval(expressionFile=...)` DOM auditing, and native `update_steps` + `update_focus` tracking) cost **0 prompt tokens** until broken.
4. **Aggregated Stop Verification, Cross-Engine DOM Physics, Subagent UI Rollup & Below-the-Fold Mobile QA (`Stop`):** Restores pre-checkpoint turn edits from `transcript_full.jsonl`, rolls up child subagent UI/code edits onto the parent coordinator, aggregates independent failures into a single pass, preserves custom/LAN local preview servers backing open tabs or delivered URLs, and verifies Python call signatures, `file:///` links, Wave-2 critics, and stateful dual-viewport (`1440px` + `390px`) 26-metric Retina UI QA (including vertical text clipping, iOS WebKit multi-line `<button>` `appearance: none` locks, modal scroll traps, `Range` sibling overflow collisions, and below-the-fold mobile PNG inspection via `read_file`).

---

## Measured Benchmark (`python3 scripts/benchmark.py`)

Reproduce locally with `python3 scripts/benchmark.py --check` (`134` labeled prompts: `112` positive across EN/RU/HE, zero-keyword-overlap semantic phrasing, and 2-turn proposal/context follow-ups + `22` brittle-keyword traps such as `"continue"`, `"resume"`, `"search"` / binary-tree search, DSP low-pass `"filter"`, `"all"`, `"agent"`, standalone `"Stop."`, pure `"Is this script production-ready?"` Q&A, non-technical `"cards blocked"`, translations, and cold-email questions):

| Metric | `v4.9.3` (Monolithic + Un-deduplicated) | `v6.10.0` (4-Layer Progressive Cards) | Delta |
| :--- | :---: | :---: | :---: |
| Always-on `rules/AGENTS.md` | `23,730 B` (`~6,164` tok) | `5,934 B` (`~1,541` tok) | **-75.0%** |
| Cumulative billed rule tokens across 20 turns (4-workflow avg) | `~315,509` tok | `~60,336` tok | **-80.9%** |
| Retrieval `Recall@1` / `Recall@3` / `Recall@5` (`112` positive) | Keyword regex | **`97.3%` / `100.0%` / `100.0%`** | `100.0%` semantic `@5` |
| Brittle-keyword trap clean rate (`22` negative traps) | Misfired on `continue` | **`100.0%`** (`22/22` clean) | `0` false triggers |
| Retriever latency (`p50` / `p95`, cold Python stdlib) | - | **`0.26 ms` / `1.50 ms`** | `< 0.03%` of 5s hook budget |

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
| `hooks/*.py` | `CardRetriever`, `AutonomousOrchestrationPolicy`, `WorkspaceCanonPolicy`, `CompactionMemoryVault`, `RootCausePolicy`, `StepAndHomoglyphPolicy`, `RenderedDocumentQaVerifier`, `AstAndVulnerabilityScanner`, `PythonCallSignatureVerifier`, `TurnCompletionGate`, and action policies. |
| `skills/*/SKILL.md` | On-demand runbooks: `production-engineering`, `product-ui-ux-qa` (`audit_dom_geometry.js`), `security-review`, `project-guru`. |
| `agents/principal-auditor.md` | Adversarial line-by-line architecture, concurrency, and security review subagent. |
| `scripts/benchmark.py` | `134`-prompt retrieval, brittle-trap, latency, and 20-turn session token benchmark (`--check`). |

Run all unit tests, AST/security self-audits, release packaging checks, benchmark assertions, and official schema validation:

```bash
python3 scripts/test.py
python3 scripts/benchmark.py --check
agy plugin validate . --strict
```

**Uninstall:** `agy plugin uninstall senior-standards` (or `./uninstall.sh` on macOS/Linux, `.\uninstall.ps1` on Windows).

## License

Apache License 2.0 - see [LICENSE](LICENSE).
