# Senior Standards for Google Antigravity

[![CI](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml/badge.svg)](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/isaev4lex/antigravity-senior-standards)](https://github.com/isaev4lex/antigravity-senior-standards/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Progressive rule-card routing and deterministic code/UI verification hooks for **Google Antigravity** (`macOS`, `Linux`, `Windows`), implemented entirely in the Python 3.10+ standard library (`0` third-party packages, `0` network calls).

Instead of sending a monolithic `~6k`-token rulebook on every turn or repeating injected reminders across multi-turn chats, `v6.0` splits engineering standards across four layers so rules cost tokens only when relevant or violated, while scoping `PreToolUse` and `Stop` checks strictly to newly authored diffs.

---

## 4-Layer Architecture

```mermaid
flowchart TD
  L1["Every turn (System prompt)\nrules/AGENTS.md: ~1.5k-token cached core + 1-line card index"] --> L2
  L2["Before reasoning (PreInvocation, invocationNum == 0)\nBM25 + 25-D concept & cross-pair retriever over cards/*.md\nEnriched with recent files & last error; deduplicated across sticky turns"] --> L3
  L3["Tool execution & mid-turn (PreToolUse + invocationNum >= 1)\nDeterministic code checks (0 tokens until broken)\n+ action-triggered cards matched on {tool, path, code}"] --> L4
  L4["Before finishing (Stop hook)\nAST call-signature, OWASP, async/transaction & DOM geometry checks\nRule text surfaced only on failure + optional miss audit log"]
```

1. **Compact Cached Prefix (`rules/AGENTS.md` - `5,946` bytes / `~1,544` tokens):** Holds only invariants that apply to every turn (verify before guessing & post-compaction monotonic `t1 < t2 < t3` factual precision, full equivalence-class fixes, target-runtime simulation, human operator autonomy without AI babysitting, inductive evidence-before-verdict reporting, Act-vs-Confirm autonomy boundary, modular English-only code hygiene, OWASP baseline) plus a 1-line index of all domain cards (`cards/<id>.md`) so the model can also read any card directly on demand.
2. **Context-Aware Retriever & Loss-Free Compaction Memory Vault (`PreInvocation`):** Builds a query from `lastUserInput`, `prev_user_input` (for short follow-ups like `"fix it"`), `recent_files`, and `last_error`. Scores domain cards in `< 2ms` using subword-aware `BM25` + a 25-dimensional multilingual (`EN/RU/HE`) concept vector + pairwise cross-concept interaction boosts (matching `"collector blocked after fifty requests"` to `pool-scheduling-antiban` with zero shared keywords). Tracks `[CARD:<id>]` and preloaded `SKILL.md` tags across the post-compaction window (`STICKY_USER_TURNS = 8`) so active cards are never stacked twice. Right after any `~512K`-token `CHECKPOINT` compaction (where Antigravity's built-in `~64KB` FIFO summary truncator can drop recent user turns and `<summary>`), `CompactionMemoryVault` recovers a single cached, byte-bounded (`<= 24KB`) ledger of pre-compaction modified/read file paths, pinned hard constraints, complete recent chronological user turns (`t1 < t2 < ...`), and the last deliverable snapshot directly from uncompacted `transcript_full.jsonl` on disk (`0` overhead before compaction, `1` cached injection per `CHECKPOINT`).
3. **Zero-Token Code Checks & Mid-Turn Action Triggers (`PreToolUse` + `invocationNum >= 1`):** Rules checkable in code (blocking sync I/O inside `async def`, network/sleep inside `transaction.atomic()`, missing HTTP `timeout=`, `shell=True`/`eval`/SQLi/XSS, narrow upload whitelists omitting `.heic`, duplicate unchanged file reads, unrequested lockfile dumps) cost **0 prompt tokens** until broken. When an allowed tool enters a new domain mid-turn (e.g. `edit_file` on `.css` or `attestation.py`, or `chrome_select_option`), the matching card is injected once before the next model step.
4. **Stop Verification, Claim-vs-Evidence & Miss Auditing (`Stop`):** Reads the turn with truncated fields restored from `transcript_full.jsonl`. `EVIDENCE COVERAGE GATE` blocks replies claiming "verified live" or "release-ready" when browser evidence covers fewer routes and interactions than the edited UI surface, unless the reply lists what is not verified. `BACKGROUND TASK WATCHDOG GATE` requires a task-bound timer once a one-shot task timeout has fired. Verifies Python call signatures, unresolved symbols/imports, `file:///` links, dual-viewport (`1440px` + `390px`) Retina UI QA on touched frontend files, and adversarial `principal-auditor` review on critical auth/cert/auto-lock guards. Setting `SENIOR_STANDARDS_MISS_LOG=/path/to/misses.jsonl` logs any `Stop` violation whose domain card was absent from that turn so new prompts can be added directly to the benchmark.

---

## Measured Benchmark (`python3 scripts/benchmark.py`)

Reproduce locally with `python3 scripts/benchmark.py --check` (`103` labeled prompts: `88` positive across EN/RU/HE, zero-keyword-overlap semantic phrasing, and context-dependent short follow-ups + `15` brittle-keyword traps such as `"continue"`, `"resume"`, `"search"`, `"all"`, `"agent"`, non-technical `"cards blocked"`, translations, and cold-email questions):

| Metric | `v4.9.3` (Monolithic + Un-deduplicated) | `v6.1.0` (4-Layer Progressive Cards) | Delta |
| :--- | :---: | :---: | :---: |
| Always-on `rules/AGENTS.md` | `23,730 B` (`~6,164` tok) | `5,946 B` (`~1,544` tok) | **-75.0%** |
| End-of-chat rule tokens (`20-turn` Trivial Q&A) | `~15,240` tok | `~1,544` tok | **-89.9%** |
| End-of-chat rule tokens (`20-turn` Backend Bugfix) | `~24,167` tok | `~3,700` tok | **-84.7%** |
| End-of-chat rule tokens (`20-turn` Frontend UI Refactor) | `~28,668` tok | `~5,098` tok | **-82.2%** |
| End-of-chat rule tokens (`20-turn` Scraper & Cert Guard) | `~28,668` tok | `~4,608` tok | **-83.9%** |
| Cumulative billed rule tokens across 20 turns (4-workflow avg) | `~315,509` tok | `~57,733` tok | **-81.7%** |
| Retrieval `Recall@1` / `Recall@5` (`88` positive prompts) | Keyword regex | **`96.6%` / `100.0%`** | `100.0%` semantic `@5` |
| Brittle-keyword trap clean rate (`15` negative traps) | Misfired on `continue` | **`100.0%`** (`15/15` clean) | `0` false triggers |
| Retriever latency (`p50` / `p95`, cold Python stdlib) | - | **`0.15 ms` / `1.35 ms`** | `< 0.03%` of 5s hook budget |

*(Token counts use `bytes / 3.85` across identical 20-turn `transcript.jsonl` simulations in `scripts/benchmark.py`.)*

---

## Design Boundaries: Subagent Spend, Act-vs-Confirm & Hygiene

- **Restrained Subagent Spend:** Routine debugging, 1-3 file edits, and normal questions run in the single main agent with zero automatic subagent fan-out. Parallel worker waves activate **only** when the user explicitly asks for an exhaustive multi-item campaign or a whole-codebase audit/overhaul (`> 20,000` lines via `/project-guru`).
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
| `cards/*.md` | `20` modular cards (`core-kernel` + `19` domain cards) with `when`, `concepts`, and `{tools, paths, code}` triggers. |
| `hooks/*.py` | `CardRetriever`, `CompactionMemoryVault`, `RootCausePolicy`, `AstAndVulnerabilityScanner`, `PythonCallSignatureVerifier`, `TurnCompletionGate`, and action policies. |
| `skills/*/SKILL.md` | On-demand runbooks: `production-engineering`, `product-ui-ux-qa` (`audit_dom_geometry.js`), `security-review`, `project-guru`. |
| `agents/principal-auditor.md` | Adversarial line-by-line architecture, concurrency, and security review subagent. |
| `scripts/benchmark.py` | `103`-prompt retrieval, brittle-trap, latency, and 20-turn session token benchmark (`--check`). |

Run all unit tests, AST/security self-audits, release packaging checks, benchmark assertions, and official schema validation:

```bash
python3 scripts/test.py
python3 scripts/benchmark.py --check
agy plugin validate . --strict
```

**Uninstall:** `agy plugin uninstall senior-standards` (or `./uninstall.sh` on macOS/Linux, `.\uninstall.ps1` on Windows).

## License

Apache License 2.0 - see [LICENSE](LICENSE).
