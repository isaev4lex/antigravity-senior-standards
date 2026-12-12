---
name: project-guru
description: Deep line-by-line whole-codebase mastery & proportional multi-agent sharding protocol (zero grep, zero skimming). Activate when the user asks to study, learn, audit, modularize, finish end-to-end, or become an expert/guru in an entire project.
---

# Whole-Codebase Mastery & Proportional Fleet Sharding Protocol (`Project Guru`)

When asked to study, audit, modularize, or finish an entire project end-to-end:

1. **Full Inventory & Proportional Shard Sizing (`N_shards = max(ceil(Lines / 4000), ceil(Files / 22))`):**
   - List all non-vendored source, config, migration, template, CSS, and test files (excluding `.git`, `node_modules`, `venv`, `dist`, `build`, `staticfiles`, `vendor`) and measure total files, total lines, and every non-test file `> 650` lines.
   - **Never** overload 5-9 subagents with `15,000-30,000` lines each (causes `200+`-step compaction amnesia).
   - If `N_shards <= 9`, dispatch `N_shards` parallel `invoke_subagent(TypeName="self", Model="inherit")` workers.
   - If `N_shards >= 10` (e.g. `~64` agents for a `250K`-line / `1,350`-file repo), read `~/.gemini/antigravity/builtin/skills/run-workflow/SKILL.md` and orchestrate via **`run_workflow`** in waves of `10-16` concurrent `agent(..., role=..., model="inherit")` workers (`await parallel(wave, ...)` + `phase(...)`, keeping `<= 4,000` lines and `<= 22` files per shard and `1` dedicated agent per `> 1,200`-line mega-monolith).
2. **Complete Line-by-Line Reading (`1..EOF`, Zero Grep, Zero Skimming):**
   - Every shard agent MUST read 100% of its assigned files in full (`1..EOF` via batched parallel `read_file` calls) with **zero** `grep`/`rg`/search scripts and **ALWAYS** call `finish` (reporting any blocker inside `finish` so one shard never cancels siblings).
3. **Collision-Free 4-Stage Refactoring & Monolith Elimination (`<= 650` Lines):**
   - **Stage 1:** Parallel full-read shard map (architecture, security/IDOR/injection/race bugs, UI defects, and monolith split boundaries).
   - **Stage 2:** Extract shared SSOT backend helpers/validators and shared CSS/Frosted-Glass tokens once BEFORE parallel shard edits so workers never duplicate utilities or collide on shared files.
   - **Stage 3:** Run disjoint `run_workflow` refactoring/splitting waves (`model="inherit"`, strictly non-overlapping file ownership per agent!) until **0** non-test source/template files exceed `650` lines and **0** functions exceed `140` lines.
   - **Stage 4:** Rebuild bundles/assets, run OWASP/concurrency regression tests, and verify live pages in parallel Chrome tabs at BOTH `1440x900` and `390x844 @ 2x` Retina (`audit_dom_geometry.js` all metrics `=== 0`).
