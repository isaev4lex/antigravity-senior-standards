# Senior Standards for Google Antigravity

[![CI](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml/badge.svg)](https://github.com/isaev4lex/antigravity-senior-standards/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/isaev4lex/antigravity-senior-standards)](https://github.com/isaev4lex/antigravity-senior-standards/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A **100% universal, zero-dependency, cross-platform cognitive & compiler-grade verification engine** for **Google Antigravity** (`macOS`, `Linux`, and `Windows`) that upgrades Gemini and agentic models from reactive single-symptom patching to **frontier Principal Systems Architecture, Abductive-Deductive Causal Falsification, OWASP Top 10+ Security, and Apple-grade Adaptive UX**.

- **Unthrottled Frontier Intelligence:** Deep multi-hypothesis reasoning, full `inherit` frontier capability on `research` and `principal-auditor` subagents, and high-signal attention purity (zero lockfile/minified noise).
- **Deterministic Compiler-Grade Stop Gates:** Pure-Python AST call-signature verification, undefined-symbol & cross-module import resolution, OWASP vulnerability & reliability trap scanning, and 15-metric dual-viewport DOM geometry & KPI comprehension auditing in `< 40ms`.
- **Zero Telemetry, Zero Network Calls, Zero Third-Party Packages:** Runs 100% locally via Python 3.9+ stdlib (`0` PyPI packages, `0` npm packages).
- **Universal Language Mirroring:** Automatically mirrors the user's conversation language (English, Russian, Hebrew, Spanish, German, Japanese, Korean, Arabic, etc.) across live updates and `update_steps`, while keeping 100% of code, identifiers, and minimal *why*-only comments strictly in English.

---

## 1-Command Installation (macOS, Linux & Windows)

### Option A: Native Antigravity CLI (All Platforms)

```bash
agy plugin install https://github.com/isaev4lex/antigravity-senior-standards
```

### Option B: One-Line Terminal Install (No `git clone` or `agy` PATH Required)

**macOS & Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/isaev4lex/antigravity-senior-standards/main/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/isaev4lex/antigravity-senior-standards/main/install.ps1 | iex
```

*(Open a new conversation in Google Antigravity after installing - all cognitive rules, lifecycle hooks, skills, and the `principal-auditor` subagent activate automatically.)*

---

## Why This Exists: Default LLM Agent vs. Senior Standards

Out-of-the-box coding agents rely on soft prose prompts that collapse under long contexts, producing six classic failure modes. Senior Standards eliminates them **mechanically** via pre-reasoning cognitive escalation (`PreInvocation`), live action guards (`PreToolUse`), and deterministic compiler-style verification (`Stop`):

| Default Agent Failure Mode | How Senior Standards Upgrades Reasoning Mechanically |
| :--- | :--- |
| **First-Guess Bias, Magic Constants, `W = 1` Bottlenecks & `"Should I do it?"` Stalling:** Invents arbitrary constants (`interval_hours=12`), leaves scrapers on `1` IP with reactive post-ban rotation (`15.5h`) while `32` SOCKS5 exits sit unused on the same tunnel, teases `"if we wire the pool it drops to 1.5h"`, or stalls asking `"Should I wire it? / Делать?"`. | **Always-On `RootCausePolicy` (`PreInvocation` + `Stop`) + `NO-STALLING` & `SELF-CONTRADICTION` Gates:** Injects the **First-Principles Cognitive Kernel** before `<thought>` on **every** substantive turn: enforces dynamic proactive multi-exit pool scheduling ($W > 1$, `oldest-checked first` + per-exit jitter), Amdahl outlier elimination on Pass 1 (zero unimplemented pool teasers), immediate execution on bottleneck challenges (zero `"Делать?"` stalling), `>= 2` falsified hypotheses, and full SSOT sweeps. |
| **Hallucinated Call Signatures, Symbols & Broken Imports:** Changes `fn(a, b)` in one file while leaving `fn(a)` or `fn(bad_kw=1)` in another, or invents helper names and relative imports. | **`PythonCallSignatureVerifier` + `CodeHallucinationScanner` (`Stop`):** Deterministic AST verifier checks positional arity, keyword names, required kw-only args, duplicate bindings, undefined Python symbols, missing local PY/JS/TS imports, and dead `file:///` links before the turn can finish. |
| **Silent Production Traps, Async Freezes, DB Lock Holds, Spaghetti & Vulnerabilities:** Ships `time.sleep()` or sync `requests.get()` inside `async def`, holds `with transaction.atomic():` across network HTTP calls or `sleep()`, uses `def f(items=[])` mutable defaults, HTTP calls without `timeout=`, `except Exception: pass`, `180`-line nested functions, `eval`/`shell=True`/SQLi/XSS, or `NOPASSWD` / `chmod 777` shortcuts. | **`AstAndVulnerabilityScanner` + `InfraSecurityPolicy` (`PreToolUse` & `Stop`):** Pure-AST scanner blocks event-loop-freezing sync calls in `async def`, blocking network/sleep I/O inside `with atomic()`, mutable defaults, unbounded outbound HTTP calls, silent exception swallowing, bare `except:`, functions `> 140` lines or nesting `> 6`, OWASP injection/TLS sinks, and privilege downgrades. |
| **Attention Pollution & Compaction Spirals:** Dumps `package-lock.json`, `.min.js` bundles, duplicate unchanged file reads, and 45-minute unscoped monolith test suites into context. | **`TokenEfficiencyPolicy` + `ShellCommandPolicy` (`PreToolUse`):** Protects attention signal-to-noise with 2-tier reading (`<= 1,600` lines read whole; `> 1,600`-line monoliths mapped via `ast`/`awk` + targeted function slices), blocks generated noise, scopes test runs to touched subsystems, and preserves full `inherit` intelligence on `research` & `principal-auditor`. |
| **Silent Black-Box Execution, Premature 2-Item Surrender, Constraint Amnesia & Blind Web Forms:** Stops after 2-3 items on a non-stop campaign, skips project skills/ledgers, drops location/tier/file-routing constraints, types country names into `+code` dropdowns or repeats `+code` inside split `Phone` fields, presses `Enter` on async comboboxes, or closes tabs right after clicking `Submit` without checking if delivery actually succeeded. | **`CampaignExecutionPolicy` + `DialoguePolicy` + `BrowserWorkflowPolicy` (`PreInvocation`, `PreToolUse` & `Stop`):** Grounds Turn 1 in project `<skills>`/memories/dedup ledgers, compiles strict `Priority x Spatial-Mode x Floor x Asset-Routing` predicates, drives up to **18 autonomous multi-tab waves per turn** (`EXHAUSTIVE EXECUTION CONTINUATION GATE`), enforces tab-scoped `Combobox / Dial-Code / Split-Phone` physics, and blocks unverified form closes/completions (`POST-SUBMIT` & `FORM VALIDATION` gates). |
| **Cryptic Dashboards & Desktop-Only "AI Slop" UI:** Naked 1-word KPI cards without denominators, missing input-funnel accounting or timer distinction, off-center flex headers, faceless `Sign out` buttons, raw `"one per line"` `<textarea>` lists, native `<select>`, and broken `390px` mobile layouts. | **`RootCausePolicy` (`UI_DASHBOARD_IA`) + `FileAuthoringPolicy` + `product-ui-ux-qa` (`audit_dom_geometry.js` + `VISUAL QA GATE`):** Mandates 3-second cold-eyes operational comprehension (closed-loop `Total == Active + Problematic` with per-item reasons, step pause vs full recheck cycle, DB + storage footprint, platform split), blocks raw list textareas & native `<select>`, and enforces `1440px` + `390px` Retina QA across all **15 DOM geometry & UX comprehension metrics (`=== 0`)**. |

---

## Cognitive Lifecycle Architecture

```mermaid
flowchart LR
  U["User Prompt"] --> PI["PreInvocation Cognitive Escalator\nRootCausePolicy (Always-On First-Principles Kernel + 8 Modes)\nScheduler & W>1 Pool Physics · Bottleneck Execution · Recurring Bug\nCausal Falsification · 5-Boundary Sim · Dashboard IA · Clarity · Human Voice"]
  PI --> M["Unthrottled Frontier Reasoning\n+ Always-On rules/AGENTS.md"]
  M --> PT["PreToolUse Action Guards\nDialoguePolicy · ContextSignalGuard\nShellCommandPolicy · FileAuthoringPolicy\nInfraSecurityPolicy · AiFootprintPolicy\nLongFileReadGuard · BrowserWorkflowPolicy"]
  PT --> T["Tool Execution"]
  T --> S["Compiler-Grade Stop Verification\nPythonCallSignatureVerifier · CodeHallucinationScanner\nAstAndVulnerabilityScanner (Async & Atomic-Lock Gates) · CitationLinkVerifier\n15-Metric Visual QA · NoStallingGate · BottleneckEliminationGate\nSelfContradictionGate · HumanVoiceGate · ExplanationClarityGate · ZombieTaskGate"]
  S -->|Defect Caught -> Deterministic Self-Repair| M
  S -->|100% Root-Cause Verified on Pass 1| R["Principal-Grade Delivery"]
```

---

## Bundled Components

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Always-On Rules** | `rules/AGENTS.md` | Compact (`~21 KB`, zero loader truncation) Principal Systems Architecture, Abductive-Deductive Causal Falsification, 5-Axis Product Physics, OWASP Top 10+, Apple HIG, and Zero-AI-Footprint rules. |
| **Lifecycle Hooks** | `hooks.json` -> `scripts/guard.py` -> `hooks/*.py` | 15 modular OOP cognitive, zero-false-positive slash-command auto-routing (`/goal`, `/boost`, `/security-review`, `/product-ui-ux-qa`, `/production-engineering`, `/project-guru`, `/plan`, `/grill-me`, `/run-workflow`, `/teamwork`, `/learn`, `/schedule`, `/browser`, `/compact`, plus installed workspace/plugin skills), and static-verification engines across `PreInvocation`, `PreToolUse`, and `Stop`. |
| **Subagent** | `agents/principal-auditor.md` | Independent adversarial line-by-line Architecture, Concurrency, Security & UX Auditor (`principal-auditor`) running at full `inherit` model capability. |
| **Skill: `/production-engineering`** | `skills/production-engineering/SKILL.md` | End-to-end production lifecycle runbook: optimistic DB leases, CAS fencing, 3-state external health, zero-data-loss cutover, and deprecation locks. |
| **Skill: `/product-ui-ux-qa`** | `skills/product-ui-ux-qa/SKILL.md` + `scripts/audit_dom_geometry.js` | Operational dashboard information architecture ("3-second cold-eyes comprehension"), Apple-grade visual hierarchy, optical centering, structured `+ Add` list editors, mobile bottom sheets, and 15-metric automated DOM & KPI comprehension auditor. |
| **Skill: `/security-review`** | `skills/security-review/SKILL.md` | Adversarial OWASP Top 10+ review & negative resilience testing (IDOR, RLS, SSRF, race conditions, prototype pollution, human-friendly rate limiting). |
| **Skill: `/project-guru`** | `skills/project-guru/SKILL.md` | Deep whole-codebase line-by-line mastery protocol for explicit full-repository audits. |

---

## Verification & Uninstall

Run the full cross-platform test suite (unit, AST call-signature, OWASP, production-trap, cognitive-escalation, hygiene, and installer roundtrip checks) and official Antigravity validator locally:

```bash
python3 scripts/test.py
agy plugin validate . --strict
```

**Uninstall:**
- **Antigravity CLI:** `agy plugin uninstall senior-standards`
- **macOS / Linux:** `./uninstall.sh` (or remove `~/.gemini/config/plugins/senior-standards`)
- **Windows PowerShell:** `.\uninstall.ps1` (or remove `%USERPROFILE%\.gemini\config\plugins\senior-standards`)

## License

Apache License 2.0 - see [LICENSE](LICENSE).
