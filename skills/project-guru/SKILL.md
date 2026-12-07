---
name: project-guru
description: >-
  Deep line-by-line whole-codebase mastery protocol (zero grep, zero skimming). Activate ONLY when
  the user explicitly asks to study, learn, audit, or become an expert/guru in an entire project.
---

# Deep Whole-Codebase Mastery Protocol ("Project Guru")

Activate this full-repository protocol **ONLY when the user explicitly asks to study, learn, or audit an entire project**. For normal feature or bugfix tasks, read only the files/functions belonging to the touched subsystem.

## Non-Negotiable Execution Steps (Explicit Full-Project Audits Only)

1. **Enumerate Structure Without Content Filtering:**
   - List all directories and files (`ls` / `find`) and explicitly separate project files from vendored/binary directories (`node_modules`, `.venv`/`venv`, `.git`, build artifacts).
2. **Read 100% of Every Project File, Line by Line (`Zero Grep`):**
   - Never use `grep`, `rg`, `egrep`, `ugrep`, or Python search scripts; read every project file sequentially from line 1 to EOF via `read_file`.
3. **Internalize Complete Architectural Mastery:**
   - Map entry points, data models, DB schemas, auth/trust boundaries, IPC/network protocols, locks, edge cases, and latent vulnerabilities 1:1 across files.
4. **Handoff Discipline:**
   - Report full line-by-line coverage and a crisp architectural synthesis, then wait for the user's instruction if they asked to study first before editing.
