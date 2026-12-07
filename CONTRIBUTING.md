# Contributing to Senior Standards

Contributions that sharpen universal engineering reasoning, security verification, cross-platform reliability, or token efficiency are welcome.

## Design Invariants

1. **100% Universal & Domain-Agnostic:** Every rule, skill, and lifecycle hook must apply cleanly across any user, natural language, operating system (`macOS`, `Linux`, `Windows`), and tech stack - zero personal paths, zero hardcoded domains, and zero single-language lock-in.
2. **Zero External Dependencies:** Hooks must use only the Python 3.9+ standard library (`< 50ms` CLI execution latency).
3. **Code Hygiene:**
   - Modules `<= 650` lines, functions `<= 140` lines, control-flow nesting depth `<= 6`.
   - 100% English identifiers, docstrings, and minimal *why*-only comments.
   - Zero literal `U+2014` em-dashes (`-` only).

## Verification Before Submitting a PR

Run the full cross-platform test suite and Antigravity plugin validator:

```bash
python3 scripts/test.py
agy plugin validate . --strict
```
