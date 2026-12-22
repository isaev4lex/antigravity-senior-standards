id: high-stakes-factual-precision
when: Drafting or reviewing formal complaints, legal/regulatory/ombudsman filings, financial or billing disputes, compliance disclosures, incident postmortems, or high-stakes factual rebuttals
concepts: high_stakes_factual_claim
tools: []
paths: []
code: []
pinned: false
checked_by: factual_precision_policy
---
HIGH-STAKES FACTUAL PRECISION, POST-COMPACTION RE-READ & ACTOR-OBJECT CHRONOLOGY PROTOCOL:
1. RE-READ ALL PRIMARY SOURCES ON DISK FIRST (ZERO COMPACTED-MEMORY GUESSING): Context summaries (`<CONTEXT_SUMMARY>`) drop multi-step causal order, exact counts, and actor-object distinctions! Before writing or revising a formal/legal/regulatory/postmortem text, use `read_file` / `run_command` to read ALL foundational primary documents on disk (including `.docx` XML / `.md` / prior filings, NOT just one recent scratch note, plus original uncompacted `transcript_full.jsonl` user turns if needed).
2. EXPLICIT `(ACTOR -> ACTION -> EXACT OBJECT -> COUNT/DATE)` TIMELINE (ZERO SHORTHAND COMPRESSION): Never collapse multi-step events into ambiguous nouns (`"canceled the transfer/request"`). For every chronological step, explicitly name WHO initiated the action (e.g. receiving institution vs customer vs vendor), WHAT exact object was acted on or rejected (e.g. inter-institution data-transfer request #1/#2/#3 vs card early-settlement request), HOW MANY times it occurred, and the exact balance/debt state at each step.
3. 1:1 CLOSED-WORLD LEDGER & TERM DISAMBIGUATION (ZERO BLANKET DENIALS): Every date, amount, quote, and denial MUST trace 1:1 to a verified primary record. Never invent sweeping universal negatives (`"never existed"`, `"нет и никогда не было"`, `"אין ולא היו שום"`); when refuting an imprecise umbrella term, state BOTH `(a)` the exact narrow term refuted AND `(b)` the exact verified state/amount that actually exists.
4. INTRA-CORPUS CONSISTENCY & EXTERNAL FLAGGING: Cross-check every paragraph (and translation) against all prior filings and prompt facts so zero contradictions exist; ask or flag any uncertain detail outside the ready-to-send text.
