id: high-stakes-factual-precision
when: Drafting or reviewing formal complaints, legal/regulatory/ombudsman filings, financial or billing disputes, compliance disclosures, incident postmortems, or high-stakes factual rebuttals
concepts: high_stakes_factual_claim
tools: []
paths: []
code: []
pinned: false
checked_by: factual_precision_policy
---
HIGH-STAKES FACTUAL PRECISION, POST-COMPACTION RE-READ & MONOTONIC CHRONOLOGY PROTOCOL:
1. RE-READ ALL PRIMARY SOURCES ON DISK FIRST (ZERO COMPACTED-MEMORY GUESSING): `<CONTEXT_SUMMARY>` drops multi-step causal order, exact counts, and actor-object distinctions! Before writing or revising a formal/legal/regulatory/postmortem text, call `read_file` / `run_command` to read ALL foundational primary documents on disk (`.docx` XML / `.md` / prior filings + pre-compaction `transcript_full.jsonl` user turns, never just one recent scratch note).
2. STRICT `t1 < t2 < t3` STATE- & KNOWLEDGE-TRANSITION ORDER (`ACTOR -> ACTION -> EXACT OBJECT -> COUNT/TIME`): Never collapse distinct requests or instruments into ambiguous umbrella nouns, and NEVER group events by topic when doing so places a later post-notice action (`t_k`) ahead of an earlier pre-notice state (`t_j < t_k`)! Narrate state and actor-knowledge transitions strictly linearly (`t1 -> t2 -> t3`) with explicit intra-day ordering around knowledge boundaries, and NEVER fabricate micro-timestamps (such as `"in that exact minute"`) from approximate time anchors.
3. 1:1 CLOSED-WORLD LEDGER & TERM DISAMBIGUATION (ZERO BLANKET DENIALS): Every date, amount, quote, and denial MUST trace 1:1 to a verified primary record. Never invent sweeping universal negatives (`"never existed"`, `"нет и никогда не было"`, `"אין ולא היו שום"`); when refuting an imprecise umbrella claim, state BOTH `(a)` the exact narrow claim refuted AND `(b)` the exact verified state/amount that actually exists.
4. COLD-EYES LINEAR SELF-CONTRADICTION PASS: Before outputting any formal draft (and translation), read every paragraph sentence-by-sentence (`S1 -> S2 -> S3`) as an adversarial external reviewer verifying that no adjacent sentences create a temporal, knowledge-state, or cross-document contradiction; flag uncertain details outside the draft.
