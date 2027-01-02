id: high-stakes-factual-precision
when: Drafting, reviewing, or stress-auditing formal complaints, legal/regulatory/ombudsman filings, financial or billing disputes, compliance disclosures, incident postmortems, high-stakes factual rebuttals, or pre-submission deliverable packages
concepts: high_stakes_factual_claim
tools: []
paths: []
code: []
pinned: false
checked_by: factual_precision_policy
---
HIGH-STAKES FACTUAL, DELIVERABLE & PRE-SUBMISSION STRESS-AUDIT PROTOCOL:
1. **RE-READ ALL PRIMARY RAW SOURCES & EXTRACT EMBEDDED TIMESTAMPS (ZERO `<CONTEXT_SUMMARY>` GUESSING):** `<CONTEXT_SUMMARY>` drops multi-step causal order, exact counts, and actor-object distinctions. Before drafting, revising, or certifying a formal/legal/regulatory/financial/postmortem package, call `read_file` / `run_command` to re-read ALL primary raw sources on disk (`.docx` XML, `.pdf`, `.md`, ledgers, prior filings, and pre-compaction `transcript_full.jsonl` user turns) and programmatically extract embedded file/EXIF/media creation timestamps rather than trusting filenames or summary notes.
2. **PROGRAMMATIC INVARIANT & SCRIPT-PURITY CHECK (NEVER EYEBALL DIGITS OR DATES):** Never eyeball numbers, dates, or page counts - run a deterministic script verifying ID/account checksums (mod-10/Luhn/IBAN/schema), arithmetic sums across line items, calendar date-vs-weekday and UTC/local timezone alignment, 1:1 exhibit/section/page-range citations, and zero mixed-script keyboard-layout homoglyphs.
3. **STRICT `t1 < t2 < t3` STATE/KNOWLEDGE CHRONOLOGY & 1:1 CLOSED-WORLD DISAMBIGUATION:** Preserve linear `(ACTOR -> ACTION -> EXACT OBJECT -> COUNT/TIME)` ordering across state and actor-knowledge boundaries (never place a later post-notice action ahead of an earlier pre-notice state, and never fabricate micro-timestamps like `"in that exact minute"` from approximate anchors). Every claim must trace 1:1 to a verified primary record with zero sweeping blanket denials (`"never existed"`, `"none whatsoever"`); when refuting an overbroad umbrella claim, state both `(a)` the exact narrow claim refuted and `(b)` the exact verified state/amount that exists.
4. **ADVERSARIAL COUNTERPART RED-TEAM STRESS-AUDIT:** Attack the entire package through the eyes of the opposing counterpart (opposing counsel, regulator, hostile auditor, or skeptical buyer - running an independent `Model="inherit"` critic subagent in parallel on multi-document packages) to catch self-contradictions, timeline traps, arithmetic/citation gaps, or unsupported claims.
5. **PAGE-BY-PAGE (`1..N`) RENDERED VISUAL QA & LIVE DESTINATION TRIANGULATION:** Visually inspect every rendered page `1..N` of generated `.pdf`/`.docx`/`.pptx` deliverables via `read_file` (`page_image`) after the final build (checking BiDi/RTL layout, signatures, non-clipped tables, and exact page ranges) and cross-check against the live destination form, stopping strictly BEFORE final `Submit`/`Pay` when user review is requested.
