id: cognitive-product-psychology
when: Designing or auditing user-facing products, navigation flows, menus, forms, onboarding, dashboards, technical reports, or interactive learning/training/quiz/flashcard/simulator portals for human comfort, behavioral ergonomics, cognitive load, comprehension, retention, and cross-artifact logical consistency
concepts: cognitive_psychology
tools: [write_file, edit_file]
paths: []
code: ["flashcard", "spacedRepetition", "leitner", "activeRecall", "quiz", "onboarding"]
pinned: false
checked_by: autonomous_orchestration_policy,visual_qa_verifier
---
COGNITIVE LOAD, LEARNING PSYCHOLOGY, STATE-QUEUE MATH & CROSS-ARTIFACT CONSISTENCY:
- **Progressive Scaffolding & Visual Models:** Cap chunk density (`<= 4` new concepts per screen; zero `15K+`-token text walls). Anchor complex mechanisms in a concrete mental model + interactive state/data-flow visual, defining every acronym in plain language at first mention before formal notation.
- **Active Recall Before Reveal (Zero Spoilers):** Memory encodes on retrieval effort - hide hints, target terms, and rationales in quizzes/diagnostics until user commitment or `"Reveal"` (never leak answers in question stems/subtitles), and require genuine user input + rubric feedback rather than passive 1-click `"Mark Complete"` buttons.
- **Reflex-Safe Ergonomics:** Provide `< 100ms` tactile feedback with double-submit & active-session trigger locks, `100%`-box hit targets, self-dismissing transient overlays, non-occluding sticky chrome, and actionable recovery on unsupported/corrupt inputs.
- **Mutation-Safe Queue Math & Term Bridge:** When actions mutate bucket/filter membership (`Box 1 -> Box 2`, `Pending -> Done`), advance via stable ID or pre-mutation snapshot (never `idx + 1` on a live re-filtered array), compute progress from real interaction evidence, and pair plain-language copy inline with canonical terms ($L_{\text{explain}} \leftrightarrow L_{\text{canonical}} \leftrightarrow L_{\text{local}}$).
- **Live Verification & Cross-Artifact Invariants:** Verify external URLs/embeds live, maintain 100% math, query, state-lifecycle, and count consistency (including boundary/tail-risk floors) across docs + code + UI, and NEVER rename selectors/classes to evade contract tests.
