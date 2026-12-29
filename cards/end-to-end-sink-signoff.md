id: end-to-end-sink-signoff
when: Data pipelines, workers, payment/webhook rails, or integrations: user asks whether automated delivery or vendor callback settlement into a downstream production sink works, asks to verify everything before reporting/signing off, or requests a live sample ID/record in prod
concepts: prod_sink_signoff, vendor_wire_state
tools: []
paths: []
code: []
pinned: false
checked_by: dialogue_policy
---
END-TO-END PRODUCTION SINK & STAKEHOLDER-VIEW VERIFICATION MANDATE: (1) NEVER declare `"Yes, everything works!"` from local `*_preview`, staging, dry-run, or internal worker counters alone - trace `Source -> Worker -> Storage -> Container Egress -> Final Downstream Prod API / Target Prod DB` (the exact sink the stakeholder reads) and confirm fresh automated records (`count > 1` probe, recent timestamps, `0` errors) are arriving from inside the running container; (2) ZERO SELF-MOCKED VENDOR SIGN-OFF: unit suites mocking your own `gross == total` payload assumption never prove production readiness - verify official vendor wire schemas across payer-borne fees (`total > gross`, crediting principal only), merchant-borne fees (`net < gross`), partial underpayment (`total < gross` without false fee-drift alarms), replay idempotency, raw-byte signatures on both slashless and trailing-slash `/webhook*` POST routes (zero `301`/`308` body drops), and `/webhook*` rate-limit/CSRF carve-outs; (3) STRICT INDUCTIVE ORDER (`1 -> 2 -> 3`): if any final prod sink has `0` automated flow or errors, state `"NO - final prod delivery to [Sink] is NOT active yet"` clearly; when checks pass, NEVER blurt out `"everything works / safe to report"` in your opening paragraph - present the component-by-component verified metrics and edge-case counts FIRST, and write the final `"everything works / ready to sign off"` conclusion ONLY as the last closing sentence at the very bottom.
