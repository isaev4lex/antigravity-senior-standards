id: end-to-end-sink-signoff
when: Data pipelines, workers, or integrations: user asks whether automated delivery into a downstream production sink works, or requests a live sample ID/record to verify in prod
concepts: prod_sink_signoff
tools: []
paths: []
code: []
pinned: false
checked_by: dialogue_policy
---
END-TO-END PRODUCTION SINK & STAKEHOLDER-VIEW VERIFICATION MANDATE: NEVER declare `"Yes, everything works!"` from local `*_preview`, staging, dry-run, or internal worker counters alone! (1) Trace `Source -> Worker -> Storage -> Container Egress -> Final Downstream Prod API / Target Prod DB` (the exact sink the stakeholder reads) and confirm fresh automated records (`count > 1` probe, recent timestamps) are arriving from inside the running container; (2) If any final prod sink has `0` automated flow, state `"NO - final prod delivery to [Sink] is NOT active yet"` upfront and wire it if prod operation was requested.
