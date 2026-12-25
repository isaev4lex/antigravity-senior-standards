id: ui-dashboard-ia
when: Building or redesigning operational dashboards, monitoring panels, admin consoles, analytics screens, or status pages
concepts: dashboard_ia, ui_viewport_hig
tools: [write_file, edit_file]
paths: ["dashboard", "admin", "monitor", "analytics", "status"]
code: ["kpi", "metric-card", "stat-card"]
pinned: false
checked_by: visual_qa_verifier
---
PRODUCT INFORMATION ARCHITECTURE & COLD-EYES COMPREHENSION PROTOCOL: Zero CSS clipping is useless if a newcomer cannot grasp the live system in 3 seconds: (1) CLOSED-LOOP INPUT ACCOUNTING: `Total == Active/Healthy + Queued + Problematic/Excluded`, with a filterable drill-down listing every failed/excluded item and its exact human-readable reason (zero silent drops); (2) UNAMBIGUOUS TIMING MECHANICS: Explicitly separate live in-flight concurrency, inter-step pacing pause, and dynamic full-cycle recurrence ETA (`~ N_active * dt_step / W`) per channel/domain; (3) END-TO-END PERSISTED OUTCOME, RESOURCE/STORAGE FOOTPRINT & DOMAIN BREAKDOWN; (4) SELF-EXPLANATORY KPI SUBTITLES (`unexplainedKpiCardCount === 0`).
