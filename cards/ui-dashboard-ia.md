id: ui-dashboard-ia
when: Building or redesigning operational dashboards, monitoring panels, admin consoles, analytics screens, or status pages
concepts: dashboard_ia, ui_viewport_hig
tools: [write_file, edit_file]
paths: ["dashboard", "admin", "monitor", "analytics", "status"]
code: ["kpi", "metric-card", "stat-card"]
pinned: false
checked_by: visual_qa_verifier
---
PRODUCT INFORMATION ARCHITECTURE & COLD-EYES COMPREHENSION PROTOCOL: Zero CSS clipping is useless if a newcomer cannot grasp the live system in 3 seconds: (1) CLOSED-LOOP INPUT ACCOUNTING: `Total Supplied == Actively Monitored Right Now + Problematic/Skipped`, with drill-down listing every skipped record and its human reason; (2) UNAMBIGUOUS TIMING: Separate active-now count, inter-item step pause, and dynamic full-pass cycle ETA (`~ N_active * dt_step / W`) per platform; (3) VERIFIED DB OUTPUT, STORAGE FOOTPRINT (MB/GB) & PLATFORM SPLIT; (4) SELF-EXPLANATORY KPI SUBTITLES (`unexplainedKpiCardCount === 0`).
