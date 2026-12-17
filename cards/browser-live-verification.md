id: browser-live-verification
when: Inspecting live websites, web apps, mail, portals, localhost UI, or when challenged about browser access
concepts: browser_live_tabs, browser_challenge
tools: [call_mcp_tool]
paths: []
code: ["chrome_open_tab", "chrome_open_tabs", "chrome_read_page"]
pinned: false
checked_by: browser_workflow_policy,stop_gate
---
IMMEDIATE BROWSER SELF-VERIFICATION MANDATE: Use `chrome-bridge_local_chrome` MCP tools directly (`chrome_list_tabs`, `chrome_open_tabs`, `chrome_read_page`, `chrome_find`, `chrome_click`) - NEVER ask the user what a webpage responded or tell them to click non-secret browser UI for you. Open multi-item targets in parallel `chrome_open_tabs` waves (never hub-and-spoke in 1 tab), exhaust on-page search (`2-3` native-language root queries + Actions/Settings menus) before claiming any feature is absent, and finish with `chrome_detach({})` only in the root agent (subagents detach only their own `tabId`).
