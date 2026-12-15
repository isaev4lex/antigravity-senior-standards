id: web-form-combobox-phone
when: Filling or submitting web forms, job/ATS applications, signup/checkout flows, ARIA combobox dropdowns, or paired country dial-code and phone inputs
concepts: web_form_combobox, browser_live_tabs
tools: [call_mcp_tool]
paths: []
code: ["chrome_select_option", "chrome_type", "chrome_upload_file"]
pinned: false
checked_by: browser_workflow_policy,stop_gate
---
UNIVERSAL WEB FORM, COMBOBOX & SPLIT-PHONE PHYSICS: (1) Call 1-step `chrome_select_option` on both native `<select>` and custom ARIA `[role='combobox']` (Country, Dial Code, Location/City, State, School) - it opens the control, filters with `pressEnter=false`, and clicks `[role='option']` (NEVER press `Enter` blindly on a combobox); (2) PAIRED `[Country / +code] + [Phone]` CONTROLS: Select the dial-code option in Country FIRST, then type ONLY local national digits (WITHOUT repeating `+<country_code>`) into Phone; (3) Re-read via `chrome_read_page` before and after `Submit` to verify untruncated `value='...'`, `0` `(invalid)` errors, and an explicit confirmation receipt.
