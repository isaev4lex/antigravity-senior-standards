---
name: product-ui-ux-qa
description: >-
  Universal Apple-grade UI/UX, product psychology, optical centering, active-tab contrast, structured
  list editors, Frosted Glass, uniform corner-radius, and mandatory unblurred Retina self-QA runbook
  for web apps, dashboards, extensions, forms, modals, and mobile screens. Activate whenever building,
  redesigning, or editing any UI component, HTML, CSS, or frontend JS/TS.
---

# Universal Apple-Tier Product UI, Visual Psychology & Retina Self-QA Runbook

Use this skill whenever building, redesigning, or modifying **any user interface** across any project.

## 0. Human Interaction Physics, Concurrent Sovereignty & Ecosystem Parity (Supreme UX Laws)

1. **Stationary Click Targets (Zero Runaway UI):** Interactive controls (`Stop`, `Panel`, `Close`, buttons, menus) MUST remain 100% stationary when the user's pointer approaches or hovers them.
2. **Zero Focus, Tab, Input, or Scroll Hijacking:** Background tab creation, live polling/auto-refresh ticks, and stream updates MUST run silently without stealing focus, resetting open drawers/filters/inputs, or yanking scroll position.
3. **View Toggle != State Destruction:** Closing or hiding a panel, drawer, modal, or window (`x`, `Esc`, tab reload, Service Worker sleep/wake) is a visibility toggle, NEVER a delete command. Destroy state ONLY on explicit destructive user actions (`Ungroup`, `Delete`, `Reset`).
4. **1 Turn = 1 Cohesive Card (Stream Coalescing):** Coalesce intermediate progress updates of a turn into one live-updating turn container rather than spamming separate chat bubbles.
5. **100% Host & Apple Ecosystem Parity:** Support `.heic`/`.heif`/`.avif`/`.mov` + extensionless UTF-8 files dynamically, `Cmd+V` paste + drag-and-drop + file picker, and `dir="auto"` where RTL/LTR mix.
6. **"3-Second Cold-Eyes Comprehension" Over Pixel Decoration (Operational Information Architecture Law):**
   - Passing `clipped === 0` CSS geometry on cryptic cards is a **total product failure** if a colleague opening the screen for the first time cannot understand how the system works without asking! Never slap CSS around random raw DB columns - answer the human's operational mental model directly on screen:
     - **Closed-Loop Input Accounting (`Total Supplied == Active Now + Problematic/Skipped`):** Never render an isolated `"Active: 1,280"` count without its denominator (`out of 3,157 total supplied`) and a dedicated, filterable **Problematic / Excluded** view showing **every broken/skipped record with its exact human-readable reason** (e.g. *"No platform links provided"*, *"Private/404 profile"*, *"Session expired"* - never silent drops or generic `"error"`).
     - **Unambiguous Scheduler & Pacing Mechanics:** Whenever background workers, polling, queues, or rate-limit waits exist, explicitly separate in plain language: (a) **actively checked right now** (live in-flight state), (b) **step-to-step pacing delay** (*how long a worker waits after one item before moving to the next item*), and (c) **per-item re-check interval** (*how long until the same item is checked again*), broken down per platform/channel with `"Last checked ... ago / Next check in ..."` indicators so nobody confuses step pause with cycle cooldown.
     - **End-to-End Output, Storage Footprint & Platform Split:** Always show **verified valid records saved in DB**, **actual disk / object-storage space occupied** (MB/GB + growth rate), and a **per-platform / per-category breakdown**.
     - **Self-Explanatory KPI Subtitles (`unexplainedKpiCardCount === 0`):** Every `.kpi-card` / `.stat-card` / `.metric-card` MUST include `>= 3` explanatory words (clear human title + denominator/context subtitle - never naked 1-word `"Targets: 1280"` boxes).

## 1. Visual Psychology, Optical Axis & Component Gestalt (Zero Amateur Admin Slop)

1. **True Optical Centering & Header Balance:**
   - NEVER place `[Brand] - [Nav] - [Right controls]` inside `display: flex; justify-content: space-between`: unequal left/right widths push middle navigation visibly off-center (`offCenterHeaderCount > 0`).
   - Either lock exact mathematical centering with `display: grid; grid-template-columns: 1fr auto 1fr` (`justify-self: start / center / end`), OR keep the top bar cleanly 2-zone (`Brand` left, `User identity + Sign out` right) and place primary view tabs centered or container-aligned in the page body below.
2. **Authenticated Identity Context (Never a Bare `"Sign out"`):**
   - Authenticated headers/sidebars MUST show **who** is signed in (avatar/monogram + username/role chip or account menu containing `Sign out`) - never render a faceless standalone `Sign out` button.
3. **Unmistakable Active Tab & Segmented Filter Highlight:**
   - Every `[role="tablist"]`, segmented control, and filter pill group (`Users / Activity Log`, `All / Online / Offline`) MUST give the active item an unmistakable elevated pill plate, crisp border/shadow, and high-contrast foreground text (`>= 25` RGB surface delta over the track; `unhighlightedTabGroupCount === 0`).
4. **Visual Gestalt - Separate Selection Options from Execution Triggers:**
   - NEVER style format/mode choices (`Invite / Windows .exe / Ubuntu .deb`) and execution/reset actions (`Reissue invite`, `Reset device`) as identical loose pills stacked in the same card.
   - Group format/mode choices into ONE unified segmented control or radio group (`Package format`), visually separated above a distinct action bar: one primary CTA (`Download / Issue`) and clearly differentiated secondary/destructive actions (`Reset bound device...`).
5. **Data-First Status Sections & Calm Table Rows (Zero Orphaned Button Boxes):**
   - Never create a `"Session & Status"` card whose body is just naked buttons (`Disable`, `Drop session`) with zero live state. Render structured human-readable status rows first (`Account status`, `Bound hardware/device`, `Active tunnel / Last seen`) paired inline with contextual actions, and hide or disable `Drop active session` when no session is active.
   - Keep table rows calm and scannable: row click or one clean `Manage` action opens the detail drawer; never repeat secondary/destructive `Disable`/`Delete` boxes on every row next to `Manage`.
6. **Structured `+ Add` Repeater Lists (BANNED: Raw Newline `<textarea>`):**
   - NEVER force users to edit lists of hosts, domains, IPs, CIDRs, URLs, emails, or rules inside a raw `"one per line"` `<textarea>` (`rawListTextareaCount === 0`).
   - Always build an interactive structured list: validated item rows/chips with type badge (`Domain` / `CIDR`) + `x` remove, plus an **`+ Add host` row/button** with instant live format validation, multi-line paste splitting, and clear `Save` feedback.
7. **Human Product Copy (Zero Backend Enum Leaks):**
   - NEVER expose raw enum keys or cryptic parenthetical counts (`a - List (2)`, `b - Office LAN`, `c - Full tunnel`, `user_disable`, `snake_case`) in UI badges (`enumLeakCount === 0`). Write clean human labels (`Split tunnel` + `2 hosts` pill).
8. **Complete Sub-State Thoughtfulness (`Cancel` + `Esc` + Counts + Zero Duplicate Nav):**
   - Every inline creator (`+ Add`), inline edit, drawer form, or modal MUST include **both** a primary submit (`Save` / `Add`, disabled when invalid or submitting) **and** an explicit `Cancel` button + `Esc` handler that closes only the active sub-form (never trapping the user or closing the whole parent drawer!).
   - Show live counts inside filter tabs (`All 12`, `Online 3`, `Offline 9`), give specific toast/inline feedback naming the affected item, and never put a `"Back to X"` button next to a visible `"X"` tab on the same bar.
9. **True Multi-Device Adaptive Architecture (`360px` iPhone -> `768px` Tablet/Split -> `1440px` Desktop):**
   - **Zero Lazy Horizontal-Scroll Tables on Mobile:** Multi-column tables (`>= 4` columns) MUST convert into clean stacked mobile cards below `720px` (`unadaptedWideTableCount === 0`) so users never swipe sideways across 5 columns to reach actions.
   - **Mobile Bottom Sheets (`< 640px`):** Floating desktop side-drawers convert into full-width bottom sheets (`inset: auto 0 0 0`, `max-height: 92dvh`, `border-radius: 20px 20px 0 0`, `padding-bottom: max(16px, env(safe-area-inset-bottom))`).
   - **Single-Row Scrollable Pill Tracks & Full-Width Mobile Search:** Segmented filter/tab tracks use `flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none` (**never** `flex-wrap: wrap` breaking a pill container into 2 stacked rows; `wrappedSegmentedControlCount === 0`), while stacked search inputs expand to `max-width: none; width: 100%`.
   - **Zero iOS Focus Auto-Zoom & Real Touch Targets:** All `<input>`/`<textarea>` elements keep `font-size >= 16px` below `640px` (`iosZoomInputCount === 0`), and all interactive targets keep `>= 32x32px` on desktop and `>= 44x44px` on `< 768px` / `@media (pointer: coarse)` (`tinyTargetCount === 0`).

## 2. Apple Craft, Radii, Frosted Glass & Control Hygiene

- **Unified Corner-Radius Scale & Frosted Glass:** One shared radius token scale across cards/drawers/modals/popovers (`outer = inner + padding`) + shared Frosted Glass (`backdrop-filter: blur(...) saturate(...)`, `1px` inner highlight border, `prefers-reduced-transparency` fallback).
- **Equal 4-Side Whole-Pixel Insets & Motion:** `top == bottom == side` on every nested icon/badge/chevron; `:active` `scale(0.98)`; spring curves (`cubic-bezier(0.22, 1, 0.36, 1)`, `200-380ms`); `prefers-reduced-motion`.
- **Zero `<select>`, 100% Live Data, Zero Redundancy:** Custom accessible popovers only (`nativeSelectCount === 0`); dynamic backend data; `1`-click entry; one control = one place; hide `<= 1`-item lists; single centered form column; crisp single-family SVG icons (`>= 16-18px` in `>= 32-36px` desktop / `44x44px` touch targets); zero system emojis; `clippedCount === 0`.

## 3. Mandatory Unblurred Multi-Surface Retina Self-QA (Enforced by `Stop` Hook)

Before ending your turn after **any** UI/HTML/CSS/frontend edit (unless the user explicitly opted out):
1. **Use `chrome-bridge_local_chrome` MCP Directly When Installed (Zero Ad-Hoc Playwright / Zero Isolated `browser` Subagent):**
   - Whenever `chrome-bridge_local_chrome` is available, open the live `http://127.0.0.1:<port>/...` URL via `chrome_open_tab` (never install/spawn Playwright, Puppeteer, or Selenium, and never delegate to the isolated built-in `browser` subagent; fall back to `browser` subagent only if `chrome-bridge_local_chrome` is not installed).
   - Switch viewports cleanly via `chrome_cdp` (`method: "Emulation.setDeviceMetricsOverride"`, `params: { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false }` for Desktop and `{ width: 390, height: 844, deviceScaleFactor: 2, mobile: true }` for Mobile).
2. **Run Automated DOM & UX Geometry Audit at BOTH `1440px` Desktop AND `390px` Mobile:** Evaluate [scripts/audit_dom_geometry.js](./scripts/audit_dom_geometry.js) via `chrome_eval` at both widths and verify **all 15 defect metrics equal `0`** (`pageHorizontalOverflowPx`, `nativeSelectCount`, `clippedCount`, `offViewportCount`, `tinyTargetCount`, `asymmetricInsetCount`, `offCenterHeaderCount`, `orphanedSignOutCount`, `unhighlightedTabGroupCount`, `wrappedSegmentedControlCount`, `iosZoomInputCount`, `unadaptedWideTableCount`, `rawListTextareaCount`, `enumLeakCount`, `unexplainedKpiCardCount`).
3. **Capture & Read UNBLURRED `2x` Retina Screenshots Across Desktop + Mobile + Drawers, Then Clean Up:**
   - Screenshot 1 (`chrome_screenshot` `format: "png"`, `savePath: "<artifact_dir>/qa_desktop_2x.png"`): Desktop (`1440px`) main page **without** any modal/drawer backdrop blur obscuring it.
   - Screenshot 2 (`savePath: "<artifact_dir>/qa_mobile_2x.png"`): Mobile (`390px`) main page + mobile bottom-sheet drawer verifying stacked cards, touch targets, and zero overflow.
   - Screenshot 3+: Every modified drawer, modal, inline `+ Add` sub-form (verifying `Cancel` + validation), and scrolled lower section, inspected via `read_file`, followed by `chrome_close_tab` on temporary QA tabs and `chrome_detach({})`.
