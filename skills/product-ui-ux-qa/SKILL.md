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
7. **Behavioral Comfort, Transient Overlay Lifecycle & Fitts's-Law Motor Ergonomics (`openTransientOverlayCount === 0`, `deadZoneMenuRowCount === 0`):**
   - **Auto-Close Transient Overlays on Every Human Dismissal Signal:** Real users expect menus to get out of their way immediately after a choice. Every dropdown, avatar/account submenu, notification/search popover, CSS `:hover`/`:focus-within` menu, `<details>` disclosure, drawer, and modal MUST close immediately on:
     - **Clicking any navigation link, route/tab switch, or action item inside it:** In persistent-shell SPA / PJAX / HTMX / Turbo / `#hash` / `pushState` apps where `<header>` stays mounted across swaps, never rely on raw CSS `:focus-within` or `:hover` alone - blur focused descendants **and** suppress stationary-cursor `:hover` / `group-hover` reopen until `pointerleave` so the submenu never hangs open over the destination page!
     - **Outside `pointerdown` / click & trigger re-click** (toggling cleanly without focus-latch traps),
     - **`Escape` key (*"1 Escape = 1 Topmost Layer"*):** Claim `Escape` (`preventDefault` / capture stack) so closing a child share/tip/kebab popover never simultaneously closes an underlying parent modal or drawer,
     - **Sibling overlay hover/open** (mutual exclusion across sibling header/row menus),
     - **Route, history & cache transitions** (`popstate`, `hashchange`, `beforeSwap`, `beforeHistorySave` DOM snapshots) so Browser Back/Forward never resurrects an open menu/sheet from cached HTML, all scroll locks route through ONE shared lock manager (never raw competing `body.style.position = 'fixed'` writes that jump scroll to `0`), and focus traps keep live toast/incoming-call docks non-inert!
   - **Persistent-Shell Route Sync, Tab Scroll Stability & Full-Row Hit Targets:** Dynamically sync active nav highlights (`aria-current="page"`) in persistent headers after soft swaps (never hardcode one menu item permanently active!), preserve vertical scroll position and skip hero re-entry animations on in-page `?tab=` / `?filter=` switches, include all sticky bars in `scroll-margin-top` for `#anchor` jumps, use `form.requestSubmit()` (not `form.submit()`) so soft-nav listeners work in Safari/Firefox, and make `100%` of every menu/banner row clickable (`display: flex; width: 100%` on `<a>`/`<button>`, zero dead padding zones).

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
- **Desktop Workspace vs. Form-Column Psychology (`squeezedWorkspaceCount === 0`, `oversizedFormControlCount === 0`, `oversizedActionButtonCount === 0`, `divorcedLabelHintCount === 0`):**
  - **Multi-pane workspaces & data dashboards** (`sidebar + feed`, multi-column editors, KPI grids, tables) size to `~880-1152px` on desktop (`100%` stacked `< 768px`), never crushed into `<= 520px` strips under wide heroes.
  - **Forms, settings, and profile editors OBEY COGNITIVE FORM PSYCHOLOGY:** center single-column forms at **`~540-640px`** (`max-width: 38-40rem`) - NEVER stretch `<input>`, `<select>`, or `[role="combobox"]` controls across `700-1100px` full-screen desktop spans (`oversizedFormControlCount === 0`: max `660px` for any single-line control, max **`240-330px`** for numeric/price/rate/date/height/code fields so control width matches expected value length!).
  - **Compact Desktop CTAs & Foveal Label-to-Hint Proximity:** Keep desktop form/card action buttons compact (`120-220px`, e.g. right-aligned `Cancel + Save` pairs at the end of the form footer; max `420px` outside narrow modals - never `500px` stretched billboard bricks; `oversizedActionButtonCount === 0`, full-width halves only on `< 640px` phones and narrow dialogs). Keep field qualifiers/hints (`optional`, `cm`, `pick 2+`) inline next to the label title (`<= 180px` horizontal gap; NEVER fling hints `250-900px` away to the far right edge with `justify-content: space-between`; `divorcedLabelHintCount === 0`). Never render duplicate balance/status readouts or repeated policy paragraphs on the same screen.
- **Focused Screen Chrome, CTA Balance & Font Preservation (`orphanedButtonRowCount === 0`, `failedFontCount === 0`):** Preserve baseline fonts, heading hierarchy, flat/palette laws, and chrome boundaries when refactoring existing UIs (never dump full logged-in search bars/navbars onto focused auth/checkout screens or swap editorial/display headers for plain `.settings` headings). Align standalone form CTA bars cleanly (compact right-aligned footer pair or centered/matched inside narrow auth cards).
- **Device & Platform Appropriateness (`desktopMobilePromptLeakCount === 0`):** NEVER show mobile `"Add to home screen / Install app / one-tap access"` banners on laptop/desktop mouse browsers; gate home-screen/install prompts strictly to mobile/tablet touch environments.
- **Zero `<select>`, 100% Live Data, Zero Redundancy:** Custom accessible popovers only (`nativeSelectCount === 0`); dynamic backend data; `1`-click entry; one control = one place; hide `<= 1`-item lists; crisp single-family SVG icons; zero system emojis; `clippedCount === 0`.

## 3. Mandatory Adversarial Unblurred Retina Self-QA (Enforced by `Stop` Hook)

Before ending your turn after **any** UI/HTML/CSS/frontend edit (unless the user explicitly opted out):
1. **Use `chrome-bridge_local_chrome` MCP Directly When Installed (Zero Ad-Hoc Playwright / Zero Isolated `browser` Subagent):**
   - Open the live rendered page (`chrome_open_tab`, never Playwright/Puppeteer or `browser` subagent).
   - Switch viewports cleanly via `chrome_cdp` (`method: "Emulation.setDeviceMetricsOverride"`, `params: { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false }` for Desktop and `{ width: 390, height: 844, deviceScaleFactor: 2, mobile: true }` for Mobile).
2. **Walk Interactive Human Flows Live, Then Run Automated DOM & UX Geometry Audit at BOTH `1440px` Desktop AND `390px` Mobile:**
   - Never run passive zero-click screenshot tourism! On interactive templates/components/scripts, actively click triggers, open menus/popovers/modals, click navigation/action items, and test `Escape` + outside-click dismissal via `chrome_click` / `chrome_press_key` / `chrome_type` to verify menus close cleanly across route/HTMX/SPA transitions, active nav updates, and scroll stays unlocked.
   - Evaluate [scripts/audit_dom_geometry.js](./scripts/audit_dom_geometry.js) via `chrome_eval` (including **after** interactive clicks/navigation!) at both widths across EVERY modified page/modal and verify **all 24 defect metrics equal `0`** (`pageHorizontalOverflowPx`, `nativeSelectCount`, `clippedCount`, `offViewportCount`, `tinyTargetCount`, `asymmetricInsetCount`, `offCenterHeaderCount`, `orphanedSignOutCount`, `unhighlightedTabGroupCount`, `wrappedSegmentedControlCount`, `iosZoomInputCount`, `unadaptedWideTableCount`, `rawListTextareaCount`, `enumLeakCount`, `unexplainedKpiCardCount`, `squeezedWorkspaceCount`, `desktopMobilePromptLeakCount`, `orphanedButtonRowCount`, `oversizedFormControlCount`, `oversizedActionButtonCount`, `divorcedLabelHintCount`, `openTransientOverlayCount`, `deadZoneMenuRowCount`, `failedFontCount`).
3. **Capture, Actually Open via `read_file` & Critically Audit EVERY Screenshot ("Guilty Until Proved Clean"):**
   - Save PNGs at BOTH `1440x900 @ 2x` and `390x844 @ 2x` via `chrome_screenshot` **AND call `read_file` on EVERY saved `.png`** (taking a screenshot without `read_file` is blind and blocked by the `Stop` hook!).
   - Right after reading each PNG, perform an honest **5-point visual inspection** treating every screen as broken until verified clean: (a) container width proportion & zero dead voids vs adjacent sections, (b) exact font family/size/weight preservation vs baseline, (c) symmetrical CTA alignment without empty side holes, (d) zero mobile home-screen/app-install prompts on desktop, (e) clean mobile card/sheet stacking & readability. Close temporary QA tabs (`chrome_close_tab`) and run `chrome_detach({})`.
