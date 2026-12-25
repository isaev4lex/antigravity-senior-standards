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

## 0. Human Interaction Physics, Concurrent Sovereignty & Ecosystem Capability Parity (Supreme UX Laws)

1. **Stationary Click Targets (Zero Runaway UI):** Interactive controls (`Stop`, `Panel`, `Close`, buttons, menus) MUST remain 100% stationary when the user's pointer approaches or hovers them.
2. **Zero Focus, Tab, Input, or Scroll Hijacking:** Background tab creation, live polling/auto-refresh ticks, and stream updates MUST run silently without stealing focus, resetting open drawers/filters/inputs, or yanking scroll position.
3. **View Toggle != State Destruction:** Closing or hiding a panel, drawer, modal, or window (`x`, `Esc`, route change, tab reload, background suspension) is a visibility toggle, NEVER a delete command. Destroy state ONLY on explicit destructive user commands (`Delete`, `Remove`, `Reset`).
4. **1 Turn = 1 Cohesive Card (Stream Coalescing):** Coalesce intermediate progress updates of a turn into one live-updating turn container rather than spamming separate chat bubbles.
5. **End-to-End Host Ecosystem, Format, Codec & Browser Capability Parity (`brokenMediaCount === 0`):**
   - Never overfit an ingestion, preview, or export flow to a narrow 2-extension developer happy path, and never assume `<input accept>` or filename extensions guarantee browser decode support: mobile and desktop OS ecosystems produce native containers, codecs, color depths, EXIF orientations, Unicode/RTL filenames, and clipboard payloads that differ from universal web formats, and piping unverified `blob:`/raw streams directly into `<img>`, `<video>`, `<audio>`, or `<canvas>` causes silent black/broken states (`brokenMediaCount > 0`).
   - Reason across the **entire equivalence class** of real user inputs and target runtime capabilities: (a) classify files by real container magic bytes + MIME rather than trusting extensions or narrow whitelists, (b) bridge any gap between accepted user formats and cross-browser rendering by normalizing/transcoding non-universal formats client- or server-side with per-item loading skeletons **before** binding preview/crop/player sources (preserving orientation and web-streamable playback), (c) bind `onerror`/validation handlers on every media, embed, and upload sink so corrupt or unsupported inputs evict cleanly with an explicit, actionable human message (zero silent failures), and (d) support clipboard paste + drag-and-drop + picker parity and `dir="auto"` wherever mixed scripts/RTL appear.
6. **"3-Second Cold-Eyes Comprehension" Over Pixel Decoration (Operational Information Architecture Law):**
   - Passing `clipped === 0` CSS geometry on cryptic cards is a **total product failure** if a newcomer opening the screen for the first time cannot understand how the system works without asking! Never wrap CSS around raw DB columns - answer the human's operational mental model directly on screen:
     - **Closed-Loop Population Accounting (`Total == Active/Healthy + Queued + Problematic/Excluded`):** Never render an isolated `"Active: 1,280"` count without its denominator (`out of 3,157 total`) and a dedicated, filterable **Problematic / Excluded** view listing **every broken/skipped item with its exact human-readable reason** (never silent drops or generic `"error"`).
     - **Unambiguous Concurrency, Pacing & Recurrence Mechanics:** Whenever background workers, polling, queues, or rate-limit waits exist, explicitly separate in plain language: (a) **actively processed right now** (live in-flight state), (b) **inter-step pacing delay** (*wait between consecutive items*), and (c) **per-item recurrence interval** (*time until the same item runs again*), with `"Last run ... ago / Next run in ..."` context.
     - **End-to-End Persisted Outcome, Resource Footprint & Domain Breakdown:** Surface verified persisted results, relevant capacity/storage/cost footprint and growth rate where applicable, and a clear per-channel or per-category breakdown.
     - **Self-Explanatory KPI Subtitles (`unexplainedKpiCardCount === 0`):** Every `.kpi-card` / `.stat-card` / `.metric-card` MUST include `>= 3` explanatory words (clear human title + denominator/context subtitle - never naked 1-word stat boxes).
7. **Behavioral Comfort, Transient Overlay Lifecycle & Z-Layer Spatial Non-Occlusion (`openTransientOverlayCount === 0`, `deadZoneMenuRowCount === 0`, `fixedOverlayOcclusionCount === 0`):**
   - **Auto-Close Transient Overlays on Every Human Dismissal Signal:** Every dropdown, account/nav submenu, popover, CSS `:hover`/`:focus-within` menu, `<details>` disclosure, drawer, and modal MUST close immediately on:
     - **Clicking any navigation link, route/tab switch, or action item inside it:** In persistent-shell SPA / PJAX / HTMX / Turbo / `#hash` / `pushState` apps where `<header>` stays mounted across swaps, blur focused descendants **and** suppress stationary-cursor `:hover` / `group-hover` reopen until `pointerleave` so menus never hang open over destination views!
     - **Outside `pointerdown` / click & trigger re-click** (toggling cleanly without focus-latch traps),
     - **`Escape` key (*"1 Escape = 1 Topmost Layer"*):** Claim `Escape` (`preventDefault` / layer stack) so dismissing a child popover never simultaneously closes an underlying parent modal or drawer,
     - **Sibling overlay hover/open** (mutual exclusion across sibling menus),
     - **Route, history & cache transitions** (`popstate`, `hashchange`, `beforeSwap`, `beforeHistorySave` DOM snapshots) so Browser Back/Forward never resurrects a stale open overlay, all scroll locks route through ONE shared lock manager (never raw competing `body.style.position = 'fixed'` writes), and modal `inert` traps never silence high-priority live alert/session docks!
   - **Z-Layer Spatial Non-Occlusion, Concurrent State Locking & Full-Row Hit Targets:** Model the full cross-product of concurrent persistent/floating chrome (sticky headers/footers, active session/call/media/timer bars, bulk-action bars, FABs, toast stacks, expanded popovers): reserve dedicated layout/scroll-margin/safe-area clearance so zero navigation controls (`<` Back), identity avatars, action buttons, or resting `scrollY === 0` headings/avatars are ever covered or sliced under sticky/floating layers (`fixedOverlayOcclusionCount === 0`). Enforce idempotent state locking/morphing on initiation triggers while an action or live session is already pending/active, sync `aria-current="page"` dynamically across soft swaps, preserve scroll on in-page `?tab=`/`?filter=` switches, use `form.requestSubmit()`, and make `100%` of every menu/banner row clickable (`display: flex; width: 100%`, zero dead padding zones).

## 1. Visual Psychology, Optical Axis & Component Gestalt (Zero Amateur Admin Slop)

1. **True Optical Centering & Header Balance:**
   - NEVER place `[Brand] - [Nav] - [Right controls]` inside `display: flex; justify-content: space-between`: unequal left/right widths push middle navigation visibly off-center (`offCenterHeaderCount > 0`).
   - Either lock exact mathematical centering with `display: grid; grid-template-columns: 1fr auto 1fr` (`justify-self: start / center / end`), OR keep the top bar cleanly 2-zone (`Brand` left, `User identity + account menu` right) and place primary view tabs aligned in the page body below.
2. **Authenticated Identity Context (Never a Bare `"Sign out"`):**
   - Authenticated headers/sidebars MUST show **who** is signed in (avatar/monogram + username/role chip or account menu containing `Sign out`) - never render a faceless standalone `Sign out` button (`orphanedSignOutCount === 0`).
3. **Unmistakable Active Tab & Segmented Filter Highlight:**
   - Every `[role="tablist"]`, segmented control, and filter pill group MUST give the active item an unmistakable elevated pill plate, crisp border/shadow, and high-contrast foreground text (`>= 25` RGB surface delta over the track; `unhighlightedTabGroupCount === 0`).
4. **Visual Gestalt - Separate Parameter Selection from State-Mutating Triggers:**
   - NEVER style mode/option choices and execution/destructive triggers as identical loose pills stacked in the same container.
   - Group parameter/mode choices into ONE unified segmented control or radio group visually separated above a distinct action bar (one primary CTA + clearly differentiated secondary/destructive actions).
5. **State-Grounded Action Sections & Calm Table Rows (Zero Orphaned Button Boxes):**
   - Never render an action card whose body is just naked buttons with zero live state: display structured human-readable entity status rows first paired inline with contextual actions, and hide or disable actions that do not apply to the current state.
   - Keep table rows calm and scannable: row click or one clean primary action opens details; never repeat secondary/destructive button boxes on every row.
6. **Structured `+ Add` Repeater Lists (BANNED: Raw Delimiter `<textarea>`):**
   - NEVER force users to edit structured multi-value collections (domains, IPs, CIDRs, URLs, emails, tags, rules) inside a raw `"one per line"` `<textarea>` (`rawListTextareaCount === 0`).
   - Build an interactive structured list: validated item rows/chips with `x` removal, plus an **`+ Add` input/button** with live per-item validation, multi-line paste splitting, and clear save feedback.
7. **Human Product Copy (Zero Backend Enum Leaks):**
   - NEVER expose raw backend enum keys, internal identifiers, or cryptic count prefixes (`a - List (2)`, `snake_case`) in UI labels (`enumLeakCount === 0`). Render clean human labels paired with separate count badges.
8. **Complete Sub-State Thoughtfulness (`Cancel` + `Esc` + Counts + Zero Duplicate Nav):**
   - Every inline creator, inline edit, drawer form, or modal MUST include **both** a primary submit (disabled when invalid or in-flight) **and** an explicit `Cancel` + `Esc` handler closing only that active sub-form.
   - Show live counts inside filter tabs (`All 12`, `Active 3`), give specific feedback naming the affected item, and never duplicate navigation controls on the same bar.
9. **True Multi-Device Adaptive Architecture (`360px` Phone -> `768px` Tablet -> `1440px` Desktop):**
   - **Zero Horizontal-Scroll Data Tables on Mobile:** Multi-column tables (`>= 4` columns) convert into clean stacked mobile cards below `720px` (`unadaptedWideTableCount === 0`).
   - **Mobile Bottom Sheets (`< 640px`):** Desktop side-drawers convert into full-width bottom sheets (`inset: auto 0 0 0`, `max-height: 92dvh`, `border-radius: 20px 20px 0 0`, safe-area bottom padding).
   - **Single-Row Scrollable Pill Tracks & Full-Width Mobile Search:** Segmented filter/tab tracks use `flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none` (**never** `flex-wrap: wrap` stacking pills into multiple rows; `wrappedSegmentedControlCount === 0`), while stacked search inputs expand to `width: 100%`.
   - **Zero iOS Focus Auto-Zoom & Real Touch Targets:** All `<input>`/`<textarea>` elements keep `font-size >= 16px` below `640px` (`iosZoomInputCount === 0`), and all interactive targets keep `>= 32x32px` on desktop and `>= 44x44px` on `< 768px` / `@media (pointer: coarse)` (`tinyTargetCount === 0`).

## 2. Apple Craft, Radii, Frosted Glass & Proportional Control Psychology

- **Unified Corner-Radius Scale & Frosted Glass:** One shared radius token scale (`outer = inner + padding`) + shared Frosted Glass (`backdrop-filter: blur(...) saturate(...)`, `1px` inner highlight border, `prefers-reduced-transparency` fallback), equal 4-side whole-pixel insets (`asymmetricInsetCount === 0`), tactile `:active` `scale(0.98)`, and `prefers-reduced-motion`.
- **Desktop Workspace vs. Form-Column Psychology (`squeezedWorkspaceCount === 0`, `oversizedFormControlCount === 0`, `oversizedActionButtonCount === 0`, `divorcedLabelHintCount === 0`):**
  - **Multi-pane workspaces & data dashboards** (`sidebar + feed`, multi-column editors, KPI grids, tables) size to `~880-1152px` on desktop (`100%` stacked `< 768px`), never crushed into `<= 520px` strips under wide heroes.
  - **Forms, settings, and editors obey cognitive form & cardinality psychology:** center single-column forms at **`~540-640px`** (`max-width: 38-40rem`) - NEVER stretch single-line inputs/comboboxes across `> 660px` full-screen spans (`oversizedFormControlCount === 0`), and size bounded scalar inputs (numbers, amounts, dates, codes, units) proportionally to expected value length (`<= 240-330px`).
  - **Compact Desktop CTAs & Foveal Label-to-Hint Proximity:** Keep desktop form/card action buttons compact (`120-220px`, e.g. right-aligned `Cancel + Save` footer pairs; max `420px` outside narrow dialogs; `oversizedActionButtonCount === 0`, full-width halves only on `< 640px` phones and compact modals). Keep field units/constraints/qualifiers inline next to the label title (`<= 180px` gap; NEVER fling hints to the far right edge via `space-between`; `divorcedLabelHintCount === 0`). Never render duplicated live status/balance readouts or repeated boilerplate blocks on the same view.
- **Focused Screen Chrome, CTA Balance & Typography Preservation (`orphanedButtonRowCount === 0`, `failedFontCount === 0`):** Preserve baseline fonts, heading hierarchy, surface/palette tokens, and focused-flow chrome boundaries (auth/checkout/onboarding vs full app shell) when refactoring existing UIs.
- **Device & Platform Appropriateness (`desktopMobilePromptLeakCount === 0`):** NEVER show mobile-only `"Add to home screen / Install app"` banners on desktop mouse browsers.
- **Zero `<select>`, 100% Live Data, Zero Redundancy:** Custom accessible popovers only (`nativeSelectCount === 0`); dynamic backend data; crisp single-family SVG icons; zero system emojis; `clippedCount === 0`.

## 3. Mandatory Adversarial Unblurred Retina Self-QA (Enforced by `Stop` Hook)

Before ending your turn after **any** UI/HTML/CSS/frontend edit (unless the user explicitly opted out):
1. **Use `chrome-bridge_local_chrome` MCP Directly When Installed (Zero Ad-Hoc Playwright / Zero Isolated `browser` Subagent):**
   - Open the live rendered page (`chrome_open_tab`) and emulate BOTH `1440x900 @ 2x` Desktop (`mobile: false`) and `390x844 @ 2x` Mobile (`mobile: true`) via `chrome_cdp("Emulation.setDeviceMetricsOverride", ...)`.
2. **Walk Stateful Interactive Human Journeys Live, Then Run the 26-Metric DOM & UX Geometry Audit at BOTH Viewports:**
   - Never run passive zero-click screenshot tourism! Exercise modified components across their real stateful matrix via `chrome_click` / `chrome_press_key` / `chrome_type` / `chrome_upload_file`: open menus/popovers/modals and click navigation/action items (verifying immediate auto-close across route/SPA/HTMX/history swaps, `Escape` & outside click), test real native-device/non-universal formats + corrupt/boundary inputs on upload/ingestion flows, and activate concurrent persistent/floating UI layers on `390px` + `1440px` (verifying zero z-layer occlusion of navigation/identity controls, idempotent locking of duplicate triggers while active, and unlocked scroll).
   - Evaluate [scripts/audit_dom_geometry.js](./scripts/audit_dom_geometry.js) via `chrome_eval` (including **after** interactive clicks, uploads, and active-overlay states!) at both widths across EVERY modified view and verify **all 26 defect metrics equal `0`** (`pageHorizontalOverflowPx`, `nativeSelectCount`, `clippedCount`, `offViewportCount`, `tinyTargetCount`, `asymmetricInsetCount`, `offCenterHeaderCount`, `orphanedSignOutCount`, `unhighlightedTabGroupCount`, `wrappedSegmentedControlCount`, `iosZoomInputCount`, `unadaptedWideTableCount`, `rawListTextareaCount`, `enumLeakCount`, `unexplainedKpiCardCount`, `squeezedWorkspaceCount`, `desktopMobilePromptLeakCount`, `orphanedButtonRowCount`, `oversizedFormControlCount`, `oversizedActionButtonCount`, `divorcedLabelHintCount`, `openTransientOverlayCount`, `deadZoneMenuRowCount`, `brokenMediaCount`, `fixedOverlayOcclusionCount`, `failedFontCount`).
3. **Capture, Actually Open via `read_file` & Critically Audit EVERY Screenshot ("Guilty Until Proved Clean"):**
   - Save PNGs at BOTH `1440x900 @ 2x` and `390x844 @ 2x` via `chrome_screenshot` **AND call `read_file` on EVERY saved `.png`**.
   - Perform an honest **5-point visual inspection** on every screenshot: (a) container & control proportions with zero dead voids or stretched inputs, (b) exact baseline typography & palette fidelity, (c) zero z-layer collisions or broken previews across resting and active states, (d) zero mobile-only prompts on desktop, (e) clean mobile card/sheet stacking & touch ergonomics. Restore emulation (`Emulation.clearDeviceMetricsOverride`), close temporary QA scratch tabs, and run `chrome_detach({})`.
