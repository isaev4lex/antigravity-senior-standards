"""Stop-gate verifiers for interactive Dual-Viewport (1440px + 390px) PNG & DOM QA and final reply hygiene."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
import struct
from typing import Any

from browser_workflow_policy import BrowserWorkflowPolicy
from models import resolve_tool_path, unwrap_transcript_args
from stalled_reply_verifier import StalledReplyVerifier
from turn_diff_tracker import TurnDiffTracker, is_project_ui_file

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MIN_DESKTOP_PNG_WIDTH = 1100
MAX_MOBILE_PNG_WIDTH = 960
MAX_EMULATED_390_LAYOUT_WIDTH = 400
STYLESHEET_ONLY_UI_EXTS = frozenset({".css", ".scss", ".sass", ".less"})
INTERACTIVE_CHROME_TOOLS = frozenset(
    {"chrome_click", "chrome_press_key", "chrome_type", "chrome_select_option", "chrome_drag", "chrome_upload_file"}
)
REQUIRED_DOM_AUDIT_METRICS = frozenset(
    {
        "pageHorizontalOverflowPx", "nativeSelectCount", "clippedCount", "offViewportCount",
        "tinyTargetCount", "asymmetricInsetCount", "offCenterHeaderCount", "orphanedSignOutCount",
        "unhighlightedTabGroupCount", "wrappedSegmentedControlCount", "iosZoomInputCount",
        "unadaptedWideTableCount", "rawListTextareaCount", "enumLeakCount", "unexplainedKpiCardCount",
        "squeezedWorkspaceCount", "desktopMobilePromptLeakCount", "orphanedButtonRowCount",
        "oversizedFormControlCount", "oversizedActionButtonCount", "divorcedLabelHintCount",
        "openTransientOverlayCount", "deadZoneMenuRowCount", "brokenMediaCount",
        "fixedOverlayOcclusionCount", "failedFontCount",
    }
)
GEOMETRY_DEFECT_KV_RE = re.compile(
    r'"(' + "|".join(sorted(REQUIRED_DOM_AUDIT_METRICS)) + r')"\s*:\s*(\d+)'
)
GEOMETRY_IS_MOBILE_RE = re.compile(r'"isMobile"\s*:\s*(true|false)', re.IGNORECASE)
GEOMETRY_VP_WIDTH_RE = re.compile(r'"viewport"\s*:\s*\{[^}]{0,120}?"width"\s*:\s*(\d+)')


@dataclass
class _TurnQaTelemetry:
    used_chrome_after_edit: bool = False
    called_chrome_eval: bool = False
    captured_png_paths: list[str] = field(default_factory=list)
    read_png_paths: list[str] = field(default_factory=list)
    defects_by_bucket: dict[str, dict[str, int]] = field(default_factory=dict)
    vp_width_by_bucket: dict[str, int] = field(default_factory=dict)
    last_interactive_edit_idx: int | None = None
    last_interactive_ui_file: str = ""
    last_interactive_action_idx: int | None = None
    last_dom_audit_planner_idx: int | None = None


class VisualAndReplyVerifier:
    """Verifies visible final turn replies and interactive desktop + mobile Retina PNG & geometry checks."""

    @staticmethod
    def visual_qa_gate_reason(edited_ui_file: str) -> str:
        has_bridge = os.path.isdir(os.path.expanduser("~/.gemini/config/plugins/chrome-bridge"))
        metric_n = len(REQUIRED_DOM_AUDIT_METRICS)
        tool_hint = (
            "Use 'chrome-bridge_local_chrome' MCP directly (NEVER ad-hoc Playwright/Puppeteer or the isolated "
            "'browser' subagent): chrome_open_tab -> actively click modified menus/links/modals & test Escape/"
            "outside-click dismissal via chrome_click / chrome_press_key -> chrome_cdp('Emulation.setDeviceMetricsOverride', "
            "{width: 1440, height: 900, deviceScaleFactor: 2, mobile: false}) & {width: 390, height: 844, "
            f"deviceScaleFactor: 2, mobile: true}} -> chrome_eval(audit_dom_geometry.js at BOTH widths -> all {metric_n} "
            "metrics === 0) -> chrome_screenshot(format='png', savePath=...) + MUST open every PNG via read_file -> "
            "chrome_cdp('Emulation.clearDeviceMetricsOverride', {}) + chrome_detach({})"
            if has_bridge
            else "Render the live UI at BOTH Desktop (1440px) AND Mobile (390px) widths, exercise interactive menus/"
            f"links/modals, run product-ui-ux-qa/scripts/audit_dom_geometry.js at both widths (all {metric_n} defect "
            "counts === 0), capture UNBLURRED 2x PNG screenshots, and inspect EVERY PNG via read_file"
        )
        return (
            f"SENIOR-STANDARDS VISUAL QA GATE: You modified UI file '{edited_ui_file}' without actually reading "
            f"rendered 1440px + 390px screenshots via read_file AFTER your final UI edit. {tool_hint}. Critically "
            "audit multi-dimensional human interaction ergonomics: full transient overlay lifecycle (auto-closing "
            "on item selection, SPA/HTMX/history swaps, Escape & outside click; full-row hit targets), spatial "
            "z-layer non-occlusion across concurrent persistent/floating/sticky UI states (with idempotent locking "
            "of conflicting triggers while a session/action is active), end-to-end host/browser media & format "
            "capability parity with explicit failure recovery (zero silent broken previews), proportional form & "
            "control sizing (~540-640px forms, cardinality-matched inputs, compact CTAs, inline label hints), and "
            "baseline typography/palette preservation."
        )

    @staticmethod
    def verify_non_empty_final_reply(turn_steps: list[dict[str, Any]], raw_user_input: str = "") -> str | None:
        return StalledReplyVerifier.verify_non_empty_final_reply(turn_steps, raw_user_input)

    @staticmethod
    def verify_no_stalled_action_promise(turn_steps: list[dict[str, Any]], final_text: str) -> str | None:
        return StalledReplyVerifier.verify_no_stalled_action_promise(turn_steps, final_text)

    @staticmethod
    def _is_stalled_action_segment(segment: str) -> bool:
        return StalledReplyVerifier._is_stalled_action_segment(segment)

    @staticmethod
    def _has_pending_background_task(turn_steps: list[dict[str, Any]]) -> bool:
        return StalledReplyVerifier._has_pending_background_task(turn_steps)

    @classmethod
    def verify_dual_viewport_qa(
        cls,
        turn_steps: list[dict[str, Any]],
        last_ui_edit_idx: int | None,
        *,
        cwd: str = "",
    ) -> str | None:
        if last_ui_edit_idx is None:
            return None

        tel = cls._collect_turn_qa_telemetry(turn_steps, last_ui_edit_idx, cwd=cwd)
        read_dims = cls._collect_unique_png_dims(tel.read_png_paths, cwd=cwd)
        if tel.used_chrome_after_edit and not read_dims:
            unread = ", ".join(os.path.basename(p) for p in tel.captured_png_paths[:6]) or "none"
            return (
                f"SENIOR-STANDARDS VISUAL QA GATE: You ran Chrome after UI edits (captured: [{unread}]) without "
                "inspecting unblurred PNG screenshots via read_file! Never claim UI looks good blindly: save PNGs "
                "at BOTH 1440x900 @ 2x and 390x844 @ 2x, open EVERY screenshot via read_file, and audit layout "
                "proportions, fonts, CTA alignment, and mobile responsiveness critically before finishing."
            )

        if read_dims:
            has_desktop = any(w >= MIN_DESKTOP_PNG_WIDTH for w, _ in read_dims)
            has_mobile = any(w <= MAX_MOBILE_PNG_WIDTH for w, _ in read_dims)
            if not has_desktop or not has_mobile:
                observed = ", ".join(f"{w}x{h}" for w, h in read_dims[:6])
                missing = (
                    "Mobile (390x844 @ 2x -> 780px wide)"
                    if not has_mobile
                    else "Desktop (1440x900 @ 2x -> 2880px wide)"
                )
                return (
                    f"SENIOR-STANDARDS DUAL-VIEWPORT QA GATE: PNG screenshots opened via read_file after your last "
                    f"UI edit have pixel dimensions [{observed}] - missing {missing}! Emulate BOTH Desktop "
                    "(width=1440, height=900, deviceScaleFactor=2, mobile=false) AND Mobile (width=390, height=844, "
                    "deviceScaleFactor=2, mobile=true) via chrome_cdp('Emulation.setDeviceMetricsOverride', ...), "
                    "capture and inspect unblurred PNG screenshots via read_file at BOTH viewports, then restore "
                    "via Emulation.clearDeviceMetricsOverride."
                )

        dom_err = cls._verify_dom_buckets_and_completeness(tel, read_dims)
        if dom_err is not None:
            return dom_err
        return cls._verify_interactive_journey(tel, last_ui_edit_idx)

    @classmethod
    def _collect_turn_qa_telemetry(
        cls,
        turn_steps: list[dict[str, Any]],
        last_ui_edit_idx: int,
        *,
        cwd: str,
    ) -> _TurnQaTelemetry:
        tel = _TurnQaTelemetry()
        tel.last_interactive_edit_idx, tel.last_interactive_ui_file = cls._find_last_interactive_ui_edit(
            turn_steps, cwd=cwd
        )
        cur_planner_idx = -1
        for idx, step in enumerate(turn_steps):
            stype = step.get("type")
            if stype == "GENERIC":
                if cur_planner_idx > last_ui_edit_idx:
                    cls._record_dom_audit_output(cur_planner_idx, str(step.get("content") or ""), tel)
                continue
            if stype != "PLANNER_RESPONSE":
                continue
            cur_planner_idx = idx
            for tc_pos, tc in enumerate(step.get("tool_calls") or []):
                if isinstance(tc, dict):
                    cls._record_qa_tool_call(turn_steps, idx, tc_pos, tc, last_ui_edit_idx, cwd, tel)
        return tel

    @classmethod
    def _record_qa_tool_call(
        cls,
        turn_steps: list[dict[str, Any]],
        planner_idx: int,
        tc_pos: int,
        tc: dict[str, Any],
        last_ui_edit_idx: int,
        cwd: str,
        tel: _TurnQaTelemetry,
    ) -> None:
        tname = str(tc.get("name") or "")
        targs = unwrap_transcript_args(tc.get("args"))
        extracted = BrowserWorkflowPolicy.extract_chrome_call(tname, targs)
        if extracted is not None:
            c_tool, c_args = extracted
            if (
                c_tool in INTERACTIVE_CHROME_TOOLS
                and tel.last_interactive_edit_idx is not None
                and planner_idx > tel.last_interactive_edit_idx
                and cls._step_tool_call_succeeded(turn_steps, planner_idx, tc_pos)
            ):
                tel.last_interactive_action_idx = planner_idx
            if planner_idx <= last_ui_edit_idx:
                return
            tel.used_chrome_after_edit = True
            if c_tool == "chrome_eval":
                tel.called_chrome_eval = True
            elif c_tool == "chrome_screenshot":
                sp = cls._clean_path(c_args.get("savePath"))
                if sp.lower().endswith(".png"):
                    tel.captured_png_paths.append(resolve_tool_path(sp, cwd))
            return
        if planner_idx > last_ui_edit_idx and tname == "read_file":
            rp = cls._clean_path(targs.get("Path"))
            if rp.lower().endswith(".png"):
                tel.read_png_paths.append(resolve_tool_path(rp, cwd))

    @classmethod
    def _find_last_interactive_ui_edit(
        cls, turn_steps: list[dict[str, Any]], *, cwd: str
    ) -> tuple[int | None, str]:
        tracker = TurnDiffTracker()
        last_idx: int | None = None
        last_name = ""
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            for tc_pos, tc in enumerate(step.get("tool_calls") or []):
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                if tname not in ("write_file", "edit_file"):
                    continue
                if not cls._step_tool_call_succeeded(turn_steps, idx, tc_pos):
                    continue
                targs = unwrap_transcript_args(tc.get("args"))
                raw_p = str(targs.get("Path") or targs.get("TargetFile") or "").strip()
                if not raw_p:
                    continue
                resolved = resolve_tool_path(raw_p, cwd)
                comment_only = tracker.record_file_tool(tname, resolved, targs)
                ext = os.path.splitext(resolved.lower())[1]
                if not comment_only and ext not in STYLESHEET_ONLY_UI_EXTS and is_project_ui_file(resolved, cwd=cwd):
                    last_idx = idx
                    last_name = os.path.basename(resolved)
        return last_idx, last_name

    @staticmethod
    def _step_tool_call_succeeded(turn_steps: list[dict[str, Any]], planner_idx: int, tc_pos: int) -> bool:
        generics: list[dict[str, Any]] = []
        cursor = planner_idx + 1
        while cursor < len(turn_steps):
            st = turn_steps[cursor].get("type")
            if st == "GENERIC":
                generics.append(turn_steps[cursor])
            elif st != "SYSTEM_MESSAGE":
                break
            cursor += 1
        if tc_pos >= len(generics):
            return True
        res = generics[tc_pos]
        if str(res.get("status") or "").upper() == "ERROR" or bool(res.get("error")):
            return False
        content = str(res.get("content") or "").lstrip()
        err_low = f"{res.get('error') or ''} {content[:240]}".lower()
        return not (
            content.startswith("Encountered error in tool execution:")
            or "denied by pre-tool hook" in err_low
        )

    @staticmethod
    def _record_dom_audit_output(planner_idx: int, content: str, tel: _TurnQaTelemetry) -> None:
        if "<untrusted_webpage_content>" not in content:
            return
        matches = list(GEOMETRY_DEFECT_KV_RE.finditer(content))
        if not matches:
            return
        mob_m = GEOMETRY_IS_MOBILE_RE.search(content)
        vp_m = GEOMETRY_VP_WIDTH_RE.search(content)
        vp_w = int(vp_m.group(1)) if vp_m else 0
        if mob_m:
            bucket = "mobile" if mob_m.group(1).lower() == "true" else "desktop"
        elif vp_m:
            bucket = "mobile" if vp_w <= 640 else "desktop"
        else:
            bucket = "latest"
        new_metrics = {m.group(1): int(m.group(2)) for m in matches}
        if REQUIRED_DOM_AUDIT_METRICS.issubset(new_metrics.keys()):
            tel.last_dom_audit_planner_idx = planner_idx
        if len(new_metrics) >= len(tel.defects_by_bucket.get(bucket, {})):
            tel.defects_by_bucket[bucket] = new_metrics
            if vp_w > 0:
                tel.vp_width_by_bucket[bucket] = vp_w

    @staticmethod
    def _verify_dom_buckets_and_completeness(
        tel: _TurnQaTelemetry, read_dims: list[tuple[int, int]]
    ) -> str | None:
        metric_n = len(REQUIRED_DOM_AUDIT_METRICS)
        if tel.used_chrome_after_edit and not tel.defects_by_bucket:
            return (
                "SENIOR-STANDARDS DOM GEOMETRY GATE: You inspected Chrome after UI edits without evaluating "
                "audit_dom_geometry.js via chrome_eval! Run product-ui-ux-qa/scripts/audit_dom_geometry.js at BOTH "
                "1440px Desktop and 390px Mobile (verifying overflow, form control width psychology, transient "
                f"overlay dismissal, full-row hit targets, loaded fonts, and all {metric_n} metrics === 0)."
            )
        nonzero_items = [
            f"{'' if bucket == 'latest' else bucket + '.'}{k}={v}"
            for bucket, metrics in sorted(tel.defects_by_bucket.items())
            for k, v in sorted(metrics.items())
            if v > 0
        ]
        if nonzero_items:
            summary = ", ".join(nonzero_items)
            return (
                f"SENIOR-STANDARDS DOM GEOMETRY GATE: Latest browser geometry audit still reports unresolved UI "
                f"defects ({summary}). Fix the CSS/DOM/overlay defects and re-run audit_dom_geometry.js + read_file "
                "screenshots until all defect metrics === 0 before reporting done."
            )
        mob_vp_w = tel.vp_width_by_bucket.get("mobile", 0)
        has_390_2x_png = any(740 <= w <= 810 for w, _ in read_dims)
        if mob_vp_w > MAX_EMULATED_390_LAYOUT_WIDTH and (
            has_390_2x_png or not any(810 < w <= 960 for w, _ in read_dims)
        ):
            return (
                f"SENIOR-STANDARDS DOM GEOMETRY GATE: Mobile layout viewport inflated to {mob_vp_w}px (> 390px "
                "emulated width), proving unbreakable horizontal min-width content (nowrap buttons/headers/grids) "
                "overflowed 390px! Fix the overflowing CSS flex/grid items and re-run audit_dom_geometry.js at 390px "
                "until viewport.width === 390 and pageHorizontalOverflowPx === 0."
            )
        if tel.called_chrome_eval and tel.defects_by_bucket:
            missing_viewports = [vp for vp in ("desktop", "mobile") if vp not in tel.defects_by_bucket]
            if missing_viewports:
                return (
                    f"SENIOR-STANDARDS DOM GEOMETRY GATE: Missing audit_dom_geometry.js run for {missing_viewports}! "
                    f"Evaluate the full {metric_n}-metric audit_dom_geometry.js script at BOTH 1440px Desktop and 390px Mobile."
                )
            for vp_name in ("desktop", "mobile"):
                missing_keys = sorted(REQUIRED_DOM_AUDIT_METRICS - set(tel.defects_by_bucket[vp_name].keys()))
                if missing_keys:
                    preview = ", ".join(missing_keys[:6])
                    return (
                        f"SENIOR-STANDARDS DOM GEOMETRY GATE: {vp_name} geometry audit is missing {len(missing_keys)}/{metric_n} "
                        f"required DomGeometryAuditor metrics ({preview}). Evaluate the full unmodified "
                        "skills/product-ui-ux-qa/scripts/audit_dom_geometry.js script at BOTH 1440px and 390px."
                    )
        return None

    @staticmethod
    def _verify_interactive_journey(tel: _TurnQaTelemetry, last_ui_edit_idx: int) -> str | None:
        if not (tel.used_chrome_after_edit and tel.called_chrome_eval and tel.last_interactive_edit_idx is not None):
            return None
        metric_n = len(REQUIRED_DOM_AUDIT_METRICS)
        if tel.last_interactive_action_idx is None:
            return (
                f"SENIOR-STANDARDS INTERACTIVE VISUAL QA GATE: You modified interactive UI '{tel.last_interactive_ui_file}' "
                "and ran static screenshot/geometry checks with ZERO live user interactions! Real humans click menus, "
                "links, and controls: exercise the modified UI via chrome_click / chrome_press_key / chrome_type "
                "(open dropdowns/submenus/modals -> click navigation/action items -> verify immediate auto-close "
                "across route/HTMX/SPA swaps, Escape & outside-click dismissal, active nav sync, and unlocked scroll), "
                f"then re-run audit_dom_geometry.js (verifying openTransientOverlayCount === 0 across all {metric_n} "
                "metrics) and inspect updated screenshots via read_file."
            )
        min_required_audit_idx = max(last_ui_edit_idx, tel.last_interactive_action_idx)
        if tel.last_dom_audit_planner_idx is None or tel.last_dom_audit_planner_idx <= min_required_audit_idx:
            return (
                f"SENIOR-STANDARDS INTERACTIVE VISUAL QA GATE: You interacted with '{tel.last_interactive_ui_file}' "
                "via Chrome tools, but did not run the full audit_dom_geometry.js script AFTER your final interactive "
                "click/action! Evaluate skills/product-ui-ux-qa/scripts/audit_dom_geometry.js AFTER your latest "
                "click/navigation step so stuck submenus, leaked popovers, and orphaned scroll-locks "
                "(openTransientOverlayCount === 0) are verified on the resulting DOM."
            )
        return None

    @classmethod
    def _collect_unique_png_dims(cls, paths: list[str], *, cwd: str = "") -> list[tuple[int, int]]:
        dims: list[tuple[int, int]] = []
        seen_paths: set[str] = set()
        for candidate in paths:
            norm = resolve_tool_path(candidate, cwd)
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            wh = cls._read_png_dimensions(norm)
            if wh is not None:
                dims.append(wh)
        return dims

    @staticmethod
    def _clean_path(raw: Any) -> str:
        s = str(raw or "").strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            s = s[1:-1]
        return s.strip()

    @staticmethod
    def _read_png_dimensions(path: str) -> tuple[int, int] | None:
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                return None
            with open(path, "rb") as fh:
                head = fh.read(24)
            if len(head) < 24 or head[:8] != PNG_SIGNATURE or head[12:16] != b"IHDR":
                return None
            width, height = struct.unpack(">II", head[16:24])
            return (width, height) if width > 0 and height > 0 else None
        except OSError:
            return None
