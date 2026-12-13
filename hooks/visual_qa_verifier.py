"""Stop-gate verifiers for non-empty final replies and true Dual-Viewport (1440px + 390px) PNG & DOM geometry QA."""
from __future__ import annotations

import os
import re
import struct
from typing import Any

from browser_workflow_policy import BrowserWorkflowPolicy

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MIN_DESKTOP_PNG_WIDTH = 1100
MAX_MOBILE_PNG_WIDTH = 960
GEOMETRY_DEFECT_KV_RE = re.compile(
    r'"([a-zA-Z0-9_]*Count|pageHorizontalOverflowPx)"\s*:\s*(\d+)'
)


class VisualAndReplyVerifier:
    """Verifies visible final turn replies and true desktop + mobile Retina PNG & geometry checks."""

    @staticmethod
    def visual_qa_gate_reason(edited_ui_file: str) -> str:
        has_bridge = os.path.isdir(os.path.expanduser("~/.gemini/config/plugins/chrome-bridge"))
        tool_hint = (
            "Use 'chrome-bridge_local_chrome' MCP directly (NEVER ad-hoc Playwright/Puppeteer or the isolated "
            "'browser' subagent): chrome_open_tab -> chrome_cdp('Emulation.setDeviceMetricsOverride', {width: 1440, "
            "height: 900, deviceScaleFactor: 2, mobile: false}) & {width: 390, height: 844, deviceScaleFactor: 2, "
            "mobile: true} -> chrome_eval(audit_dom_geometry.js at BOTH widths -> all 19 metrics === 0) -> "
            "chrome_screenshot(format='png', savePath=...) + MUST open every PNG via read_file -> "
            "chrome_cdp('Emulation.clearDeviceMetricsOverride', {}) + chrome_detach({})"
            if has_bridge
            else "Render the live UI at BOTH Desktop (1440px) AND Mobile (390px) widths, run "
            "product-ui-ux-qa/scripts/audit_dom_geometry.js at both widths (all 19 defect counts === 0), capture "
            "UNBLURRED 2x PNG screenshots, and inspect EVERY PNG via read_file"
        )
        return (
            f"SENIOR-STANDARDS VISUAL QA GATE: You modified UI file '{edited_ui_file}' without actually reading "
            f"rendered 1440px + 390px screenshots via read_file AFTER your final UI edit. {tool_hint}. Critically "
            "audit layout proportions (no squeezed <=560px columns leaving dead voids on 1440px), typography/font "
            "preservation, symmetric CTA rows, and zero mobile home-screen/install banners on laptop/desktop."
        )

    @staticmethod
    def verify_non_empty_final_reply(turn_steps: list[dict[str, Any]]) -> str | None:
        planner_steps = [s for s in turn_steps if s.get("type") == "PLANNER_RESPONSE"]
        if not planner_steps:
            return None
        last_planner = planner_steps[-1]
        if last_planner.get("tool_calls"):
            return None
        final_text = str(last_planner.get("content") or "").strip()
        if final_text:
            return None
        had_prior_activity = len(planner_steps) >= 2 or any(bool(s.get("tool_calls")) for s in planner_steps)
        if not had_prior_activity:
            return None
        return (
            "SENIOR-STANDARDS EMPTY FINAL REPLY GATE: Your final turn response is empty/whitespace-only after tool "
            "execution, which causes the UI to collapse your earlier updates into the hidden steps drawer and render "
            "a blank turn! Output a clear, visible summary of your current progress or complete final answer now."
        )

    @classmethod
    def verify_dual_viewport_qa(
        cls,
        turn_steps: list[dict[str, Any]],
        last_ui_edit_idx: int | None,
    ) -> str | None:
        if last_ui_edit_idx is None:
            return None

        used_chrome_after_edit = False
        captured_png_paths: list[str] = []
        read_png_paths: list[str] = []
        latest_defects: dict[str, int] = {}

        for idx, step in enumerate(turn_steps):
            stype = step.get("type")
            if stype == "GENERIC" and idx > last_ui_edit_idx:
                content = str(step.get("content") or "")
                if "<untrusted_webpage_content>" in content:
                    matches = list(GEOMETRY_DEFECT_KV_RE.finditer(content))
                    if matches:
                        latest_defects = {m.group(1): int(m.group(2)) for m in matches}
                continue

            if stype != "PLANNER_RESPONSE" or idx <= last_ui_edit_idx:
                continue

            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                extracted = BrowserWorkflowPolicy.extract_chrome_call(tname, targs)
                if extracted is not None:
                    used_chrome_after_edit = True
                    c_tool, c_args = extracted
                    if c_tool == "chrome_screenshot":
                        sp = cls._clean_path(c_args.get("savePath"))
                        if sp.lower().endswith(".png"):
                            captured_png_paths.append(sp)
                    continue
                if tname == "read_file":
                    rp = cls._clean_path(targs.get("Path"))
                    if rp.lower().endswith(".png"):
                        read_png_paths.append(rp)

        read_dims = cls._collect_unique_png_dims(read_png_paths)
        if used_chrome_after_edit and not read_dims:
            unread = ", ".join(os.path.basename(p) for p in captured_png_paths[:6]) or "none"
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

        if used_chrome_after_edit and not latest_defects:
            return (
                "SENIOR-STANDARDS DOM GEOMETRY GATE: You inspected Chrome after UI edits without evaluating "
                "audit_dom_geometry.js via chrome_eval! Run product-ui-ux-qa/scripts/audit_dom_geometry.js at BOTH "
                "1440px Desktop and 390px Mobile (verifying overflow, squeezed desktop containers, mobile-prompt "
                "leaks on laptop, right-shoved form button voids, loaded fonts, and all 19 metrics === 0)."
            )

        nonzero = {k: v for k, v in latest_defects.items() if v > 0}
        if nonzero:
            summary = ", ".join(f"{k}={v}" for k, v in sorted(nonzero.items()))
            return (
                f"SENIOR-STANDARDS DOM GEOMETRY GATE: Latest browser geometry audit still reports unresolved UI "
                f"defects ({summary}). Fix the CSS/DOM defects and re-run audit_dom_geometry.js + read_file "
                "screenshots until all defect metrics === 0 before reporting done."
            )
        return None

    @classmethod
    def _collect_unique_png_dims(cls, paths: list[str]) -> list[tuple[int, int]]:
        dims: list[tuple[int, int]] = []
        seen_paths: set[str] = set()
        for candidate in paths:
            norm = os.path.abspath(os.path.expanduser(candidate))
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
