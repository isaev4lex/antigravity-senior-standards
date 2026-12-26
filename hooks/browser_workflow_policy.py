"""Universal mechanical gates for parallel multi-tab browser waves, custom comboboxes, split-phone inputs, post-submit verification, and zero eval grinding."""
from __future__ import annotations

import json
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from browser_patterns import (
    AUTH_REDIRECT_URL_RE, BROWSER_DELEGATION_OPTOUT_RE, BUTTON_DIAL_PICKER_RE, CHROME_DIRECT_PREFIX,
    COMBOBOX_TREE_LINE_RE, COUNTRY_LABEL_RE, DIAL_CODE_HINT_RE, FENCED_CODE_STRIP_RE, FIND_ROLE_JSON_RE,
    HUMAN_ONLY_BROWSER_EXEMPT_RE, LAZY_BROWSER_DELEGATION_RE, LEADING_PLUS_DIAL_RE, LOCAL_DEV_HOST_RE,
    NON_SUBMIT_ROLE_LINE_RE, ON_PAGE_SEARCH_CONTROL_RE, OPTION_TREE_LINE_RE, PHONE_LABEL_RE,
    PHONE_TEXTBOX_LINE_RE, PURE_LETTERS_NAME_RE, SEARCH_COMBOBOX_LABEL_RE, SNAPSHOT_TAB_ID_RE,
    UI_ABSENCE_CLAIM_RE, WEBMAIL_EVAL_EXEMPT_HOST_RE,
)
from models import GateVerdict, is_user_turn_boundary, rehydrate_truncated_steps, resolve_tool_path, unwrap_transcript_args

MAX_SERIAL_SINGLE_TAB_DISTINCT_PATHS = 4
MAX_CONSECUTIVE_SINGLE_TAB_EVALS = 7
MAX_TRANSCRIPT_SCAN_BYTES = 393216
AUDITOR_SCRIPT_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "skills", "product-ui-ux-qa", "scripts", "audit_dom_geometry.js")
)
DOM_AUDIT_TRIGGER_TOKENS = (
    "DomGeometryAuditor", "pageHorizontalOverflowPx", "squeezedWorkspaceCount", "orphanedButtonRowCount",
    "oversizedFormControlCount", "openTransientOverlayCount", "brokenMediaCount", "fixedOverlayOcclusionCount",
)
DOM_AUDIT_REQUIRED_TOKENS = (
    "class DomGeometryAuditor", "_auditDesktopProportions", "_auditFormActionBalance", "_auditFormControlPsychology",
    "_auditDivorcedLabelHints", "_auditFonts", "oversizedFormControlCount", "oversizedActionButtonCount",
    "divorcedLabelHintCount", "_auditInteractionErgonomics", "openTransientOverlayCount", "deadZoneMenuRowCount",
    "_auditOverlayOcclusion", "brokenMediaCount", "fixedOverlayOcclusionCount",
)
HARDCODED_ZERO_METRIC_RE = re.compile(
    r"\b(?:squeezedWorkspaceCount|orphanedButtonRowCount|failedFontCount|"
    r"oversizedFormControlCount|oversizedActionButtonCount|divorcedLabelHintCount|"
    r"openTransientOverlayCount|deadZoneMenuRowCount|brokenMediaCount|fixedOverlayOcclusionCount|"
    r"rawListTextareaCount|enumLeakCount|desktopMobilePromptLeakCount)\s*:\s*0\b"
)

__all__ = [
    "AUDITOR_SCRIPT_PATH", "BrowserAndWorkspacePolicy", "BrowserWorkflowPolicy",
    "COMBOBOX_TREE_LINE_RE", "FormControlState", "ON_PAGE_SEARCH_CONTROL_RE",
    "OPTION_TREE_LINE_RE", "UI_ABSENCE_CLAIM_RE",
]


@dataclass
class FormControlState:
    combobox_refs: set[tuple[int, str]] = field(default_factory=set)
    dial_code_combobox_refs: set[tuple[int, str]] = field(default_factory=set)
    opened_combobox_refs: set[tuple[int, str]] = field(default_factory=set)
    option_refs: set[tuple[int, str]] = field(default_factory=set)
    phone_textbox_refs: set[tuple[int, str]] = field(default_factory=set)
    tabs_with_country_picker: set[int] = field(default_factory=set)
    filled_tabs: set[int] = field(default_factory=set)
    unverified_submitted_tabs: set[int] = field(default_factory=set)
    last_typed_combobox_by_tab: dict[int, str] = field(default_factory=dict)

    def has_ref(self, bucket: set[tuple[int, str]], tid: int, ref: str) -> bool:
        return (tid, ref) in bucket or (-1, ref) in bucket

    def tab_has_country_picker(self, tid: int) -> bool:
        return tid in self.tabs_with_country_picker or -1 in self.tabs_with_country_picker


class BrowserWorkflowPolicy:
    """Enforces parallel multi-tab execution, tab-scoped combobox/phone physics, post-submit verification, and zero eval grinding."""

    @classmethod
    def evaluate_pre_tool(
        cls,
        tool_name: str,
        args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        extracted = cls.extract_chrome_call(tool_name, args)
        if extracted is None:
            return GateVerdict(True)
        mcp_tool, mcp_args = extracted
        return cls._evaluate_browser_action(mcp_tool, mcp_args, payload)

    @classmethod
    def extract_chrome_call(cls, tool_name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
        if tool_name == "call_mcp_tool":
            server = str(args.get("ServerName") or "").strip().strip('"')
            if server != "chrome-bridge_local_chrome":
                return None
            mcp_tool = str(args.get("ToolName") or "").strip().strip('"')
            return (mcp_tool, cls._decode_mcp_args(args.get("Arguments")))
        if tool_name.startswith(CHROME_DIRECT_PREFIX):
            mcp_tool = tool_name[len(CHROME_DIRECT_PREFIX) :]
            return (mcp_tool, cls._decode_mcp_args(args))
        return None

    @staticmethod
    def _decode_mcp_args(raw: Any) -> dict[str, Any]:
        if isinstance(raw, dict):
            return unwrap_transcript_args(raw)
        if isinstance(raw, str) and raw.strip():
            try:
                parsed = json.loads(raw.strip())
                if isinstance(parsed, dict):
                    return unwrap_transcript_args(parsed)
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        return {}

    @staticmethod
    def _clean_ref(raw_ref: Any) -> str:
        s = str(raw_ref or "").strip().strip("[]")
        return f"ref_{s}" if s.isdigit() else s

    @staticmethod
    def _clean_tid(raw_tid: Any) -> int:
        return raw_tid if isinstance(raw_tid, int) and not isinstance(raw_tid, bool) else -1

    @staticmethod
    def _normalize_nav_url(raw_url: str) -> str:
        raw = (raw_url or "").strip()
        if not raw:
            return ""
        try:
            parts = urlsplit(raw)
            if not parts.scheme or not parts.netloc:
                return raw.lower()
            clean_path = parts.path.rstrip("/") or "/"
            return f"{parts.scheme.lower()}://{parts.netloc.lower()}{clean_path}"
        except ValueError:
            return raw.lower()

    @classmethod
    def _evaluate_browser_action(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        stub_verdict = cls._check_dom_auditor_integrity(mcp_tool, mcp_args, cwd=str(payload.get("cwd") or ""))
        if not stub_verdict.allowed:
            return stub_verdict

        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not transcript_path or not os.path.isfile(transcript_path):
            return GateVerdict(True)

        turn_steps = cls._read_current_user_turn_steps(transcript_path)
        if not turn_steps:
            return GateVerdict(True)

        form_state = cls._collect_form_control_state(turn_steps)
        form_verdict = cls._check_form_widget_gates(mcp_tool, mcp_args, form_state)
        if not form_verdict.allowed:
            return form_verdict

        return cls._check_parallel_waves_and_eval_grind(mcp_tool, mcp_args, turn_steps)

    @classmethod
    def _collect_form_control_state(cls, turn_steps: list[dict[str, Any]]) -> FormControlState:
        state = FormControlState()
        pending_inspect_tids: list[int] = []
        last_inspect_tid = -1

        for step in turn_steps:
            stype = step.get("type")
            if stype == "GENERIC":
                snap_tid = pending_inspect_tids.pop(0) if pending_inspect_tids else -1
                content = str(step.get("content") or "")
                if "<untrusted_webpage_content>" in content:
                    if snap_tid < 0:
                        m_tid = SNAPSHOT_TAB_ID_RE.search(content)
                        snap_tid = int(m_tid.group(1)) if m_tid else last_inspect_tid
                    cls._ingest_snapshot_controls(content, snap_tid, state)
                continue

            if stype != "PLANNER_RESPONSE":
                continue

            pending_inspect_tids.clear()
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                extracted = cls.extract_chrome_call(
                    str(tc.get("name") or ""),
                    unwrap_transcript_args(tc.get("args")),
                )
                if extracted is None:
                    pending_inspect_tids.append(-1)
                    continue
                c_tool, c_args = extracted
                tid = cls._clean_tid(c_args.get("tabId"))
                pending_inspect_tids.append(tid)
                if c_tool in ("chrome_read_page", "chrome_find", "chrome_get_page_text") and tid > 0:
                    last_inspect_tid = tid
                cls._apply_step_chrome_state(c_tool, c_args, tid, state)
        return state

    @classmethod
    def _apply_step_chrome_state(
        cls,
        c_tool: str,
        c_args: dict[str, Any],
        tid: int,
        state: FormControlState,
    ) -> None:
        ref = cls._clean_ref(c_args.get("ref"))
        if c_tool == "chrome_click":
            if state.has_ref(state.combobox_refs, tid, ref):
                state.opened_combobox_refs.add((tid, ref))
            elif tid > 0 and tid in state.filled_tabs and not state.has_ref(state.option_refs, tid, ref):
                state.unverified_submitted_tabs.add(tid)
            state.last_typed_combobox_by_tab.pop(tid, None)
        elif c_tool == "chrome_select_option":
            if tid > 0:
                state.filled_tabs.add(tid)
            state.last_typed_combobox_by_tab.pop(tid, None)
        elif c_tool == "chrome_upload_file":
            if tid > 0:
                state.filled_tabs.add(tid)
        elif c_tool == "chrome_type":
            if tid > 0:
                state.filled_tabs.add(tid)
            if state.has_ref(state.combobox_refs, tid, ref):
                state.last_typed_combobox_by_tab[tid] = ref
            else:
                state.last_typed_combobox_by_tab.pop(tid, None)
        elif c_tool in ("chrome_read_page", "chrome_get_page_text", "chrome_find", "chrome_wait_for"):
            if tid > 0:
                state.unverified_submitted_tabs.discard(tid)
        elif c_tool in ("chrome_navigate", "chrome_open_tab", "chrome_close_tab"):
            state.last_typed_combobox_by_tab.pop(tid, None)
            if tid > 0:
                state.filled_tabs.discard(tid)
                state.unverified_submitted_tabs.discard(tid)

    @classmethod
    def _ingest_snapshot_controls(cls, content: str, tid: int, state: FormControlState) -> None:
        for match in COMBOBOX_TREE_LINE_RE.finditer(content):
            label, ref, suffix = match.group(1) or "", match.group(2), match.group(3) or ""
            if SEARCH_COMBOBOX_LABEL_RE.search(label):
                state.option_refs.add((tid, ref))
                continue
            state.combobox_refs.add((tid, ref))
            if "(expanded)" in suffix.lower():
                state.opened_combobox_refs.add((tid, ref))
            combined = f"{label} {suffix}"
            if COUNTRY_LABEL_RE.search(label) or DIAL_CODE_HINT_RE.search(combined):
                state.tabs_with_country_picker.add(tid)
            if DIAL_CODE_HINT_RE.search(combined):
                state.dial_code_combobox_refs.add((tid, ref))

        for match in OPTION_TREE_LINE_RE.finditer(content):
            state.option_refs.add((tid, match.group(2)))
        for match in NON_SUBMIT_ROLE_LINE_RE.finditer(content):
            state.option_refs.add((tid, match.group(1)))
        for _match in BUTTON_DIAL_PICKER_RE.finditer(content):
            state.tabs_with_country_picker.add(tid)
        for match in PHONE_TEXTBOX_LINE_RE.finditer(content):
            state.phone_textbox_refs.add((tid, match.group(2)))

        for match in FIND_ROLE_JSON_RE.finditer(content):
            ref, role, label = match.group(1), (match.group(2) or "").lower(), match.group(3) or ""
            if role == "combobox" and not SEARCH_COMBOBOX_LABEL_RE.search(label):
                state.combobox_refs.add((tid, ref))
                if COUNTRY_LABEL_RE.search(label) or DIAL_CODE_HINT_RE.search(label):
                    state.tabs_with_country_picker.add(tid)
                if DIAL_CODE_HINT_RE.search(label):
                    state.dial_code_combobox_refs.add((tid, ref))
            elif role == "option":
                state.option_refs.add((tid, ref))
            elif role == "textbox" and PHONE_LABEL_RE.search(label):
                state.phone_textbox_refs.add((tid, ref))

    @classmethod
    def _check_form_widget_gates(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        state: FormControlState,
    ) -> GateVerdict:
        tid = cls._clean_tid(mcp_args.get("tabId"))
        ref = cls._clean_ref(mcp_args.get("ref"))

        if mcp_tool == "chrome_type":
            typed_text = str(mcp_args.get("text") or "")
            if state.has_ref(state.combobox_refs, tid, ref) and bool(mcp_args.get("pressEnter")):
                return GateVerdict(
                    False,
                    f"COMBOBOX INTERACTION GATE: Target '{ref}' is a 'combobox' (dropdown / async autocomplete), "
                    "NOT a plain search input! Passing pressEnter=true blurs or submits the form before options "
                    "commit. First chrome_click the combobox (or use chrome_select_option) to see its option format, "
                    "or type with pressEnter=false, wait for [role='option'] via chrome_wait_for, and chrome_click "
                    "the matching [role='option'] directly.",
                )
            if (
                state.has_ref(state.dial_code_combobox_refs, tid, ref)
                and not state.has_ref(state.opened_combobox_refs, tid, ref)
                and PURE_LETTERS_NAME_RE.match(typed_text.strip())
            ):
                return GateVerdict(
                    False,
                    f"DIAL-CODE COMBOBOX GATE: Target '{ref}' is a country dial-code dropdown (displaying '+<code>'), "
                    "not a free-text country box! Call chrome_click on it first (or chrome_select_option) to open its "
                    "[role='listbox'] dial-code options and chrome_click the matching [role='option'] (e.g. '+<code>').",
                )
            if (
                state.has_ref(state.phone_textbox_refs, tid, ref)
                and state.tab_has_country_picker(tid)
                and LEADING_PLUS_DIAL_RE.match(typed_text)
            ):
                return GateVerdict(
                    False,
                    f"SPLIT PHONE INPUT GATE: This form already has a separate Country / Dial-Code selector alongside "
                    f"Phone ('{ref}')! Never type a '+<country_code>' prefix into Phone when Country/Code is a separate "
                    "selector (causes duplicate codes or 'Phone is required/invalid' errors). Select the dial-code "
                    "option in the Country selector via chrome_click -> [role='option'] first, then type ONLY the "
                    "local national digits (without '+<country_code>') into Phone.",
                )

        if mcp_tool == "chrome_press_key":
            key = str(mcp_args.get("key") or "").strip().lower()
            if key in ("enter", "return") and tid in state.last_typed_combobox_by_tab:
                cb_ref = state.last_typed_combobox_by_tab[tid]
                return GateVerdict(
                    False,
                    f"COMBOBOX INTERACTION GATE: Never press Enter right after typing into combobox '{cb_ref}' "
                    "(submits/blurs before dropdown or async autocomplete options commit)! Call "
                    "chrome_wait_for(selector=\"[role='option']\") or chrome_read_page, then chrome_click the "
                    "matching [role='option'] directly.",
                )

        if mcp_tool == "chrome_close_tab" and tid > 0 and tid in state.unverified_submitted_tabs:
            return GateVerdict(
                False,
                f"POST-SUBMIT VERIFICATION GATE: Never close form tabId={tid} immediately after clicking an action "
                "or submit button without reading the post-click page! Call chrome_read_page or chrome_get_page_text "
                f"on tabId={tid} first to verify in-flight submission finished, 0 '(invalid)' errors remain, no "
                "next wizard/Review/verification-code step is waiting, and an explicit confirmation receipt appeared.",
            )

        return GateVerdict(True)

    @classmethod
    def _check_parallel_waves_and_eval_grind(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        turn_steps: list[dict[str, Any]],
    ) -> GateVerdict:
        distinct_tabs: set[int] = set()
        used_parallel_wave = False
        nav_history_by_tab: dict[int, list[str]] = {}
        latest_host_by_tab: dict[int, str] = {}
        consecutive_single_evals = 0
        target_tab = mcp_args.get("tabId")

        for step in turn_steps:
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            chrome_calls = cls._extract_step_chrome_calls(step)
            if not chrome_calls:
                continue

            if sum(1 for c_tool, _ in chrome_calls if c_tool == "chrome_open_tab") >= 3:
                used_parallel_wave = True

            for c_tool, c_args in chrome_calls:
                tid = c_args.get("tabId")
                if isinstance(tid, int) and not isinstance(tid, bool):
                    distinct_tabs.add(tid)
                if c_tool == "chrome_open_tabs":
                    urls = c_args.get("urls")
                    if isinstance(urls, list) and len(urls) >= 2:
                        used_parallel_wave = True
                if c_tool in ("chrome_navigate", "chrome_open_tab"):
                    c_url = str(c_args.get("url") or "")
                    key_tid = cls._clean_tid(tid)
                    host = urlsplit(c_url).netloc.lower()
                    if host:
                        latest_host_by_tab[key_tid] = host
                    norm_url = cls._normalize_nav_url(c_url)
                    if (
                        norm_url
                        and norm_url != "reload"
                        and not AUTH_REDIRECT_URL_RE.search(c_url)
                        and not LOCAL_DEV_HOST_RE.match(host)
                    ):
                        nav_history_by_tab.setdefault(key_tid, []).append(norm_url)

            if (
                len(chrome_calls) == 1
                and chrome_calls[0][0] == "chrome_eval"
                and isinstance(target_tab, int)
                and chrome_calls[0][1].get("tabId") == target_tab
                and not cls._is_exempt_eval_expression(
                    str(chrome_calls[0][1].get("expression") or ""),
                    str(chrome_calls[0][1].get("expressionFile") or ""),
                )
            ):
                consecutive_single_evals += 1
            else:
                consecutive_single_evals = 0

        if mcp_tool == "chrome_navigate" and not used_parallel_wave and len(distinct_tabs) <= 2:
            cur_url = str(mcp_args.get("url") or "")
            cur_host = urlsplit(cur_url).netloc.lower()
            norm_cur = cls._normalize_nav_url(cur_url)
            if (
                norm_cur
                and norm_cur != "reload"
                and not AUTH_REDIRECT_URL_RE.search(cur_url)
                and not LOCAL_DEV_HOST_RE.match(cur_host)
            ):
                key_tid = cls._clean_tid(target_tab)
                prior_urls = [u for idx_t, urls in nav_history_by_tab.items() if idx_t in (key_tid, -1) for u in urls]
                returned_to_hub = len(prior_urls) >= 2 and norm_cur in prior_urls[:-1] and prior_urls[-1] != norm_cur
                if returned_to_hub or len(set(prior_urls) | {norm_cur}) >= MAX_SERIAL_SINGLE_TAB_DISTINCT_PATHS:
                    return GateVerdict(
                        False,
                        "PARALLEL MULTI-TAB WAVE GATE: Stop crawling multiple URLs sequentially inside a single "
                        "tab! Collect target URLs once, then open a batch of 4-12 tabs IN PARALLEL via "
                        "chrome_open_tabs (urls=[...]) and batch chrome_read_page / chrome_find / chrome_click / "
                        "chrome_type / chrome_upload_file across all open tabIds per turn, closing finished item "
                        "tabs via chrome_close_tab.",
                    )

        tab_host = latest_host_by_tab.get(cls._clean_tid(target_tab), "") or latest_host_by_tab.get(-1, "")
        cur_expr = str(mcp_args.get("expression") or "")
        cur_expr_file = str(mcp_args.get("expressionFile") or "")
        if (
            mcp_tool == "chrome_eval"
            and consecutive_single_evals >= MAX_CONSECUTIVE_SINGLE_TAB_EVALS
            and not WEBMAIL_EVAL_EXEMPT_HOST_RE.search(tab_host.split(":")[0])
            and not cls._is_exempt_eval_expression(cur_expr, cur_expr_file)
        ):
            return GateVerdict(
                False,
                f"SINGLE-TAB EVAL GRIND GATE: {consecutive_single_evals + 1} consecutive single-tab chrome_eval turns "
                f"detected on tabId={target_tab}. Stop grinding 1 tab via raw JS eval: use chrome_read_page / "
                "chrome_find / chrome_click / chrome_type / chrome_upload_file, and fan out multi-item tasks via "
                "chrome_open_tabs.",
            )

        return GateVerdict(True)

    @classmethod
    def _check_dom_auditor_integrity(cls, mcp_tool: str, mcp_args: dict[str, Any], cwd: str = "") -> GateVerdict:
        if mcp_tool != "chrome_eval":
            return GateVerdict(True)
        anti_stub_msg = (
            "SENIOR-STANDARDS ANTI-STUB DOM AUDIT GATE: Truncated or hardcoded stub of audit_dom_geometry.js "
            "detected in chrome_eval! Never hand-write partial metric objects or hardcode defect counts to 0. "
            f'Pass expressionFile="{AUDITOR_SCRIPT_PATH}" directly to chrome_eval(tabId=..., expressionFile=...) '
            "to evaluate the complete unmodified 26-metric DomGeometryAuditor script at BOTH 1440px and 390px."
        )
        expr_file = str(mcp_args.get("expressionFile") or "").strip().strip('"')
        if expr_file and expr_file.replace("\\", "/").lower().endswith("audit_dom_geometry.js"):
            resolved = resolve_tool_path(expr_file, cwd)
            try:
                if os.path.islink(resolved) or not os.path.isfile(resolved):
                    return GateVerdict(False, anti_stub_msg)
                with open(resolved, "r", encoding="utf-8") as fh:
                    file_src = fh.read(262144)
            except OSError:
                return GateVerdict(False, anti_stub_msg)
            if any(tok not in file_src for tok in DOM_AUDIT_REQUIRED_TOKENS) or HARDCODED_ZERO_METRIC_RE.search(file_src):
                return GateVerdict(False, anti_stub_msg)
            return GateVerdict(True)

        expr = str(mcp_args.get("expression") or "")
        if not expr or not any(tok in expr for tok in DOM_AUDIT_TRIGGER_TOKENS):
            return GateVerdict(True)
        if any(tok not in expr for tok in DOM_AUDIT_REQUIRED_TOKENS) or HARDCODED_ZERO_METRIC_RE.search(expr):
            return GateVerdict(False, anti_stub_msg)
        return GateVerdict(True)

    @staticmethod
    def _is_exempt_eval_expression(expr: str, expr_file: str = "") -> bool:
        if expr_file and expr_file.replace("\\", "/").lower().endswith("audit_dom_geometry.js"):
            return True
        return any(tok in expr for tok in ("DomGeometryAuditor", "content-iframe", "elementFromPoint"))

    @classmethod
    def _extract_step_chrome_calls(cls, step: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for tc in step.get("tool_calls") or []:
            if isinstance(tc, dict):
                extracted = cls.extract_chrome_call(str(tc.get("name") or ""), unwrap_transcript_args(tc.get("args")))
                if extracted is not None:
                    out.append(extracted)
        return out

    @staticmethod
    def _read_tail_lines(transcript_path: str) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(transcript_path)
            with open(transcript_path, "rb") as fh:
                if size > MAX_TRANSCRIPT_SCAN_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_SCAN_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []
        parsed: list[dict[str, Any]] = []
        for line in lines:
            if line.strip():
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        parsed.append(obj)
                except json.JSONDecodeError:
                    continue
        return parsed

    @classmethod
    def _read_current_user_turn_steps(cls, transcript_path: str) -> list[dict[str, Any]]:
        steps = cls._read_tail_lines(transcript_path)
        last_user = -1
        for idx, step in enumerate(steps):
            if is_user_turn_boundary(step):
                last_user = idx
        turn = steps[last_user + 1 :] if last_user >= 0 else steps
        return rehydrate_truncated_steps(turn, transcript_path, needed_fields=frozenset({"tool_calls"}))

    @staticmethod
    def is_chrome_bridge_available() -> bool:
        home = os.path.expanduser("~")
        return os.path.isdir(os.path.join(home, ".gemini", "config", "plugins", "chrome-bridge")) or os.path.exists(
            os.path.join(home, ".gemini", "chrome-bridge", "bridge.sock")
        )

    @classmethod
    def verify_no_lazy_browser_delegation(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str = "",
        *,
        bridge_available: bool | None = None,
    ) -> str | None:
        if BROWSER_DELEGATION_OPTOUT_RE.search(raw_user_input or ""):
            return None
        has_bridge = cls.is_chrome_bridge_available() if bridge_available is None else bridge_available
        if not has_bridge:
            return None
        for step in turn_steps:
            if step.get("type") == "PLANNER_RESPONSE":
                for c_tool, _ in cls._extract_step_chrome_calls(step):
                    if c_tool not in ("chrome_status", "chrome_detach"):
                        return None
        last_text = ""
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
                break
        if not last_text:
            return None
        prose = re.sub(r"[*_`]+", "", FENCED_CODE_STRIP_RE.sub(" ", last_text))
        for seg in re.split(r"\n(?=\s*\d+[.)]\s)|\n{2,}", prose):
            if HUMAN_ONLY_BROWSER_EXEMPT_RE.search(seg):
                continue
            if LAZY_BROWSER_DELEGATION_RE.search(seg):
                return (
                    "SENIOR-STANDARDS AUTONOMOUS BROWSER EXECUTION GATE: Live Chrome MCP ('chrome-bridge_local_chrome') "
                    "is available, yet you made 0 Chrome tool calls in this turn and instead told the user to open/click "
                    "in Chrome or asked them what the browser showed! Never offload non-secret browser checks or UI "
                    "actions onto the user (even when a CLI error says 'open https://... in a browser'): call "
                    "chrome_list_tabs / chrome_open_tab / chrome_read_page / chrome_click right now to verify and act "
                    "in Chrome yourself, asking the user ONLY if you hit a real human-only gate (password/2FA, CAPTCHA, "
                    "billing, or user-held secret token)."
                )
        return None

    @staticmethod
    def auto_detach_turn_tabs(
        active_tabs: set[int],
        transcript_path: str = "",
        *,
        socket_path: str = "",
        token_path: str = "",
    ) -> bool:
        if not active_tabs or sys.platform == "win32" or not hasattr(socket, "AF_UNIX"):
            return False
        if not socket_path:
            norm_tp = os.path.abspath(os.path.expanduser(transcript_path)).replace("\\", "/")
            if "/.gemini/antigravity/brain/" not in norm_tp:
                return False
            runtime_dir = os.path.join(os.path.expanduser("~"), ".gemini", "chrome-bridge")
            socket_path = os.path.join(runtime_dir, "bridge.sock")
            token_path = os.path.join(runtime_dir, "secret.token")
        if os.path.islink(socket_path) or os.path.islink(token_path):
            return False
        if not os.path.exists(socket_path) or not os.path.isfile(token_path):
            return False
        try:
            with open(token_path, "r", encoding="utf-8") as fh:
                token = fh.read().strip()
        except OSError:
            return False
        if not token:
            return False
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(0.25)
        try:
            sock.connect(socket_path)
            sock.sendall((json.dumps({"type": "auth", "token": token}) + "\n").encode("utf-8"))
            if "auth_ok" not in sock.recv(4096).decode("utf-8", errors="replace"):
                return False
            for tid in sorted(active_tabs):
                req = {"type": "req", "id": f"stop_d_{tid}", "action": "detach", "params": {"tabId": tid}, "timeoutMs": 1200}
                sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
                sock.recv(4096)
            return True
        except OSError:
            return False
        finally:
            try:
                sock.close()
            except OSError:
                pass


BrowserAndWorkspacePolicy = BrowserWorkflowPolicy
