"""Stop-event gate enforcing AST/security self-audit, code verification, visual Retina QA, and Chrome cleanup."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from ai_footprint_policy import AiFootprintPolicy
from ast_security_scanner import AstAndVulnerabilityScanner
from dialogue_policy import DialoguePolicy
from hallucination_guard import CitationLinkVerifier
from infra_security_policy import InfraSecurityPolicy
from models import is_user_turn_boundary
from root_cause_policy import MANDATE_TAG, RootCausePolicy

MAX_TRANSCRIPT_TAIL_BYTES = 2 * 1024 * 1024
MAX_STOP_CONTINUATIONS_PER_TURN = 2
HIGH_CONTEXT_TOKEN_CEILING = 250000

VISUAL_UI_EXTENSIONS = frozenset(
    {".html", ".htm", ".css", ".scss", ".sass", ".less", ".jsx", ".tsx", ".vue", ".svelte"}
)
EXECUTABLE_CODE_EXTENSIONS = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".c", ".cc", ".cpp", ".sh"}
)
UI_SCRIPT_EXTENSIONS = frozenset({".js", ".mjs", ".ts"})
UI_DIR_SEGMENTS = frozenset(
    {"sidepanel", "popup", "content", "components", "pages", "views", "frontend", "ui", "templates", "static"}
)
IMAGE_EXTENSIONS = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".heic", ".heif", ".avif", ".bmp", ".tiff", ".tif", ".svg"}
)
CHROME_PASSIVE_TOOLS = frozenset({"chrome_detach", "chrome_status", "chrome_list_tabs"})
CHROME_INSPECT_TOOLS = frozenset({"chrome_read_page", "chrome_get_page_text", "chrome_find"})

ON_PAGE_SEARCH_CONTROL_RE = re.compile(
    r"(?:"
    r"\bsearchbox\b[^\n\\]{0,120}\[ref_\d+\]|"
    r"\b(?:button|textbox|combobox|input)\s+\\?\"[^\"\n\\]{0,80}"
    r"(?:\u05d7\u05e4\u05e9|\u05d7\u05d9\u05e4\u05d5\u05e9|search|buscar|rechercher|suche|cerca|\u043f\u043e\u0438\u0441\u043a|\u043d\u0430\u0439\u0442\u0438|filter|\u05e1\u05d9\u05e0\u05d5\u05df)"
    r"[^\"\n\\]{0,80}\\?\"\s+\[ref_\d+\]|"
    r"(?:^|\n|\\n)\s*(?:\u05d7\u05e4\u05e9\u05d5?\s+\u05e9\u05d9\u05e8\u05d5\u05ea|\u05d7\u05d9\u05e4\u05d5\u05e9\s+\u05d1\u05d0\u05ea\u05e8|"
    r"search\s+(?:services|site|portal|settings|docs)|\u043f\u043e\u0438\u0441\u043a\s+\u043f\u043e\s+(?:\u0441\u0430\u0439\u0442\u0443|\u043f\u043e\u0440\u0442\u0430\u043b\u0443|\u043a\u0430\u0431\u0438\u043d\u0435\u0442\u0443))"
    r")",
    re.IGNORECASE,
)

UI_ABSENCE_NOUNS = (
    r"(?:\u043f\u043e\u043b\u044f|\u0440\u0430\u0437\u0434\u0435\u043b\u0430|\u043f\u0443\u043d\u043a\u0442\u0430|"
    r"\u043a\u043d\u043e\u043f\u043a\u0438|\u0444\u043e\u0440\u043c\u044b|\u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438|"
    r"\u043e\u043f\u0446\u0438\u0438|\u0432\u043e\u0437\u043c\u043e\u0436\u043d\u043e\u0441\u0442\u0438|\u043c\u0435\u0441\u0442\u0430|"
    r"\u0444\u0443\u043d\u043a\u0446\u0438\u043e\u043d\u0430\u043b\u0430)"
)

UI_ABSENCE_CLAIM_RE = re.compile(
    rf"(?:"
    rf"\b(?:\u0442\u0430\u043a\u043e\u0433\u043e|\u044d\u0442\u043e\u0433\u043e|\u043e\u0442\u0434\u0435\u043b\u044c\u043d\u043e\u0433\u043e)\s+{UI_ABSENCE_NOUNS}\s+(?:\u0442\u0443\u0442\s+|\u0437\u0434\u0435\u0441\u044c\s+|\u0442\u0430\u043c\s+|\u0432\u043e\u043e\u0431\u0449\u0435\s+)?\u043d\u0435\u0442\u0443?\b|"
    rf"\b{UI_ABSENCE_NOUNS}\s+[^\n.,;:!?]{{0,40}}?\b(?:\u0432\u043e\u043e\u0431\u0449\u0435\s+|\u0442\u0443\u0442\s+|\u0437\u0434\u0435\u0441\u044c\s+|\u0442\u0430\u043c\s+)?\u043d\u0435\u0442\u0443?\b|"
    rf"\b\u043d\u0435\u0442\u0443?\s+(?:\u0442\u0430\u043a\u043e\u0433\u043e\s+|\u043e\u0442\u0434\u0435\u043b\u044c\u043d\u043e\u0433\u043e\s+|\u0435\u0434\u0438\u043d\u043e\u0433\u043e\s+|\u0442\u0443\u0442\s+|\u0437\u0434\u0435\u0441\u044c\s+)?{UI_ABSENCE_NOUNS}\b|"
    r"\b\u043d\u0435\s+(?:\u0445\u0440\u0430\u043d\u0438\u0442|\u043f\u0440\u0435\u0434\u0443\u0441\u043c\u043e\u0442\u0440\u0435\u043d[\u0430\u043e\u044b]?)\b|"
    r"\b(?:\u043f\u043e\u043c\u0435\u043d\u044f\u0442\u044c|\u0438\u0437\u043c\u0435\u043d\u0438\u0442\u044c|\u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c|\u043f\u0440\u0438\u0432\u044f\u0437\u0430\u0442\u044c)\s+(?:[^\n.,;:!?]{0,30}\s+)?\u043d\u0435\u043b\u044c\u0437\u044f\b|"
    r"\b\u043d\u0435\u043b\u044c\u0437\u044f\s+(?:\u043f\u043e\u043c\u0435\u043d\u044f\u0442\u044c|\u0438\u0437\u043c\u0435\u043d\u0438\u0442\u044c|\u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c|\u043f\u0440\u0438\u0432\u044f\u0437\u0430\u0442\u044c)\b|"
    r"\b(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u043b|\u043f\u0440\u043e\u0441\u043c\u043e\u0442\u0440\u0435\u043b|\u043e\u0431\u043b\u0430\u0437\u0438\u043b)\s+\u0432\u0435\u0441\u044c\s+(?:\u043a\u0430\u0431\u0438\u043d\u0435\u0442|\u0441\u0430\u0439\u0442|\u043f\u043e\u0440\u0442\u0430\u043b)\b|"
    r"\b(?:there\s+is\s+no\s+(?:way|field|section|option|setting|button|form|tab|menu)|"
    r"no\s+(?:field|section|option|setting|button|form|place|way)\s+(?:to|for|in)\b|"
    r"does\s+not\s+(?:store|have|offer|provide|support|expose)\b|"
    r"(?:checked|searched|inspected)\s+the\s+(?:entire|whole)\s+(?:dashboard|portal|site|account|page)\b|"
    r"cannot\s+(?:change|update|edit)\b)|"
    r"(?:\u05d0\u05d9\u05df\s+(?:\u05d0\u05e4\u05e9\u05e8\u05d5\u05ea|\u05e9\u05d3\u05d4|\u05d4\u05d2\u05d3\u05e8\u05d4|\u05db\u05e4\u05ea\u05d5\u05e8)|\u05dc\u05d0\s+\u05e0\u05d9\u05ea\u05df\s+\u05dc\u05e9\u05e0\u05d5\u05ea)"
    r")",
    re.IGNORECASE,
)


CHROME_TAB_ID_IN_GENERIC_RE = re.compile(r'"tabId"\s*:\s*(\d+)')


@dataclass
class TurnAuditState:
    modified_files: list[str] = field(default_factory=list)
    last_ui_edit_idx: int | None = None
    last_edited_ui_file: str = ""
    last_visual_inspect_idx: int | None = None
    last_code_edit_idx: int | None = None
    last_edited_code_file: str = ""
    last_code_verify_idx: int | None = None
    last_daemon_start_idx: int | None = None
    last_task_kill_idx: int | None = None
    active_chrome_tabs: set[int] = field(default_factory=set)
    pending_open_calls: int = 0
    untracked_chrome_activity: bool = False
    chrome_inspected_page: bool = False
    chrome_typed_in_page: bool = False
    page_has_search_ui: bool = False
    has_inspection_tool_call: bool = False

    @property
    def needs_chrome_detach(self) -> bool:
        return bool(self.active_chrome_tabs) or self.untracked_chrome_activity or self.pending_open_calls > 0


class TurnCompletionGate:
    """Audits the current turn's trajectory and modified files before allowing the agent to finish."""

    OPT_OUT_PHRASES = (
        "\u043d\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0439",
        "\u0441\u0430\u043c \u043f\u0440\u043e\u0432\u0435\u0440\u044e",
        "\u0431\u0435\u0437 \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0438",
        "\u0442\u043e\u043b\u044c\u043a\u043e \u043a\u043e\u0434",
    )

    EXPLICIT_VISUAL_QA_PHRASES = (
        "\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0432 \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435",
        "\u043f\u043e\u0441\u043c\u043e\u0442\u0440\u0438 \u0433\u043b\u0430\u0437\u0430\u043c\u0438",
        "\u0441\u0434\u0435\u043b\u0430\u0439 \u0441\u043a\u0440\u0438\u043d\u0448\u043e\u0442",
        "\u043f\u0440\u043e\u043a\u043b\u0438\u043a\u0430\u0439",
        "check in browser",
        "verify visually",
    )

    KEEP_DAEMON_OPT_IN_PHRASES = (
        "leave running",
        "keep running",
        "start server",
        "dev server",
        "run server",
        "daemon",
        "background",
        "\u043e\u0441\u0442\u0430\u0432\u044c \u0440\u0430\u0431\u043e\u0442\u0430\u0442\u044c",
        "\u0437\u0430\u043f\u0443\u0441\u0442\u0438 \u0441\u0435\u0440\u0432\u0435\u0440",
        "\u043f\u043e\u0434\u043d\u0438\u043c\u0438 \u0441\u0435\u0440\u0432\u0435\u0440",
        "\u0432 \u0444\u043e\u043d",
        "\u0434\u0435\u043c\u043e\u043d",
    )

    @classmethod
    def evaluate_stop(cls, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("terminationReason") != "NO_TOOL_CALL":
            return {"decision": "allow"}
        if not payload.get("fullyIdle", True) or payload.get("continuationActive", False):
            return {"decision": "allow"}

        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not transcript_path:
            return {"decision": "allow"}

        expanded = os.path.expanduser(transcript_path)
        if not cls._is_safe_regular_file(expanded):
            return {"decision": "allow"}

        turn_steps = cls._read_current_turn_steps(expanded)
        if not turn_steps:
            return {"decision": "allow"}

        if cls._count_prior_stop_gates(turn_steps) >= MAX_STOP_CONTINUATIONS_PER_TURN:
            return {"decision": "allow"}

        state = cls._collect_turn_state(turn_steps)
        high_context = cls._latest_context_tokens(turn_steps) >= HIGH_CONTEXT_TOKEN_CEILING

        raw_user_input = str(payload.get("lastUserInput") or "")
        if state.modified_files and not high_context:
            for mod_path in state.modified_files:
                fp_issue = AiFootprintPolicy.audit_file_on_disk(mod_path, raw_user_input)
                if fp_issue:
                    return {"decision": "continue", "reason": fp_issue}
            static_issue = AstAndVulnerabilityScanner.audit_files(state.modified_files)
            if static_issue:
                return {"decision": "continue", "reason": static_issue}

        infra_reply_issue = InfraSecurityPolicy.verify_reply_commands(turn_steps)
        if infra_reply_issue:
            return {"decision": "continue", "reason": infra_reply_issue}

        if high_context:
            if state.needs_chrome_detach:
                return {
                    "decision": "continue",
                    "reason": (
                        "SENIOR-STANDARDS CHROME CLEANUP GATE: Call chrome_detach({}) as your final browser "
                        "step so the active HUD clears cleanly."
                    ),
                }
            return {"decision": "allow"}

        flattery_issue = DialoguePolicy.verify_last_response_no_flattery(turn_steps)
        if flattery_issue:
            return {"decision": "continue", "reason": flattery_issue}

        warning_issue = DialoguePolicy.verify_disruptive_command_warnings(turn_steps)
        if warning_issue:
            return {"decision": "continue", "reason": warning_issue}

        human_voice_issue = DialoguePolicy.verify_human_message_drafts(turn_steps, raw_user_input)
        if human_voice_issue:
            return {"decision": "continue", "reason": human_voice_issue}

        clarity_issue = DialoguePolicy.verify_explanation_clarity(turn_steps)
        if clarity_issue:
            return {"decision": "continue", "reason": clarity_issue}

        stalling_issue = DialoguePolicy.verify_no_permission_stalling(turn_steps, raw_user_input)
        if stalling_issue:
            return {"decision": "continue", "reason": stalling_issue}

        citation_issue = CitationLinkVerifier.verify_last_response(turn_steps)
        if citation_issue:
            return {"decision": "continue", "reason": citation_issue}

        return cls._evaluate_runtime_completion_gates(state, turn_steps, raw_user_input)

    @classmethod
    def _evaluate_runtime_completion_gates(
        cls,
        state: TurnAuditState,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
    ) -> dict[str, Any]:
        last_user_input = raw_user_input.lower()
        skip_verification = any(phrase in last_user_input for phrase in cls.OPT_OUT_PHRASES)

        if not skip_verification and state.last_code_edit_idx is not None:
            if state.last_code_verify_idx is None or state.last_code_verify_idx < state.last_code_edit_idx:
                return {
                    "decision": "continue",
                    "reason": (
                        f"SENIOR-STANDARDS CODE VERIFICATION GATE: You modified code file "
                        f"'{state.last_edited_code_file}' without running any syntax, unit, resilience, or "
                        "live verification check AFTER your final code edit. Verify your final changes "
                        "end-to-end before reporting done."
                    ),
                }

        if not skip_verification and state.last_ui_edit_idx is not None:
            if state.last_visual_inspect_idx is None or state.last_visual_inspect_idx < state.last_ui_edit_idx:
                has_bridge = os.path.isdir(os.path.expanduser("~/.gemini/config/plugins/chrome-bridge"))
                tool_hint = (
                    "Use 'chrome-bridge_local_chrome' MCP directly (NEVER ad-hoc Playwright/Puppeteer or the "
                    "isolated 'browser' subagent): chrome_open_tab -> chrome_cdp('Emulation.setDeviceMetricsOverride', "
                    "{width: 1440, height: 900, deviceScaleFactor: 2, mobile: false}) & {width: 390, height: 844, "
                    "deviceScaleFactor: 2, mobile: true} -> chrome_eval(audit_dom_geometry.js) -> "
                    "chrome_screenshot(format='png', savePath=...) + read_file -> "
                    "chrome_cdp('Emulation.clearDeviceMetricsOverride', {}) + chrome_detach({})"
                    if has_bridge
                    else "Render the live UI at BOTH Desktop (1440px) AND Mobile (390px) widths, run "
                    "product-ui-ux-qa/scripts/audit_dom_geometry.js at both widths (all 15 defect counts === 0), "
                    "capture UNBLURRED 2x screenshots, and inspect them via read_file"
                )
                return {
                    "decision": "continue",
                    "reason": (
                        f"SENIOR-STANDARDS VISUAL QA GATE: You modified UI file '{state.last_edited_ui_file}' "
                        f"without inspecting rendered 1440px + 390px screenshots AFTER your final UI edit. "
                        f"{tool_hint} before reporting done."
                    ),
                }

        allow_persistent_daemon = any(p in last_user_input for p in cls.KEEP_DAEMON_OPT_IN_PHRASES)
        if not allow_persistent_daemon and state.last_daemon_start_idx is not None:
            if state.last_task_kill_idx is None or state.last_task_kill_idx < state.last_daemon_start_idx:
                return {
                    "decision": "continue",
                    "reason": (
                        "SENIOR-STANDARDS ZOMBIE TASK GATE: You started an IsDaemon=true background "
                        "task in this turn and never stopped it. Call manage_task(Action='list') and "
                        "manage_task(Action='kill') on temporary background tasks before finishing so "
                        "no zombie process is left running."
                    ),
                }

        if state.needs_chrome_detach:
            return {
                "decision": "continue",
                "reason": (
                    "SENIOR-STANDARDS CHROME CLEANUP GATE: Call chrome_detach({}) as your final browser step so "
                    "the debugging banner and active HUD clear cleanly."
                ),
            }

        if (
            not skip_verification
            and state.chrome_inspected_page
            and state.page_has_search_ui
            and not state.chrome_typed_in_page
            and cls._last_response_claims_ui_absence(turn_steps)
        ):
            return {
                "decision": "continue",
                "reason": (
                    "SENIOR-STANDARDS UI SEARCH EXHAUSTION GATE: You claimed a field, form, or capability is "
                    "absent/unavailable on the inspected website while the page exposes an on-page search bar "
                    "that you NEVER used (0 chrome_type calls). Click the site's search bar and run 2-3 short "
                    "root-word queries in the page's native UI language (plus check Actions/Services menus), "
                    "then chrome_detach({}) before concluding whether it exists."
                ),
            }

        if (
            not skip_verification
            and not state.has_inspection_tool_call
            and RootCausePolicy.is_recurring_failure_prompt(raw_user_input)
        ):
            return {
                "decision": "continue",
                "reason": (
                    "SENIOR-STANDARDS RECURRING-BUG AUDIT GATE: The user reported a recurring or multi-time bug "
                    "and you answered from memory with ZERO code/system inspection tool calls. Never assume your "
                    "earlier patch already covered every path: map and inspect ALL sibling callers, background "
                    "tasks, concurrency locks (TOCTOU), and UI state indicators touching that resource across the "
                    "codebase before replying."
                ),
            }

        return {"decision": "allow"}

    @classmethod
    def _collect_turn_state(cls, turn_steps: list[dict[str, Any]]) -> TurnAuditState:
        state = TurnAuditState()
        for idx, step in enumerate(turn_steps):
            if step.get("type") == "GENERIC":
                content = str(step.get("content") or "")
                if not state.page_has_search_ui and "<untrusted_webpage_content>" in content:
                    if ON_PAGE_SEARCH_CONTROL_RE.search(content):
                        state.page_has_search_ui = True
                if state.pending_open_calls > 0 and '"tabId"' in content:
                    opened_ids = [int(m) for m in CHROME_TAB_ID_IN_GENERIC_RE.findall(content)]
                    if opened_ids:
                        state.active_chrome_tabs.update(opened_ids)
                        state.pending_open_calls = max(0, state.pending_open_calls - 1)
            tool_calls = step.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            generic_results: list[dict[str, Any]] = []
            probe = idx + 1
            while probe < len(turn_steps) and turn_steps[probe].get("type") == "GENERIC":
                generic_results.append(turn_steps[probe])
                probe += 1
            has_exact_results = len(generic_results) == len(tool_calls)
            for tc_pos, tc in enumerate(tool_calls):
                if not isinstance(tc, dict):
                    continue
                if has_exact_results and cls._was_rejected_before_effect(tc, generic_results[tc_pos]):
                    continue
                cls._record_tool_call(state, idx, tc)
        return state

    @classmethod
    def _was_rejected_before_effect(cls, tc: dict[str, Any], result_step: dict[str, Any]) -> bool:
        if str(result_step.get("status") or "").upper() != "ERROR":
            return False
        err_blob = f"{result_step.get('error') or ''}\n{result_step.get('content') or ''}".lower()
        if "denied by pre-tool hook" in err_blob:
            return True
        name = str(tc.get("name") or "")
        raw_args = tc.get("args")
        args = cls._unwrap_args(raw_args) if isinstance(raw_args, dict) else {}
        tool_name = ""
        if name == "call_mcp_tool" and str(args.get("ServerName") or "") == "chrome-bridge_local_chrome":
            tool_name = str(args.get("ToolName") or "")
        elif name.startswith("mcp_chrome-bridge_local_chrome_"):
            tool_name = name[len("mcp_chrome-bridge_local_chrome_") :]
        return tool_name in ("chrome_open_tab", "chrome_open_tabs") and '"tabid"' not in err_blob

    @staticmethod
    def _last_response_claims_ui_absence(turn_steps: list[dict[str, Any]]) -> bool:
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                text = str(step.get("content") or "")
                return bool(text and UI_ABSENCE_CLAIM_RE.search(text))
        return False

    @staticmethod
    def _count_prior_stop_gates(turn_steps: list[dict[str, Any]]) -> int:
        count = 0
        for step in turn_steps:
            content = str(step.get("content") or "")
            if step.get("type") == "SYSTEM_MESSAGE" and "SENIOR-STANDARDS" in content and MANDATE_TAG not in content:
                count += 1
        return count

    @staticmethod
    def _latest_context_tokens(turn_steps: list[dict[str, Any]]) -> int:
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                in_tok = int(step.get("input_tokens") or 0)
                cache_tok = int(step.get("cache_read_tokens") or 0)
                if in_tok or cache_tok:
                    return in_tok + cache_tok
        return 0

    @classmethod
    def _record_tool_call(cls, state: TurnAuditState, idx: int, tc: dict[str, Any]) -> None:
        name = str(tc.get("name") or "")
        raw_args = tc.get("args")
        args = cls._unwrap_args(raw_args) if isinstance(raw_args, dict) else {}

        if name in ("write_file", "edit_file"):
            file_path = str(args.get("Path") or "")
            if file_path:
                state.modified_files.append(file_path)
            if cls._is_project_ui_file(file_path):
                state.last_ui_edit_idx = idx
                state.last_edited_ui_file = os.path.basename(file_path)
            if cls._is_project_executable_code(file_path):
                state.last_code_edit_idx = idx
                state.last_edited_code_file = os.path.basename(file_path)
            return

        if name == "run_command":
            state.has_inspection_tool_call = True
            state.last_code_verify_idx = idx
            if args.get("IsDaemon") is True or str(args.get("IsDaemon") or "").lower() == "true":
                state.last_daemon_start_idx = idx
            return

        if name == "invoke_subagent":
            state.has_inspection_tool_call = True
            return

        if name == "manage_task":
            if str(args.get("Action") or "").strip().lower() == "kill":
                state.last_task_kill_idx = idx
            return

        if name == "read_file":
            state.has_inspection_tool_call = True
            _, ext = os.path.splitext(str(args.get("Path") or "").lower())
            if ext in IMAGE_EXTENSIONS:
                state.last_visual_inspect_idx = idx
            return

        if name == "call_mcp_tool":
            state.has_inspection_tool_call = True
            state.last_code_verify_idx = idx
            if str(args.get("ServerName") or "") == "chrome-bridge_local_chrome":
                mcp_args = cls._decode_nested_obj(args.get("Arguments"))
                cls._record_chrome_tool(state, idx, str(args.get("ToolName") or ""), mcp_args)
            return

        if name.startswith("mcp_chrome-bridge_local_chrome_"):
            state.has_inspection_tool_call = True
            state.last_code_verify_idx = idx
            short_tool = name[len("mcp_chrome-bridge_local_chrome_") :]
            cls._record_chrome_tool(state, idx, short_tool, args)

    @staticmethod
    def _decode_nested_obj(raw: Any) -> dict[str, Any]:
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str) and raw.strip():
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return parsed
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        return {}

    @staticmethod
    def _record_chrome_tool(state: TurnAuditState, idx: int, tool_name: str, mcp_args: dict[str, Any]) -> None:
        tab_id = mcp_args.get("tabId")
        valid_tid = tab_id if isinstance(tab_id, int) and not isinstance(tab_id, bool) else None

        if tool_name in CHROME_INSPECT_TOOLS:
            state.chrome_inspected_page = True
        elif tool_name == "chrome_type":
            state.chrome_typed_in_page = True

        if tool_name == "chrome_screenshot":
            state.last_visual_inspect_idx = idx

        if tool_name == "chrome_detach":
            if valid_tid is not None:
                state.active_chrome_tabs.discard(valid_tid)
            else:
                state.active_chrome_tabs.clear()
                state.pending_open_calls = 0
                state.untracked_chrome_activity = False
            return

        if tool_name == "chrome_close_tab":
            if valid_tid is not None:
                state.active_chrome_tabs.discard(valid_tid)
            return

        if tool_name in ("chrome_open_tab", "chrome_open_tabs"):
            state.pending_open_calls += 1
            return

        if tool_name and tool_name not in CHROME_PASSIVE_TOOLS:
            if valid_tid is not None:
                state.active_chrome_tabs.add(valid_tid)
            else:
                state.untracked_chrome_activity = True

    @staticmethod
    def _is_safe_regular_file(path: str) -> bool:
        try:
            if os.path.islink(path):
                return False
            st = os.lstat(path)
            getuid = getattr(os, "getuid", None)
            same_owner = True if getuid is None else (st.st_uid == getuid())
            return os.path.isfile(path) and same_owner
        except OSError:
            return False

    @staticmethod
    def _read_current_turn_steps(path: str) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                if size > MAX_TRANSCRIPT_TAIL_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_TAIL_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []

        parsed_steps: list[dict[str, Any]] = []
        last_user_pos = -1
        for raw in raw_lines:
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            parsed_steps.append(obj)
            if is_user_turn_boundary(obj):
                last_user_pos = len(parsed_steps) - 1

        return parsed_steps[last_user_pos + 1 :] if last_user_pos >= 0 else parsed_steps

    @staticmethod
    def _unwrap_args(raw_args: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in raw_args.items():
            if isinstance(v, str) and len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                try:
                    out[k] = json.loads(v)
                    continue
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
            out[k] = v
        return out

    @staticmethod
    def _is_project_ui_file(path: str) -> bool:
        if not path:
            return False
        norm = os.path.abspath(os.path.expanduser(path)).replace("\\", "/").lower()
        if any(
            m in norm
            for m in ("/tmp/", "/private/tmp/", "/appdata/local/temp/", "/scratch/", "/.system_generated/")
        ):
            return False
        base = os.path.basename(norm)
        if base.startswith("test_") or ".test." in base or ".spec." in base:
            return False
        _, ext = os.path.splitext(norm)
        if ext in VISUAL_UI_EXTENSIONS:
            return True
        return ext in UI_SCRIPT_EXTENSIONS and bool(set(norm.split("/")) & UI_DIR_SEGMENTS)

    @staticmethod
    def _is_project_executable_code(path: str) -> bool:
        if not path:
            return False
        norm = os.path.abspath(os.path.expanduser(path)).replace("\\", "/").lower()
        if any(
            m in norm
            for m in ("/tmp/", "/private/tmp/", "/appdata/local/temp/", "/scratch/", "/.system_generated/")
        ):
            return False
        _, ext = os.path.splitext(norm)
        return ext in EXECUTABLE_CODE_EXTENSIONS
