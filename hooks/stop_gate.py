"""Stop-event gate enforcing AST/security self-audit, code verification, visual Retina QA, and Chrome cleanup."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from autonomous_orchestration_policy import AutonomousOrchestrationPolicy
from browser_workflow_policy import (
    BrowserWorkflowPolicy, COMBOBOX_TREE_LINE_RE, ON_PAGE_SEARCH_CONTROL_RE, OPTION_TREE_LINE_RE, UI_ABSENCE_CLAIM_RE,
)
from campaign_policy import CampaignExecutionPolicy
from codebase_scale_policy import CodebaseScalePolicy
from dialogue_policy import DialoguePolicy
from evidence_coverage_policy import EvidenceCoveragePolicy
from factual_precision_policy import FactualPrecisionPolicy
from hallucination_guard import CitationLinkVerifier
from infra_security_policy import InfraSecurityPolicy
from operator_autonomy_policy import OperatorAutonomyPolicy
from progress_visibility_policy import ProgressVisibilityPolicy
from models import (
    has_completed_workflow_finish, is_background_worker_agent, resolve_tool_path, unwrap_transcript_args,
)
from rendered_doc_verifier import RenderedDocumentQaVerifier
from root_cause_policy import MANDATE_TAG, RootCausePolicy
from screenshot_cleanup_policy import ScreenshotCleanupPolicy
from slash_command_router import SlashCommandAutoRouter
from step_and_homoglyph_policy import StepAndHomoglyphPolicy
from task_watchdog_policy import BackgroundTaskWatchdogPolicy
from turn_diff_tracker import (
    TurnDiffTracker, collect_completed_subagent_edits, is_project_executable_code,
    is_project_ui_file, is_safe_regular_file, read_current_turn_steps,
)
from visual_qa_verifier import VisualAndReplyVerifier

MAX_STOP_CONTINUATIONS_PER_TURN = 4
MAX_EXHAUSTIVE_STOP_CONTINUATIONS = 19
HIGH_CONTEXT_TOKEN_CEILING = 850000
SOFT_DIALOGUE_LINT_CEILING = 320000

IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".heic", ".heif", ".avif", ".bmp", ".tiff", ".tif"})
CHROME_PASSIVE_TOOLS = frozenset({"chrome_detach", "chrome_status", "chrome_list_tabs"})
CHROME_INSPECT_TOOLS = frozenset({"chrome_read_page", "chrome_get_page_text", "chrome_find"})
CHROME_TAB_ID_IN_GENERIC_RE = re.compile(r'"tabId"\s*:\s*(\d+)')
SNAPSHOT_INVALID_CONTROL_RE = re.compile(
    r"(?:\[(?:ref_\d+)\][^\n\\]{0,160}\(invalid\)|\b(?:Phone is required|Please enter your location|This field is required)\b)",
    re.IGNORECASE,
)
NON_SUBMIT_TREE_ROLE_RE = re.compile(
    r'(?:^|[\n"]|\\n)[ \t]*(?:checkbox|radio|combobox|option|textbox|searchbox|switch|tab)[ \t]+\\?"[^"\\\n]*\\?"[ \t]+\[(ref_\d+)\]',
    re.IGNORECASE,
)
HUMAN_GATE_BLOCKER_RE = re.compile(
    r"\b(?:captcha|recaptcha|hcaptcha|turnstile|cloudflare|2fa|otp|verification\s+code|"
    r"sign\s+in|log\s*in|\u043a\u0430\u043f\u0447\w*|\u0432\u043e\u0439\u0442\u0438|"
    r"\u0432\u043e\u0439\u0434\w*|\u0437\u0430\u043b\u043e\u0433\u0438\u043d\w*|\u0430\u0432\u0442\u043e\u0440\u0438\u0437\w*)\b",
    re.IGNORECASE,
)


@dataclass
class TurnAuditState:
    modified_files: list[str] = field(default_factory=list)
    diff_tracker: TurnDiffTracker = field(default_factory=TurnDiffTracker)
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
    chrome_filled_form: bool = False
    filled_form_tabs: set[int] = field(default_factory=set)
    invalid_form_tabs: set[int] = field(default_factory=set)
    unverified_submit_tabs: set[int] = field(default_factory=set)
    picker_refs: set[tuple[int, str]] = field(default_factory=set)
    page_has_search_ui: bool = False
    has_inspection_tool_call: bool = False

    @property
    def needs_chrome_detach(self) -> bool:
        return bool(self.active_chrome_tabs) or self.untracked_chrome_activity or self.pending_open_calls > 0


class TurnCompletionGate:
    """Audits the current turn's trajectory and modified files before allowing the agent to finish."""

    OPT_OUT_PHRASES = (
        "\u043d\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0439", "\u0441\u0430\u043c \u043f\u0440\u043e\u0432\u0435\u0440\u044e",
        "\u0431\u0435\u0437 \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0438", "\u0442\u043e\u043b\u044c\u043a\u043e \u043a\u043e\u0434",
        "\u043d\u0435 \u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439",
        "skip verification", "no verification", "code only", "don't test", "do not run tests",
    )
    EXPLICIT_VISUAL_QA_PHRASES = (
        "\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0432 \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435", "\u043f\u043e\u0441\u043c\u043e\u0442\u0440\u0438 \u0433\u043b\u0430\u0437\u0430\u043c\u0438",
        "\u0441\u0434\u0435\u043b\u0430\u0439 \u0441\u043a\u0440\u0438\u043d\u0448\u043e\u0442", "\u043f\u0440\u043e\u043a\u043b\u0438\u043a\u0430\u0439", "check in browser", "verify visually",
    )
    KEEP_DAEMON_OPT_IN_PHRASES = (
        "leave running", "keep running", "start server", "dev server", "run server", "daemon", "background",
        "accessible from phone", "from my phone",
        "\u043e\u0441\u0442\u0430\u0432\u044c \u0440\u0430\u0431\u043e\u0442\u0430\u0442\u044c", "\u0437\u0430\u043f\u0443\u0441\u0442\u0438 \u0441\u0435\u0440\u0432\u0435\u0440",
        "\u043f\u043e\u0434\u043d\u0438\u043c\u0438 \u0441\u0435\u0440\u0432\u0435\u0440", "\u0432 \u0444\u043e\u043d", "\u0434\u0435\u043c\u043e\u043d",
        "\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u044b\u043c \u0441 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430",
        "\u043e\u0442\u043a\u0440\u044b\u0442\u044c \u0441 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430",
        "\u0441\u043c\u043e\u0442\u0440\u0435\u0442\u044c \u0441 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430",
    )

    @classmethod
    def evaluate_stop(cls, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("terminationReason") != "NO_TOOL_CALL":
            return {"decision": "allow"}
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        expanded = os.path.expanduser(transcript_path) if transcript_path else ""
        if not expanded or not is_safe_regular_file(expanded):
            return {"decision": "allow"}
        turn_steps = read_current_turn_steps(expanded)
        if not payload.get("fullyIdle", True):
            return BackgroundTaskWatchdogPolicy.evaluate_while_busy(payload, turn_steps) or {"decision": "allow"}
        if not turn_steps:
            return {"decision": "allow"}
        raw_user_input = str(payload.get("lastUserInput") or "")
        cwd = str(payload.get("cwd") or "")
        if has_completed_workflow_finish(turn_steps):
            ScreenshotCleanupPolicy.cleanup_on_turn_allow(turn_steps, raw_user_input, expanded, cwd=cwd, is_worker=True)
            return {"decision": "allow"}

        is_worker = is_background_worker_agent(raw_user_input, expanded)
        is_exhaustive = not is_worker and CampaignExecutionPolicy.is_active_exhaustive_session(raw_user_input, expanded)
        max_gates = MAX_EXHAUSTIVE_STOP_CONTINUATIONS if is_exhaustive else MAX_STOP_CONTINUATIONS_PER_TURN
        if max(int(payload.get("executionNum") or 0), cls._count_prior_stop_gates(turn_steps)) >= max_gates:
            ScreenshotCleanupPolicy.cleanup_on_turn_allow(turn_steps, raw_user_input, expanded, cwd=cwd, is_worker=is_worker)
            return {"decision": "allow"}

        state = cls._collect_turn_state(turn_steps, cwd=cwd, transcript_path=expanded, is_worker=is_worker)
        latest_tokens = cls._latest_context_tokens(turn_steps)
        emergency_high_context = latest_tokens >= HIGH_CONTEXT_TOKEN_CEILING
        issues: list[str] = []
        if state.modified_files and not emergency_high_context:
            disk_issue = state.diff_tracker.audit_all_on_stop(raw_user_input)
            if disk_issue:
                issues.append(disk_issue)
        for early in (
            InfraSecurityPolicy.verify_reply_commands(turn_steps, state.modified_files, raw_user_input, is_worker),
            SlashCommandAutoRouter.verify_no_slash_command_buck_passing(turn_steps, raw_user_input),
        ):
            if early:
                issues.append(early)

        if emergency_high_context:
            if issues:
                return cls._continue_with_aggregated_issues(issues, turn_steps)
            return ScreenshotCleanupPolicy.finalize_turn_allow(
                needs_chrome_detach=state.needs_chrome_detach, active_chrome_tabs=state.active_chrome_tabs,
                turn_steps=turn_steps, raw_user_input=raw_user_input, transcript_path=expanded, cwd=cwd, is_worker=is_worker,
            )

        if not is_worker:
            for chk in (
                DialoguePolicy.verify_no_inline_progress_checklist(turn_steps),
                BrowserWorkflowPolicy.verify_no_lazy_browser_delegation(turn_steps, raw_user_input),
                DialoguePolicy.verify_pending_user_action_visible(turn_steps),
                OperatorAutonomyPolicy.verify(turn_steps, state.diff_tracker, raw_user_input),
                FactualPrecisionPolicy.verify(
                    turn_steps, raw_user_input, expanded,
                    has_inspection_tool_call=state.has_inspection_tool_call, latest_tokens=latest_tokens,
                ),
            ):
                if chk:
                    issues.append(chk)
        if latest_tokens < SOFT_DIALOGUE_LINT_CEILING:
            for chk in (
                DialoguePolicy.verify_last_response_no_flattery(turn_steps),
                DialoguePolicy.verify_evidence_before_verdict(turn_steps),
                DialoguePolicy.verify_disruptive_command_warnings(turn_steps),
                DialoguePolicy.verify_human_message_drafts(turn_steps, raw_user_input),
                DialoguePolicy.verify_explanation_clarity(turn_steps),
                DialoguePolicy.verify_no_permission_stalling(turn_steps, raw_user_input),
                None if is_worker else StepAndHomoglyphPolicy.verify_reply_no_homoglyphs(turn_steps),
                CitationLinkVerifier.verify_last_response(turn_steps),
            ):
                if chk:
                    issues.append(chk)

        return cls._evaluate_runtime_completion_gates(
            state, turn_steps, raw_user_input, latest_tokens,
            prior_issues=issues, is_worker=is_worker, transcript_path=expanded, cwd=cwd, payload=payload,
        )

    @classmethod
    def _evaluate_runtime_completion_gates(
        cls, state: TurnAuditState, turn_steps: list[dict[str, Any]], raw_user_input: str, latest_tokens: int = 0,
        *, prior_issues: list[str] | None = None, is_worker: bool = False, transcript_path: str = "",
        cwd: str = "", payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        last_user_input = raw_user_input.lower()
        skip_verification = any(phrase in last_user_input for phrase in cls.OPT_OUT_PHRASES)
        human_blocked = cls._last_response_reports_human_blocker(turn_steps)
        issues = list(prior_issues or [])

        if not skip_verification and state.last_code_edit_idx is not None:
            if state.last_code_verify_idx is None or state.last_code_verify_idx < state.last_code_edit_idx:
                issues.append(
                    f"SENIOR-STANDARDS CODE VERIFICATION GATE: You modified code file '{state.last_edited_code_file}' "
                    "without running any syntax, unit, resilience, or live verification check AFTER your final code "
                    "edit. Verify your final changes end-to-end before reporting done."
                )

        if not skip_verification:
            subagent_issue = AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                turn_steps, state.modified_files, raw_user_input,
                is_worker=is_worker, cwd=cwd, transcript_path=transcript_path,
            )
            if subagent_issue:
                issues.append(subagent_issue)

        if not skip_verification and not is_worker and state.last_ui_edit_idx is not None:
            if state.last_visual_inspect_idx is None or state.last_visual_inspect_idx < state.last_ui_edit_idx:
                issues.append(VisualAndReplyVerifier.visual_qa_gate_reason(state.last_edited_ui_file))
            else:
                dual_issue = VisualAndReplyVerifier.verify_dual_viewport_qa(
                    turn_steps, state.last_ui_edit_idx, cwd=cwd, last_edited_ui_file=state.last_edited_ui_file, transcript_path=transcript_path
                )
                if dual_issue:
                    issues.append(dual_issue)

        if not skip_verification and not is_worker:
            for chk in (EvidenceCoveragePolicy.verify(turn_steps), RenderedDocumentQaVerifier.verify(turn_steps, cwd=cwd)):
                if chk:
                    issues.append(chk)

        allow_persistent_daemon = any(p in last_user_input for p in cls.KEEP_DAEMON_OPT_IN_PHRASES)
        daemon_issue = BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(
            turn_steps, state.last_daemon_start_idx, state.last_task_kill_idx,
            allow_persistent_daemon=allow_persistent_daemon, is_worker=is_worker,
        )
        if daemon_issue:
            issues.append(daemon_issue)

        if not skip_verification:
            plan_issue = ProgressVisibilityPolicy.verify_plan_closed_on_stop(
                turn_steps, raw_user_input, is_worker=is_worker, human_blocked=human_blocked, transcript_path=transcript_path, payload=payload
            )
            if plan_issue:
                issues.append(plan_issue)

        if issues:
            return cls._continue_with_aggregated_issues(issues, turn_steps)

        form_issue = cls._verify_chrome_form_gates(state, turn_steps, skip_verification, human_blocked)
        if form_issue is not None:
            return form_issue

        if not is_worker:
            if not skip_verification and not human_blocked:
                monolith_issue = CodebaseScalePolicy.verify_monolith_elimination_on_stop(
                    raw_user_input, cwd, turn_steps, transcript_path
                )
                if monolith_issue:
                    return cls._continue_preserving_reply(monolith_issue, turn_steps)
            campaign_cont = CampaignExecutionPolicy.evaluate_exhaustive_stop(
                turn_steps, raw_user_input, latest_tokens, state.modified_files, transcript_path
            )
            if campaign_cont is not None:
                return campaign_cont

        search_issue = cls._verify_ui_search_exhaustion_gate(state, turn_steps, skip_verification)
        if search_issue is not None:
            return search_issue

        if not skip_verification and not state.has_inspection_tool_call and RootCausePolicy.is_recurring_failure_prompt(raw_user_input):
            return cls._continue_preserving_reply(
                "SENIOR-STANDARDS RECURRING-BUG AUDIT GATE: The user reported a recurring or multi-time bug and you "
                "answered from memory with ZERO code/system inspection tool calls. Never assume your earlier patch "
                "already covered every path: map and inspect ALL sibling callers, background tasks, concurrency locks "
                "(TOCTOU), and UI state indicators touching that resource across the codebase before replying.",
                turn_steps,
            )

        empty_reply_issue = None if is_worker else VisualAndReplyVerifier.verify_non_empty_final_reply(turn_steps, raw_user_input)
        if empty_reply_issue:
            return {"decision": "continue", "reason": empty_reply_issue}
        swallowed_issue = None if is_worker else cls._swallowed_answer_issue(turn_steps)
        if swallowed_issue:
            return {"decision": "continue", "reason": swallowed_issue}

        return ScreenshotCleanupPolicy.finalize_turn_allow(
            needs_chrome_detach=state.needs_chrome_detach, active_chrome_tabs=state.active_chrome_tabs,
            turn_steps=turn_steps, raw_user_input=raw_user_input, transcript_path=transcript_path, cwd=cwd, is_worker=is_worker,
        )

    @classmethod
    def _continue_with_aggregated_issues(cls, issues: list[str], turn_steps: list[dict[str, Any]]) -> dict[str, str]:
        deduped: list[str] = []
        for item in issues:
            if item and item not in deduped:
                deduped.append(item)
        if len(deduped) == 1:
            return cls._continue_preserving_reply(deduped[0], turn_steps)
        numbered = "\n".join(f"{idx}. {msg}" for idx, msg in enumerate(deduped, 1))
        return cls._continue_preserving_reply(
            f"MULTIPLE STOP GATES FAILED - FIX ALL IN ONE PASS:\n{numbered}",
            turn_steps,
        )

    @classmethod
    def _verify_chrome_form_gates(
        cls, state: TurnAuditState, turn_steps: list[dict[str, Any]], skip_verification: bool, human_blocked: bool
    ) -> dict[str, Any] | None:
        if skip_verification or human_blocked:
            return None
        if state.chrome_filled_form and state.invalid_form_tabs:
            return cls._continue_preserving_reply(
                "SENIOR-STANDARDS FORM VALIDATION GATE: Open form snapshot(s) still contain unresolved validation "
                "errors ('(invalid)' controls or required-field messages). Fix every invalid combobox, paired "
                "country-code + local-phone field, and truncated autocomplete input (click [role='option'] items "
                "directly, omit duplicate '+country_code' from split Phone inputs), re-verify clean state via "
                "chrome_read_page, and call chrome_detach({}) before finishing.",
                turn_steps,
            )
        if state.unverified_submit_tabs:
            tabs_csv = ", ".join(str(t) for t in sorted(state.unverified_submit_tabs))
            return cls._continue_preserving_reply(
                f"SENIOR-STANDARDS POST-SUBMIT VERIFICATION GATE: You clicked an action/submit button on filled form "
                f"tabId(s) [{tabs_csv}] without reading the post-click page state! Call chrome_read_page or "
                "chrome_get_page_text on each submitted tab to verify 0 '(invalid)' errors remain, complete any "
                "follow-up Review/Submit/verification-code wizard screen, and confirm an explicit receipt before "
                "counting the submission as delivered.",
                turn_steps,
            )
        return None

    @classmethod
    def _verify_ui_search_exhaustion_gate(
        cls, state: TurnAuditState, turn_steps: list[dict[str, Any]], skip_verification: bool
    ) -> dict[str, Any] | None:
        if (
            not skip_verification and state.chrome_inspected_page and state.page_has_search_ui
            and not state.chrome_typed_in_page and cls._last_response_claims_ui_absence(turn_steps)
        ):
            return cls._continue_preserving_reply(
                "SENIOR-STANDARDS UI SEARCH EXHAUSTION GATE: You claimed a field, form, or capability is "
                "absent/unavailable on the inspected website while the page exposes an on-page search bar that you "
                "NEVER used (0 chrome_type calls). Click the site's search bar and run 2-3 short root-word queries "
                "in the page's native UI language (plus check Actions/Services menus), then chrome_detach({}) before "
                "concluding whether it exists.",
                turn_steps,
            )
        return None

    @staticmethod
    def _continue_preserving_reply(reason: str, turn_steps: list[dict[str, Any]]) -> dict[str, str]:
        prior_max = max(
            (len(str(s.get("content") or "").strip()) for s in turn_steps if s.get("type") == "PLANNER_RESPONSE"),
            default=0,
        )
        if prior_max >= 240:
            reason = (
                f"{reason} UI STREAM COALESCING RULE: Continuing this turn collapses your earlier messages into the "
                "hidden steps drawer - after completing this check, your new final response MUST include your "
                "complete, self-contained answer for the user (never end with a short 'Done / Verified' stub)."
            )
        return {"decision": "continue", "reason": reason}

    @classmethod
    def _swallowed_answer_issue(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_gate_idx = -1
        for idx, step in enumerate(turn_steps):
            if cls._is_stop_gate_system_message(step):
                last_gate_idx = idx
        if last_gate_idx < 0:
            return None
        pre_max = max(
            (len(str(s.get("content") or "").strip()) for s in turn_steps[:last_gate_idx] if s.get("type") == "PLANNER_RESPONSE"),
            default=0,
        )
        final_len = 0
        for step in reversed(turn_steps[last_gate_idx + 1 :]):
            if step.get("type") == "PLANNER_RESPONSE":
                final_len = len(str(step.get("content") or "").strip())
                break
        if pre_max >= 500 and final_len < 240 and final_len * 3 < pre_max:
            return (
                f"SENIOR-STANDARDS FINAL-ANSWER VISIBILITY GATE: Your main {pre_max}-char answer was emitted before "
                "a Stop-hook continuation and is now hidden inside Antigravity's collapsed steps drawer, while your "
                f"final visible message is only {final_len} chars. Output your complete, self-contained final answer "
                "now so the user sees all findings and tables directly without clicking to expand hidden steps."
            )
        return None

    @classmethod
    def _collect_turn_state(
        cls, turn_steps: list[dict[str, Any]], cwd: str = "", *, transcript_path: str = "", is_worker: bool = False
    ) -> TurnAuditState:
        state = TurnAuditState()
        pending_tids: list[int] = []
        last_chrome_tid = -1
        for idx, step in enumerate(turn_steps):
            if step.get("type") == "GENERIC":
                snap_tid = pending_tids.pop(0) if pending_tids else -1
                content = str(step.get("content") or "")
                if "<untrusted_webpage_content>" in content:
                    if snap_tid < 0:
                        m_tid = CHROME_TAB_ID_IN_GENERIC_RE.search(content)
                        snap_tid = int(m_tid.group(1)) if m_tid else last_chrome_tid
                    if not state.page_has_search_ui and ON_PAGE_SEARCH_CONTROL_RE.search(content):
                        state.page_has_search_ui = True
                    for cb_m in COMBOBOX_TREE_LINE_RE.finditer(content):
                        state.picker_refs.add((snap_tid, cb_m.group(2)))
                    for opt_m in OPTION_TREE_LINE_RE.finditer(content):
                        state.picker_refs.add((snap_tid, opt_m.group(2)))
                    for ns_m in NON_SUBMIT_TREE_ROLE_RE.finditer(content):
                        state.picker_refs.add((snap_tid, ns_m.group(1)))
                    if '"tree"' in content:
                        if SNAPSHOT_INVALID_CONTROL_RE.search(content):
                            state.invalid_form_tabs.add(snap_tid)
                        else:
                            state.invalid_form_tabs.discard(snap_tid)
                if state.pending_open_calls > 0 and '"tabId"' in content:
                    opened_ids = [int(m) for m in CHROME_TAB_ID_IN_GENERIC_RE.findall(content)]
                    if opened_ids:
                        state.active_chrome_tabs.update(opened_ids)
                        state.pending_open_calls = max(0, state.pending_open_calls - 1)
            tool_calls = step.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            pending_tids.clear()
            generic_results: list[dict[str, Any]] = []
            for probe in range(idx + 1, len(turn_steps)):
                pt = turn_steps[probe].get("type")
                if pt == "GENERIC":
                    generic_results.append(turn_steps[probe])
                elif pt != "SYSTEM_MESSAGE":
                    break
            has_exact_results = len(generic_results) == len(tool_calls)
            for tc_pos, tc in enumerate(tool_calls):
                if not isinstance(tc, dict):
                    pending_tids.append(-1)
                    continue
                extracted = BrowserWorkflowPolicy.extract_chrome_call(str(tc.get("name") or ""), unwrap_transcript_args(tc.get("args")))
                tc_tid = extracted[1].get("tabId") if extracted else None
                clean_tid = tc_tid if isinstance(tc_tid, int) and not isinstance(tc_tid, bool) else -1
                pending_tids.append(clean_tid)
                if clean_tid > 0:
                    last_chrome_tid = clean_tid
                res_step = generic_results[tc_pos] if has_exact_results else None
                if res_step is not None and cls._was_rejected_before_effect(extracted, res_step):
                    continue
                cls._record_tool_call(state, idx, tc, extracted, cwd=cwd, result_errored=cls._is_step_error(res_step))

        if not is_worker and transcript_path:
            for comp_idx, child_fp, is_ui, is_code, _is_fw in collect_completed_subagent_edits(turn_steps, transcript_path, cwd=cwd):
                if (is_ui or is_code) and child_fp not in state.modified_files:
                    state.modified_files.append(child_fp)
                if is_ui and (state.last_ui_edit_idx is None or comp_idx >= state.last_ui_edit_idx):
                    state.last_ui_edit_idx = comp_idx
                    state.last_edited_ui_file = os.path.basename(child_fp)
                if is_code and (state.last_code_edit_idx is None or comp_idx >= state.last_code_edit_idx):
                    state.last_code_edit_idx = comp_idx
                    state.last_edited_code_file = os.path.basename(child_fp)
        return state

    @staticmethod
    def _is_step_error(res_step: dict[str, Any] | None) -> bool:
        if not res_step:
            return False
        if str(res_step.get("status") or "").upper() == "ERROR" or bool(res_step.get("error")):
            return True
        return str(res_step.get("content") or "").lstrip().startswith("Encountered error in tool execution:")

    @classmethod
    def _was_rejected_before_effect(cls, extracted: tuple[str, dict[str, Any]] | None, result_step: dict[str, Any]) -> bool:
        if not cls._is_step_error(result_step):
            return False
        err_blob = f"{result_step.get('error') or ''}\n{result_step.get('content') or ''}".lower()
        if "denied by pre-tool hook" in err_blob:
            return True
        tool_name = extracted[0] if extracted else ""
        return tool_name in ("chrome_open_tab", "chrome_open_tabs") and '"tabid"' not in err_blob

    @staticmethod
    def _last_response_claims_ui_absence(turn_steps: list[dict[str, Any]]) -> bool:
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                text = str(step.get("content") or "")
                return bool(text and UI_ABSENCE_CLAIM_RE.search(text))
        return False

    @staticmethod
    def _last_response_reports_human_blocker(turn_steps: list[dict[str, Any]]) -> bool:
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                text = str(step.get("content") or "")
                return bool(text and HUMAN_GATE_BLOCKER_RE.search(text))
        return False

    @staticmethod
    def _is_stop_gate_system_message(step: dict[str, Any]) -> bool:
        if step.get("type") != "SYSTEM_MESSAGE":
            return False
        content = str(step.get("content") or "")
        exempt = (MANDATE_TAG, "[CARD:", "AUTO-SLASH [", "[COMPACTION_MEMORY_VAULT:", "[PARENT_SESSION_MEMORY_VAULT:")
        if any(tag in content for tag in exempt):
            return False
        return "Stop hook blocked termination:" in content or "MULTIPLE STOP GATES FAILED" in content or "SENIOR-STANDARDS" in content

    @classmethod
    def _count_prior_stop_gates(cls, turn_steps: list[dict[str, Any]]) -> int:
        return sum(1 for step in turn_steps if cls._is_stop_gate_system_message(step))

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
    def _record_tool_call(
        cls, state: TurnAuditState, idx: int, tc: dict[str, Any],
        extracted_chrome: tuple[str, dict[str, Any]] | None = None, *, cwd: str = "", result_errored: bool = False,
    ) -> None:
        name = str(tc.get("name") or "")
        args = unwrap_transcript_args(tc.get("args"))

        if extracted_chrome is not None:
            state.has_inspection_tool_call = True
            if extracted_chrome[0] not in CHROME_PASSIVE_TOOLS and not result_errored:
                state.last_code_verify_idx = idx
            cls._record_chrome_tool(state, extracted_chrome[0], extracted_chrome[1])
            return

        if name in ("write_file", "edit_file"):
            if result_errored:
                return
            raw_path = str(args.get("Path") or "")
            file_path = resolve_tool_path(raw_path, cwd) if raw_path else ""
            is_comment_only = False
            if file_path:
                state.modified_files.append(file_path)
                is_comment_only = state.diff_tracker.record_file_tool(name, file_path, args)
            if is_project_ui_file(file_path, cwd=cwd) and not is_comment_only:
                state.last_ui_edit_idx = idx
                state.last_edited_ui_file = os.path.basename(file_path)
            if is_project_executable_code(file_path, cwd=cwd):
                state.last_code_edit_idx = idx
                state.last_edited_code_file = os.path.basename(file_path)
            return

        if name == "run_command":
            state.has_inspection_tool_call = True
            if not result_errored:
                state.last_code_verify_idx = idx
            if args.get("IsDaemon") is True or str(args.get("IsDaemon") or "").lower() == "true":
                state.last_daemon_start_idx = idx
            return

        if name in ("invoke_subagent", "call_mcp_tool", "run_workflow"):
            state.has_inspection_tool_call = True
            if name in ("call_mcp_tool", "run_workflow") and not result_errored:
                state.last_code_verify_idx = idx
            return

        if name == "manage_task" and str(args.get("Action") or "").strip().lower() == "kill":
            state.last_task_kill_idx = idx
            return

        if name == "read_file":
            state.has_inspection_tool_call = True
            raw_read = str(args.get("Path") or "")
            if "/.user_uploaded/" in raw_read.replace("\\", "/").lower():
                return
            _, ext = os.path.splitext(raw_read.lower())
            if ext in IMAGE_EXTENSIONS and not result_errored:
                state.last_visual_inspect_idx = idx

    @staticmethod
    def _record_chrome_tool(state: TurnAuditState, tool_name: str, mcp_args: dict[str, Any]) -> None:
        tab_id = mcp_args.get("tabId")
        valid_tid = tab_id if isinstance(tab_id, int) and not isinstance(tab_id, bool) else None

        if tool_name in CHROME_INSPECT_TOOLS or tool_name == "chrome_wait_for":
            if tool_name in CHROME_INSPECT_TOOLS:
                state.chrome_inspected_page = True
            if valid_tid is not None:
                state.unverified_submit_tabs.discard(valid_tid)
        elif tool_name == "chrome_type":
            state.chrome_typed_in_page = True
            state.chrome_filled_form = True
            if valid_tid is not None:
                state.filled_form_tabs.add(valid_tid)
        elif tool_name in ("chrome_select_option", "chrome_upload_file"):
            state.chrome_filled_form = True
            if valid_tid is not None:
                state.filled_form_tabs.add(valid_tid)
        elif tool_name == "chrome_click" and valid_tid is not None and valid_tid in state.filled_form_tabs:
            raw_ref = str(mcp_args.get("ref") or "").strip().strip("[]")
            norm_ref = f"ref_{raw_ref}" if raw_ref.isdigit() else raw_ref
            if (valid_tid, norm_ref) not in state.picker_refs and (-1, norm_ref) not in state.picker_refs:
                state.unverified_submit_tabs.add(valid_tid)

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
                state.filled_form_tabs.discard(valid_tid)
                state.invalid_form_tabs.discard(valid_tid)
                state.unverified_submit_tabs.discard(valid_tid)
            return

        if tool_name == "chrome_navigate" and valid_tid is not None:
            state.filled_form_tabs.discard(valid_tid)
            state.invalid_form_tabs.discard(valid_tid)
            state.unverified_submit_tabs.discard(valid_tid)

        if tool_name in ("chrome_open_tab", "chrome_open_tabs"):
            state.pending_open_calls += 1
            return

        if tool_name and tool_name not in CHROME_PASSIVE_TOOLS:
            if valid_tid is not None:
                state.active_chrome_tabs.add(valid_tid)
            else:
                state.untracked_chrome_activity = True
