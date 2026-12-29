"""Native update_steps + update_focus progress tracking and cross-turn 100% step completion policy."""
from __future__ import annotations

import json
import os
import re
from typing import Any

from campaign_policy import is_pause_or_readonly_prompt
from headless_progress_detector import (
    GENERIC_ERR_PREFIX_RE,
    PRIOR_PROGRESS_DENIAL_TAGS,
    collect_batch_generics,
    ever_called_progress_tool,
    is_generic_tool_error,
    runtime_lacks_progress_tools,
    step_signals_missing_progress_tools,
)
from models import (
    GateVerdict,
    is_background_worker_agent,
    is_user_turn_boundary,
    parse_truncated_fields,
    rehydrate_truncated_steps,
    unwrap_transcript_args,
)
from slash_command_router import PURE_TRANSLATE_OR_EXPLAIN_RE
from turn_diff_tracker import is_safe_regular_file

FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
INLINE_BACKTICK_RE = re.compile(r"`([^`\n]+)`")
INLINE_CODE_OR_URL_RE = re.compile(r"`[^`\n]*`|https?://\S+|/[A-Za-z0-9._/-]*\?[A-Za-z0-9_.%&=/+-]+")
SUDO_TOKEN_RE = re.compile(r"\bsudo\b")
HALT_OR_CANCEL_PLAN_RE = re.compile(
    r"(?:^[\s.!?]*(?:stop|cancel|abort|never\s*mind|\u0441\u0442\u043e\u043f|\u043e\u0442\u0431\u043e\u0439|"
    r"\u043e\u0442\u043c\u0435\u043d\u0430|\u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c|"
    r"\u0442\u0430\u043a[.,\s]+\u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c)[\s.!?]*$|"
    r"\b(?:stop\s+right\s+now|cancel\s+(?:that|it|the\s+(?:task|plan))|forget\s+(?:that|it|about)|scrap\s+(?:that|it)|"
    r"\u043e\u0442\u043c\u0435\u043d\u0438\s+(?:\u044d\u0442\u043e|\u0437\u0430\u0434\u0430\u0447\w*|\u043f\u043b\u0430\u043d)|"
    r"\u043e\u0442\u0431\u043e\u0439\b|\u0437\u0430\u0431\u0443\u0434\u044c(?:\s+\u043f\u0440\u043e\s+\u044d\u0442\u043e|\s+\u044d\u0442\u043e)?\b))",
    re.IGNORECASE,
)
ASYNC_WAKEUP_SYS_RE = re.compile(
    r"(?:\[Message\]|\bsender=[0-9a-fA-F-]{8,}|\bTask\s+id\s+\"|finished\s+with\s+result:|"
    r"Background\s+(?:task|command)\b|\bworkflow\s+(?:finished|completed|failed)\b)",
    re.IGNORECASE,
)
IMPERATIVE_RUN_RE = re.compile(
    r"\b(?:run|execute|paste|\u0437\u0430\u043f\u0443\u0441\u0442\u0438(?:\u0442\u0435)?|"
    r"\u0432\u044b\u043f\u043e\u043b\u043d\u0438(?:\u0442\u0435)?|\u0432\u0432\u0435\u0434\u0438(?:\u0442\u0435)?)\b",
    re.IGNORECASE,
)
CARD_INJECTION_TAGS = (
    "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]",
    "[CARD:",
    "AUTO-SLASH [",
    "[COMPACTION_MEMORY_VAULT:",
    "[PARENT_SESSION_MEMORY_VAULT:",
    "[POST_COMPACTION_GROUND_TRUTH_MANDATE]",
)
PASSIVE_WATCHDOG_TOOLS = frozenset({"manage_task", "schedule", "update_focus"})
NON_WORK_TOOLS = PASSIVE_WATCHDOG_TOOLS | frozenset({"update_steps"})

MAX_SESSION_PLAN_TAIL_BYTES = 2 * 1024 * 1024
MAX_PRETOOL_PROGRESS_DENIALS_PER_TURN = 3
MIN_MULTI_STEP_PLAN_ITEMS = 3
UNPLANNED_VISIBLE_ROUNDS_THRESHOLD = 3
UNPLANNED_TOTAL_ROUNDS_THRESHOLD = 7

STEP_FOCUS_REASON = (
    "STEP FOCUS GATE: Whenever calling `update_steps` on an active multi-step plan, call `update_focus` in parallel "
    "so Antigravity's live status bar shows the active task focus instead of bare `Working` (track progress strictly "
    "via native `update_steps` + `update_focus` - do NOT paste duplicate Markdown progress checklists in chat text)."
)
PLAN_GATE_REASON = (
    "LIVE PROGRESS PLAN GATE: You are running a multi-round or multi-subagent task without initializing the native "
    "`update_steps` checklist. Retry this exact tool batch calling `update_steps` (3-8 concise steps in the user's "
    "language) and `update_focus` in parallel (do NOT paste duplicate Markdown progress checklists in chat prose)."
)
SILENT_SUBAGENT_FOCUS_REASON = (
    "LIVE FOCUS GATE: Never launch subagents or agent workflows in silence during an active multi-step plan. Retry "
    "this batch with 1-2 plain status sentences stating what is being delegated plus `update_focus` in parallel "
    "(do NOT paste duplicate Markdown progress checklists in chat prose)."
)
UNFOCUSED_VISIBLE_REASON = (
    "LIVE FOCUS GATE: Emitting consecutive visible mid-turn prose blocks with tool calls without `update_focus` "
    "resets Antigravity's live status bar to bare `Working`. Retry this batch calling `update_focus` in parallel "
    "(do NOT paste duplicate Markdown progress checklists in chat prose)."
)
STEP_COMPLETION_REASON = (
    "SENIOR-STANDARDS STEP COMPLETION GATE: Your native `update_steps` checklist still has unfinished steps "
    "('in_progress' or 'pending') while you are ending the turn idle (`0` running tools/subagents). Complete the "
    "remaining work with real tool calls now, then call `update_steps` marking every finished step 'done' before "
    "emitting your complete final reply."
)


class ProgressVisibilityPolicy:
    """Enforces native update_steps + update_focus tracking and cross-turn 100% step completion."""

    @staticmethod
    def parse_steps_state(args: dict[str, Any]) -> list[dict[str, Any]] | None:
        raw = args.get("steps")
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except (json.JSONDecodeError, ValueError):
                return None
            if not isinstance(parsed, list):
                return None
            items = parsed
        else:
            return None
        if not items:
            return []
        valid = [s for s in items if isinstance(s, dict) and str(s.get("title") or "").strip()]
        return valid if valid else None

    @classmethod
    def parse_steps_arg(cls, args: dict[str, Any]) -> list[dict[str, Any]]:
        return cls.parse_steps_state(args) or []

    @classmethod
    def step_counts(cls, steps: list[dict[str, Any]]) -> tuple[int, int, int]:
        total = len(steps)
        done = sum(1 for s in steps if str(s.get("status") or "").strip().lower() in ("done", "skipped"))
        return (total, done, max(0, total - done))

    @classmethod
    def evaluate_pre_tool(
        cls,
        payload: dict[str, Any],
        turn_steps: list[dict[str, Any]],
        planner_steps: list[dict[str, Any]],
        transcript_path: str,
    ) -> GateVerdict:
        if not turn_steps or not planner_steps:
            return GateVerdict(True)
        if is_background_worker_agent(str(payload.get("lastUserInput") or ""), transcript_path):
            return GateVerdict(True)

        latest = planner_steps[-1]
        latest_tools = [tc for tc in (latest.get("tool_calls") or []) if isinstance(tc, dict)]
        latest_names = {str(tc.get("name") or "") for tc in latest_tools}
        if not latest_names or "ask_question" in latest_names or latest_names.issubset(PASSIVE_WATCHDOG_TOOLS):
            return GateVerdict(True)

        latest_idx = next((i for i in range(len(turn_steps) - 1, -1, -1) if turn_steps[i] is latest), -1)
        if latest_idx >= 0 and len(cls._collect_batch_generics(turn_steps, latest_idx, len(latest_tools))) >= len(
            latest_tools
        ):
            return GateVerdict(True)

        prior_total, prior_rem, prior_called, prior_lacks = cls._recover_prior_session_state(transcript_path)
        if runtime_lacks_progress_tools(
            payload, turn_steps, transcript_path,
            exclude_step=latest, prior_called=prior_called, prior_lacks=prior_lacks,
        ):
            return GateVerdict(True)

        total_denials, prev_was_denial = cls._inspect_prior_progress_denials(turn_steps, latest)
        ever_called = ever_called_progress_tool(turn_steps, exclude_step=latest, prior_called=prior_called)
        if prev_was_denial or total_denials >= MAX_PRETOOL_PROGRESS_DENIALS_PER_TURN or (total_denials >= 1 and not ever_called):
            return GateVerdict(True)

        latest_text = str(latest.get("content") or "").strip()
        has_latest_focus = "update_focus" in latest_names
        if "update_steps" in latest_names:
            return cls._evaluate_active_update_steps(latest_tools, has_latest_focus)

        hist = cls._scan_completed_history(turn_steps, latest, prior_total=prior_total, prior_rem=prior_rem)
        latest_subagents = cls._count_subagent_calls(latest_tools)
        if not hist["has_active_plan"]:
            unplanned_multi = not hist["ever_had_plan"] and (
                hist["subagent_calls"] + latest_subagents >= 2
                or (hist["visible_rounds"] >= UNPLANNED_VISIBLE_ROUNDS_THRESHOLD and bool(latest_text))
                or hist["completed_rounds"] >= UNPLANNED_TOTAL_ROUNDS_THRESHOLD
            )
            return GateVerdict(False, PLAN_GATE_REASON) if unplanned_multi else GateVerdict(True)

        if latest_subagents >= 1 and (not latest_text or not has_latest_focus):
            return GateVerdict(False, SILENT_SUBAGENT_FOCUS_REASON)

        if bool(latest_text) and not has_latest_focus and hist["consecutive_unfocused_visible"] >= 1:
            return GateVerdict(False, UNFOCUSED_VISIBLE_REASON)
        return GateVerdict(True)

    @classmethod
    def verify_plan_closed_on_stop(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        *,
        is_worker: bool = False,
        human_blocked: bool = False,
        transcript_path: str = "",
        payload: dict[str, Any] | None = None,
    ) -> str | None:
        if is_worker or human_blocked or not turn_steps:
            return None
        if raw_user_input and (
            is_pause_or_readonly_prompt(raw_user_input)
            or PURE_TRANSLATE_OR_EXPLAIN_RE.search(raw_user_input)
            or cls._is_readonly_user_opt_in(raw_user_input)
        ):
            return None

        prior_total, prior_rem, prior_called, prior_lacks = cls._recover_prior_session_state(transcript_path)
        if runtime_lacks_progress_tools(
            payload or {}, turn_steps, transcript_path, prior_called=prior_called, prior_lacks=prior_lacks
        ):
            return None

        segment_steps = turn_steps[cls._latest_wakeup_segment_start(turn_steps) :]
        if any(
            s.get("type") == "SYSTEM_MESSAGE" and "STEP COMPLETION GATE" in str(s.get("content") or "")
            for s in segment_steps
        ):
            return None

        latest_total = latest_remaining = 0
        saw_turn_steps_update = False
        asked_question_tool = False
        final_planner_text = ""
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            final_planner_text = str(step.get("content") or "").strip()
            tcs = [tc for tc in (step.get("tool_calls") or []) if isinstance(tc, dict)]
            if not tcs:
                continue
            effective_tcs = cls._effective_completed_tools(turn_steps, idx, tcs)
            if not effective_tcs:
                continue
            eff_names = {str(tc.get("name") or "") for tc in effective_tcs}
            if "ask_question" in eff_names:
                asked_question_tool = True
            elif not eff_names.issubset(NON_WORK_TOOLS):
                asked_question_tool = False
            for tc in effective_tcs:
                if str(tc.get("name") or "") == "update_steps":
                    steps = cls.parse_steps_state(unwrap_transcript_args(tc.get("args")))
                    if steps is not None:
                        saw_turn_steps_update = True
                        latest_total, _done, latest_remaining = cls.step_counts(steps)
                        if latest_remaining > 0 and "ask_question" not in eff_names:
                            asked_question_tool = False

        if not saw_turn_steps_update:
            latest_total, latest_remaining = prior_total, prior_rem

        if latest_total < MIN_MULTI_STEP_PLAN_ITEMS or latest_remaining <= 0:
            return None
        if asked_question_tool or cls._is_pausing_for_user(final_planner_text):
            return None
        return STEP_COMPLETION_REASON

    @classmethod
    def _recover_prior_session_plan(cls, transcript_path: str) -> tuple[int, int]:
        total, rem, _called, _lacks = cls._recover_prior_session_state(transcript_path)
        return (total, rem)

    @classmethod
    def _recover_prior_session_state(cls, transcript_path: str) -> tuple[int, int, bool, bool]:
        if not transcript_path:
            return (0, 0, False, False)
        expanded = os.path.expanduser(transcript_path)
        if not is_safe_regular_file(expanded):
            return (0, 0, False, False)
        try:
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_SESSION_PLAN_TAIL_BYTES:
                    fh.seek(size - MAX_SESSION_PLAN_TAIL_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return (0, 0, False, False)

        steps: list[dict[str, Any]] = []
        last_cp_idx = -1
        for raw in raw_lines:
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if isinstance(obj, dict):
                steps.append(obj)
                if obj.get("type") == "CHECKPOINT":
                    last_cp_idx = len(steps) - 1

        active = steps[last_cp_idx + 1 :] if last_cp_idx >= 0 else steps
        last_user_idx = -1
        for idx, step in enumerate(active):
            if is_user_turn_boundary(step):
                last_user_idx = idx
        if last_user_idx <= 0:
            return (0, 0, False, False)

        prior_steps = rehydrate_truncated_steps(
            active[:last_user_idx], expanded, needed_fields=("tool_calls",)
        )
        latest_total = latest_remaining = 0
        prior_called = saw_missing_signal = saw_turn_denial = False
        post_denial_rounds = post_denial_subagents = 0
        for idx, step in enumerate(prior_steps):
            if is_user_turn_boundary(step):
                saw_turn_denial = False
                post_denial_rounds = post_denial_subagents = 0
                u_txt = str(step.get("content") or "")
                m_req = re.search(r"<USER_REQUEST>([\s\S]*?)</USER_REQUEST>", u_txt)
                clean_u = (m_req.group(1) if m_req else u_txt).strip()
                if clean_u and HALT_OR_CANCEL_PLAN_RE.search(clean_u):
                    latest_total = latest_remaining = 0
                continue
            if step_signals_missing_progress_tools(step):
                saw_missing_signal = True
            st = step.get("type")
            if st == "GENERIC" and cls._is_generic_tool_error(step):
                blob = f"{step.get('error') or ''}\n{str(step.get('content') or '')[:600]}"
                if any(t in blob for t in PRIOR_PROGRESS_DENIAL_TAGS):
                    saw_turn_denial = True
                continue
            if st != "PLANNER_RESPONSE":
                continue
            tcs = [tc for tc in (step.get("tool_calls") or []) if isinstance(tc, dict)]
            if not tcs:
                continue
            generics = cls._collect_batch_generics(prior_steps, idx, len(tcs))
            done_tcs: list[dict[str, Any]] = []
            for pos, tc in enumerate(tcs):
                if pos < len(generics) and not cls._is_generic_tool_error(generics[pos]):
                    done_tcs.append(tc)
                    tname = str(tc.get("name") or "")
                    if tname in ("update_steps", "update_focus"):
                        prior_called = True
                    if tname == "update_steps":
                        parsed = cls.parse_steps_state(unwrap_transcript_args(tc.get("args")))
                        if parsed is not None:
                            latest_total, _done, latest_remaining = cls.step_counts(parsed)
            if saw_turn_denial and done_tcs and not {str(t.get("name") or "") for t in done_tcs}.issubset(NON_WORK_TOOLS):
                post_denial_rounds += 1
                post_denial_subagents += cls._count_subagent_calls(done_tcs)
                if post_denial_rounds >= 2 or post_denial_subagents >= 2:
                    saw_missing_signal = True
        if not prior_called and not saw_missing_signal:
            trunc_th = [
                s for s in prior_steps
                if s.get("type") == "PLANNER_RESPONSE" and "thinking" in parse_truncated_fields(s.get("truncated_fields"))
            ]
            if trunc_th and any(
                step_signals_missing_progress_tools(h)
                for h in rehydrate_truncated_steps(trunc_th, expanded, needed_fields=("thinking",))
            ):
                saw_missing_signal = True
        return (latest_total, latest_remaining, prior_called, (not prior_called) and saw_missing_signal)

    @classmethod
    def _is_pausing_for_user(cls, text: str) -> bool:
        if not text:
            return False
        if cls._is_asking_user_question(text):
            return True
        from dialogue_policy import DialoguePolicy

        if DialoguePolicy._has_immediate_user_action(text):
            return True
        if not any(SUDO_TOKEN_RE.search(s) for s in FENCED_CODE_RE.findall(text) + INLINE_BACKTICK_RE.findall(text)):
            return False
        return bool(IMPERATIVE_RUN_RE.search(INLINE_CODE_OR_URL_RE.sub(" ", FENCED_CODE_RE.sub(" ", text))))

    @staticmethod
    def _is_asking_user_question(text: str) -> bool:
        if not text:
            return False
        prose = INLINE_CODE_OR_URL_RE.sub(" ", FENCED_CODE_RE.sub(" ", text)).strip()
        if not prose:
            return False
        last_para = re.split(r"\n\s*\n", prose)[-1]
        tail = prose[-360:]
        return "?" in last_para or "?" in tail or chr(0xFF1F) in last_para or chr(0xFF1F) in tail

    @classmethod
    def _evaluate_active_update_steps(cls, latest_tools: list[dict[str, Any]], has_latest_focus: bool) -> GateVerdict:
        active_total = active_remaining = 0
        for tc in latest_tools:
            if str(tc.get("name") or "") != "update_steps":
                continue
            total, _done, rem = cls.step_counts(cls.parse_steps_arg(unwrap_transcript_args(tc.get("args"))))
            if total >= MIN_MULTI_STEP_PLAN_ITEMS and rem > 0:
                active_total, active_remaining = total, rem
                break
        if active_total < MIN_MULTI_STEP_PLAN_ITEMS or active_remaining == 0:
            return GateVerdict(True)
        return GateVerdict(True) if has_latest_focus else GateVerdict(False, STEP_FOCUS_REASON)

    @classmethod
    def _scan_completed_history(
        cls,
        turn_steps: list[dict[str, Any]],
        exclude_step: dict[str, Any] | None,
        *,
        prior_total: int = 0,
        prior_rem: int = 0,
    ) -> dict[str, Any]:
        completed_rounds = visible_rounds = consecutive_unfocused_visible = subagent_calls = 0
        has_active_plan = prior_total >= MIN_MULTI_STEP_PLAN_ITEMS and prior_rem > 0
        ever_had_plan = has_active_plan

        for idx, step in enumerate(turn_steps):
            if step is exclude_step or step.get("type") != "PLANNER_RESPONSE":
                continue
            text = str(step.get("content") or "").strip()
            tcs = [tc for tc in (step.get("tool_calls") or []) if isinstance(tc, dict)]
            if not tcs:
                continue
            effective_tcs = cls._effective_completed_tools(turn_steps, idx, tcs)
            if not effective_tcs:
                continue

            eff_names = {str(tc.get("name") or "") for tc in effective_tcs}
            if eff_names.issubset(PASSIVE_WATCHDOG_TOOLS):
                if "update_focus" in eff_names:
                    consecutive_unfocused_visible = 0
                continue

            completed_rounds += 1
            subagent_calls += cls._count_subagent_calls(effective_tcs)
            for tc in effective_tcs:
                if str(tc.get("name") or "") == "update_steps":
                    steps = cls.parse_steps_state(unwrap_transcript_args(tc.get("args")))
                    if steps is not None:
                        total, _done, rem = cls.step_counts(steps)
                        if total >= MIN_MULTI_STEP_PLAN_ITEMS:
                            ever_had_plan = True
                            has_active_plan = rem > 0
                        else:
                            has_active_plan = False

            if text:
                visible_rounds += 1
                consecutive_unfocused_visible = 0 if "update_focus" in eff_names else consecutive_unfocused_visible + 1

        return {
            "completed_rounds": completed_rounds,
            "visible_rounds": visible_rounds,
            "consecutive_unfocused_visible": consecutive_unfocused_visible,
            "ever_had_plan": ever_had_plan,
            "has_active_plan": has_active_plan,
            "subagent_calls": subagent_calls,
        }

    @staticmethod
    def _count_subagent_calls(tool_calls: list[dict[str, Any]]) -> int:
        count = 0
        for tc in tool_calls:
            tname = str(tc.get("name") or "")
            targs = unwrap_transcript_args(tc.get("args"))
            if tname == "invoke_subagent":
                batch = targs.get("Subagents")
                count += len(batch) if isinstance(batch, list) and batch else 1
            elif tname == "run_workflow" and ("agent(" in str(targs.get("Script") or "") or targs.get("ScriptPath")):
                count += 2
        return count

    @staticmethod
    def _collect_batch_generics(turn_steps: list[dict[str, Any]], planner_idx: int, limit: int) -> list[dict[str, Any]]:
        return collect_batch_generics(turn_steps, planner_idx, limit)

    @staticmethod
    def _is_generic_tool_error(generic_step: dict[str, Any]) -> bool:
        return is_generic_tool_error(generic_step)

    @classmethod
    def _effective_completed_tools(
        cls, turn_steps: list[dict[str, Any]], planner_idx: int, tcs: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        generics = cls._collect_batch_generics(turn_steps, planner_idx, len(tcs))
        if not generics:
            return tcs
        if all(cls._is_generic_tool_error(g) for g in generics):
            return []
        return [tc for pos, tc in enumerate(tcs) if pos >= len(generics) or not cls._is_generic_tool_error(generics[pos])]

    @classmethod
    def _inspect_prior_progress_denials(
        cls, turn_steps: list[dict[str, Any]], latest_planner: dict[str, Any]
    ) -> tuple[int, bool]:
        denial_planners = 0
        prev_was_denial = False
        prior_tool_planners = [
            (i, s)
            for i, s in enumerate(turn_steps)
            if s.get("type") == "PLANNER_RESPONSE" and s.get("tool_calls") and s is not latest_planner
        ]
        for pos, (p_idx, _p_step) in enumerate(prior_tool_planners):
            hit = False
            probe = p_idx + 1
            while probe < len(turn_steps) and turn_steps[probe].get("type") in ("GENERIC", "SYSTEM_MESSAGE", "CHECKPOINT"):
                g_step = turn_steps[probe]
                if g_step.get("type") == "GENERIC" and cls._is_generic_tool_error(g_step):
                    blob = f"{g_step.get('error') or ''}\n{str(g_step.get('content') or '')[:500]}"
                    if any(tag in blob for tag in PRIOR_PROGRESS_DENIAL_TAGS):
                        hit = True
                        break
                probe += 1
            if hit:
                denial_planners += 1
                prev_was_denial = pos == len(prior_tool_planners) - 1
        return (denial_planners, prev_was_denial)

    @staticmethod
    def _is_readonly_user_opt_in(raw_user_input: str) -> bool:
        from dialogue_policy import DialoguePolicy

        return bool(DialoguePolicy.READ_ONLY_OR_PLAN_OPT_IN_RE.search(raw_user_input))

    @staticmethod
    def _latest_wakeup_segment_start(turn_steps: list[dict[str, Any]]) -> int:
        seg_start = 0
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "SYSTEM_MESSAGE":
                continue
            content = str(step.get("content") or "")
            if (
                any(tag in content for tag in CARD_INJECTION_TAGS)
                or "Stop hook blocked termination:" in content
                or "SENIOR-STANDARDS" in content
            ):
                continue
            if ASYNC_WAKEUP_SYS_RE.search(content):
                seg_start = idx + 1
        return seg_start
