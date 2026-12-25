"""Always-open inline progress checklist, live focus bar, and 100% step completion policy."""
from __future__ import annotations

import json
import re
from typing import Any

from models import GateVerdict, is_background_worker_agent, unwrap_transcript_args

FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
INLINE_BACKTICK_RE = re.compile(r"`([^`\n]+)`")
INLINE_CODE_OR_URL_RE = re.compile(r"`[^`\n]*`|https?://\S+")
SUDO_TOKEN_RE = re.compile(r"\bsudo\b")
IMPERATIVE_RUN_RE = re.compile(
    r"\b(?:run|execute|paste|\u0437\u0430\u043f\u0443\u0441\u0442\u0438(?:\u0442\u0435)?|\u0432\u044b\u043f\u043e\u043b\u043d\u0438(?:\u0442\u0435)?|\u0432\u0432\u0435\u0434\u0438(?:\u0442\u0435)?)\b",
    re.IGNORECASE,
)
GENERIC_ERR_PREFIX_RE = re.compile(
    r"^\s*(?:(?:Created|Completed)\s+At:[^\n]*\n\s*)*(?:Encountered\s+error\s+in\s+(?:tool|step)\s+execution:|(?:tool\s+call\s+)?denied\s+by\s+pre-tool\s+hook\b)",
    re.IGNORECASE,
)
CHECKLIST_ITEM_LINE_RE = re.compile(
    r"^[ \t]*(?:>[ \t]*)*(?:[-*+]|\d+[.)])?[ \t]*(?:\*{1,2}|_{1,2})?(?:"
    r"[\u2713\u2714\u2611\u2705\u25b6\u25b8\u25ba\u23f3\U0001f504\u23f8\u25cb\u25ef\u2610\u2b1c\u25fb]\ufe0f?"
    r"|\[[ xX>\u2713\u2714\u25b6!-]\])(?:\*{1,2}|_{1,2})?[ \t]+\S",
    re.MULTILINE,
)
PROGRESS_RATIO_OR_REMAINING_RE = re.compile(
    r"(?:\b\d{1,3}\s*/\s*\d{1,3}\b"
    r"|\b\d{1,3}\s+(?:of|\u0438\u0437|\u05de\u05ea\u05d5\u05da)\s+\d{1,3}\b"
    r"|\b(?:remaining|left|\u043e\u0441\u0442\u0430\u043b(?:\u043e\u0441\u044c|\u0441\u044f|\u0430\u0441\u044c|\u0438\u0441\u044c)|\u05e0\u05d5\u05ea\u05e8\u05d5?)\b[^\n]{0,18}\b\d{1,3}\b"
    r"|\b\d{1,3}\b[^\n]{0,18}\b(?:remaining|left|\u043e\u0441\u0442\u0430\u043b(?:\u043e\u0441\u044c|\u0441\u044f|\u0430\u0441\u044c|\u0438\u0441\u044c)|\u05e0\u05d5\u05ea\u05e8\u05d5?)\b)",
    re.IGNORECASE,
)
PRIOR_PROGRESS_DENIAL_TAGS = (
    "STEP VISIBILITY GATE", "LIVE PROGRESS PLAN GATE", "LIVE PROGRESS REFRESH GATE", "LIVE FOCUS & PROGRESS GATE",
)
CARD_INJECTION_TAGS = (
    "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]", "[CARD:", "AUTO-SLASH [",
    "[COMPACTION_MEMORY_VAULT:", "[PARENT_SESSION_MEMORY_VAULT:", "[POST_COMPACTION_GROUND_TRUTH_MANDATE]",
)
PASSIVE_WATCHDOG_TOOLS = frozenset({"manage_task", "schedule", "update_focus"})
NON_WORK_TOOLS = PASSIVE_WATCHDOG_TOOLS | frozenset({"update_steps"})

MAX_PRETOOL_PROGRESS_DENIALS_PER_TURN = 3
MIN_MULTI_STEP_PLAN_ITEMS = 3
UNPLANNED_VISIBLE_ROUNDS_THRESHOLD = 3
UNPLANNED_TOTAL_ROUNDS_THRESHOLD = 7
REFRESH_VISIBLE_ROUNDS_THRESHOLD = 4
REFRESH_TOTAL_ROUNDS_THRESHOLD = 8

STEP_VISIBILITY_REASON = (
    "STEP VISIBILITY GATE: Antigravity collapses the native `update_steps` widget into a closed `X/Y steps` pill "
    "(requiring a manual click) and resets the status bar to bare `Working` whenever visible prose is emitted without "
    "`update_focus`. Retry this exact tool batch with BOTH: (1) `update_focus` called in parallel alongside "
    "`update_steps`, AND (2) an open inline Markdown checklist directly inside your visible message text (in the "
    "user's language, zero U+2014 em-dashes), e.g.:\n**Progress: K/N (M left)**\n- \u2713 Completed step\n"
    "- \u25b6 **Current active step**\n- \u25cb Remaining step"
)
PLAN_GATE_REASON = (
    "LIVE PROGRESS PLAN GATE: You are running a multi-round or multi-subagent task without a visible step checklist, "
    "leaving the user unable to see overall tasks or how much work remains. Retry this batch with: (1) `update_steps` "
    "(3-8 concise steps in the user's language) + `update_focus` in parallel, AND (2) an open inline Markdown "
    "checklist in your visible message text (`**Progress: K/N (M left)**` + `- \u2713 ...` / `- \u25b6 **...**` / `- \u25cb ...`)."
)
REFRESH_GATE_REASON = (
    "LIVE PROGRESS REFRESH GATE: Several tool rounds have scrolled past since your last visible checklist, pushing "
    "task progress off-screen and resetting the bottom bar to bare `Working`. Retry this batch with: (1) `update_focus` "
    "in parallel (and `update_steps` if a step changed), AND (2) a fresh compact open Markdown checklist "
    "(`**Progress: K/N (M left)**` + `- \u2713 / \u25b6 / \u25cb`, plus batch item count such as `4/6 screens` when iterating "
    "items) directly in your visible message text."
)
SILENT_SUBAGENT_REFRESH_REASON = (
    "LIVE PROGRESS REFRESH GATE: Never launch subagents or agent workflows in complete silence during an active "
    "multi-step plan. Retry this batch with visible status prose containing the open inline Markdown checklist "
    "(`**Progress: K/N (M left)**` + `- \u2713 / \u25b6 / \u25cb`) and `update_focus` in parallel so the user sees what is "
    "being delegated and what remains."
)
FOCUS_AND_PROGRESS_REASON = (
    "LIVE FOCUS & PROGRESS GATE: Emitting consecutive visible mid-turn prose blocks with tool calls without "
    "`update_focus` wipes Antigravity's focus label to bare `Working` and hides remaining step progress. Retry this "
    "batch calling `update_focus` in parallel and including the compact open `Progress: K/N (M left)` Markdown "
    "checklist (`- \u2713 / \u25b6 / \u25cb`) in your visible message."
)
BUSY_VISIBILITY_REASON = (
    "SENIOR-STANDARDS LIVE PROGRESS VISIBILITY GATE: Antigravity automatically collapses the built-in 'X/Y steps' "
    "drawer as soon as your turn pauses to wait for running subagents or background tasks, hiding the task list "
    "behind a manual click. Output a concise status message containing the open inline Markdown checklist (localized "
    "'Progress: K/N (M left)' header + '- \u2713 ...' done, '- \u25b6 **...**' active, '- \u25cb ...' remaining items) right now so "
    "the user sees every task and what remains directly on screen without clicking 'X/Y steps'."
)
STEP_COMPLETION_REASON = (
    "SENIOR-STANDARDS STEP COMPLETION GATE: Your active update_steps checklist still has unfinished steps "
    "('in_progress' or 'pending') while you are ending the turn. Either complete the remaining steps now or call "
    "update_steps marking every finished step 'done' (100% green) before emitting your complete final reply."
)


class ProgressVisibilityPolicy:
    """Keeps checklists open in chat prose, focus active on the status bar, and plans closed on Stop."""

    @staticmethod
    def has_inline_open_checklist(text: str) -> bool:
        if not text:
            return False
        prose = FENCED_CODE_RE.sub(" ", text)
        return len(CHECKLIST_ITEM_LINE_RE.findall(prose)) >= 2 and bool(PROGRESS_RATIO_OR_REMAINING_RE.search(prose))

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
        cls, payload: dict[str, Any], turn_steps: list[dict[str, Any]], planner_steps: list[dict[str, Any]], transcript_path: str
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
        if latest_idx >= 0 and len(cls._collect_batch_generics(turn_steps, latest_idx, len(latest_tools))) >= len(latest_tools):
            return GateVerdict(True)

        total_denials, prev_was_denial = cls._inspect_prior_progress_denials(turn_steps, latest)
        if prev_was_denial or total_denials >= MAX_PRETOOL_PROGRESS_DENIALS_PER_TURN:
            return GateVerdict(True)

        latest_text = str(latest.get("content") or "").strip()
        has_latest_checklist = cls.has_inline_open_checklist(latest_text)
        has_latest_focus = "update_focus" in latest_names
        if "update_steps" in latest_names:
            return cls._evaluate_active_update_steps(latest_tools, has_latest_checklist, has_latest_focus)

        hist = cls._scan_completed_history(turn_steps, latest)
        latest_subagents = cls._count_subagent_calls(latest_tools)
        if not hist["has_active_plan"]:
            unplanned_multi = not hist["ever_had_checklist"] and (
                hist["subagent_calls"] + latest_subagents >= 2
                or (hist["visible_rounds"] >= UNPLANNED_VISIBLE_ROUNDS_THRESHOLD and bool(latest_text))
                or hist["completed_rounds"] >= UNPLANNED_TOTAL_ROUNDS_THRESHOLD
            )
            return GateVerdict(False, PLAN_GATE_REASON) if (unplanned_multi and not has_latest_checklist) else GateVerdict(True)

        if latest_subagents >= 1 and not latest_text:
            return GateVerdict(False, SILENT_SUBAGENT_REFRESH_REASON)

        needs_refresh = (
            (hist["vis_since_checklist"] >= REFRESH_VISIBLE_ROUNDS_THRESHOLD and bool(latest_text))
            or hist["rounds_since_checklist"] >= REFRESH_TOTAL_ROUNDS_THRESHOLD
        )
        if needs_refresh and (not has_latest_checklist or not has_latest_focus):
            return GateVerdict(False, REFRESH_GATE_REASON)

        if bool(latest_text) and not has_latest_focus and hist["consecutive_unfocused_visible"] >= 1 and not has_latest_checklist:
            return GateVerdict(False, FOCUS_AND_PROGRESS_REASON)
        return GateVerdict(True)

    @classmethod
    def evaluate_while_busy(
        cls, payload: dict[str, Any], turn_steps: list[dict[str, Any]], transcript_path: str
    ) -> dict[str, str] | None:
        if int(payload.get("executionNum") or 0) >= 2 or not turn_steps:
            return None
        if is_background_worker_agent(str(payload.get("lastUserInput") or ""), transcript_path):
            return None

        segment_steps = turn_steps[cls._latest_wakeup_segment_start(turn_steps) :]
        if any(
            s.get("type") == "SYSTEM_MESSAGE" and "LIVE PROGRESS VISIBILITY GATE" in str(s.get("content") or "")
            for s in segment_steps
        ):
            return None

        hist = cls._scan_completed_history(turn_steps, exclude_step=None)
        if not (hist["has_active_plan"] or hist["subagent_calls"] >= 1 or hist["completed_rounds"] >= MIN_MULTI_STEP_PLAN_ITEMS):
            return None

        seg_planners = [s for s in segment_steps if s.get("type") == "PLANNER_RESPONSE"]
        if not seg_planners:
            return None
        last_text = str(seg_planners[-1].get("content") or "").strip()
        if cls.has_inline_open_checklist(last_text):
            return None

        if not last_text:
            seg_last_vis = cls._last_non_empty_planner_text(seg_planners)
            if seg_last_vis and cls.has_inline_open_checklist(seg_last_vis):
                return None
            if not seg_last_vis and not any(s.get("tool_calls") for s in seg_planners):
                if cls.has_inline_open_checklist(cls._last_non_empty_planner_text(turn_steps)):
                    return None
        return {"decision": "continue", "reason": BUSY_VISIBILITY_REASON}

    @classmethod
    def verify_plan_closed_on_stop(
        cls, turn_steps: list[dict[str, Any]], raw_user_input: str, *, is_worker: bool = False, human_blocked: bool = False
    ) -> str | None:
        del raw_user_input
        if is_worker or human_blocked or not turn_steps:
            return None
        if any(
            s.get("type") == "SYSTEM_MESSAGE" and "STEP COMPLETION GATE" in str(s.get("content") or "")
            for s in turn_steps
        ):
            return None

        latest_total = latest_remaining = 0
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
                        latest_total, _done, latest_remaining = cls.step_counts(steps)
                        if latest_remaining > 0 and "ask_question" not in eff_names:
                            asked_question_tool = False

        if latest_total < MIN_MULTI_STEP_PLAN_ITEMS or latest_remaining <= 0:
            return None
        if asked_question_tool or cls._is_pausing_for_user(final_planner_text):
            return None
        return STEP_COMPLETION_REASON

    @staticmethod
    def _last_non_empty_planner_text(steps: list[dict[str, Any]]) -> str:
        for step in reversed(steps):
            if step.get("type") == "PLANNER_RESPONSE":
                text = str(step.get("content") or "").strip()
                if text:
                    return text
        return ""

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
        return "?" in last_para or "?" in tail or "\uff1f" in last_para or "\uff1f" in tail

    @classmethod
    def _evaluate_active_update_steps(
        cls, latest_tools: list[dict[str, Any]], has_latest_checklist: bool, has_latest_focus: bool
    ) -> GateVerdict:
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
        return GateVerdict(True) if (has_latest_checklist and has_latest_focus) else GateVerdict(False, STEP_VISIBILITY_REASON)

    @classmethod
    def _scan_completed_history(
        cls, turn_steps: list[dict[str, Any]], exclude_step: dict[str, Any] | None
    ) -> dict[str, Any]:
        completed_rounds = visible_rounds = vis_since_checklist = rounds_since_checklist = 0
        consecutive_unfocused_visible = subagent_calls = 0
        ever_had_checklist = has_active_plan = False

        for idx, step in enumerate(turn_steps):
            if step is exclude_step or step.get("type") != "PLANNER_RESPONSE":
                continue
            text = str(step.get("content") or "").strip()
            has_cl = cls.has_inline_open_checklist(text)
            tcs = [tc for tc in (step.get("tool_calls") or []) if isinstance(tc, dict)]
            if not tcs:
                if has_cl:
                    ever_had_checklist = True
                    vis_since_checklist = rounds_since_checklist = 0
                continue
            effective_tcs = cls._effective_completed_tools(turn_steps, idx, tcs)
            if not effective_tcs:
                continue

            eff_names = {str(tc.get("name") or "") for tc in effective_tcs}
            if eff_names.issubset(PASSIVE_WATCHDOG_TOOLS):
                if has_cl:
                    ever_had_checklist = True
                    vis_since_checklist = rounds_since_checklist = 0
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
                        has_active_plan = (rem > 0) if total >= MIN_MULTI_STEP_PLAN_ITEMS else False

            if has_cl:
                ever_had_checklist = True
                vis_since_checklist = rounds_since_checklist = 0
            else:
                rounds_since_checklist += 1
                if text:
                    vis_since_checklist += 1
            if text:
                visible_rounds += 1
                consecutive_unfocused_visible = 0 if "update_focus" in eff_names else consecutive_unfocused_visible + 1

        return {
            "completed_rounds": completed_rounds, "visible_rounds": visible_rounds,
            "vis_since_checklist": vis_since_checklist, "rounds_since_checklist": rounds_since_checklist,
            "consecutive_unfocused_visible": consecutive_unfocused_visible, "ever_had_checklist": ever_had_checklist,
            "has_active_plan": has_active_plan, "subagent_calls": subagent_calls,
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
        generics: list[dict[str, Any]] = []
        probe = planner_idx + 1
        while probe < len(turn_steps) and len(generics) < limit:
            st = turn_steps[probe].get("type")
            if st == "GENERIC":
                generics.append(turn_steps[probe])
            elif st not in ("SYSTEM_MESSAGE", "CHECKPOINT"):
                break
            probe += 1
        return generics

    @staticmethod
    def _is_generic_tool_error(generic_step: dict[str, Any]) -> bool:
        if str(generic_step.get("status") or "").upper() == "ERROR" or bool(generic_step.get("error")):
            return True
        return bool(GENERIC_ERR_PREFIX_RE.match(str(generic_step.get("content") or "")))

    @classmethod
    def _effective_completed_tools(cls, turn_steps: list[dict[str, Any]], planner_idx: int, tcs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        generics = cls._collect_batch_generics(turn_steps, planner_idx, len(tcs))
        if not generics:
            return tcs
        if all(cls._is_generic_tool_error(g) for g in generics):
            return []
        return [tc for pos, tc in enumerate(tcs) if pos >= len(generics) or not cls._is_generic_tool_error(generics[pos])]

    @classmethod
    def _inspect_prior_progress_denials(cls, turn_steps: list[dict[str, Any]], latest_planner: dict[str, Any]) -> tuple[int, bool]:
        denial_planners = 0
        prev_was_denial = False
        prior_tool_planners = [(i, s) for i, s in enumerate(turn_steps) if s.get("type") == "PLANNER_RESPONSE" and s.get("tool_calls") and s is not latest_planner]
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
    def _latest_wakeup_segment_start(turn_steps: list[dict[str, Any]]) -> int:
        seg_start = 0
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "SYSTEM_MESSAGE":
                continue
            content = str(step.get("content") or "")
            if any(tag in content for tag in CARD_INJECTION_TAGS) or "Stop hook blocked termination:" in content or "SENIOR-STANDARDS" in content:
                continue
            seg_start = idx + 1
        return seg_start
