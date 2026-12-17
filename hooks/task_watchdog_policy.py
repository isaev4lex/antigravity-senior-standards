"""
Universal anti-hang safeguards for remote SSH sockets and post-timeout background tasks:
1. Auto-injects TCP/SSH keepalives (`-o ServerAliveInterval=15 -o ServerAliveCountMax=3`)
   into `ssh` / `scp` invocations (including `rsync -e "ssh ..."`) without touching prose quotes.
2. Enforces a recurring liveness watchdog (`schedule` with `TimerCondition='<taskId>'`)
   at `Stop` whenever a non-daemon background `run_command` is still running after its
   one-shot `NotificationTimeoutSeconds` wakeup has already fired.
"""
from __future__ import annotations

import os
import re
from typing import Any

from models import unwrap_transcript_args

SSH_SURFACE_EXEC_RE = re.compile(
    r"(?:^|(?:&&|\|\||[;|(])(?:\s*\\\n)?|\n|-e\s+\\?[\"'])\s*(?:/usr/bin/)?(?:ssh|scp)\s+"
)
SSH_TOKEN_REWRITE_RE = re.compile(
    r"(^|(?:&&|\|\||[;|(])(?:\s*\\\n)?|\n|-e\s+\\?[\"'])(\s*(?:/usr/bin/)?(?:ssh|scp))(\s+)"
)
QUOTED_STRING_RE = re.compile(
    r"'[^']*'|\"(?:\\.|[^\"\\])*\"",
    re.DOTALL,
)
BG_TASK_STARTED_RE = re.compile(
    r"Tool is running as a background task with task id:\s*([^\s\n]+/task-\d+)"
)
BG_TASK_TIMEOUT_WAKEUP_RE = re.compile(
    r"sender=([^\s]+/task-\d+)\s+[^\n]*content=Background command is still running after \d+s:"
)
BG_TASK_FINISHED_RE = re.compile(
    r'Task id "([^"]+/task-\d+)" (?:finished with result:|was canceled)'
)
MANAGE_TASK_STATUS_RE = re.compile(
    r"Task:\s*([^\s\n]+/task-\d+)\s*\nStatus:\s*([A-Z_]+)"
)
MANAGE_TASK_CANCELLED_RE = re.compile(r'Task "([^"]+/task-\d+)" cancelled\.')
TIMER_MESSAGE_WAKEUP_RE = re.compile(r"\[Message\]\s+timestamp=[^\s]+\s+sender=([^\s]+/task-\d+)")
BOUND_TASK_ID_RE = re.compile(r"^(?:[^\s]+/task-\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})$")


class BackgroundTaskWatchdogPolicy:
    """Prevents infinite hangs on dead SSH sockets and unmonitored background tasks."""

    @staticmethod
    def is_valid_task_watchdog_schedule(args: dict[str, Any]) -> bool:
        if str(args.get("CronExpression") or "").strip():
            return False
        if args.get("IsDaemon") is True or str(args.get("IsDaemon") or "").lower() == "true":
            return False
        cond = str(args.get("TimerCondition") or "").strip()
        if not cond or cond.lower() == "never":
            return False
        try:
            dur = int(args.get("DurationSeconds") or 0)
        except (TypeError, ValueError):
            return False
        max_seconds = 900 if BOUND_TASK_ID_RE.match(cond) else 120
        return 5 <= dur <= max_seconds

    @staticmethod
    def ensure_ssh_keepalive(
        command_line: str,
        shell_surface: str,
        protected_patterns: tuple[re.Pattern[str], ...],
    ) -> str | None:
        if not command_line or "serveraliveinterval" in command_line.lower():
            return None
        if not SSH_SURFACE_EXEC_RE.search(shell_surface):
            return None

        placeholders: list[str] = []

        def _mask(match: re.Match[str]) -> str:
            idx = len(placeholders)
            placeholders.append(match.group(0))
            return f"__SS_KEEPALIVE_PROT_{idx}__"

        masked = command_line
        for pat in protected_patterns:
            masked = pat.sub(_mask, masked)

        def _mask_non_rsync_quote(match: re.Match[str]) -> str:
            prefix = masked[: match.start()].rstrip(" \t\\")
            if prefix.endswith("-e") or prefix.endswith("--rsh="):
                return match.group(0)
            return _mask(match)

        masked = QUOTED_STRING_RE.sub(_mask_non_rsync_quote, masked)

        if not SSH_TOKEN_REWRITE_RE.search(masked):
            return None

        keepalive_flags = "-o ServerAliveInterval=15 -o ServerAliveCountMax=3"
        if "connecttimeout" not in command_line.lower():
            keepalive_flags += " -o ConnectTimeout=15"

        rewritten = SSH_TOKEN_REWRITE_RE.sub(rf"\1\2 {keepalive_flags}\3", masked)
        for idx in range(len(placeholders) - 1, -1, -1):
            rewritten = rewritten.replace(f"__SS_KEEPALIVE_PROT_{idx}__", placeholders[idx])
        return rewritten if rewritten != command_line else None

    @classmethod
    def evaluate_while_busy(
        cls,
        payload: dict[str, Any],
        turn_steps: list[dict[str, Any]],
    ) -> dict[str, str] | None:
        if int(payload.get("executionNum") or 0) >= 2 or not turn_steps:
            return None

        active_tasks: dict[str, bool] = {}
        pending_tool_daemon: list[bool | None] = []
        latest_wakeup_idx = -1
        last_watchdog_schedule_idx = -1

        for idx, step in enumerate(turn_steps):
            stype = step.get("type")
            content = str(step.get("content") or "")

            if stype == "PLANNER_RESPONSE":
                pending_tool_daemon.clear()
                tcs = step.get("tool_calls") or []
                for pos, tc in enumerate(tcs):
                    if not isinstance(tc, dict):
                        pending_tool_daemon.append(None)
                        continue
                    tname = str(tc.get("name") or "")
                    args = unwrap_transcript_args(tc.get("args"))
                    if tname == "run_command":
                        pending_tool_daemon.append(bool(args.get("IsDaemon") is True))
                    else:
                        pending_tool_daemon.append(None)
                    if tname == "manage_task" and str(args.get("Action") or "").lower() == "kill":
                        tid = str(args.get("TaskId") or "").strip()
                        if tid:
                            active_tasks.pop(tid, None)
                    elif tname == "schedule" and cls.is_valid_task_watchdog_schedule(args):
                        next_step = turn_steps[idx + 1 + pos] if (idx + 1 + pos) < len(turn_steps) else {}
                        if str(next_step.get("status") or "").upper() != "ERROR":
                            last_watchdog_schedule_idx = idx

            elif stype == "GENERIC":
                slot_daemon = pending_tool_daemon.pop(0) if pending_tool_daemon else None
                m_start = BG_TASK_STARTED_RE.search(content)
                if m_start and not slot_daemon:
                    active_tasks[m_start.group(1)] = False
                m_cancel = MANAGE_TASK_CANCELLED_RE.search(content)
                if m_cancel:
                    active_tasks.pop(m_cancel.group(1), None)
                m_stat = MANAGE_TASK_STATUS_RE.search(content)
                if m_stat:
                    tid, st = m_stat.group(1), m_stat.group(2)
                    if st in ("COMPLETED", "FAILED", "CANCELED", "CANCELLED", "KILLED"):
                        active_tasks.pop(tid, None)
                    elif st == "RUNNING" and latest_wakeup_idx >= 0 and tid not in active_tasks:
                        active_tasks[tid] = True

            elif stype == "SYSTEM_MESSAGE":
                for fin_tid in BG_TASK_FINISHED_RE.findall(content):
                    active_tasks.pop(fin_tid, None)
                m_to = BG_TASK_TIMEOUT_WAKEUP_RE.search(content)
                if m_to:
                    active_tasks[m_to.group(1)] = True
                    latest_wakeup_idx = idx
                elif any(active_tasks.values()) and TIMER_MESSAGE_WAKEUP_RE.search(content):
                    if "finished with result:" not in content and "was canceled" not in content:
                        latest_wakeup_idx = idx

        unmonitored = [tid for tid, spent in active_tasks.items() if spent]
        if not unmonitored or latest_wakeup_idx < 0 or last_watchdog_schedule_idx > latest_wakeup_idx:
            return None

        gates_after_wakeup = sum(
            1
            for s in turn_steps[latest_wakeup_idx + 1 :]
            if s.get("type") == "SYSTEM_MESSAGE" and "BACKGROUND TASK WATCHDOG GATE" in str(s.get("content") or "")
        )
        if gates_after_wakeup >= 1:
            return None

        primary_tid = unmonitored[0]
        return {
            "decision": "continue",
            "reason": (
                f"SENIOR-STANDARDS BACKGROUND TASK WATCHDOG GATE: Non-daemon background task '{primary_tid}' is still "
                "RUNNING after its one-shot NotificationTimeoutSeconds wakeup - Antigravity will NEVER fire another "
                "automatic timeout wakeup if that process hangs (e.g. NAT-dropped SSH socket, DB lock, or stuck test). "
                "Before ending your turn to wait: (1) verify real forward progress (check log growth or remote "
                ".done/container state - an idle local ssh process can remain RUNNING even after the remote job "
                f"already finished!); if stuck or already finished remotely, kill '{primary_tid}' via "
                "manage_task(Action='kill') and recover immediately; or (2) if genuinely still progressing, arm "
                f"schedule(DurationSeconds=90, TimerCondition='{primary_tid}', Prompt='Watchdog: verify {os.path.basename(primary_tid)} "
                "progress or kill & recover if hung') so it auto-cancels on completion or wakes you."
            ),
        }
