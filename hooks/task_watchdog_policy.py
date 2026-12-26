"""
Universal anti-hang safeguards for remote SSH sockets and post-timeout background tasks:
1. Auto-injects TCP/SSH keepalives (`-o ServerAliveInterval=15 -o ServerAliveCountMax=3`)
   into `ssh` / `scp` invocations (including `rsync -e "ssh ..."`) without touching prose quotes.
2. Enforces a recurring liveness watchdog (`schedule` with `TimerCondition='<taskId>'`)
   at `Stop` whenever a non-daemon background `run_command` is still running after its
   one-shot `NotificationTimeoutSeconds` wakeup has already fired.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from typing import Any

from browser_workflow_policy import BrowserWorkflowPolicy
from models import unwrap_transcript_args

LOCALHOST_URL_PORT_RE = re.compile(
    r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]):(\d{2,5})(?:[/?#]|$)",
    re.IGNORECASE,
)
DELIVERED_PREVIEW_URL_RE = re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}):(\d{2,5})\b",
    re.IGNORECASE,
)
LOCAL_SERVER_CMD_RE = re.compile(
    r"(?:"
    r"\b(?:http\.server|runserver|uvicorn|gunicorn|vite|next\s+(?:dev|start)|"
    r"(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:dev|start|preview|serve)|flask\s+run|"
    r"npx\s+(?:serve|http-server|live-server)|php\s+-S|caddy\s+run)\b|"
    r"\b(?:serve[_a-z0-9-]*|[_a-z0-9-]*server[_a-z0-9-]*|[_a-z0-9-]*portal[_a-z0-9-]*)\.(?:py|mjs|js|ts)\b|"
    r"\b(?:python3?|node|bun|deno|go\s+run)\b[^\n;|&]{0,120}(?:--port\b|--host\s+0\.0\.0\.0|\b0\.0\.0\.0:\d{3,5})"
    r")",
    re.IGNORECASE,
)
CMD_PORT_NUM_RE = re.compile(
    r"(?:--port[=\s]+|-p\s+|-l\s+|\bPORT=|(?:127\.0\.0\.1|localhost|0\.0\.0\.0):|"
    r"(?:http\.server|(?:serve[_a-z0-9-]*|[_a-z0-9-]*server[_a-z0-9-]*|[_a-z0-9-]*portal[_a-z0-9-]*)\.(?:py|mjs|js|ts))\s+)(\d{3,5})\b",
    re.IGNORECASE,
)
CHROME_OPEN_TAB_ID_RE = re.compile(r'"tabId"\s*:\s*(\d+)')
CHROME_TAB_AND_LOCALHOST_RE = re.compile(
    r'"tabId"\s*:\s*(\d+)[^\n}]{0,220}?https?://(?:localhost|127\.0\.0\.1|\[::1\]):(\d{2,5})\b|'
    r'https?://(?:localhost|127\.0\.0\.1|\[::1\]):(\d{2,5})\b[^\n}]{0,220}?"tabId"\s*:\s*(\d+)',
    re.IGNORECASE,
)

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


@dataclass
class _DaemonPreviewTelemetry:
    started_preview_ports: set[int] = field(default_factory=set)
    started_local_server: bool = False
    open_local_ports: set[int] = field(default_factory=set)
    preview_task_ids: set[str] = field(default_factory=set)
    other_daemon_task_ids: set[str] = field(default_factory=set)
    killed_task_ids: set[str] = field(default_factory=set)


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

    @classmethod
    def _collect_daemon_and_tab_ports(cls, turn_steps: list[dict[str, Any]]) -> _DaemonPreviewTelemetry:
        tel = _DaemonPreviewTelemetry()
        open_ports_by_tab: dict[int, int] = {}
        listed_ports_by_tab: dict[int, int] = {}
        used_tab_ids: set[int] = set()
        closed_tab_ids: set[int] = set()
        pending_ports: list[int | None] = []
        pending_daemon_kinds: list[str | None] = []

        for step in turn_steps:
            stype = step.get("type")
            if stype == "GENERIC":
                content = str(step.get("content") or "")
                dkind = pending_daemon_kinds.pop(0) if pending_daemon_kinds else None
                m_bg = BG_TASK_STARTED_RE.search(content)
                if m_bg and dkind == "preview":
                    tel.preview_task_ids.add(m_bg.group(1))
                elif m_bg and dkind == "other":
                    tel.other_daemon_task_ids.add(m_bg.group(1))
                m_can = MANAGE_TASK_CANCELLED_RE.search(content)
                if m_can:
                    tel.killed_task_ids.add(m_can.group(1))
                for tm in CHROME_TAB_AND_LOCALHOST_RE.finditer(content):
                    tid_s, port_s = (tm.group(1), tm.group(2)) if tm.group(1) else (tm.group(4), tm.group(3))
                    listed_ports_by_tab[int(tid_s)] = int(port_s)
                if pending_ports and '"tabId"' in content:
                    for raw_tid in CHROME_OPEN_TAB_ID_RE.findall(content):
                        if pending_ports:
                            slot_p = pending_ports.pop(0)
                            if slot_p is not None:
                                open_ports_by_tab[int(raw_tid)] = slot_p
                continue
            if stype != "PLANNER_RESPONSE":
                continue
            pending_daemon_kinds.clear()
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    pending_daemon_kinds.append(None)
                    continue
                tname = str(tc.get("name") or "")
                targs = unwrap_transcript_args(tc.get("args"))
                if tname == "run_command" and (
                    targs.get("IsDaemon") is True or str(targs.get("IsDaemon") or "").lower() == "true"
                ):
                    cmd_str = str(targs.get("CommandLine") or "")
                    if LOCAL_SERVER_CMD_RE.search(cmd_str):
                        tel.started_local_server = True
                        for pm in CMD_PORT_NUM_RE.finditer(cmd_str):
                            tel.started_preview_ports.add(int(pm.group(1)))
                        pending_daemon_kinds.append("preview")
                    else:
                        pending_daemon_kinds.append("other")
                    continue
                pending_daemon_kinds.append(None)
                if tname == "manage_task" and str(targs.get("Action") or "").strip().lower() == "kill":
                    ktid = str(targs.get("TaskId") or "").strip().strip('"')
                    if ktid:
                        tel.killed_task_ids.add(ktid)
                    continue
                extracted = BrowserWorkflowPolicy.extract_chrome_call(tname, targs)
                if extracted is None:
                    continue
                c_tool, c_args = extracted
                tid = c_args.get("tabId")
                valid_tid = tid if isinstance(tid, int) and not isinstance(tid, bool) else None
                if valid_tid is not None and c_tool != "chrome_close_tab":
                    used_tab_ids.add(valid_tid)
                if c_tool == "chrome_close_tab" and valid_tid is not None:
                    closed_tab_ids.add(valid_tid)
                    open_ports_by_tab.pop(valid_tid, None)
                elif c_tool == "chrome_navigate" and valid_tid is not None:
                    url_s = str(c_args.get("url") or "").strip()
                    m_nav = LOCALHOST_URL_PORT_RE.match(url_s)
                    if m_nav:
                        open_ports_by_tab[valid_tid] = int(m_nav.group(1))
                    elif url_s.lower().startswith(("http://", "https://")):
                        open_ports_by_tab.pop(valid_tid, None)
                        listed_ports_by_tab.pop(valid_tid, None)
                elif c_tool in ("chrome_open_tab", "chrome_open_tabs"):
                    urls = c_args.get("urls") if c_tool == "chrome_open_tabs" else [c_args.get("url")]
                    if isinstance(urls, list):
                        for raw_u in urls:
                            m_open = LOCALHOST_URL_PORT_RE.match(str(raw_u or "").strip())
                            pending_ports.append(int(m_open.group(1)) if m_open else None)

        final_reply_text = ""
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                if not step.get("tool_calls"):
                    final_reply_text = str(step.get("content") or "")
                break
        prose_without_fences = re.sub(r"```[\s\S]*?```", " ", final_reply_text)
        srv_noun = r"(?:server|daemon|process|service|\u0441\u0435\u0440\u0432\u0435\u0440\w*|\u0434\u0435\u043c\u043e\u043d\w*|\u043f\u0440\u043e\u0446\u0435\u0441\u0441\w*)"
        stop_verb = r"(?:stopped|killed|shut\s*down|terminated|\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|\u043f\u043e\u0433\u0430\u0441\w*|\u0432\u044b\u043a\u043b\u044e\u0447\w*|\u0437\u0430\u0432\u0435\u0440\u0448\w*)"
        stopped_note_re = re.compile(
            rf"\b(?:{srv_noun}[^\r\n;]{{0,55}}\b{stop_verb}|{stop_verb}[^\r\n;]{{0,55}}\b{srv_noun})\b",
            re.IGNORECASE,
        )
        delivered_ports = {
            int(m.group(1))
            for clause in re.split(r"[\r\n;]+|\.\s+", prose_without_fences)
            if not stopped_note_re.search(clause)
            for m in DELIVERED_PREVIEW_URL_RE.finditer(clause)
        }
        reused_ports = {
            port for tid, port in listed_ports_by_tab.items() if tid in used_tab_ids and tid not in closed_tab_ids
        }
        tel.open_local_ports = (
            set(open_ports_by_tab.values())
            | {p for p in pending_ports if p is not None}
            | reused_ports
            | delivered_ports
        )
        return tel

    @classmethod
    def evaluate_daemon_and_preview_lifecycle(
        cls,
        turn_steps: list[dict[str, Any]],
        last_daemon_start_idx: int | None,
        last_task_kill_idx: int | None,
        *,
        allow_persistent_daemon: bool = False,
        is_worker: bool = False,
    ) -> str | None:
        if last_daemon_start_idx is None:
            return None
        tel = cls._collect_daemon_and_tab_ports(turn_steps)
        backed_ports = (
            (tel.open_local_ports & tel.started_preview_ports)
            if tel.started_preview_ports
            else (tel.open_local_ports if tel.started_local_server else set())
        )
        has_task_ids = bool(tel.preview_task_ids or tel.other_daemon_task_ids)
        if has_task_ids:
            preview_killed = bool(tel.preview_task_ids) and tel.preview_task_ids.issubset(tel.killed_task_ids)
            unkilled_other = bool(tel.other_daemon_task_ids - tel.killed_task_ids)
            unkilled_preview = bool(tel.preview_task_ids - tel.killed_task_ids)
        else:
            global_killed = last_task_kill_idx is not None and last_task_kill_idx >= last_daemon_start_idx
            preview_killed = global_killed
            unkilled_other = not tel.started_local_server and not global_killed
            unkilled_preview = tel.started_local_server and not global_killed

        if backed_ports and preview_killed and not is_worker:
            ports_csv = ", ".join(str(p) for p in sorted(backed_ports))
            return (
                f"SENIOR-STANDARDS LIVE PREVIEW SERVER GATE: You stopped the local HTTP/dev server on port(s) "
                f"[{ports_csv}] while delivering or leaving Chrome preview tab(s) open on port(s) {ports_csv} "
                "(causing ERR_CONNECTION_REFUSED when the user clicks or opens the link)! Restart the local preview "
                "server with IsDaemon=true so the delivered preview URL/tab works live (and include 1-line start/stop "
                "commands in your reply), or close temporary scratch tabs if no live preview is being delivered."
            )
        if not allow_persistent_daemon and (unkilled_other or (not backed_ports and unkilled_preview)):
            return (
                "SENIOR-STANDARDS ZOMBIE TASK GATE: You started an IsDaemon=true background task in this turn and "
                "never stopped it. Call manage_task(Action='list') and manage_task(Action='kill') on temporary "
                "background tasks before finishing so no zombie process is left running."
            )
        return None
