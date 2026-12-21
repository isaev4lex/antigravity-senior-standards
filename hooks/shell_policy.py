"""PreToolUse policies for shell commands (run_command) and subagent routing."""
from __future__ import annotations

import os
import re
from typing import Any

from models import GateVerdict, resolve_tool_path
from task_watchdog_policy import BackgroundTaskWatchdogPolicy

DATA_HEREDOC_RE = re.compile(
    r"\b(cat|tee|python3?|node|perl|ruby)\b([^\n;|&]*)<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))([^\n]*)\n(.*?)\n\s*(?:\3|\4|\5)(?:\n|$)",
    re.DOTALL,
)

HEREDOC_RE = re.compile(
    r"<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))[^\n]*\n.*?\n\s*(?:\1|\2|\3)(?:\n|$)",
    re.DOTALL,
)

INLINE_SCRIPT_CAPTURE_RE = re.compile(
    r"\b(?:python3?|node|perl|ruby)\s+(?:-[A-Za-z]+\s+)*-(?:c|e)\s+(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")",
    re.DOTALL,
)

INLINE_SCRIPT_ARG_RE = re.compile(
    r"\b(?:python3?|node|ruby|perl)\s+(?:-[A-Za-z]+\s+)*-(?:c|e)\s+(?:'(?:[^']*)'|\"(?:\\.|[^\"\\])*\")",
    re.DOTALL,
)

BENIGN_QUOTED_ARG_RE = re.compile(
    r"(?:-m|--message|echo|printf)\s+(?:'(?:[^']*)'|\"(?:\\.|[^\"\\])*\")",
    re.DOTALL,
)

GREP_COMMAND_RE = re.compile(
    r"(?:^|[|;&`\n(]|\$\(|\b(?:xargs|sudo|env|command|nohup|time)\s+|"
    r"-exec\s+|(?:ba|z)?sh\s+-c\s+['\"]|ssh\s+(?:-[^\s]+\s+)*[^\s]+\s+['\"])"
    r"\s*(?:/usr/bin/|/bin/|/opt/homebrew/bin/)?(?:grep|egrep|fgrep|rg|ripgrep|ugrep)\b"
)

BINARY_STREAM_GREP_PIPE_RE = re.compile(
    r"(?:^|[|;&(\n])\s*(?:jar\s+-?t[vf0]*|unzip\s+-[lZ1v]+|tar\s+-?t[vzfJ]*|nm|objdump|otool|ldd|strings|ps\s+(?:aux|-ef|-ax)|lsof|dpkg\s+-l|rpm\s+-qa)\b"
    r"[^|;&`\n]*\|\s*(?:/usr/bin/|/bin/|/opt/homebrew/bin/)?[ef]?grep\b"
    r"(?:\s+-[A-Za-z0-9]+)*\s+(?:'[^']*'|\"[^\"]*\"|[^\s|;&`\n]+)"
)
SCRIPT_PRIVILEGE_EXEC_RE = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|os\.chmod|child_process|execSync|spawnSync|sudoers|sshd_config)\b"
)
SCRIPT_WALK_RE = re.compile(r"\b(?:os\.walk|glob\.glob|iglob|rglob)\b")
SCRIPT_FILE_IO_RE = re.compile(r"\b(?:open|read_text|write_text)\b")
STRUCTURED_DATA_PARSE_RE = re.compile(
    r"(?:\b(?:json\.loads?|csv\.(?:reader|DictReader)|sqlite3\.connect|plistlib\.(?:loads?|readPlist)|os\.readlink)\b|"
    r"/proc/|"
    r"\.(?:json|jsonl|csv|tsv|sqlite|db|plist)\b)",
    re.IGNORECASE,
)
SOURCE_CODE_SCAN_OR_WRITE_RE = re.compile(
    r"(?:\.(?:py|js|mjs|cjs|ts|tsx|jsx|go|rs|java|rb|php|css|scss|vue|svelte|html)\b|"
    r"\b(?:write_text|\.write\s*\(|re\.sub|os\.replace)\b)",
    re.IGNORECASE,
)

RSYNC_DELETE_RE = re.compile(r"\brsync\b([^\n;|&]*\s--delete(?:-[a-z]+)?\b[^\n;|&]*)")
SAFE_RSYNC_DELETE_DEST_RE = re.compile(
    r"(?:(?:/|:|^)(?:dist|build|staticfiles|_next|out|\.output)/?$|(?:/tmp/|/private/tmp/)\S+$)"
)

UNBOUNDED_POLL_RE = re.compile(
    r"\b(?:while\s+(?:true|:|\[|test\b)|until\b)[\s\S]{0,500}?\bdo\b[\s\S]{0,500}?\bsleep\s+\d",
    re.IGNORECASE,
)

SILENT_MUTED_WAIT_RE = re.compile(
    r"(?:>/dev/null|>\s*\S+)\s+2>&1[^\n;|&]*&\s*(?:[A-Za-z_][A-Za-z0-9_]*=\$!\s*(?:;|\n)+\s*)?wait\b",
    re.IGNORECASE,
)

REMOTE_DEBUG_FLAG_RE = re.compile(r"--remote-debugging-(?:port|pipe)\b")

DJANGO_TEST_CMD_RE = re.compile(r"\b(?:manage\.py|django-admin)\s+test\b([^;|&'\"`\n)]*)")
DJANGO_VERBOSE_SPAM_RE = re.compile(
    r"\b(?:manage\.py|django-admin)\s+test\b[^\n;|&'\"`)]*(?:-v\s*[23]\b|--verbosity(?:=|\s+)[23]\b)"
)
BARE_CAT_SINGLE_FILE_RE = re.compile(r"^\s*cat\s+([^\s|;&><`'\"$]+)\s*$")
MAX_BARE_CAT_BYTES = 46080
DJANGO_VALUE_FLAGS = frozenset(
    {
        "-v",
        "--verbosity",
        "--settings",
        "--pythonpath",
        "--testrunner",
        "-t",
        "--top-level-directory",
        "--parallel",
        "--exclude-tag",
    }
)
FULL_SUITE_OPT_IN_TOKENS = (
    "full test",
    "all tests",
    "full suite",
    "\u0432\u0441\u0435 \u0442\u0435\u0441\u0442\u044b",
    "\u043f\u043e\u043b\u043d\u044b\u0439 \u0442\u0435\u0441\u0442",
    "\u0432\u0435\u0441\u044c \u0442\u0435\u0441\u0442",
)

ADHOC_HEADLESS_BROWSER_RE = re.compile(
    r"\b(?:playwright|puppeteer|selenium|webdriver|pyppeteer)\b",
    re.IGNORECASE,
)
PASSIVE_FS_CHECK_RE = re.compile(r"^\s*(?:ls|stat|test|\[|file)\b")
FAKE_STATIC_QA_SERVER_RE = re.compile(
    r"(?:\bhttp\.server\b[^\n;|&]*(?:/tmp/|/var/folders/|/scratch/)[^\n;|&]*(?:qa|preview|snap|dump)|"
    r"(?:/tmp/|/var/folders/|/scratch/)[^\n;|&]*(?:qa|preview|snap|dump)[^\n;|&]*\bhttp\.server\b)",
    re.IGNORECASE,
)
BROWSER_E2E_SUBDIRS = ("", "frontend", "frontend-tooling", "web", "client", "e2e", "tests", "app")
BROWSER_E2E_CONFIG_FILES = (
    "playwright.config.ts",
    "playwright.config.js",
    "playwright.config.mjs",
    "playwright.config.cjs",
    "puppeteer.config.js",
    ".puppeteerrc.cjs",
    ".puppeteerrc.js",
)
HEADLESS_FRAMEWORK_OPT_IN_TOKENS = (
    "playwright",
    "puppeteer",
    "selenium",
    "webdriver",
    "e2e",
    "cypress",
)
BUILTIN_BROWSER_OPT_IN_TOKENS = (
    "built-in browser",
    "browser subagent",
    "webview",
    "\u0432\u0441\u0442\u0440\u043e\u0435\u043d\u043d\u044b\u0439 \u0431\u0440\u0430\u0443\u0437\u0435\u0440",
)


def is_chrome_bridge_installed(override: bool | None = None) -> bool:
    if override is not None:
        return override
    return os.path.isdir(os.path.expanduser("~/.gemini/config/plugins/chrome-bridge"))

DESKTOP_APP_NAMES = (
    r"(?:google\s+chrome|chrome|chromium|safari|firefox|arc|brave|antigravity|"
    r"ghostty|terminal|iterm2?|telegram|slack|discord|spotify|orbstack|docker|"
    r"finder|dock|windowserver)"
)
LOCAL_APP_DISRUPT_RE = re.compile(
    rf"(?:\b(?:killall|pkill|taskkill|stop-process)\b[^\n;|&]*\b{DESKTOP_APP_NAMES}(?:\.exe)?\b|"
    rf"\bosascript\b[^\n;|&]*\bquit\b[^\n;|&]*{DESKTOP_APP_NAMES}|"
    r"--restart-(?:chrome|chromium|safari|firefox|arc|browser|app|dock|finder|terminal|ghostty|orbstack|docker)\b)",
    re.IGNORECASE,
)
APP_RESTART_OPT_IN_TOKENS = (
    "restart",
    "kill",
    "close",
    "quit",
    "\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u0442",
    "\u043f\u0435\u0440\u0435\u0437\u0430\u0433\u0440\u0443\u0437",
    "\u0437\u0430\u043a\u0440\u043e",
    "\u0443\u0431\u0435\u0439",
)
OS_AUTOSTART_SHELL_RE = re.compile(
    r"(?:\blaunchctl\s+(?:load|bootstrap|enable)\b|"
    r"\bschtasks(?:\.exe)?\s+/create\b|"
    r"\breg(?:\.exe)?\s+add\b[^\n;|&]*CurrentVersion[\\/]Run\b|"
    r"(?:>|>>|\b(?:tee|cp|mv|touch|plutil)\b)[^\n;|&]*Library/Launch(?:Agents|Daemons)\b)",
    re.IGNORECASE,
)
AUTOSTART_OPT_IN_TOKENS = (
    "launchagent",
    "launchdaemon",
    "launchctl",
    "autostart",
    "login item",
    "\u0430\u0432\u0442\u043e\u0437\u0430\u043f\u0443\u0441\u043a",
    "\u0430\u0432\u0442\u043e\u0441\u0442\u0430\u0440\u0442",
)
DETACHED_BG_ORPHAN_RE = re.compile(r"(?:\bnohup\b|\bdisown\b|\bsetsid\b)", re.IGNORECASE)
DAEMON_OPT_IN_TOKENS = (
    "daemon",
    "nohup",
    "background",
    "keep running",
    "leave running",
    "start server",
    "dev server",
    "\u0432 \u0444\u043e\u043d",
    "\u0434\u0435\u043c\u043e\u043d",
    "\u043e\u0441\u0442\u0430\u0432\u044c \u0440\u0430\u0431\u043e\u0442\u0430\u0442\u044c",
    "\u0437\u0430\u043f\u0443\u0441\u0442\u0438 \u0441\u0435\u0440\u0432\u0435\u0440",
)
SCHEDULE_OPT_IN_TOKENS = (
    "schedule",
    "cron",
    "timer",
    "remind",
    "every ",
    "periodic",
    "recurring",
    "\u0442\u0430\u0439\u043c\u0435\u0440",
    "\u043a\u0440\u043e\u043d",
    "\u0440\u0430\u0441\u043f\u0438\u0441\u0430\u043d",
    "\u043d\u0430\u043f\u043e\u043c\u043d",
    "\u043a\u0430\u0436\u0434",
    "\u043f\u0435\u0440\u0438\u043e\u0434\u0438\u0447",
)
COMMIT_MSG_ONLY_RE = re.compile(
    r"(?:-m|--message)\s+(?:'(?:[^']*)'|\"(?:\\.|[^\"\\])*\")",
    re.DOTALL,
)
WINDOWS_SCRIPT_GEN_MARKER_RE = re.compile(r"\.(?:bat|cmd|ps1)\b", re.IGNORECASE)
PROXY_NET_SESSION_IN_GEN_RE = re.compile(
    r"(?:^|[\s'\"`;|&(]|\\[rn])\s*@?\s*net(?:\.exe)?\s+(?:session|file)\b[^\n]{0,48}(?:>\s*nul|\$LASTEXITCODE|errorlevel|2>&1)",
    re.IGNORECASE,
)

SSH_REMOTE_PREFIX_RE = re.compile(r"^\s*ssh\b")
DEFAULT_HANG_WATCHDOG_SECONDS = 90
MAX_HANG_WATCHDOG_SECONDS = 120
HANG_PRONE_CMD_RE = re.compile(
    r"\b(?:ssh|scp|rsync|curl|wget|docker|cdb|lldb|gdb|brew|pip3?|npm|pnpm|yarn|cargo|gradle|mvn)\b|"
    r"\bgit\s+(?:clone|fetch|pull|push)\b",
    re.IGNORECASE,
)


class ShellCommandPolicy:
    """Enforces universal shell execution rules on run_command."""

    @classmethod
    def evaluate(
        cls,
        command_line: str,
        last_user_input: str = "",
        args: dict[str, Any] | None = None,
        cwd: str = "",
        chrome_bridge_installed: bool | None = None,
    ) -> GateVerdict:
        if not command_line:
            return GateVerdict(True)

        sanitized = HEREDOC_RE.sub("\n", command_line)
        exec_surface = DATA_HEREDOC_RE.sub("\n", command_line)
        exec_surface = INLINE_SCRIPT_ARG_RE.sub(" __SCRIPT__ ", exec_surface)
        exec_surface = BENIGN_QUOTED_ARG_RE.sub(" __MSG__ ", exec_surface)

        for match in INLINE_SCRIPT_CAPTURE_RE.finditer(sanitized):
            script_body = match.group(1) if match.group(1) is not None else (match.group(2) or "")
            if SCRIPT_WALK_RE.search(script_body) and SCRIPT_FILE_IO_RE.search(script_body):
                is_data_ledger_read = bool(STRUCTURED_DATA_PARSE_RE.search(script_body)) and not bool(
                    SOURCE_CODE_SCAN_OR_WRITE_RE.search(script_body)
                )
                if not is_data_ledger_read:
                    return GateVerdict(
                        False,
                        "BLOCKED BY SENIOR-STANDARDS: Never use Python/Perl/Ruby scripts to walk/search/patch "
                        "project files as a grep substitute. List filenames with ls/find, then read whole files "
                        "with read_file and edit with edit_file.",
                    )

        shell_surface = INLINE_SCRIPT_ARG_RE.sub(" __SCRIPT__ ", sanitized)
        shell_surface = BENIGN_QUOTED_ARG_RE.sub(" __MSG__ ", shell_surface)

        grep_surface = BINARY_STREAM_GREP_PIPE_RE.sub(" __STREAM_FILTER__ ", shell_surface)
        if GREP_COMMAND_RE.search(grep_surface):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Never use grep/rg/egrep/ugrep (including in pipes or ssh). "
                "Read files whole line-by-line with read_file, or parse command output structurally.",
            )

        if cls._has_unsafe_rsync_delete(shell_surface):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Never pass --delete* flags to rsync outside build-artifact "
                "output folders (dist/, build/, staticfiles/, _next/). Keep syncs additive and remove "
                "obsolete files explicitly after verification.",
            )

        if UNBOUNDED_POLL_RE.search(exec_surface):
            return GateVerdict(
                False,
                "LIVE PROGRESS GATE: Unbounded or silent 'while/until ... sleep' polling loops (including "
                "inside ssh heredocs) are forbidden and freeze Background Task Output with 'Empty log'. "
                "Stream live command output directly or use a bounded 'for i in $(seq 1 N)' check that "
                "prints progress on each step.",
            )

        if SILENT_MUTED_WAIT_RE.search(exec_surface):
            return GateVerdict(
                False,
                "LIVE PROGRESS GATE: Never mute output into >/dev/null or a hidden file and sit on a "
                "silent 'wait' (leaves Background Task Output blank with 'Empty log'). Stream live "
                "progress lines to stdout (e.g. tee or periodic progress counters).",
            )

        if REMOTE_DEBUG_FLAG_RE.search(shell_surface):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Opening TCP --remote-debugging-port/--remote-debugging-pipe "
                "on Chrome is forbidden (exposes browser to LAN). Use local Unix-socket MCP bridge instead.",
            )

        gen_surface = COMMIT_MSG_ONLY_RE.sub(" __MSG__ ", command_line)
        if WINDOWS_SCRIPT_GEN_MARKER_RE.search(gen_surface) and PROXY_NET_SESSION_IN_GEN_RE.search(gen_surface):
            return GateVerdict(
                False,
                "TARGET RUNTIME RESILIENCE GATE: Never embed 'net session' or 'net file' as a privilege "
                "pre-check in generated '.bat'/'.cmd'/'.ps1' scripts! 'net session' depends on the "
                "LanmanServer SMB daemon, which is disabled in Windows Safe Mode Minimal and hardened hosts "
                "(failing even as Administrator). Probe the actual target capability directly (e.g. "
                "'bcdedit /enum {current} >nul 2>&1' or kernel 'fltmc >nul 2>&1') and never block a "
                "rollback/cancel path behind an indirect pre-check.",
            )

        from ai_footprint_policy import AiFootprintPolicy
        from conversation_handoff_policy import ConversationHandoffPolicy
        from infra_security_policy import InfraSecurityPolicy

        infra_surface = cls._build_infra_audit_surface(command_line)
        infra_verdict = InfraSecurityPolicy.evaluate_shell_command(infra_surface, last_user_input)
        if not infra_verdict.allowed:
            return infra_verdict

        footprint_verdict = AiFootprintPolicy.evaluate_shell_command(
            command_line, last_user_input, cwd=cwd
        )
        if not footprint_verdict.allowed:
            return footprint_verdict

        conv_verdict = ConversationHandoffPolicy.evaluate_shell_command(command_line, last_user_input)
        if not conv_verdict.allowed:
            return conv_verdict

        if DJANGO_VERBOSE_SPAM_RE.search(sanitized):
            return GateVerdict(
                False,
                "CONTEXT SIGNAL GUARD: Never pass '-v 2' or '-v 3' to 'manage.py test' (floods attention with "
                "thousands of migration lines). Use '-v 1' or '-v 0' so only test results and real "
                "failure tracebacks are printed.",
            )

        cat_match = BARE_CAT_SINGLE_FILE_RE.match(command_line)
        if cat_match:
            cand = resolve_tool_path(cat_match.group(1), cwd)
            if os.path.isfile(cand) and not os.path.islink(cand) and os.path.getsize(cand) > MAX_BARE_CAT_BYTES:
                return GateVerdict(
                    False,
                    "CONTEXT SIGNAL GUARD: Never dump large files via 'cat' in run_command. Use read_file "
                    "with targeted StartLine/EndLine instead.",
                )

        return cls._evaluate_local_and_browser_guards(
            command_line=command_line,
            sanitized=sanitized,
            shell_surface=shell_surface,
            user_lower=last_user_input.lower(),
            args=args,
            cwd=cwd,
            chrome_bridge_installed=chrome_bridge_installed,
        )

    @classmethod
    def _evaluate_local_and_browser_guards(
        cls,
        *,
        command_line: str,
        sanitized: str,
        shell_surface: str,
        user_lower: str,
        args: dict[str, Any] | None,
        cwd: str,
        chrome_bridge_installed: bool | None,
    ) -> GateVerdict:
        browser_probe_surface = BENIGN_QUOTED_ARG_RE.sub(" __MSG__ ", sanitized)
        if FAKE_STATIC_QA_SERVER_RE.search(sanitized) and "http.server" not in user_lower:
            return GateVerdict(
                False,
                "LIVE APP QA GATE: Never dump dead static HTML snapshots into /tmp and serve them over "
                "'python3 -m http.server' as a substitute for live browser verification (breaks auth, APIs, "
                "HTMX/PJAX, WebSockets, JS bundles, and interactive modals). Open and verify the real running "
                "web application directly in Chrome.",
            )
        if (
            is_chrome_bridge_installed(chrome_bridge_installed)
            and not PASSIVE_FS_CHECK_RE.match(sanitized)
            and ADHOC_HEADLESS_BROWSER_RE.search(browser_probe_surface)
            and not any(tok in user_lower for tok in HEADLESS_FRAMEWORK_OPT_IN_TOKENS)
            and not cls._project_has_browser_test_config(cwd)
        ):
            return GateVerdict(
                False,
                "BROWSER QA ROUTING GATE: Live Google Chrome MCP ('chrome-bridge_local_chrome') is installed - "
                "never install, probe, or launch ad-hoc Playwright/Puppeteer/Selenium browsers for UI inspection "
                "or screenshots. Use call_mcp_tool(ServerName='chrome-bridge_local_chrome') directly: "
                "chrome_open_tab -> chrome_cdp(method='Emulation.setDeviceMetricsOverride', "
                "params={'width': 1440, 'height': 900, 'deviceScaleFactor': 2, 'mobile': False}) & 390x844 "
                "mobile -> chrome_eval(audit_dom_geometry.js) -> chrome_screenshot(format='png', savePath=...) "
                "+ read_file -> chrome_cdp(method='Emulation.clearDeviceMetricsOverride') -> chrome_detach.",
            )

        if not SSH_REMOTE_PREFIX_RE.match(sanitized):
            if LOCAL_APP_DISRUPT_RE.search(shell_surface) and not any(
                tok in user_lower for tok in APP_RESTART_OPT_IN_TOKENS
            ):
                return GateVerdict(
                    False,
                    "USER-MACHINE SAFETY GATE: Never silently kill, quit, or restart a running desktop app "
                    "or browser unless the user explicitly asked for it. Ask the user or give them the command "
                    "with an explicit warning beforehand.",
                )
            if OS_AUTOSTART_SHELL_RE.search(shell_surface) and not any(
                tok in user_lower for tok in AUTOSTART_OPT_IN_TOKENS
            ):
                return GateVerdict(
                    False,
                    "USER-MACHINE SAFETY GATE: Never create or enable OS autostart / Login Items / "
                    "LaunchAgents unless the user explicitly requested autostart.",
                )
            if DETACHED_BG_ORPHAN_RE.search(shell_surface) and not any(
                tok in user_lower for tok in DAEMON_OPT_IN_TOKENS
            ):
                return GateVerdict(
                    False,
                    "ZOMBIE TASK GATE: Never spawn untracked local background orphans via "
                    "nohup/disown/setsid (they outlive the chat as zombie processes). Run commands "
                    "synchronously or use a tracked IsDaemon task and kill it before finishing.",
                )

        if not any(tok in user_lower for tok in FULL_SUITE_OPT_IN_TOKENS):
            if cls._has_unscoped_monolith_test(sanitized):
                return GateVerdict(
                    False,
                    "SCOPE & SPEED GUARD: Never launch an unscoped full-project 'manage.py test' suite "
                    "(wastes 30-90 minutes testing unrelated subsystems). Pass the exact test modules "
                    "covering the subsystem you touched (e.g. 'manage.py test apps.x.test_touched').",
                )

        if isinstance(args, dict):
            return cls._apply_watchdog_and_ssh_overwrites(
                command_line=command_line,
                args=args,
                shell_surface=shell_surface,
                user_lower=user_lower,
            )

        return GateVerdict(True)

    @staticmethod
    def _apply_watchdog_and_ssh_overwrites(
        *,
        command_line: str,
        args: dict[str, Any],
        shell_surface: str,
        user_lower: str,
    ) -> GateVerdict:
        overwrites: dict[str, Any] = {}
        rewritten_ssh = BackgroundTaskWatchdogPolicy.ensure_ssh_keepalive(
            command_line,
            shell_surface,
            (HEREDOC_RE, INLINE_SCRIPT_ARG_RE, BENIGN_QUOTED_ARG_RE),
        )
        if rewritten_ssh:
            overwrites["CommandLine"] = rewritten_ssh

        is_daemon = args.get("IsDaemon") is True or str(args.get("IsDaemon") or "").lower() == "true"
        raw_timeout = args.get("NotificationTimeoutSeconds")
        try:
            timeout_val = int(raw_timeout) if raw_timeout is not None and str(raw_timeout).strip() != "" else 0
        except (TypeError, ValueError):
            timeout_val = 0
        custom_timeout_opt_in = "timeout" in user_lower or "\u0442\u0430\u0439\u043c\u0430\u0443\u0442" in user_lower
        if not is_daemon and not custom_timeout_opt_in:
            if timeout_val > MAX_HANG_WATCHDOG_SECONDS or (
                timeout_val <= 0 and HANG_PRONE_CMD_RE.search(shell_surface)
            ):
                overwrites["NotificationTimeoutSeconds"] = DEFAULT_HANG_WATCHDOG_SECONDS
        return GateVerdict(True, overwrite=overwrites or None)

    @classmethod
    def evaluate_schedule(cls, args: dict[str, Any], last_user_input: str = "") -> GateVerdict:
        if BackgroundTaskWatchdogPolicy.is_valid_task_watchdog_schedule(args):
            return GateVerdict(True)
        user_lower = last_user_input.lower()
        if not any(tok in user_lower for tok in SCHEDULE_OPT_IN_TOKENS):
            return GateVerdict(
                False,
                "ZOMBIE TASK GATE: Never create autonomous background timers or recurring crons via "
                "'schedule' unless the user explicitly asked for a schedule/timer/reminder (one-shot "
                "watchdogs with TimerCondition='<taskId>' <= 900s or TimerCondition='any' <= 120s are allowed).",
            )
        return GateVerdict(True)

    @staticmethod
    def _has_unsafe_rsync_delete(shell_surface: str) -> bool:
        for match in RSYNC_DELETE_RE.finditer(shell_surface):
            tokens = [
                tok.strip("'\"")
                for tok in match.group(1).split()
                if tok and not tok.startswith("-")
            ]
            dest = tokens[-1] if len(tokens) >= 2 else ""
            if not dest or not SAFE_RSYNC_DELETE_DEST_RE.search(dest):
                return True
        return False

    @staticmethod
    def _build_infra_audit_surface(command_line: str) -> str:
        def _strip_safe_heredoc(match: re.Match[str]) -> str:
            prog = (match.group(1) or "").lower()
            pre_hd = match.group(2) or ""
            post_hd = match.group(6) or ""
            body = match.group(7) or ""
            if prog in ("cat", "tee"):
                header = f"{pre_hd} {post_hd}"
                if ">" in header or "tee" in header or "sudo" in header:
                    return match.group(0)
                return "\n"
            if SCRIPT_PRIVILEGE_EXEC_RE.search(body):
                return match.group(0)
            return "\n"

        def _strip_safe_inline_script(match: re.Match[str]) -> str:
            body = match.group(1) if match.group(1) is not None else (match.group(2) or "")
            if SCRIPT_PRIVILEGE_EXEC_RE.search(body):
                return match.group(0)
            return " __DATA_SCRIPT__ "

        surface = DATA_HEREDOC_RE.sub(_strip_safe_heredoc, command_line)
        return INLINE_SCRIPT_CAPTURE_RE.sub(_strip_safe_inline_script, surface)

    @staticmethod
    def _project_has_browser_test_config(cwd: str) -> bool:
        if not cwd:
            return False
        norm_cwd = os.path.abspath(os.path.expanduser(cwd))
        return any(
            os.path.isfile(os.path.join(norm_cwd, sub, cfg) if sub else os.path.join(norm_cwd, cfg))
            for sub in BROWSER_E2E_SUBDIRS
            for cfg in BROWSER_E2E_CONFIG_FILES
        )

    @staticmethod
    def _has_unscoped_monolith_test(command_line: str) -> bool:
        for match in DJANGO_TEST_CMD_RE.finditer(command_line):
            tokens = match.group(1).split()
            positional: list[str] = []
            scoped_by_flag = False
            idx = 0
            while idx < len(tokens):
                tok = tokens[idx]
                if tok in ("-k", "--tag") or tok.startswith(("-k=", "--tag=")):
                    scoped_by_flag = True
                    break
                if tok in DJANGO_VALUE_FLAGS:
                    idx += 2
                    continue
                if tok.startswith(("-", "2>", "1>", ">")):
                    idx += 1
                    continue
                if tok != ".":
                    positional.append(tok)
                idx += 1
            if not scoped_by_flag and not positional:
                return True
        return False


class SubagentRoutingPolicy:
    """Routes all browser/UI tasks (including localhost & Retina QA) to chrome-bridge_local_chrome when installed."""

    @classmethod
    def evaluate(
        cls,
        args: dict[str, Any],
        last_user_input: str = "",
        chrome_bridge_installed: bool | None = None,
    ) -> GateVerdict:
        if not is_chrome_bridge_installed(chrome_bridge_installed):
            return GateVerdict(True)

        user_lower = last_user_input.lower()
        if any(tok in user_lower for tok in BUILTIN_BROWSER_OPT_IN_TOKENS):
            return GateVerdict(True)

        candidates: list[str] = []
        top_type = str(args.get("TypeName") or "")
        if top_type:
            candidates.append(top_type)

        subagents = args.get("Subagents")
        if isinstance(subagents, list):
            for item in subagents:
                if isinstance(item, dict):
                    candidates.append(str(item.get("TypeName") or ""))

        for agent_type in candidates:
            if agent_type.strip().lower() == "browser":
                return GateVerdict(
                    False,
                    "BROWSER QA ROUTING GATE: 'chrome-bridge_local_chrome' MCP is installed - never delegate "
                    "websites, signed-in sessions, localhost/127.0.0.1 previews, or 1440px/390px UI QA to the "
                    "isolated built-in 'browser' subagent. Call 'chrome-bridge_local_chrome' directly "
                    "(chrome_open_tab / chrome_open_tabs -> chrome_cdp Emulation.setDeviceMetricsOverride -> "
                    "chrome_eval audit_dom_geometry.js -> chrome_screenshot + read_file -> chrome_detach).",
                )
        return GateVerdict(True)
