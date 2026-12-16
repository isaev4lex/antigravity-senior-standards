"""
Enforces transparent, Claude-style step-by-step communication:
1. First tool-calling response after USER_INPUT MUST include visible plain-language text
   stating what is being checked/done first (never start working in silence).
2. Background-task wakeups report live task progress/outcome alongside the next tool call,
   while mid-turn thinking tool chains execute uninterrupted without deadlocking.
3. Zero sycophantic praise or flattery openers in both tool steps and final replies.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from models import EM_DASH_CHAR, GateVerdict, is_background_worker_agent, is_user_turn_boundary

MAX_TAIL_BYTES = 1048576
QUOTED_SPAN_RE = re.compile(r"(`[^`]*`|\"[^\"]*\"|'[^']*'|\u00ab[^\u00bb]*\u00bb)")

SYCOPHANTIC_OPENERS = (
    "\u043e\u0442\u043b\u0438\u0447\u043d\u0430\u044f \u0438\u0434\u0435\u044f", "\u043f\u0440\u0430\u0432\u0438\u043b\u044c\u043d\u0430\u044f \u0438\u0434\u0435\u044f", "\u043e\u0442\u043b\u0438\u0447\u043d\u0430\u044f \u043c\u044b\u0441\u043b\u044c", "\u043f\u0440\u0430\u0432\u0438\u043b\u044c\u043d\u0430\u044f \u043c\u044b\u0441\u043b\u044c",
    "\u0445\u043e\u0440\u043e\u0448\u0438\u0439 \u0432\u043e\u043f\u0440\u043e\u0441", "\u043e\u0442\u043b\u0438\u0447\u043d\u044b\u0439 \u0432\u043e\u043f\u0440\u043e\u0441", "\u0442\u044b \u0430\u0431\u0441\u043e\u043b\u044e\u0442\u043d\u043e \u043f\u0440\u0430\u0432", "\u0432\u044b \u0430\u0431\u0441\u043e\u043b\u044e\u0442\u043d\u043e \u043f\u0440\u0430\u0432\u044b",
    "\u0442\u044b \u043f\u0440\u0430\u0432,", "\u0442\u044b \u043f\u0440\u0430\u0432.", "\u0442\u044b \u043f\u0440\u0430\u0432 -", "\u0432\u044b \u043f\u0440\u0430\u0432\u044b,",
    "\u043f\u0440\u0435\u0442\u0435\u043d\u0437\u0438\u044f \u043f\u043e \u0434\u0435\u043b\u0443", "\u0441\u043f\u0440\u0430\u0432\u0435\u0434\u043b\u0438\u0432\u043e\u0435 \u0437\u0430\u043c\u0435\u0447\u0430\u043d\u0438\u0435",
    "great idea", "excellent point", "good question", "good catch", "fair point",
    "you're absolutely right", "you are absolutely right", "you're right,", "you're right.", "you are right,", "you are right.",
)

FENCED_BLOCK_RE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\n([\s\S]*?)```")
SHELL_FENCE_LANGS = frozenset(
    {"", "bash", "sh", "zsh", "shell", "console", "text", "txt", "cmd", "powershell"}
)
INLINE_CODE_RE = re.compile(r"`([^`\n]{8,})`")
RUN_INSTRUCTION_RE = re.compile(
    r"(?:\b(?:run|execute|paste)\b|\u0437\u0430\u043f\u0443\u0441\u0442[\u0438\u0442\u0435]|"
    r"\u0432\u044b\u043f\u043e\u043b\u043d[\u0438\u0442\u0435]|\u0432\u0432\u0435\u0434[\u0438\u0442\u0435])",
    re.IGNORECASE,
)
DISRUPTIVE_USER_CMD_RE = re.compile(
    r"(?:--restart(?:-[a-z0-9_-]+|\b)|\b(?:killall|pkill|reboot|shutdown)\b|"
    r"\bosascript\b[^\n]*\bquit\b|"
    r"\b(?:brew\s+services|systemctl|service)\s+(?:restart|stop)\b|"
    r"\bdocker(?:\s+compose|-compose)\s+(?:down|restart)\b|"
    r"\blaunchctl\s+(?:load|bootstrap|bootout|unload|kickstart)\b|"
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b)",
    re.IGNORECASE,
)
WARNING_PROSE_RE = re.compile(
    r"(?:\b(?:restart|reboot|close|quit|kill|stop|drop|delete|wipe|reset|warning|caution|convenient|disrupt)\w*|"
    r"\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u0442|\u043f\u0435\u0440\u0435\u0437\u0430\u0433\u0440\u0443\u0437|"
    r"\u0437\u0430\u043a\u0440\u043e|\u043e\u0441\u0442\u0430\u043d\u043e\u0432|\u0443\u0434\u0430\u043b|"
    r"\u0441\u0431\u0440\u043e\u0441|\u043f\u0440\u0435\u0440\u0432|\u0432\u044b\u043a\u043b\u044e\u0447|"
    r"\u0432\u043d\u0438\u043c\u0430\u043d|\u043e\u0441\u0442\u043e\u0440\u043e\u0436\u043d|\u0443\u0434\u043e\u0431\u043d\u043e)",
    re.IGNORECASE,
)


class DialoguePolicy:
    """Blocks silent black-box tool execution and sycophantic praise openers."""

    @classmethod
    def evaluate_pre_tool(cls, payload: dict[str, Any]) -> GateVerdict:
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not transcript_path:
            return GateVerdict(True)

        expanded = os.path.expanduser(transcript_path)
        if not os.path.isfile(expanded) or os.path.islink(expanded):
            return GateVerdict(True)

        turn_steps = cls._read_turn_steps(expanded)
        if not turn_steps:
            return GateVerdict(True)

        planner_steps = [
            s for s in turn_steps if s.get("type") == "PLANNER_RESPONSE" and s.get("tool_calls")
        ]
        if not planner_steps:
            return GateVerdict(True)

        latest = planner_steps[-1]

        latest_text = str(latest.get("content") or "").strip()
        if latest_text:
            flattery_err = cls.check_no_flattery(latest_text)
            if flattery_err:
                return GateVerdict(False, flattery_err)
            return GateVerdict(True)

        if is_background_worker_agent(str(payload.get("lastUserInput") or ""), expanded):
            return GateVerdict(True)

        if len(planner_steps) == 1:
            return GateVerdict(
                False,
                "DIALOGUE GATE: Never start running tools in silence! Include 1-2 short, plain "
                "sentences (zero praise/flattery) stating what you are checking or doing IN THE SAME "
                "RESPONSE alongside your tool calls (never emit a text-only preamble without tools).",
            )

        if cls._woke_from_background_task_silently(turn_steps):
            return GateVerdict(
                False,
                "DIALOGUE GATE: A background task just completed or hit its progress watchdog. Never "
                "continue silently after a task wakeup - write 1-2 plain sentences reporting live task "
                "progress or outcome alongside your next tool call.",
            )

        return GateVerdict(True)

    SCRIPT_FAMILIES: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("Cyrillic", re.compile(r"[\u0400-\u04FF]")),
        ("Hebrew", re.compile(r"[\u0590-\u05FF]")),
        ("Arabic", re.compile(r"[\u0600-\u06FF]")),
        ("CJK", re.compile(r"[\u3040-\u30FF\u3400-\u9FFF]")),
        ("Hangul", re.compile(r"[\uAC00-\uD7AF]")),
        ("Greek", re.compile(r"[\u0370-\u03FF]")),
    )

    @classmethod
    def _detect_dominant_non_latin_script(cls, text: str) -> tuple[str, re.Pattern[str]] | None:
        cleaned = FENCED_BLOCK_RE.sub(" ", text or "")
        cleaned = INLINE_CODE_RE.sub(" ", cleaned)
        cleaned = re.sub(r"https?://\S+|/[\w./-]+", " ", cleaned)
        best_name = ""
        best_pat: re.Pattern[str] | None = None
        best_count = 0
        for script_name, pat in cls.SCRIPT_FAMILIES:
            count = len(pat.findall(cleaned))
            if count > best_count:
                best_count = count
                best_name = script_name
                best_pat = pat
        if best_count >= 2 and best_pat is not None:
            return (best_name, best_pat)
        return None

    @classmethod
    def evaluate_update_steps(cls, args: dict[str, Any], last_user_input: str) -> GateVerdict:
        raw_steps = args.get("steps")
        steps: list[Any] = []
        if isinstance(raw_steps, list):
            steps = raw_steps
        elif isinstance(raw_steps, str):
            try:
                parsed = json.loads(raw_steps)
                if isinstance(parsed, list):
                    steps = parsed
            except Exception:
                return GateVerdict(True)
        if not steps:
            return GateVerdict(True)

        titles = [str(s.get("title") or "") for s in steps if isinstance(s, dict)]
        detected = cls._detect_dominant_non_latin_script(last_user_input)
        if detected and titles:
            script_name, script_pat = detected
            if not any(script_pat.search(t) for t in titles):
                return GateVerdict(
                    False,
                    f"STEP LANGUAGE GATE: Mirror the user's conversation language ({script_name} script) "
                    "in update_steps titles (2-6 concise words, zero U+2014 em-dashes).",
                )
        if any(EM_DASH_CHAR in t for t in titles):
            cleaned = [
                {**s, "title": str(s.get("title") or "").replace(EM_DASH_CHAR, "-")}
                if isinstance(s, dict)
                else s
                for s in steps
            ]
            return GateVerdict(True, overwrite={**args, "steps": cleaned})
        return GateVerdict(True)

    @staticmethod
    def _last_planner_text(turn_steps: list[dict[str, Any]]) -> str:
        last_text = ""
        for step in turn_steps:
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
        return last_text

    @classmethod
    def verify_last_response_no_flattery(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = cls._last_planner_text(turn_steps)
        if not last_text:
            return None
        flat_err = cls.check_no_flattery(last_text)
        if flat_err:
            return flat_err
        if EM_DASH_CHAR in FENCED_BLOCK_RE.sub(" ", last_text):
            return (
                "ZERO EM-DASH GATE: Literal em-dash character (U+2014) found in your final response. "
                "Rewrite your response replacing every U+2014 em-dash with a regular hyphen ('-')."
            )
        return None

    @classmethod
    def verify_disruptive_command_warnings(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = cls._last_planner_text(turn_steps)
        if not last_text:
            return None

        prose = FENCED_BLOCK_RE.sub(" ", last_text)
        prose = INLINE_CODE_RE.sub(" ", prose)

        has_disruptive_cmd = False
        for match in FENCED_BLOCK_RE.finditer(last_text):
            lang = (match.group(1) or "").strip().lower()
            body = match.group(2) or ""
            if lang in SHELL_FENCE_LANGS and DISRUPTIVE_USER_CMD_RE.search(body):
                has_disruptive_cmd = True
                break

        if not has_disruptive_cmd and RUN_INSTRUCTION_RE.search(prose):
            for match in INLINE_CODE_RE.finditer(last_text):
                if DISRUPTIVE_USER_CMD_RE.search(match.group(1) or ""):
                    has_disruptive_cmd = True
                    break

        if not has_disruptive_cmd:
            return None

        if WARNING_PROSE_RE.search(prose):
            return None

        return (
            "SIDE-EFFECT WARNING GATE: Your reply gives the user a disruptive command "
            "(restart/kill/stop/delete/autostart) without explicitly warning them in plain prose "
            "beforehand. Clearly state what will be restarted, closed, or deleted and tell the user "
            "to run it when convenient."
        )

    DRAFT_INTRO_LINE_RE = re.compile(
        r"(?:"
        r"(?:\u0432\u043e\u0442\s+)?(?:\u0433\u043e\u0442\u043e\u0432\u044b\u0439|\u043a\u043e\u0440\u043e\u0442\u043a\u0438\u0439|\u0436\u0438\u0432\u043e\u0439|\u0432\u0430\u0440\u0438\u0430\u043d\u0442)?\s*"
        r"(?:\u043e\u0442\u0432\u0435\u0442\u0430?|\u0441\u043e\u043e\u0431\u0449\u0435\u043d\u0438\u0435|\u0442\u0435\u043a\u0441\u0442)\s+"
        r"(?:\u0434\u043b\u044f|\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c|\u043a\u043e\u043b\u043b\u0435\u0433\u0435|\u0440\u0435\u043a\u0440\u0443\u0442\u0435\u0440\u0443)\b|"
        r"\u043c\u043e\u0436\u0435\u0448\u044c\s+(?:\u043e\u0442\u0432\u0435\u0442\u0438\u0442\u044c|\u043d\u0430\u043f\u0438\u0441\u0430\u0442\u044c|\u0441\u043a\u0438\u043d\u0443\u0442\u044c)[^\n:]{0,40}:|"
        r"\b(?:here(?:'s|\s+is)\s+(?:a\s+|the\s+)?(?:quick\s+|short\s+|draft\s+|ready\s+)?(?:reply|response|message)\s+(?:for|to|you\s+can\s+send)|"
        r"you\s+can\s+(?:reply|message|send\s+(?:him|her|them))[^\n:]{0,30}:)"
        r")",
        re.IGNORECASE,
    )
    INLINE_ENUM_TELL_RE = re.compile(r"\(1\)[\s\S]{2,500}\(2\)|(?:^|\s)1\)\s+\S[\s\S]{2,500}\s2\)\s+\S")
    COMMA_THOUSANDS_TELL_RE = re.compile(r"\b\d{1,3},\d{3}\+?\b")
    TILDE_PAREN_STAT_TELL_RE = re.compile(
        r"~\s*\d+[^\n()]{0,30}\(\s*~\s*\d+|\(\s*~\s*\d+\s*(?:-\s*\d+\s*)?[A-Za-z\u0410-\u044f]+(?:/[A-Za-z\u0410-\u044f]+)+\s*\)"
    )
    AI_BROCHURE_OR_SEMICOLON_RE = re.compile(
        r";\s+[A-Za-z\u0410-\u044f]|"
        r"\b(?:stability\s+is\s+solid|zero\s+backlog|"
        r"i\s+hope\s+this\s+(?:message\s+|email\s+)?finds\s+you\s+well|"
        r"please\s+let\s+me\s+know\s+if\s+you\s+need\s+any\s+further)\b",
        re.IGNORECASE,
    )

    @classmethod
    def verify_human_message_drafts(cls, turn_steps: list[dict[str, Any]], raw_user_input: str) -> str | None:
        from root_cause_policy import FORMAL_DOC_OPT_IN_RE, RootCausePolicy

        if FORMAL_DOC_OPT_IN_RE.search(raw_user_input or ""):
            return None
        last_text = cls._last_planner_text(turn_steps)
        if not last_text:
            return None

        explicit_prompt = RootCausePolicy.is_human_message_draft_prompt(raw_user_input)
        has_draft_intro = bool(cls.DRAFT_INTRO_LINE_RE.search(last_text))
        if not (explicit_prompt or has_draft_intro):
            return None

        candidates = cls._extract_draft_blocks(last_text, explicit_prompt=explicit_prompt)
        for block_text, is_quoted_block in candidates:
            tell = cls._find_ai_voice_tell(block_text, raw_user_input, is_quoted_block=is_quoted_block)
            if tell:
                return (
                    f"SENIOR-STANDARDS HUMAN VOICE GATE: Your drafted message to a human contains an obvious "
                    f"AI tell ({tell}). Rewrite the message so it reads 100% like a real person typing by hand "
                    "in chat (mirror the user's own phrasing/grammar from any screenshots; use plain numbers "
                    "without thousands commas like '1280' or '1800+'; remove '(1)/(2)', '~X (~Y/day)', "
                    "semicolons, code backticks, and press-release phrases)."
                )
        return None

    @classmethod
    def _extract_draft_blocks(cls, text: str, *, explicit_prompt: bool) -> list[tuple[str, bool]]:
        blocks: list[tuple[str, bool]] = []
        quote_buf: list[str] = []
        for line in text.splitlines():
            stripped = line.lstrip()
            if stripped.startswith(">"):
                inner = stripped[1:].lstrip()
                if inner.startswith("[!") and inner.endswith("]"):
                    continue
                quote_buf.append(inner)
            elif quote_buf:
                joined = "\n".join(quote_buf).strip()
                if len(joined) >= 25:
                    blocks.append((joined, True))
                quote_buf.clear()
        if quote_buf:
            joined = "\n".join(quote_buf).strip()
            if len(joined) >= 25:
                blocks.append((joined, True))

        for match in FENCED_BLOCK_RE.finditer(text):
            lang = (match.group(1) or "").strip().lower()
            body = (match.group(2) or "").strip()
            if lang in ("", "text", "txt", "md", "markdown") and len(body) >= 25:
                blocks.append((body, True))

        if not blocks and explicit_prompt and len(text) <= 1200:
            blocks.append((text, False))
        return blocks

    @classmethod
    def _find_ai_voice_tell(
        cls, draft: str, raw_user_input: str, *, is_quoted_block: bool
    ) -> str | None:
        if cls.INLINE_ENUM_TELL_RE.search(draft):
            return "inline '(1) ... (2)' numbering inside prose"
        comma_num = cls.COMMA_THOUSANDS_TELL_RE.search(draft)
        if comma_num and comma_num.group(0) not in (raw_user_input or ""):
            return f"thousands-comma number '{comma_num.group(0)}' instead of plain '{comma_num.group(0).replace(',', '')}'"
        if cls.TILDE_PAREN_STAT_TELL_RE.search(draft):
            return "tilde-parenthetical stat formula '~X (~Y/day)'"
        if is_quoted_block and re.search(r"`[^`\n]{1,40}`", draft):
            return "markdown inline code backticks inside a chat message"
        if cls.AI_BROCHURE_OR_SEMICOLON_RE.search(draft):
            return "semicolon clause join or AI corporate phrase ('Stability is solid' / 'zero backlog')"
        return None

    VAGUE_MANUAL_ACTION_RE = re.compile(
        r"(?:"
        r"(?:\u0443\u043b\u0435\u0442\u0435\u043b\w*|\u043e\u0442\u043f\u0440\u0430\u0432\u0438\u043b\w*|"
        r"\u0437\u0430\u043a\u0438\u043d\u0443\u043b\w*|\u043f\u0440\u043e\u0433\u043d\u0430\u043b\w*|"
        r"\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u043b\w*|\u043f\u0440\u043e\u0442\u0435\u0441\u0442\u0438\u0440\u043e\u0432\u0430\u043b\w*|"
        r"\u0442\u0435\u0441\u0442\u043e\u0432\w+\s+\S+)\s+(?:[^\n.!?]{0,55}\s+)?\b\u0432\u0440\u0443\u0447\u043d\u0443\u044e\b|"
        r"\b\u0432\u0440\u0443\u0447\u043d\u0443\u044e\s+(?:\u0443\u043b\u0435\u0442\u0435\u043b\w*|\u043e\u0442\u043f\u0440\u0430\u0432\u0438\u043b\w*|"
        r"\u0437\u0430\u043a\u0438\u043d\u0443\u043b\w*|\u043f\u0440\u043e\u0433\u043d\u0430\u043b\w*|\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u043b\w*)|"
        r"\b(?:sent|pushed|triggered|tested|inserted)\s+(?:[^\n.!?]{0,45}\s+)?\bmanually\b"
        r")",
        re.IGNORECASE,
    )
    CONCRETE_MECHANISM_OR_ORIGIN_RE = re.compile(
        r"\b(?:curl|wget|httpie|sql|psql|mongosh|ssh|cli|ui|"
        r"\u0445\u043e\u0441\u0442\w*|host|\u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\w*|container|"
        r"\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*|browser|\u0442\u0435\u0440\u043c\u0438\u043d\u0430\u043b\w*|terminal|"
        r"\u0441\u043a\u0440\u0438\u043f\u0442\w*|script)\b",
        re.IGNORECASE,
    )
    CLAIM_SUCCESS_RE = re.compile(
        r"(?:\b200\s+(?:ok|success)\b|\bHTTP\s+200\b|\b\u0440\u0435\u0430\u043b\u044c\u043d\u043e\s+\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442\b|"
        r"\b\u0443\u043b\u0435\u0442\u0435\u043b\b|\b\u0441\u0440\u0430\u0431\u043e\u0442\u0430\u043b\w*\b|\bworks\s+fine\b)",
        re.IGNORECASE,
    )
    CLAIM_PORT_OR_FW_CLOSED_RE = re.compile(
        r"(?:\b(?:\u043f\u043e\u0440\u0442|port)\b[^\n.!?]{0,50}\b(?:\u0437\u0430\u043a\u0440\u044b\u0442\w*|closed)\b|"
        r"\b(?:\u043e\u0442\u043a\u0440\u044b\u0442\u044c|\u0440\u0430\u0437\u0440\u0435\u0448\u0438\u0442\u044c|open|allow)\b[^\n.!?]{0,60}"
        r"\b(?:\u0444\u0430\u0435\u0440\u0432\u043e\u043b\w*|firewall|iptables)\b)",
        re.IGNORECASE,
    )
    TOPOLOGY_CONTRAST_RE = re.compile(
        r"(?:\b(?:\u0441|\u043d\u0430|\u043d\u0430\u043f\u0440\u044f\u043c\u0443\u044e\s+\u0441)\s+\u0445\u043e\u0441\u0442\w*|"
        r"\b(?:\u0438\u0437\u043d\u0443\u0442\u0440\u0438|\u0438\u0437|\u0432\u043d\u0435)\s+\u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\w*|"
        r"\b\u0432\u043c\u0435\u0441\u0442\u043e\s+(?:\u043f\u043e\u0440\u0442\u0430\s+)?:?\d+|"
        r"\bfrom\s+(?:the\s+)?host\b|\b(?:from\s+)?(?:inside|outside)\s+(?:the\s+)?container\b|"
        r"\binstead\s+of\s+(?:port\s+)?:?\d+)",
        re.IGNORECASE,
    )
    DENY_IDLE_WAIT_RE = re.compile(
        r"(?:\b\u043d\u0435\s+(?:\u0441\u0438\u0434\u0438\u0442\s+\u0438\s+\u043d\u0435\s+|\u043f\u0440\u043e\u0441\u0442\u043e\s+\u0442\u0430\u043a\s+\u043d\u0435\s+)?"
        r"(?:\u0436\u0434[\u0435\u0451]\u0442|\u043f\u0440\u043e\u0441\u0442\u0430\u0438\u0432\u0430\w*)\b|"
        r"\bdoes(?:\s+not|n't)\s+(?:sit\s+(?:idle\s+|around\s+)?and\s+)?(?:wait|idle)\b)",
        re.IGNORECASE,
    )
    ADMIT_IDLE_WAIT_RE = re.compile(
        r"(?:(?:\u043f\u0440\u043e\u0445\u043e\u0434\w*|\u0437\u0430\u043a\u0430\u043d\u0447\u0438\u0432\u0430\w*|\u0434\u0435\u043b\u0430\w+\s+\u043a\u0440\u0443\u0433)"
        r"(?:[^\n.!?]|\.(?=\d)){0,85}\b\u0438\s+\u0436\u0434[\u0435\u0451\u0443]\u0442\b|"
        r"\b\u043f\u043e\u0442\u043e\u043c\s+~?\d+(?:[.,]\d+)?\s*(?:\u0447|\u0447\u0430\u0441\w*)\s+"
        r"(?:\u0436\u0434[\u0435\u0451]\u0442|\u043f\u0440\u043e\u0441\u0442\u0430\u0438\u0432\u0430\w*|\u0434\u043e\b)|"
        r"(?:finish(?:es)?|complete[sd]?)(?:[^\n.!?]|\.(?=\d)){0,85}\band\s+(?:sits?\s+)?waits?\b|"
        r"\bthen\s+waits?\s+~?\d+(?:[.,]\d+)?\s*(?:h|hrs?|hours?)\b)",
        re.IGNORECASE,
    )

    @classmethod
    def verify_explanation_clarity(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = ""
        for step in turn_steps:
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
        if not last_text:
            return None

        prose = FENCED_BLOCK_RE.sub(" ", last_text)
        plain_prose = re.sub(r"[*_]+", "", prose)
        if cls.DENY_IDLE_WAIT_RE.search(plain_prose) and cls.ADMIT_IDLE_WAIT_RE.search(plain_prose):
            return (
                "SENIOR-STANDARDS SELF-CONTRADICTION GATE: Your reply claims at the top that the system "
                "'does NOT sit and wait', then admits later in the same message that queues finish their pass "
                "and sit waiting for hours until a fixed interval expires! Never defend a suboptimal hardcoded "
                "cooldown: state upfront that fixed per-item intervals leave shorter queues idle after a pass, "
                "and replace static multi-hour timers with work-conserving dynamic scheduling (oldest-checked "
                "first, paced strictly by randomized anti-ban inter-request delay + a short safety floor)."
            )

        for sentence in re.split(r"(?<=[.!?])\s+|\n+", prose):
            if cls.VAGUE_MANUAL_ACTION_RE.search(sentence):
                if not cls.CONCRETE_MECHANISM_OR_ORIGIN_RE.search(sentence):
                    return (
                        "SENIOR-STANDARDS EXPLANATION CLARITY GATE: Your reply says a test/item was sent or "
                        "run 'manually' ('\u0432\u0440\u0443\u0447\u043d\u0443\u044e') without stating HOW and "
                        "FROM WHERE. 'Manually' is ambiguous (UI? local machine? host curl? direct DB?). "
                        "Replace vague '\u0432\u0440\u0443\u0447\u043d\u0443\u044e / manually' with the exact "
                        "mechanism and vantage point (e.g., 'via a one-off curl directly from the host server "
                        "to :443, bypassing the container')."
                    )

        if cls.CLAIM_SUCCESS_RE.search(prose) and cls.CLAIM_PORT_OR_FW_CLOSED_RE.search(prose):
            if not cls.TOPOLOGY_CONTRAST_RE.search(prose):
                return (
                    "SENIOR-STANDARDS EXPLANATION CLARITY GATE: Your reply simultaneously claims an endpoint "
                    "succeeded (200 / works) AND that a port or container firewall is closed, without "
                    "explicitly contrasting WHICH vantage point worked vs WHICH path is blocked. Rewrite "
                    "clearly by naming both origins and ports explicitly (e.g., 'From the host server via "
                    "curl to :443 -> 200 OK (port :5100 is closed); from inside the Docker container -> "
                    "outbound :443 is still blocked by the container firewall and auto-delivery is not wired yet')."
                )
        return None

    READ_ONLY_OR_PLAN_OPT_IN_RE = re.compile(
        r"\b(?:explain\s+only|plan\s+only|don'?t\s+(?:change|edit|modify|deploy|touch)|ask\s+first|"
        r"what\s+options|pros\s+and\s+cons|"
        r"\u0442\u043e\u043b\u044c\u043a\u043e\s+(?:\u043e\u0431\u044a\u044f\u0441\u043d\w*|\u043f\u0440\u043e\u0432\u0435\u0440\w*|"
        r"\u043f\u0440\u043e\u0442\u0435\u0441\u0442\w*|\u043f\u043b\u0430\u043d|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\w*)|"
        r"\u043d\u0435\s+(?:\u043c\u0435\u043d\u044f\u0439|\u0442\u0440\u043e\u0433\u0430\u0439|\u043b\u0435\u0439|\u0434\u0435\u043f\u043b\u043e\u0439|\u043d\u0430\u043a\u0430\u0442\u044b\u0432\u0430\u0439)|"
        r"\u0441\u043d\u0430\u0447\u0430\u043b\u0430\s+(?:\u0441\u043f\u0440\u043e\u0441\u0438|\u043f\u043e\u043a\u0430\u0436\u0438|\u0441\u043e\u0433\u043b\u0430\u0441\u0443\u0439)|"
        r"\u043a\u0430\u043a\u0438\u0435\s+\u0432\u0430\u0440\u0438\u0430\u043d\u0442\u044b)\b",
        re.IGNORECASE,
    )
    HIGH_BLAST_APPROVAL_EXEMPT_RE = re.compile(
        r"(?:\bsudo\b|\brm\s+-rf\b|\bdrop\s+(?:table|database)\b|\bdelete\s+all\b|\bforce[- ]push\b|"
        r"\bbilling\b|\bpayment\b|\bmass\s+(?:send|email|apply)\b|"
        r"\b\u0443\u0434\u0430\u043b(?:\u0438\u0442\u044c|\u0435\u043d\u0438\u0435)\s+(?:\u0432\u0441\u0435|\u0431\u0430\u0437|\u0434\u0430\u043d\u043d)|"
        r"\b\u043f\u043e\u0442\u0435\u0440\w+\s+\u0434\u0430\u043d\u043d\u044b\u0445\b|"
        r"\b\u043b\u0438\u0442\u044c\s+[^\n.!?]{0,45}\s+\u0432\s+\u043f\u0440\u043e\u0434\b|"
        r"\b\u0440\u0430\u0441\u0441\u044b\u043b\u043a\w*\b|\b\u0441\u043e\u0441\u0435\u0434\u043d\w+\s+\u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440)",
        re.IGNORECASE,
    )
    PERMISSION_BEG_TAIL_RE = re.compile(
        r"(?:"
        r"\u0435\u0441\u043b\u0438\s+(?:\u0434\u0430[\u0435\u0451]\u0448\u044c|\u0434\u0430\u0448\u044c)\s+(?:\u0434\u043e\u0431\u0440\u043e|\u043e\u0442\u043c\u0430\u0448\u043a\u0443)|"
        r"(?:\u043f\u0440\u0438\u043a\u0440\u0443\u0447\w*|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\w*|\u0432\u043a\u043b\u044e\u0447\w*|\u0432\u043d\u0435\u0434\u0440\w*|\u0443\u0441\u043a\u043e\u0440\w*)"
        r"[\s\S]{0,180}?\b(?:\u0434\u0435\u043b\u0430\u0442\u044c|\u043f\u0440\u0438\u043a\u0440\u0443\u0447\u0438\u0432\u0430\u0442\u044c|\u043f\u0440\u0438\u043a\u0440\u0443\u0442\u0438\u0442\u044c|"
        r"\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u0442\u044c|\u0432\u043a\u043b\u044e\u0447\u0430\u0442\u044c|\u0432\u043d\u0435\u0434\u0440\u044f\u0442\u044c)\s*\?\s*$|"
        r"\bif\s+you\s+(?:give\s+(?:the\s+)?(?:green\s+light|go-ahead)|say\s+the\s+word)\b[\s\S]{0,160}?\?\s*$|"
        r"\b(?:want\s+me\s+to|should\s+i|shall\s+i)\s+(?:go\s+ahead\s+and\s+)?(?:wire|hook\s+up|enable|implement|switch)"
        r"\s+(?:it|this|the\s+pool|them)\b[^\n]*\?\s*$"
        r")",
        re.IGNORECASE,
    )
    UNIMPLEMENTED_POOL_TEASER_RE = re.compile(
        r"(?:"
        r"\b\u0435\u0441\u043b\u0438\s+(?:\u043f\u0440\u0438\u043a\u0440\u0443\u0442(?:\u0438\u043c|\u0438\u0442\u044c)|"
        r"\u043f\u043e\u0434\u043a\u043b\u044e\u0447(?:\u0438\u043c|\u0438\u0442\u044c)|"
        r"\u0432\u043a\u043b\u044e\u0447(?:\u0438\u043c|\u0438\u0442\u044c)|"
        r"\u0434\u043e\u0431\u0430\u0432(?:\u0438\u043c|\u0438\u0442\u044c))\s+"
        r"(?:\u043f\u0443\u043b|\u043f\u0440\u043e\u043a\u0441\u0438|socks\d*|\u043c\u0443\u043b\u044c\u0442\u0438|"
        r"\u0431\u0430\u0442\u0447\w*|\u0438\u043d\u0434\u0435\u043a\u0441\w*|\u043a[\u044d\u0435]\u0448\w*|"
        r"\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\w*|\u0432\u043e\u0440\u043a\u0435\u0440\w*)[^\n.!?]{0,90}"
        r"(?:\u0441\u043e\u0436\u043c[\u0435\u0451]\u0442\u0441\u044f|\u0443\u0441\u043a\u043e\u0440\w+|\u0443\u043f\u0430\u0434[\u0435\u0451]\u0442|\u0441\u043d\u0438\u0437\u0438\u0442\u0441\u044f)\s+\u0434\u043e\b|"
        r"\bif\s+we\s+(?:wire|add|enable|hook\s+up|introduce)\s+(?:a\s+|an\s+|the\s+)?"
        r"(?:(?:socks\d*|proxy|multi[- ]?exit|worker|connection|thread)\s+pool|batch(?:ing)?|index(?:es|ing)?|"
        r"cach(?:e|ing)|parallel\w*|concurrency)\b[^\n.!?]{0,90}\b(?:drops?|shrinks?|cuts?|falls?)\s+to\b"
        r")",
        re.IGNORECASE,
    )

    @classmethod
    def verify_no_permission_stalling(cls, turn_steps: list[dict[str, Any]], raw_user_input: str) -> str | None:
        from root_cause_policy import ARCHITECTURE_BUILD_RE, FIRST_PASS_BUG_RE, RootCausePolicy

        if not raw_user_input or cls.READ_ONLY_OR_PLAN_OPT_IN_RE.search(raw_user_input):
            return None

        is_challenge = RootCausePolicy.is_bottleneck_challenge_prompt(raw_user_input)
        is_action_turn = (
            is_challenge
            or RootCausePolicy.is_scheduler_pacing_prompt(raw_user_input)
            or RootCausePolicy.is_recurring_failure_prompt(raw_user_input)
            or bool(FIRST_PASS_BUG_RE.search(raw_user_input))
            or bool(ARCHITECTURE_BUILD_RE.search(raw_user_input))
        )
        if not is_action_turn:
            return None
        last_text = cls._last_planner_text(turn_steps)
        if not last_text:
            return None

        prose = re.sub(r"[*_]+", "", FENCED_BLOCK_RE.sub(" ", last_text)).strip()
        tail = prose[-650:]
        if cls.HIGH_BLAST_APPROVAL_EXEMPT_RE.search(tail):
            return None

        if cls.PERMISSION_BEG_TAIL_RE.search(tail):
            return (
                "SENIOR-STANDARDS NO-STALLING EXECUTION GATE: The user already demanded the fix/optimization "
                "(or challenged an unutilized resource/bottleneck), and you stopped to ask permission "
                "('\u0414\u0435\u043b\u0430\u0442\u044c?' / 'Should I wire it?'). Never waste a turn begging "
                "permission for safe, reversible internal upgrades (such as multi-exit SOCKS5/proxy pooling, "
                "concurrency, or proven sibling-service patterns): implement it, verify it live, and report "
                "the completed result now!"
            )

        if cls.UNIMPLEMENTED_POOL_TEASER_RE.search(prose):
            return (
                "SENIOR-STANDARDS BOTTLENECK ELIMINATION GATE: Your reply leaves a single-IP/single-worker "
                "bottleneck in place while teasing in prose ('if we wire the SOCKS5/proxy pool it shrinks to...') "
                "instead of wiring the available multi-exit pool! When multi-exit capacity already exists on the "
                "tunnel/host and minimum safe cycle time is wanted, wire and verify the pool on Pass 1."
            )
        return None

    IMMEDIATE_USER_ACTION_RE = re.compile(
        r"(?:\b\u043d\u0443\u0436(?:\u0435\u043d|\u043d\u043e|\u043d\u0430)\s+(?:\u043e\u0434\u0438\u043d\s+)?\u0442\u0432\u043e[\u0439\u0435\u0451\u044f]\s+"
        r"(?:\u043a\u043b\u0438\u043a|\u0434\u0435\u0439\u0441\u0442\u0432\u0438\u0435|\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\u0438\u0435|\u0432\u0445\u043e\u0434|\u043f\u0430\u0440\u043e\u043b\u044c|\u0442\u043e\u043a\u0435\u043d)\b|"
        r"\b\u043d\u0430\u0436\u043c\u0438(?:\u0442\u0435)?\s+(?:\u043a\u043d\u043e\u043f\u043a\u0443\s+)?[*_`\"'\u00ab\[]+[A-Za-z\u0410-\u042f\u0430-\u044f\u0401\u04510-9]|"
        r"\b(?:\u0440\u0435\u0448\u0438|\u043f\u0440\u043e\u0439\u0434\u0438)(?:\u0442\u0435)?\s+\u043a\u0430\u043f\u0447\w*\b|"
        r"\b\u0432\u0432\u0435\u0434\u0438(?:\u0442\u0435)?\s+(?:\u0441\u0432\u043e\u0439\s+)?(?:\u043f\u0430\u0440\u043e\u043b\u044c|\u043a\u043e\u0434|\u0442\u043e\u043a\u0435\u043d)\b|"
        r"\b\u0432\u043e\u0439\u0434\u0438(?:\u0442\u0435)?\s+\u0432\s+(?:\u0441\u0432\u043e\u0439\s+)?\u0430\u043a\u043a\u0430\u0443\u043d\u0442\b|"
        r"\bneed(?:s)?\s+your\s+(?:click|approval|confirmation|action|login|sign[- ]?in|password|token)\b|"
        r"\bplease\s+(?:click|approve|solve\s+the\s+captcha|sign\s+in|log\s+in|enter\s+(?:the|your)\s+(?:code|password|token))\b)",
        re.IGNORECASE,
    )
    DEFERRED_USER_ACTION_RE = re.compile(
        r"\b(?:later|\u043f\u043e\u0437\u0436\u0435|\u043f\u043e\u0442\u043e\u043c|\u043a\u043e\u0433\u0434\u0430\s+\u0434\u043e\u0439\u0434[\u0435\u0451]\u043c)\b",
        re.IGNORECASE,
    )

    @classmethod
    def _has_immediate_user_action(cls, text: str) -> bool:
        return any(
            cls.IMMEDIATE_USER_ACTION_RE.search(seg) and not cls.DEFERRED_USER_ACTION_RE.search(seg)
            for seg in re.split(r"[\n.!?]+", text)
        )

    @classmethod
    def verify_pending_user_action_visible(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        planners = [
            (idx, str(s.get("content") or "").strip())
            for idx, s in enumerate(turn_steps)
            if s.get("type") == "PLANNER_RESPONSE"
        ]
        if len(planners) < 2:
            return None
        req_idx, req_text = -1, ""
        for idx, text in planners[:-1]:
            if text and cls._has_immediate_user_action(text):
                req_idx, req_text = idx, text
        if req_idx < 0:
            return None
        for step in turn_steps[req_idx + 1 :]:
            sys_c = str(step.get("content") or "")
            if step.get("type") == "SYSTEM_MESSAGE" and "finished with result:" in sys_c and "Command exited with code 0" in sys_c:
                return None
        final_text = planners[-1][1]
        shrunk = len(req_text) >= 200 and len(final_text) < 170 and len(final_text) * 2 < len(req_text)
        if not cls._has_immediate_user_action(final_text) or shrunk:
            return (
                "SENIOR-STANDARDS USER-ACTION VISIBILITY GATE: Earlier in this turn you asked the user to perform an "
                "action, and subsequent tool calls or background wakeups collapsed those instructions inside "
                "Antigravity's hidden 'Worked for' drawer! Repeat the complete, exact instructions for what the user "
                "needs to do right here in your final visible message so nothing stays hidden behind an expand button."
            )
        return None

    @staticmethod
    def check_no_flattery(text: str) -> str | None:
        head = QUOTED_SPAN_RE.sub(" ", text[:160]).lower()
        for phrase in SYCOPHANTIC_OPENERS:
            if phrase in head:
                return (
                    "ZERO-FLATTERY GATE: Remove sycophantic praise/filler from your opening sentence "
                    "and state the concrete action or finding directly."
                )
        return None

    @staticmethod
    def _read_turn_steps(path: str) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                if size > MAX_TAIL_BYTES:
                    fh.seek(size - MAX_TAIL_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []

        parsed: list[dict[str, Any]] = []
        last_user_idx = -1
        for raw in lines:
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            parsed.append(obj)
            if is_user_turn_boundary(obj):
                last_user_idx = len(parsed) - 1

        return parsed[last_user_idx + 1 :] if last_user_idx >= 0 else parsed

    NON_TASK_SYSTEM_NOTICES = (
        "[CHROME_SIDE_PANEL_CONTEXT]", "[SENIOR_STANDARDS_", "[CARD:", "injected by a PreInvocation hook", "AUTO-SLASH [",
        "Stop hook blocked termination:",
        "Pre-tool hook",
        "Plan mode is off:",
        "Plan mode is on:",
        "[Notice] All your subagents and background tasks have been stopped",
        "BROWSER_HOST_FACTS",
    )

    @classmethod
    def _woke_from_background_task_silently(cls, turn_steps: list[dict[str, Any]]) -> bool:
        last_wakeup_idx = -1
        saw_prior_planner = False
        for idx, step in enumerate(turn_steps):
            stype = step.get("type")
            if stype == "PLANNER_RESPONSE" and step.get("tool_calls"):
                saw_prior_planner = True
            elif stype == "SYSTEM_MESSAGE" and saw_prior_planner:
                content = str(step.get("content") or "")
                if not any(marker in content for marker in cls.NON_TASK_SYSTEM_NOTICES):
                    last_wakeup_idx = idx
        if last_wakeup_idx < 0:
            return False
        post_wakeup_planners = [
            s for s in turn_steps[last_wakeup_idx + 1 :]
            if s.get("type") == "PLANNER_RESPONSE" and s.get("tool_calls")
        ]
        return len(post_wakeup_planners) == 1 and not str(post_wakeup_planners[0].get("content") or "").strip()
