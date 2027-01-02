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

from models import EM_DASH_CHAR, GateVerdict, is_background_worker_agent
from step_and_homoglyph_policy import StepAndHomoglyphPolicy
from turn_diff_tracker import is_safe_regular_file, read_current_turn_steps

QUOTED_SPAN_RE = re.compile(r"(`[^`\n]*`|\"[^\"\n]*\"|(?<!\w)'[^'\n]*'(?!\w)|\u00ab[^\u00bb\n]*\u00bb)")

SYCOPHANTIC_OPENERS = (
    "\u043e\u0442\u043b\u0438\u0447\u043d\u0430\u044f \u0438\u0434\u0435\u044f", "\u043f\u0440\u0430\u0432\u0438\u043b\u044c\u043d\u0430\u044f \u0438\u0434\u0435\u044f", "\u043e\u0442\u043b\u0438\u0447\u043d\u0430\u044f \u043c\u044b\u0441\u043b\u044c", "\u043f\u0440\u0430\u0432\u0438\u043b\u044c\u043d\u0430\u044f \u043c\u044b\u0441\u043b\u044c",
    "\u0445\u043e\u0440\u043e\u0448\u0438\u0439 \u0432\u043e\u043f\u0440\u043e\u0441", "\u043e\u0442\u043b\u0438\u0447\u043d\u044b\u0439 \u0432\u043e\u043f\u0440\u043e\u0441", "\u0442\u044b \u0430\u0431\u0441\u043e\u043b\u044e\u0442\u043d\u043e \u043f\u0440\u0430\u0432", "\u0432\u044b \u0430\u0431\u0441\u043e\u043b\u044e\u0442\u043d\u043e \u043f\u0440\u0430\u0432\u044b",
    "\u0442\u044b \u043f\u0440\u0430\u0432,", "\u0442\u044b \u043f\u0440\u0430\u0432.", "\u0442\u044b \u043f\u0440\u0430\u0432 -", "\u0432\u044b \u043f\u0440\u0430\u0432\u044b,",
    "\u043f\u0440\u0435\u0442\u0435\u043d\u0437\u0438\u044f \u043f\u043e \u0434\u0435\u043b\u0443", "\u0441\u043f\u0440\u0430\u0432\u0435\u0434\u043b\u0438\u0432\u043e\u0435 \u0437\u0430\u043c\u0435\u0447\u0430\u043d\u0438\u0435",
    "great idea", "excellent point", "good question", "good catch", "fair point",
    "you're absolutely right", "you are absolutely right", "you're right,", "you're right.", "you are right,", "you are right.",
)

FENCED_BLOCK_RE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\n([\s\S]*?)```")
INLINE_QUOTE_SPAN_RE = re.compile(
    r"(`[^`\n]{2,}`|\"[^\"\n]*\"|(?<!\w)'[^'\n]*'(?!\w)|\u00ab[^\u00bb\n]*\u00bb)"
)
INLINE_PROGRESS_HEADER_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:>{0,2}[ \t]*)?(?:(?:[-*+\u2022]|\d+[.)])[ \t]+)?(?:#{1,6}[ \t]+)?(?:[*_]{1,3}[ \t]*)?(?:"
    r"\u041f\u0440\u043e\u0433\u0440\u0435\u0441\u0441|Progress|\u0428\u0430\u0433\u0438|Steps|\u05d4\u05ea\u05e7\u05d3\u05de\u05d5\u05ea"
    r")(?:[ \t]*[*_]{1,3})?(?:"
    r"[ \t]*:[ \t]*(?:[*_]{1,3}[ \t]*)?\(?\d+[ \t]*(?:/|\b(?:\u0438\u0437|of)\b)[ \t]*\d+\)?|"
    r"[ \t]+(?:[*_]{1,3}[ \t]*)?\(?\d+[ \t]*/[ \t]*\d+\)?(?:[ \t]*\([^)\n]{1,60}\))?[ \t*_]*(?=$|\n)"
    r")",
    re.IGNORECASE,
)
INLINE_GLYPH_STEP_LINE_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:>{0,2}[ \t]*)?(?:(?:[-*+\u2022]|\d+[.)])[ \t]+)?(?:[*_]{1,3}[ \t]*)?"
    r"(?:`([✓✔☑✅▶►▷⏳🔄○◯◻☐⬜])\ufe0f?`(?![ \t]*[:\-\u2013=])|([✓✔☑✅▶►▷⏳🔄○◯◻☐⬜])\ufe0f?)"
    r"(?:[ \t]*[*_]{1,3})?[ \t]+\S",
)
DONE_STEP_GLYPHS = frozenset({"✓", "✔", "☑", "✅"})
ACTIVE_STEP_GLYPHS = frozenset({"▶", "►", "▷", "⏳", "🔄"})
PENDING_STEP_GLYPHS = frozenset({"○", "◯", "◻", "☐", "⬜"})
NATIVE_STEPS_ONLY_REASON = (
    "SENIOR-STANDARDS NATIVE STEPS ONLY GATE: Never paste inline Markdown progress checklists "
    "('\u041f\u0440\u043e\u0433\u0440\u0435\u0441\u0441: K/N' / 'Progress: K/N' or '- \u2713 / \u25b6 / \u25cb' step "
    "lists) in chat prose! Display task progress EXCLUSIVELY via the native `update_steps` and `update_focus` tools "
    "(Antigravity's built-in expandable steps card), and keep chat text strictly to concise plain-language status or findings."
)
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
    r"(?:--restart(?:-[a-z0-9_-]+|\b)|\b(?:killall|pkill)\b|"
    r"(?:^|[;&|]\s*|\bsudo\s+)(?:reboot|shutdown)\b|"
    r"\bosascript\b[^\n]*\bquit\b|"
    r"\b(?:brew\s+services|systemctl|service)\s+(?:restart|stop)\b|"
    r"\bdocker(?:\s+compose|-compose)\s+(?:down|restart)\b|"
    r"\blaunchctl\s+(?:load|bootstrap|bootout|unload|kickstart)\b|"
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b)",
    re.IGNORECASE | re.MULTILINE,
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
        if not is_safe_regular_file(expanded):
            return GateVerdict(True)

        turn_steps = read_current_turn_steps(expanded)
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
            if (
                not is_background_worker_agent(str(payload.get("lastUserInput") or ""), expanded)
                and cls._count_prior_inline_progress_denials(turn_steps, latest) < 2
            ):
                inline_prog_err = cls.check_no_inline_progress_checklist(latest_text)
                if inline_prog_err:
                    return GateVerdict(False, inline_prog_err)
            from progress_visibility_policy import ProgressVisibilityPolicy

            return ProgressVisibilityPolicy.evaluate_pre_tool(
                payload, turn_steps, planner_steps, expanded
            )

        if is_background_worker_agent(str(payload.get("lastUserInput") or ""), expanded):
            return GateVerdict(True)

        if len(planner_steps) == 1:
            return GateVerdict(
                False,
                "DIALOGUE GATE: Never start running tools in silence! Include 1-2 short, plain "
                "sentences (zero praise/flattery) stating what you are checking or doing IN THE SAME "
                "RESPONSE alongside your tool calls (never emit a text-only preamble without tools).",
            )

        from progress_visibility_policy import ProgressVisibilityPolicy

        return ProgressVisibilityPolicy.evaluate_pre_tool(
            payload, turn_steps, planner_steps, expanded
        )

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
        head = cleaned.split("\n\n", 1)[0][:600] if cleaned.strip() else ""
        sample = head if len(head.strip()) >= 8 else cleaned[:800]
        latin_count = len(re.findall(r"[A-Za-z]", sample))
        best_name = ""
        best_pat: re.Pattern[str] | None = None
        best_count = 0
        for script_name, pat in cls.SCRIPT_FAMILIES:
            count = len(pat.findall(sample))
            if count > best_count:
                best_count = count
                best_name = script_name
                best_pat = pat
        min_needed = max(2, int(latin_count * 0.25)) if latin_count > 16 else 2
        if best_count >= min_needed and best_pat is not None:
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
        topo_verdict = StepAndHomoglyphPolicy.evaluate_update_steps_topology(steps)
        if not topo_verdict.allowed:
            return topo_verdict
        if any(EM_DASH_CHAR in t for t in titles):
            cleaned = [
                {**s, "title": str(s.get("title") or "").replace(EM_DASH_CHAR, "-")} if isinstance(s, dict) else s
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
    def verify_no_inline_progress_checklist(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        return cls.check_no_inline_progress_checklist(cls._last_planner_text(turn_steps))

    @staticmethod
    def _count_prior_inline_progress_denials(
        turn_steps: list[dict[str, Any]], latest_planner: dict[str, Any]
    ) -> int:
        denials = 0
        for idx, step in enumerate(turn_steps):
            if step is latest_planner or step.get("type") != "PLANNER_RESPONSE" or not step.get("tool_calls"):
                continue
            probe = idx + 1
            while probe < len(turn_steps) and turn_steps[probe].get("type") in ("GENERIC", "SYSTEM_MESSAGE", "CHECKPOINT"):
                g_step = turn_steps[probe]
                if g_step.get("type") == "GENERIC" and "NATIVE STEPS ONLY GATE" in (
                    f"{g_step.get('error') or ''}\n{str(g_step.get('content') or '')[:400]}"
                ):
                    denials += 1
                    break
                probe += 1
        return denials

    @classmethod
    def verify_last_response_no_flattery(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = cls._last_planner_text(turn_steps)
        if not last_text:
            return None
        flat_err = cls.check_no_flattery(last_text)
        if flat_err:
            return flat_err
        inline_prog_err = cls.check_no_inline_progress_checklist(last_text)
        if inline_prog_err:
            return inline_prog_err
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

    @classmethod
    def verify_human_message_drafts(cls, turn_steps: list[dict[str, Any]], raw_user_input: str) -> str | None:
        from human_voice_policy import HumanVoicePolicy

        return HumanVoicePolicy.verify_human_message_drafts(cls._last_planner_text(turn_steps), raw_user_input)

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
        r"\b(?:curl|wget|httpie|sql|psql|mongosh|ssh|cli|ui|api|docker|"
        r"\u0445\u043e\u0441\u0442\w*|host|\u0441\u0435\u0440\u0432\u0435\u0440\w*|server|"
        r"\u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\w*|container|"
        r"\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*|browser|\u0442\u0435\u0440\u043c\u0438\u043d\u0430\u043b\w*|terminal|"
        r"\u0441\u043a\u0440\u0438\u043f\u0442\w*|script|\u043b\u043e\u043a\u0430\u043b\u044c\u043d\w*|local)\b",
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

    LEAD_EVIDENCE_SPLIT_RE = re.compile(
        r"\n(?:\s*\n|\s*(?:#{1,6}\s+|\d+[.)]\s+|[-*+]\s+))",
        re.MULTILINE,
    )
    STRUCTURED_EVIDENCE_LINE_RE = re.compile(
        r"^\s*(?:#{1,6}\s+\S|\d+[.)]\s+\S|[-*+]\s+\S|\|\s*\S)",
        re.MULTILINE,
    )
    PREMATURE_ALL_OK_VERDICT_RE = re.compile(
        r"(?:"
        r"\b\u0432\u0441[\u0435\u0451]\s+(?:[\u0430-\u044f\u0451-]+\s+){0,2}"
        r"(?:\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0438\u0434[\u0435\u0451]\u0442|\u043a\u0440\u0443\u0442\u0438\u0442\u0441\u044f|\u0444\u0443\u043d\u043a\u0446\u0438\u043e\u043d\u0438\u0440\u0443\u0435\u0442)\s+"
        r"(?:\u0438\u0434\u0435\u0430\u043b\u044c\u043d\u043e|\u043e\u0442\u043b\u0438\u0447\u043d\u043e|\u0448\u0442\u0430\u0442\u043d\u043e|\u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e|"
        r"\u043a\u0430\u043a\s+\u043d\u0430\u0434\u043e|\u043a\u0430\u043a\u0447\u0430\u0441\u044b|\u043a\u0430\u043a\s+\u0447\u0430\u0441\u044b|\u0431\u0435\u0437\s+\u043e\u0448\u0438\u0431\u043e\u043a|\u0447\u0438\u0441\u0442\u043e|\u043e\u043a\u0435\u0439|\u043e\u043a)\b|"
        r"\b\u0432\u0441[\u0435\u0451]\s+(?:\u0438\u0434\u0435\u0430\u043b\u044c\u043d\u043e|\u043e\u0442\u043b\u0438\u0447\u043d\u043e|\u043e\u043a\u0435\u0439|\u043e\u043a|"
        r"\u0432\s+(?:\u043f\u043e\u043b\u043d\u043e\u043c\s+)?\u043f\u043e\u0440\u044f\u0434\u043a\u0435|\u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e|\u0437\u0435\u043b[\u0435\u0451]\u043d\u043e\u0435)\b|"
        r"\b(?:\u043c\u043e\u0436\u0435\u0448\u044c|\u043c\u043e\u0436\u043d\u043e)\s+(?:\u0441\u043f\u043e\u043a\u043e\u0439\u043d\u043e\s+|\u0441\u043c\u0435\u043b\u043e\s+)?"
        r"(?:\u043e\u0442\u0447\u0438\u0442\u044b\u0432\u0430\u0442\u044c\u0441\u044f|\u0441\u0434\u0430\u0432\u0430\u0442\u044c|\u0440\u0435\u043b\u0438\u0437\u0438\u0442\u044c|\u0432\u044b\u043a\u0430\u0442\u044b\u0432\u0430\u0442\u044c)\b|"
        r"\b\u043f\u043e\u043b\u043d\u043e\u0441\u0442\u044c\u044e\s+(?:\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e|\u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e|\u0438\u0441\u043f\u0440\u0430\u0432\u043d\u043e|\u0433\u043e\u0442\u043e\u0432\u043e\s+\u043a\s+\u0440\u0435\u043b\u0438\u0437\u0443)\b|"
        r"\beverything\s+(?:is\s+)?(?:working|running|operating|functioning)\s+"
        r"(?:perfectly|cleanly|smoothly|properly|fine|great|normally|as\s+expected)\b|"
        r"\b(?:everything\s+is|all\s+is)\s+(?:good|ok|okay|green|healthy|in\s+order|working)\b|"
        r"\b(?:you\s+can|safe\s+to|ready\s+to|good\s+to)\s+(?:safely\s+|confidently\s+)?"
        r"(?:sign\s+off|report|ship|release|hand\s+off|go\s+live)\b"
        r")",
        re.IGNORECASE,
    )
    LEAD_NEGATION_OR_CAVEAT_RE = re.compile(
        r"\b(?:\u043d\u0435|\u043d\u0435\u0442|\u043f\u043e\u043a\u0430|\u0440\u0430\u043d\u043e|\u043d\u043e|\u043e\u0434\u043d\u0430\u043a\u043e|\u043a\u0440\u043e\u043c\u0435|"
        r"\u043e\u0448\u0438\u0431\u043a\w*|\u043f\u0440\u043e\u0431\u043b\u0435\u043c\w*|\u0441\u0431\u043e[\u0439\u0438]|\u0443\u043f\u0430\u043b\w*|\u0441\u043b\u043e\u043c\u0430\u043b\w*|"
        r"not|isn't|aren't|but|however|except|unless|error\w*|issue\w*|fail\w*|broken)\b",
        re.IGNORECASE,
    )

    @classmethod
    def verify_evidence_before_verdict(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = cls._last_planner_text(turn_steps)
        if not last_text or len(last_text) < 220:
            return None
        prose = FENCED_BLOCK_RE.sub("\n```\n", last_text).strip()
        if re.match(r"^\s*(?:#{1,6}\s+|\d+[.)]\s+|[-*+]\s+)", prose):
            return None
        parts = cls.LEAD_EVIDENCE_SPLIT_RE.split(prose, maxsplit=1)
        if len(parts) < 2:
            return None
        opening_lead = re.sub(r"[*_]+", "", QUOTED_SPAN_RE.sub(" ", parts[0])).strip()
        following = parts[1].strip()
        if len(opening_lead) > 420 or len(following) < 140:
            return None
        if len(cls.STRUCTURED_EVIDENCE_LINE_RE.findall(following)) < 2 and following.count("\n\n") < 1:
            return None
        if cls.LEAD_NEGATION_OR_CAVEAT_RE.search(opening_lead):
            return None
        if cls.PREMATURE_ALL_OK_VERDICT_RE.search(opening_lead):
            return (
                "SENIOR-STANDARDS EVIDENCE-BEFORE-VERDICT GATE: Your opening paragraph declares an overall "
                "'everything works / all good / ready to report' conclusion BEFORE presenting the supporting "
                "evidence sections below it! Top-line verdicts invert inductive proof order (1 -> 2 -> 3) and "
                "bias autoregressive verification. Rewrite your final reply so concrete verified findings, "
                "metrics, and component-by-component evidence come FIRST, and place the overall 'everything "
                "works / all good / ready' conclusion strictly as the FINAL closing line at the very bottom."
            )
        return None

    @staticmethod
    def check_no_inline_progress_checklist(text: str) -> str | None:
        if not text:
            return None
        stripped = FENCED_BLOCK_RE.sub(" ", text)
        unquoted = INLINE_QUOTE_SPAN_RE.sub(" ", stripped)
        if INLINE_PROGRESS_HEADER_RE.search(unquoted):
            return NATIVE_STEPS_ONLY_REASON
        glyphs = [(g1 or g2) for g1, g2 in INLINE_GLYPH_STEP_LINE_RE.findall(unquoted)]
        if len(glyphs) >= 2:
            has_active = any(g in ACTIVE_STEP_GLYPHS for g in glyphs)
            has_mixed_done_pending = any(g in DONE_STEP_GLYPHS for g in glyphs) and any(
                g in PENDING_STEP_GLYPHS for g in glyphs
            )
            if has_active or has_mixed_done_pending:
                return NATIVE_STEPS_ONLY_REASON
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
