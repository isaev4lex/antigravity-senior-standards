"""Universal multi-constraint compilation, workspace/skill memory grounding, and autonomous wave continuation."""
from __future__ import annotations

import json
import os
import re
from typing import Any

from models import is_user_turn_boundary, unwrap_transcript_args

CAMPAIGN_GATE_MARKER = "SENIOR-STANDARDS EXHAUSTIVE EXECUTION CONTINUATION GATE"
MAX_EXHAUSTIVE_WAVES_PER_TURN = 18
EXHAUSTIVE_CONTEXT_TOKEN_CEILING = 190000
MIN_ACTIONS_BEFORE_EXHAUSTION_CLAIM = 14
MAX_SESSION_SCAN_BYTES = 32 * 1024 * 1024

CHROME_PASSIVE_ONLY = frozenset({"chrome_detach", "chrome_status"})
SOURCE_CODE_EXTS = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".c", ".cpp"})

META_QUOTED_PROMPT_RE = re.compile(
    r"(?:"
    r"\b(?:i\s+will|i'?m\s+going\s+to|ready\s+for\s+me\s+to)\s+(?:send|paste|post)\s+"
    r"(?:this|that)\s+(?:message|prompt)\b|"
    r"\b(?:\u044d\u0442\u043e\s+\u0441\u043e\u043e\u0431\u0449\u0435\u043d\u0438\u0435\s+\u044f\s+\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044e|"
    r"\u043a\u0430\u043a\s+\u0441\u043a\u0430\u0436\u0435\u0448\u044c\s*[-:]?\s*\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044e\s+\u0441\u043e\u043e\u0431\u0449\u0435\u043d\u0438\u0435|"
    r"\u0436\u0434\u0443\s+\u043e\u0442\u0435\u0431\u044f\s+\u0437\u0435\u043b[\u0435\u0451]\u043d\u043e\u0433\u043e\s+\u0441\u0432\u0435\u0442\u0430|"
    r"\u0436\u0434\u0443\s+\u043e\u0442\s+\u0442\u0435\u0431\u044f\s+\u0437\u0435\u043b[\u0435\u0451]\u043d\u043e\u0433\u043e\s+\u0441\u0432\u0435\u0442\u0430)\b"
    r")",
    re.IGNORECASE,
)

PAUSE_OR_READONLY_PROMPT_RE = re.compile(
    r"^[\s.!?]*(?:stop|pause|wait|hold\s+on|only\s+explain|just\s+answer|"
    r"\u0442\u0430\u043a\.?\s*\u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c|\u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c|\u0441\u0442\u043e\u043f|"
    r"\u043f\u043e\u0434\u043e\u0436\u0434\u0438|\u0442\u043e\u043b\u044c\u043a\u043e\s+\u043e\u0442\u0432\u0435\u0442\u044c|\u0442\u043e\u043b\u044c\u043a\u043e\s+\u043e\u0431\u044a\u044f\u0441\u043d\u0438)\b",
    re.IGNORECASE,
)

READONLY_PREFIX_RE = re.compile(
    r"^[\s.!?]*(?:only\s+(?:explain|answer|describe)|just\s+(?:answer|explain)|"
    r"\u0442\u043e\u043b\u044c\u043a\u043e\s+(?:\u043e\u0442\u0432\u0435\u0442\u044c|\u043e\u0431\u044a\u044f\u0441\u043d\u0438|\u0440\u0430\u0441\u0441\u043a\u0430\u0436\u0438))\b",
    re.IGNORECASE,
)
LEADING_PAUSE_STRIP_RE = re.compile(
    r"^[\s.!?]*(?:\u0442\u0430\u043a[\s.!?,:-]+)?(?:stop|pause|wait|hold\s+on|"
    r"\u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c|\u0441\u0442\u043e\u043f|\u043f\u043e\u0434\u043e\u0436\u0434\u0438|\u043f\u043e\u0433\u043e\u0434\u0438)\b[\s.!?,:-]*",
    re.IGNORECASE,
)
EXPLICIT_HALT_CLAUSE_RE = re.compile(
    r"\b(?:before\s+running\s+anything|do\s+not\s+(?:run|execute|edit|touch|start)|"
    r"don'?t\s+(?:run|execute|edit|touch|start)|wait\s+for\s+my|"
    r"\u043d\u0438\u0447\u0435\u0433\u043e\s+\u043d\u0435\s+(?:\u0434\u0435\u043b\u0430\u0439|\u0442\u0440\u043e\u0433\u0430\u0439|\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439|\u043c\u0435\u043d\u044f\u0439)|"
    r"\u043d\u0435\s+(?:\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439|\u0442\u0440\u043e\u0433\u0430\u0439|\u0434\u0435\u043b\u0430\u0439)\s+\u043f\u043e\u043a\u0430)\b",
    re.IGNORECASE,
)
POST_PAUSE_ACTION_CUE_RE = re.compile(
    r"\b(?:fix|build|create|implement|refactor|redesign|update|edit|write|run|deploy|check|inspect|audit|verify|make|search|apply|add|remove|extract|split|prepare|finish|"
    r"\u043f\u043e\u0447\u0438\u043d\w*|\u0438\u0441\u043f\u0440\u0430\u0432\w*|\u0441\u0434\u0435\u043b\u0430\w*|\u043f\u0435\u0440\u0435\u0434\u0435\u043b\u0430\w*|"
    r"\u0441\u043e\u0437\u0434\u0430\w*|\u043f\u0435\u0440\u0435\u043f\u0438\u0448\w*|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\w*|\u043f\u0440\u043e\u0432\u0435\u0440\w*|"
    r"\u043f\u0440\u043e\u0447\u0438\u0442\u0430\w*|\u0432\u044b\u043d\u0435\u0441\w*|\u0440\u0430\u0437\u0431\u0435\u0439|\u0440\u0430\u0441\u043a\u0438\u0434\u0430\w*|"
    r"\u0437\u0430\u043f\u0443\u0441\u0442\w*|\u043e\u0431\u043d\u043e\u0432\w*|\u0434\u043e\u0431\u0430\u0432\w*|\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\w*|"
    r"\u0438\u0449\u0438|\u0438\u0441\u043a\u0430\u0442\u044c)\b",
    re.IGNORECASE,
)


def is_pause_or_readonly_prompt(user_input: str) -> bool:
    """Distinguishes true halt/read-only commands from urgent 'Stop. Fix/Rebuild...' instructions."""
    if not user_input:
        return False
    if READONLY_PREFIX_RE.search(user_input):
        return True
    if not PAUSE_OR_READONLY_PROMPT_RE.search(user_input):
        return False
    rest = LEADING_PAUSE_STRIP_RE.sub("", user_input).strip()
    if not rest:
        return True
    if EXPLICIT_HALT_CLAUSE_RE.search(rest) and len(rest) <= 120:
        return True
    return len(rest) <= 55 and not POST_PAUSE_ACTION_CUE_RE.search(rest)

EXHAUSTIVE_EXECUTION_RE = re.compile(
    r"(?:"
    r"\b(?:non[- ]?stop|without\s+(?:a\s+)?(?:break|stopping|pausing)|do\s+not\s+stop|don'?t\s+stop|"
    r"keep\s+(?:going|searching|applying|processing|running|sending)\b|"
    r"continue\s+(?:searching|applying|processing|sending|scanning)\b|"
    r"(?:search|apply|process|audit|migrate|scan)\s+everywhere|"
    r"all\s+matching\s+(?:jobs|roles|items|listings|records|endpoints|targets)|"
    r"until\s+(?:rate[- ]?limit\w*|exhausted|none\s+left|every\s+single))|"
    r"\b(?:\u0431\u0435\u0437\s+\u043f\u0435\u0440\u0435\u0440\u044b\u0432\w*|\u0431\u0435\u0437\s+\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|"
    r"\u0431\u0435\u0437\u043e\u0441\u0442\u0430\u043d\u043e\u0432\u043e\u0447\u043d\w*|\u043d\u043e\u043d[- ]?\u0441\u0442\u043e\u043f\w*|"
    r"\u043d\u0435\s+\u043e\u0441\u0442\u0430\u043d\u0430\u0432\u043b\u0438\u0432\u0430\u0439\u0441\u044f|"
    r"(?:\u0438\u0449\u0438|\u0438\u0441\u043a\u0430\u0442\u044c|\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u0439|\u0440\u0430\u0441\u0441\u044b\u043b\u0430\u0439)\b[^\n.!?]{0,45}\b\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439\b|"
    r"\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439\s+(?:\u0438\u0441\u043a\u0430\u0442\u044c|\u043f\u043e\u0438\u0441\u043a|\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u0442\u044c|\u0440\u0430\u0441\u0441\u044b\u043b\w*|\u043e\u0442\u043a\u043b\u0438\u043a\w*|\u043e\u0431\u0445\u043e\u0434)|"
    r"\u0432\u0435\u0437\u0434\u0435[\s,]+\u0432\u0435\u0437\u0434\u0435|\u0438\u0441\u043a\u0430\u0442\u044c\s+\u0432\u0435\u0437\u0434\u0435|\u0438\u0449\u0438\s+\u0432\u0435\u0437\u0434\u0435|"
    r"\u0434\u043e\s+\u0437\u0430\u0432\u0442\u0440\u0430\s+\u043d\u0435\s+\u0437\u0430\u043a\u043e\u043d\u0447\u0438\u0448\u044c|"
    r"\u0447\u0442\u043e\u0431\u044b\s+\u0432\u0441\u0435\s+(?:\u0432\u0430\u043a\u0430\u043d\u0441\w*|\u043f\u043e\u0434\u0445\u043e\u0434\u044f\u0449\w*)|"
    r"\u043f\u043e\u043a\u0430\s+\u043d\u0435\s+\u0437\u0430\u043a\u043e\u043d\u0447\u0430\u0442\u0441\u044f|"
    r"\u0440\u0435\u0439\u0442\s*\u043b\u0438\u043c\u0438\u0442\s+[^\n.!?]{0,25}\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\w*)\b|"
    r"(?:\u05dc\u05dc\u05d0\s+\u05d4\u05e4\u05e1\u05e7\u05d4|\u05d1\u05dc\u05d9\s+\u05dc\u05e2\u05e6\u05d5\u05e8)"
    r")",
    re.IGNORECASE,
)

MULTI_CONSTRAINT_ROUTING_RE = re.compile(
    r"(?:"
    r"\b(?:first\s+priority|second\s+priority|third\s+priority|in\s+the\s+first\s+place|"
    r"tier\s*1\b[\s\S]{0,120}?\btier\s*2\b|"
    r"no\s+(?:further|more)\s+(?:north|south|east|west)\s+(?:than|of)|"
    r"if\s+further\b[\s\S]{0,60}?\b(?:hybrid|remote)|100%\s*remote|"
    r"salary\s+expectations?|pay\s+floor|net\b[\s\S]{0,60}?\bgross\b|"
    r"(?:different|separate|own)\s+(?:resume|cv|template|file|config)\s+for)\b|"
    r"\b(?:\u0432[\s-]+\u043f\u0435\u0440\u0432\u0443\u044e\s+\u043e\u0447\u0435\u0440\u0435\u0434\u044c[\s\S]{0,160}?"
    r"\u0432\u043e?[\s-]+\u0432\u0442\u043e\u0440\u0443\u044e\s+\u043e\u0447\u0435\u0440\u0435\u0434\u044c|"
    r"\u043d\u0435\s+(?:\u044e\u0436\u043d\u0435\u0435|\u0441\u0435\u0432\u0435\u0440\u043d\u0435\u0435|\u0432\u043e\u0441\u0442\u043e\u0447\u043d\u0435\u0435|\u0437\u0430\u043f\u0430\u0434\u043d\u0435\u0435)\b|"
    r"\u0435\u0441\u043b\u0438\s+(?:\u0435\u0449[\u0435\u0451]\s+)?\u0434\u0430\u043b\u044c\u0448\u0435\b[\s\S]{0,50}?(?:\u0433\u0438\u0431\u0440\u0438\u0434|\u0443\u0434\u0430\u043b[\u0435\u0451]\u043d\u043a)|"
    r"100%\s*\u0443\u0434\u0430\u043b[\u0435\u0451]\u043d\u043a\w*|"
    r"\u0437\u0430\u0440\u043f\u043b\u0430\u0442\u043d\w+\s+\u043e\u0436\u0438\u0434\u0430\u043d\w*|"
    r"\u0447\u0438\u0441\u0442\u044b\u043c\u0438\b[\s\S]{0,90}?\u0433\u0440\u044f\u0437\u043d\u044b\u043c\u0438\b|"
    r"\u0441\u0432\u043e[\u0435\u0451]\s+(?:\u0440\u0435\u0437\u044e\u043c\u0435|\u0444\u0430\u0439\u043b|\u0448\u0430\u0431\u043b\u043e\u043d)[\s\S]{0,90}?"
    r"\u0434\u0440\u0443\u0433\u043e[\u0435\u0439]\s+(?:\u0440\u0435\u0437\u044e\u043c\u0435|\u0444\u0430\u0439\u043b|\u0448\u0430\u0431\u043b\u043e\u043d))\b"
    r")",
    re.IGNORECASE,
)

MEMORY_OR_SKILL_GROUNDING_RE = re.compile(
    r"(?:"
    r"\b(?:remember\s+(?:everything\s+)?from|imported\s+memory|project\s+memory|playbook|unsent\s+queue)\b|"
    r"\b(?:\u0438\u043c\u043f\u043e\u0440\u0442\w*\s+\u043f\u0430\u043c\u044f\u0442\w*|\u043f\u043e\u043c\u043d\u0438\u0448\u044c\s+[^\n.!?]{0,40}\u0438\u0437\s+\u0441\u0435\u0441\u0441\u0438\w*|"
    r"\u044d\u0442\u043e\s+\u0432\u0441[\u0435\u0451]\s+\u043f\u043e\u043c\u043d\u0438\u043b|\u0430\s+\u0442\u044b\s+\u0443\u0436\u0435\s+\u0437\u0430\u0431\u044b\u043b)\b"
    r")",
    re.IGNORECASE,
)

PREMATURE_YIELD_REPLY_RE = re.compile(
    r"(?:"
    r"\b(?:let\s+me\s+know\s+if\s+(?:i\s+should|you\s+want\s+me\s+to)\s+continue|"
    r"shall\s+i\s+continue|want\s+me\s+to\s+(?:continue|keep\s+going)|"
    r"first\s+(?:batch|wave)\s+(?:is\s+)?(?:complete|done|sent))\b|"
    r"\b(?:\u0433\u043e\u0442\u043e\u0432\s+\u043f\u0440\u043e\u0434\u043e\u043b\u0436\w*|\u043c\u043e\u0433\u0443\s+\u043f\u0440\u043e\u0434\u043e\u043b\u0436\w*|"
    r"\u0441\u043a\u0430\u0436\u0438[\s,]+\u0435\u0441\u043b\u0438\s+\u043f\u0440\u043e\u0434\u043e\u043b\u0436\w*|\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0442\u044c\s*\?|"
    r"\u043e\u0442\u043f\u0440\u0430\u0432\u0438\u043b\s+\u043f\u0435\u0440\u0432\u044b\u0435\s+\d+|"
    r"\u043f\u0435\u0440\u0432\u0430\u044f\s+(?:\u0432\u043e\u043b\u043d\u0430|\u043f\u0430\u0447\u043a\u0430))\b"
    r")",
    re.IGNORECASE,
)

TOTAL_EXHAUSTION_REPLY_RE = re.compile(
    r"(?:"
    r"\b(?:all\s+(?:matching\s+)?(?:channels|portals|queues|items|listings|jobs|roles)\s+"
    r"(?:are\s+|have\s+been\s+)?(?:completely\s+)?(?:exhausted|processed|checked)|"
    r"(?:zero|no\s+more)\s+(?:remaining\s+)?matching\s+(?:items|jobs|listings|roles)|"
    r"every\s+remaining\s+(?:channel|portal|site)\s+(?:is\s+blocked|requires\s+(?:login|captcha|2fa)))\b|"
    r"\b(?:\u0432\u0441\u0435\s+(?:\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u044b\u0435\s+|\u043f\u043e\u0434\u0445\u043e\u0434\u044f\u0449\u0438\u0435\s+)?"
    r"(?:\u043a\u0430\u043d\u0430\u043b\u044b|\u043f\u043e\u0440\u0442\u0430\u043b\u044b|\u043e\u0447\u0435\u0440\u0435\u0434\u0438|\u0432\u0430\u043a\u0430\u043d\u0441\u0438\u0438)\s+"
    r"(?:\u043f\u043e\u043b\u043d\u043e\u0441\u0442\u044c\u044e\s+)?(?:\u0438\u0441\u0447\u0435\u0440\u043f\u0430\u043d\u044b|\u043f\u0440\u043e\u0439\u0434\u0435\u043d\u044b|\u0437\u0430\u043a\u043e\u043d\u0447\u0438\u043b\u0438\u0441\u044c|\u043e\u0431\u0440\u0430\u0431\u043e\u0442\u0430\u043d\u044b)|"
    r"\u0431\u043e\u043b\u044c\u0448\u0435\s+\u043f\u043e\u0434\u0445\u043e\u0434\u044f\u0449\u0438\u0445\s+\u0432\u0430\u043a\u0430\u043d\u0441\u0438\u0439\s+\u043d\u0435\u0442|"
    r"\u0432\u0441\u0435\s+\u043e\u0441\u0442\u0430\u0432\u0448\u0438\u0435\u0441\u044f\s+(?:\u043a\u0430\u043d\u0430\u043b\u044b|\u0441\u0430\u0439\u0442\u044b)\s+"
    r"(?:\u0443\u043f[\u0435\u0451]\u0440\u043b\u0438\u0441\u044c|\u0442\u0440\u0435\u0431\u0443\u044e\u0442)\s+(?:\u043a\u0430\u043f\u0447|\u0432\u0445\u043e\u0434|\u0430\u0432\u0442\u043e\u0440\u0438\u0437))\b"
    r")",
    re.IGNORECASE,
)


SESSION_RESUME_PROMPT_RE = re.compile(
    r"^\s*(?:go(?:\s+on|\s+ahead)?|continue|resume|keep\s+going|proceed|"
    r"\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439|\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0438|"
    r"\u0434\u0430\u0432\u0430\u0439(?:\s+\u0434\u0430\u043b\u044c\u0448\u0435|\s+\u0440\u0430\u0431\u043e\u0442\u0430\u0439)?|"
    r"\u0434\u0430\u043b\u044c\u0448\u0435|\u0440\u0430\u0431\u043e\u0442\u0430\u0439|\u043f\u043e\u0433\u043d\u0430\u043b\u0438|\u0433\u043e)\b[\s.!?,]*$",
    re.IGNORECASE,
)


class CampaignExecutionPolicy:
    """Compiles multi-constraint task predicates and drives autonomous multi-wave continuation."""

    @staticmethod
    def is_exhaustive_execution_prompt(user_input: str) -> bool:
        if not user_input or is_pause_or_readonly_prompt(user_input):
            return False
        if META_QUOTED_PROMPT_RE.search(user_input):
            return False
        return bool(EXHAUSTIVE_EXECUTION_RE.search(user_input))

    @staticmethod
    def is_multi_constraint_prompt(user_input: str) -> bool:
        if not user_input or META_QUOTED_PROMPT_RE.search(user_input):
            return False
        return bool(MULTI_CONSTRAINT_ROUTING_RE.search(user_input))

    @staticmethod
    def is_memory_grounded_prompt(user_input: str) -> bool:
        if not user_input or META_QUOTED_PROMPT_RE.search(user_input):
            return False
        return bool(MEMORY_OR_SKILL_GROUNDING_RE.search(user_input))

    @classmethod
    def resolve_session_flags(
        cls, user_input: str, transcript_path: str = ""
    ) -> tuple[bool, bool, bool]:
        if not user_input or is_pause_or_readonly_prompt(user_input) or META_QUOTED_PROMPT_RE.search(user_input):
            return (False, False, False)
        is_exhaustive = cls.is_exhaustive_execution_prompt(user_input)
        is_constraints = cls.is_multi_constraint_prompt(user_input)
        is_memory = cls.is_memory_grounded_prompt(user_input)
        if not is_exhaustive and transcript_path and SESSION_RESUME_PROMPT_RE.search(user_input):
            p_exh, p_con, p_mem = cls._scan_prior_session_flags(transcript_path)
            if p_exh:
                is_exhaustive = True
                is_constraints = is_constraints or p_con
                is_memory = is_memory or p_mem
        return (is_exhaustive, is_constraints, is_memory)

    @classmethod
    def is_active_exhaustive_session(cls, user_input: str, transcript_path: str = "") -> bool:
        return cls.resolve_session_flags(user_input, transcript_path)[0]

    @classmethod
    def _scan_prior_session_flags(cls, transcript_path: str) -> tuple[bool, bool, bool]:
        expanded = os.path.expanduser(transcript_path)
        user_prompts: list[str] = []
        try:
            if os.path.islink(expanded) or not os.path.isfile(expanded):
                return (False, False, False)
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_SESSION_SCAN_BYTES:
                    fh.seek(size - MAX_SESSION_SCAN_BYTES)
                    fh.readline()
                for raw_line in fh:
                    if b'"USER_INPUT"' not in raw_line:
                        continue
                    try:
                        obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    if isinstance(obj, dict) and is_user_turn_boundary(obj):
                        text = str(obj.get("content") or "").strip()
                        if text:
                            user_prompts.append(text)
        except OSError:
            return (False, False, False)

        # A bare "continue" resumes the LATEST substantive task only, never an older campaign earlier in the chat.
        for prompt in reversed(user_prompts):
            if SESSION_RESUME_PROMPT_RE.search(prompt) or len(prompt) <= 20:
                continue
            return (
                cls.is_exhaustive_execution_prompt(prompt),
                cls.is_multi_constraint_prompt(prompt),
                cls.is_memory_grounded_prompt(prompt),
            )
        return (False, False, False)

    @classmethod
    def build_pre_invocation_directives(
        cls,
        user_input: str,
        transcript_path: str = "",
        *,
        active_card_ids: set[str] | None = None,
    ) -> list[str]:
        active = active_card_ids or set()
        is_exhaustive, is_constraints, is_memory = cls.resolve_session_flags(user_input, transcript_path)
        directives: list[str] = []

        if (is_exhaustive or is_constraints or is_memory) and "campaign-memory" not in active:
            directives.append(
                "[CARD:campaign-memory] SKILL, WORKSPACE MEMORY & DEDUPLICATION LEDGER GROUNDING (TURN 1 MANDATE): "
                "(1) ZERO FAKE MEMORY: NEVER rely on vague chat recollection when matching installed <skills> "
                "(SKILL.md), workspace memory/playbook files (MEMORY.md, submit/search recipes), deduplication "
                "ledgers (.csv/.json/DB), or existing queue/batch scripts exist on disk - read them on Turn 1 BEFORE "
                "improvising browser/shell steps; "
                "(2) REUSE EXISTING PIPELINES & DEDUPLICATE: Check tracking ledgers and unsent queues first so zero "
                "duplicate targets are re-processed and zero deprecated/uncleaned files are ever attached."
            )

        if (is_constraints or is_exhaustive) and "campaign-predicates" not in active:
            directives.append(
                "[CARD:campaign-predicates] MULTI-CONSTRAINT PREDICATE COMPILER, ASSET ROUTING & CONFIRMED-DELIVERY PROTOCOL: "
                "Compile all user rules into an explicit <thought> Decision Matrix and verify EVERY item against ALL 4 "
                "invariants before acting: "
                "(1) STRICT PRIORITY TIERS (Tier 1 -> Tier 2 -> Tier 3; exhaust primary/domestic pool across all "
                "channels before expanding to fallback/international pool); "
                "(2) HARD SPATIAL x WORK-MODE x THRESHOLD CONJUNCTION (map item location to permitted mode: "
                "Core Zone -> On-site/Hybrid/Remote OK; Extended Domestic Zone -> Hybrid/Remote ONLY; Outside Boundary "
                "or Abroad -> 100% Remote ONLY - HARD-REJECT any On-site or Hybrid item outside its allowed zone! "
                "Normalize net <-> gross / currency / units before checking pay/budget floors and reject violations); "
                "(3) EXACT CONDITIONAL ASSET ROUTING (Target Tier/Class -> Exact Verified File Path - double-check "
                "filePath matches that item's exact tier BEFORE every upload; never click stale pre-saved server radios "
                "or reuse another tab's mismatched file); "
                "(4) CONFIRMED DELIVERY PROOF (Clicking Submit != Delivered: ALWAYS inspect post-submit page state via "
                "chrome_read_page / chrome_get_page_text to confirm 0 '(invalid)' errors, complete any multi-step "
                "Review/code screen, and see an explicit confirmation receipt BEFORE counting/logging the item)."
            )

        if is_exhaustive and "campaign-waves" not in active:
            directives.append(
                "[CARD:campaign-waves] AUTO-SLASH [/goal + AUTONOMOUS SAME-MODEL AGENT FLEET] - EXHAUSTIVE MULTI-CHANNEL WAVE EXECUTION: "
                "High-volume continuous execution is active. NEVER crawl serially in 1 single main agent filling 1 "
                "field per turn, NEVER stop after 1-5 items, and NEVER wait for the user to mention agents! "
                "(1) TURN-1 QUEUE & DISCOVERY PARTITIONING: Check workspace memories/recipes, deduplication ledgers "
                "(.csv/.json), and unsent queues on Turn 1; collect/discover fresh targets across ALL channels "
                "(unsent queues, primary portals, regional/agency boards, and ATS search dorks) and partition "
                "verified targets into disjoint slices so two workers NEVER touch the same URL or tabId; "
                "(2) AUTONOMOUS SAME-MODEL PARALLEL AGENTS (`invoke_subagent` OR `run_workflow`): Spawn waves of "
                "6-12 concurrent worker agents automatically - either directly via parallel "
                "`invoke_subagent(TypeName='self', Model='inherit', Role=..., Prompt=...)` calls (zero orchestrator "
                "script needed!) OR via `run_workflow` (`await parallel(wave, ...)` with `model='inherit'` scaling "
                "across 50-150+ visible worker cards). ALWAYS keep `Model='inherit'` (`model='inherit'`) so EVERY "
                "agent runs on the exact model the user selected (NEVER downgrade to flash/flash_lite!), and all "
                "child agents automatically share this conversation's single blue Chrome Tab Group! "
                "(3) FAST SINGLE-TURN WORKER FORM EXECUTION & FAULT ISOLATION: Give each worker self-contained rules "
                "(exact tier -> verified file path, spatial/mode/floor predicate, 1-step `chrome_select_option` for "
                "comboboxes, split `[Country +code] + [local Phone without +code]`, batched `chrome_type` + "
                "`chrome_upload_file`, post-submit `chrome_read_page` receipt check, `chrome_close_tab` on finished "
                "tabs, and NEVER global `chrome_detach({})` inside a worker). Catch site/form errors or human gates "
                "(CAPTCHA/login/2FA/email-code - NEVER bypass CAPTCHAs, park at most 1 tab per blocked site) so one "
                "blocked site never cancels sibling agents; log confirmed deliveries atomically and keep pumping waves!"
            )

        return directives

    @classmethod
    def evaluate_exhaustive_stop(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        context_tokens: int,
        modified_files: list[str],
        transcript_path: str = "",
    ) -> dict[str, Any] | None:
        if not cls.is_active_exhaustive_session(raw_user_input, transcript_path):
            return None
        if context_tokens >= EXHAUSTIVE_CONTEXT_TOKEN_CEILING:
            return None

        prior_waves, last_gate_idx = cls._count_prior_waves(turn_steps)
        if prior_waves >= MAX_EXHAUSTIVE_WAVES_PER_TURN:
            return None

        total_actions = cls._count_work_actions(turn_steps)
        latest_wave_steps = turn_steps[last_gate_idx + 1 :] if last_gate_idx >= 0 else turn_steps
        wave_actions = cls._count_work_actions(latest_wave_steps)
        if wave_actions == 0:
            return None

        if modified_files and all(cls._is_source_code_path(p) for p in modified_files) and not cls._has_browser_activity(turn_steps):
            return None

        last_reply = cls._latest_planner_text(turn_steps)
        if not PREMATURE_YIELD_REPLY_RE.search(last_reply):
            if TOTAL_EXHAUSTION_REPLY_RE.search(last_reply) and (
                total_actions >= MIN_ACTIONS_BEFORE_EXHAUSTION_CLAIM or prior_waves >= 2
            ):
                return None

        next_wave = prior_waves + 2
        return {
            "decision": "continue",
            "reason": (
                f"{CAMPAIGN_GATE_MARKER} (Wave {next_wave}/{MAX_EXHAUSTIVE_WAVES_PER_TURN + 1}): "
                "The user explicitly mandated NON-STOP exhaustive execution across ALL matching items and channels - "
                "NEVER stop after a small partial batch! Keep at most 1 human-gate tab (CAPTCHA/login/2FA) open per "
                "blocked site, check your deduplication ledger so nothing is sent twice, strictly enforce ALL "
                "priority-tier, geographic/work-mode (100% remote outside allowed zones), pay/threshold floor, "
                "conditional file-routing, and post-submit confirmation invariants, output a 1-line wave progress "
                "counter, and IMMEDIATELY launch the next parallel multi-agent wave (`run_workflow` `parallel(...)` "
                "of 6-12 concurrent worker agents or parallel `invoke_subagent` lanes + `chrome_open_tabs`) across "
                "remaining queues, portals, agency boards, external ATS search dorks, or fallback remote regions!"
            ),
        }

    @staticmethod
    def _count_prior_waves(turn_steps: list[dict[str, Any]]) -> tuple[int, int]:
        waves = 0
        last_idx = -1
        for idx, step in enumerate(turn_steps):
            if step.get("type") == "SYSTEM_MESSAGE" and CAMPAIGN_GATE_MARKER in str(step.get("content") or ""):
                waves += 1
                last_idx = idx
        return waves, last_idx

    @staticmethod
    def _count_work_actions(steps: list[dict[str, Any]]) -> int:
        count = 0
        for step in steps:
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                name = str(tc.get("name") or "")
                raw_args = unwrap_transcript_args(tc.get("args"))
                if name in ("run_command", "write_file", "edit_file", "invoke_subagent", "run_workflow", "search_web"):
                    count += 1
                elif name == "call_mcp_tool":
                    tname = str(raw_args.get("ToolName") or "").strip().strip('"')
                    if tname not in CHROME_PASSIVE_ONLY:
                        count += 1
                elif name.startswith("mcp_"):
                    if not any(name.endswith(p) for p in CHROME_PASSIVE_ONLY):
                        count += 1
        return count

    @staticmethod
    def _has_browser_activity(steps: list[dict[str, Any]]) -> bool:
        for step in steps:
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                name = str(tc.get("name") or "")
                raw_args = unwrap_transcript_args(tc.get("args"))
                if name.startswith("mcp_chrome-bridge") or (
                    name == "call_mcp_tool"
                    and "chrome-bridge" in str(raw_args.get("ServerName") or "")
                ):
                    return True
        return False

    @staticmethod
    def _is_source_code_path(path: str) -> bool:
        dot = path.rfind(".")
        return dot >= 0 and path[dot:].lower() in SOURCE_CODE_EXTS

    @staticmethod
    def _latest_planner_text(turn_steps: list[dict[str, Any]]) -> str:
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                return str(step.get("content") or "")
        return ""
