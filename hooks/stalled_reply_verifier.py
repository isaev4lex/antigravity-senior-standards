"""Stop-gate verifier blocking empty final replies, phantom async waits, and zero-tool stalled action promises."""
from __future__ import annotations

import re
from typing import Any

from models import unwrap_transcript_args
from root_cause_policy import RootCausePolicy
from slash_command_router import PURE_TRANSLATE_OR_EXPLAIN_RE

MAX_STALLED_PREAMBLE_CHARS = 1400
FENCED_CODE_BLOCK_RE = re.compile(r"```[\s\S]*?```")
MULTIWORD_INLINE_CODE_RE = re.compile(r"`[^`\n]*\s[^`\n]*`")
QUOTED_CITATION_RE = re.compile(r'"[^"\n]{6,}"|\u00ab[^\u00bb\n]{6,}\u00bb')
PROSE_BULLET_LINE_RE = re.compile(r"^[ \t]*(?:>[ \t]*)*(?:[-*+]|\d+[.)])[ \t]+.*$", re.MULTILINE)

BG_TASK_START_ID_RE = re.compile(
    r"running\s+as\s+a\s+background\s+task\s+with\s+task\s+id:\s*([^\s\"'\n]+/task-\d+)",
    re.IGNORECASE,
)
BG_TASK_DONE_ID_RE = re.compile(
    r'Task\s+id\s+"([^"]+/task-\d+)"\s+(?:finished|failed|stopped|killed|terminated|was\s+cancel(?:l)?ed)|'
    r'Task\s+"([^"]+/task-\d+)"\s+cancel(?:l)?ed',
    re.IGNORECASE,
)
BG_TASK_TERMINAL_STATUS_RE = re.compile(
    r"\bStatus:\s*(?:COMPLETED|FAILED|CANCELED|CANCELLED|KILLED|TERMINATED|EXITED)\b",
    re.IGNORECASE,
)
SUBAGENT_CREATED_ID_RE = re.compile(
    r'Created\s+the\s+following\s+subagents?:[\s\S]{0,600}?"conversationId"\s*:\s*"([0-9a-fA-F-]{36})"',
    re.IGNORECASE,
)
SUBAGENT_SYS_SENDER_RE = re.compile(r"\bsender=([0-9a-fA-F-]{36})\b", re.IGNORECASE)
WORKFLOW_BG_START_RE = re.compile(r"\bworkflow\b[^\n]{0,80}\brunning\s+in\s+the\s+background\b", re.IGNORECASE)
WORKFLOW_BG_DONE_RE = re.compile(r"\bworkflow\s+(?:finished|completed|failed)\b", re.IGNORECASE)

PHANTOM_ASYNC_WAIT_RE = re.compile(
    r"(?:"
    r"(?<!hung\s)(?<!blocked\s)(?<!stuck\s)(?<!deadlocked\s)(?<!out\s)"
    r"\b(?:waiting\s+(?:for|on)|awaiting)\b[^\n.!?]{0,75}\b(?:subagent\w*|principal-auditor|"
    r"background\s+task\w*|task-\d+|pass-\d)\b|"
    r"(?:^|[.!?;,\n]\s*|\b(?:i\s*(?:'m|am)|we\s*(?:'re|are)|currently|still|now)\s+)"
    r"(?:waiting\s+(?:for|on)|awaiting)\b[^\n.!?]{0,65}\b(?:auditor\w*|critic\w*|worker\w*|"
    r"workflow\w*|build|test\s+(?:suite|run)|render\w*)\b|"
    r"\b(?:subagents?\s+(?:are|is)\s+(?:still\s+|currently\s+)?running\s+in\s+the\s+background|"
    r"background\s+task\s+is\s+still\s+running)\b|"
    r"(?:\u0436\u0434\u0443|\u0436\u0434[\u0435\u0451]\u043c|\u043e\u0436\u0438\u0434\u0430\u044e|\u0434\u043e\u0436\u0438\u0434\u0430\u044e\u0441\u044c)\s+"
    r"(?:[^\n.!?]{0,70}\s+)?(?:\u0430\u0443\u0434\u0438\u0442\u043e\u0440\w*|\u0441\u0430\u0431\u0430\u0433\u0435\u043d\u0442\w*|"
    r"\u0441\u0443\u0431\u0430\u0433\u0435\u043d\u0442\w*|\u043a\u0440\u0438\u0442\u0438\u043a\w*|\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u044e\u0449\w*|"
    r"\u0432\u043e\u0440\u043a\u0435\u0440\w*|\u0444\u043e\u043d\u043e\u0432\w+\s+(?:\u0442\u0430\u0441\u043a\w*|\u0437\u0430\u0434\u0430\u0447\w*)|"
    r"\u0441\u0431\u043e\u0440\u043a\w*|\u0430\u0432\u0442\u043e\u0442\u0435\u0441\u0442\w*|\u0440\u0435\u043d\u0434\u0435\u0440\w*|"
    r"principal-auditor|pass-\d|subagent\w*|workflow\w*)|"
    r"\b(?:\u0441\u0430\u0431\u0430\u0433\u0435\u043d\u0442\w*|\u0441\u0443\u0431\u0430\u0433\u0435\u043d\u0442\w*)\s+"
    r"(?:(?:\u0432\u0441[\u0435\u0451]\s+)?\u0435\u0449[\u0435\u0451]\s+|\u0441\u0435\u0439\u0447\u0430\u0441\s+)?"
    r"(?:\u0440\u0430\u0431\u043e\u0442\u0430(?:\u0435\u0442|\u044e\u0442)|\u0432\u044b\u043f\u043e\u043b\u043d\u044f(?:\u0435\u0442\u0441\u044f|\u044e\u0442\u0441\u044f)|\u0432\s+\u0444\u043e\u043d\u0435)\b|"
    r"\b\u0444\u043e\u043d\u043e\u0432\w+\s+(?:\u0442\u0430\u0441\u043a\w*|\u0437\u0430\u0434\u0430\u0447\w*)\s+"
    r"(?:(?:\u0432\u0441[\u0435\u0451]\s+)?\u0435\u0449[\u0435\u0451]|\u0441\u0435\u0439\u0447\u0430\u0441|\u043f\u043e\u043a\u0430)\s+"
    r"(?:\u0440\u0430\u0431\u043e\u0442\u0430(?:\u0435\u0442|\u044e\u0442)|\u0432\u044b\u043f\u043e\u043b\u043d\u044f(?:\u0435\u0442\u0441\u044f|\u044e\u0442\u0441\u044f)))",
    re.IGNORECASE,
)
HUMAN_WAIT_OR_BLOCKER_RE = re.compile(
    r"(?:"
    r"\b(?:please\s+(?:confirm|click|approve|sign\s+in|log\s+in|solve\s+the\s+captcha|enter\s+your)|"
    r"let\s+me\s+know|waiting\s+for\s+your|need(?:s)?\s+your\s+(?:click|approval|confirmation|input|login|password|token)|"
    r"ready\s+when\s+you\s+are|(?:solve|complete|pass\s+the|enter|blocked\s+by|hit\s+a|requires?\s+your)\b[^\n.!?]{0,35}\b(?:captcha|2fa|otp)|"
    r"(?:captcha|2fa|otp)\s+(?:wall|challenge|gate|blocker|required))\b|"
    r"(?:\b(?:\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438(?:\u0442\u0435)?|\u0443\u0442\u043e\u0447\u043d\u0438(?:\u0442\u0435)?)\b|"
    r"\u0436\u0434\u0443\s+(?:\u0442\u0432\u043e[\u0435\u0451]\w*|\u043e\u0442\u043c\u0430\u0448\u043a\w*|\u043a\u043e\u043c\u0430\u043d\u0434\w*|\u0430\u043f\u0440\u0443\u0432\w*)|"
    r"\u0434\u0430\u0439\s+(?:\u0437\u043d\u0430\u0442\u044c|\u043e\u0442\u043c\u0430\u0448\w*|\u043a\u043e\u043c\u0430\u043d\u0434\w*)|"
    r"\u0441\u043a\u0430\u0436\u0438\b|\u043c\u0430\u044f\u043a\u043d\u0438\w*|"
    r"\u043f\u043e\u0441\u043b\u0435\s+(?:\u0442\u0432\u043e\u0435\u0433\u043e|\u0432\u0430\u0448\u0435\u0433\u043e|\u0430\u043f\u0440\u0443\u0432\w*|\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\w*)|"
    r"\u043f\u043e\s+(?:\u0442\u0432\u043e\u0435\u0439|\u0432\u0430\u0448\u0435\u0439)\s+\u043a\u043e\u043c\u0430\u043d\u0434\u0435|"
    r"\u043d\u0443\u0436(?:\u0435\u043d|\u043d\u0430|\u043d\u043e)\s+\u0442\u0432\u043e\w*|"
    r"(?:\u043f\u0440\u043e\u0439\u0434\u0438\w*|\u0440\u0435\u0448\u0438\w*|\u0432\u0432\u0435\u0434\u0438\w*|"
    r"\u0443\u043f[\u0435\u0451]\u0440\w*|\u0432\u044b\u043b\u0435\u0437\w*|\u0442\u0440\u0435\u0431\u0443\u0435\u0442\w*)\b[^\n.!?]{0,35}\b(?:\u043a\u0430\u043f\u0447\w*|2fa|otp)\b|"
    r"\u0432\u043e\u0439\u0434\u0438\w*\s+\u0432|\u0432\u0432\u0435\u0434\u0438\w*\s+(?:\u043f\u0430\u0440\u043e\u043b\u044c|\u043a\u043e\u0434|\u0442\u043e\u043a\u0435\u043d)|"
    r"\b\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439\b|\u043c\u043e\u0436\u0435\u0448\u044c\s+\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0442\u044c)|"
    r"\u05ea\u05d0\u05e9\u05e8|\u05de\u05de\u05ea\u05d9\u05df\s+\u05dc\u05d0\u05d9\u05e9\u05d5\u05e8)",
    re.IGNORECASE,
)
RU_ACTION_VERBS = (
    r"\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u044e|\u043f\u0440\u043e\u0432\u0435\u0440\u044e|"
    r"\u0441\u043c\u043e\u0442\u0440\u044e|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\u044e|\u0433\u043b\u044f\u043d\u0443|"
    r"\u0447\u0438\u0442\u0430\u044e|\u043f\u0440\u043e\u0447\u0438\u0442\u0430\u044e|"
    r"\u043e\u0442\u043a\u0440\u044b\u0432\u0430\u044e|\u043e\u0442\u043a\u0440\u043e\u044e|"
    r"\u0438\u0437\u0443\u0447\u0430\u044e|\u0438\u0437\u0443\u0447\u0443|"
    r"\u0440\u0430\u0437\u0431\u0438\u0440\u0430\u044e|\u0440\u0430\u0437\u0431\u0435\u0440\u0443|"
    r"\u0430\u043d\u0430\u043b\u0438\u0437\u0438\u0440\u0443\u044e|\u043f\u0440\u043e\u0430\u043d\u0430\u043b\u0438\u0437\u0438\u0440\u0443\u044e|"
    r"\u0434\u0438\u0430\u0433\u043d\u043e\u0441\u0442\u0438\u0440\u0443\u044e|\u0441\u0432\u0435\u0440\u044f\u044e|\u0441\u0432\u0435\u0440\u044e|"
    r"\u0441\u0440\u0430\u0432\u043d\u0438\u0432\u0430\u044e|\u0441\u0440\u0430\u0432\u043d\u044e|\u0438\u0449\u0443|\u043f\u043e\u0438\u0449\u0443|"
    r"\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u044e|\u0437\u0430\u043f\u0443\u0449\u0443|"
    r"\u043f\u0440\u043e\u0433\u043e\u043d\u044f\u044e|\u043f\u0440\u043e\u0433\u043e\u043d\u044e|"
    r"\u0442\u0435\u0441\u0442\u0438\u0440\u0443\u044e|\u043f\u0440\u043e\u0442\u0435\u0441\u0442\u0438\u0440\u0443\u044e|"
    r"\u0438\u0441\u043f\u0440\u0430\u0432\u043b\u044f\u044e|\u0438\u0441\u043f\u0440\u0430\u0432\u043b\u044e|"
    r"\u043f\u043e\u043f\u0440\u0430\u0432\u043b\u044f\u044e|\u043f\u043e\u043f\u0440\u0430\u0432\u043b\u044e|\u043f\u0440\u0430\u0432\u043b\u044e|"
    r"\u0447\u0438\u043d\u044e|\u043f\u043e\u0447\u0438\u043d\u044e|"
    r"\u043e\u0431\u043d\u043e\u0432\u043b\u044f\u044e|\u043e\u0431\u043d\u043e\u0432\u043b\u044e|"
    r"\u0434\u043e\u0431\u0430\u0432\u043b\u044f\u044e|\u0434\u043e\u0431\u0430\u0432\u043b\u044e|"
    r"\u0443\u0431\u0438\u0440\u0430\u044e|\u0443\u0431\u0435\u0440\u0443|\u0443\u0434\u0430\u043b\u044f\u044e|\u0443\u0434\u0430\u043b\u044e|"
    r"\u043f\u0435\u0440\u0435\u043f\u0438\u0441\u044b\u0432\u0430\u044e|\u043f\u0435\u0440\u0435\u043f\u0438\u0448\u0443|"
    r"\u0432\u044b\u043d\u043e\u0448\u0443|\u0432\u044b\u043d\u0435\u0441\u0443|"
    r"\u0441\u043e\u0431\u0438\u0440\u0430\u044e|\u0441\u043e\u0431\u0435\u0440\u0443|\u043f\u0435\u0440\u0435\u0441\u043e\u0431\u0438\u0440\u0430\u044e|\u043f\u0435\u0440\u0435\u0441\u043e\u0431\u0435\u0440\u0443|"
    r"\u0434\u0435\u043f\u043b\u043e\u044e|\u0437\u0430\u0434\u0435\u043f\u043b\u043e\u044e|"
    r"\u043d\u0430\u043a\u0430\u0442\u044b\u0432\u0430\u044e|\u043d\u0430\u043a\u0430\u0447\u0443|"
    r"\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u044e|\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0449\u0443|"
    r"\u043f\u043e\u0434\u043d\u0438\u043c\u0430\u044e|\u043f\u043e\u0434\u043d\u0438\u043c\u0443|"
    r"\u043a\u043e\u043c\u043c\u0438\u0447\u0443|\u0437\u0430\u043a\u043e\u043c\u043c\u0438\u0447\u0443|"
    r"\u043f\u0443\u0448\u0443|\u0437\u0430\u043f\u0443\u0448\u0443|\u0441\u0442\u0430\u0432\u043b\u044e|\u043f\u043e\u0441\u0442\u0430\u0432\u043b\u044e|"
    r"\u043d\u0430\u0441\u0442\u0440\u0430\u0438\u0432\u0430\u044e|\u043d\u0430\u0441\u0442\u0440\u043e\u044e|"
    r"\u0440\u0430\u0441\u043a\u0440\u044b\u0432\u0430\u044e|\u0440\u0430\u0441\u043a\u0440\u043e\u044e|"
    r"\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u044e|\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044e|"
    r"\u043f\u0435\u0440\u0435\u0447\u0438\u0442\u044b\u0432\u0430\u044e|\u043f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u044e|\u0434\u043e\u0447\u0438\u0442\u044b\u0432\u0430\u044e|\u0434\u043e\u0447\u0438\u0442\u0430\u044e|"
    r"\u0437\u0430\u0433\u0440\u0443\u0436\u0430\u044e|\u0437\u0430\u0433\u0440\u0443\u0436\u0443|\u0441\u043a\u0430\u0447\u0438\u0432\u0430\u044e|\u0441\u043a\u0430\u0447\u0430\u044e|"
    r"\u0432\u044b\u043f\u043e\u043b\u043d\u044f\u044e|\u0432\u044b\u043f\u043e\u043b\u043d\u044e|\u0432\u044b\u0437\u044b\u0432\u0430\u044e|\u0432\u044b\u0437\u043e\u0432\u0443|"
    r"\u043a\u043b\u0438\u043a\u0430\u044e|\u043a\u043b\u0438\u043a\u043d\u0443|\u043d\u0430\u0436\u0438\u043c\u0430\u044e|\u043d\u0430\u0436\u043c\u0443|"
    r"\u0432\u0432\u043e\u0436\u0443|\u0432\u0432\u0435\u0434\u0443|\u0437\u0430\u043f\u043e\u043b\u043d\u044f\u044e|\u0437\u0430\u043f\u043e\u043b\u043d\u044e|"
    r"\u043f\u0435\u0440\u0435\u0445\u043e\u0436\u0443|\u043f\u0435\u0440\u0435\u0439\u0434\u0443|\u0437\u0430\u0445\u043e\u0436\u0443|\u0437\u0430\u0439\u0434\u0443|"
    r"\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u044e|\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0443|\u0437\u0430\u0432\u0435\u0440\u0448\u0430\u044e|\u0437\u0430\u0432\u0435\u0440\u0448\u0443|"
    r"\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u044e|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0443|\u043e\u0442\u0441\u043e\u0435\u0434\u0438\u043d\u044f\u044e|\u043e\u0442\u0441\u043e\u0435\u0434\u0438\u043d\u044e|"
    r"\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u044e|\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044e|\u0448\u043b\u044e|\u043f\u043e\u0448\u043b\u044e|\u043f\u0435\u0440\u0435\u0434\u0430\u044e|\u043f\u0435\u0440\u0435\u0434\u0430\u043c|"
    r"\u043f\u0430\u043a\u0443\u044e|\u0437\u0430\u043f\u0430\u043a\u0443\u044e|\u0443\u043f\u0430\u043a\u043e\u0432\u044b\u0432\u0430\u044e|\u0443\u043f\u0430\u043a\u0443\u044e|\u0430\u0440\u0445\u0438\u0432\u0438\u0440\u0443\u044e|"
    r"\u0433\u0435\u043d\u0435\u0440\u0438\u0440\u0443\u044e|\u0441\u0433\u0435\u043d\u0435\u0440\u0438\u0440\u0443\u044e|\u0440\u0435\u043d\u0434\u0435\u0440\u044e|\u043e\u0442\u0440\u0435\u043d\u0434\u0435\u0440\u044e|\u044d\u043a\u0441\u043f\u043e\u0440\u0442\u0438\u0440\u0443\u044e|"
    r"\u0434\u043e\u0434\u0435\u043b\u044b\u0432\u0430\u044e|\u0434\u043e\u0434\u0435\u043b\u0430\u044e|\u0434\u043e\u0431\u0438\u0432\u0430\u044e|\u0434\u043e\u0431\u044c\u044e|\u0433\u043e\u0442\u043e\u0432\u043b\u044e|\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u043b\u044e|"
    r"\u043d\u0430\u0447\u0438\u043d\u0430\u044e|\u043f\u0440\u0438\u0441\u0442\u0443\u043f\u0430\u044e"
)
RU_DATIVE_NOUN_CLAUSE_RE = re.compile(
    r"\b(?:\u043a|\u043a\u043e|\u043f\u043e)\s+(?:[A-Za-z0-9/.\u0430-\u044f\u0451_-]+[,\s]+){0,4}\u0438\s+"
    r"(?:\u0434\u0435\u043f\u043b\u043e\u044e|\u043f\u0443\u0448\u0443|\u043d\u0430\u0441\u0442\u0440\u043e\u044e)\b",
    re.IGNORECASE,
)
CLAUSE_SPLIT_RE = re.compile(
    r"(?<=[.!])\s+|;\s+|\s+[-\u2013]\s+|\n+|"
    r",\s+(?=(?:(?:\u0441\u0435\u0439\u0447\u0430\u0441|\u043f\u0440\u044f\u043c\u043e\s+\u0441\u0435\u0439\u0447\u0430\u0441|"
    r"\u0442\u0435\u043f\u0435\u0440\u044c|\u0434\u0430\u043b\u0435\u0435|\u0434\u0430\u043b\u044c\u0448\u0435|\u0437\u0430\u0442\u0435\u043c|"
    r"\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e|\u0441\u043b\u0435\u0434\u043e\u043c)\b|"
    r"(?:\u044f\s+)?(?:" + RU_ACTION_VERBS + r")\b|"
    r"(?:next\s+|then\s+|now\s+)?(?:i\s*(?:'m|am|will|'ll)|we\s*(?:'re|are|will|'ll)|let\s+me)\b|"
    r"now\s+[a-z]+ing\b))",
    re.IGNORECASE,
)
RU_STALLED_ACTION_RE = re.compile(
    r"^(?:(?:\u0441\u0435\u0439\u0447\u0430\u0441|\u043f\u0440\u044f\u043c\u043e\s+\u0441\u0435\u0439\u0447\u0430\u0441|"
    r"\u0443\u0436\u0435|\u0441\u043d\u0430\u0447\u0430\u043b\u0430|\u0442\u0435\u043f\u0435\u0440\u044c|"
    r"\u0434\u0430\u043b\u0435\u0435|\u0434\u0430\u043b\u044c\u0448\u0435|\u0434\u0430\u0432\u0430\u0439|"
    r"\u0449\u0430\u0441|\u043e\u043a,|\u043f\u043e\u043d\u044f\u043b,)\s+){0,2}"
    r"(?:\u044f\s+)?(?:" + RU_ACTION_VERBS + r")\b",
    re.IGNORECASE,
)
RU_COORDINATED_STALLED_RE = re.compile(
    r"\b(?:\u0438|\u0430\s+\u0442\u0430\u043a\u0436\u0435|\u0437\u0430\u0442\u0435\u043c|\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e)\s+"
    r"(?:(?:\u0441\u0435\u0439\u0447\u0430\u0441|\u0441\u0440\u0430\u0437\u0443|\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e)\s+)?"
    r"(?:" + RU_ACTION_VERBS + r")\b",
    re.IGNORECASE,
)
RU_HABITUAL_OR_CONDITIONAL_RE = re.compile(
    r"\b(?:\u043e\u0431\u044b\u0447\u043d\u043e|\u0432\u0441\u0435\u0433\u0434\u0430|\u0435\u0441\u043b\u0438|\u043a\u043e\u0433\u0434\u0430|"
    r"\u043a\u0430\u043a\s+\u0442\u043e\u043b\u044c\u043a\u043e|\u0447\u0442\u043e\u0431\u044b\s+\u044f|"
    r"\u0432\u0435\u0447\u0435\u0440\u043e\u043c|\u0437\u0430\u0432\u0442\u0440\u0430|\u043f\u043e\u0437\u0436\u0435)\b",
    re.IGNORECASE,
)
EN_STALLED_EXPLICIT_RE = re.compile(
    r"^(?:(?:now|next|first|okay,?|ok,?|got\s+it,?)\s+){0,2}"
    r"(?:i\s*(?:'m|am|will|'ll)|we\s*(?:'re|are|will|'ll)|let\s+me|going\s+to)\s+"
    r"(?:now\s+|first\s+|quickly\s+|immediately\s+)?"
    r"(?:check(?:ing)?|inspect(?:ing)?|read(?:ing)?|look(?:ing)?\s+(?:at|into)|run(?:ning)?|"
    r"test(?:ing)?|fix(?:ing)?|patch(?:ing)?|updat(?:e|ing)|edit(?:ing)?|writ(?:e|ing)|"
    r"apply(?:ing)?|deploy(?:ing)?|build(?:ing)?|search(?:ing)?|verif(?:y|ying)|"
    r"investigat(?:e|ing)|audit(?:ing)?|analyz(?:e|ing)|debug(?:ging)?|open(?:ing)?|"
    r"fetch(?:ing)?|restart(?:ing)?|start(?:ing)?|creat(?:e|ing)|add(?:ing)?|"
    r"pack(?:ing)?|packag(?:e|ing)|zip(?:ping)?|archiv(?:e|ing)|send(?:ing)?|dispatch(?:ing)?|"
    r"invok(?:e|ing)|launch(?:ing)?|generat(?:e|ing)|render(?:ing)?|export(?:ing)?|finaliz(?:e|ing)|"
    r"remov(?:e|ing)|refactor(?:ing)?|diagnos(?:e|ing)|scan(?:ning)?)\b",
    re.IGNORECASE,
)
EN_STALLED_GERUND_RE = re.compile(
    r"^(?:(?:now|first|next)\s+)?(?:checking|inspecting|reading|looking\s+(?:at|into)|running|"
    r"testing|fixing|patching|updating|editing|writing|applying|deploying|building|searching|"
    r"verifying|investigating|auditing|analyzing|debugging|opening|expanding|clicking|uploading|"
    r"downloading|re-reading|cross-checking|comparing|fetching|restarting|packing|packaging|zipping|"
    r"archiving|sending|dispatching|invoking|launching|generating|rendering|exporting|finalizing|"
    r"starting|creating|refactoring|diagnosing|scanning)\b",
    re.IGNORECASE,
)
EN_GERUND_COPULA_RE = re.compile(
    r"^[^\n.!?]{0,110}\b(?:is|are|was|were|will|can|could|should|would|may|might|must|does|did|"
    r"has|have|had|helps?|requires?|means?|causes?|takes?|works?|fails?|passes?|succeeds?|"
    r"prevents?|avoids?|allows?|ensures?|keeps?|makes?|returns?|throws?|blocks?|reduces?|"
    r"eliminates?|preserves?)\b",
    re.IGNORECASE,
)
HE_STALLED_ACTION_RE = re.compile(
    r"^(?:(?:\u05e2\u05db\u05e9\u05d9\u05d5|\u05e7\u05d5\u05d3\u05dd|\u05de\u05ea\u05d7\u05d9\u05dc)\s+)?"
    r"(?:\u05d1\u05d5\u05d3\u05e7|\u05d0\u05d1\u05d3\u05d5\u05e7|\u05e7\u05d5\u05e8\u05d0|\u05d0\u05e7\u05e8\u05d0|"
    r"\u05de\u05e8\u05d9\u05e5|\u05d0\u05e8\u05d9\u05e5|\u05de\u05ea\u05e7\u05df|\u05d0\u05ea\u05e7\u05df|"
    r"\u05e4\u05d5\u05ea\u05d7|\u05d0\u05e4\u05ea\u05d7|\u05de\u05d7\u05e4\u05e9|\u05d0\u05d7\u05e4\u05e9|"
    r"\u05de\u05e2\u05d3\u05db\u05df|\u05d0\u05e2\u05d3\u05db\u05df|\u05de\u05e0\u05ea\u05d7|\u05d0\u05e0\u05ea\u05d7)\b"
)


class StalledReplyVerifier:
    """Detects empty final turns, phantom background-task/subagent waits, and stalled action promises."""

    @classmethod
    def verify_non_empty_final_reply(
        cls, turn_steps: list[dict[str, Any]], raw_user_input: str = ""
    ) -> str | None:
        planner_steps = [s for s in turn_steps if s.get("type") == "PLANNER_RESPONSE"]
        if not planner_steps:
            return None
        last_planner = planner_steps[-1]
        if last_planner.get("tool_calls"):
            return None
        final_text = str(last_planner.get("content") or "").strip()
        if not final_text:
            had_prior_activity = len(planner_steps) >= 2 or any(bool(s.get("tool_calls")) for s in planner_steps)
            if not had_prior_activity:
                return None
            return (
                "SENIOR-STANDARDS EMPTY FINAL REPLY GATE: Your final turn response is empty/whitespace-only after tool "
                "execution, which causes the UI to collapse your earlier updates into the hidden steps drawer and render "
                "a blank turn! Output a clear, visible summary of your current progress or complete final answer now."
            )
        if raw_user_input and (
            PURE_TRANSLATE_OR_EXPLAIN_RE.search(raw_user_input)
            or RootCausePolicy.is_human_message_draft_prompt(raw_user_input)
        ):
            return None
        return cls.verify_no_stalled_action_promise(turn_steps, final_text)

    @classmethod
    def verify_no_stalled_action_promise(
        cls,
        turn_steps: list[dict[str, Any]],
        final_text: str,
    ) -> str | None:
        no_fenced = QUOTED_CITATION_RE.sub(
            " ", MULTIWORD_INLINE_CODE_RE.sub(" ", FENCED_CODE_BLOCK_RE.sub(" ", final_text))
        )
        phantom_surface = re.sub(r"[*_`]+", "", no_fenced).strip()
        if not phantom_surface:
            return None
        if HUMAN_WAIT_OR_BLOCKER_RE.search(phantom_surface):
            return None
        if cls._has_pending_background_task(turn_steps):
            return None
        if not phantom_surface.rstrip(" \"')]\u00bb").endswith("?"):
            phantom_m = PHANTOM_ASYNC_WAIT_RE.search(phantom_surface)
            if phantom_m:
                snippet = phantom_m.group(0).strip()[:120]
                return (
                    f"SENIOR-STANDARDS PHANTOM ASYNC HALLUCINATION GATE: Your reply claims to wait on background "
                    f"execution (\"{snippet}\") while ZERO subagents and ZERO background tasks are actually running! "
                    "Never hallucinate in-flight audits/builds or leave the user hanging: invoke the real tool or "
                    "subagent (`invoke_subagent`, `run_command`, etc.) RIGHT NOW in this turn and verify the actual "
                    "result before replying."
                )

        prose_only = PROSE_BULLET_LINE_RE.sub(" ", no_fenced)
        plain = RU_DATIVE_NOUN_CLAUSE_RE.sub(" ", re.sub(r"[*_`]+", "", prose_only)).strip()
        if not plain or len(plain) > MAX_STALLED_PREAMBLE_CHARS:
            return None
        if "```" in final_text or re.search(r"^\s*#{1,4}\s+", final_text, re.MULTILINE):
            return None
        if plain.rstrip(" \"')]\u00bb").endswith("?"):
            return None

        had_prior_tools = any(
            bool(s.get("tool_calls")) for s in turn_steps[:-1] if s.get("type") == "PLANNER_RESPONSE"
        )
        segments = [seg.strip(" -:\u2013,;") for seg in CLAUSE_SPLIT_RE.split(plain) if seg.strip(" -:\u2013,;")]
        if not segments:
            return None
        candidates = segments[-2:] if (had_prior_tools and len(segments) >= 2) else [segments[0]]
        if not had_prior_tools and len(segments) >= 2:
            candidates.append(segments[-1])

        matched_segment = ""
        for seg in candidates:
            if cls._is_stalled_action_segment(seg):
                matched_segment = seg[:140]
                break
        if not matched_segment:
            return None
        return (
            f"SENIOR-STANDARDS STALLED ACTION GATE: You announced an in-progress action (\"{matched_segment}\") "
            "and ended the turn with ZERO tool calls! Emitting text without a tool call terminates the turn "
            "immediately and leaves the user hanging. Execute the promised tool calls RIGHT NOW in this turn "
            "and report the verified result (never output a standalone progress preamble without tool calls)."
        )

    @staticmethod
    def _is_stalled_action_segment(segment: str) -> bool:
        if RU_STALLED_ACTION_RE.search(segment) or HE_STALLED_ACTION_RE.search(segment):
            return True
        cleaned_coord = RU_DATIVE_NOUN_CLAUSE_RE.sub(" ", segment)
        if (
            len(cleaned_coord) <= 220
            and RU_COORDINATED_STALLED_RE.search(cleaned_coord)
            and not RU_HABITUAL_OR_CONDITIONAL_RE.search(cleaned_coord)
        ):
            return True
        if EN_STALLED_EXPLICIT_RE.search(segment):
            return True
        if EN_STALLED_GERUND_RE.search(segment):
            if not EN_GERUND_COPULA_RE.search(segment):
                return True
        return False

    @classmethod
    def _has_pending_background_task(cls, turn_steps: list[dict[str, Any]]) -> bool:
        pending_tasks: set[str] = set()
        pending_subagents: set[str] = set()
        pending_workflows = 0
        pending_slots: list[tuple[str, dict[str, Any]]] = []

        for step in turn_steps:
            stype = step.get("type")
            content = str(step.get("content") or "")
            if stype == "PLANNER_RESPONSE":
                pending_slots = [
                    (str(tc.get("name") or ""), unwrap_transcript_args(tc.get("args")))
                    for tc in (step.get("tool_calls") or [])
                    if isinstance(tc, dict)
                ]
                for tname, targs in pending_slots:
                    act = str(targs.get("Action") or "").strip().lower()
                    if tname == "manage_task" and act == "kill":
                        pending_tasks.discard(str(targs.get("TaskId") or "").strip())
                    elif tname == "manage_subagents" and act == "kill_all":
                        pending_subagents.clear()
                    elif tname == "manage_subagents" and act == "kill":
                        for cid in targs.get("ConversationIds") or []:
                            pending_subagents.discard(str(cid).strip().lower())
            elif stype == "GENERIC":
                slot = pending_slots.pop(0) if pending_slots else ("", {})
                if str(step.get("status") or "").upper() == "RUNNING":
                    return True
                cls._apply_generic_async_slot(slot[0], slot[1], content, pending_tasks, pending_subagents)
                if slot[0] == "run_workflow" and WORKFLOW_BG_START_RE.search(content):
                    pending_workflows += 1
            elif stype == "SYSTEM_MESSAGE":
                for m_done in BG_TASK_DONE_ID_RE.finditer(content):
                    pending_tasks.discard(m_done.group(1) or m_done.group(2) or "")
                for m_sub in SUBAGENT_SYS_SENDER_RE.finditer(content):
                    pending_subagents.discard(m_sub.group(1).lower())
                if WORKFLOW_BG_DONE_RE.search(content):
                    pending_workflows = max(0, pending_workflows - 1)
        return bool(pending_tasks or pending_subagents or pending_workflows > 0)

    @staticmethod
    def _apply_generic_async_slot(
        tname: str,
        targs: dict[str, Any],
        content: str,
        pending_tasks: set[str],
        pending_subagents: set[str],
    ) -> None:
        if tname in ("run_command", ""):
            is_daemon = targs.get("IsDaemon") is True or str(targs.get("IsDaemon") or "").lower() == "true"
            if not is_daemon:
                for m_t in BG_TASK_START_ID_RE.finditer(content):
                    pending_tasks.add(m_t.group(1))
        if tname in ("invoke_subagent", ""):
            for m_s in SUBAGENT_CREATED_ID_RE.finditer(content):
                pending_subagents.add(m_s.group(1).lower())
        if tname == "manage_task":
            tid = str(targs.get("TaskId") or "").strip()
            if tid and BG_TASK_TERMINAL_STATUS_RE.search(content):
                pending_tasks.discard(tid)
        for m_done in BG_TASK_DONE_ID_RE.finditer(content):
            pending_tasks.discard(m_done.group(1) or m_done.group(2) or "")
