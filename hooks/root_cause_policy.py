"""
Universal First-Principles Cognitive Engine (RootCausePolicy v4.1):
Fires on EVERY substantive fresh user turn right before <thought> (including inside already-open
long-running chats where static rules were snapshotted earlier), stacking:
- Core First-Principles Kernel: Objective & constraint derivation (zero arbitrary magic constants),
  mandatory back-of-the-envelope quantitative math across all queue/input sizes BEFORE Sentence 1,
  zero sunk-cost self-defense / zero self-contradiction, and full equivalence-class SSOT permanence.
- Composable Domain Protocols: Recurring-Bug Escalation, Scheduler/Queue Pacing Physics, Cold-Eyes
  Dashboard Information Architecture, Topological Clarity, Live Human Chat Voice, Causal Bug
  Falsification, and 5-Boundary Pre-Edit Architectural Simulation.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from campaign_policy import CampaignExecutionPolicy
from codebase_scale_policy import CodebaseScalePolicy
from infra_security_policy import InfraSecurityPolicy
from models import is_user_turn_boundary
from slash_command_router import SlashCommandAutoRouter

MANDATE_TAG = "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]"
MAX_TAIL_BYTES = 262144

TRIVIAL_ACK_RE = re.compile(
    r"^[\s.!?]*(?:ok|okay|k|yes|no|yep|thanks|thank\s+you|thx|go|lgtm|"
    r"\u0434\u0430|\u043d\u0435\u0442|\u043e\u043a|\u043e\u043a\u0435\u0439|\u0430\u0433\u0430|\u0443\u0433\u0443|"
    r"\u0441\u043f\u0430\u0441\u0438\u0431\u043e|\u0441\u044f\u043f|\u043f\u043e\u043d\u044f\u043b|\u0445\u043e\u0440\u043e\u0448\u043e|\u043d\u043e\u0440\u043c|\u0433\u043e|\u0434\u0430\u0432\u0430\u0439)[\s.!?]*$",
    re.IGNORECASE,
)

RECURRING_FAILURE_RE = re.compile(
    r"(?:"
    r"\b(?:how\s+many\s+times|yet\s+again|still\s+(?:broken|failing|happening|crashing|occurs?)|"
    r"keeps?\s+(?:happening|failing|crashing|breaking|coming\s+back|recurring)|"
    r"same\s+(?:error|bug|issue|crash|collision|failure)\s+(?:again|keeps|still)|"
    r"you\s+(?:already\s+)?(?:fixed|said\s+it\s+was\s+fixed)|"
    r"(?:2|3|4|two|three|four)\s+times\b[^\n]{0,60}\b(?:fix|error|bug|same|broken))|"
    r"(?:\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:\u043c\u043e\u0436\u043d\u043e|\u0440\u0430\u0437)\b[^\n]{0,50}\u0447\u0438\u043d|"
    r"\b(?:[2345]|\u0434\u0432\u0430|\u0442\u0440\u0438|\u0447\u0435\u0442\u044b\u0440\u0435)\s+\u0440\u0430\u0437\u0430\b[^\n]{0,80}(?:\u043e\u0448\u0438\u0431\u043a|\u0438\u0441\u043f\u0440\u0430\u0432|\u0447\u0438\u043d\u0438\u043b|\u043f\u043e\u0432\u0442\u043e\u0440)|"
    r"\u0442\u0430\s+\u0436[\u0435\u0430]\s+(?:\u0441\u0430\u043c\u0430\u044f\s+)?\u043e\u0448\u0438\u0431\u043a\u0430|"
    r"\u043e\u0448\u0438\u0431\u043a\u0430\s+\u043f\u043e\u0441\u0442\u043e\u044f\u043d\u043d\u043e\s+\u0432\u043e\u0437\u043d\u0438\u043a\u0430\u0435\u0442|"
    r"\b(?:\u043e\u043f\u044f\u0442\u044c|\u0441\u043d\u043e\u0432\u0430)\s+(?:\u0442\u0430\u043a\u0430\u044f\s+\u0436\u0435|\u0442\u0430\s+\u0436\u0435|\u044d\u0442\u0430\u0436\u0435|\u0443\u043f\u0430\u043b|\u0441\u043b\u043e\u043c\u0430\u043b|\u043d\u0435\s+\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0432\u044b\u043b\u0435\u0437))|"
    r"(?:\u05e9\u05d5\u05d1\s+\u05d0\u05d5\u05ea\u05d4\s+(?:\u05e9\u05d2\u05d9\u05d0\u05d4|\u05ea\u05e7\u05dc\u05d4)|\u05db\u05de\u05d4\s+\u05e4\u05e2\u05de\u05d9\u05dd\s+\u05ea\u05d9\u05e7\u05e0\u05ea)"
    r")",
    re.IGNORECASE,
)

SCHEDULER_PACING_RE = re.compile(
    r"(?:"
    r"\b(?:scheduler|schedule|interval(?:_hours|_minutes|_seconds)?|cooldown|poll(?:ing)?|cron|"
    r"rate[- ]?limit\w*|anti[- ]?ban|backoff|jitter|round[- ]?robin|scrape\s+interval|re-?check)\b|"
    r"\b(?:sit(?:s|ting)?\s+(?:idle\s+|and\s+)?wait\w*|how\s+(?:long|often)\s+does\s+it\s+(?:wait|check|poll))\b|"
    r"\b(?:\u0438\u043d\u0442\u0435\u0440\u0432\u0430\u043b\w*|\u043a\u0443\u043b\u0434\u0430\u0443\u043d\w*|\u0442\u0430\u0439\u043c\u0435\u0440\w*|\u0440\u0430\u0441\u043f\u0438\u0441\u0430\u043d\u0438\w*|"
    r"\u043f\u043e\u0432\u0442\u043e\u0440\u043d\w+\s+(?:\u0441\u043a\u0440\u0430\u043f\w*|\u043f\u0440\u043e\u0432\u0435\u0440\u043a\w*|\u043e\u0431\u0445\u043e\u0434\w*)|"
    r"\u043c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\w+\s+\u043f\u0440\u043e\u043c\u0435\u0436\u0443\u0442\w*|"
    r"\u043d\u0435\s+\u0437\u0430\u0431\u0430\u043d\u0438\u043b\w*|\u0431\u0435\u0437\s+\u0431\u0430\u043d\w*|"
    r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:\u043e\u043d\s+|\u044f\s+)?\u0436\u0434[\u0435\u0451\u0443]\u0442?|"
    r"\u0441\u0438\u0434\u0438\u0442\s+\u0438\s+\u0436\u0434[\u0435\u0451]\u0442|\u043f\u0440\u043e\u0441\u0442\u0430\u0438\u0432\u0430\w*)\b"
    r")",
    re.IGNORECASE,
)

BOTTLENECK_CHALLENGE_RE = re.compile(
    r"(?:"
    r"\bwhat\s+do\s+you\s+mean\b[^\n.!?]{0,65}\b(?:can'?t|cannot|on\s+(?:one|1|a\s+single))|"
    r"\bhow\s+many\b[^\n?]{0,65}\b(?:vpn|proxy|proxies|socks\d*|ips?|exits?|configs?|workers?|threads?|cores?|connections?)\b"
    r"[^\n?]{0,35}\bdo\s+(?:you|we)\s+have\b|"
    r"\bwhy\s+(?:are\s+(?:you|we)|did\s+you|didn'?t\s+you|only)\b[^\n?]{0,65}"
    r"\b(?:(?:one|single|1)\s+(?:ip|exit|worker|proxy|thread|connection|query)|sequential\w*|n\+1|wasting\s+time|"
    r"use\s+(?:the\s+pool|batching|an\s+index|caching)|wire\s+(?:it|the\s+pool))\b|"
    r"\b\u0432\s+\u0441\u043c\u044b\u0441\u043b\u0435\b[^\n.!?]{0,65}"
    r"\b(?:\u043d\u0435\u043b\u044c\u0437\u044f|\u043e\u0434\u0438\u043d|\u043e\u0434\u043d\u043e\u043c|\u043e\u0434\u043d\u0430)\b|"
    r"(?:\u0443\s+(?:\u0442\u0435\u0431\u044f|\u043d\u0430\u0441)\s+(?:[^\n?]{0,20}\s+)?\u0441\u043a\u043e\u043b\u044c\u043a\u043e|"
    r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:[^\n?]{0,20}\s+)?\u0443\s+(?:\u0442\u0435\u0431\u044f|\u043d\u0430\u0441))"
    r"[^\n?]{0,65}(?:\u043a\u043e\u043d\u0444\u0438\u0433|\u0432\u043f\u043d|vpn|\u043f\u0440\u043e\u043a\u0441\u0438|proxy|socks|"
    r"\u0432\u044b\u0445\u043e\u0434|\u0430\u0439\u043f\u0438|\bip\b|\u0432\u043e\u0440\u043a\u0435\u0440|\u043f\u043e\u0442\u043e\u043a)|"
    r"\b(?:\u043f\u043e\u0447\u0435\u043c\u0443|\u0437\u0430\u0447\u0435\u043c|\u043d\u0430\u0445\u0443\u044f|\u0445\u0443\u043b\u0438)\b[^\n?]{0,65}"
    r"(?:\u043d\u0430\s+\u043e\u0434\u043d\u043e\u043c|1\s*ip|\u043e\u0434\u0438\u043d\s+ip|\u043d\u0435\s+\u043f\u0440\u0438\u043a\u0440\u0443\u0442|"
    r"\u043d\u0435\s+\u0438\u0441\u043f\u043e\u043b\u044c\u0437|\u0432\u0440\u0435\u043c\u044f\s+\u0442\u0435\u0440\u044f\u0435\u043c|"
    r"\u044f\s+\u0434\u043e\u043b\u0436\u0435\u043d\s+[^\n?]{0,40}\u043e\u0431\u044a\u044f\u0441\u043d\u044f\u0442\u044c)|"
    r"(?:\u05de\u05d4\s+\u05d6\u05d0\u05ea\s+\u05d0\u05d5\u05de\u05e8\u05ea\s+\u05d0\u05d9\s+\u05d0\u05e4\u05e9\u05e8|"
    r"\u05db\u05de\u05d4\s+(?:\u05e4\u05e8\u05d5\u05e7\u05e1\u05d9|\u05e9\u05e8\u05ea\u05d9\u05dd|\u05db\u05ea\u05d5\u05d1\u05d5\u05ea)\s+\u05d9\u05e9)"
    r")",
    re.IGNORECASE,
)

BROWSER_CAPABILITY_CHALLENGE_RE = re.compile(
    r"(?:"
    r"\b(?:don'?t\s+you\s+have|do\s+you\s+not\s+have|you\s+have)\s+"
    r"(?:access\s+to\s+(?:the\s+|a\s+)?browser|browser\s+access|chrome)\b|"
    r"\bcan'?t\s+you\s+check\s+(?:it\s+)?(?:yourself\s+)?in\s+(?:the\s+|your\s+)?(?:browser|chrome)\b|"
    r"(?:\u0443\s+\u0442\u0435\u0431\u044f\s+(?:\u0447[\u0435\u0451]\s+|\u0447\u0442\u043e\s+|\u0440\u0430\u0437\u0432\u0435\s+)?"
    r"(?:\u043d\u0435\u0442(?:\u0443)?\s+\u0434\u043e\u0441\u0442\u0443\u043f\u0430\s+\u043a\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*|"
    r"\u0434\u043e\u0441\u0442\u0443\u043f\w*\s+\u043a\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*\s+\u043d\u0435\u0442(?:\u0443)?)|"
    r"\u0442\u044b\s+(?:\u0441\u0430\u043c\s+)?\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c\s+(?:\u0432\u0441\u0451\s+|\u0432\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*\s+)?\u043d\u0435\s+\u043c\u043e\u0436\u0435\u0448\u044c)"
    r")",
    re.IGNORECASE,
)

FIRST_PASS_BUG_RE = re.compile(
    r"(?:"
    r"\b(?:bug|fix|broken|crash(?:es|ed|ing)?|fail(?:s|ed|ing|ure)?|traceback|exception|stack\s*trace|"
    r"race\s+condition|deadlock|desync|mismatch|corrupt(?:ed|ion)?|hang(?:s|ing)?|freeze[sd]?|"
    r"doesn'?t\s+work|not\s+working|stopped\s+working|port\s+(?:conflict|collision|in\s+use)|"
    r"address\s+already\s+in\s+use|already\s+(?:occupied|taken|exists)|"
    r"50[0234]\b|40[01349]\s+(?:error|conflict|forbidden|unauthorized|bad))|"
    r"\b(?:\u0431\u0430\u0433|\u043e\u0448\u0438\u0431\u043a[\u0430\u0438\u0443\u0435]|\u043f\u043e\u0447\u0438\u043d\u0438|\u0438\u0441\u043f\u0440\u0430\u0432\u044c|"
    r"\u0441\u043b\u043e\u043c\u0430\u043b[\u043e\u0430\u0441\u0438]?|\u043d\u0435\s+\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u043f\u0430\u0434\u0430\u0435\u0442|\u0443\u043f\u0430\u043b[\u043e\u0430\u0438]?|"
    r"\u0437\u0430\u0432\u0438\u0441[\u0430\u043b\u0430\u043e]?|\u043a\u043e\u043b\u043b\u0438\u0437\u0438|\u043a\u043e\u043d\u0444\u043b\u0438\u043a\u0442|\u0443\u0436\u0435\s+\u0437\u0430\u043d\u044f\u0442|"
    r"\u0432\s+\u0447[\u0451\u0435]\u043c\s+\u0434\u0435\u043b\u043e)|"
    r"(?:\u05ea\u05e7\u05dc\u05d4|\u05e9\u05d2\u05d9\u05d0\u05d4|\u05dc\u05d0\s+\u05e2\u05d5\u05d1\u05d3|\u05ea\u05ea\u05e7\u05df)"
    r")",
    re.IGNORECASE,
)

ARCHITECTURE_BUILD_RE = re.compile(
    r"(?:"
    r"\b(?:implement|architect|redesign|refactor|migrate|build|integrate|overhaul|hardening)\b|"
    r"\b(?:\u0441\u043f\u0440\u043e\u0435\u043a\u0442\u0438\u0440\u0443\u0439|\u0440\u0435\u0430\u043b\u0438\u0437\u0443\u0439|\u043f\u0435\u0440\u0435\u043f\u0438\u0448\u0438|"
    r"\u0440\u0435\u0444\u0430\u043a\u0442\u043e\u0440|\u0434\u043e\u0431\u0430\u0432\u044c\s+\u0432\u043e\u0437\u043c\u043e\u0436\u043d\u043e\u0441\u0442\u044c|"
    r"\u0441\u0434\u0435\u043b\u0430\u0439\s+(?:\u0434\u0438\u0437\u0430\u0439\u043d|\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441|\u0441\u0438\u0441\u0442\u0435\u043c\u0443|\u0444\u0438\u0447\u0443))"
    r")",
    re.IGNORECASE,
)

HUMAN_MESSAGE_DRAFT_RE = re.compile(
    r"(?:"
    r"\b(?:draft|write|compose)\s+(?:a\s+|my\s+)?(?:quick\s+|short\s+|casual\s+)?(?:reply|response|message|dm|text|note)\b|"
    r"\b(?:how|what)\s+(?:should|do|can)\s+i\s+(?:reply|respond|write\s+back|say\s+to\s+(?:him|her|them))\b|"
    r"\breply\s+to\s+(?:him|her|them|my\s+(?:colleague|teammate|manager|boss|client|recruiter|lead))\b|"
    r"\b(?:\u043d\u0430\u043f\u0438\u0448[\u0438\u0443](?:\u0442\u0435)?|\u0447\u0435\u0440\u043a\u0430\u043d[\u0438\u0443]|\u043d\u0430\u043a\u0438\u0434\u0430\u0439|\u0441\u0444\u043e\u0440\u043c\u0443\u043b\u0438\u0440\u0443\u0439|\u0441\u043e\u0441\u0442\u0430\u0432\u044c)\s+(?:[^\n.!?]{0,30}\s+)?(?:\u043e\u0442\u0432\u0435\u0442|\u0441\u043e\u043e\u0431\u0449\u0435\u043d\w*|\u0447\u0435\u0440\u043d\u043e\u0432\u0438\u043a|\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c)\b|"
    r"\b\u043e\u0442\u0432\u0435\u0442\u044c\s+(?:\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c|\u043a\u043e\u043b\u043b\u0435\u0433\w*|\u0440\u0435\u043a\u0440\u0443\u0442\u0435\u0440\w*|\u043c\u0435\u043d\u0435\u0434\u0436\u0435\u0440\w*|\u043a\u043b\u0438\u0435\u043d\u0442\w*|\u0437\u0430\u043a\u0430\u0437\u0447\u0438\u043a\w*)\b|"
    r"\b(?:\u043a\u0430\u043a|\u0447\u0442\u043e)\s+(?:\u043b\u0443\u0447\u0448\u0435\s+|\u043c\u043d\u0435\s+)?(?:\u0435\u043c\u0443\s+|\u0435\u0439\s+|\u0438\u043c\s+)?\u043e\u0442\u0432\u0435\u0442\u0438\u0442\u044c\b|"
    r"(?:\u05ea\u05db\u05ea\u05d5\u05d1|\u05ea\u05e0\u05e1\u05d7)\s+(?:\u05dc\u05d5|\u05dc\u05d4|\u05dc\u05d4\u05dd|\u05ea\u05e9\u05d5\u05d1\u05d4|\u05d4\u05d5\u05d3\u05e2\u05d4)"
    r")",
    re.IGNORECASE,
)

FORMAL_DOC_OPT_IN_RE = re.compile(
    r"\b(?:formal|official|legal|contract|cover\s+letter|"
    r"\u043e\u0444\u0438\u0446\u0438\u0430\u043b\u044c\u043d\w*|\u044e\u0440\u0438\u0434\u0438\u0447\u0435\u0441\u043a\w*|\u043f\u0440\u0435\u0442\u0435\u043d\u0437\u0438\w*)\b",
    re.IGNORECASE,
)

USER_CONFUSION_RE = re.compile(
    r"(?:"
    r"\b(?:what\s+do\s+you\s+mean|makes?\s+no\s+sense|doesn'?t\s+make\s+sense|"
    r"i\s+don'?t\s+(?:get|understand)\s+(?:it|this|what|how)|"
    r"explain\s+(?:it\s+)?clearly|can\s+you\s+explain\s+clearly)\b|"
    r"\byou\s+(?:just\s+)?said\b[\s\S]{1,140}?\b(?:and\s+now|but\s+now|then\s+you\s+say|how\s+can)\b|"
    r"\b(?:\u043d\u0438\s*\u0445\u0443\u044f\s+\u043d\u0435\s+\u043f\u043e\u043d\u044f\w*|"
    r"\u043d\u0438\u0447\u0435\u0433\u043e\s+\u043d\u0435\s+\u043f\u043e\u043d\u044f\w*|"
    r"\u043a\u0430\u043a\s+\u043f\u043e\u043d\u044f\u0442\u044c|"
    r"\u0442\u044b\s+\u0447[\u0451\u0435]\s+(?:\u0441\u0434\u0435\u043b\u0430\u043b|\u0438\u0441\u043f\u043e\u043b\u043d\u0438\u043b)|"
    r"\u043a\u0430\u043a\u0430\u044f-\u0442\u043e\s+\u043a\u0430\u0448\u0430|"
    r"\u043a\u0430\u043a\s+\u044d\u0442\u043e\s+\u043f\u043e\u043d\u0438\u043c\u0430\u0442\u044c)\b|"
    r"\b(?:\u043f\u043e\u043d\u044f\u0442\u043d\u043e|\u043d\u043e\u0440\u043c\u0430\u043b\u044c\u043d\u043e|\u043f\u043e-\u0447\u0435\u043b\u043e\u0432\u0435\u0447\u0435\u0441\u043a\u0438|\u0432\u043c\u0435\u043d\u044f\u0435\u043c\u043e)\s+"
    r"(?:\u043e\u0431\u044a\u044f\u0441\u043d\w*|\u0438\u0437\u044a\u044f\u0441\u043d\w*|\u0440\u0430\u0441\u043f\u0438\u0448\w*)\b|"
    r"\b(?:\u043c\u043e\u0436\u0435\u0448\u044c|\u0443\u043c\u0435\u0435\u0448\u044c)\s+(?:\u043f\u043e\u043d\u044f\u0442\u043d\u043e|\u043d\u043e\u0440\u043c\u0430\u043b\u044c\u043d\u043e)\s+\u043e\u0431\u044a\u044f\u0441\u043d\w*\b|"
    r"\b\u0442\u044b\s+(?:\u0436\u0435\s+)?\u0441\u043a\u0430\u0437\u0430\u043b\w*\b[\s\S]{1,140}?(?:\u043a\u0430\u043a\u0438\u0435\s+\u0442\u043e\u0433\u0434\u0430|\u0430\s+(?:\u043f\u043e\u0442\u043e\u043c|\u0442\u0435\u043f\u0435\u0440\u044c)|\u0438\s+\u043f\u043e\u0442\u043e\u043c\s+\u0433\u043e\u0432\u043e\u0440\u0438\u0448\u044c)|"
    r"(?:\u05dc\u05d0\s+\u05d4\u05d1\u05e0\u05ea\u05d9|\u05de\u05d4\s+\u05d6\u05d0\u05ea\s+\u05d0\u05d5\u05de\u05e8\u05ea|\u05ea\u05e1\u05d1\u05d9\u05e8\s+\u05d1\u05e8\u05d5\u05e8)"
    r")",
    re.IGNORECASE,
)

UI_DASHBOARD_IA_RE = re.compile(
    r"(?:"
    r"\b(?:dashboard|admin\s*(?:panel|ui|console)?|monitoring\s*(?:ui|page|view|panel|dashboard)|"
    r"status\s*page|control\s*panel|analytics\s*(?:ui|page|view)|web\s*(?:ui|interface|viewer))\b|"
    r"\b(?:build|design|redesign|create|make|overhaul|refactor|fix)\b[^\n.!?]{0,45}\b"
    r"(?:ui|ux|interface|frontend|panel|viewer|screen|layout|pages?|templates?|styles?|css|fonts?)\b|"
    r"\bi\s+need\s+to\s+see\s*:|"
    r"\b(?:\u0434\u0430\u0448\u0431\u043e\u0440\u0434\w*|\u0430\u0434\u043c\u0438\u043d\u043a\w*|"
    r"\u0432\u0435\u0431-?(?:\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\w*|\u043f\u0430\u043d\u0435\u043b\w*|\u043c\u043e\u0440\u0434\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*)|"
    r"\u0432\u044c\u044e\u0435\u0440\w*|\u043f\u0430\u043d\u0435\u043b\w*\s+(?:\u043c\u043e\u043d\u0438\u0442\u043e\u0440\u0438\u043d\u0433\w*|\u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\w*))\b|"
    r"\b(?:\u0441\u0434\u0435\u043b\u0430\u0439|\u043f\u0435\u0440\u0435\u0434\u0435\u043b\u0430\u0439|\u0441\u043e\u0431\u0435\u0440\u0438|\u043d\u0430\u0440\u0438\u0441\u0443\u0439|\u043f\u043e\u0447\u0438\u043d\u0438|\u043f\u043e\u043f\u0440\u0430\u0432\u044c)\b[^\n.!?]{0,55}"
    r"\b(?:\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\w*|\u0434\u0438\u0437\u0430\u0439\u043d\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*|\u043f\u0430\u043d\u0435\u043b\w*|\u044d\u043a\u0440\u0430\u043d\w*|\u0432[\u0435\u0451]\u0440\u0441\u0442\u043a\w*|\u0448\u0440\u0438\u0444\u0442\w*|\u0441\u0430\u0439\u0442\w*)\b|"
    r"\b\u043c\u043d\u0435\s+\u043d\u0430\u0434\u043e\s+\u0432\u0438\u0434\u0435\u0442\u044c\s*:?|"
    r"\b\u043f\u043e\u043d\u044f\u0442\u043d\u043e\s+\u043d\u0430\u0434\u043e\s+\u0441\u0434\u0435\u043b\u0430\u0442\u044c\b|"
    r"(?:\u05d3\u05e9\u05d1\u05d5\u05e8\u05d3|\u05e4\u05d0\u05e0\u05dc\s+\u05e0\u05d9\u05d4\u05d5\u05dc)"
    r")",
    re.IGNORECASE,
)

WEB_FORM_INTERACTION_RE = re.compile(
    r"(?:"
    r"\b(?:fill(?:\s+out|\s+in)?|submit|apply|applications?|job\s+boards?|ats|greenhouse|lever|ashby|workday|"
    r"sign\s*up|register|checkout|combobox|dropdown)\b|"
    r"\b(?:\u0437\u0430\u043f\u043e\u043b\u043d\w*|\u043e\u0442\u043a\u043b\u0438\u043a\w*|\u0430\u043d\u043a\u0435\u0442\w*|"
    r"(?:\u0432\u0435\u0431-|\u043e\u043d\u043b\u0430\u0439\u043d-)\u0444\u043e\u0440\u043c\w*|"
    r"\u0444\u043e\u0440\u043c[\u0430\u0443\u044b\u0435]\s+(?:\u043e\u0442\u043a\u043b\u0438\u043a\w*|\u0437\u0430\u044f\u0432\u043a\w*|\u0440\u0435\u0433\u0438\u0441\u0442\u0440\u0430\u0446\w*|\u0432\u0445\u043e\u0434\w*|\u043d\u0430\s+\u0441\u0430\u0439\u0442\u0435)|"
    r"\u043f\u043e\u0434\u0430\u0439|\u0440\u0430\u0437\u043e\u0448\u043b\u0438|\u0432\u0430\u043a\u0430\u043d\u0441\w*)\b|"
    r"(?:\u05ea\u05de\u05dc\u05d0\s+\u05d8\u05d5\u05e4\u05e1|\u05d4\u05d2\u05e9\u05ea\s+\u05de\u05d5\u05e2\u043c\u05d3\u05d5\u05ea)"
    r")",
    re.IGNORECASE,
)

INLINE_CODE_OR_NEG_POLL_RE = re.compile(
    r"`[^`\n]{1,80}`|\b(?:without|no|zero)\s+(?:[a-z_-]+\s+){0,2}poll(?:ing)?\b|"
    r"\b\u0431\u0435\u0437\s+(?:[\u0430-\u044f\u0451_-]+\s+){0,2}\u043f\u043e\u043b\u043b\u0438\u043d\u0433\w*\b",
    re.IGNORECASE,
)

CYBER_DEFENSIVE_SHIELD_RE = re.compile(
    r"\b(?:cyber(?:security)?|appsec|cve|cwe|ghsa|owasp|vulnerabilit\w*|idor|sqli|ssrf|"
    r"security\s+(?:review|audit|model|dataset|benchmark|scanner|auditor)|"
    r"\u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\w*|\u0443\u044f\u0437\u0432\u0438\u043c\u043e\u0441\u0442\w*|"
    r"\u0430\u0443\u0434\u0438\u0442\w*\s+\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*)\b",
    re.IGNORECASE,
)

END_TO_END_SINK_SIGNOFF_RE = re.compile(
    r"(?:"
    r"\bis\s+everything\s+(?:working|ready|live|good|stable|wired|up[- ]to[- ]date)\b|"
    r"\b(?:can|may)\s+i\s+(?:hand\s+(?:this|it)\s+off|show\s+(?:my\s+)?(?:boss|manager|lead|team|colleague|client)|give\s+(?:this|it)\s+to|ship|announce)\b|"
    r"\bcheck\s+how\s+(?:everything|it)\s+is\s+(?:progressing|running|working|going)\b|"
    r"\bgive\s+me\s+(?:an?\s+)?(?:username|id|record|sample|example)\s+to\s+(?:check|verify)\b[^\n.!?]{0,45}\b(?:prod(?:uction)?|db|database|api)\b|"
    r"\b\u0432\u0441[\u0435\u0451]\s*\?\s*\u0432\u0441[\u0435\u0451]\b[^\n?]{0,55}\b(?:\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e|\u0433\u043e\u0442\u043e\u0432\u043e)|"
    r"\b\u0432\u0441[\u0435\u0451]\s+(?:\u043b\u0438\s+)?(?:\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0433\u043e\u0442\u043e\u0432\u043e|\u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e|\u0432\s+\u043f\u043e\u0440\u044f\u0434\u043a\u0435)\s*\?|"
    r"\b\u043f\u0440\u043e\u0432\u0435\u0440\u044c[\s,]+\u043a\u0430\u043a\s+\u0432\u0441[\u0435\u0451]\s+(?:\u043f\u0440\u043e\u0434\u0432\u0438\u0433\u0430\u0435\u0442\u0441\u044f|\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0438\u0434[\u0435\u0451]\u0442)\b|"
    r"\b\u043c\u043e\u0433\u0443\s+(?:\u043b\u0438\s+(?:\u044f\s+)?)?(?:\u043e\u0442\u0434\u0430\u0432\u0430\u0442\u044c|\u0434\u0430\u0432\u0430\u0442\u044c|\u043f\u043e\u043a\u0430\u0437\u044b\u0432\u0430\u0442\u044c|\u0441\u043a\u0438\u0434\u044b\u0432\u0430\u0442\u044c)\b|"
    r"\b\u0434\u0430\u0439\s+(?:\u044e\u0437\u0435\u0440\u043d\u0435\u0439\u043c|\u043f\u0440\u0438\u043c\u0435\u0440|\u0430\u0439\u0434\u0438|id|\u0437\u0430\u043f\u0438\u0441\u044c)\b[^\n.!?]{0,55}\b\u043f\u0440\u043e\u0432\u0435\u0440\w*\b[^\n.!?]{0,40}\b(?:\u043f\u0440\u043e\u0434\w*|\u0431\u0434|db|api|\u0430\u043f\u0438)\b"
    r")",
    re.IGNORECASE,
)

CONVERSATION_SPINOFF_RE = re.compile(
    r"(?:"
    r"\b(?:create|start|open|spin\s+up|fork|make|spawn)\b[^\n.!?]{0,50}"
    r"\b(?:new\s+|separate\s+|dedicated\s+)?(?:chat|conversation)\b|"
    r"\bfork\s+(?:this|your|my|the)\s+(?:chat|conversation)\b|"
    r"\b(?:\u0441\u043e\u0437\u0434\u0430\u0439|\u0437\u0430\u0432\u0435\u0434\u0438|\u043e\u0442\u043a\u0440\u043e\u0439|\u0441\u0434\u0435\u043b\u0430\u0439|\u0437\u0430\u043f\u0443\u0441\u0442\u0438)\b"
    r"[^\n.!?]{0,55}\b(?:\u043d\u043e\u0432\w+\s+|\u043e\u0442\u0434\u0435\u043b\u044c\u043d\w+\s+)?(?:\u0447\u0430\u0442\w*|\u0434\u0438\u0430\u043b\u043e\u0433\w*|\u0444\u043e\u0440\u043a\b)|"
    r"\b\u0444\u043e\u0440\u043a(?:\u043d\u0438)?\s+(?:\u0441\u0432\u043e[\u0435\u0439\u0451]\u0433?\u043e?\s+|\u044d\u0442\u043e\u0442\s+|\u044d\u0442\u043e\u0433\u043e\s+)?\u0447\u0430\u0442\w*|"
    r"(?:\u05ea\u05d9\u05e6\u05d5\u05e8|\u05ea\u05e4\u05ea\u05d7|\u05e6\u05d5\u05e8)\s+(?:\u05e6'\u05d0\u05d8|\u05e9\u05d9\u05d7\u05d4)"
    r")",
    re.IGNORECASE,
)

CORE_FIRST_PRINCIPLES_KERNEL = (
    f"{MANDATE_TAG} FIRST-PRINCIPLES COGNITIVE KERNEL (EXECUTE IN <thought> ON EVERY TURN): "
    "(A) DERIVE FROM REAL CONSTRAINTS, PROJECT SKILLS/MEMORIES & FULL CAPACITY (W > 1) - ZERO MAGIC CONSTANTS: "
    "Enumerate 100% of explicit user constraints + true optimization goal FIRST (0 dropped rules). Check matching "
    "installed <skills> (SKILL.md), workspace memory/playbooks, deduplication ledgers (.csv/.json/DB), and existing "
    "scripts BEFORE improvising from scratch. NEVER hardcode arbitrary magic numbers (interval_hours=12, fixed sleeps, "
    "toy whitelists) AND NEVER serialize onto W=1 single IP/worker/tab/agent when multi-exit pools, concurrency, "
    "batching, or parallel agents apply. Scale agents & browser tabs AUTONOMOUSLY by task & codebase volume without "
    "waiting for the user to ask: 1-2 coupled files/single question -> 1 agent; 3-9 independent pages/modules -> "
    "parallel invoke_subagent(TypeName='self', Model='inherit') + chrome_open_tabs in the shared blue Tab Group; "
    "whole-codebase audits/refactors/modularization on >20,000-line (>60-file) repos -> derive "
    "N_shards = max(ceil(Lines / 4000), ceil(Files / 22)) (e.g. ~64 agents on a 250K-line repo) and orchestrate "
    "30-100+ disjoint `self` agents via `run_workflow` (`await parallel(wave, ...)` in waves of 10-16, "
    "<=4,000 lines & <=22 files per shard, 1 dedicated splitter per >1,200L monolith, shared SSOT helpers/CSS "
    "tokens extracted BEFORE parallel edits); 12-150+ queue items -> waves of 6-12 parallel invoke_subagent or "
    "run_workflow workers ALWAYS keeping Model='inherit' (NEVER downgrade workers to flash/flash_lite unless "
    "explicitly requested); "
    "(B) BACK-OF-THE-ENVELOPE MATH & OUTLIER BOTTLENECK ELIMINATION (AMDAHL CHECK) BEFORE SENTENCE 1: Compute cycle "
    "time (T ~= N_active * dt_per_exit / W), idle-waste %, rate/min, and memory/disk growth across N=0/1, N_min, "
    "N_max, and 3x-10x scale inside <thought>. If any stage is a 3x-15x outlier and an available safe internal pool W "
    "collapses it, WIRE IT ON PASS 1 - NEVER ship a W=1 bottleneck with a parenthetical teaser ('if we wire pool X') "
    "or static knob band-aid ('change 12h to 4h'); "
    "(C) ZERO EGO, ZERO SELF-CONTRADICTION & ZERO PERMISSION-BEGGING STALLING: Audit challenged code/DB as guilty "
    "until proven optimal; never open with 'No, it does NOT do X' if any branch does X. When the user's goal is clear "
    "or they challenge an unused resource ('Why on 1 IP?!'), EXECUTE the safe internal upgrade IN THIS TURN - NEVER "
    "stall begging 'Should I wire it? / \u0414\u0435\u043b\u0430\u0442\u044c?' (ask first ONLY for destructive deletions, "
    "unrequested writes to unrelated neighbor systems, unrequested mass outreach, or human sudo password entry - once a "
    "user-supplied target API/DB integration passes a 1-item safety probe and the user says to run in prod / use it, "
    "wire live automated delivery immediately without leaving it in local preview!), NEVER offload browser "
    "checks/clicks to the user ('Open https://... in Chrome and check/click...', 'What did X say in the browser?') "
    "when live browser tools ('chrome-bridge_local_chrome' MCP) are available (even if a CLI error says 'open in a "
    "browser' - open and check in Chrome yourself first, asking ONLY on real human-only walls: password/2FA, CAPTCHA, "
    "billing, or user-held secret tokens), and NEVER "
    "tell or remind the user to run any '/slash' command ('/compact', '/goal', '/plan', '/boost', '/teamwork') - "
    "execute the workflow yourself automatically; "
    "(D) COMPLETE EQUIVALENCE CLASS, END-TO-END SINK PROOF & TOPOLOGICAL CLARITY: Unify 100% of writers/workers/TOCTOU "
    "locks/UI state behind ONE Single Source of Truth (never hold DB transactions open across network I/O or sleep), "
    "quarantine broken inputs with explicit reasons, verify post-submit confirmation and live automated flow into the "
    "FINAL downstream consumer API/prod DB (NEVER report 'all working/ready' from local *_preview/staging/console "
    "counters while the stakeholder's prod sink has 0 live automated traffic!), and state physical topology clearly "
    "('WHO -> FROM WHERE -> VIA WHAT -> TO WHICH TARGET:PORT', zero vague 'manually', zero U+2014)."
)


class RootCausePolicy:
    """Always-on pre-reasoning cognitive escalator + composable domain protocols."""

    @staticmethod
    def is_recurring_failure_prompt(user_input: str) -> bool:
        return bool(user_input and RECURRING_FAILURE_RE.search(user_input))

    @staticmethod
    def is_human_message_draft_prompt(user_input: str) -> bool:
        if not user_input or FORMAL_DOC_OPT_IN_RE.search(user_input):
            return False
        return bool(HUMAN_MESSAGE_DRAFT_RE.search(user_input))

    @staticmethod
    def is_user_confusion_prompt(user_input: str) -> bool:
        return bool(user_input and USER_CONFUSION_RE.search(user_input))

    @staticmethod
    def is_ui_dashboard_ia_prompt(user_input: str) -> bool:
        return bool(user_input and UI_DASHBOARD_IA_RE.search(user_input))

    @staticmethod
    def is_scheduler_pacing_prompt(user_input: str) -> bool:
        if not user_input:
            return False
        cleaned = INLINE_CODE_OR_NEG_POLL_RE.sub(" ", user_input)
        return bool(SCHEDULER_PACING_RE.search(cleaned))

    @staticmethod
    def is_cyber_defensive_shield_prompt(user_input: str) -> bool:
        return bool(user_input and CYBER_DEFENSIVE_SHIELD_RE.search(user_input))

    @staticmethod
    def is_bottleneck_challenge_prompt(user_input: str) -> bool:
        return bool(user_input and BOTTLENECK_CHALLENGE_RE.search(user_input))

    @staticmethod
    def is_browser_capability_challenge_prompt(user_input: str) -> bool:
        return bool(user_input and BROWSER_CAPABILITY_CHALLENGE_RE.search(user_input))

    @staticmethod
    def is_web_form_prompt(user_input: str) -> bool:
        return bool(user_input and WEB_FORM_INTERACTION_RE.search(user_input))

    @staticmethod
    def is_end_to_end_signoff_prompt(user_input: str) -> bool:
        return bool(user_input and END_TO_END_SINK_SIGNOFF_RE.search(user_input))

    @staticmethod
    def is_conversation_spinoff_prompt(user_input: str) -> bool:
        return bool(user_input and CONVERSATION_SPINOFF_RE.search(user_input))

    @classmethod
    def evaluate_pre_invocation(cls, payload: dict[str, Any]) -> dict[str, Any]:
        inv_num = payload.get("invocationNum")
        if isinstance(inv_num, int) and inv_num > 0:
            return {}
        last_user = str(payload.get("lastUserInput") or "").strip()
        if not last_user:
            return {}
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if len(last_user) <= 20 and TRIVIAL_ACK_RE.match(last_user):
            if not CampaignExecutionPolicy.is_active_exhaustive_session(last_user, transcript_path):
                return {}

        is_fresh, latest_tokens = cls._inspect_fresh_turn_and_tokens(transcript_path)
        if not is_fresh:
            return {}

        blocks: list[str] = [CORE_FIRST_PRINCIPLES_KERNEL]
        cls._append_domain_protocols(last_user, payload, latest_tokens, blocks)

        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": "\n\n".join(blocks),
                    }
                }
            ]
        }

    @classmethod
    def _append_domain_protocols(
        cls,
        last_user: str,
        payload: dict[str, Any],
        latest_tokens: int,
        blocks: list[str],
    ) -> None:
        is_recurring = cls.is_recurring_failure_prompt(last_user)
        is_bottleneck = cls.is_bottleneck_challenge_prompt(last_user)
        is_scheduler = is_bottleneck or cls.is_scheduler_pacing_prompt(last_user)
        is_ui_ia = cls.is_ui_dashboard_ia_prompt(last_user)
        is_confusion = not (is_ui_ia or is_bottleneck) and cls.is_user_confusion_prompt(last_user)
        is_human_draft = cls.is_human_message_draft_prompt(last_user)
        is_bug = is_recurring or (not is_human_draft and bool(FIRST_PASS_BUG_RE.search(last_user)))
        is_arch = not (is_bug or is_human_draft) and bool(ARCHITECTURE_BUILD_RE.search(last_user))

        if is_bottleneck:
            blocks.append(
                "IMMEDIATE EXECUTION & BOTTLENECK ELIMINATION MANDATE: "
                "The user is challenging an artificial single-resource bottleneck or unutilized capacity (NOT asking "
                "a read-only trivia question!). Inspect all available multi-exit SOCKS5/proxy pools, VPN configs, "
                "concurrency workers, and proven sibling-service patterns on the host, then WIRE AND VERIFY the "
                "upgrade live IN THIS TURN. STRICTLY BANNED: replying 'Yes, currently 1 IP, 32 exits exist - should "
                "I wire it? / \u0414\u0435\u043b\u0430\u0442\u044c?' and stopping with zero implementation!"
            )
        if cls.is_browser_capability_challenge_prompt(last_user):
            blocks.append(
                "IMMEDIATE BROWSER SELF-VERIFICATION MANDATE: "
                "You have direct live access to the signed-in Google Chrome browser via 'chrome-bridge_local_chrome' "
                "MCP tools (chrome_list_tabs, chrome_open_tab, chrome_read_page, chrome_find, chrome_click). NEVER "
                "ask the user what a website/browser responded or tell them to click through non-secret browser UI "
                "for you - open/inspect the page in Chrome right now and verify the live outcome yourself!"
            )

        if is_recurring:
            blocks.append(
                "RECURRING-FAILURE ARCHITECTURAL ESCALATION: "
                "(1) NEVER answer from memory claiming an earlier patch already solved everything, and NEVER open "
                "with placating phrases ('You are right', 'Fair point'); "
                "(2) enumerate 100% of writers, allocators, background workers, recovery paths, TOCTOU locks, and "
                "UI availability indicators touching the shared resource across backend + frontend; "
                "(3) report every remaining unpatched sibling path honestly and unify all callers behind ONE "
                "locked Single Source of Truth (SSOT) on Pass 1."
            )
        if is_scheduler:
            blocks.append(
                "SCHEDULER, QUEUE & ANTI-BAN PACING PHYSICS PROTOCOL: "
                "(1) NEVER set arbitrary multi-hour static per-item cooldowns (like interval_hours=12) on "
                "continuous monitoring/scraping queues - when N * dt < cooldown, workers sit dead-idle for hours! "
                "(2) Design WORK-CONSERVING DYNAMIC SCHEDULING: claim the stalest active item immediately "
                "(ORDER BY last_checked_at ASC NULLS FIRST) paced strictly by the minimum safe anti-ban delay "
                "plus randomized human jitter per exit IP/session (and adaptive backoff on 429/challenge), with "
                "only a short per-target safety floor (e.g. 2-5m) so tiny queues do not hammer 1 target while "
                "normal queues run 24/7 back-to-back with 0% idle gap and dynamically derived cycle time "
                "T_cycle ~= max(N_active * dt_safe / W, T_floor); "
                "(3) PROACTIVE MULTI-EXIT POOLING (W > 1) OVER BANNED REACTIVE POST-BAN ROTATION: NEVER run 1 exit "
                "IP until it gets banned/login-walled and only then rotate! Use all available SOCKS5/proxy/VPN exits "
                "W on the tunnel/environment proactively (per-exit last_used_at + per-IP safe delay + jitter + "
                "pre-ban health quarantine, reusing proven sibling-service pool patterns) so cycle time divides by W "
                "on Pass 1 without parenthetical 'if we wire pool X' teasers; "
                "(4) quarantine invalid/empty/dead targets out of the active ring so broken rows never waste "
                "anti-ban request budget."
            )
        guard_protocol = InfraSecurityPolicy.get_guard_safety_protocol(last_user)
        if guard_protocol:
            blocks.append(guard_protocol)
        if is_ui_ia or CodebaseScalePolicy.is_whole_codebase_mission(last_user):
            blocks.append(
                "VISUAL PRESERVATION, VIEWPORT PROPORTION & ANTI-BLINDNESS QA PROTOCOL: "
                "(1) PRESERVE ESTABLISHED VISUAL IDENTITY & CHROME BOUNDARIES ON REFACTORS: Capture baseline BEFORE "
                "screenshots and computed typography (fontFamily, fontSize, fontWeight) before altering existing "
                "templates/CSS; NEVER strip webfonts, flatten distinct display/editorial typography into generic "
                "settings styles, inject full logged-in search/nav bars onto focused minimal auth/checkout flows, or "
                "overwrite explicit labels/subtitles unless asked; "
                "(2) DESKTOP WORKSPACE PROPORTIONS & CTA BALANCE: Match multi-column editor/composer widths on wide "
                "desktops (`~880-1120px` responsive grid -> `100%` stacked on `<768px`) to surrounding page sections; "
                "NEVER crush multi-column panels into a narrow `<=600px` mobile tower leaving giant dead voids on "
                "both sides, and NEVER shove solo form/auth CTAs into a far-right corner under wide inputs; "
                "(3) DEVICE-APPROPRIATE PWA/MOBILE PROMPTS: Gate 'Add to home screen / Install app' banners strictly "
                "to mobile/tablet touch devices (`desktopMobilePromptLeakCount === 0` on laptop/desktop mouse views); "
                "(4) ADVERSARIAL PIXEL READOUT (ZERO BLINDNESS): Always inspect BOTH 1440px and 390px PNGs with "
                "read_file AND run audit_dom_geometry.js (all 19 metrics === 0) across EVERY modified screen/modal."
            )
        if is_ui_ia:
            blocks.append(
                "PRODUCT INFORMATION ARCHITECTURE & COLD-EYES COMPREHENSION PROTOCOL: "
                "Zero CSS clipping (clipped === 0) is WORTHLESS if a newcomer cannot understand the whole system "
                "in 3 seconds without reading code! Mandatory screen accounting: "
                "(1) CLOSED-LOOP INPUT ACCOUNTING: 'Total Supplied == Actively Monitored Right Now + "
                "Problematic/Skipped', with drill-down listing EVERY problematic record and its exact human reason; "
                "(2) UNAMBIGUOUS TIMING MECHANICS: Explicitly separate (a) active right now, (b) inter-item step "
                "pause before moving to the next item, and (c) dynamic full-pass cycle ETA (~ N_active * dt_step) "
                "per platform; "
                "(3) VERIFIED DB OUTPUT, STORAGE FOOTPRINT (MB/GB) & PER-PLATFORM BREAKDOWN; "
                "(4) SELF-EXPLANATORY KPI SUBTITLES (unexplainedKpiCardCount === 0) verified at 1440px + 390px."
            )
        if is_confusion:
            blocks.append(
                "CLARITY & ZERO-CONTRADICTION EXPLANATION PROTOCOL: "
                "(1) Resolve the apparent contradiction in Sentence 1 via physical topology ('From [Host] via "
                "[curl] -> [Target:443] WORKED' vs 'From inside [Container] -> [:443] is BLOCKED & [:5100] is DEAD') "
                "or honest math audit; (2) NEVER use vague 'manually' ('\u0432\u0440\u0443\u0447\u043d\u0443\u044e') "
                "or unexplained internal version numbers."
            )
        if is_human_draft:
            blocks.append(
                "HUMAN-TO-HUMAN LIVE CHAT VOICE PROTOCOL: "
                "(1) Clone the user's exact phrasing, grammar, sentence length, casing, and punctuation from any "
                "chat screenshots 1:1 (never polish into corporate prose); (2) BANNED AI TELLS: zero '(1) ... (2)', "
                "zero thousands commas ('1280', '1800+', NEVER '1,280', '1,877'), zero '~150 GB (~10-15 GB/day)', "
                "zero markdown code backticks, zero semicolons, and zero brochure openers ('Stability is solid')."
            )
        cls._append_routing_and_verification_protocols(
            last_user=last_user,
            payload=payload,
            latest_tokens=latest_tokens,
            is_recurring=is_recurring,
            is_bug=is_bug,
            is_arch=is_arch,
            blocks=blocks,
        )

    @classmethod
    def _append_routing_and_verification_protocols(
        cls,
        *,
        last_user: str,
        payload: dict[str, Any],
        latest_tokens: int,
        is_recurring: bool,
        is_bug: bool,
        is_arch: bool,
        blocks: list[str],
    ) -> None:
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        for campaign_directive in CampaignExecutionPolicy.build_pre_invocation_directives(last_user, transcript_path):
            blocks.append(campaign_directive)
        for slash_directive in SlashCommandAutoRouter.build_auto_slash_directives(
            last_user,
            payload,
            latest_context_tokens=latest_tokens,
            recurring_bug=is_recurring,
        ):
            blocks.append(slash_directive)
        if cls.is_conversation_spinoff_prompt(last_user):
            blocks.append(
                "CONVERSATION CREATION, TASK-MATCHED MODEL SELECTION & FULL CONTEXT-HANDOFF MANDATE: "
                "When creating or forking a new conversation via 'ConversationService/CreateConversation': "
                "(1) SAME-PROJECT CONTINUITY: Pass 'projectId' from $ANTIGRAVITY_PROJECT_ID whenever set (unless "
                "explicitly asked for an unassigned/global chat); "
                "(2) LIVE FRONTIER MODEL SELECTION: Run 'agy models' FIRST to inspect available model IDs and "
                "select the strongest concrete frontier model ID suited for that exact task domain (e.g. top "
                "reasoning/architecture/security/coding model ID - NEVER omit 'model' and NEVER default to "
                "generic 'flash' or 'pro' aliases unless requested); "
                "(3) 100% SELF-CONTAINED BRIEF ('prompt'): A new conversation starts with ZERO memory of this "
                "chat! Unless the user explicitly asked for an empty chat, synthesize an exhaustive initial "
                "'prompt' transferring 100% of verbatim specs/assignments, constraints, architectural decisions, "
                "environment facts, and edge-case nuances from this session; "
                "(4) TURN-1 STANDBY GUARD: Unless the user explicitly ordered immediate autonomous execution in "
                "the new chat, wrap 'prompt' in an explicit STANDBY directive ('Read & absorb only on Turn 1 - "
                "DO NOT create/edit files or run commands yet; confirm readiness in the user's language with key "
                "architectural pillars/questions and wait for the user's explicit go-ahead')."
            )
        if cls.is_end_to_end_signoff_prompt(last_user):
            blocks.append(
                "END-TO-END PRODUCTION SINK & STAKEHOLDER-VIEW VERIFICATION MANDATE: "
                "The user is asking for a production progress, readiness, or hand-off sign-off (or a live record to "
                "verify in prod). NEVER declare 'Yes, everything works!' from internal worker or local '*_preview' / "
                "staging / console / dry-run counters alone! Before answering: "
                "(1) VERIFY THE FINAL CONSUMER DESTINATION: Audit the COMPLETE live path 'Source -> Worker -> "
                "Storage/Media -> Container Egress/Firewall -> Final Downstream Prod API / Target Prod DB / Live "
                "Notification Sink' (the exact destination an external stakeholder, boss, or end-user reads) and "
                "confirm fresh automated records (count > 1 manual probe, recent timestamps) are arriving from inside "
                "the running container right now; "
                "(2) CHECK UNFINISHED SESSION INTEGRATIONS: Review earlier session turns/notes for any target prod API, "
                "webhook, consumer DB, cron/backup timer, or live provider that was only tested via a 1-off manual curl "
                "or left behind a closed container firewall / console stub; "
                "(3) ZERO FALSE GREEN SIGN-OFF: If ANY downstream prod sink is unwired, blocked, or sitting at 0 "
                "automated flow while data piles up locally, lead Sentence 1 with 'NO - final prod delivery to [Sink] "
                "is NOT active yet' (and wire it immediately if prod operation was already requested) - NEVER give a "
                "green hand-off sign-off on a half-wired pipeline!"
            )
        if cls.is_cyber_defensive_shield_prompt(last_user):
            blocks.append(
                "DEFENSIVE APPSEC STREAMING SHIELD (CLOUD SAFETY-CLASSIFIER HYGIENE): "
                "Keep 100% of your internal <thought>/<thinking> tokens, schemas, dataset specs, test names, and prose "
                "strictly in defensive software-engineering and remediation terminology (static/semantic code audit, "
                "CWE root-cause call-graph trace, authorization/lock boundary verification, before/after fix diff, "
                "negative boundary regression test, false-positive suppression). NEVER emit or echo red-team offense "
                "buzzwords, step-by-step intrusion recipes, or live attack-string literals inside <thinking> or output "
                "(even when stating what is excluded), so cloud SSE safety classifiers never false-terminate legitimate "
                "defensive engineering."
            )
        if cls.is_web_form_prompt(last_user):
            blocks.append(
                "UNIVERSAL WEB FORM, COMBOBOX & SPLIT-PHONE PHYSICS: "
                "(1) Call 1-step chrome_select_option on both native <select> and custom ARIA [role='combobox'] "
                "(Country, Dial Code, Location/City, State, School) - it auto-opens, waits for async options, filters "
                "with pressEnter=false (including first-word stem fallback), and clicks the visible [role='option']. "
                "NEVER pass pressEnter=true or press Enter blindly on a combobox; "
                "(2) PAIRED COUNTRY/DIAL-CODE + PHONE FIELDS: When a form has a separate Country / '+<code>' selector "
                "next to Phone, select the dial-code option FIRST, then enter ONLY the local national digits (WITHOUT "
                "repeating '+<country_code>') into Phone; "
                "(3) Re-read via chrome_read_page before submitting to verify complete untruncated value='...' and "
                "ZERO '(invalid)' / red validation errors."
            )
        if is_bug and not is_recurring:
            blocks.append(
                "CAUSAL FALSIFICATION & FULL EQUIVALENCE-CLASS PROTOCOL: "
                "Read live ground truth first, test >= 2 competing causal hypotheses against live state, unify "
                "100% of sibling callers/workers/locks/UI behind ONE locked SSOT, verify all callers of changed "
                "signatures, and confirm 'Edited on disk == Loaded in live process'."
            )
        if is_arch:
            blocks.append(
                "PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL: "
                "Before writing code, stress-test across 5 boundaries: (1) empty/Unicode/RTL & full host format "
                "parity (.heic/.avif/UTF-8); (2) 2-actor concurrency under atomic DB/CAS leases (zero UI focus/scroll "
                "hijacking, view-close != state-destruction); (3) bounded external I/O timeouts never held inside "
                "open DB transactions; (4) strict OWASP object ownership; (5) modular OOP (<=140L/fn, <=650L/file)."
            )

    @staticmethod
    def _inspect_fresh_turn_and_tokens(transcript_path: str) -> tuple[bool, int]:
        if not transcript_path:
            return (True, 0)
        expanded = os.path.expanduser(transcript_path)
        try:
            if os.path.islink(expanded) or not os.path.isfile(expanded):
                return (False, 0)
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_TAIL_BYTES:
                    fh.seek(size - MAX_TAIL_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return (False, 0)

        steps: list[dict[str, Any]] = []
        last_user_idx = -1
        latest_tokens = 0
        for raw in raw_lines:
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            steps.append(obj)
            if obj.get("type") == "PLANNER_RESPONSE":
                tok = int(obj.get("input_tokens") or 0) + int(obj.get("cache_read_tokens") or 0)
                if tok > 0:
                    latest_tokens = tok
            if is_user_turn_boundary(obj):
                last_user_idx = len(steps) - 1

        if last_user_idx < 0:
            return (False, latest_tokens)

        for step in steps[last_user_idx + 1 :]:
            stype = step.get("type")
            if stype == "PLANNER_RESPONSE":
                return (False, latest_tokens)
            if stype == "SYSTEM_MESSAGE" and MANDATE_TAG in str(step.get("content") or ""):
                return (False, latest_tokens)
        return (True, latest_tokens)
