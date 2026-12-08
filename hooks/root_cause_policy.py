"""
Universal First-Principles Cognitive Escalation Engine (RootCausePolicy):
1. Recurring-Failure Escalation: Forces full-codebase caller/lock/UI sweeps and forbids memory-only excuses.
2. Causal Falsification & SSOT Bug Protocol: Forces >=2 competing hypotheses, discriminating live probes,
   and 100% sibling-caller / TOCTOU / UI-parity resolution on Pass 1.
3. Principal Architecture & Adversarial Pre-Edit Simulation: Forces boundary, concurrency, partial-failure,
   OWASP ownership, and adaptive UX simulation before writing complex features or refactors.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from models import is_user_turn_boundary

MANDATE_TAG = "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]"
MAX_TAIL_BYTES = 262144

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
    r"\b(?:\u043e\u043f\u044f\u0442\u044c|\u0441\u043d\u043e\u0432\u0430)\s+(?:\u0442\u0430\u043a\u0430\u044f\s+\u0436\u0435|\u0442\u0430\s+\u0436\u0435|\u044d\u0442\u0430\s+\u0436\u0435|\u0443\u043f\u0430\u043b|\u0441\u043b\u043e\u043c\u0430\u043b|\u043d\u0435\s+\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0432\u044b\u043b\u0435\u0437))|"
    r"(?:\u05e9\u05d5\u05d1\s+\u05d0\u05d5\u05ea\u05d4\s+(?:\u05e9\u05d2\u05d9\u05d0\u05d4|\u05ea\u05e7\u05dc\u05d4)|\u05db\u05de\u05d4\s+\u05e4\u05e2\u05de\u05d9\u05dd\s+\u05ea\u05d9\u05e7\u05e0\u05ea)"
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
    r"\b(?:build|design|redesign|create|make|overhaul)\b[^\n.!?]{0,45}\b(?:ui|interface|frontend|panel|viewer|screen)\b|"
    r"\bi\s+need\s+to\s+see\s*:|"
    r"\b(?:\u0434\u0430\u0448\u0431\u043e\u0440\u0434\w*|\u0430\u0434\u043c\u0438\u043d\u043a\w*|"
    r"\u0432\u0435\u0431-?(?:\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\w*|\u043f\u0430\u043d\u0435\u043b\w*|\u043c\u043e\u0440\u0434\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*)|"
    r"\u0432\u044c\u044e\u0435\u0440\w*|\u043f\u0430\u043d\u0435\u043b\w*\s+(?:\u043c\u043e\u043d\u0438\u0442\u043e\u0440\u0438\u043d\u0433\w*|\u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\w*))\b|"
    r"\b(?:\u0441\u0434\u0435\u043b\u0430\u0439|\u043f\u0435\u0440\u0435\u0434\u0435\u043b\u0430\u0439|\u0441\u043e\u0431\u0435\u0440\u0438|\u043d\u0430\u0440\u0438\u0441\u0443\u0439)\b[^\n.!?]{0,45}"
    r"\b(?:\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\w*|\u0434\u0438\u0437\u0430\u0439\u043d\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*|\u043f\u0430\u043d\u0435\u043b\w*|\u044d\u043a\u0440\u0430\u043d\w*)\b|"
    r"\b\u043c\u043d\u0435\s+\u043d\u0430\u0434\u043e\s+\u0432\u0438\u0434\u0435\u0442\u044c\s*:?|"
    r"\b\u043f\u043e\u043d\u044f\u0442\u043d\u043e\s+\u043d\u0430\u0434\u043e\s+\u0441\u0434\u0435\u043b\u0430\u0442\u044c\b|"
    r"(?:\u05d3\u05e9\u05d1\u05d5\u05e8\u05d3|\u05e4\u05d0\u05e0\u05dc\s+\u05e0\u05d9\u05d4\u05d5\u05dc)"
    r")",
    re.IGNORECASE,
)


class RootCausePolicy:
    """Elevates first-turn reasoning to causal falsification, full SSOT sweeps, and pre-edit simulation."""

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

    @classmethod
    def evaluate_pre_invocation(cls, payload: dict[str, Any]) -> dict[str, Any]:
        last_user = str(payload.get("lastUserInput") or "").strip()
        if not last_user:
            return {}

        is_recurring = cls.is_recurring_failure_prompt(last_user)
        is_ui_ia = not is_recurring and cls.is_ui_dashboard_ia_prompt(last_user)
        is_confusion = not (is_recurring or is_ui_ia) and cls.is_user_confusion_prompt(last_user)
        is_human_draft = not (is_recurring or is_ui_ia or is_confusion) and cls.is_human_message_draft_prompt(last_user)
        is_bug = is_recurring or (
            not (is_ui_ia or is_confusion or is_human_draft) and bool(FIRST_PASS_BUG_RE.search(last_user))
        )
        is_arch = not (is_bug or is_ui_ia or is_confusion or is_human_draft) and bool(
            ARCHITECTURE_BUILD_RE.search(last_user)
        )
        if not (is_bug or is_arch or is_ui_ia or is_confusion or is_human_draft):
            return {}

        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not cls._is_fresh_uninjected_user_turn(transcript_path):
            return {}

        if is_recurring:
            directive = (
                f"{MANDATE_TAG} RECURRING-FAILURE ARCHITECTURAL ESCALATION: "
                "Previous point-fixes patched a single symptom/caller while leaving sibling code paths, "
                "concurrency locks, or UI state out of sync. Mandatory protocol on this turn: "
                "(1) NEVER answer from memory claiming an earlier patch already solved everything, and "
                "NEVER open with placating phrases ('You are right', 'Fair point'); "
                "(2) run a full-subsystem symbol/caller scan across backend, background tasks/workers, "
                "AND frontend UI to enumerate 100% of writers, allocators, validators, recovery paths, "
                "and UI controls touching the shared resource/state; "
                "(3) check TOCTOU concurrency windows (ensure check-and-claim runs inside an atomic "
                "lock/transaction) and check whether the UI advertises slots/actions as available when "
                "another layer holds them; "
                "(4) report every remaining unpatched sibling path honestly and unify all callers behind "
                "ONE Single Source of Truth (SSOT) on Pass 1."
            )
        elif is_ui_ia:
            directive = (
                f"{MANDATE_TAG} PRODUCT INFORMATION ARCHITECTURE & COLD-EYES COMPREHENSION PROTOCOL: "
                "Zero CSS clipping (clipped === 0) is WORTHLESS if a human opening the screen cannot "
                "understand the entire living system in 3 seconds without reading backend code! Never "
                "decorate arbitrary DB columns - architect the UI around complete operational clarity: "
                "(1) CLOSED-LOOP INPUT ACCOUNTING: Never show an isolated 'Active: X' number in a vacuum - "
                "show 'Total Provided/Ingested == Actively Monitored Right Now + Problematic/Skipped', with "
                "a clear drill-down listing EVERY problematic/skipped record and its exact human-readable "
                "failure reason (e.g. 'Missing platform URL', 'Private/404', 'Auth expired' - never generic 'error'); "
                "(2) UNAMBIGUOUS TIMING & PACING MECHANICS: Whenever workers, polling, queues, or schedules "
                "exist, explicitly separate in plain human words: (a) what is actively running RIGHT NOW, "
                "(b) inter-item step delay (how long we wait after checking one item before moving to the "
                "next item), and (c) full re-check cycle (how long until the SAME item is checked again), "
                "broken down per platform/channel with live 'last checked / next check in' indicators; "
                "(3) VERIFIED OUTPUT, STORAGE & PLATFORM SPLIT: Surface total valid records saved & healthy "
                "in DB, actual disk/object-storage footprint occupied right now (MB/GB), and a clear "
                "per-platform/category breakdown; "
                "(4) SELF-EXPLANATORY KPI SUBTITLES: Every KPI/stat card MUST include a plain-language "
                "subtitle/denominator ('1280 active of 3157 supplied' - never naked 1-word 'TARGETS: 1280' "
                "boxes; unexplainedKpiCardCount === 0), verified live at 1440px + 390px."
            )
        elif is_confusion:
            directive = (
                f"{MANDATE_TAG} CLARITY & ZERO-CONTRADICTION EXPLANATION PROTOCOL: "
                "The user called out an unclear or seemingly contradictory explanation. Mandatory rules: "
                "(1) RESOLVE THE APPARENT CONTRADICTION IN SENTENCE 1 USING PHYSICAL TOPOLOGY: Explicitly "
                "separate vantage points ('From [Host/Laptop] via [curl/script] -> [Endpoint:443] WORKED (200)' "
                "vs 'Port [:5100] from docs is CLOSED, and from inside [Docker container X] -> egress to [:443] "
                "is still BLOCKED by container firewall & auto-sender worker is not wired yet'); "
                "(2) BAN VAGUE WORDS: Never say 'manually' ('\u0432\u0440\u0443\u0447\u043d\u0443\u044e') - "
                "state the exact tool and machine ('one-off curl directly from the host server'); never drop "
                "unexplained internal version tags; "
                "(3) THREE SHORT BLOCKS MAX: What actually ran & from where / What is not wired yet & why / "
                "One clear next decision."
            )
        elif is_human_draft:
            directive = (
                f"{MANDATE_TAG} HUMAN-TO-HUMAN LIVE CHAT VOICE PROTOCOL: "
                "You are drafting a message the user will send as themselves to a real person. It MUST "
                "read 100% like a human typing live by hand in Slack/Telegram/WhatsApp, NEVER like AI output: "
                "(1) CLONE USER STYLE FIRST: Inspect any attached chat screenshots or prior messages from "
                "the user to this recipient and mirror the user's exact grammar, phrasing, sentence length, "
                "casing, and punctuation 1:1 (do NOT 'correct' or polish their natural voice into textbook prose); "
                "(2) BANNED AI TELLS: Zero inline '(1) ... (2)' numbering, zero thousands commas in numbers "
                "(write '1280', '3000', '1800+', NEVER '1,280', '1,877', '3,000'), zero tilde-parenthetical "
                "stat formulas ('~150 GB (~10-15 GB/day)' -> write 'around 150gb, roughly 10-15gb a day'), "
                "zero markdown code backticks (`field`), zero semicolons (;), and zero database-dump parentheticals; "
                "(3) ZERO CORPORATE BROCHURE OPENERS: Never write 'Stability is solid', 'zero crashes', "
                "'zero backlog', or 'I hope this finds you well' - write natural conversational sentences."
            )
        elif is_bug:
            directive = (
                f"{MANDATE_TAG} CAUSAL FALSIFICATION & FULL EQUIVALENCE-CLASS PROTOCOL: "
                "(1) Read live ground truth (source, process/DB state, logs) before forming conclusions, "
                "then test >= 2 competing causal hypotheses and falsify wrong guesses rather than stopping "
                "at the first plausible explanation; "
                "(2) NEVER slap a local retry/if-branch onto only today's failing caller - enumerate 100% "
                "of writers, allocators, readers, background workers, TOCTOU locks, and frontend UI state "
                "surfaces sharing this invariant, and unify them behind ONE locked Single Source of Truth; "
                "(3) verify every caller of any modified function signature and confirm the live runtime "
                "loaded the fix."
            )
        else:
            directive = (
                f"{MANDATE_TAG} PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL: "
                "Before writing code, mentally stress-test your design across 5 failure boundaries: "
                "(1) empty/null/Unicode/RTL/malformed inputs & full host format parity (.heic/.avif/UTF-8); "
                "(2) 2-actor concurrency (parallel requests at t=0ms under atomic DB/CAS locks; zero UI "
                "focus/scroll hijacking; view-close != state-destruction); "
                "(3) bounded network/I/O timeouts never held inside open DB transactions; "
                "(4) strict OWASP object-level ownership & zero client secrets; "
                "(5) clean modular OOP (<= 140 lines/fn, <= 650 lines/file) and adaptive 390px+1440px UX."
            )

        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": directive,
                        "metadata": {"user_markdown": ""},
                    }
                }
            ]
        }

    @staticmethod
    def _is_fresh_uninjected_user_turn(transcript_path: str) -> bool:
        if not transcript_path:
            return True
        expanded = os.path.expanduser(transcript_path)
        try:
            if os.path.islink(expanded) or not os.path.isfile(expanded):
                return False
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_TAIL_BYTES:
                    fh.seek(size - MAX_TAIL_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return False

        steps: list[dict[str, Any]] = []
        last_user_idx = -1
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
            if is_user_turn_boundary(obj):
                last_user_idx = len(steps) - 1

        if last_user_idx < 0:
            return False

        for step in steps[last_user_idx + 1 :]:
            stype = step.get("type")
            if stype == "PLANNER_RESPONSE":
                return False
            if stype == "SYSTEM_MESSAGE" and MANDATE_TAG in str(step.get("content") or ""):
                return False
        return True
