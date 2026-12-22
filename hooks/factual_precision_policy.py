"""
Stop-hook verifier enforcing closed-world factual precision in formal, legal, regulatory,
financial, compliance, and postmortem drafts:
Blocks unsourced sweeping universal category denials ('never existed / none whatsoever' across
EN/RU/HE) that the user never stated, preventing LLM confabulation and term-conflation traps.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from dialogue_policy import DialoguePolicy, FENCED_BLOCK_RE
from models import is_user_turn_boundary
from root_cause_policy import FORMAL_DOC_OPT_IN_RE

MAX_USER_HISTORY_WINDOW_BYTES = 524288

UNBOUNDED_UNIVERSAL_CATEGORY_DENIAL_RE = re.compile(
    r"(?:"
    r"\b\u043d\u0435\u0442\s+\u0438\s+(?:\u043d\u0438\u043a\u043e\u0433\u0434\u0430\s+)?\u043d\u0435\s+\u0431\u044b\u043b\u043e\s+"
    r"(?:\u043d\u0438\u043a\u0430\u043a\u0438\u0445|\u043d\u0438\s+\u043e\u0434\u043d\u043e\u0433\u043e|\u043d\u0438\u043a\u0430\u043a\u043e\u0433\u043e|\u043d\u0438\u043a\u0430\u043a\u043e\u0439)\s+\S+|"
    r"\b\u043d\u0438\u043a\u043e\u0433\u0434\u0430\s+\u043d\u0435\s+(?:\u0431\u044b\u043b\u043e|\u0438\u043c\u0435\u043b\u043e\u0441\u044c|\u0441\u0443\u0449\u0435\u0441\u0442\u0432\u043e\u0432\u0430\u043b\u043e)\s+"
    r"(?:\u043d\u0438\u043a\u0430\u043a\u0438\u0445|\u043d\u0438\s+\u043e\u0434\u043d\u043e\u0433\u043e)\s+\S+|"
    r"\u05d0\u05d9\u05df\s+\u05d5\u05dc\u05d0\s+\u05d4\u05d9\u05d5\s+(?:\u05de\u05e2\u05d5\u05dc\u05dd\s+)?\u05e9\u05d5\u05dd\s+\S+|"
    r"\u05de\u05e2\u05d5\u05dc\u05dd\s+\u05dc\u05d0\s+(?:\u05d4\u05d9\u05d5|\u05d4\u05d9\u05d4)\s+\u05e9\u05d5\u05dd\s+\S+|"
    r"\bthere\s+(?:are|is)\s+no\s+and\s+(?:never\s+(?:have|has)\s+been|(?:have|has)\s+never\s+been)\s+any\s+\S+|"
    r"\bnever\s+(?:existed|had)\s+any\s+[A-Za-z_-]+(?:\s+[A-Za-z_-]+){0,2}\s+whatsoever\b"
    r")",
    re.IGNORECASE,
)

USER_UNIVERSAL_DENIAL_ANCHOR_RE = re.compile(
    r"(?:"
    r"\b\u043d\u0435\u0442\s+\u0438\s+(?:\u043d\u0438\u043a\u043e\u0433\u0434\u0430\s+)?\u043d\u0435\s+\u0431\u044b\u043b\u043e\b|"
    r"\b\u043d\u0438\u043a\u043e\u0433\u0434\u0430\s+\u043d\u0435\s+\u0431\u044b\u043b\u043e\s+(?:\u043d\u0438\u043a\u0430\u043a\u0438\u0445|\u043a\u0440\u0435\u0434\u0438\u0442|\u0434\u043e\u043b\u0433)|"
    r"\u05d0\u05d9\u05df\s+\u05d5\u05dc\u05d0\s+\u05d4\u05d9\u05d5|\u05de\u05e2\u05d5\u05dc\u05dd\s+\u05dc\u05d0\s+\u05d4\u05d9\u05d5|"
    r"\bnever\s+(?:had|existed|been)\s+any\b"
    r")",
    re.IGNORECASE,
)


class FactualPrecisionPolicy:
    """Blocks unsourced sweeping blanket denials in high-stakes formal/legal/regulatory drafts."""

    @classmethod
    def verify(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        transcript_path: str = "",
    ) -> str | None:
        if not raw_user_input or not FORMAL_DOC_OPT_IN_RE.search(raw_user_input):
            return None
        final_reply = DialoguePolicy._last_planner_text(turn_steps)
        if not final_reply or len(final_reply) < 300:
            return None

        prose = FENCED_BLOCK_RE.sub(" ", final_reply)
        match = UNBOUNDED_UNIVERSAL_CATEGORY_DENIAL_RE.search(prose)
        if not match:
            return None

        user_corpus = cls._collect_recent_user_corpus(raw_user_input, transcript_path)
        if USER_UNIVERSAL_DENIAL_ANCHOR_RE.search(user_corpus):
            return None

        matched_span = match.group(0).strip()
        return (
            f"SENIOR-STANDARDS HIGH-STAKES FACTUAL PRECISION GATE: Your formal/legal/regulatory draft asserts "
            f"an unverified sweeping universal negative ('{matched_span}') that the user never stated! In "
            "high-stakes filings, complaints, or compliance texts, a single overbroad denial or conflated "
            "domain term (e.g., loan vs pending card charge, notice period vs immediate exit) exposes the "
            "sender to counter-claims of misrepresentation. Replace the blanket 'never existed / none "
            "whatsoever' assertion with exact, source-verified facts that explicitly disambiguate adjacent "
            "terms (what narrow claim is inaccurate vs what verified balance/charge/state actually exists), "
            "or ask the user to confirm first."
        )

    @staticmethod
    def _collect_recent_user_corpus(raw_user_input: str, transcript_path: str) -> str:
        chunks = [raw_user_input]
        if not transcript_path:
            return raw_user_input
        expanded = os.path.expanduser(transcript_path)
        try:
            if not os.path.isfile(expanded) or os.path.islink(expanded):
                return raw_user_input
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_USER_HISTORY_WINDOW_BYTES:
                    fh.seek(size - MAX_USER_HISTORY_WINDOW_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
            recent_user_msgs: list[str] = []
            for raw in raw_lines:
                s = raw.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    if obj.get("type") == "CHECKPOINT":
                        recent_user_msgs.clear()
                    elif is_user_turn_boundary(obj):
                        recent_user_msgs.append(str(obj.get("content") or ""))
            chunks.extend(recent_user_msgs[-8:])
        except OSError:
            pass
        return "\n".join(chunks)
