"""
Stop-hook verifier enforcing closed-world factual precision and post-compaction primary-source
re-verification in formal, legal, regulatory, financial, compliance, and postmortem drafts:
1. Blocks zero-tool memory-based drafting/revisions when context compaction (CHECKPOINT) occurred
   or when the user explicitly challenges factual accuracy / demands re-reading primary records.
2. Blocks unsourced sweeping universal category denials ('never existed / none whatsoever' across
   EN/RU/HE) that the user never stated.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from dialogue_policy import DialoguePolicy, FENCED_BLOCK_RE
from models import is_user_turn_boundary
from root_cause_policy import FACTUAL_OR_MEMORY_CHALLENGE_RE, FORMAL_DOC_OPT_IN_RE

MAX_USER_HISTORY_WINDOW_BYTES = 524288

FILE_OR_HISTORY_REF_RE = re.compile(
    r"(?:\b(?:from\s+the\s+(?:start|beginning)|re-?read\s+everything|primary\s+(?:files?|documents?|sources?))|"
    r"(?:~/|/Users/|/home/|file://)|\.(?:docx|pdf|md|txt|jsonl|csv|py)\b|"
    r"\b(?:\u0441\u043d\u0430\u0447\u0430\u043b\u0430|\u0441\s+\u0441\u0430\u043c\u043e\u0433\u043e\s+\u043d\u0430\u0447\u0430\u043b\u0430|"
    r"\u0432\u0441[\u0435\u0451]\s+\u0447\u0442\u043e|\u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\w*|\u0444\u0430\u0439\u043b\w*|\u0441\u0435\u0441\u0441\u0438\w*)\b)",
    re.IGNORECASE,
)

UNBOUNDED_UNIVERSAL_CATEGORY_DENIAL_RE = re.compile(
    r"(?:"
    r"\b\u043d\u0435\u0442\s+\u0438\s+(?:\u043d\u0438\u043a\u043e\u0433\u0434\u0430\s+)?\u043d\u0435\s+\u0431\u044b\u043b\u043e\s+"
    r"(?:\u043d\u0438\u043a\u0430\u043a\u0438\u0445|\u043d\u0438\u043a\u0430\u043a\u043e\u0433\u043e|\u043d\u0438\u043a\u0430\u043a\u043e\u0439|\u043d\u0438\s+\u043e\u0434\u043d\u043e\u0433\u043e)\s+\S+|"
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

UNSOURCED_MICRO_TIMING_RE = re.compile(
    r"(?:"
    r"\b\u0432\s+\u0442\u0443\s+(?:\u0436\u0435\s+)?\u043c\u0438\u043d\u0443\u0442\u0443\b|"
    r"\b\u0432\s+\u0442\u0443\s+\u0436\u0435\s+\u0441\u0435\u043a\u0443\u043d\u0434\u0443\b|"
    r"\u05d1\u05d0\u05d5\u05ea\u05d4\s+\u05d4?\u05d3\u05e7\u05d4\b|"
    r"\u05d1\u05d0\u05d5\u05ea\u05d4\s+\u05d4?\u05e9\u05e0\u05d9\u05d9\u05d4\b|"
    r"\bat\s+that\s+exact\s+(?:minute|second)\b|\bin\s+that\s+very\s+(?:minute|second)\b"
    r")",
    re.IGNORECASE,
)

PRE_SIGNATURE_ORDER_QUALIFIER_RE = re.compile(
    r"(?:\b(?:prior\s+to\s+sign\w*|before\s+sign\w*|earlier\s+that\s+morning)\b|"
    r"\b(?:\u0434\u043e\s+\u043f\u043e\u0434\u043f\u0438\u0441\u0430\u043d\w*|\u0435\u0449[\u0435\u0451]\s+\u0434\u043e\s+\u043f\u043e\u0434\u043f\u0438\u0441\w*|\u0440\u0430\u043d\u0435\u0435\s+\u0443\u0442\u0440\u043e\u043c)\b|"
    r"\u05e7\u05d5\u05d3\u05dd\s+\u05dc\u05d7\u05ea\u05d9\u05de\w*|\u05dc\u05e4\u05e0\u05d9\s+\u05d4\u05d7\u05ea\u05d9\u05de\w*|\u05de\u05d5\u05e7\u05d3\u05dd\s+\u05d9\u05d5\u05ea\u05e8\s+\u05d1\u05d0\u05d5\u05ea\u05d5\s+\u05d1\u05d5\u05e7\u05e8)",
    re.IGNORECASE,
)

BACKWARDS_SIGNED_BEFORE_UNAWARE_SEND_RE = re.compile(
    r"(?:"
    r"\b\u043f\u043e\u0434\u043f\u0438\u0441\u0430\u043b[\u0430\u0438]?\b[^\n]{0,120}?[.!?;][^\n]{0,260}?"
    r"\b\u043d\u0435\s+(?:\u0437\u043d\u0430\u043b\w*|\u0431\u044b\u043b\w*\s+\u0432\s+\u043a\u0443\u0440\u0441\u0435)[^\n]{0,110}?"
    r"\b(?:\u043e\u0442\u043f\u0440\u0430\u0432\w*|\u043a\u043d\u043e\u043f\u043a\u0443\s+\u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0438)|"
    r"\u05d7\u05ea\u05dd\s+\u05e2\u05dc\u05d9\u05d4[^\n]{0,120}?[.!?;][^\n]{0,260}?"
    r"\u05dc\u05d0\s+\u05d9\u05d3\u05e2[^\n]{0,110}?(?:\u05e9\u05dc\u05d7\u05ea\u05d9|\u05e0\u05e9\u05dc\u05d7|\u05d4\u05e9\u05dc\u05d9\u05d7\u05d4)|"
    r"\bsigned\s+(?:it|the\s+\w+)[^\n]{0,120}?[.!?;][^\n]{0,260}?"
    r"\bdid\s+not\s+(?:yet\s+)?know[^\n]{0,110}?\b(?:sent|submitted|dispatch\w*)"
    r")",
    re.IGNORECASE,
)


class FactualPrecisionPolicy:
    """Enforces primary-source re-reads after compaction/challenges and blocks unsourced blanket denials."""

    @classmethod
    def verify(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        transcript_path: str = "",
        *,
        has_inspection_tool_call: bool = False,
        latest_tokens: int = 0,
    ) -> str | None:
        if not raw_user_input:
            return None
        final_reply = DialoguePolicy._last_planner_text(turn_steps)
        if not final_reply:
            return None

        is_formal = bool(FORMAL_DOC_OPT_IN_RE.search(raw_user_input))
        is_challenged = bool(FACTUAL_OR_MEMORY_CHALLENGE_RE.search(raw_user_input))
        user_corpus, has_checkpoint, has_external_sources, has_post_cp_tools = cls._inspect_transcript_history(
            raw_user_input, transcript_path
        )

        if not has_inspection_tool_call and len(final_reply) >= 280 and has_external_sources:
            already_loaded_high_ctx = has_post_cp_tools and latest_tokens >= 300000
            needs_reread = (is_challenged and not already_loaded_high_ctx) or (
                is_formal and has_checkpoint and not has_post_cp_tools
            )
            if needs_reread:
                return (
                    "SENIOR-STANDARDS POST-COMPACTION SOURCE RE-VERIFICATION GATE: You drafted or revised a "
                    "high-stakes or factually challenged text from memory with ZERO primary-source inspection "
                    "tool calls in this turn! Compacted summaries (<CONTEXT_SUMMARY>) lose exact multi-step "
                    "chronology, counts, and actor-object distinctions. Before replying, call read_file or "
                    "run_command to re-read ALL foundational primary documents on disk (including original "
                    "'.docx'/'.md' files and pre-compaction 'transcript_full.jsonl' records), verify every "
                    "(Actor -> Action -> Exact Object -> Count/Date/Amount) step 1:1, and then output the "
                    "complete corrected text."
                )

        if not (is_formal or is_challenged) or len(final_reply) < 280:
            return None

        prose = FENCED_BLOCK_RE.sub(" ", final_reply)
        inv_match = BACKWARDS_SIGNED_BEFORE_UNAWARE_SEND_RE.search(prose)
        if inv_match and not PRE_SIGNATURE_ORDER_QUALIFIER_RE.search(inv_match.group(0)):
            return (
                "SENIOR-STANDARDS HIGH-STAKES FACTUAL PRECISION GATE: Your draft narrates a later signing "
                "event BEFORE an earlier pre-signature call/state where the signer did not yet know an "
                "initial unsigned draft had already been dispatched - creating a glaring intra-paragraph "
                "self-contradiction ('signed it ... did not know it was sent')! Narrate state transitions "
                "strictly in monotonic chronological order (t1: drafted with full awareness -> t2: initial "
                "unsigned dispatch -> t3: earlier pre-signature call where only prior dispatch wasn't yet "
                "known -> t4: refusal notice -> t5: later hand-signing in full awareness of immediate "
                "dispatch and signed submission)."
            )

        micro_match = UNSOURCED_MICRO_TIMING_RE.search(prose)
        if micro_match and not UNSOURCED_MICRO_TIMING_RE.search(user_corpus):
            span = micro_match.group(0).strip()
            return (
                f"SENIOR-STANDARDS HIGH-STAKES FACTUAL PRECISION GATE: Your formal draft fabricates an "
                f"unverified simultaneous micro-timing phrase ('{span}') that does not exist in the "
                "primary records! Never embellish 'at the time of that call' into 'in that minute / second' - "
                "state the actual verified date/order of the prior dispatch and the later call."
            )

        match = UNBOUNDED_UNIVERSAL_CATEGORY_DENIAL_RE.search(prose)
        if not match or USER_UNIVERSAL_DENIAL_ANCHOR_RE.search(user_corpus):
            return None

        matched_span = match.group(0).strip()
        return (
            f"SENIOR-STANDARDS HIGH-STAKES FACTUAL PRECISION GATE: Your formal/legal/regulatory draft asserts "
            f"an unverified sweeping universal negative ('{matched_span}') that the user never stated! In "
            "high-stakes filings, complaints, or compliance texts, a single overbroad denial or conflated "
            "domain term (e.g., loan vs pending card charge, data-transfer request vs charge settlement) "
            "exposes the sender to counter-claims of misrepresentation. Replace the blanket 'never existed / "
            "none whatsoever' assertion with exact, source-verified facts that explicitly disambiguate adjacent "
            "terms and objects, or ask the user to confirm first."
        )

    @staticmethod
    def _inspect_transcript_history(
        raw_user_input: str, transcript_path: str
    ) -> tuple[str, bool, bool, bool]:
        chunks = [raw_user_input]
        has_checkpoint = False
        has_prior_tools = False
        has_post_cp_tools = False
        mentions_sources = bool(FILE_OR_HISTORY_REF_RE.search(raw_user_input))
        if not transcript_path:
            return (raw_user_input, False, True, False)
        expanded = os.path.expanduser(transcript_path)
        try:
            if not os.path.isfile(expanded) or os.path.islink(expanded):
                return (raw_user_input, False, True, False)
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_USER_HISTORY_WINDOW_BYTES:
                    head_blob = fh.read(131072)
                    if b'"CHECKPOINT"' in head_blob:
                        has_checkpoint = True
                    if b'"tool_calls"' in head_blob:
                        has_prior_tools = True
                    fh.seek(size - MAX_USER_HISTORY_WINDOW_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
            recent_user_msgs: list[str] = []
            seen_prior_turn_tool = False
            seen_post_cp_turn_tool = False
            pending_turn_tool = False
            pending_post_cp_tool = False
            for raw in raw_lines:
                s = raw.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    stype = obj.get("type")
                    if stype == "CHECKPOINT":
                        has_checkpoint = True
                        recent_user_msgs.clear()
                        seen_post_cp_turn_tool = False
                        pending_post_cp_tool = False
                    elif is_user_turn_boundary(obj):
                        if pending_turn_tool:
                            seen_prior_turn_tool = True
                        if pending_post_cp_tool:
                            seen_post_cp_turn_tool = True
                        recent_user_msgs.append(str(obj.get("content") or ""))
                    elif stype == "PLANNER_RESPONSE" and (
                        obj.get("tool_calls") or "tool_calls" in (obj.get("truncated_fields") or ())
                    ):
                        pending_turn_tool = True
                        pending_post_cp_tool = True
            has_prior_tools = has_prior_tools or seen_prior_turn_tool
            has_post_cp_tools = seen_post_cp_turn_tool
            chunks.extend(recent_user_msgs[-8:])
        except OSError:
            pass
        has_sources = has_checkpoint or has_prior_tools or mentions_sources
        return ("\n".join(chunks), has_checkpoint, has_sources, has_post_cp_tools)
