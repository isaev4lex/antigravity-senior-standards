"""
Context-aware rule card registry, post-compaction deduplicator, action-trigger matcher,
and zero-dependency hybrid BM25 + dense semantic concept & cross-pair retriever (< 6ms).
"""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from typing import Any

from campaign_policy import is_pause_or_readonly_prompt
from dialogue_policy import DialoguePolicy
from card_lexicon import (
    CONCEPT_PATTERNS,
    CROSS_CONCEPT_INTERACTIONS,
    GENERIC_STOPWORDS,
    INLINE_NEGATED_POLL_RE,
    TECHNICAL_SUBSTANCE_RE,
)
from models import is_user_turn_boundary, rehydrate_truncated_steps, unwrap_transcript_args

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CARDS_DIR = os.path.join(PLUGIN_ROOT, "cards")
MAX_TRANSCRIPT_WINDOW_BYTES = 4 * 1024 * 1024
HEAD_TRANSCRIPT_SCAN_BYTES = 262144
STICKY_USER_TURNS = 8
MAX_RETRIEVED_DOMAIN_CARDS = 4
RETRIEVAL_SCORE_THRESHOLD = 0.28
INJECTED_BLOCK_HEADERS = (
    "\n\n[CARD:", "\n\nAUTO-SLASH [", "\n\n[COMPACTION_MEMORY_VAULT:",
    "\n\n[PARENT_SESSION_MEMORY_VAULT:", "\n\n[POST_COMPACTION_",
    "\n\n[ADVERSARIAL_PRE_SUBMIT_", "\n\n[NATIVE_PROGRESS_", "\n\n[SENIOR_STANDARDS_",
)
CARD_TAG_RE = re.compile(r"\[CARD:([a-z0-9-]+)\]")
LEGACY_MANDATE_INLINE_PROGRESS_RE = re.compile(
    r"(?:open inline Markdown checklist|Progress:\s*K/\d+\s*\(M\s+left\)|"
    r"always-open inline (?:Markdown )?(?:progress )?checklist)",
    re.IGNORECASE,
)
NEGATED_CHECKPOINT_PROGRESS_RE = re.compile(
    r"\b(?:removed|deleted|eliminated|never\s+(?:output|paste)|forbid\w*)\b[^\n]{0,65}inline Markdown",
    re.IGNORECASE,
)
PRELOADED_SKILL_TAG_RE = re.compile(
    r"AUTO-SLASH \[(/[A-Za-z0-9_:-]+) (?:PROJECT SKILL (?:PRELOADED|AVAILABLE)|WORKSPACE [A-Z]+ CANON PRELOADED|CONTEXT DISCIPLINE)"
)
WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9_\u0400-\u04FF\u0590-\u05FF]{2,}")
USER_REQ_BODY_RE = re.compile(r"<USER_REQUEST>([\s\S]*?)</USER_REQUEST>")
PASSIVE_ONLY_ACK_RE = re.compile(
    r"^[\s.!?]*(?:ok|okay|k|yes|no|nope|yep|thanks|thank\s+you|thx|lgtm|"
    r"\u0434\u0430|\u043d\u0435\u0442|\u043d\u0435\s+\u043d\u0430\u0434\u043e|\u043e\u043a|\u043e\u043a\u0435\u0439|"
    r"\u0430\u0433\u0430|\u0443\u0433\u0443|\u0441\u043f\u0430\u0441\u0438\u0431\u043e|\u0441\u044f\u043f|"
    r"\u043f\u043e\u043d\u044f\u043b|\u0445\u043e\u0440\u043e\u0448\u043e|\u043d\u043e\u0440\u043c)[\s.!?]*$",
    re.IGNORECASE,
)
EXECUTION_GO_AHEAD_RE = re.compile(
    r"\b(?:go(?:\s+ahead)?|do\s+it|build\s+it|make\s+it|ship\s+it|start(?:\s+building|\s+coding|\s+now)?|"
    r"proceed|let'?s\s+(?:do|build|make|implement|go)|implement\s+it|"
    r"\u0434\u0430\u0432\u0430\u0439|\u0434\u0435\u043b\u0430\u0439|\u0441\u0434\u0435\u043b\u0430\u0435\u043c|"
    r"\u043f\u043e\u0433\u043d\u0430\u043b\u0438|\u0433\u043e|\u043f\u0440\u0438\u0441\u0442\u0443\u043f\u0430\u0439|"
    r"\u043d\u0430\u0447\u0438\u043d\u0430\u0439|\u0440\u0435\u0430\u043b\u0438\u0437\u0443\u0439|\u0441\u0442\u0440\u043e\u0439)\b",
    re.IGNORECASE,
)
TRAILING_PROPOSAL_QUESTION_RE = re.compile(
    r"(?:what\s+do\s+you\s+think|how\s+do\s+you\s+like\s+(?:this|the)\s+idea|"
    r"how\s+does\s+(?:this|that)\s+sound|shall\s+we(?:\s+do\s+this)?|good\s+idea|"
    r"\u043a\u0430\u043a\u0430?\u044f?\s*\u0442\u0435\u0431\u0435(?:\s+\u0442\u0430\u043a\u0430\u044f)?\s+\u0438\u0434\u0435\u044f|"
    r"\u0447\u0442\u043e\s+(?:\u0434\u0443\u043c\u0430\u0435\u0448\u044c|\u0441\u043a\u0430\u0436\u0435\u0448\u044c)|"
    r"\u043d\u043e\u0440\u043c\s+\u0438\u0434\u0435\u044f|\u0434\u0435\u043b\u0430\u0435\u043c)$",
    re.IGNORECASE,
)
PROPOSAL_REJECTION_OR_DEFER_RE = re.compile(
    r"(?:^[\s.!?]*(?:(?:no|\u043d\u0435\u0442)(?![,\s]+(?:problem\w*|objection\w*|issue\w*|question\w*|"
    r"change\w*|doubt\w*|worri\w*|\u043f\u0440\u043e\u0431\u043b\u0435\u043c\w*|\u0432\u043e\u043f\u0440\u043e\u0441\w*|"
    r"\u0432\u043e\u0437\u0440\u0430\u0436\u0435\u043d\w*|\u0437\u0430\u043c\u0435\u0447\u0430\u043d\w*|"
    r"\u0438\u0437\u043c\u0435\u043d\u0435\u043d\w*|\u043f\u0440\u0430\u0432\u043e\u043a))\b|nope\b|nah\b|\u043d\u0435\u0430\b)|"
    r"\b(?:forget\s+(?:that|it|about)|scrap\s+(?:that|it)|skip\s+(?:that|it|the)|"
    r"cancel\s+(?:that|it)|drop\s+(?:that|it)|not\s+(?:now|yet)|hold\s+off|"
    r"(?:don'?t|do\s+not)\s+(?:build|make|do|implement|create|start|touch)|"
    r"actually[\s,]+just\b|instead[\s,]+(?:just|let'?s)\b|"
    r"\u043d\u0435\s+(?:\u043d\u0430\u0434\u043e|\u043d\u0443\u0436\u043d\u043e|\u0434\u0435\u043b\u0430\u0439|"
    r"\u0441\u0442\u0440\u043e\u0439|\u0441\u043e\u0437\u0434\u0430\u0432\u0430\u0439|\u0431\u0443\u0434\u0435\u043c|"
    r"\u0441\u0435\u0439\u0447\u0430\u0441|\u0441\u0442\u043e\u0438\u0442)\b|"
    r"\u0437\u0430\u0431\u0443\u0434\u044c|\u043e\u0442\u0431\u043e\u0439|\u043e\u0442\u043c\u0435\u043d\u0438|"
    r"\u043e\u0442\u043b\u043e\u0436\u0438\u043c|\u043f\u043e\u043a\u0430\s+\u043d\u0435\b|"
    r"\u0434\u0430\u0432\u0430\u0439\s+\u043b\u0443\u0447\u0448\u0435\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u043c|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\u0438\u043c))\b)",
    re.IGNORECASE,
)
PROPOSAL_MISSION_CUE_RE = re.compile(
    r"(?:(?:^|\n)\s*1[.)]\s+\S[\s\S]{20,900}?\n\s*2[.)]\s+\S|"
    r"\b(?:build|create|develop|design|architect|implement|refactor|redesign|prepare|website|web\s+app|"
    r"portal|platform|dashboard|simulator|payout\w*|withdrawal\w*|kyc\b|security\s+audit)|"
    r"\b(?:\u0441\u043e\u0437\u0434\u0430\w*|\u0440\u0430\u0437\u0440\u0430\u0431\u043e\u0442\u0430\w*|"
    r"\u0441\u0434\u0435\u043b\u0430\w*|\u0441\u043f\u0440\u043e\u0435\u043a\u0442\u0438\u0440\u0443\w*|"
    r"\u043f\u0435\u0440\u0435\u0434\u0435\u043b\u0430\w*|\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\w*|"
    r"\u0441\u0430\u0439\u0442\w*|\u043f\u043e\u0440\u0442\u0430\u043b\w*|\u0434\u0430\u0448\u0431\u043e\u0440\u0434\w*|"
    r"\u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\w*|\u0442\u0440\u0435\u043d\u0430\u0436[\u0435\u0451]\u0440\w*|"
    r"\u0443\u0447\u0435\u0431\u043d\u0438\u043a\w*|\u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\w*)\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RuleCard:
    card_id: str
    when: str
    concepts: tuple[str, ...]
    tools: tuple[str, ...]
    paths: tuple[str, ...]
    code: tuple[str, ...]
    pinned: bool
    checked_by: tuple[str, ...]
    body: str
    bm25_terms: tuple[str, ...] = ()


@dataclass
class TranscriptWindowContext:
    is_fresh_turn_0: bool = True
    has_prior_checkpoint: bool = False
    last_checkpoint_step_idx: int = -1
    has_vault_for_last_checkpoint: bool = False
    has_parent_session_vault: bool = False
    latest_tokens: int = 0
    active_card_ids: set[str] = field(default_factory=set)
    active_skill_tags: set[str] = field(default_factory=set)
    recent_files: list[str] = field(default_factory=list)
    last_error: str = ""
    prev_user_input: str = ""
    prev_turn_had_file_edits: bool = False
    has_legacy_inline_progress_history: bool = False
    has_native_progress_override: bool = False
    current_turn_tool_calls: list[dict[str, Any]] = field(default_factory=list)


_CARDS_CACHE: list[RuleCard] | None = None
_BM25_IDF_CACHE: dict[str, float] | None = None


def _tokenize_bm25(text: str) -> tuple[str, ...]:
    tokens: list[str] = []
    for raw in WORD_TOKEN_RE.findall((text or "").lower()):
        if raw in GENERIC_STOPWORDS or len(raw) < 2:
            continue
        tokens.append(raw)
        if len(raw) >= 5:
            tokens.append(f"p4:{raw[:4]}")
        if len(raw) >= 7:
            tokens.append(f"p6:{raw[:6]}")
    return tuple(tokens)


def _extract_complete_tags(pattern: re.Pattern[str], content: str) -> list[str]:
    if "<truncated " not in content:
        return pattern.findall(content)
    safe_prefix = content.split("<truncated ", 1)[0]
    return [
        m.group(1) for m in pattern.finditer(safe_prefix)
        if any(hdr in safe_prefix[m.end() :] for hdr in INJECTED_BLOCK_HEADERS)
    ]


def _parse_bracket_list(raw: str) -> tuple[str, ...]:
    inner = raw.strip().strip("[]")
    if not inner:
        return ()
    out: list[str] = []
    for part in inner.split(","):
        cleaned = part.strip().strip("\"'")
        if cleaned:
            out.append(cleaned)
    return tuple(out)


def load_all_cards() -> list[RuleCard]:
    global _CARDS_CACHE, _BM25_IDF_CACHE
    if _CARDS_CACHE is not None:
        return _CARDS_CACHE

    cards: list[RuleCard] = []
    if not os.path.isdir(CARDS_DIR):
        _CARDS_CACHE = []
        _BM25_IDF_CACHE = {}
        return _CARDS_CACHE

    for fname in sorted(os.listdir(CARDS_DIR)):
        if not fname.endswith(".md"):
            continue
        fpath = os.path.join(CARDS_DIR, fname)
        if not os.path.isfile(fpath) or os.path.islink(fpath):
            continue
        with open(fpath, "r", encoding="utf-8") as fh:
            raw = fh.read()
        if "\n---\n" not in raw:
            continue
        header, body = raw.split("\n---\n", 1)
        meta: dict[str, str] = {}
        for line in header.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip().lower()] = v.strip()
        cid = meta.get("id") or fname[:-3]
        when = meta.get("when") or ""
        concepts = tuple(c.strip() for c in (meta.get("concepts") or "").split(",") if c.strip())
        bm25_terms = _tokenize_bm25(f"{cid.replace('-', ' ')} {when} {' '.join(concepts)}")
        cards.append(
            RuleCard(
                card_id=cid, when=when, concepts=concepts,
                tools=_parse_bracket_list(meta.get("tools", "")),
                paths=_parse_bracket_list(meta.get("paths", "")),
                code=_parse_bracket_list(meta.get("code", "")),
                pinned=meta.get("pinned", "false").lower() == "true",
                checked_by=tuple(c.strip() for c in (meta.get("checked_by") or "").split(",") if c.strip()),
                body=body.strip(), bm25_terms=bm25_terms,
            )
        )

    n_docs = max(1, len(cards))
    df: dict[str, int] = {}
    for card in cards:
        for term in set(card.bm25_terms):
            df[term] = df.get(term, 0) + 1
    _BM25_IDF_CACHE = {
        term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
        for term, freq in df.items()
    }
    _CARDS_CACHE = cards
    return cards


class CardRetriever:
    """Retrieves deduplicated domain rule cards via BM25 + 28-D concept cosine + action triggers."""

    @classmethod
    def inspect_transcript_window(cls, transcript_path: str) -> TranscriptWindowContext:
        ctx = TranscriptWindowContext()
        if not transcript_path:
            return ctx
        expanded = os.path.expanduser(transcript_path)
        try:
            if os.path.islink(expanded) or not os.path.isfile(expanded):
                ctx.is_fresh_turn_0 = False
                return ctx
            size = os.path.getsize(expanded)
            head_has_cp = False
            with open(expanded, "rb") as fh:
                if size > MAX_TRANSCRIPT_WINDOW_BYTES:
                    head_chunk = fh.read(HEAD_TRANSCRIPT_SCAN_BYTES)
                    head_has_cp = b'"CHECKPOINT"' in head_chunk
                    if b"[PARENT_SESSION_MEMORY_VAULT:parent=" in head_chunk:
                        ctx.has_parent_session_vault = True
                    fh.seek(size - MAX_TRANSCRIPT_WINDOW_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            ctx.is_fresh_turn_0 = False
            return ctx

        steps: list[dict[str, Any]] = []
        last_checkpoint_idx = -1
        for raw in raw_lines:
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if isinstance(obj, dict):
                steps.append(obj)
                if obj.get("type") == "CHECKPOINT":
                    last_checkpoint_idx = len(steps) - 1

        ctx.has_prior_checkpoint = head_has_cp or (last_checkpoint_idx >= 0)
        if last_checkpoint_idx >= 0:
            cp_step = steps[last_checkpoint_idx]
            raw_cp_step = cp_step.get("step_index")
            ctx.last_checkpoint_step_idx = int(raw_cp_step) if isinstance(raw_cp_step, int) else last_checkpoint_idx
            rehydrated_cp = rehydrate_truncated_steps([cp_step], expanded, needed_fields=("content",))[0]
            cp_txt = str(rehydrated_cp.get("content") or "")
            if cp_txt and (
                DialoguePolicy.check_no_inline_progress_checklist(cp_txt) is not None
                or any(
                    LEGACY_MANDATE_INLINE_PROGRESS_RE.search(ln) and not NEGATED_CHECKPOINT_PROGRESS_RE.search(ln)
                    for ln in cp_txt.splitlines()
                )
            ):
                ctx.has_legacy_inline_progress_history = True
        active_steps = steps[last_checkpoint_idx + 1 :] if last_checkpoint_idx >= 0 else steps
        cls._populate_window_context(active_steps, ctx, expanded)
        return ctx

    @classmethod
    def _populate_window_context(
        cls, active_steps: list[dict[str, Any]], ctx: TranscriptWindowContext, transcript_path: str = "",
    ) -> None:
        if transcript_path:
            sys_idx = [i for i, s in enumerate(active_steps) if s.get("type") == "SYSTEM_MESSAGE"]
            if sys_idx:
                rehyd = rehydrate_truncated_steps([active_steps[i] for i in sys_idx], transcript_path, ("content",))
                active_steps = list(active_steps)
                for pos, step_obj in zip(sys_idx, rehyd):
                    active_steps[pos] = step_obj

        vault_tag = f"[COMPACTION_MEMORY_VAULT:cp={ctx.last_checkpoint_step_idx}]" if ctx.last_checkpoint_step_idx >= 0 else ""
        user_indices: list[int] = []
        for idx, obj in enumerate(active_steps):
            stype = obj.get("type")
            if stype == "PLANNER_RESPONSE":
                tok = int(obj.get("input_tokens") or 0) + int(obj.get("cache_read_tokens") or 0)
                if tok > 0:
                    ctx.latest_tokens = tok
                if not ctx.has_legacy_inline_progress_history:
                    p_txt = str(obj.get("content") or "")
                    if p_txt and DialoguePolicy.check_no_inline_progress_checklist(p_txt) is not None:
                        ctx.has_legacy_inline_progress_history = True
            elif stype == "SYSTEM_MESSAGE":
                cls._record_system_message_state(str(obj.get("content") or ""), vault_tag, ctx)
            if is_user_turn_boundary(obj):
                user_indices.append(idx)

        if not user_indices:
            ctx.is_fresh_turn_0 = False
            return

        last_user_idx = user_indices[-1]
        if len(user_indices) >= 2:
            prev_slice = active_steps[user_indices[-2] : last_user_idx]
            if transcript_path:
                prev_slice = rehydrate_truncated_steps(prev_slice, transcript_path, ("content", "tool_calls"))
            raw_prev = str(prev_slice[0].get("content") or "")
            m_req = USER_REQ_BODY_RE.search(raw_prev) if "<USER_REQUEST>" in raw_prev else None
            ctx.prev_user_input = (m_req.group(1).strip() if m_req else raw_prev.strip())[:1600]
            for prev_step in prev_slice[1:]:
                if prev_step.get("type") == "PLANNER_RESPONSE" and any(
                    isinstance(tc, dict) and tc.get("name") in ("write_file", "edit_file")
                    for tc in (prev_step.get("tool_calls") or ())
                ):
                    ctx.prev_turn_had_file_edits = True
                    break

        sticky_start = user_indices[-STICKY_USER_TURNS] if len(user_indices) >= STICKY_USER_TURNS else 0
        sticky_slice = active_steps[sticky_start:]
        if transcript_path:
            sticky_slice = rehydrate_truncated_steps(sticky_slice, transcript_path, ("content", "tool_calls"))
        for step in sticky_slice:
            stype = step.get("type")
            content = str(step.get("content") or "")
            if stype == "PLANNER_RESPONSE":
                for tc in step.get("tool_calls") or []:
                    if isinstance(tc, dict) and tc.get("name") in ("write_file", "edit_file", "read_file"):
                        p = str(unwrap_transcript_args(tc.get("args")).get("Path") or "").strip('"')
                        if p and p not in ctx.recent_files:
                            ctx.recent_files.append(p)
            elif stype == "GENERIC" and ("Traceback" in content or step.get("status") == "ERROR"):
                ctx.last_error = content[:360]

        ctx.recent_files = ctx.recent_files[-6:]
        turn_slice = active_steps[last_user_idx + 1 :]
        if transcript_path:
            turn_slice = rehydrate_truncated_steps(turn_slice, transcript_path, ("tool_calls",))
        for step in turn_slice:
            stype, content = step.get("type"), str(step.get("content") or "")
            if stype == "PLANNER_RESPONSE":
                ctx.is_fresh_turn_0 = False
                ctx.current_turn_tool_calls.extend(tc for tc in (step.get("tool_calls") or []) if isinstance(tc, dict))
            elif stype == "SYSTEM_MESSAGE" and any(
                tag in content
                for tag in (
                    "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]", "[CARD:", "[COMPACTION_MEMORY_VAULT:",
                    "[PARENT_SESSION_MEMORY_VAULT:", "[NATIVE_PROGRESS_OVERRIDE]",
                    "[POST_COMPACTION_GROUND_TRUTH_MANDATE]", "[ADVERSARIAL_PRE_SUBMIT_AUDIT_MANDATE]",
                )
            ):
                ctx.is_fresh_turn_0 = False

    @staticmethod
    def _record_system_message_state(sys_txt: str, vault_tag: str, ctx: TranscriptWindowContext) -> None:
        if vault_tag and vault_tag in sys_txt:
            ctx.has_vault_for_last_checkpoint = True
        if "[PARENT_SESSION_MEMORY_VAULT:parent=" in sys_txt:
            ctx.has_parent_session_vault = True
        if "[NATIVE_PROGRESS_OVERRIDE]" in sys_txt:
            ctx.has_native_progress_override = True
        ctx.active_card_ids.update(_extract_complete_tags(CARD_TAG_RE, sys_txt))
        ctx.active_skill_tags.update(_extract_complete_tags(PRELOADED_SKILL_TAG_RE, sys_txt))
        if "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]" in sys_txt:
            is_modern = (
                "never** paste duplicate" in sys_txt
                or "never paste duplicate" in sys_txt
                or not LEGACY_MANDATE_INLINE_PROGRESS_RE.search(sys_txt)
            )
            if is_modern:
                safe_head = sys_txt.split("<truncated ", 1)[0]
                mandate_tail = (
                    safe_head.split("[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]", 1)[1]
                    if "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]" in safe_head
                    else ""
                )
                if "<truncated " not in sys_txt or any(hdr in mandate_tail for hdr in INJECTED_BLOCK_HEADERS):
                    ctx.active_card_ids.add("core-kernel")
            else:
                ctx.active_card_ids.discard("core-kernel")
                ctx.has_legacy_inline_progress_history = True
        elif LEGACY_MANDATE_INLINE_PROGRESS_RE.search(sys_txt) and not NEGATED_CHECKPOINT_PROGRESS_RE.search(sys_txt):
            ctx.has_legacy_inline_progress_history = True

    @classmethod
    def synthesize_proposal_followup_input(
        cls, last_user_input: str, ctx: TranscriptWindowContext
    ) -> str:
        """Combines a short approval/refinement turn with an unexecuted prior-turn user proposal."""
        last_clean = (last_user_input or "").strip()
        prev_clean = (ctx.prev_user_input or "").strip()
        if not last_clean or not prev_clean or ctx.prev_turn_had_file_edits:
            return last_user_input
        if len(last_clean) > 280 or is_pause_or_readonly_prompt(last_clean):
            return last_user_input
        if PASSIVE_ONLY_ACK_RE.match(last_clean) or PROPOSAL_REJECTION_OR_DEFER_RE.search(last_clean):
            return last_user_input
        if last_clean.endswith("?") and not EXECUTION_GO_AHEAD_RE.search(last_clean):
            return last_user_input

        has_go_ahead = bool(EXECUTION_GO_AHEAD_RE.search(last_clean))
        prev_asked_feedback = prev_clean.endswith("?")
        if not (has_go_ahead or prev_asked_feedback):
            return last_user_input

        if prev_asked_feedback:
            core_prev = prev_clean.rstrip(" \t\r\n?")
            stripped_prev = TRAILING_PROPOSAL_QUESTION_RE.sub("", core_prev)
        else:
            stripped_prev = prev_clean
        prev_directive = stripped_prev.rstrip(" \t\r\n.!?")
        if not prev_directive or not PROPOSAL_MISSION_CUE_RE.search(prev_directive):
            return last_user_input
        return f"{last_clean}\n{prev_directive}."

    @classmethod
    def build_rich_query(cls, last_user_input: str, ctx: TranscriptWindowContext) -> str:
        synthesized = cls.synthesize_proposal_followup_input(last_user_input, ctx)
        rich_query = synthesized
        if synthesized == last_user_input and len(last_user_input.strip()) <= 48 and ctx.prev_user_input:
            rich_query = f"{last_user_input}\n{ctx.prev_user_input}"
        if ctx.recent_files:
            rich_query = f"{rich_query}\nFiles: {' '.join(os.path.basename(p) for p in ctx.recent_files)}"
        if ctx.last_error and len(last_user_input.strip()) <= 120:
            rich_query = f"{rich_query}\n{ctx.last_error[:200]}"
        return rich_query

    @classmethod
    def retrieve_for_turn_start(
        cls,
        last_user_input: str,
        ctx: TranscriptWindowContext,
        *,
        formal_doc_opt_in: bool = False,
    ) -> list[RuleCard]:
        cards = load_all_cards()
        if not cards or not last_user_input:
            return []

        rich_query = cls.build_rich_query(last_user_input, ctx)
        scored = cls.score_cards(last_user_input, rich_query, formal_doc_opt_in=formal_doc_opt_in)
        picked: list[RuleCard] = []

        has_domain_hit = bool(scored)
        is_substantive = has_domain_hit or bool(TECHNICAL_SUBSTANCE_RE.search(rich_query)) or len(last_user_input) >= 90
        if is_substantive and "core-kernel" not in ctx.active_card_ids:
            for c in cards:
                if c.pinned:
                    picked.append(c)

        domain_added = 0
        for _score, card in scored:
            if card.card_id in ctx.active_card_ids:
                continue
            picked.append(card)
            domain_added += 1
            if domain_added >= MAX_RETRIEVED_DOMAIN_CARDS:
                break
        return picked

    @classmethod
    def score_cards(
        cls,
        primary_input: str,
        rich_query: str,
        *,
        formal_doc_opt_in: bool = False,
    ) -> list[tuple[float, RuleCard]]:
        cards = load_all_cards()
        idf = _BM25_IDF_CACHE or {}
        sanitized_for_poll = INLINE_NEGATED_POLL_RE.sub(" ", primary_input)

        q_concepts = cls._extract_concept_vector(primary_input, sanitized_for_poll)
        ctx_concepts = cls._extract_concept_vector(rich_query, INLINE_NEGATED_POLL_RE.sub(" ", rich_query))
        for k, v in ctx_concepts.items():
            q_concepts[k] = max(q_concepts.get(k, 0.0), v * 0.55)

        if "defensive_appsec" in q_concepts and "form" not in primary_input.lower():
            if "\u0444\u043e\u0440\u043c\u0443 \u0437\u0430\u0434\u0430\u0447\u0438" in primary_input.lower():
                q_concepts.pop("web_form_combobox", None)

        q_terms = _tokenize_bm25(sanitized_for_poll)
        avg_dl = max(1.0, sum(len(c.bm25_terms) for c in cards if not c.pinned) / max(1, len(cards) - 1))

        results: list[tuple[float, RuleCard]] = []
        for card in cards:
            if card.pinned:
                continue
            if card.card_id == "human-chat-voice" and formal_doc_opt_in:
                continue
            if card.card_id == "causal-falsification" and q_concepts.get("recurring_bug", 0.0) >= 0.8:
                continue
            if card.card_id == "topological-clarity" and (
                q_concepts.get("dashboard_ia", 0.0) >= 0.8 or q_concepts.get("bottleneck_challenge", 0.0) >= 0.8
            ):
                continue

            bm25_raw = cls._bm25_score(q_terms, card.bm25_terms, idf, avg_dl)
            bm25_norm = min(1.0, bm25_raw / 7.5)
            concept_sim = cls._concept_cosine(q_concepts, card.concepts)
            pair_boost = cls._cross_pair_boost(q_concepts, card.card_id)

            primary_concept = card.concepts[0] if card.concepts else ""
            direct_hit = 0.25 if (primary_concept and q_concepts.get(primary_concept, 0.0) >= 0.9) else 0.0
            total = 0.28 * bm25_norm + 0.62 * concept_sim + pair_boost + direct_hit

            if total >= RETRIEVAL_SCORE_THRESHOLD:
                results.append((total, card))

        results.sort(key=lambda item: (-item[0], item[1].card_id))
        return results

    @staticmethod
    def _extract_concept_vector(raw_text: str, poll_clean_text: str) -> dict[str, float]:
        vec: dict[str, float] = {}
        for cname, pat in CONCEPT_PATTERNS.items():
            target = poll_clean_text if cname in ("queue_cooldown", "rate_limit_ban", "scraping_crawl") else raw_text
            matches = pat.findall(target)
            if matches:
                vec[cname] = min(1.35, 1.0 + 0.15 * (len(matches) - 1))
        return vec

    @staticmethod
    def _concept_cosine(q_vec: dict[str, float], card_concepts: tuple[str, ...]) -> float:
        if not q_vec or not card_concepts:
            return 0.0
        weights = [1.0 if idx == 0 else 0.65 for idx in range(len(card_concepts))]
        dot = sum(q_vec.get(c, 0.0) * w for c, w in zip(card_concepts, weights))
        if dot <= 0.0:
            return 0.0
        q_norm = math.sqrt(sum(v * v for v in q_vec.values()))
        c_norm = math.sqrt(sum(w * w for w in weights))
        return dot / max(1e-6, q_norm * c_norm)

    @staticmethod
    def _cross_pair_boost(q_vec: dict[str, float], card_id: str) -> float:
        boost = 0.0
        for ca, cb, target_id, val in CROSS_CONCEPT_INTERACTIONS:
            if target_id == card_id and q_vec.get(ca, 0.0) > 0.0 and q_vec.get(cb, 0.0) > 0.0:
                boost = max(boost, val)
        return boost

    @staticmethod
    def _bm25_score(
        q_terms: tuple[str, ...],
        doc_terms: tuple[str, ...],
        idf: dict[str, float],
        avg_dl: float,
    ) -> float:
        if not q_terms or not doc_terms:
            return 0.0
        tf_map: dict[str, int] = {}
        for t in doc_terms:
            tf_map[t] = tf_map.get(t, 0) + 1
        dl = len(doc_terms)
        k1, b = 1.5, 0.75
        score = 0.0
        for qt in set(q_terms):
            tf = tf_map.get(qt, 0)
            if tf <= 0:
                continue
            term_idf = idf.get(qt, 0.5)
            denom = tf + k1 * (1.0 - b + b * (dl / avg_dl))
            score += term_idf * (tf * (k1 + 1.0)) / denom
        return score

    @classmethod
    def match_action_triggered_cards(cls, ctx: TranscriptWindowContext) -> list[RuleCard]:
        if not ctx.current_turn_tool_calls:
            return []
        cards = load_all_cards()
        triggered: list[RuleCard] = []
        seen_ids = set(ctx.active_card_ids)

        for tc in ctx.current_turn_tool_calls[-8:]:
            tname = str(tc.get("name") or "")
            args = unwrap_transcript_args(tc.get("args"))
            path_val = str(args.get("Path") or "").strip('"').lower()
            blob = " ".join(str(v) for v in args.values()).lower()[:4000]

            for card in cards:
                if card.pinned or card.card_id in seen_ids or not card.tools:
                    continue
                if tname not in card.tools:
                    continue
                path_hit = bool(card.paths) and any(
                    (path_val.endswith(p.lower()) if p.startswith(".") else p.lower() in path_val)
                    for p in card.paths
                )
                is_non_matching_markdown = path_val.endswith(".md") and not path_hit
                code_hit = (
                    not is_non_matching_markdown
                    and bool(card.code)
                    and any(tok.lower() in blob for tok in card.code)
                )
                if path_hit or code_hit:
                    triggered.append(card)
                    seen_ids.add(card.card_id)
        return triggered

    @staticmethod
    def format_card(card: RuleCard) -> str:
        return f"[CARD:{card.card_id}] {card.body}"
