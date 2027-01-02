"""
Context-aware PreInvocation cognitive router (v5.0):
- Uses hybrid BM25 + 28-D dense concept & cross-pair retrieval over modular cards (`cards/*.md`).
- Deduplicates active cards and preloaded skills across the post-compaction transcript window
  so context is never polluted with stacked duplicate copies.
- Fires mid-turn action-triggered cards (`invocationNum >= 1`) when a tool call touches a new
  specialized domain (`{tool, path, code}`).
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from campaign_policy import CampaignExecutionPolicy, META_QUOTED_PROMPT_RE, is_pause_or_readonly_prompt
from card_lexicon import EXHAUSTIVE_PRE_SUBMIT_AUDIT_BODY, EXHAUSTIVE_PRE_SUBMIT_AUDIT_RAW
from card_retriever import CONCEPT_PATTERNS, INLINE_NEGATED_POLL_RE, CardRetriever, load_all_cards
from codebase_scale_policy import CodebaseScalePolicy
from compaction_vault import CompactionMemoryVault, _clip_utf8_head_tail
from models import is_background_worker_agent, is_user_turn_boundary, rehydrate_truncated_steps
from slash_command_router import PURE_TRANSLATE_OR_EXPLAIN_RE, SlashCommandAutoRouter

MANDATE_TAG = "[SENIOR_STANDARDS_ROOT_CAUSE_MANDATE]"
ADVERSARIAL_PRE_SUBMIT_TAG = "[ADVERSARIAL_PRE_SUBMIT_AUDIT_MANDATE]"
POST_COMPACTION_GROUND_TRUTH_TAG = "[POST_COMPACTION_GROUND_TRUTH_MANDATE]"
TURN_DEDUP_SCAN_BYTES = 524288
MAX_PRE_INVOCATION_UTF8_BYTES = 38000
NATIVE_PROGRESS_OVERRIDE_BLOCK = (
    "[NATIVE_PROGRESS_OVERRIDE] PROGRESS UI RULE UPDATE (SUPERSEDES ALL EARLIER TURNS IN THIS CHAT): "
    "NEVER output inline Markdown progress blocks ('\u041f\u0440\u043e\u0433\u0440\u0435\u0441\u0441: K/N' / "
    "'Progress: K/N' or '- \u2713 / \u25b6 / \u25cb' step lists) in chat messages - even if earlier assistant "
    "messages in this conversation used that format! Track multi-step tasks EXCLUSIVELY via the native "
    "`update_steps` and `update_focus` tools so only Antigravity's built-in steps card appears, and keep "
    "chat prose concise and clean."
)

TRIVIAL_ACK_RE = re.compile(
    r"^[\s.!?]*(?:ok|okay|k|yes|no|yep|thanks|thank\s+you|thx|go|lgtm|"
    r"\u0434\u0430|\u043d\u0435\u0442|\u043e\u043a|\u043e\u043a\u0435\u0439|\u0430\u0433\u0430|\u0443\u0433\u0443|"
    r"\u0441\u043f\u0430\u0441\u0438\u0431\u043e|\u0441\u044f\u043f|\u043f\u043e\u043d\u044f\u043b|\u0445\u043e\u0440\u043e\u0448\u043e|\u043d\u043e\u0440\u043c|\u0433\u043e|\u0434\u0430\u0432\u0430\u0439)[\s.!?]*$",
    re.IGNORECASE,
)

FORMAL_DOC_OPT_IN_RE = re.compile(
    r"(?:\b(?:formal|official|legal|contract|cover\s+letter|complaint|ombudsman|regulator\w*|"
    r"demand\s+letter|lawsuit|affidavit|grievance|postmortem|compliance\s+(?:filing|disclosure|response)|"
    r"(?:lawyer|attorney|legal\s+counsel)\b)|\b(?:\u043e\u0444\u0438\u0446\u0438\u0430\u043b\u044c\u043d\w*|"
    r"\u044e\u0440\u0438\u0434\u0438\u0447\u0435\u0441\u043a\w*|\u043f\u0440\u0435\u0442\u0435\u043d\u0437\w*|"
    r"\u0436\u0430\u043b\u043e\u0431\w*|\u043e\u043c\u0431\u0443\u0434\u0441\u043c\u0435\u043d\w*|\u0440\u0435\u0433\u0443\u043b\u044f\u0442\u043e\u0440\w*|"
    r"\u044e\u0440\u0438\u0441\u0442\w*|\u0430\u0434\u0432\u043e\u043a\u0430\u0442\w*|\u0434\u043e\u0441\u0443\u0434\u0435\u0431\u043d\w*|\u0438\u0441\u043a\u043e\u0432\w*|\u043f\u043e\s+\u0437\u0430\u043a\u043e\u043d\u0443)\b|"
    r"\u05db\u05ea\u05d1\s+\u05ea\u05dc\u05d5\u05e0\u05d4|\u05e0\u05e6\u05d9\u05d1\u05d5\u05ea\s+(?:\u05ea\u05dc\u05d5\u05e0\u05d5\u05ea|\u05e4\u05e0\u05d9\u05d5\u05ea)|\u05de\u05db\u05ea\u05d1\s+\u05d4\u05ea\u05e8\u05d0\u05d4)",
    re.IGNORECASE,
)

EXHAUSTIVE_PRE_SUBMIT_AUDIT_RE = re.compile(EXHAUSTIVE_PRE_SUBMIT_AUDIT_RAW, re.IGNORECASE)

ADVERSARIAL_PRE_SUBMIT_AUDIT_BLOCK = (
    f"{ADVERSARIAL_PRE_SUBMIT_TAG} ZERO-ERROR PRE-SUBMISSION STRESS-AUDIT MANDATE: "
    "The user demanded exhaustive zero-error verification before submission. Do NOT reply from memory or "
    "eyeball drafts - execute all 5 orthogonal verification planes now: "
    "(1) RAW GROUND TRUTH & METADATA: Re-read ALL primary source files on disk and extract embedded "
    "file/EXIF/media creation timestamps; "
    "(2) PROGRAMMATIC INVARIANT & SCRIPT-PURITY CHECK: Run a deterministic script verifying every ID/account "
    "checksum (mod-10/Luhn/IBAN/schema), line-item sum/total, calendar date-vs-weekday & UTC/local timezone, "
    "1:1 exhibit/page-range citation, and zero mixed-script keyboard-layout homoglyphs; "
    "(3) STRICT t1 < t2 < t3 CHRONOLOGY & 1:1 DISAMBIGUATION: Verify linear (Actor -> Action -> Exact Object "
    "-> Count/Time) ordering with zero fabricated micro-timestamps and zero blanket 'never existed' denials; "
    "(4) ADVERSARIAL COUNTERPART RED-TEAM CRITIC: Attack the package from the opposing counsel/regulator/"
    "auditor/reviewer perspective (dispatching an independent Model='inherit' critic subagent in parallel on "
    "multi-file packages) to catch any self-contradiction or unsupported claim; "
    "(5) PAGE-BY-PAGE (1..N) RENDERED VISUAL QA & PRE-SUBMIT STOP: Inspect every rendered page 1..N of "
    "generated .pdf/.docx/.pptx deliverables via read_file (page_image) for BiDi/RTL, signature, table, and "
    "pagination integrity, cross-check against the live destination form, and STOP strictly BEFORE clicking "
    "final Submit/Pay so the user can review."
)

FACTUAL_OR_MEMORY_CHALLENGE_RE = re.compile(
    r"\b(?:"
    + r"(?:re-?read\s+(?:everything|all|the)|double[- ]?check\s+(?:your|the)\s+(?:letter|draft|facts|timeline)|"
    r"you\s+(?:forgot|misread|conflated|mixed\s+up|aren'?t\s+reading)|contradict(?:s|ing)?\s+(?:yourself|what\s+i|our|the)|"
    r"self[- ]contradict\w*)|"
    r"(?:\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c|\u043f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u0439)\b|"
    r"\u0447\u0442\u043e\s+\u0442\u044b\s+\u043d\u0435\u0441[\u0435\u0451]\u0448\u044c\b|"
    r"(?:\u043d\u0435\s+\u0447\u0438\u0442\u0430\u0435\u0448\u044c|\u0441\u0430\u043c\s+\u0437\u0430\u0431\u044b\u043b|\u0443\u0436\u0435\s+\u0437\u0430\u0431\u044b\u043b)\b|"
    r"(?:\u0441\u0430\u043c\s+\u0441\u0435\u0431\u0435\s+\u043f\u0440\u043e\u0442\u0438\u0432\u043e\u0440\u0435\u0447\w*|\u043f\u0440\u043e\u0442\u0438\u0432\u043e\u0440\u0435\u0447\u0438\u0448\u044c\s+\u0441\u0430\u043c\s+\u0441\u0435\u0431\u0435)\b|"
    r"(?:\u043f\u043e\u0434\u0441\u0442\u0430\u0432\u043b\u044f\u0435\u0448\u044c|\u0447\u0443\u0442\u044c\s+(?:[^\n.!?]{0,15}\s+)?\u043d\u0435\s+\u043f\u043e\u0434\u0441\u0442\u0430\u0432\u0438\u043b|\u0432\u0441[\u0435\u0451]\s+\u043f\u043e\u0440\u0438\u0448\u044c)\b|"
    + EXHAUSTIVE_PRE_SUBMIT_AUDIT_BODY
    + r")",
    re.IGNORECASE,
)

FIRST_PASS_BUG_RE = CONCEPT_PATTERNS["causal_bug"]
ARCHITECTURE_BUILD_RE = CONCEPT_PATTERNS["architecture"]


class RootCausePolicy:
    """Retrieves deduplicated domain cards before reasoning and on mid-turn tool actions."""

    @staticmethod
    def is_recurring_failure_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["recurring_bug"].search(user_input))

    @staticmethod
    def is_human_message_draft_prompt(user_input: str) -> bool:
        if not user_input or FORMAL_DOC_OPT_IN_RE.search(user_input):
            return False
        return bool(CONCEPT_PATTERNS["human_chat_voice"].search(user_input))

    @staticmethod
    def is_user_confusion_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["topology_clarity"].search(user_input))

    @staticmethod
    def is_ui_dashboard_ia_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["dashboard_ia"].search(user_input))

    @staticmethod
    def is_scheduler_pacing_prompt(user_input: str) -> bool:
        if not user_input:
            return False
        cleaned = INLINE_NEGATED_POLL_RE.sub(" ", user_input)
        return bool(
            CONCEPT_PATTERNS["queue_cooldown"].search(cleaned)
            or CONCEPT_PATTERNS["rate_limit_ban"].search(cleaned)
            or CONCEPT_PATTERNS["scraping_crawl"].search(cleaned)
        )

    @staticmethod
    def is_cyber_defensive_shield_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["defensive_appsec"].search(user_input))

    @staticmethod
    def is_bottleneck_challenge_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["bottleneck_challenge"].search(user_input))

    @staticmethod
    def is_browser_capability_challenge_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["browser_challenge"].search(user_input))

    @staticmethod
    def is_web_form_prompt(user_input: str) -> bool:
        if not user_input:
            return False
        if CONCEPT_PATTERNS["defensive_appsec"].search(user_input) and "\u0444\u043e\u0440\u043c\u0443 \u0437\u0430\u0434\u0430\u0447\u0438" in user_input.lower():
            return False
        return bool(CONCEPT_PATTERNS["web_form_combobox"].search(user_input))

    @staticmethod
    def is_end_to_end_signoff_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["prod_sink_signoff"].search(user_input))

    @staticmethod
    def is_conversation_spinoff_prompt(user_input: str) -> bool:
        return bool(user_input and CONCEPT_PATTERNS["chat_spinoff"].search(user_input))

    @classmethod
    def evaluate_pre_invocation(cls, payload: dict[str, Any]) -> dict[str, Any]:
        inv_num = payload.get("invocationNum")
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        last_user = str(payload.get("lastUserInput") or "").strip()
        if is_background_worker_agent(last_user, transcript_path):
            return {}
        ctx = CardRetriever.inspect_transcript_window(transcript_path)

        if isinstance(inv_num, int) and inv_num > 0:
            action_cards = CardRetriever.match_action_triggered_cards(ctx)
            if not action_cards:
                return {}
            return cls._wrap_injected_blocks([CardRetriever.format_card(c) for c in action_cards])

        if not last_user or not ctx.is_fresh_turn_0:
            return {}

        progress_override = (
            NATIVE_PROGRESS_OVERRIDE_BLOCK
            if (ctx.has_legacy_inline_progress_history and not ctx.has_native_progress_override)
            else ""
        )
        vault_chunks: list[str] = []
        if not ctx.has_parent_session_vault and not ctx.has_prior_checkpoint:
            p_vault = CompactionMemoryVault.build_parent_session_vault(transcript_path)
            if p_vault:
                vault_chunks.append(p_vault)
        if ctx.last_checkpoint_step_idx >= 0 and not ctx.has_vault_for_last_checkpoint:
            c_vault = CompactionMemoryVault.build_recovery_vault(
                transcript_path, ctx.last_checkpoint_step_idx
            )
            if c_vault:
                vault_chunks.append(c_vault)
        vault_block = "\n\n".join(vault_chunks)

        if PURE_TRANSLATE_OR_EXPLAIN_RE.search(last_user) or is_pause_or_readonly_prompt(last_user):
            return cls._assemble_bounded_pre_invocation([], vault_block, progress_override)
        if META_QUOTED_PROMPT_RE.search(last_user):
            return cls._assemble_bounded_pre_invocation([], vault_block, progress_override)
        effective_user = CardRetriever.synthesize_proposal_followup_input(last_user, ctx)
        if effective_user == last_user and len(last_user) <= 20 and TRIVIAL_ACK_RE.match(last_user):
            if not CampaignExecutionPolicy.is_active_exhaustive_session(last_user, transcript_path):
                return cls._assemble_bounded_pre_invocation([], vault_block, progress_override)

        formal_opt_in = bool(FORMAL_DOC_OPT_IN_RE.search(effective_user))
        factual_challenge = bool(FACTUAL_OR_MEMORY_CHALLENGE_RE.search(effective_user))
        picked_cards = CardRetriever.retrieve_for_turn_start(
            effective_user, ctx, formal_doc_opt_in=formal_opt_in
        )
        picked_ids = {c.card_id for c in picked_cards}

        if (
            (formal_opt_in or factual_challenge)
            and "high-stakes-factual-precision" not in picked_ids
            and "high-stakes-factual-precision" not in ctx.active_card_ids
        ):
            for c in load_all_cards():
                if c.card_id == "high-stakes-factual-precision":
                    picked_cards.append(c)
                    picked_ids.add(c.card_id)
                    break

        if (
            CodebaseScalePolicy.is_whole_codebase_mission(effective_user)
            and "ui-preserve-proportions-qa" not in picked_ids
            and "ui-preserve-proportions-qa" not in ctx.active_card_ids
        ):
            for c in load_all_cards():
                if c.card_id == "ui-preserve-proportions-qa":
                    picked_cards.append(c)
                    break

        active_blocks: list[str] = [CardRetriever.format_card(c) for c in picked_cards]
        current_turn_sys = cls._current_turn_system_text(transcript_path)
        if (
            (factual_challenge or (ctx.has_prior_checkpoint and formal_opt_in))
            and POST_COMPACTION_GROUND_TRUTH_TAG not in current_turn_sys
        ):
            if ctx.latest_tokens >= 300000 and ctx.recent_files:
                active_blocks.append(
                    f"{POST_COMPACTION_GROUND_TRUTH_TAG} HIGH-CONTEXT GROUND-TRUTH GUARD: Never guess from "
                    "'<CONTEXT_SUMMARY>'! Because active context exceeds 300K tokens, reason directly in ONE pass "
                    "over the verbatim primary-source outputs already loaded in this post-checkpoint window (calling "
                    "read_file ONLY for a missing primary file not yet in the active window), and verify every "
                    "(Actor -> Action -> Exact Object -> Time) step in strict monotonic t1 < t2 < t3 order."
                )
            else:
                active_blocks.append(
                    f"{POST_COMPACTION_GROUND_TRUTH_TAG} LOSSY-MEMORY GUARD: Never draft, revise, or defend "
                    "chronological/legal/technical facts from compacted '<CONTEXT_SUMMARY>' memory alone! Before "
                    "writing, call read_file / run_command to re-read ALL foundational primary documents on disk "
                    "(including original '.docx' XML, specs, prior filings, and pre-compaction 'transcript_full.jsonl' "
                    "user turns), and verify every (Actor -> Action -> Exact Object -> Count/Date/Amount) step 1:1 "
                    "in strict t1 < t2 < t3 chronological order so zero events or objects are conflated."
                )

        if EXHAUSTIVE_PRE_SUBMIT_AUDIT_RE.search(effective_user) and ADVERSARIAL_PRE_SUBMIT_TAG not in current_turn_sys:
            active_blocks.append(ADVERSARIAL_PRE_SUBMIT_AUDIT_BLOCK)

        for campaign_block in CampaignExecutionPolicy.build_pre_invocation_directives(
            last_user, transcript_path, active_card_ids=ctx.active_card_ids
        ):
            active_blocks.append(campaign_block)

        is_recurring = cls.is_recurring_failure_prompt(effective_user)
        for slash_block in SlashCommandAutoRouter.build_auto_slash_directives(
            effective_user,
            payload,
            latest_context_tokens=ctx.latest_tokens,
            recurring_bug=is_recurring,
            active_skill_tags=ctx.active_skill_tags,
        ):
            active_blocks.append(slash_block)

        return cls._assemble_bounded_pre_invocation(active_blocks, vault_block, progress_override)

    @classmethod
    def _assemble_bounded_pre_invocation(
        cls,
        active_blocks: list[str],
        vault_block: str,
        progress_override: str = "",
    ) -> dict[str, Any]:
        ordered_active = ([progress_override] if progress_override else []) + [b for b in active_blocks if b]
        if not ordered_active and not vault_block:
            return {}
        if not ordered_active:
            clipped_vault = _clip_utf8_head_tail(
                vault_block, MAX_PRE_INVOCATION_UTF8_BYTES, "[vault clipped to 38KB ceiling]"
            )
            return cls._wrap_injected_blocks([clipped_vault])

        active_joined = "\n\n".join(ordered_active)
        active_bytes = len(active_joined.encode("utf-8"))
        if not vault_block:
            if active_bytes > MAX_PRE_INVOCATION_UTF8_BYTES:
                active_joined = _clip_utf8_head_tail(active_joined, MAX_PRE_INVOCATION_UTF8_BYTES)
            return cls._wrap_injected_blocks([active_joined])

        vault_budget = MAX_PRE_INVOCATION_UTF8_BYTES - active_bytes - 2
        if vault_budget < 512:
            if active_bytes > MAX_PRE_INVOCATION_UTF8_BYTES:
                active_joined = _clip_utf8_head_tail(active_joined, MAX_PRE_INVOCATION_UTF8_BYTES)
            return cls._wrap_injected_blocks([active_joined])
        clipped_vault = _clip_utf8_head_tail(
            vault_block, vault_budget, "[vault clipped to fit 38KB PreInvocation ceiling]"
        )
        return cls._wrap_injected_blocks([active_joined, clipped_vault])

    @staticmethod
    def _current_turn_system_text(transcript_path: str) -> str:
        if not transcript_path:
            return ""
        expanded = os.path.expanduser(transcript_path)
        try:
            if os.path.islink(expanded) or not os.path.isfile(expanded):
                return ""
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > TURN_DEDUP_SCAN_BYTES:
                    fh.seek(size - TURN_DEDUP_SCAN_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return ""

        steps: list[dict[str, Any]] = []
        last_user_idx = -1
        for raw in raw_lines:
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if isinstance(obj, dict):
                steps.append(obj)
                if is_user_turn_boundary(obj):
                    last_user_idx = len(steps) - 1
        if last_user_idx < 0:
            return ""

        sys_steps = [s for s in steps[last_user_idx + 1 :] if s.get("type") == "SYSTEM_MESSAGE"]
        if not sys_steps:
            return ""
        if any("<truncated " in str(s.get("content") or "") or s.get("truncated_fields") for s in sys_steps):
            sys_steps = rehydrate_truncated_steps(sys_steps, expanded, ("content",))
        return "\n".join(str(s.get("content") or "") for s in sys_steps)

    @staticmethod
    def _wrap_injected_blocks(blocks: list[str]) -> dict[str, Any]:
        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": "\n\n".join(blocks),
                    }
                }
            ]
        }
