"""
Universal Chief-Architect Implicit Spec Expansion, Domain-Decomposed Subagent Fleet & Adversarial Critic Policy:
1. Detects multi-module feature/subsystem builds, greenfield web apps/portals/simulators/curricula, human/cognitive
   psychology optimization missions, and terse "make X production-ready" prompts in PreInvocation so the coordinator
   fans out parallel `Model='inherit'` specialist subagents + cold-eyes Domain Adversarial Critics.
2. Enforces an independent adversarial subagent audit (`principal-auditor` / domain-specific `self` critic) at Stop
   whenever a coordinator modifies `>= 5` non-test executable code files, builds `>= 4` project code/UI files in a
   greenfield or multi-track mission, or modifies `>= 2` high-stakes security/auth/financial/infra code files solo.
"""
from __future__ import annotations

import os
import re
from typing import Any

from campaign_policy import META_QUOTED_PROMPT_RE, PAUSE_OR_READONLY_PROMPT_RE
from codebase_scale_policy import CodebaseScalePolicy
from models import resolve_tool_path, unwrap_transcript_args
from turn_diff_tracker import is_project_executable_code, is_project_ui_file

MIN_SOLO_MULTI_FILE_CODE_EDITS = 5
MIN_SOLO_APP_OR_MISSION_FILES = 4
MIN_GREENFIELD_FULL_WRITES = 2
MIN_SOLO_HIGH_STAKES_CODE_EDITS = 2

WORKFLOW_OR_TEAMWORK_RE = re.compile(
    r"(?:\b(?:run_workflow|multi[- ]agent\s+(?:workflow|orchestration)|team\s+of\s+agents|"
    r"parallel\s+(?:sub)?agents|spawn\s+(?:parallel\s+)?(?:sub)?agents|as\s+many\s+agents\s+as|"
    r"fan\s+out\s+(?:subagents|agents)\b)\b|"
    r"\b(?:\u043a\u043e\u043c\u0430\u043d\u0434\u043e\u0439\s+\u0430\u0433\u0435\u043d\u0442\u043e\u0432|"
    r"\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\w+\s+(?:\u0441\u0443\u0431)?\u0430\u0433\u0435\u043d\u0442\w*|"
    r"\u0437\u0430\u043f\u0443\u0441\w+\s+(?:[^\n.!?]{0,25}\s+)?(?:\u0441\u0443\u0431)?\u0430\u0433\u0435\u043d\u0442\w*|"
    r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:\u0445\u043e\u0447\u0435\u0448\u044c|\u0443\u0433\u043e\u0434\u043d\u043e|\u043d\u0443\u0436\u043d\u043e)\s+\u0430\u0433\u0435\u043d\u0442\u043e\u0432|"
    r"\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e\s+(?:\u043e\u0442\u0434\u0435\u043b\u044c\u043d\u044b\u043c\u0438\u0441?\s+)?\u0430\u0433\u0435\u043d\u0442\u0430\u043c\u0438\s+\u043f\u043e\s+\u0432\u0441\u0435\u043c)\b)",
    re.IGNORECASE,
)

BROAD_MULTI_DOMAIN_MISSION_RE = re.compile(
    r"(?:\b(?:prepare\b[^\n.!?]{0,65}\bfor\s+(?:release|launch|production|go[- ]?live)|"
    r"(?:release|production|launch|go[- ]?live)\s+readiness|"
    r"(?:audit|verify|check|fix|harden|review)\s+(?:all|every)\s+(?:the\s+)?"
    r"(?:services|microservices|modules|subsystems|endpoints|pages|screens|flows|pipelines))\b|"
    r"\b(?:(?:\u043f\u043e\u0434\u0433\u043e\u0442[\u043e\u0430]\u0432\w*|\u0433\u043e\u0442\u043e\u0432\w*)\b[^\n.!?]{0,85}"
    r"\b(?:\u043a|\u043f\u043e\u0434|\u0432)\s+(?:\u0440\u0435\u043b\u0438\u0437\w*|\u0437\u0430\u043f\u0443\u0441\u043a\w*|\u043f\u0440\u043e\u0434\w*|\u0432\u044b\u043a\u0430\u0442\w*)|"
    r"(?:\u043f\u0440\u043e\u0432\u0435\u0440\w*|\u043f\u0440\u043e\u0430\u0443\u0434\u0438\u0440\w*|\u043f\u043e\u0447\u0438\u043d\w*|\u043f\u0440\u043e\u0439\u0434\w+\s+\u043f\u043e)\s+\u0432\u0441(?:\u0435|\u0451|\u0435\u0445|\u0435\u043c)\s+"
    r"(?:\u0441\u0435\u0440\u0432\u0438\u0441\w*|\u043c\u0438\u043a\u0440\u043e\u0441\u0435\u0440\u0432\u0438\u0441\w*|\u043c\u043e\u0434\u0443\u043b\w*|\u043f\u043e\u0434\u0441\u0438\u0441\u0442\u0435\u043c\w*|\u044d\u043d\u0434\u043f\u043e\u0438\u043d\u0442\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*|\u0440\u0430\u0437\u0434\u0435\u043b\w*|\u0444\u043b\u043e\u0443))\b)",
    re.IGNORECASE,
)

PURE_QUESTION_OR_EXPLAIN_RE = re.compile(
    r"^\s*(?:is|are|was|were|why|how|what|when|where|who|explain|describe|show\s+me|tell\s+me|translate|"
    r"\u043f\u043e\u0447\u0435\u043c\u0443|\u0437\u0430\u0447\u0435\u043c|\u043a\u0430\u043a\s+\u0443\u0441\u0442\u0440\u043e\u0435\u043d\w*|"
    r"\u043e\u0431\u044a\u044f\u0441\u043d\u0438|\u0440\u0430\u0441\u0441\u043a\u0430\u0436\u0438|\u043f\u043e\u043a\u0430\u0436\u0438|\u043f\u0435\u0440\u0435\u0432\u0435\u0434\u0438)\b",
    re.IGNORECASE,
)

IMPERATIVE_ACTION_CUE_RE = re.compile(
    r"\b(?:make|build|create|develop|implement|architect|design|finish|ship|bring|prepare|wire|harden|integrate|"
    r"\u0441\u0434\u0435\u043b\u0430\u0439|\u0441\u043e\u0437\u0434\u0430\w*|\u0440\u0430\u0437\u0440\u0430\u0431\u043e\u0442\u0430\w*|"
    r"\u0440\u0435\u0430\u043b\u0438\u0437\u0443\u0439|\u0434\u043e\u0432\u0435\u0434\u0438|\u0434\u043e\u0434\u0435\u043b\u0430\u0439|\u0434\u0435\u043b\u0430\u0439|"
    r"\u0437\u0430\u043a\u043e\u043d\u0447\u0438|\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u044c|\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439|\u0432\u043d\u0435\u0434\u0440\u0438|"
    r"\u05ea\u05e2\u05e9\u05d4|\u05ea\u05d1\u05e0\u05d4|\u05ea\u05db\u05d9\u05df)\b",
    re.IGNORECASE,
)

UI_MICRO_TWEAK_RE = re.compile(
    r"(?:\b(?:fix|adjust|change|tweak|update)\s+(?:this\s+|the\s+)?(?:button|icon|padding|margin|color|font|typo|spacing)\b|"
    r"\b(?:\u0441\u0434\u0435\u043b\u0430\u0439|\u0434\u043e\u0432\u0435\u0434\u0438|\u043f\u043e\u043f\u0440\u0430\u0432\u044c)\s+"
    r"(?:\u044d\u0442[\u0443\u043e\u0438]\s+)?(?:\u043a\u043d\u043e\u043f\u043a\w*|\u0438\u043a\u043e\u043d\u043a\w*|"
    r"\u043e\u0442\u0441\u0442\u0443\u043f\w*|\u0446\u0432\u0435\u0442\w*|\u0448\u0440\u0438\u0444\u0442\w*|\u043e\u043f\u0435\u0447\u0430\u0442\u043a\w*)\b)",
    re.IGNORECASE,
)

HUMAN_PSYCHOLOGY_OR_PEDAGOGY_CUE_RE = re.compile(
    r"(?:\b(?:cognitive\s+(?:psychology|load|science)|human\s+psychology|ux\s+psychology|conversion\s+psychology|"
    r"learning\s+science|active\s+recall|spaced\s+repetition|feynman|interleav\w+|pedagog\w*|"
    r"interactive\s+(?:study|learning|training|trainer|simulator|portal|course|textbook))\b|"
    r"\b(?:\u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\w*|\u043a\u043e\u0433\u043d\u0438\u0442\u0438\u0432\w*|"
    r"\u043f\u0435\u0434\u0430\u0433\u043e\u0433\w*|\u0438\u043d\u0442\u0435\u0440\u0432\u0430\u043b\u044c\u043d\w+\s+\u043f\u043e\u0432\u0442\u043e\u0440\w*|"
    r"\u0437\u0430\u043f\u043e\u043c\u043d\u0438\w+\s+\u043c\u0430\u0442\u0435\u0440\u0438\u0430\u043b|"
    r"\u0432\u0443\u043d\u0434\u0435\u0440\u043a\u0438\u043d\u0434\w*|\u0441\u0430\u0439\u0442[-\s]+\u0443\u0447\u0435\u0431\u043d\u0438\u043a|"
    r"\u0442\u0440\u0435\u043d\u0430\u0436[\u0435\u0451]\u0440\w*)\b)",
    re.IGNORECASE,
)

GREENFIELD_OR_MULTI_DELIVERABLE_RE = re.compile(
    r"(?:"
    r"\b(?:build|create|develop|design|architect)\s+(?:an?\s+|the\s+|our\s+)?(?:complete\s+|full\s+|interactive\s+|new\s+)?"
    r"(?:website|web\s+app(?:lication)?|study\s+portal|learning\s+(?:portal|platform|site|app)|"
    r"training\s+(?:portal|platform|simulator)|simulator|interactive\s+platform|multi[- ]page\s+(?:site|app))\b|"
    r"\b(?:\u0441\u043e\u0437\u0434\u0430\w*|\u0440\u0430\u0437\u0440\u0430\u0431\u043e\u0442\u0430\w*|\u0441\u0434\u0435\u043b\u0430\u0439|\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439|\u043f\u043e\u0441\u0442\u0440\u043e\u0439)\b"
    r"[^\n.!?]{0,75}\b(?:\u0441\u0430\u0439\u0442(?:\s+\u0443\u0447\u0435\u0431\u043d\u0438\u043a)?|\u0432\u0435\u0431[-\s]?\u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\w*|"
    r"\u043f\u043e\u0440\u0442\u0430\u043b\w*|\u043f\u043b\u0430\u0442\u0444\u043e\u0440\u043c\w*|\u0442\u0440\u0435\u043d\u0430\u0436[\u0435\u0451]\u0440\w*|"
    r"\u0441\u0438\u043c\u0443\u043b\u044f\u0442\u043e\u0440\w*|\u0443\u0447\u0435\u0431\u043d\u0438\u043a\w*)\b|"
    r"(?:^|\n)\s*1[.)]\s+\S[\s\S]{30,900}?\n\s*2[.)]\s+\S[\s\S]{10,450}?"
    r"\b(?:build|create|develop|design|architect|write|prepare|"
    r"\u0441\u043e\u0437\u0434\u0430\w*|\u0440\u0430\u0437\u0440\u0430\u0431\u043e\u0442\u0430\w*|\u0441\u0434\u0435\u043b\u0430\w*|\u043d\u0430\u043f\u0438\u0448\w*|\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\w*)\b"
    r"[^\n.!?]{0,65}\b(?:report|website|web\s+app|portal|platform|simulator|"
    r"\u043e\u0442\u0447[\u0435\u0451]\u0442\w*|\u0441\u0430\u0439\u0442\w*|\u043f\u043e\u0440\u0442\u0430\u043b\w*|\u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\w*|\u0442\u0440\u0435\u043d\u0430\u0436[\u0435\u0451]\u0440\w*)\b"
    r")",
    re.IGNORECASE,
)

SUBSYSTEM_PROD_ORCHESTRATION_RE = re.compile(
    r"(?:"
    r"\b(?:(?:make|get|bring|prepare|finish|build|ship)\b[^\n.!?]{0,65}\b(?:production[- ]?ready|ready\s+for\s+prod(?:uction)?)|"
    r"ship\s+(?:it\s+|this\s+|everything\s+|the\s+\w+\s+)?to\s+prod(?:uction)?|"
    r"you\s+haven'?t\s+thought\s+through|think\s+through\s+(?:every|all)\b|"
    r"end[- ]to[- ]end\s+(?:production|subsystem|feature|flow|pipeline)|"
    r"(?:implement|architect|design|finish|harden|wire|integrate)\b[^\n.!?]{0,80}\b"
    r"(?:payout\w*|withdrawal\w*|wallet\s+(?:binding|payout\w*|withdrawal\w*|ledger|system)|escrow|kyc\b|"
    r"billing\s+(?:pipeline|system|engine|flow)|payment\s+(?:system|flow|rail|gateway|pipeline)|"
    r"oauth2?\s+(?:flow|integration|provider)|sso\b|rbac\s+(?:system|engine)|step[- ]up\s+auth|two[- ]factor|2fa)|"
    r"(?<!docker\s)(?<!ci\s)(?<!the\s)(?<!our\s)\bbuild\s+(?:the\s+|a\s+|an\s+|our\s+)?"
    r"(?:payout\w*|withdrawal\w*|wallet\s+(?:binding|payout\w*|ledger|system)|kyc\s+(?:flow|verification|system)|"
    r"payment\s+(?:system|flow|rail|gateway|pipeline)|oauth2?\s+(?:flow|integration)|rbac\s+system))\b|"
    r"\b(?:\u0441\u0434\u0435\u043b\u0430\u0439|\u0434\u043e\u0432\u0435\u0434\u0438|\u0434\u043e\u0434\u0435\u043b\u0430\u0439|\u0437\u0430\u043a\u043e\u043d\u0447\u0438|\u0432\u044b\u0432\u0435\u0434\u0438)\b"
    r"[^\n.!?]{0,85}\b(?:\u043f\u043e\u0434\s+\u043f\u0440\u043e\u0434|\u0432\s+\u043f\u0440\u043e\u0434\b|\u043a\s+\u043f\u0440\u043e\u0434\u0443|"
    r"\u0434\u043e\s+\u0443\u043c\u0430|\u043f\u043e\u0434\s+\u043a\u043b\u044e\u0447)\b|"
    r"\b(?:\u0442\u044b\s+[^\n.!?]{0,30}\u043d\u0435\s+\u043f\u0440\u043e\u0434\u0443\u043c\u0430\w*|"
    r"\u043d\u0435\s+\u043f\u0440\u043e\u0434\u0443\u043c\u0430\w*\s+(?:\u0442\u044b|\u0432\u044b\u0432\u043e\u0434\w*|\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*|\u043a\u043e\u0448\u0435\u043b\w*|kyc)|"
    r"\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439\w*\s+(?:\u0432\u0441[\u0435\u0451]|\u0441\u0430\u0439\u0442\w*|\u0434\u043e\s+\u043c\u0435\u043b\u043e\u0447\u0435\u0439|\u043a\u0430\u0436\u0434\w+))\b|"
    r"\b(?:\u0441\u0434\u0435\u043b\u0430\u0439|\u0440\u0435\u0430\u043b\u0438\u0437\u0443\u0439|\u0441\u043f\u0440\u043e\u0435\u043a\u0442\u0438\u0440\u0443\u0439|\u0434\u043e\u0434\u0435\u043b\u0430\u0439|\u0437\u0430\u043a\u043e\u043d\u0447\u0438|\u0432\u043d\u0435\u0434\u0440\u0438|\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439)\b"
    r"[^\n.!?]{0,85}\b(?:\u0432\u044b\u0432\u043e\u0434\w*\s+(?:\u0441\u0440\u0435\u0434\u0441\u0442\u0432|\u0434\u0435\u043d\u0435\u0433|\u043a\u0440\u0438\u043f\u0442\w*|\u043d\u0430\s+\u043a\u043e\u0448\u0435\u043b\w*)|"
    r"\u043f\u0440\u0438\u0432\u044f\u0437\w+\s+\u043a\u043e\u0448\u0435\u043b\w*|\u0432\u0435\u0440\u0438\u0444\u0438\u043a\w+\s+kyc|"
    r"\u043f\u043b\u0430\u0442[\u0435\u0451]\u0436\w+\s+(?:\u0441\u0438\u0441\u0442\u0435\u043c\w*|\u043c\u043e\u0434\u0443\u043b\w*|\u0448\u043b\u044e\u0437\w*))\b|"
    r"(?:\u05ea\u05e2\u05e9\u05d4|\u05ea\u05d1\u05e0\u05d4|\u05ea\u05db\u05d9\u05df)[^\n.!?]{0,45}\u05de\u05d5\u05db\u05df\s+\u05dc\u05e4\u05e8\u05d5\u05d3\u05e7\u05e9\u05df"
    r")",
    re.IGNORECASE,
)

SOLO_OPT_OUT_RE = re.compile(
    r"\b(?:without\s+(?:sub)?agents?|no\s+(?:sub)?agents?|work\s+solo|single\s+agent\s+only|"
    r"skip\s+(?:audit|verification)|no\s+(?:audit|verification)|code\s+only|"
    r"\u0431\u0435\u0437\s+(?:\u0441\u0443\u0431)?\u0430\u0433\u0435\u043d\u0442\w*|"
    r"\u0432\s+\u043e\u0434\u043d\u043e\u043c\s+\u0430\u0433\u0435\u043d\u0442\w*|"
    r"\u0431\u0435\u0437\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0438|\u0430\u0443\u0434\u0438\u0442\u0430)|"
    r"\u0441\u0430\u043c\s+\u043f\u0440\u043e\u0432\u0435\u0440\u044e|\u043d\u0435\s+\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0439)\b",
    re.IGNORECASE,
)

HIGH_STAKES_SUBSYSTEM_FILE_RE = re.compile(
    r"(?:^|[/._-])(?:"
    r"auth(?:z|n|entication|orization)?|login|oauth2?|oidc|jwt|sso|rbac|rls|permissions?|"
    r"kyc|aml|payments?|payouts?|withdraw(?:al)?s?|deposits?|wallets?|ledgers?|escrow|"
    r"billing|finance|treasury|webhooks?|crypto|encrypt(?:ion)?|secrets?|vault|"
    r"firewall|sudoers|vpn"
    r")(?:$|[/._-])",
    re.IGNORECASE,
)


class AutonomousOrchestrationPolicy:
    """Routes multi-track builds to parallel inherit subagents + domain-specific adversarial critics."""

    @classmethod
    def _is_eligible_orchestration_prompt(cls, user_input: str) -> bool:
        if not user_input or PAUSE_OR_READONLY_PROMPT_RE.search(user_input) or META_QUOTED_PROMPT_RE.search(user_input):
            return False
        if SOLO_OPT_OUT_RE.search(user_input) or UI_MICRO_TWEAK_RE.search(user_input):
            return False
        if PURE_QUESTION_OR_EXPLAIN_RE.search(user_input):
            return False
        if user_input.rstrip().endswith("?") and not IMPERATIVE_ACTION_CUE_RE.search(user_input):
            return False
        return True

    @classmethod
    def is_multi_track_orchestration_prompt(cls, user_input: str) -> bool:
        if not cls._is_eligible_orchestration_prompt(user_input):
            return False
        has_psych_build = bool(
            HUMAN_PSYCHOLOGY_OR_PEDAGOGY_CUE_RE.search(user_input) and IMPERATIVE_ACTION_CUE_RE.search(user_input)
        )
        return bool(
            SUBSYSTEM_PROD_ORCHESTRATION_RE.search(user_input)
            or GREENFIELD_OR_MULTI_DELIVERABLE_RE.search(user_input)
            or has_psych_build
            or BROAD_MULTI_DOMAIN_MISSION_RE.search(user_input)
            or WORKFLOW_OR_TEAMWORK_RE.search(user_input)
        )

    @classmethod
    def build_subsystem_orchestration_directive(cls, user_input: str) -> str | None:
        if not cls._is_eligible_orchestration_prompt(user_input):
            return None
        has_psych = bool(HUMAN_PSYCHOLOGY_OR_PEDAGOGY_CUE_RE.search(user_input) and IMPERATIVE_ACTION_CUE_RE.search(user_input))
        has_greenfield = bool(GREENFIELD_OR_MULTI_DELIVERABLE_RE.search(user_input))
        has_prod = bool(SUBSYSTEM_PROD_ORCHESTRATION_RE.search(user_input))
        if not (has_prod or has_greenfield or has_psych):
            return None
        if has_psych:
            critic_tail = (
                " AND an independent Cognitive/Learning & UX Psychology Critic (`TypeName='self', Model='inherit'`) to "
                "cold-eyes audit active-recall-before-reveal (zero pre-reveal answer spoilers), progressive zero-jargon "
                "scaffolding, interactive visual mental models, spaced-repetition queue math, target-language parity, "
                "verified external media/videos, and 100% tab/drawer coverage before sign-off."
            )
        elif has_greenfield:
            critic_tail = (
                " AND an independent Product & UX Psychology Critic (`TypeName='self', Model='inherit'`) to cold-eyes "
                "audit 3-second comprehension, ~540-640px form proportions, responsive ergonomics, verified external "
                "links/media, and 100% tab/modal/drawer coverage before sign-off."
            )
        else:
            critic_tail = " before sign-off."
        return (
            "AUTO-SLASH [/teamwork CHIEF-ARCHITECT FLEET & ADVERSARIAL DOMAIN CRITICS ACTIVATED]: Multi-track "
            "build / subsystem mission detected. NEVER grind serially in 1 single thread (and ignore stale 'work solo' "
            "notes from trivial tasks when >= 4 files or >= 2 domains are involved): (1) Expand all unstated "
            "architectural, security, vendor/media, and human-psychology specs upfront; (2) Fan out 2-6 parallel "
            "`invoke_subagent(TypeName='self'|'research'|'principal-auditor', Model='inherit')` workers across "
            "disjoint tracks/files (actually opening and verifying external APIs/videos/links rather than scraping "
            "titles blindly); (3) Run an independent `principal-auditor` (`Model='inherit'`) pass for cross-file / "
            f"cross-document logical consistency, math/SQL invariants, and security{critic_tail}"
        )

    @classmethod
    def verify_subagent_audit_on_stop(
        cls,
        turn_steps: list[dict[str, Any]],
        modified_files: list[str],
        raw_user_input: str = "",
        *,
        is_worker: bool = False,
        cwd: str = "",
    ) -> str | None:
        if is_worker or not modified_files or SOLO_OPT_OUT_RE.search(raw_user_input or ""):
            return None
        if CodebaseScalePolicy.has_pending_async_work(turn_steps):
            return None

        prod_code_files, prod_app_files, high_stakes_files = cls._classify_modified_files(modified_files, cwd=cwd)
        used_any_subagent, audited_after_edit, full_write_app_count = cls._inspect_subagent_activity(
            turn_steps,
            prod_app_files,
            high_stakes_files if len(high_stakes_files) >= MIN_SOLO_HIGH_STAKES_CODE_EDITS else [],
            cwd=cwd,
        )
        needs_high_stakes_audit = len(high_stakes_files) >= MIN_SOLO_HIGH_STAKES_CODE_EDITS
        needs_multi_file_orchestration = len(prod_code_files) >= MIN_SOLO_MULTI_FILE_CODE_EDITS
        is_mission = cls.is_multi_track_orchestration_prompt(raw_user_input or "")
        needs_app_critic = len(prod_app_files) >= MIN_SOLO_APP_OR_MISSION_FILES and (
            full_write_app_count >= MIN_GREENFIELD_FULL_WRITES or is_mission
        )
        if not (needs_high_stakes_audit or needs_multi_file_orchestration or needs_app_critic):
            return None

        if needs_high_stakes_audit and not audited_after_edit:
            preview = ", ".join(os.path.basename(p) for p in high_stakes_files[:5])
            return (
                f"SENIOR-STANDARDS ADVERSARIAL SUBAGENT AUDIT GATE: You modified {len(high_stakes_files)} "
                f"high-stakes security/auth/financial/infra code files ({preview}) without an independent post-edit "
                "adversarial subagent audit! Never self-certify multi-file auth, KYC, wallet, payout, payment, "
                "webhook, crypto, or firewall diffs in a single thread: invoke 'principal-auditor' (Model='inherit') "
                "after all sensitive edits to audit them line-by-line for IDOR, step-up/cooldown bypass, TOCTOU "
                "double-spend races, ambiguous network-timeout fail-closed handling, and sibling caller drift, fix "
                "any findings, and re-verify tests before reporting done."
            )
        if (needs_multi_file_orchestration or needs_app_critic) and not used_any_subagent:
            target_list = prod_app_files if needs_app_critic else prod_code_files
            preview = ", ".join(os.path.basename(p) for p in target_list[:6])
            has_ui_or_psych = any(is_project_ui_file(p) for p in prod_app_files) or bool(
                HUMAN_PSYCHOLOGY_OR_PEDAGOGY_CUE_RE.search(raw_user_input or "")
            )
            psych_clause = (
                " AND dispatch an independent Product & Cognitive Psychology Critic (`invoke_subagent(TypeName='self', "
                "Model='inherit', Role='Cognitive & UX Psychology Critic', ...)` to cold-eyes audit human/learning/form "
                "psychology: zero pre-reveal answer spoilers, real active recall/generation, spaced-repetition queue "
                "math, ~540-640px form proportions, target-language parity, and 100% tab/modal interaction coverage)"
                if has_ui_or_psych
                else ""
            )
            return (
                f"SENIOR-STANDARDS ADVERSARIAL SUBAGENT AUDIT GATE: You built/modified {len(target_list)} project "
                f"files ({preview}) completely solo (0 subagents invoked in this turn). Never ship multi-file builds "
                "with single-author tunnel vision: invoke 'principal-auditor' (Model='inherit') to audit 100% of "
                f"cross-file/cross-document logical consistency, state-machine edge cases, and OWASP security{psych_clause}, "
                "fix every defect found, and re-verify before reporting done."
            )
        return None

    @staticmethod
    def _classify_modified_files(
        modified_files: list[str], cwd: str = ""
    ) -> tuple[list[str], list[str], list[str]]:
        prod_code: list[str] = []
        prod_app: list[str] = []
        high_stakes: list[str] = []
        seen: set[str] = set()
        norm_cwd = resolve_tool_path(cwd, "").replace("\\", "/").lower().rstrip("/") if cwd else ""

        for raw in modified_files:
            if not raw:
                continue
            resolved = resolve_tool_path(raw, cwd)
            is_exec = is_project_executable_code(resolved)
            is_ui = is_project_ui_file(resolved)
            if not is_exec and not is_ui:
                continue
            norm = resolved.replace("\\", "/")
            low = norm.lower()
            if low in seen or "/.gemini/" in low:
                continue
            base = os.path.basename(low)
            if CodebaseScalePolicy._is_test_filename(base):
                continue
            if norm_cwd and low.startswith(norm_cwd + "/"):
                rel_low = low[len(norm_cwd) + 1 :]
            else:
                parts = [seg for seg in low.split("/") if seg]
                rel_low = "/".join(parts[-2:]) if len(parts) >= 2 else base
            rel_dirs = [seg for seg in rel_low.split("/")[:-1] if seg]
            if any(CodebaseScalePolicy._is_test_dir_segment(seg) for seg in rel_dirs):
                continue
            seen.add(low)
            prod_app.append(norm)
            if is_exec:
                prod_code.append(norm)
                if HIGH_STAKES_SUBSYSTEM_FILE_RE.search(rel_low):
                    high_stakes.append(norm)
        return prod_code, prod_app, high_stakes

    @classmethod
    def _inspect_subagent_activity(
        cls,
        turn_steps: list[dict[str, Any]],
        prod_app_files: list[str],
        high_stakes_files: list[str],
        *,
        cwd: str = "",
    ) -> tuple[bool, bool, int]:
        app_set = {p.lower() for p in prod_app_files}
        hs_set = {p.lower() for p in high_stakes_files}
        first_touch_app: dict[str, int] = {}
        first_touch_hs: dict[str, int] = {}
        full_write_apps: set[str] = set()
        subagent_call_indices: list[int] = []

        for idx, step in enumerate(turn_steps):
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            tool_calls = step.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            generic_results: list[dict[str, Any]] = []
            probe = idx + 1
            while probe < len(turn_steps) and turn_steps[probe].get("type") == "GENERIC":
                generic_results.append(turn_steps[probe])
                probe += 1
            has_exact = len(generic_results) == len(tool_calls)

            for tc_pos, tc in enumerate(tool_calls):
                if not isinstance(tc, dict):
                    continue
                res = generic_results[tc_pos] if has_exact else None
                if res is not None and str(res.get("status") or "").upper() == "ERROR":
                    continue
                cls._record_step_tool(
                    idx, tc, cwd, app_set, hs_set, first_touch_app, first_touch_hs, full_write_apps, subagent_call_indices
                )

        used_any = bool(subagent_call_indices)
        fw_count = len(full_write_apps)
        if not subagent_call_indices:
            return (False, False, fw_count)
        if hs_set:
            if not first_touch_hs:
                return (used_any, False, fw_count)
            required_after = max(first_touch_hs.values())
        elif first_touch_app:
            required_after = min(first_touch_app.values())
        else:
            return (used_any, False, fw_count)
        return (used_any, any(call_idx > required_after for call_idx in subagent_call_indices), fw_count)

    @staticmethod
    def _record_step_tool(
        idx: int,
        tc: dict[str, Any],
        cwd: str,
        app_set: set[str],
        hs_set: set[str],
        first_touch_app: dict[str, int],
        first_touch_hs: dict[str, int],
        full_write_apps: set[str],
        subagent_call_indices: list[int],
    ) -> None:
        tname = str(tc.get("name") or "")
        targs = unwrap_transcript_args(tc.get("args"))
        if tname in ("write_file", "edit_file"):
            raw_p = str(targs.get("Path") or "").strip('"')
            if not raw_p:
                return
            norm_p = resolve_tool_path(raw_p, cwd).replace("\\", "/").lower()
            if norm_p in app_set:
                if norm_p not in first_touch_app:
                    first_touch_app[norm_p] = idx
                if tname == "write_file":
                    full_write_apps.add(norm_p)
            if norm_p in hs_set and norm_p not in first_touch_hs:
                first_touch_hs[norm_p] = idx
            return
        if tname == "invoke_subagent":
            sub_types = [str(targs.get("TypeName") or "").strip('"').lower()]
            batch = targs.get("Subagents")
            if isinstance(batch, list):
                sub_types.extend(
                    str(item.get("TypeName") or "").strip('"').lower()
                    for item in batch
                    if isinstance(item, dict)
                )
            if any(st and st != "browser" for st in sub_types):
                subagent_call_indices.append(idx)
        elif tname == "run_workflow":
            script_src = str(targs.get("Script") or "")
            if "agent(" in script_src or targs.get("ScriptPath"):
                subagent_call_indices.append(idx)
        elif tname == "send_message" and targs.get("Recipient"):
            subagent_call_indices.append(idx)
