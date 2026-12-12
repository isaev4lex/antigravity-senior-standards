"""PreToolUse policy enforcing project continuity, task-matched frontier model selection, full context handoff, and Turn-1 standby on ConversationService/CreateConversation."""
from __future__ import annotations

import os
import re

from models import GateVerdict

CREATE_CONVERSATION_RPC_RE = re.compile(r"ConversationService/CreateConversation\b")
CURL_AT_FILE_RE = re.compile(r"(?:-d|--data(?:-(?:raw|binary))?|\bcat)\s+@?(/[^\s'\";|&)]+)")
GENERIC_MODEL_TIERS = frozenset({"", "flash", "flash_lite", "pro", "default", "inherit", "none", "null"})
MODEL_STR_KV_RE = re.compile(r"""["']model["']\s*:\s*(?:"([^"]*)"|'([^']*)')""")
MODEL_VAR_KV_RE = re.compile(r"""["']model["']\s*:\s*([A-Za-z_][A-Za-z0-9_]*)""")
GENERIC_VAR_ASSIGN_RE = re.compile(
    r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["'](?:flash|flash_lite|pro|default|inherit|)["']""",
    re.IGNORECASE,
)
PROMPT_KEY_RE = re.compile(r"""["']prompt["']\s*:""")
EMPTY_PROMPT_RE = re.compile(
    r"""["']prompt["']\s*:\s*(?:\[\s*\]|None|null|\[\s*\{\s*["']text["']\s*:\s*(?:""|''|"\s+"|'\s+')\s*\}\s*\])"""
)
INLINE_PROMPT_TEXT_RE = re.compile(
    r"""["']prompt["']\s*:\s*\[\s*\{\s*["']text["']\s*:\s*(?:"((?:\\.|[^"\\])*)"|'([^']*)')""",
    re.DOTALL,
)
FILE_BACKED_PROMPT_RE = re.compile(r"\b(?:read_text|open)\s*\(")
SAME_PROJECT_REQ_RE = re.compile(
    r"\b(?:same\s+project|this\s+project|current\s+project)\b|"
    r"(?:\u0432\s+\u044d\u0442\u043e\u043c\s+\u0436\u0435\s+\u043f\u0440\u043e\u0435\u043a\u0442|"
    r"\u0432\u0442\u0435\u043a\u0443\u0449\u0435\u043c\s+\u043f\u0440\u043e\u0435\u043a\u0442|"
    r"\u0432\s+\u0442\u0435\u043a\u0443\u0449\u0435\u043c\s+\u043f\u0440\u043e\u0435\u043a\u0442|"
    r"\u0432\s+\u043d\u0430\u0448\u0435\u043c\s+\u043f\u0440\u043e\u0435\u043a\u0442)",
    re.IGNORECASE,
)
NO_PROJECT_OPT_IN_TOKENS = (
    "without project",
    "outside project",
    "no project",
    "global chat",
    "\u0431\u0435\u0437 \u043f\u0440\u043e\u0435\u043a\u0442\u0430",
    "\u0432\u043d\u0435 \u043f\u0440\u043e\u0435\u043a\u0442\u0430",
)
TIER_MODEL_OPT_IN_RE = re.compile(
    r"\b(?:model|tier|\u043c\u043e\u0434\u0435\u043b\w*|\u043d\u0430)\s+['\"`]?(?:flash_lite|flash|pro)\b|"
    r"\b(?:flash_lite|flash)\s+model\b",
    re.IGNORECASE,
)
EMPTY_CHAT_OPT_IN_TOKENS = (
    "empty chat",
    "blank chat",
    "empty conversation",
    "blank conversation",
    "without prompt",
    "no prompt",
    "\u043f\u0443\u0441\u0442\u043e\u0439 \u0447\u0430\u0442",
    "\u0447\u0438\u0441\u0442\u044b\u0439 \u0447\u0430\u0442",
    "\u0431\u0435\u0437 \u043f\u0440\u043e\u043c\u043f\u0442",
)
SHORT_PROMPT_OPT_IN_TOKENS = (
    "with prompt",
    "initial prompt:",
    "\u0441 \u043f\u0440\u043e\u043c\u043f\u0442\u043e\u043c",
)
IMMEDIATE_EXEC_OPT_IN_TOKENS = (
    "start immediately",
    "run immediately",
    "execute immediately",
    "right away",
    "and run ",
    "and start ",
    "\u0441\u0440\u0430\u0437\u0443 \u043d\u0430\u0447",
    "\u0441\u0440\u0430\u0437\u0443 \u0437\u0430\u043f\u0443\u0441\u0442",
    "\u043f\u0443\u0441\u0442\u044c \u0441\u0440\u0430\u0437\u0443",
    "\u0438 \u0437\u0430\u043f\u0443\u0441\u0442\u0438 \u0442\u0430\u043c",
)
CONVERSATION_STANDBY_RE = re.compile(
    r"(?:"
    r"\b(?:wait\s+for\s+(?:my|the\s+user'?s?|explicit|further)\b|"
    r"await\s+(?:my|the\s+user'?s?|explicit)\b|"
    r"stand\s*by\b|"
    r"do\s+not\s+(?:create|write|edit|modify|run|execute|start|touch)\b|"
    r"don'?t\s+(?:create|write|edit|modify|run|execute|start|touch)\b|"
    r"read\s+and\s+(?:acknowledge|confirm|absorb)\s+only\b)|"
    r"(?:\u0434\u043e\u0436\u0438\u0434\u0430\u0439\u0441\u044f|\u0434\u043e\u0436\u0434\u0438\u0441\u044c|"
    r"\u0436\u0434\u0438\s+(?:\u043c\u043e\u0435\u0439|\u044f\u0432\u043d\u043e\u0439|\u043a\u043e\u043c\u0430\u043d\u0434|\u043e\u0442\u043c\u0430\u0448\u043a|\u0441\u0438\u0433\u043d\u0430\u043b)|"
    r"\u043d\u0438\u0447\u0435\u0433\u043e\s+(?:\u0441\u0435\u0439\u0447\u0430\u0441\s+|\u043f\u043e\u043a\u0430\s+)?\u043d\u0435\s+(?:\u0441\u043e\u0437\u0434\u0430\u0432\u0430\u0439|\u043f\u0438\u0448\u0438|\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439|\u043c\u0435\u043d\u044f\u0439|\u0442\u0440\u043e\u0433\u0430\u0439)|"
    r"\u043d\u0435\s+(?:\u0441\u043e\u0437\u0434\u0430\u0432\u0430\u0439|\u043f\u0438\u0448\u0438|\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439)\s+(?:\u0444\u0430\u0439\u043b|\u043a\u043e\u0434|\u043a\u043e\u043c\u0430\u043d\u0434)|"
    r"\u0441\u0442\u043e\u043f-\u043a\u043e\u043c\u0430\u043d\u0434\u0430)|"
    r"(?:\u05d4\u05de\u05ea\u05df\s+\u05dc\u05d0\u05d9\u05e9\u05d5\u05e8|\u05d0\u05dc\s+\u05ea\u05d9\u05e6\u05d5\u05e8|\u05d0\u05dc\s+\u05ea\u05e8\u05d9\u05e5)"
    r")",
    re.IGNORECASE,
)
MIN_HANDOFF_PROMPT_CHARS = 200
MIN_DYNAMIC_PAYLOAD_CHARS = 600


class ConversationHandoffPolicy:
    """Validates programmatic ConversationService/CreateConversation calls before spawn."""

    @classmethod
    def evaluate_shell_command(
        cls,
        command_line: str,
        last_user_input: str = "",
        active_project_id: str | None = None,
    ) -> GateVerdict:
        if not command_line or not CREATE_CONVERSATION_RPC_RE.search(command_line):
            return GateVerdict(True)

        user_lower = last_user_input.lower()
        payload_surface = cls._expand_surface(command_line)
        env_project = (
            os.environ.get("ANTIGRAVITY_PROJECT_ID", "").strip()
            if active_project_id is None
            else active_project_id.strip()
        )
        needs_project = bool(SAME_PROJECT_REQ_RE.search(last_user_input)) or (
            bool(env_project) and not any(tok in user_lower for tok in NO_PROJECT_OPT_IN_TOKENS)
        )
        if needs_project and "projectId" not in payload_surface:
            return GateVerdict(
                False,
                "CONVERSATION PROJECT GATE: Pass 'projectId' (from $ANTIGRAVITY_PROJECT_ID) in "
                "CreateConversation so the new conversation stays inside the current project workspace.",
            )

        if not TIER_MODEL_OPT_IN_RE.search(last_user_input):
            if not cls._has_concrete_frontier_model(payload_surface):
                return GateVerdict(
                    False,
                    "CONVERSATION MODEL GATE: Never omit 'model' (which silently defaults to 'flash') or pass "
                    "generic tier aliases ('flash', 'flash_lite', 'pro') to CreateConversation! Run 'agy models' "
                    "first to inspect live available model IDs, and pass the strongest concrete frontier model ID "
                    "matched to the new conversation's task domain.",
                )

        if any(tok in user_lower for tok in EMPTY_CHAT_OPT_IN_TOKENS):
            return GateVerdict(True)

        if not PROMPT_KEY_RE.search(payload_surface) or EMPTY_PROMPT_RE.search(payload_surface):
            return GateVerdict(
                False,
                "CONVERSATION HANDOFF GATE: A newly created conversation starts with ZERO memory of this chat! "
                "Never create a blank task conversation without 'prompt'. Synthesize a comprehensive, "
                "self-contained initial 'prompt' transferring 100% of specifications, constraints, architectural "
                "nuances, and environment facts from this session.",
            )

        short_opt_in = any(tok in user_lower for tok in SHORT_PROMPT_OPT_IN_TOKENS)
        inline_match = INLINE_PROMPT_TEXT_RE.search(payload_surface)
        has_file_prompt = bool(FILE_BACKED_PROMPT_RE.search(payload_surface))
        if inline_match is not None:
            raw_text = (
                inline_match.group(1) if inline_match.group(1) is not None else (inline_match.group(2) or "")
            ).strip()
            is_shell_splice = raw_text == "'" or raw_text.startswith("'$")
            if not is_shell_splice and not short_opt_in and len(raw_text) < MIN_HANDOFF_PROMPT_CHARS:
                return GateVerdict(
                    False,
                    "CONVERSATION HANDOFF GATE: Initial 'prompt' is a stub (< 200 chars). Because the new "
                    "conversation cannot see this chat's history, pass a full, detailed brief containing all "
                    "verbatim requirements, constraints, edge cases, and architectural context.",
                )
            if is_shell_splice and not has_file_prompt and not short_opt_in and len(payload_surface) < MIN_DYNAMIC_PAYLOAD_CHARS:
                return GateVerdict(
                    False,
                    "CONVERSATION HANDOFF GATE: Initial 'prompt' variable payload is too brief. Include the full "
                    "self-contained task brief with all specifications, nuances, and constraints.",
                )
        elif not has_file_prompt and not short_opt_in and len(payload_surface) < MIN_DYNAMIC_PAYLOAD_CHARS:
            return GateVerdict(
                False,
                "CONVERSATION HANDOFF GATE: Initial 'prompt' payload is too brief. Pass a complete, "
                "self-contained brief transferring all task specifications, constraints, and nuances.",
            )

        immediate_opt_in = short_opt_in or any(tok in user_lower for tok in IMMEDIATE_EXEC_OPT_IN_TOKENS)
        if not immediate_opt_in and not has_file_prompt and not CONVERSATION_STANDBY_RE.search(payload_surface):
            return GateVerdict(
                False,
                "CONVERSATION STANDBY GATE: CreateConversation executes 'prompt' immediately in the background! "
                "Because the user is setting up an interactive task conversation (not requesting immediate "
                "autonomous execution), include an explicit Turn-1 STANDBY directive in 'prompt' ('Do NOT "
                "create/edit files or run commands yet - absorb the brief, confirm readiness with an "
                "architectural outline/questions, and wait for the user's explicit go-ahead').",
            )
        return GateVerdict(True)

    @staticmethod
    def _expand_surface(command_line: str) -> str:
        extras: list[str] = []
        for match in CURL_AT_FILE_RE.finditer(command_line):
            cand = os.path.abspath(os.path.expanduser(match.group(1)))
            if os.path.isfile(cand) and not os.path.islink(cand):
                try:
                    if os.path.getsize(cand) <= 262144:
                        with open(cand, "r", encoding="utf-8", errors="replace") as fh:
                            extras.append(fh.read())
                except OSError:
                    continue
        return command_line if not extras else command_line + "\n" + "\n".join(extras)

    @staticmethod
    def _has_concrete_frontier_model(payload_surface: str) -> bool:
        generic_vars = {m.group(1) for m in GENERIC_VAR_ASSIGN_RE.finditer(payload_surface)}
        str_match = MODEL_STR_KV_RE.search(payload_surface)
        if str_match is not None:
            raw_val = (
                str_match.group(1) if str_match.group(1) is not None else (str_match.group(2) or "")
            ).strip()
            if raw_val == "'" or raw_val.startswith("'$"):
                return not bool(generic_vars)
            return raw_val.lower() not in GENERIC_MODEL_TIERS
        var_match = MODEL_VAR_KV_RE.search(payload_surface)
        if var_match is not None:
            ident = var_match.group(1).strip()
            return ident.lower() not in GENERIC_MODEL_TIERS and ident not in generic_vars
        return False
