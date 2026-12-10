"""Universal mechanical gates for parallel multi-tab browser waves, custom comboboxes, split-phone inputs, post-submit verification, and zero eval grinding."""
from __future__ import annotations

import json
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from models import GateVerdict, is_user_turn_boundary

CHROME_DIRECT_PREFIX = "mcp_chrome-bridge_local_chrome_"

AUTH_REDIRECT_URL_RE = re.compile(
    r"(?:/(?:login|signin|sign-in|auth|oauth2?|sso|saml|authorize|callback)\b|"
    r"accounts\.google\.com|login\.microsoftonline\.com|auth0\.com|okta\.com)",
    re.IGNORECASE,
)

COMBOBOX_TREE_LINE_RE = re.compile(
    r'(?:^|[\n"]|\\n)[ \t]*combobox[ \t]+\\?"([^"\\\n]*)\\?"[ \t]+\[(ref_\d+)\]((?:[^\n\\]|\\(?![nrt]))*)',
    re.IGNORECASE,
)
OPTION_TREE_LINE_RE = re.compile(
    r'(?:^|[\n"]|\\n)[ \t]*option[ \t]+\\?"([^"\\\n]*)\\?"[ \t]+\[(ref_\d+)\]',
    re.IGNORECASE,
)
BUTTON_DIAL_PICKER_RE = re.compile(
    r'(?:^|[\n"]|\\n)[ \t]*button[ \t]+\\?"([^"\\\n]*(?:\+\d{1,4}\b|\bcountry\b|\bdial\s*code\b|\bcalling\s*code\b)[^"\\\n]*)\\?"[ \t]+\[(ref_\d+)\]',
    re.IGNORECASE,
)
PHONE_TEXTBOX_LINE_RE = re.compile(
    r'(?:^|[\n"]|\\n)[ \t]*textbox[ \t]+\\?"([^"\\\n]*(?:\bphone\b|\bmobile\b|\btelephone\b|\btel\b|\u0442\u0435\u043b\u0435\u0444\u043e\u043d|\u05d8\u05dc\u05e4\u05d5\u05df|\u05e0\u05d9\u05d9\u05d3)[^"\\\n]*)\\?"[ \t]+\[(ref_\d+)\]',
    re.IGNORECASE,
)
FIND_ROLE_JSON_RE = re.compile(
    r'\\?"ref\\?"\s*:\s*\\?"(ref_\d+)\\?"[\s\S]{0,160}?\\?"role\\?"\s*:\s*\\?"(combobox|textbox|option)\\?"'
    r'(?:[\s\S]{0,160}?\\?"label\\?"\s*:\s*\\?"([^"\\\n]*)\\?")?',
    re.IGNORECASE,
)
SNAPSHOT_TAB_ID_RE = re.compile(r'\\?"tabId\\?"\s*:\s*(\d+)')
DIAL_CODE_HINT_RE = re.compile(r"(?:\+\d{1,4}\b|\bdial\s*code\b|\bcountry\s*code\b|\bcalling\s*code\b)", re.IGNORECASE)
COUNTRY_LABEL_RE = re.compile(
    r"\b(?:country|dial\s*code|country\s*code|calling\s*code|\u0441\u0442\u0440\u0430\u043d\w*|\u043a\u043e\u0434\s+\u0441\u0442\u0440\u0430\u043d\w*|\u05de\u05d3\u05d9\u05e0\u05d4)\b",
    re.IGNORECASE,
)
PHONE_LABEL_RE = re.compile(
    r"\b(?:phone|mobile|telephone|tel|\u0442\u0435\u043b\u0435\u0444\u043e\u043d\w*|\u05d8\u05dc\u05e4\u05d5\u05df|\u05e0\u05d9\u05d9\u05d3)\b",
    re.IGNORECASE,
)
PURE_LETTERS_NAME_RE = re.compile(r"^[A-Za-z\u0400-\u04FF\u0590-\u05FF\s.'-]{2,}$")
LEADING_PLUS_DIAL_RE = re.compile(r"^\s*\+\s*\d")

ON_PAGE_SEARCH_CONTROL_RE = re.compile(
    r"(?:"
    r"\bsearchbox\b[^\n\\]{0,120}\[ref_\d+\]|"
    r"\b(?:button|textbox|combobox|input)\s+\\?\"[^\"\n\\]{0,80}"
    r"(?:\u05d7\u05e4\u05e9|\u05d7\u05d9\u05e4\u05d5\u05e9|search|buscar|rechercher|suche|cerca|\u043f\u043e\u0438\u0441\u043a|\u043d\u0430\u0439\u0442\u0438|filter|\u05e1\u05d9\u05e0\u05d5\u05df)"
    r"[^\"\n\\]{0,80}\\?\"\s+\[ref_\d+\]|"
    r"(?:^|\n|\\n)\s*(?:\u05d7\u05e4\u05e9\u05d5?\s+\u05e9\u05d9\u05e8\u05d5\u05ea|\u05d7\u05d9\u05e4\u05d5\u05e9\s+\u05d1\u05d0\u05ea\u05e8|"
    r"search\s+(?:services|site|portal|settings|docs)|\u043f\u043e\u0438\u0441\u043a\s+\u043f\u043e\s+(?:\u0441\u0430\u0439\u0442\u0443|\u043f\u043e\u0440\u0442\u0430\u043b\u0443|\u043a\u0430\u0431\u0438\u043d\u0435\u0442\u0443))"
    r")",
    re.IGNORECASE,
)

UI_ABSENCE_NOUNS = (
    r"(?:\u043f\u043e\u043b\u044f|\u0440\u0430\u0437\u0434\u0435\u043b\u0430|\u043f\u0443\u043d\u043a\u0442\u0430|"
    r"\u043a\u043d\u043e\u043f\u043a\u0438|\u0444\u043e\u0440\u043c\u044b|\u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438|"
    r"\u043e\u043f\u0446\u0438\u0438|\u0432\u043e\u0437\u043c\u043e\u0436\u043d\u043e\u0441\u0442\u0438|\u043c\u0435\u0441\u0442\u0430|"
    r"\u0444\u0443\u043d\u043a\u0446\u0438\u043e\u043d\u0430\u043b\u0430)"
)

UI_ABSENCE_CLAIM_RE = re.compile(
    rf"(?:"
    rf"\b(?:\u0442\u0430\u043a\u043e\u0433\u043e|\u044d\u0442\u043e\u0433\u043e|\u043e\u0442\u0434\u0435\u043b\u044c\u043d\u043e\u0433\u043e)\s+{UI_ABSENCE_NOUNS}\s+(?:\u0442\u0443\u0442\s+|\u0437\u0434\u0435\u0441\u044c\s+|\u0442\u0430\u043c\s+|\u0432\u043e\u043e\u0431\u0449\u0435\s+)?\u043d\u0435\u0442\u0443?\b|"
    rf"\b{UI_ABSENCE_NOUNS}\s+[^\n.,;:!?]{{0,40}}?\b(?:\u0432\u043e\u043e\u0431\u0449\u0435\s+|\u0442\u0443\u0442\s+|\u0437\u0434\u0435\u0441\u044c\s+|\u0442\u0430\u043c\s+)?\u043d\u0435\u0442\u0443?\b|"
    rf"\b\u043d\u0435\u0442\u0443?\s+(?:\u0442\u0430\u043a\u043e\u0433\u043e\s+|\u043e\u0442\u0434\u0435\u043b\u044c\u043d\u043e\u0433\u043e\s+|\u0435\u0434\u0438\u043d\u043e\u0433\u043e\s+|\u0442\u0443\u0442\s+|\u0437\u0434\u0435\u0441\u044c\s+)?{UI_ABSENCE_NOUNS}\b|"
    r"\b\u043d\u0435\s+(?:\u0445\u0440\u0430\u043d\u0438\u0442|\u043f\u0440\u0435\u0434\u0443\u0441\u043c\u043e\u0442\u0440\u0435\u043d[\u0430\u043e\u044b]?)\b|"
    r"\b(?:\u043f\u043e\u043c\u0435\u043d\u044f\u0442\u044c|\u0438\u0437\u043c\u0435\u043d\u0438\u0442\u044c|\u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c|\u043f\u0440\u0438\u0432\u044f\u0437\u0430\u0442\u044c)\s+(?:[^\n.,;:!?]{0,30}\s+)?\u043d\u0435\u043b\u044c\u0437\u044f\b|"
    r"\b\u043d\u0435\u043b\u044c\u0437\u044f\s+(?:\u043f\u043e\u043c\u0435\u043d\u044f\u0442\u044c|\u0438\u0437\u043c\u0435\u043d\u0438\u0442\u044c|\u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c|\u043f\u0440\u0438\u0432\u044f\u0437\u0430\u0442\u044c)\b|"
    r"\b(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u043b|\u043f\u0440\u043e\u0441\u043c\u043e\u0442\u0440\u0435\u043b|\u043e\u0431\u043b\u0430\u0437\u0438\u043b)\s+\u0432\u0435\u0441\u044c\s+(?:\u043a\u0430\u0431\u0438\u043d\u0435\u0442|\u0441\u0430\u0439\u0442|\u043f\u043e\u0440\u0442\u0430\u043b)\b|"
    r"\b(?:there\s+is\s+no\s+(?:way|field|section|option|setting|button|form|tab|menu)|"
    r"no\s+(?:field|section|option|setting|button|form|place|way)\s+(?:to|for|in)\b|"
    r"does\s+not\s+(?:store|have|offer|provide|support|expose)\b|"
    r"(?:checked|searched|inspected)\s+the\s+(?:entire|whole)\s+(?:dashboard|portal|site|account|page)\b|"
    r"cannot\s+(?:change|update|edit)\b)|"
    r"(?:\u05d0\u05d9\u05df\s+(?:\u05d0\u05e4\u05e9\u05e8\u05d5\u05ea|\u05e9\u05d3\u05d4|\u05d4\u05d2\u05d3\u05e8\u05d4|\u05db\u05e4\u05ea\u05d5\u05e8)|\u05dc\u05d0\s+\u05e0\u05d9\u05ea\u05df\s+\u05dc\u05e9\u05e0\u05d5\u05ea)"
    r")",
    re.IGNORECASE,
)

MAX_SERIAL_SINGLE_TAB_DISTINCT_PATHS = 4
MAX_CONSECUTIVE_SINGLE_TAB_EVALS = 7
MAX_TRANSCRIPT_SCAN_BYTES = 393216
FENCED_CODE_STRIP_RE = re.compile(r"```[\s\S]*?```")
BROWSER_DELEGATION_OPTOUT_RE = re.compile(
    r"\b(?:don'?t\s+open\s+(?:the\s+)?browser|without\s+browser|explain\s+only|plan\s+only|"
    r"\u043d\u0435\s+\u043e\u0442\u043a\u0440\u044b\u0432\u0430\u0439\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440|\u0431\u0435\u0437\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0430|\u0441\u0430\u043c\s+\u043e\u0442\u043a\u0440\u043e\u044e|\u0442\u043e\u043b\u044c\u043a\u043e\s+(?:\u043e\u0431\u044a\u044f\u0441\u043d\w*|\u043f\u043b\u0430\u043d))\b",
    re.IGNORECASE,
)
HUMAN_ONLY_BROWSER_EXEMPT_RE = re.compile(
    r"(?:\b(?:captcha|recaptcha|hcaptcha|turnstile|2fa|mfa|otp|totp|passkey|biometric\w*|password|passwd|secret|api[-_ ]?key|access[-_ ]?token|write[-_ ]?token|fine[-_ ]?grained|pat\b|pbpaste|xclip|wl-paste|payment|billing|credit\s+card|checkout|invoice)\b|"
    r"(?:\u043a\u0430\u043f\u0447\w*|\u043f\u0430\u0440\u043e\u043b\w*|\u0434\u0432\u0443\u0445\u0444\u0430\u043a\u0442\u043e\u0440\w*|\u0431\u0438\u043e\u043c\u0435\u0442\u0440\w*|\u0442\u043e\u043a\u0435\u043d\w*|\u0441\u0435\u043a\u0440\u0435\u0442\w*|api[- ]?\u043a\u043b\u044e\u0447\w*|\u043e\u043f\u043b\u0430\u0442\w*|\u0431\u0438\u043b\u043b\u0438\u043d\u0433\w*|\u0431\u0430\u043d\u043a\u043e\u0432\u0441\u043a\w+\s+\u043a\u0430\u0440\u0442\w*))",
    re.IGNORECASE,
)
LAZY_BROWSER_DELEGATION_RE = re.compile(
    r"(?:\b(?:\u043e\u0442\u043a\u0440\u043e\u0439(?:\u0442\u0435)?|\u0437\u0430\u0439\u0434\u0438(?:\u0442\u0435)?|\u043f\u0435\u0440\u0435\u0439\u0434\u0438(?:\u0442\u0435)?)\s+[^\n]{0,120}?\b\u0432\s+(?:chrome|\u0445\u0440\u043e\u043c\w*|\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*)\b[^\n]{0,140}?(?:\u0438\s+(?:\u043f\u043e\u043f\u0440\u043e\u0431\u0443\u0439|\u043f\u0440\u043e\u0432\u0435\u0440\u044c|\u043d\u0430\u0436\u043c\u0438|\u043f\u043e\u0434\u043a\u043b\u044e\u0447|\u043f\u0440\u0438\u043c\u0438|\u0432\u044b\u0431\u0435\u0440\u0438)|\u0447\u0442\u043e\u0431\u044b\s+(?:\u043f\u0440\u0438\u043d\u044f\u0442\u044c|\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c|\u0443\u0432\u0438\u0434\u0435\u0442\u044c))|"
    r"\b(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c|\u043e\u0442\u043a\u0440\u044b\u0442\u044c)\b[^\n]{0,80}?(?:\(\s*\u043d\u0430\s+\u0442\u0432\u043e[\u0435\u0451]\u043c\s+\u0441\u043a\u0440\u0438\u043d\w*\s*\)|\u0432\s+(?:chrome|\u0445\u0440\u043e\u043c\w*|\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*))[\s\S]{0,260}?\b\u043d\u0430\u0436\u043c\u0438(?:\u0442\u0435)?\b[\s\S]{0,240}?\b(?:\u043d\u0430\u043f\u0438\u0448\u0438|\u0441\u043a\u0430\u0436\u0438|\u0441\u043a\u0438\u043d\u044c\s+\u0441\u043a\u0440\u0438\u043d)|"
    r"(?:\u043f\u043e\u0434\u0441\u043a\u0430\u0436\u0438|\u0441\u043a\u0430\u0436\u0438|\u043d\u0430\u043f\u0438\u0448\u0438|\u0443\u0442\u043e\u0447\u043d\u0438)(?:\u0442\u0435)?[^\n.!?]{0,65}?(?:\u043a\u0430\u043a|\u0447\u0442\u043e)\s+(?:\u0438\u043c\u0435\u043d\u043d\u043e\s+)?(?:\u043e\u0442\u0432\u0435\u0442\u0438\u043b\w*|\u043f\u043e\u043a\u0430\u0437\u0430\u043b\w*|\u0432\u044b\u0434\u0430\u043b\w*|\u043d\u0430\u043f\u0438\u0441\u0430\u043b\w*|\u0432\u0435\u0440\u043d\u0443\u043b\w*)\s+[^\n.!?]{1,70}?\b\u0432\s+(?:\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*|chrome|\u0445\u0440\u043e\u043c\w*)\b|"
    r"(?:\u043a\u0430\u043a|\u0447\u0442\u043e)\s+(?:\u0438\u043c\u0435\u043d\u043d\u043e\s+)?(?:\u043e\u0442\u0432\u0435\u0442\u0438\u043b\w*|\u043f\u043e\u043a\u0430\u0437\u0430\u043b\w*|\u0432\u044b\u0434\u0430\u043b\w*|\u043d\u0430\u043f\u0438\u0441\u0430\u043b\w*|\u0432\u0435\u0440\u043d\u0443\u043b\w*)\s+[^\n?]{1,70}?\b\u0432\s+(?:\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*|chrome|\u0445\u0440\u043e\u043c\w*)\b[^\n]*\?|"
    r"\b\u043a\u043e\u0433\u0434\u0430\s+\u0442\u044b\s+(?:\u043d\u0430\u0436\u0430\u043b\w*|\u043e\u0442\u043a\u0440\u044b\u043b\w*|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\w*|\u0432\u044b\u0431\u0440\u0430\u043b\w*|\u043f\u043e\u043f\u0440\u043e\u0431\u043e\u0432\u0430\u043b\w*)[^\n?]{0,95}?\b\u0432\s+(?:\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*|chrome|\u0445\u0440\u043e\u043c\w*)\b[^\n?]{0,130}?\?|"
    r"\b(?:open|visit|go\s+to)\s+(?:https?://\S+|the\s+[\w.-]+\s+(?:page|console|dashboard|portal))[^\n]{0,100}?\bin\s+(?:your\s+|the\s+)?(?:chrome|browser)\b[^\n]{0,140}?\b(?:and\s+(?:try|check|click|connect|accept|verify|select)|to\s+(?:accept|verify|check|connect|see\s+if))\b|"
    r"\b(?:what|how)\s+did\s+[^\n?]{1,65}?\b(?:say|show|return|display|respond)\s+in\s+(?:your\s+|the\s+)?(?:browser|chrome)\b|"
    r"\bwhen\s+you\s+(?:clicked|opened|connected|selected|tried)[^\n?]{0,95}?\bin\s+(?:your\s+|the\s+)?(?:browser|chrome)\b[^\n?]{0,130}?\?)",
    re.IGNORECASE,
)


@dataclass
class FormControlState:
    combobox_refs: set[tuple[int, str]] = field(default_factory=set)
    dial_code_combobox_refs: set[tuple[int, str]] = field(default_factory=set)
    opened_combobox_refs: set[tuple[int, str]] = field(default_factory=set)
    option_refs: set[tuple[int, str]] = field(default_factory=set)
    phone_textbox_refs: set[tuple[int, str]] = field(default_factory=set)
    tabs_with_country_picker: set[int] = field(default_factory=set)
    filled_tabs: set[int] = field(default_factory=set)
    unverified_submitted_tabs: set[int] = field(default_factory=set)
    last_typed_combobox_by_tab: dict[int, str] = field(default_factory=dict)

    def has_ref(self, bucket: set[tuple[int, str]], tid: int, ref: str) -> bool:
        return (tid, ref) in bucket or (-1, ref) in bucket

    def tab_has_country_picker(self, tid: int) -> bool:
        return tid in self.tabs_with_country_picker or -1 in self.tabs_with_country_picker


class BrowserWorkflowPolicy:
    """Enforces parallel multi-tab execution, tab-scoped combobox/phone physics, post-submit verification, and zero eval grinding."""

    @classmethod
    def evaluate_pre_tool(
        cls,
        tool_name: str,
        args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        extracted = cls.extract_chrome_call(tool_name, args)
        if extracted is None:
            return GateVerdict(True)
        mcp_tool, mcp_args = extracted
        return cls._evaluate_browser_action(mcp_tool, mcp_args, payload)

    @classmethod
    def extract_chrome_call(cls, tool_name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
        if tool_name == "call_mcp_tool":
            server = str(args.get("ServerName") or "").strip().strip('"')
            if server != "chrome-bridge_local_chrome":
                return None
            mcp_tool = str(args.get("ToolName") or "").strip().strip('"')
            return (mcp_tool, cls._decode_mcp_args(args.get("Arguments")))
        if tool_name.startswith(CHROME_DIRECT_PREFIX):
            mcp_tool = tool_name[len(CHROME_DIRECT_PREFIX) :]
            return (mcp_tool, cls._decode_mcp_args(args))
        return None

    @staticmethod
    def _decode_mcp_args(raw: Any) -> dict[str, Any]:
        if isinstance(raw, dict):
            out: dict[str, Any] = {}
            for k, v in raw.items():
                if isinstance(v, str) and len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                    try:
                        out[k] = json.loads(v)
                        continue
                    except (json.JSONDecodeError, TypeError, ValueError):
                        pass
                out[k] = v
            return out
        if isinstance(raw, str):
            stripped = raw.strip()
            if stripped:
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        return parsed
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
        return {}

    @staticmethod
    def _clean_ref(raw_ref: Any) -> str:
        s = str(raw_ref or "").strip().strip("[]")
        return f"ref_{s}" if s.isdigit() else s

    @staticmethod
    def _clean_tid(raw_tid: Any) -> int:
        return raw_tid if isinstance(raw_tid, int) and not isinstance(raw_tid, bool) else -1

    @staticmethod
    def _normalize_nav_url(raw_url: str) -> str:
        raw = (raw_url or "").strip()
        if not raw:
            return ""
        try:
            parts = urlsplit(raw)
            if not parts.scheme or not parts.netloc:
                return raw.lower()
            clean_path = parts.path.rstrip("/") or "/"
            return f"{parts.scheme.lower()}://{parts.netloc.lower()}{clean_path}"
        except Exception:
            return raw.lower()

    @classmethod
    def _evaluate_browser_action(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not transcript_path or not os.path.isfile(transcript_path):
            return GateVerdict(True)

        turn_steps = cls._read_current_user_turn_steps(transcript_path)
        if not turn_steps:
            return GateVerdict(True)

        form_state = cls._collect_form_control_state(turn_steps)
        form_verdict = cls._check_form_widget_gates(mcp_tool, mcp_args, form_state)
        if not form_verdict.allowed:
            return form_verdict

        return cls._check_parallel_waves_and_eval_grind(mcp_tool, mcp_args, turn_steps)

    @classmethod
    def _collect_form_control_state(cls, turn_steps: list[dict[str, Any]]) -> FormControlState:
        state = FormControlState()
        pending_inspect_tids: list[int] = []
        last_inspect_tid = -1

        for step in turn_steps:
            stype = step.get("type")
            if stype == "GENERIC":
                snap_tid = pending_inspect_tids.pop(0) if pending_inspect_tids else -1
                content = str(step.get("content") or "")
                if "<untrusted_webpage_content>" in content:
                    if snap_tid < 0:
                        m_tid = SNAPSHOT_TAB_ID_RE.search(content)
                        snap_tid = int(m_tid.group(1)) if m_tid else last_inspect_tid
                    cls._ingest_snapshot_controls(content, snap_tid, state)
                continue

            if stype != "PLANNER_RESPONSE":
                continue

            pending_inspect_tids.clear()
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                extracted = cls.extract_chrome_call(
                    str(tc.get("name") or ""),
                    tc.get("args") if isinstance(tc.get("args"), dict) else {},
                )
                if extracted is None:
                    pending_inspect_tids.append(-1)
                    continue
                c_tool, c_args = extracted
                tid = cls._clean_tid(c_args.get("tabId"))
                pending_inspect_tids.append(tid)
                if c_tool in ("chrome_read_page", "chrome_find", "chrome_get_page_text") and tid > 0:
                    last_inspect_tid = tid
                cls._apply_step_chrome_state(c_tool, c_args, tid, state)
        return state

    @classmethod
    def _apply_step_chrome_state(
        cls,
        c_tool: str,
        c_args: dict[str, Any],
        tid: int,
        state: FormControlState,
    ) -> None:
        ref = cls._clean_ref(c_args.get("ref"))
        if c_tool == "chrome_click":
            if state.has_ref(state.combobox_refs, tid, ref):
                state.opened_combobox_refs.add((tid, ref))
            elif tid > 0 and tid in state.filled_tabs and not state.has_ref(state.option_refs, tid, ref):
                state.unverified_submitted_tabs.add(tid)
            state.last_typed_combobox_by_tab.pop(tid, None)
        elif c_tool == "chrome_select_option":
            if tid > 0:
                state.filled_tabs.add(tid)
            state.last_typed_combobox_by_tab.pop(tid, None)
        elif c_tool == "chrome_upload_file":
            if tid > 0:
                state.filled_tabs.add(tid)
        elif c_tool == "chrome_type":
            if tid > 0:
                state.filled_tabs.add(tid)
            if state.has_ref(state.combobox_refs, tid, ref):
                state.last_typed_combobox_by_tab[tid] = ref
            else:
                state.last_typed_combobox_by_tab.pop(tid, None)
        elif c_tool in ("chrome_read_page", "chrome_get_page_text"):
            if tid > 0:
                state.unverified_submitted_tabs.discard(tid)
        elif c_tool in ("chrome_navigate", "chrome_open_tab", "chrome_close_tab"):
            state.last_typed_combobox_by_tab.pop(tid, None)
            if tid > 0:
                state.filled_tabs.discard(tid)
                state.unverified_submitted_tabs.discard(tid)

    @classmethod
    def _ingest_snapshot_controls(cls, content: str, tid: int, state: FormControlState) -> None:
        for match in COMBOBOX_TREE_LINE_RE.finditer(content):
            label, ref, suffix = match.group(1) or "", match.group(2), match.group(3) or ""
            state.combobox_refs.add((tid, ref))
            if "(expanded)" in suffix.lower():
                state.opened_combobox_refs.add((tid, ref))
            combined = f"{label} {suffix}"
            if COUNTRY_LABEL_RE.search(label) or DIAL_CODE_HINT_RE.search(combined):
                state.tabs_with_country_picker.add(tid)
            if DIAL_CODE_HINT_RE.search(combined):
                state.dial_code_combobox_refs.add((tid, ref))

        for match in OPTION_TREE_LINE_RE.finditer(content):
            state.option_refs.add((tid, match.group(2)))

        for _match in BUTTON_DIAL_PICKER_RE.finditer(content):
            state.tabs_with_country_picker.add(tid)

        for match in PHONE_TEXTBOX_LINE_RE.finditer(content):
            state.phone_textbox_refs.add((tid, match.group(2)))

        for match in FIND_ROLE_JSON_RE.finditer(content):
            ref, role, label = match.group(1), (match.group(2) or "").lower(), match.group(3) or ""
            if role == "combobox":
                state.combobox_refs.add((tid, ref))
                if COUNTRY_LABEL_RE.search(label) or DIAL_CODE_HINT_RE.search(label):
                    state.tabs_with_country_picker.add(tid)
                if DIAL_CODE_HINT_RE.search(label):
                    state.dial_code_combobox_refs.add((tid, ref))
            elif role == "option":
                state.option_refs.add((tid, ref))
            elif role == "textbox" and PHONE_LABEL_RE.search(label):
                state.phone_textbox_refs.add((tid, ref))

    @classmethod
    def _check_form_widget_gates(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        state: FormControlState,
    ) -> GateVerdict:
        tid = cls._clean_tid(mcp_args.get("tabId"))
        ref = cls._clean_ref(mcp_args.get("ref"))

        if mcp_tool == "chrome_type":
            typed_text = str(mcp_args.get("text") or "")
            if state.has_ref(state.combobox_refs, tid, ref) and bool(mcp_args.get("pressEnter")):
                return GateVerdict(
                    False,
                    f"COMBOBOX INTERACTION GATE: Target '{ref}' is a 'combobox' (dropdown / async autocomplete), "
                    "NOT a plain search input! Passing pressEnter=true blurs or submits the form before options "
                    "commit. First chrome_click the combobox (or use chrome_select_option) to see its option format, "
                    "or type with pressEnter=false, wait for [role='option'] via chrome_wait_for, and chrome_click "
                    "the matching [role='option'] directly.",
                )
            if (
                state.has_ref(state.dial_code_combobox_refs, tid, ref)
                and not state.has_ref(state.opened_combobox_refs, tid, ref)
                and PURE_LETTERS_NAME_RE.match(typed_text.strip())
            ):
                return GateVerdict(
                    False,
                    f"DIAL-CODE COMBOBOX GATE: Target '{ref}' is a country dial-code dropdown (displaying '+<code>'), "
                    "not a free-text country box! Call chrome_click on it first (or chrome_select_option) to open its "
                    "[role='listbox'] dial-code options and chrome_click the matching [role='option'] (e.g. '+<code>').",
                )
            if (
                state.has_ref(state.phone_textbox_refs, tid, ref)
                and state.tab_has_country_picker(tid)
                and LEADING_PLUS_DIAL_RE.match(typed_text)
            ):
                return GateVerdict(
                    False,
                    f"SPLIT PHONE INPUT GATE: This form already has a separate Country / Dial-Code selector alongside "
                    f"Phone ('{ref}')! Never type a '+<country_code>' prefix into Phone when Country/Code is a separate "
                    "selector (causes duplicate codes or 'Phone is required/invalid' errors). Select the dial-code "
                    "option in the Country selector via chrome_click -> [role='option'] first, then type ONLY the "
                    "local national digits (without '+<country_code>') into Phone.",
                )

        if mcp_tool == "chrome_press_key":
            key = str(mcp_args.get("key") or "").strip().lower()
            if key in ("enter", "return") and tid in state.last_typed_combobox_by_tab:
                cb_ref = state.last_typed_combobox_by_tab[tid]
                return GateVerdict(
                    False,
                    f"COMBOBOX INTERACTION GATE: Never press Enter right after typing into combobox '{cb_ref}' "
                    "(submits/blurs before dropdown or async autocomplete options commit)! Call "
                    "chrome_wait_for(selector=\"[role='option']\") or chrome_read_page, then chrome_click the "
                    "matching [role='option'] directly.",
                )

        if mcp_tool == "chrome_close_tab" and tid > 0 and tid in state.unverified_submitted_tabs:
            return GateVerdict(
                False,
                f"POST-SUBMIT VERIFICATION GATE: Never close form tabId={tid} immediately after clicking an action "
                "or submit button without reading the post-click page! Call chrome_read_page or chrome_get_page_text "
                f"on tabId={tid} first to verify in-flight submission finished, 0 '(invalid)' errors remain, no "
                "next wizard/Review/verification-code step is waiting, and an explicit confirmation receipt appeared.",
            )

        return GateVerdict(True)

    @classmethod
    def _check_parallel_waves_and_eval_grind(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        turn_steps: list[dict[str, Any]],
    ) -> GateVerdict:
        distinct_tabs: set[int] = set()
        used_parallel_wave = False
        nav_history_by_tab: dict[int, list[str]] = {}
        consecutive_single_evals = 0
        target_tab = mcp_args.get("tabId")

        for step in turn_steps:
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            chrome_calls = cls._extract_step_chrome_calls(step)
            if not chrome_calls:
                continue

            if sum(1 for c_tool, _ in chrome_calls if c_tool == "chrome_open_tab") >= 3:
                used_parallel_wave = True

            for c_tool, c_args in chrome_calls:
                tid = c_args.get("tabId")
                if isinstance(tid, int) and not isinstance(tid, bool):
                    distinct_tabs.add(tid)
                if c_tool == "chrome_open_tabs":
                    urls = c_args.get("urls")
                    if isinstance(urls, list) and len(urls) >= 2:
                        used_parallel_wave = True
                if c_tool in ("chrome_navigate", "chrome_open_tab"):
                    c_url = str(c_args.get("url") or "")
                    norm_url = cls._normalize_nav_url(c_url)
                    if norm_url and norm_url != "reload" and not AUTH_REDIRECT_URL_RE.search(c_url):
                        key_tid = cls._clean_tid(tid)
                        nav_history_by_tab.setdefault(key_tid, []).append(norm_url)

            if (
                len(chrome_calls) == 1
                and chrome_calls[0][0] == "chrome_eval"
                and isinstance(target_tab, int)
                and chrome_calls[0][1].get("tabId") == target_tab
            ):
                consecutive_single_evals += 1
            else:
                consecutive_single_evals = 0

        if mcp_tool == "chrome_navigate" and not used_parallel_wave and len(distinct_tabs) <= 2:
            cur_url = str(mcp_args.get("url") or "")
            norm_cur = cls._normalize_nav_url(cur_url)
            if norm_cur and norm_cur != "reload" and not AUTH_REDIRECT_URL_RE.search(cur_url):
                key_tid = cls._clean_tid(target_tab)
                prior_urls = [
                    u for idx_t, urls in nav_history_by_tab.items()
                    if idx_t in (key_tid, -1)
                    for u in urls
                ]
                returned_to_hub = (
                    len(prior_urls) >= 2
                    and norm_cur in prior_urls[:-1]
                    and prior_urls[-1] != norm_cur
                )
                distinct_visited = set(prior_urls) | {norm_cur}
                if returned_to_hub or len(distinct_visited) >= MAX_SERIAL_SINGLE_TAB_DISTINCT_PATHS:
                    return GateVerdict(
                        False,
                        "PARALLEL MULTI-TAB WAVE GATE: Stop crawling multiple URLs sequentially inside a single "
                        "tab! Collect target URLs once, then open a batch of 4-12 tabs IN PARALLEL via "
                        "chrome_open_tabs (urls=[...]) and batch chrome_read_page / chrome_find / chrome_click / "
                        "chrome_type / chrome_upload_file across all open tabIds per turn, closing finished item "
                        "tabs via chrome_close_tab.",
                    )

        if mcp_tool == "chrome_eval" and consecutive_single_evals >= MAX_CONSECUTIVE_SINGLE_TAB_EVALS:
            return GateVerdict(
                False,
                f"SINGLE-TAB EVAL GRIND GATE: {consecutive_single_evals + 1} consecutive single-tab chrome_eval turns "
                f"detected on tabId={target_tab}. Stop grinding 1 tab via raw JS eval: use chrome_read_page / "
                "chrome_find / chrome_click / chrome_type / chrome_upload_file, and fan out multi-item tasks via "
                "chrome_open_tabs.",
            )

        return GateVerdict(True)

    @classmethod
    def _extract_step_chrome_calls(cls, step: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for tc in step.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            extracted = cls.extract_chrome_call(
                str(tc.get("name") or ""),
                tc.get("args") if isinstance(tc.get("args"), dict) else {},
            )
            if extracted is not None:
                out.append(extracted)
        return out

    @staticmethod
    def _read_tail_lines(transcript_path: str) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(transcript_path)
            with open(transcript_path, "rb") as fh:
                if size > MAX_TRANSCRIPT_SCAN_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_SCAN_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []
        parsed: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    parsed.append(obj)
            except json.JSONDecodeError:
                continue
        return parsed

    @classmethod
    def _read_current_user_turn_steps(cls, transcript_path: str) -> list[dict[str, Any]]:
        steps = cls._read_tail_lines(transcript_path)
        last_user = -1
        for idx, step in enumerate(steps):
            if is_user_turn_boundary(step):
                last_user = idx
        return steps[last_user + 1 :] if last_user >= 0 else steps

    @staticmethod
    def is_chrome_bridge_available() -> bool:
        home = os.path.expanduser("~")
        return os.path.isdir(os.path.join(home, ".gemini", "config", "plugins", "chrome-bridge")) or os.path.exists(
            os.path.join(home, ".gemini", "chrome-bridge", "bridge.sock")
        )

    @classmethod
    def verify_no_lazy_browser_delegation(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str = "",
        *,
        bridge_available: bool | None = None,
    ) -> str | None:
        if BROWSER_DELEGATION_OPTOUT_RE.search(raw_user_input or ""):
            return None
        has_bridge = cls.is_chrome_bridge_available() if bridge_available is None else bridge_available
        if not has_bridge:
            return None
        for step in turn_steps:
            if step.get("type") == "PLANNER_RESPONSE":
                for c_tool, _ in cls._extract_step_chrome_calls(step):
                    if c_tool not in ("chrome_status", "chrome_detach"):
                        return None
        last_text = ""
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
                break
        if not last_text:
            return None
        prose = re.sub(r"[*_`]+", "", FENCED_CODE_STRIP_RE.sub(" ", last_text))
        for seg in re.split(r"\n(?=\s*\d+[.)]\s)|\n{2,}", prose):
            if HUMAN_ONLY_BROWSER_EXEMPT_RE.search(seg):
                continue
            if LAZY_BROWSER_DELEGATION_RE.search(seg):
                return (
                    "SENIOR-STANDARDS AUTONOMOUS BROWSER EXECUTION GATE: Live Chrome MCP ('chrome-bridge_local_chrome') "
                    "is available, yet you made 0 Chrome tool calls in this turn and instead told the user to open/click "
                    "in Chrome or asked them what the browser showed! Never offload non-secret browser checks or UI "
                    "actions onto the user (even when a CLI error says 'open https://... in a browser'): call "
                    "chrome_list_tabs / chrome_open_tab / chrome_read_page / chrome_click right now to verify and act "
                    "in Chrome yourself, asking the user ONLY if you hit a real human-only gate (password/2FA, CAPTCHA, "
                    "billing, or user-held secret token)."
                )
        return None

    @staticmethod
    def auto_detach_turn_tabs(
        active_tabs: set[int],
        transcript_path: str = "",
        *,
        socket_path: str = "",
        token_path: str = "",
    ) -> bool:
        if not active_tabs or sys.platform == "win32" or not hasattr(socket, "AF_UNIX"):
            return False
        if not socket_path:
            norm_tp = os.path.abspath(os.path.expanduser(transcript_path)).replace("\\", "/")
            if "/.gemini/antigravity/brain/" not in norm_tp:
                return False
            runtime_dir = os.path.join(os.path.expanduser("~"), ".gemini", "chrome-bridge")
            socket_path = os.path.join(runtime_dir, "bridge.sock")
            token_path = os.path.join(runtime_dir, "secret.token")
        if os.path.islink(socket_path) or os.path.islink(token_path):
            return False
        if not os.path.exists(socket_path) or not os.path.isfile(token_path):
            return False
        try:
            with open(token_path, "r", encoding="utf-8") as fh:
                token = fh.read().strip()
        except OSError:
            return False
        if not token:
            return False
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(0.25)
        try:
            sock.connect(socket_path)
            sock.sendall((json.dumps({"type": "auth", "token": token}) + "\n").encode("utf-8"))
            if "auth_ok" not in sock.recv(4096).decode("utf-8", errors="replace"):
                return False
            for tid in sorted(active_tabs):
                req = {"type": "req", "id": f"stop_d_{tid}", "action": "detach", "params": {"tabId": tid}, "timeoutMs": 1200}
                sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
                sock.recv(4096)
            return True
        except OSError:
            return False
        finally:
            try:
                sock.close()
            except OSError:
                pass


BrowserAndWorkspacePolicy = BrowserWorkflowPolicy
