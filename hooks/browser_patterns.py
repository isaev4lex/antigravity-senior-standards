"""Compiled regex patterns for BrowserWorkflowPolicy and Stop-hook web form / delegation checks."""
from __future__ import annotations

import re

CHROME_DIRECT_PREFIX = "mcp_chrome-bridge_local_chrome_"

LOCAL_DEV_HOST_RE = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[a-z0-9.-]+\.(?:local|localhost|test))(?::\d+)?$",
    re.IGNORECASE,
)
WEBMAIL_EVAL_EXEMPT_HOST_RE = re.compile(
    r"(?:^|\.)(?:mail\.proton\.me|mail\.google\.com)$",
    re.IGNORECASE,
)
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
NON_SUBMIT_ROLE_LINE_RE = re.compile(
    r'(?:^|[\n"]|\\n)[ \t]*(?:checkbox|radio|textbox|searchbox|switch|tab)[ \t]+\\?"[^"\\\n]*\\?"[ \t]+\[(ref_\d+)\]',
    re.IGNORECASE,
)
SEARCH_COMBOBOX_LABEL_RE = re.compile(
    r"\b(?:search|find|query|\u043f\u043e\u0438\u0441\u043a|\u043d\u0430\u0439\u0442\u0438|\u05d7\u05d9\u05e4\u05d5\u05e9|\u05d7\u05e4\u05e9\u05d5?)\b",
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
