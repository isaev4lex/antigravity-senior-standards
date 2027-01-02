"""
Multilingual (EN/RU/HE) semantic concept lexicon, stopword set, and cross-concept
interaction weights for the zero-dependency hybrid card retriever.
"""
from __future__ import annotations

import re

GENERIC_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "into", "when", "what", "where", "which",
        "have", "has", "had", "will", "would", "could", "should", "can", "are", "was", "were", "been",
        "all", "any", "some", "more", "most", "only", "just", "also", "than", "then", "now", "here",
        "there", "search", "continue", "resume", "agent", "agents", "make", "made", "use", "using",
        "need", "want", "like", "check", "please", "code", "file", "files", "project",
        "\u044d\u0442\u043e", "\u043a\u0430\u043a", "\u0447\u0442\u043e", "\u0434\u043b\u044f",
        "\u0432\u0441\u0435", "\u0432\u0441\u0451", "\u0438\u043b\u0438", "\u0442\u0430\u043c",
        "\u0442\u0443\u0442", "\u0435\u0441\u043b\u0438", "\u043d\u0430\u0434\u043e",
        "\u043f\u043e\u0438\u0441\u043a", "\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439",
        "\u0430\u0433\u0435\u043d\u0442", "\u0430\u0433\u0435\u043d\u0442\u044b", "\u0444\u0430\u0439\u043b",
        "\u043a\u043e\u0434", "\u0435\u0449\u0435", "\u0435\u0449\u0451", "\u0443\u0436\u0435",
    }
)

INLINE_NEGATED_POLL_RE = re.compile(
    r"`[^`\n]{1,80}`|\b(?:without|no|zero|avoid)\s+(?:[a-z_-]+\s+){0,2}(?:poll(?:ing)?|magic)\b|"
    r"\b\u0431\u0435\u0437\s+(?:[\u0430-\u044f\u0451_-]+\s+){0,2}\u043f\u043e\u043b\u043b\u0438\u043d\u0433\w*\b",
    re.IGNORECASE,
)

TECHNICAL_SUBSTANCE_RE = re.compile(
    r"(?:"
    r"\b(?:api|db|sql|http|tcp|udp|tls|ssl|jwt|oauth|x509|crl|css|html|dom|ui|ux|json|yaml|ast|heic|heif|avif|hevc|"
    r"async|await|thread|mutex|lock|lease|queue|worker|cache|redis|postgres|mongo|docker|nginx|"
    r"ssh|vpn|proxy|socks5?|index|query|latency|throughput|memory|cpu|gpu|schema|migration|"
    r"endpoint|service|daemon|cron|webhook|class|module|bug|error|crash|race|deadlock|"
    r"refactor|architect|deploy|compile|build|benchmark|token|model|dataset|audit|vulnerability)\b|"
    r"\.(?:py|js|ts|tsx|jsx|html|css|scss|go|rs|java|cpp|sql|sh|yml|yaml|json|toml|md|heic|heif|mov)\b|"
    r"\b(?:\u0441\u0435\u0440\u0432\u0435\u0440\w*|\u0431\u0430\u0437[\u0430\u0443\u0435\u044b]|"
    r"\u0437\u0430\u043f\u0440\u043e\u0441\w*|\u0432\u043e\u0440\u043a\u0435\u0440\w*|\u043e\u0447\u0435\u0440\u0435\u0434\w*|"
    r"\u043a[\u044d\u0435]\u0448\w*|\u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\w*|\u0431\u0430\u0433\w*|"
    r"\u043e\u0448\u0438\u0431\u043a\w*|\u0434\u0430\u0448\u0431\u043e\u0440\u0434\w*|\u0432[\u0435\u0451]\u0440\u0441\u0442\u043a\w*|"
    r"\u0448\u0430\u043f\u043a\w*|\u043f\u043b\u0430\u0448\u043a\w*|\u0430\u0432\u0430\u0442\u0430\u0440\w*|\u043f\u0440\u0435\u0432\u044c\u044e|\u043f\u0435\u0440\u0435\u043a\u0440\u044b\u0432\w*|"
    r"\u0441\u043a\u0440\u0430\u043f\w*|\u043f\u0440\u043e\u043a\u0441\u0438|\u0434\u0435\u043f\u043b\u043e\w*|"
    r"\u043c\u0438\u0433\u0440\u0430\u0446\w*|\u0430\u0432\u0442\u043e\u0440\u0438\u0437\u0430\u0446\w*)\b"
    r")",
    re.IGNORECASE,
)

_CLAUSE_GAP_3 = r"(?:[\s,;:/\u2013\u2014-]+[^\s.!?,;:/\u2013\u2014\n-]+){0,3}[\s,;:/\u2013\u2014-]+"
_CLAUSE_GAP_4 = r"(?:[\s,;:/\u2013\u2014-]+[^\s.!?,;:/\u2013\u2014\n-]+){0,4}[\s,;:/\u2013\u2014-]+"


def _imperative_head(char_cls: str, words: tuple[str, ...]) -> str:
    return "(?:" + "|".join(f"{w}(?<!{char_cls}\\s{w})(?<!{char_cls}  {w})" for w in words) + ")"


_EN_DONT_HEAD = (
    r"(?:"
    + _imperative_head(r"[A-Za-z0-9_'\"]", ("please", "just"))
    + r"\s+(?:do\s+not|don'?t|never)|"
    + _imperative_head(r"[A-Za-z0-9_'\"]", ("do",))
    + r"\s+not|"
    + _imperative_head(r"[A-Za-z0-9_'\"]", ("don",))
    + r"'?t|"
    + _imperative_head(r"[A-Za-z0-9_'\"]", ("never",))
    + r")"
)
_EN_BEFORE_HEAD = _imperative_head(r"[A-Za-z0-9_'\"]", ("before",))
_RU_NE_HEAD = (
    r"(?:"
    + _imperative_head(r"[\u0430-\u044f\u0451A-Za-z0-9_'\"]", ("\u0442\u043e\u043b\u044c\u043a\u043e", "\u0438", "\u043d\u043e"))
    + r"\s+\u043d\u0435|"
    + _imperative_head(r"[\u0430-\u044f\u0451A-Za-z0-9_'\"]", ("\u043d\u0435",))
    + r")"
)
_EN_REVIEW_CUE = (
    r"(?:until\s+i|before\s+i|without\s+my\s+(?:review|check|approval|confirmation)|"
    r"i(?:'ll|\s+will)\s+(?:check|review|verify|inspect|confirm)|let\s+me\s+(?:check|review|verify|inspect|look))"
)
_HE_AL_HEAD = _imperative_head(r"[\u05d0-\u05eaA-Za-z0-9_'\"]", ("\u05d0\u05dc", "\u05d5\u05d0\u05dc"))

EXHAUSTIVE_PRE_SUBMIT_AUDIT_BODY = (
    r"(?:double[- ]?check|triple[- ]?check|re-?check|re-?verify)\s+"
    r"(?:everything|\d+\s+times|every\s+(?:single\s+)?(?:detail|word|date|number|digit|page|field|line|file|attachment|document|fact|claim)|"
    r"all\s+(?:the\s+)?(?:dates|words|numbers|digits|facts|details|documents|files|fields|pages|attachments|claims))\b|"
    r"(?:verify|check|inspect|audit)\s+everything\s+(?:down\s+to\s+the\s+(?:smallest|last|finest)\s+detail\w*|"
    r"with\s+a\s+fine[- ]tooth\s+comb|\d+\s+times|multiple\s+times|line\s+by\s+line|page\s+by\s+page|"
    r"before\s+(?:i\s+|we\s+)?(?:submit\w*|send\w*|fil\w*))\b|"
    r"verify\s+every\s+single\s+(?:detail|word|date|number|digit|page|field|file|fact)\b|"
    r"(?:zero|no)\s+(?:chance\w*|room|margin)\s+(?:of|for|to)\s+"
    r"(?:losing|lose|fail(?:ing|ure)?|error\w*|mistake\w*|rejection)\b|"
    r"cannot\s+afford\s+(?:any\s+|a\s+single\s+)?(?:mistake\w*|error\w*|to\s+lose)\b|"
    r"(?:mistake\w*|error\w*|typo\w*|mix(?:ed|ing)?[- ]?up)"
    + _CLAUSE_GAP_3
    + r"(?:keyboard\s+layout|wrong\s+(?:keyboard|script|layout)|homoglyph\w*)\b|"
    r"(?:keyboard\s+layout|wrong\s+(?:keyboard|script|layout)|homoglyph\w*)"
    + _CLAUSE_GAP_3
    + r"(?:mistake\w*|error\w*|typo\w*|mix(?:ed|ing)?[- ]?up)\b|"
    r"you\s+(?:(?:keep|always|often|sometimes|frequently)\s+)?(?:"
    r"(?:make|making|made|have)\s+(?:mistakes?|errors?|typos?)\s+in\s+(?:the\s+)?(?:dates?|words?|numbers?|digits?|keyboard\s+layout|names?)|"
    r"(?:mess(?:ed|ing)?|mix(?:ed|ing)?)\s+up\s+(?:the\s+)?(?:dates?|words?|numbers?|digits?|keyboard\s+layout)|"
    r"get(?:ting)?\s+(?:the\s+)?(?:dates?|words?|numbers?|digits?|keyboard\s+layout)\s+wrong)\b|"
    r"in\s+(?:the\s+)?(?:dates?|words?|numbers?)(?:[\s,/]+(?:and\s+)?(?:in\s+)?(?:the\s+)?"
    r"(?:dates?|words?|numbers?|keyboard\s+layout)){0,1}[\s,]+you\s+(?:(?:keep|always|often|sometimes|frequently)\s+)?"
    r"(?:make|making|made|mess\w*|mix\w*|get)\b|"
    + _EN_DONT_HEAD
    + r"\s+(?:(?:press|click|hit|push)\s+(?:(?:on\s+)?(?:the\s+)?[\"\u00ab']?(?:submit|send|pay|confirm|file)\b[\"\u00bb']?"
    + _CLAUSE_GAP_3
    + r"(?:yet|"
    + _EN_REVIEW_CUE
    + r")\b|(?!(?:on\s+)?(?:the\s+)?[\"\u00ab']?(?:submit|send|pay|confirm|file)\b)[^\s.!?,;:/\u2013\u2014\n-]+"
    + _CLAUSE_GAP_3
    + _EN_REVIEW_CUE
    + r"\b)|(?:submit|send|file)\b"
    + _CLAUSE_GAP_3
    + _EN_REVIEW_CUE
    + r"\b)|"
    r"(?:and|but)\s+(?:please\s+|just\s+)?(?:do\s+not|don'?t|never)\s+(?:press|click|hit|push|submit|send|file)\b"
    + _CLAUSE_GAP_3
    + _EN_REVIEW_CUE
    + r"\b|"
    + _EN_BEFORE_HEAD
    + r"\s+(?:i\s+|we\s+)?(?:submit\w*|send\w*|fil\w*)[\s,]+"
    r"(?:please\s+|just\s+)?(?:do\s+not|don'?t|never)\s+(?:press|click|hit|push)\s+(?:the\s+)?[\"']?(?:submit|send|pay|confirm|file)\b|"
    r"\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440(?:\u044c|\u0438\u0442\u044c|\u044c\u0442\u0435|\u044f\u0439)\s+"
    r"(?:\u0435\u0449[\u0435\u0451]\s+\u0440\u0430\u0437\s+)?(?:\u0432\u0441[\u0435\u0451]|\u043a\u0430\u0436\u0434\w+|"
    r"\u0434\u043e\s+(?:\u043f\u043e\u0441\u043b\u0435\u0434\u043d\w+\s+)?\u043c\u0435\u043b\u043e\u0447\w*|"
    r"\d+\s+\u0440\u0430\u0437\w*|\u043d\u0435\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+\u0440\u0430\u0437|\u043f\u043e\s+\d+\s+\u0440\u0430\u0437\w*|"
    r"\u0434\u0435\u0441\u044f\u0442\u044c\s+\u0440\u0430\u0437|\u0441\u0442\u043e\s+\u0440\u0430\u0437|"
    r"\u0434\u043e\u0441\u043a\u043e\u043d\u0430\u043b\u044c\u043d\w*|\u0442\u0449\u0430\u0442\u0435\u043b\u044c\u043d\w*|\u043e\u0442\s+\u0438\s+\u0434\u043e)\b|"
    r"\u0432\u0441[\u0435\u0451]\s+(?:\u0435\u0449[\u0435\u0451]\s+\u0440\u0430\u0437\s+|\u0442\u0449\u0430\u0442\u0435\u043b\u044c\u043d\w+\s+|"
    r"\u0434\u043e\u0441\u043a\u043e\u043d\u0430\u043b\u044c\u043d\w+\s+)?\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440(?:\u044c|\u0438\u0442\u044c|\u044c\u0442\u0435)\b|"
    r"\u043f\u0440\u043e\u0432\u0435\u0440(?:\u044c|\u0438\u0442\u044c|\u044c\u0442\u0435)\s+(?:"
    r"(?:\u0432\u0441[\u0435\u0451]\s+)?(?:\u0434\u043e\s+(?:\u043f\u043e\u0441\u043b\u0435\u0434\u043d\w+\s+|\u0441\u0430\u043c\u044b\u0445\s+)?\u043c\u0435\u043b\u043e\u0447\w*|"
    r"\u0434\u043e\u0441\u043a\u043e\u043d\u0430\u043b\u044c\u043d\w*|\u043f\u043e\s+\u0431\u0443\u043a\u0432\w*|\d+\s+\u0440\u0430\u0437\w*|"
    r"\u043d\u0435\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+\u0440\u0430\u0437|\u043f\u043e\s+\d+\s+\u0440\u0430\u0437\w*|"
    r"\u0434\u0435\u0441\u044f\u0442\u044c\s+\u0440\u0430\u0437|\u0441\u0442\u043e\s+\u0440\u0430\u0437|"
    r"\u043f\u0435\u0440\u0435\u0434\s+(?:\u043e\u0442\u043f\u0440\u0430\u0432\u043a\w*|\u043f\u043e\u0434\u0430\u0447\w*))|"
    r"\u043a\u0430\u0436\u0434(?:\u0443\u044e|\u044b\u0439|\u043e\u0435)\s+"
    r"(?:\u043c\u0435\u043b\u043e\u0447\w*|\u0434\u0435\u0442\u0430\u043b\w*|\u0434\u0430\u0442\w*|\u0446\u0438\u0444\u0440\w*|"
    r"\u0431\u0443\u043a\u0432\w*|\u0441\u043b\u043e\u0432\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*|\u0441\u0442\u0440\u043e\u0447\w*))\b|"
    r"(?:\u0447\u0442\u043e\u0431\u044b\s+)?(?:\u043d\u0438\u043a\u0430\u043a(?:\u0438\u0445|\u043e\u0433\u043e)|"
    r"\u043d\u0438\s+(?:\u043e\u0434\u043d\u043e\u0433\u043e|\u0435\u0434\u0438\u043d\u043e\u0433\u043e)|\u043d\u043e\u043b\u044c|"
    r"\u0431\u0435\u0437(?:\s+\u0435\u0434\u0438\u043d\u043e\u0433\u043e)?)\s+(?:\u0448\u0430\u043d\u0441\w*\s+"
    r"(?:\u043f\u0440\u043e\u0438\u0433\u0440\u0430\w*|\u043d\u0430\s+(?:\u043e\u0448\u0438\u0431\u043a\w*|\u043f\u0440\u043e\u0432\u0430\u043b\w*|"
    r"\u043e\u0442\u043a\u0430\u0437\w*|\u043f\u0440\u043e\u0438\u0433\u0440\u044b\u0448\w*)|\u043e\u0431\u043b\u0430\u0436\w*|\u043e\u0448\u0438\u0431\w*)|"
    r"\u043f\u0440\u0430\u0432\w*\s+\u043d\u0430\s+\u043e\u0448\u0438\u0431\u043a\w*)\b|"
    r"(?:\u043e\u0448\u0438\u0431\w*|\u043e\u043f\u0435\u0447\u0430\u0442\w*|\u043f\u0443\u0442\u0430\w*|\u043f\u0435\u0440\u0435\u043f\u0443\u0442\u0430\w*|\u043a\u043e\u0441\u044f\w*)"
    + _CLAUSE_GAP_3
    + r"\u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\w+\b|"
    r"(?:\u0432\s+)?\u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\w+"
    + _CLAUSE_GAP_3
    + r"(?:\u043e\u0448\u0438\u0431\w*|\u043e\u043f\u0435\u0447\u0430\u0442\w*|\u043f\u0443\u0442\u0430\w*|\u043f\u0435\u0440\u0435\u043f\u0443\u0442\u0430\w*|\u043a\u043e\u0441\u044f\w*)\b|"
    r"\u0432\s+(?:\u0434\u0430\u0442\w*|\u0441\u043b\u043e\u0432\w*|\u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\w*|\u0446\u0438\u0444\u0440\w*)"
    + _CLAUSE_GAP_3
    + r"(?:\u043e\u0448\u0438\u0431\u0430\u0435\u0448\u044c\u0441\u044f|\u043e\u0448\u0438\u0431\u0430\u043b\u0441\u044f|"
    r"\u043e\u0448\u0438\u0431\u0441\u044f|\u043f\u0443\u0442\u0430\u0435\u0448\u044c(?:\u0441\u044f)?|\u043f\u0435\u0440\u0435\u043f\u0443\u0442\u0430\u043b|"
    r"\u043a\u043e\u0441\u044f\u0447\u0438\u0448\u044c|\u043b\u0430\u0436\u0430\u0435\u0448\u044c|\u0432\u0440[\u0435\u0451]\u0448\u044c)\b|"
    r"(?:\u043e\u0448\u0438\u0431\u0430\u0435\u0448\u044c\u0441\u044f|\u043e\u0448\u0438\u0431\u0430\u043b\u0441\u044f|\u043e\u0448\u0438\u0431\u0441\u044f|"
    r"\u043f\u0443\u0442\u0430\u0435\u0448\u044c(?:\u0441\u044f)?|\u043f\u0435\u0440\u0435\u043f\u0443\u0442\u0430\u043b|\u043a\u043e\u0441\u044f\u0447\u0438\u0448\u044c|"
    r"\u043b\u0430\u0436\u0430\u0435\u0448\u044c)"
    + _CLAUSE_GAP_3
    + r"(?:\u0432\s+(?:\u0434\u0430\u0442\w*|\u0441\u043b\u043e\u0432\w*|"
    r"\u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\w*|\u0446\u0438\u0444\u0440\w*)|\u0441\s+(?:\u0434\u0430\u0442\w*|\u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\w*))\b|"
    r"\u043f\u0435\u0440\u0435\u0434\s+(?:\u0442\u0435\u043c\s+\u043a\u0430\u043a\s+(?:\u0432\u0441[\u0435\u0451]\s+)?\u043e\u0442\u043f\u0440\u0430\u0432\w*|"
    r"\u043e\u0442\u043f\u0440\u0430\u0432\u043a\w*|\u043f\u043e\u0434\u0430\u0447\w*)"
    + _CLAUSE_GAP_4
    + r"\u043d\u0435\s+(?:\u0436\u043c\u0438(?:\u0442\u0435)?|\u043d\u0430\u0436\u0438\u043c\u0430\u0439(?:\u0442\u0435)?|\u043a\u043b\u0438\u043a\u0430\u0439(?:\u0442\u0435)?|"
    r"\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u0439(?:\u0442\u0435)?|\u043f\u043e\u0434\u0430\u0432\u0430\u0439(?:\u0442\u0435)?)\b|"
    + _RU_NE_HEAD
    + r"\s+"
    r"(?:\u0436\u043c\u0438(?:\u0442\u0435)?|\u043d\u0430\u0436\u0438\u043c\u0430\u0439(?:\u0442\u0435)?|\u043a\u043b\u0438\u043a\u0430\u0439(?:\u0442\u0435)?)\s+"
    r"(?:\u043d\u0430\s+)?(?:\u043a\u043d\u043e\u043f\u043a\w+\s+)?[\"\u00ab']?(?:\u043e\u0442\u043f\u0440\u0430\u0432\w*|\u043f\u043e\u0434\u0430\w*|"
    r"\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\w*|\u043e\u043f\u043b\u0430\u0442\w*|submit|send)\b|"
    r"\u043d\u0435(?<!\b\u0435\u0441\u043b\u0438\s\u043d\u0435)(?<!\b\u043a\u043e\u0433\u0434\u0430\s\u043d\u0435)\s+"
    r"(?:\u0436\u043c\u0438(?:\u0442\u0435)?|\u043d\u0430\u0436\u0438\u043c\u0430\u0439(?:\u0442\u0435)?|"
    r"\u043a\u043b\u0438\u043a\u0430\u0439(?:\u0442\u0435)?|\u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u0439(?:\u0442\u0435)?|"
    r"\u043f\u043e\u0434\u0430\u0432\u0430\u0439(?:\u0442\u0435)?)"
    + _CLAUSE_GAP_4
    + r"(?:\u044f\s+(?:\u0441\u0430\u043c\s+)?\u043f\u0440\u043e\u0432\u0435\u0440\w*|"
    r"\u0434\u043e\s+\u043c\u043e\u0435\u0439\s+\u043f\u0440\u043e\u0432\u0435\u0440\w*|"
    r"\u043f\u043e\u043a\u0430\s+(?:\u044f\s+)?\u043d\u0435\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\w*|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\w*|\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\w*)|"
    r"\u0431\u0435\u0437\s+(?:\u043c\u043e\u0435\u0439\s+)?\u043f\u0440\u043e\u0432\u0435\u0440\u043a\w*)\b|"
    r"\u05d5?(?:\u05ea\u05d1\u05d3\u05d5\u05e7|\u05dc\u05d1\u05d3\u05d5\u05e7|\u05d1\u05d3\u05d5\u05e7|\u05ea\u05d5\u05d5\u05d3\u05d0|\u05dc\u05d5\u05d5\u05d3\u05d0)\s+"
    r"(?:\u05d0\u05ea\s+)?\u05d4\u05db\u05dc\s+(?:\u05e9\u05d5\u05d1|\u05de\u05d7\u05d3\u05e9|\u05e4\u05e2\u05de\u05d9\u05d9\u05dd|\u05de\u05d4\u05d4\u05ea\u05d7\u05dc\u05d4|"
    r"\u05d1\u05d3\u05e7\u05d3\u05e7\u05e0\u05d5\u05ea|\u05e2\u05d3\s+\u05d4\u05e4\u05e8\u05d8\s+\u05d4\u05d0\u05d7\u05e8\u05d5\u05df)|"
    r"(?:\u05d0\u05e4\u05e1|\u05e9\u05d5\u05dd|\u05dc\u05dc\u05d0|\u05d1\u05dc\u05d9(?:\s+\u05e9\u05d5\u05dd)?)\s+"
    r"(?:\u05e1\u05d9\u05db\u05d5\u05d9\s+(?:\u05dc\u05d4\u05e4\u05e1\u05d9\u05d3|\u05dc\u05d8\u05e2\u05d5\u05ea|\u05dc\u05db\u05d9\u05e9\u05dc\u05d5\u05df)|"
    r"\u05de\u05e7\u05d5\u05dd\s+\u05dc\u05d8\u05e2\u05d5(?:\u05ea|\u05d9\u05d5\u05ea))|"
    r"\u05d5?(?:\u05d8\u05e2\u05d5(?:\u05ea|\u05d9\u05d5\u05ea)|\u05e9\u05d2\u05d9\u05d0(?:\u05d4|\u05d5\u05ea))\s+\u05d1\u05de\u05e7\u05dc\u05d3\u05ea|"
    r"(?:\u05d0\u05ea\u05d4\s+(?:\u05ea\u05de\u05d9\u05d3\s+)?(?:\u05d8\u05d5\u05e2\u05d4|\u05de\u05ea\u05d1\u05dc\u05d1\u05dc)|\u05de\u05ea\u05d1\u05dc\u05d1\u05dc)\s+"
    r"\u05d1(?:\u05ea\u05d0\u05e8\u05d9\u05db\w*|\u05de\u05d9\u05dc\u05d9\u05dd|\u05de\u05e7\u05dc\u05d3\u05ea|\u05de\u05e1\u05e4\u05e8\u05d9\u05dd|\u05e9\u05e4\u05d4)|"
    + _HE_AL_HEAD
    + r"\s+\u05ea\u05dc\u05d7\u05e5\s+(?:\u05e2\u05dc\s+)?"
    r"[\"']?(?:\u05e9\u05dc\u05d7|\u05e9\u05dc\u05d9\u05d7\u05d4|\u05d4\u05d2\u05e9|\u05d4\u05d2\u05e9\u05d4|\u05d0\u05d9\u05e9\u05d5\u05e8|\u05ea\u05e9\u05dc\u05d5\u05dd)|"
    r"(?:\u05d5?\u05d0\u05dc\s+(?:\u05ea\u05e9\u05dc\u05d7|\u05ea\u05d2\u05d9\u05e9)|\u05dc\u05d0\s+(?:\u05dc\u05dc\u05d7\u05d5\u05e5|\u05dc\u05e9\u05dc\u05d5\u05d7))"
    + _CLAUSE_GAP_4
    + r"(?:\u05dc\u05e4\u05e0\u05d9\s+\u05e9\u05d0\u05e0\u05d9\s+\u05d1\u05d5\u05d3\u05e7|\u05d1\u05dc\u05d9\s+\u05d0\u05d9\u05e9\u05d5\u05e8)"
)

EXHAUSTIVE_PRE_SUBMIT_AUDIT_RAW = r"\b(?:" + EXHAUSTIVE_PRE_SUBMIT_AUDIT_BODY + r")"

CONCEPT_PATTERNS: dict[str, re.Pattern[str]] = {
    "causal_bug": re.compile(
        r"\b(?:bug|fix|broken|crash\w*|fail\w*|traceback|exception|stack\s*trace|hang\w*|freeze\w*|"
        r"50[0234]|40[01349]|collision|conflict|desync|mismatch|corrupt\w*|"
        r"\u0431\u0430\u0433\w*|\u043e\u0448\u0438\u0431\u043a\w*|\u043f\u043e\u0447\u0438\u043d\w*|"
        r"\u0438\u0441\u043f\u0440\u0430\u0432\w*|\u0441\u043b\u043e\u043c\u0430\u043b\w*|\u0443\u043f\u0430\u043b\w*|"
        r"\u043f\u0430\u0434\u0430\u0435\u0442|\u043d\u0435\s+\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0437\u0430\u0432\u0438\u0441\w*|"
        r"\u05ea\u05e7\u05dc\u05d4|\u05e9\u05d2\u05d9\u05d0\u05d4|\u05dc\u05d0\s+\u05e2\u05d5\u05d1\u05d3)\b",
        re.IGNORECASE,
    ),
    "recurring_bug": re.compile(
        r"(?:\b(?:yet\s+again|still\s+(?:broken|failing|happening|crashing)|keeps?\s+(?:happening|failing|breaking|recurring)|"
        r"same\s+(?:error|bug|issue|crash)\s+(?:again|still)|(?:2|3|4|two|three)\s+times\b[^\n]{0,50}\b(?:fix|bug|error|broken))|"
        r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:\u043c\u043e\u0436\u043d\u043e|\u0440\u0430\u0437)\b[^\n]{0,45}\u0447\u0438\u043d|"
        r"\b(?:\u0434\u0432\u0430|\u0442\u0440\u0438|[234])\s+\u0440\u0430\u0437\u0430\b[^\n]{0,60}(?:\u043e\u0448\u0438\u0431\u043a|\u0447\u0438\u043d\u0438\u043b|\u0438\u0441\u043f\u0440\u0430\u0432)|"
        r"\u0442\u0430\s+\u0436[\u0435\u0430]\s+(?:\u0441\u0430\u043c\u0430\u044f\s+)?\u043e\u0448\u0438\u0431\u043a\u0430|"
        r"\b(?:\u043e\u043f\u044f\u0442\u044c|\u0441\u043d\u043e\u0432\u0430)\s+(?:\u0442\u0430\s+\u0436\u0435|\u0441\u043b\u043e\u043c\u0430\u043b|\u0443\u043f\u0430\u043b|\u0432\u044b\u043b\u0435\u0437)|"
        r"\u05e9\u05d5\u05d1\s+\u05d0\u05d5\u05ea\u05d4\s+\u05e9\u05d2\u05d9\u05d0\u05d4)",
        re.IGNORECASE,
    ),
    "architecture": re.compile(
        r"\b(?:architect\w*|refactor\w*|migrat\w*|overhaul|pipeline|distributed|"
        r"design\s+and\s+(?:build|implement|ship)|"
        r"\u0441\u043f\u0440\u043e\u0435\u043a\u0442\u0438\u0440\w*|\u0440\u0435\u0444\u0430\u043a\u0442\u043e\u0440\w*|"
        r"\u043f\u0435\u0440\u0435\u043f\u0438\u0448\w*|\u0441\u043c\u0438\u0433\u0440\u0438\u0440\w*)\b",
        re.IGNORECASE,
    ),
    "concurrency_locks": re.compile(
        r"\b(?:race\s+condition|deadlock|toctou|select_for_update|atomic|lease|cas\s+fenc\w*|idempoten\w*|"
        r"\u0433\u043e\u043d\u043a\w+|\u0434\u0435\u0434\u043b\u043e\u043a\w*|\u0442\u0440\u0430\u043d\u0437\u0430\u043a\u0446\w*)\b",
        re.IGNORECASE,
    ),
    "media_parity": re.compile(
        r"(?:\b(?:heic|heif|avif|hevc|heic2any|naturalwidth|upload\s+format\w*|extension\s+whitelist|mime\s+sniff\w*|sips|pillow-heif|"
        r"broken\s+(?:image|video|media|tile|preview)\w*|\u043f\u0440\u0435\u0432\u044c\u044e)\b|\.mov\b)",
        re.IGNORECASE,
    ),
    "scraping_crawl": re.compile(
        r"\b(?:scraper\w*|scraping|crawler\w*|crawling|spider|harvest\w*|collector\w*|fetcher\w*|"
        r"monitor\w+\s+(?:posts|accounts|profiles|channels)|watcher|"
        r"\u0441\u043a\u0440\u0430\u043f\w*|\u043f\u0430\u0440\u0441\u0435\u0440\w*|\u043e\u0431\u0445\u043e\u0434\w*)\b",
        re.IGNORECASE,
    ),
    "rate_limit_ban": re.compile(
        r"\b(?:ban|banned|banning|anti[- ]?ban|rate[- ]?limit\w*|throttl\w*|429|login[- ]?wall\w*|"
        r"ip[- ]?block\w*|blocked\s+after|jitter|backoff|"
        r"\u0431\u0430\u043d|\u0437\u0430\u0431\u0430\u043d\w*|\u0431\u0435\u0437\s+\u0431\u0430\u043d\w*|"
        r"\u0440\u0435\u0439\u0442[- ]?\u043b\u0438\u043c\u0438\u0442\w*)\b",
        re.IGNORECASE,
    ),
    "proxy_pool": re.compile(
        r"\b(?:socks5?|proxy\s+pool|multi[- ]?exit|gluetun|mullvad|exit\s+ips?|vpn\s+configs?|worker\s+pool|"
        r"\u043f\u0443\u043b\w*\s+(?:\u043f\u0440\u043e\u043a\u0441\u0438|socks|ip|\u0432\u044b\u0445\u043e\u0434\w*)|"
        r"\u043a\u043e\u043d\u0444\u0438\u0433\w*\s+\u0432\u043f\u043d\w*)\b",
        re.IGNORECASE,
    ),
    "queue_cooldown": re.compile(
        r"(?:\b(?:scheduler|interval_hours|cooldown|re-?check\s+interval|sit(?:s|ting)?\s+(?:idle\s+|and\s+)?wait\w*|"
        r"idle\s+for\s+\d*\s*hours|do(?:ing)?\s+nothing\s+for\s+\d+\s+hours|sleep(?:s|ing)?\s+for\s+\d+\s+hours)\b|"
        r"\b(?:\u0438\u043d\u0442\u0435\u0440\u0432\u0430\u043b\w*|\u043a\u0443\u043b\u0434\u0430\u0443\w*|"
        r"\u0440\u0430\u0441\u043f\u0438\u0441\u0430\u043d\u0438\w*|\u0441\u0438\u0434\u0438\u0442\s+\u0438\s+\u0436\u0434[\u0435\u0451]\u0442|"
        r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:\u043e\u043d\s+)?\u0436\u0434[\u0435\u0451]\u0442|"
        r"\u043c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\w+\s+\u043f\u0440\u043e\u043c\u0435\u0436\u0443\w*)\b)",
        re.IGNORECASE,
    ),
    "bottleneck_challenge": re.compile(
        r"(?:\bwhy\b[^\n?]{0,55}\b(?:(?:one|single|1)\s+(?:ip|exit|worker|proxy|thread)|sequential\w*|n\+1)|"
        r"\bhow\s+many\b[^\n?]{0,55}\b(?:vpn|proxies|socks\d*|exits?|configs?|workers?)\b[^\n?]{0,30}\bhave\b|"
        r"\b\u0432\s+\u0441\u043c\u044b\u0441\u043b\u0435\b[^\n.!?]{0,55}\b(?:\u043e\u0434\u043d\u043e\u043c|\u043e\u0434\u0438\u043d|\u043d\u0435\u043b\u044c\u0437\u044f)\b|"
        r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e[^\n?]{0,55}(?:\u043a\u043e\u043d\u0444\u0438\u0433|\u0432\u043f\u043d|vpn|\u043f\u0440\u043e\u043a\u0441\u0438|\u0432\u044b\u0445\u043e\u0434)|"
        r"\b(?:\u043f\u043e\u0447\u0435\u043c\u0443|\u043d\u0430\u0445\u0443\u044f|\u0445\u0443\u043b\u0438)\b[^\n?]{0,55}\b(?:\u043d\u0430\s+\u043e\u0434\u043d\u043e\u043c|1\s*ip|\u043e\u0434\u0438\u043d\s+ip))",
        re.IGNORECASE,
    ),
    "guard_lockout": re.compile(
        r"(?:\b(?:circuit\s+breaker|kill[- ]?switch|lockout|auto[- ]?lock|quarantine|false\s+positives?|"
        r"false\s+negatives?|updateguard|integrity\s+(?:guard|lock\w*|fail\w*|check|sweep)|"
        r"(?:shut\s+down|disabled?|blocked?|locked?)\s+(?:every\s+|all\s+)?healthy)\b|"
        r"\b(?:\u043b\u043e\u0436\u043d\w+\s+\u0441\u0440\u0430\u0431\u0430\u0442\w*|\u0444\u043e\u043b\u0441\s+\u043f\u043e\u0437\u0438\u0442\u0438\u0432\w*|"
        r"\u0431\u0435\u0437\s+\u0443\u043f\u0443\u0449\u0435\u043d\w*|"
        r"(?:\u0441\u0438\u0441\u0442\u0435\u043c\w*|\u0433\u0430\u0440\u0434\w*|\u0441\u0435\u0440\u0442\u0438\u0444\u0438\u043a\w*|\u0438\u043d\u0442\u0435\u0433\u0440\u0438\u0442\u0438)\s+[^\n.!?]{0,30}(?:\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\w*|\u043d\u0435\s+\u0431\u043b\u043e\u043a\u0438\u0440\u0443\u0435\u0442)|"
        r"(?:\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\w*|\u043d\u0435\s+\u0431\u043b\u043e\u043a\u0438\u0440\u0443\u0435\u0442)\s+(?:[^\n.!?]{0,25}\s+)?(?:\u0437\u0434\u043e\u0440\u043e\u0432\w+|\u0443\u0441\u0442\u0440\u043e\u0439\u0441\u0442\u0432\w*|\u0443\u0437\u043b\w+|\u043d\u043e\u0434\w*|\u0431\u043e\u0440\u0434\w*)|"
        r"\u0438\u043d\u0442\u0435\u0433\u0440\u0438\u0442\u0438|\u043a\u0430\u0440\u0430\u043d\u0442\u0438\u043d\w*)\b)",
        re.IGNORECASE,
    ),
    "cert_expiry_crl": re.compile(
        r"\b(?:attestation|keybox|x\.?509|crl|ocsp|not_valid_after|not_after|revok\w*|suspended\s+cert\w*|"
        r"expired\s+cert\w*|keep[- ]?data\s+upgrade|keeping\s+/data|"
        r"\u0441\u0435\u0440\u0442\u0438\u0444\u0438\u043a\u0430\u0442\w*|\u043e\u0442\u043e\u0437\u0432\u0430\u043b\w*)\b",
        re.IGNORECASE,
    ),
    "dashboard_ia": re.compile(
        r"(?:\b(?:dashboard|admin\s+(?:panel|console|ui)|monitoring\s+(?:panel|ui|dashboard|page)|"
        r"control\s+panel|status\s+page|kpi\s+cards?)\b|"
        r"\bi\s+need\s+to\s+see\s*:|"
        r"\b(?:\u0434\u0430\u0448\u0431\u043e\u0440\u0434\w*|\u0430\u0434\u043c\u0438\u043d\u043a\w*|"
        r"\u043f\u0430\u043d\u0435\u043b\w*\s+(?:\u043c\u043e\u043d\u0438\u0442\u043e\u0440\u0438\u043d\u0433\w*|\u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\w*)|"
        r"\u043c\u043d\u0435\s+\u043d\u0430\u0434\u043e\s+\u0432\u0438\u0434\u0435\u0442\u044c\s*:?|"
        r"\u05d3\u05e9\u05d1\u05d5\u05e8\u05d3)\b)",
        re.IGNORECASE,
    ),
    "ui_viewport_hig": re.compile(
        r"\b(?:redesign|css|tailwind|layout|modal|drawer|navbar|header|responsive|viewport|1440px|390px|"
        r"retina|font-family|typography|button\s+alignment|stretched|squeezed|install\s+app\s+banner|"
        r"mobile\s+banner|broken\s+proportions|submenu|sub[- ]?menu|popover|user\s+menu|account\s+menu|nav\s+menu|"
        r"(?:menu|submenu|sub[- ]?menu|modal|drawer|dropdown|popover)\s+(?:stays?\s+open|still\s+open|won'?t\s+close|doesn'?t\s+close)|"
        r"outside\s+click|scroll[- ]?lock|dead[- ]?zone|occlud\w*|overlap\w*|floating\s+(?:pill|bar|island|panel)|sticky\s+(?:header|bar|nav)|"
        r"\u0432[\u0435\u0451]\u0440\u0441\u0442\u043a\w*|\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\w*|"
        r"\u043c\u043e\u0434\u0430\u043b\u043a\w*|\u0441\u0430\u0431[-\s]?\u043c\u0435\u043d\u044e|\u043f\u043e\u0434\u043c\u0435\u043d\u044e|"
        r"\u0432\u044b\u043f\u0430\u0434\u0430\u044e\u0449\w+\s+\u043c\u0435\u043d\u044e|\u043f\u043e\u043f\u043e\u0432\u0435\u0440\w*|\u043e\u0432\u0435\u0440\u043b\u0435\w*|"
        r"\u043f\u0435\u0440\u0435\u043a\u0440\u044b\u0432\w*|\u043d\u0430\u043b\u0435\u0437\u0430\w*|\u0448\u0430\u043f\u043a\w*|\u043f\u043b\u0430\u0448\u043a\w*|\u0430\u0432\u0430\u0442\u0430\u0440\w*|"
        r"\u0432\u0441[\u0435\u0451]\s+\u0435\u0449[\u0435\u0451]\s+\u043e\u0442\u043a\u0440\u044b\u0442\w*|\u043d\u0435\s+\u0437\u0430\u043a\u0440\u044b\u0432\u0430\w*|"
        r"\u0448\u0440\u0438\u0444\u0442\w*|\u044d\u043a\u0440\u0430\u043d\w*|"
        r"\u0440\u0430\u0441\u0442\u044f\u043d\u0443\w*|\u0443\u0436\u0430\u0442\w*|"
        r"\u05e2\u05d9\u05e6\u05d5\u05d1|\u05de\u05e1\u05da)\b",
        re.IGNORECASE,
    ),
    "web_form_combobox": re.compile(
        r"\b(?:combobox|dropdown|dial[- ]?code|country\s+(?:code|picker|selector|field)|"
        r"phone\s+(?:field|input|box)|split\s+phone|fill\s+out|job\s+application\w*|"
        r"ats\s+form|greenhouse|ashby|lever|workday|"
        r"\u0430\u043d\u043a\u0435\u0442\w*|\u0432\u0435\u0431-\u0444\u043e\u0440\u043c\w*|"
        r"\u0437\u0430\u043f\u043e\u043b\u043d\w+\s+\u0444\u043e\u0440\u043c\w*|\u0432\u044b\u0431\u0440\u0430\u0442\u044c\s+\u0441\u0442\u0440\u0430\u043d\u0443|"
        r"\u0442\u0435\u043b\u0435\u0444\u043e\u043d\s+\u0441\s+\u043a\u043e\u0434\u043e\u043c|\u043e\u0442\u043a\u043b\u0438\u043a\w*|\u0432\u0430\u043a\u0430\u043d\u0441\w*|"
        r"\u05d8\u05d5\u05e4\u05e1|\u05e7\u05d9\u05d3\u05d5\u05de\u05ea)\b",
        re.IGNORECASE,
    ),
    "browser_live_tabs": re.compile(
        r"(?:\bhttps?://\S+|\blocalhost:\d{2,5}\b|\b127\.0\.0\.1:\d{2,5}\b|"
        r"\b(?:open\s+in\s+(?:chrome|browser)|check\s+my\s+(?:mail|inbox|calendar)|on\s+linkedin)\b|"
        r"\b(?:\u043e\u0442\u043a\u0440\u043e\u0439\s+\u0432\u043e?\s*(?:\u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435|chrome|\u0432\u043a\u043b\u0430\u0434\u043a\w*)|"
        r"\u043f\u0440\u043e\u0432\u0435\u0440\u044c\s+\u043f\u043e\u0447\u0442\u0443)\b)",
        re.IGNORECASE,
    ),
    "browser_challenge": re.compile(
        r"(?:\b(?:don'?t\s+you\s+have|you\s+have)\s+(?:access\s+to\s+(?:the\s+)?(?:browser|chrome)|browser\s+access|chrome)\b|"
        r"\bcan'?t\s+you\s+check\b[^\n?]{0,40}\b(?:browser|chrome)\b|"
        r"\u0434\u043e\u0441\u0442\u0443\u043f\w*\s+\u043a\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*\s+\u043d\u0435\u0442|"
        r"\u043d\u0435\u0442\u0443?\s+\u0434\u043e\u0441\u0442\u0443\u043f\u0430\s+\u043a\u043e?\s+\u0431\u0440\u0430\u0443\u0437\u0435\u0440\w*)",
        re.IGNORECASE,
    ),
    "human_chat_voice": re.compile(
        r"(?:\b(?:draft|write|compose)\s+(?:a\s+|my\s+|the\s+)?(?:quick\s+|short\s+|casual\s+|brief\s+|natural\s+|human\s+)?(?:reply|response|message|dm|note|text\s+(?:to|back|for))\b|"
        r"\b(?:reply|respond|write\s+back|text\s+back)\s+to\s+(?:him|her|them|this(?:\s+(?:message|dm|person|guy|girl|email))?|(?:my|the)\s+[a-z]+)\b|"
        r"\bwhat\s+(?:should|do|can)\s+i\s+(?:reply|respond|say|write|text)(?:\s+back)?(?:\s+to\s+(?:him|her|them|\w+))?\b|"
        r"\bif\s+(?:we|you|i)\s+need\s+to\s+ask\s+(?:him|her|them)\b|"
        r"\b(?:without\s+sounding\s+like\s+(?:an?\s+)?ai|don'?t\s+sound\s+like\s+(?:an?\s+)?ai|no\s+ai\s+(?:tells|vibes|fluff|polish)|in\s+my\s+(?:own\s+)?(?:voice|style|manner))\b|"
        r"\b(?:\u043d\u0430\u043f\u0438\u0448[\u0438\u0443]|\u043f\u0438\u0448\u0438|\u043d\u0430\u043a\u0438\u0434\u0430\u0439|\u0441\u043e\u0441\u0442\u0430\u0432\u044c|\u0441\u0444\u043e\u0440\u043c\u0443\u043b\u0438\u0440\u0443\u0439)"
        r"\s+(?:[^\n.!?]{0,30}\s+)?(?:\u043e\u0442\u0432\u0435\u0442\w*|\u0441\u043e\u043e\u0431\u0449\u0435\u043d\w*|\u0442\u0435\u043a\u0441\u0442\s+(?:\u0434\u043b\u044f|\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c|\u043a\u043e\u043c\u0443)|\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c)\b|"
        r"\b\u043e\u0442\u0432\u0435\u0442\u044c\s+(?:\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c|\u0447\u0435\u043b\u043e\u0432\u0435\u043a\w*|\u0434\u0440\u0443\u0433\w*|\u043a\u043b\u0438\u0435\u043d\u0442\w*|\u043a\u043e\u043b\u043b\u0435\u0433\w*|\u0440\u0435\u043a\u0440\u0443\u0442\u0435\u0440\w*|\u043c\u0435\u043d\u0435\u0434\u0436\u0435\u0440\w*|\u0437\u0430\u043a\u0430\u0437\u0447\u0438\u043a\w*|\u043f\u043e\u0434\u0434\u0435\u0440\u0436\u043a\w*)\b|"
        r"\b(?:\u0447\u0442\u043e|\u043a\u0430\u043a)\s+(?:\u043c\u043d\u0435\s+)?(?:\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c)\s+(?:\u043e\u0442\u0432\u0435\u0442\u0438\u0442\u044c|\u043d\u0430\u043f\u0438\u0441\u0430\u0442\u044c|\u0441\u043a\u0430\u0437\u0430\u0442\u044c|\u0441\u043f\u0440\u043e\u0441\u0438\u0442\u044c)\b|"
        r"(?:\u0432\u043e\u0442\s+(?:\u0435\u0449[\u0435\u0451]\s+)?|(?:\u043e\u043d|\u043e\u043d\u0430|\u043e\u043d\u0438)\s+(?:\u043c\u043d\u0435\s+|\u0435\u0449[\u0435\u0451]\s+)?)\u043d\u0430\u043f\u0438\u0441\u0430\u043b[\u0430\u0438]?\b[\s\S]{0,140}?\b(?:\u043f\u0438\u0448\u0438|\u043d\u0430\u043f\u0438\u0448\w*|\u043e\u0442\u0432\u0435\u0442\w*|\u0441\u043f\u0440\u043e\u0441\w*)|"
        r"\b\u0435\u0441\u043b\u0438\s+\u0443\s+(?:\u043d\u0435\u0433\u043e|\u043d\u0435[\u0435\u0451]|\u043d\u0438\u0445)\b[^\n.!?]{0,65}\b(?:\u0441\u043f\u0440\u043e\u0441\w*|\u0443\u0442\u043e\u0447\u043d\w*|\u043d\u0430\u043f\u0438\u0448\w*|\u043f\u0438\u0448\u0438)\b|"
        r"(?:\u0431\u0435\u0437|\u043d\u0435\s+\u0431\u044b\u043b\u043e)\s+\u043f\u0430\u043b\u0435\u0432\u0430\s+(?:\u0441\s+)?\u0438\u0438\b|\b\u043d\u0435\s+\u0438\u0438\u0448\u043d\w+\b|"
        r"\b(?:\u0432\s+\u043c\u043e\u0435\u0439\s+\u043c\u0430\u043d\u0435\u0440\u0435|\u043e\u0442\u0432\u0435\u0442\s+\u043e\u0442\s+\u043c\u043e\u0435\u0433\u043e\s+\u0438\u043c\u0435\u043d\u0438|\u043a\u0430\u043a\s+\u0431\u0443\u0434\u0442\u043e\s+\u044f\s+(?:\u0441\u0430\u043c\s+)?\u043d\u0430\u043f\u0438\u0441\u0430\u043b\w*)\b|"
        r"\u05ea\u05db\u05ea\u05d5\u05d1\s+(?:\u05dc\u05d5|\u05dc\u05d4|\u05dc\u05d4\u05dd)\s+(?:\u05ea\u05e9\u05d5\u05d1\u05d4|\u05d4\u05d5\u05d3\u05e2\u05d4)|\u05de\u05d4\s+\u05dc\u05e2\u05e0\u05d5\u05ea\s+(?:\u05dc\u05d5|\u05dc\u05d4|\u05dc\u05d4\u05dd))",
        re.IGNORECASE,
    ),
    "topology_clarity": re.compile(
        r"(?:\b(?:makes?\s+no\s+sense|doesn'?t\s+make\s+sense|i\s+don'?t\s+(?:get|understand)\s+(?:it|this)|explain\s+clearly)\b|"
        r"\byou\s+(?:just\s+)?said\b[\s\S]{1,120}?\b(?:and\s+now|but\s+now|how\s+can)\b|"
        r"\b(?:\u043d\u0438\s*\u0445\u0443\u044f\s+\u043d\u0435\u0442?\s*\u043f\u043e\u043d\u044f\w*|"
        r"\u043d\u0438\u0447\u0435\u0433\u043e\s+\u043d\u0435\u0442?\s*\u043f\u043e\u043d\u044f\w*|"
        r"\u043f\u043e\u043d\u044f\u0442\u043d\u043e\s+\u043e\u0431\u044a\u044f\u0441\u043d\w*)\b|"
        r"\u0442\u044b\s+(?:\u0436\u0435\s+)?\u0441\u043a\u0430\u0437\u0430\u043b\w*\b[\s\S]{1,120}?(?:\u043a\u0430\u043a\u0438\u0435\s+\u0442\u043e\u0433\u0434\u0430|\u0430\s+\u0442\u0435\u043f\u0435\u0440\u044c)|"
        r"\u05dc\u05d0\s+\u05d4\u05d1\u05e0\u05ea\u05d9|\u05ea\u05e1\u05d1\u05d9\u05e8\s+\u05d1\u05e8\u05d5\u05e8)",
        re.IGNORECASE,
    ),
    "prod_sink_signoff": re.compile(
        r"(?:\bis\s+everything\s+(?:[a-z_-]+\s+){0,3}(?:working|ready|live|good|stable|wired)\b|"
        r"\bcheck\s+how\s+everything\s+is\s+(?:progressing|going|running)\b|"
        r"\b(?:can|may)\s+i\s+(?:hand\s+(?:this|it)\s+off|show\s+(?:my\s+)?(?:boss|manager|team|client))\b|"
        r"\bgive\s+me\s+(?:an?\s+)?(?:username|id|record|sample)\s+to\s+(?:check|verify)\b[^\n.!?]{0,40}\b(?:prod\w*|db|api)\b|"
        r"\b\u0432\u0441[\u0435\u0451]\s+(?:[\u0430-\u044f\u0451_-]+\s+){0,3}(?:\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442|\u0433\u043e\u0442\u043e\u0432\u043e|\u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e)\b[^\n]*\?|"
        r"\b\u043f\u0440\u043e\u0432\u0435\u0440\u044c\s+\u043a\u0430\u043a\s+\u0432\u0441[\u0435\u0451]\s+(?:\u043f\u0440\u043e\u0434\u0432\u0438\u0433\u0430\u0435\u0442\u0441\u044f|\u0438\u0434[\u0435\u0451]\u0442)\b|"
        r"\b\u043c\u043e\u0433\u0443\s+(?:\u043b\u0438\s+(?:\u044f\s+)?)?(?:\u043e\u0442\u0434\u0430\u0432\u0430\u0442\u044c|\u043f\u043e\u043a\u0430\u0437\u044b\u0432\u0430\u0442\u044c)\b|"
        r"\b\u0434\u0430\u0439\s+(?:\u044e\u0437\u0435\u0440\u043d\u0435\u0439\u043c|\u043f\u0440\u0438\u043c\u0435\u0440|\u0437\u0430\u043f\u0438\u0441\u044c)\b[^\n.!?]{0,55}\b(?:\u043f\u0440\u043e\u0434\w*|\u0431\u0434|db|api)\b)",
        re.IGNORECASE,
    ),
    "defensive_appsec": re.compile(
        r"(?:\b(?:cyber(?:security)?|appsec|cve|cwe|ghsa|owasp|vulnerabilit\w*|idor|sqli|ssrf|xss|"
        r"security\s+(?:review|audit|model|dataset|benchmark|scanner|auditor)|"
        r"capability\s+tokens?|csprng|(?:predictable|guessable|enumerable)\s+(?:referral|invite|share|claim|reset|promo)\w*|"
        r"(?:referral|invite|affiliate|share|claim)\s+(?:links?|codes?|tokens?|urls?)\b[^\n.!?]{0,75}\b(?:username|handle|email|sequential|guess\w*|predict\w*|random\s+user)|"
        r"\?ref=(?:username|<username>|\{?[a-z_]*username\}?))\b|"
        r"\b(?:\u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\w*|\u0443\u044f\u0437\u0432\u0438\u043c\u043e\u0441\u0442\w*|"
        r"\u0430\u0443\u0434\u0438\u0442\w*\s+\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*|"
        r"(?:\u0440\u0435\u0444\u0435\u0440\u0430\u043b\w*|\u0438\u043d\u0432\u0430\u0439\u0442\w*)\s+(?:\u0441\u0441\u044b\u043b\u043a\w*|\u043a\u043e\u0434\w*|\u0442\u043e\u043a\u0435\u043d\w*)"
        r"[^\n.!?]{0,80}\b(?:\u044e\u0437\u0435\u0440\w*|\u043b\u043e\u0433\u0438\u043d\w*|\u0443\u0433\u0430\u0434\w*|\u043f\u043e\u0434\u043e\u0431\u0440\u0430\w*|\u043f\u0435\u0440\u0435\u0431\u043e\u0440\w*|\u0441\u043b\u0443\u0447\u0430\u0439\u043d\w+)|"
        r"\u0432\u043e\u0437\u044c\u043c[\u0435\u0451]\u0442\s+\u044e\u0437\u0435\u0440\w*\s+\u0441\u043b\u0443\u0447\u0430\u0439\u043d\w+\s+\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\w*)\b)",
        re.IGNORECASE,
    ),
    "release_readiness": re.compile(
        r"(?:\b(?:release[- ]ready|ready\s+for\s+(?:release|launch|production)|prepare\s+(?:\w+\s+){0,3}for\s+(?:release|launch)|"
        r"pre[- ]?release|go[- ]live|launch\s+checklist|production\s+sign[- ]?off)\b|"
        r"\u0440\u0435\u043b\u0438\u0437\w*|\u0433\u043e\u0442\u043e\u0432\w*\s+\u043a\s+(?:\u0437\u0430\u043f\u0443\u0441\u043a\u0443|\u043f\u0440\u043e\u0434\u0443)|"
        r"\u0441\u043a\u043e\u043b\u044c\u043a\u043e\s+(?:\u0440\u0430\u0437\s+)?\u0442\u044b\s+(?:\u0435\u0449[\u0435\u0451]\s+)?\u0441\u043a\u0430\u0436\u0435\u0448\u044c|"
        r"\u05e9\u05d7\u05e8\u05d5\u05e8)",
        re.IGNORECASE,
    ),
    "chat_spinoff": re.compile(
        r"(?:\b(?:create|start|open|spin\s+up|fork|spawn)\b[^\n.!?]{0,45}\b(?:new\s+|separate\s+)?(?:chat|conversation)\b|"
        r"\bfork\s+(?:this|your|my|the)\s+(?:chat|conversation)\b|"
        r"\b(?:\u0441\u043e\u0437\u0434\u0430\u0439|\u0437\u0430\u0432\u0435\u0434\u0438|\u0441\u0434\u0435\u043b\u0430\u0439)\b[^\n.!?]{0,50}\b(?:\u0447\u0430\u0442\w*|\u0434\u0438\u0430\u043b\u043e\u0433\w*|\u0444\u043e\u0440\u043a\b)|"
        r"\b\u0444\u043e\u0440\u043a(?:\u043d\u0438)?\s+(?:\u0441\u0432\u043e[\u0435\u0439\u0451]\u0433?\u043e?\s+|\u044d\u0442\u043e\u0442\s+)?\u0447\u0430\u0442\w*)",
        re.IGNORECASE,
    ),
    "runtime_cutover_ergonomics": re.compile(
        r"(?:\.(?:bat|cmd|ps1|vbs|reg)\b|\b(?:batch\s+(?:file|script)|powershell\s+script|safe\s*mode|bcdedit|"
        r"runonce|initramfs|entrypoint\.sh|offline\s+(?:install\w*|mode|recovery|machine|boot)|air[- ]?gapped|"
        r"next\s+reboot|run\s+as\s+admin(?:istrator)?|firewall\s+cutover|recovery\s+(?:script|tool|boot)|"
        r"non[- ]?technical\s+(?:user|friend|person|client)|"
        r"(?:disconnect\w*|cut\w*|disable)\s+(?:the\s+)?(?:internet|network|wi-?fi))\b|"
        r"\b(?:\u0431\u0435\u0437\u043e\u043f\u0430[\u0432\u0441]?\u0441?\u043d\w+\s+\u0440\u0435\u0436\u0438\u043c\w*|"
        r"\u0431\u0430\u0442\u043d\u0438\u043a\w*|\u043e\u0442\s+(?:\u0438\u043c\u0435\u043d\u0438\s+)?\u0430\u0434\u043c\u0438\u043d\w*|"
        r"\u0441\u043b\u0435\u0434\w*\s+\u043f\u0435\u0440\u0435\u0437\u0430\u0433\u0440\u0443\u0437\w*|"
        r"\u0431\u0435\u0437\s+\u0438\u043d\u0442\u0435\u0440\u043d\u0435\u0442\u0430|"
        r"\u0434\u0430\u0439\s+\u043f\u043e\u0441\u043b\u0435\u0434\u043e\u0432\u0430\u0442\u0435\u043b\u044c\u043d\u043e\u0441\u0442\u044c|"
        r"\u043d\u0430\s+\u0432\u0438\u043d\u0434[\u0435\u0443])\b|"
        r"\u05de\u05e6\u05d1\s+\u05d1\u05d8\u05d5\u05d7)",
        re.IGNORECASE,
    ),
    "operator_autonomy_control": re.compile(
        r"(?:\b(?:stop[- ]all|start[- ]all|pause[- ]all|resume[- ]all|"
        r"(?:stop|pause|freeze|resume|restart|list)\s+(?:all\s+)?(?:the\s+)?(?:monitors?|tasks?|workers?|watchers?|queues?|pipelines?)|"
        r"curl\s+commands?\s+to\s+(?:start|stop|pause|resume|list|manage)|"
        r"operate\s+(?:it\s+)?without\s+(?:you|ai|touching\s+(?:the\s+)?db)|"
        r"without\s+(?:touching|querying)\s+(?:the\s+)?(?:db|database)|"
        r"unrequested\s+api[- ]?key|remove\s+(?:the\s+)?(?:x-)?api[- ]?key|not\s+in\s+(?:the\s+)?documentation)\b|"
        r"\b(?:\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|\u043f\u0440\u0438\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|\u0437\u0430\u043c\u043e\u0440\u043e\u0437\w*|\u0432\u043e\u0437\u043e\u0431\u043d\u043e\u0432\w*)"
        r"[^\n.!?]{0,45}\b(?:\u043c\u043e\u043d\u0438\u0442\u043e\u0440\w*|\u0442\u0430\u0441\u043a\w*|\u0437\u0430\u0434\u0430\u0447\w*|\u0432\u043e\u0440\u043a\u0435\u0440\w*)\b|"
        r"\b\u0434\u0430\u0439\s+\u043a\u043e\u043c\u0430\u043d\u0434\w*\b[^\n.!?]{0,55}\b(?:\u0437\u0430\u043f\u0443\u0441\u0442\w*|\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|curl)\b|"
        r"\b\u0441\u043f\u0438\u0441\u043e\u043a\s+\u0432\u0441\u0435\u0445\s+(?:\u0442\u0430\u0441\u043a\w*|\u0437\u0430\u0434\u0430\u0447\w*)\b|"
        r"\b(?:\u0441\u0430\u043c\s+)?\u0431\u0435\u0437\s+\u0442\u0435\u0431\u044f\s+(?:\u043c\u043e\u0433\s+)?(?:\u0440\u0430\u0431\u043e\u0442\u0430\u0442\u044c|\u0441\u043f\u0440\u0430\u0432\w*|\u0443\u043f\u0440\u0430\u0432\w*)\b|"
        r"\b\u0431\u0435\u0437\s+\u043b\u0430\u0437\u0430\u043d\w*\s+\u0432\s+\u0431\u0434\b|"
        r"\b\u043d\u0435\s+\u0434\u0435\u043b\u0430\u0439\s+(?:[^\n.!?]{0,20}\s+)?\u0430\u043f\u0438[- ]?\u043a\u043b\u044e\u0447\b|"
        r"\b\u043d\u0435\s+\u043d\u0430\u0448[\u0435\u0451]\u043b\s+(?:[^\n.!?]{0,25}\s+)?\u0432\s+\u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u0430\u0446\w*\b|"
        r"\u05dc\u05e2\u05e6\u05d5\u05e8\s+\u05d0\u05ea\s+\u05db\u05dc\s+\u05d4\u05de\u05e9\u05d9\u05de\u05d5\u05ea)",
        re.IGNORECASE,
    ),
    "high_stakes_factual_claim": re.compile(
        r"\b(?:"
        + EXHAUSTIVE_PRE_SUBMIT_AUDIT_BODY
        + r"|"
        + r"(?:formal\s+(?:complaint|rebuttal|response|appeal|demand|filing|letter)|"
        r"legal\s+(?:complaint|rebuttal|response|notice|contract|filing|letter|claim)|"
        r"demand\s+letter|ombudsman|regulator\w*|banking\s+supervision|compliance\s+(?:disclosure|filing|response)|"
        r"incident\s+postmortem|official\s+(?:complaint|appeal|rebuttal|filing)|"
        r"(?:lawyer|attorney|legal\s+counsel)\b[^\n.!?]{0,60}\b(?:reply|respond|letter|claim|wrote)|"
        r"re-?read\s+everything|conflated\s+(?:the\s+)?facts|aren'?t\s+reading\s+the\s+documents|"
        r"contradict(?:ing)?\s+yourself|self[- ]contradict\w*)|"
        r"(?:\u0436\u0430\u043b\u043e\u0431\w*|\u043f\u0440\u0435\u0442\u0435\u043d\u0437\w*|\u043e\u043c\u0431\u0443\u0434\u0441\u043c\u0435\u043d\w*|"
        r"\u0440\u0435\u0433\u0443\u043b\u044f\u0442\u043e\u0440\w*|\u0434\u043e\u0441\u0443\u0434\u0435\u0431\u043d\w*|\u0438\u0441\u043a\u043e\u0432\w*|"
        r"\u044e\u0440\u0438\u0434\u0438\u0447\u0435\u0441\u043a\w+|\u043e\u0444\u0438\u0446\u0438\u0430\u043b\u044c\u043d\w+\s+(?:\u043e\u0442\u0432\u0435\u0442\w*|\u043e\u0431\u0440\u0430\u0449\u0435\u043d\w*|\u043f\u0438\u0441\u044c\u043c\w*))\b|"
        r"(?:\u044e\u0440\u0438\u0441\u0442\w*|\u0430\u0434\u0432\u043e\u043a\u0430\u0442\w*)\b[\s\S]{0,120}?\b(?:\u043f\u0438\u0441\u044c\u043c\w*|\u043e\u0442\u0432\u0435\u0442\w*|\u0437\u0430\u043a\u043e\u043d\w*|\u043d\u0430\u043f\u0438\u0441\u0430\u043b\w*)|"
        r"\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c\b[^\n.!?]{0,45}\b(?:\u043f\u0438\u0441\u044c\u043c\w*|\u0444\u0430\u043a\u0442\w*|\u0445\u0440\u043e\u043d\u043e\u043b\u043e\u0433\w*)\b|"
        r"(?:\u0441\u0430\u043c\s+\u0441\u0435\u0431\u0435\s+\u043f\u0440\u043e\u0442\u0438\u0432\u043e\u0440\u0435\u0447\w*|\u043f\u0440\u043e\u0442\u0438\u0432\u043e\u0440\u0435\u0447\u0438\u0448\u044c\s+\u0441\u0430\u043c\s+\u0441\u0435\u0431\u0435)\b|"
        r"\u043f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u0439\s+\u0432\u0441[\u0435\u0451]\b|\u043d\u0435\s+\u0447\u0438\u0442\u0430\u0435\u0448\u044c\b[\s\S]{0,60}?\b(?:\u043f\u043e\u0440\u0438\u0448\u044c|\u043f\u0435\u0440\u0435\u043f\u0443\u0442\u0430\u043b|\u0444\u0430\u043a\u0442\w*)|"
        r"(?:\u05d5|\u05d1|\u05dc|\u05d4|\u05de)?(?:\u05db\u05ea\u05d1\s+\u05ea\u05dc\u05d5\u05e0\u05d4|\u05e0\u05e6\u05d9\u05d1\u05d5\u05ea\s+(?:\u05ea\u05dc\u05d5\u05e0\u05d5\u05ea|\u05e4\u05e0\u05d9\u05d5\u05ea)|\u05de\u05db\u05ea\u05d1\s+\u05d4\u05ea\u05e8\u05d0\u05d4))",
        re.IGNORECASE,
    ),
    "autonomous_orchestration": re.compile(
        r"(?:\b(?:(?:make|get|bring|prepare|finish|build|ship)\b[^\n.!?]{0,60}\b(?:production[- ]?ready|ready\s+for\s+prod(?:uction)?)|"
        r"ship\s+(?:it\s+|this\s+|everything\s+|the\s+\w+\s+)?to\s+prod(?:uction)?|"
        r"you\s+haven'?t\s+thought\s+through|think\s+through\s+(?:every|all)\b|"
        r"parallel\s+(?:sub)?agents|spawn\s+(?:parallel\s+)?(?:sub)?agents|orchestrat\w+\s+(?:sub)?agents|"
        r"payout\w*\s+(?:flow|system|pipeline|approval|to\s+prod|and\s+kyc)|withdrawal\w*\s+(?:flow|system|approval|wallet|edge)|"
        r"wallet\s+binding|kyc\s+(?:flow|verification|provider|tier)|"
        r"(?:build|create|develop|design)\s+(?:an?\s+|the\s+)?(?:interactive\s+|complete\s+)?(?:website|web\s+app|study\s+portal|learning\s+platform|simulator|training\s+portal)|"
        r"cognitive\s+psychology|human\s+psychology|learning\s+science|active\s+recall|spaced\s+repetition)\b|"
        r"\b(?:\u0441\u043e\u0437\u0434\u0430\w*|\u0440\u0430\u0437\u0440\u0430\u0431\u043e\u0442\u0430\w*|\u0441\u0434\u0435\u043b\u0430\u0439|\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439)\b[^\n.!?]{0,55}\b(?:\u0441\u0430\u0439\u0442(?:[-\s]+\u0443\u0447\u0435\u0431\u043d\u0438\u043a)?|\u043f\u043e\u0440\u0442\u0430\u043b\w*|\u043f\u043b\u0430\u0442\u0444\u043e\u0440\u043c\w*|\u0442\u0440\u0435\u043d\u0430\u0436[\u0435\u0451]\u0440\w*|\u0441\u0438\u043c\u0443\u043b\u044f\u0442\u043e\u0440\w*)\b|"
        r"\b(?:\u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\w*|\u043a\u043e\u0433\u043d\u0438\u0442\u0438\u0432\w*|\u043f\u0435\u0434\u0430\u0433\u043e\u0433\w*)\b|"
        r"\b(?:\u0433\u043e\u0442\u043e\u0432\w*\s+\u043f\u043e\u0434\s+\u043f\u0440\u043e\u0434|"
        r"(?:\u0441\u0434\u0435\u043b\u0430\u0439|\u0434\u043e\u0432\u0435\u0434\u0438|\u0434\u043e\u0434\u0435\u043b\u0430\u0439|\u0432\u044b\u0432\u0435\u0434\u0438)\b[^\n.!?]{0,65}\b(?:\u043f\u043e\u0434\s+\u043f\u0440\u043e\u0434|\u0432\s+\u043f\u0440\u043e\u0434\b|\u043f\u043e\u0434\s+\u043a\u043b\u044e\u0447)|"
        r"\u0442\u044b\s+[^\n.!?]{0,25}\u043d\u0435\s+\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u043b\w*|\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439\w*\s+\u0432\u0441[\u0435\u0451]|"
        r"\u0432\u044b\u0432\u043e\u0434\w*\s+(?:\u0441\u0440\u0435\u0434\u0441\u0442\u0432|\u0434\u0435\u043d\u0435\u0433|\u043d\u0430\s+\u043a\u043e\u0448\u0435\u043b\w*)|"
        r"\u043f\u0440\u0438\u0432\u044f\u0437\u043a\w+\s+\u043a\u043e\u0448\u0435\u043b\w*|"
        r"\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\w+\s+(?:\u0441\u0443\u0431)?\u0430\u0433\u0435\u043d\u0442\w*|"
        r"\u0437\u0430\u043f\u0443\u0441\u043a\u0430\w*\s+(?:\u0441\u0443\u0431)?\u0430\u0433\u0435\u043d\u0442\w*)\b|"
        r"(?:\u05ea\u05e2\u05e9\u05d4|\u05ea\u05d1\u05e0\u05d4|\u05ea\u05db\u05d9\u05df)[^\n.!?]{0,40}\u05de\u05d5\u05db\u05df\s+\u05dc\u05e4\u05e8\u05d5\u05d3\u05e7\u05e9\u05df)",
        re.IGNORECASE,
    ),
    "cognitive_psychology": re.compile(
        r"(?:\b(?:cognitive\s+(?:load|psychology|science|scaffolding)|human\s+psychology|ux\s+psychology|"
        r"conversion\s+psychology|form\s+psychology|learning\s+science|active\s+recall|spaced\s+repetition|"
        r"flashcards?|leitner|feynman|interleav\w+|pedagog\w*|memoriz\w+\s+(?:the\s+)?material|"
        r"answer\s+spoilers?|pre[- ]reveal\s+spoilers?|before\s+reveal|leak\w*\s+(?:the\s+)?(?:target\s+)?answer|"
        r"1[- ]click\s+completion|passive\s+completion|progressive\s+disclosure|quiz\s+(?:stems?|prompts?|cards?)|"
        r"interactive\s+(?:course|textbook|quiz|flashcards?|onboarding)|"
        r"user\s+behavio(?:u)?r|interaction\s+ergonomics|fitts'?s?\s+law|comfortable\s+to\s+use)\b|"
        r"\b(?:\u043a\u043e\u0433\u043d\u0438\u0442\u0438\u0432\w*|\u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\w*|"
        r"\u043f\u043e\u0432\u0435\u0434\u0435\u043d\u0438\w*\s+\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\w*|"
        r"\u043a\u043e\u043c\u0444\u043e\u0440\u0442\w+\s+\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u044c\u0441\u044f|"
        r"\u0443\u0434\u043e\u0431\w+\s+\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u044c\u0441\u044f|"
        r"\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u044c\u0441\u044f\s+\u043b\u044e\u0434\u0438|\u044d\u0440\u0433\u043e\u043d\u043e\u043c\u0438\u043a\w*|"
        r"\u043f\u0435\u0434\u0430\u0433\u043e\u0433\w*|\u0438\u043d\u0442\u0435\u0440\u0432\u0430\u043b\u044c\u043d\w+\s+\u043f\u043e\u0432\u0442\u043e\u0440\w*|"
        r"\u0430\u043a\u0442\u0438\u0432\u043d\w+\s+\u043f\u0440\u0438\u043f\u043e\u043c\u0438\u043d\u0430\u043d\w*|"
        r"\u0444\u043b[\u0435\u044d]\u0448[-\s]?\u043a\u0430\u0440\u0442\u043e\u0447\w*|"
        r"\u0437\u0430\u043f\u043e\u043c\u043d\u0438\w+\s+\u043c\u0430\u0442\u0435\u0440\u0438\u0430\u043b|"
        r"\u0443\u0441\u0432\u043e\u0438\w+\s+\u043c\u0430\u0442\u0435\u0440\u0438\u0430\u043b|"
        r"\u0432\u0443\u043d\u0434\u0435\u0440\u043a\u0438\u043d\u0434\w*|\u0441\u0430\u0439\u0442[-\s]+\u0443\u0447\u0435\u0431\u043d\u0438\u043a|"
        r"\u0441\u043f\u043e\u0439\u043b\u0435\u0440\w*\s+\u043e\u0442\u0432\u0435\u0442\w*)\b|"
        r"(?:\u05e4\u05e1\u05d9\u05db\u05d5\u05dc\u05d5\u05d2\u05d9\w*|\u05e7\u05d5\u05d2\u05e0\u05d9\u05d8\u05d9\u05d1\u05d9\w*|\u05e9\u05d9\u05e0\u05d5\u05df))",
        re.IGNORECASE,
    ),
    "vendor_wire_state": re.compile(
        r"(?:\b(?:payer[- ]borne|merchant[- ]borne|fee[- ]bearer\w*|fee[- ]drift|"
        r"network\s+fee\w*|processing\s+fee\w*|pass[- ]through\s+fee\w*|"
        r"underpay\w*|overpay\w*|partial\s+(?:under)?payment\w*|"
        r"paid_total|net_settled|invoice_gross|required_gross|"
        r"self[- ]mocked\s+(?:webhook|vendor|payload)\w*|"
        r"(?:payment|billing|checkout|settlement|payout)\s+(?:webhook|callback|rail)\w*|"
        r"webhook\s+(?:payload|schema|signature|hmac|raw[- ]?body|settlement|fee|carve[- ]?out|csrf|trailing[- ]?slash)\w*)\b|"
        r"\b(?:total|paid_total)\s*[<>]\s*(?:invoice_|required_)?gross\b|"
        r"\bnet(?:_settled)?\s*<\s*(?:invoice_)?gross\b|"
        r"\b(?:\u0432\u0435\u0431\u0445\u0443\u043a\w*|\u043d\u0435\u0434\u043e\u043f\u043b\u0430\u0442\w*|\u043f\u0435\u0440\u0435\u043f\u043b\u0430\u0442\w*|"
        r"\u043a\u043e\u043c\u0438\u0441\u0441\u0438\w+\s+(?:\u0441\u0435\u0442\u0438|\u043f\u0440\u043e\u0432\u0430\u0439\u0434\u0435\u0440\w*|\u0448\u043b\u044e\u0437\w*|\u043f\u043b\u0430\u0442\u0435\u043b\u044c\u0449\u0438\u043a\w*|\u043c\u0435\u0440\u0447\u0430\u043d\u0442\w*)|"
        r"\u043f\u043b\u0430\u0442[\u0435\u0451]\u0436\u043d\w+\s+(?:\u0448\u043b\u044e\u0437\w*|\u0432\u0435\u0431\u0445\u0443\u043a\w*|\u043a\u043e\u043b\u043b?\u0431[\u044d\u0435]\u043a\w*|\u043f\u0440\u043e\u0432\u0430\u0439\u0434\u0435\u0440\w*|\u0440\u0435\u043b\u044c\u0441\w*))\b)",
        re.IGNORECASE,
    ),
    "search_filter_ssot": re.compile(
        r"(?:\b(?:typeahead|autocomplete|searchbox|"
        r"search\s+(?:bar|box|input|field|page|results?|dropdown|popover|panel|modal|overlay|filters?|facets?|empty\s+state)|"
        r"filter\s+(?:bar|strip|pills?|chips?|facets?)|facet\s+(?:bar|strip|pills?|chips?|filters?)|"
        r"nothing\s+matches|public\s+discovery|entity\s+discoverability)\b|"
        r"(?:^|[\s\"'`(])/search(?:/|\?|\b)|\?q=[A-Za-z0-9_%-]|"
        r"\b(?:\u0430\u0432\u0442\u043e\u0434\u043e\u043f\u043e\u043b\u043d\u0435\u043d\w*|"
        r"\u043f\u043e\u0438\u0441\u043a\s+(?:\u043f\u043e\s+\u0441\u0430\u0439\u0442\u0443|\u043d\u0430\s+\u0441\u0430\u0439\u0442\u0435|\u043d\u0435\u0442?\s+\u043d\u0430\u0445\u043e\u0434\u0438\u0442|\u043d\u0435\s+\u0438\u0449\u0435\u0442|\u043f\u0440\u043e\u0444\u0438\u043b\w*|\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\w*)|"
        r"(?:\u0441\u0442\u0440\u043e\u043a\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*|\u043f\u043e\u043b[\u0435\u044f]|\u043f\u0430\u043d\u0435\u043b\w*|\u043f\u043e\u043f\u043e\u0432\u0435\u0440\w*|\u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442\w*|\u0444\u0438\u043b\u044c\u0442\u0440\w*)\s+\u043f\u043e\u0438\u0441\u043a\u0430|"
        r"\u043f\u043e\u0438\u0441\u043a\u043e\u0432\w+\s+(?:\u0441\u0442\u0440\u043e\u043a\w*|\u0432\u044b\u0434\u0430\u0447\w*|\u043f\u043e\u043f\u043e\u0432\u0435\u0440\w*|\u0444\u0438\u043b\u044c\u0442\u0440\w*|\u043f\u043e\u0434\u0441\u043a\u0430\u0437\u043a\w*)|"
        r"\u043d\u0438\u0447\u0435\u0433\u043e\s+\u043d\u0435\s+\u043d\u0430\u0439\u0434\u0435\u043d\u043e)\b)",
        re.IGNORECASE,
    ),
}

# Cross-encoder style pairwise concept interaction boosts: (concept_a, concept_b, target_card_id, boost)
CROSS_CONCEPT_INTERACTIONS: tuple[tuple[str, str, str, float], ...] = (
    ("scraping_crawl", "rate_limit_ban", "pool-scheduling-antiban", 0.55),
    ("scraping_crawl", "proxy_pool", "pool-scheduling-antiban", 0.50),
    ("rate_limit_ban", "queue_cooldown", "pool-scheduling-antiban", 0.50),
    ("bottleneck_challenge", "proxy_pool", "bottleneck-immediate-wire", 0.55),
    ("bottleneck_challenge", "proxy_pool", "pool-scheduling-antiban", 0.45),
    ("guard_lockout", "cert_expiry_crl", "verifier-3state-hysteresis", 0.55),
    ("guard_lockout", "causal_bug", "verifier-3state-hysteresis", 0.40),
    ("dashboard_ia", "topology_clarity", "ui-dashboard-ia", 0.50),
    ("dashboard_ia", "ui_viewport_hig", "ui-preserve-proportions-qa", 0.35),
    ("web_form_combobox", "browser_live_tabs", "web-form-combobox-phone", 0.45),
    ("recurring_bug", "causal_bug", "recurring-failure-ssot", 0.55),
    ("autonomous_orchestration", "architecture", "autonomous-orchestration", 0.45),
    ("autonomous_orchestration", "defensive_appsec", "autonomous-orchestration", 0.45),
    ("autonomous_orchestration", "ui_viewport_hig", "autonomous-orchestration", 0.40),
    ("autonomous_orchestration", "dashboard_ia", "autonomous-orchestration", 0.40),
    ("autonomous_orchestration", "cognitive_psychology", "autonomous-orchestration", 0.48),
    ("cognitive_psychology", "ui_viewport_hig", "cognitive-product-psychology", 0.45),
    ("cognitive_psychology", "autonomous_orchestration", "cognitive-product-psychology", 0.40),
    ("media_parity", "causal_bug", "ui-preserve-proportions-qa", 0.35),
    ("media_parity", "ui_viewport_hig", "ui-preserve-proportions-qa", 0.40),
    ("vendor_wire_state", "prod_sink_signoff", "end-to-end-sink-signoff", 0.55),
    ("vendor_wire_state", "release_readiness", "release-readiness-audit", 0.52),
    ("vendor_wire_state", "defensive_appsec", "release-readiness-audit", 0.45),
    ("vendor_wire_state", "architecture", "architecture-simulation", 0.50),
    ("vendor_wire_state", "concurrency_locks", "architecture-simulation", 0.50),
    ("vendor_wire_state", "causal_bug", "architecture-simulation", 0.45),
    ("search_filter_ssot", "causal_bug", "cognitive-product-psychology", 0.52),
    ("search_filter_ssot", "dashboard_ia", "cognitive-product-psychology", 0.48),
    ("search_filter_ssot", "cognitive_psychology", "cognitive-product-psychology", 0.48),
    ("search_filter_ssot", "ui_viewport_hig", "ui-preserve-proportions-qa", 0.52),
    ("search_filter_ssot", "release_readiness", "release-readiness-audit", 0.52),
)
