"""
Universal human-to-human message draft verifier:
1. Never imposes one user's personal number or punctuation quirks onto other users.
2. Enforces the AI-vs-Human Social Register Filter (blocks profanity, ALL-CAPS shouting,
   and multi-exclamation aggression leaked from AI-directed prompts into human drafts).
3. Blocks universal LLM formatting tells (long/en/double dashes, gratuitous ' - ' clause
   dashes, '(1)...(2)' inline numbering, '~X (~Y/day)' stat formulas, markdown code
   backticks inside ready-to-send chat blocks, semicolons, and PR filler cliches).
"""
from __future__ import annotations

import re
from typing import Any

from models import EM_DASH_CHAR

FENCED_TEXT_BLOCK_RE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\n([\s\S]*?)```")
INLINE_BACKTICK_RE = re.compile(r"`[^`\n]{1,60}`")

DRAFT_INTRO_LINE_RE = re.compile(
    r"(?:"
    r"(?:\u0432\u043e\u0442\s+)?(?:\u0433\u043e\u0442\u043e\u0432\u044b\u0439|\u043a\u043e\u0440\u043e\u0442\u043a\u0438\u0439|\u0436\u0438\u0432\u043e\u0439|\u0432\u0430\u0440\u0438\u0430\u043d\u0442)?\s*"
    r"(?:\u043e\u0442\u0432\u0435\u0442\u0430?|\u0441\u043e\u043e\u0431\u0449\u0435\u043d\u0438[\u0435\u044f]|\u0442\u0435\u043a\u0441\u0442)\s+"
    r"(?:\u0434\u043b\u044f|\u0435\u043c\u0443|\u0435\u0439|\u0438\u043c|\u043a\u043e\u043b\u043b\u0435\u0433\w*|\u0440\u0435\u043a\u0440\u0443\u0442\u0435\u0440\w*|\u043a\u043b\u0438\u0435\u043d\u0442\w*)\b|"
    r"(?:\u043c\u043e\u0436\u0435\u0448\u044c|\u043c\u043e\u0436\u043d\u043e)\s+(?:\u043e\u0442\u0432\u0435\u0442\u0438\u0442\u044c|\u043d\u0430\u043f\u0438\u0441\u0430\u0442\u044c|\u0441\u043a\u0438\u043d\u0443\u0442\u044c|\u043e\u0442\u043f\u0440\u0430\u0432\u0438\u0442\u044c|\u0441\u043f\u0440\u043e\u0441\u0438\u0442\u044c)[^\n:]{0,45}:|"
    r"\b(?:here(?:'s|\s+is)\s+(?:a\s+|the\s+)?(?:quick\s+|short\s+|draft\s+|ready\s+|casual\s+)?(?:reply|response|message|text)\s+(?:for|to|you\s+can\s+send)|"
    r"you\s+can\s+(?:reply|message|text|send(?:\s+(?:him|her|them))?)[^\n:]{0,35}:)"
    r")",
    re.IGNORECASE,
)

COLON_QUOTED_DRAFT_RE = re.compile(
    r":\s*\n?\s*(?:\"([^\"]{20,900})\"|\u201c([^\u201d]{20,900})\u201d|\u00ab([^\u00bb]{20,900})\u00bb)"
)

NO_DRAFT_NEEDED_RE = re.compile(
    r"(?:\b(?:no\s+need\s+to\s+(?:ask|reply|message|write)|nothing\s+to\s+ask)\b|"
    r"(?:\u0441\u043f\u0440\u0430\u0448\u0438\u0432\u0430\u0442\u044c|\u043f\u0438\u0441\u0430\u0442\u044c|\u043e\u0442\u0432\u0435\u0447\u0430\u0442\u044c)"
    r"[^\n.!?]{0,35}\b\u043d\u0435\s+(?:\u043d\u0443\u0436\u043d\u043e|\u043d\u0430\u0434\u043e|\u0442\u0440\u0435\u0431\u0443\u0435\u0442\u0441\u044f)\b|"
    r"\b\u043d\u0438\u0447\u0435\u0433\u043e\s+(?:[^\n.!?]{0,25}\s+)?(?:\u0441\u043f\u0440\u0430\u0448\u0438\u0432\u0430\u0442\u044c|\u043f\u0438\u0441\u0430\u0442\u044c)\s+\u043d\u0435\s+(?:\u043d\u0443\u0436\u043d\u043e|\u043d\u0430\u0434\u043e)\b)",
    re.IGNORECASE,
)

USER_PROFANITY_OPT_IN_RE = re.compile(
    r"(?:\b(?:with\s+profanity|swear\s+at|curse\s+at)\b|\b\u0441\s+\u043c\u0430\u0442\u043e\u043c\b|\b\u043c\u0430\u0442\u043e\u043c\b)",
    re.IGNORECASE,
)
USER_CAPS_OPT_IN_RE = re.compile(
    r"(?:\b(?:in\s+all\s+caps|uppercase)\b|\b\u043a\u0430\u043f\u0441\u043e\u043c\b|\b\u0432\s+\u043a\u0430\u043f\u0441\u0435\b)",
    re.IGNORECASE,
)

PROFANITY_TELL_RE = re.compile(
    r"\b(?:fuck\w*|motherfuck\w*|bullshit|shit(?:ty|s)?|bitch\w*|asshole\w*|wtf|stfu|"
    r"\u0431\u043b\u044f(?:\u0434\w*|\u0442\w*|\b)|\u0445\u0443[\u0439\u044f\u0435\u0451]\w*|"
    r"\u043d\u0430\u0445\u0443\w*|\u0434\u043e\u0445\u0443\w*|\u043d\u0438\u0445\u0443\w*|\u043f\u043e\u0445\u0443\w*|"
    r"\u043f\u0438\u0437\u0434\w*|\u0435\u0431\u0430[\u0442\u043b\u043d]\w*|\u0437\u0430\u0435\u0431\w*|"
    r"\u043e\u0445\u0443\u0435\w*|\u0430\u0445\u0443\u0435\w*|\u0441\u0443\u043a\u0430)\b",
    re.IGNORECASE,
)

MULTI_BANG_TELL_RE = re.compile(r"!{2,}|\?!|!\?")
UPPER_WORD_RE = re.compile(r"\b(?:[A-Z]{3,}|[\u0410-\u042f\u0401]{4,})\b")

ALLOWED_UPPER_ACRONYMS = frozenset(
    {
        "API", "APIS", "SDK", "CLI", "GUI", "URL", "URLS", "URI", "HTTP", "HTTPS", "REST", "GRPC",
        "GRAPHQL", "JSON", "JSONL", "YAML", "TOML", "HTML", "CSS", "SCSS", "DOM", "SVG", "PNG",
        "JPG", "JPEG", "WEBP", "HEIC", "HEIF", "AVIF", "GIF", "PDF", "CSV", "TSV", "DOCX", "XLSX",
        "ZIP", "TAR", "SQL", "NOSQL", "ORM", "DDL", "RLS", "JWT", "JWK", "JWKS", "OIDC", "OAUTH",
        "SAML", "RBAC", "ABAC", "HMAC", "SHA", "RSA", "AES", "TLS", "MTLS", "SSL", "SSH", "SFTP",
        "TCP", "UDP", "DNS", "DHCP", "BGP", "VPN", "VPC", "NAT", "CIDR", "CORS", "CSRF", "SSRF",
        "IDOR", "XSS", "SQLI", "RCE", "XXE", "CVE", "CWE", "GHSA", "OWASP", "CRL", "OCSP", "PKI",
        "TPM", "TEE", "VMOS", "STF", "ADB", "APK", "IPA", "IOS", "MACOS", "LINUX", "POSIX", "UTF",
        "ASCII", "UUID", "ULID", "CRUD", "FIFO", "LIFO", "LRU", "TTL", "QPS", "RPS", "TPS", "SLA",
        "SLO", "SLI", "KPI", "ETA", "EOD", "ASAP", "FYI", "IMO", "IMHO", "TBH", "LGTM", "TLDR",
        "WIP", "TBD", "TBA", "FAQ", "README", "TODO", "FIXME", "NOTE", "AWS", "GCP", "EC2", "ECS",
        "EKS", "RDS", "IAM", "CDN", "WAF", "VPS", "CPU", "GPU", "NPU", "RAM", "VRAM", "DRAM",
        "SSD", "NVME", "HDD", "RAID", "BIOS", "UEFI", "SIMD", "CUDA", "VLLM", "LLM", "LLMS",
        "NLP", "OCR", "RAG", "BM25", "ONNX", "GGUF", "LORA", "QLORA", "RLHF", "DPO", "SFT",
        "DOCKER", "NGINX", "REDIS", "MONGO", "KAFKA", "CELERY", "PYTEST", "FLAKE8", "MYPY",
        "ESLINT", "VITE", "NEXT", "NUXT", "REACT", "DJANGO", "FLASK", "NODE", "NPM", "PNPM",
        "YARN", "PIP", "CARGO", "CMAKE", "MAKE", "BASH", "ZSH", "GIT", "UTC", "GMT", "EST", "EDT",
        "CST", "CDT", "MST", "MDT", "PST", "PDT", "CET", "CEST", "IST", "IDT", "JST", "USD",
        "EUR", "GBP", "ILS", "NIS", "RUB", "BTC", "ETH", "VAT", "SAAS", "PAAS", "IAAS", "GDPR",
        "HIPAA", "PCI", "ISO", "CEO", "CTO", "CFO", "COO", "CISO", "OSINT", "IPTV", "HORUS",
        "EVA", "SBGS", "PWA", "SPA", "SSR", "CSR", "SEO", "RTL", "LTR", "ARIA", "WCAG", "HIG",
        "RETINA", "SOCKS", "SNI", "ALPN", "QUIC", "ICMP", "ARP", "VLAN", "XRAY", "VMESS", "VLESS",
        "TROJAN", "POST", "GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRUE", "FALSE",
        "NULL", "NONE", "SELECT", "FROM", "WHERE", "LIMIT", "JOIN", "INSERT", "UPDATE", "OKAY",
        "\u0413\u041e\u0421\u0422", "\u0421\u041d\u0418\u041b\u0421", "\u0413\u0418\u0411\u0414\u0414",
        "\u041e\u0421\u0410\u0413\u041e", "\u041a\u0410\u0421\u041a\u041e", "\u041d\u0414\u0424\u041b",
        "\u0415\u0413\u0420\u041d",
    }
)

LONG_OR_DOUBLE_DASH_RE = re.compile(rf"{EM_DASH_CHAR}|\u2013|[ \t]--[ \t]")
CLAUSE_HYPHEN_DASH_RE = re.compile(r"(?<=\S)[ \t]+-[ \t]+(?=[A-Za-z\u0400-\u04FF\u0590-\u05FF])")
INLINE_ENUM_TELL_RE = re.compile(r"\(1\)[\s\S]{2,500}\(2\)|(?:^|\s)1\)\s+\S[\s\S]{2,500}\s2\)\s+\S")
TILDE_PAREN_STAT_TELL_RE = re.compile(
    r"~\s*\d+[^\n()]{0,30}\(\s*~\s*\d+|\(\s*~\s*\d+\s*(?:-\s*\d+\s*)?[A-Za-z\u0410-\u044f]+(?:/[A-Za-z\u0410-\u044f]+)+\s*\)"
)
AI_BROCHURE_OR_SEMICOLON_RE = re.compile(
    r";\s+[A-Za-z\u0410-\u044f]|"
    r"\b(?:stability\s+is\s+solid|zero\s+backlog|"
    r"i\s+hope\s+this\s+(?:message\s+|email\s+)?finds\s+you\s+well|"
    r"please\s+let\s+me\s+know\s+if\s+you\s+need\s+any\s+further|"
    r"don'?t\s+hesitate\s+to\s+reach\s+out|feel\s+free\s+to\s+reach\s+out)\b",
    re.IGNORECASE,
)


class HumanVoicePolicy:
    """Verifies ready-to-send human message drafts against AI-register leaks and LLM tells."""

    @classmethod
    def verify_human_message_drafts(cls, last_text: str, raw_user_input: str) -> str | None:
        from root_cause_policy import FORMAL_DOC_OPT_IN_RE, RootCausePolicy

        if not last_text or FORMAL_DOC_OPT_IN_RE.search(raw_user_input or ""):
            return None

        explicit_prompt = RootCausePolicy.is_human_message_draft_prompt(raw_user_input)
        has_draft_intro = bool(DRAFT_INTRO_LINE_RE.search(last_text))
        if not (explicit_prompt or has_draft_intro):
            return None

        for block_text, is_quoted_block in cls._extract_draft_blocks(last_text, explicit_prompt=explicit_prompt):
            tell = cls._find_ai_voice_tell(block_text, raw_user_input or "", is_quoted_block=is_quoted_block)
            if tell:
                return (
                    f"SENIOR-STANDARDS HUMAN VOICE GATE: Your drafted message to a human contains an AI or "
                    f"register tell ({tell}). Rewrite it as the user themselves would naturally type it: "
                    "calibrate to the user's own outgoing messages in screenshots first, or their calm chat "
                    "manner filtered for human register (strip AI-directed profanity, ALL-CAPS emphasis, and "
                    "aggressive '!'; remove U+2014 long dashes, gratuitous ' - ' clause dashes, '(1)/(2)', "
                    "'~X (~Y/day)', semicolons, code backticks, and corporate filler)."
                )
        return None

    @classmethod
    def _extract_draft_blocks(cls, text: str, *, explicit_prompt: bool) -> list[tuple[str, bool]]:
        blocks: list[tuple[str, bool]] = []
        quote_buf: list[str] = []
        for line in text.splitlines():
            stripped = line.lstrip()
            if stripped.startswith(">"):
                inner = stripped[1:].lstrip()
                if inner.startswith("[!") and inner.endswith("]"):
                    continue
                quote_buf.append(inner)
            elif quote_buf:
                joined = "\n".join(quote_buf).strip()
                if len(joined) >= 20:
                    blocks.append((joined, True))
                quote_buf.clear()
        if quote_buf:
            joined = "\n".join(quote_buf).strip()
            if len(joined) >= 20:
                blocks.append((joined, True))

        for match in FENCED_TEXT_BLOCK_RE.finditer(text):
            lang = (match.group(1) or "").strip().lower()
            body = (match.group(2) or "").strip()
            if lang in ("", "text", "txt", "md", "markdown") and len(body) >= 20:
                blocks.append((body, True))

        if not blocks and DRAFT_INTRO_LINE_RE.search(text):
            for qm in COLON_QUOTED_DRAFT_RE.finditer(text):
                q_body = (qm.group(1) or qm.group(2) or qm.group(3) or "").strip()
                if len(q_body) >= 20:
                    blocks.append((q_body, True))

        if not blocks and explicit_prompt and len(text) <= 1200:
            if (
                "file:///" not in text
                and len(INLINE_BACKTICK_RE.findall(text)) < 2
                and not NO_DRAFT_NEEDED_RE.search(text)
            ):
                blocks.append((text, False))
        return blocks

    @classmethod
    def _find_shouting_caps(cls, draft: str) -> str | None:
        cleaned = INLINE_BACKTICK_RE.sub(" ", draft)
        cleaned = re.sub(r"https?://\S+", " ", cleaned)
        bad_single: list[str] = []
        for m in UPPER_WORD_RE.finditer(cleaned):
            word = m.group(0)
            if word in ALLOWED_UPPER_ACRONYMS:
                continue
            if re.search(r"[\u0410-\u042f\u0401]", word) or len(word) >= 5:
                bad_single.append(word)
        if bad_single:
            return bad_single[0]

        consec = re.search(r"\b([A-Z]{3,})\s+([A-Z]{3,})\b", cleaned)
        if consec:
            w1, w2 = consec.group(1), consec.group(2)
            if w1 not in ALLOWED_UPPER_ACRONYMS and w2 not in ALLOWED_UPPER_ACRONYMS:
                return f"{w1} {w2}"
        return None

    @classmethod
    def _find_ai_voice_tell(cls, draft: str, raw_user_input: str, *, is_quoted_block: bool) -> str | None:
        if not USER_PROFANITY_OPT_IN_RE.search(raw_user_input) and PROFANITY_TELL_RE.search(draft):
            return "profanity leaked from AI-chat register into a human message"

        if not USER_CAPS_OPT_IN_RE.search(raw_user_input):
            if MULTI_BANG_TELL_RE.search(draft):
                return "aggressive multi-exclamation punctuation ('!!' / '?!')"
            shout = cls._find_shouting_caps(draft)
            if shout:
                return f"ALL-CAPS shouting ('{shout}') that reads as aggression to a human"

        if LONG_OR_DOUBLE_DASH_RE.search(draft):
            return "long em/en-dash or '--' dash"

        non_bullet_lines = [re.sub(r"^\s*-\s+", "", ln) for ln in draft.splitlines()]
        clause_dashes = CLAUSE_HYPHEN_DASH_RE.findall("\n".join(non_bullet_lines))
        min_bad_dashes = 1 if is_quoted_block else 2
        if len(clause_dashes) >= min_bad_dashes and " - " not in raw_user_input:
            return "gratuitous clause dash (' - ') instead of a comma, period, or line break"

        if INLINE_ENUM_TELL_RE.search(draft):
            return "inline '(1) ... (2)' numbering inside prose"
        if TILDE_PAREN_STAT_TELL_RE.search(draft):
            return "tilde-parenthetical stat formula '~X (~Y/day)'"
        if is_quoted_block and INLINE_BACKTICK_RE.search(draft):
            return "markdown inline code backticks inside a chat message"
        if AI_BROCHURE_OR_SEMICOLON_RE.search(draft):
            return "semicolon clause join or AI corporate phrase ('Stability is solid' / 'zero backlog')"
        return None
