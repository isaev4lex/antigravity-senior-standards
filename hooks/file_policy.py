"""PreToolUse policy for file authoring (write_file and edit_file)."""
from __future__ import annotations

import ast
import os
import re
import textwrap

from models import EM_DASH_CHAR, GateVerdict

MAX_NEW_SOURCE_FILE_LINES = 650
MAX_MONOLITH_WIRING_NET_LINES = 5
MIN_LINES_FOR_COMMENT_DENSITY = 25
MAX_INLINE_COMMENT_RATIO = 0.22
MAX_CONTIGUOUS_COMMENT_LINES = 8
MAX_DOCSTRING_NON_EMPTY_LINES = 14
MAX_CONCISE_README_LINES = 220

BOX_DRAWING_DIVIDER_RE = re.compile(r"[\u2500-\u257f]{3,}")
ASCII_BANNER_DIVIDER_RE = re.compile(r"^\s*(?:#|//|/\*|\*)\s*(?:[=\-*~]{16,})\s*(?:\*/)?\s*$")
STEP_NARRATION_COMMENT_RE = re.compile(
    r"^\s*(?:#|//)\s*(?:step|stage)\s+([1-9]\d?)\s*[:.)\-]",
    re.IGNORECASE | re.MULTILINE,
)
README_EMOJI_HEADING_RE = re.compile(
    r"^\s*#{1,4}\s+[\U0001F300-\U0001FAFF\u2600-\u27BF]",
    re.MULTILINE,
)
AI_BROCHURE_CLICHE_RE = re.compile(
    r"\b(?:seamlessly|enterprise[- ]grade|cutting[- ]edge|battle[- ]tested|"
    r"comprehensive\s+solution|robust\s+and\s+scalable|elevate\s+your|"
    r"unleash\s+the\s+power|delve\s+into|state[- ]of[- ]the[- ]art\s+solution|effortlessly)\b",
    re.IGNORECASE,
)
FULL_DOCS_OPT_IN_TOKENS = (
    "detailed readme",
    "comprehensive readme",
    "full documentation",
    "full docs",
    "documentation guide",
    "specification",
    "wiki",
    "\u043f\u043e\u0434\u0440\u043e\u0431\u043d\u044b\u0439 readme",
    "\u043f\u043e\u0434\u0440\u043e\u0431\u043d\u0443\u044e \u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u0430\u0446\u0438\u044e",
    "\u043f\u043e\u043b\u043d\u0443\u044e \u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u0430\u0446\u0438\u044e",
)
LICENSE_HEADER_MARKER_RE = re.compile(r"\b(?:copyright|spdx-license-identifier|apache|mit license)\b", re.IGNORECASE)

NATIVE_SELECT_RE = re.compile(r"<\s*select(?:\s|>|/)", re.IGNORECASE)
RAW_LIST_TEXTAREA_RE = re.compile(
    r"<\s*textarea\b[^>]*(?:"
    r"\b(?:id|name)\s*=\s*[\"'][^\"']*(?:targets?|hosts?|domains?|cidrs?|ips?|ip_list|allowlist|whitelist|urls?|emails?)[^\"']*[\"']|"
    r"\bplaceholder\s*=\s*[\"'][^\"']*(?:one\s+per\s+line|per\s+line|newline|each\s+line)[^\"']*[\"']"
    r")[^>]*>",
    re.IGNORECASE,
)
ENUM_PREFIX_UI_LEAK_RE = re.compile(
    r"(?:>\s*|[`'\"])(?:[a-z]\s+-\s+[A-Z][A-Za-z]+(?:\s+[A-Za-z]+){0,2}\s*\(\d+\))"
)
WRAPPED_PILL_TRACK_CSS_RE = re.compile(
    r"\.(?:seg|segmented|segmented-control|page-nav|filter-tabs)\s*\{[^}]*\bflex-wrap\s*:\s*wrap\b",
    re.IGNORECASE,
)
TINY_BUTTON_CSS_RE = re.compile(
    r"\.[A-Za-z0-9_-]*(?:btn|rm|close|delete|remove|action)[A-Za-z0-9_-]*\s*\{[^}]*"
    r"\bwidth\s*:\s*2[0-8]px\s*;[^}]*\bheight\s*:\s*2[0-8]px\b",
    re.IGNORECASE,
)
NARROW_FILE_ACCEPT_RE = re.compile(r"<input\b[^>]*\baccept\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
NARROW_MEDIA_WHITELIST_RE = re.compile(
    r"\b(?:ALLOWED|SUPPORTED|ACCEPTED|VALID)_[A-Z0-9_]*(?:EXT|IMAGE|PHOTO|MEDIA|ATTACH|UPLOAD)[A-Z0-9_]*"
    r"\s*=\s*(?:new\s+Set\s*\(\s*|frozenset\s*\(\s*)?[\[\(\{]([\s\S]{8,600}?)[\]\)\}]"
)
MULTILINE_TEMPLATE_COMMENT_RE = re.compile(r"\{#[^\n#]*\n[\s\S]*?#\}")
CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")

HASH_COMMENT_CYRILLIC_RE = re.compile(r"(?:^|\s)#[^\n]*[\u0400-\u04FF]", re.MULTILINE)
SLASH_COMMENT_CYRILLIC_RE = re.compile(r"//[^\n]*[\u0400-\u04FF]")
BLOCK_COMMENT_CYRILLIC_RE = re.compile(r"/\*[\s\S]*?[\u0400-\u04FF][\s\S]*?\*/")
HTML_COMMENT_CYRILLIC_RE = re.compile(r"<!--[\s\S]*?[\u0400-\u04FF][\s\S]*?-->")
IDENTIFIER_CYRILLIC_RE = re.compile(
    r"\b(?:def|class|function|const|let|var|interface|type)\s+[A-Za-z0-9_]*[\u0400-\u04FF]"
)
PY_DOCSTRING_FALLBACK_CYRILLIC_RE = re.compile(
    r"(?:^\s*|(?:def|class)\s+[^\n:]+:\s*\n[ \t]*)"
    r"(?:\"\"\"[\s\S]*?[\u0400-\u04FF][\s\S]*?\"\"\"|'''[\s\S]*?[\u0400-\u04FF][\s\S]*?''')",
    re.MULTILINE,
)
PURE_NARRATING_COMMENT_RE = re.compile(
    r"^\s*(?:"
    r"#(?!!|\s*(?:type:|noqa\b|pragma:|pylint:|fmt:|ruff:|-\*-|coding[:=]))|"
    r"//(?!/|\s*(?:@ts-expect-error|@ts-ignore|eslint-disable|prettier-ignore))"
    r")"
)

CLIENT_SECRET_RE = re.compile(
    r"(?:"
    r"\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bAIza[0-9A-Za-z_-]{35}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|"
    r"\bxox[baprs]-[0-9A-Za-z-]{24,}\b"
    r")"
)

UI_MARKUP_EXTENSIONS = frozenset({".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte"})
TEMPLATE_EXTENSIONS = frozenset({".html", ".htm", ".jinja", ".jinja2", ".j2"})
CLIENT_EXTENSIONS = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".vue", ".svelte", ".css"}
)
HASH_COMMENT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml"})
C_STYLE_COMMENT_EXTENSIONS = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".java"}
)
MODULAR_SOURCE_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".css", ".scss",
        ".html", ".htm", ".vue", ".svelte", ".go", ".rs", ".cpp", ".java",
    }
)
COMMENT_HYGIENE_EXTENSIONS = MODULAR_SOURCE_EXTENSIONS | frozenset(
    {".yml", ".yaml", ".toml", ".sh", ".bash", ".zsh", ".sql", ".c", ".cc", ".h", ".cjs"}
)
COMMENT_HYGIENE_BASENAMES = frozenset({"dockerfile", "makefile", "containerfile"})
OS_AUTOSTART_PATH_SEGMENTS = (
    "/library/launchagents/",
    "/library/launchdaemons/",
    "/.config/autostart/",
    "/.config/systemd/user/",
    "/microsoft/windows/start menu/programs/startup/",
)
AUTOSTART_OPT_IN_TOKENS = (
    "launchagent",
    "launchdaemon",
    "autostart",
    "login item",
    "systemd",
    "\u0430\u0432\u0442\u043e\u0437\u0430\u043f\u0443\u0441\u043a",
    "\u0430\u0432\u0442\u043e\u0441\u0442\u0430\u0440\u0442",
)


class FileAuthoringPolicy:
    """Enforces universal code quality, modularity, UI, security, and hygiene laws on file writes."""

    @classmethod
    def evaluate(
        cls,
        path: str,
        authored_text: str,
        is_new_full_write: bool = False,
        last_user_input: str = "",
        existing_target: str = "",
        *,
        from_disk_audit: bool = False,
    ) -> GateVerdict:
        if not path or not authored_text:
            return GateVerdict(True)

        norm_path = os.path.abspath(os.path.expanduser(path))
        lower_path = norm_path.replace("\\", "/").lower()

        if any(seg in lower_path for seg in OS_AUTOSTART_PATH_SEGMENTS):
            user_lower = last_user_input.lower()
            if not any(tok in user_lower for tok in AUTOSTART_OPT_IN_TOKENS):
                return GateVerdict(
                    False,
                    "USER-MACHINE SAFETY GATE: Never create or edit OS autostart / Login Items / "
                    "LaunchAgents / Startup files unless the user explicitly requested autostart.",
                )

        from infra_security_policy import InfraSecurityPolicy

        infra_verdict = InfraSecurityPolicy.evaluate_file_write(norm_path, authored_text, last_user_input)
        if not infra_verdict.allowed:
            return infra_verdict

        if authored_text.count(EM_DASH_CHAR) > existing_target.count(EM_DASH_CHAR):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Literal em-dash character (U+2014) is strictly banned across "
                "all newly authored code, UI copy, docs, and messages. Use '-' or en-dash (U+2013) instead "
                "(or chr(0x2014) / \\u2014 escape when matching legacy data in code).",
            )

        _, ext = os.path.splitext(lower_path)
        base = os.path.basename(lower_path)

        if base == "readme.md" and not from_disk_audit:
            readme_issue = cls._evaluate_readme_hygiene(
                norm_path, authored_text, existing_target, is_new_full_write, last_user_input
            )
            if readme_issue:
                return GateVerdict(False, readme_issue)

        ui_verdict = cls._evaluate_ui_and_ux_gates(ext, base, authored_text)
        if ui_verdict is not None:
            return ui_verdict

        if not cls.is_test_file(base) and "heic-exempt" not in authored_text:
            parity_issue = cls._find_narrow_media_whitelist(ext, authored_text)
            if parity_issue:
                return GateVerdict(False, parity_issue)

        if ext in TEMPLATE_EXTENSIONS and MULTILINE_TEMPLATE_COMMENT_RE.search(authored_text):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Multi-line {# ... #} template comments are banned. Keep "
                "templates clean without comment clutter.",
            )

        if ext in CLIENT_EXTENSIONS and not cls.is_test_file(base):
            if CLIENT_SECRET_RE.search(authored_text):
                return GateVerdict(
                    False,
                    "BLOCKED BY SENIOR-STANDARDS: Hardcoded API key/secret detected in a client/frontend file. "
                    "Never expose API keys or tokens in client code.",
                )

        if cls._has_cyrillic_in_comments_or_identifiers(ext, authored_text):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Cyrillic characters are forbidden in code comments, "
                "docstrings, and identifiers across all projects. Write all code and comments strictly in English.",
            )

        is_hygiene_target = (
            ext in COMMENT_HYGIENE_EXTENSIONS or any(base.startswith(b) for b in COMMENT_HYGIENE_BASENAMES)
        )
        if is_hygiene_target and not cls.is_test_file(base):
            banner_issue = cls._find_comment_banner_tells(authored_text, existing_target)
            if banner_issue:
                return GateVerdict(False, banner_issue)
            wall_issue = cls._find_prose_comment_walls(ext, authored_text, existing_target)
            if wall_issue:
                return GateVerdict(False, wall_issue)
            density_hit = cls._exceeds_comment_density(authored_text)
            if density_hit is not None:
                comment_lines, non_empty = density_hit
                return GateVerdict(
                    False,
                    f"COMMENT HYGIENE GATE: Excessive inline comments ({comment_lines}/{non_empty} non-empty "
                    "lines). Write self-documenting code with clear naming and small cohesive functions; keep "
                    "comments strictly in English and ONLY where a non-obvious 'why' invariant requires it.",
                )

        if is_new_full_write and ext in MODULAR_SOURCE_EXTENSIONS and not cls._is_exempt_from_line_cap(lower_path, base):
            line_count = authored_text.count("\n") + 1
            if line_count > MAX_NEW_SOURCE_FILE_LINES:
                return GateVerdict(
                    False,
                    f"BLOCKED BY SENIOR-STANDARDS: File '{base}' has {line_count} lines (limit: "
                    f"{MAX_NEW_SOURCE_FILE_LINES} lines per module). Split responsibilities into clean, "
                    "single-purpose reusable files instead of creating an oversized god-file.",
                )

        return GateVerdict(True)

    @classmethod
    def _evaluate_ui_and_ux_gates(cls, ext: str, base: str, authored_text: str) -> GateVerdict | None:
        if ext in UI_MARKUP_EXTENSIONS and "native-select-allowed" not in authored_text:
            if NATIVE_SELECT_RE.search(authored_text):
                return GateVerdict(
                    False,
                    "BLOCKED BY SENIOR-STANDARDS: Native <select> elements are banned in UI (non-adaptive, "
                    "OS-locked, buggy). Build a custom-styled adaptive popover/listbox component with keyboard "
                    "navigation and viewport-edge positioning.",
                )

        if (ext in UI_MARKUP_EXTENSIONS or ext in {".js", ".ts", ".mjs"}) and not cls.is_test_file(base):
            if "raw-textarea-allowed" not in authored_text and RAW_LIST_TEXTAREA_RE.search(authored_text):
                return GateVerdict(
                    False,
                    "STRUCTURED LIST UX GATE: Never use a raw newline <textarea> for structured lists "
                    "(hosts, IPs, CIDRs, domains, URLs, emails, targets). Build an interactive structured list "
                    "with an '+ Add' input/button, live per-item validation, paste-splitting, and 'x' removal.",
                )
            if ENUM_PREFIX_UI_LEAK_RE.search(authored_text):
                return GateVerdict(
                    False,
                    "HUMAN COPY UX GATE: Never expose raw backend enum keys with count suffixes "
                    "(e.g. 'a - List (2)') in UI labels. Render clean human product labels "
                    "(e.g. 'Allowlist' with a separate '2 items' badge).",
                )

        if ext in {".css", ".scss"} and not cls.is_test_file(base):
            if WRAPPED_PILL_TRACK_CSS_RE.search(authored_text):
                return GateVerdict(
                    False,
                    "RESPONSIVE UX GATE: Never put 'flex-wrap: wrap' on a segmented pill track (.seg / "
                    ".page-nav / .filter-tabs) - it breaks pill tracks into ugly 2-row stacks on mobile. "
                    "Use 'flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none; max-width: 100%' instead.",
                )
            if TINY_BUTTON_CSS_RE.search(authored_text):
                return GateVerdict(
                    False,
                    "TOUCH TARGET UX GATE: Interactive action/remove/close buttons must be at least 32x32px "
                    "on desktop and 44x44px on coarse/mobile viewports (never 20-28px micro-targets).",
                )
        return None

    @classmethod
    def _has_cyrillic_in_comments_or_identifiers(cls, ext: str, text: str) -> bool:
        if not CYRILLIC_RE.search(text):
            return False
        if IDENTIFIER_CYRILLIC_RE.search(text):
            return True
        if ext in HASH_COMMENT_EXTENSIONS and HASH_COMMENT_CYRILLIC_RE.search(text):
            return True
        if ext == ".py" and cls._has_cyrillic_in_py_docstrings(text):
            return True
        if ext in C_STYLE_COMMENT_EXTENSIONS:
            if SLASH_COMMENT_CYRILLIC_RE.search(text) or BLOCK_COMMENT_CYRILLIC_RE.search(text):
                return True
        if ext in UI_MARKUP_EXTENSIONS and HTML_COMMENT_CYRILLIC_RE.search(text):
            return True
        return False

    @staticmethod
    def _has_cyrillic_in_py_docstrings(text: str) -> bool:
        for candidate in (text, textwrap.dedent(text)):
            try:
                tree = ast.parse(candidate)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    doc = ast.get_docstring(node, clean=False)
                    if doc and CYRILLIC_RE.search(doc):
                        return True
            return False
        return bool(PY_DOCSTRING_FALLBACK_CYRILLIC_RE.search(text))

    @staticmethod
    def _find_comment_banner_tells(authored_text: str, existing_target: str = "") -> str | None:
        if len(BOX_DRAWING_DIVIDER_RE.findall(authored_text)) > len(BOX_DRAWING_DIVIDER_RE.findall(existing_target)):
            return (
                "COMMENT HYGIENE GATE: Unicode box-drawing divider lines (U+2500..U+257F) are banned in "
                "source/config files. Organize code with clean modules and cohesive functions instead of ASCII banners."
            )
        new_banners = sum(1 for ln in authored_text.splitlines() if ASCII_BANNER_DIVIDER_RE.match(ln))
        old_banners = sum(1 for ln in existing_target.splitlines() if ASCII_BANNER_DIVIDER_RE.match(ln))
        if new_banners > old_banners:
            return (
                "COMMENT HYGIENE GATE: Decorative comment banner bars ('# ========', '// --------') are banned in "
                "source/config files. Use clean modular structure instead of banner dividers."
            )
        new_steps = set(STEP_NARRATION_COMMENT_RE.findall(authored_text))
        old_steps = set(STEP_NARRATION_COMMENT_RE.findall(existing_target))
        if len(new_steps) >= 3 and len(new_steps) > len(old_steps):
            return (
                "COMMENT HYGIENE GATE: Sequential '# Step 1 / Step 2 / Step 3' tutorial narration comments are an "
                "AI boilerplate tell. Remove step narration and express workflow stages via clearly named helpers."
            )
        return None

    @staticmethod
    def _evaluate_readme_hygiene(
        norm_path: str,
        authored_text: str,
        existing_target: str,
        is_new_full_write: bool,
        last_user_input: str,
    ) -> str | None:
        if len(README_EMOJI_HEADING_RE.findall(authored_text)) > len(README_EMOJI_HEADING_RE.findall(existing_target)):
            return (
                "HUMAN-GRADE README GATE: Decorative emoji section headings ('## <emoji> ...') are a classic "
                "AI brochure tell. Use plain, crisp section titles without decorative emojis."
            )
        new_cliches = {m.group(0).lower() for m in AI_BROCHURE_CLICHE_RE.finditer(authored_text)} - {
            m.group(0).lower() for m in AI_BROCHURE_CLICHE_RE.finditer(existing_target)
        }
        if len(new_cliches) >= 3:
            sample = ", ".join(sorted(new_cliches)[:4])
            return (
                f"HUMAN-GRADE README GATE: Promotional brochure buzzwords ({sample}) scream AI-generated copy. "
                "Replace marketing fluff with concrete technical facts, commands, and constraints."
            )
        if is_new_full_write:
            user_lower = last_user_input.lower()
            if not any(tok in user_lower for tok in FULL_DOCS_OPT_IN_TOKENS):
                prior_long = False
                if os.path.isfile(norm_path) and not os.path.islink(norm_path):
                    try:
                        with open(norm_path, "r", encoding="utf-8", errors="replace") as fh:
                            prior_long = (fh.read().count("\n") + 1) > MAX_CONCISE_README_LINES
                    except OSError:
                        prior_long = False
                line_count = authored_text.count("\n") + 1
                if not prior_long and line_count > MAX_CONCISE_README_LINES:
                    return (
                        f"HUMAN-GRADE README GATE: Newly authored README.md has {line_count} lines (limit: "
                        f"{MAX_CONCISE_README_LINES} lines unless detailed docs were explicitly requested). "
                        "Real senior engineers write tight, scannable READMEs: 1-2 sentence overview, "
                        "install/run commands, env vars, key layout, and gotchas - zero bloated brochures."
                    )
        return None

    @classmethod
    def _find_prose_comment_walls(cls, ext: str, text: str, existing_target: str = "") -> str | None:
        if existing_target:
            old_issue = cls._detect_comment_wall_or_long_doc(ext, existing_target)
            if old_issue:
                return None
        return cls._detect_comment_wall_or_long_doc(ext, text)

    @classmethod
    def _detect_comment_wall_or_long_doc(cls, ext: str, text: str) -> str | None:
        run_len = 0
        run_lines: list[str] = []
        in_block_comment = False
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            is_comment = False
            if in_block_comment:
                is_comment = True
                if "*/" in stripped:
                    in_block_comment = False
            elif stripped.startswith("/*") and ext in C_STYLE_COMMENT_EXTENSIONS:
                is_comment = True
                if "*/" not in stripped[2:]:
                    in_block_comment = True
            elif PURE_NARRATING_COMMENT_RE.match(line):
                is_comment = True

            if is_comment:
                run_len += 1
                run_lines.append(stripped)
                if run_len > MAX_CONTIGUOUS_COMMENT_LINES and not (
                    idx <= 25 and LICENSE_HEADER_MARKER_RE.search(" ".join(run_lines))
                ):
                    return (
                        f"COMMENT HYGIENE GATE: Giant prose comment wall ({run_len} consecutive comment lines > "
                        f"{MAX_CONTIGUOUS_COMMENT_LINES}-line limit) detected. Delete essay comments in code, "
                        "Dockerfiles, and Compose files; keep only brief non-obvious 'why' invariants."
                    )
            else:
                run_len = 0
                run_lines.clear()

        if ext == ".py":
            for candidate in (text, textwrap.dedent(text)):
                try:
                    tree = ast.parse(candidate)
                except SyntaxError:
                    continue
                for node in ast.walk(tree):
                    if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                        doc = ast.get_docstring(node, clean=False) or ""
                        non_empty_doc = sum(1 for ln in doc.splitlines() if ln.strip())
                        if non_empty_doc > MAX_DOCSTRING_NON_EMPTY_LINES:
                            return (
                                f"COMMENT HYGIENE GATE: Oversized Python docstring essay ({non_empty_doc} non-empty "
                                f"lines > {MAX_DOCSTRING_NON_EMPTY_LINES}-line limit). Keep docstrings to a concise "
                                "1-3 sentence summary without multi-paragraph specification walls."
                            )
                break
        return None

    @classmethod
    def audit_file_on_disk(cls, path: str, last_user_input: str = "") -> str | None:
        if not path:
            return None
        norm = os.path.abspath(os.path.expanduser(path)).replace("\\", "/").lower()
        if any(seg in norm for seg in ("/.gemini/", "/.claude/", "/.codex/", "/.cursor/", "/scratch/", "/tmp/", "/private/tmp/")):
            return None
        if not os.path.isfile(path) or os.path.islink(path):
            return None
        try:
            if os.path.getsize(path) > 512 * 1024:
                return None
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            return None
        verdict = cls.evaluate(
            path,
            content,
            is_new_full_write=False,
            last_user_input=last_user_input,
            existing_target="",
            from_disk_audit=True,
        )
        return None if verdict.allowed else verdict.reason

    @staticmethod
    def _exceeds_comment_density(text: str) -> tuple[int, int] | None:
        non_empty = 0
        comment_lines = 0
        for line in text.splitlines():
            if not line.strip():
                continue
            non_empty += 1
            if PURE_NARRATING_COMMENT_RE.match(line):
                comment_lines += 1
        if non_empty < MIN_LINES_FOR_COMMENT_DENSITY:
            return None
        if comment_lines > max(6, int(non_empty * MAX_INLINE_COMMENT_RATIO)):
            return (comment_lines, non_empty)
        return None

    @staticmethod
    def _find_narrow_media_whitelist(ext: str, text: str) -> str | None:
        if ext in UI_MARKUP_EXTENSIONS:
            for match in NARROW_FILE_ACCEPT_RE.finditer(text):
                attr = match.group(1).lower()
                if "png" in attr and ("jpg" in attr or "jpeg" in attr):
                    if "image/*" not in attr and "heic" not in attr:
                        return (
                            "ECOSYSTEM PARITY GATE: Narrow <input accept=...> lists PNG/JPEG while "
                            "excluding iPhone/macOS '.heic'/'.heif' (or 'image/*'). Support the full "
                            "real-world media class (including HEIC/HEIF/AVIF or 'image/*') and transcode "
                            "host/server-side if needed."
                        )
        if ext in MODULAR_SOURCE_EXTENSIONS:
            for match in NARROW_MEDIA_WHITELIST_RE.finditer(text):
                body = match.group(1).lower()
                if ".png" in body and (".jpg" in body or ".jpeg" in body) and "heic" not in body:
                    return (
                        "ECOSYSTEM PARITY GATE: Narrow hardcoded media/attachment extension whitelist "
                        "lists PNG/JPEG while omitting iPhone/macOS '.heic'/'.heif'. Never ship toy "
                        "extension guess-lists - classify dynamically (MIME / UTF-8 sniff / OS sips or "
                        "pillow-heif transcode) across the full real-world file class."
                    )
        return None

    @classmethod
    def evaluate_post_edit_modularity(cls, path: str, pre_text: str, post_text: str) -> GateVerdict:
        if not path or not post_text:
            return GateVerdict(True)
        norm_path = os.path.abspath(os.path.expanduser(path))
        lower_path = norm_path.replace("\\", "/").lower()
        _, ext = os.path.splitext(lower_path)
        base = os.path.basename(lower_path)
        if ext not in MODULAR_SOURCE_EXTENSIONS or cls._is_exempt_from_line_cap(lower_path, base):
            return GateVerdict(True)
        pre_lines = pre_text.count("\n") + 1
        post_lines = post_text.count("\n") + 1
        if post_lines <= MAX_NEW_SOURCE_FILE_LINES:
            return GateVerdict(True)
        net_added = post_lines - pre_lines
        if pre_lines <= MAX_NEW_SOURCE_FILE_LINES:
            return GateVerdict(
                False,
                f"MODULARITY GATE: Editing '{base}' pushes it from {pre_lines} to {post_lines} lines "
                f"(limit: {MAX_NEW_SOURCE_FILE_LINES} lines per file). Extract the new logic/markup into a "
                "dedicated single-responsibility module, helper, or template partial and import/include it.",
            )
        if net_added > MAX_MONOLITH_WIRING_NET_LINES:
            return GateVerdict(
                False,
                f"MONOLITH GROWTH GATE: '{base}' is already an oversized monolith ({pre_lines} lines > "
                f"{MAX_NEW_SOURCE_FILE_LINES}-line limit) and this edit adds +{net_added} net lines "
                f"({post_lines} lines total)! Never bloat a >{MAX_NEW_SOURCE_FILE_LINES}-line file further: "
                "extract new or related logic into a clean, dedicated module/helper/stylesheet/partial and "
                f"wire it via a minimal import/include (<= {MAX_MONOLITH_WIRING_NET_LINES} net lines), or "
                f"split '{base}' below {MAX_NEW_SOURCE_FILE_LINES} lines.",
            )
        return GateVerdict(True)

    @staticmethod
    def is_test_file(base: str) -> bool:
        return (
            base in ("tests.py", "conftest.py")
            or base.startswith(("test_", "tests_"))
            or base.endswith(("_test.py", "_tests.py"))
            or ".test." in base
            or ".spec." in base
        )

    @classmethod
    def _is_exempt_from_line_cap(cls, lower_path: str, base: str) -> bool:
        if cls.is_test_file(base):
            return True
        exempt_segments = (
            "/migrations/",
            "/vendor/",
            "/node_modules/",
            "/dist/",
            "/build/",
            "/scratch/",
            "/tmp/",
            "/appdata/local/temp/",
        )
        return any(seg in lower_path for seg in exempt_segments)
