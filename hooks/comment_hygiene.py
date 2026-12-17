"""Comment, Cyrillic-in-code, and README brochure hygiene verifiers for FileAuthoringPolicy."""
from __future__ import annotations

import ast
import io
import os
import re
import textwrap
import tokenize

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
LICENSE_HEADER_MARKER_RE = re.compile(
    r"\b(?:copyright|spdx-license-identifier|apache|mit license)\b",
    re.IGNORECASE,
)

CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
C_LEX_TOKEN_RE = re.compile(
    r"""(?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"""
    r"""|(?P<block>/\*[\s\S]*?\*/)"""
    r"""|(?P<line>(?<![A-Za-z0-9_:])//[^\n]*)"""
)
HASH_LEX_TOKEN_RE = re.compile(
    r"""(?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
    r"""|(?P<line>(?:^|(?<=\s))#[^\n]*)""",
    re.MULTILINE,
)
PY_FALLBACK_LEX_TOKEN_RE = re.compile(
    r"""(?P<str>\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
    r"""|(?P<line>#[^\n]*)"""
)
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

UI_MARKUP_EXTENSIONS = frozenset({".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte"})
HASH_COMMENT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml"})
C_STYLE_COMMENT_EXTENSIONS = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".java"}
)


class CommentAndReadmeHygiene:
    """Enforces English-only comments/identifiers, minimal 'why' comment density, and concise READMEs."""

    @classmethod
    def has_cyrillic_in_comments_or_identifiers(
        cls, ext: str, text: str, *, is_test: bool = False
    ) -> bool:
        if not CYRILLIC_RE.search(text):
            return False
        if IDENTIFIER_CYRILLIC_RE.search(text):
            return True
        if is_test:
            return False
        if ext == ".py":
            return cls._has_cyrillic_in_py_comments(text) or cls._has_cyrillic_in_py_docstrings(text)
        if ext in HASH_COMMENT_EXTENSIONS and cls._has_cyrillic_in_lexed_comments(HASH_LEX_TOKEN_RE, text):
            return True
        if ext in C_STYLE_COMMENT_EXTENSIONS and cls._has_cyrillic_in_lexed_comments(C_LEX_TOKEN_RE, text):
            return True
        if ext in UI_MARKUP_EXTENSIONS and HTML_COMMENT_CYRILLIC_RE.search(text):
            return True
        return False

    @staticmethod
    def _has_cyrillic_in_lexed_comments(pattern: re.Pattern[str], text: str) -> bool:
        for match in pattern.finditer(text):
            if match.lastgroup in ("line", "block") and CYRILLIC_RE.search(match.group(0)):
                return True
        return False

    @classmethod
    def _has_cyrillic_in_py_comments(cls, text: str) -> bool:
        for candidate in (text, textwrap.dedent(text)):
            try:
                for tok_type, tok_str, _, _, _ in tokenize.generate_tokens(io.StringIO(candidate).readline):
                    if tok_type == tokenize.COMMENT and CYRILLIC_RE.search(tok_str):
                        return True
                return False
            except (tokenize.TokenError, IndentationError, SyntaxError):
                continue
        return cls._has_cyrillic_in_lexed_comments(PY_FALLBACK_LEX_TOKEN_RE, text)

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
    def find_comment_banner_tells(authored_text: str, existing_target: str = "") -> str | None:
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
    def evaluate_readme_hygiene(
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
    def find_prose_comment_walls(cls, ext: str, text: str, existing_target: str = "") -> str | None:
        if existing_target and cls._detect_comment_wall_or_long_doc(ext, existing_target):
            return None
        return cls._detect_comment_wall_or_long_doc(ext, text)

    @staticmethod
    def _detect_comment_wall_or_long_doc(ext: str, text: str) -> str | None:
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

    @staticmethod
    def exceeds_comment_density(text: str) -> tuple[int, int] | None:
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
