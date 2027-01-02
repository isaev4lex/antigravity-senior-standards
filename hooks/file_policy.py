"""PreToolUse policy for file authoring (write_file and edit_file)."""
from __future__ import annotations

import os
import re

from comment_hygiene import (
    C_STYLE_COMMENT_EXTENSIONS,
    CYRILLIC_RE,
    HASH_COMMENT_EXTENSIONS,
    MAX_CONCISE_README_LINES,
    MAX_CONTIGUOUS_COMMENT_LINES,
    MAX_DOCSTRING_NON_EMPTY_LINES,
    MAX_INLINE_COMMENT_RATIO,
    MIN_LINES_FOR_COMMENT_DENSITY,
    UI_MARKUP_EXTENSIONS,
    CommentAndReadmeHygiene,
)
from models import EM_DASH_CHAR, GateVerdict
from step_and_homoglyph_policy import StepAndHomoglyphPolicy

MAX_NEW_SOURCE_FILE_LINES = 650
MAX_MONOLITH_WIRING_NET_LINES = 12

NATIVE_SELECT_HTML_RE = re.compile(r"<\s*select(?:\s|>|/)", re.IGNORECASE)
NATIVE_SELECT_COMPONENT_RE = re.compile(r"<\s*select(?:\s|>|/)")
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

CLIENT_SECRET_RE = re.compile(
    r"(?:"
    r"\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bAIza[0-9A-Za-z_-]{35}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|"
    r"\bxox[baprs]-[0-9A-Za-z-]{24,}\b"
    r")"
)

TEMPLATE_EXTENSIONS = frozenset({".html", ".htm", ".jinja", ".jinja2", ".j2"})
CLIENT_EXTENSIONS = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".vue", ".svelte", ".css"}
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
WINDOWS_BATCH_EXTENSIONS = frozenset({".bat", ".cmd"})
WINDOWS_SCRIPT_EXTENSIONS = frozenset({".bat", ".cmd", ".ps1"})
PROXY_NET_SESSION_PRECHECK_RE = re.compile(
    r"^\s*@?\s*net(?:\.exe)?\s+(?:session|file)\b",
    re.IGNORECASE | re.MULTILINE,
)
BATCH_UTF8_CODEPAGE_RE = re.compile(r"\bchcp(?:\.com)?\s+65001\b", re.IGNORECASE)
NON_ASCII_RE = re.compile(r"[^\x00-\x7F]")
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

__all__ = [
    "C_STYLE_COMMENT_EXTENSIONS",
    "CYRILLIC_RE",
    "FileAuthoringPolicy",
    "HASH_COMMENT_EXTENSIONS",
    "MAX_CONCISE_README_LINES",
    "MAX_CONTIGUOUS_COMMENT_LINES",
    "MAX_DOCSTRING_NON_EMPTY_LINES",
    "MAX_INLINE_COMMENT_RATIO",
    "MAX_MONOLITH_WIRING_NET_LINES",
    "MAX_NEW_SOURCE_FILE_LINES",
    "MIN_LINES_FOR_COMMENT_DENSITY",
    "UI_MARKUP_EXTENSIONS",
]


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

        baseline_em_dashes = existing_target.count(EM_DASH_CHAR)
        if not existing_target and is_new_full_write and not from_disk_audit:
            if os.path.isfile(norm_path) and not os.path.islink(norm_path):
                try:
                    with open(norm_path, "r", encoding="utf-8", errors="replace") as fh:
                        baseline_em_dashes = fh.read().count(EM_DASH_CHAR)
                except OSError:
                    baseline_em_dashes = 0

        if authored_text.count(EM_DASH_CHAR) > baseline_em_dashes:
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Literal em-dash character (U+2014) is strictly banned across "
                "all newly authored code, UI copy, docs, and messages. Use '-' or en-dash (U+2013) instead "
                "(or chr(0x2014) / \\u2014 escape when matching legacy data in code).",
            )

        _, ext = os.path.splitext(lower_path)
        base = os.path.basename(lower_path)

        if base == "readme.md" and not from_disk_audit:
            readme_issue = CommentAndReadmeHygiene.evaluate_readme_hygiene(
                norm_path, authored_text, existing_target, is_new_full_write, last_user_input
            )
            if readme_issue:
                return GateVerdict(False, readme_issue)

        ui_verdict = cls._evaluate_ui_and_ux_gates(ext, base, authored_text, existing_target)
        if ui_verdict is not None:
            return ui_verdict

        is_test = cls.is_test_file(base)
        runtime_verdict = cls._evaluate_target_runtime_gates(ext, is_test, authored_text, existing_target)
        if runtime_verdict is not None:
            return runtime_verdict

        if not is_test and "heic-exempt" not in authored_text and "format-parity-exempt" not in authored_text:
            parity_issue = cls._find_narrow_media_whitelist(ext, authored_text)
            if parity_issue:
                return GateVerdict(False, parity_issue)

        if ext in TEMPLATE_EXTENSIONS and MULTILINE_TEMPLATE_COMMENT_RE.search(authored_text):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Multi-line {# ... #} template comments are banned. Keep "
                "templates clean without comment clutter.",
            )

        if ext in CLIENT_EXTENSIONS and not is_test and CLIENT_SECRET_RE.search(authored_text):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Hardcoded API key/secret detected in a client/frontend file. "
                "Never expose API keys or tokens in client code.",
            )

        if CommentAndReadmeHygiene.has_cyrillic_in_comments_or_identifiers(ext, authored_text, is_test=is_test):
            return GateVerdict(
                False,
                "BLOCKED BY SENIOR-STANDARDS: Cyrillic characters are forbidden in code comments, "
                "docstrings, and identifiers across all projects. Write all code and comments strictly in English.",
            )

        homo_verdict = StepAndHomoglyphPolicy.evaluate_authored_file_homoglyphs(
            norm_path, ext, is_test, authored_text, existing_target
        )
        if not homo_verdict.allowed:
            return homo_verdict

        is_hygiene_target = (
            ext in COMMENT_HYGIENE_EXTENSIONS or any(base.startswith(b) for b in COMMENT_HYGIENE_BASENAMES)
        )
        if is_hygiene_target and not is_test:
            banner_issue = CommentAndReadmeHygiene.find_comment_banner_tells(authored_text, existing_target)
            if banner_issue:
                return GateVerdict(False, banner_issue)
            wall_issue = CommentAndReadmeHygiene.find_prose_comment_walls(ext, authored_text, existing_target)
            if wall_issue:
                return GateVerdict(False, wall_issue)
            density_hit = CommentAndReadmeHygiene.exceeds_comment_density(authored_text)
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
    def _evaluate_ui_and_ux_gates(
        cls, ext: str, base: str, authored_text: str, existing_target: str = ""
    ) -> GateVerdict | None:
        if ext in UI_MARKUP_EXTENSIONS and "native-select-allowed" not in authored_text:
            select_re = NATIVE_SELECT_HTML_RE if ext in {".html", ".htm"} else NATIVE_SELECT_COMPONENT_RE
            has_new_select = (
                len(select_re.findall(authored_text)) > len(select_re.findall(existing_target))
                if existing_target
                else bool(select_re.search(authored_text))
            )
            if has_new_select:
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

    @staticmethod
    def _evaluate_target_runtime_gates(
        ext: str, is_test: bool, authored_text: str, existing_target: str = ""
    ) -> GateVerdict | None:
        if is_test or ext not in WINDOWS_SCRIPT_EXTENSIONS:
            return None
        new_proxy_hits = len(PROXY_NET_SESSION_PRECHECK_RE.findall(authored_text))
        old_proxy_hits = len(PROXY_NET_SESSION_PRECHECK_RE.findall(existing_target)) if existing_target else 0
        if new_proxy_hits > old_proxy_hits:
            return GateVerdict(
                False,
                "TARGET RUNTIME RESILIENCE GATE: Never use 'net session' or 'net file' as a privilege "
                "pre-check in '.bat'/'.cmd'/'.ps1' scripts! 'net session' queries the LanmanServer SMB "
                "daemon, which is disabled in Windows Safe Mode Minimal and hardened hosts (failing even "
                "when run as Administrator). Probe the actual target capability directly (e.g. "
                "'bcdedit /enum {current} >nul 2>&1' or kernel 'fltmc >nul 2>&1') and never hard-abort a "
                "rollback/cancel script on an indirect pre-check.",
            )
        if (
            ext in WINDOWS_BATCH_EXTENSIONS
            and NON_ASCII_RE.search(authored_text)
            and not BATCH_UTF8_CODEPAGE_RE.search(authored_text)
            and not (existing_target and NON_ASCII_RE.search(existing_target))
        ):
            return GateVerdict(
                False,
                "TARGET RUNTIME RESILIENCE GATE: Non-ASCII text in '.bat'/'.cmd' scripts renders as "
                "mojibake under legacy OEM console codepages (CP866/CP437/CP850) when saved as UTF-8. "
                "Keep batch console messages pure ASCII or set 'chcp 65001 >nul' before UTF-8 output.",
            )
        return None

    @classmethod
    def audit_file_on_disk(
        cls,
        path: str,
        last_user_input: str = "",
        edited_pairs: list[tuple[str, str]] | None = None,
    ) -> str | None:
        if not path:
            return None
        norm = os.path.abspath(os.path.expanduser(path)).replace("\\", "/").lower()
        if any(seg in norm for seg in ("/.gemini/", "/.claude/", "/.codex/", "/.cursor/", "/scratch/", "/tmp/", "/private/tmp/")):
            return None
        if not os.path.isfile(path) or os.path.islink(path):
            return None
        if edited_pairs is not None:
            for target, replacement in edited_pairs:
                if not replacement:
                    continue
                verdict = cls.evaluate(
                    path,
                    replacement,
                    is_new_full_write=False,
                    last_user_input=last_user_input,
                    existing_target=target,
                    from_disk_audit=True,
                )
                if not verdict.allowed:
                    return verdict.reason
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
    def _find_narrow_media_whitelist(ext: str, text: str) -> str | None:
        if ext in UI_MARKUP_EXTENSIONS:
            for match in NARROW_FILE_ACCEPT_RE.finditer(text):
                attr = match.group(1).lower()
                if "png" in attr and ("jpg" in attr or "jpeg" in attr):
                    if "image/*" not in attr and "heic" not in attr:
                        return (
                            "ECOSYSTEM PARITY GATE: Narrow <input accept=...> restricts uploads to "
                            "PNG/JPEG while excluding native mobile/desktop formats (such as HEIC/HEIF/AVIF "
                            "or broad 'image/*'). Reason across the full user device & browser ecosystem: "
                            "accept all real-world user formats, sniff container magic bytes, normalize "
                            "non-universal formats before binding browser previews, and surface explicit "
                            "onerror human feedback instead of silent broken previews."
                        )
        if ext in MODULAR_SOURCE_EXTENSIONS:
            for match in NARROW_MEDIA_WHITELIST_RE.finditer(text):
                body = match.group(1).lower()
                if ".png" in body and (".jpg" in body or ".jpeg" in body) and "heic" not in body:
                    return (
                        "ECOSYSTEM PARITY GATE: Narrow hardcoded media extension whitelist "
                        "restricts inputs to PNG/JPEG while omitting native mobile/desktop containers "
                        "(e.g. HEIC/HEIF/AVIF). Classify inputs across the full equivalence class of "
                        "user device formats via content magic bytes + MIME, normalize non-universal "
                        "formats for browser preview & storage compatibility, and return actionable "
                        "human error feedback instead of silent broken states."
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
