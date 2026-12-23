"""Tracks per-file turn edits and touched line ranges for accurate Stop-hook disk auditing."""
from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any

from ai_footprint_policy import AiFootprintPolicy
from ast_security_scanner import AstAndVulnerabilityScanner
from file_policy import FileAuthoringPolicy
from models import is_user_turn_boundary, rehydrate_truncated_steps

MAX_TRANSCRIPT_TAIL_BYTES = 2 * 1024 * 1024
VISUAL_UI_EXTENSIONS = frozenset(
    {".html", ".htm", ".css", ".scss", ".sass", ".less", ".jsx", ".tsx", ".vue", ".svelte"}
)
EXECUTABLE_CODE_EXTENSIONS = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".c", ".cc", ".cpp", ".sh"}
)
UI_SCRIPT_EXTENSIONS = frozenset({".js", ".mjs", ".ts"})
UI_DIR_SEGMENTS = frozenset(
    {"sidepanel", "popup", "content", "components", "pages", "views", "frontend", "ui", "templates", "static"}
)
APP_UI_DIR_SEGMENTS = frozenset(
    {"sidepanel", "popup", "content", "components", "pages", "views", "frontend", "ui", "templates"}
)
STATIC_DOC_DIR_SEGMENTS = frozenset({"docs", "doc", "documentation", "downloads"})
STATIC_DOC_HTML_RE = re.compile(
    r"(?:^|[-_.])(?:docs?|documentation|api[-_]?docs?|changelog|readme|release[-_]?notes?)(?:[-_.]|$)",
    re.IGNORECASE,
)
COMMENT_ONLY_CHECK_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss"})
C_COMMENT_OR_STR_RE = re.compile(
    r"""(?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"""
    r"""|(?P<comment>/\*[\s\S]*?\*/|(?<![A-Za-z0-9_:])//[^\n]*)"""
)


def _strip_c_comments_preserving_code(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        return match.group(0) if match.lastgroup == "str" else " "

    stripped = C_COMMENT_OR_STR_RE.sub(_repl, text)
    return "\n".join(ln.strip() for ln in stripped.splitlines() if ln.strip())


@dataclass
class TurnDiffTracker:
    """Records write_file vs edit_file operations so legacy untouched lines are not false-flagged at Stop."""

    ordered_paths: list[str] = field(default_factory=list)
    full_write_paths: set[str] = field(default_factory=set)
    edited_pairs_by_path: dict[str, list[tuple[str, str]]] = field(default_factory=dict)

    def record_file_tool(self, tool_name: str, norm_path: str, args: dict[str, Any]) -> bool:
        """Records a write_file/edit_file call and returns True when an edit_file changed comments only."""
        if not norm_path:
            return False
        abs_path = os.path.abspath(os.path.expanduser(norm_path))
        if abs_path not in self.ordered_paths:
            self.ordered_paths.append(abs_path)

        if tool_name == "write_file":
            self.full_write_paths.add(abs_path)
            return False

        pairs = self._extract_edit_pairs(args)
        if not pairs:
            self.full_write_paths.add(abs_path)
            return False

        self.edited_pairs_by_path.setdefault(abs_path, []).extend(pairs)
        _, ext = os.path.splitext(abs_path.lower())
        if ext not in COMMENT_ONLY_CHECK_EXTS:
            return False
        return all(
            _strip_c_comments_preserving_code(target) == _strip_c_comments_preserving_code(replacement)
            for target, replacement in pairs
        )

    @staticmethod
    def _extract_edit_pairs(args: dict[str, Any]) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        edits = args.get("Edits") or args.get("ReplacementChunks")
        if isinstance(edits, list):
            for item in edits:
                if isinstance(item, dict):
                    tgt = str(item.get("Target") or item.get("TargetContent") or "")
                    rep = str(item.get("Replacement") or item.get("ReplacementContent") or "")
                    pairs.append((tgt, rep))
        elif "Target" in args or "Replacement" in args or "TargetContent" in args or "ReplacementContent" in args:
            tgt = str(args.get("Target") or args.get("TargetContent") or "")
            rep = str(args.get("Replacement") or args.get("ReplacementContent") or "")
            pairs.append((tgt, rep))
        return pairs

    def audit_all_on_stop(self, raw_user_input: str) -> str | None:
        if not self.ordered_paths:
            return None

        touched_map: dict[str, set[int] | None] = {}
        for mod_path in self.ordered_paths:
            is_full = mod_path in self.full_write_paths
            pairs = None if is_full else self.edited_pairs_by_path.get(mod_path)

            fp_issue = AiFootprintPolicy.audit_file_on_disk(mod_path, raw_user_input, edited_pairs=pairs)
            if fp_issue:
                return fp_issue
            fh_issue = FileAuthoringPolicy.audit_file_on_disk(mod_path, raw_user_input, edited_pairs=pairs)
            if fh_issue:
                return fh_issue

            if not is_full and pairs:
                touched_lines = self._locate_touched_lines_on_disk(mod_path, pairs)
                if touched_lines is not None:
                    touched_map[mod_path] = touched_lines

        return AstAndVulnerabilityScanner.audit_files(
            self.ordered_paths,
            touched_map=touched_map or None,
        )

    @staticmethod
    def _locate_touched_lines_on_disk(path: str, pairs: list[tuple[str, str]]) -> set[int] | None:
        if not os.path.isfile(path) or os.path.islink(path):
            return None
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            return None

        touched: set[int] = set()
        found_any_non_empty = False
        has_non_empty_rep = False
        for _target, replacement in pairs:
            if not replacement.strip():
                continue
            has_non_empty_rep = True
            search_from = 0
            while True:
                pos = content.find(replacement, search_from)
                if pos < 0:
                    break
                found_any_non_empty = True
                start_line = content.count("\n", 0, pos) + 1
                end_line = start_line + replacement.count("\n")
                touched.update(range(start_line, end_line + 1))
                search_from = pos + max(1, len(replacement))
        if not has_non_empty_rep:
            return set()
        return touched if found_any_non_empty else None


def is_safe_regular_file(path: str) -> bool:
    try:
        if os.path.islink(path):
            return False
        st = os.lstat(path)
        getuid = getattr(os, "getuid", None)
        same_owner = True if getuid is None else (st.st_uid == getuid())
        return os.path.isfile(path) and same_owner
    except OSError:
        return False


def read_current_turn_steps(path: str) -> list[dict[str, Any]]:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if size > MAX_TRANSCRIPT_TAIL_BYTES:
                fh.seek(size - MAX_TRANSCRIPT_TAIL_BYTES)
                fh.readline()
            raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []

    parsed_steps: list[dict[str, Any]] = []
    last_user_pos = -1
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        parsed_steps.append(obj)
        if is_user_turn_boundary(obj):
            last_user_pos = len(parsed_steps) - 1

    turn = parsed_steps[last_user_pos + 1 :] if last_user_pos >= 0 else parsed_steps
    return rehydrate_truncated_steps(turn, path)


def norm_non_temp_path(path: str, cwd: str = "") -> str:
    if not path:
        return ""
    real_norm = os.path.realpath(os.path.expanduser(path)).replace("\\", "/").lower()
    norm = os.path.abspath(os.path.expanduser(path)).replace("\\", "/").lower()
    for marker in ("/scratch/", "/.system_generated/"):
        if marker in norm or marker in real_norm:
            return ""
    if cwd:
        real_cwd = os.path.realpath(os.path.expanduser(cwd)).replace("\\", "/").lower().rstrip("/")
        sys_tmp = os.path.realpath(tempfile.gettempdir()).replace("\\", "/").lower().rstrip("/")
        if (
            real_cwd
            and len(real_cwd) > 4
            and real_cwd not in ("/tmp", "/private/tmp", sys_tmp)
            and real_norm.startswith(real_cwd + "/")
        ):
            return real_norm
    if "/appdata/local/temp/" in norm or "/appdata/local/temp/" in real_norm:
        return ""
    home_prefix = os.path.realpath(os.path.expanduser("~")).replace("\\", "/").lower().rstrip("/") + "/"
    if not real_norm.startswith(home_prefix):
        for marker in ("/tmp/", "/private/tmp/"):
            if marker in norm or marker in real_norm:
                return ""
    return norm


def is_project_ui_file(path: str, cwd: str = "") -> bool:
    norm = norm_non_temp_path(path, cwd=cwd)
    if not norm:
        return False
    base = os.path.basename(norm)
    if base.startswith("test_") or ".test." in base or ".spec." in base:
        return False
    stem, ext = os.path.splitext(base)
    segments = set(norm.split("/"))
    if ext in (".html", ".htm") and not (segments & APP_UI_DIR_SEGMENTS):
        if (segments & STATIC_DOC_DIR_SEGMENTS) or STATIC_DOC_HTML_RE.search(stem):
            return False
    return ext in VISUAL_UI_EXTENSIONS or (
        ext in UI_SCRIPT_EXTENSIONS and bool(segments & UI_DIR_SEGMENTS)
    )


def is_project_executable_code(path: str, cwd: str = "") -> bool:
    norm = norm_non_temp_path(path, cwd=cwd)
    return bool(norm and os.path.splitext(norm)[1] in EXECUTABLE_CODE_EXTENSIONS)
