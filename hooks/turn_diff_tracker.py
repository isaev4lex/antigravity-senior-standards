"""Tracks per-file turn edits, pre-checkpoint turn steps, and child subagent edits for Stop-hook auditing."""
from __future__ import annotations

import json
import os
import re
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from ai_footprint_policy import AiFootprintPolicy
from ast_security_scanner import AstAndVulnerabilityScanner
from file_policy import FileAuthoringPolicy
from models import is_user_turn_boundary, rehydrate_truncated_steps, resolve_tool_path, unwrap_transcript_args

MAX_TRANSCRIPT_TAIL_BYTES = 2 * 1024 * 1024
MAX_FULL_TURN_TAIL_BYTES = 12 * 1024 * 1024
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
BRAIN_CONV_RE = re.compile(
    r"/brain/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)",
    re.IGNORECASE,
)
SUBAGENT_LOG_URI_RE = re.compile(r'"logAbsoluteUri"\s*:\s*"([^"]+)"')
SUBAGENT_CONV_ID_RE = re.compile(r'"conversationId"\s*:\s*"([0-9a-fA-F-]{36})"')
SUBAGENT_WAKEUP_SENDER_RE = re.compile(r"\bsender=([0-9a-fA-F-]{36})(?!/)\b")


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


def _read_jsonl_tail(path: str, max_bytes: int) -> list[dict[str, Any]]:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                fh.readline()
            raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    parsed: list[dict[str, Any]] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            parsed.append(obj)
    return parsed


def _expand_turn_from_full_transcript(
    expanded_path: str,
    turn: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    full_path = os.path.join(os.path.dirname(expanded_path), "transcript_full.jsonl")
    if not is_safe_regular_file(full_path):
        return turn
    full_steps = _read_jsonl_tail(full_path, MAX_FULL_TURN_TAIL_BYTES)
    if not full_steps:
        return turn
    full_last_user = -1
    for idx, step in enumerate(full_steps):
        if is_user_turn_boundary(step):
            full_last_user = idx
    full_turn = full_steps[full_last_user + 1 :] if full_last_user >= 0 else full_steps
    if not full_turn:
        return turn
    cp_pos = -1
    for idx, step in enumerate(turn):
        if step.get("type") == "CHECKPOINT":
            cp_pos = idx
    post_cp = turn[cp_pos + 1 :] if cp_pos >= 0 else turn
    if not post_cp:
        return full_turn
    known_indices = {s.get("step_index") for s in full_turn if s.get("step_index") is not None}
    merged = list(full_turn)
    for step in post_cp:
        si = step.get("step_index")
        if si is not None:
            if si not in known_indices:
                known_indices.add(si)
                merged.append(step)
        elif merged[-1] != step:
            merged.append(step)
    return merged


def read_current_turn_steps(path: str) -> list[dict[str, Any]]:
    expanded = os.path.expanduser(path)
    parsed_steps = _read_jsonl_tail(expanded, MAX_TRANSCRIPT_TAIL_BYTES)
    if not parsed_steps:
        return []
    last_user_pos = -1
    for idx, obj in enumerate(parsed_steps):
        if is_user_turn_boundary(obj):
            last_user_pos = idx
    turn = parsed_steps[last_user_pos + 1 :] if last_user_pos >= 0 else parsed_steps
    has_checkpoint = any(s.get("type") == "CHECKPOINT" for s in turn)
    if has_checkpoint or (last_user_pos < 0 and os.path.basename(expanded) == "transcript.jsonl"):
        turn = _expand_turn_from_full_transcript(expanded, turn)
    return rehydrate_truncated_steps(turn, expanded)


def _has_no_symlink_components_under_root(candidate_path: str, real_root: str) -> bool:
    if not real_root or not is_safe_regular_file(candidate_path):
        return False
    norm_root = real_root.replace("\\", "/").rstrip("/").lower()
    real_cand = os.path.realpath(candidate_path).replace("\\", "/").lower()
    if not real_cand.startswith(norm_root + "/"):
        return False
    cur = os.path.abspath(candidate_path)
    for _ in range(32):
        if os.path.islink(cur):
            return False
        if os.path.realpath(cur).replace("\\", "/").rstrip("/").lower() == norm_root:
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent
    return False


def _resolve_subagent_transcript_candidates(
    content: str,
    brain_root: str,
    allowed_root: str,
    parent_abs: str,
) -> list[tuple[str, str]]:
    uris = [m.group(1).strip() for m in SUBAGENT_LOG_URI_RE.finditer(content)]
    cids = [m.group(1).strip() for m in SUBAGENT_CONV_ID_RE.finditer(content)]
    out: list[tuple[str, str]] = []
    seen_paths: set[str] = set()
    max_len = max(len(uris), len(cids))
    for i in range(max_len):
        cid = cids[i].lower() if i < len(cids) else ""
        cand_path = ""
        if i < len(uris):
            raw_u = uris[i]
            if raw_u.lower().startswith("file://"):
                raw_u = urllib.parse.unquote(urllib.parse.urlsplit(raw_u).path)
                if os.name == "nt" and len(raw_u) >= 3 and raw_u[0] == "/" and raw_u[2] == ":":
                    raw_u = raw_u[1:]
            cand_path = os.path.abspath(os.path.expanduser(raw_u))
            if os.path.isdir(cand_path) and not os.path.islink(cand_path):
                nested = os.path.join(cand_path, ".system_generated", "logs", "transcript.jsonl")
                cand_path = nested if os.path.exists(nested) else os.path.join(cand_path, "transcript.jsonl")
            if not cid:
                m_cid = BRAIN_CONV_RE.search(cand_path.replace("\\", "/"))
                if m_cid:
                    cid = m_cid.group(1).lower()
        if not cand_path and cid and brain_root:
            cand_path = os.path.abspath(os.path.join(brain_root, cid, ".system_generated", "logs", "transcript.jsonl"))
        if not cand_path or cand_path == parent_abs or cand_path in seen_paths:
            continue
        if _has_no_symlink_components_under_root(cand_path, allowed_root):
            seen_paths.add(cand_path)
            out.append((cid, cand_path))
    return out


def _extract_child_transcript_edits(
    child_tx_path: str,
    completion_idx: int,
    *,
    cwd: str,
) -> list[tuple[int, str, bool, bool, bool]]:
    steps = rehydrate_truncated_steps(
        _read_jsonl_tail(child_tx_path, MAX_TRANSCRIPT_TAIL_BYTES),
        child_tx_path,
        needed_fields=("tool_calls",),
    )
    tracker = TurnDiffTracker()
    edits: list[tuple[int, str, bool, bool, bool]] = []
    for idx, step in enumerate(steps):
        if step.get("type") != "PLANNER_RESPONSE":
            continue
        tcs = step.get("tool_calls")
        if not isinstance(tcs, list):
            continue
        generics: list[dict[str, Any]] = []
        probe = idx + 1
        while probe < len(steps):
            st = steps[probe].get("type")
            if st == "GENERIC":
                generics.append(steps[probe])
            elif st != "SYSTEM_MESSAGE":
                break
            probe += 1
        for pos, tc in enumerate(tcs):
            if not isinstance(tc, dict):
                continue
            tname = str(tc.get("name") or "")
            if tname not in ("write_file", "edit_file"):
                continue
            if pos < len(generics):
                res = generics[pos]
                res_txt = str(res.get("content") or "").lstrip()
                if (
                    str(res.get("status") or "").upper() == "ERROR"
                    or bool(res.get("error"))
                    or res_txt.startswith("Encountered error in tool execution:")
                    or "denied by pre-tool hook" in f"{res.get('error') or ''} {res_txt[:240]}".lower()
                ):
                    continue
            targs = unwrap_transcript_args(tc.get("args"))
            raw_p = str(targs.get("Path") or "").strip()
            if not raw_p:
                continue
            resolved = resolve_tool_path(raw_p, cwd)
            comment_only = tracker.record_file_tool(tname, resolved, targs)
            is_ui = is_project_ui_file(resolved, cwd=cwd) and not comment_only
            is_code = is_project_executable_code(resolved, cwd=cwd)
            if is_ui or is_code:
                edits.append((completion_idx, resolved, is_ui, is_code, tname == "write_file"))
    return edits


def collect_completed_subagent_edits(
    turn_steps: list[dict[str, Any]],
    transcript_path: str,
    *,
    cwd: str = "",
) -> list[tuple[int, str, bool, bool, bool]]:
    if not turn_steps or not transcript_path:
        return []
    parent_abs = os.path.abspath(os.path.expanduser(transcript_path))
    norm_parent = parent_abs.replace("\\", "/")
    m_brain = BRAIN_CONV_RE.search(norm_parent)
    if m_brain:
        brain_root = norm_parent[: m_brain.start()] + "/brain"
        allowed_root = os.path.realpath(brain_root)
    else:
        parent_dir = os.path.dirname(parent_abs)
        cand_brain = os.path.join(parent_dir, "brain")
        brain_root = cand_brain if os.path.isdir(cand_brain) and not os.path.islink(cand_brain) else ""
        allowed_root = os.path.realpath(parent_dir)

    wakeup_idx_by_cid: dict[str, int] = {}
    for idx, step in enumerate(turn_steps):
        if step.get("type") == "SYSTEM_MESSAGE":
            for wm in SUBAGENT_WAKEUP_SENDER_RE.finditer(str(step.get("content") or "")):
                wakeup_idx_by_cid[wm.group(1).lower()] = idx

    collected: list[tuple[int, str, bool, bool, bool]] = []
    visited_tx: set[tuple[str, int]] = set()
    for idx, step in enumerate(turn_steps):
        if step.get("type") != "PLANNER_RESPONSE":
            continue
        tcs = step.get("tool_calls")
        if not isinstance(tcs, list):
            continue
        generics: list[dict[str, Any]] = []
        probe = idx + 1
        while probe < len(turn_steps):
            pt = turn_steps[probe].get("type")
            if pt == "GENERIC":
                generics.append(turn_steps[probe])
            elif pt != "SYSTEM_MESSAGE":
                break
            probe += 1
        for pos, tc in enumerate(tcs):
            if not isinstance(tc, dict) or str(tc.get("name") or "") != "invoke_subagent" or pos >= len(generics):
                continue
            res = generics[pos]
            if str(res.get("status") or "").upper() == "ERROR" or bool(res.get("error")):
                continue
            content = str(res.get("content") or "")
            if "<untrusted_webpage_content>" in content or (
                '"logAbsoluteUri"' not in content and '"conversationId"' not in content
            ):
                continue
            is_async_spawn = "created the following subagent" in content.lower()
            for cid, child_tx in _resolve_subagent_transcript_candidates(content, brain_root, allowed_root, parent_abs):
                wake_idx = wakeup_idx_by_cid.get(cid, -1) if cid else -1
                if wake_idx > idx:
                    comp_idx = wake_idx
                elif is_async_spawn:
                    continue
                else:
                    comp_idx = idx
                key = (child_tx, comp_idx)
                if key in visited_tx:
                    continue
                visited_tx.add(key)
                collected.extend(_extract_child_transcript_edits(child_tx, comp_idx, cwd=cwd))
    return sorted(collected, key=lambda item: item[0])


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
