"""Lifecycle hygiene and deterministic cleanup for temporary Chrome screenshots."""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
import urllib.parse
from typing import Any

from browser_workflow_policy import BrowserWorkflowPolicy
from codebase_scale_policy import CodebaseScalePolicy
from models import GateVerdict, is_user_turn_boundary, rehydrate_truncated_steps, resolve_tool_path, unwrap_transcript_args
from stalled_reply_verifier import StalledReplyVerifier
from turn_diff_tracker import is_safe_regular_file

SCREENSHOT_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".webp"})
IDLE_SCRATCH_TTL_SECONDS = 2700
MAX_FULL_TURN_TAIL_BYTES = 12 * 1024 * 1024
MAX_ARTIFACT_DOC_BYTES = 524288
MAX_TRANSCRIPT_REF_TAIL_BYTES = 524288
MAX_IDLE_SWEEP_CONV_DIRS = 250

BRAIN_UUID_RE = re.compile(
    r"/brain/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)",
    re.IGNORECASE,
)
UUID_DIR_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
SAVED_SCREENSHOT_OUT_RE = re.compile(
    r"Saved screenshot to ([^\r\n]+?)\s+\(image/[a-z0-9.+-]+(?:,\s*\d+x\d+)?\)",
    re.IGNORECASE,
)
USER_UPLOADED_PATH_STRIP_RE = re.compile(
    r"(?:[^\s\r\n\"'<>(\[]*[/\\])?\.user_uploaded[/\\][^\s\r\n\"'<>)\]]+",
    re.IGNORECASE,
)
PROTECTED_BRAIN_SEGMENTS = (
    "/.user_uploaded/",
    "/.system_generated/",
    "/.tempmediaStorage/",
    "/tempmediaStorage/",
    "/browser_sandbox/uploads/",
    "/browser_sandbox/references/",
)
CLEANUP_SCREENSHOT_META_RE = re.compile(
    r"(?:\b(?:delet\w*|remov\w*|clean\w*|purg\w*|clear\w*|unclutter\w*|auto[- ]?delet\w*)\b[^\n.!?]{0,55}"
    r"\b(?:screen\s*shots?|screengrabs?)\b|"
    r"\b(?:screen\s*shots?|screengrabs?)\b[^\n.!?]{0,55}\b(?:delet\w*|remov\w*|clean\w*|clutter\w*)\b|"
    r"(?:\u0443\u0434\u0430\u043b\w*|\u043e\u0447\u0438\u0441\u0442\w*|\u0443\u0431\u0438\u0440\w*|\u0447\u0438\u0441\u0442\w*|\u0437\u0430\u0445\u043b\u0430\u043c\w*)"
    r"[^\n.!?]{0,55}\b\u0441\u043a\u0440\u0438\u043d\w*|"
    r"\b\u0441\u043a\u0440\u0438\u043d\w*[^\n.!?]{0,55}"
    r"(?:\u0443\u0434\u0430\u043b\w*|\u043e\u0447\u0438\u0441\u0442\w*|\u0443\u0431\u0438\u0440\w*|\u0437\u0430\u0445\u043b\u0430\u043c\w*))",
    re.IGNORECASE,
)
USER_CAPTURE_DELIVERABLE_RE = re.compile(
    r"(?:\b(?:take|capture|grab|save|export|send|download)\b[^\n.!?]{0,45}"
    r"\b(?:screen\s*shots?|screengrabs?|screen\s*captures?)\b|"
    r"\b(?:screen\s*shots?|screengrabs?)\b[^\n.!?]{0,35}"
    r"\b(?:into|onto|on\s+(?:my\s+)?desktop|in(?:to)?\s+(?:my\s+)?(?:downloads?|desktop|folder|directory)|for\s+me)\b|"
    r"(?:\u0441\u0434\u0435\u043b\u0430\u0439\w*|\u0441\u043d\u0438\u043c\u0438\w*|\u0441\u043e\u0445\u0440\u0430\u043d\u0438\w*|"
    r"\u0441\u043a\u0438\u043d\u044c\w*|\u043f\u0440\u0438\u0448\u043b\u0438\w*|\u043e\u0442\u043f\u0440\u0430\u0432\u044c\w*)"
    r"[^\n.!?]{0,45}\b(?:\u0441\u043a\u0440\u0438\u043d\w*|\u0441\u043d\u0438\u043c\u043e\u043a\s+\u044d\u043a\u0440\u0430\u043d\u0430)\b|"
    r"(?:\u05e6\u05dc\u05dd|\u05e9\u05de\u05d5\u05e8|\u05e9\u05dc\u05d7)\s+(?:\u05dc\u05d9\s+)?\u05e6\u05d9\u05dc\u05d5\u05dd\s+\u05de\u05e1\u05da)",
    re.IGNORECASE,
)


def _norm_slash(path: str) -> str:
    return path.replace("\\", "/")


def _system_temp_roots() -> tuple[str, ...]:
    candidates = [tempfile.gettempdir()]
    if os.name != "nt":
        candidates.extend(("/tmp", "/private/tmp"))
    roots: list[str] = []
    for raw in candidates:
        if not raw:
            continue
        for variant in (os.path.abspath(raw), os.path.realpath(raw)):
            clean = _norm_slash(variant).rstrip("/").lower()
            if len(clean) >= 4 and clean not in roots:
                roots.append(clean)
    return tuple(roots)


def _is_under_any_root(norm_lower_path: str, roots: tuple[str, ...]) -> bool:
    return any(norm_lower_path == root or norm_lower_path.startswith(root + "/") for root in roots)


def _resolve_planned_real_path(target_path: str) -> str:
    pending: list[str] = []
    cursor = os.path.abspath(os.path.expanduser(target_path))
    while True:
        if os.path.exists(cursor) or os.path.islink(cursor):
            real_base = os.path.realpath(cursor)
            joined = os.path.join(real_base, *reversed(pending)) if pending else real_base
            return _norm_slash(joined)
        parent = os.path.dirname(cursor)
        if parent == cursor:
            return _norm_slash(os.path.abspath(target_path))
        pending.append(os.path.basename(cursor))
        cursor = parent


def _has_no_inner_symlinks(candidate_path: str, real_root_low: str) -> bool:
    cur = os.path.abspath(candidate_path)
    for _ in range(32):
        cur_real_low = _norm_slash(os.path.realpath(cur)).rstrip("/").lower()
        if cur_real_low == real_root_low:
            return True
        if os.path.islink(cur):
            return False
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent
    return False


def _is_basename_referenced(filename: str, blob_low: str) -> bool:
    if not filename or not blob_low:
        return False
    base_low = filename.lower()
    if base_low in blob_low:
        return True
    encoded_low = urllib.parse.quote(filename).lower()
    return encoded_low != base_low and encoded_low in blob_low


class ScreenshotCleanupPolicy:
    """Prevents workspace screenshot pollution and reaps ephemeral screenshots after verification."""

    @staticmethod
    def has_pending_turn_async_work(turn_steps: list[dict[str, Any]]) -> bool:
        return (
            StalledReplyVerifier._has_pending_background_task(turn_steps)
            or CodebaseScalePolicy.has_pending_async_work(turn_steps)
        )

    @classmethod
    def user_requested_saved_screenshot(cls, raw_user_input: str, target_path: str = "") -> bool:
        cleaned = USER_UPLOADED_PATH_STRIP_RE.sub(" ", raw_user_input or "").strip()
        if not cleaned:
            return False
        if target_path:
            base = os.path.basename(target_path).strip().lower()
            if len(base) >= 5 and re.search(rf"(?<![a-z0-9_.-]){re.escape(base)}(?![a-z0-9_.-])", cleaned.lower()):
                return True
        if CLEANUP_SCREENSHOT_META_RE.search(cleaned):
            return False
        return bool(USER_CAPTURE_DELIVERABLE_RE.search(cleaned))

    @classmethod
    def evaluate_pre_tool(
        cls,
        tool_name: str,
        args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        extracted = BrowserWorkflowPolicy.extract_chrome_call(tool_name, args)
        if extracted is None or extracted[0] != "chrome_screenshot":
            return GateVerdict(True)
        raw_save = str(extracted[1].get("savePath") or "").strip().strip('"')
        if not raw_save:
            return GateVerdict(True)

        cwd = str(payload.get("cwd") or "").strip()
        if not cwd:
            return GateVerdict(True)
        resolved = resolve_tool_path(raw_save, cwd)
        raw_user = str(payload.get("lastUserInput") or "")
        if cls.user_requested_saved_screenshot(raw_user, resolved):
            return GateVerdict(True)

        tmp_roots = _system_temp_roots()
        real_cwd_low = _norm_slash(os.path.realpath(os.path.expanduser(cwd))).rstrip("/").lower()
        abs_cwd_low = _norm_slash(os.path.abspath(os.path.expanduser(cwd))).rstrip("/").lower()
        if len(real_cwd_low) <= 4 or real_cwd_low in tmp_roots or abs_cwd_low in tmp_roots:
            return GateVerdict(True)

        low_real = _resolve_planned_real_path(resolved).lower()
        real_gemini_low = _resolve_planned_real_path(os.path.expanduser("~/.gemini")).rstrip("/").lower()
        brain_root, active_cid = cls._extract_brain_context(str(payload.get("transcriptPath") or ""))
        if real_gemini_low and (low_real == real_gemini_low or low_real.startswith(real_gemini_low + "/")):
            return GateVerdict(True)
        if brain_root:
            real_brain_low = _resolve_planned_real_path(brain_root).rstrip("/").lower()
            if real_brain_low and low_real.startswith(real_brain_low + "/"):
                return GateVerdict(True)

        if low_real.startswith(real_cwd_low + "/"):
            suggested_dir = (
                f"{brain_root}/{active_cid}/scratch"
                if brain_root and active_cid
                else os.path.join(tempfile.gettempdir(), "scratch")
            )
            suggested = f"{_norm_slash(suggested_dir)}/{os.path.basename(resolved)}"
            return GateVerdict(
                False,
                f"WORKSPACE SCREENSHOT HYGIENE GATE: Refusing to save temporary chrome_screenshot inside the "
                f"project workspace ('{os.path.basename(resolved)}'). Write temporary inspection/QA screenshots "
                f"to '{suggested}' so repositories stay clean and captures are auto-deleted after verification.",
            )
        return GateVerdict(True)

    @classmethod
    def finalize_turn_allow(
        cls,
        *,
        needs_chrome_detach: bool,
        active_chrome_tabs: set[int],
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        transcript_path: str,
        cwd: str = "",
        is_worker: bool = False,
    ) -> dict[str, str]:
        if not cls.has_pending_turn_async_work(turn_steps):
            if needs_chrome_detach and not is_worker:
                BrowserWorkflowPolicy.auto_detach_turn_tabs(active_chrome_tabs, transcript_path)
            cls.cleanup_on_turn_allow(
                turn_steps, raw_user_input, transcript_path, cwd=cwd, is_worker=is_worker
            )
        return {"decision": "allow"}

    @classmethod
    def cleanup_on_turn_allow(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        transcript_path: str,
        *,
        cwd: str = "",
        is_worker: bool = False,
        idle_ttl_seconds: int = IDLE_SCRATCH_TTL_SECONDS,
    ) -> int:
        full_steps = cls._expand_pre_checkpoint_turn_steps(turn_steps, transcript_path)
        if cls.has_pending_turn_async_work(full_steps):
            return 0

        deleted = 0
        brain_root, active_cid = cls._extract_brain_context(transcript_path)
        if full_steps and not cls.user_requested_saved_screenshot(raw_user_input):
            candidates = cls._collect_turn_screenshot_paths(full_steps, transcript_path, cwd=cwd)
            if candidates:
                preserved_blob = cls._build_preserved_reference_blob(full_steps, brain_root, active_cid)
                for cand in candidates:
                    if cls._should_unlink_turn_capture(
                        cand,
                        preserved_blob=preserved_blob,
                        raw_user_input=raw_user_input,
                        brain_root=brain_root,
                        active_cid=active_cid,
                    ):
                        deleted += cls._unlink_and_prune_scratch(cand)

        if not is_worker and brain_root:
            deleted += cls.sweep_stale_brain_scratch(
                brain_root,
                active_cid=active_cid,
                ttl_seconds=idle_ttl_seconds,
            )
        return deleted

    @classmethod
    def sweep_stale_brain_scratch(
        cls,
        brain_root: str,
        *,
        active_cid: str = "",
        ttl_seconds: int = IDLE_SCRATCH_TTL_SECONDS,
        now: float | None = None,
    ) -> int:
        if not brain_root or os.path.islink(brain_root) or not os.path.isdir(brain_root):
            return 0
        now_ts = time.time() if now is None else now
        cutoff = now_ts - max(60, ttl_seconds)
        active_low = (active_cid or "").lower()
        removed = 0
        scanned = 0
        try:
            entries = list(os.scandir(brain_root))
        except OSError:
            return 0

        for entry in entries:
            if scanned >= MAX_IDLE_SWEEP_CONV_DIRS:
                break
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            cid = entry.name
            if cid.lower() == active_low or not UUID_DIR_RE.match(cid):
                continue
            scratch_dir = os.path.join(entry.path, "scratch")
            if os.path.islink(scratch_dir) or not os.path.isdir(scratch_dir):
                continue
            scanned += 1
            if not cls._is_conversation_idle(entry.path, cutoff):
                continue
            preserved_blob = cls._read_conversation_preserved_refs(entry.path)
            removed += cls._sweep_single_scratch_tree(scratch_dir, cutoff, preserved_blob)
        return removed

    @staticmethod
    def _extract_brain_context(transcript_path: str) -> tuple[str, str]:
        if not transcript_path:
            return ("", "")
        expanded = _norm_slash(os.path.abspath(os.path.expanduser(transcript_path)))
        match = BRAIN_UUID_RE.search(expanded)
        if not match:
            return ("", "")
        cid = match.group(1)
        prefix = expanded[: match.start()] + "/brain"
        return (prefix, cid)

    @staticmethod
    def _expand_pre_checkpoint_turn_steps(
        turn_steps: list[dict[str, Any]],
        transcript_path: str,
    ) -> list[dict[str, Any]]:
        if not turn_steps or not transcript_path:
            return turn_steps
        if not any(s.get("type") == "CHECKPOINT" for s in turn_steps):
            return turn_steps
        full_path = os.path.join(os.path.dirname(os.path.expanduser(transcript_path)), "transcript_full.jsonl")
        if os.path.islink(full_path) or not os.path.isfile(full_path):
            return turn_steps
        try:
            size = os.path.getsize(full_path)
            with open(full_path, "rb") as fh:
                if size > MAX_FULL_TURN_TAIL_BYTES:
                    fh.seek(size - MAX_FULL_TURN_TAIL_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return turn_steps
        parsed: list[dict[str, Any]] = []
        last_user = -1
        for raw in lines:
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(obj, dict):
                parsed.append(obj)
                if is_user_turn_boundary(obj):
                    last_user = len(parsed) - 1
        if last_user >= 0:
            return parsed[last_user + 1 :]
        return parsed if parsed else turn_steps

    @staticmethod
    def _collect_turn_screenshot_paths(
        turn_steps: list[dict[str, Any]],
        transcript_path: str,
        *,
        cwd: str = "",
    ) -> list[str]:
        rehydrated = rehydrate_truncated_steps(turn_steps, transcript_path, needed_fields=("tool_calls", "content"))
        collected: list[str] = []
        seen: set[str] = set()
        pending_screenshot_slots: list[bool] = []
        for step in rehydrated:
            stype = step.get("type")
            if stype == "GENERIC":
                is_shot_slot = pending_screenshot_slots.pop(0) if pending_screenshot_slots else False
                if not is_shot_slot:
                    continue
                content = str(step.get("content") or "")
                if "<untrusted_webpage_content>" in content:
                    continue
                for match in SAVED_SCREENSHOT_OUT_RE.finditer(content):
                    resolved = resolve_tool_path(match.group(1).strip(), cwd)
                    if resolved and resolved not in seen:
                        seen.add(resolved)
                        collected.append(resolved)
                continue
            if stype != "PLANNER_RESPONSE":
                continue
            pending_screenshot_slots.clear()
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    pending_screenshot_slots.append(False)
                    continue
                extracted = BrowserWorkflowPolicy.extract_chrome_call(
                    str(tc.get("name") or ""),
                    unwrap_transcript_args(tc.get("args")),
                )
                is_shot = extracted is not None and extracted[0] == "chrome_screenshot"
                pending_screenshot_slots.append(is_shot)
                if not is_shot or extracted is None:
                    continue
                raw_save = str(extracted[1].get("savePath") or "").strip().strip('"')
                if raw_save:
                    resolved = resolve_tool_path(raw_save, cwd)
                    if resolved and resolved not in seen:
                        seen.add(resolved)
                        collected.append(resolved)
        return collected

    @classmethod
    def _build_preserved_reference_blob(
        cls,
        turn_steps: list[dict[str, Any]],
        brain_root: str,
        active_cid: str,
    ) -> str:
        chunks: list[str] = []
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE" and str(step.get("content") or "").strip():
                chunks.append(str(step.get("content") or ""))
                break
        for step in turn_steps:
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                if tname in ("send_message", "finish", "write_file", "edit_file"):
                    chunks.append(json.dumps(tc.get("args") or {}, ensure_ascii=False))
        if brain_root and active_cid:
            chunks.append(cls._read_conversation_preserved_refs(os.path.join(brain_root, active_cid)))
        return "\n".join(c for c in chunks if c).lower()

    @classmethod
    def _read_conversation_preserved_refs(cls, conv_dir: str) -> str:
        if not conv_dir or os.path.islink(conv_dir) or not os.path.isdir(conv_dir):
            return ""
        parts: list[str] = []
        try:
            for entry in os.scandir(conv_dir):
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    continue
                if not entry.name.lower().endswith((".md", ".html", ".htm")):
                    continue
                if entry.stat(follow_symlinks=False).st_size <= MAX_ARTIFACT_DOC_BYTES:
                    with open(entry.path, "r", encoding="utf-8", errors="replace") as fh:
                        parts.append(fh.read())
        except OSError:
            pass
        tr_path = os.path.join(conv_dir, ".system_generated", "logs", "transcript.jsonl")
        parts.append(cls._read_terminal_planner_replies(tr_path))
        return "\n".join(p for p in parts if p).lower()

    @staticmethod
    def _read_terminal_planner_replies(transcript_path: str) -> str:
        try:
            if os.path.islink(transcript_path) or not os.path.isfile(transcript_path):
                return ""
            size = os.path.getsize(transcript_path)
            with open(transcript_path, "rb") as fh:
                if size > MAX_TRANSCRIPT_REF_TAIL_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_REF_TAIL_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        replies: list[str] = []
        for raw in lines:
            if '"PLANNER_RESPONSE"' not in raw:
                continue
            try:
                obj = json.loads(raw)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(obj, dict) and obj.get("type") == "PLANNER_RESPONSE" and not obj.get("tool_calls"):
                txt = str(obj.get("content") or "").strip()
                if txt:
                    replies.append(txt)
        return "\n".join(replies)

    @classmethod
    def _should_unlink_turn_capture(
        cls,
        candidate_path: str,
        *,
        preserved_blob: str,
        raw_user_input: str,
        brain_root: str,
        active_cid: str,
    ) -> bool:
        ext = os.path.splitext(candidate_path)[1].lower()
        if ext not in SCREENSHOT_SUFFIXES or not is_safe_regular_file(candidate_path):
            return False
        if cls.user_requested_saved_screenshot(raw_user_input, candidate_path):
            return False

        parent_dir = os.path.dirname(os.path.abspath(candidate_path))
        if not os.path.isdir(parent_dir):
            return False
        real_parent = _norm_slash(os.path.realpath(parent_dir)).rstrip("/")
        base_name = os.path.basename(candidate_path)
        low_real = f"{real_parent}/{base_name}".lower()

        for seg in PROTECTED_BRAIN_SEGMENTS:
            if seg.lower() in low_real:
                return False

        if _is_basename_referenced(base_name, preserved_blob):
            return False

        return cls._is_ephemeral_real_location(candidate_path, low_real, brain_root, active_cid)

    @staticmethod
    def _is_ephemeral_real_location(
        raw_candidate: str,
        low_real: str,
        brain_root: str,
        active_cid: str,
    ) -> bool:
        if brain_root and active_cid:
            conv_dir = os.path.join(brain_root, active_cid)
            if os.path.isdir(conv_dir) and not os.path.islink(conv_dir):
                real_conv_prefix = _norm_slash(os.path.realpath(conv_dir)).rstrip("/").lower()
                if low_real.startswith(real_conv_prefix + "/scratch/"):
                    return _has_no_inner_symlinks(raw_candidate, real_conv_prefix)
                if os.path.dirname(low_real) == real_conv_prefix:
                    return _has_no_inner_symlinks(raw_candidate, real_conv_prefix)
        if BRAIN_UUID_RE.search(low_real) or BRAIN_UUID_RE.search(_norm_slash(os.path.abspath(raw_candidate)).lower()):
            return False
        for tmp_root in _system_temp_roots():
            if low_real.startswith(tmp_root + "/") and _has_no_inner_symlinks(raw_candidate, tmp_root):
                return True
        return False

    @staticmethod
    def _is_conversation_idle(conv_dir: str, cutoff_ts: float) -> bool:
        logs_dir = os.path.join(conv_dir, ".system_generated", "logs")
        checked = False
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            fpath = os.path.join(logs_dir, fname)
            try:
                if not os.path.islink(fpath) and os.path.isfile(fpath):
                    checked = True
                    if os.path.getmtime(fpath) > cutoff_ts:
                        return False
            except OSError:
                return False
        if checked:
            return True
        try:
            return os.path.getmtime(conv_dir) <= cutoff_ts
        except OSError:
            return False

    @classmethod
    def _sweep_single_scratch_tree(cls, scratch_dir: str, cutoff_ts: float, preserved_blob: str) -> int:
        deleted = 0
        subdirs: list[str] = []
        stack = [scratch_dir]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                    subdirs.append(entry.path)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                ext = os.path.splitext(entry.name)[1].lower()
                if ext not in SCREENSHOT_SUFFIXES:
                    continue
                if _is_basename_referenced(entry.name, preserved_blob):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_mtime <= cutoff_ts and is_safe_regular_file(entry.path):
                    try:
                        os.unlink(entry.path)
                        deleted += 1
                    except OSError:
                        continue
        for sub in sorted(subdirs, key=len, reverse=True):
            try:
                os.rmdir(sub)
            except OSError:
                pass
        try:
            os.rmdir(scratch_dir)
        except OSError:
            pass
        return deleted

    @staticmethod
    def _unlink_and_prune_scratch(target_path: str) -> int:
        try:
            os.unlink(target_path)
        except OSError:
            return 0
        parent = os.path.dirname(os.path.abspath(target_path))
        for _ in range(4):
            if os.path.islink(parent):
                break
            norm_p = _norm_slash(parent).lower()
            if not (norm_p.endswith("/scratch") or "/scratch/" in norm_p):
                break
            try:
                os.rmdir(parent)
            except OSError:
                break
            parent = os.path.dirname(parent)
        return 1
