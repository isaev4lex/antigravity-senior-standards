"""Detects headless, CLI, and automation runtimes where update_steps/update_focus UI tools are undeclared."""
from __future__ import annotations

import json
import os
import re
from typing import Any

from models import parse_truncated_fields, rehydrate_truncated_steps
from turn_diff_tracker import is_safe_regular_file

PRIOR_PROGRESS_DENIAL_TAGS = (
    "STEP FOCUS GATE",
    "LIVE PROGRESS PLAN GATE",
    "LIVE FOCUS GATE",
)
GENERIC_ERR_PREFIX_RE = re.compile(
    r"^\s*(?:(?:Created|Completed)\s+At:[^\n]*\n\s*)*(?:Encountered\s+error\s+in\s+(?:tool|step)\s+execution:|"
    r"(?:tool\s+call\s+)?denied\s+by\s+pre-tool\s+hook\b)",
    re.IGNORECASE,
)
UNDECLARED_PROGRESS_TOOL_ERR_RE = re.compile(
    r"\b(?:update_steps|update_focus)\b[^\n]{0,120}\b(?:unknown\s+tool|not\s+(?:found|declared|available|defined)|"
    r"undeclared|unrecognized|no\s+such\s+tool|invalid\s+tool)\b|"
    r"\b(?:unknown\s+tool|tool\s+not\s+(?:found|declared|available)|unrecognized\s+tool|no\s+such\s+tool)\b"
    r"[^\n]{0,120}\b(?:update_steps|update_focus)\b",
    re.IGNORECASE,
)
MISSING_PROGRESS_TOOLS_THINKING_RE = re.compile(
    r"(?:"
    r"\b(?:tool\s+(?:declarations?|schemas?|definitions?|list)|available\s+tools|declared\s+toolset)\b"
    r"[^\n.!?]{0,95}\b(?:lack\w*|omit\w*|missing|without|do(?:es)?\s+not\s+(?:include|have|expose|contain)|"
    r"don'?t\s+(?:include|have|expose|contain)|doesn'?t\s+(?:include|have|expose|contain))\b"
    r"[^\n.!?]{0,95}\b(?:update_steps|update_focus|task[- ]tracking|step[- ]management|progress[- ](?:tracking|checklist))\b|"
    r"\b(?:missing|absent|unavailable|undeclared)\s+(?:native\s+)?(?:update_steps|update_focus|"
    r"task[- ]tracking\s+utilit\w*|step[- ]management\s+utilit\w*|checklist\s+update\s+utilit\w*)\b|"
    r"\b(?:update_steps|update_focus|task[- ]tracking\s+utilit\w*|step[- ]management\s+utilit\w*|"
    r"checklist\s+update\s+utilit\w*)(?:\s+(?:and|or|nor)\s+(?:update_steps|update_focus))?\b"
    r"[^\n.!?]{0,80}\b(?:(?:(?:is|are)\s+)?(?:missing|absent|unavailable|undeclared)|"
    r"(?:(?:is|are)\s+not|isn'?t|aren'?t|not)\s+(?:declared|available|defined|present|exposed|provided|supported|included|"
    r"in\s+(?:(?:the|my|our|this)\s+)?(?:(?:declared|available|active|current)\s+)?tool\w*))\b|"
    r"\b(?:do(?:es)?\s+not|don'?t|doesn'?t)\s+have\s+(?:an?\s+|the\s+|any\s+|native\s+)?(?:update_steps|update_focus)\b|"
    r"\b(?:no|neither)\s+(?:native\s+)?(?:update_steps|update_focus)\b[^\n.!?]{0,65}\b(?:tool\w*|declared|available|defined|exposed)\b"
    r")",
    re.IGNORECASE,
)
HEADLESS_PATH_MARKERS = ("/antigravity-cli/", "/sidecar_data/", "/.gemini/config/sidecars/")
MAX_SESSION_META_BYTES = 65536


def is_generic_tool_error(generic_step: dict[str, Any]) -> bool:
    if str(generic_step.get("status") or "").upper() == "ERROR" or bool(generic_step.get("error")):
        return True
    return bool(GENERIC_ERR_PREFIX_RE.match(str(generic_step.get("content") or "")))


def collect_batch_generics(turn_steps: list[dict[str, Any]], planner_idx: int, limit: int) -> list[dict[str, Any]]:
    generics: list[dict[str, Any]] = []
    probe = planner_idx + 1
    while probe < len(turn_steps) and len(generics) < limit:
        st = turn_steps[probe].get("type")
        if st == "GENERIC":
            generics.append(turn_steps[probe])
        elif st not in ("SYSTEM_MESSAGE", "CHECKPOINT"):
            break
        probe += 1
    return generics


def ever_called_progress_tool(
    turn_steps: list[dict[str, Any]],
    *,
    exclude_step: dict[str, Any] | None = None,
    prior_called: bool = False,
) -> bool:
    if prior_called:
        return True
    for idx, step in enumerate(turn_steps):
        if step is exclude_step or step.get("type") != "PLANNER_RESPONSE":
            continue
        tcs = [tc for tc in (step.get("tool_calls") or []) if isinstance(tc, dict)]
        if not tcs:
            continue
        generics = collect_batch_generics(turn_steps, idx, len(tcs))
        for pos, tc in enumerate(tcs):
            if pos < len(generics) and not is_generic_tool_error(generics[pos]):
                if str(tc.get("name") or "") in ("update_steps", "update_focus"):
                    return True
    return False


def step_signals_missing_progress_tools(step: dict[str, Any], transcript_path: str = "") -> bool:
    st = step.get("type")
    if st == "GENERIC" and is_generic_tool_error(step):
        err_blob = f"{step.get('error') or ''}\n{str(step.get('content') or '')[:600]}"
        return bool(UNDECLARED_PROGRESS_TOOL_ERR_RE.search(err_blob))
    if st == "PLANNER_RESPONSE":
        thinking = str(step.get("thinking") or "")
        if thinking and MISSING_PROGRESS_TOOLS_THINKING_RE.search(thinking):
            return True
        if "thinking" in parse_truncated_fields(step.get("truncated_fields")) and transcript_path:
            hydrated = rehydrate_truncated_steps([step], transcript_path, needed_fields=("thinking",))
            full_th = str(hydrated[0].get("thinking") or "") if hydrated else ""
            if full_th and MISSING_PROGRESS_TOOLS_THINKING_RE.search(full_th):
                return True
    return False


def runtime_lacks_progress_tools(
    payload: dict[str, Any],
    turn_steps: list[dict[str, Any]],
    transcript_path: str,
    *,
    exclude_step: dict[str, Any] | None = None,
    prior_called: bool = False,
    prior_lacks: bool = False,
) -> bool:
    raw_tools = payload.get("availableTools")
    if not isinstance(raw_tools, list):
        raw_tools = payload.get("tools")
    if isinstance(raw_tools, list) and raw_tools:
        declared = {
            (str(item.get("name") or "").strip() if isinstance(item, dict) else str(item).strip())
            for item in raw_tools
        }
        declared.discard("")
        if declared:
            return "update_steps" not in declared or "update_focus" not in declared

    if ever_called_progress_tool(turn_steps, exclude_step=exclude_step, prior_called=prior_called):
        return False

    raw_tags = payload.get("tags")
    if payload.get("headless") is True or (isinstance(raw_tags, list) and "automation" in raw_tags):
        return True

    norm_tx = transcript_path.replace("\\", "/")
    raw_art = str(payload.get("artifactDirectoryPath") or "").strip()
    hay = f"{norm_tx}\n{raw_art.replace(chr(92), '/')}\n{str(payload.get('cwd') or '').replace(chr(92), '/')}".lower()
    if any(marker in hay for marker in HEADLESS_PATH_MARKERS):
        return True

    art_dir = os.path.expanduser(raw_art) if raw_art else ""
    if not art_dir and "/.system_generated/" in norm_tx:
        art_dir = norm_tx.split("/.system_generated/", 1)[0]
    if art_dir:
        if is_safe_regular_file(os.path.join(art_dir, ".headless_session.json")):
            return True
        parent_meta = os.path.join(art_dir, ".parent_session.json")
        if is_safe_regular_file(parent_meta):
            try:
                if os.path.getsize(parent_meta) <= MAX_SESSION_META_BYTES:
                    with open(parent_meta, "r", encoding="utf-8") as fh:
                        meta_obj = json.load(fh)
                    if isinstance(meta_obj, dict) and (
                        meta_obj.get("headless") is True or meta_obj.get("hasProgressTools") is False
                    ):
                        return True
            except (OSError, ValueError, RecursionError):
                pass

    if prior_lacks:
        return True

    return any(step_signals_missing_progress_tools(step, transcript_path) for step in turn_steps)
