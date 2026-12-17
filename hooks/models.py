"""Shared data models and JSON stdio I/O helpers for Senior Standards lifecycle hooks."""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Any

EM_DASH_CHAR = chr(0x2014)
USER_TURN_SOURCES = frozenset({"USER_EXPLICIT", "SYSTEM_SDK"})
WORKFLOW_FINISH_PROMPT_MARKER = "When you are done, call the finish tool with your result."
WORKFLOW_FINISHED_GENERIC_MARKER = "Task is complete. Summarize what you did and do not call any more tools."
SUBAGENT_SENDER_RE = re.compile(
    r"\bsender=[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)


def is_user_turn_boundary(step: dict[str, Any]) -> bool:
    return step.get("type") == "USER_INPUT" and step.get("source") in USER_TURN_SOURCES


def is_background_worker_agent(raw_user_input: str = "", transcript_path: str = "") -> bool:
    if raw_user_input and WORKFLOW_FINISH_PROMPT_MARKER in raw_user_input:
        return True
    if not transcript_path:
        return False
    expanded = os.path.expanduser(transcript_path)
    try:
        if os.path.islink(expanded) or not os.path.isfile(expanded):
            return False
        with open(expanded, "rb") as fh:
            head = fh.read(4096).decode("utf-8", errors="replace")
        for line in head.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            first = json.loads(stripped)
            if not isinstance(first, dict):
                return False
            if first.get("type") == "USER_INPUT":
                return WORKFLOW_FINISH_PROMPT_MARKER in str(first.get("content") or "")
            if first.get("type") == "SYSTEM_MESSAGE":
                return bool(SUBAGENT_SENDER_RE.search(str(first.get("content") or "")))
            return False
    except Exception:
        return False
    return False


def has_completed_workflow_finish(turn_steps: list[dict[str, Any]]) -> bool:
    for step in reversed(turn_steps):
        if step.get("type") == "GENERIC" and WORKFLOW_FINISHED_GENERIC_MARKER in str(step.get("content") or ""):
            return True
    return False


MAX_FULL_TRANSCRIPT_TAIL_BYTES = 12 * 1024 * 1024


def rehydrate_truncated_steps(steps: list[dict[str, Any]], transcript_path: str) -> list[dict[str, Any]]:
    """Restores fields the compact transcript truncated, using transcript_full.jsonl from the same folder."""
    wanted = {s.get("step_index") for s in steps if s.get("truncated_fields") and s.get("step_index") is not None}
    if not wanted:
        return steps
    full_path = os.path.join(os.path.dirname(os.path.expanduser(transcript_path)), "transcript_full.jsonl")
    try:
        if os.path.islink(full_path) or not os.path.isfile(full_path):
            return steps
        size = os.path.getsize(full_path)
        with open(full_path, "rb") as fh:
            if size > MAX_FULL_TRANSCRIPT_TAIL_BYTES:
                fh.seek(size - MAX_FULL_TRANSCRIPT_TAIL_BYTES)
                fh.readline()
            raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return steps
    markers = {f'"step_index": {si},': si for si in wanted} | {f'"step_index":{si},': si for si in wanted}
    full_by_idx: dict[Any, dict[str, Any]] = {}
    for line in raw_lines:
        head = line[:40]
        if not any(m in head for m in markers):
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict) and obj.get("step_index") in wanted:
            full_by_idx[obj["step_index"]] = obj
    if not full_by_idx:
        return steps
    return [full_by_idx.get(s.get("step_index"), s) if s.get("truncated_fields") else s for s in steps]


@dataclass(frozen=True)
class GateVerdict:
    allowed: bool
    reason: str = ""
    overwrite: dict[str, Any] | None = None


class HookPayloadReader:
    """Safely parses JSON hook payloads from stdin and writes JSON decisions to stdout."""

    @staticmethod
    def read_stdin() -> dict[str, Any]:
        try:
            raw = sys.stdin.read()
            if not raw.strip():
                return {}
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    @staticmethod
    def emit(obj: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()
