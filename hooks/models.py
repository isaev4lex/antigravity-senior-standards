"""Shared data models, transcript rehydration, arg unwrapping, and stdio JSON helpers."""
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
MAX_FULL_TRANSCRIPT_TAIL_BYTES = 12 * 1024 * 1024
NUMERIC_ARG_KEYS = frozenset(
    {
        "tabId",
        "StartLine",
        "EndLine",
        "ByteOffset",
        "DurationSeconds",
        "WaitMsBeforeAsync",
        "NotificationTimeoutSeconds",
        "MaxIterations",
        "index",
        "deltaY",
        "timeoutMs",
        "maxChars",
        "limit",
        "n",
    }
)


def is_user_turn_boundary(step: dict[str, Any]) -> bool:
    return step.get("type") == "USER_INPUT" and step.get("source") in USER_TURN_SOURCES


def parse_truncated_fields(raw_tf: Any) -> set[str]:
    if not raw_tf:
        return set()
    if isinstance(raw_tf, (list, tuple, set)):
        return {str(x).strip(" '\"") for x in raw_tf if x}
    if isinstance(raw_tf, str):
        inner = raw_tf.strip().strip("[]")
        if not inner:
            return set()
        return {part.strip(" '\"") for part in inner.split(",") if part.strip(" '\"")}
    return set()


def _read_first_json_step(path: str) -> dict[str, Any] | None:
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            for _ in range(16):
                raw = fh.readline(524288)
                if not raw:
                    return None
                stripped = raw.strip()
                if not stripped:
                    continue
                parsed = json.loads(stripped.decode("utf-8", errors="replace"))
                return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None
    return None


def is_background_worker_agent(raw_user_input: str = "", transcript_path: str = "") -> bool:
    if raw_user_input and WORKFLOW_FINISH_PROMPT_MARKER in raw_user_input:
        return True
    if not transcript_path:
        return False
    expanded = os.path.expanduser(transcript_path)
    first = _read_first_json_step(expanded)
    if not first:
        return False
    if first.get("type") == "USER_INPUT":
        if "content" in parse_truncated_fields(first.get("truncated_fields")):
            full_path = os.path.join(os.path.dirname(expanded), "transcript_full.jsonl")
            full_first = _read_first_json_step(full_path)
            if full_first and full_first.get("type") == "USER_INPUT":
                first = full_first
        return WORKFLOW_FINISH_PROMPT_MARKER in str(first.get("content") or "")
    if first.get("type") == "SYSTEM_MESSAGE":
        return bool(SUBAGENT_SENDER_RE.search(str(first.get("content") or "")))
    return False


def has_completed_workflow_finish(turn_steps: list[dict[str, Any]]) -> bool:
    for step in reversed(turn_steps):
        if step.get("type") == "GENERIC" and WORKFLOW_FINISHED_GENERIC_MARKER in str(step.get("content") or ""):
            return True
    return False


def resolve_tool_path(raw_path: str, cwd: str = "") -> str:
    if not raw_path:
        return ""
    expanded = os.path.expanduser(raw_path.strip())
    if not os.path.isabs(expanded) and cwd:
        return os.path.abspath(os.path.join(os.path.expanduser(cwd), expanded))
    return os.path.abspath(expanded)


def unwrap_transcript_args(raw_args: Any) -> dict[str, Any]:
    if not isinstance(raw_args, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in raw_args.items():
        if isinstance(v, str):
            s = v.strip()
            if s in ("true", "false", "null") or (
                len(s) >= 2
                and ((s[0] == '"' and s[-1] == '"') or (s[0] == "[" and s[-1] == "]") or (s[0] == "{" and s[-1] == "}"))
            ):
                try:
                    out[k] = json.loads(s)
                    continue
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
            elif k in NUMERIC_ARG_KEYS and re.fullmatch(r"-?\d+", s):
                try:
                    out[k] = int(s)
                    continue
                except ValueError:
                    pass
        out[k] = v
    return out


def rehydrate_truncated_steps(
    steps: list[dict[str, Any]],
    transcript_path: str,
    needed_fields: tuple[str, ...] = ("content", "tool_calls"),
) -> list[dict[str, Any]]:
    """Restores fields truncated in transcript.jsonl from transcript_full.jsonl when needed."""
    needed = set(needed_fields)
    wanted = {
        s.get("step_index")
        for s in steps
        if s.get("step_index") is not None and (parse_truncated_fields(s.get("truncated_fields")) & needed)
    }
    if not wanted or not transcript_path:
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
            raw_lines = fh.read().splitlines()
    except OSError:
        return steps

    byte_markers = tuple(
        m.encode("ascii")
        for si in wanted
        for m in (f'"step_index": {si},', f'"step_index":{si},')
    )
    full_by_idx: dict[Any, dict[str, Any]] = {}
    for raw_line in raw_lines:
        head = raw_line[:48]
        if not any(m in head for m in byte_markers):
            continue
        try:
            obj = json.loads(raw_line.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict) and obj.get("step_index") in wanted:
            full_by_idx[obj["step_index"]] = obj
    if not full_by_idx:
        return steps
    return [full_by_idx.get(s.get("step_index"), s) if s.get("step_index") in full_by_idx else s for s in steps]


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
