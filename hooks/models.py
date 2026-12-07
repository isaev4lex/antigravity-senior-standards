"""Shared data models and JSON stdio I/O helpers for Senior Standards lifecycle hooks."""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

EM_DASH_CHAR = chr(0x2014)
USER_TURN_SOURCES = frozenset({"USER_EXPLICIT", "SYSTEM_SDK"})


def is_user_turn_boundary(step: dict[str, Any]) -> bool:
    return step.get("type") == "USER_INPUT" and step.get("source") in USER_TURN_SOURCES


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
