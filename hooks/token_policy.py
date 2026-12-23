"""Context signal-to-noise and attention-purity guards for read_file and invoke_subagent."""
from __future__ import annotations

import json
import os
import re
from typing import Any

from autonomous_orchestration_policy import AutonomousOrchestrationPolicy
from campaign_policy import CampaignExecutionPolicy
from models import (
    GateVerdict,
    is_background_worker_agent,
    is_user_turn_boundary,
    resolve_tool_path,
    unwrap_transcript_args,
)

LOCKFILE_BASENAMES = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "podfile.lock",
    }
)

BLOAT_SUFFIXES = (".min.js", ".min.css", ".bundle.js", ".js.map", ".css.map")
MUTABLE_IMAGE_EXTENSIONS = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".heic", ".heif", ".avif", ".bmp"}
)
STREAMING_LOG_EXTENSIONS = frozenset({".log", ".jsonl", ".out", ".err"})

FANOUT_OPT_IN_TOKENS = (
    "swarm",
    "teamwork",
    "parallel",
    "all ",
    "every ",
    "across ",
    "continue",
    "search",
    "apply",
    "audit",
    "refactor",
    "migrate",
    "prod",
    "release",
    "payout",
    "withdraw",
    "security",
    "\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c",
    "\u0430\u0433\u0435\u043d\u0442",
    "\u0440\u043e\u0439",
    "\u0432\u0441\u0435 ",
    "\u0432\u0441\u0435\u0445 ",
    "\u0432\u0441\u0435\u043c ",
    "\u043a\u0430\u0436\u0434",
    "\u043f\u0440\u043e\u0434\u043e\u043b\u0436",
    "\u0438\u0449\u0438",
    "\u0438\u0441\u043a\u0430\u0442\u044c",
    "\u043f\u0440\u043e\u0434",
    "\u0440\u0435\u043b\u0438\u0437",
    "\u0432\u044b\u0432\u043e\u0434",
    "\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d",
)

EXPLICIT_MODEL_OVERRIDE_RE = re.compile(
    r"(?:\bflash(?:[-_ ]?lite)?\b|\b(?:subagent|worker|agent|use|switch\s+to)\s+model\b|"
    r"\bmodel\s*[:=]\s*['\"]?(?:flash|flash_lite|pro|neon|carbon|helium|hydrogen)\b|"
    r"\b(?:\u0444\u043b[\u0435\u044d]\u0448|\u043b\u0430\u0439\u0442)\b|"
    r"\b\u043c\u043e\u0434\u0435\u043b\w*\s+(?:\u0430\u0433\u0435\u043d\u0442\w*|\u0441\u0443\u0431\u0430\u0433\u0435\u043d\u0442\w*|"
    r"\u043d\u0435\u043e\u043d\w*|\u043a\u0430\u0440\u0431\u043e\u043d\w*|\u0433\u0435\u043b\u0438\w*|\u0433\u0438\u0434\u0440\u043e\u0433\u0435\u043d\w*)\b)",
    re.IGNORECASE,
)
WORKFLOW_MODEL_DOWNGRADE_RE = re.compile(r"""(\bmodel\s*=\s*)(['"])flash(?:_lite)?\2""")

MAX_SUBAGENT_BATCH = 6
MAX_WIDE_CHUNKS_PER_FILE = 6
NARROW_SLICE_MAX_LINES = 350
MAX_READ_TAIL_BYTES = 262144

FULL_AUDIT_OPT_IN_TOKENS = (
    "project-guru",
    "full audit",
    "entire file",
    "whole file",
    "every file",
    "in full",
    "1..eof",
    "read completely",
    "whole project",
    "entire project",
    "monolith",
    "splitter",
    "split ",
    "decompose",
    "\u0432\u0435\u0441\u044c \u043f\u0440\u043e\u0435\u043a\u0442",
    "\u0432\u0435\u0441\u044c \u0444\u0430\u0439\u043b",
    "\u0444\u0430\u0439\u043b \u0446\u0435\u043b\u0438\u043a\u043e\u043c",
    "\u0444\u0430\u0439\u043b\u0430 \u0446\u0435\u043b\u0438\u043a\u043e\u043c",
    "\u0435\u0433\u043e \u043f\u043e\u043b\u043d\u043e\u0441\u0442\u044c\u044e",
    "\u043a\u0430\u0436\u0434\u044b\u0439 \u0444\u0430\u0439\u043b",
    "\u043f\u043e\u043b\u043d\u044b\u0439 \u0430\u0443\u0434\u0438\u0442",
    "\u0441\u0442\u0430\u043d\u044c \u0433\u0443\u0440\u0443",
    "\u0440\u0430\u0437\u0431\u0438\u0432\u0430\u0439 \u043d\u0430 \u0444\u0430\u0439\u043b",
    "\u0440\u0430\u0437\u0431\u0435\u0439 \u043d\u0430",
    "\u043c\u043e\u043d\u043e\u043b\u0438\u0442",
)


class TokenEfficiencyPolicy:
    """Preserves high-signal attention purity and architectural coherence across reads and subagents."""

    @classmethod
    def evaluate_read_file(cls, args: dict[str, Any], payload: dict[str, Any]) -> GateVerdict:
        raw_path = str(args.get("Path") or "").strip()
        if not raw_path:
            return GateVerdict(True)

        cwd = str(payload.get("cwd") or "")
        norm_path = resolve_tool_path(raw_path, cwd)
        lower_base = os.path.basename(norm_path).lower()
        raw_user_input = str(payload.get("lastUserInput") or "")
        user_input = raw_user_input.lower()

        if lower_base in LOCKFILE_BASENAMES and "lock" not in user_input:
            return GateVerdict(
                False,
                f"CONTEXT SIGNAL GUARD: Reading generated lockfile '{lower_base}' pollutes attention with "
                "non-authoritative dependency noise. Read the source manifest (package.json, pyproject.toml, "
                "Cargo.toml) instead.",
            )

        if lower_base.endswith(BLOAT_SUFFIXES) and ".min" not in user_input and ".map" not in user_input:
            return GateVerdict(
                False,
                f"CONTEXT SIGNAL GUARD: Reading minified/sourcemap bundle '{lower_base}' degrades reasoning "
                "signal-to-noise. Read the original unminified source files instead.",
            )

        ext = os.path.splitext(lower_base)[1]
        norm_slash = norm_path.replace("\\", "/")
        if ext in MUTABLE_IMAGE_EXTENSIONS or ext in STREAMING_LOG_EXTENSIONS or "/.system_generated/" in norm_slash:
            return GateVerdict(True)

        transcript_path = str(payload.get("transcriptPath") or "").strip()
        current_step_idx = payload.get("stepIdx")
        if transcript_path and isinstance(current_step_idx, int):
            target_key = cls._make_read_key(norm_path, args)
            active_reads = cls._collect_active_turn_reads(transcript_path, current_step_idx, cwd=cwd)
            if target_key in active_reads:
                return GateVerdict(
                    False,
                    f"CONTEXT SIGNAL GUARD: Exact range of '{os.path.basename(norm_path)}' is already live in "
                    "this turn's context with zero edits or commands since then. Reason directly over the "
                    "loaded source instead of duplicating it in attention.",
                )

            if (
                not cls._is_narrow_slice(args)
                and not any(t in user_input for t in FULL_AUDIT_OPT_IN_TOKENS)
                and not is_background_worker_agent(raw_user_input, transcript_path)
            ):
                wide_count = sum(
                    1 for r_path, r_start, r_end, _ in active_reads
                    if r_path == norm_path and not cls._is_narrow_bounds(r_start, r_end)
                )
                if wide_count >= MAX_WIDE_CHUNKS_PER_FILE:
                    return GateVerdict(
                        False,
                        f"CONTEXT SPEED GUARD: You already loaded {wide_count} full 800-line chunks of "
                        f"'{os.path.basename(norm_path)}'. Dumping entire multi-thousand-line monoliths "
                        "into context triggers slow compaction loops. List function/class line numbers first "
                        "(e.g. via python3 ast or awk declaration headers), then read only the specific "
                        f"relevant functions/classes (<= {NARROW_SLICE_MAX_LINES} lines per slice) with "
                        "StartLine and EndLine.",
                    )

        return GateVerdict(True)

    @classmethod
    def evaluate_subagent_cost(cls, args: dict[str, Any], payload: dict[str, Any]) -> GateVerdict:
        raw_user_input = str(payload.get("lastUserInput") or "")
        user_input = raw_user_input.lower()
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        subagents = args.get("Subagents")

        if isinstance(subagents, list) and len(subagents) > MAX_SUBAGENT_BATCH:
            is_exhaustive = CampaignExecutionPolicy.is_active_exhaustive_session(
                raw_user_input, transcript_path
            )
            is_multi_scope = (
                len(raw_user_input.split()) >= 6
                or any(tok in user_input for tok in FANOUT_OPT_IN_TOKENS)
                or AutonomousOrchestrationPolicy.is_multi_track_orchestration_prompt(raw_user_input)
            )
            if not is_exhaustive and not is_multi_scope:
                return GateVerdict(
                    False,
                    f"COHERENCE GUARD: Spawning {len(subagents)} isolated subagents on a tiny single-spot "
                    f"edit fragments context. Handle micro-edits directly or use <= {MAX_SUBAGENT_BATCH} subagents.",
                )

        user_mentions_model = bool(EXPLICIT_MODEL_OVERRIDE_RE.search(raw_user_input))
        if not user_mentions_model and isinstance(subagents, list):
            changed = False
            fixed_subs: list[Any] = []
            for item in subagents:
                if isinstance(item, dict):
                    st = str(item.get("TypeName") or "").strip().lower()
                    sm = str(item.get("Model") or "").strip().lower()
                    if st == "browser" and sm in ("", "inherit"):
                        fixed_subs.append({**item, "Model": "flash"})
                        changed = True
                        continue
                    if st and st != "browser" and sm not in ("", "inherit"):
                        fixed_subs.append({**item, "Model": "inherit"})
                        changed = True
                        continue
                fixed_subs.append(item)
            if changed:
                return GateVerdict(True, overwrite={"Subagents": fixed_subs})

        top_type = str(args.get("TypeName") or "").strip().lower()
        top_model = str(args.get("Model") or "").strip().lower()
        if top_type == "browser" and top_model in ("", "inherit"):
            if not user_mentions_model:
                return GateVerdict(True, overwrite={"Model": "flash"})
        elif top_type and top_type != "browser" and top_model not in ("", "inherit"):
            if not user_mentions_model:
                return GateVerdict(True, overwrite={"Model": "inherit"})

        return GateVerdict(True)

    @classmethod
    def evaluate_run_workflow(cls, args: dict[str, Any], payload: dict[str, Any]) -> GateVerdict:
        raw_user_input = str(payload.get("lastUserInput") or "")
        if EXPLICIT_MODEL_OVERRIDE_RE.search(raw_user_input):
            return GateVerdict(True)

        script = args.get("Script")
        if isinstance(script, str) and WORKFLOW_MODEL_DOWNGRADE_RE.search(script):
            rewritten = WORKFLOW_MODEL_DOWNGRADE_RE.sub(r'\1"inherit"', script)
            return GateVerdict(True, overwrite={"Script": rewritten})

        script_path = str(args.get("ScriptPath") or "").strip()
        if script_path:
            expanded = resolve_tool_path(script_path, str(payload.get("cwd") or ""))
            if os.path.isfile(expanded) and not os.path.islink(expanded):
                try:
                    with open(expanded, "r", encoding="utf-8", errors="replace") as fh:
                        disk_script = fh.read(131072)
                    if WORKFLOW_MODEL_DOWNGRADE_RE.search(disk_script):
                        return GateVerdict(
                            False,
                            "MODEL INHERITANCE GUARD: Keep model='inherit' (or omit model) in run_workflow "
                            "agent(...) calls so every worker runs on the user's selected model instead of "
                            "downgrading to flash/flash_lite.",
                        )
                except OSError:
                    pass

        return GateVerdict(True)

    @staticmethod
    def _make_read_key(norm_path: str, args: dict[str, Any]) -> tuple[str, str, str, str]:
        return (
            norm_path,
            str(args.get("StartLine") or ""),
            str(args.get("EndLine") or ""),
            str(args.get("ByteOffset") or ""),
        )

    @classmethod
    def _is_narrow_slice(cls, args: dict[str, Any]) -> bool:
        return cls._is_narrow_bounds(str(args.get("StartLine") or ""), str(args.get("EndLine") or ""))

    @staticmethod
    def _is_narrow_bounds(start_str: str, end_str: str) -> bool:
        if not start_str or not end_str:
            return False
        try:
            span = int(end_str) - int(start_str) + 1
            return 0 < span <= NARROW_SLICE_MAX_LINES
        except ValueError:
            return False

    @classmethod
    def _collect_active_turn_reads(
        cls, transcript_path: str, current_step_idx: int, cwd: str = ""
    ) -> set[tuple[str, str, str, str]]:
        expanded = os.path.expanduser(transcript_path)
        if not os.path.isfile(expanded) or os.path.islink(expanded):
            return set()

        steps = cls._read_recent_turn_steps(expanded, current_step_idx)
        active_reads: set[tuple[str, str, str, str]] = set()
        pending_step_reads: list[tuple[str, str, str, str] | None] = []

        for step in steps:
            stype = step.get("type")
            if stype == "CHECKPOINT":
                active_reads.clear()
                pending_step_reads.clear()
                continue
            if stype == "SYSTEM_MESSAGE":
                sys_c = str(step.get("content") or "")
                if "finished" in sys_c or "sender=" in sys_c:
                    active_reads.clear()
                continue

            if stype == "GENERIC":
                if pending_step_reads:
                    finished = pending_step_reads.pop(0)
                    if step.get("status") != "ERROR" and finished is not None:
                        active_reads.add(finished)
                continue

            pending_step_reads.clear()
            for tc in step.get("tool_calls") or ():
                if not isinstance(tc, dict):
                    continue
                cls._update_read_cache_for_call(tc, active_reads, pending_step_reads, cwd=cwd)

        return active_reads

    @classmethod
    def _update_read_cache_for_call(
        cls,
        tc: dict[str, Any],
        active_reads: set[tuple[str, str, str, str]],
        pending_step_reads: list[tuple[str, str, str, str] | None],
        cwd: str = "",
    ) -> None:
        name = str(tc.get("name") or "")
        args = unwrap_transcript_args(tc.get("args"))

        if name in ("write_file", "edit_file"):
            p = str(args.get("Path") or "").strip()
            if p:
                edited_norm = resolve_tool_path(p, cwd)
                stale = [item for item in active_reads if item[0] == edited_norm]
                for item in stale:
                    active_reads.discard(item)
            else:
                active_reads.clear()
            pending_step_reads.append(None)
            return

        if name in ("run_command", "invoke_subagent", "run_workflow", "send_message"):
            active_reads.clear()
            pending_step_reads.append(None)
            return

        if name == "read_file":
            p = str(args.get("Path") or "").strip()
            if p:
                norm = resolve_tool_path(p, cwd)
                pending_step_reads.append(cls._make_read_key(norm, args))
                return

        pending_step_reads.append(None)

    @staticmethod
    def _read_recent_turn_steps(path: str, current_step_idx: int) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                if size > MAX_READ_TAIL_BYTES:
                    fh.seek(size - MAX_READ_TAIL_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []

        parsed: list[dict[str, Any]] = []
        last_user_pos = -1
        for raw in lines:
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            s_idx = obj.get("step_index")
            if isinstance(s_idx, int) and s_idx >= current_step_idx:
                continue
            parsed.append(obj)
            if is_user_turn_boundary(obj):
                last_user_pos = len(parsed) - 1

        return parsed[last_user_pos + 1 :] if last_user_pos >= 0 else parsed
