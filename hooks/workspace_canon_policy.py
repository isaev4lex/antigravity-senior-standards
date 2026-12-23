"""
Workspace Design & Architecture Canon Auto-Discovery & Post-Compaction PreToolUse Guard:
1. Automatically preloads concise deduplicated excerpts of workspace canon files (`DESIGN.md`,
   `DESIGN_SYSTEM.md`, `STYLEGUIDE.md`, `UI_GUIDELINES.md`, `ARCHITECTURE.md`, `CONVENTIONS.md`)
   during PreInvocation when UI or architectural scope is detected.
2. Blocks blind coordinator UI edits in PreToolUse when a workspace Design Canon exists on disk
   inside `cwd` and has neither been read via `read_file` nor preloaded in full in the active
   post-compaction transcript window.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any

from models import (
    GateVerdict,
    is_background_worker_agent,
    rehydrate_truncated_steps,
    resolve_tool_path,
    unwrap_transcript_args,
)
from turn_diff_tracker import is_project_ui_file

MAX_CANON_PRELOAD_CHARS = 3200
MAX_TRANSCRIPT_WINDOW_SCAN_BYTES = 2 * 1024 * 1024

DESIGN_CANON_FILENAMES: tuple[str, ...] = (
    "DESIGN.md",
    "DESIGN_SYSTEM.md",
    "STYLEGUIDE.md",
    "UI_GUIDELINES.md",
)
ARCHITECTURE_CANON_FILENAMES: tuple[str, ...] = (
    "ARCHITECTURE.md",
    "CONVENTIONS.md",
)


class WorkspaceCanonPolicy:
    """Discovers project design/architecture canon files upfront and prevents post-compaction canon amnesia."""

    @classmethod
    def build_pre_invocation_canon_directives(
        cls,
        workspaces: list[str],
        *,
        wants_ui_canon: bool,
        wants_arch_canon: bool,
        active_skill_tags: set[str] | None = None,
    ) -> list[str]:
        loaded = active_skill_tags or set()
        directives: list[str] = []

        if wants_ui_canon and "/canon:design" not in loaded:
            design_path = cls._find_first_canon_file(workspaces, DESIGN_CANON_FILENAMES)
            if design_path:
                excerpt, truncated = cls._read_canon_excerpt(design_path)
                if excerpt:
                    mode = "EXCERPT" if truncated else "FULL"
                    tail_mandate = (
                        f" Read remaining sections of '{design_path}' to EOF via read_file BEFORE modifying UI/CSS/template files!"
                        if truncated
                        else ""
                    )
                    directives.append(
                        f"AUTO-SLASH [/canon:design WORKSPACE DESIGN CANON PRELOADED ({mode}) FROM {design_path}]:"
                        f"{tail_mandate} Honor every column-width token, palette/surface rule, and banned UI pattern "
                        "below, and NEVER rename a banned CSS class or selector to evade an existing UI contract test:\n"
                        f"{excerpt}"
                    )

        if wants_arch_canon and "/canon:architecture" not in loaded:
            arch_path = cls._find_first_canon_file(workspaces, ARCHITECTURE_CANON_FILENAMES)
            if arch_path:
                excerpt, truncated = cls._read_canon_excerpt(arch_path)
                if excerpt:
                    mode = "EXCERPT" if truncated else "FULL"
                    tail_mandate = (
                        f" Read remaining sections of '{arch_path}' via read_file before cross-module edits."
                        if truncated
                        else ""
                    )
                    directives.append(
                        f"AUTO-SLASH [/canon:architecture WORKSPACE ARCHITECTURE CANON PRELOADED ({mode}) FROM {arch_path}]:"
                        f"{tail_mandate}\n{excerpt}"
                    )

        return directives

    @classmethod
    def evaluate_pre_tool_ui_canon(cls, target_path: str, payload: dict[str, Any]) -> GateVerdict:
        cwd_raw = str(payload.get("cwd") or "").strip()
        if not target_path or not is_project_ui_file(target_path, cwd=cwd_raw):
            return GateVerdict(True)
        transcript_raw = str(payload.get("transcriptPath") or "").strip()
        if not cwd_raw or not transcript_raw:
            return GateVerdict(True)

        last_user = str(payload.get("lastUserInput") or "")
        if is_background_worker_agent(last_user, transcript_raw):
            return GateVerdict(True)

        real_cwd = os.path.realpath(os.path.expanduser(cwd_raw)).rstrip("\\/")
        real_target = os.path.realpath(os.path.expanduser(target_path))
        fold_cwd = cls._fs_fold(real_cwd)
        fold_target = cls._fs_fold(real_target)
        if not fold_cwd or not fold_target.startswith(fold_cwd + os.sep):
            return GateVerdict(True)

        canon_path = cls._find_first_canon_file([real_cwd], DESIGN_CANON_FILENAMES)
        if not canon_path or not cls._read_canon_excerpt(canon_path)[0]:
            return GateVerdict(True)

        expanded_tr = os.path.expanduser(transcript_raw)
        if not cls._is_owned_regular_file(expanded_tr):
            return GateVerdict(True)

        if cls._canon_read_in_active_window(expanded_tr, canon_path, cwd_raw):
            return GateVerdict(True)

        canon_name = os.path.basename(canon_path)
        return GateVerdict(
            False,
            f"WORKSPACE DESIGN CANON GATE: Workspace design canon '{canon_name}' exists at '{canon_path}' "
            "and has not been read via read_file in the active post-compaction context window! Read "
            f"'{canon_path}' before modifying project UI/CSS/template files so column-width tokens, "
            "typography/palette invariants, and forbidden UI patterns are honored (and never rename banned "
            "CSS classes to bypass UI contract assertions).",
        )

    @staticmethod
    def _fs_fold(path: str) -> str:
        return path.lower() if (sys.platform == "darwin" or os.name == "nt") else os.path.normcase(path)

    @classmethod
    def _find_first_canon_file(
        cls, workspaces: list[str], candidate_names: tuple[str, ...]
    ) -> str:
        for ws in workspaces:
            if not ws:
                continue
            real_ws = os.path.realpath(os.path.expanduser(ws)).rstrip("\\/")
            if not os.path.isdir(real_ws) or os.path.islink(real_ws):
                continue
            for subdir in ("", "docs"):
                base_dir = os.path.join(real_ws, subdir) if subdir else real_ws
                if not os.path.isdir(base_dir) or os.path.islink(base_dir):
                    continue
                for cname in candidate_names:
                    cand = os.path.join(base_dir, cname)
                    if cls._is_owned_regular_file(cand):
                        return cand
        return ""

    @staticmethod
    def _is_owned_regular_file(path: str) -> bool:
        try:
            if not path or os.path.islink(path):
                return False
            st = os.lstat(path)
            getuid = getattr(os, "getuid", None)
            same_owner = True if getuid is None else (st.st_uid == getuid())
            return os.path.isfile(path) and same_owner
        except OSError:
            return False

    @staticmethod
    def _read_canon_excerpt(canon_path: str) -> tuple[str, bool]:
        try:
            with open(canon_path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read(MAX_CANON_PRELOAD_CHARS + 256)
        except OSError:
            return ("", False)
        if len(raw) <= MAX_CANON_PRELOAD_CHARS:
            return (raw.strip(), False)
        clipped = raw[:MAX_CANON_PRELOAD_CHARS].rsplit("\n", 1)[0].strip()
        return (
            f"{clipped}\n\n[... read remaining sections via read_file('{canon_path}')]",
            True,
        )

    @classmethod
    def _canon_read_in_active_window(
        cls, transcript_path: str, canon_path: str, cwd: str
    ) -> bool:
        try:
            size = os.path.getsize(transcript_path)
            with open(transcript_path, "rb") as fh:
                if size > MAX_TRANSCRIPT_WINDOW_SCAN_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_WINDOW_SCAN_BYTES)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return True

        steps: list[dict[str, Any]] = []
        last_cp_idx = -1
        for raw in raw_lines:
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if isinstance(obj, dict):
                steps.append(obj)
                if obj.get("type") == "CHECKPOINT":
                    last_cp_idx = len(steps) - 1

        active = steps[last_cp_idx + 1 :] if last_cp_idx >= 0 else steps
        active = rehydrate_truncated_steps(
            active, transcript_path, needed_fields=("content", "tool_calls")
        )
        real_canon = os.path.realpath(canon_path)
        fold_canon = cls._fs_fold(real_canon)
        fold_full_tag = cls._fs_fold(f"WORKSPACE DESIGN CANON PRELOADED (FULL) FROM {canon_path}")

        for idx, step in enumerate(active):
            stype = step.get("type")
            if stype == "SYSTEM_MESSAGE" and fold_full_tag in cls._fs_fold(str(step.get("content") or "")):
                return True
            if stype != "PLANNER_RESPONSE":
                continue
            tcs = step.get("tool_calls")
            if not isinstance(tcs, list):
                continue
            results: list[dict[str, Any]] = []
            probe = idx + 1
            while probe < len(active) and active[probe].get("type") == "GENERIC":
                results.append(active[probe])
                probe += 1
            for pos, tc in enumerate(tcs):
                if not isinstance(tc, dict) or tc.get("name") != "read_file":
                    continue
                if pos < len(results) and str(results[pos].get("status") or "").upper() == "ERROR":
                    continue
                targs = unwrap_transcript_args(tc.get("args"))
                raw_p = str(targs.get("Path") or "").strip().strip('"')
                if not raw_p:
                    continue
                resolved_real = os.path.realpath(resolve_tool_path(raw_p, cwd))
                if cls._fs_fold(resolved_real) == fold_canon:
                    return True
                try:
                    if os.path.exists(resolved_real) and os.path.samefile(resolved_real, real_canon):
                        return True
                except OSError:
                    continue
        return False
