"""Proportional codebase-scale multi-agent sharding calculator and whole-codebase monolith completion gate."""
from __future__ import annotations

import json
import math
import os
import re
import time
from dataclasses import dataclass
from typing import Any

from campaign_policy import META_QUOTED_PROMPT_RE, SESSION_RESUME_PROMPT_RE, is_pause_or_readonly_prompt
from models import is_user_turn_boundary, unwrap_transcript_args

LINES_PER_SHARD_AGENT = 4000
FILES_PER_SHARD_AGENT = 22
WORKFLOW_FLEET_SHARD_THRESHOLD = 10
MAX_MODULAR_FILE_LINES = 650
MEGA_MONOLITH_LINES = 1200
MAX_SCAN_FILES = 4000
MAX_SCAN_SECONDS = 0.35
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024
MAX_TRANSCRIPT_SCAN_BYTES = 16 * 1024 * 1024

PRUNED_DIR_NAMES = frozenset(
    {
        "node_modules", "venv", "env", "virtualenv", "__pycache__", "site-packages", "dist", "build",
        "target", "out", "coverage", "htmlcov", "staticfiles", "collectstatic", "media", "uploads",
        "vendor", "vendors", "third_party", "external", "migrations", "alembic", "locale", "locales",
        "logs", "tmp", "temp", "backups", "backup", "snapshot", "snapshots", "archive", "archives",
        "artifacts", "pods", "deriveddata", "scratch",
    }
)
TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec", "specs", "e2e", "fixtures"})

SOURCE_AND_UI_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".css", ".scss",
        ".go", ".rs", ".java", ".kt", ".swift", ".rb", ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".sql",
    }
)
MODULAR_CAP_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".swift",
        ".rb", ".php", ".c", ".cc", ".cpp", ".cs", ".vue", ".svelte", ".html",
    }
)
GENERATED_FILENAME_SUFFIXES = (
    ".min.js", ".min.css", ".bundle.js", ".prod.js", ".generated.js", ".generated.ts",
    ".d.ts", "_pb2.py", "_pb2_grpc.py",
)
GENERATED_HEADER_MARKERS = (
    b"@generated", b"AUTO-GENERATED", b"DO NOT EDIT", b"/*! ", b"webpackBootstrap",
)

SUBAGENT_CREATED_ID_RE = re.compile(
    r'Created\s+the\s+following\s+subagents?:[\s\S]{0,600}?"conversationId"\s*:\s*"([0-9a-fA-F-]{36})"',
    re.IGNORECASE,
)
SUBAGENT_REPLY_SENDER_RE = re.compile(r"\bsender=([0-9a-fA-F-]{36})(?!/)\b")
BG_TASK_STARTED_ID_RE = re.compile(
    r"Tool is running as a background task with task id:\s*([0-9a-fA-F-]+/task-\d+)"
)
BG_TASK_DONE_RE = re.compile(
    r'Task id "([0-9a-fA-F-]+/task-\d+)"\s+(?:finished|failed|stopped|killed|terminated)\b'
)

WHOLE_CODEBASE_MISSION_RE = re.compile(
    r"(?:"
    r"\b(?:study|learn|master|audit|inspect|review|check|refactor|modularize|overhaul|finish|complete)\s+"
    r"(?:the\s+)?(?:entire|whole|full)\s+(?:project|codebase|repository|repo|site|website|application|app)\b|"
    r"\bbecome\s+an?\s+(?:expert|guru)\s+in\s+(?:this|the)\s+(?:project|codebase|repo)\b|"
    r"\b(?:finish|complete|polish)\s+(?:the\s+|this\s+)?(?:project|site|website|app|application)\s+"
    r"from\s+(?:start|beginning)\s+to\s+(?:finish|end)\b|"
    r"\b(?:prepare\b[^\n.!?]{0,65}\bfor\s+(?:release|launch|production|go[- ]?live)|"
    r"(?:release|production|launch|go[- ]?live)\s+readiness)\b|"
    r"\b(?:split|break\s+up|decompose|refactor)\s+(?:all\s+|every\s+)?(?:large|huge|oversized|long|monolithic)\s+"
    r"(?:files|modules)\b|"
    r"\b(?:\u0438\u0437\u0443\u0447\w*|\u043f\u0440\u043e\u0447\u0438\u0442\u0430\w*|\u043f\u0440\u043e\u0430\u0443\u0434\u0438\u0440\u0443\w*|"
    r"\u043f\u043e\u0441\u043c\u043e\u0442\u0440\w*|\u043f\u0440\u043e\u0432\u0435\u0440\w*|\u0440\u0430\u0437\u0431\u0435\u0440\w*|"
    r"\u043f\u0435\u0440\u0435\u043f\u0438\u0448\w*|\u043e\u0442\u0440\u0435\u0444\u0430\u043a\u0442\u043e\u0440\w*|"
    r"\u043f\u0440\u043e\u0439\u0434\w+\s+\u043f\u043e)\s+\u0432(?:\u0435\u0441\u044c|\u0441\u044e|\u0441\u0435\u043c\u0443)\s+"
    r"(?:\u043f\u0440\u043e\u0435\u043a\u0442\w*|\u0440\u0435\u043f\u043e\u0437\u0438\u0442\u043e\u0440\u0438\w*|\u043a\u043e\u0434\w*|"
    r"\u043a\u043e\u0434\u043e\u0432\u0443\u044e\s+\u0431\u0430\u0437\u0443|\u0441\u0430\u0439\u0442\w*)\b|"
    r"\b\u0441\u0442\u0430\u043d\u044c\s+(?:\u0433\u0443\u0440\u0443|\u044d\u043a\u0441\u043f\u0435\u0440\u0442\u043e\u043c)\s+"
    r"(?:\u043f\u0440\u043e\u0435\u043a\u0442\u0430|\u043a\u043e\u0434\u043e\u0432\u043e\u0439\s+\u0431\u0430\u0437\u044b)\b|"
    r"\b(?:\u0437\u0430\u043a\u043e\u043d\u0447\w*|\u0434\u043e\u0432\u0435\u0434\w*|\u0434\u043e\u0434\u0435\u043b\u0430\w*)\s+"
    r"(?:\u0432\u0435\u0441\u044c\s+)?(?:\u0441\u0430\u0439\u0442\w*|\u043f\u0440\u043e\u0435\u043a\u0442\w*|\u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\w*)\s+"
    r"(?:\u043e\u0442\s+\u043d\u0430\u0447\u0430\u043b\u0430\s+(?:\u0438\s+)?\u0434\u043e\s+\u043a\u043e\u043d\u0446\u0430|"
    r"\u0434\u043e\s+\u0438\u0434\u0435\u0430\u043b\u0430|\u0434\u043e\s+\u0440\u0435\u043b\u0438\u0437\u0430)\b|"
    r"\b(?:\u043f\u043e\u0434\u0433\u043e\u0442[\u043e\u0430]\u0432\w*|\u0433\u043e\u0442\u043e\u0432\w*)\b[^\n.!?]{0,85}"
    r"\b\u043a\s+(?:\u0440\u0435\u043b\u0438\u0437\w*|\u0437\u0430\u043f\u0443\u0441\u043a\w*|\u043f\u0440\u043e\u0434\w*|\u0432\u044b\u043a\u0430\u0442\w*)\b"
    r")",
    re.IGNORECASE,
)

EXPLICIT_NO_LARGE_FILES_MANDATE_RE = re.compile(
    r"(?:"
    r"\b(?:no|zero|without\s+any)\s+(?:large|huge|oversized|bloated|giant|long)\s+(?:files|modules)\b|"
    r"\bno\s+high\s+(?:line\s+counts?|number\s+of\s+lines)\s+in\s+files\b|"
    r"\b(?:split|break\s+up|decompose)\s+(?:all\s+|every\s+|any\s+)?(?:large|huge|oversized|long|monolithic|big)\s+"
    r"(?:files|modules)\b|"
    r"\b(?:every|all)\s+(?:source\s+)?(?:files?|modules?)\s+(?:must\s+be\s+|under\s+|below\s+|<=?\s*)650\s+lines\b|"
    r"\b\u043d\u0438\u043a\u0430\u043a(?:\u043e\u0433\u043e|\u0438\u0445)\s+(?:\u0431\u043e\u043b\u044c\u0448\w+|\u043e\u0433\u0440\u043e\u043c\w+)\s+"
    r"(?:\u043a\u043e\u043b\u0438\u0447\u0435\u0441\u0442\u0432\w+\s+\u0441\u0442\u0440\u043e\u043a|\u0444\u0430\u0439\u043b\w*|\u043c\u043e\u043d\u043e\u043b\u0438\u0442\w*)\b|"
    r"\b(?:\u0440\u0430\u0437\u0431\u0438\u0432\u0430\u0439|\u0440\u0430\u0437\u0431\u0435\u0439|\u0440\u0430\u0437\u0434\u0435\u043b\u0438|\u0440\u0430\u0437\u043d\u0435\u0441\u0438)\s+"
    r"(?:(?:\u0432\u0441\u0435|\u0431\u043e\u043b\u044c\u0448\u0438\u0435|\u043e\u0433\u0440\u043e\u043c\u043d\u044b\u0435|\u0440\u0430\u0437\u0434\u0443\u0442\u044b\u0435)\s+"
    r"(?:\u0444\u0430\u0439\u043b\w*|\u043c\u043e\u043d\u043e\u043b\u0438\u0442\w*)\s+)?\u043d\u0430\s+"
    r"(?:\u043e\u0442\u0434\u0435\u043b\u044c\u043d\u044b\u0435\s+|\u043c\u0435\u043b\u043a\u0438\u0435\s+|\u043c\u043e\u0434\u0443\u043b\u044c\u043d\u044b\u0435\s+)?"
    r"(?:\u0444\u0430\u0439\u043b\w*|\u043c\u043e\u0434\u0443\u043b\w*)\b|"
    r"\b(?:\u0440\u0430\u0437\u0431\u0438\u0432\u0430\u0439|\u0440\u0430\u0437\u0431\u0435\u0439)\s+\u0432\u0441\u0435\s+"
    r"(?:\u0431\u043e\u043b\u044c\u0448\u0438\u0435|\u043e\u0433\u0440\u043e\u043c\u043d\u044b\u0435)\s+(?:\u0444\u0430\u0439\u043b\w*|\u043c\u043e\u043d\u043e\u043b\u0438\u0442\w*)\b"
    r")",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class WorkspaceScaleMetrics:
    total_files: int
    total_lines: int
    monoliths: tuple[tuple[str, int], ...]
    mega_monolith_count: int
    recommended_shards: int


class CodebaseScalePolicy:
    """Derives shard-agent fleet size from live repo volume and blocks premature stop with unsplit monoliths."""

    @staticmethod
    def is_whole_codebase_mission(user_input: str) -> bool:
        if not user_input or is_pause_or_readonly_prompt(user_input) or META_QUOTED_PROMPT_RE.search(user_input):
            return False
        return bool(
            WHOLE_CODEBASE_MISSION_RE.search(user_input)
            or EXPLICIT_NO_LARGE_FILES_MANDATE_RE.search(user_input)
        )

    @classmethod
    def has_active_no_large_files_mandate(cls, user_input: str, transcript_path: str = "") -> bool:
        if user_input and (is_pause_or_readonly_prompt(user_input) or META_QUOTED_PROMPT_RE.search(user_input)):
            return False
        if user_input and EXPLICIT_NO_LARGE_FILES_MANDATE_RE.search(user_input):
            return True
        if transcript_path and (not user_input.strip() or SESSION_RESUME_PROMPT_RE.search(user_input)):
            return cls._scan_prior_no_large_files_mandate(transcript_path)
        return False

    @classmethod
    def measure_workspace_scale(
        cls,
        workspaces: list[str],
        *,
        budget_files: int = MAX_SCAN_FILES,
        budget_seconds: float = MAX_SCAN_SECONDS,
    ) -> WorkspaceScaleMetrics:
        roots = cls._filter_safe_workspace_roots(workspaces)
        if not roots:
            return WorkspaceScaleMetrics(0, 0, (), 0, 1)

        deadline = time.monotonic() + budget_seconds
        total_files = 0
        total_lines = 0
        monoliths: list[tuple[str, int]] = []
        seen_real: set[str] = set()

        for root in roots:
            for dirpath, dirs, files in os.walk(root):
                if total_files >= budget_files or time.monotonic() > deadline:
                    break
                dirs[:] = sorted(
                    d for d in dirs
                    if not d.startswith(".") and d.lower() not in PRUNED_DIR_NAMES
                )
                rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
                in_test_dir = any(cls._is_test_dir_segment(seg.lower()) for seg in rel_dir.split("/") if seg and seg != ".")
                for fname in files:
                    if total_files >= budget_files:
                        break
                    low = fname.lower()
                    ext = os.path.splitext(low)[1]
                    if ext not in SOURCE_AND_UI_EXTENSIONS or low.endswith(GENERATED_FILENAME_SUFFIXES):
                        continue
                    full_path = os.path.join(dirpath, fname)
                    if os.path.islink(full_path):
                        continue
                    norm_key = os.path.normcase(full_path)
                    if norm_key in seen_real:
                        continue
                    seen_real.add(norm_key)
                    info = cls._count_file_lines_and_header(full_path)
                    if info is None:
                        continue
                    line_count, is_generated = info
                    if is_generated:
                        continue
                    total_files += 1
                    total_lines += line_count
                    if (
                        line_count > MAX_MODULAR_FILE_LINES
                        and ext in MODULAR_CAP_EXTENSIONS
                        and not in_test_dir
                        and not cls._is_test_filename(low)
                    ):
                        rel_file = os.path.relpath(full_path, root).replace("\\", "/")
                        monoliths.append((rel_file, line_count))

        monoliths.sort(key=lambda item: (-item[1], item[0]))
        mega_count = sum(1 for _, ln in monoliths if ln > MEGA_MONOLITH_LINES)
        shards = max(
            1,
            math.ceil(total_lines / LINES_PER_SHARD_AGENT) if total_lines else 1,
            math.ceil(total_files / FILES_PER_SHARD_AGENT) if total_files else 1,
        )
        return WorkspaceScaleMetrics(total_files, total_lines, tuple(monoliths), mega_count, shards)

    @classmethod
    def build_scale_directive(cls, user_input: str, workspaces: list[str]) -> str | None:
        if not cls.is_whole_codebase_mission(user_input):
            return None
        metrics = cls.measure_workspace_scale(workspaces)
        if metrics.recommended_shards < WORKFLOW_FLEET_SHARD_THRESHOLD:
            return None

        wf_md = os.path.expanduser("~/.gemini/antigravity/builtin/skills/run-workflow/SKILL.md")
        top_preview = ", ".join(f"{p} ({ln}L)" for p, ln in metrics.monoliths[:6])
        monolith_note = (
            f", {len(metrics.monoliths)} non-test monoliths > {MAX_MODULAR_FILE_LINES}L (top: {top_preview})"
            if metrics.monoliths
            else ", 0 non-test monoliths > 650L"
        )
        wave_size = min(16, max(10, math.ceil(metrics.recommended_shards / 5)))
        return (
            f"AUTO-SLASH [/run-workflow PROPORTIONAL CODEBASE-SCALE FLEET ACTIVATED]: Live workspace measured on disk: "
            f"{metrics.total_files} source/UI files, {metrics.total_lines} lines of code{monolith_note} -> derived "
            f"context-safe fleet size: ~{metrics.recommended_shards} shard agents "
            f"(N_shards = max(ceil(Lines / {LINES_PER_SHARD_AGENT}), ceil(Files / {FILES_PER_SHARD_AGENT}))). "
            "(1) ZERO UNDER-SCALED 5-9 SUBAGENT BUCKETS: Assigning >8,000 lines (>40 files) to 1 subagent overflows "
            "its context window before edits begin, triggering 200+-step compaction amnesia and skipped files; "
            f"spawning {metrics.recommended_shards} raw `invoke_subagent` calls floods the coordinator window with "
            f"<SYSTEM_MESSAGE> wakeups. Read '{wf_md}' on Turn 1 and orchestrate via `run_workflow`! "
            f"(2) 4-STAGE COLLISION-FREE `run_workflow` ARCHITECTURE (`model='inherit'` ALWAYS): "
            f"[Stage 1 - Full-Read Shard Audit] Partition all {metrics.total_files} files into "
            f"~{metrics.recommended_shards} disjoint shards (<={LINES_PER_SHARD_AGENT} lines & "
            f"<={FILES_PER_SHARD_AGENT} files per shard; 1 dedicated agent per >{MEGA_MONOLITH_LINES}L mega-monolith) "
            f"and run waves of {wave_size} concurrent `agent(s['prompt'], schema=SCHEMA, role=s['role'], "
            "model='inherit')` workers via `await parallel(wave, ...)` + `phase(...)` so every shard reads 100% of "
            "assigned files 1..EOF (zero grep, zero skimming) and ALWAYS calls `finish` (reporting any blocker in "
            "`finish` so 1 shard never cancels siblings); "
            "[Stage 2 - Shared SSOT Helpers & Design Tokens First] Extract shared backend helpers/validators and "
            "shared CSS/Frosted-Glass tokens once BEFORE parallel shard edits so workers never duplicate utilities or "
            "race on shared files; "
            f"[Stage 3 - Disjoint Parallel Refactoring & Monolith Decomposition] Run `await parallel(wave, ...)` waves "
            f"({wave_size} concurrent `self` agents per wave, `model='inherit'`) across strictly non-overlapping file "
            "ownership (two concurrent agents MUST NEVER edit the same file!), splitting every non-test file >650L "
            "(and function >140L) into cohesive modules <=650L while preserving public imports/URLs/selectors; "
            "[Stage 4 - Integration, Resilience Tests & Multi-Tab Dual-Viewport QA] Rebuild assets/bundles, run full "
            "OWASP/concurrency regression tests, and verify key pages in parallel Chrome tabs at BOTH 1440x900 and "
            "390x844 @ 2x Retina (`audit_dom_geometry.js` all metrics === 0)."
        )

    @classmethod
    def verify_monolith_elimination_on_stop(
        cls,
        raw_user_input: str,
        cwd: str,
        turn_steps: list[dict[str, Any]],
        transcript_path: str = "",
    ) -> str | None:
        if not cwd or not cls.has_active_no_large_files_mandate(raw_user_input, transcript_path):
            return None
        if cls.has_pending_async_work(turn_steps):
            return None
        metrics = cls.measure_workspace_scale([cwd], budget_files=6000, budget_seconds=0.50)
        if not metrics.monoliths:
            return None

        wf_md = os.path.expanduser("~/.gemini/antigravity/builtin/skills/run-workflow/SKILL.md")
        preview = ", ".join(f"{path} ({lines}L)" for path, lines in metrics.monoliths[:10])
        more = f" (+{len(metrics.monoliths) - 10} more)" if len(metrics.monoliths) > 10 else ""
        return (
            f"SENIOR-STANDARDS WHOLE-CODEBASE MONOLITH COMPLETION GATE: The user explicitly mandated eliminating "
            f"oversized files across the project, yet {len(metrics.monoliths)} non-test source/template file(s) still "
            f"exceed {MAX_MODULAR_FILE_LINES} lines: [{preview}{more}]. Do NOT stop prematurely! Read '{wf_md}' (if "
            "not already loaded) and dispatch a `run_workflow` parallel splitter fleet (`1` dedicated `agent(..., "
            "model='inherit')` per remaining monolith in waves of 10-16 via `await parallel(wave, ...)` with strictly "
            f"disjoint file ownership), decompose every remaining monolith into cohesive modules <= "
            f"{MAX_MODULAR_FILE_LINES} lines (functions <= 140 lines) while preserving imports/selectors/bundles, "
            "and re-verify tests + builds before reporting done."
        )

    @classmethod
    def has_pending_async_work(cls, turn_steps: list[dict[str, Any]]) -> bool:
        pending_subagents: set[str] = set()
        pending_tasks: set[str] = set()
        for step in turn_steps:
            stype = step.get("type")
            content = str(step.get("content") or "")
            if stype == "GENERIC":
                for m in SUBAGENT_CREATED_ID_RE.finditer(content):
                    pending_subagents.add(m.group(1).lower())
                for m in BG_TASK_STARTED_ID_RE.finditer(content):
                    pending_tasks.add(m.group(1).lower())
            elif stype == "SYSTEM_MESSAGE":
                for m in SUBAGENT_REPLY_SENDER_RE.finditer(content):
                    pending_subagents.discard(m.group(1).lower())
                for m in BG_TASK_DONE_RE.finditer(content):
                    pending_tasks.discard(m.group(1).lower())
            elif stype == "PLANNER_RESPONSE":
                cls._apply_planner_cancel_calls(step, pending_subagents, pending_tasks)
        return bool(pending_subagents or pending_tasks)

    @staticmethod
    def _apply_planner_cancel_calls(
        step: dict[str, Any], pending_subagents: set[str], pending_tasks: set[str]
    ) -> None:
        for tc in step.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            tname = str(tc.get("name") or "")
            targs = unwrap_transcript_args(tc.get("args"))
            action = str(targs.get("Action") or "").strip().strip('"')
            if tname == "manage_subagents" and action == "kill_all":
                pending_subagents.clear()
            elif tname == "manage_subagents" and action == "kill" and isinstance(targs.get("ConversationIds"), list):
                for cid in targs["ConversationIds"]:
                    pending_subagents.discard(str(cid).strip().strip('"').lower())
            elif tname == "manage_task" and action == "kill":
                tid = str(targs.get("TaskId") or "").strip().strip('"').lower()
                pending_tasks.discard(tid)
                for existing in [item for item in pending_tasks if tid and item.endswith("/" + tid)]:
                    pending_tasks.discard(existing)

    @staticmethod
    def _filter_safe_workspace_roots(workspaces: list[str]) -> list[str]:
        home_real = os.path.normcase(os.path.realpath(os.path.expanduser("~"))).rstrip("\\/")
        unsafe_exact = {
            "", "/", "\\", home_real,
            os.path.normcase("/Users"), os.path.normcase("/home"),
            os.path.normcase("/tmp"), os.path.normcase("/private/tmp"), os.path.normcase("/var"),
        }
        out: list[str] = []
        seen: set[str] = set()
        for raw in workspaces:
            if not raw or not str(raw).strip():
                continue
            real = os.path.realpath(os.path.expanduser(str(raw).strip())).rstrip("\\/")
            norm = os.path.normcase(real)
            if norm in unsafe_exact or norm in seen or len(norm) <= 3:
                continue
            if os.path.isdir(real) and not os.path.islink(real):
                seen.add(norm)
                out.append(real)
        return out

    @staticmethod
    def _count_file_lines_and_header(path: str) -> tuple[int, bool] | None:
        try:
            st = os.stat(path)
            if st.st_size == 0:
                return (0, False)
            if st.st_size > MAX_SINGLE_FILE_BYTES:
                return None
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            return None
        head = data[:512]
        if b"\x00" in head:
            return None
        is_gen = any(marker in head for marker in GENERATED_HEADER_MARKERS)
        lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
        return (lines, is_gen)

    @staticmethod
    def _is_test_dir_segment(seg_low: str) -> bool:
        return (
            seg_low in TEST_DIR_NAMES
            or seg_low.startswith(("test-", "tests-", "e2e-", "spec-"))
            or seg_low.endswith(("-test", "-tests", "-e2e", "-spec"))
        )

    @staticmethod
    def _is_test_filename(low_name: str) -> bool:
        stem, _ = os.path.splitext(low_name)
        return (
            low_name in ("tests.py", "conftest.py")
            or stem.startswith(("test_", "tests_", "test-", "tests-"))
            or stem.endswith(("_test", "_tests", "_spec", "-test", "-tests", "-spec"))
            or ".test." in low_name
            or ".spec." in low_name
        )

    @staticmethod
    def _scan_prior_no_large_files_mandate(transcript_path: str) -> bool:
        expanded = os.path.expanduser(transcript_path)
        prompts: list[str] = []
        try:
            if os.path.islink(expanded) or not os.path.isfile(expanded):
                return False
            size = os.path.getsize(expanded)
            with open(expanded, "rb") as fh:
                if size > MAX_TRANSCRIPT_SCAN_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_SCAN_BYTES)
                    fh.readline()
                for raw_line in fh:
                    if b'"USER_INPUT"' not in raw_line:
                        continue
                    try:
                        obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    if isinstance(obj, dict) and is_user_turn_boundary(obj):
                        txt = str(obj.get("content") or "").strip()
                        if txt:
                            prompts.append(txt)
        except OSError:
            return False
        for prompt in reversed(prompts):
            if SESSION_RESUME_PROMPT_RE.search(prompt) or len(prompt) <= 20:
                continue
            return bool(EXPLICIT_NO_LARGE_FILES_MANDATE_RE.search(prompt))
        return False
