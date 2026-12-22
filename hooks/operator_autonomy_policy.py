"""
Stop-hook policy enforcing human operator autonomy (zero AI babysitting):
1. API Route Documentation Sync: adding new HTTP routes to a service that maintains API/command
   documentation requires updating documentation in the same turn with copy-paste commands.
2. Self-Service Operational Handoff: stopping/pausing/resuming live tasks or monitors via raw DB
   or container-exec surgery requires providing clean self-service HTTP (curl) / CLI commands.
"""
from __future__ import annotations

import os
import re
from typing import Any

from dialogue_policy import DialoguePolicy
from file_policy import FileAuthoringPolicy
from models import unwrap_transcript_args
from turn_diff_tracker import TurnDiffTracker, norm_non_temp_path

BACKEND_ROUTE_EXTENSIONS = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rs"})
DOC_FILE_EXTENSIONS = frozenset({".md", ".rst", ".adoc"})
OPENAPI_FILENAMES = frozenset({"openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json"})

HTTP_ROUTE_DEF_RE = re.compile(
    r"""(?:\b(?:app|router|api|bp|blueprint|routes|server|web)\s*\.\s*(?:add_)?(?:get|post|put|delete|patch|route)\s*\(\s*['"](/[A-Za-z0-9_./:{}-]{2,})['"]"""
    r"""|\bpath\s*\(\s*['"]([A-Za-z0-9_./:<>{}-]{3,})['"]\s*,)""",
    re.IGNORECASE,
)
API_DOC_MARKER_RE = re.compile(
    r"(?:\bcurl\s+|\b(?:GET|POST|PUT|DELETE|PATCH)\s+/[A-Za-z0-9_/-]{2,})"
)
DOCS_OPT_OUT_RE = re.compile(
    r"\b(?:skip\s+docs?|no\s+docs?|without\s+docs?|don'?t\s+(?:update|touch)\s+(?:the\s+)?(?:docs?|readme)|code\s+only|"
    r"\u0431\u0435\u0437\s+\u0434\u043e\u043a(?:\u0438|\u0443\u043c\u0435\u043d\u0442\u0430\u0446\u0438\u0438)|"
    r"\u043d\u0435\s+\u0442\u0440\u043e\u0433\u0430\u0439\s+\u0434\u043e\u043a\w*)\b",
    re.IGNORECASE,
)
PENDING_DOC_DISCLOSURE_RE = re.compile(
    r"\b(?:docs?\s+(?:not\s+updated|pending)|not\s+documented\s+yet|"
    r"\u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u0430\u0446\w*\s+(?:\u0435\u0449[\u0435\u0451]\s+)?\u043d\u0435\s+\u043e\u0431\u043d\u043e\u0432\w*)\b",
    re.IGNORECASE,
)

OPS_TOGGLE_REQUEST_RE = re.compile(
    r"(?:\b(?:stop|pause|freeze|halt|resume|unpause|restart)\s+(?:all\s+)?(?:the\s+)?"
    r"(?:monitors?|tasks?|workers?|watchers?|scrapers?|jobs?|queues?|pipelines?)\b|"
    r"\b(?:\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|\u043f\u0440\u0438\u043e\u0441\u0442\u0430\u043d\u043e\u0432\w*|"
    r"\u0437\u0430\u043c\u043e\u0440\u043e\u0437\w*|\u043f\u043e\u0441\u0442\u0430\u0432\u044c\s+\u043d\u0430\s+\u043f\u0430\u0443\u0437\u0443|"
    r"\u0432\u043e\u0437\u043e\u0431\u043d\u043e\u0432\w*|\u0437\u0430\u043f\u0443\u0441\u0442\w+\s+(?:\u0432\u0441[\u0435\u0451]\s+)?(?:\u0432\u043d\u043e\u0432\u044c|\u043e\u0431\u0440\u0430\u0442\u043d\u043e|\u0441\u043d\u043e\u0432\u0430))"
    r"[^\n.!?]{0,55}\b(?:\u043c\u043e\u043d\u0438\u0442\u043e\u0440\w*|\u0442\u0430\u0441\u043a\w*|\u0437\u0430\u0434\u0430\u0447\w*|"
    r"\u0432\u043e\u0440\u043a\u0435\u0440\w*|\u043e\u0447\u0435\u0440\u0435\u0434\w*|\u0441\u043a\u0440\u0430\u043f\u0435\u0440\w*))",
    re.IGNORECASE,
)
RAW_DB_OR_EXEC_SURGERY_RE = re.compile(
    r"(?:\bdocker\s+exec\b[\s\S]{0,180}?\b(?:python3?|mongosh?|mongo|psql|mysql|redis-cli|sqlite3)\b|"
    r"\b(?:update_many|updateOne|find_one_and_update)\s*\(|"
    r"\bUPDATE\s+[A-Za-z0-9_.\"']+\s+SET\s+status\b)",
    re.IGNORECASE,
)
SELF_SERVICE_CMD_IN_REPLY_RE = re.compile(
    r"(?:\bcurl\s+|\bhttpie\b|\bwget\s+|\b(?:systemctl|supervisorctl|pm2|docker\s+compose)\s+(?:stop|start|restart|pause|unpause)\b|"
    r"\b[a-z0-9_./-]+\s+(?:stop-all|start-all|pause-all|resume-all|--stop|--pause|--resume)\b)",
    re.IGNORECASE,
)


class OperatorAutonomyPolicy:
    """Ensures shipped endpoints stay documented and live task toggles include self-service operator commands."""

    @classmethod
    def verify(
        cls,
        turn_steps: list[dict[str, Any]],
        diff_tracker: TurnDiffTracker,
        raw_user_input: str,
    ) -> str | None:
        final_reply = DialoguePolicy._last_planner_text(turn_steps)
        if not final_reply:
            return None

        doc_issue = cls._verify_api_route_doc_sync(turn_steps, diff_tracker, raw_user_input, final_reply)
        if doc_issue:
            return doc_issue

        return cls._verify_self_service_ops_handoff(turn_steps, raw_user_input, final_reply)

    @classmethod
    def _verify_api_route_doc_sync(
        cls,
        turn_steps: list[dict[str, Any]],
        diff_tracker: TurnDiffTracker,
        raw_user_input: str,
        final_reply: str,
    ) -> str | None:
        if not diff_tracker.ordered_paths or DOCS_OPT_OUT_RE.search(raw_user_input or ""):
            return None
        if PENDING_DOC_DISCLOSURE_RE.search(final_reply):
            return None
        if any(cls._is_doc_path(p) for p in diff_tracker.ordered_paths) or cls._turn_updated_docs_via_shell_or_browser(turn_steps):
            return None

        for mod_path in diff_tracker.ordered_paths:
            if not norm_non_temp_path(mod_path):
                continue
            base = os.path.basename(mod_path)
            _, ext = os.path.splitext(base.lower())
            if ext not in BACKEND_ROUTE_EXTENSIONS or FileAuthoringPolicy.is_test_file(base.lower()):
                continue

            added_routes = cls._extract_newly_added_routes(mod_path, diff_tracker)
            if not added_routes:
                continue

            api_docs = cls._find_existing_project_api_docs(mod_path)
            if not api_docs:
                continue

            combined_docs = "\n".join(text for _p, text in api_docs)
            undocumented = sorted(
                r for r in added_routes if cls._normalize_route_prefix(r) not in combined_docs
            )
            if undocumented:
                preview = ", ".join(undocumented[:3])
                doc_name = os.path.basename(api_docs[0][0])
                return (
                    f"SENIOR-STANDARDS OPERATOR AUTONOMY & DOC SYNC GATE: You added new HTTP endpoint(s) "
                    f"({preview}) in '{base}' without updating the project's existing API documentation "
                    f"('{doc_name}')! Every system must stay 100% operable by a human without AI assistance: "
                    "update the documentation in this same turn with directly runnable, zero-placeholder "
                    "copy-paste commands before finishing."
                )
        return None

    @classmethod
    def _verify_self_service_ops_handoff(
        cls,
        turn_steps: list[dict[str, Any]],
        raw_user_input: str,
        final_reply: str,
    ) -> str | None:
        if not raw_user_input or not OPS_TOGGLE_REQUEST_RE.search(raw_user_input):
            return None
        ran_raw_surgery = False
        for step in turn_steps:
            for tc in step.get("tool_calls") or []:
                if isinstance(tc, dict) and tc.get("name") == "run_command":
                    cmd = str(unwrap_transcript_args(tc.get("args")).get("CommandLine") or "")
                    if RAW_DB_OR_EXEC_SURGERY_RE.search(cmd):
                        ran_raw_surgery = True
                        break
        if not ran_raw_surgery or SELF_SERVICE_CMD_IN_REPLY_RE.search(final_reply):
            return None
        return (
            "SENIOR-STANDARDS OPERATOR AUTONOMY GATE: You toggled/froze live tasks or monitors via raw "
            "DB/container surgery without giving the human owner clean self-service commands (HTTP curl / CLI) "
            "to list, stop, and resume tasks independently! Never leave the user dependent on AI or raw DB "
            "access for routine operations: verify (or wire) direct self-service list/stop/start controls "
            "without unrequested internal API-key hurdles, and include the exact copy-paste commands in your reply."
        )

    @staticmethod
    def _is_doc_path(path: str) -> bool:
        lower = path.replace("\\", "/").lower()
        base = os.path.basename(lower)
        _, ext = os.path.splitext(base)
        if ext in DOC_FILE_EXTENSIONS or base in OPENAPI_FILENAMES:
            return True
        return ext in (".html", ".htm") and ("/docs/" in lower or "/doc/" in lower or "doc" in base)

    @staticmethod
    def _turn_updated_docs_via_shell_or_browser(turn_steps: list[dict[str, Any]]) -> bool:
        for step in turn_steps:
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                name = str(tc.get("name") or "")
                args = unwrap_transcript_args(tc.get("args"))
                if name == "run_command":
                    cmd = str(args.get("CommandLine") or "").lower()
                    if any(tok in cmd for tok in ("readme.md", "/docs/", "openapi.")):
                        return True
        return False

    @classmethod
    def _extract_newly_added_routes(cls, mod_path: str, diff_tracker: TurnDiffTracker) -> set[str]:
        if mod_path in diff_tracker.full_write_paths:
            try:
                with open(mod_path, "r", encoding="utf-8", errors="replace") as fh:
                    return cls._routes_in_text(fh.read())
            except OSError:
                return set()
        pairs = diff_tracker.edited_pairs_by_path.get(mod_path) or []
        old_routes: set[str] = set()
        new_routes: set[str] = set()
        for target, replacement in pairs:
            old_routes.update(cls._routes_in_text(target))
            new_routes.update(cls._routes_in_text(replacement))
        return new_routes - old_routes

    @staticmethod
    def _routes_in_text(text: str) -> set[str]:
        out: set[str] = set()
        for m in HTTP_ROUTE_DEF_RE.finditer(text or ""):
            raw = (m.group(1) or m.group(2) or "").strip()
            if raw:
                out.add(raw if raw.startswith("/") else f"/{raw}")
        return out

    @staticmethod
    def _normalize_route_prefix(route: str) -> str:
        cleaned = re.split(r"[<{:]", route, maxsplit=1)[0].rstrip("/")
        return cleaned or route

    @staticmethod
    def _find_existing_project_api_docs(mod_path: str) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        seen: set[str] = set()
        cur = os.path.dirname(os.path.abspath(mod_path))
        for _depth in range(4):
            if not cur or cur == os.path.dirname(cur):
                break
            candidates = [
                os.path.join(cur, "README.md"),
                os.path.join(cur, "API.md"),
                os.path.join(cur, "RUNBOOK.md"),
            ]
            docs_dir = os.path.join(cur, "docs")
            if os.path.isdir(docs_dir) and not os.path.islink(docs_dir):
                try:
                    for fname in sorted(os.listdir(docs_dir))[:12]:
                        if fname.lower().endswith((".md", ".html", ".htm")):
                            candidates.append(os.path.join(docs_dir, fname))
                except OSError:
                    pass
            for cpath in candidates:
                if cpath in seen or not os.path.isfile(cpath) or os.path.islink(cpath):
                    continue
                seen.add(cpath)
                try:
                    if os.path.getsize(cpath) > 512 * 1024:
                        continue
                    with open(cpath, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                    if API_DOC_MARKER_RE.search(text):
                        found.append((cpath, text))
                except OSError:
                    continue
            if found:
                break
            cur = os.path.dirname(cur)
        return found
