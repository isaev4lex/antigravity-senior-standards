"""
Stop-time claim-scope vs evidence-coverage gate.

Blocks final replies that claim broad live verification or release readiness
("verified live", "fully tested", "release-ready") when the turn's actual browser
evidence covers only a sliver of the UI surface it modified (e.g. 1 route visited
after editing dozens of templates). The agent must either widen verification to
every affected route with real interaction passes, or rescope the claim honestly
with an explicit list of what was NOT verified.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import urlparse

from models import unwrap_transcript_args

GATE_TAG = "EVIDENCE COVERAGE GATE"
DIRECT_UI_EXTENSIONS = frozenset(
    {".html", ".htm", ".css", ".scss", ".sass", ".less", ".jsx", ".tsx", ".vue", ".svelte"}
)
SCRIPT_UI_EXTENSIONS = frozenset({".js", ".ts", ".mjs"})
PAGE_TEMPLATE_EXTENSIONS = frozenset({".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte"})
UI_DIR_SEGMENTS = frozenset(
    {
        "components", "pages", "views", "templates", "static", "frontend", "client",
        "ui", "sidepanel", "popup", "public", "styles", "widgets", "screens",
    }
)
PARTIAL_DIR_SEGMENTS = frozenset({"components", "partials", "includes", "shared", "widgets", "icons", "ui"})
NAV_TOOLS = frozenset({"chrome_navigate", "chrome_open_tab", "chrome_open_tabs"})
INTERACTION_TOOLS = frozenset(
    {"chrome_move_cursor", "chrome_click", "chrome_scroll", "chrome_type", "chrome_press_key", "chrome_select_option", "chrome_upload_file"}
)
MAX_REQUIRED_ROUTES = 6
MIN_REQUIRED_ROUTES = 3
MIN_UI_FILES_FOR_GATE = 3

BROAD_CLAIM_RE = re.compile(
    r"(?:\b(?:verified\s+live|live[- ]verified|fully\s+(?:tested|verified)|all\s+(?:pages|screens)\s+(?:verified|checked)|"
    r"end[- ]to[- ]end\s+verified|release[- ]ready|ready\s+for\s+(?:release|launch|production)|production[- ]ready|"
    r"everything\s+(?:works|is\s+(?:verified|ready)))\b|"
    r"\u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\w*\s+\u0432\u0436\u0438\u0432\u0443\u044e|"
    r"\u0437\u0430\u043c\u0435\u0440\u0435\u043d\w*\s+\u0432\u0436\u0438\u0432\u0443\u044e|"
    r"\u043f\u0440\u043e\u0442\u044b\u043a\u0430\u043b\w*|"
    r"\u0432\u0441[\u0435\u0451]\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\w*|\u0433\u043e\u0442\u043e\u0432\w*|\u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442)|"
    r"\u0433\u043e\u0442\u043e\u0432\w*\s+\u043a\s+(?:\u0440\u0435\u043b\u0438\u0437\u0443|\u0437\u0430\u043f\u0443\u0441\u043a\u0443|\u043f\u0440\u043e\u0434\u0443)|"
    r"\u043f\u043e\u043b\u043d\u043e\u0441\u0442\u044c\u044e\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\w*|\u0433\u043e\u0442\u043e\u0432\w*|\u0438\u0441\u043f\u0440\u0430\u0432\u043b\u0435\u043d\w*))",
    re.IGNORECASE,
)
COVERAGE_DISCLOSURE_RE = re.compile(
    r"(?:\b(?:not\s+(?:yet\s+)?verified|unverified|not\s+checked|out\s+of\s+scope|still\s+open|remaining\s+gaps?)\b|"
    r"\u043d\u0435\s+\u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\w*|\u043d\u0435\s+\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u043b\w*|"
    r"\u0435\u0449[\u0435\u0451]\s+\u043d\u0435\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\w*|\u0441\u0434\u0435\u043b\u0430\u043d\w*)|"
    r"\u043e\u0441\u0442\u0430\u043b\u043e\u0441\u044c\s+(?:\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c|\u0441\u0434\u0435\u043b\u0430\u0442\u044c))",
    re.IGNORECASE,
)
ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f-]{27,})$", re.IGNORECASE)


def _decode_obj(raw: Any) -> dict[str, Any]:
    value = raw
    for _ in range(3):
        if isinstance(value, dict):
            return value
        if not isinstance(value, str):
            return {}
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, TypeError, ValueError):
            return {}
    return value if isinstance(value, dict) else {}


def _plain(raw: Any) -> str:
    if isinstance(raw, str) and len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        try:
            return str(json.loads(raw))
        except (json.JSONDecodeError, TypeError, ValueError):
            return raw
    return str(raw or "")


def normalize_route(url: str) -> str:
    parsed = urlparse(url.strip())
    if not parsed.netloc and not url.startswith("/"):
        return ""
    segments = [seg for seg in parsed.path.split("/") if seg]
    norm = [":id" if ID_SEGMENT_RE.match(seg) else seg for seg in segments]
    return f"{parsed.netloc}/" + "/".join(norm)


class EvidenceCoveragePolicy:
    """Enforces that completion claims never exceed the verification actually performed."""

    @staticmethod
    def _classify_ui_file(raw_path: str) -> tuple[bool, bool]:
        if not raw_path:
            return (False, False)
        norm = raw_path.replace("\\", "/").lower()
        if any(seg in norm for seg in ("/.gemini/", "/tmp/", "/private/tmp/", "/scratch/", "/node_modules/", "/dist/", "/build/")):
            return (False, False)
        parts = [p for p in norm.split("/") if p]
        base = parts[-1] if parts else ""
        if (
            base.startswith(("test_", "tests_"))
            or ".test." in base
            or ".spec." in base
            or ".config." in base
            or base.endswith((".d.ts", "_test.ts", "_test.js"))
            or any(seg in ("tests", "test", "__tests__", "e2e", "spec", "specs") for seg in parts[:-1])
        ):
            return (False, False)
        _, ext = os.path.splitext(base)
        if ext in DIRECT_UI_EXTENSIONS:
            is_partial = base.startswith("_") or bool(set(parts[:-1]) & PARTIAL_DIR_SEGMENTS)
            return (True, ext in PAGE_TEMPLATE_EXTENSIONS and not is_partial)
        if ext in SCRIPT_UI_EXTENSIONS and bool(set(parts[:-1]) & UI_DIR_SEGMENTS):
            return (True, False)
        return (False, False)

    @classmethod
    def collect_evidence(cls, turn_steps: list[dict[str, Any]]) -> tuple[set[str], int, set[str]]:
        routes, interactions, ui_files, _pages = cls._collect_detailed_evidence(turn_steps)
        return routes, interactions, ui_files

    @classmethod
    def _collect_detailed_evidence(cls, turn_steps: list[dict[str, Any]]) -> tuple[set[str], int, set[str], set[str]]:
        routes: set[str] = set()
        interactions = 0
        ui_files: set[str] = set()
        page_templates: set[str] = set()
        for step in turn_steps:
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                name = str(tc.get("name") or "")
                args = unwrap_transcript_args(tc.get("args"))
                if name in ("write_file", "edit_file"):
                    path = _plain(args.get("Path"))
                    is_ui, is_page = cls._classify_ui_file(path)
                    if is_ui:
                        ui_files.add(path)
                    if is_page:
                        page_templates.add(path)
                    continue
                tool_name, mcp_args = cls._chrome_call(name, args)
                if tool_name in NAV_TOOLS:
                    urls = mcp_args.get("urls") if isinstance(mcp_args.get("urls"), list) else [mcp_args.get("url")]
                    for url in urls:
                        route = normalize_route(str(url or ""))
                        if route:
                            routes.add(route)
                elif tool_name in INTERACTION_TOOLS:
                    interactions += 1
                elif tool_name == "chrome_eval":
                    expr = str(mcp_args.get("expression") or "")
                    if "elementFromPoint" in expr or ".click(" in expr or "dispatchEvent" in expr:
                        interactions += 1
        return routes, interactions, ui_files, page_templates

    @staticmethod
    def _chrome_call(name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if name == "call_mcp_tool":
            return _plain(args.get("ToolName")), _decode_obj(args.get("Arguments"))
        prefix = "mcp_chrome-bridge_local_chrome_"
        if name.startswith(prefix):
            return name[len(prefix):], {k: _decode_obj(v) or _plain(v) for k, v in args.items()}
        return "", {}

    @classmethod
    def verify(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        final_text = ""
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                final_text = str(step.get("content") or "")
                break
        if not final_text or not BROAD_CLAIM_RE.search(final_text) or COVERAGE_DISCLOSURE_RE.search(final_text):
            return None
        if any(GATE_TAG in str(s.get("content") or "") for s in turn_steps if s.get("type") == "SYSTEM_MESSAGE"):
            return None

        routes, interactions, ui_files, page_templates = cls._collect_detailed_evidence(turn_steps)
        if len(ui_files) < MIN_UI_FILES_FOR_GATE:
            return None
        required = min(MAX_REQUIRED_ROUTES, max(MIN_REQUIRED_ROUTES, len(ui_files) // 3))
        if 1 <= len(page_templates) < required:
            required = len(page_templates)
        elif not page_templates and len(routes) >= 1:
            required = 1
        if len(routes) >= required and interactions >= required:
            return None

        visited = ", ".join(sorted(routes)[:6]) or "none"
        return (
            f"SENIOR-STANDARDS {GATE_TAG}: Your final reply claims broad live verification / readiness, but this turn "
            f"modified {len(ui_files)} UI files while browser evidence covers only {len(routes)} distinct route(s) "
            f"[{visited}] and {interactions} real interaction(s) (required: >= {required} routes and >= {required} "
            "interactions). A claim may never be wider than its evidence. Either (A) enumerate every route/screen "
            "affected by the changed files (from the URL config + templates), open each one, hover and click every "
            "interactive control and check with document.elementFromPoint() that no overlay/tooltip/native media "
            "controls cover sibling controls, confirm nothing overflows its container, measure navigation timing "
            "per route, then report a per-route PASS/FAIL table; or (B) rewrite the reply to state exactly which "
            "routes were verified and list explicitly what is NOT verified yet. Never say 'all verified' or "
            "'release-ready' from a single-page sample."
        )
