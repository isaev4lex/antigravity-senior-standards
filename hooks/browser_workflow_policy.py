"""Universal mechanical gates for parallel multi-tab browser waves and zero single-tab eval grinding."""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

from models import GateVerdict, is_user_turn_boundary

AUTH_REDIRECT_URL_RE = re.compile(
    r"(?:/(?:login|signin|sign-in|auth|oauth2?|sso|saml|authorize|callback)\b|"
    r"accounts\.google\.com|login\.microsoftonline\.com|auth0\.com|okta\.com)",
    re.IGNORECASE,
)

MAX_SERIAL_SINGLE_TAB_DISTINCT_PATHS = 4
MAX_CONSECUTIVE_SINGLE_TAB_EVALS = 7
MAX_TRANSCRIPT_SCAN_BYTES = 393216


class BrowserWorkflowPolicy:
    """Enforces domain-agnostic parallel multi-tab execution and prevents single-tab crawling/grinding."""

    @classmethod
    def evaluate_pre_tool(
        cls,
        tool_name: str,
        args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        if tool_name != "call_mcp_tool":
            return GateVerdict(True)

        server = str(args.get("ServerName") or "").strip().strip('"')
        mcp_tool = str(args.get("ToolName") or "").strip().strip('"')
        if server != "chrome-bridge_local_chrome":
            return GateVerdict(True)

        mcp_args = cls._decode_mcp_args(args.get("Arguments"))
        return cls._check_parallel_browser_waves(mcp_tool, mcp_args, payload)

    @staticmethod
    def _decode_mcp_args(raw: Any) -> dict[str, Any]:
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str):
            stripped = raw.strip()
            if stripped:
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        return parsed
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
        return {}

    @staticmethod
    def _normalize_nav_url(raw_url: str) -> str:
        raw = (raw_url or "").strip()
        if not raw:
            return ""
        try:
            parts = urlsplit(raw)
            if not parts.scheme or not parts.netloc:
                return raw.lower()
            clean_path = parts.path.rstrip("/") or "/"
            return f"{parts.scheme.lower()}://{parts.netloc.lower()}{clean_path}"
        except Exception:
            return raw.lower()

    @classmethod
    def _check_parallel_browser_waves(
        cls,
        mcp_tool: str,
        mcp_args: dict[str, Any],
        payload: dict[str, Any],
    ) -> GateVerdict:
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not transcript_path or not os.path.isfile(transcript_path):
            return GateVerdict(True)

        turn_steps = cls._read_current_user_turn_steps(transcript_path)
        if not turn_steps:
            return GateVerdict(True)

        distinct_tabs: set[int] = set()
        used_parallel_wave = False
        nav_history_by_tab: dict[int, list[str]] = {}
        consecutive_single_evals = 0
        target_tab = mcp_args.get("tabId")

        for step in turn_steps:
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            chrome_calls = cls._extract_step_chrome_calls(step)
            if not chrome_calls:
                continue

            open_tab_calls_in_step = sum(1 for c_tool, _ in chrome_calls if c_tool == "chrome_open_tab")
            if open_tab_calls_in_step >= 3:
                used_parallel_wave = True

            for c_tool, c_args in chrome_calls:
                tid = c_args.get("tabId")
                if isinstance(tid, int) and not isinstance(tid, bool):
                    distinct_tabs.add(tid)
                if c_tool == "chrome_open_tabs":
                    urls = c_args.get("urls")
                    if isinstance(urls, list) and len(urls) >= 2:
                        used_parallel_wave = True
                if c_tool in ("chrome_navigate", "chrome_open_tab"):
                    c_url = str(c_args.get("url") or "")
                    norm_url = cls._normalize_nav_url(c_url)
                    if norm_url and not AUTH_REDIRECT_URL_RE.search(c_url):
                        key_tid = tid if isinstance(tid, int) and not isinstance(tid, bool) else -1
                        nav_history_by_tab.setdefault(key_tid, []).append(norm_url)

            if (
                len(chrome_calls) == 1
                and chrome_calls[0][0] == "chrome_eval"
                and isinstance(target_tab, int)
                and chrome_calls[0][1].get("tabId") == target_tab
            ):
                consecutive_single_evals += 1
            else:
                consecutive_single_evals = 0

        if mcp_tool == "chrome_navigate" and not used_parallel_wave and len(distinct_tabs) <= 2:
            cur_url = str(mcp_args.get("url") or "")
            norm_cur = cls._normalize_nav_url(cur_url)
            if norm_cur and not AUTH_REDIRECT_URL_RE.search(cur_url):
                key_tid = target_tab if isinstance(target_tab, int) and not isinstance(target_tab, bool) else -1
                prior_urls = [
                    u for idx_t, urls in nav_history_by_tab.items()
                    if idx_t in (key_tid, -1)
                    for u in urls
                ]
                returned_to_hub = (
                    len(prior_urls) >= 2
                    and norm_cur in prior_urls[:-1]
                    and prior_urls[-1] != norm_cur
                )
                distinct_visited = set(prior_urls) | {norm_cur}
                if returned_to_hub or len(distinct_visited) >= MAX_SERIAL_SINGLE_TAB_DISTINCT_PATHS:
                    return GateVerdict(
                        False,
                        "PARALLEL MULTI-TAB WAVE GATE: Stop crawling multiple URLs sequentially inside a single "
                        "tab! Collect target URLs once, then open a batch of 4-12 tabs IN PARALLEL via "
                        "chrome_open_tabs (urls=[...]) and batch chrome_read_page / chrome_find / chrome_click / "
                        "chrome_type / chrome_upload_file across all open tabIds per turn, closing finished item "
                        "tabs via chrome_close_tab.",
                    )

        if mcp_tool == "chrome_eval" and consecutive_single_evals >= MAX_CONSECUTIVE_SINGLE_TAB_EVALS:
            return GateVerdict(
                False,
                f"SINGLE-TAB EVAL GRIND GATE: {consecutive_single_evals + 1} consecutive single-tab chrome_eval turns "
                f"detected on tabId={target_tab}. Stop grinding 1 tab via raw JS eval: use chrome_read_page / "
                "chrome_find / chrome_click / chrome_type / chrome_upload_file, and fan out multi-item tasks via "
                "chrome_open_tabs.",
            )

        return GateVerdict(True)

    @classmethod
    def _extract_step_chrome_calls(cls, step: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for tc in step.get("tool_calls") or []:
            if not isinstance(tc, dict) or tc.get("name") != "call_mcp_tool":
                continue
            raw_args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
            srv = str(raw_args.get("ServerName") or "").strip().strip('"')
            if srv != "chrome-bridge_local_chrome":
                continue
            tname = str(raw_args.get("ToolName") or "").strip().strip('"')
            targs = cls._decode_mcp_args(raw_args.get("Arguments"))
            out.append((tname, targs))
        return out

    @staticmethod
    def _read_tail_lines(transcript_path: str) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(transcript_path)
            with open(transcript_path, "rb") as fh:
                if size > MAX_TRANSCRIPT_SCAN_BYTES:
                    fh.seek(size - MAX_TRANSCRIPT_SCAN_BYTES)
                    fh.readline()
                lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []
        parsed: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    parsed.append(obj)
            except json.JSONDecodeError:
                continue
        return parsed

    @classmethod
    def _read_current_user_turn_steps(cls, transcript_path: str) -> list[dict[str, Any]]:
        steps = cls._read_tail_lines(transcript_path)
        last_user = -1
        for idx, step in enumerate(steps):
            if is_user_turn_boundary(step):
                last_user = idx
        return steps[last_user + 1 :] if last_user >= 0 else steps


BrowserAndWorkspacePolicy = BrowserWorkflowPolicy
