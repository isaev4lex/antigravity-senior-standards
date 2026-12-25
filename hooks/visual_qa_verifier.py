"""Stop-gate verifiers for non-empty final replies and interactive Dual-Viewport (1440px + 390px) PNG & DOM QA."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
import struct
from typing import Any

from browser_workflow_policy import BrowserWorkflowPolicy
from models import resolve_tool_path, unwrap_transcript_args
from root_cause_policy import RootCausePolicy
from slash_command_router import PURE_TRANSLATE_OR_EXPLAIN_RE
from turn_diff_tracker import TurnDiffTracker, is_project_ui_file

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MIN_DESKTOP_PNG_WIDTH = 1100
MAX_MOBILE_PNG_WIDTH = 960
MAX_EMULATED_390_LAYOUT_WIDTH = 400
STYLESHEET_ONLY_UI_EXTS = frozenset({".css", ".scss", ".sass", ".less"})
INTERACTIVE_CHROME_TOOLS = frozenset(
    {
        "chrome_click",
        "chrome_press_key",
        "chrome_type",
        "chrome_select_option",
        "chrome_drag",
        "chrome_upload_file",
    }
)
REQUIRED_DOM_AUDIT_METRICS = frozenset(
    {
        "pageHorizontalOverflowPx", "nativeSelectCount", "clippedCount", "offViewportCount",
        "tinyTargetCount", "asymmetricInsetCount", "offCenterHeaderCount", "orphanedSignOutCount",
        "unhighlightedTabGroupCount", "wrappedSegmentedControlCount", "iosZoomInputCount",
        "unadaptedWideTableCount", "rawListTextareaCount", "enumLeakCount", "unexplainedKpiCardCount",
        "squeezedWorkspaceCount", "desktopMobilePromptLeakCount", "orphanedButtonRowCount",
        "oversizedFormControlCount", "oversizedActionButtonCount", "divorcedLabelHintCount",
        "openTransientOverlayCount", "deadZoneMenuRowCount", "brokenMediaCount",
        "fixedOverlayOcclusionCount", "failedFontCount",
    }
)
GEOMETRY_DEFECT_KV_RE = re.compile(
    r'"(' + "|".join(sorted(REQUIRED_DOM_AUDIT_METRICS)) + r')"\s*:\s*(\d+)'
)
GEOMETRY_IS_MOBILE_RE = re.compile(r'"isMobile"\s*:\s*(true|false)', re.IGNORECASE)
GEOMETRY_VP_WIDTH_RE = re.compile(r'"viewport"\s*:\s*\{[^}]{0,120}?"width"\s*:\s*(\d+)')
MAX_STALLED_PREAMBLE_CHARS = 520
ASYNC_RUNNING_MARKER_RE = re.compile(
    r"(?:running\s+as\s+a\s+background\s+task|running\s+in\s+the\s+background|"
    r"launched\s+in\s+the\s+background|subagent\s+launched|workflow\s+started)",
    re.IGNORECASE,
)
ASYNC_FINISHED_MARKER_RE = re.compile(
    r"(?:finished\s+with\s+result:|background\s+task\s+completed|workflow\s+finished|subagent\s+finished)",
    re.IGNORECASE,
)
WAITING_ON_ASYNC_PROSE_RE = re.compile(
    r"(?:"
    r"\b(?:waiting\s+for\b[^\n.!?]{0,60}\b(?:finish|complete|completion|checks?|build|ci|task|subagent|workflow)|"
    r"running\s+in\s+the\s+background|already\s+running\s+in\s+the\s+background|"
    r"will\s+report\s+(?:back\s+)?(?:once|when|as\s+soon\s+as))\b|"
    r"(?:\u0436\u0434\u0443|\u0436\u0434[\u0435\u0451]\u043c|\u043e\u0436\u0438\u0434\u0430\u044e|\u0434\u043e\u0436\u0438\u0434\u0430\u044e\u0441\u044c)\s+"
    r"(?:\u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043d\u0438\u044f|\u043e\u043a\u043e\u043d\u0447\u0430\u043d\u0438\u044f|\u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442\w*|\u043e\u0442\u0432\u0435\u0442\w*)|"
    r"\u0443\u0436\u0435\s+\u0437\u0430\u043f\u0443\u0449\u0435\u043d\w*|\u0432\s+\u0444\u043e\u043d\u0435|"
    r"\u05de\u05de\u05ea\u05d9\u05df\s+\u05dc\u05e1\u05d9\u05d5\u05dd|\u05e8\u05e5\s+\u05d1\u05e8\u05e7\u05e2)",
    re.IGNORECASE,
)
HUMAN_WAIT_OR_BLOCKER_RE = re.compile(
    r"(?:"
    r"\b(?:please\s+(?:confirm|click|approve|sign\s+in|log\s+in|solve\s+the\s+captcha|enter\s+your)|"
    r"let\s+me\s+know|waiting\s+for\s+your|need(?:s)?\s+your\s+(?:click|approval|confirmation|input|login|password|token)|"
    r"ready\s+when\s+you\s+are|captcha|2fa|otp)\b|"
    r"(?:\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\w*|\u0443\u0442\u043e\u0447\u043d\u0438\w*|"
    r"\u0436\u0434\u0443\s+(?:\u0442\u0432\u043e[\u0435\u0451]\w*|\u043e\u0442\u043c\u0430\u0448\u043a\w*|\u043a\u043e\u043c\u0430\u043d\u0434\w*|\u0430\u043f\u0440\u0443\u0432\w*)|"
    r"\u0434\u0430\u0439\s+(?:\u0437\u043d\u0430\u0442\u044c|\u043e\u0442\u043c\u0430\u0448\u043a\w*|\u043a\u043e\u043c\u0430\u043d\u0434\w*)|"
    r"\u0441\u043a\u0430\u0436\u0438\b|\u043c\u0430\u044f\u043a\u043d\u0438\w*|"
    r"\u043f\u043e\u0441\u043b\u0435\s+(?:\u0442\u0432\u043e\u0435\u0433\u043e|\u0432\u0430\u0448\u0435\u0433\u043e|\u0430\u043f\u0440\u0443\u0432\w*|\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\w*)|"
    r"\u043f\u043e\s+(?:\u0442\u0432\u043e\u0435\u0439|\u0432\u0430\u0448\u0435\u0439)\s+\u043a\u043e\u043c\u0430\u043d\u0434\u0435|"
    r"\u043d\u0443\u0436(?:\u0435\u043d|\u043d\u0430|\u043d\u043e)\s+\u0442\u0432\u043e\w*|"
    r"\u043a\u0430\u043f\u0447\w*|\u0432\u043e\u0439\u0434\u0438\w*\s+\u0432|\u0432\u0432\u0435\u0434\u0438\w*\s+(?:\u043f\u0430\u0440\u043e\u043b\u044c|\u043a\u043e\u0434|\u0442\u043e\u043a\u0435\u043d)|"
    r"\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439|\u043c\u043e\u0436\u0435\u0448\u044c\s+\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0442\u044c)|"
    r"\u05ea\u05d0\u05e9\u05e8|\u05de\u05de\u05ea\u05d9\u05df\s+\u05dc\u05d0\u05d9\u05e9\u05d5\u05e8)",
    re.IGNORECASE,
)
RU_ACTION_VERBS = (
    r"\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u044e|\u043f\u0440\u043e\u0432\u0435\u0440\u044e|"
    r"\u0441\u043c\u043e\u0442\u0440\u044e|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\u044e|\u0433\u043b\u044f\u043d\u0443|"
    r"\u0447\u0438\u0442\u0430\u044e|\u043f\u0440\u043e\u0447\u0438\u0442\u0430\u044e|"
    r"\u043e\u0442\u043a\u0440\u044b\u0432\u0430\u044e|\u043e\u0442\u043a\u0440\u043e\u044e|"
    r"\u0438\u0437\u0443\u0447\u0430\u044e|\u0438\u0437\u0443\u0447\u0443|"
    r"\u0440\u0430\u0437\u0431\u0438\u0440\u0430\u044e|\u0440\u0430\u0437\u0431\u0435\u0440\u0443|"
    r"\u0430\u043d\u0430\u043b\u0438\u0437\u0438\u0440\u0443\u044e|\u043f\u0440\u043e\u0430\u043d\u0430\u043b\u0438\u0437\u0438\u0440\u0443\u044e|"
    r"\u0434\u0438\u0430\u0433\u043d\u043e\u0441\u0442\u0438\u0440\u0443\u044e|\u0441\u0432\u0435\u0440\u044f\u044e|\u0441\u0432\u0435\u0440\u044e|"
    r"\u0441\u0440\u0430\u0432\u043d\u0438\u0432\u0430\u044e|\u0441\u0440\u0430\u0432\u043d\u044e|\u0438\u0449\u0443|\u043f\u043e\u0438\u0449\u0443|"
    r"\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u044e|\u0437\u0430\u043f\u0443\u0449\u0443|"
    r"\u043f\u0440\u043e\u0433\u043e\u043d\u044f\u044e|\u043f\u0440\u043e\u0433\u043e\u043d\u044e|"
    r"\u0442\u0435\u0441\u0442\u0438\u0440\u0443\u044e|\u043f\u0440\u043e\u0442\u0435\u0441\u0442\u0438\u0440\u0443\u044e|"
    r"\u0438\u0441\u043f\u0440\u0430\u0432\u043b\u044f\u044e|\u0438\u0441\u043f\u0440\u0430\u0432\u043b\u044e|"
    r"\u043f\u043e\u043f\u0440\u0430\u0432\u043b\u044f\u044e|\u043f\u043e\u043f\u0440\u0430\u0432\u043b\u044e|\u043f\u0440\u0430\u0432\u043b\u044e|"
    r"\u0447\u0438\u043d\u044e|\u043f\u043e\u0447\u0438\u043d\u044e|"
    r"\u043e\u0431\u043d\u043e\u0432\u043b\u044f\u044e|\u043e\u0431\u043d\u043e\u0432\u043b\u044e|"
    r"\u0434\u043e\u0431\u0430\u0432\u043b\u044f\u044e|\u0434\u043e\u0431\u0430\u0432\u043b\u044e|"
    r"\u0443\u0431\u0438\u0440\u0430\u044e|\u0443\u0431\u0435\u0440\u0443|\u0443\u0434\u0430\u043b\u044f\u044e|\u0443\u0434\u0430\u043b\u044e|"
    r"\u043f\u0435\u0440\u0435\u043f\u0438\u0441\u044b\u0432\u0430\u044e|\u043f\u0435\u0440\u0435\u043f\u0438\u0448\u0443|"
    r"\u0432\u044b\u043d\u043e\u0448\u0443|\u0432\u044b\u043d\u0435\u0441\u0443|"
    r"\u0441\u043e\u0431\u0438\u0440\u0430\u044e|\u0441\u043e\u0431\u0435\u0440\u0443|\u043f\u0435\u0440\u0435\u0441\u043e\u0431\u0438\u0440\u0430\u044e|\u043f\u0435\u0440\u0435\u0441\u043e\u0431\u0435\u0440\u0443|"
    r"\u0434\u0435\u043f\u043b\u043e\u044e|\u0437\u0430\u0434\u0435\u043f\u043b\u043e\u044e|"
    r"\u043d\u0430\u043a\u0430\u0442\u044b\u0432\u0430\u044e|\u043d\u0430\u043a\u0430\u0447\u0443|"
    r"\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u044e|\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0449\u0443|"
    r"\u043f\u043e\u0434\u043d\u0438\u043c\u0430\u044e|\u043f\u043e\u0434\u043d\u0438\u043c\u0443|"
    r"\u043a\u043e\u043c\u043c\u0438\u0447\u0443|\u0437\u0430\u043a\u043e\u043c\u043c\u0438\u0447\u0443|"
    r"\u043f\u0443\u0448\u0443|\u0437\u0430\u043f\u0443\u0448\u0443|\u0441\u0442\u0430\u0432\u043b\u044e|\u043f\u043e\u0441\u0442\u0430\u0432\u043b\u044e|"
    r"\u043d\u0430\u0441\u0442\u0440\u0430\u0438\u0432\u0430\u044e|\u043d\u0430\u0441\u0442\u0440\u043e\u044e|"
    r"\u0440\u0430\u0441\u043a\u0440\u044b\u0432\u0430\u044e|\u0440\u0430\u0441\u043a\u0440\u043e\u044e|"
    r"\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u044e|\u043f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044e|"
    r"\u043f\u0435\u0440\u0435\u0447\u0438\u0442\u044b\u0432\u0430\u044e|\u043f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u044e|\u0434\u043e\u0447\u0438\u0442\u044b\u0432\u0430\u044e|\u0434\u043e\u0447\u0438\u0442\u0430\u044e|"
    r"\u0437\u0430\u0433\u0440\u0443\u0436\u0430\u044e|\u0437\u0430\u0433\u0440\u0443\u0436\u0443|\u0441\u043a\u0430\u0447\u0438\u0432\u0430\u044e|\u0441\u043a\u0430\u0447\u0430\u044e|"
    r"\u0432\u044b\u043f\u043e\u043b\u043d\u044f\u044e|\u0432\u044b\u043f\u043e\u043b\u043d\u044e|\u0432\u044b\u0437\u044b\u0432\u0430\u044e|\u0432\u044b\u0437\u043e\u0432\u0443|"
    r"\u043a\u043b\u0438\u043a\u0430\u044e|\u043a\u043b\u0438\u043a\u043d\u0443|\u043d\u0430\u0436\u0438\u043c\u0430\u044e|\u043d\u0430\u0436\u043c\u0443|"
    r"\u0432\u0432\u043e\u0436\u0443|\u0432\u0432\u0435\u0434\u0443|\u0437\u0430\u043f\u043e\u043b\u043d\u044f\u044e|\u0437\u0430\u043f\u043e\u043b\u043d\u044e|"
    r"\u043f\u0435\u0440\u0435\u0445\u043e\u0436\u0443|\u043f\u0435\u0440\u0435\u0439\u0434\u0443|\u0437\u0430\u0445\u043e\u0436\u0443|\u0437\u0430\u0439\u0434\u0443|"
    r"\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u044e|\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0443|\u0437\u0430\u0432\u0435\u0440\u0448\u0430\u044e|\u0437\u0430\u0432\u0435\u0440\u0448\u0443|"
    r"\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u044e|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0443|\u043e\u0442\u0441\u043e\u0435\u0434\u0438\u043d\u044f\u044e|\u043e\u0442\u0441\u043e\u0435\u0434\u0438\u043d\u044e|"
    r"\u043d\u0430\u0447\u0438\u043d\u0430\u044e|\u043f\u0440\u0438\u0441\u0442\u0443\u043f\u0430\u044e"
)
RU_STALLED_ACTION_RE = re.compile(
    r"^(?:(?:\u0441\u0435\u0439\u0447\u0430\u0441|\u043f\u0440\u044f\u043c\u043e\s+\u0441\u0435\u0439\u0447\u0430\u0441|"
    r"\u0443\u0436\u0435|\u0441\u043d\u0430\u0447\u0430\u043b\u0430|\u0442\u0435\u043f\u0435\u0440\u044c|"
    r"\u0434\u0430\u043b\u0435\u0435|\u0434\u0430\u043b\u044c\u0448\u0435|\u0434\u0430\u0432\u0430\u0439|"
    r"\u0449\u0430\u0441|\u043e\u043a,|\u043f\u043e\u043d\u044f\u043b,)\s+){0,2}"
    r"(?:\u044f\s+)?(?:" + RU_ACTION_VERBS + r")\b",
    re.IGNORECASE,
)
RU_COORDINATED_STALLED_RE = re.compile(
    r"\b(?:\u0438|\u0430\s+\u0442\u0430\u043a\u0436\u0435|\u0437\u0430\u0442\u0435\u043c|\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e)\s+"
    r"(?:(?:\u0441\u0435\u0439\u0447\u0430\u0441|\u0441\u0440\u0430\u0437\u0443|\u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e)\s+)?"
    r"(?:" + RU_ACTION_VERBS + r")\b",
    re.IGNORECASE,
)
RU_HABITUAL_OR_CONDITIONAL_RE = re.compile(
    r"\b(?:\u043e\u0431\u044b\u0447\u043d\u043e|\u0432\u0441\u0435\u0433\u0434\u0430|\u0435\u0441\u043b\u0438|\u043a\u043e\u0433\u0434\u0430|"
    r"\u043a\u0430\u043a\s+\u0442\u043e\u043b\u044c\u043a\u043e|\u0447\u0442\u043e\u0431\u044b\s+\u044f|"
    r"\u0432\u0435\u0447\u0435\u0440\u043e\u043c|\u0437\u0430\u0432\u0442\u0440\u0430|\u043f\u043e\u0437\u0436\u0435)\b",
    re.IGNORECASE,
)
RU_DATIVE_NOUN_CLAUSE_RE = re.compile(
    r"\b(?:\u043a|\u043a\u043e|\u043f\u043e)\s+(?:[\u0430-\u044f\u0451_-]+[,\s]+){0,3}\u0438\s+"
    r"(?:\u0434\u0435\u043f\u043b\u043e\u044e|\u043f\u0443\u0448\u0443|\u043d\u0430\u0441\u0442\u0440\u043e\u044e)\b",
    re.IGNORECASE,
)
EN_STALLED_EXPLICIT_RE = re.compile(
    r"^(?:(?:now|next|first|okay,?|ok,?|got\s+it,?)\s+){0,2}"
    r"(?:i\s*(?:'m|am|will|'ll)|we\s*(?:'re|are|will|'ll)|let\s+me|going\s+to)\s+"
    r"(?:now\s+|first\s+|quickly\s+|immediately\s+)?"
    r"(?:check(?:ing)?|inspect(?:ing)?|read(?:ing)?|look(?:ing)?\s+(?:at|into)|run(?:ning)?|"
    r"test(?:ing)?|fix(?:ing)?|patch(?:ing)?|updat(?:e|ing)|edit(?:ing)?|writ(?:e|ing)|"
    r"apply(?:ing)?|deploy(?:ing)?|build(?:ing)?|search(?:ing)?|verif(?:y|ying)|"
    r"investigat(?:e|ing)|audit(?:ing)?|analyz(?:e|ing)|debug(?:ging)?|open(?:ing)?|"
    r"fetch(?:ing)?|restart(?:ing)?|start(?:ing)?|creat(?:e|ing)|add(?:ing)?|"
    r"remov(?:e|ing)|refactor(?:ing)?|diagnos(?:e|ing)|scan(?:ning)?)\b",
    re.IGNORECASE,
)
EN_STALLED_GERUND_RE = re.compile(
    r"^(?:(?:now|first|next)\s+)?(?:checking|inspecting|reading|looking\s+(?:at|into)|running|"
    r"testing|fixing|patching|updating|editing|writing|applying|deploying|building|searching|"
    r"verifying|investigating|auditing|analyzing|debugging|opening|expanding|clicking|uploading|"
    r"downloading|re-reading|cross-checking|comparing|fetching|restarting|"
    r"starting|creating|refactoring|diagnosing|scanning)\b",
    re.IGNORECASE,
)
EN_GERUND_COPULA_RE = re.compile(
    r"^[^\n.!?]{0,45}\b(?:is|are|was|were|can|could|should|would|helps?|requires?|means?|causes?)\b",
    re.IGNORECASE,
)
HE_STALLED_ACTION_RE = re.compile(
    r"^(?:(?:\u05e2\u05db\u05e9\u05d9\u05d5|\u05e7\u05d5\u05d3\u05dd|\u05de\u05ea\u05d7\u05d9\u05dc)\s+)?"
    r"(?:\u05d1\u05d5\u05d3\u05e7|\u05d0\u05d1\u05d3\u0555\u05e7|\u05e7\u05d5\u05e8\u05d0|\u05d0\u05e7\u05e8\u05d0|"
    r"\u05de\u05e8\u05d9\u05e5|\u05d0\u05e8\u05d9\u05e5|\u05de\u05ea\u05e7\u05df|\u05d0\u05ea\u05e7\u05df|"
    r"\u05e4\u05d5\u05ea\u05d7|\u05d0\u05e4\u05ea\u05d7|\u05de\u05d7\u05e4\u05e9|\u05d0\u05d7\u05e4\u05e9|"
    r"\u05de\u05e2\u05d3\u05db\u05df|\u05d0\u05e2\u05d3\u05db\u05df|\u05de\u05e0\u05ea\u05d7|\u05d0\u05e0\u05ea\u05d7)\b"
)


@dataclass
class _TurnQaTelemetry:
    used_chrome_after_edit: bool = False
    called_chrome_eval: bool = False
    captured_png_paths: list[str] = field(default_factory=list)
    read_png_paths: list[str] = field(default_factory=list)
    defects_by_bucket: dict[str, dict[str, int]] = field(default_factory=dict)
    vp_width_by_bucket: dict[str, int] = field(default_factory=dict)
    last_interactive_edit_idx: int | None = None
    last_interactive_ui_file: str = ""
    last_interactive_action_idx: int | None = None
    last_dom_audit_planner_idx: int | None = None


class VisualAndReplyVerifier:
    """Verifies visible final turn replies and interactive desktop + mobile Retina PNG & geometry checks."""

    @staticmethod
    def visual_qa_gate_reason(edited_ui_file: str) -> str:
        has_bridge = os.path.isdir(os.path.expanduser("~/.gemini/config/plugins/chrome-bridge"))
        metric_n = len(REQUIRED_DOM_AUDIT_METRICS)
        tool_hint = (
            "Use 'chrome-bridge_local_chrome' MCP directly (NEVER ad-hoc Playwright/Puppeteer or the isolated "
            "'browser' subagent): chrome_open_tab -> actively click modified menus/links/modals & test Escape/"
            "outside-click dismissal via chrome_click / chrome_press_key -> chrome_cdp('Emulation.setDeviceMetricsOverride', "
            "{width: 1440, height: 900, deviceScaleFactor: 2, mobile: false}) & {width: 390, height: 844, "
            f"deviceScaleFactor: 2, mobile: true}} -> chrome_eval(audit_dom_geometry.js at BOTH widths -> all {metric_n} "
            "metrics === 0) -> chrome_screenshot(format='png', savePath=...) + MUST open every PNG via read_file -> "
            "chrome_cdp('Emulation.clearDeviceMetricsOverride', {}) + chrome_detach({})"
            if has_bridge
            else "Render the live UI at BOTH Desktop (1440px) AND Mobile (390px) widths, exercise interactive menus/"
            f"links/modals, run product-ui-ux-qa/scripts/audit_dom_geometry.js at both widths (all {metric_n} defect "
            "counts === 0), capture UNBLURRED 2x PNG screenshots, and inspect EVERY PNG via read_file"
        )
        return (
            f"SENIOR-STANDARDS VISUAL QA GATE: You modified UI file '{edited_ui_file}' without actually reading "
            f"rendered 1440px + 390px screenshots via read_file AFTER your final UI edit. {tool_hint}. Critically "
            "audit human interaction comfort (transient dropdowns/submenus/popovers auto-closing on link click, "
            "SPA/HTMX route transitions, Escape & outside click; full-row hit targets; zero floating-island or "
            "sticky-header occlusion of controls/avatars; zero broken images/videos including .HEIC/.MOV previews), "
            "form & layout psychology (~540-640px centered forms, zero >660px stretched inputs or >330px numeric "
            "fields, zero >420px brick CTAs, zero >180px divorced label hints), and typography/palette preservation."
        )

    @classmethod
    def verify_non_empty_final_reply(
        cls, turn_steps: list[dict[str, Any]], raw_user_input: str = ""
    ) -> str | None:
        planner_steps = [s for s in turn_steps if s.get("type") == "PLANNER_RESPONSE"]
        if not planner_steps:
            return None
        last_planner = planner_steps[-1]
        if last_planner.get("tool_calls"):
            return None
        final_text = str(last_planner.get("content") or "").strip()
        if not final_text:
            had_prior_activity = len(planner_steps) >= 2 or any(bool(s.get("tool_calls")) for s in planner_steps)
            if not had_prior_activity:
                return None
            return (
                "SENIOR-STANDARDS EMPTY FINAL REPLY GATE: Your final turn response is empty/whitespace-only after tool "
                "execution, which causes the UI to collapse your earlier updates into the hidden steps drawer and render "
                "a blank turn! Output a clear, visible summary of your current progress or complete final answer now."
            )
        if raw_user_input and (
            PURE_TRANSLATE_OR_EXPLAIN_RE.search(raw_user_input)
            or RootCausePolicy.is_human_message_draft_prompt(raw_user_input)
        ):
            return None
        return cls.verify_no_stalled_action_promise(turn_steps, final_text)

    @classmethod
    def verify_no_stalled_action_promise(
        cls,
        turn_steps: list[dict[str, Any]],
        final_text: str,
    ) -> str | None:
        plain = re.sub(r"[*_`]+", "", final_text).strip()
        if not plain or len(plain) > MAX_STALLED_PREAMBLE_CHARS:
            return None
        if "```" in final_text or re.search(r"^\s*#{1,4}\s+", final_text, re.MULTILINE):
            return None
        if plain.rstrip(" \"')]\u00bb").endswith("?"):
            return None
        if WAITING_ON_ASYNC_PROSE_RE.search(plain) or HUMAN_WAIT_OR_BLOCKER_RE.search(plain):
            return None
        if cls._has_pending_background_task(turn_steps):
            return None

        had_prior_tools = any(
            bool(s.get("tool_calls"))
            for s in turn_steps[:-1]
            if s.get("type") == "PLANNER_RESPONSE"
        )
        segments = [seg.strip(" -:\u2013") for seg in re.split(r"(?<=[.!])\s+|\n+", plain) if seg.strip()]
        if not segments:
            return None
        candidates = [segments[-1]] if (had_prior_tools and len(segments) >= 2) else [segments[0]]
        if not had_prior_tools and len(segments) >= 2:
            candidates.append(segments[-1])

        matched_segment = ""
        for seg in candidates:
            if cls._is_stalled_action_segment(seg):
                matched_segment = seg[:140]
                break
        if not matched_segment:
            return None
        return (
            f"SENIOR-STANDARDS STALLED ACTION GATE: You announced an in-progress action (\"{matched_segment}\") "
            "and ended the turn with ZERO tool calls! Emitting text without a tool call terminates the turn "
            "immediately and leaves the user hanging. Execute the promised tool calls RIGHT NOW in this turn "
            "and report the verified result (never output a standalone progress preamble without tool calls)."
        )

    @staticmethod
    def _is_stalled_action_segment(segment: str) -> bool:
        if RU_STALLED_ACTION_RE.search(segment) or HE_STALLED_ACTION_RE.search(segment):
            return True
        cleaned_coord = RU_DATIVE_NOUN_CLAUSE_RE.sub(" ", segment)
        if (
            len(cleaned_coord) <= 220
            and RU_COORDINATED_STALLED_RE.search(cleaned_coord)
            and not RU_HABITUAL_OR_CONDITIONAL_RE.search(cleaned_coord)
        ):
            return True
        if EN_STALLED_EXPLICIT_RE.search(segment):
            return True
        if EN_STALLED_GERUND_RE.search(segment):
            if not EN_GERUND_COPULA_RE.search(segment):
                return True
        return False

    @staticmethod
    def _has_pending_background_task(turn_steps: list[dict[str, Any]]) -> bool:
        pending = False
        for step in turn_steps:
            stype = step.get("type")
            content = str(step.get("content") or "")
            if stype == "GENERIC":
                if step.get("status") == "RUNNING" or ASYNC_RUNNING_MARKER_RE.search(content):
                    pending = True
            elif stype == "SYSTEM_MESSAGE":
                if ASYNC_FINISHED_MARKER_RE.search(content):
                    pending = False
        return pending

    @classmethod
    def verify_dual_viewport_qa(
        cls,
        turn_steps: list[dict[str, Any]],
        last_ui_edit_idx: int | None,
        *,
        cwd: str = "",
    ) -> str | None:
        if last_ui_edit_idx is None:
            return None

        tel = cls._collect_turn_qa_telemetry(turn_steps, last_ui_edit_idx, cwd=cwd)
        read_dims = cls._collect_unique_png_dims(tel.read_png_paths, cwd=cwd)
        if tel.used_chrome_after_edit and not read_dims:
            unread = ", ".join(os.path.basename(p) for p in tel.captured_png_paths[:6]) or "none"
            return (
                f"SENIOR-STANDARDS VISUAL QA GATE: You ran Chrome after UI edits (captured: [{unread}]) without "
                "inspecting unblurred PNG screenshots via read_file! Never claim UI looks good blindly: save PNGs "
                "at BOTH 1440x900 @ 2x and 390x844 @ 2x, open EVERY screenshot via read_file, and audit layout "
                "proportions, fonts, CTA alignment, and mobile responsiveness critically before finishing."
            )

        if read_dims:
            has_desktop = any(w >= MIN_DESKTOP_PNG_WIDTH for w, _ in read_dims)
            has_mobile = any(w <= MAX_MOBILE_PNG_WIDTH for w, _ in read_dims)
            if not has_desktop or not has_mobile:
                observed = ", ".join(f"{w}x{h}" for w, h in read_dims[:6])
                missing = (
                    "Mobile (390x844 @ 2x -> 780px wide)"
                    if not has_mobile
                    else "Desktop (1440x900 @ 2x -> 2880px wide)"
                )
                return (
                    f"SENIOR-STANDARDS DUAL-VIEWPORT QA GATE: PNG screenshots opened via read_file after your last "
                    f"UI edit have pixel dimensions [{observed}] - missing {missing}! Emulate BOTH Desktop "
                    "(width=1440, height=900, deviceScaleFactor=2, mobile=false) AND Mobile (width=390, height=844, "
                    "deviceScaleFactor=2, mobile=true) via chrome_cdp('Emulation.setDeviceMetricsOverride', ...), "
                    "capture and inspect unblurred PNG screenshots via read_file at BOTH viewports, then restore "
                    "via Emulation.clearDeviceMetricsOverride."
                )

        dom_err = cls._verify_dom_buckets_and_completeness(tel, read_dims)
        if dom_err is not None:
            return dom_err
        return cls._verify_interactive_journey(tel, last_ui_edit_idx)

    @classmethod
    def _collect_turn_qa_telemetry(
        cls,
        turn_steps: list[dict[str, Any]],
        last_ui_edit_idx: int,
        *,
        cwd: str,
    ) -> _TurnQaTelemetry:
        tel = _TurnQaTelemetry()
        tel.last_interactive_edit_idx, tel.last_interactive_ui_file = cls._find_last_interactive_ui_edit(
            turn_steps, cwd=cwd
        )
        cur_planner_idx = -1
        for idx, step in enumerate(turn_steps):
            stype = step.get("type")
            if stype == "GENERIC":
                if cur_planner_idx > last_ui_edit_idx:
                    cls._record_dom_audit_output(cur_planner_idx, str(step.get("content") or ""), tel)
                continue
            if stype != "PLANNER_RESPONSE":
                continue
            cur_planner_idx = idx
            for tc_pos, tc in enumerate(step.get("tool_calls") or []):
                if isinstance(tc, dict):
                    cls._record_qa_tool_call(turn_steps, idx, tc_pos, tc, last_ui_edit_idx, cwd, tel)
        return tel

    @classmethod
    def _record_qa_tool_call(
        cls,
        turn_steps: list[dict[str, Any]],
        planner_idx: int,
        tc_pos: int,
        tc: dict[str, Any],
        last_ui_edit_idx: int,
        cwd: str,
        tel: _TurnQaTelemetry,
    ) -> None:
        tname = str(tc.get("name") or "")
        targs = unwrap_transcript_args(tc.get("args"))
        extracted = BrowserWorkflowPolicy.extract_chrome_call(tname, targs)
        if extracted is not None:
            c_tool, c_args = extracted
            if (
                c_tool in INTERACTIVE_CHROME_TOOLS
                and tel.last_interactive_edit_idx is not None
                and planner_idx > tel.last_interactive_edit_idx
                and cls._step_tool_call_succeeded(turn_steps, planner_idx, tc_pos)
            ):
                tel.last_interactive_action_idx = planner_idx
            if planner_idx <= last_ui_edit_idx:
                return
            tel.used_chrome_after_edit = True
            if c_tool == "chrome_eval":
                tel.called_chrome_eval = True
            elif c_tool == "chrome_screenshot":
                sp = cls._clean_path(c_args.get("savePath"))
                if sp.lower().endswith(".png"):
                    tel.captured_png_paths.append(resolve_tool_path(sp, cwd))
            return
        if planner_idx > last_ui_edit_idx and tname == "read_file":
            rp = cls._clean_path(targs.get("Path"))
            if rp.lower().endswith(".png"):
                tel.read_png_paths.append(resolve_tool_path(rp, cwd))

    @classmethod
    def _find_last_interactive_ui_edit(
        cls, turn_steps: list[dict[str, Any]], *, cwd: str
    ) -> tuple[int | None, str]:
        tracker = TurnDiffTracker()
        last_idx: int | None = None
        last_name = ""
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            for tc_pos, tc in enumerate(step.get("tool_calls") or []):
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                if tname not in ("write_file", "edit_file"):
                    continue
                if not cls._step_tool_call_succeeded(turn_steps, idx, tc_pos):
                    continue
                targs = unwrap_transcript_args(tc.get("args"))
                raw_p = str(targs.get("Path") or targs.get("TargetFile") or "").strip()
                if not raw_p:
                    continue
                resolved = resolve_tool_path(raw_p, cwd)
                comment_only = tracker.record_file_tool(tname, resolved, targs)
                ext = os.path.splitext(resolved.lower())[1]
                if not comment_only and ext not in STYLESHEET_ONLY_UI_EXTS and is_project_ui_file(resolved, cwd=cwd):
                    last_idx = idx
                    last_name = os.path.basename(resolved)
        return last_idx, last_name

    @staticmethod
    def _step_tool_call_succeeded(turn_steps: list[dict[str, Any]], planner_idx: int, tc_pos: int) -> bool:
        generics: list[dict[str, Any]] = []
        cursor = planner_idx + 1
        while cursor < len(turn_steps):
            st = turn_steps[cursor].get("type")
            if st == "GENERIC":
                generics.append(turn_steps[cursor])
            elif st != "SYSTEM_MESSAGE":
                break
            cursor += 1
        if tc_pos >= len(generics):
            return True
        res = generics[tc_pos]
        if str(res.get("status") or "").upper() == "ERROR" or bool(res.get("error")):
            return False
        content = str(res.get("content") or "").lstrip()
        err_low = f"{res.get('error') or ''} {content[:240]}".lower()
        return not (
            content.startswith("Encountered error in tool execution:")
            or "denied by pre-tool hook" in err_low
        )

    @staticmethod
    def _record_dom_audit_output(planner_idx: int, content: str, tel: _TurnQaTelemetry) -> None:
        if "<untrusted_webpage_content>" not in content:
            return
        matches = list(GEOMETRY_DEFECT_KV_RE.finditer(content))
        if not matches:
            return
        mob_m = GEOMETRY_IS_MOBILE_RE.search(content)
        vp_m = GEOMETRY_VP_WIDTH_RE.search(content)
        vp_w = int(vp_m.group(1)) if vp_m else 0
        if mob_m:
            bucket = "mobile" if mob_m.group(1).lower() == "true" else "desktop"
        elif vp_m:
            bucket = "mobile" if vp_w <= 640 else "desktop"
        else:
            bucket = "latest"
        new_metrics = {m.group(1): int(m.group(2)) for m in matches}
        if REQUIRED_DOM_AUDIT_METRICS.issubset(new_metrics.keys()):
            tel.last_dom_audit_planner_idx = planner_idx
        if len(new_metrics) >= len(tel.defects_by_bucket.get(bucket, {})):
            tel.defects_by_bucket[bucket] = new_metrics
            if vp_w > 0:
                tel.vp_width_by_bucket[bucket] = vp_w

    @staticmethod
    def _verify_dom_buckets_and_completeness(
        tel: _TurnQaTelemetry, read_dims: list[tuple[int, int]]
    ) -> str | None:
        metric_n = len(REQUIRED_DOM_AUDIT_METRICS)
        if tel.used_chrome_after_edit and not tel.defects_by_bucket:
            return (
                "SENIOR-STANDARDS DOM GEOMETRY GATE: You inspected Chrome after UI edits without evaluating "
                "audit_dom_geometry.js via chrome_eval! Run product-ui-ux-qa/scripts/audit_dom_geometry.js at BOTH "
                "1440px Desktop and 390px Mobile (verifying overflow, form control width psychology, transient "
                f"overlay dismissal, full-row hit targets, loaded fonts, and all {metric_n} metrics === 0)."
            )
        nonzero_items = [
            f"{'' if bucket == 'latest' else bucket + '.'}{k}={v}"
            for bucket, metrics in sorted(tel.defects_by_bucket.items())
            for k, v in sorted(metrics.items())
            if v > 0
        ]
        if nonzero_items:
            summary = ", ".join(nonzero_items)
            return (
                f"SENIOR-STANDARDS DOM GEOMETRY GATE: Latest browser geometry audit still reports unresolved UI "
                f"defects ({summary}). Fix the CSS/DOM/overlay defects and re-run audit_dom_geometry.js + read_file "
                "screenshots until all defect metrics === 0 before reporting done."
            )
        mob_vp_w = tel.vp_width_by_bucket.get("mobile", 0)
        has_390_2x_png = any(740 <= w <= 810 for w, _ in read_dims)
        if mob_vp_w > MAX_EMULATED_390_LAYOUT_WIDTH and (
            has_390_2x_png or not any(810 < w <= 960 for w, _ in read_dims)
        ):
            return (
                f"SENIOR-STANDARDS DOM GEOMETRY GATE: Mobile layout viewport inflated to {mob_vp_w}px (> 390px "
                "emulated width), proving unbreakable horizontal min-width content (nowrap buttons/headers/grids) "
                "overflowed 390px! Fix the overflowing CSS flex/grid items and re-run audit_dom_geometry.js at 390px "
                "until viewport.width === 390 and pageHorizontalOverflowPx === 0."
            )
        if tel.called_chrome_eval and tel.defects_by_bucket:
            missing_viewports = [vp for vp in ("desktop", "mobile") if vp not in tel.defects_by_bucket]
            if missing_viewports:
                return (
                    f"SENIOR-STANDARDS DOM GEOMETRY GATE: Missing audit_dom_geometry.js run for {missing_viewports}! "
                    f"Evaluate the full {metric_n}-metric audit_dom_geometry.js script at BOTH 1440px Desktop and 390px Mobile."
                )
            for vp_name in ("desktop", "mobile"):
                missing_keys = sorted(REQUIRED_DOM_AUDIT_METRICS - set(tel.defects_by_bucket[vp_name].keys()))
                if missing_keys:
                    preview = ", ".join(missing_keys[:6])
                    return (
                        f"SENIOR-STANDARDS DOM GEOMETRY GATE: {vp_name} geometry audit is missing {len(missing_keys)}/{metric_n} "
                        f"required DomGeometryAuditor metrics ({preview}). Evaluate the full unmodified "
                        "skills/product-ui-ux-qa/scripts/audit_dom_geometry.js script at BOTH 1440px and 390px."
                    )
        return None

    @staticmethod
    def _verify_interactive_journey(tel: _TurnQaTelemetry, last_ui_edit_idx: int) -> str | None:
        if not (tel.used_chrome_after_edit and tel.called_chrome_eval and tel.last_interactive_edit_idx is not None):
            return None
        metric_n = len(REQUIRED_DOM_AUDIT_METRICS)
        if tel.last_interactive_action_idx is None:
            return (
                f"SENIOR-STANDARDS INTERACTIVE VISUAL QA GATE: You modified interactive UI '{tel.last_interactive_ui_file}' "
                "and ran static screenshot/geometry checks with ZERO live user interactions! Real humans click menus, "
                "links, and controls: exercise the modified UI via chrome_click / chrome_press_key / chrome_type "
                "(open dropdowns/submenus/modals -> click navigation/action items -> verify immediate auto-close "
                "across route/HTMX/SPA swaps, Escape & outside-click dismissal, active nav sync, and unlocked scroll), "
                f"then re-run audit_dom_geometry.js (verifying openTransientOverlayCount === 0 across all {metric_n} "
                "metrics) and inspect updated screenshots via read_file."
            )
        min_required_audit_idx = max(last_ui_edit_idx, tel.last_interactive_action_idx)
        if tel.last_dom_audit_planner_idx is None or tel.last_dom_audit_planner_idx <= min_required_audit_idx:
            return (
                f"SENIOR-STANDARDS INTERACTIVE VISUAL QA GATE: You interacted with '{tel.last_interactive_ui_file}' "
                "via Chrome tools, but did not run the full audit_dom_geometry.js script AFTER your final interactive "
                "click/action! Evaluate skills/product-ui-ux-qa/scripts/audit_dom_geometry.js AFTER your latest "
                "click/navigation step so stuck submenus, leaked popovers, and orphaned scroll-locks "
                "(openTransientOverlayCount === 0) are verified on the resulting DOM."
            )
        return None

    @classmethod
    def _collect_unique_png_dims(cls, paths: list[str], *, cwd: str = "") -> list[tuple[int, int]]:
        dims: list[tuple[int, int]] = []
        seen_paths: set[str] = set()
        for candidate in paths:
            norm = resolve_tool_path(candidate, cwd)
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            wh = cls._read_png_dimensions(norm)
            if wh is not None:
                dims.append(wh)
        return dims

    @staticmethod
    def _clean_path(raw: Any) -> str:
        s = str(raw or "").strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            s = s[1:-1]
        return s.strip()

    @staticmethod
    def _read_png_dimensions(path: str) -> tuple[int, int] | None:
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                return None
            with open(path, "rb") as fh:
                head = fh.read(24)
            if len(head) < 24 or head[:8] != PNG_SIGNATURE or head[12:16] != b"IHDR":
                return None
            width, height = struct.unpack(">II", head[16:24])
            return (width, height) if width > 0 and height > 0 else None
        except OSError:
            return None
