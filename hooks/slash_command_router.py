"""
Universal Zero-False-Positive Slash-Command & Skill Auto-Router (SlashCommandAutoRouter):
Automatically detects when a user turn genuinely calls for an Antigravity workflow slash command
(/security-review, /product-ui-ux-qa, /production-engineering, /project-guru, /boost, /goal,
/plan, /grill-me, /run-workflow, /teamwork, /learn, /schedule, /automation, /browser,
/generative_ui, /agy-customizations, /mcp-app-development, /plugin, /antigravity-guide,
/migrate-agent-settings, /migrate-workflows, /compact) or an installed workspace/plugin skill,
enforcing strict negative-context disambiguation so look-alike keywords never false-trigger.
"""
from __future__ import annotations

import os
import re
from typing import Any

from autonomous_orchestration_policy import BROAD_MULTI_DOMAIN_MISSION_RE, WORKFLOW_OR_TEAMWORK_RE, AutonomousOrchestrationPolicy
from campaign_policy import CampaignExecutionPolicy, META_QUOTED_PROMPT_RE, is_pause_or_readonly_prompt
from codebase_scale_policy import CodebaseScalePolicy
from workspace_canon_policy import WorkspaceCanonPolicy

MAX_SKILL_FRONTMATTER_BYTES = 2048
MAX_SKILL_PRELOAD_CHARS = 5600
MAX_DYNAMIC_SKILLS_PER_TURN = 2
COMPACT_ADVISORY_TOKEN_THRESHOLD = 165000
CAREER_SKILL_CUE_RE = re.compile(r"\b(?:cv|resume|rezumeshka|job[- ]?search|career|linkedin)\b", re.IGNORECASE)

INTERNAL_SKIP_SKILLS = frozenset({
    "security-review", "product-ui-ux-qa", "production-engineering", "project-guru", "conversations",
    "swarm_monitor", "swarm_pane", "swarm_narrator", "native_swarm", "chrome-bridge",
})
GENERIC_TRIGGER_STOPLIST = frozenset({
    "security", "cybersecurity", "review", "project", "projects", "design", "frontend", "backend",
    "python", "django", "fastapi", "docker", "linux", "macos", "windows", "server", "servers",
    "plugin", "plugins", "system", "google", "claude", "import", "history", "linkedin", "github",
    "resume", "interviews", "applications", "android", "wordpress", "joomla", "guitar",
    "translation", "translations", "personal", "company", "other", "local", "guide", "chrome",
    "bridge", "workflow", "workflows", "automation",
})

EXPLICIT_LEADING_SLASH_RE = re.compile(r"(?:^|\s)/([a-z0-9][a-z0-9_-]{1,36})\b", re.IGNORECASE)

JOB_SEARCH_OR_CAREER_CONTEXT_RE = re.compile(
    r"(?:"
    r"\b(?:job\s+search|search\s+for\s+jobs|apply\s+(?:to|for)\s+(?:jobs|roles|positions|openings)|"
    r"job\s+(?:applications?|openings?|listings?|portals?|boards?)|recruiter\s+(?:message|reply|outreach)|"
    r"send\s+my\s+(?:cv|resume)|salary\s+expectations?)\b|"
    r"\b(?:\u0438\u0441\u043a\u0430\u0442\u044c\s+\u0440\u0430\u0431\u043e\u0442\u0443|"
    r"\u043f\u043e\u0438\u0441\u043a\w*\s+\u0440\u0430\u0431\u043e\u0442\w*|"
    r"\u0432\u0430\u043a\u0430\u043d\u0441\u0438[\u044f\u0438\u044e\u0439\u044f\u043c]|"
    r"\u043e\u0442\u043a\u043b\u0438\u043a\w*\s+\u043d\u0430|"
    r"\u0438\u043c\u0435\u043b\u0438\s+\u043c\u043e[\u0435\u0451]\s+\u0440\u0435\u0437\u044e\u043c\u0435|"
    r"\u0437\u0430\u0440\u043f\u043b\u0430\u0442\u043d\w+\s+\u043e\u0436\u0438\u0434\u0430\u043d\w*|"
    r"\u0440\u0430\u0441\u0441\u044b\u043b\u043a\w*\s+\u0440\u0435\u0437\u044e\u043c\u0435)\b"
    r")",
    re.IGNORECASE,
)

PURE_TRANSLATE_OR_EXPLAIN_RE = re.compile(
    r"^[\s.!?]*(?:translate\b|only\s+(?:translate|explain)\b|"
    r"\u043f\u0435\u0440\u0435\u0432\u0435\u0434\u0438\b|\u0442\u043e\u043b\u044c\u043a\u043e\s+(?:\u043f\u0435\u0440\u0435\u0432\u0435\u0434\u0438|\u043e\u0431\u044a\u044f\u0441\u043d\u0438)\b)",
    re.IGNORECASE,
)

SECURITY_AUDIT_EXPLICIT_RE = re.compile(
    r"(?:"
    r"\b(?:security\s+(?:review|audit|check|assessment|hardening|scan|issues?|flaws?|holes?|risks?|bugs?)|"
    r"threat\s+model\w*|pentest\w*|penetration\s+test\w*|owasp|"
    r"(?:check|audit|scan|review|inspect|test|harden)\b[^\n.!?]{0,70}\b"
    r"(?:vulnerabilit\w*|exploits?|idor|sqli|sql\s+injection|xss|ssrf|csrf|rce|"
    r"command\s+injection|path\s+traversal|auth\s+bypass|privilege\s+escalation|rls\s+polic\w*)|"
    r"\b(?:idor|sql\s+injection|sqli|xss|ssrf|csrf|path\s+traversal|prototype\s+pollution)\b)|"
    r"(?:\b(?:\u0430\u0443\u0434\u0438\u0442\w*\s+\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*|"
    r"\u0440\u0435\u0432\u044c\u044e\s+\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*|"
    r"\u043f\u0440\u043e\u0432\u0435\u0440\u043a\w+\s+\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*|"
    r"\u0434\u044b\u0440\w*\s+\u0432\s+\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*|"
    r"\u0441\s+\u0442\u043e\u0447\u043a\u0438\s+\u0437\u0440\u0435\u043d\u0438\u044f\s+(?:\u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\w*|\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\w*)|"
    r"\u043f\u0435\u043d\u0442\u0435\u0441\u0442\w*|\u0443\u044f\u0437\u0432\u0438\u043c\u043e\u0441\u0442\w*|"
    r"\u0438\u043d\u044a\u0435\u043a\u0446\u0438\w*|\u043e\u0431\u0445\u043e\u0434\w*\s+\u0430\u0432\u0442\u043e\u0440\u0438\u0437\u0430\u0446\w*)\b|"
    r"\b(?:\u043f\u0440\u043e\u0432\u0435\u0440\u044c|\u0440\u0430\u0437\u0431\u0435\u0440\w*|\u0437\u0430\u043a\u0440\u043e\u0439|\u0443\u0441\u0438\u043b\u044c)"
    r"[^\n.!?]{0,70}\b(?:\u043f\u043e\s+\u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\w*|"
    r"\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e\u0441\u0442\w*|\u0437\u0430\u0449\u0438\u0442\w*\s+(?:api|\u044d\u043d\u0434\u043f\u043e\u0438\u043d\u0442\w*|\u0441\u0435\u0440\u0432\u0435\u0440\w*|\u043a\u043e\u0434\w*|\u0442\u043e\u043a\u0435\u043d\w*)))"
    r")",
    re.IGNORECASE,
)

SECURITY_SENSITIVE_CODE_BUILD_RE = re.compile(
    r"\b(?:implement|build|write|add|refactor|fix|configure|"
    r"\u0441\u0434\u0435\u043b\u0430\u0439|\u043d\u0430\u043f\u0438\u0448\u0438|\u0434\u043e\u0431\u0430\u0432\u044c|"
    r"\u043d\u0430\u0441\u0442\u0440\u043e\u0439|\u043f\u043e\u0447\u0438\u043d\u0438|\u043f\u0435\u0440\u0435\u043f\u0438\u0448\u0438)\b"
    r"[^\n.!?]{0,80}\b(?:auth(?:entication|orization)?|oauth2?|oidc|jwt|rbac|rls|"
    r"webhook\w*|settlement\w*|underpay\w*|payment\s+(?:webhook|checkout|endpoint|fee\w*)|hmac|csrf|"
    r"sudoers|ufw|iptables|nftables|fail2ban|ssh\s+hardening|"
    r"\u0430\u0432\u0442\u043e\u0440\u0438\u0437\u0430\u0446\w*|\u0430\u0443\u0442\u0435\u043d\u0442\u0438\u0444\u0438\u043a\u0430\u0446\w*|"
    r"\u043f\u0440\u043e\u0432\u0435\u0440\u043a\w+\s+(?:\u0442\u043e\u043a\u0435\u043d\w*|\u043f\u043e\u0434\u043f\u0438\u0441\w*|\u043f\u0440\u0430\u0432)|"
    r"\u0432\u0435\u0431\u0445\u0443\u043a\w*|\u043d\u0435\u0434\u043e\u043f\u043b\u0430\u0442\w*|\u043f\u043b\u0430\u0442[\u0435\u0451]\u0436\u043d\w+\s+\u0448\u043b\u044e\u0437\w*|\u043f\u0440\u0438[\u0435\u0451]\u043c\w*\s+\u043f\u043b\u0430\u0442\u0435\u0436\w*)\b",
    re.IGNORECASE,
)

UI_UX_BUILD_RE = re.compile(
    r"\b(?:build|design|redesign|style|fix|create|overhaul|update|refactor|"
    r"\u0441\u0434\u0435\u043b\u0430\u0439|\u043f\u0435\u0440\u0435\u0434\u0435\u043b\u0430\u0439|\u0441\u0432\u0435\u0440\u0441\u0442\u0430\u0439|"
    r"\u043f\u043e\u043f\u0440\u0430\u0432\u044c|\u043f\u043e\u0447\u0438\u043d\u0438|\u043e\u0431\u043d\u043e\u0432\u0438|\u043d\u0430\u0440\u0438\u0441\u0443\u0439|\u043f\u0435\u0440\u0435\u043a\u0440\u044b\u0432\u0430\w*|\u043d\u0430\u043b\u0435\u0437\u0430\w*)\b"
    r"[^\n.!?]{0,75}\b(?:dashboard|modal|drawer|sidebar|navbar|header|submenu|sub[- ]?menu|dropdown|popover|layout|ui|ux|css|tailwind|heic|heif|overlap\w*|occlud\w*|"
    r"search\s+(?:bar|page|panel|popover|box)|typeahead|autocomplete|filter\s+(?:bar|strip|pills?)|landing\s+page|web\s+(?:panel|page|interface|app)|website|site|pages?|templates?|fonts?|component|mobile\s+view|"
    r"\u0434\u0430\u0448\u0431\u043e\u0440\u0434\w*|\u043c\u043e\u0434\u0430\u043b\w*|\u0441\u0430\u0431[-\s]?\u043c\u0435\u043d\u044e|\u043f\u043e\u0434\u043c\u0435\u043d\u044e|\u043c\u0435\u043d\u044e|\u043f\u043e\u043f\u043e\u0432\u0435\u0440\w*|\u0432[\u0435\u0451]\u0440\u0441\u0442\u043a\w*|"
    r"\u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\w*|\u0432\u0435\u0431-\u043f\u0430\u043d\u0435\u043b\w*|\u0448\u0430\u043f\u043a\w*|\u043f\u043b\u0430\u0448\u043a\w*|\u0430\u0432\u0430\u0442\u0430\u0440\w*|\u043f\u0440\u0435\u0432\u044c\u044e|"
    r"\u0441\u0442\u0440\u043e\u043a\w*\s+\u043f\u043e\u0438\u0441\u043a\w*|\u0430\u0432\u0442\u043e\u0434\u043e\u043f\u043e\u043b\u043d\u0435\u043d\w*|\u0444\u0438\u043b\u044c\u0442\u0440\w*\s+\u043f\u043e\u0438\u0441\u043a\w*|\u0430\u0434\u043c\u0438\u043d\u043a\w*|\u044d\u043a\u0440\u0430\u043d\w*|\u0448\u0440\u0438\u0444\u0442\w*|\u0441\u0430\u0439\u0442\w*|\u0441\u0442\u0440\u0430\u043d\u0438\u0446\w*|\u043a\u043d\u043e\u043f\w*)\b",
    re.IGNORECASE,
)

PRODUCTION_ENGINEERING_RE = re.compile(
    r"\b(?:implement|architect|build|refactor|migrate|deploy|wire|harden|fix|"
    r"\u0441\u0434\u0435\u043b\u0430\u0439|\u043d\u0430\u043f\u0438\u0448\u0438|\u043f\u0435\u0440\u0435\u043f\u0438\u0448\u0438|"
    r"\u043f\u0440\u0438\u043a\u0440\u0443\u0442\u0438|\u0440\u0430\u0437\u0432\u0435\u0440\u043d\u0438|\u0441\u043c\u0438\u0433\u0440\u0438\u0440\u0443\u0439)\b"
    r"[^\n.!?]{0,85}\b(?:daemon|background\s+worker|celery|queue\s+worker|sync\s+pipeline|"
    r"rollout\s+pipeline|db\s+migration|database\s+migration|storage\s+migration|scraper\s+pool|"
    r"lease\s+lock|circuit\s+breaker|kill[- ]?switch|lockout|quarantine|attestation|zero[- ]downtime|"
    r"\u0434\u0435\u043c\u043e\u043d\w*|\u0444\u043e\u043d\u043e\u0432\w+\s+\u0432\u043e\u0440\u043a\u0435\u0440\w*|"
    r"\u043e\u0447\u0435\u0440\u0435\u0434\w*\s+\u0432\u043e\u0440\u043a\u0435\u0440\w*|\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\w*|\u043a\u0430\u0440\u0430\u043d\u0442\u0438\u043d\w*|"
    r"\u043c\u0438\u0433\u0440\u0430\u0446\u0438\w+\s+(?:\u0431\u0434|\u0431\u0430\u0437\u044b|\u0445\u0440\u0430\u043d\u0438\u043b\u0438\u0449\w*)|"
    r"\u043f\u0430\u0439\u043f\u043b\u0430\u0439\u043d\w*\s+\u0441\u0438\u043d\u0445\u0440\u043e\u043d\u0438\u0437\u0430\u0446\w*)\b",
    re.IGNORECASE,
)

PROJECT_GURU_RE = re.compile(
    r"(?:\b(?:study|learn|master|audit|inspect|review)\s+(?:the\s+)?(?:entire|whole)\s+(?:project|codebase|repository|repo)\b|"
    r"\bbecome\s+an?\s+(?:expert|guru)\s+in\s+(?:this|the)\s+(?:project|codebase|repo)\b|"
    r"\b(?:\u0438\u0437\u0443\u0447\w*|\u043f\u0440\u043e\u0447\u0438\u0442\u0430\w*|\u043f\u0440\u043e\u0430\u0443\u0434\u0438\u0440\u0443\w*|\u043f\u043e\u0441\u043c\u043e\u0442\u0440\w*|\u043f\u0440\u043e\u0432\u0435\u0440\w*|\u0440\u0430\u0437\u0431\u0435\u0440\w*)\s+\u0432\u0435\u0441\u044c\s+(?:\u043f\u0440\u043e\u0435\u043a\u0442|\u0440\u0435\u043f\u043e\u0437\u0438\u0442\u043e\u0440\u0438\u0439|\u043a\u043e\u0434)\b|"
    r"\b\u0441\u0442\u0430\u043d\u044c\s+(?:\u0433\u0443\u0440\u0443|\u044d\u043a\u0441\u043f\u0435\u0440\u0442\u043e\u043c)\s+(?:\u043f\u0440\u043e\u0435\u043a\u0442\u0430|\u043a\u043e\u0434\u043e\u0432\u043e\u0439\s+\u0431\u0430\u0437\u044b)\b)",
    re.IGNORECASE,
)

BOOST_DEEP_REASONING_RE = re.compile(
    r"(?:\b(?:race\s+condition|deadlock|livelock|heisenbug|toctou|memory\s+leak|fd\s+leak|socket\s+leak|data\s+corruption|split[- ]brain|intermittent\s+(?:crash|hang|deadlock|failure)|flaky\s+concurrency)\b|"
    r"\b(?:\u0433\u043e\u043d\u043a\w+\s+(?:\u043f\u043e\u0442\u043e\u043a\w*|\u0437\u0430\u043f\u0440\u043e\u0441\w*|\u0434\u0430\u043d\u043d\w*)|\u0434\u0435\u0434\u043b\u043e\u043a\w*|\u0432\u0437\u0430\u0438\u043c\u043e\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u043a\w*|"
    r"\u0443\u0442\u0435\u0447\u043a\w+\s+(?:\u043f\u0430\u043c\u044f\u0442\w*|\u0441\u043e\u043a\u0435\u0442\w*|\u0434\u0435\u0441\u043a\u0440\u0438\u043f\u0442\u043e\u0440\w*)|\u043f\u043b\u0430\u0432\u0430\u044e\u0449\w+\s+(?:\u0431\u0430\u0433\w*|\u043a\u0440\u0430\u0448\w*|\u0437\u0430\u0432\u0438\u0441\u0430\u043d\w*))\b)",
    re.IGNORECASE,
)
PLAN_FIRST_EXPLICIT_RE = re.compile(
    r"(?:\b(?:do\s+not|don'?t)\s+(?:edit|change|modify|write)\s+(?:any\s+)?(?:code|files)\s+yet\b[\s\S]{0,60}?\bplan\b|\b(?:draft|write|propose|prepare)\s+an?\s+(?:implementation|architecture|migration)\s+plan\s+(?:first|before)\b|"
    r"\b(?:\u043d\u0435\s+(?:\u043c\u0435\u043d\u044f\u0439|\u0442\u0440\u043e\u0433\u0430\u0439|\u043f\u0438\u0448\u0438|\u043f\u0440\u0430\u0432\u044c)\s+(?:\u043f\u043e\u043a\u0430\s+)?(?:\u043a\u043e\u0434|\u0444\u0430\u0439\u043b\u044b)[\s\S]{0,60}?\u043f\u043b\u0430\u043d|\u0441\u043d\u0430\u0447\u0430\u043b\u0430\s+(?:\u0441\u043e\u0441\u0442\u0430\u0432\u044c|\u0440\u0430\u0441\u043f\u0438\u0448\u0438|\u043f\u043e\u043a\u0430\u0436\u0438)\s+(?:\u043f\u043e\u0434\u0440\u043e\u0431\w+\s+)?\u043f\u043b\u0430\u043d)\b)",
    re.IGNORECASE,
)
GRILL_ME_EXPLICIT_RE = re.compile(
    r"(?:\b(?:interview\s+me|grill\s+me|ask\s+me\s+(?:clarifying\s+)?questions\s+(?:first|one\s+by\s+one|before\s+(?:starting|coding)))\b|"
    r"\b(?:\u043f\u0440\u043e\u0438\u043d\u0442\u0435\u0440\u0432\u044c\u044e\u0438\u0440\u0443\u0439\s+\u043c\u0435\u043d\u044f|\u0440\u0430\u0441\u0441\u043f\u0440\u043e\u0441\u0438\s+\u043c\u0435\u043d\u044f|\u0437\u0430\u0434\u0430\u0439\s+(?:\u043c\u043d\u0435\s+)?(?:\u0443\u0442\u043e\u0447\u043d\u044f\u044e\u0449\u0438\u0435\s+)?\u0432\u043e\u043f\u0440\u043e\u0441\u044b\s+(?:\u043f\u043e\s+\u043e\u0434\u043d\u043e\u043c\u0443|\u043f\u0435\u0440\u0435\u0434\s+\u043d\u0430\u0447\u0430\u043b\u043e\u043c|\u043f\u0435\u0440\u0435\u0434\s+\u0441\u0442\u0430\u0440\u0442\u043e\u043c|\u043f\u0435\u0440\u0435\u0434\s+\u0442\u0435\u043c))\b)",
    re.IGNORECASE,
)

SCHEDULE_OR_AUTOMATION_RE = re.compile(
    r"(?:\b(?:every\s+(?:morning|evening|night|hour|monday|tuesday|wednesday|thursday|friday|day\s+at)|recurring\s+(?:schedule|cron|automation)|cron\s+job|set\s+a\s+(?:timer|reminder)\s+(?:for|in)\s+\d+)\b|"
    r"\b(?:\u043a\u0430\u0436\u0434\u043e\u0435\s+\u0443\u0442\u0440\u043e|\u043a\u0430\u0436\u0434\u044b\u0439\s+(?:\u043f\u043e\u043d\u0435\u0434\u0435\u043b\u044c\u043d\u0438\u043a|\u0434\u0435\u043d\u044c\s+\u0432|\u0447\u0430\u0441\s+\u043f\u043e\s+\u0440\u0430\u0441\u043f\u0438\u0441\u0430\u043d\u0438\u044e)|\u043f\u043e\u0441\u0442\u0430\u0432\u044c\s+\u0442\u0430\u0439\u043c\u0435\u0440\s+\u043d\u0430\s+\d+|\u043d\u0430\u0441\u0442\u0440\u043e\u0439\s+(?:\u0440\u0435\u0433\u0443\u043b\u044f\u0440\u043d\u043e\u0435\s+)?\u0440\u0430\u0441\u043f\u0438\u0441\u0430\u043d\u0438\u0435)\b)",
    re.IGNORECASE,
)
LEARN_PERSIST_EXPLICIT_RE = re.compile(
    r"(?:\b(?:save|persist|record|add)\s+(?:this|that)\s+(?:rule|lesson|preference|workflow)\s+(?:into|to|in|for)\s+(?:my\s+|future\s+)?(?:rules|skills|memory|sessions|chats)\b|\bremember\s+this\s+rule\s+for\s+future\b|"
    r"\b(?:\u0437\u0430\u043f\u043e\u043c\u043d\u0438\s+(?:\u044d\u0442\u043e\s+)?(?:\u043f\u0440\u0430\u0432\u0438\u043b\u043e\s+)?\u043d\u0430\u0432\u0441\u0435\u0433\u0434\u0430|\u0441\u043e\u0445\u0440\u0430\u043d\u0438\s+(?:\u044d\u0442\u043e\s+)?\u0432\s+(?:\u043f\u0440\u0430\u0432\u0438\u043b\u0430|\u0441\u043a\u0438\u043b\u043b\u044b)|\u0437\u0430\u043f\u0438\u0448\u0438\s+\u0432\s+(?:\u043f\u0440\u0430\u0432\u0438\u043b\u0430|\u0441\u043a\u0438\u043b\u043b\u044b)\s+\u043d\u0430\s+\u0431\u0443\u0434\u0443\u0449\u0435\u0435)\b)",
    re.IGNORECASE,
)

BROWSER_LIVE_WEB_RE = re.compile(
    r"(?:"
    r"\bhttps?://[^\s)\"']+|\blocalhost:\d{2,5}\b|\b127\.0\.0\.1:\d{2,5}\b|"
    r"\b(?:check\s+my\s+(?:email|inbox|mail|calendar)|on\s+linkedin|open\s+in\s+(?:chrome|browser))\b|"
    r"\b(?:\u043f\u0440\u043e\u0432\u0435\u0440\u044c\s+\u043f\u043e\u0447\u0442\u0443|\u043d\u0430\s+\u043b\u0438\u043d\u043a\u0435\u0434\u0438\u043d|"
    r"\u043e\u0442\u043a\u0440\u043e\u0439\s+\u0432\s+(?:\u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435|chrome))\b"
    r")",
    re.IGNORECASE,
)

GENERATIVE_UI_WIDGET_RE = re.compile(
    r"(?:"
    r"\b(?:render|build|show)\s+an?\s+interactive\s+(?:html\s+)?(?:widget|simulator|explainer|diagram)\s+in\s+chat\b|"
    r"\b(?:\u0438\u043d\u0442\u0435\u0440\u0430\u043a\u0442\u0438\u0432\u043d\w+\s+(?:\u0432\u0438\u0434\u0436\u0435\u0442|\u0442\u0440\u0435\u043d\u0430\u0436[\u0435\u0451]\u0440)\s+\u0432\s+\u0447\u0430\u0442\u0435)\b"
    r")",
    re.IGNORECASE,
)

AGY_META_CUSTOMIZATION_RE = re.compile(
    r"\b(?:antigravity|\bagy\s+plugin\b|plugin\.json\b|hooks\.json\b|mcp\s+app\b|"
    r"migrate\s+(?:from\s+)?(?:claude\s+code|cursor|codex)|migrate\b[^\n.!?]{0,30}\bworkflows?)\b",
    re.IGNORECASE,
)
CONVERSATION_MGMT_RE = re.compile(
    r"(?:\b(?:rename|archive|pin|star)\s+(?:this|the|current|old)\s+(?:chat|conversation)s?\b|\bcreate\s+a\s+new\s+(?:chat|conversation)\b|"
    r"\b(?:\u043f\u0435\u0440\u0435\u0438\u043c\u0435\u043d\u0443\u0439|\u0437\u0430\u0430\u0440\u0445\u0438\u0432\u0438\u0440\u0443\u0439|\u0437\u0430\u043a\u0440\u0435\u043f\u0438)\s+(?:\u044d\u0442\u043e\u0442\s+|\u0442\u0435\u043a\u0443\u0449\u0438\u0439\s+|\u0441\u0442\u0430\u0440\u044b\u0435\s+)?(?:\u0447\u0430\u0442\w*|\u0434\u0438\u0430\u043b\u043e\u0433\w*)\b)",
    re.IGNORECASE,
)
FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
QUOTED_SPAN_RE = re.compile(r'(?:"[^"\n]{1,180}"|\u00ab[^\u00bb\n]{1,180}\u00bb)')
SLASH_HELP_QUERY_RE = re.compile(
    r"(?:\bslash[- ]?commands?\b|\bwhat\s+(?:commands|does\s+/[a-z])|\b(?:\u0441\u043b[\u044d\u0435]\u0448[-\s]?\u043a\u043e\u043c\u0430\u043d\u0434\w*|\u0441\u043e\s+\u0441\u043b[\u044d\u0435]\u0448\w*|\u043a\u0430\u043a\u0438\u0435\s+\u0435\u0441\u0442\u044c\s+\u043a\u043e\u043c\u0430\u043d\u0434\w*|\u0447\u0442\u043e\s+\u0434\u0435\u043b\u0430\u0435\u0442\s+/[a-z]))",
    re.IGNORECASE,
)
KNOWN_SLASH_CMDS = (
    r"(?:compact|goal|plan|grill-me|boost|teamwork|swarm|run-workflow|browser|schedule|automation|learn|"
    r"security-review|product-ui-ux-qa|production-engineering|project-guru|rename|fork|plugin|plugins|btw|context|diff|agents|skills)"
)
MANUAL_SLASH_SUGGESTION_RE = re.compile(
    rf"(?:\b(?:you\s+(?:can|could|may)|feel\s+free\s+to|try|consider|i\s+recommend|if\s+you\s+(?:want|prefer|wish)[,\s]+(?:you\s+can\s+)?)\s*(?:also\s+)?(?:run(?:ning)?|us(?:e|ing)|invok(?:e|ing)|typ(?:e|ing)|execut(?:e|ing))?\s*`?/{KNOWN_SLASH_CMDS}(?![/.\w-])|"
    rf"\b(?:run|use|type|invoke)\s+`?/{KNOWN_SLASH_CMDS}(?![/.\w-])`?\s+(?:to|if|before|when)\b|"
    rf"(?:\u043f\u0440\u0438\s+\u0436\u0435\u043b\u0430\u043d\u0438\u0438\s+)?\b(?:\u043c\u043e\u0436(?:\u043d\u043e|\u0435\u0448\u044c|\u0435\u0442\u0435)|\u0440\u0435\u043a\u043e\u043c\u0435\u043d\u0434\u0443\w*|\u0441\u043e\u0432\u0435\u0442\u0443\w*|\u0441\u0442\u043e\u0438\u0442|\u043f\u043e\u043f\u0440\u043e\u0431\u0443\u0439(?:\u0442\u0435)?|\u0432\u044b\u043f\u043e\u043b\u043d\u0438(?:\u0442\u0435)?|\u0437\u0430\u043f\u0443\u0441\u0442\u0438(?:\u0442\u0435)?|\u0438\u0441\u043f\u043e\u043b\u044c\u0437\u0443\u0439(?:\u0442\u0435)?|\u0432\u0432\u0435\u0434\u0438(?:\u0442\u0435)?)\s+"
    rf"(?:(?:\u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u044c|\u0437\u0430\u043f\u0443\u0441\u0442\u0438\u0442\u044c|\u0438\u0441\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u044c|\u0432\u0432\u0435\u0441\u0442\u0438|\u043d\u0430\u0431\u0440\u0430\u0442\u044c|\u0432\u044b\u0437\u0432\u0430\u0442\u044c)\s+)?`?/{KNOWN_SLASH_CMDS}(?![/.\w-]))",
    re.IGNORECASE,
)

SKILL_PATH_IN_DESC_RE = re.compile(
    r"(?:~|/(?:Users|home|opt|srv|var|private|tmp)|[A-Za-z]:(?=[\\/]))(?:[\\/][A-Za-z0-9._~*-]+)+"
)
SKILL_LOAD_CLAUSE_RE = re.compile(
    r"(?:MUST\s+load\s+before\s+working\s+(?:in|on)|Load\s+whenever\s+working\s+(?:in|on)|"
    r"Load\s+when\s+working\s+(?:in|on))\s+([^\n.]+)",
    re.IGNORECASE,
)
DISTINCT_IDENTIFIER_RE = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9._-]{3,}\b")


class SlashCommandAutoRouter:
    """Routes user intent to Antigravity slash workflows and installed skills with zero false positives."""

    @classmethod
    def build_auto_slash_directives(
        cls, user_input: str, payload: dict[str, Any], latest_context_tokens: int = 0,
        recurring_bug: bool = False, *, active_skill_tags: set[str] | None = None,
    ) -> list[str]:
        if not user_input or is_pause_or_readonly_prompt(user_input):
            return []
        if META_QUOTED_PROMPT_RE.search(user_input) or PURE_TRANSLATE_OR_EXPLAIN_RE.search(user_input):
            return []

        explicit_cmds = {m.group(1).lower() for m in EXPLICIT_LEADING_SLASH_RE.finditer(user_input[:100])}
        is_career_search = bool(JOB_SEARCH_OR_CAREER_CONTEXT_RE.search(user_input))
        plugin_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        directives: list[str] = []

        cls._route_engineering_modes(user_input, explicit_cmds, is_career_search, recurring_bug, plugin_root, directives)
        cls._route_orchestration_modes(user_input, explicit_cmds, is_career_search, payload, directives)
        cls._route_dynamic_installed_skills(
            user_input, explicit_cmds, payload, directives, active_skill_tags, is_career_search=is_career_search
        )
        if not is_career_search:
            whole_mission = bool(BROAD_MULTI_DOMAIN_MISSION_RE.search(user_input) or CodebaseScalePolicy.is_whole_codebase_mission(user_input))
            is_multi_track = AutonomousOrchestrationPolicy.is_multi_track_orchestration_prompt(user_input)
            directives.extend(
                WorkspaceCanonPolicy.build_pre_invocation_canon_directives(
                    cls._collect_workspace_paths(payload),
                    wants_ui_canon=bool(UI_UX_BUILD_RE.search(user_input) or whole_mission or is_multi_track),
                    wants_arch_canon=bool(PRODUCTION_ENGINEERING_RE.search(user_input) or SECURITY_SENSITIVE_CODE_BUILD_RE.search(user_input) or whole_mission or is_multi_track),
                    active_skill_tags=active_skill_tags,
                )
            )

        if latest_context_tokens >= COMPACT_ADVISORY_TOKEN_THRESHOLD and not (
            "compact" in explicit_cmds or "/compact" in (active_skill_tags or set())
        ):
            directives.append(
                "AUTO-SLASH [/compact CONTEXT DISCIPLINE]: Context usage exceeds 165K tokens. Keep this parent "
                "window lean: handle pointed 1-2 file micro-edits inline, but offload multi-file codebase "
                "exploration, external vendor doc research, and adversarial diff audits to clean-context parallel "
                "subagents (Model='inherit') so raw file dumps do not bloat this parent window into compaction - "
                "NEVER ask the user to run '/compact' or any '/slash' command!"
            )

        return directives

    @classmethod
    def _route_engineering_modes(
        cls, user_input: str, explicit_cmds: set[str], is_career_search: bool,
        recurring_bug: bool, plugin_root: str, directives: list[str],
    ) -> None:
        if is_career_search:
            return

        if "project-guru" not in explicit_cmds and PROJECT_GURU_RE.search(user_input):
            guru_md = os.path.join(plugin_root, "skills", "project-guru", "SKILL.md")
            directives.append(
                f"AUTO-SLASH [/project-guru ACTIVATED]: Whole-codebase mastery requested. Read '{guru_md}' on "
                "Turn 1 and inspect every module systematically with zero skimming and zero grep."
            )

        if "security-review" not in explicit_cmds and (
            SECURITY_AUDIT_EXPLICIT_RE.search(user_input) or SECURITY_SENSITIVE_CODE_BUILD_RE.search(user_input)
        ):
            sec_md = os.path.join(plugin_root, "skills", "security-review", "SKILL.md")
            directives.append(
                f"AUTO-SLASH [/security-review ACTIVATED]: Security/auth/vulnerability scope detected. Enforce "
                f"'{sec_md}': verify zero IDOR (strict object-ownership & RLS USING + WITH CHECK), 100% "
                "parameterized queries, zero client-side secrets, SSRF/path-traversal/prototype-pollution guards, "
                "progressive rate limiting, least-privilege infra (zero NOPASSWD/777), and run negative "
                "boundary regression tests (or invoke 'principal-auditor' on critical auth/payment diffs)."
            )

        if "product-ui-ux-qa" not in explicit_cmds and UI_UX_BUILD_RE.search(user_input):
            ui_md = os.path.join(plugin_root, "skills", "product-ui-ux-qa", "SKILL.md")
            auditor_js = os.path.join(plugin_root, "skills", "product-ui-ux-qa", "scripts", "audit_dom_geometry.js")
            directives.append(
                f"AUTO-SLASH [/product-ui-ux-qa ACTIVATED]: Follow '{ui_md}': preserve typography/palette/tokens, "
                "center forms at ~540-640px (inputs <=660px, search <=780px, buttons <=420px, inline hints <=180px) vs ~880-1152px "
                "workspaces, enforce elastic height:auto + appearance:none on multi-line controls and unbroken modal "
                "flex/min-height:0 scroll chains, auto-close transient overlays, exercise states via chrome_click, "
                f"run chrome_eval(tabId=..., expressionFile='{auditor_js}') (zero inline JS paste; all 26 metrics === 0) "
                "at 1440px + 390px, and inspect full below-the-fold 390px (fullPage=true or scrolled) + 1440px PNGs via read_file."
            )

        if "production-engineering" not in explicit_cmds and PRODUCTION_ENGINEERING_RE.search(user_input):
            prod_md = os.path.join(plugin_root, "skills", "production-engineering", "SKILL.md")
            directives.append(
                f"AUTO-SLASH [/production-engineering ACTIVATED]: Daemon/queue/migration scope detected. Follow "
                f"'{prod_md}': single-flight optimistic DB leases + CAS fencing, work-conserving W > 1 pool "
                "scheduling, zero DB transactions held across network/sleep I/O, checksums, and zero-data-loss cutover."
            )

        if "boost" not in explicit_cmds and (recurring_bug or BOOST_DEEP_REASONING_RE.search(user_input)):
            directives.append(
                "AUTO-SLASH [/boost DEEP REASONING PIPELINE ACTIVATED]: Hard concurrency/system defect detected. "
                "Formulate >= 3 competing causal hypotheses, verify 100% of sibling callers/locks/workers (delegate "
                "independent cross-check to 'principal-auditor' or 'research' at full 'inherit' capability when "
                "multi-module), and prove the fix with a deterministic RED -> GREEN reproduction test."
            )

    @classmethod
    def _route_orchestration_modes(
        cls, user_input: str, explicit_cmds: set[str], is_career_search: bool,
        payload: dict[str, Any], directives: list[str],
    ) -> None:
        if "plan" not in explicit_cmds and not is_career_search and PLAN_FIRST_EXPLICIT_RE.search(user_input):
            directives.append(
                "AUTO-SLASH [/plan MODE ACTIVATED]: User explicitly requested an upfront plan before code edits. "
                "Explore affected files first, resolve inspectable facts from disk, and present a clean "
                "Implementation Plan artifact (RequestFeedback=true) before mutating project code."
            )

        if "grill-me" not in explicit_cmds and not is_career_search and GRILL_ME_EXPLICIT_RE.search(user_input):
            directives.append(
                "AUTO-SLASH [/grill-me INTERVIEW ACTIVATED]: User explicitly asked to align via questions first. "
                "Inspect the codebase so you never ask code-answerable facts, then ask concise high-leverage "
                "design questions via 'ask_question' with your '(Recommended)' option listed first."
            )

        is_exhaustive = CampaignExecutionPolicy.is_active_exhaustive_session(
            user_input, str(payload.get("transcriptPath") or "")
        )
        raw_ws = [str(payload.get("cwd") or "")] + (
            [str(x) for x in payload.get("workspacePaths", []) if isinstance(x, str)]
            if isinstance(payload.get("workspacePaths"), list) else []
        )
        scale_directive = None if is_career_search else CodebaseScalePolicy.build_scale_directive(user_input, raw_ws)
        if not ({"run-workflow", "teamwork", "swarm"} & explicit_cmds) and scale_directive:
            directives.append(scale_directive)
        elif not ({"run-workflow", "teamwork", "swarm"} & explicit_cmds) and (
            is_exhaustive or WORKFLOW_OR_TEAMWORK_RE.search(user_input)
        ):
            wf_md = os.path.expanduser("~/.gemini/antigravity/builtin/skills/run-workflow/SKILL.md")
            directives.append(
                f"AUTO-SLASH [/run-workflow & /teamwork ACTIVATED]: High-throughput parallel multi-agent execution "
                "enabled. Fan out waves of 6-12 concurrent `invoke_subagent(TypeName='self', Model='inherit')` "
                f"workers directly (or read '{wf_md}' and run `await parallel(wave, ...)` with `model='inherit'`, "
                "catching site errors via `finish` so 1 failed target never cancels siblings) - ALWAYS keep "
                "`Model='inherit'` (never downgrade to flash/flash_lite, and never call 'swarm' without '/swarm')."
            )
        elif not ({"run-workflow", "teamwork", "swarm"} & explicit_cmds) and not is_career_search and (
            BROAD_MULTI_DOMAIN_MISSION_RE.search(user_input) or CodebaseScalePolicy.is_whole_codebase_mission(user_input)
        ):
            directives.append(
                "AUTO-SLASH [/teamwork PARALLEL DOMAIN SUBAGENTS ACTIVATED]: Broad multi-subsystem / release-readiness "
                "mission detected - NEVER audit 3+ independent domains serially in 1 single agent! On Turn 1 (right "
                "after checking top-level project SKILL.md/memory), dispatch 3-9 parallel "
                "`invoke_subagent(TypeName='self', Model='inherit', Role=..., Prompt=...)` subagents across disjoint "
                "domains (<= 4,000 lines & <= 22 files per subagent, ALWAYS keeping Model='inherit'), synthesize "
                "findings, extract shared SSOT helpers/tokens once, and coordinate disjoint fixes without races."
            )
        elif not ({'run-workflow', 'teamwork', 'swarm'} & explicit_cmds) and not is_career_search:
            subsys_dir = AutonomousOrchestrationPolicy.build_subsystem_orchestration_directive(user_input)
            if subsys_dir:
                directives.append(subsys_dir)

        if not ({"schedule", "automation"} & explicit_cmds) and SCHEDULE_OR_AUTOMATION_RE.search(user_input):
            auto_md = os.path.expanduser("~/.gemini/antigravity/builtin/skills/automation/SKILL.md")
            directives.append(
                f"AUTO-SLASH [/schedule & /automation ACTIVATED]: Explicit timer or recurring cron requested. Read "
                f"'{auto_md}' (if creating a standing automation) or use the 'schedule' tool cleanly."
            )

        if "learn" not in explicit_cmds and LEARN_PERSIST_EXPLICIT_RE.search(user_input):
            directives.append(
                "AUTO-SLASH [/learn PERSISTENCE ACTIVATED]: User explicitly asked to persist a rule or workflow "
                "for future sessions. Generalize the lesson cleanly without contradictions and save/propose it "
                "in the appropriate rule or SKILL.md file."
            )

        if "browser" not in explicit_cmds and BROWSER_LIVE_WEB_RE.search(user_input):
            has_bridge = os.path.isdir(os.path.expanduser("~/.gemini/config/plugins/chrome-bridge"))
            if has_bridge:
                directives.append(
                    "AUTO-SLASH [/browser -> LIVE CHROME MCP ACTIVATED]: Target involves live web pages or "
                    "localhost UI. Use 'chrome-bridge_local_chrome' MCP tools immediately on Turn 1 (parallel "
                    "chrome_open_tabs waves for multi-item tasks; zero Playwright/curl workarounds, zero built-in browser subagent)."
                )
            else:
                directives.append(
                    "AUTO-SLASH [/browser ACTIVATED]: Delegate live web UI interaction immediately on Turn 1 to "
                    "the 'browser' subagent (Model='flash') rather than improvising shell scrapers."
                )

        if "generative_ui" not in explicit_cmds and GENERATIVE_UI_WIDGET_RE.search(user_input):
            gen_md = os.path.expanduser("~/.gemini/antigravity/builtin/skills/generative_ui/SKILL.md")
            directives.append(
                f"AUTO-SLASH [/generative_ui ACTIVATED]: Read '{gen_md}' to render an interactive HTML widget."
            )

        if CONVERSATION_MGMT_RE.search(user_input):
            conv_md = os.path.expanduser("~/.gemini/antigravity/builtin/skills/conversations/SKILL.md")
            if os.path.isfile(conv_md):
                directives.append(f"AUTO-SLASH [/conversations ACTIVATED]: Read '{conv_md}' and execute ConversationService directly.")

        if AGY_META_CUSTOMIZATION_RE.search(user_input):
            b_root = os.path.expanduser("~/.gemini/antigravity/builtin/skills")
            low_u = user_input.lower()
            sub_sk = (
                "mcp-app-development" if "mcp app" in low_u else
                "migrate-agent-settings" if ("claude code" in low_u or "cursor" in low_u or "codex" in low_u) else
                "migrate-workflows" if "workflow" in low_u and "migrate" in low_u else
                "plugin" if ("plugin" in low_u) else "agy-customizations"
            )
            for sk in dict.fromkeys((sub_sk, "agy-customizations", "antigravity_guide")):
                sk_md = os.path.join(b_root, sk, "SKILL.md")
                if os.path.isfile(sk_md):
                    directives.append(f"AUTO-SLASH [/{sk} REFERENCE]: Consult '{sk_md}' automatically.")

    @classmethod
    def _route_dynamic_installed_skills(
        cls, user_input: str, explicit_cmds: set[str], payload: dict[str, Any],
        directives: list[str], active_skill_tags: set[str] | None = None, *, is_career_search: bool = False,
    ) -> None:
        loaded_tags = active_skill_tags or set()
        workspaces = cls._collect_workspace_paths(payload)
        candidates = cls._discover_external_skill_files(workspaces)
        scored: list[tuple[int, str, str, bool]] = []

        for skill_path in candidates:
            meta = cls._read_skill_frontmatter(skill_path)
            if not meta or meta["disabled"]:
                continue
            name, desc = meta["name"], meta["description"]
            if f"/{name}" in loaded_tags or name.lower() in INTERNAL_SKIP_SKILLS or name.lower() in explicit_cmds:
                continue
            score, is_ws_local, token_score = cls._evaluate_external_skill_match(
                name, desc, skill_path, user_input, workspaces
            )
            if score > 0:
                should_inline = (
                    is_ws_local
                    or token_score > 0
                    or (is_career_search and bool(CAREER_SKILL_CUE_RE.search(f"{name} {desc}")))
                )
                scored.append((score, name, skill_path, should_inline))

        scored.sort(key=lambda item: (-item[0], item[1]))
        for _score, name, skill_path, should_inline in scored[:MAX_DYNAMIC_SKILLS_PER_TURN]:
            if not should_inline:
                directives.append(
                    f"AUTO-SLASH [/{name} PROJECT SKILL AVAILABLE]: Workspace matches '{skill_path}' - "
                    f"call read_file on it first ONLY if this task touches {name}."
                )
                continue
            body = cls._read_safe_skill_excerpt(skill_path)
            if body:
                directives.append(f"AUTO-SLASH [/{name} PROJECT SKILL PRELOADED FROM {skill_path}]:\n{body}")

    @staticmethod
    def _collect_workspace_paths(payload: dict[str, Any]) -> list[str]:
        raw: list[str] = []
        cwd = str(payload.get("cwd") or "").strip()
        if cwd:
            raw.append(cwd)
        ws_list = payload.get("workspacePaths")
        if isinstance(ws_list, list):
            for item in ws_list:
                if isinstance(item, str) and item.strip():
                    raw.append(item.strip())
        out: list[str] = []
        for p in raw:
            norm = os.path.normcase(os.path.realpath(os.path.expanduser(p))).rstrip("\\/")
            if norm and norm not in out:
                out.append(norm)
        return out

    @staticmethod
    def _discover_external_skill_files(workspaces: list[str]) -> list[str]:
        home = os.path.expanduser("~")
        roots: list[str] = []
        for ws in workspaces:
            roots.append(os.path.join(ws, ".agents", "skills"))
            roots.append(os.path.join(ws, ".agent", "skills"))
        roots.append(os.path.join(home, ".gemini", "config", "skills"))

        plugins_dir = os.path.join(home, ".gemini", "config", "plugins")
        if os.path.isdir(plugins_dir) and not os.path.islink(plugins_dir):
            try:
                for entry in sorted(os.scandir(plugins_dir), key=lambda e: e.name):
                    if entry.name == "senior-standards" or entry.name.startswith(".") or not entry.is_dir(follow_symlinks=False):
                        continue
                    roots.append(os.path.join(entry.path, "skills"))
            except OSError:
                pass

        found: list[str] = []
        seen: set[str] = set()
        for root in roots:
            if not os.path.isdir(root) or os.path.islink(root):
                continue
            try:
                for sub in sorted(os.scandir(root), key=lambda e: e.name):
                    if sub.name.startswith(".") or not sub.is_dir(follow_symlinks=False):
                        continue
                    md_path = os.path.join(sub.path, "SKILL.md")
                    real_md = os.path.normcase(os.path.abspath(md_path))
                    if real_md not in seen and os.path.isfile(md_path) and not os.path.islink(md_path):
                        seen.add(real_md)
                        found.append(md_path)
            except OSError:
                continue
        return found

    @staticmethod
    def _read_skill_frontmatter(skill_path: str) -> dict[str, Any] | None:
        try:
            st = os.lstat(skill_path)
            getuid = getattr(os, "getuid", None)
            if getuid is not None and st.st_uid != getuid():
                return None
            with open(skill_path, "rb") as fh:
                head = fh.read(MAX_SKILL_FRONTMATTER_BYTES).decode("utf-8", errors="replace")
        except OSError:
            return None

        if not head.startswith("---"):
            return None
        end_idx = head.find("\n---", 3)
        if end_idx < 0:
            return None
        block = head[3:end_idx]
        name_m = re.search(r"(?:^|\n)name:\s*['\"]?([A-Za-z0-9_-]+)['\"]?", block)
        desc_m = re.search(r"(?:^|\n)description:\s*(.+?)(?=\n[a-zA-Z0-9_-]+:|\Z)", block, re.DOTALL)
        disabled = bool(re.search(r"(?:^|\n)disable-slash-command:\s*true\b", block, re.IGNORECASE))
        if not name_m or not desc_m:
            return None
        raw_desc = " ".join(line.strip().strip("\"'") for line in desc_m.group(1).splitlines() if line.strip())
        return {"name": name_m.group(1).strip(), "description": raw_desc, "disabled": disabled}

    @classmethod
    def _score_external_skill(
        cls, name: str, description: str, skill_path: str, user_input: str, workspaces: list[str],
    ) -> int:
        return cls._evaluate_external_skill_match(name, description, skill_path, user_input, workspaces)[0]

    @classmethod
    def _evaluate_external_skill_match(
        cls, name: str, description: str, skill_path: str, user_input: str, workspaces: list[str],
    ) -> tuple[int, bool, int]:
        del name
        best_path_score = 0
        is_workspace_local = False
        norm_md = os.path.normcase(os.path.realpath(skill_path))
        for ws in workspaces:
            for rel_dir in (os.path.join(".agents", "skills"), os.path.join(".agent", "skills")):
                if norm_md.startswith(os.path.join(ws, rel_dir) + os.sep):
                    best_path_score = max(best_path_score, 130)
                    is_workspace_local = True

        for raw_path in SKILL_PATH_IN_DESC_RE.findall(description):
            clean_raw = raw_path.rstrip(".,;:)'\"*").rstrip("\\/")
            if not clean_raw or "*" in clean_raw:
                continue
            norm_skill_dir = os.path.normcase(os.path.realpath(os.path.expanduser(clean_raw))).rstrip("\\/")
            depth = len([seg for seg in norm_skill_dir.replace("\\", "/").split("/") if seg])
            if depth < 3:
                continue
            for ws in workspaces:
                if ws == norm_skill_dir or ws.startswith(norm_skill_dir + os.sep):
                    best_path_score = max(best_path_score, 100 + depth)

        token_score = 0
        for clause_m in SKILL_LOAD_CLAUSE_RE.finditer(description):
            for tok in DISTINCT_IDENTIFIER_RE.findall(clause_m.group(1)):
                low = tok.lower().strip("._-")
                if len(low) < 4 or low in GENERIC_TRIGGER_STOPLIST:
                    continue
                is_distinct = (
                    any(ch.isdigit() or ch in ".-_" for ch in tok)
                    or (any(c.isupper() for c in tok[1:]) and any(c.islower() for c in tok))
                    or len(low) >= 8
                )
                if is_distinct and re.search(rf"(?<![A-Za-z0-9_-]){re.escape(tok)}(?![A-Za-z0-9_-])", user_input, re.IGNORECASE):
                    token_score = max(token_score, 90)

        return (best_path_score + token_score, is_workspace_local, token_score)

    @staticmethod
    def _read_safe_skill_excerpt(skill_path: str) -> str:
        try:
            with open(skill_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read(MAX_SKILL_PRELOAD_CHARS + MAX_SKILL_FRONTMATTER_BYTES + 2048)
                more_exists = bool(fh.read(1))
        except OSError:
            return ""
        if content.startswith("---"):
            end_idx = content.find("\n---", 3)
            if end_idx >= 0:
                content = content[end_idx + 4 :].lstrip()
        if not more_exists and len(content) <= MAX_SKILL_PRELOAD_CHARS:
            return content.strip()
        window = content[:MAX_SKILL_PRELOAD_CHARS]
        clipped = (window.rsplit("\n", 1)[0] if "\n" in window else window).strip()
        return f"{clipped}\n\n[... read full skill via read_file('{skill_path}') if deeper sections are needed]"

    @classmethod
    def verify_no_slash_command_buck_passing(
        cls, turn_steps: list[dict[str, Any]], raw_user_input: str
    ) -> str | None:
        if raw_user_input and SLASH_HELP_QUERY_RE.search(raw_user_input):
            return None
        last_text = ""
        for step in reversed(turn_steps):
            if step.get("type") == "PLANNER_RESPONSE":
                last_text = str(step.get("content") or "").strip()
                break
        if not last_text or "/" not in last_text:
            return None
        prose = re.sub(r"[*_]+", "", QUOTED_SPAN_RE.sub(" ", FENCED_CODE_RE.sub(" ", last_text)))
        match = MANUAL_SLASH_SUGGESTION_RE.search(prose)
        if not match:
            return None
        return (
            f"SENIOR-STANDARDS AUTO-SLASH EXECUTION GATE: Your reply suggested a manual slash command "
            f"('{match.group(0).strip()}') to the user! NEVER tell, remind, or ask the user to manually type "
            "or run '/compact', '/goal', '/plan', '/boost', '/teamwork', '/browser', '/schedule', '/learn', or "
            "any '/slash' command. Execute the underlying workflow/skill automatically yourself (for high context, "
            "offload heavy reads to subagents silently and rely on built-in auto-compaction), and rewrite your "
            "final reply with ZERO '/command' suggestions."
        )
