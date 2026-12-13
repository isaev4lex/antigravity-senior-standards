"""Infrastructure & least-privilege security gate across shell, config files, and chat reply commands."""
from __future__ import annotations

import os
import re
from typing import Any

from dialogue_policy import FENCED_BLOCK_RE, SHELL_FENCE_LANGS
from models import GateVerdict

INLINE_RUN_CMD_RE = re.compile(
    r"(?:\b(?:run|execute|paste)\b|\u0437\u0430\u043f\u0443\u0441\u0442[\u0438\u0442\u0435\u0439]*|"
    r"\u0432\u044b\u043f\u043e\u043b\u043d[\u0438\u0442\u0435]*|\u0432\u0432\u0435\u0434[\u0438\u0442\u0435]*)"
    r"[^\n`]{0,40}`([^`\n]{8,})`",
    re.IGNORECASE,
)

BLOCKING_GUARD_SAFETY_RE = re.compile(
    r"(?:"
    r"\b(?:circuit\s+breaker|kill[- ]?switch|lockout|auto[- ]?lock|quarantine|"
    r"false\s+positives?|false\s+negatives?|attestation|updateguard|keybox|"
    r"crl\b[^\n.!?]{0,40}\b(?:revok\w*|block\w*|lock\w*)|integrity\s+(?:fail\w*|lock\w*|guard|check))\b|"
    r"\b(?:\u043b\u043e\u0436\u043d\w+\s+(?:\u0441\u0440\u0430\u0431\u0430\u0442\u044b\u0432\w*|\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\w*)|"
    r"\u0431\u0435\u0437\s+\u043b\u043e\u0436\u043d\w+|\u0431\u0435\u0437\s+\u0443\u043f\u0443\u0449\u0435\u043d\w*|"
    r"\u043f\u0435\u0440\u0435\u0431\u043b\u043e\u043a\u0438\u0440\w*|\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\w*\s+\u0432\u0441\u0435|"
    r"\u0440\u0430\u0437\u0431\u043b\u043e\u043a\u0438\u0440\w*|\u0438\u043d\u0442\u0435\u0433\u0440\u0438\u0442\u0438|\u043a\u0430\u0440\u0430\u043d\u0442\u0438\u043d\w*)\b"
    r")",
    re.IGNORECASE,
)

INFRA_PRIVILEGE_DOWNGRADE_RE = re.compile(
    r"(?:"
    r"\bNOPASSWD\s*:|"
    r"\|\s*sudo\s+(?:-[A-Za-z]*S|--stdin)\b|"
    r"\bsshpass\s+-[pef]\b|"
    r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|0?666|a\+rwx|o\+w|[ugo]*\+s|4755|4777)\b|"
    r"\b(?:ufw\s+disable|setenforce\s+0|iptables\s+-F\b|"
    r"(?:systemctl|service)\s+(?:stop|disable|mask)\s+(?:ufw|firewalld|nftables|fail2ban)\b)|"
    r"\bPermitRootLogin\s+yes\b|"
    r"\bStrictHostKeyChecking\s*=\s*no\b[^\n;|&]*UserKnownHostsFile\s*=\s*/dev/null\b|"
    r"\b(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
    r"GIT_SSL_NO_VERIFY\s*=\s*(?:['\"]?true|['\"]?1)|"
    r"PYTHONHTTPSVERIFY\s*=\s*['\"]?0)\b|"
    r"(?:^|\s)(?:--protected-mode\s+no|-H\s+tcp://0\.0\.0\.0:2375)\b|"
    r"\bPOSTGRES_HOST_AUTH_METHOD\s*[:=]\s*['\"]?trust\b"
    r")"
)

COMMIT_MSG_ARG_RE = re.compile(
    r"(?:-m|--message)\s+(?:'(?:[^']*)'|\"(?:\\.|[^\"\\])*\")",
    re.DOTALL,
)
DIRECT_SUDOERS_OVERWRITE_RE = re.compile(
    r"(?:>|>>|\btee\b)[^\n;|&]*/etc/sudoers(?:\.d/\S+|\b)"
)

INFRA_CONFIG_EXTENSIONS = frozenset(
    {".sh", ".bash", ".zsh", ".yml", ".yaml", ".conf", ".cfg", ".ini", ".env", ".service", ".toml"}
)
INFRA_CONFIG_BASENAMES = frozenset({"dockerfile", "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml", "sshd_config", "sudoers"})


class InfraSecurityPolicy:
    """Blocks privilege escalation and convenience-over-security footguns across tools and replies."""

    GATE_REASON = (
        "INFRASTRUCTURE SECURITY GATE: Never weaken host/server security boundaries for convenience "
        "(forbidden: NOPASSWD sudoers, piping passwords to 'sudo -S' / 'sshpass', world-writable or SUID "
        "chmod 777/666/+s, disabling ufw/firewalld/iptables/fail2ban/SELinux, PermitRootLogin yes, "
        "disabling TLS/SSH host-key verification, or unauthenticated 0.0.0.0 DB/Docker binds). Keep "
        "agent SSH keys unprivileged and let the human run one interactive password-protected 'sudo' step."
    )

    @classmethod
    def evaluate_shell_command(cls, command_line: str, last_user_input: str = "") -> GateVerdict:
        del last_user_input
        if not command_line:
            return GateVerdict(True)
        surface = COMMIT_MSG_ARG_RE.sub(" __COMMIT_MSG__ ", command_line)
        if INFRA_PRIVILEGE_DOWNGRADE_RE.search(surface) or DIRECT_SUDOERS_OVERWRITE_RE.search(surface):
            return GateVerdict(False, cls.GATE_REASON)
        return GateVerdict(True)

    @classmethod
    def evaluate_file_write(cls, path: str, content: str, last_user_input: str = "") -> GateVerdict:
        del last_user_input
        if not path or not content:
            return GateVerdict(True)
        norm = os.path.normcase(os.path.abspath(os.path.expanduser(path)))
        gemini_dir = os.path.normcase(os.path.abspath(os.path.expanduser("~/.gemini")))
        if norm.startswith(gemini_dir + os.sep):
            return GateVerdict(True)
        norm_slash = norm.replace("\\", "/").lower()
        base = os.path.basename(norm_slash)
        if base.startswith("test_") or base.endswith("_test.py") or ".test." in base or ".spec." in base:
            return GateVerdict(True)
        if "/etc/sudoers" in norm_slash:
            return GateVerdict(False, cls.GATE_REASON)
        _, ext = os.path.splitext(norm_slash)
        if ext in INFRA_CONFIG_EXTENSIONS or base in INFRA_CONFIG_BASENAMES:
            if INFRA_PRIVILEGE_DOWNGRADE_RE.search(content):
                return GateVerdict(False, cls.GATE_REASON)
        return GateVerdict(True)

    @classmethod
    def verify_reply_commands(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = ""
        for step in turn_steps:
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
        if not last_text:
            return None

        for match in FENCED_BLOCK_RE.finditer(last_text):
            lang = (match.group(1) or "").strip().lower()
            body = match.group(2) or ""
            if lang in SHELL_FENCE_LANGS:
                if INFRA_PRIVILEGE_DOWNGRADE_RE.search(body) or DIRECT_SUDOERS_OVERWRITE_RE.search(body):
                    return cls.GATE_REASON

        prose = FENCED_BLOCK_RE.sub(" ", last_text)
        for match in INLINE_RUN_CMD_RE.finditer(prose):
            snippet = match.group(1) or ""
            if INFRA_PRIVILEGE_DOWNGRADE_RE.search(snippet) or DIRECT_SUDOERS_OVERWRITE_RE.search(snippet):
                return cls.GATE_REASON
        return None

    @staticmethod
    def get_guard_safety_protocol(last_user_input: str) -> str | None:
        if not last_user_input or not BLOCKING_GUARD_SAFETY_RE.search(last_user_input):
            return None
        return (
            "AUTOMATED GUARD, CIRCUIT-BREAKER & BLAST-RADIUS SAFETY PROTOCOL (ZERO FALSE POSITIVES + ZERO MISSES): "
            "(1) DIRECT ARTIFACT/EPOCH PROVENANCE ON IN-PLACE ('KEEP-DATA') UPGRADES: NEVER condemn or cache-ban a "
            "live newly rotated config/key/build from indirect historical DB/SQLite/log rows that predate the upgrade "
            "- bind verdicts cryptographically to the active live artifact (or fence strictly by monotonic upgrade epoch "
            "taken BEFORE activation, never max(upgraded_at, failed_at) and never sorting ancient history above fresh "
            "keys when epoch=0); "
            "(2) BOUNDED BLAST RADIUS & TWO-WAY SELF-RECOVERY: One noisy/indirect probe quarantines ONLY that target "
            "- NEVER execute a fleet-wide shutdown/lockout across all N healthy active workers ('fleet_wide=True') "
            "without direct multi-signal confirmation, NEVER poison shared multi-day Redis/DB caches from stale history, "
            "and NEVER exclude locked targets from periodic live recovery re-probes once healthy; "
            "(3) SYMMETRIC REGRESSION TESTS (FP + FN MATRICES): Test BOTH real failures (fresh/empty/upgraded targets "
            "missed by passive caches -> MUST lock) AND keep-data upgrades / stale-DB/clock-skew / single-outlier "
            "survivors -> MUST NOT trigger false lockouts."
        )
