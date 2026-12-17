"""Infrastructure & least-privilege security gate across shell, config files, and chat reply commands."""
from __future__ import annotations

import os
import re
from typing import Any

from dialogue_policy import FENCED_BLOCK_RE
from models import GateVerdict, unwrap_transcript_args

ACTUAL_SHELL_FENCE_LANGS = frozenset({"bash", "sh", "zsh", "shell", "console", "powershell", "ps1", "cmd", "bat"})
NEGATIVE_DIRECTIVE_LINE_RE = re.compile(
    r"\b(?:never|forbidden|do\s+not|don't|avoid|bad|wrong|vulnerable|remove|replace)\b|"
    r"(?:\u043d\u0438\u043a\u043e\u0433\u0434\u0430|\u0437\u0430\u043f\u0440\u0435\u0449\u0435\u043d\w*|\u043d\u0435\s+\u0438\u0441\u043f\u043e\u043b\u044c\u0437\w*|\u0443\u0431\u0440\u0430\u0442\u044c|\u0443\u0434\u0430\u043b\u0438\w*)",
    re.IGNORECASE,
)
SED_HARDEN_ROOT_LOGIN_RE = re.compile(
    r"s([/|#@])[^/|#@\n]*PermitRootLogin\\?\s*[*+?]?yes[^/|#@\n]*\1[^\n]*PermitRootLogin\s+(?:no|prohibit-password)\b"
)

INLINE_RUN_CMD_RE = re.compile(
    r"(?:\b(?:run|execute|paste)\b|\u0437\u0430\u043f\u0443\u0441\u0442[\u0438\u0442\u0435\u0439]*|"
    r"\u0432\u044b\u043f\u043e\u043b\u043d[\u0438\u0442\u0435]*|\u0432\u0432\u0435\u0434[\u0438\u0442\u0435]*)"
    r"[^\n`]{0,40}`([^`\n]{8,})`",
    re.IGNORECASE,
)

BLOCKING_GUARD_CONTEXT_NOUNS = (
    r"(?:\u0443\u0441\u0442\u0440\u043e\u0439\u0441\u0442\u0432\w*|\u0442\u0435\u043b\u0435\u0444\u043e\u043d\w*|"
    r"\u0431\u043e\u0440\u0434\w*|\u0441\u0435\u0440\u0442\u0438\u0444\u0438\u043a\u0430\u0442\w*|"
    r"\u0438\u043d\u0442\u0435\u0433\u0440\u0438\u0442\u0438|\u043a\u0430\u0440\u0430\u043d\u0442\u0438\u043d\w*|"
    r"integrity|attestation|keybox|guard|crl|x\.?509)"
)
BLOCKING_GUARD_VERBS_RU = (
    r"(?:\u043d\u0435\s+\u0431\u043b\u043e\u043a\u0438\u0440\u0443\w*|"
    r"\u043d\u0435\s+\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d\w*|"
    r"\u0440\u0430\u0437\u0431\u043b\u043e\u043a\u0438\u0440\w*|\u043f\u0435\u0440\u0435\u0431\u043b\u043e\u043a\u0438\u0440\w*)"
)
BLOCKING_GUARD_SAFETY_RE = re.compile(
    rf"(?:"
    r"\b(?:circuit\s+breaker|kill[- ]?switch|auto[- ]?lock|"
    r"false\s+positives?\s+(?:lock\w*|block\w*|quarantine|disable\w*)|"
    r"attestation|updateguard|keybox|"
    r"x\.?509|not_valid_after|not_after|ocsp|"
    r"crl\b[^\n.!?]{0,40}\b(?:revok\w*|block\w*|lock\w*|expir\w*)|integrity\s+(?:fail\w*|lock\w*|guard|check|sweep))\b|"
    r"\b(?:\u043b\u043e\u0436\u043d\w+\s+(?:\u0441\u0440\u0430\u0431\u0430\u0442\u044b\w*|\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\w*)|"
    r"\u0444\u043e\u043b\u0441\s+\u043f\u043e\u0437\u0438\u0442\u0438\u0432\w*|"
    r"\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\w*\s+(?:\u0443\u0441\u0442\u0440\u043e\u0439\u0441\u0442\u0432\w*|\u0442\u0435\u043b\u0435\u0444\u043e\u043d\w*|\u0431\u043e\u0440\u0434\w*)|"
    r"\u0438\u043d\u0442\u0435\u0433\u0440\u0438\u0442\u0438)\b|"
    rf"\b{BLOCKING_GUARD_CONTEXT_NOUNS}\b[\s\S]{{0,80}}\b{BLOCKING_GUARD_VERBS_RU}\b|"
    rf"\b{BLOCKING_GUARD_VERBS_RU}\b[\s\S]{{0,80}}\b{BLOCKING_GUARD_CONTEXT_NOUNS}\b"
    r")",
    re.IGNORECASE,
)
CRITICAL_GUARD_MODULE_RE = re.compile(
    r"(?:attestation|updateguard|integrity[_-]?sweep|circuit[_-]?breaker|"
    r"kill[_-]?switch|lockout|quarantine|revocation|crl[_-]?check|"
    r"cert[_-]?verif|token[_-]?verif|authz[_-]?guard)",
    re.IGNORECASE,
)
GUARD_CODE_EXTENSIONS = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".java", ".c", ".cc", ".cpp"}
)
GUARD_AUDIT_OPT_OUT_PHRASES = (
    "\u043d\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0439",
    "\u0441\u0430\u043c \u043f\u0440\u043e\u0432\u0435\u0440\u044e",
    "\u0431\u0435\u0437 \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0438",
    "\u0442\u043e\u043b\u044c\u043a\u043e \u043a\u043e\u0434",
    "\u043d\u0435 \u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439",
    "skip audit",
    "no audit",
    "code only",
    "without subagent",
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
INFRA_CONFIG_BASENAMES = frozenset(
    {"dockerfile", "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml", "sshd_config", "sudoers"}
)


class InfraSecurityPolicy:
    """Blocks privilege escalation and enforces 3-state adversarial review on critical guard/verifier code."""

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
        surface = SED_HARDEN_ROOT_LOGIN_RE.sub(" __SED_HARDEN__ ", surface)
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
            active_lines = "\n".join(
                ln for ln in content.splitlines() if not ln.lstrip().startswith("#")
            )
            active_lines = SED_HARDEN_ROOT_LOGIN_RE.sub(" __SED_HARDEN__ ", active_lines)
            if INFRA_PRIVILEGE_DOWNGRADE_RE.search(active_lines):
                return GateVerdict(False, cls.GATE_REASON)
        return GateVerdict(True)

    @classmethod
    def verify_reply_commands(
        cls,
        turn_steps: list[dict[str, Any]],
        modified_files: list[str] | None = None,
        raw_user_input: str = "",
        is_worker: bool = False,
    ) -> str | None:
        last_text = ""
        for step in turn_steps:
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
        if last_text:
            for match in FENCED_BLOCK_RE.finditer(last_text):
                lang = (match.group(1) or "").strip().lower()
                body = match.group(2) or ""
                if lang in ACTUAL_SHELL_FENCE_LANGS:
                    runnable = "\n".join(
                        ln
                        for ln in body.splitlines()
                        if not ln.lstrip().startswith("#") and not NEGATIVE_DIRECTIVE_LINE_RE.search(ln)
                    )
                    runnable = SED_HARDEN_ROOT_LOGIN_RE.sub(" __SED_HARDEN__ ", runnable)
                    if INFRA_PRIVILEGE_DOWNGRADE_RE.search(runnable) or DIRECT_SUDOERS_OVERWRITE_RE.search(runnable):
                        return cls.GATE_REASON

            prose = FENCED_BLOCK_RE.sub(" ", last_text)
            for match in INLINE_RUN_CMD_RE.finditer(prose):
                full_ctx = prose[max(0, match.start() - 32) : match.end()]
                if NEGATIVE_DIRECTIVE_LINE_RE.search(full_ctx):
                    continue
                snippet = SED_HARDEN_ROOT_LOGIN_RE.sub(" __SED_HARDEN__ ", match.group(1) or "")
                if INFRA_PRIVILEGE_DOWNGRADE_RE.search(snippet) or DIRECT_SUDOERS_OVERWRITE_RE.search(snippet):
                    return cls.GATE_REASON

        if modified_files and not is_worker:
            return cls.verify_critical_guard_audit(turn_steps, modified_files, raw_user_input)
        return None

    @classmethod
    def verify_critical_guard_audit(
        cls,
        turn_steps: list[dict[str, Any]],
        modified_files: list[str],
        raw_user_input: str = "",
    ) -> str | None:
        user_lower = (raw_user_input or "").lower()
        if any(phrase in user_lower for phrase in GUARD_AUDIT_OPT_OUT_PHRASES):
            return None

        guard_prompt = bool(BLOCKING_GUARD_SAFETY_RE.search(raw_user_input or ""))
        critical_touched: list[str] = []
        for raw_path in modified_files:
            norm = os.path.abspath(os.path.expanduser(raw_path)).replace("\\", "/")
            lower_norm = norm.lower()
            if "/.gemini/" in lower_norm or "/antigravity-senior-standards/" in lower_norm:
                continue
            base = os.path.basename(lower_norm)
            _, ext = os.path.splitext(base)
            if ext not in GUARD_CODE_EXTENSIONS:
                continue
            if cls._is_test_basename(base):
                continue
            if CRITICAL_GUARD_MODULE_RE.search(base) or guard_prompt:
                critical_touched.append(os.path.basename(norm))

        if not critical_touched:
            return None

        first_edit_idx = -1
        audited_after_edit = False
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                targs = unwrap_transcript_args(tc.get("args"))
                if tname in ("write_file", "edit_file") and first_edit_idx < 0:
                    first_edit_idx = idx
                elif tname == "invoke_subagent" and first_edit_idx >= 0 and idx >= first_edit_idx:
                    sub_types = [str(targs.get("TypeName") or "").strip('"').lower()]
                    batch_subs = targs.get("Subagents")
                    if isinstance(batch_subs, list):
                        for item in batch_subs:
                            if isinstance(item, dict):
                                sub_types.append(str(item.get("TypeName") or "").strip('"').lower())
                    if any(st in ("principal-auditor", "research", "self") for st in sub_types):
                        audited_after_edit = True
                elif tname == "run_workflow" and first_edit_idx >= 0 and idx >= first_edit_idx:
                    script_src = str(targs.get("Script") or "")
                    if "agent(" in script_src or targs.get("ScriptPath"):
                        audited_after_edit = True

        if first_edit_idx < 0 or audited_after_edit:
            return None

        files_label = ", ".join(sorted(set(critical_touched))[:5])
        return (
            f"SENIOR-STANDARDS CRITICAL GUARD ADVERSARIAL AUDIT GATE: You modified critical guard/verifier/lockout "
            f"code ({files_label}) without running an independent adversarial subagent audit! Author-written tests "
            "share the author's blind spots on FP/FN edge cases. Invoke 'principal-auditor' (Model='inherit') on all "
            "modified modules to check: (1) 3-state verdict hysteresis (VERIFIED_OK vs VERIFIED_BAD vs INCONCLUSIVE "
            "- NEVER map swallowed timeouts or 0-artifact empty probes to ''/True unlock!), (2) 100% verifier "
            "predicate completeness (non-empty config/keys, full X.509/token chain + trusted root, not_before/not_after "
            "expiry on EVERY link with zero expiry=0 cache wildcards, all REVOKED/SUSPENDED states, runtime "
            "preconditions + live-oracle override), (3) conjunctive AND blast-radius scoping (never OR across shared "
            "image/tier names onto upgraded hosts), and (4) self-recovery across all update channels (panel, external "
            "CLI, in-place file rotation) + keep-data pre-upgrade cutoff + retry backoff. Fix every finding and re-run "
            "tests before reporting done."
        )

    @staticmethod
    def _is_test_basename(base: str) -> bool:
        return (
            base in ("tests.py", "conftest.py")
            or base.startswith(("test_", "tests_"))
            or base.endswith(("_test.py", "_tests.py"))
            or ".test." in base
            or ".spec." in base
        )

    @staticmethod
    def get_guard_safety_protocol(last_user_input: str) -> str | None:
        if not last_user_input or not BLOCKING_GUARD_SAFETY_RE.search(last_user_input):
            return None
        return (
            "AUTOMATED GUARD, CIRCUIT-BREAKER, VERIFIER COMPLETENESS & 3-STATE HYSTERESIS PROTOCOL (ZERO FP + ZERO FN): "
            "(1) 3-STATE VERDICT HYSTERESIS (NEVER 2-STATE BOOLEAN / EMPTY-STRING ''): Explicitly separate "
            "VERIFIED_OK, VERIFIED_BAD(reason), and INCONCLUSIVE(reason). NEVER map swallowed timeouts, unreachable "
            "hosts, or 0-row/empty probes to ''/True! Require VERIFIED_BAD to lock, require VERIFIED_OK (with physical "
            "non-empty artifact) to unlock/admit/cache-positive, and treat INCONCLUSIVE as hold-current-state with "
            "bounded retry backoff (never infinite 24/7 boot-stop loops); "
            "(2) 100% VERIFIER SPECIFICATION COMPLETENESS ('NOT IN CRL != VALID'): Verify ALL downstream acceptance "
            "conditions: physical non-empty key/config file presence (never 'if part and ...' skipping empty configs), "
            "full chain continuity + genuine production/hardware root anchor (reject debug/software/self-signed roots), "
            "temporal window (not_before <= now + skew <= not_after / exp) on EVERY chain link (expired certs are "
            "omitted from CRLs; forbid not_after=0 wildcards in cache), ALL bad statuses (REVOKED, SUSPENDED, HOLD, "
            "EXPIRED), required runtime preconditions, and live end-to-end oracle override (any live failure invalidates "
            "cached surrogate OK immediately); "
            "(3) BOUNDED BLAST RADIUS, CONJUNCTIVE SCOPING & KEEP-DATA PROVENANCE: Scope locks by exact (host/version "
            "AND artifact_digest) - NEVER OR across shared image/tier names (which re-locks already-upgraded hosts "
            "during rolling updates) and never execute fleet-wide shutdown from 1 unconfirmed outlier. Pass monotonic "
            "pre-upgrade cutoffs/prev_max_id so keep-data SQLite/log history never poisons newly upgraded builds; "
            "(4) ALL-CHANNEL SELF-RECOVERY & MANDATORY ADVERSARIAL AUDIT: Detect updates across ALL channels (panel, "
            "external vendor CLI scripts, AND in-place host file rotations via stat mtime/digest). After editing guard "
            "code, MUST invoke 'principal-auditor' (Model='inherit') and prove the full 6-case FP+FN test matrix."
        )
