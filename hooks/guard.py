#!/usr/bin/env python3
"""
Universal Senior Engineering, Security & Apple UX Guard - CLI Hook Dispatcher (v4.1).

Routes PreToolUse and Stop hook events to modular OOP policies:
- dialogue_policy.py: DialoguePolicy (enforces reply-before-tools, step updates & zero flattery)
- ai_footprint_policy.py: AiFootprintPolicy (zero AI names/authors in projects/git & zero AI CLIs on servers)
- hallucination_guard.py: LongFileReadGuard, CodeHallucinationScanner, CitationLinkVerifier
- shell_policy.py: ShellCommandPolicy & SubagentRoutingPolicy
- file_policy.py: FileAuthoringPolicy
- token_policy.py: TokenEfficiencyPolicy
- ast_security_scanner.py: AstAndVulnerabilityScanner
- stop_gate.py: TurnCompletionGate

License: Apache-2.0
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any

HOOKS_DIR = os.path.dirname(os.path.abspath(__file__))
if HOOKS_DIR not in sys.path:
    sys.path.insert(0, HOOKS_DIR)

from ai_footprint_policy import AiFootprintPolicy
from ast_security_scanner import AstAndVulnerabilityScanner
from browser_workflow_policy import BrowserAndWorkspacePolicy
from card_retriever import CardRetriever
from dialogue_policy import DialoguePolicy
from file_policy import FileAuthoringPolicy
from hallucination_guard import LongFileReadGuard
from models import GateVerdict, HookPayloadReader
from root_cause_policy import RootCausePolicy
from shell_policy import ShellCommandPolicy, SubagentRoutingPolicy
from stop_gate import TurnCompletionGate
from token_policy import TokenEfficiencyPolicy


class GuardDispatcher:
    """Routes hook invocations to the matching policy evaluator."""

    @classmethod
    def run_pre_tool(cls, payload: dict[str, Any]) -> dict[str, Any]:
        dialogue_verdict = DialoguePolicy.evaluate_pre_tool(payload)
        if not dialogue_verdict.allowed:
            return {"decision": "deny", "reason": dialogue_verdict.reason}

        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict):
            return {"decision": "allow"}

        name = str(tool_call.get("name") or "")
        args = tool_call.get("args")
        if not isinstance(args, dict):
            args = {}
        last_user = str(payload.get("lastUserInput") or "")

        verdict = GateVerdict(True)
        if name == "read_file":
            verdict = TokenEfficiencyPolicy.evaluate_read_file(args, payload)
        elif name == "run_command":
            cmd = str(args.get("CommandLine") or "")
            cwd = str(payload.get("cwd") or "")
            verdict = ShellCommandPolicy.evaluate(cmd, last_user, args=args, cwd=cwd)
        elif name == "write_file":
            verdict = cls._evaluate_write_file(args, last_user)
        elif name == "edit_file":
            verdict = cls._evaluate_edit_file(args, payload, last_user)
        elif name == "call_mcp_tool" or name.startswith("mcp_chrome-bridge_local_chrome_"):
            verdict = BrowserAndWorkspacePolicy.evaluate_pre_tool(name, args, payload)
        elif name == "update_steps":
            verdict = DialoguePolicy.evaluate_update_steps(args, last_user)
        elif name == "invoke_subagent":
            verdict = SubagentRoutingPolicy.evaluate(args, last_user_input=last_user)
            if verdict.allowed:
                verdict = TokenEfficiencyPolicy.evaluate_subagent_cost(args, payload)
        elif name == "run_workflow":
            verdict = TokenEfficiencyPolicy.evaluate_run_workflow(args, payload)
        elif name == "schedule":
            verdict = ShellCommandPolicy.evaluate_schedule(args, last_user)

        if not verdict.allowed:
            return {"decision": "deny", "reason": verdict.reason}
        if verdict.overwrite:
            return {"decision": "allow", "overwrite": verdict.overwrite}
        return {"decision": "allow"}

    @classmethod
    def _evaluate_write_file(cls, args: dict[str, Any], last_user: str) -> GateVerdict:
        path = str(args.get("Path") or "")
        content = str(args.get("Content") or "")
        is_append = bool(args.get("Append"))
        verdict = AiFootprintPolicy.evaluate_file_write(path, content, last_user)
        if not verdict.allowed:
            return verdict
        verdict = FileAuthoringPolicy.evaluate(
            path, content, is_new_full_write=not is_append, last_user_input=last_user
        )
        if not verdict.allowed:
            return verdict
        if not is_append:
            return AstAndVulnerabilityScanner.audit_proposed_source(path, content)
        existing = cls._read_existing_source(path)
        if existing is None:
            return GateVerdict(True)
        base_lines = existing.count("\n") + 1
        merged = existing + content
        mod_verdict = FileAuthoringPolicy.evaluate_post_edit_modularity(path, existing, merged)
        if not mod_verdict.allowed:
            return mod_verdict
        touched = set(range(base_lines, merged.count("\n") + 2))
        return AstAndVulnerabilityScanner.audit_proposed_source(path, merged, touched)

    @classmethod
    def _evaluate_edit_file(cls, args: dict[str, Any], payload: dict[str, Any], last_user: str) -> GateVerdict:
        path = str(args.get("Path") or "")
        verdict = LongFileReadGuard.evaluate_edit(path, payload)
        if not verdict.allowed:
            return verdict
        edits_raw = args.get("Edits")
        if isinstance(edits_raw, list) and edits_raw:
            pairs = [
                (str(item.get("Target") or ""), str(item.get("Replacement") or ""))
                for item in edits_raw
                if isinstance(item, dict)
            ]
        else:
            pairs = [(str(args.get("Target") or ""), str(args.get("Replacement") or ""))]
        for target, replacement in pairs:
            verdict = AiFootprintPolicy.evaluate_file_write(path, replacement, last_user, existing_target=target)
            if not verdict.allowed:
                return verdict
            verdict = FileAuthoringPolicy.evaluate(
                path,
                replacement,
                is_new_full_write=False,
                last_user_input=last_user,
                existing_target=target,
            )
            if not verdict.allowed:
                return verdict
        simulated = cls._simulate_edited_source(path, pairs)
        if simulated is None:
            return GateVerdict(True)
        mod_verdict = FileAuthoringPolicy.evaluate_post_edit_modularity(path, simulated[0], simulated[1])
        if not mod_verdict.allowed:
            return mod_verdict
        return AstAndVulnerabilityScanner.audit_proposed_source(path, simulated[1], simulated[2])

    @staticmethod
    def _read_existing_source(path: str) -> str | None:
        if not path:
            return None
        norm = os.path.abspath(os.path.expanduser(path))
        if not os.path.isfile(norm) or os.path.islink(norm):
            return None
        try:
            if os.path.getsize(norm) > 1024 * 1024:
                return None
            with open(norm, "r", encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return None

    @classmethod
    def _simulate_edited_source(
        cls,
        path: str,
        pairs: list[tuple[str, str]],
    ) -> tuple[str, str, set[int]] | None:
        original = cls._read_existing_source(path)
        if original is None or not pairs:
            return None
        current = original
        touched: set[int] = set()
        for target, replacement in pairs:
            if not target or target not in current:
                return None
            pos = current.find(target)
            start_line = current.count("\n", 0, pos) + 1
            rep_lines = max(1, replacement.count("\n") + 1)
            touched.update(range(start_line, start_line + rep_lines + 1))
            current = current.replace(target, replacement)
        return (original, current, touched)

    STOP_GATE_TO_CARD: tuple[tuple[str, str], ...] = (
        ("VISUAL QA GATE", "ui-preserve-proportions-qa"),
        ("CRITICAL GUARD ADVERSARIAL AUDIT GATE", "verifier-3state-hysteresis"),
        ("UI SEARCH EXHAUSTION GATE", "browser-live-verification"),
        ("POST-SUBMIT CONFIRMATION GATE", "web-form-combobox-phone"),
    )

    @classmethod
    def run_stop(cls, payload: dict[str, Any]) -> dict[str, Any]:
        result = TurnCompletionGate.evaluate_stop(payload)
        if result.get("decision") == "continue":
            cls.audit_stop_card_miss(payload, str(result.get("reason") or ""))
        return result

    @classmethod
    def audit_stop_card_miss(cls, payload: dict[str, Any], reason: str) -> dict[str, Any] | None:
        matched_card = ""
        matched_gate = ""
        for gate_tag, card_id in cls.STOP_GATE_TO_CARD:
            if gate_tag in reason:
                matched_gate = gate_tag
                matched_card = card_id
                break
        if not matched_card:
            return None
        transcript_path = str(payload.get("transcriptPath") or "").strip()
        ctx = CardRetriever.inspect_transcript_window(transcript_path)
        if matched_card in ctx.active_card_ids:
            return None
        record = {
            "missed_card": matched_card,
            "gate": matched_gate,
            "lastUserInput": str(payload.get("lastUserInput") or "")[:300],
            "recent_files": ctx.recent_files,
        }
        miss_log = os.environ.get("SENIOR_STANDARDS_MISS_LOG", "").strip()
        if miss_log and not os.path.islink(miss_log):
            try:
                with open(miss_log, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            except OSError:
                pass
        return record

    @classmethod
    def dispatch(cls, mode: str) -> None:
        payload = HookPayloadReader.read_stdin()
        try:
            if mode == "pre-invocation":
                HookPayloadReader.emit(RootCausePolicy.evaluate_pre_invocation(payload))
            elif mode == "pre-tool":
                HookPayloadReader.emit(cls.run_pre_tool(payload))
            elif mode == "post-invocation":
                HookPayloadReader.emit({})
            elif mode == "stop":
                HookPayloadReader.emit(cls.run_stop(payload))
            else:
                HookPayloadReader.emit({"decision": "allow"})
        except Exception:
            HookPayloadReader.emit(
                {} if mode in ("pre-invocation", "post-invocation") else {"decision": "allow"}
            )


if __name__ == "__main__":
    cli_mode = sys.argv[1] if len(sys.argv) > 1 else "pre-tool"
    GuardDispatcher.dispatch(cli_mode)
