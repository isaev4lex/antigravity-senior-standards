#!/usr/bin/env python3
"""
Universal Senior Engineering, Security & Apple UX Guard - CLI Hook Dispatcher (v6.0).

Routes PreInvocation, PreToolUse, and Stop hook events to modular OOP policies.
License: Apache-2.0
"""
from __future__ import annotations

import difflib
import json
import os
import sys
from typing import Any

HOOKS_DIR = os.path.dirname(os.path.abspath(__file__))
if HOOKS_DIR not in sys.path:
    sys.path.insert(0, HOOKS_DIR)

from ai_footprint_policy import AiFootprintPolicy
from ast_security_scanner import AstAndVulnerabilityScanner
from autonomous_orchestration_policy import AutonomousOrchestrationPolicy
from browser_workflow_policy import BrowserAndWorkspacePolicy
from card_retriever import CardRetriever
from dialogue_policy import DialoguePolicy
from file_policy import FileAuthoringPolicy
from hallucination_guard import LongFileReadGuard
from models import GateVerdict, HookPayloadReader, resolve_tool_path
from root_cause_policy import RootCausePolicy
from screenshot_cleanup_policy import ScreenshotCleanupPolicy
from shell_policy import ShellCommandPolicy, SubagentRoutingPolicy
from stop_gate import TurnCompletionGate
from token_policy import TokenEfficiencyPolicy
from workspace_canon_policy import WorkspaceCanonPolicy


class GuardDispatcher:
    """Routes hook invocations to the matching policy evaluator."""

    STOP_GATE_TO_CARD: tuple[tuple[str, str], ...] = (
        ("RENDERED DOCUMENT VISUAL QA GATE", "high-stakes-factual-precision"),
        ("VISUAL QA GATE", "ui-preserve-proportions-qa"),
        ("DOM GEOMETRY GATE", "ui-preserve-proportions-qa"),
        ("DUAL-VIEWPORT QA GATE", "ui-preserve-proportions-qa"),
        ("EVIDENCE COVERAGE GATE", "release-readiness-audit"),
        ("ADVERSARIAL SUBAGENT AUDIT GATE", "autonomous-orchestration"),
        ("CRITICAL GUARD ADVERSARIAL AUDIT GATE", "verifier-3state-hysteresis"),
        ("UI SEARCH EXHAUSTION GATE", "browser-live-verification"),
        ("POST-SUBMIT VERIFICATION GATE", "web-form-combobox-phone"),
        ("HUMAN VOICE GATE", "human-chat-voice"),
        ("TARGET RUNTIME RESILIENCE GATE", "target-runtime-resilience"),
        ("OPERATOR AUTONOMY", "operator-autonomy-control"),
        ("EVIDENCE-BEFORE-VERDICT GATE", "end-to-end-sink-signoff"),
        ("HIGH-STAKES FACTUAL PRECISION GATE", "high-stakes-factual-precision"),
        ("POST-COMPACTION SOURCE RE-VERIFICATION GATE", "high-stakes-factual-precision"),
        ("PHANTOM ASYNC HALLUCINATION GATE", "autonomous-orchestration"),
        ("STALLED ACTION GATE", "autonomous-orchestration"),
        ("STEP COMPLETION GATE", "autonomous-orchestration"),
    )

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
        cwd = str(payload.get("cwd") or "")

        verdict = GateVerdict(True)
        if name == "read_file":
            verdict = TokenEfficiencyPolicy.evaluate_read_file(args, payload)
        elif name == "run_command":
            cmd = str(args.get("CommandLine") or "")
            verdict = ShellCommandPolicy.evaluate(cmd, last_user, args=args, cwd=cwd)
        elif name == "write_file":
            verdict = cls._evaluate_write_file(args, payload, last_user, cwd)
        elif name == "edit_file":
            verdict = cls._evaluate_edit_file(args, payload, last_user, cwd)
        elif name == "call_mcp_tool" or name.startswith("mcp_chrome-bridge_local_chrome_"):
            verdict = BrowserAndWorkspacePolicy.evaluate_pre_tool(name, args, payload)
            if verdict.allowed:
                verdict = ScreenshotCleanupPolicy.evaluate_pre_tool(name, args, payload)
        elif name == "update_steps":
            verdict = DialoguePolicy.evaluate_update_steps(args, last_user)
        elif name == "update_focus":
            verdict = GateVerdict(True)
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
    def _evaluate_write_file(
        cls, args: dict[str, Any], payload: dict[str, Any], last_user: str, cwd: str = ""
    ) -> GateVerdict:
        path = resolve_tool_path(str(args.get("Path") or ""), cwd)
        canon_verdict = WorkspaceCanonPolicy.evaluate_pre_tool_ui_canon(path, payload)
        if not canon_verdict.allowed:
            return canon_verdict
        solo_verdict = AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(path, payload)
        if not solo_verdict.allowed:
            return solo_verdict
        content = str(args.get("Content") or "")
        is_append = args.get("Append") is True or str(args.get("Append") or "").lower() == "true"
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
    def _evaluate_edit_file(
        cls, args: dict[str, Any], payload: dict[str, Any], last_user: str, cwd: str = ""
    ) -> GateVerdict:
        path = resolve_tool_path(str(args.get("Path") or ""), cwd)
        canon_verdict = WorkspaceCanonPolicy.evaluate_pre_tool_ui_canon(path, payload)
        if not canon_verdict.allowed:
            return canon_verdict
        solo_verdict = AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(path, payload)
        if not solo_verdict.allowed:
            return solo_verdict
        verdict = LongFileReadGuard.evaluate_edit(path, payload)
        if not verdict.allowed:
            return verdict
        edits_raw = args.get("Edits")
        if isinstance(edits_raw, list) and edits_raw:
            hunks = [
                (
                    str(item.get("Target") or ""),
                    str(item.get("Replacement") or ""),
                    bool(item.get("ReplaceAll", True)),
                )
                for item in edits_raw
                if isinstance(item, dict)
            ]
        else:
            hunks = [(str(args.get("Target") or ""), str(args.get("Replacement") or ""), True)]
        for target, replacement, _rep_all in hunks:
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
        simulated = cls._simulate_edited_source(path, hunks)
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
        hunks: list[tuple[str, str, bool]],
    ) -> tuple[str, str, set[int]] | None:
        original = cls._read_existing_source(path)
        if original is None or not hunks:
            return None
        current = original
        for target, replacement, replace_all in hunks:
            if not target or target not in current:
                return None
            current = current.replace(target, replacement) if replace_all else current.replace(target, replacement, 1)
        orig_lines = original.splitlines()
        new_lines = current.splitlines()
        matcher = difflib.SequenceMatcher(None, orig_lines, new_lines)
        touched: set[int] = set()
        for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
            if tag in ("replace", "insert"):
                touched.update(range(j1 + 1, max(j2, j1 + 1) + 1))
        return (original, current, touched)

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
