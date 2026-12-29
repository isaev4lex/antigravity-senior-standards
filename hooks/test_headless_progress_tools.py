#!/usr/bin/env python3
"""Regression tests for headless/API/CLI/automation sessions where update_steps & update_focus are undeclared."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from typing import Any

from guard import GuardDispatcher


class TestHeadlessProgressToolsBypass(unittest.TestCase):
    def _run_pre(
        self,
        tx_path: str,
        tool_call: dict[str, Any],
        *,
        extra_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "toolCall": tool_call,
            "transcriptPath": tx_path,
            "lastUserInput": "Implement referral fees and free Ready to Meet.",
            "cwd": os.path.dirname(tx_path),
        }
        if extra_payload:
            payload.update(extra_payload)
        return GuardDispatcher.run_pre_tool(payload)

    def _run_stop(
        self,
        tx_path: str,
        *,
        extra_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": True,
            "transcriptPath": tx_path,
            "lastUserInput": "Implement referral fees and free Ready to Meet.",
            "cwd": os.path.dirname(tx_path),
        }
        if extra_payload:
            payload.update(extra_payload)
        return GuardDispatcher.run_stop(payload)

    def test_create_conversation_thinking_variants_and_truncated_rehydration(self) -> None:
        tc_sub_a = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Finance Mapper", "Prompt": "Map", "Model": "inherit"}}
        tc_sub_b = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Panel Mapper", "Prompt": "Map", "Model": "inherit"}}
        phrasings = (
            "Tool declarations lack expected task-tracking utilities. Launching parallel subagents.",
            "Note: update_steps and update_focus are not in the tools.",
            "Since update_steps isn't declared in my active toolset, proceeding directly.",
            "We don't have update_steps or update_focus in our toolset.",
            "Neither update_steps nor update_focus is declared here.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            for idx, th in enumerate(phrasings):
                tx_path = os.path.join(tmp, f"tx_think_{idx}.jsonl")
                steps = [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Implement referral fees."},
                    {
                        "type": "PLANNER_RESPONSE",
                        "content": "Reading core docs and launching parallel research mappers.",
                        "thinking": th,
                        "tool_calls": [tc_sub_a, tc_sub_b],
                    },
                ]
                with open(tx_path, "w", encoding="utf-8") as fh:
                    for row in steps:
                        fh.write(json.dumps(row) + "\n")
                self.assertEqual(self._run_pre(tx_path, tc_sub_a)["decision"], "allow", th)

            # Truncated thinking in transcript.jsonl rehydrated from transcript_full.jsonl
            logs_dir = os.path.join(tmp, "trunc_brain", ".system_generated", "logs")
            os.makedirs(logs_dir, exist_ok=True)
            tx_compact = os.path.join(logs_dir, "transcript.jsonl")
            tx_full = os.path.join(logs_dir, "transcript_full.jsonl")
            user_row = {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Implement referral fees."}
            compact_planner = {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "Reading core docs.",
                "thinking": "Analyzing architecture... <truncated 1400 bytes> ...launching mappers.",
                "truncated_fields": ["thinking"],
                "tool_calls": [tc_sub_a, tc_sub_b],
            }
            full_planner = {
                **compact_planner,
                "thinking": "Analyzing architecture. Since update_steps isn't declared in our tools, launching mappers.",
            }
            with open(tx_compact, "w", encoding="utf-8") as cfh:
                cfh.write(json.dumps(user_row) + "\n" + json.dumps(compact_planner) + "\n")
            with open(tx_full, "w", encoding="utf-8") as ffh:
                ffh.write(json.dumps(user_row) + "\n" + json.dumps(full_planner) + "\n")
            self.assertEqual(self._run_pre(tx_compact, tc_sub_a)["decision"], "allow")

            # Must NOT treat "update_steps was not called" as missing tool declaration in UI session
            tx_ui = os.path.join(tmp, "tx_ui_called.jsonl")
            with open(tx_ui, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(user_row) + "\n")
                fh.write(json.dumps({
                    "type": "PLANNER_RESPONSE",
                    "content": "Launching mappers.",
                    "thinking": "update_steps was not called yet.",
                    "tool_calls": [tc_sub_a, tc_sub_b],
                }) + "\n")
            self.assertEqual(self._run_pre(tx_ui, tc_sub_a)["decision"], "deny")

    def test_inflight_latest_does_not_poison_headless_and_stop_gate_respects_headless(self) -> None:
        tc_steps_only = {
            "name": "update_steps",
            "args": {"steps": [{"title": "Step A", "status": "in_progress"}, {"title": "Step B", "status": "pending"}, {"title": "Step C", "status": "pending"}]},
        }
        tc_sub_a = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Mapper A", "Prompt": "Map", "Model": "inherit"}}
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain", "conv_hl")
            logs = os.path.join(brain, ".system_generated", "logs")
            os.makedirs(logs, exist_ok=True)
            with open(os.path.join(brain, ".headless_session.json"), "w", encoding="utf-8") as mfh:
                mfh.write('{"headless": true}\n')
            tx_hl = os.path.join(logs, "transcript.jsonl")
            # In-flight latest has update_steps WITHOUT update_focus and 0 GENERIC receipts yet
            rows = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Implement referral fees."},
                {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_steps_only, tc_sub_a]},
            ]
            with open(tx_hl, "w", encoding="utf-8") as fh:
                for r in rows:
                    fh.write(json.dumps(r) + "\n")
            self.assertEqual(self._run_pre(tx_hl, tc_steps_only)["decision"], "allow")

            # Stop gate must NOT fire STEP COMPLETION GATE when availableTools omits update_steps
            rows_stop = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Implement referral fees."},
                {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_steps_only]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "All changes verified."},
            ]
            tx_stop = os.path.join(tmp, "tx_stop_hl.jsonl")
            with open(tx_stop, "w", encoding="utf-8") as fh:
                for r in rows_stop:
                    fh.write(json.dumps(r) + "\n")
            self.assertEqual(
                self._run_stop(tx_stop, extra_payload={"availableTools": ["read_file", "run_command"]})["decision"],
                "allow",
            )

    def test_cross_turn_headless_persistence_and_interactive_focus_turn2_enforcement(self) -> None:
        tc_read = {"name": "read_file", "args": {"Path": "/tmp/example.py"}}
        tc_focus = {"name": "update_focus", "args": {"focus": "Checking files"}}
        tc_sub_a = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Mapper A", "Prompt": "Map", "Model": "inherit"}}
        tc_sub_b = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Mapper B", "Prompt": "Map", "Model": "inherit"}}
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Headless Turn 1 proved missing tools -> Turn 2 non-thinking batch passes with 0 denials
            tx_multi_hl = os.path.join(tmp, "tx_multi_hl.jsonl")
            hl_rows: list[dict[str, Any]] = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 1 task."},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Checking.",
                    "thinking": "Tool declarations lack expected task-tracking utilities.",
                    "tool_calls": [tc_read],
                },
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Turn 1 complete."},
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 2 follow-up."},
                {"type": "PLANNER_RESPONSE", "content": "Launching Turn 2 workers.", "tool_calls": [tc_sub_a, tc_sub_b]},
            ]
            with open(tx_multi_hl, "w", encoding="utf-8") as fh:
                for r in hl_rows:
                    fh.write(json.dumps(r) + "\n")
            self.assertEqual(self._run_pre(tx_multi_hl, tc_sub_a)["decision"], "allow")

            # 2. Interactive UI Turn 1 used update_focus -> Turn 2 keeps multi-denial enforcement active
            tx_ui_t2 = os.path.join(tmp, "tx_ui_t2.jsonl")
            ui_rows: list[dict[str, Any]] = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 1 quick check."},
                {"type": "PLANNER_RESPONSE", "content": "Checking.", "tool_calls": [tc_read, tc_focus]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Checked."},
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 2 multi-step task."},
                {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_sub_a, tc_sub_b]},
                {"type": "GENERIC", "status": "ERROR", "error": "tool call denied by pre-tool hook: LIVE PROGRESS PLAN GATE"},
                {"type": "GENERIC", "status": "ERROR", "error": "tool call denied by pre-tool hook: LIVE PROGRESS PLAN GATE"},
                {"type": "PLANNER_RESPONSE", "content": "Round 1.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Round 2.", "tool_calls": [tc_sub_a, tc_sub_b]},
            ]
            with open(tx_ui_t2, "w", encoding="utf-8") as fh:
                for r in ui_rows:
                    fh.write(json.dumps(r) + "\n")
            self.assertEqual(self._run_pre(tx_ui_t2, tc_sub_a)["decision"], "deny")

            # 3. Aborted / 1-read Turn 1 denial in UI session must NOT disable Turn 2 LIVE PROGRESS PLAN GATE
            tx_aborted_t1 = os.path.join(tmp, "tx_aborted_t1.jsonl")
            aborted_rows: list[dict[str, Any]] = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 1 interrupted."},
                {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_sub_a, tc_sub_b]},
                {"type": "GENERIC", "status": "ERROR", "error": "tool call denied by pre-tool hook: LIVE PROGRESS PLAN GATE"},
                {"type": "GENERIC", "status": "ERROR", "error": "tool call denied by pre-tool hook: LIVE PROGRESS PLAN GATE"},
                {"type": "PLANNER_RESPONSE", "content": "Checking 1 file.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Clarifying question?"},
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 2 build everything."},
                {"type": "PLANNER_RESPONSE", "content": "Starting Turn 2.", "tool_calls": [tc_sub_a, tc_sub_b]},
            ]
            with open(tx_aborted_t1, "w", encoding="utf-8") as fh:
                for r in aborted_rows:
                    fh.write(json.dumps(r) + "\n")
            self.assertEqual(self._run_pre(tx_aborted_t1, tc_sub_a)["decision"], "deny")

            # 4. Non-thinking headless Turn 1 (denial + >=2 completed post-denial rounds) DOES persist to Turn 2
            tx_nonthink_t2 = os.path.join(tmp, "tx_nonthink_t2.jsonl")
            nt_rows = list(aborted_rows[:-3]) + [
                {"type": "PLANNER_RESPONSE", "content": "Checking 2nd file.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Turn 1 done."},
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Turn 2 follow-up."},
                {"type": "PLANNER_RESPONSE", "content": "Starting Turn 2.", "tool_calls": [tc_sub_a, tc_sub_b]},
            ]
            with open(tx_nonthink_t2, "w", encoding="utf-8") as fh:
                for r in nt_rows:
                    fh.write(json.dumps(r) + "\n")
            self.assertEqual(self._run_pre(tx_nonthink_t2, tc_sub_a)["decision"], "allow")

    def test_available_tools_asymmetry_automation_paths_and_bounded_parent_meta(self) -> None:
        tc_sub_a = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Mapper A", "Prompt": "Map", "Model": "inherit"}}
        tc_sub_b = {"name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Mapper B", "Prompt": "Map", "Model": "inherit"}}
        with tempfile.TemporaryDirectory() as tmp:
            steps = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Implement referral fees."},
                {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_sub_a, tc_sub_b]},
            ]
            tx_tools = os.path.join(tmp, "tx_avail.jsonl")
            with open(tx_tools, "w", encoding="utf-8") as fh:
                for row in steps:
                    fh.write(json.dumps(row) + "\n")
            # update_steps without update_focus -> lacks full progress tool pair -> allow
            self.assertEqual(
                self._run_pre(tx_tools, tc_sub_a, extra_payload={"availableTools": ["read_file", "update_steps"]})["decision"],
                "allow",
            )
            # Both update_steps AND update_focus declared -> positive short-circuit -> deny even under automation tag
            self.assertEqual(
                self._run_pre(
                    tx_tools,
                    tc_sub_a,
                    extra_payload={"availableTools": ["read_file", "update_steps", "update_focus"], "tags": ["automation"]},
                )["decision"],
                "deny",
            )
            # /sidecar_data/ automation path -> allow
            sidecar_logs = os.path.join(tmp, "sidecar_data", "job1", ".system_generated", "logs")
            os.makedirs(sidecar_logs, exist_ok=True)
            tx_sidecar = os.path.join(sidecar_logs, "transcript.jsonl")
            with open(tx_sidecar, "w", encoding="utf-8") as fh:
                for row in steps:
                    fh.write(json.dumps(row) + "\n")
            self.assertEqual(self._run_pre(tx_sidecar, tc_sub_a)["decision"], "allow")

            # Oversized (>64KB) .parent_session.json is safely ignored (fail-safe bounded I/O)
            big_brain = os.path.join(tmp, "brain", "conv_big")
            big_logs = os.path.join(big_brain, ".system_generated", "logs")
            os.makedirs(big_logs, exist_ok=True)
            with open(os.path.join(big_brain, ".parent_session.json"), "w", encoding="utf-8") as bfh:
                bfh.write('{"headless": true, "pad": "' + ("x" * 70000) + '"}\n')
            tx_big = os.path.join(big_logs, "transcript.jsonl")
            with open(tx_big, "w", encoding="utf-8") as fh:
                for row in steps:
                    fh.write(json.dumps(row) + "\n")
            self.assertEqual(self._run_pre(tx_big, tc_sub_a)["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
