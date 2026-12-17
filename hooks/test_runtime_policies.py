"""Automated tests for anti-hallucination, live dialogue, machine safety, and zero-AI-footprint policies."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from ai_footprint_policy import AiFootprintPolicy
from ast_security_scanner import AstAndVulnerabilityScanner
from dialogue_policy import DialoguePolicy
from file_policy import FileAuthoringPolicy
from guard import GuardDispatcher
from hallucination_guard import CitationLinkVerifier, LongFileReadGuard
from shell_policy import ShellCommandPolicy
from stop_gate import TurnCompletionGate
from token_policy import TokenEfficiencyPolicy

PLUGIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestAntiHallucinationShield(unittest.TestCase):
    def _scan_in_dir(self, directory: str, filename: str, content: str) -> str | None:
        target = os.path.join(directory, filename)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        return AstAndVulnerabilityScanner.audit_files([target])

    def test_catches_undefined_names_and_hallucinated_py_and_js_imports(self) -> None:
        gemini_root = os.path.expanduser("~/.gemini")
        os.makedirs(gemini_root, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=gemini_root) as base_dir:
            with open(os.path.join(base_dir, "real_mod.py"), "w", encoding="utf-8") as fh:
                fh.write("REAL_CONST = 42\ndef real_fn(x):\n    return x + 1\n")

            undef = "def compute(a):\n    return ghost_helper(a)\n"
            self.assertIn(
                "UNDEFINED SYMBOL GATE", self._scan_in_dir(base_dir, "bad_undef.py", undef) or ""
            )

            bad_sym = "from real_mod import real_fn, invented_fn\nprint(real_fn(1), invented_fn(2))\n"
            self.assertIn(
                "SYMBOL GATE", self._scan_in_dir(base_dir, "bad_sym.py", bad_sym) or ""
            )

            bad_rel = "from .non_existent_mod import something\nprint(something)\n"
            self.assertIn(
                "IMPORT GATE", self._scan_in_dir(base_dir, "bad_rel.py", bad_rel) or ""
            )

            bad_js = "import { renderCard } from './missing-card';\nrenderCard();\n"
            self.assertIn(
                "IMPORT GATE", self._scan_in_dir(base_dir, "bad_ui.js", bad_js) or ""
            )

            good_py = (
                "from real_mod import REAL_CONST, real_fn\n"
                "def entry(items: list[int]) -> list[int]:\n"
                "    return [helper(x) for x in items if x > 0]\n"
                "def helper(v: int) -> int:\n"
                "    return real_fn(v) + REAL_CONST\n"
            )
            self.assertIsNone(self._scan_in_dir(base_dir, "good_mod.py", good_py))

            # Compiler-grade AST Call Signature Verifier (same-file + cross-module imported calls)
            with open(os.path.join(base_dir, "billing_api.py"), "w", encoding="utf-8") as fh:
                fh.write("def charge_account(account_id: str, cents: int, *, currency: str, retry: bool = False) -> bool:\n    return bool(account_id and cents and currency)\n")

            bad_kw = (
                "from billing_api import charge_account\n"
                "charge_account('acc_1', 500, currency='USD', retries=2)\n"
            )
            self.assertIn(
                "CALL SIGNATURE GATE", self._scan_in_dir(base_dir, "bad_kw_call.py", bad_kw) or ""
            )

            missing_kwonly = (
                "from billing_api import charge_account\n"
                "charge_account('acc_1', 500)\n"
            )
            self.assertIn(
                "missing required argument",
                self._scan_in_dir(base_dir, "bad_missing_arg.py", missing_kwonly) or "",
            )

            excess_pos = (
                "from billing_api import charge_account\n"
                "charge_account('acc_1', 500, 'USD', currency='USD')\n"
            )
            self.assertIn(
                "positional arguments",
                self._scan_in_dir(base_dir, "bad_excess_pos.py", excess_pos) or "",
            )

            valid_sig_call = (
                "from billing_api import charge_account\n"
                "charge_account('acc_1', 500, currency='USD', retry=True)\n"
            )
            self.assertIsNone(self._scan_in_dir(base_dir, "good_sig_call.py", valid_sig_call))

    def test_long_file_truncation_guard_blocks_until_eof_read(self) -> None:
        gemini_root = os.path.expanduser("~/.gemini")
        os.makedirs(gemini_root, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=gemini_root) as base_dir:
            long_file = os.path.join(base_dir, "_long_sample.py")
            with open(long_file, "w", encoding="utf-8") as fh:
                fh.write("".join(f"X_{i} = {i}\n" for i in range(1050)))

            with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
                tpath = tf.name
                tf.write(
                    json.dumps(
                        {
                            "step_index": 1,
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(long_file)}}],
                        }
                    )
                    + "\n"
                )

            try:
                blocked = LongFileReadGuard.evaluate_edit(long_file, {"transcriptPath": tpath})
                self.assertFalse(blocked.allowed)
                self.assertIn("LONG-FILE GUARD", blocked.reason)

                with open(tpath, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps(
                            {
                                "step_index": 2,
                                "source": "MODEL",
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "tool_calls": [
                                    {
                                        "name": "read_file",
                                        "args": {"Path": json.dumps(long_file), "StartLine": 801},
                                    }
                                ],
                            }
                        )
                        + "\n"
                    )

                allowed = LongFileReadGuard.evaluate_edit(long_file, {"transcriptPath": tpath})
                self.assertTrue(allowed.allowed)

                with open(tpath, "a", encoding="utf-8") as tf:
                    tf.write(json.dumps({"step_index": 3, "source": "SYSTEM", "type": "CHECKPOINT"}) + "\n")
                after_compact = LongFileReadGuard.evaluate_edit(long_file, {"transcriptPath": tpath})
                self.assertFalse(after_compact.allowed)
            finally:
                os.unlink(tpath)


class TestDialogueAndLiveSteerPolicies(unittest.TestCase):
    def test_citation_link_verifier_and_live_dialogue_policy(self) -> None:
        ghost_path = os.path.join(PLUGIN_DIR, "no_such_file_99999.py")
        ghost_uri = "file:///" + ghost_path.replace("\\", "/").lstrip("/")
        turn_bad = [
            {
                "type": "PLANNER_RESPONSE",
                "content": f"Updated [ghost.py]({ghost_uri}).",
            }
        ]
        self.assertIn("CITATION GATE", CitationLinkVerifier.verify_last_response(turn_bad) or "")

        real_self = "file:///" + os.path.abspath(__file__).replace("\\", "/").lstrip("/")
        turn_ok = [{"type": "PLANNER_RESPONSE", "content": f"Verified [test]({real_self})."}]
        self.assertIsNone(CitationLinkVerifier.verify_last_response(turn_ok))

        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            tf.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix"}) + "\n")
            tf.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "read_file"}]}) + "\n")

        try:
            silent_start = DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath})
            self.assertFalse(silent_start.allowed)
            self.assertIn("DIALOGUE GATE", silent_start.reason)

            # Even if a parallel sibling tool (e.g. update_steps) finishes first and appends a GENERIC step,
            # Turn 1 with empty content must STILL be blocked before the next tool runs.
            with open(tpath, "a", encoding="utf-8") as tf:
                tf.write(json.dumps({"type": "GENERIC", "content": "OK"}) + "\n")
            silent_after_generic = DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath})
            self.assertFalse(silent_after_generic.allowed)
            self.assertIn("DIALOGUE GATE", silent_after_generic.reason)

            praise = "\u041e\u0442\u043b\u0438\u0447\u043d\u0430\u044f \u0438\u0434\u0435\u044f! Checking files."
            with open(tpath, "w", encoding="utf-8") as tf:
                tf.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix"}) + "\n")
                tf.write(json.dumps({"type": "PLANNER_RESPONSE", "content": praise, "tool_calls": [{"name": "read_file"}]}) + "\n")
            self.assertIn("ZERO-FLATTERY GATE", DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath}).reason)

            quoted = 'Checking user phrase "\u041e\u0442\u043b\u0438\u0447\u043d\u0430\u044f \u0438\u0434\u0435\u044f" in logs.'
            self.assertIsNone(DialoguePolicy.check_no_flattery(quoted))

            with open(tpath, "w", encoding="utf-8") as tf:
                tf.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix"}) + "\n")
                tf.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Checking files.", "tool_calls": [{"name": "read_file"}]}) + "\n")
                for _ in range(5):
                    tf.write(json.dumps({"type": "GENERIC", "content": "ok"}) + "\n")
                    tf.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "read_file"}]}) + "\n")
            self.assertTrue(DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath}).allowed)

            with open(tpath, "a", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {
                            "type": "SYSTEM_MESSAGE",
                            "content": "Stop hook blocked termination: SENIOR-STANDARDS CODE VERIFICATION GATE: run tests.",
                        }
                    )
                    + "\n"
                )
                tf.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "run_command"}]}) + "\n")
            self.assertTrue(DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath}).allowed)

            # research and principal-auditor retain full inherit frontier intelligence; browser uses flash
            v_research = TokenEfficiencyPolicy.evaluate_subagent_cost(
                {"TypeName": "research", "Prompt": "Read KB"},
                {"lastUserInput": "Check VBIOS"},
            )
            self.assertTrue(v_research.allowed)
            self.assertIsNone(v_research.overwrite)

            v_browser = TokenEfficiencyPolicy.evaluate_subagent_cost(
                {"TypeName": "browser", "Prompt": "Open localhost:3000"},
                {"lastUserInput": "Preview localhost:3000"},
            )
            self.assertTrue(v_browser.allowed)
            self.assertEqual(v_browser.overwrite, {"Model": "flash"})

            v_auditor = TokenEfficiencyPolicy.evaluate_subagent_cost(
                {"TypeName": "principal-auditor", "Prompt": "Audit diff"},
                {"lastUserInput": "Audit code"},
            )
            self.assertTrue(v_auditor.allowed)
            self.assertIsNone(v_auditor.overwrite)
        finally:
            os.unlink(tpath)

    def test_blocks_silent_app_restarts_autostart_and_unwarned_disruptive_commands(self) -> None:
        # 1. Unwarned --restart-chrome command in fenced bash block must be blocked
        bare_en = [
            {
                "type": "PLANNER_RESPONSE",
                "content": (
                    "Run this command in Ghostty:\n"
                    "```bash\n"
                    "python3 /tmp/fix_chrome_favicons.py --restart-chrome\n"
                    "```"
                ),
            }
        ]
        self.assertIn(
            "SIDE-EFFECT WARNING GATE",
            DialoguePolicy.verify_disruptive_command_warnings(bare_en) or "",
        )

        bare_ru = [
            {
                "type": "PLANNER_RESPONSE",
                "content": (
                    "\u0417\u0430\u043f\u0443\u0441\u0442\u0438 \u0432 Ghostty \u043e\u0434\u043d\u0443 "
                    "\u043a\u043e\u043c\u0430\u043d\u0434\u0443:\n"
                    "```bash\n"
                    "python3 /tmp/fix.py --restart-chrome\n"
                    "```"
                ),
            }
        ]
        self.assertIn(
            "SIDE-EFFECT WARNING GATE",
            DialoguePolicy.verify_disruptive_command_warnings(bare_ru) or "",
        )

        # 2. Explicit warning in prose beforehand is allowed
        warned_ru = [
            {
                "type": "PLANNER_RESPONSE",
                "content": (
                    "\u042d\u0442\u0430 \u043a\u043e\u043c\u0430\u043d\u0434\u0430 "
                    "\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u0442\u0438\u0442 "
                    "\u0442\u0432\u043e\u0439 \u0431\u0440\u0430\u0443\u0437\u0435\u0440 - "
                    "\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0439, \u043a\u043e\u0433\u0434\u0430 "
                    "\u0443\u0434\u043e\u0431\u043d\u043e:\n"
                    "```bash\n"
                    "python3 /tmp/fix.py --restart-chrome\n"
                    "```"
                ),
            }
        ]
        self.assertIsNone(DialoguePolicy.verify_disruptive_command_warnings(warned_ru))

        # 3. Non-shell Python snippet mentioning --restart must NOT false-positive
        py_snippet = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Parser option:\n```python\nparser.add_argument('--restart-chrome')\n```",
            }
        ]
        self.assertIsNone(DialoguePolicy.verify_disruptive_command_warnings(py_snippet))

        # 4. Inline backtick disruptive command without warning is blocked; with warning is allowed
        inline_bad = [{"type": "PLANNER_RESPONSE", "content": "Run `killall Google Chrome`"}]
        self.assertIn(
            "SIDE-EFFECT WARNING GATE",
            DialoguePolicy.verify_disruptive_command_warnings(inline_bad) or "",
        )
        inline_ok = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Warning: this will close Chrome. Run `killall Google Chrome`",
            }
        ]
        self.assertIsNone(DialoguePolicy.verify_disruptive_command_warnings(inline_ok))

        # 5. ShellCommandPolicy blocks silent desktop app kill/restart & OS autostart, allows opt-in & cleanup
        v_kill = ShellCommandPolicy.evaluate('killall "Google Chrome"', "Fix favicons")
        self.assertFalse(v_kill.allowed)
        self.assertIn("USER-MACHINE SAFETY GATE", v_kill.reason)
        self.assertTrue(ShellCommandPolicy.evaluate('killall "Google Chrome"', "Restart Chrome").allowed)
        self.assertTrue(ShellCommandPolicy.evaluate('pkill -f "manage.py runserver"', "Fix bug").allowed)

        v_launch = ShellCommandPolicy.evaluate(
            "launchctl load ~/Library/LaunchAgents/a.plist", "Configure env"
        )
        self.assertFalse(v_launch.allowed)
        self.assertIn("USER-MACHINE SAFETY GATE", v_launch.reason)
        self.assertTrue(ShellCommandPolicy.evaluate("rm -f ~/Library/LaunchAgents/a.plist", "Clean").allowed)

        # 6. FileAuthoringPolicy blocks creating LaunchAgents plist unless explicitly requested
        v_plist = FileAuthoringPolicy.evaluate(
            "~/Library/LaunchAgents/local.env.plist",
            "<plist/>",
            is_new_full_write=True,
            last_user_input="Configure env",
        )
        self.assertFalse(v_plist.allowed)
        self.assertIn("USER-MACHINE SAFETY GATE", v_plist.reason)
        self.assertTrue(
            FileAuthoringPolicy.evaluate(
                "~/Library/LaunchAgents/local.env.plist",
                "<plist/>",
                is_new_full_write=True,
                last_user_input="Add LaunchAgent for autostart",
            ).allowed
        )

    def test_zombie_task_guards_block_orphans_timers_and_uncleaned_daemons(self) -> None:
        v_nohup = ShellCommandPolicy.evaluate("nohup python3 worker.py &", "Run migration")
        self.assertFalse(v_nohup.allowed)
        self.assertIn("ZOMBIE TASK GATE", v_nohup.reason)

        # Remote server nohup via ssh is allowed
        self.assertTrue(ShellCommandPolicy.evaluate("ssh srv 'nohup python3 worker.py &'", "Deploy").allowed)

        # Unauthorized schedule timer/cron is blocked; explicit timer request is allowed
        v_sched = ShellCommandPolicy.evaluate_schedule(
            {"CronExpression": "*/5 * * * *", "Prompt": "check"},
            "Fix bug",
        )
        self.assertFalse(v_sched.allowed)
        self.assertIn("ZOMBIE TASK GATE", v_sched.reason)
        self.assertTrue(
            ShellCommandPolicy.evaluate_schedule(
                {"DurationSeconds": 300, "Prompt": "check"},
                "Set a timer for 5 minutes",
            ).allowed
        )

        # Stop gate blocks leaked IsDaemon=True tasks without manage_task(Action="kill")
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            tf.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Test page"}) + "\n")
            tf.write(
                json.dumps(
                    {
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "content": "Starting dev server to run check.",
                        "tool_calls": [
                            {
                                "name": "run_command",
                                "args": {"CommandLine": "npm run dev", "IsDaemon": True},
                            }
                        ],
                    }
                )
                + "\n"
            )
            tf.write(json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Done."}) + "\n")

        try:
            stop_payload = {
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "transcriptPath": tpath,
                "lastUserInput": "Test the page",
            }
            leaked = TurnCompletionGate.evaluate_stop(stop_payload)
            self.assertEqual(leaked.get("decision"), "continue")
            self.assertIn("ZOMBIE TASK GATE", leaked.get("reason", ""))

            # Explicitly asking to leave the server running bypasses the stop block
            keep_payload = dict(stop_payload, lastUserInput="Start the dev server and leave running")
            self.assertEqual(TurnCompletionGate.evaluate_stop(keep_payload).get("decision"), "allow")

            # Killing the daemon via manage_task allows clean exit
            with open(tpath, "a", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "content": "Stopping temporary server.",
                            "tool_calls": [{"name": "manage_task", "args": {"Action": "kill", "TaskId": "t1"}}],
                        }
                    )
                    + "\n"
                )
            self.assertEqual(TurnCompletionGate.evaluate_stop(stop_payload).get("decision"), "allow")
        finally:
            os.unlink(tpath)

        # Hang-prone commands auto-inject NotificationTimeoutSeconds=90 unless timeout or IsDaemon is already set
        cdb_cmd = "cdb -z dump.dmp -y srv*symbols"
        v_hang = ShellCommandPolicy.evaluate(cdb_cmd, "Analyze dump", args={"CommandLine": cdb_cmd})
        self.assertTrue(v_hang.allowed)
        self.assertEqual(v_hang.overwrite, {"NotificationTimeoutSeconds": 90})

        v_explicit_timeout = ShellCommandPolicy.evaluate(
            cdb_cmd,
            "Analyze dump",
            args={"CommandLine": cdb_cmd, "NotificationTimeoutSeconds": 120},
        )
        self.assertIsNone(v_explicit_timeout.overwrite)

        v_excessive_timeout = ShellCommandPolicy.evaluate(
            cdb_cmd,
            "Run tests",
            args={"CommandLine": cdb_cmd, "NotificationTimeoutSeconds": 900},
        )
        self.assertEqual(v_excessive_timeout.overwrite, {"NotificationTimeoutSeconds": 90})

        v_daemon = ShellCommandPolicy.evaluate(
            "npm run dev",
            "Start server",
            args={"CommandLine": "npm run dev", "IsDaemon": True},
        )
        self.assertIsNone(v_daemon.overwrite)

        v_fast = ShellCommandPolicy.evaluate("ls -la", "List", args={"CommandLine": "ls -la"})
        self.assertIsNone(v_fast.overwrite)


class TestZeroAiFootprintPolicy(unittest.TestCase):
    def test_blocks_ai_clis_on_remote_servers_while_allowing_local_mac_cli(self) -> None:
        local_allowed = [
            "agy --version",
            "agy plugin list",
            "claude --version",
            "codex --help",
            "ls -la ~/.gemini/config/plugins",
            "rsync -az /tmp/src_a/ /tmp/src_b/",
        ]
        for cmd in local_allowed:
            v = AiFootprintPolicy.evaluate_shell_command(cmd)
            self.assertTrue(v.allowed, f"Local command should be allowed: {cmd} -> {v.reason}")

        remote_blocked = [
            "ssh deploy@198.51.100.30 'agy status'",
            "ssh app-srv \"cd /opt/service && claude -p 'fix bug'\"",
            "ssh -i ~/.ssh/id_ed25519 root@203.0.113.5 'codex run'",
            "ssh user@host << 'EOF'\ngemini --help\nEOF",
            "scp -r ~/.gemini user@198.51.100.13:/tmp/",
            "rsync -az CLAUDE.md deploy@server:/srv/app/",
            "rsync -az .gemini/ deploy@server:/srv/app/",
        ]
        for cmd in remote_blocked:
            v = AiFootprintPolicy.evaluate_shell_command(cmd)
            self.assertFalse(v.allowed, f"Remote AI command must be blocked: {cmd}")
            self.assertIn("SERVER GATE", v.reason)

    def test_blocks_all_ai_git_authors_configs_prs_and_project_gemini_traces(self) -> None:
        git_blocked = [
            "git commit --author='Gemini <gemini@google.com>' -m 'Initial commit'",
            "git -c user.name='Claude' commit -m 'Refactor'",
            "GIT_AUTHOR_NAME='Antigravity' git commit -m 'Update'",
            "git config user.name 'Gemini'",
            "git commit -m 'Fix parser with gemini'",
            "gh pr create --title 'Release' --body 'Built with Gemini'",
            "touch /Users/dev/webapp/GEMINI.md",
            "mkdir -p /Users/dev/webapp/.gemini",
        ]
        for cmd in git_blocked:
            self.assertFalse(AiFootprintPolicy.evaluate_shell_command(cmd).allowed, f"Must block: {cmd}")

        self.assertTrue(
            AiFootprintPolicy.evaluate_shell_command(
                "git -c user.name='Jane Doe' -c user.email='jane@example.com' commit -m 'Fix race condition'"
            ).allowed
        )

        # Author metadata blocked everywhere
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-repo/package.json", '{"name": "tool", "author": "Gemini"}\n'
            ).allowed
        )
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-repo/pyproject.toml", 'authors = [{name = "Claude"}]\n'
            ).allowed
        )

        # Even the word 'gemini' in filename, CSS, comment, or code is blocked in project files
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write("/Users/dev/github-repo/GEMINI.md", "# Notes\n").allowed
        )
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-repo/gemini_helper.py", "def run():\n    return 1\n"
            ).allowed
        )
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-repo/styles.css", ":root { --gemini-glow: #3b82f6; }\n"
            ).allowed
        )
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-repo/README.md", "# Downloader\nPowered by Gemini.\n"
            ).allowed
        )

        # Neutral clean project files and English words like 'philanthropic' pass cleanly
        self.assertTrue(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-repo/styles.css",
                ":root { --accent-glow: #3b82f6; }\n/* Philanthropic org portal */\n",
            ).allowed
        )

    def test_ai_domain_projects_allow_domain_edits_but_still_block_junk_files_and_ai_authors(self) -> None:
        # Editing hud.js inside an AI-domain repo (e.g. antigravity-chrome) must NOT be blocked
        self.assertTrue(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-publish/antigravity-chrome/extension/content/hud.js",
                "const BADGE = 'Antigravity';\nconst theme = 'gemini-sapphire';\n",
            ).allowed
        )
        # But dropping AI-named junk files like gemini_finished.json is ALWAYS blocked even inside AI repos
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-publish/antigravity-chrome/gemini_finished.json",
                '{"done": true}\n',
            ).allowed
        )
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/webapp/gemini_finished.json",
                '{"done": true}\n',
            ).allowed
        )
        # Putting AI as author in package.json is ALWAYS blocked even inside AI repos
        self.assertFalse(
            AiFootprintPolicy.evaluate_file_write(
                "/Users/dev/github-publish/antigravity-chrome/package.json",
                '{"name": "ext", "author": "Gemini"}\n',
            ).allowed
        )
        # Git commit mentioning the AI-domain repo topic inside that repo is allowed, but AI --author is blocked
        self.assertTrue(
            AiFootprintPolicy.evaluate_shell_command(
                "git commit -m 'Fix favicon restore in antigravity-chrome'",
                cwd="/Users/dev/github-publish/antigravity-chrome",
            ).allowed
        )
        e2e_commit = GuardDispatcher.run_pre_tool(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "git commit -m 'Fix favicon restore in antigravity-chrome'"},
                },
                "cwd": "/Users/dev/github-publish/antigravity-chrome",
                "lastUserInput": "Commit fix",
            }
        )
        self.assertEqual(e2e_commit["decision"], "allow")
        self.assertFalse(
            AiFootprintPolicy.evaluate_shell_command(
                "git commit --author='Gemini <g@x>' -m 'Fix favicon restore'",
                cwd="/Users/dev/github-publish/antigravity-chrome",
            ).allowed
        )

    def test_blocks_unscoped_full_test_suites_and_monolith_chunk_dumps(self) -> None:
        # 1. Unscoped 'manage.py test' (like testing CPU when only Wi-Fi changed) is blocked
        unscoped = "ssh srv 'cd /opt/app && docker compose run --rm web python manage.py test -v 0'"
        v_unscoped = ShellCommandPolicy.evaluate(unscoped, "Fix wifi dropdown")
        self.assertFalse(v_unscoped.allowed)
        self.assertIn("SCOPE & SPEED GUARD", v_unscoped.reason)

        # Scoped 'manage.py test apps.wifi.test_adapter -v 1' passes, while '-v 2' migration spam is blocked
        scoped = "ssh srv 'cd /opt/app && docker compose run --rm web python manage.py test apps.wifi.test_adapter -v 1'"
        self.assertTrue(ShellCommandPolicy.evaluate(scoped, "Fix wifi dropdown").allowed)
        self.assertFalse(
            ShellCommandPolicy.evaluate("python manage.py test apps.wifi.test_adapter -v 2", "Fix wifi").allowed
        )
        self.assertTrue(ShellCommandPolicy.evaluate(unscoped, "Run full test suite").allowed)

        # 2. Dumping 7+ wide 800-line chunks of a monolith is blocked, while <=350-line slices pass
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            tf.write(json.dumps({"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix wifi"}) + "\n")
            calls = [
                {"name": "read_file", "args": {"Path": '"/tmp/giant_tasks.py"', "StartLine": i * 800 + 1, "EndLine": (i + 1) * 800}}
                for i in range(6)
            ]
            tf.write(json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "tool_calls": calls}) + "\n")
            for idx in range(6):
                tf.write(json.dumps({"step_index": 3 + idx, "type": "GENERIC", "status": "DONE", "content": "ok"}) + "\n")

        try:
            seventh_wide = TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/tmp/giant_tasks.py", "StartLine": 4801, "EndLine": 5600},
                {"transcriptPath": tpath, "stepIdx": 12, "lastUserInput": "Fix wifi"},
            )
            self.assertFalse(seventh_wide.allowed)
            self.assertIn("CONTEXT SPEED GUARD", seventh_wide.reason)

            narrow_slice = TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/tmp/giant_tasks.py", "StartLine": 5200, "EndLine": 5400},
                {"transcriptPath": tpath, "stepIdx": 12, "lastUserInput": "Fix wifi"},
            )
            self.assertTrue(narrow_slice.allowed)
        finally:
            os.unlink(tpath)

        # 3. >1600-line legacy monolith allows editing after a single targeted slice read post-compaction
        gemini_root = os.path.expanduser("~/.gemini")
        os.makedirs(gemini_root, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=gemini_root) as base_dir:
            monolith = os.path.join(base_dir, "_legacy_monolith.py")
            with open(monolith, "w", encoding="utf-8") as fh:
                fh.write("".join(f"V_{i} = {i}\n" for i in range(2100)))
            with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
                mtpath = tf.name
                tf.write(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(monolith), "StartLine": 400, "EndLine": 500}}]}) + "\n")
                tf.write(json.dumps({"step_index": 2, "source": "SYSTEM", "type": "CHECKPOINT"}) + "\n")
                tf.write(json.dumps({"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(monolith), "StartLine": 420, "EndLine": 480}}]}) + "\n")
            try:
                self.assertTrue(LongFileReadGuard.evaluate_edit(monolith, {"transcriptPath": mtpath}).allowed)
            finally:
                os.unlink(mtpath)

    def test_infra_security_gate_blocks_nopasswd_777_and_downgrades(self) -> None:
        from infra_security_policy import InfraSecurityPolicy

        bad_cmds = (
            "ssh -t prod-gw 'echo \"deploy ALL=(ALL) NOPASSWD: ALL\" | sudo tee /etc/sudoers.d/deploy-nopasswd'",
            "echo secret | sudo -S ./install.sh",
            "sshpass -p hunter2 ssh deploy@203.0.113.10",
            "chmod -R 777 /opt/app",
            "sudo ufw disable",
            "NODE_TLS_REJECT_UNAUTHORIZED=0 node sync.js",
            "redis-server --protected-mode no",
        )
        for cmd in bad_cmds:
            self.assertFalse(ShellCommandPolicy.evaluate(cmd, "Deploy fast").allowed, cmd)

        self.assertTrue(ShellCommandPolicy.evaluate("chmod 600 ~/.ssh/prod_gw && sudo -n true", "Check").allowed)
        self.assertFalse(FileAuthoringPolicy.evaluate("/etc/sudoers.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL\n").allowed)
        self.assertFalse(FileAuthoringPolicy.evaluate("/opt/deploy.sh", "#!/bin/sh\nchmod 777 /srv/keys\n").allowed)

        bad_reply = [{"type": "PLANNER_RESPONSE", "content": "Run:\n```zsh\nssh -t prod-gw 'echo \"deploy ALL=(ALL) NOPASSWD: ALL\" | sudo tee /etc/sudoers.d/deploy'\n```"}]
        self.assertIn("INFRASTRUCTURE SECURITY GATE", InfraSecurityPolicy.verify_reply_commands(bad_reply) or "")

        clean_reply = [{"type": "PLANNER_RESPONSE", "content": "No `NOPASSWD: ALL` allowed.\n\n\u0417\u0430\u043f\u0443\u0441\u043a\u0430\u0439:\n```zsh\nssh-keygen -t ed25519 -N \"\" -C \"prod-gw\" -f ~/.ssh/prod_gw\n```"}]
        self.assertIsNone(InfraSecurityPolicy.verify_reply_commands(clean_reply))
        inline_bad = [{"type": "PLANNER_RESPONSE", "content": "Run `sudo ufw disable` now"}]
        self.assertIn("INFRASTRUCTURE SECURITY GATE", InfraSecurityPolicy.verify_reply_commands(inline_bad) or "")

    def test_universal_browser_waves_multilingual_steps_and_cleanup_gates(self) -> None:
        from browser_workflow_policy import BrowserWorkflowPolicy

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Universal script mirroring on update_steps (Cyrillic, Hebrew, English) + em-dash auto-clean
            v_cyr_mismatch = DialoguePolicy.evaluate_update_steps(
                {"steps": [{"status": "in_progress", "title": "Open tabs"}]},
                "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u0441\u0430\u0439\u0442\u044b",
            )
            self.assertFalse(v_cyr_mismatch.allowed)
            self.assertIn("STEP LANGUAGE GATE", v_cyr_mismatch.reason)

            v_heb_mismatch = DialoguePolicy.evaluate_update_steps(
                {"steps": [{"status": "in_progress", "title": "Check settings"}]},
                "\u05ea\u05d1\u05d3\u05d5\u05e7 \u05d0\u05ea \u05d4\u05d4\u05d2\u05d3\u05e8\u05d5\u05ea \u05d1\u05d0\u05ea\u05e8",
            )
            self.assertFalse(v_heb_mismatch.allowed)
            self.assertIn("Hebrew", v_heb_mismatch.reason)

            v_en_ok = DialoguePolicy.evaluate_update_steps(
                {"steps": [{"status": "in_progress", "title": "Inspect API \u2014 run tests"}]},
                "Please inspect the API and run tests",
            )
            self.assertTrue(v_en_ok.allowed)
            self.assertEqual(v_en_ok.overwrite["steps"][0]["title"], "Inspect API - run tests")

            em_reply = [{"type": "PLANNER_RESPONSE", "content": "All checks passed \u2014 ready to ship."}]
            self.assertIn("ZERO EM-DASH GATE", DialoguePolicy.verify_last_response_no_flattery(em_reply) or "")

            # 2. Domain-agnostic PARALLEL MULTI-TAB WAVE GATE (catches A -> B -> A hub-and-spoke on ANY site,
            #    allows same-page query filtering A -> A?filter=x)
            tpath = os.path.join(tmp, "universal_waves.jsonl")
            with open(tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Compare items"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_open_tab",
                                        "Arguments": {"url": "https://shop.example.com/catalog?page=1"},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )

            # Same-page query filter (A -> A?sort=price) must be allowed
            self.assertTrue(
                BrowserWorkflowPolicy.evaluate_pre_tool(
                    "call_mcp_tool",
                    {
                        "ServerName": "chrome-bridge_local_chrome",
                        "ToolName": "chrome_navigate",
                        "Arguments": {"tabId": 77, "url": "https://shop.example.com/catalog?sort=price"},
                    },
                    {"transcriptPath": tpath},
                ).allowed
            )

            # Navigating away to item B and then navigating the SAME tab back to catalog A -> blocked!
            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_navigate",
                                        "Arguments": {"tabId": 77, "url": "https://shop.example.com/product/sku-101"},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
            v_hub_spoke = BrowserWorkflowPolicy.evaluate_pre_tool(
                "call_mcp_tool",
                {
                    "ServerName": "chrome-bridge_local_chrome",
                    "ToolName": "chrome_navigate",
                    "Arguments": {"tabId": 77, "url": "https://shop.example.com/catalog?page=1"},
                },
                {"transcriptPath": tpath},
            )
            self.assertFalse(v_hub_spoke.allowed)
            self.assertIn("PARALLEL MULTI-TAB WAVE GATE", v_hub_spoke.reason)

            # 3. Subagent closing all tabs it opened via chrome_close_tab must exit cleanly on Pass 1
            sub_tpath = os.path.join(tmp, "subagent.jsonl")
            with open(sub_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "SYSTEM", "type": "USER_INPUT", "content": "Open and close 2 tabs"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Opening 2 tabs.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_open_tabs",
                                        "Arguments": {"urls": ["https://example.com/1", "https://example.com/2"]},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": '{"count":2,"tabs":[{"tabId":501},{"tabId":502}]}'}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Closing both tabs.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {"ServerName": "chrome-bridge_local_chrome", "ToolName": "chrome_close_tab", "Arguments": {"tabId": 501}},
                                },
                                {
                                    "name": "call_mcp_tool",
                                    "args": {"ServerName": "chrome-bridge_local_chrome", "ToolName": "chrome_close_tab", "Arguments": {"tabId": 502}},
                                },
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Done."}) + "\n")
            self.assertEqual(
                TurnCompletionGate.evaluate_stop(
                    {
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "continuationActive": False,
                        "transcriptPath": sub_tpath,
                        "lastUserInput": "Open and close 2 tabs",
                    }
                ).get("decision"),
                "allow",
            )

            # 4. Pre-tool-denied Chrome calls must NOT mark a fake tabId active in CHROME CLEANUP GATE
            denied_tpath = os.path.join(tmp, "denied_chrome.jsonl")
            with open(denied_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Dry test"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Testing gate.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_eval",
                                        "Arguments": {"tabId": 99999, "expression": "1+1"},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(
                    json.dumps(
                        {
                            "type": "GENERIC",
                            "status": "ERROR",
                            "error": "tool call denied by pre-tool hook",
                            "content": "Encountered error in step execution: tool call denied by pre-tool hook",
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Blocked cleanly."}) + "\n")
            self.assertEqual(
                TurnCompletionGate.evaluate_stop(
                    {
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "continuationActive": False,
                        "transcriptPath": denied_tpath,
                        "lastUserInput": "Dry test",
                    }
                ).get("decision"),
                "allow",
            )

            # 5. Universal RootCausePolicy (PreInvocation SSOT mandate + Stop zero-tool recurring-bug gate)
            from root_cause_policy import MANDATE_TAG, RootCausePolicy

            self.assertIsNotNone(
                DialoguePolicy.check_no_flattery("\u0422\u044b \u043f\u0440\u0430\u0432, \u043f\u0440\u0435\u0442\u0435\u043d\u0437\u0438\u044f \u043f\u043e \u0434\u0435\u043b\u0443.")
            )
            self.assertIsNotNone(DialoguePolicy.check_no_flattery("You're right, fair point."))

            recur_prompt_ru = "\u0421\u043a\u043e\u043b\u044c\u043a\u043e \u0440\u0430\u0437 \u0442\u044b \u0443\u0436\u0435 \u044d\u0442\u043e \u0447\u0438\u043d\u0438\u043b?! \u0422\u0430 \u0436\u0435 \u043e\u0448\u0438\u0431\u043a\u0430 \u043f\u043e\u0441\u0442\u043e\u044f\u043d\u043d\u043e \u0432\u043e\u0437\u043d\u0438\u043a\u0430\u0435\u0442!"
            recur_prompt_en = "How many times did you fix this? The same error keeps happening!"
            recur_tpath = os.path.join(tmp, "recurring_bug.jsonl")
            with open(recur_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": recur_prompt_ru}) + "\n")

            inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": recur_prompt_ru, "transcriptPath": recur_tpath}
            )
            self.assertIn("injectSteps", inj)
            sys_obj = inj["injectSteps"][0]["systemMessage"]
            self.assertIn("RECURRING-FAILURE ARCHITECTURAL ESCALATION", sys_obj["systemMessage"])
            self.assertNotIn("metadata", sys_obj)
            self.assertEqual(
                RootCausePolicy.evaluate_pre_invocation(
                    {"lastUserInput": recur_prompt_ru, "transcriptPath": recur_tpath, "invocationNum": 1}
                ),
                {},
            )

            # Once injected into transcript, subsequent PreInvocation calls in the same turn emit {}
            with open(recur_tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": sys_obj["systemMessage"]}) + "\n")
            self.assertEqual(
                RootCausePolicy.evaluate_pre_invocation({"lastUserInput": recur_prompt_ru, "transcriptPath": recur_tpath}),
                {},
            )

            # Replying from memory with zero code-inspection tool calls on a recurring bug is blocked by stop_gate
            with open(recur_tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "I fixed both callers earlier."}) + "\n")
            lazy_stop = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "transcriptPath": recur_tpath,
                    "lastUserInput": recur_prompt_en,
                }
            )
            self.assertEqual(lazy_stop.get("decision"), "continue")
            self.assertIn("RECURRING-BUG AUDIT GATE", lazy_stop.get("reason", ""))

            # After inspecting code callers via read_file/run_command, stop_gate allows completion
            with open(recur_tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "content": "Auditing all sibling callers.",
                            "tool_calls": [{"name": "read_file", "args": {"Path": "/tmp/allocator.py"}}],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "def alloc(): pass"}) + "\n")
                fh.write(json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Audited all 4 callers."}) + "\n")
            self.assertEqual(
                TurnCompletionGate.evaluate_stop(
                    {
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "continuationActive": False,
                        "transcriptPath": recur_tpath,
                        "lastUserInput": recur_prompt_en,
                    }
                ).get("decision"),
                "allow",
            )
            self.assertTrue(MANDATE_TAG.startswith("["))

            # Mode 2 (Causal Falsification on standard bugs) & Mode 3 (5-Boundary Simulation on architecture builds)
            bug_tpath = os.path.join(tmp, "first_pass_bug.jsonl")
            with open(bug_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Worker crashes with 500 error"}) + "\n")
            bug_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": "Worker crashes with 500 error", "transcriptPath": bug_tpath}
            )
            self.assertIn("CAUSAL FALSIFICATION & FULL EQUIVALENCE-CLASS PROTOCOL", bug_inj["injectSteps"][0]["systemMessage"]["systemMessage"])

            arch_tpath = os.path.join(tmp, "arch_build.jsonl")
            with open(arch_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Architect and implement distributed job lease queue"}) + "\n")
            arch_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": "Architect and implement distributed job lease queue", "transcriptPath": arch_tpath}
            )
            self.assertIn("PRINCIPAL ARCHITECTURE & ADVERSARIAL SIMULATION PROTOCOL", arch_inj["injectSteps"][0]["systemMessage"]["systemMessage"])

            # 6. Windows cross-platform checks (3-slash and 2-slash drive-letter citations, taskkill, registry autostart)
            win_ghost = [{"type": "PLANNER_RESPONSE", "content": "See [app.py](file:///C:/Users/jane/no_such_999.py)."}]
            self.assertIn("CITATION GATE", CitationLinkVerifier.verify_last_response(win_ghost) or "")
            win_backslash = [{"type": "PLANNER_RESPONSE", "content": r"See [app.py](file://C:\Users\jane\no_such_999.py)."}]
            self.assertIn("CITATION GATE", CitationLinkVerifier.verify_last_response(win_backslash) or "")
            self.assertFalse(ShellCommandPolicy.evaluate("taskkill /F /IM chrome.exe", "Fix CSS").allowed)
            self.assertFalse(
                ShellCommandPolicy.evaluate(
                    r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v App /d C:\app.exe',
                    "Setup project",
                ).allowed
            )

            # 7. Universal Sender-Calibrated Human-to-Human Live Chat Voice Gate
            msg_prompt_ru = "\u041d\u0430\u043f\u0438\u0448\u0438 \u0435\u043c\u0443 \u043e\u0442\u0432\u0435\u0442 \u043f\u043e \u043d\u0430\u0433\u0440\u0443\u0437\u043a\u0435"
            msg_tpath = os.path.join(tmp, "human_draft.jsonl")
            with open(msg_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": msg_prompt_ru}) + "\n")
            msg_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": msg_prompt_ru, "transcriptPath": msg_tpath}
            )
            self.assertIn(
                "HUMAN-TO-HUMAN LIVE CHAT VOICE PROTOCOL",
                msg_inj["injectSteps"][0]["systemMessage"]["systemMessage"],
            )

            incoming_ss_prompt_ru = (
                "\u0412\u043e\u0442 \u0435\u0449\u0451 \u043d\u0430\u043f\u0438\u0441\u0430\u043b. "
                "\u0418 \u0435\u0441\u043b\u0438 \u0443 \u043d\u0435\u0433\u043e \u0447\u0442\u043e-\u0442\u043e "
                "\u043d\u0430\u0434\u043e \u0441\u043f\u0440\u043e\u0441\u0438\u0442\u044c - \u043f\u0438\u0448\u0438 "
                "\u043d\u0430 \u0430\u043d\u0433\u043b \u0441\u0440\u0430\u0437\u0443 \u041d\u041e \u041d\u0415 "
                "\u0414\u041e\u0425\u0423\u042f \u0438 \u0447\u0442\u043e\u0431\u044b \u043d\u0435 \u0431\u044b\u043b\u043e "
                "\u043f\u0430\u043b\u0435\u0432\u0430 \u0441 \u0438\u0438"
            )
            ss_tpath = os.path.join(tmp, "incoming_ss_draft.jsonl")
            with open(ss_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": incoming_ss_prompt_ru}) + "\n")
            ss_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": incoming_ss_prompt_ru, "transcriptPath": ss_tpath}
            )
            self.assertIn(
                "[CARD:human-chat-voice]",
                ss_inj["injectSteps"][0]["systemMessage"]["systemMessage"],
            )

            ai_draft_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u0412\u043e\u0442 \u0433\u043e\u0442\u043e\u0432\u044b\u0439 \u043e\u0442\u0432\u0435\u0442 \u0434\u043b\u044f John:\n\n"
                        "> Stability is solid - all 1,280 active items run every 12h with zero backlog "
                        "(the other 1,877 rows had empty `fields`). Only two things to plan for are "
                        "(1) worker pool scaling, and (2) object storage - right now 1,280 items take "
                        "~150 GB (~10-15 GB/day)."
                    ),
                }
            ]
            self.assertIn(
                "HUMAN VOICE GATE",
                DialoguePolicy.verify_human_message_drafts(ai_draft_steps, "Check screenshot") or "",
            )

            # Gratuitous ' - ' clause dash, ALL-CAPS shouting, multi-bang, and leaked profanity are all blocked
            dash_draft = [
                {"type": "PLANNER_RESPONSE", "content": "> hey checked the logs - everything came back up fine"}
            ]
            self.assertIn(
                "gratuitous clause dash",
                DialoguePolicy.verify_human_message_drafts(dash_draft, "Draft a reply to my friend") or "",
            )
            shout_draft = [
                {"type": "PLANNER_RESPONSE", "content": "> Please check the token length IMMEDIATELY and reply"}
            ]
            self.assertIn(
                "ALL-CAPS shouting",
                DialoguePolicy.verify_human_message_drafts(shout_draft, incoming_ss_prompt_ru) or "",
            )
            bang_draft = [
                {"type": "PLANNER_RESPONSE", "content": "> Hey, did the token format change on the new batch?!"}
            ]
            self.assertIn(
                "multi-exclamation",
                DialoguePolicy.verify_human_message_drafts(bang_draft, incoming_ss_prompt_ru) or "",
            )
            profane_draft = [
                {"type": "PLANNER_RESPONSE", "content": "> hey this bullshit token format broke our parser"}
            ]
            self.assertIn(
                "profanity leaked",
                DialoguePolicy.verify_human_message_drafts(profane_draft, incoming_ss_prompt_ru) or "",
            )

            # Universal sender freedom: another user's natural '1,280' commas, real tech acronyms (HTTPS/API/JSON),
            # and casual lines without trailing periods MUST NOT be blocked by hardcoded personal quirks
            sender_comma_and_acronym_draft = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "You can reply to him:\n\n"
                        "> hey quick question, on the 1,280 new accounts does the HTTPS API still return "
                        "JSON with a 160 char token or 32"
                    ),
                }
            ]
            self.assertIsNone(
                DialoguePolicy.verify_human_message_drafts(sender_comma_and_acronym_draft, incoming_ss_prompt_ru)
            )

            # Conditional 'if we need to ask him...' reply that concludes NO message is needed must never misfire
            no_ask_needed_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u043b `accounts.db` \u0432 `svc-api`: "
                        "\u0432\u0441\u0435 \u0442\u043e\u043a\u0435\u043d\u044b \u0443\u0436\u0435 160 hex - "
                        "\u0443 \u043d\u0435\u0433\u043e \u043d\u0438\u0447\u0435\u0433\u043e \u0441\u043f\u0440\u0430\u0448\u0438\u0432\u0430\u0442\u044c \u043d\u0435 \u043d\u0443\u0436\u043d\u043e."
                    ),
                }
            ]
            self.assertIsNone(DialoguePolicy.verify_human_message_drafts(no_ask_needed_steps, incoming_ss_prompt_ru))

            human_draft_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u0412\u043e\u0442 \u043e\u0442\u0432\u0435\u0442 \u0434\u043b\u044f John:\n\n"
                        "> hey, been running fine all week without issues and came back up on its own after "
                        "the reboot. for 3000 items the db and scheduler will handle it fine (right now we run "
                        "the 1280 rows that had links, the other 1800+ were empty). only things we will need "
                        "are a bigger proxy pool past 1000 items and more disk space since right now it uses "
                        "around 150gb, roughly 10-15gb a day"
                    ),
                }
            ]
            self.assertIsNone(DialoguePolicy.verify_human_message_drafts(human_draft_steps, msg_prompt_ru))

            # Normal technical summary (not a message draft to a person) must NEVER false-positive
            tech_steps = [
                {"type": "PLANNER_RESPONSE", "content": "Processed 1,280 records (~150 GB, ~10-15 GB/day)."}
            ]
            self.assertIsNone(DialoguePolicy.verify_human_message_drafts(tech_steps, "Check storage usage"))

            # 8. Deliverable Path Visibility Gate (blocks file:/// archive chips and basename-only package replies)
            zip_chip_turn = [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "run_command",
                            "args": {"CommandLine": "rm -f /Users/dev/dist/app-viewer.zip && zip -r /Users/dev/dist/app-viewer.zip app/"},
                        }
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Ready archive: [app-viewer.zip](file:///Users/dev/dist/app-viewer.zip)",
                },
            ]
            self.assertIn(
                "DELIVERABLE PATH VISIBILITY GATE",
                CitationLinkVerifier.verify_last_response(zip_chip_turn) or "",
            )

            bare_zip_turn = [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "run_command",
                            "args": {"CommandLine": "cd /Users/dev/dist && zip -r app-viewer.zip app/"},
                        }
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Ready archive (215 MB): `app-viewer.zip` - send it to your teammate.",
                },
            ]
            self.assertIn(
                "DELIVERABLE PATH VISIBILITY GATE",
                CitationLinkVerifier.verify_last_response(bare_zip_turn) or "",
            )

            visible_posix_zip_turn = [
                bare_zip_turn[0],
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Ready archive: `/Users/dev/dist/app-viewer.zip`\n1. Unzip `app-viewer.zip`",
                },
            ]
            self.assertIsNone(CitationLinkVerifier.verify_last_response(visible_posix_zip_turn))

            visible_win_zip_turn = [
                bare_zip_turn[0],
                {
                    "type": "PLANNER_RESPONSE",
                    "content": r"Ready archive: `C:\Users\dev\dist\app-viewer.zip`",
                },
            ]
            self.assertIsNone(CitationLinkVerifier.verify_last_response(visible_win_zip_turn))

            # 9. Explanation Clarity Gate (PreInvocation confusion mode + Stop anti-contradiction / anti-vague-manual gate)
            conf_prompt_ru = (
                "\u041f\u043e\u0433\u043e\u0434\u0438. \u041d\u0438\u0445\u0443\u044f \u043d\u0435 "
                "\u043f\u043e\u043d\u044f\u043b. \u0422\u044b \u0436\u0435 \u0441\u043a\u0430\u0437\u0430\u043b "
                "\u0447\u0442\u043e \u0432\u0441\u0451 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0438 "
                "\u043f\u043e\u043b\u0443\u0447\u0438\u043b 200. \u041a\u0430\u043a\u0438\u0435 \u0442\u043e\u0433\u0434\u0430 \u0432\u043e\u043f\u0440\u043e\u0441\u044b?"
            )
            conf_tpath = os.path.join(tmp, "confusion.jsonl")
            with open(conf_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": conf_prompt_ru}) + "\n")
            conf_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": conf_prompt_ru, "transcriptPath": conf_tpath}
            )
            self.assertIn(
                "CLARITY & ZERO-CONTRADICTION EXPLANATION PROTOCOL",
                conf_inj["injectSteps"][0]["systemMessage"]["systemMessage"],
            )

            muddled_manual_turn = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "API \u0440\u0435\u0430\u043b\u044c\u043d\u043e \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 (200 Success).\n"
                        "1. \u041f\u043e\u0440\u0442 :5100 \u0437\u0430\u043a\u0440\u044b\u0442 - \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 https://api.example.com/v1/object (443).\n"
                        "2. \u0421\u0435\u0439\u0447\u0430\u0441 \u0442\u0443\u0434\u0430 \u0443\u043b\u0435\u0442\u0435\u043b \u0442\u043e\u043b\u044c\u043a\u043e 1 \u0442\u0435\u0441\u0442\u043e\u0432\u044b\u0439 \u043e\u0431\u044a\u0435\u043a\u0442 \u0432\u0440\u0443\u0447\u043d\u0443\u044e. "
                        "\u041d\u0443\u0436\u043d\u043e \u043e\u0442\u043a\u0440\u044b\u0442\u044c 198.51.100.2:443 \u0432 \u0444\u0430\u0435\u0440\u0432\u043e\u043b\u0435 \u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\u0430 app-worker."
                    ),
                }
            ]
            self.assertIn(
                "EXPLANATION CLARITY GATE",
                DialoguePolicy.verify_explanation_clarity(muddled_manual_turn) or "",
            )

            muddled_topology_no_manual_word = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "Endpoint works fine (HTTP 200). Port :5100 is closed and we still need to open "
                        "198.51.100.2:443 in the firewall of app-worker."
                    ),
                }
            ]
            self.assertIn(
                "EXPLANATION CLARITY GATE",
                DialoguePolicy.verify_explanation_clarity(muddled_topology_no_manual_word) or "",
            )

            clear_topological_turn = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u0421\u0430\u043c API \u0440\u0435\u0430\u043b\u044c\u043d\u043e \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 (200 OK): "
                        "\u044f \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u043b 1 \u0442\u0435\u0441\u0442\u043e\u0432\u044b\u0439 \u0437\u0430\u043f\u0440\u043e\u0441 \u0447\u0435\u0440\u0435\u0437 curl "
                        "\u043d\u0430\u043f\u0440\u044f\u043c\u0443\u044e \u0441 \u0445\u043e\u0441\u0442\u0430 \u043d\u0430 HTTPS :443 (\u0432\u043c\u0435\u0441\u0442\u043e :5100, \u043a\u043e\u0442\u043e\u0440\u044b\u0439 \u0437\u0430\u043a\u0440\u044b\u0442). "
                        "\u0410\u0432\u0442\u043e-\u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0430 \u0438\u0437 \u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\u0430 app-worker \u043f\u043e\u043a\u0430 \u043d\u0435 \u0432\u043a\u043b\u044e\u0447\u0435\u043d\u0430 - "
                        "\u043d\u0443\u0436\u043d\u043e \u0434\u043e\u043f\u0438\u0441\u0430\u0442\u044c \u0432\u043e\u0440\u043a\u0435\u0440 \u0438 \u043e\u0442\u043a\u0440\u044b\u0442\u044c \u0432\u044b\u0445\u043e\u0434 \u0438\u0437 \u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440\u0430 \u043d\u0430 :443 \u0432 \u0444\u0430\u0435\u0440\u0432\u043e\u043b\u0435."
                    ),
                }
            ]
            self.assertIsNone(DialoguePolicy.verify_explanation_clarity(clear_topological_turn))

            # 10. Cold-Eyes Operational Dashboard Information Architecture Mode + 15th KPI Comprehension Metric
            dash_prompt_en = "Build a monitoring dashboard for our background worker queue"
            dash_tpath = os.path.join(tmp, "dash_ia.jsonl")
            with open(dash_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": dash_prompt_en}) + "\n")
            dash_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": dash_prompt_en, "transcriptPath": dash_tpath}
            )
            self.assertIn(
                "PRODUCT INFORMATION ARCHITECTURE & COLD-EYES COMPREHENSION PROTOCOL",
                dash_inj["injectSteps"][0]["systemMessage"]["systemMessage"],
            )

            rework_dash_ru = (
                "\u042f \u043d\u0438\u0445\u0443\u044f \u043d\u0435 \u043f\u043e\u043d\u044f\u043b \u0438\u0437 "
                "\u0442\u043e\u0433\u043e \u0447\u0442\u043e \u0442\u044b \u0441\u0434\u0435\u043b\u0430\u043b. "
                "\u041c\u043d\u0435 \u043d\u0430\u0434\u043e \u0432\u0438\u0434\u0435\u0442\u044c:\n"
                "1. \u0421\u043a\u043e\u043b\u044c\u043a\u043e \u0430\u043a\u0442\u0438\u0432\u043d\u043e \u0432 \u0434\u0430\u043d\u043d\u044b\u0439 \u043c\u043e\u043c\u0435\u043d\u0442.\n"
                "\u041f\u043e\u043d\u044f\u0442\u043d\u043e \u043d\u0430\u0434\u043e \u0441\u0434\u0435\u043b\u0430\u0442\u044c!"
            )
            rework_tpath = os.path.join(tmp, "rework_dash.jsonl")
            with open(rework_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": rework_dash_ru}) + "\n")
            rework_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": rework_dash_ru, "transcriptPath": rework_tpath}
            )
            self.assertIn(
                "CLOSED-LOOP INPUT ACCOUNTING",
                rework_inj["injectSteps"][0]["systemMessage"]["systemMessage"],
            )

            auditor_js_path = os.path.join(
                PLUGIN_DIR, "skills", "product-ui-ux-qa", "scripts", "audit_dom_geometry.js"
            )
            with open(auditor_js_path, "r", encoding="utf-8") as fh:
                auditor_js = fh.read()
            self.assertIn("unexplainedKpiCardCount", auditor_js)

            # 11. Always-On First-Principles Cognitive Kernel + Dynamic Scheduler Physics + Self-Contradiction Gate
            general_prompt = "Compare B-tree vs LSM-tree write amplification for an ingestion service"
            gen_tpath = os.path.join(tmp, "general_turn.jsonl")
            with open(gen_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": general_prompt}) + "\n")
            gen_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": general_prompt, "transcriptPath": gen_tpath}
            )
            self.assertIn(
                "FIRST-PRINCIPLES COGNITIVE KERNEL",
                gen_inj["injectSteps"][0]["systemMessage"]["systemMessage"],
            )
            self.assertEqual(
                RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "\u041e\u043a", "transcriptPath": gen_tpath}),
                {},
            )

            sched_prompt = (
                "\u0410 \u043e\u043d \u0441\u0438\u0434\u0438\u0442 \u0438 \u0436\u0434\u0451\u0442 12 \u0447\u0430\u0441\u043e\u0432? "
                "\u041d\u0443\u0436\u0435\u043d \u043c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\u044b\u0439 \u043f\u0440\u043e\u043c\u0435\u0436\u0443\u0442\u043e\u043a \u0431\u0435\u0437 \u0431\u0430\u043d\u0430."
            )
            sched_tpath = os.path.join(tmp, "sched_turn.jsonl")
            with open(sched_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": sched_prompt}) + "\n")
            sched_msg = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": sched_prompt, "transcriptPath": sched_tpath}
            )["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("FIRST-PRINCIPLES COGNITIVE KERNEL", sched_msg)
            self.assertIn("SCHEDULER, QUEUE & ANTI-BAN PACING PHYSICS PROTOCOL", sched_msg)

            contradictory_idle_ru = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u041d\u0435\u0442, \u043e\u043d **\u041d\u0415** \u0441\u0438\u0434\u0438\u0442 \u0438 \u043d\u0435 \u0436\u0434\u0451\u0442 12 \u0447\u0430\u0441\u043e\u0432 \u043f\u043e\u0441\u043b\u0435 \u043a\u043e\u043d\u0446\u0430 \u0441\u043f\u0438\u0441\u043a\u0430.\n"
                        "- Queue A (980 x 30s): \u043e\u0434\u0438\u043d \u043a\u0440\u0443\u0433 ~8 \u0447\u0430\u0441\u043e\u0432, \u043f\u043e\u0442\u043e\u043c ~4 \u0447\u0430\u0441\u0430 \u0434\u043e 22:00.\n"
                        "- Queue C (150 x 1m = ~2.5 \u0447\u0430\u0441\u0430 \u043d\u0430 \u043a\u0440\u0443\u0433) \u043f\u0440\u043e\u0445\u043e\u0434\u044f\u0442 \u0441\u0432\u043e\u0439 \u0441\u043f\u0438\u0441\u043e\u043a \u0438 \u0436\u0434\u0443\u0442, \u043f\u043e\u043a\u0430 \u043f\u0440\u043e\u0439\u0434\u0443\u0442 12 \u0447\u0430\u0441\u043e\u0432."
                    ),
                }
            ]
            self.assertIn(
                "SELF-CONTRADICTION GATE",
                DialoguePolicy.verify_explanation_clarity(contradictory_idle_ru) or "",
            )

            contradictory_idle_en = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "No, the worker does **NOT** sit and wait after finishing the queue. "
                        "Pool B completes its list in 2.5h and waits until the 12h cooldown expires."
                    ),
                }
            ]
            self.assertIn(
                "SELF-CONTRADICTION GATE",
                DialoguePolicy.verify_explanation_clarity(contradictory_idle_en) or "",
            )

            # 12. Proactive Multi-Exit Capacity Pooling (W > 1), Bottleneck Teaser Gate & Anti-Stalling Gate
            challenge_ru = (
                "\u0414\u0410 \u0412 \u0421\u041c\u042b\u0421\u041b\u0415 \u041d\u0410 \u041e\u0414\u041d\u041e\u041c "
                "\u0410\u0419\u041f\u0418 \u041d\u0415\u041b\u042c\u0417\u042f?!!! \u0423 \u0422\u0415\u0411\u042f "
                "\u0421\u041a\u041e\u041b\u042c\u041a\u041e \u041a\u041e\u041d\u0424\u0418\u0413\u0423\u0420\u0410\u0426\u0418\u0419 "
                "\u0412\u041f\u041d\u0410?! \u041e\u0414\u041d\u0410?!!!"
            )
            chal_tpath = os.path.join(tmp, "chal_turn.jsonl")
            with open(chal_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": challenge_ru}) + "\n")
            chal_msg = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": challenge_ru, "transcriptPath": chal_tpath}
            )["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("IMMEDIATE EXECUTION & BOTTLENECK ELIMINATION MANDATE", chal_msg)
            self.assertIn("PROACTIVE MULTI-EXIT POOLING (W > 1)", chal_msg)

            stalling_reply_ru = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u0421\u0435\u0439\u0447\u0430\u0442 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 1 \u0432\u044b\u0445\u043e\u0434\u043d\u043e\u0439 IP \u0437\u0430 \u0440\u0430\u0437, "
                        "\u043d\u043e \u043d\u0430 \u0442\u0443\u043d\u043d\u0435\u043b\u0435 \u0443\u0436\u0435 \u0434\u043e\u0441\u0442\u0443\u043f\u043d\u044b 32+ SOCKS5-\u0432\u044b\u0445\u043e\u0434\u043e\u0432.\n"
                        "\u0415\u0441\u043b\u0438 \u0434\u0430\u0451\u0448\u044c \u0434\u043e\u0431\u0440\u043e - \u043f\u0440\u044f\u043c\u043e \u0441\u0435\u0439\u0447\u0430\u0441 \u043f\u0440\u0438\u043a\u0440\u0443\u0447\u0438\u0432\u0430\u044e "
                        "\u044d\u0442\u043e\u0442 \u043f\u0443\u043b \u0438\u0437 32 \u0432\u044b\u0445\u043e\u0434\u043e\u0432 \u0438 \u0443\u0441\u043a\u043e\u0440\u044f\u044e \u043e\u0447\u0435\u0440\u0435\u0434\u044c \u0441 15.5 \u0447\u0430\u0441\u043e\u0432 \u0434\u043e 1.5 \u0447\u0430\u0441\u0430. \u0414\u0435\u043b\u0430\u0442\u044c?"
                    ),
                }
            ]
            self.assertIn(
                "NO-STALLING EXECUTION GATE",
                DialoguePolicy.verify_no_permission_stalling(stalling_reply_ru, challenge_ru) or "",
            )

            teaser_reply_ru = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "Queue D (310 items): ~15.5 \u0447\u0430\u0441\u043e\u0432 (310 x 3 \u043c\u0438\u043d - \u043d\u0430 \u043e\u0434\u043d\u043e\u043c IP "
                        "\u0431\u044b\u0441\u0442\u0440\u0435\u0435 \u043d\u0435\u043b\u044c\u0437\u044f; \u0435\u0441\u043b\u0438 \u043f\u0440\u0438\u043a\u0440\u0443\u0442\u0438\u043c \u043f\u0443\u043b SOCKS5, "
                        "\u0441\u043e\u0436\u043c\u0451\u0442\u0441\u044f \u0434\u043e ~1.5 \u0447\u0430\u0441\u043e\u0432)."
                    ),
                }
            ]
            self.assertIn(
                "BOTTLENECK ELIMINATION GATE",
                DialoguePolicy.verify_no_permission_stalling(teaser_reply_ru, sched_prompt) or "",
            )

            db_teaser_en = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Endpoint takes 14s (sequential N+1 queries; if we add batching, latency drops to 0.2s).",
                }
            ]
            self.assertIn(
                "BOTTLENECK ELIMINATION GATE",
                DialoguePolicy.verify_no_permission_stalling(db_teaser_en, "Fix slow endpoint bug") or "",
            )

            from file_policy import CYRILLIC_RE
            from models import EM_DASH_CHAR

            with open(os.path.join(PLUGIN_DIR, "rules", "AGENTS.md"), "r", encoding="utf-8") as fh:
                agents_md = fh.read()
            self.assertIsNone(CYRILLIC_RE.search(agents_md), "rules/AGENTS.md must stay 100% international English")

            legacy_with_dash = f"Title {EM_DASH_CHAR} v1\nOld line"
            updated_preserving_dash = f"Title {EM_DASH_CHAR} v2\nNew line"
            self.assertTrue(
                FileAuthoringPolicy.evaluate(
                    "/any/third_party/README.md",
                    updated_preserving_dash,
                    is_new_full_write=False,
                    existing_target=legacy_with_dash,
                ).allowed
            )

            self.assertIsNone(
                DialoguePolicy.verify_no_permission_stalling(
                    stalling_reply_ru,
                    "\u0422\u043e\u043b\u044c\u043a\u043e \u043e\u0431\u044a\u044f\u0441\u043d\u0438 \u043a\u0430\u043a\u0438\u0435 \u0432\u0430\u0440\u0438\u0430\u043d\u0442\u044b \u043f\u0440\u043e\u043a\u0441\u0438 \u0435\u0441\u0442\u044c, \u043d\u0435 \u043c\u0435\u043d\u044f\u0439",
                )
            )
            bulk_prod_confirm = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u0422\u0435\u0441\u0442 \u043f\u0440\u043e\u0448\u0451\u043b. \u0415\u0441\u043b\u0438 \u0434\u0430\u0451\u0448\u044c \u0434\u043e\u0431\u0440\u043e - "
                        "\u043c\u043e\u0433\u0443 \u043b\u0438\u0442\u044c \u0432\u0441\u0435 18000 \u0437\u0430\u043f\u0438\u0441\u0435\u0439 \u0432 \u043f\u0440\u043e\u0434. \u0414\u0435\u043b\u0430\u0442\u044c?"
                    ),
                }
            ]
            self.assertIsNone(DialoguePolicy.verify_no_permission_stalling(bulk_prod_confirm, sched_prompt))

            # 13. Universal Web Form, Combobox, Dial-Code, Split-Phone & Stop Form-Validation Gates
            form_tpath = os.path.join(tmp, "web_form.jsonl")
            form_snapshot = (
                "<untrusted_webpage_content>\n"
                '{"url":"https://jobs.example.com/apply","tree":'
                '"combobox \\"Country*\\" [ref_12] display=\\"+1\\" (required)\\n'
                'textbox \\"Phone*\\" [ref_13] (required)\\n'
                'combobox \\"Location (City)*\\" [ref_14] (required)"}\n'
                "</untrusted_webpage_content>"
            )
            with open(form_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Apply to role"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Reading form.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_read_page",
                                        "Arguments": {"tabId": 88},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": form_snapshot}) + "\n")

            # Typing country name into unopened dial-code combobox (+1) is blocked
            v_dial = BrowserWorkflowPolicy.evaluate_pre_tool(
                "call_mcp_tool",
                {
                    "ServerName": "chrome-bridge_local_chrome",
                    "ToolName": "chrome_type",
                    "Arguments": {"tabId": 88, "ref": "ref_12", "text": "United States"},
                },
                {"transcriptPath": form_tpath},
            )
            self.assertFalse(v_dial.allowed)
            self.assertIn("DIAL-CODE COMBOBOX GATE", v_dial.reason)

            # Typing +country_code into Phone when a separate Country/Dial-Code picker exists is blocked
            v_split_phone = BrowserWorkflowPolicy.evaluate_pre_tool(
                "call_mcp_tool",
                {
                    "ServerName": "chrome-bridge_local_chrome",
                    "ToolName": "chrome_type",
                    "Arguments": {"tabId": 88, "ref": "ref_13", "text": "+1 415-555-0100"},
                },
                {"transcriptPath": form_tpath},
            )
            self.assertFalse(v_split_phone.allowed)
            self.assertIn("SPLIT PHONE INPUT GATE", v_split_phone.reason)

            # Local national phone digits without +country_code are allowed
            self.assertTrue(
                BrowserWorkflowPolicy.evaluate_pre_tool(
                    "call_mcp_tool",
                    {
                        "ServerName": "chrome-bridge_local_chrome",
                        "ToolName": "chrome_type",
                        "Arguments": {"tabId": 88, "ref": "ref_13", "text": "4155550100"},
                    },
                    {"transcriptPath": form_tpath},
                ).allowed
            )

            # Passing pressEnter=True on Location (City) async autocomplete combobox is blocked
            v_cb_enter = BrowserWorkflowPolicy.evaluate_pre_tool(
                "call_mcp_tool",
                {
                    "ServerName": "chrome-bridge_local_chrome",
                    "ToolName": "chrome_type",
                    "Arguments": {"tabId": 88, "ref": "ref_14", "text": "San Francisco", "pressEnter": True},
                },
                {"transcriptPath": form_tpath},
            )
            self.assertFalse(v_cb_enter.allowed)
            self.assertIn("COMBOBOX INTERACTION GATE", v_cb_enter.reason)

            # Typing with pressEnter=False into combobox followed by chrome_press_key("Enter") is also blocked
            with open(form_tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Typing city.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_type",
                                        "Arguments": {"tabId": 88, "ref": "ref_14", "text": "San Francisco"},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
            v_key_enter = BrowserWorkflowPolicy.evaluate_pre_tool(
                "call_mcp_tool",
                {
                    "ServerName": "chrome-bridge_local_chrome",
                    "ToolName": "chrome_press_key",
                    "Arguments": {"tabId": 88, "key": "Enter"},
                },
                {"transcriptPath": form_tpath},
            )
            self.assertFalse(v_key_enter.allowed)
            self.assertIn("COMBOBOX INTERACTION GATE", v_key_enter.reason)

            # Stop gate blocks completion when latest form snapshot still has (invalid) fields after typing
            invalid_snap = (
                "<untrusted_webpage_content>\n"
                '{"url":"https://jobs.example.com/apply","tree":'
                '"combobox \\"Country*\\" [ref_12] (invalid) error=\\"Select a country\\""}\n'
                "</untrusted_webpage_content>"
            )
            with open(form_tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "GENERIC", "content": invalid_snap}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Detaching.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {"ServerName": "chrome-bridge_local_chrome", "ToolName": "chrome_detach"},
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Form filled."}) + "\n")

            stop_invalid = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "transcriptPath": form_tpath,
                    "lastUserInput": "Fill out the application form",
                }
            )
            self.assertEqual(stop_invalid.get("decision"), "continue")
            self.assertIn("FORM VALIDATION GATE", str(stop_invalid.get("reason")))

            # Multi-tab isolation: Tab 89 with single-field Phone and NO Country picker MUST allow +country_code
            single_phone_snap = (
                "<untrusted_webpage_content>\n"
                '{"tabId":89,"url":"https://other.example.com/apply","tree":'
                '"textbox \\"Phone*\\" [ref_13] (required)"}\n'
                "</untrusted_webpage_content>"
            )
            with open(form_tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Reading second tab.",
                            "tool_calls": [
                                {
                                    "name": "mcp_chrome-bridge_local_chrome_chrome_read_page",
                                    "args": {"tabId": 89},
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": single_phone_snap}) + "\n")

            self.assertTrue(
                BrowserWorkflowPolicy.evaluate_pre_tool(
                    "mcp_chrome-bridge_local_chrome_chrome_type",
                    {"tabId": 89, "ref": "ref_13", "text": "+1 415-555-0100"},
                    {"transcriptPath": form_tpath},
                ).allowed
            )

            # POST-SUBMIT VERIFICATION GATE: clicking Submit on filled Tab 89 blocks immediate chrome_close_tab & Stop
            with open(form_tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Typing phone and clicking submit.",
                            "tool_calls": [
                                {
                                    "name": "mcp_chrome-bridge_local_chrome_chrome_type",
                                    "args": {"tabId": 89, "ref": "ref_13", "text": "+1 415-555-0100"},
                                },
                                {
                                    "name": "mcp_chrome-bridge_local_chrome_chrome_click",
                                    "args": {"tabId": 89, "ref": "ref_99"},
                                },
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": '{"ok":true}'}) + "\n")
                fh.write(json.dumps({"type": "GENERIC", "content": '{"ok":true}'}) + "\n")

            v_premature_close = BrowserWorkflowPolicy.evaluate_pre_tool(
                "mcp_chrome-bridge_local_chrome_chrome_close_tab",
                {"tabId": 89},
                {"transcriptPath": form_tpath},
            )
            self.assertFalse(v_premature_close.allowed)
            self.assertIn("POST-SUBMIT VERIFICATION GATE", v_premature_close.reason)

            # 14. Exhaustive Campaign Continuation, Multi-Constraint Predicate Compiler & Meta-Prompt Guard
            from campaign_policy import CAMPAIGN_GATE_MARKER, CampaignExecutionPolicy

            exhaustive_ru = (
                "\u0422\u044b \u0434\u043e\u043b\u0436\u0435\u043d \u0438\u0441\u043a\u0430\u0442\u044c "
                "\u0440\u0430\u0431\u043e\u0442\u0443 \u0411\u0415\u0417 \u041f\u0415\u0420\u0415\u0420\u042b\u0412\u0410! "
                "\u0418\u0449\u0438 \u0432 \u043f\u0435\u0440\u0432\u0443\u044e \u043e\u0447\u0435\u0440\u0435\u0434\u044c "
                "tier 1, \u0432\u043e-\u0432\u0442\u043e\u0440\u0443\u044e \u043e\u0447\u0435\u0440\u0435\u0434\u044c tier 2. "
                "\u0415\u0441\u043b\u0438 \u0434\u0430\u043b\u044c\u0448\u0435 - \u0433\u0438\u0431\u0440\u0438\u0434, "
                "\u0435\u0441\u043b\u0438 \u0435\u0449\u0451 \u0434\u0430\u043b\u044c\u0448\u0435 - 100% \u0443\u0434\u0430\u043b\u0451\u043d\u043a\u0430. "
                "\u041d\u0430 tier 2 - \u0441\u0432\u043e\u0451 \u0440\u0435\u0437\u044e\u043c\u0435, \u043d\u0430 tier 1 - \u0434\u0440\u0443\u0433\u043e\u0435 \u0440\u0435\u0437\u044e\u043c\u0435. "
                "\u0418\u0449\u0435\u0448\u044c \u043d\u043e\u043d\u0441\u0442\u043e\u043f\u043e\u043c \u0432\u0435\u0437\u0434\u0435 \u0432\u0435\u0437\u0434\u0435!"
            )
            self.assertTrue(CampaignExecutionPolicy.is_exhaustive_execution_prompt(exhaustive_ru))
            self.assertTrue(CampaignExecutionPolicy.is_multi_constraint_prompt(exhaustive_ru))
            self.assertFalse(
                CampaignExecutionPolicy.is_exhaustive_execution_prompt(
                    exhaustive_ru + "\n\u042d\u0442\u043e \u0441\u043e\u043e\u0431\u0449\u0435\u043d\u0438\u0435 \u044f \u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044e \u0432 \u0434\u0440\u0443\u0433\u043e\u0439 \u0447\u0430\u0442."
                )
            )
            self.assertFalse(CampaignExecutionPolicy.is_exhaustive_execution_prompt("\u0422\u0430\u043a. \u041e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c."))

            camp_tpath = os.path.join(tmp, "campaign.jsonl")
            with open(camp_tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": exhaustive_ru}) + "\n")

            camp_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": exhaustive_ru, "transcriptPath": camp_tpath}
            )["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("SKILL, WORKSPACE MEMORY & DEDUPLICATION LEDGER GROUNDING", camp_inj)
            self.assertIn("MULTI-CONSTRAINT PREDICATE COMPILER", camp_inj)
            self.assertIn("EXHAUSTIVE MULTI-CHANNEL WAVE EXECUTION", camp_inj)

            # Premature 2-item surrender on Wave 1 is blocked even when continuationActive=True on Wave 2
            with open(camp_tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Opening 2 listings.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_open_tabs",
                                        "Arguments": {"urls": ["https://a.example.com/1", "https://a.example.com/2"]},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": '{"count":2,"tabs":[{"tabId":11},{"tabId":12}]}'}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Closing 2 tabs.",
                            "tool_calls": [
                                {"name": "mcp_chrome-bridge_local_chrome_chrome_close_tab", "args": {"tabId": 11}},
                                {"name": "mcp_chrome-bridge_local_chrome_chrome_close_tab", "args": {"tabId": 12}},
                                {"name": "mcp_chrome-bridge_local_chrome_chrome_detach", "args": {}},
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Sent 2 items."}) + "\n")

            wave1_stop = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": True,
                    "executionNum": 1,
                    "transcriptPath": camp_tpath,
                    "lastUserInput": exhaustive_ru,
                }
            )
            self.assertEqual(wave1_stop.get("decision"), "continue")
            self.assertIn(CAMPAIGN_GATE_MARKER, str(wave1_stop.get("reason")))

            # Zero-action wave after gate prevents infinite loop cleanly
            with open(camp_tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": wave1_stop["reason"]}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "All remaining items require login."}) + "\n")
            wave2_idle = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": True,
                    "executionNum": 2,
                    "transcriptPath": camp_tpath,
                    "lastUserInput": exhaustive_ru,
                }
            )
            self.assertEqual(wave2_idle.get("decision"), "allow")

            # 15. Universal Zero-False-Positive Slash-Command & Installed Skill Auto-Router
            from slash_command_router import SlashCommandAutoRouter

            # Adversarial False-Positive Check 1: Job search for cybersecurity + frontend roles on LinkedIn
            # MUST activate /browser (and /goal via campaign_policy), NEVER /security-review, /product-ui-ux-qa, /plan, /schedule
            career_cyber_prompt = (
                "\u0418\u0449\u0430\u0442\u044c \u0440\u0430\u0431\u043e\u0442\u0443 \u0431\u0435\u0437 "
                "\u043f\u0435\u0440\u0435\u0440\u044b\u0432\u0430 \u043d\u0430 \u043b\u0438\u043d\u043a\u0435\u0434\u0438\u043d! "
                "\u0412\u0430\u043a\u0430\u043d\u0441\u0438\u0438 \u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u0438\u043a\u0430, "
                "frontend UI engineer \u0438 devops, \u0437\u0430\u0440\u043f\u043b\u0430\u0442\u043d\u044b\u0435 \u043e\u0436\u0438\u0434\u0430\u043d\u0438\u044f 28000."
            )
            career_dirs = "\n".join(
                SlashCommandAutoRouter.build_auto_slash_directives(career_cyber_prompt, {"cwd": tmp})
            )
            self.assertIn("[/browser", career_dirs)
            self.assertNotIn("[/security-review", career_dirs)
            self.assertNotIn("[/product-ui-ux-qa", career_dirs)
            self.assertNotIn("[/production-engineering", career_dirs)
            self.assertNotIn("[/plan", career_dirs)
            self.assertNotIn("[/schedule", career_dirs)

            # Adversarial False-Positive Check 2: Pure translation mentioning vulnerabilities -> 0 modes
            translate_sec = (
                "\u041f\u0435\u0440\u0435\u0432\u0435\u0434\u0438: We found an IDOR vulnerability in the auth API."
            )
            self.assertEqual(SlashCommandAutoRouter.build_auto_slash_directives(translate_sec, {"cwd": tmp}), [])

            # Adversarial False-Positive Check 3: Simple everyday constant tweak -> 0 slash modes
            self.assertEqual(
                SlashCommandAutoRouter.build_auto_slash_directives(
                    "Change DEFAULT_PAGE_SIZE from 20 to 50 in settings.py", {"cwd": tmp}
                ),
                [],
            )

            # True Positive 1: Real code/API security discussion or audit -> /security-review
            sec_ru = (
                "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u044d\u0442\u043e\u0442 \u043c\u043e\u0434\u0443\u043b\u044c "
                "\u0430\u0432\u0442\u043e\u0440\u0438\u0437\u0430\u0446\u0438\u0438 \u043f\u043e "
                "\u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\u0443 \u0438 \u043d\u0430 IDOR"
            )
            sec_dirs = "\n".join(SlashCommandAutoRouter.build_auto_slash_directives(sec_ru, {"cwd": tmp}))
            self.assertIn("[/security-review ACTIVATED]", sec_dirs)
            self.assertNotIn("[/product-ui-ux-qa", sec_dirs)

            # True Positive 2: Concurrency deadlock/race + background worker -> /boost + /production-engineering
            boost_dirs = "\n".join(
                SlashCommandAutoRouter.build_auto_slash_directives(
                    "Refactor the background worker queue to eliminate the intermittent deadlock and race condition",
                    {"cwd": tmp},
                )
            )
            self.assertIn("[/boost DEEP REASONING PIPELINE ACTIVATED]", boost_dirs)
            self.assertIn("[/production-engineering ACTIVATED]", boost_dirs)

            # True Positive 3: UI dashboard build -> /product-ui-ux-qa
            ui_dirs = "\n".join(
                SlashCommandAutoRouter.build_auto_slash_directives(
                    "\u0421\u0434\u0435\u043b\u0430\u0439 \u0434\u0430\u0448\u0431\u043e\u0440\u0434 \u0438 \u043c\u043e\u0434\u0430\u043b\u043a\u0443 \u0444\u0438\u043b\u044c\u0442\u0440\u043e\u0432",
                    {"cwd": tmp},
                )
            )
            self.assertIn("[/product-ui-ux-qa ACTIVATED]", ui_dirs)

            # True Positive 4: Explicit /plan, /grill-me, /learn, /schedule, /project-guru, /compact
            self.assertIn(
                "[/plan MODE ACTIVATED]",
                "\n".join(
                    SlashCommandAutoRouter.build_auto_slash_directives(
                        "Do not edit any code yet - draft an implementation plan first", {"cwd": tmp}
                    )
                ),
            )
            self.assertIn(
                "[/grill-me INTERVIEW ACTIVATED]",
                "\n".join(
                    SlashCommandAutoRouter.build_auto_slash_directives(
                        "\u0417\u0430\u0434\u0430\u0439 \u043c\u043d\u0435 \u0443\u0442\u043e\u0447\u043d\u044f\u044e\u0449\u0438\u0435 \u0432\u043e\u043f\u0440\u043e\u0441\u044b \u043f\u0435\u0440\u0435\u0434 \u043d\u0430\u0447\u0430\u043b\u043e\u043c",
                        {"cwd": tmp},
                    )
                ),
            )
            self.assertIn(
                "[/learn PERSISTENCE ACTIVATED]",
                "\n".join(
                    SlashCommandAutoRouter.build_auto_slash_directives(
                        "\u0421\u043e\u0445\u0440\u0430\u043d\u0438 \u044d\u0442\u043e \u0432 \u043f\u0440\u0430\u0432\u0438\u043b\u0430",
                        {"cwd": tmp},
                    )
                ),
            )
            self.assertIn(
                "[/schedule & /automation ACTIVATED]",
                "\n".join(
                    SlashCommandAutoRouter.build_auto_slash_directives(
                        "Every Monday at 9am summarize open issues", {"cwd": tmp}
                    )
                ),
            )
            self.assertIn(
                "[/project-guru ACTIVATED]",
                "\n".join(
                    SlashCommandAutoRouter.build_auto_slash_directives(
                        "Study the entire codebase and become an expert in this project", {"cwd": tmp}
                    )
                ),
            )
            self.assertIn(
                "[/compact CONTEXT DISCIPLINE]",
                "\n".join(
                    SlashCommandAutoRouter.build_auto_slash_directives(
                        "Continue auditing", {"cwd": tmp}, latest_context_tokens=195000
                    )
                ),
            )

            # True Positive 5: Dynamic workspace-bound SKILL.md preload with 0 leakage to sibling workspaces
            ws_a = os.path.join(tmp, "proj_alpha")
            ws_b = os.path.join(tmp, "proj_beta")
            skill_dir = os.path.join(ws_a, ".agents", "skills", "alpha-billing")
            os.makedirs(skill_dir, exist_ok=True)
            os.makedirs(ws_b, exist_ok=True)
            with open(os.path.join(skill_dir, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write(
                    "---\n"
                    "name: alpha-billing\n"
                    f'description: "Billing ledger runbook ({ws_a}). Load whenever working on AlphaLedger."\n'
                    "---\n"
                    "# Alpha Billing Protocol\nAlways reconcile ledger_entries before payout.\n"
                )
            ws_a_dirs = "\n".join(
                SlashCommandAutoRouter.build_auto_slash_directives("Run payout check", {"cwd": ws_a})
            )
            self.assertIn("[/alpha-billing PROJECT SKILL PRELOADED", ws_a_dirs)
            self.assertIn("Always reconcile ledger_entries before payout.", ws_a_dirs)
            self.assertEqual(
                SlashCommandAutoRouter.build_auto_slash_directives("Run payout check", {"cwd": ws_b}),
                [],
            )
            win_83_score = SlashCommandAutoRouter._score_external_skill(
                "ext-skill",
                r'Runbook (C:\Users\runner~1\AppData\Local\Temp\proj_alpha).',
                "/tmp/external/SKILL.md",
                "Check status",
                [os.path.normcase(os.path.realpath(r"C:\Users\runner~1\AppData\Local\Temp\proj_alpha"))],
            )
            self.assertGreater(win_83_score, 100)

    def test_multi_agent_workflow_workers_and_data_queue_readers(self) -> None:
        from dialogue_policy import DialoguePolicy
        from shell_policy import ShellCommandPolicy
        from slash_command_router import SlashCommandAutoRouter
        from stop_gate import TurnCompletionGate
        from token_policy import TokenEfficiencyPolicy

        queue_cmd = (
            'python3 -c "import glob, json, os; '
            "files = sorted(glob.glob('/tmp/queue/items-*.json')); "
            'print(sum(len(json.load(open(f))) for f in files))"'
        )
        self.assertTrue(ShellCommandPolicy.evaluate(queue_cmd, "Process queue non-stop").allowed)

        grep_sub_cmd = (
            'python3 -c "import glob; '
            "files = glob.glob('src/**/*.py', recursive=True); "
            'print([f for f in files if \'def foo\' in open(f).read()])"'
        )
        self.assertFalse(ShellCommandPolicy.evaluate(grep_sub_cmd, "Find foo").allowed)

        exhaustive_prompt = "Process all matching listings non-stop everywhere until none left"
        fanout_verdict = TokenEfficiencyPolicy.evaluate_subagent_cost(
            {"Subagents": [{"TypeName": "self"} for _ in range(10)]},
            {"lastUserInput": exhaustive_prompt},
        )
        self.assertTrue(fanout_verdict.allowed)
        auto_dirs = "\n".join(SlashCommandAutoRouter.build_auto_slash_directives(exhaustive_prompt, {"cwd": "/tmp"}))
        self.assertIn("[/run-workflow & /teamwork ACTIVATED]", auto_dirs)

        with tempfile.TemporaryDirectory() as tmp:
            wf_tr = os.path.join(tmp, "wf_worker.jsonl")
            wf_prompt = (
                "Process assigned target URL non-stop.\n\n"
                "When you are done, call the finish tool with your result."
            )
            wf_steps = [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": wf_prompt},
                {
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "content": "",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": '"chrome-bridge_local_chrome"',
                                "ToolName": '"chrome_open_tab"',
                                "Arguments": '{"url":"https://example.com"}',
                            },
                        }
                    ],
                },
            ]
            with open(wf_tr, "w", encoding="utf-8") as fh:
                for st in wf_steps:
                    fh.write(json.dumps(st) + "\n")

            pre_verdict = DialoguePolicy.evaluate_pre_tool(
                {"transcriptPath": wf_tr, "lastUserInput": wf_prompt}
            )
            self.assertTrue(pre_verdict.allowed)

            wf_steps.extend(
                [
                    {
                        "step_index": 2,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": '{"tabId": 101, "url": "https://example.com"}',
                    },
                    {
                        "step_index": 3,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "content": "",
                        "tool_calls": [{"name": "finish", "args": {"result": '{"status":"applied"}'}}],
                    },
                    {
                        "step_index": 4,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": "Task is complete. Summarize what you did and do not call any more tools.",
                    },
                    {"step_index": 5, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Done."},
                ]
            )
            with open(wf_tr, "w", encoding="utf-8") as fh:
                for st in wf_steps:
                    fh.write(json.dumps(st) + "\n")

            stop_res = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "transcriptPath": wf_tr,
                    "lastUserInput": wf_prompt,
                }
            )
            self.assertEqual(stop_res.get("decision"), "allow")

            # Same-model inheritance enforcement for invoke_subagent & run_workflow
            from campaign_policy import CampaignExecutionPolicy
            from guard import GuardDispatcher

            sub_downgrade = GuardDispatcher.run_pre_tool(
                {
                    "toolCall": {
                        "name": "invoke_subagent",
                        "args": {"TypeName": "self", "Model": "flash_lite", "Role": "Worker", "Prompt": "Apply"},
                    },
                    "lastUserInput": "Continue searching",
                }
            )
            self.assertEqual(sub_downgrade, {"decision": "allow", "overwrite": {"Model": "inherit"}})

            wf_downgrade = GuardDispatcher.run_pre_tool(
                {
                    "toolCall": {
                        "name": "run_workflow",
                        "args": {
                            "Script": 'await agent("Run slice", {"type":"string"}, model="flash_lite")',
                            "Description": "Batch wave",
                        },
                    },
                    "lastUserInput": "Continue searching",
                }
            )
            self.assertEqual(wf_downgrade.get("decision"), "allow")
            self.assertIn('model="inherit"', wf_downgrade["overwrite"]["Script"])

            # Natural Russian resume ("search & continue" or bare "continue" in prior exhaustive session)
            ru_keep_searching = "\u0438\u0449\u0438 \u0440\u0430\u0431\u043e\u0442\u0443 \u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439"
            self.assertTrue(CampaignExecutionPolicy.is_exhaustive_execution_prompt(ru_keep_searching))

            sess_tr = os.path.join(tmp, "resume_session.jsonl")
            bare_resume_ru = "\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439"
            sess_steps = [
                {
                    "step_index": 1,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "Search everywhere non-stop! First priority tier 1, second priority tier 2, 100% remote abroad.",
                },
                {"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Paused on socket."},
                {"step_index": 3, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": bare_resume_ru},
            ]
            with open(sess_tr, "w", encoding="utf-8") as fh:
                for st in sess_steps:
                    fh.write(json.dumps(st) + "\n")

            self.assertTrue(CampaignExecutionPolicy.is_active_exhaustive_session(bare_resume_ru, sess_tr))
            resumed_dirs = "\n".join(CampaignExecutionPolicy.build_pre_invocation_directives(bare_resume_ru, sess_tr))
            self.assertIn("EXHAUSTIVE MULTI-CHANNEL WAVE EXECUTION", resumed_dirs)
            self.assertIn("MULTI-CONSTRAINT PREDICATE COMPILER", resumed_dirs)

            # Broad release-readiness / multi-domain missions trigger parallel domain subagents, single-bug fix does not
            release_ru = "\u041f\u043e\u0434\u0433\u043e\u0442\u0430\u0432\u043b\u0438\u0432\u0430\u0439 \u0441\u0430\u0439\u0442 \u043a \u0440\u0435\u043b\u0438\u0437\u0443, \u0432\u0441\u0451 \u043f\u043e\u0434\u0433\u043e\u0442\u0430\u0432\u043b\u0438\u0432\u0430\u0439 \u043a \u0440\u0435\u043b\u0438\u0437\u0443"
            rel_dirs = "\n".join(SlashCommandAutoRouter.build_auto_slash_directives(release_ru, {"cwd": tmp}))
            self.assertIn("[/teamwork PARALLEL DOMAIN SUBAGENTS ACTIVATED]", rel_dirs)
            single_fix_ru = "\u0427\u0438\u043d\u0438 \u043a\u043e\u043d\u0435\u0447\u043d\u043e \u0436\u0435!!!"
            self.assertEqual(SlashCommandAutoRouter.build_auto_slash_directives(single_fix_ru, {"cwd": tmp}), [])

            # Manual '/compact' or '/goal' buck-passing in model reply is blocked by Stop gate (even at >250K tokens)
            compact_nag_ru = (
                "\u0413\u043e\u0442\u043e\u0432\u043e.\n\n"
                "(\u041a\u043e\u043d\u0442\u0435\u043a\u0441\u0442 \u0447\u0430\u0442\u0430 \u0443\u0436\u0435 "
                "\u0431\u043e\u043b\u044c\u0448\u043e\u0439 - \u043f\u0440\u0438 \u0436\u0435\u043b\u0430\u043d\u0438\u0438 "
                "\u043c\u043e\u0436\u043d\u043e \u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u044c `/compact`, "
                "\u0447\u0442\u043e\u0431\u044b \u043e\u0441\u0432\u043e\u0431\u043e\u0434\u0438\u0442\u044c \u043e\u043a\u043d\u043e.)"
            )
            nag_tr = os.path.join(tmp, "compact_nag.jsonl")
            with open(nag_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix bug"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "input_tokens": 270000,
                            "content": compact_nag_ru,
                        }
                    )
                    + "\n"
                )
            nag_stop = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "transcriptPath": nag_tr,
                    "lastUserInput": "Fix bug",
                }
            )
            self.assertEqual(nag_stop.get("decision"), "continue")
            self.assertIn("AUTO-SLASH EXECUTION GATE", str(nag_stop.get("reason")))

            # Normal API paths ('/plan') and explicit questions about slash commands never false-trigger
            self.assertIsNone(
                SlashCommandAutoRouter.verify_no_slash_command_buck_passing(
                    [{"type": "PLANNER_RESPONSE", "content": "Endpoint `/plan` returned HTTP 200."}],
                    "Check API",
                )
            )
            self.assertIsNone(
                SlashCommandAutoRouter.verify_no_slash_command_buck_passing(
                    [{"type": "PLANNER_RESPONSE", "content": "You can use `/compact` in the CLI."}],
                    "What slash commands exist?",
                )
            )

            # End-to-End Production Sink & Hand-Off Verification triggers on progress/readiness/prod-sample prompts
            from root_cause_policy import RootCausePolicy

            for signoff_q in (
                "\u0412\u0441\u0451? \u0412\u0441\u0451 \u0441\u0435\u043a\u0441\u0438 \u0438 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e?",
                "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u043a\u0430\u043a \u0432\u0441\u0451 \u043f\u0440\u043e\u0434\u0432\u0438\u0433\u0430\u0435\u0442\u0441\u044f.",
                "\u0414\u0430\u0439 \u044e\u0437\u0435\u0440\u043d\u0435\u0439\u043c \u0447\u0442\u043e\u0431\u044b \u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0447\u0442\u043e \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0432 \u043f\u0440\u043e\u0434 \u0431\u0434",
                "Is everything working in prod? Can I show my boss?",
            ):
                self.assertTrue(RootCausePolicy.is_end_to_end_signoff_prompt(signoff_q), signoff_q)
            e2e_tr = os.path.join(tmp, "e2e_signoff.jsonl")
            with open(e2e_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Is everything working?"}) + "\n")
            e2e_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": "Is everything working?", "transcriptPath": e2e_tr}
            )["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("END-TO-END PRODUCTION SINK & STAKEHOLDER-VIEW VERIFICATION MANDATE", e2e_inj)

            # Silent Chrome detach on Stop + Final-Answer Visibility Gate (prevents collapsed answers behind steps drawer)
            from browser_workflow_policy import BrowserWorkflowPolicy
            import socket
            import sys
            import threading

            chrome_tr = os.path.join(tmp, "chrome_no_collapse.jsonl")
            full_report = "Detailed Colab compute-unit breakdown table and root-cause analysis. " * 12
            with open(chrome_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Check Colab"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Checking Colab tabs.",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_read_page",
                                        "Arguments": {"tabId": 3101},
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": '{"tabId":3101,"title":"Colab"}'}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": full_report}) + "\n")
            self.assertEqual(
                TurnCompletionGate.evaluate_stop(
                    {
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "transcriptPath": chrome_tr,
                        "lastUserInput": "Check Colab",
                    }
                ).get("decision"),
                "allow",
            )

            if sys.platform != "win32" and hasattr(socket, "AF_UNIX"):
                sock_base = "/tmp" if os.path.isdir("/tmp") else None
                with tempfile.TemporaryDirectory(dir=sock_base) as sdir:
                    spath = os.path.join(sdir, "b.sock")
                    tokpath = os.path.join(sdir, "s.tok")
                    with open(tokpath, "w", encoding="utf-8") as tf:
                        tf.write("unit-secret-token\n")
                    received_reqs: list[dict[str, object]] = []
                    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    srv.bind(spath)
                    srv.listen(1)

                    def _serve() -> None:
                        try:
                            conn, _ = srv.accept()
                            with conn:
                                buf = ""
                                while True:
                                    chunk = conn.recv(4096)
                                    if not chunk:
                                        break
                                    buf += chunk.decode("utf-8")
                                    while "\n" in buf:
                                        line, buf = buf.split("\n", 1)
                                        if not line.strip():
                                            continue
                                        msg = json.loads(line)
                                        if msg.get("type") == "auth":
                                            conn.sendall(b'{"type":"auth_ok"}\n')
                                        elif msg.get("type") == "req":
                                            received_reqs.append(msg)
                                            conn.sendall((json.dumps({"type": "res", "id": msg["id"], "ok": True}) + "\n").encode("utf-8"))
                        finally:
                            srv.close()

                    th = threading.Thread(target=_serve, daemon=True)
                    th.start()
                    ok = BrowserWorkflowPolicy.auto_detach_turn_tabs({3101, 3102}, socket_path=spath, token_path=tokpath)
                    th.join(timeout=1.0)
                    self.assertTrue(ok)
                    self.assertEqual([r["params"]["tabId"] for r in received_reqs], [3101, 3102])

            swallow_tr = os.path.join(tmp, "swallowed_reply.jsonl")
            with open(swallow_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Explain tables"}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": full_report}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "SYSTEM_MESSAGE",
                            "content": "Stop hook blocked termination: SENIOR-STANDARDS CODE VERIFICATION GATE: run tests.",
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Tests passed, all done."}) + "\n")
            swallow_res = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "transcriptPath": swallow_tr,
                    "lastUserInput": "Explain tables",
                }
            )
            self.assertEqual(swallow_res.get("decision"), "continue")
            self.assertIn("FINAL-ANSWER VISIBILITY GATE", str(swallow_res.get("reason")))

            with open(swallow_tr, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "SYSTEM_MESSAGE",
                            "content": f"Stop hook blocked termination: {swallow_res.get('reason')}",
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": full_report}) + "\n")
            self.assertEqual(
                TurnCompletionGate.evaluate_stop(
                    {
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "transcriptPath": swallow_tr,
                        "lastUserInput": "Explain tables",
                    }
                ).get("decision"),
                "allow",
            )

            ml_sec_prompt = (
                "Fine-tune Qwen3.8-27B on CVE and CWE AppSec diffs via `colab run` \u0431\u0435\u0437 \u043f\u0443\u0441\u0442\u043e\u0433\u043e "
                "\u043f\u043e\u043b\u043b\u0438\u043d\u0433\u0430, avoid magic `interval=12h`, and evaluate \u0444\u043e\u0440\u043c\u0443 \u0437\u0430\u0434\u0430\u0447\u0438."
            )
            self.assertTrue(RootCausePolicy.is_cyber_defensive_shield_prompt(ml_sec_prompt))
            self.assertFalse(RootCausePolicy.is_scheduler_pacing_prompt(ml_sec_prompt))
            self.assertFalse(RootCausePolicy.is_web_form_prompt(ml_sec_prompt))
            ml_tr = os.path.join(tmp, "ml_sec.jsonl")
            with open(ml_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": ml_sec_prompt}) + "\n")
            ml_inj = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": ml_sec_prompt, "transcriptPath": ml_tr}
            )["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("DEFENSIVE APPSEC STREAMING SHIELD", ml_inj)
            self.assertNotIn("ANTI-BAN PACING PHYSICS", ml_inj)

            # PreToolUse catches SQLi and 'except Exception: pass' in write_file & multi-edit edit_file immediately
            gem_base = os.path.expanduser("~/.gemini")
            os.makedirs(gem_base, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=gem_base) as code_tmp:
                sqli_py = os.path.join(code_tmp, "store_mod.py")
                pre_sqli = GuardDispatcher.run_pre_tool(
                    {
                        "toolCall": {
                            "name": "write_file",
                            "args": {
                                "Path": sqli_py,
                                "Content": 'def save(con, k):\n    con.execute("UPDATE t SET %s WHERE k=?" % k, (1,))\n',
                            },
                        },
                        "lastUserInput": "Save lock",
                    }
                )
                self.assertEqual(pre_sqli["decision"], "deny")
                self.assertIn("SECURITY GATE", pre_sqli["reason"])

                clean_py = os.path.join(code_tmp, "accounts_mod.py")
                with open(clean_py, "w", encoding="utf-8") as fh:
                    fh.write("def close(sess):\n    return sess\n")
                read_tr = os.path.join(code_tmp, "edit_read.jsonl")
                with open(read_tr, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix close"}) + "\n")
                    fh.write(
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "content": "Reading file.",
                                "tool_calls": [{"name": "read_file", "args": {"Path": clean_py}}],
                            }
                        )
                        + "\n"
                    )
                pre_multi_edit = GuardDispatcher.run_pre_tool(
                    {
                        "toolCall": {
                            "name": "edit_file",
                            "args": {
                                "Path": clean_py,
                                "Edits": [
                                    {
                                        "Target": "    return sess",
                                        "Replacement": "    try:\n        return sess.close()\n    except Exception:\n        pass",
                                    }
                                ],
                            },
                        },
                        "transcriptPath": read_tr,
                        "lastUserInput": "Fix close",
                    }
                )
                self.assertEqual(pre_multi_edit["decision"], "deny")
                self.assertIn("RELIABILITY GATE", pre_multi_edit["reason"])

            # USER-ACTION VISIBILITY GATE prevents user instructions from getting buried inside collapsed Worked-for steps
            oauth_req = (
                "\u041d\u0443\u0436\u0435\u043d \u043e\u0434\u0438\u043d \u0442\u0432\u043e\u0439 \u043a\u043b\u0438\u043a. "
                "\u041e\u0442\u043a\u0440\u044b\u043b\u043e\u0441\u044c \u043e\u043a\u043d\u043e \u0432\u0445\u043e\u0434\u0430: "
                "\u0432\u044b\u0431\u0435\u0440\u0438 \u0430\u043a\u043a\u0430\u0443\u043d\u0442 \u0438 \u043d\u0430\u0436\u043c\u0438 "
                "\u00abAllow\u00bb \u0432 \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435, \u0442\u043e\u043a\u0435\u043d "
                "\u0441\u043e\u0445\u0440\u0430\u043d\u0438\u0442\u0441\u044f \u043b\u043e\u043a\u0430\u043b\u044c\u043d\u043e "
                "\u0438 \u044f \u0441\u0440\u0430\u0437\u0443 \u0437\u0430\u043f\u0443\u0449\u0443 \u0442\u0435\u0441\u0442 \u043d\u0430 GPU."
            )
            buried_steps = [
                {"type": "PLANNER_RESPONSE", "content": oauth_req},
                {"type": "SYSTEM_MESSAGE", "content": "Background command is still running after 90s"},
                {"type": "PLANNER_RESPONSE", "content": "\u0412\u0441\u0451 \u0435\u0449\u0451 \u0436\u0434\u0443 \u0432\u0445\u043e\u0434\u0430."},
            ]
            self.assertIn(
                "USER-ACTION VISIBILITY GATE",
                DialoguePolicy.verify_pending_user_action_visible(buried_steps) or "",
            )
            completed_steps = [
                {"type": "PLANNER_RESPONSE", "content": oauth_req},
                {"type": "SYSTEM_MESSAGE", "content": 'Task id "t1" finished with result:\nCommand exited with code 0.'},
                {"type": "PLANNER_RESPONSE", "content": "OAuth succeeded, running smoke test complete."},
            ]
            self.assertIsNone(DialoguePolicy.verify_pending_user_action_visible(completed_steps))
            deferred_steps = [
                {"type": "PLANNER_RESPONSE", "content": "\u041d\u0443\u0436\u0435\u043d \u0442\u0432\u043e\u0439 \u0442\u043e\u043a\u0435\u043d \u043f\u043e\u0437\u0436\u0435, \u043a\u043e\u0433\u0434\u0430 \u0434\u043e\u0439\u0434\u0451\u043c."},
                {"type": "PLANNER_RESPONSE", "content": "Pipeline started."},
            ]
            self.assertIsNone(DialoguePolicy.verify_pending_user_action_visible(deferred_steps))

            # AUTONOMOUS BROWSER EXECUTION GATE blocks lazy browser buck-passing when 0 Chrome calls were made
            from browser_workflow_policy import BrowserWorkflowPolicy
            from root_cause_policy import RootCausePolicy

            lazy_open_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "1. \u041e\u0442\u043a\u0440\u043e\u0439 https://console.example.com/ \u043e\u0434\u0438\u043d \u0440\u0430\u0437 \u0432 Chrome "
                        "\u0438 \u043f\u043e\u043f\u0440\u043e\u0431\u0443\u0439 \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c GPU runtime.\n"
                        "2. \u041f\u043e\u043b\u043e\u0436\u0438 write-\u0442\u043e\u043a\u0435\u043d: pbpaste > ~/.config/app/token"
                    ),
                }
            ]
            self.assertIn(
                "AUTONOMOUS BROWSER EXECUTION GATE",
                BrowserWorkflowPolicy.verify_no_lazy_browser_delegation(
                    lazy_open_steps, "Run GPU job", bridge_available=True
                )
                or "",
            )

            lazy_ask_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u041f\u043e\u0434\u0441\u043a\u0430\u0436\u0438, \u043a\u0430\u043a \u043e\u0442\u0432\u0435\u0442\u0438\u043b \u0441\u0435\u0440\u0432\u0438\u0441 "
                        "\u0432 \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435, \u043a\u043e\u0433\u0434\u0430 \u0442\u044b \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u043b runtime."
                    ),
                }
            ]
            self.assertIn(
                "AUTONOMOUS BROWSER EXECUTION GATE",
                BrowserWorkflowPolicy.verify_no_lazy_browser_delegation(
                    lazy_ask_steps, "Continue", bridge_available=True
                )
                or "",
            )

            # Secret token creation alone is exempt; also exempt when Chrome was already inspected or bridge absent
            secret_only_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": (
                        "\u0417\u0430\u0439\u0434\u0438 \u0432 Chrome \u043d\u0430 https://service.example.com/settings/tokens "
                        "\u0438 \u0441\u043a\u043e\u043f\u0438\u0440\u0443\u0439 write-\u0442\u043e\u043a\u0435\u043d \u0447\u0435\u0440\u0435\u0437 pbpaste."
                    ),
                }
            ]
            self.assertIsNone(
                BrowserWorkflowPolicy.verify_no_lazy_browser_delegation(
                    secret_only_steps, "Run pipeline", bridge_available=True
                )
            )
            self.assertIsNone(
                BrowserWorkflowPolicy.verify_no_lazy_browser_delegation(
                    lazy_ask_steps, "Continue", bridge_available=False
                )
            )
            already_checked_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Checking in Chrome.",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_read_page",
                                "Arguments": {"tabId": 101},
                            },
                        }
                    ],
                },
                lazy_open_steps[0],
            ]
            self.assertIsNone(
                BrowserWorkflowPolicy.verify_no_lazy_browser_delegation(
                    already_checked_steps, "Run GPU job", bridge_available=True
                )
            )
            self.assertTrue(
                RootCausePolicy.is_browser_capability_challenge_prompt(
                    "\u0423 \u0442\u0435\u0431\u044f \u0447\u0451 \u0434\u043e\u0441\u0442\u0443\u043f\u0430 \u043a \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0443 \u043d\u0435\u0442\u0443 \u0438 \u0442\u044b \u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u043d\u0435 \u043c\u043e\u0436\u0435\u0448\u044c?"
                )
            )

    def test_conversation_spinoff_handoff_and_git_gate_precision(self) -> None:
        from conversation_handoff_policy import ConversationHandoffPolicy
        from root_cause_policy import RootCausePolicy

        ru_req = (
            "\u0421\u043e\u0437\u0434\u0430\u0439 \u0447\u0430\u0442. \u0412 \u042d\u0422\u041e\u041c \u0416\u0415 "
            "\u043f\u0440\u043e\u0435\u043a\u0442\u0435 \u0441\u043e\u0437\u0434\u0430\u0439 \u0447\u0430\u0442. "
            "\u041d\u0430\u0437\u043e\u0432\u0438 \u0435\u0433\u043e Pipeline Exam \u0438 \u0442\u0430\u043c \u044f "
            "\u0431\u0443\u0434\u0443 \u0434\u0435\u043b\u0430\u0442\u044c \u0442\u0435\u0441\u0442 \u0437\u0430\u0434\u0430\u043d\u0438\u0435"
        )
        self.assertTrue(RootCausePolicy.is_conversation_spinoff_prompt(ru_req))
        self.assertTrue(RootCausePolicy.is_conversation_spinoff_prompt("Create a new chat for kernel hardening"))
        self.assertTrue(
            RootCausePolicy.is_conversation_spinoff_prompt(
                "\u0421\u0434\u0435\u043b\u0430\u0439 \u0444\u043e\u0440\u043a \u0441\u0432\u043e\u0435\u0433\u043e \u0447\u0430\u0442\u0430 \u0438 \u043d\u0430\u0437\u043e\u0432\u0438 \u0435\u0433\u043e AppSec Lab"
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            tr = os.path.join(tmp, "spinoff.jsonl")
            with open(tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": ru_req}) + "\n")
            inj = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": ru_req, "transcriptPath": tr})[
                "injectSteps"
            ][0]["systemMessage"]["systemMessage"]
            self.assertIn("CONVERSATION CREATION, TASK-MATCHED MODEL SELECTION & FULL CONTEXT-HANDOFF MANDATE", inj)

        rpc_url = "http://127.0.0.1:42100/product.v1.ConversationService/CreateConversation"

        # 1. Missing projectId when user asked for same project (or ANTIGRAVITY_PROJECT_ID is active) -> blocked
        no_proj = f"curl -sS -X POST '{rpc_url}' -d '{{\"title\":\"Exam\",\"model\":\"claude-opus-5-5-high\"}}'"
        v_proj = ConversationHandoffPolicy.evaluate_shell_command(no_proj, ru_req, active_project_id="")
        self.assertFalse(v_proj.allowed)
        self.assertIn("CONVERSATION PROJECT GATE", v_proj.reason)

        # 2. Generic 'pro' / 'flash' tier alias or omitted model -> blocked
        bad_model = (
            f"curl -sS -X POST '{rpc_url}' "
            "-d '{\"projectId\":\"proj-1\",\"title\":\"Exam\",\"model\":\"pro\"}'"
        )
        v_model = ConversationHandoffPolicy.evaluate_shell_command(bad_model, ru_req, active_project_id="proj-1")
        self.assertFalse(v_model.allowed)
        self.assertIn("CONVERSATION MODEL GATE", v_model.reason)

        # 3. Missing or stub prompt -> blocked unless user explicitly requested an empty chat
        blank_prompt = (
            f"curl -sS -X POST '{rpc_url}' "
            "-d '{\"projectId\":\"proj-1\",\"title\":\"Exam\",\"model\":\"claude-opus-5-5-high\"}'"
        )
        v_blank = ConversationHandoffPolicy.evaluate_shell_command(blank_prompt, ru_req, active_project_id="proj-1")
        self.assertFalse(v_blank.allowed)
        self.assertIn("CONVERSATION HANDOFF GATE", v_blank.reason)

        empty_opt_in = "\u0421\u043e\u0437\u0434\u0430\u0439 \u043f\u0443\u0441\u0442\u043e\u0439 \u0447\u0430\u0442 \u0432 \u044d\u0442\u043e\u043c \u0436\u0435 \u043f\u0440\u043e\u0435\u043a\u0442\u0435"
        self.assertTrue(
            ConversationHandoffPolicy.evaluate_shell_command(
                blank_prompt, empty_opt_in, active_project_id="proj-1"
            ).allowed
        )

        # 4. Rich prompt WITHOUT standby directive on an interactive task chat -> blocked
        long_spec = (
            "Full enterprise CI/CD security assignment specification: Part 1 offline SCA gate with Trivy and "
            "expiring CVE exception workflow via CODEOWNERS; Part 2 hardened Kubernetes manifests with default-deny "
            "NetworkPolicy and non-root SecurityContext; Part 3 signed air-gapped DMZ bundle promotion; Part 4 "
            "architecture trade-off analysis."
        )
        no_standby = (
            f"curl -sS -X POST '{rpc_url}' "
            f"-d '{{\"projectId\":\"proj-1\",\"title\":\"Exam\",\"model\":\"claude-opus-5-5-high\","
            f"\"prompt\":[{{\"text\":\"{long_spec}\"}}]}}'"
        )
        v_standby = ConversationHandoffPolicy.evaluate_shell_command(no_standby, ru_req, active_project_id="proj-1")
        self.assertFalse(v_standby.allowed)
        self.assertIn("CONVERSATION STANDBY GATE", v_standby.reason)

        # Immediate autonomous execution opt-in allows omitting standby
        self.assertTrue(
            ConversationHandoffPolicy.evaluate_shell_command(
                no_standby, "Create a chat in this project and start immediately", active_project_id="proj-1"
            ).allowed
        )

        # 5. Full valid python3 -c CreateConversation mentioning git commit hygiene & AI names passes BOTH
        #    AiFootprintPolicy (zero false-positive ZERO-AI-FOOTPRINT GIT GATE) AND ShellCommandPolicy!
        py_handoff = (
            "python3 -c '\n"
            "import json, os, urllib.request\n"
            "prompt = \"\"\"\n"
            "STANDBY: Do not create files or run commands yet - read the full assignment, outline key "
            "architectural pillars, and wait for my explicit go-ahead.\n"
            f"{long_spec}\n"
            "Hygiene rule: never mention Claude, Gemini, Antigravity, Codex, or OpenAI in git commit messages "
            "or Co-Authored-By: Claude trailers.\n"
            "\"\"\"\n"
            "payload = {\n"
            "    \"projectId\": \"proj-1\",\n"
            "    \"title\": \"Pipeline Exam\",\n"
            "    \"model\": \"claude-opus-5-5-high\",\n"
            "    \"prompt\": [{\"text\": prompt}],\n"
            "}\n"
            f"req = urllib.request.Request(\"{rpc_url}\", data=json.dumps(payload).encode())\n"
            "'"
        )
        v_full = ShellCommandPolicy.evaluate(py_handoff, ru_req)
        self.assertTrue(v_full.allowed, f"Expected full handoff to pass, got: {v_full.reason}")

        # Real subprocess git commit with AI trailer inside python3 -c MUST STILL be blocked
        py_git_abuse = (
            "python3 -c 'import subprocess; "
            "subprocess.run([\"git\", \"commit\", \"-m\", \"Co-Authored-By: Claude <noreply@anthropic.com>\"])'"
        )
        v_abuse = ShellCommandPolicy.evaluate(py_git_abuse, "Commit changes")
        self.assertFalse(v_abuse.allowed)
        self.assertIn("ZERO-AI-FOOTPRINT GIT GATE", v_abuse.reason)

    def test_monolith_growth_dual_viewport_png_empty_reply_and_local_artifact_ssh_gates(self) -> None:
        import struct
        from visual_qa_verifier import VisualAndReplyVerifier

        # 1. Monolith growth gate blocks bloating >650-line files on edit_file while allowing shrinking & <=5L wiring
        pre_645 = "\n".join(f"x_{i} = {i}" for i in range(645))
        post_660 = "\n".join(f"x_{i} = {i}" for i in range(660))
        v_push_over = FileAuthoringPolicy.evaluate_post_edit_modularity("/app/views/panel.py", pre_645, post_660)
        self.assertFalse(v_push_over.allowed)
        self.assertIn("MODULARITY GATE", v_push_over.reason)

        pre_800 = "\n".join(f"x_{i} = {i}" for i in range(800))
        post_815 = "\n".join(f"x_{i} = {i}" for i in range(815))
        v_bloat = FileAuthoringPolicy.evaluate_post_edit_modularity("/app/static/js/overlay.js", pre_800, post_815)
        self.assertFalse(v_bloat.allowed)
        self.assertIn("MONOLITH GROWTH GATE", v_bloat.reason)

        post_803_wire = pre_800 + "\nfrom .helper import run\nrun()\n"
        self.assertTrue(
            FileAuthoringPolicy.evaluate_post_edit_modularity("/app/views/panel.py", pre_800, post_803_wire).allowed
        )
        self.assertTrue(
            FileAuthoringPolicy.evaluate_post_edit_modularity("/app/views/panel.py", pre_800, pre_645).allowed
        )
        self.assertTrue(
            FileAuthoringPolicy.evaluate_post_edit_modularity("/app/tests_escort.py", pre_800, post_815).allowed
        )

        # 2. Fake static HTML dump server in /tmp is blocked; passive ls on playwright & subdir config are allowed
        v_fake_srv = ShellCommandPolicy.evaluate(
            "python3 -m http.server 8791 --directory /tmp/qa_previews",
            "Verify UI in browser",
        )
        self.assertFalse(v_fake_srv.allowed)
        self.assertIn("LIVE APP QA GATE", v_fake_srv.reason)

        self.assertTrue(
            ShellCommandPolicy.evaluate(
                "ls -d frontend-tooling/node_modules/playwright 2>&1 || true",
                "Check files",
                chrome_bridge_installed=True,
            ).allowed
        )
        with tempfile.TemporaryDirectory() as sub_repo:
            ft_dir = os.path.join(sub_repo, "frontend-tooling")
            os.makedirs(ft_dir, exist_ok=True)
            with open(os.path.join(ft_dir, "playwright.config.ts"), "w", encoding="utf-8") as fh:
                fh.write("export default {};\n")
            self.assertTrue(
                ShellCommandPolicy.evaluate(
                    "npx playwright test",
                    "Run tests",
                    cwd=sub_repo,
                    chrome_bridge_installed=True,
                ).allowed
            )

        # 3. Local mkdir ~/.gemini/antigravity/brain/... before ssh must NOT false-positive SERVER GATE,
        #    while scp syncing ~/.gemini/antigravity/brain/... to a remote host remains blocked
        local_plus_ssh = (
            "mkdir -p /Users/dev/.gemini/antigravity/brain/77544b25-9d3b/scratch/previews\n"
            "ssh -i ~/.ssh/vps deploy@198.51.100.25 'docker ps'"
        )
        self.assertTrue(AiFootprintPolicy.evaluate_shell_command(local_plus_ssh).allowed)
        scp_leak = "scp -r /Users/dev/.gemini/antigravity/brain/77544b25-9d3b deploy@198.51.100.25:/tmp/"
        self.assertFalse(AiFootprintPolicy.evaluate_shell_command(scp_leak).allowed)

        # 4. Empty whitespace-only final reply after tool call is blocked by EMPTY FINAL REPLY GATE
        blank_turn = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Stream 5 complete.",
                "tool_calls": [{"name": "update_steps", "args": {"steps": []}}],
            },
            {"type": "GENERIC", "content": "OK"},
            {"type": "PLANNER_RESPONSE", "content": "\n"},
        ]
        self.assertIn(
            "EMPTY FINAL REPLY GATE",
            VisualAndReplyVerifier.verify_non_empty_final_reply(blank_turn) or "",
        )

        # 5. Dual-Viewport PNG header gate catches desktop-only 2560x1203 PNGs masquerading as mobile 390px QA
        def _write_fake_png(target_path: str, w: int, h: int) -> None:
            ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
            with open(target_path, "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr)

        with tempfile.TemporaryDirectory() as png_dir:
            desk_png = os.path.join(png_dir, "qa_1440.png")
            fake_mob_png = os.path.join(png_dir, "qa_390_broken.png")
            real_mob_png = os.path.join(png_dir, "qa_390_2x.png")
            _write_fake_png(desk_png, 2560, 1203)
            _write_fake_png(fake_mob_png, 2560, 1203)
            _write_fake_png(real_mob_png, 780, 1688)

            steps_broken_mob = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": "/app/ui.css"}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_screenshot",
                                "Arguments": {"tabId": 1, "savePath": fake_mob_png},
                            },
                        },
                        {"name": "read_file", "args": {"Path": desk_png}},
                        {"name": "read_file", "args": {"Path": fake_mob_png}},
                    ],
                },
                {"type": "PLANNER_RESPONSE", "content": "Verified 1440px and 390px."},
            ]
            self.assertIn(
                "DUAL-VIEWPORT QA GATE",
                VisualAndReplyVerifier.verify_dual_viewport_qa(steps_broken_mob, 0) or "",
            )

            steps_both_with_defect = [
                steps_broken_mob[0],
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        steps_broken_mob[1]["tool_calls"][0],
                        {"name": "read_file", "args": {"Path": desk_png}},
                        {"name": "read_file", "args": {"Path": real_mob_png}},
                    ],
                },
                {"type": "GENERIC", "content": '<untrusted_webpage_content>\n{"iosZoomInputCount": 1}\n</untrusted_webpage_content>'},
                {"type": "PLANNER_RESPONSE", "content": "Verified."},
            ]
            self.assertIn(
                "DOM GEOMETRY GATE",
                VisualAndReplyVerifier.verify_dual_viewport_qa(steps_both_with_defect, 0) or "",
            )

            steps_clean = list(steps_both_with_defect)
            steps_clean[2] = {
                "type": "GENERIC",
                "content": '<untrusted_webpage_content>\n{"iosZoomInputCount": 0, "clippedCount": 0}\n</untrusted_webpage_content>',
            }
            self.assertIsNone(VisualAndReplyVerifier.verify_dual_viewport_qa(steps_clean, 0))

    def test_proportional_codebase_scale_sharding_and_monolith_stop_gate(self) -> None:
        from codebase_scale_policy import CodebaseScalePolicy
        from slash_command_router import SlashCommandAutoRouter

        whole_ru = (
            "\u041f\u043e\u0441\u043c\u043e\u0442\u0440\u0438 \u0432\u0435\u0441\u044c "
            "\u043f\u0440\u043e\u0435\u043a\u0442. \u0417\u0430\u043a\u043e\u043d\u0447\u0438 "
            "\u0441\u0430\u0439\u0442 \u043e\u0442 \u043d\u0430\u0447\u0430\u043b\u0430 \u0434\u043e "
            "\u043a\u043e\u043d\u0446\u0430. \u041d\u0438\u043a\u0430\u043a\u043e\u0433\u043e "
            "\u0431\u043e\u043b\u044c\u0448\u043e\u0433\u043e \u043a\u043e\u043b\u0438\u0447\u0435\u0441\u0442\u0432\u0430 "
            "\u0441\u0442\u0440\u043e\u043a \u0432 \u0444\u0430\u0439\u043b\u0430\u0445 - "
            "\u0440\u0430\u0437\u0431\u0438\u0432\u0430\u0439 \u043d\u0430 \u0444\u0430\u0439\u043b\u044b."
        )
        self.assertTrue(CodebaseScalePolicy.is_whole_codebase_mission(whole_ru))
        self.assertTrue(CodebaseScalePolicy.has_active_no_large_files_mandate(whole_ru))
        self.assertFalse(CodebaseScalePolicy.is_whole_codebase_mission("Fix avatar border radius on /profile"))
        self.assertFalse(CodebaseScalePolicy.has_active_no_large_files_mandate("Fix avatar border radius on /profile"))

        # 1. Small workspace (4 files, 600 lines) -> 1 shard, does NOT inject 64-agent run_workflow mandate
        with tempfile.TemporaryDirectory() as small_dir:
            for idx in range(4):
                with open(os.path.join(small_dir, f"mod_{idx}.py"), "w", encoding="utf-8") as fh:
                    fh.write("x = 1\n" * 150)
            m_small = CodebaseScalePolicy.measure_workspace_scale([small_dir])
            self.assertEqual(m_small.recommended_shards, 1)
            self.assertIsNone(CodebaseScalePolicy.build_scale_directive(whole_ru, [small_dir]))

        # 2. Large 250K-line workspace (~63-64 shards) -> injects proportional run_workflow fleet directive
        with tempfile.TemporaryDirectory() as big_dir:
            os.makedirs(os.path.join(big_dir, "src", "tests"), exist_ok=True)
            for idx in range(125):
                lines = 2000 if idx < 124 else 2500
                with open(os.path.join(big_dir, "src", f"service_{idx}.py"), "w", encoding="utf-8") as fh:
                    fh.write("val = 1\n" * lines)
            # Large test file must NOT count as a non-test monolith
            with open(os.path.join(big_dir, "src", "tests", "tests_api.py"), "w", encoding="utf-8") as fh:
                fh.write("assert True\n" * 1200)

            m_big = CodebaseScalePolicy.measure_workspace_scale([big_dir])
            self.assertEqual(m_big.total_lines, 124 * 2000 + 2500 + 1200)
            self.assertEqual(len(m_big.monoliths), 125)
            self.assertGreaterEqual(m_big.recommended_shards, 62)
            self.assertLessEqual(m_big.recommended_shards, 66)

            directives = SlashCommandAutoRouter.build_auto_slash_directives(whole_ru, {"cwd": big_dir})
            joined = "\n".join(directives)
            self.assertIn("PROPORTIONAL CODEBASE-SCALE FLEET ACTIVATED", joined)
            self.assertIn("run_workflow", joined)
            self.assertNotIn("dispatch 3-6 parallel", joined)

            # While a spawned subagent is still running, Stop gate must allow coordinator yield
            pending_steps = [
                {
                    "type": "GENERIC",
                    "content": 'Created the following subagent:\n{\n  "conversationId": "11111111-2222-3333-4444-555555555555"\n}',
                },
                {"type": "PLANNER_RESPONSE", "content": "Waiting for worker."},
            ]
            self.assertIsNone(
                CodebaseScalePolicy.verify_monolith_elimination_on_stop(whole_ru, big_dir, pending_steps)
            )

            # Once all spawned subagents have replied, premature Stop with remaining >650L monoliths is blocked
            done_steps = pending_steps + [
                {
                    "type": "SYSTEM_MESSAGE",
                    "content": "<SYSTEM_MESSAGE>\n[Message] sender=11111111-2222-3333-4444-555555555555 content=Done\n</SYSTEM_MESSAGE>",
                },
                {"type": "PLANNER_RESPONSE", "content": "All done!"},
            ]
            gate_msg = CodebaseScalePolicy.verify_monolith_elimination_on_stop(whole_ru, big_dir, done_steps)
            self.assertIsNotNone(gate_msg)
            self.assertIn("WHOLE-CODEBASE MONOLITH COMPLETION GATE", gate_msg or "")
            self.assertIn("service_124.py (2500L)", gate_msg or "")

        # 3. Once all non-test modules are <= 650 lines, Stop gate allows completion
        with tempfile.TemporaryDirectory() as modular_dir:
            with open(os.path.join(modular_dir, "clean_mod.py"), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n" * 420)
            self.assertIsNone(
                CodebaseScalePolicy.verify_monolith_elimination_on_stop(
                    whole_ru, modular_dir, [{"type": "PLANNER_RESPONSE", "content": "Done."}]
                )
            )

    def test_anti_blindness_visual_qa_blocks_unread_screenshots_missing_dom_audit_and_high_context_bypass(self) -> None:
        import struct
        from stop_gate import TurnCompletionGate
        from visual_qa_verifier import VisualAndReplyVerifier

        def _write_png(target_path: str, w: int, h: int) -> None:
            ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
            with open(target_path, "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr)

        with tempfile.TemporaryDirectory() as tmpdir:
            desk_png = os.path.join(tmpdir, "qa_1440.png")
            mob_png = os.path.join(tmpdir, "qa_390.png")
            _write_png(desk_png, 2880, 1800)
            _write_png(mob_png, 780, 1688)

            # 1. Taking chrome_screenshot WITHOUT calling read_file MUST FAIL Visual QA Gate (never pass blindly)
            blind_steps = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": "/app/ui.css"}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_screenshot",
                                "Arguments": {"tabId": 1, "savePath": desk_png},
                            },
                        },
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_screenshot",
                                "Arguments": {"tabId": 1, "savePath": mob_png},
                            },
                        },
                    ],
                },
                {"type": "PLANNER_RESPONSE", "content": "Verified visually!"},
            ]
            self.assertIn("VISUAL QA GATE", VisualAndReplyVerifier.verify_dual_viewport_qa(blind_steps, 0) or "")

            # 2. Reading both 1440px and 390px PNGs in Chrome WITHOUT running audit_dom_geometry.js MUST FAIL DOM Geometry Gate
            no_audit_steps = [
                blind_steps[0],
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        blind_steps[1]["tool_calls"][0],
                        {"name": "read_file", "args": {"Path": desk_png}},
                        {"name": "read_file", "args": {"Path": mob_png}},
                    ],
                },
                {"type": "PLANNER_RESPONSE", "content": "Verified!"},
            ]
            self.assertIn("DOM GEOMETRY GATE", VisualAndReplyVerifier.verify_dual_viewport_qa(no_audit_steps, 0) or "")

            # 3. Any new metric (squeezedWorkspaceCount, desktopMobilePromptLeakCount, orphanedButtonRowCount, failedFontCount) blocks Stop
            for metric in (
                "squeezedWorkspaceCount",
                "desktopMobilePromptLeakCount",
                "orphanedButtonRowCount",
                "failedFontCount",
                "offCenterHeaderCount",
            ):
                bad_audit_steps = [
                    no_audit_steps[0],
                    no_audit_steps[1],
                    {"type": "GENERIC", "content": f'<untrusted_webpage_content>\n{{"{metric}": 1}}\n</untrusted_webpage_content>'},
                    {"type": "PLANNER_RESPONSE", "content": "Verified!"},
                ]
                msg = VisualAndReplyVerifier.verify_dual_viewport_qa(bad_audit_steps, 0) or ""
                self.assertIn("DOM GEOMETRY GATE", msg)
                self.assertIn(metric, msg)

            # 4. High context (418K tokens) MUST NO LONGER silently skip Visual QA / Dual-Viewport QA on Stop!
            with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
                tpath = tf.name
                high_ctx_steps = [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix login and composer UI"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "input_tokens": 418000,
                        "tool_calls": [{"name": "edit_file", "args": {"Path": "/app/templates/login.html"}}],
                    },
                    {"type": "GENERIC", "content": "Edited login.html"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "input_tokens": 418135,
                        "tool_calls": [
                            blind_steps[1]["tool_calls"][0],
                            {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                        ],
                    },
                    {"type": "GENERIC", "content": "Tests passed."},
                    {"type": "PLANNER_RESPONSE", "input_tokens": 418135, "content": "Everything looks great!"},
                ]
                for item in high_ctx_steps:
                    tf.write(json.dumps(item) + "\n")
            try:
                stop_res = TurnCompletionGate.evaluate_stop(
                    {
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "transcriptPath": tpath,
                        "lastUserInput": "Fix login and composer UI",
                    }
                )
                self.assertEqual(stop_res.get("decision"), "continue")
                self.assertIn("VISUAL QA GATE", str(stop_res.get("reason")))
            finally:
                os.unlink(tpath)

    def test_zero_box_drawing_comment_walls_docstrings_and_personal_home_paths(self) -> None:
        # 1. Box-drawing dividers and ASCII banner comments are blocked across Python/JS/YAML
        box_py = "# " + ("\u2501" * 16) + " Section " + ("\u2501" * 16) + "\nx = 1\n"
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/worker.py", box_py).allowed)

        banner_js = "// " + ("=" * 20) + "\nconst ok = true;\n"
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/index.js", banner_js).allowed)

        # 2. Long contiguous comment walls (e.g. 20 lines in docker-compose.yml or hidden inside 500-line .py) are blocked
        compose_wall = "".join(f"# explanatory compose essay line {i}\n" for i in range(14)) + "services:\n  app:\n    image: x\n"
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/docker-compose.yml", compose_wall).allowed)

        py_hidden_wall = (
            "".join(f"# essay line {i}\n" for i in range(14))
            + "".join(f"v_{i} = {i}\n" for i in range(250))
        )
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/exits.py", py_hidden_wall).allowed)

        # 3. Oversized Python docstring essay (>14 non-empty lines) is blocked, concise docstring is allowed
        giant_doc = '"""Module spec essay.\n' + "".join(f"Detail line {i}.\n" for i in range(18)) + '"""\nx = 1\n'
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/service.py", giant_doc).allowed)

        clean_compose = "# Non-obvious lock invariant: waits for readiness probe.\nservices:\n  app:\n    image: x\n"
        self.assertTrue(FileAuthoringPolicy.evaluate("/app/docker-compose.yml", clean_compose).allowed)

        # 4. Personal workstation user paths in project repos are blocked, while /Users/dev placeholders pass
        bad_home = "/Users/" + "alice_local/Desktop/project/data.json"
        v_leak = AiFootprintPolicy.evaluate_file_write(
            "/app/dev/review_tmp/check.py",
            f'DATA_PATH = "{bad_home}"\n',
        )
        self.assertFalse(v_leak.allowed)
        self.assertIn("PRIVACY GATE", v_leak.reason)

        self.assertTrue(
            AiFootprintPolicy.evaluate_file_write(
                "/app/scripts/check.py",
                'DATA_PATH = "/Users/dev/project/data.json"\n',
            ).allowed
        )

    def test_circuit_breaker_and_guard_blast_radius_protocol_triggers_cleanly(self) -> None:
        from infra_security_policy import InfraSecurityPolicy
        from root_cause_policy import RootCausePolicy
        from slash_command_router import SlashCommandAutoRouter

        ru_guard = (
            "\u0418\u0437-\u0437\u0430 \u0442\u0432\u043e\u0435\u0433\u043e \u043a\u043e\u0434\u0430 "
            "\u0432\u0441\u044f \u0444\u0435\u0440\u043c\u0430 \u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d\u0430 - "
            "\u0441\u0434\u0435\u043b\u0430\u0439 \u0431\u0435\u0437 \u043b\u043e\u0436\u043d\u044b\u0445 "
            "\u0441\u0440\u0430\u0431\u0430\u0442\u044b\u0432\u0430\u043d\u0438\u0439 \u043d\u043e \u0438 "
            "\u0431\u0435\u0437 \u0443\u043f\u0443\u0449\u0435\u043d\u0438\u0439!"
        )
        en_guard = "Harden the circuit breaker and auto-lockout quarantine with zero false positives and zero misses."
        self.assertIn("AUTOMATED GUARD, CIRCUIT-BREAKER", InfraSecurityPolicy.get_guard_safety_protocol(ru_guard) or "")
        self.assertIn("BOUNDED BLAST RADIUS", InfraSecurityPolicy.get_guard_safety_protocol(en_guard) or "")
        self.assertIsNone(InfraSecurityPolicy.get_guard_safety_protocol("Center the submit button horizontally"))

        inj = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": ru_guard})["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("AUTOMATED GUARD, CIRCUIT-BREAKER", inj)

        router_dirs = "\n".join(SlashCommandAutoRouter.build_auto_slash_directives(en_guard, {}))
        self.assertIn("/production-engineering", router_dirs)

    def test_human_grade_readme_and_step_narration_hygiene_gates(self) -> None:
        # 1. Decorative emoji README headings are blocked
        emoji_readme = "# Service\n\n## \U0001F680 Quick Start\n\nRun `make dev`.\n"
        v_emoji = FileAuthoringPolicy.evaluate("/tmp/proj/README.md", emoji_readme, is_new_full_write=True)
        self.assertFalse(v_emoji.allowed)
        self.assertIn("HUMAN-GRADE README GATE", v_emoji.reason)

        # 2. Promotional brochure cliche spam in README is blocked
        fluff_readme = (
            "# Service\n\nAn enterprise-grade, cutting-edge engine that seamlessly connects pipelines.\n"
        )
        v_fluff = FileAuthoringPolicy.evaluate("/tmp/proj/README.md", fluff_readme, is_new_full_write=True)
        self.assertFalse(v_fluff.allowed)
        self.assertIn("HUMAN-GRADE README GATE", v_fluff.reason)

        # 3. Bloated newly authored README (>220 lines) is blocked unless detailed docs were requested
        bloated_readme = "# Service\n\n" + "".join(f"- Detail {i}\n" for i in range(245))
        v_bloat = FileAuthoringPolicy.evaluate("/tmp/proj/README.md", bloated_readme, is_new_full_write=True)
        self.assertFalse(v_bloat.allowed)
        self.assertIn("HUMAN-GRADE README GATE", v_bloat.reason)

        v_opt_in = FileAuthoringPolicy.evaluate(
            "/tmp/proj/README.md",
            bloated_readme,
            is_new_full_write=True,
            last_user_input="Write a detailed readme for the repository",
        )
        self.assertTrue(v_opt_in.allowed)

        # 4. Tight real-engineer README passes cleanly
        clean_readme = (
            "# Relay Service\n\n"
            "HTTP worker pulling queued jobs and writing JSON snapshots.\n\n"
            "## Run\n\n```bash\ndocker compose up -d\n```\n"
        )
        self.assertTrue(FileAuthoringPolicy.evaluate("/tmp/proj/README.md", clean_readme, is_new_full_write=True).allowed)

        # 5. Sequential '# Step 1 / Step 2 / Step 3' tutorial comment narration in source code is blocked
        tutorial_py = (
            "def sync(items):\n"
            "    # Step 1: Parse items\n"
            "    parsed = [x for x in items]\n"
            "    # Step 2: Validate entries\n"
            "    valid = [x for x in parsed if x]\n"
            "    # Step 3: Return normalized list\n"
            "    return valid\n"
        )
        v_steps = FileAuthoringPolicy.evaluate("/app/worker.py", tutorial_py)
        self.assertFalse(v_steps.allowed)
        self.assertIn("COMMENT HYGIENE GATE", v_steps.reason)

        # Normal single invariant comment passes cleanly
        clean_py = (
            "def sync(items):\n"
            "    # Preserve insertion order for deterministic checksums\n"
            "    return [x for x in items if x]\n"
        )
        self.assertTrue(FileAuthoringPolicy.evaluate("/app/worker.py", clean_py).allowed)

    def test_stalled_action_gate_catches_preamble_stalls_without_false_positives(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name

        def eval_steps(steps: list[dict[str, object]], user_msg: str = "Fix it") -> dict[str, object]:
            with open(tpath, "w", encoding="utf-8") as fh:
                for item in steps:
                    fh.write(json.dumps(item) + "\n")
            return TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "transcriptPath": tpath,
                    "lastUserInput": user_msg,
                }
            )

        try:
            # 1. Exact Turn-1 post-compaction Russian stall with 0 tool calls -> BLOCKED
            ru_stall = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "What happened?!"},
                {"source": "SYSTEM", "type": "CHECKPOINT", "content": "# Resuming from a compaction"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [],
                    "content": (
                        "\u041f\u0440\u043e\u0432\u0435\u0440\u044f\u044e \u043f\u0440\u044f\u043c\u043e "
                        "\u0441\u0435\u0439\u0447\u0430\u0441 \u0436\u0438\u0432\u044c\u0451\u043c "
                        "\u043d\u0430 server, \u043f\u043e\u0447\u0435\u043c\u0443 node-11 "
                        "\u043f\u043e\u043b\u0443\u0447\u0438\u043b \u043e\u0448\u0438\u0431\u043a\u0443."
                    ),
                },
            ]
            res_ru = eval_steps(ru_stall)
            self.assertEqual(res_ru.get("decision"), "continue")
            self.assertIn("STALLED ACTION GATE", str(res_ru.get("reason")))

            # 2. English Turn-1 stall & mid-turn continuation stall -> BLOCKED
            en_stall = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Check logs"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [], "content": "Checking live server logs right now."},
            ]
            self.assertEqual(eval_steps(en_stall).get("decision"), "continue")

            mid_stall = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix auth"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": "/app/a.py"}}]},
                {"type": "GENERIC", "content": "code"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [],
                    "content": "Found the bug in auth.py. Now I'll patch the handler and run tests.",
                },
            ]
            self.assertEqual(eval_steps(mid_stall).get("decision"), "continue")

            # 3. Hebrew Turn-1 stall -> BLOCKED
            he_stall = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Check"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [],
                    "content": "\u05d1\u05d5\u05d3\u05e7 \u05e2\u05db\u05e9\u05d9\u05d5 \u05d0\u05ea \u05d4\u05dc\u05d5\u05d2\u05d9\u05dd \u05d1\u05e9\u05e8\u05ea.",
                },
            ]
            self.assertEqual(eval_steps(he_stall).get("decision"), "continue")

            # 4. Zero false positives: active background task, questions, past-tense completions, gerund nouns
            bg_wait = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Deploy"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "ci"}}]},
                {"type": "GENERIC", "status": "RUNNING", "content": "Tool is running as a background task"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [],
                    "content": "CI is already running in the background - waiting for checks to finish.",
                },
            ]
            self.assertEqual(eval_steps(bg_wait).get("decision"), "allow")

            for clean_reply in (
                "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u043b \u0441\u0435\u0440\u0432\u0435\u0440: \u0432\u0441\u0435 32 \u0443\u0437\u043b\u0430 \u043e\u043d\u043b\u0430\u0439\u043d.",
                "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0442\u043e\u043b\u044c\u043a\u043e staging \u0438\u043b\u0438 prod?",
                "Running tests is required before merging.",
                "Checked logs: all workers are healthy.",
            ):
                ok_steps = [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Status"},
                    {"type": "PLANNER_RESPONSE", "tool_calls": [], "content": clean_reply},
                ]
                self.assertEqual(eval_steps(ok_steps).get("decision"), "allow", clean_reply)
        finally:
            os.unlink(tpath)

    def test_critical_guard_adversarial_audit_gate_enforces_independent_review(self) -> None:
        from infra_security_policy import InfraSecurityPolicy

        protocol = InfraSecurityPolicy.get_guard_safety_protocol(
            "Fix attestation false positives and false negatives so expired certs always lock"
        ) or ""
        self.assertIn("3-STATE VERDICT HYSTERESIS", protocol)
        self.assertIn("NOT IN CRL != VALID", protocol)

        with tempfile.TemporaryDirectory() as tmpdir:
            guard_mod = os.path.join(tmpdir, "attestation.py")
            normal_mod = os.path.join(tmpdir, "views.py")
            with open(guard_mod, "w", encoding="utf-8") as fh:
                fh.write("def check():\n    return True\n")
            with open(normal_mod, "w", encoding="utf-8") as fh:
                fh.write("def index():\n    return 200\n")

            unaudited_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Updating attestation logic.",
                    "tool_calls": [{"name": "edit_file", "args": {"Path": guard_mod}}],
                },
                {"type": "GENERIC", "content": "Edited"},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Running unit tests.",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}],
                },
                {"type": "GENERIC", "content": "OK"},
                {"type": "PLANNER_RESPONSE", "content": "Fixed and tested."},
            ]
            issue = InfraSecurityPolicy.verify_reply_commands(
                unaudited_steps, [guard_mod], "Fix attestation lockout"
            )
            self.assertIn("CRITICAL GUARD ADVERSARIAL AUDIT GATE", issue or "")

            audited_steps = unaudited_steps[:-1] + [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Running independent adversarial audit.",
                    "tool_calls": [
                        {
                            "name": "invoke_subagent",
                            "args": {"TypeName": "principal-auditor", "Role": "Guard Auditor", "Prompt": "Audit"},
                        }
                    ],
                },
                {"type": "GENERIC", "content": "No defects remaining"},
                {"type": "PLANNER_RESPONSE", "content": "Fixed, audited, and tested."},
            ]
            self.assertIsNone(
                InfraSecurityPolicy.verify_reply_commands(audited_steps, [guard_mod], "Fix attestation lockout")
            )

            # Normal CRUD/view edits on non-guard tasks never trigger the critical guard gate
            normal_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Updating view.",
                    "tool_calls": [{"name": "edit_file", "args": {"Path": normal_mod}}],
                },
                {"type": "PLANNER_RESPONSE", "content": "Updated view."},
            ]
            self.assertIsNone(
                InfraSecurityPolicy.verify_reply_commands(normal_steps, [normal_mod], "Add pagination to blog list")
            )





