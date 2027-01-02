#!/usr/bin/env python3
"""Comprehensive automated test suite for Universal Senior Engineering, Security & Apple UX Guard (v4.0)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

from ast_security_scanner import AstAndVulnerabilityScanner
from dialogue_policy import DialoguePolicy
from file_policy import CYRILLIC_RE, FileAuthoringPolicy
from guard import GuardDispatcher
from models import EM_DASH_CHAR
from shell_policy import ShellCommandPolicy, SubagentRoutingPolicy
from stop_gate import TurnCompletionGate
from test_runtime_policies import (
    TestAntiHallucinationShield,
    TestDialogueAndLiveSteerPolicies,
    TestZeroAiFootprintPolicy,
)
from test_screenshot_cleanup import TestScreenshotLifecycleCleanup
from test_v68_cognitive_and_dom_physics import TestCognitiveArchitectureAndDomPhysics
from token_policy import TokenEfficiencyPolicy

PLUGIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPORTED_SUITES = (
    TestAntiHallucinationShield,
    TestCognitiveArchitectureAndDomPhysics,
    TestDialogueAndLiveSteerPolicies,
    TestScreenshotLifecycleCleanup,
    TestZeroAiFootprintPolicy,
)


class TestUniversalPluginHygiene(unittest.TestCase):
    def test_zero_em_dashes_anywhere_in_plugin(self) -> None:
        for root, dirs, files in os.walk(PLUGIN_DIR):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "dist")]
            for name in files:
                if name in (".DS_Store", "Thumbs.db") or name.endswith((".pyc", ".pyo", ".png", ".ico", ".zip", ".gz")):
                    continue
                full = os.path.join(root, name)
                with open(full, "r", encoding="utf-8") as fh:
                    text = fh.read()
                self.assertNotIn(EM_DASH_CHAR, text, f"Found banned U+2014 in {full}")
        agents_bytes = os.path.getsize(os.path.join(PLUGIN_DIR, "rules", "AGENTS.md"))
        self.assertLessEqual(agents_bytes, 6000, f"rules/AGENTS.md ({agents_bytes} B) exceeds ~1.2k-token compact core budget")
        readme_path = os.path.join(PLUGIN_DIR, "README.md")
        with open(readme_path, "r", encoding="utf-8") as fh:
            readme_verdict = FileAuthoringPolicy.evaluate(readme_path, fh.read(), is_new_full_write=True)
        self.assertTrue(readme_verdict.allowed, f"README.md failed hygiene gate: {readme_verdict.reason}")

    def test_core_rules_reuse_live_context_instead_of_rereading(self) -> None:
        for rel in ("rules/AGENTS.md", "cards/core-kernel.md"):
            with open(os.path.join(PLUGIN_DIR, rel), "r", encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("live-context reuse", text.lower(), rel)
            self.assertIn("external changes", text, rel)
            self.assertIn("all foundational sources", text, rel)
            self.assertNotIn("re-read primary files + `transcript_full.jsonl`", text, rel)

    def test_zero_cyrillic_and_clean_ast_on_all_plugin_code(self) -> None:
        code_files = [
            os.path.join(PLUGIN_DIR, "plugin.json"),
            os.path.join(PLUGIN_DIR, "hooks.json"),
            os.path.join(PLUGIN_DIR, "hooks", "models.py"),
            os.path.join(PLUGIN_DIR, "hooks", "autonomous_orchestration_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "ai_footprint_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "dialogue_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "human_voice_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "evidence_coverage_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "factual_precision_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "signature_verifier.py"),
            os.path.join(PLUGIN_DIR, "hooks", "hallucination_guard.py"),
            os.path.join(PLUGIN_DIR, "hooks", "shell_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "file_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "comment_hygiene.py"),
            os.path.join(PLUGIN_DIR, "hooks", "turn_diff_tracker.py"),
            os.path.join(PLUGIN_DIR, "hooks", "token_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "ast_security_scanner.py"),
            os.path.join(PLUGIN_DIR, "hooks", "capability_token_scanner.py"),
            os.path.join(PLUGIN_DIR, "hooks", "js_capability_scanner.py"),
            os.path.join(PLUGIN_DIR, "hooks", "browser_patterns.py"),
            os.path.join(PLUGIN_DIR, "hooks", "browser_workflow_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "campaign_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "card_lexicon.py"),
            os.path.join(PLUGIN_DIR, "hooks", "card_retriever.py"),
            os.path.join(PLUGIN_DIR, "hooks", "codebase_scale_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "compaction_vault.py"),
            os.path.join(PLUGIN_DIR, "hooks", "conversation_handoff_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "infra_security_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "operator_autonomy_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "progress_visibility_policy.py"), os.path.join(PLUGIN_DIR, "hooks", "headless_progress_detector.py"),
            os.path.join(PLUGIN_DIR, "hooks", "rendered_doc_verifier.py"),
            os.path.join(PLUGIN_DIR, "hooks", "root_cause_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "screenshot_cleanup_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "slash_command_router.py"),
            os.path.join(PLUGIN_DIR, "hooks", "stalled_reply_verifier.py"),
            os.path.join(PLUGIN_DIR, "hooks", "step_and_homoglyph_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "stop_gate.py"),
            os.path.join(PLUGIN_DIR, "hooks", "task_watchdog_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "visual_qa_verifier.py"),
            os.path.join(PLUGIN_DIR, "hooks", "workspace_canon_policy.py"),
            os.path.join(PLUGIN_DIR, "hooks", "guard.py"),
            os.path.join(PLUGIN_DIR, "scripts", "guard.py"),
            os.path.join(PLUGIN_DIR, "scripts", "benchmark.py"),
            os.path.join(PLUGIN_DIR, "scripts", "test.py"),
            os.path.join(PLUGIN_DIR, "scripts", "package_release.py"),
            os.path.join(PLUGIN_DIR, "hooks", "test_runtime_policies.py"),
            os.path.join(PLUGIN_DIR, "hooks", "test_screenshot_cleanup.py"),
            os.path.join(PLUGIN_DIR, "hooks", "test_v68_cognitive_and_dom_physics.py"), os.path.join(PLUGIN_DIR, "hooks", "test_headless_progress_tools.py"), os.path.join(PLUGIN_DIR, "hooks", "test_capability_tokens.py"), os.path.join(PLUGIN_DIR, "hooks", "test_step_topology_and_doc_qa.py"),
            os.path.join(PLUGIN_DIR, "hooks", "test_guard.py"),
            os.path.join(
                PLUGIN_DIR, "skills", "product-ui-ux-qa", "scripts", "audit_dom_geometry.js"
            ),
        ]
        hooks_dir = os.path.join(PLUGIN_DIR, "hooks")
        listed_norms = {os.path.normcase(os.path.abspath(p)) for p in code_files}
        for fname in os.listdir(hooks_dir):
            if fname.endswith(".py"):
                full_hook = os.path.normcase(os.path.abspath(os.path.join(hooks_dir, fname)))
                self.assertIn(full_hook, listed_norms, f"Hook module missing from self-audit list: {fname}")

        for path in code_files:
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.assertIsNone(CYRILLIC_RE.search(content), f"Found Cyrillic in {path}")
            verdict = FileAuthoringPolicy.evaluate(path, content, is_new_full_write=True)
            self.assertTrue(verdict.allowed, f"Self-policy failed on {path}: {verdict.reason}")

        scanner_issue = AstAndVulnerabilityScanner.audit_files(code_files)
        self.assertIsNone(scanner_issue, f"Plugin code failed its own AST/security audit: {scanner_issue}")

    def test_zero_personal_paths_ips_or_project_coupling_anywhere(self) -> None:
        import re

        leak_patterns = (
            re.compile(r"(?:/Users/|/home/|C:\\Users\\)(?!dev\b|user\b|jane\b|runner\b)[A-Za-z0-9._-]+", re.IGNORECASE),
            re.compile(r"\b10\.10\.\d{1,3}\.\d{1,3}\b"),
            re.compile(r"\b84\.110\.\d{1,3}\.\d{1,3}\b"),
            re.compile(r"[A-Za-z0-9._%+-]+@(?:proton\.me|gmail\.com|yahoo\.com|icloud\.com)\b", re.IGNORECASE),
        )
        for root, dirs, files in os.walk(PLUGIN_DIR):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "dist")]
            for name in files:
                if name.endswith((".pyc", ".pyo", ".png", ".ico")):
                    continue
                path = os.path.join(root, name)
                with open(path, "r", encoding="utf-8") as fh:
                    text = fh.read()
                for pat in leak_patterns:
                    m = pat.search(text)
                    self.assertIsNone(m, f"Found non-portable/personal literal '{m.group(0) if m else ''}' in {path}")


class TestShellCommandPolicy(unittest.TestCase):
    def test_blocks_all_grep_and_python_fake_grep_variants(self) -> None:
        blocked = [
            "grep -rn foo src/",
            "ls -la | grep sidepanel",
            "cat app.py | egrep 'def '",
            "rg --files-with-matches model",
            "find . -name '*.js' -exec fgrep select {} +",
            "xargs ugrep pattern",
            "ssh user@10.0.0.1 'docker ps | grep api'",
            "bash -c \"cat file.txt | grep key\"",
            "python3 -c \"import os\nfor r, _, fs in os.walk('src'):\n  for f in fs: open(f).read()\"",
            "python3 -c 'import glob; [open(p).read() for p in glob.glob(\"**/*.py\")]'",
        ]
        for cmd in blocked:
            v = ShellCommandPolicy.evaluate(cmd)
            self.assertFalse(v.allowed, f"Expected block for: {cmd}")

    def test_allows_clean_commands_and_heredocs(self) -> None:
        allowed = [
            "ls -la /tmp",
            "python3 -c 'import json; print(json.dumps({\"ok\": True}))'",
            "git commit -m 'Extract shared validation module'",
            "cat <<'EOF' > /tmp/note.txt\ngrep inside heredoc body\nEOF",
            "for i in $(seq 1 10); do sleep 1; done",
            "rsync -az --relative app/ deploy@host:/srv/app/",
        ]
        for cmd in allowed:
            v = ShellCommandPolicy.evaluate(cmd)
            self.assertTrue(v.allowed, f"Unexpected block on '{cmd}': {v.reason}")

    def test_blocks_rsync_delete_unbounded_loops_remote_debug_and_ai_commits(self) -> None:
        self.assertFalse(
            ShellCommandPolicy.evaluate("rsync -az --relative --delete-after app/ host:/app/").allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate("until [ -f /tmp/ready ]; do sleep 5; done").allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate("while true; do sleep 2; done").allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate("open -a 'Google Chrome' --args --remote-debugging-port=9222").allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate(
                "git commit -m 'Fix auth\n\nCo-Authored-By: Claude <noreply@anthropic.com>'"
            ).allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate("git commit -m 'Generated with Gemini'").allowed
        )


class TestFileAuthoringAndSubagentPolicies(unittest.TestCase):
    def test_blocks_em_dash_native_select_multiline_comments_secrets_and_god_files(self) -> None:
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/project/doc.md", f"A {EM_DASH_CHAR} B").allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate(
                "/any/project/modal.html",
                "<div><select name='tier'><option>Pro</option></select></div>",
            ).allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate(
                "/any/project/page.html",
                "{# First line\n   Second line #}\n<div>Clean</div>",
            ).allowed
        )
        fake_key = "sk-proj-" + ("A1b2C3d4" * 4)
        self.assertFalse(
            FileAuthoringPolicy.evaluate(
                "/any/project/frontend/api.ts",
                f"export const KEY = '{fake_key}';\n",
            ).allowed
        )
        huge_source = "\n".join(f"const x{i} = {i};" for i in range(660))
        self.assertFalse(
            FileAuthoringPolicy.evaluate(
                "/any/project/src/monolith.ts", huge_source, is_new_full_write=True
            ).allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/ui/form.html", '<textarea name="allowed_targets"></textarea>').allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/ui/row.html", '<span class="badge">a - List (2)</span>').allowed
        )
        self.assertFalse(FileAuthoringPolicy.evaluate("/any/ui/c.css", ".seg { display: flex; flex-wrap: wrap; }").allowed)
        self.assertFalse(FileAuthoringPolicy.evaluate("/any/ui/d.css", ".host-rm { width: 26px; height: 26px; }").allowed)

    def test_universal_cyrillic_comment_and_identifier_guard(self) -> None:
        cyr = "\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430"
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/app/service.py", f"# {cyr}\nx = 1\n").allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/app/ui.tsx", f"// {cyr}\nexport const a = 1;\n").allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/app/view.html", f"<!-- {cyr} --><div>Hi</div>").allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/any/app/model.py", f"def test_{cyr}():\n    pass\n").allowed
        )
        self.assertTrue(
            FileAuthoringPolicy.evaluate(
                "/any/localized_app/messages.py",
                f"# Greeting label\nGREETING = '{cyr}'\n",
            ).allowed
        )
        # Cyrillic in Python module/function docstrings is blocked while Russian UI string literals stay allowed
        self.assertFalse(
            FileAuthoringPolicy.evaluate(
                "/any/app/services.py",
                f'def check():\n    """{cyr}"""\n    return 1\n',
            ).allowed
        )
        # Excessive narrating inline comment spam (>22% of non-empty lines) is blocked
        bloated_comments = "".join(f"# Step {i}\nx_{i} = {i}\n" for i in range(15))
        v_bloat = FileAuthoringPolicy.evaluate("/any/app/bloated.py", bloated_comments)
        self.assertFalse(v_bloat.allowed)
        self.assertIn("COMMENT HYGIENE GATE", v_bloat.reason)

    def test_blocks_browser_subagent_and_adhoc_playwright_when_chrome_bridge_installed(self) -> None:
        self.assertFalse(
            SubagentRoutingPolicy.evaluate(
                {"TypeName": "browser", "Prompt": "Open https://mail.proton.me/u/3/inbox"},
                chrome_bridge_installed=True,
            ).allowed
        )
        self.assertFalse(
            SubagentRoutingPolicy.evaluate(
                {"TypeName": "browser", "Prompt": "Open http://localhost:3000 and verify login flow"},
                chrome_bridge_installed=True,
            ).allowed
        )
        self.assertTrue(
            SubagentRoutingPolicy.evaluate(
                {"TypeName": "browser", "Prompt": "Open http://localhost:3000 and verify login flow"},
                chrome_bridge_installed=False,
            ).allowed
        )
        self.assertTrue(
            SubagentRoutingPolicy.evaluate(
                {"TypeName": "browser", "Prompt": "Open http://localhost:3000"},
                last_user_input="Check localhost:3000 in built-in browser",
                chrome_bridge_installed=True,
            ).allowed
        )

        # Ad-hoc Playwright/Puppeteer blocked when chrome-bridge is installed and no project config exists
        self.assertFalse(
            ShellCommandPolicy.evaluate(
                "python3 -c 'import playwright; print(1)'",
                "Redesign modal",
                chrome_bridge_installed=True,
            ).allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate(
                "npx playwright screenshot http://127.0.0.1:8000 /tmp/shot.png",
                "Check UI",
                chrome_bridge_installed=True,
            ).allowed
        )
        # Allowed when chrome-bridge is not installed, or user asked for playwright, or repo has playwright.config.ts
        self.assertTrue(
            ShellCommandPolicy.evaluate(
                "npx playwright screenshot http://127.0.0.1:8000 /tmp/shot.png",
                "Check UI",
                chrome_bridge_installed=False,
            ).allowed
        )
        self.assertTrue(
            ShellCommandPolicy.evaluate(
                "npx playwright test",
                "Run playwright suite",
                chrome_bridge_installed=True,
            ).allowed
        )
        with tempfile.TemporaryDirectory() as e2e_repo:
            with open(os.path.join(e2e_repo, "playwright.config.ts"), "w", encoding="utf-8") as fh:
                fh.write("export default {};\n")
            self.assertTrue(
                ShellCommandPolicy.evaluate(
                    "npx playwright test",
                    "Verify login page",
                    cwd=e2e_repo,
                    chrome_bridge_installed=True,
                ).allowed
            )


class TestAstAndVulnerabilityScanner(unittest.TestCase):
    def _scan_temp(self, filename: str, content: str) -> str | None:
        gemini_root = os.path.expanduser("~/.gemini")
        os.makedirs(gemini_root, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=gemini_root) as base_dir:
            target = os.path.join(base_dir, filename)
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(content)
            return AstAndVulnerabilityScanner.audit_files([target])

    def test_catches_syntax_spaghetti_bare_except_and_vulnerabilities(self) -> None:
        self.assertIn("SYNTAX GATE", self._scan_temp("_audit_bad.json", "{bad json") or "")
        self.assertIn("SYNTAX GATE", self._scan_temp("_audit_bad.py", "def f(\n") or "")

        deep = "def f(x):\n" + "".join("  " * (i + 1) + "if x:\n" for i in range(7)) + "  " * 8 + "return 1\n"
        self.assertIn("SPAGHETTI GATE", self._scan_temp("_audit_deep.py", deep) or "")

        bare = "def f():\n  try:\n    pass\n  except:\n    pass\n"
        self.assertIn("RELIABILITY GATE", self._scan_temp("_audit_bare.py", bare) or "")

        sqli = "def q(cur, uid):\n  cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        self.assertIn("SQL injection", self._scan_temp("_audit_sqli.py", sqli) or "")

        cmdi = "import subprocess\ndef r(host):\n  subprocess.run(f'ping {host}', shell=True)\n"
        self.assertIn("Command injection", self._scan_temp("_audit_cmdi.py", cmdi) or "")

        self.assertIn("yaml.load", self._scan_temp("_audit_yaml.py", "import yaml\nyaml.load(raw)\n") or "")
        self.assertIn("eval()", self._scan_temp("_audit_eval.py", "x = eval(user_input)\n") or "")
        self.assertIn(
            "verify=False",
            self._scan_temp("_audit_tls.py", "import requests\nrequests.get('https://x', verify=False)\n") or "",
        )
        non_tls_verify = "def direct_media_url(key: str, verify: bool = True) -> str:\n    return key\nx = direct_media_url('a', verify=False)\n"
        self.assertIsNone(self._scan_temp("_audit_r2_helper.py", non_tls_verify))

        xss = "function render(el, name) { el.innerHTML = `<div>${name}</div>`; }\n"
        self.assertIn("DOM XSS", self._scan_temp("_audit_xss.js", xss) or "")
        self.assertIn(
            "eval()",
            self._scan_temp("_audit_js_eval.js", "function runDyn(code) { return eval(code); }\n") or "",
        )
        self.assertIn(
            "MUTABLE DEFAULT GATE",
            self._scan_temp("_audit_mut.py", "def add_item(x, bucket=[]):\n    bucket.append(x)\n    return bucket\n")
            or "",
        )
        self.assertIn(
            "except Exception: pass",
            self._scan_temp("_audit_swallow.py", "def load():\n    try:\n        return 1\n    except Exception:\n        pass\n")
            or "",
        )
        self.assertIn(
            "no 'timeout=' argument",
            self._scan_temp("_audit_http.py", "import requests\nrequests.get('https://example.com/health')\n") or "",
        )
        self.assertIsNone(
            self._scan_temp(
                "_audit_http_ok.py",
                "import requests\nrequests.get('https://example.com/health', timeout=5.0)\n",
            )
        )

        clean_py = (
            "def get_user(cur, uid: int):\n"
            "    cur.execute('SELECT id, email FROM users WHERE id = %s', (uid,))\n"
            "    return cur.fetchone()\n"
        )
        self.assertIsNone(self._scan_temp("_audit_clean.py", clean_py))

        self.assertIn(
            "ASYNC BLOCKING GATE",
            self._scan_temp(
                "_audit_async_sleep.py",
                "import time\nasync def poll_loop():\n    time.sleep(2)\n",
            )
            or "",
        )
        self.assertIn(
            "ASYNC BLOCKING GATE",
            self._scan_temp(
                "_audit_async_req.py",
                "import requests\nasync def fetch_item():\n    return requests.get('https://example.com/items', timeout=5.0)\n",
            )
            or "",
        )
        self.assertIsNone(
            self._scan_temp(
                "_audit_async_ok.py",
                "import asyncio\nimport time\nasync def poll_loop():\n    def sync_cb():\n        time.sleep(1)\n    await asyncio.sleep(1)\n    return sync_cb\n",
            )
        )
        self.assertIn(
            "TRANSACTION LOCK GATE",
            self._scan_temp(
                "_audit_atomic_http.py",
                "import requests\ndef process_row(transaction):\n    with transaction.atomic():\n        requests.post('https://example.com/hook', timeout=5.0)\n",
            )
            or "",
        )
        self.assertIsNone(
            self._scan_temp(
                "_audit_atomic_on_commit.py",
                "import requests\ndef process_row(transaction):\n    with transaction.atomic():\n        transaction.on_commit(lambda: requests.post('https://example.com/hook', timeout=5.0))\n",
            )
        )


class TestTurnCompletionGate(unittest.TestCase):
    def test_code_and_visual_qa_gates(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            steps = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Redesign modal"},
                {
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "write_file",
                            "args": {"Path": '"/Users/dev/project/components/Modal.tsx"'},
                        }
                    ],
                },
            ]
            for s in steps:
                tf.write(json.dumps(s) + "\n")

        try:
            res_code = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "transcriptPath": tpath,
                    "lastUserInput": "Redesign modal",
                }
            )
            self.assertEqual(res_code["decision"], "continue")
            self.assertIn("CODE VERIFICATION GATE", res_code["reason"])

            with open(tpath, "a", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {"name": "run_command", "args": {"CommandLine": '"npm test"'}}
                            ],
                        }
                    )
                    + "\n"
                )

            # Any UI file edit enforces screenshot inspection by default unless user explicitly opts out
            res_ui_gate = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "transcriptPath": tpath,
                    "lastUserInput": "Redesign modal",
                }
            )
            self.assertEqual(res_ui_gate["decision"], "continue")
            self.assertIn("VISUAL QA GATE", res_ui_gate["reason"])

            res_opt_out = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "transcriptPath": tpath,
                    "lastUserInput": "Redesign modal, \u0441\u0430\u043c \u043f\u0440\u043e\u0432\u0435\u0440\u044e",
                }
            )
            self.assertEqual(res_opt_out["decision"], "allow")

            with open(tpath, "a", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {"name": "read_file", "args": {"Path": '"/tmp/modal_2x.png"'}}
                            ],
                        }
                    )
                    + "\n"
                )

            res_ok = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "transcriptPath": tpath,
                    "lastUserInput": "Redesign modal",
                }
            )
            self.assertEqual(res_ok["decision"], "allow")
        finally:
            os.unlink(tpath)

    def test_cli_roundtrip_latency(self) -> None:
        guard_script = os.path.join(PLUGIN_DIR, "hooks", "guard.py")
        raw_obj = {
            "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "ls | grep x"}},
            "cwd": "/tmp",
        }
        payload = json.dumps(raw_obj)
        t_in = time.perf_counter()
        self.assertEqual(GuardDispatcher.run_pre_tool(raw_obj)["decision"], "deny")
        self.assertLess((time.perf_counter() - t_in) * 1000.0, 50.0)

        subprocess.run(
            [sys.executable, guard_script, "pre-tool"],
            input=payload,
            text=True,
            capture_output=True,
            check=True,
        )
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, guard_script, "pre-tool"],
            input=payload,
            text=True,
            capture_output=True,
            check=True,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        out = json.loads(proc.stdout)
        self.assertEqual(out["decision"], "deny")
        budget_ms = 2000.0 if os.environ.get("GITHUB_ACTIONS") == "true" else 250.0
        self.assertLess(elapsed_ms, budget_ms)


class TestTokenEfficiencyPolicy(unittest.TestCase):
    def test_blocks_lockfiles_and_minified_bundles_unless_requested(self) -> None:
        self.assertFalse(
            TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/app/package-lock.json"}, {"lastUserInput": "Add login button"}
            ).allowed
        )
        self.assertTrue(
            TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/app/package-lock.json"}, {"lastUserInput": "Check package-lock.json"}
            ).allowed
        )
        self.assertFalse(
            TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/app/dist/vendor.min.js"}, {"lastUserInput": "Fix header style"}
            ).allowed
        )

    def test_blocks_duplicate_same_turn_unchanged_reread_and_allows_after_edit(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            steps = [
                {"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Fix bug"},
                {
                    "step_index": 2,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [{"name": "read_file", "args": {"Path": '"/tmp/sample_mod.py"'}}],
                },
                {"step_index": 3, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "lines"},
            ]
            for s in steps:
                tf.write(json.dumps(s) + "\n")

        try:
            dup = TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/tmp/sample_mod.py"},
                {"transcriptPath": tpath, "stepIdx": 4, "lastUserInput": "Fix bug"},
            )
            self.assertFalse(dup.allowed)

            diff_range = TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/tmp/sample_mod.py", "StartLine": 100, "EndLine": 200},
                {"transcriptPath": tpath, "stepIdx": 4, "lastUserInput": "Fix bug"},
            )
            self.assertTrue(diff_range.allowed)

            with open(tpath, "a", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {
                            "step_index": 4,
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [
                                {"name": "edit_file", "args": {"Path": '"/tmp/sample_mod.py"'}}
                            ],
                        }
                    )
                    + "\n"
                )

            after_edit = TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/tmp/sample_mod.py"},
                {"transcriptPath": tpath, "stepIdx": 6, "lastUserInput": "Fix bug"},
            )
            self.assertTrue(after_edit.allowed)
            self.assertTrue(
                TokenEfficiencyPolicy.evaluate_read_file(
                    {"Path": "/tmp/preview.png"}, {"transcriptPath": tpath, "stepIdx": 6, "lastUserInput": "Check"}
                ).allowed
            )
        finally:
            os.unlink(tpath)

    def test_subagent_flash_overwrite_and_fanout_cap(self) -> None:
        call = {"name": "invoke_subagent", "args": {"TypeName": "browser", "Prompt": "Open http://localhost:3000"}}
        out = GuardDispatcher.run_pre_tool(
            {"toolCall": call, "lastUserInput": "Preview localhost:3000 in built-in browser"}
        )
        self.assertEqual(out, {"decision": "allow", "overwrite": {"Model": "flash"}})
        subs = {"Subagents": [{"TypeName": "research", "Prompt": f"p{i}"} for i in range(7)]}
        self.assertFalse(TokenEfficiencyPolicy.evaluate_subagent_cost(subs, {"lastUserInput": "Fix color"}).allowed)
        # Domain word "models" (e.g. database models / creator models) must NEVER disable Model='inherit' guard
        downgraded_call = {
            "name": "invoke_subagent",
            "args": {"TypeName": "self", "Model": "flash", "Prompt": "Audit payout models"},
        }
        self.assertEqual(
            GuardDispatcher.run_pre_tool(
                {"toolCall": downgraded_call, "lastUserInput": "Fix payout flow for database models"}
            ),
            {"decision": "allow", "overwrite": {"Model": "inherit"}},
        )

    def test_parallel_read_batch_never_blocks_sibling_call(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            tcs = [{"name": "read_file", "args": {"Path": f'"/tmp/file_{x}.py"'}} for x in ("a", "b")]
            steps = [
                {"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Read both"},
                {"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": tcs},
                {"step_index": 3, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "A"},
            ]
            for s in steps:
                tf.write(json.dumps(s) + "\n")
        try:
            res_b = TokenEfficiencyPolicy.evaluate_read_file(
                {"Path": "/tmp/file_b.py"},
                {"transcriptPath": tpath, "stepIdx": 4, "lastUserInput": "Read both"},
            )
            self.assertTrue(res_b.allowed)
        finally:
            os.unlink(tpath)


class TestPortalSearchAndLiveProgressPolicies(unittest.TestCase):
    def test_ui_search_exhaustion_and_sidepanel_sdk_turn_boundaries(self) -> None:
        search_btn = 'button "\u05d7\u05e4\u05e9\u05d5 \u05e9\u05d9\u05e8\u05d5\u05ea" [ref_7]'
        lazy_claim = (
            "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u043b \u0432\u0435\u0441\u044c "
            "\u043a\u0430\u0431\u0438\u043d\u0435\u0442 - \u0442\u0430\u043a\u043e\u0433\u043e "
            "\u043f\u043e\u043b\u044f \u043d\u0435\u0442, \u0441\u0447\u0451\u0442 "
            "\u043f\u043e\u043c\u0435\u043d\u044f\u0442\u044c \u043d\u0435\u043b\u044c\u0437\u044f."
        )
        inbox_empty = "Proton Mail: \u043d\u043e\u0432\u044b\u0445 \u043f\u0438\u0441\u0435\u043c \u043d\u0435\u0442."
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name

        def run_stop(steps: list[dict[str, object]]) -> dict[str, object]:
            with open(tpath, "w", encoding="utf-8") as fh:
                for item in steps:
                    fh.write(json.dumps(item) + "\n")
            return TurnCompletionGate.evaluate_stop(
                {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "transcriptPath": tpath, "lastUserInput": "Check"}
            )

        read_tc = {"name": "call_mcp_tool", "args": {"ServerName": "chrome-bridge_local_chrome", "ToolName": "chrome_read_page"}}
        type_tc = {"name": "call_mcp_tool", "args": {"ServerName": "chrome-bridge_local_chrome", "ToolName": "chrome_type"}}
        detach_tc = {"name": "call_mcp_tool", "args": {"ServerName": "chrome-bridge_local_chrome", "ToolName": "chrome_detach"}}
        page_out = {"type": "GENERIC", "content": f"<untrusted_webpage_content>\n{search_btn}\n</untrusted_webpage_content>"}
        try:
            base = [
                {"source": "SYSTEM_SDK", "type": "USER_INPUT", "content": "Check portal"},
                {"type": "PLANNER_RESPONSE", "content": "Checking.", "tool_calls": [read_tc]},
                page_out,
                {"type": "PLANNER_RESPONSE", "content": "Detaching.", "tool_calls": [detach_tc]},
            ]
            blocked = run_stop(base + [{"type": "PLANNER_RESPONSE", "content": lazy_claim}])
            self.assertEqual(blocked.get("decision"), "continue")
            self.assertIn("UI SEARCH EXHAUSTION GATE", str(blocked.get("reason")))

            after_search = run_stop(
                base[:3]
                + [{"type": "PLANNER_RESPONSE", "content": "Searching.", "tool_calls": [type_tc, detach_tc]}]
                + [{"type": "PLANNER_RESPONSE", "content": lazy_claim}]
            )
            self.assertEqual(after_search.get("decision"), "allow")
            self.assertEqual(run_stop(base + [{"type": "PLANNER_RESPONSE", "content": inbox_empty}]).get("decision"), "allow")
        finally:
            os.unlink(tpath)

    def test_blocks_silent_ssh_heredoc_polls_muted_waits_and_silent_task_wakeups(self) -> None:
        ssh_poll = (
            "ssh deploy@203.0.113.10 'bash -s' <<'REMOTE_EOF'\n"
            "while [ ! -f /tmp/t_full.done ]; do\n  sleep 20\ndone\nREMOTE_EOF"
        )
        self.assertFalse(ShellCommandPolicy.evaluate(ssh_poll, "Run staging gate").allowed)

        muted_wait = (
            "ssh deploy@203.0.113.10 'bash -s' <<'REMOTE_EOF'\n"
            "nohup sh /tmp/run.sh >/dev/null 2>&1 &\npid=$!\nwait \"$pid\"\nREMOTE_EOF"
        )
        self.assertFalse(ShellCommandPolicy.evaluate(muted_wait, "Run staging gate").allowed)

        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tf:
            tpath = tf.name
            for item in (
                {"type": "PLANNER_RESPONSE", "content": "Running.", "tool_calls": [{"name": "run_command"}]},
                {"type": "SYSTEM_MESSAGE", "content": "Background task completed."},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "read_file"}]},
            ):
                tf.write(json.dumps(item) + "\n")
        try:
            # Silent continuation after a task wakeup is allowed: blocking it cost a full re-invocation per hit
            self.assertTrue(DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath}).allowed)
            with open(tpath, "w", encoding="utf-8") as fh:
                for item in (
                    {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "read_file"}]},
                ):
                    fh.write(json.dumps(item) + "\n")
            first_silent = DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath})
            self.assertFalse(first_silent.allowed)
            self.assertIn("DIALOGUE GATE", first_silent.reason)
            with open(tpath, "w", encoding="utf-8") as fh:
                for item in (
                    {"type": "PLANNER_RESPONSE", "content": "Plan ready.", "tool_calls": [{"name": "exit_plan_mode"}]},
                    {"type": "SYSTEM_MESSAGE", "content": "Plan mode is off: this turn runs on the execution model."},
                    {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "read_file"}]},
                ):
                    fh.write(json.dumps(item) + "\n")
            self.assertTrue(DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath}).allowed)
        finally:
            os.unlink(tpath)

    def test_ecosystem_parity_gate_blocks_narrow_non_heic_whitelists(self) -> None:
        narrow_js = "const SUPPORTED_ATTACHMENT_EXTENSIONS = new Set(['.png', '.jpg', '.webp', '.pdf']);\n"
        v_js = FileAuthoringPolicy.evaluate("/app/constants.js", narrow_js)
        self.assertFalse(v_js.allowed)
        self.assertIn("ECOSYSTEM PARITY GATE", v_js.reason)

        narrow_py = "ALLOWED_IMAGE_EXTS = {'.png', '.jpeg', '.webp'}\n"
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/uploads.py", narrow_py).allowed)

        narrow_html = '<input type="file" accept="image/png, image/jpeg, image/webp">\n'
        self.assertFalse(FileAuthoringPolicy.evaluate("/app/form.html", narrow_html).allowed)

        wide_js = "const SUPPORTED_ATTACHMENT_EXTENSIONS = new Set(['.png', '.jpg', '.heic', '.heif', '.avif']);\n"
        self.assertTrue(FileAuthoringPolicy.evaluate("/app/constants.js", wide_js).allowed)
        self.assertTrue(
            FileAuthoringPolicy.evaluate("/app/form.html", '<input type="file" accept="image/*">\n').allowed
        )

    def test_git_diff_scoping_ignores_untouched_legacy_functions_and_high_context_breaker(self) -> None:
        gemini_root = os.path.expanduser("~/.gemini")
        with tempfile.TemporaryDirectory(dir=gemini_root) as repo:
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            legacy_fn = "def old_view():\n" + "".join(f"    v_{i} = {i}\n" for i in range(155)) + "    return v_0\n"
            mod = os.path.join(repo, "legacy_views.py")
            with open(mod, "w", encoding="utf-8") as fh:
                fh.write("def helper():\n    return 1\n\n" + legacy_fn)
            subprocess.run(["git", "add", "legacy_views.py"], cwd=repo, check=True)
            subprocess.run(
                ["git", "-c", "user.name=Dev", "-c", "user.email=d@x", "commit", "-q", "-m", "init"],
                cwd=repo,
                check=True,
            )
            with open(mod, "w", encoding="utf-8") as fh:
                fh.write("def helper():\n    return 2\n\n" + legacy_fn)
            self.assertIsNone(AstAndVulnerabilityScanner.audit_files([mod]))


class TestProgressiveCardArchitectureV5(unittest.TestCase):
    def test_semantic_zero_overlap_and_brittle_trap_resistance(self) -> None:
        from campaign_policy import CampaignExecutionPolicy
        from card_retriever import CardRetriever, TranscriptWindowContext, load_all_cards
        from root_cause_policy import RootCausePolicy

        cards = load_all_cards()
        self.assertEqual(len(cards), 22)
        self.assertEqual(len({c.card_id for c in cards}), 22)

        semantic_pairs = (
            ("Our collector gets blocked after fifty requests by login walls", "pool-scheduling-antiban"),
            ("After an upgrade keeping /data, the health check disabled every healthy node", "verifier-3state-hysteresis"),
            ("It typed the country name into the country picker and repeated +1 in the phone input", "web-form-combobox-phone"),
            ("Don't you have access to Chrome? Why ask me what the page showed?", "browser-live-verification"),
            (
                "Give a non-technical friend a recovery tool that still works after disconnecting the internet",
                "target-runtime-resilience",
            ),
        )
        for prompt, expected_id in semantic_pairs:
            ranked = CardRetriever.score_cards(prompt, prompt)
            top_ids = [c.card_id for _s, c in ranked[:3]]
            self.assertIn(expected_id, top_ids, f"Semantic miss for '{prompt}': {top_ids}")

        for trap in (
            "Should I use continue or break inside this Python loop?",
            "Explain how git rebase --continue works",
            "Search for an item in a binary tree",
            "All unit tests pass locally",
            "\u041a\u0442\u043e \u044d\u0442\u043e \u0438 \u0447\u0451 \u0445\u043e\u0442\u044f\u0442?",
        ):
            self.assertFalse(CampaignExecutionPolicy.is_exhaustive_execution_prompt(trap), trap)
            out = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": trap})
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"] if out.get("injectSteps") else ""
            self.assertNotIn("[CARD:campaign-", msg)

        ctx = TranscriptWindowContext(
            prev_user_input="X.509 CRL attestation check caused false positive lockouts",
            recent_files=["attestation_guard.py"],
        )
        rich_q = CardRetriever.build_rich_query("Fix it now", ctx)
        top_followup = [c.card_id for _s, c in CardRetriever.score_cards("Fix it now", rich_q)]
        self.assertIn("verifier-3state-hysteresis", top_followup)

    def test_multi_turn_deduplication_checkpoint_reset_action_triggers_and_miss_log(self) -> None:
        from root_cause_policy import RootCausePolicy

        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "dedup.jsonl")
            p1 = "Our scraper hits 429 rate limits on a single exit; wire the SOCKS5 pool"
            with open(tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": p1}) + "\n")

            r1 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": p1, "transcriptPath": tpath})
            m1 = r1["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[CARD:core-kernel]", m1)
            self.assertIn("[CARD:pool-scheduling-antiban]", m1)

            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": m1}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Wired pool."}) + "\n")
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Tune scraper jitter"}) + "\n")

            # Turn 2: both core-kernel and pool-scheduling-antiban are already active -> 0 duplicate injections
            r2 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "Tune scraper jitter", "transcriptPath": tpath})
            self.assertEqual(r2, {})

            # Mid-turn action trigger (invocationNum == 1) when editing a .css file
            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Updating styles.",
                            "tool_calls": [{"name": "edit_file", "args": {"Path": '"/app/ui/panel.css"'}}],
                        }
                    )
                    + "\n"
                )
            mid1 = RootCausePolicy.evaluate_pre_invocation(
                {"invocationNum": 1, "lastUserInput": "Tune scraper jitter", "transcriptPath": tpath}
            )
            mid_msg = mid1["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[CARD:ui-preserve-proportions-qa]", mid_msg)

            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": mid_msg}) + "\n")
            mid2 = RootCausePolicy.evaluate_pre_invocation(
                {"invocationNum": 2, "lastUserInput": "Tune scraper jitter", "transcriptPath": tpath}
            )
            self.assertEqual(mid2, {})

            # After CHECKPOINT compaction, cards re-hydrate cleanly on the next relevant turn
            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "CHECKPOINT", "content": "summary"}) + "\n")
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": p1}) + "\n")
            r_post_cp = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": p1, "transcriptPath": tpath})
            self.assertIn("[CARD:pool-scheduling-antiban]", r_post_cp["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Stop-hook card-miss logger writes JSONL miss only when the violated gate's card was absent
            miss_log = os.path.join(tmp, "misses.jsonl")
            stop_tr = os.path.join(tmp, "stop_miss.jsonl")
            with open(stop_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Tweak button"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Edited.",
                            "tool_calls": [
                                {"name": "write_file", "args": {"Path": '"/Users/dev/app/components/Btn.tsx"'}},
                                {"name": "run_command", "args": {"CommandLine": '"npm test"'}},
                            ],
                        }
                    )
                    + "\n"
                )
            old_env = os.environ.get("SENIOR_STANDARDS_MISS_LOG")
            os.environ["SENIOR_STANDARDS_MISS_LOG"] = miss_log
            try:
                res_stop = GuardDispatcher.run_stop(
                    {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "transcriptPath": stop_tr, "lastUserInput": "Tweak button"}
                )
                self.assertEqual(res_stop.get("decision"), "continue")
                with open(miss_log, "r", encoding="utf-8") as fh:
                    logged = [json.loads(line) for line in fh if line.strip()]
                self.assertEqual(len(logged), 1)
                self.assertEqual(logged[0]["missed_card"], "ui-preserve-proportions-qa")
            finally:
                if old_env is None:
                    os.environ.pop("SENIOR_STANDARDS_MISS_LOG", None)
                else:
                    os.environ["SENIOR_STANDARDS_MISS_LOG"] = old_env

    def test_ssh_keepalive_autoinjection_and_background_task_watchdog_gate(self) -> None:
        raw_chain = (
            'python3 -m flake8 && \\\n'
            'rsync -az -e "ssh -i $HOME/.ssh/vps -o ConnectTimeout=15" app/ deploy@198.51.100.20:/srv/app/ && \\\n'
            'ssh -i "$HOME/.ssh/vps" -o ConnectTimeout=15 deploy@198.51.100.20 "sh /tmp/run_tests.sh"'
        )
        pre_out = GuardDispatcher.run_pre_tool(
            {
                "toolCall": {"name": "run_command", "args": {"CommandLine": raw_chain}},
                "lastUserInput": "Run staging tests",
            }
        )
        self.assertEqual(pre_out["decision"], "allow")
        rewritten = pre_out["overwrite"]["CommandLine"]
        self.assertEqual(rewritten.count("ServerAliveInterval=15"), 2)
        self.assertEqual(pre_out["overwrite"]["NotificationTimeoutSeconds"], 90)

        # Benign commit message or existing ServerAliveInterval is never touched
        commit_out = GuardDispatcher.run_pre_tool(
            {
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git commit -m 'ssh timeout fix'"}},
                "lastUserInput": "Commit",
            }
        )
        self.assertNotIn("overwrite", commit_out)

        # Bounded one-shot schedule watchdog with TimerCondition is allowed without user 'timer' keyword
        self.assertTrue(
            ShellCommandPolicy.evaluate_schedule(
                {"DurationSeconds": 90, "TimerCondition": "conv-1/task-1955", "Prompt": "Watchdog check"},
                "Prepare release",
            ).allowed
        )
        self.assertFalse(
            ShellCommandPolicy.evaluate_schedule(
                {"DurationSeconds": 90, "TimerCondition": "never", "Prompt": "Unconditioned timer"},
                "Prepare release",
            ).allowed
        )

        # Stop-hook BACKGROUND TASK WATCHDOG GATE reproduces exact post-90s-wakeup dead-zone
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "bg_watchdog.jsonl")
            base_steps = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Run full release gate"},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Starting test gate.",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"ssh srv test"'}}],
                },
                {
                    "type": "GENERIC",
                    "content": "Tool is running as a background task with task id: conv-1/task-1955\n",
                },
                {"type": "PLANNER_RESPONSE", "content": "Waiting for task-1955."},
            ]
            with open(tpath, "w", encoding="utf-8") as fh:
                for s in base_steps:
                    fh.write(json.dumps(s) + "\n")

            # Initial backgrounding: built-in 90s NotificationTimeoutSeconds is still armed -> allow
            r_init = TurnCompletionGate.evaluate_stop(
                {"terminationReason": "NO_TOOL_CALL", "fullyIdle": False, "transcriptPath": tpath}
            )
            self.assertEqual(r_init["decision"], "allow")

            # 90s wakeup fires -> agent checks status (RUNNING) and tries to sleep without schedule -> BLOCKED!
            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "SYSTEM_MESSAGE",
                            "content": "[Message] timestamp=2026-12-16T09:01:03Z sender=conv-1/task-1955 priority=HIGH content=Background command is still running after 90s: ssh srv test",
                        }
                    )
                    + "\n"
                )
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Checking task-1955.",
                            "tool_calls": [{"name": "manage_task", "args": {"Action": '"status"', "TaskId": '"conv-1/task-1955"'}}],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "content": "Task: conv-1/task-1955\nStatus: RUNNING\n"}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Still running, waiting."}) + "\n")

            r_unmonitored = TurnCompletionGate.evaluate_stop(
                {"terminationReason": "NO_TOOL_CALL", "fullyIdle": False, "transcriptPath": tpath}
            )
            self.assertEqual(r_unmonitored["decision"], "continue")
            self.assertIn("BACKGROUND TASK WATCHDOG GATE", r_unmonitored["reason"])

            # Once schedule(DurationSeconds=90, TimerCondition='conv-1/task-1955') is armed -> allow!
            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Arming 90s watchdog.",
                            "tool_calls": [
                                {
                                    "name": "schedule",
                                    "args": {
                                        "DurationSeconds": 90,
                                        "TimerCondition": '"conv-1/task-1955"',
                                        "Prompt": '"Watchdog check on task-1955"',
                                    },
                                }
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "Scheduled."}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Watchdog armed, waiting."}) + "\n")

            r_armed = TurnCompletionGate.evaluate_stop(
                {"terminationReason": "NO_TOOL_CALL", "fullyIdle": False, "transcriptPath": tpath}
            )
            self.assertEqual(r_armed["decision"], "allow")

    def test_evidence_coverage_gate_and_card_injection_is_not_a_task_wakeup(self) -> None:
        from evidence_coverage_policy import EvidenceCoveragePolicy

        def nav(route: str) -> dict[str, object]:
            arg = json.dumps(json.dumps({"tabId": 1, "url": f"https://app.example.com{route}"}))
            return {"name": "call_mcp_tool", "args": {"ToolName": '"chrome_navigate"', "Arguments": arg}}

        hover = {"name": "call_mcp_tool", "args": {"ToolName": '"chrome_move_cursor"', "Arguments": json.dumps('{"tabId":1}')}}
        edits = [{"name": "edit_file", "args": {"Path": f'"/srv/app/templates/page_{i}.html"'}} for i in range(12)]
        claim = "\u0412\u0441\u0451 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043e \u0432\u0436\u0438\u0432\u0443\u044e \u043d\u0430 1440px \u0438 390px."
        steps = [
            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Speed up the site"},
            {"type": "PLANNER_RESPONSE", "content": "Editing.", "tool_calls": edits},
            {"type": "PLANNER_RESPONSE", "content": "Checking.", "tool_calls": [nav("/u/alice/"), hover]},
            {"type": "PLANNER_RESPONSE", "content": claim},
        ]
        issue = EvidenceCoveragePolicy.verify(steps)
        self.assertIn("EVIDENCE COVERAGE GATE", issue or "")

        disclosed_text = claim + " \u041d\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043e: /search/, /blinks/."
        self.assertIsNone(EvidenceCoveragePolicy.verify(steps[:-1] + [{"type": "PLANNER_RESPONSE", "content": disclosed_text}]))

        sweep: list[dict[str, object]] = []
        for route in ("/u/alice/", "/p/abc12345def/", "/search/?q=x", "/blinks/"):
            sweep.extend([nav(route), hover])
        covered = steps[:2] + [{"type": "PLANNER_RESPONSE", "content": "Sweep.", "tool_calls": sweep}] + steps[-1:]
        self.assertIsNone(EvidenceCoveragePolicy.verify(covered))

        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "card_wakeup.jsonl")
            with open(tpath, "w", encoding="utf-8") as fh:
                for item in (
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Fix layout"},
                    {"type": "PLANNER_RESPONSE", "content": "Editing styles.", "tool_calls": [{"name": "edit_file"}]},
                    {"type": "GENERIC", "content": "Applied."},
                    {"type": "SYSTEM_MESSAGE", "content": "Injected by a PreInvocation hook:\n[CARD:ui-preserve-proportions-qa] body"},
                    {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "read_file"}]},
                ):
                    fh.write(json.dumps(item) + "\n")
            self.assertTrue(DialoguePolicy.evaluate_pre_tool({"transcriptPath": tpath}).allowed)

    def test_bare_continue_resumes_latest_task_and_truncated_fields_are_rehydrated(self) -> None:
        from campaign_policy import CampaignExecutionPolicy
        from models import rehydrate_truncated_steps

        campaign = "Apply to every matching job non-stop on all portals until rate limited, 100 applications today"
        cont = "\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439"
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "transcript.jsonl")

            def write(prompts: list[str]) -> None:
                with open(tpath, "w", encoding="utf-8") as fh:
                    for p in prompts:
                        fh.write(json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": p}) + "\n")

            write([campaign, cont])
            self.assertTrue(CampaignExecutionPolicy.is_active_exhaustive_session(cont, tpath))
            write([campaign, "Audit our rule files and fix every contradiction you find in them", cont])
            self.assertFalse(CampaignExecutionPolicy.is_active_exhaustive_session(cont, tpath))

            full_reply = "Verified /u/a only. " + "x" * 3000 + " Not verified: /search/."
            with open(os.path.join(tmp, "transcript_full.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 7, "type": "PLANNER_RESPONSE", "content": full_reply}) + "\n")
            compact = [{"step_index": 7, "type": "PLANNER_RESPONSE", "content": full_reply[:2600], "truncated_fields": ["content"]}]
            restored = rehydrate_truncated_steps(compact, tpath)
            self.assertTrue(restored[0]["content"].endswith("Not verified: /search/."))

    def test_v6_diff_scoping_lexical_comments_and_post_edit_growth(self) -> None:
        from evidence_coverage_policy import EvidenceCoveragePolicy
        from hallucination_guard import LongFileReadGuard
        from models import is_background_worker_agent

        cyr_open = "\u041e\u0442\u043a\u0440\u044b\u0442\u044c"
        cyr_tag = "#\u043d\u043e\u0432\u043e\u0441\u0442\u0438"
        self.assertTrue(
            FileAuthoringPolicy.evaluate(
                "/app/ui/Filter.tsx",
                f'export const F = () => <Select label="https://t.me/bot {cyr_open}" />;\n',
            ).allowed
        )
        self.assertFalse(
            FileAuthoringPolicy.evaluate("/app/ui/Filter.tsx", "export const F = () => <select />;\n").allowed
        )
        self.assertTrue(
            FileAuthoringPolicy.evaluate("/app/bot.py", f'TAG = "{cyr_tag}"\nURL = "https://x.io/{cyr_open}"\n').allowed
        )
        self.assertTrue(
            FileAuthoringPolicy.evaluate("/app/test_locale.py", f"# {cyr_open}\ndef test_ok():\n    assert True\n").allowed
        )

        gemini_root = os.path.expanduser("~/.gemini")
        with tempfile.TemporaryDirectory(dir=gemini_root) as tmp:
            mod = os.path.join(tmp, "growing_suite.py")
            added_block = "".join(f"Y_{i} = {i}\n" for i in range(180))
            with open(mod, "w", encoding="utf-8") as fh:
                fh.write("".join(f"X_{i} = {i}\n" for i in range(790)) + added_block)
            tr = os.path.join(tmp, "grow.jsonl")
            with open(tr, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(mod)}}],
                        }
                    )
                    + "\n"
                )
                fh.write(
                    json.dumps(
                        {
                            "type": "GENERIC",
                            "content": "Showing lines 1-790 of 790\nX_0 = 0\n",
                        }
                    )
                    + "\n"
                )
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {
                                    "name": "edit_file",
                                    "args": {"Path": json.dumps(mod), "Target": "X_789 = 789\n", "Replacement": "X_789 = 789\n" + added_block},
                                }
                            ],
                        }
                    )
                    + "\n"
                )
            self.assertTrue(LongFileReadGuard.evaluate_edit(mod, {"transcriptPath": tr}).allowed)

            legacy_file = os.path.join(tmp, "legacy_ops.py")
            legacy_body = (
                "def helper():\n    return 2\n\n"
                "def untouched_legacy():\n"
                "    try:\n        x = 1\n    except Exception:\n        pass\n"
                + "".join(f"    v_{i} = {i}\n" for i in range(150))
            )
            with open(legacy_file, "w", encoding="utf-8") as fh:
                fh.write(legacy_body)
            stop_tr = os.path.join(tmp, "stop_legacy.jsonl")
            with open(stop_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Update helper"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Updating helper and running check.",
                            "tool_calls": [
                                {
                                    "name": "edit_file",
                                    "args": {
                                        "Path": legacy_file,
                                        "Target": "def helper():\n    return 1",
                                        "Replacement": "def helper():\n    return 2",
                                    },
                                },
                                {"name": "run_command", "args": {"CommandLine": "python3 -V"}},
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Updated helper."}) + "\n")
            res_stop = TurnCompletionGate.evaluate_stop(
                {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "transcriptPath": stop_tr, "lastUserInput": "Update helper"}
            )
            self.assertEqual(res_stop.get("decision"), "allow", res_stop)

            big_worker_tr = os.path.join(tmp, "worker_big.jsonl")
            with open(big_worker_tr, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 0,
                            "source": "USER_EXPLICIT",
                            "type": "USER_INPUT",
                            "content": ("A" * 9000) + "\nWhen you are done, call the finish tool with your result.",
                        }
                    )
                    + "\n"
                )
            self.assertTrue(is_background_worker_agent("short", big_worker_tr))

        be_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "edit_file", "args": {"Path": f'"/srv/api/services/svc_{i}.ts"'}} for i in range(5)],
            },
            {"type": "PLANNER_RESPONSE", "content": "Everything works and is fully verified."},
        ]
        self.assertIsNone(EvidenceCoveragePolicy.verify(be_steps))

        from slash_command_router import SlashCommandAutoRouter
        from turn_diff_tracker import is_project_ui_file

        self.assertFalse(is_project_ui_file("/Users/dev/Downloads/service-api-documentation.html"))
        self.assertFalse(is_project_ui_file("/srv/ops/service/docs/api-reference.html"))
        self.assertTrue(is_project_ui_file("/srv/app/templates/docs.html"))
        self.assertTrue(is_project_ui_file("/srv/app/modal.html"))
        self.assertEqual(
            SlashCommandAutoRouter.build_auto_slash_directives(
                "Update one line", {}, latest_context_tokens=200000, active_skill_tags={"/compact"}
            ),
            [],
        )

    def test_v6_ai_footprint_ast_aliases_and_binary_stream_pipes(self) -> None:
        from ai_footprint_policy import AiFootprintPolicy

        self.assertFalse(
            AiFootprintPolicy.evaluate_shell_command('ssh deploy@198.51.100.10 "\ncd /srv/app\nclaude -p fix\n"').allowed
        )
        self.assertTrue(
            AiFootprintPolicy.evaluate_shell_command(
                'ssh deploy@198.51.100.10 "curl -s \'http://127.0.0.1:8000/items?cursor=0\'" '
                "> ~/.gemini/antigravity/brain/11111111-2222-3333/scratch/out.json"
            ).allowed
        )

        for clean_git in (
            "git ls-tree HEAD app/tailwind.config.js",
            "git config user.name",
            "gh release view v5.0.0 --repo user/antigravity-senior-standards",
            "git commit -m 'Fix CSS cursor pointer on pill buttons'",
            "cd /Users/dev/antigravity-senior-standards && git -c user.name='dev_person' commit -m 'Fix Gemini hook'",
        ):
            v = AiFootprintPolicy.evaluate_shell_command(clean_git)
            self.assertTrue(v.allowed, f"Unexpected GIT GATE block on '{clean_git}': {v.reason}")
        self.assertFalse(
            AiFootprintPolicy.evaluate_shell_command("git -c user.name='Claude' commit -m 'Clean'").allowed
        )

        svc_path = "/home/" + "app_svc_worker/service"
        self.assertTrue(
            AiFootprintPolicy.evaluate_file_write("/srv/ops/deploy.yml", f"working_dir: {svc_path}\n").allowed
        )

        self.assertTrue(ShellCommandPolicy.evaluate("jar tf app.jar | grep MainService").allowed)
        self.assertTrue(ShellCommandPolicy.evaluate("rsync -az --delete frontend/dist/ deploy@198.51.100.10:/var/www/dist/").allowed)
        self.assertFalse(ShellCommandPolicy.evaluate("rsync -az --delete app/ deploy@198.51.100.10:/srv/app/").allowed)

        gemini_root = os.path.expanduser("~/.gemini")
        with tempfile.TemporaryDirectory(dir=gemini_root) as tmp:
            p1 = os.path.join(tmp, "alias_cmdi.py")
            with open(p1, "w", encoding="utf-8") as fh:
                fh.write("from subprocess import run as r\ndef go(u):\n    r(f'ping {u}', shell=True)\n")
            self.assertIn("Command injection", AstAndVulnerabilityScanner.audit_files([p1]) or "")

            p2 = os.path.join(tmp, "far_pragma.py")
            with open(p2, "w", encoding="utf-8") as fh:
                fh.write("# security-ok\nx = 1\ny = 2\nz = eval(user_code)\n")
            self.assertIn("eval()", AstAndVulnerabilityScanner.audit_files([p2]) or "")

    def test_target_runtime_resilience_card_and_proxy_precheck_gates(self) -> None:
        from card_retriever import CardRetriever, TranscriptWindowContext

        ru_bat_prompt = (
            "\u041d\u0430\u043f\u0438\u0448\u0438 .bat \u0441\u043a\u0440\u0438\u043f\u0442 \u0434\u043b\u044f "
            "\u043f\u0435\u0440\u0435\u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0438 \u0432 "
            "\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u044b\u0439 \u0440\u0435\u0436\u0438\u043c "
            "\u0431\u0435\u0437 \u0438\u043d\u0442\u0435\u0440\u043d\u0435\u0442\u0430"
        )
        ranked_ru = [c.card_id for _s, c in CardRetriever.score_cards(ru_bat_prompt, ru_bat_prompt)]
        self.assertEqual(ranked_ru[0], "target-runtime-resilience")

        mid_ctx = TranscriptWindowContext(
            is_fresh_turn_0=False,
            current_turn_tool_calls=[
                {"name": "run_command", "args": {"CommandLine": "python3 gen.py > /tmp/cancel_safe_mode.bat"}}
            ],
        )
        self.assertIn(
            "target-runtime-resilience",
            [c.card_id for c in CardRetriever.match_action_triggered_cards(mid_ctx)],
        )

        bad_bat = "@echo off\nnet session >nul 2>&1\nif not %errorlevel%==0 exit /b 1\nbcdedit /deletevalue {current} safeboot\n"
        v_bad_bat = FileAuthoringPolicy.evaluate("/app/cancel_safe_mode.bat", bad_bat)
        self.assertFalse(v_bad_bat.allowed)
        self.assertIn("TARGET RUNTIME RESILIENCE GATE", v_bad_bat.reason)

        cyr_word = "\u041e\u0448\u0438\u0431\u043a\u0430"
        v_mojibake = FileAuthoringPolicy.evaluate("/app/notify.bat", f"@echo off\necho {cyr_word}\n")
        self.assertFalse(v_mojibake.allowed)
        self.assertIn("TARGET RUNTIME RESILIENCE GATE", v_mojibake.reason)
        self.assertTrue(
            FileAuthoringPolicy.evaluate("/app/notify.bat", f"@echo off\nchcp 65001 >nul\necho {cyr_word}\n").allowed
        )

        clean_bat = "@echo off\nbcdedit /deletevalue {current} safeboot >nul 2>&1\nfltmc >nul 2>&1\n"
        self.assertTrue(FileAuthoringPolicy.evaluate("/app/cancel_safe_mode.bat", clean_bat).allowed)

        gen_heredoc = (
            "python3 - <<'PY'\n"
            "open('/tmp/cancel_safe_mode.bat', 'w').write('@echo off\\r\\nnet session >nul 2>&1\\r\\n')\n"
            "PY"
        )
        v_gen = ShellCommandPolicy.evaluate(gen_heredoc)
        self.assertFalse(v_gen.allowed)
        self.assertIn("TARGET RUNTIME RESILIENCE GATE", v_gen.reason)
        self.assertTrue(
            ShellCommandPolicy.evaluate("git commit -m 'Block net session >nul in .bat recovery scripts'").allowed
        )

    def test_operator_autonomy_doc_sync_and_evidence_before_verdict_gates(self) -> None:
        from card_retriever import CardRetriever, TranscriptWindowContext
        from operator_autonomy_policy import OperatorAutonomyPolicy
        from turn_diff_tracker import TurnDiffTracker

        stop_prompt = "\u041c\u043e\u0436\u0435\u0448\u044c \u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0442\u044c \u0432\u0441\u0435 \u043c\u043e\u043d\u0438\u0442\u043e\u0440\u044b? \u0421\u0440\u043e\u0447\u043d\u043e."
        ranked_ops = [c.card_id for _s, c in CardRetriever.score_cards(stop_prompt, stop_prompt)]
        self.assertEqual(ranked_ops[0], "operator-autonomy-control")

        mid_api = TranscriptWindowContext(
            is_fresh_turn_0=False,
            current_turn_tool_calls=[
                {"name": "edit_file", "args": {"Path": "/srv/service/app/api.py", "Replacement": "@app.post('/tasks/stop-all')"}}
            ],
        )
        self.assertIn(
            "operator-autonomy-control",
            [c.card_id for c in CardRetriever.match_action_triggered_cards(mid_api)],
        )

        # 1. Raw DB surgery without self-service curl/CLI commands is blocked; with curl commands is allowed
        raw_db_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Freezing tasks.",
                "tool_calls": [
                    {
                        "name": "run_command",
                        "args": {"CommandLine": "docker exec worker-app python3 -c \"db.tasks.update_many({}, {'$set': {'active': False}})\""},
                    }
                ],
            },
            {
                "type": "PLANNER_RESPONSE",
                "content": "Stopped all 400 tasks. Snapshot saved in tasks_backup_table.",
            },
        ]
        ops_issue = OperatorAutonomyPolicy.verify(raw_db_steps, TurnDiffTracker(), stop_prompt)
        self.assertIn("OPERATOR AUTONOMY GATE", ops_issue or "")

        with_curl_steps = raw_db_steps[:-1] + [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Stopped all 400 tasks.\n- Stop: `curl -s -X POST http://127.0.0.1:8080/tasks/stop-all`\n- Start: `curl -s -X POST http://127.0.0.1:8080/tasks/start-all`",
            }
        ]
        self.assertIsNone(OperatorAutonomyPolicy.verify(with_curl_steps, TurnDiffTracker(), stop_prompt))

        # 2. Adding a new HTTP route without updating existing project API docs is blocked until docs are updated
        gemini_root = os.path.expanduser("~/.gemini")
        with tempfile.TemporaryDirectory(dir=gemini_root) as proj:
            docs_dir = os.path.join(proj, "docs")
            os.makedirs(docs_dir, exist_ok=True)
            doc_file = os.path.join(docs_dir, "api.md")
            with open(doc_file, "w", encoding="utf-8") as fh:
                fh.write("# Service API\n\n```bash\ncurl -s http://127.0.0.1:8080/tasks\n```\n")
            api_file = os.path.join(proj, "api.py")
            old_api = "@app.get('/tasks')\ndef list_tasks():\n    return []\n"
            new_api = old_api + "\n@app.post('/tasks/stop-all')\ndef stop_all():\n    return {'ok': True}\n"
            with open(api_file, "w", encoding="utf-8") as fh:
                fh.write(new_api)

            tracker = TurnDiffTracker()
            tracker.record_file_tool("edit_file", api_file, {"Target": old_api, "Replacement": new_api})
            route_steps = [{"type": "PLANNER_RESPONSE", "content": "Added /tasks/stop-all endpoint."}]
            doc_issue = OperatorAutonomyPolicy.verify(route_steps, tracker, "Add bulk stop endpoint")
            self.assertIn("OPERATOR AUTONOMY & DOC SYNC GATE", doc_issue or "")

            tracker.record_file_tool("edit_file", doc_file, {"Target": "/tasks", "Replacement": "/tasks\ncurl -X POST /tasks/stop-all"})
            self.assertIsNone(OperatorAutonomyPolicy.verify(route_steps, tracker, "Add bulk stop endpoint"))

        # 3. Premature top-line "everything works / safe to report" before evidence sections is blocked (1 -> 2 -> 3 enforced)
        premature_ru = (
            "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u043b \u0432\u0441\u044e \u0446\u0435\u043f\u043e\u0447\u043a\u0443 - "
            "**\u043c\u043e\u0436\u0435\u0448\u044c \u0441\u043f\u043e\u043a\u043e\u0439\u043d\u043e "
            "\u043e\u0442\u0447\u0438\u0442\u044b\u0432\u0430\u0442\u044c\u0441\u044f, \u0432\u0441\u0451 "
            "\u0438\u0434\u0451\u0442 \u0438\u0434\u0435\u0430\u043b\u044c\u043d\u043e.**\n\n"
            "### 1. Database\n- New records: 715, empty: 0, errors: 0.\n- All writers verified healthy.\n\n"
            "### 2. Worker\n- Queue depth: 0, restarts: 0, latency nominal.\n"
        )
        ev_issue = DialoguePolicy.verify_evidence_before_verdict([{"type": "PLANNER_RESPONSE", "content": premature_ru}])
        self.assertIn("EVIDENCE-BEFORE-VERDICT GATE", ev_issue or "")

        inductive_ok = (
            "### 1. Database\n- New records: 715, empty: 0, errors: 0.\n- All writers verified healthy.\n\n"
            "### 2. Worker\n- Queue depth: 0, restarts: 0, latency nominal.\n\n"
            "\u0412\u0441\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 "
            "\u0438\u0434\u0435\u0430\u043b\u044c\u043d\u043e - \u043c\u043e\u0436\u0435\u0448\u044c "
            "\u0441\u043f\u043e\u043a\u043e\u0439\u043d\u043e \u043e\u0442\u0447\u0438\u0442\u044b\u0432\u0430\u0442\u044c\u0441\u044f."
        )
        self.assertIsNone(DialoguePolicy.verify_evidence_before_verdict([{"type": "PLANNER_RESPONSE", "content": inductive_ok}]))

    def test_high_stakes_factual_precision_and_non_technical_block_trap_resistance(self) -> None:
        from factual_precision_policy import FactualPrecisionPolicy
        from root_cause_policy import RootCausePolicy

        legal_ru = (
            "\u041f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u044c \u043e\u0442\u0432\u0435\u0442 "
            "\u044e\u0440\u0438\u0441\u0442\u0443 \u0438 \u043e\u0431\u0440\u0430\u0449\u0435\u043d\u0438\u0435 "
            "\u043a \u043e\u043c\u0431\u0443\u0434\u0441\u043c\u0435\u043d\u0443 \u0438 "
            "\u0440\u0435\u0433\u0443\u043b\u044f\u0442\u043e\u0440\u0443 \u043f\u043e \u043d\u0430\u0448\u0435\u0439 "
            "\u0436\u0430\u043b\u043e\u0431\u0435 (\u0432 \u0442\u0435\u0447\u0435\u043d\u0438\u0435 3 \u0434\u043d\u0435\u0439 "
            "\u0434\u043e\u043b\u0433 \u043f\u043e\u0433\u0430\u0441\u044f\u0442)."
        )
        out_legal = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": legal_ru})
        msg_legal = out_legal["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("[CARD:high-stakes-factual-precision]", msg_legal)
        self.assertNotIn("[CARD:human-chat-voice]", msg_legal)

        # Everyday non-technical "cards were blocked" must NEVER misfire X.509 verifier-3state-hysteresis
        card_blocked_ru = (
            "\u041a\u0430\u0440\u0442\u044b \u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043b\u0438, "
            "\u0436\u0434\u0451\u043c \u043f\u043e\u043a\u0430 \u0441\u043f\u0438\u0448\u0435\u0442\u0441\u044f \u044d\u0442\u043e\u0442 \u0434\u043e\u043b\u0433!"
        )
        out_card = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": card_blocked_ru})
        msg_card = out_card["injectSteps"][0]["systemMessage"]["systemMessage"] if out_card.get("injectSteps") else ""
        self.assertNotIn("[CARD:verifier-3state-hysteresis]", msg_card)

        # Confabulated blanket denial in Russian or Hebrew is blocked on Stop when user never asserted it
        confab_reply = (
            "Drafted response (" + ("x" * 260) + "):\n"
            "\u05d1\u05d7\u05e9\u05d1\u05d5\u05df \u05d0\u05d9\u05df \u05d5\u05dc\u05d0 \u05d4\u05d9\u05d5 \u05e9\u05d5\u05dd \u05d4\u05dc\u05d5\u05d5\u05d0\u05d5\u05ea.\n"
            "\u041d\u0430 \u0441\u0447\u0451\u0442\u0435 \u043d\u0435\u0442 \u0438 \u043d\u0438\u043a\u043e\u0433\u0434\u0430 "
            "\u043d\u0435 \u0431\u044b\u043b\u043e \u043d\u0438\u043a\u0430\u043a\u0438\u0445 \u043a\u0440\u0435\u0434\u0438\u0442\u043e\u0432."
        )
        fp_issue = FactualPrecisionPolicy.verify([{"type": "PLANNER_RESPONSE", "content": confab_reply}], legal_ru)
        self.assertIn("HIGH-STAKES FACTUAL PRECISION GATE", fp_issue or "")

        # Precise disambiguated statement passes; user-dictated blanket denial also passes
        precise_reply = (
            "Drafted response (" + ("x" * 260) + "): The account carries no bank loan, only a pending card "
            "settlement request of 99.66 units covered 40x over by the positive checking balance."
        )
        self.assertIsNone(FactualPrecisionPolicy.verify([{"type": "PLANNER_RESPONSE", "content": precise_reply}], legal_ru))

        user_explicit_denial = legal_ru + " \u0423 \u043d\u0430\u0441 \u043d\u0435\u0442 \u0438 \u043d\u0438\u043a\u043e\u0433\u0434\u0430 \u043d\u0435 \u0431\u044b\u043b\u043e \u043a\u0440\u0435\u0434\u0438\u0442\u043e\u0432."
        self.assertIsNone(FactualPrecisionPolicy.verify([{"type": "PLANNER_RESPONSE", "content": confab_reply}], user_explicit_denial))

        # Post-compaction formal draft OR user factual challenge with ZERO inspection tool calls is blocked!
        with tempfile.TemporaryDirectory() as tmp:
            cp_tr = os.path.join(tmp, "compacted.jsonl")
            with open(cp_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "CHECKPOINT", "content": "lossy summary"}) + "\n")
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": legal_ru}) + "\n")
            pre_cp = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": legal_ru, "transcriptPath": cp_tr})
            self.assertIn("POST_COMPACTION_GROUND_TRUTH_MANDATE", pre_cp["injectSteps"][0]["systemMessage"]["systemMessage"])

            zero_tool_issue = FactualPrecisionPolicy.verify(
                [{"type": "PLANNER_RESPONSE", "content": precise_reply}],
                legal_ru,
                cp_tr,
                has_inspection_tool_call=False,
            )
            self.assertIn("POST-COMPACTION SOURCE RE-VERIFICATION GATE", zero_tool_issue or "")
            self.assertIsNone(
                FactualPrecisionPolicy.verify(
                    [{"type": "PLANNER_RESPONSE", "content": precise_reply}],
                    legal_ru,
                    cp_tr,
                    has_inspection_tool_call=True,
                )
            )

            challenge_ru = "\u0427\u0442\u043e \u0442\u044b \u043d\u0435\u0441\u0451\u0448\u044c?! \u041f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0441\u0432\u043e\u0451 \u043f\u0438\u0441\u044c\u043c\u043e!"
            chal_issue = FactualPrecisionPolicy.verify(
                [{"type": "PLANNER_RESPONSE", "content": precise_reply}],
                challenge_ru,
                has_inspection_tool_call=False,
            )
            self.assertIn("POST-COMPACTION SOURCE RE-VERIFICATION GATE", chal_issue or "")

            # Brand-new 1-turn self-contained text paste (0 checkpoints, 0 prior tools, 0 file refs) is NOT blocked
            fresh_tr = os.path.join(tmp, "fresh_turn1.jsonl")
            inline_paste = "\u041f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0433\u0440\u0430\u043c\u043c\u0430\u0442\u0438\u043a\u0443: Hello world, see you tomorrow."
            with open(fresh_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": inline_paste}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": precise_reply}) + "\n")
            self.assertIsNone(
                FactualPrecisionPolicy.verify(
                    [{"type": "PLANNER_RESPONSE", "content": precise_reply}],
                    inline_paste,
                    fresh_tr,
                    has_inspection_tool_call=False,
                )
            )

        # Backwards signed-before-unaware-send inversion AND unsourced "in that minute" micro-timing are blocked
        backwards_reply = (
            "Drafted response (" + ("x" * 240) + "): "
            "On 2026-12-21 he personally signed the complaint by hand. In the first call on 2026-12-21 "
            "he confirmed the events, and the only thing he did not know was that it had been sent."
        )
        inv_issue = FactualPrecisionPolicy.verify(
            [{"type": "PLANNER_RESPONSE", "content": backwards_reply}],
            legal_ru,
            has_inspection_tool_call=True,
        )
        self.assertIn("HIGH-STAKES FACTUAL PRECISION GATE", inv_issue or "")

        micro_reply = (
            "Drafted response (" + ("x" * 240) + "): "
            "\u0412 \u0442\u0443 \u043c\u0438\u043d\u0443\u0442\u0443 \u044f \u0443\u0436\u0435 \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u043b \u0437\u0430\u044f\u0432\u043a\u0443."
        )
        micro_issue = FactualPrecisionPolicy.verify(
            [{"type": "PLANNER_RESPONSE", "content": micro_reply}],
            legal_ru,
            has_inspection_tool_call=True,
        )
        self.assertIn("HIGH-STAKES FACTUAL PRECISION GATE", micro_issue or "")

        # High-context (>= 300K) session where post-CHECKPOINT primary-source reads already ran in active window
        with tempfile.TemporaryDirectory() as tmp2:
            hi_tr = os.path.join(tmp2, "high_ctx.jsonl")
            with open(hi_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "CHECKPOINT", "content": "summary"}) + "\n")
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Read primary"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Reading.",
                            "tool_calls": [{"name": "read_file", "args": {"Path": '"/doc.md"'}}],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": legal_ru}) + "\n")
            self.assertIsNone(
                FactualPrecisionPolicy.verify(
                    [{"type": "PLANNER_RESPONSE", "content": precise_reply}],
                    "\u041f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0445\u0440\u043e\u043d\u043e\u043b\u043e\u0433\u0438\u044e!",
                    hi_tr,
                    has_inspection_tool_call=False,
                    latest_tokens=345000,
                )
            )

    def test_compaction_memory_vault_recovers_amputated_turns_once_per_checkpoint(self) -> None:
        from compaction_vault import MAX_VAULT_UTF8_BYTES, CompactionMemoryVault
        from root_cause_policy import RootCausePolicy

        with tempfile.TemporaryDirectory() as tmp:
            tr = os.path.join(tmp, "transcript.jsonl")
            tr_full = os.path.join(tmp, "transcript_full.jsonl")
            giant_early = "<USER_REQUEST>\nInitial spec: " + ("A" * 18000) + "\n</USER_REQUEST>"
            rule_turn = (
                "<USER_REQUEST>\nNEVER expose internal API keys in client code and DO NOT delete "
                "legacy migration table users_v1.\n</USER_REQUEST>"
            )
            recent_turn = (
                "<USER_REQUEST>\nOn 2026-12-21 at 16:10 the signed 8-page filing was submitted "
                "in full awareness of dispatch.\n</USER_REQUEST>"
            )
            steps = [
                {"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": "2026-12-14T08:00:00Z", "content": giant_early},
                {
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "content": "Created spec.",
                    "tool_calls": [{"name": "write_file", "args": {"Path": '"/srv/app/spec_v2.md"'}}],
                },
                {"step_index": 15, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": "2026-12-17T19:41:00Z", "content": rule_turn},
                {"step_index": 42, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": "2026-12-21T16:11:00Z", "content": recent_turn},
                {
                    "step_index": 43,
                    "type": "PLANNER_RESPONSE",
                    "content": "Verified and recorded all 4 signed package attachments on disk with zero discrepancies across chapters 1-7 (" + ("x" * 120) + ").",
                },
                {"step_index": 50, "type": "CHECKPOINT", "content": "# User Requests\n1. Initial... <truncated 57167 bytes>"},
                {"step_index": 51, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439"},
            ]
            for path in (tr, tr_full):
                with open(path, "w", encoding="utf-8") as fh:
                    for item in steps:
                        fh.write(json.dumps(item, ensure_ascii=False) + "\n")

            # Turn 1 after CHECKPOINT (even on short "Continue"): injects vault once, strictly <= 24KB
            res1 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439", "transcriptPath": tr})
            msg1 = res1["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[COMPACTION_MEMORY_VAULT:cp=50]", msg1)
            self.assertIn("/srv/app/spec_v2.md", msg1)
            self.assertIn("NEVER expose internal API keys", msg1)
            self.assertIn("2026-12-21 at 16:10 the signed 8-page filing", msg1)
            self.assertIn("Verified and recorded all 4 signed package attachments", msg1)
            self.assertLessEqual(len(msg1.encode("utf-8")), MAX_VAULT_UTF8_BYTES + 2048)

            # Persist injected SYSTEM_MESSAGE; Turn 2..12 after CHECKPOINT 50 must inject ZERO duplicate vaults
            for path in (tr, tr_full):
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"step_index": 52, "type": "SYSTEM_MESSAGE", "content": msg1}) + "\n")
                    fh.write(json.dumps({"step_index": 53, "type": "PLANNER_RESPONSE", "content": "Continuing."}) + "\n")
                    fh.write(json.dumps({"step_index": 54, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "ok"}) + "\n")

            res2 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "ok", "transcriptPath": tr})
            self.assertEqual(res2, {})

            # Second CHECKPOINT at step 90 hydrates a fresh cp=90 vault once
            for path in (tr, tr_full):
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"step_index": 90, "type": "CHECKPOINT", "content": "truncated again"}) + "\n")
                    fh.write(json.dumps({"step_index": 91, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "ok"}) + "\n")
            res3 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "ok", "transcriptPath": tr})
            msg3 = res3["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[COMPACTION_MEMORY_VAULT:cp=90]", msg3)

    def test_stalled_action_gate_catches_expand_and_coordinated_verbs(self) -> None:
        from visual_qa_verifier import VisualAndReplyVerifier

        stalled = (
            "\u0420\u0430\u0441\u043a\u0440\u044b\u0432\u0430\u044e \u0441\u043f\u0438\u0441\u043e\u043a \u0438\u0437 4 "
            "\u0432\u043b\u043e\u0436\u0435\u043d\u0438\u0439 \u0438 \u0441\u0432\u0435\u0440\u044f\u044e \u043f\u043e\u043b\u043d\u044b\u0439 "
            "\u0442\u0435\u043a\u0441\u0442 \u0441 \u0444\u0430\u0439\u043b\u0430\u043c\u0438 \u043d\u0430 \u0434\u0438\u0441\u043a\u0435."
        )
        issue = VisualAndReplyVerifier.verify_non_empty_final_reply(
            [{"type": "PLANNER_RESPONSE", "content": stalled}]
        )
        self.assertIn("STALLED ACTION GATE", issue or "")

    def test_parent_session_memory_vault_hydrates_all_topics_once(self) -> None:
        from root_cause_policy import RootCausePolicy

        with tempfile.TemporaryDirectory() as tmp:
            p_uuid = "11111111-2222-3333-4444-555555555555"
            c_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            p_logs = os.path.join(tmp, "brain", p_uuid, ".system_generated", "logs")
            c_brain = os.path.join(tmp, "brain", c_uuid)
            c_logs = os.path.join(c_brain, ".system_generated", "logs")
            os.makedirs(p_logs, exist_ok=True)
            os.makedirs(c_logs, exist_ok=True)

            p_tr = os.path.join(p_logs, "transcript_full.jsonl")
            with open(p_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>Topic A: municipal sign case PNZ-101</USER_REQUEST>"}) + "\n")
                for i in range(2, 20):
                    fh.write(json.dumps({"step_index": i, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": f"<USER_REQUEST>Topic B mid-session milestone {i}: consumer claim order #67647 deadline Dec 31</USER_REQUEST>"}) + "\n")
                for i in range(20, 34):
                    fh.write(json.dumps({"step_index": i, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": f"<USER_REQUEST>Topic C late turn {i}: banking regulator filing #9001</USER_REQUEST>"}) + "\n")

            with open(os.path.join(c_brain, ".parent_session.json"), "w", encoding="utf-8") as fh:
                json.dump({"parentConversationId": p_uuid, "parentTranscriptPath": p_tr, "contextNotes": "Index: Topics A, B, C"}, fh)

            c_tr = os.path.join(c_logs, "transcript.jsonl")
            with open(c_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>What about Topic B?</USER_REQUEST>"}) + "\n")

            res = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "What about Topic B?", "transcriptPath": c_tr})
            injected = res["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[PARENT_SESSION_MEMORY_VAULT:parent=11111111]", injected)
            self.assertIn("Index: Topics A, B, C", injected)
            self.assertIn("consumer claim order #67647", injected)

            with open(c_tr, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 1, "type": "SYSTEM_MESSAGE", "content": injected}) + "\n")
                fh.write(json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Answered."}) + "\n")
                fh.write(json.dumps({"step_index": 3, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "ok"}) + "\n")
            res_next = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": "ok", "transcriptPath": c_tr})
            self.assertEqual(res_next, {})

    def test_autonomous_orchestration_terse_prod_expansion_and_stop_audit_gate(self) -> None:
        from autonomous_orchestration_policy import AutonomousOrchestrationPolicy
        from root_cause_policy import RootCausePolicy
        from slash_command_router import SlashCommandAutoRouter

        terse_ru = (
            "\u0412\u044b\u0432\u043e\u0434 \u0441\u0440\u0435\u0434\u0441\u0442\u0432 \u0442\u044b \u043d\u0435 "
            "\u043f\u0440\u043e\u0434\u0443\u043c\u0430\u043b! \u0421\u0434\u0435\u043b\u0430\u0439 \u0432\u0441\u0451 "
            "\u0433\u043e\u0442\u043e\u0432\u044b\u043c \u043f\u043e\u0434 \u043f\u0440\u043e\u0434."
        )
        out = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": terse_ru})
        injected = out["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("[CARD:autonomous-orchestration]", injected)
        self.assertIn("/teamwork", injected)

        compact_dirs = SlashCommandAutoRouter.build_auto_slash_directives(
            "Check order status", {}, latest_context_tokens=210000
        )
        compact_blob = "\n".join(compact_dirs)
        self.assertIn("offload multi-file codebase exploration", compact_blob)
        self.assertNotIn("do NOT spawn long-running subagents", compact_blob)

        # 1. Single-file pointed edit runs solo with zero Stop-gate friction
        one_file_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Updated helper.",
                "tool_calls": [
                    {"name": "edit_file", "args": {"Path": '"/Users/dev/app/utils/format_date.py"'}},
                    {"name": "run_command", "args": {"CommandLine": '"pytest -q"'}},
                ],
            },
            {"type": "PLANNER_RESPONSE", "content": "Helper updated and verified."},
        ]
        self.assertIsNone(
            AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                one_file_steps, ["/Users/dev/app/utils/format_date.py"], "Fix date helper"
            )
        )

        # 2. High-stakes 2-file financial/auth diff without post-edit subagent audit is blocked, then allowed after audit
        payout_files = ["/Users/dev/app/finance/wallet.py", "/Users/dev/app/finance/payout_service.py"]
        solo_payout_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Editing wallet and payout modules.",
                "tool_calls": [
                    {"name": "edit_file", "args": {"Path": json.dumps(payout_files[0])}},
                    {"name": "edit_file", "args": {"Path": json.dumps(payout_files[1])}},
                    {"name": "run_command", "args": {"CommandLine": '"pytest -q"'}},
                ],
            },
            {"type": "PLANNER_RESPONSE", "content": "Payouts ready."},
        ]
        hs_issue = AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
            solo_payout_steps, payout_files, terse_ru
        )
        self.assertIn("ADVERSARIAL SUBAGENT AUDIT GATE", hs_issue or "")

        audited_payout_steps = [
            solo_payout_steps[0],
            {
                "type": "PLANNER_RESPONSE",
                "content": "Running independent adversarial audit.",
                "tool_calls": [
                    {
                        "name": "invoke_subagent",
                        "args": {"TypeName": '"principal-auditor"', "Model": '"inherit"', "Prompt": '"Audit diff"'},
                    }
                ],
            },
            {"type": "PLANNER_RESPONSE", "content": "Payouts audited and verified."},
        ]
        self.assertIsNone(
            AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                audited_payout_steps, payout_files, terse_ru
            )
        )

        # 3. Multi-module (>= 5 non-test code files) solo implementation is blocked unless subagents run or user opts out
        five_files = [f"/Users/dev/app/modules/svc_{i}.py" for i in range(5)]
        solo_five_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Editing 5 service modules.",
                "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(p)}} for p in five_files]
                + [{"name": "run_command", "args": {"CommandLine": '"pytest -q"'}}],
            },
            {"type": "PLANNER_RESPONSE", "content": "All 5 modules updated."},
        ]
        mf_issue = AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
            solo_five_steps, five_files, "Build notification pipeline"
        )
        self.assertIn("ADVERSARIAL SUBAGENT AUDIT GATE", mf_issue or "")
        self.assertIsNone(
            AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                solo_five_steps, five_files, "Build notification pipeline without subagents"
            )
        )

        # 4. Adversarial regression checks: Q&A immunity, pre-edit subagent bypass blocked, errored subagent blocked,
        # relative cwd paths resolved, Go *_test.go & wallet-named repo root ignored, dative RU prose allowed,
        # unclosed <USER_REQUEST> ReDoS O(N), parent-vault path traversal rejected, post-CHECKPOINT worker preserved.
        for qa_prompt in (
            "Is this script production-ready?",
            "Why did our Docker build fail after the SSO config change?",
            "\u0421\u0434\u0435\u043b\u0430\u0439 \u043a\u043d\u043e\u043f\u043a\u0443 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u0438\u044f \u0434\u043e \u0443\u043c\u0430",
        ):
            self.assertIsNone(AutonomousOrchestrationPolicy.build_subsystem_orchestration_directive(qa_prompt), qa_prompt)

        pre_edit_sub_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Early research.",
                "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"research"', "Prompt": '"Check"'}}],
            },
            solo_payout_steps[0],
            {
                "type": "SYSTEM_MESSAGE",
                "content": "sender=11111111-2222-3333-4444-555555555555 early reply",
            },
            {
                "type": "PLANNER_RESPONSE",
                "content": "Denied audit.",
                "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"principal-auditor"', "Prompt": '"Audit"'}}],
            },
            {"type": "GENERIC", "status": "ERROR", "content": "denied by pre-tool hook"},
            {"type": "PLANNER_RESPONSE", "content": "Done."},
        ]
        self.assertIn(
            "ADVERSARIAL SUBAGENT AUDIT GATE",
            AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                pre_edit_sub_steps, payout_files, terse_ru
            )
            or "",
        )

        # Relative Path edits resolved against cwd match modified_files cleanly
        rel_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Relative edits.",
                "tool_calls": [
                    {"name": "edit_file", "args": {"Path": '"finance/wallet.py"'}},
                    {"name": "edit_file", "args": {"Path": '"finance/payout_service.py"'}},
                ],
            },
            {
                "type": "PLANNER_RESPONSE",
                "content": "Post-edit audit.",
                "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"principal-auditor"', "Prompt": '"Audit"'}}],
            },
            {"type": "PLANNER_RESPONSE", "content": "Verified."},
        ]
        self.assertIsNone(
            AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                rel_steps, payout_files, terse_ru, cwd="/Users/dev/app"
            )
        )

        # Non-Python *_test.go and wallet-named repo root folder never false-trigger high-stakes gate
        self.assertIsNone(
            AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                solo_payout_steps,
                ["/Users/dev/my-wallet-app/src/theme.ts", "/Users/dev/my-wallet-app/src/auth_test.go"],
                "Update theme",
                cwd="/Users/dev/my-wallet-app",
            )
        )

        # Russian dative prepositional nouns and user-approval waits are NOT stalled actions
        from visual_qa_verifier import VisualAndReplyVerifier

        for clean_ru_reply in (
            "\u0412\u0441\u0435 18 \u0442\u0435\u0441\u0442\u043e\u0432 \u0437\u0435\u043b\u0451\u043d\u044b\u0435. \u0421\u0435\u0440\u0432\u0438\u0441 \u0433\u043e\u0442\u043e\u0432 \u043a \u0441\u0431\u043e\u0440\u043a\u0435 \u0438 \u0434\u0435\u043f\u043b\u043e\u044e.",
            "\u0421\u043a\u0430\u0436\u0438 \u043e\u043a, \u0438 \u0441\u0440\u0430\u0437\u0443 \u0437\u0430\u043f\u0443\u0449\u0443 \u043c\u0438\u0433\u0440\u0430\u0446\u0438\u044e \u043d\u0430 \u043f\u0440\u043e\u0434.",
        ):
            self.assertIsNone(
                VisualAndReplyVerifier.verify_non_empty_final_reply(
                    [{"type": "PLANNER_RESPONSE", "content": clean_ru_reply}], "Deploy check"
                ),
                clean_ru_reply,
            )

        # Unclosed <USER_REQUEST> runs in O(N) (< 15ms on 20,000 spaces) and outside-brain parent traversal is rejected
        from compaction_vault import CompactionMemoryVault
        from models import is_background_worker_agent

        t0 = time.perf_counter()
        rec_unclosed = CompactionMemoryVault._extract_user_record(
            {"source": "USER_EXPLICIT", "content": "<USER_REQUEST>" + (" " * 20000) + "real text"}, 1
        )
        self.assertIsNotNone(rec_unclosed)
        self.assertLess((time.perf_counter() - t0) * 1000.0, 50.0)

        with tempfile.TemporaryDirectory() as tmp:
            outside_file = os.path.join(tmp, "outside_secret.jsonl")
            with open(outside_file, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "secret"}) + "\n")
            c_uid = "bbbbbbbb-2222-3333-4444-555555555555"
            c_dir = os.path.join(tmp, "brain", c_uid)
            c_logs = os.path.join(c_dir, ".system_generated", "logs")
            os.makedirs(c_logs, exist_ok=True)
            with open(os.path.join(c_dir, ".parent_session.json"), "w", encoding="utf-8") as fh:
                json.dump({"parentConversationId": "evil", "parentTranscriptPath": outside_file}, fh)
            c_tr = os.path.join(c_logs, "transcript.jsonl")
            with open(c_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 0, "type": "CHECKPOINT", "content": "compacted worker"}) + "\n")
            self.assertEqual(CompactionMemoryVault.build_parent_session_vault(c_tr), "")

            with open(os.path.join(c_logs, "transcript_full.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 0,
                            "type": "SYSTEM_MESSAGE",
                            "content": "[Message] sender=11111111-2222-3333-4444-555555555555 task",
                        }
                    )
                    + "\n"
                )
            self.assertTrue(is_background_worker_agent("continue", c_tr))

        # 5. Universal Form Psychology DOM Geometry Auditor checks (22 defect metrics, <= 650 lines)
        import struct

        auditor_js_path = os.path.join(PLUGIN_DIR, "skills", "product-ui-ux-qa", "scripts", "audit_dom_geometry.js")
        with open(auditor_js_path, "r", encoding="utf-8") as fh:
            js_src = fh.read()
        for metric_key in (
            "oversizedFormControlCount:",
            "oversizedActionButtonCount:",
            "divorcedLabelHintCount:",
        ):
            self.assertIn(metric_key, js_src)
        with tempfile.TemporaryDirectory() as png_tmp:
            desk_png = os.path.join(png_tmp, "desk_1440_2x.png")
            mob_png = os.path.join(png_tmp, "mob_390_2x.png")
            for p_file, (pw, ph) in ((desk_png, (2880, 1800)), (mob_png, (780, 1688))):
                with open(p_file, "wb") as pfh:
                    pfh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", pw, ph))
            dom_defect_step = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": '"/app/ui/form.css"'}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'},
                        },
                        {"name": "read_file", "args": {"Path": json.dumps(desk_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(mob_png)}},
                    ],
                },
                {
                    "type": "GENERIC",
                    "content": '<untrusted_webpage_content>{"viewport":{"width":1440,"isMobile":false},"oversizedFormControlCount":4,"oversizedActionButtonCount":2,"divorcedLabelHintCount":5}</untrusted_webpage_content>',
                },
            ]
            geom_issue = VisualAndReplyVerifier.verify_dual_viewport_qa(dom_defect_step, 0)
        self.assertIn("oversizedFormControlCount=4", geom_issue or "")
        self.assertIn("oversizedActionButtonCount=2", geom_issue or "")
        self.assertIn("divorcedLabelHintCount=5", geom_issue or "")

        # 6. v6.3.0: Greenfield/Cognitive-Psychology App Orchestration + Anti-Stub DOM Audit + 390->411 Inflation + Live Preview Server Gate
        from browser_workflow_policy import BrowserWorkflowPolicy
        from task_watchdog_policy import BackgroundTaskWatchdogPolicy

        psych_site_ru = (
            "\u0421\u043e\u0437\u0434\u0430\u0439 \u0441\u0430\u0439\u0442-\u0443\u0447\u0435\u0431\u043d\u0438\u043a "
            "\u043f\u043e \u0432\u0441\u0435\u043c \u043f\u0443\u043d\u043a\u0442\u0430\u043c "
            "\u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\u0438\u0438 \u0447\u0442\u043e\u0431\u044b "
            "\u0438\u0434\u0435\u0430\u043b\u044c\u043d\u043e \u0437\u0430\u043f\u043e\u043c\u043d\u0438\u0442\u044c \u043c\u0430\u0442\u0435\u0440\u0438\u0430\u043b"
        )
        self.assertTrue(AutonomousOrchestrationPolicy.is_multi_track_orchestration_prompt(psych_site_ru))
        psych_dir = AutonomousOrchestrationPolicy.build_subsystem_orchestration_directive(psych_site_ru) or ""
        self.assertIn("Cognitive/Learning & UX Psychology Critic", psych_dir)

        greenfield_files = [
            "/Users/dev/app/portal/index.html",
            "/Users/dev/app/portal/styles.css",
            "/Users/dev/app/portal/app.js",
            "/Users/dev/app/portal/data.js",
        ]
        solo_greenfield_steps = [
            {
                "type": "PLANNER_RESPONSE",
                "content": "Building 4-file portal.",
                "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(p)}} for p in greenfield_files]
                + [{"name": "run_command", "args": {"CommandLine": '"node --check app.js"'}}],
            },
            {"type": "PLANNER_RESPONSE", "content": "Portal built."},
        ]
        gf_issue = AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
            solo_greenfield_steps, greenfield_files, psych_site_ru
        )
        self.assertIn("ADVERSARIAL SUBAGENT AUDIT GATE", gf_issue or "")
        self.assertIn("Cognitive & UX Psychology Critic", gf_issue or "")

        # PreToolUse blocks stubbed/hardcoded audit_dom_geometry.js in chrome_eval while allowing full script
        stub_eval = BrowserWorkflowPolicy.evaluate_pre_tool(
            "call_mcp_tool",
            {
                "ServerName": "chrome-bridge_local_chrome",
                "ToolName": "chrome_eval",
                "Arguments": {"tabId": 1, "expression": "(() => ({ pageHorizontalOverflowPx: 0, squeezedWorkspaceCount: 0 }))()"},
            },
            {},
        )
        self.assertFalse(stub_eval.allowed)
        self.assertIn("ANTI-STUB DOM AUDIT GATE", stub_eval.reason)

        real_eval = BrowserWorkflowPolicy.evaluate_pre_tool(
            "call_mcp_tool",
            {
                "ServerName": "chrome-bridge_local_chrome",
                "ToolName": "chrome_eval",
                "Arguments": {"tabId": 1, "expression": js_src},
            },
            {},
        )
        self.assertTrue(real_eval.allowed, real_eval.reason)

        # 390px mobile emulation inflating layout viewport to 411px is caught by verify_dual_viewport_qa
        with tempfile.TemporaryDirectory() as png_tmp2:
            d_png = os.path.join(png_tmp2, "d.png")
            m_png = os.path.join(png_tmp2, "m.png")
            for p_file, (pw, ph) in ((d_png, (2880, 1800)), (m_png, (780, 1688))):
                with open(p_file, "wb") as pfh:
                    pfh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", pw, ph))
            inflated_390_steps = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": '"/app/ui/base.css"'}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'},
                        },
                        {"name": "read_file", "args": {"Path": json.dumps(d_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_png)}},
                    ],
                },
                {
                    "type": "GENERIC",
                    "content": '<untrusted_webpage_content>{"viewport":{"width":411,"isMobile":true},"pageHorizontalOverflowPx":0}</untrusted_webpage_content>',
                },
            ]
            inf_issue = VisualAndReplyVerifier.verify_dual_viewport_qa(inflated_390_steps, 0)
            self.assertIn("411px", inf_issue or "")

        # Live localhost preview server backing an open Chrome tab: kept alive -> allowed; killed -> LIVE PREVIEW SERVER GATE!
        preview_turn = [
            {
                "type": "PLANNER_RESPONSE",
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": '"python3 -m http.server 8765"', "IsDaemon": True}},
                    {
                        "name": "call_mcp_tool",
                        "args": {
                            "ServerName": '"chrome-bridge_local_chrome"',
                            "ToolName": '"chrome_open_tab"',
                            "Arguments": '{"url":"http://127.0.0.1:8765/index.html"}',
                        },
                    },
                ],
            },
            {"type": "GENERIC", "content": "Daemon started"},
            {"type": "GENERIC", "content": '{"tabId": 55}'},
        ]
        self.assertIsNone(
            BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(preview_turn, 0, None)
        )
        dead_preview_issue = BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(preview_turn, 0, 3)
        self.assertIn("LIVE PREVIEW SERVER GATE", dead_preview_issue or "")

        # Adversarial regression checks: minor 2-item CSS list does NOT trigger orchestration; chrome_find matchCount
        # never clobbers clean 22-metric DOM audit; reused chrome_list_tabs localhost tab & killing a helper daemon pass.
        minor_list = "Fix two small things:\n1. Change logo margin-left from 12px to 16px in navbar.css\n2. Update year in the footer of the website"
        self.assertFalse(AutonomousOrchestrationPolicy.is_multi_track_orchestration_prompt(minor_list))
        self.assertIsNone(AutonomousOrchestrationPolicy.build_subsystem_orchestration_directive(minor_list))

        from visual_qa_verifier import REQUIRED_DOM_AUDIT_METRICS

        full_zero_desk = json.dumps({"viewport": {"width": 1440, "isMobile": False}, **{k: 0 for k in REQUIRED_DOM_AUDIT_METRICS}})
        full_zero_mob = json.dumps({"viewport": {"width": 390, "isMobile": True}, **{k: 0 for k in REQUIRED_DOM_AUDIT_METRICS}})
        with tempfile.TemporaryDirectory() as png_tmp3:
            d_p = os.path.join(png_tmp3, "d.png")
            m_p = os.path.join(png_tmp3, "m.png")
            for p_file, (pw, ph) in ((d_p, (2880, 1800)), (m_p, (780, 1688))):
                with open(p_file, "wb") as pfh:
                    pfh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", pw, ph))
            clean_plus_find = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": '"/app/ui/base.css"'}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "read_file", "args": {"Path": json.dumps(d_p)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_p)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_mob}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": '<untrusted_webpage_content>{"matchCount": 3, "redirectCount": 0}</untrusted_webpage_content>'},
            ]
            self.assertIsNone(VisualAndReplyVerifier.verify_dual_viewport_qa(clean_plus_find, 0))

        reused_tab_and_helper_kill = [
            {
                "type": "PLANNER_RESPONSE",
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": '"python3 -m http.server 8765"', "IsDaemon": True}},
                    {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_list_tabs"'}},
                ],
            },
            {"type": "GENERIC", "content": "Tool is running as a background task with task id: conv-1/task-10"},
            {"type": "GENERIC", "content": '[{"tabId": 55, "url": "http://127.0.0.1:8765/index.html"}]'},
            {
                "type": "PLANNER_RESPONSE",
                "tool_calls": [
                    {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_read_page"', "Arguments": '{"tabId": 55}'}},
                    {"name": "run_command", "args": {"CommandLine": '"tail -f /tmp/app.log"', "IsDaemon": True}},
                ],
            },
            {"type": "GENERIC", "content": "Page read"},
            {"type": "GENERIC", "content": "Tool is running as a background task with task id: conv-1/task-11"},
            {
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "manage_task", "args": {"Action": '"kill"', "TaskId": '"conv-1/task-11"'}}],
            },
        ]
        self.assertIsNone(
            BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(reused_tab_and_helper_kill, 3, 6)
        )

        # 7. v6.4.0 Proactive Pre-Execution Intelligence:
        #    (a) Stop-prefixed active directives fire on Turn 0 while real 'Stop.' stays paused
        #    (b) 2-turn 'How do you like this idea?' -> 'Do report in EN, site in RU' continuity
        #    (c) Workspace DESIGN.md auto-preload + post-compaction PreToolUse canon guard
        #    (d) PreToolUse multi-agent gate on 5th solo project file + Wave-2 post-build critic Stop gate
        from campaign_policy import is_pause_or_readonly_prompt
        from workspace_canon_policy import WorkspaceCanonPolicy

        self.assertTrue(is_pause_or_readonly_prompt("\u0422\u0430\u043a. \u041e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c."))
        self.assertTrue(is_pause_or_readonly_prompt("Stop right now and wait before running anything"))
        self.assertTrue(is_pause_or_readonly_prompt("Only explain how OAuth PKCE works"))
        stop_active_ru = (
            "\u0421\u0442\u043e\u043f. \u041f\u043e\u0441\u043c\u043e\u0442\u0440\u0438 \u043d\u0430 \u0432\u0451\u0440\u0441\u0442\u043a\u0443 \u0444\u043e\u0440\u043c: "
            "\u0438\u043d\u043f\u0443\u0442\u044b \u0440\u0430\u0441\u0442\u044f\u043d\u0443\u0442\u044b \u043d\u0430 \u0432\u0435\u0441\u044c \u044d\u043a\u0440\u0430\u043d. "
            "\u041f\u0435\u0440\u0435\u0434\u0435\u043b\u0430\u0439 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u044b \u0438 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441 \u043f\u043e\u0434 \u043f\u0440\u043e\u0434."
        )
        self.assertFalse(is_pause_or_readonly_prompt(stop_active_ru))
        out_stop_active = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": stop_active_ru})
        msg_stop_active = out_stop_active["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("[CARD:ui-preserve-proportions-qa]", msg_stop_active)
        self.assertIn("[/product-ui-ux-qa ACTIVATED]", msg_stop_active)

        with tempfile.TemporaryDirectory() as ws_tmp:
            design_md = os.path.join(ws_tmp, "DESIGN.md")
            with open(design_md, "w", encoding="utf-8") as fh:
                fh.write("# Design Canon\nForm column max-width: 610px. Zero stretched inputs.\n" + ("Rule line.\n" * 400))

            # 2-turn proposal ('How do you like this idea?') -> short refinement turn triggers full mission + DESIGN.md
            two_turn_tr = os.path.join(ws_tmp, "two_turn.jsonl")
            turn_proposal = (
                "<USER_REQUEST>\n"
                "1. \u041d\u0430\u043f\u0438\u0448\u0438 \u0430\u0440\u0445\u0438\u0442\u0435\u043a\u0442\u0443\u0440\u043d\u044b\u0439 \u043e\u0442\u0447\u0451\u0442 \u043f\u043e \u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e\u0441\u0442\u0438.\n"
                "2. \u0421\u043e\u0437\u0434\u0430\u0439 \u0441\u0430\u0439\u0442-\u0443\u0447\u0435\u0431\u043d\u0438\u043a \u043f\u043e \u0432\u0441\u0435\u043c \u043f\u0443\u043d\u043a\u0442\u0430\u043c \u043a\u043e\u0433\u043d\u0438\u0442\u0438\u0432\u043d\u043e\u0439 \u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\u0438\u0438 \u0438 \u0430\u043a\u0442\u0438\u0432\u043d\u043e\u0433\u043e \u043f\u0440\u0438\u043f\u043e\u043c\u0438\u043d\u0430\u043d\u0438\u044f.\n"
                "\u041a\u0430\u043a \u0442\u0435\u0431\u0435 \u0438\u0434\u0435\u044f?\n"
                "</USER_REQUEST>"
            )
            turn_approval = (
                "\u041b\u0443\u0447\u0448\u0435 \u0441\u0434\u0435\u043b\u0430\u0435\u043c \u043e\u0442\u0447\u0451\u0442 \u043d\u0430 \u0430\u043d\u0433\u043b\u0438\u0439\u0441\u043a\u043e\u043c, "
                "\u0430 \u0441\u0430\u043c \u0441\u0430\u0439\u0442 \u0434\u043b\u044f \u0438\u0437\u0443\u0447\u0435\u043d\u0438\u044f \u043c\u0430\u0442\u0435\u0440\u0438\u0430\u043b\u0430 \u043d\u0430 \u0440\u0443\u0441\u0441\u043a\u043e\u043c."
            )
            with open(two_turn_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": turn_proposal}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Outline ready - which language?"}) + "\n")
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": turn_approval}) + "\n")

            pre_two_turn = RootCausePolicy.evaluate_pre_invocation(
                {"lastUserInput": turn_approval, "transcriptPath": two_turn_tr, "cwd": ws_tmp}
            )
            two_turn_msg = pre_two_turn["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[CARD:autonomous-orchestration]", two_turn_msg)
            self.assertIn("[CARD:cognitive-product-psychology]", two_turn_msg)
            self.assertIn("CHIEF-ARCHITECT FLEET & ADVERSARIAL DOMAIN CRITICS ACTIVATED", two_turn_msg)
            self.assertIn("WORKSPACE DESIGN CANON PRELOADED", two_turn_msg)

            # Post-compaction PreToolUse blocks blind UI edit until DESIGN.md (>3.2KB) is read via read_file
            ui_css = os.path.join(ws_tmp, "ui", "forms.css")
            os.makedirs(os.path.dirname(ui_css), exist_ok=True)
            cp_canon_tr = os.path.join(ws_tmp, "cp_canon.jsonl")
            with open(cp_canon_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "CHECKPOINT", "content": "compacted"}) + "\n")
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Update form styles"}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Updating CSS.", "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(ui_css)}}]}) + "\n")

            v_canon_block = WorkspaceCanonPolicy.evaluate_pre_tool_ui_canon(
                ui_css, {"cwd": ws_tmp, "transcriptPath": cp_canon_tr, "lastUserInput": "Update form styles"}
            )
            self.assertFalse(v_canon_block.allowed)
            self.assertIn("WORKSPACE DESIGN CANON GATE", v_canon_block.reason)

            with open(cp_canon_tr, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Reading DESIGN.md.", "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(design_md)}}]}) + "\n")
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "Showing lines 1-402 of 402"}) + "\n")
            v_canon_ok = WorkspaceCanonPolicy.evaluate_pre_tool_ui_canon(
                ui_css, {"cwd": ws_tmp, "transcriptPath": cp_canon_tr, "lastUserInput": "Update form styles"}
            )
            self.assertTrue(v_canon_ok.allowed)

            # Proactive PreToolUse Multi-Agent Gate: files 1..4 allowed solo; 5th distinct project file denied with 0 subagents
            solo_tr = os.path.join(ws_tmp, "solo_grind.jsonl")
            four_mods = [os.path.join(ws_tmp, "src", f"mod_{i}.py") for i in range(4)]
            fifth_mod = os.path.join(ws_tmp, "src", "mod_4.py")
            with open(solo_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Build subsystem"}) + "\n")
                for m_p in four_mods:
                    fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Writing.", "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(m_p)}}]}) + "\n")
                    fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "Created."}) + "\n")

            # Re-editing mod_1 (already in first 4) is allowed; writing test_mod.py is allowed; writing 5th prod file is BLOCKED
            self.assertTrue(
                AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                    four_mods[1], {"cwd": ws_tmp, "transcriptPath": solo_tr, "lastUserInput": "Build subsystem"}
                ).allowed
            )
            self.assertTrue(
                AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                    os.path.join(ws_tmp, "tests", "test_mod.py"),
                    {"cwd": ws_tmp, "transcriptPath": solo_tr, "lastUserInput": "Build subsystem"},
                ).allowed
            )
            v_fifth = AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                fifth_mod, {"cwd": ws_tmp, "transcriptPath": solo_tr, "lastUserInput": "Build subsystem"}
            )
            self.assertFalse(v_fifth.allowed)
            self.assertIn("PROACTIVE MULTI-AGENT ORCHESTRATION GATE", v_fifth.reason)

            # Single-step 5-file parallel batch: files 1..4 pass in-progress PreToolUse, file 5 is blocked
            batch_tr = os.path.join(ws_tmp, "batch_five.jsonl")
            all_five = four_mods + [fifth_mod]
            with open(batch_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Build subsystem"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Writing 5 files.",
                            "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(p)}} for p in all_five],
                        }
                    )
                    + "\n"
                )
            for idx_ok in range(4):
                self.assertTrue(
                    AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                        all_five[idx_ok], {"cwd": ws_tmp, "transcriptPath": batch_tr, "lastUserInput": "Build subsystem"}
                    ).allowed
                )
            self.assertFalse(
                AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                    all_five[4], {"cwd": ws_tmp, "transcriptPath": batch_tr, "lastUserInput": "Build subsystem"}
                ).allowed
            )

            # Once any non-browser subagent is invoked in the turn, file #5 is allowed
            with open(solo_tr, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Fanning out subagents.", "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"self"', "Model": '"inherit"', "Role": '"Track Builder"', "Prompt": '"Build"'}}]}) + "\n")
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "Created subagent."}) + "\n")
            self.assertTrue(
                AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                    fifth_mod, {"cwd": ws_tmp, "transcriptPath": solo_tr, "lastUserInput": "Build subsystem"}
                ).allowed
            )

            # Wave-2 Post-Build Critic Stop Gate: early Turn-1 research subagent before 5 file writes CANNOT bypass post-build audit,
            # while patching an existing file after principal-auditor runs exits cleanly with zero loop!
            early_research_only = [
                {"type": "PLANNER_RESPONSE", "content": "Researching.", "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"research"', "Prompt": '"Map"'}}]},
                {"type": "PLANNER_RESPONSE", "content": "Writing 5 files.", "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(p)}} for p in (four_mods + [fifth_mod])]},
                {"type": "PLANNER_RESPONSE", "content": "Done."},
            ]
            early_bypass_issue = AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                early_research_only, four_mods + [fifth_mod], "Build subsystem", cwd=ws_tmp
            )
            self.assertIn("Wave-2 post-build adversarial critic audit", early_bypass_issue or "")

            post_build_audited_then_patched = [
                early_research_only[0],
                early_research_only[1],
                {"type": "PLANNER_RESPONSE", "content": "Cold-eyes audit.", "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"principal-auditor"', "Role": '"Auditor"', "Prompt": '"Audit"'}}]},
                {"type": "PLANNER_RESPONSE", "content": "Fixing finding in mod_0 and extracting helper.", "tool_calls": [
                    {"name": "edit_file", "args": {"Path": json.dumps(four_mods[0])}},
                    {"name": "write_file", "args": {"Path": json.dumps(os.path.join(ws_tmp, "src", "helper_extra.py"))}},
                ]},
                {"type": "PLANNER_RESPONSE", "content": "Audited and fixed."},
            ]
            self.assertIsNone(
                AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                    post_build_audited_then_patched,
                    four_mods + [fifth_mod, os.path.join(ws_tmp, "src", "helper_extra.py")],
                    "Build subsystem",
                    cwd=ws_tmp,
                )
            )

            # 8. Adversarial audit regressions:
            #    - Proposal rejection/deferral never merges with rejected proposal; O(N) on 15K whitespace/questions
            #    - Truncated tool_calls in DESIGN.md read rehydrates from transcript_full.jsonl; empty DESIGN.md never blocks
            #    - Non-critic research/Track Builder after edits cannot bypass critic gate; worker+critic+fix never loops
            from card_retriever import CardRetriever, TranscriptWindowContext

            prop_ctx = TranscriptWindowContext(
                prev_user_input="1. Write security report.\n2. Build study website with psychology. What do you think?"
            )
            for rej in (
                "No, forget that idea.",
                "Actually, just fix the typo in README.md",
                "\u041d\u0435 \u043d\u0430\u0434\u043e, \u0437\u0430\u0431\u0443\u0434\u044c \u043f\u0440\u043e \u0441\u0430\u0439\u0442.",
                "\u041d\u0435\u0442, \u0434\u0430\u0432\u0430\u0439 \u043d\u0435 \u0431\u0443\u0434\u0435\u043c \u044d\u0442\u043e \u0434\u0435\u043b\u0430\u0442\u044c.",
            ):
                self.assertEqual(CardRetriever.synthesize_proposal_followup_input(rej, prop_ctx), rej, rej)

            t_redos = time.perf_counter()
            huge_ws_ctx = TranscriptWindowContext(
                prev_user_input=(" " * 15000) + ("?" * 8000) + "x Build portal?" + ("?" * 4000)
            )
            _ = CardRetriever.synthesize_proposal_followup_input("Go ahead", huge_ws_ctx)
            self.assertLess((time.perf_counter() - t_redos) * 1000.0, 25.0)

            for pos_go in (
                "No problem, go ahead!",
                "No objections, let's build it!",
                "\u041d\u0435\u0442 \u0432\u043e\u043f\u0440\u043e\u0441\u043e\u0432, \u043f\u043e\u0433\u043d\u0430\u043b\u0438!",
                "\u041d\u0435\u0442 \u043f\u0440\u043e\u0431\u043b\u0435\u043c, \u0434\u0430\u0432\u0430\u0439!",
            ):
                self.assertNotEqual(CardRetriever.synthesize_proposal_followup_input(pos_go, prop_ctx), pos_go, pos_go)

            # Truncated tool_calls rehydration in WorkspaceCanonPolicy + empty DESIGN.md short-circuit
            trunc_ws = os.path.join(ws_tmp, "trunc_ws")
            os.makedirs(os.path.join(trunc_ws, "ui"), exist_ok=True)
            trunc_design = os.path.join(trunc_ws, "DESIGN.md")
            with open(trunc_design, "w", encoding="utf-8") as fh:
                fh.write("   \n")
            empty_tr = os.path.join(trunc_ws, "transcript.jsonl")
            with open(empty_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Edit CSS"}) + "\n")
            self.assertTrue(
                WorkspaceCanonPolicy.evaluate_pre_tool_ui_canon(
                    os.path.join(trunc_ws, "ui", "a.css"),
                    {"cwd": trunc_ws, "transcriptPath": empty_tr, "lastUserInput": "Edit CSS"},
                ).allowed
            )

            with open(trunc_design, "w", encoding="utf-8") as fh:
                fh.write("# Canon\n" + ("Column width 610px.\n" * 300))
            with open(os.path.join(trunc_ws, "transcript_full.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(trunc_design)}}],
                        }
                    )
                    + "\n"
                )
            with open(empty_tr, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": "<truncated>",
                            "truncated_fields": ["tool_calls"],
                        }
                    )
                    + "\n"
                )
            self.assertTrue(
                WorkspaceCanonPolicy.evaluate_pre_tool_ui_canon(
                    os.path.join(trunc_ws, "ui", "a.css"),
                    {"cwd": trunc_ws, "transcriptPath": empty_tr, "lastUserInput": "Edit CSS"},
                ).allowed
            )

            # Non-critic 'research' or 'Track Builder' after edits CANNOT bypass high-stakes or Wave-2 critic gates
            hs_research_bypass = [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "edit_file", "args": {"Path": json.dumps(payout_files[0])}},
                        {"name": "edit_file", "args": {"Path": json.dumps(payout_files[1])}},
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"research"', "Prompt": '"Docs"'}}],
                },
                {"type": "PLANNER_RESPONSE", "content": "Done."},
            ]
            self.assertIn(
                "ADVERSARIAL SUBAGENT AUDIT GATE",
                AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                    hs_research_bypass, payout_files, terse_ru
                )
                or "",
            )

            # Wave-1 builder + Wave-2 critic + post-critic coordinator edits on 2 worker-authored files -> NO LOOP
            wave_arch_files = [os.path.join(ws_tmp, "ui", f"view_{i}.tsx") for i in range(4)]
            wave_then_critic_then_fix = [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "write_file", "args": {"Path": json.dumps(wave_arch_files[0])}},
                        {"name": "write_file", "args": {"Path": json.dumps(wave_arch_files[1])}},
                        {
                            "name": "invoke_subagent",
                            "args": {"TypeName": '"self"', "Role": '"Track Builder"', "Prompt": '"Build views 2-3"'},
                        },
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "invoke_subagent",
                            "args": {"TypeName": '"self"', "Role": '"Cognitive & UX Psychology Critic"', "Prompt": '"Audit"'},
                        }
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "edit_file", "args": {"Path": json.dumps(wave_arch_files[2])}},
                        {"name": "edit_file", "args": {"Path": json.dumps(wave_arch_files[3])}},
                    ],
                },
                {"type": "PLANNER_RESPONSE", "content": "All fixed."},
            ]
            self.assertIsNone(
                AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                    wave_then_critic_then_fix, wave_arch_files, psych_site_ru, cwd=ws_tmp
                )
            )

            # 8. v6.5.0 Interactive Behavioral Ergonomics & Live Click-Through QA Gate:
            #    (a) Stuck submenu / behavioral comfort prompt activates ui-preserve-proportions-qa + cognitive-product-psychology
            #    (b) audit_dom_geometry.js exposes openTransientOverlayCount, deadZoneMenuRowCount, brokenMediaCount & fixedOverlayOcclusionCount (26 metrics)
            #    (c) Interactive UI edits (.html/.tsx/.js) block zero-click static QA and pre-click-only eval, pass on post-click eval
            stuck_submenu_ru = (
                "\u0416\u043c\u0443 \u043d\u0430 \u043c\u043e\u044f \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0430 \u0430 \u044d\u0442\u043e \u0441\u0430\u0431 \u043c\u0435\u043d\u044e "
                "\u0432\u0441\u0451 \u0435\u0449\u0451 \u043e\u0442\u043a\u0440\u044b\u0442\u043e! \u041f\u043e\u0447\u0438\u043d\u0438 \u0441\u0430\u0431 \u043c\u0435\u043d\u044e \u0438 \u0443\u0447\u0442\u0438 "
                "\u043f\u043e\u0432\u0435\u0434\u0435\u043d\u0438\u0435 \u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u0435\u0439 \u0447\u0442\u043e\u0431\u044b \u0431\u044b\u043b\u043e \u043a\u043e\u043c\u0444\u043e\u0440\u0442\u043d\u043e \u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u044c\u0441\u044f \u0441\u0430\u0439\u0442\u043e\u043c!"
            )
            pre_submenu = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": stuck_submenu_ru})
            msg_submenu = pre_submenu["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[CARD:ui-preserve-proportions-qa]", msg_submenu)
            self.assertIn("[CARD:cognitive-product-psychology]", msg_submenu)
            self.assertIn("[/product-ui-ux-qa ACTIVATED]", msg_submenu)

            self.assertEqual(len(REQUIRED_DOM_AUDIT_METRICS), 26)
            self.assertIn("openTransientOverlayCount", REQUIRED_DOM_AUDIT_METRICS)
            self.assertIn("deadZoneMenuRowCount", REQUIRED_DOM_AUDIT_METRICS)
            self.assertIn("brokenMediaCount", REQUIRED_DOM_AUDIT_METRICS)
            self.assertIn("fixedOverlayOcclusionCount", REQUIRED_DOM_AUDIT_METRICS)

            nav_html = os.path.join(ws_tmp, "templates", "header.html")
            d_nav_png = os.path.join(ws_tmp, "nav_1440.png")
            m_nav_png = os.path.join(ws_tmp, "nav_390.png")
            for p_file, (pw, ph) in ((d_nav_png, (2880, 1800)), (m_nav_png, (780, 1688))):
                with open(p_file, "wb") as pfh:
                    pfh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", pw, ph))

            zero_click_html_qa = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(nav_html), "Target": '"<a>My page</a>"', "Replacement": '"<a class=\\"menu-item\\">My page</a>"'}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "read_file", "args": {"Path": json.dumps(d_nav_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_nav_png)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_mob}</untrusted_webpage_content>"},
            ]
            msg_zero_click = VisualAndReplyVerifier.verify_dual_viewport_qa(zero_click_html_qa, 0, cwd=ws_tmp) or ""
            self.assertIn("INTERACTIVE VISUAL QA GATE", msg_zero_click)

            click_without_post_eval = zero_click_html_qa + [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_click"', "Arguments": '{"tabId": 1, "ref": "ref_5"}'}}
                    ],
                },
                {"type": "GENERIC", "content": '{"clicked": true}'},
            ]
            msg_no_post_eval = VisualAndReplyVerifier.verify_dual_viewport_qa(click_without_post_eval, 0, cwd=ws_tmp) or ""
            self.assertIn("INTERACTIVE VISUAL QA GATE", msg_no_post_eval)

            interactive_clean_qa = click_without_post_eval + [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}}
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
            ]
            self.assertIsNone(VisualAndReplyVerifier.verify_dual_viewport_qa(interactive_clean_qa, 0, cwd=ws_tmp))

            leaked_overlay_desk = json.dumps(
                {"viewport": {"width": 1440, "isMobile": False}, **{k: (1 if k == "openTransientOverlayCount" else 0) for k in REQUIRED_DOM_AUDIT_METRICS}}
            )
            leaked_submenu_qa = click_without_post_eval + [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}}
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{leaked_overlay_desk}</untrusted_webpage_content>"},
            ]
            msg_leaked = VisualAndReplyVerifier.verify_dual_viewport_qa(leaked_submenu_qa, 0, cwd=ws_tmp) or ""
            self.assertIn("DOM GEOMETRY GATE", msg_leaked)
            self.assertIn("openTransientOverlayCount=1", msg_leaked)

            for bad_metric in ("brokenMediaCount", "fixedOverlayOcclusionCount"):
                bad_payload = json.dumps(
                    {"viewport": {"width": 390, "isMobile": True}, **{k: (1 if k == bad_metric else 0) for k in REQUIRED_DOM_AUDIT_METRICS}}
                )
                bad_turn = click_without_post_eval + [
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}}
                        ],
                    },
                    {"type": "GENERIC", "content": f"<untrusted_webpage_content>{bad_payload}</untrusted_webpage_content>"},
                ]
                msg_bad = VisualAndReplyVerifier.verify_dual_viewport_qa(bad_turn, 0, cwd=ws_tmp) or ""
                self.assertIn("DOM GEOMETRY GATE", msg_bad)
                self.assertIn(f"{bad_metric}=1", msg_bad)
                stub_verdict = BrowserWorkflowPolicy._check_dom_auditor_integrity(
                    "chrome_eval", {"expression": f"(() => ({{ {bad_metric}: 0 }}))()"}
                )
                self.assertFalse(stub_verdict.allowed)
                self.assertIn("ANTI-STUB DOM AUDIT GATE", stub_verdict.reason)

            occl_ru = "\u0428\u0430\u043f\u043a\u0430 \u043f\u0435\u0440\u0435\u043a\u0440\u044b\u0432\u0430\u0435\u0442 \u0430\u0432\u0430\u0442\u0430\u0440\u043a\u0443 \u0438 \u043a\u043d\u043e\u043f\u043a\u0443 \u043d\u0430\u0437\u0430\u0434, \u0430 \u043f\u043b\u0430\u0448\u043a\u0430 \u0437\u0432\u043e\u043d\u043a\u0430 \u043d\u0430\u043b\u0435\u0437\u0430\u0435\u0442 \u043d\u0430 \u043a\u043d\u043e\u043f\u043a\u0438"
            msg_occl = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": occl_ru})["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[CARD:ui-preserve-proportions-qa]", msg_occl)
            self.assertIn("[/product-ui-ux-qa ACTIVATED]", msg_occl)

            heic_prev = "Uploaded iPhone .heic photo renders a black broken tile in Chrome preview and .mov video has no image"
            msg_heic = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": heic_prev})["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[CARD:ui-preserve-proportions-qa]", msg_heic)

            # Non-auditor chrome_eval('document.title') or un-audited final click MUST NOT bypass INTERACTIVE VISUAL QA GATE
            fake_eval_after_click = click_without_post_eval + [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"', "Arguments": '{"expression": "document.title"}'}}
                    ],
                },
                {"type": "GENERIC", "content": '<untrusted_webpage_content>"Profile"</untrusted_webpage_content>'},
            ]
            self.assertIn(
                "INTERACTIVE VISUAL QA GATE",
                VisualAndReplyVerifier.verify_dual_viewport_qa(fake_eval_after_click, 0, cwd=ws_tmp) or "",
            )

            late_unaudited_click = interactive_clean_qa + [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_click"', "Arguments": '{"tabId": 1, "ref": "ref_9"}'}}
                    ],
                },
                {"type": "GENERIC", "content": '{"clicked": true}'},
            ]
            self.assertIn(
                "INTERACTIVE VISUAL QA GATE",
                VisualAndReplyVerifier.verify_dual_viewport_qa(late_unaudited_click, 0, cwd=ws_tmp) or "",
            )

            # Follow-up CSS-only tweak after earlier HTML click-through + final 26-metric DOM audit passes cleanly;
            # denied edit_file on HTML does NOT poison CSS-only QA.
            nav_css = os.path.join(ws_tmp, "static", "header.css")
            followup_css_after_click = interactive_clean_qa + [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(nav_css), "Target": '"gap: 6px"', "Replacement": '"gap: 8px"'}}]},
                {"type": "GENERIC", "content": "Applied edit"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "read_file", "args": {"Path": json.dumps(d_nav_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_nav_png)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_mob}</untrusted_webpage_content>"},
            ]
            self.assertIsNone(
                VisualAndReplyVerifier.verify_dual_viewport_qa(followup_css_after_click, 8, cwd=ws_tmp)
            )

            css_plus_denied_html = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(nav_css), "Target": '"a{}"', "Replacement": '"a{color:#fff}"'}}]},
                {"type": "GENERIC", "content": "Applied edit"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(nav_html), "Target": '"x"', "Replacement": '"y"'}}]},
                {"type": "GENERIC", "status": "ERROR", "content": "Encountered error in tool execution: tool call denied by pre-tool hook"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "read_file", "args": {"Path": json.dumps(d_nav_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_nav_png)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_mob}</untrusted_webpage_content>"},
            ]
            self.assertIsNone(
                VisualAndReplyVerifier.verify_dual_viewport_qa(css_plus_denied_html, 0, cwd=ws_tmp)
            )

            # Same-batch [chrome_eval(auditor), chrome_click] MUST NOT bypass post-click audit requirement,
            # and TurnCompletionGate ignores failed/denied edit_file even with intervening SYSTEM_MESSAGE.
            same_batch_eval_and_click = [
                zero_click_html_qa[0],
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_click"', "Arguments": '{"tabId": 1, "ref": "ref_5"}'}},
                        {"name": "read_file", "args": {"Path": json.dumps(d_nav_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_nav_png)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": '{"clicked": true}'},
                {"type": "GENERIC", "content": "PNG 1"},
                {"type": "GENERIC", "content": "PNG 2"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}}
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_mob}</untrusted_webpage_content>"},
            ]
            # Step 6 runs a real 26-metric audit AFTER Step 1's click -> allowed; without Step 6 -> blocked!
            self.assertIsNone(
                VisualAndReplyVerifier.verify_dual_viewport_qa(same_batch_eval_and_click, 0, cwd=ws_tmp)
            )
            same_batch_only = [
                zero_click_html_qa[0],
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"'}},
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_click"', "Arguments": '{"tabId": 1, "ref": "ref_5"}'}},
                        {"name": "read_file", "args": {"Path": json.dumps(d_nav_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(m_nav_png)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{full_zero_mob}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": '{"clicked": true}'},
            ]
            self.assertIn(
                "INTERACTIVE VISUAL QA GATE",
                VisualAndReplyVerifier.verify_dual_viewport_qa(same_batch_only, 0, cwd=ws_tmp) or "",
            )

            state_with_failed_edit = TurnCompletionGate._collect_turn_state(
                css_plus_denied_html[:3]
                + [{"type": "SYSTEM_MESSAGE", "content": "[CARD:ui-preserve-proportions-qa]"}]
                + css_plus_denied_html[3:],
                cwd=ws_tmp,
            )
            self.assertEqual(state_with_failed_edit.last_ui_edit_idx, 0)

    @staticmethod
    def _build_progress_test_env(ws_tmp: str) -> dict[str, object]:
        sample_py = os.path.join(ws_tmp, "service.py")
        with open(sample_py, "w", encoding="utf-8") as sfh:
            sfh.write("def compute_total(items: list[int]) -> int:\n    return sum(items)\n")

        def write_tx(name: str, steps: list[dict[str, object]]) -> str:
            tx_path = os.path.join(ws_tmp, name)
            with open(tx_path, "w", encoding="utf-8") as tfh:
                for item in steps:
                    tfh.write(json.dumps(item) + "\n")
            return tx_path

        def pre(tx_path: str, tool_call: dict[str, object], user_text: str = "Refactor service module") -> dict[str, object]:
            return GuardDispatcher.run_pre_tool(
                {"transcriptPath": tx_path, "lastUserInput": user_text, "cwd": ws_tmp, "toolCall": tool_call}
            )

        def stop(tx_path: str, *, fully_idle: bool = True, user_text: str = "Refactor service module") -> dict[str, object]:
            return GuardDispatcher.run_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": fully_idle,
                    "transcriptPath": tx_path,
                    "lastUserInput": user_text,
                    "cwd": ws_tmp,
                }
            )

        steps_en = [
            {"title": "Inspect schema", "status": "done"},
            {"title": "Update service", "status": "in_progress"},
            {"title": "Verify unit suite", "status": "pending"},
        ]
        steps_done = [{**s, "status": "done"} for s in steps_en]
        status_en = "Starting the 3-step module update."
        tc_steps = {"name": "update_steps", "args": {"steps": steps_en}}
        tc_done = {"name": "update_steps", "args": {"steps": steps_done}}
        tc_focus = {"name": "update_focus", "args": {"focus": "Updating service (1/3)"}}
        tc_read = {"name": "read_file", "args": {"Path": sample_py}}
        tc_sub_a = {
            "name": "invoke_subagent",
            "args": {"TypeName": "self", "Model": "inherit", "Role": "Slice A Auditor", "Prompt": "Audit A"},
        }
        tc_sub_b = {
            "name": "invoke_subagent",
            "args": {"TypeName": "self", "Model": "inherit", "Role": "Slice B Auditor", "Prompt": "Audit B"},
        }
        user_en = {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Refactor service module"}
        active_base = [
            user_en,
            {"type": "PLANNER_RESPONSE", "content": status_en, "tool_calls": [tc_steps, tc_focus]},
            {"type": "GENERIC", "content": "Updated steps"},
            {"type": "GENERIC", "content": "Updated focus"},
        ]
        return {
            "write_tx": write_tx, "pre": pre, "stop": stop, "user_en": user_en,
            "status_en": status_en, "tc_steps": tc_steps, "tc_done": tc_done,
            "tc_focus": tc_focus, "tc_read": tc_read, "tc_sub_a": tc_sub_a, "tc_sub_b": tc_sub_b,
            "active_base": active_base,
        }

    def test_progress_native_steps_focus_multilingual_and_rehydration(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp:
            env = self._build_progress_test_env(ws_tmp)
            write_tx, pre = env["write_tx"], env["pre"]  # type: ignore[assignment]
            user_en, status_en = env["user_en"], env["status_en"]
            tc_steps, tc_done, tc_focus = env["tc_steps"], env["tc_done"], env["tc_focus"]

            # Plain concise prose + native update_steps + update_focus (ZERO inline Markdown checklist) is allowed!
            tx_plain_ok = write_tx("plain_ok.jsonl", [user_en, {"type": "PLANNER_RESPONSE", "content": status_en, "tool_calls": [tc_steps, tc_focus]}])
            self.assertEqual(pre(tx_plain_ok, tc_steps)["decision"], "allow")

            # Active update_steps WITHOUT a parallel update_focus is allowed: denying it would discard the whole
            # tool batch and re-bill the full context for a purely cosmetic status-bar difference.
            tx_no_fc = write_tx("no_fc.jsonl", [user_en, {"type": "PLANNER_RESPONSE", "content": status_en, "tool_calls": [tc_steps]}])
            res_no_fc = pre(tx_no_fc, tc_steps)
            self.assertEqual(res_no_fc["decision"], "allow")

            ru_prompt = "\u041e\u0431\u043d\u043e\u0432\u0438 \u0441\u0435\u0440\u0432\u0438\u0441\u043d\u044b\u0439 \u043c\u043e\u0434\u0443\u043b\u044c"
            tc_ru = {"name": "update_steps", "args": {"steps": [
                {"title": "\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 \u0441\u0445\u0435\u043c\u044b", "status": "done"},
                {"title": "\u041e\u0431\u043d\u043e\u0432\u043b\u0435\u043d\u0438\u0435 \u043a\u043e\u0434\u0430", "status": "in_progress"},
                {"title": "\u0417\u0430\u043f\u0443\u0441\u043a \u0442\u0435\u0441\u0442\u043e\u0432", "status": "pending"},
            ]}}
            tx_ru = write_tx("ru.jsonl", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": ru_prompt}, {"type": "PLANNER_RESPONSE", "content": "\u041d\u0430\u0447\u0438\u043d\u0430\u044e \u043e\u0431\u043d\u043e\u0432\u043b\u0435\u043d\u0438\u0435 \u043c\u043e\u0434\u0443\u043b\u044f.", "tool_calls": [tc_ru, tc_focus]}])
            self.assertEqual(pre(tx_ru, tc_ru, user_text=ru_prompt)["decision"], "allow")

            he_prompt = "\u05e2\u05d3\u05db\u05df \u05d0\u05ea \u05de\u05d5\u05d3\u05d5\u05dc \u05d4\u05e9\u05d9\u05e8\u05d5\u05ea"
            tc_he = {"name": "update_steps", "args": {"steps": [
                {"title": "\u05d1\u05d3\u05d9\u05e7\u05ea \u05e1\u05db\u05de\u05d4", "status": "done"},
                {"title": "\u05e2\u05d3\u05db\u05d5\u05df \u05e7\u05d5\u05d3", "status": "in_progress"},
                {"title": "\u05d4\u05e8\u05e6\u05ea \u05d1\u05d3\u05d9\u05e7\u05d5\u05ea", "status": "pending"},
            ]}}
            tx_he = write_tx("he.jsonl", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": he_prompt}, {"type": "PLANNER_RESPONSE", "content": "\u05de\u05ea\u05d7\u05d9\u05dc \u05d1\u05e2\u05d3\u05db\u05d5\u05df.", "tool_calls": [tc_he, tc_focus]}])
            self.assertEqual(pre(tx_he, tc_he, user_text=he_prompt)["decision"], "allow")

            tx_done = write_tx("done.jsonl", list(env["active_base"]) + [{"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_done]}])  # type: ignore[arg-type]
            self.assertEqual(pre(tx_done, tc_done)["decision"], "allow")

            # Truncated tool_calls rehydration from transcript_full.jsonl under an active plan (LIVE FOCUS decides)
            tc_sub_a = env["tc_sub_a"]

            def write_rehydration_pair(name: str, full_latest_tools: list[object]) -> str:
                rdir = os.path.join(ws_tmp, name)
                os.makedirs(rdir, exist_ok=True)
                base_rows = [{"step_index": i, **row} for i, row in enumerate(env["active_base"])]  # type: ignore[arg-type]
                last_idx = len(base_rows)
                compact_latest = {
                    "step_index": last_idx, "type": "PLANNER_RESPONSE", "content": status_en,
                    "tool_calls": [tc_sub_a], "truncated_fields": ["tool_calls"],
                }
                full_latest = {"step_index": last_idx, "type": "PLANNER_RESPONSE", "content": status_en, "tool_calls": full_latest_tools}
                with open(os.path.join(rdir, "transcript.jsonl"), "w", encoding="utf-8") as cfh:
                    for row in base_rows + [compact_latest]:
                        cfh.write(json.dumps(row) + "\n")
                with open(os.path.join(rdir, "transcript_full.jsonl"), "w", encoding="utf-8") as ffh:
                    for row in base_rows + [full_latest]:
                        ffh.write(json.dumps(row) + "\n")
                return os.path.join(rdir, "transcript.jsonl")

            tx_rehyd_ok = write_rehydration_pair("rehyd_ok", [tc_sub_a, tc_focus])
            self.assertEqual(pre(tx_rehyd_ok, tc_sub_a)["decision"], "allow")  # type: ignore[arg-type]
            tx_rehyd_bad = write_rehydration_pair("rehyd_bad", [tc_sub_a])
            res_rehyd_bad = pre(tx_rehyd_bad, tc_sub_a)  # type: ignore[arg-type]
            self.assertEqual(res_rehyd_bad["decision"], "deny")
            self.assertIn("LIVE FOCUS GATE", str(res_rehyd_bad.get("reason") or ""))

            # Silent subagent launch bundled with update_steps (no prose) is denied; with prose it is allowed
            tx_steps_silent_sub = write_tx("steps_silent_sub.jsonl", list(env["active_base"]) + [  # type: ignore[arg-type]
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_steps, tc_sub_a]},
            ])
            res_silent = pre(tx_steps_silent_sub, tc_sub_a)  # type: ignore[arg-type]
            self.assertEqual(res_silent["decision"], "deny")
            self.assertIn("LIVE FOCUS GATE", str(res_silent.get("reason") or ""))
            tx_steps_spoken_sub = write_tx("steps_spoken_sub.jsonl", list(env["active_base"]) + [  # type: ignore[arg-type]
                {"type": "PLANNER_RESPONSE", "content": "Delegating slice A audit.", "tool_calls": [tc_steps, tc_sub_a]},
            ])
            self.assertEqual(pre(tx_steps_spoken_sub, tc_sub_a)["decision"], "allow")  # type: ignore[arg-type]

            # Already-completed latest batch (denied subagent launch flushed with results) never re-denies
            tx_flushed = write_tx("flushed.jsonl", list(env["active_base"]) + [  # type: ignore[arg-type]
                {"type": "PLANNER_RESPONSE", "content": "Delegating.", "tool_calls": [tc_sub_a]},
                {"type": "GENERIC", "status": "ERROR", "content": "denied by pre-tool hook"},
            ])
            self.assertEqual(pre(tx_flushed, env["tc_read"])["decision"], "allow")  # type: ignore[arg-type]

    def test_progress_unplanned_sweeps_focus_partial_denial_and_watchdog_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp:
            env = self._build_progress_test_env(ws_tmp)
            write_tx, pre = env["write_tx"], env["pre"]  # type: ignore[assignment]
            user_en, tc_steps, tc_focus = env["user_en"], env["tc_steps"], env["tc_focus"]
            tc_read, tc_sub_a, tc_sub_b = env["tc_read"], env["tc_sub_a"], env["tc_sub_b"]
            active_base = list(env["active_base"])  # type: ignore[arg-type]

            unplanned_3 = [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "Reading config.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Reading service.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Reading models.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "ok"},
            ]
            res_4th = pre(write_tx("b_4th.jsonl", unplanned_3 + [{"type": "PLANNER_RESPONSE", "content": "Reading handlers.", "tool_calls": [tc_read]}]), tc_read)
            self.assertEqual(res_4th["decision"], "deny")
            self.assertIn("LIVE PROGRESS PLAN GATE", str(res_4th.get("reason") or ""))

            tx_breaker = write_tx("b_brk.jsonl", unplanned_3 + [
                {"type": "PLANNER_RESPONSE", "content": "Reading handlers.", "tool_calls": [tc_read]},
                {"type": "CHECKPOINT", "content": "compacted"},
                {"type": "GENERIC", "status": "ERROR", "content": "tool call denied by pre-tool hook: LIVE PROGRESS PLAN GATE"},
                {"type": "PLANNER_RESPONSE", "content": "Retrying read.", "tool_calls": [tc_read]},
            ])
            self.assertEqual(pre(tx_breaker, tc_read)["decision"], "allow")

            # read_file(status="DONE") containing hook-denial strings inside file content MUST NOT count as error/denial
            tx_read_hook_src = write_tx("b_read_hook_src.jsonl", unplanned_3[:5] + [
                {"type": "PLANNER_RESPONSE", "content": "Reading policy source.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "status": "DONE", "content": "Showing lines 1-50\n# tool call denied by pre-tool hook: LIVE PROGRESS PLAN GATE"},
                {"type": "PLANNER_RESPONSE", "content": "Fourth visible round.", "tool_calls": [tc_read]},
            ])
            self.assertIn("LIVE PROGRESS PLAN GATE", str(pre(tx_read_hook_src, tc_read).get("reason") or ""))

            res_2sub = pre(write_tx("b_2sub.jsonl", [user_en, {"type": "PLANNER_RESPONSE", "content": "Launching two workers.", "tool_calls": [tc_sub_a, tc_sub_b]}]), tc_sub_a)
            self.assertIn("LIVE PROGRESS PLAN GATE", str(res_2sub.get("reason") or ""))

            silent_chain: list[dict[str, object]] = [user_en, {"type": "PLANNER_RESPONSE", "content": "Opening.", "tool_calls": [tc_read]}, {"type": "GENERIC", "content": "ok"}]
            for idx in range(5):
                silent_chain.append({"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_read]})
                self.assertEqual(pre(write_tx(f"sil_{idx}.jsonl", silent_chain), tc_read)["decision"], "allow")
                silent_chain.append({"type": "GENERIC", "content": "ok"})

            # Focused mid-turn visible rounds with native update_focus NEVER force inline Markdown checklists
            focused_rounds = list(active_base)
            for idx in range(6):
                focused_rounds.extend([
                    {"type": "PLANNER_RESPONSE", "content": f"Checking file {idx}.", "tool_calls": [tc_read, tc_focus]},
                    {"type": "GENERIC", "content": "ok"},
                    {"type": "GENERIC", "content": "focused"},
                ])
            res_focused_ok = pre(write_tx("c_foc.jsonl", focused_rounds + [{"type": "PLANNER_RESPONSE", "content": "Checking file 6.", "tool_calls": [tc_read, tc_focus]}]), tc_read)
            self.assertEqual(res_focused_ok["decision"], "allow")

            # Consecutive visible mid-turn prose blocks WITHOUT update_focus trigger LIVE FOCUS GATE
            res_uf = pre(write_tx("c_uf.jsonl", active_base + [
                {"type": "PLANNER_RESPONSE", "content": "Checking routes.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Checking views.", "tool_calls": [tc_read]},
            ]), tc_read)
            self.assertIn("LIVE FOCUS GATE", str(res_uf.get("reason") or ""))

            res_sil_sub = pre(write_tx("c_sil_sub.jsonl", active_base + [{"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_sub_a]}]), tc_sub_a)
            self.assertIn("LIVE FOCUS GATE", str(res_sil_sub.get("reason") or ""))

            # Partial-batch denied update_steps creates zero ghost active plan; explicit steps=[] clears plan
            tx_partial_denied = write_tx("partial_den.jsonl", [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "Reading & bad plan.", "tool_calls": [tc_read, tc_steps]},
                {"type": "GENERIC", "content": "file body"},
                {"type": "GENERIC", "status": "ERROR", "content": "Encountered error in tool execution: denied by pre-tool hook"},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_sub_a]},
            ])
            self.assertEqual(pre(tx_partial_denied, tc_sub_a)["decision"], "allow")

            tx_cleared = write_tx("cleared.jsonl", active_base + [
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "update_steps", "args": {"steps": "{"}}]},
                {"type": "GENERIC", "content": "ignored malformed"},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "update_steps", "args": {"steps": []}}]},
                {"type": "GENERIC", "content": "cleared"},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_sub_a]},
            ])
            self.assertEqual(pre(tx_cleared, tc_sub_a)["decision"], "allow")

            # Passive manage_task + schedule watchdog wakeups never trip focus gates
            tc_mt = {"name": "manage_task", "args": {"Action": "status", "TaskId": "conv-1/task-1"}}
            tc_sc = {"name": "schedule", "args": {"DurationSeconds": 60, "TimerCondition": "conv-1/task-1", "Prompt": "Watchdog"}}
            watchdog_chain = list(active_base)
            for idx in range(5):
                watchdog_chain.append({"type": "PLANNER_RESPONSE", "content": f"Task running ({idx}), re-arming.", "tool_calls": [tc_mt, tc_sc]})
                self.assertEqual(pre(write_tx(f"wd_{idx}.jsonl", watchdog_chain), tc_mt)["decision"], "allow")
                watchdog_chain.extend([{"type": "GENERIC", "content": "RUNNING"}, {"type": "GENERIC", "content": "Scheduled"}])
            watchdog_chain.append({"type": "PLANNER_RESPONSE", "content": "Task done, reading output.", "tool_calls": [tc_read]})
            self.assertEqual(pre(write_tx("wd_after.jsonl", watchdog_chain), tc_read)["decision"], "allow")

    def test_progress_busy_stop_zero_markdown_checklist_and_phantom_async_hallucination(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp:
            env = self._build_progress_test_env(ws_tmp)
            write_tx, stop = env["write_tx"], env["stop"]  # type: ignore[assignment]
            user_en, status_en = env["user_en"], env["status_en"]
            tc_focus, tc_sub_a = env["tc_focus"], env["tc_sub_a"]
            active_base = list(env["active_base"])  # type: ignore[arg-type]

            # Busy pause waiting for a genuinely running subagent NEVER demands an inline green Markdown checklist!
            busy_sub_base = active_base + [
                {"type": "PLANNER_RESPONSE", "content": status_en, "tool_calls": [tc_sub_a, tc_focus]},
                {"type": "GENERIC", "content": '{"conversationId": "sub-1"}'},
                {"type": "GENERIC", "content": "focused"},
                {"type": "SYSTEM_MESSAGE", "content": "[Message] timestamp=2026-04-01T10:00:00Z sender=sub-1 content=Partial update"},
            ]
            self.assertEqual(
                stop(write_tx("busy_plain.jsonl", busy_sub_base + [{"type": "PLANNER_RESPONSE", "content": "Waiting for worker."}]), fully_idle=False)["decision"],
                "allow",
            )

            # Exact Step 808 regression: trailing semicolon action clause with 0 tool calls -> BLOCKED!
            step_808_text = (
                "\u0417\u0430\u043a\u0440\u044b\u043b 3 \u043d\u0430\u0445\u043e\u0434\u043a\u0438 Pass-2 \u0430\u0443\u0434\u0438\u0442\u0430, "
                "\u0447\u0438\u0441\u0442\u0430\u044f \u0441\u0431\u043e\u0440\u043a\u0430 \u0438 \u0432\u0441\u0435 10 JUnit-\u0442\u0435\u0441\u0442\u043e\u0432 "
                "\u0437\u0435\u043b\u0451\u043d\u044b\u0435; \u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u044e \u0444\u0438\u043d\u0430\u043b\u044c\u043d\u0443\u044e "
                "\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0443 Pass-3 `principal-auditor`."
            )
            tx_808 = write_tx("step_808.jsonl", [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "Building.", "tool_calls": [env["tc_read"]]},
                {"type": "GENERIC", "content": "BUILD SUCCESSFUL"},
                {"type": "PLANNER_RESPONSE", "content": step_808_text},
            ])
            res_808 = stop(tx_808, fully_idle=True)
            self.assertEqual(res_808["decision"], "continue")
            self.assertIn("STALLED ACTION GATE", str(res_808.get("reason") or ""))

            # Exact Step 811 regression: fullyIdle=True (0 subagents, 0 tasks) + phantom auditor wait -> BLOCKED!
            step_811_text = (
                "\u0424\u0438\u043d\u0430\u043b\u044c\u043d\u044b\u0439 \u043f\u0440\u043e\u0445\u043e\u0434: \u0432\u0441\u0435 5 \u0444\u0438\u0447 "
                "\u0438 10 \u043f\u0440\u0430\u0432\u043e\u043a \u0443\u0436\u0435 \u0441\u043e\u0431\u0440\u0430\u043d\u044b, \u0441\u0435\u0439\u0447\u0430\u0441 "
                "\u043f\u0430\u043a\u0443\u044e \u0441\u0432\u0435\u0436\u0438\u0439 `.jar` \u0432 \u0440\u0435\u043b\u0438\u0437\u043d\u044b\u0439 `.zip` \u0438 "
                "\u0434\u043e\u0436\u0438\u0434\u0430\u044e\u0441\u044c \u043a\u043e\u0440\u043e\u0442\u043a\u043e\u0433\u043e \u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\u0438\u044f Pass-3 \u043e\u0442 \u0430\u0443\u0434\u0438\u0442\u043e\u0440\u0430."
            )
            tx_811 = write_tx("step_811.jsonl", [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "\u0422\u044b \u0437\u0430\u043a\u043e\u043d\u0447\u0438\u043b?!"},
                {"type": "PLANNER_RESPONSE", "content": step_811_text},
            ])
            res_811 = stop(tx_811, fully_idle=True, user_text="\u0422\u044b \u0437\u0430\u043a\u043e\u043d\u0447\u0438\u043b?!")
            self.assertEqual(res_811["decision"], "continue")
            self.assertIn("PHANTOM ASYNC HALLUCINATION GATE", str(res_811.get("reason") or ""))

            # Legitimate external human/organization wait (e.g. bank/lawyer reply) is NOT blocked by PHANTOM ASYNC HALLUCINATION GATE
            tx_ext_human = write_tx("ext_human.jsonl", [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "\u0427\u0435\u0440\u043d\u043e\u0432\u0438\u043a \u0433\u043e\u0442\u043e\u0432, \u043e\u0436\u0438\u0434\u0430\u0435\u043c \u043e\u0442\u0432\u0435\u0442\u0430 \u043e\u0442 \u0431\u0430\u043d\u043a\u0430 \u0438 \u044e\u0440\u0438\u0441\u0442\u0430."},
            ])
            self.assertEqual(stop(tx_ext_human, fully_idle=True)["decision"], "allow")

            # Auditor Finding 1: read_file containing 'running in the background', IsDaemon=True preview server, or killed task MUST NOT poison gates!
            tx_poison = write_tx("poison_check.jsonl", [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "Reading docs & starting preview.", "tool_calls": [
                    env["tc_read"],
                    {"name": "run_command", "args": {"CommandLine": "python3 -m http.server 8099", "IsDaemon": True}},
                    {"name": "run_command", "args": {"CommandLine": "sleep 30", "IsDaemon": False}},
                ]},
                {"type": "GENERIC", "content": "The daemon is running in the background on port 8021."},
                {"type": "GENERIC", "content": "Tool is running as a background task with task id: conv-1/task-10"},
                {"type": "GENERIC", "content": "Tool is running as a background task with task id: conv-1/task-11"},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "manage_task", "args": {"Action": "kill", "TaskId": "conv-1/task-11"}}]},
                {"type": "GENERIC", "content": 'Task "conv-1/task-11" cancelled.'},
                {"type": "PLANNER_RESPONSE", "content": step_811_text},
            ])
            self.assertIn(
                "PHANTOM ASYNC HALLUCINATION GATE",
                str(stop(tx_poison, fully_idle=True, user_text="Start dev server and refactor service module").get("reason") or ""),
            )

            # Auditor Finding 2 & 3: bulleted phantom wait + past-tense 'auditor confirmed' or '2FA/OTP' nouns STILL block;
            # technical descriptions, fenced logs, gerund subjects ('Running all 59 unit tests takes 1.9s.'), and dative 'CI/CD' pass!
            tx_bullet_2fa = write_tx("bullet_2fa.jsonl", [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "Checking.", "tool_calls": [env["tc_read"]]},
                {"type": "GENERIC", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "\u0410\u0443\u0434\u0438\u0442\u043e\u0440 Pass-2 \u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u043b \u043c\u043e\u0434\u0443\u043b\u044c 2FA \u0438 OTP:\n- \u0416\u0434\u0443 \u043e\u0442\u0432\u0435\u0442\u0430 \u043e\u0442 \u0441\u0430\u0431\u0430\u0433\u0435\u043d\u0442\u0430 principal-auditor \u043f\u043e Pass-3."},
            ])
            self.assertIn("PHANTOM ASYNC HALLUCINATION GATE", str(stop(tx_bullet_2fa, fully_idle=True).get("reason") or ""))

            tx_dash_comma = write_tx("dash_comma.jsonl", [
                user_en,
                {"type": "PLANNER_RESPONSE", "content": "Checking.", "tool_calls": [env["tc_read"]]},
                {"type": "GENERIC", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "\u0412\u0441\u0435 \u0442\u0435\u0441\u0442\u044b \u0437\u0435\u043b\u0451\u043d\u044b\u0435 - \u043e\u0442\u043f\u0440\u0430\u0432\u043b\u044f\u044e Pass-3."},
            ])
            self.assertIn("STALLED ACTION GATE", str(stop(tx_dash_comma, fully_idle=True).get("reason") or ""))

            for clean_idx, clean_reply in enumerate((
                "\u0412 \u044d\u0442\u043e\u043c \u0441\u0435\u0440\u0432\u0438\u0441\u0435 \u0444\u043e\u043d\u043e\u0432\u0430\u044f \u0437\u0430\u0434\u0430\u0447\u0430 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0447\u0435\u0440\u0435\u0437 Celery. \u0412\u0441\u0435 \u0441\u0430\u0431\u0430\u0433\u0435\u043d\u0442\u044b \u0440\u0430\u0431\u043e\u0442\u0430\u043b\u0438 \u043f\u0430\u0440\u0430\u043b\u043b\u0435\u043b\u044c\u043d\u043e. \u0421\u0435\u0440\u0432\u0438\u0441 \u0433\u043e\u0442\u043e\u0432 \u043a CI/CD \u0438 \u0434\u0435\u043f\u043b\u043e\u044e.",
                "Fixed the bug where the request hung waiting for worker threads. Running all 59 unit tests takes 1.9s.",
                "Logs:\n```text\nINFO main waiting for subagent pool shutdown\n```\nVerified clean.",
                'Gate blocks quoted examples like "\u0436\u0434\u0443 \u043e\u0442\u0432\u0435\u0442\u0430 \u043e\u0442 \u0430\u0443\u0434\u0438\u0442\u043e\u0440\u0430 / \u0441\u0430\u0431\u0430\u0433\u0435\u043d\u0442\u0430" when unquoted, while allowing quoted citations.',
            )):
                tx_clean = write_tx(f"clean_{clean_idx}.jsonl", [
                    user_en,
                    {"type": "PLANNER_RESPONSE", "content": "Checking.", "tool_calls": [env["tc_read"]]},
                    {"type": "GENERIC", "content": "ok"},
                    {"type": "PLANNER_RESPONSE", "content": clean_reply},
                ])
                self.assertEqual(stop(tx_clean, fully_idle=True)["decision"], "allow")

    def test_progress_idle_step_completion_gate_declarative_pauses_and_workers(self) -> None:
        from models import WORKFLOW_FINISH_PROMPT_MARKER

        with tempfile.TemporaryDirectory() as ws_tmp:
            env = self._build_progress_test_env(ws_tmp)
            write_tx, pre, stop = env["write_tx"], env["pre"], env["stop"]  # type: ignore[assignment]
            tc_steps, tc_done, tc_read = env["tc_steps"], env["tc_done"], env["tc_read"]
            idle_base = list(env["active_base"]) + [  # type: ignore[operator]
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "def compute_total(items): return sum(items)"},
            ]

            tx_unclosed = write_tx("unclosed.jsonl", idle_base + [{"type": "PLANNER_RESPONSE", "content": "Verified service module logic and test assertions."}])
            res_unclosed = stop(tx_unclosed, fully_idle=True)
            self.assertEqual(res_unclosed["decision"], "continue")
            self.assertIn("STEP COMPLETION GATE", str(res_unclosed.get("reason") or ""))
            miss = GuardDispatcher.audit_stop_card_miss(
                {"transcriptPath": tx_unclosed, "lastUserInput": "Refactor service module"},
                str(res_unclosed.get("reason") or ""),
            )
            self.assertEqual((miss or {}).get("missed_card"), "autonomous-orchestration")

            # Post-subagent-wakeup re-arming: earlier STEP COMPLETION GATE before a subagent wakeup MUST NOT disable post-wakeup completion checks!
            tx_post_wakeup_unclosed = write_tx("post_wakeup_unclosed.jsonl", idle_base + [
                {"type": "SYSTEM_MESSAGE", "content": "Stop hook blocked termination: SENIOR-STANDARDS STEP COMPLETION GATE"},
                {"type": "SYSTEM_MESSAGE", "content": "[Message] timestamp=2026-12-25T18:17:50Z sender=0b7ef4ff-83e9-4ede-ae4c-f1e9bfca367d content=Audit finished"},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "code"},
                {"type": "PLANNER_RESPONSE", "content": "Fixed findings without closing native steps."},
            ])
            self.assertIn("STEP COMPLETION GATE", str(stop(tx_post_wakeup_unclosed, fully_idle=True).get("reason") or ""))

            # Cross-turn persistence: follow-up nudge ("Are you done?!") with open 1/3 update_steps from prior turn STILL fires STEP COMPLETION GATE!
            tx_cross_turn = write_tx("cross_turn_unclosed.jsonl", idle_base + [
                {"type": "PLANNER_RESPONSE", "content": "Partial progress."},
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Are you finished yet!"},
                {"type": "PLANNER_RESPONSE", "content": "Checked route /search/?q=test and updated template."},
            ])
            self.assertIn("STEP COMPLETION GATE", str(stop(tx_cross_turn, fully_idle=True, user_text="Are you finished yet!").get("reason") or ""))

            # Auditor Finding 5: explicit "Stop." turn cancels prior open plan so subsequent unrelated quick edit is NOT haunted!
            tx_cancelled_prior = write_tx("cancelled_prior.jsonl", idle_base + [
                {"type": "PLANNER_RESPONSE", "content": "Paused."},
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "\u0421\u0442\u043e\u043f."},
                {"type": "PLANNER_RESPONSE", "content": "Stopped."},
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Read service once"},
                {"type": "PLANNER_RESPONSE", "content": "Reading.", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "content": "Read service module."},
            ])
            self.assertEqual(stop(tx_cancelled_prior, fully_idle=True, user_text="Read service once")["decision"], "allow")

            tx_q = write_tx("question.jsonl", idle_base + [{"type": "PLANNER_RESPONSE", "content": "Inspected schema v1. Which precision (2 or 4 decimals) should step 2 use?"}])
            self.assertEqual(stop(tx_q, fully_idle=True)["decision"], "allow")

            # Finding 2: early ask_question followed by later work tool resets exemption and enforces STEP COMPLETION GATE
            tx_stale_ask = write_tx("stale_ask.jsonl", list(env["active_base"]) + [  # type: ignore[operator]
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [{"name": "ask_question", "args": {"questions": []}}]},
                {"type": "GENERIC", "content": "answered"},
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_read]},
                {"type": "GENERIC", "content": "code"},
                {"type": "PLANNER_RESPONSE", "content": "Applied the update without closing steps."},
            ])
            self.assertIn("STEP COMPLETION GATE", str(stop(tx_stale_ask, fully_idle=True).get("reason") or ""))

            # Finding 5: declarative sudo handoff & declarative Russian login pause (without '?') -> allow;
            # past-tense prose mentioning sudo + past-tense verb (\u0437\u0430\u043f\u0443\u0441\u0442\u0438\u043b) -> blocked!
            tx_sudo_past = write_tx("sudo_past.jsonl", idle_base + [{
                "type": "PLANNER_RESPONSE",
                "content": "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u043b \u044e\u043d\u0438\u0442 \u0438 \u0437\u0430\u043f\u0443\u0441\u0442\u0438\u043b \u0432\u043e\u0440\u043a\u0435\u0440 \u0431\u0435\u0437 `sudo`.",
            }])
            self.assertIn("STEP COMPLETION GATE", str(stop(tx_sudo_past, fully_idle=True).get("reason") or ""))

            tx_sudo = write_tx("sudo_pause.jsonl", idle_base + [{
                "type": "PLANNER_RESPONSE",
                "content": "Staged unit file in /tmp. Run this command on the host to apply step 2: `ssh -t app-host 'sudo systemctl reload app-worker'`.",
            }])
            self.assertEqual(stop(tx_sudo, fully_idle=True)["decision"], "allow")

            tx_sudo_ru = write_tx("sudo_ru_pause.jsonl", idle_base + [{
                "type": "PLANNER_RESPONSE",
                "content": "\u041a\u043e\u0433\u0434\u0430 \u0443\u0434\u043e\u0431\u043d\u043e (\u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u0442\u0438\u0442 \u0441\u0435\u0440\u0432\u0438\u0441), \u0432\u044b\u043f\u043e\u043b\u043d\u0438 `ssh -t host 'sudo systemctl restart app'`.",
            }])
            self.assertEqual(stop(tx_sudo_ru, fully_idle=True)["decision"], "allow")

            tx_login_ru = write_tx("login_ru.jsonl", idle_base + [{
                "type": "PLANNER_RESPONSE",
                "content": "\u0421\u0435\u0441\u0441\u0438\u044f \u0438\u0441\u0442\u0435\u043a\u043b\u0430 \u043d\u0430 \u0448\u0430\u0433\u0435 2, \u0432\u043e\u0439\u0434\u0438 \u0432 \u0441\u0432\u043e\u0439 \u0430\u043a\u043a\u0430\u0443\u043d\u0442 \u043d\u0430 \u043e\u0442\u043a\u0440\u044b\u0442\u043e\u0439 \u0432\u043a\u043b\u0430\u0434\u043a\u0435.",
            }])
            self.assertEqual(stop(tx_login_ru, fully_idle=True)["decision"], "allow")

            tx_closed = write_tx("closed.jsonl", idle_base + [
                {"type": "PLANNER_RESPONSE", "content": "", "tool_calls": [tc_done]},
                {"type": "GENERIC", "content": "Updated steps"},
                {"type": "PLANNER_RESPONSE", "content": "Completed all three steps and verified module output."},
            ])
            self.assertEqual(stop(tx_closed, fully_idle=True)["decision"], "allow")

            worker_hdr = {"type": "SYSTEM_MESSAGE", "content": "[Message] timestamp=2026-04-01T10:00:00Z sender=11111111-2222-3333-4444-555555555555 content=Brief"}
            worker_prompt = f"Audit slice A. {WORKFLOW_FINISH_PROMPT_MARKER}"
            tx_w_pre = write_tx("w_pre.jsonl", [worker_hdr, {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_steps]}])
            self.assertEqual(pre(tx_w_pre, tc_steps, user_text=worker_prompt)["decision"], "allow")
            tx_w_stop = write_tx("w_stop.jsonl", [worker_hdr, {"type": "PLANNER_RESPONSE", "content": "Starting.", "tool_calls": [tc_steps]}, {"type": "GENERIC", "content": "ok"}, {"type": "PLANNER_RESPONSE", "content": "Done."}])
            self.assertEqual(stop(tx_w_stop, fully_idle=False, user_text=worker_prompt)["decision"], "allow")
            self.assertEqual(stop(tx_w_stop, fully_idle=True, user_text=worker_prompt)["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
