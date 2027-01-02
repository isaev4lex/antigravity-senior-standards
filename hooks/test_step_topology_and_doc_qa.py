#!/usr/bin/env python3
"""Unit tests for Step Topology, Mixed-Script Homoglyph, Rendered PDF Visual QA, and Pre-Submit Audit gates."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import tempfile
import time
import unittest
from typing import Any

from card_retriever import CardRetriever
from guard import GuardDispatcher
from rendered_doc_verifier import CMD_DOC_PATTERNS, RenderedDocumentQaVerifier
from root_cause_policy import EXHAUSTIVE_PRE_SUBMIT_AUDIT_RE, FACTUAL_OR_MEMORY_CHALLENGE_RE, RootCausePolicy
from step_and_homoglyph_policy import StepAndHomoglyphPolicy

RU_FILING_PROMPT = (
    "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u0438\u0441\u043a\u043e\u0432\u043e\u0439 "
    "\u043f\u0430\u043a\u0435\u0442 \u0438 \u0444\u043e\u0440\u043c\u0443 \u043f\u0435\u0440\u0435\u0434 "
    "\u043f\u043e\u0434\u0430\u0447\u0435\u0439"
)
EN_SECURITY_PROMPT = "Harden referral attribution tokens and audit live dual-viewport QA"
PDF_11_PAGES_BYTES = (
    b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /Type /Pages /Count 11 /Kids [] >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
)


def _iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_jsonl(path: str, rows: list[dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


class TestStepTopologyHomoglyphAndDocQa(unittest.TestCase):
    def _pre(self, name: str, args: dict[str, Any], last_user: str = RU_FILING_PROMPT, cwd: str = "") -> dict[str, Any]:
        return GuardDispatcher.run_pre_tool({"toolCall": {"name": name, "args": args}, "lastUserInput": last_user, "cwd": cwd})

    def _steps_call(self, titles: list[str], last_user: str, *, all_done: bool = False) -> dict[str, Any]:
        steps = [
            {"title": t, "status": "done" if all_done else ("in_progress" if i == 0 else "pending")}
            for i, t in enumerate(titles)
        ]
        return self._pre("update_steps", {"steps": steps}, last_user)

    def _run_stop(self, tx_path: str, cwd: str, last_user: str) -> dict[str, Any]:
        return GuardDispatcher.run_stop(
            {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "transcriptPath": tx_path, "lastUserInput": last_user, "cwd": cwd}
        )

    @staticmethod
    def _pdf_read_round(pdf_path: str, start_p: int, end_p: int, layers: list[str]) -> list[dict[str, Any]]:
        opts = {"StartPage": start_p, "EndPage": end_p, "ContentLayers": layers}
        tcs: list[dict[str, Any]] = [{"name": "read_file", "args": {"Path": pdf_path, "DocumentOptions": opts}}]
        return [
            {"type": "PLANNER_RESPONSE", "content": f"Inspecting pages {start_p}..{end_p}.", "tool_calls": tcs},
            {"type": "GENERIC", "status": "DONE", "content": f"Pages {start_p}-{end_p}."},
        ]

    def test_exported_policy_classes_and_stop_gate_card_mapping(self) -> None:
        self.assertTrue(isinstance(StepAndHomoglyphPolicy, type))
        self.assertTrue(isinstance(RenderedDocumentQaVerifier, type))
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = os.path.join(tmp, "tx_miss.jsonl")
            _write_jsonl(tx_path, [{"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Build bundle PDF"}])
            miss = GuardDispatcher.audit_stop_card_miss(
                {"transcriptPath": tx_path, "lastUserInput": "Build bundle PDF"},
                "SENIOR-STANDARDS RENDERED DOCUMENT VISUAL QA GATE: Uninspected pages 7..11",
            )
            self.assertIsNotNone(miss)
            assert miss is not None
            self.assertEqual(miss["gate"], "RENDERED DOCUMENT VISUAL QA GATE")
            self.assertEqual(miss["missed_card"], "high-stakes-factual-precision")

    def test_step_topology_gate_blocks_boilerplate_and_allows_orthogonal_or_done_plans(self) -> None:
        en_boilerplate = ["Read files", "Make changes", "Verify results"]
        res_en_bad = self._steps_call(en_boilerplate, EN_SECURITY_PROMPT)
        self.assertEqual(res_en_bad["decision"], "deny")
        self.assertIn("STEP ARCHITECTURE GATE", res_en_bad["reason"])

        ru_boilerplate = [
            "\u0418\u0437\u0443\u0447\u0438\u0442\u044c \u0444\u0430\u0439\u043b\u044b",
            "\u0412\u043d\u0435\u0441\u0442\u0438 \u0438\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u044f",
            "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442",
        ]
        res_ru_bad = self._steps_call(ru_boilerplate, RU_FILING_PROMPT)
        self.assertEqual(res_ru_bad["decision"], "deny")
        self.assertIn("STEP ARCHITECTURE GATE", res_ru_bad["reason"])

        ru_orthogonal = [
            "\u0421\u0432\u0435\u0440\u0438\u0442\u044c \u0432\u0441\u0435 \u043f\u0435\u0440\u0432\u0438\u0447\u043d\u044b\u0435 \u0447\u0435\u043a\u0438 \u0438 \u0442\u0430\u0439\u043c\u0441\u0442\u0430\u043c\u043f\u044b",
            "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0444\u043e\u0440\u043c\u0443 \u0432 \u043e\u0442\u043a\u0440\u044b\u0442\u043e\u0439 \u0432\u043a\u043b\u0430\u0434\u043a\u0435 Chrome",
            "\u041f\u0440\u043e\u0432\u0435\u0441\u0442\u0438 \u0441\u0442\u0440\u0435\u0441\u0441-\u0430\u0443\u0434\u0438\u0442 \u0433\u043b\u0430\u0437\u0430\u043c\u0438 \u044e\u0440\u0438\u0441\u0442\u0430 \u043e\u0442\u0432\u0435\u0442\u0447\u0438\u043a\u0430",
            "\u0418\u0441\u043f\u0440\u0430\u0432\u0438\u0442\u044c \u043e\u0433\u0440\u0435\u0445\u0438 \u0432 PDF \u0434\u043e \u043e\u043f\u043b\u0430\u0442\u044b",
        ]
        self.assertEqual(self._steps_call(ru_orthogonal, RU_FILING_PROMPT)["decision"], "allow")

        en_concrete = [
            "Map referral token schema",
            "Migrate referral_code to CSPRNG",
            "Run adversarial security audit",
            "Verify live dual-viewport QA",
        ]
        self.assertEqual(self._steps_call(en_concrete, EN_SECURITY_PROMPT)["decision"], "allow")
        self.assertEqual(self._steps_call(en_boilerplate, EN_SECURITY_PROMPT, all_done=True)["decision"], "allow")
        self.assertEqual(self._steps_call(ru_boilerplate, RU_FILING_PROMPT, all_done=True)["decision"], "allow")

    def test_mixed_script_homoglyph_gate_blocks_typos_across_all_surfaces(self) -> None:
        bad_tokens = (
            "\u0421\u0435\u0439\u0447\u0061\u0441",
            "\u0431\u0435\u0063\u043f\u0430\u0440\u043e\u043b\u044c\u043d\u043e\u0433\u043e",
            "S\u0435curity",
        )
        with tempfile.TemporaryDirectory() as tmp:
            doc_path = os.path.join(tmp, "claim_statement.md")
            with open(doc_path, "w", encoding="utf-8") as fh:
                fh.write("Clean baseline header\n")

            for idx, tok in enumerate(bad_tokens):
                r_w = self._pre("write_file", {"Path": os.path.join(tmp, "draft.md"), "Content": f"Note: {tok}\n"}, cwd=tmp)
                self.assertEqual(r_w["decision"], "deny", tok)
                self.assertIn("MIXED-SCRIPT LAYOUT TYPO GATE", r_w["reason"])

                r_e = self._pre(
                    "edit_file",
                    {"Path": doc_path, "Target": "Clean baseline header", "Replacement": f"Updated {tok} header"},
                    cwd=tmp,
                )
                self.assertEqual(r_e["decision"], "deny", tok)
                self.assertIn("MIXED-SCRIPT LAYOUT TYPO GATE", r_e["reason"])

                step_titles = [
                    f"{tok} \u0441\u0432\u0435\u0440\u0438\u0442\u044c \u0447\u0435\u043a\u0438 \u0432 PDF",
                    "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0444\u043e\u0440\u043c\u0443 \u0432 \u043e\u0442\u043a\u0440\u044b\u0442\u043e\u0439 \u0432\u043a\u043b\u0430\u0434\u043a\u0435 Chrome",
                    "\u041f\u0440\u043e\u0432\u0435\u0441\u0442\u0438 \u0441\u0442\u0440\u0435\u0441\u0441-\u0430\u0443\u0434\u0438\u0442 \u0433\u043b\u0430\u0437\u0430\u043c\u0438 \u044e\u0440\u0438\u0441\u0442\u0430 \u043e\u0442\u0432\u0435\u0442\u0447\u0438\u043a\u0430",
                ]
                r_s = self._steps_call(step_titles, RU_FILING_PROMPT)
                self.assertEqual(r_s["decision"], "deny", tok)
                self.assertIn("MIXED-SCRIPT LAYOUT TYPO GATE", r_s["reason"])

                tx_path = os.path.join(tmp, f"tx_bad_{idx}.jsonl")
                _write_jsonl(
                    tx_path,
                    [
                        {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Quick status check"},
                        {"type": "PLANNER_RESPONSE", "content": f"Status report: {tok} checked."},
                    ],
                )
                r_stop = self._run_stop(tx_path, tmp, "Quick status check")
                self.assertEqual(r_stop["decision"], "continue", tok)
                self.assertIn("MIXED-SCRIPT LAYOUT TYPO GATE", r_stop["reason"])

    def test_mixed_script_homoglyph_gate_allows_bilingual_tokens_and_exemptions(self) -> None:
        bilingual = "VIP\u0430, API\u0448\u043a\u0435, PDF-\u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0439, WebSocket\u0430\u043c, CPA\u0441\u0435\u0442\u0438"
        markdown_ok = (
            f"Summary: {bilingual}\nLink: https://example.com/\u0421\u0435\u0439\u0447\u0061\u0441/S\u0435curity\n"
            "```text\n\u0421\u0435\u0439\u0447\u0061\u0441 S\u0435curity \u0431\u0435\u0063\u043f\u0430\u0440\u043e\u043b\u044c\u043d\u043e\u0433\u043e\n```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                self._pre("write_file", {"Path": os.path.join(tmp, "notes.md"), "Content": markdown_ok}, cwd=tmp)["decision"], "allow"
            )
            py_escaped = 'ESCAPED = "S\\u0435curity \\u0421\\u0435\\u0439\\u0447\\u0061\\u0441"\n'
            self.assertEqual(
                self._pre("write_file", {"Path": os.path.join(tmp, "constants.py"), "Content": py_escaped}, EN_SECURITY_PROMPT, tmp)["decision"], "allow"
            )
            test_py = {"Path": os.path.join(tmp, "test_sample.py"), "Content": 'FIXTURE = "S\u0435curity \u0421\u0435\u0439\u0447\u0061\u0441"\n'}
            self.assertEqual(self._pre("write_file", test_py, EN_SECURITY_PROMPT, tmp)["decision"], "allow")
            pragma_py = {"Path": os.path.join(tmp, "legacy_map.py"), "Content": 'LEGACY = "\u0421\u0435\u0439\u0447\u0061\u0441"  # homoglyph-ok\n'}
            self.assertEqual(self._pre("write_file", pragma_py, EN_SECURITY_PROMPT, tmp)["decision"], "allow")

            legacy_doc = os.path.join(tmp, "legacy.md")
            with open(legacy_doc, "w", encoding="utf-8") as fh:
                fh.write("Row: \u0421\u0435\u0439\u0447\u0061\u0441 value=1\n")
            r_pre = self._pre(
                "edit_file",
                {"Path": legacy_doc, "Target": "Row: \u0421\u0435\u0439\u0447\u0061\u0441 value=1", "Replacement": "Row: \u0421\u0435\u0439\u0447\u0061\u0441 value=2"},
                EN_SECURITY_PROMPT,
                tmp,
            )
            self.assertEqual(r_pre["decision"], "allow", r_pre.get("reason"))

            tx_ok = os.path.join(tmp, "tx_ok.jsonl")
            _write_jsonl(
                tx_ok,
                [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Summarize endpoints"},
                    {"type": "PLANNER_RESPONSE", "content": markdown_ok},
                ],
            )
            self.assertEqual(self._run_stop(tx_ok, tmp, "Summarize endpoints")["decision"], "allow")

    def test_rendered_document_visual_page_by_page_qa_gate(self) -> None:
        now = time.time()
        turn_start = now - 30.0
        prompt = "Build claim_bundle.pdf and verify all pages."
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir, tx_dir = os.path.join(tmp, "workspace"), os.path.join(tmp, "logs")
            os.makedirs(ws_dir, exist_ok=True)
            os.makedirs(tx_dir, exist_ok=True)
            pdf_path = os.path.join(ws_dir, "claim_bundle.pdf")
            with open(pdf_path, "wb") as fh:
                fh.write(PDF_11_PAGES_BYTES)
            os.utime(pdf_path, (now, now))

            base = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": _iso_utc(turn_start), "content": prompt},
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": _iso_utc(turn_start + 5.0),
                    "content": "Generating claim_bundle.pdf now.",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": f'python3 build_pdf.py -o "{pdf_path}"'}}],
                },
                {"type": "GENERIC", "status": "DONE", "content": "Command exited with code 0."},
            ]
            closing = [{"type": "PLANNER_RESPONSE", "content": "Checked all rendered pages of the generated PDF."}]

            tx_zero = os.path.join(tx_dir, "tx_zero.jsonl")
            _write_jsonl(tx_zero, base + closing)
            r_zero = self._run_stop(tx_zero, ws_dir, prompt)
            self.assertEqual(r_zero["decision"], "continue")
            self.assertIn("RENDERED DOCUMENT VISUAL QA GATE", r_zero["reason"])

            tx_text = os.path.join(tx_dir, "tx_text.jsonl")
            _write_jsonl(tx_text, base + self._pdf_read_round(pdf_path, 1, 11, ["page_text"]) + closing)
            r_text = self._run_stop(tx_text, ws_dir, prompt)
            self.assertEqual(r_text["decision"], "continue")
            self.assertIn("RENDERED DOCUMENT VISUAL QA GATE", r_text["reason"])

            r1_6 = self._pdf_read_round(pdf_path, 1, 6, ["page_image"])
            tx_partial = os.path.join(tx_dir, "tx_partial.jsonl")
            _write_jsonl(tx_partial, base + r1_6 + closing)
            r_partial = self._run_stop(tx_partial, ws_dir, prompt)
            self.assertEqual(r_partial["decision"], "continue")
            self.assertIn("RENDERED DOCUMENT VISUAL QA GATE", r_partial["reason"])
            self.assertIn("7", r_partial["reason"])
            self.assertIn("11", r_partial["reason"])

            r7_11 = self._pdf_read_round(pdf_path, 7, 11, ["page_image"])
            ro_after = [
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Checking PDF metadata read-only.",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": f'mdls "{pdf_path}"'}},
                        {"name": "run_command", "args": {"CommandLine": f'ls -lh "{pdf_path}"'}},
                    ],
                },
                {"type": "GENERIC", "status": "DONE", "content": "kMDItemNumberOfPages = 11"},
                {"type": "GENERIC", "status": "DONE", "content": "claim_bundle.pdf"},
            ]
            tx_full = os.path.join(tx_dir, "tx_full.jsonl")
            _write_jsonl(tx_full, base + r1_6 + r7_11 + ro_after + closing)
            r_full = self._run_stop(tx_full, ws_dir, prompt)
            self.assertEqual(r_full["decision"], "allow", r_full.get("reason"))

            old_ws = os.path.join(tmp, "old_workspace")
            os.makedirs(old_ws, exist_ok=True)
            stale_pdf = os.path.join(old_ws, "preexisting.pdf")
            with open(stale_pdf, "wb") as fh:
                fh.write(PDF_11_PAGES_BYTES)
            os.utime(stale_pdf, (turn_start - 600.0, turn_start - 600.0))
            tx_old = os.path.join(tx_dir, "tx_old.jsonl")
            _write_jsonl(
                tx_old,
                [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": _iso_utc(turn_start), "content": "List files."},
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": _iso_utc(turn_start + 3.0),
                        "content": "Listing directory.",
                        "tool_calls": [{"name": "run_command", "args": {"CommandLine": f'ls -lh "{stale_pdf}"'}}],
                    },
                    {"type": "GENERIC", "status": "DONE", "content": "Command exited with code 0."},
                    {"type": "PLANNER_RESPONSE", "content": "Listed workspace directory contents."},
                ],
            )
            self.assertEqual(self._run_stop(tx_old, old_ws, "List files.")["decision"], "allow")

    def test_pre_submission_exhaustive_stress_audit_mandate_injected_even_when_card_active(self) -> None:
        prompt = (
            "\u041f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0432\u0441\u0451 1000 "
            "\u0440\u0430\u0437, \u043e\u0441\u043e\u0431\u0435\u043d\u043d\u043e \u0444\u0430\u0439\u043b\u044b "
            "\u0447\u0442\u043e \u0442\u044b \u0434\u0435\u043b\u0430\u0435\u0448\u044c - \u0432 "
            "\u0434\u0430\u0442\u0430\u0445 \u0438 \u0432 \u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\u0435 "
            "\u043e\u0448\u0438\u0431\u0430\u0435\u0448\u044c\u0441\u044f, \u043f\u0435\u0440\u0435\u0434 "
            "\u0442\u0435\u043c \u043a\u0430\u043a \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u0442\u044c "
            "\u043d\u0435 \u0436\u043c\u0438 \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u0442\u044c"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = os.path.join(tmp, "tx_presubmit.jsonl")
            _write_jsonl(
                tx_path,
                [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "\u041f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u044c \u0438\u0441\u043a\u043e\u0432\u0443\u044e \u0436\u0430\u043b\u043e\u0431\u0443"},
                    {"type": "SYSTEM_MESSAGE", "content": "[CARD:high-stakes-factual-precision]\nPrior active card body."},
                    {"type": "PLANNER_RESPONSE", "content": "Prepared initial filing draft."},
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": prompt},
                ],
            )
            out = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": prompt, "transcriptPath": tx_path})
            self.assertIn("injectSteps", out)
            injected = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[ADVERSARIAL_PRE_SUBMIT_AUDIT_MANDATE]", injected)
            self.assertNotIn("[CARD:high-stakes-factual-precision]", injected)

            _write_jsonl(
                tx_path,
                [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": prompt},
                    {"type": "SYSTEM_MESSAGE", "content": injected},
                ],
            )
            win = CardRetriever.inspect_transcript_window(tx_path)
            self.assertFalse(win.is_fresh_turn_0)

    def test_pre_submit_regex_avoids_normal_coding_false_positives_and_redos(self) -> None:
        benign_prompts = (
            "Refactor logger.py and verify everything still passes",
            "Fix the validation error in the date picker component",
            "If the user does not click the submit button, keep the draft in localStorage",
            "Do not click the submit handler twice when debouncing",
            "Check all the files in src/ and run pytest",
            "Add keyboard layout switcher icon to header",
            "Update date validation in booking_form.ts",
            "\u0418\u0441\u043f\u0440\u0430\u0432\u044c \u043e\u0448\u0438\u0431\u043a\u0443 \u0432 \u0434\u0430\u0442\u0430\u0445 \u0432 \u043a\u0430\u043b\u0435\u043d\u0434\u0430\u0440\u0435 \u0431\u0440\u043e\u043d\u0438\u0440\u043e\u0432\u0430\u043d\u0438\u044f",
            "\u0415\u0441\u043b\u0438 \u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u044c \u043d\u0435 \u043d\u0430\u0436\u0438\u043c\u0430\u0435\u0442 \u043a\u043d\u043e\u043f\u043a\u0443 \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u0442\u044c, \u0447\u0435\u0440\u043d\u043e\u0432\u0438\u043a \u0442\u0435\u0440\u044f\u0435\u0442\u0441\u044f",
        )
        for bp in benign_prompts:
            self.assertIsNone(EXHAUSTIVE_PRE_SUBMIT_AUDIT_RE.search(bp), bp)
            self.assertIsNone(FACTUAL_OR_MEMORY_CHALLENGE_RE.search(bp), bp)

        t0 = time.perf_counter()
        for pat in CMD_DOC_PATTERNS:
            list(pat.finditer("c/" * 20000))
        EXHAUSTIVE_PRE_SUBMIT_AUDIT_RE.search("\u0432 \u0434\u0430\u0442\u0430\u0445 " * 200)
        self.assertLess(time.perf_counter() - t0, 0.08)

    def test_homoglyph_wave2_inflected_tech_nouns_and_bypass_closures(self) -> None:
        ru_tech_line = (
            "\u0412 Python\u0435, Docker\u0435, WebSocket\u0430, GitHub\u0435, Redis\u0435, "
            "Telegram\u0435, iPhone\u0430 \u0438 macOS\u0435, \u0430 \u0442\u0430\u043a\u0436\u0435 "
            "\u043d\u0430 localhost\u0435, \u0432 prod\u0435, docker\u0435, nginx\u0435, json\u0435, "
            "git\u0435, pytest\u0435 \u0438 \u0438\u0437 env\u0430 \u0432\u0441\u0451 \u0447\u0438\u0441\u0442\u043e.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                self._pre("write_file", {"Path": os.path.join(tmp, "tech.md"), "Content": ru_tech_line}, cwd=tmp)["decision"],
                "allow",
            )
            for bad in (
                "\u043e\u043d\u043b\u0430\u0439\u043d-\u043e\u043f\u043b\u0061\u0442\u0430",
                "\u041d\u041e\u041c\u0045\u0420",
                "subm\u0456t",
                "Check fil\u0435 status before deploy",
                "\u041d\u0430\u0436\u043c\u0438 \u043a\u043d\u043e\u043f\u043a\u0443 \u00ab\u041e\u0442\u043f\u0440\u0061\u0432\u0438\u0442\u044c\u00bb",
                'OK = "S\u0435curity"  # homoglyph-ok\nBAD = "\u0421\u0435\u0439\u0447\u0061\u0441"',
            ):
                verdict = self._pre("write_file", {"Path": os.path.join(tmp, "check.md"), "Content": bad + "\n"}, cwd=tmp)
                self.assertEqual(verdict["decision"], "deny", bad)
                self.assertIn("MIXED-SCRIPT LAYOUT TYPO GATE", verdict["reason"])

            tx_obs = os.path.join(tmp, "tx_observed_quote.jsonl")
            _write_jsonl(
                tx_obs,
                [
                    {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Inspect fixture"},
                    {"type": "PLANNER_RESPONSE", "content": "Reading fixture.", "tool_calls": [{"name": "read_file", "args": {"Path": "f.txt"}}]},
                    {"type": "GENERIC", "status": "DONE", "content": "raw: \u0421\u0435\u0439\u0447\u0061\u0441 \u0433\u043e\u0442\u043e\u0432\u043e"},
                    {"type": "PLANNER_RESPONSE", "content": 'Observed string "\u0421\u0435\u0439\u0447\u0061\u0441 \u0433\u043e\u0442\u043e\u0432\u043e" in f.txt.'},
                ],
            )
            self.assertEqual(self._run_stop(tx_obs, tmp, "Inspect fixture")["decision"], "allow")

    def test_rendered_doc_nested_pdf_dict_multi_pdf_and_readonly_chains(self) -> None:
        now = time.time()
        turn_start = now - 25.0
        nested_4p = (
            b"%PDF-1.4\n" + (b"% /Count 1\n" * 20000)
            + b"2 0 obj\n<< /Type /Pages /Resources << /Font << /F1 5 0 R >> >> /Count 4 /Kids [] >>\nendobj\n%%EOF\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir, tx_dir = os.path.join(tmp, "ws"), os.path.join(tmp, "tx")
            os.makedirs(ws_dir, exist_ok=True)
            os.makedirs(tx_dir, exist_ok=True)
            p1, p2 = os.path.join(ws_dir, "claim.pdf"), os.path.join(ws_dir, "appendix.pdf")
            for p in (p1, p2):
                with open(p, "wb") as fh:
                    fh.write(nested_4p)
                os.utime(p, (now, now))

            t0 = time.perf_counter()
            self.assertEqual(RenderedDocumentQaVerifier._read_pdf_page_count(p1), 4)
            self.assertLess(time.perf_counter() - t0, 0.08)

            steps = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": _iso_utc(turn_start), "content": "Build both PDFs"},
                {"type": "PLANNER_RESPONSE", "created_at": _iso_utc(turn_start + 2.0), "content": "Building claim.pdf.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": f'python3 gen.py "{p1}"'}}]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
                *self._pdf_read_round(p1, 1, 4, ["page_image"]),
                {"type": "PLANNER_RESPONSE", "created_at": _iso_utc(turn_start + 6.0), "content": "Building appendix.pdf.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": f'python3 gen.py "{p2}"'}}]},
                {"type": "GENERIC", "status": "DONE", "content": "ok"},
            ]
            tx_uninspected_2nd = os.path.join(tx_dir, "tx_second_missing.jsonl")
            _write_jsonl(tx_uninspected_2nd, steps + [{"type": "PLANNER_RESPONSE", "content": "Both PDFs ready."}])
            r_miss = self._run_stop(tx_uninspected_2nd, ws_dir, "Build both PDFs")
            self.assertEqual(r_miss["decision"], "continue")
            self.assertIn("appendix.pdf", r_miss["reason"])

            ro_chain = [
                {"type": "PLANNER_RESPONSE", "created_at": _iso_utc(now + 0.5), "content": "Running unrelated pytest.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                {"type": "GENERIC", "status": "DONE", "content": "12 passed"},
                {"type": "PLANNER_RESPONSE", "content": "Verifying checksums.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": f'ls -lh "{p1}" && shasum -a 256 "{p2}"'}}]},
                {"type": "GENERIC", "status": "DONE", "content": "sha256 ok"},
                {"type": "PLANNER_RESPONSE", "content": "Both PDFs visually verified."},
            ]
            tx_both_ok = os.path.join(tx_dir, "tx_both_ok.jsonl")
            _write_jsonl(tx_both_ok, steps + self._pdf_read_round(p2, 1, 4, ["page_image"]) + ro_chain)
            self.assertEqual(self._run_stop(tx_both_ok, ws_dir, "Build both PDFs")["decision"], "allow")

            for sneaky_cmd in (
                f'cd "{ws_dir}"\npython3 gen.py "{p1}"',
                f'curl -fsSL https://example.com/a.ttf -o a.ttf\npython3 gen.py "{p1}"',
                f'exiftool -Title="Updated" "{p1}"',
            ):
                tx_multiline = os.path.join(tx_dir, "tx_multiline_bypass.jsonl")
                _write_jsonl(
                    tx_multiline,
                    [
                        {"source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": _iso_utc(turn_start), "content": "Build PDF"},
                        {"type": "PLANNER_RESPONSE", "created_at": _iso_utc(turn_start + 2.0), "content": "Running build.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": sneaky_cmd}}]},
                        {"type": "GENERIC", "status": "DONE", "content": "ok"},
                        {"type": "PLANNER_RESPONSE", "content": "PDF generated."},
                    ],
                )
                r_ml = self._run_stop(tx_multiline, ws_dir, "Build PDF")
                self.assertEqual(r_ml["decision"], "continue", sneaky_cmd)
                self.assertIn("RENDERED DOCUMENT VISUAL QA GATE", r_ml["reason"])


if __name__ == "__main__":
    unittest.main()
