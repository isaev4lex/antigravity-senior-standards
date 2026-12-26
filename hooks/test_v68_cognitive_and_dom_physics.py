"""Regression tests for v6.8.0 Context Truncation Immunity, Token Economy, Cohesive UI Authorship, DOM Physics & Visual QA."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import tempfile
import unittest

from autonomous_orchestration_policy import AutonomousOrchestrationPolicy
from browser_workflow_policy import BrowserWorkflowPolicy
from card_retriever import CardRetriever
from root_cause_policy import MAX_PRE_INVOCATION_UTF8_BYTES, RootCausePolicy
from slash_command_router import SlashCommandAutoRouter
from stop_gate import TurnCompletionGate
from task_watchdog_policy import BackgroundTaskWatchdogPolicy
from visual_qa_verifier import REQUIRED_DOM_AUDIT_METRICS, VisualAndReplyVerifier

PLUGIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDITOR_JS_PATH = os.path.join(PLUGIN_DIR, "skills", "product-ui-ux-qa", "scripts", "audit_dom_geometry.js")


def _write_png(path: str, width: int, height: int) -> None:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr)


class TestCognitiveArchitectureAndDomPhysics(unittest.TestCase):
    """End-to-end verification of all 6 systemic root-cause cures in v6.8.0."""

    def test_pre_invocation_active_cards_first_48kb_ceiling_and_rehydrated_vault_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_uid = "11111111-2222-3333-4444-555555555555"
            c_uid = "22222222-3333-4444-5555-666666666666"
            p_logs = os.path.join(tmp, "brain", p_uid, ".system_generated", "logs")
            c_dir = os.path.join(tmp, "brain", c_uid)
            c_logs = os.path.join(c_dir, ".system_generated", "logs")
            os.makedirs(p_logs, exist_ok=True)
            os.makedirs(c_logs, exist_ok=True)

            p_tr = os.path.join(p_logs, "transcript_full.jsonl")
            with open(p_tr, "w", encoding="utf-8") as fh:
                for idx in range(1, 45):
                    fh.write(
                        json.dumps(
                            {
                                "step_index": idx,
                                "source": "USER_EXPLICIT",
                                "type": "USER_INPUT",
                                "content": f"<USER_REQUEST>NEVER leak secrets #{idx}. Historical parent task {idx}: "
                                + ("context " * 80)
                                + "</USER_REQUEST>",
                            }
                        )
                        + "\n"
                    )
            with open(os.path.join(c_dir, ".parent_session.json"), "w", encoding="utf-8") as fh:
                json.dump({"parentConversationId": p_uid, "parentTranscriptPath": p_tr}, fh)

            tr_compact = os.path.join(c_logs, "transcript.jsonl")
            tr_full = os.path.join(c_logs, "transcript_full.jsonl")
            ui_prompt = (
                "\u0421\u0434\u0435\u043b\u0430\u0439 \u0441\u0430\u0439\u0442 \u0430\u0434\u0430\u043f\u0442\u0438\u0432\u043d\u044b\u043c "
                "\u043f\u043e\u0434 \u0442\u0435\u043b\u0435\u0444\u043e\u043d, \u043f\u043e\u0447\u0438\u043d\u0438 \u043c\u043e\u0434\u0430\u043b\u043a\u0443 "
                "\u0438 \u043f\u0440\u043e\u0434\u0443\u043c\u0430\u0439 \u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\u0438\u044e \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430!"
            )

            # 1. Fresh fork Turn 0: active cards come BEFORE parent vault, total UTF-8 strictly <= 38,000 B (< 48 KiB cap)
            turn0_step = {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": ui_prompt}
            for p in (tr_compact, tr_full):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(turn0_step, ensure_ascii=False) + "\n")

            res0 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": ui_prompt, "transcriptPath": tr_compact})
            msg0 = res0["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg0.encode("utf-8")), MAX_PRE_INVOCATION_UTF8_BYTES)
            self.assertIn("[CARD:ui-preserve-proportions-qa]", msg0)
            self.assertIn("[PARENT_SESSION_MEMORY_VAULT:parent=11111111]", msg0)
            self.assertLess(msg0.index("[CARD:ui-preserve-proportions-qa]"), msg0.index("[PARENT_SESSION_MEMORY_VAULT:"))

            # 2. Simulate CHECKPOINT compaction at step 30 + truncated 4KB SYSTEM_MESSAGE in transcript.jsonl:
            #    - PARENT_SESSION_MEMORY_VAULT must NOT re-fire after CHECKPOINT!
            #    - COMPACTION_MEMORY_VAULT must fire ONCE at step 32 and NOT re-fire on Turn 34 even when hidden in <truncated> of transcript.jsonl!
            #    - A card chopped right before <truncated 9000 bytes> in transcript_full.jsonl is NOT poisoned as active!
            cp_steps_full = [
                turn0_step,
                {"step_index": 1, "type": "SYSTEM_MESSAGE", "content": msg0},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Done initial step."},
                {"step_index": 30, "type": "CHECKPOINT", "content": "Compacted summary"},
                {"step_index": 31, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": ui_prompt},
            ]
            for p in (tr_compact, tr_full):
                with open(p, "w", encoding="utf-8") as fh:
                    for item in cp_steps_full:
                        fh.write(json.dumps(item, ensure_ascii=False) + "\n")

            res_cp1 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": ui_prompt, "transcriptPath": tr_compact})
            msg_cp1 = res_cp1["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertNotIn("[PARENT_SESSION_MEMORY_VAULT:", msg_cp1)
            self.assertIn("[COMPACTION_MEMORY_VAULT:cp=30]", msg_cp1)
            self.assertLessEqual(len(msg_cp1.encode("utf-8")), MAX_PRE_INVOCATION_UTF8_BYTES)

            # Write full msg_cp1 into transcript_full.jsonl, but write 4KB-truncated version into transcript.jsonl
            trunc_compact = msg_cp1[:1200] + "\n<truncated 18000 bytes>\n" + msg_cp1[-400:]
            with open(tr_full, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 32, "type": "SYSTEM_MESSAGE", "content": msg_cp1}, ensure_ascii=False) + "\n")
                fh.write(json.dumps({"step_index": 33, "type": "PLANNER_RESPONSE", "content": "Updated CSS."}) + "\n")
            with open(tr_compact, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 32,
                            "type": "SYSTEM_MESSAGE",
                            "content": trunc_compact,
                            "truncated_fields": ["content"],
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                fh.write(json.dumps({"step_index": 33, "type": "PLANNER_RESPONSE", "content": "Updated CSS."}) + "\n")

            # Add 10 short user turns in the same uncompacted window (> old STICKY_USER_TURNS = 8):
            # Neither cp=30 vault nor core-kernel/ui-preserve-proportions-qa should re-inject!
            for extra in range(10):
                base_idx = 40 + extra * 2
                u_step = {"step_index": base_idx, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": f"Check item {extra}"}
                a_step = {"step_index": base_idx + 1, "type": "PLANNER_RESPONSE", "content": f"Checked {extra}."}
                for p in (tr_compact, tr_full):
                    with open(p, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(u_step) + "\n")
                        if extra < 9:
                            fh.write(json.dumps(a_step) + "\n")

            ctx_after_10 = CardRetriever.inspect_transcript_window(tr_compact)
            self.assertTrue(ctx_after_10.has_vault_for_last_checkpoint)
            self.assertIn("core-kernel", ctx_after_10.active_card_ids)
            self.assertIn("ui-preserve-proportions-qa", ctx_after_10.active_card_ids)

            res_turn_11 = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": ui_prompt, "transcriptPath": tr_compact})
            msg_turn_11 = (
                res_turn_11.get("injectSteps", [{}])[0].get("systemMessage", {}).get("systemMessage", "")
                if res_turn_11
                else ""
            )
            self.assertNotIn("[COMPACTION_MEMORY_VAULT:cp=30]", msg_turn_11)
            self.assertNotIn("[CARD:core-kernel]", msg_turn_11)
            self.assertNotIn("[CARD:ui-preserve-proportions-qa]", msg_turn_11)

            # Truncated-tag poisoning check: a card chopped mid-body before <truncated ...> is NOT marked active
            chopped_sys = (
                "[NATIVE_PROGRESS_OVERRIDE] Progress rule.\n\n"
                "[CARD:core-kernel] [SENIOR_STANDARDS_ROOT_CAUSE_MANDATE] Chopped kernel\n<truncated 5000 bytes>"
            )
            tr_chop = os.path.join(c_logs, "chopped.jsonl")
            with open(tr_chop, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "hi"}) + "\n")
                fh.write(json.dumps({"step_index": 2, "type": "SYSTEM_MESSAGE", "content": chopped_sys}) + "\n")
                fh.write(json.dumps({"step_index": 3, "type": "PLANNER_RESPONSE", "content": "ok"}) + "\n")
                fh.write(json.dumps({"step_index": 4, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "dashboard kpi"}) + "\n")
            ctx_chop = CardRetriever.inspect_transcript_window(tr_chop)
            self.assertNotIn("core-kernel", ctx_chop.active_card_ids)

    def test_clean_skill_excerpt_newline_clipping_and_cohesive_ui_vs_backend_sharding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. _read_safe_skill_excerpt never slices a word in half after frontmatter stripping
            sk_md = os.path.join(tmp, "SKILL.md")
            front = "---\nname: sample-proj\ndescription: Sample project skill\n---\n"
            long_body = ("Line with complete words and rules 1234567890.\n" * 220)
            with open(sk_md, "w", encoding="utf-8") as fh:
                fh.write(front + long_body)
            excerpt = SlashCommandAutoRouter._read_safe_skill_excerpt(sk_md)
            self.assertIn("[... read full skill via read_file(", excerpt)
            before_marker = excerpt.split("\n\n[... read full skill", 1)[0]
            self.assertTrue(before_marker.endswith("1234567890."), before_marker[-50:])

            # 2. Cohesive UI directory edits (index.html + 3 CSS files + 2 UI JS files + 1 server.py) are allowed
            #    in 1 thread on mobile-adaptation prompt (0 blind HTML/CSS subagent splits!)
            ui_dir = os.path.join(tmp, "study-portal")
            os.makedirs(ui_dir, exist_ok=True)
            cohesive_files = [
                os.path.join(ui_dir, "index.html"),
                os.path.join(ui_dir, "base.css"),
                os.path.join(ui_dir, "components.css"),
                os.path.join(ui_dir, "cinema.css"),
                os.path.join(ui_dir, "app.js"),
                os.path.join(ui_dir, "dom.js"),
                os.path.join(tmp, "serve_portal.py"),
            ]
            adapt_prompt = "\u0421\u0434\u0435\u043b\u0430\u0439 \u0441\u0430\u0439\u0442 \u0430\u0434\u0430\u043f\u0442\u0438\u0432\u043d\u044b\u043c \u043f\u043e\u0434 \u0442\u0435\u043b\u0435\u0444\u043e\u043d"
            tr_ui = os.path.join(tmp, "cohesive_ui.jsonl")
            with open(tr_ui, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": adapt_prompt}) + "\n")
                for p in cohesive_files[:-1]:
                    fh.write(json.dumps({"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(p)}}]}) + "\n")
                    fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "Edited"}) + "\n")

            verdict_cohesive = AutonomousOrchestrationPolicy.evaluate_pre_tool_multi_file_solo(
                cohesive_files[-1], {"cwd": tmp, "transcriptPath": tr_ui, "lastUserInput": adapt_prompt}
            )
            self.assertTrue(verdict_cohesive.allowed, verdict_cohesive.reason)

    def test_dom_geometry_auditor_catches_webkit_button_vertical_clip_modal_trap_and_sibling_spill(self) -> None:
        self.assertLessEqual(os.path.getsize(AUDITOR_JS_PATH), 46000)
        with open(AUDITOR_JS_PATH, "r", encoding="utf-8") as fh:
            self.assertLessEqual(fh.read().count("\n") + 1, 645)

        node_harness = r"""
const fs = require("fs");
const vm = require("vm");
const src = fs.readFileSync(process.argv[1], "utf8");

function makeEl(tag, opts = {}) {
  const el = {
    tagName: tag.toUpperCase(),
    id: opts.id || "",
    className: opts.className || "",
    classList: { contains: (c) => (opts.className || "").split(/\s+/).includes(c) },
    dataset: opts.dataset || {},
    disabled: false,
    tabIndex: opts.tabIndex ?? -1,
    innerText: opts.text || "",
    textContent: opts.text || "",
    value: "",
    placeholder: "",
    children: [],
    parentElement: null,
    previousElementSibling: null,
    nextElementSibling: null,
    clientWidth: opts.clientWidth ?? (opts.rect ? opts.rect.width : 320),
    scrollWidth: opts.scrollWidth ?? (opts.rect ? opts.rect.width : 320),
    clientHeight: opts.clientHeight ?? (opts.rect ? opts.rect.height : 48),
    scrollHeight: opts.scrollHeight ?? (opts.rect ? opts.rect.height : 48),
    scrollTop: 0,
    _rect: opts.rect || { left: 16, top: 100, right: 336, bottom: 148, width: 320, height: 48 },
    _style: Object.assign({
      display: "block", visibility: "visible", opacity: "1", position: "static",
      overflowX: "visible", overflowY: "visible", textOverflow: "clip",
      webkitLineClamp: "none", appearance: tag.toLowerCase() === "button" ? "auto" : "none",
      webkitAppearance: tag.toLowerCase() === "button" ? "button" : "none",
      flexDirection: "row", fontSize: "16px", lineHeight: "20px",
      paddingTop: "10px", paddingBottom: "10px", borderRadius: "12px",
      pointerEvents: "auto", backgroundColor: "rgb(31, 46, 74)", color: "rgb(255, 255, 255)",
      fontWeight: "500", boxShadow: "none", borderBottomColor: "rgb(0,0,0)", borderColor: "rgb(0,0,0)",
      gridTemplateColumns: "none", cursor: "pointer",
    }, opts.style || {}),
    _attrs: opts.attrs || {},
    _rangeRect: opts.rangeRect || null,
    getBoundingClientRect() { return this._rect; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); },
    matches(sel) {
      const tokens = sel.split(",").map(s => s.trim());
      return tokens.some(t => {
        if (t === "*") return true;
        if (t === tag.toLowerCase()) return true;
        if (t === "button" && tag.toLowerCase() === "button") return true;
        if (t === ".modal" && this.className.split(/\s+/).includes("modal")) return true;
        if (t === ".card" && this.className.split(/\s+/).includes("card")) return true;
        if (t === "[role='option']" && this._attrs.role === "option") return true;
        if (t === "[class*='episode']" && this.className.includes("episode")) return true;
        if (t.startsWith("input:not") && tag.toLowerCase() === "input") return true;
        return false;
      });
    },
    closest(sel) {
      for (let cur = this; cur; cur = cur.parentElement) { if (cur.matches && cur.matches(sel)) return cur; }
      return null;
    },
    contains(other) {
      for (let cur = other; cur; cur = cur.parentElement) { if (cur === this) return true; }
      return false;
    },
    querySelectorAll(sel) {
      const out = [];
      const walk = (n) => { for (const c of n.children) { if (c.matches(sel)) out.push(c); walk(c); } };
      walk(this);
      return out;
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
  };
  Object.setPrototypeOf(el, FakeHTMLElement.prototype);
  return el;
}
function FakeHTMLElement() {}
function append(parent, child) {
  child.parentElement = parent;
  if (parent.children.length) {
    const prev = parent.children[parent.children.length - 1];
    prev.nextElementSibling = child;
    child.previousElementSibling = prev;
  }
  parent.children.push(child);
  child.firstElementChild = child.children[0] || null;
  parent.firstElementChild = parent.children[0] || null;
  return child;
}

const body = makeEl("body", { rect: { left: 0, top: 0, right: 390, bottom: 1800, width: 390, height: 1800 }, scrollHeight: 1800, clientHeight: 844, clientWidth: 390, scrollWidth: 390 });
const docEl = makeEl("html", { rect: { left: 0, top: 0, right: 390, bottom: 1800, width: 390, height: 1800 }, scrollHeight: 1800, clientHeight: 844, clientWidth: 390, scrollWidth: 390 });

// 1. iOS WebKit multi-line <button class="episode-btn"> without appearance:none + overflowing text colliding with Card 01
const list = append(body, makeEl("div", { className: "playlist-list", rect: { left: 16, top: 200, right: 374, bottom: 600, width: 358, height: 400 } }));
const btn0 = append(list, makeEl("button", {
  className: "episode-btn",
  attrs: { role: "option" },
  text: "Episode 00 long multiline wrapped title spilling onto next card",
  rect: { left: 16, top: 200, right: 374, bottom: 294, width: 358, height: 94 },
  rangeRect: { left: 28, top: 211, right: 360, bottom: 360, width: 332, height: 149 },
  style: { display: "flex", flexDirection: "column", appearance: "auto", overflowY: "visible" },
}));
append(btn0, makeEl("svg", { rect: { left: 28, top: 213, right: 44, bottom: 229, width: 16, height: 16 }, style: { overflowX: "hidden", overflowY: "hidden" } }));
append(btn0, makeEl("img", { rect: { left: 48, top: 213, right: 64, bottom: 229, width: 16, height: 16 }, style: { overflowX: "clip", overflowY: "clip" } }));
append(btn0, makeEl("div", { className: "episode-top", rect: { left: 28, top: 211, right: 360, bottom: 264, width: 332, height: 53 } }));
append(btn0, makeEl("div", { className: "episode-name", rect: { left: 28, top: 271, right: 360, bottom: 290, width: 332, height: 19 } }));

const btn1 = append(list, makeEl("button", {
  className: "episode-btn active",
  attrs: { role: "option" },
  text: "Episode 01 active card overlapped by Episode 00",
  rect: { left: 16, top: 302, right: 374, bottom: 396, width: 358, height: 94 },
  style: { display: "flex", flexDirection: "column", appearance: "none", webkitAppearance: "none" },
}));

// 2. Vertically clipped fixed-height card (overflow-y: hidden, scrollHeight 158 > clientHeight 94)
append(body, makeEl("div", {
  className: "card",
  text: "Sliced card title line 2 cut horizontally",
  rect: { left: 16, top: 420, right: 374, bottom: 514, width: 358, height: 94 },
  clientHeight: 94,
  scrollHeight: 158,
  style: { overflowY: "hidden" },
}));

// 3. Unscrollable modal scroll-trap (#episode-modal-body with overflow-y: hidden and scrollHeight 980 > 620)
append(body, makeEl("div", {
  id: "episode-modal-body",
  className: "modal",
  rect: { left: 0, top: 224, right: 390, bottom: 844, width: 390, height: 620 },
  clientHeight: 620,
  scrollHeight: 980,
  style: { position: "fixed", overflowY: "hidden" },
}));

// 4. Negative controls: single-row horizontal grid <button> (span 0) & card with overflow-y:auto <pre> child must NOT false-positive
const iconGridBtn = append(body, makeEl("button", {
  className: "icon-btn",
  rect: { left: 16, top: 620, right: 160, bottom: 660, width: 144, height: 40 },
  style: { display: "grid", appearance: "auto" },
}));
append(iconGridBtn, makeEl("span", { rect: { left: 24, top: 632, right: 40, bottom: 648, width: 16, height: 16 } }));
append(iconGridBtn, makeEl("span", { rect: { left: 48, top: 632, right: 140, bottom: 648, width: 92, height: 16 } }));

const codeCardA = append(body, makeEl("div", {
  className: "card",
  rect: { left: 16, top: 680, right: 374, bottom: 820, width: 358, height: 140 },
  rangeRect: { left: 16, top: 680, right: 374, bottom: 1120, width: 358, height: 440 },
  style: { overflowY: "visible" },
}));
append(codeCardA, makeEl("pre", {
  rect: { left: 24, top: 692, right: 366, bottom: 808, width: 342, height: 116 },
  clientHeight: 116, scrollHeight: 420,
  style: { overflowY: "auto" },
}));
append(body, makeEl("div", {
  className: "card",
  rect: { left: 16, top: 832, right: 374, bottom: 920, width: 358, height: 88 },
}));

const all = [];
const collect = (n) => { all.push(n); n.children.forEach(collect); };
collect(body);

const sandbox = {
  HTMLElement: FakeHTMLElement,
  window: { innerWidth: 390, innerHeight: 844, devicePixelRatio: 2, scrollY: 0, screen: { width: 390 }, visualViewport: { width: 390 } },
  getComputedStyle: (el) => el._style,
  document: {
    documentElement: docEl,
    body,
    fonts: [],
    querySelectorAll: (sel) => body.querySelectorAll(sel),
    querySelector: (sel) => body.querySelector(sel),
    getElementById: (id) => all.find(e => e.id === id) || null,
    elementFromPoint: () => null,
    createRange: () => ({
      _r: { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 },
      selectNodeContents(el) { this._r = el._rangeRect || el._rect; },
      setStart() {},
      setEndBefore() {},
      getBoundingClientRect() { return this._r; },
    }),
  },
};
const res = vm.runInNewContext(src, sandbox);
console.log(JSON.stringify(res));
"""
        proc = subprocess.run(["node", "-e", node_harness, AUDITOR_JS_PATH], capture_output=True, text=True, check=True)
        report = json.loads(proc.stdout)
        self.assertEqual(report["viewport"]["scrollHeight"], 1800)
        reasons = {item.get("reason") for item in report["clipped"]}
        self.assertIn("webkit-multiline-button-missing-appearance-none", reasons)
        self.assertIn("vertical-text-clipped", reasons)
        self.assertIn("unscrollable-modal-scroll-trap", reasons)
        occ_reasons = {item.get("reason") for item in report["fixedOverlayOcclusions"]}
        self.assertIn("sibling-overflow-collision", occ_reasons)
        self.assertFalse(any(item.get("element") == "button.icon-btn" for item in report["clipped"]))
        self.assertEqual(len(report["fixedOverlayOcclusions"]), 1)

    def test_expression_file_subagent_ui_rollup_below_fold_mobile_and_preview_server_gates(self) -> None:
        # 1. chrome_eval(expressionFile=AUDITOR_JS_PATH) passes PreToolUse integrity gate with 0 pasted JS tokens
        ok_eval = BrowserWorkflowPolicy.evaluate_pre_tool(
            "call_mcp_tool",
            {
                "ServerName": "chrome-bridge_local_chrome",
                "ToolName": "chrome_eval",
                "Arguments": {"tabId": 1, "expressionFile": AUDITOR_JS_PATH},
            },
            {},
        )
        self.assertTrue(ok_eval.allowed, ok_eval.reason)

        with tempfile.TemporaryDirectory() as tmp:
            # 2. Subagent UI edit rollup (Hole 2A): child worker editing cinema.css forces Coordinator Visual QA!
            brain_root = os.path.join(tmp, ".gemini", "antigravity", "brain")
            p_cid = "aaaaaaaa-1111-2222-3333-444444444444"
            w_cid = "bbbbbbbb-1111-2222-3333-444444444444"
            p_logs = os.path.join(brain_root, p_cid, ".system_generated", "logs")
            w_logs = os.path.join(brain_root, w_cid, ".system_generated", "logs")
            os.makedirs(p_logs, exist_ok=True)
            os.makedirs(w_logs, exist_ok=True)
            ws_dir = os.path.join(tmp, "project")
            os.makedirs(os.path.join(ws_dir, "study-portal"), exist_ok=True)
            ui_css = os.path.join(ws_dir, "study-portal", "cinema.css")
            with open(ui_css, "w", encoding="utf-8") as fh:
                fh.write(".episode-btn { appearance: none; height: auto; }\n")

            w_tr = os.path.join(w_logs, "transcript.jsonl")
            with open(w_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": f"[Message] sender={p_cid} task"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(ui_css), "Content": '".a{}"'}}],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "Wrote file"}) + "\n")

            p_tr = os.path.join(p_logs, "transcript.jsonl")
            p_steps = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Make mobile layout responsive"},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Delegating CSS.",
                    "tool_calls": [
                        {"name": "invoke_subagent", "args": {"TypeName": '"self"', "Model": '"inherit"', "Role": '"CSS"', "Prompt": '"Edit"'}},
                    ],
                },
                {
                    "type": "GENERIC",
                    "content": f'Created the following subagent:\n{{\n  "conversationId": "{w_cid}",\n  "logAbsoluteUri": "file://{w_tr}"\n}}',
                },
                {"type": "SYSTEM_MESSAGE", "content": f"[Message] sender={w_cid} content=CSS updated."},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Running syntax test and reading svg.",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": '"python3 -m py_compile app.py"'}},
                        {"name": "read_file", "args": {"Path": json.dumps(os.path.join(ws_dir, "icon.svg"))}},
                    ],
                },
                {"type": "GENERIC", "content": "ok"},
                {"type": "GENERIC", "content": "<svg/>"},
                {"type": "PLANNER_RESPONSE", "content": "Mobile layout is ready."},
            ]
            with open(p_tr, "w", encoding="utf-8") as fh:
                for s in p_steps:
                    fh.write(json.dumps(s) + "\n")

            stop_blind = TurnCompletionGate.evaluate_stop(
                {
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "transcriptPath": p_tr,
                    "lastUserInput": "Make mobile layout responsive",
                    "cwd": ws_dir,
                }
            )
            self.assertEqual(stop_blind["decision"], "continue")
            self.assertIn("VISUAL QA GATE", stop_blind["reason"])

            # 3. Below-the-fold mobile coverage (Hole 2C) + unlinked PNG WxH receipt recovery (Hole 2E):
            desk_png = os.path.join(tmp, "desk_1440.png")
            mob_short_png = os.path.join(tmp, "mob_top_390.png")
            mob_full_deleted = os.path.join(tmp, "mob_full_390.png")
            _write_png(desk_png, 2880, 1800)
            _write_png(mob_short_png, 780, 1688)

            zero_desk = json.dumps({"viewport": {"width": 1440, "height": 900, "scrollHeight": 1100, "isMobile": False}, **{k: 0 for k in REQUIRED_DOM_AUDIT_METRICS}})
            tall_mob = json.dumps({"viewport": {"width": 390, "height": 844, "scrollHeight": 2100, "isMobile": True}, **{k: 0 for k in REQUIRED_DOM_AUDIT_METRICS}})

            above_fold_only = [
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": json.dumps(ui_css)}}]},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"', "Arguments": json.dumps({"tabId": 1, "expressionFile": AUDITOR_JS_PATH})}},
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_eval"', "Arguments": json.dumps({"tabId": 1, "expressionFile": AUDITOR_JS_PATH})}},
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_screenshot"', "Arguments": json.dumps({"tabId": 1, "savePath": desk_png})}},
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_screenshot"', "Arguments": json.dumps({"tabId": 1, "savePath": mob_short_png})}},
                        {"name": "read_file", "args": {"Path": json.dumps(desk_png)}},
                        {"name": "read_file", "args": {"Path": json.dumps(mob_short_png)}},
                    ],
                },
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{zero_desk}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"<untrusted_webpage_content>{tall_mob}</untrusted_webpage_content>"},
                {"type": "GENERIC", "content": f"Saved screenshot to {desk_png} (image/png, 2880x1800)"},
                {"type": "GENERIC", "content": f"Saved screenshot to {mob_short_png} (image/png, 780x1688)"},
                {"type": "GENERIC", "content": "PNG 1"},
                {"type": "GENERIC", "content": "PNG 2"},
            ]
            fold_issue = VisualAndReplyVerifier.verify_dual_viewport_qa(above_fold_only, 0, cwd=ws_dir) or ""
            self.assertIn("BELOW-THE-FOLD MOBILE VISUAL QA GATE", fold_issue)

            # Full-page mobile screenshot read via read_file AND deleted before Stop still passes via WxH receipt!
            full_fold_cleaned = above_fold_only + [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "call_mcp_tool", "args": {"ServerName": '"chrome-bridge_local_chrome"', "ToolName": '"chrome_screenshot"', "Arguments": json.dumps({"tabId": 1, "fullPage": True, "savePath": mob_full_deleted})}},
                        {"name": "read_file", "args": {"Path": json.dumps(mob_full_deleted)}},
                    ],
                },
                {"type": "GENERIC", "content": f"Saved screenshot to {mob_full_deleted} (image/png, 780x3600)"},
                {"type": "GENERIC", "content": "PNG full"},
            ]
            self.assertIsNone(VisualAndReplyVerifier.verify_dual_viewport_qa(full_fold_cleaned, 0, cwd=ws_dir))

            # 4. Custom serve_portal.py delivering LAN URL http://192.168.1.14:8765 stays alive (zero ZOMBIE TASK GATE)
            #    and triggers LIVE PREVIEW SERVER GATE if killed prematurely!
            lan_portal_steps = [
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": '"python3 serve_portal.py --port 8765"', "IsDaemon": True}},
                    ],
                },
                {"type": "GENERIC", "content": "Tool is running as a background task with task id: conv/task-77"},
                {"type": "PLANNER_RESPONSE", "content": "Open on your iPhone: http://192.168.1.14:8765/study-portal/"},
            ]
            self.assertIsNone(
                BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(lan_portal_steps, 0, None)
            )
            killed_lan_steps = [
                lan_portal_steps[0],
                lan_portal_steps[1],
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "manage_task", "args": {"Action": '"kill"', "TaskId": '"conv/task-77"'}}],
                },
                {"type": "GENERIC", "content": 'Task "conv/task-77" cancelled.'},
                lan_portal_steps[2],
            ]
            dead_lan_issue = (
                BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(killed_lan_steps, 0, 2) or ""
            )
            self.assertIn("LIVE PREVIEW SERVER GATE", dead_lan_issue)

            # Fenced code-block URL or stopped-server note after killing a temporary QA daemon must NOT false-positive
            fenced_note_steps = [
                lan_portal_steps[0],
                lan_portal_steps[1],
                killed_lan_steps[2],
                killed_lan_steps[3],
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "\u0412\u0440\u0435\u043c\u0435\u043d\u043d\u044b\u0439 \u0441\u0435\u0440\u0432\u0435\u0440 \u043d\u0430 http://127.0.0.1:8765 \u043e\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d.\n```bash\n# http://localhost:8765\n```",
                },
            ]
            self.assertIsNone(
                BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(fenced_note_steps, 0, 2)
            )
            ru_done_but_killed = [
                lan_portal_steps[0],
                lan_portal_steps[1],
                killed_lan_steps[2],
                killed_lan_steps[3],
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Temporary helper daemon stopped. \u0410\u0434\u0430\u043f\u0442\u0430\u0446\u0438\u044f \u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043d\u0430, \u043e\u0442\u043a\u0440\u044b\u0432\u0430\u0439: http://192.168.1.14:8765/study-portal/",
                },
            ]
            self.assertIn(
                "LIVE PREVIEW SERVER GATE",
                BackgroundTaskWatchdogPolicy.evaluate_daemon_and_preview_lifecycle(ru_done_but_killed, 0, 2) or "",
            )

            # 5. Subagent-delegated high-stakes edits + Wave-2 principal-auditor pass cleanly (zero Stop loop),
            #    subagent interactive HTML + trailing CSS requires interactive click, and ScreenshotCleanupPolicy parses WxH!
            from screenshot_cleanup_policy import SAVED_SCREENSHOT_OUT_RE

            m_shot = SAVED_SCREENSHOT_OUT_RE.search(f"Saved screenshot to {desk_png} (image/png, 2880x1800)")
            self.assertIsNotNone(m_shot)
            self.assertEqual(m_shot.group(1), desk_png)  # type: ignore[union-attr]

            os.makedirs(os.path.join(ws_dir, "finance"), exist_ok=True)
            hs_a = os.path.join(ws_dir, "finance", "wallet.py")
            hs_b = os.path.join(ws_dir, "finance", "payout_service.py")
            w_hs_cid = "cccccccc-1111-2222-3333-444444444444"
            w_hs_logs = os.path.join(brain_root, w_hs_cid, ".system_generated", "logs")
            os.makedirs(w_hs_logs, exist_ok=True)
            w_hs_tr = os.path.join(w_hs_logs, "transcript.jsonl")
            with open(w_hs_tr, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": f"[Message] sender={p_cid} task"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {"name": "write_file", "args": {"Path": json.dumps(hs_a), "Content": '"x = 1\\n"'}},
                                {"name": "write_file", "args": {"Path": json.dumps(hs_b), "Content": '"y = 2\\n"'}},
                            ],
                        }
                    )
                    + "\n"
                )
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "ok"}) + "\n")
                fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "ok"}) + "\n")

            delegated_hs_steps = [
                {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "Make payouts production-ready"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"self"', "Role": '"Finance Builder"', "Prompt": '"Build"'}}],
                },
                {"type": "GENERIC", "content": f'Created the following subagent:\n{{\n  "conversationId": "{w_hs_cid}",\n  "logAbsoluteUri": "file://{w_hs_tr}"\n}}'},
                {"type": "SYSTEM_MESSAGE", "content": f"[Message] sender={w_hs_cid} content=Done"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "invoke_subagent", "args": {"TypeName": '"principal-auditor"', "Role": '"Auditor"', "Prompt": '"Audit"'}}],
                },
                {"type": "GENERIC", "content": 'Created the following subagent:\n{\n  "conversationId": "dddddddd-1111-2222-3333-444444444444"\n}'},
                {"type": "SYSTEM_MESSAGE", "content": "[Message] sender=dddddddd-1111-2222-3333-444444444444 content=ZERO_DEFECTS"},
                {"type": "PLANNER_RESPONSE", "content": "Audited and verified."},
            ]
            p_hs_tr = os.path.join(p_logs, "transcript.jsonl")
            with open(p_hs_tr, "w", encoding="utf-8") as fh:
                for s in delegated_hs_steps:
                    fh.write(json.dumps(s) + "\n")
            self.assertIsNone(
                AutonomousOrchestrationPolicy.verify_subagent_audit_on_stop(
                    delegated_hs_steps, [hs_a, hs_b], "Make payouts production-ready", cwd=ws_dir, transcript_path=p_hs_tr
                )
            )
