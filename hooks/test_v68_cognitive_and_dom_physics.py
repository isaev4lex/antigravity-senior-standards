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

    @staticmethod
    def _run_dom_auditor_vm(scene_script: str) -> dict:
        node_harness = r"""
const fs = require("fs");
const vm = require("vm");
const src = fs.readFileSync(process.argv[1], "utf8");

function splitTopLevel(str, sep) {
  const out = [];
  let dp = 0, db = 0, q = "", s = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (q) { if (ch === q && str[i - 1] !== "\\") q = ""; continue; }
    if (ch === "'" || ch === '"') q = ch;
    else if (ch === "(") dp++;
    else if (ch === ")") dp = Math.max(0, dp - 1);
    else if (ch === "[") db++;
    else if (ch === "]") db = Math.max(0, db - 1);
    else if (!dp && !db && ch === sep) { out.push(str.slice(s, i).trim()); s = i + 1; }
  }
  out.push(str.slice(s).trim());
  return out.filter(Boolean);
}

function getAttr(el, name) {
  if (name === "id") return el.id || null;
  if (name === "class") return el.className || null;
  if (name.startsWith("data-")) {
    if (Object.prototype.hasOwnProperty.call(el._attrs, name)) return String(el._attrs[name]);
    const camel = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    return Object.prototype.hasOwnProperty.call(el.dataset, camel) ? String(el.dataset[camel]) : null;
  }
  if (Object.prototype.hasOwnProperty.call(el._attrs, name)) return String(el._attrs[name]);
  return el[name] !== undefined && el[name] !== "" && typeof el[name] === "string" ? el[name] : null;
}

function matchCompound(el, raw) {
  if (!el || !el.tagName) return false;
  if (raw === "*") return true;
  let rem = raw;
  const nots = [];
  rem = rem.replace(/:not\(([^()]*)\)/g, (_, inner) => { nots.push(inner); return ""; });
  for (const nSel of nots) { if (matchSelector(el, nSel)) return false; }
  const attrs = [];
  rem = rem.replace(/\[([^\]]+)\]/g, (_, a) => { attrs.push(a.trim()); return ""; });
  for (const expr of attrs) {
    const m = expr.match(/^([A-Za-z0-9_:-]+)(?:\s*([*^$|~]?=)\s*(?:'([^']*)'|"([^"]*)"|([^\s\]]+))(?:\s+([iI]))?)?$/);
    if (!m) return false;
    const val = getAttr(el, m[1]);
    if (!m[2]) { if (val === null) return false; continue; }
    if (val === null) return false;
    const needle = m[3] ?? m[4] ?? m[5] ?? "", ci = Boolean(m[6]);
    const lhs = ci ? val.toLowerCase() : val, rhs = ci ? needle.toLowerCase() : needle;
    if (m[2] === "=" && lhs !== rhs) return false;
    if (m[2] === "*=" && !lhs.includes(rhs)) return false;
    if (m[2] === "^=" && !lhs.startsWith(rhs)) return false;
    if (m[2] === "$=" && !lhs.endsWith(rhs)) return false;
  }
  if (rem.includes(":")) return false;
  const idM = rem.match(/#([A-Za-z0-9_:-]+)/);
  if (idM && el.id !== idM[1]) return false;
  rem = rem.replace(/#[A-Za-z0-9_:-]+/g, "");
  const classes = (el.className || "").split(/\s+/).filter(Boolean);
  for (const cm of rem.matchAll(/\.([A-Za-z0-9_:-]+)/g)) {
    if (!classes.includes(cm[1])) return false;
  }
  const tagPart = rem.replace(/\.[A-Za-z0-9_:-]+/g, "").trim();
  return !tagPart || tagPart === "*" || el.tagName.toLowerCase() === tagPart.toLowerCase();
}

function matchBranch(el, branch) {
  const parts = [];
  let dp = 0, db = 0, q = "", buf = "";
  for (let i = 0; i < branch.length; i++) {
    const ch = branch[i];
    if (q) { buf += ch; if (ch === q && branch[i - 1] !== "\\") q = ""; continue; }
    if (ch === "'" || ch === '"') { q = ch; buf += ch; continue; }
    if (ch === "(") dp++; else if (ch === ")") dp = Math.max(0, dp - 1);
    else if (ch === "[") db++; else if (ch === "]") db = Math.max(0, db - 1);
    if (!dp && !db && (ch === ">" || /\s/.test(ch))) {
      if (buf.trim()) { parts.push(buf.trim()); buf = ""; }
      if (ch === ">") {
        if (parts.length && parts[parts.length - 1] === " ") parts[parts.length - 1] = ">";
        else if (!parts.length || parts[parts.length - 1] !== ">") parts.push(">");
      } else if (parts.length && parts[parts.length - 1] !== ">" && parts[parts.length - 1] !== " ") {
        parts.push(" ");
      }
    } else buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  if (!parts.length || !matchCompound(el, parts[parts.length - 1])) return false;
  let cur = el, idx = parts.length - 2;
  while (idx >= 0) {
    const comb = parts[idx], prev = parts[idx - 1];
    idx -= 2;
    if (comb === ">") {
      cur = cur.parentElement;
      if (!cur || !matchCompound(cur, prev)) return false;
    } else {
      cur = cur.parentElement;
      while (cur && !matchCompound(cur, prev)) cur = cur.parentElement;
      if (!cur) return false;
    }
  }
  return true;
}

function matchSelector(el, sel) {
  return splitTopLevel(sel, ",").some((b) => matchBranch(el, b));
}

function makeEl(tag, opts = {}) {
  const el = {
    tagName: tag.toUpperCase(),
    id: opts.id || "",
    className: opts.className || "",
    classList: { contains: (c) => (opts.className || "").split(/\s+/).includes(c) },
    dataset: opts.dataset || {},
    disabled: Boolean(opts.disabled),
    readOnly: Boolean(opts.readOnly || (opts.attrs && Object.prototype.hasOwnProperty.call(opts.attrs, "readonly"))),
    tabIndex: opts.tabIndex ?? -1,
    innerText: opts.text || "",
    textContent: opts.text || "",
    value: "",
    placeholder: opts.placeholder || "",
    name: opts.name || "",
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
      borderTopWidth: "0px", borderBottomWidth: "0px", maskImage: "none", webkitMaskImage: "none",
      backgroundImage: "none", scrollbarWidth: "auto", backdropFilter: "none", webkitBackdropFilter: "none",
      gridTemplateColumns: "none", cursor: "pointer",
    }, opts.style || {}),
    _attrs: opts.attrs || {},
    _rangeRect: opts.rangeRect || null,
    getBoundingClientRect() { return this._rect; },
    getAttribute(k) { return getAttr(this, k); },
    hasAttribute(k) { return getAttr(this, k) !== null; },
    matches(sel) { return matchSelector(this, sel); },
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

function runScene(vw, vh, buildFn) {
  const body = makeEl("body", { rect: { left: 0, top: 0, right: vw, bottom: 1800, width: vw, height: 1800 }, scrollHeight: 1800, clientHeight: vh, clientWidth: vw, scrollWidth: vw });
  const docEl = makeEl("html", { rect: { left: 0, top: 0, right: vw, bottom: 1800, width: vw, height: 1800 }, scrollHeight: 1800, clientHeight: vh, clientWidth: vw, scrollWidth: vw });
  buildFn(body);
  const all = [];
  const collect = (n) => { all.push(n); n.children.forEach(collect); };
  collect(body);
  const sandbox = {
    HTMLElement: FakeHTMLElement,
    window: { innerWidth: vw, innerHeight: vh, devicePixelRatio: 2, scrollY: 0, screen: { width: vw }, visualViewport: { width: vw } },
    getComputedStyle: (el) => el._style,
    document: {
      documentElement: docEl,
      body,
      fonts: [],
      querySelectorAll: (sel) => body.querySelectorAll(sel),
      querySelector: (sel) => body.querySelector(sel),
      getElementById: (id) => all.find((e) => e.id === id) || null,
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
  return vm.runInNewContext(src, sandbox);
}
""" + "\n" + scene_script
        proc = subprocess.run(["node", "-e", node_harness, AUDITOR_JS_PATH], capture_output=True, text=True, check=True)
        return json.loads(proc.stdout)

    def test_dom_geometry_auditor_catches_webkit_button_vertical_clip_modal_trap_and_sibling_spill(self) -> None:
        self.assertLessEqual(os.path.getsize(AUDITOR_JS_PATH), 45600)
        with open(AUDITOR_JS_PATH, "r", encoding="utf-8") as fh:
            self.assertLessEqual(fh.read().count("\n") + 1, 635)

        report = self._run_dom_auditor_vm(
            r"""
const mobileRes = runScene(390, 844, (body) => {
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
  append(list, makeEl("button", {
    className: "episode-btn active",
    attrs: { role: "option" },
    text: "Episode 01 active card overlapped by Episode 00",
    rect: { left: 16, top: 302, right: 374, bottom: 396, width: 358, height: 94 },
    style: { display: "flex", flexDirection: "column", appearance: "none", webkitAppearance: "none" },
  }));
  append(body, makeEl("div", {
    className: "card",
    text: "Sliced card title line 2 cut horizontally",
    rect: { left: 16, top: 420, right: 374, bottom: 514, width: 358, height: 94 },
    clientHeight: 94, scrollHeight: 158, style: { overflowY: "hidden" },
  }));
  append(body, makeEl("div", {
    id: "episode-modal-body", className: "modal",
    rect: { left: 0, top: 224, right: 390, bottom: 844, width: 390, height: 620 },
    clientHeight: 620, scrollHeight: 980, style: { position: "fixed", overflowY: "hidden" },
  }));
  const iconGridBtn = append(body, makeEl("button", {
    className: "icon-btn", rect: { left: 16, top: 620, right: 160, bottom: 660, width: 144, height: 40 },
    style: { display: "grid", appearance: "auto" },
  }));
  append(iconGridBtn, makeEl("span", { rect: { left: 24, top: 632, right: 40, bottom: 648, width: 16, height: 16 } }));
  append(iconGridBtn, makeEl("span", { rect: { left: 48, top: 632, right: 140, bottom: 648, width: 92, height: 16 } }));
  const codeCardA = append(body, makeEl("div", {
    className: "card", rect: { left: 16, top: 680, right: 374, bottom: 820, width: 358, height: 140 },
    rangeRect: { left: 16, top: 680, right: 374, bottom: 1120, width: 358, height: 440 }, style: { overflowY: "visible" },
  }));
  append(codeCardA, makeEl("pre", {
    rect: { left: 24, top: 692, right: 366, bottom: 808, width: 342, height: 116 },
    clientHeight: 116, scrollHeight: 420, style: { overflowY: "auto" },
  }));
  append(body, makeEl("div", { className: "card", rect: { left: 16, top: 832, right: 374, bottom: 920, width: 358, height: 88 } }));
});
console.log(JSON.stringify(mobileRes));
"""
        )
        self.assertTrue(REQUIRED_DOM_AUDIT_METRICS.issubset(report.keys()))
        self.assertEqual(report["viewport"]["scrollHeight"], 1800)
        reasons = {item.get("reason") for item in report["clipped"]}
        self.assertIn("webkit-multiline-button-missing-appearance-none", reasons)
        self.assertIn("vertical-text-clipped", reasons)
        self.assertIn("unscrollable-modal-scroll-trap", reasons)
        occ_reasons = {item.get("reason") for item in report["fixedOverlayOcclusions"]}
        self.assertIn("sibling-overflow-collision", occ_reasons)
        self.assertFalse(any(item.get("element") == "button.icon-btn" for item in report["clipped"]))
        self.assertEqual(len(report["fixedOverlayOcclusions"]), 1)

    def test_dom_geometry_auditor_c1_strip_slicing_c2_search_ceiling_and_c3_popover_physics(self) -> None:
        payload = self._run_dom_auditor_vm(
            r"""
// 1. Mobile 390px swipeable pill track (overflow-x: auto; scrollbar-width: none) + mobile full-width search -> 0 false positives
const mobClean = runScene(390, 844, (body) => {
  const mobTrack = append(body, makeEl("div", {
    className: "pill-track",
    rect: { left: 16, top: 80, right: 374, bottom: 128, width: 358, height: 48 },
    clientWidth: 358, scrollWidth: 620,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "none" },
  }));
  append(mobTrack, makeEl("button", { text: "All", rect: { left: 16, top: 84, right: 96, bottom: 124, width: 80, height: 40 }, style: { appearance: "none", webkitAppearance: "none" } }));
  append(mobTrack, makeEl("button", { text: "Saved", rect: { left: 104, top: 84, right: 204, bottom: 124, width: 100, height: 40 }, style: { appearance: "none", webkitAppearance: "none" } }));
  append(mobTrack, makeEl("button", { text: "Completed", rect: { left: 320, top: 84, right: 420, bottom: 124, width: 100, height: 40 }, style: { appearance: "none", webkitAppearance: "none" } }));
  append(body, makeEl("input", {
    attrs: { type: "search", placeholder: "Search..." },
    rect: { left: 16, top: 148, right: 374, bottom: 192, width: 358, height: 44 },
  }));
});

// 2. Desktop 1440px positive detections (C.1, C.2, C.3)
const deskBad = runScene(1440, 900, (body) => {
  // C.1a: unindicated desktop overflow-x:auto strip (scrollbar-width:none, even with a vertical .chevron-down dropdown caret inside a pill!)
  //       + trailing Clear button cut in half as "Cl"
  const badStrip = append(body, makeEl("div", {
    className: "filter-strip",
    rect: { left: 80, top: 40, right: 680, bottom: 92, width: 600, height: 52 },
    clientWidth: 600, scrollWidth: 840,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "none" },
  }));
  const filterDd = append(badStrip, makeEl("button", { className: "pill-a", text: "Topic", rect: { left: 84, top: 46, right: 194, bottom: 86, width: 110, height: 40 } }));
  append(filterDd, makeEl("span", { className: "chevron-down", text: "v", rect: { left: 170, top: 58, right: 184, bottom: 74, width: 14, height: 16 } }));
  append(badStrip, makeEl("button", { className: "pill-b", text: "Level", rect: { left: 202, top: 46, right: 312, bottom: 86, width: 110, height: 40 } }));
  append(badStrip, makeEl("button", { className: "pill-clear", text: "Clear", rect: { left: 648, top: 46, right: 724, bottom: 86, width: 76, height: 40 } }));

  // C.1b: static overflow-x:hidden strip slicing a trailing action pill
  const hiddenStrip = append(body, makeEl("div", {
    className: "static-toolbar",
    rect: { left: 720, top: 40, right: 1120, bottom: 88, width: 400, height: 48 },
    clientWidth: 400, scrollWidth: 400,
    style: { display: "flex", overflowX: "hidden" },
  }));
  append(hiddenStrip, makeEl("button", { className: "act-1", text: "Export", rect: { left: 728, top: 44, right: 828, bottom: 84, width: 100, height: 40 } }));
  append(hiddenStrip, makeEl("button", { className: "act-sliced", text: "Reset", rect: { left: 1084, top: 44, right: 1164, bottom: 84, width: 80, height: 40 } }));

  // C.2a: full-bleed 1060px search input (> 780px ceiling)
  append(body, makeEl("input", {
    id: "full-bleed-search",
    attrs: { type: "search", placeholder: "Search topics..." },
    rect: { left: 80, top: 120, right: 1140, bottom: 168, width: 1060, height: 48 },
  }));
  // C.2b: narrow 320px search input inside an over-wide 1040px single-input visual shell
  const wideShell = append(body, makeEl("div", {
    className: "search-shell-tube",
    rect: { left: 80, top: 184, right: 1120, bottom: 234, width: 1040, height: 50 },
    style: { borderTopWidth: "1px", borderBottomWidth: "1px" },
  }));
  append(wideShell, makeEl("input", {
    id: "tubed-search",
    attrs: { type: "search", placeholder: "Filter items..." },
    rect: { left: 112, top: 190, right: 432, bottom: 228, width: 320, height: 38 },
  }));

  // C.3a: aria-controls paired search row [520px search-box][96px Cancel button] where search-panel (628px) overshoots across Cancel,
  //       has 0.90 translucent background (<0.93 even with blur), and collides with unmasked empty-state icon circle beneath
  const searchRow = append(body, makeEl("div", {
    className: "search-bar-row",
    rect: { left: 80, top: 270, right: 708, bottom: 318, width: 628, height: 48 },
    style: { position: "relative", backgroundColor: "transparent" },
  }));
  const searchBox = append(searchRow, makeEl("div", {
    className: "search-input-box",
    rect: { left: 80, top: 270, right: 600, bottom: 318, width: 520, height: 48 },
    style: { borderTopWidth: "1px", borderBottomWidth: "1px" },
  }));
  append(searchBox, makeEl("input", {
    id: "live-search",
    attrs: { type: "search", "aria-controls": "search-results-panel", placeholder: "Search lessons..." },
    rect: { left: 112, top: 274, right: 564, bottom: 314, width: 452, height: 40 },
  }));
  append(searchRow, makeEl("button", {
    className: "cancel-search-btn", text: "Cancel",
    rect: { left: 612, top: 270, right: 708, bottom: 318, width: 96, height: 48 },
  }));
  const badPop = append(searchRow, makeEl("div", {
    id: "search-results-panel", className: "search-panel",
    rect: { left: 80, top: 326, right: 708, bottom: 486, width: 628, height: 160 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.90)", backdropFilter: "blur(16px)" },
  }));
  append(badPop, makeEl("div", { text: "No matching items", rect: { left: 96, top: 342, right: 400, bottom: 378, width: 304, height: 36 } }));

  const emptyBlock = append(body, makeEl("div", {
    className: "empty-state",
    text: "Nothing matches your query",
    rect: { left: 140, top: 470, right: 640, bottom: 650, width: 500, height: 180 },
  }));
  append(emptyBlock, makeEl("div", {
    className: "empty-icon-circle",
    rect: { left: 362, top: 476, right: 418, bottom: 532, width: 56, height: 56 },
    style: { borderRadius: "28px" },
  }));

  // C.3b: shared-ancestor paired .autocomplete popover (0.94 alpha WITHOUT blur -> <0.96 bleed) + text-matched "Nothing matches" prompt within 48px
  const ancWrap = append(body, makeEl("div", {
    rect: { left: 760, top: 270, right: 1360, bottom: 318, width: 600, height: 48 },
    style: { position: "relative", backgroundColor: "transparent" },
  }));
  const ancBox = append(ancWrap, makeEl("div", {
    className: "search-field",
    rect: { left: 760, top: 270, right: 1200, bottom: 318, width: 440, height: 48 },
    style: { borderTopWidth: "1px", borderBottomWidth: "1px" },
  }));
  append(ancBox, makeEl("input", {
    attrs: { type: "search", placeholder: "Find notes..." },
    rect: { left: 788, top: 274, right: 1176, bottom: 314, width: 388, height: 40 },
  }));
  append(ancWrap, makeEl("div", {
    className: "autocomplete",
    rect: { left: 760, top: 324, right: 1320, bottom: 464, width: 560, height: 140 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.94)", backdropFilter: "none" },
  }));
  const textPromptEmpty = append(body, makeEl("div", {
    className: "zero-hits-card",
    text: "Nothing matches your filter. Clear filters to reset.",
    rect: { left: 780, top: 480, right: 1260, bottom: 640, width: 480, height: 160 },
  }));
  append(textPromptEmpty, makeEl("button", {
    className: "clear-filters-cta", text: "Clear filters",
    rect: { left: 960, top: 496, right: 1088, bottom: 536, width: 128, height: 40 },
  }));
});

// 3. Desktop 1440px clean negative controls
const deskClean = runScene(1440, 900, (body) => {
  // Header compact 240px search opening a 380px solid opaque search dropdown -> allowed
  const hdr = append(body, makeEl("header", { rect: { left: 0, top: 0, right: 1440, bottom: 64, width: 1440, height: 64 } }));
  const hdrWrap = append(hdr, makeEl("div", {
    className: "hdr-search", rect: { left: 960, top: 12, right: 1200, bottom: 52, width: 240, height: 40 },
    style: { position: "relative" },
  }));
  append(hdrWrap, makeEl("input", {
    attrs: { type: "search", placeholder: "Quick jump..." },
    rect: { left: 988, top: 14, right: 1192, bottom: 50, width: 204, height: 36 },
  }));
  append(hdrWrap, makeEl("div", {
    className: "search-dropdown",
    rect: { left: 820, top: 56, right: 1200, bottom: 236, width: 380, height: 180 },
    style: { position: "absolute", backgroundColor: "rgb(15, 23, 42)" },
  }));

  // Masked horizontal strip + arrow-afforded horizontal strip + native-scrollbar strip -> clean
  const maskedStrip = append(body, makeEl("div", {
    className: "masked-strip",
    rect: { left: 80, top: 90, right: 680, bottom: 138, width: 600, height: 48 },
    clientWidth: 600, scrollWidth: 860,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "none", maskImage: "linear-gradient(90deg, #000 85%, transparent)" },
  }));
  append(maskedStrip, makeEl("button", { text: "Tag 1", rect: { left: 84, top: 94, right: 174, bottom: 134, width: 90, height: 40 } }));
  append(maskedStrip, makeEl("button", { text: "Tag 2", rect: { left: 630, top: 94, right: 720, bottom: 134, width: 90, height: 40 } }));

  const arrowWrap = append(body, makeEl("div", { rect: { left: 80, top: 156, right: 730, bottom: 204, width: 650, height: 48 } }));
  const arrowStrip = append(arrowWrap, makeEl("div", {
    className: "arrow-strip",
    rect: { left: 80, top: 156, right: 680, bottom: 204, width: 600, height: 48 },
    clientWidth: 600, scrollWidth: 880,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "none" },
  }));
  append(arrowStrip, makeEl("button", { text: "Topic A", rect: { left: 84, top: 160, right: 184, bottom: 200, width: 100, height: 40 } }));
  append(arrowStrip, makeEl("button", { text: "Topic B", rect: { left: 200, top: 160, right: 300, bottom: 200, width: 100, height: 40 } }));
  append(arrowWrap, makeEl("button", {
    className: "strip-arrow", text: ">",
    attrs: { "data-scroll-arrow": "right", "aria-label": "Scroll filters right" },
    rect: { left: 686, top: 160, right: 726, bottom: 200, width: 40, height: 40 },
  }));

  // Exact 780px search input ceiling + centered 540px search box inside 1200px transparent layout row
  // + aligned 540px blurred opaque popover (0.95 >= 0.93) + dimmed empty state (opacity 0.15) + distant empty state (> 48px below)
  append(body, makeEl("input", {
    id: "exact-780-search",
    attrs: { type: "search", placeholder: "Search up to 780px..." },
    rect: { left: 80, top: 214, right: 860, bottom: 254, width: 780, height: 40 },
  }));
  const centerRow = append(body, makeEl("div", {
    className: "center-layout-row",
    rect: { left: 120, top: 266, right: 1320, bottom: 314, width: 1200, height: 48 },
    style: { backgroundColor: "transparent", borderTopWidth: "0px", borderBottomWidth: "0px" },
  }));
  const cleanBox = append(centerRow, makeEl("div", {
    className: "search-box",
    rect: { left: 450, top: 266, right: 990, bottom: 314, width: 540, height: 48 },
    style: { position: "relative", borderTopWidth: "1px", borderBottomWidth: "1px" },
  }));
  append(cleanBox, makeEl("input", {
    attrs: { type: "search", placeholder: "Search 540px..." },
    rect: { left: 484, top: 270, right: 954, bottom: 310, width: 470, height: 40 },
  }));
  append(cleanBox, makeEl("div", {
    className: "search-popover",
    rect: { left: 450, top: 320, right: 990, bottom: 460, width: 540, height: 140 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.95)", backdropFilter: "blur(18px)" },
  }));
  const maskedEmpty = append(body, makeEl("div", {
    className: "empty-state", text: "Nothing matches",
    rect: { left: 470, top: 468, right: 970, bottom: 588, width: 500, height: 120 },
    style: { opacity: "0.15" },
  }));
  append(maskedEmpty, makeEl("div", { className: "empty-icon", rect: { left: 696, top: 476, right: 744, bottom: 524, width: 48, height: 48 } }));

  const distantEmpty = append(body, makeEl("div", {
    className: "empty-distant", text: "No results below",
    rect: { left: 470, top: 530, right: 970, bottom: 640, width: 500, height: 110 },
  }));
  append(distantEmpty, makeEl("div", { className: "empty-icon-far", rect: { left: 696, top: 540, right: 744, bottom: 588, width: 48, height: 48 } }));

  // Non-search narrow combobox (150px, no sibling button) opening a 280px [role='listbox'] -> clean
  const cbWrap = append(body, makeEl("div", {
    rect: { left: 80, top: 660, right: 230, bottom: 704, width: 150, height: 44 },
    style: { position: "relative" },
  }));
  append(cbWrap, makeEl("input", {
    attrs: { role: "combobox", placeholder: "Country" },
    rect: { left: 80, top: 660, right: 230, bottom: 704, width: 150, height: 44 },
  }));
  append(cbWrap, makeEl("div", {
    attrs: { role: "listbox" },
    rect: { left: 80, top: 708, right: 360, bottom: 840, width: 280, height: 132 },
    style: { position: "absolute", backgroundColor: "rgb(15, 23, 42)" },
  }));

  // Multi-control <form role="search"> toolbar (1080px) with 680px search input + Search CTA -> clean
  const searchForm = append(body, makeEl("form", {
    attrs: { role: "search" },
    rect: { left: 420, top: 660, right: 1380, bottom: 712, width: 960, height: 52 },
  }));
  append(searchForm, makeEl("input", {
    attrs: { type: "search", placeholder: "Search logs..." },
    rect: { left: 428, top: 666, right: 1108, bottom: 706, width: 680, height: 40 },
  }));
  append(searchForm, makeEl("button", {
    text: "Search",
    rect: { left: 1120, top: 666, right: 1224, bottom: 706, width: 104, height: 40 },
  }));
});

console.log(JSON.stringify({ mobClean, deskBad, deskClean }));
"""
        )

        mob_clean = payload["mobClean"]
        self.assertEqual(mob_clean["clippedCount"], 0, mob_clean["clipped"])
        self.assertEqual(mob_clean["oversizedFormControlCount"], 0, mob_clean["oversizedFormControls"])

        desk_bad = payload["deskBad"]
        self.assertTrue(REQUIRED_DOM_AUDIT_METRICS.issubset(desk_bad.keys()))
        clip_by_el = [(c.get("element"), c.get("reason"), c.get("child")) for c in desk_bad["clipped"]]
        self.assertIn(("div.filter-strip", "desktop-unindicated-horizontal-scroll-strip", None), clip_by_el)
        self.assertIn(("div.filter-strip", "control-sliced-by-horizontal-strip", "button.pill-clear"), clip_by_el)
        self.assertIn(("div.static-toolbar", "control-sliced-by-horizontal-strip", "button.act-sliced"), clip_by_el)

        ov_ctrls = desk_bad["oversizedFormControls"]
        self.assertEqual(len(ov_ctrls), 2, ov_ctrls)
        self.assertEqual({c.get("element") for c in ov_ctrls}, {"input#full-bleed-search", "div.search-shell-tube"})
        self.assertTrue(all(c.get("reason") == "oversized-search-input" and c.get("maxPx") == 780 for c in ov_ctrls))

        desk_occ = desk_bad["fixedOverlayOcclusions"]
        self.assertEqual(len([o for o in desk_occ if o.get("reason") == "search-popover-overshoots-input-box"]), 2, desk_occ)
        self.assertEqual(len([o for o in desk_occ if o.get("reason") == "translucent-search-popover-bleed"]), 2, desk_occ)
        self.assertEqual(len([o for o in desk_occ if o.get("reason") == "search-popover-unmasked-empty-state"]), 2, desk_occ)
        panel_overshoot = next(
            o for o in desk_occ if o.get("overlay") == "div#search-results-panel.search-panel" and o.get("reason") == "search-popover-overshoots-input-box"
        )
        self.assertEqual(panel_overshoot["occluded"], "div.search-input-box")
        self.assertEqual(panel_overshoot["overlapPx"], "628>520")

        desk_clean = payload["deskClean"]
        self.assertEqual(desk_clean["clippedCount"], 0, desk_clean["clipped"])
        self.assertEqual(desk_clean["oversizedFormControlCount"], 0, desk_clean["oversizedFormControls"])
        self.assertEqual(desk_clean["fixedOverlayOcclusionCount"], 0, desk_clean["fixedOverlayOcclusions"])

    def test_dom_geometry_auditor_pass1_adversarial_false_positive_and_edge_case_cures(self) -> None:
        payload = self._run_dom_auditor_vm(
            r"""
// 1. Mobile 390px outer overflow:hidden card wrapping an inner overflow-x:auto pill track -> 0 false positives
const mobNestedClean = runScene(390, 844, (body) => {
  const outerCard = append(body, makeEl("div", {
    className: "card",
    rect: { left: 16, top: 60, right: 374, bottom: 132, width: 358, height: 72 },
    clientWidth: 358, scrollWidth: 358, clientHeight: 72, scrollHeight: 72,
    style: { overflowX: "hidden", overflowY: "hidden" },
  }));
  const innerTrack = append(outerCard, makeEl("div", {
    className: "pill-track",
    rect: { left: 24, top: 72, right: 366, bottom: 120, width: 342, height: 48 },
    clientWidth: 342, scrollWidth: 640,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "none" },
  }));
  append(innerTrack, makeEl("button", { text: "All", rect: { left: 24, top: 76, right: 110, bottom: 116, width: 86, height: 40 }, style: { appearance: "none", webkitAppearance: "none" } }));
  append(innerTrack, makeEl("button", { text: "Active", rect: { left: 118, top: 76, right: 220, bottom: 116, width: 102, height: 40 }, style: { appearance: "none", webkitAppearance: "none" } }));
  append(innerTrack, makeEl("button", { text: "Archived", rect: { left: 310, top: 76, right: 420, bottom: 116, width: 110, height: 40 }, style: { appearance: "none", webkitAppearance: "none" } }));
});

// 2. Desktop 1440px Pass-1 false-positive regression suite -> ALL counts MUST stay 0!
const deskFpClean = runScene(1440, 900, (body) => {
  // (a) Header with Workspace/Language [role="combobox"] + readOnly input opening [role="listbox"] next to Save button,
  //     plus header search flyout with distant Sign Out button (>36px away) and user-chip
  const hdr = append(body, makeEl("header", { rect: { left: 0, top: 0, right: 1440, bottom: 64, width: 1440, height: 64 } }));
  const wsWrap = append(hdr, makeEl("div", {
    rect: { left: 32, top: 12, right: 290, bottom: 52, width: 258, height: 40 },
    style: { position: "relative" },
  }));
  append(wsWrap, makeEl("input", {
    readOnly: true,
    attrs: { role: "combobox", value: "Acme Prod" },
    rect: { left: 32, top: 12, right: 180, bottom: 52, width: 148, height: 40 },
  }));
  append(wsWrap, makeEl("button", { text: "Save", rect: { left: 192, top: 12, right: 280, bottom: 52, width: 88, height: 40 } }));
  append(wsWrap, makeEl("div", {
    attrs: { role: "listbox" },
    rect: { left: 32, top: 56, right: 292, bottom: 196, width: 260, height: 140 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.85)" },
  }));
  const hdrSearchRow = append(hdr, makeEl("div", {
    rect: { left: 420, top: 12, right: 1400, bottom: 52, width: 980, height: 40 },
    style: { position: "relative" },
  }));
  const hdrSearchBox = append(hdrSearchRow, makeEl("div", {
    className: "search-box",
    rect: { left: 420, top: 12, right: 660, bottom: 52, width: 240, height: 40 },
    style: { borderTopWidth: "1px", borderBottomWidth: "1px" },
  }));
  append(hdrSearchBox, makeEl("input", {
    attrs: { type: "search", placeholder: "Jump to..." },
    rect: { left: 444, top: 14, right: 652, bottom: 50, width: 208, height: 36 },
  }));
  append(hdrSearchRow, makeEl("span", { className: "user-name", text: "Ada Lovelace", rect: { left: 1160, top: 18, right: 1280, bottom: 46, width: 120, height: 28 } }));
  append(hdrSearchRow, makeEl("button", { text: "Sign Out", rect: { left: 1296, top: 12, right: 1396, bottom: 52, width: 100, height: 40 } }));
  append(hdrSearchRow, makeEl("div", {
    className: "search-dropdown",
    rect: { left: 420, top: 56, right: 820, bottom: 216, width: 400, height: 160 },
    style: { position: "absolute", backgroundColor: "transparent", backgroundImage: "linear-gradient(180deg, rgb(15, 23, 42), rgb(30, 41, 59))", opacity: "" },
  }));

  // (b) Native-scrollbar desktop strip (scrollbarWidth: "auto") even with trailing button straddling right edge -> clean
  const nativeSbStrip = append(body, makeEl("div", {
    className: "native-sb-strip",
    rect: { left: 60, top: 90, right: 660, bottom: 142, width: 600, height: 52 },
    clientWidth: 600, scrollWidth: 860,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "auto" },
  }));
  append(nativeSbStrip, makeEl("button", { text: "Item 1", rect: { left: 64, top: 96, right: 164, bottom: 136, width: 100, height: 40 } }));
  append(nativeSbStrip, makeEl("button", { text: "Item 2", rect: { left: 620, top: 96, right: 720, bottom: 136, width: 100, height: 40 } }));

  // (c) Ellipsized inline link container (<div style="overflow:hidden;text-overflow:ellipsis"><a style="display:inline">...</a></div>) -> clean
  const ellLine = append(body, makeEl("div", {
    rect: { left: 700, top: 96, right: 1020, bottom: 124, width: 320, height: 28 },
    clientWidth: 320, scrollWidth: 480,
    style: { overflowX: "hidden", textOverflow: "ellipsis" },
  }));
  append(ellLine, makeEl("a", { attrs: { href: "/cat" }, text: "Docs", rect: { left: 700, top: 98, right: 748, bottom: 120, width: 48, height: 22 }, style: { display: "inline" } }));
  append(ellLine, makeEl("a", { attrs: { href: "/cat/long" }, text: "Very long inline article link title", rect: { left: 756, top: 98, right: 1120, bottom: 120, width: 364, height: 22 }, style: { display: "inline" } }));

  // (d) Off-viewport (left: -9999px) and ancestor-clipped (max-height: 0; overflow: hidden) closed popovers linked via aria-controls -> clean
  append(body, makeEl("input", {
    attrs: { type: "search", "aria-controls": "offscreen-search-pop", placeholder: "Search docs..." },
    rect: { left: 60, top: 164, right: 420, bottom: 208, width: 360, height: 44 },
  }));
  append(body, makeEl("div", {
    id: "offscreen-search-pop", className: "search-panel",
    rect: { left: -9999, top: 212, right: -9400, bottom: 392, width: 599, height: 180 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.5)" },
  }));
  const zeroClipAnc = append(body, makeEl("div", {
    rect: { left: 460, top: 210, right: 980, bottom: 210, width: 520, height: 0 },
    clientWidth: 520, clientHeight: 0, scrollWidth: 520, scrollHeight: 0,
    style: { overflowY: "hidden", overflowX: "hidden" },
  }));
  append(body, makeEl("input", {
    attrs: { type: "search", "aria-controls": "clipped-search-pop", placeholder: "Search API..." },
    rect: { left: 460, top: 164, right: 820, bottom: 208, width: 360, height: 44 },
  }));
  append(zeroClipAnc, makeEl("div", {
    id: "clipped-search-pop", className: "search-panel",
    rect: { left: 460, top: 212, right: 980, bottom: 380, width: 520, height: 168 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.4)" },
  }));

  // (e) 2-column filter bar: [Left: 340px search input] + [Right: Sort button(aria-haspopup=listbox) + open role=listbox + Export button]
  //     PLUS 1040px table controls bar with compact 320px borderless filled-pill search + "Showing 1-25 of 1,280" -> clean!
  const twoColBar = append(body, makeEl("div", {
    className: "table-controls",
    text: "Showing 1-25 of 1,280",
    rect: { left: 60, top: 236, right: 1100, bottom: 288, width: 1040, height: 52 },
    style: { position: "relative" },
  }));
  append(twoColBar, makeEl("input", {
    attrs: { type: "search", placeholder: "Filter rows..." },
    rect: { left: 72, top: 242, right: 392, bottom: 282, width: 320, height: 40 },
    style: { borderTopWidth: "0px", backgroundColor: "rgb(15, 23, 42)" },
  }));
  append(twoColBar, makeEl("button", {
    text: "Sort: Recent",
    attrs: { "aria-haspopup": "listbox", "aria-expanded": "true" },
    rect: { left: 740, top: 242, right: 890, bottom: 282, width: 150, height: 40 },
  }));
  append(twoColBar, makeEl("button", {
    text: "Export",
    rect: { left: 902, top: 242, right: 998, bottom: 282, width: 96, height: 40 },
  }));
  append(twoColBar, makeEl("div", {
    attrs: { role: "listbox" },
    rect: { left: 740, top: 292, right: 980, bottom: 442, width: 240, height: 150 },
    style: { position: "absolute", backgroundColor: "rgba(15, 23, 42, 0.85)" },
  }));

  // (f) Tall opaque gradient search popover completely enclosing an underlying .empty-state icon & CTA,
  //     plus Tailwind "empty:hidden" / "star-empty" badges and a 48px "Clear filters" bar directly beneath -> clean!
  const encBox = append(body, makeEl("div", {
    className: "search-box",
    rect: { left: 60, top: 470, right: 600, bottom: 518, width: 540, height: 48 },
    style: { position: "relative", borderTopWidth: "1px", borderBottomWidth: "1px", opacity: "" },
  }));
  append(encBox, makeEl("input", {
    attrs: { type: "search", placeholder: "Search catalog..." },
    rect: { left: 92, top: 474, right: 568, bottom: 514, width: 476, height: 40 },
    style: { opacity: "" },
  }));
  append(encBox, makeEl("div", {
    className: "search-popover",
    rect: { left: 60, top: 522, right: 600, bottom: 780, width: 540, height: 258 },
    style: { position: "absolute", backgroundColor: "transparent", backgroundImage: "linear-gradient(180deg, rgb(15, 23, 42), rgb(23, 37, 84))", opacity: "" },
  }));
  const enclosedEmpty = append(body, makeEl("div", {
    className: "empty-state", text: "No results",
    rect: { left: 100, top: 550, right: 560, bottom: 740, width: 460, height: 190 },
  }));
  append(enclosedEmpty, makeEl("div", { className: "empty-icon", rect: { left: 300, top: 570, right: 356, bottom: 626, width: 56, height: 56 } }));
  append(enclosedEmpty, makeEl("button", { text: "Reset", rect: { left: 278, top: 660, right: 378, bottom: 700, width: 100, height: 40 } }));

  const twBadge = append(body, makeEl("div", {
    className: "empty:hidden star-empty",
    rect: { left: 100, top: 790, right: 420, bottom: 834, width: 320, height: 44 },
  }));
  append(twBadge, makeEl("span", { className: "star-icon", rect: { left: 112, top: 796, right: 144, bottom: 828, width: 32, height: 32 } }));
  const shortFilterBar = append(body, makeEl("div", {
    text: "Active tags Clear filters",
    rect: { left: 100, top: 788, right: 520, bottom: 836, width: 420, height: 48 },
  }));
  append(shortFilterBar, makeEl("button", { text: "Clear filters", rect: { left: 380, top: 792, right: 500, bottom: 832, width: 120, height: 40 } }));
});

// 3. Breadcrumb <span class="chevron-right"> in <main> + <span class="chevron-right"> inside a strip text pill MUST NOT blind C.1!
const deskUnblinded = runScene(1440, 900, (body) => {
  const main = append(body, makeEl("main", { rect: { left: 0, top: 0, right: 1440, bottom: 900, width: 1440, height: 900 } }));
  const crumbs = append(main, makeEl("div", { rect: { left: 60, top: 40, right: 360, bottom: 68, width: 300, height: 28 } }));
  append(crumbs, makeEl("span", { className: "chevron-right", text: ">", rect: { left: 120, top: 44, right: 136, bottom: 64, width: 16, height: 20 } }));
  const strip = append(main, makeEl("div", {
    className: "unindicated-strip",
    rect: { left: 60, top: 76, right: 660, bottom: 128, width: 600, height: 52 },
    clientWidth: 600, scrollWidth: 880,
    style: { display: "flex", overflowX: "auto", scrollbarWidth: "none", opacity: "" },
  }));
  const pill1 = append(strip, makeEl("button", { text: "Next Module", rect: { left: 64, top: 82, right: 194, bottom: 122, width: 130, height: 40 } }));
  append(pill1, makeEl("span", { className: "chevron-right", text: ">", rect: { left: 172, top: 92, right: 186, bottom: 112, width: 14, height: 20 } }));
  append(strip, makeEl("button", { className: "sliced-pill", text: "Reset All", rect: { left: 624, top: 82, right: 724, bottom: 122, width: 100, height: 40 } }));
});

console.log(JSON.stringify({ mobNestedClean, deskFpClean, deskUnblinded }));
"""
        )

        self.assertEqual(payload["mobNestedClean"]["clippedCount"], 0, payload["mobNestedClean"]["clipped"])
        fp = payload["deskFpClean"]
        self.assertEqual(fp["clippedCount"], 0, fp["clipped"])
        self.assertEqual(fp["oversizedFormControlCount"], 0, fp["oversizedFormControls"])
        self.assertEqual(fp["fixedOverlayOcclusionCount"], 0, fp["fixedOverlayOcclusions"])

        unblind = payload["deskUnblinded"]
        unblind_reasons = {c.get("reason") for c in unblind["clipped"]}
        self.assertIn("desktop-unindicated-horizontal-scroll-strip", unblind_reasons)
        self.assertIn("control-sliced-by-horizontal-strip", unblind_reasons)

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
