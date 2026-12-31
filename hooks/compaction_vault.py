"""
Loss-free post-compaction memory vault (`v6.1.0`).

Recovers critical session state directly from `transcript_full.jsonl` once after each
`CHECKPOINT` compaction (`~512K` tokens), curing Antigravity's `~64KB` FIFO `CHECKPOINT`
truncation bug where early long prompts push recent user turns and `<summary>` past the
truncation cutoff (`<truncated N bytes>`).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

from dialogue_policy import DialoguePolicy
from models import is_user_turn_boundary, unwrap_transcript_args

VAULT_TAG_PREFIX = "[COMPACTION_MEMORY_VAULT:cp="
PARENT_VAULT_TAG_PREFIX = "[PARENT_SESSION_MEMORY_VAULT:parent="
BRAIN_UUID_RE = re.compile(r"/brain/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)")
MAX_VAULT_UTF8_BYTES = 14000
MAX_PARENT_VAULT_UTF8_BYTES = 8500
FILES_BUDGET_BYTES = 1800
CONSTRAINTS_BUDGET_BYTES = 2600
LEDGER_BUDGET_BYTES = 7200
SNAPSHOT_BUDGET_BYTES = 1800
MAX_SINGLE_TURN_BYTES = 850

USER_REQ_RE = re.compile(r"<USER_REQUEST>([\s\S]*?)</USER_REQUEST>")
UPLOADED_MEDIA_RE = re.compile(
    r"(?m)^\s*-\s+((?:/|[A-Za-z]:[\\/])[^\r\n]*?[\\/]\.user_uploaded[\\/]([^\s\r\n\\/]+))"
)
MAX_PARENT_META_BYTES = 65536
MAX_PARENT_NOTES_BYTES = 3200
CONTINUITY_HEADER_RE = re.compile(r"^\[CONTINUITY HANDOFF\b", re.IGNORECASE)
WHITESPACE_RUN_RE = re.compile(r"[ \t]{2,}")
BLANK_LINES_RE = re.compile(r"\n{3,}")
LEGACY_INLINE_PROGRESS_LINE_RE = re.compile(
    r"^[ \t]*(?:>{0,2}[ \t]*)?(?:"
    r"(?:(?:[-*+\u2022]|\d+[.)])[ \t]+)?(?:#{1,6}[ \t]+)?(?:[*_]{1,3}[ \t]*)?(?:"
    r"\u041f\u0440\u043e\u0433\u0440\u0435\u0441\u0441|Progress|\u0428\u0430\u0433\u0438|Steps|\u05d4\u05ea\u05e7\u05d3\u05de\u05d5\u05ea"
    r")(?:[ \t]*[*_]{1,3})?(?:[ \t]*:[ \t]*(?:[*_]{1,3}[ \t]*)?|[ \t]+(?:[*_]{1,3}[ \t]*)?)\(?\d+[ \t]*(?:/|\b(?:\u0438\u0437|of)\b)[ \t]*\d+\)?[^\n]*|"
    r"(?:(?:[-*+\u2022]|\d+[.)])[ \t]+)?(?:[*_]{1,3}[ \t]*)?"
    r"(?:`[✓✔☑✅▶►▷⏳🔄○◯◻☐⬜]\ufe0f?`(?![ \t]*[:\-\u2013=])|[✓✔☑✅▶►▷⏳🔄○◯◻☐⬜]\ufe0f?)"
    r"(?:[ \t]*[*_]{1,3})?[ \t]+[^\n]+"
    r")[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)

TRIVIAL_NOISE_TURN_RE = re.compile(
    r"^[\s.!?]*(?:ok|okay|k|yes|no|yep|thanks|thx|go|continue|lgtm|"
    r"\u0434\u0430|\u043d\u0435\u0442|\u043e\u043a|\u043e\u043a\u0435\u0439|\u0430\u0433\u0430|\u0443\u0433\u0443|"
    r"\u0441\u043f\u0430\u0441\u0438\u0431\u043e|\u043f\u043e\u043d\u044f\u043b|\u0445\u043e\u0440\u043e\u0448\u043e|"
    r"\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0439|\u0434\u0430\u0432\u0430\u0439)[\s.!?]*$",
    re.IGNORECASE,
)

HARD_CONSTRAINT_SENTENCE_RE = re.compile(
    r"(?:\b(?:never|do\s+not|don't|must(?:\s+not)?|always|forbidden|strictly|only\s+use|remember\s+that|important)\b|"
    r"\b(?:\u043d\u0438\u043a\u043e\u0433\u0434\u0430|\u043d\u0435\s+\u0441\u043c\u0435\u0439\w*|"
    r"\u043d\u0435\s+\u0442\u0440\u043e\u0433\u0430\u0439\w*|\u0437\u0430\u043f\u0440\u0435\u0449\w*|"
    r"\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e|\u0432\u0441\u0435\u0433\u0434\u0430|"
    r"\u0442\u043e\u043b\u044c\u043a\u043e\s+\u0442\u0430\u043a|\u0431\u0435\u0437\s+\u043f\u0440\u0438\u0432\u044f\w*|"
    r"\u0437\u0430\u043f\u043e\u043c\u043d\u0438|\u043d\u0435\s+\u0434\u043e\u043b\u0436\w+)\b|"
    r"(?:\u05dc\u05e2\u05d5\u05dc\u05dd\s+\u05d0\u05dc|\u05d0\u05e1\u05d5\u05e8|\u05d7\u05d5\u05d1\u05d4))",
    re.IGNORECASE,
)

PRIMARY_READ_EXTS = frozenset(
    {
        ".docx", ".pdf", ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
        ".sql", ".csv", ".py", ".ts", ".tsx", ".js", ".jsx", ".html", ".css", ".go", ".rs",
    }
)


@dataclass(frozen=True)
class UserTurnRecord:
    step_idx: int
    timestamp: str
    text: str
    was_compacted: bool = False


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _clip_utf8_head_tail(text: str, max_bytes: int, pointer: str = "") -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    marker = f" ... {pointer} ... " if pointer else " ... "
    m_bytes = marker.encode("utf-8")
    avail = max(64, max_bytes - len(m_bytes))
    head_b = int(avail * 0.62)
    tail_b = avail - head_b
    head = raw[:head_b].decode("utf-8", errors="ignore").rstrip()
    tail = raw[-tail_b:].decode("utf-8", errors="ignore").lstrip() if tail_b > 20 else ""
    return f"{head}{marker}{tail}" if tail else f"{head}{marker.rstrip()}"


def _parse_relevant_step(raw_line: bytes) -> dict[str, Any] | None:
    if (
        b'"USER_INPUT"' not in raw_line
        and b'"PLANNER_RESPONSE"' not in raw_line
        and b'"CHECKPOINT"' not in raw_line
    ):
        return None
    try:
        parsed = json.loads(raw_line.decode("utf-8", errors="replace"))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


class CompactionMemoryVault:
    """Builds a single deduplicated, byte-bounded pre-compaction memory vault per CHECKPOINT."""

    @staticmethod
    def vault_marker(checkpoint_step_idx: int) -> str:
        return f"{VAULT_TAG_PREFIX}{checkpoint_step_idx}]"

    @staticmethod
    def parent_vault_marker(parent_id: str) -> str:
        return f"{PARENT_VAULT_TAG_PREFIX}{parent_id[:8]}]"

    @classmethod
    def resolve_parent_session(cls, child_transcript_path: str) -> tuple[str, str, str]:
        """Return (parent_id, parent_transcript_path, context_notes) if child continues a parent chat."""
        if not child_transcript_path:
            return ("", "", "")
        expanded = os.path.abspath(os.path.expanduser(child_transcript_path))
        norm_exp = expanded.replace("\\", "/")
        m_self = BRAIN_UUID_RE.search(norm_exp)
        self_uuid = m_self.group(1) if m_self else ""
        brain_root = norm_exp.split("/brain/")[0] + "/brain" if "/brain/" in norm_exp else ""
        child_brain_dir = os.path.join(brain_root, self_uuid) if (brain_root and self_uuid) else ""

        if child_brain_dir and cls._is_owned_regular_file(os.path.join(child_brain_dir, ".parent_session.json")):
            meta_file = os.path.join(child_brain_dir, ".parent_session.json")
            try:
                if os.path.getsize(meta_file) <= MAX_PARENT_META_BYTES:
                    with open(meta_file, "r", encoding="utf-8") as fh:
                        meta = json.loads(fh.read(MAX_PARENT_META_BYTES))
                else:
                    meta = None
            except (OSError, ValueError):
                meta = None
            if isinstance(meta, dict):
                p_tr = cls._resolve_safe_parent_transcript(
                    str(meta.get("parentTranscriptPath") or ""), brain_root, self_uuid
                )
                if p_tr:
                    m_p = BRAIN_UUID_RE.search(p_tr.replace("\\", "/"))
                    p_id = str(meta.get("parentConversationId") or (m_p.group(1) if m_p else "parent"))
                    raw_notes = str(meta.get("contextNotes") or "").strip()
                    notes = _clip_utf8_head_tail(raw_notes, MAX_PARENT_NOTES_BYTES) if raw_notes else ""
                    return (p_id, p_tr, notes)

        if not cls._is_owned_regular_file(expanded) or not brain_root:
            return ("", "", "")
        try:
            with open(expanded, "rb") as fh:
                first_line = fh.readline(131072).decode("utf-8", errors="replace")
        except OSError:
            return ("", "", "")
        norm_first = first_line.replace("\\\\", "/").replace("\\", "/")
        for cand_uuid in BRAIN_UUID_RE.findall(norm_first):
            if cand_uuid != self_uuid:
                cand_tr = cls._resolve_safe_parent_transcript(
                    os.path.join(brain_root, cand_uuid, ".system_generated", "logs", "transcript.jsonl"),
                    brain_root,
                    self_uuid,
                )
                if cand_tr:
                    return (cand_uuid, cand_tr, "")
        return ("", "", "")

    @classmethod
    def build_parent_session_vault(cls, child_transcript_path: str) -> str:
        parent_id, parent_source, notes = cls.resolve_parent_session(child_transcript_path)
        if not parent_id or not parent_source:
            return ""
        user_turns, modified_files, read_files, recent_deliverables = cls._scan_pre_checkpoint_history(
            parent_source, 10**9
        )
        if not user_turns and not modified_files and not read_files and not notes:
            return ""
        marker = cls.parent_vault_marker(parent_id)
        sections: list[str] = [
            f"{marker} LOSS-FREE PARENT CONVERSATION MEMORY LEDGER (inherited from parent session "
            f"`{parent_id}` across ALL topics discussed there - treat every case, file path, constraint, "
            "and chronological turn below as active ground truth; re-read only the listed files your next action "
            "depends on, and all foundational sources for formal, legal, financial, postmortem, or factually "
            "challenged drafts):"
        ]
        if notes:
            sections.append("0. PARENT MULTI-TOPIC DOSSIER:\n" + notes)
        for sec in (
            cls._format_files_section(modified_files, read_files),
            cls._format_constraints_section(user_turns),
            cls._format_chronological_user_ledger(user_turns, parent_source),
            cls._format_deliverables_snapshot(recent_deliverables),
        ):
            if sec:
                sections.append(sec)
        sections.append(
            f"PARENT VERBATIM RECALL INDEX: Full untruncated JSON records for every `[step=N]` above live at "
            f"`{parent_source}` (read specific `step_index` records or listed files whenever full detail is needed)."
        )
        assembled = "\n\n".join(sections)
        if _utf8_len(assembled) > MAX_PARENT_VAULT_UTF8_BYTES:
            assembled = _clip_utf8_head_tail(
                assembled, MAX_PARENT_VAULT_UTF8_BYTES, f"[see {parent_source}]"
            )
        return assembled

    @classmethod
    def build_recovery_vault(cls, transcript_path: str, checkpoint_step_idx: int) -> str:
        if not transcript_path or checkpoint_step_idx < 0:
            return ""
        source_path = cls._resolve_best_transcript(transcript_path)
        if not source_path:
            return ""

        user_turns, modified_files, read_files, recent_deliverables = cls._scan_pre_checkpoint_history(
            source_path, checkpoint_step_idx
        )
        if not user_turns and not modified_files and not read_files:
            return ""

        marker = cls.vault_marker(checkpoint_step_idx)
        sections: list[str] = [
            f"{marker} LOSS-FREE PRE-COMPACTION MEMORY LEDGER (recovered directly from uncompacted disk "
            f"transcript up to step {checkpoint_step_idx}; built-in CHECKPOINT summaries truncate above "
            "~64KB - treat every file path, hard constraint, and chronological turn below as active ground truth; "
            "re-read only the listed files your next action depends on, and all foundational sources for formal, "
            "legal, financial, postmortem, or factually challenged drafts):"
        ]

        for sec in (
            cls._format_files_section(modified_files, read_files),
            cls._format_constraints_section(user_turns),
            cls._format_chronological_user_ledger(user_turns, source_path),
            cls._format_deliverables_snapshot(recent_deliverables),
        ):
            if sec:
                sections.append(sec)

        sections.append(
            f"VERBATIM RECALL INDEX: Full untruncated JSON records for every `[step=N]` above remain on disk at "
            f"`{source_path}` (query specific `step_index` lines only when full verbatim detail is needed)."
        )

        assembled = "\n\n".join(sections)
        if _utf8_len(assembled) > MAX_VAULT_UTF8_BYTES:
            assembled = _clip_utf8_head_tail(
                assembled, MAX_VAULT_UTF8_BYTES, f"[see {source_path}]"
            )
        return assembled

    @staticmethod
    def _is_owned_regular_file(path: str) -> bool:
        try:
            if not path or os.path.islink(path):
                return False
            st = os.lstat(path)
            getuid = getattr(os, "getuid", None)
            same_owner = True if getuid is None else (st.st_uid == getuid())
            return os.path.isfile(path) and same_owner
        except OSError:
            return False

    @classmethod
    def _resolve_safe_parent_transcript(cls, raw_path: str, brain_root: str, self_uuid: str) -> str:
        if not raw_path or not brain_root:
            return ""
        best = cls._resolve_best_transcript(raw_path)
        if not best or not cls._is_owned_regular_file(best):
            return ""
        real_best = os.path.realpath(best)
        real_root = os.path.realpath(brain_root).rstrip("\\/")
        if not os.path.normcase(real_best).startswith(os.path.normcase(real_root) + os.sep):
            return ""
        norm_rel = real_best.replace("\\", "/")
        m_uuid = BRAIN_UUID_RE.search(norm_rel)
        if not m_uuid or m_uuid.group(1) == self_uuid:
            return ""
        if not norm_rel.endswith(("/.system_generated/logs/transcript_full.jsonl", "/.system_generated/logs/transcript.jsonl")):
            return ""
        return real_best

    @classmethod
    def _resolve_best_transcript(cls, transcript_path: str) -> str:
        if not transcript_path:
            return ""
        expanded = os.path.abspath(os.path.expanduser(transcript_path))
        full_cand = os.path.join(os.path.dirname(expanded), "transcript_full.jsonl")
        for cand in (full_cand, expanded):
            if cls._is_owned_regular_file(cand):
                return cand
        return ""

    @classmethod
    def _scan_pre_checkpoint_history(
        cls,
        source_path: str,
        checkpoint_step_idx: int,
    ) -> tuple[list[UserTurnRecord], list[str], list[str], list[tuple[int, str]]]:
        user_turns: list[UserTurnRecord] = []
        modified_files: list[str] = []
        read_files: list[str] = []
        deliverables: list[tuple[int, str]] = []

        try:
            with open(source_path, "rb") as fh:
                for raw_line in fh:
                    obj = _parse_relevant_step(raw_line)
                    if obj is None:
                        continue
                    s_idx = obj.get("step_index")
                    step_num = int(s_idx) if isinstance(s_idx, int) else -1
                    if step_num >= checkpoint_step_idx:
                        break
                    stype = obj.get("type")
                    if stype == "USER_INPUT" and is_user_turn_boundary(obj):
                        rec = cls._extract_user_record(obj, step_num)
                        if rec is not None:
                            user_turns.append(rec)
                    elif stype == "PLANNER_RESPONSE":
                        cls._record_planner_step(obj, step_num, modified_files, read_files, deliverables)
        except OSError:
            return ([], [], [], [])

        return (user_turns, modified_files, read_files, deliverables[-2:])

    @staticmethod
    def _extract_user_record(obj: dict[str, Any], step_num: int) -> UserTurnRecord | None:
        if obj.get("source") != "USER_EXPLICIT":
            return None
        raw = str(obj.get("content") or "").strip()
        if not raw:
            return None
        m_req = USER_REQ_RE.search(raw) if "<USER_REQUEST>" in raw and "</USER_REQUEST>" in raw else None
        body = m_req.group(1).strip() if m_req else raw
        uploads = [m.group(2) for m in UPLOADED_MEDIA_RE.finditer(raw)] if ".user_uploaded" in raw else []
        if not body and not uploads:
            return None
        if not uploads and len(body) <= 24 and TRIVIAL_NOISE_TURN_RE.match(body):
            return None

        body = WHITESPACE_RUN_RE.sub(" ", BLANK_LINES_RE.sub("\n\n", body)).strip()
        was_compacted = False
        if CONTINUITY_HEADER_RE.search(body) and _utf8_len(body) > 1200:
            body = _clip_utf8_head_tail(body, 900, f"migrated handoff at step_index={step_num}")
            was_compacted = True
        if uploads:
            att = ", ".join(uploads[:4])
            suffix = f" (+{len(uploads) - 4} more)" if len(uploads) > 4 else ""
            body = f"{body} [attachments: {att}{suffix}]".strip()

        created = str(obj.get("created_at") or "")
        short_ts = created[:16].replace("T", " ") if len(created) >= 16 else ""
        return UserTurnRecord(step_idx=step_num, timestamp=short_ts, text=body, was_compacted=was_compacted)

    @classmethod
    def _record_planner_step(
        cls,
        obj: dict[str, Any],
        step_num: int,
        modified_files: list[str],
        read_files: list[str],
        deliverables: list[tuple[int, str]],
    ) -> None:
        tcs = obj.get("tool_calls")
        if isinstance(tcs, list):
            for tc in tcs:
                if isinstance(tc, dict):
                    cls._record_single_file_tool(tc, modified_files, read_files)

        text = str(obj.get("content") or "").strip()
        if text and not tcs:
            if DialoguePolicy.check_no_inline_progress_checklist(text) is not None:
                chunks = re.split(r"(```[\s\S]*?```)", text)
                scrubbed = "".join(
                    LEGACY_INLINE_PROGRESS_LINE_RE.sub("", c) if i % 2 == 0 else c for i, c in enumerate(chunks)
                )
            else:
                scrubbed = text
            cleaned_deliv = BLANK_LINES_RE.sub("\n", scrubbed).strip()
            if len(cleaned_deliv) >= 180:
                deliverables.append((step_num, cleaned_deliv))
                if len(deliverables) > 4:
                    del deliverables[:-3]

    @staticmethod
    def _record_single_file_tool(
        tc: dict[str, Any],
        modified_files: list[str],
        read_files: list[str],
    ) -> None:
        tname = str(tc.get("name") or "")
        if tname not in ("write_file", "edit_file", "read_file"):
            return
        args = unwrap_transcript_args(tc.get("args"))
        p = str(args.get("Path") or "").strip().strip('"')
        norm = p.replace("\\", "/")
        if not p or "/.system_generated/" in norm:
            return
        if tname in ("write_file", "edit_file"):
            if p in modified_files:
                modified_files.remove(p)
            modified_files.append(p)
            return
        if os.path.splitext(p.lower())[1] in PRIMARY_READ_EXTS and "/scratch/" not in norm:
            if p in read_files:
                read_files.remove(p)
            read_files.append(p)

    @staticmethod
    def _format_files_section(modified_files: list[str], read_files: list[str]) -> str:
        lines: list[str] = []
        if modified_files:
            lines.append("Modified/Created: " + ", ".join(f"`{p}`" for p in modified_files[-24:]))
        unread_primary = [p for p in read_files[-20:] if p not in modified_files[-24:]]
        if unread_primary:
            lines.append("Primary Read Sources: " + ", ".join(f"`{p}`" for p in unread_primary[-16:]))
        if not lines:
            return ""
        block = "1. PRE-COMPACTION FILES ON DISK:\n" + "\n".join(lines)
        return _clip_utf8_head_tail(block, FILES_BUDGET_BYTES)

    @staticmethod
    def _format_constraints_section(user_turns: list[UserTurnRecord]) -> str:
        seen_norm: set[str] = set()
        picked: list[str] = []
        for rec in user_turns:
            if CONTINUITY_HEADER_RE.search(rec.text):
                continue
            for raw_sent in re.split(r"(?<=[.!?\n])\s+", rec.text):
                sent = raw_sent.strip()
                if not (18 <= len(sent) <= 360) or not HARD_CONSTRAINT_SENTENCE_RE.search(sent):
                    continue
                norm = re.sub(r"\W+", "", sent.lower())[:90]
                if len(norm) >= 10 and norm not in seen_norm:
                    seen_norm.add(norm)
                    ts_lbl = f" {rec.timestamp}" if rec.timestamp else ""
                    picked.append(f"- [step={rec.step_idx}{ts_lbl}] {sent}")

        if not picked:
            return ""
        selected_tail: list[str] = []
        used = 64
        for item in reversed(picked):
            cost = _utf8_len(item) + 1
            if used + cost > CONSTRAINTS_BUDGET_BYTES:
                break
            selected_tail.append(item)
            used += cost
        selected_tail.reverse()
        return "2. PINNED USER CONSTRAINTS & CORRECTIONS:\n" + "\n".join(selected_tail)

    @staticmethod
    def _format_chronological_user_ledger(user_turns: list[UserTurnRecord], source_path: str) -> str:
        if not user_turns:
            return ""

        base_name = os.path.basename(source_path)
        formatted: list[tuple[int, str]] = []
        for idx, rec in enumerate(user_turns):
            ts_lbl = f" {rec.timestamp}" if rec.timestamp else ""
            clipped = _clip_utf8_head_tail(
                rec.text,
                MAX_SINGLE_TURN_BYTES,
                f"full verbatim at step_index={rec.step_idx} in {base_name}",
            )
            formatted.append((idx, f"- [step={rec.step_idx}{ts_lbl}] {clipped}"))

        header = "3. CHRONOLOGICAL USER REQUEST LEDGER (strict t1 < t2 < ... order):"
        budget = LEDGER_BUDGET_BYTES - _utf8_len(header) - 32

        chosen_indices: set[int] = set()
        used = 0
        for idx, line in formatted[:2]:
            cost = _utf8_len(line) + 1
            if used + cost <= budget // 4:
                chosen_indices.add(idx)
                used += cost

        # Reserve ~28% of ledger budget for stratified mid-session substantive turns
        # so multi-topic chats never lose an entire middle topic between head and tail.
        mid_candidates = [
            idx
            for idx in range(2, max(2, len(formatted) - 10))
            if len(user_turns[idx].text) >= 45 and not user_turns[idx].was_compacted
        ]
        if mid_candidates:
            mid_budget = int(budget * 0.28)
            stride = max(1, len(mid_candidates) // 10)
            for idx in mid_candidates[::stride]:
                cost = _utf8_len(formatted[idx][1]) + 1
                if used + cost <= (budget // 4) + mid_budget:
                    chosen_indices.add(idx)
                    used += cost

        for idx, line in reversed(formatted):
            if idx not in chosen_indices and used + _utf8_len(line) + 1 <= budget:
                chosen_indices.add(idx)
                used += _utf8_len(line) + 1

        ordered_lines: list[str] = []
        prev_idx = -1
        for idx in sorted(chosen_indices):
            if prev_idx >= 0 and idx > prev_idx + 1:
                skipped = idx - prev_idx - 1
                ordered_lines.append(
                    f"  ... ({skipped} earlier intermediate turns omitted; available in `{base_name}`) ..."
                )
            ordered_lines.append(formatted[idx][1])
            prev_idx = idx

        return header + "\n" + "\n".join(ordered_lines)

    @staticmethod
    def _format_deliverables_snapshot(deliverables: list[tuple[int, str]]) -> str:
        if not deliverables:
            return ""
        per_item = max(600, (SNAPSHOT_BUDGET_BYTES - 96) // len(deliverables))
        chunks = [
            f"- [step={s_idx}] {_clip_utf8_head_tail(txt, per_item, f'step_index={s_idx}')}"
            for s_idx, txt in deliverables
        ]
        return "4. LAST PRE-COMPACTION DELIVERABLE SNAPSHOT:\n" + "\n".join(chunks)
