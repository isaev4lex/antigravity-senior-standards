"""Stop-gate verifier requiring post-build visual page inspection on rendered PDF/Office deliverables."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
import urllib.parse

from models import resolve_tool_path, unwrap_transcript_args

DOC_EXT_GROUP = r"(?:pdf|docx|pptx|odt|odp)"
CMD_DOC_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (rf'"([^"\n;&|<>`]+\.{DOC_EXT_GROUP})"', rf"'([^'\n;&|<>`]+\.{DOC_EXT_GROUP})'", rf"(?<![\w./~-])([\w./~-]+\.{DOC_EXT_GROUP})\b")
)
FILE_URI_DOC_RE = re.compile(r"\]\(file://([^)\s\"'`>]+)\)", re.IGNORECASE)
BACKTICK_DOC_RE = re.compile(rf"`([^`\n]+\.{DOC_EXT_GROUP})`", re.IGNORECASE)
GENERIC_CREATED_AT_RE = re.compile(r"^Created At:\s*(\S+)", re.MULTILINE)
GENERIC_COMPLETED_AT_RE = re.compile(r"^Completed At:\s*(\S+)", re.MULTILINE)
SHOWING_PAGES_RE = re.compile(r"Showing page(?:s)? (\d+)(?:[-\u2013](\d+))?", re.IGNORECASE)
PDF_TYPE_PAGES_RE = re.compile(rb"/Type\s*/Pages\b")
PDF_OTHER_TYPE_RE = re.compile(rb"/Type\s*/(?!Pages\b)[A-Za-z]+")
PDF_OBJ_TOKEN_RE = re.compile(rb"\bobj\b")
PDF_COUNT_RE = re.compile(rb"/Count\s+(\d+)\b")
DOC_BUILD_CMD_RE = re.compile(
    r"(?:\.(?:pdf|docx|pptx|odt|odp)\b|\b(?:soffice|libreoffice|weasyprint|pandoc|reportlab|docx|pptx|wkhtmltopdf|xelatex|pdflatex|lualatex|typst)\b|\b(?:build_|generate_))",
    re.IGNORECASE,
)
QUOTED_SPAN_RE = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", re.DOTALL)
HARMLESS_REDIRECT_RE = re.compile(r"(?:\b[12]?>\s*/dev/null\b|\b[12]>&[12]\b)")
LINE_CONTINUATION_RE = re.compile(r"\\\r?\n")
SHELL_CHAIN_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|\r\n]+)")
LEADING_ENV_OR_PARENS_RE = re.compile(r"^\s*[()]*\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*")
EXIFTOOL_WRITE_FLAG_RE = re.compile(r"\bexiftool\b[^\n;&|]*?['\"\s]-[A-Za-z0-9_:-]+=")
READONLY_SEG_RE = re.compile(
    r"^(?:(?:cd|ls|mdls|stat|file|wc|du|shasum|sha256sum|sha1sum|md5|md5sum|pdfinfo|pdftotext|pdffonts|exiftool|echo|printf|pwd|date|true|head|tail|cat)\b|git\s+(?:-[Cc]\s+\S+\s+|--no-pager\s+)*(?:status|diff|log|show|rev-parse|branch)\b)"
)
FETCH_OR_VCS_SEG_RE = re.compile(r"^(?:(?:curl|wget)\b|git\s+(?:-[Cc]\s+\S+\s+)*(?:checkout|pull|clone|restore|fetch)\b)")
MAX_PDF_SCAN_BYTES = 15 * 1024 * 1024


class RenderedDocumentQaVerifier:
    """Requires visual page_image inspection via read_file on turn-built PDF/Office deliverables."""

    GATE_TAG = "RENDERED DOCUMENT VISUAL QA GATE"
    PAGE_DOC_EXTENSIONS = frozenset({".pdf", ".docx", ".pptx", ".odt", ".odp"})

    @classmethod
    def verify(cls, turn_steps: list[dict[str, Any]], cwd: str = "") -> str | None:
        if not turn_steps or any(cls.GATE_TAG in str(s.get("content") or "") for s in turn_steps if s.get("type") == "SYSTEM_MESSAGE"):
            return None
        has_mutating, direct_writes, cmd_records, candidates = cls._scan_turn_activity(turn_steps, cwd)
        if not has_mutating:
            return None
        turn_start = cls._parse_turn_start_epoch(turn_steps)
        for norm in candidates:
            try:
                doc_mtime = os.path.getmtime(norm)
            except OSError:
                continue
            if cls._was_modified_in_turn(norm, doc_mtime, turn_start, direct_writes, cmd_records):
                if issue := cls._verify_post_build_visual_reads(turn_steps, norm, cls._find_last_build_idx(turn_steps, norm, doc_mtime, direct_writes, cmd_records), cwd):
                    return issue
        return None

    @staticmethod
    def _parse_iso_epoch(raw_ts: Any) -> float | None:
        s = str(raw_ts or "").strip()
        try:
            dt = datetime.fromisoformat((s[:-1] + "+00:00") if s.endswith(("Z", "z")) else s) if s else None
            return (dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)).timestamp() if dt else None
        except ValueError:
            return None

    @classmethod
    def _parse_turn_start_epoch(cls, turn_steps: list[dict[str, Any]]) -> float | None:
        u_eps = [ep for s in turn_steps if s.get("type") == "USER_INPUT" for ep in (cls._parse_iso_epoch(s.get("created_at")),) if ep is not None]
        eps = u_eps or [ep for s in turn_steps for ep in (cls._parse_iso_epoch(s.get("created_at")),) if ep is not None]
        return min(eps) if eps else None

    @staticmethod
    def _shell_segments(cmd: str, *, allow_redirect: bool = False) -> list[str] | None:
        masked = LINE_CONTINUATION_RE.sub(" ", QUOTED_SPAN_RE.sub("__Q__", HARMLESS_REDIRECT_RE.sub(" ", cmd or "")))
        if "`" in masked or "$(" in masked or "<<" in masked or (not allow_redirect and (">" in masked or re.search(r"\btee\b", masked))):
            return None
        return [s for raw in SHELL_CHAIN_SPLIT_RE.split(masked) if (s := LEADING_ENV_OR_PARENS_RE.sub("", raw).strip())] or None

    @classmethod
    def _is_readonly_shell_chain(cls, cmd: str) -> bool:
        if EXIFTOOL_WRITE_FLAG_RE.search(cmd or ""):
            return False
        segs = cls._shell_segments(cmd, allow_redirect=False)
        return bool(segs) and all(bool(READONLY_SEG_RE.match(s)) for s in segs)

    @classmethod
    def _is_fetch_or_vcs_cmd(cls, cmd: str) -> bool:
        if EXIFTOOL_WRITE_FLAG_RE.search(cmd or ""):
            return False
        segs = cls._shell_segments(cmd, allow_redirect=True)
        return bool(segs) and any(bool(FETCH_OR_VCS_SEG_RE.match(s)) for s in segs) and all(bool(FETCH_OR_VCS_SEG_RE.match(s) or READONLY_SEG_RE.match(s)) for s in segs)

    @staticmethod
    def _extract_cmd_doc_names(cmd: str) -> tuple[set[str], set[str]]:
        bases = {os.path.basename(m.group(1)).lower() for pat in CMD_DOC_PATTERNS for m in pat.finditer(cmd)}
        return bases, {os.path.splitext(b)[0] for b in bases}

    @staticmethod
    def _collect_generics(turn_steps: list[dict[str, Any]], planner_idx: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for step in turn_steps[planner_idx + 1 :]:
            if step.get("type") not in ("GENERIC", "SYSTEM_MESSAGE"):
                break
            out.extend([step] if step.get("type") == "GENERIC" else [])
        return out

    @staticmethod
    def _is_errored(res: dict[str, Any] | None) -> bool:
        if not res:
            return False
        txt = str(res.get("content") or "").lstrip()
        return str(res.get("status") or "").upper() == "ERROR" or bool(res.get("error")) or txt.startswith("Encountered error in tool execution:") or "denied by pre-tool hook" in f"{res.get('error') or ''} {txt[:240]}".lower()

    @classmethod
    def _scan_turn_activity(cls, turn_steps: list[dict[str, Any]], cwd: str) -> tuple[bool, dict[str, int], list[tuple[int, str, dict[str, Any] | None]], list[str]]:
        has_mutating, final_text, direct_writes, cmd_records, raw_cands = False, "", {}, [], []
        for idx, step in enumerate(turn_steps):
            if step.get("type") != "PLANNER_RESPONSE":
                continue
            final_text = str(step.get("content") or "") if step.get("content") else final_text
            generics = cls._collect_generics(turn_steps, idx)
            for pos, tc in enumerate(step.get("tool_calls") or []):
                if not isinstance(tc, dict):
                    continue
                res, name, args = (generics[pos] if pos < len(generics) else None), str(tc.get("name") or ""), unwrap_transcript_args(tc.get("args"))
                if name in ("write_file", "edit_file"):
                    raw_p = str(args.get("Path") or "").strip()
                    if raw_p:
                        raw_cands.append(raw_p)
                    if not cls._is_errored(res):
                        has_mutating = True
                        rp = resolve_tool_path(raw_p, cwd) if raw_p else ""
                        if rp:
                            direct_writes[os.path.realpath(rp) if not os.path.islink(rp) else rp] = idx
                elif name == "read_file":
                    rp = str(args.get("Path") or "").strip()
                    if rp and os.path.splitext(rp.lower())[1] in cls.PAGE_DOC_EXTENSIONS:
                        raw_cands.append(rp)
                elif name == "run_command":
                    cmd = str(args.get("CommandLine") or "")
                    if cls._is_fetch_or_vcs_cmd(cmd):
                        continue
                    raw_cands.extend(m.group(1) for pat in CMD_DOC_PATTERNS for m in pat.finditer(cmd))
                    if not cls._is_errored(res) and not cls._is_readonly_shell_chain(cmd):
                        has_mutating = True
                        cmd_records.append((idx, cmd, res))
        for m_uri in FILE_URI_DOC_RE.finditer(final_text):
            cu = urllib.parse.unquote(m_uri.group(1).split("#", 1)[0].split("?", 1)[0])
            raw_cands.append(cu[1:] if re.match(r"^/[A-Za-z]:/", cu) else cu)
        raw_cands.extend(m.group(1).strip() for m in BACKTICK_DOC_RE.finditer(final_text))
        seen: set[str] = set()
        candidates = [n for item in raw_cands if (n := cls._normalize_valid_doc_path(item, cwd)) and not (n in seen or seen.add(n))]  # type: ignore[func-returns-value]
        return has_mutating, direct_writes, cmd_records, candidates

    @classmethod
    def _normalize_valid_doc_path(cls, raw_p: str, cwd: str) -> str:
        resolved = resolve_tool_path(raw_p, cwd)
        if not resolved or os.path.islink(resolved) or not os.path.isfile(resolved) or os.path.splitext(resolved.lower())[1] not in cls.PAGE_DOC_EXTENSIONS:
            return ""
        canon = os.path.realpath(resolved)
        slash, base = canon.replace("\\", "/").lower(), os.path.basename(canon).lower()
        if any(seg in slash for seg in ("/.gemini/", "/scratch/", "/.system_generated/", "/node_modules/", "/dist/")) or base.startswith(("test_", "tests_")) or "fixture" in base:
            return ""
        rcwd = os.path.realpath(os.path.expanduser(cwd)).replace("\\", "/").lower().rstrip("/") if cwd else ""
        stmp = os.path.realpath(tempfile.gettempdir()).replace("\\", "/").lower().rstrip("/")
        in_cwd = bool(rcwd and len(rcwd) > 4 and rcwd not in ("/tmp", "/private/tmp", stmp) and slash.startswith(rcwd + "/"))
        rel = slash[len(rcwd) :] if in_cwd else slash
        if "/fixtures/" in rel or "/fixture/" in rel or (not in_cwd and any(t in slash for t in ("/tmp/", "/private/tmp/", "/appdata/local/temp/"))):
            return ""
        return canon

    @classmethod
    def _was_modified_in_turn(cls, norm: str, doc_mtime: float, turn_start: float | None, direct_writes: dict[str, int], cmd_records: list[tuple[int, str, dict[str, Any] | None]]) -> bool:
        if turn_start is not None:
            return doc_mtime >= turn_start - 1.0
        if norm in direct_writes:
            return True
        base, stem = os.path.basename(norm), os.path.splitext(os.path.basename(norm))[0]
        base_low, stem_low = base.lower(), stem.lower()
        for _i, cmd, _r in cmd_records:
            if cls._is_readonly_shell_chain(cmd):
                continue
            named_bases, named_stems = cls._extract_cmd_doc_names(cmd)
            if base in cmd or base_low in named_bases or stem_low in named_stems or (len(stem) >= 3 and bool(re.search(r"(?<![\w])" + re.escape(stem) + r"(?![\w])", cmd))) or (not named_bases and bool(DOC_BUILD_CMD_RE.search(cmd))):
                return True
        return False

    @classmethod
    def _find_last_build_idx(cls, turn_steps: list[dict[str, Any]], norm: str, doc_mtime: float, direct_writes: dict[str, int], cmd_records: list[tuple[int, str, dict[str, Any] | None]]) -> int:
        last_idx, fallback_ts_idx = direct_writes.get(norm, -1), -1
        base = os.path.basename(norm)
        base_low, stem_low = base.lower(), os.path.splitext(base)[0].lower()
        for idx, cmd, res in cmd_records:
            if not cmd or cls._is_readonly_shell_chain(cmd):
                continue
            named_bases, named_stems = cls._extract_cmd_doc_names(cmd)
            if named_bases and base_low not in named_bases and stem_low not in named_stems:
                continue
            g_txt = str((res or {}).get("content") or "")
            m_comp, m_cre = GENERIC_COMPLETED_AT_RE.search(g_txt), GENERIC_CREATED_AT_RE.search(g_txt)
            comp_ep = (cls._parse_iso_epoch(m_comp.group(1)) if m_comp else None) or cls._parse_iso_epoch((res or {}).get("created_at")) or cls._parse_iso_epoch(turn_steps[idx].get("created_at"))
            cre_ep = (cls._parse_iso_epoch(m_cre.group(1)) if m_cre else None) or cls._parse_iso_epoch(turn_steps[idx].get("created_at"))
            if comp_ep is not None and comp_ep > doc_mtime + 2.0 and (cre_ep is None or cre_ep > doc_mtime + 1.0):
                continue
            if base in cmd or base_low in named_bases or stem_low in named_stems or DOC_BUILD_CMD_RE.search(cmd):
                last_idx = max(last_idx, idx)
            elif comp_ep is not None:
                fallback_ts_idx = max(fallback_ts_idx, idx)
        return last_idx if last_idx >= 0 else fallback_ts_idx

    @classmethod
    def _verify_post_build_visual_reads(cls, turn_steps: list[dict[str, Any]], norm: str, last_build_idx: int, cwd: str) -> str | None:
        base, visual_reads, covered = os.path.basename(norm), 0, set()
        for idx in range(max(0, last_build_idx + 1), len(turn_steps)):
            if turn_steps[idx].get("type") != "PLANNER_RESPONSE":
                continue
            generics = cls._collect_generics(turn_steps, idx)
            for pos, tc in enumerate(turn_steps[idx].get("tool_calls") or []):
                res = generics[pos] if pos < len(generics) else None
                if not isinstance(tc, dict) or str(tc.get("name") or "") != "read_file" or cls._is_errored(res):
                    continue
                args = unwrap_transcript_args(tc.get("args"))
                rp = resolve_tool_path(str(args.get("Path") or "").strip(), cwd)
                if (os.path.realpath(rp) if (rp and not os.path.islink(rp)) else rp) == norm:
                    pages = cls._visual_read_pages(args.get("DocumentOptions"), str((res or {}).get("content") or ""))
                    if pages is not None:
                        visual_reads += 1
                        covered.update(pages)
        if visual_reads == 0:
            return (
                f"SENIOR-STANDARDS {cls.GATE_TAG}: You generated or modified rendered document '{base}' in this turn "
                "without visually inspecting its rendered pages via read_file AFTER the final build (text-only "
                "extraction or pre-build reads do not count). Call read_file with DocumentOptions={'ContentLayers': "
                "['page_image']} after the final build to verify BiDi/RTL layout, page boundaries, cross-references, "
                "dates, and script purity."
            )
        total = cls._read_pdf_page_count(norm) if norm.lower().endswith(".pdf") else None
        missing = [p for p in range(1, total + 1) if p not in covered] if total is not None else []
        if missing and total is not None:
            return (
                f"SENIOR-STANDARDS {cls.GATE_TAG}: Partial visual QA on '{base}' - uninspected "
                f"{cls._format_missing_pages(missing, total)} after the final build! Call read_file with "
                f"DocumentOptions={{'ContentLayers': ['page_image'], 'StartPage': {missing[0]}, 'EndPage': {total}}} "
                "so exhibit/appendix pagination, BiDi/RTL layout, cross-references, dates, and script purity are verified."
            )
        return None

    @staticmethod
    def _visual_read_pages(raw_opts: Any, generic_text: str) -> set[int] | None:
        doc_opts: dict[str, Any] = raw_opts if isinstance(raw_opts, dict) else {}
        if isinstance(raw_opts, str) and raw_opts.strip().startswith("{"):
            try:
                parsed = json.loads(raw_opts)
                doc_opts = parsed if isinstance(parsed, dict) else {}
            except (json.JSONDecodeError, ValueError):
                doc_opts = {}
        layers = doc_opts.get("ContentLayers")
        if isinstance(layers, str) and "page_image" not in layers.lower():
            return None
        if isinstance(layers, (list, tuple, set)) and (nl := {str(x).strip().lower() for x in layers if str(x).strip()}) and "page_image" not in nl:
            return None
        sp_r, ep_r = doc_opts.get("StartPage"), doc_opts.get("EndPage")
        sp = int(sp_r) if isinstance(sp_r, (int, str)) and str(sp_r).isdigit() and int(sp_r) > 0 else None
        ep = int(ep_r) if isinstance(ep_r, (int, str)) and str(ep_r).isdigit() and int(ep_r) > 0 else None
        pages = set(
            range(1, 11) if (sp is None and ep is None) else range(sp, sp + 10) if (sp is not None and ep is None)
            else range(max(1, ep - 9), ep + 1) if (sp is None and ep is not None) else range(sp, min(ep, sp + 99) + 1) if (sp is not None and ep is not None and ep >= sp) else ()
        )
        for m in SHOWING_PAGES_RE.finditer(generic_text[:600]):
            p1, p2 = int(m.group(1)), int(m.group(2) or m.group(1))
            if 1 <= p1 <= p2 <= 500:
                pages.update(range(p1, p2 + 1))
        return pages

    @staticmethod
    def _read_pdf_page_count(norm: str) -> int | None:
        try:
            raw = Path(norm).read_bytes() if 0 < os.path.getsize(norm) <= MAX_PDF_SCAN_BYTES else b""
        except OSError:
            return None
        if not raw:
            return None
        counts, cursor, found = [], 0, 0
        while found < 64 and (pos := raw.find(b"/Pages", cursor)) >= 0:
            cursor = pos + 6
            m = PDF_TYPE_PAGES_RE.search(raw, max(0, pos - 24), min(len(raw), pos + 7))
            if m is None:
                continue
            found += 1
            pre = raw[max(0, m.start() - 600) : m.start()]
            if (end_pre := pre.rfind(b"endobj")) >= 0:
                pre = pre[end_pre + 6 :]
            if obj_hits := list(PDF_OBJ_TOKEN_RE.finditer(pre)):
                pre = pre[obj_hits[-1].end() :]
            if pre_other := list(PDF_OTHER_TYPE_RE.finditer(pre)):
                pre = pre[pre_other[-1].end() :]
            post = raw[m.end() : min(len(raw), m.end() + 4096)]
            if (end_pos := post.find(b"endobj")) >= 0:
                post = post[:end_pos]
            if post_other := PDF_OTHER_TYPE_RE.search(post):
                post = post[: post_other.start()]
            counts.extend(int(cm.group(1)) for cm in PDF_COUNT_RE.finditer(pre + b" " + post))
        best = max(counts, default=0)
        return best if 2 <= best <= 25 else None

    @staticmethod
    def _format_missing_pages(missing: list[int], total: int) -> str:
        ranges, start, prev = [], missing[0], missing[0]
        for p in missing[1:]:
            if p != prev + 1:
                ranges.append(f"{start}-{prev}" if start != prev else str(start))
                start = p
            prev = p
        ranges.append(f"{start}-{prev}" if start != prev else str(start))
        return f"{'page' if len(missing) == 1 else 'pages'} {', '.join(ranges)} of {total}"
