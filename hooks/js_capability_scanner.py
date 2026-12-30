"""Single-pass O(N) JS/TS capability-token & weak-PRNG scanner with 1:1 diff-line mapping."""
from __future__ import annotations

import bisect
import re
from typing import Callable, Iterator

JS_CONT_PREV_CHARS = frozenset("+-*/%?:=|&^<>!,.")
JS_CONT_NEXT_CHARS = frozenset(".+-*/%?:|&^")

JS_ASSIGN_LHS_RE = re.compile(
    r"""(?:['"]([A-Za-z_$][\w$-]{1,64})['"]\s*:|"""
    r"""\b([A-Za-z_$][\w$]*)\s*(?:(?:\??:\s*[A-Za-z0-9_$<>\[\]|&\s.?]{1,80})?=(?![=>])|:(?!:)))"""
)
JS_FN_OPEN_RE = re.compile(
    r"(?:function\s+([A-Za-z_$][\w$]*)|(?<!\.)\b([A-Za-z_$][\w$]*))\s*(?:<[^>()\n]{0,80}>)?\s*\("
)
JS_NON_FN_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "with", "return", "typeof", "delete", "void"})
TS_TYPE_KEYWORDS = frozenset({"is", "extends", "keyof", "typeof", "readonly", "asserts", "infer", "unique"})
JS_IDENT_WORD_RE = re.compile(r"[A-Za-z_$][\w$]*")
JS_MATH_RANDOM_RE = re.compile(r"\bMath\.random\s*\(")


def build_js_capability_patterns(cap_alt: str) -> tuple[re.Pattern[str], ...]:
    js_chain = r"[A-Za-z_$][\w$]*(?:(?:\?\.|\.)[A-Za-z_$][\w$]*)*"
    js_direct_id = (
        rf"(?:{js_chain}(?:\?\.|\.)"
        r"(?:username|handle|email|screenName|screen_name|displayName|display_name|phone))"
    )
    js_owner_id = (
        r"(?:(?:[A-Za-z_$][\w$]*(?:\?\.|\.))*"
        r"(?:user|currentUser|current_user|account|creator|member|inviter|referrer|profile|author|owner|client|actor|customer)"
        r"(?:\?\.|\.)(?:slug|id|pk|userId|user_id))"
    )
    js_id_expr = rf"(?:{js_direct_id}|{js_owner_id})"
    js_opt_enc = r"(?:encodeURIComponent\(\s*)?"
    js_opt_methods = r"(?:(?:\?\.|\.)[A-Za-z_$][\w$]*\([^()\n]{0,24}\))*"

    interp_re = re.compile(
        rf"[?&]({cap_alt})=@?"
        rf"(?:\$\{{\s*{js_opt_enc}({js_id_expr}){js_opt_methods}\s*\)?\s*\}}|"
        rf"['\"`]\s*\+\s*{js_opt_enc}({js_id_expr})\b)",
        re.IGNORECASE,
    )
    set_re = re.compile(
        rf"\.(?:set|append)\(\s*['\"]({cap_alt})['\"]\s*,\s*{js_opt_enc}({js_id_expr})\b",
        re.IGNORECASE,
    )
    obj_re = re.compile(
        rf"\bnew\s+URLSearchParams\s*\(\s*\{{[^}}]{{0,320}}?(?:['\"]({cap_alt})['\"]|\b({cap_alt}))\s*:\s*{js_opt_enc}({js_id_expr})\b",
        re.IGNORECASE,
    )
    arr_re = re.compile(
        rf"\bnew\s+URLSearchParams\s*\(\s*\[[\s\S]{{0,320}}?\[\s*['\"]({cap_alt})['\"]\s*,\s*{js_opt_enc}({js_id_expr})\b",
        re.IGNORECASE,
    )
    return (interp_re, set_re, obj_re, arr_re)


class JsCapabilityTokenScanner:
    """Audits JS/TS source with O(N) comment/template lexing and exact 1-based line mapping."""

    @classmethod
    def audit(
        cls,
        base: str,
        source: str,
        touched: set[int] | None,
        *,
        patterns: tuple[re.Pattern[str], ...],
        is_token_ident: Callable[[str], bool],
        is_builder_ident: Callable[[str], bool],
        public_id_error: Callable[[str, int | None, str, str], str],
        js_prng_error: Callable[[str, str, int | None], str],
    ) -> str | None:
        interp_re, set_re, obj_re, arr_re = patterns
        code_only = cls.prepare_line_mapped_js(source)
        nl_offsets = [m.start() for m in re.finditer(r"\n", code_only)]
        eff_touched = cls._expand_touched_builders(code_only, nl_offsets, touched, is_builder_ident)

        for m_interp in interp_re.finditer(code_only):
            if cls._span_touches(nl_offsets, m_interp.start(), m_interp.end(), eff_touched):
                ident = m_interp.group(2) or m_interp.group(3) or "identity"
                return public_id_error(base, cls._offset_to_line(nl_offsets, m_interp.start()), m_interp.group(1), ident)
        for pat in (set_re, arr_re):
            for m_sp in pat.finditer(code_only):
                if cls._span_touches(nl_offsets, m_sp.start(), m_sp.end(), eff_touched):
                    return public_id_error(base, cls._offset_to_line(nl_offsets, m_sp.start()), m_sp.group(1), m_sp.group(2))
        for m_obj in obj_re.finditer(code_only):
            if cls._span_touches(nl_offsets, m_obj.start(), m_obj.end(), eff_touched):
                param = m_obj.group(1) or m_obj.group(2) or "ref"
                return public_id_error(base, cls._offset_to_line(nl_offsets, m_obj.start()), param, m_obj.group(3))

        return cls._audit_weak_prng(base, code_only, nl_offsets, touched, is_token_ident, js_prng_error)

    @classmethod
    def prepare_line_mapped_js(cls, source: str) -> str:
        n, idx, cur_ln = len(source), 0, 0
        out: list[str] = []
        has_code: set[int] = set()
        pragma_spans: list[tuple[int, int]] = []
        tpl_brace_stack: list[int] = []

        while idx < n:
            ch = source[idx]
            if ch in ("'", '"'):
                end = cls._consume_line_quote(source, idx, ch)
                chunk = source[idx:end]
                nl_cnt = chunk.count("\n")
                out.append(chunk)
                has_code.update(range(cur_ln, cur_ln + nl_cnt + 1))
                cur_ln += nl_cnt
                idx = end
                continue
            if ch == "`":
                out.append("`")
                has_code.add(cur_ln)
                idx, cur_ln = cls._consume_template_static(source, idx + 1, cur_ln, tpl_brace_stack, out, has_code)
                continue
            if ch == "/" and idx + 1 < n and (idx == 0 or source[idx - 1] != "\\"):
                nxt = source[idx + 1]
                prev = source[idx - 1] if idx > 0 else ""
                if nxt == "*":
                    end, end_ln = cls._consume_block_comment(source, idx + 2, cur_ln)
                    cmt = source[idx:end]
                    if "capability-token-ok" in cmt or "security-ok" in cmt:
                        pragma_spans.append((cur_ln, end_ln))
                    out.append("\n" * (end_ln - cur_ln))
                    cur_ln, idx = end_ln, end
                    continue
                if nxt == "/" and prev not in (":", "["):
                    nl = source.find("\n", idx + 2)
                    end = n if nl == -1 else nl
                    cmt = source[idx:end]
                    if "capability-token-ok" in cmt or "security-ok" in cmt:
                        pragma_spans.append((cur_ln, cur_ln))
                    idx = end
                    continue
            if tpl_brace_stack:
                if ch == "{":
                    tpl_brace_stack[-1] += 1
                elif ch == "}":
                    if tpl_brace_stack[-1] == 0:
                        tpl_brace_stack.pop()
                        out.append("}")
                        has_code.add(cur_ln)
                        idx, cur_ln = cls._consume_template_static(source, idx + 1, cur_ln, tpl_brace_stack, out, has_code)
                        continue
                    tpl_brace_stack[-1] -= 1
            out.append(ch)
            if ch == "\n":
                cur_ln += 1
            elif not ch.isspace():
                has_code.add(cur_ln)
            idx += 1

        joined = "".join(out)
        if not pragma_spans:
            return joined
        lines = joined.split("\n")
        total = len(lines)
        exempt: set[int] = set()
        for s_ln, e_ln in pragma_spans:
            exempt.update(range(s_ln, e_ln + 1))
            if s_ln not in has_code and e_ln not in has_code and e_ln + 1 < total:
                exempt.add(e_ln + 1)
        for ln_idx in exempt:
            if 0 <= ln_idx < total:
                lines[ln_idx] = ""
        return "\n".join(lines)

    @staticmethod
    def _consume_line_quote(source: str, start: int, quote_ch: str) -> int:
        n, idx = len(source), start + 1
        while idx < n:
            ch = source[idx]
            if ch == "\\":
                step = 3 if source[idx + 1 : idx + 3] == "\r\n" else 2
                idx = min(n, idx + step)
            elif ch == quote_ch:
                return idx + 1
            elif ch == "\n":
                return idx
            else:
                idx += 1
        return n

    @staticmethod
    def _consume_block_comment(source: str, start: int, cur_ln: int) -> tuple[int, int]:
        end_pos = source.find("*/", start)
        end = len(source) if end_pos == -1 else end_pos + 2
        return end, cur_ln + source.count("\n", start, end)

    @staticmethod
    def _consume_template_static(
        source: str, start: int, cur_ln: int, tpl_stack: list[int], out: list[str], has_code: set[int],
    ) -> tuple[int, int]:
        n, idx = len(source), start
        while idx < n:
            ch = source[idx]
            if ch == "\\":
                step = 3 if source[idx + 1 : idx + 3] == "\r\n" else 2
                pair = source[idx : min(n, idx + step)]
                out.append(pair)
                nl_cnt = pair.count("\n")
                has_code.update(range(cur_ln, cur_ln + nl_cnt + 1))
                cur_ln += nl_cnt
                idx += len(pair)
                continue
            if ch == "`":
                out.append("`")
                has_code.add(cur_ln)
                return idx + 1, cur_ln
            if ch == "$" and idx + 1 < n and source[idx + 1] == "{":
                out.append("${")
                has_code.add(cur_ln)
                tpl_stack.append(0)
                return idx + 2, cur_ln
            out.append(ch)
            if ch == "\n":
                cur_ln += 1
            elif not ch.isspace():
                has_code.add(cur_ln)
            idx += 1
        return n, cur_ln

    @classmethod
    def _iter_matched_functions(
        cls, code_only: str, predicate: Callable[[str], bool],
    ) -> Iterator[tuple[str, int, int, int]]:
        for m_fn in JS_FN_OPEN_RE.finditer(code_only):
            fn_name = m_fn.group(1) or m_fn.group(2) or ""
            if fn_name in JS_NON_FN_KEYWORDS or not predicate(fn_name):
                continue
            brace_open = cls._find_fn_body_brace(code_only, m_fn.end() - 1)
            if brace_open is None:
                continue
            brace_close = cls._find_matching_delim(code_only, brace_open, "{", "}")
            yield fn_name, m_fn.start(), brace_open, brace_close

    @classmethod
    def _find_fn_body_brace(cls, code: str, open_paren_idx: int) -> int | None:
        n = len(code)
        close_paren = cls._find_matching_delim(code, open_paren_idx, "(", ")")
        if close_paren < 0 or close_paren >= n - 1:
            return None
        idx = close_paren + 1
        while idx < n and code[idx].isspace():
            idx += 1
        if idx >= n:
            return None
        if code[idx] == "{":
            return idx
        if code[idx] != ":":
            return None
        return cls._skip_ts_return_type_to_brace(code, idx + 1)

    @classmethod
    def _skip_ts_return_type_to_brace(cls, code: str, start: int) -> int | None:
        n, idx = len(code), start
        depths = (0, 0, 0, 0)
        expects_type = True
        while idx < n:
            ch = code[idx]
            if ch in ("'", '"', "`"):
                idx = cls._skip_js_literal(code, idx, ch)
                expects_type = False
                continue
            if depths == (0, 0, 0, 0):
                if ch == "{" and not expects_type:
                    return idx
                if ch in (";", "}", ")", "]") or (ch == "(" and not expects_type):
                    return None
                if ch == "=" and not code.startswith("=>", idx):
                    return None
                if code.startswith("=>", idx):
                    expects_type, idx = True, idx + 2
                    continue
                if ch in ("|", "&", ",", ".", "?", ":"):
                    expects_type, idx = True, idx + 1
                    continue
                m_word = JS_IDENT_WORD_RE.match(code, idx)
                if m_word:
                    word = m_word.group(0)
                    if word in TS_TYPE_KEYWORDS:
                        expects_type = True
                    elif expects_type:
                        expects_type = False
                    else:
                        return None
                    idx = m_word.end()
                    continue
            depths, closed_group = cls._step_ts_depths(ch, depths)
            if closed_group and depths == (0, 0, 0, 0):
                expects_type = False
            idx += 1
        return None

    @staticmethod
    def _step_ts_depths(ch: str, depths: tuple[int, int, int, int]) -> tuple[tuple[int, int, int, int], bool]:
        p, b, c, a = depths
        if ch == "(":
            return (p + 1, b, c, a), False
        if ch == ")":
            return (max(0, p - 1), b, c, a), True
        if ch == "[":
            return (p, b + 1, c, a), False
        if ch == "]":
            return (p, max(0, b - 1), c, a), True
        if ch == "{":
            return (p, b, c + 1, a), False
        if ch == "}":
            return (p, b, max(0, c - 1), a), True
        if ch == "<":
            return (p, b, c, a + 1), False
        if ch == ">":
            return (p, b, c, max(0, a - 1)), True
        return depths, False

    @classmethod
    def _audit_weak_prng(
        cls,
        base: str,
        code_only: str,
        nl_offsets: list[int],
        touched: set[int] | None,
        is_token_ident: Callable[[str], bool],
        js_prng_error: Callable[[str, str, int | None], str],
    ) -> str | None:
        for fn_name, fn_start, brace_open, brace_close in cls._iter_matched_functions(code_only, is_token_ident):
            body = code_only[brace_open : brace_close + 1]
            header_touched = cls._span_touches(nl_offsets, fn_start, brace_open + 1, touched)
            for m_rng in JS_MATH_RANDOM_RE.finditer(body):
                abs_s, abs_e = brace_open + m_rng.start(), brace_open + m_rng.end()
                if header_touched or cls._span_touches(nl_offsets, abs_s, abs_e, touched):
                    return js_prng_error(base, fn_name, cls._offset_to_line(nl_offsets, abs_s))

        for m_lhs in JS_ASSIGN_LHS_RE.finditer(code_only):
            if code_only[m_lhs.end() - 1] == ":" and not cls._is_object_property_colon(code_only, m_lhs.start()):
                continue
            ident = m_lhs.group(1) or m_lhs.group(2) or ""
            if not is_token_ident(ident):
                continue
            rhs_start = m_lhs.end()
            rhs = code_only[rhs_start : cls._slice_rhs_end(code_only, rhs_start)]
            lhs_touched = cls._span_touches(nl_offsets, m_lhs.start(), m_lhs.end(), touched)
            for m_rng in JS_MATH_RANDOM_RE.finditer(rhs):
                abs_s, abs_e = rhs_start + m_rng.start(), rhs_start + m_rng.end()
                if lhs_touched or cls._span_touches(nl_offsets, abs_s, abs_e, touched):
                    return js_prng_error(base, ident, cls._offset_to_line(nl_offsets, abs_s))
        return None

    @staticmethod
    def _is_object_property_colon(code: str, lhs_start: int) -> bool:
        pos = lhs_start - 1
        while pos >= 0 and code[pos].isspace():
            pos -= 1
        return pos >= 0 and code[pos] in ("{", ",")

    @classmethod
    def _expand_touched_builders(
        cls, code_only: str, nl_offsets: list[int], touched: set[int] | None, is_builder_ident: Callable[[str], bool],
    ) -> set[int] | None:
        if touched is None:
            return None
        expanded = set(touched)
        for _fn_name, fn_start, _brace_open, brace_close in cls._iter_matched_functions(code_only, is_builder_ident):
            s_ln = cls._offset_to_line(nl_offsets, fn_start)
            e_ln = cls._offset_to_line(nl_offsets, brace_close)
            if e_ln - s_ln <= 140 and any(s_ln <= ln <= e_ln for ln in touched):
                expanded.update(range(s_ln, e_ln + 1))
        for m_lhs in JS_ASSIGN_LHS_RE.finditer(code_only):
            if code_only[m_lhs.end() - 1] == ":" and not cls._is_object_property_colon(code_only, m_lhs.start()):
                continue
            if is_builder_ident(m_lhs.group(1) or m_lhs.group(2) or ""):
                s_ln = cls._offset_to_line(nl_offsets, m_lhs.start())
                e_ln = cls._offset_to_line(nl_offsets, cls._slice_rhs_end(code_only, m_lhs.end()))
                if e_ln - s_ln <= 140 and any(s_ln <= ln <= e_ln for ln in touched):
                    expanded.update(range(s_ln, e_ln + 1))
        return expanded

    @classmethod
    def _slice_rhs_end(cls, code: str, start: int) -> int:
        n, idx = len(code), start
        paren = bracket = brace = 0
        saw_token = False
        last_sig = ""
        while idx < n:
            ch = code[idx]
            if ch in ("'", '"', "`"):
                saw_token = True
                last_sig = ch
                idx = cls._skip_js_literal(code, idx, ch)
                continue
            if paren == 0 and bracket == 0 and brace == 0:
                if ch in (";", ",", "}", ")", "]"):
                    return idx
                if ch == "\n" and saw_token and not cls._continues_across_newline(code, idx + 1, last_sig):
                    return idx
            if not ch.isspace():
                saw_token = True
                last_sig = ch
            paren, bracket, brace = cls._step_delims(ch, paren, bracket, brace)
            idx += 1
        return n

    @staticmethod
    def _continues_across_newline(code: str, next_start: int, last_sig: str) -> bool:
        if last_sig in JS_CONT_PREV_CHARS:
            return True
        n, pos = len(code), next_start
        while pos < n and code[pos].isspace():
            pos += 1
        if pos >= n:
            return False
        nxt = code[pos]
        return nxt in JS_CONT_NEXT_CHARS or code.startswith("=>", pos) or (nxt == "{" and last_sig in (">", ")"))

    @staticmethod
    def _step_delims(ch: str, paren: int, bracket: int, brace: int) -> tuple[int, int, int]:
        if ch == "(":
            return paren + 1, bracket, brace
        if ch == ")":
            return max(0, paren - 1), bracket, brace
        if ch == "[":
            return paren, bracket + 1, brace
        if ch == "]":
            return paren, max(0, bracket - 1), brace
        if ch == "{":
            return paren, bracket, brace + 1
        if ch == "}":
            return paren, bracket, max(0, brace - 1)
        return paren, bracket, brace

    @classmethod
    def _find_matching_delim(cls, code: str, open_idx: int, open_ch: str, close_ch: str) -> int:
        n, depth, idx = len(code), 0, open_idx
        while idx < n:
            ch = code[idx]
            if ch in ("'", '"', "`"):
                idx = cls._skip_js_literal(code, idx, ch)
                continue
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth <= 0:
                    return idx
            idx += 1
        return n - 1

    @classmethod
    def _skip_js_literal(cls, code: str, quote_idx: int, quote_ch: str) -> int:
        if quote_ch != "`":
            return cls._consume_line_quote(code, quote_idx, quote_ch)
        n, idx = len(code), quote_idx + 1
        while idx < n:
            ch = code[idx]
            if ch == "\\":
                step = 3 if code[idx + 1 : idx + 3] == "\r\n" else 2
                idx = min(n, idx + step)
            elif ch == "`":
                return idx + 1
            elif ch == "$" and idx + 1 < n and code[idx + 1] == "{":
                idx = cls._find_matching_delim(code, idx + 1, "{", "}") + 1
            else:
                idx += 1
        return n

    @staticmethod
    def _offset_to_line(nl_offsets: list[int], offset: int) -> int:
        return bisect.bisect_left(nl_offsets, max(0, offset)) + 1

    @classmethod
    def _span_touches(cls, nl_offsets: list[int], start_off: int, end_off: int, touched: set[int] | None) -> bool:
        if touched is None:
            return True
        s_ln = cls._offset_to_line(nl_offsets, start_off)
        e_ln = cls._offset_to_line(nl_offsets, max(start_off, end_off - 1))
        return any(s_ln <= ln <= e_ln for ln in touched)
