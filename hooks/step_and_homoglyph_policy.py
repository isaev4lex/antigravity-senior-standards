"""Step-plan architecture quality and mixed-script homoglyph layout-typo policy."""
from __future__ import annotations

from collections.abc import Iterator
import os
import re
from typing import Any

from models import GateVerdict

STEP_TOKEN_RE = re.compile(r"[\w./-]+")
FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
INLINE_BACKTICK_RE = re.compile(r"`[^`\n]*`")
ESCAPE_SEQ_RE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2})")
URL_OR_FILE_URI_RE = re.compile(r"(?:https?|file)://\S+", re.IGNORECASE)
UNIX_PATH_RE = re.compile(r"(?<![A-Za-z\u0400-\u04FF0-9])(?:~|/)[\w./-]+")
MIXED_SCRIPT_WORD_RE = re.compile(
    r"(?<![A-Za-z\u0400-\u04FF0-9])"
    r"(?=[A-Za-z\u0400-\u04FF]*[A-Za-z])"
    r"(?=[A-Za-z\u0400-\u04FF]*[\u0400-\u04FF])"
    r"[A-Za-z\u0400-\u04FF]{4,}"
    r"(?![A-Za-z\u0400-\u04FF0-9])"
)
TECH_INFLECTED_RE = re.compile(
    r"^(?:[A-Z]{2,8}|[A-Za-z][A-Za-z0-9]*[A-Z][A-Za-z0-9]*)[\u0430-\u044f\u0451]{1,6}$"
)
LATIN_STEM_RU_CASE_RE = re.compile(
    r"^[A-Za-z][a-z0-9]{2,18}(?:\u0430|\u044f|\u0435|\u0443|\u044e|\u044b|\u0438|"
    r"\u043e\u043c|\u0435\u043c|\u0451\u043c|\u0430\u043c|\u044f\u043c|\u0430\u0445|\u044f\u0445|"
    r"\u043e\u0439|\u0435\u0439|\u043e\u044e|\u0435\u044e)$"
)
PURE_CYR_WORD_RE = re.compile(r"(?<![A-Za-z\u0400-\u04FF])[\u0400-\u04FF]{2,}(?![A-Za-z\u0400-\u04FF])")
HOMOGLYPH_CONST_LINE_RE = re.compile(
    r"\b(?:HOMOGLYPH|CONFUSABLE|PUNYCODE|IDNA)[A-Za-z0-9_]*\b",
    re.IGNORECASE,
)
DIAGNOSTIC_HOMOGLYPH_LINE_RE = re.compile(
    r"U\+[0-9A-Fa-f]{4}|\bhomoglyph|\bmixed[- ]script|\u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a|\u0433\u043e\u043c\u043e\u0433\u043b\u0438\u0444",
    re.IGNORECASE,
)

LAT_HOMO = frozenset("aceiopxyABCEHIKMOPTX")
CYR_HOMO = frozenset(
    "\u0430\u0441\u0435\u0456\u043e\u0440\u0445\u0443"
    "\u0410\u0412\u0421\u0415\u041d\u0406\u041a\u041c\u041e\u0420\u0422\u0425"
)
MAX_GENERIC_OBSERVED_CHARS = 32768

GENERIC_BOILERPLATE_STEP_WORDS = frozenset(
    {
        "read", "reading", "inspect", "inspecting", "check", "checking", "analyze", "analyzing",
        "review", "reviewing", "study", "studying", "explore", "exploring", "understand",
        "understanding", "implement", "implementing", "apply", "applying", "make", "making",
        "write", "writing", "update", "updating", "edit", "editing", "modify", "modifying",
        "perform", "performing", "execute", "executing", "run", "running", "verify", "verifying",
        "validate", "validating", "test", "testing", "confirm", "confirming", "finalize",
        "finalizing", "finish", "finishing", "complete", "completing", "prepare", "preparing",
        "deliver", "delivering", "send", "sending", "give", "giving",
        "file", "files", "code", "codebase", "context", "task", "request", "problem", "issue",
        "project", "data", "change", "changes", "fix", "fixes", "edits", "solution", "work",
        "implementation", "result", "results", "output", "response", "reply", "answer", "summary",
        "report", "everything", "all", "the", "and", "for", "with", "in", "on", "to", "of", "a",
        "an", "initial", "final", "current", "existing", "needed", "necessary",
        "\u0438\u0437\u0443\u0447\u0438\u0442\u044c", "\u0438\u0437\u0443\u0447\u0435\u043d\u0438\u0435",
        "\u043f\u0440\u043e\u0447\u0438\u0442\u0430\u0442\u044c", "\u0447\u0442\u0435\u043d\u0438\u0435",
        "\u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c", "\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430",
        "\u043f\u0440\u043e\u0430\u043d\u0430\u043b\u0438\u0437\u0438\u0440\u043e\u0432\u0430\u0442\u044c",
        "\u0430\u043d\u0430\u043b\u0438\u0437", "\u043e\u0441\u043c\u043e\u0442\u0440\u0435\u0442\u044c",
        "\u043f\u043e\u0441\u043c\u043e\u0442\u0440\u0435\u0442\u044c", "\u043f\u043e\u043d\u044f\u0442\u044c",
        "\u0440\u0430\u0437\u043e\u0431\u0440\u0430\u0442\u044c", "\u0440\u0430\u0437\u0431\u043e\u0440",
        "\u0432\u043d\u0435\u0441\u0442\u0438", "\u0432\u043d\u0435\u0441\u0435\u043d\u0438\u0435",
        "\u0441\u0434\u0435\u043b\u0430\u0442\u044c", "\u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u044c",
        "\u0432\u044b\u043f\u043e\u043b\u043d\u0435\u043d\u0438\u0435",
        "\u0440\u0435\u0430\u043b\u0438\u0437\u043e\u0432\u0430\u0442\u044c",
        "\u0440\u0435\u0430\u043b\u0438\u0437\u0430\u0446\u0438\u044f",
        "\u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c", "\u043e\u0431\u043d\u043e\u0432\u043b\u0435\u043d\u0438\u0435",
        "\u0438\u0441\u043f\u0440\u0430\u0432\u0438\u0442\u044c", "\u0438\u0441\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435",
        "\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u0438\u0442\u044c",
        "\u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u043a\u0430",
        "\u043f\u0440\u043e\u0442\u0435\u0441\u0442\u0438\u0440\u043e\u0432\u0430\u0442\u044c",
        "\u0443\u0431\u0435\u0434\u0438\u0442\u044c\u0441\u044f", "\u0437\u0430\u0432\u0435\u0440\u0448\u0438\u0442\u044c",
        "\u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043d\u0438\u0435", "\u0437\u0430\u043a\u043e\u043d\u0447\u0438\u0442\u044c",
        "\u0434\u0430\u0442\u044c", "\u0432\u044b\u0434\u0430\u0442\u044c", "\u043d\u0430\u043f\u0438\u0441\u0430\u0442\u044c",
        "\u0444\u0430\u0439\u043b", "\u0444\u0430\u0439\u043b\u044b", "\u0444\u0430\u0439\u043b\u043e\u0432",
        "\u043a\u043e\u0434", "\u043a\u043e\u0434\u0430", "\u043a\u043e\u043d\u0442\u0435\u043a\u0441\u0442",
        "\u043a\u043e\u043d\u0442\u0435\u043a\u0441\u0442\u0430", "\u0437\u0430\u0434\u0430\u0447\u0443",
        "\u0437\u0430\u0434\u0430\u0447\u0438", "\u0437\u0430\u0434\u0430\u0447\u0430",
        "\u043f\u0440\u043e\u0431\u043b\u0435\u043c\u0443", "\u043f\u0440\u043e\u0431\u043b\u0435\u043c\u044b",
        "\u043f\u0440\u043e\u0435\u043a\u0442", "\u043f\u0440\u043e\u0435\u043a\u0442\u0430",
        "\u0434\u0430\u043d\u043d\u044b\u0435", "\u0434\u0430\u043d\u043d\u044b\u0445",
        "\u0438\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u044f", "\u0438\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u0439",
        "\u043f\u0440\u0430\u0432\u043a\u0438", "\u043f\u0440\u0430\u0432\u043e\u043a",
        "\u0440\u0435\u0448\u0435\u043d\u0438\u0435", "\u0440\u0430\u0431\u043e\u0442\u0443", "\u0440\u0430\u0431\u043e\u0442\u044b",
        "\u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442", "\u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442\u0430",
        "\u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442\u044b", "\u043e\u0442\u0432\u0435\u0442",
        "\u0438\u0442\u043e\u0433", "\u0432\u0435\u0440\u0434\u0438\u043a\u0442",
        "\u0438", "\u0432", "\u043d\u0430", "\u043f\u043e", "\u0441", "\u043a", "\u0434\u043b\u044f",
        "\u0432\u0441\u0435", "\u0432\u0441\u0451", "\u0432\u0441\u0435\u0445",
        "\u0442\u0435\u043a\u0443\u0449\u0438\u0439", "\u0444\u0438\u043d\u0430\u043b\u044c\u043d\u044b\u0439",
        "\u0444\u0438\u043d\u0430\u043b\u044c\u043d\u0430\u044f", "\u0438\u0442\u043e\u0433\u043e\u0432\u044b\u0439",
        "\u043d\u0443\u0436\u043d\u044b\u0435", "\u043d\u0435\u043e\u0431\u0445\u043e\u0434\u0438\u043c\u044b\u0435",
    }
)
PROSE_DOC_EXTENSIONS = frozenset({".md", ".rst", ".txt"})


class StepAndHomoglyphPolicy:
    """Blocks domain-free boilerplate step plans and mixed-script keyboard-layout homoglyph typos."""

    @staticmethod
    def is_pure_boilerplate_step_title(title: str) -> bool:
        tokens = STEP_TOKEN_RE.findall((title or "").lower())
        if not tokens:
            return True
        if any(any(ch.isdigit() or ch in "./-" for ch in tok) for tok in tokens):
            return False
        return all(tok in GENERIC_BOILERPLATE_STEP_WORDS for tok in tokens)

    @classmethod
    def evaluate_update_steps_topology(cls, steps: list[Any]) -> GateVerdict:
        dict_steps = [s for s in steps if isinstance(s, dict)]
        if not dict_steps:
            return GateVerdict(True)

        titles: list[str] = []
        all_closed = True
        for item in dict_steps:
            title = str(item.get("title") or "").strip()
            if str(item.get("status") or "").strip().lower() not in ("done", "skipped"):
                all_closed = False
            if title:
                titles.append(title)
        if not titles:
            return GateVerdict(True)

        for title in titles:
            hit = cls.find_mixed_script_homoglyph(title, strip_code_and_urls=False)
            if hit is not None:
                word, bad_ch, direction = hit
                return GateVerdict(
                    False,
                    f"MIXED-SCRIPT LAYOUT TYPO GATE: Step title '{title}' contains mixed-script word "
                    f"'{word}' ({direction}: '{bad_ch}' U+{ord(bad_ch):04X}). Rewrite the step title "
                    "so every word uses one consistent script.",
                )

        if len(titles) >= 3 and not all_closed:
            boilerplate = [t for t in titles if cls.is_pure_boilerplate_step_title(t)]
            if len(boilerplate) >= 2 and len(boilerplate) >= (len(titles) + 1) // 2:
                sample = ", ".join(f"'{t}'" for t in boilerplate[:4])
                return GateVerdict(
                    False,
                    f"STEP ARCHITECTURE GATE: Your update_steps plan uses generic domain-free filler steps "
                    f"({sample}). Decompose 3-7 concrete domain-named steps across orthogonal risk & "
                    "verification planes: (1) specific primary sources & programmatic invariant checks, "
                    "(2) concrete target surface/modules, (3) adversarial counterpart stress-audit, and "
                    "(4) rendered deliverable/viewport QA.",
                )
        return GateVerdict(True)

    @classmethod
    def _iter_mixed_script_homoglyphs(
        cls,
        text: str,
        *,
        strip_code_and_urls: bool = True,
        strip_urls_and_const_defs: bool = False,
    ) -> Iterator[tuple[str, str, str]]:
        if not text:
            return
        working = FENCED_CODE_RE.sub("\n", text) if strip_code_and_urls else text
        for raw_line in working.splitlines():
            if "homoglyph-ok" in raw_line or "security-ok" in raw_line:
                continue
            if strip_urls_and_const_defs and HOMOGLYPH_CONST_LINE_RE.search(raw_line):
                continue
            line = ESCAPE_SEQ_RE.sub(" ", raw_line)
            if strip_code_and_urls:
                line = INLINE_BACKTICK_RE.sub(" ", line)
            if strip_code_and_urls or strip_urls_and_const_defs:
                line = UNIX_PATH_RE.sub(" ", URL_OR_FILE_URI_RE.sub(" ", line))
            has_cyr_context = bool(PURE_CYR_WORD_RE.search(line))
            for match in MIXED_SCRIPT_WORD_RE.finditer(line):
                hit = cls._classify_mixed_word(match.group(0), has_cyr_context)
                if hit is not None:
                    yield hit

    @staticmethod
    def _classify_mixed_word(word: str, has_cyr_context: bool) -> tuple[str, str, str] | None:
        if TECH_INFLECTED_RE.match(word) or (has_cyr_context and LATIN_STEM_RU_CASE_RE.match(word)):
            return None
        lat = [c for c in word if "A" <= c <= "Z" or "a" <= c <= "z"]
        cyr = [c for c in word if "\u0400" <= c <= "\u04ff"]
        if len(cyr) >= 3 and 1 <= len(lat) <= 2 and all(c in LAT_HOMO for c in lat):
            return (word, lat[0], "Latin-in-Cyrillic")
        if len(lat) >= 3 and 1 <= len(cyr) <= 2 and all(c in CYR_HOMO for c in cyr):
            return (word, cyr[0], "Cyrillic-in-Latin")
        return None

    @classmethod
    def find_mixed_script_homoglyph(
        cls, text: str, *, strip_code_and_urls: bool = True
    ) -> tuple[str, str, str] | None:
        return next(cls._iter_mixed_script_homoglyphs(text, strip_code_and_urls=strip_code_and_urls), None)

    @classmethod
    def evaluate_authored_file_homoglyphs(
        cls,
        norm_path: str,
        ext: str,
        is_test: bool,
        authored_text: str,
        existing_target: str = "",
    ) -> GateVerdict:
        if is_test or not authored_text:
            return GateVerdict(True)
        base_name = os.path.basename(norm_path)
        base_lower = base_name.lower()
        if any(tok in base_lower for tok in ("homoglyph", "confusable", "spoof", "punycode")):
            return GateVerdict(True)

        is_prose_doc = ext in PROSE_DOC_EXTENSIONS
        baseline_words = (
            {
                w
                for w, _, _ in cls._iter_mixed_script_homoglyphs(
                    existing_target,
                    strip_code_and_urls=is_prose_doc,
                    strip_urls_and_const_defs=not is_prose_doc,
                )
            }
            if existing_target
            else set()
        )
        for word, bad_ch, direction in cls._iter_mixed_script_homoglyphs(
            authored_text,
            strip_code_and_urls=is_prose_doc,
            strip_urls_and_const_defs=not is_prose_doc,
        ):
            if word not in baseline_words:
                return GateVerdict(
                    False,
                    f"MIXED-SCRIPT LAYOUT TYPO GATE: Word '{word}' in '{base_name}' mixes scripts "
                    f"({direction}: '{bad_ch}' U+{ord(bad_ch):04X}), indicating a keyboard-layout / "
                    "homoglyph slip that corrupts search, PDF font glyphs, and copy quality. Fix "
                    f"'{word}' to use one consistent alphabet (or add '# homoglyph-ok' if intentional).",
                )
        return GateVerdict(True)

    @classmethod
    def verify_reply_no_homoglyphs(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        last_text = ""
        observed_words: set[str] = set()
        for step in turn_steps:
            stype = step.get("type")
            if stype in ("USER_INPUT", "GENERIC"):
                sample = str(step.get("content") or "")[:MAX_GENERIC_OBSERVED_CHARS]
                for w, _, _ in cls._iter_mixed_script_homoglyphs(sample, strip_code_and_urls=False):
                    observed_words.add(w)
            elif stype == "PLANNER_RESPONSE" and step.get("content"):
                last_text = str(step.get("content") or "").strip()
        if not last_text:
            return None

        prose_lines = [
            ln
            for ln in last_text.splitlines()
            if not (ln.lstrip().startswith(">") and "[!" not in ln[:16])
            and not DIAGNOSTIC_HOMOGLYPH_LINE_RE.search(ln)
        ]
        for word, bad_ch, direction in cls._iter_mixed_script_homoglyphs("\n".join(prose_lines), strip_code_and_urls=True):
            if word not in observed_words:
                return (
                    f"SENIOR-STANDARDS MIXED-SCRIPT LAYOUT TYPO GATE: Your reply contains mixed-script word "
                    f"'{word}' ({direction}: '{bad_ch}' U+{ord(bad_ch):04X}). Fix keyboard-layout / homoglyph "
                    "typos so every word uses one consistent script."
                )
        return None
