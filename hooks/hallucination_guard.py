"""
Deterministic Anti-Hallucination Engine:
1. LongFileReadGuard (PreToolUse): Blocks blind edits on >800-line / >46KB files while tracking
   actual read_file EOF headers and post-read line deltas added by the agent's own edit_file calls.
2. CodeHallucinationScanner (Stop): Catches undefined Python identifiers (NameError), hallucinated
   relative/sibling module imports, hallucinated imported symbols, and dead JS/TS relative imports.
3. CitationLinkVerifier (Stop): Catches hallucinated file:/// paths and hidden deliverable archives.
"""
from __future__ import annotations

import ast
import builtins
import json
import os
import re
import sys
import urllib.parse
from typing import Any

from models import GateVerdict, rehydrate_truncated_steps, unwrap_transcript_args
from signature_verifier import PythonCallSignatureVerifier

READ_FILE_LINE_CAP = 800
READ_FILE_BYTE_CAP = 46080
EOF_STRICT_MAX_LINES = 1600
EOF_STRICT_MAX_BYTES = 92160
MAX_TRANSCRIPT_SCAN_BYTES = 4 * 1024 * 1024

BUILTIN_NAMES = frozenset(dir(builtins)) | frozenset(
    {
        "__file__",
        "__name__",
        "__doc__",
        "__package__",
        "__spec__",
        "__annotations__",
        "__all__",
        "__path__",
        "__cached__",
        "__builtins__",
        "aiter",
        "anext",
        "ExceptionGroup",
        "BaseExceptionGroup",
    }
)
STDLIB_MODULES = frozenset(getattr(sys, "stdlib_module_names", ())) | frozenset(
    {"typing", "collections", "logging", "types", "os", "sys", "re", "json", "time", "datetime", "pathlib", "asyncio"}
)

JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})
JS_COMMENT_STRIP_RE = re.compile(r"/\*[\s\S]*?\*/|(?<!:)//[^\n]*")
JS_REL_IMPORT_RE = re.compile(
    r"^\s*(?:import|export)\b[^\n;]*?\bfrom\s+['\"](\.\.?/[^'\"?#]+)['\"]|"
    r"^\s*import\s+['\"](\.\.?/[^'\"?#]+)['\"]",
    re.MULTILINE,
)
JS_RESOLVE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".css", ".scss", ".vue", ".svelte")

FILE_LINK_RE = re.compile(r"\]\(file://(?:/|(?=[A-Za-z]:[/\\]))([^)#\s\"'`>]+)")
MD_FILE_LINK_FULL_RE = re.compile(r"\[([^\]]*)\]\(file://[^)]+\)")
OPAQUE_DELIVERABLE_EXTENSIONS = frozenset(
    {
        ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar",
        ".dmg", ".pkg", ".iso", ".exe", ".msi", ".deb", ".rpm", ".apk", ".ipa",
        ".whl", ".jar", ".war", ".docx", ".xlsx", ".pptx", ".sqlite", ".sqlite3",
        ".db", ".dump", ".bak", ".ova", ".qcow2",
    }
)
PACKAGE_BUILD_CMD_RE = re.compile(
    r"(?:\bzip\s+(?!-[A-Za-z]*[Tl]\b)|"
    r"\btar\s+(?:-[A-Za-z]*c|--create)\b|"
    r"\b(?:7z|7za)\s+a\b|"
    r"\b(?:hdiutil\s+create|pkgbuild|dpkg-deb\s+(?:--build|-b)|rpmbuild|makensis|make_archive)\b|"
    r"ZipFile\s*\([^)]*,\s*['\"][wa]['\"])"
)
ARCHIVE_NAME_TOKEN_RE = re.compile(
    r"(?:^|[/\\=\s'\"`])([A-Za-z0-9._-]+\.(?:zip|tar(?:\.gz|\.bz2|\.xz|\.zst)?|tgz|7z|rar|dmg|pkg|deb|rpm|exe|msi|apk|ipa))\b",
    re.IGNORECASE,
)
READ_RESULT_EOF_RE = re.compile(
    r"(?:Showing lines \d+-(\d+) of \1\b|Partial read \(lines \d+-(\d+) of \2\)\.\s*Showing bytes \d+-(\d+) of \3\b)"
)


class LongFileReadGuard:
    """Blocks blind edits on large (>800 lines or >46KB) files when the tail to EOF was never read."""

    @classmethod
    def evaluate_edit(cls, path: str, payload: dict[str, Any]) -> GateVerdict:
        if not path:
            return GateVerdict(True)
        norm_path = os.path.abspath(os.path.expanduser(path))
        if not os.path.isfile(norm_path) or os.path.islink(norm_path):
            return GateVerdict(True)

        try:
            with open(norm_path, "rb") as fh:
                raw_bytes = fh.read()
        except OSError:
            return GateVerdict(True)

        total_bytes = len(raw_bytes)
        lines = raw_bytes.splitlines(keepends=True)
        total_lines = len(lines)

        if total_lines <= READ_FILE_LINE_CAP and total_bytes <= READ_FILE_BYTE_CAP:
            return GateVerdict(True)

        transcript_path = str(payload.get("transcriptPath") or "").strip()
        if not transcript_path:
            return GateVerdict(True)

        expanded = os.path.expanduser(transcript_path)
        if not os.path.isfile(expanded) or os.path.islink(expanded):
            return GateVerdict(True)

        is_giant_monolith = total_lines > EOF_STRICT_MAX_LINES or total_bytes > EOF_STRICT_MAX_BYTES
        if cls._edit_read_satisfied(expanded, norm_path, lines, total_lines, is_giant_monolith):
            return GateVerdict(True)

        base = os.path.basename(norm_path)
        if is_giant_monolith:
            return GateVerdict(
                False,
                f"ANTI-HALLUCINATION TARGETED-READ GUARD: '{base}' is a {total_lines}-line legacy monolith "
                "and its target lines are not in your live post-compaction context. Read only the specific "
                "40-150 line region around your edit with StartLine/EndLine (do NOT read the whole monolith) "
                "before calling edit_file.",
            )
        return GateVerdict(
            False,
            f"ANTI-HALLUCINATION LONG-FILE GUARD: '{base}' is {total_lines} lines ({total_bytes} bytes), "
            f"exceeding the single read_file window ({READ_FILE_LINE_CAP} lines / {READ_FILE_BYTE_CAP} bytes), "
            "and you have not read through to EOF yet. Read the remaining lines to EOF with StartLine/EndLine "
            "or ByteOffset before editing so you never hallucinate or break unread code.",
        )

    @classmethod
    def _edit_read_satisfied(
        cls,
        transcript_path: str,
        norm_path: str,
        lines: list[bytes],
        total_lines: int,
        is_giant_monolith: bool,
    ) -> bool:
        steps = _load_transcript_tail(transcript_path)
        ever_saw_any_read = False
        ever_eof_before_cp = False
        saw_live_read = False
        eof_covered = False
        read_records: list[tuple[dict[str, Any], str, int]] = []
        cum_edit_delta = 0

        for idx, step in enumerate(steps):
            if step.get("type") == "CHECKPOINT":
                ever_eof_before_cp = ever_eof_before_cp or eof_covered
                saw_live_read = False
                eof_covered = False
                read_records.clear()
                cum_edit_delta = 0
                continue
            if step.get("status") == "ERROR" or step.get("type") != "PLANNER_RESPONSE":
                continue

            tcs = step.get("tool_calls") or ()
            generic_results: list[dict[str, Any]] = []
            probe = idx + 1
            while probe < len(steps) and steps[probe].get("type") == "GENERIC":
                generic_results.append(steps[probe])
                probe += 1

            for pos, tc in enumerate(tcs):
                if not isinstance(tc, dict):
                    continue
                res_step = generic_results[pos] if pos < len(generic_results) else {}
                if str(res_step.get("status") or "").upper() == "ERROR":
                    continue
                name = str(tc.get("name") or "")
                args = unwrap_transcript_args(tc.get("args"))
                p = str(args.get("Path") or "").strip()
                if not p or os.path.abspath(os.path.expanduser(p)) != norm_path:
                    continue
                if name == "write_file" and not bool(args.get("Append")):
                    saw_live_read = True
                    eof_covered = True
                elif name == "edit_file":
                    cum_edit_delta += cls._estimate_edit_line_delta(args)
                elif name == "read_file":
                    ever_saw_any_read = True
                    saw_live_read = True
                    res_text = str(res_step.get("content") or "")
                    if READ_RESULT_EOF_RE.search(res_text) and "truncated at the" not in res_text:
                        eof_covered = True
                    else:
                        read_records.append((args, res_text, cum_edit_delta))

        if not eof_covered and read_records:
            for r_args, _r_text, delta_at_read in read_records:
                net_since_read = max(0, cum_edit_delta - delta_at_read)
                est_total_at_read = max(1, total_lines - net_since_read)
                if cls._call_reaches_eof(r_args, lines, est_total_at_read):
                    eof_covered = True
                    break

        if not ever_saw_any_read:
            return True
        if is_giant_monolith:
            return saw_live_read
        if eof_covered:
            return True
        return ever_eof_before_cp and saw_live_read

    @staticmethod
    def _estimate_edit_line_delta(args: dict[str, Any]) -> int:
        edits = args.get("Edits")
        if isinstance(edits, list) and edits:
            delta = 0
            for item in edits:
                if isinstance(item, dict):
                    t = str(item.get("Target") or "")
                    r = str(item.get("Replacement") or "")
                    delta += r.count("\n") - t.count("\n")
            return delta
        t = str(args.get("Target") or "")
        r = str(args.get("Replacement") or "")
        return r.count("\n") - t.count("\n")

    @staticmethod
    def _call_reaches_eof(args: dict[str, Any], lines: list[bytes], total_lines: int) -> bool:
        start = max(1, int(args.get("StartLine") or 1))
        end_raw = args.get("EndLine")
        end = int(end_raw) if end_raw is not None and str(end_raw) != "" else total_lines
        byte_offset = max(0, int(args.get("ByteOffset") or 0))
        if end < total_lines:
            return False
        if byte_offset == 0 and (total_lines - start + 1) > READ_FILE_LINE_CAP:
            return False
        slice_bytes = sum(len(line) for line in lines[start - 1 : min(len(lines), total_lines)])
        return (slice_bytes - byte_offset) <= READ_FILE_BYTE_CAP


class CodeHallucinationScanner:
    """Static AST verifier catching hallucinated imports, symbols, and undefined Python identifiers."""

    @classmethod
    def audit_python_tree(cls, file_path: str, source: str, tree: ast.Module) -> str | None:
        base = os.path.basename(file_path)
        imp_err = cls._verify_python_imports(file_path, base, tree)
        if imp_err:
            return imp_err
        undef_err = cls._verify_python_defined_names(base, source, tree)
        if undef_err:
            return undef_err
        return PythonCallSignatureVerifier.audit_calls(
            file_path, base, tree, cls._resolve_local_py_module
        )

    @classmethod
    def audit_js_imports(cls, file_path: str, source: str) -> str | None:
        base = os.path.basename(file_path)
        cur_dir = os.path.dirname(file_path)
        stripped = JS_COMMENT_STRIP_RE.sub("", source)
        for match in JS_REL_IMPORT_RE.finditer(stripped):
            spec = match.group(1) or match.group(2) or ""
            if spec and not cls._js_target_exists(cur_dir, spec):
                return (
                    f"ANTI-HALLUCINATION IMPORT GATE: '{base}' imports relative path '{spec}' which "
                    "does NOT exist on disk. Check actual filenames and fix the import."
                )
        return None

    @classmethod
    def _js_target_exists(cls, cur_dir: str, spec: str) -> bool:
        raw = os.path.normpath(os.path.join(cur_dir, spec))
        candidates = [raw]
        root, ext = os.path.splitext(raw)
        if ext in (".js", ".jsx", ".mjs", ".cjs"):
            candidates.extend([root + ".ts", root + ".tsx", root + ".mts", root + ".cts"])
        for suffix in JS_RESOLVE_EXTS:
            candidates.append(raw + suffix)
            candidates.append(os.path.join(raw, "index" + suffix))
        return any(os.path.isfile(c) for c in candidates)

    @classmethod
    def _verify_python_imports(cls, file_path: str, base: str, tree: ast.Module) -> str | None:
        cur_dir = os.path.dirname(file_path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            target_file = cls._resolve_local_py_module(cur_dir, node.module, node.level, file_path)
            if target_file == "__MISSING__":
                label = ("." * node.level) + (node.module or "")
                return (
                    f"ANTI-HALLUCINATION IMPORT GATE: '{base}' (line {node.lineno}) imports from local "
                    f"module '{label}' which does NOT exist on disk."
                )
            if not target_file:
                continue
            exported = cls._collect_module_exports(target_file)
            if exported is None:
                continue
            pkg_dir = os.path.dirname(target_file) if os.path.basename(target_file) == "__init__.py" else None
            for alias in node.names:
                if alias.name == "*" or alias.name in exported:
                    continue
                if pkg_dir and (
                    os.path.isfile(os.path.join(pkg_dir, f"{alias.name}.py"))
                    or os.path.isdir(os.path.join(pkg_dir, alias.name))
                ):
                    continue
                return (
                    f"ANTI-HALLUCINATION SYMBOL GATE: '{base}' (line {node.lineno}) imports '{alias.name}' "
                    f"from '{os.path.basename(target_file)}', which does NOT define '{alias.name}'. "
                    "Read the target module and use its exact real symbol name."
                )
        return None

    @staticmethod
    def _resolve_local_py_module(
        cur_dir: str, module: str | None, level: int, caller_file: str = ""
    ) -> str | None:
        if level >= 1:
            anchor = cur_dir
            for _ in range(level - 1):
                anchor = os.path.dirname(anchor)
            rel_parts = module.split(".") if module else []
            cand_base = os.path.join(anchor, *rel_parts)
            if os.path.isfile(cand_base + ".py"):
                return cand_base + ".py"
            init_py = os.path.join(cand_base, "__init__.py")
            if os.path.isfile(init_py):
                return init_py
            return "__MISSING__"

        if module and "." not in module and module not in STDLIB_MODULES:
            if os.path.isfile(os.path.join(cur_dir, "__init__.py")):
                return None
            sibling = os.path.join(cur_dir, f"{module}.py")
            if os.path.isfile(sibling) and (
                not caller_file or os.path.abspath(sibling) != os.path.abspath(caller_file)
            ):
                return sibling
        return None

    @classmethod
    def _collect_module_exports(cls, py_path: str) -> set[str] | None:
        try:
            with open(py_path, "r", encoding="utf-8") as fh:
                src = fh.read()
            mod_tree = ast.parse(src, filename=py_path)
        except Exception:
            return None
        for node in mod_tree.body:
            if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                return None
            if isinstance(node, ast.FunctionDef) and node.name == "__getattr__":
                return None
        if "globals()" in src:
            return None
        return _collect_scope_bindings(mod_tree.body)

    @classmethod
    def _verify_python_defined_names(cls, base: str, source: str, tree: ast.Module) -> str | None:
        if "globals()" in source or "locals()" in source:
            return None
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                return None

        module_scope = BUILTIN_NAMES | _collect_scope_bindings(tree.body)
        return _check_block_loads(base, tree.body, module_scope, in_class=False)


class CitationLinkVerifier:
    """Checks the final assistant response for hallucinated file:/// links and hidden deliverable paths."""

    @classmethod
    def verify_last_response(cls, turn_steps: list[dict[str, Any]]) -> str | None:
        saw_delete_cmd = False
        last_response_text = ""
        built_packages: set[str] = set()
        for step in turn_steps:
            for tc in step.get("tool_calls") or ():
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                targs = unwrap_transcript_args(tc.get("args"))
                if tname == "run_command":
                    cmd = str(targs.get("CommandLine") or "")
                    if re.search(r"\b(?:rm|unlink|git\s+rm|mv)\b", cmd):
                        saw_delete_cmd = True
                    if not re.match(r"^\s*ssh\b", cmd) and PACKAGE_BUILD_CMD_RE.search(cmd):
                        for m_pkg in ARCHIVE_NAME_TOKEN_RE.finditer(cmd):
                            built_packages.add(m_pkg.group(1))
                elif tname == "write_file":
                    wpath = str(targs.get("Path") or "").strip()
                    if os.path.splitext(wpath.lower())[1] in OPAQUE_DELIVERABLE_EXTENSIONS:
                        built_packages.add(os.path.basename(wpath))
            if step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                last_response_text = str(step.get("content") or "")

        if not last_response_text:
            return None

        deliverable_err = cls._verify_deliverable_paths_visible(last_response_text, built_packages)
        if deliverable_err:
            return deliverable_err

        if saw_delete_cmd:
            return None

        for match in FILE_LINK_RE.finditer(last_response_text):
            unquoted = urllib.parse.unquote(match.group(1).replace("\\", "/").lstrip("/"))
            is_win_drive = bool(re.match(r"^[A-Za-z]:/", unquoted))
            raw_p = unquoted if is_win_drive else ("/" + unquoted)
            norm_slash = raw_p.replace("\\", "/").lower()
            is_temp_outside_gemini = "/.gemini/" not in norm_slash and (
                norm_slash.startswith(("/tmp/", "/private/tmp/")) or "/appdata/local/temp/" in norm_slash
            )
            if (
                "..." in raw_p
                or "<" in raw_p
                or norm_slash.startswith(("/path/to/", "/absolute/path/"))
                or is_temp_outside_gemini
            ):
                continue
            check_p = raw_p.replace("/", os.sep) if (is_win_drive and os.name == "nt") else raw_p
            if not os.path.exists(check_p):
                return (
                    f"ANTI-HALLUCINATION CITATION GATE: Your response cites 'file:///{unquoted}', which does "
                    "NOT exist on disk. Verify the real file path before replying."
                )
        return None

    @staticmethod
    def _verify_deliverable_paths_visible(
        last_response_text: str, built_packages: set[str]
    ) -> str | None:
        for match in FILE_LINK_RE.finditer(last_response_text):
            unquoted = urllib.parse.unquote(match.group(1).replace("\\", "/").lstrip("/"))
            is_win_drive = bool(re.match(r"^[A-Za-z]:/", unquoted))
            display_path = unquoted if is_win_drive else ("/" + unquoted)
            base_name = os.path.basename(display_path)
            _, ext = os.path.splitext(base_name.lower())
            if ext in OPAQUE_DELIVERABLE_EXTENSIONS:
                return (
                    f"DELIVERABLE PATH VISIBILITY GATE: Never wrap archives, binaries, installers, or office "
                    f"packages ('{base_name}') in '[...](file:///...)' links - the chat UI collapses 'file:///' "
                    "links into opaque file chips that hide the folder path on disk and cannot open binary "
                    "archives in the code editor. Show the full absolute filesystem path visibly in plain "
                    f"inline code backticks instead: '`{display_path}`'."
                )

        if built_packages:
            visible_text = MD_FILE_LINK_FULL_RE.sub(r"\1", last_response_text)
            for pkg_name in sorted(built_packages):
                if re.search(r"(?<![\w.-])" + re.escape(pkg_name) + r"(?![\w.-])", visible_text):
                    if not re.search(r"[/\\]" + re.escape(pkg_name) + r"(?![\w.-])", visible_text):
                        return (
                            f"DELIVERABLE PATH VISIBILITY GATE: You built and referenced package '{pkg_name}' "
                            "by basename only without showing its directory path on disk. Print the full "
                            f"absolute filesystem path visibly in inline code backticks (e.g. '`/full/path/to/{pkg_name}`') "
                            "so the user can locate or share it immediately."
                        )
        return None


def _collect_scope_bindings(stmts: list[ast.stmt]) -> set[str]:
    bound: set[str] = set()
    for stmt in stmts:
        _bind_from_node(stmt, bound)
    return bound


def _bind_from_node(node: ast.AST, bound: set[str]) -> None:
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Param)):
        bound.add(node.id)
        return
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        bound.add(node.name)
        return
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        for alias in node.names:
            if alias.name != "*":
                bound.add((alias.asname or alias.name).split(".")[0])
        return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        for sub in ast.walk(node):
            if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                bound.add(sub.target.id)
        return
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(child.name)
            continue
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Param)):
            bound.add(child.id)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            bound.add(child.name)
        elif isinstance(child, (ast.MatchAs, ast.MatchStar)) and getattr(child, "name", None):
            bound.add(child.name)  # type: ignore[arg-type]
        elif isinstance(child, ast.MatchMapping) and getattr(child, "rest", None):
            bound.add(child.rest)  # type: ignore[arg-type]
        _bind_from_node(child, bound)


def _collect_func_scope(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    bound: set[str] = set()
    all_args = list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs)
    for a in all_args:
        bound.add(a.arg)
    if fn.args.vararg:
        bound.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        bound.add(fn.args.kwarg.arg)
    for tp in getattr(fn, "type_params", ()):
        if hasattr(tp, "name"):
            bound.add(tp.name)
    if isinstance(fn, ast.Lambda):
        _bind_from_node(fn.body, bound)
    else:
        bound.update(_collect_scope_bindings(fn.body))
    return bound


def _check_block_loads(base: str, nodes: list[ast.AST], visible: set[str], in_class: bool) -> str | None:
    for node in nodes:
        err = _check_expr_or_stmt(base, node, visible, in_class)
        if err:
            return err
    return None


def _check_expr_or_stmt(base: str, node: ast.AST, visible: set[str], in_class: bool) -> str | None:
    if isinstance(node, ast.AnnAssign):
        return _check_expr_or_stmt(base, node.value, visible, in_class) if node.value else None

    if isinstance(node, ast.ClassDef):
        for dec in node.decorator_list:
            err = _check_expr_or_stmt(base, dec, visible, in_class)
            if err:
                return err
        cls_tparams = {tp.name for tp in getattr(node, "type_params", ()) if hasattr(tp, "name")}
        base_vis = visible | cls_tparams
        for b in node.bases:
            err = _check_expr_or_stmt(base, b, base_vis, in_class)
            if err:
                return err
        cls_visible = base_vis | _collect_scope_bindings(node.body)
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                err = _check_function(base, item, base_vis)
            else:
                err = _check_expr_or_stmt(base, item, cls_visible, True)
            if err:
                return err
        return None

    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return _check_function(base, node, visible)

    if isinstance(node, ast.Lambda):
        fn_vis = visible | _collect_func_scope(node)
        for d in list(node.args.defaults) + [x for x in node.args.kw_defaults if x]:
            err = _check_expr_or_stmt(base, d, visible, in_class)
            if err:
                return err
        return _check_expr_or_stmt(base, node.body, fn_vis, False)

    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        comp_vis = set(visible)
        for gen in node.generators:
            err = _check_expr_or_stmt(base, gen.iter, comp_vis, in_class)
            if err:
                return err
            _bind_from_node(gen.target, comp_vis)
            for cond in gen.ifs:
                err = _check_expr_or_stmt(base, cond, comp_vis, in_class)
                if err:
                    return err
        if isinstance(node, ast.DictComp):
            return _check_expr_or_stmt(base, node.key, comp_vis, False) or _check_expr_or_stmt(
                base, node.value, comp_vis, False
            )
        return _check_expr_or_stmt(base, node.elt, comp_vis, False)

    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        if node.id not in visible:
            return (
                f"ANTI-HALLUCINATION UNDEFINED SYMBOL GATE: '{base}' (line {node.lineno}) references "
                f"undefined identifier '{node.id}' (guaranteed NameError at runtime). Define/import it "
                "properly or use the real variable/function name."
            )
        return None

    type_alias_cls = getattr(ast, "TypeAlias", None)
    if type_alias_cls and isinstance(node, type_alias_cls):
        return None

    for child in ast.iter_child_nodes(node):
        err = _check_expr_or_stmt(base, child, visible, in_class)
        if err:
            return err
    return None


def _check_function(base: str, fn: ast.FunctionDef | ast.AsyncFunctionDef, outer_visible: set[str]) -> str | None:
    for dec in fn.decorator_list:
        err = _check_expr_or_stmt(base, dec, outer_visible, False)
        if err:
            return err
    fn_tparams = {tp.name for tp in getattr(fn, "type_params", ()) if hasattr(tp, "name")}
    sig_vis = outer_visible | fn_tparams
    for d in list(fn.args.defaults) + [x for x in fn.args.kw_defaults if x]:
        err = _check_expr_or_stmt(base, d, sig_vis, False)
        if err:
            return err
    fn_visible = sig_vis | _collect_func_scope(fn)
    return _check_block_loads(base, list(fn.body), fn_visible, False)


def _load_transcript_tail(path: str) -> list[dict[str, Any]]:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if size > MAX_TRANSCRIPT_SCAN_BYTES:
                fh.seek(size - MAX_TRANSCRIPT_SCAN_BYTES)
                fh.readline()
            lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    return rehydrate_truncated_steps(out, path, needed_fields=("tool_calls",))
