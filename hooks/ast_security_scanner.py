"""Automated AST syntax, spaghetti/readability, and OWASP vulnerability scanner for modified files."""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
from typing import Any

from capability_token_scanner import CapabilityTokenScanner
from file_policy import FileAuthoringPolicy
from hallucination_guard import CodeHallucinationScanner
from models import GateVerdict

MAX_FUNCTION_LINES = 140
MAX_CONTROL_NESTING_DEPTH = 6

JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})
JS_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/|(?<!:)//[^\n]*")
JS_INNER_HTML_XSS_RE = re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*`[^`]*\$\{", re.DOTALL)
JS_TLS_DISABLE_RE = re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]")

CONTROL_FLOW_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
)

SUBPROCESS_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
OS_SHELL_CALLS = frozenset({"system", "popen"})
SQL_EXEC_METHODS = frozenset({"execute", "executemany", "raw"})
HTTP_TLS_OWNERS = frozenset({"requests", "httpx", "urllib3", "boto3", "botocore", "aiohttp", "ssl"})
HTTP_TLS_METHODS = frozenset(
    {
        "get", "post", "put", "delete", "head", "patch", "options", "request",
        "Client", "AsyncClient", "Session", "client", "resource", "urlopen",
    }
)
NON_HTTP_CONTAINERS = frozenset(
    {"cache", "redis", "os", "environ", "headers", "meta", "cookies", "data", "kwargs", "args", "config", "settings"}
)
HTTP_TLS_DIRECT_CALLS = frozenset({"Client", "AsyncClient", "Session", "urlopen"})
GIT_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
MIN_TOUCHED_LINES_FOR_LEGACY_REFACTOR = 50


class AstAndVulnerabilityScanner:
    """Scans modified project files on disk before Stop to catch bugs, spaghetti, and vulnerabilities."""

    @classmethod
    def audit_files(
        cls,
        file_paths: list[str],
        touched_map: dict[str, set[int] | None] | None = None,
    ) -> str | None:
        seen: set[str] = set()
        issues: list[str] = []
        for raw_path in file_paths:
            if not raw_path:
                continue
            norm = os.path.abspath(os.path.expanduser(raw_path))
            if norm in seen or cls._is_ignored_temp_path(norm):
                continue
            seen.add(norm)
            if not os.path.isfile(norm) or os.path.islink(norm):
                continue
            try:
                if os.path.getsize(norm) > 1024 * 1024:
                    continue
                with open(norm, "r", encoding="utf-8") as fh:
                    source = fh.read()
            except OSError:
                continue
            override = touched_map.get(norm) if touched_map and norm in touched_map else None
            err = cls._audit_single_source(
                norm,
                source,
                check_cross_file_imports=True,
                touched_override=override,
            )
            if err and err not in issues:
                issues.append(err)
        return " | ".join(issues[:4]) if issues else None

    @classmethod
    def audit_proposed_source(
        cls,
        raw_path: str,
        proposed_source: str,
        touched_lines: set[int] | None = None,
    ) -> GateVerdict:
        if not raw_path or not proposed_source or len(proposed_source) > 1024 * 1024:
            return GateVerdict(True)
        norm = os.path.abspath(os.path.expanduser(raw_path))
        if cls._is_ignored_temp_path(norm):
            return GateVerdict(True)
        err = cls._audit_single_source(
            norm,
            proposed_source,
            check_cross_file_imports=False,
            touched_override=touched_lines,
            use_git_diff=False,
        )
        return GateVerdict(False, err) if err else GateVerdict(True)

    @staticmethod
    def _is_ignored_temp_path(norm: str) -> bool:
        lower = norm.replace("\\", "/").lower()
        if "/scratch/" in lower or "/.system_generated/" in lower:
            return True
        return "/.gemini/" not in lower and any(
            m in lower for m in ("/tmp/", "/private/tmp/", "/appdata/local/temp/")
        )

    @classmethod
    def _audit_single_source(
        cls,
        norm: str,
        source: str,
        *,
        check_cross_file_imports: bool = True,
        touched_override: set[int] | None = None,
        use_git_diff: bool = True,
    ) -> str | None:
        lower = norm.replace("\\", "/").lower()
        _, ext = os.path.splitext(lower)
        base = os.path.basename(lower)
        is_test = FileAuthoringPolicy.is_test_file(base)
        if ext == ".json":
            return cls._audit_json(base, source)
        if ext == ".py":
            return cls._audit_python(
                norm,
                base,
                source,
                is_test=is_test,
                check_cross_file_imports=check_cross_file_imports,
                touched_override=touched_override,
                use_git_diff=use_git_diff,
            )
        if ext in JS_EXTENSIONS and not is_test:
            touched = (
                touched_override
                if touched_override is not None
                else (cls._get_git_touched_lines(norm) if use_git_diff else None)
            )
            return cls._audit_js_ts(
                norm, base, source, check_cross_file_imports=check_cross_file_imports, touched=touched
            )
        return None

    @staticmethod
    def _audit_json(base: str, source: str) -> str | None:
        try:
            json.loads(source)
            return None
        except json.JSONDecodeError as exc:
            return (
                f"SENIOR-STANDARDS SYNTAX GATE: Modified JSON file '{base}' has invalid syntax at "
                f"line {exc.lineno}, col {exc.colno}: {exc.msg}. Fix it before finishing."
            )

    @staticmethod
    def _collect_import_aliases(tree: ast.Module) -> dict[str, tuple[str, str]]:
        aliases: dict[str, tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in ("subprocess", "pickle", "yaml", "os"):
                for a in node.names:
                    if a.name != "*":
                        aliases[a.asname or a.name] = (node.module, a.name)
        return aliases

    @staticmethod
    def _line_has_security_ok(src_lines: list[str], lineno: int) -> bool:
        for check_ln in (lineno - 1, lineno):
            if 1 <= check_ln <= len(src_lines) and "# security-ok" in src_lines[check_ln - 1]:
                return True
        return False

    @classmethod
    def _audit_python(
        cls,
        norm_path: str,
        base: str,
        source: str,
        is_test: bool,
        *,
        check_cross_file_imports: bool = True,
        touched_override: set[int] | None = None,
        use_git_diff: bool = True,
    ) -> str | None:
        try:
            tree = ast.parse(source, filename=base)
        except SyntaxError as exc:
            return (
                f"SENIOR-STANDARDS SYNTAX GATE: Modified Python file '{base}' has a SyntaxError at "
                f"line {exc.lineno}: {exc.msg}. Fix it before finishing."
            )

        src_lines = source.splitlines()
        refactor_exempt = "# refactor-exempt" in source
        touched = (
            touched_override
            if touched_override is not None
            else (cls._get_git_touched_lines(norm_path) if (use_git_diff and not is_test) else None)
        )
        aliases = cls._collect_import_aliases(tree)

        for node in ast.walk(tree):
            if not is_test and not refactor_exempt and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end_line = getattr(node, "end_lineno", node.lineno)
                if touched is not None:
                    fn_touched = sum(1 for ln in touched if node.lineno <= ln <= end_line)
                    if fn_touched < MIN_TOUCHED_LINES_FOR_LEGACY_REFACTOR:
                        continue
                length = end_line - node.lineno + 1
                if length > MAX_FUNCTION_LINES:
                    return (
                        f"SENIOR-STANDARDS SPAGHETTI GATE: Function '{node.name}' in '{base}' (line {node.lineno}) "
                        f"is {length} lines long (limit: {MAX_FUNCTION_LINES}). Decompose it into smaller, "
                        "child-readable single-responsibility functions/methods."
                    )
                max_depth = cls._max_nesting_depth(node, 0)
                if max_depth > MAX_CONTROL_NESTING_DEPTH:
                    return (
                        f"SENIOR-STANDARDS SPAGHETTI GATE: Function '{node.name}' in '{base}' (line {node.lineno}) "
                        f"has control-flow nesting depth {max_depth} (limit: {MAX_CONTROL_NESTING_DEPTH}). "
                        "Refactor nested blocks using guard clauses / early returns or helper methods."
                    )

            if not is_test and isinstance(node, ast.ExceptHandler) and node.type is None:
                if touched is None or node.lineno in touched:
                    return (
                        f"SENIOR-STANDARDS RELIABILITY GATE: Bare 'except:' found in '{base}' at line {node.lineno}. "
                        "Catch specific exception types (e.g., 'except Exception:' or narrower) so SystemExit / "
                        "KeyboardInterrupt are never swallowed."
                    )

            if not is_test and isinstance(node, ast.Call):
                if touched is not None and not cls._node_touches_diff(node, touched):
                    continue
                if cls._line_has_security_ok(src_lines, node.lineno):
                    continue
                vuln = cls._check_python_call_vulnerability(base, node, aliases)
                if vuln:
                    return vuln

        if check_cross_file_imports and "# hallucination-exempt" not in source:
            hallucination_err = CodeHallucinationScanner.audit_python_tree(norm_path, source, tree)
            if hallucination_err:
                return hallucination_err

        if not is_test and "# signature-exempt" not in source:
            sig_err = cls._audit_python_production_traps(base, source, tree, touched)
            if sig_err:
                return sig_err

        if not is_test:
            cap_err = CapabilityTokenScanner.audit_python(base, source, tree, src_lines, touched)
            if cap_err:
                return cap_err

        return None

    @classmethod
    def _audit_python_production_traps(
        cls,
        base: str,
        source: str,
        tree: ast.Module,
        touched: set[int] | None,
    ) -> str | None:
        allow_mutable = "# mutable-default-ok" in source
        allow_swallow = "# swallow-ok" in source
        allow_unbounded = "# timeout-ok" in source
        allow_sync_in_async = "# sync-in-async-ok" in source
        allow_atomic_io = "# atomic-io-ok" in source
        for node in ast.walk(tree):
            if not allow_sync_in_async and isinstance(node, ast.AsyncFunctionDef):
                async_err = cls._check_blocking_calls_in_async(base, node.name, list(node.body), touched)
                if async_err:
                    return async_err
            if not allow_atomic_io and isinstance(node, (ast.With, ast.AsyncWith)):
                if any(cls._is_atomic_context(item.context_expr) for item in node.items):
                    atomic_err = cls._check_io_inside_atomic_block(base, list(node.body), touched)
                    if atomic_err:
                        return atomic_err
            if not allow_mutable and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if touched is not None and node.lineno not in touched:
                    continue
                all_defs = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
                if any(cls._is_mutable_default_expr(d) for d in all_defs):
                    return (
                        f"SENIOR-STANDARDS MUTABLE DEFAULT GATE: Function '{node.name}' in '{base}' "
                        f"(line {node.lineno}) uses a mutable default argument (list/dict/set), causing "
                        "cross-call state corruption. Default to None and initialize inside the body."
                    )
            elif not allow_swallow and isinstance(node, ast.ExceptHandler):
                if touched is not None and node.lineno not in touched:
                    continue
                if (
                    isinstance(node.type, ast.Name)
                    and node.type.id == "Exception"
                    and len(node.body) == 1
                    and isinstance(node.body[0], ast.Pass)
                ):
                    return (
                        f"SENIOR-STANDARDS RELIABILITY GATE: 'except Exception: pass' in '{base}' "
                        f"(line {node.lineno}) silently swallows runtime bugs. Catch narrower expected "
                        "exceptions (e.g. OSError/ValueError) or handle/log the failure explicitly."
                    )
            elif not allow_unbounded and isinstance(node, ast.Call):
                if touched is not None and not cls._node_touches_diff(node, touched):
                    continue
                timeout_err = cls._check_unbounded_http_timeout(base, node)
                if timeout_err:
                    return timeout_err
        return None

    @staticmethod
    def _is_mutable_default_expr(expr: ast.AST) -> bool:
        if isinstance(expr, (ast.List, ast.Dict, ast.Set)):
            return True
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in ("list", "dict", "set")
        )

    @staticmethod
    def _check_unbounded_http_timeout(base: str, node: ast.Call) -> str | None:
        func = node.func
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
            return None
        owner = func.value.id
        attr = func.attr
        if owner not in ("requests", "httpx"):
            return None
        if attr not in ("get", "post", "put", "delete", "patch", "head", "options", "request"):
            return None
        if any(kw.arg is None or kw.arg == "timeout" for kw in node.keywords):
            return None
        return (
            f"SENIOR-STANDARDS RELIABILITY GATE: Outbound HTTP call '{owner}.{attr}()' in '{base}' "
            f"(line {node.lineno}) has no 'timeout=' argument and can hang workers indefinitely. "
            "Pass an explicit bounded timeout."
        )

    @classmethod
    def _check_blocking_calls_in_async(
        cls,
        base: str,
        fn_name: str,
        nodes: list[ast.AST],
        touched: set[int] | None,
    ) -> str | None:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Call):
                if touched is None or cls._node_touches_diff(node, touched):
                    func = node.func
                    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                        owner, attr = func.value.id, func.attr
                        if owner == "time" and attr == "sleep":
                            return (
                                f"SENIOR-STANDARDS ASYNC BLOCKING GATE: Synchronous 'time.sleep()' inside "
                                f"'async def {fn_name}()' in '{base}' (line {node.lineno}) freezes the event "
                                "loop. Use 'await asyncio.sleep(...)' instead."
                            )
                        if owner == "requests" and attr in (
                            "get", "post", "put", "delete", "patch", "head", "options", "request"
                        ):
                            return (
                                f"SENIOR-STANDARDS ASYNC BLOCKING GATE: Synchronous 'requests.{attr}()' inside "
                                f"'async def {fn_name}()' in '{base}' (line {node.lineno}) blocks the event "
                                "loop. Use an async HTTP client (httpx.AsyncClient / aiohttp) or "
                                "'await asyncio.to_thread(...)'."
                            )
                        if owner == "subprocess" and attr in SUBPROCESS_CALLS:
                            return (
                                f"SENIOR-STANDARDS ASYNC BLOCKING GATE: Synchronous 'subprocess.{attr}()' inside "
                                f"'async def {fn_name}()' in '{base}' (line {node.lineno}) blocks the event "
                                "loop. Use 'asyncio.create_subprocess_exec(...)' or 'await asyncio.to_thread(...)'."
                            )
            err = cls._check_blocking_calls_in_async(base, fn_name, list(ast.iter_child_nodes(node)), touched)
            if err:
                return err
        return None

    @staticmethod
    def _is_atomic_context(expr: ast.AST) -> bool:
        target = expr.func if isinstance(expr, ast.Call) else expr
        if isinstance(target, ast.Attribute):
            return target.attr == "atomic"
        return isinstance(target, ast.Name) and target.id == "atomic"

    @classmethod
    def _check_io_inside_atomic_block(
        cls,
        base: str,
        nodes: list[ast.AST],
        touched: set[int] | None,
    ) -> str | None:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Call) and (touched is None or cls._node_touches_diff(node, touched)):
                func = node.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                    owner, attr = func.value.id, func.attr
                    is_http = owner in ("requests", "httpx") and attr in (
                        "get", "post", "put", "delete", "patch", "head", "options", "request"
                    )
                    is_sleep = owner in ("time", "asyncio") and attr == "sleep"
                    is_subproc = owner == "subprocess" and attr in SUBPROCESS_CALLS
                    if is_http or is_sleep or is_subproc:
                        return (
                            f"SENIOR-STANDARDS TRANSACTION LOCK GATE: Blocking I/O or sleep '{owner}.{attr}()' "
                            f"inside 'with atomic()' in '{base}' (line {node.lineno}) holds DB locks across "
                            "external I/O. Claim a short DB lease first, exit atomic(), run external I/O, then persist."
                        )
            err = cls._check_io_inside_atomic_block(base, list(ast.iter_child_nodes(node)), touched)
            if err:
                return err
        return None

    @classmethod
    def _max_nesting_depth(cls, root: ast.AST, current: int) -> int:
        best = current
        elif_child = (
            root.orelse[0]
            if isinstance(root, ast.If) and len(root.orelse) == 1 and isinstance(root.orelse[0], ast.If)
            else None
        )
        for child in ast.iter_child_nodes(root):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if child is elif_child:
                next_depth = current
            elif isinstance(child, CONTROL_FLOW_NODES):
                next_depth = current + 1
            else:
                next_depth = current
            sub = cls._max_nesting_depth(child, next_depth)
            if sub > best:
                best = sub
        return best

    @classmethod
    def _check_python_call_vulnerability(
        cls,
        base: str,
        node: ast.Call,
        aliases: dict[str, tuple[str, str]] | None = None,
    ) -> str | None:
        func = node.func
        alias_map = aliases or {}

        if isinstance(func, ast.Name):
            if func.id in ("eval", "exec"):
                return (
                    f"SENIOR-STANDARDS SECURITY GATE: Dangerous '{func.id}()' call in '{base}' (line {node.lineno}). "
                    "Replace with safe parsing (e.g., ast.literal_eval / json.loads / explicit dispatch)."
                )
            owner, attr = alias_map.get(func.id, ("", ""))
        elif isinstance(func, ast.Attribute):
            owner = func.value.id if isinstance(func.value, ast.Name) else ""
            attr = func.attr
        else:
            owner, attr = "", ""

        if owner == "pickle" and attr in ("load", "loads"):
            return (
                f"SENIOR-STANDARDS SECURITY GATE: Unsafe 'pickle.{attr}()' deserialization in '{base}' "
                f"(line {node.lineno}). Use JSON or strict schema serialization."
            )

        if owner == "yaml" and attr in ("load", "unsafe_load", "full_load"):
            has_safe_loader = attr == "load" and any(
                kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                return (
                    f"SENIOR-STANDARDS SECURITY GATE: Unsafe 'yaml.{attr}()' without SafeLoader in '{base}' "
                    f"(line {node.lineno}). Use 'yaml.safe_load()'."
                )

        if owner == "os" and attr in OS_SHELL_CALLS and node.args and cls._is_dynamic_string_expr(node.args[0]):
            return (
                f"SENIOR-STANDARDS SECURITY GATE: Command injection sink 'os.{attr}()' with dynamic string "
                f"in '{base}' (line {node.lineno}). Use 'subprocess.run([...], shell=False)'."
            )

        if owner == "subprocess" and attr in SUBPROCESS_CALLS:
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true and node.args and cls._is_dynamic_string_expr(node.args[0]):
                return (
                    f"SENIOR-STANDARDS SECURITY GATE: Command injection sink 'subprocess.{attr}(..., shell=True)' "
                    f"with dynamic string in '{base}' (line {node.lineno}). Pass an argument list with shell=False."
                )

        if attr in SQL_EXEC_METHODS and node.args and cls._is_dynamic_sql_expr(node.args[0]):
            return (
                f"SENIOR-STANDARDS SECURITY GATE: Potential SQL injection via string-formatted '.{attr}()' "
                f"in '{base}' (line {node.lineno}). Use parameterized query placeholders exclusively."
            )

        if cls._is_http_tls_call(func):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    return (
                        f"SENIOR-STANDARDS SECURITY GATE: Disabled TLS certificate verification ('verify=False') "
                        f"in '{base}' (line {node.lineno}). Keep TLS verification enabled."
                    )

        return None

    @staticmethod
    def _is_http_tls_call(func: ast.AST) -> bool:
        if isinstance(func, ast.Name):
            return func.id in HTTP_TLS_DIRECT_CALLS
        if isinstance(func, ast.Attribute):
            owner = func.value.id.lower() if isinstance(func.value, ast.Name) else ""
            if owner in HTTP_TLS_OWNERS:
                return True
            if func.attr in HTTP_TLS_METHODS and owner and owner not in NON_HTTP_CONTAINERS:
                return True
        return False

    @staticmethod
    def _node_touches_diff(node: ast.AST, touched: set[int]) -> bool:
        start = getattr(node, "lineno", 0)
        end = getattr(node, "end_lineno", start)
        return any(start <= ln <= end for ln in touched)

    @staticmethod
    def _get_git_touched_lines(norm_path: str) -> set[int] | None:
        parent = os.path.dirname(norm_path)
        try:
            st = subprocess.run(
                ["git", "-C", parent, "status", "--porcelain", "--", norm_path],
                capture_output=True,
                text=True,
                timeout=1.2,
                check=False,
            )
            if st.returncode != 0:
                return None
            status_line = st.stdout.strip()
            if not status_line or status_line.startswith("??"):
                return None
            diff = subprocess.run(
                ["git", "-C", parent, "diff", "-U0", "HEAD", "--", norm_path],
                capture_output=True,
                text=True,
                timeout=1.2,
                check=False,
            )
            if diff.returncode != 0:
                return None
        except Exception:
            return None

        touched: set[int] = set()
        for match in GIT_HUNK_RE.finditer(diff.stdout):
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            for offset in range(max(count, 1)):
                touched.add(start + offset)
        return touched if touched else None

    @staticmethod
    def _is_dynamic_string_expr(expr: ast.AST) -> bool:
        if isinstance(expr, (ast.JoinedStr, ast.BinOp)):
            return True
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
            return True
        return False

    @classmethod
    def _is_dynamic_sql_expr(cls, expr: ast.AST) -> bool:
        if not cls._is_dynamic_string_expr(expr):
            return False
        unparsed = ast.unparse(expr).upper()
        sql_keywords = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "WHERE ")
        return any(k in unparsed for k in sql_keywords)

    @classmethod
    def _audit_js_ts(
        cls,
        norm_path: str,
        base: str,
        source: str,
        *,
        check_cross_file_imports: bool = True,
        touched: set[int] | None = None,
    ) -> str | None:
        if check_cross_file_imports:
            imp_err = CodeHallucinationScanner.audit_js_imports(norm_path, source)
            if imp_err:
                return imp_err
        scan_target = cls._extract_touched_js_text(source, touched)
        code_only = JS_COMMENT_RE.sub("", scan_target)
        if "// safe-html-ok" not in source and JS_INNER_HTML_XSS_RE.search(code_only):
            return (
                f"SENIOR-STANDARDS SECURITY GATE: Potential DOM XSS via interpolated template literal assigned "
                f"to innerHTML/outerHTML in '{base}'. Build DOM nodes via createElement + textContent instead."
            )
        if "// eval-ok" not in source and re.search(r"(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(", code_only):
            return (
                f"SENIOR-STANDARDS SECURITY GATE: Dynamic code execution ('eval()' / 'new Function()') "
                f"found in '{base}'. Use structured data parsing or explicit dispatch tables."
            )
        if JS_TLS_DISABLE_RE.search(code_only):
            return (
                f"SENIOR-STANDARDS SECURITY GATE: Disabled TLS verification (NODE_TLS_REJECT_UNAUTHORIZED='0') "
                f"found in '{base}'."
            )
        return CapabilityTokenScanner.audit_js_ts(base, source, touched=touched)

    @staticmethod
    def _extract_touched_js_text(source: str, touched: set[int] | None) -> str:
        if touched is None:
            return source
        lines = source.splitlines()
        picked = [lines[ln - 1] for ln in sorted(touched) if 1 <= ln <= len(lines)]
        return "\n".join(picked)
