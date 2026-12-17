"""Deterministic AST verifier for Python local and cross-module function call signatures."""
from __future__ import annotations

import ast
import os
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class FuncSignature:
    name: str
    posonly: tuple[str, ...]
    regular: tuple[str, ...]
    required_pos: tuple[str, ...]
    kwonly_all: frozenset[str]
    kwonly_required: frozenset[str]
    has_vararg: bool
    has_kwarg: bool

    @property
    def all_pos(self) -> tuple[str, ...]:
        return self.posonly + self.regular

    @property
    def accepted_kw(self) -> frozenset[str]:
        return frozenset(self.regular) | self.kwonly_all


class PythonCallSignatureVerifier:
    """Catches missing required args, excess positional args, and hallucinated keyword args via AST."""

    @classmethod
    def audit_calls(
        cls,
        file_path: str,
        base: str,
        tree: ast.Module,
        resolve_module: Callable[[str, str | None, int], str | None],
    ) -> str | None:
        cur_dir = os.path.dirname(file_path)
        sigs = cls._collect_top_level_signatures(tree)
        sigs.update(cls._collect_imported_signatures(cur_dir, tree, resolve_module))
        if not sigs:
            return None
        return cls._check_nodes(base, list(tree.body), sigs, frozenset())

    @classmethod
    def _collect_top_level_signatures(cls, tree: ast.Module) -> dict[str, FuncSignature]:
        counts: dict[str, int] = {}
        fn_nodes: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                counts[node.name] = counts.get(node.name, 0) + 1
                fn_nodes[node.name] = node
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        counts[tgt.id] = counts.get(tgt.id, 0) + 2

        out: dict[str, FuncSignature] = {}
        for name, fn in fn_nodes.items():
            if counts.get(name) == 1 and not fn.decorator_list:
                out[name] = cls._build_signature(name, fn)
        return out

    @classmethod
    def _collect_imported_signatures(
        cls,
        cur_dir: str,
        tree: ast.Module,
        resolve_module: Callable[[str, str | None, int], str | None],
    ) -> dict[str, FuncSignature]:
        cache: dict[str, dict[str, FuncSignature]] = {}
        rebound_top: dict[str, int] = {}
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                rebound_top[stmt.name] = rebound_top.get(stmt.name, 0) + 1
            elif isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        rebound_top[tgt.id] = rebound_top.get(tgt.id, 0) + 1
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                rebound_top[stmt.target.id] = rebound_top.get(stmt.target.id, 0) + 1
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != "*":
                        bound = alias.asname or alias.name
                        rebound_top[bound] = rebound_top.get(bound, 0) + 1

        imported: dict[str, FuncSignature] = {}
        for node in tree.body:
            if not isinstance(node, ast.ImportFrom):
                continue
            target_file = resolve_module(cur_dir, node.module, node.level)
            if not target_file or target_file == "__MISSING__" or not os.path.isfile(target_file):
                continue
            if target_file not in cache:
                try:
                    with open(target_file, "r", encoding="utf-8") as fh:
                        mod_tree = ast.parse(fh.read(), filename=target_file)
                    cache[target_file] = cls._collect_top_level_signatures(mod_tree)
                except Exception:
                    cache[target_file] = {}
            mod_sigs = cache[target_file]
            for alias in node.names:
                if alias.name in mod_sigs:
                    local_name = alias.asname or alias.name
                    if rebound_top.get(local_name, 0) == 1:
                        imported[local_name] = mod_sigs[alias.name]
        return imported

    @staticmethod
    def _build_signature(name: str, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> FuncSignature:
        posonly = tuple(a.arg for a in fn.args.posonlyargs)
        regular = tuple(a.arg for a in fn.args.args)
        all_pos = posonly + regular
        req_cutoff = len(all_pos) - len(fn.args.defaults)
        required_pos = all_pos[: max(0, req_cutoff)]
        kwonly_all = frozenset(a.arg for a in fn.args.kwonlyargs)
        kwonly_req = frozenset(
            a.arg for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if d is None
        )
        return FuncSignature(
            name=name,
            posonly=posonly,
            regular=regular,
            required_pos=required_pos,
            kwonly_all=kwonly_all,
            kwonly_required=kwonly_req,
            has_vararg=fn.args.vararg is not None,
            has_kwarg=fn.args.kwarg is not None,
        )

    @classmethod
    def _check_nodes(
        cls,
        base: str,
        nodes: list[ast.AST],
        sigs: dict[str, FuncSignature],
        shadowed: frozenset[str],
    ) -> str | None:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local_shadow = shadowed | cls._collect_local_rebindings(node)
                for dec in node.decorator_list:
                    err = cls._check_nodes(base, [dec], sigs, shadowed)
                    if err:
                        return err
                err = cls._check_nodes(base, list(node.body), sigs, local_shadow)
                if err:
                    return err
                continue
            if isinstance(node, ast.ClassDef):
                cls_shadow = shadowed | {
                    item.name
                    for item in node.body
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                }
                err = cls._check_nodes(base, list(node.body), sigs, cls_shadow)
                if err:
                    return err
                continue
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                fn_name = node.func.id
                if fn_name in sigs and fn_name not in shadowed:
                    err = cls._validate_call(base, node, fn_name, sigs[fn_name])
                    if err:
                        return err
            err = cls._check_nodes(base, list(ast.iter_child_nodes(node)), sigs, shadowed)
            if err:
                return err
        return None

    @staticmethod
    def _collect_local_rebindings(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        names: set[str] = set()
        for arg in list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs):
            names.add(arg.arg)
        if fn.args.vararg:
            names.add(fn.args.vararg.arg)
        if fn.args.kwarg:
            names.add(fn.args.kwarg.arg)
        for child in ast.walk(fn):
            if child is fn:
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(child.name)
            elif isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                names.add(child.id)
            elif isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    if alias.name != "*":
                        names.add((alias.asname or alias.name).split(".")[0])
        return names

    @staticmethod
    def _validate_call(base: str, call: ast.Call, call_name: str, sig: FuncSignature) -> str | None:
        if any(isinstance(a, ast.Starred) for a in call.args):
            return None
        if any(kw.arg is None for kw in call.keywords):
            return None

        kw_names: set[str] = set()
        for kw in call.keywords:
            if not kw.arg:
                continue
            if not sig.has_kwarg and kw.arg not in sig.accepted_kw:
                return (
                    f"ANTI-HALLUCINATION CALL SIGNATURE GATE: '{base}' (line {call.lineno}) calls "
                    f"'{call_name}()' with unexpected keyword argument '{kw.arg}=' "
                    f"(accepted: {sorted(sig.accepted_kw)})."
                )
            kw_names.add(kw.arg)

        num_pos = len(call.args)
        if not sig.has_vararg and num_pos > len(sig.all_pos):
            return (
                f"ANTI-HALLUCINATION CALL SIGNATURE GATE: '{base}' (line {call.lineno}) passes "
                f"{num_pos} positional arguments to '{call_name}()', which accepts at most "
                f"{len(sig.all_pos)}."
            )

        bound_by_pos = set(sig.all_pos[:num_pos])
        dup = (bound_by_pos & kw_names) - set(sig.posonly)
        if dup:
            return (
                f"ANTI-HALLUCINATION CALL SIGNATURE GATE: '{base}' (line {call.lineno}) passes "
                f"multiple values for argument '{sorted(dup)[0]}' in '{call_name}()'."
            )

        missing: list[str] = []
        for req in sig.required_pos[num_pos:]:
            if req in sig.posonly or req not in kw_names:
                missing.append(req)
        for req_kw in sorted(sig.kwonly_required):
            if req_kw not in kw_names:
                missing.append(req_kw)
        if missing:
            return (
                f"ANTI-HALLUCINATION CALL SIGNATURE GATE: '{base}' (line {call.lineno}) calls "
                f"'{call_name}()' missing required argument(s): {missing}."
            )
        return None
