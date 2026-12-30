"""Deterministic AST & JS/TS scanner blocking predictable identity fields or weak PRNG in capability tokens."""
from __future__ import annotations

import ast
import io
import re
import tokenize

from js_capability_scanner import JsCapabilityTokenScanner, build_js_capability_patterns

CAPABILITY_PARAM_NAMES = (
    "ref", "referral", "referral_code", "referral_token", "ref_code", "ref_token",
    "invite", "invite_code", "invite_token", "aff", "affiliate", "share_token",
    "claim", "claim_token", "reset_token", "reset_code", "magic_token",
    "verify_token", "verification_token", "voucher", "voucher_code", "coupon",
)
CAPABILITY_PARAM_SET = frozenset(CAPABILITY_PARAM_NAMES)
_CAP_ALT = "|".join(sorted(CAPABILITY_PARAM_NAMES, key=len, reverse=True))

CAPABILITY_PARAM_RE = re.compile(rf"[?&]({_CAP_ALT})=@?\s*$", re.IGNORECASE)
FORMAT_FIELD_RE = re.compile(r"\{\{|\}\}|\{([^}:!]*)(?:![rsa])?(?::[^}]*)?\}")
MOD_SPEC_RE = re.compile(r"%%|%(\(([A-Za-z_]\w*)\))?[-+#0 ]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?[diouxXeEfFgGcrsab]")

PUBLIC_IDENTITY_ATTRS = frozenset(
    {"username", "handle", "email", "screen_name", "display_name", "phone", "screenname", "displayname"}
)
OWNER_SCOPED_IDENTITY_ATTRS = frozenset({"id", "pk", "user_id", "userid", "slug"})
IDENTITY_OWNER_NAMES = frozenset(
    {
        "user", "current_user", "currentuser", "account", "creator", "member",
        "inviter", "referrer", "profile", "author", "owner", "client", "actor", "customer",
    }
)
BARE_IDENTITY_VARS = frozenset({"username", "user_email", "handle", "screen_name"})
WEAK_RANDOM_METHODS = frozenset({"choice", "choices", "randint", "randrange", "sample", "random", "getrandbits"})

IDENT_SUBWORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z0-9]|\b|_)|[A-Z]?[a-z]+")
TOKEN_PREFIX_WORDS = frozenset(
    {
        "referral", "ref", "invite", "share", "claim", "reset", "magic",
        "verify", "verification", "auth", "oauth", "access", "refresh",
        "csrf", "session", "api", "otp", "voucher", "coupon",
    }
)
TOKEN_SUFFIX_WORDS = frozenset({"code", "codes", "token", "tokens", "key", "keys"})
BUILDER_SUFFIX_WORDS = TOKEN_SUFFIX_WORDS | frozenset({"link", "links", "url", "urls", "uri", "href"})

_JS_PATTERNS = build_js_capability_patterns(_CAP_ALT)


def _has_token_subword_pair(name: str, suffixes: frozenset[str]) -> bool:
    words = [w.lower() for w in IDENT_SUBWORD_RE.findall(name)]
    return any(words[i] in TOKEN_PREFIX_WORDS and words[i + 1] in suffixes for i in range(len(words) - 1))


def _is_token_mint_identifier(name: str) -> bool:
    return _has_token_subword_pair(name, TOKEN_SUFFIX_WORDS)


def _is_capability_builder_identifier(name: str) -> bool:
    return _has_token_subword_pair(name, BUILDER_SUFFIX_WORDS)


class CapabilityTokenScanner:
    """Rejects public/enumerable user identifiers or non-CSPRNG random() in capability URLs and tokens."""

    @classmethod
    def audit_python(
        cls, base: str, source: str, tree: ast.Module, _src_lines: list[str], touched: set[int] | None,
    ) -> str | None:
        exempt_lines = cls._collect_python_exempt_lines(source)
        rng_mods, rng_funcs = cls._collect_random_bindings(tree)
        eff_touched = cls._expand_touched_builders_py(tree, touched)
        for node in ast.walk(tree):
            err = cls._audit_python_node(base, node, exempt_lines, eff_touched, rng_mods, rng_funcs)
            if err:
                return err
        return None

    @classmethod
    def _expand_touched_builders_py(cls, tree: ast.Module, touched: set[int] | None) -> set[int] | None:
        if touched is None:
            return None
        expanded = set(touched)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_capability_builder_identifier(node.name):
                end_ln = getattr(node, "end_lineno", node.lineno)
                if end_ln - node.lineno <= 140 and cls._touches(node, touched):
                    expanded.update(range(node.lineno, end_ln + 1))
        return expanded

    @classmethod
    def _audit_python_node(
        cls, base: str, node: ast.AST, exempt_lines: set[int],
        touched: set[int] | None, rng_mods: set[str], rng_funcs: dict[str, str],
    ) -> str | None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno in exempt_lines or any(getattr(d, "lineno", 0) in exempt_lines for d in node.decorator_list):
                return None
            if _is_token_mint_identifier(node.name):
                eff_touched = None if (touched is not None and node.lineno in touched) else touched
                return cls._check_weak_prng(base, node.name, list(node.body), exempt_lines, eff_touched, rng_mods, rng_funcs)
            return None

        lineno = getattr(node, "lineno", 0)
        if (touched is not None and not cls._touches(node, touched)) or lineno in exempt_lines:
            return None

        if isinstance(node, ast.JoinedStr):
            return cls._check_fstring_url(base, node, exempt_lines)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                return cls._check_concat_url(base, node, exempt_lines)
            if isinstance(node.op, ast.Mod):
                return cls._check_percent_url(base, node, exempt_lines)
            return None
        if isinstance(node, ast.Call):
            err = cls._check_urlencode_call(base, node, exempt_lines) or cls._check_str_format_call(base, node, exempt_lines)
            if err:
                return err
            for kw in node.keywords:
                if kw.arg and getattr(kw, "lineno", 0) not in exempt_lines and _is_token_mint_identifier(kw.arg):
                    kw_err = cls._check_weak_prng(base, kw.arg, [kw.value], exempt_lines, touched, rng_mods, rng_funcs)
                    if kw_err:
                        return kw_err
            return None
        if isinstance(node, ast.Dict):
            return cls._check_dict_weak_prng(base, node, exempt_lines, touched, rng_mods, rng_funcs)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            tname = cls._target_name(node)
            if tname and _is_token_mint_identifier(tname) and node.value is not None:
                return cls._check_weak_prng(base, tname, [node.value], exempt_lines, touched, rng_mods, rng_funcs)
        return None

    @classmethod
    def _check_dict_weak_prng(
        cls, base: str, node: ast.Dict, exempt_lines: set[int],
        touched: set[int] | None, rng_mods: set[str], rng_funcs: dict[str, str],
    ) -> str | None:
        for k_n, v_n in zip(node.keys, node.values):
            if (
                isinstance(k_n, ast.Constant)
                and isinstance(k_n.value, str)
                and v_n is not None
                and not cls._expr_is_exempt(k_n, exempt_lines)
                and not cls._expr_is_exempt(v_n, exempt_lines)
                and _is_token_mint_identifier(k_n.value)
            ):
                err = cls._check_weak_prng(base, k_n.value, [v_n], exempt_lines, touched, rng_mods, rng_funcs)
                if err:
                    return err
        return None

    @classmethod
    def audit_js_ts(cls, base: str, source: str, touched: set[int] | None = None) -> str | None:
        return JsCapabilityTokenScanner.audit(
            base,
            source,
            touched,
            patterns=_JS_PATTERNS,
            is_token_ident=_is_token_mint_identifier,
            is_builder_ident=_is_capability_builder_identifier,
            public_id_error=cls._public_id_error,
            js_prng_error=cls._js_prng_error,
        )

    @staticmethod
    def _collect_python_exempt_lines(source: str) -> set[int]:
        exempt: set[int] = set()
        src_lines = source.splitlines()
        try:
            for tok in tokenize.generate_tokens(io.StringIO(source).readline):
                if tok.type == tokenize.COMMENT and (
                    "capability-token-ok" in tok.string or "security-ok" in tok.string
                ):
                    ln = tok.start[0]
                    exempt.add(ln)
                    prefix = src_lines[ln - 1][: tok.start[1]].strip() if 1 <= ln <= len(src_lines) else ""
                    if not prefix:
                        exempt.add(ln + 1)
        except tokenize.TokenError:
            pass
        return exempt

    @staticmethod
    def _collect_random_bindings(tree: ast.Module) -> tuple[set[str], dict[str, str]]:
        mods: set[str] = {"random"}
        funcs: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "random":
                        mods.add(a.asname or "random")
            elif isinstance(node, ast.ImportFrom) and node.module == "random":
                for a in node.names:
                    if a.name in WEAK_RANDOM_METHODS:
                        funcs[a.asname or a.name] = f"random.{a.name}"
        return mods, funcs

    @classmethod
    def _check_fstring_url(cls, base: str, node: ast.JoinedStr, exempt_lines: set[int]) -> str | None:
        vals = node.values
        for idx in range(len(vals) - 1):
            prev_n, cur_n = vals[idx], vals[idx + 1]
            if (
                isinstance(prev_n, ast.Constant)
                and isinstance(prev_n.value, str)
                and isinstance(cur_n, ast.FormattedValue)
                and not cls._expr_is_exempt(cur_n, exempt_lines)
            ):
                m_param = CAPABILITY_PARAM_RE.search(prev_n.value)
                ident = cls._extract_public_identity_expr(cur_n.value) if m_param else None
                if m_param and ident:
                    return cls._public_id_error(base, getattr(cur_n, "lineno", node.lineno), m_param.group(1), ident)
        return None

    @classmethod
    def _check_concat_url(cls, base: str, node: ast.BinOp, exempt_lines: set[int]) -> str | None:
        parts = cls._flatten_add(node)
        for idx in range(len(parts) - 1):
            left_n, right_n = parts[idx], parts[idx + 1]
            if cls._expr_is_exempt(right_n, exempt_lines):
                continue
            suffix = cls._trailing_str_constant(left_n)
            if suffix is not None:
                m_param = CAPABILITY_PARAM_RE.search(suffix)
                ident = cls._extract_public_identity_expr(right_n) if m_param else None
                if m_param and ident:
                    return cls._public_id_error(base, getattr(right_n, "lineno", node.lineno), m_param.group(1), ident)
        return None

    @staticmethod
    def _trailing_str_constant(expr: ast.AST) -> str | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.JoinedStr) and expr.values:
            last = expr.values[-1]
            if isinstance(last, ast.Constant) and isinstance(last.value, str):
                return last.value
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "format"
            and isinstance(expr.func.value, ast.Constant)
            and isinstance(expr.func.value.value, str)
        ):
            return expr.func.value.value.rsplit("}", 1)[-1]
        return None

    @classmethod
    def _flatten_add(cls, expr: ast.AST) -> list[ast.AST]:
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return cls._flatten_add(expr.left) + cls._flatten_add(expr.right)
        return [expr]

    @classmethod
    def _check_str_format_call(cls, base: str, node: ast.Call, exempt_lines: set[int]) -> str | None:
        if not (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)
        ):
            return None
        tpl = node.func.value.value
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        auto_idx = 0
        for m in FORMAT_FIELD_RE.finditer(tpl):
            field_spec = m.group(1)
            if field_spec is None:
                continue
            key = field_spec.split(".", 1)[0].split("[", 1)[0].strip()
            if key == "":
                target_arg = node.args[auto_idx] if auto_idx < len(node.args) else None
                auto_idx += 1
            elif key.isdigit():
                pos = int(key)
                target_arg = node.args[pos] if pos < len(node.args) else None
            else:
                target_arg = kw_map.get(key)
            if target_arg is None or cls._expr_is_exempt(target_arg, exempt_lines):
                continue
            m_param = CAPABILITY_PARAM_RE.search(tpl[: m.start()])
            ident = cls._extract_public_identity_expr(target_arg) if m_param else None
            if m_param and ident:
                return cls._public_id_error(base, getattr(target_arg, "lineno", node.lineno), m_param.group(1), ident)
        return None

    @classmethod
    def _check_percent_url(cls, base: str, node: ast.BinOp, exempt_lines: set[int]) -> str | None:
        if not (isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)):
            return None
        tpl = node.left.value
        specs = [m for m in MOD_SPEC_RE.finditer(tpl) if m.group(0) != "%%"]
        if not specs:
            return None
        dict_map = {
            k_n.value: v_n
            for k_n, v_n in (zip(node.right.keys, node.right.values) if isinstance(node.right, ast.Dict) else ())
            if isinstance(k_n, ast.Constant) and isinstance(k_n.value, str) and v_n is not None
        }
        pos_items = list(node.right.elts) if isinstance(node.right, ast.Tuple) else [node.right]
        pos_idx = 0
        for m in specs:
            named = m.group(2)
            target = dict_map.get(named) if named else (pos_items[pos_idx] if pos_idx < len(pos_items) else None)
            if not named:
                pos_idx += 1
            if target is None or cls._expr_is_exempt(target, exempt_lines):
                continue
            m_param = CAPABILITY_PARAM_RE.search(tpl[: m.start()])
            ident = cls._extract_public_identity_expr(target) if m_param else None
            if m_param and ident:
                return cls._public_id_error(base, getattr(target, "lineno", node.lineno), m_param.group(1), ident)
        return None

    @classmethod
    def _check_urlencode_call(cls, base: str, node: ast.Call, exempt_lines: set[int]) -> str | None:
        fn_name = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
        if fn_name != "urlencode" or not node.args:
            return None
        arg0 = node.args[0]
        pairs: list[tuple[str, ast.AST]] = []
        if isinstance(arg0, ast.Dict):
            for k_n, v_n in zip(arg0.keys, arg0.values):
                if isinstance(k_n, ast.Constant) and isinstance(k_n.value, str) and v_n is not None:
                    pairs.append((k_n.value, v_n))
        elif isinstance(arg0, (ast.List, ast.Tuple)):
            for elt in arg0.elts:
                if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                    k_n, v_n = elt.elts
                    if isinstance(k_n, ast.Constant) and isinstance(k_n.value, str):
                        pairs.append((k_n.value, v_n))
        elif isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Name) and arg0.func.id == "dict":
            pairs.extend((kw.arg, kw.value) for kw in arg0.keywords if kw.arg)
        for raw_key, val_node in pairs:
            if not cls._expr_is_exempt(val_node, exempt_lines) and raw_key.strip().lower() in CAPABILITY_PARAM_SET:
                ident = cls._extract_public_identity_expr(val_node)
                if ident:
                    return cls._public_id_error(base, getattr(val_node, "lineno", node.lineno), raw_key, ident)
        return None

    @classmethod
    def _extract_public_identity_expr(cls, expr: ast.AST) -> str | None:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Attribute):
                attr_low = sub.attr.lower()
                if attr_low in PUBLIC_IDENTITY_ATTRS:
                    return ast.unparse(sub)
                if attr_low in OWNER_SCOPED_IDENTITY_ATTRS and cls._is_identity_owner(sub.value):
                    return ast.unparse(sub)
            elif isinstance(sub, ast.Name) and sub.id.lower() in BARE_IDENTITY_VARS:
                return sub.id
        return None

    @staticmethod
    def _is_identity_owner(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id.lower() in IDENTITY_OWNER_NAMES
        return isinstance(expr, ast.Attribute) and expr.attr.lower() in IDENTITY_OWNER_NAMES

    @classmethod
    def _check_weak_prng(
        cls, base: str, symbol: str, nodes: list[ast.AST], exempt_lines: set[int],
        touched: set[int] | None, rng_mods: set[str], rng_funcs: dict[str, str],
    ) -> str | None:
        for sub in nodes:
            for call in ast.walk(sub):
                if not isinstance(call, ast.Call):
                    continue
                if (touched is not None and not cls._touches(call, touched)) or call.lineno in exempt_lines:
                    continue
                bad_call = ""
                if (
                    isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id in rng_mods
                    and call.func.attr in WEAK_RANDOM_METHODS
                ):
                    bad_call = f"{call.func.value.id}.{call.func.attr}()"
                elif isinstance(call.func, ast.Name) and call.func.id in rng_funcs:
                    bad_call = f"{rng_funcs[call.func.id]}()"
                if bad_call:
                    return (
                        f"SENIOR-STANDARDS CAPABILITY TOKEN GATE: '{symbol}' in '{base}' (line {call.lineno}) uses "
                        f"non-cryptographic '{bad_call}'. Mint capability, referral, invite, OTP, and auth tokens "
                        "exclusively with CSPRNG ('secrets.token_urlsafe' / 'secrets.choice')."
                    )
        return None

    @staticmethod
    def _target_name(node: ast.Assign | ast.AnnAssign) -> str:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for t in targets:
            if isinstance(t, ast.Name):
                return t.id
            if isinstance(t, ast.Attribute):
                return t.attr
            if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                return t.slice.value
        return ""

    @staticmethod
    def _expr_is_exempt(node: ast.AST, exempt_lines: set[int]) -> bool:
        start = getattr(node, "lineno", 0)
        end = getattr(node, "end_lineno", start)
        return bool(start and any(start <= ln <= end for ln in exempt_lines))

    @staticmethod
    def _touches(node: ast.AST, touched: set[int]) -> bool:
        start = getattr(node, "lineno", 0)
        end = getattr(node, "end_lineno", start)
        return any(start <= ln <= end for ln in touched)

    @staticmethod
    def _js_prng_error(base: str, symbol: str, lineno: int | None = None) -> str:
        loc = f" (line {lineno})" if lineno is not None else ""
        return (
            f"SENIOR-STANDARDS CAPABILITY TOKEN GATE: '{symbol}' in '{base}'{loc} is generated with "
            "non-cryptographic 'Math.random()'. Mint capability, referral, invite, and auth tokens with "
            "CSPRNG ('crypto.randomBytes' / 'crypto.getRandomValues')."
        )

    @staticmethod
    def _public_id_error(base: str, lineno: int | None, param: str, expr: str) -> str:
        loc = f" (line {lineno})" if lineno is not None else ""
        return (
            f"SENIOR-STANDARDS CAPABILITY TOKEN GATE: Capability/attribution parameter '{param}' in '{base}'{loc} "
            f"interpolates predictable public identity field '{expr}'. Never use enumerable usernames, handles, "
            "emails, slugs, or sequential IDs as referral/invite/share/claim tokens (enables organic attribution "
            "hijacking, rival quota-exhaustion/fraud framing, identity doxxing, and handle-rename squatting). Issue a "
            "rotatable >=96-bit CSPRNG token (e.g. secrets.token_urlsafe(16) / crypto.randomBytes(16)) stored in a "
            "dedicated UNIQUE column with zero raw-username fallback."
        )
