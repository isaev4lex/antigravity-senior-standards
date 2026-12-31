#!/usr/bin/env python3
"""Regression tests for CapabilityTokenScanner across Python AST & JS/TS equivalence classes."""
from __future__ import annotations

import time
import unittest

from ast_security_scanner import AstAndVulnerabilityScanner


class TestCapabilityTokenScanner(unittest.TestCase):
    def test_blocks_python_url_formats_chained_owners_and_weak_prng_variants(self) -> None:
        bad_cases = (
            "def f(base, user):\n    return f'{base}/welcome/?ref={user.username}'\n",
            "def f(base, user):\n    return f'{base}/join?ref={user.slug}'\n",
            "def f(base, request):\n    return f'{base}/join?ref={request.user.id}'\n",
            "def f(base, self):\n    return f'{base}/join?invite={self.user.pk}'\n",
            "def f(base, current_user):\n    return f'{base}/join?ref={current_user.id}'\n",
            "def f(base, user):\n    return f'{base}/join?ref=@{user.username}'\n",
            "def f(base, user):\n    return '{}/join?ref={}'.format(base, user.username)\n",
            "def f(base, user):\n    return '{b}/join?invite={u}'.format(b=base, u=user.email)\n",
            "def f(user):\n    return 'https://example.com/join?ref=%s' % user.username\n",
            "def f(user):\n    return 'https://example.com/join?ref=%(u)s' % {'u': user.email}\n",
            "def f(base, user):\n    return base + '/join?ref=' + user.username\n",
            "def f(base, user):\n    return f'{base}/join?ref=' + user.username\n",
            "from urllib.parse import urlencode\ndef f(user):\n    return urlencode({'aff': user.username})\n",
            "from urllib.parse import urlencode\ndef f(user):\n    return urlencode([('ref', user.username)])\n",
            "from urllib.parse import urlencode\ndef f(user):\n    return urlencode(dict(ref=user.username))\n",
            "import random\ndef generate_referral_code():\n    return ''.join(random.choices('ABCD', k=8))\n",
            "from random import choices\ndef generate_referral_code():\n    return ''.join(choices('ABCD', k=8))\n",
            "import random as rng\ndef generate_referral_token():\n    return str(rng.getrandbits(32))\n",
            "import random\ndef save(Model):\n    return Model.create(referral_code=str(random.randint(10, 99)))\n",
            "import random\ndef save(data):\n    data['voucher_code'] = str(random.randint(10, 99))\n",
            "import random\ndef payload():\n    return {'referral_code': str(random.randint(1000, 9999))}\n",
            "# capability-token-ok\n\ndef f(base, user):\n    return f'{base}/join?ref={user.username}'\n",
            "NOTE = '# capability-token-ok'\ndef f(base, user):\n    return f'{base}/join?ref={user.username}'\n",
        )
        for idx, code in enumerate(bad_cases):
            verdict = AstAndVulnerabilityScanner.audit_proposed_source(f"/srv/app/bad_{idx}.py", code)
            self.assertFalse(verdict.allowed, f"Bypass #{idx} was unexpectedly allowed:\n{code}")
            self.assertIn("CAPABILITY TOKEN GATE", verdict.reason)

    def test_allows_opaque_csprng_non_identity_subwords_and_scoped_pragmas(self) -> None:
        good_code = (
            "import random\n"
            "import secrets\n"
            "from urllib.parse import urlencode\n"
            "sys_rng = random.SystemRandom()\n"
            "def generate_referral_code() -> str:\n"
            "    return secrets.token_urlsafe(16)\n"
            "def generate_invite_token() -> str:\n"
            "    return ''.join(sys_rng.choice('ABCDEF234567') for _ in range(16))\n"
            "def get_pref_key() -> str:\n"
            "    pref_key = f'slot_{random.randint(1, 4)}'\n"
            "    href_token = f'anchor_{random.randint(1, 4)}'\n"
            "    return pref_key + href_token\n"
            "def build_ref_link(base: str, user) -> str:\n"
            "    return f'{base}/welcome/?ref={user.referral_code}'\n"
            "def git_commits_url(branch, commit, user) -> str:\n"
            "    return f'/api/commits?ref={branch.slug}&sha={commit.id}&author={user.username}'\n"
            "# capability-token-ok\n"
            "def legacy_test_prng() -> str:\n"
            "    return ''.join(random.choices('ABCD', k=6))\n"
            "def legacy_fixture(base: str, user) -> str:\n"
            "    q = urlencode({\n"
            "        'ref': user.username,  # capability-token-ok\n"
            "    })\n"
            "    # capability-token-ok\n"
            "    return f'{base}/legacy?ref={user.username}&' + q\n"
        )
        verdict = AstAndVulnerabilityScanner.audit_proposed_source("/srv/app/referrals.py", good_code)
        self.assertTrue(verdict.allowed, verdict.reason)

    def test_blocks_js_ts_direct_vars_methods_tuples_and_long_bodies_without_false_positives(self) -> None:
        js_path = "/srv/app/share.ts"
        long_pad = "  const alphabet = '" + ("A" * 260) + "';\n"
        bad_js_cases = (
            "export const a = (u: any) => `https://example.com/signup?invite=${u.handle}`;\n",
            "export const a2 = (user: any) => `//example.com/join?ref=${user.username}`;\n",
            "const p = `//`; export const a3 = (u: any) => `https://x.com/join?ref=${u.email}`;\n",
            "const r = /\\//; export const a4 = (u: any) => `https://x.com/join?ref=${u.email}`;\n",
            "export const b = (user: any) => `https://example.com/join?ref=${user.slug}`;\n",
            "export const c = (req: any) => `https://example.com/join?invite=${req.user?.id}`;\n",
            "export const d = (user: any) => `https://example.com/join?ref=${encodeURIComponent(user?.username)}`;\n",
            "export const d2 = (user: any) => `https://example.com/join?ref=${user.username.toLowerCase()}`;\n",
            "export const e = (user: any) => new URLSearchParams({ ref: user.username }).toString();\n",
            "export const e2 = (user: any) => new URLSearchParams([['utm', '1'], ['ref', user.username]]).toString();\n",
            "export const f = (p: URLSearchParams, user: any) => p.set('aff', user.screen_name);\n",
            "const referralCode = Math.random().toString(36).slice(2);\n",
            "const invite_token: string = Math.random().toString(36).slice(2)\n",
            "const otpCode = String(Math.floor(Math.random() * 1000000));\n",
            "const payload = { 'referral_code': Math.random().toString(36).slice(2) };\n",
            "export function generateReferralCode(opts?: { len?: number }): { code: string } {\n  return { code: Math.random().toString(36).slice(2) };\n}\n",
            "export function generateReferralCode({ length = 8 } = {}) {\n  return Math.random().toString(36).slice(2, 2 + length);\n}\n",
            f"export function generateReferralCode() {{\n{long_pad}  return alphabet[Math.floor(Math.random() * 10)];\n}}\n",
            "// capability-token-ok\n\nexport const g = (u: any) => `https://example.com/join?ref=${u.email}`;\n",
            "const NOTE = '// capability-token-ok';\nexport const h = (u: any) => `https://example.com/join?ref=${u.email}`;\n",
        )
        for idx, src in enumerate(bad_js_cases):
            verdict = AstAndVulnerabilityScanner.audit_proposed_source(js_path, src)
            self.assertFalse(verdict.allowed, f"JS bypass #{idx} was unexpectedly allowed:\n{src}")
            self.assertIn("CAPABILITY TOKEN GATE", verdict.reason)

        good_js = (
            "export const link = (user: { referralCode: string }) => `https://example.com/signup?ref=${user.referralCode}`;\n"
            "export const gitUrl = (commit: { id: string }, branch: { slug: string }) => `/git?ref=${commit.id}&b=${branch.slug}`;\n"
            "const myReferralCode = 'opaque_tok'\n"
            "const jitter = Math.random() * 1000\n"
            "const myReferralCode2 = req.query.code\n"
            "state.jitter = Math.random() * 1000\n"
            "const getApiKey = () => {\n"
            "  return cfg.apiKey\n"
            "}\n"
            "setTimeout(poll, Math.random() * 1000)\n"
            "const picked = useCached ? referralCode : String(Math.random());\n"
            "const cfg = { apiKey: 'env', retryDelay: Math.random() * 200 };\n"
            "function getApiKey() { return cfg.apiKey; }\n"
            "function backoff() { return Math.random() * 500; }\n"
            "interface TokGen {\n  generateReferralCode(): string\n}\n"
            "function jitterAfterIface() { return Math.random(); }\n"
            "abstract class BaseTok {\n  abstract generateReferralCode(): string\n  backoff() { return Math.random(); }\n}\n"
            "const prefKey = 'theme_' + Math.floor(Math.random() * 10);\n"
            "const hrefToken = 'tab_' + Math.floor(Math.random() * 10);\n"
            "const multilineLf = \"line 1 \\\nline 2\";\n"
            "const multilineCrlf = \"line 1 \\\r\nline 2\";\n"
            "// capability-token-ok\n"
            "export const legacy = (u: any) => `https://example.com/legacy?ref=${u.username}`;\n"
        )
        good_verdict = AstAndVulnerabilityScanner.audit_proposed_source(js_path, good_js)
        self.assertTrue(good_verdict.allowed, good_verdict.reason)

    def test_diff_scoped_js_ts_touched_lines_preserve_pragmas_and_fn_headers(self) -> None:
        js_path = "/srv/app/diff_scoped.ts"
        pragma_above_touched = (
            "// capability-token-ok\n"
            "export const legacy = (u: any) => `https://example.com/legacy?ref=${u.username}`;\n"
        )
        v_exempt = AstAndVulnerabilityScanner.audit_proposed_source(
            js_path, pragma_above_touched, touched_lines={2}
        )
        self.assertTrue(v_exempt.allowed, v_exempt.reason)

        non_adjacent_vuln = (
            "// capability-token-ok\n"
            "export const legacy = (u: any) => `https://example.com/legacy?ref=${u.username}`;\n"
            "\n"
            "export const bad = (u: any) => `https://example.com/join?ref=${u.email}`;\n"
        )
        v_non_adj = AstAndVulnerabilityScanner.audit_proposed_source(
            js_path, non_adjacent_vuln, touched_lines={1, 4}
        )
        self.assertFalse(v_non_adj.allowed)
        self.assertIn("CAPABILITY TOKEN GATE", v_non_adj.reason)

        fn_body_edit = (
            "export function generateReferralCode() {\n"
            "  return Math.random().toString(36).slice(2);\n"
            "}\n"
        )
        v_fn_body = AstAndVulnerabilityScanner.audit_proposed_source(
            js_path, fn_body_edit, touched_lines={2}
        )
        self.assertFalse(v_fn_body.allowed)
        self.assertIn("CAPABILITY TOKEN GATE", v_fn_body.reason)

        py_builder_partial_edit = (
            "def build_ref_link(user):\n"
            "    base = 'https://example.com'\n"
            "    return f'{base}/welcome/?ref={user.username}'\n"
        )
        v_py_builder = AstAndVulnerabilityScanner.audit_proposed_source(
            "/srv/app/referrals.py", py_builder_partial_edit, touched_lines={2}
        )
        self.assertFalse(v_py_builder.allowed)
        self.assertIn("CAPABILITY TOKEN GATE", v_py_builder.reason)

    def test_appsec_card_triggers_on_capability_code_not_generic_token_filenames(self) -> None:
        from card_retriever import CardRetriever, TranscriptWindowContext

        def triggered(tool_call: dict) -> set[str]:
            ctx = TranscriptWindowContext(current_turn_tool_calls=[tool_call])
            return {c.card_id for c in CardRetriever.match_action_triggered_cards(ctx)}

        generic = [
            {"name": "write_file", "args": {"Path": "/srv/tools/token_usage_report.py", "Content": "print(1)\n"}},
            {"name": "edit_file", "args": {"Path": "/srv/app/tokenizer.py", "Target": "a", "Replacement": "b"}},
        ]
        for tc in generic:
            self.assertNotIn("defensive-appsec-shield", triggered(tc), tc["args"]["Path"])
        for cap_path in ("/srv/app/referrals.py", "/srv/app/reset_token.py", "/srv/app/magic_token.py"):
            capability = {"name": "edit_file", "args": {"Path": cap_path, "Target": "a", "Replacement": "b"}}
            self.assertIn("defensive-appsec-shield", triggered(capability), cap_path)

    def test_linear_time_on_unclosed_escaped_quotes_and_deep_whitespace(self) -> None:
        adversarial_js = 'const s = "' + ('\\"' * 4000) + "x;\n" + (" " * 4000) + "const y = 1\n"
        t0 = time.perf_counter()
        verdict = AstAndVulnerabilityScanner.audit_proposed_source("/srv/app/redos.ts", adversarial_js)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertTrue(verdict.allowed, verdict.reason)
        self.assertLess(elapsed_ms, 40.0, f"Expected linear O(N) scan < 40 ms, took {elapsed_ms:.2f} ms")


if __name__ == "__main__":
    unittest.main()
