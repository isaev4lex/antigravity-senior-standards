#!/usr/bin/env python3
"""Cross-platform test runner for Senior Standards (macOS, Linux, Windows)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import tempfile
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS_DIR = os.path.join(REPO_ROOT, "hooks")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")


def _verify_entry_point_roundtrip() -> None:
    guard_entry = os.path.join(SCRIPTS_DIR, "guard.py")
    payload = json.dumps(
        {
            "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "ls | grep x"}},
            "cwd": tempfile.gettempdir(),
        }
    )
    proc = subprocess.run(
        [sys.executable, guard_entry, "pre-tool"],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    parsed = json.loads(proc.stdout)
    if parsed.get("decision") != "deny":
        raise AssertionError(f"Expected deny from scripts/guard.py, got: {parsed}")

    if os.name != "nt":
        fallback_cmd = (
            f"__no_such_py__ {guard_entry} pre-tool || "
            f'"{sys.executable}" "{guard_entry}" pre-tool'
        )
        fb = subprocess.run(
            ["sh", "-c", fallback_cmd],
            input=payload,
            text=True,
            capture_output=True,
            check=True,
        )
        fb_parsed = json.loads(fb.stdout)
        if fb_parsed.get("decision") != "deny":
            raise AssertionError(f"Fallback shell chain lost stdin payload: {fb_parsed}")


def _verify_release_packager() -> None:
    packager_path = os.path.join(SCRIPTS_DIR, "package_release.py")
    if not os.path.isfile(packager_path):
        return
    sys.path.insert(0, SCRIPTS_DIR)
    import package_release  # noqa: E402

    with tempfile.TemporaryDirectory() as tmp_out:
        artifacts = package_release.build_release_artifacts(out_dir=tmp_out)
        if len(artifacts) != 3:
            raise AssertionError(f"Expected 3 release artifacts, got {artifacts}")
        required_members = (
            "cards/autonomous-orchestration.md",
            "hooks/autonomous_orchestration_policy.py",
            "hooks/capability_token_scanner.py",
            "hooks/js_capability_scanner.py",
            "hooks/compaction_vault.py",
            "hooks/headless_progress_detector.py",
            "hooks/progress_visibility_policy.py",
            "hooks/rendered_doc_verifier.py",
            "hooks/screenshot_cleanup_policy.py",
            "hooks/stalled_reply_verifier.py",
            "hooks/step_and_homoglyph_policy.py",
        )
        for art in artifacts:
            if not os.path.isfile(art) or os.path.getsize(art) <= 0:
                raise AssertionError(f"Empty or missing release artifact: {art}")
            if art.endswith(".zip"):
                with zipfile.ZipFile(art, "r") as zf:
                    names = zf.namelist()
                    for req in required_members:
                        if not any(n.endswith("/" + req) or n == req for n in names):
                            raise AssertionError(f"Missing {req} in {art}")
            elif art.endswith(".tar.gz"):
                with tarfile.open(art, "r:gz") as tf:
                    names = tf.getnames()
                    for req in required_members:
                        if not any(n.endswith("/" + req) or n == req for n in names):
                            raise AssertionError(f"Missing {req} in {art}")


def main() -> None:
    installed_only = "--installed" in sys.argv[1:]
    print("==> Running Senior Standards policy, AST, security, and hygiene test suite...")
    for test_mod in (
        "test_guard.py",
        "test_headless_progress_tools.py",
        "test_capability_tokens.py",
        "test_step_topology_and_doc_qa.py",
    ):
        suite_proc = subprocess.run(
            [sys.executable, os.path.join(HOOKS_DIR, test_mod)],
            cwd=HOOKS_DIR,
            check=False,
        )
        if suite_proc.returncode != 0:
            raise SystemExit(suite_proc.returncode)

    print("==> Verifying scripts/guard.py cross-platform dispatcher & stdin fallback...")
    _verify_entry_point_roundtrip()

    if not installed_only:
        print("==> Running retrieval, brittle-trap, latency & 20-turn token benchmark...")
        bench_proc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS_DIR, "benchmark.py"), "--check"],
            cwd=REPO_ROOT,
            check=False,
        )
        if bench_proc.returncode != 0:
            raise SystemExit(bench_proc.returncode)

        print("==> Verifying deterministic release packager...")
        _verify_release_packager()

    print("ALL SENIOR-STANDARDS CHECKS PASSED.")


if __name__ == "__main__":
    main()
