#!/usr/bin/env python3
"""Cross-platform 0755 entry point for Senior Standards lifecycle hooks (macOS, Linux, Windows)."""
from __future__ import annotations

import os
import sys

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS_DIR = os.path.join(PLUGIN_ROOT, "hooks")
if HOOKS_DIR not in sys.path:
    sys.path.insert(0, HOOKS_DIR)

from guard import GuardDispatcher  # noqa: E402


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "pre-tool"
    GuardDispatcher.dispatch(mode)
