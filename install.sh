#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="isaev4lex/antigravity-senior-standards"
BRANCH="main"
PLUGIN_NAME="senior-standards"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/${PLUGIN_NAME}"
OS_NAME="$(uname -s)"

if [[ "${OS_NAME}" != "Darwin" && "${OS_NAME}" != "Linux" ]]; then
  echo "Error: install.sh supports macOS and Linux. On Windows PowerShell, run:" >&2
  echo "  irm https://raw.githubusercontent.com/${REPO_SLUG}/${BRANCH}/install.ps1 | iex" >&2
  exit 1
fi

PYTHON_BIN=""
for min_minor in 12 9; do
  for cand in \
    "/opt/homebrew/bin/python3" \
    "/usr/local/bin/python3" \
    "$(command -v python3 2>/dev/null || true)" \
    "/usr/bin/python3"; do
    if [[ -n "${cand}" && -x "${cand}" ]]; then
      if "${cand}" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, ${min_minor}) else 1)" 2>/dev/null; then
        PYTHON_BIN="${cand}"
        break 2
      fi
    fi
  done
done

if [[ -z "${PYTHON_BIN}" ]]; then
  echo "Error: Python 3.9+ is required. Install Python 3 and re-run." >&2
  exit 1
fi

TEMP_DL=""
cleanup() {
  if [[ -n "${TEMP_DL}" && -d "${TEMP_DL}" ]]; then
    rm -rf "${TEMP_DL}"
  fi
  if [[ -n "${STAGE_DIR:-}" && -d "${STAGE_DIR:-}" ]]; then
    rm -rf "${STAGE_DIR}"
  fi
  if [[ -n "${OLD_DIR:-}" && -d "${OLD_DIR:-}" ]]; then
    rm -rf "${OLD_DIR}"
  fi
}
trap cleanup EXIT

SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
SOURCE_DIR=""
if [[ -n "${SCRIPT_SOURCE}" && -f "${SCRIPT_SOURCE}" ]]; then
  CAND_DIR="$(cd "$(dirname "${SCRIPT_SOURCE}")" && pwd)"
  if [[ -f "${CAND_DIR}/plugin.json" && -d "${CAND_DIR}/hooks" ]]; then
    SOURCE_DIR="${CAND_DIR}"
  fi
fi

if [[ -z "${SOURCE_DIR}" ]]; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required for remote one-line installation." >&2
    exit 1
  fi
  TEMP_DL="$(mktemp -d)"
  chmod 0700 "${TEMP_DL}"
  echo "==> Downloading Senior Standards (${BRANCH})..."
  curl -fsSL "https://codeload.github.com/${REPO_SLUG}/tar.gz/refs/heads/${BRANCH}" \
    | tar -xz -C "${TEMP_DL}"
  SOURCE_DIR="$(find "${TEMP_DL}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  if [[ -z "${SOURCE_DIR}" || ! -f "${SOURCE_DIR}/plugin.json" ]]; then
    echo "Error: Downloaded archive did not contain plugin.json." >&2
    exit 1
  fi
fi

mkdir -p "${HOME}/.gemini/config/plugins"
STAGE_DIR="${HOME}/.gemini/config/plugins/.stage_${PLUGIN_NAME}_$$"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"

for item in plugin.json README.md LICENSE SECURITY.md rules cards skills agents assets hooks scripts; do
  if [[ -e "${SOURCE_DIR}/${item}" ]]; then
    cp -R "${SOURCE_DIR}/${item}" "${STAGE_DIR}/${item}"
  fi
done

find "${STAGE_DIR}" -name "__pycache__" -exec rm -rf {} +
find "${STAGE_DIR}" -name ".DS_Store" -delete

"${PYTHON_BIN}" - "${STAGE_DIR}" "${PYTHON_BIN}" <<'PY'
import json
import os
import shlex
import sys

stage_dir, py_bin = sys.argv[1:3]

for rel in ("scripts/guard.py", "scripts/test.py", "hooks/guard.py", "hooks/test_guard.py"):
    target = os.path.join(stage_dir, rel)
    if not os.path.isfile(target):
        continue
    with open(target, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines(True)
    if lines and lines[0].startswith("#!"):
        lines[0] = f"#!{py_bin}\n"
    else:
        lines.insert(0, f"#!{py_bin}\n")
    with open(target, "w", encoding="utf-8") as fh:
        fh.writelines(lines)
    os.chmod(target, 0o755)

q_py = shlex.quote(py_bin)
hooks_cfg = {
    "senior-standards-pre-invocation": {
        "PreInvocation": [
            {
                "type": "command",
                "command": f"{q_py} ./scripts/guard.py pre-invocation",
                "timeout": 5,
            }
        ]
    },
    "senior-standards-pre-tool": {
        "PreToolUse": [
            {
                "matcher": "read_file|run_command|write_file|edit_file|invoke_subagent|run_workflow|call_mcp_tool|mcp_chrome-bridge_local_chrome_.*|schedule|manage_task|update_steps|update_focus",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"{q_py} ./scripts/guard.py pre-tool",
                        "timeout": 5,
                    }
                ],
            }
        ]
    },
    "senior-standards-stop-gate": {
        "Stop": [
            {
                "type": "command",
                "command": f"{q_py} ./scripts/guard.py stop",
                "timeout": 5,
            }
        ]
    },
}

hooks_path = os.path.join(stage_dir, "hooks.json")
with open(hooks_path, "w", encoding="utf-8") as fh:
    json.dump(hooks_cfg, fh, indent=2)
    fh.write("\n")
PY

chmod 0755 "${STAGE_DIR}/skills/product-ui-ux-qa/scripts/audit_dom_geometry.js" 2>/dev/null || true

OLD_DIR="${HOME}/.gemini/config/plugins/.old_${PLUGIN_NAME}_$$"
rm -rf "${OLD_DIR}"
if [[ -d "${PLUGIN_DIR}" ]]; then
  mv "${PLUGIN_DIR}" "${OLD_DIR}"
fi
mv "${STAGE_DIR}" "${PLUGIN_DIR}"
rm -rf "${OLD_DIR}"

echo "==> Running post-install self-verification..."
"${PYTHON_BIN}" "${PLUGIN_DIR}/scripts/test.py" --installed

PLUGIN_VER="$("${PYTHON_BIN}" -c "import json, sys; print(json.load(open(sys.argv[1], encoding='utf-8'))['version'])" "${PLUGIN_DIR}/plugin.json")"
echo ""
echo "Senior Standards v${PLUGIN_VER} installed successfully at:"
echo "  ${PLUGIN_DIR}"
echo "Active immediately across all existing and new Google Antigravity conversations (zero chat restart required)."
