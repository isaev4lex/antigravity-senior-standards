#!/usr/bin/env bash
set -euo pipefail

PLUGIN_DIR="${HOME}/.gemini/config/plugins/senior-standards"

if [[ -d "${PLUGIN_DIR}" ]]; then
  rm -rf "${PLUGIN_DIR}"
  echo "Removed Senior Standards plugin from ${PLUGIN_DIR}"
else
  echo "Senior Standards is not installed at ${PLUGIN_DIR}"
fi
