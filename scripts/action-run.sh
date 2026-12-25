#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:-.}"
FAIL_ON="${INPUT_FAIL_ON:-high}"
NTIA_MIN="${INPUT_NTIA_MIN_SCORE:-}"
IGNORE="${INPUT_IGNORE:-}"
SARIF_FILE="${INPUT_SARIF_FILE:-}"

ARGS=("${TARGET}" --fail-on "${FAIL_ON}")
if [[ -n "${NTIA_MIN}" ]]; then
  ARGS+=(--ntia-min-score "${NTIA_MIN}")
fi
if [[ -n "${IGNORE}" ]]; then
  ARGS+=(--ignore "${IGNORE}")
fi

if [[ -n "${SARIF_FILE}" ]]; then
  python3 -m remmap_sbom_validator "${ARGS[@]}" --format sarif --output "${SARIF_FILE}" || true
fi
python3 -m remmap_sbom_validator "${ARGS[@]}"
