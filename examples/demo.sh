#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/.venv/bin/dns-flightcheck"
if [[ ! -x "$CLI" ]]; then
  CLI="dns-flightcheck"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Running dns-flightcheck demo in ${WORK_DIR}..."
"$CLI" spf example.com
echo ""
"$CLI" cutover example.com \
  --plan "${SCRIPT_DIR}/sample_cutover_plan.json" \
  --md "${WORK_DIR}/cutover-report.md"

echo ""
echo "Generated report: ${WORK_DIR}/cutover-report.md"
