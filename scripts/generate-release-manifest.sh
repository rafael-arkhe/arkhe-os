#!/usr/bin/env bash
set -euo pipefail

# Wrapper fino fail-closed: delega geração e verificação SHA-256/proveniência
# ao subcomando Rust `arkhe-verify release-manifest` (compatível com `just package`
# e `tools/scripts/guardrail_preflight.py`).

DIST_DIR="${1:-dist}"
TEMPLATE_DIR="${ARKHE_RELEASE_TEMPLATE_DIR:-release/template}"

if [ -n "${ARKHE_VERIFY_BIN:-}" ] && [ -x "${ARKHE_VERIFY_BIN}" ]; then
    VERIFY_CMD=("${ARKHE_VERIFY_BIN}")
elif [ -x "target/release/arkhe-verify" ]; then
    VERIFY_CMD=("target/release/arkhe-verify")
elif [ -x "target/debug/arkhe-verify" ]; then
    VERIFY_CMD=("target/debug/arkhe-verify")
else
    VERIFY_CMD=("cargo" "run" "--locked" "-p" "arkhe-os-verify" "--bin" "arkhe-verify" "--")
fi

EXTRA_ARGS=()
if [ -n "${ARKHE_NODE_BINARY:-}" ]; then
    EXTRA_ARGS+=("--binary" "${ARKHE_NODE_BINARY}")
fi
if [ -d "${TEMPLATE_DIR}" ]; then
    EXTRA_ARGS+=("--template-dir" "${TEMPLATE_DIR}")
fi

"${VERIFY_CMD[@]}" release-manifest generate \
    --dist-dir "${DIST_DIR}" \
    "${EXTRA_ARGS[@]}"

"${VERIFY_CMD[@]}" release-manifest verify \
    --dist-dir "${DIST_DIR}"
