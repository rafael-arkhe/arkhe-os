#!/usr/bin/env bash
set -euo pipefail

# Lab 10 — Script Bash para preservação de evidências DFIR com hash SHA-256.
# Mantém o diretório de evidências brutas intacto e gera o manifesto fora dele.

if [[ $# -ne 4 ]]; then
  echo "Uso: $0 <incident-id> <raw-evidence-dir> <manifest-path> <collector>" >&2
  exit 2
fi

INCIDENT_ID="$1"
RAW_DIR="$2"
MANIFEST_PATH="$3"
COLLECTOR="$4"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABS_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

PYTHONPATH="$LABS_ROOT" python3 "$LABS_ROOT/cli.py" lab10-preserve \
  --incident-id "$INCIDENT_ID" \
  --raw-dir "$RAW_DIR" \
  --manifest "$MANIFEST_PATH" \
  --collector "$COLLECTOR"
