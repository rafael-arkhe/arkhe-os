#!/usr/bin/env bash
set -euo pipefail

# Lab 03 — Wrapper Bash seguro para análise determinística de logs Linux.
# Nunca executa nem interpola conteúdo do arquivo de log.

if [[ $# -ne 1 ]]; then
  echo "Uso: $0 <caminho-do-log>" >&2
  exit 2
fi

LOG_FILE="$1"
if [[ ! -f "$LOG_FILE" ]]; then
  echo "ERRO: arquivo de log não encontrado: $LOG_FILE" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABS_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

PYTHONPATH="$LABS_ROOT" python3 "$LABS_ROOT/cli.py" lab03 --log-file "$LOG_FILE"
