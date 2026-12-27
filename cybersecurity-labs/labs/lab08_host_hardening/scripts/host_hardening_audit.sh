#!/usr/bin/env bash
set -euo pipefail

# Lab 08 — Wrapper Bash somente leitura para auditoria de hardening Linux.
# Não altera arquivos de sistema, sysctl, firewall ou serviços.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABS_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

PYTHONPATH="$LABS_ROOT" python3 "$LABS_ROOT/cli.py" lab08
