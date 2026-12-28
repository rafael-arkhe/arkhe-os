#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${1:-$(cd "$SCRIPT_DIR/.." && pwd)}"
THREAT_MODEL="$REPO_ROOT/docs/threat-model.md"

if [[ ! -f "$THREAT_MODEL" ]]; then
  echo "ERRO: arquivo obrigatório ausente: $THREAT_MODEL" >&2
  exit 1
fi

errors=0

# (a) Validar seção T-INST e seus 4 subvetores obrigatórios
T_INST_HEADING='### 3.2 Adversário Institucional e Geopolítico (`T-INST`)'

if ! grep -Fqx "$T_INST_HEADING" "$THREAT_MODEL"; then
  echo "ERRO: seção obrigatória ausente em $THREAT_MODEL: $T_INST_HEADING" >&2
  errors=$((errors + 1))
else
  t_inst_section="$(
    awk -v heading="$T_INST_HEADING" '
      $0 == heading { in_section = 1; next }
      in_section && /^##+ / { exit }
      in_section { print }
    ' "$THREAT_MODEL"
  )"

  required_subvectors=(
    "Coerção jurisdicional"
    "Sanções e controles de exportação"
    "Captura regulatória"
    "Uso dual"
  )

  for subvector in "${required_subvectors[@]}"; do
    if ! grep -Fq "$subvector" <<< "$t_inst_section"; then
      echo "ERRO: subvetor obrigatório ausente na seção T-INST: '$subvector'" >&2
      errors=$((errors + 1))
    fi
  done
fi

# (b) Validar presença de INV-OS-01..05 com blocos Enunciado, Falsificador e Verificação
required_invariants=(
  "INV-OS-01"
  "INV-OS-02"
  "INV-OS-03"
  "INV-OS-04"
  "INV-OS-05"
)

required_blocks=(
  "Enunciado"
  "Falsificador"
  "Verificação"
)

for inv in "${required_invariants[@]}"; do
  inv_prefix="### ${inv}:"
  if ! grep -Eq "^### ${inv}:[[:space:]]+[^[:space:]]+" "$THREAT_MODEL"; then
    echo "ERRO: invariante obrigatório ausente em $THREAT_MODEL: $inv" >&2
    errors=$((errors + 1))
    continue
  fi

  inv_section="$(
    awk -v prefix="$inv_prefix" '
      index($0, prefix) == 1 { in_section = 1; next }
      in_section && /^##+ / { exit }
      in_section { print }
    ' "$THREAT_MODEL"
  )"

  for block in "${required_blocks[@]}"; do
    if ! grep -Eq "^\*\*${block}:\*\*[[:space:]]+[^[:space:]]+" <<< "$inv_section"; then
      echo "ERRO: bloco obrigatório '**${block}:**' ausente ou vazio em ${inv}" >&2
      errors=$((errors + 1))
    fi
  done
done

if [[ "$errors" -gt 0 ]]; then
  echo "FALHA: verificação de cobertura do modelo de ameaça falhou com ${errors} erro(s)." >&2
  exit 1
fi

echo "OK: cobertura do modelo de ameaça verificada (T-INST + 4 subvetores + INV-OS-01..05 completos)."
