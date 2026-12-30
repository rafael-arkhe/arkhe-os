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

# (c) Validar documento normativo ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md e reconciliação cruzada
KERNEL_THREAT_MODEL="$REPO_ROOT/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"

if [[ ! -f "$KERNEL_THREAT_MODEL" ]]; then
  echo "ERRO: documento normativo obrigatório ausente: $KERNEL_THREAT_MODEL" >&2
  exit 1
fi

check_required_literal() {
  local file="$1"
  local label="$2"
  local literal="$3"
  if ! grep -Fq -- "$literal" "$file"; then
    echo "ERRO: ${label} ausente em ${file}: '${literal}'" >&2
    errors=$((errors + 1))
  fi
}

check_table_series() {
  local label="$1"
  local prefix="$2"
  local start="$3"
  local end="$4"
  local width="$5"
  local i id
  for ((i = start; i <= end; i++)); do
    if [[ "$width" -gt 0 ]]; then
      printf -v id "%s%0${width}d" "$prefix" "$i"
    else
      printf -v id "%s%d" "$prefix" "$i"
    fi
    if ! grep -Eq "^\| \`${id}\` \|" "$KERNEL_THREAT_MODEL"; then
      echo "ERRO: item obrigatório da série ${label} ausente na tabela de $KERNEL_THREAT_MODEL: ${id}" >&2
      errors=$((errors + 1))
    fi
  done
}

required_epistemic_markers=(
  "THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW"
  "IMPLEMENTATION_NOT_AUTHORIZED"
  "TESTS_NOT_RUN"
  "HOMOLOGATION_NOT_ESTABLISHED"
  "FREEZE_NOT_AUTHORIZED"
)

for marker in "${required_epistemic_markers[@]}"; do
  check_required_literal "$KERNEL_THREAT_MODEL" "marcador epistêmico" "$marker"
done

# Séries canônicas completas sem lacunas
check_table_series "P1..P10" "P" 1 10 0
check_table_series "K-I01..K-I12" "K-I" 1 12 2
check_table_series "A01..A18" "A" 1 18 2
check_table_series "TD0..TD8" "TD" 0 8 0
check_table_series "TB01..TB06" "TB" 1 6 2
check_table_series "ADV-01..ADV-08" "ADV-" 1 8 2
check_table_series "AC01..AC15" "AC" 1 15 2
check_table_series "SA01..SA12" "SA" 1 12 2
check_table_series "K-T01..K-T40" "K-T" 1 40 2
check_table_series "SC-01..SC-10" "SC-" 1 10 2
check_table_series "RR01..RR12" "RR" 1 12 2
check_table_series "KT-001..KT-016" "KT-" 1 16 3
check_table_series "KB01..KB10" "KB" 1 10 2
check_table_series "D01..D15" "D" 1 15 2
check_table_series "H0..H6" "H" 0 6 0

# Os 3 bloqueios arquiteturais explícitos, formulações públicas e próximo documento da cadeia
required_kernel_clauses=(
  "Comprometimento do kernel invalida serviços que dependem apenas dele"
  "\`ActionGate\` não é barreira única"
  "Integridade do ledger não prova completude de captura"
  "Formulações Públicas Permitidas vs. Proibidas"
  "ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1"
  "docs/threat-model.md"
  "AOS-T01..T24"
)

for clause in "${required_kernel_clauses[@]}"; do
  check_required_literal "$KERNEL_THREAT_MODEL" "cláusula normativa obrigatória" "$clause"
done

# Contratos AOS-HW-001..AOS-EVIDENCE-001 reconciliados
required_aos_contracts=(
  "AOS-HW-001"
  "AOS-BOOT-001"
  "AOS-PROC-001"
  "AOS-MEM-001"
  "AOS-IPC-001"
  "AOS-DEV-001"
  "AOS-FS-001"
  "AOS-AUTH-001"
  "AOS-EFFECT-001"
  "AOS-RECOVERY-001"
  "AOS-EVIDENCE-001"
)

for contract in "${required_aos_contracts[@]}"; do
  check_required_literal "$KERNEL_THREAT_MODEL" "contrato reconciliado" "$contract"
done

# Reconciliação bidirecional em docs/threat-model.md
check_required_literal "$THREAT_MODEL" "ponteiro de reconciliação com modelo de kernel" "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
check_required_literal "$THREAT_MODEL" "referência K-T01..K-T40" "K-T01..K-T40"
check_required_literal "$THREAT_MODEL" "referência K-I01..K-I12" "K-I01..K-I12"

if [[ "$errors" -gt 0 ]]; then
  echo "FALHA: verificação de cobertura do modelo de ameaça do kernel falhou com ${errors} erro(s)." >&2
  exit 1
fi

echo "OK: cobertura do modelo de ameaça verificada (T-INST + INV-OS-01..05 + ARKHE-OS-KERNEL-THREAT-MODEL-v0.1 completo e reconciliado)."
