#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${1:-$(cd "$SCRIPT_DIR/.." && pwd)}"

COVERAGE_SCRIPT="$SCRIPT_DIR/verify-threat-model-coverage.sh"
FALSIFIER_SCRIPT="$SCRIPT_DIR/verify-falsifier-references.sh"

for script in "$COVERAGE_SCRIPT" "$FALSIFIER_SCRIPT"; do
  if [[ ! -f "$script" ]]; then
    echo "ERRO: verificador obrigatório ausente: $script" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

prepare_fixture() {
  local dest="$1"
  mkdir -p "$dest/docs"
  cp "$REPO_ROOT/docs/threat-model.md" "$dest/docs/threat-model.md"
  cp "$REPO_ROOT/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md" "$dest/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
  for test_dir in "$REPO_ROOT"/crates/*/tests; do
    [[ -d "$test_dir" ]] || continue
    local crate_name
    crate_name="$(basename "$(dirname "$test_dir")")"
    mkdir -p "$dest/crates/$crate_name"
    cp -R "$test_dir" "$dest/crates/$crate_name/tests"
  done
}

expect_failure() {
  local description="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "ERRO (meta-invariante INV-META-01 violado): $description — verificador retornou 0 (esperado != 0)" >&2
    exit 1
  fi
  echo "OK (teste negativo): $description -> rejeitado fail-closed"
}

echo "Verificando meta-invariantes fail-closed (INV-META-01)..."

# Baseline positivo no repositório íntegro
bash "$COVERAGE_SCRIPT" "$REPO_ROOT" >/dev/null
bash "$FALSIFIER_SCRIPT" "$REPO_ROOT" >/dev/null

# Caso negativo 1: remoção completa da seção T-INST
case_no_tinst="$TMP_DIR/case_no_tinst"
prepare_fixture "$case_no_tinst"
awk '
  $0 == "### 3.2 Adversário Institucional e Geopolítico (`T-INST`)" { skip = 1; next }
  skip && /^##+ / { skip = 0 }
  !skip { print }
' "$case_no_tinst/docs/threat-model.md" > "$case_no_tinst/docs/threat-model.md.tmp"
mv "$case_no_tinst/docs/threat-model.md.tmp" "$case_no_tinst/docs/threat-model.md"
expect_failure \
  "remoção da seção T-INST" \
  bash "$COVERAGE_SCRIPT" "$case_no_tinst"

# Caso negativo 2: remoção de subvetor obrigatório de T-INST
case_no_subvector="$TMP_DIR/case_no_subvector"
prepare_fixture "$case_no_subvector"
sed 's/Coerção jurisdicional/Vetor removido/g' \
  "$case_no_subvector/docs/threat-model.md" > "$case_no_subvector/docs/threat-model.md.tmp"
mv "$case_no_subvector/docs/threat-model.md.tmp" "$case_no_subvector/docs/threat-model.md"
expect_failure \
  "remoção do subvetor obrigatório 'Coerção jurisdicional'" \
  bash "$COVERAGE_SCRIPT" "$case_no_subvector"

# Caso negativo 3: remoção de bloco Falsificador em INV-OS-01
case_no_inv_block="$TMP_DIR/case_no_inv_block"
prepare_fixture "$case_no_inv_block"
awk '
  $0 ~ /^### INV-OS-01:/ { in_inv = 1 }
  in_inv && /^\*\*Falsificador:\*\*/ { next }
  in_inv && /^### INV-OS-02:/ { in_inv = 0 }
  { print }
' "$case_no_inv_block/docs/threat-model.md" > "$case_no_inv_block/docs/threat-model.md.tmp"
mv "$case_no_inv_block/docs/threat-model.md.tmp" "$case_no_inv_block/docs/threat-model.md"
expect_failure \
  "remoção do bloco Falsificador em INV-OS-01" \
  bash "$COVERAGE_SCRIPT" "$case_no_inv_block"

# Caso negativo 4: remoção de arquivo falsificador referenciado
case_missing_falsifier="$TMP_DIR/case_missing_falsifier"
prepare_fixture "$case_missing_falsifier"
rm -f "$case_missing_falsifier/crates/arkhe-ai-verify/tests/inv_os_01.rs"
expect_failure \
  "remoção do arquivo falsificador crates/arkhe-ai-verify/tests/inv_os_01.rs" \
  bash "$FALSIFIER_SCRIPT" "$case_missing_falsifier"

# Caso negativo 5: arquivo falsificador sem atributo de teste (#[test] / #[*::test])
case_no_test_attr="$TMP_DIR/case_no_test_attr"
prepare_fixture "$case_no_test_attr"
printf '// arquivo sem atributo de teste\nfn helper_only() {}\n' \
  > "$case_no_test_attr/crates/arkhe-ai-verify/tests/inv_os_01.rs"
expect_failure \
  "arquivo falsificador sem atributo de teste" \
  bash "$FALSIFIER_SCRIPT" "$case_no_test_attr"

# Caso negativo 6: remoção do documento normativo do kernel
case_missing_kernel_tm="$TMP_DIR/case_missing_kernel_tm"
prepare_fixture "$case_missing_kernel_tm"
rm -f "$case_missing_kernel_tm/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
expect_failure \
  "remoção de docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md" \
  bash "$COVERAGE_SCRIPT" "$case_missing_kernel_tm"

# Caso negativo 7: remoção de marcador epistêmico obrigatório
case_missing_epistemic="$TMP_DIR/case_missing_epistemic"
prepare_fixture "$case_missing_epistemic"
sed 's/IMPLEMENTATION_NOT_AUTHORIZED/REMOVED_MARKER/g' \
  "$case_missing_epistemic/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md" \
  > "$case_missing_epistemic/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md.tmp"
mv "$case_missing_epistemic/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md.tmp" \
  "$case_missing_epistemic/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
expect_failure \
  "remoção do marcador epistêmico IMPLEMENTATION_NOT_AUTHORIZED" \
  bash "$COVERAGE_SCRIPT" "$case_missing_epistemic"

# Caso negativo 8: lacuna na matriz de ameaças (remoção de K-T40)
case_missing_kt40="$TMP_DIR/case_missing_kt40"
prepare_fixture "$case_missing_kt40"
grep -v '^| `K-T40` |' \
  "$case_missing_kt40/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md" \
  > "$case_missing_kt40/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md.tmp"
mv "$case_missing_kt40/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md.tmp" \
  "$case_missing_kt40/docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
expect_failure \
  "remoção da ameaça K-T40 na tabela canônica" \
  bash "$COVERAGE_SCRIPT" "$case_missing_kt40"

# Caso negativo 9: remoção do ponteiro de reconciliação em docs/threat-model.md
case_missing_reconcile="$TMP_DIR/case_missing_reconcile"
prepare_fixture "$case_missing_reconcile"
sed 's/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md/REMOVED_POINTER/g' \
  "$case_missing_reconcile/docs/threat-model.md" \
  > "$case_missing_reconcile/docs/threat-model.md.tmp"
mv "$case_missing_reconcile/docs/threat-model.md.tmp" \
  "$case_missing_reconcile/docs/threat-model.md"
expect_failure \
  "remoção do ponteiro de reconciliação em docs/threat-model.md" \
  bash "$COVERAGE_SCRIPT" "$case_missing_reconcile"

echo "OK: meta-invariantes fail-closed verificados com sucesso (9/9 testes negativos aprovados)."
