#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${1:-$(cd "$SCRIPT_DIR/.." && pwd)}"
THREAT_MODEL="$REPO_ROOT/docs/threat-model.md"

if [[ ! -f "$THREAT_MODEL" ]]; then
  echo "ERRO: arquivo obrigatório ausente: $THREAT_MODEL" >&2
  exit 1
fi

matches="$(
  grep -Eo 'cargo test -p [a-zA-Z0-9_-]+ --test [a-zA-Z0-9_-]+' "$THREAT_MODEL" \
    | sort -u || true
)"

if [[ -z "$matches" ]]; then
  echo "ERRO: nenhum comando 'cargo test -p <crate> --test <name>' encontrado em $THREAT_MODEL" >&2
  exit 1
fi

errors=0
checked=0

while IFS= read -r cmd; do
  [[ -n "$cmd" ]] || continue
  read -r _ _ _ crate _ test_name <<< "$cmd"
  test_file="$REPO_ROOT/crates/$crate/tests/$test_name.rs"
  checked=$((checked + 1))

  if [[ ! -f "$test_file" || ! -s "$test_file" ]]; then
    echo "ERRO: arquivo falsificador ausente ou vazio para '$cmd': $test_file" >&2
    errors=$((errors + 1))
    continue
  fi

  if ! grep -Eq '^[[:space:]]*#\[([a-zA-Z0-9_]+::)*test([[:space:]]*\(|])' "$test_file"; then
    echo "ERRO: arquivo falsificador sem atributo de teste (#[test] / #[*::test]): $test_file" >&2
    errors=$((errors + 1))
  fi
done <<< "$matches"

if [[ "$errors" -gt 0 ]]; then
  echo "FALHA: verificação de referências de falsificadores falhou com ${errors} erro(s) em ${checked} referência(s)." >&2
  exit 1
fi

echo "OK: ${checked} referência(s) de falsificadores verificada(s) em crates/*/tests/*.rs."
