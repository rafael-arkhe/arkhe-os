#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "Verificando consistência interna do repositório..."

# 1. Confirmar se todos os crates listados em Cargo.toml existem no disco
echo "1. Verificando crates declarados no Cargo.toml..."
for crate in $(grep -o 'crates/[^"]*' "$REPO_ROOT/Cargo.toml"); do
    if [ ! -d "$REPO_ROOT/$crate" ]; then
        echo "Erro: Crate '$crate' listado no Cargo.toml mas não existe no disco!"
        exit 1
    fi
done

# 2. Confirmar se todas as pastas em crates/ estão registradas no Cargo.toml
echo "2. Verificando se existem crates órfãos em crates/..."
for crate_dir in "$REPO_ROOT"/crates/*; do
    if [ -d "$crate_dir" ]; then
        rel_crate="${crate_dir#"$REPO_ROOT/"}"
        if ! grep -q "\"$rel_crate\"" "$REPO_ROOT/Cargo.toml"; then
            echo "Erro: Crate '$rel_crate' existe no disco mas não está listado no Cargo.toml!"
            exit 1
        fi
    fi
done

# 3. Confirmar que a versão Rust de rust-toolchain.toml aparece no README.md
echo "3. Verificando alinhamento da versão Rust entre rust-toolchain.toml e README.md..."
RUST_CHANNEL="$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$REPO_ROOT/rust-toolchain.toml" | head -n 1)"
if [ -z "$RUST_CHANNEL" ]; then
    echo "Erro: Não foi possível extrair 'channel' de rust-toolchain.toml!"
    exit 1
fi
if ! grep -Fq "$RUST_CHANNEL" "$REPO_ROOT/README.md"; then
    echo "Erro: Versão Rust '$RUST_CHANNEL' (de rust-toolchain.toml) não encontrada em README.md!"
    exit 1
fi

# 4. Confirmar que todos os links relativos em README.md apontam para arquivos existentes
echo "4. Verificando links relativos em README.md..."
broken_links=0
while IFS= read -r raw_link; do
    [ -z "$raw_link" ] && continue
    case "$raw_link" in
        http://*|https://*|mailto:*|\#*)
            continue
            ;;
    esac
    target="${raw_link%%#*}"
    target="${target%%\?*}"
    [ -z "$target" ] && continue
    if [ ! -e "$REPO_ROOT/$target" ]; then
        echo "Erro: Link relativo quebrado em README.md -> '$raw_link' (caminho '$target' não existe)!"
        broken_links=1
    fi
done < <(
    awk '
        /^[[:space:]]*(`{3,}|~{3,})/ { in_fence = !in_fence; next }
        !in_fence {
            gsub(/`[^`]*`/, "")
            print
        }
    ' "$REPO_ROOT/README.md" \
    | grep -oE '\]\([^)[:space:]]+' \
    | sed 's/^\](\(.*\)$/\1/' || true
)

if [ "$broken_links" -ne 0 ]; then
    exit 1
fi

echo "Consistência interna OK."
