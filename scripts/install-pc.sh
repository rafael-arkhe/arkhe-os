#!/usr/bin/env bash
set -euo pipefail

echo "=========================================="
echo " Arkhe OS — Instalador de Sistema PC"
echo "=========================================="

PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="$PREFIX/bin"
CONFIG_DIR="${ETC_DIR:-/etc/arkhe}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
INSTALL_SYSTEMD="${INSTALL_SYSTEMD:-0}"

BINS=(arkhe arkhe-tui arkhe-mcp arkhe-os arkhe-verify arkhe-wormgraph)

echo "[1/4] Compilando binários release travados (--locked)..."
cargo build --release --locked \
    -p arkhe-cli \
    -p arkhe-cli-tui \
    -p arkhe-ai-mcp \
    -p arkhe-os-core \
    -p arkhe-os-verify \
    -p arkhe-os-wormgraph

echo "[2/4] Instalando binários em $BIN_DIR..."
mkdir -p "$BIN_DIR" 2>/dev/null || sudo mkdir -p "$BIN_DIR"
for bin in "${BINS[@]}"; do
    if [ -w "$BIN_DIR" ]; then
        install -Dm755 "target/release/$bin" "$BIN_DIR/$bin"
    else
        sudo install -Dm755 "target/release/$bin" "$BIN_DIR/$bin"
    fi
done

if [ "$INSTALL_SYSTEMD" = "1" ]; then
    echo "[2b/4] Instalando unidades systemd em $SYSTEMD_DIR..."
    for unit in packaging/arkhe-os/etc/systemd/system/*; do
        if [ -w "$SYSTEMD_DIR" ]; then
            install -Dm644 "$unit" "$SYSTEMD_DIR/$(basename "$unit")"
        else
            sudo install -Dm644 "$unit" "$SYSTEMD_DIR/$(basename "$unit")"
        fi
    done
fi

echo "[3/4] Criando diretório de configuração em $CONFIG_DIR..."
if [ -w "$(dirname "$CONFIG_DIR")" ] || [ -w "$CONFIG_DIR" ]; then
    mkdir -p "$CONFIG_DIR"
    cat << 'EOF' > "$CONFIG_DIR/config.toml"
# Arkhe OS Reference Config
trust_anchor = "arkhe:reference-node-2026"
port_os = 8080
port_mcp = 8081
memory_budget_mb = 512
pqc_enabled = true
EOF
else
    sudo mkdir -p "$CONFIG_DIR"
    sudo bash -c "cat << 'EOF' > $CONFIG_DIR/config.toml
# Arkhe OS Reference Config
trust_anchor = \"arkhe:reference-node-2026\"
port_os = 8080
port_mcp = 8081
memory_budget_mb = 512
pqc_enabled = true
EOF"
fi

echo "[4/4] Instalação concluída!"
echo "Binários instalados: ${BINS[*]}"
