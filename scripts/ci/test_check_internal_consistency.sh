#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHECK_SCRIPT="$REPO_ROOT/scripts/ci/check-internal-consistency.sh"

TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

create_valid_fixture() {
    local fixture_dir="$1"
    mkdir -p "$fixture_dir/crates/demo" "$fixture_dir/docs"

    cat <<'EOF' > "$fixture_dir/Cargo.toml"
[workspace]
members = ["crates/demo"]
EOF

    cat <<'EOF' > "$fixture_dir/rust-toolchain.toml"
[toolchain]
channel = "1.96.0"
EOF

    cat <<'EOF' > "$fixture_dir/README.md"
# Arkhe OS Fixture

Rust 1.96.0 — consulte [docs/MOBILE_INSTALLATION.md](docs/MOBILE_INSTALLATION.md).
EOF

    cat <<'EOF' > "$fixture_dir/docs/MOBILE_INSTALLATION.md"
# Instalação Móvel

```bash
git clone https://github.com/rafael-arkhe/arkhe-os.git
cd arkhe-os
```
EOF
}

echo "[1/4] Validando execução positiva no repositório atual..."
bash "$CHECK_SCRIPT"

echo "[2/4] Validando execução positiva em fixture limpa..."
clean_fixture="$TMP_BASE/clean"
create_valid_fixture "$clean_fixture"
ARKHE_CONSISTENCY_REPO_ROOT="$clean_fixture" bash "$CHECK_SCRIPT"

echo "[3/4] Validando falha fail-closed com URL legada em docs/MOBILE_INSTALLATION.md..."
docs_legacy_fixture="$TMP_BASE/docs-legacy"
create_valid_fixture "$docs_legacy_fixture"
cat <<'EOF' > "$docs_legacy_fixture/docs/MOBILE_INSTALLATION.md"
# Instalação Móvel

```bash
git clone https://github.com/arkhe-os/arkhe.git
cd arkhe
```
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$docs_legacy_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com URL legada em docs/MOBILE_INSTALLATION.md!" >&2
    exit 1
fi
if ! grep -Fq "github.com/arkhe-os/arkhe.git" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou github.com/arkhe-os/arkhe.git):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[4/4] Validando falha fail-closed com URL legada em README.md..."
readme_legacy_fixture="$TMP_BASE/readme-legacy"
create_valid_fixture "$readme_legacy_fixture"
printf '\ngit clone https://github.com/arkhe-os/arkhe.git\n' >> "$readme_legacy_fixture/README.md"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$readme_legacy_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com URL legada em README.md!" >&2
    exit 1
fi
if ! grep -Fq "github.com/arkhe-os/arkhe.git" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou github.com/arkhe-os/arkhe.git):" >&2
    echo "$output" >&2
    exit 1
fi

echo "OK: todos os testes consumidores e negativos de check-internal-consistency.sh passaram."
