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

    for prod_df in Dockerfile Dockerfile.mcp Dockerfile.all; do
        cat <<'EOF' > "$fixture_dir/$prod_df"
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --bin arkhe-os

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-os /usr/bin/arkhe-os
USER 65532:65532
ENTRYPOINT ["/usr/bin/arkhe-os"]
EOF
    done
}

echo "[1/6] Validando execução positiva no repositório atual..."
bash "$CHECK_SCRIPT"

echo "[2/6] Validando execução positiva em fixture limpa..."
clean_fixture="$TMP_BASE/clean"
create_valid_fixture "$clean_fixture"
ARKHE_CONSISTENCY_REPO_ROOT="$clean_fixture" bash "$CHECK_SCRIPT"

echo "[3/6] Validando falha fail-closed com URL legada em docs/MOBILE_INSTALLATION.md..."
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

echo "[4/6] Validando falha fail-closed com URL legada em README.md..."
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

echo "[5/6] Validando falha fail-closed com Dockerfile.all usando debian-slim e bash/curl..."
debian_all_fixture="$TMP_BASE/debian-all"
create_valid_fixture "$debian_all_fixture"
cat <<'EOF' > "$debian_all_fixture/Dockerfile.all"
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin arkhe-os

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl bash && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/arkhe-os /usr/local/bin/arkhe-os
ENTRYPOINT ["/usr/local/bin/arkhe-os"]
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$debian_all_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com Dockerfile.all em debian:bookworm-slim!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile.all" <<<"$output" || ! grep -Fq "gcr.io/distroless/cc-debian12:nonroot" <<<"$output"; then
    echo "ERRO: falha inesperada para Dockerfile.all não-distroless:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[6/6] Validando falha fail-closed com Dockerfile.all distroless sem USER não-root..."
root_user_fixture="$TMP_BASE/root-user-all"
create_valid_fixture "$root_user_fixture"
cat <<'EOF' > "$root_user_fixture/Dockerfile.all"
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin arkhe-os

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-os /usr/bin/arkhe-os
USER root
ENTRYPOINT ["/usr/bin/arkhe-os"]
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$root_user_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com Dockerfile.all usando USER root!" >&2
    exit 1
fi
if ! grep -Fq "USER não-root" <<<"$output"; then
    echo "ERRO: falha inesperada para Dockerfile.all com USER root:" >&2
    echo "$output" >&2
    exit 1
fi

echo "OK: todos os testes consumidores e negativos de check-internal-consistency.sh passaram."
