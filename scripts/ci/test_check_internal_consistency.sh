#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHECK_SCRIPT="$REPO_ROOT/scripts/ci/check-internal-consistency.sh"

TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

create_valid_fixture() {
    local fixture_dir="$1"
    mkdir -p "$fixture_dir/crates/demo" "$fixture_dir/docs" "$fixture_dir/.github/workflows"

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

    cat <<'EOF' > "$fixture_dir/.github/workflows/packaging.yml"
name: Packaging
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  docker:
    steps:
      - name: "Varredura Trivy da imagem (fail-closed)"
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          scan-type: image
          severity: HIGH,CRITICAL
          exit-code: '1'
          ignore-unfixed: true
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@cdd19cf57bc7c770dda81ea7a15a5549f8133837 # reusable-trivy-scan
EOF

    cat <<'EOF' > "$fixture_dir/.github/workflows/security.yml"
name: Security
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  trivy-fs:
    steps:
      - name: "Varredura Trivy filesystem (fail-closed)"
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          scan-type: fs
          scanners: vuln,misconfig,secret
          severity: HIGH,CRITICAL
          exit-code: '1'
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@cdd19cf57bc7c770dda81ea7a15a5549f8133837 # reusable-trivy-scan
EOF
}

echo "[1/14] Validando execução positiva no repositório atual..."
bash "$CHECK_SCRIPT"

echo "[2/14] Validando execução positiva em fixture limpa..."
clean_fixture="$TMP_BASE/clean"
create_valid_fixture "$clean_fixture"
ARKHE_CONSISTENCY_REPO_ROOT="$clean_fixture" bash "$CHECK_SCRIPT"

echo "[3/14] Validando falha fail-closed com URL legada em docs/MOBILE_INSTALLATION.md..."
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

echo "[4/14] Validando falha fail-closed com URL legada em README.md..."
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

echo "[5/14] Validando falha fail-closed sem aquasecurity/trivy-action@<SHA40> em packaging.yml..."
pkg_no_trivy_fixture="$TMP_BASE/pkg-no-trivy"
create_valid_fixture "$pkg_no_trivy_fixture"
cat <<'EOF' > "$pkg_no_trivy_fixture/.github/workflows/packaging.yml"
name: Packaging
jobs:
  docker:
    steps:
      - uses: aquasecurity/trivy-action@v0.36.0
        with:
          exit-code: '1'
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@cdd19cf57bc7c770dda81ea7a15a5549f8133837 # reusable-trivy-scan
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$pkg_no_trivy_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem aquasecurity/trivy-action@<SHA40> em packaging.yml!" >&2
    exit 1
fi
if ! grep -Fq "aquasecurity/trivy-action@<SHA40>" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou aquasecurity/trivy-action@<SHA40>):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[6/14] Validando falha fail-closed sem exit-code: '1' em packaging.yml..."
pkg_no_exit_fixture="$TMP_BASE/pkg-no-exit"
create_valid_fixture "$pkg_no_exit_fixture"
grep -v "exit-code: '1'" "$pkg_no_exit_fixture/.github/workflows/packaging.yml" > "$pkg_no_exit_fixture/.github/workflows/packaging.yml.tmp"
mv "$pkg_no_exit_fixture/.github/workflows/packaging.yml.tmp" "$pkg_no_exit_fixture/.github/workflows/packaging.yml"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$pkg_no_exit_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem exit-code: '1' em packaging.yml!" >&2
    exit 1
fi
if ! grep -Fq "exit-code: '1'" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou exit-code: '1'):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[7/14] Validando falha fail-closed sem aquasecurity/trivy-action@<SHA40> em security.yml..."
sec_no_trivy_fixture="$TMP_BASE/sec-no-trivy"
create_valid_fixture "$sec_no_trivy_fixture"
cat <<'EOF' > "$sec_no_trivy_fixture/.github/workflows/security.yml"
name: Security
jobs:
  audit:
    steps:
      - run: cargo audit
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@cdd19cf57bc7c770dda81ea7a15a5549f8133837 # reusable-trivy-scan
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$sec_no_trivy_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem aquasecurity/trivy-action@<SHA40> em security.yml!" >&2
    exit 1
fi
if ! grep -Fq "aquasecurity/trivy-action@<SHA40>" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou aquasecurity/trivy-action@<SHA40>):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[8/14] Validando falha fail-closed sem exit-code: '1' em security.yml..."
sec_no_exit_fixture="$TMP_BASE/sec-no-exit"
create_valid_fixture "$sec_no_exit_fixture"
grep -v "exit-code: '1'" "$sec_no_exit_fixture/.github/workflows/security.yml" > "$sec_no_exit_fixture/.github/workflows/security.yml.tmp"
mv "$sec_no_exit_fixture/.github/workflows/security.yml.tmp" "$sec_no_exit_fixture/.github/workflows/security.yml"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$sec_no_exit_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem exit-code: '1' em security.yml!" >&2
    exit 1
fi
if ! grep -Fq "exit-code: '1'" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou exit-code: '1'):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[9/14] Validando falha fail-closed com reusable-trivy-scan.yml não pinado em SHA-40..."
trivy_unpinned_fixture="$TMP_BASE/trivy-unpinned"
create_valid_fixture "$trivy_unpinned_fixture"
cat <<'EOF' > "$trivy_unpinned_fixture/.github/workflows/security.yml"
name: Security
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  trivy-fs:
    steps:
      - name: "Varredura Trivy filesystem (fail-closed)"
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          scan-type: fs
          scanners: vuln,misconfig,secret
          severity: HIGH,CRITICAL
          exit-code: '1'
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@main
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$trivy_unpinned_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com reusable-trivy-scan.yml@main!" >&2
    exit 1
fi
if ! grep -Fq "reusable-trivy-scan.yml" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou reusable-trivy-scan.yml):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[10/14] Validando falha fail-closed quando reusable-trivy-scan.yml é removido de security.yml..."
trivy_missing_fixture="$TMP_BASE/trivy-missing"
create_valid_fixture "$trivy_missing_fixture"
cat <<'EOF' > "$trivy_missing_fixture/.github/workflows/security.yml"
name: Security
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  trivy-fs:
    steps:
      - name: "Varredura Trivy filesystem (fail-closed)"
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          scan-type: fs
          scanners: vuln,misconfig,secret
          severity: HIGH,CRITICAL
          exit-code: '1'
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$trivy_missing_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando reusable-trivy-scan.yml está ausente!" >&2
    exit 1
fi
if ! grep -Fq "reusable-trivy-scan.yml" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou reusable-trivy-scan.yml):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[11/14] Validando falha fail-closed com Dockerfile multi-stage sem USER no estágio final..."
dockerfile_no_user_fixture="$TMP_BASE/dockerfile-no-user"
create_valid_fixture "$dockerfile_no_user_fixture"
cat <<'EOF' > "$dockerfile_no_user_fixture/Dockerfile.all"
FROM rust:1.100.1-slim-bookworm AS builder
USER 65532:65532
FROM debian:bookworm-slim
ENTRYPOINT ["/usr/local/bin/arkhe-os"]
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_no_user_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com Dockerfile.all sem USER no estágio final!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile.all" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou Dockerfile.all):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[12/14] Validando falha fail-closed com Dockerfile declarando USER root..."
dockerfile_root_fixture="$TMP_BASE/dockerfile-root"
create_valid_fixture "$dockerfile_root_fixture"
cat <<'EOF' > "$dockerfile_root_fixture/Dockerfile.root"
FROM debian:bookworm-slim
USER root
ENTRYPOINT ["/usr/local/bin/arkhe-os"]
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_root_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com Dockerfile declarando USER root!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile.root" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou Dockerfile.root):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[13/14] Validando falha fail-closed com Dockerfile.all usando debian-slim e bash/curl..."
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
USER 65532:65532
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

echo "[14/14] Validando falha fail-closed com Dockerfile.all distroless sem USER não-root..."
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
