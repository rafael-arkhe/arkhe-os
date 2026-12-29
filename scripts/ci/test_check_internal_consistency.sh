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
        local bin_name="arkhe-os"
        if [ "$prod_df" = "Dockerfile.mcp" ]; then
            bin_name="arkhe-mcp"
        fi
        cat <<EOF > "$fixture_dir/$prod_df"
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --bin ${bin_name}

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/${bin_name} /usr/bin/${bin_name}
USER 65532:65532
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/bin/${bin_name}", "--probe-readyz"]
ENTRYPOINT ["/usr/bin/${bin_name}"]
EOF
    done

    cat <<'EOF' > "$fixture_dir/.github/workflows/reusable-container-publish.yml"
name: Reusable Container Publish
on:
  workflow_call:
permissions:
  contents: read
jobs:
  publish:
    permissions:
      contents: read
      packages: write
      id-token: write
    steps:
      - name: "Build local da imagem para varredura Trivy"
        uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          load: true
          push: false
      - name: "Varredura Trivy da imagem (fail-closed)"
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          scan-type: image
          severity: HIGH,CRITICAL
          exit-code: '1'
          ignore-unfixed: true
      - name: "Smoke test de HEALTHCHECK do container (fail-closed)"
        run: |
          STATUS="$(docker inspect --format='{{.State.Health.Status}}' container)"
          test "$STATUS" = "healthy"
      - name: "Build e publicação da imagem no GHCR"
        uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
EOF

    cat <<'EOF' > "$fixture_dir/.github/workflows/packaging.yml"
name: Packaging
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  docker:
    permissions:
      contents: read
      packages: write
      id-token: write
    uses: ./.github/workflows/reusable-container-publish.yml
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@cdd19cf57bc7c770dda81ea7a15a5549f8133837 # reusable-trivy-scan
EOF

    cat <<'EOF' > "$fixture_dir/.github/workflows/release.yml"
name: Release
on:
  push:
    tags:
      - "v[0-9]+.[0-9]+.[0-9]+"
permissions:
  contents: read
jobs:
  publish-container:
    permissions:
      contents: read
      packages: write
      id-token: write
    uses: ./.github/workflows/reusable-container-publish.yml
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

echo "[1/28] Validando execução positiva no repositório atual..."
bash "$CHECK_SCRIPT"

echo "[2/28] Validando execução positiva em fixture limpa..."
clean_fixture="$TMP_BASE/clean"
create_valid_fixture "$clean_fixture"
ARKHE_CONSISTENCY_REPO_ROOT="$clean_fixture" bash "$CHECK_SCRIPT"

echo "[3/28] Validando falha fail-closed com URL legada em docs/MOBILE_INSTALLATION.md..."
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

echo "[4/28] Validando falha fail-closed com URL legada em README.md..."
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

echo "[5/28] Validando falha fail-closed sem aquasecurity/trivy-action@<SHA40> em reusable-container-publish.yml..."
reusable_no_trivy_fixture="$TMP_BASE/reusable-no-trivy"
create_valid_fixture "$reusable_no_trivy_fixture"
cat <<'EOF' > "$reusable_no_trivy_fixture/.github/workflows/reusable-container-publish.yml"
name: Reusable Container Publish
jobs:
  publish:
    steps:
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          load: true
          push: false
      - uses: aquasecurity/trivy-action@v0.36.0
        with:
          severity: HIGH,CRITICAL
          exit-code: '1'
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$reusable_no_trivy_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem aquasecurity/trivy-action@<SHA40> em reusable-container-publish.yml!" >&2
    exit 1
fi
if ! grep -Fq "aquasecurity/trivy-action@<SHA40>" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou aquasecurity/trivy-action@<SHA40>):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[6/28] Validando falha fail-closed sem exit-code: '1' em reusable-container-publish.yml..."
reusable_no_exit_fixture="$TMP_BASE/reusable-no-exit"
create_valid_fixture "$reusable_no_exit_fixture"
grep -v "exit-code: '1'" "$reusable_no_exit_fixture/.github/workflows/reusable-container-publish.yml" > "$reusable_no_exit_fixture/.github/workflows/reusable-container-publish.yml.tmp"
mv "$reusable_no_exit_fixture/.github/workflows/reusable-container-publish.yml.tmp" "$reusable_no_exit_fixture/.github/workflows/reusable-container-publish.yml"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$reusable_no_exit_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem exit-code: '1' em reusable-container-publish.yml!" >&2
    exit 1
fi
if ! grep -Fq "exit-code: '1'" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou exit-code: '1'):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[7/28] Validando falha fail-closed com Trivy após push: true em reusable-container-publish.yml..."
reusable_post_push_fixture="$TMP_BASE/reusable-post-push"
create_valid_fixture "$reusable_post_push_fixture"
cat <<'EOF' > "$reusable_post_push_fixture/.github/workflows/reusable-container-publish.yml"
name: Reusable Container Publish
jobs:
  publish:
    steps:
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          load: true
          push: true
      - uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          severity: HIGH,CRITICAL
          exit-code: '1'
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$reusable_post_push_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando Trivy ocorre após push: true!" >&2
    exit 1
fi
if ! grep -Fq "pré-push" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou pré-push):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[8/28] Validando falha fail-closed quando packaging.yml não referencia reusable-container-publish.yml..."
pkg_no_reusable_fixture="$TMP_BASE/pkg-no-reusable"
create_valid_fixture "$pkg_no_reusable_fixture"
cat <<'EOF' > "$pkg_no_reusable_fixture/.github/workflows/packaging.yml"
name: Packaging
jobs:
  docker:
    steps:
      - run: echo "sem reusable"
  trivy-scan:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@cdd19cf57bc7c770dda81ea7a15a5549f8133837 # reusable-trivy-scan
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$pkg_no_reusable_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem reusable-container-publish.yml em packaging.yml!" >&2
    exit 1
fi
if ! grep -Fq "reusable-container-publish.yml" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou reusable-container-publish.yml):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[9/28] Validando falha fail-closed quando release.yml não referencia reusable-container-publish.yml..."
rel_no_reusable_fixture="$TMP_BASE/rel-no-reusable"
create_valid_fixture "$rel_no_reusable_fixture"
cat <<'EOF' > "$rel_no_reusable_fixture/.github/workflows/release.yml"
name: Release
jobs:
  publish-container:
    steps:
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$rel_no_reusable_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem reusable-container-publish.yml em release.yml!" >&2
    exit 1
fi
if ! grep -Fq "reusable-container-publish.yml" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou reusable-container-publish.yml):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[10/28] Validando falha fail-closed quando release.yml faz bypass com push: true direto..."
rel_bypass_fixture="$TMP_BASE/rel-bypass"
create_valid_fixture "$rel_bypass_fixture"
cat <<'EOF' > "$rel_bypass_fixture/.github/workflows/release.yml"
name: Release
jobs:
  publish-container:
    uses: ./.github/workflows/reusable-container-publish.yml
  bypass-push:
    steps:
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$rel_bypass_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando release.yml executa push: true diretamente!" >&2
    exit 1
fi
if ! grep -Fq "push: true" <<<"$output"; then
    echo "ERRO: falha inesperada (não mencionou push: true):" >&2
    echo "$output" >&2
    exit 1
fi

echo "[11/28] Validando falha fail-closed sem aquasecurity/trivy-action@<SHA40> em security.yml..."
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

echo "[12/28] Validando falha fail-closed sem exit-code: '1' em security.yml..."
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

echo "[13/28] Validando falha fail-closed com reusable-trivy-scan.yml não pinado em SHA-40..."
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

echo "[14/28] Validando falha fail-closed quando reusable-trivy-scan.yml é removido de security.yml..."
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

echo "[15/28] Validando falha fail-closed com Dockerfile multi-stage sem USER no estágio final..."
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

echo "[16/28] Validando falha fail-closed com Dockerfile declarando USER root..."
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

echo "[17/28] Validando falha fail-closed com Dockerfile.all usando debian-slim e bash/curl..."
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

echo "[18/28] Validando falha fail-closed com Dockerfile.all distroless sem USER não-root..."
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

echo "[19/28] Validando falha fail-closed ao remover HEALTHCHECK de Dockerfile..."
dockerfile_no_hc_fixture="$TMP_BASE/dockerfile-no-hc"
create_valid_fixture "$dockerfile_no_hc_fixture"
grep -v '^HEALTHCHECK ' "$dockerfile_no_hc_fixture/Dockerfile" > "$dockerfile_no_hc_fixture/Dockerfile.tmp"
mv "$dockerfile_no_hc_fixture/Dockerfile.tmp" "$dockerfile_no_hc_fixture/Dockerfile"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_no_hc_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando HEALTHCHECK é removido de Dockerfile!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile" <<<"$output" || ! grep -Fq "HEALTHCHECK" <<<"$output" || ! grep -Fq -- "--probe-readyz" <<<"$output"; then
    echo "ERRO: falha inesperada ao remover HEALTHCHECK de Dockerfile:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[20/28] Validando falha fail-closed ao remover HEALTHCHECK de Dockerfile.mcp..."
dockerfile_mcp_no_hc_fixture="$TMP_BASE/dockerfile-mcp-no-hc"
create_valid_fixture "$dockerfile_mcp_no_hc_fixture"
grep -v '^HEALTHCHECK ' "$dockerfile_mcp_no_hc_fixture/Dockerfile.mcp" > "$dockerfile_mcp_no_hc_fixture/Dockerfile.mcp.tmp"
mv "$dockerfile_mcp_no_hc_fixture/Dockerfile.mcp.tmp" "$dockerfile_mcp_no_hc_fixture/Dockerfile.mcp"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_mcp_no_hc_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando HEALTHCHECK é removido de Dockerfile.mcp!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile.mcp" <<<"$output" || ! grep -Fq "HEALTHCHECK" <<<"$output" || ! grep -Fq -- "--probe-readyz" <<<"$output"; then
    echo "ERRO: falha inesperada ao remover HEALTHCHECK de Dockerfile.mcp:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[21/28] Validando falha fail-closed com HEALTHCHECK em forma shell (incompatível com distroless) em Dockerfile..."
dockerfile_shell_hc_fixture="$TMP_BASE/dockerfile-shell-hc"
create_valid_fixture "$dockerfile_shell_hc_fixture"
cat <<'EOF' > "$dockerfile_shell_hc_fixture/Dockerfile"
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --bin arkhe-os

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-os /usr/bin/arkhe-os
USER 65532:65532
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD /usr/bin/arkhe-os --probe-readyz
ENTRYPOINT ["/usr/bin/arkhe-os"]
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_shell_hc_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com HEALTHCHECK em forma shell em Dockerfile!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile" <<<"$output" || ! grep -Fq "exec JSON" <<<"$output"; then
    echo "ERRO: falha inesperada para HEALTHCHECK em forma shell em Dockerfile:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[22/28] Validando falha fail-closed com Dockerfile.mcp usando HEALTHCHECK em forma shell..."
mcp_shell_hc_fixture="$TMP_BASE/mcp-shell-hc"
create_valid_fixture "$mcp_shell_hc_fixture"
cat <<'EOF' > "$mcp_shell_hc_fixture/Dockerfile.mcp"
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --bin arkhe-mcp

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-mcp /usr/bin/arkhe-mcp
USER 65532:65532
HEALTHCHECK CMD /usr/bin/arkhe-mcp --probe-readyz
ENTRYPOINT ["/usr/bin/arkhe-mcp"]
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$mcp_shell_hc_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar com Dockerfile.mcp usando HEALTHCHECK em forma shell!" >&2
    exit 1
fi
if ! grep -Fq "forma exec" <<<"$output"; then
    echo "ERRO: falha inesperada para Dockerfile.mcp com HEALTHCHECK em forma shell:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[23/28] Validando falha fail-closed ao remover USER de Dockerfile..."
dockerfile_no_user_prod_fixture="$TMP_BASE/dockerfile-no-user-prod"
create_valid_fixture "$dockerfile_no_user_prod_fixture"
grep -v '^USER ' "$dockerfile_no_user_prod_fixture/Dockerfile" > "$dockerfile_no_user_prod_fixture/Dockerfile.tmp"
mv "$dockerfile_no_user_prod_fixture/Dockerfile.tmp" "$dockerfile_no_user_prod_fixture/Dockerfile"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_no_user_prod_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando USER é removido de Dockerfile!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile" <<<"$output" || ! grep -Fq "USER não-root" <<<"$output"; then
    echo "ERRO: falha inesperada ao remover USER de Dockerfile:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[24/28] Validando falha fail-closed ao remover USER de Dockerfile.mcp..."
dockerfile_mcp_no_user_fixture="$TMP_BASE/dockerfile-mcp-no-user"
create_valid_fixture "$dockerfile_mcp_no_user_fixture"
grep -v '^USER ' "$dockerfile_mcp_no_user_fixture/Dockerfile.mcp" > "$dockerfile_mcp_no_user_fixture/Dockerfile.mcp.tmp"
mv "$dockerfile_mcp_no_user_fixture/Dockerfile.mcp.tmp" "$dockerfile_mcp_no_user_fixture/Dockerfile.mcp"

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$dockerfile_mcp_no_user_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando USER é removido de Dockerfile.mcp!" >&2
    exit 1
fi
if ! grep -Fq "Dockerfile.mcp" <<<"$output" || ! grep -Fq "USER não-root" <<<"$output"; then
    echo "ERRO: falha inesperada ao remover USER de Dockerfile.mcp:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[25/28] Validando falha fail-closed sem smoke test de HEALTHCHECK em reusable-container-publish.yml..."
reusable_no_smoke_fixture="$TMP_BASE/reusable-no-smoke"
create_valid_fixture "$reusable_no_smoke_fixture"
cat <<'EOF' > "$reusable_no_smoke_fixture/.github/workflows/reusable-container-publish.yml"
name: Reusable Container Publish
jobs:
  publish:
    steps:
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          load: true
          push: false
      - uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          severity: HIGH,CRITICAL
          exit-code: '1'
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$reusable_no_smoke_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar sem smoke test de HEALTHCHECK em reusable-container-publish.yml!" >&2
    exit 1
fi
if ! grep -Fq "smoke test de HEALTHCHECK" <<<"$output"; then
    echo "ERRO: falha inesperada para reusable-container-publish.yml sem smoke test:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[26/28] Validando falha fail-closed com smoke test de HEALTHCHECK após push: true..."
reusable_post_smoke_fixture="$TMP_BASE/reusable-post-smoke"
create_valid_fixture "$reusable_post_smoke_fixture"
cat <<'EOF' > "$reusable_post_smoke_fixture/.github/workflows/reusable-container-publish.yml"
name: Reusable Container Publish
jobs:
  publish:
    steps:
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          load: true
          push: false
      - uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
        with:
          severity: HIGH,CRITICAL
          exit-code: '1'
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
      - run: |
          STATUS="$(docker inspect --format='{{.State.Health.Status}}' container)"
          test "$STATUS" = "healthy"
EOF

if output="$(ARKHE_CONSISTENCY_REPO_ROOT="$reusable_post_smoke_fixture" bash "$CHECK_SCRIPT" 2>&1)"; then
    echo "ERRO: check-internal-consistency.sh deveria falhar quando smoke test de HEALTHCHECK ocorre após push: true!" >&2
    exit 1
fi
if ! grep -Fq "smoke test de HEALTHCHECK pré-push" <<<"$output"; then
    echo "ERRO: falha inesperada para reusable-container-publish.yml com smoke test pós-push:" >&2
    echo "$output" >&2
    exit 1
fi

echo "[27/28] Validando que deny.toml permite a licença \"ISC\" em [licenses].allow..."
python3 - "$REPO_ROOT/deny.toml" <<'PY'
import sys
import tomllib
from pathlib import Path

deny_path = Path(sys.argv[1])
if not deny_path.is_file():
    print(f"ERRO: {deny_path} não encontrado!", file=sys.stderr)
    sys.exit(1)

data = tomllib.loads(deny_path.read_text(encoding="utf-8"))
allow = data.get("licenses", {}).get("allow", [])
if not isinstance(allow, list) or "ISC" not in allow:
    print(
        'ERRO: deny.toml deve listar "ISC" em [licenses].allow '
        '(alinhado a arkhe-chain/deny.toml:27).',
        file=sys.stderr,
    )
    sys.exit(1)
PY

echo "[28/28] Validando que .github/workflows/ci.yml não passa enable-sccache nem toolchain para Swatinem/rust-cache..."
python3 - "$REPO_ROOT/.github/workflows/ci.yml" <<'PY'
import re
import sys
from pathlib import Path

ci_path = Path(sys.argv[1])
if not ci_path.is_file():
    print(f"ERRO: {ci_path} não encontrado!", file=sys.stderr)
    sys.exit(1)

lines = ci_path.read_text(encoding="utf-8").splitlines()
uses_re = re.compile(r"^(\s*)(?:(-\s*))?uses:\s*Swatinem/rust-cache@")
forbidden_inputs = {"enable-sccache", "toolchain"}
errors = []

i = 0
while i < len(lines):
    m = uses_re.match(lines[i])
    if not m:
        i += 1
        continue

    step_indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
    uses_line = i + 1
    i += 1

    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(raw) - len(raw.lstrip(" "))
        if indent < step_indent or (indent == step_indent and stripped.startswith("- ")):
            break

        if indent == step_indent and re.match(r"^with\s*:", stripped):
            with_indent = indent
            i += 1
            while i < len(lines):
                wraw = lines[i]
                wstripped = wraw.strip()
                if not wstripped or wstripped.startswith("#"):
                    i += 1
                    continue
                windent = len(wraw) - len(wraw.lstrip(" "))
                if windent <= with_indent:
                    break
                key_match = re.match(r"^([A-Za-z0-9_-]+)\s*:", wstripped)
                if key_match and key_match.group(1) in forbidden_inputs:
                    errors.append(
                        f"linha {i + 1} (passo Swatinem/rust-cache na linha {uses_line}): "
                        f"input inválido '{key_match.group(1)}'"
                    )
                i += 1
            continue

        i += 1

if errors:
    print(
        "ERRO: .github/workflows/ci.yml passa inputs inválidos para Swatinem/rust-cache:",
        file=sys.stderr,
    )
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)
PY

echo "OK: todos os testes consumidores e negativos de check-internal-consistency.sh passaram."
