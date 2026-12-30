# Arkhe-OS — automação de desenvolvimento (pipeline local de 7 estágios: 1–6 + pipeline-local)
# O estágio 7 (deploy) permanece estritamente remoto e condicionado aos portões de verify.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Variáveis
TOOLCHAIN := "1.87.0"
LIMINE_DIR := "limine"
OVMF_FD := "/usr/share/OVMF/OVMF_CODE.fd"

# Default
default: check

# ═══════════════════════════════════════════
# Pipeline Local de 7 Estágios (1–6 + pipeline-local)
# ═══════════════════════════════════════════

# Estágio 1 — validação estrutural, guardrails locais, Ruff, metadados Cargo, rustfmt e Clippy fail-closed
validate:
    python3 tools/scripts/guardrail_preflight.py
    python3 scripts/check_cargo_workspace_ci_coverage.py --repo-root .
    python3 scripts/check_single_workspace.py --repo-root .
    python3 scripts/ci/check_compose_yaml.py
    ruff check .
    ruff format --check .
    cargo metadata --no-deps --format-version 1 >/dev/null
    RUSTFLAGS="-D warnings" cargo fmt --all -- --check
    RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Estágio 2 — compilação travada de todos os alvos do workspace Cargo
compile:
    RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --locked
    RUSTFLAGS="-D warnings" cargo build --workspace --locked

# Estágio 3 — testes determinísticos do workspace Cargo, laboratórios C11 (ASan/UBSan/TSan), laboratório FPV e suíte Python consumidora do LedgerV0616
test: test-c-labs test-aerial-fpv-labs
    RUSTFLAGS="-D warnings" cargo test --workspace --all-features --locked
    uv run --frozen --no-sync --with pytest==9.2.0 --with cryptography==46.0.7 python -m pytest tests/test_ledger_v0616_consumer.py -v

# Estágio 4 — empacotamento travado, geração reproduzível do manifesto OS-level e verificação SHA-256/smoke tests
package:
    RUSTFLAGS="-D warnings" cargo build --workspace --release --locked
    bash scripts/generate-release-manifest.sh target/release-manifest
    target/release/arkhe-verify release-manifest target/release-manifest/release-manifest.json --base-dir target/release-manifest --json

# Estágio 5 — verificação fail-closed de arquitetura, meta-invariantes, empacotamento OS-level e consistência interna
verify:
    bash architecture/test.sh
    bash scripts/verify-meta-invariants.sh
    bash scripts/verify-escape-hatch.sh
    bash scripts/verify-threat-model-coverage.sh
    bash scripts/ci/check-internal-consistency.sh
    cargo test -p arkhe-os-verify --test cli_and_packaging --locked
    python3 tools/scripts/guardrail_preflight.py

# Estágio 6 — instalação e verificação reproduzível de dependências locais (sem mutar /usr/local)
install:
    cargo fetch --locked
    cargo metadata --format-version 1 --locked >/dev/null
    python3 tools/scripts/guardrail_preflight.py

# Pipeline local completo (estágios 1–6 fail-closed; estágio 7 deploy permanece estritamente remoto)
pipeline-local: validate compile test package verify install
    @echo "=== Pipeline local Arkhe-OS (estágios 1–6) concluído com sucesso! ==="

# ═══════════════════════════════════════════
# Verificação
# ═══════════════════════════════════════════

check: fmt clippy test

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test-doc:
    cargo test --workspace --doc

# Laboratórios C11 de sistemas (verificação de cabeçalhos, ASan/UBSan e TSan)
test-c-labs:
    make -C c-systems-labs check-headers test-asan test-tsan

# Laboratório isolado de validação FPV (8 etapas e 6 travas fail-closed)
test-aerial-fpv-labs:
    ruff check aerial-fpv-labs
    ruff format --check aerial-fpv-labs
    pytest aerial-fpv-labs/tests/test_fpv_pipeline_gates.py aerial-fpv-labs/tests/test_betaflight_elrs_audit.py -v

# Contrato de gate fail-closed (CPU-only, <30s) para a suíte de regressão Stage 2 CUDA WSL2
stage2-cuda-regression:
    pytest tests/test_smoke_cuda.py -v

# Verificação local de drift de pins SHA-40 do Guardrail Hub (executa quando ARKHE_HUB_DIR estiver definido)
check-hub-drift:
    if [ -z "${ARKHE_HUB_DIR:-}" ]; then \
        echo "Aviso: ARKHE_HUB_DIR não definido; pulando verificação local de drift do Guardrail Hub (defina ARKHE_HUB_DIR=/caminho/para/arkhe)." >&2; \
    elif [ ! -f "${ARKHE_HUB_DIR}/tools/scripts/check_guardrail_hub_drift.py" ]; then \
        echo "FAIL_CLOSED: script check_guardrail_hub_drift.py não encontrado em ${ARKHE_HUB_DIR}/tools/scripts/check_guardrail_hub_drift.py." >&2; \
        exit 1; \
    else \
        python3 "${ARKHE_HUB_DIR}/tools/scripts/check_guardrail_hub_drift.py" \
            --repo-root "${ARKHE_HUB_DIR}" \
            --workspace-root "$(dirname "$(pwd -P)")" \
            --source local \
            --repos rafael-arkhe/arkhe-os; \
    fi

# ═══════════════════════════════════════════
# Arkhe-Test Pipeline
# ═══════════════════════════════════════════

arkhe-test:
    cargo run -p arkhe-test

arkhe-test-suite:
    cargo test -p arkhe-test

# ═══════════════════════════════════════════
# USF P7 — Testes e Auditoria no Workspace
# ═══════════════════════════════════════════

# Executa testes da USF P7 em arkhe-usf e nos crates consumidores conectados (CLI, TUI, MCP, Verify, Eval e E2E)
usf-test:
    cargo test -p arkhe-usf --locked
    cargo test -p arkhe-cli-tui --locked
    cargo test -p arkhe-cli --locked
    cargo test -p arkhe-ai-mcp --locked
    cargo test -p arkhe-os-verify --lib --locked
    cargo test -p arkhe-eval --locked
    cargo test -p arkhe-e2e --locked

# Auditoria fail-closed da USF P7 (telemetria viva 25/25, catálogo e checagens FHS/evidência via CLI)
usf-audit:
    cargo run -p arkhe-cli --bin arkhe --locked -- usf status --json
    cargo run -p arkhe-cli --bin arkhe --locked -- usf catalog --json >/dev/null
    cargo run -p arkhe-cli --bin arkhe --locked -- usf check-fhs --path /etc/hostname --op read --zone z1 --json
    cargo run -p arkhe-cli --bin arkhe --locked -- usf check-evidence --id audit-smoke --verdict pass --json

# ═══════════════════════════════════════════
# Arquitectura
# ═══════════════════════════════════════════

arch-test:
    bash architecture/test.sh

arch-verify:
    bash architecture/verify-reference.sh

arch-score:
    bash scripts/score-audit.sh latest

meta-invariants:
    bash scripts/verify-meta-invariants.sh

# ═══════════════════════════════════════════
# Build
# ═══════════════════════════════════════════

build:
    cargo build --workspace --release

build-pc:
    bash scripts/build-pc.sh release native

build-mobile:
    bash scripts/build-mobile.sh

build-iso:
    cargo run -p arkhe-iso -- build

build-image:
    cargo run -p arkhe-image-builder -- build

build-all-images:
    bash scripts/build-all-images.sh

generate-release-manifest:
    bash scripts/generate-release-manifest.sh

verify-release-manifest:
    cargo run -p arkhe-os-verify --bin arkhe-verify --locked -- release-manifest target/release-manifest/release-manifest.json --base-dir target/release-manifest --json

install-pc:
    bash scripts/install-pc.sh

install-mobile:
    bash scripts/install-mobile.sh

# ═══════════════════════════════════════════
# Deployment
# ═══════════════════════════════════════════

compose-up:
    docker compose up -d

compose-down:
    docker compose down

compose-logs:
    docker compose logs -f

# ═══════════════════════════════════════════
# Limpeza
# ═══════════════════════════════════════════

clean:
    cargo clean

clean-all: clean
    rm -rf target/
    rm -rf limine/
    docker compose down -v
