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
    echo "FAIL_CLOSED: estágio validate pendente de conexão aos comandos canônicos" >&2
    exit 1

# Estágio 2 — compilação travada de todos os alvos do workspace Cargo
compile:
    echo "FAIL_CLOSED: estágio compile pendente de conexão aos comandos canônicos" >&2
    exit 1

# Estágio 3 — testes determinísticos do workspace Cargo (paridade com job test do CI)
test:
    echo "FAIL_CLOSED: estágio test pendente de conexão aos comandos canônicos" >&2
    exit 1

# Estágio 4 — empacotamento travado e geração reproduzível do manifesto de release
package:
    echo "FAIL_CLOSED: estágio package pendente de conexão aos comandos canônicos" >&2
    exit 1

# Estágio 5 — verificação fail-closed de arquitetura, meta-invariantes e consistência interna
verify:
    echo "FAIL_CLOSED: estágio verify pendente de conexão aos comandos canônicos" >&2
    exit 1

# Estágio 6 — instalação e verificação reproduzível de dependências locais (sem mutar /usr/local)
install:
    echo "FAIL_CLOSED: estágio install pendente de conexão aos comandos canônicos" >&2
    exit 1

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

# ═══════════════════════════════════════════
# Arkhe-Test Pipeline
# ═══════════════════════════════════════════

arkhe-test:
    cargo run -p arkhe-test

arkhe-test-suite:
    cargo test -p arkhe-test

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
