# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/arkhe-os`).

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico publicado em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `controlo`, `utilizador`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) são mantidos no original conforme o glossário canônico.
- A dívida histórica conhecida é registrada em `.github/ptbr-baseline.json`. Ao corrigir um arquivo listado, remova a linha correspondente do baseline.

## Verificação Local de Governança `pt-BR`

Workflows de CI: job `ptbr-guard` em `.github/workflows/ptbr-governance.yml` (fixado em `ptbr-guard-v1.3.0`) e job `ptbr-localization` em `.github/workflows/ci.yml`.

## Guardrails de `pre-commit` e Auditoria Centralizada

Este repositório consome o hub centralizado de guardrails em `rafael-arkhe/arkhe` por meio do workflow `.github/workflows/guardrail-audit.yml` (job `guardrail-audit`), que valida `Cargo.toml`, `.pre-commit-config.yaml`, a fixação por commit SHA de 40 caracteres, as referências de jobs em `AGENTS.md` e a paridade entre CI e guardrails locais.

Execute o portão unificado de preflight localmente em um único comando antes de enviar um branch:

```bash
python3 tools/scripts/guardrail_preflight.py
# Ou via hook local do pre-commit:
pre-commit run guardrail-preflight --all-files
```

### Pipeline Local de 7 Estágios (`justfile`)

O `justfile` na raiz implementa a paridade local de CI nos estágios `1–6` (`validate`, `compile`, `test`, `package`, `verify`, `install`) e o alvo agregado `pipeline-local` (com execução fail-closed; o estágio `7` — `deploy` — permanece estritamente remoto e condicionado aos portões de `verify`). A presença e o contrato fail-closed desses alvos são verificados automaticamente por `python3 tools/scripts/guardrail_preflight.py`.

```bash
just validate        # Estágio 1: guardrail_preflight.py, guardas de workspace/compose, Ruff, cargo metadata, rustfmt e Clippy --locked
just compile         # Estágio 2: cargo check --all-targets --locked e cargo build --workspace --locked
just test            # Estágio 3: cargo test --workspace --all-features --locked
just package         # Estágio 4: cargo build --workspace --release --locked e scripts/generate-release-manifest.sh
just verify          # Estágio 5: architecture/test.sh, verify-meta-invariants.sh, escape-hatch, threat-model e consistência interna
just install         # Estágio 6: cargo fetch --locked, cargo metadata --locked e guardrail_preflight.py
just pipeline-local  # Executa os estágios 1–6 em sequência fail-closed
```

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

### Validação Local de Workflows (`workflow-lint`)

Workflow de CI: job `workflow-lint` em `.github/workflows/workflow-lint.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml`).

Sempre que remover ou mover crates do workspace Cargo — ou alterar gatilhos `paths` em `.github/workflows/*.yml` — execute localmente `validate_workflows.py` junto com toda a suíte de guardrails de workflows (com um clone local de `rafael-arkhe/arkhe` em `../arkhe`):

```bash
python3 ../arkhe/tools/scripts/validate_workflows.py --repo-root . --baseline .github/workflow-lint-baseline.json
python3 ../arkhe/tools/scripts/check_workflow_hygiene.py --workflows-dir .github/workflows
python3 ../arkhe/tools/scripts/ci_supply_chain_guard.py --repo-root .
python3 ../arkhe/tools/scripts/workflow_permissions_guard.py --repo-root .
python3 ../arkhe/tools/scripts/audit_guardrails.py --repo-root .
```

## Verificações Locais de Rust, Python e TypeScript/Node

### Validação Unificada de Workspaces Cargo (`workspace-metadata-gate`)

Workflow de CI: job `workspace-metadata-gate` em `.github/workflows/ci.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-cargo-workspace-validation.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório antes de abrir um pull request:

```bash
python3 ../arkhe/tools/scripts/validate_cargo_workspaces.py --repo-root .
```

### Rust (`fmt`, `clippy`, `test`, `check-targets`)

Workflow de CI: jobs `workspace-metadata-gate`, `fmt`, `clippy`, `test` e `check-targets` em `.github/workflows/ci.yml` (executados com `RUSTFLAGS="-D warnings"`).

```bash
cargo metadata --no-deps --format-version 1
RUSTFLAGS="-D warnings" cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace --all-features
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets
```

### Python e TypeScript/Node (`invariants`, `ptbr-localization`, `python-ruff`, `architecture-registry-guard`, `docs-i18n-parity`)

Workflows de CI: jobs `invariants` e `ptbr-localization` em `.github/workflows/ci.yml`, job `python-ruff` em `.github/workflows/python-lint.yml` (toda a árvore, com configuração canônica em `ruff.toml`, mirando Python 3.10), além de `.github/workflows/architecture-registry-guard.yml` e `.github/workflows/docs-i18n-parity.yml`. Os hooks `ruff-check` e `ruff-format` em `.pre-commit-config.yaml` validam todos os arquivos `.py` em stage.

```bash
pip install ruff==0.17.6
ruff check .
ruff format --check .
pre-commit validate-config
pre-commit run ruff-check --files <caminho.py>
python3 tools/scripts/guardrail_preflight.py
bash scripts/verify-escape-hatch.sh
bash scripts/verify-meta-invariants.sh
bash architecture/test.sh
bash scripts/verify-threat-model-coverage.sh
bash scripts/ci/check-internal-consistency.sh
python3 scripts/ci/check_telemetry_deps.py
python3 scripts/ci/check_pt_br_locale.py
python3 scripts/check_docs_i18n_parity.py --mode strict
python3 scripts/check_cargo_workspace_ci_coverage.py --repo-root .
python3 scripts/check_single_workspace.py --repo-root .
python3 scripts/ci/check_compose_yaml.py
uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 python -m pytest tests/test_arkhe_qgen_*contract*.py -v
node ../arkhe-chain/packages/i18n-kit/bin/arkhe-i18n.mjs --check --repo-root .
node scripts/ci/check_ptbr_localization.mjs
node scripts/ci/check_i18n_catalogs.mjs
node scripts/check-pt-br-localization.mjs
```

## Verificação em Camadas (`packaging`)

Workflow de CI: `.github/workflows/packaging.yml`.

### Portão Rápido de Pull Request (`packaging-lint`, permissões somente leitura)

Em pull requests que alteram `packaging/**`, o CI executa apenas `packaging-lint` (sem publicação Docker nem assinatura Cosign). Para validar localmente o empacotamento Debian e as unidades `systemd`:

```bash
pkg_name=$(dpkg-parsechangelog -l packaging/debian/changelog -S Source)
pkg_ver=$(dpkg-parsechangelog -l packaging/debian/changelog -S Version)
upstream_ver="${pkg_ver%-*}"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/${pkg_name}-${upstream_ver}/debian/source"
cp README.md Cargo.toml "$tmpdir/${pkg_name}-${upstream_ver}/"
tar -cJf "$tmpdir/${pkg_name}_${upstream_ver}.orig.tar.xz" -C "$tmpdir" "${pkg_name}-${upstream_ver}"
cp -r packaging/debian/. "$tmpdir/${pkg_name}-${upstream_ver}/debian/"
printf '3.0 (quilt)\n' > "$tmpdir/${pkg_name}-${upstream_ver}/debian/source/format"
chmod +x "$tmpdir/${pkg_name}-${upstream_ver}/debian/rules"
(cd "$tmpdir" && dpkg-source -b "${pkg_name}-${upstream_ver}")
lintian --fail-on error "$tmpdir/${pkg_name}"_*.dsc

for unit in packaging/arkhe-os/etc/systemd/system/*.service; do
  systemd-analyze verify "$unit"
done
```

### Publicação Completa (`main` e `workflow_dispatch`)

Em `push` para `main` e `workflow_dispatch`, o job `docker` constrói, publica e assina as imagens com Cosign além da validação `packaging-lint`.

## Detecção Dinâmica de Crates Cargo Afetados (`cargo-affected-changes`)

O workflow `.github/workflows/wormgraph.yml` (jobs `changes` e `wormgraph-gate`) utiliza a ação composta compartilhada `rafael-arkhe/arkhe/.github/actions/cargo-affected-changes` fixada por SHA de commit de 40 caracteres para resolver automaticamente dependências locais transitivas de `crates/arkhe-os-wormgraph/Cargo.toml` juntamente com `golden/**`.

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório antes de enviar alterações:

```bash
python3 ../arkhe/.github/actions/cargo-affected-changes/cargo_affected_changes.py \
  --manifest crates/arkhe-os-wormgraph/Cargo.toml \
  --extra-path 'golden/**' \
  --extra-path '.github/workflows/wormgraph.yml' \
  --base-ref origin/main \
  --head-ref HEAD
```
