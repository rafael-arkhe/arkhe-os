# Protótipos Experimentais (`experimental/`)

> [!WARNING]
> **Protótipos não mantidos e excluídos do CI padrão:**
> Os crates neste diretório são protótipos não mantidos, mantidos em disco apenas para referência arquitetural e eventual retomada futura. Eles estão explicitamente fora do workspace Cargo padrão (`exclude = ["experimental"]` em `Cargo.toml`) e **não** são compilados, verificados com `clippy`, testados nem publicados pelos fluxos padrão de CI ou release.

## Crates em quarentena

| Crate | Descrição resumida | Status |
|---|---|---|
| `arkhe-agents` | Protótipo inicial de orquestração de enxame de agentes e composição de invariantes. | Protótipo não mantido, fora do workspace padrão |
| `arkhe-os-attest` | Protótipo de atestação com stubs de verificadores TPM/TEE e cliente push. | Protótipo não mantido, fora do workspace padrão |
| `arkhe-os-boot` | Protótipo de verificação e planejamento de boot seguro. | Protótipo não mantido, fora do workspace padrão |
| `arkhe-os-modules` | Protótipo de manifesto, grafo de dependências e módulos SquashFS do SO. | Protótipo não mantido, fora do workspace padrão |

## Política de manutenção e deriva de API

- Por estarem excluídos do workspace raiz e do CI padrão, estes crates podem sofrer deriva em relação às APIs de `crates/arkhe-os-core` ou `crates/arkhe-eval` ao longo do tempo.
- Cada manifesto `Cargo.toml` neste diretório declara explicitamente sua licença e dependências diretas, utilizando caminhos relativos `../../crates/` para referências locais.
- Para inspecionar ou compilar manualmente um protótipo específico, execute o Cargo apontando diretamente para o manifesto desejado (por exemplo, `cargo check --manifest-path experimental/arkhe-os-attest/Cargo.toml`).
- Para reintegrar um crate ao workspace ativo, mova-o de volta para `crates/`, restaure o registro em `[workspace].members` no `Cargo.toml` raiz e valide todas as verificações de CI.
