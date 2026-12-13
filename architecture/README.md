# Arquitetura Arkhe OS

A arquitetura do Arkhe é organizada em 5 camadas com fronteiras explícitas e isoladas:

- **Camada 0**: Fundamentos (sem dependências Arkhe: `arkhe-crypto-sharing`, `arkhe-logos-blend`, `arkhe-ipv7`)
- **Camada 1**: Sistema Operacional (`arkhe-os-core`, `arkhe-os-config`, `arkhe-os-modules`, `arkhe-os-build`, `arkhe-os-boot`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-iso`, `arkhe-image-builder`, `arkhe-flock`, `arkhe-consensus-tpm`)
- **Camada 2**: Servidor MCP de IA Fail-Closed (`arkhe-ai-context`, `arkhe-ai-routing`, `arkhe-ai-verify`, `arkhe-ai-mcp`)
- **Camada 3**: Extensões e Ferramentas (`arkhe-code-review`, `arkhe-web4`, `arkhe-domains`, `arkhe-os-governance`, `arkhe-pea`, `arkhe-mobile`, `arkhe-ffi`, `arkhe-cli-tui`)

> Os 12 crates desacoplados mantidos em `workspace.members` fora de `default-members` não são compilados em pull requests por padrão (podendo sofrer *bit-rot* se mantidos indefinidamente) e podem ser validados sob demanda via `cargo test -p <crate>`.

Para detalhes completos da especificação técnica da arquitetura, fluxo de dados e limites de memória, consulte [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
