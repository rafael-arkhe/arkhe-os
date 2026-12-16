# Arquitetura Arkhe OS

A arquitetura do Arkhe é organizada em camadas com fronteiras explícitas e isoladas:

- **Camada 0**: Fundamentos (`arkhe-l10n`, `arkhe-observability`, `arkhe-mmr`; `arkhe-health` consumido diretamente de `arkhe-chain`)
- **Camada 1**: Sistema Operacional (`arkhe-os-core`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-iso`, `arkhe-image-builder`)
- **Camada 2**: Servidor MCP de IA Fail-Closed (`arkhe-ai-context`, `arkhe-ai-routing`, `arkhe-ai-verify`, `arkhe-ai-mcp`)
- **Camada 3**: Extensões e Ferramentas (`arkhe-test`, `arkhe-code-review`, `arkhe-eval`, `arkhe-mobile`, `arkhe-ffi`, `arkhe-cli-tui`)
- **Replay & Exec**: Execução determinística, replay e E2E (`arkhe-replay`, `arkhe-e2e`, `arkhe-exec`)
- **Protótipos em quarentena (`experimental/`)**: `arkhe-agents`, `arkhe-os-attest`, `arkhe-os-boot` e `arkhe-os-modules` permanecem em disco fora do workspace Cargo padrão e excluídos do CI padrão (consulte [../experimental/README.md](../experimental/README.md)).

Para detalhes completos da especificação técnica da arquitetura, fluxo de dados e limites de memória, consulte [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
