# Arquitetura Arkhe OS

A arquitetura do Arkhe é organizada em camadas com fronteiras explícitas e isoladas:

- **Camada 0**: Fundamentos (`arkhe-l10n`, `arkhe-observability`, `arkhe-mmr`)
- **Camada 1**: Sistema Operacional (`arkhe-os-core`, `arkhe-os-modules`, `arkhe-os-boot`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-iso`, `arkhe-image-builder`)
- **Camada 2**: Servidor MCP de IA Fail-Closed (`arkhe-ai-context`, `arkhe-ai-routing`, `arkhe-ai-verify`, `arkhe-ai-mcp`)
- **Camada 3**: Extensões e Ferramentas (`arkhe-test`, `arkhe-code-review`, `arkhe-agents`, `arkhe-eval`, `arkhe-mobile`, `arkhe-ffi`, `arkhe-cli-tui`)
- **Replay & Exec**: Execução determinística, replay, E2E e atestação (`arkhe-replay`, `arkhe-e2e`, `arkhe-exec`, `arkhe-os-attest`)

Para detalhes completos da especificação técnica da arquitetura, fluxo de dados e limites de memória, consulte [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
