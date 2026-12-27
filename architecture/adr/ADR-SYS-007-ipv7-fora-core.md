# ADR-SYS-007: IPv7 Fora do Core

**Status:** Aceito  
**Data:** 2026-12-27  
**Escopo:** Fronteira Camada 0 (Transporte Experimental) vs. Camada 1 (Core do `arkhe-os`)  
**Reversibilidade:** 2-way  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-01 reprodutibilidade determinística, NFR-02 execução *fail-closed*, NFR-03 verificação `< 100ms`)

## Contexto

Experimentos de transporte de rede alternativos (como o protocolo experimental denominado IPv7) apresentam especificações instáveis, baixa interoperabilidade com pilhas TCP/IP padrão e superfície de risco elevada para estabilidade e segurança. Acoplar um protocolo experimental diretamente aos crates da Camada 1 (`crates/arkhe-os-core`, `crates/arkhe-os-verify`, `crates/arkhe-os-wormgraph`) contaminaria a base confiável (TCB) e quebraria a previsibilidade de builds e testes de conformidade.

## Decisão

Manter o protocolo experimental **IPv7 estritamente isolado na Camada 0**, sem qualquer acoplamento direto ao núcleo do `arkhe-os` (Camada 1):

- Nenhum crate da Camada 1 (`arkhe-os-core`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-ai-mcp`) pode importar tipos, sockets ou dependências de transporte IPv7.
- Toda comunicação do núcleo com transportes experimentais deve atravessar interfaces abstratas e verificadas, com comportamento *fail-closed* caso o transporte esteja indisponível ou malformado.
- O núcleo do sistema operacional permanece 100% funcional sobre pilhas padrão (IPv4/IPv6/stdio/HTTP local) sem exigir IPv7.

## Alternativas Rejeitadas

- **Integrar IPv7 diretamente no `arkhe-os-core` como transporte padrão:** rejeitada por introduzir dependência experimental não padronizada no caminho crítico do SO, quebrando reprodutibilidade (`NFR-01`) e interoperabilidade com redes padrão.
- **Remover completamente qualquer suporte experimental via Camada 0:** rejeitada porque impedir pesquisa isolada em camada inferior reduziria a capacidade de experimentação futura sem necessidade, desde que a fronteira permaneça estritamente desacoplada.

## Premissas & Incertezas

- **Premissas verificadas:** o núcleo do `arkhe-os` opera integralmente sobre transportes padrão (`stdio`, HTTP local, TCP/IP) sem qualquer dependência funcional de IPv7.
- **Incertezas declaradas:** não há garantia de que o protocolo experimental IPv7 venha a atingir maturidade, padronização ou adoção externa suficiente para justificar promoção futura.

## Tensões / Paradoxos Aceitos

- **Estabilidade do núcleo (TCB mínima) vs. exploração de transportes experimentais:** priorizamos um núcleo mínimo, previsível e auditável em detrimento de otimizações hipotéticas acopladas a protocolos experimentais, aceitando uma camada extra de abstração caso um transporte experimental venha a ser testado.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** surgimento de especificação estável, auditada e interoperável de transporte na Camada 0 que comprove ganhos mensuráveis de latência ou segurança impossíveis sobre IPv6/QUIC padrão.
- **Gatilho de revisão:** tentativa de adicionar dependência de transporte experimental em `crates/arkhe-os-core/Cargo.toml`, publicação de RFC madura, ou revisão anual em `2027-12-27`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura de Sistemas & Fronteira de Rede (`crates/arkhe-os-core`), com revisão anual.

## Consequências

- **Positivas:** protege a base confiável (TCB) do `arkhe-os` contra instabilidade de protocolos experimentais; garante builds reproduzíveis e operação em ambientes corporativos padrão.
- **Negativas / Riscos:** eventuais experimentos com IPv7 exigem adaptadores explícitos na Camada 0 em vez de acesso direto a estruturas internas do core.

## Validação e Testes Consumidores

- `bash scripts/ci/check-internal-consistency.sh`
- `bash architecture/test.sh`
