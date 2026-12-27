# ADR-SYS-005: Ledger Próprio com MMR

**Status:** Aceito  
**Data:** 2026-12-27  
**Escopo:** Camada 1 — Persistência e Provas de Consistência (`crates/arkhe-os-wormgraph`, dependência canônica `arkhe-mmr`)  
**Reversibilidade:** 1-way  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-01 reprodutibilidade determinística, NFR-02 execução *fail-closed*, NFR-03 verificação `< 100ms`, NFR-04 custo alvo `~$20/mês`)

## Contexto

O `arkhe-os` necessita de um ledger local leve, verificável offline e compatível com ancoragem periódica em cadeias externas (Juno, Arbitrum/AGIEVM, Solana) sem impor um nó blockchain completo ou banco distribuído pesado em cada instalação. A estrutura de dados precisa suportar anexação $O(\log n)$, provas de inclusão compactas e provas de consistência *append-only* verificáveis em sub-milissegundo.

## Decisão

Utilizar um **ledger próprio baseado em Merkle Mountain Range (MMR)** consumindo o crate canônico `arkhe-mmr` (de `rafael-arkhe/arkhe`) integrado ao `crates/arkhe-os-wormgraph`:

- Cada novo evento é anexado ao MMR em tempo amortizado $O(1)$ e produz uma raiz/pico determinístico em BLAKE3 (`ADR-SYS-002`).
- Verificações de inclusão e consistência operam offline em $O(\log n)$ dentro do orçamento `NFR-03` (`< 100ms`), falhando fechado em qualquer divergência de pico ou índice.
- A ancoragem externa em blockchains públicas publica apenas raízes/checkpoints periódicos do MMR, preservando privacidade e mantendo o custo de infraestrutura no alvo `NFR-04` (`~$20/mês`).

## Alternativas Rejeitadas

- **Adoção direta de blockchain externa (Ethereum/Cosmos/Solana) como ledger local de cada evento:** rejeitada por latência de consenso, dependência de conectividade contínua e custo de taxas incompatível com `NFR-03` (`< 100ms`) e `NFR-04` (`~$20/mês`).
- **Árvore de Merkle balanceada tradicional reconstruída a cada lote:** rejeitada por exigir recomputação de nós intermediários ou esperar o fechamento de blocos fixos antes de emitir provas incrementais.
- **Trillian / log transparente gerenciado externo:** rejeitada por adicionar infraestrutura operacional pesada (MySQL/Spanner + serviços gRPC dedicados) incompatível com execução local enxuta do `arkhe-os`.

## Premissas & Incertezas

- **Premissas verificadas:** MMRs permitem inserção puramente *append-only* sem reescrita de nós antigos e produzem provas logarítmicas verificáveis em dispositivos móveis e WASM.
- **Incertezas declaradas:** a interoperabilidade de longo prazo exige manter congelado o perfil canônico de serialização (`MMRProfile v1`) entre Rust, Python, TypeScript/WASM e contratos on-chain.

## Tensões / Paradoxos Aceitos

- **Autonomia e leveza de ledger próprio vs. maturidade de ecossistema de terceiros:** manter um ledger próprio aumenta a responsabilidade interna de auditoria criptográfica e testes de conformidade (vetores dourados), mas elimina dependências operacionais pesadas e garante controle total sobre invariantes *fail-closed*.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** descoberta de inconsistência entre implementações de `arkhe-mmr` (Rust/WASM/Python/Solidity) nos vetores dourados, ou custo de manutenção do ledger próprio superar a adoção de um log transparente embarcado auditado com o mesmo perfil de recursos.
- **Gatilho de revisão:** falha em `unified-golden-vectors.yml`, mudança de versão do `MMRProfile`, ou revisão anual em `2027-12-27`.

## Responsável pela Revisão

- **Equipe responsável:** Core Storage & Proveniência (`crates/arkhe-os-wormgraph` / `arkhe-mmr`), com revisão anual.

## Consequências

- **Positivas:** anexação *append-only* rápida, provas logarítmicas verificáveis offline em `< 100ms`, zero dependência de rede para operação local e baixo custo de ancoragem periódica.
- **Negativas / Riscos:** exige suíte rigorosa de vetores dourados cross-language para evitar drift de serialização ou indexação de nós MMR.

## Validação e Testes Consumidores

- `cargo test --locked -p arkhe-os-wormgraph`
- `.github/workflows/wormgraph.yml` e `.github/workflows/unified-golden-vectors.yml`
