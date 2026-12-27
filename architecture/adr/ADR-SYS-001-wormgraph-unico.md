# ADR-SYS-001: Wormgraph Único

**Status:** Aceito  
**Data:** 2026-12-27  
**Escopo:** Camada 1 — Sistema Operacional (`crates/arkhe-os-wormgraph`)  
**Reversibilidade:** 1-way  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-01 reprodutibilidade determinística, NFR-02 execução *fail-closed*, NFR-03 verificação `< 100ms`)

## Contexto

No `arkhe-os`, múltiplos componentes (execução local, verificação, replay e mediação MCP) produzem eventos causais e evidências criptográficas que precisam ser auditados deterministicamente. Manter múltiplos logs independentes ou bancos mutáveis fragmentaria a ordenação causal, dificultaria provas de inclusão/consistência e abriria brechas de adulteração silenciosa de histórico.

## Decisão

Adotar o **WormGraph** (`crates/arkhe-os-wormgraph`) como o **único ledger *append-only*** do `arkhe-os`:

- Toda evidência causal e transição auditável registrada no sistema operacional converge para um grafo acíclico direcionado *append-only* encadeado por hash.
- Nenhuma camada de aplicação ou cognição pode reescrever ou truncar entradas já seladas no WormGraph; erros de integridade falham em modo *fail-closed* (NFR-02).
- Provas de inclusão e consistência são derivadas diretamente do substrato WormGraph compartilhado com `arkhe-chain`.

## Alternativas Rejeitadas

- **Múltiplos logs *append-only* isolados por subsistema (SQLite/arquivos JSONL independentes):** rejeitada por quebrar a ordenação causal global entre eventos de execução, verificação e mediação, exigindo reconciliação *post-hoc* propensa a divergências.
- **Banco relacional mutável (PostgreSQL/SQLite) como fonte primária no núcleo do SO:** rejeitada por exigir privilégios administrativos e gatilhos externos para simular imutabilidade, além de elevar o custo de infraestrutura acima do alvo NFR-04 (`~$20/mês`) em nós locais.

## Premissas & Incertezas

- **Premissas verificadas:** estruturas *append-only* endereçadas por conteúdo permitem verificação determinística offline (`< 100ms` por módulo, NFR-03) e replay reproduzível (`crates/arkhe-replay`).
- **Incertezas declaradas:** o crescimento prolongado de nós locais de alta frequência pode demandar compactação por checkpoints/snapshots verificáveis sem quebrar a continuidade das provas de consistência.

## Tensões / Paradoxos Aceitos

- **Imutabilidade estrita *append-only* vs. retenção e direito ao esquecimento (LGPD):** manter um único ledger imutável dificulta remoção física seletiva; aceitamos essa tensão exigindo que dados pessoais sensíveis nunca sejam gravados em claro no WormGraph (apenas compromissos/hashes criptográficos ou referências criptografadas com descarte de chave).

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** comprovação de que a contenção de escrita em um único WormGraph viola o orçamento de latência local (`NFR-03 < 100ms`) sob carga nominal do SO ou impossibilita conformidade com requisitos de retenção/LGPD mesmo com *crypto-shredding*.
- **Gatilho de revisão:** latência p99 de escrita/verificação local exceder `100ms` em `crates/arkhe-os-wormgraph`, falha em testes de replay (`crates/arkhe-replay`), ou revisão anual em `2027-12-27`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core do `arkhe-os` (`crates/arkhe-os-wormgraph` / `crates/arkhe-os-core`), com revisão anual.

## Consequências

- **Positivas:** fonte única de verdade causal, auditoria determinística offline e paridade estrutural com o substrato WormGraph do `arkhe-chain`.
- **Negativas / Riscos:** exige disciplina rigorosa para não gravar PII em claro no ledger e estratégia planejada de poda via checkpoints ancorados.

## Validação e Testes Consumidores

- `cargo test --locked -p arkhe-os-wormgraph`
- `bash architecture/test.sh`
