# ADR-SYS-002: BLAKE3

**Status:** Aceito  
**Data:** 2026-12-27  
**Escopo:** Camada 0 / Camada 1 — Primitivas Criptográficas (`blake3`, `crates/arkhe-os-verify`, `crates/arkhe-os-wormgraph`)  
**Reversibilidade:** 1-way  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-01 reprodutibilidade determinística, NFR-03 verificação `< 100ms` por módulo)

## Contexto

O `arkhe-os` executa hashing intensivo em caminhos críticos de verificação local, endereçamento por conteúdo de artefatos/modelos, nós de Merkle Mountain Range (MMR) e encadeamento do WormGraph. Para cumprir o orçamento de desempenho `NFR-03` (`< 100ms` por módulo) inclusive em dispositivos de baixo consumo e alvos WASM, a função de hash primária precisa combinar segurança criptográfica moderna, paralelismo SIMD nativo e determinismo absoluto entre plataformas.

## Decisão

Adotar **BLAKE3** (crate `blake3`, domínio de 256 bits) como função de hash criptográfico primária para endereçamento de conteúdo, árvores de Merkle/MMR e verificação local de integridade no `arkhe-os`:

- O uso de `SHA-256` (`sha2`) permanece restrito exclusivamente a fronteiras de interoperabilidade externa que o exigem por especificação (como C2PA, Cosign, TLS/X.509, `MANIFEST.sha256` e HMAC-SHA256 de tokens delegados).
- Toda separação de domínio interna deve utilizar contextos explícitos para evitar colisões entre tipos de artefatos.

## Alternativas Rejeitadas

- **SHA-256 como hash universal interno:** rejeitada por apresentar throughput significativamente inferior ao BLAKE3 em CPUs sem aceleração SHA-NI e por não oferecer construção em árvore paralelizável nativa para arquivos grandes (como tensores GGUF e imagens de sistema).
- **SHA-3 / Keccak-256 como hash primário local:** rejeitada por latência substancialmente maior em software puro, dificultando o cumprimento do orçamento `NFR-03` (`< 100ms`) em verificação de artefatos volumosos.

## Premissas & Incertezas

- **Premissas verificadas:** BLAKE3 deriva da família BLAKE2/ChaCha com 128 bits de segurança contra colisões, paralelismo SIMD (AVX2/AVX-512/NEON) e resultados idênticos em Rust nativo, Python e WASM.
- **Incertezas declaradas:** BLAKE3 ainda não é padronizado pelo NIST/FIPS, o que exige manter `SHA-256` em interfaces sujeitas a certificação FIPS estrita ou padrões externos já congelados.

## Tensões / Paradoxos Aceitos

- **Desempenho SIMD nativo vs. padronização FIPS/ecossistema legado:** priorizamos BLAKE3 no núcleo do SO para cumprir `NFR-03` com folga, aceitando a necessidade de manter `sha2` como ponte explícita em fronteiras regulatórias e de interoperabilidade externa.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** descoberta de ataque prático contra BLAKE3 (redução significativa da margem de segurança abaixo de 128 bits) ou exigência regulatória vinculante que proíba algoritmos não-FIPS mesmo em estruturas internas do SO.
- **Gatilho de revisão:** publicação de vulnerabilidade criptográfica em BLAKE3, divergência nos vetores dourados cross-repo (`golden/**`), ou revisão anual em `2027-12-27`.

## Responsável pela Revisão

- **Equipe responsável:** Criptografia & Verificação (`crates/arkhe-os-verify` / `arkhe-pqc-core`), com revisão anual.

## Consequências

- **Positivas:** alta velocidade de verificação em arquivos grandes e árvores MMR, determinismo cross-platform e alinhamento com o endereçamento OmniNode (`multihash 0x1e`).
- **Negativas / Riscos:** coexistência controlada de BLAKE3 (núcleo) e SHA-256 (interoperabilidade externa) exige documentação clara do algoritmo em cada formato de envelope.

## Validação e Testes Consumidores

- `cargo test --locked -p arkhe-os-verify`
- `cargo test --locked -p arkhe-os-wormgraph`
