# ADR-SYS-004: Rust

**Status:** Aceito  
**Data:** 2026-12-27  
**Escopo:** Todo o workspace Cargo de `arkhe-os` (`crates/*`)  
**Reversibilidade:** 1-way  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-01 reprodutibilidade determinística, NFR-02 execução *fail-closed*, NFR-03 verificação `< 100ms`, NFR-04 custo alvo `~$20/mês`)

## Contexto

O `arkhe-os` implementa componentes de infraestrutura crítica de sistema operacional, verificação criptográfica, servidor MCP nativo (`arkhe-ai-mcp`), replay determinístico (`arkhe-replay`) e execução isolada (`arkhe-exec`). Vulnerabilidades de segurança de memória (*use-after-free*, *buffer overflow*, *data races*) ou pausas imprevisíveis de *garbage collector* comprometeriam diretamente a confiabilidade, o orçamento de latência (`NFR-03 < 100ms`) e a segurança *fail-closed* do sistema.

## Decisão

Padronizar **Rust** (workspace Cargo único com `Cargo.lock` travado e `RUSTFLAGS="-D warnings"`) como linguagem principal de implementação de todos os crates do `arkhe-os`:

- Segurança de memória e ausência de *data races* garantidas em tempo de compilação pelo *borrow checker*, sem *garbage collector*.
- Uso de `unsafe` proibido por padrão, permitido apenas em fronteiras FFI/SO estritamente auditadas (`crates/arkhe-ffi`) com invariantes documentados.
- Builds reproduzíveis e portáteis (`--locked`, perfil `release` com `lto = true`, `panic = "abort"`).

## Alternativas Rejeitadas

- **C / C++:** rejeitada devido à elevada taxa histórica de vulnerabilidades de memória e concorrência que exigem sanitizers/auditoria manual constante para aproximar garantias que Rust fornece estaticamente.
- **Go:** rejeitada pelas pausas de *garbage collector*, maior pegada de memória em serviços enxutos e ausência de suporte nativo de primeira classe para `no_std`/WASM sem runtime pesado.
- **Python / TypeScript no núcleo do SO:** rejeitada por desempenho insuficiente para primitivas criptográficas/MMR sob `NFR-03 < 100ms` e pela dependência de runtimes interpretados pesados na base confiável (TCB).

## Premissas & Incertezas

- **Premissas verificadas:** Rust permite compilar binários nativos de baixa pegada, bibliotecas FFI e módulos WASM a partir do mesmo código-fonte com `Cargo.lock` determinístico.
- **Incertezas declaradas:** o tempo de compilação limpa de workspaces Cargo grandes e a curva de aprendizado do sistema de tipos/lifetimes podem desacelerar contribuidores externos caso o cache de CI (`sccache`/Cargo) não seja bem mantido.

## Tensões / Paradoxos Aceitos

- **Rigor em tempo de compilação e tempo de build vs. agilidade de prototipagem:** aceitamos tempos de compilação mais longos e maior esforço inicial de modelagem de tipos em troca de eliminar classes inteiras de falhas de memória e concorrência antes de chegar à produção.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** surgimento de componente obrigatório no `arkhe-os` cujo ecossistema de hardware/kernel não possua suporte estável em Rust e exija manutenção predominante em outra linguagem de sistemas.
- **Gatilho de revisão:** tempo médio de build incremental em CI ultrapassar 20 minutos sem mitigação por cache, ou revisão anual em `2027-12-27`.

## Responsável pela Revisão

- **Equipe responsável:** Engenharia de Sistemas & Arquitetura Core (`arkhe-os`), com revisão anual.

## Consequências

- **Positivas:** segurança de memória e concorrência sem GC, latência previsível (`< 100ms`), binários autocontidos de baixo custo operacional (`NFR-04`) e reutilização direta de crates de `arkhe` e `arkhe-chain`.
- **Negativas / Riscos:** exige disciplina de atualização de dependências (`Cargo.lock`), manutenção de cache de compilação no CI e revisão rigorosa de qualquer bloco `unsafe`.

## Validação e Testes Consumidores

- `RUSTFLAGS="-D warnings" cargo fmt --all -- --check`
- `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `RUSTFLAGS="-D warnings" cargo test --workspace --all-features`
