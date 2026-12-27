# ADR-SYS-003: Groth16

**Status:** Aceito  
**Data:** 2026-12-27  
**Escopo:** Camada de Verificação ZK (`crates/arkhe-os-verify`, interoperabilidade com `bn254-groth16-verifier` em `arkhe-chain`)  
**Reversibilidade:** 1-way  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-02 execução *fail-closed*, NFR-03 verificação `< 100ms`, NFR-04 custo alvo `~$20/mês`)

## Contexto

Quando o `arkhe-os` precisa ancorar ou verificar provas de conhecimento zero (ZK) sucintas com verificação em tempo constante — inclusive compatíveis com contratos on-chain BN254 em `arkhe-chain` e verificação local sob orçamento estrito de latência (`NFR-03 < 100ms`) — o sistema de prova escolhido determina diretamente o tamanho da prova, o custo de verificação em gas/CPU e o modelo de confiança criptográfica.

## Decisão

Adotar **Groth16 sobre curva BN254** como sistema de prova ZK sucinta para circuitos estáveis que exigem provas compactas e verificação em tempo constante:

- O verificador rejeita em modo *fail-closed* (NFR-02) qualquer prova malformada, pontos fora da curva/subgrupo ou entradas públicas fora do campo escalar.
- Circuitos cujo ciclo de vida exige transparência pós-quântica ou ausência de cerimônia de setup utilizam rotas separadas (como STARKs / PQ-STARK via roteador de esquemas em `arkhe-chain`), sem diluir o contrato do verificador Groth16.

## Alternativas Rejeitadas

- **STARKs puros como único sistema ZK em todas as rotas:** rejeitada para ancoragem on-chain de baixo custo por produzir provas ordens de grandeza maiores (dezenas de KiB) e maior custo de verificação direta em contratos EVM/CosmWasm.
- **PLONK / Halo2 com verificação recursiva completa já na fase inicial:** rejeitada por maior complexidade de verificação on-chain e maior latência de verificação local em comparação ao Groth16 BN254 para circuitos fixos.

## Premissas & Incertezas

- **Premissas verificadas:** provas Groth16 possuem tamanho constante mínimo (~192 bytes comprimidos) e verificação em milissegundos via emparelhamentos bilineares BN254, compatível com pré-compilados EVM e contratos CosmWasm.
- **Incertezas declaradas:** a segurança do Groth16 depende de uma cerimônia de *trusted setup* específica por circuito e da dureza do logaritmo discreto em emparelhamentos BN254, que não é resistente a computadores quânticos criptograficamente relevantes (CRQC).

## Tensões / Paradoxos Aceitos

- **Sucintez e custo mínimo de verificação vs. *trusted setup* e não-resistência pós-quântica:** aceitamos o *trusted setup* auditável (cerimônia multi-participante) e a natureza pré-quântica do BN254 para viabilizar verificação `< 100ms` e baixo custo on-chain hoje, mitigando o risco quântico via roteamento multi-esquema (`proof-scheme-router`) e PQ-STARK no horizonte de médio prazo.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** comprometimento da cerimônia de *trusted setup*, avanço criptanalítico que reduza a segurança efetiva da curva BN254 abaixo de 100 bits, ou disponibilidade de verificador STARK/pós-quântico com custo de verificação equivalente.
- **Gatilho de revisão:** necessidade de alterar circuitos com frequência alta (onde setup por circuito se torna gargalo), revisão de segurança BN254, ou revisão anual em `2027-12-27`.

## Responsável pela Revisão

- **Equipe responsável:** Verificação Formal & Criptografia ZK (`crates/arkhe-os-verify` / `contracts/cosmwasm/bn254-groth16-verifier`), com revisão anual.

## Consequências

- **Positivas:** provas extremamente compactas, verificação determinística bem abaixo de `100ms` e interoperabilidade direta com contratos BN254 em `arkhe-chain`.
- **Negativas / Riscos:** cada alteração de circuito exige nova cerimônia de *trusted setup* auditável; não oferece resistência pós-quântica isoladamente.

## Validação e Testes Consumidores

- `cargo test --locked -p arkhe-os-verify`
- `bash architecture/test.sh`
