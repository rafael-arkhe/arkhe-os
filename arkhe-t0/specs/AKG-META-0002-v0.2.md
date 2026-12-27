# AKG-META-0002 v0.2 — Proveniência MMR, Perfis Criptográficos e Recibos Auditáveis

Esta especificação complementa `AKG-META-0001 v0.2` definindo o perfil criptográfico unificado de proveniência (`AKG-MMR-v2`), a serialização canônica (`AKG-CBOR-v1`) e o registro fechado de contextos `FIPS 204` (`ML-DSA-65`).

## §1 — Escopo

`AKG-META-0002 v0.2` congela os parâmetros de integridade de recibos e provas de inclusão utilizados na validação cruzada entre implementações e vetores dourados (`tests/vectors/akg_unified_v1.json`).

## §2 — Perfil AKG-MMR-v2 e Prova de Inclusão

1. **Identificador e digest de perfil:** o acumulador append-only adota o perfil `AKG-MMR-v2` sobre `BLAKE3`, cujo digest canônico de perfil é `bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d`.
2. **Estrutura de prova de inclusão:** toda prova de inclusão deve especificar `profile`, `leaf_index`, `total_leaves`, `leaf_hex`, `hashes_hex` e `directions` (incluindo direções de agrupamento de picos como `bag_peak_1`).
3. **Verificação fail-closed:** a verificação de inclusão deve comparar a raiz reconstruída contra a raiz esperada em tempo constante lógico; qualquer divergência (como `invalid_root_hex` em `tests/vectors/akg_unified_v1.json`) deve retornar falso e bloquear aceitação.

## §3 — Serialização AKG-CBOR-v1 e Rejeição de Ponto Flutuante

1. **Mapa determinístico:** chaves de mapas CBOR são ordenadas deterministicamente segundo a codificação canônica `AKG-CBOR-v1`.
2. **Proibição estrita de floats:** qualquer valor de ponto flutuante (por exemplo, `{"value": 1.5}`) deve ser rejeitado pelo codificador antes do cálculo de digest `BLAKE3`, evitando não-determinismo entre plataformas e arredondamentos financeiros.
3. **Separação de domínio:** o hash de verificação prefixa o CBOR canônico com `AKG:VERIFY:v1\0` (`414b473a5645524946593a763100`).

## §4 — Registro Fechado de Contextos FIPS 204 e Vetores Canônicos

1. **Assinatura obrigatória:** `ML-DSA-65` (`FIPS 204`, versão de referência `0.4.6`), com `pk_len = 1952` bytes e `sig_len = 3309` bytes.
2. **Contextos registrados:** apenas os domínios explícitos `arkhe-afir-v2`, `arkhe-wormgraph-v1`, `ARKHE_RBB_EVIDENCE_V3` e `ARKHE_RBB_ATTEST_V1` são aceitos. Contexto vazio ou não registrado é rejeitado fail-closed.
3. **Bloqueio de regressão legada:** `rbb_default_profile_id = 2` (`ML-DSA-65`); `rbb_legacy_profile_id = 1` (`ML-DSA-44`) é rejeitado incondicionalmente.
4. **Rastreabilidade:** manifesto completo em `golden_vectors/manifest.json` e exemplos em `golden_vectors/example.json`.
