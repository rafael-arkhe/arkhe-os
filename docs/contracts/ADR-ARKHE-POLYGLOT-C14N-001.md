# ADR-ARKHE-POLYGLOT-C14N-001 — Decisão Única de Unicode NFC e Relação com `AOS-CBOR-C14N-1`

> **DISCIPLINA EPISTÊMICA ESTRITA (`PROVAR, NÃO PROMETER`)**
>
> - **Status do ADR:** `SPECIFIED_DRAFT`
> - **Status dos vetores de referência:** `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED != VERIFIED`)
> - **Implementação de runtime poliglota:** `IMPLEMENTATION_NOT_AUTHORIZED`
> - **Congelamento normativo:** `FREEZE_NOT_AUTHORIZED`
> - **Escopo desta entrega (PR #1):** apenas este ADR (`docs/contracts/ADR-ARKHE-POLYGLOT-C14N-001.md`), o catálogo dos 2 golden vectors de referência (`117B ARKHEIPC` e `289B ARKHE-CBOR-C14N-1`) e a guarda executável de hashes SHA-256 em `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs`.
> - **Escopo diferido (PR #2):** vetores negativos `CBOR-N001..N011` e suíte negativa poliglota `PL-NEG-001..016` (`DEFERRED_TO_PR_2`).

---

## 1. Contexto

O ecossistema `rafael-arkhe/arkhe-os` opera com duas fronteiras canônicas de serialização já especificadas:

1. **`AOS-CBOR-C14N-1`** (`docs/contracts/aos-core-v0.1.cddl`, `cddl_sha256 = 256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a`), fechado no Gate G0 para os contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`), baseado em RFC 8949 §4.2.1 (*core deterministic encoding*) com chaves de mapa exclusivamente inteiras ordenadas por bytes codificados.
2. **`AOS-JSON-C14N-1`** (`docs/contracts/AOS-JSON-C14N-1-PROFILE.json`), perfil JSON fail-closed (RFC 8785 + RFC 7493) para manifestos UCF, com Unicode `18.0.0` NFC pinado em Rust (`unicode-normalization =0.1.26`) e Python (`docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`).

Com a introdução de fronteiras poliglotas (`ARKHEIPC` e `ARKHE-CBOR-C14N-1`), é necessário fixar **uma decisão única e sem ambiguidade** sobre normalização Unicode NFC e sobre a relação hierárquica com `AOS-CBOR-C14N-1`, evitando:

- proliferação de tabelas UCD duplicadas entre perfis JSON, CBOR e IPC;
- divergência silenciosa de digests SHA-256 por auto-normalização implícita entre linguagens;
- mutação indevida do baseline imutável `AOS-CBOR-C14N-1` do Gate G0.

---

## 2. Decisão Única de Unicode NFC (Sem Nova Tabela UCD)

1. **Versão Unicode única e pinada:** `18.0.0` (Unicode UAX #15), idêntica à já fixada em `docs/contracts/AOS-JSON-C14N-1-PROFILE.json`.
2. **Política fail-closed obrigatória:** `REJECT_NON_NFC_NEVER_AUTO_NORMALIZE` (código de erro canônico `REJECTED_NON_NFC_STRING`).
   - Qualquer string `UTF-8` em fronteiras poliglotas (`ARKHE-CBOR-C14N-1` `tstr`, metadados de frame `ARKHEIPC` e `AOS-JSON-C14N-1`) que não esteja previamente em forma **NFC** sob Unicode `18.0.0` DEVE ser **rejeitada fail-closed**, nunca auto-normalizada silenciosamente.
   - Formas proibidas: `NFD`, `NFKC`, `NFKD`, além de BOM UTF-8 (`U+FEFF`), *lone surrogates* e sequências UTF-8 inválidas.
3. **Reuso estrito do SSOT UCD existente (proibida nova tabela UCD):**
   - **Tabela canônica compartilhada:** `docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`
   - **SHA-256 da tabela UCD:** `110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`
   - **Digest de domínio escalar NFC (`ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1`):** `5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558`
   - **Crate Rust pinado:** `unicode-normalization =0.1.26` (`UNICODE_VERSION == (18, 0, 0)`, `tables_rs_sha256 = 950e75c9512eb70a42457bf854ac6a2a26645cc3e80572f21404d3a4427663f3`).
   - **Isolamento de legado preservado:** `USF-CANON-1` (`crates/arkhe-usf/src/canonical.rs`) permanece isolado e inalterado para consumidores legados que dependem de auto-normalização.

---

## 3. Relação Normativa entre `ARKHE-CBOR-C14N-1`, `ARKHEIPC` e `AOS-CBOR-C14N-1`

| Dimensão | `AOS-CBOR-C14N-1` (Gate G0 — Imutável) | `ARKHE-CBOR-C14N-1` (Perfil Poliglota) | `ARKHEIPC` (Frame Binário IPC) |
| --- | --- | --- | --- |
| **Base normativa** | RFC 8949 §4.2.1 (`docs/contracts/aos-core-v0.1.cddl`) | Herda integralmente `AOS-CBOR-C14N-1` (RFC 8949 §4.2.1) | Cabeçalho fixo 52B big-endian + payload `ARKHE-CBOR-C14N-1` |
| **Chaves de mapa** | Exclusivamente inteiras ordenadas por bytes codificados (`uint` antes de `nint`) | Idêntico a `AOS-CBOR-C14N-1` (sem chaves `tstr`, sem duplicatas) | Não aplicável ao cabeçalho; herdado no payload |
| **Restrições determinísticas** | Sem `float`, sem *indefinite-length*, sem tags CBOR, sem inteiros não mínimos, sem *trailing bytes*, roundtrip byte a byte | Herda todas as restrições de `AOS-CBOR-C14N-1` sem relaxamento | Rejeita magic inválido, `payload_len` divergente, `payload_sha256` divergente e *trailing bytes* |
| **Política Unicode em `tstr`** | `UTF-8` válido conforme CDDL v0.1 (sem mutação retroativa do Gate G0) | Exige Unicode `18.0.0` NFC (`REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`) sobre todos os `tstr` usando o SSOT UCD existente | Bit 0 de `flags` (`0x00000001 = NFC_STRICT_18_0_0`) sinaliza imposição NFC estrita no payload |
| **Compatibilidade** | Baseline preservado (`BASELINE_PRESERVED`) | Todo objeto `ARKHE-CBOR-C14N-1` válido é também `AOS-CBOR-C14N-1` válido | Envelopa deterministicamente payloads `ARKHE-CBOR-C14N-1` |

### 3.1 Layout Binário do Frame `ARKHEIPC` (Cabeçalho Fixo de 52 Bytes)

```text
Offset  Tamanho  Tipo      Campo           Descrição
------  -------  --------  --------------  ------------------------------------------------
0..8    8B       ASCII     magic           Literal exato "ARKHEIPC" (41524b4845495043)
8..10   2B       u16 BE    version         Versão do framing IPC (0x0001)
10..12  2B       u16 BE    profile_code    0x0001 = ARKHE-CBOR-C14N-1
12..16  4B       u32 BE    flags           0x00000001 = NFC_STRICT_18_0_0
16..20  4B       u32 BE    payload_len     Comprimento exato em bytes do payload CBOR
20..52  32B      [u8; 32]  payload_sha256  SHA-256 dos bytes brutos do payload
52..N   len B    bytes     payload         Payload determinístico ARKHE-CBOR-C14N-1
```

---

## 4. Golden Vectors de Referência (Etapa Inicial — PR #1)

Os 2 vetores de referência canônicos estão materializados em `docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json` e protegidos por asserção de hash SHA-256 em `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs`:

| Vetor | Perfil | Tamanho Exato | SHA-256 dos Bytes Brutos | Detalhes de Integridade |
| --- | --- | --- | --- | --- |
| `arkheipc_117b` | `ARKHEIPC` | `117` bytes | `9a71b5b36c7747a71a2328acabfdc59018970531e67aff973e868cf2435adbdd` | Cabeçalho 52B (`ARKHEIPC`, v1, perfil 1, flags `0x00000001`, `payload_len = 65`) + payload DetCBOR 65B (`payload_sha256 = 01d36028e4e1668b49470b86ac91a6323527501c6e88c7ddddec2e53ea93ae4d`) contendo sonda NFC `"ação"` |
| `arkhe_cbor_c14n_1_289b` | `ARKHE-CBOR-C14N-1` | `289` bytes | `644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015` | Mapa DetCBOR RFC 8949 §4.2.1 com 13 chaves inteiras ordenadas (`0..10`, `-1`, `-8`), sondas NFC `"café"`, `"ação"`, `"verificação"`, `id128`, `ucd_18_table_sha256`, `aos_core_cddl_sha256` e mapa aninhado |

---

## 5. Escopo Explicitamente Diferido para o PR #2

Para manter o raio de impacto mínimo e a revisão auditável nesta etapa inicial, os itens abaixo estão formalmente diferidos (`DEFERRED_TO_PR_2`) e **não** integram este PR:

| Conjunto | Quantidade | Estado neste PR | Escopo do PR #2 |
| --- | --- | --- | --- |
| `CBOR-N001..N011` | 11 vetores | `DEFERRED_TO_PR_2` | Vetores negativos CBOR determinísticos poliglotas (floats, *indefinite-length*, inteiros não mínimos, chaves duplicadas, ordenação inválida, tags, *trailing bytes*, strings não-NFC em `tstr`) |
| `PL-NEG-001..016` | 16 casos | `DEFERRED_TO_PR_2` | Matriz negativa de paridade poliglota (rejeição fail-closed cruzada de `ARKHEIPC` e `ARKHE-CBOR-C14N-1` entre implementações independentes) |

---

## 6. Consequências e Guardrails Mecânicos

- **Zero nova tabela UCD:** qualquer implementação poliglota DEVE consumir `docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json` (`sha256 = 110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`) ou `unicode-normalization =0.1.26` com asserção de versão `(18, 0, 0)`.
- **Teste consumidor fail-closed:** `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_adr_arkhe_polyglot_c14n_001_golden_vectors_sha256_guard` valida a presença deste ADR, do arquivo de vetores, os tamanhos exatos (`117` e `289`), o cabeçalho `ARKHEIPC` e a igualdade exata dos hashes SHA-256.
- **Preservação do Gate G0:** nenhum arquivo de `AOS-CBOR-C14N-1` (`aos-core-v0.1.cddl`, `aos-cp-vectors-v0.1.json`, `aos-cp-fixtures-v0.1.json`) é alterado por este ADR.
