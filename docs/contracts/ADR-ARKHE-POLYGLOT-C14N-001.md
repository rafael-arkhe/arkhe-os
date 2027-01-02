# ADR-ARKHE-POLYGLOT-C14N-001: Reconciliação Única entre `ARKHE-CBOR-C14N-1`, `AOS-CBOR-C14N-1` e `AOS-JSON-C14N-1`

> **DISCIPLINA EPISTÊMICA ESTRITA (`PROVAR, NÃO PROMETER`)**
>
> - **Status do ADR:** Aceito (Gate de Conformidade Poliglota v0.1; rascunho normativo `SPECIFIED_DRAFT` em reconciliação contínua)
> - **Status dos vetores de referência e do corpus:** `FIXTURE_PACKAGE_DRAFT` / `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED != VERIFIED`)
> - **Implementação de runtime poliglota:** `IMPLEMENTATION_NOT_AUTHORIZED`
> - **Parsers de produção:** `PARSERS_NOT_AUTHORIZED`
> - **Congelamento normativo:** `FREEZE_NOT_AUTHORIZED`
> - **Data:** 2026-12-30
> - **Escopo:** `rafael-arkhe/arkhe-os` (`docs/contracts/`, `crates/arkhe-os-core/`, `crates/arkhe-usf/`, `scripts/verify_aos_core_conformance.py`, `tools/scripts/verify_aos_json_c14n_1.py`)
> - **Artefatos de Vetores Associados:**
>   - `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/` (pacote de 34 fixtures `CBOR-V001..V015` / `CBOR-N001..N019`, com `CBOR-N002` explicitamente marcado no subperfil `AOS-CBOR-C14N-1` / `int_only`)
>   - `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` (`ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1`, namespace `POLY-CBOR-V001..V012` / `POLY-CBOR-N001..N011` no modo `ARKHE-CBOR-C14N-1` / `int_or_tstr`, incluindo `golden_vectors.arkhe_cbor_c14n_1_int_or_tstr_289b` / `GOLDEN-ARKHE-CBOR-C14N-1-289B`)
>   - `docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json` (2 golden vectors de referência reconciliados — `153B ARKHEIPC` [84B header + 37B payload + 32B trailer] e `289B AOS-CBOR-C14N-1` / `int_only` em `golden_vectors.aos_cbor_c14n_1_int_only_289b` / `GV-ARKHE-CBOR-C14N-1-289B-001`)

---

## 1. Contexto

O ecossistema `rafael-arkhe/arkhe-os` opera com três perfis de canonicalização determinística em fronteiras distintas:

1. **`AOS-CBOR-C14N-1`** (`docs/contracts/aos-core-v0.1.cddl`, `cddl_sha256 = 256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a`): perfil CBOR determinístico estrito (RFC 8949 §4.2.1) com chaves de mapa exclusivamente inteiras numéricas, fechado no Gate G0 para os contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e envelopes `COSE_Sign1`.
2. **`ARKHE-CBOR-C14N-1`** (`ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1`): perfil CBOR determinístico poliglota utilizado em fronteiras interlinguagem e transporte binário `ARKHEIPC` entre serviços Rust, Python e consumidores externos.
3. **`AOS-JSON-C14N-1`** (`docs/contracts/AOS-JSON-C14N-1-PROFILE.json`): perfil JSON determinístico fail-closed baseado em RFC 8785 (JCS) + RFC 7493 (I-JSON) + Unicode `18.0.0` NFC estrito (`REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`) para manifestos de adaptadores UCF.

Sem uma decisão arquitetural única (ADR), duas ambiguidades ameaçavam criar *split-brain* entre implementações independentes:

- **Ambiguidade de hierarquia CBOR:** a relação formal entre `ARKHE-CBOR-C14N-1` e `AOS-CBOR-C14N-1` precisava ser explicitada para garantir que payloads válidos de contratos centrais (`AOS-CBOR-C14N-1`) nunca divirjam quando encapsulados em envelopes poliglotas (`ARKHE-CBOR-C14N-1`), sem mutação indevida do baseline imutável do Gate G0.
- **Divergência de versão Unicode NFC (`15.1.0` vs `18.0.0`):** rascunhos anteriores da especificação poliglota citavam Unicode `15.1.0` NFC, enquanto `AOS-JSON-C14N-1` já fixa e verifica criptograficamente Unicode `18.0.0` NFC em Rust (`unicode-normalization =0.1.26`) e Python (`docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`). Manter duas versões Unicode distintas (ou duas tabelas UCD duplicadas) quebraria a paridade determinística entre fronteiras CBOR e JSON para caracteres combinantes introduzidos após Unicode 15.1.0 (como a sonda `U+05C8`/`U+05C9`).

---

## 2. Decisões Normativas

### Decisão 1 — Relação de Inclusão Estrita: `ARKHE-CBOR-C14N-1` ⊇ `AOS-CBOR-C14N-1`

Estabelece-se formalmente que **`ARKHE-CBOR-C14N-1` é um superconjunto estrito de `AOS-CBOR-C14N-1`**, preservando integralmente o baseline Gate G0 (`BASELINE_PRESERVED`):

| Regra Determinística | `AOS-CBOR-C14N-1` (Subconjunto Central — Gate G0 Imutável) | `ARKHE-CBOR-C14N-1` (Superconjunto Poliglota) |
| :--- | :--- | :--- |
| Codificação base | RFC 8949 *core deterministic encoding* (§4.2.1) | RFC 8949 *core deterministic encoding* (§4.2.1) |
| Inteiros (`major 0 / 1`) | Forma mínima obrigatória (`0..23` inline, `24..255` 1B, etc.) | Forma mínima obrigatória (idêntico) |
| `indefinite-length` (`ai = 31`) | Proibido (*fail-closed*) | Proibido (*fail-closed*) |
| Ponto flutuante (`float16/32/64`, `NaN`, `±Inf`) | Proibido (*fail-closed*) | Proibido (*fail-closed*) |
| Tags CBOR (`major 6`) | Proibidas (*fail-closed*) | Proibidas (*fail-closed*) |
| Strings UTF-8 (`tstr`, `major 3`) | UTF-8 válido + **Unicode `18.0.0` NFC** (*fail-closed*, sem mutação retroativa do Gate G0) | UTF-8 válido + **Unicode `18.0.0` NFC** (*fail-closed*, `REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`) |
| Chaves de mapa (`major 5`) | Exclusivamente inteiros (`int`), nunca `bool` | Inteiros (`int`) **e/ou** strings `tstr` em UTF-8 NFC estrito, nunca `bool` |
| Ordenação de chaves de mapa | Ordem lexicográfica unsigned dos **bytes CBOR codificados** | Ordem lexicográfica unsigned dos **bytes CBOR codificados** |
| Chaves duplicadas / fora de ordem | Proibidas (*fail-closed*) | Proibidas (*fail-closed*) |
| `bool` em campo inteiro | Proibido (*fail-closed*, incluindo rejeição explícita em Python onde `isinstance(True, int)` é `True`) | Proibido (*fail-closed*) |
| Igualdade de reserialização | Obrigatória byte a byte (*round-trip*) | Obrigatória byte a byte (*round-trip*) |

**Garantia de inclusão:** toda sequência de bytes aceita por `AOS-CBOR-C14N-1` é automaticamente aceita por `ARKHE-CBOR-C14N-1` e produz representação canônica idêntica byte a byte. Contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) continuam impondo a restrição adicional de chaves exclusivamente inteiras.

#### Separação Explícita de Namespaces e Subperfis (`CBOR-N002` vs `POLY-CBOR-V012`)

Para eliminar qualquer colisão de IDs ou contradição aparente entre chaves exclusivamente inteiras (`int_only`) e chaves poliglotas (`int_or_tstr`), os dois artefatos existentes operam em **namespaces disjuntos** e **subperfis explícitos** (sem excluir `arkhe-polyglot-cbor-corpus-v0.1.json`):

| Artefato | Namespace de IDs | Subperfil / Política de Chaves | Regra de Fronteira |
| :--- | :--- | :--- | :--- |
| `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/` (34 fixtures) | `CBOR-V001..V015`, `CBOR-N001..N019` | `CBOR-N002` marcado explicitamente em `subprofile = AOS-CBOR-C14N-1` (`map_key_policy = int_only`) | `CBOR-N002` (`a1616101`, `{"a": 1}`) DEVE ser rejeitado em `AOS-CBOR-C14N-1` (`ERR_CBOR_NON_INTEGER_MAP_KEY` / `ERR_AOS_NON_INTEGER_MAP_KEY`) e é CBOR válido no superconjunto `ARKHE-CBOR-C14N-1`. |
| `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` (JSON plano legado) | `POLY-CBOR-V001..V012`, `POLY-CBOR-N001..N011` (`vector_id_namespace = POLY-CBOR-*`) | Modo `ARKHE-CBOR-C14N-1` (`map_key_policy = int_or_tstr`), com `profile` explícito por vetor | `POLY-CBOR-V001..V011` (`AOS-CBOR-C14N-1`) passam em ambos os decoders; `POLY-CBOR-V012` (`ARKHE-CBOR-C14N-1`, chaves `tstr` NFC) DEVE passar em `ARKHE-CBOR-C14N-1` e ser rejeitado em `AOS-CBOR-C14N-1`. |

A emenda normativa de fronteira de camadas de `CBOR-N018` (`{1: 256}` em campo `U8`) permanece obrigatória no pacote de 34 fixtures: `CBOR-N018` é CBOR determinístico sintaticamente válido e deve ser rejeitado exclusivamente em `schema_profile_validation` (`ERR_SCHEMA_INT_OUT_OF_RANGE`), nunca em `cbor_parser_syntax`.

### Decisão 2 — Política Única de Versão Unicode NFC (`18.0.0`, revogando `15.1.0`) sem Duplicação de Tabela

Resolve-se explicitamente o conflito **`15.1.0` vs `18.0.0`**:

1. **Versão única pinada:** `ARKHE-CBOR-C14N-1`, `AOS-CBOR-C14N-1` e `AOS-JSON-C14N-1` compartilham obrigatoriamente **Unicode `18.0.0` NFC** (UAX #15).
2. **Revogação de `15.1.0` e política fail-closed:** qualquer referência a Unicode `15.1.0` em rascunhos poliglotas fica revogada. Não é permitido auto-normalizar entradas; o modo obrigatório em todos os perfis é **`REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`** (código de erro canônico `REJECTED_NON_NFC_STRING`), rejeitando `NFD`, `NFKC`, `NFKD`, BOM UTF-8 (`U+FEFF`), *lone surrogates* e sequências UTF-8 inválidas.
3. **Fonte Única da Verdade (SSOT) — Proibição de Tabela Duplicada:**
   - **Consumidores Rust (`arkhe-usf`):** utilizam `unicode-normalization =0.1.26` com asserção em tempo de compilação `unicode_normalization::UNICODE_VERSION == (18, 0, 0)` e `tables_rs_sha256 = 950e75c9512eb70a42457bf854ac6a2a26645cc3e80572f21404d3a4427663f3`.
   - **Consumidores Python (`scripts/verify_aos_core_conformance.py` e `tools/scripts/verify_aos_json_c14n_1.py`):** reutilizam diretamente a tabela existente `docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json` (`SHA-256 = 110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`, digest escalar `ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1` = `5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558`) por meio de `Ucd18NfcEngine.load_verified(...)`. É **estritamente proibido** criar uma segunda tabela UCD para o perfil CBOR.
   - **Isolamento de legado preservado:** `USF-CANON-1` (`crates/arkhe-usf/src/canonical.rs`) permanece isolado e inalterado para consumidores legados que dependem de auto-normalização.

### Decisão 3 — Enquadramento Binário Único `ARKHEIPC` (84B + Payload CBOR + 32B Trailer) e Domínio Criptográfico de Frame

O transporte poliglota `ARKHEIPC` v1.0 adota um único layout binário determinístico SSOT (reconciliado integralmente com `docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json` e `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json`, revogando layouts transitórios de 48B e 52B):

- **Cabeçalho fixo (`header`, 84 bytes, big-endian):**
  - `[0..8]` (8B): `magic` ASCII exato `"ARKHEIPC"` (`41524b4845495043`)
  - `[8..10]` (2B, `U16BE`): `protocol_major = 1`
  - `[10..12]` (2B, `U16BE`): `protocol_minor = 0`
  - `[12..16]` (4B, `U32BE`): `header_length = 84` (`0x00000054`)
  - `[16..20]` (4B, `U32BE`): `flags = 0` (bits reservados devem ser zero)
  - `[20..24]` (4B, `U32BE`): `payload_length` (tamanho exato em bytes do payload CBOR, `<= 16777216` = 16 MiB)
  - `[24..40]` (16B): `message_type_id` (`id128` bruto de 128 bits)
  - `[40..44]` (4B, `U32BE`): `contract_version` (versão fechada do contrato de payload)
  - `[44..60]` (16B): `message_id` (`id128` bruto de 128 bits)
  - `[60..76]` (16B): `correlation_id` (`id128` bruto de 128 bits)
  - `[76..84]` (8B, `U64BE`): `sequence_number` (sequência monotônica do quadro)
- **Payload (`payload`, `payload_length` bytes):** documento válido em `ARKHE-CBOR-C14N-1` (no vetor dourado de 153 bytes, exatamente 37 bytes).
- **Trailer de integridade (`FRAME_DIGEST`, 32 bytes):**
  ```text
  frame_digest = SHA-256("ARKHE:POLYGLOT:FRAME:V1\x00" || header[0..84] || payload)
  ```
  - Separador de domínio único ASCII com terminador nulo `0x00`: `ARKHE:POLYGLOT:FRAME:V1\x00` (`41524b48453a504f4c59474c4f543a4652414d453a563100`, 24 bytes).
  - Tamanho total do vetor dourado `ARKHEIPC`: `84 + 37 + 32 = 153 bytes`.

### Decisão 4 — Golden Vectors de Referência e Disciplina Epistêmica do Corpus

1. **Golden vectors de referência desambiguados por perfil e política de chaves (`docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json` e `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json`):** protegidos por asserção executável de hash SHA-256 e paridade cruzada em `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_adr_arkhe_polyglot_c14n_001_golden_vectors_sha256_guard` e `test_polyglot_f0_ssot_cross_artifact_reconciliation_guard`. A chave ambígua anterior `golden_vectors.arkhe_cbor_c14n_1_289b` foi **revogada** para eliminar qualquer *split-brain* entre `int_only` e `int_or_tstr`:

| Chave Canônica / ID | Artefato SSOT | Perfil / Política de Chaves | Tamanho Exato | SHA-256 dos Bytes Brutos | Detalhes de Integridade |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `arkheipc_153b` (`GV-ARKHEIPC-153B-001` / `GOLDEN-ARKHEIPC-153B`) | Ambos (`golden-vectors.json` e `cbor-corpus-v0.1.json`) | `ARKHEIPC` (payload `ARKHE-CBOR-C14N-1`) | `153` bytes | `5c937afd22227f75a39dcb9b112626e526e2a203eb1faa303f62e48b120754c2` | Cabeçalho fixo 84B (`ARKHEIPC`, v1.0, `header_length = 84`, `flags = 0`, `payload_length = 37`, `contract_version = 1`) + payload `ARKHE-CBOR-C14N-1` 37B (`payload_sha256 = 1bd27890e29c795a25e98b47b29f4981ed630e2dbfe42f30b0862fe72df70b68`) + trailer `FRAME_DIGEST` 32B (`c92514043186bf5629da2b5a47aa7688afe5b2768772eefbde81bf68276471ea`) sob `ARKHE:POLYGLOT:FRAME:V1\x00` |
| `aos_cbor_c14n_1_int_only_289b` (`GV-ARKHE-CBOR-C14N-1-289B-001`) | `arkhe-polyglot-c14n-001-golden-vectors.json` | `AOS-CBOR-C14N-1` / `int_only` (válido também no superconjunto `ARKHE-CBOR-C14N-1`) | `289` bytes | `644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015` | Mapa DetCBOR RFC 8949 §4.2.1 com 13 chaves exclusivamente inteiras ordenadas (`0..10`, `-1`, `-8`), sondas NFC `"café"`, `"ação"`, `"verificação"`, `id128`, `ucd_18_table_sha256`, `aos_core_cddl_sha256` e mapa aninhado |
| `arkhe_cbor_c14n_1_int_or_tstr_289b` (`GOLDEN-ARKHE-CBOR-C14N-1-289B`) | `arkhe-polyglot-cbor-corpus-v0.1.json` | `ARKHE-CBOR-C14N-1` / `int_or_tstr` (rejeitado em `AOS-CBOR-C14N-1` com `ERR_CBOR_NON_INTEGER_MAP_KEY`) | `289` bytes | `01cb27e2171a5be1854115207f007889d608f2cdf5a1dd5cb63d623fe4a80aab` | Mapa DetCBOR RFC 8949 §4.2.1 poliglota com chaves `tstr` NFC ordenadas por bytes codificados (`seq`, `meta`, `note`, `id128`, `subset`, `profile`, `unicode`, `digest256`, `neg_check`, `nfc_probe`), sonda Unicode 18.0.0 NFC (`U+05C8`/`U+05C9`) e mapa interno com chaves inteiras |

2. **Diferimento da etapa inicial (`DEFERRED_TO_PR_2`) e corpus completo:** na etapa inicial (PR #1), os conjuntos históricos `CBOR-N001..N011` e `PL-NEG-001..016` foram registrados como `DEFERRED_TO_PR_2` no catálogo `arkhe-polyglot-c14n-001-golden-vectors.json` e subsequentemente materializados no corpus plano `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` sob o namespace dedicado `POLY-CBOR-V001..V012` / `POLY-CBOR-N001..N011` (disjunto do pacote de 34 fixtures `CBOR-V001..V015` / `CBOR-N001..N019`) e sobre o layout único `ARKHEIPC` de 84 bytes + trailer 32 bytes.
3. **Rótulo epistêmico obrigatório:** todos os vetores (`POLY-CBOR-V001..V012`, `POLY-CBOR-N001..N011`, vetores dourados `ARKHE-CBOR-C14N-1` de 289 bytes e `ARKHEIPC` de 153 bytes e negativos `PL-NEG-001..016`) permanecem explicitamente rotulados como **`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED`** até confirmação cruzada em pelo menos **2 verificadores independentes** (Rust `arkhe-usf` + Python `scripts/verify_aos_core_conformance.py`) e encerramento formal de governança (`FREEZE_NOT_AUTHORIZED`).

---

## 3. Consequências e Guardrails Mecânicos

- **Positivas:** elimina divergência de normalização Unicode entre fronteiras JSON e CBOR; evita duplicação de tabelas UCD no repositório (`docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`, `sha256 = 110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`); garante que qualquer consumidor `ARKHE-CBOR-C14N-1` aceite nativamente payloads `AOS-CBOR-C14N-1` com paridade byte a byte.
- **Restrições operacionais:** implementações em Python não podem depender de `unicodedata.normalize` da biblioteca padrão para validação NFC sem verificação contra `AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`, pois a versão Unicode embutida no interpretador Python varia entre releases (por exemplo, Python 3.12 embute Unicode 15.1.0, divergindo do pin normativo `18.0.0`).
- **Guardrails executáveis:**
  - `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_adr_arkhe_polyglot_c14n_001_golden_vectors_sha256_guard` valida a presença deste ADR, do catálogo de golden vectors, os tamanhos exatos (`153` e `289`) e a igualdade exata dos hashes SHA-256.
  - `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_no_duplicate_or_contradictory_cbor_vector_ids_in_contracts_vectors` proíbe (*fail-closed*) IDs `CBOR-V*`/`CBOR-N*` fora de `manifest.json` ou IDs duplicados/contraditórios em `docs/contracts/vectors/`.
  - `crates/arkhe-usf/tests/aos_core_conformance.rs` e `scripts/verify_aos_core_conformance.py` validam este ADR, todas as 34 fixtures em disco de `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/manifest.json` (incluindo digests SHA-256, travas `FIXTURE_PACKAGE_DRAFT`/`PARSERS_NOT_AUTHORIZED`/`IMPLEMENTATION_NOT_AUTHORIZED` e fronteira de camada de `CBOR-N018` em `schema_profile_validation`), o corpus plano `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` (`POLY-CBOR-*` e `ARKHEIPC`) e a separação explícita de namespace e subperfil (`CBOR-N002` em `AOS-CBOR-C14N-1` vs `POLY-CBOR-V012` em `ARKHE-CBOR-C14N-1`).
- **Preservação do Gate G0:** nenhum arquivo de `AOS-CBOR-C14N-1` (`aos-core-v0.1.cddl`, `aos-cp-vectors-v0.1.json`, `aos-cp-fixtures-v0.1.json`) é alterado por este ADR.
