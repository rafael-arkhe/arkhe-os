# ADR-ARKHE-POLYGLOT-C14N-001: Reconciliação Única entre `ARKHE-CBOR-C14N-1`, `AOS-CBOR-C14N-1` e `AOS-JSON-C14N-1`

> **DISCIPLINA EPISTÊMICA ESTRITA (`PROVAR, NÃO PROMETER`)**
>
> - **Status do ADR:** Aceito (Gate de Conformidade Poliglota v0.1; rascunho normativo `SPECIFIED_DRAFT` em reconciliação contínua)
> - **Status dos vetores de referência e do corpus:** `FIXTURE_PACKAGE_DRAFT` / `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED != VERIFIED`)
> - **Travas de governança ativas:** `PARSERS_NOT_AUTHORIZED = true`, `IMPLEMENTATION_NOT_AUTHORIZED = true`, `FREEZE_NOT_AUTHORIZED = true`
> - **Data:** 2026-12-30
> - **Escopo:** `rafael-arkhe/arkhe-os` (`docs/contracts/`, `crates/arkhe-os-core/`, `crates/arkhe-usf/`, `scripts/verify_aos_core_conformance.py`, `tools/scripts/verify_aos_json_c14n_1.py`)
> - **Artefatos de Vetores Associados (sem duplicação de IDs):**
>   - `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/manifest.json` — **SSOT canônico** das 34 fixtures CBOR (`CBOR-V001..V015` positivas e `CBOR-N001..N019` negativas, preservando todos os 34 SHA-256 espelhados nos 5 repositórios)
>   - `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` — exclusivamente vetores de transporte binário `ARKHEIPC` (`arkheipc_117b` e `PL-NEG-001..016`), sem vetores `CBOR-V*`/`CBOR-N*` duplicados
>   - `docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json` — 2 golden vectors de referência da etapa inicial (`117B ARKHEIPC` e `289B ARKHE-CBOR-C14N-1` com chaves inteiras)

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

### Decisão 1 — Regra Única de Chaves de Mapa e Paridade Estrita: `ARKHE-CBOR-C14N-1` v1.0.0 ≡ `AOS-CBOR-C14N-1` (+ Unicode `18.0.0` NFC)

Estabelece-se formalmente que **`ARKHE-CBOR-C14N-1` v1.0.0** (perfil base do pacote oficial de 34 fixtures em `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/manifest.json`) herda integralmente `AOS-CBOR-C14N-1` (`BASELINE_PRESERVED`) e adota a **regra única de chaves de mapa exclusivamente inteiras numéricas** (`CBOR-N002` = rejeição de chave `tstr` com `ERR_CBOR_NON_INTEGER_MAP_KEY`):

| Regra Determinística | `AOS-CBOR-C14N-1` (Subconjunto Central — Gate G0 Imutável) | `ARKHE-CBOR-C14N-1` v1.0.0 (Perfil Poliglota Base — 34 Fixtures) |
| :--- | :--- | :--- |
| Codificação base | RFC 8949 *core deterministic encoding* (§4.2.1) | RFC 8949 *core deterministic encoding* (§4.2.1) |
| Inteiros (`major 0 / 1`) | Forma mínima obrigatória (`0..23` inline, `24..255` 1B, etc.) | Forma mínima obrigatória (idêntico) |
| `indefinite-length` (`ai = 31`) | Proibido (*fail-closed*) | Proibido (*fail-closed*) |
| Ponto flutuante (`float16/32/64`, `NaN`, `±Inf`) | Proibido (*fail-closed*) | Proibido (*fail-closed*) |
| Tags CBOR (`major 6`) | Proibidas (*fail-closed*) | Proibidas (*fail-closed*) |
| Strings UTF-8 (`tstr`, `major 3`) | UTF-8 válido + **Unicode `18.0.0` NFC** (*fail-closed*, sem mutação retroativa do Gate G0) | UTF-8 válido + **Unicode `18.0.0` NFC** (*fail-closed*, `REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`) |
| Chaves de mapa (`major 5`) | Exclusivamente inteiros (`int`), nunca `tstr` nem `bool` | **Exclusivamente inteiros (`int`)**, nunca `tstr` nem `bool` (`CBOR-N002` → `ERR_CBOR_NON_INTEGER_MAP_KEY`) |
| Ordenação de chaves de mapa | Ordem lexicográfica unsigned dos **bytes CBOR codificados** | Ordem lexicográfica unsigned dos **bytes CBOR codificados** |
| Chaves duplicadas / fora de ordem | Proibidas (*fail-closed*) | Proibidas (*fail-closed*) |
| `bool` em campo inteiro | Proibido (*fail-closed*, incluindo rejeição explícita em Python onde `isinstance(True, int)` é `True`) | Proibido (*fail-closed*, `CBOR-N015` em `schema_profile_validation`) |
| Igualdade de reserialização | Obrigatória byte a byte (*round-trip*) | Obrigatória byte a byte (*round-trip*) |

**Garantia de paridade sem contradição:** toda sequência de bytes aceita por `AOS-CBOR-C14N-1` (com strings UTF-8 válidas em Unicode `18.0.0` NFC) é automaticamente aceita por `ARKHE-CBOR-C14N-1` v1.0.0 com representação canônica idêntica byte a byte, e mapas com chaves `tstr` são rejeitados uniformemente em ambos os perfis (`CBOR-N002` → `ERR_CBOR_NON_INTEGER_MAP_KEY`), eliminando qualquer contradição entre `CBOR-N002` e antigos rascunhos com chaves `tstr`. A emenda normativa de fronteira de camadas de `CBOR-N018` (`{1: 256}` em campo `U8`) permanece obrigatória: `CBOR-N018` é CBOR determinístico sintaticamente válido e deve ser rejeitado exclusivamente em `schema_profile_validation` (`ERR_SCHEMA_INT_OUT_OF_RANGE`), nunca em `cbor_parser_syntax`.

### Decisão 2 — Política Única de Versão Unicode NFC (`18.0.0`, revogando `15.1.0`) sem Duplicação de Tabela

Resolve-se explicitamente o conflito **`15.1.0` vs `18.0.0`**:

1. **Versão única pinada:** `ARKHE-CBOR-C14N-1`, `AOS-CBOR-C14N-1` e `AOS-JSON-C14N-1` compartilham obrigatoriamente **Unicode `18.0.0` NFC** (UAX #15).
2. **Revogação de `15.1.0` e política fail-closed:** qualquer referência a Unicode `15.1.0` em rascunhos poliglotas fica revogada. Não é permitido auto-normalizar entradas; o modo obrigatório em todos os perfis é **`REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`** (código de erro canônico `REJECTED_NON_NFC_STRING`), rejeitando `NFD`, `NFKC`, `NFKD`, BOM UTF-8 (`U+FEFF`), *lone surrogates* e sequências UTF-8 inválidas.
3. **Fonte Única da Verdade (SSOT) — Proibição de Tabela Duplicada:**
   - **Consumidores Rust (`arkhe-usf`):** utilizam `unicode-normalization =0.1.26` com asserção em tempo de compilação `unicode_normalization::UNICODE_VERSION == (18, 0, 0)` e `tables_rs_sha256 = 950e75c9512eb70a42457bf854ac6a2a26645cc3e80572f21404d3a4427663f3`.
   - **Consumidores Python (`scripts/verify_aos_core_conformance.py` e `tools/scripts/verify_aos_json_c14n_1.py`):** reutilizam diretamente a tabela existente `docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json` (`SHA-256 = 110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`, digest escalar `ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1` = `5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558`) por meio de `Ucd18NfcEngine.load_verified(...)`. É **estritamente proibido** criar uma segunda tabela UCD para o perfil CBOR.
   - **Isolamento de legado preservado:** `USF-CANON-1` (`crates/arkhe-usf/src/canonical.rs`) permanece isolado e inalterado para consumidores legados que dependem de auto-normalização.

### Decisão 3 — Enquadramento Binário `ARKHEIPC` e Domínio Criptográfico de Frame

O transporte poliglota `ARKHEIPC` v1 define o layout binário determinístico no artefato de transporte `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` (restrito exclusivamente a `arkheipc_117b` e `PL-NEG-001..016`, sem vetores `CBOR-V*`/`CBOR-N*` duplicados):

- **Cabeçalho fixo (`header`, 48 bytes):**
  - `[0..8]` (8B): magic ASCII exato `"ARKHEIPC"` (`41524b4845495043`)
  - `[8..10]` (2B, `U16BE`): `protocol_version = 1`
  - `[10..12]` (2B, `U16BE`): `flags = 0` (bits reservados devem ser zero)
  - `[12..16]` (4B, `U32BE`): `payload_len` (tamanho exato em bytes do payload CBOR)
  - `[16..24]` (8B, `U64BE`): `frame_seq` (sequência monotônica)
  - `[24..40]` (16B): `correlation_id` (`id128` bruto)
  - `[40..48]` (8B, `U64BE`): `timestamp_ms` (epoch Unix em milissegundos)
- **Payload (`payload`, `payload_len` bytes):** documento válido em `ARKHE-CBOR-C14N-1` (no vetor dourado de 117 bytes do corpus, exatamente 37 bytes).
- **Trailer de integridade (`frame_digest`, 32 bytes):**
  ```text
  frame_digest = SHA-256("ARKHE:POLYGLOT:FRAME:V1\x00" || header || payload)
  ```
  - Domínio ASCII exato com terminador nulo `0x00`: `41524b48453a504f4c59474c4f543a4652414d453a563100` (24 bytes).
  - Tamanho total do vetor dourado `ARKHEIPC` no corpus: `48 + 37 + 32 = 117 bytes`.

### Decisão 4 — Golden Vectors de Referência e Disciplina Epistêmica do Corpus

1. **Golden vectors de referência da etapa inicial (`docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json`):** protegidos por asserção executável de hash SHA-256 em `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_adr_arkhe_polyglot_c14n_001_golden_vectors_sha256_guard`:

| Vetor | Perfil | Tamanho Exato | SHA-256 dos Bytes Brutos | Detalhes de Integridade |
| :--- | :--- | :--- | :--- | :--- |
| `arkheipc_117b` | `ARKHEIPC` | `117` bytes | `9a71b5b36c7747a71a2328acabfdc59018970531e67aff973e868cf2435adbdd` | Cabeçalho fixo 52B (`ARKHEIPC`, v1, `profile_code = 1`, flags `0x00000001 = NFC_STRICT_18_0_0`, `payload_len = 65`) + payload DetCBOR 65B (`payload_sha256 = 01d36028e4e1668b49470b86ac91a6323527501c6e88c7ddddec2e53ea93ae4d`) contendo sonda NFC `"ação"` |
| `arkhe_cbor_c14n_1_289b` | `ARKHE-CBOR-C14N-1` | `289` bytes | `644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015` | Mapa DetCBOR RFC 8949 §4.2.1 com 13 chaves inteiras ordenadas (`0..10`, `-1`, `-8`), sondas NFC `"café"`, `"ação"`, `"verificação"`, `id128`, `ucd_18_table_sha256`, `aos_core_cddl_sha256` e mapa aninhado |

2. **Fonte Única da Verdade (SSOT) do Corpus CBOR e Diferimento Histórico (`DEFERRED_TO_PR_2`):** na etapa inicial (PR #1), os conjuntos `CBOR-N001..N011` e `PL-NEG-001..016` foram registrados como `DEFERRED_TO_PR_2` no catálogo `arkhe-polyglot-c14n-001-golden-vectors.json`. Após a reconciliação normativa:
   - Todos os vetores CBOR (`CBOR-V001..V015` e `CBOR-N001..N019`, preservando os 34 SHA-256 espelhados nos 5 repositórios) residem **exclusivamente** em `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/manifest.json` (`FIXTURE_PACKAGE_DRAFT`, `PARSERS_NOT_AUTHORIZED = true`, `IMPLEMENTATION_NOT_AUTHORIZED = true`);
   - Os vetores negativos de enquadramento `ARKHEIPC` (`PL-NEG-001..016`) e o vetor dourado `arkheipc_117b` residem exclusivamente em `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json`, sem qualquer duplicação de `CBOR-V*` ou `CBOR-N*`.
3. **Rótulo epistêmico obrigatório:** as 34 fixtures do pacote oficial (`CBOR-V001..V015`, `CBOR-N001..N019`) mantêm **`FIXTURE_PACKAGE_DRAFT`** com `PARSERS_NOT_AUTHORIZED = true` e `IMPLEMENTATION_NOT_AUTHORIZED = true`, e os vetores de referência (`arkhe-polyglot-c14n-001-golden-vectors.json` e `PL-NEG-001..016`) mantêm **`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED`** até confirmação cruzada em pelo menos **2 verificadores independentes** (Rust `arkhe-usf` + Python `scripts/verify_aos_core_conformance.py`) e encerramento formal de governança (`FREEZE_NOT_AUTHORIZED`).

---

## 3. Consequências e Guardrails Mecânicos

- **Positivas:** elimina divergência de normalização Unicode entre fronteiras JSON e CBOR; evita duplicação de tabelas UCD no repositório (`docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`, `sha256 = 110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`); garante que qualquer consumidor `ARKHE-CBOR-C14N-1` aceite nativamente payloads `AOS-CBOR-C14N-1` com paridade byte a byte.
- **Restrições operacionais:** implementações em Python não podem depender de `unicodedata.normalize` da biblioteca padrão para validação NFC sem verificação contra `AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`, pois a versão Unicode embutida no interpretador Python varia entre releases (por exemplo, Python 3.12 embute Unicode 15.1.0, divergindo do pin normativo `18.0.0`).
- **Guardrails executáveis:**
  - `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_adr_arkhe_polyglot_c14n_001_golden_vectors_sha256_guard` valida a presença deste ADR, do catálogo de golden vectors, os tamanhos exatos (`117` e `289`) e a igualdade exata dos hashes SHA-256.
  - `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs` valida a integridade dos 34 SHA-256 em `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/manifest.json`, os golden vectors de referência e proíbe (*fail-closed*) IDs duplicados ou contraditórios entre artefatos de vetores em `docs/contracts/vectors/`.
  - `crates/arkhe-usf/tests/aos_core_conformance.rs` e `scripts/verify_aos_core_conformance.py` consomem exclusivamente `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1/manifest.json` para `CBOR-V001..V015` e `CBOR-N001..N019` (respeitando `CBOR-N018` em `schema_profile_validation`) e `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` exclusivamente para `ARKHEIPC` (`arkheipc_117b` e `PL-NEG-001..016`).
- **Preservação do Gate G0:** nenhum arquivo de `AOS-CBOR-C14N-1` (`aos-core-v0.1.cddl`, `aos-cp-vectors-v0.1.json`, `aos-cp-fixtures-v0.1.json`) é alterado por este ADR.
