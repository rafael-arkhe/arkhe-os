# ADR-ARKHE-POLYGLOT-C14N-001: Reconciliação Única entre `ARKHE-CBOR-C14N-1`, `AOS-CBOR-C14N-1` e `AOS-JSON-C14N-1`

- **Status:** Aceito (Gate de Conformidade Poliglota v0.1; vetores em `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED`; `FREEZE_NOT_AUTHORIZED`)
- **Data:** 2026-12-30
- **Escopo:** `rafael-arkhe/arkhe-os` (`docs/contracts/`, `crates/arkhe-usf/`, `scripts/verify_aos_core_conformance.py`, `tools/scripts/verify_aos_json_c14n_1.py`)
- **Corpus Normativo Associado:** `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` (`ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1`)

---

## 1. Contexto

O ecossistema `arkhe-os` opera com três perfis de canonicalização determinística em fronteiras distintas:

1. **`AOS-CBOR-C14N-1`** (`docs/contracts/aos-core-v0.1.cddl`): perfil CBOR determinístico estrito (RFC 8949 §4.2.1) com chaves de mapa exclusivamente inteiras numéricas, utilizado nos contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e envelopes `COSE_Sign1`.
2. **`ARKHE-CBOR-C14N-1`** (`ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1`): perfil CBOR determinístico poliglota utilizado em fronteiras interlinguagem e transporte binário `ARKHEIPC` entre serviços Rust, Python e consumidores externos.
3. **`AOS-JSON-C14N-1`** (`docs/contracts/AOS-JSON-C14N-1-PROFILE.json`): perfil JSON determinístico baseado em RFC 8785 (JCS) + RFC 7493 (I-JSON) + Unicode `18.0.0` NFC estrito (`REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`) para manifestos de adaptadores UCF.

Sem uma decisão arquitetural única (ADR), duas ambiguidades ameaçavam criar *split-brain* entre implementações independentes:

- **Ambiguidade de hierarquia CBOR:** a relação formal entre `ARKHE-CBOR-C14N-1` e `AOS-CBOR-C14N-1` precisava ser explicitada para garantir que payloads válidos de contratos centrais (`AOS-CBOR-C14N-1`) nunca divirjam quando encapsulados em envelopes poliglotas (`ARKHE-CBOR-C14N-1`).
- **Divergência de versão Unicode NFC (`15.1.0` vs `18.0.0`):** rascunhos anteriores da especificação poliglota citavam Unicode `15.1.0` NFC, enquanto `AOS-JSON-C14N-1` já fixa e verifica criptograficamente Unicode `18.0.0` NFC em Rust (`unicode-normalization =0.1.26`) e Python (`docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`). Manter duas versões Unicode distintas (ou duas tabelas UCD duplicadas) quebraria a paridade determinística entre fronteiras CBOR e JSON para caracteres combinantes introduzidos após Unicode 15.1.0 (como a sonda `U+05C8`/`U+05C9`).

---

## 2. Decisões Normativas

### Decisão 1 — Relação de Inclusão Estrita: `ARKHE-CBOR-C14N-1` ⊇ `AOS-CBOR-C14N-1`

Estabelece-se formalmente que **`ARKHE-CBOR-C14N-1` é um superconjunto estrito de `AOS-CBOR-C14N-1`**:

| Regra Determinística | `AOS-CBOR-C14N-1` (Subconjunto Central) | `ARKHE-CBOR-C14N-1` (Superconjunto Poliglota) |
| :--- | :--- | :--- |
| Codificação base | RFC 8949 *core deterministic encoding* (§4.2.1) | RFC 8949 *core deterministic encoding* (§4.2.1) |
| Inteiros (`major 0 / 1`) | Forma mínima obrigatória (`0..23` inline, `24..255` 1B, etc.) | Forma mínima obrigatória (idêntico) |
| `indefinite-length` (`ai = 31`) | Proibido (*fail-closed*) | Proibido (*fail-closed*) |
| Ponto flutuante (`float16/32/64`, `NaN`, `±Inf`) | Proibido (*fail-closed*) | Proibido (*fail-closed*) |
| Tags CBOR (`major 6`) | Proibidas (*fail-closed*) | Proibidas (*fail-closed*) |
| Strings UTF-8 (`tstr`, `major 3`) | UTF-8 válido + **Unicode `18.0.0` NFC** (*fail-closed*) | UTF-8 válido + **Unicode `18.0.0` NFC** (*fail-closed*) |
| Chaves de mapa (`major 5`) | Exclusivamente inteiros (`int`), nunca `bool` | Inteiros (`int`) **e/ou** strings `tstr` em UTF-8 NFC estrito, nunca `bool` |
| Ordenação de chaves de mapa | Ordem lexicográfica unsigned dos **bytes CBOR codificados** | Ordem lexicográfica unsigned dos **bytes CBOR codificados** |
| Chaves duplicadas / fora de ordem | Proibidas (*fail-closed*) | Proibidas (*fail-closed*) |
| `bool` em campo inteiro | Proibido (*fail-closed*, incluindo rejeição explícita em Python onde `isinstance(True, int)` é `True`) | Proibido (*fail-closed*) |
| Igualdade de reserialização | Obrigatória byte a byte (*round-trip*) | Obrigatória byte a byte (*round-trip*) |

**Garantia de inclusão:** toda sequência de bytes aceita por `AOS-CBOR-C14N-1` é automaticamente aceita por `ARKHE-CBOR-C14N-1` e produz representação canônica idêntica byte a byte. Contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) continuam impondo a restrição adicional de chaves exclusivamente inteiras.

### Decisão 2 — Política Única de Versão Unicode NFC (`18.0.0`, revogando `15.1.0`) sem Duplicação de Tabela

Resolve-se explicitamente o conflito **`15.1.0` vs `18.0.0`**:

1. **Versão única pinada:** `ARKHE-CBOR-C14N-1`, `AOS-CBOR-C14N-1` e `AOS-JSON-C14N-1` compartilham obrigatoriamente **Unicode `18.0.0` NFC** (UAX #15).
2. **Revogação de `15.1.0`:** qualquer referência a Unicode `15.1.0` em rascunhos poliglotas fica revogada. Não é permitido auto-normalizar entradas; o modo obrigatório em todos os perfis é **`REJECT_NON_NFC_NEVER_AUTO_NORMALIZE`**.
3. **Fonte Única da Verdade (SSOT) — Proibição de Tabela Duplicada:**
   - **Consumidores Rust (`arkhe-usf`):** utilizam `unicode-normalization =0.1.26` com asserção em tempo de compilação `unicode_normalization::UNICODE_VERSION == (18, 0, 0)` e `tables_rs_sha256 = 950e75c9512eb70a42457bf854ac6a2a26645cc3e80572f21404d3a4427663f3`.
   - **Consumidores Python (`scripts/verify_aos_core_conformance.py` e `tools/scripts/verify_aos_json_c14n_1.py`):** reutilizam diretamente a tabela existente `docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json` (`SHA-256 = 110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9`, digest escalar `5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558`) por meio de `Ucd18NfcEngine.load_verified(...)`. É **estritamente proibido** criar uma segunda tabela UCD para o perfil CBOR.

### Decisão 3 — Enquadramento Binário `ARKHEIPC` e Domínio Criptográfico de Frame

O transporte poliglota `ARKHEIPC` v1 utiliza o layout binário determinístico:

- **Cabeçalho fixo (`header`, 48 bytes):**
  - `[0..8]` (8B): magic ASCII exato `"ARKHEIPC"` (`41524b4845495043`)
  - `[8..10]` (2B, `U16BE`): `protocol_version = 1`
  - `[10..12]` (2B, `U16BE`): `flags = 0` (bits reservados devem ser zero)
  - `[12..16]` (4B, `U32BE`): `payload_len` (tamanho exato em bytes do payload CBOR)
  - `[16..24]` (8B, `U64BE`): `frame_seq` (sequência monotônica)
  - `[24..40]` (16B): `correlation_id` (`id128` bruto)
  - `[40..48]` (8B, `U64BE`): `timestamp_ms` (epoch Unix em milissegundos)
- **Payload (`payload`, `payload_len` bytes):** documento válido em `ARKHE-CBOR-C14N-1` (no vetor dourado de 117 bytes, exatamente 37 bytes).
- **Trailer de integridade (`frame_digest`, 32 bytes):**
  ```text
  frame_digest = SHA-256("ARKHE:POLYGLOT:FRAME:V1\x00" || header || payload)
  ```
  - Domínio ASCII exato com terminador nulo `0x00`: `41524b48453a504f4c59474c4f543a4652414d453a563100` (24 bytes).
  - Tamanho total do vetor dourado `ARKHEIPC`: `48 + 37 + 32 = 117 bytes`.

### Decisão 4 — Disciplina Epistêmica do Corpus

Todos os vetores (`CBOR-V001..V012`, `CBOR-N001..N011`, vetor dourado `ARKHE-CBOR-C14N-1` de 289 bytes, vetor dourado `ARKHEIPC` de 117 bytes e negativos `PL-NEG-001..016`) publicados em `docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json` permanecem explicitamente rotulados como **`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED`** até confirmação cruzada em pelo menos **2 verificadores independentes** (Rust `arkhe-usf` + Python `scripts/verify_aos_core_conformance.py`) e encerramento formal de governança (`FREEZE_NOT_AUTHORIZED`).

---

## 3. Consequências

- **Positivas:** elimina divergência de normalização Unicode entre fronteiras JSON e CBOR; evita duplicação de tabelas UCD no repositório; garante que qualquer consumidor `ARKHE-CBOR-C14N-1` aceite nativamente payloads `AOS-CBOR-C14N-1` com paridade byte a byte.
- **Restrições operacionais:** implementações em Python não podem depender de `unicodedata.normalize` da biblioteca padrão para validação NFC sem verificação contra `AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json`, pois a versão Unicode embutida no interpretador Python varia entre releases (por exemplo, Python 3.12 embute Unicode 15.1.0, divergindo do pin normativo `18.0.0`).
