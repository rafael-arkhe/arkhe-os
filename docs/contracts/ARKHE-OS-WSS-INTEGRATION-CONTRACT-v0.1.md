# Contrato de Integração WSS e WS-Security — `ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **`status`:** `SPECIFIED_DRAFT`
> - **`IMPLEMENTATION`:** `NOT_AUTHORIZED` (`IMPLEMENTATION = NOT_AUTHORIZED`)
> - **`FREEZE`:** `NOT_AUTHORIZED` (`FREEZE = NOT_AUTHORIZED`)
> - **`pqc_transition_policy`:** `"AOS-PQC-TRANSITION-POLICY-v0.1"` (vínculo normativo aditivo: corte `2028-01-01`, perfis alvo `HYBRID_ED25519_ML_DSA_65` / `ML-DSA-65` (`ML_DSA_65`), mantendo `WSS-I01..WSS-I12` e `WSS-INT-I01..WSS-INT-I08` intactos no Gate `G0`)
> - **Bloqueio normativo:** toda implementação de transporte (`tokio-tungstenite` ou adaptadores de rede) permanece bloqueada até o fechamento formal do **Gate G0**.
> - **Fronteira de autoridade:** `AOS-WSS-ENDPOINT-REGISTRY-v0.1` reside **estritamente fora do `Authority Plane`**.

---

## 1. Princípio Arquitetural Obrigatório

**Conexão segura ≠ autorização.**

Nem `WS-Security` (SOAP/XML), nem WebSocket Secure (`wss://`), nem endpoints Web3 (`libp2p/IPFS`, `HashTree/Nostr`, `RPC WSS`, `Filecoin`, `REST`, `gRPC`) substituem os contratos centrais do Arkhe-OS (`QxJMbpE1lR0`):

1. **Transporte não é autoridade:** um canal TLS 1.3 ou um cabeçalho `WS-Security` válido **nunca** substitui `AOS-AUTH-001` (`COSE_Sign1` Ed25519 puro com External AAD `ARKHE-AOS-AUTH-001-v1`).
2. **Entrega confiável ≠ execução comprovada:** `HTTP 200`, `WSS ACK`, `gRPC OK` ou *frame* entregue ao *socket* **nunca** equivalem a efeito concluído (`ACKNOWLEDGED` ≠ `UNCONFIRMED` ≠ `COMPLETED` em `AOS-EFFECT-001`).
3. **Reconexão ≠ recuperação comprovada:** restabelecer uma sessão WebSocket ou realizar *failover* para outro endpoint **nunca** equivale a recuperação comprovada nem autoriza reenvio cego (`AOS-RECOVERY-001`).

---

## 2. Invariantes de Transporte e Protocolo (`WSS-I01..WSS-I12`)

| ID | Invariante Normativo | Regra *Fail-Closed* |
| --- | --- | --- |
| `WSS-I01` | **Conexão segura ≠ autorização:** TLS/WSS protege o canal de transporte, mas não concede autoridade operacional nem substitui `AOS-AUTH-001`. | Qualquer tentativa de derivar decisão `ALLOW` apenas de sessão TLS/WSS deve falhar fechada (`DENY`). |
| `WSS-I02` | **Proibição de conversão implícita `https://` → `wss://`:** URLs HTTP/HTTPS nunca podem ser reescritas automaticamente para `wss://`. | Qualquer entrada marcada com conversão implícita ou esquema `https://`/`http://`/`ws://` em slot `wss_uri` é rejeitada. |
| `WSS-I03` | **Separação estrita de taxonomia de endereços:** URIs `wss://host/path`, multiaddresses `libp2p` (`/dnsaddr/.../tcp/.../wss/p2p/...`) e gateways HTTP IPFS (`ipfs.io`, `dweb.link`, `delegated-ipfs.dev`) ocupam slots disjuntos e não intercambiáveis. | Misturar multiaddress `libp2p` ou gateway HTTP IPFS em slot `wss_uri` falha fechado. |
| `WSS-I04` | **TLS obrigatório sem downgrade:** todo endpoint `wss_uri` exige TLS 1.3+ com verificação estrita de cadeia PKI, SNI e hostname; `ws://` em texto claro é proibido fora de *harness* isolado de teste local. | Downgrade para `ws://` ou certificado inválido encerra a sessão imediatamente. |
| `WSS-I05` | **Separação de identidades observadas:** identidade TLS (certificado/SNI), identidade do provedor/operador e identidade de protocolo/nó (ex.: CometBFT `node_id`, `peer_id` `libp2p`, chave pública de *relay*) são campos independentes e iniciam como `NOT_OBSERVED`. | Nunca inferir identidade de nó ou operador a partir do CN/SAN do certificado TLS. |
| `WSS-I06` | **Isolamento do registro fora do `Authority Plane`:** `AOS-WSS-ENDPOINT-REGISTRY-v0.1` é um catálogo de transporte e descoberta com `authority_plane_member = false` em todas as entradas. | Qualquer entrada com `authority_plane_member = true` é rejeitada pelo validador consumidor. |
| `WSS-I07` | **Teto epistêmico de estado inicial:** nenhum endpoint recém-descoberto pode ingressar no registro em estado superior a `DISCOVERED`, `DOCUMENTED`, `DIRECTORY_LISTED` ou `SCANNER_LISTED`. | Entradas iniciais em `TRANSPORT_VERIFIED`..`CONFORMANCE_VERIFIED` sem evidência das 3 camadas falham fechadas. |
| `WSS-I08` | **Homologação em 3 camadas obrigatórias:** promoção para `CONFORMANCE_VERIFIED` exige veredito `PASS` simultâneo nas camadas **A (Transporte) + B (Protocolo) + C (Contratos Arkhe)** de `AOS-WSS-ENDPOINT-CONFORMANCE-v0.1`. | Promoção parcial (apenas Transporte ou apenas Transporte+Protocolo) é bloqueada. |
| `WSS-I09` | **Identificação explícita de cadeia/rede:** endpoints RPC de redes blockchain (`juno-1`, `filecoin-mainnet`) devem declarar `chain_id` explícito e verificável antes de qualquer uso operacional. | Divergência ou ausência de `chain_id` rebaixa o endpoint para `QUARANTINED`. |
| `WSS-I10` | **Limites de *frame*, *backpressure* e *timeouts* determinísticos:** toda conexão WSS aplica limites finitos de tamanho de mensagem, taxa e *heartbeat* sem alocação ilimitada. | Excesso de tamanho, *frame* malformado ou *timeout* encerra o canal sem promover estado de efeito. |
| `WSS-I11` | **Sondas de homologação somente leitura:** a verificação de conformidade de endpoints Web3 (`libp2p/IPFS`, `HashTree/Nostr`, `RPC WSS`, `Filecoin`) executa exclusivamente consultas somente leitura sem mutação de estado (`JNO-I09`). | Qualquer tentativa de envio de transação durante homologação é proibida. |
| `WSS-I12` | **Evidência reproduzível e degradação conservadora:** toda transição de estado no registro exige evidência auditável; falhas ou inconsistências rebaixam o endpoint de forma conservadora para `DEGRADED`, `UNAVAILABLE`, `REVOKED` ou `QUARANTINED`. | Nenhuma promoção implícita ou silenciosa é permitida (`JNO-I05`, `JNO-I06`). |

---

## 3. Invariantes de Integração com Contratos Centrais do Arkhe-OS (`WSS-INT-I01..WSS-INT-I08`)

| ID | Invariante de Integração | Contrato Central Vinculado |
| --- | --- | --- |
| `WSS-INT-I01` | **Proibição de substituição de capability:** sessões `wss://` ou cabeçalhos `WS-Security` nunca substituem `aos-cose-sign1` (`AOS-AUTH-001`, Ed25519 puro, External AAD `ARKHE-AOS-AUTH-001-v1`). | `AOS-AUTH-001` |
| `WSS-INT-I02` | **Proibição de tradução de capability Arkhe em SAML/`UsernameToken`:** adaptadores SOAP/WS-Security externos (Apache WSS4J / Apache CXF) operam estritamente na borda de interoperabilidade legada e **jamais** convertem uma capability Arkhe em asserção SAML ou `UsernameToken`, nem promovem SAML/`UsernameToken` a capability interna. | `AOS-AUTH-001` |
| `WSS-INT-I03` | **Proteção contra *replay* e monotonicidade de revogação:** toda mensagem que acione efeito externo via adaptador WSS preserva `nonce`, `monotonic_deadline_ns` e `RevocationState (revocation_epoch, sequence)`. | `AOS-AUTH-001` |
| `WSS-INT-I04` | **Proibição de promoção `ACKNOWLEDGED` → `COMPLETED`:** confirmação de recebimento no transporte (`WSS ACK`, `HTTP 200`, `gRPC OK`) registra no máximo `ACKNOWLEDGED` ou `UNCONFIRMED`; promoção para `COMPLETED` exige integralmente `C1–C11`. | `AOS-EFFECT-001` |
| `WSS-INT-I05` | **Preservação de `UNCONFIRMED` sob queda ou *timeout*:** queda de *socket* WSS, *reset* TLS ou *timeout* nunca promovem efeito para `FAILED` nem para `COMPLETED`; o registro permanece `UNCONFIRMED` até prova `F1–F7` ou `C1–C11`. | `AOS-EFFECT-001` / `AOS-RECOVERY-001` |
| `WSS-INT-I06` | **Reconexão e *failover* sem reenvio cego:** *failover* entre endpoints do registro nunca dispara *retry* automático em efeitos `NON_IDEMPOTENT`; a reconciliação segue o algoritmo `R0–R8` com `idempotency-scope` completo. | `AOS-RECOVERY-001` |
| `WSS-INT-I07` | **Alinhamento com a fronteira Juno (`AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1`):** endpoints `juno-1` (`JNO-WSS-001`: `wss://juno-rpc.publicnode.com/websocket`) respeitam `JNO-I01..I10`, o inventário inicial de 32 registros (`quO1ufKo6Ls`) e a comparação independente entre múltiplos provedores. | `AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1` |
| `WSS-INT-I08` | **Bloqueio de dependências Cargo até o Gate G0:** nenhuma dependência de transporte (`tokio-tungstenite` ou equivalente) é adicionada ao workspace Cargo enquanto `IMPLEMENTATION = NOT_AUTHORIZED` e `FREEZE = NOT_AUTHORIZED`. | Governança Gate G0 (`QxJMbpE1lR0`) |

---

## 4. Adaptadores SOAP / WS-Security Externos (Apache WSS4J / Apache CXF)

Quando o Arkhe-OS precisar interoperar com sistemas corporativos ou governamentais legados que exijam SOAP com `WS-Security` (via **Apache WSS4J** ou **Apache CXF**):

1. O adaptador atua exclusivamente como **tradutor de transporte/envelope na borda externa**, fora do `Authority Plane` e fora do núcleo `arkhe-os-core`.
2. **Regra estrita de não conversão de autoridade (`WSS-INT-I02`):**
   - Uma capability interna do Arkhe-OS (`AOS-AUTH-001`, `COSE_Sign1` Ed25519) **nunca** é convertida em token `SAML` ou `UsernameToken` do `WS-Security`.
   - Credenciais externas (`UsernameToken`, `X.509 BinarySecurityToken`, asserção `SAML` validada pelo WSS4J/CXF) **nunca** concedem autoridade interna no Arkhe-OS; servem apenas como evidência de identidade externa autenticada na borda, sujeita à avaliação independente pela `Capability Authority` (`AOS-AUTH-001`).
3. O retorno SOAP `HTTP 200` ou `WS-ReliableMessaging ACK` obedece integralmente à regra `ACKNOWLEDGED` ≠ `UNCONFIRMED` ≠ `COMPLETED` (`WSS-INT-I04`).

---

## 5. Catálogo `AOS-WSS-ENDPOINT-REGISTRY-v0.1` e Separação de Endereços

O arquivo canônico `docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json` define:

- **Esquema fechado de 12 estados:** `DISCOVERED`, `DOCUMENTED`, `TRANSPORT_VERIFIED`, `PROTOCOL_VERIFIED`, `CHAIN_ID_VERIFIED`, `IDENTITY_VERIFIED`, `CONSISTENCY_VERIFIED`, `CONFORMANCE_VERIFIED`, `DEGRADED`, `UNAVAILABLE`, `REVOKED`, `QUARANTINED`.
- **Teto inicial:** todo endpoint entra em `DISCOVERED` ou `DOCUMENTED` (com origem de descoberta `DOCUMENTED`, `DIRECTORY_LISTED` ou `SCANNER_LISTED`), `authority_plane_member = false` e identidades (`tls_identity`, `provider_identity`, `protocol_identity`) iniciadas como `NOT_OBSERVED`.
- **4 fontes Web3 priorizadas:**
  1. **`libp2p/IPFS`:** multiaddress `libp2p` em `libp2p_multiaddr` e gateways HTTP IPFS (`https://ipfs.io`, `https://dweb.link`, `https://delegated-ipfs.dev`) em `ipfs_http_gateway` — nunca em `wss_uri`.
  2. **`HashTree/Nostr`:** relays `wss://host/path` explícitos em `wss_uri`.
  3. **`RPC WSS` (incluindo `juno-1`):** `JNO-WSS-001` (`wss://juno-rpc.publicnode.com/websocket`, `chain_id = juno-1`) vinculado à fronteira `AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1` (`quO1ufKo6Ls`) e `QxJMbpE1lR0`.
  4. **`Filecoin`:** endpoint RPC WSS Lotus (`wss://api.node.glif.io/rpc/v1`, `chain_id = filecoin-mainnet`) em `wss_uri`.

---

## 6. Perfil de Homologação em 3 Camadas (`AOS-WSS-ENDPOINT-CONFORMANCE-v0.1`)

Nenhum endpoint pode atingir `CONFORMANCE_VERIFIED` sem evidência `PASS` simultânea nas três camadas abaixo:

1. **Camada A — Transporte (`layer_a_transport`):** handshake TLS 1.3+, validação de cadeia PKI/SNI, upgrade WebSocket RFC 6455 explícito, ausência de downgrade `ws://`, ausência de conversão implícita `https:// -> wss://`, limites de *frame* e encerramento limpo.
2. **Camada B — Protocolo (`layer_b_protocol`):** conformidade do protocolo declarado (`libp2p`, `Nostr/HashTree`, `CometBFT JSON-RPC`, `Filecoin Lotus JSON-RPC`), confirmação explícita de `chain_id` quando aplicável, separação de identidades (`JNO-I02`) e sondas estritamente somente leitura (`JNO-I09`).
3. **Camada C — Contratos Arkhe (`layer_c_arkhe_contracts`):** validação *fail-closed* de `AOS-AUTH-001` (`AUTH`), rejeição de *replay* (`replay`), proibição de promoção `ACK` → `COMPLETED` (`ACK`), preservação de `UNCONFIRMED` sob falha (`UNCONFIRMED`) e *failover* sem reenvio cego (`failover` / `AOS-RECOVERY-001`).

### 6.1 Vínculo Normativo de Transição PQC (`AOS-PQC-TRANSITION-POLICY-v0.1`, corte `2028-01-01`)

Sem alterar os contratos ou vetores canônicos do Gate `G0` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e preservando integralmente `SPECIFIED_DRAFT`, `IMPLEMENTATION = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`) e `authority_plane_member = false`:

1. **Política Vinculada:** envelopes criptográficos de borda e artefatos da Camada C obedecem de forma *fail-closed* à política **`AOS-PQC-TRANSITION-POLICY-v0.1`** (`docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, `NIST Catalog v0.1.0`, data de corte **`2028-01-01`** / `2028-01-01T00:00:00Z`).
2. **Perfis Fechados Explícitos:** o conjunto fechado de perfis de assinatura alinhado a `AOS-JSON-C14N-1-PROFILE.json` é exclusivamente:
   - `ED25519` (`deprecated` até `2027-12-31`; `disallowed` para operação `sign` a partir de `2028-01-01`, código `ED25519_SIGN_DISALLOWED_POST_2028`; `verify` pós-corte restrito a `legacy-use` com `legacy-provenance` pré-corte);
   - `HYBRID_ED25519_ML_DSA_65` (`Ed25519 + ML-DSA-65`, política `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`);
   - `ML_DSA_65` (`ML-DSA-65`, FIPS 204).
3. **Separação de Fronteira:** a migração PQC na borda WSS **não** transfere autoridade ao transporte (`Conexão segura ≠ autorização`, `WSS-I01`, `WSS-INT-I01`).

---

## 7. Verificação Consumidora *Fail-Closed*

Este contrato e o registro `docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json` são validados automaticamente por:

- `crates/arkhe-usf/tests/schema_f1_contracts.rs::test_aos_wss_integration_contract_and_endpoint_registry_separation`

Se qualquer um dos artefatos for removido, se houver conversão implícita de `https://` em `wss://`, se um multiaddress `libp2p` ou gateway HTTP IPFS for misturado em `wss_uri`, se uma entrada declarar `authority_plane_member = true`, se `ACKNOWLEDGED` for promovido para `COMPLETED` ou se `CONFORMANCE_VERIFIED` for declarado sem evidência das 3 camadas A+B+C, o teste consumidor falha imediatamente.
