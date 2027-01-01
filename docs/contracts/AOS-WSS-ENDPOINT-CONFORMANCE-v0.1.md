# Contrato Normativo de Homologação de Endpoints WSS — `AOS-WSS-ENDPOINT-CONFORMANCE-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **`contract_id`:** `AOS-WSS-ENDPOINT-CONFORMANCE-v0.1`
> - **`status`:** `SPECIFIED_DRAFT`
> - **`IMPLEMENTATION`:** `NOT_AUTHORIZED` (`IMPLEMENTATION = NOT_AUTHORIZED`)
> - **`FREEZE`:** `NOT_AUTHORIZED` (`FREEZE = NOT_AUTHORIZED`)
> - **`pqc_transition_policy`:** `"AOS-PQC-TRANSITION-POLICY-v0.1"` (vínculo normativo aditivo: corte NIST `2028-01-01`, perfis alvo `HYBRID_ED25519_ML_DSA_65` / `ML-DSA-65` (`ML_DSA_65`), mantendo `WSS-I01..WSS-I12`, `WSS-INT-I01..WSS-INT-I08` e os vetores do Gate `G0` intactos)
> - **`authority_plane_member`:** `false` (estritamente **fora do `Authority Plane`**)
> - **Bloqueio normativo:** nenhuma biblioteca de transporte WSS (`tokio-tungstenite` ou equivalente) nem envio de transações externas é autorizado enquanto o **Gate G0** permanecer aberto.
> - **Catálogo vinculado:** [`docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json`](./AOS-WSS-ENDPOINT-REGISTRY-v0.1.json)
> - **Contratos irmãos:** [`docs/contracts/ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md`](./ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md) e `AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1`.

---

## 1. Princípio Arquitetural Obrigatório

Este contrato governa a homologação determinística e *fail-closed* de endpoints WebSocket Secure (`wss://`) e transportes Web3 correlatos consumidos pelo Arkhe-OS. A trava arquitetural abaixo é inegociável em todas as camadas:

- **Conexão segura ≠ autorização:** um canal TLS 1.3 válido, um handshake WebSocket RFC 6455 aprovado ou um cabeçalho `WS-Security` **nunca** concedem autoridade operacional nem substituem `AOS-AUTH-001` (`COSE_Sign1` Ed25519 puro com External AAD `ARKHE-AOS-AUTH-001-v1`).
- **Entrega confiável ≠ execução comprovada:** `HTTP 200`, `WSS ACK`, `gRPC OK` ou confirmação de entrega no *socket* **nunca** comprovam finalização de efeito (`ACK != COMPLETED`; `ACKNOWLEDGED ≠ UNCONFIRMED ≠ COMPLETED` em `AOS-EFFECT-001`).
- **Reconexão ≠ recuperação comprovada:** reconectar um canal WebSocket ou realizar *failover* para outro provedor no catálogo **nunca** comprova recuperação nem autoriza reenvio cego em efeitos `NON_IDEMPOTENT` (`AOS-RECOVERY-001`).

---

## 2. Vínculo com `AOS-WSS-ENDPOINT-REGISTRY-v0.1.json` e Isolamento do `Authority Plane`

Todo endpoint submetido à homologação deve constar no catálogo fechado `docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json` com as seguintes garantias *fail-closed*:

1. **Fora do `Authority Plane`:** tanto `authority_boundary.authority_plane_member` quanto `endpoints[*].authority_plane_member` devem ser estritamente `false`, com `grants_authority = false` e `transport_is_authority = false`.
2. **Teto epistêmico inicial:** todo registro recém-descoberto ingressa exclusivamente em `DISCOVERED`, `DOCUMENTED`, `DIRECTORY_LISTED`, `SCANNER_LISTED` ou `UNVERIFIED`.
3. **Identidades inicialmente `NOT_OBSERVED`:** os três campos independentes de identidade (`tls_certificate_identity`, `provider_identity` e `protocol_peer_identity`) devem iniciar estritamente em `NOT_OBSERVED` (`epistemic_gates.default_identity_state = "NOT_OBSERVED"`). Qualquer promoção inicial sem evidência verificável falha fechado (`WSS-I07`).
4. **Separação estrita de taxonomia e proibição de conversão implícita:** URIs `wss://host/path` (`wss_uri`), multiaddresses `libp2p` (`libp2p_multiaddr`) e gateways HTTP/HTTPS IPFS (`ipfs_http_gateway`) ocupam classes disjuntas e não intercambiáveis. Conversão automática `https://` -> `wss://` é estritamente proibida (`auto_https_to_wss_conversion_allowed = false`, `WSS-I03`).
5. **Zero credenciais hardcoded:** URIs, cabeçalhos e *fixtures* não podem embutir API keys, tokens `Bearer` ou `user:pass@host` (`WSS-I09`).

---

## 3. Homologação em 3 Camadas Obrigatórias (`A + B + C`)

Nenhum endpoint pode ser promovido a `CONFORMANCE_VERIFIED` sem obter veredito **`PASS` simultâneo** nas três camadas abaixo, validado por verificador independente (`verifier_identity != executor_identity`). Promoção parcial (apenas Camada A, ou apenas Camada A + Camada B) falha fechado (`ERR_WSS_PARTIAL_LAYER_PROMOTION`).

### 3.1 Camada A — Transporte (`layer_a_transport`: TLS, Handshake e Peer ID)

A Camada A valida exclusivamente a integridade e o isolamento do canal de transporte, sem conceder autoridade:

| Controle | Requisito Normativo | Ação *Fail-Closed* |
| --- | --- | --- |
| **TLS obrigatório** | Exigir TLS 1.3 (`TLSv1.3`) com validação estrita de cadeia PKI, SNI e hostname; proibir `ws://`, `http://` e gRPC plaintext `h2c`. | Downgrade TLS ou esquema sem TLS encerra a sessão (`ERR_WSS_TLS_DOWNGRADE_OR_MISSING` / `NON_CONFORMANT`). |
| **Handshake WebSocket** | Exigir upgrade explícito RFC 6455 (`HTTP 101 Switching Protocols`) sobre URI `wss://` declarada no registro, com validação estrita da allowlist de `Origin` (`https://`). | `Origin` ausente ou fora da allowlist falha fechado (`ERR_WSS_ORIGIN_FORBIDDEN`). |
| **Proibição de conversão `https://` -> `wss://`** | Nunca reescrever automaticamente `https://` para `wss://` (nem vice-versa) nem misturar multiaddress `libp2p` ou gateway IPFS em slot `wss_uri`. | Rejeição imediata com `ProtocolConversionError` / `ERR_WSS_AUTO_CONVERSION_FORBIDDEN` (`WSS-I02`, `WSS-I03`, `JNO-I03`). |
| **Verificação de `Peer ID`** | Para transportes `libp2p` (`/dnsaddr/.../tcp/.../wss/p2p/<peer_id>`), autenticar o `Peer ID` criptográfico de forma independente do certificado TLS (nunca inferir `Peer ID` a partir do CN/SAN TLS). | Divergência entre `Peer ID` declarado e observado marca `OBSERVED_MISMATCH` e bloqueia promoção. |
| **Limites de *frame*, taxa e encerramento** | Aplicar limite finito de *frame* (`DEFAULT_MAX_WSS_FRAME_BYTES = 65536`), opcode binário (`BINARY`) para envelopes Arkhe, *rate limiting* por rede (ex.: Osmosis `>= 250 ms`, `<= 5 req/s`) e fechamento limpo. | Excesso de tamanho (`ERR_WSS_FRAME_SIZE_EXCEEDED`), *frame* `TEXT` (`ERR_WSS_NON_BINARY_FRAME`) ou violação de taxa (`RateLimitViolationError`) falham fechados. |

### 3.2 Camada B — Protocolo (`layer_b_protocol`: Perfis Somente Leitura e Consenso Cross-Provider)

A Camada B executa **exclusivamente sondas somente leitura** (`JNO-I09`, zero envio de transações ou mutações de estado) e valida semântica de rede, `chain_id`, altura de bloco e separação de identidades nos 7 perfis de protocolo suportados:

| Família de Protocolo | Operações Somente Leitura Permitidas | Verificações Obrigatórias da Camada B |
| --- | --- | --- |
| **`libp2p`** | Multiaddress `/.../wss/p2p/<peer_id>`, `identify` e `ping` somente leitura | Autenticação independente de `Peer ID`, separação estrita da classe `wss_uri`, sem mutação de DHT/store. |
| **`Nostr`** | `REQ` (filtros somente leitura), espera de `EOSE` e `CLOSE` limpo | Conformidade de envelope JSON de relay `wss://host/path`, sem `EVENT` mutável, validação de identidade do relay. |
| **`EVM`** | `eth_chainId`, `eth_blockNumber`, `eth_syncing`, `eth_subscribe("newHeads")` + `eth_unsubscribe` | Confirmação explícita de `chain_id`, `eth_syncing == false`, consenso cross-provider de bloco e desinscrição limpa. |
| **`Solana`** | `getVersion`, `getSlot`, `getHealth`, `slotSubscribe` + `slotUnsubscribe` | Verificação de cluster/genesis esperado, desvio de *slot* cross-provider dentro do limite e encerramento limpo da assinatura. |
| **`Substrate`** | `system_chain`, `system_health`, `chain_getHeader`, `chain_subscribeNewHeads` + `chain_unsubscribeNewHeads` | Confirmação de cadeia (`system_chain`), `isSyncing == false`, consenso cross-provider de altura e desinscrição limpa. |
| **`Filecoin`** | `Filecoin.Version`, `Filecoin.ChainHead`, `Filecoin.ChainNotify` (Lotus JSON-RPC WSS, ex.: `filecoin-mainnet`) | Verificação explícita de rede/cadeia (`chain_id`), altura de *tipset* contra consenso cross-provider e leitura sem `MpoolPush`. |
| **`Cosmos`** | CometBFT JSON-RPC `status`, `subscribe tm.event='NewBlock'`, `unsubscribe_all` (ex.: `juno-1` / `JNO-WSS-001`, `cosmoshub-4`, `osmosis-1`, `mocha-4`) | `chain_id` explícito (`JNO-I01`), `catching_up == false`, desvio de altura `<= DEFAULT_MAX_TIP_DRIFT_BLOCKS` (50 blocos) contra consenso cross-provider (`WSS-I11`), separação TLS/provedor/CometBFT (`JNO-I02`) e `unsubscribe_all` limpo (`WSS-I08`). |

**Regras *fail-closed* da Camada B:**
- **Divergência ou ausência de `chain_id` (`WSS-I11`, `JNO-I01`):** classifica o endpoint como `NON_CONFORMANT` (e marca identidade de protocolo como `OBSERVED_MISMATCH`).
- **Divergência de altura cross-provider (`WSS-I11`, `JNO-I07`):** desvio acima de `max_tip_drift_blocks` classifica endpoint `role=tip` como `NON_CONFORMANT` e `role=archive` como `DEGRADED`; nós com `catching_up = true` são classificados como `DEGRADED` e bloqueados de promoção.
- **Operação mutável (`JNO-I09`):** qualquer tentativa fora da allowlist somente leitura (ex.: `broadcast_tx_sync`, `broadcast_tx_commit`, `POST /cosmos/tx/v1beta1/txs`, `gRPC BroadcastTx`) lança `ExternalEffectForbiddenError`.

### 3.3 Camada C — Contratos Arkhe (`layer_c_arkhe_contracts`: `CBOR`/`COSE_Sign1`, Replay, `ACK != COMPLETED` e `UNCONFIRMED`)

A Camada C vincula o transporte WSS aos contratos centrais do Arkhe-OS (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) com validação criptográfica e transacional *fail-closed*:

1. **Codificação Determinística `CBOR` (`AOS-CBOR-C14N-1`, RFC 8949):**
   - Toda carga de capability trafega em *frame* `BINARY` codificada em `AOS-CBOR-C14N-1`.
   - Comprimentos indefinidos, inteiros não canônicos, chaves fora de ordem determinística, tags CBOR externas (`ERR_AOS_TAG_FORBIDDEN`) ou bytes excedentes são rejeitados com `CborDeterministicError`.
2. **Envelope `COSE_Sign1` Ed25519 Puro (`AOS-AUTH-001`, `WSS-INT-I01`):**
   - Algoritmo obrigatório `EdDSA` (`alg = -8`), cabeçalho desprotegido estritamente vazio (`ERR_AOS_COSE_UNPROTECTED_NONEMPTY`) e External AAD obrigatório `ARKHE-AOS-AUTH-001-v1`.
   - External AAD legado revogado (`AOS-AUTH-001/v1`) falha fechado (`ERR_AOS_EXTERNAL_AAD_MISMATCH`).
   - Assinatura adulterada ou chave verificadora incompatível falham fechadas (`ERR_AOS_ED25519_SIGNATURE_MISMATCH`).
   - Conexão TLS/WSS sem envelope `COSE_Sign1` válido falha fechado (`ERR_WSS_MISSING_CAPABILITY_ENVELOPE`).
   - Substituição ou tradução de capability por `SAML` ou `UsernameToken` (`WS-Security`) é proibida (`ERR_WSS_WS_SECURITY_SUBSTITUTION_FORBIDDEN`, `WSS-INT-I02`).
3. **Proteção contra *Replay* e Monotonicidade (`WSS-INT-I03`):**
   - Todo envelope exige `nonce` único persistido em armazenamento durável externo à conexão (`DurableLayerCStateStore`), bloqueando *replay* na mesma sessão e após reconexão/*failover* (`ERR_WSS_NONCE_REPLAY`).
   - `monotonic_deadline_ns` expirado falha fechado (`ERR_WSS_DEADLINE_EXPIRED`).
   - Regressão de `RevocationState (revocation_epoch, sequence)` falha fechado (`ERR_WSS_REVOCATION_REGRESSION`).
4. **Proibição de Promoção `ACK != COMPLETED` (`AOS-EFFECT-001`, `WSS-I05`, `WSS-INT-I04`):**
   - Eventos de transporte (`WSS_ACK`, `HTTP_200`, `GRPC_OK`) registram no máximo `ACKNOWLEDGED` ou `UNCONFIRMED`.
   - Qualquer tentativa de promover `ACKNOWLEDGED` para `COMPLETED` a partir de confirmação de transporte falha fechado (`ERR_WSS_ACK_TO_COMPLETED_FORBIDDEN`). Promoção para `COMPLETED` exige prova externa completa `C1–C11`.
5. **Preservação de `UNCONFIRMED` e *Failover* sem Reenvio Cego (`AOS-RECOVERY-001`, `WSS-I06`, `WSS-INT-I05`, `WSS-INT-I06`):**
   - Queda de *socket* (`WSS_DISCONNECT`), *reset* TLS (`TLS_RESET`), `TIMEOUT` ou `FAILOVER` **nunca** promovem um efeito para `COMPLETED` nem para `FAILED`; o estado permanece `UNCONFIRMED` (`ERR_WSS_UNCONFIRMED_NOT_PRESERVED`) até prova `F1–F7` ou `C1–C11`.
   - *Failover* entre endpoints nunca dispara *retry* automático cego em efeitos `NON_IDEMPOTENT` (`ERR_WSS_BLIND_RETRY_FORBIDDEN`); a reconciliação segue `R0–R8`.
   - Nenhum estado crítico (efeito ou `nonce`) pode existir apenas em memória volátil da conexão (`ERR_WSS_VOLATILE_CONNECTION_STATE`, `ERR_WSS_VOLATILE_NONCE_STATE`).

### 3.4 Vínculo Normativo de Transição PQC (`AOS-PQC-TRANSITION-POLICY-v0.1`, corte `2028-01-01`)

Sem alterar os contratos ou vetores canônicos do Gate `G0` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e preservando integralmente `SPECIFIED_DRAFT`, `IMPLEMENTATION = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`) e `authority_plane_member = false`:

1. **Política Vinculada:** envelopes criptográficos da Camada C (`layer_c_arkhe_contracts`) obedecem de forma *fail-closed* à política **`AOS-PQC-TRANSITION-POLICY-v0.1`** (`docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, `NIST Catalog v0.1.0`, data de corte **`2028-01-01`** / `2028-01-01T00:00:00Z`).
2. **Perfis Fechados e Corte `2028-01-01`:** o conjunto fechado de perfis de assinatura alinhado a `AOS-JSON-C14N-1-PROFILE.json` é exclusivamente:
   - `ED25519` (`deprecated` até `2027-12-31`; `disallowed` para novas assinaturas e emissão de envelopes de capability na Camada C a partir de `2028-01-01`, com rejeição *fail-closed* `ED25519_SIGN_DISALLOWED_POST_2028`, exercitada pelo vetor negativo `NEG-PQC-ED25519-POST-2028`; `verify` pós-corte restrito a `legacy-use` com `legacy-provenance` pré-corte);
   - `HYBRID_ED25519_ML_DSA_65` (`Ed25519 + ML-DSA-65`, política `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`);
   - `ML_DSA_65` (`ML-DSA-65`, FIPS 204).
3. **Separação de Fronteira:** a transição PQC na Camada C **não** transfere autoridade ao transporte (`Conexão segura ≠ autorização`, `WSS-I01`, `WSS-INT-I01`) e preserva integralmente `ACK != COMPLETED` e `UNCONFIRMED`.

---

## 4. Matriz de Invariantes (`WSS-I01..WSS-I12`) e Cobertura Adversarial

| ID | Invariante Normativo (`tools/juno_wss_conformance.py`) | Camada Principal | Verificação Adversarial Obrigatória |
| --- | --- | --- | --- |
| `WSS-I01` | TLS obrigatório (`TLSv1.2+`/`TLSv1.3`); proibido `ws://` e plaintext `h2c`. | Camada A | Rejeição de `ws://` e gRPC plaintext `h2c`. |
| `WSS-I02` | Separação estrita entre URI `wss://host/path`, multiaddress `libp2p` e gateway HTTP IPFS. | Camada A / B | Rejeição de mistura de taxonomias em `wss_uri`. |
| `WSS-I03` | Proibida derivação ou conversão automática de `https://` para `wss://`. | Camada A | Rejeição de conversão `https://` <-> `wss://` no validador de esquema e no registro. |
| `WSS-I04` | Conexão WSS segura não equivale a autorização (`AOS-AUTH-001`). | Camada A / C | Rejeição de TLS sem capability, TLS downgrade e `Origin` fora da allowlist. |
| `WSS-I05` | Entrega confiável ou `WSS ACK` não equivale a execução comprovada (`AOS-EFFECT-001`). | Camada C | Rejeição de promoção `ACK` -> `COMPLETED` (`ACK != COMPLETED`). |
| `WSS-I06` | Reconexão WSS não equivale a recuperação comprovada (`AOS-RECOVERY-001`). | Camada C | Preservação de `UNCONFIRMED` sob queda/timeout/*failover* e proibição de reenvio cego. |
| `WSS-I07` | Registro inicial fora do `Authority Plane` (`authority_plane_member = false`) com identidades inicialmente `NOT_OBSERVED`. | Registro / Camada A | Rejeição de `authority_plane_member != false`, teto inicial excedido ou identidade promovida de `NOT_OBSERVED`. |
| `WSS-I08` | Observação explícita de `status` + `subscribe tm.event='NewBlock'` + `unsubscribe_all` limpo e homologação simultânea A+B+C. | Camada B / C | Rejeição de ciclo WSS incompleto e de promoção parcial sem A+B+C. |
| `WSS-I09` | Zero segredos ou API keys hardcoded em URIs, cabeçalhos ou *fixtures*. | Camada A | Rejeição de `?api_key=...`, `user:pass@` e `Authorization: Bearer ...`. |
| `WSS-I10` | Respeito rigoroso a limites de taxa por rede (Osmosis `>= 250ms`, `<= 5 req/s`) e tamanho de *frame*. | Camada A | Rejeição de rajadas `< 250ms` e *frames* acima de `max_frame_bytes`. |
| `WSS-I11` | Validação de `chain_id` e altura de bloco contra consenso cross-provider. | Camada B | Rejeição de `chain_id` divergente/ausente e desvio de altura cross-provider acima do limite. |
| `WSS-I12` | Evidência de conformidade selada por timestamp UTC e manifesto `sha256sums.txt`. | Auditoria | Rejeição de adulteração de 1 byte e *path traversal* em `sha256sums.txt`. |

Os invariantes de integração `WSS-INT-I01..WSS-INT-I08` definidos em `docs/contracts/ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md` aplicam-se cumulativamente na Camada C.

---

## 5. Pacote de Evidência Reproduzível (`WSS-I12` / `JNO-I04`)

Toda execução do *harness* de homologação produz artefatos determinísticos:

1. **Relatório canônico JSON (UTC):** chaves ordenadas, timestamp UTC estrito, `authority_plane = false`, `implementation_status = "NOT_AUTHORIZED"`, `freeze_status = "NOT_AUTHORIZED"` e resumo por rede com `canonical_sha256`.
2. **Manifesto `sha256sums.txt`:** selagem criptográfica dos artefatos de evidência com detecção *fail-closed* de adulteração e *path traversal* (`ManifestIntegrityError`).

---

## 6. Verificação Consumidora *Fail-Closed*

Este contrato é verificado automaticamente pela suíte determinística offline:

- **`tests/test_juno_wss_endpoint_conformance.py`** (executada automaticamente em `.github/workflows/contracts-guard.yml` sob o padrão `tests/test_*wss*.py`)
- **`tools/juno_wss_conformance.py --self-test --json`** (e alias `--self-check`, incluindo o vetor negativo `NEG-PQC-ED25519-POST-2028`)
- **`scripts/verify_aos_pqc_transition_policy.py --self-test --json`** (e `tests/test_aos_pqc_transition_policy_verifier.py`)

Se este arquivo for removido, se qualquer cláusula normativa das 3 camadas (A, B ou C) ou da trava arquitetural for enfraquecida, ou se qualquer controle adversarial de `WSS-I01..WSS-I12` for removido, a suíte consumidora falha imediatamente.
