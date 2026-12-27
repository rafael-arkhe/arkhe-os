# AKG-META-0001 v0.2 — Verificação Meta-Criptográfica e IntentBinding

Esta especificação congela o contrato normativo de verificação meta-criptográfica do método Arkhe, cobrindo a vinculação canônica de intenção (`IntentBinding`), a verificação criptográfica fail-closed (`ML-DSA-65` e `Sigstore`) e os critérios objetivos de falsificação.

## §1 — Escopo e Evolução (v0.1 → v0.2)

A revisão `v0.2` corrige duas classes de falha estrutural refutadas na versão `v0.1` e preservadas em `CHANGELOG.md`:

1. **Verificação decorativa de assinatura Sigstore (REFUTED em v0.1):** a formulação anterior permitia que `verify_sigstore_bundle` retornasse `Ok(true)` sem validação criptográfica efetiva da assinatura e da cadeia de confiança. Em `v0.2`, o contrato exige verificação fail-closed ancorada em API pinada (`sigstore-verify = "=0.7.0"`).
2. **Binding decorativo por tamanho de digest (REFUTED em v0.1):** a checagem `v.len() == 64` aceitava qualquer cadeia hexadecimal de 64 caracteres sem vincular o conteúdo semântico da intenção. Em `v0.2`, o digest isolado é insuficiente e a comparação campo a campo é obrigatória (§2).

## §2 — IntentBinding Canônico Campo a Campo

O `IntentBinding` vincula de forma determinística uma intenção autorizada ao payload executável submetido ao portão de verificação. O contrato normativo exige:

1. **Serialização canônica determinística (`AKG-CBOR-v1`):** o objeto de intenção deve ser codificado em CBOR determinístico com ordenação estrita de chaves e **rejeição fail-closed de valores de ponto flutuante** (ver `tests/vectors/akg_unified_v1.json`, seção `akg_cbor_v1`).
2. **Separação explícita de domínio e digest `BLAKE3`:** o resumo criptográfico é calculado como `BLAKE3(domain || canonical_cbor)`, utilizando o prefixo de domínio `AKG:VERIFY:v1\0` (`414b473a5645524946593a763100`).
3. **Comparação campo a campo obrigatória (digest isolado é insuficiente):** mesmo quando o digest `BLAKE3` recalcula corretamente sobre a mensagem recebida, o portão deve comparar explicitamente cada campo crítico entre a intenção autorizada e a ordem/ação submetida:
   - `intent_id` (identificador único imutável da intenção);
   - `actor_id` (identidade autenticada do solicitante);
   - `action` (operação autorizada);
   - `amount_cents` (inteiro exato em centavos, nunca ponto flutuante);
   - `currency` (código canônico ISO 4217);
   - `nonce` (valor único anti-replay);
   - `expires_at` (carimbo temporal monotônico de expiração).
4. **Falha fechada em qualquer divergência:** qualquer discrepância em um único campo ou presença de campos desconhecidos/duplicados deve encerrar a verificação com rejeição explícita (`EXIT != 0` / veto fail-closed).

### Falsificador Normativo (§2)

- **Perturbação:** alterar `amount_cents` na ordem submetida e recalcular o digest `BLAKE3` sobre o payload adulterado.
- **Oráculo esperado:** o portão deve rejeitar a operação na comparação campo a campo contra o `IntentBinding` autorizado (claim `T0-C-001`).

## §3 — Verificação Criptográfica PQC e Sigstore

1. **Assinatura Pós-Quântica (`ML-DSA-65`, FIPS 204):**
   - Comprimentos exatos obrigatórios: chave pública de `1952` bytes e assinatura de `3309` bytes.
   - Todo contexto FIPS 204 deve pertencer à lista de domínios registrados (`arkhe-afir-v2`, `arkhe-wormgraph-v1`, `ARKHE_RBB_EVIDENCE_V3`, `ARKHE_RBB_ATTEST_V1`). Contexto vazio (`""`) ou não registrado (`arkhe-unregistered-v0`) deve ser rejeitado em modo fail-closed.
   - Perfis legados (`ML-DSA-44`, `profile_id = 1`) devem ser rejeitados incondicionalmente.
2. **Sigstore / Cosign:** nenhum bundle pode ser aceito sem validação criptográfica real; na ausência de bundle publicado, o manifesto `T0.json` deve declarar `sigstore_bundle: null` com nota explícita.

## §4 — Critérios de Admissibilidade e Referências Cruzadas

- Critérios estruturais em máquina: `criteria/meta-verify.json`.
- Vetores executáveis de referência: `golden_vectors/manifest.json` e `golden_vectors/example.json`, lastreados em `tests/vectors/akg_unified_v1.json`.
- Limites epistêmicos: conforme `non-claims.md`, esta especificação congela o contrato normativo T0 e não afirma execução completa de todos os falsificadores em produção.
