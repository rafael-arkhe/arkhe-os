# INV-BB-28 — Catálogo dos 28 Invariantes Caixa-Preta (Black-Box)

Este documento cataloga os **28 invariantes caixa-preta (`INV-BB-01` a `INV-BB-28`)** do método Arkhe, verificáveis externamente pela observação de entradas, saídas, recibos criptográficos e códigos de retorno fail-closed.

## §1 — Escopo e Limites Epistêmicos

Conforme declarado explicitamente em `non-claims.md`, **T0 não afirma que os 28 INV-BB cobrem todas as classes de falha**. Este catálogo fixa uma linha de base auditável e falsificável de propriedades necessárias, nunca uma garantia de completude absoluta.

## §2 — Catálogo Normativo INV-BB-01 a INV-BB-28

### Grupo A — IntentBinding e Serialização Canônica (`INV-BB-01` a `INV-BB-06`)
1. `INV-BB-01`: Toda intenção executável exige serialização determinística `AKG-CBOR-v1` com chaves ordenadas.
2. `INV-BB-02`: Valores de ponto flutuante (`float`) são rejeitados fail-closed em payloads de intenção e ordem.
3. `INV-BB-03`: O digest `BLAKE3` de verificação exige prefixo de domínio explícito (`AKG:VERIFY:v1\0`).
4. `INV-BB-04`: A igualdade isolada de digest é insuficiente; `IntentBinding` exige comparação campo a campo (`intent_id`, `actor_id`, `action`, `amount_cents`, `currency`, `nonce`, `expires_at`).
5. `INV-BB-05`: Alteração de `amount_cents` com recálculo de digest deve ser rejeitada pelo portão (`T0-C-001`).
6. `INV-BB-06`: Campos desconhecidos ou chaves duplicadas na serialização da ordem causam rejeição fail-closed.

### Grupo B — Criptografia Ed25519 e ML-DSA-65 (`INV-BB-07` a `INV-BB-14`)
7. `INV-BB-07`: Verificação Ed25519 rejeita escalar `S >= L` (canonicalidade de `S`).
8. `INV-BB-08`: Verificação Ed25519 rejeita codificação não canônica da chave pública `A`.
9. `INV-BB-09`: Verificação Ed25519 rejeita codificação não canônica do ponto `R`.
10. `INV-BB-10`: Verificação Ed25519 rejeita pontos de ordem pequena em `A` ou `R` (`small_order_A_rejected`).
11. `INV-BB-11`: Verificação Ed25519 opera em modo cofactorless, rejeitando componente de torção (`torsion_component_R_rejected`).
12. `INV-BB-12`: Assinaturas `ML-DSA-65` (FIPS 204) exigem comprimentos exatos (`pk=1952B`, `sig=3309B`) e contexto registrado não vazio.
13. `INV-BB-13`: Contextos FIPS 204 vazios ou não registrados são rejeitados fail-closed.
14. `INV-BB-14`: Perfis legados `ML-DSA-44` (`profile_id = 1`) são rejeitados incondicionalmente.

### Grupo C — Proveniência MMR, Sigstore e Anti-Replay (`INV-BB-15` a `INV-BB-20`)
15. `INV-BB-15`: Provas de inclusão `AKG-MMR-v2` vinculam-se ao digest de perfil `bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d`.
16. `INV-BB-16`: Qualquer prova MMR verificada contra raiz divergente (`invalid_root_hex`) retorna falso.
17. `INV-BB-17`: Verificação Sigstore nunca retorna `Ok(true)` sem validação criptográfica real do bundle.
18. `INV-BB-18`: Reutilização de `nonce` já consumido é rejeitada (proteção anti-replay).
19. `INV-BB-19`: Ordens com `expires_at` vencido são rejeitadas antes da execução.
20. `INV-BB-20`: Vetores dourados declarados em `golden_vectors/` coincidem em SHA-256 com `tests/vectors/akg_unified_v1.json`.

### Grupo D — ContainmentGate L13 e Disciplina Epistêmica τ (`INV-BB-21` a `INV-BB-28`)
21. `INV-BB-21`: `ContainmentGate` admite apenas os quatro estados `ALLOW`, `QUARANTINE`, `HALT` e `FAIL_CLOSED`.
22. `INV-BB-22`: Qualquer erro indeterminado ou falha de verificador transiciona imediatamente para `FAIL_CLOSED`.
23. `INV-BB-23`: Estados `HALT` e `FAIL_CLOSED` não são reversíveis por auto-relato do agente.
24. `INV-BB-24`: Nenhuma ação externa é disparada fora do estado `ALLOW`.
25. `INV-BB-25`: Nenhum stub (`<= 30 bytes`, JSON `{}`/`[]` ou Markdown somente título) pode ser classificado como `tau: "LEMMA"` em `T0.json`.
26. `INV-BB-26`: Todo arquivo do pacote `arkhe-t0/` possui SHA-256 verificado contra `T0.json`.
27. `INV-BB-27`: Toda seção `§N` citada em `claims[].evidence` existe no documento normativo referenciado.
28. `INV-BB-28`: Versões refutadas permanecem registradas permanentemente em `CHANGELOG.md` sem apagamento silencioso.

## §3 — Critérios de Verificação

- Critérios em formato de máquina: `criteria/inv-bb.json`.
- Verificação mecânica do pacote T0: `arkhe-t0/verify_t0.sh` e `tests/test_verify_t0.py`.
