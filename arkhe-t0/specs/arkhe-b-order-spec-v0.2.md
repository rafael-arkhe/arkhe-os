# Arkhe-B Order Spec v0.2 — Especificação de Ordens e Canonicalidade Ed25519

Esta especificação define a estrutura canônica de ordens no protocolo **Arkhe-B**, sua vinculação campo a campo ao `IntentBinding` e as cinco verificações obrigatórias de canonicalidade total para assinaturas **Ed25519**.

## §1 — Escopo e Evolução (v0.1 → v0.2)

Na versão `v0.1`, assumia-se que a canonicalidade de Ed25519 exigia apenas a verificação de codificação canônica de `S`, `A` e `R`. Essa formulação foi **refutada** (`CHANGELOG.md`) por omitir a rejeição de pontos de ordem pequena (`small-order`) e componentes de torção (`cofactorless`). A revisão `v0.2` corrige a especificação impondo cinco verificações obrigatórias conforme RFC 8032 e práticas estritas de verificação Ed25519.

## §2 — Estrutura Canônica de Ordem

Toda ordem Arkhe-B é representada como um registro determinístico contendo, no mínimo:

- `order_id`: identificador único imutável da ordem;
- `intent_id`: referência direta à intenção autorizada em `AKG-META-0001-v0.2.md §2`;
- `actor_id`: chave ou identificador autenticado do emissor;
- `amount_cents`: valor inteiro estrito em centavos (`int64 >= 0`, proibido ponto flutuante);
- `currency`: moeda em formato canônico de 3 letras (ISO 4217);
- `nonce`: contador ou valor único estritamente monotônico contra replay;
- `expires_at`: instante limite de validade em UTC;
- `signature`: assinatura criptográfica da ordem serializada.

## §3 — Serialização Determinística e Separação de Domínio

A serialização da ordem deve seguir `AKG-CBOR-v1` (mapa ordenado de chaves, sem chaves duplicadas e sem números de ponto flutuante) prefixado por separador de domínio explícito antes do cálculo de digest `BLAKE3` ou assinatura. Qualquer representação não canônica deve ser rejeitada antes da avaliação de assinatura.

## §4 — Vinculação ao IntentBinding

Antes de autorizar a execução da ordem, o verificador deve executar a comparação campo a campo descrita em `specs/AKG-META-0001-v0.2.md §2` sobre `intent_id`, `actor_id`, `amount_cents`, `currency`, `nonce` e `expires_at`. A coincidência isolada de digest sobre uma ordem modificada não satisfaz o contrato de vinculação.

## §5 — Canonicalidade Total de Ed25519 (Cinco Verificações)

Para eliminar maleabilidade de assinatura e aceitação ambígua entre implementações (RFC 8032), toda assinatura Ed25519 `(R, S)` sob chave pública `A` e mensagem `M` deve satisfazer **simultaneamente** as cinco verificações seguintes em modo fail-closed:

1. **Verificação canônica de `S`:** o escalar `S` (32 bytes little-endian) deve satisfazer estritamente `0 <= S < L`, onde `L = 2^252 + 27742317777372353535851937790883648493` é a ordem do subgrupo primo. Qualquer `S >= L` deve ser rejeitado.
2. **Verificação canônica de `A`:** a chave pública comprimida `A` (32 bytes) deve decodificar de forma canônica para um ponto válido na curva Edwards25519 (coordenada `y < p` e bit de sinal único; codificações não canônicas devem ser rejeitadas).
3. **Verificação canônica de `R`:** o ponto de compromisso `R` (32 bytes) deve decodificar de forma canônica para um ponto válido na curva Edwards25519, rejeitando representações não canônicas.
4. **Rejeição de pontos de ordem pequena (`small-order`):** nem `A` nem `R` podem pertencer ao subgrupo de torção de ordem pequena (ordem dividindo o cofator `8`, incluindo o ponto identidade). Falsificador obrigatório: `small_order_A_rejected`.
5. **Verificação sem cofator (`cofactorless`):** a equação de verificação deve ser avaliada diretamente sem multiplicação pelo cofator `8`, isto é, `[S]B == R + [k]A` (e nunca `[8][S]B == [8]R + [8][k]A`), rejeitando qualquer assinatura com componente de torção em `R` ou `A`. Falsificador obrigatório: `torsion_component_R_rejected`.

Além da verificação criptográfica, ordens submetidas sob este contrato continuam sujeitas à comparação campo a campo de `IntentBinding` (`amount_cents`, `currency`, `nonce`, `expires_at`) definida em `specs/AKG-META-0001-v0.2.md §2`.

## §6 — Falsificadores Normativos e Suíte de Testes

- `small_order_A_rejected`: submeter chave pública `A` de ordem pequena; o verificador deve rejeitar (claim `T0-C-002`).
- `torsion_component_R_rejected`: adicionar componente de torção ao ponto `R` mantendo a equação cofatored válida; o verificador cofactorless deve rejeitar (claim `T0-C-002`).
- `amount_cents_tampered_digest_recomputed_rejected`: alterar `amount_cents` e recalcular o digest; o portão deve rejeitar na comparação campo a campo (claim `T0-C-001`).
- Matriz completa de casos negativos: `specs/arkhe-b-test-suite-v0.2.md`.
