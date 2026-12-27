## v0.1 → v0.2 (AKG-META-0001)
- Refutado: "verify_sigstore_bundle devolve Ok(true)" — assinatura não verificada.
- Refutado: "v.len() == 64 aceita qualquer digest" — binding decorativo.
- Corrigido: sigstore-verify = "=0.7.0" com teste de API pinada.
- Estado: execução PENDING.

## Arkhe-B Order Spec v0.1 → v0.2
- Refutado: "canonicalidade Ed25519 exige S/A/R" — faltavam small-order e cofactorless.
- Corrigido: cinco verificações; falsificadores small_order_A e torsion_component_R.
- Fonte: RFC 8032; Rhizomatic.

## Restauração de Integridade T0 e Disciplina τ (2026-12-27)
- Refutado: classificação de 14 stubs vazios (`<= 26 bytes` ou JSON `{}`) como `tau: "LEMMA"` e uso de placeholder `"<hash>"` em `signatures.git_commit`.
- Refutado: divergência SHA-256 em `CHANGELOG.md`, `README.md` e `non-claims.md` após padronização `pt-BR` sem resselagem de `T0.json`.
- Corrigido: `verify_t0.sh` endurecido em modo fail-closed contra stubs `LEMMA` normativos e placeholder em `signatures.git_commit`, com suíte de regressão em `tests/test_verify_t0.py`.
- Redigido: documentos metodológicos `method/tau.md`, `method/falsifier-discipline.md` e `method/t0-discipline.md` mantidos como `tau: "LEMMA"`.
- Rebaixado: 11 stubs ainda não redigidos (`criteria/*.json`, `golden_vectors/*.json`, `specs/*.md`) rebaixados de `tau: "LEMMA"` para `tau: "PENDING"`; reivindicações `T0-C-001` e `T0-C-002` ajustadas para `tau: "CONJECTURE"` até que as seções normativas citadas sejam redigidas.
- Resselado: digests SHA-256 recalculados em `T0.json` e `signatures.git_commit` ancorado no commit de contrato anterior à selagem.
