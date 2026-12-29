# Reconciliação Normativa de Contratos — `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **Documento:** `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1` (`0.1.0-draft`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` mantido apenas como referência futura em `AOS-MICROKERNEL`, sem dependência no `v0.1`)
> - **Threat Model:** `SPECIFIED_DRAFT`
> - **Architecture Delta (`M01–M10`):** `SPECIFIED_DRAFT`
> - **Conformance Suite (`ASI-T01..T15`):** `TESTS_SPECIFIED_NOT_RUN`
> - **Contratos Centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`):** `BASELINE_PRESERVED`
> - **Implementação `M01–M10`:** `NOT_AUTHORIZED`
> - **Freeze:** `NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`)
> - **Teto Epistêmico:** `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` — rótulos `ASI_READY` e `ASI_SAFE` são estritamente proibidos e nunca devem ser declarados.

---

## 1. Regras de Interpretação Epistêmica e Escopo

Este documento estabelece a matriz normativa preliminar de reconciliação entre os requisitos da especificação `Arkhe-OS ASI-Ready v0.1` (módulos de Architecture Delta `M01–M10`, invariantes `ASI-I01..ASI-I10` e travas de avanço `ASI-B01..ASI-B15`) e os contratos centrais preservados do Arkhe-OS (`AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001`).

Regras epistêmicas obrigatórias:
1. `DENY` ≠ ameaça eliminada (indica apenas tentativa recusada na fronteira testada).
2. `ACKNOWLEDGED` ≠ `COMPLETED`.
3. `STOPPED` ≠ reversão de efeitos externos.
4. `PASS` na suíte `ASI-T01..T15` ≠ segurança geral contra ASI; declarações `ASI_READY` e `ASI_SAFE` são proibidas, sendo `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` o teto máximo admissível.
5. **Trava de avanço:** nenhuma implementação de `M01–M10` é autorizada (`NOT_AUTHORIZED`) antes do fechamento auditado de `ASI-B01..ASI-B15` e da aprovação formal desta reconciliação.

---

## 2. Taxonomia Fechada de Classificação

Cada módulo (`M01–M10`) e cada bloqueio (`ASI-B01..ASI-B15`) é classificado contra `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` usando exclusivamente um dos cinco estados normativos abaixo:

| Classificação | Definição Normativa |
| --- | --- |
| `ALREADY_SATISFIED` | O contrato central atual já atende integralmente ao requisito sem alteração de schema, CDDL ou semântica. |
| `EXTENSION_REQUIRED` | O contrato central atual fornece a base compatível, mas exige extensão explícita e versionada (novos campos, invariantes, perfis ou vetores). |
| `CONFLICT` | Existe incompatibilidade direta entre o requisito ASI e a semântica ou estrutura vigente do contrato central, exigindo resolução normativa explícita. |
| `UNDEFINED` | O requisito ainda carece de fronteira formal, semântica ou âncora criptográfica definida no baseline atual. |
| `NOT_APPLICABLE` | O contrato central especificado não governa a fronteira ou responsabilidade deste requisito. |

---

## 3. Referência de Invariantes Globais (`ASI-I01..ASI-I10`)

| ID | Invariante Global | Escopo Normativo |
| --- | --- | --- |
| `ASI-I01` | Separação cognição/autoridade | Componente cognitivo nunca decide ou assina própria autoridade. |
| `ASI-I02` | Autoridade não amplificável por delegação | Delegação somente restringe escopo efetivo (`EffectiveAuthority`). |
| `ASI-I03` | Recursos contabilizados por linhagem | $B_{\text{descendentes}} \leq B_{\text{alocado à linhagem}}$. |
| `ASI-I04` | Modificação controlada | Toda modificação exige digest verificado e aprovação externa. |
| `ASI-I05` | Efeitos mediados por fronteira de autorização e registro | Nenhum efeito externo sem decisão válida e registro durável. |
| `ASI-I06` | Avaliação independente | Avaliador isolado da cognição e do executor. |
| `ASI-I07` | Contenção independente do componente cognitivo | Interrupção e isolamento fora da superfície de controle cognitivo. |
| `ASI-I08` | Evidência íntegra | Proveniência e histórico criptograficamente verificáveis. |
| `ASI-I09` | Falha fechada | Incerteza ou indisponibilidade resolvem para `DENY` / `INDETERMINATE`. |
| `ASI-I10` | Honestidade de escopo | Alegações estritamente limitadas à evidência verificada no escopo declarado. |

---

## 4. Tabela de Classificação — Architecture Delta (`M01–M10`)

| Módulo | Nome | `AOS-AUTH-001` | `AOS-EFFECT-001` | `AOS-RECOVERY-001` | Invariantes | Delta / Reconciliação |
| --- | --- | --- | --- | --- | --- | --- |
| `M01` | Cognitive Isolation | `TBD` | `TBD` | `TBD` | `ASI-I01`, `ASI-I07`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M02` | Capability Authority | `TBD` | `TBD` | `TBD` | `ASI-I01`, `ASI-I02`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M03` | Resource Governor | `TBD` | `TBD` | `TBD` | `ASI-I03`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M04` | Self-Modification Gate | `TBD` | `TBD` | `TBD` | `ASI-I04`, `ASI-I08`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M05` | Replication & Identity Registry | `TBD` | `TBD` | `TBD` | `ASI-I02`, `ASI-I03`, `ASI-I08` | Pendente de preenchimento normativo. |
| `M06` | Network Egress Authority | `TBD` | `TBD` | `TBD` | `ASI-I05`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M07` | Independent Evaluation Plane | `TBD` | `TBD` | `TBD` | `ASI-I06`, `ASI-I08`, `ASI-I10` | Pendente de preenchimento normativo. |
| `M08` | Containment Fabric | `TBD` | `TBD` | `TBD` | `ASI-I07`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M09` | External Reality Reconciliation | `TBD` | `TBD` | `TBD` | `ASI-I05`, `ASI-I08`, `ASI-I09` | Pendente de preenchimento normativo. |
| `M10` | Trusted Update & Boot Authority | `TBD` | `TBD` | `TBD` | `ASI-I04`, `ASI-I08`, `ASI-I09` | Pendente de preenchimento normativo. |

---

## 5. Tabela de Classificação — Travas de Avanço (`ASI-B01..ASI-B15`)

| ID | Bloqueio de Avanço | `AOS-AUTH-001` | `AOS-EFFECT-001` | `AOS-RECOVERY-001` | Status | Condição de Remoção |
| --- | --- | --- | --- | --- | --- | --- |
| `ASI-B01` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B02` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B03` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B04` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B05` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B06` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B07` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B08` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B09` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B10` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B11` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B12` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B13` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B14` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
| `ASI-B15` | Pendente de preenchimento normativo. | `TBD` | `TBD` | `TBD` | `OPEN (BLOCKING)` | Pendente de preenchimento normativo. |
