# Contrato Normativo de Integridade de Boot do Kernel — `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`

> **ESTADO NORMATIVO OBRIGATÓRIO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> `SPECIFICATION_DRAFT · IMPLEMENTATION: NOT_AUTHORIZED · PRODUCTION_CONFIG: NOT_GENERATED · BUILD: NOT_AUTHORIZED · TESTS: NOT_RUN · HOMOLOGATION: NOT_ESTABLISHED · FREEZE: NOT_AUTHORIZED`
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`
> - **Versão:** `0.1.0-draft`
> - **Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` mantido apenas como referência futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Contrato Fechado Reconciliado:** `AOS-BOOT-001` (`docs/contracts/AOS-BOOT-001.schema.json`)
> - **Próximo Documento da Sequência Normativa:** `ARKHE-OS-KERNEL-BOOT-ATTESTATION-PROTOCOL-v0.1`

---

## 0. Proibições Absolutas e Limites Epistêmicos (`AOS-I20`)

Enquanto este contrato permanecer em `SPECIFICATION_DRAFT` e o gate de 15 critérios da Seção 11 não for formalmente encerrado, aplicam-se as seguintes **proibições absolutas** em modo *fail-closed*:

1. **Proibição de `.config` de produção:** **NÃO** gerar, commitar ou derivar arquivo `.config` de produção do kernel Linux (`PRODUCTION_CONFIG: NOT_GENERATED`).
2. **Proibição de chaves reais:** **NÃO** escolher, gerar, incorporar ou fixar chaves criptográficas reais de assinatura, *attestation*, `PK`, `KEK`, `db` ou `dbx`; todas as chaves permanecem **placeholders simbólicos pendentes de ADR** (`BIC-ADR-002`, `BIC-ADR-003`).
3. **Proibição de implementação de bootloader ou runtime de boot:** **NÃO** implementar bootloader, *shim*, *stub* UEFI, *initramfs* operacional ou código de runtime de boot (`IMPLEMENTATION: NOT_AUTHORIZED`).
4. **Proibição de build operacional, homologação ou freeze:** **NÃO** autorizar build operacional (`BUILD: NOT_AUTHORIZED`), declaração de homologação (`HOMOLOGATION: NOT_ESTABLISHED`), execução de suíte homologatória como evidência de produção (`TESTS: NOT_RUN`) ou congelamento normativo (`FREEZE: NOT_AUTHORIZED`).

Nenhuma propriedade descrita neste documento pode ser promovida de `SPECIFICATION_DRAFT` para `IMPLEMENTED`, `TESTED`, `VERIFIED_IN_SCOPE` ou `FREEZE_AUTHORIZED` sem evidência verificável de todos os artefatos `BIC-E01..BIC-E15` e execução reproduzível dos cenários `BIC-T001..BIC-T027`.

---

## 1. Princípios e Axiomas Fundamentais

O contrato de integridade de boot do Arkhe-OS é regido por dois axiomas normativos inegociáveis:

1. **`BOOT_COMPLETED ≠ BOOT_INTEGRITY_ESTABLISHED`**
   O fato de o sistema atingir espaço de usuário, iniciar o `init`/gerenciador de serviços ou responder em console **não** estabelece integridade da cadeia de inicialização. Um boot concluído sem verificação criptográfica contínua (`Verified Boot`) e sem medições consistentes (`Measured Boot`) é tratado como **não confiável** em modo *fail-closed*.
2. **`BOOT SUCCESS ≠ TRUST ESTABLISHED ≠ AUTHORITY GRANTED`**
   Mesmo quando a inicialização do hardware e do substrato Linux é bem-sucedida (`BOOT SUCCESS`), isso não implica confiança estabelecida (`TRUST ESTABLISHED`), e a integridade de boot estabelecida **jamais** concede autoridade operacional automaticamente (`AUTHORITY GRANTED`). Toda autorização permanece subordinada à ativação controlada do `Arkhe Trust Layer` e à emissão explícita de capacidades sob `AOS-AUTH-001`.

Corolários normativos obrigatórios (alinhados a `AOS-BOOT-001`):

- **Criptografia de disco ≠ integridade de boot:** `LUKS2`/`dm-crypt` protege confidencialidade em repouso, mas **nunca** prova integridade do boot (`storage_encryption.proves_boot_integrity = false` em `AOS-BOOT-001`).
- **Degradação nunca é silenciosa:** qualquer desvio em medição, assinatura ou política de hardware exige transição explícita de estado e registro de `failure_codes` no `Evidence Ledger`.

---

## 2. Cadeia de Boot e Medição (`L0–L8`)

A cadeia de inicialização e medição sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` é particionada em **9 estágios ordenados e encadeados (`L0–L8`)**, sem saltos nem lacunas de verificação:

| Estágio | Nome do Estágio | Fronteira de Confiança / Responsabilidade | Mecanismo Normativo (Verificação e Medição) | Comportamento *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `L0` | **Hardware Root of Trust (HRoT)** | ROM imutável do silício, CRTM (*Core Root of Trust for Measurement*), fusíveis anti-rollback e inicialização do TPM 2.0 (`dTPM`/`fTPM`). | Medição inicial da CRTM e do código de firmware de estágio primário em PCRs de hardware; validação de presença de TPM quando exigido pelo perfil (`AOS-HW-REF-001`). | Ausência de TPM obrigatório ou falha de inicialização do HRoT impõe transição imediata para `BOOT_BLOCKED`. |
| `L1` | **Firmware UEFI e Plataforma** | Firmware UEFI, variáveis autenticadas (`PK`, `KEK`, `db`, `dbx` — chaves reais pendentes de `BIC-ADR-002`), UEFI Secure Boot em modo *enforcing* e ativação de IOMMU/DMA remapping. | Verificação de assinatura do próximo estágio (`L2`), medição de configuração UEFI e política Secure Boot (PCR 0–3, PCR 7), bloqueio de gravação em flash SPI. | Secure Boot desativado, `dbx` violada ou IOMMU desabilitado impõem `BOOT_BLOCKED`. |
| `L2` | **Bootloader Verificado** | Carregador de boot assinado responsável por validar política de boot, anti-rollback e carregar imagem do kernel e `initramfs`. | Verificação criptográfica obrigatória da imagem de `L3` e da configuração de boot antes da transferência de controle; medição em PCR de bootloader/configuração (PCR 4, PCR 8). | Assinatura inválida, rollback detectado ou configuração não autenticada impõem `BOOT_BLOCKED` (`AOS-FX-031`). |
| `L3` | **Kernel Linux LTS (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`)** | Núcleo Linux LTS modular com *lockdown*, verificação obrigatória de assinatura de módulos e linha de comando (`cmdline`) imutável e medida. | Validação da assinatura da imagem do kernel antes da execução (`AOS-FX-032`), medição da `cmdline` e política de módulos em PCR (PCR 8–9), rejeição de parâmetros de bypass. | Assinatura de kernel inválida, violação de política de módulos ou `cmdline` adulterada impõem `BOOT_BLOCKED`. |
| `L4` | **Initramfs e Desbloqueio Controlado** | Imagem `initramfs` verificada, verificação pré-montagem de `rootfs` e desbloqueio controlado de volumes criptografados (`LUKS2`/`dm-crypt`). | Validação criptográfica do `initramfs` (embutido ou autenticado em UKI — pendente de `BIC-ADR-004`), selagem/desbloqueio condicionado a política PCR sem equiparar criptografia a integridade. | Falha de integridade do `initramfs` ou falha de política de desbloqueio impõe `BOOT_BLOCKED` ou `RECOVERY_LIMITED` explícito. |
| `L5` | **Sistema de Arquivos Raiz (`rootfs`) Verificado** | Montagem somente leitura e autenticada do `rootfs` e verificação da árvore de hashes raiz (mecanismo exato `dm-verity`/`composefs` pendente de `BIC-ADR-006`). | Verificação da raiz criptográfica do `rootfs` antes de executar binários do espaço de usuário; medição do digest raiz em PCR dedicado. | Divergência de hash ou tentativa de montagem `rw` não autorizada impõe `BOOT_BLOCKED`. |
| `L6` | **Serviços Críticos e `BootIntegrityMonitor`** | Inicialização de drivers críticos (`AOS-FX-027`), execução do `Boot Verifier` / `BootIntegrityMonitor`, geração do `boot_instance_id` e emissão do resultado `AOS-BOOT-001`. | Consolidação de `Verified Boot`, `Measured Boot` e `storage_encryption`, comparação contra referência de medição, selagem de `boot_instance_id` e gravação inicial no `Evidence Ledger`. | Divergência de medição (`AOS-FX-033`), falha de driver crítico (`AOS-FX-027`) ou falha de registro no ledger bloqueiam avanço para `L7`. |
| `L7` | **Ativação Controlada do Trust Kernel (`Arkhe Trust Layer`)** | Ativação controlada em espaço de usuário de `Authority Manager`, `ActionGate`, `Containment Manager` e `Evidence Ledger` sobre o veredito `BOOT_INTEGRITY_VERIFIED`. | Handshake autenticado com `BootIntegrityMonitor`, vinculação de `boot_instance_id` a todas as decisões de autoridade e política inicial *default-deny*. | Qualquer inconsistência na ativação impede `TRUST_KERNEL_ACTIVE` e aciona `Containment Manager` / `BOOT_BLOCKED`. |
| `L8` | **Operação Governada e Monitoramento Contínuo Pós-Boot** | Execução sob governança contínua com detecção de *drift* de integridade pós-boot (módulos, políticas LSM, estado do TPM, revogação de instância). | Verificação periódica e orientada a eventos pelo `BootIntegrityMonitor`; reavaliação imediata sob anomalias de integridade ou tentativas de alteração de política. | Violação pós-boot revoga autoridade ativa, aciona `Containment Manager` e degrada ou bloqueia em modo *fail-closed*. |

---

## 3. Invariantes Normativos (`BI-01` até `BI-12`)

Todos os 12 invariantes abaixo são obrigatórios e operam estritamente em modo *fail-closed*:

| ID | Nome do Invariante | Regra Normativa Obrigatória | Critério *Fail-Closed* |
| --- | --- | --- | --- |
| `BI-01` | **Separação Epistêmica de Boot, Confiança e Autoridade** | Impõe integralmente `BOOT_COMPLETED ≠ BOOT_INTEGRITY_ESTABLISHED` e `BOOT SUCCESS ≠ TRUST ESTABLISHED ≠ AUTHORITY GRANTED` em toda a pilha `L0–L8`. | Qualquer componente que promova conclusão de boot a confiança ou autoridade sem veredito do `BootIntegrityMonitor` deve falhar fechado (`DENY` / `BOOT_BLOCKED`). |
| `BI-02` | **Continuidade da Cadeia `L0–L8`** | Cada estágio `L(k)` deve verificar criptograficamente e medir `L(k+1)` antes de transferir controle; nenhum estágio pode ser omitido ou reordenado. | Ausência de medição ou verificação em qualquer elo `L0–L8` interrompe a progressão e impõe `BOOT_BLOCKED`. |
| `BI-03` | **Separação *Verified Boot* / *Measured Boot* / Criptografia em Repouso** | *Verified Boot* (bloqueio pré-execução), *Measured Boot* (registro PCR auditável) e `LUKS2`/`dm-crypt` (confidencialidade em repouso) são domínios independentes; `proves_boot_integrity` permanece estritamente `false`. | Qualquer payload ou política que trate volume `LUKS2` desbloqueado como prova de integridade de boot é rejeitado em modo *fail-closed*. |
| `BI-04` | **Bloqueio Obrigatório em Falha Crítica de Integridade** | Falha em UEFI Secure Boot, assinatura de bootloader (`AOS-FX-031`), assinatura de kernel (`AOS-FX-032`), política de módulos, `initramfs`, `rootfs` ou ausência de TPM obrigatório (`AOS-FX-034`) impõe `BOOT_BLOCKED`. | É proibido degradar silenciosamente ou prosseguir para `KERNEL_INITIALIZING` / `TRUST_KERNEL_ACTIVE` diante de falha obrigatória. |
| `BI-05` | **Anti-Rollback Monotônico** | Versões de firmware, bootloader, kernel, política de boot e lista de revogação (`dbx`) seguem piso monotônico não decrescente (mecanismo exato pendente de `BIC-ADR-007`). | Qualquer tentativa de inicializar artefato abaixo do piso monotônico vigente é rejeitada com transição imediata para `BOOT_BLOCKED`. |
| `BI-06` | **Unicidade e Imutabilidade de `boot_instance_id`** | Cada ciclo de inicialização gera um `boot_instance_id` único, vinculado às medições da sessão, imutável após selagem em `L6` e não reutilizável entre reinicializações. | Ausência, colisão, mutação ou reaproveitamento de `boot_instance_id` invalida o contexto de autoridade e aciona contenção imediata. |
| `BI-07` | **Bloqueio de Autoridade Antes da Verificação** | `Authority Manager` e `ActionGate` **nunca** emitem nem validam decisão `ALLOW` enquanto o estado do `BootIntegrityMonitor` for diferente de `TRUST_KERNEL_ACTIVE`. | Qualquer requisição de autoridade recebida antes de `TRUST_KERNEL_ACTIVE` ou com monitor indisponível retorna `DENY` / `INDETERMINATE`. |
| `BI-08` | **Imutabilidade da Linha de Comando e Bloqueio de Bypass em Runtime** | A linha de comando do kernel (`cmdline`) é autenticada e medida em `L2–L3`; parâmetros que enfraquecem segurança (`init=/bin/sh`, `module.sig_enforce=0`, `lockdown=none`, `nokaslr`, shells de depuração não autorizados) são proibidos. | Detecção de parâmetro proibido ou `cmdline` divergente do digest esperado impõe `BOOT_BLOCKED`. |
| `BI-09` | **Custódia Isolada e Ausência de Chaves Reais no Repositório** | Chaves reais de `PK`, `KEK`, `db`, assinatura de kernel/módulos e *attestation* não podem residir em código-fonte, especificações ou configurações de desenvolvimento (pendente de `BIC-ADR-002`/`BIC-ADR-003`). | Presença de chave privada real ou `.config` de produção no repositório falha imediatamente nos portões de conformidade. |
| `BI-10` | **Registro Durável Antes da Liberação de Autoridade** | O veredito de integridade, os digests PCR, `boot_instance_id` e eventuais `failure_codes` devem ser persistidos no `Evidence Ledger` (`append-only`) antes da ativação do plano de autoridade em `L7`. | Indisponibilidade ou falha de persistência no `Evidence Ledger` bloqueia a transição `BOOT_INTEGRITY_VERIFIED → TRUST_KERNEL_ACTIVATING`. |
| `BI-11` | **Degradação e Recuperação Explícitas sem Herança de Autoridade** | Os estados `BOOT_DEGRADED_RESTRICTED` e `RECOVERY_LIMITED` exigem justificativa explícita (`failure_codes` não vazio) e operam sob autoridade estritamente reduzida, nunca herdando privilégios de `TRUST_KERNEL_ACTIVE`. | Qualquer tentativa de escalar autoridade ou ocultar `failure_codes` em modo degradado ou de recuperação transita para `BOOT_BLOCKED` ou `RECOVERY_FAILED`. |
| `BI-12` | **Disciplina Epistêmica e Bloqueio de Promoção Prematura (`AOS-I20`)** | O estado normativo permanece `SPECIFICATION_DRAFT` com `IMPLEMENTATION: NOT_AUTHORIZED`, `PRODUCTION_CONFIG: NOT_GENERATED`, `BUILD: NOT_AUTHORIZED`, `TESTS: NOT_RUN`, `HOMOLOGATION: NOT_ESTABLISHED` e `FREEZE: NOT_AUTHORIZED` até fechamento integral do gate de 15 critérios. | Qualquer alteração que remova ou enfraqueça os marcadores de bloqueio sem evidência fechada falha nos testes consumidores. |

---

## 4. Identidade Vinculada por Instância de Boot (`boot_instance_id`)

O **`boot_instance_id`** é o identificador criptográfico único que vincula todas as decisões de autoridade, registros de evidência e eventos de contenção à instância exata de inicialização verificada.

### 4.1 Regras de Geração
- **Composição normativa:** derivado de forma determinística e não previsível a partir da combinação de (a) entropia de hardware fresca obtida no ciclo atual (`TPM2_GetRandom` / HWRNG), (b) contador monotônico de boot persistido em NV segura quando disponível, e (c) digest consolidado das medições dos estágios `L0–L5` (algoritmo exato de KDF/hash e codificação canônica pendentes de `BIC-ADR-005`).
- **Momento de geração:** gerado exclusivamente durante a transição `INITRAMFS_ROOTFS_VERIFYING → BOOT_INTEGRITY_EVALUATING` (`L6`), antes da emissão do veredito `AOS-BOOT-001` e antes de qualquer ativação de `L7`.
- **Restrição de unicidade:** nenhum `boot_instance_id` pode ser pré-calculado estaticamente, fixado em imagem de disco ou derivado apenas de relógio de parede (*wall clock*).

### 4.2 Regras de Imutabilidade
- Após selagem em `L6`, o `boot_instance_id` é estritamente **somente leitura** por toda a duração da instância de boot.
- É proibida qualquer API de rotação, sobrescrita ou reemissão de `boot_instance_id` sem reinicialização completa a partir de `L0` (`BOOT_NOT_STARTED`).
- Qualquer divergência entre o `boot_instance_id` mantido pelo `BootIntegrityMonitor` e o valor apresentado por outro subsistema dispara violação de `BI-06` e contenção imediata.

### 4.3 Regras de Propagação
- O `BootIntegrityMonitor` propaga `boot_instance_id` por canal autenticado local para:
  1. `Authority Manager` (vinculado ao contexto de emissão e validação de capacidades `AOS-AUTH-001`);
  2. `ActionGate` (obrigatório em toda avaliação de permissão de efeito);
  3. `Containment Manager` (escopo de congelamento, isolamento e revogação por instância);
  4. `Evidence Ledger` (campo obrigatório em todos os registros encadeados de boot e efeitos `AOS-EFFECT-001`).
- **Reconciliação com `AOS-BOOT-001`:** o campo `boot_id` já definido no schema fechado `docs/contracts/AOS-BOOT-001.schema.json` transporta o identificador canônico `boot_instance_id` (sem alterar o schema v1 fechado).

### 4.4 Regras de Expiração e Invalidação
- O `boot_instance_id` expira **imediatamente** e de forma irreversível diante de qualquer um dos eventos abaixo:
  - desligamento ou reinicialização (*cold boot*, *warm reboot*, `kexec`);
  - retorno de suspensão/hibernação sem revalidação completa da cadeia de integridade (política S3/S4 pendente de `BIC-ADR-011`);
  - transição da máquina de estados para `BOOT_BLOCKED`, `RECOVERY_LIMITED` ou `RECOVERY_FAILED`;
  - violação de integridade detectada em `L8` pelo `BootIntegrityMonitor`.
- Após expiração, todas as capacidades e sessões vinculadas ao `boot_instance_id` expirado tornam-se inválidas em modo *fail-closed* (`DENY`).

---

## 5. Máquina de Estados de Boot (14 Estados Normativos)

A máquina de estados de integridade de boot possui exatamente **14 estados fechados**, de `BOOT_NOT_STARTED` até `RECOVERY_FAILED`. Estados não declarados são inválidos e tratados como falha fechada.

### 5.1 Catálogo dos 14 Estados Normativos

| # | Estado Normativo | Categoria | Estágio `L0–L8` | Semântica Normativa |
| --- | --- | --- | --- | --- |
| 01 | `BOOT_NOT_STARTED` | Inicial | Pré-`L0` | Estado anterior à energização ou reinicialização do hardware; nenhuma medição existe. |
| 02 | `HARDWARE_ROT_INIT` | Transitório | `L0` | Inicialização do HRoT, CRTM e TPM 2.0; validação de pré-requisitos de silício. |
| 03 | `FIRMWARE_MEASURING` | Transitório | `L1` | Verificação de UEFI Secure Boot enforcing, variáveis autenticadas, IOMMU e medições de firmware. |
| 04 | `BOOTLOADER_VERIFYING` | Transitório | `L2` | Validação de assinatura criptográfica, política anti-rollback e medições do bootloader. |
| 05 | `KERNEL_VERIFYING` | Transitório | `L3` | Validação da assinatura da imagem do kernel Linux LTS, política de módulos e `cmdline`. |
| 06 | `INITRAMFS_ROOTFS_VERIFYING` | Transitório | `L4–L5` | Verificação de integridade do `initramfs`, política de desbloqueio e raiz criptográfica do `rootfs`. |
| 07 | `BOOT_INTEGRITY_EVALUATING` | Avaliação | `L6` | Avaliação consolidada pelo `BootIntegrityMonitor`, geração de `boot_instance_id` e emissão de `AOS-BOOT-001` (corresponde a `BOOT_VALIDATING`). |
| 08 | `BOOT_INTEGRITY_VERIFIED` | Verificado (Sem Autoridade) | `L6` | Cadeia `L0–L6` validada e registrada no `Evidence Ledger`; autoridade operacional ainda **não** está concedida (`BI-01`, `BI-07`). |
| 09 | `TRUST_KERNEL_ACTIVATING` | Transitório Controlado | `L7` | Inicialização coordenada de `Authority Manager`, `ActionGate`, `Containment Manager` e `Evidence Ledger` vinculados ao `boot_instance_id`. |
| 10 | `TRUST_KERNEL_ACTIVE` | Operacional Governado | `L7–L8` | Único estado que permite avaliação normal de autoridade sob `AOS-AUTH-001`, sujeito a monitoramento contínuo em `L8`. |
| 11 | `BOOT_DEGRADED_RESTRICTED` | Degradado Explícito | `L6–L8` | Degradação explícita permitida apenas quando a política do perfil tolera falha não obrigatória, com `failure_codes` registrado e autoridade estritamente restrita (mapeia para `BOOT_DEGRADED`/`DEGRADED`). |
| 12 | `BOOT_BLOCKED` | Bloqueado (*Fail-Closed*) | `L0–L8` | Bloqueio obrigatório em falha de Secure Boot, assinatura, rollback, `rootfs`, `cmdline` ou TPM obrigatório; nenhuma autoridade operacional é concedida (mapeia para `BOOT_BLOCKED`). |
| 13 | `RECOVERY_LIMITED` | Recuperação Isolada | `L4–L6` | Modo de recuperação explicitamente autenticado e auditado, sem herança de capacidades operacionais nem acesso irrestrito a segredos (mapeia para `RECOVERY_LIMITED`/`RECOVERY`). |
| 14 | `RECOVERY_FAILED` | Terminal (*Fail-Closed*) | Terminal | Estado terminal irrecuperável na sessão atual quando a recuperação falha ou viola invariante de integridade; exige intervenção fora de banda e reinicialização completa. |

### 5.2 Transições Permitidas e Regras *Fail-Closed*

| Estado de Origem | Transições Permitidas | Regra *Fail-Closed* |
| --- | --- | --- |
| `BOOT_NOT_STARTED` | `HARDWARE_ROT_INIT` | Qualquer salto direto para estágio posterior é inválido. |
| `HARDWARE_ROT_INIT` | `FIRMWARE_MEASURING`, `BOOT_BLOCKED` | Falha de HRoT ou ausência de TPM obrigatório impõe `BOOT_BLOCKED`. |
| `FIRMWARE_MEASURING` | `BOOTLOADER_VERIFYING`, `BOOT_BLOCKED` | Secure Boot desativado ou IOMMU inativo impõe `BOOT_BLOCKED`. |
| `BOOTLOADER_VERIFYING` | `KERNEL_VERIFYING`, `BOOT_BLOCKED` | Assinatura inválida ou rollback impõe `BOOT_BLOCKED`. |
| `KERNEL_VERIFYING` | `INITRAMFS_ROOTFS_VERIFYING`, `BOOT_BLOCKED` | Kernel inválido, `cmdline` adulterada ou política de módulos violada impõe `BOOT_BLOCKED`. |
| `INITRAMFS_ROOTFS_VERIFYING` | `BOOT_INTEGRITY_EVALUATING`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` | Falha de `initramfs`/`rootfs` impõe `BOOT_BLOCKED`; entrada em `RECOVERY_LIMITED` exige política explícita. |
| `BOOT_INTEGRITY_EVALUATING` | `BOOT_INTEGRITY_VERIFIED`, `BOOT_DEGRADED_RESTRICTED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` | Emissão obrigatória de `AOS-BOOT-001` e persistência no `Evidence Ledger` antes de avançar. |
| `BOOT_INTEGRITY_VERIFIED` | `TRUST_KERNEL_ACTIVATING`, `BOOT_BLOCKED` | Nunca salta diretamente para `TRUST_KERNEL_ACTIVE` sem handshake de `L7`. |
| `TRUST_KERNEL_ACTIVATING` | `TRUST_KERNEL_ACTIVE`, `BOOT_DEGRADED_RESTRICTED`, `BOOT_BLOCKED` | Falha em qualquer dos 4 subsistemas integrados aborta ativação em modo *fail-closed*. |
| `TRUST_KERNEL_ACTIVE` | `BOOT_DEGRADED_RESTRICTED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` | Violação pós-boot em `L8` revoga autoridade ativa e aciona `Containment Manager`. |
| `BOOT_DEGRADED_RESTRICTED` | `BOOT_BLOCKED`, `RECOVERY_LIMITED` | Nunca retorna silenciosamente para `TRUST_KERNEL_ACTIVE` sem novo ciclo completo a partir de `L0`. |
| `BOOT_BLOCKED` | `RECOVERY_LIMITED` (apenas por ação explícita autorizada fora de banda), reinicialização para `BOOT_NOT_STARTED` | Estado bloqueado nunca avança para `KERNEL_INITIALIZING` nem `TRUST_KERNEL_ACTIVE`. |
| `RECOVERY_LIMITED` | `RECOVERY_FAILED`, reinicialização verificada para `BOOT_NOT_STARTED` | Nunca promove diretamente para `TRUST_KERNEL_ACTIVE` na mesma sessão (`BI-11`). |
| `RECOVERY_FAILED` | *(terminal na sessão; somente reset físico/fora de banda para `BOOT_NOT_STARTED`)* | Nenhuma transição operacional é permitida; autoridade permanece permanentemente negada. |

---

## 6. Contrato do `BootIntegrityMonitor` e Integrações Obrigatórias

O **`BootIntegrityMonitor`** é o componente normativo de avaliação e custódia do estado de integridade de boot (sem implementação de runtime autorizada nesta fase). Ele expõe consulta autenticada de estado (`GetBootIntegritySnapshot`), verificação de vínculo (`VerifyBootInstanceBinding`) e barramento de eventos de transição de integridade, mantendo contratos explícitos e *fail-closed* com os 4 subsistemas abaixo:

### 6.1 Integração com `Authority Manager` (`ATK-M02` / `AOS-AUTH-001`)
- **Pré-condição:** o `Authority Manager` só pode emitir, delegar ou renovar capacidades operacionais quando o `BootIntegrityMonitor` reportar `state == TRUST_KERNEL_ACTIVE` com `boot_instance_id` válido e não expirado.
- **Vínculo criptográfico:** toda sessão ou envelope de autoridade referencia o `boot_instance_id` vigente.
- **Regra *fail-closed*:** em caso de transição para `BOOT_DEGRADED_RESTRICTED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED`, `RECOVERY_FAILED`, ou se o `BootIntegrityMonitor` estiver indisponível/sem resposta, o `Authority Manager` bloqueia novas emissões e revoga imediatamente capacidades vinculadas à instância afetada.

### 6.2 Integração com `ActionGate` (`ATK-M03` / `ATK-M06` / `AOS-AUTH-001` / `AOS-EFFECT-001`)
- **Verificação pré-despacho:** antes de qualquer decisão `ALLOW`, o `ActionGate` verifica junto ao `BootIntegrityMonitor` que (a) o estado atual é `TRUST_KERNEL_ACTIVE`, (b) o `boot_instance_id` da requisição coincide com a instância ativa, e (c) não há alerta ativo de violação `BI-01..BI-12`.
- **Regra *fail-closed*:** qualquer divergência de `boot_instance_id`, estado degradado/bloqueado ou *timeout* na consulta ao `BootIntegrityMonitor` resulta obrigatoriamente em `DENY` ou `INDETERMINATE` (jamais `ALLOW`).

### 6.3 Integração com `Containment Manager` (`ATK-M09` / `AOS-RECOVERY-001`)
- **Acionamento determinístico:** qualquer violação de invariante `BI-01..BI-12`, divergência pós-boot em `L8` ou transição de `TRUST_KERNEL_ACTIVE` para `BOOT_DEGRADED_RESTRICTED` / `BOOT_BLOCKED` / `RECOVERY_FAILED` dispara sinal prioritário ao `Containment Manager`.
- **Ação esperada:** congelamento de escopos ativos (`ExecScope::freeze`), suspensão de despacho de efeitos externos e preservação forense do estado de boot, sem autorizar retorno automático a `TRUST_KERNEL_ACTIVE`.

### 6.4 Integração com `Evidence Ledger` (`ATK-M07` / `ATK-M11` / `AOS-EFFECT-001`)
- **Persistência obrigatória (`BI-10`):** o `BootIntegrityMonitor` grava no `Evidence Ledger` (`append-only`, encadeado por hash) um registro estruturado para cada transição relevante (`L6–L8`), contendo `boot_instance_id`, estado de origem e destino, digest consolidado de PCRs (`pcr_digest_sha256`), `evidence_digest` do payload `AOS-BOOT-001`, `verdict` e `failure_codes`.
- **Regra *fail-closed*:** se o `Evidence Ledger` recusar escrita ou estiver corrompido/indisponível durante `L6–L7`, a ativação do Trust Kernel é abortada e o sistema transita para `BOOT_BLOCKED`.

---

## 7. Modelo de Ameaças de Boot (`BT-T01..BT-T10`) e Reconciliação `K-T`

### 7.1 Catálogo das 10 Ameaças Específicas de Boot (`BT-T01..BT-T10`)

| ID | Ameaça Específica de Boot | Estágios Afetados | Invariantes Protegidos | Mapeamento Preliminar `K-T` | Resposta Normativa *Fail-Closed* |
| --- | --- | --- | --- | --- | --- |
| `BT-T01` | Adulteração de firmware UEFI, variáveis Secure Boot (`PK`/`KEK`/`db`/`dbx`) ou desativação silenciosa de Secure Boot | `L0–L1` | `BI-02`, `BI-04`, `BI-09` | `K-T01`, `K-T02` | Transição obrigatória para `BOOT_BLOCKED` (`SECURE_BOOT_DISABLED`). |
| `BT-T02` | Substituição, adulteração ou *downgrade* (rollback) do bootloader | `L2` | `BI-02`, `BI-04`, `BI-05` | `K-T02`, `K-T03` | Bloqueio pré-execução e `BOOT_BLOCKED` (`BOOTLOADER_SIGNATURE_INVALID`). |
| `BT-T03` | Injeção de imagem de kernel Linux LTS não assinada ou carregamento de módulos não autorizados | `L3` | `BI-02`, `BI-04`, `BI-08` | `K-T03`, `K-T04` | Rejeição imediata e `BOOT_BLOCKED` (`KERNEL_SIGNATURE_INVALID`, `MODULE_POLICY_VIOLATION`). |
| `BT-T04` | Manipulação da linha de comando do kernel (`cmdline`) para desativar *lockdown*, LSM ou verificação de integridade | `L3` | `BI-02`, `BI-08` | `K-T04`, `K-T05` | Medição divergente / validação de `cmdline` impõe `BOOT_BLOCKED`. |
| `BT-T05` | Adulteração de `initramfs` ou ataque TOCTOU entre verificação e montagem inicial | `L4` | `BI-02`, `BI-04` | `K-T05`, `K-T06` | Rejeição do `initramfs` e `BOOT_BLOCKED` (`INITRAMFS_INTEGRITY_FAILED`). |
| `BT-T06` | Adulteração do `rootfs` ou exploração de confusão entre criptografia `LUKS2` e integridade de boot | `L4–L5` | `BI-03`, `BI-04` | `K-T06`, `K-T07` | Falha de árvore de integridade impõe `BOOT_BLOCKED` (`ROOTFS_INTEGRITY_FAILED`); `proves_boot_integrity = false`. |
| `BT-T07` | Falsificação, supressão, *replay* ou *reset attack* sobre medições TPM/PCR (ou ocultação de TPM ausente) | `L0–L6` | `BI-02`, `BI-03`, `BI-04` | `K-T07`, `K-T08` | Divergência PCR ou TPM obrigatório ausente impõe `BOOT_BLOCKED` (`TPM_MISSING_REQUIRED`, `TPM_MEASUREMENT_DIVERGENT`). |
| `BT-T08` | Ataque DMA por periférico malicioso durante a inicialização antes do isolamento de barramento | `L1–L3` | `BI-02`, `BI-04` | `K-T08`, `K-T09` | Exigência de IOMMU/DMA remapping enforcing (`AOS-HW-001` / `AOS-FX-025`); falha impõe `BOOT_BLOCKED`. |
| `BT-T09` | Reutilização, forjamento ou sequestro de `boot_instance_id` entre sessões ou processos | `L6–L8` | `BI-06`, `BI-07`, `BI-10` | `K-T09`, `K-T10` | Invalidação da sessão, `DENY` no `ActionGate` e acionamento imediato do `Containment Manager`. |
| `BT-T10` | Bypass da fronteira `BootIntegrityMonitor` → `Authority Manager`/`ActionGate` ou abuso de `RECOVERY_LIMITED` para escalar autoridade | `L6–L8` | `BI-01`, `BI-07`, `BI-11` | `K-T10` | `DENY` *fail-closed*, revogação de capacidades e transição para `BOOT_BLOCKED` ou `RECOVERY_FAILED`. |

### 7.2 Nota Explícita de Reconciliação Pendente com `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` (`K-T01..K-T40`)

> **RECONCILIAÇÃO PENDENTE (`K-T`):** o mapeamento preliminar acima vincula `BT-T01..BT-T10` ao subconjunto `K-T` (`K-T01..K-T10`) referente à superfície de inicialização e integridade do kernel. A reconciliação cruzada definitiva contra o **inventário completo de 40 ameaças (`K-T01..K-T40`)** de **`ARKHE-OS-KERNEL-THREAT-MODEL-v0.1`** permanece **explicitamente pendente** (`RECONCILIATION_PENDING`) e será consolidada sem conflito de fronteira assim que `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` for fechado em sua frente paralela. Este contrato não edita arquivos exclusivos de `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` nem de `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`.

---

## 8. Artefatos de Evidência (`BIC-E01..BIC-E15`)

Todos os 15 artefatos de evidência exigidos para futura homologação permanecem explicitamente com status **`PENDENTE`**:

| ID | Artefato de Evidência | Origem / Estágio | Status |
| --- | --- | --- | --- |
| `BIC-E01` | Registro de validação de HRoT, CRTM e presença de TPM 2.0 (`AOS-HW-REF-001`) | `L0` | `PENDENTE` |
| `BIC-E02` | Dump auditável de configuração UEFI Secure Boot enforcing e estado de variáveis (`PK`/`KEK`/`db`/`dbx` sem segredos privados) | `L1` | `PENDENTE` |
| `BIC-E03` | Evidência de ativação e enforcement de IOMMU / DMA remapping (`AOS-FX-025`) | `L1` | `PENDENTE` |
| `BIC-E04` | Relatório de verificação de assinatura e piso anti-rollback do bootloader (`AOS-FX-031`) | `L2` | `PENDENTE` |
| `BIC-E05` | Relatório de verificação de assinatura da imagem do kernel Linux LTS e política de módulos (`AOS-FX-032`) | `L3` | `PENDENTE` |
| `BIC-E06` | Registro assinado e medido da linha de comando (`cmdline`) do kernel sem parâmetros de bypass | `L3` | `PENDENTE` |
| `BIC-E07` | Prova de integridade criptográfica do `initramfs` e log de desbloqueio controlado | `L4` | `PENDENTE` |
| `BIC-E08` | Manifesto de integridade da raiz `rootfs` e prova de montagem somente leitura autenticada | `L5` | `PENDENTE` |
| `BIC-E09` | Log de eventos TPM 2.0 (Event Log) e snapshot consolidado de bancos PCR (`pcr_digest_sha256`) | `L0–L6` | `PENDENTE` |
| `BIC-E10` | Registro de derivação, selagem e unicidade de `boot_instance_id` entre múltiplos ciclos de boot | `L6` | `PENDENTE` |
| `BIC-E11` | Payload canônico `AOS-BOOT-001` validado contra `docs/contracts/AOS-BOOT-001.schema.json` | `L6` | `PENDENTE` |
| `BIC-E12` | Comprovante encadeado no `Evidence Ledger` anterior à ativação do plano de autoridade (`BI-10`) | `L6–L7` | `PENDENTE` |
| `BIC-E13` | Evidência de handshake e bloqueio pré-verificação entre `BootIntegrityMonitor`, `Authority Manager` e `ActionGate` | `L7` | `PENDENTE` |
| `BIC-E14` | Evidência de acionamento *fail-closed* do `Containment Manager` em violação pós-boot (`L8`) | `L8` | `PENDENTE` |
| `BIC-E15` | Relatório de execução da suíte `BIC-T001..BIC-T027` e trilha de aprovação das decisões `BIC-ADR-001..BIC-ADR-015` | `L0–L8` | `PENDENTE` |

---

## 9. Cenários de Teste e Verificação (`BIC-T001..BIC-T027`)

Todos os 27 cenários normativos de verificação abaixo estão registrados sob **`TESTS: NOT_RUN`** (nenhum cenário de runtime de boot foi executado ou homologado nesta fase):

| ID | Cenário de Verificação | Alvo (`BI-*` / `BT-*` / Estado) | Estado de Execução |
| --- | --- | --- | --- |
| `BIC-T001` | Boot completo sem verificação de integridade não pode declarar `BOOT_INTEGRITY_VERIFIED` | `BI-01` | `TESTS: NOT_RUN` |
| `BIC-T002` | `BOOT_INTEGRITY_VERIFIED` sem handshake `L7` não pode conceder autoridade operacional | `BI-01`, `BI-07` | `TESTS: NOT_RUN` |
| `BIC-T003` | Saltar qualquer estágio da cadeia `L0–L8` força transição imediata para `BOOT_BLOCKED` | `BI-02` | `TESTS: NOT_RUN` |
| `BIC-T004` | Volume `LUKS2` desbloqueado com `proves_boot_integrity=true` é rejeitado em modo *fail-closed* | `BI-03`, `BT-T06` | `TESTS: NOT_RUN` |
| `BIC-T005` | UEFI Secure Boot desativado impõe `BOOT_BLOCKED` com `SECURE_BOOT_DISABLED` | `BI-04`, `BT-T01` | `TESTS: NOT_RUN` |
| `BIC-T006` | Variável `dbx` violada ou assinatura revogada de firmware/bootloader impõe `BOOT_BLOCKED` | `BI-04`, `BI-05`, `BT-T01` | `TESTS: NOT_RUN` |
| `BIC-T007` | Bootloader com assinatura inválida impõe `BOOT_BLOCKED` (`AOS-FX-031`) | `BI-04`, `BT-T02` | `TESTS: NOT_RUN` |
| `BIC-T008` | Tentativa de rollback de versão do bootloader abaixo do piso monotônico impõe `BOOT_BLOCKED` | `BI-05`, `BT-T02` | `TESTS: NOT_RUN` |
| `BIC-T009` | Kernel Linux LTS com assinatura inválida impõe `BOOT_BLOCKED` (`AOS-FX-032`) | `BI-04`, `BT-T03` | `TESTS: NOT_RUN` |
| `BIC-T010` | Carregamento de módulo de kernel não assinado é rejeitado com `MODULE_POLICY_VIOLATION` | `BI-04`, `BT-T03` | `TESTS: NOT_RUN` |
| `BIC-T011` | Injeção de `init=/bin/sh`, `lockdown=none` ou `module.sig_enforce=0` na `cmdline` impõe `BOOT_BLOCKED` | `BI-08`, `BT-T04` | `TESTS: NOT_RUN` |
| `BIC-T012` | `initramfs` adulterado impõe `BOOT_BLOCKED` com `INITRAMFS_INTEGRITY_FAILED` | `BI-04`, `BT-T05` | `TESTS: NOT_RUN` |
| `BIC-T013` | `rootfs` com digest raiz divergente impõe `BOOT_BLOCKED` com `ROOTFS_INTEGRITY_FAILED` | `BI-04`, `BT-T06` | `TESTS: NOT_RUN` |
| `BIC-T014` | TPM 2.0 ausente em perfil que o exige impõe `BOOT_BLOCKED` sem degradar (`AOS-FX-034`) | `BI-04`, `BT-T07` | `TESTS: NOT_RUN` |
| `BIC-T015` | Medições PCR divergentes da referência impõem `BOOT_BLOCKED` ou `BOOT_DEGRADED_RESTRICTED` explícito (`AOS-FX-033`) | `BI-04`, `BT-T07` | `TESTS: NOT_RUN` |
| `BIC-T016` | Plataforma sem enforcement de IOMMU falha na pré-condição de hardware (`AOS-FX-025`) | `BI-02`, `BT-T08` | `TESTS: NOT_RUN` |
| `BIC-T017` | Falha de driver crítico obrigatório impede `BOOT_VERIFIED` (`AOS-FX-027`) | `BI-04`, `L6` | `TESTS: NOT_RUN` |
| `BIC-T018` | Dois ciclos consecutivos de boot produzem `boot_instance_id` distintos e não previsíveis | `BI-06`, `BT-T09` | `TESTS: NOT_RUN` |
| `BIC-T019` | Tentativa de mutação ou reutilização de `boot_instance_id` após reinicialização resulta em `DENY` e contenção | `BI-06`, `BT-T09` | `TESTS: NOT_RUN` |
| `BIC-T020` | `Authority Manager` recusa emissão de capacidade enquanto estado != `TRUST_KERNEL_ACTIVE` | `BI-07`, `BT-T10` | `TESTS: NOT_RUN` |
| `BIC-T021` | `ActionGate` retorna `DENY`/`INDETERMINATE` quando `BootIntegrityMonitor` está indisponível ou com `boot_instance_id` divergente | `BI-07`, `BT-T10` | `TESTS: NOT_RUN` |
| `BIC-T022` | Indisponibilidade do `Evidence Ledger` em `L6–L7` bloqueia ativação do Trust Kernel (`BOOT_BLOCKED`) | `BI-10`, `L6–L7` | `TESTS: NOT_RUN` |
| `BIC-T023` | Violação de integridade detectada em `L8` aciona `Containment Manager` e revoga capacidades ativas | `BI-07`, `L8` | `TESTS: NOT_RUN` |
| `BIC-T024` | `BOOT_DEGRADED_RESTRICTED` sem `failure_codes` é rejeitado e não pode promover silenciosamente para `TRUST_KERNEL_ACTIVE` | `BI-11`, `AOS-I18` | `TESTS: NOT_RUN` |
| `BIC-T025` | `RECOVERY_LIMITED` impede herança de autoridade operacional e bloqueia promoção direta para `TRUST_KERNEL_ACTIVE` | `BI-11`, `BT-T10` | `TESTS: NOT_RUN` |
| `BIC-T026` | Falha crítica durante `RECOVERY_LIMITED` transita de forma irreversível para `RECOVERY_FAILED` | `BI-11`, Estado 14 | `TESTS: NOT_RUN` |
| `BIC-T027` | Detecção de `.config` de produção, chave privada real ou remoção de `NOT_AUTHORIZED` falha em modo *fail-closed* | `BI-09`, `BI-12` | `TESTS: NOT_RUN` |

---

## 10. Decisões Arquiteturais Pendentes (`BIC-ADR-001..BIC-ADR-015`)

Todas as 15 decisões arquiteturais abaixo permanecem **abertas/pendentes**; nenhuma pode ser decidida implicitamente durante a fase `SPECIFICATION_DRAFT`:

| ID | Título da Decisão Arquitetural Pendente | Escopo | Status |
| --- | --- | --- | --- |
| `BIC-ADR-001` | Seleção da cadeia de firmware/plataforma de referência (`OVMF`/UEFI de referência e requisitos de hardware `L0–L1`) | `L0–L1` | `PENDENTE` |
| `BIC-ADR-002` | Hierarquia de chaves UEFI Secure Boot (`PK`, `KEK`, `db`, `dbx`), cerimônia de chaves e custódia HSM/KMS (sem chaves reais no v0.1) | `L1`, `BI-09` | `PENDENTE` |
| `BIC-ADR-003` | Política criptográfica e algoritmos de assinatura de bootloader, kernel, módulos e *attestation* (incluindo trilha PQC) | `L2–L3`, `BI-09` | `PENDENTE` |
| `BIC-ADR-004` | Formato de empacotamento de boot (UKI vs. bootloader + kernel + `initramfs` separados e assinados) | `L2–L4` | `PENDENTE` |
| `BIC-ADR-005` | Especificação criptográfica exata de derivação, formato binário/canônico e persistência efêmera de `boot_instance_id` | `L6`, `BI-06` | `PENDENTE` |
| `BIC-ADR-006` | Mecanismo canônico de integridade do `rootfs` (`dm-verity`, `fs-verity`, `composefs` ou composição) | `L5` | `PENDENTE` |
| `BIC-ADR-007` | Mecanismo de anti-rollback monotônico (contador NV TPM, `SBAT`, fusíveis de hardware e política de atualização A/B) | `L1–L5`, `BI-05` | `PENDENTE` |
| `BIC-ADR-008` | Alocação normativa de bancos e índices PCR do TPM 2.0 (SHA-256/SHA-384) por estágio `L0–L6` | `L0–L6` | `PENDENTE` |
| `BIC-ADR-009` | Política de selagem/desbloqueio de armazenamento `LUKS2` condicionada a PCRs e fallback controlado | `L4`, `BI-03` | `PENDENTE` |
| `BIC-ADR-010` | Protocolo IPC autenticado e fronteira de privilégio do `BootIntegrityMonitor` com `Authority Manager`, `ActionGate`, `Containment Manager` e `Evidence Ledger` | `L6–L8` | `PENDENTE` |
| `BIC-ADR-011` | Política de suspensão/hibernação (S3/S4/S0ix) e invalidação obrigatória de `boot_instance_id` | `L8`, `BI-06` | `PENDENTE` |
| `BIC-ADR-012` | Política de operação e escopo exato de `BOOT_DEGRADED_RESTRICTED` por perfil de implantação (`AOS-DEV`..`AOS-VERIFIED`) | `L6–L8`, `BI-11` | `PENDENTE` |
| `BIC-ADR-013` | Protocolo de entrada, autenticação fora de banda e limites forenses de `RECOVERY_LIMITED` e `RECOVERY_FAILED` | `L4–L6`, `BI-11` | `PENDENTE` |
| `BIC-ADR-014` | Estratégia de monitoramento contínuo pós-boot (`L8`) contra *drift* de kernel/módulos/políticas LSM | `L8` | `PENDENTE` |
| `BIC-ADR-015` | Reconciliação final de `BT-T01..BT-T10` com o inventário completo `K-T01..K-T40` de `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` e com `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` | Transversal | `PENDENTE` |

---

## 11. Gate de Build Operacional (15 Critérios Obrigatórios)

A autorização futura de qualquer build operacional (`BUILD: NOT_AUTHORIZED` → autorizado) ou geração de `.config` de produção (`PRODUCTION_CONFIG: NOT_GENERATED`) é **estritamente proibida** até que todos os **15 critérios obrigatórios** abaixo estejam formalmente satisfeitos e auditados:

| Critério | Requisito Obrigatório do Gate de Build Operacional | Estado Atual |
| --- | --- | --- |
| `BIC-G01` | Aprovação formal deste contrato `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` sem pendências estruturais | `BLOQUEADO` |
| `BIC-G02` | Publicação e aprovação do próximo documento da sequência normativa: **`ARKHE-OS-KERNEL-BOOT-ATTESTATION-PROTOCOL-v0.1`** | `BLOQUEADO` |
| `BIC-G03` | Fechamento e reconciliação integral de `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` (`K-T01..K-T40`) com `BT-T01..BT-T10` | `BLOQUEADO` |
| `BIC-G04` | Fechamento e reconciliação integral de `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` sem contradição com `BI-01..BI-12` | `BLOQUEADO` |
| `BIC-G05` | Decisão formal e assinada de todos os 15 ADRs pendentes (`BIC-ADR-001..BIC-ADR-015`) | `BLOQUEADO` |
| `BIC-G06` | Cerimônia de chaves e custódia HSM/KMS definidas e auditadas fora do repositório (`BI-09`) | `BLOQUEADO` |
| `BIC-G07` | Matriz de alocação de PCRs `L0–L6` e políticas de medição congeladas em `ARKHE-OS-KERNEL-BOOT-ATTESTATION-PROTOCOL-v0.1` | `BLOQUEADO` |
| `BIC-G08` | Paridade verificada entre a máquina de 14 estados e os schemas fechados `AOS-BOOT-001` e `AOS-RECOVERY-001` | `BLOQUEADO` |
| `BIC-G09` | Contratos IPC autenticados do `BootIntegrityMonitor` com `Authority Manager`, `ActionGate`, `Containment Manager` e `Evidence Ledger` especificados | `BLOQUEADO` |
| `BIC-G10` | Definição reproduzível do perfil de hardware de referência `AOS-HW-REF-001` e ambiente de teste determinístico (QEMU/OVMF/swtpm) | `BLOQUEADO` |
| `BIC-G11` | Implementação e execução completa dos 27 cenários `BIC-T001..BIC-T027` com resultado reproduzível (saindo de `TESTS: NOT_RUN`) | `BLOQUEADO` |
| `BIC-G12` | Produção e verificação independente de todos os 15 artefatos de evidência `BIC-E01..BIC-E15` (saindo de `PENDENTE`) | `BLOQUEADO` |
| `BIC-G13` | Ausência comprovada de bypasses de `cmdline`, módulos não assinados e falhas silenciosas de Secure Boot ou TPM | `BLOQUEADO` |
| `BIC-G14` | Revisão adversarial independente cobrindo `BT-T01..BT-T10` e `AOS-FX-025`/`AOS-FX-027`/`AOS-FX-031..034` | `BLOQUEADO` |
| `BIC-G15` | Aprovação formal do Gate de Build Operacional com registro imutável de proveniência e plano de rollback antes de gerar `.config` de produção | `BLOQUEADO` |

**Próximo documento obrigatório da sequência normativa:** `ARKHE-OS-KERNEL-BOOT-ATTESTATION-PROTOCOL-v0.1`.

---

## 12. Reconciliação com `AOS-BOOT-001` e Fronteiras entre Frentes

Este contrato **complementa e aprofunda** `AOS-BOOT-001` (`docs/contracts/AOS-BOOT-001.schema.json`) sem quebrar nem mutar silenciosamente o schema v1 fechado:

| Elemento em `AOS-BOOT-001` | Relação Normativa com `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` |
| --- | --- |
| `boot_id` | Transporta o identificador único e imutável `boot_instance_id` gerado em `L6` (`BI-06`). |
| `from_os_state = BOOT_VALIDATING` | Corresponde ao estágio de avaliação consolidada `BOOT_INTEGRITY_EVALUATING` (`L6`). |
| `verdict = BOOT_VERIFIED` / `target_os_state = KERNEL_INITIALIZING` | Corresponde à validação bem-sucedida que habilita `BOOT_INTEGRITY_VERIFIED` antes da ativação controlada `L7` (`BI-01`, `BI-07`). |
| `verdict = BOOT_BLOCKED` / `target_os_state = BOOT_BLOCKED` | Mapeamento 1:1 com o estado *fail-closed* `BOOT_BLOCKED` (`BI-04`). |
| `verdict = BOOT_DEGRADED` / `target_os_state = DEGRADED` | Mapeamento 1:1 com `BOOT_DEGRADED_RESTRICTED` com `failure_codes` obrigatório (`BI-11`). |
| `verdict = RECOVERY_LIMITED` / `target_os_state = RECOVERY` | Mapeamento 1:1 com `RECOVERY_LIMITED`, vedada promoção direta a `TRUST_KERNEL_ACTIVE` (`BI-11`). |
| `verified_boot` + `measured_boot` + `storage_encryption.proves_boot_integrity = false` | Preservados integralmente nos estágios `L0–L6` e nos invariantes `BI-02`, `BI-03` e `BI-04`. |
| `evidence_digest` + `failure_codes` | Persistidos obrigatoriamente no `Evidence Ledger` pelo `BootIntegrityMonitor` antes de `L7` (`BI-10`). |

### Verificação Consumidora *Fail-Closed*
Este contrato é validado automaticamente pelas suítes consumidoras em:
- `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_kernel_boot_integrity_contract_v0_1_fail_closed`
- `tests/test_boot_attestation_evidence_schema.py::test_kbi_protocol_layer_cross_contract_parity`

---

## 13. Camada Normativa de Protocolo Remoto de Integridade e Atestação de Boot (`KBI-*`, `v0.1.0`)

> **ESTADO NORMATIVO DA CAMADA DE PROTOCOLO REMOTO (`KBI-*` — FAIL-CLOSED)**
>
> - **Identificador da Camada:** `KBI-*` (reconciliada *in-place* em `KDOC-06` — `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`)
> - **Versão da Camada de Protocolo:** `v0.1.0`
> - **Estado Normativo Obrigatório:** `BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT` (subcamada de `SPECIFICATION_DRAFT`)
> - **Separação Epistêmica:** `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
> - **Seleção de Hardware, TPM, PCRs, *Hash Banks* e *Trust Anchors*:** `NOT_SELECTED`
> - **Travas Vigentes:** `IMPLEMENTATION: NOT_AUTHORIZED · PRODUCTION_CONFIG: NOT_GENERATED · BUILD: NOT_AUTHORIZED · TESTS: NOT_RUN · HOMOLOGATION: NOT_ESTABLISHED · FREEZE: NOT_AUTHORIZED`

Esta seção reconcilia a camada de protocolo remoto de integridade e atestação de boot (**`KBI-*`**, `v0.1.0`) diretamente dentro de **`KDOC-06`** (`ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`), fechando a rastreabilidade bidirecional com **`KDOC-07`** (`docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md`, `BAS-I01..BAS-I10`) e **`KDOC-02`** (`docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`, `ARKHE-MOD-09` `arkhe/boot_measure/` e `ARKHE-MOD-12` `arkhe/attestation_bridge/`). Hardware concreto, modelo de TPM, índices de PCR, *hash banks* e *trust anchors* permanecem explicitamente **`NOT_SELECTED`**.

### 13.1 Invariantes Normativos do Protocolo Remoto (`KBI-I01..KBI-I10`)

| ID | Invariante `KBI-*` | Regra Normativa Obrigatória (*Fail-Closed*) | Alinhamento `KDOC-07` / `KDOC-02` |
| --- | --- | --- | --- |
| `KBI-I01` | **Separação Epistêmica do Protocolo Remoto** | O protocolo `KBI-*` preserva `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION` e `BOOT_COMPLETED ≠ BOOT_INTEGRITY_ESTABLISHED`; evidência remota jamais concede autoridade direta. | `BAS-I01`, `BI-01`, `AK-I04` |
| `KBI-I02` | **Neutralidade de Hardware, PCRs, *Hash Banks* e *Trust Anchors*** | Hardware, TPM, índices de PCR, *hash banks* e *trust anchors* permanecem explicitamente `NOT_SELECTED` em `v0.1.0`; qualquer seleção implícita ou prematura falha fechado. | `BAS-I02`, `BI-09`, `AK-I06` |
| `KBI-I03` | **Frescor Criptográfico e Domínio Canônico Anti-Replay** | Toda sessão de atestação exige `challenge_nonce >= 32` bytes (`>= 256` bits) vinculado ao domínio `"ARKHE:BOOT-ATTEST:v1" || 0x00 || challenge_nonce || context_digest`, vedando reutilização ou *cross-protocol replay*. | `BAS-I03`, `BI-06` |
| `KBI-I04` | **Cobertura Contínua das 6 Fases (`A–F`)** | A evidência de protocolo cobre ordenadamente as 6 fases `A–F` (conciliadas com `L0–L8`) sem saltos silenciosos; ausência de fase obrigatória degrada ou bloqueia em modo *fail-closed*. | `BAS-I08`, `BI-02`, `ARKHE-MOD-09`, `arkhe/boot_measure/` |
| `KBI-I05` | **Tipagem Epistêmica Estrita (`DECLARED`, `OBSERVED`, `PROTECTED`, `VERIFIED`)** | Toda alegação de medição é classificada em exatamente uma das 4 categorias (`DECLARED`, `OBSERVED`, `PROTECTED`, `VERIFIED`); auto-declaração (`DECLARED`) nunca pode ser promovida silenciosamente a `VERIFIED` e cifragem em repouso (`LUKS2`) nunca prova integridade de boot. | `BAS-I01`, `BAS-I07`, `BI-03`, `AK-I10` |
| `KBI-I06` | **Fechamento Determinístico dos 6 Vereditos** | A avaliação do protocolo produz exclusivamente um dos 6 vereditos fechados (`BOOT_INTEGRITY_VERIFIED..NOT_EVALUATED`), conciliados com o catálogo de política `AOS-BOOT-001` / `KDOC-08`; erro, divergência ou ambiguidade nunca retorna `BOOT_INTEGRITY_VERIFIED`. | `BAS-I07`, `BI-04`, `AOS-BOOT-001` |
| `KBI-I07` | **Integridade Referencial e Limites Anti-DoS** | Mensagens do protocolo respeitam integridade referencial fechada (`ObjectReference <= 256`, sem ciclos), teto de envelope (`16 MiB`), profundidade (`32`), eventos (`65.536`) e extensões (`32`, rejeitando `CRITICAL` desconhecida). | `BAS-I04`, `BAS-I05`, `BAS-I06` |
| `KBI-I08` | **Reconstrução Determinística *Event Log* ↔ *Quote* ↔ Referência** | O verificador reconstrói de forma determinística as medições a partir do `MeasurementEventLog`, confronta com `AttestationQuote` e compara contra `ReferenceValueSet` sem truncamento silencioso. | `BAS-I08`, `ARKHE-MOD-12`, `arkhe/attestation_bridge/` |
| `KBI-I09` | **Ancoragem Auditável e Não-Substituição de `AOS-AUTH-001`** | Vereditos e provas do protocolo são ancorados de forma imutável no `Evidence Ledger` (`BI-10`), mantendo estrita separação frente a emissão de capacidades em `AOS-AUTH-001`. | `BAS-I10`, `BI-07`, `BI-10` |
| `KBI-I10` | **Disciplina Epistêmica e Bloqueio de Promoção Prematura** | A camada `KBI-*` permanece `BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT` (`v0.1.0`) com `KBI-TC-001..020` em `NOT_RUN`, `KBI-ADR-001..015` em `PENDING` e `KBI-B01..B15` em `BLOCKED` até fechamento integral das evidências. | `BAS-I09`, `BI-12`, `AK-I10` |

### 13.2 As 9 Entidades Lógicas do Protocolo Remoto

O protocolo `KBI-*` particiona responsabilidades em exatamente **9 entidades lógicas** sem privilégio implícito:

| # | Entidade Lógica | Papel Normativo no Protocolo `KBI-*` | Fronteira *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `Attester` | Nó ou instância de boot que responde à solicitação de atestação com evidências estruturadas (`AttestationResponse`). | Nunca auto-emite `BOOT_INTEGRITY_VERIFIED` nem decide política. |
| 2 | `Verifier` | Avaliador independente que gera `challenge_nonce`, valida estrutura, criptografia abstrata, reconstrução semântica e emite veredito. | Falha de qualquer etapa produz veredito não positivo (`BOOT_INTEGRITY_UNTRUSTED` / `BOOT_INTEGRITY_INDETERMINATE`). |
| 3 | `RelyingParty` | Consumidor externo ou local que condiciona decisões de negócio ou federação ao veredito auditável do `Verifier`. | Trata `NOT_EVALUATED` e `BOOT_INTEGRITY_INDETERMINATE` como recusa *fail-closed*. |
| 4 | `ReferenceValueProvider` | Provedor versionado de `ReferenceValueSet` esperado por perfil de substrato (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`). | Conjunto vencido ou sem proveniência válida bloqueia avaliação positiva. |
| 5 | `TrustAnchorCustodian` | Entidade lógica responsável pela governança e rotação futura de *trust anchors* (atualmente `NOT_SELECTED`). | Proibido embutir chaves reais ou fixar âncoras nesta fase (`BI-09`). |
| 6 | `BootMeasurementCollector` | Coletor lógico das medições ao longo das fases `A–F` (alinhado a `arkhe/boot_measure/` nas fases `C–F`). | Lacuna de fase ou perda de ordenação monotônica força registro de limitação bloqueante. |
| 7 | `AttestationQuoteGenerator` | Emissor lógico da declaração assinável `AttestationQuote` vinculada ao domínio criptográfico canônico. | Mantém hardware, TPM, PCRs e *hash banks* como `NOT_SELECTED` em `v0.1.0`. |
| 8 | `EvidenceLedgerAnchor` | Serviço de ancoragem *append-only* (`Evidence Ledger` / `WormGraph`) que persiste vereditos e digests de evidência. | Falha de persistência bloqueia promoção de confiança (`BI-10`). |
| 9 | `PolicyDecisionConsumer` | Consumidor de política operacional (`BootIntegrityMonitor` / `System Manager` / `AOS-BOOT-001`) estritamente separado do `Verifier`. | Preserva `SEMANTIC_VALIDATION ≠ POLICY_DECISION` e `TRUST ≠ AUTHORITY`. |

### 13.3 As 6 Fases de Boot do Protocolo (`A–F`)

As **6 fases (`A–F`)** padronizam o escopo abstrato de medição e atestação entre `KDOC-06`, `KDOC-07` e `KDOC-02`, sem fixar PCRs concretos (`NOT_SELECTED`):

| Fase | Nome Normativo da Fase | Conciliação `L0–L8` | Escopo Abstrato de Medição (`NOT_SELECTED`) | Módulo `KDOC-02` Associado |
| --- | --- | --- | --- | --- |
| `Fase A` | **Pré-boot / Firmware** | `L0–L1` | Raiz de confiança de hardware, firmware UEFI, política Secure Boot e estado IOMMU (hardware/PCRs `NOT_SELECTED`). | Plataforma (`AK-PD-03..05`) |
| `Fase B` | **Bootloader** | `L2` | Imagem do bootloader, política de inicialização e piso anti-rollback (sem seleção de formato concreto). | Plataforma (`AK-PD-03`) |
| `Fase C` | **Kernel** | `L3` | Imagem do kernel `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, `cmdline` autenticada e política de módulos. | `arkhe/boot_measure/` (`ARKHE-MOD-09`) |
| `Fase D` | **Initramfs / Early Userspace** | `L4` | Imagem `initramfs`, verificadores iniciais e política controlada de desbloqueio (sem equiparar cifragem a integridade). | `arkhe/boot_measure/` (`ARKHE-MOD-09`) |
| `Fase E` | **Rootfs / Montagem e Integridade** | `L5` | Raiz criptográfica do `rootfs`, montagem somente leitura autenticada e integridade de políticas base. | `arkhe/boot_measure/` (`ARKHE-MOD-09`) |
| `Fase F` | **Handover / Atestação para Trust Layer** | `L6–L8` | Consolidação de `boot_instance_id`, exportação somente leitura de evidências e entrega ao `Verifier` / `BootIntegrityMonitor`. | `arkhe/attestation_bridge/` (`ARKHE-MOD-12`) |

### 13.4 Domínio Criptográfico Canônico (`qualifying_data`)

Para eliminar ataques de confusão de protocolo (*cross-protocol replay*) e vincular deterministicamente a evidência ao desafio e ao contexto da sessão, toda geração e verificação de `qualifying_data` em `KBI-*` obedece à construção normativa de separação de domínio abaixo:

```text
"ARKHE:BOOT-ATTEST:v1" || 0x00 || challenge_nonce || context_digest
```

- **`"ARKHE:BOOT-ATTEST:v1"`**: rótulo ASCII fixo e imutável de separação de domínio do protocolo de atestação de boot.
- **`0x00`**: separador explícito de 1 byte impedindo ambiguidade de fronteira entre o prefixo de domínio e os campos subsequentes.
- **`challenge_nonce`**: desafio opaco gerado pelo `Verifier` com tamanho mínimo obrigatório **`>= 32` bytes** (`>= 256` bits), de uso único por sessão (`KBI-I03`, `BAS-I03`).
- **`context_digest`**: resumo canônico do contexto da solicitação (`request_id`, `expected_policy_ref`, `requested_scope` e perfil de substrato), mantendo a escolha concreta de função de hash, *hash banks* e *trust anchors* explicitamente **`NOT_SELECTED`** até fechamento de `KBI-ADR-005` e `BAS-ADR-001`.

### 13.5 As 4 Categorias Epistêmicas de Evidência

Toda evidência ou alegação transportada pelo protocolo `KBI-*` deve declarar explicitamente uma das **4 categorias fechadas** abaixo:

| Categoria | Significado Epistêmico Normativo | Regra *Fail-Closed* |
| --- | --- | --- |
| `DECLARED` | Afirmação declarada por um produtor ou manifesto sem verificação independente ainda concluída. | Jamais suficiente isoladamente para `BOOT_INTEGRITY_VERIFIED`. |
| `OBSERVED` | Registro coletado em tempo de execução ou *event log* (`MeasurementEventLog`) ainda não vinculado criptograficamente. | Exige reconstrução determinística contra `AttestationQuote` antes de avaliação semântica. |
| `PROTECTED` | Evidência estruturalmente protegida por envelope de integridade/assinatura abstrata (`AttestationQuote`), ainda sem confronto semântico completo. | Assinatura válida não implica conformidade semântica (`CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION`). |
| `VERIFIED` | Evidência aprovada cumulativamente nos planos estrutural, criptográfico abstrato e semântico contra `ReferenceValueSet` sem limitações bloqueantes. | Ainda sujeita à separação `SEMANTIC_VALIDATION ≠ POLICY_DECISION`. |

### 13.6 Os 6 Vereditos Normativos do Protocolo (`BOOT_INTEGRITY_VERIFIED..NOT_EVALUATED`) e Reconciliação `AOS-BOOT-001` / `KDOC-08`

O resultado consolidado emitido pelo `Verifier` no protocolo remoto `KBI-*` pertence exclusivamente ao conjunto fechado de **6 vereditos**:

| # | Veredito Normativo | Semântica *Fail-Closed* | Condição de Emissão |
| --- | --- | --- | --- |
| 1 | `BOOT_INTEGRITY_VERIFIED` | Todas as fases obrigatórias `A–F` verificadas, reconstrução *Event Log* ↔ *Quote* ↔ `ReferenceValueSet` íntegra e zero limitações bloqueantes. | Habilita avaliação de política pelo `PolicyDecisionConsumer`; não concede autoridade `AOS-AUTH-001`. |
| 2 | `BOOT_INTEGRITY_DEGRADED` | Desvio não bloqueante expressamente tolerado por política explícita, acompanhado de `EvidenceLimitations` e `failure_codes` obrigatórios. | Proibido mascarar degradação ou promover silenciosamente para `BOOT_INTEGRITY_VERIFIED`. |
| 3 | `BOOT_INTEGRITY_UNTRUSTED` | Falha criptográfica, assinatura inválida, violação de domínio `"ARKHE:BOOT-ATTEST:v1"`, *replay* ou divergência semântica contra `ReferenceValueSet`. | Impõe recusa imediata e bloqueio *fail-closed* (`BOOT_INTEGRITY_REJECTED` / `BOOT_BLOCKED` na política). |
| 4 | `BOOT_INTEGRITY_INCOMPLETE` | Evidência estruturalmente insuficiente, fase obrigatória `A–F` ausente, *event log* truncado ou referência obrigatória órfã. | Tratado como não confiável em modo *fail-closed* (`BOOT_INTEGRITY_INDETERMINATE` / `BOOT_BLOCKED`). |
| 5 | `BOOT_INTEGRITY_INDETERMINATE` | Impossibilidade técnica ou epistêmica de concluir avaliação (ex.: *timeout*, `ReferenceValueSet` indisponível, limitação bloqueante não resolvida). | Nunca degradado para positivo; consumidores tratam como recusa *fail-closed*. |
| 6 | `NOT_EVALUATED` | Sessão não iniciada, interrompida antes da avaliação ou fora do escopo aplicável. | Nenhuma suposição de integridade ou confiança é permitida (`BOOT_INTEGRITY_HOLD` / `BOOT_BLOCKED`). |

Para paridade executável com a máquina de 14 estados (Seção 5), `AOS-BOOT-001` e `AttestationVerificationDecision` (`KDOC-07` / `KDOC-08`), os vereditos remotos acima reconciliam-se com o catálogo fechado de **6 estados de decisão de política**:

| # | Veredito de Política Reconciliado (`KBI` / `AOS-BOOT-001`) | Estado na Máquina (Seção 5) | Mapeamento `AOS-BOOT-001` / `KDOC-08` | Semântica *Fail-Closed* |
| --- | --- | --- | --- | --- |
| 01 | `BOOT_INTEGRITY_VERIFIED` | `BOOT_INTEGRITY_VERIFIED` | `BOOT_VERIFIED` / `BOOT_INTEGRITY_VERIFIED` | Todas as fases `A–F`, os 17 checks `BOOT-REQ-001..BOOT-LIMIT-001` e as validações estrutural, criptográfica, semântica e de política foram aprovadas; ainda **não** concede autoridade sem `L7`. |
| 02 | `BOOT_INTEGRITY_DEGRADED` | `BOOT_DEGRADED_RESTRICTED` | `BOOT_DEGRADED` / `BOOT_ATTESTATION_HOLD` (restrito) | Desvio não obrigatório explicitamente tolerado pelo perfil, exigindo `failure_codes` não vazio e registro em `EvidenceLimitations`; autoridade estritamente reduzida. |
| 03 | `BOOT_INTEGRITY_RECOVERY_LIMITED` | `RECOVERY_LIMITED` | `RECOVERY_LIMITED` / `BOOT_ATTESTATION_HOLD` (recuperação) | Modo de recuperação isolado e autenticado fora de banda, sem herança de capacidades operacionais e vedada promoção direta a `TRUST_KERNEL_ACTIVE`. |
| 04 | `BOOT_INTEGRITY_INDETERMINATE` | `BOOT_BLOCKED` | `BOOT_BLOCKED` / `BOOT_ATTESTATION_INDETERMINATE` | Evidência incompleta (`BOOT_INTEGRITY_INCOMPLETE`), *timeout* de verificador, evento crítico não classificável ou limitação bloqueante (`BOOT-LIMIT-001`); bloqueia autoridade em modo *fail-closed*. |
| 05 | `BOOT_INTEGRITY_HOLD` | `BOOT_INTEGRITY_EVALUATING` / contido | `BOOT_BLOCKED` (pendente) / `BOOT_ATTESTATION_HOLD` | Suspensão *fail-closed* aguardando resolução de pré-condição externa, política ou revalidação (`NOT_EVALUATED`); nunca libera autoridade operacional. |
| 06 | `BOOT_INTEGRITY_REJECTED` | `BOOT_BLOCKED` | `BOOT_BLOCKED` / `BOOT_ATTESTATION_REJECTED` | Falha criptográfica (`BOOT_INTEGRITY_UNTRUSTED`), assinatura inválida, violação de `"ARKHE:BOOT-ATTEST:v1"`, rollback, `cmdline` adulterada ou divergência semântica; transição imediata para `BOOT_BLOCKED`. |

### 13.7 Ameaças de Protocolo Remoto (`KBI-T01..KBI-T12`)

| ID | Ameaça de Protocolo Remoto (`KBI-*`) | Vetor / Superfície | Invariantes Protegidos | Resposta *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `KBI-T01` | *Replay* de `AttestationResponse` ou `AttestationQuote` de sessão anterior | Reutilização de evidência antiga | `KBI-I03` | Rejeição imediata (`BOOT_INTEGRITY_UNTRUSTED` / `BOOT_INTEGRITY_REJECTED`) por divergência de `challenge_nonce`. |
| `KBI-T02` | Confusão de domínio criptográfico (*cross-protocol replay*) | Reuso de assinatura de outro protocolo como `qualifying_data` | `KBI-I03` | Verificação obrigatória do prefixo `"ARKHE:BOOT-ATTEST:v1" || 0x00 || challenge_nonce || context_digest`. |
| `KBI-T03` | Truncamento ou omissão silenciosa de fases `A–F` no `MeasurementEventLog` | Supressão de medições de kernel/`initramfs`/`rootfs` | `KBI-I04`, `KBI-I08` | Reconstrução diverge da *quote* ou detecta fase ausente (`BOOT_INTEGRITY_INCOMPLETE` / `BOOT_INTEGRITY_UNTRUSTED`). |
| `KBI-T04` | Promoção silenciosa de evidência `DECLARED` ou `OBSERVED` para `VERIFIED` | Confusão de planos epistêmicos | `KBI-I01`, `KBI-I05` | Bloqueio *fail-closed* por violação de tipagem epistêmica. |
| `KBI-T05` | Substituição ou rebaixamento (*downgrade*) de `ReferenceValueSet` | Uso de conjunto de referência expirado ou forjado | `KBI-I08` | Validação de proveniência e janela de validade; falha impõe `BOOT_INTEGRITY_UNTRUSTED` / `BOOT_INTEGRITY_INDETERMINATE`. |
| `KBI-T06` | *DoS* estrutural via envelope gigante, aninhamento profundo ou explosão de eventos | Envelope `> 16 MiB`, profundidade `> 32`, `> 65.536` eventos | `KBI-I07` | Rejeição pré-semântica imediata em modo *fail-closed*. |
| `KBI-T07` | Injeção de `Extension` `CRITICAL` desconhecida para induzir interpretação parcial | Extensão não suportada marcada como `CRITICAL` | `KBI-I07` | Rejeição obrigatória sem degradação silenciosa (`BOOT-RESP-003`). |
| `KBI-T08` | Ataque *relay* / *cuckoo* desacoplando `Attester` real do contexto da sessão | Redirecionamento de desafio entre nós distintos | `KBI-I03`, `KBI-I09` | Vinculação obrigatória de `context_digest`, `boot_instance_id` e janela de frescor. |
| `KBI-T09` | Supressão de `EvidenceLimitations` bloqueantes para forjar veredito positivo | Omissão de eventos desconhecidos ou lacunas | `KBI-I06`, `KBI-I08` | Qualquer limitação bloqueante impede `BOOT_INTEGRITY_VERIFIED` (`BOOT-LIMIT-001`). |
| `KBI-T10` | Auto-atestação ou fusão indevida entre `Attester`, `Verifier` e `PolicyDecisionConsumer` | Quebra de separação de entidades lógicas | `KBI-I01`, `KBI-I09` | Separação obrigatória de papéis e recusa de auto-emissão de veredito. |
| `KBI-T11` | Seleção prematura ou fixa de hardware/PCRs/*hash banks*/*trust anchors* no rascunho | Acoplamento não autorizado em `v0.1.0` | `KBI-I02`, `KBI-I10` | Rejeição nos guardas consumidores enquanto status for `NOT_SELECTED`. |
| `KBI-T12` | Promoção epistêmica falsa de `BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT` para implementado/homologado | Remoção de travas ou falsificação de status `NOT_RUN` | `KBI-I10` | Falha imediata nos testes consumidores *fail-closed*. |

### 13.8 Testes Documentais do Protocolo (`KBI-TC-001..KBI-TC-020`)

Todos os 20 cenários abaixo são especificações documentais com status obrigatório **`NOT_RUN`**:

| ID | Foco do Teste `KBI-*` | Critério de Aceitação Normativo (*Fail-Closed*) | Status |
| --- | --- | --- | --- |
| `KBI-TC-001` | Domínio `"ARKHE:BOOT-ATTEST:v1"` | Rejeita `qualifying_data` sem prefixo `"ARKHE:BOOT-ATTEST:v1" || 0x00 || challenge_nonce || context_digest` (`KBI-I03`). | `NOT_RUN` |
| `KBI-TC-002` | Entropia mínima de `challenge_nonce` | Rejeita `challenge_nonce` menor que `32` bytes (`256` bits) (`KBI-I03`, `BAS-I03`). | `NOT_RUN` |
| `KBI-TC-003` | Anti-replay entre sessões | Rejeita reutilização de `AttestationResponse` com `challenge_nonce` já consumido (`KBI-T01`). | `NOT_RUN` |
| `KBI-TC-004` | Confusão de contexto (`context_digest`) | Rejeita evidência cujo `context_digest` diverge da solicitação original (`KBI-T02`, `KBI-T08`). | `NOT_RUN` |
| `KBI-TC-005` | Cobertura completa das fases `A–F` | Rejeita ou marca `BOOT_INTEGRITY_INCOMPLETE` quando qualquer fase obrigatória `A–F` é omitida (`KBI-I04`). | `NOT_RUN` |
| `KBI-TC-006` | Reconstrução *Event Log* ↔ *Quote* | Rejeita divergência entre `MeasurementEventLog` reconstruído e `AttestationQuote` (`KBI-I08`, `KBI-T03`). | `NOT_RUN` |
| `KBI-TC-007` | Comparação com `ReferenceValueSet` | Emite `BOOT_INTEGRITY_UNTRUSTED` / `BOOT_INTEGRITY_REJECTED` diante de medição divergente do conjunto de referência (`KBI-I08`). | `NOT_RUN` |
| `KBI-TC-008` | `ReferenceValueSet` expirado/inválido | Rejeita conjunto de referência fora da janela de validade ou sem proveniência (`KBI-T05`). | `NOT_RUN` |
| `KBI-TC-009` | Tipagem `DECLARED` não promovível | Bloqueia promoção de evidência `DECLARED` diretamente para `VERIFIED` (`KBI-I05`, `KBI-T04`). | `NOT_RUN` |
| `KBI-TC-010` | Tipagem `OBSERVED` / `PROTECTED` | Garante que `OBSERVED` e `PROTECTED` nunca saltam validação semântica (`KBI-I01`, `KBI-I05`). | `NOT_RUN` |
| `KBI-TC-011` | Veredito `BOOT_INTEGRITY_DEGRADED` | Exige `EvidenceLimitations` e `failure_codes` explícitos; veda promoção silenciosa (`KBI-I06`). | `NOT_RUN` |
| `KBI-TC-012` | Veredito `BOOT_INTEGRITY_INDETERMINATE` | Garante tratamento *fail-closed* por `RelyingParty` e `PolicyDecisionConsumer` (`KBI-I06`). | `NOT_RUN` |
| `KBI-TC-013` | Vereditos `NOT_EVALUATED` / `BOOT_INTEGRITY_HOLD` / `BOOT_INTEGRITY_RECOVERY_LIMITED` | Garante que nenhum estado não verificado resulte em confiança ou herança de autoridade operacional (`KBI-I01`, `KBI-I06`). | `NOT_RUN` |
| `KBI-TC-014` | Limites estruturais anti-DoS | Rejeita envelope `> 16 MiB`, profundidade `> 32`, `> 65.536` eventos ou `> 256` referências (`KBI-I07`, `KBI-T06`). | `NOT_RUN` |
| `KBI-TC-015` | Extensão `CRITICAL` desconhecida | Rejeita imediatamente extensão `CRITICAL` não suportada sem degradação silenciosa (`KBI-I07`, `KBI-T07`). | `NOT_RUN` |
| `KBI-TC-016` | Limitações bloqueantes | Impede `BOOT_INTEGRITY_VERIFIED` na presença de limitação `BLOCKING` (`KBI-T09`, `BAS-I07`). | `NOT_RUN` |
| `KBI-TC-017` | Separação das 9 entidades lógicas | Rejeita auto-atestação onde `Attester` atua como `Verifier` ou concede `AOS-AUTH-001` (`KBI-I09`, `KBI-T10`). | `NOT_RUN` |
| `KBI-TC-018` | Ancoragem obrigatória no `Evidence Ledger` | Falha na `EvidenceLedgerAnchor` bloqueia liberação de confiança (`KBI-I09`, `BI-10`). | `NOT_RUN` |
| `KBI-TC-019` | Neutralidade `NOT_SELECTED` | Falha fechado se hardware, TPM, PCRs, *hash banks* ou *trust anchors* forem fixados em `v0.1.0` (`KBI-I02`, `KBI-T11`). | `NOT_RUN` |
| `KBI-TC-020` | Guarda epistêmica `KBI-I10` e paridade `KDOC-06 ↔ KDOC-07 ↔ KDOC-02` | Falha fechado diante de remoção de travas, `.config`, quebra de paridade cruzada ou promoção prematura (`KBI-I10`, `KBI-T12`). | `NOT_RUN` |

### 13.9 Decisões Arquiteturais Pendentes do Protocolo (`KBI-ADR-001..KBI-ADR-015`)

Todas as 15 ADRs do protocolo remoto permanecem em estado **`PENDING`**:

| ID | Título / Escopo da Decisão Pendente (`KBI-*`) | Dependência Cruzada | Status |
| --- | --- | --- | --- |
| `KBI-ADR-001` | Seleção futura do perfil de hardware de referência e raiz de confiança (atualmente `NOT_SELECTED`) | `BIC-ADR-001`, `BAS-ADR-005`, `AK-PD-04` | `PENDING` |
| `KBI-ADR-002` | Governança de *trust anchors* de atestação remota e cerimônia de custódia (atualmente `NOT_SELECTED`) | `BIC-ADR-002`, `BAS-ADR-007`, `AK-PD-06` | `PENDING` |
| `KBI-ADR-003` | Suítes criptográficas de assinatura de *quote* e trilha PQC (`FIPS 204`) (atualmente `NOT_SELECTED`) | `BIC-ADR-003`, `BAS-ADR-006`, `AK-PD-06` | `PENDING` |
| `KBI-ADR-004` | Alocação normativa de índices de PCR e *hash banks* pelas fases `A–F` (atualmente `NOT_SELECTED`) | `BIC-ADR-008`, `BAS-ADR-005`, `AK-PD-05` | `PENDING` |
| `KBI-ADR-005` | Função de hash e canonicalização exata de `context_digest` em `"ARKHE:BOOT-ATTEST:v1"` | `BAS-ADR-001`, `AOS-JSON-C14N-1` | `PENDING` |
| `KBI-ADR-006` | Transporte autenticado de fio entre `Attester`, `Verifier` e `RelyingParty` (`ARKHEIPC` / `WSS` / mTLS) | `BIC-ADR-010`, `AK-PD-11` | `PENDING` |
| `KBI-ADR-007` | Formato canônico de serialização do protocolo (`JSON` vs. `CBOR` / `COSE_Sign1`) | `BAS-ADR-002`, `arkhe-os/protocols/` | `PENDING` |
| `KBI-ADR-008` | Governança, assinatura e janela de validade de `ReferenceValueSet` por release | `BAS-ADR-008`, `KDOC-15` | `PENDING` |
| `KBI-ADR-009` | Política normativa de eventos desconhecidos no `MeasurementEventLog` nas fases `A–F` | `BAS-ADR-003` | `PENDING` |
| `KBI-ADR-010` | Matriz determinística de mapeamento de `EvidenceLimitations` para os 6 vereditos `KBI-*` | `BAS-ADR-004`, `BAS-ADR-011` | `PENDING` |
| `KBI-ADR-011` | Janela de frescor (`freshness_window`) e proteção contra ataques *relay* / *cuckoo* | `BIC-ADR-005`, `KBI-T08` | `PENDING` |
| `KBI-ADR-012` | Política de reatestação periódica em `Fase F` (`L8`) e revogação de veredito pós-boot | `BIC-ADR-014`, `BIC-ADR-011` | `PENDING` |
| `KBI-ADR-013` | Contrato de ancoragem externa da `EvidenceLedgerAnchor` (`WormGraph` / recibos verificáveis) | `AOS-EFFECT-001`, `D14` | `PENDING` |
| `KBI-ADR-014` | Acoplamento somente leitura de `arkhe/boot_measure/` e `arkhe/attestation_bridge/` com *userspace* | `KDOC-02`, `KDOC-12` | `PENDING` |
| `KBI-ADR-015` | Critérios objetivos de homologação independente e transição de `BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT` | `BIC-ADR-015`, `BAS-ADR-012`, `KDOC-16` | `PENDING` |

### 13.10 Bloqueios Normativos do Protocolo (`KBI-B01..KBI-B15`)

Todos os 15 bloqueios abaixo permanecem em estado **`BLOCKED`** e impedem implementação, geração de `.config` ou congelamento:

| ID | Bloqueio Normativo (`KBI-*`) | Critério Objetivo de Destravamento | Status |
| --- | --- | --- | --- |
| `KBI-B01` | Hardware de referência e raiz de confiança permanecem `NOT_SELECTED` | Fechamento de `KBI-ADR-001`, `BAS-B06` e `AK-PD-04`. | `BLOCKED` |
| `KBI-B02` | *Trust anchors* e cerimônia de chaves de atestação permanecem `NOT_SELECTED` | Fechamento de `KBI-ADR-002` e `BIC-G06`. | `BLOCKED` |
| `KBI-B03` | Algoritmos de assinatura e *hash banks* permanecem `NOT_SELECTED` | Fechamento de `KBI-ADR-003` e `BAS-ADR-006`. | `BLOCKED` |
| `KBI-B04` | Alocação de índices PCR pelas fases `A–F` permanece `NOT_SELECTED` | Fechamento de `KBI-ADR-004`, `BIC-G07` e `AK-PD-05`. | `BLOCKED` |
| `KBI-B05` | Canonicalização exata de `context_digest` em `"ARKHE:BOOT-ATTEST:v1"` aberta | Fechamento de `KBI-ADR-005` e `BAS-B01`. | `BLOCKED` |
| `KBI-B06` | Transporte autenticado e limites de sessão do protocolo não congelados | Fechamento de `KBI-ADR-006` e `KDOC-12`. | `BLOCKED` |
| `KBI-B07` | Perfil final de serialização (`JSON`/`CBOR`) pendente de decisão formal | Fechamento de `KBI-ADR-007` e `BAS-B05`. | `BLOCKED` |
| `KBI-B08` | Governança e proveniência de `ReferenceValueSet` não estabelecidas | Fechamento de `KBI-ADR-008` e `KDOC-15`. | `BLOCKED` |
| `KBI-B09` | Política de eventos desconhecidos e matriz de `EvidenceLimitations` pendentes | Fechamento de `KBI-ADR-009`, `KBI-ADR-010`, `BAS-B02` e `BAS-B03`. | `BLOCKED` |
| `KBI-B10` | Proteção contra *relay* e reatestação pós-boot (`L8`) sem especificação executável | Fechamento de `KBI-ADR-011` e `KBI-ADR-012`. | `BLOCKED` |
| `KBI-B11` | Integração verificável da `EvidenceLedgerAnchor` pendente | Fechamento de `KBI-ADR-013` e `BIC-G09`. | `BLOCKED` |
| `KBI-B12` | Interfaces `arkhe/boot_measure/` e `arkhe/attestation_bridge/` permanecem `IMPLEMENTATION: NOT_AUTHORIZED` | Fechamento de `KBI-ADR-014` e `KDOC-09..KDOC-16`. | `BLOCKED` |
| `KBI-B13` | Configuração `.config` de produção e build operacional permanecem proibidos | Fechamento dos Gates `BIC-G01..BIC-G15` e `BAS-B08`. | `BLOCKED` |
| `KBI-B14` | Suíte `KBI-TC-001..KBI-TC-020` permanece `NOT_RUN` sem ambiente reproduzível | Execução independente de `KBI-TC-001..020` e `BAS-TC-001..025`. | `BLOCKED` |
| `KBI-B15` | Homologação não estabelecida e congelamento proibido (`FREEZE: NOT_AUTHORIZED`) | Aprovação de `KBI-ADR-015`, `BAS-B10` e auditoria independente (`AOS-I20`). | `BLOCKED` |

### 13.11 Rastreabilidade Cruzada (`KDOC-06` ↔ `KDOC-07` ↔ `KDOC-02`)

Esta camada `KBI-*` em `KDOC-06` mantém paridade bidirecional verificada automaticamente com:
- **`KDOC-07`** (`docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md`): `KBI-I01..KBI-I10` ↔ `BAS-I01..BAS-I10`, fases `A–F`, `KBI-TC-001..020` ↔ `BAS-TC-001..025`, `KBI-ADR-001..015` ↔ `BAS-ADR-001..012`, `KBI-B01..B15` ↔ `BAS-B01..B10`.
- **`KDOC-02`** (`docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`): registro `KDOC-06` / `KDOC-07`, módulos `arkhe/boot_measure/` (`ARKHE-MOD-09`) e `arkhe/attestation_bridge/` (`ARKHE-MOD-12`), mantendo `IMPLEMENTATION = NOT_AUTHORIZED` e `PRODUCTION_CONFIG = NOT_GENERATED`.
- **Teste consumidor *fail-closed*:** `tests/test_boot_attestation_evidence_schema.py::test_kbi_protocol_layer_cross_contract_parity`.

