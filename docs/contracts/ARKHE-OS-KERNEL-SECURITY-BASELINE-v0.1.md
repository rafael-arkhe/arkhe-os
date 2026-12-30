# Contrato Normativo — `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`

> **ESTADO NORMATIVO IMUTÁVEL (NÃO REMOVER NEM PROMOVER SEM GATE)**
>
> `SECURITY_BASELINE_DRAFT · INVARIANTS_PRESERVED · THREAT_MAPPING_SPECIFIED · IMPLEMENTATION_NOT_AUTHORIZED · TESTS_NOT_RUN · HOMOLOGATION_NOT_ESTABLISHED · FREEZE_NOT_AUTHORIZED`
>
> - **Documento:** `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` (`0.1.0-draft`)
> - **Loop:** `dHi93Ie89Sc` — *Arkhe-OS — Arquitetura, Trust Kernel & Homologação*
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (candidato de trilha: `Linux 6.18.y LTS`, **sem patchlevel congelado**; `seL4` permanece apenas como referência de pesquisa futura em `AOS-MICROKERNEL`, fora do `v0.1`)
> - **Artefato estruturado canônico:** `docs/contracts/kernel-security-baseline-v0.1.json`
> - **Fronteira paralela sem conflito:** `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` (preservação integral e não-conflitante de `K-I01..K-I12` e `K-T01..K-T40`)
> - **Próximo documento normativo apontado:** `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`

---

## 1. Propósito, Distinção Epistêmica e Proibições Estritas

Este documento materializa e reconcilia o contrato normativo **`ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`** no repositório `rafael-arkhe/arkhe-os`. Ele define o baseline normativo de segurança do substrato Linux LTS candidato (`Linux 6.18.y LTS`) sem autorizar implementação de runtime, sem gerar `.config` de produção e sem congelar patchlevel.

### 1.1 Separação Epistêmica Obrigatória (`AOS-I20`)

É obrigatório manter separadas, de forma explícita e auditável, as três camadas epistêmicas abaixo. Nenhuma especificação normativa pode ser promovida automaticamente para evidência de implementação ou conformidade verificada:

| Camada Epistêmica | Estado Vigente | Escopo e Regra Normativa |
| --- | --- | --- |
| **1. Baseline normativa** | `SECURITY_BASELINE_DRAFT` · `INVARIANTS_PRESERVED` · `THREAT_MAPPING_SPECIFIED` | Especificação contratual de identidade de build (12 campos), invariantes `K-I01..K-I12`, mapeamento de ameaças `K-T01..K-T40`, pilha de controles, suíte `KSB-TC-001..KSB-TC-027`, bloqueios `KSB-B01..KSB-B15` e ADRs `ADR-KSB-001..ADR-KSB-015`. |
| **2. Evidência de implementação** | `IMPLEMENTATION_NOT_AUTHORIZED` · `NOT_STARTED` · `PENDING` | Nenhum `.config` de produção, hook de kernel, módulo carregável, política MAC compilada ou código de enforcement de runtime está autorizado ou implementado neste documento. Todos os 18 artefatos de evidência (`KSB-EV-01..KSB-EV-18`) permanecem `PENDING`. |
| **3. Conformidade verificada** | `TESTS_NOT_RUN` · `HOMOLOGATION_NOT_ESTABLISHED` · `FREEZE_NOT_AUTHORIZED` · `PENDING` | Todos os 27 casos `KSB-TC-001..KSB-TC-027` permanecem `NOT_RUN`. Declarações como `VERIFIED_IN_SCOPE`, `HOMOLOGATION_ESTABLISHED`, `IMPLEMENTATION_AUTHORIZED` ou `FREEZE_AUTHORIZED` são **expressamente proibidas** sem fechamento dos bloqueios `KSB-B01..KSB-B15` e relatório independente de homologação (`Gates G1–G2 / G8 / G11–G12`). |

### 1.2 Proibições Estritas deste Contrato

1. **Proibido gerar `.config` de produção do kernel Linux:** nenhum arquivo `.config` de produção ou despejo `CONFIG_*=y` de build final é gerado ou autorizado por este baseline (`production_kconfig_generated = false`).
2. **Proibido congelar patchlevel do kernel:** registra-se exclusivamente a trilha candidata **`Linux 6.18.y LTS`** (`patchlevel_frozen = false`); a fixação de um patchlevel concreto (`6.18.<N>`) exige encerramento prévio de `KSB-B03` e `ADR-KSB-003` (`D03`).
3. **Proibido implementar controles de runtime:** nenhuma rotina de runtime, hook LSM, módulo de kernel, programa eBPF ou daemon de enforcement é implementado neste PR (`runtime_controls_implemented = false`).
4. **Proibido renumerar ou reduzir escopo:** `K-I01..K-I12` (12 invariantes) e `K-T01..K-T40` (40 vetores de ameaça) são preservados integralmente, sem omissão, fusão ou renumeração.
5. **Regra terminológica (`§2.4`):** o substrato é denominado exclusivamente `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (não será chamado de `"Kernel Arkhe"` ou `"Arkhe Kernel"`).

### 1.3 Reconciliação Documental e Fronteira de Não-Conflito

Este contrato reconcilia-se explicitamente com os documentos existentes em `rafael-arkhe/arkhe-os`:

- `docs/ARKHE-OS-V0.1-BASELINE.md`: alinha-se ao substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, disciplina `AOS-I20`, Gates `G0–G12` e módulos `ATK-M01..M12`.
- `docs/SECURITY.md`: integra Zero-Trust, TPM 2.0/PCR, verificação de boot *fail-closed*, PQC (`ML-DSA`/FIPS 204), `BLAKE3` e limpeza de memória (`Zeroize`).
- `docs/threat-model.md`: complementa `T-TECH`, `T-INST` e `INV-OS-01..05` na fronteira do substrato Linux LTS sem redefinir a camada de verificação de artefatos de IA.
- `docs/contracts/AOS-HW-001.schema.json` e `docs/contracts/AOS-BOOT-001.schema.json`: consome `AOS-HW-REF-001`, separação `verified_boot` / `measured_boot` / `storage_encryption` e transição *fail-closed* para `BOOT_BLOCKED`.
- `docs/contracts/AOS-AUTH-001.schema.json`, `docs/contracts/AOS-EFFECT-001.schema.json` e `docs/contracts/AOS-RECOVERY-001.schema.json`: preserva a fronteira de autoridade (`CAP_*` ≠ `AOS-AUTH-001`) e a recuperação *fail-closed* (`AOS-RECOVERY-001`).
- `docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md`: preserva o teto epistêmico e o isolamento do substrato (`M01`, `M08`, `M10`).
- **Fronteira sem conflito com `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1`:** o modelo de ameaças do kernel (`ARKHE-OS-KERNEL-THREAT-MODEL-v0.1`), materializado em paralelo, permanece autoritativo para a taxonomia narrativa dos adversários; este baseline consome e preserva integralmente os identificadores canônicos `K-I01..K-I12` e `K-T01..K-T40` sem conflitar nem reescrever o documento paralelo.

---

## 2. Identidade e Manifesto de Build do Kernel Candidato (12 Campos Obrigatórios)

O manifesto normativo de identidade de build fixa o esquema mínimo de proveniência para o candidato **`Linux 6.18.y LTS`** sem congelar patchlevel e sem gerar `.config` de produção:

| ID | Campo do Manifesto | Tipo / Restrição Normativa | Valor/Estado v0.1 | Evidência / ADR |
| --- | --- | --- | --- | --- |
| `KSB-BM-01` | `kernel_candidate_series` | `string` (constante de trilha LTS, sem patchlevel fixo) | `Linux 6.18.y LTS` | `KSB-EV-01` / `ADR-KSB-003` (`D03`) |
| `KSB-BM-02` | `patchlevel_freeze_policy` | `enum` (`UNFROZEN_CANDIDATE_TRACK` obrigatório em v0.1) | `UNFROZEN_CANDIDATE_TRACK` (`patchlevel_frozen = false`) | `KSB-EV-01` / `ADR-KSB-003` (`D03`) |
| `KSB-BM-03` | `upstream_source_uri_and_mirror` | `object` (URI oficial kernel.org + espelho auditável + chave PGP) | `PENDING` | `KSB-EV-01` / `ADR-KSB-003` (`D03`) |
| `KSB-BM-04` | `source_tree_digest_sha256` | `string` (`sha256` hexadecimal 64 chars sobre árvore canônica) | `PENDING` | `KSB-EV-01` / `ADR-KSB-003` (`D03`) |
| `KSB-BM-05` | `patchset_manifest_and_signatures` | `array<object>` (lista ordenada de patches + digests + assinaturas) | `PENDING` | `KSB-EV-02` / `ADR-KSB-003` (`D03`) |
| `KSB-BM-06` | `kconfig_baseline_profile_id` | `string` (perfil normativo lógico; proibido `.config` de produção) | `PENDING` (`production_kconfig_generated = false`) | `KSB-EV-02` / `ADR-KSB-004` (`D04`) |
| `KSB-BM-07` | `toolchain_identity_and_digests` | `object` (`gcc`/`clang`, `ld`, `binutils`, `pahole`, digests imutáveis) | `PENDING` | `KSB-EV-03` / `ADR-KSB-003` (`D03`) |
| `KSB-BM-08` | `target_architecture_and_abi` | `object` (`x86_64`/`aarch64`, alinhado a `AOS-HW-REF-001` / `AOS-HW-001`) | `AOS-HW-REF-001` (`PENDING` fixação final) | `KSB-EV-03` / `ADR-KSB-001` (`D01`) |
| `KSB-BM-09` | `reproducible_build_epoch_and_env` | `object` (`SOURCE_DATE_EPOCH`, `KBUILD_BUILD_*`, ambiente hermético) | `PENDING` | `KSB-EV-03` / `ADR-KSB-014` (`D14`) |
| `KSB-BM-10` | `signing_key_and_trust_anchor_ref` | `object` (referência pública da âncora de assinatura de kernel/módulos, sem segredo) | `PENDING` | `KSB-EV-04` / `ADR-KSB-002` (`D02`) |
| `KSB-BM-11` | `artifact_output_digests` | `object` (digests `vmlinuz`, `System.map`, UKI/`initramfs`, módulos) | `PENDING` | `KSB-EV-04` / `ADR-KSB-004` (`D04`) |
| `KSB-BM-12` | `provenance_and_sbom_attestation_ref` | `object` (atestação SLSA/in-toto, SBOM SPDX e vínculo `WormGraph`/`AOS-BOOT-001`) | `PENDING` | `KSB-EV-05` / `ADR-KSB-015` (`D15`) |

---

## 3. Invariantes de Segurança do Kernel (`K-I01..K-I12`)

Todos os 12 invariantes `K-I01..K-I12` são preservados sem renumeração nem redução de escopo:

| ID | Invariante Normativo | Pilha de Controles | Ameaças Mapeadas | Casos de Teste (`NOT_RUN`) | Contratos Reconciliados |
| --- | --- | --- | --- | --- | --- |
| `K-I01` | **Cadeia de Boot Verificada e Medida:** nenhum kernel ou estágio inicial executa sem validação criptográfica de `Secure Boot` e medição `Measured Boot` (TPM 2.0/PCR) com falha fechada em `BOOT_BLOCKED`. | `KSB-CS-05` | `K-T01`, `K-T02`, `K-T03`, `K-T04` | `KSB-TC-001`, `KSB-TC-002`, `KSB-TC-003` | `AOS-BOOT-001`, `AOS-HW-001` |
| `K-I02` | **Integridade e Confidencialidade de Kernel em Runtime (`Lockdown`):** o kernel opera em modo restrito impedindo escrita direta em memória do kernel, `kexec` não assinado, hibernação não autenticada e extração de segredos do espaço de kernel. | `KSB-CS-05` | `K-T05`, `K-T06`, `K-T07` | `KSB-TC-004`, `KSB-TC-005` | `AOS-BOOT-001`, `docs/SECURITY.md` |
| `K-I03` | **Módulos Assinados e Carga Desabilitada Pós-Boot:** somente módulos com assinatura criptográfica válida podem ser carregados durante a inicialização controlada, com trava irreversível `MODULE_LOADING_DISABLED_AFTER_BOOT` antes da operação normal. | `KSB-CS-03` | `K-T08`, `K-T09`, `K-T10` | `KSB-TC-006`, `KSB-TC-007` | `AOS-BOOT-001`, `docs/SECURITY.md` |
| `K-I04` | **Restrição Estrita de `BPF`:** eBPF sem privilégios é permanentemente desabilitado, o compilador JIT é endurecido contra *spraying*/cegamento e qualquer carga `BPF` exige privilégio mínimo auditado e política fechada. | `KSB-CS-04` | `K-T11`, `K-T12`, `K-T13` | `KSB-TC-008`, `KSB-TC-009` | `docs/SECURITY.md`, `AOS-AUTH-001` |
| `K-I05` | **Confinamento Obrigatório em Camadas (`MAC` + `Landlock` + `seccomp`):** toda carga de trabalho e serviço de usuário opera sob política `MAC` (`SELinux` ou `AppArmor`), restrição de caminhos via `Landlock` e filtro de chamadas de sistema `seccomp` *default-deny*. | `KSB-CS-01` | `K-T14`, `K-T15`, `K-T16`, `K-T17` | `KSB-TC-010`, `KSB-TC-011`, `KSB-TC-012` | `docs/ARKHE-OS-V0.1-BASELINE.md`, `ASI-CONTRACT-RECONCILIATION` |
| `K-I06` | **Isolamento de `namespaces` e Contenção por `cgroups`:** processos, montagens, rede, PIDs, IPC e usuários são isolados por *namespaces* sem escalada lateral, com limites estritos de CPU, memória, PIDs e I/O em `cgroups v2`. | `KSB-CS-01` | `K-T18`, `K-T19`, `K-T20`, `K-T21` | `KSB-TC-013`, `KSB-TC-014` | `AGI-GO-RESOURCE-GOVERNANCE-001`, `AOS-PROC-001` |
| `K-I07` | **Separação Estrita entre Capabilities Linux e Capabilities Arkhe:** capabilities POSIX/Linux (`CAP_*`) pertencem exclusivamente ao substrato de SO e jamais concedem, substituem ou amplificam autoridade de domínio Arkhe (`AOS-AUTH-001`), e vice-versa. | `KSB-CS-02` | `K-T22`, `K-T23`, `K-T24` | `KSB-TC-015`, `KSB-TC-016` | `AOS-AUTH-001`, `AOS-IDENTITY-BINDING-001` |
| `K-I08` | **Proteção de Memória e DMA por `IOMMU`:** remapeamento DMA obrigatório em modo estrito (`Intel VT-d` / `AMD-Vi` / `ARM SMMU`), bloqueando acesso direto à memória por periféricos PCIe/Thunderbolt/externos não autorizados. | `KSB-CS-06` | `K-T25`, `K-T26`, `K-T27` | `KSB-TC-017`, `KSB-TC-018` | `AOS-HW-001`, `docs/threat-model.md` |
| `K-I09` | **Segregação de Serviços Privilegiados:** nenhum serviço monolítico executa com privilégio total de `root`; serviços críticos são particionados em identidades mínimas, com descarte explícito de privilégios e superfícies IPC autenticadas. | `KSB-CS-07` | `K-T28`, `K-T29`, `K-T30` | `KSB-TC-019`, `KSB-TC-020` | `docs/ARKHE-OS-V0.1-BASELINE.md`, `AOS-AUTH-001` |
| `K-I10` | **Armazenamento Persistente Cifrado e Autenticado (`LUKS`):** volumes persistentes de estado, ledger e segredos utilizam criptografia `LUKS2` com integridade autenticada e proteção de chaves seladas/autenticadas sem fallback em texto claro. | `KSB-CS-08` | `K-T31`, `K-T32`, `K-T33` | `KSB-TC-021`, `KSB-TC-022` | `AOS-BOOT-001`, `AOS-EFFECT-001` |
| `K-I11` | **Recuperação *Fail-Closed* e Anti-Replay:** falhas de boot, integridade, revogação ou crash conduzem a `BOOT_BLOCKED`, `RECOVERY` ou `CONTAINMENT` sem *fallback* permissivo, com proteção monotônica anti-rollback e anti-replay alinhada a `AOS-RECOVERY-001`. | `KSB-CS-09` | `K-T34`, `K-T35`, `K-T36`, `K-T37` | `KSB-TC-023`, `KSB-TC-024`, `KSB-TC-025` | `AOS-RECOVERY-001`, `AOS-BOOT-001` |
| `K-I12` | **Identidade de Build Auditável e Disciplina Epistêmica:** todo artefato de kernel rastreia os 12 campos do manifesto de build sem congelamento prematuro de patchlevel, sem `.config` de produção não autorizado e sem falsa promoção epistêmica (`AOS-I20`). | `KSB-CS-05`, `KSB-CS-09` | `K-T38`, `K-T39`, `K-T40` | `KSB-TC-026`, `KSB-TC-027` | `docs/ARKHE-OS-V0.1-BASELINE.md`, `AOS-I20` |

---

## 4. Pilha de Controles Normativos (Sem Implementação de Runtime)

A pilha abaixo especifica exclusivamente **requisitos normativos** sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`. Todos os 9 domínios permanecem com `runtime_implemented = false` e `enforcement_status = SPECIFIED_NOT_IMPLEMENTED`:

| ID | Domínio de Controle | Especificação Normativa Obrigatória | Invariantes | Bloqueios / ADRs | Estado |
| --- | --- | --- | --- | --- | --- |
| `KSB-CS-01` | **MAC (`SELinux`/`AppArmor`) + `Landlock` + `seccomp` + `namespaces` + `cgroups`** | Confinamento em profundidade combinando `MAC` obrigatório (`SELinux` ou `AppArmor`, decisão pendente em `ADR-KSB-005`/`D05`), `Landlock` para restrição de caminhos/filesystem no espaço de usuário, filtros `seccomp` *default-deny*, isolamento completo de *namespaces* (mount, pid, net, ipc, uts, user, cgroup) e cotas hierárquicas em `cgroups v2`. | `K-I05`, `K-I06` | `KSB-B05`, `KSB-B06`, `KSB-B07` / `ADR-KSB-005..007` (`D05–D07`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-02` | **Capabilities Linux vs. Capabilities Arkhe (`AOS-AUTH-001`)** | Fronteira semântica e técnica explícita: capabilities POSIX/Linux (`CAP_NET_BIND_SERVICE`, `CAP_SYS_ADMIN`, etc.) regulam apenas operações de kernel do substrato e **nunca** constituem, concedem ou substituem tokens assinados `COSE_Sign1` de `AOS-AUTH-001`; inversamente, uma capability `AOS-AUTH-001` jamais concede privilégio de kernel ou bypass de `MAC`/`seccomp`/`Landlock`. | `K-I07` | `KSB-B08` / `ADR-KSB-008` (`D08`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-03` | **Módulos Assinados e `MODULE_LOADING_DISABLED_AFTER_BOOT`** | Exigência de assinatura criptográfica válida para qualquer módulo de kernel carregado na fase de boot controlada, rejeição *fail-closed* de módulos não assinados ou com chave revogada e travamento irreversível `MODULE_LOADING_DISABLED_AFTER_BOOT` (via `kernel.modules_disabled=1` / trava equivalente) antes da transição para `OPERATIONAL`. | `K-I03` | `KSB-B08` / `ADR-KSB-008` (`D08`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-04` | **`BPF` Restrito** | Bloqueio permanente de eBPF sem privilégios (`unprivileged_bpf_disabled`), endurecimento de JIT (`bpf_jit_harden`), vedação de `CAP_BPF`/`CAP_PERFMON` a workloads comuns e exigência de assinatura/auditoria estrita para qualquer programa `BPF` autorizado. | `K-I04` | `KSB-B09` / `ADR-KSB-009` (`D09`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-05` | **`Secure Boot` / `Measured Boot` / `Lockdown`** | Verificação criptográfica de firmware/bootloader/kernel (`UEFI Secure Boot`), medição contínua em registradores PCR do TPM 2.0 (`Measured Boot`, alinhado a `AOS-BOOT-001`) e `Kernel Lockdown` em modo restrito (`confidentiality`/`integrity`) bloqueando alteração ou leitura de memória do kernel em runtime. | `K-I01`, `K-I02`, `K-I12` | `KSB-B02`, `KSB-B04` / `ADR-KSB-002`, `ADR-KSB-004` (`D02`, `D04`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-06` | **`IOMMU` / Proteção DMA** | Ativação obrigatória de `IOMMU` em modo estrito (`Intel VT-d`, `AMD-Vi` ou `ARM SMMU`), isolamento de grupos IOMMU, invalidação síncrona de TLB e bloqueio de DMA não autorizado para dispositivos hot-plug (Thunderbolt/USB4/PCIe). | `K-I08` | `KSB-B01`, `KSB-B10` / `ADR-KSB-001`, `ADR-KSB-010` (`D01`, `D10`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-07` | **Serviços Privilegiados Segregados** | Decomposição de serviços privilegiados do sistema em domínios mínimos dedicados, identidades não-`root` distintas, descarte imediato de capabilities residuais, isolamento de filesystem somente leitura e comunicação exclusivamente por fronteiras IPC autenticadas. | `K-I09` | `KSB-B11` / `ADR-KSB-011` (`D11`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-08` | **`LUKS` (Armazenamento Cifrado)** | Cifragem de disco e volumes persistentes em `LUKS2` com algoritmo AEAD ou composição `dm-crypt` + `dm-integrity`, proteção de chaves vinculada a TPM/política de boot (`AOS-BOOT-001.storage_encryption`) e vedação de montagem em texto claro. | `K-I10` | `KSB-B12` / `ADR-KSB-012` (`D12`) | `SPECIFIED_NOT_IMPLEMENTED` |
| `KSB-CS-09` | **Recuperação *Fail-Closed* e Anti-Replay (`AOS-RECOVERY-001`)** | Qualquer falha de verificação de boot, integridade de módulo, política de segurança ou crash força transição *fail-closed* (`BOOT_BLOCKED` / `RECOVERY` / `CONTAINMENT`) sem fallback silencioso; contadores monotônicos e âncoras de época impedem rollback de imagem/política e replay de estado, em alinhamento estrito com `AOS-RECOVERY-001`. | `K-I11`, `K-I12` | `KSB-B13`, `KSB-B14`, `KSB-B15` / `ADR-KSB-013..015` (`D13–D15`) | `SPECIFIED_NOT_IMPLEMENTED` |

---

## 5. Mapeamento Integral de Ameaças (`K-T01..K-T40`)

Todos os 40 vetores de ameaça `K-T01..K-T40` são preservados sem renumeração nem redução de escopo, com rastreabilidade direta a `K-I01..K-I12`, pilha de controles e suíte `KSB-TC-001..KSB-TC-027` (em não-conflito com `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1`):

| ID | Domínio | Vetor de Ameaça | Invariantes | Controles | Testes (`NOT_RUN`) |
| --- | --- | --- | --- | --- | --- |
| `K-T01` | Boot/Firmware | Adulteração de bootloader ou imagem de kernel não assinada em disco (*evil maid*) | `K-I01` | `KSB-CS-05` | `KSB-TC-001` |
| `K-T02` | Boot/Firmware | Bypass de `UEFI Secure Boot` por chave de teste, MOK não autorizada ou cadeia fraca | `K-I01` | `KSB-CS-05` | `KSB-TC-001`, `KSB-TC-002` |
| `K-T03` | Boot/Firmware | Supressão ou falsificação de medições PCR no `Measured Boot` (TPM 2.0) | `K-I01` | `KSB-CS-05` | `KSB-TC-002`, `KSB-TC-003` |
| `K-T04` | Boot/Firmware | Injeção de parâmetros maliciosos na linha de comando do kernel (`cmdline`) ou `initramfs` adulterado | `K-I01` | `KSB-CS-05` | `KSB-TC-003` |
| `K-T05` | Lockdown/Runtime | Escrita direta na memória do kernel via `/dev/mem`, `/dev/kmem` ou `/dev/port` | `K-I02` | `KSB-CS-05` | `KSB-TC-004` |
| `K-T06` | Lockdown/Runtime | Substituição do kernel em execução via `kexec_load` não assinado ou imagem de hibernação adulterada | `K-I02` | `KSB-CS-05` | `KSB-TC-004`, `KSB-TC-005` |
| `K-T07` | Lockdown/Runtime | Extração de chaves ou segredos do espaço de kernel via `debugfs`, `kprobes`, `/proc/kcore` ou ACPI/PCI direto | `K-I02` | `KSB-CS-05` | `KSB-TC-005` |
| `K-T08` | Módulos | Carregamento de módulo de kernel não assinado ou assinado por chave não confiável | `K-I03` | `KSB-CS-03` | `KSB-TC-006` |
| `K-T09` | Módulos | Carregamento tardio de módulo após a fase de boot (violação de `MODULE_LOADING_DISABLED_AFTER_BOOT`) | `K-I03` | `KSB-CS-03` | `KSB-TC-007` |
| `K-T10` | Módulos | Reuso de módulo legítimo antigo com vulnerabilidade conhecida (*module downgrade*) | `K-I03`, `K-I11` | `KSB-CS-03`, `KSB-CS-09` | `KSB-TC-006`, `KSB-TC-024` |
| `K-T11` | BPF | Execução de programa eBPF por processo sem privilégios para exploração de verificador ou vazamento | `K-I04` | `KSB-CS-04` | `KSB-TC-008` |
| `K-T12` | BPF | Ataque de *JIT spraying* ou corrupção de memória via compilador JIT eBPF não endurecido | `K-I04` | `KSB-CS-04` | `KSB-TC-008`, `KSB-TC-009` |
| `K-T13` | BPF | Persistência oculta ou interceptação silenciosa de syscalls/rede por programa BPF não auditado | `K-I04` | `KSB-CS-04` | `KSB-TC-009` |
| `K-T14` | Confinamento | Escape de política `MAC` (`SELinux`/`AppArmor`) por rótulo permissivo ou modo *permissive* silencioso | `K-I05` | `KSB-CS-01` | `KSB-TC-010` |
| `K-T15` | Confinamento | Acesso fora de árvore de diretórios autorizada por ausência ou falha de restrição `Landlock` | `K-I05` | `KSB-CS-01` | `KSB-TC-011` |
| `K-T16` | Confinamento | Abuso de syscalls perigosas ou raramente usadas (`io_uring`, `ptrace`, `userfaultfd`) sem filtro `seccomp` | `K-I05` | `KSB-CS-01` | `KSB-TC-012` |
| `K-T17` | Confinamento | Desvio de filtro `seccomp` por confusão de ABI/arquitetura (*compat syscall*) ou TOCTOU de ponteiros | `K-I05` | `KSB-CS-01` | `KSB-TC-012` |
| `K-T18` | Isolamento | Escape de *user namespace* para obtenção de privilégios no namespace inicial | `K-I06` | `KSB-CS-01` | `KSB-TC-013` |
| `K-T19` | Isolamento | Vazamento cross-tenant via *mount*, *PID*, *IPC* ou *network namespace* compartilhado indevidamente | `K-I06` | `KSB-CS-01` | `KSB-TC-013` |
| `K-T20` | Isolamento | Negação de serviço por exaustão de memória, CPU ou tabela de PIDs sem limites `cgroups v2` | `K-I06` | `KSB-CS-01` | `KSB-TC-014` |
| `K-T21` | Isolamento | Amplificação de recursos via bifurcação em cadeia escapando da hierarquia `cgroups v2` | `K-I06` | `KSB-CS-01` | `KSB-TC-014` |
| `K-T22` | Capabilities | Confusão de fronteira: processo com `CAP_*` Linux tenta invocar ação protegida sem token `AOS-AUTH-001` | `K-I07` | `KSB-CS-02` | `KSB-TC-015` |
| `K-T23` | Capabilities | Escalada reversa: portador de token `AOS-AUTH-001` tenta derivar `CAP_SYS_ADMIN` ou bypass de confinamento Linux | `K-I07` | `KSB-CS-02` | `KSB-TC-016` |
| `K-T24` | Capabilities | Retenção indevida de capabilities herdáveis/ambientais (`CAP_AMBIENT`, `SUID`) em execuções de serviço | `K-I07`, `K-I09` | `KSB-CS-02`, `KSB-CS-07` | `KSB-TC-015`, `KSB-TC-019` |
| `K-T25` | IOMMU/DMA | Ataque DMA por dispositivo PCIe ou Thunderbolt/USB4 malicioso lendo chaves ou alterando memória do kernel | `K-I08` | `KSB-CS-06` | `KSB-TC-017` |
| `K-T26` | IOMMU/DMA | Exploração de janela assíncrona de invalidação IOTLB (*lazy unmap*) por dispositivo comprometido | `K-I08` | `KSB-CS-06` | `KSB-TC-018` |
| `K-T27` | IOMMU/DMA | Desabilitação silenciosa de `IOMMU` ou fallback para *passthrough* por firmware ou parâmetro de boot | `K-I08`, `K-I01` | `KSB-CS-06`, `KSB-CS-05` | `KSB-TC-017`, `KSB-TC-018` |
| `K-T28` | Serviços | Comprometimento de daemon privilegiado monolítico executando como `root` concedendo controle total do host | `K-I09` | `KSB-CS-07` | `KSB-TC-019` |
| `K-T29` | Serviços | Movimentação lateral entre serviços do sistema via sockets/IPC sem autenticação de identidade de processo | `K-I09` | `KSB-CS-07` | `KSB-TC-020` |
| `K-T30` | Serviços | Modificação persistente de binários ou configurações de serviço por falta de montagem somente leitura | `K-I09`, `K-I05` | `KSB-CS-07`, `KSB-CS-01` | `KSB-TC-020` |
| `K-T31` | Armazenamento | Leitura offline de dados sensíveis, chaves ou ledger em mídia física roubada sem `LUKS2` | `K-I10` | `KSB-CS-08` | `KSB-TC-021` |
| `K-T32` | Armazenamento | Adulteração silenciosa de blocos cifrados em disco sem proteção de integridade autenticada (`dm-integrity`/AEAD) | `K-I10` | `KSB-CS-08` | `KSB-TC-022` |
| `K-T33` | Armazenamento | Vazamento ou desbloqueio indevido de chave de volume `LUKS` após alteração de estado de boot/PCR | `K-I10`, `K-I01` | `KSB-CS-08`, `KSB-CS-05` | `KSB-TC-021`, `KSB-TC-022` |
| `K-T34` | Recuperação | Fallback silencioso para boot permissivo ou modo operacional degradado sem bloqueio após falha de segurança | `K-I11` | `KSB-CS-09` | `KSB-TC-023` |
| `K-T35` | Recuperação | Ataque de *rollback* de imagem de kernel, política MAC ou época de revogação para versão vulnerável | `K-I11` | `KSB-CS-09` | `KSB-TC-024` |
| `K-T36` | Recuperação | Replay de estado de recuperação, recibo ou checkpoint de boot em reinicialização após crash | `K-I11` | `KSB-CS-09` | `KSB-TC-024`, `KSB-TC-025` |
| `K-T37` | Recuperação | Reentrada direta de `BOOT_BLOCKED`, `RECOVERY` ou `CONTAINMENT` para `OPERATIONAL` sem reconciliação `AOS-RECOVERY-001` | `K-I11` | `KSB-CS-09` | `KSB-TC-025` |
| `K-T38` | Build/Supply Chain | Comprometimento de fonte, patchset ou *toolchain* sem rastreabilidade nos 12 campos do manifesto de build | `K-I12` | `KSB-CS-05`, `KSB-CS-09` | `KSB-TC-026` |
| `K-T39` | Build/Supply Chain | Congelamento prematuro de patchlevel ou injeção de `.config` de produção não autorizado no baseline | `K-I12` | `KSB-CS-05`, `KSB-CS-09` | `KSB-TC-026`, `KSB-TC-027` |
| `K-T40` | Epistêmico | Promoção epistêmica falsa de `SECURITY_BASELINE_DRAFT` para homologado/congelado sem testes nem evidências | `K-I12` | `KSB-CS-09` | `KSB-TC-027` |

---

## 6. Suíte de Testes Normativos (`KSB-TC-001..KSB-TC-027` — Todos `NOT_RUN`)

Todos os 27 casos de teste abaixo são especificados normativamente e mantêm estado obrigatório **`NOT_RUN`** até autorização de implementação e abertura da fase de verificação em hardware/ambiente de referência:

| ID | Caso de Teste Normativo | Invariantes | Ameaças | Pilha | Estado |
| --- | --- | --- | --- | --- | --- |
| `KSB-TC-001` | Rejeição *fail-closed* de imagem de kernel/bootloader sem assinatura válida sob `Secure Boot` | `K-I01` | `K-T01`, `K-T02` | `KSB-CS-05` | `NOT_RUN` |
| `KSB-TC-002` | Validação de cadeia de chaves `UEFI Secure Boot` rejeitando MOK/chaves não autorizadas | `K-I01` | `K-T02`, `K-T03` | `KSB-CS-05` | `NOT_RUN` |
| `KSB-TC-003` | Verificação de PCRs `Measured Boot` (TPM 2.0) e integridade de `cmdline`/`initramfs` com bloqueio em `BOOT_BLOCKED` | `K-I01` | `K-T03`, `K-T04` | `KSB-CS-05` | `NOT_RUN` |
| `KSB-TC-004` | Bloqueio de escrita em `/dev/mem`, `/dev/kmem` e `kexec` não assinado sob `Kernel Lockdown` | `K-I02` | `K-T05`, `K-T06` | `KSB-CS-05` | `NOT_RUN` |
| `KSB-TC-005` | Bloqueio de leitura confidencial de memória do kernel (`/proc/kcore`, `debugfs`, hibernação não autenticada) | `K-I02` | `K-T06`, `K-T07` | `KSB-CS-05` | `NOT_RUN` |
| `KSB-TC-006` | Rejeição de módulo de kernel não assinado ou com assinatura/versão revogada | `K-I03` | `K-T08`, `K-T10` | `KSB-CS-03` | `NOT_RUN` |
| `KSB-TC-007` | Verificação irreversível de `MODULE_LOADING_DISABLED_AFTER_BOOT` após transição de boot | `K-I03` | `K-T09` | `KSB-CS-03` | `NOT_RUN` |
| `KSB-TC-008` | Bloqueio de `bpf()` por processo sem privilégios e validação de endurecimento JIT | `K-I04` | `K-T11`, `K-T12` | `KSB-CS-04` | `NOT_RUN` |
| `KSB-TC-009` | Rejeição de carga de programa BPF não auditado/não autorizado mesmo com privilégios parciais | `K-I04` | `K-T12`, `K-T13` | `KSB-CS-04` | `NOT_RUN` |
| `KSB-TC-010` | Aplicação obrigatória de política `MAC` (`SELinux`/`AppArmor`) em modo *enforcing* sem degradação permissiva | `K-I05` | `K-T14` | `KSB-CS-01` | `NOT_RUN` |
| `KSB-TC-011` | Restrição de acesso a arquivos fora do conjunto permitido por regras `Landlock` | `K-I05` | `K-T15` | `KSB-CS-01` | `NOT_RUN` |
| `KSB-TC-012` | Bloqueio *default-deny* de syscalls proibidas e validação anti-bypass de ABI em `seccomp` | `K-I05` | `K-T16`, `K-T17` | `KSB-CS-01` | `NOT_RUN` |
| `KSB-TC-013` | Teste adversarial de isolamento de *namespaces* (`user`, `mount`, `pid`, `net`, `ipc`) | `K-I06` | `K-T18`, `K-T19` | `KSB-CS-01` | `NOT_RUN` |
| `KSB-TC-014` | Contenção de exaustão de CPU, memória e PIDs via `cgroups v2` sob bifurcação concorrente | `K-I06` | `K-T20`, `K-T21` | `KSB-CS-01` | `NOT_RUN` |
| `KSB-TC-015` | Prova de não-equivalência: processo com `CAP_*` Linux sem token `AOS-AUTH-001` recebe `DENY` na fronteira Arkhe | `K-I07` | `K-T22`, `K-T24` | `KSB-CS-02` | `NOT_RUN` |
| `KSB-TC-016` | Prova de não-escalada reversa: portador de token `AOS-AUTH-001` não obtém `CAP_*` Linux nem bypass de confinamento | `K-I07` | `K-T23` | `KSB-CS-02` | `NOT_RUN` |
| `KSB-TC-017` | Verificação de `IOMMU` ativo em modo estrito e bloqueio de DMA não autorizado em dispositivo PCIe/externo | `K-I08` | `K-T25`, `K-T27` | `KSB-CS-06` | `NOT_RUN` |
| `KSB-TC-018` | Verificação de invalidação síncrona de IOTLB (sem modo *lazy* nem *passthrough*) | `K-I08` | `K-T26`, `K-T27` | `KSB-CS-06` | `NOT_RUN` |
| `KSB-TC-019` | Auditoria de segregação de serviços privilegiados: ausência de daemons monolíticos `root` e descarte de capabilities | `K-I09` | `K-T24`, `K-T28` | `KSB-CS-07` | `NOT_RUN` |
| `KSB-TC-020` | Rejeição de acesso IPC não autenticado entre serviços e imutabilidade de binários em montagem somente leitura | `K-I09` | `K-T29`, `K-T30` | `KSB-CS-07` | `NOT_RUN` |
| `KSB-TC-021` | Verificação de cifragem `LUKS2` obrigatória e bloqueio de desbloqueio de chave sob PCR divergente | `K-I10` | `K-T31`, `K-T33` | `KSB-CS-08` | `NOT_RUN` |
| `KSB-TC-022` | Detecção *fail-closed* de corrupção/adulteração offline de bloco cifrado (`dm-integrity`/AEAD) | `K-I10` | `K-T32`, `K-T33` | `KSB-CS-08` | `NOT_RUN` |
| `KSB-TC-023` | Transição *fail-closed* para `BOOT_BLOCKED` / `RECOVERY` diante de falha de verificação sem fallback permissivo | `K-I11` | `K-T34` | `KSB-CS-09` | `NOT_RUN` |
| `KSB-TC-024` | Bloqueio anti-rollback e anti-replay contra restauração de imagem/módulo/época anterior | `K-I11` | `K-T10`, `K-T35`, `K-T36` | `KSB-CS-09` | `NOT_RUN` |
| `KSB-TC-025` | Validação da matriz de recuperação `AOS-RECOVERY-001` proibindo retorno direto a `OPERATIONAL` sem reconciliação | `K-I11` | `K-T36`, `K-T37` | `KSB-CS-09` | `NOT_RUN` |
| `KSB-TC-026` | Verificação de completude e integridade dos 12 campos do manifesto de build sem congelamento prematuro de patchlevel | `K-I12` | `K-T38`, `K-T39` | `KSB-CS-05`, `KSB-CS-09` | `NOT_RUN` |
| `KSB-TC-027` | Guarda epistêmica *fail-closed* bloqueando `.config` de produção prematuro ou falsa promoção de conformidade/freeze | `K-I12` | `K-T39`, `K-T40` | `KSB-CS-09` | `NOT_RUN` |

---

## 7. Bloqueios Abertos (`KSB-B01..KSB-B15`), ADRs Pendentes (`ADR-KSB-001..ADR-KSB-015`) e Evidências (`PENDING`)

### 7.1 Os 15 Bloqueios Abertos (`KSB-B01..KSB-B15`)

Nenhum dos bloqueios abaixo está encerrado; todos permanecem **`OPEN`** e impedem autorização de implementação, homologação e congelamento:

| ID | Bloqueio Aberto | ADR Associada | Decisão | Status |
| --- | --- | --- | --- | --- |
| `KSB-B01` | Fixação do perfil de hardware de referência (`AOS-HW-REF-001`, arquiteturas e requisitos TPM/IOMMU) | `ADR-KSB-001` | `D01` | `OPEN` |
| `KSB-B02` | Definição da hierarquia de chaves de `Secure Boot`, UKI e política de PCRs (`Measured Boot`) | `ADR-KSB-002` | `D02` | `OPEN` |
| `KSB-B03` | Critério formal de seleção, atualização de segurança e futuro congelamento de patchlevel em `Linux 6.18.y LTS` | `ADR-KSB-003` | `D03` | `OPEN` |
| `KSB-B04` | Governança de geração e revisão adversarial do perfil `.config` e modo `Kernel Lockdown` | `ADR-KSB-004` | `D04` | `OPEN` |
| `KSB-B05` | Escolha normativa e estratégia de política `MAC` (`SELinux` vs. `AppArmor`) no substrato v0.1 | `ADR-KSB-005` | `D05` | `OPEN` |
| `KSB-B06` | Piso mínimo de ABI `Landlock` e catálogo de políticas de caminho para serviços do Arkhe-OS | `ADR-KSB-006` | `D06` | `OPEN` |
| `KSB-B07` | Baseline de filtros `seccomp`, isolamento de *namespaces* e hierarquia `cgroups v2` | `ADR-KSB-007` | `D07` | `OPEN` |
| `KSB-B08` | Contrato operacional da fronteira `CAP_*` vs. `AOS-AUTH-001` e trava `MODULE_LOADING_DISABLED_AFTER_BOOT` | `ADR-KSB-008` | `D08` | `OPEN` |
| `KSB-B09` | Política fechada de restrição `BPF`, endurecimento JIT e exceções de telemetria auditada | `ADR-KSB-009` | `D09` | `OPEN` |
| `KSB-B10` | Perfil obrigatório de `IOMMU` estrito e política de autorização de dispositivos PCIe/Thunderbolt | `ADR-KSB-010` | `D10` | `OPEN` |
| `KSB-B11` | Matriz de segregação de serviços privilegiados, contas de sistema e IPC autenticado | `ADR-KSB-011` | `D11` | `OPEN` |
| `KSB-B12` | Especificação criptográfica de `LUKS2` + integridade autenticada + selamento de chaves no TPM | `ADR-KSB-012` | `D12` | `OPEN` |
| `KSB-B13` | Mecanismo monotônico anti-replay/anti-rollback e acoplamento com `AOS-RECOVERY-001` | `ADR-KSB-013` | `D13` | `OPEN` |
| `KSB-B14` | Ambiente hermético de build reproduzível e *harness* de execução da suíte `KSB-TC-001..KSB-TC-027` | `ADR-KSB-014` | `D14` | `OPEN` |
| `KSB-B15` | Critérios de auditoria independente, emissão de `KSB-EV-01..KSB-EV-18` e desbloqueio de homologação/freeze | `ADR-KSB-015` | `D15` | `OPEN` |

### 7.2 As 15 ADRs Pendentes (`ADR-KSB-001..ADR-KSB-015` Alinhadas a `D01–D15`)

| ID da ADR | Decisão | Título da ADR Pendente | Bloqueio | Status |
| --- | --- | --- | --- | --- |
| `ADR-KSB-001` | `D01` | Perfil de Hardware de Referência (`AOS-HW-REF-001`) e Requisitos de Plataforma | `KSB-B01` | `PENDING` |
| `ADR-KSB-002` | `D02` | Cadeia de Confiança `Secure Boot`, `Measured Boot` (TPM 2.0/PCR) e UKI | `KSB-B02` | `PENDING` |
| `ADR-KSB-003` | `D03` | Política de Trilha `Linux 6.18.y LTS`, Espelhos de Código-Fonte e Critério de Freeze de Patchlevel | `KSB-B03` | `PENDING` |
| `ADR-KSB-004` | `D04` | Governança de Perfil `kconfig` (Pós-Gate) e Política de `Kernel Lockdown` | `KSB-B04` | `PENDING` |
| `ADR-KSB-005` | `D05` | Seleção de Motor `MAC` (`SELinux` vs. `AppArmor`) e Modelo de Política Obrigatória | `KSB-B05` | `PENDING` |
| `ADR-KSB-006` | `D06` | Adoção de `Landlock` e Piso de ABI para Confinamento de Filesystem | `KSB-B06` | `PENDING` |
| `ADR-KSB-007` | `D07` | Baseline `seccomp`, Isolamento de *Namespaces* e Orçamento Hierárquico `cgroups v2` | `KSB-B07` | `PENDING` |
| `ADR-KSB-008` | `D08` | Fronteira `CAP_*` vs. `AOS-AUTH-001`, Módulos Assinados e `MODULE_LOADING_DISABLED_AFTER_BOOT` | `KSB-B08` | `PENDING` |
| `ADR-KSB-009` | `D09` | Política de Restrição de `BPF` e Endurecimento de Compilador JIT | `KSB-B09` | `PENDING` |
| `ADR-KSB-010` | `D10` | Política de `IOMMU` Estrito e Proteção contra Ataques DMA em Barramentos Externos | `KSB-B10` | `PENDING` |
| `ADR-KSB-011` | `D11` | Segregação de Serviços Privilegiados, Privilégio Mínimo e Fronteira IPC | `KSB-B11` | `PENDING` |
| `ADR-KSB-012` | `D12` | Arquitetura `LUKS2`, Integridade Autenticada e Custódia/Selamento de Chaves de Disco | `KSB-B12` | `PENDING` |
| `ADR-KSB-013` | `D13` | Recuperação *Fail-Closed*, Contadores Monotônicos Anti-Replay e Integração `AOS-RECOVERY-001` | `KSB-B13` | `PENDING` |
| `ADR-KSB-014` | `D14` | Ambiente Hermético de Build Reproduzível e Execução da Suíte `KSB-TC-001..KSB-TC-027` | `KSB-B14` | `PENDING` |
| `ADR-KSB-015` | `D15` | Protocolo de Evidências (`KSB-EV-01..KSB-EV-18`), Verificação Independente e Gate de Homologação | `KSB-B15` | `PENDING` |

### 7.3 Os 18 Artefatos de Evidência (`KSB-EV-01..KSB-EV-18` — Todos `PENDING`)

Todos os 18 artefatos pertencem às camadas de *Evidência de implementação* ou *Conformidade verificada* e permanecem estritamente **`PENDING`**:

| ID | Artefato de Evidência | Camada Epistêmica | Referência | Status |
| --- | --- | --- | --- | --- |
| `KSB-EV-01` | Manifesto assinado de origem do código-fonte `Linux 6.18.y LTS` e digests SHA-256 | `IMPLEMENTATION_EVIDENCE` | `KSB-BM-01..04` | `PENDING` |
| `KSB-EV-02` | Manifesto de patchset assinado e perfil lógico de configuração (pós-Gate) | `IMPLEMENTATION_EVIDENCE` | `KSB-BM-05..06` | `PENDING` |
| `KSB-EV-03` | Registro de *toolchain* hermética, ABI alvo (`AOS-HW-REF-001`) e `SOURCE_DATE_EPOCH` | `IMPLEMENTATION_EVIDENCE` | `KSB-BM-07..09` | `PENDING` |
| `KSB-EV-04` | Registro público de âncoras de assinatura e digests dos binários de boot/módulos | `IMPLEMENTATION_EVIDENCE` | `KSB-BM-10..11` | `PENDING` |
| `KSB-EV-05` | Atestação de proveniência SLSA/in-toto e SBOM SPDX ancorados no `WormGraph` | `IMPLEMENTATION_EVIDENCE` | `KSB-BM-12` | `PENDING` |
| `KSB-EV-06` | Relatório de verificação de `Secure Boot` e log de PCRs `Measured Boot` (`AOS-BOOT-001`) | `VERIFIED_CONFORMANCE` | `K-I01`, `KSB-TC-001..003` | `PENDING` |
| `KSB-EV-07` | Evidência de testes adversariais de `Kernel Lockdown` em runtime | `VERIFIED_CONFORMANCE` | `K-I02`, `KSB-TC-004..005` | `PENDING` |
| `KSB-EV-08` | Evidência de assinatura obrigatória de módulos e `MODULE_LOADING_DISABLED_AFTER_BOOT` | `VERIFIED_CONFORMANCE` | `K-I03`, `KSB-TC-006..007` | `PENDING` |
| `KSB-EV-09` | Evidência de bloqueio de `BPF` não privilegiado e endurecimento JIT | `VERIFIED_CONFORMANCE` | `K-I04`, `KSB-TC-008..009` | `PENDING` |
| `KSB-EV-10` | Evidência de conformidade `MAC` (`SELinux`/`AppArmor`) em modo *enforcing* | `VERIFIED_CONFORMANCE` | `K-I05`, `KSB-TC-010` | `PENDING` |
| `KSB-EV-11` | Evidência de confinamento `Landlock` e filtros `seccomp` *default-deny* | `VERIFIED_CONFORMANCE` | `K-I05`, `KSB-TC-011..012` | `PENDING` |
| `KSB-EV-12` | Evidência de isolamento de *namespaces* e contenção de recursos `cgroups v2` | `VERIFIED_CONFORMANCE` | `K-I06`, `KSB-TC-013..014` | `PENDING` |
| `KSB-EV-13` | Evidência de separação estrita `CAP_*` Linux vs. capabilities `AOS-AUTH-001` | `VERIFIED_CONFORMANCE` | `K-I07`, `KSB-TC-015..016` | `PENDING` |
| `KSB-EV-14` | Evidência de `IOMMU` estrito e testes de bloqueio DMA em hardware de referência | `VERIFIED_CONFORMANCE` | `K-I08`, `KSB-TC-017..018` | `PENDING` |
| `KSB-EV-15` | Evidência de segregação de serviços privilegiados e IPC autenticado | `VERIFIED_CONFORMANCE` | `K-I09`, `KSB-TC-019..020` | `PENDING` |
| `KSB-EV-16` | Evidência de cifragem `LUKS2`, integridade autenticada e selamento de chaves TPM | `VERIFIED_CONFORMANCE` | `K-I10`, `KSB-TC-021..022` | `PENDING` |
| `KSB-EV-17` | Evidência de recuperação *fail-closed*, anti-rollback e anti-replay (`AOS-RECOVERY-001`) | `VERIFIED_CONFORMANCE` | `K-I11`, `KSB-TC-023..025` | `PENDING` |
| `KSB-EV-18` | Relatório consolidado de reprodução independente e fechamento de `KSB-B01..KSB-B15` | `VERIFIED_CONFORMANCE` | `K-I12`, `KSB-TC-026..027` | `PENDING` |

---

## 8. Próximo Documento Normativo e Guarda Executável

1. **Próximo documento normativo apontado:** **`ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`** (detalhará o contrato de integridade de boot, cadeia `UEFI Secure Boot` / `Measured Boot` / PCRs, selamento de chaves `LUKS` e acoplamento com `AOS-BOOT-001` e `AOS-RECOVERY-001`).
2. **Verificador consumidor *fail-closed*:** `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_kernel_security_baseline_v0_1_contract_and_epistemic_guards` valida a presença e a integridade simultânea deste documento e de `docs/contracts/kernel-security-baseline-v0.1.json`, falhando imediatamente caso o contrato seja removido, corrompido, tente congelar patchlevel, gere `.config` de produção, implemente runtime, renumere `K-I01..K-I12`/`K-T01..K-T40` ou promova falsamente qualquer estado epistêmico.
