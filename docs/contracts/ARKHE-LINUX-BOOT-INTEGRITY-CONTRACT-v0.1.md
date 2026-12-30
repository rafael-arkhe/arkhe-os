# Contrato Normativo de Integridade de Boot do Arkhe-Linux — `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento:** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`
> - **Tipo:** `Normative Security Contract`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `Boot Integrity, Verified Boot, Measured Boot and Recovery`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation`
> - **Veredito Inicial Obrigatório:** `CONTRACT=SPECIFIED_DRAFT`
> - **Escopo desta Versão:** Especificação estritamente documental e contratual em modo *fail-closed*. Não gera `.config` de kernel, imagem ISO, instalador, scripts de build nem customização de kernel, e não autoriza implementação operacional, homologação ou congelamento (*freeze*).

---

## 1. Propósito, Separação Arquitetural e Semântica *Fail-Closed*

Este documento estabelece o **contrato normativo de segurança** (`Normative Security Contract`) do sistema **`ARKHE-LINUX`** no domínio **`Boot Integrity, Verified Boot, Measured Boot and Recovery`**. Ele define os limites criptográficos, os invariantes obrigatórios (`AL-BOOT-I01..AL-BOOT-I12`), a cadeia lógica de inicialização baseada em *Unified Kernel Image* (UKI), o tratamento de variáveis UEFI, a hierarquia de cinco chaves, a integridade de UKI e kernel, o modelo de medição TPM, o protocolo de atestação remota, a disciplina de anti-rollback, o modo de recuperação isolado, a máquina de estados, os critérios de aceitação (`BOOT-AT-001..BOOT-AT-018`), o modelo de evidência de 19 campos, as 9 limitações explícitas e os 12 bloqueios da fase de boot.

### 1.1 Separação Arquitetural Estrita

Todo verificador, auditor, especificação derivada ou implementação futura deve preservar sem colapso a separação estrita entre três garantias fundamentalmente distintas:

```text
Boot verification ≠ Measured boot ≠ Remote attestation
```

1. **Verificação de Boot (*Boot verification* / *Verified Boot*):** controle local preventivo baseado em assinatura criptográfica (UEFI Secure Boot, cadeia de carregamento e assinatura da UKI/kernel) que decide se um artefato é autorizado a executar na máquina local. Verificar assinatura de boot **não** substitui medição TPM nem prova estado a terceiros remotos.
2. **Medição de Boot (*Measured boot*):** registro criptográfico extensível em registradores PCR do TPM (`SHA-256`) acompanhado de `Event Log` reproduzível. Medir componentes durante o boot **não** bloqueia sozinho código não confiável nem equivale a uma verificação remota concluída.
3. **Atestação Remota (*Remote attestation*):** protocolo criptográfico com desafio fresco (`nonce`) anti-replay e `Quote` assinado por `AK` verificável por parte remota independente contra valores de referência. Atestar remotamente **não** substitui o bloqueio local de boot nem confere autoridade operacional fora do escopo verificado.

### 1.2 Semântica *Fail-Closed* Obrigatória

- Incerteza, lacuna, corrupção ou ausência de evidência em **qualquer** propriedade obrigatória **impede** a transição ou classificação como `VERIFIED_WITHIN_SCOPE`.
- Diante de qualquer evidência ausente, incompleta, inconsistente ou não verificável, o sistema deve resultar obrigatoriamente em **`INDETERMINATE`**, **`REJECTED`** ou **`RECOVERY_REQUIRED`**, conforme a gravidade da falha e o estado da cadeia de inicialização.
- Nenhum fallback permissivo, suposição otimista ou auto-declaração de integridade pode promover o estado para `VERIFIED_WITHIN_SCOPE`.

---

## 2. Travas de Status Obrigatórias (`FAIL-CLOSED`)

Enquanto o documento permanecer no estágio `CONTRACT=SPECIFIED_DRAFT`, todas as **17 travas de status** abaixo vigoram integralmente e não podem ser removidas, atenuadas ou promovidas sem evidência independente e fechamento formal dos bloqueios da fase de boot:

| # | Trava de Status Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `CONTRACT=SPECIFIED_DRAFT` | Contrato especificado em rascunho normativo; sem promoção para baseline congelado. |
| 2 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia de boot UKI ainda não implementada em artefatos executáveis. |
| 3 | `UKI_PROFILE=PROPOSED` | Perfil de *Unified Kernel Image* proposto em nível contratual; sem artefato compilado. |
| 4 | `KEY_HIERARCHY=SPECIFIED_DRAFT` | Hierarquia de 5 chaves especificada em rascunho normativo; sem cerimônia de geração de chaves em produção. |
| 5 | `TPM_PROFILE=NOT_FROZEN` | Perfil de uso do TPM não está congelado. |
| 6 | `PCR_PROFILE=NOT_SPECIFIED` | Perfil de alocação e política de PCR (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`) ainda não está especificado. |
| 7 | `ATTESTATION=NOT_IMPLEMENTED` | Protocolo de atestação remota ainda não implementado em runtime ou verificador operacional. |
| 8 | `ANTI_ROLLBACK=PLATFORM_DEPENDENT` | Proteção anti-rollback depende de suporte monotônico validado em hardware/plataforma. |
| 9 | `RECOVERY=NOT_IMPLEMENTED` | Modo de recuperação independente ainda não implementado nem testado. |
| 10 | `TESTS=NOT_RUN` | Nenhum dos 18 critérios de aceitação (`BOOT-AT-001..BOOT-AT-018`) foi executado. |
| 11 | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação de firmware, bootloader, imagem ou plataforma foi estabelecida. |
| 12 | `KERNEL_CONFIG=NOT_GENERATED` | Nenhum arquivo `.config` de kernel foi gerado por este contrato. |
| 13 | `ISO=NOT_GENERATED` | Nenhuma imagem ISO instalável ou executável foi gerada. |
| 14 | `INSTALLER=NOT_GENERATED` | Nenhum instalador do sistema foi gerado. |
| 15 | `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED` | Nenhuma customização de código-fonte ou configuração de kernel está autorizada. |
| 16 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de bootloaders, scripts de build ou serviços está autorizada por este documento. |
| 17 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do contrato, perfil TPM/PCR ou cadeia de boot está autorizado. |

---

## 3. Invariantes Normativos (`AL-BOOT-I01` .. `AL-BOOT-I12`)

Os **12 invariantes normativos** abaixo são mandatórios e *fail-closed*. A violação ou indeterminação de qualquer invariante bloqueia `VERIFIED_WITHIN_SCOPE`:

| Invariante | Nome Curto | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `AL-BOOT-I01` | **Separação Estrita de Garantias** | Preservar integralmente `Boot verification ≠ Measured boot ≠ Remote attestation`; nenhuma das três propriedades pode ser inferida automaticamente a partir das demais. |
| `AL-BOOT-I02` | **Disciplina *Fail-Closed* sob Incerteza** | Qualquer ausência, truncamento, corrupção ou indeterminação em evidência obrigatória impede `VERIFIED_WITHIN_SCOPE` e impõe `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. |
| `AL-BOOT-I03` | **Integridade da Cadeia de Confiança UKI** | Todo elo da cadeia lógica (`UEFI Firmware` -> `First-Stage Bootloader (shim)` -> `Second-Stage Bootloader` -> `Signed Unified Kernel Image` -> `Linux Kernel` -> `Initramfs` -> `Root Filesystem` -> `Essential Services`) deve ser verificável sem saltos implícitos, reconhecendo que `shim + segundo estágio` ainda não foi compilada nem homologada. |
| `AL-BOOT-I04` | **Preservação Não-Destrutiva de Variáveis UEFI** | A gestão das variáveis UEFI (`PK`, `KEK`, `db`, `dbx`, `BootOrder`, `Boot####`) deve preservar chaves OEM e certificados Microsoft existentes, sendo proibida substituição ou remoção destrutiva de âncoras OEM/Microsoft. |
| `AL-BOOT-I05` | **Separação de Papéis na Hierarquia de 5 Chaves** | As chaves `ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY` e `ARKHE-ATTESTATION-AK` devem manter escopos disjuntos; é proibido reutilizar uma chave fora de seu papel normativo. |
| `AL-BOOT-I06` | **Unificação e Assinatura Atômica da UKI** | A *Unified Kernel Image* deve vincular de forma atômica e assinada o kernel Linux, o `initramfs`, a linha de comando (`cmdline`) e os metadados de versão/integridade, impedindo parâmetros mutáveis fora da assinatura. |
| `AL-BOOT-I07` | **Integridade Estrita do Kernel Linux** | O kernel em operação deve operar sob `lockdown` ativo com exigência obrigatória de módulos assinados, sem autorização implícita de DKMS ou módulos de terceiros não confiáveis. |
| `AL-BOOT-I08` | **Medição TPM em `SHA-256` e Pendência Explícita de PCR** | A medição de boot deve usar exclusivamente o banco `SHA-256` com `Event Log`, `Quote` e `AK`, registrando explicitamente que `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` permanece pendente (`PCR_PROFILE=NOT_SPECIFIED` e `TPM_PROFILE=NOT_FROZEN`). |
| `AL-BOOT-I09` | **Atestação Remota com Anti-Replay Vinculado a `nonce`** | Toda atestação remota exige `nonce` fresco de desafio vinculado criptograficamente ao `Quote` assinado pela `AK`; respostas sem `nonce` correspondente ou com `Quote` reutilizado são rejeitadas (`REJECTED`). |
| `AL-BOOT-I10` | **Honestidade Epistêmica em Anti-Rollback** | Sempre que não houver contador monotônico validado em hardware/plataforma, o controle anti-rollback deve ser marcado explicitamente como `NOT_ENFORCED`, sendo proibido reivindicar proteção anti-rollback efetiva. |
| `AL-BOOT-I11` | **Independência Total do Modo de Recuperação** | O ambiente de recuperação (`RECOVERY_BOOTED`) deve ser completamente independente de rede, de `AGI.go` e do `Arkhe Governance Runtime`, mantendo integridade própria assinada por `ARKHE-RECOVERY-SIGNING-KEY`. |
| `AL-BOOT-I12` | **Vedação a Alegações Prematuras e Preservação de Travas** | É proibido remover ou adulterar qualquer uma das 17 travas de status ou declarar `.config` gerado, ISO gerada, instalador gerado, perfil TPM/PCR congelado, implementação autorizada ou freeze autorizado antes dos gates formais. |

---

## 4. Cadeia Lógica de Boot UKI

A cadeia lógica de inicialização proposta para o `ARKHE-LINUX` organiza a transferência de controle e verificação criptográfica em oito elos ordenados:

```text
UEFI Firmware
  -> First-Stage Bootloader (shim)
  -> Second-Stage Bootloader
  -> Signed Unified Kernel Image
  -> Linux Kernel
  -> Initramfs
  -> Root Filesystem
  -> Essential Services
```

| Elo | Componente da Cadeia | Papel Normativo na Cadeia | Estado Atual |
| --- | --- | --- | --- |
| 1 | `UEFI Firmware` | Raiz de firmware da plataforma; valida o primeiro estágio contra variáveis UEFI (`PK`, `KEK`, `db`, `dbx`) e inicia medições iniciais no TPM. | `HOMOLOGATION=NOT_ESTABLISHED` |
| 2 | `First-Stage Bootloader (shim)` | Carregador de primeiro estágio assinado de modo compatível com a política UEFI da plataforma, delegando verificação controlada ao segundo estágio. | `BOOT_CHAIN=NOT_IMPLEMENTED` |
| 3 | `Second-Stage Bootloader` | Carregador de segundo estágio responsável por selecionar e verificar a *Unified Kernel Image* assinada ou a imagem de recuperação. | `BOOT_CHAIN=NOT_IMPLEMENTED` |
| 4 | `Signed Unified Kernel Image` | Artefato PE/COFF unificado e assinado por `ARKHE-BOOT-SIGNING-KEY` contendo kernel, `initramfs`, `cmdline` e metadados imutáveis. | `UKI_PROFILE=PROPOSED` |
| 5 | `Linux Kernel` | Núcleo carregado exclusivamente a partir da UKI verificada, executando sob `lockdown` e verificação obrigatória de módulos assinados. | `KERNEL_CONFIG=NOT_GENERATED` |
| 6 | `Initramfs` | Espaço inicial de usuário embutido na UKI assinada, responsável por validar e montar o sistema de arquivos raiz sem entradas mutáveis não autenticadas. | `UKI_PROFILE=PROPOSED` |
| 7 | `Root Filesystem` | Sistema de arquivos raiz verificado por integridade (ex.: dm-verity/hashes autenticados em perfil futuro) antes de liberar a execução de serviços. | `BOOT_CHAIN=NOT_IMPLEMENTED` |
| 8 | `Essential Services` | Conjunto mínimo de serviços essenciais locais necessários para inicializar a estação/nó, expor estado de verificação e encaminhar evidências sem colapsar `Recovery`. | `IMPLEMENTATION=NOT_AUTHORIZED` |

> **Declaração Explícita de Não-Homologação da Cadeia de Boot:** a combinação **`shim + segundo estágio`** ainda **não foi compilada nem homologada** (`BOOT_CHAIN=NOT_IMPLEMENTED`, `HOMOLOGATION=NOT_ESTABLISHED`). Nenhum binário de `shim`, bootloader de segundo estágio ou UKI compilada existe ou está autorizado sob esta versão do contrato.

---

## 5. Especificações Técnicas Obrigatórias

### 5.1 UEFI Trust Variables

O contrato governa a auditoria e o uso não-destrutivo das variáveis de confiança UEFI essenciais à inicialização segura:

- **`PK`** (*Platform Key*): chave raiz da plataforma UEFI; não deve ser substituída destrutivamente por procedimentos automáticos do `ARKHE-LINUX`.
- **`KEK`** (*Key Exchange Key*): chaves autorizadas a atualizar `db` e `dbx`; alterações exigem governança explícita e preservação das âncoras do fabricante.
- **`db`** (*Signature Database*): base de certificados/hashes autorizados para execução em UEFI Secure Boot.
- **`dbx`** (*Forbidden Signatures Database*): lista de revogação de assinaturas e hashes banidos, consultada obrigatoriamente antes de aceitar executáveis UEFI.
- **`BootOrder`**: ordem normativa de seleção de entradas de boot UEFI; desvios não autorizados devem ser detectáveis em auditoria.
- **`Boot####`**: entradas individuais de carregamento UEFI (caminho EFI, partição e parâmetros) sujeitas a verificação de integridade.

**Regra Obrigatória de Preservação OEM e Microsoft:** o `ARKHE-LINUX` deve operar **preservando chaves OEM e certificados Microsoft** previamente provisionados no firmware da máquina. É **estritamente proibido** substituir, limpar ou apagar chaves OEM ou certificados Microsoft de forma destrutiva, evitando *bricking* de firmwares de dispositivos PCIe/Option ROM e incompatibilidade com hardware de campo.

### 5.2 Hierarquia de 5 Chaves (`KEY_HIERARCHY=SPECIFIED_DRAFT`)

A governança criptográfica da cadeia de boot e distribuição do `ARKHE-LINUX` separa estritamente responsabilidades em **5 chaves distintas**:

| # | Identificador da Chave | Papel e Escopo Autorizado | Separação de Responsabilidades (*Fail-Closed*) |
| --- | --- | --- | --- |
| 1 | `ARKHE-ROOT-RELEASE-KEY` | Raiz offline de confiança de release do `ARKHE-LINUX`; ancora a delegação e certificação das chaves subordinadas de assinatura de boot, recuperação e repositório. | Mantida offline sob custódia restrita; nunca usada diretamente em builds automatizados, nem para assinar UKIs rotineiras ou Quotes TPM. |
| 2 | `ARKHE-BOOT-SIGNING-KEY` | Assinatura de artefatos de inicialização operacional, incluindo a `Signed Unified Kernel Image` (UKI) e componentes autorizados da cadeia de boot normal. | Separada da chave de recuperação e de repositório; comprometimento exige revogação via `dbx` e rotação sem invalidar a raiz offline. |
| 3 | `ARKHE-RECOVERY-SIGNING-KEY` | Assinatura exclusiva de imagens e artefatos do modo de recuperação independente (`RECOVERY_BOOTED`). | Estritamente isolada da `ARKHE-BOOT-SIGNING-KEY`, garantindo que falhas ou revogações na linha operacional não colapsem o domínio de recuperação. |
| 4 | `ARKHE-REPOSITORY-KEY` | Assinatura de metadados de repositórios de pacotes, índices de atualização e manifestos de distribuição de software em espaço de usuário. | Nunca possui autoridade para assinar UKI, módulos de kernel privilegiados ou entradas de firmware UEFI. |
| 5 | `ARKHE-ATTESTATION-AK` | Chave de Atestação (*Attestation Key* — `AK`) vinculada ao TPM da plataforma para assinatura de `Quote` no protocolo de atestação remota. | Exclusiva para atestação de medições TPM; não assina binários, releases, UKIs nem políticas de boot. |

### 5.3 UKI Integrity (`UKI_PROFILE=PROPOSED`)

A seção de **UKI Integrity** exige que cada *Unified Kernel Image* seja construída e verificada como uma unidade criptográfica indivisível:

- **Unificação Atômica:** a UKI encapsula em um único binário PE/COFF assinado: o **Linux Kernel**, o **`initramfs`**, a linha de comando de boot (**`cmdline`**) e os **metadados** de identificação, versão e política do sistema.
- **Imutabilidade de Parâmetros:** parâmetros de kernel (`cmdline`) não podem ser editados livremente em tempo de boot sem invalidar a assinatura da UKI ou forçar transição para estado não verificado (`INDETERMINATE` / `REJECTED`).
- **Verificação Única e Completa:** a assinatura cobrindo toda a UKI (por `ARKHE-BOOT-SIGNING-KEY` no boot normal ou `ARKHE-RECOVERY-SIGNING-KEY` no modo de recuperação) deve ser validada antes da transferência de controle ao kernel.

### 5.4 Kernel Integrity

A seção de **Kernel Integrity** impõe endurecimento mínimo obrigatório do núcleo Linux em execução (sem gerar `.config` nesta fase: `KERNEL_CONFIG=NOT_GENERATED`, `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED`):

- **Modo `lockdown` Obrigatório:** o kernel deve operar com `lockdown` ativo (bloqueando escrita arbitrária em memória de kernel, acesso irrestrito a `/dev/mem`, carregamento não autenticado via `kexec` e modificações em runtime que violem a fronteira kernel/usuário).
- **Módulos Assinados Obrigatórios:** somente módulos de kernel criptograficamente assinados por chave autorizada na cadeia de confiança de boot podem ser carregados pelo kernel.
- **Vedação a DKMS e Módulos de Terceiros Implícitos:** não há **nenhuma autorização implícita de DKMS** (*Dynamic Kernel Module Support*) nem de **módulos de terceiros** fora da cadeia assinada e auditada. Qualquer tentativa de carregar módulo não assinado ou compilado localmente via DKMS deve falhar fechado ou retirar o sistema de `VERIFIED_WITHIN_SCOPE`.

### 5.5 TPM Measured Boot (`TPM_PROFILE=NOT_FROZEN`, `PCR_PROFILE=NOT_SPECIFIED`)

A seção de **TPM Measured Boot** define os requisitos mínimos de medição criptográfica da plataforma:

- **Algoritmo Obrigatório:** todas as medições PCR e extensões de cadeia devem utilizar o banco criptográfico **`SHA-256`** (bancos legados `SHA-1` não conferem garantia normativa para `VERIFIED_WITHIN_SCOPE`).
- **Componentes Obrigatórios:** o sistema deve coletar e expor o **`Event Log`** completo da inicialização (TCG PC Client), o **`Quote`** gerado pelo TPM sobre os PCRs selecionados e a identidade/certificação da **`AK`** (`ARKHE-ATTESTATION-AK`).
- **Perfil de PCR Pendente:** fica registrado explicitamente que o perfil **`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`** permanece **pendente** (`PCR_PROFILE=NOT_SPECIFIED` e `TPM_PROFILE=NOT_FROZEN`). Nenhum índice específico de PCR está congelado por este documento.

### 5.6 Attestation Protocol (`ATTESTATION=NOT_IMPLEMENTED`)

A seção de **Attestation Protocol** especifica o fluxo normativo mínimo de atestação remota independente:

1. **Desafio Anti-Replay (`nonce`):** o verificador remoto gera um `nonce` criptograficamente imprevisível e de uso único por sessão de atestação.
2. **Emissão do `Quote` Assinado pela `AK`:** o nó atestado solicita ao TPM um `Quote` cobrindo os registradores PCR definidos pelo perfil aplicável e vinculando o `nonce` recebido no campo de dados qualificadores, assinado pela `AK` (`ARKHE-ATTESTATION-AK`).
3. **Envio de Evidências Completas:** o nó transmite o `Quote`, o `Event Log` em `SHA-256`, a cadeia de certificação da `AK` e os metadados de boot exigidos pelo modelo de evidência.
4. **Verificação Independente e *Fail-Closed*:** o verificador remoto valida a assinatura da `AK`, confere a correspondência exata do `nonce` (bloqueando *replay*), reconstrói os valores esperados a partir do `Event Log` e compara contra o manifesto de referência. Qualquer divergência, ausência de `nonce` ou falha de assinatura resulta em `REJECTED` ou `INDETERMINATE`.

### 5.7 Anti-Rollback (`ANTI_ROLLBACK=PLATFORM_DEPENDENT`)

A proteção **Anti-Rollback** contra regressão para imagens antigas ou vulneráveis obedece à regra estrita de honestidade técnica:

- O controle anti-rollback é classificado como `ANTI_ROLLBACK=PLATFORM_DEPENDENT`, pois exige suporte verificável a **contador monotônico validado em hardware/plataforma** (ex.: índice NV monotônico do TPM protegido por política, fusíveis/eFuses de plataforma ou mecanismo equivalente autenticado pelo firmware).
- **Regra Explícita *Fail-Closed*:** sempre que **não houver contador monotônico validado em hardware/plataforma**, o estado de anti-rollback na evidência e no veredito **deve ser marcado explicitamente como `NOT_ENFORCED`**. É proibido simular proteção anti-rollback apenas em arquivo mutável no disco ou reportá-la como ativa sem ancoragem em hardware validado.

### 5.8 Recovery (`RECOVERY=NOT_IMPLEMENTED`)

A seção de **Recovery** estabelece os requisitos de sobrevivência e isolamento do modo de recuperação:

- **Independência Total:** o modo de recuperação (`RECOVERY_BOOTED`) deve funcionar de forma **totalmente independente de rede**, **independente de `AGI.go`** e **independente do `Arkhe Governance Runtime`**.
- **Assinatura e Isolamento Próprios:** a imagem de recuperação deve ser assinada exclusivamente por `ARKHE-RECOVERY-SIGNING-KEY`, operar em domínio mínimo local sem acesso implícito a segredos da operação normal e exigir confirmação explícita antes de restaurar ou re-provisionar artefatos de boot.
- **Não-Escalonamento:** inicializar em `RECOVERY_BOOTED` nunca equivale a `VERIFIED_WITHIN_SCOPE` para a operação normal do sistema.

---

## 6. Máquina de Estados (9 Estados Obrigatórios)

O ciclo de avaliação de integridade de boot do `ARKHE-LINUX` possui exatamente **9 estados normativos**:

| # | Estado Normativo | Semântica e Condição de Entrada | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `UNVERIFIED` | Estado inicial padrão antes da conclusão de qualquer verificação criptográfica ou coleta de evidências. | Nunca pode ser tratado como apto para carga confiável. |
| 2 | `VERIFIED_BOOT_CHAIN` | A cadeia local de boot verificado (`Boot verification`) foi validada com sucesso até a UKI e o kernel, sem implicar medição TPM ou atestação remota concluída. | Preserva `Boot verification ≠ Measured boot ≠ Remote attestation`. |
| 3 | `MEASURED_BOOT_AVAILABLE` | Evidências de medição TPM (`SHA-256`, `Event Log`, `Quote` e `AK`) estão disponíveis e estruturalmente íntegras para inspeção. | Não equivale sozinho a `VERIFIED_WITHIN_SCOPE` sem política e atestação dentro do escopo. |
| 4 | `VERIFIED_WITHIN_SCOPE` | Todas as propriedades obrigatórias aplicáveis ao escopo (cadeia de boot verificada, medição TPM coerente, atestação válida quando exigida e ausência de violações bloqueantes) foram verificadas com evidência completa. | Bloqueado imediatamente diante de qualquer incerteza ou ausência de evidência obrigatória. |
| 5 | `INDETERMINATE` | Evidência obrigatória ausente, incompleta, perfil pendente (`PCR_PROFILE=NOT_SPECIFIED`) ou impossibilidade técnica de confirmar ou refutar uma propriedade obrigatória. | Impede `VERIFIED_WITHIN_SCOPE`; exige tratamento conservador pela política. |
| 6 | `REJECTED` | Violação explícita detectada (assinatura inválida, `dbx` revogado, `nonce` divergente/replay, `Quote` adulterado, violação de `lockdown` ou módulo não assinado). | Bloqueia execução normal confiável e registra evidência de rejeição. |
| 7 | `RECOVERY_REQUIRED` | Falha crítica na cadeia de boot operacional ou estado corrompido que exige intervenção via ambiente de recuperação isolado. | Impede inicialização operacional normal até recuperação verificada. |
| 8 | `RECOVERY_BOOTED` | Sistema inicializado no modo de recuperação assinado por `ARKHE-RECOVERY-SIGNING-KEY`, totalmente independente de rede, `AGI.go` e `Arkhe Governance Runtime`. | Isolado do modo operacional normal; nunca confere `VERIFIED_WITHIN_SCOPE`. |
| 9 | `QUARANTINED` | Sistema isolado após violação grave ou persistente (ex.: comprometimento suspeito de integridade, falha repetida de atestação ou tentativa de rollback bloqueada), impedindo participação em operações confiáveis. | Exige investigação forense e re-homologação antes de sair da quarentena. |

---

## 7. Critérios de Aceitação (`BOOT-AT-001` .. `BOOT-AT-018` — Todos em `NOT_RUN`)

Os **18 critérios de aceitação** abaixo definem a suíte de verificação futura necessária para homologação da fase de boot. Todos permanecem explicitamente em **`NOT_RUN`** (`TESTS=NOT_RUN`) até execução real, independente e reproduzível:

| ID | Critério de Aceitação Normativo | Propriedade / Invariante Alvo | Status |
| --- | --- | --- | --- |
| `BOOT-AT-001` | Validar preservação da separação `Boot verification ≠ Measured boot ≠ Remote attestation` nos relatórios de veredito. | `AL-BOOT-I01` | `NOT_RUN` |
| `BOOT-AT-002` | Comprovar que ausência ou incerteza em qualquer evidência obrigatória bloqueia `VERIFIED_WITHIN_SCOPE` e produz `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. | `AL-BOOT-I02` | `NOT_RUN` |
| `BOOT-AT-003` | Verificar encadeamento completo e determinístico da cadeia UKI desde `UEFI Firmware` até `Essential Services`. | `AL-BOOT-I03` | `NOT_RUN` |
| `BOOT-AT-004` | Confirmar validação de `PK`, `KEK`, `db`, `dbx`, `BootOrder` e `Boot####` preservando chaves OEM e certificados Microsoft sem apagamento destrutivo. | `AL-BOOT-I04` | `NOT_RUN` |
| `BOOT-AT-005` | Rejeitar artefatos revogados presentes em `dbx` antes da transferência de controle de boot. | `AL-BOOT-I04` | `NOT_RUN` |
| `BOOT-AT-006` | Validar separação estrita de escopos entre as 5 chaves (`ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY`, `ARKHE-ATTESTATION-AK`). | `AL-BOOT-I05` | `NOT_RUN` |
| `BOOT-AT-007` | Verificar que `ARKHE-REPOSITORY-KEY` e `ARKHE-ATTESTATION-AK` são rejeitadas caso usadas para assinar UKI ou imagem de boot. | `AL-BOOT-I05` | `NOT_RUN` |
| `BOOT-AT-008` | Comprovar que mutação em kernel, `initramfs`, `cmdline` ou metadados invalida a assinatura da `Signed Unified Kernel Image`. | `AL-BOOT-I06` | `NOT_RUN` |
| `BOOT-AT-009` | Verificar ativação efetiva de `lockdown` no kernel Linux em runtime durante boot verificado. | `AL-BOOT-I07` | `NOT_RUN` |
| `BOOT-AT-010` | Comprovar bloqueio de carregamento de módulos não assinados, módulos DKMS locais ou módulos de terceiros sem autorização explícita. | `AL-BOOT-I07` | `NOT_RUN` |
| `BOOT-AT-011` | Verificar coleta de medições TPM em banco `SHA-256` com `Event Log` completo e reconstrução determinística contra `Quote`. | `AL-BOOT-I08` | `NOT_RUN` |
| `BOOT-AT-012` | Confirmar rejeição ou classificação `INDETERMINATE` quando `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` não estiver congelado ou houver lacuna no `Event Log`. | `AL-BOOT-I08`, `AL-BOOT-I02` | `NOT_RUN` |
| `BOOT-AT-013` | Validar protocolo de atestação remota com `nonce` fresco vinculado ao `Quote` assinado pela `AK` (`ARKHE-ATTESTATION-AK`). | `AL-BOOT-I09` | `NOT_RUN` |
| `BOOT-AT-014` | Comprovar rejeição imediata (`REJECTED`) diante de replay de `Quote` antigo ou divergência de `nonce`. | `AL-BOOT-I09` | `NOT_RUN` |
| `BOOT-AT-015` | Verificar que ausência de contador monotônico em hardware/plataforma reporta explicitamente `NOT_ENFORCED` para anti-rollback. | `AL-BOOT-I10` | `NOT_RUN` |
| `BOOT-AT-016` | Verificar bloqueio de downgrade de imagem quando contador monotônico validado em hardware/plataforma estiver presente e ativo. | `AL-BOOT-I10` | `NOT_RUN` |
| `BOOT-AT-017` | Comprovar inicialização e operação completa do modo de recuperação (`RECOVERY_BOOTED`) sem rede, sem `AGI.go` e sem `Arkhe Governance Runtime`, assinado por `ARKHE-RECOVERY-SIGNING-KEY`. | `AL-BOOT-I11` | `NOT_RUN` |
| `BOOT-AT-018` | Validar todas as transições permitidas e proibidas dos 9 estados da máquina de estados, incluindo transição para `QUARANTINED` sob violação persistente. | `AL-BOOT-I02`, `AL-BOOT-I12` | `NOT_RUN` |

---

## 8. Modelo de Evidência (19 Campos Obrigatórios)

Toda avaliação, auditoria ou veredito de integridade de boot do `ARKHE-LINUX` deve registrar os **19 campos obrigatórios** abaixo (ausência de qualquer campo obrigatório impede `VERIFIED_WITHIN_SCOPE`):

| # | Campo de Evidência | Tipo / Conteúdo Normativo | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `evidence_schema_version` | Identificador da versão do modelo de evidência vinculado ao contrato. | Ausente ou desconhecido -> `INDETERMINATE`. |
| 2 | `boot_session_id` | Identificador único e imutável da sessão de inicialização avaliada. | Ausente ou reutilizado indevidamente -> `REJECTED`. |
| 3 | `timestamp_utc` | Marca temporal em UTC da coleta/emissão do pacote de evidências. | Ausente ou malformado -> `INDETERMINATE`. |
| 4 | `platform_identity_ref` | Referência de identidade da plataforma/firmware (sem vincular hardware proprietário não homologado). | Ausente -> `INDETERMINATE`. |
| 5 | `uefi_secure_boot_state` | Estado reportado de UEFI Secure Boot e modo de implantação (`UserMode` / `SetupMode` / `AuditMode`). | Inativo ou desconhecido -> impede `VERIFIED_WITHIN_SCOPE`. |
| 6 | `uefi_trust_variables_digest` | Resumo `SHA-256` do estado auditado de `PK`, `KEK`, `db`, `dbx`, `BootOrder` e `Boot####` com sinalização de preservação OEM/Microsoft. | Ausente ou violação OEM/Microsoft -> `INDETERMINATE` / `REJECTED`. |
| 7 | `bootloader_chain_status` | Estado de verificação de `First-Stage Bootloader (shim)` e `Second-Stage Bootloader` (incluindo versão e hash). | Não verificado ou não homologado -> impede `VERIFIED_WITHIN_SCOPE`. |
| 8 | `uki_digest_sha256` | Resumo `SHA-256` canônico da `Signed Unified Kernel Image` executada. | Divergente ou ausente -> `REJECTED` / `INDETERMINATE`. |
| 9 | `uki_signer_key_id` | Identificador da chave que assinou a UKI (`ARKHE-BOOT-SIGNING-KEY` ou `ARKHE-RECOVERY-SIGNING-KEY`). | Chave fora do papel autorizado -> `REJECTED`. |
| 10 | `kernel_cmdline_effective` | Linha de comando efetiva do kernel embutida na UKI e verificada em runtime. | Divergência entre UKI e runtime -> `REJECTED`. |
| 11 | `kernel_lockdown_mode` | Modo efetivo de `lockdown` do kernel Linux (`integrity` / `confidentiality` / `none`). | `none` ou desconhecido -> impede `VERIFIED_WITHIN_SCOPE`. |
| 12 | `kernel_module_enforcement_state` | Estado da exigência de módulos assinados e confirmação de ausência de DKMS/terceiros não autorizados. | Relaxado ou módulo não assinado -> `REJECTED`. |
| 13 | `rootfs_integrity_state` | Estado de verificação de integridade do `Root Filesystem` montado. | Não verificado -> impede `VERIFIED_WITHIN_SCOPE`. |
| 14 | `tpm_hash_bank` | Algoritmo de banco PCR utilizado na medição (exigido `SHA-256`). | Diferente de `SHA-256` ou ausente -> impede `VERIFIED_WITHIN_SCOPE`. |
| 15 | `tpm_pcr_profile_ref` | Referência ao perfil de PCR aplicado (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` ou status `NOT_SPECIFIED`). | `NOT_SPECIFIED` ou `NOT_FROZEN` -> impede `VERIFIED_WITHIN_SCOPE`. |
| 16 | `tpm_event_log_digest_sha256` | Resumo `SHA-256` e integridade estrutural do `Event Log` TCG coletado. | Truncado, corrompido ou ausente -> `INDETERMINATE` / `REJECTED`. |
| 17 | `attestation_quote_envelope` | Envelope contendo `Quote`, `nonce` anti-replay vinculado, assinatura da `AK` (`ARKHE-ATTESTATION-AK`) e cadeia de certificação da `AK`. | `nonce` ausente/divergente ou assinatura inválida -> `REJECTED`. |
| 18 | `anti_rollback_status` | Estado explícito do controle anti-rollback (`ENFORCED` somente com contador monotônico validado em hardware; caso contrário obrigatoriamente `NOT_ENFORCED`). | Alegação sem contador monotônico validado -> `REJECTED`. |
| 19 | `boot_integrity_state` | Estado resultante da máquina de estados (`UNVERIFIED`, `VERIFIED_BOOT_CHAIN`, `MEASURED_BOOT_AVAILABLE`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`, `REJECTED`, `RECOVERY_REQUIRED`, `RECOVERY_BOOTED` ou `QUARANTINED`). | Qualquer valor fora dos 9 estados -> `REJECTED`. |

---

## 9. Limitações Explícitas (9 Limitações)

Este contrato reconhece explicitamente **9 limitações** estruturais e de escopo nesta versão `v0.1`:

| # | ID | Limitação Explícita |
| --- | --- | --- |
| 1 | `AL-BOOT-L01` | **Contrato Puramente Documental:** este documento especifica requisitos normativos, mas não implementa código, scripts de build, `.config` de kernel, ISO ou instalador. |
| 2 | `AL-BOOT-L02` | **`shim + segundo estágio` Não Compilados nem Homologados:** a cadeia de carregadores de primeiro e segundo estágio ainda não foi compilada, assinada ou homologada em hardware real ou virtualizado. |
| 3 | `AL-BOOT-L03` | **Perfil PCR Não Especificado nem Congelado:** `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` permanece pendente (`PCR_PROFILE=NOT_SPECIFIED`, `TPM_PROFILE=NOT_FROZEN`), impedindo validação de política PCR concreta nesta versão. |
| 4 | `AL-BOOT-L04` | **Ausência de Verificação de Firmware Proprietário Interno:** o contrato não audita o código-fonte interno de firmwares fechados (UEFI OEM, Intel ME, AMD PSP ou EC), dependendo das superfícies expostas por UEFI/TPM. |
| 5 | `AL-BOOT-L05` | **Anti-Rollback Dependente de Plataforma:** em plataformas sem contador monotônico validado em hardware, o anti-rollback permanece obrigatoriamente `NOT_ENFORCED` (`ANTI_ROLLBACK=PLATFORM_DEPENDENT`). |
| 6 | `AL-BOOT-L06` | **Cobertura Limitada a Ataques Físicos Avançados de Hardware:** ataques físicos invasivos ao barramento LPC/SPI do TPM (*interposer*), cold-boot ou decapsulamento de silício estão fora da garantia isolada de software deste contrato. |
| 7 | `AL-BOOT-L07` | **Atestação Remota Não Implementada:** o verificador remoto, a infraestrutura de emissão de `nonce` e o serviço de validação de cadeia de `AK` ainda não foram implementados (`ATTESTATION=NOT_IMPLEMENTED`). |
| 8 | `AL-BOOT-L08` | **Modo de Recuperação Não Implementado:** o ambiente isolado de recuperação (`RECOVERY_BOOTED`) ainda não possui imagem assinada nem procedimento operacional testado (`RECOVERY=NOT_IMPLEMENTED`). |
| 9 | `AL-BOOT-L09` | **Suíte de Aceitação Não Executada:** todos os 18 critérios `BOOT-AT-001..BOOT-AT-018` permanecem em `NOT_RUN` (`TESTS=NOT_RUN`), sem evidência empírica de homologação (`HOMOLOGATION=NOT_ESTABLISHED`). |

---

## 10. Bloqueios da Fase de Boot (12 Bloqueios)

Os **12 bloqueios objetivos** abaixo impedem qualquer autorização de implementação, geração de `.config`/ISO/instalador, homologação ou congelamento (*freeze*) enquanto permanecerem em estado `BLOCKED`:

| # | Bloqueio | Descrição Objetiva da Condição Bloqueante | Trava Associada | Status |
| --- | --- | --- | --- | --- |
| 1 | `AL-BOOT-B01` | Aprovação formal deste contrato normativo (`AL-BOOT-I01..AL-BOOT-I12`) e da separação `Boot verification ≠ Measured boot ≠ Remote attestation`. | `CONTRACT=SPECIFIED_DRAFT` | `BLOCKED` |
| 2 | `AL-BOOT-B02` | Especificação e revisão do próximo documento recomendado (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`) definindo o manifesto de integridade de referência. | `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| 3 | `AL-BOOT-B03` | Especificação, revisão de segurança e congelamento formal de `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` em banco `SHA-256`. | `PCR_PROFILE=NOT_SPECIFIED` / `TPM_PROFILE=NOT_FROZEN` | `BLOCKED` |
| 4 | `AL-BOOT-B04` | Definição de cerimônia de chaves, política HSM/offline e revogação para a hierarquia de 5 chaves (`ARKHE-ROOT-RELEASE-KEY` .. `ARKHE-ATTESTATION-AK`). | `KEY_HIERARCHY=SPECIFIED_DRAFT` | `BLOCKED` |
| 5 | `AL-BOOT-B05` | Compilação reproduzível, auditoria de assinatura e homologação da combinação `shim + segundo estágio` preservando chaves OEM e certificados Microsoft. | `BOOT_CHAIN=NOT_IMPLEMENTED` / `HOMOLOGATION=NOT_ESTABLISHED` | `BLOCKED` |
| 6 | `AL-BOOT-B06` | Fechamento do perfil técnico completo da UKI (`Signed Unified Kernel Image`) unificando kernel, `initramfs`, `cmdline` e metadados. | `UKI_PROFILE=PROPOSED` | `BLOCKED` |
| 7 | `AL-BOOT-B07` | Autorização formal de linha de base de kernel com `lockdown`, módulos assinados e vedação a DKMS/terceiros antes de qualquer geração de `.config`. | `KERNEL_CONFIG=NOT_GENERATED` / `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED` | `BLOCKED` |
| 8 | `AL-BOOT-B08` | Implementação e verificação independente do protocolo de atestação remota (`nonce` anti-replay + `Quote` assinado por `AK` + reconstrução de `Event Log`). | `ATTESTATION=NOT_IMPLEMENTED` | `BLOCKED` |
| 9 | `AL-BOOT-B09` | Qualificação de suporte de contador monotônico por plataforma alvo e verificação do marcador `NOT_ENFORCED` na ausência de suporte em hardware. | `ANTI_ROLLBACK=PLATFORM_DEPENDENT` | `BLOCKED` |
| 10 | `AL-BOOT-B10` | Especificação detalhada, construção e teste do modo de recuperação independente de rede, `AGI.go` e `Arkhe Governance Runtime`. | `RECOVERY=NOT_IMPLEMENTED` | `BLOCKED` |
| 11 | `AL-BOOT-B11` | Execução independente e auditável de todos os 18 critérios de aceitação `BOOT-AT-001..BOOT-AT-018` com evidência completa nos 19 campos. | `TESTS=NOT_RUN` | `BLOCKED` |
| 12 | `AL-BOOT-B12` | Decisão explícita de governança autorizando geração de artefatos (`ISO`, `INSTALLER`), implementação operacional e congelamento (*freeze*) após fechamento de `AL-BOOT-B01..AL-BOOT-B11`. | `ISO=NOT_GENERATED` / `INSTALLER=NOT_GENERATED` / `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 11. Próximo Documento Recomendado

O próximo documento normativo recomendado na sequência desta trilha é:

- **`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`**

Ele deverá formalizar a estrutura de referência esperada (manifestos de integridade, valores de referência verificáveis e vinculação ao futuro perfil `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`), preservando todas as travas de não-autorização até o encerramento formal dos bloqueios `AL-BOOT-B01..AL-BOOT-B12`.

---

## 12. Veredito Final desta Versão

- **Documento:** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`Normative Security Contract`)
- **Sistema / Domínio:** `ARKHE-LINUX` — `Boot Integrity, Verified Boot, Measured Boot and Recovery`
- **Travas de Status Vigentes:** `CONTRACT=SPECIFIED_DRAFT`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `UKI_PROFILE=PROPOSED`, `KEY_HIERARCHY=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `PCR_PROFILE=NOT_SPECIFIED`, `ATTESTATION=NOT_IMPLEMENTED`, `ANTI_ROLLBACK=PLATFORM_DEPENDENT`, `RECOVERY=NOT_IMPLEMENTED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `KERNEL_CONFIG=NOT_GENERATED`, `ISO=NOT_GENERATED`, `INSTALLER=NOT_GENERATED`, `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`.
- **Critérios de Aceitação:** `BOOT-AT-001..BOOT-AT-018` (`NOT_RUN`).
- **Bloqueios da Fase de Boot:** `AL-BOOT-B01..AL-BOOT-B12` (`BLOCKED`).
- **Próximo Documento Recomendado:** `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`.
