# Perfil Normativo de Cerimônia das 5 Chaves e UKI do ARKHE-LINUX — `ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento / Identificador:** `ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`
> - **Tipo:** `Normative Security Contract — 5-Key Ceremony, Custody, Revocation & Unified Kernel Image (UKI) Profile`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `Key Ceremony (HSM/Offline), Quorum Custody, Rotation, dbx/SBAT Revocation, Read-Only PQC Transition Alignment and UKI Technical Profile`
> - **Contrato Pai:** `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
> - **Arquitetura Raiz:** `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`)
> - **Política PQC Consumida (*Read-Only* — Sem Duplicação de Regras):** `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (`AOS-PQC-TRANSITION-POLICY-v0.1`)
> - **Vínculo Estrutural com Boot RIM (*Read-Only*):** `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`) e `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`)
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, `AOS-HW-001.schema.json`, `AOS-BOOT-001.schema.json`, `AOS-RECOVERY-001.schema.json`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation`
> - **Travas Obrigatórias de Status (*FAIL-CLOSED*):**
>   - `CONTRACT=SPECIFIED_DRAFT`
>   - `KEY_CEREMONY=NOT_EXECUTED`
>   - `TRUST_ANCHORS=NOT_SELECTED`
>   - `UKI_PROFILE=SPECIFIED_DRAFT`
>   - `KERNEL_CONFIG=NOT_GENERATED`
>   - `ISO=NOT_GENERATED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `BOOT_CHAIN=NOT_IMPLEMENTED`
>   - `TPM_PROFILE=NOT_FROZEN`
>   - `ATTESTATION=NOT_IMPLEMENTED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `INSTALLER=NOT_GENERATED`
>   - `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED`
> - **Escopo desta Versão:** Especificação estritamente documental em rascunho normativo (`SPECIFIED_DRAFT`) cobrindo a cerimônia offline/HSM, custódia, quórum, rotação e revogação (`dbx`/SBAT) das 5 chaves do `ARKHE-LINUX` — alinhada em modo *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1` — e o perfil técnico completo da *Unified Kernel Image* (UKI) vinculado a `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`. Não executa cerimônia de chaves, não seleciona âncoras de confiança de produção, não gera `.config` de kernel, não gera ISO nem autoriza implementação operacional ou congelamento (*freeze*).

---

## 1. Finalidade, Fronteiras Normativas e Consumo *Read-Only* de `AOS-PQC-TRANSITION-POLICY-v0.1`

Este documento formaliza em rascunho normativo (**`UKI_PROFILE=SPECIFIED_DRAFT`**) o perfil **`ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`** para endereçar em nível contratual as lacunas **`AL-BOOT-B04`** (cerimônia offline/HSM, custódia, quórum e revogação das 5 chaves), **`AL-BOOT-B06`** (perfil técnico completo da UKI) e **`LBI-B03`** de `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`, sobre o substrato oficial **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**.

Regras inegociáveis de fronteira e disciplina epistêmica (`AOS-I20`):

1. **Separação Arquitetural Estrita:** preserva integralmente `Boot verification ≠ Measured boot ≠ Remote attestation` e `storage_encryption.proves_boot_integrity = false`. Assinar uma UKI provê verificação de boot local (*Boot verification*), mas nunca substitui medição TPM 2.0 `SHA-256` (*Measured boot*) nem atestação remota com `nonce` + `Quote` + `AK` (*Remote attestation*).
2. **Consumo *Read-Only* de `AOS-PQC-TRANSITION-POLICY-v0.1` (Sem Duplicação de Regras PQC):** todas as janelas temporais, estados de depreciação, data de corte pós-quântica e códigos de rejeição *fail-closed* pertencem exclusivamente à Fonte Única da Verdade (SSOT) **`AOS-PQC-TRANSITION-POLICY-v0.1`** (`docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`). Este perfil **consome** essa política em modo estritamente *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`), **sem duplicar nem redefinir** suas regras, datas de corte ou enumerações de algoritmos.
3. **Preservação Integral das Travas de Não-Autorização:** enquanto este documento permanecer em rascunho normativo, todas as travas `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `UKI_PROFILE=SPECIFIED_DRAFT`, `KERNEL_CONFIG=NOT_GENERATED`, `ISO=NOT_GENERATED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` vigoram em modo *fail-closed*.

---

## 2. Travas Obrigatórias de Status (*FAIL-CLOSED*)

Nenhuma das travas abaixo pode ser removida, atenuada ou promovida antes do fechamento auditável dos bloqueios **`AL-KCU-B01..AL-KCU-B05`**, **`AL-BOOT-B04`**, **`AL-BOOT-B06`** e **`LBI-B03`** sob os Gates `G0–G2`, `G11–G12` e `AOS-I20`:

| # | Trava Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `KEY_CEREMONY=NOT_EXECUTED` | Nenhuma cerimônia offline/HSM de geração das 5 chaves foi executada; nenhum material criptográfico de produção existe. |
| 2 | `TRUST_ANCHORS=NOT_SELECTED` | Nenhuma âncora de confiança concreta de produção (certificados, chaves públicas ou impressões digitais finais) foi selecionada. |
| 3 | `UKI_PROFILE=SPECIFIED_DRAFT` | Perfil técnico da *Unified Kernel Image* (UKI) especificado em rascunho normativo, sem artefato PE/COFF compilado ou homologado. |
| 4 | `KERNEL_CONFIG=NOT_GENERATED` | Nenhum arquivo `.config` de kernel Linux foi gerado ou autorizado por este perfil. |
| 5 | `ISO=NOT_GENERATED` | Nenhuma imagem `.iso` instalável ou bootável foi gerada. |
| 6 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de pipelines de assinatura, construção de UKI, ferramentas de cerimônia ou empacotamento está autorizada. |
| 7 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do perfil de chaves ou da especificação UKI está autorizado (`AOS-I20`). |

---

## 3. Alinhamento *Read-Only* à Política PQC (`AOS-PQC-TRANSITION-POLICY-v0.1`)

O ciclo de vida criptográfico das 5 chaves do `ARKHE-LINUX` vincula-se em modo **somente leitura** aos parâmetros canônicos fechados em `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (sem redefinir ou bifurcar regras PQC):

| Parâmetro Canônico em `AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` | Valor Normativo Consumido (*Read-Only*) | Aplicação no Domínio `ARKHE-LINUX` |
| --- | --- | --- |
| `contract_id` / `schema_version` | `AOS-PQC-TRANSITION-POLICY-v0.1` (`aos.pqc.transition.policy.v0.1`) | Fonte Única da Verdade (SSOT) para janelas e vereditos PQC. |
| Janela de depreciação de `Ed25519` isolado | `deprecated` até `2027-12-31` | Permitido apenas em transição controlada pré-corte; preparação obrigatória de HSM/cerimônia para `Ed25519 + ML-DSA-65`. |
| Data de corte normativa (*cutoff*) | `2028-01-01` (`sign` com `Ed25519` isolado torna-se `disallowed`) | A partir de `2028-01-01`, novas assinaturas (`sign`) de manifestos RIM, delegações de chaves, índices de repositório e envelopes Arkhe rejeitam `Ed25519` isolado em modo *fail-closed* (`REJECT_FAIL_CLOSED`). |
| Verificação pós-corte de `Ed25519` isolado | Exclusivamente `verify` sob `legacy-use` com `legacy-provenance` pré-corte | Auditoria histórica de artefatos assinados antes de `2028-01-01` exige `legacy_provenance` verificável (`origin_signed_date < 2028-01-01`). |
| Perfil alvo híbrido | `HYBRID_ED25519_ML_DSA_65` (`Ed25519 + ML-DSA-65`, `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) | Perfil alvo recomendado de transição para delegações, RIM (`RimSignature`), metadados de repositório e envelopes de evidência/governança. |
| Perfil alvo PQC puro | `ML_DSA_65` (`ML-DSA-65`, `FIPS 204`) | Perfil alvo PQC puro autorizado em conformidade com `FIPS 204` (`ML-DSA`). |

> **Fronteira de Interoperabilidade UEFI/PE/COFF vs. Envelopes Arkhe:** firmwares UEFI legados em campo verificam executáveis PE/COFF via UEFI Secure Boot (`db`/`dbx`) segundo algoritmos suportados pelo firmware da plataforma. Onde o firmware UEFI ainda não suportar nativamente verificação `ML-DSA` (`FIPS 204`) em Authenticode PE/COFF, a compatibilidade de primeiro/segundo estágio não pode diluir os requisitos de `AOS-PQC-TRANSITION-POLICY-v0.1`: a assinatura de delegação, do Boot RIM (`ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`), dos manifestos de release/repositório e dos envelopes `AOS-*` deve obedecer integralmente à janela `2028-01-01` (`HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`), preservando `TRUST_ANCHORS=NOT_SELECTED` até a homologação formal.

---

## 4. Cerimônia Offline/HSM, Custódia, Quórum, Rotação e Revogação das 5 Chaves (`AL-BOOT-B04` / `LBI-B03`)

Em paridade estrita com `AL-BOOT-I05` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` §5.2.1) e `$defs.KeyRole` de `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, as 5 chaves lógicas do `ARKHE-LINUX` possuem escopos estritamente disjuntos, custódia segregada e procedimentos formais de cerimônia, rotação e revogação:

### 4.1 Matriz Normativa de Cerimônia, Custódia, Quórum e Rotação das 5 Chaves

| # | Identificador da Chave (`KeyRole`) | Cerimônia e Ambiente de Geração | Custódia e Quórum (`M-of-N`) | Escopo Exclusivo / Separação *Fail-Closed* | Alinhamento PQC (*Read-Only* `AOS-PQC-TRANSITION-POLICY-v0.1`) | Rotação e Revogação (`dbx` / SBAT) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ARKHE-ROOT-RELEASE-KEY` | Cerimônia offline *air-gapped* em HSM FIPS 140-3 L3+ com gravação auditável, testemunhas independentes e geração de chaves não exportáveis dentro do HSM. | Cofre físico offline sob quórum humano mínimo `3-of-5` (fragmentos/smartcards de ativação distribuídos geograficamente; proibida custódia individual). | Raiz offline de confiança de release; assina exclusivamente certificações/delegações das chaves subordinadas e o Boot RIM (`RimSignature`). Proibida em CI/build automatizado, assinatura rotineira de UKI ou `Quote` TPM. | Preparada para `HYBRID_ED25519_ML_DSA_65` (`Ed25519 + ML-DSA-65`) e `ML_DSA_65` (`FIPS 204`) antes de `2028-01-01`; `Ed25519` isolado `deprecated` até `2027-12-31` e `disallowed` para `sign` a partir de `2028-01-01`. | Rotação planejada por cerimônia offline com sobreposição controlada; comprometimento exige cerimônia de emergência, nova raiz e revogação explícita das delegações subordinadas em `dbx` e SBAT. |
| 2 | `ARKHE-BOOT-SIGNING-KEY` | Cerimônia offline/HSM dedicada, certificada e delegada pela `ARKHE-ROOT-RELEASE-KEY` com janela de validade explícita e política de uso restrita. | HSM dedicado de liberação de boot sob quórum mínimo `2-of-3`, segregado fisicamente e logicamente do HSM de repositório e de recuperação. | Assina exclusivamente a `Signed Unified Kernel Image` (UKI) operacional e componentes autorizados da cadeia de boot normal. Proibida para `ARKHE-RECOVERY`, pacotes `.deb` ou `Quote` TPM. | Alinhada *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1` (`Ed25519 + ML-DSA-65` / `ML-DSA-65` em manifestos/envelopes; compatibilidade PE/COFF documentada na Seção 3). | Rotação dupla (*staging* / ativa) com janela de transição; revogação imediata por inclusão do certificado/hash em `dbx` assinado por `KEK`, incremento de geração SBAT (`.sbat`/`SbatLevel`) e avanço de `SVN` monotônico. |
| 3 | `ARKHE-RECOVERY-SIGNING-KEY` | Cerimônia offline/HSM em domínio criptográfico isolado, certificada pela `ARKHE-ROOT-RELEASE-KEY` de forma independente da linha operacional. | HSM isolado de recuperação sob quórum mínimo `2-of-3`, com conjunto de operadores/autorizadores segregado da `ARKHE-BOOT-SIGNING-KEY`. | Assina exclusivamente imagens e mídias externas de `ARKHE-RECOVERY` (`RECOVERY_BOOTED`, independente de rede, `P8 AGI.go` e `Arkhe Governance Runtime`). Nunca promove boot para `VERIFIED_WITHIN_SCOPE`. | Alinhada *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1` (`HYBRID_ED25519_ML_DSA_65` / `ML_DSA_65` em manifestos de recuperação e verificação `legacy-use` + `legacy-provenance` quando aplicável). | Rotação independente da chave operacional; revogação imediata em `dbx` e SBAT sem interromper a chave operacional e vice-versa, validada por `recovery_media.signature_verified = true`. |
| 4 | `ARKHE-REPOSITORY-KEY` | Cerimônia em HSM de distribuição/empacotamento, delegada pela `ARKHE-ROOT-RELEASE-KEY` com validade limitada (`Valid-Until`). | HSM de empacotamento sob quórum mínimo `2-of-3` (ou aprovação autenticada com trilha imutável), restrito à infraestrutura de `packages.arkhe.computer`. | Assina exclusivamente metadados de repositórios `.deb` (`APT/DPKG`, `InRelease`/`Release.gpg`), índices de atualização e manifestos de software em espaço de usuário. Proibida para UKI, kernel ou firmware UEFI. | Alinhada *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1`: migração obrigatória para `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65` antes de `2028-01-01`; `Ed25519` isolado restrito a `verify` sob `legacy-use` + `legacy-provenance` pós-corte. | Rotação com sobreposição de chaveiro `Signed-By` e revogação via lista de revogação assinada pela raiz e expiração curta de `Valid-Until`; fora de `db`/`dbx` UEFI por separação de domínio. |
| 5 | `ARKHE-ATTESTATION-AK` | Provisionada por plataforma no TPM 2.0 local (derivada na hierarquia de endosso/TPM), certificada por cadeia de `EK` / CA de atestação verificável pelo verificador remoto. | Material privado não exportável residente exclusivamente no TPM 2.0 da plataforma (sem custódia em servidor central nem compartilhamento entre máquinas). | Assina exclusivamente `Quote` TPM 2.0 vinculando `challenge_nonce` (`>= 32` bytes) e PCRs em banco `SHA-256`. Proibida para assinar UKI, binários, pacotes ou manifestos RIM. | Subordinada às capacidades de algoritmo do TPM 2.0 da plataforma para `Quote`, com envelopes de evidência e certificação de CA de atestação alinhados *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1`. | Rotação por re-provisionamento de `AK` no TPM 2.0 com nova certificação; revogação por lista de revogação de certificados `AK`/`EK` no verificador remoto, impondo `REJECTED` ou `QUARANTINED`. |

### 4.2 Protocolo Normativo da Cerimônia Offline/HSM (`KEY_CEREMONY=NOT_EXECUTED`)

Antes de qualquer autorização para alterar `KEY_CEREMONY=NOT_EXECUTED` ou `TRUST_ANCHORS=NOT_SELECTED`, a cerimônia futura deve cumprir integralmente todas as etapas auditáveis abaixo:

1. **Ambiente *Air-Gapped* Verificável:** estação física dedicada sem interfaces de rede ativas, executando mídia somente leitura reproduzível com hash publicado e verificado antes da cerimônia.
2. **Separação de Funções e Quórum (`M-of-N`):** presença obrigatória de custodiantes independentes, administrador de cerimônia e observador/auditor independente (`verifier_identity != executor_identity`), exigindo quórum mínimo (`3-of-5` para `ARKHE-ROOT-RELEASE-KEY` e `2-of-3` para chaves subordinadas de HSM).
3. **Geração Não Exportável em HSM:** chaves privadas geradas internamente em HSM certificado (FIPS 140-3 Nível 3 ou equivalente auditado), com política de não exportação em texto claro e backups cifrados sob quórum de custodiantes.
4. **Transcrição, Evidência e Verificação Independente:** emissão de ata assinada, hashes `SHA-256` das chaves públicas e certificados emitidos, registro de números de série de HSM e verificação criptográfica independente de todas as assinaturas de teste antes do selamento do HSM.
5. **Preservação Não-Destrutiva de UEFI (`AL-BOOT-I04`):** nenhuma etapa de provisionamento de chaves de boot pode apagar ou substituir destrutivamente chaves OEM ou certificados Microsoft presentes em `PK`, `KEK`, `db`, `dbx`, `BootOrder` e `Boot####`.

### 4.3 Política de Rotação e Revogação (`dbx`, SBAT e Anti-Rollback `SVN`)

1. **Rotação Sem Interrupção (Dupla Chave *Staging*/Ativa):** toda rotação planejada de `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY` ou `ARKHE-REPOSITORY-KEY` publica antecipadamente a nova chave em estágio *staging*, realiza transição controlada de assinatura e somente descontinua a chave anterior após verificação de cobertura da frota.
2. **Revogação em `dbx` (Monotônica):** em caso de comprometimento ou vulnerabilidade crítica de `shim`, bootloader de segundo estágio ou UKI, o certificado ou hash `SHA-256` do binário PE/COFF comprometido é adicionado à variável UEFI `dbx` por atualização autenticada assinada por `KEK`. Entradas em `dbx` são estritamente monotônicas; é proibida remoção silenciosa de revogações.
3. **Revogação por Geração SBAT (`.sbat` / `SbatLevel`):** todo componente da cadeia (`shim`, segundo estágio e `systemd-stub` na UKI) carrega seção `.sbat` declarando componente e número de geração monotônico. A atualização de `SbatLevel` permite revogar classes inteiras de binários vulneráveis sem esgotar a memória NVRAM de `dbx`.
4. **Cooperação com Anti-Rollback `SVN` (`AL-BOOT-I10`):** a revogação de UKIs vulneráveis coordena-se com o incremento do `security_version_number` (`SVN >= 1`) no `UkiReference` do Boot RIM; na ausência de contador monotônico validado em hardware, o estado permanece obrigatoriamente `NOT_ENFORCED`.

---

## 5. Perfil Técnico da *Unified Kernel Image* — UKI (`UKI_PROFILE=SPECIFIED_DRAFT`, `AL-BOOT-B06`)

A *Unified Kernel Image* (UKI) do `ARKHE-LINUX` é um executável único em formato **PE/COFF** (UEFI application) assinado atomicamente por `ARKHE-BOOT-SIGNING-KEY` (boot operacional) ou `ARKHE-RECOVERY-SIGNING-KEY` (modo `ARKHE-RECOVERY`), encapsulando `systemd-stub`, Linux Kernel, `initramfs`, `cmdline` imutável e metadados verificáveis.

### 5.1 Anatomia PE/COFF Obrigatória da UKI

| Seção PE/COFF | Componente Encapsulado | Papel Normativo e Restrição *Fail-Closed* | Vínculo com `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` |
| --- | --- | --- | --- |
| Cabeçalho PE/COFF + `.text`/`.rodata` | **`systemd-stub`** | Stub UEFI mínimo responsável por verificar e lançar o kernel embutido, medir as seções da UKI em `PCR 11` (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`) e bloquear injeção de `cmdline`/`initrd` externos sob Secure Boot `ENFORCING`. | `uki_reference.systemd_stub_digest_sha256` |
| `.linux` | **Linux Kernel** | Kernel suportado pela base proposta **`Ubuntu 26.04 LTS`** (sem *fork* inicial, `KERNEL_CONFIG=NOT_GENERATED`, `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED`), operando sob `lockdown` obrigatório (`integrity` ou `confidentiality`), módulos exclusivamente assinados (`ENFORCED_SIGNED_ONLY`) e vedação a DKMS/módulos de terceiros implícitos. | `uki_reference.kernel_digest_sha256`; `evidence.kernel_lockdown_mode`; `evidence.kernel_module_enforcement_state` |
| `.initrd` | **`initramfs`** | Espaço inicial de usuário mínimo, reproduzível e embutido na assinatura atômica da UKI; responsável por validar integridade do `rootfs` (`dm-verity`) antes de montar o sistema raiz. Qualquer `initrd` externo não autenticado deve ser rejeitado. | `uki_reference.initramfs_digest_sha256`; `evidence.rootfs_integrity_state` |
| `.cmdline` | **`cmdline` imutável** | Linha de comando do kernel fixada em tempo de construção e coberta integralmente pela assinatura PE/COFF da UKI. Edição interativa de `cmdline` em tempo de boot sob Secure Boot `ENFORCING` é bloqueada pelo `systemd-stub`; qualquer divergência entre `cmdline` esperada no RIM e `kernel_cmdline_effective` impõe `REJECTED`. | `uki_reference.cmdline_digest_sha256`; `evidence.kernel_cmdline_effective` |
| `.osrel`, `.uname`, `.sbat` e metadados Arkhe | **Metadados PE/COFF e SBAT** | Identificação imutável da release (`os-release`), versão do kernel (`uname`), metadados de revogação `.sbat` (`SbatLevel`) e metadados estruturados do `ARKHE-LINUX` contendo o `security_version_number` (`SVN >= 1`) e o identificador de variante. | `uki_reference.metadata_digest_sha256`; `uki_reference.security_version_number` |
| Imagem PE/COFF completa + assinatura | **UKI Completa Assinada** | Digest `SHA-256` canônico da UKI completa e assinatura criptográfica emitida exclusivamente por `ARKHE-BOOT-SIGNING-KEY` (normal) ou `ARKHE-RECOVERY-SIGNING-KEY` (recuperação). Uso de `ARKHE-REPOSITORY-KEY`, `ARKHE-ATTESTATION-AK` ou `ARKHE-ROOT-RELEASE-KEY` para assinar UKI impõe `REJECTED`. | `uki_reference.uki_digest_sha256`; `uki_reference.uki_signer_key_id`; `evidence.uki_digest_sha256`; `evidence.uki_signer_key_id` |

### 5.2 Regras *Fail-Closed* de Vínculo com `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` e `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`

1. **Paridade Exata com `$defs.UkiReference`:** todo manifesto Boot RIM conforme `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` registra os 8 campos obrigatórios da UKI (`systemd_stub_digest_sha256`, `kernel_digest_sha256`, `initramfs_digest_sha256`, `cmdline_digest_sha256`, `metadata_digest_sha256`, `uki_digest_sha256`, `uki_signer_key_id`, `security_version_number`), com `additionalProperties: false` e digests estritamente em `SHA-256` (64 dígitos hexadecimais minúsculos).
2. **Paridade com `$defs.BootEvidence`:** em runtime/avaliação, a evidência de boot vincula `uki_digest_sha256`, `uki_signer_key_id`, `kernel_cmdline_effective`, `kernel_lockdown_mode` (`integrity` ou `confidentiality`; `none`/`UNKNOWN` impedem `VERIFIED_WITHIN_SCOPE`), `kernel_module_enforcement_state` (`ENFORCED_SIGNED_ONLY`) e `anti_rollback_status` (`ENFORCED` somente com contador monotônico validado em hardware; caso contrário `NOT_ENFORCED`).
3. **Medição TPM 2.0 `SHA-256` e Não-Congelamento:** a UKI e suas seções PE/COFF são medidas em `PCR 4` (imagem carregada) e `PCR 11` (seções medidas pelo `systemd-stub`), com política Secure Boot em `PCR 7` e estado `shim`/MOK/SBAT em `PCR 14`, conforme o rascunho `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`. Enquanto `TPM_PROFILE=NOT_FROZEN` ou `UKI_PROFILE=SPECIFIED_DRAFT`, nenhum avaliador pode emitir `VERIFIED_WITHIN_SCOPE`.
4. **Proibição de Artefatos Prematuros:** este perfil especifica a estrutura da UKI exclusivamente em nível documental (`UKI_PROFILE=SPECIFIED_DRAFT`); permanecem estritamente proibidos `.config` de kernel (`KERNEL_CONFIG=NOT_GENERATED`), imagem `.iso` (`ISO=NOT_GENERATED`), instalador (`INSTALLER=NOT_GENERATED`) e compilação de UKI de produção (`IMPLEMENTATION=NOT_AUTHORIZED`).

---

## 6. Invariantes (`AL-KCU-I01..AL-KCU-I08`) e Bloqueios (`AL-KCU-B01..AL-KCU-B05`)

### 6.1 Invariantes Normativos do Perfil de Chaves e UKI

| ID | Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-KCU-I01` | **Consumo *Read-Only* da Política PQC** | Consome `AOS-PQC-TRANSITION-POLICY-v0.1.md` e `AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` exclusivamente em modo *read-only*, preservando a data de corte `2028-01-01`, `deprecated` até `2027-12-31`, `disallowed` para `sign` com `Ed25519` isolado, `legacy-use` + `legacy-provenance` para `verify` e perfis alvo `HYBRID_ED25519_ML_DSA_65` e `ML_DSA_65` (`FIPS 204`) sem duplicar regras. |
| `AL-KCU-I02` | **Segregação Absoluta das 5 Chaves** | `ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY` e `ARKHE-ATTESTATION-AK` mantêm escopos, HSMs/custódia e fluxos de rotação disjuntos; qualquer uso cruzado impõe `REJECTED`. |
| `AL-KCU-I03` | **Custódia Offline/HSM com Quórum Obrigatório** | A raiz offline (`ARKHE-ROOT-RELEASE-KEY`) exige cerimônia *air-gapped* e quórum mínimo `3-of-5`; chaves subordinadas de HSM exigem quórum mínimo `2-of-3`, vedando custódia individual ou chaves em texto claro em CI. |
| `AL-KCU-I04` | **Revogação Monotônica via `dbx`/SBAT e Preservação OEM/Microsoft** | Toda revogação de cadeia de boot utiliza `dbx` monotônico assinado por `KEK` e gerações SBAT (`.sbat`/`SbatLevel`), preservando integralmente chaves OEM e certificados Microsoft em `PK`/`KEK`/`db`/`dbx`. |
| `AL-KCU-I05` | **Atomicidade PE/COFF e Imutabilidade de `cmdline` na UKI** | A UKI unifica `systemd-stub`, kernel (`.linux`), `initramfs` (`.initrd`), `cmdline` imutável (`.cmdline`) e metadados (`.osrel`, `.uname`, `.sbat`, `SVN`) sob assinatura única; mutação de qualquer seção invalida a UKI (`REJECTED`). |
| `AL-KCU-I06` | **Paridade Fechada com `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`** | Todos os 8 campos de `$defs.UkiReference` e os campos correspondentes de `$defs.BootEvidence` no schema Draft 2020-12 do Boot RIM mantêm vínculo exato em `SHA-256` (proibindo `SHA-1`). |
| `AL-KCU-I07` | **Isolamento da UKI de Recuperação (`AL-I10`)** | A UKI de `ARKHE-RECOVERY` é assinada exclusivamente por `ARKHE-RECOVERY-SIGNING-KEY`, opera sem dependência de rede, `P8 AGI.go` ou `Arkhe Governance Runtime`, e nunca promove o estado para `VERIFIED_WITHIN_SCOPE`. |
| `AL-KCU-I08` | **Preservação Integral das Travas de Não-Autorização** | `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `UKI_PROFILE=SPECIFIED_DRAFT`, `KERNEL_CONFIG=NOT_GENERATED`, `ISO=NOT_GENERATED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` permanecem literais até fechamento formal dos bloqueios e gates `G0–G2`/`G11–G12`. |

### 6.2 Bloqueios Pendentes (`AL-KCU-B01..AL-KCU-B05`)

| # | Bloqueio | Condição Bloqueante Objetiva | Vínculo de Bloqueio Pai | Status |
| --- | --- | --- | --- | --- |
| 1 | `AL-KCU-B01` | Revisão independente de segurança e aprovação formal do roteiro de cerimônia offline/HSM, quórum `M-of-N` e custódia das 5 chaves. | `AL-BOOT-B04`, `LBI-B03` | `BLOCKED` |
| 2 | `AL-KCU-B02` | Execução auditada da cerimônia offline/HSM e seleção verificável das âncoras de confiança de produção compatíveis com `AOS-PQC-TRANSITION-POLICY-v0.1`. | `AL-BOOT-B04`, `LBI-B03`, `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED` | `BLOCKED` |
| 3 | `AL-KCU-B03` | Validação reproduzível da construção e assinatura PE/COFF da UKI (`systemd-stub` + `.linux` + `.initrd` + `.cmdline` + `.sbat`) em `x86_64` (`AOS-HW-REF-001`) preservando OEM/Microsoft. | `AL-BOOT-B05`, `AL-BOOT-B06` | `BLOCKED` |
| 4 | `AL-KCU-B04` | Verificação ponta a ponta do vínculo `UKI <-> Boot RIM <-> Event Log/Quote (PCR 4/7/11/14)` em `SHA-256` e execução de `BOOT-AT-004..BOOT-AT-010` (`NOT_RUN`). | `AL-BOOT-B03`, `AL-BOOT-B06`, `AL-BOOT-B11` | `BLOCKED` |
| 5 | `AL-KCU-B05` | Decisão explícita de governança (`Gates G1–G2`, `G11–G12`, `AOS-I20`) autorizando implementação operacional e congelamento (*freeze*). | `AL-BOOT-B12`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 7. Verificação Consumidora (*Fail-Closed*)

A existência em disco, o alinhamento *read-only* com `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, o vínculo com `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, a indexação em `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` (`AL-CHILD-CONTRACTS`), a referência em `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` e a preservação integral das travas `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `UKI_PROFILE=SPECIFIED_DRAFT`, `KERNEL_CONFIG=NOT_GENERATED`, `ISO=NOT_GENERATED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` são verificados automaticamente em modo *fail-closed* por:

- **`tests/test_arkhe_linux_boot_integrity_contract.py::test_key_ceremony_and_uki_profile_binds_aos_pqc_readonly`**
- **`tools/scripts/verify_arkhe_linux_contracts.py --self-test --check-locks`** (`ARKHE_LINUX_LOCK_CONTRACTS`)
