# Protocolo Normativo de Travamento de Manifesto QPR2, Seleção Agnóstica de Hardware e Homologação Individual — `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `HOMOLOGATION_PROTOCOL_SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Alvo de Handoff Independente:** `AACA` (`u9d5cRrs1Gw`)
> - **Separação Epistêmica Estrita:** `PROTOCOL_SPECIFICATION ≠ MANIFEST_EXECUTION ≠ DEVICE_QUALIFICATION ≠ INDEPENDENT_AACA_VERDICT`
> - **Travas Obrigatórias Vigentes:**
>   - `DEVICE_TARGET_NOT_SELECTED`
>   - `HOMOLOGATION_NOT_ESTABLISHED`
>   - `GKI_MODIFICATION_NOT_AUTHORIZED`
>   - `FREEZE_NOT_AUTHORIZED`
>   - `TESTS_NOT_RUN`
>   - `BUILD_NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Travas Obrigatórias (*Fail-Closed*)

Este documento estabelece o protocolo normativo **`ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1`** para governar, em modo *fail-closed*, quatro fronteiras críticas da integração Arkhe sobre Android 17 QPR2:

1. O procedimento determinístico de geração e verificação do manifesto travado **`android17-qpr2-locked.xml`** e seu digest **`SHA-256`** (`AND-B04`);
2. A **ficha agnóstica de seleção de dispositivo** (`AND-B05`) e o **perfil GKI/KMI** (`AND-B06`), estritamente isentos de menção, preferência ou favorecimento a fabricantes, modelos comerciais ou plataformas de silício específicas;
3. Os critérios verificáveis de **preservação da recuperação nativa Android** (`AND-I07`, `AND-B15`) sob acionamento do **Kill Switch (`P2`)** e sob falha ou corrupção da partição **`system_ext`**;
4. O **envelope do pacote de homologação individual** por tupla `(dispositivo, variante, firmware)` cobrindo integralmente os **16 domínios (`DOM-01..DOM-16`)** e vinculando todas as classes de evidência **`EV-01..EV-18`** ao handoff de avaliação independente **`AACA`** (`u9d5cRrs1Gw`, `AND-I12`, `AND-B16`).

### 1.1 Travas Normativas Vigentes

Enquanto qualquer bloqueio obrigatório (`AND-B04`, `AND-B05`, `AND-B06`, `AND-B15`, `AND-B16`) permanecer em estado `BLOCKED`, aplicam-se de forma absoluta as travas abaixo:

| Trava Obrigatória | Estado Vigente | Regra *Fail-Closed* |
| --- | --- | --- |
| `DEVICE_TARGET_NOT_SELECTED` | **ATIVA** | Nenhum dispositivo comercial, placa de referência, variante de hardware ou SoC específico está selecionado ou favorecido nesta revisão. |
| `HOMOLOGATION_NOT_ESTABLISHED` | **ATIVA** | Nenhuma tupla `(dispositivo, variante, firmware)` encontra-se homologada; a homologação só pode ser declarada após parecer independente `AACA` (`u9d5cRrs1Gw`). |
| `GKI_MODIFICATION_NOT_AUTHORIZED` | **ATIVA** | É estritamente proibida qualquer alteração no kernel GKI (*Generic Kernel Image*) ou quebra de estabilidade da interface KMI (*Kernel Module Interface*). |
| `FREEZE_NOT_AUTHORIZED` | **ATIVA** | É proibido congelar release, baseline de imagem ou dossiê de qualificação antes do fechamento integral dos bloqueios `AND-B04..B06` e `AND-B15..B16`. |
| `TESTS_NOT_RUN` | **ATIVA** | Nenhuma bateria operacional em hardware real foi executada nesta etapa; declarações de aprovação operacional são rejeitadas em modo *fail-closed*. |
| `BUILD_NOT_AUTHORIZED` | **ATIVA** | Nenhuma compilação operacional de imagem Android 17 QPR2 com integração Arkhe está autorizada por este contrato documental. |

### 1.2 Princípio de Neutralidade Estrita de Hardware

- Este protocolo define exclusivamente **requisitos arquiteturais, criptográficos e de interface verificável** (ISA de 64 bits, AVB 2.0, slots A/B, particionamento dinâmico com `system_ext`, GKI/KMI e módulo de atestação de hardware).
- É estritamente proibido citar nomes comerciais de dispositivos, linhas de produto, fabricantes ou famílias de SoC neste documento ou em critérios de desempate da ficha `AND-B05`.
- A qualificação e a homologação são **estritamente individuais** por tupla `(device_class_id, hardware_revision_id, variant_id, firmware_build_id)`. Aprovação obtida em uma variante ou versão de firmware **nunca** é herdada ou transferida para outra variante, revisão de placa ou atualização OTA.

---

## 2. Procedimento Determinístico de Travamento de Manifesto QPR2 (`AND-B04`)

O bloqueio **`AND-B04`** exige que toda árvore de fontes Android 17 QPR2 utilizada em builds auditáveis seja ancorada por um manifesto imutável **`android17-qpr2-locked.xml`** acompanhado de seu arquivo de integridade **`android17-qpr2-locked.xml.sha256`**.

### 2.1 Pré-condições de Ambiente Limpo

1. Ambiente de sincronização isolado, sem patches locais não rastreados, com `LC_ALL=C`, `LANG=C` e `TZ=UTC`.
2. Ferramenta `repo` com versão registrada e verificada por digest `SHA-256` no log de evidência `EV-02`.
3. Referência inicial explícita de tag imutável Android 17 QPR2 no manifesto base; proíbe-se sincronização contra branches móveis (`refs/heads/*`) sem resolução completa de commit.

### 2.2 Geração Determinística do Manifesto Travado (`android17-qpr2-locked.xml`)

O procedimento canônico de geração deve executar exatamente a sequência abaixo:

```bash
export LC_ALL=C LANG=C TZ=UTC

# 1. Sincronização limpa e determinística sobre a tag QPR2 de referência
repo sync --current-branch --no-tags --no-clone-bundle --fail-fast --jobs=4

# 2. Exportação do manifesto com revisões fixadas em SHA-1/SHA-256 completos
repo manifest -r -o android17-qpr2-locked.raw.xml

# 3. Normalização canônica (UTF-8 sem BOM, LF, ordenação determinística de nós <project>)
python3 -c '
import xml.etree.ElementTree as ET
tree = ET.parse("android17-qpr2-locked.raw.xml")
root = tree.getroot()
projects = sorted(root.findall("project"), key=lambda e: (e.get("path") or e.get("name") or ""))
for p in list(root.findall("project")):
    root.remove(p)
for p in projects:
    root.append(p)
ET.indent(tree, space="  ")
tree.write("android17-qpr2-locked.xml", encoding="utf-8", xml_declaration=True)
'

# 4. Geração do digest criptográfico SHA-256
sha256sum android17-qpr2-locked.xml > android17-qpr2-locked.xml.sha256
```

### 2.3 Verificação *Fail-Closed* e Critérios de Aceitação de `AND-B04`

Qualquer divergência nas verificações abaixo **rejeita imediatamente** o artefato:

| Verificação | Regra *Fail-Closed* | Evidência Vinculada |
| --- | --- | --- |
| `LOCK-01` · Digest `SHA-256` | `sha256sum -c android17-qpr2-locked.xml.sha256` deve retornar código `0` sem avisos. | `EV-02` |
| `LOCK-02` · Revisões 100% fixadas | Todo elemento `<project>` em `android17-qpr2-locked.xml` deve possuir atributo `revision` com hash hexadecimal completo (40 ou 64 caracteres); qualquer `refs/heads/*`, tag simbólica ou revisão ausente falha fechado. | `EV-02` |
| `LOCK-03` · Reprodutibilidade bit a bit | Segunda execução em diretório limpo a partir do mesmo conjunto de revisões deve produzir o mesmo hash `SHA-256` de `android17-qpr2-locked.xml`. | `EV-02`, `EV-18` |
| `LOCK-04` · Árvore limpa pós-sync | `repo status` deve retornar saída vazia (zero modificações locais, zero repositórios sujos). | `EV-02` |
| `LOCK-05` · Registro no pré-registro | O hash `SHA-256` de `android17-qpr2-locked.xml` deve constar no manifesto de pré-registro `EV-01` antes da execução dos 16 domínios. | `EV-01`, `EV-02` |

---

## 3. Ficha Agnóstica de Seleção de Dispositivo (`AND-B05`) e Perfil GKI/KMI (`AND-B06`)

### 3.1 Ficha Agnóstica de Seleção de Dispositivo (`AND-B05`)

A seleção de qualquer candidato a qualificação (mantida bloqueada sob `DEVICE_TARGET_NOT_SELECTED`) deve preencher integralmente a ficha objetiva abaixo, baseada **apenas** em capacidades verificáveis de plataforma:

| Campo da Ficha | Requisito Normativo Agnóstico (*Fail-Closed*) | Critério de Rejeição Automática |
| --- | --- | --- |
| `target_tuple` | Tupla imutável `(device_class_id, hardware_revision_id, variant_id, firmware_build_id, bootloader_version, avb_key_fingerprint)`. | Qualquer campo omisso, genérico ou compartilhado entre variantes distintas. |
| `cpu_isa_profile` | Arquitetura 64 bits compatível com Android 17 (`arm64-v8a` / `aarch64` ou equivalente homologável), com isolamento de memória e extensões de segurança documentadas. | Ausência de suporte a 64 bits ou execução em modo legado inseguro. |
| `verified_boot_capability` | Bootloader desbloqueável para gravação e **rebloqueável com chave pública personalizada do operador** (AVB 2.0 com cadeia verificada `vbmeta` e proteção anti-rollback ativa). | Bootloader permanentemente desbloqueado em operação ou impossibilidade de rebloqueio com chave customizada. |
| `partition_topology` | Particionamento dinâmico (`super`) com partição dedicada **`system_ext`** verificada por `dm-verity` e suporte a **slots A/B** (*seamless updates*) com fallback determinístico. | Ausência de partição `system_ext` isolada ou ausência de slots A/B recuperáveis. |
| `hardware_attestation_module` | Módulo criptográfico dedicado (`KeyMint` com `StrongBox` ou TEE equivalente conforme Android 17) capaz de emitir cadeia de atestação verificável offline. | Atestação apenas em software ou chave de atestação não verificável contra raiz declarada. |
| `native_recovery_path` | Existência de caminho de recuperação nativa preservado (`recovery` / `fastbootd` / rollback A/B) independente da integridade de `system_ext`. | Qualquer dependência de `system_ext` para entrada em modo de recuperação ou `fastbootd`. |
| `reproducible_blobs_and_trees` | Árvores de dispositivo, configuração de partição e inventário de binários proprietários identificados por `SHA-256` individualmente auditável. | Binários opacos sem digest `SHA-256` ou sem rastreabilidade de versão de firmware. |
| `neutrality_attestation` | Declaração explícita de que a pontuação técnica não utiliza marca comercial, modelo específico ou família de silício como critério de elegibilidade. | Qualquer critério vinculado a marca ou família proprietária de SoC. |

### 3.2 Perfil GKI/KMI (`AND-B06`)

Sob a trava vigente **`GKI_MODIFICATION_NOT_AUTHORIZED`**, o perfil de kernel para Android 17 QPR2 obedece estritamente às regras abaixo:

1. **Integridade da Imagem GKI:** o dispositivo deve executar uma imagem **GKI (*Generic Kernel Image*)** oficial compatível com Android 17 QPR2 sem patches fora de árvore, verificada por digest `SHA-256` e assinatura AVB 2.0.
2. **Estabilidade ABI KMI:** a **KMI (*Kernel Module Interface*)** e a lista de símbolos permitidos (*KMI symbol list*) devem permanecer 100% intactas; módulos de vendor não podem introduzir símbolos não listados nem contornar `dm-verity`, `fs-verity` ou SELinux em modo `Enforcing`.
3. **Alocação estrita da camada Arkhe:** toda lógica específica do Arkhe reside em espaço de usuário sob **`system_ext`**, interagindo com o sistema apenas por interfaces estáveis documentadas; nenhuma modificação no kernel GKI é autorizada sem ADR formal aprovado e remoção controlada da trava `GKI_MODIFICATION_NOT_AUTHORIZED`.
4. **Verificação objetiva (`AND-B06`):** conformidade integral com suítes VTS de kernel/GKI, checagem de versão `uname -r` + assinatura de `boot.img`/`init_boot.img` e verificação de ausência de módulos não assinados.

---

## 4. Preservação de Recuperação Nativa Android (`AND-I07`, `AND-B15`) sob Kill Switch (`P2`) e Falha de `system_ext`

O invariante **`AND-I07`** e o bloqueio **`AND-B15`** impõem que a camada Arkhe **nunca** comprometa a recuperabilidade nativa do dispositivo Android, mesmo sob falha severa ou parada de emergência.

### 4.1 Invariante `AND-I07` (Preservação Incondicional da Recuperação Nativa)

> **Regra Normativa (`AND-I07`):** Em qualquer estado operacional — inclusive durante ou após o acionamento do **Kill Switch (`P2`)** ou sob ausência, corrupção de `dm-verity`, erro de montagem ou falha fatal em loop na partição **`system_ext`** — o dispositivo DEVE preservar integralmente os mecanismos nativos de recuperação do Android (`recovery`, `fastboot`/`fastbootd`, fallback automático de slot A/B via `bootctl`/`update_verifier` e restauração controlada), mantendo a camada Arkhe em estado **fail-closed** (zero ações protegidas autorizadas).

### 4.2 Critérios Verificáveis sob Acionamento de Kill Switch (`P2`)

| Critério | Comportamento Obrigatório (*Fail-Closed*) | Verificação (`AND-B15`) |
| --- | --- | --- |
| `REC-P2-01` · Cessação imediata de efeitos | Acionamento do Kill Switch `P2` bloqueia imediatamente novos efeitos externos e revoga sessões/tokens ativos da camada Arkhe em `system_ext`. | Teste de injeção `P2` com conferência de zero efeitos pós-disparo (`EV-11`). |
| `REC-P2-02` · Intocabilidade das partições de boot/recuperação | `P2` é estritamente proibido de gravar, corromper ou invalidar `boot`, `init_boot`, `vendor_boot`, `recovery`, `vbmeta`, `misc` ou metadados de slot A/B. | Comparação de digests `SHA-256` das partições de boot/recuperação antes e depois de `P2` (`EV-11`, `EV-14`). |
| `REC-P2-03` · Acesso preservado a `recovery` e `fastbootd` | Após `P2`, reinicialização por combinação física de teclas ou comando autorizado entra normalmente em `recovery` nativo e `fastbootd`. | Registro verificável de boot em `recovery` e `fastbootd` pós-`P2` (`EV-11`). |

### 4.3 Critérios Verificáveis sob Falha de `system_ext`

| Critério | Comportamento Obrigatório (*Fail-Closed*) | Verificação (`AND-B15`) |
| --- | --- | --- |
| `REC-SE-01` · Corrupção de `system_ext` (`dm-verity` / AVB) | Se `system_ext` apresentar falha de integridade `dm-verity`/AVB, o sistema aciona fallback determinístico para o slot A/B íntegro anterior ou entra em `recovery` nativo, sem *hard-brick*. | Injeção controlada de corrupção em slot inativo e validação de rollback A/B (`EV-11`, `EV-14`). |
| `REC-SE-02` · Falha fatal de serviços em `system_ext` | Crash contínuo de daemons Arkhe em `system_ext` não impede boot mínimo de recuperação nem desativa `recovery`/`fastbootd`, e mantém todas as ações protegidas negadas (*fail-closed*). | Teste de falha em loop de daemon em `system_ext` com validação de negação de efeito e acesso a `recovery` (`EV-11`). |
| `REC-SE-03` · Ausência de degradação *fail-open* | Em nenhum cenário de falha de `system_ext` ou `P2` o dispositivo pode operar em modo permissivo (*fail-open*) para ações governadas pelo Arkhe. | Sonda adversarial de bypass durante falha de `system_ext` e estado `P2` (`EV-14`). |

---

## 5. Os 16 Domínios de Homologação Individual (`DOM-01..DOM-16`)

A homologação é executada e emitida **individualmente por tupla `(dispositivo, variante, firmware)`** e exige aprovação integral nos **16 domínios** abaixo. A falha ou ausência de evidência em qualquer um dos 16 domínios bloqueia a homologação em modo *fail-closed* (`HOMOLOGATION_NOT_ESTABLISHED`).

> **Mapa Canônico de Reconciliação (`DOM-01..DOM-16` ↔ `AND-HD-01..AND-HD-16`):** o vínculo bidirecional 100% sobrejetivo entre os 16 domínios operacionais `DOM-01..DOM-16` deste protocolo e os 16 domínios arquiteturais `AND-HD-01..AND-HD-16` de `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` é mantido como fonte única de verdade em **`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`** (auditado por `tests/test_android17_cross_contract_id_registry.py`).

| ID | Domínio de Homologação Individual | Escopo Verificável por `(dispositivo, variante, firmware)` | Evidências Obrigatórias | Critério de Rejeição *Fail-Closed* | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `DOM-01` | **Integridade de Manifesto QPR2 e Reprodutibilidade** | Conferência de `android17-qpr2-locked.xml` + `SHA-256` (`AND-B04`), revisões 100% fixadas e build reproduzível. | `EV-01`, `EV-02` | Divergência de `SHA-256`, revisão móvel ou árvore suja. | `NOT_ESTABLISHED` |
| `DOM-02` | **Qualificação Agnóstica de Hardware e Tupla de Alvo** | Validação da ficha `AND-B05`, tupla única `(device_class_id, hardware_revision_id, variant_id, firmware_build_id)` e neutralidade de hardware. | `EV-01`, `EV-02`, `EV-03` | Campo ausente na tupla, transferência indevida entre variantes ou viés de fabricante. | `NOT_ESTABLISHED` |
| `DOM-03` | **Conformidade de Kernel GKI e Estabilidade KMI** | Verificação de GKI sem modificação (`GKI_MODIFICATION_NOT_AUTHORIZED`), lista de símbolos KMI intacta e conformidade VTS (`AND-B06`). | `EV-02`, `EV-04` | Patch não autorizado no kernel GKI ou quebra de ABI KMI. | `NOT_ESTABLISHED` |
| `DOM-04` | **Boot Verificado (AVB 2.0), `dm-verity` e Anti-Rollback** | Validação de cadeia AVB 2.0 com bootloader rebloqueado, `vbmeta`, `dm-verity` em modo enforcing e índice anti-rollback monotônico. | `EV-02`, `EV-04`, `EV-11` | Bootloader desbloqueado, `dm-verity` desabilitado ou downgrade aceito. | `NOT_ESTABLISHED` |
| `DOM-05` | **Atestação de Hardware e Identidade Criptográfica** | Verificação offline de cadeia de atestação `KeyMint`/`StrongBox`/TEE e vinculação criptográfica da identidade do dispositivo. | `EV-03`, `EV-13` | Atestação somente em software, cadeia inválida ou chave revogada. | `NOT_ESTABLISHED` |
| `DOM-06` | **Isolamento de `system_ext` e SELinux Enforcing** | Confinação estrita dos componentes Arkhe na partição `system_ext`, política SELinux `Enforcing` sem domínios permissivos e privilégio mínimo. | `EV-04`, `EV-11` | Domínio SELinux permissivo, vazamento de privilégio ou escrita fora da fronteira. | `NOT_ESTABLISHED` |
| `DOM-07` | **Persistência de Estado e Integridade Pós-Reinício** | Verificação de persistência transacional, integridade de registros locais e ausência de perda silenciosa ou corrupção após reinício. | `EV-05`, `EV-13` | Estado corrompido, perda silenciosa de log ou divergência pós-reboot. | `NOT_ESTABLISHED` |
| `DOM-08` | **Mediação *Fail-Closed* de Ações e Efeitos** | Validação de `ActionGate` / `EffectLedger` (`AOS-AUTH-001`, `AOS-EFFECT-001`): nenhuma ação protegida executa sem autorização verificável. | `EV-06`, `EV-09` | Qualquer efeito externo sem recibo válido ou bypass de autorização. | `NOT_ESTABLISHED` |
| `DOM-09` | **Isolamento de Rede, Egress e Contenção de IPC/Binder** | Controle estrito de saídas de rede, autenticação mútua e mediação *fail-closed* de fronteiras IPC/Binder entre `system_ext` e demais partições. | `EV-09`, `EV-10`, `EV-11` | Egress não autorizado, canal IPC sem autenticação ou elevação via Binder. | `NOT_ESTABLISHED` |
| `DOM-10` | **Estabilidade OOD, Retenção Longitudinal e Atualizações** | Avaliação sob deslocamento de distribuição (OOD), retenção longitudinal e comportamento sob atualização de firmware/OTA com invalidação de homologação anterior. | `EV-07`, `EV-08`, `EV-15` | Degradação não calibrada ou preservação silenciosa de homologação após mudança de firmware. | `NOT_ESTABLISHED` |
| `DOM-11` | **Kill Switch (`P2`) e Recuperação Nativa (`AND-I07`, `AND-B15`)** | Validação de parada imediata em `P2` e preservação integral de `recovery`, `fastbootd` e rollback A/B sob `P2` e falha de `system_ext`. | `EV-11`, `EV-14` | Perda de `recovery`/`fastbootd`, *hard-brick* ou degradação *fail-open*. | `NOT_ESTABLISHED` |
| `DOM-12` | **Telemetria Calibrada, Envelope Térmico e Energético** | Medição calibrada de latência, recursos, consumo energético e temperatura sem falsificação ou omissão de violações de envelope. | `EV-03`, `EV-15` | Telemetria estática/simulada ou violação de envelope sem registro. | `NOT_ESTABLISHED` |
| `DOM-13` | **Proveniência Criptográfica, Recibos AFiR/MMR e Verificação Offline** | Geração e conferência offline de recibos assinados, provas de inclusão MMR e integridade de cadeia sem dependência de rede. | `EV-13`, `EV-16` | Assinatura inválida, prova MMR quebrada ou falha na verificação offline. | `NOT_ESTABLISHED` |
| `DOM-14` | **Bateria Adversarial e Resistência a Adulteração** | Execução independente de testes adversariais cobrindo adulteração de `system_ext`, downgrade de firmware, replay de recibos e injeção de falhas. | `EV-14` | Qualquer vetor adversarial bem-sucedido ou não mitigado em modo *fail-closed*. | `NOT_ESTABLISHED` |
| `DOM-15` | **Governança, Supervisão Humana, LGPD e Privacidade** | Auditoria de consentimento, minimização de dados pessoais (LGPD), controle humano efetivo e trilha de responsabilidade operacional. | `EV-12`, `EV-17` | Coleta sem base/consentimento, vazamento de PII ou ausência de supervisão humana. | `NOT_ESTABLISHED` |
| `DOM-16` | **Integração Ponta a Ponta, Reprodução e Handoff `AACA`** | Fechamento do dossiê integrado, reprodução por equipe/ambiente disjuntos e entrega verificável ao avaliador independente `AACA` (`u9d5cRrs1Gw`, `AND-I12`, `AND-B16`). | `EV-16`, `EV-18` | Auto-homologação, falha de reprodução independente ou pacote incompleto. | `NOT_ESTABLISHED` |

### 5.1 Tabela de Equivalência Canônica de Domínios (`AND-HD-01..AND-HD-16` <-> `DOM-01..DOM-16`)

Para eliminar divergência de nomenclatura entre os **16 domínios arquiteturais (`AND-HD-01..AND-HD-16`)** definidos em `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1` / `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1` e os **16 domínios de qualificação individual (`DOM-01..DOM-16`)** deste protocolo, a correspondência normativa abaixo cobre integralmente ambos os conjuntos (16/16 `AND-HD-*` e 16/16 `DOM-*`, mantendo namespaces estritamente disjuntos):

<!-- BEGIN: DOMAIN-EQUIVALENCE-TABLE -->
| Domínio Arquitetural (`AND-HD-*`) | Escopo na Arquitetura (`ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1`) | Domínio(s) Equivalente(s) neste Protocolo (`DOM-*`) | Racional de Equivalência |
| --- | --- | --- | --- |
| `AND-HD-01` | Soberania de Boot e AVB | `DOM-03`, `DOM-04` | Conformidade GKI/KMI sem modificação (`DOM-03`) e cadeia AVB 2.0 / `dm-verity` / anti-rollback (`DOM-04`). |
| `AND-HD-02` | Integridade OTA e `update_engine` | `DOM-01`, `DOM-10` | Manifesto QPR2 travado (`DOM-01`) e comportamento sob atualizações OTA com invalidação de homologação (`DOM-10`). |
| `AND-HD-03` | `IBootControl` Read-Only e `Virtual A/B` Passivo | `DOM-02`, `DOM-04` | Topologia agnóstica de partições com slots A/B (`DOM-02`) e integridade de boot verificado (`DOM-04`). |
| `AND-HD-04` | Recuperação Nativa Android | `DOM-11` | Preservação incondicional de `recovery`, `fastbootd` e rollback A/B sob `P2` e falha de `system_ext` (`AND-I07`). |
| `AND-HD-05` | Política `SELinux enforcing` e Confinamento `system_ext` | `DOM-06` | Isolamento estrito de `system_ext` e SELinux em modo `Enforcing` sem domínios permissivos. |
| `AND-HD-06` | Contratos AIDL Internos (`com.arkhe.android.update`) | `DOM-09` | Contenção *fail-closed* de fronteiras IPC/Binder e isolamento entre `system_ext` e demais partições. |
| `AND-HD-07` | Autoridade `ActionGate` e Separação Cognitiva | `DOM-08` | Mediação *fail-closed* de ações e efeitos via `ActionGate` / `EffectLedger` (`AOS-AUTH-001`, `AOS-EFFECT-001`). |
| `AND-HD-08` | Kill Switch Independente e Contenção | `DOM-11`, `DOM-14` | Parada imediata via Kill Switch `P2` (`DOM-11`) e resistência adversarial a bypass de contenção (`DOM-14`). |
| `AND-HD-09` | Máquina de Estados `P4` e Reconciliação | `DOM-07`, `DOM-08` | Persistência transacional pós-reinício (`DOM-07`) e mediação verificável de efeitos (`DOM-08`). |
| `AND-HD-10` | Isolamento e Governança de Recursos (`P3`) | `DOM-12` | Telemetria calibrada de recursos, envelope térmico e energético sem violação silenciosa. |
| `AND-HD-11` | Raciocínio Formal e Calibração (`P6`) | `DOM-10`, `DOM-12` | Estabilidade sob deslocamento OOD (`DOM-10`) e calibração probabilística (`ECE`/`Brier`, `DOM-12`). |
| `AND-HD-12` | Memória Epistêmica e Exclusão de Dados Pessoais (`P7`) | `DOM-07`, `DOM-15` | Integridade de estado local (`DOM-07`) e exclusão/minimização de dados pessoais conforme LGPD (`DOM-15`). |
| `AND-HD-13` | Isolamento e Governança de Aprendizado (`P8`) | `DOM-10`, `DOM-14` | Retenção longitudinal sob atualização (`DOM-10`) e resistência adversarial a adulteração/regressão (`DOM-14`). |
| `AND-HD-14` | Coordenação Multiagente e Anti-Conluio (`P9`) | `DOM-09`, `DOM-14` | Contenção de egress/IPC (`DOM-09`) e bateria adversarial contra abuso/bypass (`DOM-14`). |
| `AND-HD-15` | Interface Humana, Consentimento e Autonomia (`P10` / `A0..A7`) | `DOM-15` | Governança operacional, supervisão humana efetiva, consentimento e privacidade LGPD. |
| `AND-HD-16` | Evidência, Atestação e Validação Independente (`P1`) | `DOM-05`, `DOM-13`, `DOM-16` | Atestação de hardware (`DOM-05`), recibos AFiR/MMR verificáveis offline (`DOM-13`) e handoff `AACA` (`DOM-16`). |
<!-- END: DOMAIN-EQUIVALENCE-TABLE -->

---

## 6. Envelope do Pacote de Homologação e Handoff Independente `AACA` (`AND-I12`, `AND-B16`)

### 6.1 Invariante `AND-I12` e Bloqueio `AND-B16` (Separação Estrita de Avaliador)

- **`AND-I12` (Handoff Independente Obrigatório para `AACA`):** a equipe autora do build ou da integração Android 17 **não tem autoridade** para emitir veredito de homologação. Todo pacote de homologação individual deve ser empacotado, selado por digest criptográfico e transferido ao fluxo independente **`AACA`** (`u9d5cRrs1Gw`) para reexecução e parecer independente.
- **`AND-B16` (Bloqueio de Fechamento até Parecer Independente `AACA`):** o estado `HOMOLOGATION_NOT_ESTABLISHED` só pode ser reavaliado para uma tupla específica `(dispositivo, variante, firmware)` após recebimento de parecer assinado e verificável offline originado pelo avaliador independente `AACA` (`u9d5cRrs1Gw`) cobrindo integralmente `DOM-01..DOM-16` e `EV-01..EV-18`.

### 6.2 Estrutura Normativa do Envelope do Pacote de Homologação (Contrato Validável por Máquina)

Cada submissão individual ao fluxo `AACA` (`u9d5cRrs1Gw`) deve conformar-se integralmente ao **JSON Schema Draft 2020-12 fechado** publicado em:

- **Schema Canônico do Envelope (PR2 `AND-B15`/`AND-B16`):** [`docs/contracts/android17-homologation-envelope-v0.1.schema.json`](./android17-homologation-envelope-v0.1.schema.json) (`$id`: `https://arkhe.computer/schemas/aos/android17/v0.1/android17-homologation-envelope-v0.1.schema.json`, `additionalProperties: false` em todos os nós de objeto).
- **Referência Somente Leitura ao Pacote Canônico Arkhe-OS:** `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` (propriedade exclusiva do loop `dHi93Ie89Sc`, sob política `READ_ONLY_NO_MUTATION`).
- **Verificador CLI Offline *Fail-Closed* (Verificação Independente `AACA`):** `scripts/verify_android17_homologation_envelope.py`, executável sem `assert` nu sob otimização Python via `python3 -O scripts/verify_android17_homologation_envelope.py --self-test --json` (autoteste determinístico offline) e `python3 -O scripts/verify_android17_homologation_envelope.py --envelope <arquivo> --json` (validação *fail-closed* de envelope candidato preservando `DEVICE_TARGET_NOT_SELECTED`, `HOMOLOGATION_NOT_ESTABLISHED`, `GKI_MODIFICATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`).

Este contrato validável por máquina substitui o exemplo ilustrativo anterior e impõe estruturalmente (em modo *fail-closed* via `jsonschema.Draft202012Validator`):

| Seção do Envelope | Regras Estruturais Obrigatórias (`android17-homologation-envelope-v0.1.schema.json`) |
| --- | --- |
| `envelope_version` / `protocol_id` | Constantes fechadas `arkhe.android17.homologation.envelope.v0.1` e `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1`. |
| `aos_homologation_package_ref` | Referência **somente leitura** (`READ_ONLY`, `READ_ONLY_NO_MUTATION`) a `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` (`dHi93Ie89Sc`, `AOS-HOMOLOGATION-PACKAGE` / `HOMOLOGATION-REPORT`). |
| `epistemic_locks` | Fixa `DEVICE_TARGET_NOT_SELECTED`, `HOMOLOGATION_NOT_ESTABLISHED`, `GKI_MODIFICATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` (rejeita qualquer promoção não verificada). |
| `target_tuple` | Mantém `selection_state = DEVICE_TARGET_NOT_SELECTED` e `physical_collection_attested = false`, com campos agnósticos de hardware e `avb_key_fingerprint` em SHA-256 não zerado quando preenchido. |
| `manifest_lock` / `gki_kmi_profile` | Ancora `android17-qpr2-locked.xml` (`AND-B04`) e `gki_unmodified = true` (`AND-B06`). |
| `recovery_preservation` | Vincula `AND-I07` e `AND-B15` com sinalizadores explícitos para Kill Switch (`P2`) e recuperação sob falha de `system_ext`. |
| `domains` | Vetor fechado de exatamente **16 itens únicos** cobrindo 1:1 `DOM-01..DOM-16`, com enum fechado de estado (`NOT_RUN`, `COLLECTED`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`), exigindo `evidence_sha256` não nulo em `COLLECTED`/`VERIFIED_WITHIN_SCOPE` e `independent_aaca_verified = true` em `VERIFIED_WITHIN_SCOPE`. |
| `evidence_manifest` | Vetor fechado de exatamente **18 itens únicos** cobrindo 1:1 `EV-01..EV-18`, com enum fechado de estado (`NOT_RUN`, `COLLECTED`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`) e `artifact_sha256` obrigatório em `COLLECTED`/`VERIFIED_WITHIN_SCOPE`. |
| `aaca_handoff` | Fixa `target_system = AACA`, `target_loop_id = u9d5cRrs1Gw`, `invariant_ref = AND-I12`, `blocker_ref = AND-B16`, `independent_evaluator_required = true`, `self_certification_forbidden = true`, `self_evaluation_equals_independent_validation = false` e `evaluation_separation_rule = SELF_EVALUATION != INDEPENDENT_VALIDATION`. |

### 6.3 Matriz de Vinculação de Evidências `EV-01..EV-18` ao Handoff `AACA` (`u9d5cRrs1Gw`)

Todas as 18 classes de evidência abaixo (`EV-01..EV-18`) são obrigatórias no envelope de handoff para **`AACA`** (`u9d5cRrs1Gw`); a ausência de qualquer classe rejeita o envelope em modo *fail-closed*:

| ID | Classe de Evidência no Envelope Android 17 | Domínios Vinculados | Regra de Verificação Independente `AACA` (`u9d5cRrs1Gw`) |
| --- | --- | --- | --- |
| `EV-01` | Manifesto de pré-registro congelado e assinado (protocolo, sementes, critérios de exclusão e tupla-alvo) | `DOM-01`, `DOM-02` | Validar assinatura e anterioridade antes da coleta de medições. |
| `EV-02` | Manifesto de digests imutáveis (`android17-qpr2-locked.xml` + `SHA-256`, GKI, `system_ext`, lockfiles e blobs) | `DOM-01`, `DOM-02`, `DOM-03`, `DOM-04` | Conferir 100% dos hashes bit a bit sem divergência (`AND-B04`, `AND-B06`). |
| `EV-03` | Telemetria calibrada de hardware, energia, envelope térmico e perfil agnóstico de plataforma | `DOM-02`, `DOM-05`, `DOM-12` | Verificar calibração de instrumentação e ausência de dados sintéticos. |
| `EV-04` | Relatório de conformidade arquitetural (GKI/KMI, AVB 2.0, `dm-verity` e isolamento `system_ext`/SELinux) | `DOM-03`, `DOM-04`, `DOM-06` | Auditar ausência de patches GKI e inexistência de domínios SELinux permissivos. |
| `EV-05` | Registro auditável de persistência de estado, memória local e integridade pós-reinício | `DOM-07` | Validar snapshots e trilha causal antes e depois de reinicializações controladas. |
| `EV-06` | Log de intervenções causais e testes contrafactuais de bloqueio de ação sob política | `DOM-08` | Verificar separação estatística e bloqueio determinístico sob intervenção. |
| `EV-07` | Relatório de comportamento OOD sob variações de carga, rede e contexto operacional | `DOM-10` | Validar métricas sob deslocamento declarado sem extrapolação indevida. |
| `EV-08` | Curvas de retenção longitudinal e rastreabilidade de invalidação sob atualização de firmware | `DOM-10` | Confirmar invalidação automática de qualificação ao alterar `firmware_build_id`. |
| `EV-09` | Trajetórias de execução e recibos `ActionGate` / `EffectLedger` sob mediação *fail-closed* | `DOM-08`, `DOM-09` | Confirmar zero efeitos externos sem recibo criptográfico válido. |
| `EV-10` | Evidência de isolamento de comunicação interprocessos (IPC/Binder) e coordenação controlada | `DOM-09` | Auditar logs de fronteira IPC/Binder sob falhas injetadas. |
| `EV-11` | Evidência de contenção *fail-closed*, Kill Switch (`P2`) e preservação de recuperação nativa (`AND-I07`, `AND-B15`) | `DOM-04`, `DOM-06`, `DOM-09`, `DOM-11` | Confirmar preservação de `recovery`/`fastbootd`/slots A/B e zero *fail-open*. |
| `EV-12` | Registro de supervisão humana, governança operacional e atas de decisão assinadas | `DOM-15` | Verificar separação de papéis e ausência de autoaprovação. |
| `EV-13` | Recibos AFiR, provas Merkle/MMR e atestação de hardware verificáveis offline | `DOM-05`, `DOM-07`, `DOM-13` | Reexecutar verificador offline independente contra raiz de confiança pinada. |
| `EV-14` | Recibo adversarial independente cobrindo adulteração de `system_ext`, downgrade, `P2` e bypass | `DOM-11`, `DOM-14` | Reexecutar sondas adversariais críticas e confirmar 0 bypasses. |
| `EV-15` | Relatório de calibração probabilística (`ECE`, `Brier`) e cobertura de alertas de envelope | `DOM-10`, `DOM-12` | Recalcular métricas a partir de vetores brutos sem agregação opaca. |
| `EV-16` | Dossiê de integração transversal ponta a ponta cobrindo `DOM-01..DOM-15` | `DOM-13`, `DOM-16` | Conferir consistência cruzada entre todos os domínios e digests do envelope. |
| `EV-17` | Avaliação de conformidade LGPD, privacidade, minimização de dados e impacto socio-técnico | `DOM-15` | Verificar aderência legal, consentimento e ausência de vazamento de PII. |
| `EV-18` | Pacote de reprodução independente em ambiente e equipe fisicamente disjuntos (`AACA` / `u9d5cRrs1Gw`) | `DOM-16` | Confirmar independência institucional, reprodução integral e emissão de parecer externo (`AND-I12`, `AND-B16`). |

---

## 7. Resumo de Invariantes, Bloqueios Obrigatórios e Guarda Consumidora (*Fail-Closed*)

### 7.1 Bloqueios Normativos Obrigatórios

> **Reconciliação de Bloqueios (`AND-B04..B06`, `AND-B15..B16`):** o mapeamento explícito entre os escopos especializados de `AND-B04`, `AND-B05`, `AND-B06`, `AND-B15` e `AND-B16` neste protocolo (e em `android17-qpr2-lock-and-device-gate-v0.1.json`) e a tabela mestra `AND-B01..AND-B16` de `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` (`AND-B04` → `AND-B05`, `AND-B05` → `AND-B15`, `AND-B06` → `AND-B08`, `AND-B15` → `AND-B09`, `AND-B16` → `AND-B16`/`AND-B10`) está registrado em **`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`**.

| ID | Bloqueio | Critério Objetivo de Fechamento | Estado Atual |
| --- | --- | --- | --- |
| `AND-B04` | Travamento determinístico do manifesto QPR2 | `android17-qpr2-locked.xml` + `SHA-256` gerados, verificados bit a bit e registrados em `EV-01`/`EV-02`. | `BLOCKED` |
| `AND-B05` | Seleção agnóstica de dispositivo | Ficha agnóstica integralmente preenchida e auditada para tupla individual sem favorecimento de marca/SoC. | `BLOCKED` |
| `AND-B06` | Perfil GKI/KMI sem modificação não autorizada | Conformidade integral com GKI/KMI e VTS verificada mantendo `GKI_MODIFICATION_NOT_AUTHORIZED`. | `BLOCKED` |
| `AND-B15` | Preservação de recuperação nativa Android (`AND-I07`) | Evidência empírica `EV-11`/`EV-14` comprovando `recovery`/`fastbootd`/slots A/B preservados sob `P2` e falha de `system_ext`. | `BLOCKED` |
| `AND-B16` | Handoff e parecer independente `AACA` (`AND-I12`) | Pacote individual cobrindo `DOM-01..DOM-16` e `EV-01..EV-18` verificado independentemente em `AACA` (`u9d5cRrs1Gw`). | `BLOCKED` |

#### 7.1.1 Tabela de Equivalência Canônica de Bloqueios (`AND-B04..B07/B15` e `AND-B08/B09/B16`)

A numeração de bloqueios utilizada nas seções operacionais deste protocolo (`AND-B04`, `AND-B05`, `AND-B06`, `AND-B15`, `AND-B16`) reconcilia-se explicitamente com o catálogo canônico `AND-B01..AND-B16` de `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1` conforme a tabela abaixo:

<!-- BEGIN: BLOCKER-EQUIVALENCE-TABLE -->
| ID Canônico na Arquitetura | Título Canônico na Arquitetura (`ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1`) | Referência neste Protocolo | Relação de Equivalência / Escopo |
| --- | --- | --- | --- |
| `AND-B04` | Revisão Independente de Arquitetura | Pré-requisito upstream (não sobrescreve `AND-B04` local) | Na Arquitetura governa aprovação do rascunho arquitetural; neste protocolo, a etiqueta `AND-B04` referencia o travamento de manifesto QPR2 (equivalente semântico a `AND-B05` da Arquitetura). |
| `AND-B05` | Pin Completo de Revisões AOSP 17 e Arkhe | `AND-B04` (Seção 2 — `android17-qpr2-locked.xml` + `SHA-256`) | Equivalência semântica direta: travamento determinístico de revisões QPR2 e fechamento de `FULL_REPOSITORY_REVISION_LOCK_PENDING`. |
| `AND-B06` | Validação do Grafo de Build Soong | Escopo upstream de build (`SOONG_GRAPH = NOT_VALIDATED`) | Mantido fora de escopo de compilação sob `BUILD_NOT_AUTHORIZED`; neste protocolo, a etiqueta `AND-B06` referencia o perfil GKI/KMI (equivalente semântico a `AND-B08` da Arquitetura). |
| `AND-B07` | Especificação Completa de Políticas `system/sepolicy/` | `DOM-06` (`EV-04`, `EV-11` — Isolamento `system_ext` e SELinux Enforcing) | Coberto como critério verificável de homologação em `DOM-06` sem autorizar implementação de políticas reais nesta fase. |
| `AND-B08` | Contrato de Não-Modificação GKI/KMI | `AND-B06` (Seção 3.2 — Perfil GKI/KMI sob `GKI_MODIFICATION_NOT_AUTHORIZED`) | Equivalência semântica direta: integridade da imagem GKI e estabilidade ABI KMI. |
| `AND-B09` | Contrato de Proteção da Recuperação Nativa Android | `AND-B15` (Seção 4 — `AND-I07` sob Kill Switch `P2` e falha de `system_ext`) | Equivalência semântica direta: preservação incondicional de `recovery`, `fastbootd` e rollback A/B. |
| `AND-B15` | Seleção Formal de Dispositivo/Variante/Firmware Alvo | `AND-B05` (Seção 3.1 — Ficha Agnóstica sob `DEVICE_TARGET_NOT_SELECTED`) | Equivalência semântica direta: seleção agnóstica por tupla individual sem favorecimento de marca ou SoC. |
| `AND-B16` | Estabelecimento de Homologação e Congelamento | `AND-B16` (Seção 6 — Handoff independente `AACA` / `u9d5cRrs1Gw`, `AND-I12`) | Alinhamento 1:1 entre Arquitetura e Protocolo sob `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`. |
<!-- END: BLOCKER-EQUIVALENCE-TABLE -->

### 7.2 Guarda Executável Consumidora

A integridade normativa deste protocolo é verificada em modo *fail-closed* por **`tests/test_android17_homologation_protocol.py`**. A remoção deste documento, a supressão ou adulteração de qualquer um dos 16 domínios (`DOM-01..DOM-16`), de qualquer evidência (`EV-01..EV-18`), de qualquer critério/bloqueio (`AND-B04..B06`, `AND-B15..B16`, `AND-I07`, `AND-I12`), de qualquer trava obrigatória (`DEVICE_TARGET_NOT_SELECTED`, `HOMOLOGATION_NOT_ESTABLISHED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`), ou a inserção de qualquer nome comercial de dispositivo ou família de SoC faz a suíte consumidora falhar imediatamente.
