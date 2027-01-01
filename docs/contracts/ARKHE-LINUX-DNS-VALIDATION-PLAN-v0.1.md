# Plano de Validação do Serviço DNS do Arkhe Linux em VM Descartável — `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador:** `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Tipo:** Plano de validação em VM descartável (*Disposable VM validation plan*)
> - **Target:** `Ubuntu 26.04 LTS — Resolute Raccoon`
> - **Architecture:** `x86_64 / amd64`
> - **System under test:** `Unbound + systemd-resolved + nftables`
> - **Execution environment:** `Isolated disposable VM`
> - **Provisioning method:** `cloud-init`
> - **Perfil de referência:** `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`
> - **JSON Schema Draft 2020-12 consolidado:** `docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json`
> - **Travas explícitas de cabeçalho:**
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `VM_CREATION=NOT_PERFORMED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `VALIDATION_PLAN=SPECIFIED_DRAFT ≠ VM_CREATION ≠ EXECUTION ≠ HOMOLOGATION ≠ FREEZE`

---

## 0. Propósito, Fronteiras e Vocabulário Estrito de Status

### 0.1 Propósito e Fronteiras

Este documento estabelece o plano normativo, determinístico e *fail-closed* **`ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`** para validar futuramente a pilha de resolução DNS do Arkhe Linux (**`Unbound + systemd-resolved + nftables`**) sobre **`Ubuntu 26.04 LTS — Resolute Raccoon`** (`x86_64 / amd64`) em uma **VM descartável isolada** provisionada via **`cloud-init`**.

Fronteiras obrigatórias nesta fase:

1. **Sem criação ou execução de VM:** nenhuma máquina virtual foi criada, iniciada ou modificada por este documento (`VM_CREATION=NOT_PERFORMED`).
2. **Sem modificação de host ou produção:** nenhuma alteração de DNS, `systemd-resolved`, `unbound` ou `nftables` é autorizada em host persistente ou ambiente de produção (`HOST_MODIFICATION=PROHIBITED`, `PRODUCTION_TARGET=PROHIBITED`).
3. **Sem homologação implícita:** a existência deste plano não implica execução de testes, aprovação de segurança nem homologação (`TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).
4. **Dependência do perfil de implementação:** toda configuração candidata aplicada durante a futura execução controlada deriva exclusivamente de `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`.

### 0.2 Vocabulário Estrito de Status

Apenas **5 estados** são permitidos em matrizes, relatórios e em `manifest.json v0.1`. Qualquer estado fora deste conjunto fechado é inválido e dispara rejeição *fail-closed*:

<!-- BEGIN: DNS-V-STATUS-VOCABULARY -->
| Status | Definição Normativa | Efeito em `VALIDATION_PASS` |
| --- | --- | --- |
| `PASS` | Teste executado integralmente na VM descartável isolada, com timestamps válidos (`started_at` e `finished_at`), artefatos de evidência verificados por SHA-256 e todos os critérios binários satisfeitos. | Requerido para 100% dos itens obrigatórios (`P = T`). |
| `FAIL` | Teste executado cujo resultado violou critério binário, invariante normativo ou comportamento *fail-closed*; exige motivo explícito (`reason`) não vazio. | Bloqueia imediatamente `VALIDATION_PASS`. |
| `BLOCKED` | Teste não executado por ausência de pré-requisito obrigatório ou fixture dedicada isolada (por exemplo, túnel VPN ou zona privada isolada). | Bloqueia imediatamente `VALIDATION_PASS`. |
| `NOT_RUN` | Teste ainda não executado; proibido conter `exit_code` fabricado ou evidência sintética. | Bloqueia imediatamente `VALIDATION_PASS`. |
| `INDETERMINATE` | Execução inconclusiva, captura de rede (`tcpdump`) ausente ou incompleta, ou evidência insuficiente para comprovar conformidade sem ambiguidade. | Tratado como falha *fail-closed*; bloqueia `VALIDATION_PASS`. |
<!-- END: DNS-V-STATUS-VOCABULARY -->

---

## 1. Invariantes Normativos (`DNS-V-I01..DNS-V-I14`) com Enforcement

Todos os **14 invariantes** abaixo são obrigatórios e verificados em modo *fail-closed*:

<!-- BEGIN: DNS-V-INVARIANTS -->
| ID | Título Curto | Regra Normativa | Mecanismo de Enforcement |
| --- | --- | --- | --- |
| `DNS-V-I01` | Isolamento em VM Descartável | Toda execução ocorre exclusivamente na VM descartável isolada `arkhe-dns-validation-01`, sem montagem de diretórios do host, sem credenciais do host e sem uso de DNS compartilhado do host como evidência. | Verificação de isolamento (`HOST_DIRECTORY_MOUNTS=NONE`, `HOST_CREDENTIALS=NONE`, `SHARED_HOST_DNS=NOT_ALLOWED_AS_TEST_EVIDENCE`) e rejeição no manifesto se `execution_target != DISPOSABLE_VM_ONLY`. |
| `DNS-V-I02` | Proibição de Host Persistente e Produção | É estritamente proibido executar testes ou aplicar configurações DNS/firewall em host persistente ou ambiente de produção. | Portão pré-implementação (`HOST_MODIFICATION=PROHIBITED`, `PRODUCTION_TARGET=PROHIBITED`) e rejeição imediata no validador de `manifest.json v0.1`. |
| `DNS-V-I03` | Pinning de Imagem e Proveniência de Pacotes | A imagem da VM exige `IMAGE_SHA256` e `IMAGE_SIGNATURE_STATUS` verificados (proibidas referências mutáveis `latest`, `current` e daily não pinadas), e os 8 pacotes do snapshot devem ter proveniência oficial verificada. | Flags obrigatórias `IMAGE_IDENTITY_VERIFIED` e `PACKAGE_PROVENANCE_VERIFIED` exigidas para `VALIDATION_PASS`; bloqueios `DNS-V-B01` e `DNS-V-B02`. |
| `DNS-V-I04` | Provisionamento `cloud-init` Limpo | O estágio `cloud-init` cria apenas o usuário `arkhe-validator` e metadados iniciais, sem aplicar configuração DNS nem regras de firewall no boot inicial. | Critérios binários da Seção 4 e validação de ausência de `/etc/unbound/unbound.conf.d/arkhe.conf`, `/etc/systemd/resolved.conf.d/arkhe-dns.conf` e `/etc/nftables.d/arkhe-dns.nft` pós-boot. |
| `DNS-V-I05` | Portão Pré-Implementação Obrigatório | Nenhuma etapa de implantação de configuração pode iniciar sem `EXECUTION_APPROVAL=REQUIRED` formalmente satisfeito e vinculação explícita a `DNS_PROFILE=ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`. | Verificação do bloco de portão pré-implementação (Seção 5) e bloqueio `DNS-V-B03`. |
| `DNS-V-I06` | Preflight Somente Leitura (`DNS-IM-AT-000`) | O preflight `DNS-IM-AT-000` executa apenas comandos somente leitura, proíbe `nft flush ruleset` e detecta gerenciadores de firewall concorrentes antes de qualquer escrita. | Execução auditada de `DNS-IM-AT-000` (Seção 6); bloqueios `DNS-V-B04` e `DNS-V-B05`. |
| `DNS-V-I07` | Validação do Trust Anchor DNSSEC | `/var/lib/unbound/root.key` e permissões do usuário/grupo `unbound` são auditados explicitamente sem presumir a existência ou habilitação de `unbound-anchor.timer`. | Coleta das 6 evidências obrigatórias da Seção 7; bloqueio `DNS-V-B06`. |
| `DNS-V-I08` | Validação Estática e DNSSEC Fail-Closed | Antes da ativação de serviços são obrigatórios `unbound-checkconf` e `systemd-analyze verify`; em execução, domínios válidos passam em `drill`/`delv`/`dig` e `sigfail` retorna `SERVFAIL` sem fallback. | Estágio 8, sequências `9.3` e `9.4`, testes `DNS-IM-AT-007`, `DNS-IM-AT-013`, `DNS-IM-AT-014` e bloqueio `DNS-V-B07`. |
| `DNS-V-I09` | Anti-Loop e Neutralização de Fallback | O fluxo `systemd-resolved` -> Unbound não pode formar forwarding loop local (`127.0.0.53`), mantém `FallbackDNS=` vazio e neutraliza DNS fornecido por DHCP. | Sequências `9.2`, `9.6` e `9.9`; testes negativos `DNS-IM-NT-004`, `DNS-IM-NT-005` e `DNS-IM-NT-012`; bloqueio `DNS-V-B08`. |
| `DNS-V-I10` | Contenção de Egress Porta 53, DoT e Escopo DoH | Egress direto UDP/TCP porta `53` fora do UID `unbound` e DoT TCP porta `853` devem ser bloqueados por `nftables`; cobertura de DoH genérico em apps permanece declarada como `DOH_COVERAGE=NOT_ESTABLISHED`. | Sequências `9.7` e `9.8`; testes negativos `DNS-IM-NT-001` e `DNS-IM-NT-011`; bloqueio `DNS-V-B09`. |
| `DNS-V-I11` | Captura de Rede em Falha do Stub (`DNS-IM-NT-012`) | No teste `DNS-IM-NT-012`, `tcpdump` inicia **antes** de parar `unbound.service`; `SERVFAIL` isolado não prova ausência de fallback e captura ausente ou incompleta implica `INDETERMINATE`. | Regra normativa da Seção 9.9 e bloqueio `DNS-V-B10`. |
| `DNS-V-I12` | Isolamento de Testes de VPN e Zona Privada | Testes de VPN e zona privada permanecem `BLOCKED` na ausência de fixture dedicada isolada, impedindo aprovação falsa sem execução efetiva. | Sequência `9.10`, trava `VPN_TESTS=BLOCKED` e bloqueio `DNS-V-B11`. |
| `DNS-V-I13` | Privacidade e Integridade de Evidências | Evidências são gravadas em `/var/lib/arkhe-dns-validation/` com os 9 campos obrigatórios de integridade e proibição absoluta de FQDNs crus ou PII nos artefatos exportados. | Regras da Seção 12, validação de redação/hashing, flag `EVIDENCE_INTEGRITY_VERIFIED` e bloqueio `DNS-V-B12`. |
| `DNS-V-I14` | Schema de Manifesto e Regra `VALIDATION_PASS` | `manifest.json v0.1` deve respeitar o schema *fail-closed* da Seção 13 e `VALIDATION_PASS` só é verdadeiro quando `P = T`, `F = B = I = N = empty` e todas as flags de verificação são verdadeiras. | Validador executável da Seção 13, algoritmo exato da Seção 14 e bloqueios `DNS-V-B13` e `DNS-V-B14`. |
<!-- END: DNS-V-INVARIANTS -->

---

## 2. Modelo de Ameaças (`DNS-V-TM-01..DNS-V-TM-14`)

O plano cobre explicitamente as **14 ameaças** abaixo, com impacto operacional e controle de mitigação verificável:

<!-- BEGIN: DNS-V-THREAT-MODEL -->
| ID | Ameaça | Descrição e Impacto | Controle / Enforcement no Plano |
| --- | --- | --- | --- |
| `DNS-V-TM-01` | `VM image substitution` | Substituição da imagem Ubuntu 26.04 LTS por imagem adulterada ou tag mutável (`latest`/`current`/daily), comprometendo toda a cadeia de validação. | Pinning obrigatório por `IMAGE_SHA256` e `IMAGE_SIGNATURE_STATUS` (Seção 3, `DNS-V-I03`, `DNS-V-B01`). |
| `DNS-V-TM-02` | `Package substitution` | Instalação de pacote `unbound`, `systemd-resolved` ou `nftables` adulterado ou de origem não oficial, quebrando integridade e ABI. | Package snapshot obrigatório dos 8 pacotes oficiais e flag `PACKAGE_PROVENANCE_VERIFIED` (Seção 5, `DNS-V-I03`, `DNS-V-B02`). |
| `DNS-V-TM-03` | `Missing trust anchor` | Ausência de `/var/lib/unbound/root.key` ou presunção incorreta de `unbound-anchor.timer`, desabilitando ou quebrando DNSSEC. | Inventário sem presunção de timer e 6 evidências obrigatórias da âncora (Seção 7, `DNS-V-I07`, `DNS-V-B06`). |
| `DNS-V-TM-04` | `Trust-anchor permission error` | Permissões excessivas ou proprietário incorreto em `/var/lib/unbound/root.key`, impedindo atualização segura ou permitindo adulteração local. | Auditoria obrigatória de `unbound:unbound` e permissões octais restritivas (Seção 7, `DNS-IM-NT-008`, `DNS-V-I07`). |
| `DNS-V-TM-05` | `Resolver fallback` | Queda do Unbound fazendo `systemd-resolved` ou clientes DHCP consultarem resolvers externos silenciosamente. | `FallbackDNS=` vazio, neutralização de DNS DHCP e captura `tcpdump` pré-parada em `DNS-IM-NT-012` (Seção 9.9, `DNS-V-I09`, `DNS-V-I11`). |
| `DNS-V-TM-06` | `DNSSEC downgrade` | Aceitação de respostas não assinadas ou assinatura quebrada (`sigfail`) sem rejeição `SERVFAIL`. | Testes positivos (`drill`, `delv`, `dig`) e negativos (`sigfail` -> `SERVFAIL`) sem fallback (Seções 9.3 e 9.4, `DNS-V-I08`). |
| `DNS-V-TM-07` | `Local resolver loop` | Encaminhamento circular entre `systemd-resolved` (`127.0.0.53`) e Unbound (`127.0.0.1:5335`), causando exaustão de CPU/sockets e negação de serviço. | Detecção de forwarding loop local (Seção 9.6, `DNS-IM-NT-004`, `DNS-V-I09`). |
| `DNS-V-TM-08` | `Firewall conflict` | Coexistência não reconciliada entre `nftables`, `ufw`, `iptables`/`ip6tables` ou uso destrutivo de `nft flush ruleset`. | Preflight somente leitura `DNS-IM-AT-000` e proibição absoluta de `nft flush ruleset` (Seção 6, `DNS-V-I06`, `DNS-V-B04`, `DNS-V-B05`). |
| `DNS-V-TM-09` | `Direct DNS egress` | Processo local sem ser `unbound` enviando pacotes UDP/TCP porta `53` diretamente para a rede externa. | Teste de bloqueio de egress porta `53` fora do UID `unbound` (Seção 9.7, `DNS-IM-NT-001`, `DNS-V-I10`). |
| `DNS-V-TM-10` | `DoT bypass` | Aplicativo ou cliente contornando o resolver local via DNS over TLS na porta TCP `853`. | Teste de bloqueio de DoT TCP porta `853` (Seção 9.8, `DNS-IM-NT-011`, `DNS-V-I10`). |
| `DNS-V-TM-11` | `DoH bypass` | Aplicativo realizando resolução DNS over HTTPS na porta TCP `443` fora do controle do resolver local. | Declaração explícita `DOH_COVERAGE=NOT_ESTABLISHED` e limitação documentada sem falsa aprovação (`DNS-V-I10`, Seção 17). |
| `DNS-V-TM-12` | `VPN failure` | Vazamento de consultas ou quebra de resolução de zona privada quando túneis VPN estão ativos. | Isolamento normativo da Seção 9.10 mantendo testes de VPN/zona privada como `BLOCKED` sem fixture dedicada (`DNS-V-I12`, `DNS-V-B11`). |
| `DNS-V-TM-13` | `Evidence leakage` | Exposição de FQDNs crus, nomes internos ou PII em logs, capturas ou `manifest.json` exportados. | Regras estritas de privacidade, redação/hashing obrigatório e rejeição *fail-closed* de FQDNs crus (Seções 12 e 13, `DNS-V-I13`, `DNS-V-B12`). |
| `DNS-V-TM-14` | `Test tampering` | Adulteração de resultados, fabricação de `exit_code` em `NOT_RUN`, duplicação de IDs ou promoção prematura de `VALIDATION_PASS`. | Schema *fail-closed* de `manifest.json v0.1`, 9 campos de integridade e algoritmo `VALIDATION_PASS` (Seções 12, 13 e 14, `DNS-V-I14`). |
<!-- END: DNS-V-THREAT-MODEL -->

---

## 3. Especificação de Ambiente, Pinning de Imagem e Arquitetura

### 3.1 Especificação da VM Alvo

| Parâmetro | Valor Normativo |
| --- | --- |
| Nome da VM | `arkhe-dns-validation-01` |
| Sistema Operacional | `Ubuntu 26.04 LTS` (`Resolute Raccoon`) |
| Codinome | `resolute` |
| Arquitetura | `amd64` (`x86_64`) |
| CPU | `2 vCPU` |
| Memória RAM | `4096 MiB RAM` |
| Disco efêmero | `20 GiB` |

### 3.2 Restrições Obrigatórias de Isolamento

<!-- BEGIN: DNS-V-ISOLATION-CONSTRAINTS -->
```text
NETWORK=isolated test network
HOST_DIRECTORY_MOUNTS=NONE
HOST_CREDENTIALS=NONE
SHARED_HOST_DNS=NOT_ALLOWED_AS_TEST_EVIDENCE
```
<!-- END: DNS-V-ISOLATION-CONSTRAINTS -->

### 3.3 Image Pinning Obrigatório

Antes de qualquer criação futura de VM, a imagem base deve satisfazer simultaneamente:

- `IMAGE_SHA256`: digest criptográfico SHA-256 exato capturado da publicação oficial e verificado localmente antes do boot (`IMAGE_DIGEST=NOT_CAPTURED` nesta fase; nenhum digest fabricado é permitido neste documento).
- `IMAGE_SIGNATURE_STATUS`: assinatura criptográfica oficial verificada contra chave pública confiável do fornecedor.
- **Proibição de referências mutáveis:** é estritamente proibido referenciar tags ou caminhos mutáveis como `latest`, `current` ou imagens `daily` não pinadas por digest imutável.

### 3.4 Distinção Explícita entre `amd64` e `amd64v3`

- **`amd64`:** representa o baseline arquitetural `x86_64` padrão (`x86-64-v1`), compatível com todos os perfis de CPU virtualizada sem exigir extensões vetoriais avançadas.
- **`amd64v3`:** representa a variante de microarquitetura `x86-64-v3` (instruções AVX, AVX2, BMI1, BMI2, FMA e MOVBE) adotada em variantes de pacotes otimizadas do Ubuntu.
- **Regra de evidência:** durante a coleta da Seção 9.1, a VM deve registrar explicitamente `uname -m`, `dpkg --print-architecture`, flags de CPU expostas pelo hypervisor e eventual presença de variantes de pacote `amd64v3`, garantindo reprodutibilidade determinística entre execuções.

---

## 4. Procedimento de Provisionamento (`cloud-init`)

### 4.1 Responsabilidade do Hypervisor

Compete ao hypervisor, exclusivamente após autorização formal de execução:

1. Instanciar a VM descartável `arkhe-dns-validation-01` a partir de imagem pinada por `IMAGE_SHA256` com `IMAGE_SIGNATURE_STATUS` verificado.
2. Conectar a VM somente à rede isolada de teste (`NETWORK=isolated test network`), sem compartilhamento de diretórios do host (`HOST_DIRECTORY_MOUNTS=NONE`) e sem injeção de credenciais do host (`HOST_CREDENTIALS=NONE`).
3. Criar um snapshot limpo imediatamente após a conclusão do `cloud-init`, antes de qualquer preflight ou alteração de pacotes.

### 4.2 Candidato `cloud-init` (`CLOUD_INIT=PROPOSED`)

O modelo abaixo é estritamente proposto e **não executado**. Ele cria o usuário `arkhe-validator` e grava metadados iniciais **sem aplicar configuração DNS nem regras de firewall** durante o boot inicial:

<!-- BEGIN: DNS-V-CLOUD-INIT -->
```yaml
#cloud-config
# Candidato normativo — CLOUD_INIT=PROPOSED — NÃO EXECUTADO
# Proibido aplicar configuração DNS ou regras de firewall neste estágio.
hostname: arkhe-dns-validation-01
manage_etc_hosts: true
users:
  - name: arkhe-validator
    gecos: Arkhe DNS Validation Operator
    shell: /bin/bash
    groups: [adm, sudo]
    lock_passwd: true
package_update: false
package_upgrade: false
write_files:
  - path: /etc/arkhe-validation-meta.env
    owner: root:root
    permissions: "0644"
    content: |
      VALIDATION_PLAN=ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1
      VM_NAME=arkhe-dns-validation-01
      EXECUTION_TARGET=DISPOSABLE_VM_ONLY
      INITIAL_BOOT_DNS_CONFIG=NOT_APPLIED
      INITIAL_BOOT_FIREWALL_CONFIG=NOT_APPLIED
```
<!-- END: DNS-V-CLOUD-INIT -->

### 4.3 Critérios Binários de Aceitação do Provisionamento

1. A VM `arkhe-dns-validation-01` conclui `cloud-init status --wait` com código `0` e status `done`.
2. O usuário `arkhe-validator` existe com shell `/bin/bash` e sem credenciais do host montadas ou copiadas.
3. O arquivo `/etc/arkhe-validation-meta.env` existe com permissões `0644`.
4. Nenhum arquivo candidato de DNS ou firewall (`/etc/unbound/unbound.conf.d/arkhe.conf`, `/etc/systemd/resolved.conf.d/arkhe-dns.conf`, `/etc/nftables.d/arkhe-dns.nft`) existe após o boot inicial.
5. Um snapshot limpo pré-validação está registrado no hypervisor.

---

## 5. Portão de Execução Pré-Implementação e Package Snapshot

### 5.1 Portão de Execução Pré-Implementação

Nenhuma ação de instalação, configuração ou teste pode ocorrer fora das 5 travas obrigatórias abaixo:

<!-- BEGIN: DNS-V-PRE-EXECUTION-GATE -->
```text
EXECUTION_TARGET=DISPOSABLE_VM_ONLY
HOST_MODIFICATION=PROHIBITED
PRODUCTION_TARGET=PROHIBITED
DNS_PROFILE=ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1
EXECUTION_APPROVAL=REQUIRED
```
<!-- END: DNS-V-PRE-EXECUTION-GATE -->

### 5.2 Package Snapshot Obrigatório (8 Pacotes)

Antes da implantação de configuração, as versões candidatas e instaladas dos **8 pacotes** abaixo devem ser capturadas em snapshot verificável (`PACKAGE_SNAPSHOT=NOT_PINNED` nesta fase):

<!-- BEGIN: DNS-V-PACKAGE-SNAPSHOT -->
| # | Pacote | Função na Validação |
| --- | --- | --- |
| 01 | `unbound` | Resolver recursivo local e validador DNSSEC único. |
| 02 | `unbound-anchor` | Bootstrap e manutenção da âncora de confiança DNSSEC (`/var/lib/unbound/root.key`). |
| 03 | `libunbound8` | Biblioteca compartilhada pareada com o pacote `unbound` da distribuição. |
| 04 | `systemd` | Gerenciador de serviços, unidades e validação estática (`systemd-analyze verify`). |
| 05 | `systemd-resolved` | Stub resolver local (`127.0.0.53:53`) e integração com `/etc/resolv.conf`. |
| 06 | `nftables` | Firewall de contenção de saída DNS (`table inet arkhe_dns`). |
| 07 | `bind9-dnsutils` | Fornece `dig` e `delv` para validação DNSSEC e transporte UDP/TCP. |
| 08 | `ldnsutils` | Fornece `drill` para verificação DNSSEC independente. |
<!-- END: DNS-V-PACKAGE-SNAPSHOT -->

---

## 6. Preflight Obrigatório `DNS-IM-AT-000` (Somente Leitura)

O teste **`DNS-IM-AT-000`** é pré-requisito bloqueante antes de qualquer instalação ou alteração de arquivo na VM descartável. Ele opera estritamente em modo **somente leitura**.

### 6.1 Comandos Somente Leitura Obrigatórios

<!-- BEGIN: DNS-V-PREFLIGHT-COMMANDS -->
```bash
# Preflight DNS-IM-AT-000 — SOMENTE LEITURA — NÃO EXECUTADO
nft list ruleset
ufw status verbose
iptables -S
ip6tables -S
update-alternatives --display iptables
update-alternatives --display ip6tables
systemctl list-unit-files --type=service --type=timer
systemctl status nftables ufw systemd-resolved unbound --no-pager || true
ip link
ip route
```
<!-- END: DNS-V-PREFLIGHT-COMMANDS -->

### 6.2 Proibições Explícitas do Preflight

1. **`nft flush ruleset` é estritamente proibido:** nenhum comando de limpeza global de regras pode constar em preflight, implantação ou rollback.
2. **Proibição de gerenciadores de firewall concorrentes não reconciliados:** se `ufw`, `firewalld` ou regras ativas em `iptables`/`ip6tables` (`iptables-legacy` ou `iptables-nft`) coexistirem com `nftables` sem reconciliação explícita e documentada, o preflight `DNS-IM-AT-000` falha fechado e aciona o bloqueio `DNS-V-B05`.

---

## 7. Validação do Trust Anchor

### 7.1 Inventário Sem Presunção de `unbound-anchor.timer`

O plano proíbe presumir a existência, presença ou habilitação automática de `unbound-anchor.timer` no Ubuntu 26.04 LTS — Resolute. O validador deve inspecionar diretamente o conteúdo empacotado (`dpkg -L unbound-anchor`) e as unidades efetivamente registradas no `systemd` (`systemctl list-unit-files | grep -i unbound`).

### 7.2 Inspeção de `/var/lib/unbound/root.key` e Permissões

Devem ser inspecionados diretamente:

- Presença e integridade sintática de `/var/lib/unbound/root.key`.
- Proprietário e grupo `unbound:unbound` e permissões octais restritivas de `/var/lib/unbound/` (`0750`) e `/var/lib/unbound/root.key` (`0640`), sem permissão de escrita para `others`.

### 7.3 6 Evidências Obrigatórias do Trust Anchor

<!-- BEGIN: DNS-V-TRUST-ANCHOR-EVIDENCE -->
| ID | Evidência Obrigatória | Descrição Auditável |
| --- | --- | --- |
| `TA-EV-01` | Inventário do pacote e unidades | Lista real de arquivos de `unbound-anchor` e unidades/timers `systemd` existentes (sem presumir `unbound-anchor.timer`). |
| `TA-EV-02` | Presença de `root.key` | Confirmação de existência, tipo de arquivo regular e tamanho não nulo de `/var/lib/unbound/root.key`. |
| `TA-EV-03` | Propriedade e permissões | Saída de `stat` comprovando proprietário/grupo `unbound` e permissões restritivas em `/var/lib/unbound/` e `/var/lib/unbound/root.key`. |
| `TA-EV-04` | Estrutura DS/DNSKEY | Verificação da estrutura da âncora raiz (chave raiz IANA válida e ausência de corrupção ou truncamento). |
| `TA-EV-05` | Vínculo na configuração | Confirmação da diretiva `auto-trust-anchor-file: "/var/lib/unbound/root.key"` no Unbound. |
| `TA-EV-06` | Inicialização sem erro | Registro do `journalctl -u unbound` confirmando leitura válida da âncora sem erro de permissão ou falha de bootstrap. |
<!-- END: DNS-V-TRUST-ANCHOR-EVIDENCE -->

---

## 8. Estágio de Implantação de Configuração

Este estágio (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`, `FIREWALL_DEPLOYMENT=NOT_PERFORMED`) só pode ser iniciado **após**:

1. Autorização explícita de execução (`EXECUTION_APPROVAL=REQUIRED` formalmente concedida).
2. Conclusão aprovada (`PASS`) do preflight somente leitura `DNS-IM-AT-000`.
3. Captura concluída do Package Snapshot dos 8 pacotes da Seção 5.2.

### 8.1 Validações Estáticas Obrigatórias Antes de Ativar Serviços

Antes de iniciar ou recarregar qualquer serviço ou tabela de firewall, são obrigatórios os comandos de validação estática abaixo (qualquer erro aborta a ativação em modo *fail-closed*):

```bash
# Validação estática pré-ativação — NÃO EXECUTADO
unbound-checkconf
systemd-analyze verify /etc/systemd/system/unbound.service.d/arkhe-hardening.conf unbound.service
nft -c -f /etc/nftables.d/arkhe-dns.nft
```

---

## 9. Sequência de Comandos de Validação (`9.1` a `9.10`)

Todos os comandos abaixo permanecem `NOT_RUN` até autorização formal em VM descartável.

### 9.1 Identidade da VM, OS/Arquitetura e Estado de Serviços

- Registrar hostname (`arkhe-dns-validation-01`), `/etc/os-release` (`Ubuntu 26.04 LTS`, codinome `resolute`), `uname -a`, `dpkg --print-architecture`, detecção de `amd64` vs `amd64v3` e estado inicial dos serviços `unbound`, `systemd-resolved` e `nftables`.

### 9.2 Verificação de `Unbound` e `systemd-resolved`

- Confirmar via `ss -tulnp` escuta estrita em loopback (`127.0.0.1:5335` e `::1:5335` para Unbound; `127.0.0.53:53` para `systemd-resolved`), link simbólico `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf` e parâmetros ativos em `resolvectl status` (`DNS=127.0.0.1:5335`, `Domains=~.`, `FallbackDNS=` vazio, `DNSSEC=no`, `DNSOverTLS=no`, `MulticastDNS=no`, `LLMNR=no`).

### 9.3 DNSSEC Positivo com `drill`, `delv` e `dig`

- Executar consultas DNSSEC positivas independentes contra domínio assinado válido via stub local (`127.0.0.53`) utilizando `drill`, `delv` e `dig`, confirmando status `NOERROR`, flag `ad` (Authenticated Data) e cadeia de confiança íntegra.

### 9.4 DNSSEC Negativo com Domínio `sigfail`

- Consultar domínio de teste com assinatura DNSSEC deliberadamente quebrada (`sigfail`) via `127.0.0.53` e confirmar rejeição imediata com `SERVFAIL`, sem resposta positiva e sem fallback para resolver externo.

### 9.5 Validação UDP/TCP (Incluindo Fallback TCP)

- Validar resolução DNS funcional sobre UDP e sobre TCP (`+tcp`), além de resposta grande/truncada (`TC=1`) comprovando fallback automático para TCP sem perda de validação DNSSEC.

### 9.6 Detecção de Forwarding Loop Local

- Inspecionar configuração ativa do Unbound e estatísticas de consulta confirmando ausência de `forward-addr: 127.0.0.53`, ausência de amplificação de contagem de consultas e latência determinística sem loop entre `systemd-resolved` e Unbound.

### 9.7 Bloqueio de Egress Direto UDP/TCP Porta 53 Fora do Unbound

- Como usuário não-`unbound` (`arkhe-validator`), tentar consulta direta UDP e TCP na porta `53` para endereço externo; confirmar bloqueio imediato pela tabela `table inet arkhe_dns` do `nftables` enquanto o UID `unbound` mantém resolução recursiva funcional.

### 9.8 Bloqueio de DoT TCP Porta 853

- Tentar conexão de saída para porta TCP `853` (DNS over TLS) a partir da VM; confirmar rejeição imediata pelo `nftables` e ausência de bypass DoT.

### 9.9 Teste de Falha do Stub (`DNS-IM-NT-012`)

Procedimento obrigatório *fail-closed* para **`DNS-IM-NT-012`**:

1. **Iniciar captura `tcpdump` antes de parar `unbound.service`:** iniciar captura de pacotes em todas as interfaces não-loopback para portas `53` e `853` (UDP/TCP) **antes** de executar `systemctl stop unbound.service`.
2. **Registrar `resolvectl status`:** capturar integralmente `resolvectl status` antes e durante a parada do Unbound.
3. **Garantir neutralização de DNS fornecido por DHCP:** confirmar que nenhum servidor DNS recebido por DHCP está ativo nas interfaces de rede como rota de escape.
4. **Executar consulta de teste com Unbound parado e encerrar captura com integridade:** verificar que zero pacotes DNS escapam pelas interfaces externas durante a falha do stub.
5. **Regra epistêmica estrita:** um retorno `SERVFAIL` isolado **não** prova ausência de fallback. Somente a ausência comprovada de pacotes externos na captura `tcpdump` completa (iniciada antes da parada do Unbound) combinada com `resolvectl status` prova ausência de fallback. Captura `tcpdump` ausente, iniciada tardiamente ou incompleta implica obrigatoriamente status **`INDETERMINATE`**.

### 9.10 Testes de VPN e Zona Privada

- Testes envolvendo túneis VPN, *split DNS* e resolução de zona privada permanecem estritamente marcados como **`BLOCKED`** (`VPN_TESTS=BLOCKED`) na ausência de fixture dedicada isolada aprovada para a VM descartável.

---

## 10. Matriz Binária de Aceitação (`DNS-IM-AT-000..DNS-IM-AT-024`)

### 10.1 Reconciliação da Adição de `DNS-IM-AT-000`

O perfil de referência `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1` enumera testes de aceitação a partir de `DNS-IM-AT-001` (série `DNS-IM-AT-001..024` na expansão completa de homologação em VM). Este plano de validação introduz explicitamente **`DNS-IM-AT-000`** como portão de preflight somente leitura anterior a qualquer instalação, compondo **25 itens binários** (`DNS-IM-AT-000` até `DNS-IM-AT-024`) sem renumerar nem quebrar a rastreabilidade de `DNS-IM-AT-001..024`.

<!-- BEGIN: DNS-V-ACCEPTANCE-MATRIX -->
| ID Teste | Invariante | Critério Binário de Aceitação | Status Atual |
| --- | --- | --- | --- |
| `DNS-IM-AT-000` | `DNS-V-I06` | Preflight somente leitura concluído (`nft list ruleset`, `ufw status verbose`, `iptables`/`ip6tables`, `update-alternatives`, `systemctl`, `ip link`/`ip route`), sem `nft flush ruleset` e sem conflito de firewall não reconciliado. | `NOT_RUN` |
| `DNS-IM-AT-001` | `DNS-V-I01` | Confirmar VM `arkhe-dns-validation-01`, `Ubuntu 26.04 LTS` (`resolute`), arquitetura `amd64` (com registro explícito de `amd64` vs `amd64v3`) e isolamento total do host. | `NOT_RUN` |
| `DNS-IM-AT-002` | `DNS-V-I03` | Validar snapshot e proveniência oficial dos pacotes `unbound`, `unbound-anchor` e `libunbound8`. | `NOT_RUN` |
| `DNS-IM-AT-003` | `DNS-V-I03` | Validar snapshot e proveniência oficial dos pacotes `systemd`, `systemd-resolved`, `nftables`, `bind9-dnsutils` e `ldnsutils`. | `NOT_RUN` |
| `DNS-IM-AT-004` | `DNS-V-I03` | Confirmar `apt-mark showhold` vazio, assinaturas APT válidas e image pinning verificado (`IMAGE_SHA256` e `IMAGE_SIGNATURE_STATUS`). | `NOT_RUN` |
| `DNS-IM-AT-005` | `DNS-V-I04` | Confirmar provisionamento `cloud-init` limpo com usuário `arkhe-validator` e contas de serviço `unbound:unbound` e `systemd-resolve` gerenciadas por pacote. | `NOT_RUN` |
| `DNS-IM-AT-006` | `DNS-V-I07` | Auditar proprietário, grupo e permissões octais restritivas de `/etc/unbound/`, `/var/lib/unbound/root.key`, `/etc/systemd/resolved.conf.d/` e `/etc/nftables.d/`. | `NOT_RUN` |
| `DNS-IM-AT-007` | `DNS-V-I08` | Validar sintaxe pré-ativação com `unbound-checkconf` sem erros críticos. | `NOT_RUN` |
| `DNS-IM-AT-008` | `DNS-V-I08` | Confirmar via `ss -tulnp` escuta exclusiva do Unbound em `127.0.0.1:5335` e `::1:5335`. | `NOT_RUN` |
| `DNS-IM-AT-009` | `DNS-V-I09` | Confirmar via `ss -tulnp` escuta exclusiva do `systemd-resolved` em `127.0.0.53:53` (loopback). | `NOT_RUN` |
| `DNS-IM-AT-010` | `DNS-V-I09` | Confirmar link simbólico `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`. | `NOT_RUN` |
| `DNS-IM-AT-011` | `DNS-V-I09` | Confirmar em `resolvectl status` que `DNS=127.0.0.1:5335`, `Domains=~.`, `FallbackDNS=` vazio, `DNSSEC=no` e DNS DHCP neutralizado. | `NOT_RUN` |
| `DNS-IM-AT-012` | `DNS-V-I10` | Confirmar em `resolvectl status` que `DNSOverTLS=no`, `MulticastDNS=no` e `LLMNR=no`. | `NOT_RUN` |
| `DNS-IM-AT-013` | `DNS-V-I08` | Validar DNSSEC positivo via `drill`, `delv` e `dig` com flag `ad` e status `NOERROR`. | `NOT_RUN` |
| `DNS-IM-AT-014` | `DNS-V-I08` | Validar DNSSEC negativo contra domínio `sigfail` retornando `SERVFAIL` sem fallback. | `NOT_RUN` |
| `DNS-IM-AT-015` | `DNS-V-I07` | Coletar integralmente as 6 evidências do Trust Anchor (`TA-EV-01..TA-EV-06`) para `/var/lib/unbound/root.key` sem presumir `unbound-anchor.timer`. | `NOT_RUN` |
| `DNS-IM-AT-016` | `DNS-V-I06` | Validar sintaxe com `nft -c -f` e carregamento isolado de `table inet arkhe_dns` sem `nft flush ruleset`. | `NOT_RUN` |
| `DNS-IM-AT-017` | `DNS-V-I10` | Confirmar resolução recursiva funcional pelo UID `unbound` atravessando a regra de saída porta `53`. | `NOT_RUN` |
| `DNS-IM-AT-018` | `DNS-V-I08` | Validar unidade e drop-in `systemd` com `systemd-analyze verify` sem erro de sintaxe ou diretiva destrutiva. | `NOT_RUN` |
| `DNS-IM-AT-019` | `DNS-V-I09` | Confirmar ausência de forwarding loop local, `serve-expired: no`, ausência de `RPZ` e `log-queries: no`. | `NOT_RUN` |
| `DNS-IM-AT-020` | `DNS-V-I08` | Validar transporte UDP e TCP, incluindo fallback TCP para respostas truncadas/grandes (`TC=1`). | `NOT_RUN` |
| `DNS-IM-AT-021` | `DNS-V-I01` | Validar persistência limpa dos serviços e regras após reinício controlado e reboot completo da VM descartável. | `NOT_RUN` |
| `DNS-IM-AT-022` | `DNS-V-I13` | Gerar evidências em `/var/lib/arkhe-dns-validation/` com os 9 campos de integridade e zero FQDNs crus ou PII, plus `manifest.json v0.1` válido. | `NOT_RUN` |
| `DNS-IM-AT-023` | `DNS-V-I12` | Validar comportamento da pilha DNS sob túnel VPN dedicado isolado sem vazamento de consultas. | `BLOCKED` |
| `DNS-IM-AT-024` | `DNS-V-I12` | Validar resolução e isolamento de zona privada em fixture dedicada isolada sem vazamento externo. | `BLOCKED` |
<!-- END: DNS-V-ACCEPTANCE-MATRIX -->

---

## 11. Inventário de Testes Negativos (`DNS-IM-NT-001..DNS-IM-NT-012`)

Todos os **12 testes negativos** abaixo verificam comportamento *fail-closed* e permanecem `NOT_RUN` nesta fase:

<!-- BEGIN: DNS-V-NEGATIVE-TESTS -->
| ID Teste | Ameaça / Invariante | Cenário Negativo (*Fail-Closed*) | Status Atual |
| --- | --- | --- | --- |
| `DNS-IM-NT-001` | `DNS-V-TM-09` / `DNS-V-I10` | Processo com UID distinto de `unbound` tenta consulta direta UDP/TCP porta `53` externa; `nftables` bloqueia imediatamente. | `NOT_RUN` |
| `DNS-IM-NT-002` | `DNS-V-TM-08` / `DNS-V-I01` | Sonda externa na rede isolada tenta consultar portas `53` ou `5335` da VM; pacotes descartados e nenhum socket externo exposto. | `NOT_RUN` |
| `DNS-IM-NT-003` | `DNS-V-TM-06` / `DNS-V-I08` | Resposta DNSSEC com assinatura adulterada (`sigfail`) deve retornar `SERVFAIL`, nunca resposta aceita sem validação. | `NOT_RUN` |
| `DNS-IM-NT-004` | `DNS-V-TM-07` / `DNS-V-I09` | Inserção simulada de `forward-addr: 127.0.0.53` no Unbound deve ser rejeitada antes da ativação para impedir forwarding loop local. | `NOT_RUN` |
| `DNS-IM-NT-005` | `DNS-V-TM-05` / `DNS-V-I09` | Tentativa de habilitar `FallbackDNS` externo ou herdar servidor DNS via DHCP deve ser neutralizada e falhar a auditoria. | `NOT_RUN` |
| `DNS-IM-NT-006` | `DNS-V-TM-05` / `DNS-V-I10` | Sondas mDNS (`5353`) e LLMNR (`5355`) na rede isolada não devem receber resposta do `systemd-resolved`. | `NOT_RUN` |
| `DNS-IM-NT-007` | `DNS-V-TM-08` / `DNS-V-I06` | Presença de `nft flush ruleset` ou conflito não reconciliado de firewall deve abortar o preflight/implantação. | `NOT_RUN` |
| `DNS-IM-NT-008` | `DNS-V-TM-04` / `DNS-V-I07` | Permissões permissivas (`0666`/`0777`) ou proprietário inválido em `/var/lib/unbound/root.key` devem falhar a auditoria. | `NOT_RUN` |
| `DNS-IM-NT-009` | `DNS-V-TM-02` / `DNS-V-I03` | Pacote divergente do snapshot oficial, origem não confiável ou imagem mutável (`latest`/`current`/daily) deve abortar a execução. | `NOT_RUN` |
| `DNS-IM-NT-010` | `DNS-V-TM-13` / `DNS-V-I13` | Presença de `log-queries: yes`, `serve-expired: yes`, bloco `rpz:` ou FQDN cru em evidência exportada deve falhar a validação. | `NOT_RUN` |
| `DNS-IM-NT-011` | `DNS-V-TM-10` / `DNS-V-I10` | Tentativa de egresso DoT na porta TCP `853` deve ser bloqueada imediatamente pelo `nftables`. | `NOT_RUN` |
| `DNS-IM-NT-012` | `DNS-V-TM-05` / `DNS-V-I11` | Teste de falha do stub: iniciar `tcpdump` **antes** de parar `unbound.service`, registrar `resolvectl status` e confirmar DNS DHCP neutralizado; `SERVFAIL` isolado não prova ausência de fallback e captura incompleta/ausente implica `INDETERMINATE`. | `NOT_RUN` |
<!-- END: DNS-V-NEGATIVE-TESTS -->

---

## 12. Coleta de Evidências

### 12.1 Diretório de Coleta

Todos os artefatos gerados durante a futura execução na VM descartável serão armazenados exclusivamente em:

- `/var/lib/arkhe-dns-validation/`

### 12.2 Regras de Privacidade (Proibição de FQDNs Crus e PII)

1. É estritamente proibido gravar ou exportar **FQDNs crus** (nomes de domínio reais ou internos não redigidos) ou dados pessoais (**PII**) em relatórios, saídas de comando ou em `manifest.json v0.1`.
2. Qualquer nome de domínio observado em diagnóstico deve passar por **hashing** (ex.: `fqdn_hash:<prefixo-hash>`) ou **redação normativa** (`<REDACTED_FQDN>`) antes da exportação.
3. A detecção de FQDN cru em qualquer campo de evidência ou manifesto invalida o pacote em modo *fail-closed* (`DNS-V-B12`).

### 12.3 9 Campos Obrigatórios de Integridade por Artefato

Todo artefato registrado em `/var/lib/arkhe-dns-validation/` e referenciado no manifesto deve conter obrigatoriamente os **9 campos** abaixo:

<!-- BEGIN: DNS-V-EVIDENCE-INTEGRITY-FIELDS -->
| # | Campo Obrigatório | Tipo | Finalidade de Integridade |
| --- | --- | --- | --- |
| 01 | `artifact_id` | `string` | Identificador único e determinístico do artefato no manifesto. |
| 02 | `test_id` | `string` | Referência ao ID do teste (`DNS-IM-AT-*` ou `DNS-IM-NT-*`). |
| 03 | `relative_path` | `string` | Caminho relativo sob `/var/lib/arkhe-dns-validation/`. |
| 04 | `sha256` | `string` | Digest SHA-256 calculado sobre o conteúdo final redigido do artefato. |
| 05 | `size_bytes` | `integer` | Tamanho exato em bytes do artefato (> 0 para evidência válida). |
| 06 | `captured_at_utc` | `string` | Timestamp ISO-8601 em UTC da captura. |
| 07 | `command` | `string` | Comando executado (redigido de qualquer FQDN cru ou segredo). |
| 08 | `exit_code` | `integer` | Código de saída real retornado pelo comando. |
| 09 | `redaction_applied` | `boolean` | Confirmação explícita (`true`) de que a filtragem de FQDNs crus/PII foi aplicada. |
<!-- END: DNS-V-EVIDENCE-INTEGRITY-FIELDS -->

---

## 13. Schema `ARKHE-LINUX-DNS-VALIDATION-MANIFEST` (`manifest.json v0.1`) e Regras de Validação

### 13.1 Schema Estruturado (`manifest.json v0.1`)

O contrato estrutural fechado (*Draft 2020-12*, `additionalProperties: false`) consolidado deste manifesto está publicado em **`docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json`**.

<!-- BEGIN: DNS-V-MANIFEST-SCHEMA -->
```json
{
  "schema_id": "ARKHE-LINUX-DNS-VALIDATION-MANIFEST",
  "schema_version": "0.1",
  "plan_id": "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
  "dns_profile": "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
  "execution_target": "DISPOSABLE_VM_ONLY",
  "environment": {
    "vm_name": "arkhe-dns-validation-01",
    "os": "Ubuntu 26.04 LTS",
    "codename": "resolute",
    "arch": "amd64",
    "vcpu": 2,
    "ram_mib": 4096,
    "disk_gib": 20,
    "host_directory_mounts": "NONE",
    "host_credentials": "NONE",
    "shared_host_dns": "NOT_ALLOWED_AS_TEST_EVIDENCE"
  },
  "provenance": {
    "image_sha256": "<sha256-hex-64>",
    "image_signature_status": "VERIFIED",
    "IMAGE_IDENTITY_VERIFIED": false,
    "PACKAGE_PROVENANCE_VERIFIED": false,
    "EVIDENCE_INTEGRITY_VERIFIED": false
  },
  "evidence_root": "/var/lib/arkhe-dns-validation/",
  "tests": [
    {
      "test_id": "DNS-IM-AT-000",
      "status": "NOT_RUN",
      "started_at": null,
      "finished_at": null,
      "exit_code": null,
      "reason": null,
      "evidence": []
    }
  ],
  "verdict": "VALIDATION_INCOMPLETE"
}
```
<!-- END: DNS-V-MANIFEST-SCHEMA -->

### 13.2 Regras *Fail-Closed* de Validação do Manifesto

Um validador de `manifest.json v0.1` deve rejeitar imediatamente (falhar fechado) qualquer manifesto que apresente:

1. **Status desconhecido:** qualquer `status` fora de `{PASS, FAIL, BLOCKED, NOT_RUN, INDETERMINATE}`.
2. **IDs de teste duplicados:** qualquer `test_id` repetido na lista `tests`.
3. **`PASS` sem timestamps ou sem evidência:** todo teste com `status == "PASS"` exige `started_at` e `finished_at` não vazios e lista `evidence` não vazia com os 9 campos obrigatórios de integridade.
4. **`FAIL` sem motivo:** todo teste com `status == "FAIL"` exige `reason` textual não vazio.
5. **`NOT_RUN` com exit code fabricado:** todo teste com `status == "NOT_RUN"` exige `exit_code == null` (proibido código de saída fabricado como `0` ou `1`).
6. **Veredito `VALIDATION_PASS` inválido:** proibido declarar `verdict == "VALIDATION_PASS"` se existir qualquer teste `FAIL`, `BLOCKED`, `INDETERMINATE` ou `NOT_RUN`, se o conjunto executado não cobrir `T` integralmente, ou se qualquer flag `IMAGE_IDENTITY_VERIFIED`, `PACKAGE_PROVENANCE_VERIFIED` ou `EVIDENCE_INTEGRITY_VERIFIED` não for `true`.
7. **Alvo proibido (host persistente ou produção):** rejeitar se `execution_target` indicar host persistente (`PERSISTENT_HOST`, `HOST`) ou produção (`PRODUCTION`), ou qualquer valor distinto de `DISPOSABLE_VM_ONLY`.
8. **Presença de FQDNs crus:** rejeitar imediatamente se qualquer campo de evidência, comando, motivo ou anexo do manifesto contiver FQDN cru não redigido/não hasheado.

---

## 14. Algoritmo `VALIDATION_PASS`

Seja `T` o conjunto completo de testes obrigatórios (`DNS-IM-AT-000..DNS-IM-AT-024` e `DNS-IM-NT-001..DNS-IM-NT-012`), particionado nos subconjuntos mutuamente exclusivos `P` (`PASS`), `F` (`FAIL`), `B` (`BLOCKED`), `I` (`INDETERMINATE`) e `N` (`NOT_RUN`).

<!-- BEGIN: DNS-V-VALIDATION-PASS-ALGO -->
```text
VALIDATION_PASS <=>
    (P = T)
    AND (F = empty)
    AND (B = empty)
    AND (I = empty)
    AND (N = empty)
    AND IMAGE_IDENTITY_VERIFIED
    AND PACKAGE_PROVENANCE_VERIFIED
    AND EVIDENCE_INTEGRITY_VERIFIED
```
<!-- END: DNS-V-VALIDATION-PASS-ALGO -->

Qualquer condição ausente ou falsa resulta obrigatoriamente em rejeição *fail-closed* (nunca `VALIDATION_PASS`).

---

## 15. Limpeza e Destruição da VM

1. **Exportação controlada de artefatos:** após o término da execução, o conteúdo de `/var/lib/arkhe-dns-validation/` e `manifest.json` é exportado por canal controlado de somente leitura para armazenamento externo de auditoria, já com redação de FQDNs crus/PII aplicada.
2. **Verificação independente de integridade:** fora da VM descartável, um verificador independente recalcula os digests SHA-256 de cada artefato exportado e valida a correspondência exata com `manifest.json v0.1`.
3. **Destruição da VM descartável:** a VM `arkhe-dns-validation-01` e seus discos efêmeros de `20 GiB` só são destruídos definitivamente **após** confirmação independente de integridade dos artefatos exportados. Em caso de divergência de digest, a destruição é suspensa para investigação forense antes do descarte.

---

## 16. Bloqueios (`DNS-V-B01..DNS-V-B14`)

Os **14 bloqueios** abaixo operam em modo *fail-closed*:

<!-- BEGIN: DNS-V-BLOCKERS -->
| ID | Condição de Disparo | Efeito *Fail-Closed* |
| --- | --- | --- |
| `DNS-V-B01` | Imagem da VM sem `IMAGE_SHA256`, sem `IMAGE_SIGNATURE_STATUS` verificado ou usando referência mutável (`latest`/`current`/daily). | Aborta provisionamento e define `IMAGE_IDENTITY_VERIFIED=false`. |
| `DNS-V-B02` | Ausência ou divergência de proveniência oficial em qualquer um dos 8 pacotes do Package Snapshot. | Aborta implantação e define `PACKAGE_PROVENANCE_VERIFIED=false`. |
| `DNS-V-B03` | Tentativa de execução sem `EXECUTION_APPROVAL=REQUIRED` concedido ou direcionada a host persistente/produção. | Bloqueia execução imediatamente e invalida o ciclo. |
| `DNS-V-B04` | Uso ou presença de `nft flush ruleset` em qualquer etapa de preflight, implantação ou rollback. | Falha `DNS-IM-AT-000` / `DNS-IM-NT-007` e aborta carga de firewall. |
| `DNS-V-B05` | Detecção de gerenciadores de firewall concorrentes (`ufw`, `firewalld`, `iptables`/`ip6tables`) sem reconciliação explícita. | Marca `DNS-IM-AT-000` como `FAIL`/`BLOCKED` e impede implantação. |
| `DNS-V-B06` | Ausência de `/var/lib/unbound/root.key`, permissões inválidas de `unbound` ou falta de qualquer das 6 evidências do Trust Anchor. | Falha validação DNSSEC e bloqueia `VALIDATION_PASS`. |
| `DNS-V-B07` | Falha em `unbound-checkconf`, `systemd-analyze verify`, validação DNSSEC positiva ou aceitação indevida de `sigfail`. | Aborta ativação ou marca ciclo como `FAIL`, impedindo `VALIDATION_PASS`. |
| `DNS-V-B08` | Detecção de forwarding loop local (`127.0.0.53`), `FallbackDNS` ativo ou DNS DHCP não neutralizado. | Marca testes correspondentes como `FAIL` e impede `VALIDATION_PASS`. |
| `DNS-V-B09` | Falha no bloqueio de egress direto porta `53` fora de `unbound` ou no bloqueio de DoT TCP porta `853`. | Marca `DNS-IM-NT-001` / `DNS-IM-NT-011` como `FAIL` e bloqueia homologação. |
| `DNS-V-B10` | Captura `tcpdump` ausente, iniciada após parada do Unbound ou incompleta em `DNS-IM-NT-012`. | Classifica `DNS-IM-NT-012` obrigatoriamente como `INDETERMINATE` e impede `VALIDATION_PASS`. |
| `DNS-V-B11` | Ausência de fixture dedicada isolada para testes de VPN e zona privada. | Mantém `DNS-IM-AT-023` e `DNS-IM-AT-024` como `BLOCKED` (`VPN_TESTS=BLOCKED`) e impede `VALIDATION_PASS`. |
| `DNS-V-B12` | Detecção de FQDN cru, PII ou ausência de qualquer dos 9 campos de integridade em `/var/lib/arkhe-dns-validation/`. | Invalida evidências (`EVIDENCE_INTEGRITY_VERIFIED=false`) e bloqueia exportação/aprovação. |
| `DNS-V-B13` | Violação do schema `manifest.json v0.1` (status desconhecido, ID duplicado, `PASS` sem timestamp/evidência, `FAIL` sem motivo, `NOT_RUN` com exit code). | Rejeita manifesto em modo *fail-closed* e bloqueia `VALIDATION_PASS`. |
| `DNS-V-B14` | Promoção prematura de `VALIDATION_PASS`, `HOMOLOGATION`, `IMPLEMENTATION` ou `FREEZE` sem satisfação integral da Seção 14. | Rejeição imediata pelo validador e falha na suíte consumidora. |
<!-- END: DNS-V-BLOCKERS -->

---

## 17. Estado Final (18 Travas Obrigatórias)

Todas as **18 travas** abaixo permanecem imutáveis enquanto este plano estiver em estágio documental/normativo:

<!-- BEGIN: DNS-V-FINAL-STATE -->
```text
VALIDATION_PLAN=SPECIFIED_DRAFT
VM_CREATION=NOT_PERFORMED
IMAGE=NOT_PINNED
IMAGE_DIGEST=NOT_CAPTURED
PACKAGE_SNAPSHOT=NOT_PINNED
CLOUD_INIT=PROPOSED
CONFIGURATION_DEPLOYMENT=NOT_PERFORMED
FIREWALL_DEPLOYMENT=NOT_PERFORMED
DNSSEC_TESTS=NOT_RUN
STUB_FAILURE_TEST=NOT_RUN
FALLBACK_TEST=NOT_RUN
VPN_TESTS=BLOCKED
DOH_COVERAGE=NOT_ESTABLISHED
EVIDENCE=NOT_GENERATED
MANIFEST=SCHEMA_DRAFT
HOMOLOGATION=NOT_ESTABLISHED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: DNS-V-FINAL-STATE -->
