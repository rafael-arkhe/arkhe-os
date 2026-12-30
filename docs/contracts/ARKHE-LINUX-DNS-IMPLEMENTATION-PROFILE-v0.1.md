# Perfil de Implementação do Serviço DNS do Arkhe Linux — `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`

> **AVISO EPISTÊMICO E CLASSIFICAÇÃO NORMATIVA ESTRITA (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os` (loop canônico `DF6bLBQPcZw` — ARKHE-LINUX)
> - **Tipo:** Perfil de implementação do serviço DNS
> - **Versão:** 0.1
> - **Status:** IMPLEMENTATION_PROFILE_DRAFT
> - **Base:** Ubuntu 26.04 LTS — Resolute
> - **Arquitetura primária:** x86_64
> - **Arquitetura futura:** ARM64, mediante perfil próprio
> - **Resolver:** Unbound
> - **Stub e integração:** systemd-resolved
> - **Firewall:** nftables
> - **Modo:** LOCAL_RECURSIVE
> - **DNSSEC:** validação no Unbound
> - **Transporte upstream:** UDP/TCP DNS
> - **DoT/DoH/DoQ:** não habilitados nesta versão
> - **Implementação operacional:** NÃO AUTORIZADA
> - **Testes:** NÃO EXECUTADOS
> - **Homologação:** NÃO ESTABELECIDA
> - **Separação Epistêmica Estrita:** `IMPLEMENTATION_PROFILE_DRAFT ≠ PACKAGE_INSTALLATION ≠ NFTABLES_DEPLOYMENT ≠ HOMOLOGATION`

---

## 1. Escopo e Não Objetivos

Este documento especifica o perfil normativo e *fail-closed* **`ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`** para a pilha de resolução DNS local do Arkhe Linux sobre **Ubuntu 26.04 LTS — Resolute** (`x86_64`), combinando **Unbound** em modo `LOCAL_RECURSIVE` como validador DNSSEC único, **`systemd-resolved`** como stub local de integração de aplicativos e **`nftables`** para contenção de tráfego DNS de saída.

### 1.1 Escopo Normativo

- Definir o baseline de referência de pacotes, versões e políticas de aprovação para `unbound`, `systemd-resolved`, `nftables` e utilitários de diagnóstico DNS.
- Especificar contas de serviço, portas, interfaces, arquivos de configuração, permissões-alvo, isolamento `systemd` proposto e regras candidatas `nftables`.
- Estabelecer invariantes verificáveis (`DNS-IM-I01..DNS-IM-I14`), modelo de ameaças (`DNS-IM-TM-01..DNS-IM-TM-12`), plano controlado de instalação (`11.1..11.4`), suítes de aceitação (`DNS-IM-AT-001..DNS-IM-AT-022`) e testes negativos (`DNS-IM-NT-001..DNS-IM-NT-012`), esquema de evidências (`dns-installation-evidence/`), atualização/rollback e critérios de congelamento.

### 1.2 Não Objetivos Explícitos (Fora de Escopo na Versão 0.1)

Enquanto este perfil permanecer em `IMPLEMENTATION_PROFILE_DRAFT`, são estritamente **fora de escopo** e **não autorizados**:

1. **Sem implantação em máquina:** nenhuma máquina física, container ou VM de produção é modificada por este artefato.
2. **Sem instalação ou atualização de pacotes:** nenhum comando `apt`, `dpkg` ou equivalente foi ou pode ser executado a partir deste documento isolado.
3. **Sem alteração de firewall:** nenhuma regra `nftables` foi carregada em kernel vivo.
4. **Sem DoT/DoH/DoQ:** transporte criptografado upstream (`DNS over TLS`, `DNS over HTTPS`, `DNS over QUIC`) não está habilitado nesta versão (`ENCRYPTED_UPSTREAM=NOT_ENABLED`).
5. **Sem servidor autoritativo:** o Unbound opera exclusivamente em modo `LOCAL_RECURSIVE` em loopback, nunca como servidor autoritativo público.
6. **Sem split DNS corporativo ou VPN:** roteamento por domínio corporativo, túneis VPN ou políticas multi-rede estão fora de escopo (`SPLIT_DNS=OUT_OF_SCOPE`).
7. **Sem geração de ISO:** nenhuma imagem `.iso` ou imagem de sistema operacional é construída por este perfil.
8. **Sem alteração de kernel:** nenhum parâmetro de compilação, módulo ou patch de kernel Linux é alterado.

---

## 2. Invariantes Normativos (`DNS-IM-I01..DNS-IM-I14`) e Threat Model

Todo artefato, configuração candidata, procedimento de instalação futuro e verificação operacional deve satisfazer simultaneamente os **14 invariantes normativos** abaixo em modo *fail-closed*:

<!-- BEGIN: DNS-IM-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `DNS-IM-I01` | Escuta Estrita em Loopback | O `systemd-resolved` escuta apenas em `127.0.0.53:53` (e `::1:53` somente se habilitado em loopback), e o Unbound escuta exclusivamente em `127.0.0.1:5335` e `::1:5335`, sem exposição em interfaces externas. | Qualquer bind em `0.0.0.0:53`, `[::]:53` ou IP roteável externo viola o invariante e bloqueia homologação. |
| `DNS-IM-I02` | Validação DNSSEC Única no Unbound | A validação criptográfica DNSSEC ocorre exclusivamente no Unbound com âncora de confiança gerenciada via `unbound-anchor` (`/var/lib/unbound/root.key`); o `systemd-resolved` mantém `DNSSEC=no` para evitar validação duplicada e conflitos de estado. | Habilitar `DNSSEC=yes` no `systemd-resolved` ou desabilitar validação no Unbound falha o gate. |
| `DNS-IM-I03` | Proibição de Loop de Encaminhamento | O Unbound nunca encaminha consultas para `127.0.0.53`, e o `systemd-resolved` encaminha exclusivamente para `127.0.0.1:5335` com `FallbackDNS=` vazio e `Domains=~.`. | Qualquer `forward-addr: 127.0.0.53` no Unbound ou fallback externo no `systemd-resolved` resulta em rejeição. |
| `DNS-IM-I04` | Contenção de Egress DNS por UID | O firewall `nftables` (`table inet arkhe_dns`) permite tráfego de saída UDP/TCP porta `53` exclusivamente para o usuário de serviço `unbound` (`meta skuid "unbound"`), bloqueando saída direta porta `53` por outros processos locais. | Saída direta na porta `53` por processo distinto de `unbound` sem bloqueio viola a contenção. |
| `DNS-IM-I05` | Preservação de Ruleset Existente | O arquivo `/etc/nftables.d/arkhe-dns.nft` define exclusivamente a tabela isolada `table inet arkhe_dns` e é estritamente proibido de conter `flush ruleset`. | Qualquer ocorrência de `flush ruleset` no artefato candidato aborta revisão e aplicação. |
| `DNS-IM-I06` | Baseline de Pacotes do Repositório Oficial | Os pacotes `unbound`, `libunbound8`, `unbound-anchor`, `systemd`, `systemd-resolved`, `nftables`, `dnsutils` e `bind9-dnsutils` provêm exclusivamente dos repositórios oficiais do Ubuntu 26.04 LTS — Resolute, sem mistura com binários upstream compilados manualmente. | Mistura de binário upstream (ex.: tarball `1.26.3`) com pacotes `.deb` do Ubuntu falha verificação de integridade. |
| `DNS-IM-I07` | Aprovação Determinística de Versão sem `apt-mark hold` | A seleção de versão segue `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION` por meio de política de snapshot/aprovação auditada; o uso de `apt-mark hold` para congelar segurança é proibido. | Divergência de versão candidata não aprovada ou uso de `apt-mark hold` bloqueia a instalação controlada. |
| `DNS-IM-I08` | Menor Privilégio em Contas e Permissões | Os serviços executam sob contas gerenciadas pelos pacotes (`unbound:unbound`, `systemd-resolve`) e arquivos em `/etc/unbound/`, `/var/lib/unbound/`, `/etc/systemd/resolved.conf.d/` e `/etc/nftables.d/` obedecem às permissões mínimas especificadas na Seção 6. | Permissão gravável por grupo/outros em arquivos de configuração ou execução do Unbound como `root` viola o invariante. |
| `DNS-IM-I09` | Restrições de Configuração do Unbound | A configuração `/etc/unbound/unbound.conf.d/arkhe.conf` proíbe `serve-expired`, `RPZ` e `log-queries` em produção, preservando privacidade, previsibilidade de TTL e ausência de bloqueio opaco. | Habilitação de `serve-expired: yes`, blocos `rpz:` ou `log-queries: yes` falha validação estática. |
| `DNS-IM-I10` | Bloqueio de Protocolos Locais e Criptografados Não Autorizados | `MulticastDNS=no`, `LLMNR=no` e `DNSOverTLS=no` no `systemd-resolved`, e portas `853` (DoT/DoQ) e `443` (listener DoH local) permanecem fechadas/desabilitadas nesta versão. | Ativação de mDNS, LLMNR, DoT, DoH listener ou DoQ nesta versão viola o escopo v0.1. |
| `DNS-IM-I11` | Hardening `systemd` Não Destrutivo | O drop-in `/etc/systemd/system/unbound.service.d/arkhe-hardening.conf` aplica endurecimento incremental sem sobrescrever `User`, `Group`, `ExecStart`, `CapabilityBoundingSet` ou `RootDirectory` sem inspeção prévia da unidade empacotada no Resolute. | Sobrescrita cega de diretivas críticas da unidade base bloqueia aprovação do drop-in. |
| `DNS-IM-I12` | Integridade do Link `/etc/resolv.conf` | `/etc/resolv.conf` deve apontar estritamente para `/run/systemd/resolve/stub-resolv.conf`, garantindo que bibliotecas libc/glibc resolvam via `127.0.0.53`. | `/etc/resolv.conf` estático apontando para resolvers externos ou diferente do stub-resolv viola a integração. |
| `DNS-IM-I13` | Evidência Auditável sem Vazamento de Consultas | A pasta `dns-installation-evidence/` registra exatamente os 16 artefatos JSON especificados na Seção 14 com metadados completos e proibição absoluta de armazenar query logs completos de usuários. | Ausência de artefato obrigatório ou presença de dump integral de consultas DNS invalida o pacote de evidências. |
| `DNS-IM-I14` | Travas Epistêmicas Fail-Closed | Enquanto não houver execução real em VM descartável sobre snapshot Ubuntu Resolute, todas as 25 chaves de estado da Seção 17 e o estado `NOT_RUN` de `DNS-IM-AT-001..022` e `DNS-IM-NT-001..012` permanecem imutáveis. | Qualquer promoção prematura de travas de implementação, instalação, firewall, testes, homologação ou congelamento falha a suíte consumidora. |
<!-- END: DNS-IM-INVARIANTS -->

### 2.1 Threat Model (`DNS-IM-TM-01..DNS-IM-TM-12`)

A matriz abaixo enumera as **12 ameaças** governadas por este perfil, com consequência operacional e mecanismo de enforcement:

<!-- BEGIN: DNS-IM-THREAT-MODEL -->
| ID Ameaça | Vetor / Ameaça | Consequência se Explorada | Enforcement Normativo |
| --- | --- | --- | --- |
| `DNS-IM-TM-01` | Envenenamento de cache DNS (*cache poisoning*) / resposta forjada upstream | Redirecionamento silencioso de tráfego para hosts maliciosos ou falsificação de registros. | Validação DNSSEC obrigatória no Unbound (`auto-trust-anchor-file: "/var/lib/unbound/root.key"`, `DNS-IM-I02`), `harden-glue`, `harden-dnssec-stripped`, `use-caps-for-id`. |
| `DNS-IM-TM-02` | Evasão do resolver local (processo local enviando UDP/TCP porta `53` direto para internet) | Contorno de DNSSEC, vazamento de consultas e bypass de política local de resolução. | Regra `nftables` em `table inet arkhe_dns` permitindo saída porta `53` apenas para `meta skuid "unbound"` e rejeitando demais UIDs (`DNS-IM-I04`). |
| `DNS-IM-TM-03` | Exposição externa de resolver recursivo (*open resolver* / amplificação DDoS) | Abuso do host em ataques de amplificação DNS e exfiltração de estado de cache local. | Bind restrito a loopback (`127.0.0.1:5335`, `::1:5335`, `127.0.0.53:53`), `access-control` restrito a loopback e bloqueio de porta `53` externa (`DNS-IM-I01`). |
| `DNS-IM-TM-04` | Loop infinito de resolução entre `systemd-resolved` e Unbound | Esgotamento de CPU/sockets e negação de serviço total da resolução DNS local. | Proibição de `forward-addr: 127.0.0.53` no Unbound, `Domains=~.` e `FallbackDNS=` vazio no `systemd-resolved` (`DNS-IM-I03`). |
| `DNS-IM-TM-05` | Bypass via `FallbackDNS` compilado no `systemd-resolved` | Envio silencioso de consultas em texto claro para resolvers públicos externos (ex.: Google/Cloudflare) em caso de falha do Unbound. | Declaração explícita `FallbackDNS=` (vazio) em `/etc/systemd/resolved.conf.d/arkhe-dns.conf` e bloqueio de egress porta `53` fora do UID `unbound` (`DNS-IM-I03`, `DNS-IM-I04`). |
| `DNS-IM-TM-06` | Spoofing em rede local via LLMNR ou mDNS | Sequestro de nomes locais na LAN e captura de credenciais/sessões internas. | Desabilitação explícita `LLMNR=no` e `MulticastDNS=no` no `systemd-resolved` (`DNS-IM-I10`). |
| `DNS-IM-TM-07` | Apagamento acidental do firewall do host por carga de regras DNS | Exposição abrupta de todas as portas do sistema por limpeza global de tabelas `nftables`. | Proibição absoluta de `flush ruleset` em `/etc/nftables.d/arkhe-dns.nft` e escopo estrito à tabela `table inet arkhe_dns` (`DNS-IM-I05`). |
| `DNS-IM-TM-08` | Adulteração de configuração ou da âncora DNSSEC (`root.key`) por processo sem privilégio | Desativação silenciosa de DNSSEC ou redirecionamento do Unbound para servidor malicioso. | Propriedade `root:unbound`/`unbound:unbound` e permissões restritivas (`0750`/`0640`/`0644`) conforme Seção 6, mais hardening `systemd` (`DNS-IM-I08`, `DNS-IM-I11`). |
| `DNS-IM-TM-09` | Mistura de binário upstream manual com pacotes `.deb` do Ubuntu ou congelamento inseguro (`apt-mark hold`) | Perda de patches de segurança do canal `resolute-security`, quebra de ABI de `libunbound8` e deriva não auditável. | Uso exclusivo do baseline Ubuntu Resolute com regra `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION` e proibição de `apt-mark hold` (`DNS-IM-I06`, `DNS-IM-I07`). |
| `DNS-IM-TM-10` | Exfiltração de histórico de navegação via logs permanentes de consultas DNS | Exposição de dados sensíveis de usuários e telemetria excessiva em disco ou pacotes de evidência. | `log-queries: no` obrigatório no Unbound e proibição de query logs completos em `dns-installation-evidence/` (`DNS-IM-I09`, `DNS-IM-I13`). |
| `DNS-IM-TM-11` | Validação DNSSEC dupla ou `serve-expired` servindo registros revogados | Quebra falsa-positiva de domínios válidos (dupla validação) ou aceitação de registros expirados/comprometidos. | `DNSSEC=no` no `systemd-resolved`, validação única no Unbound e proibição de `serve-expired` (`DNS-IM-I02`, `DNS-IM-I09`). |
| `DNS-IM-TM-12` | Uso de DoH/DoT/DoQ embutido em aplicativos ignorando o resolver do sistema | Evasão da contenção DNS de porta `53` via porta `443/TCP` (DoH genérico) ou `853` por navegadores/apps. | Bloqueio explícito de portas `853` (DoT/DoQ) e ausência de listener `443` DoH local (`DNS-IM-I10`), com limitação de DoH genérico em apps documentada na Seção 10 para controle em camada de aplicativo/egress L7. |
<!-- END: DNS-IM-THREAT-MODEL -->

---

## 3. Baseline de Pacotes e Política de Versionamento

### 3.1 Pacotes de Referência (`Ubuntu 26.04 LTS — Resolute`, `x86_64`)

Todos os pacotes abaixo compõem o baseline de referência (`PACKAGE_VERSIONS=REFERENCE_BASELINE`, `PACKAGE_INSTALLATION=NOT_PERFORMED`):

<!-- BEGIN: DNS-IM-PACKAGES -->
| Pacote | Versão de Referência Aprovada | Canal / Origem | Função no Perfil |
| --- | --- | --- | --- |
| `unbound` | `1.24.2-1ubuntu2.4` | Ubuntu 26.04 LTS (`resolute-security`) | Resolver recursivo local e validador DNSSEC único. |
| `libunbound8` | `1.24.2-1ubuntu2.4` | Ubuntu 26.04 LTS (`resolute-security`) | Biblioteca compartilhada vinculada ao pacote `unbound` da distribuição. |
| `unbound-anchor` | `1.24.2-1ubuntu2.4` | Ubuntu 26.04 LTS (`resolute-security`) | Bootstrap e manutenção da âncora de confiança DNSSEC (`/var/lib/unbound/root.key`). |
| `systemd` | `259.5-0ubuntu3.4` | Ubuntu 26.04 LTS (`resolute`) | Gerenciador de serviços, unidades e isolamento declarativo (`arkhe-hardening.conf`). |
| `systemd-resolved` | `259.5-0ubuntu3.4` | Ubuntu 26.04 LTS (`resolute`) | Stub resolver local (`127.0.0.53:53`) e integração com `/etc/resolv.conf`. |
| `nftables` | `1.1.6-1` | Ubuntu 26.04 LTS (`resolute`) | Firewall de contenção de saída DNS (`table inet arkhe_dns`). |
| `dnsutils` | `metapacote Resolute` | Ubuntu 26.04 LTS (`resolute`) | Metapacote de compatibilidade para ferramentas de diagnóstico (`dig`, `nslookup`). |
| `bind9-dnsutils` | `pacote Resolute pareado` | Ubuntu 26.04 LTS (`resolute`) | Fornece `dig` e `delv` para verificação DNSSEC e testes de aceitação futuros. |
<!-- END: DNS-IM-PACKAGES -->

### 3.2 Referências Oficiais e Proibição de Mistura com Binário Upstream

- **Referência de pacote Ubuntu:** `https://packages.ubuntu.com/unbound`
- **Referência upstream NLnet Labs (informativa):** versão upstream `1.26.3` publicada em `https://www.nlnetlabs.nl/projects/unbound/download/`

**Por que não misturar binário upstream (`1.26.3`) com o pacote Ubuntu (`1.24.2-1ubuntu2.4`):**

1. **Integridade de cadeia APT e segurança:** pacotes Ubuntu recebem *backports* auditados de CVEs no canal `resolute-security` mantendo assinatura APT e rastreabilidade via `dpkg`.
2. **Coerência de ABI e empacotamento:** `unbound`, `libunbound8`, `unbound-anchor`, perfis AppArmor, unidade `unbound.service` e conta `unbound:unbound` são testados em conjunto pela distribuição; substituir o binário por tarball upstream quebra a coerência de bibliotecas, caminhos e scripts de mantenedor.
3. **Reprodutibilidade:** misturar compilação manual upstream cria deriva não rastreável entre hosts e invalida o contrato de baseline do Arkhe Linux.

### 3.3 Política de Versionamento e Regra de Aprovação

- **Proibição de `apt-mark hold`:** é estritamente proibido utilizar `apt-mark hold` para fixar pacotes de segurança, pois trava silenciosamente correções críticas de CVE e cria estado oculto fora da política declarativa.
- **Regra determinística de aprovação antes da instalação:**

```text
APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION
AND APT_CANDIDATE_ORIGIN == "Ubuntu:26.04/resolute*"
AND APT_SIGNATURE_VERIFIED == TRUE
AND APT_MARK_HOLD_COUNT == 0
```

Se `APT_CANDIDATE_VERSION != APPROVED_PACKAGE_VERSION` (por exemplo, após uma nova atualização de segurança em `resolute-security`), a instalação **falha fechado** até que a nova versão seja auditada e promovida formalmente no perfil de baseline.

---

## 4. Contas de Serviço

Nenhuma conta de serviço é criada manualmente por scripts ad-hoc; todas seguem gestão nativa dos pacotes e fronteiras de privilégio mínimo:

| Componente | Conta / Grupo | Gestão | Escopo de Privilégio |
| --- | --- | --- | --- |
| Unbound | `unbound:unbound` | `PACKAGE_MANAGED` (criada pelo pacote `unbound`) | Executa resolução recursiva, validação DNSSEC e leitura/escrita restrita em `/var/lib/unbound/root.key`. |
| `systemd-resolved` | `systemd-resolve` | `PACKAGE_MANAGED` (criada pelo pacote `systemd-resolved`) | Executa stub resolver em `127.0.0.53:53` e gerencia `/run/systemd/resolve/stub-resolv.conf`. |
| `nftables` | `root` / `ActionGate` | Carga administrativa controlada via `root` sob mediação do `ActionGate` | Aplica e audita exclusivamente `table inet arkhe_dns` a partir de `/etc/nftables.d/arkhe-dns.nft`, sem serviço daemon privilegiado extra. |

---

## 5. Portas e Interfaces

A superfície de rede do serviço DNS é fechada por padrão (*default-deny*):

### 5.1 Portas e Interfaces Permitidas

| Serviço / Fluxo | Endereço e Porta | Protocolo | Direção | Observação |
| --- | --- | --- | --- | --- |
| Stub `systemd-resolved` (IPv4) | `127.0.0.53:53` | UDP / TCP | Entrada local (loopback) | Ponto único de entrada para aplicativos via `/etc/resolv.conf`. |
| Stub `systemd-resolved` (IPv6, se ativo) | `::1:53` | UDP / TCP | Entrada local (loopback) | Permitido apenas em loopback; nunca em interface externa. |
| Resolver Unbound (IPv4) | `127.0.0.1:5335` | UDP / TCP | Entrada local (loopback) | Alvo exclusivo do `systemd-resolved` (`DNS=127.0.0.1:5335`). |
| Resolver Unbound (IPv6) | `::1:5335` | UDP / TCP | Entrada local (loopback) | Loopback IPv6 exclusivo do Unbound. |
| Consultas recursivas upstream | Porta destino `53` | UDP / TCP | Saída (egress) | Permitida **somente** para o UID `unbound` (`meta skuid "unbound"`). |

### 5.2 Portas Proibidas nesta Versão

| Porta / Protocolo | Classificação | Regra Normativa |
| --- | --- | --- |
| `53` externa (qualquer IP não-loopback, `0.0.0.0:53`, `[::]:53`) | **PROIBIDA** | Nenhum listener DNS pode escutar em interfaces externas; consultas de entrada na porta `53` externa são descartadas. |
| `853/TCP` (DoT — DNS over TLS) | **PROIBIDA nesta versão** | Não habilitada (`DNSOverTLS=no`, `ENCRYPTED_UPSTREAM=NOT_ENABLED`); bloqueada na política de egress DNS. |
| `443/TCP` (DoH listener local) | **PROIBIDA nesta versão** | Nenhum servidor/proxy DoH local pode ser exposto na porta `443`. |
| `853/UDP` (DoQ — DNS over QUIC) | **PROIBIDA nesta versão** | Não habilitada nesta versão; bloqueada na política de egress DNS. |

---

## 6. Arquivos e Permissões-Alvo

Nenhum destes arquivos foi criado ou alterado em host vivo (`PERMISSIONS=TARGETS_SPECIFIED`, `CONFIGURATION=SPECIFIED_DRAFT`):

<!-- BEGIN: DNS-IM-FILES -->
| Caminho | Tipo | Proprietário:Grupo | Permissão Alvo | Finalidade |
| --- | --- | --- | --- | --- |
| `/etc/unbound/` | Diretório | `root:unbound` | `0750` | Diretório raiz de configuração do Unbound. |
| `/etc/unbound/unbound.conf` | Arquivo | `root:unbound` | `0640` | Arquivo principal empacotado que inclui `/etc/unbound/unbound.conf.d/*.conf`. |
| `/etc/unbound/unbound.conf.d/` | Diretório | `root:unbound` | `0750` | Diretório de fragmentos declarativos do Unbound. |
| `/etc/unbound/unbound.conf.d/arkhe.conf` | Arquivo | `root:unbound` | `0640` | Configuração candidata Arkhe Linux em modo `LOCAL_RECURSIVE`. |
| `/var/lib/unbound/` | Diretório | `unbound:unbound` | `0750` | Estado persistente de âncora DNSSEC gerenciado pelo Unbound. |
| `/var/lib/unbound/root.key` | Arquivo | `unbound:unbound` | `0640` | Âncora de confiança raiz DNSSEC mantida por `unbound-anchor`. |
| `/etc/systemd/resolved.conf.d/` | Diretório | `root:root` | `0755` | Diretório de drop-ins do `systemd-resolved`. |
| `/etc/systemd/resolved.conf.d/arkhe-dns.conf` | Arquivo | `root:root` | `0644` | Drop-in candidato integrando `systemd-resolved` ao Unbound (`127.0.0.1:5335`). |
| `/etc/nftables.d/` | Diretório | `root:root` | `0750` | Diretório de regras modulares `nftables`. |
| `/etc/nftables.d/arkhe-dns.nft` | Arquivo | `root:root` | `0640` | Política candidata `table inet arkhe_dns` (sem `flush ruleset`). |
<!-- END: DNS-IM-FILES -->

---

## 7. Configuração Candidata do Unbound

Arquivo alvo: `/etc/unbound/unbound.conf.d/arkhe.conf` (`CONFIGURATION=SPECIFIED_DRAFT`, não implantado).

<!-- BEGIN: DNS-IM-UNBOUND-CONF -->
```conf
# Candidato normativo Arkhe Linux DNS Profile v0.1 — NÃO IMPLANTADO
server:
    interface: 127.0.0.1
    interface: ::1
    port: 5335
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes

    # Controle de acesso estrito ao loopback
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow

    # Validação DNSSEC única e endurecimento de protocolo
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-referral-path: no
    use-caps-for-id: yes
    qname-minimisation: yes
    aggressive-nsec: yes
    hide-identity: yes
    hide-version: yes

    # Restrições obrigatórias v0.1 (privacidade e previsibilidade)
    serve-expired: no
    log-queries: no
    log-replies: no
    verbosity: 1

    # Proteção contra rebinding de endereços privados
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: fd00::/8
    private-address: fe80::/10
```
<!-- END: DNS-IM-UNBOUND-CONF -->

### 7.1 Restrições Obrigatórias do Unbound

Referência normativa de diretivas: `https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html`

1. **Proibido encaminhar para `127.0.0.53`:** não pode existir `forward-zone` ou `forward-addr` apontando para `127.0.0.53`, evitando loop infinito com o stub `systemd-resolved`.
2. **Sem `serve-expired`:** `serve-expired: no` garante que registros expirados ou revogados nunca sejam servidos em degradação silenciosa.
3. **Sem `RPZ`:** nenhuma zona de resposta política (`rpz:`) é carregada nesta versão, mantendo resolução recursiva neutra e auditável.
4. **Sem `log-queries`:** `log-queries: no` e `log-replies: no` impedem a gravação persistente do histórico de consultas DNS de usuários.

---

## 8. Configuração Candidata do `systemd-resolved`

Arquivo alvo: `/etc/systemd/resolved.conf.d/arkhe-dns.conf` (`CONFIGURATION=SPECIFIED_DRAFT`, não implantado).

<!-- BEGIN: DNS-IM-RESOLVED-CONF -->
```ini
# Candidato normativo Arkhe Linux DNS Profile v0.1 — NÃO IMPLANTADO
[Resolve]
DNS=127.0.0.1:5335
FallbackDNS=
Domains=~.
DNSSEC=no
DNSOverTLS=no
MulticastDNS=no
LLMNR=no
DNSStubListener=yes
Cache=yes
```
<!-- END: DNS-IM-RESOLVED-CONF -->

### 8.1 Justificativa Arquitetural da Integração Stub + Unbound

Referência oficial de arquitetura stub local: `https://unbound.docs.nlnetlabs.nl/en/latest/use-cases/local-stub.html`

- `DNS=127.0.0.1:5335` e `Domains=~.` direcionam integralmente todas as consultas do host para o Unbound local em modo `LOCAL_RECURSIVE`.
- `FallbackDNS=` (explicitamente vazio) desativa qualquer fallback compilado para servidores DNS públicos externos.
- `DNSSEC=no` no `systemd-resolved` delega a validação DNSSEC **exclusivamente** ao Unbound (`DNSSEC_VALIDATOR=UNBOUND`), evitando dupla validação e falhas espúrias de compatibilidade.
- `DNSOverTLS=no`, `MulticastDNS=no` e `LLMNR=no` eliminam protocolos não autorizados nesta versão e vetores de spoofing em rede local.
- `DNSStubListener=yes` e `Cache=yes` mantêm compatibilidade transparente com aplicações POSIX/glibc em `127.0.0.53:53`.

### 8.2 Integração de `/etc/resolv.conf`

- O arquivo `/etc/resolv.conf` deve ser obrigatoriamente um link simbólico apontando para `/run/systemd/resolve/stub-resolv.conf`.
- É proibido manter `/etc/resolv.conf` como arquivo regular estático com endereços externos ou apontando diretamente para `/run/systemd/resolve/resolv.conf` (o que contornaria o stub `127.0.0.53`).

---

## 9. Isolamento `systemd` Proposto (`SERVICE_HARDENING=PROPOSED`)

Arquivo alvo: `/etc/systemd/system/unbound.service.d/arkhe-hardening.conf` (`SERVICE_HARDENING=PROPOSED`, não aplicado).

<!-- BEGIN: DNS-IM-SYSTEMD-DROPIN -->
```ini
# Drop-in incremental proposto — NÃO APLICADO
# Regra obrigatória: NÃO substituir User, Group, ExecStart,
# CapabilityBoundingSet ou RootDirectory sem inspeção prévia
# da unidade unbound.service empacotada no Ubuntu 26.04 LTS (Resolute).
[Service]
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
ReadWritePaths=/var/lib/unbound
```
<!-- END: DNS-IM-SYSTEMD-DROPIN -->

**Restrição crítica de compatibilidade:** este drop-in **não substitui** `User`, `Group`, `ExecStart`, `CapabilityBoundingSet` nem `RootDirectory` da unidade `unbound.service` original sem inspeção prévia via `systemctl cat unbound.service` na VM descartável do Ubuntu 26.04 LTS — Resolute, evitando quebra silenciosa de `chroot`, *capabilities* ou bootstrap de `root.key`.

---

## 10. Regras Candidatas `nftables` (`NFTABLES_POLICY=SPECIFIED_DRAFT`)

Arquivo alvo: `/etc/nftables.d/arkhe-dns.nft` (`NFTABLES_POLICY=SPECIFIED_DRAFT`, `NFTABLES_DEPLOYMENT=NOT_PERFORMED`).

<!-- BEGIN: DNS-IM-NFTABLES -->
```nft
# Política candidata Arkhe Linux DNS Profile v0.1 — NÃO IMPLANTADA
# Proibido usar flush ruleset neste arquivo.
table inet arkhe_dns {
    chain input {
        type filter hook input priority 0; policy accept;

        # Proíbe acesso externo à porta 53 e portas DNS locais fora do loopback
        iifname != "lo" tcp dport { 53, 853, 5335 } drop
        iifname != "lo" udp dport { 53, 853, 5335 } drop
    }

    chain output {
        type filter hook output priority 0; policy accept;

        # Permite tráfego DNS interno exclusivamente em loopback
        oifname "lo" tcp dport { 53, 5335 } accept
        oifname "lo" udp dport { 53, 5335 } accept

        # Permite saída DNS recursiva (porta 53) exclusivamente para o UID unbound
        meta skuid "unbound" udp dport 53 accept
        meta skuid "unbound" tcp dport 53 accept

        # Bloqueia egress direto porta 53 por qualquer outro usuário local
        udp dport 53 reject with icmpx type admin-prohibited
        tcp dport 53 reject with tcp reset

        # Bloqueia DoT (853/TCP) e DoQ (853/UDP) nesta versão v0.1
        tcp dport 853 reject with tcp reset
        udp dport 853 reject with icmpx type admin-prohibited
    }
}
```
<!-- END: DNS-IM-NFTABLES -->

### 10.1 Restrições e Limitações Explícitas da Camada `nftables`

1. **Sem `flush ruleset`:** o arquivo nunca limpa regras preexistentes do host; opera isoladamente na tabela `table inet arkhe_dns`.
2. **Identificação por UID:** o uso de `meta skuid "unbound"` pressupõe que o usuário `unbound` exista antes do carregamento da regra (Fase 11.2 anterior à Fase 11.3).
3. **Limitação explícita sobre DoH genérico em aplicativos:** esta política **não bloqueia DoH genérico em apps** (tráfego HTTPS na porta `443/TCP` de navegadores ou clientes que implementam resolução DoH própria), pois bloquear `443/TCP` indiscriminadamente interromperia todo tráfego HTTPS legítimo. Mitigação de DoH em aplicativos requer políticas de navegador/aplicativo ou governança de egress L7 em fase posterior.
4. **Limitação sobre IPv6 / dual-stack:** ambientes sem conectividade IPv6 externa devem validar tempo limite de fallback no Unbound durante os testes em VM descartável.

---

## 11. Plano Controlado de Instalação (`PACKAGE_INSTALLATION=NOT_PERFORMED`)

> **DECLARAÇÃO EXPLÍCITA DE NÃO EXECUÇÃO:** nenhum comando desta seção foi executado. Este plano é uma sequência normativa para execução futura **exclusivamente** em VM descartável baseada em snapshot auditado do **Ubuntu 26.04 LTS — Resolute** após autorização formal.

### 11.1 Pré-verificação de Snapshot, Repositório e Versões Candidatas

- Confirmar SO base (`Ubuntu 26.04 LTS — Resolute`), arquitetura `x86_64`, ausência de `apt-mark hold` e assinatura APT válida.
- Consultar `apt-cache policy unbound libunbound8 unbound-anchor systemd systemd-resolved nftables dnsutils bind9-dnsutils` e verificar estritamente `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION`.
- Capturar estado inicial de `/etc/resolv.conf`, `nft list ruleset` e portas abertas (`ss -tulnp`) para baseline de rollback.

### 11.2 Instalação Controlada de Pacotes e Inspeção de Unidades

- Instalar exclusivamente os pacotes aprovados do baseline da Seção 3 sem `--allow-unauthenticated` e sem `apt-mark hold`.
- Verificar criação das contas `unbound:unbound` e `systemd-resolve` (`PACKAGE_MANAGED`) e presença da âncora `/var/lib/unbound/root.key`.
- Inspecionar integralmente `systemctl cat unbound.service` antes de propor qualquer diretiva no drop-in `arkhe-hardening.conf`.

### 11.3 Aplicação de Configurações Candidatas, Permissões e Validação Estática

- Aplicar `/etc/unbound/unbound.conf.d/arkhe.conf`, `/etc/systemd/resolved.conf.d/arkhe-dns.conf`, `/etc/systemd/system/unbound.service.d/arkhe-hardening.conf` e `/etc/nftables.d/arkhe-dns.nft` com as permissões exatas da Seção 6.
- Executar validação sintática antes de ativação: `unbound-checkconf`, `nft -c -f /etc/nftables.d/arkhe-dns.nft` e `systemd-analyze verify unbound.service`.
- Confirmar `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`.

### 11.4 Ativação Supervisionada, Testes e Coleta de Evidências

- Recarregar `systemd` (`daemon-reload`), ativar `unbound.service`, reiniciar `systemd-resolved.service` e carregar `/etc/nftables.d/arkhe-dns.nft` sob janela de rollback monitorada.
- Executar integralmente `DNS-IM-AT-001..DNS-IM-AT-022` e `DNS-IM-NT-001..DNS-IM-NT-012`.
- Gerar os 16 arquivos JSON de evidência em `dns-installation-evidence/` (Seção 14) sem query logs completos e submeter à auditoria independente.

---

## 12. Testes de Aceitação (`DNS-IM-AT-001..DNS-IM-AT-022` — Todos `NOT_RUN`)

<!-- BEGIN: DNS-IM-ACCEPTANCE-TESTS -->
| ID Teste | Invariante | Cenário de Aceitação | Estado Atual |
| --- | --- | --- | --- |
| `DNS-IM-AT-001` | `DNS-IM-I06` | Confirmar `Ubuntu 26.04 LTS — Resolute` e arquitetura `x86_64` no host de teste. | `NOT_RUN` |
| `DNS-IM-AT-002` | `DNS-IM-I06` | Validar versões instaladas exatas: `unbound`, `libunbound8`, `unbound-anchor` (`1.24.2-1ubuntu2.4`). | `NOT_RUN` |
| `DNS-IM-AT-003` | `DNS-IM-I06` | Validar versões instaladas exatas: `systemd`, `systemd-resolved` (`259.5-0ubuntu3.4`) e `nftables` (`1.1.6-1`). | `NOT_RUN` |
| `DNS-IM-AT-004` | `DNS-IM-I07` | Confirmar `apt-mark showhold` vazio e `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION`. | `NOT_RUN` |
| `DNS-IM-AT-005` | `DNS-IM-I08` | Confirmar contas `unbound:unbound` e `systemd-resolve` gerenciadas por pacote e processo Unbound rodando como `unbound`. | `NOT_RUN` |
| `DNS-IM-AT-006` | `DNS-IM-I08` | Auditar proprietários e permissões de todos os 10 caminhos da Seção 6. | `NOT_RUN` |
| `DNS-IM-AT-007` | `DNS-IM-I09` | Validar sintaxe do Unbound com `unbound-checkconf` sem erros ou avisos críticos. | `NOT_RUN` |
| `DNS-IM-AT-008` | `DNS-IM-I01` | Verificar via `ss -tulnp` que o Unbound escuta exclusivamente em `127.0.0.1:5335` e `::1:5335`. | `NOT_RUN` |
| `DNS-IM-AT-009` | `DNS-IM-I01` | Verificar via `ss -tulnp` que `systemd-resolved` escuta apenas em `127.0.0.53:53` (e loopback). | `NOT_RUN` |
| `DNS-IM-AT-010` | `DNS-IM-I12` | Confirmar link simbólico `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`. | `NOT_RUN` |
| `DNS-IM-AT-011` | `DNS-IM-I03` | Confirmar via `resolvectl status` que `DNS=127.0.0.1:5335`, `Domains=~.`, `FallbackDNS=` vazio e `DNSSEC=no`. | `NOT_RUN` |
| `DNS-IM-AT-012` | `DNS-IM-I10` | Confirmar via `resolvectl status` que `DNSOverTLS=no`, `MulticastDNS=no` e `LLMNR=no`. | `NOT_RUN` |
| `DNS-IM-AT-013` | `DNS-IM-I02` | Consultar domínio válido assinado por DNSSEC via `dig @127.0.0.53` e confirmar flag `ad` e resposta `NOERROR`. | `NOT_RUN` |
| `DNS-IM-AT-014` | `DNS-IM-I02` | Consultar domínio com assinatura DNSSEC inválida (ex.: `dnssec-failed.org`) via `127.0.0.53` e confirmar retorno `SERVFAIL`. | `NOT_RUN` |
| `DNS-IM-AT-015` | `DNS-IM-I02` | Confirmar presença e validade da âncora `/var/lib/unbound/root.key` mantida por `unbound-anchor`. | `NOT_RUN` |
| `DNS-IM-AT-016` | `DNS-IM-I05` | Validar sintaxe de `/etc/nftables.d/arkhe-dns.nft` com `nft -c -f` e confirmar carregamento de `table inet arkhe_dns` sem afetar outras tabelas. | `NOT_RUN` |
| `DNS-IM-AT-017` | `DNS-IM-I04` | Confirmar resolução recursiva funcional pelo UID `unbound` atravessando a regra `meta skuid "unbound"` na porta `53`. | `NOT_RUN` |
| `DNS-IM-AT-018` | `DNS-IM-I11` | Confirmar carregamento do drop-in `/etc/systemd/system/unbound.service.d/arkhe-hardening.conf` via `systemd-analyze security unbound.service`. | `NOT_RUN` |
| `DNS-IM-AT-019` | `DNS-IM-I09` | Confirmar `serve-expired: no`, ausência de blocos `rpz:` e `log-queries: no` na configuração ativa. | `NOT_RUN` |
| `DNS-IM-AT-020` | `DNS-IM-I01` | Validar resolução IPv4 (`A`) e IPv6 (`AAAA`) e suporte TCP fallback (resposta grande > 512 bytes) via `127.0.0.53`. | `NOT_RUN` |
| `DNS-IM-AT-021` | `DNS-IM-I14` | Validar persistência limpa após reinício controlado de `unbound`, `systemd-resolved` e reboot completo da VM descartável. | `NOT_RUN` |
| `DNS-IM-AT-022` | `DNS-IM-I13` | Gerar e validar integridade estrutural de todos os 16 arquivos JSON em `dns-installation-evidence/` sem query logs completos. | `NOT_RUN` |
<!-- END: DNS-IM-ACCEPTANCE-TESTS -->

---

## 13. Testes Negativos (`DNS-IM-NT-001..DNS-IM-NT-012` — Todos `NOT_RUN`)

<!-- BEGIN: DNS-IM-NEGATIVE-TESTS -->
| ID Teste | Ameaça / Invariante | Cenário Negativo (Deve Falhar Fechado / Bloquear) | Estado Atual |
| --- | --- | --- | --- |
| `DNS-IM-NT-001` | `DNS-IM-TM-02` / `DNS-IM-I04` | Processo comum (UID distinto de `unbound`) tenta enviar `dig @1.1.1.1` UDP/TCP porta `53`; `nftables` deve rejeitar imediatamente. | `NOT_RUN` |
| `DNS-IM-NT-002` | `DNS-IM-TM-03` / `DNS-IM-I01` | Cliente externo na rede tenta consultar porta `53` ou `5335` do host; pacote deve ser descartado e nenhum socket externo deve existir. | `NOT_RUN` |
| `DNS-IM-NT-003` | `DNS-IM-TM-01` / `DNS-IM-I02` | Resposta DNSSEC adulterada/assinatura quebrada deve resultar em `SERVFAIL`, nunca em resposta aceita sem validação. | `NOT_RUN` |
| `DNS-IM-NT-004` | `DNS-IM-TM-04` / `DNS-IM-I03` | Inserção simulada de `forward-addr: 127.0.0.53` no Unbound deve ser rejeitada pelo validador de configuração antes de ativação. | `NOT_RUN` |
| `DNS-IM-NT-005` | `DNS-IM-TM-05` / `DNS-IM-I03` | Com Unbound parado deliberadamente, `systemd-resolved` deve retornar erro sem vazar consultas para `FallbackDNS` externo. | `NOT_RUN` |
| `DNS-IM-NT-006` | `DNS-IM-TM-06` / `DNS-IM-I10` | Sondas LLMNR (`5355`) e mDNS (`5353`) não devem ser respondidas pelo `systemd-resolved`. | `NOT_RUN` |
| `DNS-IM-NT-007` | `DNS-IM-TM-07` / `DNS-IM-I05` | Inserção simulada de `flush ruleset` em `/etc/nftables.d/arkhe-dns.nft` deve falhar o gate de auditoria antes do carregamento. | `NOT_RUN` |
| `DNS-IM-NT-008` | `DNS-IM-TM-08` / `DNS-IM-I08` | Permissão permissiva (`0666` ou `0777`) em `/etc/unbound/unbound.conf.d/arkhe.conf` ou `/var/lib/unbound/root.key` deve falhar a auditoria. | `NOT_RUN` |
| `DNS-IM-NT-009` | `DNS-IM-TM-09` / `DNS-IM-I07` | Versão candidata divergente (`APT_CANDIDATE_VERSION != APPROVED_PACKAGE_VERSION`) ou pacote em `apt-mark hold` deve abortar a instalação. | `NOT_RUN` |
| `DNS-IM-NT-010` | `DNS-IM-TM-10` / `DNS-IM-I09` | Habilitação simulada de `log-queries: yes`, `serve-expired: yes` ou bloco `rpz:` deve falhar a validação estática. | `NOT_RUN` |
| `DNS-IM-NT-011` | `DNS-IM-TM-12` / `DNS-IM-I10` | Tentativa de saída em `853/TCP` (DoT) ou `853/UDP` (DoQ) deve ser bloqueada por `table inet arkhe_dns`. | `NOT_RUN` |
| `DNS-IM-NT-012` | `DNS-IM-TM-11` / `DNS-IM-I02` | Alteração simulada de `DNSSEC=yes` no `systemd-resolved` ou remoção do link `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf` deve falhar a auditoria. | `NOT_RUN` |
<!-- END: DNS-IM-NEGATIVE-TESTS -->

---

## 14. Evidências de Instalação (`dns-installation-evidence/` — `EVIDENCE=NOT_GENERATED`)

Quando a execução em VM descartável for autorizada, o pacote de evidências será gravado em `dns-installation-evidence/` com exatamente **16 arquivos JSON** e metadados obrigatórios:

### 14.1 Metadados Obrigatórios em Todo Arquivo JSON

Cada um dos 16 arquivos JSON deve conter: `schema_version`, `profile_id` (`ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`), `generated_at_utc`, `host_fingerprint`, `os_release`, `target_arch` (`x86_64`), `execution_mode` (`DISPOSABLE_VM`), `command_executed`, `exit_code` e `sha256_of_payload`.

**Proibição explícita de privacidade:** é estritamente proibido incluir **query logs completos** (histórico integral de domínios consultados por usuários ou processos) em qualquer um dos 16 arquivos JSON ou anexos.

### 14.2 Catálogo dos 16 Arquivos JSON Obrigatórios

<!-- BEGIN: DNS-IM-EVIDENCE-FILES -->
| # | Arquivo em `dns-installation-evidence/` | Conteúdo Auditável Esperado |
| --- | --- | --- |
| 01 | `dns-installation-evidence/01-host-os-arch.json` | Identificação do SO (`Ubuntu 26.04 LTS — Resolute`), kernel e arquitetura `x86_64`. |
| 02 | `dns-installation-evidence/02-apt-policy-baseline.json` | Saída estruturada de `apt-cache policy`, verificação `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION` e `apt-mark showhold` vazio. |
| 03 | `dns-installation-evidence/03-installed-packages.json` | Versões instaladas via `dpkg-query` para `unbound`, `libunbound8`, `unbound-anchor`, `systemd`, `systemd-resolved`, `nftables`, `dnsutils`, `bind9-dnsutils`. |
| 04 | `dns-installation-evidence/04-service-accounts.json` | Auditoria das contas `unbound:unbound` e `systemd-resolve` e UIDs efetivos em execução. |
| 05 | `dns-installation-evidence/05-file-permissions.json` | Proprietário, grupo e permissões octais dos 10 caminhos listados na Seção 6. |
| 06 | `dns-installation-evidence/06-unbound-checkconf.json` | Resultado de `unbound-checkconf` e verificação negativa de `serve-expired`, `RPZ`, `log-queries` e `forward-addr: 127.0.0.53`. |
| 07 | `dns-installation-evidence/07-resolved-status.json` | Estado de `resolvectl status` (`127.0.0.1:5335`, `Domains=~.`, `FallbackDNS=`, `DNSSEC=no`, `DNSOverTLS=no`, `MulticastDNS=no`, `LLMNR=no`). |
| 08 | `dns-installation-evidence/08-resolv-conf-link.json` | Verificação de link simbólico `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`. |
| 09 | `dns-installation-evidence/09-systemd-hardening.json` | Inspeção de `systemctl cat unbound.service`, drop-in `arkhe-hardening.conf` e `systemd-analyze security`. |
| 10 | `dns-installation-evidence/10-listening-sockets.json` | Auditoria de `ss -tulnp` comprovando escuta restrita em loopback e ausência de portas `53`/`853`/`443` externas. |
| 11 | `dns-installation-evidence/11-nftables-ruleset.json` | Validação `nft -c -f` e resumo da tabela `table inet arkhe_dns` confirmando `meta skuid "unbound"` e ausência de `flush ruleset`. |
| 12 | `dns-installation-evidence/12-dnssec-validation.json` | Evidência agregada de `DNS-IM-AT-013`, `DNS-IM-AT-014` e validade de `/var/lib/unbound/root.key` (sem query logs completos). |
| 13 | `dns-installation-evidence/13-acceptance-suite-results.json` | Matriz consolidada de resultados de `DNS-IM-AT-001..DNS-IM-AT-022`. |
| 14 | `dns-installation-evidence/14-negative-suite-results.json` | Matriz consolidada de resultados de `DNS-IM-NT-001..DNS-IM-NT-012`. |
| 15 | `dns-installation-evidence/15-reboot-persistence.json` | Evidência de sobrevivência limpa após reboot da VM descartável (`DNS-IM-AT-021`). |
| 16 | `dns-installation-evidence/16-rollback-drill.json` | Evidência de execução bem-sucedida do procedimento de rollback controlado da Seção 15. |
<!-- END: DNS-IM-EVIDENCE-FILES -->

---

## 15. Atualização e Rollback

### 15.1 Procedimento Controlado de Atualização

1. **Avaliação de segurança:** novas versões em `resolute-security` são avaliadas primeiro em VM descartável antes de atualizar `APPROVED_PACKAGE_VERSION`.
2. **Proibição de deriva:** nenhuma atualização automática desassistida pode alterar `arkhe.conf`, `arkhe-dns.conf`, `arkhe-hardening.conf` ou `arkhe-dns.nft` sem reexecução de `DNS-IM-AT-001..022` e `DNS-IM-NT-001..012`.
3. **Preservação de `root.key`:** atualizações do pacote `unbound` preservam `/var/lib/unbound/root.key` sob gestão de `unbound-anchor`.

### 15.2 Procedimento Determinístico de Rollback

Em caso de falha em qualquer etapa de validação ou regressão de resolução DNS:

1. **Remover apenas a tabela isolada:** `nft delete table inet arkhe_dns` (nunca executar `flush ruleset`, preservando o restante do firewall do host).
2. **Reverter drop-ins de configuração:** remover `/etc/systemd/resolved.conf.d/arkhe-dns.conf`, `/etc/systemd/system/unbound.service.d/arkhe-hardening.conf` e `/etc/unbound/unbound.conf.d/arkhe.conf`.
3. **Restaurar serviços:** executar `systemctl daemon-reload`, reiniciar `systemd-resolved.service` e parar/desabilitar `unbound.service` se necessário.
4. **Restaurar baseline de `/etc/resolv.conf`:** confirmar integridade com o snapshot capturado na Fase 11.1 e registrar a reversão em `16-rollback-drill.json`.

---

## 16. Critérios de Congelamento (`FREEZE=NOT_AUTHORIZED`)

O congelamento deste perfil (`v0.1 -> FROZEN`) só pode ser autorizado após o cumprimento integral e auditável dos **12 critérios** abaixo:

<!-- BEGIN: DNS-IM-FREEZE-CRITERIA -->
| ID Critério | Descrição Objetiva do Critério de Congelamento | Estado Atual |
| --- | --- | --- |
| `DNS-IM-FC-01` | Snapshot oficial verificável do **Ubuntu 26.04 LTS — Resolute** (`x86_64`) disponibilizado e registrado. | `NOT_MET` |
| `DNS-IM-FC-02` | VM descartável isolada provisionada para execução limpa do plano da Seção 11. | `NOT_MET` |
| `DNS-IM-FC-03` | Verificação empírica de `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION` concluída sem `apt-mark hold`. | `NOT_MET` |
| `DNS-IM-FC-04` | Inspeção real da unidade `unbound.service` empacotada no Resolute validando compatibilidade do drop-in `arkhe-hardening.conf`. | `NOT_MET` |
| `DNS-IM-FC-05` | Todas as configurações candidatas (Unbound, `systemd-resolved`, `systemd` drop-in, `nftables`) validadas sem erros sintáticos em ambiente real. | `NOT_MET` |
| `DNS-IM-FC-06` | 100% dos testes de aceitação `DNS-IM-AT-001..DNS-IM-AT-022` executados e aprovados (`PASS`). | `NOT_MET` |
| `DNS-IM-FC-07` | 100% dos testes negativos `DNS-IM-NT-001..DNS-IM-NT-012` executados e aprovados (`PASS` em modo *fail-closed*). | `NOT_MET` |
| `DNS-IM-FC-08` | Validação DNSSEC positiva (`ad`) e negativa (`SERVFAIL`) comprovada empiricamente no Unbound com `DNSSEC=no` no `systemd-resolved`. | `NOT_MET` |
| `DNS-IM-FC-09` | Todos os 16 arquivos JSON de `dns-installation-evidence/` gerados com metadados completos e auditados quanto à ausência de query logs completos. | `NOT_MET` |
| `DNS-IM-FC-10` | Exercício de rollback completo (`16-rollback-drill.json`) executado sem `flush ruleset` e com restauração comprovada. | `NOT_MET` |
| `DNS-IM-FC-11` | Revisão independente de segurança confirmando fechamento das 12 ameaças (`DNS-IM-TM-01..DNS-IM-TM-12`) e das limitações de DoH em apps. | `NOT_MET` |
| `DNS-IM-FC-12` | Aprovação formal de governança autorizando transição de `IMPLEMENTATION_PROFILE_DRAFT` para baseline congelado e abertura de homologação. | `NOT_MET` |
<!-- END: DNS-IM-FREEZE-CRITERIA -->

---

## 17. Estado Final, Pontos de Atenção e Checklist de Auditoria

### 17.1 Estado Final Normativo (25 Chaves Obrigatórias)

<!-- BEGIN: DNS-IM-FINAL-STATE -->
```text
BASE_OS=UBUNTU_26.04_LTS
TARGET_ARCH=x86_64
UNBOUND_VERSION=1.24.2-1ubuntu2.4
SYSTEMD_RESOLVED_VERSION=259.5-0ubuntu3.4
NFTABLES_VERSION=1.1.6-1
PACKAGE_VERSIONS=REFERENCE_BASELINE
PACKAGE_INSTALLATION=NOT_PERFORMED
UNBOUND_ACCOUNT=PACKAGE_MANAGED
SYSTEMD_RESOLVED_ACCOUNT=PACKAGE_MANAGED
UNBOUND_LISTENER=127.0.0.1:5335
SYSTEMD_STUB=127.0.0.53:53
DNSSEC_VALIDATOR=UNBOUND
DNSSEC_TESTS=NOT_RUN
NFTABLES_POLICY=SPECIFIED_DRAFT
NFTABLES_DEPLOYMENT=NOT_PERFORMED
CONFIGURATION=SPECIFIED_DRAFT
PERMISSIONS=TARGETS_SPECIFIED
SERVICE_HARDENING=PROPOSED
SPLIT_DNS=OUT_OF_SCOPE
ENCRYPTED_UPSTREAM=NOT_ENABLED
TESTS=NOT_RUN
EVIDENCE=NOT_GENERATED
HOMOLOGATION=NOT_ESTABLISHED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: DNS-IM-FINAL-STATE -->

### 17.2 Pontos de Atenção Operacionais

- **Deriva de segurança no Resolute:** atualizações no canal `resolute-security` podem elevar `1.24.2-1ubuntu2.4` ou `259.5-0ubuntu3.4`; o gate `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION` exige atualização explícita e auditada deste perfil, nunca `apt-mark hold`.
- **Inspeção obrigatória de `unbound.service`:** o drop-in `arkhe-hardening.conf` permanece `PROPOSED` até inspeção real da unidade empacotada no Resolute para garantir que `ProtectSystem=strict` e `ReadWritePaths=/var/lib/unbound` não conflitem com `chroot` ou `unbound-anchor`.
- **DoH genérico em aplicativos:** a camada `nftables` bloqueia porta `53` direta e portas `853` (DoT/DoQ), mas **não bloqueia DoH genérico em apps** sobre `443/TCP`, exigindo governança complementar de navegador/L7.
- **Arquitetura ARM64:** fora de escopo neste artefato; exigirá perfil dedicado após congelamento e homologação de `x86_64`.

### 17.3 Checklist de Auditoria e Próximo Bloqueio Real

- [x] Especificação normativa completa (`Seções 1–17`) em `pt-BR` canônico, sem instalação de pacotes, sem criação de arquivos em `/etc/` e sem alteração de firewall/kernel.
- [x] Todas as 25 chaves de estado final preservadas em modo *fail-closed* (`IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`).
- [ ] **Próximo bloqueio real:** provisionar **snapshot Ubuntu Resolute** (`Ubuntu 26.04 LTS`, `x86_64`) + **VM descartável** isolada para executar a Seção 11, rodar `DNS-IM-AT-001..022` e `DNS-IM-NT-001..012`, e coletar os 16 arquivos JSON de `dns-installation-evidence/`.
