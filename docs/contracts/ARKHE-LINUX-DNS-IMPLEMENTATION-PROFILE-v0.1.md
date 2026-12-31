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
> - **Prevenção de bypass DoH:** `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`
> - **Implementação operacional:** NÃO AUTORIZADA
> - **Testes:** NÃO EXECUTADOS
> - **Homologação:** NÃO ESTABELECIDA
> - **Separação Epistêmica Estrita:** `SPECIFICATION=ACCEPTED ≠ IMPLEMENTATION_PROFILE=SPECIFIED_DRAFT ≠ PACKAGE_INSTALLATION ≠ CONFIGURATION_DEPLOYMENT ≠ HOMOLOGATION`

---

## 1. Escopo, Arquitetura e Não Objetivos

Este documento especifica o perfil normativo e *fail-closed* **`ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`** para a pilha de resolução DNS local do Arkhe Linux sobre **Ubuntu 26.04 LTS — Resolute** (`x86_64`), combinando **Unbound** em modo `LOCAL_RECURSIVE` como validador DNSSEC único, **`systemd-resolved`** como stub local de integração de aplicativos e **`nftables`** para contenção de tráfego DNS de saída.

### 1.1 Escopo Normativo

- Definir a matriz de pacotes candidatos de referência (`PACKAGE_VERSIONS=REFERENCE_CANDIDATES`), regras de snapshot APT único e política de aprovação para `unbound`, `libunbound8`, `unbound-anchor`, `systemd`, `systemd-resolved`, `nftables`, `bind9-dnsutils` e `ldnsutils`.
- Especificar identidade, capacidades de menor privilégio e sandbox `systemd` candidato (`arkhe-hardening.conf`), com comparação obrigatória contra a unidade empacotada e o perfil AppArmor antes da adoção.
- Especificar portas, interfaces, arquivos, permissões-alvo, configuração Unbound com anti-loop endurecido, bootstrap de trust-anchor e manutenção RFC 5011, integração `systemd-resolved`, isolamento de zonas privadas VPN (`PRIVATE_ZONE`, `VPN_DNS_ADDRESS`, `VPN_INTERFACE`), política `nftables` sem `flush ruleset` e sem bloqueio genérico de `tcp dport 443`, privacidade e esquema do Evidence Ledger.
- Estabelecer invariantes iniciais (`DNS-I01..DNS-I07`), invariantes de implementação (`DNS-IM-I01..DNS-IM-I12`), 9 ameaças principais (`DNS-IM-TM-01..DNS-IM-TM-09`), vetores de verificação `12.1–12.7`, suíte de aceitação `DNS-IM-AT-001..DNS-IM-AT-024` (`NOT_RUN`), pacote de evidências com 14 itens, bloqueios `DNS-IM-B01..DNS-IM-B15` e estado final normativo *fail-closed*.

### 1.2 Não Objetivos Explícitos (Fora de Escopo na Versão 0.1)

Enquanto este perfil permanecer em `IMPLEMENTATION_PROFILE=SPECIFIED_DRAFT`, são estritamente **fora de escopo** e **não autorizados**:

1. **Sem implantação em máquina:** nenhuma máquina física, container ou VM de produção é modificada por este artefato (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`).
2. **Sem instalação ou atualização de pacotes:** nenhum comando `apt`, `dpkg` ou equivalente foi ou pode ser executado a partir deste documento isolado (`PACKAGE_INSTALLATION=NOT_PERFORMED`).
3. **Sem alteração de firewall:** nenhuma regra `nftables` foi carregada em kernel vivo.
4. **Sem DoT/DoH/DoQ upstream:** transporte criptografado upstream (`DNS over TLS`, `DNS over HTTPS`, `DNS over QUIC`) não está habilitado nesta versão; bloqueio genérico de `tcp dport 443` é expressamente proibido (`DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`).
5. **Sem servidor autoritativo:** o Unbound opera exclusivamente em modo `LOCAL_RECURSIVE` em loopback, nunca como servidor autoritativo público.
6. **Sem recursão pública para zonas privadas:** quando zonas privadas via VPN forem declaradas na implantação (Seção 9), a resolução permanece isolada à interface VPN com `FALLBACK=NONE`, sem vazamento para recursão pública.
7. **Sem geração de ISO ou alteração de kernel:** nenhuma imagem `.iso`, parâmetro de compilação, módulo ou patch de kernel Linux é alterado por este perfil.

### 1.3 Referências Cruzadas aos Contratos DNS Irmãos e Schema Canônico

Este perfil integra diretamente a cadeia normativa de DNS do Arkhe Linux no repositório `rafael-arkhe/arkhe-os` e referencia de forma bidirecional os 4 contratos irmãos e a fonte única de verdade de schemas JSON Draft 2020-12:

<!-- BEGIN: DNS-IM-CROSS-REFERENCES -->
| ID Relação | Artefato Normativo Canônico | Caminho no Repositório | Vínculo Normativo |
| --- | --- | --- | --- |
| `XREF-IM-01` | `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md` | Define o catálogo de protocolos DNS, a arquitetura de resolução segura, a proibição de exposição externa e as regras de DNSSEC e Split DNS herdadas por este perfil. |
| `XREF-IM-02` | `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md` | Define o plano de validação em VM descartável (`arkhe-dns-validation-01`), o preflight `DNS-IM-AT-000`, a matriz de 37 testes (`DNS-IM-AT-000..024`, `DNS-IM-NT-001..012`), o manifesto `manifest.json v0.1` e o algoritmo `VALIDATION_PASS`. |
| `XREF-IM-03` | `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md` | Define o inventário determinístico da topologia de rede do host (interfaces, DHCP, VPNs, proxies, namespaces/containers e listeners locais) como pré-requisito *fail-closed* antes de qualquer política de egresso. |
| `XREF-IM-04` | `ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md` | Define a governança normativa de egresso DNS por protocolo (`UDP/TCP 53`, `TCP 853`, `UDP 853`, `TCP/UDP 443` via proxy/ACL explícita), proibição de `flush ruleset` e de bloqueio cego de `tcp dport 443`. |
| `XREF-IM-05` | `ARKHE-LINUX-DNS-SCHEMAS-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-SCHEMAS-v0.1.schema.json` | Fonte única de verdade em JSON Schema Draft 2020-12 (`additionalProperties: false`) consolidando `#/$defs/DNSValidationManifest`, `#/$defs/DNSHostNetworkInventory` e `#/$defs/DNSEgressPolicyProposal`. |
<!-- END: DNS-IM-CROSS-REFERENCES -->

---

## 2. Invariantes Normativos e Matriz de Ameaças

### 2.1 Invariantes Fundacionais de DNS (`DNS-I01..DNS-I07`)

Os **7 invariantes fundacionais** abaixo estabelecem o contrato base herdado da especificação de serviço DNS do Arkhe Linux (`SPECIFICATION=ACCEPTED`):

<!-- BEGIN: DNS-FOUNDATIONAL-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `DNS-I01` | Resolução Local Única e Determinística | Toda resolução DNS do host converge por um caminho único e auditável (`aplicação -> systemd-resolved -> Unbound`). | Qualquer caminho paralelo não declarado ou resolução direta fora do resolver local viola o invariante. |
| `DNS-I02` | Integridade Criptográfica DNSSEC Obrigatória | A validação DNSSEC é obrigatória e em modo estrito (`val-permissive-mode: no`) no validador único, sem degradação silenciosa. | Aceitação de resposta DNSSEC inválida ou desabilitação silenciosa da validação bloqueia homologação. |
| `DNS-I03` | Proibição de Exposição Externa | Nenhum serviço DNS local aceita consultas oriundas de interfaces externas ou opera como *open resolver*. | Bind em interface externa ou ausência de filtro de entrada viola o invariante. |
| `DNS-I04` | Separação de Privilégios | O daemon de resolução executa sem privilégios de `root` e sem capacidades de rede desnecessárias. | Execução como `root` ou concessão de `CAP_NET_ADMIN`/`CAP_SYS_ADMIN` viola o invariante. |
| `DNS-I05` | Isolamento de Zonas Privadas | Consultas de zonas privadas nunca podem vazar para servidores recursivos públicos em indisponibilidade de VPN. | Qualquer fallback público para sufixo privado viola o invariante. |
| `DNS-I06` | Contenção de Egress sem Danos Colaterais | A contenção de saída DNS no firewall restringe porta `53` e `853` sem usar `flush ruleset` e sem bloquear genericamente `tcp dport 443`. | Limpeza global do firewall ou bloqueio genérico de `443/TCP` invalida a política. |
| `DNS-I07` | Privacidade por Padrão e Disciplina Epistêmica | FQDNs completos são proibidos por padrão no Evidence Ledger, e nenhuma trava de estado pode ser promovida sem evidência empírica real. | Vazamento de FQDN padrão ou promoção prematura de trava falha a verificação. |
<!-- END: DNS-FOUNDATIONAL-INVARIANTS -->

### 2.2 Invariantes de Implementação (`DNS-IM-I01..DNS-IM-I12`)

Todo artefato, configuração candidata, procedimento de instalação futuro e verificação operacional deve satisfazer simultaneamente os **12 invariantes de implementação** abaixo em modo *fail-closed*:

<!-- BEGIN: DNS-IM-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `DNS-IM-I01` | Matriz de Pacotes e Snapshot APT Único | Todos os pacotes da Seção 3 (`unbound`, `libunbound8`, `unbound-anchor`, `systemd`, `systemd-resolved`, `nftables`, `bind9-dnsutils`, `ldnsutils`) provêm de um único snapshot APT auditado do Ubuntu 26.04 LTS — Resolute, sem mistura de snapshots nem substituição por binário upstream sem decisão separada de proveniência/patching. | Mistura de snapshots APT, divergência de versão não aprovada, uso de `apt-mark hold` ou binário upstream não decidido bloqueia a instalação. |
| `DNS-IM-I02` | Identidade e Menor Privilégio do Unbound e Stub | O Unbound executa como `SERVICE=unbound.service`, `USER=unbound`, `GROUP=unbound`, `PRIVILEGE=UNPRIVILEGED`, `LISTEN_PORT=5335`, com `CAP_NET_BIND_SERVICE=NOT_REQUIRED`, `CAP_NET_ADMIN=NOT_REQUIRED`, `CAP_SYS_ADMIN=NOT_REQUIRED` e `CAP_NET_RAW=NOT_GRANTED_BY_DEFAULT`; o `systemd-resolved` mantém `USER=PACKAGE_MANAGED`, `GROUP=PACKAGE_MANAGED` e `CAPABILITIES=PACKAGE_MANAGED`. | Qualquer elevação de privilégio, capacidade proibida ou alteração ad-hoc de conta gerenciada por pacote viola o invariante. |
| `DNS-IM-I03` | Compatibilidade Prévia de Sandbox e AppArmor | O drop-in candidato `arkhe-hardening.conf` deve ser comparado com a unidade `unbound.service` empacotada e com o perfil AppArmor da distribuição antes de ser adotado. | Adoção cega de sandbox sem comparação prévia com unidade empacotada e perfil AppArmor bloqueia o gate. |
| `DNS-IM-I04` | Escuta Estrita em Loopback e Integração Stub | O Unbound escuta exclusivamente em `127.0.0.1:5335` e `::1:5335`, o `systemd-resolved` escuta apenas em `127.0.0.53:53` (e loopback), `/etc/resolv.conf` aponta para `/run/systemd/resolve/stub-resolv.conf`, e `FallbackDNS=` permanece vazio. | Bind externo, `/etc/resolv.conf` fora do stub-resolv ou fallback externo ativo viola o invariante. |
| `DNS-IM-I05` | Anti-Loop Endurecido no Unbound | A configuração Unbound exige `qname-minimisation-strict: no`, `val-permissive-mode: no` e `do-not-query-localhost: yes` (defesa em profundidade, não prova isolada), proibindo explicitamente `forward-zone` para `name: "."` em `LOCAL_RECURSIVE` e qualquer upstream apontando para `127.0.0.53`, `127.0.0.1`, `::1` ou listener local. | Presença de `forward-zone` para `.`, upstream local/loopback ou ausência de diretiva obrigatória falha validação estática. |
| `DNS-IM-I06` | Validação DNSSEC Única e Restrições de Privacidade no Unbound | A validação DNSSEC ocorre exclusivamente no Unbound (`DNSSEC=no` no `systemd-resolved`), com `serve-expired: no`, sem blocos `rpz:` e com `log-queries: no` e `log-replies: no`. | Dupla validação DNSSEC, `serve-expired: yes`, `rpz:` ou `log-queries: yes` viola o invariante. |
| `DNS-IM-I07` | Bootstrap Autenticado de Trust-Anchor e RFC 5011 | A âncora inicial é obtida obrigatoriamente via pacote Ubuntu ou pacote assinado Arkhe (nunca download não autenticado no primeiro boot), registrada no manifesto de 9 campos da Seção 7; a manutenção via RFC 5011 preserva a última âncora válida em falha de atualização e emite erro operacional explícito. | Download não autenticado no primeiro boot, omissão de campo no manifesto ou perda silenciosa da âncora válida bloqueia homologação. |
| `DNS-IM-I08` | Isolamento Fail-Closed de Zonas Privadas VPN | Zonas privadas configuradas via `PRIVATE_ZONE`, `VPN_DNS_ADDRESS` e `VPN_INTERFACE` exigem `forward-first: no` vinculado à interface VPN no firewall; em indisponibilidade da VPN impõem `PRIVATE_ZONE_QUERY=FAILED`, `PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED` e `FALLBACK=NONE`. | Habilitação de `forward-first: yes` ou recursão pública para sufixo privado viola o invariante. |
| `DNS-IM-I09` | Contenção `nftables` por UID Numérico sem `flush ruleset` | O fragmento `nftables` usa `UNBOUND_UID` numérico, `VPN_IFACE`, `VPN_DNS`, `oifname "lo" accept`, `meta skuid` para `UNBOUND_UID` em `udp/tcp dport 53 accept`, `tcp dport 853 reject`, `udp/tcp dport 53 reject`, e proíbe estritamente `flush ruleset`. | Ocorrência de `flush ruleset`, ausência de restrição por `UNBOUND_UID` numérico ou abertura irrestrita da porta `53` falha o gate. |
| `DNS-IM-I10` | Proibição de Bloqueio Genérico de `tcp dport 443` e Honestidade DoH | É estritamente proibido bloquear genericamente `tcp dport 443` no `nftables`; prevenção de bypass DoH exige estratégia explícita de egress/proxy/política de aplicação, ou deve reportar `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`. | Regra bloqueando `tcp dport 443` no `nftables` ou alegação falsa de prevenção DoH sem estratégia L7 viola o invariante. |
| `DNS-IM-I11` | Evidence Ledger sem FQDNs Completos, HMAC-SHA-256 e Exceção Forense | O Evidence Ledger registra apenas os 11 campos permitidos da Seção 11 (proibindo FQDNs completos por padrão), usa pseudonimização `HMAC-SHA-256(rotating_secret, canonical_fqdn)` com segredo fora do Ledger e rotação versionada, e condiciona qualquer exceção forense aos 6 requisitos obrigatórios com revogação/expiração automática. | Gravação padrão de FQDN completo, segredo dentro do Ledger ou exceção forense sem expiração/revogação automática invalida o pacote. |
| `DNS-IM-I12` | Governança de Bloqueios e Travas Epistêmicas Fail-Closed | Todos os 24 testes (`DNS-IM-AT-001..DNS-IM-AT-024`) permanecem `NOT_RUN`, os 15 bloqueios (`DNS-IM-B01..DNS-IM-B15`) permanecem rastreados e as 12 chaves de estado final da Seção 13 permanecem imutáveis até evidência empírica real. | Promoção prematura de instalação, implantação, prevenção DoH, testes, evidências, homologação, implementação ou congelamento falha a suíte consumidora. |
<!-- END: DNS-IM-INVARIANTS -->

### 2.3 Matriz de Ameaças Principais (`DNS-IM-TM-01..DNS-IM-TM-09`)

A matriz abaixo enumera as **9 ameaças principais** governadas por este perfil, com consequência operacional e mecanismo de enforcement:

<!-- BEGIN: DNS-IM-THREAT-MODEL -->
| ID Ameaça | Vetor / Ameaça | Consequência se Explorada | Enforcement Normativo |
| --- | --- | --- | --- |
| `DNS-IM-TM-01` | Envenenamento de cache DNS (*cache poisoning*) e resposta forjada upstream | Redirecionamento silencioso de tráfego ou falsificação de registros DNS. | Validação DNSSEC estrita no Unbound (`val-permissive-mode: no`, `harden-glue`, `harden-dnssec-stripped`, `use-caps-for-id`, `DNS-IM-I05`, `DNS-IM-I06`). |
| `DNS-IM-TM-02` | Evasão do resolver local (processo local enviando UDP/TCP `53` ou DoT/DoQ `853` direto para internet) | Contorno de DNSSEC, vazamento de consultas e bypass de política local. | Fragmento `nftables` em `table inet arkhe_dns` restringindo saída porta `53` a `UNBOUND_UID` numérico, rejeitando `tcp dport 853` e rejeitando `udp/tcp dport 53` para demais UIDs (`DNS-IM-I09`). |
| `DNS-IM-TM-03` | Exposição externa de resolver recursivo (*open resolver* / amplificação DDoS) | Abuso do host em amplificação DNS e exfiltração de cache local. | Escuta exclusiva em loopback (`127.0.0.1:5335`, `::1:5335`, `127.0.0.53:53`), `access-control` restrito a loopback e descarte de entrada externa (`DNS-IM-I04`). |
| `DNS-IM-TM-04` | Loop infinito de resolução entre `systemd-resolved` e Unbound | Esgotamento de CPU/sockets e negação de serviço total da resolução local. | Anti-loop endurecido: `do-not-query-localhost: yes` (defesa em profundidade), proibição de `forward-zone` para `name: "."` em `LOCAL_RECURSIVE` e proibição de upstream em `127.0.0.53`, `127.0.0.1`, `::1` ou listener local (`DNS-IM-I05`). |
| `DNS-IM-TM-05` | Bypass via `FallbackDNS`, LLMNR ou mDNS na rede local | Envio silencioso de consultas a resolvers externos ou sequestro de nomes na LAN. | `FallbackDNS=` vazio, `Domains=~.`, `DNSSEC=no`, `DNSOverTLS=no`, `MulticastDNS=no` e `LLMNR=no` no `systemd-resolved`, mais link `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf` (`DNS-IM-I04`, `DNS-IM-I06`). |
| `DNS-IM-TM-06` | Vazamento de consultas de zonas privadas VPN para recursão pública | Exposição de nomes internos corporativos/privados na internet pública durante queda de VPN. | Isolamento estrito com `PRIVATE_ZONE`, `VPN_DNS_ADDRESS`, `VPN_INTERFACE`, `forward-first: no` vinculado à interface VPN no firewall e modo `PRIVATE_ZONE_QUERY=FAILED`, `PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED`, `FALLBACK=NONE` (`DNS-IM-I08`). |
| `DNS-IM-TM-07` | Destruição global do firewall (`flush ruleset`), quebra de HTTPS por bloqueio genérico de `443` ou bypass DoH não declarado | Perda abrupta da postura de firewall, indisponibilidade de HTTPS ou falsa sensação de contenção DoH. | Proibição absoluta de `flush ruleset`, proibição de bloqueio genérico de `tcp dport 443` e exigência de estratégia L7/egress/proxy/aplicação para DoH ou reporte honesto `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` (`DNS-IM-I09`, `DNS-IM-I10`). |
| `DNS-IM-TM-08` | Comprometimento de bootstrap da âncora DNSSEC, deriva de snapshot APT ou escalonamento de privilégio | Aceitação de âncora falsificada no primeiro boot, perda de patches de segurança ou execução privilegiada do daemon. | Âncora inicial apenas por pacote Ubuntu ou pacote assinado Arkhe com manifesto de 9 campos, RFC 5011 preservando última âncora válida, snapshot APT único sem mistura/binário upstream e capacidades mínimas + comparação prévia de sandbox/AppArmor (`DNS-IM-I01`, `DNS-IM-I02`, `DNS-IM-I03`, `DNS-IM-I07`). |
| `DNS-IM-TM-09` | Exposição de histórico de navegação e FQDNs completos em logs ou Evidence Ledger | Vazamento de metadados sensíveis de usuários e correlação indevida em auditorias. | `log-queries: no`, proibição padrão de FQDNs completos no Evidence Ledger (apenas 11 campos permitidos), pseudonimização `HMAC-SHA-256(rotating_secret, canonical_fqdn)` com segredo fora do Ledger e exceção forense com 6 requisitos e revogação/expiração automática (`DNS-IM-I06`, `DNS-IM-I11`). |
<!-- END: DNS-IM-THREAT-MODEL -->

---

## 3. Matriz de Pacotes de Referência (`Ubuntu 26.04 LTS — Resolute`) e Política de Versionamento

### 3.1 Pacotes Candidatos de Referência (`x86_64`)

Todos os pacotes abaixo compõem a matriz de candidatos de referência (`PACKAGE_VERSIONS=REFERENCE_CANDIDATES`, `PACKAGE_INSTALLATION=NOT_PERFORMED`):

<!-- BEGIN: DNS-IM-PACKAGES -->
| Pacote | Versão Candidata de Referência | Canal / Origem | Função no Perfil |
| --- | --- | --- | --- |
| `unbound` | `1.24.2-1ubuntu2.4` | Ubuntu 26.04 LTS (`resolute-security`) | Resolver recursivo local e validador DNSSEC único. |
| `libunbound8` | `mesma fonte, binário exato a resolver` | Ubuntu 26.04 LTS (`resolute-security` — fonte `1.24.2-1ubuntu2.4`) | Biblioteca compartilhada vinculada à mesma fonte do pacote `unbound`. |
| `unbound-anchor` | `mesmo snapshot APT` | Ubuntu 26.04 LTS (`resolute-security` — mesmo snapshot APT) | Bootstrap autenticado e manutenção RFC 5011 da âncora `/var/lib/unbound/root.key`. |
| `systemd` | `259.9-0ubuntu0.1` | Ubuntu 26.04 LTS (`resolute-updates`) | Gerenciador de serviços, unidades e sandbox declarativo (`arkhe-hardening.conf`). |
| `systemd-resolved` | `259.9-0ubuntu0.1` | Ubuntu 26.04 LTS (`resolute-updates` — pareado com `systemd`) | Stub resolver local (`127.0.0.53:53`) e integração com `/etc/resolv.conf`. |
| `nftables` | `1.1.6-1` | Ubuntu 26.04 LTS (`resolute`) | Firewall de contenção de saída DNS (`table inet arkhe_dns`). |
| `bind9-dnsutils` | `mesmo snapshot APT (dig e delv)` | Ubuntu 26.04 LTS (`resolute`) | Fornece `dig` e `delv` para verificação DNSSEC e testes de aceitação futuros. |
| `ldnsutils` | `mesmo snapshot APT (drill)` | Ubuntu 26.04 LTS (`resolute`) | Fornece `drill` para diagnóstico independente de cadeia DNSSEC e rastreamento. |
<!-- END: DNS-IM-PACKAGES -->

### 3.2 Proibição de Mistura de Snapshots APT e de Substituição por Binário Upstream

- **Referência de pacote Ubuntu:** `https://packages.ubuntu.com/unbound`
- **Referência upstream NLnet Labs (informativa):** `https://www.nlnetlabs.nl/projects/unbound/download/`

**Regra normativa de integridade de empacotamento:**

1. **Proibição de mistura de snapshots APT:** todos os pacotes instalados em uma mesma janela devem ser resolvidos a partir de um **único snapshot APT** consistente do Ubuntu 26.04 LTS — Resolute (incluindo `resolute`, `resolute-updates` e `resolute-security` congelados no mesmo instante de snapshot), evitando divergência entre `unbound`, `libunbound8`, `unbound-anchor`, `systemd`, `systemd-resolved`, `nftables`, `bind9-dnsutils` e `ldnsutils`.
2. **Proibição de substituição por binário upstream sem decisão separada:** não se deve substituir o pacote da distribuição pelo binário upstream compilado manualmente sem decisão separada e formal de proveniência/patching (cobrindo assinatura, rastreabilidade de CVEs, ABI de `libunbound8`, unidade `unbound.service` e perfil AppArmor).
3. **Proibição de `apt-mark hold`:** é estritamente proibido utilizar `apt-mark hold` para congelar pacotes de segurança; o controle de versões ocorre via snapshot APT auditado e regra determinística `APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION`.

```text
APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION
AND APT_SNAPSHOT_ID == APPROVED_SINGLE_SNAPSHOT
AND APT_SIGNATURE_VERIFIED == TRUE
AND APT_MARK_HOLD_COUNT == 0
```

---

## 4. Identidade, Capacidades e Sandbox `systemd` Candidato

Nenhuma conta de serviço é criada manualmente por scripts ad-hoc; todas seguem gestão nativa dos pacotes e fronteiras explícitas de menor privilégio:

### 4.1 Contrato de Identidade e Capacidades (`unbound` e `systemd-resolved`)

<!-- BEGIN: DNS-IM-IDENTITY-CAPS -->
```text
# Unbound (porta não privilegiada 5335 — sem privilégios de root)
SERVICE=unbound.service
USER=unbound
GROUP=unbound
PRIVILEGE=UNPRIVILEGED
LISTEN_PORT=5335
CAP_NET_BIND_SERVICE=NOT_REQUIRED
CAP_NET_ADMIN=NOT_REQUIRED
CAP_SYS_ADMIN=NOT_REQUIRED
CAP_NET_RAW=NOT_GRANTED_BY_DEFAULT

# systemd-resolved (identidade e capacidades gerenciadas pelo pacote da distribuição)
SYSTEMD_RESOLVED_SERVICE=systemd-resolved.service
USER=PACKAGE_MANAGED
GROUP=PACKAGE_MANAGED
CAPABILITIES=PACKAGE_MANAGED
```
<!-- END: DNS-IM-IDENTITY-CAPS -->

- **Unbound:** como o daemon escuta exclusivamente em porta não privilegiada (`LISTEN_PORT=5335`), `CAP_NET_BIND_SERVICE=NOT_REQUIRED`; capacidades administrativas e de socket bruto permanecem desnecessárias ou negadas por padrão (`CAP_NET_ADMIN=NOT_REQUIRED`, `CAP_SYS_ADMIN=NOT_REQUIRED`, `CAP_NET_RAW=NOT_GRANTED_BY_DEFAULT`).
- **`systemd-resolved`:** mantém estritamente `USER=PACKAGE_MANAGED`, `GROUP=PACKAGE_MANAGED` e `CAPABILITIES=PACKAGE_MANAGED`, sem alteração manual de usuário ou capacidades fora do empacotamento oficial `259.9-0ubuntu0.1`.
- **`nftables`:** carga administrativa controlada via `root` sob mediação do `ActionGate`, aplicando exclusivamente `table inet arkhe_dns` sem daemon privilegiado adicional.

### 4.2 Sandbox `systemd` Candidato (`arkhe-hardening.conf`)

Arquivo alvo candidato: `/etc/systemd/system/unbound.service.d/arkhe-hardening.conf` (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`).

<!-- BEGIN: DNS-IM-SYSTEMD-DROPIN -->
```ini
# Drop-in incremental candidato — NÃO APLICADO
# Regra obrigatória: comparar integralmente com a unidade unbound.service
# empacotada e com o perfil AppArmor no Ubuntu 26.04 LTS (Resolute) antes de adotar.
# NÃO sobrescrever User, Group, ExecStart, CapabilityBoundingSet ou RootDirectory
# sem comparação prévia verificada.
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

**Regra obrigatória antes da adoção:** o sandbox `systemd` candidato (`arkhe-hardening.conf`) deve ser comparado previamente com a unidade `unbound.service` empacotada (`systemctl cat unbound.service`) e com o perfil AppArmor ativo da distribuição antes de ser adotado, garantindo ausência de conflito com `chroot`, caminhos de `root.key`, capacidades ou confinamento AppArmor.

---

## 5. Portas, Interfaces, Arquivos e Permissões-Alvo

### 5.1 Portas e Interfaces Permitidas e Proibidas

| Serviço / Fluxo | Endereço e Porta | Protocolo | Direção | Regra Normativa |
| --- | --- | --- | --- | --- |
| Stub `systemd-resolved` (IPv4) | `127.0.0.53:53` | UDP / TCP | Entrada local (loopback) | Ponto único de entrada para aplicativos via `/etc/resolv.conf`. |
| Stub `systemd-resolved` (IPv6, se ativo) | `::1:53` | UDP / TCP | Entrada local (loopback) | Permitido apenas em loopback; nunca em interface externa. |
| Resolver Unbound (IPv4) | `127.0.0.1:5335` | UDP / TCP | Entrada local (loopback) | Alvo exclusivo do `systemd-resolved` (`DNS=127.0.0.1:5335`). |
| Resolver Unbound (IPv6) | `::1:5335` | UDP / TCP | Entrada local (loopback) | Loopback IPv6 exclusivo do Unbound. |
| Consultas recursivas upstream | Porta destino `53` | UDP / TCP | Saída (egress) | Permitida exclusivamente para `UNBOUND_UID` numérico (`nftables`). |
| Entrada externa `53` / `5335` / `853` | Qualquer IP não-loopback | UDP / TCP | Entrada externa | **PROIBIDA** (descartada em `input`). |
| Saída DoT / DoQ (`853`) | Porta destino `853` | TCP / UDP | Saída (egress) | **PROIBIDA nesta versão** (`tcp dport 853 reject`, `udp dport 853 reject`). |
| Listener local DoH (`443`) | Qualquer interface | TCP | Entrada | **PROIBIDA nesta versão** (sem listener DoH local; proibido bloquear `tcp dport 443` genericamente na saída). |

### 5.2 Arquivos e Permissões-Alvo

Nenhum destes arquivos foi criado ou alterado em host vivo (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`):

<!-- BEGIN: DNS-IM-FILES -->
| Caminho | Tipo | Proprietário:Grupo | Permissão Alvo | Finalidade |
| --- | --- | --- | --- | --- |
| `/etc/unbound/` | Diretório | `root:unbound` | `0750` | Diretório raiz de configuração do Unbound. |
| `/etc/unbound/unbound.conf` | Arquivo | `root:unbound` | `0640` | Arquivo principal empacotado que inclui `/etc/unbound/unbound.conf.d/*.conf`. |
| `/etc/unbound/unbound.conf.d/` | Diretório | `root:unbound` | `0750` | Diretório de fragmentos declarativos do Unbound. |
| `/etc/unbound/unbound.conf.d/arkhe.conf` | Arquivo | `root:unbound` | `0640` | Configuração candidata Arkhe Linux em modo `LOCAL_RECURSIVE`. |
| `/var/lib/unbound/` | Diretório | `unbound:unbound` | `0750` | Estado persistente da âncora DNSSEC mantido pelo Unbound. |
| `/var/lib/unbound/root.key` | Arquivo | `unbound:unbound` | `0640` | Âncora de confiança raiz DNSSEC (bootstrap autenticado + RFC 5011). |
| `/etc/systemd/resolved.conf.d/` | Diretório | `root:root` | `0755` | Diretório de drop-ins do `systemd-resolved`. |
| `/etc/systemd/resolved.conf.d/arkhe-dns.conf` | Arquivo | `root:root` | `0644` | Drop-in candidato integrando `systemd-resolved` ao Unbound (`127.0.0.1:5335`). |
| `/etc/nftables.d/` | Diretório | `root:root` | `0750` | Diretório de regras modulares `nftables`. |
| `/etc/nftables.d/arkhe-dns.nft` | Arquivo | `root:root` | `0640` | Política candidata `table inet arkhe_dns` (sem `flush ruleset`). |
<!-- END: DNS-IM-FILES -->

---

## 6. Configuração Candidata do Unbound e Anti-Loop Endurecido

Arquivo alvo candidato: `/etc/unbound/unbound.conf.d/arkhe.conf` (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`).
Referência normativa de diretivas: `https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html`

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

    # Validação DNSSEC única e anti-loop endurecido
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    val-permissive-mode: no
    do-not-query-localhost: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-referral-path: no
    use-caps-for-id: yes
    qname-minimisation: yes
    qname-minimisation-strict: no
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

### 6.1 Regras Normativas de Anti-Loop Endurecido e Restrições do Unbound

1. **Diretivas obrigatórias de endurecimento:** `qname-minimisation-strict: no` (evita falhas espúrias em delegações não conformes mantendo minimização ativa), `val-permissive-mode: no` (validação DNSSEC estrita *fail-closed*) e `do-not-query-localhost: yes` (**como defesa em profundidade, não como prova isolada** de ausência de loop).
2. **Proibição explícita de `forward-zone` para `name: "."` em `LOCAL_RECURSIVE`:** no modo `LOCAL_RECURSIVE`, é estritamente proibido declarar bloco `forward-zone:` com `name: "."` (encaminhamento global de raiz).
3. **Proibição explícita de upstreams locais/loopback:** é estritamente proibido configurar qualquer `forward-addr` ou upstream apontando para `127.0.0.53`, `127.0.0.1`, `::1` ou qualquer listener local do host.
4. **Restrições de privacidade e previsibilidade:** `serve-expired: no`, ausência de blocos `rpz:`, `log-queries: no` e `log-replies: no`.

---

## 7. Trust-Anchor Bootstrap e Manutenção via RFC 5011

### 7.1 Bootstrap Inicial Autenticado (Proibição de Download Não Autenticado)

- A âncora de confiança DNSSEC inicial (`/var/lib/unbound/root.key`) deve provir **obrigatoriamente** de **pacote Ubuntu** oficial ou de **pacote assinado Arkhe** verificado antes da ativação do serviço.
- É **estritamente proibido** executar download não autenticado da âncora pela rede no primeiro boot (*first-boot unauthenticated fetch* proibido).
- Todo artefato de bootstrap da âncora deve ser registrado em manifesto verificável contendo exatamente os **9 campos obrigatórios** abaixo:

<!-- BEGIN: DNS-IM-TRUST-ANCHOR-MANIFEST -->
| # | Campo Obrigatório do Manifesto | Semântica Normativa |
| --- | --- | --- |
| 01 | `package_name` | Nome exato do pacote Ubuntu ou pacote assinado Arkhe fornecedor da âncora. |
| 02 | `package_version` | Versão exata aprovada do pacote no snapshot APT ou repositório assinado Arkhe. |
| 03 | `repository_snapshot` | Identificador imutável do snapshot APT ou lote assinado de origem. |
| 04 | `package_signature_status` | Resultado auditado da verificação de assinatura criptográfica do pacote. |
| 05 | `package_digest_sha256` | Digest SHA-256 calculado em tempo de verificação real (nunca fabricado em especificação). |
| 06 | `trust_anchor_path` | Caminho canônico da âncora instalada (`/var/lib/unbound/root.key`). |
| 07 | `trust_anchor_digest_sha256` | Digest SHA-256 do arquivo de âncora validado em ambiente real. |
| 08 | `trust_anchor_source` | Origem classificada (`UBUNTU_PACKAGE` ou `ARKHE_SIGNED_PACKAGE`). |
| 09 | `trust_anchor_reference` | Referência normativa de chave raiz (ex.: IANA Root Zone KSK / registro de auditoria). |
<!-- END: DNS-IM-TRUST-ANCHOR-MANIFEST -->

### 7.2 Manutenção Contínua via RFC 5011

- Após o bootstrap autenticado, a atualização contínua da âncora de confiança segue estritamente a **RFC 5011** (`auto-trust-anchor-file: "/var/lib/unbound/root.key"`).
- **Comportamento em falha de atualização:** em caso de falha na atualização RFC 5011 (rede indisponível, resposta inválida ou erro de assinatura), o sistema **preserva a última âncora válida** em `/var/lib/unbound/root.key` e **emite erro operacional explícito** para auditoria/monitoramento, sem sobrescrever com estado corrompido nem rebaixar `val-permissive-mode`.

---

## 8. Configuração Candidata do `systemd-resolved` e Integração de `/etc/resolv.conf`

Arquivo alvo candidato: `/etc/systemd/resolved.conf.d/arkhe-dns.conf` (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`).
Referência oficial de arquitetura stub local: `https://unbound.docs.nlnetlabs.nl/en/latest/use-cases/local-stub.html`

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

### 8.1 Integração de `/etc/resolv.conf` e Justificativa

- `DNS=127.0.0.1:5335` e `Domains=~.` direcionam todas as consultas do host para o Unbound local em loopback.
- `FallbackDNS=` (vazio) impede vazamento silencioso para resolvers públicos compilados.
- `DNSSEC=no` no `systemd-resolved` garante validação DNSSEC única no Unbound, evitando dupla validação.
- `DNSOverTLS=no`, `MulticastDNS=no` e `LLMNR=no` desabilitam protocolos não autorizados nesta versão e mitigam spoofing local.
- `/etc/resolv.conf` deve ser link simbólico apontando estritamente para `/run/systemd/resolve/stub-resolv.conf`.

---

## 9. VPN e Isolamento de Zonas Privadas

Quando a implantação utilizar zonas privadas acessíveis exclusivamente por túnel VPN, a configuração deve parametrizar obrigatoriamente as três **variáveis de implantação** abaixo:

- `PRIVATE_ZONE`: sufixo/domínio privado interno (ex.: domínio corporativo/interno da implantação).
- `VPN_DNS_ADDRESS`: endereço IP do resolver DNS privado alcançável exclusivamente pelo túnel VPN.
- `VPN_INTERFACE`: nome da interface de rede do túnel VPN (usada na vinculação de firewall `VPN_IFACE`).

### 9.1 Fragmento Candidato de Zona Privada no Unbound

<!-- BEGIN: DNS-IM-VPN-PRIVATE-ZONE -->
```conf
# Fragmento condicional para implantação com VPN — NÃO IMPLANTADO
# Variáveis de implantação: PRIVATE_ZONE, VPN_DNS_ADDRESS, VPN_INTERFACE
forward-zone:
    name: "${PRIVATE_ZONE}"
    forward-addr: ${VPN_DNS_ADDRESS}
    forward-first: no
```
<!-- END: DNS-IM-VPN-PRIVATE-ZONE -->

### 9.2 Regra Fail-Closed em Indisponibilidade da VPN

- `forward-first: no` é obrigatório e deve operar vinculado à interface VPN (`VPN_INTERFACE`) nas regras de firewall `nftables` (Seção 10), impedindo que pacotes destinados a `VPN_DNS_ADDRESS` escapem por interfaces públicas.
- Em qualquer cenário de indisponibilidade da VPN (túnel caído, interface ausente ou `VPN_DNS_ADDRESS` inacessível), o comportamento obrigatório é:

<!-- BEGIN: DNS-IM-VPN-FAIL-CLOSED -->
```text
PRIVATE_ZONE_QUERY=FAILED
PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED
FALLBACK=NONE
```
<!-- END: DNS-IM-VPN-FAIL-CLOSED -->

- **Proibição absoluta:** o resolver **nunca** executa recursão pública para sufixo privado (`PRIVATE_ZONE`), eliminando vazamento de nomes internos para a raiz pública.

---

## 10. Política `nftables` e Governança de DoH

Arquivo alvo candidato: `/etc/nftables.d/arkhe-dns.nft` (`CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`).

### 10.1 Fragmento Candidato `nftables` (sem `flush ruleset` e sem bloqueio genérico de `443`)

<!-- BEGIN: DNS-IM-NFTABLES -->
```nft
# Política candidata Arkhe Linux DNS Profile v0.1 — NÃO IMPLANTADA
# Proibido usar flush ruleset neste arquivo.
# Proibido bloquear genericamente tcp dport 443 neste arquivo.
# Variáveis de implantação resolvidas antes do carregamento:
#   UNBOUND_UID = <UID numérico do usuário unbound>
#   VPN_IFACE   = <VPN_INTERFACE>
#   VPN_DNS     = <VPN_DNS_ADDRESS>

table inet arkhe_dns {
    chain input {
        type filter hook input priority 0; policy accept;

        # Proíbe acesso externo às portas DNS locais fora do loopback
        iifname != "lo" tcp dport { 53, 853, 5335 } drop
        iifname != "lo" udp dport { 53, 853, 5335 } drop
    }

    chain output {
        type filter hook output priority 0; policy accept;

        # Permite tráfego local em loopback
        oifname "lo" accept

        # Permite consulta a DNS privado exclusivamente via interface VPN pelo UNBOUND_UID numérico
        meta skuid $UNBOUND_UID oifname $VPN_IFACE ip daddr $VPN_DNS udp dport 53 accept
        meta skuid $UNBOUND_UID oifname $VPN_IFACE ip daddr $VPN_DNS tcp dport 53 accept

        # Permite saída DNS recursiva (porta 53) exclusivamente para o UNBOUND_UID numérico
        meta skuid $UNBOUND_UID udp dport 53 accept
        meta skuid $UNBOUND_UID tcp dport 53 accept

        # Bloqueia DoT (853/TCP) e DoQ (853/UDP) nesta versão v0.1
        tcp dport 853 reject with tcp reset
        udp dport 853 reject with icmpx type admin-prohibited

        # Bloqueia egress direto porta 53 por qualquer outro usuário local
        udp dport 53 reject with icmpx type admin-prohibited
        tcp dport 53 reject with tcp reset
    }
}
```
<!-- END: DNS-IM-NFTABLES -->

### 10.2 Restrições Obrigatórias de Firewall e Política de DoH

1. **Sem `flush ruleset`:** o fragmento opera isoladamente em `table inet arkhe_dns` e nunca limpa regras preexistentes do host.
2. **`UNBOUND_UID` numérico:** a regra `meta skuid` utiliza o `UNBOUND_UID` numérico obtido da conta gerenciada pelo pacote, evitando dependência de resolução simbólica em estágios iniciais de boot.
3. **Proibição de bloqueio genérico de `tcp dport 443`:** é **estritamente proibido** inserir bloqueio genérico de `tcp dport 443` na política `nftables`, pois isso quebraria tráfego HTTPS legítimo do sistema e de aplicações.
4. **Governança explícita de DoH:** a prevenção de bypass via DoH em navegadores ou aplicativos exige estratégia explícita de **egress/proxy/política de aplicação** (governança L7 e políticas gerenciadas de aplicativo). Na ausência dessa estratégia implementada e verificada, o perfil deve reportar explicitamente **`DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`**.

---

## 11. Privacidade, Pseudonimização e Evidence Ledger

### 11.1 Proibição de FQDNs Completos e 11 Campos Permitidos no Evidence Ledger

Por padrão, é **estritamente proibido** gravar **FQDNs completos** em logs de consultas ou no Evidence Ledger. Todo evento DNS registrado no Evidence Ledger padrão deve limitar-se exclusivamente aos **11 campos permitidos** abaixo:

<!-- BEGIN: DNS-IM-LEDGER-FIELDS -->
| # | Campo Permitido no Evidence Ledger | Finalidade e Restrição de Privacidade |
| --- | --- | --- |
| 01 | `event_id` | Identificador único do evento de auditoria. |
| 02 | `timestamp` | Carimbo de tempo UTC em formato ISO-8601. |
| 03 | `resolver_identity` | Identidade canônica da instância do resolver (`unbound` / host). |
| 04 | `client_identity_reference` | Referência pseudonimizada ou identidade de serviço do cliente local. |
| 05 | `query_class` | Classe da consulta DNS (ex.: `IN`). |
| 06 | `record_type` | Tipo de registro consultado (ex.: `A`, `AAAA`, `TXT`, `SRV`). |
| 07 | `response_code` | Código de resposta DNS (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`). |
| 08 | `dnssec_state` | Estado de validação DNSSEC (`SECURE`, `INSECURE`, `BOGUS`, `INDETERMINATE`). |
| 09 | `policy_decision` | Decisão de política aplicada (`ALLOW_RECURSIVE`, `ALLOW_VPN`, `DENY_PRIVATE_FALLBACK`, `REJECT`). |
| 10 | `upstream_path_class` | Classe do caminho de saída (`PUBLIC_RECURSIVE`, `VPN_PRIVATE`, `LOCAL_LOOPBACK`, `BLOCKED`). |
| 11 | `latency_bucket` | Faixa agregada de latência (bucket discreto, sem granularidade de fingerprinting). |
<!-- END: DNS-IM-LEDGER-FIELDS -->

### 11.2 Pseudonimização via `HMAC-SHA-256`

Quando correlação estatística ou detecção de anomalias por domínio for necessária sem expor nomes em claro, utiliza-se estritamente:

```text
pseudonym = HMAC-SHA-256(rotating_secret, canonical_fqdn)
```

- **Segredo fora do Ledger:** o `rotating_secret` nunca é armazenado dentro do Evidence Ledger nem em repositórios de logs; reside em cofre/armazenamento isolado com controle de acesso dedicado.
- **Rotação versionada:** toda rotação do segredo incrementa versão explícita (`secret_version`), limitando a janela de correlação temporal e permitindo descarte criptográfico seguro.

### 11.3 Exceção Forense (6 Requisitos Obrigatórios e Revogação/Expiração Automática)

A captura temporária de nomes completos em investigação de incidente só é admissível sob **exceção forense** satisfazendo simultaneamente os **6 requisitos obrigatórios** abaixo:

<!-- BEGIN: DNS-IM-FORENSIC-EXCEPTION -->
| # | Requisito Obrigatório da Exceção Forense | Enforcement Normativo |
| --- | --- | --- |
| 01 | Autorização formal auditada | Exige aprovação nominada e registrada (governança de incidente / dupla aprovação) antes da ativação. |
| 02 | Escopo estritamente delimitado | Restrita a host, cliente/serviço, zona e identificador de incidente específicos. |
| 03 | Janela temporal finita com expiração automática | Deve declarar TTL máximo explícito com **expiração automática** sem depender de intervenção manual. |
| 04 | Revogação automática | Ao expirar o TTL ou encerrar o incidente, a **revogação automática** restaura imediatamente o modo padrão sem FQDNs. |
| 05 | Segregação criptográfica fora do Ledger padrão | Dados forenses são armazenados em canal cifrado separado, nunca misturados ao Evidence Ledger padrão. |
| 06 | Trilha de auditoria imutável | Abertura, justificativa, acessos, expiração e revogação da exceção são registrados de forma imutável. |
<!-- END: DNS-IM-FORENSIC-EXCEPTION -->

---

## 12. Vetores de Verificação (`12.1–12.7`), Suíte de Aceitação (`DNS-IM-AT-001..024`) e Pacote de Evidências

> **DECLARAÇÃO EXPLÍCITA DE NÃO EXECUÇÃO:** nenhum comando de instalação, implantação ou teste desta seção foi executado (`PACKAGE_INSTALLATION=NOT_PERFORMED`, `CONFIGURATION_DEPLOYMENT=NOT_PERFORMED`, `TESTS=NOT_RUN`, `EVIDENCE=NOT_GENERATED`). A execução futura ocorrerá exclusivamente em **VM descartável** sobre **snapshot Ubuntu Resolute** após liberação dos bloqueios da Seção 13.

### 12.1 Vetor 1 — Pacotes, Snapshot APT Único e Proveniência

- Confirmar `Ubuntu 26.04 LTS — Resolute` (`x86_64`), snapshot APT único, `apt-mark showhold` vazio e correspondência exata das versões candidatas (`unbound` `1.24.2-1ubuntu2.4`, `libunbound8`, `unbound-anchor`, `systemd` `259.9-0ubuntu0.1`, `systemd-resolved`, `nftables` `1.1.6-1`, `bind9-dnsutils`, `ldnsutils`).

### 12.2 Vetor 2 — Identidade, Capacidades e Sandbox `systemd`/AppArmor

- Auditar `SERVICE=unbound.service`, `USER=unbound`, `GROUP=unbound`, `PRIVILEGE=UNPRIVILEGED`, `LISTEN_PORT=5335`, capacidades ausentes/negadas (`CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_NET_RAW`), gestão empacotada do `systemd-resolved` e comparação prévia de `arkhe-hardening.conf` contra `systemctl cat unbound.service` e perfil AppArmor.

### 12.3 Vetor 3 — Configuração Unbound, Anti-Loop Endurecido e `systemd-resolved`

- Validar `unbound-checkconf`, diretivas `qname-minimisation-strict: no`, `val-permissive-mode: no`, `do-not-query-localhost: yes`, ausência de `forward-zone` para `.` e de upstreams locais (`127.0.0.53`, `127.0.0.1`, `::1`), `serve-expired: no`, `log-queries: no`, sem `rpz:`, e estado de `resolvectl status` + link `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`.

### 12.4 Vetor 4 — Validação DNSSEC, Trust-Anchor Bootstrap e RFC 5011

- Comprovar validação positiva (`ad` / `NOERROR`) e negativa (`SERVFAIL`) usando `dig`, `delv` e `drill`, auditar o manifesto de 9 campos do bootstrap autenticado e testar falha controlada de atualização RFC 5011 preservando a última âncora válida com erro operacional explícito.

### 12.5 Vetor 5 — Isolamento de Zonas Privadas VPN (`PRIVATE_ZONE`)

- Verificar parametrização de `PRIVATE_ZONE`, `VPN_DNS_ADDRESS` e `VPN_INTERFACE`, `forward-first: no` vinculado à interface VPN e simulação de indisponibilidade da VPN comprovando `PRIVATE_ZONE_QUERY=FAILED`, `PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED` e `FALLBACK=NONE`.

### 12.6 Vetor 6 — Contenção `nftables` e Governança de DoH

- Executar `nft -c -f /etc/nftables.d/arkhe-dns.nft`, comprovar `table inet arkhe_dns`, `UNBOUND_UID` numérico, `oifname "lo" accept`, rejeição de porta `53` por outros UIDs, rejeição de `853`, ausência de `flush ruleset`, ausência de bloqueio genérico de `tcp dport 443` e estado honesto `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` na ausência de estratégia L7.

### 12.7 Vetor 7 — Privacidade, Evidence Ledger e Exceção Forense

- Auditar esquema dos 11 campos permitidos, ausência de FQDNs completos por padrão, pseudonimização `HMAC-SHA-256(rotating_secret, canonical_fqdn)` com segredo fora do Ledger e rotação versionada, e conformidade dos 6 requisitos da exceção forense com revogação/expiração automática.

### 12.8 Suíte de Aceitação (`DNS-IM-AT-001..DNS-IM-AT-024` — Todos `NOT_RUN`)

<!-- BEGIN: DNS-IM-ACCEPTANCE-TESTS -->
| ID Teste | Vetor / Invariante | Cenário de Verificação | Estado Atual |
| --- | --- | --- | --- |
| `DNS-IM-AT-001` | `12.1` / `DNS-IM-I01` | Confirmar `Ubuntu 26.04 LTS — Resolute` (`x86_64`) e snapshot APT único sem mistura de snapshots. | `NOT_RUN` |
| `DNS-IM-AT-002` | `12.1` / `DNS-IM-I01` | Validar `unbound` (`1.24.2-1ubuntu2.4`), `libunbound8` (mesma fonte) e `unbound-anchor` (mesmo snapshot APT). | `NOT_RUN` |
| `DNS-IM-AT-003` | `12.1` / `DNS-IM-I01` | Validar `systemd` (`259.9-0ubuntu0.1` em `resolute-updates`), `systemd-resolved`, `nftables` (`1.1.6-1`), `bind9-dnsutils` e `ldnsutils`. | `NOT_RUN` |
| `DNS-IM-AT-004` | `12.1` / `DNS-IM-I01` | Confirmar `apt-mark showhold` vazio, assinaturas APT válidas e ausência de substituição por binário upstream. | `NOT_RUN` |
| `DNS-IM-AT-005` | `12.2` / `DNS-IM-I02` | Comprovar identidade do Unbound (`USER=unbound`, `GROUP=unbound`, `PRIVILEGE=UNPRIVILEGED`, `LISTEN_PORT=5335`) e ausência de `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN` e `CAP_NET_RAW`. | `NOT_RUN` |
| `DNS-IM-AT-006` | `12.2` / `DNS-IM-I02` | Comprovar `systemd-resolved` com `USER=PACKAGE_MANAGED`, `GROUP=PACKAGE_MANAGED` e `CAPABILITIES=PACKAGE_MANAGED`. | `NOT_RUN` |
| `DNS-IM-AT-007` | `12.2` / `DNS-IM-I03` | Comparar `arkhe-hardening.conf` com `systemctl cat unbound.service` e perfil AppArmor antes da adoção e auditar `systemd-analyze security`. | `NOT_RUN` |
| `DNS-IM-AT-008` | `12.2` / `DNS-IM-I04` | Auditar proprietários e permissões de todos os 10 caminhos da Seção 5.2. | `NOT_RUN` |
| `DNS-IM-AT-009` | `12.3` / `DNS-IM-I04` | Verificar via `ss -tulnp` escuta restrita em loopback (`127.0.0.1:5335`, `::1:5335`, `127.0.0.53:53`) e zero sockets externos. | `NOT_RUN` |
| `DNS-IM-AT-010` | `12.3` / `DNS-IM-I04` | Confirmar `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf` e `resolvectl status` (`DNS=127.0.0.1:5335`, `Domains=~.`, `FallbackDNS=`, `DNSSEC=no`, `DNSOverTLS=no`, `MulticastDNS=no`, `LLMNR=no`). | `NOT_RUN` |
| `DNS-IM-AT-011` | `12.3` / `DNS-IM-I05` | Validar `unbound-checkconf`, `qname-minimisation-strict: no`, `val-permissive-mode: no`, `do-not-query-localhost: yes`, ausência de `forward-zone` para `.` e ausência de upstreams em `127.0.0.53`/`127.0.0.1`/`::1`. | `NOT_RUN` |
| `DNS-IM-AT-012` | `12.3` / `DNS-IM-I06` | Confirmar `serve-expired: no`, ausência de blocos `rpz:`, `log-queries: no` e `log-replies: no` na configuração ativa. | `NOT_RUN` |
| `DNS-IM-AT-013` | `12.4` / `DNS-IM-I06` | Validar DNSSEC positivo (`NOERROR` + `ad`) e negativo (`SERVFAIL` em assinatura quebrada) via `dig`, `delv` e `drill`. | `NOT_RUN` |
| `DNS-IM-AT-014` | `12.4` / `DNS-IM-I07` | Auditar manifesto de 9 campos do bootstrap da âncora (`/var/lib/unbound/root.key`) comprovando origem via pacote Ubuntu ou pacote assinado Arkhe sem download não autenticado no primeiro boot. | `NOT_RUN` |
| `DNS-IM-AT-015` | `12.4` / `DNS-IM-I07` | Simular falha de atualização RFC 5011 e comprovar preservação da última âncora válida com emissão de erro operacional explícito. | `NOT_RUN` |
| `DNS-IM-AT-016` | `12.5` / `DNS-IM-I08` | Com VPN ativa, comprovar resolução de `PRIVATE_ZONE` via `VPN_DNS_ADDRESS` exclusivamente através de `VPN_INTERFACE` com `forward-first: no`. | `NOT_RUN` |
| `DNS-IM-AT-017` | `12.5` / `DNS-IM-I08` | Com VPN indisponível, comprovar `PRIVATE_ZONE_QUERY=FAILED`, `PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED` e `FALLBACK=NONE` sem nenhum pacote de sufixo privado na interface pública. | `NOT_RUN` |
| `DNS-IM-AT-018` | `12.6` / `DNS-IM-I09` | Validar `nft -c -f /etc/nftables.d/arkhe-dns.nft` confirmando `table inet arkhe_dns`, `UNBOUND_UID` numérico, `VPN_IFACE`, `VPN_DNS`, `oifname "lo" accept` e ausência de `flush ruleset`. | `NOT_RUN` |
| `DNS-IM-AT-019` | `12.6` / `DNS-IM-I09` | Comprovar que processo com UID distinto de `UNBOUND_UID` tem saída `udp/tcp dport 53` e `tcp dport 853` rejeitada por `nftables`, enquanto `UNBOUND_UID` resolve normalmente. | `NOT_RUN` |
| `DNS-IM-AT-020` | `12.6` / `DNS-IM-I10` | Comprovar ausência de bloqueio genérico de `tcp dport 443` (tráfego HTTPS legítimo preservado) e registro explícito de `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` sem estratégia L7 dedicada. | `NOT_RUN` |
| `DNS-IM-AT-021` | `12.7` / `DNS-IM-I11` | Auditar schema de saída do Evidence Ledger confirmando exclusivamente os 11 campos permitidos e ausência de FQDNs completos por padrão. | `NOT_RUN` |
| `DNS-IM-AT-022` | `12.7` / `DNS-IM-I11` | Validar pseudonimização `HMAC-SHA-256(rotating_secret, canonical_fqdn)` com segredo armazenado fora do Ledger e rotação versionada auditável. | `NOT_RUN` |
| `DNS-IM-AT-023` | `12.7` / `DNS-IM-I11` | Exercitar fluxo de exceção forense comprovando os 6 requisitos obrigatórios, expiração automática e revogação automática ao término da janela. | `NOT_RUN` |
| `DNS-IM-AT-024` | `12.1–12.7` / `DNS-IM-I12` | Comprovar persistência limpa após reboot da VM descartável, execução do exercício de rollback sem `flush ruleset` e geração íntegra dos 14 itens do pacote de evidências. | `NOT_RUN` |
<!-- END: DNS-IM-ACCEPTANCE-TESTS -->

### 12.9 Pacote de Evidências (14 Itens Obrigatórios — `EVIDENCE=NOT_GENERATED`)

Quando a execução em VM descartável for autorizada, o pacote de evidências será gravado em `dns-installation-evidence/` com exatamente **14 itens** e metadados obrigatórios (`schema_version`, `profile_id`, `generated_at_utc`, `host_fingerprint`, `os_release`, `target_arch`, `execution_mode`, `command_executed`, `exit_code`, `sha256_of_payload`), sem FQDNs completos por padrão:

<!-- BEGIN: DNS-IM-EVIDENCE-FILES -->
| # | Item do Pacote de Evidências | Conteúdo Auditável Esperado |
| --- | --- | --- |
| 01 | `dns-installation-evidence/01-host-os-snapshot.json` | Identificação do SO (`Ubuntu 26.04 LTS — Resolute`), `x86_64`, kernel e identificador do snapshot APT único. |
| 02 | `dns-installation-evidence/02-apt-policy-packages.json` | Saída de `apt-cache policy` e `dpkg-query` para os 8 pacotes da Seção 3, verificando `259.9-0ubuntu0.1`, `1.24.2-1ubuntu2.4`, `1.1.6-1` e `apt-mark showhold` vazio. |
| 03 | `dns-installation-evidence/03-identity-capabilities.json` | Auditoria de contas, UIDs numéricos, `LISTEN_PORT=5335`, capacidades efetivas do Unbound e gestão empacotada do `systemd-resolved`. |
| 04 | `dns-installation-evidence/04-systemd-apparmor-diff.json` | Comparação documentada entre `arkhe-hardening.conf`, `systemctl cat unbound.service`, perfil AppArmor e `systemd-analyze security`. |
| 05 | `dns-installation-evidence/05-files-permissions-resolv.json` | Proprietário, grupo e permissões dos 10 caminhos da Seção 5.2 e verificação de `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`. |
| 06 | `dns-installation-evidence/06-unbound-antiloop-audit.json` | Resultado de `unbound-checkconf`, verificação das diretivas anti-loop endurecidas e ausência de `forward-zone "."`, upstreams locais, `serve-expired`, `rpz:` e `log-queries`. |
| 07 | `dns-installation-evidence/07-resolved-status-sockets.json` | Saída de `resolvectl status` e `ss -tulnp` comprovando escuta restrita em loopback e ausência de FallbackDNS, LLMNR, mDNS e DoT. |
| 08 | `dns-installation-evidence/08-trust-anchor-rfc5011.json` | Manifesto completo de 9 campos do bootstrap da âncora e evidência do teste de falha RFC 5011 preservando última âncora válida com erro explícito. |
| 09 | `dns-installation-evidence/09-dnssec-dig-delv-drill.json` | Evidência agregada de validação DNSSEC positiva e negativa executada com `dig`, `delv` e `drill` (sem FQDNs de usuários). |
| 10 | `dns-installation-evidence/10-vpn-private-zone-isolation.json` | Evidência de resolução privada via `VPN_INTERFACE` e de indisponibilidade VPN confirmando `PRIVATE_ZONE_QUERY=FAILED`, `PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED` e `FALLBACK=NONE`. |
| 11 | `dns-installation-evidence/11-nftables-doh-governance.json` | Validação `nft -c -f`, regras com `UNBOUND_UID` numérico, ausência de `flush ruleset`, ausência de bloqueio genérico de `tcp dport 443` e estado `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`. |
| 12 | `dns-installation-evidence/12-privacy-ledger-forensic.json` | Auditoria dos 11 campos do Evidence Ledger, pseudonimização `HMAC-SHA-256(rotating_secret, canonical_fqdn)` com segredo externo e teste dos 6 requisitos de exceção forense. |
| 13 | `dns-installation-evidence/13-acceptance-suite-at001-024.json` | Matriz consolidada de resultados de `DNS-IM-AT-001..DNS-IM-AT-024`. |
| 14 | `dns-installation-evidence/14-reboot-rollback-drill.json` | Evidência de persistência pós-reboot e exercício de rollback determinístico sem `flush ruleset`. |
<!-- END: DNS-IM-EVIDENCE-FILES -->

---

## 13. Atualização, Rollback, Bloqueios (`DNS-IM-B01..B15`) e Estado Final Normativo

### 13.1 Procedimento Controlado de Atualização e Rollback

- **Atualização:** novas versões em `resolute-updates`/`resolute-security` são validadas primeiro em VM descartável sob snapshot APT único antes de promover a matriz da Seção 3; nunca usar `apt-mark hold` nem misturar snapshots.
- **Rollback determinístico:** (1) `nft delete table inet arkhe_dns` (nunca `flush ruleset`), (2) remover drop-ins candidatos (`arkhe-dns.conf`, `arkhe-hardening.conf`, `arkhe.conf`), (3) `systemctl daemon-reload` e restaurar `systemd-resolved.service`, (4) validar `/etc/resolv.conf` e registrar em `14-reboot-rollback-drill.json`.

### 13.2 Inventário de Bloqueios (`DNS-IM-B01..DNS-IM-B15`)

Os **15 bloqueios** abaixo governam a progressão do perfil até homologação e congelamento. O **próximo gate operacional** concentra-se em **`DNS-IM-B03`** e **`DNS-IM-B06..DNS-IM-B11`**:

<!-- BEGIN: DNS-IM-BLOCKERS -->
| ID Bloqueio | Descrição Objetiva do Bloqueio | Estado Atual |
| --- | --- | --- |
| `DNS-IM-B01` | Aprovação formal da especificação base de serviço DNS (`SPECIFICATION=ACCEPTED`). | `CLEARED` |
| `DNS-IM-B02` | Publicação do rascunho normativo refinado do perfil de implementação (`IMPLEMENTATION_PROFILE=SPECIFIED_DRAFT`). | `CLEARED` |
| `DNS-IM-B03` | Provisionamento de snapshot APT único verificável do **Ubuntu 26.04 LTS — Resolute** (`x86_64`) e resolução exata dos pacotes candidatos (`libunbound8`, `unbound-anchor`, `systemd` `259.9-0ubuntu0.1`, `bind9-dnsutils`, `ldnsutils`). | `OPEN` |
| `DNS-IM-B04` | Provisionamento de VM descartável isolada para execução limpa sem impacto em hosts de produção. | `OPEN` |
| `DNS-IM-B05` | Decisão formal de proveniência/patching caso algum pacote exija desvio do repositório oficial (não aplicável no baseline oficial). | `OPEN` |
| `DNS-IM-B06` | Inspeção real da unidade `unbound.service` empacotada e do perfil AppArmor no Resolute para validar `arkhe-hardening.conf`. | `OPEN` |
| `DNS-IM-B07` | Validação empírica da configuração Unbound com anti-loop endurecido e integração `systemd-resolved` (`/etc/resolv.conf -> stub-resolv.conf`). | `OPEN` |
| `DNS-IM-B08` | Verificação real do manifesto de 9 campos do bootstrap da âncora DNSSEC e teste de falha controlada RFC 5011 preservando última âncora válida. | `OPEN` |
| `DNS-IM-B09` | Validação empírica do isolamento de zonas privadas VPN (`PRIVATE_ZONE`, `VPN_DNS_ADDRESS`, `VPN_INTERFACE`, `forward-first: no`, `FALLBACK=NONE`). | `OPEN` |
| `DNS-IM-B10` | Validação sintática e comportamental de `table inet arkhe_dns` com `UNBOUND_UID` numérico, sem `flush ruleset` e sem bloqueio genérico de `tcp dport 443`. | `OPEN` |
| `DNS-IM-B11` | Verificação do esquema de privacidade do Evidence Ledger (11 campos, `HMAC-SHA-256` com segredo externo, exceção forense de 6 requisitos com revogação/expiração automática). | `OPEN` |
| `DNS-IM-B12` | Definição ou aceite formal da estratégia L7/egress/proxy/política de aplicação para DoH (ou manutenção explícita de `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`). | `OPEN` |
| `DNS-IM-B13` | Execução integral e aprovação (`PASS`) de `DNS-IM-AT-001..DNS-IM-AT-024` na VM descartável. | `OPEN` |
| `DNS-IM-B14` | Geração e auditoria independente dos 14 itens do pacote `dns-installation-evidence/` incluindo reboot e exercício de rollback. | `OPEN` |
| `DNS-IM-B15` | Aprovação final de governança para autorizar homologação, implementação operacional e congelamento (`FREEZE`). | `OPEN` |
<!-- END: DNS-IM-BLOCKERS -->

**Próximo gate operacional obrigatório:** resolver **`DNS-IM-B03`** (snapshot APT único do Ubuntu 26.04 LTS — Resolute e resolução exata dos pacotes candidatos) seguido de **`DNS-IM-B06..DNS-IM-B11`** (comparação `systemd`/AppArmor, anti-loop Unbound, bootstrap/RFC 5011, isolamento VPN, `nftables` sem bloqueio genérico de `443` e privacidade do Evidence Ledger).

### 13.3 Estado Final Normativo (12 Chaves Obrigatórias — Fail-Closed)

<!-- BEGIN: DNS-IM-FINAL-STATE -->
```text
SPECIFICATION=ACCEPTED
IMPLEMENTATION_PROFILE=SPECIFIED_DRAFT
SYSTEMD_VERSION=259.9-0ubuntu0.1
PACKAGE_VERSIONS=REFERENCE_CANDIDATES
PACKAGE_INSTALLATION=NOT_PERFORMED
CONFIGURATION_DEPLOYMENT=NOT_PERFORMED
DOH_BYPASS_PREVENTION=NOT_ESTABLISHED
TESTS=NOT_RUN
EVIDENCE=NOT_GENERATED
HOMOLOGATION=NOT_ESTABLISHED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: DNS-IM-FINAL-STATE -->
