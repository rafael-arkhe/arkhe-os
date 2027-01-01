# Política Normativa de Egresso DNS do Arkhe Linux — `ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1`
> - **Loop Canônico:** `DF6bLBQPcZw` (ARKHE-LINUX)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Tipo:** Política normativa de governança de egresso DNS (*fail-closed*)
> - **Versão:** 0.1
> - **Status:** `EGRESS_POLICY_PROPOSED`
> - **Distribuição-base proposta:** Ubuntu 26.04 LTS — Resolute (`x86_64`, extensível a `ARM64` mediante perfil próprio)
> - **Inventário de Rede Obrigatório:** `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`
> - **Contratos DNS Irmãos:** `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1`, `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`, `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`
> - **Contratos de Rede/Egresso Base:** `AOS-NET-001`, `AOS-EGRESS-001`
> - **JSON Schema Draft 2020-12 consolidado:** `docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json`
> - **Travas Obrigatórias de Cabeçalho:**
>   - `EGRESS_POLICY=EGRESS_POLICY_PROPOSED`
>   - `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`
>   - `EGRESS_ENFORCEMENT=NOT_PERFORMED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `EGRESS_POLICY=EGRESS_POLICY_PROPOSED ≠ HOST_NETWORK_INVENTORY_CAPTURED ≠ FIREWALL_DEPLOYMENT ≠ EGRESS_ENFORCEMENT ≠ DOH_BYPASS_PREVENTION ≠ HOMOLOGATION ≠ FREEZE`

---

## 1. Escopo, Fronteiras e Não-Objetivos

Este documento especifica a política normativa e *fail-closed* **`ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1`** para governar o tráfego de saída (*egress*) de resolução DNS no Arkhe Linux, cobrindo explicitamente **UDP/TCP 53**, **DoT (TCP 853)**, **DoQ (UDP 853)** e **DoH (TCP/UDP 443)** sem degradar tráfego HTTPS legítimo.

### 1.1 Escopo Normativo

1. Governar de forma determinística e auditável todas as superfícies de egresso DNS do host sobre `nftables` (`table inet arkhe_dns`), namespaces de rede e fronteiras L7/proxy explícitas.
2. Vincular obrigatoriamente qualquer proposta de regra de egresso ao inventário de rede do host **`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`** (interfaces, namespaces, sockets/listeners, upstreams homologados e exceções documentadas).
3. Assegurar coerência estrita com os contratos DNS irmãos já publicados em `docs/contracts/`:
   - `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md` (catálogo de RFCs, perfis `LOCAL_RECURSIVE` e `ENCRYPTED_FORWARDING`, proibição de fallback silencioso, erro `UPSTREAM_TRANSPORT_UNAVAILABLE` e separação `Policy`/`Evidence`/`Assurance`/`ActionGate`);
   - `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md` (Unbound em `127.0.0.1:5335`/`::1:5335`, `systemd-resolved` em `127.0.0.53:53`, `UNBOUND_UID` numérico, `VPN_IFACE`/`VPN_DNS`, proibição de `flush ruleset` e de bloqueio genérico de `tcp dport 443`);
   - `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md` (validação futura exclusiva em VM descartável isolada `arkhe-dns-validation-01`, sem modificação de host persistente nem produção).
4. Definir invariantes normativos (`DNS-EG-I01..DNS-EG-I14`), matriz de ameaças STRIDE (`DNS-EG-TM-01..DNS-EG-TM-12`), matriz normativa por protocolo, schema estruturado de avaliação *fail-closed* em memória (`ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL` v0.1), critérios de aceitação (`DNS-EG-AT-001..DNS-EG-AT-018`), testes negativos (`DNS-EG-NT-001..DNS-EG-NT-010`), bloqueios abertos (`DNS-EG-B01..DNS-EG-B12`) e travas de estado final.

### 1.2 Não-Objetivos Explícitos (Fora de Escopo nesta Fase)

Enquanto vigorarem `EGRESS_POLICY=EGRESS_POLICY_PROPOSED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED` e `IMPLEMENTATION=NOT_AUTHORIZED`, permanecem estritamente **proibidos e fora de escopo**:

1. **Sem execução real de firewall no host:** nenhum comando `nft`, `iptables` ou `ip6tables` é executado em kernel vivo nem aplicado a host persistente ou produção.
2. **Sem alegação de enforcement ativo:** este documento **não** afirma que regras de egresso DNS estejam ativas em produção (`EGRESS_ENFORCEMENT=NOT_PERFORMED`).
3. **Sem alegação de prevenção DoH estabelecida:** a prevenção de bypass via DoH permanece estritamente em **`DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`** até que proxy/ACL explícita L7 e políticas de aplicativo sejam implementadas e empiricamente homologadas.
4. **Sem bloqueio cego de `tcp dport 443`:** é expressamente proibido introduzir bloqueio genérico ou indiscriminado de `tcp dport 443` (ou equivalentes em `443`) que derrube tráfego HTTPS legítimo.
5. **Sem `flush ruleset`:** nenhuma proposta de política de egresso pode conter `nft flush ruleset` ou apagar regras preexistentes de segurança do host.

---

## 2. Referência Obrigatória ao Inventário de Rede do Host e Reconciliação com Contratos Irmãos

### 2.1 Dependência Obrigatória de `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`

Nenhuma regra de egresso DNS pode ser aprovada, gerada ou aplicada sem referência explícita, versionada e verificada ao inventário de rede do host **`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`**. Na ausência de inventário completo e auditado, o avaliador de política deve falhar fechado (*fail-closed*).

<!-- BEGIN: DNS-EG-INVENTORY-BINDING -->
| # | Domínio do Inventário (`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`) | Dados Obrigatórios Vinculados à Política de Egresso | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 01 | `interfaces` | Lista exaustiva de interfaces físicas, virtuais, loopback (`lo`) e túneis VPN (`VPN_INTERFACE` / `VPN_IFACE`) do host. | Interface de saída não inventariada é rejeitada; tráfego privado VPN nunca escapa por interface pública. |
| 02 | `namespaces` | Inventário de namespaces de rede (`netns`), containers, sandboxes e unidades `systemd` isoladas com acesso à rede. | Namespace de rede não inventariado não pode abrir egresso DNS direto fora do stub/proxy homologado. |
| 03 | `sockets` | Listeners locais autorizados (`127.0.0.53:53`, `::1:53`, `127.0.0.1:5335`, `::1:5335`) e ausência comprovada de bind em `0.0.0.0`/`::`. | Qualquer socket DNS fora de loopback bloqueia aprovação da política de egresso. |
| 04 | `upstreams` | Upstreams homologados por perfil (`LOCAL_RECURSIVE`, `VPN_DNS_ADDRESS` em Split DNS, ou endpoints pinados `DoT`/`DoQ`/`DoH` quando autorizados). | Destino DNS não listado no inventário ou sem ancoragem de perfil/autenticação é bloqueado. |
| 05 | `exceptions` | Exceções documentadas, nominais, com justificativa formal, TTL finito, aprovação via `ActionGate` e escopo mínimo (UID/interface/destino). | Exceção implícita, sem dono, sem expiração ou genérica (`0.0.0.0/0` / `tcp dport 443`) é rejeitada imediatamente. |
<!-- END: DNS-EG-INVENTORY-BINDING -->

### 2.2 Reconciliação com os Contratos DNS Irmãos e Contratos AOS

<!-- BEGIN: DNS-EG-SIBLING-RECONCILIATION -->
| Contrato de Referência | Relação Normativa com `ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1` | Trava / Invariante Preservado |
| --- | --- | --- |
| `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1` | Herda o catálogo `DNS-001..DNS-020` (`RFC 7858`, `RFC 8310`, `RFC 8484`, `RFC 9250`), perfis `LOCAL_RECURSIVE` e `ENCRYPTED_FORWARDING`, erro `UPSTREAM_TRANSPORT_UNAVAILABLE` e separação `Policy`/`Evidence`/`Assurance`/`ActionGate`. | Proibição de fallback silencioso para texto claro e bloqueio de mutação por `AGI.go`. |
| `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1` | Herda `table inet arkhe_dns`, `UNBOUND_UID` numérico, `oifname "lo" accept`, vinculação `VPN_IFACE`/`VPN_DNS` com `FALLBACK=NONE`, proibição de `flush ruleset` e proibição de bloqueio genérico de `tcp dport 443`. | `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`. |
| `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1` | Define que toda verificação empírica futura das regras de egresso ocorre exclusivamente em VM descartável isolada (`arkhe-dns-validation-01`), jamais em host persistente ou produção. | `HOST_MODIFICATION=PROHIBITED`, `PRODUCTION_TARGET=PROHIBITED`, `TESTS=NOT_RUN`. |
| `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` | Fornece a fonte de verdade obrigatória para interfaces, namespaces, sockets, upstreams e exceções documentadas antes de qualquer geração ou carga de regra. | Ausência de inventário bloqueia aprovação e enforcement (`DNS-EG-B01`). |
| `AOS-NET-001` e `AOS-EGRESS-001` | Estabelecem o contrato base de contenção de rede e controle de egresso negado por padrão no plano `P4` do Arkhe Linux. | Egresso não autorizado negado por padrão (*default-deny*) sem quebrar tráfego HTTPS legítimo. |
<!-- END: DNS-EG-SIBLING-RECONCILIATION -->

---

## 3. Invariantes Normativos (`DNS-EG-I01..DNS-EG-I14`)

Todos os **14 invariantes** abaixo operam em modo *fail-closed*; a violação de qualquer um deles invalida integralmente a proposta de política de egresso:

<!-- BEGIN: DNS-EG-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `DNS-EG-I01` | Referência Obrigatória ao Inventário de Rede do Host | Toda proposta de política de egresso DNS referencia explicitamente `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` e cobre seus 5 domínios (`interfaces`, `namespaces`, `sockets`, `upstreams`, `exceptions`). | Ausência de referência ao inventário ou omissão de qualquer domínio rejeita a proposta. |
| `DNS-EG-I02` | Contenção Estrita de UDP/TCP 53 | O egresso direto em UDP/TCP porta `53` é negado por padrão para processos comuns e restrito exclusivamente ao `UNBOUND_UID` numérico (ou stub/upstream homologado conforme o perfil ativo), sem vazamento plaintext em `ENCRYPTED_FORWARDING`. | Permissão irrestrita de porta `53`, ausência de restrição por UID numérico ou fallback plaintext viola o invariante. |
| `DNS-EG-I03` | Governança Fail-Closed de DoT (TCP 853) | DoT (`RFC 7858`/`RFC 8310`, TCP `853`) é bloqueado no baseline `LOCAL_RECURSIVE` v0.1 e, quando autorizado em `ENCRYPTED_FORWARDING`, restringe-se exclusivamente a upstreams autenticados e pinados, falhando fechado com `UPSTREAM_TRANSPORT_UNAVAILABLE` sem downgrade silencioso. | DoT para upstream não autenticado/não pinado ou downgrade silencioso para UDP/TCP `53` viola o invariante. |
| `DNS-EG-I04` | Governança Fail-Closed de DoQ (UDP 853) | DoQ (`RFC 9250`, UDP `853`) é bloqueado no baseline `LOCAL_RECURSIVE` v0.1 e, quando explicitamente habilitado, opera apenas para endpoints homologados e autenticados, falhando fechado sem downgrade silencioso nem ativação simultânea implícita com DoT/DoH. | Egresso DoQ irrestrito, sem autenticação/pinning ou com downgrade silencioso viola o invariante. |
| `DNS-EG-I05` | Governança L7 Explícita de DoH (TCP/UDP 443) | DoH (`RFC 8484`, TCP/UDP `443`) é governado exclusivamente via proxy/ACL explícita, inspeção/roteamento L7 autorizado e lista explícita de endpoints e políticas de aplicativo, jamais por heurística opaca ou bloqueio indiscriminado de porta. | Tentativa de governar DoH sem proxy/ACL explícita ou bypass DoH não autorizado viola o invariante. |
| `DNS-EG-I06` | Honestidade Epistêmica de `DOH_BYPASS_PREVENTION` | Até que proxy/ACL explícita L7 e políticas gerenciadas de aplicativo sejam implementadas e homologadas empiricamente, a política declara obrigatoriamente `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`. | Promoção prematura de `DOH_BYPASS_PREVENTION` para estado estabelecido sem homologação empírica falha a verificação. |
| `DNS-EG-I07` | Proibição Explícita de Bloqueio Cego de `tcp dport 443` | É estritamente proibido bloquear cega ou genericamente `tcp dport 443` (e equivalentes indiscriminados em `443`, incluindo `udp dport 443 drop/reject` sem escopo L7 explícito) por derrubarem tráfego HTTPS/HTTP3 legítimo. | Qualquer regra genérica `tcp dport 443 drop` ou `tcp dport 443 reject` invalida imediatamente a política. |
| `DNS-EG-I08` | Proibição Absoluta de `flush ruleset` e Preservação de Loopback | A política opera isoladamente em `table inet arkhe_dns`, preserva `oifname "lo" accept` e proíbe absolutamente `flush ruleset` ou remoção destrutiva de tabelas alheias. | Presença de `flush ruleset` ou bloqueio de `lo` rejeita a proposta. |
| `DNS-EG-I09` | Isolamento de Split DNS / VPN sem Fallback Público | Egresso DNS destinado a zonas privadas (`PRIVATE_ZONE`) vincula-se estritamente a `VPN_IFACE` e `VPN_DNS` com `FALLBACK=NONE`, bloqueando qualquer vazamento para interfaces ou upstreams públicos em queda da VPN. | Fallback público para zona privada ou ausência de vínculo `VPN_IFACE`/`VPN_DNS` viola o invariante. |
| `DNS-EG-I10` | Isolamento de Namespaces de Rede e Containers | Todo namespace de rede inventariado em `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` deve rotear consultas DNS pelo stub/proxy homologado sem rotas de escape diretas em `53` ou `853`. | Namespace com egresso DNS direto não inventariado ou não governado viola o invariante. |
| `DNS-EG-I11` | Exceções Documentadas, Temporárias e Auditáveis | Qualquer exceção de egresso DNS exige registro prévio no inventário, escopo mínimo (UID, interface, protocolo, destino), TTL finito com expiração automática e aprovação formal via `ActionGate`. | Exceção permanente implícita, curinga (`any`/`0.0.0.0/0`) ou sem aprovação falha o gate. |
| `DNS-EG-I12` | Privacidade de Telemetria e Proibição de FQDNs Crus | Eventos de auditoria e bloqueio de egresso DNS não podem registrar FQDNs crus nem PII por padrão, seguindo os limites de privacidade e pseudonimização `HMAC-SHA-256` do perfil de implementação. | Vazamento de FQDN cru em evidência ou log padrão de egresso viola o invariante. |
| `DNS-EG-I13` | Fronteira de Autoridade (`ActionGate`, AACA e `AGI.go`) | Somente governança autorizada via `ActionGate` pode propor/aprovar alterações de política de egresso; `Assurance` (AACA) apenas observa em modo somente leitura e `AGI.go` é estritamente proibido de mutar regras de egresso DNS. | Mutação originada por `AGI.go`, pelo AACA ou baseada apenas em `PID` viola o invariante. |
| `DNS-EG-I14` | Travas Epistêmicas e Não-Execução no Host | Permanecem imutáveis `EGRESS_POLICY=EGRESS_POLICY_PROPOSED`, `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, sem execução real de firewall no host. | Promoção prematura de qualquer trava ou execução não autorizada em host/produção falha a suíte consumidora. |
<!-- END: DNS-EG-INVARIANTS -->

---

## 4. Matriz de Ameaças (`DNS-EG-TM-01..DNS-EG-TM-12`)

<!-- BEGIN: DNS-EG-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque / Falha | Impacto se Explorada | Controle Normativo (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `DNS-EG-TM-01` | Information Disclosure / Tampering | Processo local (fora do `UNBOUND_UID`) enviando consultas UDP/TCP `53` diretamente para resolvers externos em texto claro. | Bypass de DNSSEC local, vazamento de metadados e envenenamento em trânsito. | Bloqueio *default-deny* de saída `udp/tcp dport 53` fora do `UNBOUND_UID` numérico (`DNS-EG-I02`). |
| `DNS-EG-TM-02` | Tampering / Information Disclosure | Bloqueio seletivo de TCP `853` (DoT) ou UDP `853` (DoQ) para induzir fallback silencioso para UDP/TCP `53` em texto claro. | Degradação silenciosa de confidencialidade e exposição passiva de consultas. | Proibição absoluta de downgrade silencioso; erro `UPSTREAM_TRANSPORT_UNAVAILABLE` (`DNS-EG-I03`, `DNS-EG-I04`). |
| `DNS-EG-TM-03` | Spoofing / Tampering | Conexão DoT (TCP `853`) ou DoQ (UDP `853`) para upstream não homologado ou com certificado TLS/SNI não pinado. | Man-in-the-Middle e manipulação de respostas DNS. | Restrição estrita a upstreams autenticados e pinados (`RFC 8310` Strict Privacy / `RFC 9250`, `DNS-EG-I03`, `DNS-EG-I04`). |
| `DNS-EG-TM-04` | Information Disclosure / Elevation of Privilege | Aplicativo ou navegador realizando bypass silencioso via DoH (`RFC 8484`, TCP/UDP `443`) para provedor não autorizado fora do proxy/ACL. | Evasão completa da política DNS local, de Split DNS e de auditoria de egresso. | Governança L7 exclusiva via proxy/ACL explícita + política de aplicativo + reporte honesto `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` (`DNS-EG-I05`, `DNS-EG-I06`). |
| `DNS-EG-TM-05` | Denial of Service | Regra de firewall aplicando bloqueio cego/genérico de `tcp dport 443` (ou `udp dport 443` indiscriminado) na tentativa ingênua de conter DoH. | Queda generalizada de tráfego HTTPS legítimo, APIs, repositórios de pacotes e atualizações de segurança. | Proibição explícita e verificada em testes negativos de bloqueio cego de `tcp dport 443` (`DNS-EG-I07`). |
| `DNS-EG-TM-06` | Denial of Service / Tampering | Inclusão de `nft flush ruleset` em fragmento de política DNS. | Destruição abrupta de toda a postura de firewall preexistente do host. | Proibição absoluta de `flush ruleset` e escopo isolado em `table inet arkhe_dns` (`DNS-EG-I08`). |
| `DNS-EG-TM-07` | Information Disclosure | Vazamento de consultas de zonas privadas (`PRIVATE_ZONE`) para interfaces públicas durante queda da VPN. | Exposição de nomes internos corporativos/infraestrutura para a internet pública. | Vínculo obrigatório a `VPN_IFACE`/`VPN_DNS` com `forward-first: no` e `FALLBACK=NONE` (`DNS-EG-I09`). |
| `DNS-EG-TM-08` | Elevation of Privilege / Tampering | Aplicação de regras de egresso sem referência a `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` ou com inventário obsoleto. | Interfaces, namespaces ou upstreams não inventariados criam canais ocultos de egresso. | Rejeição *fail-closed* de qualquer proposta sem referência íntegra aos 5 domínios do inventário (`DNS-EG-I01`, `DNS-EG-I10`). |
| `DNS-EG-TM-09` | Elevation of Privilege | Bypass de egresso DNS a partir de container, sandbox ou namespace de rede (`netns`) não inventariado. | Quebra de isolamento de rede entre workloads e egress direto não auditado. | Inventário obrigatório de `namespaces` e encaminhamento exclusivo pelo stub/proxy homologado (`DNS-EG-I10`). |
| `DNS-EG-TM-10` | Elevation of Privilege / Repudiation | Exceção de egresso DNS sem escopo, sem TTL ou sem aprovação formal permanente no firewall. | Abertura persistente de superfície de exfiltração DNS (*DNS tunneling*). | Exceções restritas, temporárias, com expiração automática e aprovação `ActionGate` (`DNS-EG-I11`). |
| `DNS-EG-TM-11` | Information Disclosure | Gravação de FQDNs crus ou PII em logs de bloqueio/inspeção de egresso DNS. | Exposição de histórico de navegação e violação de privacidade normativa. | Proibição padrão de FQDNs crus e uso exclusivo de metadados agregados ou pseudonimização `HMAC-SHA-256` (`DNS-EG-I12`). |
| `DNS-EG-TM-12` | Elevation of Privilege / Repudiation | Mutação de política de egresso por `AGI.go`, pelo AACA ou promoção prematura de `EGRESS_ENFORCEMENT`/`DOH_BYPASS_PREVENTION`. | Perda de governança humana, bypass de `ActionGate` e falsa afirmação de conformidade em produção. | Bloqueio estrito de mutação por `AGI.go`/AACA e travas epistêmicas verificadas pela suíte consumidora (`DNS-EG-I13`, `DNS-EG-I14`). |
<!-- END: DNS-EG-THREAT-MODEL -->

---

## 5. Governança Normativa de Egresso DNS por Protocolo

### 5.1 Matriz Consolidada de Protocolos de Egresso (`UDP/TCP 53`, `DoT 853`, `DoQ 853`, `DoH 443`)

<!-- BEGIN: DNS-EG-PROTOCOL-MATRIX -->
| Protocolo | Transporte / Porta | Estado no Baseline v0.1 (`LOCAL_RECURSIVE`) | Regra em Perfil Cifrado / Explícito | Comportamento *Fail-Closed* Obrigatório |
| --- | --- | --- | --- | --- |
| **DNS Clássico** | `UDP/TCP 53` | Permitido **exclusivamente** para `UNBOUND_UID` numérico (recursão local e `VPN_DNS` via `VPN_IFACE`); **bloqueado** para todos os demais processos/UIDs. | Em `ENCRYPTED_FORWARDING`, egresso plaintext externo em `UDP/TCP 53` é **proibido** (exceto loopback local e exceção VPN explícita inventariada). | Qualquer processo não autorizado tentando `udp/tcp dport 53` recebe rejeição imediata (`reject`), sem vazamento plaintext. |
| **DoT** (`RFC 7858`/`8310`) | `TCP 853` | **Bloqueado** por padrão (`tcp dport 853 reject with tcp reset`) enquanto `LOCAL_RECURSIVE` for o perfil ativo. | Permitido somente para `UNBOUND_UID` rumo a upstreams **autenticados e pinados** (`Strict Privacy`, validação estrita de TLS/SNI/SPKI) listados no inventário. | Falha de handshake TLS, certificado divergente ou indisponibilidade retorna `UPSTREAM_TRANSPORT_UNAVAILABLE`; **proibido downgrade silencioso** para porta `53`. |
| **DoQ** (`RFC 9250`) | `UDP 853` | **Bloqueado** por padrão (`udp dport 853 reject with icmpx type admin-prohibited`) enquanto `LOCAL_RECURSIVE` for o perfil ativo. | Permitido somente quando explicitamente habilitado (nunca simultâneo por padrão com DoT/DoH), restrito a endpoints homologados e autenticados listados no inventário. | Falha de transporte QUIC ou autenticação retorna `UPSTREAM_TRANSPORT_UNAVAILABLE`; **proibido downgrade silencioso** para UDP/TCP `53`. |
| **DoH** (`RFC 8484`) | `TCP/UDP 443` | **Não habilitado** como upstream padrão; **proibido bloqueio cego de `tcp dport 443`**; estado obrigatório `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`. | Governado **exclusivamente** via **proxy/ACL explícita**, inspeção/roteamento L7 autorizado, lista explícita de endpoints/políticas e políticas gerenciadas de aplicativo/navegador. | Sem proxy/ACL L7 homologado, não pode alegar prevenção de bypass DoH; qualquer tentativa de bloqueio cego de `tcp dport 443` é rejeitada como inválida. |
<!-- END: DNS-EG-PROTOCOL-MATRIX -->

### 5.2 Regras Normativas Detalhadas por Superfície

#### 5.2.1 UDP/TCP 53 (DNS Clássico)
- **Contenção de egresso direto não autorizado:** nenhum aplicativo, navegador, script ou agente local pode enviar consultas UDP/TCP `53` diretamente para resolvers externos. Todas as consultas locais convergem para o stub loopback (`127.0.0.53:53` / `::1:53`) -> `Unbound` (`127.0.0.1:5335` / `::1:5335`).
- **Restrição estrita a `UNBOUND_UID` numérico:** no perfil `LOCAL_RECURSIVE`, somente o `UNBOUND_UID` numérico obtido da conta empacotada tem permissão de egresso `udp/tcp dport 53` (para resolução recursiva iterativa ou para `VPN_DNS` vinculado estritamente a `VPN_IFACE`).
- **Ausência de vazamento plaintext em `ENCRYPTED_FORWARDING`:** quando o host operar em `ENCRYPTED_FORWARDING`, o egresso em `UDP/TCP 53` para a internet pública é estritamente bloqueado; nenhuma falha de transporte cifrado pode provocar fallback em texto claro.

#### 5.2.2 DoT — DNS-over-TLS (`TCP 853`, `RFC 7858` / `RFC 8310`)
- **Perfil `LOCAL_RECURSIVE` (baseline v0.1):** `tcp dport 853` é rejeitado para impedir bypass do resolver local via DoT direto por aplicativos.
- **Perfil `ENCRYPTED_FORWARDING` (quando autorizado):** o egresso `tcp dport 853` é permitido exclusivamente para o `UNBOUND_UID` numérico tendo como destino os endereços IP e nomes/pins criptográficos explicitamente homologados em `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`.
- **Fail-closed sem downgrade silencioso:** erro de certificado, expiração, divergência de SNI/SPKI ou timeout encerra a resolução com `UPSTREAM_TRANSPORT_UNAVAILABLE`, jamais degradando para `UDP/TCP 53`.

#### 5.2.3 DoQ — DNS-over-QUIC (`UDP 853`, `RFC 9250`)
- **Perfil `LOCAL_RECURSIVE` (baseline v0.1):** `udp dport 853` é rejeitado para impedir bypass do resolver local via DoQ direto.
- **Controle explícito por upstream/endpoint homologado:** quando explicitamente autorizado em perfil dedicado (sem coexistência implícita simultânea com DoT/DoH), o egresso `udp dport 853` é restrito exclusivamente ao resolver autorizado e aos endpoints homologados no inventário de rede do host.
- **Fail-closed sem downgrade silencioso:** falha na sessão QUIC ou na autenticação do endpoint encerra a consulta com `UPSTREAM_TRANSPORT_UNAVAILABLE`, sem fallback silencioso para UDP/TCP `53`.

#### 5.2.4 DoH — DNS-over-HTTPS (`TCP/UDP 443`, `RFC 8484`) e Proibição de Bloqueio Cego de `tcp dport 443`
- **Proibição explícita de bloqueio cego/genérico de `tcp dport 443`:** é **estritamente proibido** incluir em `nftables`, `iptables` ou qualquer política de egresso regras de bloqueio genérico/indiscriminado como `tcp dport 443 drop`, `tcp dport 443 reject` ou equivalentes que derrubem tráfego HTTPS legítimo (navegação, repositórios de pacotes, APIs TLS, atualizações de segurança e telemetria autorizada). A mesma proibição aplica-se a bloqueio genérico indiscriminado de `udp dport 443` sem política L7/QUIC explicitamente escopada.
- **Governança exclusiva via proxy/ACL explícita:** qualquer governança de DoH (`TCP/UDP 443`) deve ocorrer exclusivamente por meio de:
  1. **Proxy/ACL explícita em camada L7** com roteamento autorizado;
  2. **Inspeção/roteamento autorizado** apenas nos pontos explicitamente declarados em política aprovada pelo `ActionGate`;
  3. **Lista explícita de endpoints e políticas DoH** (allowlist/denylist de endpoints DoH homologados e políticas gerenciadas de navegadores/aplicativos desabilitando DoH oportunista);
  4. **Preservação obrigatória de `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`** até que essa arquitetura L7 seja implementada, testada em VM descartável isolada e formalmente homologada.

### 5.3 Modelo Candidato de Regras `nftables` (Somente Proposta — `EGRESS_ENFORCEMENT=NOT_PERFORMED`)

> **AVISO:** o fragmento abaixo é exclusivamente uma **especificação proposta** (`EGRESS_POLICY=EGRESS_POLICY_PROPOSED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED`). Ele **não foi executado** nem carregado em nenhum host.

<!-- BEGIN: DNS-EG-NFTABLES-PROPOSAL -->
```nft
# Proposta normativa ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1 — NÃO EXECUTADA
# Inventário obrigatório: ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1
# Proibido usar flush ruleset.
# Proibido bloqueio cego/genérico de tcp dport 443.
# Estado obrigatório: DOH_BYPASS_PREVENTION=NOT_ESTABLISHED

table inet arkhe_dns {
    chain output {
        type filter hook output priority 0; policy accept;

        # Preserva comunicação loopback local (systemd-resolved <-> Unbound)
        oifname "lo" accept

        # Split DNS VPN: restrito ao UNBOUND_UID numérico, VPN_IFACE e VPN_DNS (FALLBACK=NONE)
        meta skuid $UNBOUND_UID oifname $VPN_IFACE ip daddr $VPN_DNS udp dport 53 accept
        meta skuid $UNBOUND_UID oifname $VPN_IFACE ip daddr $VPN_DNS tcp dport 53 accept

        # Baseline LOCAL_RECURSIVE: porta 53 de saída apenas para UNBOUND_UID numérico
        meta skuid $UNBOUND_UID udp dport 53 accept
        meta skuid $UNBOUND_UID tcp dport 53 accept

        # Bloqueio de DoT (TCP 853) e DoQ (UDP 853) fora de perfil cifrado homologado
        tcp dport 853 reject with tcp reset
        udp dport 853 reject with icmpx type admin-prohibited

        # Bloqueio de egresso direto UDP/TCP 53 para demais processos/UIDs
        udp dport 53 reject with icmpx type admin-prohibited
        tcp dport 53 reject with tcp reset
    }
}
```
<!-- END: DNS-EG-NFTABLES-PROPOSAL -->

---

## 6. Schema Determinístico de Proposta de Política (`ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL` v0.1)

O contrato estrutural fechado (*Draft 2020-12*, `additionalProperties: false`) consolidado desta proposta está publicado em **`docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json`**.

Para permitir verificação determinística em memória (sem efeitos colaterais de rede ou sistema), toda proposta de configuração de egresso DNS deve obedecer ao schema JSON abaixo e ser avaliada em modo *fail-closed*:

<!-- BEGIN: DNS-EG-PROPOSAL-SCHEMA -->
```json
{
  "schema_id": "ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL",
  "schema_version": "0.1",
  "policy_id": "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1",
  "host_network_inventory_ref": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
  "inventory_domains": {
    "interfaces": ["lo", "eth0", "wg0"],
    "namespaces": ["host-default"],
    "sockets": ["127.0.0.53:53", "127.0.0.1:5335", "::1:5335"],
    "upstreams": ["LOCAL_RECURSIVE"],
    "exceptions": []
  },
  "active_profile": "LOCAL_RECURSIVE",
  "authority": {
    "approved_by": "ActionGate",
    "mutated_by": "human-governance",
    "aaca_mode": "READ_ONLY_OBSERVER"
  },
  "rules": {
    "classic_dns_53": {
      "allow_direct_egress_non_unbound": false,
      "allowed_uid_mode": "NUMERIC_UNBOUND_UID",
      "plaintext_leak_allowed": false
    },
    "dot_tcp_853": {
      "enabled": false,
      "require_authenticated_pinned_upstreams": true,
      "allow_silent_downgrade": false,
      "allowed_upstreams": []
    },
    "doq_udp_853": {
      "enabled": false,
      "require_authenticated_pinned_upstreams": true,
      "allow_silent_downgrade": false,
      "allowed_upstreams": []
    },
    "doh_443": {
      "mode": "PROXY_ACL_EXPLICIT_ONLY",
      "blind_block_tcp_dport_443": false,
      "blind_block_udp_dport_443": false,
      "proxy_acl_configured": false,
      "authorized_l7_routing": false,
      "allowed_endpoints": [],
      "allow_unauthorized_doh_bypass": false
    },
    "vpn_split_dns": {
      "vpn_interface_bound": true,
      "fallback_policy": "NONE"
    },
    "firewall_hygiene": {
      "table_name": "table inet arkhe_dns",
      "preserve_loopback": true,
      "contains_flush_ruleset": false,
      "raw_nft_rules": [
        "oifname \"lo\" accept",
        "meta skuid $UNBOUND_UID udp dport 53 accept",
        "meta skuid $UNBOUND_UID tcp dport 53 accept",
        "tcp dport 853 reject with tcp reset",
        "udp dport 853 reject with icmpx type admin-prohibited",
        "udp dport 53 reject with icmpx type admin-prohibited",
        "tcp dport 53 reject with tcp reset"
      ]
    }
  },
  "telemetry": {
    "log_raw_fqdns": false,
    "pseudonymization": "HMAC-SHA-256"
  },
  "state_locks": {
    "EGRESS_POLICY": "EGRESS_POLICY_PROPOSED",
    "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
    "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED"
  }
}
```
<!-- END: DNS-EG-PROPOSAL-SCHEMA -->

### 6.1 Regras *Fail-Closed* do Validador em Memória

O validador determinístico rejeita imediatamente qualquer proposta que apresente:
1. Ausência ou divergência de `host_network_inventory_ref == "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1"` ou falta de qualquer um dos 5 domínios de `inventory_domains`.
2. Bloqueio cego de `tcp dport 443` (seja via `blind_block_tcp_dport_443 == true` ou via expressão em `raw_nft_rules` contendo `tcp dport 443 drop/reject` ou bloqueio genérico de `dport 443`).
3. Presença de `flush ruleset` ou remoção de `oifname "lo" accept`.
4. Egresso direto UDP/TCP `53` liberado para processos fora do `UNBOUND_UID` numérico ou permissão de vazamento plaintext.
5. DoT (TCP `853`) ou DoQ (UDP `853`) habilitados sem upstreams autenticados/pinados, com `allow_silent_downgrade == true`, ou simultaneamente habilitados sem autorização de perfil único.
6. DoH (`443`) fora do modo `PROXY_ACL_EXPLICIT_ONLY`, com `allow_unauthorized_doh_bypass == true`, ou alegando `DOH_BYPASS_PREVENTION == "ESTABLISHED"` (especialmente sem proxy/ACL e homologação empírica).
7. Promoção indevida de `EGRESS_ENFORCEMENT` (qualquer valor distinto de `NOT_PERFORMED`), `IMPLEMENTATION` (distinto de `NOT_AUTHORIZED`), `FREEZE` (distinto de `NOT_AUTHORIZED`) ou `EGRESS_POLICY` (distinto de `EGRESS_POLICY_PROPOSED`).
8. Mutação originada por `AGI.go`, alteração de política pelo AACA (`aaca_mode != "READ_ONLY_OBSERVER"`), `fallback_policy != "NONE"` na VPN, ou `log_raw_fqdns == true`.

---

## 7. Privacidade, Evidência e Fronteiras de Autoridade

1. **Privacidade por padrão (`DNS-EG-I12`):** eventos de bloqueio ou auditoria de egresso DNS registram apenas metadados estruturais (protocolo, porta, classe de decisão, identificador de regra, referência de identidade de serviço e timestamp UTC), proibindo FQDNs crus por padrão e adotando pseudonimização `HMAC-SHA-256(rotating_secret, canonical_fqdn)` com segredo fora do Evidence Ledger quando correlação for autorizada.
2. **Separação `Policy` / `Evidence` / `Assurance` / `ActionGate` (`DNS-EG-I13`):**
   - `Policy` define a política declarativa somente leitura;
   - `Evidence` registra eventos estruturados sem FQDNs crus;
   - `Assurance` (AACA) observa conformidade em modo somente leitura e nunca altera regras de firewall ou proxy;
   - `ActionGate` medeia autorizações formais e exceções temporárias;
   - `AGI.go` é estritamente proibido de criar, alterar, desativar ou contornar regras de egresso DNS.

---

## 8. Critérios de Aceitação (`DNS-EG-AT-001..DNS-EG-AT-018`) e Testes Negativos (`DNS-EG-NT-001..DNS-EG-NT-010`)

Todos os itens abaixo permanecem estritamente em **`NOT_RUN`** até futura validação controlada em VM descartável isolada (`ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`).

### 8.1 Critérios de Aceitação (`DNS-EG-AT-001..DNS-EG-AT-018`)

<!-- BEGIN: DNS-EG-ACCEPTANCE-TESTS -->
| ID Teste | Invariante | Cenário de Verificação Proposto | Estado Atual |
| --- | --- | --- | --- |
| `DNS-EG-AT-001` | `DNS-EG-I01` | Confirmar vínculo íntegro com `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` cobrindo `interfaces`, `namespaces`, `sockets`, `upstreams` e `exceptions`. | `NOT_RUN` |
| `DNS-EG-AT-002` | `DNS-EG-I02` | Confirmar permissão de saída `UDP/TCP 53` exclusivamente para `UNBOUND_UID` numérico no perfil `LOCAL_RECURSIVE`. | `NOT_RUN` |
| `DNS-EG-AT-003` | `DNS-EG-I02` | Confirmar rejeição imediata de egresso direto `UDP/TCP 53` por usuário/processo não-`unbound`. | `NOT_RUN` |
| `DNS-EG-AT-004` | `DNS-EG-I02` | Confirmar bloqueio de vazamento plaintext `UDP/TCP 53` externo quando `ENCRYPTED_FORWARDING` estiver ativo. | `NOT_RUN` |
| `DNS-EG-AT-005` | `DNS-EG-I03` | Confirmar bloqueio de `TCP 853` (DoT) no baseline `LOCAL_RECURSIVE` v0.1. | `NOT_RUN` |
| `DNS-EG-AT-006` | `DNS-EG-I03` | Confirmar que DoT em `ENCRYPTED_FORWARDING` aceita apenas upstreams autenticados e pinados (`RFC 8310` Strict Privacy). | `NOT_RUN` |
| `DNS-EG-AT-007` | `DNS-EG-I03` | Confirmar retorno `UPSTREAM_TRANSPORT_UNAVAILABLE` sem downgrade silencioso em falha de DoT (`TCP 853`). | `NOT_RUN` |
| `DNS-EG-AT-008` | `DNS-EG-I04` | Confirmar bloqueio de `UDP 853` (DoQ) no baseline `LOCAL_RECURSIVE` v0.1. | `NOT_RUN` |
| `DNS-EG-AT-009` | `DNS-EG-I04` | Confirmar que DoQ (`RFC 9250`), quando explicitamente habilitado, restringe-se a endpoints homologados sem downgrade silencioso. | `NOT_RUN` |
| `DNS-EG-AT-010` | `DNS-EG-I05` | Confirmar que governança DoH (`TCP/UDP 443`) exige proxy/ACL explícita, roteamento/inspeção L7 autorizado e lista explícita de endpoints. | `NOT_RUN` |
| `DNS-EG-AT-011` | `DNS-EG-I06` | Confirmar preservação de `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` na ausência de homologação empírica L7. | `NOT_RUN` |
| `DNS-EG-AT-012` | `DNS-EG-I07` | Confirmar continuidade intacta de tráfego HTTPS legítimo (`tcp dport 443`) sem bloqueio cego no `nftables`. | `NOT_RUN` |
| `DNS-EG-AT-013` | `DNS-EG-I08` | Confirmar validação sintática `nft -c -f` em `table inet arkhe_dns`, preservação de `oifname "lo" accept` e ausência de `flush ruleset`. | `NOT_RUN` |
| `DNS-EG-AT-014` | `DNS-EG-I09` | Confirmar isolamento de Split DNS VPN vinculado a `VPN_IFACE` e `VPN_DNS` com `FALLBACK=NONE` em queda da VPN. | `NOT_RUN` |
| `DNS-EG-AT-015` | `DNS-EG-I10` | Confirmar que namespaces de rede inventariados não possuem egresso DNS direto fora do stub/proxy homologado. | `NOT_RUN` |
| `DNS-EG-AT-016` | `DNS-EG-I11` | Confirmar que exceções documentadas possuem escopo mínimo, TTL finito, expiração automática e aprovação `ActionGate`. | `NOT_RUN` |
| `DNS-EG-AT-017` | `DNS-EG-I12` | Confirmar ausência de FQDNs crus e PII nos eventos de auditoria de egresso DNS. | `NOT_RUN` |
| `DNS-EG-AT-018` | `DNS-EG-I13` | Confirmar bloqueio de tentativa de mutação de política de egresso por `AGI.go` e operação somente leitura do AACA. | `NOT_RUN` |
<!-- END: DNS-EG-ACCEPTANCE-TESTS -->

### 8.2 Testes Negativos Obrigatórios (`DNS-EG-NT-001..DNS-EG-NT-010`)

<!-- BEGIN: DNS-EG-NEGATIVE-TESTS -->
| ID Teste | Ameaça / Invariante | Cenário Negativo (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- |
| `DNS-EG-NT-001` | `DNS-EG-TM-05` / `DNS-EG-I07` | Proposta contendo bloqueio cego/genérico de `tcp dport 443` (`drop`/`reject`) é rejeitada imediatamente. | `NOT_RUN` |
| `DNS-EG-NT-002` | `DNS-EG-TM-06` / `DNS-EG-I08` | Proposta contendo `nft flush ruleset` é rejeitada imediatamente antes de qualquer carga. | `NOT_RUN` |
| `DNS-EG-NT-003` | `DNS-EG-TM-01` / `DNS-EG-I02` | Processo com UID distinto de `UNBOUND_UID` tentando egresso direto `UDP/TCP 53` é bloqueado em modo *fail-closed*. | `NOT_RUN` |
| `DNS-EG-NT-004` | `DNS-EG-TM-02` / `DNS-EG-I03` | Proposta ou runtime tentando downgrade silencioso de DoT (`TCP 853`) para UDP/TCP `53` em texto claro falha fechado. | `NOT_RUN` |
| `DNS-EG-NT-005` | `DNS-EG-TM-03` / `DNS-EG-I04` | Proposta habilitando DoQ (`UDP 853`) para endpoint não autenticado/não inventariado ou com downgrade silencioso é rejeitada. | `NOT_RUN` |
| `DNS-EG-NT-006` | `DNS-EG-TM-04` / `DNS-EG-I05` | Tentativa de bypass DoH não autorizado ou promoção prematura de `DOH_BYPASS_PREVENTION` sem proxy/ACL homologado é rejeitada. | `NOT_RUN` |
| `DNS-EG-NT-007` | `DNS-EG-TM-08` / `DNS-EG-I01` | Proposta sem referência a `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` ou com domínio de inventário ausente é rejeitada. | `NOT_RUN` |
| `DNS-EG-NT-008` | `DNS-EG-TM-07` / `DNS-EG-I09` | Proposta permitindo fallback público para zona privada VPN (`fallback_policy != NONE`) é rejeitada. | `NOT_RUN` |
| `DNS-EG-NT-009` | `DNS-EG-TM-12` / `DNS-EG-I13` | Tentativa de mutação de regra de egresso originada por `AGI.go` ou pelo AACA é rejeitada e auditada. | `NOT_RUN` |
| `DNS-EG-NT-010` | `DNS-EG-TM-12` / `DNS-EG-I14` | Promoção prematura de `EGRESS_ENFORCEMENT`, `IMPLEMENTATION` ou `FREEZE` sem evidência empírica é rejeitada. | `NOT_RUN` |
<!-- END: DNS-EG-NEGATIVE-TESTS -->

---

## 9. Bloqueios Abertos (`DNS-EG-B01..DNS-EG-B12`)

Todos os **12 bloqueios** abaixo permanecem **`OPEN`** e impedem qualquer promoção de `EGRESS_ENFORCEMENT`, `DOH_BYPASS_PREVENTION`, `IMPLEMENTATION` ou `FREEZE`:

<!-- BEGIN: DNS-EG-BLOCKERS -->
| ID | Descrição do Bloqueio | Dependência / Critério de Fechamento | Estado Atual |
| --- | --- | --- | --- |
| `DNS-EG-B01` | Inventário de rede do host `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` ainda não capturado e auditado. | Publicação e verificação completa dos 5 domínios do inventário no ambiente alvo. | `OPEN` |
| `DNS-EG-B02` | Validação empírica em VM descartável (`ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`) ainda não executada. | Conclusão de `VALIDATION_PASS` na VM descartável `arkhe-dns-validation-01`. | `OPEN` |
| `DNS-EG-B03` | Contenção `UDP/TCP 53` por `UNBOUND_UID` numérico ainda não verificada em kernel vivo isolado. | Aprovação empírica de `DNS-EG-AT-002`, `DNS-EG-AT-003` e `DNS-EG-NT-003`. | `OPEN` |
| `DNS-EG-B04` | Bloqueio de DoT (`TCP 853`) no baseline e pinning estrito em `ENCRYPTED_FORWARDING` ainda não validados. | Aprovação empírica de `DNS-EG-AT-005..007` e `DNS-EG-NT-004`. | `OPEN` |
| `DNS-EG-B05` | Bloqueio de DoQ (`UDP 853`) no baseline e controle por endpoint homologado ainda não validados. | Aprovação empírica de `DNS-EG-AT-008`, `DNS-EG-AT-009` e `DNS-EG-NT-005`. | `OPEN` |
| `DNS-EG-B06` | Estratégia L7 de governança DoH (proxy/ACL explícita, roteamento/inspeção autorizada e lista explícita de endpoints) ainda não implementada nem homologada. | Implementação e homologação empírica mantendo `tcp dport 443` livre de bloqueio cego (`DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`). | `OPEN` |
| `DNS-EG-B07` | Reconciliação de firewall preexistente (`nftables`/`ufw`/`iptables`) ainda não executada via preflight `DNS-IM-AT-000`. | Execução limpa de `DNS-IM-AT-000` sem conflito de gerenciadores e sem `flush ruleset`. | `OPEN` |
| `DNS-EG-B08` | Isolamento de Split DNS/VPN (`VPN_IFACE`, `VPN_DNS`, `FALLBACK=NONE`) sem fixture isolada dedicada. | Execução em fixture VPN dedicada comprovando `DNS-EG-AT-014` e `DNS-EG-NT-008`. | `OPEN` |
| `DNS-EG-B09` | Isolamento de namespaces de rede (`netns`) e sandboxes ainda não auditado em runtime. | Evidência empírica de conformidade de todos os `namespaces` inventariados (`DNS-EG-AT-015`). | `OPEN` |
| `DNS-EG-B10` | Fluxo formal de exceções temporárias com expiração automática via `ActionGate` ainda não implementado. | Implementação e teste negativo de expiração/revogação de exceções (`DNS-EG-AT-016`). | `OPEN` |
| `DNS-EG-B11` | Auditoria de privacidade sem FQDNs crus nos eventos de egresso DNS ainda não verificada em runtime. | Comprovação empírica de ausência de FQDNs crus e PII (`DNS-EG-AT-017`). | `OPEN` |
| `DNS-EG-B12` | Aprovação formal de governança (`ActionGate`) para autorizar implementação e congelamento ainda não concedida. | Fechamento de `DNS-EG-B01..DNS-EG-B11` e revisão independente assinada. | `OPEN` |
<!-- END: DNS-EG-BLOCKERS -->

---

## 10. Estado Final Normativo (Travas Obrigatórias)

Todas as travas abaixo permanecem estritamente imutáveis neste artefato normativo:

<!-- BEGIN: DNS-EG-FINAL-STATE -->
```text
EGRESS_POLICY=EGRESS_POLICY_PROPOSED
HOST_NETWORK_INVENTORY_REF=ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1
BLIND_BLOCK_TCP_DPORT_443=PROHIBITED
FLUSH_RULESET=PROHIBITED
UDP_TCP_53_GOVERNANCE=SPECIFIED_FAIL_CLOSED
DOT_TCP_853_GOVERNANCE=SPECIFIED_FAIL_CLOSED
DOQ_UDP_853_GOVERNANCE=SPECIFIED_FAIL_CLOSED
DOH_443_GOVERNANCE=PROXY_ACL_EXPLICIT_ONLY
DOH_BYPASS_PREVENTION=NOT_ESTABLISHED
EGRESS_ENFORCEMENT=NOT_PERFORMED
TESTS=NOT_RUN
HOMOLOGATION=NOT_ESTABLISHED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: DNS-EG-FINAL-STATE -->
