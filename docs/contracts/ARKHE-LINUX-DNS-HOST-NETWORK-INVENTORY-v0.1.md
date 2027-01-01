# Inventário Normativo de Rede do Host para Governança DNS e Pré-Requisito de Egress — `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`
> - **Loop Canônico:** `DF6bLBQPcZw` (ARKHE-LINUX)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Tipo:** Especificação normativa de inventário de rede do host (pré-requisito da política de egress DNS)
> - **Versão:** 0.1
> - **Distribuição-alvo:** `Ubuntu 26.04 LTS — Resolute Raccoon`
> - **Arquitetura inicial:** `x86_64 / amd64` (extensível a `ARM64` mediante perfil próprio)
> - **JSON Schema Draft 2020-12 consolidado:** `docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json`
> - **Travas explícitas de governança e estado epistêmico:**
>   - `HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT`
>   - `RUNTIME_CAPTURE=NOT_PERFORMED`
>   - `EGRESS_ENFORCEMENT=NOT_PERFORMED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT ≠ RUNTIME_CAPTURE ≠ EGRESS_POLICY_READY ≠ EGRESS_ENFORCEMENT ≠ IMPLEMENTATION ≠ FREEZE`

---

## 0. Propósito, Fronteiras, Separação Epistêmica e Referências Cruzadas

### 0.1 Propósito e Fronteiras Normativas

Este documento estabelece a especificação normativa e *fail-closed* **`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1`**, definindo o schema canônico, os invariantes, o modelo de ameaças, os requisitos de integridade e redação, os critérios de aceitação, os casos negativos e os bloqueios abertos do **inventário de rede do host** no Arkhe Linux.

O inventário de rede do host é **pré-requisito técnico e de governança obrigatório** antes da formulação, aprovação ou ativação de qualquer política operacional de **egress DNS** (`nftables`, proxies de saída, contenção de VPN, isolamento de containers e mitigação de bypass DoT/DoH). Sem inventário íntegro, completo, redigido e validado em modo *fail-closed*, nenhuma política de egress pode presumir ausência de caminhos paralelos de resolução ou de vazamento DNS.

Fronteiras obrigatórias nesta fase documental:

1. **Sem coleta em host vivo:** nenhum comando de inspeção de rede em runtime (por exemplo, `ip`, `ss`, `nmcli`, `resolvectl`, `wg`, `iptables`, `nft`) foi executado para produzir este artefato (`RUNTIME_CAPTURE=NOT_PERFORMED`).
2. **Sem aplicação de política de egress:** nenhuma regra de firewall, bloqueio de saída, proxy ou política de rede foi carregada em kernel vivo (`EGRESS_ENFORCEMENT=NOT_PERFORMED`).
3. **Sem autorização de implementação ou congelamento:** este artefato define exclusivamente o contrato normativo e o schema validável em memória (`HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).
4. **Sem fabricação de evidência:** nenhum digest SHA-256 sintético, endereço IP real de ambiente operacional, endereço MAC real, nome de domínio interno cru ou captura simulada apresentada como real é admitido neste documento.

### 0.2 Referências Cruzadas aos Contratos DNS Irmãos

Este contrato integra diretamente a cadeia normativa de DNS do Arkhe Linux no repositório `rafael-arkhe/arkhe-os`:

<!-- BEGIN: DNS-HNI-CROSS-REFERENCES -->
| ID Relação | Contrato Irmão Canônico | Caminho no Repositório | Vínculo Normativo |
| --- | --- | --- | --- |
| `XREF-01` | `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md` | Define o catálogo de protocolos DNS, os listeners loopback permitidos (`127.0.0.53`, `::1`, `127.0.0.1:5335`), a proibição de exposição externa, a regra de que PID isolado não é prova de autoridade e a regra de Split DNS sem vazamento. |
| `XREF-02` | `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md` | Define a pilha candidata (`Unbound + systemd-resolved + nftables`), variáveis VPN (`PRIVATE_ZONE`, `VPN_DNS_ADDRESS`, `VPN_INTERFACE`), `table inet arkhe_dns` sem `flush ruleset`, proibição de bloqueio genérico de `tcp dport 443` e estado `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`. |
| `XREF-03` | `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md` | Define o plano de validação em VM descartável (`arkhe-dns-validation-01`), o preflight somente leitura `DNS-IM-AT-000`, o isolamento do host e a proibição de FQDNs crus ou PII nos artefatos de evidência. |
<!-- END: DNS-HNI-CROSS-REFERENCES -->

---

## 1. Vínculo Explícito de Pré-Requisito para a Política de Egress

A política de egress DNS do Arkhe Linux não pode ser promovida nem ativada às cegas sobre uma topologia desconhecida do host. O portão abaixo vincula formalmente o inventário de rede ao ciclo de egress em modo *fail-closed*:

<!-- BEGIN: DNS-HNI-EGRESS-PREREQUISITE-GATE -->
```text
PREREQUISITE_FOR=ARKHE-LINUX-DNS-EGRESS-POLICY
EGRESS_POLICY_AUTHORIZATION=BLOCKED_UNTIL_INVENTORY_VERIFIED
RUNTIME_CAPTURE_REQUIRED_BEFORE_EGRESS=TRUE
SIMULATED_CAPTURE_ELIGIBLE_FOR_EGRESS=FALSE
UNKNOWN_TOPOLOGY_ACTION=FAIL_CLOSED_DENY_EGRESS_PROMOTION
```
<!-- END: DNS-HNI-EGRESS-PREREQUISITE-GATE -->

### 1.1 Condição Formal de Prontidão (`EGRESS_POLICY_READY`)

Um payload de inventário só pode ser classificado como **`EGRESS_POLICY_READY`** (condição necessária — mas não suficiente por si só para autorização humana — para avançar à fase de política de egress) quando **todas** as condições abaixo forem verdadeiras simultaneamente:

<!-- BEGIN: DNS-HNI-EGRESS-READY-RULE -->
```text
EGRESS_POLICY_READY <=>
    (SCHEMA_VALID == TRUE)
    AND (CAPTURE_ORIGIN == "REAL_RUNTIME")
    AND (DECLARED_AS_REAL == TRUE)
    AND (REDACTION_APPLIED == TRUE)
    AND (RAW_SENSITIVE_DATA_COUNT == 0)
    AND (WILDCARD_DNS_LISTENER_COUNT == 0)
    AND (UNNEUTRALIZED_DHCP_DNS_COUNT == 0)
    AND (UNCONTAINED_VPN_DNS_LEAK_COUNT == 0)
    AND (UNCONTAINED_PROXY_DNS_LEAK_COUNT == 0)
    AND (UNCONTAINED_CONTAINER_DIRECT_DNS53_COUNT == 0)
    AND (OPEN_BLOCKERS_COUNT == 0)
```
<!-- END: DNS-HNI-EGRESS-READY-RULE -->

Qualquer condição ausente, ambígua, desconhecida ou falsa mantém o resultado em **`EGRESS_POLICY_BLOCKED`** e impede a promoção da política de egress.

---

## 2. Invariantes Normativos (`DNS-HNI-I01..DNS-HNI-I14`)

Todos os **14 invariantes** abaixo operam em modo *fail-closed*:

<!-- BEGIN: DNS-HNI-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `DNS-HNI-I01` | Cobertura Integral das 6 Categorias de Rede | Todo inventário válido declara explicitamente as 6 categorias obrigatórias: `interfaces`, `dhcp_clients`, `vpns`, `proxies`, `namespaces_containers` e `local_listeners`. | Ausência de qualquer categoria ou uso de valor nulo/ambíguo rejeita o inventário. |
| `DNS-HNI-I02` | Schema Estrito sem Campos Desconhecidos | O payload segue estritamente `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA` v`0.1` com semântica fechada (`additionalProperties: false`). | Qualquer chave desconhecida, ambígua ou fora do vocabulário normativo dispara rejeição imediata. |
| `DNS-HNI-I03` | Separação Epistêmica entre Captura Simulada e Real | Capturas sintéticas ou simuladas em memória (`SIMULATED`) nunca podem ser declaradas como captura real de runtime (`REAL_RUNTIME`) nem satisfazer o pré-requisito de egress. | Contradição entre `capture_origin`, `declared_as_real` ou promoção de amostra simulada a `EGRESS_POLICY_READY` falha fechado. |
| `DNS-HNI-I04` | Classificação Obrigatória de Interfaces e Zona de Confiança | Toda interface física ou virtual (`eth`, `wlan`, `bridge`, `veth`, `tun`, `tap`, `wireguard`, `loopback`) registra estado administrativo, estado operacional, MTU válido e vínculo explícito de zona de confiança (`trust_zone`). | Interface sem classificação de tipo, MTU inválido ou zona de confiança ausente/desconhecida invalida o inventário. |
| `DNS-HNI-I05` | Visibilidade e Neutralização de Override DHCP | Todo cliente DHCP ativo ou instalado (`systemd-networkd`, `NetworkManager`, `dhclient`, `dhcpcd`) declara suas políticas de override de DNS, NTP e rotas, além do indicador `dhcp_dns_neutralized`. | Cliente DHCP ativo com override de DNS não neutralizado bloqueia `EGRESS_POLICY_READY`. |
| `DNS-HNI-I06` | Isolamento de VPN e Prevenção de Vazamento DNS | Toda VPN inventariada (`WireGuard`, `OpenVPN`, `IPsec`, `Tailscale`/overlays) declara modo (`split-tunnel` ou `full-tunnel`), domínios de Split DNS, vinculação à interface VPN e política de fallback sem vazamento público. | VPN em `split-tunnel` ou `full-tunnel` com `dns_leak_risk` não mitigado ou `fallback_policy != "NONE"` bloqueia `EGRESS_POLICY_READY`. |
| `DNS-HNI-I07` | Rastreamento de Proxies, `NO_PROXY` e Risco de DNS Leak | Todo proxy configurado por variáveis de ambiente ou política de sistema (`SOCKS`, `HTTP`, `HTTPS`) registra lista `NO_PROXY`, lado de resolução DNS (`REMOTE_PROXY` vs `LOCAL_HOST`), risco de DNS leak e risco de bypass DoH. | Proxy com resolução local não controlada, credenciais em claro ou risco de DNS leak sem contenção bloqueia `EGRESS_POLICY_READY`. |
| `DNS-HNI-I08` | Inventário de Namespaces e Containers | Todo namespace de rede (`netns`) e runtime de containers (`Docker`, `Podman`, `containerd`, `Kubernetes`) declara interfaces `veth`/`bridge`, modo de montagem de `/etc/resolv.conf`, política de rota de saída e se há egresso direto possível na porta `53`. | Container ou `netns` com egresso direto não contido na porta `53` ou `/etc/resolv.conf` apontando para resolver externo não autorizado bloqueia `EGRESS_POLICY_READY`. |
| `DNS-HNI-I09` | Restrição de Listeners Locais e Proibição de Wildcard DNS | Todo listener TCP/UDP em portas DNS (`53`, `853`, `443`, `5335`, `5353`, `5355`) declara endereço de bind (`loopback` vs wildcard `0.0.0.0`/`::`), serviço esperado e nota de autoridade. | Listener DNS vinculado a wildcard `0.0.0.0` ou `::` (exceto serviço HTTPS de aplicação explícito fora de resolver DNS) bloqueia `EGRESS_POLICY_READY`. |
| `DNS-HNI-I10` | PID Insuficiente como Prova de Autoridade | O campo de processo/serviço em listeners locais tem valor estritamente diagnóstico; PID isolado nunca é aceito como prova criptográfica ou de controle de acesso, preservando `DNS-I13` do catálogo irmão. | Tentativa de usar `pid` isolado como fundamento de autorização de egress viola o contrato. |
| `DNS-HNI-I11` | Integridade Criptográfica e Proveniência de Captura Futura | Toda captura futura registra os 9 campos obrigatórios de integridade (`capture_id`, `host_profile_hash`, `captured_at_utc`, `collector_mode`, `collector_version`, `schema_version`, `payload_sha256`, `redaction_applied`, `capture_origin`). | Ausência de qualquer campo de integridade ou digest inválido rejeita o payload. |
| `DNS-HNI-I12` | Redação e Minimização de Dados Sensíveis | É estritamente proibido armazenar FQDNs crus, credenciais/senhas em URLs de proxy, chaves privadas VPN, PII ou endereços MAC/IP públicos não redigidos no inventário exportado. | Detecção de FQDN cru, credencial em claro ou `redaction_applied != true` falha fechado. |
| `DNS-HNI-I13` | Coerência com os Contratos DNS Irmãos | O inventário preserva integralmente a separação de papéis (`systemd-resolved` em `127.0.0.53`, `Unbound` em `127.0.0.1:5335`), proibição de `flush ruleset`, proibição de bloqueio genérico de `tcp dport 443` e honestidade sobre DoH. | Contradição com `XREF-01`, `XREF-02` ou `XREF-03` invalida a conformidade. |
| `DNS-HNI-I14` | Imutabilidade das Travas Epistêmicas nesta Fase | Enquanto o documento permanecer em rascunho normativo, as 5 travas obrigatórias (`HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT`, `RUNTIME_CAPTURE=NOT_PERFORMED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`) permanecem inalteradas. | Qualquer promoção prematura ou alegação de captura/execução real falha a suíte consumidora. |
<!-- END: DNS-HNI-INVARIANTS -->

---

## 3. Modelo de Ameaças (`DNS-HNI-TM-01..DNS-HNI-TM-12`)

A matriz abaixo cataloga as **12 ameaças** diretamente associadas ao inventário de rede do host e à transição para a política de egress:

<!-- BEGIN: DNS-HNI-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque / Falha de Inventário | Categoria Afetada | Mitigação Normativa |
| --- | --- | --- | --- | --- |
| `DNS-HNI-TM-01` | Tampering / Elevation of Privilege | Interface virtual não inventariada (`veth`, `tun`, `tap`, `bridge`) usada como rota oculta de saída DNS contornando `nftables`. | `interfaces`, `namespaces_containers` | Inventário exaustivo de interfaces físicas e virtuais com `trust_zone` obrigatório (`DNS-HNI-I01`, `DNS-HNI-I04`). |
| `DNS-HNI-TM-02` | Spoofing / Tampering | Cliente DHCP (`NetworkManager`, `systemd-networkd`, `dhclient`, `dhcpcd`) sobrescrevendo `/etc/resolv.conf`, DNS ou rotas padrão silenciosamente. | `dhcp_clients` | Auditoria explícita de `dns_override_policy`, `ntp_override_policy`, `route_override_policy` e `dhcp_dns_neutralized` (`DNS-HNI-I05`). |
| `DNS-HNI-TM-03` | Information Disclosure | Vazamento de consultas DNS de domínios internos em VPN `split-tunnel` ou durante queda do túnel (`WireGuard`/`OpenVPN`/`IPsec`/`Tailscale`). | `vpns` | Registro de modo de túnel, `vpn_dns_bound_to_interface`, `fallback_policy: "NONE"` e bloqueio de egress se `dns_leak_risk` ativo (`DNS-HNI-I06`). |
| `DNS-HNI-TM-04` | Information Disclosure / Spoofing | Vazamento de DNS local em clientes proxy (`HTTP`/`HTTPS`/`SOCKS` resolvendo nomes localmente em vez de via proxy ou via bypass `NO_PROXY`). | `proxies` | Classificação de `dns_resolution_side`, auditoria de `NO_PROXY` e avaliação explícita de `dns_leak_risk` (`DNS-HNI-I07`). |
| `DNS-HNI-TM-05` | Tampering / Information Disclosure | Bypass de política DNS via proxy HTTPS/DoH não inventariado na porta `443`. | `proxies`, `local_listeners` | Mapeamento de `doh_bypass_risk` e preservação da honestidade normativa de `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` (`DNS-HNI-I07`, `DNS-HNI-I13`). |
| `DNS-HNI-TM-06` | Elevation of Privilege / Bypass | Container (`Docker`/`Podman`/`containerd`/`Kubernetes`) ou `netns` montando `/etc/resolv.conf` com resolver público externo e saindo direto na porta `53`. | `namespaces_containers` | Inventário de `resolv_conf_mode`, `egress_route_policy` e bloqueio *fail-closed* quando `direct_dns_53_possible == true` sem contenção (`DNS-HNI-I08`). |
| `DNS-HNI-TM-07` | Denial of Service / Elevation of Privilege | Listener DNS local vinculado a wildcard `0.0.0.0` ou `::` expondo resolvedor aberto (*open resolver*) ou mDNS (`5353`) na rede. | `local_listeners` | Classificação estrita de `bind_scope` (`LOOPBACK_ONLY` vs `WILDCARD`) e rejeição *fail-closed* de wildcard DNS (`DNS-HNI-I09`). |
| `DNS-HNI-TM-08` | Spoofing / Repudiation | Uso de PID efêmero coletado no inventário como credencial de autorização para regras de egress. | `local_listeners` | Declaração normativa `pid_authority_note` proibindo uso de PID isolado como prova de autoridade (`DNS-HNI-I10`). |
| `DNS-HNI-TM-09` | Tampering / Repudiation | Captura simulada ou sintética apresentada como captura real de runtime para aprovar prematuramente a política de egress. | Metadados de captura | Separação estrita `capture_origin` (`SIMULATED` vs `REAL_RUNTIME`) e rejeição automática no validador (`DNS-HNI-I03`). |
| `DNS-HNI-TM-10` | Information Disclosure | Vazamento de FQDNs crus, credenciais em URLs de proxy (`user:pass@`), chaves de VPN ou PII em relatórios de inventário exportados. | Integridade e Redação | Regra `redaction_applied == true`, scanner *fail-closed* de FQDNs crus e credenciais em claro (`DNS-HNI-I12`). |
| `DNS-HNI-TM-11` | Tampering | Injeção de campos desconhecidos ou ambíguos no JSON de inventário para mascarar topologia ou enganar consumidores downstream. | Schema completo | Schema fechado sem campos extras e validação estrita de tipos e enums (`DNS-HNI-I02`). |
| `DNS-HNI-TM-12` | Repudiation / Tampering | Adulteração pós-captura do arquivo de inventário ou uso de snapshot obsoleto após mudança de topologia do host. | Evidência de captura | 9 campos de integridade com `payload_sha256`, `captured_at_utc` e verificação de frescor antes do egress (`DNS-HNI-I11`). |
<!-- END: DNS-HNI-THREAT-MODEL -->

---

## 4. Schema Normativo de Inventário de Rede do Host (`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA` v`0.1`)

O inventário de rede do host estrutura-se em **6 categorias normativas obrigatórias**, além dos blocos de metadados de captura, integridade/redação e avaliação de pré-requisito de egress.

<!-- BEGIN: DNS-HNI-CATEGORIES -->
| # | Chave no Schema | Domínio Inventariado | Relevância para Política de Egress DNS |
| --- | --- | --- | --- |
| 01 | `interfaces` | Interfaces físicas e virtuais | Define zonas de confiança, links ativos, túneis e pontes por onde pacotes DNS podem trafegar. |
| 02 | `dhcp_clients` | Clientes DHCP | Identifica fontes dinâmicas capazes de sobrescrever `/etc/resolv.conf`, servidores DNS, NTP ou rotas padrão. |
| 03 | `vpns` | Túneis e overlays VPN | Mapeia domínios de Split DNS, modo `split-tunnel`/`full-tunnel` e vetores de vazamento DNS em falha de túnel. |
| 04 | `proxies` | Proxies de ambiente e sistema | Identifica resolução DNS local vs remota, listas `NO_PROXY` e caminhos potenciais de bypass DoH/HTTPS. |
| 05 | `namespaces_containers` | Namespaces (`netns`) e containers | Revela interfaces `veth`/`bridge`, `/etc/resolv.conf` montado e rotas de saída que podem contornar o stub local. |
| 06 | `local_listeners` | Listeners locais TCP/UDP | Audita binds em loopback vs wildcard (`0.0.0.0`/`::`), stubs (`127.0.0.53`, `127.0.0.1:5335`) e portas DNS (`53`, `853`, `443`, `5335`, `5353`). |
<!-- END: DNS-HNI-CATEGORIES -->

### 4.1 Categoria 1 — Interfaces Físicas e Virtuais (`interfaces`)

Cada entrada em `interfaces` representa uma interface de rede do host (física ou virtual) com os campos obrigatórios:

- `name` (`string`): nome lógico/redigido da interface (ex.: `lo`, `eth0`, `wlan0`, `br0`, `veth0`, `tun0`, `tap0`, `wg0`).
- `kind` (`enum`): estritamente um de `eth`, `wlan`, `bridge`, `veth`, `tun`, `tap`, `wireguard`, `loopback`.
- `admin_state` (`enum`): `UP` ou `DOWN`.
- `oper_state` (`enum`): `UP`, `DOWN`, `UNKNOWN` ou `DORMANT`.
- `mtu` (`integer`): inteiro positivo válido (`68 <= mtu <= 65536`, contemplando `65536` padrão da interface `loopback` no Linux).
- `trust_zone` (`enum`): vínculo explícito de zona de confiança — `LOOPBACK`, `LAN_TRUSTED`, `WAN_UNTRUSTED`, `VPN_TUNNEL`, `CONTAINER_BRIDGE`, `ISOLATED_TEST`.
- `has_default_route` (`boolean`): indica se a interface carrega rota padrão de saída.
- `mac_redacted` (`string`): identificador redigido/hasheado (ex.: `redacted:mac:01` ou `NONE` para `loopback`/`tun`/`wireguard`); endereço MAC físico cru é proibido em exportações.

### 4.2 Categoria 2 — Clientes DHCP (`dhcp_clients`)

Cada entrada em `dhcp_clients` representa um gerenciador ou cliente DHCP instalado ou ativo no host:

- `client` (`enum`): `systemd-networkd`, `NetworkManager`, `dhclient`, `dhcpcd`.
- `active` (`boolean`): indica se o cliente está ativo em runtime.
- `managed_interfaces` (`list[string]`): lista de nomes de interfaces sob gestão deste cliente.
- `dns_override_policy` (`enum`): `IGNORE_DHCP_DNS`, `ACCEPT_DHCP_DNS`, `EXPLICIT_SPLIT_ONLY`, `NOT_APPLICABLE`.
- `ntp_override_policy` (`enum`): `IGNORE_DHCP_NTP`, `ACCEPT_DHCP_NTP`, `NOT_APPLICABLE`.
- `route_override_policy` (`enum`): `EXPLICIT_ONLY`, `ACCEPT_DEFAULT_ROUTE`, `IGNORE_DHCP_ROUTES`, `NOT_APPLICABLE`.
- `dhcp_dns_neutralized` (`boolean`): `true` somente quando servidores DNS anunciados por DHCP não podem sobrescrever o resolvedor local nem criar rota de fallback silencioso.

### 4.3 Categoria 3 — VPNs (`vpns`)

Cada entrada em `vpns` representa um túnel ou overlay VPN presente no host:

- `provider_kind` (`enum`): `WireGuard`, `OpenVPN`, `IPsec`, `Tailscale`, `OverlayOther`.
- `interface_name` (`string`): interface associada ao túnel (ex.: `wg0`, `tun0`, `tailscale0`).
- `active` (`boolean`): estado operacional do túnel.
- `tunnel_mode` (`enum`): `split-tunnel` ou `full-tunnel`.
- `split_dns_zones_hashed` (`list[string]`): hashes ou marcadores redigidos das zonas privadas configuradas (ex.: `zone_hash:corp01`; FQDNs crus são estritamente proibidos).
- `vpn_dns_bound_to_interface` (`boolean`): confirma que o tráfego para o DNS privado está vinculado exclusivamente à interface VPN.
- `fallback_policy` (`enum`): `NONE` (obrigatório para *fail-closed*), `PUBLIC_FALLBACK` (bloqueia egress) ou `UNKNOWN` (bloqueia egress).
- `dns_leak_risk` (`enum`): `MITIGATED`, `HIGH` ou `UNKNOWN`.

### 4.4 Categoria 4 — Proxies (`proxies`)

Cada entrada em `proxies` inventaria configurações de proxy em variáveis de ambiente ou no nível do sistema operacional:

- `source` (`enum`): `ENV_VAR` (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`), `SYSTEM_PROXY`, `APP_MANAGED`.
- `protocol` (`enum`): `SOCKS5`, `SOCKS5H`, `SOCKS4`, `HTTP`, `HTTPS`.
- `endpoint_redacted` (`string`): destino redigido/hasheado sem credenciais (ex.: `proxy_ref:corp_egress_01:3128`; proibido `usuario:senha@` ou FQDN cru).
- `no_proxy_entries_redacted` (`list[string]`): entradas redigidas da lista de bypass `NO_PROXY` (ex.: `127.0.0.1`, `::1`, `localhost`, `cidr:10.0.0.0/8`).
- `dns_resolution_side` (`enum`): `REMOTE_PROXY`, `LOCAL_HOST` ou `UNKNOWN`.
- `dns_leak_risk` (`enum`): `MITIGATED`, `HIGH` ou `UNKNOWN`.
- `doh_bypass_risk` (`enum`): `NOT_ESTABLISHED`, `MITIGATED` ou `HIGH`.

### 4.5 Categoria 5 — Namespaces e Containers (`namespaces_containers`)

Cada entrada em `namespaces_containers` inventaria namespaces de rede (`netns`) e runtimes de container presentes no host:

- `runtime` (`enum`): `netns`, `Docker`, `Podman`, `containerd`, `Kubernetes`.
- `namespace_id_redacted` (`string`): identificador redigido/hasheado do namespace ou rede isolada.
- `bridge_or_veth` (`list[string]`): interfaces virtuais (`veth*`, `docker0`, `cni0`, `podman0`, `br-*`) conectadas ao namespace.
- `resolv_conf_mode` (`enum`): `HOST_STUB_BOUND`, `RUNTIME_EMBEDDED_DNS`, `CUSTOM_MOUNTED_EXTERNAL`, `UNKNOWN`.
- `egress_route_policy` (`enum`): `RESTRICTED_VIA_HOST_POLICY`, `NAT_MASQUERADE_OPEN`, `ISOLATED_NO_EGRESS`, `UNKNOWN`.
- `direct_dns_53_possible` (`boolean`): indica se workloads no namespace podem alcançar porta `53` externa diretamente sem passar pelo resolvedor local do host.

### 4.6 Categoria 6 — Listeners Locais (`local_listeners`)

Cada entrada em `local_listeners` representa um socket de escuta relevante para resolução ou transporte DNS:

- `protocol` (`enum`): `TCP` ou `UDP`.
- `bind_address` (`string`): endereço vinculado (ex.: `127.0.0.53`, `127.0.0.1`, `::1`, `0.0.0.0`, `::`).
- `bind_scope` (`enum`): `LOOPBACK_ONLY`, `INTERFACE_SCOPED` ou `WILDCARD`.
- `port` (`integer`): porta monitorada (`53`, `853`, `443`, `5335`, `5353`, `5355` ou outra porta explicitamente catalogada).
- `role` (`enum`): `SYSTEMD_RESOLVED_STUB`, `UNBOUND_RECURSIVE`, `MDNS_RESPONDER`, `LLMNR_RESPONDER`, `DOH_ENDPOINT`, `DOT_ENDPOINT`, `HTTPS_APPLICATION`, `OTHER_DNS`.
- `expected_service` (`string`): unidade ou serviço esperado (ex.: `systemd-resolved.service`, `unbound.service`).
- `expected_pid_diagnostic_only` (`integer | null`): PID observado apenas para diagnóstico local; `null` em especificações e capturas sem processo ativo.
- `pid_authority_note` (`string`): nota obrigatória reafirmando que PID isolado não constitui prova de identidade ou autoridade (`PID_NOT_AUTHORITY_PROOF`).

### 4.7 Template Estruturado JSON (`host-network-inventory.json v0.1`)

O contrato estrutural fechado (*Draft 2020-12*, `additionalProperties: false`) consolidado deste inventário está publicado em **`docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json`**.

O bloco abaixo representa o schema estruturado canônico em modo rascunho (`SIMULATED` / não capturado em runtime real, sem hashes SHA-256 fabricados):

<!-- BEGIN: DNS-HNI-SCHEMA-JSON -->
```json
{
  "schema_id": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA",
  "schema_version": "0.1",
  "contract_id": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
  "egress_prerequisite_for": "ARKHE-LINUX-DNS-EGRESS-POLICY",
  "capture": {
    "capture_id": "draft-template-000",
    "host_profile_hash": "<sha256-hex-64>",
    "captured_at_utc": "2026-12-30T00:00:00Z",
    "collector_mode": "READ_ONLY_NOT_EXECUTED",
    "collector_version": "0.1.0-draft",
    "schema_version": "0.1",
    "payload_sha256": "<sha256-hex-64>",
    "redaction_applied": true,
    "capture_origin": "SIMULATED",
    "declared_as_real": false
  },
  "interfaces": [
    {
      "name": "lo",
      "kind": "loopback",
      "admin_state": "UP",
      "oper_state": "UP",
      "mtu": 65536,
      "trust_zone": "LOOPBACK",
      "has_default_route": false,
      "mac_redacted": "NONE"
    },
    {
      "name": "eth0",
      "kind": "eth",
      "admin_state": "UP",
      "oper_state": "UP",
      "mtu": 1500,
      "trust_zone": "WAN_UNTRUSTED",
      "has_default_route": true,
      "mac_redacted": "redacted:mac:01"
    }
  ],
  "dhcp_clients": [
    {
      "client": "systemd-networkd",
      "active": true,
      "managed_interfaces": ["eth0"],
      "dns_override_policy": "IGNORE_DHCP_DNS",
      "ntp_override_policy": "IGNORE_DHCP_NTP",
      "route_override_policy": "EXPLICIT_ONLY",
      "dhcp_dns_neutralized": true
    }
  ],
  "vpns": [
    {
      "provider_kind": "WireGuard",
      "interface_name": "wg0",
      "active": false,
      "tunnel_mode": "split-tunnel",
      "split_dns_zones_hashed": ["zone_hash:private01"],
      "vpn_dns_bound_to_interface": true,
      "fallback_policy": "NONE",
      "dns_leak_risk": "MITIGATED"
    }
  ],
  "proxies": [
    {
      "source": "ENV_VAR",
      "protocol": "HTTPS",
      "endpoint_redacted": "proxy_ref:none",
      "no_proxy_entries_redacted": ["127.0.0.1", "::1", "localhost"],
      "dns_resolution_side": "REMOTE_PROXY",
      "dns_leak_risk": "MITIGATED",
      "doh_bypass_risk": "NOT_ESTABLISHED"
    }
  ],
  "namespaces_containers": [
    {
      "runtime": "netns",
      "namespace_id_redacted": "netns_hash:default",
      "bridge_or_veth": [],
      "resolv_conf_mode": "HOST_STUB_BOUND",
      "egress_route_policy": "RESTRICTED_VIA_HOST_POLICY",
      "direct_dns_53_possible": false
    }
  ],
  "local_listeners": [
    {
      "protocol": "UDP",
      "bind_address": "127.0.0.53",
      "bind_scope": "LOOPBACK_ONLY",
      "port": 53,
      "role": "SYSTEMD_RESOLVED_STUB",
      "expected_service": "systemd-resolved.service",
      "expected_pid_diagnostic_only": null,
      "pid_authority_note": "PID_NOT_AUTHORITY_PROOF"
    },
    {
      "protocol": "UDP",
      "bind_address": "127.0.0.1",
      "bind_scope": "LOOPBACK_ONLY",
      "port": 5335,
      "role": "UNBOUND_RECURSIVE",
      "expected_service": "unbound.service",
      "expected_pid_diagnostic_only": null,
      "pid_authority_note": "PID_NOT_AUTHORITY_PROOF"
    }
  ],
  "open_blockers": ["DNS-HNI-B01", "DNS-HNI-B02"],
  "egress_readiness": "EGRESS_POLICY_BLOCKED"
}
```
<!-- END: DNS-HNI-SCHEMA-JSON -->

---

## 5. Integridade, Redação/Minimização de Dados Sensíveis e Evidência de Captura Futura

### 5.1 9 Campos Obrigatórios de Integridade de Captura Futura

Quando a captura em ambiente autorizado for aprovada futuramente (em modo estritamente somente leitura), o envelope `capture` deve registrar obrigatoriamente os **9 campos de integridade** abaixo (mais `declared_as_real` para anti-fraude epistêmica):

<!-- BEGIN: DNS-HNI-INTEGRITY-FIELDS -->
| # | Campo Obrigatório | Tipo | Finalidade Normativa |
| --- | --- | --- | --- |
| 01 | `capture_id` | `string` | Identificador único e determinístico da sessão de coleta. |
| 02 | `host_profile_hash` | `string` | Hash SHA-256 pseudonimizado do perfil do host (sem hostname cru ou PII). |
| 03 | `captured_at_utc` | `string` | Carimbo de tempo UTC em formato ISO-8601 da coleta. |
| 04 | `collector_mode` | `string` | Modo de coleta (`READ_ONLY_RUNTIME` em coleta real; `READ_ONLY_NOT_EXECUTED` em rascunho/simulação). |
| 05 | `collector_version` | `string` | Versão auditável do coletor somente leitura utilizado. |
| 06 | `schema_version` | `string` | Versão do schema validado (`0.1`). |
| 07 | `payload_sha256` | `string` | Digest SHA-256 calculado sobre o payload final já redigido. |
| 08 | `redaction_applied` | `boolean` | Confirmação explícita (`true`) de que todas as regras de redação foram aplicadas antes da persistência. |
| 09 | `capture_origin` | `enum` | Origem epistêmica da amostra: `SIMULATED` ou `REAL_RUNTIME`. |
<!-- END: DNS-HNI-INTEGRITY-FIELDS -->

### 5.2 Regras de Redação e Minimização de Dados Sensíveis

1. **Proibição de FQDNs crus:** nenhum domínio interno, corporativo ou público real pode constar em claro no inventário exportado; zonas privadas usam `zone_hash:<id>` ou `<REDACTED_FQDN>`.
2. **Proibição de credenciais e chaves:** credenciais em URLs de proxy (`usuario:senha@`), chaves privadas WireGuard/IPsec/OpenVPN, tokens Tailscale e segredos de ambiente são estritamente proibidos.
3. **Minimização de identificadores de enlace e rede:** endereços MAC físicos reais e IPs públicos de identificação pessoal devem ser substituídos por referências redigidas (`redacted:mac:<n>`, `proxy_ref:<id>`).
4. **Coleta futura estritamente somente leitura:** o futuro coletor autorizado jamais pode modificar interfaces, tabelas de roteamento, `/etc/resolv.conf`, regras de firewall ou serviços durante a captura.

---

## 6. Regras *Fail-Closed* do Validador em Memória

Todo validador consumidor de `host-network-inventory.json v0.1` deve falhar fechado (`ValueError` / rejeição imediata) diante de qualquer uma das violações abaixo:

1. **Payload incompleto:** ausência de qualquer chave de topo obrigatória (`schema_id`, `schema_version`, `contract_id`, `egress_prerequisite_for`, `capture`, `interfaces`, `dhcp_clients`, `vpns`, `proxies`, `namespaces_containers`, `local_listeners`, `open_blockers`, `egress_readiness`) ou ausência de campo obrigatório em qualquer item de categoria.
2. **Campos desconhecidos ou ambíguos:** presença de qualquer chave não prevista no schema fechado (no nível raiz, em `capture` ou dentro de qualquer item das 6 categorias).
3. **Captura simulada declarada como real:**
   - `capture_origin == "SIMULATED"` combinado com `declared_as_real == True`; ou
   - `capture_origin == "SIMULATED"` combinado com `collector_mode == "READ_ONLY_RUNTIME"`; ou
   - `capture_origin == "SIMULATED"` combinado com `egress_readiness == "EGRESS_POLICY_READY"`.
4. **Violação de redação ou vazamento de dados sensíveis:** `redaction_applied != True`, presença de FQDN cru, presença de credenciais em claro (`://user:pass@`) ou endereço MAC físico cru.
5. **Violação dos pré-requisitos de egress ao declarar `EGRESS_POLICY_READY`:**
   - Qualquer listener DNS (`port` em `{53, 853, 5335, 5353, 5355}` ou `role != "HTTPS_APPLICATION"`) com `bind_scope == "WILDCARD"` ou `bind_address` em `{"0.0.0.0", "::"}`;
   - Qualquer cliente DHCP ativo com `dhcp_dns_neutralized != True` ou `dns_override_policy == "ACCEPT_DHCP_DNS"`;
   - Qualquer VPN ativa com `dns_leak_risk != "MITIGATED"`, `vpn_dns_bound_to_interface != True` ou `fallback_policy != "NONE"`;
   - Qualquer proxy com `dns_leak_risk != "MITIGATED"` ou `dns_resolution_side == "LOCAL_HOST"`;
   - Qualquer namespace/container com `direct_dns_53_possible == True` ou `resolv_conf_mode == "CUSTOM_MOUNTED_EXTERNAL"`;
   - Lista `open_blockers` não vazia ao declarar `EGRESS_POLICY_READY`.
6. **Autoridade indevida de PID:** qualquer listener com `pid_authority_note != "PID_NOT_AUTHORITY_PROOF"`.

---

## 7. Critérios de Aceitação (`DNS-HNI-AT-001..016`) e Casos Negativos (`DNS-HNI-NT-001..010`)

Todos os critérios de aceitação e casos negativos abaixo permanecem estritamente no estado **`NOT_RUN`** enquanto `RUNTIME_CAPTURE=NOT_PERFORMED` e `EGRESS_ENFORCEMENT=NOT_PERFORMED`.

### 7.1 Critérios de Aceitação (`DNS-HNI-AT-001..DNS-HNI-AT-016`)

<!-- BEGIN: DNS-HNI-ACCEPTANCE-TESTS -->
| ID Teste | Invariante | Critério de Aceitação Normativo | Estado Atual |
| --- | --- | --- | --- |
| `DNS-HNI-AT-001` | `DNS-HNI-I01` | Inventário contém integralmente as 6 categorias obrigatórias sem omissões. | `NOT_RUN` |
| `DNS-HNI-AT-002` | `DNS-HNI-I02` | Payload passa na validação estrita de schema v`0.1` sem campos desconhecidos. | `NOT_RUN` |
| `DNS-HNI-AT-003` | `DNS-HNI-I03` | Envelope `capture` distingue sem ambiguidade `SIMULATED` e `REAL_RUNTIME` com `declared_as_real` coerente. | `NOT_RUN` |
| `DNS-HNI-AT-004` | `DNS-HNI-I04` | Todas as interfaces físicas e virtuais (`eth`, `wlan`, `bridge`, `veth`, `tun`, `tap`, `wireguard`, `loopback`) possuem estado, MTU e `trust_zone` válidos. | `NOT_RUN` |
| `DNS-HNI-AT-005` | `DNS-HNI-I05` | Clientes DHCP (`systemd-networkd`, `NetworkManager`, `dhclient`, `dhcpcd`) têm políticas de override de DNS/NTP/rotas auditadas e DNS DHCP neutralizado. | `NOT_RUN` |
| `DNS-HNI-AT-006` | `DNS-HNI-I06` | VPNs (`WireGuard`, `OpenVPN`, `IPsec`, `Tailscale`) têm modo de túnel, vinculação à interface e `fallback_policy: "NONE"` verificados. | `NOT_RUN` |
| `DNS-HNI-AT-007` | `DNS-HNI-I07` | Proxies (`ENV_VAR`, `SYSTEM_PROXY`) registram protocolo (`SOCKS`/`HTTP`/`HTTPS`), `NO_PROXY`, lado de resolução DNS e risco de leak. | `NOT_RUN` |
| `DNS-HNI-AT-008` | `DNS-HNI-I08` | Namespaces (`netns`) e containers (`Docker`, `Podman`, `containerd`, `Kubernetes`) documentam `veth`/`bridge`, `resolv.conf` montado e rotas de saída. | `NOT_RUN` |
| `DNS-HNI-AT-009` | `DNS-HNI-I09` | Listeners locais TCP/UDP nas portas DNS (`53`, `853`, `443`, `5335`, `5353`) confirmam bind estrito em loopback (`127.0.0.53`, `127.0.0.1`, `::1`). | `NOT_RUN` |
| `DNS-HNI-AT-010` | `DNS-HNI-I10` | Todos os listeners preservam `pid_authority_note == "PID_NOT_AUTHORITY_PROOF"` sem usar PID como autoridade. | `NOT_RUN` |
| `DNS-HNI-AT-011` | `DNS-HNI-I11` | Envelope de captura futura apresenta os 9 campos de integridade e `payload_sha256` íntegro. | `NOT_RUN` |
| `DNS-HNI-AT-012` | `DNS-HNI-I12` | Redação aplicada (`redaction_applied == true`) com zero FQDNs crus, zero credenciais em claro e zero MACs físicos crus. | `NOT_RUN` |
| `DNS-HNI-AT-013` | `DNS-HNI-I13` | Inventário mantém coerência com `XREF-01`, `XREF-02` e `XREF-03` (stubs loopback, anti-loop e honestidade DoH). | `NOT_RUN` |
| `DNS-HNI-AT-014` | `DNS-HNI-I14` | Coletor futuro executa em modo estritamente somente leitura sem alterar estado do host. | `NOT_RUN` |
| `DNS-HNI-AT-015` | `DNS-HNI-I01` | Verificador independente recalcula `payload_sha256` e confirma elegibilidade de pré-requisito para a política de egress. | `NOT_RUN` |
| `DNS-HNI-AT-016` | `DNS-HNI-I14` | Promoção para `EGRESS_POLICY_READY` ocorre somente com zero bloqueios abertos (`DNS-HNI-B01..B12`) e captura real verificada. | `NOT_RUN` |
<!-- END: DNS-HNI-ACCEPTANCE-TESTS -->

### 7.2 Casos Negativos (*Fail-Closed* — `DNS-HNI-NT-001..DNS-HNI-NT-010`)

<!-- BEGIN: DNS-HNI-NEGATIVE-TESTS -->
| ID Teste | Ameaça / Invariante | Cenário Negativo (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- |
| `DNS-HNI-NT-001` | `DNS-HNI-TM-11` / `DNS-HNI-I01` | Payload com categoria obrigatória ausente (ex.: sem `proxies` ou sem `local_listeners`) deve ser rejeitado imediatamente. | `NOT_RUN` |
| `DNS-HNI-NT-002` | `DNS-HNI-TM-11` / `DNS-HNI-I02` | Payload contendo campo desconhecido ou ambíguo em qualquer nível deve ser rejeitado pelo schema fechado. | `NOT_RUN` |
| `DNS-HNI-NT-003` | `DNS-HNI-TM-09` / `DNS-HNI-I03` | Captura `SIMULATED` declarada como real (`declared_as_real: true`) ou reivindicando `EGRESS_POLICY_READY` deve ser rejeitada. | `NOT_RUN` |
| `DNS-HNI-NT-004` | `DNS-HNI-TM-07` / `DNS-HNI-I09` | Listener DNS vinculado a wildcard `0.0.0.0` ou `::` deve bloquear `EGRESS_POLICY_READY`. | `NOT_RUN` |
| `DNS-HNI-NT-005` | `DNS-HNI-TM-02` / `DNS-HNI-I05` | Cliente DHCP ativo com `dhcp_dns_neutralized: false` ou `ACCEPT_DHCP_DNS` deve bloquear `EGRESS_POLICY_READY`. | `NOT_RUN` |
| `DNS-HNI-NT-006` | `DNS-HNI-TM-03` / `DNS-HNI-I06` | VPN ativa em `split-tunnel` com `fallback_policy: "PUBLIC_FALLBACK"` ou `dns_leak_risk: "HIGH"` deve bloquear `EGRESS_POLICY_READY`. | `NOT_RUN` |
| `DNS-HNI-NT-007` | `DNS-HNI-TM-04` / `DNS-HNI-I07` | Proxy com `dns_resolution_side: "LOCAL_HOST"` ou `dns_leak_risk: "HIGH"` deve bloquear `EGRESS_POLICY_READY`. | `NOT_RUN` |
| `DNS-HNI-NT-008` | `DNS-HNI-TM-06` / `DNS-HNI-I08` | Container ou `netns` com `direct_dns_53_possible: true` ou `/etc/resolv.conf` externo não autorizado deve bloquear `EGRESS_POLICY_READY`. | `NOT_RUN` |
| `DNS-HNI-NT-009` | `DNS-HNI-TM-10` / `DNS-HNI-I12` | Inventário contendo FQDN cru, credenciais em URL de proxy, MAC físico cru ou `redaction_applied: false` deve falhar fechado. | `NOT_RUN` |
| `DNS-HNI-NT-010` | `DNS-HNI-TM-08` / `DNS-HNI-I10` | Listener omitindo ou adulterando `pid_authority_note: "PID_NOT_AUTHORITY_PROOF"` ou tentativa de declarar `EGRESS_POLICY_READY` com bloqueios abertos deve falhar fechado. | `NOT_RUN` |
<!-- END: DNS-HNI-NEGATIVE-TESTS -->

---

## 8. Bloqueios Abertos (`DNS-HNI-B01..DNS-HNI-B12`)

Todos os **12 bloqueios** abaixo permanecem explicitamente em estado **`OPEN`** até conclusão da captura real somente leitura em ambiente autorizado e validação independente:

<!-- BEGIN: DNS-HNI-BLOCKERS -->
| ID Bloqueio | Condição de Bloqueio | Impacto *Fail-Closed* | Estado Atual |
| --- | --- | --- | --- |
| `DNS-HNI-B01` | Coleta real somente leitura do inventário de rede ainda não executada em ambiente autorizado (`RUNTIME_CAPTURE=NOT_PERFORMED`). | Impede classificação `EGRESS_POLICY_READY` e mantém política de egress bloqueada. | `OPEN` |
| `DNS-HNI-B02` | Mapa real de interfaces físicas e virtuais (`eth`, `wlan`, `bridge`, `veth`, `tun`, `tap`, `wireguard`, `loopback`) e zonas de confiança não auditado. | Impede definição final de regras de interface no egress. | `OPEN` |
| `DNS-HNI-B03` | Estado real dos clientes DHCP (`systemd-networkd`, `NetworkManager`, `dhclient`, `dhcpcd`) e neutralização de override de DNS não comprovados. | Mantém risco de sobrescrita dinâmica de `/etc/resolv.conf`. | `OPEN` |
| `DNS-HNI-B04` | Inventário real de túneis VPN (`WireGuard`, `OpenVPN`, `IPsec`, `Tailscale`) e verificação de ausência de vazamento DNS não realizados. | Impede liberação de regras de Split DNS e VPN no egress. | `OPEN` |
| `DNS-HNI-B05` | Inventário real de proxies (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` e proxy de sistema) e risco de DNS leak/DoH não auditados. | Mantém `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED` e bloqueia promoção de egress. | `OPEN` |
| `DNS-HNI-B06` | Inventário real de `netns` e containers (`Docker`/`Podman`/`containerd`/`Kubernetes`) e rotas diretas na porta `53` não auditados. | Impede garantia de que workloads em containers não contornam o resolvedor local. | `OPEN` |
| `DNS-HNI-B07` | Auditoria real de listeners locais TCP/UDP (`53`, `853`, `443`, `5335`, `5353`) e ausência de binds wildcard (`0.0.0.0`/`::`) não concluída. | Impede garantia de isolamento de superfície de escuta. | `OPEN` |
| `DNS-HNI-B08` | Coletor somente leitura auditável ainda não implementado nem verificado em VM descartável (`IMPLEMENTATION=NOT_AUTHORIZED`). | Bloqueia geração de evidência de captura real. | `OPEN` |
| `DNS-HNI-B09` | Pipeline automático de redação de FQDNs crus, credenciais e endereços MAC/IP sensíveis não validado sobre capturas reais. | Bloqueia exportação de inventário por risco de vazamento de PII/segredos. | `OPEN` |
| `DNS-HNI-B10` | Recálculo independente de `payload_sha256` e validação dos 9 campos de integridade ainda não executados em artefato real. | Mantém `EVIDENCE_INTEGRITY=NOT_VERIFIED`. | `OPEN` |
| `DNS-HNI-B11` | Especificação formal da política de egress DNS dependente deste inventário ainda não aprovada nem vinculada a evidência real. | Mantém `EGRESS_ENFORCEMENT=NOT_PERFORMED`. | `OPEN` |
| `DNS-HNI-B12` | Aprovação humana explícita e encerramento dos gates anteriores (`DNS-HNI-B01..B11`) ainda não concedidos. | Mantém `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | `OPEN` |
<!-- END: DNS-HNI-BLOCKERS -->

---

## 9. Estado Final Normativo (Travas Obrigatórias)

Todas as travas abaixo permanecem imutáveis enquanto esta especificação estiver em estágio normativo de rascunho:

<!-- BEGIN: DNS-HNI-FINAL-STATE -->
```text
HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT
RUNTIME_CAPTURE=NOT_PERFORMED
EGRESS_ENFORCEMENT=NOT_PERFORMED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: DNS-HNI-FINAL-STATE -->
