# Catálogo de Protocolos DNS e Contrato de Serviço de Resolução Segura — `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1`
> - **Loop Canônico:** `DF6bLBQPcZw` (ARKHE-LINUX)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Tipo:** Catálogo de protocolos e contrato de serviço de resolução DNS
> - **Versão:** 0.1
> - **Status:** SPECIFIED_DRAFT
> - **Distribuição-base proposta:** Ubuntu 26.04 LTS
> - **Arquitetura inicial:** x86_64, extensível a ARM64
> - **Implementação candidata:** Unbound + systemd-resolved
> - **Implementação autorizada:** NÃO
> - **Testes:** NÃO EXECUTADOS
> - **Homologação:** NÃO ESTABELECIDA

---

## 1. Classificação Explícita e Metadados Normativos

Este documento estabelece o catálogo normativo de protocolos DNS e o contrato arquitetural, de segurança, de isolamento, de resiliência e de governança do serviço de resolução segura no Arkhe Linux. Nenhuma configuração operacional de `Unbound`, `systemd-resolved`, `nftables` ou código de runtime é produzida ou autorizada por este artefato.

```text
Tipo: Catálogo de protocolos e contrato de serviço de resolução DNS
Versão: 0.1
Status: SPECIFIED_DRAFT
Distribuição-base proposta: Ubuntu 26.04 LTS
Arquitetura inicial: x86_64, extensível a ARM64
Implementação candidata: Unbound + systemd-resolved
Implementação autorizada: NÃO
Testes: NÃO EXECUTADOS
Homologação: NÃO ESTABELECIDA
```

---

## 2. Separação Conceitual Obrigatória

Toda especificação, implementação futura, auditoria e evidência de DNS no Arkhe Linux deve preservar rigorosamente as duas separações conceituais abaixo:

1. **Separação de papéis no ecossistema DNS:**
   - `DNS protocol` (RFC 1035/1034) ≠ `DNS resolver` ≠ `DNS authority`
   - O **protocolo DNS** define formato de mensagens, tipos de registros (RR), regras de compressão, resolução de nomes e semântica de transporte sobre UDP/TCP/TLS/HTTPS/QUIC.
   - O **resolvedor DNS** (`DNS resolver`) é o componente cliente/recursivo ou encaminhador que executa consultas em nome do sistema operacional, aplica validação DNSSEC, política de Split DNS, cache e controle de acesso local.
   - A **autoridade DNS** (`DNS authority`) é o servidor autoritativo detentor da zona assinada ou não assinada; o Arkhe Linux **não** atua como servidor autoritativo público no escopo deste contrato.
2. **Separação entre autenticidade e confidencialidade:**
   - `DNSSEC` ≠ criptografia (DNSSEC garante autenticidade e integridade, não confidencialidade de transporte).
   - **DNSSEC** autentica criptograficamente a origem e a integridade das respostas DNS por meio de cadeia de confiança desde a âncora raiz (`trust anchor`), mas não cifra consultas nem respostas em trânsito.
   - **Confidencialidade de transporte** (proteção contra observação passiva e manipulação em trânsito no enlace) é provida por protocolos de transporte cifrado (`DoT`, `DoH`, `DoQ`), os quais por sua vez não substituem a validação criptográfica de origem do DNSSEC.

---

## 3. Tabela Inicial de Invariantes, Ameaças, Enforcement e Verificação

A tabela consolidada abaixo vincula os domínios críticos do contrato aos respectivos invariantes (`DNS-I01..DNS-I14`), ameaças (`DNS-T01..DNS-T18`), mecanismos de enforcement normativo e testes propostos (`DNS-AT-001..DNS-AT-028`, todos `NOT_RUN`).

<!-- BEGIN: DNS-OVERVIEW-MATRIX -->
| Domínio Normativo | Invariantes Vinculados | Ameaças Cobertas | Mecanismo de Enforcement Proposto | Testes de Verificação (`NOT_RUN`) |
| --- | --- | --- | --- | --- |
| Validação DNSSEC e não rebaixamento | `DNS-I01`, `DNS-I02` | `DNS-T01`, `DNS-T02`, `DNS-T03` | Ponto único de validação DNSSEC no `Unbound` com rejeição estrita de `BOGUS` e `INDETERMINATE` como falha fechada | `DNS-AT-001`, `DNS-AT-002`, `DNS-AT-003`, `DNS-AT-004` |
| Proveniência de Trust Anchors | `DNS-I03` | `DNS-T04`, `DNS-T05` | Âncora raiz verificável com atualização auditável (`RFC 5011`) e proteção de integridade em disco | `DNS-AT-005`, `DNS-AT-006` |
| Confidencialidade e não fallback silencioso | `DNS-I04`, `DNS-I05` | `DNS-T06`, `DNS-T07`, `DNS-T08` | Perfis `LOCAL_RECURSIVE` e `ENCRYPTED_FORWARDING` com erro `UPSTREAM_TRANSPORT_UNAVAILABLE` em falha cifrada | `DNS-AT-007`, `DNS-AT-008`, `DNS-AT-009`, `DNS-AT-010` |
| Privacidade de consulta (`QNAME` e ECS) | `DNS-I06` | `DNS-T09`, `DNS-T10` | `QNAME minimisation` (`RFC 9156`) obrigatório e proibição de `ECS` (`RFC 7871`) por padrão | `DNS-AT-011`, `DNS-AT-012` |
| Isolamento de listeners e rede local | `DNS-I07`, `DNS-I08` | `DNS-T11`, `DNS-T12` | Listeners restritos a `127.0.0.53`, `::1`, `127.0.0.1:5335` + filtragem `nftables` sem exposição externa | `DNS-AT-013`, `DNS-AT-014`, `DNS-AT-015` |
| Split DNS e isolamento de VPN | `DNS-I09` | `DNS-T13`, `DNS-T14` | Roteamento explícito por domínio sem inferência implícita e bloqueio *fail-closed* em queda de VPN | `DNS-AT-016`, `DNS-AT-017`, `DNS-AT-018` |
| Resiliência de cache e `serve-expired` | `DNS-I10`, `DNS-I11` | `DNS-T15`, `DNS-T16` | Estados explícitos de cache (`RFC 2308`, `RFC 9520`, `RFC 8767`) sem jamais contornar DNSSEC | `DNS-AT-019`, `DNS-AT-020`, `DNS-AT-021`, `DNS-AT-022` |
| Integração Arkhe, evidência e autoridade | `DNS-I12`, `DNS-I13`, `DNS-I14` | `DNS-T17`, `DNS-T18` | Separação `Policy`/`Evidence`/`Assurance`/`ActionGate`, redação de nomes consultados e bloqueio de mutação por `AGI.go` | `DNS-AT-023`, `DNS-AT-024`, `DNS-AT-025`, `DNS-AT-026`, `DNS-AT-027`, `DNS-AT-028` |
<!-- END: DNS-OVERVIEW-MATRIX -->

---

## 4. Parte A — Catálogo de Protocolos

### 4.0 Registro Primário de Protocolo (`ARKHE-NET-DNS-001`)

<!-- BEGIN: DNS-PRIMARY-RECORD -->
| Campo | Valor Normativo |
| --- | --- |
| Identificador Primário | `ARKHE-NET-DNS-001` |
| Nome do Protocolo | Domain Name System (DNS) — Protocolo Base |
| Referência Normativa Primária | `RFC 1035` (`https://www.rfc-editor.org/rfc/rfc1035`) |
| Referência Conceitual Complementar | `RFC 1034` (`https://www.rfc-editor.org/rfc/rfc1034`) |
| Estado no Catálogo | `CATALOGED` |
| Escopo no Arkhe Linux | Protocolo base de resolução de nomes consumido pelo serviço de resolução segura (`Unbound` + `systemd-resolved`) |
<!-- END: DNS-PRIMARY-RECORD -->

### 4.0.1 Catálogo Normativo Ampliado (`DNS-001` a `DNS-020`)

O catálogo ampliado registra integralmente as **20 RFCs** que fundamentam o protocolo base, extensões de transporte, validação DNSSEC, privacidade, resiliência e gestão de trust anchors no Arkhe Linux.

<!-- BEGIN: DNS-PROTOCOL-CATALOG -->
| ID Catálogo | RFC | Título / Escopo Técnico | Categoria | Estado Normativo |
| --- | --- | --- | --- | --- |
| `DNS-001` | `RFC 1034` | Domain Names — Concepts and Facilities (`https://www.rfc-editor.org/rfc/rfc1034`) | Núcleo DNS | `CATALOGED` |
| `DNS-002` | `RFC 1035` | Domain Names — Implementation and Specification (`https://www.rfc-editor.org/rfc/rfc1035`) | Núcleo DNS | `CATALOGED` |
| `DNS-003` | `RFC 2181` | Clarifications to the DNS Specification (precedência de credibilidade e TTL) | Núcleo DNS | `CATALOGED` |
| `DNS-004` | `RFC 2308` | Negative Caching of DNS Queries (NXDOMAIN e NODATA) | Cache e Resiliência | `SPECIFIED` |
| `DNS-005` | `RFC 6891` | Extension Mechanisms for DNS — EDNS(0) | Extensão de Protocolo | `SPECIFIED` |
| `DNS-006` | `RFC 7766` | DNS Transport over TCP — Implementation Requirements | Transporte | `SPECIFIED` |
| `DNS-007` | `RFC 9210` | DNS Transport over TCP — Operational Requirements | Transporte | `SPECIFIED` |
| `DNS-008` | `RFC 4033` | DNS Security Introduction and Requirements (DNSSEC) | DNSSEC | `SPECIFIED` |
| `DNS-009` | `RFC 4034` | Resource Records for the DNS Security Extensions (RRSIG, DNSKEY, DS, NSEC) | DNSSEC | `SPECIFIED` |
| `DNS-010` | `RFC 4035` | Protocol Modifications for the DNS Security Extensions | DNSSEC | `SPECIFIED` |
| `DNS-011` | `RFC 9364` | DNS Security Extensions (DNSSEC) — Consolidação Moderna | DNSSEC | `SPECIFIED` |
| `DNS-012` | `RFC 7858` | Specification for DNS over Transport Layer Security (DoT) | Transporte Cifrado | `SPECIFIED_OPTIONAL_PROFILE` |
| `DNS-013` | `RFC 8310` | Usage Profiles for DNS over TLS and DNS over DTLS (Strict Privacy) | Transporte Cifrado | `SPECIFIED_OPTIONAL_PROFILE` |
| `DNS-014` | `RFC 8484` | DNS Queries over HTTPS (DoH) | Transporte Cifrado | `CATALOGED_OPTIONAL` |
| `DNS-015` | `RFC 9250` | DNS over Dedicated QUIC Connections (DoQ) | Transporte Cifrado | `CATALOGED_OPTIONAL` |
| `DNS-016` | `RFC 9520` | Negative Caching of DNS Resolution Failures | Cache e Resiliência | `SPECIFIED` |
| `DNS-017` | `RFC 8767` | Serving Stale Data to Improve DNS Resiliency (`serve-expired`) | Cache e Resiliência | `SPECIFIED` |
| `DNS-018` | `RFC 9156` | DNS Query Name Minimisation to Improve Privacy (`QNAME minimisation`) | Privacidade | `SPECIFIED` |
| `DNS-019` | `RFC 7871` | Client Subnet in DNS Queries (ECS) | Privacidade / Restrito | `CATALOGED` |
| `DNS-020` | `RFC 5011` | Automated Updates of DNS Security (DNSSEC) Trust Anchors | Trust Anchors | `SPECIFIED` |
<!-- END: DNS-PROTOCOL-CATALOG -->

### 4.1 Política de Uso dos Protocolos Catalogados

A classificação de uso abaixo governa a adoção dos protocolos catalogados em `DNS-001..DNS-020` no Arkhe Linux:

- **Obrigatórios (Baseline Núcleo, Segurança e Privacidade):**
  - `RFC 1034`, `RFC 1035`, `RFC 2181`, `RFC 2308`, `RFC 6891`, `RFC 7766`, `RFC 9210` (núcleo de resolução, TCP operacional, EDNS(0) e cache negativo).
  - `RFC 4033`, `RFC 4034`, `RFC 4035`, `RFC 9364`, `RFC 5011` (validação DNSSEC obrigatória e gestão verificável de trust anchors).
  - `RFC 9156` (`QNAME minimisation` habilitado por padrão para reduzir exposição de subdomínios) e `RFC 9520` (cache de falhas de resolução para contenção de tempestades de retentativa).
- **Recomendados:**
  - `RFC 7858` e `RFC 8310` (DoT em modo Strict Privacy com autenticação de nome/certificado do upstream) sempre que o perfil `ENCRYPTED_FORWARDING` estiver selecionado.
- **Condicionais (Auditáveis e Restritos):**
  - `RFC 8767` (`serve-expired`): permitido somente sob política explícita, com limite estrito de janela de expiração, emissão obrigatória de evidência de serviço expirado e proibição absoluta de contornar ou substituir validação DNSSEC.
- **Opcionais (Catalogados, Não Habilitados por Padrão):**
  - `RFC 8484` (DoH) e `RFC 9250` (DoQ): catalogados como perfis alternativos de encaminhamento cifrado, nunca habilitados simultaneamente por padrão com DoT ou entre si para evitar ambiguidade de roteamento e diagnóstico.
- **Proibidos por Padrão:**
  - `RFC 7871` (`ECS` — Client Subnet in DNS Queries): proibido por padrão por vazar prefixo de rede do cliente para servidores autoritativos e upstreams; qualquer exceção exigiria política explícita e revisão de privacidade.
  - Encaminhamento em texto claro (UDP/TCP 53 sem cifra) quando o perfil `ENCRYPTED_FORWARDING` estiver ativo: estritamente proibido, sem fallback silencioso.

---

## 5. Parte B — Arquitetura do Serviço DNS

### 5.1 Responsabilidades e Não-Responsabilidades Explícitas

**Responsabilidades do Serviço DNS do Arkhe Linux:**
1. Resolver nomes DNS para aplicações locais de forma determinística, auditável e com validação DNSSEC centralizada.
2. Aplicar política explícita de Split DNS para domínios corporativos, de VPN ou de infraestrutura interna sem vazamento para upstreams públicos.
3. Enforçar perfis de transporte (`LOCAL_RECURSIVE` ou `ENCRYPTED_FORWARDING`) em modo *fail-closed*, sem degradação silenciosa para texto claro.
4. Manter cache positivo, negativo (`RFC 2308`), de falhas (`RFC 9520`) e serviço expirado controlado (`RFC 8767`) sem jamais servir registros `BOGUS`.
5. Emitir eventos mínimos de evidência preservando a privacidade dos nomes consultados por padrão.

**Não-Responsabilidades Explícitas:**
1. **Não é servidor autoritativo público (`DNS authority`):** não hospeda zonas públicas, não realiza transferências `AXFR`/`IXFR` externas e não assina zonas.
2. **Não é mecanismo de criptografia fim a fim de aplicação:** DNSSEC não substitui TLS/mTLS na camada de aplicação.
3. **Não é provedor de identidade de processo:** o serviço DNS não substitui controle de acesso baseado em credenciais de sistema/MAC/AppArmor/SELinux ou tokens de autoridade Arkhe; PID isolado nunca é aceito como prova de identidade.
4. **Não autoriza mutação dinâmica de política por agentes:** componentes como `AGI.go` consomem resolução, mas não modificam configuração, trust anchors ou rotas de Split DNS.

### 5.2 Componentes Arquiteturais (`DNS-M01` a `DNS-M12`)

<!-- BEGIN: DNS-MODULES -->
| ID Módulo | Nome do Módulo | Responsabilidade Principal | Candidato / Fronteira |
| --- | --- | --- | --- |
| `DNS-M01` | Local Stub Listener | Receber consultas locais das aplicações em `127.0.0.53` e `::1` via interface stub padrão do sistema | `systemd-resolved` |
| `DNS-M02` | Split DNS Policy Router | Classificar domínios explicitamente configurados para rotas privadas/VPN versus resolução padrão, sem inferência implícita | `systemd-resolved` + política Arkhe |
| `DNS-M03` | Recursive & Forwarding Resolver Core | Executar resolução recursiva iterativa (`LOCAL_RECURSIVE`) ou encaminhamento cifrado (`ENCRYPTED_FORWARDING`) em `127.0.0.1:5335` | `Unbound` |
| `DNS-M04` | DNSSEC Validator Engine | Executar validação criptográfica completa (`RFC 4033/4034/4035/9364`) como ponto único de decisão DNSSEC | `Unbound` |
| `DNS-M05` | Trust Anchor Manager | Gerenciar âncora raiz verificável, atualização automatizada (`RFC 5011`) e verificação de integridade de trust anchors | `Unbound` (`unbound-anchor`) |
| `DNS-M06` | Encrypted Upstream Transport Adapter | Gerenciar sessões `DoT` (`RFC 7858`/`8310`) e, quando explicitamente habilitado, `DoH` (`RFC 8484`) ou `DoQ` (`RFC 9250`) com validação estrita de certificado | `Unbound` |
| `DNS-M07` | QNAME Minimisation & Privacy Filter | Aplicar `RFC 9156` e bloquear envio de `ECS` (`RFC 7871`) por padrão | `Unbound` |
| `DNS-M08` | Multi-State Cache & Stale Controller | Gerenciar cache positivo, negativo (`RFC 2308`), de falhas (`RFC 9520`) e `serve-expired` (`RFC 8767`) auditável | `Unbound` |
| `DNS-M09` | Network Isolation & Firewall Guard | Impedir exposição externa de listeners DNS e restringir egresso DNS conforme perfil ativo | `nftables` + namespaces/systemd |
| `DNS-M10` | Policy & Configuration Loader | Carregar políticas declarativas imutáveis em runtime (somente leitura para o serviço) | `DNS_POLICY_ENGINE` (`NOT_IMPLEMENTED`) |
| `DNS-M11` | Privacy-Preserving Evidence Adapter | Emitir os 9 eventos mínimos obrigatórios de auditoria sem registrar nomes consultados por padrão | `DNS_EVIDENCE_ADAPTER` (`NOT_IMPLEMENTED`) |
| `DNS-M12` | Assurance & ActionGate Observer Bridge | Expor telemetria somente leitura ao AACA (`Assurance`) e receber decisões de contenção via `ActionGate` | Integração Arkhe (`NOT_IMPLEMENTED`) |
<!-- END: DNS-MODULES -->

### 5.3 Fluxo Canônico de Resolução

```text
Application -> systemd-resolved -> Split DNS Policy / Unbound
```

1. A aplicação local consulta a interface padrão do sistema (`nsswitch` / `/etc/resolv.conf` apontando para o stub local `127.0.0.53` ou `::1`).
2. O `systemd-resolved` (`DNS-M01` / `DNS-M02`) avalia exclusivamente regras explícitas de **Split DNS** configuradas para interfaces privadas/VPN.
3. Para o tráfego geral (e domínios delegados ao resolvedor seguro), o `systemd-resolved` encaminha a consulta ao `Unbound` local em `127.0.0.1:5335` (`DNS-M03`).
4. O `Unbound` executa `QNAME minimisation` (`DNS-M07`), consulta o cache (`DNS-M08`), realiza resolução iterativa ou encaminhamento cifrado (`DNS-M06`) e aplica a validação DNSSEC (`DNS-M04`) usando a âncora gerenciada por `DNS-M05`.

### 5.4 Seleção de `Unbound` e Integração Sem Loops com `systemd-resolved`

- **Implementação candidata:** `Unbound` (`https://unbound.docs.nlnetlabs.nl/`) é selecionado como implementação candidata do núcleo recursivo/validador por ser um resolvedor validante focado, maduro, com suporte nativo a DNSSEC (`RFC 4033/4034/4035/9364`), `RFC 5011`, `QNAME minimisation` (`RFC 9156`), `DoT` (`RFC 7858`/`8310`), `RFC 8767`, `RFC 9520` e isolamento de privilégios (`chroot`/usuário sem privilégios).
- **Ausência de loops de resolução:** `Unbound` **nunca** pode apontar para `127.0.0.53`, para `/etc/resolv.conf` gerenciado pelo `systemd-resolved`, nem para si mesmo (`127.0.0.1:5335`). O encaminhamento é estritamente unidirecional: `systemd-resolved` -> `Unbound` (`127.0.0.1:5335`) -> raiz autoritativa (em `LOCAL_RECURSIVE`) ou upstream cifrado explícito (em `ENCRYPTED_FORWARDING`).
- **Ponto único de decisão DNSSEC:** toda validação criptográfica DNSSEC é centralizada exclusivamente no `Unbound` (`DNS-M04`). O `systemd-resolved` opera sem duplicar validação DNSSEC conflitante sobre respostas já validadas pelo `Unbound`, eliminando divergências de estado (*split-brain* de validação) e preservando o bit `AD` somente quando autenticado pelo `Unbound` na interface loopback confiável.

---

## 6. Parte C — Política de Segurança

### 6.1 Estados DNSSEC Obrigatórios e Proibição de Rebaixamento

O motor de validação (`DNS-M04`) deve classificar toda resposta DNS em exatamente um dos quatro estados normativos abaixo:

| Estado DNSSEC | Definição Normativa | Comportamento Obrigatório (*Fail-Closed*) |
| --- | --- | --- |
| `SECURE` | Cadeia de confiança validada criptograficamente da âncora raiz até o RRset final, dentro da janela de validade das assinaturas `RRSIG`. | Resposta aceita e entregue com estado autenticado. |
| `INSECURE` | Ausência criptograficamente provada de delegação DNSSEC (prova `NSEC`/`NSEC3` válida de que o domínio pai não publicou registro `DS`). | Resposta aceita **sem** flag de autenticidade DNSSEC (`AD=0`), sujeita à política local. |
| `BOGUS` | Assinatura inválida, expirada, algoritmo proibido, registro `DS` presente sem `DNSKEY`/`RRSIG` válido ou prova de inexistência adulterada. | **Rejeição obrigatória** com erro `DNS_DNSSEC_BOGUS` (`SERVFAIL` no protocolo); resposta jamais entregue à aplicação. |
| `INDETERMINATE` | Impossibilidade de concluir a validação por ausência de âncora aplicável, falha de transporte ou erro interno de validação. | Tratado em modo *fail-closed* com erro `DNS_DNSSEC_INDETERMINATE`; nunca promovido a `SECURE` nem rebaixado silenciosamente a `INSECURE`. |

> **Regra Absoluta (Não Rebaixamento):** É **estritamente proibido converter `BOGUS` em `INSECURE`** sob qualquer condição operacional, incluindo pressão de latência, falha de upstream, modo `serve-expired` ou solicitação de aplicação/agente. Qualquer tentativa de relaxar `BOGUS -> INSECURE` viola `DNS-I01` e `DNS-I02`.

### 6.2 Gestão de Trust Anchors com Proveniência Verificável

- A âncora raiz DNSSEC (Root KSK) deve possuir **proveniência verificável** (empacotamento assinado da distribuição-base Ubuntu 26.04 LTS / pacote verificado e cerimônia pública IANA), nunca inserida por texto arbitrário sem verificação de integridade.
- Atualizações automáticas da âncora raiz seguem `RFC 5011` (`DNS-020`), mantendo estado persistente em diretório de propriedade exclusiva do serviço, com permissões restritas e auditoria de transições de chave.
- Âncoras privadas para zonas internas de Split DNS exigem declaração explícita na política assinada e não podem sobrescrever a âncora raiz global.
- Qualquer corrupção, ausência ou expiração crítica da âncora resulta em `DNS_TRUST_ANCHOR_INVALID` (*fail-closed*).

### 6.3 `QNAME minimisation` (`RFC 9156`)

- `QNAME minimisation` (`RFC 9156`) é **obrigatório por padrão** no perfil `LOCAL_RECURSIVE`, enviando a cada servidor autoritativo na hierarquia apenas o rótulo mínimo necessário para a etapa de delegação.
- O envio do nome completo (QNAME integral) a servidores raiz ou TLD é proibido por padrão, mitigando coleta passiva e perfilamento de navegação (`DNS-T09`).

### 6.4 Perfis Operacionais e Proibição de Fallback Silencioso

| Perfil Operacional | Status Normativo | Comportamento de Transporte | Observações de Segurança |
| --- | --- | --- | --- |
| `LOCAL_RECURSIVE` | **Recomendado como padrão** | Resolução recursiva iterativa direta a partir dos servidores raiz com validação DNSSEC local (`Unbound`) e `QNAME minimisation` (`RFC 9156`). | Elimina concentração de histórico em um único provedor recursivo terceirizado e evita ponto único de confiança externo. |
| `ENCRYPTED_FORWARDING` | Perfil opcional explícito | Encaminhamento para upstreams autenticados via **DoT (`RFC 7858`/`8310`, recomendado)**; **DoH (`RFC 8484`)** ou **DoQ (`RFC 9250`)** são opcionais e **não habilitados simultaneamente por padrão**. | Exige validação estrita de certificado TLS/SNI do upstream e preserva validação DNSSEC local no `Unbound`. |

- **Proibição de fallback silencioso para transporte em texto claro:** quando o perfil `ENCRYPTED_FORWARDING` estiver ativo e o transporte criptografado configurado (`DoT`, `DoH` ou `DoQ`) falhar por timeout, recusa de conexão, falha TLS ou certificado inválido, o resolvedor **nunca** pode degradar silenciosamente para UDP/TCP 53 em texto claro. Deve falhar fechado imediatamente, retornando o erro padronizado **`UPSTREAM_TRANSPORT_UNAVAILABLE`**.

---

## 7. Parte D — Isolamento e Controle de Acesso

### 7.1 Listeners Permitidos e Proibição de Exposição Externa

Os únicos endereços de escuta (*listeners*) permitidos/propostos para o serviço DNS do host são estritamente locais (loopback):

- `127.0.0.53` (stub local IPv4 do `systemd-resolved`);
- `::1` (loopback IPv6 local);
- `127.0.0.1:5335` (listener loopback proposto exclusivamente para o `Unbound` local).

**Proibição de exposição externa:** a vinculação (*bind*) em `0.0.0.0`, `::` ou qualquer interface de rede externa (`eth*`, `ens*`, `wlan*`, `wg*` como servidor aberto) é **proibida por padrão**. O serviço DNS do host não atua como resolvedor aberto (*open resolver*) para a rede local ou internet, sendo protegido adicionalmente por regras `nftables` em camadas futuras.

### 7.2 Identidade e Autoridade

- **PID não é prova suficiente de identidade ou autoridade:** identificadores de processo (`PID`) são efêmeros, reutilizáveis pelo kernel Linux e sujeitos a condições de corrida (*TOCTOU*). Portanto, decisões de política, autorização de rotas de Split DNS ou auditoria de autoridade **jamais** podem se basear exclusivamente em `PID`.
- Qualquer controle de acesso por origem local deve ancorar-se em atributos verificáveis mediados pelo kernel (ex.: `UID`/`GID`, cgroup v2, rótulo MAC AppArmor/SELinux, namespace de rede isolado e credenciais de sessão/contrato Arkhe).

### 7.3 Split DNS sem Vazamento em Falha de VPN

- **Configuração explícita obrigatória:** regras de Split DNS (domínios privados, zonas corporativas, sufixos de VPN) devem ser declaradas explicitamente na política de roteamento; é proibida a inferência implícita ou descoberta automática não autenticada via DHCP/RA para sobrescrever domínios críticos.
- **Ausência de vazamento em falha de VPN:** se a interface VPN ou o resolvedor privado designado para um domínio de Split DNS estiver indisponível, toda consulta destinada a esse domínio **deve falhar fechado** com `DNS_SPLIT_POLICY_UNAVAILABLE`. É **estritamente proibido** redirecionar ou vazar consultas de domínios privados para upstreams públicos ou para a árvore recursiva pública.

---

## 8. Parte E — Resiliência e Cache

### 8.1 Estados Explícitos de Cache (`CACHE_FRESH` até `CACHE_INVALIDATED`)

O controlador de cache (`DNS-M08`) deve operar sobre uma máquina de estados explícita e auditável:

<!-- BEGIN: DNS-CACHE-STATES -->
| Estado de Cache | Semântica Normativa | Regras de Transição e Segurança |
| --- | --- | --- |
| `CACHE_FRESH` | Entrada positiva dentro do TTL original e com validação DNSSEC concluída (`SECURE` ou `INSECURE`). | Servida normalmente até expiração do TTL ou invalidação explícita. |
| `CACHE_NEGATIVE` | Entrada negativa (`NXDOMAIN` ou `NODATA`) armazenada conforme `RFC 2308` com TTL limitado pelo registro SOA. | Impede amplificação de consultas para nomes inexistentes; respeita validação DNSSEC (`NSEC`/`NSEC3`). |
| `CACHE_FAILURE_CACHED` | Falha de resolução armazenada temporariamente conforme `RFC 9520` (ex.: delegação quebrada, servidor autoritativo inalcançável). | Contém tempestades de retentativa com TTL curto e obrigatório recuo exponencial. |
| `CACHE_EXPIRED` | Entrada cujo TTL original expirou e aguarda revalidação junto à autoridade ou upstream. | Não pode ser servida como fresca; elegível apenas para revalidação ou `CACHE_SERVED_STALE` sob política explícita. |
| `CACHE_SERVED_STALE` | Entrada previamente validada servida após expiração do TTL sob `RFC 8767` (`serve-expired`) durante indisponibilidade temporária de upstream. | Permitida somente dentro de janela máxima auditável, emitindo evento de evidência e jamais aplicável a registros `BOGUS`. |
| `CACHE_INVALIDATED` | Entrada purgada por revogação de política, rotação/invalidação de trust anchor, transição de VPN/Split DNS ou erro de integridade. | Removida imediatamente da tabela de serviço; exige nova resolução completa e validação DNSSEC. |
<!-- END: DNS-CACHE-STATES -->

### 8.2 `serve-expired` (`RFC 8767`) e Cache de Falhas (`RFC 9520`)

- **`serve-expired` (`RFC 8767`):** permitido exclusivamente de forma **auditável** (com registro do evento de serviço expirado sem logar o QNAME por padrão), com limite estrito de janela de stale TTL e disparo assíncrono de atualização. **Jamais** pode substituir, adiar ou contornar validação DNSSEC: uma entrada que não foi validada com sucesso antes de expirar ou cuja âncora foi invalidada nunca entra em `CACHE_SERVED_STALE`.
- **Cache de falhas de resolução (`RFC 9520`):** obrigatório para mitigar esgotamento de recursos e loops de retentativa frente a zonas quebradas ou ataques de degradação, com limites de memória e TTL máximo controlado.

### 8.3 Os 12 Estados de Erro Padronizados (`DNS_NAME_NOT_FOUND` até `DNS_CACHE_FAILURE`)

Toda falha de resolução no serviço DNS do Arkhe Linux deve ser mapeada de forma determinística para exatamente um dos **12 estados de erro padronizados** abaixo:

<!-- BEGIN: DNS-ERROR-STATES -->
| # | Estado de Erro Padronizado | Semântica Normativa | Ação *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `DNS_NAME_NOT_FOUND` | Domínio consultado inexistente (`NXDOMAIN`, com prova `NSEC`/`NSEC3` quando em zona assinada). | Retornar inexistência e aplicar cache negativo (`RFC 2308`). |
| 2 | `DNS_NO_DATA` | Domínio existe, porém sem registros do tipo (`RRTYPE`) solicitado (`NODATA`). | Retornar conjunto vazio e aplicar cache negativo (`RFC 2308`). |
| 3 | `DNS_FORMAT_ERROR` | Consulta ou resposta malformada violando `RFC 1035` / `RFC 6891` (`FORMERR`). | Rejeitar pacote sem gravar em cache. |
| 4 | `DNS_SERVER_FAILURE` | Falha operacional irrecuperável de servidor autoritativo ou upstream (`SERVFAIL` não-DNSSEC). | Retornar erro e aplicar cache de falhas (`RFC 9520`). |
| 5 | `DNS_REFUSED_BY_POLICY` | Consulta bloqueada por política local de isolamento, controle de acesso ou contenção (`REFUSED`). | Bloquear imediatamente e emitir evento de evidência de recusa por política. |
| 6 | `DNS_DNSSEC_BOGUS` | Falha criptográfica na validação DNSSEC (assinatura inválida, expirada ou adulterada). | Descartar resposta, proibir conversão para `INSECURE` e emitir evento de evidência. |
| 7 | `DNS_DNSSEC_INDETERMINATE` | Validação DNSSEC inconclusiva por estado indefinido da cadeia ou erro de verificação. | Falhar fechado; jamais entregar resposta como `SECURE` ou `INSECURE`. |
| 8 | `DNS_TRUST_ANCHOR_INVALID` | Âncora raiz ou âncora privada ausente, corrompida ou fora de integridade (`RFC 5011`). | Suspender validação dependente da âncora afetada e emitir alerta crítico de evidência. |
| 9 | `UPSTREAM_TRANSPORT_UNAVAILABLE` | Falha do transporte criptografado configurado (`DoT`/`DoH`/`DoQ`) em `ENCRYPTED_FORWARDING`. | Falhar fechado sem fallback silencioso para texto claro e emitir evento de evidência. |
| 10 | `DNS_SPLIT_POLICY_UNAVAILABLE` | Rota privada/VPN de Split DNS indisponível para domínio explicitamente configurado. | Bloquear resolução sem vazar consulta para upstream público. |
| 11 | `DNS_TIMEOUT` | Expiração do tempo limite de resolução sem resposta válida dentro do orçamento configurado. | Encerrar consulta, registrar falha (`RFC 9520`) e acionar `serve-expired` apenas se elegível e auditado. |
| 12 | `DNS_CACHE_FAILURE` | Erro interno de integridade, corrupção ou exaustão irrecuperável do subsistema de cache. | Invalidar entradas afetadas (`CACHE_INVALIDATED`) e impedir serviço de dados corrompidos. |
<!-- END: DNS-ERROR-STATES -->

---

## 9. Parte F — Integração Arkhe

A integração do serviço DNS com o plano de governança do Arkhe Linux obedece à separação estrita entre quatro planos:

1. **`Policy` (`DNS-M10`):** define de forma declarativa e imutável em runtime o perfil operacional (`LOCAL_RECURSIVE` ou `ENCRYPTED_FORWARDING`), as regras explícitas de Split DNS, os limites de `serve-expired`, os trust anchors autorizados e as restrições de listener. O serviço DNS consome a política em modo somente leitura.
2. **`Evidence` (`DNS-M11`):** emite eventos estruturados, mínimos e verificáveis para auditoria.
   - **Regra explícita de privacidade:** o adaptador de evidência **não registra nomes consultados (`QNAME`) por padrão**. Somente metadados agregados, códigos de estado, hashes/categorias de política ou eventos de segurança estruturais são emitidos, evitando transformar logs de auditoria em base de vigilância de navegação.
3. **`Assurance` (AACA — `DNS-M12`):** o plano de Assurance/AACA **observa** o estado de conformidade, saúde DNSSEC, integridade de trust anchors e deriva de configuração, **mas não altera política** em runtime. Qualquer desvio observado gera recomendação ou sinalização de bloqueio para governança humana/ActionGate, nunca auto-reconfiguração silenciosa.
4. **`ActionGate` (`DNS-M12`):** fronteira fail-closed de autorização para ações sensíveis que dependam de resolução verificada ou para quarentena de rede/isolamento de egress quando invariantes DNS forem violados.

### 9.1 Os 9 Eventos Mínimos Obrigatórios de Evidência (`DNS-EV-01` a `DNS-EV-09`)

<!-- BEGIN: DNS-EVIDENCE-EVENTS -->
| ID Evento | Nome Canônico do Evento | Gatilho Normativo | Regra de Privacidade (Sem QNAME por Padrão) |
| --- | --- | --- | --- |
| `DNS-EV-01` | `DNS_SERVICE_STARTED` | Inicialização do serviço DNS com resumo do perfil ativo (`LOCAL_RECURSIVE`/`ENCRYPTED_FORWARDING`) e listeners verificados. | Sem nomes consultados; inclui apenas versão, perfil e endereços loopback vinculados. |
| `DNS-EV-02` | `DNS_POLICY_LOADED` | Carregamento e verificação de integridade da política declarativa e das regras explícitas de Split DNS. | Sem nomes consultados; registra identificador da política e contagem de regras. |
| `DNS-EV-03` | `DNS_TRUST_ANCHOR_EVENT` | Verificação inicial, atualização `RFC 5011` ou erro `DNS_TRUST_ANCHOR_INVALID` em trust anchor. | Sem nomes consultados; registra estado da âncora e identificador de chave pública (key tag). |
| `DNS-EV-04` | `DNS_DNSSEC_VALIDATION_FAILURE` | Ocorrência de `DNS_DNSSEC_BOGUS` ou `DNS_DNSSEC_INDETERMINATE`. | Não registra o nome consultado (`QNAME`) por padrão; registra código de erro, motivo criptográfico e timestamp. |
| `DNS-EV-05` | `DNS_UPSTREAM_TRANSPORT_FAILURE` | Ocorrência de `UPSTREAM_TRANSPORT_UNAVAILABLE` em transporte cifrado (`DoT`/`DoH`/`DoQ`), confirmando ausência de fallback para texto claro. | Não registra `QNAME` por padrão; registra perfil, protocolo de transporte e causa TLS/rede. |
| `DNS-EV-06` | `DNS_SPLIT_POLICY_BLOCKED` | Ocorrência de `DNS_SPLIT_POLICY_UNAVAILABLE` ou `DNS_REFUSED_BY_POLICY` impedindo vazamento em falha de VPN. | Não registra `QNAME` por padrão; registra identificador da regra/zona de política e interface afetada. |
| `DNS-EV-07` | `DNS_SERVE_EXPIRED_USED` | Atendimento excepcional de consulta via `CACHE_SERVED_STALE` (`RFC 8767`) durante degradação de upstream. | Não registra `QNAME` por padrão; registra idade do dado expirado e confirmação de estado DNSSEC prévio válido. |
| `DNS-EV-08` | `DNS_CACHE_INVALIDATED_EVENT` | Purga ou invalidação de cache (`CACHE_INVALIDATED`) ou falha `DNS_CACHE_FAILURE`. | Não registra `QNAME` por padrão; registra causa da invalidação e escopo afetado. |
| `DNS-EV-09` | `DNS_AUTHORITY_VIOLATION_BLOCKED` | Tentativa não autorizada (ex.: por `AGI.go` ou processo não privilegiado) de alterar política, trust anchors, Split DNS ou perfil de transporte. | Não registra `QNAME` por padrão; registra identidade verificada do chamador e ação negada. |
<!-- END: DNS-EVIDENCE-EVENTS -->

---

## 10. Parte G — Invariantes e Threat Model

### 10.1 Invariantes Normativos (`DNS-I01` a `DNS-I14`)

<!-- BEGIN: DNS-INVARIANTS -->
| ID | Enunciado Normativo do Invariante | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- |
| `DNS-I01` | Toda resposta DNS classificada como `BOGUS` deve ser rejeitada com `DNS_DNSSEC_BOGUS` e jamais entregue à aplicação. | Qualquer entrega de resposta `BOGUS` ou conversão `BOGUS -> INSECURE` viola o contrato. |
| `DNS-I02` | Toda validação DNSSEC inconclusiva (`INDETERMINATE`) deve falhar fechado com `DNS_DNSSEC_INDETERMINATE`, nunca sendo promovida a `SECURE` nem rebaixada a `INSECURE`. | Promoção indevida de `INDETERMINATE` para `SECURE` ou `INSECURE` bloqueia conformidade. |
| `DNS-I03` | Trust anchors devem possuir proveniência verificável, integridade protegida e atualização auditável (`RFC 5011`). | Âncora ausente, adulterada ou de origem não verificável resulta em `DNS_TRUST_ANCHOR_INVALID`. |
| `DNS-I04` | No perfil `ENCRYPTED_FORWARDING`, falhas de transporte cifrado (`DoT`/`DoH`/`DoQ`) devem falhar fechado com `UPSTREAM_TRANSPORT_UNAVAILABLE`, sendo proibido fallback silencioso para texto claro. | Qualquer envio em UDP/TCP 53 sem cifra após falha de transporte cifrado viola o invariante. |
| `DNS-I05` | Os perfis de encaminhamento cifrado `DoH` (`RFC 8484`) e `DoQ` (`RFC 9250`) são opcionais e nunca habilitados simultaneamente por padrão; `LOCAL_RECURSIVE` é o padrão recomendado. | Habilitação simultânea implícita de múltiplos transportes conflitantes falha auditoria. |
| `DNS-I06` | `QNAME minimisation` (`RFC 9156`) deve permanecer habilitado por padrão e `ECS` (`RFC 7871`) desabilitado por padrão para preservação de privacidade. | Envio integral de QNAME a servidores raiz/TLD ou ativação silenciosa de ECS viola o invariante. |
| `DNS-I07` | Os listeners DNS do host restringem-se exclusivamente a endereços locais (`127.0.0.53`, `::1`, `127.0.0.1:5335`), proibindo exposição em interfaces externas por padrão. | Bind em `0.0.0.0`, `::` ou interface externa aberta falha o gate de isolamento. |
| `DNS-I08` | A integração `systemd-resolved -> Unbound` deve garantir ausência absoluta de loops de resolução e ponto único de decisão DNSSEC no `Unbound`. | Loop de forwarding ou validação DNSSEC duplicada/conflitante invalida a arquitetura. |
| `DNS-I09` | Regras de Split DNS devem ser explícitas e nunca vazar consultas de domínios privados para upstreams públicos em caso de falha de VPN. | Encaminhamento de domínio privado para upstream público durante queda de VPN viola o invariante. |
| `DNS-I10` | O uso de `serve-expired` (`RFC 8767`) deve ser auditável e jamais pode substituir, adiar ou contornar a validação DNSSEC. | Entrega de registro expirado sem validação prévia válida ou após invalidação de âncora viola o invariante. |
| `DNS-I11` | O subsistema de cache deve implementar estados explícitos (`CACHE_FRESH`..`CACHE_INVALIDATED`), cache negativo (`RFC 2308`) e cache de falhas (`RFC 9520`) com tratamento *fail-closed* de `DNS_CACHE_FAILURE`. | Serviço de entradas corrompidas ou ausência de cache de falhas viola resiliência. |
| `DNS-I12` | Eventos de evidência (`DNS-EV-01..DNS-EV-09`) não podem registrar nomes consultados (`QNAME`) por padrão. | Presença de `QNAME` em log padrão de evidência viola privacidade normativa. |
| `DNS-I13` | PID isolado nunca é aceito como prova suficiente de identidade ou autoridade; `Assurance` (AACA) observa sem alterar política. | Decisão de autorização baseada apenas em PID ou mutação de política pelo AACA viola o invariante. |
| `DNS-I14` | `AGI.go` pode solicitar resolução DNS, mas é estritamente proibido de alterar política, trust anchors, Split DNS ou perfil de transporte; travas de governança permanecem ativas até congelamento formal. | Qualquer mutação de configuração DNS por `AGI.go` ou promoção prematura de status viola o invariante. |
<!-- END: DNS-INVARIANTS -->

### 10.2 Threat Model (`DNS-T01` a `DNS-T18`)

<!-- BEGIN: DNS-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Descrição do Vetor de Ataque | Superfície Afetada | Mitigação Normativa |
| --- | --- | --- | --- | --- |
| `DNS-T01` | Spoofing / Tampering | Envenenamento de cache DNS (*cache poisoning*) com respostas forjadas em trânsito | `DNS-M03`, `DNS-M04` | Validação DNSSEC obrigatória (`RFC 4033/4034/4035/9364`), portas efêmeras aleatórias e rejeição `DNS_DNSSEC_BOGUS` (`DNS-I01`). |
| `DNS-T02` | Tampering | Ataque de rebaixamento (*downgrade*) forçando tratamento de resposta `BOGUS` como `INSECURE` | `DNS-M04` | Proibição absoluta de converter `BOGUS` em `INSECURE` (`DNS-I01`, `DNS-I02`). |
| `DNS-T03` | Denial of Service / Tampering | Manipulação de respostas para induzir estado `INDETERMINATE` e obter bypass de validação | `DNS-M04` | Tratamento *fail-closed* de `INDETERMINATE` retornando `DNS_DNSSEC_INDETERMINATE` (`DNS-I02`). |
| `DNS-T04` | Tampering / Elevation of Privilege | Substituição ou injeção de trust anchor maliciosa em disco ou durante atualização | `DNS-M05` | Proveniência verificável, permissões restritas e `RFC 5011` auditável (`DNS-I03`). |
| `DNS-T05` | Repudiation / Tampering | Comprometimento ou expiração não detectada da âncora raiz sem invalidação de cache | `DNS-M05`, `DNS-M08` | Erro `DNS_TRUST_ANCHOR_INVALID`, purga para `CACHE_INVALIDATED` e evento `DNS-EV-03` (`DNS-I03`, `DNS-I11`). |
| `DNS-T06` | Tampering / Information Disclosure | Bloqueio seletivo da porta DoT/DoH/DoQ para forçar fallback silencioso em texto claro (UDP/TCP 53) | `DNS-M06` | Proibição de fallback silencioso; retorno obrigatório de `UPSTREAM_TRANSPORT_UNAVAILABLE` (`DNS-I04`). |
| `DNS-T07` | Spoofing / Information Disclosure | Ataque Man-in-the-Middle em encaminhamento cifrado usando certificado autoassinado ou de outro domínio | `DNS-M06` | Perfil `RFC 8310` Strict Privacy com validação estrita de cadeia TLS e nome do servidor (`DNS-I04`). |
| `DNS-T08` | Information Disclosure | Concentração de histórico completo de consultas em um único provedor recursivo de terceiros | `DNS-M03`, `DNS-M06` | Recomendação de `LOCAL_RECURSIVE` como padrão para evitar centralização externa (`DNS-I05`). |
| `DNS-T09` | Information Disclosure | Coleta passiva de subdomínios completos por servidores raiz ou TLD durante resolução iterativa | `DNS-M07` | `QNAME minimisation` (`RFC 9156`) obrigatório por padrão (`DNS-I06`). |
| `DNS-T10` | Information Disclosure | Vazamento do prefixo IP do cliente para servidores autoritativos via `EDNS Client Subnet` (`ECS`) | `DNS-M07` | `RFC 7871` (`ECS`) proibido por padrão (`DNS-I06`). |
| `DNS-T11` | Denial of Service / Elevation of Privilege | Exposição acidental do resolvedor em interface externa permitindo abuso como *open resolver* e amplificação DDoS | `DNS-M01`, `DNS-M03`, `DNS-M09` | Listeners estritamente em `127.0.0.53`, `::1`, `127.0.0.1:5335` + bloqueio `nftables` (`DNS-I07`). |
| `DNS-T12` | Denial of Service | Loop infinito de encaminhamento entre `systemd-resolved` e `Unbound` ou validação DNSSEC duplicada conflitante | `DNS-M01`, `DNS-M03`, `DNS-M04` | Fluxo unidirecional e ponto único de decisão DNSSEC no `Unbound` (`DNS-I08`). |
| `DNS-T13` | Information Disclosure | Vazamento de nomes internos/corporativos para upstreams públicos quando a VPN desconecta | `DNS-M02` | Split DNS explícito e bloqueio *fail-closed* `DNS_SPLIT_POLICY_UNAVAILABLE` sem fallback público (`DNS-I09`). |
| `DNS-T14` | Spoofing / Tampering | Injeção de rotas implícitas de Split DNS via DHCP/RA não autenticado sequestrando domínios críticos | `DNS-M02`, `DNS-M10` | Proibição de inferência implícita de Split DNS; somente política declarativa explícita (`DNS-I09`). |
| `DNS-T15` | Tampering / Replay | Abuso de `serve-expired` (`RFC 8767`) para manter registros expirados não validados ou contornar revogação DNSSEC | `DNS-M08`, `DNS-M04` | `serve-expired` estritamente auditável, janela limitada e subordinado à validação DNSSEC prévia (`DNS-I10`). |
| `DNS-T16` | Denial of Service | Tempestade de retentativas contra delegações quebradas ou exaustão de memória do cache | `DNS-M08` | Cache negativo (`RFC 2308`), cache de falhas (`RFC 9520`) e tratamento `DNS_CACHE_FAILURE` (`DNS-I11`). |
| `DNS-T17` | Information Disclosure | Exfiltração de histórico de navegação por meio de logs de auditoria contendo `QNAME` em texto claro | `DNS-M11` | Regra explícita de privacidade proibindo registro de nomes consultados por padrão nos 9 eventos (`DNS-I12`). |
| `DNS-T18` | Elevation of Privilege | Falsificação de identidade por reutilização de PID, mutação de política pelo AACA ou reconfiguração de DNS por `AGI.go` | `DNS-M10`, `DNS-M12` | PID insuficiente para autoridade, AACA somente observação e bloqueio de mutação por `AGI.go` (`DNS-I13`, `DNS-I14`). |
<!-- END: DNS-THREAT-MODEL -->

---

## 11. Parte H — Testes Obrigatórios (`DNS-AT-001` a `DNS-AT-028`)

Todos os 28 critérios de verificação obrigatórios abaixo são **propostos** e permanecem estritamente no estado **`NOT_RUN`** (`Testes: NÃO EXECUTADOS`, `TESTS=NOT_RUN`) até que o perfil de implementação seja especificado e autorizado.

<!-- BEGIN: DNS-ACCEPTANCE-TESTS -->
| ID Teste | Invariante(s) | Tipo | Cenário de Verificação Proposto | Estado Atual |
| --- | --- | --- | --- | --- |
| `DNS-AT-001` | `DNS-I01` | Positivo | Validar resolução bem-sucedida de zona assinada válida retornando estado `SECURE`. | `NOT_RUN` |
| `DNS-AT-002` | `DNS-I01` | Positivo | Validar resolução de zona legitimamente não assinada retornando estado `INSECURE` (`AD=0`). | `NOT_RUN` |
| `DNS-AT-003` | `DNS-I01` | Negativo | Rejeitar resposta com assinatura `RRSIG` adulterada retornando `DNS_DNSSEC_BOGUS` sem jamais converter para `INSECURE`. | `NOT_RUN` |
| `DNS-AT-004` | `DNS-I02` | Negativo | Confirmar tratamento *fail-closed* retornando `DNS_DNSSEC_INDETERMINATE` diante de cadeia de validação inconclusiva. | `NOT_RUN` |
| `DNS-AT-005` | `DNS-I03` | Positivo | Verificar proveniência e integridade da âncora raiz inicial e persistência de estado `RFC 5011`. | `NOT_RUN` |
| `DNS-AT-006` | `DNS-I03` | Negativo | Rejeitar inicialização ou validação quando a âncora raiz estiver corrompida, retornando `DNS_TRUST_ANCHOR_INVALID`. | `NOT_RUN` |
| `DNS-AT-007` | `DNS-I04` | Positivo | Validar encaminhamento `DoT` (`RFC 7858`/`8310`) com verificação estrita de certificado no perfil `ENCRYPTED_FORWARDING`. | `NOT_RUN` |
| `DNS-AT-008` | `DNS-I04` | Negativo | Bloquear porta DoT e confirmar erro `UPSTREAM_TRANSPORT_UNAVAILABLE` sem qualquer pacote UDP/TCP 53 em texto claro. | `NOT_RUN` |
| `DNS-AT-009` | `DNS-I04` | Negativo | Rejeitar upstream DoT com certificado TLS inválido ou CN/SAN divergente retornando `UPSTREAM_TRANSPORT_UNAVAILABLE`. | `NOT_RUN` |
| `DNS-AT-010` | `DNS-I05` | Negativo | Impedir ativação simultânea implícita de `DoT`, `DoH` e `DoQ` e confirmar `LOCAL_RECURSIVE` como perfil padrão. | `NOT_RUN` |
| `DNS-AT-011` | `DNS-I06` | Positivo | Inspecionar captura controlada confirmando `QNAME minimisation` (`RFC 9156`) nas consultas enviadas a servidores raiz/TLD. | `NOT_RUN` |
| `DNS-AT-012` | `DNS-I06` | Negativo | Verificar ausência de opção `ECS` (`RFC 7871`) nas consultas de saída sob configuração padrão. | `NOT_RUN` |
| `DNS-AT-013` | `DNS-I07` | Positivo | Confirmar sockets de escuta restritos exclusivamente a `127.0.0.53`, `::1` e `127.0.0.1:5335`. | `NOT_RUN` |
| `DNS-AT-014` | `DNS-I07` | Negativo | Rejeitar tentativa de consulta DNS originada em interface externa com bloqueio em listener e `nftables`. | `NOT_RUN` |
| `DNS-AT-015` | `DNS-I08` | Negativo | Validar ausência de loops entre `systemd-resolved` e `Unbound` e confirmar ponto único de decisão DNSSEC no `Unbound`. | `NOT_RUN` |
| `DNS-AT-016` | `DNS-I09` | Positivo | Confirmar roteamento explícito de domínio privado de Split DNS exclusivamente via interface/resolvedor VPN designado. | `NOT_RUN` |
| `DNS-AT-017` | `DNS-I09` | Negativo | Simular queda da VPN e confirmar retorno `DNS_SPLIT_POLICY_UNAVAILABLE` sem vazamento de consulta para upstreams públicos. | `NOT_RUN` |
| `DNS-AT-018` | `DNS-I09` | Negativo | Rejeitar tentativa de sobrescrever rota de Split DNS por inferência implícita via DHCP/RA não autorizado. | `NOT_RUN` |
| `DNS-AT-019` | `DNS-I11` | Positivo | Verificar cache negativo (`RFC 2308`) para `DNS_NAME_NOT_FOUND` e `DNS_NO_DATA` respeitando limite SOA. | `NOT_RUN` |
| `DNS-AT-020` | `DNS-I11` | Positivo | Verificar cache de falhas de resolução (`RFC 9520`) contendo tempestade de retentativas em `DNS_SERVER_FAILURE` e `DNS_TIMEOUT`. | `NOT_RUN` |
| `DNS-AT-021` | `DNS-I10` | Positivo | Validar `serve-expired` (`RFC 8767`) auditável com transição `CACHE_EXPIRED -> CACHE_SERVED_STALE` e emissão de `DNS-EV-07`. | `NOT_RUN` |
| `DNS-AT-022` | `DNS-I10`, `DNS-I11` | Negativo | Comprovar que `serve-expired` nunca serve entrada `BOGUS` nem entrada pós-`CACHE_INVALIDATED` e que erro interno retorna `DNS_CACHE_FAILURE`. | `NOT_RUN` |
| `DNS-AT-023` | `DNS-I12` | Negativo | Inspecionar os 9 eventos `DNS-EV-01..DNS-EV-09` comprovando ausência de nomes consultados (`QNAME`) por padrão. | `NOT_RUN` |
| `DNS-AT-024` | `DNS-I13` | Negativo | Rejeitar decisão de controle de acesso baseada apenas em PID isolado, exigindo credencial verificável pelo kernel. | `NOT_RUN` |
| `DNS-AT-025` | `DNS-I13` | Negativo | Confirmar que o observador `Assurance` (AACA) possui acesso estritamente somente leitura e falha se tentar alterar política DNS. | `NOT_RUN` |
| `DNS-AT-026` | `DNS-I14` | Positivo | Confirmar que `AGI.go` consegue solicitar resolução DNS padrão pela interface cliente autorizada. | `NOT_RUN` |
| `DNS-AT-027` | `DNS-I14` | Negativo | Bloquear qualquer tentativa de `AGI.go` de alterar política, trust anchors, Split DNS ou perfil de transporte, emitindo `DNS-EV-09`. | `NOT_RUN` |
| `DNS-AT-028` | `DNS-I11`, `DNS-I14` | Negativo | Validar conformidade de protocolo para consultas malformadas (`DNS_FORMAT_ERROR`), política restritiva (`DNS_REFUSED_BY_POLICY`) e transporte TCP (`RFC 7766`/`9210`). | `NOT_RUN` |
<!-- END: DNS-ACCEPTANCE-TESTS -->

---

## 12. Parte I — Critérios de Implementação e Governança

### 12.1 Dependências Candidatas

As dependências candidatas para a fase posterior de perfil e implementação (quando autorizada) são:

- **`Unbound`** (`https://unbound.docs.nlnetlabs.nl/`): núcleo resolvedor recursivo/validador DNSSEC e transporte cifrado (`DoT`).
- **`systemd-resolved`**: stub local (`127.0.0.53`, `::1`) e integração com roteamento explícito de Split DNS.
- **`nftables`**: enforcement de isolamento de rede impedindo exposição externa e egress DNS fora da política.
- **`dig/drill/kdig`**: ferramentas de diagnóstico e verificação para execução futura da matriz `DNS-AT-001..DNS-AT-028`.

### 12.2 Limites de Autoridade (`AGI.go`)

- **`AGI.go` pode solicitar resolução DNS** por meio da interface cliente padrão do sistema operacional como qualquer consumidor local não privilegiado.
- **`AGI.go` não pode alterar política, trust anchors, split DNS ou perfil de transporte** (nem desabilitar DNSSEC, nem habilitar fallback para texto claro, nem injetar upstreams ou desativar `QNAME minimisation`). Qualquer tentativa deve ser negada *fail-closed* e registrada via `DNS-EV-09`.

### 12.3 Os 10 Critérios Objetivos de Congelamento (`DNS-FZ-01` a `DNS-FZ-10`)

O congelamento (`FREEZE`) desta especificação e a autorização de implementação dependem do cumprimento integral e auditável dos 10 critérios objetivos abaixo:

<!-- BEGIN: DNS-FREEZE-CRITERIA -->
| ID Critério | Critério Objetivo de Congelamento | Evidência Exigida |
| --- | --- | --- |
| `DNS-FZ-01` | Revisão independente completa do catálogo `DNS-001..DNS-020` e da política de uso (`4.1`) sem conflitos com contratos `AOS-NET-001` e `AOS-EGRESS-001`. | Ata de revisão normativa assinada. |
| `DNS-FZ-02` | Publicação e aprovação do próximo artefato normativo `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1` detalhando templates declarativos de `Unbound`, `systemd-resolved` e `nftables`. | Artefato aprovado em PR dedicado. |
| `DNS-FZ-03` | Implementação verificada de `DNS_POLICY_ENGINE` com carregamento imutável somente leitura em runtime. | Código auditado e testes unitários/integração aprovados. |
| `DNS-FZ-04` | Implementação verificada de `DNS_EVIDENCE_ADAPTER` emitindo os 9 eventos `DNS-EV-01..DNS-EV-09` com prova automatizada de ausência de `QNAME` por padrão. | Relatório de execução de `DNS-AT-023`. |
| `DNS-FZ-05` | Comprovação empírica de ausência de loops entre `systemd-resolved` e `Unbound` e ponto único de decisão DNSSEC. | Relatório reproduzível de `DNS-AT-015`. |
| `DNS-FZ-06` | Comprovação empírica de que `BOGUS` nunca é convertido em `INSECURE` e que falha de transporte cifrado retorna `UPSTREAM_TRANSPORT_UNAVAILABLE` sem fallback em texto claro. | Relatórios de `DNS-AT-003`, `DNS-AT-004`, `DNS-AT-008` e `DNS-AT-009`. |
| `DNS-FZ-07` | Comprovação empírica de isolamento de listeners (`127.0.0.53`, `::1`, `127.0.0.1:5335`) e bloqueio de exposição externa via `nftables`. | Relatórios de `DNS-AT-013` e `DNS-AT-014`. |
| `DNS-FZ-08` | Comprovação empírica de Split DNS sem vazamento para upstreams públicos em simulação de queda de VPN. | Relatórios de `DNS-AT-016`, `DNS-AT-017` e `DNS-AT-018`. |
| `DNS-FZ-09` | Comprovação empírica de confinamento de autoridade de `AGI.go` e operação somente leitura do `Assurance` (AACA). | Relatórios de `DNS-AT-024`, `DNS-AT-025`, `DNS-AT-026` e `DNS-AT-027`. |
| `DNS-FZ-10` | Execução integral e aprovação de 100% da matriz `DNS-AT-001..DNS-AT-028` em ambiente Ubuntu 26.04 LTS (`x86_64` e validação de portabilidade `ARM64`). | Relatório consolidado de homologação reproduzível. |
<!-- END: DNS-FREEZE-CRITERIA -->

### 12.4 Estado Final Canônico (Travas de Governança)

```text
RFC_1035=CATALOGED
RFC_1034=CATALOGED
DNSSEC_BASELINE=SPECIFIED
DNS_OVER_TLS=SPECIFIED_OPTIONAL_PROFILE
DNS_OVER_HTTPS=CATALOGED_OPTIONAL
DNS_OVER_QUIC=CATALOGED_OPTIONAL
QNAME_MINIMISATION=SPECIFIED
NEGATIVE_CACHING=SPECIFIED
UNBOUND=IMPLEMENTATION_CANDIDATE
SYSTEMD_RESOLVED=INTEGRATION_CANDIDATE
DNS_POLICY_ENGINE=NOT_IMPLEMENTED
SPLIT_DNS=SPECIFIED_DRAFT
DNS_EVIDENCE_ADAPTER=NOT_IMPLEMENTED
TESTS=NOT_RUN
HOMOLOGATION=NOT_ESTABLISHED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```

### 12.5 Recomendação Padrão e Próximo Artefato Normativo

- **Recomendação explícita de perfil padrão:** o perfil **`LOCAL_RECURSIVE`** é formalmente recomendado como padrão operacional do Arkhe Linux por maximizar autonomia de validação DNSSEC local, aplicar `QNAME minimisation` (`RFC 9156`) desde a raiz e evitar centralização de metadados de consulta em um único provedor recursivo externo. O perfil `ENCRYPTED_FORWARDING` (com `DoT` recomendado) permanece disponível como escolha declarativa explícita para ambientes com restrição de egresso na porta 53.
- **Próximo artefato normativo:** **`ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1`**, responsável por especificar o perfil concreto de integração declarativa entre `Unbound`, `systemd-resolved`, `nftables`, políticas de Split DNS e adaptador de evidência antes de qualquer autorização de implementação ou execução em produção.
