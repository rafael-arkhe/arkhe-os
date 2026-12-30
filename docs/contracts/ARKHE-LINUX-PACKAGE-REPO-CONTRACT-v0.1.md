# Contrato Normativo de Pacotes `.deb` e Repositório APT `packages.arkhe.computer` — `ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Escopo da Separação em 2 PRs (Rank 2):** **PR 1 de 2** (Pacotes `.deb`, repositório `packages.arkhe.computer`, `Bloqueio #5`, invariante `AL-I08`); o **PR 2** (`docs/contracts/ARKHE-LINUX-REPRODUCIBLE-BUILD-AND-HOMOLOGATION-v0.1.md`) governa separadamente `Bloqueios #8–#10`, SBOM `SPDX`/`CycloneDX`, `AL-I09`, testes de segurança/recuperação e homologação das 5 variantes.
> - **Bloqueio Primário Governado:** `Bloqueio #5` (`BLOCKER_5_STATUS=BLOCKED`)
> - **Invariante Primário Ancorado:** `AL-I08` (integridade criptográfica e autenticidade *fail-closed* de pacotes `.deb` e metadados de repositório)
> - **Separação Epistêmica Estrita:** `CONTRACT_SPECIFICATION ≠ PACKAGING_IMPLEMENTATION ≠ REPO_DEPLOYMENT ≠ VARIANT_HOMOLOGATION`
> - **Travas Obrigatórias de Status:**
>   - `PACKAGE_REPO_CONTRACT=SPECIFIED_DRAFT`
>   - `BLOCKER_5_STATUS=BLOCKED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `PACKAGING_MIGRATION=NOT_AUTHORIZED`
>   - `REPO_INFRASTRUCTURE=NOT_IMPLEMENTED`
>   - `PACKAGE_SIGNING_KEYS=NOT_GENERATED`
>   - `VARIANT_METAPACKAGES=NOT_IMPLEMENTED`
>   - `BUILD=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `RELEASE_PUBLISH=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 0. Fronteira Normativa Não-Sobreposta (`#566` vs `#562`)

Para eliminar qualquer ambiguidade ou sobreposição de autoridade normativa entre os contratos de empacotamento Linux em `docs/contracts/`, vigora a partição disjunta abaixo:

<!-- BEGIN: AL-PKG-SCOPE-BOUNDARY -->
| Contrato Normativo | PR de Origem | Bloqueios Governados | Invariante Primário | Escopo Autoritativo Exclusivo (Sem Sobreposição) |
| --- | --- | --- | --- | --- |
| `docs/contracts/ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md` | `#566` | `Bloqueio #5` | `AL-I08` | Contrato autoritativo de empacotamento `.deb` (`APT/DPKG`), decomposição modular, configuração `DEB822` (`Signed-By:`), chaves de assinatura, `Valid-Until` e repositório APT `packages.arkhe.computer`. |
| `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` | `#562` | `Bloqueios #8–#10` | `AL-I09` | Contrato autoritativo de cadeia de suprimentos: SBOM obrigatório (`SPDX`/`CycloneDX`), proveniência assinada, build reproduzível bit-a-bit, matriz de fronteiras das 5 variantes e protocolo de homologação independente de segurança. |
<!-- END: AL-PKG-SCOPE-BOUNDARY -->

---

## 1. Propósito, Escopo Estrito e Travas Vigentes (*Fail-Closed*)

Este documento especifica o contrato normativo, fechado e *fail-closed* **`ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1`** para o ecossistema de empacotamento **`.deb`** e distribuição APT oficial do Arkhe Linux sob o domínio **`packages.arkhe.computer`**. Ele estabelece os requisitos verificáveis para endereçar o **`Bloqueio #5`** e o invariante **`AL-I08`**, sem autorizar a modificação imediata do empacotamento legado em `packaging/debian/`, a geração de chaves de produção, o provisionamento de infraestrutura de repositório ou a publicação de pacotes.

### 1.1 Travas Normativas Obrigatórias

Enquanto qualquer critério de `AL-PKG-B01..AL-PKG-B08` ou o **`Bloqueio #5`** permanecer aberto (`BLOCKED`), vigoram de forma absoluta as travas abaixo:

| Trava Obrigatória | Estado Vigente | Regra *Fail-Closed* |
| --- | --- | --- |
| `PACKAGE_REPO_CONTRACT=SPECIFIED_DRAFT` | **ATIVA** | Este artefato é especificação contratual pré-implementação; não constitui entrega operacional nem baseline congelado. |
| `BLOCKER_5_STATUS=BLOCKED` | **ATIVA** | O `Bloqueio #5` permanece bloqueado até o fechamento auditável de `AL-PKG-B01..AL-PKG-B08`. |
| `IMPLEMENTATION=NOT_AUTHORIZED` | **ATIVA** | Proibida a implementação de pipeline de empacotamento multi-pacote, gerador de índices APT ou scripts de publicação a partir deste draft isolado. |
| `PACKAGING_MIGRATION=NOT_AUTHORIZED` | **ATIVA** | Os arquivos legados `packaging/debian/control`, `packaging/debian/rules` e `.github/workflows/packaging.yml` não são alterados por este PR contratual. |
| `REPO_INFRASTRUCTURE=NOT_IMPLEMENTED` | **ATIVA** | O domínio `packages.arkhe.computer`, seus espelhos, armazenamento de pool e serviço de assinatura não estão implantados nem verificados. |
| `PACKAGE_SIGNING_KEYS=NOT_GENERATED` | **ATIVA** | Nenhuma chave raiz offline ou subchave de assinatura APT/OpenPGP de produção foi gerada; é proibido fabricar fingerprints ou digests SHA-256. |
| `VARIANT_METAPACKAGES=NOT_IMPLEMENTED` | **ATIVA** | Os 5 metapacotes de variante são definidos contratualmente, mas nenhum `.deb` de variante existe ou foi compilado. |
| `BUILD=NOT_AUTHORIZED` | **ATIVA** | Nenhuma compilação operacional de pacotes `.deb` de produção ou geração de índices `InRelease` está autorizada. |
| `TESTS=NOT_RUN` | **ATIVA** | Nenhuma suíte operacional de instalação `dpkg`/`apt`, rotação de chaves ou verificação de repositório vivo foi executada (`AL-PKG-T001..AL-PKG-T012`). |
| `HOMOLOGATION=NOT_ESTABLISHED` | **ATIVA** | Nenhuma variante do Arkhe Linux está homologada; a homologação depende também do PR 2 (`Bloqueios #8–#10`, `AL-I09`). |
| `RELEASE_PUBLISH=NOT_AUTHORIZED` | **ATIVA** | É proibido publicar pacotes `.deb` ou metadados APT em canais públicos ou privados antes da homologação completa. |
| `FREEZE=NOT_AUTHORIZED` | **ATIVA** | É proibido congelar o contrato ou a matriz de pacotes antes da revisão independente e do fechamento do `Bloqueio #5`. |

### 1.2 Fronteira Estrita entre PR 1 e PR 2 (Rank 2)

- **PR 1 (este documento):** governa exclusivamente o contrato de pacotes **`.deb`**, a arquitetura e política criptográfica do repositório **`packages.arkhe.computer`**, o **`Bloqueio #5`**, o invariante **`AL-I08`**, a reconciliação com o empacotamento legado e a decomposição contratual das **5 variantes**.
- **PR 2 (`docs/contracts/ARKHE-LINUX-REPRODUCIBLE-BUILD-AND-HOMOLOGATION-v0.1.md`, acompanhamento dedicado):** governa os **`Bloqueios #8–#10`**, geração e verificação de **SBOM** em formatos **`SPDX`** e **`CycloneDX`**, o invariante **`AL-I09`** (reprodutibilidade de build), testes de segurança/recuperação e o protocolo formal de homologação das **5 variantes**.

---

## 2. Diagnóstico e Reconciliação com o Empacotamento Legado

A auditoria do estado atual do repositório `rafael-arkhe/arkhe-os` confirma que o empacotamento Debian existente cobre apenas um pacote monolítico único (`arkhe-os`), insuficiente para os requisitos de segurança, isolamento de variantes e distribuição assinada do Arkhe Linux.

<!-- BEGIN: AL-PKG-LEGACY-GAPS -->
| Arquivo Legado Auditado | Estado Atual Observado | Lacuna Frente ao `Bloqueio #5` e `AL-I08` | Ação Normativa Neste PR |
| --- | --- | --- | --- |
| `packaging/debian/control` | Declara apenas um pacote binário monolítico (`Package: arkhe-os`, `Architecture: any`, `debhelper-compat (= 13)`). | Não separa núcleo, servidor MCP, verificador, TUI, wormgraph nem os 5 metapacotes de variante; não define campos de proveniência ou conflitos explícitos entre variantes. | Preservado sem alteração (`PACKAGING_MIGRATION=NOT_AUTHORIZED`); mapeado para decomposição futura. |
| `packaging/debian/rules` | Compila `cargo build --release --workspace --locked` e instala 6 binários (`arkhe`, `arkhe-os`, `arkhe-mcp`, `arkhe-verify`, `arkhe-tui`, `arkhe-wormgraph`) e 8 unidades `systemd` no mesmo diretório `debian/arkhe-os/`. | Empacota componentes de superfícies distintas no mesmo `.deb`, sem parâmetros determinísticos de `dpkg-deb` (`SOURCE_DATE_EPOCH`, compressão fixa) nem segregação por variante. | Preservado sem alteração (`PACKAGING_MIGRATION=NOT_AUTHORIZED`); binários e unidades `systemd` catalogados como baseline. |
| `.github/workflows/packaging.yml` | Executa `lintian` sobre `.dsc`, `systemd-analyze verify`, checagens estáticas de RPM/Nix/Debian e publicação Docker/Cosign no `main`. | Não gera nem valida repositório APT (`packages.arkhe.computer`), não assina `InRelease`/`Release.gpg`, não emite SBOM (`SPDX`/`CycloneDX`) e não testa matriz das 5 variantes. | Preservado sem alteração (`PACKAGING_MIGRATION=NOT_AUTHORIZED`); requisitos de CI especificados para fases posteriores. |
<!-- END: AL-PKG-LEGACY-GAPS -->

---

## 3. Critério Global de Aceitação e Invariantes Normativos (`AL-PKG-I01..AL-PKG-I10` e `AL-I08`)

### 3.1 Critério Global de Aceitação de Pacote e Repositório (*Fail-Closed*)

Toda resolução, transferência, instalação ou atualização via **`packages.arkhe.computer`** exige satisfação simultânea da conjunção booleana abaixo:

```text
ACCEPT_PACKAGE = RepoSignatureValid ∧ ValidUntilFresh ∧ HashChainMatched ∧ SuitePinned ∧ KeyringScoped ∧ VariantCoherent ∧ PolicyCompliant
```

Regras de avaliação *fail-closed*:

- Se **qualquer** termo for `FALSE`, a operação é rejeitada imediatamente (`DENY`) antes de qualquer extração ou execução de script de mantenedor.
- Se **qualquer** termo não puder ser verificado (erro de rede, relógio dessincronizado, assinatura ausente, chave revogada, metadado corrompido ou `PACKAGE_SIGNING_KEYS=NOT_GENERATED`), o veredito obrigatório é `INDETERMINATE`, tratado como bloqueio absoluto equivalente a `DENY`.

### 3.2 Os 10 Invariantes Normativos (`AL-PKG-I01` a `AL-PKG-I10`) Ancorando `AL-I08`

<!-- BEGIN: AL-PKG-INVARIANTS -->
| ID | Vínculo | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `AL-PKG-I01` | `AL-I08` | Todo índice de repositório (`InRelease` e `Release` + `Release.gpg`) publicado em `packages.arkhe.computer` deve portar assinatura criptográfica verificável contra o chaveiro dedicado `/usr/share/keyrings/arkhe-linux-archive-keyring.gpg`. | Índice sem assinatura válida, algoritmo fraco (SHA-1/MD5/RSA<3072) ou chave fora do chaveiro resulta em `DENY`. |
| `AL-PKG-I02` | `AL-I08` | A cadeia de integridade `InRelease -> Packages -> .deb` deve verificar digests `SHA-256` e `SHA-512` completos antes de descompactar qualquer pacote `.deb`. | Divergência de tamanho ou hash em qualquer elo da cadeia aborta a instalação imediatamente. |
| `AL-PKG-I03` | `AL-I08` | A configuração de fontes APT usa exclusivamente o formato `DEB822` (`.sources`) com `Signed-By:` explícito por repositório; `apt-key` e `trusted=yes` são estritamente proibidos. | Qualquer uso de `apt-key`, chaveiro global `/etc/apt/trusted.gpg*` ou opção `trusted=yes` viola o contrato em modo *fail-closed*. |
| `AL-PKG-I04` | `AL-I08` | Todo arquivo `InRelease`/`Release` deve declarar `Date:` e `Valid-Until:` com janela máxima fechada (<= 14 dias para `stable`, <= 7 dias para `testing`/`unstable`) para impedir ataques de congelamento (*freeze*) e *downgrade*. | Índice sem `Valid-Until`, expirado ou com data regressiva em relação ao último estado aceito resulta em `DENY`. |
| `AL-PKG-I05` | `AL-I08` | O transporte para `packages.arkhe.computer` exige `HTTPS` com `TLS 1.3` estrito (fallback para `HTTP` em texto claro é proibido fora de espelhos locais air-gapped verificados offline). | Redirecionamento para `HTTP` ou certificado TLS inválido encerra a sessão sem transferência. |
| `AL-PKG-I06` | `Bloqueio #5` | A chave raiz (*offline root key*) permanece estritamente offline em custódia segregada; apenas subchaves dedicadas com validade limitada assinam metadados de repositório, com procedimento formal de revogação e rotação. | Uso direto da chave raiz em pipeline online ou ausência de certificado de revogação bloqueia a promoção. |
| `AL-PKG-I07` | `Bloqueio #5` | O pacote monolítico legado `arkhe-os` deve ser decomposto em pacotes binários modulares e exatamente 5 metapacotes de variante mutuamente coerentes, sem instalação implícita de serviços de outra variante. | Mistura não declarada de serviços entre variantes ou instalação de pacote monolítico em imagem de variante falha o gate. |
| `AL-PKG-I08` | `Bloqueio #5` | Scripts de mantenedor (`preinst`, `postinst`, `prerm`, `postrm`) devem ser idempotentes, determinísticos, auditáveis e proibidos de efetuar downloads de rede ou alterar fontes APT/chaveiros sem autorização explícita. | Qualquer acesso à rede ou mutação de chaveiro em maintainer script bloqueia o pacote no `lintian`/auditoria. |
| `AL-PKG-I09` | `AL-I08` | Canais (`stable`, `testing`, `unstable`, `security`) mantêm isolamento estrito de suites e políticas de `APT::Pin-Priority`; promoção entre canais exige fechamento de gates e nunca ocorre por sobrescrita silenciosa de versão. | Reutilização de versão `.deb` com conteúdo diferente (*version clobbering*) ou mistura de suites resulta em rejeição automática. |
| `AL-PKG-I10` | `Bloqueio #5` | Nenhuma trava (`NOT_AUTHORIZED`, `NOT_IMPLEMENTED`, `NOT_GENERATED`, `NOT_RUN`, `NOT_ESTABLISHED`, `BLOCKED`) pode ser removida ou substituída por hashes/fingerprints fabricados antes de evidência empírica auditável. | Presença de hash SHA-256 fabricado ou alegação prematura de implementação/homologação falha a suíte consumidora imediatamente. |
<!-- END: AL-PKG-INVARIANTS -->

---

## 4. Contrato do Formato `.deb`, Decomposição Modular e Catálogo das 5 Variantes

### 4.1 Requisitos Normativos de Construção `.deb`

Todo pacote `.deb` produzido sob este contrato (quando autorizado após o fechamento do `Bloqueio #5`) deve obedecer:

1. **Compatibilidade Debian Policy:** `debhelper-compat (= 13)`, formato fonte `3.0 (quilt)`, conformidade estrita com `lintian --fail-on error`, licença canônica `AGPL-3.0-only` e URL canônica `https://github.com/rafael-arkhe/arkhe-os`.
2. **Empacotamento determinístico (ponte para PR 2 / `AL-I09`):** `SOURCE_DATE_EPOCH` fixado, ordenação lexicográfica de entradas no tar interno, normalização de permissões/UID/GID (`root:root`) e algoritmo de compressão fixado (`xz` ou `zstd` com nível determinístico registrado no manifesto de build).
3. **Decomposição modular do baseline legado:** os artefatos hoje agrupados em `packaging/debian/rules` são particionados em pacotes binários atômicos:
   - `arkhe-os-core`: binários `arkhe`, `arkhe-os` e unidades base `arkhe-health.service`, `arkhe-health.timer`;
   - `arkhe-os-verify`: binário `arkhe-verify` e unidades `arkhe-boot-verify.service`, `arkhe-boot-verify.target`, `arkhe-verify.service`;
   - `arkhe-os-wormgraph`: binário `arkhe-wormgraph` e unidade `arkhe-wormgraph.service`;
   - `arkhe-os-mcp`: binário `arkhe-mcp` e unidades `arkhe-mcp.service`, `arkhe-mcp.socket`;
   - `arkhe-os-tui`: binário `arkhe-tui`;
   - `arkhe-linux-archive-keyring`: chaveiro dedicado `/usr/share/keyrings/arkhe-linux-archive-keyring.gpg` e definição `DEB822` `/etc/apt/sources.list.d/arkhe-linux.sources`.

### 4.2 Catálogo Contratual das 5 Variantes (Metapacotes — `VARIANT_METAPACKAGES=NOT_IMPLEMENTED`)

A decomposição normativa define exatamente **5 metapacotes de variante**. Cada variante declara dependências explícitas, conflitos de isolamento e política de atualização; todas permanecem estritamente em estado **`NOT_IMPLEMENTED`** e **`HOMOLOGATION=NOT_ESTABLISHED`** até implementação autorizada e homologação sob o PR 2.

<!-- BEGIN: AL-PKG-VARIANTS -->
| ID Variante | Metapacote `.deb` | Perfil Operacional | Pacotes Base Obrigatórios | Política de Superfície e Rede | Status de Implementação | Status de Homologação |
| --- | --- | --- | --- | --- | --- | --- |
| `VAR-01` | `arkhe-linux-core` | Núcleo mínimo verificável (*headless* / base imutável) | `arkhe-os-core`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-linux-archive-keyring` | Sem GUI/TUI e sem servidor MCP habilitado por padrão; superfície mínima. | `NOT_IMPLEMENTED` | `NOT_ESTABLISHED` |
| `VAR-02` | `arkhe-linux-server` | Servidor de produção e nós de serviço | `arkhe-linux-core`, `arkhe-os-mcp` | Serviços `systemd` endurecidos, `nftables` *default-deny*, sem stack gráfico. | `NOT_IMPLEMENTED` | `NOT_ESTABLISHED` |
| `VAR-03` | `arkhe-linux-workstation` | Estação de trabalho de engenharia e operação | `arkhe-linux-core`, `arkhe-os-mcp`, `arkhe-os-tui` | Inclui interface operacional TUI e ferramentas locais sob política de privilégio mínimo. | `NOT_IMPLEMENTED` | `NOT_ESTABLISHED` |
| `VAR-04` | `arkhe-linux-edge` | Nós de borda com recursos restritos e links intermitentes | `arkhe-linux-core` | Footprint reduzido, atualizações atômicas tolerantes a desconexão, sem componentes interativos. | `NOT_IMPLEMENTED` | `NOT_ESTABLISHED` |
| `VAR-05` | `arkhe-linux-airgap` | Ambiente desconectado (*air-gapped*) de alta garantia | `arkhe-linux-core`, `arkhe-os-verify` | Proíbe acesso direto à internet; consome exclusivamente espelho offline assinado de `packages.arkhe.computer`. | `NOT_IMPLEMENTED` | `NOT_ESTABLISHED` |
<!-- END: AL-PKG-VARIANTS -->

---

## 5. Contrato do Repositório APT Oficial (`packages.arkhe.computer`)

### 5.1 Topologia Canônica de Diretórios e Suites

```text
https://packages.arkhe.computer/apt/
├── keyrings/
│   └── arkhe-linux-archive-keyring.gpg          # PACKAGE_SIGNING_KEYS=NOT_GENERATED
├── dists/
│   ├── stable/                                  # Canal de produção homologado (Valid-Until <= 14d)
│   │   ├── InRelease                            # Assinatura inline clearsigned
│   │   ├── Release                              # Manifesto com SHA-256 e SHA-512
│   │   ├── Release.gpg                          # Assinatura destacada
│   │   └── main/
│   │       ├── binary-amd64/{Packages,Packages.xz,Release}
│   │       └── binary-arm64/{Packages,Packages.xz,Release}
│   ├── stable-security/                         # Atualizações críticas de segurança (Valid-Until <= 7d)
│   ├── testing/                                 # Candidatos pré-homologação (Valid-Until <= 7d)
│   └── unstable/                                # Integração contínua interna (Valid-Until <= 7d)
└── pool/
    └── main/
        └── a/
            ├── arkhe-os-core/
            ├── arkhe-os-verify/
            ├── arkhe-os-wormgraph/
            ├── arkhe-os-mcp/
            ├── arkhe-os-tui/
            └── arkhe-linux-variants/
```

### 5.2 Modelo Normativo `DEB822` (`/etc/apt/sources.list.d/arkhe-linux.sources`)

> **Estado:** especificação contratual (`REPO_INFRASTRUCTURE=NOT_IMPLEMENTED`, `PACKAGE_SIGNING_KEYS=NOT_GENERATED`). Não instalar nem apontar hosts de produção antes do fechamento do `Bloqueio #5`.

```text
Types: deb
URIs: https://packages.arkhe.computer/apt
Suites: stable stable-security
Components: main
Architectures: amd64 arm64
Signed-By: /usr/share/keyrings/arkhe-linux-archive-keyring.gpg
```

Proibições absolutas de configuração cliente:

- **Proibido** `apt-key add` ou qualquer chave em `/etc/apt/trusted.gpg` / `/etc/apt/trusted.gpg.d/`.
- **Proibido** `[trusted=yes]` ou `Allow-Insecure: yes` ou `Allow-Downgrade-To-Insecure: yes`.
- **Proibido** `Acquire::Check-Valid-Until "false"` em ambientes conectados (exceções em `arkhe-linux-airgap` exigem bundle offline assinado com janela explícita verificada por `arkhe-verify`).

### 5.3 Política de Chaves, Rotação e Revogação (`PACKAGE_SIGNING_KEYS=NOT_GENERATED`)

1. **Hierarquia em duas camadas:** chave raiz offline (*Ed25519* ou *RSA-4096*, custódia em HSM/air-gap) certifica subchaves de assinatura de repositório com validade máxima de 12 meses.
2. **Proibição de digests/fingerprints fabricados:** nenhum fingerprint OpenPGP real ou hash SHA-256 de 64 dígitos hexadecimais pode ser preenchido neste documento antes da cerimônia auditável de geração de chaves.
3. **Rotação sem ruptura (*overlap window*):** a nova subchave é publicada no pacote `arkhe-linux-archive-keyring` com antecedência mínima de 30 dias antes da expiração da subchave anterior.
4. **Revogação de emergência:** certificados de revogação pré-gerados são mantidos em custódia segura para invalidação imediata em caso de comprometimento de subchave.

---

## 6. Threat Model STRIDE (`AL-PKG-TM-01..AL-PKG-TM-08`)

<!-- BEGIN: AL-PKG-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque | Superfície Afetada | Mitigação Normativa |
| --- | --- | --- | --- | --- |
| `AL-PKG-TM-01` | Spoofing | Espelho falso ou sequestro DNS simulando `packages.arkhe.computer` | Transporte APT / Clientes | `HTTPS` com `TLS 1.3` estrito e assinatura `InRelease` vinculada ao chaveiro `Signed-By:` (`AL-PKG-I01`, `AL-PKG-I03`, `AL-PKG-I05`). |
| `AL-PKG-TM-02` | Tampering | Adulteração de `.deb` em trânsito ou no servidor de pool | `pool/` e pacotes `.deb` | Verificação obrigatória da cadeia `InRelease -> Packages -> .deb` com `SHA-256` e `SHA-512` (`AL-PKG-I02`). |
| `AL-PKG-TM-03` | Repudiation / Replay | Ataque de congelamento (*freeze*) ou *downgrade* servindo índices `InRelease` antigos e vulneráveis | `dists/<suite>/InRelease` | Campo `Valid-Until` obrigatório com janela curta e rejeição de timestamps regressivos (`AL-PKG-I04`). |
| `AL-PKG-TM-04` | Elevation of Privilege | Injeção de chave global via `apt-key` ou desabilitação de verificação via `trusted=yes` | Configuração APT do host | Uso exclusivo de `DEB822` com `Signed-By:` isolado por repositório e proibição absoluta de `apt-key`/`trusted=yes` (`AL-PKG-I03`). |
| `AL-PKG-TM-05` | Elevation of Privilege / Tampering | Execução de payload arbitrário ou download externo durante `postinst`/`preinst` | Scripts de mantenedor `.deb` | Scripts idempotentes, sem acesso à rede e sem mutação de chaveiros, validados por `lintian` e auditoria (`AL-PKG-I08`). |
| `AL-PKG-TM-06` | Tampering | Sobrescrita silenciosa de versão `.deb` (*version clobbering*) ou vazamento de pacotes `unstable` em `stable` | Canais `stable`/`testing`/`unstable` | Imutabilidade de versão publicada no `pool/` e isolamento estrito de suites e `APT::Pin-Priority` (`AL-PKG-I09`). |
| `AL-PKG-TM-07` | Information Disclosure / Policy Bypass | Tentativa de conexão externa a partir da variante `arkhe-linux-airgap` ou mistura de serviços entre variantes | Metapacotes `VAR-01..VAR-05` | Decomposição modular com conflitos explícitos entre variantes e modo offline assinado para `VAR-05` (`AL-PKG-I07`). |
| `AL-PKG-TM-08` | Repudiation | Comprometimento da chave de assinatura online ou promoção prematura sem fechamento do `Bloqueio #5` | Custódia de chaves e governança | Chave raiz offline + subchaves temporárias com revogação formal e travas `NOT_AUTHORIZED`/`NOT_IMPLEMENTED` (`AL-PKG-I06`, `AL-PKG-I10`). |
<!-- END: AL-PKG-THREAT-MODEL -->

---

## 7. Critérios de Verificação (`NOT_RUN`), Bloqueios (`Bloqueio #5`) e Handoff para o PR 2

### 7.1 Matriz de Critérios de Verificação (`AL-PKG-T001..AL-PKG-T012`, todos `NOT_RUN`)

<!-- BEGIN: AL-PKG-VERIFICATION -->
| ID Teste | Invariante | Tipo | Cenário de Verificação Obrigatório | Estado Atual |
| --- | --- | --- | --- | --- |
| `AL-PKG-T001` | `AL-PKG-I01` | Negativo | Rejeitar `InRelease` sem assinatura ou assinado por chave ausente em `arkhe-linux-archive-keyring.gpg`. | `NOT_RUN` |
| `AL-PKG-T002` | `AL-PKG-I02` | Negativo | Rejeitar `.deb` com 1 byte alterado após geração de `Packages` (falha `SHA-256`/`SHA-512`). | `NOT_RUN` |
| `AL-PKG-T003` | `AL-PKG-I03` | Negativo | Falhar auditoria se configuração APT usar `apt-key`, `/etc/apt/trusted.gpg.d/` ou `trusted=yes`. | `NOT_RUN` |
| `AL-PKG-T004` | `AL-PKG-I04` | Negativo | Rejeitar índice `InRelease` com `Valid-Until` ausente, expirado ou regressivo. | `NOT_RUN` |
| `AL-PKG-T005` | `AL-PKG-I05` | Negativo | Rejeitar fallback `HTTP` ou certificado TLS inválido para `packages.arkhe.computer`. | `NOT_RUN` |
| `AL-PKG-T006` | `AL-PKG-I06` | Positivo | Validar rotação de subchave dentro da janela de sobreposição e rejeição imediata após revogação. | `NOT_RUN` |
| `AL-PKG-T007` | `AL-PKG-I07` | Positivo | Instalar cada metapacote `VAR-01..VAR-05` em chroot limpo verificando ausência de serviços fora da variante. | `NOT_RUN` |
| `AL-PKG-T008` | `AL-PKG-I07` | Negativo | Impedir coexistência conflitante entre variantes incompatíveis sem transição explícita. | `NOT_RUN` |
| `AL-PKG-T009` | `AL-PKG-I08` | Negativo | Bloquear pacote `.deb` cujo maintainer script tente abrir conexão de rede ou alterar chaveiros. | `NOT_RUN` |
| `AL-PKG-T010` | `AL-PKG-I09` | Negativo | Rejeitar publicação que tente sobrescrever versão `.deb` já existente no `pool/`. | `NOT_RUN` |
| `AL-PKG-T011` | `AL-PKG-I07` | Positivo | Verificar instalação offline da variante `arkhe-linux-airgap` a partir de espelho assinado sem rede. | `NOT_RUN` |
| `AL-PKG-T012` | `AL-PKG-I10` | Positivo | Validar `lintian --fail-on error` e paridade de licença `AGPL-3.0-only` em todos os pacotes decompostos. | `NOT_RUN` |
<!-- END: AL-PKG-VERIFICATION -->

### 7.2 Bloqueios para Fechamento do `Bloqueio #5` (`AL-PKG-B01..AL-PKG-B08`, todos `BLOCKED`)

<!-- BEGIN: AL-PKG-BLOCKERS -->
| ID Bloqueio | Vínculo | Descrição Objetiva do Bloqueio | Critério de Fechamento | Estado Atual |
| --- | --- | --- | --- | --- |
| `AL-PKG-B01` | `Bloqueio #5` | Decomposição pendente do pacote monolítico `packaging/debian/control` e `packaging/debian/rules` nos pacotes modulares e 5 variantes. | Manifestos Debian decompostos aprovados em `lintian --fail-on error` e revisão independente. | `BLOCKED` |
| `AL-PKG-B02` | `Bloqueio #5` | Infraestrutura DNS/TLS/armazenamento de `packages.arkhe.computer` não provisionada (`REPO_INFRASTRUCTURE=NOT_IMPLEMENTED`). | Repositório operacional com TLS 1.3 verificado e estrutura `dists/` + `pool/` auditada. | `BLOCKED` |
| `AL-PKG-B03` | `Bloqueio #5` | Cerimônia de geração da chave raiz offline e subchaves de assinatura APT não executada (`PACKAGE_SIGNING_KEYS=NOT_GENERATED`). | Chaves geradas em custódia segregada, chaveiro `arkhe-linux-archive-keyring.gpg` publicado e revogação testada. | `BLOCKED` |
| `AL-PKG-B04` | `Bloqueio #5` | Política de `Valid-Until` e monitoramento anti-downgrade não integrados ao pipeline de publicação. | Evidência de execução de `AL-PKG-T004` e alerta automatizado de renovação de índices. | `BLOCKED` |
| `AL-PKG-B05` | `Bloqueio #5` | Suíte operacional `AL-PKG-T001..AL-PKG-T012` não executada (`TESTS=NOT_RUN`). | Relatório reproduzível com 100% dos testes positivos e negativos aprovados em ambiente isolado. | `BLOCKED` |
| `AL-PKG-B06` | `Bloqueio #5` | Fluxo de espelho offline assinado para `arkhe-linux-airgap` (`VAR-05`) não implementado. | Teste `AL-PKG-T011` executado em ambiente sem interface de rede com verificação `arkhe-verify`. | `BLOCKED` |
| `AL-PKG-B07` | `Bloqueio #5` | Integração do workflow `.github/workflows/packaging.yml` com validação multi-pacote e índices APT não autorizada. | Workflow atualizado após aprovação do contrato sem quebra do portão `packaging-lint`. | `BLOCKED` |
| `AL-PKG-B08` | `Bloqueios #8–#10` | Dependência cruzada pendente do PR 2 (`ARKHE-LINUX-REPRODUCIBLE-BUILD-AND-HOMOLOGATION-v0.1.md`): SBOM `SPDX`/`CycloneDX`, `AL-I09`, testes de segurança/recuperação e homologação das 5 variantes. | Contrato do PR 2 publicado e critérios de build reproduzível, SBOM e homologação atendidos. | `BLOCKED` |
<!-- END: AL-PKG-BLOCKERS -->

### 7.3 Handoff Normativo para o PR 2

O fechamento completo do ecossistema de distribuição do Arkhe Linux requer o **PR 2** (`docs/contracts/ARKHE-LINUX-REPRODUCIBLE-BUILD-AND-HOMOLOGATION-v0.1.md` + teste consumidor `pytest`), que estende este contrato sem violar o orçamento de `<= 2` arquivos novos/PR, especificando:

1. **`Bloqueios #8–#10`** e seus critérios de fechamento *fail-closed*;
2. **SBOM obrigatório** em formatos **`SPDX`** e **`CycloneDX`** vinculados por digest a cada `.deb` e imagem;
3. **Invariante `AL-I09`** (reprodutibilidade bit a bit com `reprotest` e controle estrito de exceções em `reprotest-allowlist.toml`);
4. **Testes de segurança, recuperação e protocolo de homologação** individual das **5 variantes** (`VAR-01..VAR-05`).
