# Contrato Normativo de Empacotamento e Supply Chain Linux — `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Consolidação F0 (SSOT):** Contrato canônico único de empacotamento, repositório APT e cadeia de suprimentos; absorve o escopo de repositório `.deb` do antigo `ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md` (`#566`, removido para eliminar sobreposição e divergência de variantes).
> - **Escopo de Plataforma:** Distribuição Linux `.deb` (`APT/DPKG`) sobre `Ubuntu 26.04 LTS` (`x86_64`) e fronteiras normativas das 5 variantes oficiais
> - **Referências Normativas (*Read-Only*):** `KDOC-15` (`ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1`, `docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md`) e `AOS-HOMOLOGATION-PACKAGE-v0.1` (`docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md` e `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`)
> - **Política de Transição PQC Associada (*Read-Only*):** `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` (`AOS-PQC-TRANSITION-POLICY-v0.1`) e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (vínculo normativo *read-only*, estritamente aditivo, preservando `KEY_CEREMONY=NOT_EXECUTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`)
> - **Travas Obrigatórias de Status:**
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `REPRODUCIBLE_BUILD=NOT_VERIFIED`
>   - `SBOM=NOT_GENERATED`
>   - `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`
>   - `TESTS=NOT_RUN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo e Lacuna do Empacotamento Legado

Este documento estabelece o contrato normativo e *fail-closed* para o empacotamento Linux, distribuição autenticada de pacotes, cadeia de suprimentos (*supply chain*), geração de SBOM, verificação de build reproduzível, segregação das 5 variantes oficiais e homologação independente de segurança do Arkhe-OS sobre Linux.

Este contrato **não autoriza** implementação de pipeline de build, provisionamento de repositório em produção, publicação de pacotes assinados ou congelamento de especificação enquanto permanecerem ativas as travas `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `SBOM=NOT_GENERATED`, `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

### 1.1 Diagnóstico do Empacotamento Legado no Repositório

O empacotamento Debian atualmente presente em `rafael-arkhe/arkhe-os` é estritamente legado e insuficiente para os requisitos de cadeia de suprimentos deste contrato:

| Artefato Legado | Comportamento Atual Observado | Lacunas Normativas em Relação a Este Contrato |
| --- | --- | --- |
| `packaging/debian/control` | Declara apenas um único pacote binário monolítico (`Package: arkhe-os`, `Architecture: any`) | Não segrega as 5 variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`), não separa módulos `AGI.go` da variante de recuperação e não vincula arquitetura inicial `x86_64` sobre `Ubuntu 26.04 LTS`. |
| `packaging/debian/rules` | Compila `cargo build --release --workspace --locked` e instala todos os binários e unidades `systemd` em `debian/arkhe-os/` | Não define metadados determinísticos de build reproduzível (`SOURCE_DATE_EPOCH`, ambiente hermético), não gera SBOM (`SPDX` ou `CycloneDX`) e não produz proveniência assinada. |
| `.github/workflows/packaging.yml` | Executa `lintian`, `systemd-analyze verify`, validação de specs RPM/Nix e publicação Docker/Cosign para imagens CLI/MCP | Não publica nem assina índices/pacotes no repositório `packages.arkhe.computer`, não executa verificação bit-a-bit entre builds independentes e não valida fronteiras das 5 variantes; a guarda de contratos e travas sobre alterações em `packaging/**` é acionada via `.github/workflows/contracts-guard.yml` (`test_arkhe_linux_packaging_supply_chain_contract.py` e `verify_arkhe_linux_contracts.py --self-test --check-locks`). |

---

## 2. Invariantes Normativos (`AL-I08`, `AL-I09`, `AL-I12` e Locais `AL-PKG-I01`, `AL-PKG-I02`), Critério Global e Threat Model

### 2.1 Critério Global de Aceitação de Artefato (*Fail-Closed*)

Nenhum pacote `.deb`, índice de repositório ou imagem de variante pode ser aceito, promovido ou instalado sem satisfação simultânea e verificável da conjunção booleana abaixo:

```text
ACCEPT_ARTIFACT = SignatureValid ∧ DigestMatchesIndex ∧ FreshnessValid ∧ MonotonicVersion ∧ SbomAttached ∧ ProvenanceVerified ∧ ReproducibleBitForBit ∧ VariantBoundaryValid
```

Regras normativas de avaliação:

- Se **qualquer** predicado for avaliado como `FALSE`, o resultado obrigatório é `REJECT` (bloqueio imediato sem instalação ou promoção).
- Se **qualquer** predicado não puder ser verificado (chave ausente ou revogada, índice expirado, SBOM ausente, proveniência indisponível, divergência de hash ou erro de rede), o resultado obrigatório é `INDETERMINATE`, tratado operacionalmente como `REJECT` (*fail-closed*).
- Enquanto `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED` e `SBOM=NOT_GENERATED` estiverem ativas, nenhum artefato de release satisfaz `ACCEPT_ARTIFACT`.

### 2.2 Tabela de Invariantes Normativos

> **Fechamento Taxonômico F0:** o conjunto raiz `AL-I01..AL-I12` é estritamente fechado. Regras locais específicas deste contrato de empacotamento utilizam o prefixo `AL-PKG-I*` (`AL-PKG-I01`, `AL-PKG-I02`) vinculadas aos invariantes canônicos `AL-I08`, `AL-I09` e `AL-I10`.

<!-- BEGIN: AL-INVARIANTS -->
| ID | Bloqueio Vinculado | Definição Normativa | Mecanismo de Enforcement | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AL-I08` | `Bloqueio #5` | Todo pacote distribuído para `Ubuntu 26.04 LTS` (`x86_64`) usa formato `.deb` (`APT/DPKG`) obtido exclusivamente de repositório autenticado (`packages.arkhe.computer`) com assinatura criptográfica de índices (`InRelease` / `Release.gpg`) e verificação de integridade de pacotes. | Configuração APT com chaveiro dedicado em `/usr/share/keyrings/` via `Signed-By`, transporte TLS obrigatório e proibição de `apt-key`, `trusted=yes` e `--allow-unauthenticated`. | Índice sem assinatura válida, chave desconhecida/revogada ou digest divergente resulta em `REJECT`. |
| `AL-I09` | `Bloqueio #8` | Toda release e pacote publicado é acompanhado obrigatoriamente de SBOM (`SPDX` ou `CycloneDX`), proveniência assinada e verificação bit-a-bit de build reproduzível. | Geração determinística de SBOM e atestação de proveniência vinculadas ao digest SHA-256 do artefato, além de reconstrução independente bit-a-bit. | Ausência de SBOM (`SPDX`/`CycloneDX`), proveniência inválida ou qualquer diferença de 1 bit entre builds resulta em `REJECT`. |
| `AL-I12` | `Bloqueio #5` | Atualizações autenticadas aplicam proteção estrita contra ataques de downgrade, replay e freeze, bloqueando qualquer regressão vulnerável de versão ou índice expirado. | Campo `Valid-Until` obrigatório em `InRelease`, checagem de monotonicidade de versão/epoch e proibição de downgrade automático sem protocolo formal autenticado de rollback. | Índice expirado (`Valid-Until` ultrapassado) ou tentativa de downgrade para versão vulnerável resulta em `REJECT`. |
| `AL-PKG-I01` | `Bloqueio #9` (`AL-I08`, `AL-I09`, `AL-I10`) | As 5 variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) mantêm fronteiras de empacotamento disjuntas; `WSL` preserva independência estrita da baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4`, `EDGE` reserva `Yocto/OpenEmbedded` e `ARKHE-RECOVERY` exclui estritamente qualquer pacote `AGI.go` (invariante local vinculado a `AL-I08`, `AL-I09`, `AL-I10`). | Manifesto fechado de pacotes por variante, portão de composição por perfil e regra negativa *fail-closed* contra contaminação cruzada de variantes. | Inclusão de `AGI.go` em `ARKHE-RECOVERY`, acoplamento à baseline `24.04.5 LTS` de `NXocXGO8Ww4` ou mistura de pacotes entre variantes resulta em `REJECT`. |
| `AL-PKG-I02` | `Bloqueio #10` (`AL-I08`, `AL-I09`, `AL-I10`, `AL-I12`) | Nenhuma variante, repositório ou pipeline é declarado homologado ou autorizado antes da conclusão dos critérios de testes de segurança/recuperação e homologação independente (`SECURITY_HOMOLOGATION=NOT_ESTABLISHED`; invariante local vinculado a `AL-I08`, `AL-I09`, `AL-I10` e `AL-I12`). | Verificação automatizada em suíte consumidora *fail-closed* e auditoria independente com evidência reproduzível. | Remoção de travas obrigatórias ou alegação prematura de build, SBOM, reprodutibilidade ou homologação falha o gate imediatamente. |
<!-- END: AL-INVARIANTS -->

### 2.3 Threat Model (Empacotamento, Repositório e Supply Chain)

| ID Ameaça | Categoria STRIDE | Vetor de Ataque | Superfície Afetada | Mitigação Normativa |
| --- | --- | --- | --- | --- |
| `AL-TM-01` | Spoofing / Tampering | Adulteração de índice APT ou injeção de pacote `.deb` malicioso em espelho comprometido | `packages.arkhe.computer`, cliente `APT/DPKG` | Assinatura criptográfica obrigatória de `InRelease`/`Release.gpg` com `Signed-By` isolado e verificação de digest SHA-256/SHA-512 de cada `.deb` (`AL-I08`). |
| `AL-TM-02` | Tampering / Elevation | Ataque de downgrade ou freeze servindo índice antigo legitimamente assinado contendo vulnerabilidade conhecida | Política de atualização `APT/DPKG` | `Valid-Until` curto e obrigatório, registro monotônico de versão/epoch e bloqueio *fail-closed* de downgrade vulnerável (`AL-I12`). |
| `AL-TM-03` | Tampering / Repudiation | Comprometimento do ambiente de compilação (*build-time compromise*) inserindo backdoor ausente no código-fonte | Pipeline de build, artefatos `.deb` | Build reproduzível verificado bit-a-bit por construtores independentes + proveniência assinada + SBOM `SPDX`/`CycloneDX` (`AL-I09`). |
| `AL-TM-04` | Elevation of Privilege | Contaminação de `ARKHE-RECOVERY` com binários ou dependências de `AGI.go`, ampliando a TCB de recuperação | Variante `ARKHE-RECOVERY` | Proibição normativa *fail-closed* de qualquer pacote ou runtime `AGI.go` em `ARKHE-RECOVERY` (`AL-PKG-I01`, `AL-I10`). |
| `AL-TM-05` | Tampering / Integrity | Contaminação cruzada da baseline fechada `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`) por migração indevida para `Ubuntu 26.04 LTS` | Variante `WSL` e contrato `ARKHE-WIN11-WSL2-E1-001` | Independência estrita entre a variante `WSL` deste contrato e a baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4` (`AL-PKG-I01`, `AL-I08`). |

---

## 3. Pacotes `.deb`, Arquitetura e Repositório `packages.arkhe.computer` (`Bloqueio #5`, `AL-I08`, `AL-I12`)

### 3.1 Formato de Pacote e Plataforma Base

- **Formato Normativo Inicial:** pacotes binários `.deb` gerenciados por `APT/DPKG` (padrão Debian Policy / `debhelper-compat (= 13)`, formato fonte `3.0 (quilt)`, `lintian --fail-on error`), com metadados explícitos de dependência, licença (`AGPL-3.0-only`), mantenedor canônico e verificação pós-instalação determinística.
- **Decomposição Modular do Baseline Legado:** ao migrar o pacote monolítico `arkhe-os` (`packaging/debian/control` / `packaging/debian/rules`, preservados sem mutação enquanto `IMPLEMENTATION=NOT_AUTHORIZED`), os binários e unidades `systemd` são particionados em pacotes atômicos (`arkhe-os-core`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-os-mcp`, `arkhe-os-tui`, `arkhe-archive-keyring`) compostos estritamente sob as **5 variantes oficiais** (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`).
- **Higiene de Scripts de Mantenedor e Imutabilidade de Pool:** scripts `preinst`, `postinst`, `prerm` e `postrm` devem ser idempotentes, determinísticos e estritamente proibidos de efetuar downloads de rede ou alterar fontes APT/chaveiros; é vedada reutilização de versão `.deb` com conteúdo distinto (*version clobbering*) no `pool/`.
- **Distribuição Base Alvo:** `Ubuntu 26.04 LTS` (alinhada ao ciclo LTS de suporte estendido para `DESKTOP`, `SERVER` e trilha Linux nativa).
- **Arquitetura Inicial:** `x86_64` (identificada como `amd64` na taxonomia `APT/DPKG`). Outras arquiteturas (`arm64`, `riscv64`) permanecem fora do escopo inicial e exigem revisão normativa dedicada antes de habilitação.

### 3.2 Repositório Proposto `packages.arkhe.computer`

O repositório oficial proposto é `packages.arkhe.computer` (atualmente **não provisionado**; `BUILD_PIPELINE=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`):

1. **Transporte e Autenticação:** exclusivamente `HTTPS` (TLS 1.3 preferencial, TLS 1.2 mínimo sem cifras fracas), com configuração em formato `DEB822` (`/etc/apt/sources.list.d/arkhe.sources`) referenciando chaveiro dedicado em `/usr/share/keyrings/arkhe-archive-keyring.gpg` via diretiva `Signed-By`:

```text
Types: deb
URIs: https://packages.arkhe.computer/apt
Suites: stable stable-security
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/arkhe-archive-keyring.gpg
```

2. **Topologia Canônica e Isolamento de Canais:** o repositório organiza-se em `keyrings/`, `dists/{stable,stable-security,testing,unstable}/` (`InRelease`, `Release`, `Release.gpg`, `main/binary-amd64/Packages*`) e `pool/main/`, com isolamento estrito de suites e `APT::Pin-Priority` sem promoção silenciosa entre canais.
3. **Hierarquia de Chaves, Rotação e Revogação:** hierarquia em duas camadas com chave raiz estritamente offline (HSM/KMS air-gapped) certificando subchaves de assinatura de repositório com validade limitada (máximo 12 meses), janela de sobreposição mínima de 30 dias na rotação e certificados de revogação pré-gerados sob custódia segura; nenhum fingerprint ou digest SHA-256 fabricado pode constar neste contrato antes da cerimônia auditável de chaves.
4. **Integridade e Assinatura de Pacotes:** cada pacote `.deb` publicado deve ter seu digest `SHA-256` (e `SHA-512` quando suportado) registrado no índice `Packages` coberto pelo `InRelease` assinado, acompanhado de assinatura destacada/atestação de pacote vinculada ao manifesto da release.
5. **Proibições Absolutas de Configuração:** é estritamente proibido o uso de `apt-key`, `[trusted=yes]`, `Acquire::AllowInsecureRepositories`, `--allow-unauthenticated` ou fontes HTTP sem TLS.
6. **Vínculo Normativo *Read-Only* à Transição Pós-Quântica (`AOS-PQC-TRANSITION-POLICY-v0.1`):** a assinatura de metadados de repositório, índices e proveniência associada às chaves `ARKHE-ROOT-RELEASE-KEY` e `ARKHE-REPOSITORY-KEY` vincula-se em modo *read-only* a `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, em paridade com a tabela de mapeamento das 5 chaves em `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`: `Ed25519` (`ED25519`) isolado permanece `deprecated` até `2027-12-31` e `disallowed` para `sign` a partir de `2028-01-01` (`ED25519_SIGN_DISALLOWED_POST_2028`), restringindo `verify` pós-corte a `legacy-use` com `legacy-provenance` pré-corte e adotando os perfis alvo `HYBRID_ED25519_ML_DSA_65` (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) ou `ML_DSA_65` (`FIPS 204`). Este vínculo não executa cerimônia nem autoriza implementação (`KEY_CEREMONY=NOT_EXECUTED`, `BUILD_PIPELINE=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).

### 3.3 Política de Atualização Autenticada e Bloqueio de Downgrade Vulnerável (`AL-I12`)

1. **Validade Temporal (`Valid-Until`):** todo índice `InRelease` deve declarar cabeçalho `Date` e `Valid-Until` com janela máxima fechada (`<= 14 dias` para `stable` e `<= 7 dias` para `stable-security`, `testing` e `unstable`) para impedir ataques de *freeze* e *replay* de metadados antigos.
2. **Monotonicidade de Versão e Bloqueio de Downgrade:** o cliente e a política de atualização devem recusar em modo *fail-closed* qualquer transição de versão `v_nova < v_instalada` (incluindo manipulação de *epoch* ou retenção silenciosa de versão vulnerável).
3. **Exceção Controlada de Rollback:** um retorno a versão anterior só pode ocorrer fora do fluxo automático de atualização, mediante artefato de recuperação explicitamente autenticado, justificativa registrada em trilha de auditoria e verificação de que a versão alvo não possui bloqueio ativo de segurança (CVE crítica/revogada).
4. **Revogação de Chaves:** qualquer chave de assinatura comprometida ou expirada deve ser removida por pacote de transição autenticado ou intervenção fora de banda verificada; clientes com chaveiro expirado entram em modo *fail-closed* (recusam atualizações até renovação autenticada).

---

## 4. SBOM, Proveniência Assinada e Build Reproduzível (`Bloqueio #8`, `AL-I09`)

> **Estado Atual Obrigatório:** `BUILD_PIPELINE=NOT_IMPLEMENTED` · `REPRODUCIBLE_BUILD=NOT_VERIFIED` · `SBOM=NOT_GENERATED`. Nenhuma alegação de pipeline implementado, SBOM gerado ou reprodutibilidade verificada é válida nesta versão do contrato.

### 4.1 Obrigatoriedade de SBOM (`SPDX` ou `CycloneDX`)

Toda release publicada e cada pacote `.deb` produzido no escopo deste contrato deve ser acompanhado obrigatoriamente de um **Software Bill of Materials (SBOM)** legível por máquina em formato padronizado **`SPDX`** (JSON `SPDX 2.3+` / `3.0`) ou **`CycloneDX`** (JSON `1.5+`):

1. **Cobertura Completa:** o SBOM deve inventariar o pacote principal, todas as dependências de compilação e execução (incluindo crates Rust fixados via `Cargo.lock` e bibliotecas do sistema vinculadas dinamicamente), licenças efetivas e digests `SHA-256` dos componentes.
2. **Vinculação Criptográfica:** o arquivo SBOM deve referenciar o digest exato do pacote `.deb` correspondente e ser coberto pela mesma assinatura de release / proveniência.
3. **Bloqueio *Fail-Closed*:** qualquer release sem SBOM válido em `SPDX` ou `CycloneDX`, com esquema inválido ou com divergência de digest em relação ao pacote `.deb` é rejeitada automaticamente.

### 4.2 Proveniência Assinada de Release

Toda release deve publicar um documento de **proveniência assinada** (compatível com modelo SLSA / in-toto attestation) contendo, no mínimo:

- Identificador imutável do repositório e commit SHA de 40 caracteres da fonte;
- Identificador do builder, versão da toolchain (`rustc`, `cargo`, `dpkg-dev`, `Ubuntu 26.04 LTS` base digest) e flags determinísticas de compilação;
- Digest `SHA-256` de cada pacote `.deb` e de cada arquivo SBOM (`SPDX`/`CycloneDX`) produzido;
- Assinatura criptográfica verificável offline contra a raiz de confiança do Arkhe-OS.

### 4.3 Critérios de Verificação Bit-a-Bit (Build Reproduzível)

Um build só poderá transitar de `REPRODUCIBLE_BUILD=NOT_VERIFIED` para verificado após cumprimento cumulativo de todos os critérios abaixo:

1. **Determinismo de Entradas e Ambiente:** fixação integral de dependências (`--locked`), remoção de timestamps variáveis via `SOURCE_DATE_EPOCH`, normalização de `umask`, ordem de arquivos em tarballs, caminhos de compilação (`--remap-path-prefix`) e ausência de acesso à rede durante a fase de compilação (*hermetic build*).
2. **Reconstrução Independente:** execução de pelo menos dois builds independentes a partir do mesmo commit SHA em ambientes distintos (variando horário, hostname, diretório de build e usuário não privilegiado).
3. **Igualdade Exata Bit-a-Bit:** comparação criptográfica exigindo `SHA-256(build_A) == SHA-256(build_B)` para cada `.deb` gerado; qualquer divergência de 1 único bit invalida a release em modo *fail-closed* e exige diagnóstico forense (ex.: inspeção estilo `diffoscope` / `reprotest`) antes de nova tentativa.
4. **Publicação de Evidência:** os registros de verificação bit-a-bit de ambos os construtores devem ser anexados à evidência da release antes de qualquer promoção.
5. **Vínculo *Read-Only* com `KDOC-15` (Determinismo de Toolchain e Build Reproduzível):** os requisitos de hermeticidade de toolchain, `SOURCE_DATE_EPOCH`, normalização de caminhos, ordenação determinística, reconstrução independente bit-a-bit, proveniência assinada (`SLSA`/`in-toto`), SBOM `SPDX` e invariantes `RBS-I01..RBS-I10` deste contrato vinculam-se em modo estritamente *read-only* a `KDOC-15` (`ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1`, `docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md`). Este vínculo somente leitura não modifica `KDOC-15`, não pré-seleciona compilador (`GCC` vs `Clang/LLVM`) e preserva integralmente `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `SBOM=NOT_GENERATED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

---

## 5. Matriz das 5 Variantes e Fronteiras de Isolamento (`Bloqueios #9–#10`)

O empacotamento monolítico legado (`packaging/debian/control`) é substituído normativamente por uma matriz fechada de **5 variantes** com responsabilidades, formatos e fronteiras estritamente segregadas.

<!-- BEGIN: VARIANTS-MATRIX -->
| Variante | Base / Formato Normativo | Arquitetura Inicial | Escopo Funcional Permitido | Fronteira Estrita e Restrições (*Fail-Closed*) | Status Atual |
| --- | --- | --- | --- | --- | --- |
| `DESKTOP` | `Ubuntu 26.04 LTS` · `.deb` (`APT/DPKG`) via `packages.arkhe.computer` | `x86_64` (`amd64`) | Estação de trabalho Arkhe-OS completa (CLI, TUI, daemon de verificação, integração desktop e componentes autorizados) | Exige `InRelease` assinado, anti-downgrade (`AL-I12`), SBOM (`SPDX`/`CycloneDX`) e build reproduzível verificado antes de produção | `NOT_IMPLEMENTED` |
| `SERVER` | `Ubuntu 26.04 LTS` · `.deb` (`APT/DPKG`) via `packages.arkhe.computer` | `x86_64` (`amd64`) | Servidor *headless* endurecido (`arkhe-os`, `arkhe-verify`, `arkhe-wormgraph`, `arkhe-mcp`, unidades `systemd` isoladas) | Estritamente sem pilha gráfica/desktop; exige perfil mínimo de dependências, assinatura APT e política anti-downgrade | `NOT_IMPLEMENTED` |
| `WSL` | Trilha Linux WSL sobre Windows (contrato próprio e desacoplado) | `x86_64` (`amd64`) | Ambiente Linux utilitário em WSL mantendo separação rigorosa entre trilha geral Arkhe Linux e o ambiente fechado de `NXocXGO8Ww4` | **Preserva independência estrita da baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4` (`ARKHE-WIN11-WSL2-E1-001`)**: `Ubuntu 26.04 LTS` deste contrato não substitui, migra nem acopla a baseline `24.04.5 LTS`; `WSL2` continua não sendo sandbox adversarial | `NOT_IMPLEMENTED` |
| `EDGE` | `Yocto/OpenEmbedded` (reservado; fora do formato `.deb` inicial) | Reservado (embarcado / alvos dedicados) | Imagens embarcadas imutáveis/minimais para dispositivos de borda com TCB reduzido | **Reservado para `Yocto/OpenEmbedded`**: proibido reutilizar pacotes `.deb` genéricos de `DESKTOP`/`SERVER` como imagem `EDGE` sem contrato específico de camada e assinatura | `RESERVED` |
| `ARKHE-RECOVERY` | Imagem/ambiente mínimo de recuperação e diagnóstico (TCB mínimo) | `x86_64` (`amd64`) | Recuperação de sistema, verificação offline de ledger/assinaturas, diagnóstico de integridade e rollback autenticado | **Estritamente sem pacotes `AGI.go`**: qualquer pacote, binário, biblioteca ou serviço `AGI.go` é proibido em modo *fail-closed* para preservar TCB mínimo e recuperação determinística | `NOT_IMPLEMENTED` |
<!-- END: VARIANTS-MATRIX -->

### 5.1 Regras Normativas de Fronteira Crítica

1. **Independência Estrita da Baseline WSL (`Ubuntu 24.04.5 LTS` / `NXocXGO8Ww4`):**
   - O contrato `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` (loop `NXocXGO8Ww4`) fixa a imagem guest `Ubuntu 24.04.5 LTS Noble Numbat` (`amd64`) para `ARKHE-WIN11-WSL2-E1-001`.
   - Este contrato de empacotamento Linux (`Ubuntu 26.04 LTS`) **não altera, não substitui e não invalida** a baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4`. Qualquer artefato, repositório ou política da variante `WSL` aqui definida deve permanecer estritamente independente da baseline `24.04.5 LTS`, sem acoplamento de pacotes ou migração silenciosa.
2. **Reserva de `Yocto/OpenEmbedded` para `EDGE`:**
   - A variante `EDGE` permanece reservada para construção via `Yocto/OpenEmbedded` com receitas auditáveis, SBOM `SPDX`/`CycloneDX` nativo de camada e atualização atômica, não sendo atendida pelo repositório `.deb` inicial de `Ubuntu 26.04 LTS`.
3. **Exclusão Absoluta de Pacotes `AGI.go` em `ARKHE-RECOVERY`:**
   - A variante `ARKHE-RECOVERY` existe para restaurar o sistema a um estado íntegro mesmo diante de falha ou comprometimento da camada cognitiva/aplicacional.
   - Portanto, é **estritamente proibido** incluir qualquer pacote `AGI.go` (ou dependência transitiva de runtime `AGI.go`) na composição de `ARKHE-RECOVERY`. O portão de composição deve falhar em modo *fail-closed* caso qualquer referência a `AGI.go` apareça na lista de pacotes de `ARKHE-RECOVERY`.

---

## 6. Critérios de Testes de Segurança/Recuperação, Homologação Independente e Bloqueios (`Bloqueios #5, #8, #9, #10`)

### 6.1 Matriz de Critérios de Testes de Segurança e Recuperação (`AL-T001` a `AL-T012`)

Todos os critérios abaixo permanecem obrigatoriamente em estado `NOT_RUN` até a autorização formal de implementação e execução auditável (`TESTS=NOT_RUN`).

<!-- BEGIN: VERIFICATION-CRITERIA -->
| ID | Categoria | Critério Normativo de Verificação (*Fail-Closed*) | Evidência Exigida | Status |
| --- | --- | --- | --- | --- |
| `AL-T001` | Repositório (`AL-I08`) | Rejeitar índice `InRelease` sem assinatura válida ou assinado por chave fora de `/usr/share/keyrings/arkhe-archive-keyring.gpg` | Log de falha `APT/DPKG` com código de saída não zero e ausência de instalação | `NOT_RUN` |
| `AL-T002` | Repositório (`AL-I08`) | Rejeitar pacote `.deb` cujo digest `SHA-256` divirja do índice `Packages` assinado | Log de rejeição por mismatch de hash antes de desempacotamento | `NOT_RUN` |
| `AL-T003` | Anti-Downgrade (`AL-I12`) | Rejeitar índice `InRelease` com `Valid-Until` expirado (teste negativo de *freeze/replay*) | Evidência de recusa determinística pelo cliente `APT` | `NOT_RUN` |
| `AL-T004` | Anti-Downgrade (`AL-I12`) | Bloquear tentativa de downgrade para versão `.deb` vulnerável anterior sem procedimento formal de rollback | Log de bloqueio *fail-closed* preservando versão íntegra instalada | `NOT_RUN` |
| `AL-T005` | SBOM (`AL-I09`) | Validar geração e conformidade de esquema de SBOM (`SPDX` ou `CycloneDX`) contendo 100% das dependências e digests da release | Relatório de validador de esquema `SPDX`/`CycloneDX` + conferência de digests | `NOT_RUN` |
| `AL-T006` | Proveniência (`AL-I09`) | Verificar assinatura offline da proveniência de release vinculando commit SHA, builder e digests `.deb`/SBOM | Saída de verificador criptográfico independente com retorno `VERIFIED` | `NOT_RUN` |
| `AL-T007` | Reprodutibilidade (`AL-I09`) | Executar dois builds independentes em ambientes distintos e confirmar igualdade bit-a-bit (`SHA-256` idêntico) | Par de manifests de build + digests idênticos e ausência de diff | `NOT_RUN` |
| `AL-T008` | Variante `DESKTOP`/`SERVER` | Confirmar separação de pacotes entre `DESKTOP` e `SERVER` (ausência de pilha gráfica em `SERVER`) | Lista fechada de pacotes instalados por imagem e validação negativa | `NOT_RUN` |
| `AL-T009` | Variante `WSL` | Confirmar independência estrita entre a variante `WSL` (`Ubuntu 26.04 LTS`) e a baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4` | Auditoria de dependências/manifestos sem acoplamento cruzado | `NOT_RUN` |
| `AL-T010` | Variante `EDGE` | Confirmar que a variante `EDGE` permanece reservada a `Yocto/OpenEmbedded` e bloqueia promoção de `.deb` genéricos | Verificação de matriz de build e regra de rejeição de alvo não suportado | `NOT_RUN` |
| `AL-T011` | Variante `ARKHE-RECOVERY` | Confirmar ausência absoluta de pacotes `AGI.go` (diretos ou transitivos) na composição de `ARKHE-RECOVERY` | Relatório de varredura de dependências e falha forçada ao injetar pacote `AGI.go` | `NOT_RUN` |
| `AL-T012` | Recuperação (`ARKHE-RECOVERY`) | Executar simulação de corrupção de pacote/estado em `DESKTOP`/`SERVER` e validar restauração íntegra via `ARKHE-RECOVERY` | Trilha auditável de recuperação offline, verificação de assinatura e retorno a estado consistente | `NOT_RUN` |
<!-- END: VERIFICATION-CRITERIA -->

### 6.2 Critérios de Homologação Independente de Segurança (`SECURITY_HOMOLOGATION=NOT_ESTABLISHED`)

A transição de `SECURITY_HOMOLOGATION=NOT_ESTABLISHED` para homologado exige revisão conduzida por avaliador independente do time de implementação, cobrindo:

1. **Reprodução Independente:** reconstrução independente de ao menos uma release candidata com verificação bit-a-bit bem-sucedida (`AL-T007`).
2. **Auditoria de Chaves e Repositório:** revisão de custódia de chaves de `packages.arkhe.computer`, rotação, revogação, expiração `Valid-Until` e bloqueio efetivo de downgrade (`AL-T001..AL-T004`).
3. **Auditoria de SBOM e Proveniência:** validação independente de completude de SBOM (`SPDX`/`CycloneDX`) e verificação criptográfica da proveniência assinada (`AL-T005..AL-T006`).
4. **Auditoria de Variantes e Recuperação:** verificação de fronteiras das 5 variantes, ausência estrita de `AGI.go` em `ARKHE-RECOVERY`, independência da baseline WSL `24.04.5 LTS` e execução bem-sucedida do cenário de recuperação (`AL-T008..AL-T012`).
5. **Ausência de Exceções Silenciosas:** todas as não conformidades críticas e altas devem estar encerradas; qualquer falha pendente mantém a homologação em `NOT_ESTABLISHED`.
6. **Vínculo *Read-Only* com `AOS-HOMOLOGATION-PACKAGE-v0.1` (`AL-B10`):** a evidência offline de homologação independente para fechamento de `AL-B10` (`Bloqueio #10`) e a vedação de auto-atestação (`verifier_identity != executor_identity`, Gate `G12`, disciplina epistêmica `AOS-I20` e envelope `HOMOLOGATION-REPORT`) vinculam-se em modo estritamente *read-only* ao pacote normativo `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md` e ao seu schema JSON Draft 2020-12 fechado `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`, preservando `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

### 6.3 Registro de Bloqueios para Promoção

<!-- BEGIN: BLOCKERS-TABLE -->
| ID Bloqueio | Escopo Normativo | Trava Vinculada | Condição Objetiva de Fechamento | Status |
| --- | --- | --- | --- | --- |
| `Bloqueio #5` | Empacotamento `.deb` (`APT/DPKG`) em `Ubuntu 26.04 LTS` (`x86_64`), repositório assinado `packages.arkhe.computer`, atualização autenticada e anti-downgrade (`AL-I08`, `AL-I12`) | `BUILD_PIPELINE=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` | Provisionar e assinar `packages.arkhe.computer`, substituir empacotamento monolítico legado e aprovar `AL-T001..AL-T004`. | `BLOCKED` |
| `Bloqueio #8` | SBOM obrigatório (`SPDX` ou `CycloneDX`), proveniência assinada e build reproduzível bit-a-bit (`AL-I09`, vínculo *read-only* com `KDOC-15`) | `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `SBOM=NOT_GENERATED` | Implementar pipeline hermético, gerar SBOM `SPDX`/`CycloneDX` + proveniência assinada e aprovar verificação bit-a-bit (`AL-T005..AL-T007`) em conformidade com `KDOC-15`. | `BLOCKED` |
| `Bloqueio #9` | Segregação das 5 variantes (`DESKTOP`, `SERVER`, `WSL` independente da baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4`, `EDGE` reservado a `Yocto/OpenEmbedded`, `ARKHE-RECOVERY` sem pacotes `AGI.go`) | `IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN` | Materializar manifestos por variante, aplicar portões de fronteira e aprovar `AL-T008..AL-T011`. | `BLOCKED` |
| `Bloqueio #10` | Testes de segurança/recuperação e homologação independente de segurança (`AL-B10`, vínculo *read-only* com `AOS-HOMOLOGATION-PACKAGE-v0.1`) | `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `TESTS=NOT_RUN`, `FREEZE=NOT_AUTHORIZED` | Concluir `AL-T001..AL-T012` com evidência reproduzível e obter relatório offline assinado conforme `AOS-HOMOLOGATION-PACKAGE-v0.1` (`AL-B10`). | `BLOCKED` |
<!-- END: BLOCKERS-TABLE -->

### 6.4 Referências Normativas *Read-Only*

Os contratos abaixo são referenciados em modo estritamente *read-only* (somente leitura) para alinhamento de determinismo de build e pacote offline de homologação, sem alterar suas travas próprias nem autorizar implementação, build ou congelamento:

| Identificador | Caminho Canônico (*Read-Only*) | Papel Normativo neste Contrato | Trava Preservada |
| --- | --- | --- | --- |
| `KDOC-15` | `docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md` | Determinismo de toolchain, ambiente hermético (`SOURCE_DATE_EPOCH`) e verificação bit-a-bit de build reproduzível (`AL-I09`, `Bloqueio #8`). | `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `AOS-HOMOLOGATION-PACKAGE-v0.1` | `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md` | Pacote offline normativo de homologação independente para fechamento de `AL-B10` (`Bloqueio #10`). | `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `AOS-HOMOLOGATION-PACKAGE-v0.1` (Schema) | `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` | Schema Draft 2020-12 fechado do envelope `HOMOLOGATION-REPORT` exigido para validação offline de `AL-B10` (`Bloqueio #10`). | `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `SBOM=NOT_GENERATED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
