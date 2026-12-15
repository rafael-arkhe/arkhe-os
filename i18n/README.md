# Pipeline de Templates Compartilhados e Dicionário `pt-BR`

Este diretório contém os catálogos, templates e manifesto de localização em **português do Brasil (`pt-BR`)** do repositório `arkhe-os`, processados pelo pacote compartilhado `@arkhe/i18n-kit` v2.0.0 (mantido em `rafael-arkhe/arkhe-chain/packages/i18n-kit`).

## Estrutura

```text
i18n/
├── catalogs/
│   ├── common.pt-BR.json         # Termos canônicos compartilhados (Schema v2.0.0)
│   └── arkhe-os-mocks.pt-BR.json # Catálogo de protótipos Stitch do arkhe-os
├── templates/
│   ├── base/stitch-shell.html    # Cabeçalho HTML + Tailwind compartilhado
│   ├── themes/*.json             # Presets canônicos de configuração Tailwind
│   └── arkhe-os-mocks/*.tpl.html # Templates parametrizados com marcadores {{t "chave"}}
├── manifest.json                 # Mapa de templates, catálogos, saídas HTML e diretórios de descoberta Stitch
└── package.json                  # Referência versionada a @arkhe/i18n-kit ^2.0.0
```

## Comandos

Com um clone local de `rafael-arkhe/arkhe-chain` ao lado deste repositório (ou via `@arkhe/i18n-kit` instalado):

### 1. Gerar artefatos HTML (build determinístico)

```bash
node ../arkhe-chain/packages/i18n-kit/bin/arkhe-i18n.mjs build --repo-root .
```

### 2. Verificar integridade, glossário, descoberta Stitch e drift (usado em CI)

```bash
node ../arkhe-chain/packages/i18n-kit/bin/arkhe-i18n.mjs --check --repo-root .
```

### 3. Ingestão de nova exportação do Stitch

```bash
node ../arkhe-chain/packages/i18n-kit/bin/arkhe-i18n.mjs --ingest caminho/para/code.html \
  --repo-root . \
  --domain arkhe-os-mocks \
  --screen <identificador_da_tela> \
  --output caminho/relativo/final/code.html
```
