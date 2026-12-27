# Disciplina T0 (Selagem e Verificação)

A disciplina **T0** define o protocolo determinístico de empacotamento, selagem criptográfica, verificação fail-closed e evolução por emenda do conjunto `arkhe-t0/`.

## 1. Fronteiras de Escopo

O manifesto `T0.json` particiona explicitamente os diretórios e arquivos do pacote:

- **`normative` (`specs/`, `criteria/`, `method/`):** especificações normativas, critérios estruturais e documentos metodológicos sujeitos à disciplina τ.
- **`descriptive` (`CHANGELOG.md`, `golden_vectors/`):** histórico auditável de transições (incluindo versões refutadas) e vetores de referência.
- **`excluded` (`implementations/`, `executions/`):** implementações de runtime e logs de execução, mantidos fora do congelamento T0.

## 2. Contrato de Integridade Determinística (`verify_t0.sh`)

A integridade do pacote é verificada por `bash arkhe-t0/verify_t0.sh` em modo fail-closed (`EXIT=0` somente quando todas as verificações passam):

1. **Cobertura completa de SHA-256:** todo arquivo presente em `arkhe-t0/` (exceto `T0.json`, `T0.json.bundle`, `verify_t0.sh` e `.git/`) deve constar em `T0.json.artifacts` com digest `sha256-hex-lowercase` idêntico ao calculado por `sha256sum`, e todo caminho listado em `T0.json.artifacts` deve existir em disco.
2. **Guarda anti-stub para `LEMMA` normativo:** qualquer artefato com `normative: true` e `tau: "LEMMA"` é rejeitado se tiver `<= 30 bytes`, for JSON vazio (`{}` ou `[]`) ou for Markdown com apenas uma linha não vazia.
3. **Ancoragem de commit válida:** `signatures.git_commit` não pode ser vazio nem placeholder (`"<hash>"` ou `<...>`); deve conter um SHA hexadecimal válido de commit Git (`^[0-9a-f]{7,40}$`). Como um commit Git não pode conter o próprio hash sem violar resistência à pré-imagem, `signatures.git_commit` ancora o commit pai/contrato imediatamente anterior à selagem de `T0.json`.

## 3. Assinatura Externa e Política de Emenda

- **Sigstore/Cosign (`T0.json.bundle`):** a assinatura de blob via `cosign verify-blob` é produzida no momento da publicação/tag assinada; enquanto não houver bundle publicado, a verificação de assinatura Sigstore permanece pendente de release.
- **Imutabilidade e emenda (`amendment_policy`):** uma vez publicado e assinado externamente, um marco T0 permanece público e imutável. Revisões posteriores que alteram escopo ou conteúdo normativo exigem registro explícito em `CHANGELOG.md`, recálculo integral dos digests SHA-256 e, após congelamento oficial, emissão de um novo marco (`T1`) preservando o T0 anterior.

