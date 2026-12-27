# Disciplina Epistêmica τ (Tau)

A disciplina **τ (tau)** define a classificação epistêmica obrigatória de cada artefato e reivindicação (`claim`) incluído no pacote Arkhe T0. Seu objetivo é impedir que rascunhos, stubs vazios ou hipóteses não executadas sejam apresentados como fatos verificados.

## 1. Estados Epistêmicos Canônicos

Cada artefato listado em `T0.json` e cada item em `claims` deve declarar exatamente um dos seguintes estados em `tau`:

| Estado `tau` | Significado normativo | Condição mínima de admissibilidade |
| --- | --- | --- |
| `LEMMA` | Propriedade estrutural, especificação redigida ou referência ancorada em fonte primária verificável. | Conteúdo normativo substantivo presente no repositório (nunca stub vazio, arquivo `<= 30 bytes`, JSON `{}`/`[]` vazio ou título isolado de 1 linha) e evidência rastreável. |
| `CONJECTURE` | Afirmação articulada com falsificador declarado, porém dependente de seções ainda pendentes ou de execução ainda não realizada. | Declaração explícita do texto da hipótese e de pelo menos um falsificador objetivo. |
| `PENDING` | Artefato reservado no escopo T0 cuja redação normativa, vetor canônico ou execução ainda não foi concluída. | Presença rastreada no manifesto `T0.json` sem atribuição de status `LEMMA`. |
| `REFUTED` | Afirmação ou versão anterior invalidada por contraexemplo, falha estrutural ou teste falsificador. | Registro permanente em `CHANGELOG.md` com causa da refutação e revisão corretiva. |

## 2. Regras Fail-Closed de Promoção e Rebaixamento

1. **Proibição de stub como `LEMMA`:** Nenhum artefato com `normative: true` pode receber `tau: "LEMMA"` se o arquivo correspondente for um stub (`<= 30 bytes`), um objeto/array JSON vazio (`{}` ou `[]`) ou um documento Markdown contendo apenas uma linha de título. O verificador `verify_t0.sh` rejeita esse estado em modo fail-closed (`EXIT != 0`).
2. **Não colapso de incerteza:** É proibido promover `PENDING` ou `CONJECTURE` para `LEMMA` por conveniência de selagem. Quando uma seção citada em `claims[].evidence` ainda é um stub `PENDING`, o respectivo `claim` deve permanecer em `CONJECTURE` ou `PENDING`.
3. **Preservação de refutações:** Versões refutadas nunca são apagadas silenciosamente; permanecem documentadas em `CHANGELOG.md` conforme `provenance.refuted_versions_included: true`.
4. **Equivalência pública com `non-claims.md`:** A lista `non-claims.md` é a face pública da disciplina τ, declarando explicitamente o que o pacote T0 não afirma ter implementado ou executado.

