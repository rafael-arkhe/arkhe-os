# Disciplina de Falsificadores (Falsifier Discipline)

A disciplina de falsificadores estabelece que toda reivindicação técnica atribuível no pacote Arkhe T0 deve declarar de antemão a condição objetiva capaz de refutá-la. Uma afirmação sem critério de refutação verificável não pode ser promovida a `LEMMA`.

## 1. Requisitos de um Falsificador Válido

Cada entrada em `claims` no manifesto `T0.json` deve especificar um campo `falsifier` que atenda a três critérios:

1. **Especificidade operacional:** descreve uma perturbação concreta de entrada, estado, assinatura ou invariante (por exemplo, alterar `amount_cents` e recalcular o digest em `IntentBinding`, ou submeter ponto de ordem pequena `A` / componente de torção `R` na verificação Ed25519).
2. **Oráculo binário fail-closed:** define o comportamento obrigatório do portão ou verificador diante da perturbação (rejeição explícita com código de saída diferente de zero ou recusa criptográfica).
3. **Reprodutibilidade independente:** qualquer auditor externo deve conseguir construir o caso negativo sem depender de estado privado ou confirmação informal do autor.

## 2. Separação entre Declaração (T0) e Execução

O pacote T0 congela **especificações, critérios e metodologia**, não implementações nem relatórios de execução (`scope.excluded`: `implementations/`, `executions/`):

- **No escopo T0:** declarar o falsificador e vincular o `claim` à seção normativa correspondente.
- **Fora do escopo T0:** executar o falsificador contra uma implementação concreta e registrar evidências de execução. Até que a especificação citada e a execução existam, o estado epistêmico deve refletir essa lacuna (`CONJECTURE` ou `PENDING`).

## 3. Tratamento de Refutações

Quando um falsificador invalida uma formulação anterior:

1. A formulação anterior é classificada como `REFUTED` e registrada em `CHANGELOG.md` junto com a descrição exata da falha descoberta.
2. A correção normativa recebe nova versão explícita (por exemplo, `v0.1 -> v0.2`) e novos falsificadores que cobrem a classe de falha recém-descoberta.
3. Os artefatos e hashes do pacote são resselados de acordo com `method/t0-discipline.md`, preservando a rastreabilidade histórica completa.

