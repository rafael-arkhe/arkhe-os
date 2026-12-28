# ADR-SYS-XXX — Título Conciso da Decisão Arquitetural

Status: Proposto
Data: AAAA-MM-DD
Escopo: ARKHE-OS
strategic_scope: institutional
Reversibilidade: 1-way | 2-way

> **Valores válidos de `Status:`:** `Proposto` | `Aceito` | `Depreciado` | `Substituído` (se substituído, indicar o ID sucessor, por exemplo `Substituído por ADR-SYS-008`).
>
> **Valores válidos de `Reversibilidade:`:**
> - `1-way` (*porta de mão única*): decisão irreversível ou com custo elevado de reversão (por exemplo, alterações de formato criptográfico, migrações destrutivas de schema, quebra de contrato/ABI ou protocolo público). Exige análise rigorosa antes da aprovação.
> - `2-way` (*porta de mão dupla*): decisão reversível com baixo custo operacional (por exemplo, ajuste de configuração, *feature flag*, refatoração interna sem quebra de contrato externo).
>
> **Escopo estratégico (`strategic_scope: institutional`):** obrigatório em novos ADRs institucionais que toquem **governança, criptografia, rede, regulação ou custódia**. O verificador `check_adr_epistemic.py` (executado em `.github/workflows/ci.yml`) falha fechado caso a seção `## Contexto Geopolítico, Histórico e de Sistemas de Poder` ou qualquer dos 4 eixos obrigatórios esteja ausente.
>
> **Numeração e registro:** novos ADRs do `arkhe-os` são criados em `architecture/adr/` usando o padrão `ADR-SYS-<NÚMERO>-<slug-em-kebab-case>.md`, mantendo paridade estrutural com o template canônico em `rafael-arkhe/arkhe-chain/docs/adr/0000-template.md`.

## Contexto

Descreva de forma objetiva o problema arquitetural, as restrições técnicas, os invariantes de segurança ou conformidade (por exemplo, `fail-closed`, `NFR-03`, `pt-BR`) e o estado atual que motivam esta decisão.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

> **Aplicabilidade e fronteira com `POL-G1..G3`:** obrigatória para `ADR-032+` e para ADRs marcados com `strategic_scope: institutional` (governança, criptografia, rede, regulação ou custódia). Esta seção audita o contexto estratégico da decisão arquitetural sem sobrepor os portões empíricos `POL-G1..G3` (economia política específica da AGI validada em bundles de evidência de release). Caso algum subitem não se aplique, justifique explicitamente — nunca omita o tópico.

1. **Exposição geopolítica e conflito de leis:** analise riscos de sanções econômicas, controles de exportação (criptografia, hardware TEE/TPM, pesos ou nuvem soberana) e conflitos normativos entre jurisdições (`BR`/`EU`/`US`), incluindo mitigação de dependência jurisdicional única.
2. **Filosofia política e sistemas de poder:** declare quem detém poder de veto, como opera a separação de poderes, quais são os mecanismos de reversibilidade institucional e quais controles impedem captura regulatória, estatal ou corporativa.
3. **Precedentes históricos:** registre lições aplicáveis da **história militar** (tecnologias de uso dual e degradação sob coerção) e da **história econômica e história mundial** de infraestruturas críticas (liquidação, custódia, estrangulamento de redes e padrões abertos).
4. **Dinâmica sociológica e antropológica:** avalie incentivos organizacionais, riscos de deriva principal-agente, práticas reais de operadores e mantenedores e mecanismos de preservação da confiança institucional sob estresse.

Avalie de forma objetiva e auditável a exposição desta decisão a riscos geopolíticos, restrições institucionais e assimetrias de poder (use `Não aplicável — <justificativa objetiva>` quando uma dimensão não incidir diretamente):

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Jurisdições, órgãos reguladores e normas potencialmente conflitantes (ex.: LGPD, GDPR, regimes financeiros/PKI). | Ordens judiciais extraterritoriais, revogação unilateral ou exigência legal incompatível com invariantes técnicos. | Segregação de domínio, *fail-closed*, portabilidade de provas ou limite explicitamente documentado. |
| **Adversários Estatais e Captura Institucional** | Atores estatais, operadores dominantes, validadores ou consórcios capazes de coerção ou captura de governança. | Coerção de mantenedores/relayers, captura de quórum, censura de transações ou comprometimento de raízes de confiança. | Descentralização de verificação, ausência de autoridade unilateral, rotação/revogação auditável. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Regimes de sanções, controles criptográficos/hardware (ex.: TEE/HSM, npm/crates) e pontos de estrangulamento de fornecedores. | Bloqueio de acesso a hardware/SDK proprietário, embargo de criptografia ou comprometimento upstream. | Padrões abertos (ex.: FIPS 204), fixação por digest/lockfile, independência de fabricante (*vendor-neutral*). |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Dependência de trajetória (*path dependence*), assimetrias centro-periferia e distribuição de poder econômico/institucional. | Aprisionamento (*lock-in*) em infraestruturas hegemônicas, exclusão de participantes periféricos ou erosão de legitimidade. | Interoperabilidade verificável, baixo custo de verificação independente e separação clara de poderes. |

## Decisão

Declare de forma clara, normativa e verificável a decisão adotada, especificando limites de autoridade, contratos de interface, componentes envolvidos e o que permanece explicitamente fora de escopo.

## Alternativas Rejeitadas

- **Alternativa A:** motivo técnico, operacional ou de segurança pelo qual foi descartada.
- **Alternativa B:** motivo pelo qual não atende aos invariantes do sistema.

## Premissas & Incertezas

- **Premissas verificadas:** fatos comprovados por evidência, medição ou prova formal que sustentam esta decisão.
- **Hipóteses não validadas e lacunas epistêmicas:** suposições ainda abertas, dependências externas incertas e limites de observabilidade conhecidos.

## Tensões / Paradoxos Aceitos

- **Trade-off estrutural:** registre tensões irreconciliáveis conscientemente aceitas (por exemplo, latência versus verificabilidade, isolamento fail-closed versus conveniência operacional) e explique por que o equilíbrio escolhido é preferível neste estágio.

## Critério de Falsificação / Gatilho de Revisão

- **Evidência falsificadora:** condição empírica, resultado de benchmark, violação de invariante ou incidente que refuta as premissas desta decisão.
- **Gatilho objetivo de revisão:** métrica mensurável, limite de SLO, evento de segurança ou marco temporal que obriga a reavaliar ou substituir este ADR.

## Responsável pela Revisão

- **Papel / Equipe responsável:** indique o papel ou grupo responsável pela reavaliação periódica (por exemplo, `Arquitetura Core do arkhe-os`) e a cadência mínima de revisão (por exemplo, `anual` ou `por marco de release`).

## Consequências

- **Positivas:** ganhos concretos em segurança, manutenibilidade, desempenho ou auditabilidade.
- **Negativas / Riscos:** custos assumidos, dívida técnica controlada ou restrições futuras.
- **Impacto cross-repo:** indicar se exige sincronização com `rafael-arkhe/arkhe-chain` ou outros repositórios da federação.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** liste as restrições fundamentais (físicas, criptográficas, de consenso, latência ou conformidade) sobre as quais esta decisão se apoia, separando fatos verificados de hipóteses.
- **Steelman da melhor alternativa rejeitada (anti-viés de confirmação):** apresente o argumento mais forte possível a favor da principal alternativa descartada e explique em qual cenário ela venceria a opção escolhida.
- **Pre-mortem (inversão — assuma que esta decisão falhou em 12 meses):**
  1. **Causa provável 1** (probabilidade estimada: `XX%`): mecanismo de falha e mitigação preventiva.
  2. **Causa provável 2** (probabilidade estimada: `XX%`): mecanismo de falha e mitigação preventiva.
  3. **Causa provável 3** (probabilidade estimada: `XX%`): mecanismo de falha e mitigação preventiva.
- **Efeitos de segunda ordem e incentivos (teoria dos jogos):** descreva como operadores, agentes, desenvolvedores ou adversários podem adaptar seu comportamento em resposta a esta decisão (efeitos colaterais não intencionais ou vetores de exploração de incentivos).
- **Gatilho objetivo de revisão:** métrica mensurável, limite de SLO, evento de segurança ou marco temporal que obriga a reavaliar ou substituir este ADR.

## Validação e Testes Consumidores

Liste os testes automatizados, guardrails de CI ou comandos determinísticos que falham caso esta decisão seja violada (por exemplo, `bash architecture/test.sh` ou testes unitários específicos).
