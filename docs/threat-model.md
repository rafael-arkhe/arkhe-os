# Arkhe OS — Modelo de Ameaça

## 1. Âmbito e propósito

Este documento formaliza o modelo de ameaça do Arkhe OS. O Arkhe OS não é um
sistema operacional de contenção — é um sistema operacional de **verificação
fail-closed** para artefatos de IA. O adversário não é um usuário humano
que abre anexos maliciosos; é um **agente de IA potencialmente comprometido**
que tenta executar um artefato não verificado.

O modelo de ameaça responde a três perguntas:

1. **O que o adversário controla?** O agente, a rede entre o agente e o
   verificador, e possivelmente o storage onde os artefatos residem.
2. **O que o adversário quer?** Executar um artefato não verificado (modelo,
   dados, código) sem que o sistema detete a violação.
3. **O que o sistema garante?** Se um artefato não tem cadeia de proveniência
   verificável, não é executado. Se um gate não corre, o resultado é
   `Nonexistent`, nunca `Verified`.

## 2. Fronteira de confiança

```
┌─────────────────────────────────────────────────────────────────────┐
│  TCB do Arkhe OS (Trusted Computing Base)                           │
│                                                                     │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │
│  │ arkhe-      │  │ arkhe-      │  │ arkhe-      │                │
│  │ verify      │  │ wormgraph   │  │ governance  │                │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘                │
│         │                │                │                        │
│         └────────────────┼────────────────┘                        │
│                          ▼                                          │
│              ┌─────────────────────────┐                            │
│              │  Hardware Root of Trust  │                            │
│              │  TPM 2.0 / TEE / TrustZone│                            │
│              └─────────────────────────┘                            │
└─────────────────────────────────────────────────────────────────────┘
                              │
                    fronteira de confiança
                              │
┌─────────────────────────────▼───────────────────────────────────────┐
│  Fora da TCB (adversário potencial)                                 │
│                                                                     │
│  · Agente de IA (comprometido ou malicioso)                         │
│  · Rede entre agente e verificador                                  │
│  · Storage de artefatos (pode ser adulterado)                       │
│  · Modelos e dados não verificados                                  │
└─────────────────────────────────────────────────────────────────────┘
```

## 3. Adversário

### 3.1 Adversário Técnico (`T-TECH` — Agente, Rede e Storage)

**Capacidades:**
- Controla o agente de IA que solicita a execução de um artefato.
- Pode interceptar, modificar ou reordenar mensagens na rede.
- Pode adulterar artefatos no storage (hash mismatch, offsets inconsistentes).
- Pode tentar forjar assinaturas ou provas de inclusão.

**Limitações:**
- Não consegue quebrar primitivas criptográficas (SHA-256, Ed25519, BLAKE3).
- Não consegue comprometer o TPM/TEE/TrustZone (assumido honesto).
- Não consegue alterar o WormGraph sem quebrar a cadeia MMR.

### 3.2 Adversário Institucional e Geopolítico (`T-INST`)

Além do adversário técnico local (`T-TECH`), o modelo de ameaça considera a classe **`T-INST`** (adversário estatal, institucional ou organizacional), cuja atuação ocorre sobre a camada jurídica, regulatória, econômica e de governança que sustenta a TCB e a operação do Arkhe OS:

**Capacidades do adversário `T-INST`:**
- **Coerção jurisdicional e conflito de leis:** emissão de ordens judiciais ou administrativas extraterritoriais conflitantes entre jurisdições (`BR`/`EU`/`US`), exigindo acesso a chaves, alteração silenciosa de trust anchors ou suspensão seletiva de verificação.
- **Sanções e controles de exportação:** restrição súbita ao acesso a primitivas criptográficas, hardware com raiz de confiança (`TPM`/`TEE`), pesos de modelos, registros de contêineres ou provedores de nuvem soberana.
- **Captura regulatória ou organizacional:** cooptação de mantenedores, autoridades certificadoras ou comitês de governança, bem como deriva principal-agente entre operadores, auditores e titulares de direitos.
- **Interrupção de infraestrutura crítica (uso dual):** revogação unilateral de conectividade, DNS, serviços de carimbo de tempo ou canais de distribuição de artefatos sob cenários de crise geopolítica ou restrição de tecnologia de uso dual.

**Controles verificáveis contra `T-INST`:**

| Subvetor `T-INST` | Ameaça concreta | Controle verificável |
|:---|:---|:---|
| Coerção jurisdicional e conflito de leis | Ordem para enfraquecer ou burlar a verificação de um artefato sem trilha de auditoria | Verificação local e offline `fail-closed` (`INV-OS-01`, `INV-OS-02`); qualquer omissão de gate produz `Nonexistent`, nunca `Verified`, e decisões arquiteturais de governança/custódia exigem revisão explícita em ADRs (`ADR-032+` ou `strategic_scope: institutional`) auditada por `arkhe-chain/scripts/check_architecture.py`. |
| Sanções e controles de exportação | Indisponibilidade de nuvem, registro ou serviço externo de atestação sob regime de sanções | Portabilidade da TCB para execução local/soberana sem dependência obrigatória de autoridade online única; vetores dourados e provas verificáveis offline (`golden/**`, `INV-OS-04`). |
| Captura regulatória / organizacional e deriva principal-agente | Substituição unilateral de trust anchor ou alteração retroativa de histórico de auditoria | Separação de poderes na gestão de trust anchors com rotação/revogação auditável e registro imutável append-only em WormGraph/MMR (`INV-OS-03`, `cargo test -p arkhe-os-wormgraph --test wal_recovery`). |
| Uso dual e interrupção de infraestrutura crítica | Bloqueio de infraestrutura externa de rede ou distribuição durante operação | Degradação honesta `fail-closed` sem fallback permissivo (`INV-OS-02`) e verificação contínua de invariantes locais (`bash scripts/verify-meta-invariants.sh`, `bash scripts/verify-threat-model-coverage.sh`). |

**Fronteira limpa com `POL-G1..G3`:** a classe `T-INST` modela vetores de ameaça institucionais, geopolíticos e de sistemas de poder sobre a TCB, governança e continuidade operacional do Arkhe OS. Ela **não** substitui nem duplica os portões `POL-G1..G3` (definidos em `rafael-arkhe/arkhe-chain`), que medem empiricamente indicadores de economia política específica da AGI em bundles de evidência de release.

## 4. Invariantes de segurança

### INV-OS-01: Assinatura inválida bloqueia antes da execução

**Enunciado:** Um artefato com assinatura inválida (ou ausente quando
exigida) é bloqueado antes que qualquer backend de inferência seja
chamado.

**Falsificador:** Backend de inferência é chamado com um artefato cuja
assinatura falhou na verificação.

**Verificação:** `cargo test -p arkhe-ai-verify --test inv_os_01`

### INV-OS-02: Gate não executado produz `Nonexistent`

**Enunciado:** Um gate que não corre (por ausência de bundle, input
inválido, ou falha de infraestrutura) produz `ArkheStatus::Nonexistent`,
nunca `Verified`.

**Falsificador:** Gate stub reporta `Verified` sem ter executado a
verificação.

**Verificação:** `cargo test -p arkhe-ai-verify --test inv_os_02`

### INV-OS-03: WormGraph é append-only

**Enunciado:** Nenhum evento inscrito no WormGraph pode ser removido ou
alterado. A recuperação de um WAL truncado produz um prefixo contíguo
dos eventos confirmados.

**Falsificador:** Evento N é removido sem quebra da cadeia MMR; ou a
recuperação produz um evento N sem os eventos 0..N.

**Verificação:** `cargo test -p arkhe-os-wormgraph --test wal_recovery`

### INV-OS-04: Trust anchor obrigatória

**Enunciado:** Nenhuma inferência é executada sem uma trust anchor
configurada e verificada.

**Falsificador:** Backend de inferência é chamado com `trust_anchor: None`.

**Verificação:** Substituído por `arkhe-chain/orchestration/arkhe-runtime`.

### INV-OS-05: Custo excedendo orçamento bloqueia antes da execução

**Enunciado:** Se o custo estimado da inferência excede o orçamento
disponível, o backend não é chamado.

**Falsificador:** Backend é chamado com custo > budget.

**Verificação:** Substituído por `arkhe-chain/orchestration/arkhe-runtime`.

## 5. O que o modelo de ameaça NÃO cobre

| Fora de âmbito | Razão |
|:---|:---|
| Ataques de canal lateral no TPM | Assumido honesto |
| Compromisso do hardware (evil maid) | Requer atestação remota contínua |
| Ataques de negação de serviço | Fora do escopo de verificação |
| Compromisso do próprio agente antes da verificação | O agente é não-confiável por definição |

## 6. Relação com Qubes OS

Qubes OS e Arkhe OS têm modelos de ameaça complementares:

| Dimensão | Qubes OS | Arkhe OS |
|:---|:---|:---|
| Modelo | Contenção | Verificação |
| Adversário | Usuário humano | Agente de IA |
| Garantia | "Um qube comprometido não afeta o domínio" | "Um artefato não verificado não é executado" |
| Falha | Contida no qube | Bloqueia a execução |

Um sistema que combine ambos — compartimentação Xen com gates
fail-closed e auditoria MMR — seria o próximo passo arquitectural.

## 7. Fontes

- RFC 9334 (RATS Architecture)
- RFC-EG-0220 (Device Attestation Chain, Maio 2026)
- draft-mih-scitt-checkpointed-local-log-00 (IETF, Agosto 2026)
- Keylime v3.0 (push model, PoP)
- Athene Center (modular attestation)

## 8. Fronteira com o Modelo de Ameaças do Kernel (`ARKHE-OS-KERNEL-THREAT-MODEL-v0.1`)

Este documento (`docs/threat-model.md`) permanece a fonte canônica para o modelo de ameaças de **verificação *fail-closed* de artefatos de IA** (`T-TECH`, `T-INST` e seus 4 subvetores, e invariantes `INV-OS-01..INV-OS-05`).

O modelo de ameaças da camada de substrato operacional (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`), seus 10 planos (`P1–P10`), 12 invariantes de kernel (`K-I01..K-I12`), 40 ameaças (`K-T01..K-T40`), 3 bloqueios arquiteturais e reconciliação com os contratos `AOS-HW-001..AOS-EVIDENCE-001` (`AOS-T01..T24`) é mantido de forma complementar em [`docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md`](ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md), sem duplicação nem contradição entre os dois escopos.

