# Verificação Formal do Arkhe OS

## Fonte Canônica de Verificação Formal

Os stubs tautológicos legados em Lean 4 anteriormente armazenados em `formal/Arkhe/` (`Exec.lean`, `Defense.lean`, `Invariants.lean`) foram removidos para evitar cobertura de auditoria falso-positiva decorrente de teoremas triviais.

Todas as provas formais ativas e não triviais e a imposição em tempo de execução residem na pilha canônica de verificação da Arkhe:

1. **Kernel Computável em Lean 4 (`AGIKernel`, Lean 4 `v4.32.0`, zero Mathlib, zero `sorry`)**:
   - Código-fonte: `rafael-arkhe/arkhe` → `lean-llm-agi/AGIKernel.lean` e `lean-llm-agi/AGIKernelParams.lean`
   - Manifesto de build reproduzível: `rafael-arkhe/arkhe` → `lean-llm-agi/build-manifest.json`
   - Ponte FFI isolada (`#![deny(unsafe_code)]` fora de `ffi.rs`, verificação SHA-256 pré-`dlopen`): `rafael-arkhe/arkhe` → `safe-core-monorepo/crates/arkhe-agi-lean-bridge`

2. **Imposição Canônica em Tempo de Execução (`arkhe-chain`)**:
   - Portão do kernel de contenção (`ContainmentGate::authorize_admitted`): `rafael-arkhe/arkhe-chain` → `kernel/arkhe-kernel/src/agi_gate.rs` e `kernel/arkhe-kernel/src/lib.rs`
   - Admissão de tarefas (`POST /v1/tasks`) e imposição no executor de capacidades: `rafael-arkhe/arkhe-chain` → `orchestration/arkhe-runtime/src/task_admission.rs`

3. **Máquina de Estados TLA+ e Refinamento de Traços Rust (`arkhe-chain`)**:
   - Especificações: `rafael-arkhe/arkhe-chain` → `formal/spec/{admit,decide,resume}.tla`
   - Conformidade determinística de traços Rust e testes de mutação no CI: `rafael-arkhe/arkhe-chain` → `formal/arkhe-tla-trace` e `.github/workflows/formal.yml`

4. **Verificador Determinístico de Invariantes WASM/Rust (`arkhe-chain`)**:
   - Invariantes de runtime AGI e kill-switch: `rafael-arkhe/arkhe-chain` → `verification/crates/arkhe-verify-core` e `arkhe-verify-wasm`, validados por Kani, Z3 e Lean 4 (`rafael-arkhe/arkhe` → `lean-llm-agi/AGIKernel.lean`)

## Artefatos Locais Remanescentes em `arkhe-os/formal/`

- `formal/tla/`: Modelos TLA+ (`WormGraph.tla`, `Governance.tla`) verificados pelo TLC em `.github/workflows/formal.yml`.
- `formal/smt/`: Provas SMT-LIB (`field_arith.smt2`) verificadas pelo `cvc5` em `.github/workflows/formal.yml`.
- `formal/saw/`: Scripts de verificação SAW.
