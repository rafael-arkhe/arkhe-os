# Arkhe OS Formal Verification

## Canonical Source of Formal Verification

The legacy tautological Lean 4 stubs previously stored under `formal/Arkhe/` (`Exec.lean`, `Defense.lean`, `Invariants.lean`) have been removed to prevent false-positive audit coverage from trivial theorems.

All active, non-trivial formal proofs and runtime enforcement live in the canonical Arkhe verification stack:

1. **Lean 4 Computable Kernel (`AGIKernel`, Lean 4 `v4.32.0`, zero Mathlib, zero `sorry`)**:
   - Source: `rafael-arkhe/arkhe` → `lean-llm-agi/AGIKernel.lean` and `lean-llm-agi/AGIKernelParams.lean`
   - Reproducible build manifest: `rafael-arkhe/arkhe` → `lean-llm-agi/build-manifest.json`
   - Isolated FFI bridge (`#![deny(unsafe_code)]` outside `ffi.rs`, pre-`dlopen` SHA-256 verification): `rafael-arkhe/arkhe` → `safe-core-monorepo/crates/arkhe-agi-lean-bridge`

2. **Canonical Runtime Enforcement (`arkhe-chain`)**:
   - Containment kernel gate (`ContainmentGate::authorize_admitted`): `rafael-arkhe/arkhe-chain` → `kernel/arkhe-kernel/src/agi_gate.rs` and `kernel/arkhe-kernel/src/lib.rs`
   - Task admission (`POST /v1/tasks`) and capability executor enforcement: `rafael-arkhe/arkhe-chain` → `orchestration/arkhe-runtime/src/task_admission.rs`

3. **TLA+ State-Machine & Rust Trace Refinement (`arkhe-chain`)**:
   - Specifications: `rafael-arkhe/arkhe-chain` → `formal/spec/{admit,decide,resume}.tla`
   - Deterministic Rust trace conformance & mutation testing in CI: `rafael-arkhe/arkhe-chain` → `formal/arkhe-tla-trace` and `.github/workflows/formal.yml`

4. **Deterministic WASM/Rust Invariant Verifier (`arkhe-chain`)**:
   - Runtime AGI & kill-switch invariants: `rafael-arkhe/arkhe-chain` → `verification/crates/arkhe-verify-core` and `arkhe-verify-wasm`, validated by Kani, Z3, and Lean 4 (`rafael-arkhe/arkhe` → `lean-llm-agi/AGIKernel.lean`)

## Remaining Local Artifacts in `arkhe-os/formal/`

- `formal/tla/`: TLA+ models (`WormGraph.tla`, `Governance.tla`) checked by TLC in `.github/workflows/formal.yml`.
- `formal/smt/`: SMT-LIB proofs (`field_arith.smt2`) checked by `cvc5` in `.github/workflows/formal.yml`.
- `formal/saw/`: SAW verification scripts.
