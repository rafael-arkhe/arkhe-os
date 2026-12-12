# Arkhe OS Formal Verification

This directory contains formal specifications and proofs for Arkhe OS invariants using Lean 4.

## Prerequisites

- Lean 4 toolchain (`elan`)
- Lake build system

## Running Proof Verification

```bash
cd formal
lake build
```

## Formal Verification Scope

- **TLA+ models (`formal/tla/`)**: `WormGraph.tla` and `Governance.tla`, verified by TLC in CI.
- **SMT-LIB (`formal/smt/`)**: `field_arith.smt2`, verified by `cvc5` in CI.
- **Runtime AGI & Kill-Switch Invariants**: Consolidated in the deterministic WASM/Rust verifier (`arkhe-chain/verification/crates/arkhe-verify-core` and `arkhe-verify-wasm`), validated by Kani, Z3, and Lean 4 (`arkhe/lean-llm-agi/AGIKernel.lean`).

> Note: Tautological Lean stub files (`formal/Arkhe/Exec.lean`, `formal/Arkhe/Defense.lean`, and `formal/Arkhe/Invariants.lean`) were removed to eliminate non-runtime-connected placeholder proofs.
