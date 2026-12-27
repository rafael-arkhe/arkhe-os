//! Universal Systems Foundry (USF) — `F1–F7`.
//!
//! Este crate implementa os contratos fechados, a canonicalização determinística
//! (`UTF-8` + `NFC` + `RFC 8785 JCS`), o `Artifact Store`, o `Build Orchestrator`,
//! o `Policy Engine`, o `Execution Broker`, os laboratórios de sistema (`F4–F5`),
//! o bloco `P3` (Language & Developer Toolchain — `F6`) e o bloco `F7`
//! (`LAB-02`, `LAB-04`, `LAB-05` e `LAB-24`) definidos em
//! `UNIVERSAL-SYSTEMS-FOUNDRY-ARCHITECTURE-v0.1` e
//! `UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v0.1`.

pub mod canonical;
pub mod contracts;
pub mod fs_hierarchy;
pub mod governance;
pub mod labs;
pub mod labs_f7;
pub mod labs_p3;
pub mod orchestrator;
pub mod schemas;
pub mod store;
