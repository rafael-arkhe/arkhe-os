//! Universal Systems Foundry (USF) — MVP (`F1–F5`).
//!
//! Este crate implementa os contratos fechados, a canonicalização determinística
//! (`UTF-8` + `NFC` + `RFC 8785 JCS`), o `Artifact Store`, o `Build Orchestrator`,
//! o `Policy Engine`, o `Execution Broker` e as 3 classes heterogêneas de laboratório
//! executáveis definidas em `UNIVERSAL-SYSTEMS-FOUNDRY-ARCHITECTURE-v0.1` e
//! `UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v0.1`.

pub mod canonical;
pub mod contracts;
pub mod governance;
pub mod labs;
pub mod orchestrator;
pub mod schemas;
pub mod store;
