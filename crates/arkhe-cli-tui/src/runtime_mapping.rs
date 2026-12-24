//! Contratos de mapeamento de fio, DTOs de telemetria, mappers puros de estado,
//! eventos WormGraph, invariantes e envelopes ACAL consumidos por `crate::runtime`.
//!
//! Este módulo isola a transformação pura de payloads externos em tipos canônicos
//! de domínio (`ArkheStatus`, `GlobalState`, `Gate`, `WormEvent`, `Invariant`) sem
//! fabricar `ArkheStatus::Verified` a partir de sinais sem prova criptográfica.
