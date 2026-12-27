//! Camada de segurança de rede HTTP/DNS fail-closed consumida por `crate::runtime`.
//!
//! Este módulo isola a política de validação de IPs resolvidos, política de
//! hostnames (bloqueio de metadados de nuvem), resolução DNS segura contra
//! DNS rebinding (`SafeDnsResolver`), validação fail-closed de endpoints
//! HTTP/HTTPS (`validate_http_endpoint`), construção de clientes HTTP
//! endurecidos (`build_http_client`) e leitura limitada de corpos de resposta
//! (`read_bounded_body`).

#[allow(unused_imports)]
pub use crate::runtime::{
    build_http_client, read_bounded_body, validate_hostname_policy, validate_http_endpoint,
    validate_resolved_ip, SafeDnsResolver, MAX_HTTP_RESPONSE_BYTES,
};
