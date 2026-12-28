//! Camada de segurança de rede HTTP/DNS fail-closed consumida por `crate::runtime`.
//!
//! Este módulo isola a política de validação de IPs resolvidos, política de
//! hostnames (bloqueio de metadados de nuvem), resolução DNS segura contra
//! DNS rebinding (`SafeDnsResolver`), validação fail-closed de endpoints
//! HTTP/HTTPS (`validate_http_endpoint`), construção de clientes HTTP
//! endurecidos (`build_http_client`) e leitura limitada de corpos de resposta
//! (`read_bounded_body`).

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

pub const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

const AWS_IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Valida se um endereço IP resolvido ou literal é permitido pela política de
/// saída HTTP (rejeita faixas link-local, metadados de nuvem, não-especificadas,
/// broadcast, multicast e equivalentes IPv4-mapeados em IPv6).
pub fn validate_resolved_ip(ip: IpAddr) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.octets()[0] == 0 {
                return Err(format!(
                    "endereço IPv4 não-especificado '{v4}' (0.0.0.0/8) não é permitido"
                ));
            }
            if v4.is_link_local() {
                return Err(format!(
                    "endereço IPv4 link-local/metadados '{v4}' (169.254.0.0/16) não é permitido"
                ));
            }
            if v4.is_broadcast() {
                return Err(format!("endereço IPv4 de broadcast '{v4}' não é permitido"));
            }
            if v4.is_multicast() {
                return Err(format!("endereço IPv4 multicast '{v4}' não é permitido"));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_resolved_ip(IpAddr::V4(mapped));
            }
            if v6.is_unspecified() {
                return Err(format!(
                    "endereço IPv6 não-especificado '{v6}' (::) não é permitido"
                ));
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return Err(format!(
                    "endereço IPv6 link-local '{v6}' (fe80::/10) não é permitido"
                ));
            }
            if v6 == AWS_IPV6_IMDS {
                return Err(format!(
                    "endereço IPv6 de metadados de nuvem '{v6}' não é permitido"
                ));
            }
            if v6.is_multicast() {
                return Err(format!("endereço IPv6 multicast '{v6}' não é permitido"));
            }
            Ok(())
        }
    }
}

/// Valida se um hostname é permitido pela política de saída HTTP (rejeita
/// hostnames reservados de metadados de nuvem).
pub fn validate_hostname_policy(host: &str) -> Result<(), String> {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("hostname vazio não é permitido".to_string());
    }
    let is_blocked_metadata = normalized == "metadata"
        || normalized == "metadata.google.internal"
        || normalized.ends_with(".metadata.google.internal")
        || normalized == "metadata.goog"
        || normalized.ends_with(".metadata.goog")
        || normalized == "metadata.azure.internal"
        || normalized.ends_with(".metadata.azure.internal")
        || normalized == "instance-data"
        || normalized == "instance-data.ec2.internal";
    if is_blocked_metadata {
        return Err(format!("hostname de metadados bloqueado: '{host}'"));
    }
    Ok(())
}

fn parse_url_host_ip(host: &str) -> Option<IpAddr> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse::<IpAddr>().ok()
}

struct SystemDnsResolver;

impl Resolve for SystemDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn is_ipv4_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 100 && (b & 0xc0) == 64
}

fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_explicit_loopback_host(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.');
    normalized.eq_ignore_ascii_case("localhost")
        || parse_url_host_ip(normalized).is_some_and(|ip| ip.is_loopback())
}

fn validate_resolved_ip_with_policy(
    ip: IpAddr,
    allow_private_network: bool,
    allow_loopback: bool,
) -> Result<(), String> {
    validate_resolved_ip(ip)?;
    if allow_private_network {
        return Ok(());
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private() {
                return Err(format!(
                    "endereço IPv4 privado RFC1918 '{v4}' não é permitido fora do modo explícito de rede privada"
                ));
            }
            if is_ipv4_cgnat(v4) {
                return Err(format!(
                    "endereço IPv4 CGNAT '{v4}' (100.64.0.0/10) não é permitido fora do modo explícito de rede privada"
                ));
            }
            if v4.is_loopback() && !allow_loopback {
                return Err(format!(
                    "endereço IPv4 loopback '{v4}' não é permitido para hostname não-loopback fora do modo explícito de rede privada/loopback"
                ));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_resolved_ip_with_policy(
                    IpAddr::V4(mapped),
                    allow_private_network,
                    allow_loopback,
                );
            }
            if is_ipv6_ula(v6) {
                return Err(format!(
                    "endereço IPv6 ULA '{v6}' (fc00::/7) não é permitido fora do modo explícito de rede privada"
                ));
            }
            if v6.is_loopback() && !allow_loopback {
                return Err(format!(
                    "endereço IPv6 loopback '{v6}' não é permitido para hostname não-loopback fora do modo explícito de rede privada/loopback"
                ));
            }
            Ok(())
        }
    }
}

/// Resolvedor DNS fail-closed para `reqwest::Client` que bloqueia hostnames de
/// metadados e qualquer IP resolvido em faixas proibidas (defesa contra DNS
/// rebinding).
///
/// Política padrão (fail-closed):
/// - Rejeita sempre link-local (`169.254.0.0/16`, `fe80::/10`), metadados AWS
///   IPv6 (`fd00:ec2::254`), não-especificados (`0.0.0.0/8`, `::`), broadcast,
///   multicast e equivalentes IPv4-mapeados em IPv6.
/// - Fora do modo explícito de rede privada/loopback, rejeita também faixas
///   RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT
///   (`100.64.0.0/10`), ULA (`fc00::/7`), equivalentes IPv4-mapeados e
///   rebinding de hostnames não-loopback para loopback (`127.0.0.0/8`, `::1`).
pub struct SafeDnsResolver {
    inner: Arc<dyn Resolve>,
    allow_private_network: bool,
}

impl SafeDnsResolver {
    /// Cria um resolvedor DNS seguro utilizando a resolução do sistema operacional
    /// com política fail-closed (rejeita faixas RFC1918/CGNAT/ULA por padrão).
    pub fn system() -> Self {
        Self {
            inner: Arc::new(SystemDnsResolver),
            allow_private_network: false,
        }
    }

    /// Cria um resolvedor DNS seguro envolvendo um resolvedor interno customizado
    /// com política fail-closed (rejeita faixas RFC1918/CGNAT/ULA por padrão).
    pub fn with_resolver(inner: Arc<dyn Resolve>) -> Self {
        Self {
            inner,
            allow_private_network: false,
        }
    }

    /// Habilita ou desabilita explicitamente o modo de rede privada/loopback
    /// (permite faixas RFC1918/CGNAT/ULA e loopback para hostnames privados,
    /// mantendo sempre bloqueados link-local, metadados de nuvem, multicast,
    /// broadcast e não-especificados).
    pub fn with_private_network(mut self, allow_private_network: bool) -> Self {
        self.allow_private_network = allow_private_network;
        self
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private_network = self.allow_private_network;
        let allow_loopback = allow_private_network || is_explicit_loopback_host(&host);
        if let Err(reason) = validate_hostname_policy(&host) {
            return Box::pin(async move {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("resolução DNS bloqueada: {reason}"),
                )
                .into())
            });
        }
        if let Some(ip) = parse_url_host_ip(&host) {
            if let Err(reason) =
                validate_resolved_ip_with_policy(ip, allow_private_network, allow_loopback)
            {
                return Box::pin(async move {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("resolução DNS bloqueada para '{host}': {reason}"),
                    )
                    .into())
                });
            }
        }
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = inner.resolve(name).await?.collect();
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("resolução DNS bloqueada: nenhum endereço retornado para '{host}'"),
                )
                .into());
            }
            for addr in &addrs {
                if let Err(reason) = validate_resolved_ip_with_policy(
                    addr.ip(),
                    allow_private_network,
                    allow_loopback,
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "resolução DNS bloqueada para '{host}' ({}): {reason}",
                            addr.ip()
                        ),
                    )
                    .into());
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Valida que um endpoint HTTP/HTTPS é bem-formado, sem credenciais embutidas,
/// query string ou fragmento, aplicando invariantes fail-closed de transporte e
/// proteção contra SSRF (reutilizada por `config.endpoint` e `config.runtime_url`):
///
/// 1. Exige `https://` para qualquer host fora de loopback (`127.0.0.0/8`,
///    `localhost`, `[::1]`) para evitar envio de `Authorization: Bearer` em texto plano.
/// 2. Rejeita fail-closed endereços IP link-local (`169.254.0.0/16`, `fe80::/10`,
///    incluindo IPv4-mapped IPv6), metadados de nuvem (`fd00:ec2::254`),
///    não-especificados (`0.0.0.0/8`, `::`), multicast, broadcast e hostnames de
///    metadados de nuvem (`metadata.google.internal`, `metadata.goog`,
///    `metadata.azure.internal`, `instance-data`), mesmo sob `https://`.
pub fn validate_http_endpoint(raw: &str) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL do endpoint está vazia".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| format!("URL do endpoint inválida '{trimmed}': {err}"))?;
    let require_loopback = match parsed.scheme() {
        "https" => false,
        "http" => true,
        other => {
            return Err(format!(
                "esquema de URL não permitido '{other}' (esperado https, ou http apenas para loopback)"
            ));
        }
    };
    let Some(host_str) = parsed.host_str() else {
        return Err(format!("URL do endpoint sem host: '{trimmed}'"));
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("credenciais embutidas na URL do endpoint não são permitidas".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(
            "query string e fragmento não são permitidos na URL base do endpoint".to_string(),
        );
    }

    let is_loopback = if let Some(ip) = parse_url_host_ip(host_str) {
        validate_resolved_ip(ip)?;
        ip.is_loopback()
    } else {
        validate_hostname_policy(host_str)?;
        host_str
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
    };

    if require_loopback && !is_loopback {
        return Err(format!(
            "esquema 'http' só é permitido para hosts loopback (127.0.0.0/8, ::1, localhost); use 'https://' para '{host_str}'"
        ));
    }

    Ok(parsed)
}

/// Constrói um `reqwest::Client` endurecido com timeouts explícitos,
/// `.no_proxy()` para impedir que variáveis de ambiente (`HTTP_PROXY`,
/// `HTTPS_PROXY`, `ALL_PROXY`) contornem `SafeDnsResolver::system()` ou
/// sequestrem `Authorization: Bearer` (`telemetry_token` /
/// `telemetry_token_file`), `reqwest::redirect::Policy::none()` para evitar
/// encaminhamento de credenciais e redirecionamentos SSRF, e `SafeDnsResolver`
/// para mitigar DNS rebinding (incluindo bloqueio fail-closed de faixas
/// RFC1918/CGNAT/ULA fora do modo explícito de rede privada/loopback).
pub fn build_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeDnsResolver::system()))
        .build()
}

/// Lê o corpo de uma resposta HTTP com teto estrito de `max_bytes`, falhando
/// fechado caso `Content-Length` ou o fluxo acumulado exceda o limite.
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "corpo da resposta excedeu o limite de {max_bytes} bytes (Content-Length: {len})"
            ));
        }
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| format!("falha ao ler corpo da resposta HTTP: {err}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "corpo da resposta excedeu o limite de {max_bytes} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}
