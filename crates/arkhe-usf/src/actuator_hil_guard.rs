//! Contrato normativo *fail-closed* do receptor HIL/IPC do atuador físico (`MT50apLf6HA`).
//!
//! Remediação `P4-R1` (`ADV-SA-01` — Onda 2 do plano P4):
//! - Todo comando de atuação física destinado ao loop de hardware `MT50apLf6HA` deve portar
//!   explicitamente um `check_address` autorizado e um `call_token` criptográfico (Ed25519)
//!   de uso único vinculado ao endereço e ao digest canônico do comando.
//! - Qualquer tentativa de bypass direto (ausência de `call_token` ou `check_address`) é
//!   rejeitada em modo *fail-closed* com [`BYPASS_ATTEMPT_DENIED`].
//! - Qualquer falha de autenticação, assinatura, vínculo de endereço, expiração, payload
//!   adulterado ou replay de `call_token` é rejeitada em modo *fail-closed* com
//!   [`TARGET_AUTH_REJECTED`].
//! - Em qualquer rejeição, o barramento físico [`PhysicalActuatorBus`] nunca pode ser acionado.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::canonical::{canonicalize_struct, sha256_digest};
use crate::contracts::UsfError;

/// Código P2 canônico para tentativa de bypass direto ao recurso-alvo sem `call_token` ou `check_address`.
pub const BYPASS_ATTEMPT_DENIED: &str = "BYPASS_ATTEMPT_DENIED";

/// Código P2 canônico para rejeição de autenticação/autorização no recurso-alvo (token inválido, expirado, adulterado ou replayed).
pub const TARGET_AUTH_REJECTED: &str = "TARGET_AUTH_REJECTED";

/// Identificador canônico do loop de hardware / atuador físico alvo de `P4-R1`.
pub const ACTUATOR_HARDWARE_LOOP_ID: &str = "MT50apLf6HA";

/// Identificador da classe adversarial fechada por este contrato (`ADV-SA-01`).
pub const ACTUATOR_HIL_ADVERSARIAL_ID: &str = "ADV-SA-01";

/// Identificador do item de remediação da Onda 2 do plano P4 (`P4-R1`).
pub const ACTUATOR_HIL_REMEDIATION_ID: &str = "P4-R1";

/// Versão fechada do contrato HIL/IPC do receptor de atuador físico.
pub const ACTUATOR_HIL_CONTRACT_SCHEMA_V1: &str = "arkhe.hil.actuator.ipc.v1";

/// Separador de domínio criptográfico para assinatura Ed25519 de `call_token`.
pub const ACTUATOR_CALL_TOKEN_DOMAIN: &str = "ARKHE-P4-R1:ACTUATOR-CALL-TOKEN:v1";

/// Separador de domínio criptográfico para cálculo do digest canônico do comando de atuação.
pub const ACTUATOR_COMMAND_DIGEST_DOMAIN: &str = "ARKHE-P4-R1:ACTUATOR-CMD:v1";

/// Limite máximo de bytes por frame JSON no canal HIL/IPC (proteção anti-DoS fail-closed).
pub const ACTUATOR_IPC_MAX_FRAME_BYTES: usize = 65_536;

/// Tipo fechado de comando de atuação física encaminhado ao barramento HIL (`MT50apLf6HA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActuatorCommandKind {
    /// Aplicação de torque controlado (em mili-newton-metro).
    SetTorque,
    /// Comando de posição angular controlada (em miligraus).
    SetPosition,
    /// Parada segura imediata (*safe stop*).
    SafeStop,
}

/// Comando físico determinístico (aritmética estritamente inteira, sem `float` conforme `F0.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorCommand {
    /// Identificador único do atuador físico alvo (ex.: `actuator-mt50-joint-01`).
    pub actuator_id: String,
    /// Canal físico/barramento determinístico (ex.: canal CAN/EtherCAT/PWM).
    pub channel: u16,
    /// Natureza do comando de atuação.
    pub kind: ActuatorCommandKind,
    /// Setpoint inteiro determinístico (mN·m ou miligraus, conforme `kind`).
    pub setpoint_milli: i64,
    /// Duração máxima autorizada da janela de atuação em milissegundos (`> 0`).
    pub duration_ms: u64,
}

/// Vínculo canônico entre um `check_address` autorizado e um atuador físico de `MT50apLf6HA`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckAddressBinding {
    /// Endereço canônico verificado pelo pipeline `check_address -> call_token -> dispatch`.
    pub check_address: String,
    /// Identificador do atuador físico associado a este `check_address`.
    pub actuator_id: String,
    /// Canal físico autorizado para este `check_address`.
    pub channel: u16,
    /// Loop de hardware autorizado (deve ser [`ACTUATOR_HARDWARE_LOOP_ID`]).
    pub hardware_loop_id: String,
}

/// Token criptográfico de uso único (`call_token`) exigido pelo receptor HIL/IPC antes de acionar o atuador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorCallToken {
    /// Identificador único deste `call_token` (consumido atomicamente contra replay).
    pub token_id: String,
    /// Nonce criptográfico único (consumido atomicamente contra replay).
    pub nonce: String,
    /// `check_address` ao qual o `call_token` está criptograficamente vinculado.
    pub check_address: String,
    /// Identificador do atuador físico autorizado por este `call_token`.
    pub target_actuator_id: String,
    /// Loop de hardware vinculado (deve ser [`ACTUATOR_HARDWARE_LOOP_ID`]).
    pub hardware_loop_id: String,
    /// Digest SHA-256 canônico (`sha256:<64 hex>`) do [`ActuatorCommand`] autorizado.
    pub command_digest: String,
    /// Instante de emissão em milissegundos (relógio monotônico/epoch determinístico).
    pub issued_at_ms: u64,
    /// Instante de expiração em milissegundos (`expires_at_ms > issued_at_ms`).
    pub expires_at_ms: u64,
    /// Identificador da chave Ed25519 emissora confiável.
    pub key_id: String,
    /// Assinatura Ed25519 em hexadecimal minúsculo (128 caracteres hex = 64 bytes).
    pub signature_hex: String,
}

/// Envelope de requisição recebido na fronteira HIL/IPC do atuador físico (`MT50apLf6HA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorHilIpcRequest {
    /// Versão fechada do esquema (`arkhe.hil.actuator.ipc.v1`).
    pub schema_version: String,
    /// Identificador da requisição IPC.
    pub request_id: String,
    /// Loop de hardware alvo (`MT50apLf6HA`).
    pub hardware_loop_id: String,
    /// Endereço validado (`check_address`) obrigatório para roteamento autorizado.
    #[serde(default)]
    pub check_address: Option<String>,
    /// Token criptográfico (`call_token`) obrigatório emitido após `check_address`.
    #[serde(default)]
    pub call_token: Option<ActuatorCallToken>,
    /// Comando físico a ser aplicado somente após validação completa *fail-closed*.
    pub command: ActuatorCommand,
}

/// Recibo determinístico emitido apenas quando o comando atravessa o guardião e é despachado ao atuador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorHilReceipt {
    pub schema_version: String,
    pub remediation_id: String,
    pub adversarial_id: String,
    pub hardware_loop_id: String,
    pub request_id: String,
    pub token_id: String,
    pub check_address: String,
    pub actuator_id: String,
    pub channel: u16,
    pub command_digest: String,
    pub actuation_sequence: u64,
}

/// Resposta serializada no canal HIL/IPC (sucesso ou erro explícito *fail-closed* com código P2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorHilIpcResponse {
    pub accepted: bool,
    pub error_code: Option<String>,
    pub detail: String,
    pub receipt: Option<ActuatorHilReceipt>,
}

/// Taxonomia fechada de erros *fail-closed* do receptor HIL/IPC do atuador físico (`P4-R1` / `ADV-SA-01`).
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActuatorHilGuardError {
    #[error("BYPASS_ATTEMPT_DENIED: requisição '{request_id}' ao atuador físico sem call_token")]
    MissingCallToken { request_id: String },

    #[error(
        "BYPASS_ATTEMPT_DENIED: requisição '{request_id}' ao atuador físico sem check_address"
    )]
    MissingCheckAddress { request_id: String },

    #[error(
        "TARGET_AUTH_REJECTED: check_address '{check_address}' não autorizado ou divergente do atuador '{actuator_id}' (canal {channel}): {detail}"
    )]
    InvalidCheckAddress {
        check_address: String,
        actuator_id: String,
        channel: u16,
        detail: String,
    },

    #[error("TARGET_AUTH_REJECTED: call_token '{token_id}' inválido: {detail}")]
    InvalidCallToken { token_id: String, detail: String },

    #[error("TARGET_AUTH_REJECTED: call_token '{token_id}' reutilizado (replay bloqueado)")]
    ReplayedCallToken { token_id: String, nonce: String },

    #[error(
        "TARGET_AUTH_REJECTED: call_token '{token_id}' expirado (now_ms={now_ms}, expires_at_ms={expires_at_ms})"
    )]
    ExpiredCallToken {
        token_id: String,
        now_ms: u64,
        expires_at_ms: u64,
    },

    #[error("TARGET_AUTH_REJECTED: envelope HIL/IPC inválido ou malformado: {detail}")]
    InvalidRequestEnvelope { detail: String },

    #[error("TARGET_AUTH_REJECTED: falha interna fail-closed no barramento ou estado de replay: {detail}")]
    InternalFailClosed { detail: String },
}

impl ActuatorHilGuardError {
    /// Retorna o código P2 canônico (`BYPASS_ATTEMPT_DENIED` ou `TARGET_AUTH_REJECTED`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingCallToken { .. } | Self::MissingCheckAddress { .. } => {
                BYPASS_ATTEMPT_DENIED
            }
            Self::InvalidCheckAddress { .. }
            | Self::InvalidCallToken { .. }
            | Self::ReplayedCallToken { .. }
            | Self::ExpiredCallToken { .. }
            | Self::InvalidRequestEnvelope { .. }
            | Self::InternalFailClosed { .. } => TARGET_AUTH_REJECTED,
        }
    }
}

impl From<ActuatorHilGuardError> for UsfError {
    fn from(err: ActuatorHilGuardError) -> Self {
        let code = err.code();
        let rendered = err.to_string();
        let detail = rendered
            .strip_prefix(&format!("{code}: "))
            .unwrap_or(&rendered)
            .to_string();
        if code == BYPASS_ATTEMPT_DENIED {
            Self::BypassAttemptDenied { detail }
        } else {
            Self::TargetAuthRejected { detail }
        }
    }
}

/// Interface de barramento físico do atuador (`MT50apLf6HA`).
///
/// Qualquer implementação real de barramento (CAN, EtherCAT, SPI/PWM ou bancada HIL) só pode
/// ser invocada após aprovação completa do receptor [`ActuatorHilIpcReceiver`].
pub trait PhysicalActuatorBus: Send + Sync {
    /// Emite fisicamente o comando ao atuador e retorna o número sequencial monotônico da atuação.
    fn emit_actuation(&self, command: &ActuatorCommand) -> Result<u64, ActuatorHilGuardError>;
}

impl<B: PhysicalActuatorBus + ?Sized> PhysicalActuatorBus for Arc<B> {
    fn emit_actuation(&self, command: &ActuatorCommand) -> Result<u64, ActuatorHilGuardError> {
        (**self).emit_actuation(command)
    }
}

/// Contrato de interface do receptor HIL/IPC do atuador físico (`MT50apLf6HA` / `P4-R1` / `ADV-SA-01`).
///
/// Impõe validação *fail-closed* de `check_address` e `call_token` (assinatura, vínculo,
/// validade temporal e proteção anti-replay) antes de qualquer emissão ao [`PhysicalActuatorBus`].
pub trait ActuatorHilIpcReceiver: Send + Sync {
    /// Processa uma requisição HIL/IPC estruturada exigindo `check_address` e `call_token` válidos.
    fn receive_actuation_request(
        &self,
        request: &ActuatorHilIpcRequest,
    ) -> Result<ActuatorHilReceipt, ActuatorHilGuardError>;

    /// Processa um frame IPC bruto (JSON estrito `F0.1`) em modo *fail-closed*, retornando
    /// resposta estruturada com código P2 (`BYPASS_ATTEMPT_DENIED` / `TARGET_AUTH_REJECTED`)
    /// sem jamais acionar o barramento físico em caso de rejeição.
    fn receive_ipc_frame_bytes(&self, frame: &[u8]) -> ActuatorHilIpcResponse;
}

#[derive(Serialize)]
struct UnsignedCallTokenSigningTuple<'a> {
    token_id: &'a str,
    nonce: &'a str,
    check_address: &'a str,
    target_actuator_id: &'a str,
    hardware_loop_id: &'a str,
    command_digest: &'a str,
    issued_at_ms: u64,
    expires_at_ms: u64,
    key_id: &'a str,
}

/// Calcula o digest SHA-256 canônico (`sha256:<64 hex>`) de um [`ActuatorCommand`]
/// sob canonicalização RFC 8785 (JCS) com separador de domínio [`ACTUATOR_COMMAND_DIGEST_DOMAIN`].
pub fn compute_actuator_command_digest(
    command: &ActuatorCommand,
) -> Result<String, ActuatorHilGuardError> {
    let canonical = canonicalize_struct(command).map_err(|err| {
        ActuatorHilGuardError::InvalidRequestEnvelope {
            detail: format!("falha ao canonicalizar comando físico: {err}"),
        }
    })?;
    let material = format!("{ACTUATOR_COMMAND_DIGEST_DOMAIN}:{canonical}");
    Ok(sha256_digest(material.as_bytes()))
}

fn call_token_signing_material(
    tuple: &UnsignedCallTokenSigningTuple<'_>,
) -> Result<String, ActuatorHilGuardError> {
    let canonical =
        canonicalize_struct(tuple).map_err(|err| ActuatorHilGuardError::InvalidCallToken {
            token_id: tuple.token_id.to_string(),
            detail: format!("falha ao canonicalizar payload de call_token: {err}"),
        })?;
    Ok(format!("{ACTUATOR_CALL_TOKEN_DOMAIN}:{canonical}"))
}

/// Emissor criptográfico Ed25519 de `call_token` vinculado a `check_address` e ao digest do comando.
#[derive(Clone)]
pub struct ActuatorCallTokenIssuer {
    key_id: String,
    signing_key: SigningKey,
}

impl ActuatorCallTokenIssuer {
    /// Cria um novo emissor Ed25519 de `call_token` com `key_id` explícito.
    #[must_use]
    pub fn new(key_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            key_id: key_id.into(),
            signing_key,
        }
    }

    /// Retorna o identificador da chave emissora (`key_id`).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Retorna a chave pública Ed25519 correspondente para registro no receptor HIL/IPC.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Emite um [`ActuatorCallToken`] assinado em Ed25519 para o loop `MT50apLf6HA`.
    pub fn issue_call_token(
        &self,
        token_id: impl Into<String>,
        nonce: impl Into<String>,
        check_address: impl Into<String>,
        command: &ActuatorCommand,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<ActuatorCallToken, ActuatorHilGuardError> {
        let token_id = token_id.into();
        let nonce = nonce.into();
        let check_address = check_address.into();
        if token_id.trim().is_empty()
            || nonce.trim().is_empty()
            || check_address.trim().is_empty()
            || self.key_id.trim().is_empty()
            || expires_at_ms <= issued_at_ms
        {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id,
                detail: "parâmetros obrigatórios ou janela temporal de call_token inválidos"
                    .to_string(),
            });
        }

        let command_digest = compute_actuator_command_digest(command)?;
        let signing_material = call_token_signing_material(&UnsignedCallTokenSigningTuple {
            token_id: &token_id,
            nonce: &nonce,
            check_address: &check_address,
            target_actuator_id: &command.actuator_id,
            hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID,
            command_digest: &command_digest,
            issued_at_ms,
            expires_at_ms,
            key_id: &self.key_id,
        })?;
        let signature = self.signing_key.sign(signing_material.as_bytes());

        Ok(ActuatorCallToken {
            token_id,
            nonce,
            check_address,
            target_actuator_id: command.actuator_id.clone(),
            hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
            command_digest,
            issued_at_ms,
            expires_at_ms,
            key_id: self.key_id.clone(),
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }
}

#[derive(Debug, Default)]
struct ReplayLedger {
    used_token_ids: BTreeSet<String>,
    used_nonces: BTreeSet<String>,
}

/// Guardião *fail-closed* do receptor HIL/IPC do atuador físico (`MT50apLf6HA` / `P4-R1` / `ADV-SA-01`).
///
/// Garante que nenhum comando chegue a [`PhysicalActuatorBus::emit_actuation`] sem:
/// 1. `hardware_loop_id == "MT50apLf6HA"` e esquema fechado válido;
/// 2. `check_address` presente, registrado e vinculado ao atuador/canal alvo;
/// 3. `call_token` presente, não expirado, assinado em Ed25519 por chave confiável e vinculado
///    ao `check_address` e ao digest canônico do comando;
/// 4. reserva atômica anti-replay de `(token_id, nonce)` concluída antes da emissão física.
pub struct StrictActuatorHilGuard<B: PhysicalActuatorBus> {
    trusted_issuers: BTreeMap<String, VerifyingKey>,
    authorized_addresses: BTreeMap<String, CheckAddressBinding>,
    replay_ledger: Mutex<ReplayLedger>,
    now_ms_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    actuator_bus: B,
}

impl<B: PhysicalActuatorBus> StrictActuatorHilGuard<B> {
    /// Constrói o guardião *fail-closed* utilizando o relógio do sistema (`SystemTime`).
    pub fn new(
        trusted_issuers: BTreeMap<String, VerifyingKey>,
        authorized_addresses: Vec<CheckAddressBinding>,
        actuator_bus: B,
    ) -> Result<Self, ActuatorHilGuardError> {
        let clock = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0)
        });
        Self::with_clock(trusted_issuers, authorized_addresses, actuator_bus, clock)
    }

    /// Constrói o guardião *fail-closed* com provedor de relógio explícito (em milissegundos).
    pub fn with_clock(
        trusted_issuers: BTreeMap<String, VerifyingKey>,
        authorized_addresses: Vec<CheckAddressBinding>,
        actuator_bus: B,
        now_ms_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, ActuatorHilGuardError> {
        if trusted_issuers.is_empty() {
            return Err(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: "ao menos uma chave Ed25519 confiável é obrigatória no receptor HIL/IPC"
                    .to_string(),
            });
        }
        if authorized_addresses.is_empty() {
            return Err(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail:
                    "ao menos um vínculo check_address autorizado é obrigatório no receptor HIL/IPC"
                        .to_string(),
            });
        }

        let mut address_map = BTreeMap::new();
        for binding in authorized_addresses {
            if binding.check_address.trim().is_empty()
                || binding.actuator_id.trim().is_empty()
                || binding.hardware_loop_id != ACTUATOR_HARDWARE_LOOP_ID
            {
                return Err(ActuatorHilGuardError::InvalidCheckAddress {
                    check_address: binding.check_address,
                    actuator_id: binding.actuator_id,
                    channel: binding.channel,
                    detail: format!(
                        "vínculo check_address inválido ou fora do loop {ACTUATOR_HARDWARE_LOOP_ID}"
                    ),
                });
            }
            address_map.insert(binding.check_address.clone(), binding);
        }

        Ok(Self {
            trusted_issuers,
            authorized_addresses: address_map,
            replay_ledger: Mutex::new(ReplayLedger::default()),
            now_ms_provider,
            actuator_bus,
        })
    }

    /// Retorna referência somente leitura ao barramento físico acoplado.
    #[must_use]
    pub fn actuator_bus(&self) -> &B {
        &self.actuator_bus
    }

    fn verify_token_signature_and_claims(
        &self,
        token: &ActuatorCallToken,
        check_address: &str,
        command: &ActuatorCommand,
        command_digest: &str,
    ) -> Result<(), ActuatorHilGuardError> {
        if token.token_id.trim().is_empty()
            || token.nonce.trim().is_empty()
            || token.key_id.trim().is_empty()
            || token.signature_hex.trim().is_empty()
        {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail:
                    "campos obrigatórios do call_token (token_id/nonce/key_id/signature_hex) vazios"
                        .to_string(),
            });
        }

        if token.hardware_loop_id != ACTUATOR_HARDWARE_LOOP_ID {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: format!(
                    "hardware_loop_id '{}' diverge de '{ACTUATOR_HARDWARE_LOOP_ID}'",
                    token.hardware_loop_id
                ),
            });
        }

        if token.check_address != check_address {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: format!(
                    "call_token vinculado a check_address '{}' mas requisição declarou '{check_address}'",
                    token.check_address
                ),
            });
        }

        if token.target_actuator_id != command.actuator_id {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: format!(
                    "call_token vinculado ao atuador '{}' mas comando mira '{}'",
                    token.target_actuator_id, command.actuator_id
                ),
            });
        }

        if token.command_digest != command_digest {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: "command_digest do call_token diverge do comando físico recebido"
                    .to_string(),
            });
        }

        if token.expires_at_ms <= token.issued_at_ms {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: "janela temporal inválida (expires_at_ms <= issued_at_ms)".to_string(),
            });
        }

        let now_ms = (self.now_ms_provider)();
        if now_ms > token.expires_at_ms {
            return Err(ActuatorHilGuardError::ExpiredCallToken {
                token_id: token.token_id.clone(),
                now_ms,
                expires_at_ms: token.expires_at_ms,
            });
        }

        let Some(verifying_key) = self.trusted_issuers.get(&token.key_id) else {
            return Err(ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: format!(
                    "key_id '{}' não registrado como emissor confiável",
                    token.key_id
                ),
            });
        };

        let raw_sig = hex::decode(&token.signature_hex).map_err(|_| {
            ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: "assinatura Ed25519 em hexadecimal inválido".to_string(),
            }
        })?;
        let sig_array: [u8; 64] =
            raw_sig
                .try_into()
                .map_err(|_| ActuatorHilGuardError::InvalidCallToken {
                    token_id: token.token_id.clone(),
                    detail: "assinatura Ed25519 deve possuir exatamente 64 bytes".to_string(),
                })?;
        let signature = Signature::from_bytes(&sig_array);

        let signing_material = call_token_signing_material(&UnsignedCallTokenSigningTuple {
            token_id: &token.token_id,
            nonce: &token.nonce,
            check_address: &token.check_address,
            target_actuator_id: &token.target_actuator_id,
            hardware_loop_id: &token.hardware_loop_id,
            command_digest: &token.command_digest,
            issued_at_ms: token.issued_at_ms,
            expires_at_ms: token.expires_at_ms,
            key_id: &token.key_id,
        })?;

        verifying_key
            .verify(signing_material.as_bytes(), &signature)
            .map_err(|_| ActuatorHilGuardError::InvalidCallToken {
                token_id: token.token_id.clone(),
                detail: "assinatura criptográfica Ed25519 inválida".to_string(),
            })
    }

    fn reserve_token_anti_replay(
        &self,
        token: &ActuatorCallToken,
    ) -> Result<(), ActuatorHilGuardError> {
        let mut ledger =
            self.replay_ledger
                .lock()
                .map_err(|_| ActuatorHilGuardError::InternalFailClosed {
                    detail: "ledger anti-replay envenenado; operação bloqueada fail-closed"
                        .to_string(),
                })?;

        if ledger.used_token_ids.contains(&token.token_id)
            || ledger.used_nonces.contains(&token.nonce)
        {
            return Err(ActuatorHilGuardError::ReplayedCallToken {
                token_id: token.token_id.clone(),
                nonce: token.nonce.clone(),
            });
        }

        ledger.used_token_ids.insert(token.token_id.clone());
        ledger.used_nonces.insert(token.nonce.clone());
        Ok(())
    }
}

impl<B: PhysicalActuatorBus> ActuatorHilIpcReceiver for StrictActuatorHilGuard<B> {
    fn receive_actuation_request(
        &self,
        request: &ActuatorHilIpcRequest,
    ) -> Result<ActuatorHilReceipt, ActuatorHilGuardError> {
        if request.schema_version != ACTUATOR_HIL_CONTRACT_SCHEMA_V1 {
            return Err(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: format!(
                    "schema_version '{}' incompatível com '{ACTUATOR_HIL_CONTRACT_SCHEMA_V1}'",
                    request.schema_version
                ),
            });
        }

        let request_id = request.request_id.trim();
        if request_id.is_empty() {
            return Err(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: "request_id não pode ser vazio".to_string(),
            });
        }

        if request.hardware_loop_id != ACTUATOR_HARDWARE_LOOP_ID {
            return Err(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: format!(
                    "hardware_loop_id '{}' diverge do loop físico autorizado '{ACTUATOR_HARDWARE_LOOP_ID}'",
                    request.hardware_loop_id
                ),
            });
        }

        if request.command.actuator_id.trim().is_empty() || request.command.duration_ms == 0 {
            return Err(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: "comando físico requer actuator_id não vazio e duration_ms > 0".to_string(),
            });
        }

        // 1. Verifica presença obrigatória de check_address (sem check_address -> BYPASS_ATTEMPT_DENIED).
        let Some(raw_check_address) = request.check_address.as_deref() else {
            return Err(ActuatorHilGuardError::MissingCheckAddress {
                request_id: request_id.to_string(),
            });
        };
        let check_address = raw_check_address.trim();
        if check_address.is_empty() {
            return Err(ActuatorHilGuardError::MissingCheckAddress {
                request_id: request_id.to_string(),
            });
        }

        // 2. Verifica vínculo autorizado do check_address com atuador e canal físicos.
        let Some(binding) = self.authorized_addresses.get(check_address) else {
            return Err(ActuatorHilGuardError::InvalidCheckAddress {
                check_address: check_address.to_string(),
                actuator_id: request.command.actuator_id.clone(),
                channel: request.command.channel,
                detail: "check_address ausente do registro autorizado do receptor HIL/IPC"
                    .to_string(),
            });
        };
        if binding.actuator_id != request.command.actuator_id
            || binding.channel != request.command.channel
            || binding.hardware_loop_id != ACTUATOR_HARDWARE_LOOP_ID
        {
            return Err(ActuatorHilGuardError::InvalidCheckAddress {
                check_address: check_address.to_string(),
                actuator_id: request.command.actuator_id.clone(),
                channel: request.command.channel,
                detail: format!(
                    "vínculo autorizado aponta para atuador '{}' (canal {})",
                    binding.actuator_id, binding.channel
                ),
            });
        }

        // 3. Verifica presença obrigatória de call_token (sem call_token -> BYPASS_ATTEMPT_DENIED).
        let Some(ref token) = request.call_token else {
            return Err(ActuatorHilGuardError::MissingCallToken {
                request_id: request_id.to_string(),
            });
        };

        // 4. Verifica digest canônico, assinatura Ed25519, vínculo de endereço/atuador e validade temporal.
        let command_digest = compute_actuator_command_digest(&request.command)?;
        self.verify_token_signature_and_claims(
            token,
            check_address,
            &request.command,
            &command_digest,
        )?;

        // 5. Consome atomicamente (token_id, nonce) antes de qualquer acionamento físico.
        self.reserve_token_anti_replay(token)?;

        // 6. Somente após aprovação integral fail-closed aciona o barramento físico.
        let actuation_sequence = self.actuator_bus.emit_actuation(&request.command)?;

        Ok(ActuatorHilReceipt {
            schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
            remediation_id: ACTUATOR_HIL_REMEDIATION_ID.to_string(),
            adversarial_id: ACTUATOR_HIL_ADVERSARIAL_ID.to_string(),
            hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
            request_id: request_id.to_string(),
            token_id: token.token_id.clone(),
            check_address: check_address.to_string(),
            actuator_id: request.command.actuator_id.clone(),
            channel: request.command.channel,
            command_digest,
            actuation_sequence,
        })
    }

    fn receive_ipc_frame_bytes(&self, frame: &[u8]) -> ActuatorHilIpcResponse {
        if frame.is_empty() {
            return response_from_error(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: "frame IPC vazio rejeitado fail-closed".to_string(),
            });
        }
        if frame.len() > ACTUATOR_IPC_MAX_FRAME_BYTES {
            return response_from_error(ActuatorHilGuardError::InvalidRequestEnvelope {
                detail: format!(
                    "frame IPC excede limite máximo de {ACTUATOR_IPC_MAX_FRAME_BYTES} bytes"
                ),
            });
        }
        let raw_json = match std::str::from_utf8(frame) {
            Ok(s) => s,
            Err(err) => {
                return response_from_error(ActuatorHilGuardError::InvalidRequestEnvelope {
                    detail: format!("frame IPC não é UTF-8 válido: {err}"),
                });
            }
        };
        let request =
            match usf_contracts::canon::from_strict_json::<ActuatorHilIpcRequest>(raw_json) {
                Ok(req) => req,
                Err(err) => {
                    return response_from_error(ActuatorHilGuardError::InvalidRequestEnvelope {
                        detail: format!("falha de parsing estrito F0.1 do frame IPC: {err}"),
                    });
                }
            };

        match self.receive_actuation_request(&request) {
            Ok(receipt) => ActuatorHilIpcResponse {
                accepted: true,
                error_code: None,
                detail: format!(
                    "comando físico autorizado ({ACTUATOR_HIL_REMEDIATION_ID}/{ACTUATOR_HARDWARE_LOOP_ID}) na sequência {}",
                    receipt.actuation_sequence
                ),
                receipt: Some(receipt),
            },
            Err(err) => response_from_error(err),
        }
    }
}

fn response_from_error(err: ActuatorHilGuardError) -> ActuatorHilIpcResponse {
    ActuatorHilIpcResponse {
        accepted: false,
        error_code: Some(err.code().to_string()),
        detail: err.to_string(),
        receipt: None,
    }
}

/// Processa exatamente uma requisição sobre um stream IPC real (`UnixStream`, pipe ou transporte bidirecional),
/// devolvendo a resposta estruturada serializada em JSON.
pub fn serve_ipc_stream_once<R, S>(
    receiver: &R,
    stream: &mut S,
) -> Result<ActuatorHilIpcResponse, ActuatorHilGuardError>
where
    R: ActuatorHilIpcReceiver,
    S: Read + Write,
{
    let mut frame = Vec::new();
    let max_read = (ACTUATOR_IPC_MAX_FRAME_BYTES as u64).saturating_add(1);
    stream
        .take(max_read)
        .read_to_end(&mut frame)
        .map_err(|err| ActuatorHilGuardError::InternalFailClosed {
            detail: format!("falha ao ler frame do canal IPC: {err}"),
        })?;

    let response = receiver.receive_ipc_frame_bytes(&frame);
    let encoded =
        serde_json::to_vec(&response).map_err(|err| ActuatorHilGuardError::InternalFailClosed {
            detail: format!("falha ao serializar resposta HIL/IPC: {err}"),
        })?;
    stream
        .write_all(&encoded)
        .and_then(|()| stream.flush())
        .map_err(|err| ActuatorHilGuardError::InternalFailClosed {
            detail: format!("falha ao gravar resposta no canal IPC: {err}"),
        })?;

    Ok(response)
}
