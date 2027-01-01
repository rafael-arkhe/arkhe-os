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

use serde::{Deserialize, Serialize};
use thiserror::Error;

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
