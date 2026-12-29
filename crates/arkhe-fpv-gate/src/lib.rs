//! Contrato tipado e validador *fail-closed* das 8 etapas e 6 travas obrigatórias
//! de segurança FPV sob o perfil de entrada estrito `F0.1` (`USF-CANON-1`).
//!
//! Todos os tipos de entrada utilizam `#[serde(deny_unknown_fields)]` e aritmética
//! inteira determinística (mV, g, KV, razão empuxo-peso em milésimos), rejeitando
//! campos desconhecidos, chaves JSON duplicadas, strings fora de NFC e ponto flutuante.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão normativa do esquema de entrada e veredito do `arkhe-fpv-gate`.
pub const FPV_GATE_SCHEMA_VERSION: &str = "arkhe.fpv.gate.v1";

/// Classe estrutural da aeronave FPV (combinação hélice × bateria).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FpvAirframeClass {
    /// Quadricóptero 5 polegadas alimentado em 6S (`1600–2100KV`).
    FiveInch6s,
    /// Quadricóptero 5 polegadas alimentado em 4S (`2300–2800KV`).
    FiveInch4s,
    /// Quadricóptero 7 polegadas longo alcance em 6S (`1200–1450KV`, referência `~1300KV`).
    SevenInch6s,
}

/// Perfil de missão que define a razão empuxo-peso mínima exigida.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FpvFlightProfile {
    /// Voo utilitário, cinematográfico ou longo alcance (`empuxo-peso >= 2:1`).
    Cruise,
    /// Voo acrobático/freestyle (`empuxo-peso >= 5:1`).
    Freestyle,
}

/// Ecossistema de vídeo FPV (sistemas não intercambiáveis entre óculos e VTX).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoSystem {
    Analog,
    DjiO4,
    Walksnail,
    HdZero,
}

/// Material estrutural do chassi (*frame*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameMaterial {
    CarbonFiber,
    AluminumAlloy,
    /// Plástico rígido impresso em 3D (proibido em frames estruturais de 5" por ressonância).
    RigidPrintedPlastic,
}

/// Material empregado em suportes de câmera e antena impressos em 3D.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMaterial {
    /// Poliuretano termoplástico (obrigatório para suportes impressos em 3D).
    Tpu,
    /// Sem peças impressas em 3D (suportes metálicos/originais do frame).
    NonePrinted,
    /// Plástico rígido impresso em 3D (PLA/PETG/ABS — reprovado para suportes FPV).
    RigidPlastic,
}

/// Firmware de controlador de voo (*Flight Controller*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlightControllerFirmware {
    Betaflight,
    Inav,
    ArduPilot,
    Px4,
}

/// Firmware dos controladores eletrônicos de velocidade (ESC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscFirmware {
    Bluejay,
    Am32,
    BlHeli32,
    BlHeliS,
}

/// Protocolo serial entre receptor e controlador de voo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioProtocol {
    Crsf,
    Sbus,
    Ibus,
    Ppm,
}

/// Ordem de canais configurada no transmissor (`EdgeTX`) e controlador de voo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelOrder {
    Aetr,
    Taer,
    Reta,
}

/// Configuração do enlace de rádio (`EdgeTX` / `ExpressLRS`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadioLinkConfig {
    /// Protocolo serial do enlace (obrigatório `crsf`).
    pub protocol: RadioProtocol,
    /// Ordem de canais (obrigatório `aetr`).
    pub channel_order: ChannelOrder,
    /// Versão *major* do firmware ExpressLRS no módulo transmissor (ex.: `3`).
    pub tx_major_version: u16,
    /// Versão *major* do firmware ExpressLRS no receptor (deve coincidir com `tx_major_version`).
    pub rx_major_version: u16,
}

/// Declaração de conclusão das etapas de bancada (montagem, soldagem e setup FC/ESC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildStageEvidence {
    /// Etapa 2: montagem mecânica do frame e isolamento estrutural concluídos.
    pub mechanical_assembly_done: bool,
    /// Etapa 3: soldagem de ESC/FC/VTX/RX e inspeção visual concluídas.
    pub soldering_done: bool,
    /// Etapa 5: configuração de FC, firmware ESC e sentido de rotação dos motores concluídos.
    pub fc_and_esc_setup_done: bool,
}

/// Evidências das travas obrigatórias de bancada e campo (Travas L1–L4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchLockEvidence {
    /// Trava L1: hélices removidas durante todos os testes de bancada e setup de FC/ESC.
    pub props_removed_on_bench: bool,
    /// Trava L1: hélices instaladas exclusivamente em campo após aprovação de bancada.
    pub props_installed_only_at_field: bool,
    /// Trava L2: multímetro em continuidade nos pads da bateria apresentou apenas bip curto do capacitor.
    pub continuity_short_beep_only: bool,
    /// Trava L2: curto-circuito contínuo detectado nos pads da bateria (deve ser `false`).
    pub continuous_short_detected: bool,
    /// Trava L2: primeira energização realizada obrigatoriamente com *smoke stopper*.
    pub smoke_stopper_used: bool,
    /// Trava L2: indica se o *smoke stopper* desarmou por sobrecorrente (deve ser `false`).
    pub smoke_stopper_tripped: bool,
    /// Trava L3: antena do VTX firmemente conectada antes de qualquer energização.
    pub vtx_antenna_attached_before_power: bool,
    /// Trava L4: chave `AUX1` configurada para armar/desarmar no controlador de voo.
    pub aux1_arm_configured: bool,
    /// Trava L4: teste de failsafe executado desligando o rádio com hélices removidas.
    pub tx_power_off_tested: bool,
    /// Trava L4: todos os motores pararam imediatamente ao desligar o rádio.
    pub all_motors_stopped_on_failsafe: bool,
}

/// Telemetria e evidências de segurança de bateria LiPo (Trava L5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LipoTelemetry {
    /// Número de células em série (`S`) da bateria medida.
    pub cell_count: u8,
    /// Tensão atual por célula em milivolts (`3000..=4200` mV).
    pub current_cell_voltage_mv: u16,
    /// Menor tensão por célula registrada na bateria em milivolts (nunca `< 3000` mV).
    pub min_cell_voltage_mv: u16,
    /// Tensão alvo/registrada de pouso sob carga em milivolts (`3400..=3700` mV, ref. `~3500` mV).
    pub landing_cell_voltage_mv: u16,
    /// Tensão alvo/registrada de armazenamento em milivolts (`3750..=3850` mV, ref. `~3800` mV).
    pub storage_cell_voltage_mv: u16,
    /// Diferença máxima entre células em milivolts (`<= 100` mV).
    pub max_cell_delta_mv: u16,
    /// Carga balanceada confirmada.
    pub balanced_charging_verified: bool,
    /// Carga e manuseio realizados em bolsa ou superfície antichama.
    pub fireproof_bag_or_surface_used: bool,
    /// Ausência de inchaço, perfuração ou dano físico na bateria.
    pub no_swelling_or_damage: bool,
}

/// Evidências de conformidade regulatória e operação segura em campo (Trava L6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegulatoryCompliance {
    /// Regras locais de espaço aéreo e operação de drones verificadas.
    pub local_rules_verified: bool,
    /// Aeronave registrada no órgão regulador (obrigatório quando `all_up_weight_grams > 250`).
    pub aircraft_registered: bool,
    /// Identificador de registro da aeronave (obrigatório e não vazio quando `> 250 g`).
    pub registration_id: Option<String>,
    /// Indica se o voo será realizado com óculos FPV.
    pub fpv_goggles_used: bool,
    /// Observador visual designado em campo (obrigatório quando `fpv_goggles_used == true`).
    pub visual_observer_assigned: bool,
}

/// Manifesto fechado de construção, bancada, telemetria LiPo e pré-voo FPV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpvBuildManifest {
    /// Versão do esquema (esperado [`FPV_GATE_SCHEMA_VERSION`]).
    pub schema_version: String,
    /// Identificador legível da aeronave/montagem.
    pub build_id: String,
    /// Classe estrutural da aeronave (tamanho da hélice e contagem de células).
    pub airframe_class: FpvAirframeClass,
    /// Perfil de voo (`cruise` ou `freestyle`).
    pub flight_profile: FpvFlightProfile,
    /// Peso total pronto para voo (*All-Up Weight*) em gramas (`> 0`).
    pub all_up_weight_grams: u32,
    /// Contagem de células em série (`S`) especificada para o conjunto (`4` ou `6`).
    pub battery_cells: u8,
    /// Constante de velocidade do motor em `KV`.
    pub motor_kv: u32,
    /// Razão empuxo-peso em milésimos (ex.: `2000` = `2.0:1`, `5000` = `5.0:1`).
    pub thrust_to_weight_milli: u32,
    /// Ecossistema de vídeo instalado no VTX/Air Unit.
    pub vtx_system: VideoSystem,
    /// Ecossistema de vídeo dos óculos FPV.
    pub goggles_system: VideoSystem,
    /// Material estrutural do frame.
    pub frame_material: FrameMaterial,
    /// Material dos suportes de câmera e antena.
    pub mounts_material: MountMaterial,
    /// Firmware instalado no controlador de voo.
    pub fc_firmware: FlightControllerFirmware,
    /// Firmware instalado no ESC.
    pub esc_firmware: EscFirmware,
    /// Configuração do enlace de rádio.
    pub radio: RadioLinkConfig,
    /// Evidências das etapas de montagem, soldagem e configuração.
    pub stages: BuildStageEvidence,
    /// Evidências das travas de segurança de bancada e campo.
    pub bench_locks: BenchLockEvidence,
    /// Telemetria e segurança da bateria LiPo.
    pub lipo_telemetry: LipoTelemetry,
    /// Evidências de conformidade regulatória.
    pub regulatory: RegulatoryCompliance,
}

/// Identificador canônico de cada uma das 8 etapas do portão FPV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FpvStageId {
    Stage1ArchitectureCompatibility,
    Stage2MechanicalAssembly,
    Stage3SolderingAndContinuity,
    Stage4FirstPowerSmokeStopper,
    Stage5FirmwareAndEscSetup,
    Stage6RadioLinkAndChannelOrder,
    Stage7FailsafeAndLipoVerification,
    Stage8PreflightAndRegulatoryGate,
}

/// Identificador canônico de cada uma das 6 travas obrigatórias de segurança FPV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyLockId {
    L1PropsLast,
    L2SmokeStopperFirstPower,
    L3VtxAntennaAttached,
    L4FailsafeVerified,
    L5LipoSafety,
    L6RegulatoryCompliance,
}

/// Decisão final *fail-closed* do validador FPV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FpvGateDecision {
    Approved,
    Rejected,
}

/// Resultado individual de uma etapa FPV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageOutcome {
    pub stage: FpvStageId,
    pub passed: bool,
    pub violation_codes: Vec<String>,
}

/// Resultado individual de uma trava obrigatória de segurança FPV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyLockOutcome {
    pub lock: SafetyLockId,
    pub passed: bool,
    pub violation_codes: Vec<String>,
}

/// Violação estruturada emitida quando uma etapa, trava ou faixa técnica falha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateViolation {
    pub code: String,
    pub stage: FpvStageId,
    pub lock: Option<SafetyLockId>,
    pub message: String,
}

/// Veredito determinístico *fail-closed* consolidando as 8 etapas e as 6 travas obrigatórias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpvGateVerdict {
    pub schema_version: String,
    pub build_id: String,
    pub decision: FpvGateDecision,
    pub stages: Vec<StageOutcome>,
    pub safety_locks: Vec<SafetyLockOutcome>,
    pub violations: Vec<GateViolation>,
}

/// Erro *fail-closed* de leitura ou parsing estrito F0.1 do manifesto FPV.
#[derive(Debug, Error)]
pub enum FpvGateError {
    /// Falha ao ler o arquivo de manifesto em disco.
    #[error("FAIL_CLOSED: falha ao ler manifesto FPV em `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Violação do perfil de entrada estrito F0.1 (`USF-CANON-1`) ou de esquema fechado.
    #[error("FAIL_CLOSED: manifesto FPV rejeitado sob parsing estrito F0.1: {detail}")]
    StrictParse { detail: String },
}

/// Realiza o parsing estrito F0.1 (`USF-CANON-1` + `deny_unknown_fields`) de um manifesto FPV.
pub fn parse_manifest_strict_json(_raw: &str) -> Result<FpvBuildManifest, FpvGateError> {
    Err(FpvGateError::StrictParse {
        detail: "validador F0.1 ainda não implementado nesta revisão de interface".to_string(),
    })
}

/// Avalia *fail-closed* todas as 8 etapas e 6 travas obrigatórias sobre um [`FpvBuildManifest`].
pub fn evaluate_manifest(manifest: &FpvBuildManifest) -> FpvGateVerdict {
    FpvGateVerdict {
        schema_version: FPV_GATE_SCHEMA_VERSION.to_string(),
        build_id: manifest.build_id.clone(),
        decision: FpvGateDecision::Rejected,
        stages: Vec::new(),
        safety_locks: Vec::new(),
        violations: vec![GateViolation {
            code: "FPV_EVALUATOR_UNIMPLEMENTED".to_string(),
            stage: FpvStageId::Stage1ArchitectureCompatibility,
            lock: None,
            message: "Motor de avaliação ainda não implementado nesta revisão de interface."
                .to_string(),
        }],
    }
}
