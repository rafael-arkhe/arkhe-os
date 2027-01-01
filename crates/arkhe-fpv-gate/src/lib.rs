//! Contrato tipado e validador *fail-closed* das 8 etapas e 6 travas obrigatórias
//! de segurança FPV sob o perfil de entrada estrito `F0.1` (`USF-CANON-1`).
//!
//! Todos os tipos de entrada utilizam `#[serde(deny_unknown_fields)]` e aritmética
//! inteira determinística (mV, g, KV, razão empuxo-peso em milésimos), rejeitando
//! campos desconhecidos, chaves JSON duplicadas, strings fora de NFC e ponto flutuante.

pub mod betaflight_elrs;

pub use betaflight_elrs::{
    audit_flight_config, parse_betaflight_diff_strict, parse_bf_policy_strict_json,
    parse_elrs_policy_strict_json, parse_elrs_profile_strict_json,
};

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão normativa do esquema de entrada e veredito do `arkhe-fpv-gate`.
pub const FPV_GATE_SCHEMA_VERSION: &str = "arkhe.fpv.gate.v1";

/// Classe estrutural da aeronave FPV (combinação hélice × bateria).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FpvAirframeClass {
    /// Micro-drone ductado 1S/2S para treino indoor/quintal (`10000–30000KV` 1S, `6000–15000KV` 2S).
    TinyWhoop,
    /// Micro-drone 3 polegadas em fibra de carbono (`3S/4S/6S`).
    #[serde(rename = "micro_3_inch")]
    Micro3Inch,
    /// Quadricóptero 5 polegadas alimentado em 6S (`1600–2100KV`).
    FiveInch6s,
    /// Quadricóptero 5 polegadas alimentado em 4S (`2300–2800KV`).
    FiveInch4s,
    /// Quadricóptero 5 polegadas de corrida (`empuxo-peso >= 10:1`).
    #[serde(rename = "racing_5_inch")]
    Racing5Inch,
    /// Quadricóptero 7 polegadas longo alcance em 6S (`1100–1500KV`, referência `~1300KV`).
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
    /// Voo de corrida competitiva (`empuxo-peso >= 10:1`).
    Racing,
}

/// Modo de voo inicial configurado na controladora para o primeiro voo real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialFlightMode {
    Angle,
    Horizon,
    Acro,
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

/// Evidências de pré-voo em simulador, modo de voo inicial e procedimento pós-queda (Etapa 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightAndPostCrash {
    /// Horas inteiras concluídas em simulador FPV antes do primeiro voo real (`> 0`).
    pub simulator_hours_completed: u32,
    /// Modo de voo inicial configurado na controladora (obrigatório `angle`).
    pub initial_flight_mode: InitialFlightMode,
    /// Sequência obrigatória pós-queda (`["disarm", "disconnect_lipo", "inspect"]`).
    pub post_crash_sequence: Vec<String>,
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
    /// Perfil de voo (`cruise`, `freestyle` ou `racing`).
    pub flight_profile: FpvFlightProfile,
    /// Peso total pronto para voo (*All-Up Weight*) em gramas (`> 0`).
    pub all_up_weight_grams: u32,
    /// Contagem de células em série (`S`) especificada para o conjunto (`1`, `2`, `3`, `4` ou `6`).
    pub battery_cells: u8,
    /// Constante de velocidade do motor em `KV`.
    pub motor_kv: u32,
    /// Razão empuxo-peso em milésimos (ex.: `2000` = `2.0:1`, `5000` = `5.0:1`, `10000` = `10.0:1`).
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
    /// Evidências de simulador, modo inicial e sequência pós-queda (Etapa 8).
    pub preflight_ops: PreflightAndPostCrash,
}

/// Identificador canônico de cada uma das 8 etapas do portão FPV (alinhado ao loop `hsLTY1YMqeM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FpvStageId {
    /// Etapa 1: Missão e Lista de Peças (BOM).
    #[serde(rename = "stage_1_mission_and_bom")]
    Stage1MissionAndBom,
    /// Etapa 2: Classe, Frame, Suportes e Ecossistema de Vídeo.
    #[serde(rename = "stage_2_frame_and_video")]
    Stage2FrameAndVideo,
    /// Etapa 3: Powertrain, KV × LiPo e Razão Empuxo-Peso (TWR).
    #[serde(rename = "stage_3_powertrain_and_thrust")]
    Stage3PowertrainAndThrust,
    /// Etapa 4: Fiação, Soldagem, Bancada, Continuidade e Smoke Stopper.
    #[serde(rename = "stage_4_bench_safety")]
    Stage4BenchSafety,
    /// Etapa 5: Betaflight/FC, ESC e Teste de Failsafe.
    #[serde(rename = "stage_5_firmware_and_failsafe")]
    Stage5FirmwareAndFailsafe,
    /// Etapa 6: EdgeTX, ExpressLRS (CRSF/AETR/paridade major).
    #[serde(rename = "stage_6_radio_link")]
    Stage6RadioLink,
    /// Etapa 7: Segurança e Telemetria LiPo.
    #[serde(rename = "stage_7_lipo_safety")]
    Stage7LipoSafety,
    /// Etapa 8: Pré-voo, Simulador, Regulatório e Sequência Pós-Queda.
    #[serde(rename = "stage_8_preflight_and_post_crash")]
    Stage8PreflightAndPostCrash,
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

/// Limites técnicos normativos de segurança LiPo (em milivolts).
pub const LIPO_MIN_SAFE_CELL_MV: u16 = 3_000;
pub const LIPO_MAX_SAFE_CELL_MV: u16 = 4_200;
pub const LIPO_LANDING_MIN_MV: u16 = 3_400;
pub const LIPO_LANDING_MAX_MV: u16 = 3_700;
pub const LIPO_STORAGE_MIN_MV: u16 = 3_750;
pub const LIPO_STORAGE_MAX_MV: u16 = 3_850;
pub const LIPO_MAX_CELL_DELTA_MV: u16 = 100;

/// Limites de razão empuxo-peso (em milésimos) e limiar regulatório de peso (em gramas).
pub const MIN_THRUST_TO_WEIGHT_CRUISE_MILLI: u32 = 2_000;
pub const MIN_THRUST_TO_WEIGHT_FREESTYLE_MILLI: u32 = 5_000;
pub const MIN_THRUST_TO_WEIGHT_RACING_MILLI: u32 = 10_000;
pub const REGULATORY_REGISTRATION_THRESHOLD_GRAMS: u32 = 250;
pub const MIN_ELRS_MAJOR_VERSION: u16 = 3;

/// Sequência canônica obrigatória pós-queda (Etapa 8).
pub const EXPECTED_POST_CRASH_SEQUENCE: [&str; 3] = ["disarm", "disconnect_lipo", "inspect"];

const ALL_STAGES: [FpvStageId; 8] = [
    FpvStageId::Stage1MissionAndBom,
    FpvStageId::Stage2FrameAndVideo,
    FpvStageId::Stage3PowertrainAndThrust,
    FpvStageId::Stage4BenchSafety,
    FpvStageId::Stage5FirmwareAndFailsafe,
    FpvStageId::Stage6RadioLink,
    FpvStageId::Stage7LipoSafety,
    FpvStageId::Stage8PreflightAndPostCrash,
];

const ALL_LOCKS: [SafetyLockId; 6] = [
    SafetyLockId::L1PropsLast,
    SafetyLockId::L2SmokeStopperFirstPower,
    SafetyLockId::L3VtxAntennaAttached,
    SafetyLockId::L4FailsafeVerified,
    SafetyLockId::L5LipoSafety,
    SafetyLockId::L6RegulatoryCompliance,
];

impl FpvAirframeClass {
    /// Retorna a contagem de células em série (`S`) esperada por padrão para a classe.
    pub const fn expected_battery_cells(self) -> u8 {
        match self {
            Self::TinyWhoop => 1,
            Self::Micro3Inch | Self::FiveInch4s => 4,
            Self::FiveInch6s | Self::Racing5Inch | Self::SevenInch6s => 6,
        }
    }

    /// Indica se a contagem de células (`S`) é compatível com a classe da aeronave.
    pub const fn supports_battery_cells(self, cells: u8) -> bool {
        self.kv_range_for_cells(cells).is_some()
    }

    /// Retorna a faixa normativa `(min_kv, max_kv)` para o par `(classe, células S)`.
    pub const fn kv_range_for_cells(self, cells: u8) -> Option<(u32, u32)> {
        match (self, cells) {
            (Self::TinyWhoop, 1) => Some((10_000, 30_000)),
            (Self::TinyWhoop, 2) => Some((6_000, 15_000)),
            (Self::Micro3Inch, 3) => Some((3_600, 5_500)),
            (Self::Micro3Inch, 4) => Some((3_000, 4_500)),
            (Self::Micro3Inch, 6) => Some((2_400, 3_200)),
            (Self::FiveInch4s, 4) => Some((2_300, 2_800)),
            (Self::FiveInch6s, 6) => Some((1_600, 2_100)),
            (Self::Racing5Inch, 4) => Some((2_300, 2_800)),
            (Self::Racing5Inch, 6) => Some((1_600, 2_100)),
            (Self::SevenInch6s, 6) => Some((1_100, 1_500)),
            _ => None,
        }
    }

    /// Retorna a faixa normativa `(min_kv, max_kv)` para a contagem de células padrão da classe.
    pub const fn kv_range(self) -> (u32, u32) {
        match self.kv_range_for_cells(self.expected_battery_cells()) {
            Some(range) => range,
            None => (0, 0),
        }
    }

    /// Indica se a classe corresponde a um frame estrutural de 5 polegadas.
    pub const fn is_five_inch(self) -> bool {
        matches!(
            self,
            Self::FiveInch6s | Self::FiveInch4s | Self::Racing5Inch
        )
    }

    /// Indica se a classe exige frame rígido estrutural (não-ductado) e suportes em TPU.
    pub const fn requires_structural_frame_and_tpu(self) -> bool {
        !matches!(self, Self::TinyWhoop)
    }
}

/// Realiza o parsing estrito F0.1 (`USF-CANON-1` + `deny_unknown_fields`) de um manifesto FPV.
///
/// Rejeita *fail-closed*:
/// - entrada vazia ou BOM UTF-8;
/// - chaves JSON duplicadas em qualquer nível de aninhamento;
/// - strings fora da forma normal Unicode NFC;
/// - números em ponto flutuante ou inteiros fora do intervalo seguro `±(2^53 - 1)`;
/// - campos desconhecidos ou obrigatórios ausentes.
pub fn parse_manifest_strict_json(raw: &str) -> Result<FpvBuildManifest, FpvGateError> {
    usf_contracts::canon::from_strict_json::<FpvBuildManifest>(raw).map_err(|err| {
        FpvGateError::StrictParse {
            detail: err.to_string(),
        }
    })
}

/// Lê um arquivo UTF-8 de manifesto FPV em disco e executa o parsing estrito F0.1.
pub fn parse_manifest_file(path: &std::path::Path) -> Result<FpvBuildManifest, FpvGateError> {
    let raw = std::fs::read_to_string(path).map_err(|source| FpvGateError::Io {
        path: path.display().to_string(),
        source,
    })?;
    parse_manifest_strict_json(&raw)
}

/// Avalia *fail-closed* todas as 8 etapas e 6 travas obrigatórias sobre um [`FpvBuildManifest`].
pub fn evaluate_manifest(manifest: &FpvBuildManifest) -> FpvGateVerdict {
    let mut violations: Vec<GateViolation> = Vec::new();

    evaluate_stage_1(manifest, &mut violations);
    evaluate_stage_2(manifest, &mut violations);
    evaluate_stage_3(manifest, &mut violations);
    evaluate_stage_4(manifest, &mut violations);
    evaluate_stage_5(manifest, &mut violations);
    evaluate_stage_6(manifest, &mut violations);
    evaluate_stage_7(manifest, &mut violations);
    evaluate_stage_8(manifest, &mut violations);

    let stages: Vec<StageOutcome> = ALL_STAGES
        .iter()
        .map(|&stage| {
            let codes: Vec<String> = violations
                .iter()
                .filter(|v| v.stage == stage)
                .map(|v| v.code.clone())
                .collect();
            StageOutcome {
                stage,
                passed: codes.is_empty(),
                violation_codes: codes,
            }
        })
        .collect();

    let safety_locks: Vec<SafetyLockOutcome> = ALL_LOCKS
        .iter()
        .map(|&lock| {
            let codes: Vec<String> = violations
                .iter()
                .filter(|v| v.lock == Some(lock))
                .map(|v| v.code.clone())
                .collect();
            SafetyLockOutcome {
                lock,
                passed: codes.is_empty(),
                violation_codes: codes,
            }
        })
        .collect();

    let all_stages_passed = stages.iter().all(|s| s.passed);
    let all_locks_passed = safety_locks.iter().all(|l| l.passed);
    let decision = if violations.is_empty() && all_stages_passed && all_locks_passed {
        FpvGateDecision::Approved
    } else {
        FpvGateDecision::Rejected
    };

    FpvGateVerdict {
        schema_version: FPV_GATE_SCHEMA_VERSION.to_string(),
        build_id: manifest.build_id.clone(),
        decision,
        stages,
        safety_locks,
        violations,
    }
}

fn push_violation(
    violations: &mut Vec<GateViolation>,
    code: &str,
    stage: FpvStageId,
    lock: Option<SafetyLockId>,
    message: impl Into<String>,
) {
    violations.push(GateViolation {
        code: code.to_string(),
        stage,
        lock,
        message: message.into(),
    });
}

fn evaluate_stage_1(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage1MissionAndBom;

    if manifest.schema_version != FPV_GATE_SCHEMA_VERSION {
        push_violation(
            violations,
            "FPV_SCHEMA_VERSION_MISMATCH",
            stage,
            None,
            format!(
                "Versão de esquema `{}` incompatível com `{FPV_GATE_SCHEMA_VERSION}`.",
                manifest.schema_version
            ),
        );
    }

    if manifest.build_id.trim().is_empty() {
        push_violation(
            violations,
            "FPV_BUILD_ID_EMPTY",
            stage,
            None,
            "Identificador `build_id` não pode ser vazio.",
        );
    }

    if manifest.all_up_weight_grams == 0 {
        push_violation(
            violations,
            "FPV_WEIGHT_OUT_OF_RANGE",
            stage,
            None,
            "Peso total `all_up_weight_grams` deve ser maior que zero.",
        );
    }
}

fn evaluate_stage_2(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage2FrameAndVideo;

    if manifest.vtx_system != manifest.goggles_system {
        push_violation(
            violations,
            "FPV_VIDEO_SYSTEM_MISMATCH",
            stage,
            None,
            format!(
                "Sistema de vídeo incompatível: VTX `{:?}` e óculos `{:?}` não são intercambiáveis.",
                manifest.vtx_system, manifest.goggles_system
            ),
        );
    }

    if manifest.airframe_class.is_five_inch()
        && manifest.frame_material == FrameMaterial::RigidPrintedPlastic
    {
        push_violation(
            violations,
            "FPV_RIGID_PLASTIC_5INCH_FRAME_FORBIDDEN",
            stage,
            None,
            "Frame estrutural de 5 polegadas não pode ser impresso em plástico rígido (risco de ressonância mecânica).",
        );
    } else if manifest.airframe_class.requires_structural_frame_and_tpu()
        && manifest.frame_material == FrameMaterial::RigidPrintedPlastic
    {
        push_violation(
            violations,
            "FPV_FRAME_STRUCTURAL_MATERIAL_FORBIDDEN",
            stage,
            None,
            format!(
                "Classe `{:?}` não admite frame estrutural em plástico rígido impresso.",
                manifest.airframe_class
            ),
        );
    }

    if manifest.airframe_class.requires_structural_frame_and_tpu()
        && manifest.mounts_material == MountMaterial::RigidPlastic
    {
        push_violation(
            violations,
            "FPV_MOUNTS_MATERIAL_MUST_BE_TPU",
            stage,
            None,
            "Suportes impressos em 3D (câmera/antena) devem utilizar TPU, nunca plástico rígido.",
        );
    }

    if !manifest.stages.mechanical_assembly_done {
        push_violation(
            violations,
            "FPV_STAGE2_MECHANICAL_INCOMPLETE",
            stage,
            None,
            "Etapa 2 (classe, frame, vídeo e montagem mecânica) não foi concluída.",
        );
    }
}

fn evaluate_stage_3(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage3PowertrainAndThrust;

    match manifest
        .airframe_class
        .kv_range_for_cells(manifest.battery_cells)
    {
        None => {
            push_violation(
                violations,
                "FPV_BATTERY_CELLS_MISMATCH",
                stage,
                None,
                format!(
                    "Contagem de células `{}`S incompatível com a classe `{:?}`.",
                    manifest.battery_cells, manifest.airframe_class
                ),
            );
        }
        Some((min_kv, max_kv)) => {
            if !(min_kv..=max_kv).contains(&manifest.motor_kv) {
                push_violation(
                    violations,
                    "FPV_MOTOR_KV_OUT_OF_RANGE",
                    stage,
                    None,
                    format!(
                        "Motor `{}KV` fora da faixa segura `{min_kv}..={max_kv}KV` para `{:?}` em `{}S`.",
                        manifest.motor_kv, manifest.airframe_class, manifest.battery_cells
                    ),
                );
            }
        }
    }

    let min_tw = if manifest.airframe_class == FpvAirframeClass::Racing5Inch
        || manifest.flight_profile == FpvFlightProfile::Racing
    {
        MIN_THRUST_TO_WEIGHT_RACING_MILLI
    } else {
        match manifest.flight_profile {
            FpvFlightProfile::Cruise => MIN_THRUST_TO_WEIGHT_CRUISE_MILLI,
            FpvFlightProfile::Freestyle => MIN_THRUST_TO_WEIGHT_FREESTYLE_MILLI,
            FpvFlightProfile::Racing => MIN_THRUST_TO_WEIGHT_RACING_MILLI,
        }
    };
    if manifest.thrust_to_weight_milli < min_tw {
        push_violation(
            violations,
            "FPV_THRUST_TO_WEIGHT_TOO_LOW",
            stage,
            None,
            format!(
                "Razão empuxo-peso `{}m` abaixo do mínimo `{min_tw}m` para classe `{:?}` / perfil `{:?}`.",
                manifest.thrust_to_weight_milli, manifest.airframe_class, manifest.flight_profile
            ),
        );
    }
}

fn evaluate_stage_4(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage4BenchSafety;

    if !manifest.stages.soldering_done {
        push_violation(
            violations,
            "FPV_STAGE4_SOLDERING_INCOMPLETE",
            stage,
            None,
            "Etapa 4 (fiação, soldagem e inspeção visual) não foi concluída.",
        );
    }

    if !manifest.bench_locks.props_removed_on_bench {
        push_violation(
            violations,
            "FPV_LOCK_L1_PROPS_ON_BENCH",
            stage,
            Some(SafetyLockId::L1PropsLast),
            "Trava L1 violada: hélices devem permanecer removidas durante toda a montagem e bancada.",
        );
    }

    if !manifest.bench_locks.continuity_short_beep_only {
        push_violation(
            violations,
            "FPV_LOCK_L2_CONTINUITY_NOT_VERIFIED",
            stage,
            Some(SafetyLockId::L2SmokeStopperFirstPower),
            "Trava L2 violada: teste de continuidade nos pads da bateria (apenas bip curto do capacitor) não foi confirmado.",
        );
    }

    if manifest.bench_locks.continuous_short_detected {
        push_violation(
            violations,
            "FPV_LOCK_L2_CONTINUOUS_SHORT_DETECTED",
            stage,
            Some(SafetyLockId::L2SmokeStopperFirstPower),
            "Trava L2 violada: curto-circuito contínuo detectado nos pads da bateria.",
        );
    }

    if !manifest.bench_locks.smoke_stopper_used {
        push_violation(
            violations,
            "FPV_LOCK_L2_SMOKE_STOPPER_MISSING",
            stage,
            Some(SafetyLockId::L2SmokeStopperFirstPower),
            "Trava L2 violada: a primeira energização deve ocorrer obrigatoriamente via smoke stopper.",
        );
    }

    if manifest.bench_locks.smoke_stopper_tripped {
        push_violation(
            violations,
            "FPV_LOCK_L2_SMOKE_STOPPER_TRIPPED",
            stage,
            Some(SafetyLockId::L2SmokeStopperFirstPower),
            "Trava L2 violada: o smoke stopper desarmou durante a primeira energização.",
        );
    }

    if !manifest.bench_locks.vtx_antenna_attached_before_power {
        push_violation(
            violations,
            "FPV_LOCK_L3_VTX_WITHOUT_ANTENNA",
            stage,
            Some(SafetyLockId::L3VtxAntennaAttached),
            "Trava L3 violada: nunca energizar o VTX sem antena conectada (risco de queima imediata de RF).",
        );
    }
}

fn evaluate_stage_5(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage5FirmwareAndFailsafe;

    if !manifest.stages.fc_and_esc_setup_done {
        push_violation(
            violations,
            "FPV_STAGE5_FC_ESC_SETUP_INCOMPLETE",
            stage,
            None,
            "Etapa 5 (configuração de Flight Controller, ESC e direção dos motores) não foi concluída.",
        );
    }

    if !manifest.bench_locks.props_removed_on_bench {
        push_violation(
            violations,
            "FPV_LOCK_L1_PROPS_ON_BENCH_MOTOR_TEST",
            stage,
            Some(SafetyLockId::L1PropsLast),
            "Trava L1 violada: nunca testar motores ou configurar ESC/Betaflight com hélices instaladas.",
        );
    }

    // Trava L4 — Teste de Failsafe obrigatório
    if !manifest.bench_locks.aux1_arm_configured {
        push_violation(
            violations,
            "FPV_LOCK_L4_AUX1_ARM_MISSING",
            stage,
            Some(SafetyLockId::L4FailsafeVerified),
            "Trava L4 violada: chave `AUX1` para armar/desarmar não foi configurada.",
        );
    }

    if !manifest.bench_locks.props_removed_on_bench {
        push_violation(
            violations,
            "FPV_LOCK_L4_FAILSAFE_WITH_PROPS",
            stage,
            Some(SafetyLockId::L4FailsafeVerified),
            "Trava L4 violada: o teste de failsafe exige hélices removidas em bancada.",
        );
    }

    if !manifest.bench_locks.tx_power_off_tested {
        push_violation(
            violations,
            "FPV_LOCK_L4_TX_POWER_OFF_NOT_TESTED",
            stage,
            Some(SafetyLockId::L4FailsafeVerified),
            "Trava L4 violada: teste de desligamento do rádio (failsafe) não foi executado.",
        );
    }

    if !manifest.bench_locks.all_motors_stopped_on_failsafe {
        push_violation(
            violations,
            "FPV_LOCK_L4_MOTORS_DID_NOT_STOP",
            stage,
            Some(SafetyLockId::L4FailsafeVerified),
            "Trava L4 violada: nem todos os motores pararam imediatamente ao acionar o failsafe.",
        );
    }
}

fn evaluate_stage_6(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage6RadioLink;

    if manifest.radio.protocol != RadioProtocol::Crsf {
        push_violation(
            violations,
            "FPV_STAGE6_RADIO_PROTOCOL_NOT_CRSF",
            stage,
            None,
            format!(
                "Protocolo de rádio `{:?}` rejeitado: exigido `CRSF` para enlace ExpressLRS/EdgeTX.",
                manifest.radio.protocol
            ),
        );
    }

    if manifest.radio.channel_order != ChannelOrder::Aetr {
        push_violation(
            violations,
            "FPV_STAGE6_CHANNEL_ORDER_NOT_AETR",
            stage,
            None,
            format!(
                "Ordem de canais `{:?}` rejeitada: exigido `AETR`.",
                manifest.radio.channel_order
            ),
        );
    }

    if manifest.radio.tx_major_version < MIN_ELRS_MAJOR_VERSION
        || manifest.radio.rx_major_version < MIN_ELRS_MAJOR_VERSION
        || manifest.radio.tx_major_version != manifest.radio.rx_major_version
    {
        push_violation(
            violations,
            "FPV_STAGE6_ELRS_MAJOR_MISMATCH",
            stage,
            None,
            format!(
                "Versão major incompatível entre TX (`{}.x`) e RX (`{}.x`): exigida paridade >= `{MIN_ELRS_MAJOR_VERSION}.x`.",
                manifest.radio.tx_major_version, manifest.radio.rx_major_version
            ),
        );
    }
}

fn evaluate_stage_7(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage7LipoSafety;

    // Trava L5 — Segurança e faixas de telemetria LiPo
    let lipo = &manifest.lipo_telemetry;

    if lipo.cell_count == 0 || lipo.cell_count != manifest.battery_cells {
        push_violation(
            violations,
            "FPV_LOCK_L5_LIPO_CELL_COUNT_MISMATCH",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            format!(
                "Trava L5 violada: contagem de células LiPo `{}S` incompatível com a bateria declarada `{}S`.",
                lipo.cell_count, manifest.battery_cells
            ),
        );
    }

    if !(LIPO_MIN_SAFE_CELL_MV..=LIPO_MAX_SAFE_CELL_MV).contains(&lipo.current_cell_voltage_mv) {
        push_violation(
            violations,
            "FPV_LOCK_L5_CURRENT_CELL_VOLTAGE_OUT_OF_RANGE",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            format!(
                "Trava L5 violada: tensão atual `{} mV/célula` fora da faixa segura `{LIPO_MIN_SAFE_CELL_MV}..={LIPO_MAX_SAFE_CELL_MV} mV`.",
                lipo.current_cell_voltage_mv
            ),
        );
    }

    if lipo.min_cell_voltage_mv < LIPO_MIN_SAFE_CELL_MV
        || lipo.min_cell_voltage_mv > lipo.current_cell_voltage_mv
    {
        push_violation(
            violations,
            "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            format!(
                "Trava L5 violada: tensão mínima `{} mV/célula` abaixo de `{LIPO_MIN_SAFE_CELL_MV} mV` ou incoerente com a tensão atual `{} mV`.",
                lipo.min_cell_voltage_mv, lipo.current_cell_voltage_mv
            ),
        );
    }

    if !(LIPO_LANDING_MIN_MV..=LIPO_LANDING_MAX_MV).contains(&lipo.landing_cell_voltage_mv) {
        push_violation(
            violations,
            "FPV_LOCK_L5_LANDING_VOLTAGE_OUT_OF_RANGE",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            format!(
                "Trava L5 violada: tensão de pouso `{} mV/célula` fora da faixa `{LIPO_LANDING_MIN_MV}..={LIPO_LANDING_MAX_MV} mV` (~3.5 V/célula).",
                lipo.landing_cell_voltage_mv
            ),
        );
    }

    if !(LIPO_STORAGE_MIN_MV..=LIPO_STORAGE_MAX_MV).contains(&lipo.storage_cell_voltage_mv) {
        push_violation(
            violations,
            "FPV_LOCK_L5_STORAGE_VOLTAGE_OUT_OF_RANGE",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            format!(
                "Trava L5 violada: tensão de armazenamento `{} mV/célula` fora da faixa `{LIPO_STORAGE_MIN_MV}..={LIPO_STORAGE_MAX_MV} mV` (~3.8 V/célula).",
                lipo.storage_cell_voltage_mv
            ),
        );
    }

    if lipo.max_cell_delta_mv > LIPO_MAX_CELL_DELTA_MV {
        push_violation(
            violations,
            "FPV_LOCK_L5_CELL_IMBALANCE_TOO_HIGH",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            format!(
                "Trava L5 violada: desbalanceamento `{} mV` excede o limite de `{LIPO_MAX_CELL_DELTA_MV} mV`.",
                lipo.max_cell_delta_mv
            ),
        );
    }

    if !lipo.balanced_charging_verified {
        push_violation(
            violations,
            "FPV_LOCK_L5_UNBALANCED_CHARGING",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            "Trava L5 violada: carga balanceada obrigatória não confirmada.",
        );
    }

    if !lipo.fireproof_bag_or_surface_used {
        push_violation(
            violations,
            "FPV_LOCK_L5_NO_FIREPROOF_CONTAINMENT",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            "Trava L5 violada: bolsa ou superfície antichama obrigatória não confirmada.",
        );
    }

    if !lipo.no_swelling_or_damage {
        push_violation(
            violations,
            "FPV_LOCK_L5_DAMAGED_BATTERY",
            stage,
            Some(SafetyLockId::L5LipoSafety),
            "Trava L5 violada: bateria apresenta inchaço ou dano físico.",
        );
    }
}

fn evaluate_stage_8(manifest: &FpvBuildManifest, violations: &mut Vec<GateViolation>) {
    let stage = FpvStageId::Stage8PreflightAndPostCrash;
    let had_prior_violation = !violations.is_empty();

    if !manifest.bench_locks.props_installed_only_at_field {
        push_violation(
            violations,
            "FPV_LOCK_L1_PROPS_NOT_LAST",
            stage,
            Some(SafetyLockId::L1PropsLast),
            "Trava L1 violada: instalação final das hélices deve ocorrer exclusivamente em campo.",
        );
    }

    if !manifest.regulatory.local_rules_verified {
        push_violation(
            violations,
            "FPV_LOCK_L6_LOCAL_RULES_UNVERIFIED",
            stage,
            Some(SafetyLockId::L6RegulatoryCompliance),
            "Trava L6 violada: regras locais de operação aérea não foram verificadas.",
        );
    }

    if manifest.all_up_weight_grams > REGULATORY_REGISTRATION_THRESHOLD_GRAMS {
        let has_valid_id = manifest
            .regulatory
            .registration_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty());
        if !manifest.regulatory.aircraft_registered || !has_valid_id {
            push_violation(
                violations,
                "FPV_LOCK_L6_REGISTRATION_REQUIRED",
                stage,
                Some(SafetyLockId::L6RegulatoryCompliance),
                format!(
                    "Trava L6 violada: aeronave com `{} g` (> `{REGULATORY_REGISTRATION_THRESHOLD_GRAMS} g`) exige registro regulatório e `registration_id` preenchido.",
                    manifest.all_up_weight_grams
                ),
            );
        }
    }

    if manifest.regulatory.fpv_goggles_used && !manifest.regulatory.visual_observer_assigned {
        push_violation(
            violations,
            "FPV_LOCK_L6_VISUAL_OBSERVER_REQUIRED",
            stage,
            Some(SafetyLockId::L6RegulatoryCompliance),
            "Trava L6 violada: voo com óculos FPV exige observador visual designado independentemente do peso.",
        );
    }

    if manifest.preflight_ops.simulator_hours_completed == 0 {
        push_violation(
            violations,
            "FPV_STAGE8_SIMULATOR_HOURS_REQUIRED",
            stage,
            None,
            "Etapa 8 violada: treino pré-voo em simulador (`simulator_hours_completed > 0`) é obrigatório.",
        );
    }

    if manifest.preflight_ops.initial_flight_mode != InitialFlightMode::Angle {
        push_violation(
            violations,
            "FPV_STAGE8_INITIAL_FLIGHT_MODE_NOT_ANGLE",
            stage,
            None,
            format!(
                "Etapa 8 violada: primeiro voo exige modo inicial `angle` (informado `{:?}`).",
                manifest.preflight_ops.initial_flight_mode
            ),
        );
    }

    let post_crash_valid = manifest.preflight_ops.post_crash_sequence.len()
        == EXPECTED_POST_CRASH_SEQUENCE.len()
        && manifest
            .preflight_ops
            .post_crash_sequence
            .iter()
            .zip(EXPECTED_POST_CRASH_SEQUENCE.iter())
            .all(|(actual, expected)| actual == expected);
    if !post_crash_valid {
        push_violation(
            violations,
            "FPV_STAGE8_POST_CRASH_SEQUENCE_INVALID",
            stage,
            None,
            format!(
                "Etapa 8 violada: sequência pós-queda obrigatória é `[\"disarm\", \"disconnect_lipo\", \"inspect\"]` (informado `{:?}`).",
                manifest.preflight_ops.post_crash_sequence
            ),
        );
    }

    if had_prior_violation {
        push_violation(
            violations,
            "FPV_STAGE8_PRIOR_STAGE_FAILED",
            stage,
            None,
            "Etapa 8 bloqueada (fail-closed): uma ou mais etapas anteriores (1–7) foram reprovadas.",
        );
    }
}

// ============================================================================
// Contratos públicos de auditoria Betaflight `diff all` & EdgeTX/ExpressLRS
// ============================================================================

/// Constantes normativas para diretivas `Betaflight diff all`.
///
/// Códigos de regra normativos de auditoria Betaflight para ARM e VBAT:
/// - `BF_AUX_ARM_AUX1`: ausência de modo `ARM` ativo em `AUX1` (`aux_channel == 0`).
/// - `BF_AUX_ARM_MULTIPLE_SLOTS`: mais de um slot `aux` ativo atribuído ao modo `ARM` (`mode_id == 0`).
/// - `BF_AUX_ARM_INVERTED_LOGIC`: modo `ARM` configurado com lógica invertida (`dir != 0`).
/// - `BF_AUX_ARM_ALWAYS_ARMED`: faixa PWM de `ARM` sem margem desarmada obrigatória (cobrindo simultaneamente `1000 µs` e `2000 µs` ou fora de `range_start >= 1300 || range_end <= 1700`).
/// - `BF_VBAT_CELL_LIMITS`: limites `vbat_min_cell_voltage` (`300..=380`, i.e., `3.0–3.8 V`) ou `vbat_warning_cell_voltage` (`330..=390`, i.e., `3.3–3.9 V`, e `>= min`) inválidos ou malformados.
pub const BETAFLIGHT_SERIAL_RX_FUNCTION_BIT: i64 = 64;
pub const BETAFLIGHT_MODE_ARM_ID: i64 = 0;
pub const BETAFLIGHT_MODE_ANGLE_ID: i64 = 1;
pub const BETAFLIGHT_AUX1_CHANNEL_INDEX: i64 = 0;
pub const BETAFLIGHT_AUX_MIN_US: i64 = 900;
pub const BETAFLIGHT_AUX_MAX_US: i64 = 2_100;
pub const BETAFLIGHT_ARM_DISARMED_LOW_US: i64 = 1_000;
pub const BETAFLIGHT_ARM_DISARMED_HIGH_US: i64 = 2_000;
pub const BETAFLIGHT_ARM_MARGIN_MIN_START_US: i64 = 1_300;
pub const BETAFLIGHT_ARM_MARGIN_MAX_END_US: i64 = 1_700;
pub const BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS: i64 = 300;
pub const BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS: i64 = 380;
pub const BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS: i64 = 330;
pub const BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS: i64 = 390;

/// Códigos de erro *fail-closed* para parsing estrito F0.1 de Betaflight e EdgeTX/ExpressLRS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditErrorCode {
    /// Linha ou diretiva malformada no backup `Betaflight diff all` (ou violação F0.1).
    BfParseError,
    /// Chave JSON duplicada ou colisão *case-insensitive* no perfil `EdgeTX`/`ExpressLRS`.
    ElrsDuplicateKey,
    /// Violação de parsing estrito F0.1 no perfil JSON `EdgeTX`/`ExpressLRS` (BOM, float, não-NFC, campo desconhecido).
    ElrsStrictParseError,
    /// Erro de leitura de arquivo de entrada em disco.
    IoError,
}

impl AuditErrorCode {
    /// Retorna o identificador canônico em `SCREAMING_SNAKE_CASE`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BfParseError => "BF_PARSE_ERROR",
            Self::ElrsDuplicateKey => "ELRS_DUPLICATE_KEY",
            Self::ElrsStrictParseError => "ELRS_STRICT_PARSE_ERROR",
            Self::IoError => "IO_ERROR",
        }
    }
}

impl fmt::Display for AuditErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Erro estruturado *fail-closed* emitido durante o parsing ou auditoria de voo.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("FAIL_CLOSED [{code}]: {message}")]
pub struct FlightAuditError {
    pub code: AuditErrorCode,
    pub message: String,
}

impl FlightAuditError {
    /// Cria um novo erro estruturado com código normativo e mensagem em `pt-BR`.
    #[must_use]
    pub fn new(code: AuditErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Severidade de cada achado determinístico emitido pelo auditor de voo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditSeverity {
    Error,
    Warning,
}

/// Achado individual determinístico produzido durante a auditoria de voo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditFinding {
    pub rule_id: String,
    pub scope: String,
    pub severity: AuditSeverity,
    pub message: String,
    pub expected: String,
    pub observed: String,
}

/// Política normativa para auditoria de backups `Betaflight diff all` (Etapa 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BetaflightDiffPolicy {
    #[serde(default = "default_true")]
    pub require_rx_serial_feature: bool,
    #[serde(default = "default_true")]
    pub require_serial_rx_uart: bool,
    #[serde(default = "default_serialrx_provider")]
    pub expected_serialrx_provider: String,
    #[serde(default = "default_motor_pwm_protocol")]
    pub expected_motor_pwm_protocol: String,
    #[serde(default = "default_true")]
    pub require_dshot_bidir: bool,
    #[serde(default = "default_true")]
    pub dshot_bidir_supported: bool,
    #[serde(default = "default_channel_map")]
    pub expected_channel_map: String,
    #[serde(default = "default_true")]
    pub require_arm_on_aux1: bool,
    #[serde(default = "default_true")]
    pub require_angle_mode: bool,
    #[serde(default = "default_failsafe_procedure")]
    pub expected_failsafe_procedure: String,
    #[serde(default = "default_true")]
    pub require_props_off_failsafe_test: bool,
}

const fn default_true() -> bool {
    true
}

fn default_serialrx_provider() -> String {
    "CRSF".to_string()
}

fn default_motor_pwm_protocol() -> String {
    "DSHOT600".to_string()
}

fn default_channel_map() -> String {
    "AETR1234".to_string()
}

fn default_failsafe_procedure() -> String {
    "DROP".to_string()
}

impl Default for BetaflightDiffPolicy {
    fn default() -> Self {
        Self {
            require_rx_serial_feature: true,
            require_serial_rx_uart: true,
            expected_serialrx_provider: default_serialrx_provider(),
            expected_motor_pwm_protocol: default_motor_pwm_protocol(),
            require_dshot_bidir: true,
            dshot_bidir_supported: true,
            expected_channel_map: default_channel_map(),
            require_arm_on_aux1: true,
            require_angle_mode: true,
            expected_failsafe_procedure: default_failsafe_procedure(),
            require_props_off_failsafe_test: true,
        }
    }
}

/// Política normativa para auditoria de perfis `EdgeTX`/`ExpressLRS` (Etapa 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElrsRadioPolicy {
    #[serde(default = "default_internal_rf")]
    pub expected_internal_rf: String,
    #[serde(default = "default_channel_order")]
    pub expected_channel_order: String,
    #[serde(default = "default_true")]
    pub require_matching_major_version: bool,
    #[serde(default = "default_min_major_version")]
    pub min_major_version: u8,
    #[serde(default = "default_true")]
    pub require_binding_phrase: bool,
    #[serde(default = "default_min_packet_rate_hz")]
    pub min_packet_rate_hz: i64,
    #[serde(default = "default_max_packet_rate_hz")]
    pub max_packet_rate_hz: i64,
    #[serde(default = "default_true")]
    pub require_aux1_all_packets: bool,
}

fn default_internal_rf() -> String {
    "CRSF".to_string()
}

fn default_channel_order() -> String {
    "AETR".to_string()
}

const fn default_min_major_version() -> u8 {
    MIN_ELRS_MAJOR_VERSION as u8
}

const fn default_min_packet_rate_hz() -> i64 {
    50
}

const fn default_max_packet_rate_hz() -> i64 {
    1_000
}

impl Default for ElrsRadioPolicy {
    fn default() -> Self {
        Self {
            expected_internal_rf: default_internal_rf(),
            expected_channel_order: default_channel_order(),
            require_matching_major_version: true,
            min_major_version: default_min_major_version(),
            require_binding_phrase: true,
            min_packet_rate_hz: default_min_packet_rate_hz(),
            max_packet_rate_hz: default_max_packet_rate_hz(),
            require_aux1_all_packets: true,
        }
    }
}

/// Entrada de porta serial extraída da diretiva `serial` do Betaflight (*last-write-wins* por `uart_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialPortConfig {
    pub uart_id: i64,
    pub function_mask: i64,
    pub msp_baud: i64,
    pub gps_baud: i64,
    pub telemetry_baud: i64,
    pub blackbox_baud: i64,
}

impl SerialPortConfig {
    /// Retorna `true` se o bit de Serial RX (`64`) estiver habilitado.
    #[must_use]
    pub const fn has_serial_rx(self) -> bool {
        (self.function_mask & BETAFLIGHT_SERIAL_RX_FUNCTION_BIT) != 0
    }
}

/// Regra de modo auxiliar extraída da diretiva `aux` do Betaflight (*last-write-wins* por `slot_index`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuxRule {
    pub slot_index: i64,
    pub mode_id: i64,
    pub aux_channel: i64,
    pub range_start: i64,
    pub range_end: i64,
    /// Indicador de inversão de lógica do slot `aux` no Betaflight (`0` = normal, `1` = invertida).
    #[serde(default)]
    pub dir: i64,
}

impl AuxRule {
    /// Retorna `true` se a faixa PWM for válida e não vazia (`900 <= start < end <= 2100`).
    #[must_use]
    pub const fn is_active(self) -> bool {
        self.range_start >= BETAFLIGHT_AUX_MIN_US
            && self.range_start < self.range_end
            && self.range_end <= BETAFLIGHT_AUX_MAX_US
    }

    /// Retorna `true` se a faixa PWM preserva margem desarmada obrigatória:
    /// não cobre simultaneamente `1000 µs` e `2000 µs` (nem `900..2100`) e exige
    /// `range_start >= 1300` ou `range_end <= 1700`.
    #[must_use]
    pub const fn has_disarmed_margin(self) -> bool {
        self.is_active()
            && !(self.range_start <= BETAFLIGHT_AUX_MIN_US
                && self.range_end >= BETAFLIGHT_AUX_MAX_US)
            && !(self.range_start <= BETAFLIGHT_ARM_DISARMED_LOW_US
                && self.range_end >= BETAFLIGHT_ARM_DISARMED_HIGH_US)
            && (self.range_start >= BETAFLIGHT_ARM_MARGIN_MIN_START_US
                || self.range_end <= BETAFLIGHT_ARM_MARGIN_MAX_END_US)
    }
}

/// Representação determinística e imutável de um backup `Betaflight diff all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedBetaflightDiff {
    pub features_enabled: Vec<String>,
    pub features_disabled: Vec<String>,
    pub serial_ports: Vec<SerialPortConfig>,
    pub channel_map: Option<String>,
    pub aux_rules: Vec<AuxRule>,
    pub settings: BTreeMap<String, String>,
    pub props_off_failsafe_marker: bool,
}

/// Contrato de entrada para auditoria de um backup `Betaflight diff all` (Etapa 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BetaflightAuditInput {
    pub diff_text: String,
    #[serde(default)]
    pub policy: BetaflightDiffPolicy,
    #[serde(default)]
    pub props_off_failsafe_verified: Option<bool>,
}

/// Contrato de entrada sanitizado para perfil `EdgeTX`/`ExpressLRS` (Etapa 6) sem segredos em texto claro.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElrsProfileInput {
    #[serde(default)]
    pub internal_rf: Option<String>,
    #[serde(default)]
    pub channel_order: Option<String>,
    #[serde(default)]
    pub tx_version: Option<String>,
    #[serde(default)]
    pub rx_version: Option<String>,
    #[serde(default)]
    pub binding_phrase_sha256: Option<String>,
    #[serde(default)]
    pub binding_phrase_configured: bool,
    #[serde(default)]
    pub packet_rate_hz: Option<i64>,
    #[serde(default)]
    pub aux1_in_all_packets: Option<bool>,
    #[serde(default)]
    pub plaintext_secret_detected: bool,
}

/// Resumo determinístico da auditoria Betaflight (Etapa 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BetaflightSummary {
    pub rx_serial_enabled: bool,
    pub serial_rx_uarts: Vec<i64>,
    pub serialrx_provider: Option<String>,
    pub motor_pwm_protocol: Option<String>,
    pub dshot_bidir: Option<String>,
    pub channel_map: Option<String>,
    pub arm_on_aux1: bool,
    pub angle_mode_configured: bool,
    pub failsafe_procedure: Option<String>,
    pub props_off_failsafe_verified: bool,
}

/// Resumo determinístico da auditoria EdgeTX/ExpressLRS (Etapa 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElrsSummary {
    pub internal_rf: Option<String>,
    pub channel_order: Option<String>,
    pub tx_version: Option<String>,
    pub rx_version: Option<String>,
    pub major_version_match: bool,
    pub binding_phrase_configured: bool,
    pub binding_phrase_hash_valid: bool,
    pub plaintext_secret_detected: bool,
    pub packet_rate_hz: Option<i64>,
    pub aux1_in_all_packets: Option<bool>,
}

/// Resultado consolidado da auditoria determinística de voo e enlace de rádio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlightConfigAuditResult {
    pub passed: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub failed_rule_ids: Vec<String>,
    pub findings: Vec<AuditFinding>,
    pub betaflight_summary: BetaflightSummary,
    pub elrs_summary: ElrsSummary,
}
