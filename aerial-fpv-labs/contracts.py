"""Contratos fechados e imutáveis para validação das 8 etapas e 6 travas FPV."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class DroneClass(str, Enum):
    """Classificação fechada de plataforma aérea FPV."""

    TINY_WHOOP = "tiny_whoop"
    MICRO_3_INCH = "micro_3_inch"
    FREESTYLE_5_INCH = "freestyle_5_inch"
    RACING_5_INCH = "racing_5_inch"
    LONG_RANGE_7_INCH = "long_range_7_inch"


class FrameGeometry(str, Enum):
    """Geometria estrutural fechada do frame FPV."""

    TRUE_X = "true_x"
    SQUISHED_X = "squished_x"
    DEADCAT = "deadcat"
    H_FRAME = "h_frame"
    WHOOP_DUCTED = "whoop_ducted"


class VideoEcosystem(str, Enum):
    """Ecossistema fechado de transmissão e recepção de vídeo FPV."""

    ANALOG = "analog"
    DJI_O4 = "dji_o4"
    WALKSNAIL = "walksnail"
    HDZERO = "hdzero"


class MaterialType(str, Enum):
    """Material estrutural ou de suporte impresso em 3D."""

    CARBON_FIBER = "carbon_fiber"
    TPU = "tpu"
    PLA = "pla"
    ABS = "abs"
    PETG = "petg"
    NYLON_PA = "nylon_pa"
    POLYCARBONATE = "polycarbonate"


class PipelineStage(str, Enum):
    """As 8 etapas canônicas de construção, bancada e operação de voo FPV."""

    STAGE_1_MISSION_AND_BOM = "stage_1_mission_and_bom"
    STAGE_2_FRAME_AND_VIDEO = "stage_2_frame_and_video"
    STAGE_3_POWERTRAIN_AND_THRUST = "stage_3_powertrain_and_thrust"
    STAGE_4_BENCH_SAFETY = "stage_4_bench_safety"
    STAGE_5_FIRMWARE_AND_FAILSAFE = "stage_5_firmware_and_failsafe"
    STAGE_6_RADIO_LINK = "stage_6_radio_link"
    STAGE_7_LIPO_AND_PREFLIGHT = "stage_7_lipo_and_preflight"
    STAGE_8_FLIGHT_AND_POST_CRASH = "stage_8_flight_and_post_crash"


class SafetyLockId(str, Enum):
    """As 6 travas obrigatórias de segurança em bancada e campo."""

    PROPS_OFF_BENCH = "LOCK_01_PROPS_OFF_BENCH"
    SMOKE_STOPPER_FIRST_POWER = "LOCK_02_SMOKE_STOPPER_FIRST_POWER"
    VTX_ANTENNA_ATTACHED = "LOCK_03_VTX_ANTENNA_ATTACHED"
    FAILSAFE_BENCH_VERIFIED = "LOCK_04_FAILSAFE_BENCH_VERIFIED"
    LIPO_SAFETY_ENVELOPE = "LOCK_05_LIPO_SAFETY_ENVELOPE"
    REGULATORY_AND_SPOTTER = "LOCK_06_REGULATORY_AND_SPOTTER"


class FlightMode(str, Enum):
    """Modo de voo inicial configurado na controladora de voo."""

    ANGLE = "angle"
    HORIZON = "horizon"
    ACRO = "acro"


class ContinuityStatus(str, Enum):
    """Resultado fechado do teste de continuidade com multímetro nos pads da bateria."""

    SHORT_BEEP_CAPACITOR_ONLY = "short_beep_capacitor_only"
    CONTINUOUS_SHORT = "continuous_short"
    NOT_CHECKED = "not_checked"


@dataclass(frozen=True, slots=True)
class SafetyViolation:
    """Violação determinística de invariante ou trava de segurança FPV."""

    stage: PipelineStage
    code: str
    message: str
    lock_id: SafetyLockId | None = None


class FpvSafetyError(Exception):
    """Exceção fail-closed disparada em erro de contrato, schema ou segurança FPV."""

    def __init__(
        self,
        message: str,
        *,
        stage: PipelineStage | None = None,
        lock_id: SafetyLockId | None = None,
        violations: tuple[SafetyViolation, ...] = (),
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.lock_id = lock_id
        self.violations = violations


@dataclass(frozen=True, slots=True)
class BomSpec:
    """Especificação das Etapas 1–2: lista completa de peças, frame e ecossistema de vídeo."""

    drone_class: DroneClass
    frame_size_inches: float
    frame_geometry: FrameGeometry
    frame_material: MaterialType
    mount_material: MaterialType
    motor_count: int
    cw_prop_count: int
    ccw_prop_count: int
    has_esc_4in1: bool
    has_flight_controller: bool
    has_camera: bool
    has_vtx: bool
    has_elrs_receiver: bool
    has_lipo_battery: bool
    camera_ecosystem: VideoEcosystem
    vtx_ecosystem: VideoEcosystem
    goggles_ecosystem: VideoEcosystem
    mechanical_assembly_done: bool


@dataclass(frozen=True, slots=True)
class PowertrainSpec:
    """Especificação da Etapa 3: acoplamento KV × células LiPo e razão empuxo-peso."""

    motor_kv: int
    lipo_cells: int
    all_up_weight_grams: float
    max_thrust_per_motor_grams: float


@dataclass(frozen=True, slots=True)
class BenchSafetySpec:
    """Especificação da Etapa 4: travas obrigatórias de bancada e 1ª energização."""

    continuity_status: ContinuityStatus
    low_esr_capacitor_voltage: int
    smoke_stopper_used: bool
    props_installed: bool
    props_installed_only_at_field: bool
    soldering_done: bool
    smoke_stopper_tripped: bool
    vtx_antenna_connected: bool
    vtx_powered: bool


@dataclass(frozen=True, slots=True)
class FirmwareSpec:
    """Especificação da Etapa 5: checklist mínimo de firmware e failsafe em bancada."""

    rx_protocol: str
    arm_channel: str
    esc_protocol: str
    failsafe_tested_props_off: bool
    failsafe_motors_stopped: bool
    diff_all_backup_saved: bool


@dataclass(frozen=True, slots=True)
class RadioSpec:
    """Especificação da Etapa 6: ordem de canais e paridade de versão major ELRS."""

    channel_order: str
    elrs_tx_version: str
    elrs_rx_version: str


@dataclass(frozen=True, slots=True)
class LipoAndPreflightSpec:
    """Especificação da Etapa 7: envelope seguro de LiPo e pré-voo em simulador."""

    min_cell_voltage: float
    landing_cell_voltage: float
    storage_cell_voltage: float
    balanced_charge_in_lipo_bag: bool
    simulator_hours_completed: float
    no_swelling_or_damage: bool
    max_cell_delta_mv: int


@dataclass(frozen=True, slots=True)
class FlightAndPostCrashSpec:
    """Especificação da Etapa 8: operação de voo, observador/registro e pós-queda."""

    initial_flight_mode: FlightMode
    visual_observer_present: bool
    aircraft_registered: bool
    post_crash_sequence: tuple[str, ...]
    fpv_goggles_used: bool
    local_rules_verified: bool


@dataclass(frozen=True, slots=True)
class FpvBuildManifest:
    """Manifesto completo e fechado de construção e voo FPV (8 etapas)."""

    build_name: str
    bom: BomSpec
    powertrain: PowertrainSpec
    bench: BenchSafetySpec
    firmware: FirmwareSpec
    radio: RadioSpec
    lipo_preflight: LipoAndPreflightSpec
    flight_ops: FlightAndPostCrashSpec


@dataclass(frozen=True, slots=True)
class StageResult:
    """Resultado determinístico de validação de uma etapa do pipeline FPV."""

    stage: PipelineStage
    passed: bool
    violations: tuple[SafetyViolation, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class ValidationReport:
    """Relatório agregado e determinístico das 8 etapas de validação FPV."""

    build_name: str
    passed: bool
    stages: tuple[StageResult, ...]
    violations: tuple[SafetyViolation, ...]
    thrust_to_weight_ratio: float
