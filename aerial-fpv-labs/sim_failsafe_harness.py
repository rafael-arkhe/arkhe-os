"""Contratos e harness headless (CPU-only) de simulação de failsafe aéreo.

Alinhado aos estágios temporais do watchdog Arkhe:
- 10 ms: supervisão determinística do laço de segurança;
- 500 ms: corte ativo de motores em perda de enlace RC ou falha crítica;
- 2000 ms (2 s): desenergização certificada em modo fail-closed.

Fronteira de não-duplicação: simula exclusivamente dinâmica simplificada de
multirotor (empuxo normalizado, atitude em modo Angle, tensão LiPo por célula
e heartbeat CRSF/MAVLink), sem dependência de URDF 33-DOF, EtherCAT ou
pipelines do humanoide Arkhe.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

DEFAULT_SUPERVISION_PERIOD_MS: int = 10
DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS: int = 500
DEFAULT_CERTIFIED_DEENERGIZE_DEADLINE_MS: int = 2000

DEFAULT_LIPO_LANDING_ALERT_V: float = 3.5
DEFAULT_LIPO_REARM_LOCKOUT_V: float = 3.0

STACK_SCHEMA_VERSION: str = "1.0.0"

CANONICAL_OPEN_SOURCE_REPOS: tuple[str, ...] = (
    "betaflight",
    "inav",
    "ardupilot",
    "PX4-Autopilot",
    "bluejay",
    "AM32",
    "ExpressLRS",
    "edgetx",
    "betaflight-app",
    "ExpressLRS-Configurator",
    "betaflight-tx-lua-scripts",
    "OpenIPC/firmware",
    "crazyflie-firmware",
    "gym-pybullet-drones",
    "flightmare",
    "aerial_gym_simulator",
)

REQUIRED_REPO_FIELDS: tuple[str, ...] = (
    "id",
    "repository",
    "category",
    "role",
    "license",
    "recommended_version",
    "telemetry_interfaces",
    "compatible_with",
)

VALID_REPO_CATEGORIES: frozenset[str] = frozenset(
    {
        "flight_controller",
        "esc_firmware",
        "radio_link",
        "setup_and_video",
        "simulation_and_research",
    }
)


class LinkProtocol(str, Enum):
    """Protocolos de heartbeat suportados pelo enlace de rádio/telemetria."""

    CRSF = "CRSF"
    MAVLINK = "MAVLink"


class WatchdogStage(str, Enum):
    """Estágios temporais do watchdog fail-closed de segurança aérea."""

    SUPERVISION = "SUPERVISION"
    ACTIVE_CUTOFF = "ACTIVE_CUTOFF"
    CERTIFIED_DEENERGIZED = "CERTIFIED_DEENERGIZED"


class ArmingState(str, Enum):
    """Estados determinísticos de armamento dos motores."""

    DISARMED = "DISARMED"
    ARMED = "ARMED"
    LOCKED_OUT = "LOCKED_OUT"


class FailsafeReason(str, Enum):
    """Motivos canônicos de bloqueio ou intervenção do watchdog."""

    NONE = "NONE"
    RC_LOSS = "RC_LOSS"
    LIPO_LANDING_ALERT = "LIPO_LANDING_ALERT"
    LIPO_REARM_LOCKOUT = "LIPO_REARM_LOCKOUT"
    BENCH_PROPS_INSTALLED = "BENCH_PROPS_INSTALLED"
    NO_HEARTBEAT_ON_ARM = "NO_HEARTBEAT_ON_ARM"


@dataclass(frozen=True)
class FailsafeWatchdogContract:
    """Contrato temporal canônico do watchdog Arkhe para veículos aéreos."""

    supervision_period_ms: int = DEFAULT_SUPERVISION_PERIOD_MS
    active_cutoff_deadline_ms: int = DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS
    certified_deenergize_deadline_ms: int = DEFAULT_CERTIFIED_DEENERGIZE_DEADLINE_MS

    def __post_init__(self) -> None:
        if self.supervision_period_ms <= 0:
            raise ValueError("supervision_period_ms deve ser positivo (> 0 ms).")
        if self.active_cutoff_deadline_ms < self.supervision_period_ms:
            raise ValueError("active_cutoff_deadline_ms deve ser >= supervision_period_ms.")
        if self.active_cutoff_deadline_ms > DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS:
            raise ValueError(
                f"active_cutoff_deadline_ms excede o limite de {DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS} ms."
            )
        if self.certified_deenergize_deadline_ms <= self.active_cutoff_deadline_ms:
            raise ValueError(
                "certified_deenergize_deadline_ms deve ser > active_cutoff_deadline_ms."
            )
        if self.certified_deenergize_deadline_ms > DEFAULT_CERTIFIED_DEENERGIZE_DEADLINE_MS:
            raise ValueError(
                "certified_deenergize_deadline_ms excede o limite de "
                f"{DEFAULT_CERTIFIED_DEENERGIZE_DEADLINE_MS} ms."
            )


@dataclass(frozen=True)
class BatteryPolicy:
    """Limiares de segurança LiPo por célula (alerta de pouso e bloqueio de re-armamento)."""

    landing_alert_cell_v: float = DEFAULT_LIPO_LANDING_ALERT_V
    rearm_lockout_cell_v: float = DEFAULT_LIPO_REARM_LOCKOUT_V
    sag_coeff_v: float = 0.25

    def __post_init__(self) -> None:
        if self.rearm_lockout_cell_v <= 0.0:
            raise ValueError("rearm_lockout_cell_v deve ser positivo.")
        if self.landing_alert_cell_v <= self.rearm_lockout_cell_v:
            raise ValueError("landing_alert_cell_v deve ser > rearm_lockout_cell_v.")
        if self.sag_coeff_v < 0.0:
            raise ValueError("sag_coeff_v não pode ser negativo.")


@dataclass(frozen=True)
class StepInput:
    """Entrada determinística de um passo discreto de simulação aérea."""

    dt_ms: int = DEFAULT_SUPERVISION_PERIOD_MS
    arm_request: bool = False
    throttle_cmd: float = 0.0
    roll_cmd_deg: float = 0.0
    pitch_cmd_deg: float = 0.0
    cell_voltage_v: float = 4.1
    heartbeat_ok: bool = True
    link_protocol: LinkProtocol = LinkProtocol.CRSF
    bench_mode: bool = False
    props_installed: bool = False


@dataclass(frozen=True)
class StepOutput:
    """Estado observável emitido após cada passo de supervisão do harness."""

    sim_time_ms: int
    stage: WatchdogStage
    arming_state: ArmingState
    fail_closed: bool
    reason: FailsafeReason
    thrust_output: float
    roll_deg: float
    pitch_deg: float
    effective_cell_voltage_v: float
    landing_alert: bool
    rearm_locked: bool
    time_since_heartbeat_ms: int
    link_protocol: LinkProtocol
    rc_cutoff_elapsed_ms: int | None


@dataclass(frozen=True)
class OpenSourceRepoSpec:
    """Especificação canônica de um repositório open-source do ecossistema aéreo."""

    id: str
    repository: str
    category: str
    role: str
    license: str
    recommended_version: str
    telemetry_interfaces: tuple[str, ...]
    compatible_with: tuple[str, ...]


@dataclass(frozen=True)
class CompatibilityRule:
    """Regra verificável de compatibilidade entre dois componentes do manifesto."""

    source: str
    target: str
    protocol: str
    source_version_prefix: str | None = None
    target_version_prefix: str | None = None
    notes: str = ""


@dataclass(frozen=True)
class ManifestValidationResult:
    """Resultado consolidado da auditoria do manifesto `open_source_stack.json`."""

    schema_version: str
    repo_count: int
    repositories: dict[str, OpenSourceRepoSpec]
    compatibility_rules: tuple[CompatibilityRule, ...]


@runtime_checkable
class AerialSimStep(Protocol):
    """Protocolo canônico de um passo de simulação headless de failsafe aéreo."""

    @property
    def watchdog_contract(self) -> FailsafeWatchdogContract:
        """Retorna o contrato temporal de watchdog ativo."""
        ...

    def reset(self) -> None:
        """Reinicia o estado interno do simulador para condições iniciais seguras."""
        ...

    def step(self, step_input: StepInput) -> StepOutput:
        """Executa um passo determinístico de supervisão e dinâmica simplificada."""
        ...


def load_open_source_stack(manifest_path: Path | None = None) -> dict[str, Any]:
    """Carrega o manifesto JSON canônico dos 16 repositórios open-source."""
    raise NotImplementedError("Implementação do carregador será adicionada no Commit 2.")


def validate_open_source_stack(manifest: dict[str, Any]) -> ManifestValidationResult:
    """Valida completude 16/16 e regras de compatibilidade do manifesto."""
    raise NotImplementedError("Implementação do validador será adicionada no Commit 2.")
