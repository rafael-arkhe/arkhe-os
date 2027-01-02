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

import json
import math
from collections.abc import Sequence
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


WATCHDOG_STAGE_PRECEDENCE: dict[WatchdogStage, int] = {
    WatchdogStage.SUPERVISION: 0,
    WatchdogStage.ACTIVE_CUTOFF: 1,
    WatchdogStage.CERTIFIED_DEENERGIZED: 2,
}


def _escalate_stage(current: WatchdogStage, candidate: WatchdogStage) -> WatchdogStage:
    """Promove o estágio do watchdog de forma monotônica até reset() explícito."""
    if WATCHDOG_STAGE_PRECEDENCE[candidate] >= WATCHDOG_STAGE_PRECEDENCE[current]:
        return candidate
    return current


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


def _require_strict_int(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} deve ser um inteiro estrito (obtido: {value!r}).")
    return value


def _require_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} deve ser um número finito (obtido: {value!r}).")
    return float(value)


@dataclass(frozen=True)
class FailsafeWatchdogContract:
    """Contrato temporal canônico do watchdog Arkhe para veículos aéreos."""

    supervision_period_ms: int = DEFAULT_SUPERVISION_PERIOD_MS
    active_cutoff_deadline_ms: int = DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS
    certified_deenergize_deadline_ms: int = DEFAULT_CERTIFIED_DEENERGIZE_DEADLINE_MS

    def __post_init__(self) -> None:
        supervision_period_ms = _require_strict_int(
            "supervision_period_ms", self.supervision_period_ms
        )
        active_cutoff_deadline_ms = _require_strict_int(
            "active_cutoff_deadline_ms", self.active_cutoff_deadline_ms
        )
        certified_deenergize_deadline_ms = _require_strict_int(
            "certified_deenergize_deadline_ms", self.certified_deenergize_deadline_ms
        )
        if supervision_period_ms <= 0:
            raise ValueError("supervision_period_ms deve ser positivo (> 0 ms).")
        if active_cutoff_deadline_ms < supervision_period_ms:
            raise ValueError("active_cutoff_deadline_ms deve ser >= supervision_period_ms.")
        if active_cutoff_deadline_ms > DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS:
            raise ValueError(
                f"active_cutoff_deadline_ms excede o limite de {DEFAULT_ACTIVE_CUTOFF_DEADLINE_MS} ms."
            )
        if certified_deenergize_deadline_ms <= active_cutoff_deadline_ms:
            raise ValueError(
                "certified_deenergize_deadline_ms deve ser > active_cutoff_deadline_ms."
            )
        if certified_deenergize_deadline_ms > DEFAULT_CERTIFIED_DEENERGIZE_DEADLINE_MS:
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
        landing_alert_v = _require_finite("landing_alert_cell_v", self.landing_alert_cell_v)
        rearm_lockout_v = _require_finite("rearm_lockout_cell_v", self.rearm_lockout_cell_v)
        sag_coeff_v = _require_finite("sag_coeff_v", self.sag_coeff_v)
        if rearm_lockout_v <= 0.0:
            raise ValueError("rearm_lockout_cell_v deve ser positivo.")
        if landing_alert_v <= rearm_lockout_v:
            raise ValueError("landing_alert_cell_v deve ser > rearm_lockout_cell_v.")
        if sag_coeff_v < 0.0:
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


MAX_ANGLE_DEG: float = 45.0
ANGLE_CONVERGENCE_ALPHA: float = 0.25


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


class MultirotorFailsafeHarness:
    """Harness headless (CPU-only) de simulação determinística de failsafe aéreo.

    Simula exclusivamente dinâmica simplificada de multirotor (empuxo normalizado,
    atitude em modo Angle, tensão LiPo por célula com sag sob carga e heartbeat
    CRSF/MAVLink), respeitando estritamente o contrato temporal do watchdog Arkhe.
    """

    def __init__(
        self,
        *,
        watchdog_contract: FailsafeWatchdogContract | None = None,
        battery_policy: BatteryPolicy | None = None,
    ) -> None:
        self._watchdog_contract = watchdog_contract or FailsafeWatchdogContract()
        self._battery_policy = battery_policy or BatteryPolicy()
        self._sim_time_ms: int = 0
        self._stage: WatchdogStage = WatchdogStage.SUPERVISION
        self._arming_state: ArmingState = ArmingState.DISARMED
        self._rearm_locked: bool = False
        self._latched_reason: FailsafeReason = FailsafeReason.NONE
        self._require_disarm_cycle: bool = False
        self._disarm_cycle_reason: FailsafeReason = FailsafeReason.NONE
        self._time_since_heartbeat_ms: int = 0
        self._rc_cutoff_elapsed_ms: int | None = None
        self._roll_deg: float = 0.0
        self._pitch_deg: float = 0.0

    @property
    def watchdog_contract(self) -> FailsafeWatchdogContract:
        """Retorna o contrato temporal de watchdog ativo."""
        return self._watchdog_contract

    @property
    def battery_policy(self) -> BatteryPolicy:
        """Retorna a política de limiares LiPo ativa."""
        return self._battery_policy

    def reset(self) -> None:
        """Reinicia o estado interno do simulador para condições iniciais seguras."""
        self._sim_time_ms = 0
        self._stage = WatchdogStage.SUPERVISION
        self._arming_state = ArmingState.DISARMED
        self._rearm_locked = False
        self._latched_reason = FailsafeReason.NONE
        self._require_disarm_cycle = False
        self._disarm_cycle_reason = FailsafeReason.NONE
        self._time_since_heartbeat_ms = 0
        self._rc_cutoff_elapsed_ms = None
        self._roll_deg = 0.0
        self._pitch_deg = 0.0

    def _validate_step_input(self, step_input: StepInput) -> None:
        dt_ms = _require_strict_int("dt_ms", step_input.dt_ms)
        if dt_ms != self._watchdog_contract.supervision_period_ms:
            raise ValueError(
                f"dt_ms ({dt_ms}) deve corresponder exatamente ao período de "
                f"supervisão ({self._watchdog_contract.supervision_period_ms} ms)."
            )
        throttle = _require_finite("throttle_cmd", step_input.throttle_cmd)
        if throttle < 0.0 or throttle > 1.0:
            raise ValueError(
                f"throttle_cmd deve estar no intervalo [0.0, 1.0] (obtido: {throttle})."
            )
        _require_finite("roll_cmd_deg", step_input.roll_cmd_deg)
        _require_finite("pitch_cmd_deg", step_input.pitch_cmd_deg)
        cell_v = _require_finite("cell_voltage_v", step_input.cell_voltage_v)
        if cell_v < 0.0:
            raise ValueError(f"cell_voltage_v não pode ser negativo (obtido: {cell_v}).")

    def _transition_stage(self, candidate: WatchdogStage) -> WatchdogStage:
        """Aplica transição monotônica de estágio de severidade no watchdog."""
        self._stage = _escalate_stage(self._stage, candidate)
        return self._stage

    def _latch_lockout(self, reason: FailsafeReason, stage: WatchdogStage) -> None:
        """Trava o re-armamento com causa raiz latched e escalada monotônica de estágio."""
        previous_stage = self._stage
        new_stage = self._transition_stage(stage)
        self._arming_state = ArmingState.LOCKED_OUT
        self._rearm_locked = True
        if (
            self._latched_reason == FailsafeReason.NONE
            or WATCHDOG_STAGE_PRECEDENCE[new_stage] > WATCHDOG_STAGE_PRECEDENCE[previous_stage]
        ):
            self._latched_reason = reason

    def _finalize_fail_closed_step(
        self,
        *,
        step_input: StepInput,
        reason: FailsafeReason,
    ) -> StepOutput:
        """Finaliza um passo fail-closed com empuxo zerado e telemetria transitória de tensão."""
        effective_cell_v = step_input.cell_voltage_v
        landing_alert = effective_cell_v <= self._battery_policy.landing_alert_cell_v
        self._update_attitude(0.0, 0.0)
        return self._build_output(
            step_input=step_input,
            fail_closed=True,
            reason=reason,
            thrust_output=0.0,
            effective_cell_v=effective_cell_v,
            landing_alert=landing_alert,
        )

    def step(self, step_input: StepInput) -> StepOutput:
        """Executa um passo determinístico da máquina de estados monotônica de failsafe."""
        self._validate_step_input(step_input)
        self._sim_time_ms += step_input.dt_ms

        if step_input.heartbeat_ok:
            self._time_since_heartbeat_ms = 0
        else:
            self._time_since_heartbeat_ms += step_input.dt_ms

        contract = self._watchdog_contract
        policy = self._battery_policy

        # 1. Desenergização certificada em perda prolongada de enlace RC (>= 2000 ms).
        if self._time_since_heartbeat_ms >= contract.certified_deenergize_deadline_ms:
            if self._rc_cutoff_elapsed_ms is None:
                self._rc_cutoff_elapsed_ms = self._time_since_heartbeat_ms
            self._latch_lockout(
                FailsafeReason.RC_LOSS,
                WatchdogStage.CERTIFIED_DEENERGIZED,
            )
            return self._finalize_fail_closed_step(
                step_input=step_input,
                reason=FailsafeReason.RC_LOSS,
            )

        # 2. Trava de bancada fail-closed: nunca armar ou girar motores com hélices instaladas.
        if (
            step_input.bench_mode
            and step_input.props_installed
            and (step_input.arm_request or self._arming_state == ArmingState.ARMED)
        ):
            self._transition_stage(WatchdogStage.ACTIVE_CUTOFF)
            self._require_disarm_cycle = True
            self._disarm_cycle_reason = FailsafeReason.BENCH_PROPS_INSTALLED
            if not self._rearm_locked:
                self._arming_state = ArmingState.DISARMED
            return self._finalize_fail_closed_step(
                step_input=step_input,
                reason=FailsafeReason.BENCH_PROPS_INSTALLED,
            )

        # 3. Corte ativo em perda de enlace RC (CRSF / MAVLink >= 500 ms).
        if self._time_since_heartbeat_ms >= contract.active_cutoff_deadline_ms:
            if self._rc_cutoff_elapsed_ms is None:
                self._rc_cutoff_elapsed_ms = self._time_since_heartbeat_ms
            self._transition_stage(WatchdogStage.ACTIVE_CUTOFF)
            self._require_disarm_cycle = True
            self._disarm_cycle_reason = FailsafeReason.RC_LOSS
            if not self._rearm_locked:
                self._arming_state = ArmingState.DISARMED
            return self._finalize_fail_closed_step(
                step_input=step_input,
                reason=FailsafeReason.RC_LOSS,
            )

        # 4. Bloqueio persistente de re-armamento (preserva estágio monotônico e causa raiz latched).
        if self._rearm_locked:
            self._arming_state = ArmingState.LOCKED_OUT
            self._transition_stage(WatchdogStage.ACTIVE_CUTOFF)
            return self._finalize_fail_closed_step(
                step_input=step_input,
                reason=self._latched_reason,
            )

        # 5. Transição de armamento solicitada pelo operador.
        if step_input.arm_request:
            if self._require_disarm_cycle:
                self._arming_state = ArmingState.DISARMED
                self._transition_stage(WatchdogStage.ACTIVE_CUTOFF)
                return self._finalize_fail_closed_step(
                    step_input=step_input,
                    reason=self._disarm_cycle_reason,
                )
            if self._arming_state == ArmingState.DISARMED and not step_input.heartbeat_ok:
                self._transition_stage(WatchdogStage.SUPERVISION)
                return self._finalize_fail_closed_step(
                    step_input=step_input,
                    reason=FailsafeReason.NO_HEARTBEAT_ON_ARM,
                )
            self._arming_state = ArmingState.ARMED
        else:
            self._arming_state = ArmingState.DISARMED
            if step_input.heartbeat_ok:
                self._require_disarm_cycle = False
                self._disarm_cycle_reason = FailsafeReason.NONE

        # 6. Avaliação de tensão LiPo com sag sob carga de empuxo.
        candidate_thrust = (
            step_input.throttle_cmd if self._arming_state == ArmingState.ARMED else 0.0
        )
        effective_cell_v = max(
            0.0, step_input.cell_voltage_v - policy.sag_coeff_v * candidate_thrust
        )
        landing_alert = effective_cell_v <= policy.landing_alert_cell_v

        if effective_cell_v <= policy.rearm_lockout_cell_v:
            self._latch_lockout(
                FailsafeReason.LIPO_REARM_LOCKOUT,
                WatchdogStage.ACTIVE_CUTOFF,
            )
            self._update_attitude(0.0, 0.0)
            return self._build_output(
                step_input=step_input,
                fail_closed=True,
                reason=self._latched_reason,
                thrust_output=0.0,
                effective_cell_v=effective_cell_v,
                landing_alert=landing_alert,
            )

        self._transition_stage(WatchdogStage.SUPERVISION)
        reason = FailsafeReason.LIPO_LANDING_ALERT if landing_alert else FailsafeReason.NONE
        if self._arming_state == ArmingState.ARMED:
            target_roll = _clamp(step_input.roll_cmd_deg, -MAX_ANGLE_DEG, MAX_ANGLE_DEG)
            target_pitch = _clamp(step_input.pitch_cmd_deg, -MAX_ANGLE_DEG, MAX_ANGLE_DEG)
            self._update_attitude(target_roll, target_pitch)
        else:
            self._update_attitude(0.0, 0.0)

        return self._build_output(
            step_input=step_input,
            fail_closed=False,
            reason=reason,
            thrust_output=candidate_thrust,
            effective_cell_v=effective_cell_v,
            landing_alert=landing_alert,
        )

    def _update_attitude(self, target_roll_deg: float, target_pitch_deg: float) -> None:
        self._roll_deg += ANGLE_CONVERGENCE_ALPHA * (target_roll_deg - self._roll_deg)
        self._pitch_deg += ANGLE_CONVERGENCE_ALPHA * (target_pitch_deg - self._pitch_deg)

    def _build_output(
        self,
        *,
        step_input: StepInput,
        fail_closed: bool,
        reason: FailsafeReason,
        thrust_output: float,
        effective_cell_v: float,
        landing_alert: bool,
    ) -> StepOutput:
        return StepOutput(
            sim_time_ms=self._sim_time_ms,
            stage=self._stage,
            arming_state=self._arming_state,
            fail_closed=fail_closed,
            reason=reason,
            thrust_output=thrust_output,
            roll_deg=round(self._roll_deg, 6),
            pitch_deg=round(self._pitch_deg, 6),
            effective_cell_voltage_v=round(effective_cell_v, 6),
            landing_alert=landing_alert,
            rearm_locked=self._rearm_locked,
            time_since_heartbeat_ms=self._time_since_heartbeat_ms,
            link_protocol=step_input.link_protocol,
            rc_cutoff_elapsed_ms=self._rc_cutoff_elapsed_ms,
        )


def run_simulation(harness: AerialSimStep, steps: Sequence[StepInput]) -> list[StepOutput]:
    """Executa uma sequência determinística de passos no harness fornecido."""
    return [harness.step(item) for item in steps]


def load_open_source_stack(manifest_path: Path | None = None) -> dict[str, Any]:
    """Carrega o manifesto JSON canônico dos 16 repositórios open-source."""
    path = manifest_path or (Path(__file__).resolve().parent / "open_source_stack.json")
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Manifesto open_source_stack.json deve conter um objeto JSON na raiz.")
    return data


def validate_open_source_stack(manifest: dict[str, Any]) -> ManifestValidationResult:
    """Valida completude 16/16 e regras de compatibilidade do manifesto."""
    schema_version = manifest.get("schema_version")
    if schema_version != STACK_SCHEMA_VERSION:
        raise ValueError(
            f"schema_version inválido: esperado {STACK_SCHEMA_VERSION!r}, obtido {schema_version!r}."
        )

    watchdog_cfg = manifest.get("watchdog_alignment_ms")
    if not isinstance(watchdog_cfg, dict):
        raise ValueError("Seção watchdog_alignment_ms ausente ou inválida.")
    FailsafeWatchdogContract(
        supervision_period_ms=int(watchdog_cfg.get("supervision_period_ms", -1)),
        active_cutoff_deadline_ms=int(watchdog_cfg.get("active_cutoff_deadline_ms", -1)),
        certified_deenergize_deadline_ms=int(
            watchdog_cfg.get("certified_deenergize_deadline_ms", -1)
        ),
    )

    raw_repos = manifest.get("repositories")
    if not isinstance(raw_repos, list):
        raise ValueError("Campo 'repositories' deve ser uma lista.")

    parsed_repos: dict[str, OpenSourceRepoSpec] = {}
    for entry in raw_repos:
        if not isinstance(entry, dict):
            raise ValueError("Cada entrada de 'repositories' deve ser um objeto JSON.")
        missing_fields = [f for f in REQUIRED_REPO_FIELDS if f not in entry]
        if missing_fields:
            raise ValueError(f"Entrada de repositório sem campos obrigatórios: {missing_fields}.")

        repo_id = str(entry["id"]).strip()
        if not repo_id:
            raise ValueError("Campo 'id' de repositório não pode ser vazio.")
        if repo_id in parsed_repos:
            raise ValueError(f"Repositório duplicado no manifesto: {repo_id!r}.")

        repo_slug = str(entry["repository"]).strip()
        if "/" not in repo_slug:
            raise ValueError(f"Campo 'repository' de {repo_id!r} deve usar formato 'owner/repo'.")

        category = str(entry["category"]).strip()
        if category not in VALID_REPO_CATEGORIES:
            raise ValueError(f"Categoria inválida {category!r} para {repo_id!r}.")

        role = str(entry["role"]).strip()
        license_id = str(entry["license"]).strip()
        recommended_version = str(entry["recommended_version"]).strip()
        if not role or not license_id or not recommended_version:
            raise ValueError(
                f"Campos role, license e recommended_version são obrigatórios para {repo_id!r}."
            )

        telemetry = entry["telemetry_interfaces"]
        if (
            not isinstance(telemetry, list)
            or not telemetry
            or not all(isinstance(t, str) and t.strip() for t in telemetry)
        ):
            raise ValueError(f"telemetry_interfaces inválido para {repo_id!r}.")

        compatible = entry["compatible_with"]
        if not isinstance(compatible, list) or not all(
            isinstance(c, str) and c.strip() for c in compatible
        ):
            raise ValueError(f"compatible_with inválido para {repo_id!r}.")

        parsed_repos[repo_id] = OpenSourceRepoSpec(
            id=repo_id,
            repository=repo_slug,
            category=category,
            role=role,
            license=license_id,
            recommended_version=recommended_version,
            telemetry_interfaces=tuple(telemetry),
            compatible_with=tuple(compatible),
        )

    expected_set = set(CANONICAL_OPEN_SOURCE_REPOS)
    found_set = set(parsed_repos.keys())
    missing_repos = sorted(expected_set - found_set)
    extra_repos = sorted(found_set - expected_set)
    if missing_repos:
        raise ValueError(f"Repositórios canônicos ausentes no manifesto: {missing_repos}.")
    if extra_repos:
        raise ValueError(f"Repositórios não canônicos encontrados no manifesto: {extra_repos}.")

    for spec in parsed_repos.values():
        for target_id in spec.compatible_with:
            if target_id not in parsed_repos:
                raise ValueError(
                    f"Referência de compatibilidade desconhecida {target_id!r} em {spec.id!r}."
                )

    raw_matrix = manifest.get("compatibility_matrix")
    if not isinstance(raw_matrix, list) or not raw_matrix:
        raise ValueError("Seção 'compatibility_matrix' deve ser uma lista não vazia.")

    rules: list[CompatibilityRule] = []
    for item in raw_matrix:
        if not isinstance(item, dict):
            raise ValueError("Cada regra de 'compatibility_matrix' deve ser um objeto JSON.")
        source_id = str(item.get("source", "")).strip()
        target_id = str(item.get("target", "")).strip()
        protocol = str(item.get("protocol", "")).strip()
        if source_id not in parsed_repos or target_id not in parsed_repos:
            raise ValueError(
                f"Regra de compatibilidade referencia ID inválido: {source_id!r} -> {target_id!r}."
            )
        if not protocol:
            raise ValueError(f"Regra {source_id!r} -> {target_id!r} sem protocolo definido.")

        src = parsed_repos[source_id]
        dst = parsed_repos[target_id]
        if protocol not in src.telemetry_interfaces or protocol not in dst.telemetry_interfaces:
            raise ValueError(
                f"Protocolo {protocol!r} não é suportado simultaneamente por "
                f"{source_id!r} e {target_id!r}."
            )
        if target_id not in src.compatible_with and source_id not in dst.compatible_with:
            raise ValueError(
                f"Par {source_id!r} <-> {target_id!r} não declarado em compatible_with."
            )

        src_prefix = item.get("source_version_prefix")
        dst_prefix = item.get("target_version_prefix")
        if src_prefix is not None and not src.recommended_version.startswith(str(src_prefix)):
            raise ValueError(
                f"Versão {src.recommended_version!r} de {source_id!r} incompatível com "
                f"prefixo {src_prefix!r}."
            )
        if dst_prefix is not None and not dst.recommended_version.startswith(str(dst_prefix)):
            raise ValueError(
                f"Versão {dst.recommended_version!r} de {target_id!r} incompatível com "
                f"prefixo {dst_prefix!r}."
            )

        rules.append(
            CompatibilityRule(
                source=source_id,
                target=target_id,
                protocol=protocol,
                source_version_prefix=str(src_prefix) if src_prefix is not None else None,
                target_version_prefix=str(dst_prefix) if dst_prefix is not None else None,
                notes=str(item.get("notes", "")).strip(),
            )
        )

    return ManifestValidationResult(
        schema_version=schema_version,
        repo_count=len(parsed_repos),
        repositories=parsed_repos,
        compatibility_rules=tuple(rules),
    )
