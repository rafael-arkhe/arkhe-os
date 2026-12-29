"""Contratos e políticas determinísticas para auditoria Betaflight + EdgeTX/ExpressLRS.

Este módulo define as interfaces de política, os modelos de dados imutáveis e o
resultado estruturado utilizados pelo auditor de configuração de firmware e enlace
de rádio FPV em pipelines de CI.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum

BETAFLIGHT_SERIAL_RX_FUNCTION_BIT = 64
BETAFLIGHT_MODE_ARM_ID = 0
BETAFLIGHT_MODE_ANGLE_ID = 1
BETAFLIGHT_AUX1_CHANNEL_INDEX = 0
BETAFLIGHT_AUX_MIN_US = 900
BETAFLIGHT_AUX_MAX_US = 2100


class AuditSeverity(str, Enum):
    """Severidade de cada achado emitido pelo auditor."""

    ERROR = "ERROR"
    WARNING = "WARNING"


@dataclass(frozen=True)
class AuditFinding:
    """Achado individual determinístico produzido durante a auditoria."""

    rule_id: str
    scope: str
    severity: AuditSeverity
    message: str
    expected: str
    observed: str

    def to_dict(self) -> dict[str, str]:
        """Serializa o achado para dicionário JSON determinístico."""
        return {
            "rule_id": self.rule_id,
            "scope": self.scope,
            "severity": self.severity.value,
            "message": self.message,
            "expected": self.expected,
            "observed": self.observed,
        }


@dataclass(frozen=True)
class BetaflightDiffPolicy:
    """Política normativa para auditoria de backups ``Betaflight diff all`` (Etapa 5)."""

    require_rx_serial_feature: bool = True
    require_serial_rx_uart: bool = True
    expected_serialrx_provider: str = "CRSF"
    expected_motor_pwm_protocol: str = "DSHOT600"
    require_dshot_bidir: bool = True
    dshot_bidir_supported: bool = True
    expected_channel_map: str = "AETR1234"
    require_arm_on_aux1: bool = True
    require_angle_mode: bool = True
    expected_failsafe_procedure: str = "DROP"
    require_props_off_failsafe_test: bool = True


@dataclass(frozen=True)
class ElrsRadioPolicy:
    """Política normativa para auditoria de perfis ``EdgeTX``/``ExpressLRS`` (Etapa 6)."""

    expected_internal_rf: str = "CRSF"
    expected_channel_order: str = "AETR"
    require_matching_major_version: bool = True
    require_binding_phrase: bool = True
    min_packet_rate_hz: int = 50
    max_packet_rate_hz: int = 1000
    require_aux1_all_packets: bool = True


@dataclass(frozen=True)
class SerialPortConfig:
    """Entrada de porta serial extraída da diretiva ``serial`` do Betaflight."""

    uart_id: int
    function_mask: int
    msp_baud: int
    gps_baud: int
    telemetry_baud: int
    blackbox_baud: int

    @property
    def has_serial_rx(self) -> bool:
        """Retorna ``True`` se o bit de Serial RX (64) estiver habilitado."""
        return (self.function_mask & BETAFLIGHT_SERIAL_RX_FUNCTION_BIT) != 0


@dataclass(frozen=True)
class AuxRule:
    """Regra de modo auxiliar extraída da diretiva ``aux`` do Betaflight."""

    slot_index: int
    mode_id: int
    aux_channel: int
    range_start: int
    range_end: int

    @property
    def is_active(self) -> bool:
        """Retorna ``True`` se a faixa PWM for válida e não vazia."""
        return BETAFLIGHT_AUX_MIN_US <= self.range_start < self.range_end <= BETAFLIGHT_AUX_MAX_US


@dataclass(frozen=True)
class ParsedBetaflightDiff:
    """Representação determinística e imutável de um backup ``Betaflight diff all``."""

    features_enabled: frozenset[str] = field(default_factory=frozenset)
    features_disabled: frozenset[str] = field(default_factory=frozenset)
    serial_ports: tuple[SerialPortConfig, ...] = ()
    channel_map: str | None = None
    aux_rules: tuple[AuxRule, ...] = ()
    settings: Mapping[str, str] = field(default_factory=dict)
    props_off_failsafe_marker: bool = False


@dataclass(frozen=True)
class ElrsRadioProfile:
    """Perfil sanitizado de rádio ``EdgeTX``/``ExpressLRS`` sem segredos em texto claro."""

    internal_rf: str | None = None
    channel_order: str | None = None
    tx_version: str | None = None
    rx_version: str | None = None
    binding_phrase_sha256: str | None = None
    binding_phrase_configured: bool = False
    packet_rate_hz: int | None = None
    aux1_in_all_packets: bool | None = None
    plaintext_secret_detected: bool = False


@dataclass(frozen=True)
class FlightConfigAuditResult:
    """Resultado consolidado da auditoria determinística de voo e enlace de rádio."""

    passed: bool
    findings: tuple[AuditFinding, ...] = ()
    betaflight_summary: Mapping[str, object] = field(default_factory=dict)
    elrs_summary: Mapping[str, object] = field(default_factory=dict)

    @property
    def errors(self) -> tuple[AuditFinding, ...]:
        """Retorna apenas os achados bloqueantes de severidade ``ERROR``."""
        return tuple(f for f in self.findings if f.severity is AuditSeverity.ERROR)

    @property
    def warnings(self) -> tuple[AuditFinding, ...]:
        """Retorna apenas os achados informativos de severidade ``WARNING``."""
        return tuple(f for f in self.findings if f.severity is AuditSeverity.WARNING)

    @property
    def failed_rule_ids(self) -> tuple[str, ...]:
        """Retorna os identificadores de regras que falharam com severidade ``ERROR``."""
        return tuple(f.rule_id for f in self.errors)

    def to_dict(self) -> dict[str, object]:
        """Converte o resultado completo em dicionário serializável em JSON."""
        return {
            "passed": self.passed,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "failed_rule_ids": list(self.failed_rule_ids),
            "findings": [finding.to_dict() for finding in self.findings],
            "betaflight_summary": dict(self.betaflight_summary),
            "elrs_summary": dict(self.elrs_summary),
        }

    def to_json(self) -> str:
        """Serializa o resultado em JSON determinístico com chaves ordenadas."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def parse_betaflight_diff(diff_text: str) -> ParsedBetaflightDiff:
    """Faz o parsing determinístico de um backup textual ``Betaflight diff all``."""
    raise NotImplementedError("Implementação do parser pendente na próxima etapa.")


def parse_elrs_profile(data: Mapping[str, object]) -> ElrsRadioProfile:
    """Converte um dicionário de perfil ``EdgeTX``/``ExpressLRS`` em ``ElrsRadioProfile``."""
    raise NotImplementedError("Implementação do parser pendente na próxima etapa.")


def audit_flight_config(
    diff_text: str,
    elrs_profile: ElrsRadioProfile | Mapping[str, object],
    *,
    betaflight_policy: BetaflightDiffPolicy | None = None,
    elrs_policy: ElrsRadioPolicy | None = None,
    props_off_failsafe_verified: bool | None = None,
) -> FlightConfigAuditResult:
    """Audita um backup ``Betaflight diff all`` e um perfil ``EdgeTX``/``ExpressLRS``."""
    raise NotImplementedError("Implementação do auditor pendente na próxima etapa.")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada de linha de comando para uso determinístico em CI."""
    raise NotImplementedError("Implementação da CLI pendente na próxima etapa.")
