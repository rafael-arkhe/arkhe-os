"""Contratos e políticas determinísticas para auditoria Betaflight + EdgeTX/ExpressLRS.

Este módulo define as interfaces de política, os modelos de dados imutáveis e o
resultado estruturado utilizados pelo auditor de configuração de firmware e enlace
de rádio FPV em pipelines de CI.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

BETAFLIGHT_SERIAL_RX_FUNCTION_BIT = 64
BETAFLIGHT_MODE_ARM_ID = 0
BETAFLIGHT_MODE_ANGLE_ID = 1
BETAFLIGHT_AUX1_CHANNEL_INDEX = 0
BETAFLIGHT_AUX_MIN_US = 900
BETAFLIGHT_AUX_MAX_US = 2100

BF_PARSE_ERROR = "BF_PARSE_ERROR"
ELRS_DUPLICATE_KEY = "ELRS_DUPLICATE_KEY"

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SEMVER_MAJOR_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+][0-9A-Za-z.-]+)?$")
_SET_DIRECTIVE_RE = re.compile(r"^set\s+([a-zA-Z0-9_]+)\s*=\s*(.+?)\s*$")
_PROPS_OFF_MARKER_RE = re.compile(
    r"^#\s*arkhe-audit\s*:\s*props_off_failsafe_verified\s*=\s*(true|false|1|0)\s*$",
    re.IGNORECASE,
)
_PLAINTEXT_SECRET_KEYS = frozenset(
    {
        "binding_phrase",
        "binding_phrase_plain",
        "binding_phrase_plaintext",
        "bind_phrase",
        "elrs_binding_phrase",
    }
)


class DuplicateJsonKeyError(ValueError):
    """Erro fail-closed lançado ao detectar chaves JSON duplicadas ou com colisão de caixa."""

    def __init__(self, duplicate_keys: tuple[str, ...]) -> None:
        self.duplicate_keys = duplicate_keys
        joined = ", ".join(duplicate_keys)
        super().__init__(f"Chaves JSON duplicadas ou com colisão case-insensitive: {joined}")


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
    parse_errors: tuple[str, ...] = ()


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
    duplicate_keys: tuple[str, ...] = ()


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


def _extract_major_version(version: str | None) -> int | None:
    """Extrai o número de versão major de uma string semver (ex.: ``3.4.3`` -> ``3``)."""
    if not isinstance(version, str):
        return None
    match = _SEMVER_MAJOR_RE.match(version.strip())
    if match is None:
        return None
    return int(match.group(1))


def _normalize_upper_str(value: object) -> str | None:
    """Normaliza uma string não vazia para maiúsculas sem espaços laterais."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().upper()
    return cleaned if cleaned else None


def _normalize_optional_str(value: object) -> str | None:
    """Normaliza uma string não vazia removendo espaços laterais."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def _parse_strict_int(value: object) -> int | None:
    """Converte inteiros reais rejeitando booleanos (subclasse de ``int`` em Python)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _parse_strict_bool(value: object) -> bool | None:
    """Retorna o booleano apenas quando o tipo original for ``bool``."""
    if isinstance(value, bool):
        return value
    return None


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Constrói objeto JSON falhando fechado em chaves duplicadas ou colisão case-insensitive."""
    result: dict[str, Any] = {}
    seen_normalized: dict[str, str] = {}
    duplicates: list[str] = []

    for key, value in pairs:
        normalized = key.strip().lower()
        if normalized in seen_normalized:
            if normalized not in duplicates:
                duplicates.append(normalized)
            continue
        seen_normalized[normalized] = key
        result[key] = value

    if duplicates:
        raise DuplicateJsonKeyError(tuple(sorted(duplicates)))
    return result


def load_strict_json(raw: str) -> dict[str, Any]:
    """Carrega um objeto JSON rejeitando chaves duplicadas ou com colisão case-insensitive."""
    parsed = json.loads(raw, object_pairs_hook=_strict_object_pairs_hook)
    if not isinstance(parsed, dict):
        raise ValueError("O arquivo de perfil de rádio deve conter um objeto JSON.")
    return parsed


def parse_betaflight_diff(diff_text: str) -> ParsedBetaflightDiff:
    """Faz o parsing determinístico de um backup textual ``Betaflight diff all``."""
    features_enabled: set[str] = set()
    features_disabled: set[str] = set()
    serial_ports_by_uart: dict[int, SerialPortConfig] = {}
    channel_map: str | None = None
    aux_rules_by_slot: dict[int, AuxRule] = {}
    settings: dict[str, str] = {}
    props_off_marker = False
    parse_errors: list[str] = []

    for line_no, raw_line in enumerate(diff_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith("#"):
            marker_match = _PROPS_OFF_MARKER_RE.match(line)
            if marker_match is not None:
                props_off_marker = marker_match.group(1).lower() in {"true", "1"}
            continue

        set_match = _SET_DIRECTIVE_RE.match(line)
        if set_match is not None:
            key = set_match.group(1).strip().lower()
            value = set_match.group(2).strip().upper()
            settings[key] = value
            continue

        tokens = line.split()
        directive = tokens[0].lower()

        if directive == "set":
            parse_errors.append(f"linha {line_no}: diretiva 'set' malformada: {line}")
            continue

        if directive == "feature":
            if len(tokens) < 2:
                parse_errors.append(f"linha {line_no}: diretiva 'feature' incompleta: {line}")
                continue
            raw_feature = tokens[1].strip().upper()
            if raw_feature.startswith("-"):
                feat_name = raw_feature[1:]
                if not feat_name:
                    parse_errors.append(f"linha {line_no}: diretiva 'feature' malformada: {line}")
                    continue
                features_enabled.discard(feat_name)
                features_disabled.add(feat_name)
            elif raw_feature:
                features_disabled.discard(raw_feature)
                features_enabled.add(raw_feature)
            continue

        if directive == "serial":
            if len(tokens) < 7:
                parse_errors.append(
                    f"linha {line_no}: diretiva 'serial' incompleta (esperados >= 7 tokens): {line}"
                )
                continue
            try:
                serial_cfg = SerialPortConfig(
                    uart_id=int(tokens[1]),
                    function_mask=int(tokens[2]),
                    msp_baud=int(tokens[3]),
                    gps_baud=int(tokens[4]),
                    telemetry_baud=int(tokens[5]),
                    blackbox_baud=int(tokens[6]),
                )
            except ValueError:
                parse_errors.append(
                    f"linha {line_no}: diretiva 'serial' com inteiros inválidos: {line}"
                )
                continue
            serial_ports_by_uart[serial_cfg.uart_id] = serial_cfg
            continue

        if directive == "map":
            if len(tokens) < 2:
                parse_errors.append(f"linha {line_no}: diretiva 'map' incompleta: {line}")
                continue
            channel_map = tokens[1].strip().upper()
            continue

        if directive == "aux":
            if len(tokens) < 6:
                parse_errors.append(
                    f"linha {line_no}: diretiva 'aux' incompleta (esperados >= 6 tokens): {line}"
                )
                continue
            try:
                aux_rule = AuxRule(
                    slot_index=int(tokens[1]),
                    mode_id=int(tokens[2]),
                    aux_channel=int(tokens[3]),
                    range_start=int(tokens[4]),
                    range_end=int(tokens[5]),
                )
            except ValueError:
                parse_errors.append(
                    f"linha {line_no}: diretiva 'aux' com inteiros inválidos: {line}"
                )
                continue
            aux_rules_by_slot[aux_rule.slot_index] = aux_rule
            continue

    return ParsedBetaflightDiff(
        features_enabled=frozenset(features_enabled),
        features_disabled=frozenset(features_disabled),
        serial_ports=tuple(
            serial_ports_by_uart[uart_id] for uart_id in sorted(serial_ports_by_uart)
        ),
        channel_map=channel_map,
        aux_rules=tuple(aux_rules_by_slot[slot_idx] for slot_idx in sorted(aux_rules_by_slot)),
        settings=MappingProxyType(settings),
        props_off_failsafe_marker=props_off_marker,
        parse_errors=tuple(parse_errors),
    )


def parse_elrs_profile(data: Mapping[str, object]) -> ElrsRadioProfile:
    """Converte um dicionário de perfil ``EdgeTX``/``ExpressLRS`` em ``ElrsRadioProfile``.

    Qualquer chave associada a segredo em texto claro (ex.: ``binding_phrase``) é
    sinalizada via ``plaintext_secret_detected=True`` sem jamais copiar ou registrar
    o valor do segredo em memória ou logs. Colisões *case-insensitive* entre chaves
    são registradas em ``duplicate_keys`` para bloqueio fail-closed.
    """
    plaintext_detected = False
    seen_keys: set[str] = set()
    duplicate_keys: list[str] = []

    # Normaliza o acesso por chave sem reter valores de chaves de segredo em texto claro.
    lookup: dict[str, object] = {}
    for key, value in data.items():
        lower_key = str(key).strip().lower()
        if lower_key in _PLAINTEXT_SECRET_KEYS:
            plaintext_detected = True
        if lower_key in seen_keys:
            if lower_key not in duplicate_keys:
                duplicate_keys.append(lower_key)
            continue
        seen_keys.add(lower_key)
        if lower_key in _PLAINTEXT_SECRET_KEYS:
            continue
        lookup[lower_key] = value

    raw_configured = _parse_strict_bool(lookup.get("binding_phrase_configured"))
    raw_hash = _normalize_optional_str(lookup.get("binding_phrase_sha256"))

    return ElrsRadioProfile(
        internal_rf=_normalize_upper_str(lookup.get("internal_rf")),
        channel_order=_normalize_upper_str(lookup.get("channel_order")),
        tx_version=_normalize_optional_str(lookup.get("tx_version")),
        rx_version=_normalize_optional_str(lookup.get("rx_version")),
        binding_phrase_sha256=raw_hash,
        binding_phrase_configured=bool(raw_configured),
        packet_rate_hz=_parse_strict_int(lookup.get("packet_rate_hz")),
        aux1_in_all_packets=_parse_strict_bool(lookup.get("aux1_in_all_packets")),
        plaintext_secret_detected=plaintext_detected,
        duplicate_keys=tuple(sorted(duplicate_keys)),
    )


def _audit_betaflight(
    parsed: ParsedBetaflightDiff,
    policy: BetaflightDiffPolicy,
    *,
    props_off_failsafe_verified: bool | None,
) -> tuple[list[AuditFinding], dict[str, object]]:
    """Executa todas as verificações fail-closed da Etapa 5 (Betaflight)."""
    findings: list[AuditFinding] = []

    if parsed.parse_errors:
        findings.append(
            AuditFinding(
                rule_id=BF_PARSE_ERROR,
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    "Foram detectadas diretivas malformadas no backup Betaflight diff all "
                    "(modo fail-closed)."
                ),
                expected="todas as diretivas Betaflight bem formadas",
                observed="; ".join(parsed.parse_errors),
            )
        )

    rx_serial_enabled = "RX_SERIAL" in parsed.features_enabled
    if policy.require_rx_serial_feature and not rx_serial_enabled:
        observed = "disabled (-RX_SERIAL)" if "RX_SERIAL" in parsed.features_disabled else "absent"
        findings.append(
            AuditFinding(
                rule_id="BF_FEATURE_RX_SERIAL",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message="A feature RX_SERIAL precisa estar habilitada no Betaflight diff all.",
                expected="feature RX_SERIAL",
                observed=observed,
            )
        )

    serial_rx_uarts = tuple(port.uart_id for port in parsed.serial_ports if port.has_serial_rx)
    if policy.require_serial_rx_uart and not serial_rx_uarts:
        findings.append(
            AuditFinding(
                rule_id="BF_SERIAL_RX_UART",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    "Nenhuma UART configurada com Serial RX (bitmask 64) em 'serial <uart> 64 ...'."
                ),
                expected="serial <uart> 64 ...",
                observed="nenhuma UART com bitmask 64",
            )
        )

    serialrx_provider = parsed.settings.get("serialrx_provider")
    expected_provider = policy.expected_serialrx_provider.strip().upper()
    if serialrx_provider != expected_provider:
        findings.append(
            AuditFinding(
                rule_id="BF_SERIALRX_PROVIDER",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    f"Protocolo serialrx_provider incompatível: esperado {expected_provider}."
                ),
                expected=expected_provider,
                observed=serialrx_provider or "absent",
            )
        )

    motor_pwm_protocol = parsed.settings.get("motor_pwm_protocol")
    expected_motor_proto = policy.expected_motor_pwm_protocol.strip().upper()
    if motor_pwm_protocol != expected_motor_proto:
        findings.append(
            AuditFinding(
                rule_id="BF_MOTOR_PWM_PROTOCOL",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    f"Protocolo de ESC motor_pwm_protocol incompatível: esperado {expected_motor_proto}."
                ),
                expected=expected_motor_proto,
                observed=motor_pwm_protocol or "absent",
            )
        )

    dshot_bidir = parsed.settings.get("dshot_bidir")
    if policy.require_dshot_bidir and policy.dshot_bidir_supported and dshot_bidir != "ON":
        findings.append(
            AuditFinding(
                rule_id="BF_DSHOT_BIDIR",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message="dshot_bidir deve estar ON quando o ESC suporta DShot bidirecional.",
                expected="ON",
                observed=dshot_bidir or "absent",
            )
        )

    expected_map = policy.expected_channel_map.strip().upper()
    if parsed.channel_map != expected_map:
        findings.append(
            AuditFinding(
                rule_id="BF_CHANNEL_MAP",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=f"Mapeamento de canais incompatível: esperado 'map {expected_map}'.",
                expected=expected_map,
                observed=parsed.channel_map or "absent",
            )
        )

    has_arm_aux1 = any(
        rule.mode_id == BETAFLIGHT_MODE_ARM_ID
        and rule.aux_channel == BETAFLIGHT_AUX1_CHANNEL_INDEX
        and rule.is_active
        for rule in parsed.aux_rules
    )
    if policy.require_arm_on_aux1 and not has_arm_aux1:
        findings.append(
            AuditFinding(
                rule_id="BF_AUX_ARM_AUX1",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    "Modo ARM (mode_id=0) não encontrado com faixa ativa em AUX1 (aux_channel=0)."
                ),
                expected="aux <slot> 0 0 <start> <end> (900 <= start < end <= 2100)",
                observed="absent_or_invalid",
            )
        )

    has_angle_mode = any(
        rule.mode_id == BETAFLIGHT_MODE_ANGLE_ID and rule.is_active for rule in parsed.aux_rules
    )
    if policy.require_angle_mode and not has_angle_mode:
        findings.append(
            AuditFinding(
                rule_id="BF_AUX_ANGLE_MODE",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message="Modo ANGLE (mode_id=1) não encontrado com faixa ativa na configuração aux.",
                expected="aux <slot> 1 <aux_channel> <start> <end> (900 <= start < end <= 2100)",
                observed="absent_or_invalid",
            )
        )

    failsafe_procedure = parsed.settings.get("failsafe_procedure")
    expected_failsafe = policy.expected_failsafe_procedure.strip().upper()
    if failsafe_procedure != expected_failsafe:
        findings.append(
            AuditFinding(
                rule_id="BF_FAILSAFE_PROCEDURE",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    f"Procedimento de failsafe inseguro ou ausente: esperado {expected_failsafe}."
                ),
                expected=expected_failsafe,
                observed=failsafe_procedure or "absent",
            )
        )

    effective_props_off = (
        props_off_failsafe_verified
        if props_off_failsafe_verified is not None
        else parsed.props_off_failsafe_marker
    )
    if policy.require_props_off_failsafe_test and not effective_props_off:
        findings.append(
            AuditFinding(
                rule_id="BF_PROPS_OFF_FAILSAFE_TEST",
                scope="betaflight",
                severity=AuditSeverity.ERROR,
                message=(
                    "Ausência de confirmação explícita do teste de failsafe em bancada sem hélices."
                ),
                expected="props_off_failsafe_verified=true",
                observed="false",
            )
        )

    summary: dict[str, object] = {
        "rx_serial_enabled": rx_serial_enabled,
        "serial_rx_uarts": list(serial_rx_uarts),
        "serialrx_provider": serialrx_provider,
        "motor_pwm_protocol": motor_pwm_protocol,
        "dshot_bidir": dshot_bidir,
        "channel_map": parsed.channel_map,
        "arm_on_aux1": has_arm_aux1,
        "angle_mode_configured": has_angle_mode,
        "failsafe_procedure": failsafe_procedure,
        "props_off_failsafe_verified": bool(effective_props_off),
        "parse_errors": list(parsed.parse_errors),
    }
    return findings, summary


def _audit_elrs(
    profile: ElrsRadioProfile,
    policy: ElrsRadioPolicy,
) -> tuple[list[AuditFinding], dict[str, object]]:
    """Executa todas as verificações fail-closed da Etapa 6 (EdgeTX & ExpressLRS)."""
    findings: list[AuditFinding] = []

    if profile.duplicate_keys:
        findings.append(
            AuditFinding(
                rule_id=ELRS_DUPLICATE_KEY,
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=(
                    "Detectadas chaves JSON duplicadas ou com colisão case-insensitive "
                    "no perfil EdgeTX/ExpressLRS."
                ),
                expected="chaves únicas (case-insensitive)",
                observed=", ".join(profile.duplicate_keys),
            )
        )

    expected_rf = policy.expected_internal_rf.strip().upper()
    if profile.internal_rf != expected_rf:
        findings.append(
            AuditFinding(
                rule_id="ELRS_INTERNAL_RF",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=f"EdgeTX Internal RF incompatível: esperado {expected_rf}.",
                expected=expected_rf,
                observed=profile.internal_rf or "absent",
            )
        )

    expected_order = policy.expected_channel_order.strip().upper()
    if profile.channel_order != expected_order:
        findings.append(
            AuditFinding(
                rule_id="ELRS_CHANNEL_ORDER",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=f"Ordem de canais EdgeTX incompatível: esperada {expected_order}.",
                expected=expected_order,
                observed=profile.channel_order or "absent",
            )
        )

    tx_major = _extract_major_version(profile.tx_version)
    rx_major = _extract_major_version(profile.rx_version)
    major_match = tx_major is not None and rx_major is not None and tx_major == rx_major
    if policy.require_matching_major_version and not major_match:
        findings.append(
            AuditFinding(
                rule_id="ELRS_MAJOR_VERSION_MATCH",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=(
                    "Versão major do ExpressLRS incompatível ou malformada entre TX e RX "
                    "(exige mesma família major, ex.: 3.x <-> 3.x)."
                ),
                expected="tx_major == rx_major (semver válido)",
                observed=f"tx={profile.tx_version or 'absent'}, rx={profile.rx_version or 'absent'}",
            )
        )

    if profile.plaintext_secret_detected:
        findings.append(
            AuditFinding(
                rule_id="ELRS_BINDING_PHRASE_NO_PLAINTEXT",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=(
                    "Detectado segredo de binding phrase em texto claro na entrada; "
                    "forneça apenas hash SHA-256 ou indicador booleano de presença."
                ),
                expected="apenas binding_phrase_sha256 ou binding_phrase_configured",
                observed="plaintext_key_detected (redacted)",
            )
        )

    hash_present = profile.binding_phrase_sha256 is not None
    hash_valid = bool(
        profile.binding_phrase_sha256 is not None
        and _SHA256_HEX_RE.match(profile.binding_phrase_sha256)
    )
    if hash_present and not hash_valid:
        findings.append(
            AuditFinding(
                rule_id="ELRS_BINDING_PHRASE",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message="Hash SHA-256 da binding phrase inválido (esperados 64 dígitos hexadecimais).",
                expected="sha256 hex de 64 caracteres",
                observed="invalid_sha256_format",
            )
        )
    elif policy.require_binding_phrase and not (hash_valid or profile.binding_phrase_configured):
        findings.append(
            AuditFinding(
                rule_id="ELRS_BINDING_PHRASE",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=(
                    "Binding phrase não configurada (ausência de hash SHA-256 válido "
                    "ou confirmação booleana de presença)."
                ),
                expected="binding_phrase_sha256 válido ou binding_phrase_configured=true",
                observed="absent",
            )
        )

    rate = profile.packet_rate_hz
    rate_valid = rate is not None and policy.min_packet_rate_hz <= rate <= policy.max_packet_rate_hz
    if not rate_valid:
        findings.append(
            AuditFinding(
                rule_id="ELRS_PACKET_RATE_HZ",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=(
                    f"Taxa de pacotes ExpressLRS fora da faixa permitida "
                    f"({policy.min_packet_rate_hz}-{policy.max_packet_rate_hz} Hz)."
                ),
                expected=f"{policy.min_packet_rate_hz}..{policy.max_packet_rate_hz} Hz",
                observed=str(rate) if rate is not None else "absent",
            )
        )

    if policy.require_aux1_all_packets and profile.aux1_in_all_packets is not True:
        findings.append(
            AuditFinding(
                rule_id="ELRS_AUX1_ALL_PACKETS",
                scope="elrs",
                severity=AuditSeverity.ERROR,
                message=(
                    "Canal AUX1 (ARM) deve ser transmitido em todos os pacotes do enlace ExpressLRS."
                ),
                expected="aux1_in_all_packets=true",
                observed=str(profile.aux1_in_all_packets).lower()
                if profile.aux1_in_all_packets is not None
                else "absent",
            )
        )

    summary: dict[str, object] = {
        "internal_rf": profile.internal_rf,
        "channel_order": profile.channel_order,
        "tx_version": profile.tx_version,
        "rx_version": profile.rx_version,
        "major_version_match": major_match,
        "binding_phrase_configured": bool(hash_valid or profile.binding_phrase_configured),
        "binding_phrase_hash_valid": hash_valid,
        "plaintext_secret_detected": profile.plaintext_secret_detected,
        "packet_rate_hz": profile.packet_rate_hz,
        "aux1_in_all_packets": profile.aux1_in_all_packets,
        "duplicate_keys": list(profile.duplicate_keys),
    }
    return findings, summary


def audit_flight_config(
    diff_text: str,
    elrs_profile: ElrsRadioProfile | Mapping[str, object],
    *,
    betaflight_policy: BetaflightDiffPolicy | None = None,
    elrs_policy: ElrsRadioPolicy | None = None,
    props_off_failsafe_verified: bool | None = None,
) -> FlightConfigAuditResult:
    """Audita um backup ``Betaflight diff all`` e um perfil ``EdgeTX``/``ExpressLRS``."""
    bf_policy = betaflight_policy or BetaflightDiffPolicy()
    radio_policy = elrs_policy or ElrsRadioPolicy()

    parsed_diff = parse_betaflight_diff(diff_text)
    parsed_profile = (
        elrs_profile
        if isinstance(elrs_profile, ElrsRadioProfile)
        else parse_elrs_profile(elrs_profile)
    )

    bf_findings, bf_summary = _audit_betaflight(
        parsed_diff,
        bf_policy,
        props_off_failsafe_verified=props_off_failsafe_verified,
    )
    elrs_findings, elrs_summary = _audit_elrs(parsed_profile, radio_policy)

    cross_findings: list[AuditFinding] = []
    if (
        parsed_diff.channel_map is not None
        and parsed_profile.channel_order is not None
        and not parsed_diff.channel_map.startswith(parsed_profile.channel_order)
    ):
        cross_findings.append(
            AuditFinding(
                rule_id="CROSS_CHANNEL_MAP_CONSISTENCY",
                scope="cross_check",
                severity=AuditSeverity.ERROR,
                message=(
                    "Divergência entre o mapeamento de canais do Betaflight e a ordem "
                    "de canais configurada no EdgeTX."
                ),
                expected=f"Betaflight map iniciando com {parsed_profile.channel_order}",
                observed=f"Betaflight={parsed_diff.channel_map}, EdgeTX={parsed_profile.channel_order}",
            )
        )

    all_findings = tuple([*bf_findings, *elrs_findings, *cross_findings])
    has_errors = any(finding.severity is AuditSeverity.ERROR for finding in all_findings)

    return FlightConfigAuditResult(
        passed=not has_errors,
        findings=all_findings,
        betaflight_summary=bf_summary,
        elrs_summary=elrs_summary,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser de argumentos da CLI determinística para CI."""
    parser = argparse.ArgumentParser(
        prog="betaflight_elrs_audit.py",
        description=(
            "Audita deterministicamente backups 'Betaflight diff all' e perfis "
            "EdgeTX/ExpressLRS em modo fail-closed para pipelines de CI."
        ),
    )
    parser.add_argument(
        "--diff",
        required=True,
        type=Path,
        help="Caminho para o arquivo de backup 'Betaflight diff all'.",
    )
    parser.add_argument(
        "--radio",
        required=True,
        type=Path,
        help="Caminho para o arquivo JSON do perfil EdgeTX/ExpressLRS.",
    )
    parser.add_argument(
        "--props-off-failsafe-verified",
        action="store_true",
        default=None,
        help="Confirma explicitamente que o teste de failsafe sem hélices foi executado.",
    )
    parser.add_argument(
        "--no-dshot-bidir-support",
        action="store_true",
        help="Desabilita a exigência de dshot_bidir = ON para ESCs sem suporte bidirecional.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório completo em formato JSON determinístico na saída padrão.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada de linha de comando para uso determinístico em CI."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        diff_text = args.diff.read_text(encoding="utf-8")
        radio_text = args.radio.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"Erro ao carregar arquivos de entrada: {exc}", file=sys.stderr)
        return 2

    radio_input: ElrsRadioProfile | dict[str, Any]
    try:
        radio_input = load_strict_json(radio_text)
    except DuplicateJsonKeyError as exc:
        radio_input = ElrsRadioProfile(duplicate_keys=exc.duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"Erro ao carregar arquivos de entrada: {exc}", file=sys.stderr)
        return 2

    bf_policy = BetaflightDiffPolicy(dshot_bidir_supported=not args.no_dshot_bidir_support)
    result = audit_flight_config(
        diff_text,
        radio_input,
        betaflight_policy=bf_policy,
        props_off_failsafe_verified=args.props_off_failsafe_verified,
    )

    if args.json:
        print(result.to_json())
    else:
        status_label = "APROVADO" if result.passed else "REPROVADO"
        print(f"Auditoria Betaflight/ELRS: {status_label} (erros={len(result.errors)})")
        for finding in result.findings:
            print(f"- [{finding.severity.value}] {finding.rule_id}: {finding.message}")

    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
