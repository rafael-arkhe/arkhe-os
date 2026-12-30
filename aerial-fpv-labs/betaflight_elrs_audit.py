"""Invólucro fino de auditoria Betaflight + EdgeTX/ExpressLRS delegado ao núcleo Rust.

Toda a lógica de parsing estrito F0.1 (`USF-CANON-1`), semântica *last-write-wins*
(`uart_id`/`slot_index`), rejeição de diretivas malformadas e detecção de chaves JSON
duplicadas/colisões *case-insensitive* reside exclusivamente no binário canônico
``arkhe-fpv-gate`` (subcomando ``audit-flight``).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from types import MappingProxyType

_LABS_ROOT = Path(__file__).resolve().parent
if str(_LABS_ROOT) not in sys.path:
    sys.path.insert(0, str(_LABS_ROOT))

from validator import ARKHE_FPV_GATE_BIN_ENV, find_arkhe_fpv_gate_binary  # noqa: E402

BETAFLIGHT_SERIAL_RX_FUNCTION_BIT = 64
BETAFLIGHT_MODE_ARM_ID = 0
BETAFLIGHT_MODE_ANGLE_ID = 1
BETAFLIGHT_AUX1_CHANNEL_INDEX = 0
BETAFLIGHT_AUX_MIN_US = 900
BETAFLIGHT_AUX_MAX_US = 2100

_REPO_ROOT = Path(__file__).resolve().parents[1]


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
    min_major_version: int = 3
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


def _run_fpv_gate(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Invoca o binário canônico ``arkhe-fpv-gate`` sem shell intermediário."""
    binary = find_arkhe_fpv_gate_binary()
    if binary is None:
        env_bin = os.environ.get(ARKHE_FPV_GATE_BIN_ENV, "").strip()
        if env_bin:
            raise RuntimeError(
                f"FAIL_CLOSED: binário canônico configurado em {ARKHE_FPV_GATE_BIN_ENV} "
                f"não existe: {env_bin}"
            )
        build = subprocess.run(
            ["cargo", "build", "-p", "arkhe-fpv-gate", "--bin", "arkhe-fpv-gate"],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        built = _REPO_ROOT / "target/debug/arkhe-fpv-gate"
        if build.returncode == 0 and built.is_file():
            binary = built
        else:
            raise RuntimeError(
                f"FAIL_CLOSED: binário canônico arkhe-fpv-gate indisponível: {build.stderr.strip()}"
            )

    return subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _decode_audit_result(payload: Mapping[str, object]) -> FlightConfigAuditResult:
    """Converte o JSON emitido por ``arkhe-fpv-gate audit-flight`` em ``FlightConfigAuditResult``."""
    raw_findings = payload.get("findings", [])
    if not isinstance(raw_findings, list):
        raise ValueError("FAIL_CLOSED: campo 'findings' inválido na saída do arkhe-fpv-gate.")

    findings = tuple(
        AuditFinding(
            rule_id=str(item["rule_id"]),
            scope=str(item["scope"]),
            severity=AuditSeverity(str(item["severity"])),
            message=str(item["message"]),
            expected=str(item["expected"]),
            observed=str(item["observed"]),
        )
        for item in raw_findings
    )
    bf_summary = payload.get("betaflight_summary", {})
    elrs_summary = payload.get("elrs_summary", {})
    if not isinstance(bf_summary, dict) or not isinstance(elrs_summary, dict):
        raise ValueError("FAIL_CLOSED: resumos inválidos na saída do arkhe-fpv-gate.")

    return FlightConfigAuditResult(
        passed=bool(payload.get("passed", False)),
        findings=findings,
        betaflight_summary=bf_summary,
        elrs_summary=elrs_summary,
    )


def parse_betaflight_diff(diff_text: str) -> ParsedBetaflightDiff:
    """Delega o parsing estrito F0.1 de ``Betaflight diff all`` ao binário ``arkhe-fpv-gate``."""
    with tempfile.TemporaryDirectory(prefix="arkhe-fpv-diff-") as tmp_dir:
        diff_path = Path(tmp_dir) / "diff_all.txt"
        diff_path.write_text(diff_text, encoding="utf-8")
        proc = _run_fpv_gate(["audit-flight", "--diff", str(diff_path), "--parse-diff-only"])

    if proc.returncode != 0:
        raise ValueError(proc.stderr.strip() or "FAIL_CLOSED [BF_PARSE_ERROR]: falha no parsing.")

    data = json.loads(proc.stdout)
    return ParsedBetaflightDiff(
        features_enabled=frozenset(data["features_enabled"]),
        features_disabled=frozenset(data["features_disabled"]),
        serial_ports=tuple(SerialPortConfig(**port) for port in data["serial_ports"]),
        channel_map=data["channel_map"],
        aux_rules=tuple(AuxRule(**rule) for rule in data["aux_rules"]),
        settings=MappingProxyType(dict(data["settings"])),
        props_off_failsafe_marker=bool(data["props_off_failsafe_marker"]),
    )


def parse_elrs_profile(data: Mapping[str, object]) -> ElrsRadioProfile:
    """Delega o parsing estrito F0.1 do perfil ``EdgeTX``/``ExpressLRS`` ao binário ``arkhe-fpv-gate``."""
    with tempfile.TemporaryDirectory(prefix="arkhe-fpv-radio-") as tmp_dir:
        radio_path = Path(tmp_dir) / "elrs_profile.json"
        radio_path.write_text(json.dumps(dict(data), ensure_ascii=False), encoding="utf-8")
        proc = _run_fpv_gate(["audit-flight", "--radio", str(radio_path), "--parse-radio-only"])

    if proc.returncode != 0:
        raise ValueError(
            proc.stderr.strip() or "FAIL_CLOSED [ELRS_STRICT_PARSE_ERROR]: falha no parsing."
        )

    parsed = json.loads(proc.stdout)
    return ElrsRadioProfile(
        internal_rf=parsed["internal_rf"],
        channel_order=parsed["channel_order"],
        tx_version=parsed["tx_version"],
        rx_version=parsed["rx_version"],
        binding_phrase_sha256=parsed["binding_phrase_sha256"],
        binding_phrase_configured=bool(parsed["binding_phrase_configured"]),
        packet_rate_hz=parsed["packet_rate_hz"],
        aux1_in_all_packets=parsed["aux1_in_all_packets"],
        plaintext_secret_detected=bool(parsed["plaintext_secret_detected"]),
    )


def audit_flight_config(
    diff_text: str,
    elrs_profile: ElrsRadioProfile | Mapping[str, object],
    *,
    betaflight_policy: BetaflightDiffPolicy | None = None,
    elrs_policy: ElrsRadioPolicy | None = None,
    props_off_failsafe_verified: bool | None = None,
) -> FlightConfigAuditResult:
    """Delega a auditoria completa (Betaflight + EdgeTX/ExpressLRS) ao binário ``arkhe-fpv-gate``."""
    radio_dict: Mapping[str, object] = (
        asdict(elrs_profile) if isinstance(elrs_profile, ElrsRadioProfile) else dict(elrs_profile)
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-fpv-audit-") as tmp_dir:
        tmp = Path(tmp_dir)
        diff_path = tmp / "diff_all.txt"
        radio_path = tmp / "elrs_profile.json"
        diff_path.write_text(diff_text, encoding="utf-8")
        radio_path.write_text(json.dumps(radio_dict, ensure_ascii=False), encoding="utf-8")

        cmd = [
            "audit-flight",
            "--diff",
            str(diff_path),
            "--radio",
            str(radio_path),
            "--format",
            "json",
        ]
        if betaflight_policy is not None:
            bf_pol_path = tmp / "bf_policy.json"
            bf_pol_path.write_text(
                json.dumps(asdict(betaflight_policy), ensure_ascii=False),
                encoding="utf-8",
            )
            cmd.extend(["--bf-policy", str(bf_pol_path)])
        if elrs_policy is not None:
            elrs_pol_path = tmp / "elrs_policy.json"
            elrs_pol_path.write_text(
                json.dumps(asdict(elrs_policy), ensure_ascii=False),
                encoding="utf-8",
            )
            cmd.extend(["--elrs-policy", str(elrs_pol_path)])
        if props_off_failsafe_verified is not None:
            flag_val = "true" if props_off_failsafe_verified else "false"
            cmd.append(f"--props-off-failsafe-verified={flag_val}")

        proc = _run_fpv_gate(cmd)

    if proc.returncode not in (0, 2):
        raise ValueError(proc.stderr.strip() or "FAIL_CLOSED: erro ao executar arkhe-fpv-gate.")

    return _decode_audit_result(json.loads(proc.stdout))


def _build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser de argumentos da CLI determinística para CI."""
    parser = argparse.ArgumentParser(
        prog="betaflight_elrs_audit.py",
        description=(
            "Audita deterministicamente backups 'Betaflight diff all' e perfis "
            "EdgeTX/ExpressLRS em modo fail-closed delegando ao binário arkhe-fpv-gate."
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
    """Ponto de entrada CLI fino que delega diretamente ao binário ``arkhe-fpv-gate``."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    cmd = [
        "audit-flight",
        "--diff",
        str(args.diff),
        "--radio",
        str(args.radio),
        "--format",
        "json" if args.json else "text",
    ]
    if args.props_off_failsafe_verified:
        cmd.append("--props-off-failsafe-verified=true")
    if args.no_dshot_bidir_support:
        cmd.append("--no-dshot-bidir-support")

    try:
        proc = _run_fpv_gate(cmd)
    except RuntimeError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    if proc.returncode == 0:
        sys.stdout.write(proc.stdout)
        return 0
    if proc.returncode == 2:
        sys.stdout.write(proc.stdout)
        return 1

    sys.stderr.write(proc.stderr or "FAIL_CLOSED: erro ao executar arkhe-fpv-gate.\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
