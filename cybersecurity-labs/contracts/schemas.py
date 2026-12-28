"""Schemas fechados e imutáveis para os 10 laboratórios de cibersegurança defensiva."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from contracts.errors import SchemaValidationError


def reject_unknown_fields(
    payload: Mapping[str, Any],
    allowed_fields: frozenset[str],
    schema_name: str,
) -> None:
    """Valida que nenhum campo desconhecido está presente no payload."""
    if not isinstance(payload, Mapping):
        raise SchemaValidationError(f"{schema_name}: payload deve ser um mapeamento JSON/dict.")
    unknown = sorted(set(payload.keys()) - allowed_fields)
    if unknown:
        raise SchemaValidationError(
            f"{schema_name}: campos desconhecidos rejeitados (fail-closed): {', '.join(unknown)}"
        )


class Severity(str, Enum):
    """Severidade padronizada de eventos, alertas e vulnerabilidades."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# --- Lab 01: Password Strength Checker ---


class PasswordStrength(str, Enum):
    """Classificação determinística de força de senha."""

    VERY_WEAK = "muito_fraca"
    WEAK = "fraca"
    FAIR = "razoavel"
    STRONG = "forte"
    VERY_STRONG = "muito_forte"


@dataclass(frozen=True, slots=True)
class PasswordAssessment:
    """Resultado em memória da avaliação de senha (nunca contém a senha em texto claro)."""

    length: int
    entropy_bits: float
    score: int
    strength: PasswordStrength
    has_lower: bool
    has_upper: bool
    has_digit: bool
    has_symbol: bool
    feedback: tuple[str, ...] = field(default_factory=tuple)


# --- Lab 02: File Integrity Monitor (FIM) ---


@dataclass(frozen=True, slots=True)
class FimBaselineEntry:
    """Registro de integridade SHA-256 de um arquivo monitorado."""

    relative_path: str
    sha256_hex: str
    size_bytes: int
    mtime_ns: int


@dataclass(frozen=True, slots=True)
class FimDiffReport:
    """Relatório determinístico de verificação de integridade de arquivos."""

    root_dir: str
    checked_files: int
    added: tuple[str, ...]
    modified: tuple[str, ...]
    removed: tuple[str, ...]

    @property
    def is_clean(self) -> bool:
        return not (self.added or self.modified or self.removed)


# --- Lab 03: Log Analyzer ---


@dataclass(frozen=True, slots=True)
class LogAlert:
    """Alerta gerado a partir da análise determinística de logs Linux."""

    rule_id: str
    severity: Severity
    source_ip: str | None
    count: int
    summary: str


@dataclass(frozen=True, slots=True)
class LogAnalysisReport:
    """Resumo estruturado da análise de logs de sistema."""

    source_name: str
    lines_processed: int
    alerts: tuple[LogAlert, ...]


# --- Lab 04: Home Network Monitor ---


@dataclass(frozen=True, slots=True)
class NetworkDevice:
    """Dispositivo inventariado na sub-rede autorizada."""

    ip_address: str
    mac_address: str
    open_ports: tuple[int, ...] = field(default_factory=tuple)
    hostname: str | None = None


@dataclass(frozen=True, slots=True)
class NetworkAlert:
    """Alerta de mudança de dispositivo, MAC ou porta na rede monitorada."""

    alert_type: str
    severity: Severity
    ip_address: str
    mac_address: str
    detail: str


@dataclass(frozen=True, slots=True)
class NetworkScanReport:
    """Relatório de monitoramento de rede autorizada."""

    authorized_cidr: str
    devices_seen: int
    alerts: tuple[NetworkAlert, ...]


# --- Lab 05: Security Headers Checker ---


class HeaderStatus(str, Enum):
    """Situação de um cabeçalho HTTP de segurança."""

    PRESENT_SECURE = "present_secure"
    PRESENT_INSECURE = "present_insecure"
    MISSING = "missing"


@dataclass(frozen=True, slots=True)
class HeaderCheckResult:
    """Avaliação individual de um cabeçalho HTTP de segurança."""

    header_name: str
    status: HeaderStatus
    observed_value: str | None
    recommendation: str


@dataclass(frozen=True, slots=True)
class SecurityHeadersReport:
    """Relatório consolidado da inspeção de cabeçalhos HTTP."""

    target_url: str
    http_status: int
    results: tuple[HeaderCheckResult, ...]
    score: int


# --- Lab 06: Mini SIEM Dashboard ---

SIEM_EVENT_FIELDS: frozenset[str] = frozenset(
    {
        "event_id",
        "timestamp",
        "source",
        "event_type",
        "severity",
        "host",
        "message",
        "source_ip",
        "tags",
    }
)


@dataclass(frozen=True, slots=True)
class SiemEvent:
    """Schema fechado para eventos ingeridos no Mini SIEM."""

    event_id: str
    timestamp: str
    source: str
    event_type: str
    severity: Severity
    host: str
    message: str
    source_ip: str | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> SiemEvent:
        reject_unknown_fields(payload, SIEM_EVENT_FIELDS, "SiemEvent")
        required = ("event_id", "timestamp", "source", "event_type", "severity", "host", "message")
        for key in required:
            value = payload.get(key)
            if not isinstance(value, str) or not value.strip():
                raise SchemaValidationError(
                    f"SiemEvent: campo obrigatório '{key}' ausente ou inválido."
                )
        try:
            severity = Severity(payload["severity"])
        except ValueError as exc:
            raise SchemaValidationError(
                f"SiemEvent: severidade inválida '{payload['severity']}'."
            ) from exc

        raw_ip = payload.get("source_ip")
        if raw_ip is not None and not isinstance(raw_ip, str):
            raise SchemaValidationError("SiemEvent: 'source_ip' deve ser string ou nulo.")

        raw_tags = payload.get("tags", ())
        if not isinstance(raw_tags, (list, tuple)) or not all(
            isinstance(tag, str) for tag in raw_tags
        ):
            raise SchemaValidationError("SiemEvent: 'tags' deve ser uma lista de strings.")

        return cls(
            event_id=payload["event_id"].strip(),
            timestamp=payload["timestamp"].strip(),
            source=payload["source"].strip(),
            event_type=payload["event_type"].strip(),
            severity=severity,
            host=payload["host"].strip(),
            message=payload["message"].strip(),
            source_ip=raw_ip.strip() if isinstance(raw_ip, str) and raw_ip.strip() else None,
            tags=tuple(raw_tags),
        )


# --- Lab 07: Phishing Awareness Simulator ---


@dataclass(frozen=True, slots=True)
class PhishingSimulationResult:
    """Feedback educativo em memória (nunca persiste nem ecoa credenciais/PII)."""

    scenario_id: str
    submitted_non_empty_input: bool
    stored_credentials: bool
    red_flags: tuple[str, ...]
    guidance: str


# --- Lab 08: Host Hardening Auditor ---


class HardeningStatus(str, Enum):
    """Resultado explícito de cada verificação de hardening Linux."""

    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class HardeningCheckResult:
    """Resultado individual de uma verificação de hardening."""

    check_id: str
    category: str
    status: HardeningStatus
    detail: str
    remediation: str


@dataclass(frozen=True, slots=True)
class HardeningAuditReport:
    """Relatório completo da auditoria de hardening em modo somente leitura."""

    hostname: str
    read_only: bool
    checks: tuple[HardeningCheckResult, ...]


# --- Lab 09: Vulnerability Management Tracker ---


class VulnerabilityStatus(str, Enum):
    """Máquina de estados fechada do ciclo de remediação de vulnerabilidades."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    REMEDIATED = "remediated"
    VERIFIED = "verified"


VALID_VULN_TRANSITIONS: dict[VulnerabilityStatus, frozenset[VulnerabilityStatus]] = {
    VulnerabilityStatus.OPEN: frozenset({VulnerabilityStatus.IN_PROGRESS}),
    VulnerabilityStatus.IN_PROGRESS: frozenset({VulnerabilityStatus.REMEDIATED}),
    VulnerabilityStatus.REMEDIATED: frozenset(
        {VulnerabilityStatus.VERIFIED, VulnerabilityStatus.IN_PROGRESS}
    ),
    VulnerabilityStatus.VERIFIED: frozenset(),
}

VULN_CREATE_FIELDS: frozenset[str] = frozenset(
    {"vuln_id", "title", "asset", "severity", "remediation_plan", "cve_id"}
)


@dataclass(frozen=True, slots=True)
class VulnerabilityRecord:
    """Registro auditado de vulnerabilidade no Vulnerability Management Tracker."""

    vuln_id: str
    title: str
    asset: str
    severity: Severity
    status: VulnerabilityStatus
    remediation_plan: str
    cve_id: str | None = None
    created_at: str = ""
    updated_at: str = ""


# --- Lab 10: Incident Response Lab ---


@dataclass(frozen=True, slots=True)
class IncidentEvidenceItem:
    """Item individual de evidência com hash SHA-256 imutável."""

    relative_path: str
    sha256_hex: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class ChainOfCustodyManifest:
    """Manifesto de cadeia de custódia verificado antes de qualquer análise DFIR."""

    incident_id: str
    collected_at: str
    collector: str
    items: tuple[IncidentEvidenceItem, ...]


@dataclass(frozen=True, slots=True)
class IncidentReport:
    """Relatório estruturado de resposta a incidentes (DFIR)."""

    incident_id: str
    manifest_verified: bool
    timeline: tuple[str, ...]
    root_cause: str
    containment_actions: tuple[str, ...]
    recovery_steps: tuple[str, ...]
