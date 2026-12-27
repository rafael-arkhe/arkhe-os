"""Interfaces (Protocols) dos 10 laboratórios e adaptador de banco parametrizado."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from contracts.schemas import (
    ChainOfCustodyManifest,
    FimDiffReport,
    HardeningAuditReport,
    IncidentReport,
    LogAnalysisReport,
    NetworkDevice,
    NetworkScanReport,
    PasswordAssessment,
    PhishingSimulationResult,
    SecurityHeadersReport,
    SiemEvent,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


class ParameterizedDbAdapter(Protocol):
    """Contrato mínimo de adaptador SQLite/PostgreSQL com queries 100% parametrizadas."""

    dialect: str

    def execute(self, sql: str, params: Sequence[Any] = ()) -> Any: ...

    def query_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]: ...


class PasswordCheckerProtocol(Protocol):
    def evaluate(self, password: str) -> PasswordAssessment: ...


class FileIntegrityMonitorProtocol(Protocol):
    def create_baseline(self, root_dir: Path, db_path: Path) -> int: ...

    def verify(self, root_dir: Path, db_path: Path) -> FimDiffReport: ...


class LogAnalyzerProtocol(Protocol):
    def analyze_file(self, log_path: Path) -> LogAnalysisReport: ...


class NetworkMonitorProtocol(Protocol):
    def record_observation(self, devices: Sequence[NetworkDevice]) -> NetworkScanReport: ...


class SecurityHeadersCheckerProtocol(Protocol):
    def inspect_url(self, url: str) -> SecurityHeadersReport: ...


class SiemIngestorProtocol(Protocol):
    def parse_event(self, payload: Mapping[str, Any]) -> SiemEvent: ...


class PhishingSimulatorProtocol(Protocol):
    def evaluate_submission(
        self, scenario_id: str, form_fields: Mapping[str, str]
    ) -> PhishingSimulationResult: ...


class HostHardeningAuditorProtocol(Protocol):
    def run_audit(self, *, read_only: bool = True) -> HardeningAuditReport: ...


class VulnerabilityTrackerProtocol(Protocol):
    def create_finding(self, payload: Mapping[str, Any]) -> VulnerabilityRecord: ...

    def transition_status(
        self, vuln_id: str, new_status: VulnerabilityStatus, *, actor: str, note: str
    ) -> VulnerabilityRecord: ...


class IncidentResponseLabProtocol(Protocol):
    def preserve_evidence(
        self, incident_id: str, raw_evidence_dir: Path, manifest_path: Path, *, collector: str
    ) -> ChainOfCustodyManifest: ...

    def analyze_incident(
        self, raw_evidence_dir: Path, manifest_path: Path, report_dir: Path
    ) -> IncidentReport: ...
