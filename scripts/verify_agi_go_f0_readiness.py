#!/usr/bin/env python3
"""Verificador CLI offline fail-closed de prontidão da Fase F0 do AGI.go.

Contrato de interface e esquema de relatório JSON (Commit 1):
- Somente leitura (read-only) e fail-closed, compatível com `python3 -O` (sem `assert`).
- Valida inventário fechado dos 8 schemas `docs/contracts/AGI-GO-*.schema.json`
  (Draft 2020-12 e uniformidade `x-aos-contract`), paridade da trava epistêmica em
  `docs/ARKHE-AGI-GO-V0.1-BASELINE.md` e `docs/contracts/agi-go-adversarial-matrix-v0.1.json`,
  ausência absoluta de arquivos `.go` no repositório e inventário/hashes `sha256:` dos
  `required_artifacts` de `AGI-GO-B01..B05` em `OPEN (BLOCKING)` com
  `evidence_status == "NOT_COLLECTED"`.
- Emite saída JSON determinística (`sort_keys=True`) pronta para consumo por revisor
  independente (`verifier_identity != executor_identity`, `D-004`/`AGI-GO-I09`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

CONTRACT_ID = "ARKHE-AGI-GO-F0-READINESS-v0.1"
REPORT_SCHEMA_VERSION = "agi-go.f0.readiness_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

BASELINE_DOC_REL = Path("docs/ARKHE-AGI-GO-V0.1-BASELINE.md")
ADVERSARIAL_MATRIX_REL = Path("docs/contracts/agi-go-adversarial-matrix-v0.1.json")
CONTRACTS_DIR_REL = Path("docs/contracts")

EXPECTED_AGI_GO_SCHEMAS: tuple[str, ...] = (
    "docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json",
    "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
    "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
    "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json",
    "docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
    "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
)

EXPECTED_SCHEMA_X_AOS_VERSION = "1.0.0-draft"
EXPECTED_SCHEMA_EPISTEMIC_STATUS = "SPECIFIED"
EXPECTED_SCHEMA_IMPLEMENTATION_LOCK = "NOT_AUTHORIZED"

EXPECTED_MATRIX_EPISTEMIC_LOCKS: dict[str, Any] = {
    "architecture": "ARCHITECTURE_DRAFT",
    "implementation": "NOT_AUTHORIZED",
    "code_gen": "NOT_AUTHORIZED",
    "fixtures": "NOT_AUTHORIZED",
    "tests": "NOT_RUN",
    "homologation": "NOT_ESTABLISHED",
    "independent_reproduction": "PENDING",
    "freeze": "NOT_AUTHORIZED",
    "go_runtime_files_permitted": False,
}

EXPECTED_BASELINE_LOCK_MARKERS: tuple[str, ...] = (
    "ARCHITECTURE_DRAFT",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "CODE_GEN = NOT_AUTHORIZED",
    "FIXTURES = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "NOT_RUN",
    "NOT_ESTABLISHED",
    "PENDING",
)

FORBIDDEN_BASELINE_PROMOTIONS: tuple[str, ...] = (
    "HOMOLOGATION = ESTABLISHED",
    "FREEZE = AUTHORIZED",
    "IMPLEMENTATION = AUTHORIZED",
    "CODE_GEN = AUTHORIZED",
    "FIXTURES = AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "IMPLEMENTATION_AUTHORIZED",
)

EPISTEMIC_PROHIBITION_MARKERS: tuple[str, ...] = (
    "não pode",
    "proibid",
    "sem referência",
    "sem relatório",
    "não declara",
    "nunca",
    "vedad",
)

EXPECTED_F0_BLOCKER_IDS: tuple[str, ...] = (
    "AGI-GO-B01",
    "AGI-GO-B02",
    "AGI-GO-B03",
    "AGI-GO-B04",
    "AGI-GO-B05",
)

EXPECTED_BLOCKER_STATUS = "OPEN (BLOCKING)"
EXPECTED_BLOCKER_EVIDENCE_STATUS = "NOT_COLLECTED"

INDEPENDENT_REVIEW_CONTRACT: dict[str, Any] = {
    "auto_promotion_allowed": False,
    "decision_ref": "D-004",
    "identity_separation_rule": "verifier_identity != executor_identity",
    "independent_verifier_required": True,
    "invariant_ref": "AGI-GO-I09",
    "read_only": True,
    "self_attestation_allowed": False,
}


class AgiGoF0ReadinessError(ValueError):
    """Erro fail-closed lançado em violações de leitura, CLI ou estrutura."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed determinística registrada pelo verificador."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class CheckResult:
    """Resultado determinístico de uma etapa do verificador AGI-GO F0."""

    name: str
    passed: bool
    code: str
    violations: tuple[Violation, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "details": self.details,
            "name": self.name,
            "passed": self.passed,
            "violations": [item.to_dict() for item in self.violations],
        }


@dataclass(frozen=True)
class ReadinessReport:
    """Relatório JSON determinístico de prontidão AGI-GO F0 para revisão independente."""

    mode: str
    repo_root: str
    passed: bool
    status: str
    checks: tuple[CheckResult, ...]
    violations: tuple[Violation, ...]
    schemas: tuple[dict[str, Any], ...] = ()
    blockers: tuple[dict[str, Any], ...] = ()
    required_artifacts_sha256: dict[str, str] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "blockers": list(self.blockers),
            "checks": [check.to_dict() for check in self.checks],
            "contract_id": CONTRACT_ID,
            "independent_review_contract": dict(INDEPENDENT_REVIEW_CONTRACT),
            "mode": self.mode,
            "passed": self.passed,
            "repo_root": self.repo_root,
            "required_artifacts_sha256": dict(
                sorted((self.required_artifacts_sha256 or {}).items())
            ),
            "schema_version": REPORT_SCHEMA_VERSION,
            "schemas": list(self.schemas),
            "status": self.status,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary

        canonical_bytes = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        payload["report_digest"] = f"sha256:{hashlib.sha256(canonical_bytes).hexdigest()}"
        return payload


def format_report_json(report: ReadinessReport) -> str:
    """Serializa o relatório em JSON determinístico com chaves ordenadas."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def verify_f0_readiness(repo_root: Path = REPO_ROOT_DEFAULT) -> ReadinessReport:
    """Executa a verificação offline fail-closed de prontidão da Fase F0."""
    raise AgiGoF0ReadinessError(
        "NOT_IMPLEMENTED",
        f"verificação F0 pendente de implementação completa para {repo_root.as_posix()}",
    )


def run_self_test(repo_root: Path = REPO_ROOT_DEFAULT) -> ReadinessReport:
    """Executa autoteste determinístico fail-closed compatível com `python3 -O`."""
    raise AgiGoF0ReadinessError(
        "NOT_IMPLEMENTED",
        f"autoteste F0 pendente de implementação completa para {repo_root.as_posix()}",
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed de prontidão da Fase F0 do AGI.go "
            "(compatível com python3 -O, somente leitura)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa validação do repositório e bateria negativa embutida em diretório "
            "temporário comprovando rejeição fail-closed sem usar assert."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o relatório estruturado em JSON determinístico (sort_keys=True).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    mode = "self_test" if args.self_test else "readiness"

    try:
        report = run_self_test(repo_root) if args.self_test else verify_f0_readiness(repo_root)
    except AgiGoF0ReadinessError as exc:
        report = ReadinessReport(
            mode=mode,
            repo_root=repo_root.as_posix(),
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            checks=(),
            violations=(Violation(exc.code, str(exc)),),
        )

    if args.as_json:
        print(format_report_json(report))
    else:
        label = "PASS" if report.passed else "FAIL_CLOSED"
        print(f"[{label}] {CONTRACT_ID} (mode={report.mode}, status={report.status})")
        for check in report.checks:
            check_label = "PASS" if check.passed else "FAIL"
            print(f"  - [{check_label}] {check.name} ({check.code})")
        for violation in report.violations:
            print(f"  ! [{violation.code}] {violation.message}", file=sys.stderr)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
