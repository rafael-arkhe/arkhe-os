#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os 18 contratos `ARKHE-HARDWARE-*`.

Interface normativa (Commit 1 — Contrato CLI):
- Execução determinística 100% offline (stdlib + `jsonschema` quando presente) e
  compatível com `python3 -O` (zero instruções `assert` no caminho de validação).
- Flags suportadas:
  - `--check-locks`: valida o inventário fechado dos 18 contratos JSON/Schema
    (`13` em `docs/contracts/ARKHE-HARDWARE-*.json` + `5` em
    `docs/contracts/hardware-evidence/v0.2/*.json`), paridade das 16 travas
    canônicas em `NormativeStatus`, reconciliação explícita e conservadora de
    `Phase0Locks` nos 3 contratos operacionais (`DIGITAL_TWIN_HANDSHAKE`,
    `PARTNER_INTEGRATION`, `CALIBRATION_EVIDENCE` nunca relaxam `NormativeStatus`
    e mantêm `authority_eligible: false`), vinculação dos 5 schemas v0.2 a
    `ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1`, ausência de floats IEEE-754
    (`type: "number"`) e travas contra promoção prematura `H4`.
  - `--self-test`: executa o verificador sobre a linha de base e injeta mutações
    negativas determinísticas em workspace temporário isolado, comprovando
    rejeição fail-closed sob `python3 -O`.
  - `--json`: emite relatório JSON determinístico (`sort_keys=True`).
  - `--repo-root <dir>`: raiz do repositório alvo (padrão: raiz do `arkhe-os`).
- Códigos de saída:
  - `0` (`EXIT_PASS`): todas as verificações aprovadas.
  - `2` (`EXIT_FAIL_CLOSED`): qualquer violação estrutural, de trava, de
    reconciliação ou erro de entrada/execução (fail-closed).
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

CONTRACT_ID = "ARKHE-HARDWARE-CONTRACTS-v0.1"
REPORT_SCHEMA_VERSION = "arkhe.hardware.contracts.verifier_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CANONICALIZATION_PROFILE = "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1"
EXPECTED_PARENT_CANONICALIZATION_PROFILE = "AOS-JSON-C14N-1"
EXPECTED_C14N_PROFILE_ID = "ARKHE-HARDWARE-C14N-1"

EXIT_PASS = 0
EXIT_FAIL_CLOSED = 2

TOP_LEVEL_HARDWARE_CONTRACTS: tuple[str, ...] = (
    "docs/contracts/ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json",
    "docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.schema.json",
    "docs/contracts/ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json",
)

V02_EVIDENCE_SCHEMAS: tuple[str, ...] = (
    "docs/contracts/hardware-evidence/v0.2/calibration-evidence.schema.json",
    "docs/contracts/hardware-evidence/v0.2/digital-twin-package.schema.json",
    "docs/contracts/hardware-evidence/v0.2/experiment-record.schema.json",
    "docs/contracts/hardware-evidence/v0.2/ingestion-receipt.schema.json",
    "docs/contracts/hardware-evidence/v0.2/partner_package.schema.json",
)

ALL_HARDWARE_CONTRACTS: tuple[str, ...] = TOP_LEVEL_HARDWARE_CONTRACTS + V02_EVIDENCE_SCHEMAS

ARCHITECTURE_SCHEMA_REL = "docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json"
CALIBRATION_PROFILES_SCHEMA_REL = (
    "docs/contracts/ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
)
CANONICALIZATION_PROFILE_REL = "docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json"
PARTNER_PACKAGE_SCHEMA_REL = "docs/contracts/hardware-evidence/v0.2/partner_package.schema.json"
INGESTION_RECEIPT_SCHEMA_REL = "docs/contracts/hardware-evidence/v0.2/ingestion-receipt.schema.json"

# As 16 travas epistêmicas canônicas em NormativeStatus (ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1).
EXPECTED_NORMATIVE_STATUS_LOCKS: dict[str, str] = {
    "ARCHITECTURE": "SPECIFIED_DRAFT",
    "INTERNAL_LAB_CAPABILITY": "NOT_ESTABLISHED",
    "EXTERNAL_RESEARCH_NETWORK": "NOT_ESTABLISHED",
    "PARTNERSHIPS": "NOT_ESTABLISHED",
    "FACILITIES": "NOT_INVENTORIED",
    "EQUIPMENT": "NOT_INVENTORIED",
    "PARTNER_INTEGRATION_CONTRACT": "SPECIFIED_DRAFT",
    "CALIBRATION_EVIDENCE_CONTRACT": "SPECIFIED_DRAFT",
    "DIGITAL_TWIN_HANDSHAKE": "SPECIFIED_DRAFT",
    "SCHEMAS": "NOT_IMPLEMENTED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PHYSICAL_TESTS": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

# Mapeamento explícito e conservador de Phase0Locks -> NormativeStatus nos 3 contratos operacionais.
# Formato: contrato -> chave Phase0Locks -> (const_esperado, chave_NormativeStatus, relação).
OPERATIONAL_PHASE0_LOCK_RECONCILIATION: dict[str, dict[str, tuple[Any, str | None, str]]] = {
    "docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json": {
        "DIGITAL_TWIN_HANDSHAKE": (
            "NOT_AUTHORIZED",
            "DIGITAL_TWIN_HANDSHAKE",
            "CONSERVATIVE_TIGHTENING_NEVER_RELAXES",
        ),
        "LAB_ENERGIZATION": (
            "NOT_AUTHORIZED",
            "PHYSICAL_TESTS",
            "CONSERVATIVE_TIGHTENING_NEVER_RELAXES",
        ),
        "PHYSICAL_TESTS": ("NOT_AUTHORIZED", "PHYSICAL_TESTS", "EXACT_MATCH"),
        "FREEZE": ("NOT_AUTHORIZED", "FREEZE", "EXACT_MATCH"),
        "authority_eligible": (False, None, "NON_AUTHORITY_LOCK"),
    },
    "docs/contracts/ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json": {
        "PARTNER_INTEGRATION": (
            "NOT_AUTHORIZED",
            "PARTNER_INTEGRATION_CONTRACT",
            "CONSERVATIVE_TIGHTENING_NEVER_RELAXES",
        ),
        "PARTNERSHIPS": ("NOT_ESTABLISHED", "PARTNERSHIPS", "EXACT_MATCH"),
        "FABRICATION": (
            "NOT_AUTHORIZED",
            "IMPLEMENTATION",
            "CONSERVATIVE_TIGHTENING_NEVER_RELAXES",
        ),
        "FREEZE": ("NOT_AUTHORIZED", "FREEZE", "EXACT_MATCH"),
        "authority_eligible": (False, None, "NON_AUTHORITY_LOCK"),
    },
    "docs/contracts/ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json": {
        "CALIBRATION_EVIDENCE": (
            "NOT_VERIFIED",
            "CALIBRATION_EVIDENCE_CONTRACT",
            "CONSERVATIVE_TIGHTENING_NEVER_RELAXES",
        ),
        "METROLOGY_CALIBRATION": (
            "NOT_VERIFIED",
            "CALIBRATION_EVIDENCE_CONTRACT",
            "CONSERVATIVE_TIGHTENING_NEVER_RELAXES",
        ),
        "PHYSICAL_TESTS": ("NOT_AUTHORIZED", "PHYSICAL_TESTS", "EXACT_MATCH"),
        "FREEZE": ("NOT_AUTHORIZED", "FREEZE", "EXACT_MATCH"),
        "authority_eligible": (False, None, "NON_AUTHORITY_LOCK"),
    },
}

FORBIDDEN_H4_PLUS_STATES: frozenset[str] = frozenset(
    {
        "H4",
        "H4_INDEPENDENT_METROLOGY",
        "H5",
        "H5_PILOT_QUALIFICATION",
        "H6",
        "H6_INDUSTRIALLY_VALIDATED",
    }
)


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed detectada pelo verificador."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class Phase0LockReconciliation:
    """Registro explícito de reconciliação entre `Phase0Locks` e `NormativeStatus`."""

    contract_path: str
    phase0_lock_key: str
    phase0_lock_const: Any
    normative_status_key: str | None
    normative_status_const: str | None
    relation: str
    reconciled: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_path": self.contract_path,
            "phase0_lock_key": self.phase0_lock_key,
            "phase0_lock_const": self.phase0_lock_const,
            "normative_status_key": self.normative_status_key,
            "normative_status_const": self.normative_status_const,
            "relation": self.relation,
            "reconciled": self.reconciled,
        }


@dataclass
class VerificationReport:
    """Relatório estruturado determinístico da verificação offline."""

    passed: bool
    status: str
    mode: str
    contract_id: str = CONTRACT_ID
    schema_version: str = REPORT_SCHEMA_VERSION
    contracts_verified: int = 0
    jsonschema_enabled: bool = False
    normative_locks_verified: int = 0
    phase0_lock_reconciliation: list[Phase0LockReconciliation] = field(default_factory=list)
    self_test_summary: dict[str, Any] | None = None
    violations: list[Violation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": self.contract_id,
            "contracts_verified": self.contracts_verified,
            "jsonschema_enabled": self.jsonschema_enabled,
            "mode": self.mode,
            "normative_locks_verified": self.normative_locks_verified,
            "passed": self.passed,
            "phase0_lock_reconciliation": [
                entry.to_dict() for entry in self.phase0_lock_reconciliation
            ],
            "schema_version": self.schema_version,
            "status": self.status,
            "violations": [violation.to_dict() for violation in self.violations],
        }
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI normativo do verificador de contratos de hardware."""
    parser = argparse.ArgumentParser(
        prog="verify_arkhe_hardware_contracts.py",
        description=(
            "Verificador CLI offline fail-closed para os 18 contratos JSON/Schema "
            "ARKHE-HARDWARE-* (compatível com python3 -O, sem assert)."
        ),
    )
    parser.add_argument(
        "--check-locks",
        action="store_true",
        help=(
            "Valida inventário fechado (18 arquivos), 16 travas NormativeStatus, "
            "reconciliação conservadora Phase0Locks vs. NormativeStatus, "
            "canonicalização v0.2 e bloqueios H4/IEEE-754."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa mutações negativas determinísticas em memória/diretório temporário "
            "comprovando rejeição fail-closed sob python3 -O."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório JSON determinístico (sort_keys=True) em stdout.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório alvo (padrão: raiz do arkhe-os).",
    )
    return parser


def verify_hardware_contracts(repo_root: Path) -> VerificationReport:
    """Valida os 18 contratos ARKHE-HARDWARE-* em modo offline fail-closed."""
    raise NotImplementedError("Interface definida no Commit 1; implementação entregue no Commit 2.")


def run_self_test(repo_root: Path) -> VerificationReport:
    """Executa a verificação de linha de base e a bateria negativa fail-closed."""
    raise NotImplementedError("Interface definida no Commit 1; implementação entregue no Commit 2.")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI retornando EXIT_PASS (0) ou EXIT_FAIL_CLOSED (2)."""
    _ = build_arg_parser().parse_args(argv)
    return EXIT_FAIL_CLOSED


if __name__ == "__main__":
    raise SystemExit(main())
