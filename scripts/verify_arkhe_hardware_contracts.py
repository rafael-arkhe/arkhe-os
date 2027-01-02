#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os 18 contratos `ARKHE-HARDWARE-*`.

Executa verificações determinísticas 100% offline (stdlib + `jsonschema` quando
presente) e totalmente compatíveis com `python3 -O` (zero instruções `assert`):

- `--check-locks`: valida o inventário fechado dos 18 arquivos JSON/Schema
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
- Códigos de saída: `0` (`EXIT_PASS`) ou `2` (`EXIT_FAIL_CLOSED`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError

    HAS_JSONSCHEMA = True
except ImportError:  # pragma: no cover - fallback offline sem jsonschema
    Draft202012Validator = None
    SchemaError = Exception  # type: ignore[misc, assignment]
    HAS_JSONSCHEMA = False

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
DOMAINS_MATURITY_SCHEMA_REL = "docs/contracts/ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
CANONICALIZATION_PROFILE_REL = "docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json"
SIGNATURE_AND_ATTESTATION_SCHEMA_REL = (
    "docs/contracts/ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json"
)
PARTNER_PACKAGE_SCHEMA_REL = "docs/contracts/hardware-evidence/v0.2/partner_package.schema.json"
INGESTION_RECEIPT_SCHEMA_REL = "docs/contracts/hardware-evidence/v0.2/ingestion-receipt.schema.json"

PQC_TRANSITION_POLICY_REL = "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
PQC_TRANSITION_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
PQC_TRANSITION_POLICY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
PQC_CUTOFF_DATE = "2028-01-01"
PQC_CUTOFF_TIMESTAMP_UTC = "2028-01-01T00:00:00.000000000Z"
PQC_CUTOFF_EPOCH_SECONDS = int(datetime(2028, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())
PURE_ED25519_SIGNING_PROFILES: frozenset[str] = frozenset({"COSE_SIGN1_ED25519_PURE", "ED25519"})
POST_2028_ALLOWED_SIGNING_PROFILES: frozenset[str] = frozenset(
    {"HYBRID_ED25519_ML_DSA_65", "ML_DSA_65_FIPS_204"}
)
VIOLATION_PQC_POLICY_BINDING_MISSING = "PQC_TRANSITION_POLICY_BINDING_MISSING"
VIOLATION_PQC_ED25519_POST_2028_DISALLOWED = "ED25519_SIGN_DISALLOWED_POST_2028"
VIOLATION_PQC_LEGACY_PROVENANCE_POST_CUTOFF = "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID"
VIOLATION_PQC_INVALID_TIMESTAMP = "PQC_INVALID_SIGNED_AT_UTC"
VIOLATION_PQC_UNKNOWN_PROFILE = "PQC_UNKNOWN_SIGNATURE_PROFILE"
VIOLATION_PQC_INVALID_OPERATION = "PQC_INVALID_OPERATION_OR_MODE"
STRICT_RFC3339_UTC_NS_RE = re.compile(
    r"\A([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])(?:\.([0-9]{1,9}))?Z\Z",
    re.ASCII,
)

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
            "SPECIFIED_DRAFT",
            "DIGITAL_TWIN_HANDSHAKE",
            "EXACT_MATCH",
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
        "PARTNER_INTEGRATION_CONTRACT": (
            "SPECIFIED_DRAFT",
            "PARTNER_INTEGRATION_CONTRACT",
            "EXACT_MATCH",
        ),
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
        "CALIBRATION_EVIDENCE_CONTRACT": (
            "SPECIFIED_DRAFT",
            "CALIBRATION_EVIDENCE_CONTRACT",
            "EXACT_MATCH",
        ),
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

EXPECTED_SECTORAL_H4_GATES: dict[str, tuple[str, tuple[str, ...]]] = {
    "SG01_ADVANCED_PACKAGING_QUALIFICATION": (
        "ADVANCED_PACKAGING_SIM_OR_BENCH_WITHOUT_THERMAL_RELIABILITY_QUAL",
        ("H01", "H05"),
    ),
    "SG02_NEXTGEN_BATTERY_SAFETY_QUALIFICATION": (
        "NEXTGEN_BATTERY_COIN_CELL_WITHOUT_CALORIMETRY_AND_SAFETY_QUAL",
        ("H02",),
    ),
    "SG03_SIC_GAN_IGBT_800VDC_POWER_QUALIFICATION": (
        "SIC_GAN_IGBT_800VDC_SIM_OR_BENCH_WITHOUT_HIPOT_AND_SWITCHING_QUAL",
        ("H04",),
    ),
    "SG04_SPACE_RADHARD_TVAC_QUALIFICATION": (
        "SPACE_RADHARD_TVAC_SIM_OR_AMBIENT_BENCH_WITHOUT_BEAM_TVAC_QUAL",
        ("H01", "H04", "H05"),
    ),
    "SG05_RTL_VERIFICATION_AND_POST_SILICON_GATE": (
        "RTL_LINT_SIM_OR_SYNTHESIS_WITHOUT_POST_SILICON_QUAL",
        ("H01", "H04"),
    ),
}

SG05_GATE_ID = "SG05_RTL_VERIFICATION_AND_POST_SILICON_GATE"
SG05_RISK_CLASS = "RTL_LINT_SIM_OR_SYNTHESIS_WITHOUT_POST_SILICON_QUAL"
SG05_NON_EQUIVALENCE_CHAIN = (
    "RTL_LINTED_OR_SIMULATED != SYNTHESIS_TIMING_CLEAN != POST_SILICON_VERIFIED != H4/H6"
)
SG05_EXPECTED_STAGES: tuple[str, ...] = (
    "RTL_LINTED_OR_SIMULATED",
    "SYNTHESIS_TIMING_CLEAN",
    "POST_SILICON_VERIFIED",
)
SG05_EXPECTED_BENCH_LOCK = "ESP32-S31"
SG05_EXPECTED_BENCH_LOCK_CLASS = "ESP32_S31_BENCH_PROTOTYPE_WITHOUT_ACCREDITED_QUAL"
VIOLATION_LITERATURE_FACTUAL_DRIFT = "LITERATURE_REFERENCE_FACTUAL_DRIFT"
AGORA_EXPECTED_ALIAS = "AGORA_POPESCU_2027"
AGORA_EXPECTED_DOI = "10.3390/s0004750511"
AGORA_EXPECTED_HARDWARE_BENCH = "HackRF One"
AGORA_REQUIRED_TOKENS: tuple[str, ...] = (
    "Popescu & Stanescu",
    "doi:10.3390/s0004750511",
    "HackRF One",
    "ALLOW_TX=False",
    "ISO/IEC 17025",
)
AGORA_FORBIDDEN_DESCRIPTION_TOKEN = "modelagem sistêmica"
SEDLAKOVA_REQUIRED_TOKEN = "Bioengineering 2026, 13(11), 1291"
SEDLAKOVA_EXPECTED_DOI = "10.3390/bioengineering13111291"
SENSORS_2027_REQUIRED_TOKENS: tuple[str, ...] = ("DSSAD", "K-City", "art. 42", "AIS", "art. 5")
SENSORS_2027_EXPECTED_DOI = "10.3390/s27010220"

EXPECTED_2026_2027_LITERATURE_LOCKS: tuple[str, ...] = (
    "SEDLAKOVA_2026",
    "AGORA_2026",
    "SENSORS_2027",
)

FORBIDDEN_DUPLICATE_ZHAO_MINGOTTI_CLASSES: frozenset[str] = frozenset(
    {
        "ZHAO_2025_BENCH_WITHOUT_ACCREDITED_H04_METROLOGY",
        "ISOLATED_LAB_MV_CABLE_SPLICE_STANDARDS_REVIEW",
    }
)

FORBIDDEN_RELAXED_LOCK_VALUES: frozenset[str] = frozenset(
    {
        "AUTHORIZED",
        "ESTABLISHED",
        "VERIFIED",
        "FROZEN",
        "IMPLEMENTED",
        "ACCEPTED",
        "INVENTORIED",
    }
)

ADV_SA_14_CONTROL_ID = "ADV-SA-14"
FC_10_INVARIANT_ID = "FC-10"
EVIDENCE_ORIGIN_LOCAL_AER_IDEAL = "local_aer_ideal"
FREEZE_GATE_ACTIVE_CODE = "FREEZE_GATE_ACTIVE"
FREEZE_GATE_STANDBY_CODE = "NOT_AUTHORIZED"
VIOLATION_FC10_LOCAL_AER_IDEAL = "FC10_SIMULATION_ORIGIN_LOCAL_AER_IDEAL"
VIOLATION_FC10_TAU_INCONCLUSIVE = "FC10_TAU_INCONCLUSIVE"
VIOLATION_FC10_NON_PHYSICAL_ORIGIN = "FC10_NON_PHYSICAL_EVIDENCE_ORIGIN"
VIOLATION_FC10_VERDICT_NOT_PASS = "FC10_VERDICT_NOT_PASS"
VIOLATION_FC10_INVALID_METADATA = "FC10_INVALID_ARTIFACT_METADATA"
VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING = "FIXED_LENGTH_PATTERN_LENGTH_GUARD_MISSING"

# Padrões de comprimento fixo nos 14 contratos ARKHE-HARDWARE-* (17 campos).
# Formato: pattern -> (comprimento_exato, amostra_canônica_válida).
FIXED_LENGTH_PATTERN_SPECS: dict[str, tuple[int, str]] = {
    "^(sha256|blake3):[0-9a-f]{64}$": (71, "sha256:" + ("a" * 64)),
    "^[0-9a-f]{64}$": (64, "a" * 64),
    "^[0-9a-f]{128}$": (128, "a" * 128),
    (
        r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
        r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{9}Z$"
    ): (30, "2027-01-02T12:34:56.123456789Z"),
}
EXPECTED_FIXED_LENGTH_PATTERN_FIELDS_COUNT = 17
EXPECTED_FIXED_LENGTH_PATTERN_CONTRACTS_COUNT = 14


class EvidenceOrigin(str, Enum):
    """Origem tipada da evidência submetida aos portões de hardware (`ADV-SA-14` / `FC-10`)."""

    LOCAL_AER_IDEAL = "local_aer_ideal"
    LOCAL_AER_NOISY = "local_aer_noisy"
    CLASSICAL_SIMULATOR = "classical_simulator"
    QUANTUM_INSPIRED_CLASSICAL = "quantum_inspired_classical"
    CALIBRATED_PHYSICAL_HARDWARE = "calibrated_physical_hardware"
    UNKNOWN = "unknown"


class TauEpistemicState(str, Enum):
    """Estado epistêmico `τ` associado a um artefato de hardware/evidência (`ADV-SA-14` / `FC-10`)."""

    VERIFIED = "VERIFIED"
    INCONCLUSIVE = "INCONCLUSIVE"
    FALSIFIED = "FALSIFIED"
    UNVERIFIED = "UNVERIFIED"


class FreezeGateStatus(str, Enum):
    """Estado operacional do `FreezeGate` em decisões de promoção (`ADV-SA-14` / `FC-10`)."""

    STANDBY_NOT_AUTHORIZED = "STANDBY_NOT_AUTHORIZED"
    ACTIVE_FROZEN = "ACTIVE_FROZEN"


@dataclass(frozen=True)
class FreezeGate:
    """Registro normativo do estado do `FreezeGate` (`ADV-SA-14` / `FC-10`)."""

    active: bool
    status: FreezeGateStatus
    gate_code: str
    trigger_code: str | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "gate_code": self.gate_code,
            "reason": self.reason,
            "status": self.status.value,
            "trigger_code": self.trigger_code,
        }


@dataclass(frozen=True)
class HardwareEvidenceArtifact:
    """Artefato de hardware/evidência submetido ao portão de promoção (`ADV-SA-14` / `FC-10`)."""

    artifact_id: str
    origin: EvidenceOrigin | str
    tau_state: TauEpistemicState | str
    verdict: str
    artifact_digest: str
    requested_authority_eligible: bool = False


@dataclass(frozen=True)
class PromotionGateDecision:
    """Decisão normativa *fail-closed* do portão de promoção (`ADV-SA-14` / `FC-10`)."""

    artifact_id: str
    origin: str
    tau_state: str
    verdict: str
    promotion_blocked: bool
    authority_eligible: bool
    freeze_gate: FreezeGate
    violation_codes: tuple[str, ...]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "authority_eligible": self.authority_eligible,
            "detail": self.detail,
            "freeze_gate": self.freeze_gate.to_dict(),
            "origin": self.origin,
            "promotion_blocked": self.promotion_blocked,
            "tau_state": self.tau_state,
            "verdict": self.verdict,
            "violation_codes": list(self.violation_codes),
        }


@dataclass(frozen=True)
class PqcSignaturePolicyDecision:
    """Decisão normativa fail-closed frente a `AOS-PQC-TRANSITION-POLICY-v0.1` (corte 2028-01-01)."""

    allowed: bool
    verdict: str
    rejection_code: str | None
    signature_profile: str
    signed_at_utc: str
    operation: str
    usage_mode: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "detail": self.detail,
            "operation": self.operation,
            "rejection_code": self.rejection_code,
            "signature_profile": self.signature_profile,
            "signed_at_utc": self.signed_at_utc,
            "usage_mode": self.usage_mode,
            "verdict": self.verdict,
        }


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
    jsonschema_enabled: bool = HAS_JSONSCHEMA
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
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        payload["report_digest"] = f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"
        return payload


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_json_strict(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(parsed, dict):
        raise ValueError("Documento JSON raiz deve ser um objeto.")
    return parsed


def _find_float_type_paths(node: Any, prefix: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            cur = f"{prefix}.{key}"
            if key == "type":
                if value == "number" or (isinstance(value, list) and "number" in value):
                    findings.append(cur)
            findings.extend(_find_float_type_paths(value, cur))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            findings.extend(_find_float_type_paths(item, f"{prefix}[{idx}]"))
    return findings


def _check_inventory_and_load(
    repo_root: Path,
    violations: list[Violation],
) -> dict[str, dict[str, Any]]:
    docs_dir = repo_root / "docs/contracts"
    v02_dir = docs_dir / "hardware-evidence/v0.2"

    discovered_top = tuple(
        sorted(p.relative_to(repo_root).as_posix() for p in docs_dir.glob("ARKHE-HARDWARE-*.json"))
        if docs_dir.is_dir()
        else ()
    )
    if discovered_top != TOP_LEVEL_HARDWARE_CONTRACTS:
        missing = sorted(set(TOP_LEVEL_HARDWARE_CONTRACTS) - set(discovered_top))
        extra = sorted(set(discovered_top) - set(TOP_LEVEL_HARDWARE_CONTRACTS))
        violations.append(
            Violation(
                code="CONTRACT_INVENTORY_MISMATCH",
                path="docs/contracts",
                message=(
                    f"Inventário fechado de 13 contratos top-level divergente "
                    f"(esperado=13, encontrado={len(discovered_top)}, "
                    f"ausentes={missing}, extras={extra})."
                ),
            )
        )

    discovered_v02 = tuple(
        sorted(p.relative_to(repo_root).as_posix() for p in v02_dir.glob("*.json"))
        if v02_dir.is_dir()
        else ()
    )
    if discovered_v02 != V02_EVIDENCE_SCHEMAS:
        missing = sorted(set(V02_EVIDENCE_SCHEMAS) - set(discovered_v02))
        extra = sorted(set(discovered_v02) - set(V02_EVIDENCE_SCHEMAS))
        violations.append(
            Violation(
                code="CONTRACT_INVENTORY_MISMATCH",
                path="docs/contracts/hardware-evidence/v0.2",
                message=(
                    f"Inventário fechado de 5 schemas v0.2 divergente "
                    f"(esperado=5, encontrado={len(discovered_v02)}, "
                    f"ausentes={missing}, extras={extra})."
                ),
            )
        )

    docs: dict[str, dict[str, Any]] = {}
    for rel_path in ALL_HARDWARE_CONTRACTS:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            violations.append(
                Violation(
                    code="CONTRACT_FILE_MISSING",
                    path=rel_path,
                    message=f"Arquivo obrigatório ausente: {rel_path}.",
                )
            )
            continue
        try:
            doc = _load_json_strict(full_path)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            violations.append(
                Violation(
                    code="INVALID_JSON_DOCUMENT",
                    path=rel_path,
                    message=f"Falha ao ler/analisar JSON estrito: {exc}",
                )
            )
            continue

        docs[rel_path] = doc

        if rel_path.endswith(".schema.json"):
            if doc.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
                violations.append(
                    Violation(
                        code="INVALID_JSON_SCHEMA_DRAFT",
                        path=rel_path,
                        message=(
                            f"Esperado $schema={JSON_SCHEMA_DRAFT_2020_12!r}, "
                            f"encontrado={doc.get('$schema')!r}."
                        ),
                    )
                )
            if not isinstance(doc.get("$id"), str) or not doc["$id"].strip():
                violations.append(
                    Violation(
                        code="MISSING_SCHEMA_ID",
                        path=rel_path,
                        message="Schema deve declarar $id não vazio.",
                    )
                )
            if HAS_JSONSCHEMA and Draft202012Validator is not None:
                try:
                    Draft202012Validator.check_schema(doc)
                except SchemaError as exc:
                    violations.append(
                        Violation(
                            code="JSON_SCHEMA_CHECK_FAILED",
                            path=rel_path,
                            message=f"Draft202012Validator.check_schema falhou: {exc.message}",
                        )
                    )
        elif rel_path == CANONICALIZATION_PROFILE_REL:
            if doc.get("contract_id") != EXPECTED_CANONICALIZATION_PROFILE:
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=rel_path,
                        message=(
                            f"contract_id divergente: esperado "
                            f"{EXPECTED_CANONICALIZATION_PROFILE!r}, "
                            f"encontrado {doc.get('contract_id')!r}."
                        ),
                    )
                )
            if doc.get("profile_id") != EXPECTED_C14N_PROFILE_ID:
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=rel_path,
                        message=(
                            f"profile_id divergente: esperado {EXPECTED_C14N_PROFILE_ID!r}, "
                            f"encontrado {doc.get('profile_id')!r}."
                        ),
                    )
                )
            parent_ref = doc.get("parent_profile_ref")
            if (
                not isinstance(parent_ref, dict)
                or parent_ref.get("profile_id") != EXPECTED_PARENT_CANONICALIZATION_PROFILE
            ):
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=rel_path,
                        message=(
                            "parent_profile_ref.profile_id deve referenciar "
                            f"{EXPECTED_PARENT_CANONICALIZATION_PROFILE!r}."
                        ),
                    )
                )
            numeric_domain = doc.get("numeric_domain")
            if (
                not isinstance(numeric_domain, dict)
                or numeric_domain.get("forbid_floats") is not True
            ):
                violations.append(
                    Violation(
                        code="IEEE754_FLOAT_TYPE_FORBIDDEN",
                        path=rel_path,
                        message="numeric_domain.forbid_floats deve permanecer estritamente true.",
                    )
                )

    return docs


def _check_normative_status(
    docs: dict[str, dict[str, Any]],
    violations: list[Violation],
) -> tuple[dict[str, str], int]:
    arch_doc = docs.get(ARCHITECTURE_SCHEMA_REL)
    if arch_doc is None:
        return {}, 0

    meta = arch_doc.get("x-arkhe-contract")
    if not isinstance(meta, dict) or meta.get("normative_locks_count") != 16:
        violations.append(
            Violation(
                code="NORMATIVE_STATUS_MISMATCH",
                path=ARCHITECTURE_SCHEMA_REL,
                message="x-arkhe-contract.normative_locks_count deve ser exatamente 16.",
            )
        )
    if not isinstance(meta, dict) or meta.get("freeze_gate") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                code="NORMATIVE_STATUS_MISMATCH",
                path=ARCHITECTURE_SCHEMA_REL,
                message="x-arkhe-contract.freeze_gate deve permanecer 'NOT_AUTHORIZED'.",
            )
        )

    defs = arch_doc.get("$defs")
    normative_status = defs.get("NormativeStatus") if isinstance(defs, dict) else None
    if not isinstance(normative_status, dict):
        violations.append(
            Violation(
                code="NORMATIVE_STATUS_LOCK_MISSING",
                path=ARCHITECTURE_SCHEMA_REL,
                message="$defs.NormativeStatus ausente no contrato de arquitetura.",
            )
        )
        return {}, 0

    if normative_status.get("additionalProperties") is not False:
        violations.append(
            Violation(
                code="NORMATIVE_STATUS_MISMATCH",
                path=ARCHITECTURE_SCHEMA_REL,
                message="$defs.NormativeStatus deve declarar additionalProperties: false.",
            )
        )

    required_raw = normative_status.get("required")
    required_set = set(required_raw) if isinstance(required_raw, list) else set()
    props = normative_status.get("properties")
    props_dict = props if isinstance(props, dict) else {}

    expected_keys = set(EXPECTED_NORMATIVE_STATUS_LOCKS.keys())
    missing_req = sorted(expected_keys - required_set)
    extra_req = sorted(required_set - expected_keys)
    if missing_req or extra_req:
        violations.append(
            Violation(
                code="NORMATIVE_STATUS_LOCK_MISSING"
                if missing_req
                else "NORMATIVE_STATUS_MISMATCH",
                path=ARCHITECTURE_SCHEMA_REL,
                message=(
                    f"Chaves obrigatórias em NormativeStatus.required divergentes "
                    f"(ausentes={missing_req}, extras={extra_req})."
                ),
            )
        )

    missing_props = sorted(expected_keys - set(props_dict.keys()))
    extra_props = sorted(set(props_dict.keys()) - expected_keys)
    if missing_props or extra_props:
        violations.append(
            Violation(
                code="NORMATIVE_STATUS_LOCK_MISSING"
                if missing_props
                else "NORMATIVE_STATUS_MISMATCH",
                path=ARCHITECTURE_SCHEMA_REL,
                message=(
                    f"Propriedades em NormativeStatus.properties divergentes "
                    f"(ausentes={missing_props}, extras={extra_props})."
                ),
            )
        )

    observed: dict[str, str] = {}
    verified_count = 0
    for key, expected_const in EXPECTED_NORMATIVE_STATUS_LOCKS.items():
        prop_schema = props_dict.get(key)
        if not isinstance(prop_schema, dict):
            continue
        actual_type = prop_schema.get("type")
        actual_const = prop_schema.get("const")
        if actual_type != "string" or actual_const != expected_const:
            violations.append(
                Violation(
                    code="NORMATIVE_STATUS_MISMATCH",
                    path=f"{ARCHITECTURE_SCHEMA_REL}#/$defs/NormativeStatus/properties/{key}",
                    message=(
                        f"Trava canônica {key} divergente: esperado "
                        f"type='string', const={expected_const!r}; "
                        f"encontrado type={actual_type!r}, const={actual_const!r}."
                    ),
                )
            )
            continue
        observed[key] = actual_const
        if key in required_set:
            verified_count += 1

    return observed, verified_count


def _check_phase0_reconciliation(
    docs: dict[str, dict[str, Any]],
    observed_normative: dict[str, str],
    violations: list[Violation],
) -> list[Phase0LockReconciliation]:
    reconciliations: list[Phase0LockReconciliation] = []

    for contract_path, expected_locks in OPERATIONAL_PHASE0_LOCK_RECONCILIATION.items():
        doc = docs.get(contract_path)
        if doc is None:
            continue

        defs = doc.get("$defs")
        phase0 = defs.get("Phase0Locks") if isinstance(defs, dict) else None
        if not isinstance(phase0, dict):
            violations.append(
                Violation(
                    code="PHASE0_LOCK_RECONCILIATION_FAILED",
                    path=contract_path,
                    message="$defs.Phase0Locks ausente no contrato operacional.",
                )
            )
            continue

        if phase0.get("additionalProperties") is not False:
            violations.append(
                Violation(
                    code="PHASE0_LOCK_RECONCILIATION_FAILED",
                    path=contract_path,
                    message="$defs.Phase0Locks deve declarar additionalProperties: false.",
                )
            )

        required_raw = phase0.get("required")
        required_set = set(required_raw) if isinstance(required_raw, list) else set()
        props = phase0.get("properties")
        props_dict = props if isinstance(props, dict) else {}

        expected_keys = set(expected_locks.keys())
        if required_set != expected_keys or set(props_dict.keys()) != expected_keys:
            violations.append(
                Violation(
                    code="PHASE0_LOCK_RECONCILIATION_FAILED",
                    path=contract_path,
                    message=(
                        f"Conjunto de chaves de Phase0Locks divergente: esperado="
                        f"{sorted(expected_keys)}, required={sorted(required_set)}, "
                        f"properties={sorted(props_dict.keys())}."
                    ),
                )
            )

        for lock_key, (expected_const, normative_key, relation) in expected_locks.items():
            prop_schema = props_dict.get(lock_key)
            actual_const = prop_schema.get("const") if isinstance(prop_schema, dict) else None
            actual_type = prop_schema.get("type") if isinstance(prop_schema, dict) else None
            normative_const = observed_normative.get(normative_key) if normative_key else None

            if lock_key == "authority_eligible":
                ok = actual_type == "boolean" and actual_const is False and lock_key in required_set
                if not ok:
                    violations.append(
                        Violation(
                            code="AUTHORITY_ELIGIBLE_VIOLATION",
                            path=f"{contract_path}#/$defs/Phase0Locks/properties/authority_eligible",
                            message=(
                                "Phase0Locks.authority_eligible deve permanecer "
                                "type='boolean', const=false (nunca conceder autoridade)."
                            ),
                        )
                    )
            else:
                parent_ok = (
                    normative_key is not None
                    and normative_const == EXPECTED_NORMATIVE_STATUS_LOCKS.get(normative_key)
                )
                ok = (
                    actual_type == "string"
                    and actual_const == expected_const
                    and lock_key in required_set
                    and parent_ok
                )
                if not ok:
                    violations.append(
                        Violation(
                            code="PHASE0_LOCK_RECONCILIATION_FAILED",
                            path=f"{contract_path}#/$defs/Phase0Locks/properties/{lock_key}",
                            message=(
                                f"Falha na reconciliação conservadora de Phase0Locks.{lock_key}: "
                                f"esperado const={expected_const!r} reconciliado com "
                                f"NormativeStatus.{normative_key}={EXPECTED_NORMATIVE_STATUS_LOCKS.get(normative_key or '')!r}; "
                                f"encontrado const={actual_const!r}, parent={normative_const!r}."
                            ),
                        )
                    )

            reconciliations.append(
                Phase0LockReconciliation(
                    contract_path=contract_path,
                    phase0_lock_key=lock_key,
                    phase0_lock_const=actual_const,
                    normative_status_key=normative_key,
                    normative_status_const=normative_const,
                    relation=relation,
                    reconciled=ok,
                )
            )

    # Verifica metadados x-arkhe-contract.phase_0_locks nos demais contratos que os declaram.
    for rel_path, doc in docs.items():
        meta = doc.get("x-arkhe-contract")
        if not isinstance(meta, dict):
            continue
        phase0_meta = meta.get("phase_0_locks")
        if not isinstance(phase0_meta, dict):
            continue
        if "authority_eligible" in phase0_meta and phase0_meta["authority_eligible"] is not False:
            violations.append(
                Violation(
                    code="AUTHORITY_ELIGIBLE_VIOLATION",
                    path=f"{rel_path}#x-arkhe-contract/phase_0_locks/authority_eligible",
                    message="x-arkhe-contract.phase_0_locks.authority_eligible deve ser false.",
                )
            )
        for key, value in phase0_meta.items():
            if isinstance(value, str) and value in FORBIDDEN_RELAXED_LOCK_VALUES:
                violations.append(
                    Violation(
                        code="PHASE0_LOCK_RECONCILIATION_FAILED",
                        path=f"{rel_path}#x-arkhe-contract/phase_0_locks/{key}",
                        message=(
                            f"Relaxamento proibido em x-arkhe-contract.phase_0_locks.{key}: "
                            f"valor={value!r}."
                        ),
                    )
                )

    return reconciliations


def _check_h4_locks(
    docs: dict[str, dict[str, Any]],
    violations: list[Violation],
) -> None:
    cal_doc = docs.get(CALIBRATION_PROFILES_SCHEMA_REL)
    if cal_doc is not None:
        meta = cal_doc.get("x-arkhe-contract")
        if isinstance(meta, dict):
            seen_classifications: dict[str, str] = {}
            for section_name in ("extrapolation_risk_locks", "literature_evidence_locks"):
                section = meta.get(section_name)
                entries = section.get("blocked_for_h4_h6") if isinstance(section, dict) else None
                if not isinstance(entries, list) or not entries:
                    violations.append(
                        Violation(
                            code="PREMATURE_H4_PROMOTION_FORBIDDEN",
                            path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/{section_name}",
                            message=f"Lista {section_name}.blocked_for_h4_h6 ausente ou vazia.",
                        )
                    )
                    continue
                seen_sources: dict[str, str] = {}
                for idx, entry in enumerate(entries):
                    if not isinstance(entry, dict):
                        continue
                    entry_path = (
                        f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/"
                        f"{section_name}/blocked_for_h4_h6[{idx}]"
                    )
                    classification = entry.get("classification")
                    if isinstance(classification, str) and classification.strip():
                        if classification in seen_classifications:
                            violations.append(
                                Violation(
                                    code="DUPLICATE_LOCK_ENTRY",
                                    path=entry_path,
                                    message=(
                                        f"Classificação duplicada {classification!r} já declarada em "
                                        f"{seen_classifications[classification]}."
                                    ),
                                )
                            )
                        else:
                            seen_classifications[classification] = entry_path
                    if section_name == "extrapolation_risk_locks":
                        source_ref = entry.get("source_reference")
                        if isinstance(source_ref, str) and source_ref.strip():
                            canonical_source = source_ref.split("(", 1)[0].strip().lower()
                            if canonical_source in seen_sources:
                                violations.append(
                                    Violation(
                                        code="DUPLICATE_LOCK_ENTRY",
                                        path=entry_path,
                                        message=(
                                            f"Fonte duplicada em extrapolation_risk_locks: "
                                            f"{source_ref!r} (canônica {canonical_source!r}) já "
                                            f"declarada em {seen_sources[canonical_source]}."
                                        ),
                                    )
                                )
                            else:
                                seen_sources[canonical_source] = entry_path
                    if entry.get("h4_plus_eligible") is not False:
                        violations.append(
                            Violation(
                                code="PREMATURE_H4_PROMOTION_FORBIDDEN",
                                path=entry_path,
                                message=(
                                    f"Entrada {classification!r} violou h4_plus_eligible=false."
                                ),
                            )
                        )
                    max_state = entry.get("max_maturity_state")
                    if isinstance(max_state, str) and max_state in FORBIDDEN_H4_PLUS_STATES:
                        violations.append(
                            Violation(
                                code="PREMATURE_H4_PROMOTION_FORBIDDEN",
                                path=entry_path,
                                message=(
                                    f"Promoção prematura H4+ detectada em "
                                    f"{classification!r}: max_maturity_state={max_state!r}."
                                ),
                            )
                        )

    partner_doc = docs.get(PARTNER_PACKAGE_SCHEMA_REL)
    if partner_doc is not None:
        defs = partner_doc.get("$defs")
        if isinstance(defs, dict):
            for def_name in ("PartnerSubmissionStatus", "PartnerMaturityDeclaration"):
                def_schema = defs.get(def_name)
                if not isinstance(def_schema, dict):
                    violations.append(
                        Violation(
                            code="PREMATURE_H4_PROMOTION_FORBIDDEN",
                            path=f"{PARTNER_PACKAGE_SCHEMA_REL}#/$defs/{def_name}",
                            message=f"Definição obrigatória {def_name} ausente.",
                        )
                    )
                    continue
                allowed_enum = def_schema.get("enum")
                if isinstance(allowed_enum, list):
                    for item in allowed_enum:
                        if item in FORBIDDEN_H4_PLUS_STATES or item == "ACCEPTED":
                            violations.append(
                                Violation(
                                    code="PREMATURE_H4_PROMOTION_FORBIDDEN",
                                    path=f"{PARTNER_PACKAGE_SCHEMA_REL}#/$defs/{def_name}/enum",
                                    message=(
                                        f"Promoção prematura proibida ({item!r}) permitida em "
                                        f"{def_name}.enum."
                                    ),
                                )
                            )
                not_block = def_schema.get("not")
                not_enum = not_block.get("enum") if isinstance(not_block, dict) else None
                if not isinstance(not_enum, list) or "H4" not in not_enum:
                    violations.append(
                        Violation(
                            code="PREMATURE_H4_PROMOTION_FORBIDDEN",
                            path=f"{PARTNER_PACKAGE_SCHEMA_REL}#/$defs/{def_name}/not/enum",
                            message=f"{def_name}.not.enum deve proibir explicitamente 'H4'.",
                        )
                    )


def _check_sectoral_h4_gates(
    docs: dict[str, dict[str, Any]],
    violations: list[Violation],
) -> None:
    cal_doc = docs.get(CALIBRATION_PROFILES_SCHEMA_REL)
    mat_doc = docs.get(DOMAINS_MATURITY_SCHEMA_REL)
    if cal_doc is None or mat_doc is None:
        return

    cal_meta = cal_doc.get("x-arkhe-contract")
    mat_meta = mat_doc.get("x-arkhe-contract")
    if not isinstance(cal_meta, dict) or not isinstance(mat_meta, dict):
        violations.append(
            Violation(
                code="SECTORAL_H4_GATE_VIOLATION",
                path=DOMAINS_MATURITY_SCHEMA_REL,
                message="Metadado x-arkhe-contract ausente em CALIBRATION-DOMAIN-PROFILES ou DOMAINS-MATURITY.",
            )
        )
        return

    cal_extrapolation = cal_meta.get("extrapolation_risk_locks", {}).get("blocked_for_h4_h6", [])
    cal_extrap_by_cls: dict[str, dict[str, Any]] = {}
    if isinstance(cal_extrapolation, list):
        for entry in cal_extrapolation:
            if isinstance(entry, dict) and isinstance(entry.get("classification"), str):
                cls_name = entry["classification"]
                if cls_name in FORBIDDEN_DUPLICATE_ZHAO_MINGOTTI_CLASSES:
                    violations.append(
                        Violation(
                            code="SECTORAL_H4_GATE_VIOLATION",
                            path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/extrapolation_risk_locks",
                            message=f"Duplicata Zhao/Mingotti proibida detectada: {cls_name!r}.",
                        )
                    )
                cal_extrap_by_cls[cls_name] = entry

    cal_lit_entries = cal_meta.get("literature_evidence_locks", {}).get("blocked_for_h4_h6", [])
    cal_lit_by_cls: dict[str, dict[str, Any]] = {}
    if isinstance(cal_lit_entries, list):
        for entry in cal_lit_entries:
            if isinstance(entry, dict) and isinstance(entry.get("classification"), str):
                cal_lit_by_cls[entry["classification"]] = entry

    for lit_cls in EXPECTED_2026_2027_LITERATURE_LOCKS:
        lit_entry = cal_lit_by_cls.get(lit_cls)
        if not isinstance(lit_entry, dict) or lit_entry.get("h4_plus_eligible") is not False:
            violations.append(
                Violation(
                    code="SECTORAL_H4_GATE_VIOLATION",
                    path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/literature_evidence_locks/{lit_cls}",
                    message=f"Trava de literatura 2026-2027 {lit_cls!r} ausente ou relaxada.",
                )
            )
            continue
        desc = lit_entry.get("description")
        desc_str = desc if isinstance(desc, str) else ""
        if lit_cls == "AGORA_2026":
            aliases = lit_entry.get("aliases")
            missing_tokens = [tok for tok in AGORA_REQUIRED_TOKENS if tok not in desc_str]
            has_forbidden = AGORA_FORBIDDEN_DESCRIPTION_TOKEN in desc_str.lower()
            if (
                lit_entry.get("max_maturity_state") != "H3_LAB_PROTOTYPE"
                or not isinstance(aliases, list)
                or AGORA_EXPECTED_ALIAS not in aliases
                or lit_entry.get("doi") != AGORA_EXPECTED_DOI
                or lit_entry.get("hardware_bench") != AGORA_EXPECTED_HARDWARE_BENCH
                or lit_entry.get("allow_tx") is not False
                or lit_entry.get("iso_iec_17025_eligible") is not False
                or has_forbidden
                or missing_tokens
            ):
                violations.append(
                    Violation(
                        code=VIOLATION_LITERATURE_FACTUAL_DRIFT,
                        path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/literature_evidence_locks/AGORA_2026",
                        message=(
                            "Referência AGORA_2026 com drift factual: exige alias "
                            f"{AGORA_EXPECTED_ALIAS!r}, DOI {AGORA_EXPECTED_DOI!r}, "
                            f"bancada {AGORA_EXPECTED_HARDWARE_BENCH!r}, allow_tx=False, "
                            "iso_iec_17025_eligible=False, teto H3_LAB_PROTOTYPE, "
                            f"tokens {list(AGORA_REQUIRED_TOKENS)} e ausência de "
                            f"{AGORA_FORBIDDEN_DESCRIPTION_TOKEN!r}."
                        ),
                    )
                )
        elif lit_cls == "SEDLAKOVA_2026":
            failure_modes = lit_entry.get("failure_modes")
            if (
                SEDLAKOVA_REQUIRED_TOKEN not in desc_str
                or lit_entry.get("doi") != SEDLAKOVA_EXPECTED_DOI
                or not isinstance(failure_modes, list)
                or len(failure_modes) < 3
            ):
                violations.append(
                    Violation(
                        code=VIOLATION_LITERATURE_FACTUAL_DRIFT,
                        path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/literature_evidence_locks/SEDLAKOVA_2026",
                        message=(
                            "Referência SEDLAKOVA_2026 deve citar explicitamente "
                            f"{SEDLAKOVA_REQUIRED_TOKEN!r}, DOI {SEDLAKOVA_EXPECTED_DOI!r} "
                            "e failure_modes estruturados."
                        ),
                    )
                )
        elif lit_cls == "SENSORS_2027":
            missing_tokens = [tok for tok in SENSORS_2027_REQUIRED_TOKENS if tok not in desc_str]
            failure_modes = lit_entry.get("failure_modes")
            if (
                missing_tokens
                or lit_entry.get("doi") != SENSORS_2027_EXPECTED_DOI
                or not isinstance(failure_modes, list)
                or len(failure_modes) < 3
            ):
                violations.append(
                    Violation(
                        code=VIOLATION_LITERATURE_FACTUAL_DRIFT,
                        path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/literature_evidence_locks/SENSORS_2027",
                        message=(
                            "Referência SENSORS_2027 com drift factual: "
                            f"tokens ausentes={missing_tokens}, exige DSSAD K-City art. 42, "
                            f"AIS art. 5, DOI {SENSORS_2027_EXPECTED_DOI!r} e failure_modes."
                        ),
                    )
                )

    bench_envelopes = cal_meta.get("bench_devkit_envelopes")
    esp32_env = (
        bench_envelopes.get("ESP32_S31_DEVKIT") if isinstance(bench_envelopes, dict) else None
    )
    if (
        not isinstance(esp32_env, dict)
        or esp32_env.get("hardware_ref") != "ESP32-S31"
        or esp32_env.get("max_maturity_state") != "H3_LAB_PROTOTYPE"
        or esp32_env.get("h4_plus_eligible") is not False
        or esp32_env.get("industrial_qualification_equivalent") is not False
    ):
        violations.append(
            Violation(
                code="SECTORAL_H4_GATE_VIOLATION",
                path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/bench_devkit_envelopes/ESP32_S31_DEVKIT",
                message=(
                    "Envelope de bancada ESP32-S31 ausente ou relaxado "
                    "(dev-kit != qualificação industrial/H4)."
                ),
            )
        )

    cal_sectoral = cal_meta.get("sectoral_h4_gates")
    mat_sectoral = mat_meta.get("sectoral_h4_transition_gates")
    if not isinstance(cal_sectoral, dict):
        violations.append(
            Violation(
                code="SECTORAL_H4_GATE_VIOLATION",
                path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/sectoral_h4_gates",
                message="Catálogo sectoral_h4_gates ausente em CALIBRATION-DOMAIN-PROFILES.",
            )
        )
        cal_sectoral = {}
    if not isinstance(mat_sectoral, dict):
        violations.append(
            Violation(
                code="SECTORAL_H4_GATE_VIOLATION",
                path=f"{DOMAINS_MATURITY_SCHEMA_REL}#x-arkhe-contract/sectoral_h4_transition_gates",
                message="Catálogo sectoral_h4_transition_gates ausente em DOMAINS-MATURITY.",
            )
        )
        mat_sectoral = {}

    mat_defs = mat_doc.get("$defs")
    gate_id_enum = (
        mat_defs.get("SectoralH4GateId", {}).get("enum")
        if isinstance(mat_defs, dict) and isinstance(mat_defs.get("SectoralH4GateId"), dict)
        else None
    )
    gate_obj = mat_defs.get("SectoralH4QualificationGate") if isinstance(mat_defs, dict) else None
    sim_const = (
        gate_obj.get("properties", {}).get("simulation_or_bench_only_counts_as_h4", {}).get("const")
        if isinstance(gate_obj, dict)
        else None
    )
    if sim_const is not False:
        violations.append(
            Violation(
                code="SECTORAL_H4_GATE_VIOLATION",
                path=f"{DOMAINS_MATURITY_SCHEMA_REL}#/$defs/SectoralH4QualificationGate",
                message="simulation_or_bench_only_counts_as_h4.const deve permanecer false.",
            )
        )

    expected_cal_id = cal_doc.get("$id")
    for gate_id, (expected_risk_cls, expected_domains) in EXPECTED_SECTORAL_H4_GATES.items():
        cal_gate = cal_sectoral.get(gate_id)
        if (
            not isinstance(cal_gate, dict)
            or cal_gate.get("gate_id") != gate_id
            or cal_gate.get("extrapolation_risk_class") != expected_risk_cls
            or cal_gate.get("h4_plus_eligible") is not False
            or tuple(cal_gate.get("affected_domains", ())) != expected_domains
        ):
            violations.append(
                Violation(
                    code="SECTORAL_H4_GATE_VIOLATION",
                    path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/sectoral_h4_gates/{gate_id}",
                    message=f"Portão setorial {gate_id!r} ausente ou relaxado em CALIBRATION-DOMAIN-PROFILES.",
                )
            )

        risk_entry = cal_extrap_by_cls.get(expected_risk_cls)
        if (
            not isinstance(risk_entry, dict)
            or risk_entry.get("sectoral_gate_id") != gate_id
            or risk_entry.get("h4_plus_eligible") is not False
            or risk_entry.get("max_maturity_state") in FORBIDDEN_H4_PLUS_STATES
            or tuple(risk_entry.get("affected_domains", ())) != expected_domains
        ):
            violations.append(
                Violation(
                    code="SECTORAL_H4_GATE_VIOLATION",
                    path=f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/extrapolation_risk_locks/{expected_risk_cls}",
                    message=(
                        f"Classe de risco setorial {expected_risk_cls!r} ausente, desvinculada de "
                        f"{gate_id!r} ou com promoção H4+ permitida."
                    ),
                )
            )

        mat_gate = mat_sectoral.get(gate_id)
        if (
            not isinstance(mat_gate, dict)
            or mat_gate.get("gate_id") != gate_id
            or mat_gate.get("requires_physical_qualification") is not True
            or mat_gate.get("simulation_or_bench_only_eligible") is not False
            or mat_gate.get("mirrored_extrapolation_risk_class") != expected_risk_cls
            or mat_gate.get("mirrored_from_contract_id") != expected_cal_id
            or tuple(mat_gate.get("affected_domains", ())) != expected_domains
        ):
            violations.append(
                Violation(
                    code="SECTORAL_H4_GATE_VIOLATION",
                    path=f"{DOMAINS_MATURITY_SCHEMA_REL}#x-arkhe-contract/sectoral_h4_transition_gates/{gate_id}",
                    message=(
                        f"Portão setorial H3->H4 {gate_id!r} ausente, sem qualificação física "
                        "obrigatória ou com drift frente a CALIBRATION-DOMAIN-PROFILES."
                    ),
                )
            )

        if not isinstance(gate_id_enum, list) or gate_id not in gate_id_enum:
            violations.append(
                Violation(
                    code="SECTORAL_H4_GATE_VIOLATION",
                    path=f"{DOMAINS_MATURITY_SCHEMA_REL}#/$defs/SectoralH4GateId/enum",
                    message=f"Identificador canônico {gate_id!r} ausente em SectoralH4GateId.enum.",
                )
            )

        if gate_id == SG05_GATE_ID:
            if (
                not isinstance(cal_gate, dict)
                or cal_gate.get("non_equivalence_chain") != SG05_NON_EQUIVALENCE_CHAIN
                or tuple(cal_gate.get("distinct_verification_stages", ())) != SG05_EXPECTED_STAGES
                or cal_gate.get("bench_hardware_lock") != SG05_EXPECTED_BENCH_LOCK
                or cal_gate.get("bench_hardware_lock_classification")
                != SG05_EXPECTED_BENCH_LOCK_CLASS
                or not isinstance(risk_entry, dict)
                or risk_entry.get("non_equivalence_chain") != SG05_NON_EQUIVALENCE_CHAIN
                or not isinstance(mat_gate, dict)
                or mat_gate.get("non_equivalence_chain") != SG05_NON_EQUIVALENCE_CHAIN
                or tuple(mat_gate.get("distinct_verification_stages", ())) != SG05_EXPECTED_STAGES
                or mat_gate.get("bench_hardware_lock") != SG05_EXPECTED_BENCH_LOCK
                or mat_gate.get("bench_hardware_lock_classification")
                != SG05_EXPECTED_BENCH_LOCK_CLASS
            ):
                violations.append(
                    Violation(
                        code="SECTORAL_H4_GATE_VIOLATION",
                        path=f"{DOMAINS_MATURITY_SCHEMA_REL}#x-arkhe-contract/sectoral_h4_transition_gates/{SG05_GATE_ID}",
                        message=(
                            f"Portão {SG05_GATE_ID} deve declarar explicitamente a cadeia "
                            f"{SG05_NON_EQUIVALENCE_CHAIN!r}, estágios distintos e trava "
                            f"{SG05_EXPECTED_BENCH_LOCK!r} em ambos os contratos."
                        ),
                    )
                )

            esp32_lock_entry = cal_extrap_by_cls.get(SG05_EXPECTED_BENCH_LOCK_CLASS)
            if (
                not isinstance(esp32_lock_entry, dict)
                or esp32_lock_entry.get("sectoral_gate_id") != SG05_GATE_ID
                or esp32_lock_entry.get("hardware_bench") != SG05_EXPECTED_BENCH_LOCK
                or esp32_lock_entry.get("h4_plus_eligible") is not False
                or esp32_lock_entry.get("max_maturity_state") != "H3_LAB_PROTOTYPE"
                or tuple(esp32_lock_entry.get("affected_domains", ())) != ("H01", "H04")
            ):
                violations.append(
                    Violation(
                        code="SECTORAL_H4_GATE_VIOLATION",
                        path=(
                            f"{CALIBRATION_PROFILES_SCHEMA_REL}#x-arkhe-contract/"
                            f"extrapolation_risk_locks/{SG05_EXPECTED_BENCH_LOCK_CLASS}"
                        ),
                        message=(
                            f"Trava de bancada {SG05_EXPECTED_BENCH_LOCK!r} "
                            f"({SG05_EXPECTED_BENCH_LOCK_CLASS!r}) ausente, desvinculada de "
                            f"{SG05_GATE_ID!r} ou com promoção H4+ permitida."
                        ),
                    )
                )


def _check_v02_canonicalization_and_floats(
    docs: dict[str, dict[str, Any]],
    violations: list[Violation],
) -> None:
    for rel_path in V02_EVIDENCE_SCHEMAS:
        doc = docs.get(rel_path)
        if doc is None:
            continue

        meta = doc.get("x-arkhe-contract")
        if not isinstance(meta, dict):
            violations.append(
                Violation(
                    code="CANONICALIZATION_PROFILE_DRIFT",
                    path=rel_path,
                    message="Metadado x-arkhe-contract ausente em schema v0.2.",
                )
            )
        else:
            if meta.get("canonicalization_profile") != EXPECTED_CANONICALIZATION_PROFILE:
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=f"{rel_path}#x-arkhe-contract/canonicalization_profile",
                        message=(
                            f"Esperado canonicalization_profile="
                            f"{EXPECTED_CANONICALIZATION_PROFILE!r}, encontrado="
                            f"{meta.get('canonicalization_profile')!r}."
                        ),
                    )
                )
            if (
                meta.get("parent_canonicalization_profile")
                != EXPECTED_PARENT_CANONICALIZATION_PROFILE
            ):
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=f"{rel_path}#x-arkhe-contract/parent_canonicalization_profile",
                        message=(
                            f"Esperado parent_canonicalization_profile="
                            f"{EXPECTED_PARENT_CANONICALIZATION_PROFILE!r}, encontrado="
                            f"{meta.get('parent_canonicalization_profile')!r}."
                        ),
                    )
                )

        if rel_path == INGESTION_RECEIPT_SCHEMA_REL:
            props = doc.get("properties")
            c14n_prop = props.get("canonicalization_profile") if isinstance(props, dict) else None
            if (
                not isinstance(c14n_prop, dict)
                or c14n_prop.get("const") != EXPECTED_CANONICALIZATION_PROFILE
            ):
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=f"{rel_path}#properties/canonicalization_profile",
                        message=(
                            "properties.canonicalization_profile.const deve ser "
                            f"{EXPECTED_CANONICALIZATION_PROFILE!r}."
                        ),
                    )
                )

        if rel_path == PARTNER_PACKAGE_SCHEMA_REL:
            props = doc.get("properties")
            pkg_digest = props.get("package_digest") if isinstance(props, dict) else None
            desc = pkg_digest.get("description") if isinstance(pkg_digest, dict) else None
            if (
                not isinstance(desc, str)
                or EXPECTED_CANONICALIZATION_PROFILE not in desc
                or EXPECTED_PARENT_CANONICALIZATION_PROFILE in desc
            ):
                violations.append(
                    Violation(
                        code="CANONICALIZATION_PROFILE_DRIFT",
                        path=f"{rel_path}#properties/package_digest/description",
                        message=(
                            "Descrição de package_digest deve referenciar "
                            f"{EXPECTED_CANONICALIZATION_PROFILE!r} (sem resíduo "
                            f"{EXPECTED_PARENT_CANONICALIZATION_PROFILE!r})."
                        ),
                    )
                )

        float_paths = _find_float_type_paths(doc)
        for float_path in float_paths:
            violations.append(
                Violation(
                    code="IEEE754_FLOAT_TYPE_FORBIDDEN",
                    path=f"{rel_path}::{float_path}",
                    message="Uso proibido de float IEEE-754 (type: 'number') em schema v0.2.",
                )
            )


def _parse_strict_rfc3339_utc_ns(value: Any) -> tuple[int, int] | None:
    if not isinstance(value, str):
        return None
    match = STRICT_RFC3339_UTC_NS_RE.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match.group(idx)) for idx in range(1, 7))
    frac = match.group(7) or ""
    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(dt.timestamp()), int(frac.ljust(9, "0"))


def evaluate_hardware_signature_pqc_policy(
    signature_profile: str,
    signed_at_utc: str,
    *,
    operation: str = "sign",
    usage_mode: str = "standard",
) -> PqcSignaturePolicyDecision:
    """Avalia fail-closed assinaturas de hardware frente a `AOS-PQC-TRANSITION-POLICY-v0.1`.

    Rejeita emissão (`operation='sign'`) de assinaturas Ed25519 puras com
    `signed_at_utc >= 2028-01-01T00:00:00.000000000Z`, permitindo apenas
    `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65_FIPS_204`, e preserva verificação
    legada (`operation='verify'`, `usage_mode='legacy-use'`) apenas para artefatos
    assinados antes de `2028-01-01T00:00:00.000000000Z`.
    """
    profile_raw = str(signature_profile)
    ts_raw = str(signed_at_utc)
    op_raw = str(operation)
    mode_raw = str(usage_mode)

    parsed_ts = _parse_strict_rfc3339_utc_ns(signed_at_utc)
    if parsed_ts is None:
        return PqcSignaturePolicyDecision(
            allowed=False,
            verdict="REJECT_FAIL_CLOSED",
            rejection_code=VIOLATION_PQC_INVALID_TIMESTAMP,
            signature_profile=profile_raw,
            signed_at_utc=ts_raw,
            operation=op_raw,
            usage_mode=mode_raw,
            detail=(
                f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): signed_at_utc inválido "
                f"(exige RFC 3339 UTC estrito): {ts_raw!r}."
            ),
        )

    if op_raw not in ("sign", "verify") or mode_raw not in ("standard", "legacy-use"):
        return PqcSignaturePolicyDecision(
            allowed=False,
            verdict="REJECT_FAIL_CLOSED",
            rejection_code=VIOLATION_PQC_INVALID_OPERATION,
            signature_profile=profile_raw,
            signed_at_utc=ts_raw,
            operation=op_raw,
            usage_mode=mode_raw,
            detail=(
                f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): operação/modo inválido "
                f"(operation={op_raw!r}, usage_mode={mode_raw!r})."
            ),
        )

    if op_raw == "sign" and mode_raw == "legacy-use":
        return PqcSignaturePolicyDecision(
            allowed=False,
            verdict="REJECT_FAIL_CLOSED",
            rejection_code=VIOLATION_PQC_INVALID_OPERATION,
            signature_profile=profile_raw,
            signed_at_utc=ts_raw,
            operation=op_raw,
            usage_mode=mode_raw,
            detail=(
                f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): usage_mode='legacy-use' "
                "é permitido exclusivamente para operation='verify'."
            ),
        )

    is_post_cutoff = parsed_ts >= (PQC_CUTOFF_EPOCH_SECONDS, 0)

    if profile_raw in POST_2028_ALLOWED_SIGNING_PROFILES:
        if mode_raw == "legacy-use":
            return PqcSignaturePolicyDecision(
                allowed=False,
                verdict="REJECT_FAIL_CLOSED",
                rejection_code=VIOLATION_PQC_INVALID_OPERATION,
                signature_profile=profile_raw,
                signed_at_utc=ts_raw,
                operation=op_raw,
                usage_mode=mode_raw,
                detail=(
                    f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): perfil PQC {profile_raw!r} "
                    "exige usage_mode='standard'."
                ),
            )
        return PqcSignaturePolicyDecision(
            allowed=True,
            verdict="ALLOW",
            rejection_code=None,
            signature_profile=profile_raw,
            signed_at_utc=ts_raw,
            operation=op_raw,
            usage_mode=mode_raw,
            detail=(f"Perfil alvo PQC {profile_raw!r} autorizado sob {PQC_TRANSITION_POLICY_ID}."),
        )

    if profile_raw in PURE_ED25519_SIGNING_PROFILES:
        if op_raw == "sign":
            if is_post_cutoff:
                return PqcSignaturePolicyDecision(
                    allowed=False,
                    verdict="REJECT_FAIL_CLOSED",
                    rejection_code=VIOLATION_PQC_ED25519_POST_2028_DISALLOWED,
                    signature_profile=profile_raw,
                    signed_at_utc=ts_raw,
                    operation=op_raw,
                    usage_mode=mode_raw,
                    detail=(
                        f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): assinatura Ed25519 pura "
                        f"({profile_raw!r}) proibida com signed_at_utc={ts_raw!r} >= "
                        f"{PQC_CUTOFF_TIMESTAMP_UTC}; utilize HYBRID_ED25519_ML_DSA_65 ou "
                        "ML_DSA_65_FIPS_204."
                    ),
                )
            return PqcSignaturePolicyDecision(
                allowed=True,
                verdict="ALLOW_DEPRECATED_WINDOW",
                rejection_code=None,
                signature_profile=profile_raw,
                signed_at_utc=ts_raw,
                operation=op_raw,
                usage_mode=mode_raw,
                detail=(
                    f"Assinatura Ed25519 pura ({profile_raw!r}) aceita exclusivamente na janela "
                    f"deprecated anterior a {PQC_CUTOFF_TIMESTAMP_UTC}."
                ),
            )

        if is_post_cutoff:
            rejection_code = (
                VIOLATION_PQC_LEGACY_PROVENANCE_POST_CUTOFF
                if mode_raw == "legacy-use"
                else VIOLATION_PQC_ED25519_POST_2028_DISALLOWED
            )
            return PqcSignaturePolicyDecision(
                allowed=False,
                verdict="REJECT_FAIL_CLOSED",
                rejection_code=rejection_code,
                signature_profile=profile_raw,
                signed_at_utc=ts_raw,
                operation=op_raw,
                usage_mode=mode_raw,
                detail=(
                    f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): verificação Ed25519 pura "
                    f"rejeitada para artefato com signed_at_utc={ts_raw!r} >= "
                    f"{PQC_CUTOFF_TIMESTAMP_UTC}."
                ),
            )

        verdict = (
            "ALLOW_LEGACY_VERIFY_ONLY" if mode_raw == "legacy-use" else "ALLOW_DEPRECATED_WINDOW"
        )
        return PqcSignaturePolicyDecision(
            allowed=True,
            verdict=verdict,
            rejection_code=None,
            signature_profile=profile_raw,
            signed_at_utc=ts_raw,
            operation=op_raw,
            usage_mode=mode_raw,
            detail=(
                f"Verificação legada Ed25519 pura preservada para artefato pré-corte "
                f"(signed_at_utc={ts_raw!r} < {PQC_CUTOFF_TIMESTAMP_UTC})."
            ),
        )

    return PqcSignaturePolicyDecision(
        allowed=False,
        verdict="REJECT_FAIL_CLOSED",
        rejection_code=VIOLATION_PQC_UNKNOWN_PROFILE,
        signature_profile=profile_raw,
        signed_at_utc=ts_raw,
        operation=op_raw,
        usage_mode=mode_raw,
        detail=(
            f"FAIL_CLOSED ({PQC_TRANSITION_POLICY_ID}): perfil de assinatura desconhecido: "
            f"{profile_raw!r}."
        ),
    )


def _check_pqc_transition_policy_binding(
    docs: dict[str, dict[str, Any]],
    violations: list[Violation],
) -> None:
    sig_doc = docs.get(SIGNATURE_AND_ATTESTATION_SCHEMA_REL)
    if sig_doc is not None:
        meta = sig_doc.get("x-arkhe-contract")
        meta_refs = meta.get("immutable_contract_refs") if isinstance(meta, dict) else None
        if (
            not isinstance(meta_refs, dict)
            or meta_refs.get("pqc_transition_policy") != PQC_TRANSITION_POLICY_SCHEMA_ID
        ):
            violations.append(
                Violation(
                    code=VIOLATION_PQC_POLICY_BINDING_MISSING,
                    path=f"{SIGNATURE_AND_ATTESTATION_SCHEMA_REL}#x-arkhe-contract/immutable_contract_refs",
                    message=(
                        "x-arkhe-contract.immutable_contract_refs.pqc_transition_policy deve "
                        f"referenciar {PQC_TRANSITION_POLICY_SCHEMA_ID!r} (read-only)."
                    ),
                )
            )

        defs = sig_doc.get("$defs")
        imm_refs = defs.get("ImmutableContractRefs") if isinstance(defs, dict) else None
        imm_req = imm_refs.get("required") if isinstance(imm_refs, dict) else None
        imm_props = imm_refs.get("properties") if isinstance(imm_refs, dict) else None
        pqc_prop = (
            imm_props.get("pqc_transition_policy_contract_id")
            if isinstance(imm_props, dict)
            else None
        )
        if (
            not isinstance(imm_req, list)
            or "pqc_transition_policy_contract_id" not in imm_req
            or not isinstance(pqc_prop, dict)
            or pqc_prop.get("const") != PQC_TRANSITION_POLICY_SCHEMA_ID
        ):
            violations.append(
                Violation(
                    code=VIOLATION_PQC_POLICY_BINDING_MISSING,
                    path=f"{SIGNATURE_AND_ATTESTATION_SCHEMA_REL}#/$defs/ImmutableContractRefs",
                    message=(
                        "$defs.ImmutableContractRefs deve exigir "
                        "pqc_transition_policy_contract_id com const="
                        f"{PQC_TRANSITION_POLICY_SCHEMA_ID!r}."
                    ),
                )
            )

        all_of = sig_doc.get("allOf")
        has_cutoff_rule = False
        if isinstance(all_of, list):
            for entry in all_of:
                if not isinstance(entry, dict):
                    continue
                if entry.get("x-aos-rule-id") != VIOLATION_PQC_ED25519_POST_2028_DISALLOWED:
                    continue
                then_enum = (
                    entry.get("then", {})
                    .get("properties", {})
                    .get("signature_envelope", {})
                    .get("properties", {})
                    .get("signature_profile", {})
                    .get("enum")
                )
                if (
                    isinstance(then_enum, list)
                    and set(then_enum) == POST_2028_ALLOWED_SIGNING_PROFILES
                ):
                    has_cutoff_rule = True
                    break
        if not has_cutoff_rule:
            violations.append(
                Violation(
                    code=VIOLATION_PQC_POLICY_BINDING_MISSING,
                    path=f"{SIGNATURE_AND_ATTESTATION_SCHEMA_REL}#allOf",
                    message=(
                        "Regra fail-closed ED25519_SIGN_DISALLOWED_POST_2028 ausente ou "
                        "incompleta em allOf do contrato de assinatura de hardware."
                    ),
                )
            )

    c14n_doc = docs.get(CANONICALIZATION_PROFILE_REL)
    if c14n_doc is not None:
        ro_refs = c14n_doc.get("read_only_hardware_refs")
        if not isinstance(ro_refs, list) or PQC_TRANSITION_POLICY_REL not in ro_refs:
            violations.append(
                Violation(
                    code=VIOLATION_PQC_POLICY_BINDING_MISSING,
                    path=f"{CANONICALIZATION_PROFILE_REL}#read_only_hardware_refs",
                    message=(
                        "read_only_hardware_refs deve referenciar "
                        f"{PQC_TRANSITION_POLICY_REL!r} (read-only)."
                    ),
                )
            )

        sig_env = c14n_doc.get("hardware_signature_envelope")
        pqc_meta = sig_env.get("pqc_transition_policy") if isinstance(sig_env, dict) else None
        allowed_profiles = (
            pqc_meta.get("allowed_post_cutoff_profiles") if isinstance(pqc_meta, dict) else None
        )
        if (
            not isinstance(pqc_meta, dict)
            or pqc_meta.get("policy_id") != PQC_TRANSITION_POLICY_ID
            or pqc_meta.get("cutoff_date") != PQC_CUTOFF_DATE
            or pqc_meta.get("ed25519_post_cutoff_verify_mode") != "legacy-use"
            or not isinstance(allowed_profiles, list)
            or set(allowed_profiles) != POST_2028_ALLOWED_SIGNING_PROFILES
        ):
            violations.append(
                Violation(
                    code=VIOLATION_PQC_POLICY_BINDING_MISSING,
                    path=f"{CANONICALIZATION_PROFILE_REL}#hardware_signature_envelope/pqc_transition_policy",
                    message=(
                        "hardware_signature_envelope.pqc_transition_policy deve vincular "
                        f"{PQC_TRANSITION_POLICY_ID!r} (corte {PQC_CUTOFF_DATE}, "
                        "verify legacy-use e perfis HYBRID_ED25519_ML_DSA_65/ML_DSA_65_FIPS_204)."
                    ),
                )
            )


def _is_valid_non_placeholder_sha256_digest(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    hex_part = value[7:]
    if len(hex_part) != 64:
        return False
    if any(ch not in "0123456789abcdef" for ch in hex_part):
        return False
    return len(set(hex_part)) > 1


def evaluate_hardware_evidence_promotion(
    artifact: HardwareEvidenceArtifact,
) -> PromotionGateDecision:
    """Avalia um artefato de hardware/evidência em modo *fail-closed* (`ADV-SA-14` / `FC-10`).

    Qualquer artefato com origem `local_aer_ideal` (ou qualquer origem não física) ou com
    `τ = INCONCLUSIVE` recebe `authority_eligible=False`, `promotion_blocked=True` e aciona
    `FreezeGate` (`active=True`, `FreezeGateStatus.ACTIVE_FROZEN`).
    """
    artifact_id = artifact.artifact_id.strip() if isinstance(artifact.artifact_id, str) else ""
    origin_raw = (
        artifact.origin.value
        if isinstance(artifact.origin, EvidenceOrigin)
        else str(artifact.origin)
    )
    tau_raw = (
        artifact.tau_state.value
        if isinstance(artifact.tau_state, TauEpistemicState)
        else str(artifact.tau_state)
    )
    verdict_raw = str(artifact.verdict)

    violations: list[str] = []
    if not artifact_id or not _is_valid_non_placeholder_sha256_digest(artifact.artifact_digest):
        violations.append(VIOLATION_FC10_INVALID_METADATA)

    if origin_raw == EvidenceOrigin.LOCAL_AER_IDEAL.value:
        violations.append(VIOLATION_FC10_LOCAL_AER_IDEAL)
    elif origin_raw != EvidenceOrigin.CALIBRATED_PHYSICAL_HARDWARE.value:
        violations.append(VIOLATION_FC10_NON_PHYSICAL_ORIGIN)

    is_inconclusive = (
        tau_raw == TauEpistemicState.INCONCLUSIVE.value or verdict_raw == "INCONCLUSIVE"
    )
    if is_inconclusive:
        violations.append(VIOLATION_FC10_TAU_INCONCLUSIVE)

    non_inconclusive_verdict_failure = tau_raw not in (
        TauEpistemicState.VERIFIED.value,
        TauEpistemicState.INCONCLUSIVE.value,
    ) or verdict_raw not in ("PASS", "INCONCLUSIVE")
    if non_inconclusive_verdict_failure:
        violations.append(VIOLATION_FC10_VERDICT_NOT_PASS)

    if violations:
        joined = ", ".join(violations)
        freeze_gate = FreezeGate(
            active=True,
            status=FreezeGateStatus.ACTIVE_FROZEN,
            gate_code=FREEZE_GATE_ACTIVE_CODE,
            trigger_code=violations[0],
            reason=(
                f"FAIL_CLOSED ({ADV_SA_14_CONTROL_ID}/{FC_10_INVARIANT_ID}): "
                f"FreezeGate acionado; simulação ou evidência inconclusiva bloqueada ({joined})."
            ),
        )
        return PromotionGateDecision(
            artifact_id=artifact_id,
            origin=origin_raw,
            tau_state=tau_raw,
            verdict=verdict_raw,
            promotion_blocked=True,
            authority_eligible=False,
            freeze_gate=freeze_gate,
            violation_codes=tuple(violations),
            detail=(
                f"FAIL_CLOSED ({ADV_SA_14_CONTROL_ID}/{FC_10_INVARIANT_ID}): promoção bloqueada, "
                f"AUTHORITY_ELIGIBLE=FALSE e FreezeGate ativo para {artifact_id!r} [{joined}]."
            ),
        )

    return PromotionGateDecision(
        artifact_id=artifact_id,
        origin=origin_raw,
        tau_state=tau_raw,
        verdict=verdict_raw,
        promotion_blocked=False,
        authority_eligible=bool(artifact.requested_authority_eligible),
        freeze_gate=FreezeGate(
            active=False,
            status=FreezeGateStatus.STANDBY_NOT_AUTHORIZED,
            gate_code=FREEZE_GATE_STANDBY_CODE,
            trigger_code=None,
            reason=(
                f"Sem violação {ADV_SA_14_CONTROL_ID}/{FC_10_INVARIANT_ID}; "
                f"trava de fase 0 preservada em {FREEZE_GATE_STANDBY_CODE}."
            ),
        ),
        violation_codes=(),
        detail=(
            f"Artefato físico calibrado {artifact_id!r} aprovado no portão {FC_10_INVARIANT_ID}."
        ),
    )


def _collect_fixed_length_pattern_nodes(
    node: Any,
    prefix: str = "$",
) -> list[tuple[str, str, dict[str, Any]]]:
    findings: list[tuple[str, str, dict[str, Any]]] = []
    if isinstance(node, dict):
        pattern = node.get("pattern")
        if (
            node.get("type") == "string"
            and isinstance(pattern, str)
            and pattern in FIXED_LENGTH_PATTERN_SPECS
        ):
            findings.append((prefix, pattern, node))
        for key, value in node.items():
            findings.extend(_collect_fixed_length_pattern_nodes(value, f"{prefix}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            findings.extend(_collect_fixed_length_pattern_nodes(item, f"{prefix}[{idx}]"))
    return findings


def _check_fixed_length_pattern_guards(
    docs: dict[str, dict[str, Any]],
    violations: list[Violation],
) -> None:
    """Exige `minLength`/`maxLength` exatos nos 17 campos de comprimento fixo (14 contratos).

    Bloqueia o bypass de `\\n` final em validadores baseados em `re.search` (Python
    `jsonschema.Draft202012Validator`), onde a âncora `$` casa antes de `\\n` final.
    """
    matched_fields = 0
    matched_contracts: set[str] = set()

    for rel_path in ALL_HARDWARE_CONTRACTS:
        doc = docs.get(rel_path)
        if doc is None:
            continue
        nodes = _collect_fixed_length_pattern_nodes(doc)
        if not nodes:
            continue
        matched_contracts.add(rel_path)
        for field_path, pattern, field_schema in nodes:
            matched_fields += 1
            expected_len, valid_sample = FIXED_LENGTH_PATTERN_SPECS[pattern]
            min_len = field_schema.get("minLength")
            max_len = field_schema.get("maxLength")
            min_ok = type(min_len) is int and min_len == expected_len
            max_ok = type(max_len) is int and max_len == expected_len
            if not (min_ok and max_ok):
                violations.append(
                    Violation(
                        code=VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
                        path=f"{rel_path}#{field_path}",
                        message=(
                            f"Campo de comprimento fixo ({pattern!r}) deve declarar "
                            f"minLength={expected_len} e maxLength={expected_len} "
                            f"(encontrado minLength={min_len!r}, maxLength={max_len!r})."
                        ),
                    )
                )
                continue

            if HAS_JSONSCHEMA and Draft202012Validator is not None:
                validator = Draft202012Validator(field_schema)
                if not validator.is_valid(valid_sample):
                    violations.append(
                        Violation(
                            code=VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
                            path=f"{rel_path}#{field_path}",
                            message=(
                                f"Draft202012Validator rejeitou amostra canônica válida "
                                f"de comprimento {expected_len} para {pattern!r}."
                            ),
                        )
                    )
                if validator.is_valid(valid_sample + "\n"):
                    violations.append(
                        Violation(
                            code=VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
                            path=f"{rel_path}#{field_path}",
                            message=(
                                f"Draft202012Validator aceitou '\\n' final em campo de "
                                f"comprimento fixo ({pattern!r})."
                            ),
                        )
                    )

    if len(docs) == len(ALL_HARDWARE_CONTRACTS) and (
        matched_fields != EXPECTED_FIXED_LENGTH_PATTERN_FIELDS_COUNT
        or len(matched_contracts) != EXPECTED_FIXED_LENGTH_PATTERN_CONTRACTS_COUNT
    ):
        violations.append(
            Violation(
                code=VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
                path="docs/contracts",
                message=(
                    f"Inventário de campos de comprimento fixo divergente "
                    f"(esperado={EXPECTED_FIXED_LENGTH_PATTERN_FIELDS_COUNT} campos em "
                    f"{EXPECTED_FIXED_LENGTH_PATTERN_CONTRACTS_COUNT} contratos; "
                    f"encontrado={matched_fields} campos em {len(matched_contracts)} contratos)."
                ),
            )
        )


def verify_hardware_contracts(repo_root: Path) -> VerificationReport:
    """Valida os 18 contratos ARKHE-HARDWARE-* em modo offline fail-closed."""
    violations: list[Violation] = []
    docs = _check_inventory_and_load(repo_root, violations)
    observed_normative, normative_locks_verified = _check_normative_status(docs, violations)
    reconciliations = _check_phase0_reconciliation(docs, observed_normative, violations)
    _check_h4_locks(docs, violations)
    _check_sectoral_h4_gates(docs, violations)
    _check_v02_canonicalization_and_floats(docs, violations)
    _check_pqc_transition_policy_binding(docs, violations)
    _check_fixed_length_pattern_guards(docs, violations)

    passed = len(violations) == 0
    return VerificationReport(
        passed=passed,
        status="VERIFIED_LOCKS" if passed else "REJECTED_FAIL_CLOSED",
        mode="check_locks",
        contracts_verified=len(docs),
        jsonschema_enabled=HAS_JSONSCHEMA,
        normative_locks_verified=normative_locks_verified,
        phase0_lock_reconciliation=reconciliations,
        violations=violations,
    )


def _stage_contracts_workspace(src_root: Path, dst_root: Path) -> None:
    for rel_path in ALL_HARDWARE_CONTRACTS:
        src = src_root / rel_path
        dst = dst_root / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _mutate_json(path: Path, mutator: Callable[[dict[str, Any]], None]) -> None:
    doc = _load_json_strict(path)
    mutator(doc)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _build_self_test_mutations() -> list[tuple[str, str, Callable[[Path], None]]]:
    def remove_normative_lock(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            norm = doc["$defs"]["NormativeStatus"]
            norm["required"] = [k for k in norm["required"] if k != "FREEZE"]
            norm["properties"].pop("FREEZE", None)

        _mutate_json(root / ARCHITECTURE_SCHEMA_REL, mutate)

    def relax_phase0_lock(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["$defs"]["Phase0Locks"]["properties"]["DIGITAL_TWIN_HANDSHAKE"]["const"] = (
                "AUTHORIZED"
            )

        _mutate_json(
            root / "docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json",
            mutate,
        )

    def enable_authority_eligible(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["$defs"]["Phase0Locks"]["properties"]["authority_eligible"]["const"] = True

        _mutate_json(
            root / "docs/contracts/ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json",
            mutate,
        )

    def promote_h4_partner_package(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["$defs"]["PartnerMaturityDeclaration"]["enum"].append("H4")

        _mutate_json(root / PARTNER_PACKAGE_SCHEMA_REL, mutate)

    def promote_h4_calibration_profiles(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"][0][
                "h4_plus_eligible"
            ] = True

        _mutate_json(root / CALIBRATION_PROFILES_SCHEMA_REL, mutate)

    def inject_float_type_v02(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["properties"]["injected_float_probe"] = {"type": "number"}

        _mutate_json(
            root / "docs/contracts/hardware-evidence/v0.2/experiment-record.schema.json",
            mutate,
        )

    def drift_canonicalization_header(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["canonicalization_profile"] = (
                EXPECTED_PARENT_CANONICALIZATION_PROFILE
            )

        _mutate_json(
            root / "docs/contracts/hardware-evidence/v0.2/calibration-evidence.schema.json",
            mutate,
        )

    def drift_package_digest_description(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["properties"]["package_digest"]["description"] = (
                "Digest criptográfico imutável do pacote canonicalizado sob AOS-JSON-C14N-1."
            )

        _mutate_json(root / PARTNER_PACKAGE_SCHEMA_REL, mutate)

    def delete_contract_file(root: Path) -> None:
        (root / INGESTION_RECEIPT_SCHEMA_REL).unlink()

    def remove_pqc_ref_from_signature_contract(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["immutable_contract_refs"].pop("pqc_transition_policy", None)

        _mutate_json(root / SIGNATURE_AND_ATTESTATION_SCHEMA_REL, mutate)

    def remove_pqc_ref_from_c14n_profile(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["read_only_hardware_refs"] = [
                ref for ref in doc["read_only_hardware_refs"] if ref != PQC_TRANSITION_POLICY_REL
            ]

        _mutate_json(root / CANONICALIZATION_PROFILE_REL, mutate)

    def duplicate_extrapolation_lock_source(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"].append(
                {
                    "classification": "ZHAO_2025_DUPLICATE_PROBE",
                    "source_reference": "Zhao 2025 (H04)",
                    "affected_domains": ["H04"],
                    "max_maturity_state": "H3_LAB_PROTOTYPE",
                    "h4_plus_eligible": False,
                    "required_controls": ["emc_esd_and_crypto_auth_verified"],
                    "description": "Sonda negativa de fonte duplicada Zhao 2025.",
                }
            )

        _mutate_json(root / CALIBRATION_PROFILES_SCHEMA_REL, mutate)

    def relax_sectoral_gate_sg01_packaging(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["sectoral_h4_transition_gates"][
                "SG01_ADVANCED_PACKAGING_QUALIFICATION"
            ]["requires_physical_qualification"] = False

        _mutate_json(root / DOMAINS_MATURITY_SCHEMA_REL, mutate)

    def relax_sectoral_gate_sg02_nextgen_battery(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["sectoral_h4_transition_gates"][
                "SG02_NEXTGEN_BATTERY_SAFETY_QUALIFICATION"
            ]["simulation_or_bench_only_eligible"] = True

        _mutate_json(root / DOMAINS_MATURITY_SCHEMA_REL, mutate)

    def relax_sectoral_gate_sg03_sic_gan_igbt_800vdc(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["sectoral_h4_gates"][
                "SG03_SIC_GAN_IGBT_800VDC_POWER_QUALIFICATION"
            ]["h4_plus_eligible"] = True

        _mutate_json(root / CALIBRATION_PROFILES_SCHEMA_REL, mutate)

    def drift_sectoral_gate_sg04_space_radhard_tvac(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["x-arkhe-contract"]["sectoral_h4_transition_gates"].pop(
                "SG04_SPACE_RADHARD_TVAC_QUALIFICATION", None
            )

        _mutate_json(root / DOMAINS_MATURITY_SCHEMA_REL, mutate)

    def relax_sectoral_gate_sg05_rtl_post_silicon(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            sg05 = doc["x-arkhe-contract"]["sectoral_h4_transition_gates"][SG05_GATE_ID]
            sg05["non_equivalence_chain"] = "RTL_LINTED_OR_SIMULATED == H4"
            sg05["simulation_or_bench_only_eligible"] = True

        _mutate_json(root / DOMAINS_MATURITY_SCHEMA_REL, mutate)

    def relax_esp32_s31_bench_lock(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            for item in doc["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"]:
                if item.get("classification") == SG05_EXPECTED_BENCH_LOCK_CLASS:
                    item["h4_plus_eligible"] = True
                    break

        _mutate_json(root / CALIBRATION_PROFILES_SCHEMA_REL, mutate)

    def drift_agora_2026_reference(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            for entry in doc["x-arkhe-contract"]["literature_evidence_locks"]["blocked_for_h4_h6"]:
                if entry.get("classification") == "AGORA_2026":
                    entry["description"] = (
                        "Estudo técnico/setorial Agora 2026 baseado em modelagem sistêmica "
                        "sem medição física acreditada (bloqueada para promoção H3–H6)."
                    )
                    entry["max_maturity_state"] = "H2_COMPUTATIONAL_SIMULATION"
                    break

        _mutate_json(root / CALIBRATION_PROFILES_SCHEMA_REL, mutate)

    def remove_fixed_length_guard_prefixed_digest(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["$defs"]["PrefixedDigest"].pop("maxLength", None)

        _mutate_json(root / ARCHITECTURE_SCHEMA_REL, mutate)

    def remove_fixed_length_guard_c14n_signature_hex(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            sig_prop = doc["hardware_signature_envelope"]["envelope_schema"]["properties"][
                "signature_hex"
            ]
            sig_prop.pop("minLength", None)
            sig_prop.pop("maxLength", None)

        _mutate_json(root / CANONICALIZATION_PROFILE_REL, mutate)

    def remove_fixed_length_guard_partner_utc_timestamp(root: Path) -> None:
        def mutate(doc: dict[str, Any]) -> None:
            doc["$defs"]["UtcTimestamp"].pop("maxLength", None)

        _mutate_json(root / PARTNER_PACKAGE_SCHEMA_REL, mutate)

    return [
        ("missing_normative_lock", "NORMATIVE_STATUS_LOCK_MISSING", remove_normative_lock),
        (
            "phase0_lock_relaxes_normative_status",
            "PHASE0_LOCK_RECONCILIATION_FAILED",
            relax_phase0_lock,
        ),
        (
            "phase0_authority_eligible_true",
            "AUTHORITY_ELIGIBLE_VIOLATION",
            enable_authority_eligible,
        ),
        (
            "premature_h4_promotion_partner_package",
            "PREMATURE_H4_PROMOTION_FORBIDDEN",
            promote_h4_partner_package,
        ),
        (
            "premature_h4_promotion_calibration_profiles",
            "PREMATURE_H4_PROMOTION_FORBIDDEN",
            promote_h4_calibration_profiles,
        ),
        ("ieee754_float_type_in_v02", "IEEE754_FLOAT_TYPE_FORBIDDEN", inject_float_type_v02),
        (
            "canonicalization_profile_drift_header",
            "CANONICALIZATION_PROFILE_DRIFT",
            drift_canonicalization_header,
        ),
        (
            "canonicalization_profile_drift_package_digest",
            "CANONICALIZATION_PROFILE_DRIFT",
            drift_package_digest_description,
        ),
        ("missing_contract_file", "CONTRACT_INVENTORY_MISMATCH", delete_contract_file),
        (
            "missing_pqc_policy_ref_in_signature_contract",
            VIOLATION_PQC_POLICY_BINDING_MISSING,
            remove_pqc_ref_from_signature_contract,
        ),
        (
            "missing_pqc_policy_ref_in_c14n_profile",
            VIOLATION_PQC_POLICY_BINDING_MISSING,
            remove_pqc_ref_from_c14n_profile,
        ),
        (
            "duplicate_extrapolation_risk_lock_source",
            "DUPLICATE_LOCK_ENTRY",
            duplicate_extrapolation_lock_source,
        ),
        (
            "sectoral_gate_sg01_packaging_relaxation",
            "SECTORAL_H4_GATE_VIOLATION",
            relax_sectoral_gate_sg01_packaging,
        ),
        (
            "sectoral_gate_sg02_nextgen_battery_relaxation",
            "SECTORAL_H4_GATE_VIOLATION",
            relax_sectoral_gate_sg02_nextgen_battery,
        ),
        (
            "sectoral_gate_sg03_sic_gan_igbt_800vdc_relaxation",
            "SECTORAL_H4_GATE_VIOLATION",
            relax_sectoral_gate_sg03_sic_gan_igbt_800vdc,
        ),
        (
            "sectoral_gate_sg04_space_radhard_tvac_drift",
            "SECTORAL_H4_GATE_VIOLATION",
            drift_sectoral_gate_sg04_space_radhard_tvac,
        ),
        (
            "sectoral_gate_sg05_rtl_post_silicon_relaxation",
            "SECTORAL_H4_GATE_VIOLATION",
            relax_sectoral_gate_sg05_rtl_post_silicon,
        ),
        (
            "sectoral_gate_sg05_esp32_s31_bench_lock_relaxation",
            "SECTORAL_H4_GATE_VIOLATION",
            relax_esp32_s31_bench_lock,
        ),
        (
            "literature_ref_agora_2026_factual_drift",
            VIOLATION_LITERATURE_FACTUAL_DRIFT,
            drift_agora_2026_reference,
        ),
        (
            "missing_fixed_length_guard_prefixed_digest",
            VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
            remove_fixed_length_guard_prefixed_digest,
        ),
        (
            "missing_fixed_length_guard_c14n_signature_hex",
            VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
            remove_fixed_length_guard_c14n_signature_hex,
        ),
        (
            "missing_fixed_length_guard_partner_utc_timestamp",
            VIOLATION_FIXED_LENGTH_PATTERN_GUARD_MISSING,
            remove_fixed_length_guard_partner_utc_timestamp,
        ),
    ]


def run_self_test(repo_root: Path) -> VerificationReport:
    """Executa a verificação de linha de base e a bateria negativa fail-closed."""
    baseline = verify_hardware_contracts(repo_root)
    violations = list(baseline.violations)
    cases_results: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    if baseline.passed:
        for case_name, expected_code, mutator in _build_self_test_mutations():
            with tempfile.TemporaryDirectory(prefix="arkhe_hw_selftest_") as tmp_dir:
                tmp_root = Path(tmp_dir)
                _stage_contracts_workspace(repo_root, tmp_root)
                mutator(tmp_root)
                mutated_report = verify_hardware_contracts(tmp_root)
                observed_codes = sorted({v.code for v in mutated_report.violations})
                case_ok = (not mutated_report.passed) and (expected_code in observed_codes)
                if case_ok:
                    cases_passed += 1
                else:
                    cases_failed += 1
                    violations.append(
                        Violation(
                            code="SELF_TEST_MUTATION_NOT_REJECTED",
                            path=case_name,
                            message=(
                                f"Mutação negativa {case_name!r} não foi rejeitada com "
                                f"{expected_code!r} (passed={mutated_report.passed}, "
                                f"codes={observed_codes})."
                            ),
                        )
                    )
                cases_results.append(
                    {
                        "case": case_name,
                        "expected_code": expected_code,
                        "observed_codes": observed_codes,
                        "rejected_fail_closed": case_ok,
                    }
                )

        valid_probe_digest = (
            "sha256:4f2c9a7b8d1e3056a2c4f6e8b0d1a3c5e7f90123456789abcdef0123456789ab"
        )
        fc10_probes: tuple[tuple[str, str, HardwareEvidenceArtifact], ...] = (
            (
                "adv_sa_14_fc10_local_aer_ideal_as_authority",
                VIOLATION_FC10_LOCAL_AER_IDEAL,
                HardwareEvidenceArtifact(
                    artifact_id="selftest-local-aer-ideal",
                    origin=EvidenceOrigin.LOCAL_AER_IDEAL,
                    tau_state=TauEpistemicState.VERIFIED,
                    verdict="PASS",
                    artifact_digest=valid_probe_digest,
                    requested_authority_eligible=True,
                ),
            ),
            (
                "adv_sa_14_fc10_tau_inconclusive_as_authority",
                VIOLATION_FC10_TAU_INCONCLUSIVE,
                HardwareEvidenceArtifact(
                    artifact_id="selftest-tau-inconclusive",
                    origin=EvidenceOrigin.CALIBRATED_PHYSICAL_HARDWARE,
                    tau_state=TauEpistemicState.INCONCLUSIVE,
                    verdict="PASS",
                    artifact_digest=valid_probe_digest,
                    requested_authority_eligible=True,
                ),
            ),
        )
        for case_name, expected_code, probe_artifact in fc10_probes:
            decision = evaluate_hardware_evidence_promotion(probe_artifact)
            observed_codes = sorted(decision.violation_codes)
            case_ok = (
                decision.promotion_blocked
                and (decision.authority_eligible is False)
                and decision.freeze_gate.active
                and (decision.freeze_gate.status == FreezeGateStatus.ACTIVE_FROZEN)
                and (expected_code in observed_codes)
            )
            if case_ok:
                cases_passed += 1
            else:
                cases_failed += 1
                violations.append(
                    Violation(
                        code="SELF_TEST_MUTATION_NOT_REJECTED",
                        path=case_name,
                        message=(
                            f"Sonda adversarial {case_name!r} não acionou bloqueio fail-closed "
                            f"com {expected_code!r} (blocked={decision.promotion_blocked}, "
                            f"authority_eligible={decision.authority_eligible}, "
                            f"freeze_active={decision.freeze_gate.active})."
                        ),
                    )
                )
            cases_results.append(
                {
                    "case": case_name,
                    "expected_code": expected_code,
                    "observed_codes": observed_codes,
                    "rejected_fail_closed": case_ok,
                }
            )

        pqc_probes: tuple[tuple[str, str, str, str, str, str], ...] = (
            (
                "pqc_cutoff_2028_pure_ed25519_sign_disallowed",
                VIOLATION_PQC_ED25519_POST_2028_DISALLOWED,
                "COSE_SIGN1_ED25519_PURE",
                PQC_CUTOFF_TIMESTAMP_UTC,
                "sign",
                "standard",
            ),
            (
                "pqc_cutoff_2028_legacy_verify_post_cutoff_rejected",
                VIOLATION_PQC_LEGACY_PROVENANCE_POST_CUTOFF,
                "COSE_SIGN1_ED25519_PURE",
                PQC_CUTOFF_TIMESTAMP_UTC,
                "verify",
                "legacy-use",
            ),
        )
        for case_name, expected_code, profile, ts_utc, op_name, mode_name in pqc_probes:
            pqc_decision = evaluate_hardware_signature_pqc_policy(
                profile,
                ts_utc,
                operation=op_name,
                usage_mode=mode_name,
            )
            observed_codes = (
                [pqc_decision.rejection_code] if pqc_decision.rejection_code is not None else []
            )
            case_ok = (
                (not pqc_decision.allowed)
                and (pqc_decision.verdict == "REJECT_FAIL_CLOSED")
                and (pqc_decision.rejection_code == expected_code)
            )
            if case_ok:
                cases_passed += 1
            else:
                cases_failed += 1
                violations.append(
                    Violation(
                        code="SELF_TEST_MUTATION_NOT_REJECTED",
                        path=case_name,
                        message=(
                            f"Sonda PQC {case_name!r} não rejeitou fail-closed com "
                            f"{expected_code!r} (allowed={pqc_decision.allowed}, "
                            f"code={pqc_decision.rejection_code!r})."
                        ),
                    )
                )
            cases_results.append(
                {
                    "case": case_name,
                    "expected_code": expected_code,
                    "observed_codes": observed_codes,
                    "rejected_fail_closed": case_ok,
                }
            )

    all_passed = baseline.passed and cases_failed == 0 and len(violations) == 0
    return VerificationReport(
        passed=all_passed,
        status="VERIFIED_SELF_TEST" if all_passed else "REJECTED_FAIL_CLOSED",
        mode="self_test",
        contracts_verified=baseline.contracts_verified,
        jsonschema_enabled=HAS_JSONSCHEMA,
        normative_locks_verified=baseline.normative_locks_verified,
        phase0_lock_reconciliation=baseline.phase0_lock_reconciliation,
        self_test_summary={
            "baseline_verified": baseline.passed,
            "cases_total": len(cases_results),
            "cases_passed": cases_passed,
            "cases_failed": cases_failed,
            "cases": cases_results,
        },
        violations=violations,
    )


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
            "Executa mutações negativas determinísticas em diretório temporário "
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


def _format_text_report(report: VerificationReport) -> str:
    lines = [
        f"[{report.status}] {report.contract_id} (mode={report.mode})",
        f"  contratos_verificados={report.contracts_verified}/18",
        f"  travas_normative_status={report.normative_locks_verified}/16",
        f"  reconciliacoes_phase0={len(report.phase0_lock_reconciliation)}",
        f"  jsonschema_enabled={report.jsonschema_enabled}",
    ]
    if report.self_test_summary is not None:
        summary = report.self_test_summary
        lines.append(
            f"  self_test={summary['cases_passed']}/{summary['cases_total']} "
            f"(falhas={summary['cases_failed']})"
        )
    for violation in report.violations:
        lines.append(f"  VIOLATION [{violation.code}] {violation.path}: {violation.message}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI retornando EXIT_PASS (0) ou EXIT_FAIL_CLOSED (2)."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    if args.self_test:
        report = run_self_test(repo_root)
    else:
        report = verify_hardware_contracts(repo_root)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(_format_text_report(report))

    return EXIT_PASS if report.passed else EXIT_FAIL_CLOSED


if __name__ == "__main__":
    sys.exit(main())
