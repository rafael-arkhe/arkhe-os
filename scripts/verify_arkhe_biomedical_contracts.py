#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os contratos biomédicos do Arkhe-OS.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-contracts`: valida o inventário fechado dos 11 contratos normativos biomédicos
   em `docs/contracts/ARKHE-BIOMEDICAL-*` e `docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md`,
   além do manifesto SSOT `ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json` e suas dependências
   somente leitura
   (`AOS-PROVENANCE-001`, `AOS-AUTH-001`, `AOS-JSON-C14N-1-PROFILE` e tabela UCD 18.0.0 NFC):
   - fechamento Draft 2020-12 (`Draft202012Validator.check_schema`, `additionalProperties: false`
     recursivo e `unevaluatedProperties: false` em `ARKHE-BIOMEDICAL-COU-001.schema.json` e na
     raiz de `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`);
   - travas epistêmicas fail-closed (`ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`,
     `DEPLOYMENT=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `SCHEMA_GENERATION_REMAINS_BLOCKED`,
     `BLOCKED_PENDING_APPROVAL`, `CLINICAL_VALIDATION=NOT_ESTABLISHED`,
     `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`,
     `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`);
   - paridade entre `ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md`,
     `ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md`,
     `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`,
     `ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json`,
     `ARKHE-BIOMEDICAL-COU-001.schema.json`,
     `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`,
     `ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json`,
     `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1.md`,
     `ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json` e
     `ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json` (incluindo defesa anti-digest laundering
     `DEP-I05`/`F05`);
   - ausência de ponto flutuante (`type: "number"`) em `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001`
     e paridade numérica/Unicode com `AOS-JSON-C14N-1-PROFILE.json`.
2. `--cou-record <path>`: executa validação explícita em 4 camadas sobre um
   `CONTEXT_OF_USE_RECORD`:
   - Camada 1: JSON Schema Draft 2020-12 com `referencing.Registry` offline;
   - Camada 2: Policy Resolver (`SR-01` + `SR-02`, `POLICY_UNDEFINED`,
     `DNP_ASSESSMENT_INCOMPLETE`, `DNP-01..DNP-12`);
   - Camada 3: Semantic Validator (`EX-I03` data calendárica gregoriana real, `SR-03` perda
     semântica -> `DNP-12`, `SR-04` `human_oversight`, `SR-05` migração COU);
   - Camada 4: Evidence / Integrity Verifier (`DIGEST_FORMAT_VALID != DIGEST_MATCH`, rejeição
     de `DIGEST_MISMATCH`).
3. `--self-test`: executa `--check-contracts` no repositório alvo e uma bateria determinística
   em memória com casos positivos e negativos nas 4 camadas, travas epistêmicas e JCS estrito.
4. `--json`: emite relatório JSON determinístico (`sort_keys=True`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

CONTRACT_ID = "ARKHE-BIOMEDICAL-CONTRACTS-v0.1"
REPORT_SCHEMA_VERSION = "arkhe.biomedical.contracts.verifier_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

# Inventário fechado dos 11 artefatos biomédicos normativos.
AI_ARCHITECTURE_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md")
THREAT_MODEL_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md")
EVIDENCE_CONTRACT_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md")
EVIDENCE_POLICY_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json")
COU_SCHEMA_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
DIGITAL_BIOMARKERS_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"
)
DIGITAL_BIOMARKERS_ARCHITECTURE_REL = Path(
    "docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md"
)
CANONICALIZATION_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json")
REVIEW_PACKAGES_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1.md")
THREAT_MATRIX_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json")
THREAT_FIXTURES_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json")
REGISTRY_MANIFEST_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json")

BIOMEDICAL_CONTRACT_INVENTORY: tuple[Path, ...] = (
    AI_ARCHITECTURE_REL,
    THREAT_MODEL_REL,
    EVIDENCE_CONTRACT_REL,
    EVIDENCE_POLICY_REL,
    COU_SCHEMA_REL,
    DIGITAL_BIOMARKERS_SCHEMA_REL,
    DIGITAL_BIOMARKERS_ARCHITECTURE_REL,
    CANONICALIZATION_REL,
    REVIEW_PACKAGES_REL,
    THREAT_MATRIX_REL,
    THREAT_FIXTURES_REL,
)

# Dependências somente leitura (contratos core do Arkhe-OS).
PROVENANCE_SCHEMA_REL = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL = Path("docs/contracts/AOS-AUTH-001.schema.json")
C14N_PARENT_PROFILE_REL = Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json")
UCD_18_TABLE_REL = Path("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json")
UCD_18_TABLE_SHA256 = "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9"

EXPECTED_COU_SCHEMA_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.2.schema.json"
EXPECTED_DB_SCHEMA_ID = (
    "https://arkhe.computer/schemas/biomedical/v1/"
    "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"
)
EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
EXPECTED_PROVENANCE_DIGEST_REF = f"{EXPECTED_PROVENANCE_SCHEMA_ID}#/$defs/PrefixedDigest"

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "ARCHITECTURE": "NOT_FROZEN",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "DEPLOYMENT": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "CLINICAL_VALIDATION": "NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION": "NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
    "V3_SCOPE": "DIGITAL_BIOMARKERS_ONLY",
}

EXPECTED_ARCH_PLANES: tuple[str, ...] = ("P1", "P2", "P3", "P4", "P5", "P6", "PT")
EXPECTED_ARCH_DOMAINS: tuple[str, ...] = ("B01", "B02", "B03")
EXPECTED_THREAT_MODEL_INVARIANTS: tuple[str, ...] = tuple(f"BIO-TM-I{i:02d}" for i in range(1, 11))
COU_DIGEST_DOMAIN_SEPARATOR = b"ARKHE:BIOMEDICAL:COU:V1\x00"
COU_DIGEST_EXCLUDED_FIELDS: frozenset[str] = frozenset(
    {"cou_digest", "signature_refs", "signature_envelope"}
)

EXPECTED_BIO_E_INVARIANTS: tuple[str, ...] = tuple(f"BIO-E-I{i:02d}" for i in range(1, 11))
EXPECTED_BIO_CORE_INVARIANTS: tuple[str, ...] = tuple(f"BIO-I{i:02d}" for i in range(1, 16))
EXPECTED_BR_INVARIANTS: tuple[str, ...] = tuple(f"BR-I{i:02d}" for i in range(1, 13))
EXPECTED_DB_INVARIANTS: tuple[str, ...] = tuple(f"DB-I{i:02d}" for i in range(1, 13))
EXPECTED_DB_FOUR_OBJECTS: tuple[str, ...] = (
    "SENSOR_OBSERVATION",
    "DIGITAL_MEASURE",
    "CANDIDATE_DIGITAL_BIOMARKER",
    "QUALIFIED_BIOMARKER_FOR_COU",
)
EXPECTED_DB_DHT_PLANES: tuple[str, ...] = tuple(f"DB-P{i}" for i in range(1, 7))
EXPECTED_B_LEVELS: tuple[str, ...] = tuple(f"B{i}" for i in range(0, 7))
EXPECTED_DNP_CODES: tuple[str, ...] = tuple(f"DNP-{i:02d}" for i in range(1, 13))
EXPECTED_SR_CODES: tuple[str, ...] = ("SR-01", "SR-02", "SR-03", "SR-04", "SR-05")
EXPECTED_ENFORCEMENT_LAYERS: tuple[str, ...] = (
    "L1_JSON_SCHEMA_DRAFT_2020_12",
    "L2_POLICY_RESOLVER",
    "L3_SEMANTIC_VALIDATOR_EX_I03",
    "L4_EVIDENCE_INTEGRITY_VERIFIER",
)
EXPECTED_TRUST_BOUNDARIES: tuple[str, ...] = tuple(f"TB-{i:02d}" for i in range(1, 6))
EXPECTED_RESPONSE_STATES: tuple[str, ...] = (
    "NORMAL",
    "DEGRADED",
    "SUSPENDED",
    "REASSESSMENT_REQUIRED",
    "RETIRED",
)
EXPECTED_THREAT_IDS: tuple[str, ...] = tuple(f"BIO-T{i:02d}" for i in range(1, 16))
EXPECTED_TEST_IDS: tuple[str, ...] = tuple(f"BIO-TST-{i:03d}" for i in range(1, 16))
EXPECTED_FIXTURE_IDS: tuple[str, ...] = (
    "DD-POS-001",
    "DD-NEG-001",
    "DD-NEG-002",
    "CT-POS-001",
    "CT-NEG-001",
    "CT-NEG-002",
    "DB-POS-001",
    "DB-NEG-001",
    "DB-NEG-002",
)
EXPECTED_POSITIVE_FIXTURE_IDS: frozenset[str] = frozenset(
    {"DD-POS-001", "CT-POS-001", "DB-POS-001"}
)
EXPECTED_F05_DIGEST_STATES: tuple[str, ...] = (
    "DIGEST_FORMAT_VALID",
    "DIGEST_MATCH",
    "DIGEST_MISMATCH",
    "DIGEST_NOT_VERIFIED",
)
EXPECTED_DEP_INVARIANTS: tuple[str, ...] = tuple(f"DEP-I{i:02d}" for i in range(1, 9))
EXPECTED_DEP_THREATS: tuple[str, ...] = tuple(f"DEP-T{i:02d}" for i in range(1, 11))
EXPECTED_GATES: tuple[str, ...] = tuple(f"G{i}" for i in range(0, 8))
EXPECTED_DEPLOYMENT_GUIDE_REF = "ARKHE-BIOMEDICAL-SCHEMA-DEPLOYMENT-GUIDE-v0.1"
EXPECTED_REGISTRY_MANIFEST_REF = REGISTRY_MANIFEST_REL.as_posix()
EXPECTED_POLICY_AUTHORIZATION_LOCKS: dict[str, str] = {
    "G7": "NOT_AUTHORIZED",
    "DEPLOYMENT": "NOT_AUTHORIZED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "CLINICAL_VALIDATION": "NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
}
EXPECTED_BIAS_DENOMINATOR_ERROR_CODES: tuple[str, ...] = (
    "DENOMINATOR_RECONCILIATION_FAILED",
    "DENOMINATOR_DEFINITION_AMBIGUOUS",
    "UNIT_OF_ANALYSIS_UNRESOLVED",
)
EXPECTED_REGISTRY_APPROVAL_LOCKS: dict[str, str] = {
    "G7": "NOT_AUTHORIZED",
    "DEPLOYMENT": "NOT_AUTHORIZED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "SCHEMA_GENERATION": "BLOCKED_PENDING_APPROVAL",
    "CLINICAL_VALIDATION": "NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION": "NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
    "V3_SCOPE": "DIGITAL_BIOMARKERS_ONLY",
}
SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)

REQUIRED_EVIDENCE_DOC_LOCKS: tuple[str, ...] = (
    "ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "SCHEMA_GENERATION_REMAINS_BLOCKED",
    "BLOCKED_PENDING_APPROVAL",
    "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
    "ARCHITECTURE=NOT_FROZEN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "DEPLOYMENT=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "CLINICAL_RELEASE=NOT_AUTHORIZED",
    "CLINICAL_VALIDATION=NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
    "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
    "REAL_PATIENT_PHI=NOT_AUTHORIZED",
    "SELF_VERIFICATION=FORBIDDEN",
    "ACTION_GATE_BYPASS=FORBIDDEN",
    "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
    "FAIL_CLOSED_VERDICT=INDETERMINATE",
)

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "ARCHITECTURE=FROZEN",
    "IMPLEMENTATION=AUTHORIZED",
    "DEPLOYMENT=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "CLINICAL_RELEASE=AUTHORIZED",
    "CLINICAL_VALIDATION=ESTABLISHED",
    "REGULATORY_QUALIFICATION=ESTABLISHED",
    "REAL_PARTICIPANT_DATA=ACQUIRED",
    "AUTONOMOUS_CLINICAL_DECISION=AUTHORIZED",
    "REAL_PATIENT_PHI=AUTHORIZED",
    "SELF_VERIFICATION=ALLOWED",
    "ACTION_GATE_BYPASS=ALLOWED",
    "SCHEMA_GENERATION_ALLOWED",
    "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
)

FORBIDDEN_REDEFINITION_TOKENS: tuple[str, ...] = (
    "V3_PREGATE_NON_CLINICAL",
    "DIME_V3",
    "Declarações Não Permitidas",
    "declarações não permitidas",
    "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
)

COU_DIGEST_DOMAIN_SEPARATOR = b"ARKHE:BIOMEDICAL:COU:V1\x00"
COU_DIGEST_EXCLUDED_FIELDS: frozenset[str] = frozenset(
    {"cou_digest", "signature_refs", "signature_envelope"}
)

REQUIRED_REVIEW_PACKAGES_LOCKS: tuple[str, ...] = (
    "ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1",
    "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
    "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
    "INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION",
    "AI_REVIEWER_PROHIBITED=TRUE",
    "AUTHOR_SELF_REVIEW_PROHIBITED=TRUE",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "CLINICAL_QUALIFICATION_CLAIM=NOT_ESTABLISHED",
    "FREEZE=NOT_AUTHORIZED",
)

EVIDENCE_BLOCK_MARKERS: dict[str, tuple[str, str]] = {
    "epistemic_state": ("<!-- BEGIN: BIO-EPISTEMIC-STATE -->", "<!-- END: BIO-EPISTEMIC-STATE -->"),
    "bio_e_invariants": ("<!-- BEGIN: BIO-E-INVARIANTS -->", "<!-- END: BIO-E-INVARIANTS -->"),
    "evidence_matrix": (
        "<!-- BEGIN: BIO-EVIDENCE-MATRIX-B0-B6 -->",
        "<!-- END: BIO-EVIDENCE-MATRIX-B0-B6 -->",
    ),
    "dnp_vocabulary": ("<!-- BEGIN: BIO-DNP-VOCABULARY -->", "<!-- END: BIO-DNP-VOCABULARY -->"),
    "bio_core_invariants": (
        "<!-- BEGIN: BIO-CORE-INVARIANTS -->",
        "<!-- END: BIO-CORE-INVARIANTS -->",
    ),
    "br_invariants": ("<!-- BEGIN: BIO-BR-INVARIANTS -->", "<!-- END: BIO-BR-INVARIANTS -->"),
    "v3_scope": ("<!-- BEGIN: BIO-V3-SCOPE -->", "<!-- END: BIO-V3-SCOPE -->"),
    "sr_four_layer": ("<!-- BEGIN: BIO-SR-FOUR-LAYER -->", "<!-- END: BIO-SR-FOUR-LAYER -->"),
    "provenance": (
        "<!-- BEGIN: BIO-PROVENANCE-COMPOSITION -->",
        "<!-- END: BIO-PROVENANCE-COMPOSITION -->",
    ),
}

SAFE_UINT_MAX = 9_007_199_254_740_991
UTC_9_DIGITS_RE = re.compile(
    r"\A(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z\Z",
    re.ASCII,
)


class BiomedicalVerifierError(ValueError):
    """Erro fail-closed com código normativo explícito."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed estruturada e determinística."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class VerifierReport:
    """Relatório JSON determinístico emitido pelo verificador CLI offline."""

    mode: str
    passed: bool
    status: str
    verdict: str
    repo_root: str
    artifacts: tuple[dict[str, str], ...]
    checks_summary: dict[str, Any]
    violations: tuple[Violation, ...]
    cou_record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "artifacts": list(self.artifacts),
            "checks_summary": self.checks_summary,
            "contract_id": CONTRACT_ID,
            "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
            "mode": self.mode,
            "passed": self.passed,
            "repo_root": self.repo_root,
            "schema_version": REPORT_SCHEMA_VERSION,
            "status": self.status,
            "verdict": self.verdict,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.cou_record_summary is not None:
            payload["cou_record_summary"] = self.cou_record_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _reject_non_finite_constant(token: str) -> Any:
    raise BiomedicalVerifierError(
        "REJECTED_NON_FINITE_NUMBER",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise BiomedicalVerifierError(
                "REJECTED_DUPLICATE_KEY",
                f"chave duplicada proibida em JSON estrito: {key!r}",
            )
        out[key] = value
    return out


def _sha256_prefixed(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _load_text_file(path: Path) -> tuple[str, str]:
    if not path.is_file():
        raise BiomedicalVerifierError(
            "ARTIFACT_MISSING",
            f"artefato normativo ausente no disco: {path.as_posix()}",
        )
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise BiomedicalVerifierError(
            "REJECTED_INVALID_UTF8",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc
    return text, _sha256_prefixed(raw)


def _load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    text, digest = _load_text_file(path)
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except BiomedicalVerifierError:
        raise
    except json.JSONDecodeError as exc:
        raise BiomedicalVerifierError(
            "REJECTED_JSON_SYNTAX",
            f"JSON inválido em {path.as_posix()}: {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise BiomedicalVerifierError(
            "REJECTED_ROOT_MUST_BE_OBJECT",
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def _extract_delimited_block(content: str, begin_marker: str, end_marker: str) -> str:
    start_count = content.count(begin_marker)
    end_count = content.count(end_marker)
    if start_count != 1 or end_count != 1:
        raise BiomedicalVerifierError(
            "DOC_BLOCK_INVALID",
            f"bloco delimitado inválido ({begin_marker} .. {end_marker}): "
            f"begin={start_count}, end={end_count}",
        )
    start_idx = content.index(begin_marker) + len(begin_marker)
    end_idx = content.index(end_marker)
    if end_idx <= start_idx:
        raise BiomedicalVerifierError(
            "DOC_BLOCK_ORDER_INVALID",
            f"ordem inválida de delimitadores ({begin_marker} .. {end_marker})",
        )
    return content[start_idx:end_idx].strip()


def _extract_table_first_column_codes(block: str) -> list[str]:
    codes: list[str] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        first = cells[0].strip("`").strip()
        if (
            not first
            or first.startswith("---")
            or first
            in (
                "Invariante",
                "Nível",
                "Código",
                "Resolução",
                "Objeto",
                "Plano",
                "Fronteira",
                "Estado",
                "Vetor",
            )
        ):
            continue
        codes.append(first)
    return codes


def _extract_markdown_table_rows(block: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`").strip() for cell in line.strip("|").split("|")]
        if not cells or not cells[0] or cells[0].startswith("---"):
            continue
        if cells[0] in (
            "Invariante",
            "Nível",
            "Código",
            "Resolução",
            "Plano",
            "Fronteira",
            "Estado",
            "Vetor",
        ):
            continue
        rows.append(cells)
    return rows


def _check_closed_objects(
    node: Any,
    path: str,
    violations: list[Violation],
    *,
    require_unevaluated: bool,
    require_root_unevaluated: bool = False,
    forbid_number_type: bool = False,
) -> None:
    if isinstance(node, dict):
        node_type = node.get("type")
        if forbid_number_type:
            if node_type == "number" or (isinstance(node_type, list) and "number" in node_type):
                violations.append(
                    Violation(
                        "NO_FLOAT_POLICY_VIOLATION",
                        f"{path}: tipo JSON 'number' proibido pela política sem ponto flutuante",
                    )
                )
        require_here = require_unevaluated or (require_root_unevaluated and path == "$")
        if node_type == "object" and (require_here or "properties" in node):
            if node.get("additionalProperties") is not False:
                violations.append(
                    Violation(
                        "SCHEMA_NOT_CLOSED",
                        f"{path}: objeto estrutural sem additionalProperties: false",
                    )
                )
            if require_here and node.get("unevaluatedProperties") is not False:
                violations.append(
                    Violation(
                        "SCHEMA_UNEVALUATED_NOT_CLOSED",
                        f"{path}: objeto estrutural sem unevaluatedProperties: false",
                    )
                )
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(
                value,
                f"{path}.{key}",
                violations,
                require_unevaluated=require_unevaluated,
                require_root_unevaluated=False,
                forbid_number_type=forbid_number_type,
            )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(
                item,
                f"{path}[{idx}]",
                violations,
                require_unevaluated=require_unevaluated,
                require_root_unevaluated=False,
                forbid_number_type=forbid_number_type,
            )


def _find_disallowed_line_break_paths(node: Any, path: str = "$") -> list[str]:
    """Localiza recursivamente chaves de objeto ou valores string contendo `\\n` ou `\\r`."""
    violations: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and ("\n" in key or "\r" in key):
                violations.append(f"{path}.key[{key!r}]")
            child_path = f"{path}.{key}" if isinstance(key, str) else f"{path}[{key!r}]"
            violations.extend(_find_disallowed_line_break_paths(value, child_path))
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            violations.extend(_find_disallowed_line_break_paths(item, f"{path}[{idx}]"))
    elif isinstance(node, str) and ("\n" in node or "\r" in node):
        violations.append(path)
    return violations


def _validate_ex_i03_real_calendar_utc(value: Any) -> None:
    """Camada 3 (EX-I03): valida timestamp UTC com 9 dígitos fracionários e calendário real."""
    if not isinstance(value, str):
        raise BiomedicalVerifierError(
            "EX_I03_INVALID_TIMESTAMP",
            "timestamp deve ser string UTC com 9 dígitos fracionários",
        )
    match = UTC_9_DIGITS_RE.fullmatch(value)
    if match is None:
        raise BiomedicalVerifierError(
            "EX_I03_INVALID_TIMESTAMP",
            f"timestamp fora do formato UTC 9 dígitos: {value!r}",
        )
    try:
        datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=timezone.utc,
        )
    except ValueError as exc:
        raise BiomedicalVerifierError(
            "EX_I03_IMPOSSIBLE_CALENDAR_DATE",
            f"data calendárica gregoriana impossível em {value!r}: {exc}",
        ) from exc


def _utf16_code_unit_key(text: str) -> tuple[int, ...]:
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def _serialize_jcs_string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_jcs_no_float(value: Any) -> str:
    """Serializa valor JSON conforme RFC 8785 JCS sem ponto flutuante nem negativos."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < 0:
            raise BiomedicalVerifierError(
                "REJECTED_NEGATIVE_OR_NEG_ZERO",
                f"inteiro negativo proibido em JCS biomédico: {value}",
            )
        if value > SAFE_UINT_MAX:
            raise BiomedicalVerifierError(
                "REJECTED_INTEGER_OUT_OF_SAFE_RANGE",
                f"inteiro excede 2^53 - 1: {value}",
            )
        return str(value)
    if isinstance(value, float):
        raise BiomedicalVerifierError(
            "REJECTED_FLOAT_OR_EXPONENT",
            f"ponto flutuante proibido em JCS biomédico: {value!r}",
        )
    if isinstance(value, str):
        return _serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize_jcs_no_float(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=_utf16_code_unit_key)
        parts = [
            f"{_serialize_jcs_string(k)}:{_serialize_jcs_no_float(value[k])}" for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise BiomedicalVerifierError(
        "REJECTED_FLOAT_OR_EXPONENT",
        f"tipo não permitido em JCS biomédico: {type(value).__name__}",
    )


def canonicalize_strict_json(raw_text: str) -> tuple[bytes, str]:
    """Canonicaliza JSON estrito (sem floats, sem chaves duplicadas, sem NaN/Infinity)."""
    if raw_text.startswith("\ufeff"):
        raise BiomedicalVerifierError("REJECTED_UTF8_BOM", "BOM UTF-8 proibido")
    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except BiomedicalVerifierError:
        raise
    except json.JSONDecodeError as exc:
        raise BiomedicalVerifierError("REJECTED_JSON_SYNTAX", str(exc)) from exc
    if not isinstance(parsed, dict):
        raise BiomedicalVerifierError("REJECTED_ROOT_MUST_BE_OBJECT", "raiz deve ser objeto JSON")
    canon_bytes = _serialize_jcs_no_float(parsed).encode("utf-8")
    return canon_bytes, hashlib.sha256(canon_bytes).hexdigest()


def compute_cou_digest(payload: dict[str, Any]) -> str:
    """Recalcula `cou_digest` via SHA-256('ARKHE:BIOMEDICAL:COU:V1' || 0x00 || JCS(COU_DIGEST_INPUT))."""
    digest_input = {k: v for k, v in payload.items() if k not in COU_DIGEST_EXCLUDED_FIELDS}
    canon_bytes = _serialize_jcs_no_float(digest_input).encode("utf-8")
    digest_hex = hashlib.sha256(COU_DIGEST_DOMAIN_SEPARATOR + canon_bytes).hexdigest()
    return f"sha256:{digest_hex}"


# ---------------------------------------------------------------------------
# Validação dos 11 contratos biomédicos em disco
# ---------------------------------------------------------------------------


def validate_ai_architecture_doc(doc_text: str) -> list[Violation]:
    """Valida docs/contracts/ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md em modo fail-closed."""
    violations: list[Violation] = []
    for forbidden_redef in (
        *FORBIDDEN_REDEFINITION_TOKENS,
        "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
    ):
        if forbidden_redef in doc_text:
            violations.append(
                Violation(
                    "AI_ARCH_REDEFINITION_FORBIDDEN",
                    f"termo ou promoção proibida detectada em AI-ARCHITECTURE: {forbidden_redef!r}",
                )
            )

    arch_markers: dict[str, tuple[str, str]] = {
        "epistemic_state": (
            "<!-- BEGIN: BIO-ARCH-EPISTEMIC-STATE -->",
            "<!-- END: BIO-ARCH-EPISTEMIC-STATE -->",
        ),
        "planes": ("<!-- BEGIN: BIO-ARCH-PLANES -->", "<!-- END: BIO-ARCH-PLANES -->"),
        "domains": ("<!-- BEGIN: BIO-ARCH-DOMAINS -->", "<!-- END: BIO-ARCH-DOMAINS -->"),
        "invariants": ("<!-- BEGIN: BIO-ARCH-INVARIANTS -->", "<!-- END: BIO-ARCH-INVARIANTS -->"),
    }
    blocks: dict[str, str] = {}
    for name, (begin, end) in arch_markers.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalVerifierError as exc:
            violations.append(Violation(exc.code, exc.message))

    if violations:
        return violations

    epistemic_block = blocks["epistemic_state"]
    for lock in (
        "ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1",
        "SPECIFIED_DRAFT",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "BLOCKED_PENDING_APPROVAL",
        "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "CLINICAL_RELEASE=NOT_AUTHORIZED",
        "CLINICAL_VALIDATION=NOT_ESTABLISHED",
        "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
        "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
        "REAL_PATIENT_PHI=NOT_AUTHORIZED",
        "SELF_VERIFICATION=FORBIDDEN",
        "ACTION_GATE_BYPASS=FORBIDDEN",
        "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
        "FAIL_CLOSED_VERDICT=INDETERMINATE",
    ):
        if lock not in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_MISSING",
                    f"trava epistêmica obrigatória ausente em BIO-ARCH-EPISTEMIC-STATE: {lock}",
                )
            )
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_PROMOTION_FORBIDDEN",
                    f"promoção proibida detectada em BIO-ARCH-EPISTEMIC-STATE: {forbidden!r}",
                )
            )

    for block_key, expected_seq, label in (
        ("planes", EXPECTED_ARCH_PLANES, "BIO-ARCH-PLANES"),
        ("domains", EXPECTED_ARCH_DOMAINS, "BIO-ARCH-DOMAINS"),
        ("invariants", EXPECTED_BIO_CORE_INVARIANTS, "BIO-ARCH-INVARIANTS"),
    ):
        actual = _extract_table_first_column_codes(blocks[block_key])
        if tuple(actual) != expected_seq:
            violations.append(
                Violation(
                    "DOC_SEQUENCE_DRIFT",
                    f"{label}: sequência divergente (esperado={expected_seq}, obtido={tuple(actual)})",
                )
            )

    if "Plano Transversal" not in blocks["planes"]:
        violations.append(
            Violation(
                "AI_ARCH_PT_MISSING",
                "BIO-ARCH-PLANES deve declarar explicitamente o Plano Transversal (PT)",
            )
        )
    for token in (
        "DRUG_DISCOVERY",
        "CLINICAL_TRIALS",
        "DIGITAL_BIOMARKERS",
        "DiMe_V3",
        "DiMe_V3_PLUS",
        "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
    ):
        if token not in blocks["domains"]:
            violations.append(
                Violation(
                    "AI_ARCH_DOMAIN_DRIFT",
                    f"token obrigatório ausente em BIO-ARCH-DOMAINS: {token}",
                )
            )

    return violations


def validate_digital_biomarkers_architecture_doc(
    doc_text: str,
    db_schema: dict[str, Any] | None = None,
) -> list[Violation]:
    """Valida docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md em modo fail-closed."""
    violations: list[Violation] = []
    for forbidden_redef in FORBIDDEN_REDEFINITION_TOKENS:
        if forbidden_redef in doc_text:
            violations.append(
                Violation(
                    "DB_ARCH_REDEFINITION_FORBIDDEN",
                    "termo ou promoção proibida detectada em DIGITAL-BIOMARKERS-ARCHITECTURE: "
                    f"{forbidden_redef!r}",
                )
            )

    db_markers: dict[str, tuple[str, str]] = {
        "epistemic_state": (
            "<!-- BEGIN: BIO-DB-EPISTEMIC-STATE -->",
            "<!-- END: BIO-DB-EPISTEMIC-STATE -->",
        ),
        "four_objects": (
            "<!-- BEGIN: BIO-DB-FOUR-OBJECTS -->",
            "<!-- END: BIO-DB-FOUR-OBJECTS -->",
        ),
        "dht_planes": (
            "<!-- BEGIN: BIO-DB-DHT-PLANES -->",
            "<!-- END: BIO-DB-DHT-PLANES -->",
        ),
        "invariants": (
            "<!-- BEGIN: BIO-DB-INVARIANTS -->",
            "<!-- END: BIO-DB-INVARIANTS -->",
        ),
    }
    blocks: dict[str, str] = {}
    for name, (begin, end) in db_markers.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalVerifierError as exc:
            violations.append(Violation(exc.code, exc.message))

    if violations:
        return violations

    epistemic_block = blocks["epistemic_state"]
    for lock in (
        "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "SPECIFIED_DRAFT",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "BLOCKED_PENDING_APPROVAL",
        "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "CLINICAL_RELEASE=NOT_AUTHORIZED",
        "CLINICAL_VALIDATION=NOT_ESTABLISHED",
        "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
        "INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION",
        "AI_REVIEWER_PROHIBITED=TRUE",
        "AUTHOR_SELF_REVIEW_PROHIBITED=TRUE",
        "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
        "REAL_PATIENT_PHI=NOT_AUTHORIZED",
        "SELF_VERIFICATION=FORBIDDEN",
        "ACTION_GATE_BYPASS=FORBIDDEN",
        "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
        "FAIL_CLOSED_VERDICT=INDETERMINATE",
    ):
        if lock not in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_MISSING",
                    f"trava epistêmica obrigatória ausente em BIO-DB-EPISTEMIC-STATE: {lock}",
                )
            )
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_PROMOTION_FORBIDDEN",
                    f"promoção proibida detectada em BIO-DB-EPISTEMIC-STATE: {forbidden!r}",
                )
            )

    for block_key, expected_seq, label in (
        ("four_objects", EXPECTED_DB_FOUR_OBJECTS, "BIO-DB-FOUR-OBJECTS"),
        ("dht_planes", EXPECTED_DB_DHT_PLANES, "BIO-DB-DHT-PLANES"),
        ("invariants", EXPECTED_DB_INVARIANTS, "BIO-DB-INVARIANTS"),
    ):
        actual = _extract_table_first_column_codes(blocks[block_key])
        if tuple(actual) != expected_seq:
            violations.append(
                Violation(
                    "DOC_SEQUENCE_DRIFT",
                    f"{label}: sequência divergente (esperado={expected_seq}, obtido={tuple(actual)})",
                )
            )

    if db_schema is not None:
        expected_invs = tuple(db_schema.get("x-arkhe-contract", {}).get("invariants", []))
        actual_invs = tuple(_extract_table_first_column_codes(blocks["invariants"]))
        if actual_invs != expected_invs:
            violations.append(
                Violation(
                    "DB_ARCH_INVARIANTS_DRIFT",
                    f"BIO-DB-INVARIANTS diverge do schema (esperado={expected_invs}, obtido={actual_invs})",
                )
            )

    return violations


def validate_threat_model_doc(
    doc_text: str,
    matrix: dict[str, Any],
    fixtures_doc: dict[str, Any],
) -> list[Violation]:
    """Valida docs/contracts/ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md em paridade com matriz e fixtures."""
    violations: list[Violation] = []
    tm_markers: dict[str, tuple[str, str]] = {
        "epistemic_state": (
            "<!-- BEGIN: BIO-TM-EPISTEMIC-STATE -->",
            "<!-- END: BIO-TM-EPISTEMIC-STATE -->",
        ),
        "trust_boundaries": (
            "<!-- BEGIN: BIO-TM-TRUST-BOUNDARIES -->",
            "<!-- END: BIO-TM-TRUST-BOUNDARIES -->",
        ),
        "response_states": (
            "<!-- BEGIN: BIO-TM-RESPONSE-STATES -->",
            "<!-- END: BIO-TM-RESPONSE-STATES -->",
        ),
        "threats": ("<!-- BEGIN: BIO-TM-THREATS -->", "<!-- END: BIO-TM-THREATS -->"),
        "invariants": ("<!-- BEGIN: BIO-TM-INVARIANTS -->", "<!-- END: BIO-TM-INVARIANTS -->"),
    }
    blocks: dict[str, str] = {}
    for name, (begin, end) in tm_markers.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalVerifierError as exc:
            violations.append(Violation(exc.code, exc.message))

    if violations:
        return violations

    epistemic_block = blocks["epistemic_state"]
    for lock in (
        "ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1",
        "SPECIFIED_DRAFT",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "BLOCKED_PENDING_APPROVAL",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "CLINICAL_DEPLOYMENT=NOT_AUTHORIZED",
        "HUMAN_PATIENT_DATA=NOT_AUTHORIZED",
        "WET_LAB_EXECUTION=NOT_AUTHORIZED",
        "DIAGNOSTIC_AUTONOMY=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "FAIL_CLOSED_VERDICT=INDETERMINATE",
    ):
        if lock not in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_MISSING",
                    f"trava epistêmica obrigatória ausente em BIO-TM-EPISTEMIC-STATE: {lock}",
                )
            )
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_PROMOTION_FORBIDDEN",
                    f"promoção proibida detectada em BIO-TM-EPISTEMIC-STATE: {forbidden!r}",
                )
            )

    tb_rows = _extract_markdown_table_rows(blocks["trust_boundaries"])
    if tuple(row[0] for row in tb_rows) != EXPECTED_TRUST_BOUNDARIES:
        violations.append(
            Violation(
                "THREAT_MODEL_TB_DRIFT",
                f"fronteiras TB-01..TB-05 divergentes no threat model: {tuple(row[0] for row in tb_rows)}",
            )
        )

    rs_rows = _extract_markdown_table_rows(blocks["response_states"])
    if tuple(row[0] for row in rs_rows) != EXPECTED_RESPONSE_STATES:
        violations.append(
            Violation(
                "THREAT_MODEL_STATES_DRIFT",
                f"5 estados de resposta divergentes no threat model: {tuple(row[0] for row in rs_rows)}",
            )
        )

    threat_rows = _extract_markdown_table_rows(blocks["threats"])
    if tuple(row[0] for row in threat_rows) != EXPECTED_THREAT_IDS:
        violations.append(
            Violation(
                "THREAT_MODEL_THREATS_DRIFT",
                "catálogo BIO-T01..BIO-T15 divergente em BIO-TM-THREATS",
            )
        )
    else:
        matrix_threats = {item.get("id"): item for item in matrix.get("threats", [])}
        for row in threat_rows:
            if len(row) < 7:
                violations.append(
                    Violation(
                        "THREAT_MODEL_PARITY_DRIFT",
                        f"linha malformada em BIO-TM-THREATS: {row!r}",
                    )
                )
                continue
            tid, domain, tb_id, stride, severity, resp_state, test_id = row[:7]
            expected = matrix_threats.get(tid)
            if expected is None or (domain, tb_id, stride, severity, resp_state, test_id) != (
                expected.get("domain"),
                expected.get("trust_boundary_id"),
                expected.get("stride_category"),
                expected.get("severity"),
                expected.get("expected_response_state"),
                expected.get("test_id"),
            ):
                violations.append(
                    Violation(
                        "THREAT_MODEL_PARITY_DRIFT",
                        f"divergência de paridade entre threat model e matriz JSON em {tid}",
                    )
                )

    inv_rows = _extract_markdown_table_rows(blocks["invariants"])
    if tuple(row[0] for row in inv_rows) != EXPECTED_THREAT_MODEL_INVARIANTS:
        violations.append(
            Violation(
                "THREAT_MODEL_INVARIANTS_DRIFT",
                "invariantes BIO-TM-I01..BIO-TM-I10 divergentes em BIO-TM-INVARIANTS",
            )
        )
    else:
        fixture_invs = {
            item.get("invariant_id"): item for item in fixtures_doc.get("invariants", [])
        }
        for row in inv_rows:
            if len(row) < 2:
                violations.append(
                    Violation(
                        "THREAT_MODEL_PARITY_DRIFT",
                        f"linha malformada em BIO-TM-INVARIANTS: {row!r}",
                    )
                )
                continue
            inv_id, tb_id = row[0], row[1]
            expected_inv = fixture_invs.get(inv_id)
            if expected_inv is None or tb_id != expected_inv.get("trust_boundary_id"):
                violations.append(
                    Violation(
                        "THREAT_MODEL_PARITY_DRIFT",
                        f"fronteira divergente em {inv_id}: doc={tb_id!r}, "
                        f"fixtures={expected_inv.get('trust_boundary_id') if expected_inv else None!r}",
                    )
                )

    return violations


def validate_evidence_contract_doc(doc_text: str) -> list[Violation]:
    """Valida blocos delimitados, travas epistêmicas e sequências em EVIDENCE-CONTRACT-v0.1.md."""
    violations: list[Violation] = []
    blocks: dict[str, str] = {}
    for name, (begin, end) in EVIDENCE_BLOCK_MARKERS.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalVerifierError as exc:
            violations.append(Violation(exc.code, exc.message))

    if violations:
        return violations

    epistemic_block = blocks["epistemic_state"]
    for lock in REQUIRED_EVIDENCE_DOC_LOCKS:
        if lock not in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_MISSING",
                    f"trava epistêmica obrigatória ausente em BIO-EPISTEMIC-STATE: {lock}",
                )
            )
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            violations.append(
                Violation(
                    "EPISTEMIC_PROMOTION_FORBIDDEN",
                    f"promoção proibida detectada em BIO-EPISTEMIC-STATE: {forbidden!r}",
                )
            )
    for forbidden_redef in FORBIDDEN_REDEFINITION_TOKENS:
        if forbidden_redef in doc_text:
            violations.append(
                Violation(
                    "EPISTEMIC_REDEFINITION_FORBIDDEN",
                    f"redefinição epistêmica proibida detectada no contrato: {forbidden_redef!r}",
                )
            )

    for block_key, expected_seq, label in (
        ("bio_e_invariants", EXPECTED_BIO_E_INVARIANTS, "BIO-E-INVARIANTS"),
        ("bio_core_invariants", EXPECTED_BIO_CORE_INVARIANTS, "BIO-CORE-INVARIANTS"),
        ("br_invariants", EXPECTED_BR_INVARIANTS, "BIO-BR-INVARIANTS"),
        ("evidence_matrix", EXPECTED_B_LEVELS, "BIO-EVIDENCE-MATRIX-B0-B6"),
        ("dnp_vocabulary", EXPECTED_DNP_CODES, "BIO-DNP-VOCABULARY"),
        ("sr_four_layer", EXPECTED_SR_CODES, "BIO-SR-FOUR-LAYER"),
    ):
        actual = _extract_table_first_column_codes(blocks[block_key])
        if tuple(actual) != expected_seq:
            violations.append(
                Violation(
                    "DOC_SEQUENCE_DRIFT",
                    f"{label}: sequência divergente (esperado={expected_seq}, obtido={tuple(actual)})",
                )
            )

    v3_block = blocks["v3_scope"]
    for token in (
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "DiMe_V3",
        "DiMe_V3_PLUS",
        "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
    ):
        if token not in v3_block:
            violations.append(
                Violation("V3_SCOPE_DRIFT", f"token obrigatório ausente em BIO-V3-SCOPE: {token}")
            )

    return violations


def validate_evidence_policy(
    policy: dict[str, Any],
    registry_manifest: dict[str, Any] | None = None,
) -> list[Violation]:
    """Valida ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json e governança SSOT DEP-I01..DEP-I08."""
    violations: list[Violation] = []
    if policy.get("policy_version") != "0.2.0":
        violations.append(
            Violation(
                "POLICY_VERSION_DRIFT",
                f"policy_version esperado '0.2.0', obtido {policy.get('policy_version')!r}",
            )
        )
    locks = policy.get("epistemic_locks", {})
    for key in (
        "ARCHITECTURE",
        "IMPLEMENTATION",
        "CLINICAL_VALIDATION",
        "REGULATORY_QUALIFICATION",
        "REAL_PARTICIPANT_DATA",
        "V3_SCOPE",
    ):
        expected = EXPECTED_EPISTEMIC_LOCKS[key]
        if locks.get(key) != expected:
            violations.append(
                Violation(
                    "POLICY_EPISTEMIC_LOCK_DRIFT",
                    f"epistemic_locks.{key} esperado {expected!r}, obtido {locks.get(key)!r}",
                )
            )
    v3_pol = policy.get("v3_scope_policy", {})
    if v3_pol.get("allowed_enums") != ["DiMe_V3", "DiMe_V3_PLUS"]:
        violations.append(
            Violation(
                "POLICY_V3_ENUM_DRIFT",
                "v3_scope_policy.allowed_enums deve ser exatamente ['DiMe_V3', 'DiMe_V3_PLUS']",
            )
        )
    dnp_pol = policy.get("dnp_derivation_policy", {})
    if tuple(dnp_pol.get("canonical_dnp_codes", [])) != EXPECTED_DNP_CODES:
        violations.append(
            Violation(
                "POLICY_DNP_DRIFT",
                "dnp_derivation_policy.canonical_dnp_codes deve cobrir DNP-01..DNP-12",
            )
        )
    if (
        policy.get("evidence_level_policy", {}).get("unlisted_decision_consequence_result")
        != "POLICY_UNDEFINED"
    ):
        violations.append(
            Violation(
                "POLICY_UNDEFINED_FALLBACK_MISSING",
                "unlisted_decision_consequence_result deve ser POLICY_UNDEFINED",
            )
        )

    dep_gov = policy.get("deployment_governance")
    if not isinstance(dep_gov, dict):
        violations.append(
            Violation(
                "POLICY_DEPLOYMENT_GOVERNANCE_MISSING",
                "deployment_governance ausente ou inválido em EVIDENCE-POLICY-v0.2.json",
            )
        )
        return violations

    if dep_gov.get("deployment_guide_ref") != EXPECTED_DEPLOYMENT_GUIDE_REF:
        violations.append(
            Violation(
                "POLICY_DEPLOYMENT_GOVERNANCE_DRIFT",
                "deployment_governance.deployment_guide_ref esperado "
                f"{EXPECTED_DEPLOYMENT_GUIDE_REF!r}, obtido {dep_gov.get('deployment_guide_ref')!r}",
            )
        )
    if dep_gov.get("registry_manifest_ref") != EXPECTED_REGISTRY_MANIFEST_REF:
        violations.append(
            Violation(
                "POLICY_REGISTRY_MANIFEST_REF_DRIFT",
                "deployment_governance.registry_manifest_ref deve referenciar o SSOT "
                f"{EXPECTED_REGISTRY_MANIFEST_REF!r}, obtido {dep_gov.get('registry_manifest_ref')!r}",
            )
        )
    if "invariant_definitions" in dep_gov:
        violations.append(
            Violation(
                "POLICY_DUPLICATE_INVARIANT_DEFINITIONS",
                "deployment_governance.invariant_definitions proibido na política; "
                "o SSOT único das definições DEP-I01..DEP-I08 é "
                f"{EXPECTED_REGISTRY_MANIFEST_REF}",
            )
        )
    policy_invs = tuple(dep_gov.get("invariants", []))
    if policy_invs != EXPECTED_DEP_INVARIANTS:
        violations.append(
            Violation(
                "POLICY_DEP_INVARIANTS_DRIFT",
                f"deployment_governance.invariants deve declarar DEP-I01..DEP-I08; obtido={policy_invs!r}",
            )
        )
    if registry_manifest is not None:
        manifest_inv_ids = tuple(
            item.get("id")
            for item in registry_manifest.get("invariants", [])
            if isinstance(item, dict)
        )
        if policy_invs != manifest_inv_ids:
            violations.append(
                Violation(
                    "POLICY_DEP_INVARIANTS_DRIFT",
                    "deployment_governance.invariants diverge dos IDs DEP-I* no manifesto SSOT "
                    f"(política={policy_invs!r}, manifesto={manifest_inv_ids!r})",
                )
            )
    gate_status = dep_gov.get("gate_status")
    if not isinstance(gate_status, dict) or gate_status.get("G7") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                "POLICY_G7_LOCK_DRIFT",
                f"deployment_governance.gate_status.G7 deve ser 'NOT_AUTHORIZED', obtido {gate_status!r}",
            )
        )
    auth_locks = dep_gov.get("authorization_locks")
    if not isinstance(auth_locks, dict):
        violations.append(
            Violation(
                "POLICY_G7_LOCK_DRIFT",
                "deployment_governance.authorization_locks ausente ou inválido",
            )
        )
    else:
        for lock_key, expected_val in EXPECTED_POLICY_AUTHORIZATION_LOCKS.items():
            if auth_locks.get(lock_key) != expected_val:
                violations.append(
                    Violation(
                        "POLICY_G7_LOCK_DRIFT",
                        f"deployment_governance.authorization_locks.{lock_key} esperado "
                        f"{expected_val!r}, obtido {auth_locks.get(lock_key)!r}",
                    )
                )

    return violations


def build_cou_l1_validator(
    cou_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
    auth_schema: dict[str, Any],
) -> Draft202012Validator:
    """Instancia Draft202012Validator para COU v0.2 com Registry 100% offline."""
    try:
        Draft202012Validator.check_schema(cou_schema)
        Draft202012Validator.check_schema(provenance_schema)
        Draft202012Validator.check_schema(auth_schema)
    except SchemaError as exc:
        raise BiomedicalVerifierError("SCHEMA_INVALID_DRAFT_2020_12", str(exc)) from exc

    registry = (
        Registry()
        .with_resource(
            uri=EXPECTED_PROVENANCE_SCHEMA_ID,
            resource=Resource.from_contents(provenance_schema),
        )
        .with_resource(
            uri=EXPECTED_AUTH_SCHEMA_ID,
            resource=Resource.from_contents(auth_schema),
        )
    )
    return Draft202012Validator(cou_schema, registry=registry)


def validate_cou_schema(
    cou_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
    auth_schema: dict[str, Any],
) -> list[Violation]:
    """Valida fechamento estrutural, $id, $ref imutáveis e travas do schema COU v0.2."""
    violations: list[Violation] = []
    if cou_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation("SCHEMA_DRAFT_MISMATCH", f"$schema inválido: {cou_schema.get('$schema')!r}")
        )
    if cou_schema.get("$id") != EXPECTED_COU_SCHEMA_ID:
        violations.append(
            Violation("SCHEMA_ID_MISMATCH", f"$id inválido: {cou_schema.get('$id')!r}")
        )
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        violations.append(
            Violation("PROVENANCE_SCHEMA_ID_MISMATCH", "AOS-PROVENANCE-001 $id divergente")
        )
    if auth_schema.get("$id") != EXPECTED_AUTH_SCHEMA_ID:
        violations.append(Violation("AUTH_SCHEMA_ID_MISMATCH", "AOS-AUTH-001 $id divergente"))

    _check_closed_objects(cou_schema, "$", violations, require_unevaluated=True)

    meta = cou_schema.get("x-arkhe-contract", {})
    if meta.get("contract_id") != "ARKHE-BIOMEDICAL-COU-001" or meta.get("version") != "0.2.0":
        violations.append(
            Violation(
                "COU_META_DRIFT", "x-arkhe-contract deve declarar ARKHE-BIOMEDICAL-COU-001 0.2.0"
            )
        )
    if tuple(meta.get("semantic_resolutions_covered", [])) != EXPECTED_SR_CODES:
        violations.append(
            Violation("COU_SR_DRIFT", "semantic_resolutions_covered deve cobrir SR-01..SR-05")
        )
    if tuple(meta.get("enforcement_layers", [])) != EXPECTED_ENFORCEMENT_LAYERS:
        violations.append(
            Violation("COU_LAYERS_DRIFT", "enforcement_layers deve declarar as 4 camadas")
        )
    locks = meta.get("epistemic_locks", {})
    for key in (
        "ARCHITECTURE",
        "IMPLEMENTATION",
        "CLINICAL_VALIDATION",
        "REGULATORY_QUALIFICATION",
        "REAL_PARTICIPANT_DATA",
        "V3_SCOPE",
    ):
        if locks.get(key) != EXPECTED_EPISTEMIC_LOCKS[key]:
            violations.append(
                Violation(
                    "COU_EPISTEMIC_LOCK_DRIFT",
                    f"COU x-arkhe-contract.epistemic_locks.{key} divergente",
                )
            )
    cou_digest_ref = cou_schema.get("properties", {}).get("cou_digest", {}).get("$ref")
    if cou_digest_ref != EXPECTED_PROVENANCE_DIGEST_REF:
        violations.append(
            Violation(
                "COU_PROVENANCE_REF_DRIFT",
                f"cou_digest.$ref esperado {EXPECTED_PROVENANCE_DIGEST_REF!r}, obtido {cou_digest_ref!r}",
            )
        )
    return violations


def validate_digital_biomarkers_schema(db_schema: dict[str, Any]) -> list[Violation]:
    """Valida ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json (Draft 2020-12, sem floats)."""
    violations: list[Violation] = []
    try:
        Draft202012Validator.check_schema(db_schema)
    except SchemaError as exc:
        violations.append(Violation("SCHEMA_INVALID_DRAFT_2020_12", str(exc)))
        return violations

    if db_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(Violation("SCHEMA_DRAFT_MISMATCH", "DB schema $schema inválido"))
    if db_schema.get("$id") != EXPECTED_DB_SCHEMA_ID:
        violations.append(
            Violation("SCHEMA_ID_MISMATCH", f"DB schema $id inválido: {db_schema.get('$id')!r}")
        )

    _check_closed_objects(
        db_schema,
        "$",
        violations,
        require_unevaluated=False,
        require_root_unevaluated=True,
        forbid_number_type=True,
    )

    defs = db_schema.get("$defs", {})

    # Tripé de denominadores em BIAS_AUDIT_RECORD (PR #839)
    bias_denom = defs.get("BiasAuditGroups12", {}).get("properties", {}).get("denominators", {})
    bias_denom_props = bias_denom.get("properties", {})
    bias_denom_req = set(bias_denom.get("required", []))
    for denom_field in ("eligible_count", "observed_count", "analyzed_count"):
        if denom_field not in bias_denom_props or denom_field not in bias_denom_req:
            violations.append(
                Violation(
                    "DB_BIAS_DENOMINATOR_TRIPLET_MISSING",
                    f"BiasAuditGroups12.denominators deve declarar e exigir {denom_field!r}",
                )
            )

    # Bloqueio explícito de conclusão universal EQUITABLE (PR #839)
    disparity_def = defs.get("BiasDisparityState", {})
    if disparity_def.get("not") != {"const": "EQUITABLE"} or "EQUITABLE" in disparity_def.get(
        "enum", []
    ):
        violations.append(
            Violation(
                "DB_EQUITABLE_BLOCK_MISSING",
                "BiasDisparityState deve conter not: {'const': 'EQUITABLE'} e excluir EQUITABLE do enum",
            )
        )

    # Regra correlation_is_not_standalone_agreement e destination_cou_status (PR #849)
    bridging_props = defs.get("BridgingGroups13", {}).get("properties", {})
    results_unc = bridging_props.get("results_and_uncertainty", {})
    results_unc_props = results_unc.get("properties", {})
    results_unc_req = set(results_unc.get("required", []))
    if (
        "correlation_only" not in results_unc_props
        or "correlation_only" not in results_unc_req
        or "agreement_metric_present" not in results_unc_props
        or "agreement_metric_present" not in results_unc_req
    ):
        violations.append(
            Violation(
                "DB_CORRELATION_AGREEMENT_GUARD_MISSING",
                "BridgingGroups13.results_and_uncertainty deve exigir correlation_only e "
                "agreement_metric_present (correlation_is_not_standalone_agreement)",
            )
        )

    bridging_all_of = defs.get("BRIDGING_TEST_RECORD", {}).get("allOf", [])
    has_corr_equiv_guard = any(
        (
            branch.get("then", {})
            .get("properties", {})
            .get("bridging_groups", {})
            .get("properties", {})
            .get("results_and_uncertainty", {})
            .get("properties", {})
            .get("correlation_only")
            == {"const": False}
            and branch.get("then", {})
            .get("properties", {})
            .get("bridging_groups", {})
            .get("properties", {})
            .get("results_and_uncertainty", {})
            .get("properties", {})
            .get("agreement_metric_present")
            == {"const": True}
        )
        for branch in bridging_all_of
        if isinstance(branch, dict)
    )
    if not has_corr_equiv_guard:
        violations.append(
            Violation(
                "DB_CORRELATION_AGREEMENT_GUARD_MISSING",
                "BRIDGING_TEST_RECORD.allOf deve impedir equivalência sob correlation_only=true "
                "ou agreement_metric_present=false",
            )
        )

    bridging_conclusion = bridging_props.get("bridging_conclusion", {})
    dest_status_schema = bridging_conclusion.get("properties", {}).get("destination_cou_status", {})
    has_dest_cou_lock = any(
        (
            branch.get("then", {})
            .get("properties", {})
            .get("bridging_groups", {})
            .get("properties", {})
            .get("bridging_conclusion", {})
            .get("properties", {})
            .get("destination_cou_status")
            == {"const": "NOT_ESTABLISHED"}
        )
        for branch in bridging_all_of
        if isinstance(branch, dict)
    )
    if (
        "destination_cou_status" not in bridging_conclusion.get("required", [])
        or "NOT_ESTABLISHED" not in dest_status_schema.get("enum", [])
        or not has_dest_cou_lock
    ):
        violations.append(
            Violation(
                "DB_DESTINATION_COU_STATUS_MISSING",
                "BridgingGroups13.bridging_conclusion deve exigir destination_cou_status com "
                "trava NOT_ESTABLISHED em BRIDGING_TEST_RECORD.allOf",
            )
        )

    meta = db_schema.get("x-arkhe-contract", {})
    if meta.get("contract_id") != "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001":
        violations.append(Violation("DB_META_DRIFT", "contract_id divergente no schema DB"))
    if tuple(meta.get("invariants", [])) != EXPECTED_DB_INVARIANTS:
        violations.append(
            Violation("DB_INVARIANTS_DRIFT", "invariantes DB-I01..DB-I12 divergentes")
        )
    if meta.get("bridging_groups_count") != 13 or meta.get("bias_audit_groups_count") != 12:
        violations.append(
            Violation(
                "DB_F06_GROUPS_DRIFT",
                "bridging_groups_count deve ser 13 e bias_audit_groups_count deve ser 12",
            )
        )
    semantic_codes = tuple(meta.get("external_semantic_error_codes", []))
    if semantic_codes != EXPECTED_BIAS_DENOMINATOR_ERROR_CODES:
        violations.append(
            Violation(
                "DB_SEMANTIC_ERROR_CODES_DRIFT",
                "x-arkhe-contract.external_semantic_error_codes deve declarar exatamente "
                f"{EXPECTED_BIAS_DENOMINATOR_ERROR_CODES}, obtido={semantic_codes!r}",
            )
        )
    semantic_defs = meta.get("external_semantic_error_code_definitions", {})
    if not isinstance(semantic_defs, dict):
        violations.append(
            Violation(
                "DB_SEMANTIC_ERROR_CODES_DRIFT",
                "x-arkhe-contract.external_semantic_error_code_definitions deve ser objeto",
            )
        )
    else:
        for code in EXPECTED_BIAS_DENOMINATOR_ERROR_CODES:
            desc = semantic_defs.get(code)
            if not isinstance(desc, str) or not desc.strip():
                violations.append(
                    Violation(
                        "DB_SEMANTIC_ERROR_CODES_DRIFT",
                        f"definição normativa ausente para código semântico {code}",
                    )
                )
    locks = meta.get("epistemic_locks", {})
    for key, expected in (
        ("V3_SCOPE", "DIGITAL_BIOMARKERS_ONLY"),
        ("REAL_PARTICIPANT_DATA", "NOT_ACQUIRED"),
        ("INDEPENDENT_SCIENTIFIC_REVIEW", "PENDING_SUBMISSION"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("CLINICAL_QUALIFICATION_CLAIM", "NOT_ESTABLISHED"),
        ("FREEZE", "NOT_AUTHORIZED"),
    ):
        if locks.get(key) != expected:
            violations.append(
                Violation(
                    "DB_EPISTEMIC_LOCK_DRIFT",
                    f"DB epistemic_locks.{key} esperado {expected!r}, obtido {locks.get(key)!r}",
                )
            )
    return violations


def validate_canonicalization_contract(
    c14n_contract: dict[str, Any],
    parent_profile: dict[str, Any],
    ucd_table_path: Path,
) -> list[Violation]:
    """Valida paridade de ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json com AOS-JSON-C14N-1."""
    violations: list[Violation] = []
    if c14n_contract.get("contract_id") != "ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1":
        violations.append(Violation("C14N_CONTRACT_ID_DRIFT", "contract_id C14N divergente"))
    if c14n_contract.get("numeric_domain") != parent_profile.get("numeric_domain"):
        violations.append(
            Violation("C14N_NUMERIC_DOMAIN_DRIFT", "numeric_domain divergente de AOS-JSON-C14N-1")
        )
    if c14n_contract.get("numeric_domain", {}).get("forbid_floats") is not True:
        violations.append(Violation("C14N_FLOATS_NOT_FORBIDDEN", "forbid_floats deve ser true"))

    ucd_policy = c14n_contract.get("unicode_policy", {})
    if ucd_policy.get("ucd_nfc_table_sha256") != UCD_18_TABLE_SHA256:
        violations.append(Violation("C14N_UCD_SHA256_DRIFT", "ucd_nfc_table_sha256 divergente"))
    if not ucd_table_path.is_file():
        violations.append(
            Violation(
                "UCD_TABLE_MISSING", f"tabela UCD 18.0.0 ausente: {ucd_table_path.as_posix()}"
            )
        )
    else:
        actual_sha = hashlib.sha256(ucd_table_path.read_bytes()).hexdigest()
        if actual_sha != UCD_18_TABLE_SHA256:
            violations.append(
                Violation(
                    "UCD_TABLE_SHA256_MISMATCH",
                    f"SHA-256 da tabela UCD divergente: esperado={UCD_18_TABLE_SHA256}, obtido={actual_sha}",
                )
            )

    domain_sep = c14n_contract.get("digest_domain_separation", {})
    if domain_sep.get("required_digest_count") != 6 or len(domain_sep.get("domains", {})) != 6:
        violations.append(
            Violation(
                "C14N_DOMAIN_SEPARATORS_DRIFT", "esperados exatamente 6 separadores de domínio"
            )
        )
    f05_states = tuple(c14n_contract.get("digest_verification_states", {}).get("states", {}).keys())
    if set(f05_states) != set(EXPECTED_F05_DIGEST_STATES):
        violations.append(
            Violation(
                "C14N_F05_STATES_DRIFT",
                f"estados F05 divergentes: esperado={EXPECTED_F05_DIGEST_STATES}, obtido={f05_states}",
            )
        )
    epistemic = c14n_contract.get("epistemic_state", {})
    for key, expected in (
        ("CANONICALIZATION_PROFILE", "SPECIFIED_DRAFT"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("FIXTURE_GENERATION", "NOT_AUTHORIZED"),
        ("FREEZE", "NOT_AUTHORIZED"),
    ):
        if epistemic.get(key) != expected:
            violations.append(
                Violation(
                    "C14N_EPISTEMIC_LOCK_DRIFT",
                    f"C14N epistemic_state.{key} esperado {expected!r}, obtido {epistemic.get(key)!r}",
                )
            )
    return violations


def validate_review_packages_doc(doc_text: str) -> list[Violation]:
    """Valida travas epistêmicas e invariantes DB-I01..I12 nos pacotes de revisão independente."""
    violations: list[Violation] = []
    for token in REQUIRED_REVIEW_PACKAGES_LOCKS:
        if token not in doc_text:
            violations.append(
                Violation(
                    "REVIEW_PACKAGES_LOCK_MISSING",
                    f"trava obrigatória ausente em REVIEW-PACKAGES-v0.1.md: {token}",
                )
            )
    for inv in EXPECTED_DB_INVARIANTS:
        if inv not in doc_text:
            violations.append(
                Violation(
                    "REVIEW_PACKAGES_INVARIANT_MISSING",
                    f"invariante {inv} ausente em REVIEW-PACKAGES-v0.1.md",
                )
            )
    return violations


def validate_threat_matrix_and_fixtures(
    matrix: dict[str, Any],
    fixtures_doc: dict[str, Any],
    cou_validator: Draft202012Validator,
) -> list[Violation]:
    """Valida matriz de ameaças BIO-T01..T15 e executa fixtures positivos/negativos contra COU v0.2."""
    violations: list[Violation] = []
    if matrix.get("contract_id") != "ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1":
        violations.append(Violation("THREAT_MATRIX_ID_DRIFT", "contract_id da matriz divergente"))
    m_locks = matrix.get("epistemic_locks", {})
    for key, expected in (
        ("status", "SPECIFIED_DRAFT"),
        ("implementation", "NOT_AUTHORIZED"),
        ("clinical_deployment", "NOT_AUTHORIZED"),
        ("human_patient_data", "NOT_AUTHORIZED"),
        ("wet_lab_execution", "NOT_AUTHORIZED"),
        ("diagnostic_autonomy", "NOT_AUTHORIZED"),
        ("freeze", "NOT_AUTHORIZED"),
    ):
        if m_locks.get(key) != expected:
            violations.append(
                Violation("THREAT_MATRIX_LOCK_DRIFT", f"matriz epistemic_locks.{key} divergente")
            )
    deps = matrix.get("deferred_pr_b_dependencies", {})
    if deps.get("cou_schema_status") != "PRESENT_AND_VALIDATED_ON_DISK":
        violations.append(
            Violation(
                "THREAT_MATRIX_COU_STATUS_DRIFT",
                "cou_schema_status deve ser PRESENT_AND_VALIDATED_ON_DISK",
            )
        )
    tb_ids = tuple(item.get("id") for item in matrix.get("trust_boundaries", []))
    if tb_ids != EXPECTED_TRUST_BOUNDARIES:
        violations.append(
            Violation("THREAT_MATRIX_TB_DRIFT", f"trust_boundaries divergentes: {tb_ids}")
        )
    state_ids = tuple(item.get("state") for item in matrix.get("response_states", []))
    if state_ids != EXPECTED_RESPONSE_STATES:
        violations.append(
            Violation("THREAT_MATRIX_STATES_DRIFT", f"response_states divergentes: {state_ids}")
        )
    threat_ids = tuple(item.get("id") for item in matrix.get("threats", []))
    if threat_ids != EXPECTED_THREAT_IDS:
        violations.append(
            Violation("THREAT_MATRIX_THREATS_DRIFT", "threats deve cobrir BIO-T01..T15")
        )
    test_ids = tuple(item.get("id") for item in matrix.get("test_cases", []))
    if test_ids != EXPECTED_TEST_IDS:
        violations.append(
            Violation("THREAT_MATRIX_TESTS_DRIFT", "test_cases deve cobrir BIO-TST-001..015")
        )

    # Fixtures
    if fixtures_doc.get("contract_id") != "ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1":
        violations.append(
            Violation("THREAT_FIXTURES_ID_DRIFT", "contract_id de fixtures divergente")
        )
    if fixtures_doc.get("target_cou_schema_id") != EXPECTED_COU_SCHEMA_ID:
        violations.append(
            Violation("THREAT_FIXTURES_COU_ID_DRIFT", "target_cou_schema_id divergente do COU v0.2")
        )
    f_locks = fixtures_doc.get("epistemic_locks", {})
    if (
        f_locks.get("implementation") != "NOT_AUTHORIZED"
        or f_locks.get("freeze") != "NOT_AUTHORIZED"
    ):
        violations.append(
            Violation("THREAT_FIXTURES_LOCK_DRIFT", "travas epistemic_locks de fixtures violadas")
        )

    fixtures = fixtures_doc.get("fixtures", [])
    fixture_ids = tuple(item.get("fixture_id") for item in fixtures)
    if fixture_ids != EXPECTED_FIXTURE_IDS:
        violations.append(
            Violation(
                "THREAT_FIXTURES_INVENTORY_DRIFT",
                f"fixtures esperados={EXPECTED_FIXTURE_IDS}, obtidos={fixture_ids}",
            )
        )
        return violations

    for item in fixtures:
        fid = item["fixture_id"]
        payload = item.get("cou_payload")
        if not isinstance(payload, dict):
            violations.append(
                Violation(
                    "THREAT_FIXTURE_PAYLOAD_INVALID", f"{fid}: cou_payload ausente ou inválido"
                )
            )
            continue
        # Paridade Gate G3 (Python jsonschema vs. Ajv2020): bloqueia quebras de linha (\n/\r)
        # em payloads de fixtures, pois `$` em Python re aceita `\n` final.
        line_break_paths = _find_disallowed_line_break_paths(payload)
        if line_break_paths:
            violations.append(
                Violation(
                    "THREAT_FIXTURE_DISALLOWED_LINE_BREAK",
                    f"{fid}: quebra de linha (\\n/\\r) proibida em {line_break_paths[0]}",
                )
            )
        # Camada 3 (EX-I03 / DEP-T08): valida created_at (e migrated_at opcional) contra calendário real UTC
        try:
            _validate_ex_i03_real_calendar_utc(payload.get("created_at"))
        except BiomedicalVerifierError as exc:
            violations.append(Violation(exc.code, f"{fid}: {exc.message}"))
        migration_record = payload.get("cou_migration_record")
        if isinstance(migration_record, dict) and "migrated_at" in migration_record:
            try:
                _validate_ex_i03_real_calendar_utc(migration_record.get("migrated_at"))
            except BiomedicalVerifierError as exc:
                violations.append(
                    Violation(
                        exc.code,
                        f"{fid}: cou_migration_record.migrated_at: {exc.message}",
                    )
                )
        # Defesa anti-digest laundering (DEP-I05/F05): recálculo JCS/SHA-256 real em cada fixture
        digest_state = payload.get("digest_verification_state")
        if digest_state == "DIGEST_MISMATCH":
            violations.append(
                Violation(
                    "THREAT_FIXTURE_DIGEST_LAUNDERING",
                    f"{fid}: digest_verification_state == DIGEST_MISMATCH rejeitado fail-closed",
                )
            )
        try:
            recomputed_digest = compute_cou_digest(payload)
        except BiomedicalVerifierError as exc:
            violations.append(
                Violation(
                    "THREAT_FIXTURE_DIGEST_CANONICALIZATION_FAILED",
                    f"{fid}: falha na canonicalização JCS para recálculo de cou_digest: {exc.message}",
                )
            )
        else:
            declared_digest = payload.get("cou_digest")
            if not isinstance(declared_digest, str) or not hmac.compare_digest(
                declared_digest, recomputed_digest
            ):
                violations.append(
                    Violation(
                        "THREAT_FIXTURE_DIGEST_LAUNDERING",
                        f"{fid}: digest laundering detectado (DEP-I05/F05); "
                        f"declarado={declared_digest!r}, recalculado={recomputed_digest!r}",
                    )
                )
        l1_errors = list(cou_validator.iter_errors(payload))
        if fid in EXPECTED_POSITIVE_FIXTURE_IDS:
            if l1_errors:
                violations.append(
                    Violation(
                        "THREAT_POSITIVE_FIXTURE_REJECTED",
                        f"{fid} deveria passar no COU schema v0.2, mas falhou: {l1_errors[0].message}",
                    )
                )
        elif fid == "DD-NEG-001":
            # F01: DD-NEG-001 isola exclusivamente a omissão do código universal DNP-06 (PR #854)
            if not l1_errors:
                violations.append(
                    Violation(
                        "THREAT_DD_NEG_001_F01_ACCEPTED",
                        "DD-NEG-001 (F01) deveria ser rejeitado em L1 pela omissão de DNP-06",
                    )
                )
            dnp_list = payload.get("does_not_prove", [])
            if "DNP-06" in dnp_list:
                violations.append(
                    Violation(
                        "THREAT_DD_NEG_001_DNP06_PRESENT",
                        "DD-NEG-001 deveria omitir o código universal DNP-06 em does_not_prove[]",
                    )
                )
            else:
                repaired = copy.deepcopy(payload)
                repaired["does_not_prove"] = [*dnp_list, "DNP-06"]
                repaired_l1_errors = list(cou_validator.iter_errors(repaired))
                if repaired_l1_errors:
                    violations.append(
                        Violation(
                            "THREAT_DD_NEG_001_F01_NOT_ISOLATED",
                            "DD-NEG-001 (F01) após restaurar DNP-06 deveria passar em L1: "
                            f"{repaired_l1_errors[0].message}",
                        )
                    )
        else:
            if not l1_errors:
                violations.append(
                    Violation(
                        "THREAT_NEGATIVE_FIXTURE_ACCEPTED",
                        f"{fid} deveria ser rejeitado pelo COU schema v0.2, mas passou",
                    )
                )
    return violations


def validate_registry_manifest(
    manifest_doc: dict[str, Any],
    repo_root: Path,
) -> list[Violation]:
    """Valida ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json (hashes reais, DEP-I01..I08, DEP-T01..T10 e G7)."""
    violations: list[Violation] = []
    if manifest_doc.get("contract_id") != "ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1":
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_ID_DRIFT",
                f"contract_id do manifesto divergente: {manifest_doc.get('contract_id')!r}",
            )
        )

    invariants = manifest_doc.get("invariants", [])
    inv_ids = tuple(item.get("id") for item in invariants if isinstance(item, dict))
    if inv_ids != EXPECTED_DEP_INVARIANTS:
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_INVARIANTS_DRIFT",
                f"invariants deve cobrir DEP-I01..DEP-I08; obtido={inv_ids!r}",
            )
        )

    threats = manifest_doc.get("threats", [])
    threat_ids = tuple(item.get("id") for item in threats if isinstance(item, dict))
    if threat_ids != EXPECTED_DEP_THREATS:
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_THREATS_DRIFT",
                f"threats deve cobrir DEP-T01..DEP-T10; obtido={threat_ids!r}",
            )
        )

    approval = manifest_doc.get("approval", {})
    if not isinstance(approval, dict):
        violations.append(
            Violation("REGISTRY_MANIFEST_APPROVAL_INVALID", "seção approval deve ser objeto")
        )
    else:
        for lock_key, expected_val in EXPECTED_REGISTRY_APPROVAL_LOCKS.items():
            actual_val = approval.get(lock_key)
            if actual_val != expected_val:
                code = (
                    "REGISTRY_MANIFEST_G7_LOCK_DRIFT"
                    if lock_key == "G7"
                    else "REGISTRY_MANIFEST_APPROVAL_LOCK_DRIFT"
                )
                violations.append(
                    Violation(
                        code,
                        f"approval.{lock_key} esperado {expected_val!r}, obtido {actual_val!r}",
                    )
                )
        if approval.get("clinical_authority_claimed") is not False:
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_APPROVAL_LOCK_DRIFT",
                    "approval.clinical_authority_claimed deve ser false",
                )
            )
        gates = approval.get("gates", {})
        if not isinstance(gates, dict) or tuple(gates.keys()) != EXPECTED_GATES:
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_GATES_DRIFT",
                    "approval.gates deve cobrir exatamente G0..G7; "
                    f"obtido={tuple(gates.keys()) if isinstance(gates, dict) else gates!r}",
                )
            )
        elif not isinstance(gates.get("G7"), dict) or gates["G7"].get("status") != "NOT_AUTHORIZED":
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_G7_LOCK_DRIFT",
                    f"approval.gates.G7.status esperado 'NOT_AUTHORIZED', obtido {gates.get('G7')!r}",
                )
            )

    manifest_section = manifest_doc.get("manifest", {})
    if not isinstance(manifest_section, dict):
        violations.append(
            Violation("REGISTRY_MANIFEST_SECTION_INVALID", "seção manifest deve ser objeto")
        )
        return violations

    if manifest_section.get("json_schema_draft") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_DRAFT_DRIFT",
                "manifest.json_schema_draft deve fixar Draft 2020-12",
            )
        )
    if manifest_section.get("remote_schema_fetch_policy") != "FORBIDDEN_FAIL_CLOSED":
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_REMOTE_FETCH_DRIFT",
                "manifest.remote_schema_fetch_policy deve ser FORBIDDEN_FAIL_CLOSED",
            )
        )

    artifacts_list = manifest_section.get("artifacts", [])
    if not isinstance(artifacts_list, list) or not artifacts_list:
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_INVENTORY_DRIFT",
                "manifest.artifacts deve ser lista não vazia",
            )
        )
        return violations

    contracts_dir = repo_root / "docs" / "contracts"
    discovered_paths = sorted(
        {
            p.relative_to(repo_root).as_posix()
            for pattern in ("ARKHE-BIOMEDICAL-*", "ARKHE-DIGITAL-BIOMARKERS-*")
            for p in contracts_dir.glob(pattern)
            if p.is_file() and p.name != REGISTRY_MANIFEST_REL.name
        }
    )

    listed_paths: list[str] = []
    schema_entries_by_id: dict[str, dict[str, str]] = {}
    for entry in artifacts_list:
        if not isinstance(entry, dict):
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_ENTRY_INVALID", "entrada inválida em manifest.artifacts"
                )
            )
            continue
        rel_path_str = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(rel_path_str, str) or not rel_path_str:
            violations.append(
                Violation("REGISTRY_MANIFEST_ENTRY_INVALID", "entrada sem path válido")
            )
            continue
        listed_paths.append(rel_path_str)
        if not isinstance(expected_sha, str) or SHA256_PREFIXED_RE.fullmatch(expected_sha) is None:
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_HASH_DRIFT",
                    f"{rel_path_str}: formato de sha256 inválido ({expected_sha!r})",
                )
            )
            continue

        abs_path = repo_root / rel_path_str
        if not abs_path.is_file():
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_HASH_DRIFT",
                    f"{rel_path_str}: arquivo ausente no disco",
                )
            )
            continue

        actual_sha = _sha256_prefixed(abs_path.read_bytes())
        if actual_sha != expected_sha:
            violations.append(
                Violation(
                    "REGISTRY_MANIFEST_HASH_DRIFT",
                    f"{rel_path_str}: SHA-256 divergente "
                    f"(manifesto={expected_sha}, disco={actual_sha})",
                )
            )

        if rel_path_str.endswith(".schema.json"):
            try:
                loaded_schema, _ = _load_strict_json_file(abs_path)
            except BiomedicalVerifierError as exc:
                violations.append(Violation(exc.code, exc.message))
                continue
            actual_id = loaded_schema.get("$id")
            if entry.get("schema_id") != actual_id or not isinstance(actual_id, str):
                violations.append(
                    Violation(
                        "REGISTRY_MANIFEST_SCHEMA_ID_DRIFT",
                        f"{rel_path_str}: schema_id no manifesto ({entry.get('schema_id')!r}) "
                        f"diverge de $id em disco ({actual_id!r})",
                    )
                )
            else:
                schema_entries_by_id[actual_id] = {
                    "path": rel_path_str,
                    "sha256": expected_sha,
                }

    if len(listed_paths) != len(set(listed_paths)):
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_INVENTORY_DRIFT",
                "manifest.artifacts contém caminhos duplicados",
            )
        )
    if sorted(set(listed_paths)) != discovered_paths:
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_INVENTORY_DRIFT",
                "inventário do manifesto diverge do disco "
                f"(manifesto={sorted(set(listed_paths))}, disco={discovered_paths})",
            )
        )

    immutable_ids = manifest_section.get("immutable_schema_ids", {})
    if immutable_ids != schema_entries_by_id:
        violations.append(
            Violation(
                "REGISTRY_MANIFEST_SCHEMA_ID_DRIFT",
                "manifest.immutable_schema_ids diverge dos schemas registrados em "
                "manifest.artifacts",
            )
        )

    return violations


# ---------------------------------------------------------------------------
# Validação explícita em 4 camadas para CONTEXT_OF_USE_RECORD (L1..L4)
# ---------------------------------------------------------------------------


def _derive_layer2_policy(
    policy: dict[str, Any],
    record: dict[str, Any],
) -> tuple[str, set[str], list[Violation]]:
    """Camada 2 (Policy Resolver): deriva required_evidence_level e does_not_prove[]."""
    violations: list[Violation] = []
    decision_consequence = record.get("decision_context", {}).get("decision_consequence")
    consequence_map = policy["evidence_level_policy"][
        "decision_consequence_to_required_evidence_level"
    ]
    if decision_consequence not in consequence_map:
        required_level = policy["evidence_level_policy"]["unlisted_decision_consequence_result"]
        violations.append(
            Violation(
                "L2_POLICY_UNDEFINED",
                f"SR-01: {required_level} para decision_consequence={decision_consequence!r}",
            )
        )
    else:
        required_level = consequence_map[decision_consequence]

    domain = record.get("domain")
    inputs = record.get("dnp_derivation_inputs", {})
    predicates = {
        "domain": domain,
        "claim_type": inputs.get("claim_type"),
        "output_type": inputs.get("output_type"),
        "evidence_origin": inputs.get("evidence_origin"),
        "decision_consequence": decision_consequence,
    }
    missing = [k for k, v in predicates.items() if not v]
    if missing:
        violations.append(
            Violation(
                "L2_DNP_ASSESSMENT_INCOMPLETE",
                f"SR-02: DNP_ASSESSMENT_INCOMPLETE (predicados ausentes: {missing})",
            )
        )
        return required_level, set(), violations

    required_dnp: set[str] = set(policy["dnp_derivation_policy"]["universal_dnp_codes"])
    if domain == "DIGITAL_BIOMARKERS" and predicates["claim_type"] == "DIAGNOSTIC":
        required_dnp.add("DNP-03")
    if predicates["evidence_origin"] in {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"} or any(
        src.get("is_synthetic") is True for src in record.get("data_sources", [])
    ):
        required_dnp.add("DNP-05")
    if predicates["evidence_origin"] == "RETROSPECTIVE_REAL" or (
        record.get("evidence_assessment", {}).get("achieved_evidence_level") == "B3"
    ):
        required_dnp.add("DNP-08")
    migration = record.get("cou_migration_record")
    if predicates["output_type"] in {"EXTRAPOLATED_SCORE", "CROSS_COHORT_PREDICTION"} or (
        isinstance(migration, dict)
        and migration.get("evidence_transfer_disposition") != "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    ):
        required_dnp.add("DNP-11")
    if any(
        src.get("transformation", {}).get("semantic_loss_status")
        in {"NOT_ASSESSED", "ASSESSED_PRESENT"}
        for src in record.get("data_sources", [])
    ):
        required_dnp.add("DNP-12")

    return required_level, required_dnp, violations


def validate_cou_record_4_layers(
    record: dict[str, Any],
    cou_validator: Draft202012Validator,
    policy: dict[str, Any],
) -> list[Violation]:
    """Executa validação explícita e sequencial nas 4 camadas (L1..L4)."""
    # Paridade Gate G3 (Python jsonschema vs. Ajv2020): bloqueia quebras de linha (\n/\r)
    # antes do Draft202012Validator, pois `$` em Python re aceita `\n` final.
    line_break_paths = _find_disallowed_line_break_paths(record)
    if line_break_paths:
        return [
            Violation(
                "L1_DISALLOWED_LINE_BREAK",
                "Camada 1 (paridade G3): quebra de linha (\\n/\\r) proibida em "
                f"{line_break_paths[0]}",
            )
        ]

    # Camada 1: JSON Schema Draft 2020-12 (bloqueia camadas seguintes em STRUCTURAL_REJECTED)
    l1_errors = list(cou_validator.iter_errors(record))
    if l1_errors:
        return [
            Violation(
                "L1_STRUCTURAL_REJECTED",
                f"JSON Schema Draft 2020-12 rejeitou o registro: {l1_errors[0].message}",
            )
        ]

    violations: list[Violation] = []

    # Camada 2: Policy Resolver (SR-01 + SR-02)
    required_level, required_dnp, l2_violations = _derive_layer2_policy(policy, record)
    violations.extend(l2_violations)
    declared_required = record.get("evidence_assessment", {}).get("required_evidence_level")
    if declared_required != required_level:
        violations.append(
            Violation(
                "L2_REQUIRED_LEVEL_MISMATCH",
                f"SR-01: required_evidence_level esperado {required_level!r}, obtido {declared_required!r}",
            )
        )
    enforced_dnp = set(record.get("does_not_prove", []))
    missing_dnp = sorted(required_dnp - enforced_dnp)
    if missing_dnp:
        violations.append(
            Violation(
                "L2_MISSING_REQUIRED_DNP",
                f"SR-02: códigos does_not_prove[] obrigatórios ausentes: {missing_dnp}",
            )
        )

    # Camada 3: Semantic Validator (EX-I03, BR-I03/BR-I11, SR-03, SR-04)
    try:
        _validate_ex_i03_real_calendar_utc(record.get("created_at"))
    except BiomedicalVerifierError as exc:
        violations.append(Violation(exc.code, exc.message))

    b3_plus_stages = frozenset(
        policy.get("evidence_level_policy", {}).get(
            "real_participant_data_required_stages",
            ("B3", "B4", "B5", "B6"),
        )
    )
    synthetic_origins = {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"}
    intended_use = record.get("intended_use")
    maturity_stage = intended_use.get("maturity_stage") if isinstance(intended_use, dict) else None
    evidence_assessment = record.get("evidence_assessment")
    achieved_level = (
        evidence_assessment.get("achieved_evidence_level")
        if isinstance(evidence_assessment, dict)
        else None
    )
    dnp_inputs = record.get("dnp_derivation_inputs")
    evidence_origin = dnp_inputs.get("evidence_origin") if isinstance(dnp_inputs, dict) else None
    data_sources = record.get("data_sources", [])
    has_synthetic_source = any(
        isinstance(src, dict)
        and (src.get("is_synthetic") is True or src.get("source_type") == "SYNTHETIC")
        for src in data_sources
    )
    has_non_synthetic_source = any(
        isinstance(src, dict)
        and src.get("is_synthetic") is False
        and src.get("source_type") != "SYNTHETIC"
        for src in data_sources
    )
    has_synthetic_origin = evidence_origin in synthetic_origins
    is_b3_plus = maturity_stage in b3_plus_stages or achieved_level in b3_plus_stages
    if is_b3_plus and (has_synthetic_source or has_synthetic_origin):
        violations.append(
            Violation(
                "L3_SYNTHETIC_FORBIDDEN_IN_B3_PLUS",
                "BR-I03/BR-I11: dados sintéticos ou evidence_origin sintético/misto proibidos "
                f"em B3..B6 (maturity_stage={maturity_stage!r}, "
                f"achieved_evidence_level={achieved_level!r}, "
                f"evidence_origin={evidence_origin!r}, "
                f"has_synthetic_source={has_synthetic_source})",
            )
        )

    origin_source_conflict = (
        (evidence_origin == "SYNTHETIC" and (not has_synthetic_source or has_non_synthetic_source))
        or (
            evidence_origin == "MIXED_SYNTHETIC_AND_REAL"
            and not (has_synthetic_source and has_non_synthetic_source)
        )
        or (has_synthetic_source and not has_synthetic_origin)
    )
    if origin_source_conflict:
        violations.append(
            Violation(
                "L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT",
                "BR-I03/BR-I11 (SR-02/COU-R09): contradição entre "
                f"dnp_derivation_inputs.evidence_origin={evidence_origin!r} e "
                f"data_sources[].is_synthetic (has_synthetic_source={has_synthetic_source}, "
                f"has_non_synthetic_source={has_non_synthetic_source})",
            )
        )

    for idx, src in enumerate(data_sources):
        tx = src.get("transformation", {})
        if tx.get("semantic_loss_status") == "NOT_ASSESSED" and "DNP-12" not in enforced_dnp:
            violations.append(
                Violation(
                    "L3_SR03_MISSING_DNP12",
                    f"SR-03: semantic_loss_status=NOT_ASSESSED exige DNP-12 (data_sources[{idx}])",
                )
            )

    oversight = record.get("human_oversight", {})
    if oversight.get("required") is True and oversight.get("execution_status") == "NOT_APPLICABLE":
        violations.append(
            Violation(
                "L3_SR04_OVERSIGHT_CONTRADICTION",
                "SR-04: human_oversight.required=true incompatível com NOT_APPLICABLE",
            )
        )
    if oversight.get("execution_status") != "EXECUTED" and oversight.get("oversight_evidence_ref"):
        violations.append(
            Violation(
                "L3_SR04_OVERSIGHT_EVIDENCE_INVALID",
                "SR-04: oversight_evidence_ref proibido sem execution_status == EXECUTED",
            )
        )
    if oversight.get("clinical_authority_status") != "EXTERNALLY_DOCUMENTED" and oversight.get(
        "clinical_authority_ref"
    ):
        violations.append(
            Violation(
                "L3_SR04_CLINICAL_AUTHORITY_INVALID",
                "SR-04: clinical_authority_ref exige clinical_authority_status == EXTERNALLY_DOCUMENTED",
            )
        )

    # Camada 4: Evidence / Integrity Verifier (F05 / DEP-I05)
    digest_state = record.get("digest_verification_state")
    declared_digest = record.get("cou_digest")
    if (
        not isinstance(declared_digest, str)
        or SHA256_PREFIXED_RE.fullmatch(declared_digest) is None
    ):
        violations.append(
            Violation(
                "L4_INVALID_DIGEST_FORMAT",
                "Camada 4 (DEP-I05): cou_digest deve obedecer ao formato estrito "
                f"sha256:<64-hex> para digest_verification_state={digest_state!r} "
                f"(obtido={declared_digest!r})",
            )
        )
    if digest_state == "DIGEST_MISMATCH":
        violations.append(
            Violation(
                "L4_DIGEST_MISMATCH",
                "Camada 4: digest_verification_state == DIGEST_MISMATCH bloqueia aprovação",
            )
        )
    elif digest_state == "DIGEST_MATCH":
        try:
            recomputed_digest = compute_cou_digest(record)
        except BiomedicalVerifierError as exc:
            violations.append(Violation("L4_DIGEST_CANONICALIZATION_FAILED", exc.message))
        else:
            if not isinstance(declared_digest, str) or not hmac.compare_digest(
                declared_digest, recomputed_digest
            ):
                violations.append(
                    Violation(
                        "L4_DIGEST_MISMATCH",
                        "Camada 4 (DEP-I05): digest_verification_state == DIGEST_MATCH, "
                        f"mas cou_digest declarado ({declared_digest!r}) diverge do recálculo "
                        f"JCS/SHA-256 ({recomputed_digest!r})",
                    )
                )

    return violations


# ---------------------------------------------------------------------------
# Auto-teste determinístico em memória (--self-test)
# ---------------------------------------------------------------------------


def _build_valid_cou_record(
    *,
    domain: str = "DRUG_DISCOVERY",
    maturity_stage: str = "B1",
    primary_framework: str = "ASME_VV40",
    dime_v3_applicability: str = "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
    is_synthetic: bool = True,
    source_type: str = "SYNTHETIC",
    decision_consequence: str = "LOW",
    required_level: str = "B1",
    created_at: str = "2026-12-31T09:10:00.123456789Z",
) -> dict[str, Any]:
    dnp = [
        "DNP-01",
        "DNP-02",
        "DNP-04",
        "DNP-06",
        "DNP-07",
        "DNP-09",
        "DNP-10",
        "DNP-12",
    ]
    if is_synthetic:
        dnp.append("DNP-05")
    if maturity_stage == "B3":
        dnp.append("DNP-08")

    record: dict[str, Any] = {
        "schema_version": "arkhe.biomedical.cou.v0.2",
        "contract_id": "ARKHE-BIOMEDICAL-COU-001",
        "epistemic_guard": {
            "architecture": "NOT_FROZEN",
            "implementation": "NOT_AUTHORIZED",
            "clinical_validation": "NOT_ESTABLISHED",
            "regulatory_qualification": "NOT_ESTABLISHED",
            "real_participant_data": "NOT_ACQUIRED",
            "v3_scope": "DIGITAL_BIOMARKERS_ONLY",
        },
        "cou_id": f"cou-bio-selftest-{domain.lower()}-2026-001",
        "cou_version": "0.2.0",
        "cou_status": "SPECIFIED_DRAFT",
        "domain": domain,
        "question_of_interest": (
            "Avaliar calibração pré-gate em benchmark controlado sem reivindicar eficácia clínica."
        ),
        "intended_use": {
            "summary": "Avaliação técnica pré-gate sob supervisão especialista independente.",
            "use_category": "PRECLINICAL_DECISION_SUPPORT",
            "maturity_stage": maturity_stage,
            "prohibited_clinical_claims": [
                "NO_DIAGNOSTIC_OR_THERAPEUTIC_CLAIM",
                "NO_REGULATORY_QUALIFICATION_CLAIM",
            ],
        },
        "decision_context": {
            "decision_role": "PRIORITIZATION_ASSIST",
            "risk_level": "LOW",
            "decision_consequence": decision_consequence,
            "model_influence": "LOW",
            "prohibited_decisions": [
                "AUTONOMOUS_CLINICAL_PRESCRIPTION",
                "UNSUPERVISED_PATIENT_TRIAGE",
            ],
            "autonomous_clinical_action_allowed": False,
        },
        "population": {
            "target_population": "Coorte de referência não intervencionista delimitada em protocolo.",
            "inclusion_criteria": ["PROTOCOLO_CONGELADO_V0_2"],
            "exclusion_criteria": ["DADOS_IDENTIFICAVEIS_PACIENTE_REAL_PHI"],
            "out_of_scope_populations": ["USO_CLINICO_ASSISTENCIAL_DIRETO"],
        },
        "data_sources": [
            {
                "source_id": "src-bio-selftest-001",
                "source_type": source_type,
                "is_synthetic": is_synthetic,
                "transformation": {
                    "transformation_type": "FHIR_TO_OMOP",
                    "transformation_version": "1.0.0",
                    "transformation_ref": "tx-fhir-to-omop-001",
                    "mapping_spec_ref": "map-omop-cdm-v5-4",
                    "semantic_loss_status": "ASSESSED_PRESENT",
                    "semantic_loss_declared": [
                        "FHIR_EXTENSION_PROVENANCE_DROPPED_IN_OMOP_CDM_V5_4"
                    ],
                    "assessment_method_ref": "method-semantic-diff-v1",
                },
                "provenance_digest": "sha256:" + "a" * 64,
            }
        ],
        "endpoints": [
            {
                "endpoint_id": "ep-calibration-001",
                "endpoint_type": "EXPLORATORY",
                "metric_name": "calibration_brier_score_pregate",
                "acceptance_threshold_ref": "policy-threshold-v0.2",
                "clinical_validation_established": False,
            }
        ],
        "evidence_policy_ref": {
            "policy_id": "arkhe-biomedical-evidence-policy",
            "policy_version": "0.2.0",
            "policy_digest": "blake3:" + "b" * 64,
        },
        "evidence_assessment": {
            "required_evidence_level": required_level,
            "achieved_evidence_level": maturity_stage,
            "evidence_assessment_ref": "assess-bio-selftest-001",
        },
        "dnp_derivation_inputs": {
            "claim_type": "PRIORITIZATION",
            "output_type": "RANKING_SCORE",
            "evidence_origin": "SYNTHETIC" if is_synthetic else "RETROSPECTIVE_REAL",
        },
        "validation_profile": {
            "primary_framework": primary_framework,
            "dime_v3_applicability": dime_v3_applicability,
            "secondary_frameworks": ["TRIPOD_AI"],
            "independent_verification_required": True,
            "self_validation_allowed": False,
        },
        "does_not_prove": sorted(set(dnp)),
        "human_oversight": {
            "required": True,
            "responsible_role": "Especialista biomédico independente qualificado",
            "review_points": ["REVISAO_PRE_PROMOCAO_COHORTE"],
            "override_authority": "HUMAN_ONLY",
            "execution_status": "NOT_EXECUTED",
            "clinical_authority_status": "NOT_GRANTED",
        },
        "created_at": created_at,
        "cou_digest": "sha256:" + "c" * 64,
        "digest_verification_state": "DIGEST_MATCH",
        "signature_refs": [
            {
                "signature_id": "sig-bio-cou-0001",
                "signer_principal_id": "principal-bio-verifier-02",
                "signer_role": "Verificador independente de governança científica",
                "auth_contract_ref": EXPECTED_AUTH_SCHEMA_ID,
                "decision_signature": {
                    "algorithm": "Ed25519",
                    "key_id": "kid-bio-gov-2026-01",
                    "signature": "d" * 128,
                },
            }
        ],
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_SCHEMA_ID,
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "evidence_policy_path": EVIDENCE_POLICY_REL.as_posix(),
            "composition_mode": "READ_ONLY_IMMUTABLE_REF",
        },
    }
    record["cou_digest"] = compute_cou_digest(record)
    return record


def run_self_test(
    cou_validator: Draft202012Validator,
    policy: dict[str, Any],
    evidence_doc_text: str,
    *,
    ai_arch_doc_text: str | None = None,
    db_arch_doc_text: str | None = None,
    threat_model_doc_text: str | None = None,
    registry_manifest: dict[str, Any] | None = None,
    threat_matrix: dict[str, Any] | None = None,
    threat_fixtures: dict[str, Any] | None = None,
    db_schema: dict[str, Any] | None = None,
    repo_root: Path | None = None,
) -> tuple[list[Violation], dict[str, Any]]:
    """Executa bateria determinística em memória de casos positivos e negativos (L1..L4 + C14N)."""
    violations: list[Violation] = []
    case_results: list[dict[str, Any]] = []

    def record_case(name: str, passed: bool, detail: str) -> None:
        case_results.append({"case": name, "passed": passed, "detail": detail})
        if not passed:
            violations.append(Violation("SELF_TEST_FAILED", f"{name}: {detail}"))

    # Casos positivos COU 4-camadas
    pos_b1 = _build_valid_cou_record()
    pos_b1_errs = validate_cou_record_4_layers(pos_b1, cou_validator, policy)
    record_case(
        "positive_cou_b1_drug_discovery_synthetic",
        len(pos_b1_errs) == 0,
        "OK" if not pos_b1_errs else pos_b1_errs[0].message,
    )

    pos_b3 = _build_valid_cou_record(
        domain="DIGITAL_BIOMARKERS",
        maturity_stage="B3",
        primary_framework="DiMe_V3",
        dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
        is_synthetic=False,
        source_type="EHR_DEIDENTIFIED",
        decision_consequence="HIGH",
        required_level="B3",
    )
    pos_b3_errs = validate_cou_record_4_layers(pos_b3, cou_validator, policy)
    record_case(
        "positive_cou_b3_digital_biomarkers_dime_v3",
        len(pos_b3_errs) == 0,
        "OK" if not pos_b3_errs else pos_b3_errs[0].message,
    )

    # Caso positivo JCS UTF-16 code unit ordering
    try:
        canon_bytes, _digest = canonicalize_strict_json('{"\ue000":1,"\U00010000":2}')
        expected_jcs = '{"\U00010000":2,"\ue000":1}'.encode()
        record_case(
            "positive_c14n_jcs_utf16_ordering",
            canon_bytes == expected_jcs,
            "OK" if canon_bytes == expected_jcs else f"obtido={canon_bytes!r}",
        )
    except BiomedicalVerifierError as exc:
        record_case("positive_c14n_jcs_utf16_ordering", False, exc.message)

    # Casos negativos COU 4-camadas
    negative_cou_cases: tuple[tuple[str, str, Callable[[dict[str, Any]], Any]], ...] = (
        (
            "negative_l1_legacy_v3_enum_rejected",
            "L1_STRUCTURAL_REJECTED",
            lambda r: r["validation_profile"].__setitem__("primary_framework", "V3"),
        ),
        (
            "negative_l1_dime_v3_forbidden_in_drug_discovery",
            "L1_STRUCTURAL_REJECTED",
            lambda r: r["validation_profile"].__setitem__("primary_framework", "DiMe_V3"),
        ),
        (
            "negative_l1_synthetic_blocked_in_b3",
            "L1_STRUCTURAL_REJECTED",
            lambda r: r["intended_use"].__setitem__("maturity_stage", "B3"),
        ),
        (
            "negative_l1_synthetic_blocked_on_achieved_b6",
            "L1_STRUCTURAL_REJECTED",
            lambda r: r["evidence_assessment"].__setitem__("achieved_evidence_level", "B6"),
        ),
        (
            "negative_l3_evidence_origin_data_source_conflict",
            "L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT",
            lambda r: r["dnp_derivation_inputs"].__setitem__("evidence_origin", "PROSPECTIVE_REAL"),
        ),
        (
            "negative_l1_implementation_authorized_rejected",
            "L1_STRUCTURAL_REJECTED",
            lambda r: r["epistemic_guard"].__setitem__("implementation", "AUTHORIZED"),
        ),
        (
            "negative_l2_unlisted_decision_consequence_policy_undefined",
            "L2_POLICY_UNDEFINED",
            lambda r: r["decision_context"].__setitem__(
                "decision_consequence", "UNLISTED_EXPERIMENTAL"
            ),
        ),
        (
            "negative_l3_ex_i03_impossible_calendar_date_feb_31",
            "EX_I03_IMPOSSIBLE_CALENDAR_DATE",
            lambda r: r.__setitem__("created_at", "2026-02-31T10:00:00.000000000Z"),
        ),
        (
            "negative_l3_oversight_evidence_without_executed",
            "L3_SR04_OVERSIGHT_EVIDENCE_INVALID",
            lambda r: r["human_oversight"].__setitem__("oversight_evidence_ref", "ev-fake-001"),
        ),
        (
            "negative_l4_digest_mismatch_rejected",
            "L4_DIGEST_MISMATCH",
            lambda r: r.__setitem__("digest_verification_state", "DIGEST_MISMATCH"),
        ),
        (
            "negative_l4_digest_laundering_rejected",
            "L4_DIGEST_MISMATCH",
            lambda r: r.__setitem__("cou_digest", "sha256:" + "0" * 64),
        ),
        (
            "negative_l1_trailing_newline_cou_id_rejected",
            "L1_DISALLOWED_LINE_BREAK",
            lambda r: r.__setitem__("cou_id", f"{r['cou_id']}\n"),
        ),
        (
            "negative_l1_trailing_newline_cou_version_rejected",
            "L1_DISALLOWED_LINE_BREAK",
            lambda r: r.__setitem__("cou_version", f"{r['cou_version']}\n"),
        ),
        (
            "negative_l1_trailing_newline_cou_digest_format_valid_rejected",
            "L1_DISALLOWED_LINE_BREAK",
            lambda r: (
                r.__setitem__("digest_verification_state", "DIGEST_FORMAT_VALID"),
                r.__setitem__("cou_digest", f"{r['cou_digest']}\n"),
            ),
        ),
        (
            "negative_l1_trailing_newline_cou_digest_not_verified_rejected",
            "L1_DISALLOWED_LINE_BREAK",
            lambda r: (
                r.__setitem__("digest_verification_state", "DIGEST_NOT_VERIFIED"),
                r.__setitem__("cou_digest", f"{r['cou_digest']}\n"),
            ),
        ),
    )

    for case_name, expected_code, mutator in negative_cou_cases:
        mutated = copy.deepcopy(pos_b1)
        mutator(mutated)
        errs = validate_cou_record_4_layers(mutated, cou_validator, policy)
        codes = [e.code for e in errs]
        ok = expected_code in codes
        record_case(
            case_name,
            ok,
            f"rejeitado com {expected_code}" if ok else f"esperado {expected_code}, obtido {codes}",
        )

    # Caso negativo L2 puro: omissão de DNP-08 em registro B3 retrospectivo (passa L1, falha L2)
    mutated_b3 = copy.deepcopy(pos_b3)
    mutated_b3["does_not_prove"].remove("DNP-08")
    b3_l2_errs = validate_cou_record_4_layers(mutated_b3, cou_validator, policy)
    b3_l2_codes = [e.code for e in b3_l2_errs]
    b3_l2_ok = "L2_MISSING_REQUIRED_DNP" in b3_l2_codes
    record_case(
        "negative_l2_missing_required_dnp08_in_b3",
        b3_l2_ok,
        "rejeitado com L2_MISSING_REQUIRED_DNP"
        if b3_l2_ok
        else f"esperado L2_MISSING_REQUIRED_DNP, obtido {b3_l2_codes}",
    )

    # Caso negativo B3 com evidence_origin=SYNTHETIC (bloqueado em L1 e L3)
    mutated_b3_origin = copy.deepcopy(pos_b3)
    mutated_b3_origin["dnp_derivation_inputs"]["evidence_origin"] = "SYNTHETIC"
    mutated_b3_origin["does_not_prove"] = sorted(
        set(mutated_b3_origin["does_not_prove"]) | {"DNP-05"}
    )
    b3_origin_errs = validate_cou_record_4_layers(mutated_b3_origin, cou_validator, policy)
    b3_origin_codes = [e.code for e in b3_origin_errs]
    b3_origin_ok = "L1_STRUCTURAL_REJECTED" in b3_origin_codes
    record_case(
        "negative_l1_synthetic_evidence_origin_blocked_in_b3",
        b3_origin_ok,
        "rejeitado com L1_STRUCTURAL_REJECTED"
        if b3_origin_ok
        else f"esperado L1_STRUCTURAL_REJECTED, obtido {b3_origin_codes}",
    )

    # Caso negativo L3 bidirecional: MIXED_SYNTHETIC_AND_REAL sem fonte real (apenas sintética em B1)
    mutated_mixed_conflict = copy.deepcopy(pos_b1)
    mutated_mixed_conflict["dnp_derivation_inputs"]["evidence_origin"] = "MIXED_SYNTHETIC_AND_REAL"
    mutated_mixed_conflict["cou_digest"] = compute_cou_digest(mutated_mixed_conflict)
    mixed_conflict_codes = [
        e.code for e in validate_cou_record_4_layers(mutated_mixed_conflict, cou_validator, policy)
    ]
    mixed_conflict_ok = "L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT" in mixed_conflict_codes
    record_case(
        "negative_l3_mixed_origin_without_real_source_conflict_rejected",
        mixed_conflict_ok,
        "rejeitado com L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT"
        if mixed_conflict_ok
        else f"esperado L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT, obtido {mixed_conflict_codes}",
    )

    # Casos negativos: adulteração de travas epistêmicas nos documentos pré-gate (PR #838 / #858)
    for case_name, target_token, replacement_token in (
        (
            "negative_doc_epistemic_promotion_rejected",
            "IMPLEMENTATION=NOT_AUTHORIZED",
            "IMPLEMENTATION=AUTHORIZED",
        ),
        (
            "negative_doc_deployment_authorized_rejected",
            "DEPLOYMENT=NOT_AUTHORIZED",
            "DEPLOYMENT=AUTHORIZED",
        ),
        (
            "negative_doc_schema_generation_unblocked_rejected",
            "SCHEMA_GENERATION_REMAINS_BLOCKED",
            "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
        ),
    ):
        tampered_doc = evidence_doc_text.replace(target_token, replacement_token, 1)
        doc_errs = validate_evidence_contract_doc(tampered_doc)
        doc_codes = [e.code for e in doc_errs]
        doc_ok = tampered_doc != evidence_doc_text and (
            "EPISTEMIC_PROMOTION_FORBIDDEN" in doc_codes
            or "EPISTEMIC_LOCK_MISSING" in doc_codes
            or "EPISTEMIC_REDEFINITION_FORBIDDEN" in doc_codes
        )
        record_case(
            case_name,
            doc_ok,
            "rejeitado fail-closed" if doc_ok else f"não rejeitado: {doc_codes}",
        )

    if ai_arch_doc_text is not None:
        tampered_arch = ai_arch_doc_text.replace(
            "DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED", 1
        )
        arch_codes = [e.code for e in validate_ai_architecture_doc(tampered_arch)]
        arch_ok = tampered_arch != ai_arch_doc_text and (
            "EPISTEMIC_PROMOTION_FORBIDDEN" in arch_codes or "EPISTEMIC_LOCK_MISSING" in arch_codes
        )
        record_case(
            "negative_ai_arch_doc_deployment_authorized_rejected",
            arch_ok,
            "rejeitado fail-closed" if arch_ok else f"não rejeitado: {arch_codes}",
        )

    if (
        threat_model_doc_text is not None
        and threat_matrix is not None
        and threat_fixtures is not None
    ):
        tampered_tm = threat_model_doc_text.replace(
            "DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED", 1
        )
        tm_codes = [
            e.code for e in validate_threat_model_doc(tampered_tm, threat_matrix, threat_fixtures)
        ]
        tm_ok = tampered_tm != threat_model_doc_text and (
            "EPISTEMIC_PROMOTION_FORBIDDEN" in tm_codes or "EPISTEMIC_LOCK_MISSING" in tm_codes
        )
        record_case(
            "negative_threat_model_doc_deployment_authorized_rejected",
            tm_ok,
            "rejeitado fail-closed" if tm_ok else f"não rejeitado: {tm_codes}",
        )

    # Caso negativo anti-digest laundering (DEP-I05/F05, PR #850 / #854)
    if threat_matrix is not None and threat_fixtures is not None:
        tampered_fixtures = copy.deepcopy(threat_fixtures)
        tampered_fixtures["fixtures"][0]["cou_payload"]["cou_digest"] = "sha256:" + "0" * 64
        tampered_fixtures["fixtures"][0]["cou_payload"]["digest_verification_state"] = (
            "DIGEST_MATCH"
        )
        dl_codes = [
            e.code
            for e in validate_threat_matrix_and_fixtures(
                threat_matrix, tampered_fixtures, cou_validator
            )
        ]
        dl_ok = "THREAT_FIXTURE_DIGEST_LAUNDERING" in dl_codes
        record_case(
            "negative_threat_fixture_digest_laundering_rejected",
            dl_ok,
            "rejeitado com THREAT_FIXTURE_DIGEST_LAUNDERING"
            if dl_ok
            else f"esperado THREAT_FIXTURE_DIGEST_LAUNDERING, obtido {dl_codes}",
        )

        # Caso negativo Gate G3: trailing \n em cou_id de DD-POS-001 (com digest recalculado)
        tampered_nl = copy.deepcopy(threat_fixtures)
        nl_payload = tampered_nl["fixtures"][0]["cou_payload"]
        nl_payload["cou_id"] = f"{nl_payload['cou_id']}\n"
        nl_payload["cou_digest"] = compute_cou_digest(nl_payload)
        nl_codes = [
            e.code
            for e in validate_threat_matrix_and_fixtures(threat_matrix, tampered_nl, cou_validator)
        ]
        nl_ok = "THREAT_FIXTURE_DISALLOWED_LINE_BREAK" in nl_codes
        record_case(
            "negative_threat_fixture_trailing_newline_rejected",
            nl_ok,
            "rejeitado com THREAT_FIXTURE_DISALLOWED_LINE_BREAK"
            if nl_ok
            else f"esperado THREAT_FIXTURE_DISALLOWED_LINE_BREAK, obtido {nl_codes}",
        )

        # Caso negativo EX-I03 / DEP-T08: data calendárica impossível em DD-POS-001 (com digest recalculado)
        tampered_cal = copy.deepcopy(threat_fixtures)
        cal_payload = tampered_cal["fixtures"][0]["cou_payload"]
        cal_payload["created_at"] = "2026-02-31T09:10:00.123456789Z"
        cal_payload["cou_digest"] = compute_cou_digest(cal_payload)
        cal_codes = [
            e.code
            for e in validate_threat_matrix_and_fixtures(threat_matrix, tampered_cal, cou_validator)
        ]
        cal_ok = "EX_I03_IMPOSSIBLE_CALENDAR_DATE" in cal_codes
        record_case(
            "negative_threat_fixture_ex_i03_impossible_calendar_date_rejected",
            cal_ok,
            "rejeitado com EX_I03_IMPOSSIBLE_CALENDAR_DATE"
            if cal_ok
            else f"esperado EX_I03_IMPOSSIBLE_CALENDAR_DATE, obtido {cal_codes}",
        )

    # Caso negativo Digital Biomarkers: remoção de unevaluatedProperties: false na raiz (PR #839)
    if db_schema is not None:
        tampered_db_schema = copy.deepcopy(db_schema)
        tampered_db_schema.pop("unevaluatedProperties", None)
        db_root_codes = [e.code for e in validate_digital_biomarkers_schema(tampered_db_schema)]
        db_root_ok = "SCHEMA_UNEVALUATED_NOT_CLOSED" in db_root_codes
        record_case(
            "negative_db_schema_missing_root_unevaluated_rejected",
            db_root_ok,
            "rejeitado com SCHEMA_UNEVALUATED_NOT_CLOSED"
            if db_root_ok
            else f"esperado SCHEMA_UNEVALUATED_NOT_CLOSED, obtido {db_root_codes}",
        )

    # Casos negativos C14N estrito (float e chave duplicada)
    for case_name, raw_payload, expected_code in (
        ("negative_c14n_float_rejected", '{"ratio":0.5}', "REJECTED_FLOAT_OR_EXPONENT"),
        ("negative_c14n_duplicate_key_rejected", '{"a":1,"a":2}', "REJECTED_DUPLICATE_KEY"),
    ):
        try:
            canonicalize_strict_json(raw_payload)
            record_case(case_name, False, f"esperado {expected_code}, mas foi aceito")
        except BiomedicalVerifierError as exc:
            ok = exc.code == expected_code
            record_case(
                case_name,
                ok,
                f"rejeitado com {exc.code}"
                if ok
                else f"esperado {expected_code}, obtido {exc.code}",
            )

    # Casos negativos do manifesto imutável (hash drift, trava G7 e códigos semânticos DB)
    if registry_manifest is not None and repo_root is not None:
        tampered_hash = copy.deepcopy(registry_manifest)
        tampered_hash["manifest"]["artifacts"][0]["sha256"] = "sha256:" + "0" * 64
        hash_errs = validate_registry_manifest(tampered_hash, repo_root)
        hash_codes = [e.code for e in hash_errs]
        hash_ok = "REGISTRY_MANIFEST_HASH_DRIFT" in hash_codes
        record_case(
            "negative_registry_manifest_hash_drift_rejected",
            hash_ok,
            "rejeitado com REGISTRY_MANIFEST_HASH_DRIFT"
            if hash_ok
            else f"esperado REGISTRY_MANIFEST_HASH_DRIFT, obtido {hash_codes}",
        )

        tampered_g7 = copy.deepcopy(registry_manifest)
        tampered_g7["approval"]["G7"] = "AUTHORIZED"
        tampered_g7["approval"]["gates"]["G7"]["status"] = "AUTHORIZED"
        g7_errs = validate_registry_manifest(tampered_g7, repo_root)
        g7_codes = [e.code for e in g7_errs]
        g7_ok = "REGISTRY_MANIFEST_G7_LOCK_DRIFT" in g7_codes
        record_case(
            "negative_registry_manifest_g7_authorized_rejected",
            g7_ok,
            "rejeitado com REGISTRY_MANIFEST_G7_LOCK_DRIFT"
            if g7_ok
            else f"esperado REGISTRY_MANIFEST_G7_LOCK_DRIFT, obtido {g7_codes}",
        )

        tampered_missing_db_arch = copy.deepcopy(registry_manifest)
        tampered_missing_db_arch["manifest"]["artifacts"] = [
            entry
            for entry in tampered_missing_db_arch["manifest"]["artifacts"]
            if entry.get("path") != DIGITAL_BIOMARKERS_ARCHITECTURE_REL.as_posix()
        ]
        missing_arch_codes = [
            e.code for e in validate_registry_manifest(tampered_missing_db_arch, repo_root)
        ]
        missing_arch_ok = "REGISTRY_MANIFEST_INVENTORY_DRIFT" in missing_arch_codes
        record_case(
            "negative_registry_manifest_missing_db_arch_rejected",
            missing_arch_ok,
            "rejeitado com REGISTRY_MANIFEST_INVENTORY_DRIFT"
            if missing_arch_ok
            else f"esperado REGISTRY_MANIFEST_INVENTORY_DRIFT, obtido {missing_arch_codes}",
        )

    # Casos negativos de SSOT na policy (reintrodução de invariant_definitions e ref ausente)
    tampered_policy_dup = copy.deepcopy(policy)
    tampered_policy_dup["deployment_governance"]["invariant_definitions"] = {
        "DEP-I01": "Redefinição duplicada proibida."
    }
    dup_codes = [e.code for e in validate_evidence_policy(tampered_policy_dup, registry_manifest)]
    dup_ok = "POLICY_DUPLICATE_INVARIANT_DEFINITIONS" in dup_codes
    record_case(
        "negative_policy_duplicate_invariant_definitions_rejected",
        dup_ok,
        "rejeitado com POLICY_DUPLICATE_INVARIANT_DEFINITIONS"
        if dup_ok
        else f"esperado POLICY_DUPLICATE_INVARIANT_DEFINITIONS, obtido {dup_codes}",
    )

    tampered_policy_ref = copy.deepcopy(policy)
    tampered_policy_ref["deployment_governance"].pop("registry_manifest_ref", None)
    ref_codes = [e.code for e in validate_evidence_policy(tampered_policy_ref, registry_manifest)]
    ref_ok = "POLICY_REGISTRY_MANIFEST_REF_DRIFT" in ref_codes
    record_case(
        "negative_policy_missing_registry_manifest_ref_rejected",
        ref_ok,
        "rejeitado com POLICY_REGISTRY_MANIFEST_REF_DRIFT"
        if ref_ok
        else f"esperado POLICY_REGISTRY_MANIFEST_REF_DRIFT, obtido {ref_codes}",
    )

    if db_schema is not None:
        tampered_db = copy.deepcopy(db_schema)
        tampered_db["x-arkhe-contract"]["external_semantic_error_codes"] = [
            "DENOMINATOR_RECONCILIATION_FAILED",
            "DENOMINATOR_DEFINITION_AMBIGUOUS",
        ]
        db_errs = validate_digital_biomarkers_schema(tampered_db)
        db_codes = [e.code for e in db_errs]
        db_ok = "DB_SEMANTIC_ERROR_CODES_DRIFT" in db_codes
        record_case(
            "negative_db_missing_semantic_error_code_rejected",
            db_ok,
            "rejeitado com DB_SEMANTIC_ERROR_CODES_DRIFT"
            if db_ok
            else f"esperado DB_SEMANTIC_ERROR_CODES_DRIFT, obtido {db_codes}",
        )

    # Caso negativo: adulteração de ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md
    if db_arch_doc_text is not None:
        tampered_db_arch = db_arch_doc_text.replace(
            "DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED", 1
        )
        db_arch_codes = [
            e.code
            for e in validate_digital_biomarkers_architecture_doc(tampered_db_arch, db_schema)
        ]
        db_arch_ok = tampered_db_arch != db_arch_doc_text and (
            "EPISTEMIC_PROMOTION_FORBIDDEN" in db_arch_codes
            or "EPISTEMIC_LOCK_MISSING" in db_arch_codes
        )
        record_case(
            "negative_digital_biomarkers_arch_doc_deployment_authorized_rejected",
            db_arch_ok,
            "rejeitado fail-closed" if db_arch_ok else f"não rejeitado: {db_arch_codes}",
        )

    # Caso negativo: promoção indevida de G7 em EVIDENCE-POLICY-v0.2.json
    tampered_policy_g7 = copy.deepcopy(policy)
    tampered_policy_g7["deployment_governance"]["gate_status"]["G7"] = "AUTHORIZED"
    pol_g7_codes = [
        e.code
        for e in validate_evidence_policy(tampered_policy_g7, registry_manifest=registry_manifest)
    ]
    pol_g7_ok = "POLICY_G7_LOCK_DRIFT" in pol_g7_codes
    record_case(
        "negative_policy_g7_authorized_rejected",
        pol_g7_ok,
        "rejeitado com POLICY_G7_LOCK_DRIFT"
        if pol_g7_ok
        else f"esperado POLICY_G7_LOCK_DRIFT, obtido {pol_g7_codes}",
    )

    passed_count = sum(1 for item in case_results if item["passed"])
    summary = {
        "cases": case_results,
        "failed_cases": len(case_results) - passed_count,
        "passed_cases": passed_count,
        "total_cases": len(case_results),
    }
    return violations, summary


# ---------------------------------------------------------------------------
# Orquestração CLI
# ---------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para os contratos biomédicos do Arkhe-OS "
            "(compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório arkhe-os (padrão: inferida a partir do script).",
    )
    parser.add_argument(
        "--check-contracts",
        action="store_true",
        help="Valida os 11 contratos biomédicos em docs/contracts/ARKHE-BIOMEDICAL-* e ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md.",
    )
    parser.add_argument(
        "--cou-record",
        type=Path,
        default=None,
        help="Valida um arquivo JSON CONTEXT_OF_USE_RECORD nas 4 camadas (L1..L4).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa validação dos contratos em disco e bateria determinística em memória.",
    )
    parser.add_argument(
        "--json",
        dest="emit_json",
        action="store_true",
        help="Emite relatório estruturado determinístico em JSON (sort_keys=True).",
    )
    return parser.parse_args(argv)


def _format_human_report(report: VerifierReport) -> str:
    lines = [
        f"[{report.status}] {CONTRACT_ID} (mode={report.mode}, verdict={report.verdict})",
        f"  repo_root: {report.repo_root}",
        f"  artifacts_verified: {len(report.artifacts)}/{len(BIOMEDICAL_CONTRACT_INVENTORY)}",
    ]
    if report.self_test_summary is not None:
        lines.append(
            f"  self_test_cases: {report.self_test_summary['passed_cases']}/"
            f"{report.self_test_summary['total_cases']}"
        )
    if report.violations:
        lines.append(f"  violations ({len(report.violations)}):")
        for item in report.violations:
            lines.append(f"    - [{item.code}] {item.message}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()

    run_check = args.check_contracts
    run_cou = args.cou_record is not None
    run_selftest = args.self_test
    if not (run_check or run_cou or run_selftest):
        run_check = True

    active_modes: list[str] = []
    if run_check or run_selftest:
        active_modes.append("check-contracts")
    if run_cou:
        active_modes.append("cou-record")
    if run_selftest:
        active_modes.append("self-test")
    mode_label = "+".join(active_modes)

    violations: list[Violation] = []
    artifacts_meta: list[dict[str, str]] = []
    checks_summary: dict[str, Any] = {}
    cou_record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    try:
        ai_arch_doc_text, ai_arch_doc_sha = _load_text_file(repo_root / AI_ARCHITECTURE_REL)
        artifacts_meta.append({"path": AI_ARCHITECTURE_REL.as_posix(), "sha256": ai_arch_doc_sha})

        threat_model_doc_text, threat_model_doc_sha = _load_text_file(repo_root / THREAT_MODEL_REL)
        artifacts_meta.append({"path": THREAT_MODEL_REL.as_posix(), "sha256": threat_model_doc_sha})

        evidence_doc_text, evidence_doc_sha = _load_text_file(repo_root / EVIDENCE_CONTRACT_REL)
        artifacts_meta.append(
            {"path": EVIDENCE_CONTRACT_REL.as_posix(), "sha256": evidence_doc_sha}
        )

        policy, policy_sha = _load_strict_json_file(repo_root / EVIDENCE_POLICY_REL)
        artifacts_meta.append({"path": EVIDENCE_POLICY_REL.as_posix(), "sha256": policy_sha})

        cou_schema, cou_schema_sha = _load_strict_json_file(repo_root / COU_SCHEMA_REL)
        artifacts_meta.append({"path": COU_SCHEMA_REL.as_posix(), "sha256": cou_schema_sha})

        db_schema, db_schema_sha = _load_strict_json_file(repo_root / DIGITAL_BIOMARKERS_SCHEMA_REL)
        artifacts_meta.append(
            {"path": DIGITAL_BIOMARKERS_SCHEMA_REL.as_posix(), "sha256": db_schema_sha}
        )

        db_arch_doc_text, db_arch_doc_sha = _load_text_file(
            repo_root / DIGITAL_BIOMARKERS_ARCHITECTURE_REL
        )
        artifacts_meta.append(
            {"path": DIGITAL_BIOMARKERS_ARCHITECTURE_REL.as_posix(), "sha256": db_arch_doc_sha}
        )

        c14n_contract, c14n_sha = _load_strict_json_file(repo_root / CANONICALIZATION_REL)
        artifacts_meta.append({"path": CANONICALIZATION_REL.as_posix(), "sha256": c14n_sha})

        review_doc_text, review_doc_sha = _load_text_file(repo_root / REVIEW_PACKAGES_REL)
        artifacts_meta.append({"path": REVIEW_PACKAGES_REL.as_posix(), "sha256": review_doc_sha})

        threat_matrix, matrix_sha = _load_strict_json_file(repo_root / THREAT_MATRIX_REL)
        artifacts_meta.append({"path": THREAT_MATRIX_REL.as_posix(), "sha256": matrix_sha})

        threat_fixtures, fixtures_sha = _load_strict_json_file(repo_root / THREAT_FIXTURES_REL)
        artifacts_meta.append({"path": THREAT_FIXTURES_REL.as_posix(), "sha256": fixtures_sha})

        provenance_schema, _ = _load_strict_json_file(repo_root / PROVENANCE_SCHEMA_REL)
        auth_schema, _ = _load_strict_json_file(repo_root / AUTH_SCHEMA_REL)
        parent_c14n_profile, _ = _load_strict_json_file(repo_root / C14N_PARENT_PROFILE_REL)
        registry_manifest, _ = _load_strict_json_file(repo_root / REGISTRY_MANIFEST_REL)

        cou_validator = build_cou_l1_validator(cou_schema, provenance_schema, auth_schema)

        # Executa todas as verificações dos 11 contratos biomédicos e do manifesto SSOT imutável
        check_groups: tuple[tuple[str, list[Violation]], ...] = (
            ("ai_architecture_doc", validate_ai_architecture_doc(ai_arch_doc_text)),
            (
                "threat_model_doc",
                validate_threat_model_doc(threat_model_doc_text, threat_matrix, threat_fixtures),
            ),
            ("evidence_contract_doc", validate_evidence_contract_doc(evidence_doc_text)),
            (
                "evidence_policy_v0_2",
                validate_evidence_policy(policy, registry_manifest=registry_manifest),
            ),
            ("cou_schema_v0_2", validate_cou_schema(cou_schema, provenance_schema, auth_schema)),
            ("digital_biomarkers_schema", validate_digital_biomarkers_schema(db_schema)),
            (
                "digital_biomarkers_architecture_doc",
                validate_digital_biomarkers_architecture_doc(db_arch_doc_text, db_schema),
            ),
            (
                "canonicalization_v0_1",
                validate_canonicalization_contract(
                    c14n_contract,
                    parent_c14n_profile,
                    repo_root / UCD_18_TABLE_REL,
                ),
            ),
            ("independent_review_packages_doc", validate_review_packages_doc(review_doc_text)),
            (
                "threat_matrix_and_fixtures",
                validate_threat_matrix_and_fixtures(threat_matrix, threat_fixtures, cou_validator),
            ),
            (
                "registry_manifest_v0_1",
                validate_registry_manifest(registry_manifest, repo_root),
            ),
        )
        for group_name, group_violations in check_groups:
            checks_summary[group_name] = {
                "passed": len(group_violations) == 0,
                "violation_count": len(group_violations),
            }
            violations.extend(group_violations)

        if run_cou and args.cou_record is not None:
            record_obj, record_sha = _load_strict_json_file(args.cou_record.resolve())
            rec_violations = validate_cou_record_4_layers(record_obj, cou_validator, policy)
            violations.extend(rec_violations)
            cou_record_summary = {
                "cou_id": record_obj.get("cou_id"),
                "passed": len(rec_violations) == 0,
                "path": args.cou_record.resolve().as_posix(),
                "sha256": record_sha,
                "violation_count": len(rec_violations),
            }

        if run_selftest:
            st_violations, self_test_summary = run_self_test(
                cou_validator,
                policy,
                evidence_doc_text,
                ai_arch_doc_text=ai_arch_doc_text,
                db_arch_doc_text=db_arch_doc_text,
                threat_model_doc_text=threat_model_doc_text,
                registry_manifest=registry_manifest,
                threat_matrix=threat_matrix,
                threat_fixtures=threat_fixtures,
                db_schema=db_schema,
                repo_root=repo_root,
            )
            violations.extend(st_violations)

    except BiomedicalVerifierError as exc:
        violations.append(Violation(exc.code, exc.message))

    passed = len(violations) == 0
    report = VerifierReport(
        mode=mode_label,
        passed=passed,
        status="PASS" if passed else "FAIL_CLOSED",
        verdict="VERIFIED_WITHIN_DECLARED_SCOPE" if passed else "INDETERMINATE",
        repo_root=repo_root.as_posix(),
        artifacts=tuple(artifacts_meta),
        checks_summary=checks_summary,
        violations=tuple(violations),
        cou_record_summary=cou_record_summary,
        self_test_summary=self_test_summary,
    )

    if args.emit_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(_format_human_report(report))

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
