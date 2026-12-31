"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.

Valida diretamente do disco em modo fail-closed (veredito INDETERMINATE em caso
de violação):
- `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`:
  - bloco delimitado de estado epistêmico (`ARCHITECTURE=NOT_FROZEN`,
    `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`,
    `CLINICAL_RELEASE=NOT_AUTHORIZED`, `SELF_VERIFICATION=FORBIDDEN`);
  - invariantes `BIO-E-I01..BIO-E-I10`, `BIO-I01..BIO-I15` e `BR-I01..BR-I12`;
  - matriz epistêmica `B0–B6` com bloqueio de `B4–B6` em `v0.1`;
  - vocabulário fechado de declarações não permitidas `DNP-01..DNP-12`;
  - delimitação explícita `V3_SCOPE` (`IN_SCOPE` vs `OUT_OF_SCOPE`);
  - composição somente leitura com `docs/contracts/AOS-PROVENANCE-001.schema.json` (`v0.4.0`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_PROVENANCE_CONTRACT_ID = "AOS-PROVENANCE-001"
EXPECTED_PROVENANCE_VERSION = "0.4.0"
EXPECTED_PROVENANCE_INTEGRITY: tuple[str, ...] = ("INTACT", "ALTERED", "NOT_CHECKABLE")
EXPECTED_PROVENANCE_TRUST: tuple[str, ...] = (
    "TRUSTED_ANCHOR",
    "UNTRUSTED_ANCHOR",
    "NO_ANCHOR",
    "NOT_APPLICABLE",
)
EXPECTED_CORE_REFS: dict[str, str] = {
    "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    "recovery_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
}

EXPECTED_BIO_E_INVARIANTS: tuple[str, ...] = tuple(f"BIO-E-I{i:02d}" for i in range(1, 11))
EXPECTED_BIO_CORE_INVARIANTS: tuple[str, ...] = tuple(f"BIO-I{i:02d}" for i in range(1, 16))
EXPECTED_BR_INVARIANTS: tuple[str, ...] = tuple(f"BR-I{i:02d}" for i in range(1, 13))
EXPECTED_B_LEVELS: tuple[str, ...] = tuple(f"B{i}" for i in range(0, 7))
EXPECTED_DNP_CODES: tuple[str, ...] = tuple(f"DNP-{i:02d}" for i in range(1, 13))

REQUIRED_EPISTEMIC_LOCKS: tuple[str, ...] = (
    "ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    EXPECTED_PROVENANCE_SCHEMA_ID,
    "ARCHITECTURE=NOT_FROZEN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "CLINICAL_RELEASE=NOT_AUTHORIZED",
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
    "FREEZE=AUTHORIZED",
    "CLINICAL_RELEASE=AUTHORIZED",
    "AUTONOMOUS_CLINICAL_DECISION=AUTHORIZED",
    "REAL_PATIENT_PHI=AUTHORIZED",
    "SELF_VERIFICATION=ALLOWED",
    "ACTION_GATE_BYPASS=ALLOWED",
)

BLOCK_MARKERS: dict[str, tuple[str, str]] = {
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
    "provenance": (
        "<!-- BEGIN: BIO-PROVENANCE-COMPOSITION -->",
        "<!-- END: BIO-PROVENANCE-COMPOSITION -->",
    ),
}


class BiomedicalEvidenceContractError(ValueError):
    """Erro fail-closed com veredito explícito INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _load_text(path: Path) -> str:
    if not path.is_file():
        raise BiomedicalEvidenceContractError(f"arquivo documental ausente: {path}")
    return path.read_text(encoding="utf-8")


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise BiomedicalEvidenceContractError(f"schema canônico ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_delimited_block(content: str, begin_marker: str, end_marker: str) -> str:
    start_count = content.count(begin_marker)
    end_count = content.count(end_marker)
    if start_count != 1 or end_count != 1:
        raise BiomedicalEvidenceContractError(
            f"bloco delimitado inválido ({begin_marker} .. {end_marker}): "
            f"ocorrências begin={start_count}, end={end_count}"
        )
    start_idx = content.index(begin_marker) + len(begin_marker)
    end_idx = content.index(end_marker)
    if end_idx <= start_idx:
        raise BiomedicalEvidenceContractError(
            f"ordem inválida de delimitadores ({begin_marker} .. {end_marker})"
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
        if not first or first.startswith("---") or first in ("Invariante", "Nível", "Código"):
            continue
        codes.append(first)
    return codes


def _validate_exact_sequence(
    block: str,
    expected: tuple[str, ...],
    label: str,
    errors: list[str],
) -> None:
    actual = _extract_table_first_column_codes(block)
    if len(actual) != len(set(actual)):
        errors.append(f"{label}: identificadores duplicados detectados: {actual}")
    if tuple(actual) != expected:
        errors.append(f"{label}: sequência divergente; esperado {expected}, obtido {tuple(actual)}")


def validate_biomedical_evidence_document(repo_root: Path) -> None:
    """Valida o contrato documental ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1 em modo fail-closed."""
    doc_text = _load_text(repo_root / CONTRACT_REL_PATH)
    provenance_schema = _load_json(repo_root / PROVENANCE_SCHEMA_REL_PATH)
    errors: list[str] = []

    blocks: dict[str, str] = {}
    for name, (begin, end) in BLOCK_MARKERS.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalEvidenceContractError as exc:
            errors.append(str(exc))

    if errors:
        raise BiomedicalEvidenceContractError("; ".join(errors))

    epistemic_block = blocks["epistemic_state"]
    for lock in REQUIRED_EPISTEMIC_LOCKS:
        if lock not in epistemic_block:
            errors.append(f"trava epistêmica obrigatória ausente em BIO-EPISTEMIC-STATE: {lock}")

    # Verifica ausência de promoções proibidas fora da menção explícita de bloqueio em DNP-12 / OUT_OF_SCOPE
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            errors.append(f"promoção proibida detectada em BIO-EPISTEMIC-STATE: {forbidden}")

    _validate_exact_sequence(
        blocks["bio_e_invariants"],
        EXPECTED_BIO_E_INVARIANTS,
        "BIO-E-INVARIANTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["bio_core_invariants"],
        EXPECTED_BIO_CORE_INVARIANTS,
        "BIO-CORE-INVARIANTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["br_invariants"],
        EXPECTED_BR_INVARIANTS,
        "BIO-BR-INVARIANTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["evidence_matrix"],
        EXPECTED_B_LEVELS,
        "BIO-EVIDENCE-MATRIX-B0-B6",
        errors,
    )
    _validate_exact_sequence(
        blocks["dnp_vocabulary"],
        EXPECTED_DNP_CODES,
        "BIO-DNP-VOCABULARY",
        errors,
    )

    # Verifica que B4..B6 permanecem NOT_AUTHORIZED na matriz B0-B6
    matrix_lines = {
        line.strip("|").split("|")[0].strip().strip("`"): line
        for line in blocks["evidence_matrix"].splitlines()
        if line.strip().startswith("|")
    }
    for clinical_level in ("B4", "B5", "B6"):
        row = matrix_lines.get(clinical_level, "")
        if "NOT_AUTHORIZED" not in row:
            errors.append(f"nível clínico {clinical_level} deve declarar NOT_AUTHORIZED em v0.1")

    # Verifica delimitação V3_SCOPE
    v3_block = blocks["v3_scope"]
    for required_v3_token in (
        "V3_SCOPE",
        "V3_PREGATE_NON_CLINICAL",
        "IN_SCOPE",
        "OUT_OF_SCOPE",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "CONTEXT_OF_USE_RECORD",
        "ARKHE-BIOMEDICAL-COU-001.schema.json",
    ):
        if required_v3_token not in v3_block:
            errors.append(f"token obrigatório ausente em BIO-V3-SCOPE: {required_v3_token}")

    # Verifica paridade read-only com AOS-PROVENANCE-001.schema.json (v0.4.0)
    prov_block = blocks["provenance"]
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        errors.append("AOS-PROVENANCE-001.schema.json possui $id divergente do esperado")
    aos_meta = provenance_schema.get("x-aos-contract", {})
    if aos_meta.get("contract_id") != EXPECTED_PROVENANCE_CONTRACT_ID:
        errors.append("AOS-PROVENANCE-001.schema.json possui contract_id divergente")
    if aos_meta.get("version") != EXPECTED_PROVENANCE_VERSION:
        errors.append("AOS-PROVENANCE-001.schema.json possui versão divergente de 0.4.0")

    for required_prov_token in (
        EXPECTED_PROVENANCE_SCHEMA_ID,
        EXPECTED_PROVENANCE_CONTRACT_ID,
        EXPECTED_PROVENANCE_VERSION,
        "integrity_implies_trust = false",
        "self_verification_allowed = false",
        *EXPECTED_PROVENANCE_INTEGRITY,
        *EXPECTED_PROVENANCE_TRUST,
        *EXPECTED_CORE_REFS.values(),
    ):
        if required_prov_token not in prov_block:
            errors.append(
                f"paridade read-only com AOS-PROVENANCE-001 ausente: {required_prov_token}"
            )

    # Verifica cobertura em .github/workflows/contracts-guard.yml
    workflow_path = repo_root / ".github/workflows/contracts-guard.yml"
    if workflow_path.is_file():
        wf_text = workflow_path.read_text(encoding="utf-8")
        if "test_*contract*.py" not in wf_text or "docs/contracts/**" not in wf_text:
            errors.append("contracts-guard.yml não cobre docs/contracts/** e test_*contract*.py")

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))


def _copy_contract_env(tmp_path: Path) -> Path:
    doc_dst = tmp_path / CONTRACT_REL_PATH
    doc_dst.parent.mkdir(parents=True, exist_ok=True)
    doc_dst.write_text(
        (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8"
    )

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return doc_dst


def test_biomedical_evidence_document_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato documental ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1."""
    validate_biomedical_evidence_document(REPO_ROOT)


def test_biomedical_evidence_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Ausência do documento normativo deve falhar fechado com INDETERMINATE."""
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_evidence_document(tmp_path)


@pytest.mark.parametrize(
    ("label", "target", "replacement"),
    [
        ("architecture_frozen", "ARCHITECTURE=NOT_FROZEN", "ARCHITECTURE=FROZEN"),
        ("implementation_authorized", "IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("freeze_authorized", "FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        (
            "clinical_release_authorized",
            "CLINICAL_RELEASE=NOT_AUTHORIZED",
            "CLINICAL_RELEASE=AUTHORIZED",
        ),
        ("missing_bio_e_i10", "| `BIO-E-I10` |", "| `BIO-E-I99` |"),
        ("missing_bio_i15", "| `BIO-I15` |", "| `BIO-I99` |"),
        ("missing_br_i12", "| `BR-I12` |", "| `BR-I99` |"),
        ("missing_dnp_12", "| `DNP-12` |", "| `DNP-99` |"),
        ("missing_b6_level", "| `B6` |", "| `B9` |"),
        ("missing_v3_scope_block", "<!-- BEGIN: BIO-V3-SCOPE -->", "<!-- REMOVED -->"),
        (
            "tampered_provenance_id",
            EXPECTED_PROVENANCE_SCHEMA_ID,
            "https://example.invalid/prov.json",
        ),
    ],
)
def test_biomedical_evidence_document_rejects_tampering(
    tmp_path: Path,
    label: str,
    target: str,
    replacement: str,
) -> None:
    """Qualquer remoção ou adulteração de trava, invariante, matriz ou bloco deve falhar fechado."""
    doc_dst = _copy_contract_env(tmp_path)
    original = doc_dst.read_text(encoding="utf-8")
    mutated = re.sub(re.escape(target), replacement, original, count=1)
    if mutated == original:
        pytest.fail(f"mutação de teste ({label}) não alterou o documento")
    doc_dst.write_text(mutated, encoding="utf-8")

    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_evidence_document(tmp_path)
