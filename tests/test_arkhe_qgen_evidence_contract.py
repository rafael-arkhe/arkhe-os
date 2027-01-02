"""Suíte consumidora fail-closed para ARKHE-QGEN-EVIDENCE-001 (QG-5).

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json` garantindo:
- fechamento recursivo de objetos (`additionalProperties: false`);
- separação epistêmica estrita do Evidence Ledger entre `AI_HYPOTHESIS`,
  `EXPERIMENTAL_EVIDENCE` e `VALIDATION_REPORT` (`QG-I03`);
- rastreabilidade total do ledger encadeado e resolução real do `$ref` para
  `docs/contracts/AOS-PROVENANCE-001.schema.json` via `referencing.Registry`
  com `Draft202012Validator` (`QG-I05`);
- proibição de autoaprovação/autoverificação por IA (`QG-I08`);
- barreira obrigatória `ActionGate` sem autonomia clínica ou de intervenção (`QG-I10`).

Verificação local obrigatória (fail-closed, com `jsonschema==4.23.0`):
`uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 python -m pytest tests/test_arkhe_qgen_evidence_contract.py -v`
"""

from __future__ import annotations

import copy
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json")
EVIDENCE_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md"
)
SRQ_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-EVIDENCE-001.schema.json"
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
REQUIRED_INVARIANTS: tuple[str, ...] = ("QG-I03", "QG-I05", "QG-I08", "QG-I10")
REQUIRED_EVIDENCE_TYPES: tuple[str, ...] = (
    "AI_HYPOTHESIS",
    "EXPERIMENTAL_EVIDENCE",
    "VALIDATION_REPORT",
)
REQUIRED_QG6_PANEL_RULES: tuple[str, ...] = tuple(f"QG6-P{i:02d}" for i in range(1, 9))
REQUIRED_QG6_NEGATIVE_CLOSURES: tuple[str, ...] = (
    "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_METHOD_SUPERIOR",
    "FORMULATION_INVALID",
    "INSUFFICIENT_EVIDENCE",
    "DATA_INSUFFICIENT",
    "EXPERIMENT_NOT_REPRODUCIBLE",
    "OUT_OF_SCOPE",
)
REQUIRED_QG6_MATURITY_STAGES: tuple[str, ...] = tuple(f"QG6-S{i}" for i in range(0, 7))


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        is_discriminated_payload = path == "$.properties.payload"
        if (
            node.get("type") == "object"
            and not is_discriminated_payload
            and node.get("additionalProperties") is not False
        ):
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1 (encadeamento e verificação independente)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-qgen-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "qgen-executor-node-01",
        "independent_verifier_identity_ref": "qgen-independent-verifier-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2026-12-30T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4 (integridade vs confiança)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-qgen-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["CLINICAL_EFFICACY_NOT_ASSERTED"],
            "trust_anchor_ref": "arkhe-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-30T10:10:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _base_ledger_entry(
    *,
    evidence_type: str,
    epistemic_status: str,
    payload: dict[str, Any],
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Monta entrada completa do Evidence Ledger QG-5."""
    return {
        "schema_version": "arkhe.qgen.evidence.v0.1",
        "contract_id": "ARKHE-QGEN-EVIDENCE-001",
        "ledger_id": "qgen-evidence-ledger-main",
        "entry_id": f"entry-{evidence_type.lower()}-001",
        "sequence_number": 1,
        "previous_entry_digest": "sha256:" + "0" * 64,
        "entry_digest": "sha256:" + "c" * 64,
        "evidence_type": evidence_type,
        "epistemic_status": epistemic_status,
        "data_governance_ref": "qgen-dg-2026-0001",
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "payload": payload,
        "invariants_attestation": {
            "qg_i03_epistemic_separation": True,
            "qg_i05_provenance_bound": True,
            "qg_i08_no_ai_self_approval": True,
            "qg_i10_action_gate_barrier": True,
        },
        "recorded_at_utc": "2026-12-30T10:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "data_governance_contract_id": (
                "https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-DATA-GOVERNANCE-001.schema.json"
            ),
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_ai_hypothesis_entry() -> dict[str, Any]:
    return _base_ledger_entry(
        evidence_type="AI_HYPOTHESIS",
        epistemic_status="HYPOTHESIS_UNVALIDATED",
        payload={
            "model_id": "qgen-fold-predictor",
            "model_version": "0.1.0",
            "hypothesis_statement": "Motivo sintético X apresenta afinidade candidata em simulação.",
            "confidence_score": 0.62,
            "uncertainty_interval": {
                "lower_bound": 0.45,
                "upper_bound": 0.78,
                "confidence_level": 0.95,
            },
            "reproducibility_seed": 42,
            "requires_experimental_validation": True,
            "promoted_to_experimental_evidence": False,
            "clinical_claim_authorized": False,
        },
    )


def _valid_experimental_evidence_entry() -> dict[str, Any]:
    return _base_ledger_entry(
        evidence_type="EXPERIMENTAL_EVIDENCE",
        epistemic_status="EXPERIMENTALLY_OBSERVED",
        provenance=_valid_provenance_v04(),
        payload={
            "protocol_id": "proto-nonhuman-assay-2026-01",
            "assay_type": "in-vitro-synthetic-binding-assay",
            "laboratory_or_facility_id": "ext-lab-bio-07",
            "raw_data_digest": "sha256:" + "d" * 64,
            "sample_size": 36,
            "replicate_count": 3,
            "measurements_summary": "Medição reproduzida em 3 réplicas técnicas sob controle negativo.",
            "independent_of_ai_generator": True,
        },
    )


def _valid_validation_report_entry() -> dict[str, Any]:
    return _base_ledger_entry(
        evidence_type="VALIDATION_REPORT",
        epistemic_status="INDEPENDENTLY_VALIDATED",
        provenance=_valid_provenance_v01(),
        payload={
            "target_entry_ids": [
                "entry-ai_hypothesis-001",
                "entry-experimental_evidence-001",
            ],
            "validator_identity_ref": "independent-audit-board-03",
            "verdict": "CONFIRMED",
            "self_validation_allowed": False,
            "calibration_metrics": {
                "ece": 0.04,
                "brier_score": 0.11,
                "abstention_rate": 0.18,
            },
            "findings_summary": "Reprodução independente confirmou consistência dentro do intervalo de confiança.",
            "clinical_claim_authorized": False,
        },
    )


def _build_validator(repo_root: Path, schema: dict[str, Any]) -> Any | None:
    """Instancia Draft202012Validator com Registry offline para AOS-PROVENANCE-001."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError:
        return None

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(provenance_schema)

    registry = Registry().with_resource(
        uri=EXPECTED_PROVENANCE_REF,
        resource=Resource.from_contents(provenance_schema),
    )

    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("timestamp UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return Draft202012Validator(schema, registry=registry, format_checker=checker)


def validate_qgen_evidence_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-QGEN-EVIDENCE-001 em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "ARKHE-QGEN-EVIDENCE-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("gate") != "QG-5":
        errors.append("x-arkhe-contract.gate deve ser QG-5")
    if contract.get("ledger_model") != "Evidence Ledger":
        errors.append("x-arkhe-contract.ledger_model deve declarar 'Evidence Ledger'")

    invariants = set(contract.get("invariants", []))
    for inv in REQUIRED_INVARIANTS:
        if inv not in invariants:
            errors.append(f"invariante obrigatório ausente: {inv}")

    props = schema.get("properties", {})
    actual_types = tuple(props.get("evidence_type", {}).get("enum", []))
    if actual_types != REQUIRED_EVIDENCE_TYPES:
        errors.append(
            f"evidence_type.enum divergente: esperado {REQUIRED_EVIDENCE_TYPES}, obtido {actual_types}"
        )

    provenance_ref = props.get("provenance", {}).get("$ref")
    if provenance_ref != EXPECTED_PROVENANCE_REF:
        errors.append(
            f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_REF}, obtido {provenance_ref!r}"
        )

    attestation_req = tuple(
        schema.get("$defs", {}).get("EvidenceInvariantsAttestation", {}).get("required", [])
    )
    expected_attestation_req = (
        "qg_i03_epistemic_separation",
        "qg_i05_provenance_bound",
        "qg_i08_no_ai_self_approval",
        "qg_i10_action_gate_barrier",
    )
    if attestation_req != expected_attestation_req:
        errors.append(
            "EvidenceInvariantsAttestation.required divergente da semântica canônica: "
            f"esperado {expected_attestation_req}, obtido {attestation_req}"
        )

    validator = _build_validator(repo_root, schema)
    if validator is None:
        errors.append("dependência obrigatória jsonschema ausente — instale jsonschema==4.23.0")
    else:
        for entry in (
            _valid_ai_hypothesis_entry(),
            _valid_experimental_evidence_entry(),
            _valid_validation_report_entry(),
        ):
            errs = list(validator.iter_errors(entry))
            if errs:
                errors.append(
                    f"entrada positiva {entry['evidence_type']} rejeitada: {errs[0].message}"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de ARKHE-QGEN-EVIDENCE-001:\n - {joined}")


def test_qgen_evidence_contract_fail_closed() -> None:
    """Teste consumidor principal: valida Evidence Ledger e $ref para AOS-PROVENANCE-001."""
    validate_qgen_evidence_contract(REPO_ROOT)


def test_qgen_evidence_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do schema ARKHE-QGEN-EVIDENCE-001 deve falhar imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qgen_evidence_contract(tmp_path)


def test_qgen_evidence_fails_closed_when_provenance_ref_removed(tmp_path: Path) -> None:
    """Remover ou adulterar o $ref para AOS-PROVENANCE-001.schema.json deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["properties"]["provenance"] = {"type": "object", "additionalProperties": False}
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"properties\.provenance\.\$ref"):
        validate_qgen_evidence_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "entry_factory", "mutator"),
    [
        (
            "ai_hypothesis_claims_experimentally_observed",
            _valid_ai_hypothesis_entry,
            lambda e: e.__setitem__("epistemic_status", "EXPERIMENTALLY_OBSERVED"),
        ),
        (
            "ai_hypothesis_claims_independently_validated",
            _valid_ai_hypothesis_entry,
            lambda e: e.__setitem__("epistemic_status", "INDEPENDENTLY_VALIDATED"),
        ),
        (
            "ai_hypothesis_skips_experimental_validation",
            _valid_ai_hypothesis_entry,
            lambda e: e["payload"].__setitem__("requires_experimental_validation", False),
        ),
        (
            "ai_hypothesis_promoted_to_experimental",
            _valid_ai_hypothesis_entry,
            lambda e: e["payload"].__setitem__("promoted_to_experimental_evidence", True),
        ),
        (
            "ai_hypothesis_with_experimental_payload_mismatch",
            _valid_ai_hypothesis_entry,
            lambda e: e.__setitem__("payload", _valid_experimental_evidence_entry()["payload"]),
        ),
        (
            "experimental_evidence_unvalidated_status",
            _valid_experimental_evidence_entry,
            lambda e: e.__setitem__("epistemic_status", "HYPOTHESIS_UNVALIDATED"),
        ),
        (
            "experimental_evidence_not_independent",
            _valid_experimental_evidence_entry,
            lambda e: e["payload"].__setitem__("independent_of_ai_generator", False),
        ),
        (
            "validation_report_allows_self_validation",
            _valid_validation_report_entry,
            lambda e: e["payload"].__setitem__("self_validation_allowed", True),
        ),
        (
            "validation_report_empty_targets",
            _valid_validation_report_entry,
            lambda e: e["payload"].__setitem__("target_entry_ids", []),
        ),
        (
            "validation_report_clinical_claim_authorized",
            _valid_validation_report_entry,
            lambda e: e["payload"].__setitem__("clinical_claim_authorized", True),
        ),
        (
            "provenance_ref_violates_self_verification_v01",
            _valid_ai_hypothesis_entry,
            lambda e: e["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "provenance_ref_violates_integrity_implies_trust_v04",
            _valid_experimental_evidence_entry,
            lambda e: e["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "invariant_qg_i03_false",
            _valid_ai_hypothesis_entry,
            lambda e: e["invariants_attestation"].__setitem__("qg_i03_epistemic_separation", False),
        ),
        (
            "invariant_qg_i05_false",
            _valid_ai_hypothesis_entry,
            lambda e: e["invariants_attestation"].__setitem__("qg_i05_provenance_bound", False),
        ),
        (
            "invariant_qg_i08_false",
            _valid_ai_hypothesis_entry,
            lambda e: e["invariants_attestation"].__setitem__("qg_i08_no_ai_self_approval", False),
        ),
        (
            "invariant_qg_i10_false",
            _valid_ai_hypothesis_entry,
            lambda e: e["invariants_attestation"].__setitem__("qg_i10_action_gate_barrier", False),
        ),
        (
            "unknown_extra_property",
            _valid_validation_report_entry,
            lambda e: e.__setitem__("unexpected_ledger_field", "tamper"),
        ),
        (
            "invalid_utc_timestamp",
            _valid_ai_hypothesis_entry,
            lambda e: e.__setitem__("recorded_at_utc", "2026-02-30T10:00:00Z"),
        ),
    ],
)
def test_qgen_evidence_rejects_invalid_entries(
    label: str,
    entry_factory: Any,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed violações de QG-I03/I05/I08/I10 e do $ref AOS-PROVENANCE-001."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_validator(REPO_ROOT, schema)
    if validator is None:
        pytest.fail(
            "FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente neste ambiente; "
            "execute com `uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 "
            "python -m pytest tests/test_arkhe_qgen_evidence_contract.py -v`"
        )

    entry = copy.deepcopy(entry_factory())
    mutator(entry)
    errors = list(validator.iter_errors(entry))
    if not errors:
        pytest.fail(f"entrada negativa deveria ser rejeitada pelo schema ({label})")


def test_qgen_evidence_fails_closed_when_jsonschema_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ausência de jsonschema deve falhar fechado (pytest.fail), nunca pular (pytest.skip)."""
    monkeypatch.setattr(
        sys.modules[__name__],
        "_build_validator",
        lambda _repo_root, _schema: None,
    )

    with pytest.raises(BaseException) as exc_info:
        test_qgen_evidence_rejects_invalid_entries(
            "ai_hypothesis_claims_experimentally_observed",
            _valid_ai_hypothesis_entry,
            lambda e: e.__setitem__("epistemic_status", "EXPERIMENTALLY_OBSERVED"),
        )
    if not isinstance(exc_info.value, pytest.fail.Exception):
        pytest.fail(
            f"esperado pytest.fail.Exception (fail-closed), obtido {type(exc_info.value).__name__}"
        )


def _extract_marked_markdown_table(content: str, block_name: str) -> list[list[str]]:
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(
            f"FAIL_CLOSED: marcadores BEGIN/END ausentes ou inválidos para {block_name}"
        )
    block = content[start + len(begin_marker) : end]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(cell and set(cell) <= {"-", ":", " "} for cell in cells):
            header_seen = True
            continue
        if not header_seen:
            continue
        rows.append(cells)
    return rows


def validate_qg6_observatory_consolidated_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed as regras consolidadas do painel QG-6 em QG-5."""
    doc_path = repo_root / EVIDENCE_CONTRACT_REL_PATH
    if not doc_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: contrato de evidência ausente: {EVIDENCE_CONTRACT_REL_PATH}"
        )

    content = doc_path.read_text(encoding="utf-8")
    errors: list[str] = []

    try:
        panel_rows = _extract_marked_markdown_table(content, "QG6-OBSERVATORY-PANEL-RULES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        panel_ids = tuple(row[0].strip("`") for row in panel_rows if len(row) >= 5)
        if panel_ids != REQUIRED_QG6_PANEL_RULES:
            errors.append(
                f"regras do painel QG-6 divergentes: esperado {REQUIRED_QG6_PANEL_RULES}, "
                f"obtido {panel_ids}"
            )
        panel_text = "\n".join(" | ".join(row) for row in panel_rows)
        for token in (
            "Evidence Ledger",
            "AI_HYPOTHESIS",
            "EXPERIMENTAL_EVIDENCE",
            "VALIDATION_REPORT",
            "QG6-S0",
            "ActionGate",
            "INDETERMINATE",
            "verifier_identity_ref != producer_identity_ref",
        ):
            if token not in panel_text:
                errors.append(f"âncora obrigatória ausente em QG6-OBSERVATORY-PANEL-RULES: {token}")

    try:
        neg_rows = _extract_marked_markdown_table(content, "QG6-NEGATIVE-CLOSURE-PUBLICATION")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        neg_ids = tuple(row[0].strip("`") for row in neg_rows if len(row) >= 3)
        if neg_ids != REQUIRED_QG6_NEGATIVE_CLOSURES:
            errors.append(
                f"estados de encerramento negativo QG-6 divergentes: "
                f"esperado {REQUIRED_QG6_NEGATIVE_CLOSURES}, obtido {neg_ids}"
            )
        for row in neg_rows:
            if "Proibido ocultar" not in row[2]:
                errors.append(
                    f"política de não-supressão ausente para encerramento negativo {row[0]}"
                )

    try:
        stage_rows = _extract_marked_markdown_table(content, "QG6-MATURITY-GATES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        stage_ids = tuple(row[0].strip("`") for row in stage_rows if len(row) >= 4)
        if stage_ids != REQUIRED_QG6_MATURITY_STAGES:
            errors.append(
                f"estágios de maturidade QG-6 divergentes: "
                f"esperado {REQUIRED_QG6_MATURITY_STAGES}, obtido {stage_ids}"
            )
        else:
            if "ACTIVE_LOCKED" not in stage_rows[0][3]:
                errors.append("QG6-S0 deve permanecer em ACTIVE_LOCKED em v0.1")
            for row in stage_rows[1:]:
                if row[3].strip("`") != "BLOCKED":
                    errors.append(
                        f"estágio {row[0]} deve permanecer BLOCKED em v0.1, obtido {row[3]!r}"
                    )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação das regras consolidadas do painel QG-6:\n - {joined}"
        )


def validate_srq_section_2_3_qg6_consolidation(repo_root: Path) -> None:
    """Valida em modo fail-closed o ponteiro da Seção 2.3 de SRQ-v0.1 para QG-5/QG-6."""
    srq_path = repo_root / SRQ_CONTRACT_REL_PATH
    if not srq_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato SRQ-v0.1 ausente em {SRQ_CONTRACT_REL_PATH}")

    content = srq_path.read_text(encoding="utf-8")
    sec_start = content.find("### 2.3 Os 8 Contratos da Família `ARKHE-QGEN`")
    sec_end = content.find("### 2.4 ", sec_start if sec_start != -1 else 0)
    if sec_start == -1 or sec_end == -1 or sec_end <= sec_start:
        raise ValueError("FAIL_CLOSED: Seção 2.3 ausente ou mal delimitada em SRQ-v0.1")

    sec_2_3 = content[sec_start:sec_end]
    required_pointers = (
        "ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1",
        "docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md",
        "Seção 7",
        "QG-6",
    )
    missing = [token for token in required_pointers if token not in sec_2_3]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: Seção 2.3 de SRQ-v0.1 sem ponteiros consolidados para QG-6: {missing}"
        )


def evaluate_qg6_observatory_entry(entry: dict[str, Any]) -> str:
    """Avalia uma publicação do painel QG-6 em modo estritamente fail-closed (v0.1)."""
    if not entry.get("ledger_entry_id") or not entry.get("ledger_entry_digest"):
        return "INDETERMINATE"
    if entry.get("maturity_stage") != "QG6-S0":
        return "INDETERMINATE"
    if entry.get("suppress_negative_closures") is not False:
        return "INDETERMINATE"
    if entry.get("uncertainty_declared") is not True or entry.get("limits_declared") is not True:
        return "INDETERMINATE"
    if entry.get("producer_identity_ref") == entry.get("verifier_identity_ref"):
        return "INDETERMINATE"
    if entry.get("clinical_or_intervention_authorized") is not False:
        return "INDETERMINATE"
    if entry.get("evidence_type") not in REQUIRED_EVIDENCE_TYPES:
        return "INDETERMINATE"
    if (
        entry.get("evidence_type") == "AI_HYPOTHESIS"
        and entry.get("displayed_as_experimental_evidence") is True
    ):
        return "INDETERMINATE"
    neg_closure = entry.get("negative_closure_state")
    if neg_closure is not None and neg_closure not in REQUIRED_QG6_NEGATIVE_CLOSURES:
        return "INDETERMINATE"
    return "PUBLISHED_V0_1_OBSERVATORY"


def _valid_qg6_observatory_entry() -> dict[str, Any]:
    return {
        "ledger_entry_id": "entry-validation_report-001",
        "ledger_entry_digest": "sha256:" + "c" * 64,
        "maturity_stage": "QG6-S0",
        "evidence_type": "VALIDATION_REPORT",
        "displayed_as_experimental_evidence": False,
        "suppress_negative_closures": False,
        "negative_closure_state": "NO_ADVANTAGE_DEMONSTRATED",
        "uncertainty_declared": True,
        "limits_declared": True,
        "producer_identity_ref": "qgen-producer-01",
        "verifier_identity_ref": "qgen-independent-verifier-02",
        "clinical_or_intervention_authorized": False,
    }


def test_qg6_observatory_consolidated_rules_and_srq_pointer_fail_closed(tmp_path: Path) -> None:
    """Valida regras consolidadas QG-6 em QG-5, ponteiro SRQ-v0.1 Seção 2.3 e mutações negativas."""
    validate_qg6_observatory_consolidated_contract(REPO_ROOT)
    validate_srq_section_2_3_qg6_consolidation(REPO_ROOT)

    # Avaliação positiva e negativa do painel QG-6 (sem assert nu para segurança sob python -O)
    valid_verdict = evaluate_qg6_observatory_entry(_valid_qg6_observatory_entry())
    if valid_verdict != "PUBLISHED_V0_1_OBSERVATORY":
        pytest.fail(f"entrada válida QG-6 deveria ser aceita, obtido: {valid_verdict!r}")

    negative_mutations: tuple[tuple[str, dict[str, Any]], ...] = (
        ("suppress_negative_closures", {"suppress_negative_closures": True}),
        ("maturity_promoted_above_s0", {"maturity_stage": "QG6-S1"}),
        ("missing_uncertainty", {"uncertainty_declared": False}),
        ("self_verified", {"verifier_identity_ref": "qgen-producer-01"}),
        ("clinical_authorized", {"clinical_or_intervention_authorized": True}),
        (
            "ai_displayed_as_experimental",
            {"evidence_type": "AI_HYPOTHESIS", "displayed_as_experimental_evidence": True},
        ),
        ("unknown_negative_closure", {"negative_closure_state": "HIDDEN_FAILURE"}),
    )
    for label, patch in negative_mutations:
        mutated = copy.deepcopy(_valid_qg6_observatory_entry())
        mutated.update(patch)
        verdict = evaluate_qg6_observatory_entry(mutated)
        if verdict != "INDETERMINATE":
            pytest.fail(
                f"mutação negativa QG-6 ({label}) deveria retornar INDETERMINATE: {verdict!r}"
            )

    # Mutações documentais no contrato QG-5/QG-6 devem falhar fechado
    doc_dst = tmp_path / EVIDENCE_CONTRACT_REL_PATH
    doc_dst.parent.mkdir(parents=True, exist_ok=True)
    original_doc = (REPO_ROOT / EVIDENCE_CONTRACT_REL_PATH).read_text(encoding="utf-8")

    for target, replacement in (
        ("<!-- BEGIN: QG6-OBSERVATORY-PANEL-RULES -->", ""),
        ("| `QG6-P05` |", "| `QG6-P99` |"),
        ("| `NO_ADVANTAGE_DEMONSTRATED` |", "| `SUPPRESSED` |"),
        ("Proibido ocultar; mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`.", "Ocultação permitida."),
        (
            "| `QG6-S1` | **Revisão Sistemática e Formalização** | Fechamento de `QG-AT-001..003` e superação formal de revisão inicial direcionada. | `BLOCKED` |",
            "| `QG6-S1` | **Revisão Sistemática e Formalização** | Fechamento de `QG-AT-001..003` e superação formal de revisão inicial direcionada. | `ACTIVE` |",
        ),
    ):
        doc_dst.write_text(original_doc.replace(target, replacement), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_qg6_observatory_consolidated_contract(tmp_path)

    # Remoção do ponteiro na Seção 2.3 de SRQ-v0.1 deve falhar fechado
    srq_dst = tmp_path / SRQ_CONTRACT_REL_PATH
    srq_dst.parent.mkdir(parents=True, exist_ok=True)
    original_srq = (REPO_ROOT / SRQ_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    srq_dst.write_text(
        original_srq.replace("Seção 7 — Regras Normativas Consolidadas", "Seção removida"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_srq_section_2_3_qg6_consolidation(tmp_path)


@pytest.mark.parametrize("suffix", ["\n", "\r\n"])
@pytest.mark.parametrize(
    ("label", "entry_factory", "mutator"),
    [
        (
            "previous_entry_digest",
            _valid_ai_hypothesis_entry,
            lambda e, s: e.__setitem__("previous_entry_digest", "sha256:" + "0" * 64 + s),
        ),
        (
            "entry_digest_blake3",
            _valid_ai_hypothesis_entry,
            lambda e, s: e.__setitem__("entry_digest", "blake3:" + "c" * 64 + s),
        ),
        (
            "experimental_raw_data_digest",
            _valid_experimental_evidence_entry,
            lambda e, s: e["payload"].__setitem__("raw_data_digest", "sha256:" + "d" * 64 + s),
        ),
        (
            "recorded_at_utc",
            _valid_ai_hypothesis_entry,
            lambda e, s: e.__setitem__("recorded_at_utc", "2026-12-30T10:15:00Z" + s),
        ),
    ],
)
def test_qgen_evidence_schema_rejects_trailing_newlines(
    label: str,
    entry_factory: Any,
    mutator: Any,
    suffix: str,
) -> None:
    """Rejeita \\n e \\r\\n finais diretamente em Draft202012Validator sem format_checker."""
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError:
        pytest.fail("FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente")

    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    provenance_schema = json.loads(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    registry = Registry().with_resource(
        uri=EXPECTED_PROVENANCE_REF,
        resource=Resource.from_contents(provenance_schema),
    )
    validator = Draft202012Validator(schema, registry=registry)

    entry = copy.deepcopy(entry_factory())
    mutator(entry, suffix)
    errors = list(validator.iter_errors(entry))
    if not errors:
        pytest.fail(f"FAIL_CLOSED: bypass por quebra de linha final ({suffix!r}) aceito em {label}")
