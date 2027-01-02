"""Suíte consumidora fail-closed para AACA-QNB-EVIDENCE-001 (QNB-I01..QNB-I08).

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/AACA-QNB-EVIDENCE-001.schema.json` sob `python3 -O` (sem depender
de `assert` em helpers ou testes), garantindo:
- fechamento recursivo de objetos estruturais (`additionalProperties: false`);
- preservação explícita das travas epistêmicas em `x-arkhe-contract` e em instância
  (`DOMAIN_STATE=PROPOSED`, `SPECIFICATION=NOT_FROZEN`,
  `COGNITIVE_FUNCTION=NOT_DEMONSTRATED`, `AGI_NECESSITY=NOT_ESTABLISHED`,
  `ASI_RELEVANCE=NOT_ESTABLISHED`, `IMPLEMENTATION=NOT_APPLICABLE`,
  `ARCHITECTURE_FREEZE=NOT_AUTHORIZED`) e `authority_eligible: false`;
- separação estrita dos três eixos independentes (`E1`: `phenomenon_status`,
  `E2`: `mechanism_status`, `E3`: `cognitive_function_status`);
- travas condicionais `QNB-I01..QNB-I08` em `allOf`/`if`/`then`;
- composição somente leitura por `$ref` com `AOS-PROVENANCE-001.schema.json` via
  `referencing.Registry` offline e `FormatChecker` RFC 3339 estrito;
- fronteira de não-duplicação contra `5AbRU8ztsm4` (`ARKHE-QGEN`),
  `KznDTqcAhNc` (`ARKHE-BIOMEDICAL-AI`) e `DSqVlhPf-uU` (`ARKHE-EXP-QNP`).

Verificação local obrigatória (fail-closed, sob `python3 -O`):
`uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 python3 -O -m pytest tests/test_aaca_qnb_evidence_contract.py -v`
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/AACA-QNB-EVIDENCE-001.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "https://arkhe.computer/schemas/aaca-qnb/v1/AACA-QNB-EVIDENCE-001.schema.json"
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"

EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(1, 9))
EXPECTED_EPISTEMIC_CONTRACT_LOCKS: dict[str, str] = {
    "DOMAIN_STATE": "PROPOSED",
    "SPECIFICATION": "NOT_FROZEN",
    "COGNITIVE_FUNCTION": "NOT_DEMONSTRATED",
    "AGI_NECESSITY": "NOT_ESTABLISHED",
    "ASI_RELEVANCE": "NOT_ESTABLISHED",
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "ARCHITECTURE_FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_SUBDOMAIN_IDS: tuple[str, ...] = tuple(f"QNB-{i:02d}" for i in range(1, 9))
EXPECTED_PHENOMENON_STATUSES: tuple[str, ...] = (
    "NOT_TESTED",
    "UNCONFIRMED",
    "SINGLE_LAB_OBSERVED",
    "CONTESTED",
    "REPLICATED",
    "REFUTED",
)
EXPECTED_MECHANISM_STATUSES: tuple[str, ...] = (
    "NOT_PROPOSED",
    "CLASSICAL_SUFFICIENT",
    "AMBIGUOUS_CLASSICAL_OR_QUANTUM",
    "QUANTUM_CONTRIBUTION_CANDIDATE",
    "QUANTUM_MECHANISM_SUPPORTED",
    "QUANTUM_ENTANGLEMENT_SUPPORTED",
    "FALSIFIED",
)
EXPECTED_COGNITIVE_FUNCTION_STATUSES: tuple[str, ...] = (
    "NOT_PROPOSED",
    "NOT_DEMONSTRATED",
    "CORRELATIONAL_ONLY",
    "CAUSAL_CONTRIBUTION_SUPPORTED",
    "NOT_APPLICABLE",
    "REFUTED",
)
EXPECTED_BOUNDARY_LOOP_IDS: dict[str, str] = {
    "arkhe_qgen_loop_id": "5AbRU8ztsm4",
    "arkhe_biomedical_ai_loop_id": "KznDTqcAhNc",
    "arkhe_exp_qnp_loop_id": "DSqVlhPf-uU",
}


def _fail_if(condition: bool, message: str) -> None:
    """Falha de forma explícita e imune a `python3 -O` (sem `assert`)."""
    if condition:
        pytest.fail(message)


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação RFC 3339 UTC estrita para date-time."""
    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_strict_rfc3339_utc(value: object) -> bool:
        if not isinstance(value, str) or not value.endswith("Z"):
            return False
        try:
            datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            return False
        return True

    return checker


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _reject_non_finite_json_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN, Infinity, -Infinity) em modo fail-closed."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não finita proibida: {token!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas em modo fail-closed (parser estrito F0.1)."""
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida: {key!r}")
        result[key] = val
    return result


def _load_strict_json(path: Path) -> dict[str, Any]:
    """Carrega objeto JSON em modo estrito F0.1 (sem BOM UTF-8, chaves duplicadas ou NaN/Infinity)."""
    raw_bytes = path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"FAIL_CLOSED: BOM UTF-8 proibido em {path.as_posix()}")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: UTF-8 inválido em {path.as_posix()}: {exc}") from exc
    if raw_text.startswith("\ufeff"):
        raise ValueError(f"FAIL_CLOSED: BOM UTF-8 proibido em {path.as_posix()}")
    parsed = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz JSON deve ser um objeto em {path.as_posix()}")
    return parsed


def _load_validator(repo_root: Path) -> tuple[dict[str, Any], Draft202012Validator]:
    """Carrega AACA-QNB-EVIDENCE-001 e compõe AOS-PROVENANCE-001 em Registry offline."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )

    schema = _load_strict_json(schema_path)
    provenance_schema = _load_strict_json(provenance_path)

    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(provenance_schema)

    registry = Registry().with_resources(
        [
            (EXPECTED_PROVENANCE_REF, Resource.from_contents(provenance_schema)),
            (EXPECTED_SCHEMA_ID, Resource.from_contents(schema)),
        ]
    )
    validator = Draft202012Validator(
        schema,
        registry=registry,
        format_checker=_build_strict_format_checker(),
    )
    return schema, validator


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-aaca-qnb-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "aaca-qnb-curador-01",
        "independent_verifier_identity_ref": "aaca-qnb-auditor-independente-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2027-01-02T10:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-aaca-qnb-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["COGNITIVE_FUNCTION_NOT_IMPLIED_BY_PROVENANCE"],
            "trust_anchor_ref": "arkhe-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2027-01-02T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _base_qnb_record(
    *,
    evidence_id: str,
    phenomenon_status: str,
    mechanism_status: str,
    cognitive_function_status: str,
    experimental_context: str,
    target_claim_context: str,
    observable_signature: str,
    classical_null_model_compared: bool,
    selective_perturbation_performed: bool,
    independent_labs_count: int,
    summary: str,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói registro completo válido para AACA-QNB-EVIDENCE-001."""
    return {
        "schema_version": "aaca.qnb.evidence.v0.1",
        "contract_id": "AACA-QNB-EVIDENCE-001",
        "evidence_id": evidence_id,
        "phenomenon_status": phenomenon_status,
        "mechanism_status": mechanism_status,
        "cognitive_function_status": cognitive_function_status,
        "experimental_context": experimental_context,
        "target_claim_context": target_claim_context,
        "observable_signature": observable_signature,
        "classical_null_model_compared": classical_null_model_compared,
        "selective_perturbation_performed": selective_perturbation_performed,
        "independent_labs_count": independent_labs_count,
        "authority_eligible": False,
        "epistemic_locks": {
            "domain_state": "PROPOSED",
            "specification": "NOT_FROZEN",
            "cognitive_function_baseline": "NOT_DEMONSTRATED",
            "agi_necessity": "NOT_ESTABLISHED",
            "asi_relevance": "NOT_ESTABLISHED",
            "implementation": "NOT_APPLICABLE",
            "architecture_freeze": "NOT_AUTHORIZED",
            "automatic_axis_promotion_allowed": False,
        },
        "artifact_digest": "sha256:" + "a" * 64,
        "summary": summary,
        "boundary_non_duplication": {
            "arkhe_qgen_loop_id": "5AbRU8ztsm4",
            "replaces_arkhe_qgen": False,
            "arkhe_biomedical_ai_loop_id": "KznDTqcAhNc",
            "replaces_arkhe_biomedical_ai": False,
            "arkhe_exp_qnp_loop_id": "DSqVlhPf-uU",
            "replaces_arkhe_exp_qnp": False,
        },
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "recorded_at_utc": "2027-01-02T10:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_single_lab_in_vitro_record() -> dict[str, Any]:
    return _base_qnb_record(
        evidence_id="aaca-qnb-single-lab-invitro-001",
        phenomenon_status="SINGLE_LAB_OBSERVED",
        mechanism_status="AMBIGUOUS_CLASSICAL_OR_QUANTUM",
        cognitive_function_status="NOT_DEMONSTRATED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="resonance_or_oscillation",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=1,
        summary="Oscilação observada em preparação in vitro por laboratório único sem extrapolação in vivo.",
        provenance=_valid_provenance_v01(),
    )


def _valid_replicated_classical_sufficient_record() -> dict[str, Any]:
    return _base_qnb_record(
        evidence_id="aaca-qnb-replicated-classical-002",
        phenomenon_status="REPLICATED",
        mechanism_status="CLASSICAL_SUFFICIENT",
        cognitive_function_status="NOT_DEMONSTRATED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="resonance_or_oscillation",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=3,
        summary="Fenômeno replicado em 3 laboratórios independentes, explicado integralmente por modelo clássico.",
        provenance=_valid_provenance_v04(),
    )


def _valid_replicated_quantum_mechanism_no_cognition_record() -> dict[str, Any]:
    return _base_qnb_record(
        evidence_id="aaca-qnb-replicated-quantum-mech-003",
        phenomenon_status="REPLICATED",
        mechanism_status="QUANTUM_MECHANISM_SUPPORTED",
        cognitive_function_status="NOT_DEMONSTRATED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="isotope_substitution_shift",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=2,
        summary="Deslocamento isotópico replicado em 2 laboratórios com modelo nulo clássico comparado; função cognitiva não demonstrada.",
        provenance=_valid_provenance_v04(),
    )


def _valid_replicated_entanglement_witness_record() -> dict[str, Any]:
    return _base_qnb_record(
        evidence_id="aaca-qnb-replicated-entanglement-004",
        phenomenon_status="REPLICATED",
        mechanism_status="QUANTUM_ENTANGLEMENT_SUPPORTED",
        cognitive_function_status="NOT_DEMONSTRATED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="bell_or_entanglement_witness",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=2,
        summary="Testemunha de emaranhamento replicada em 2 laboratórios independentes in vitro sem alegação cognitiva.",
        provenance=_valid_provenance_v04(),
    )


def _valid_in_vivo_causal_perturbation_record() -> dict[str, Any]:
    return _base_qnb_record(
        evidence_id="aaca-qnb-invivo-causal-005",
        phenomenon_status="REPLICATED",
        mechanism_status="QUANTUM_MECHANISM_SUPPORTED",
        cognitive_function_status="CAUSAL_CONTRIBUTION_SUPPORTED",
        experimental_context="IN_VIVO_ANIMAL",
        target_claim_context="IN_VIVO_ANIMAL",
        observable_signature="selective_perturbation_response",
        classical_null_model_compared=True,
        selective_perturbation_performed=True,
        independent_labs_count=2,
        summary="Ensaio in vivo animal replicado com perturbação seletiva controlada e comparação contra modelo nulo clássico.",
        provenance=_valid_provenance_v01(),
    )


def validate_aaca_qnb_evidence_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed a estrutura, metadados e vetores positivos de AACA-QNB-EVIDENCE-001."""
    schema, validator = _load_validator(repo_root)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "AACA-QNB-EVIDENCE-001":
        errors.append("x-arkhe-contract.contract_id divergente")

    for lock_key, expected_val in EXPECTED_EPISTEMIC_CONTRACT_LOCKS.items():
        actual_val = contract.get(lock_key)
        if actual_val != expected_val:
            errors.append(
                f"x-arkhe-contract.{lock_key} violado: esperado {expected_val!r}, obtido {actual_val!r}"
            )

    actual_invariants = tuple(contract.get("invariants", []))
    if actual_invariants != EXPECTED_INVARIANTS:
        errors.append(
            f"x-arkhe-contract.invariants divergente: esperado {EXPECTED_INVARIANTS}, obtido {actual_invariants}"
        )

    props = schema.get("properties", {})
    if tuple(props.get("subdomain_id", {}).get("enum", [])) != EXPECTED_SUBDOMAIN_IDS:
        errors.append("properties.subdomain_id.enum divergente de QNB-01..QNB-08")
    if tuple(props.get("phenomenon_status", {}).get("enum", [])) != EXPECTED_PHENOMENON_STATUSES:
        errors.append("properties.phenomenon_status.enum divergente da especificação AACA-QNB")
    if tuple(props.get("mechanism_status", {}).get("enum", [])) != EXPECTED_MECHANISM_STATUSES:
        errors.append("properties.mechanism_status.enum divergente da especificação AACA-QNB")
    if (
        tuple(props.get("cognitive_function_status", {}).get("enum", []))
        != EXPECTED_COGNITIVE_FUNCTION_STATUSES
    ):
        errors.append(
            "properties.cognitive_function_status.enum divergente da especificação AACA-QNB"
        )

    if props.get("authority_eligible", {}).get("const") is not False:
        errors.append("properties.authority_eligible deve declarar const: false")

    provenance_ref = props.get("provenance", {}).get("$ref")
    if provenance_ref != EXPECTED_PROVENANCE_REF:
        errors.append(
            f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_REF}, obtido {provenance_ref!r}"
        )

    boundary_props = schema.get("$defs", {}).get("BoundaryNonDuplication", {}).get("properties", {})
    for field_name, expected_loop_id in EXPECTED_BOUNDARY_LOOP_IDS.items():
        actual_const = boundary_props.get(field_name, {}).get("const")
        if actual_const != expected_loop_id:
            errors.append(
                f"$defs.BoundaryNonDuplication.properties.{field_name}.const divergente: "
                f"esperado {expected_loop_id!r}, obtido {actual_const!r}"
            )
    for replaces_field in (
        "replaces_arkhe_qgen",
        "replaces_arkhe_biomedical_ai",
        "replaces_arkhe_exp_qnp",
    ):
        if boundary_props.get(replaces_field, {}).get("const") is not False:
            errors.append(
                f"$defs.BoundaryNonDuplication.properties.{replaces_field} deve declarar const: false"
            )

    for positive_record in (
        _valid_single_lab_in_vitro_record(),
        _valid_replicated_classical_sufficient_record(),
        _valid_replicated_quantum_mechanism_no_cognition_record(),
        _valid_replicated_entanglement_witness_record(),
        _valid_in_vivo_causal_perturbation_record(),
    ):
        record_errors = list(validator.iter_errors(positive_record))
        if record_errors:
            errors.append(
                f"vetor positivo {positive_record['evidence_id']} rejeitado: "
                f"{record_errors[0].message}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de AACA-QNB-EVIDENCE-001:\n - {joined}")


def _assert_rejected(
    validator: Draft202012Validator,
    label: str,
    record: dict[str, Any],
) -> None:
    """Garante em modo fail-closed (compatível com python3 -O) que o registro é rejeitado."""
    errors = list(validator.iter_errors(record))
    _fail_if(
        len(errors) == 0,
        f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo schema ({label})",
    )


def _assert_accepted(
    validator: Draft202012Validator,
    label: str,
    record: dict[str, Any],
) -> None:
    """Garante em modo fail-closed (compatível com python3 -O) que o registro é aceito."""
    errors = list(validator.iter_errors(record))
    _fail_if(
        len(errors) > 0,
        f"FAIL_CLOSED: vetor positivo ({label}) foi rejeitado inesperadamente: "
        f"{errors[0].message if errors else ''}",
    )


def test_aaca_qnb_evidence_contract_structure_and_positive_fixtures() -> None:
    """Valida meta-schema Draft 2020-12, fechamento recursivo, metadados e vetores positivos."""
    validate_aaca_qnb_evidence_contract(REPO_ROOT)


def test_qnb_i01_phenomenon_does_not_promote_mechanism() -> None:
    """QNB-I01: E1 não promove E2 automaticamente; mecanismo quântico suportado exige E1=REPLICATED."""
    _, validator = _load_validator(REPO_ROOT)

    # E1=REPLICATED com E2=CLASSICAL_SUFFICIENT permanece válido (sem promoção automática).
    _assert_accepted(
        validator,
        "replicated_phenomenon_with_classical_mechanism",
        _valid_replicated_classical_sufficient_record(),
    )

    # E1 não replicado não pode declarar mecanismo quântico suportado ou emaranhamento suportado.
    for phenomenon_status, labs_count in (
        ("NOT_TESTED", 0),
        ("UNCONFIRMED", 0),
        ("SINGLE_LAB_OBSERVED", 1),
        ("CONTESTED", 2),
        ("REFUTED", 2),
    ):
        for mechanism_status, signature in (
            ("QUANTUM_MECHANISM_SUPPORTED", "isotope_substitution_shift"),
            ("QUANTUM_ENTANGLEMENT_SUPPORTED", "bell_or_entanglement_witness"),
        ):
            candidate = copy.deepcopy(_valid_replicated_quantum_mechanism_no_cognition_record())
            candidate["phenomenon_status"] = phenomenon_status
            candidate["independent_labs_count"] = labs_count
            candidate["mechanism_status"] = mechanism_status
            candidate["observable_signature"] = signature
            _assert_rejected(
                validator,
                f"qnb_i01_{phenomenon_status.lower()}_promotes_{mechanism_status.lower()}",
                candidate,
            )


def test_qnb_i02_mechanism_does_not_promote_cognitive_function() -> None:
    """QNB-I02: E1/E2 não promovem E3; contribuição causal cognitiva exige E1=REPLICATED e E2 quântico suportado."""
    _, validator = _load_validator(REPO_ROOT)

    # E2=QUANTUM_MECHANISM_SUPPORTED com E3=NOT_DEMONSTRATED é válido (sem promoção automática).
    _assert_accepted(
        validator,
        "quantum_mechanism_without_cognitive_promotion",
        _valid_replicated_quantum_mechanism_no_cognition_record(),
    )

    # E3=CAUSAL_CONTRIBUTION_SUPPORTED deve ser rejeitado se E2 não estiver suportado.
    for mechanism_status in (
        "NOT_PROPOSED",
        "CLASSICAL_SUFFICIENT",
        "AMBIGUOUS_CLASSICAL_OR_QUANTUM",
        "QUANTUM_CONTRIBUTION_CANDIDATE",
        "FALSIFIED",
    ):
        candidate = copy.deepcopy(_valid_in_vivo_causal_perturbation_record())
        candidate["mechanism_status"] = mechanism_status
        _assert_rejected(
            validator,
            f"qnb_i02_causal_contribution_with_{mechanism_status.lower()}",
            candidate,
        )

    # E3=CAUSAL_CONTRIBUTION_SUPPORTED deve ser rejeitado se E1 não for REPLICATED.
    unreplicated = copy.deepcopy(_valid_in_vivo_causal_perturbation_record())
    unreplicated["phenomenon_status"] = "CONTESTED"
    _assert_rejected(
        validator,
        "qnb_i02_causal_contribution_with_contested_phenomenon",
        unreplicated,
    )


def test_qnb_i03_rejects_missing_classical_null_model() -> None:
    """QNB-I03: exige classical_null_model_compared=true para qualquer alegação de mecanismo quântico."""
    _, validator = _load_validator(REPO_ROOT)

    for mechanism_status, signature in (
        ("QUANTUM_CONTRIBUTION_CANDIDATE", "isotope_substitution_shift"),
        ("QUANTUM_MECHANISM_SUPPORTED", "isotope_substitution_shift"),
        ("QUANTUM_ENTANGLEMENT_SUPPORTED", "bell_or_entanglement_witness"),
    ):
        candidate = copy.deepcopy(_valid_replicated_quantum_mechanism_no_cognition_record())
        candidate["mechanism_status"] = mechanism_status
        candidate["observable_signature"] = signature
        candidate["classical_null_model_compared"] = False
        _assert_rejected(
            validator,
            f"qnb_i03_missing_classical_null_model_for_{mechanism_status.lower()}",
            candidate,
        )


def test_qnb_i04_rejects_resonance_or_oscillation_as_entanglement() -> None:
    """QNB-I04: proíbe resonance_or_oscillation (ou assinatura não-testemunha) como prova de emaranhamento."""
    _, validator = _load_validator(REPO_ROOT)

    _assert_accepted(
        validator,
        "entanglement_with_bell_witness",
        _valid_replicated_entanglement_witness_record(),
    )

    for forbidden_signature in (
        "resonance_or_oscillation",
        "decoherence_time_measurement",
        "isotope_substitution_shift",
        "magnetic_field_sensitivity",
        "other_physical_observable",
    ):
        candidate = copy.deepcopy(_valid_replicated_entanglement_witness_record())
        candidate["observable_signature"] = forbidden_signature
        _assert_rejected(
            validator,
            f"qnb_i04_{forbidden_signature}_cannot_prove_entanglement",
            candidate,
        )


def test_qnb_i05_rejects_in_vitro_to_in_vivo_extrapolation() -> None:
    """QNB-I05: bloqueia extrapolação in vitro/in silico/ex vivo -> in vivo e animal -> humano."""
    _, validator = _load_validator(REPO_ROOT)

    extrapolation_cases: tuple[tuple[str, str, str], ...] = (
        ("in_vitro_to_in_vivo_animal", "IN_VITRO", "IN_VIVO_ANIMAL"),
        ("in_vitro_to_in_vivo_human", "IN_VITRO", "IN_VIVO_HUMAN"),
        ("in_vitro_to_ex_vivo", "IN_VITRO", "EX_VIVO"),
        ("in_silico_to_in_vitro", "IN_SILICO", "IN_VITRO"),
        ("in_silico_to_in_vivo_human", "IN_SILICO", "IN_VIVO_HUMAN"),
        ("ex_vivo_to_in_vivo_animal", "EX_VIVO", "IN_VIVO_ANIMAL"),
        ("ex_vivo_to_in_vivo_human", "EX_VIVO", "IN_VIVO_HUMAN"),
        ("in_vivo_animal_to_in_vivo_human", "IN_VIVO_ANIMAL", "IN_VIVO_HUMAN"),
    )
    for label, exp_ctx, claim_ctx in extrapolation_cases:
        candidate = copy.deepcopy(_valid_replicated_quantum_mechanism_no_cognition_record())
        candidate["experimental_context"] = exp_ctx
        candidate["target_claim_context"] = claim_ctx
        _assert_rejected(validator, f"qnb_i05_{label}", candidate)

    # Ensaio in vitro não pode sustentar CAUSAL_CONTRIBUTION_SUPPORTED em E3.
    in_vitro_causal = copy.deepcopy(_valid_in_vivo_causal_perturbation_record())
    in_vitro_causal["experimental_context"] = "IN_VITRO"
    in_vitro_causal["target_claim_context"] = "IN_VITRO"
    _assert_rejected(validator, "qnb_i05_in_vitro_causal_cognitive_claim", in_vitro_causal)


def test_qnb_i06_causal_contribution_requires_selective_perturbation() -> None:
    """QNB-I06: exige selective_perturbation_performed=true para CAUSAL_CONTRIBUTION_SUPPORTED."""
    _, validator = _load_validator(REPO_ROOT)

    _assert_accepted(
        validator,
        "in_vivo_causal_with_selective_perturbation",
        _valid_in_vivo_causal_perturbation_record(),
    )

    candidate = copy.deepcopy(_valid_in_vivo_causal_perturbation_record())
    candidate["selective_perturbation_performed"] = False
    _assert_rejected(
        validator,
        "qnb_i06_causal_contribution_without_selective_perturbation",
        candidate,
    )


def test_qnb_i07_replicated_requires_multi_lab() -> None:
    """QNB-I07: exige independent_labs_count >= 2 para phenomenon_status=REPLICATED."""
    _, validator = _load_validator(REPO_ROOT)

    for bad_labs in (0, 1):
        candidate = copy.deepcopy(_valid_replicated_classical_sufficient_record())
        candidate["independent_labs_count"] = bad_labs
        _assert_rejected(
            validator,
            f"qnb_i07_replicated_with_{bad_labs}_labs",
            candidate,
        )

    for bad_single_lab_count in (0, 2):
        candidate = copy.deepcopy(_valid_single_lab_in_vitro_record())
        candidate["independent_labs_count"] = bad_single_lab_count
        _assert_rejected(
            validator,
            f"qnb_i07_single_lab_observed_with_{bad_single_lab_count}_labs",
            candidate,
        )


def test_qnb_i08_epistemic_locks_enforced(tmp_path: Path) -> None:
    """QNB-I08: aplica travas epistêmicas em x-arkhe-contract, em instância e authority_eligible=false."""
    schema, validator = _load_validator(REPO_ROOT)

    # 1. Travas epistêmicas no bloco normativo x-arkhe-contract.
    contract = schema.get("x-arkhe-contract", {})
    for lock_key, expected_val in EXPECTED_EPISTEMIC_CONTRACT_LOCKS.items():
        _fail_if(
            contract.get(lock_key) != expected_val,
            f"FAIL_CLOSED: x-arkhe-contract.{lock_key} esperado={expected_val!r}, "
            f"obtido={contract.get(lock_key)!r}",
        )

    # 2. Mutação em qualquer trava epistêmica da instância ou authority_eligible=true deve falhar.
    instance_mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        ("authority_eligible_true", lambda d: d.__setitem__("authority_eligible", True)),
        (
            "domain_state_frozen",
            lambda d: d["epistemic_locks"].__setitem__("domain_state", "ACTIVE"),
        ),
        (
            "specification_frozen",
            lambda d: d["epistemic_locks"].__setitem__("specification", "FROZEN"),
        ),
        (
            "cognitive_function_baseline_demonstrated",
            lambda d: d["epistemic_locks"].__setitem__(
                "cognitive_function_baseline", "DEMONSTRATED"
            ),
        ),
        (
            "agi_necessity_established",
            lambda d: d["epistemic_locks"].__setitem__("agi_necessity", "ESTABLISHED"),
        ),
        (
            "asi_relevance_established",
            lambda d: d["epistemic_locks"].__setitem__("asi_relevance", "ESTABLISHED"),
        ),
        (
            "implementation_applicable",
            lambda d: d["epistemic_locks"].__setitem__("implementation", "AUTHORIZED"),
        ),
        (
            "architecture_freeze_authorized",
            lambda d: d["epistemic_locks"].__setitem__("architecture_freeze", "AUTHORIZED"),
        ),
        (
            "automatic_axis_promotion_true",
            lambda d: d["epistemic_locks"].__setitem__("automatic_axis_promotion_allowed", True),
        ),
    )
    for label, mutator in instance_mutations:
        candidate = copy.deepcopy(_valid_replicated_classical_sufficient_record())
        mutator(candidate)
        _assert_rejected(validator, f"qnb_i08_{label}", candidate)

    # 3. Adulteração de x-arkhe-contract no arquivo do schema deve falhar fechado no validador.
    tampered_schema = copy.deepcopy(schema)
    tampered_schema["x-arkhe-contract"]["ARCHITECTURE_FREEZE"] = "AUTHORIZED"
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(tampered_schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"x-arkhe-contract\.ARCHITECTURE_FREEZE"):
        validate_aaca_qnb_evidence_contract(tmp_path)


def test_aaca_qnb_boundary_non_duplication_and_provenance_ref_fail_closed(
    tmp_path: Path,
) -> None:
    """Valida composição somente leitura com AOS-PROVENANCE-001, fronteiras e falha ao deletar schema."""
    _, validator = _load_validator(REPO_ROOT)

    negative_vectors: tuple[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]], ...
    ] = (
        (
            "boundary_replaces_arkhe_qgen",
            _valid_single_lab_in_vitro_record,
            lambda d: d["boundary_non_duplication"].__setitem__("replaces_arkhe_qgen", True),
        ),
        (
            "boundary_replaces_arkhe_biomedical_ai",
            _valid_single_lab_in_vitro_record,
            lambda d: d["boundary_non_duplication"].__setitem__(
                "replaces_arkhe_biomedical_ai", True
            ),
        ),
        (
            "boundary_replaces_arkhe_exp_qnp",
            _valid_single_lab_in_vitro_record,
            lambda d: d["boundary_non_duplication"].__setitem__("replaces_arkhe_exp_qnp", True),
        ),
        (
            "boundary_tampered_qgen_loop_id",
            _valid_single_lab_in_vitro_record,
            lambda d: d["boundary_non_duplication"].__setitem__("arkhe_qgen_loop_id", "WRONG-ID"),
        ),
        (
            "boundary_tampered_biomedical_loop_id",
            _valid_single_lab_in_vitro_record,
            lambda d: d["boundary_non_duplication"].__setitem__(
                "arkhe_biomedical_ai_loop_id", "WRONG-ID"
            ),
        ),
        (
            "boundary_tampered_exp_qnp_loop_id",
            _valid_single_lab_in_vitro_record,
            lambda d: d["boundary_non_duplication"].__setitem__(
                "arkhe_exp_qnp_loop_id", "WRONG-ID"
            ),
        ),
        (
            "provenance_v01_allows_self_verification",
            _valid_single_lab_in_vitro_record,
            lambda d: d["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "provenance_v04_integrity_implies_trust",
            _valid_replicated_classical_sufficient_record,
            lambda d: d["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "unknown_additional_property_rejected",
            _valid_replicated_classical_sufficient_record,
            lambda d: d.__setitem__("undeclared_extra_field", "tamper"),
        ),
        (
            "invalid_rfc3339_utc_timestamp_rejected",
            _valid_single_lab_in_vitro_record,
            lambda d: d.__setitem__("recorded_at_utc", "2027-02-30T10:15:00Z"),
        ),
    )

    for label, factory, mutator in negative_vectors:
        candidate = copy.deepcopy(factory())
        mutator(candidate)
        _assert_rejected(validator, label, candidate)

    # Remoção do schema deve falhar imediatamente em modo fail-closed.
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_aaca_qnb_evidence_contract(tmp_path)

    # Remoção do $ref para AOS-PROVENANCE-001.schema.json deve falhar fechado.
    schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    schema["properties"]["provenance"] = {"type": "object", "additionalProperties": False}
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"properties\.provenance\.\$ref"):
        validate_aaca_qnb_evidence_contract(tmp_path)


def test_aaca_qnb_baseline_levels_and_subdomain_id_validation() -> None:
    """Aceita linha de base NOT_TESTED/NOT_PROPOSED com subdomain_id válido e rejeita subdomínio inválido."""
    _, validator = _load_validator(REPO_ROOT)

    baseline_record = _base_qnb_record(
        evidence_id="aaca-qnb-baseline-not-tested-001",
        phenomenon_status="NOT_TESTED",
        mechanism_status="NOT_PROPOSED",
        cognitive_function_status="NOT_PROPOSED",
        experimental_context="IN_SILICO",
        target_claim_context="IN_SILICO",
        observable_signature="resonance_or_oscillation",
        classical_null_model_compared=False,
        selective_perturbation_performed=False,
        independent_labs_count=0,
        summary="Linha de base inicial QNB-01 sem teste experimental nem mecanismo proposto.",
    )
    baseline_record["subdomain_id"] = "QNB-01"
    _assert_accepted(validator, "baseline_not_tested_not_proposed_with_qnb_01", baseline_record)

    invalid_subdomain = copy.deepcopy(baseline_record)
    invalid_subdomain["subdomain_id"] = "QNB-99"
    _assert_rejected(validator, "invalid_subdomain_id_qnb_99", invalid_subdomain)


@pytest.mark.parametrize(
    ("field_name", "suffix"),
    [
        ("evidence_id", "\n"),
        ("artifact_digest", "\n"),
        ("artifact_digest", "\r\n"),
        ("recorded_at_utc", "\n"),
    ],
)
def test_qnb_rejects_trailing_newline_in_id_digest_and_timestamp(
    field_name: str,
    suffix: str,
) -> None:
    """Rejeita fail-closed quebra de linha final em evidence_id, artifact_digest e recorded_at_utc."""
    schema, validator = _load_validator(REPO_ROOT)
    candidate = copy.deepcopy(_valid_single_lab_in_vitro_record())
    candidate[field_name] = f"{candidate[field_name]}{suffix}"

    _assert_rejected(
        validator,
        f"trailing_newline_{field_name}_{suffix!r}",
        candidate,
    )

    # Garante que a trava de schema (`not.pattern`) rejeita mesmo sem FormatChecker explícito.
    provenance_schema = _load_strict_json(REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH)
    registry = Registry().with_resources(
        [
            (EXPECTED_PROVENANCE_REF, Resource.from_contents(provenance_schema)),
            (EXPECTED_SCHEMA_ID, Resource.from_contents(schema)),
        ]
    )
    pattern_only_validator = Draft202012Validator(schema, registry=registry)
    _assert_rejected(
        pattern_only_validator,
        f"trailing_newline_pattern_only_{field_name}_{suffix!r}",
        candidate,
    )


def test_qnb_strict_json_loader_rejects_bom_duplicate_keys_and_non_finite_constants(
    tmp_path: Path,
) -> None:
    """Impõe parser JSON estrito F0.1 no carregamento de schemas (BOM UTF-8, duplicatas, NaN/Infinity)."""
    valid_schema_bytes = (REPO_ROOT / SCHEMA_REL_PATH).read_bytes()
    valid_prov_bytes = (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_bytes()

    def _prepare_repo(subdir: str, schema_bytes: bytes) -> Path:
        root = tmp_path / subdir
        schema_dst = root / SCHEMA_REL_PATH
        prov_dst = root / PROVENANCE_SCHEMA_REL_PATH
        schema_dst.parent.mkdir(parents=True, exist_ok=True)
        schema_dst.write_bytes(schema_bytes)
        prov_dst.write_bytes(valid_prov_bytes)
        return root

    # 1. BOM UTF-8 no início do schema deve falhar fechado.
    bom_root = _prepare_repo("bom", b"\xef\xbb\xbf" + valid_schema_bytes)
    with pytest.raises(ValueError, match="BOM UTF-8 proibido"):
        _load_validator(bom_root)

    # 2. Chave JSON duplicada no schema deve falhar fechado.
    dup_root = _prepare_repo("dup", b'{"$schema": "a", "$schema": "b"}')
    with pytest.raises(ValueError, match="chave JSON duplicada proibida"):
        _load_validator(dup_root)

    # 3. Constantes JSON não finitas (NaN, Infinity, -Infinity) devem falhar fechado.
    for token in ("NaN", "Infinity", "-Infinity"):
        non_finite_root = _prepare_repo(
            f"non_finite_{token.lower().replace('-', 'neg_')}",
            f'{{"invalid_number": {token}}}'.encode(),
        )
        with pytest.raises(ValueError, match="constante JSON não finita proibida"):
            _load_validator(non_finite_root)


def test_aaca_qnb_ci_guard_registered_under_python_o() -> None:
    """Confirma acoplamento explícito da suíte AACA-QNB sob python3 -O em contracts-guard.yml."""
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    _fail_if(
        not workflow_path.is_file(),
        f"FAIL_CLOSED: workflow ausente: {WORKFLOW_REL_PATH.as_posix()}",
    )
    content = workflow_path.read_text(encoding="utf-8")
    expected_cmd = "python3 -O -m pytest tests/test_aaca_qnb_evidence_contract.py -q"
    _fail_if(
        expected_cmd not in content,
        f"FAIL_CLOSED: passo obrigatório ausente em {WORKFLOW_REL_PATH.as_posix()}: {expected_cmd}",
    )
