"""Suíte consumidora fail-closed para ARKHE-QGEN-DATA-GOVERNANCE-001 (QG-5).

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-QGEN-DATA-GOVERNANCE-001.schema.json` garantindo:
- fechamento recursivo de objetos (`additionalProperties: false`);
- conformidade normativa com NIH GDS Policy e LGPD Art. 11 (Lei nº 13.709/2018);
- aplicação estrita do invariante `QG-I06`;
- trava fail-closed `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`;
- rejeição de payloads com dados genômicos humanos, PII/PHI, campos extras ou datas inválidas.

Verificação local obrigatória (fail-closed, com `jsonschema==4.23.0`):
`uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 python -m pytest tests/test_arkhe_qgen_data_governance_contract.py -v`
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-DATA-GOVERNANCE-001.schema.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-DATA-GOVERNANCE-001.schema.json"
)


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se todo objeto estrutural declara additionalProperties: false."""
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


def _valid_data_governance_payload() -> dict[str, Any]:
    """Retorna payload mínimo válido em conformidade com QG-I06, NIH GDS e LGPD Art. 11."""
    return {
        "schema_version": "arkhe.qgen.data_governance.v0.1",
        "contract_id": "ARKHE-QGEN-DATA-GOVERNANCE-001",
        "record_id": "qgen-dg-2026-0001",
        "dataset_id": "qgen-synthetic-benchmark-v1",
        "dataset_digest": "sha256:" + "a" * 64,
        "data_origin": "SYNTHETIC_IN_SILICO",
        "species_scope": "SYNTHETIC_ONLY",
        "human_genomic_data_status": "NOT_AUTHORIZED",
        "contains_human_genomic_data": False,
        "contains_pii_or_phi": False,
        "reidentification_risk_assessment": {
            "assessed": True,
            "reidentification_prohibited": True,
            "residual_risk_level": "NONE_SYNTHETIC",
            "assessment_method": "synthetic-in-silico-lineage-audit-v1",
        },
        "regulatory_compliance": {
            "lgpd_art_11": {
                "applicable_statute": "LEI_13709_2018_ART_11",
                "sensitive_genetic_data_processing_authorized": False,
                "legal_basis": "NOT_APPLICABLE_NON_HUMAN_OR_SYNTHETIC",
                "dpo_review_required_before_human_scope": True,
                "anonymization_irreversibility_verified": True,
            },
            "nih_gds": {
                "policy_ref": "NIH_GDS_POLICY",
                "access_tier": "OPEN_SYNTHETIC",
                "controlled_access_human_data_permitted": False,
                "irb_or_cep_approval_required_before_human_scope": True,
                "data_use_limitations": [
                    "RESEARCH_BENCHMARK_ONLY",
                    "NO_CLINICAL_OR_DIAGNOSTIC_USE",
                ],
            },
        },
        "governance_invariants": {
            "qg_i06_enforced": True,
            "fail_closed_on_human_data_detection": True,
            "unauthorized_export_blocked": True,
        },
        "retention_policy": {
            "max_retention_days": 365,
            "deletion_verification_required": True,
        },
        "evaluated_at_utc": "2026-12-30T10:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
            "provenance_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
            ),
        },
    }


def _build_validator(schema: dict[str, Any]) -> Any | None:
    """Instancia Draft202012Validator com FormatChecker RFC 3339 quando jsonschema está disponível."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError:
        return None
    from datetime import datetime

    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("timestamp UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return Draft202012Validator(schema, format_checker=checker)


def validate_qgen_data_governance_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-QGEN-DATA-GOVERNANCE-001 em modo fail-closed."""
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
    if contract.get("contract_id") != "ARKHE-QGEN-DATA-GOVERNANCE-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("gate") != "QG-5":
        errors.append("x-arkhe-contract.gate deve ser QG-5")
    if "QG-I06" not in contract.get("invariants", []):
        errors.append("invariante obrigatório QG-I06 ausente em x-arkhe-contract.invariants")

    frameworks = set(contract.get("regulatory_frameworks", []))
    for required_fw in ("NIH_GDS_POLICY", "LGPD_ART_11"):
        if required_fw not in frameworks:
            errors.append(f"marco regulatório obrigatório ausente: {required_fw}")

    prohibitions = contract.get("prohibitions", {})
    if prohibitions.get("HUMAN_GENOMIC_DATA") != "NOT_AUTHORIZED":
        errors.append("proibição HUMAN_GENOMIC_DATA=NOT_AUTHORIZED ausente ou adulterada")

    props = schema.get("properties", {})
    if props.get("human_genomic_data_status", {}).get("const") != "NOT_AUTHORIZED":
        errors.append("properties.human_genomic_data_status.const deve ser NOT_AUTHORIZED")
    if props.get("contains_human_genomic_data", {}).get("const") is not False:
        errors.append("properties.contains_human_genomic_data.const deve ser false")
    if "HUMAN" in props.get("species_scope", {}).get("enum", []):
        errors.append("properties.species_scope.enum não pode autorizar HUMAN")

    defs = schema.get("$defs", {})
    lgpd_props = defs.get("LgpdArt11Compliance", {}).get("properties", {})
    if lgpd_props.get("applicable_statute", {}).get("const") != "LEI_13709_2018_ART_11":
        errors.append("LgpdArt11Compliance.applicable_statute deve fixar LEI_13709_2018_ART_11")
    if lgpd_props.get("sensitive_genetic_data_processing_authorized", {}).get("const") is not False:
        errors.append("LgpdArt11Compliance deve proibir processamento genético sensível humano")

    nih_props = defs.get("NihGdsCompliance", {}).get("properties", {})
    if nih_props.get("policy_ref", {}).get("const") != "NIH_GDS_POLICY":
        errors.append("NihGdsCompliance.policy_ref deve fixar NIH_GDS_POLICY")
    if nih_props.get("controlled_access_human_data_permitted", {}).get("const") is not False:
        errors.append("NihGdsCompliance deve proibir acesso controlado humano")

    gov_props = defs.get("GovernanceInvariants", {}).get("properties", {})
    if gov_props.get("qg_i06_enforced", {}).get("const") is not True:
        errors.append("GovernanceInvariants.qg_i06_enforced deve fixar true")

    validator = _build_validator(schema)
    if validator is None:
        errors.append("dependência obrigatória jsonschema ausente — instale jsonschema==4.23.0")
    else:
        valid_payload = _valid_data_governance_payload()
        errs = list(validator.iter_errors(valid_payload))
        if errs:
            errors.append(f"payload positivo válido rejeitado: {errs[0].message}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de ARKHE-QGEN-DATA-GOVERNANCE-001:\n - {joined}")


def test_qgen_data_governance_contract_fail_closed() -> None:
    """Teste consumidor principal: valida contrato real em docs/contracts/."""
    validate_qgen_data_governance_contract(REPO_ROOT)


def test_qgen_data_governance_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do arquivo de schema deve falhar imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qgen_data_governance_contract(tmp_path)


def test_qgen_data_governance_fails_closed_when_human_guard_weakened(tmp_path: Path) -> None:
    """Enfraquecer HUMAN_GENOMIC_DATA=NOT_AUTHORIZED no schema deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["prohibitions"]["HUMAN_GENOMIC_DATA"] = "AUTHORIZED"
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="HUMAN_GENOMIC_DATA=NOT_AUTHORIZED"):
        validate_qgen_data_governance_contract(tmp_path)


def test_qgen_data_governance_accepts_non_human_reference_payload() -> None:
    """Aceita conjunto público não humano conforme NIH GDS e LGPD Art. 11."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_validator(schema)
    if validator is None:
        pytest.fail(
            "FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente neste ambiente; "
            "execute com `uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 "
            "python -m pytest tests/test_arkhe_qgen_data_governance_contract.py -v`"
        )

    payload = _valid_data_governance_payload()
    payload["data_origin"] = "PUBLIC_NON_HUMAN_REFERENCE"
    payload["species_scope"] = "NON_HUMAN"
    payload["reidentification_risk_assessment"]["residual_risk_level"] = "NONE_NON_HUMAN"
    payload["regulatory_compliance"]["nih_gds"]["access_tier"] = "OPEN_NON_HUMAN_PUBLIC"

    assert list(validator.iter_errors(payload)) == []


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "species_scope_human",
            lambda p: p.__setitem__("species_scope", "HUMAN"),
        ),
        (
            "human_genomic_data_authorized",
            lambda p: p.__setitem__("human_genomic_data_status", "AUTHORIZED"),
        ),
        (
            "contains_human_genomic_data_true",
            lambda p: p.__setitem__("contains_human_genomic_data", True),
        ),
        (
            "contains_pii_or_phi_true",
            lambda p: p.__setitem__("contains_pii_or_phi", True),
        ),
        (
            "lgpd_art11_genetic_processing_true",
            lambda p: p["regulatory_compliance"]["lgpd_art_11"].__setitem__(
                "sensitive_genetic_data_processing_authorized", True
            ),
        ),
        (
            "nih_gds_controlled_access_human_true",
            lambda p: p["regulatory_compliance"]["nih_gds"].__setitem__(
                "controlled_access_human_data_permitted", True
            ),
        ),
        (
            "qg_i06_not_enforced",
            lambda p: p["governance_invariants"].__setitem__("qg_i06_enforced", False),
        ),
        (
            "unknown_extra_property",
            lambda p: p.__setitem__("unexpected_field", "tamper"),
        ),
        (
            "invalid_utc_timestamp",
            lambda p: p.__setitem__("evaluated_at_utc", "2026-13-45T99:99:99Z"),
        ),
        (
            "duplicate_data_use_limitations",
            lambda p: p["regulatory_compliance"]["nih_gds"].__setitem__(
                "data_use_limitations", ["DUP_RULE", "DUP_RULE"]
            ),
        ),
    ],
)
def test_qgen_data_governance_rejects_invalid_payloads(
    label: str,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed qualquer violação de QG-I06, NIH GDS ou LGPD Art. 11."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_validator(schema)
    if validator is None:
        pytest.fail(
            "FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente neste ambiente; "
            "execute com `uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 "
            "python -m pytest tests/test_arkhe_qgen_data_governance_contract.py -v`"
        )

    payload = copy.deepcopy(_valid_data_governance_payload())
    mutator(payload)
    errors = list(validator.iter_errors(payload))
    assert errors, f"payload negativo deveria ser rejeitado pelo schema ({label})"


def test_qgen_data_governance_fails_closed_when_jsonschema_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ausência de jsonschema deve falhar fechado (pytest.fail), nunca pular (pytest.skip)."""
    monkeypatch.setattr(
        sys.modules[__name__],
        "_build_validator",
        lambda _schema: None,
    )

    with pytest.raises(BaseException) as positive_exc:
        test_qgen_data_governance_accepts_non_human_reference_payload()
    if not isinstance(positive_exc.value, pytest.fail.Exception):
        pytest.fail(
            f"esperado pytest.fail.Exception (fail-closed), obtido {type(positive_exc.value).__name__}"
        )

    with pytest.raises(BaseException) as negative_exc:
        test_qgen_data_governance_rejects_invalid_payloads(
            "species_scope_human",
            lambda p: p.__setitem__("species_scope", "HUMAN"),
        )
    if not isinstance(negative_exc.value, pytest.fail.Exception):
        pytest.fail(
            f"esperado pytest.fail.Exception (fail-closed), obtido {type(negative_exc.value).__name__}"
        )


@pytest.mark.parametrize("suffix", ["\n", "\r\n"])
@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "dataset_digest_sha256",
            lambda p, s: p.__setitem__("dataset_digest", "sha256:" + "a" * 64 + s),
        ),
        (
            "dataset_digest_blake3",
            lambda p, s: p.__setitem__("dataset_digest", "blake3:" + "b" * 64 + s),
        ),
        (
            "evaluated_at_utc",
            lambda p, s: p.__setitem__("evaluated_at_utc", "2026-12-30T10:00:00Z" + s),
        ),
    ],
)
def test_qgen_data_governance_schema_rejects_trailing_newlines(
    label: str,
    mutator: Any,
    suffix: str,
) -> None:
    """Rejeita \\n e \\r\\n finais diretamente em Draft202012Validator sem format_checker."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        pytest.fail("FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente")

    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    payload = copy.deepcopy(_valid_data_governance_payload())
    mutator(payload, suffix)
    errors = list(validator.iter_errors(payload))
    if not errors:
        pytest.fail(f"FAIL_CLOSED: bypass por quebra de linha final ({suffix!r}) aceito em {label}")
