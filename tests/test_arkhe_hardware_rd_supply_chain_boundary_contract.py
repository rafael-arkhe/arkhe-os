"""Suíte consumidora fail-closed para ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json`
executado automaticamente por `.github/workflows/contracts-guard.yml`, garantindo:
- preservação byte-a-byte (read-only) de `docs/contracts/AOS-HW-001.schema.json`;
- travas de Fase 0 (`FACILITIES=NOT_INVENTORIED`, `EQUIPMENT=NOT_INVENTORIED`,
  `PARTNERSHIPS=NOT_ESTABLISHED`, `EXTERNAL_RESEARCH_NETWORK=NOT_ESTABLISHED`);
- fronteira estrita `os_layer_only=true` e `arkhe_os_absorbs_physical_lab_rd=false`;
- requisitos mínimos de cadeia de suprimentos `P7` (qualificação de fornecedores,
  rastreabilidade de lotes/componentes e não-delegação de evidência a parceiros externos);
- fechamento recursivo `additionalProperties: false` contra campos desconhecidos.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
BOUNDARY_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json"
)
AOS_HW_001_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
CONTRACTS_GUARD_WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_AOS_HW_001_SHA256 = "024ac415e3e76804bff12f1b6f026dc24a4f8ed50268e9eb46453f031543b1a7"
EXPECTED_AOS_HW_001_ID = "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json"


def _load_json(rel_path: Path) -> dict[str, Any]:
    path = REPO_ROOT / rel_path
    assert path.is_file(), f"FAIL_CLOSED: artefato normativo ausente: {rel_path}"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"FAIL_CLOSED: raiz JSON inválida em {rel_path}"
    return data


def _sha256_file(rel_path: Path) -> str:
    path = REPO_ROOT / rel_path
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assert_recursive_closed_objects(node: Any, path: str = "$") -> None:
    """Exige `additionalProperties: false` em todo subschema declarativo de objeto."""
    if not isinstance(node, dict):
        return
    if node.get("type") == "object":
        assert node.get("additionalProperties") is False, (
            f"FAIL_CLOSED: objeto sem additionalProperties=false em {path}"
        )
    for key, value in node.items():
        if key in {"properties", "$defs", "definitions"} and isinstance(value, dict):
            for prop_name, prop_schema in value.items():
                _assert_recursive_closed_objects(prop_schema, f"{path}.{key}.{prop_name}")
        elif key in {"items"} and isinstance(value, dict):
            _assert_recursive_closed_objects(value, f"{path}.{key}")


def _valid_phase0_instance() -> dict[str, Any]:
    """Constrói uma instância canônica válida de Fase 0 para testes positivos e mutações."""
    return {
        "schema_version": "arkhe.hardware_rd.supply_chain_boundary.v0.1",
        "contract_id": "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1",
        "architecture_ref": "ARKHE-HARDWARE-R&D-ARCHITECTURE-v0.1",
        "epistemic_status": "SPECIFIED_DRAFT",
        "authority_eligible": False,
        "phase": "PHASE_0",
        "hardware_readiness_stage": "H0",
        "phase0_inventory_locks": {
            "FACILITIES": "NOT_INVENTORIED",
            "EQUIPMENT": "NOT_INVENTORIED",
            "PARTNERSHIPS": "NOT_ESTABLISHED",
            "EXTERNAL_RESEARCH_NETWORK": "NOT_ESTABLISHED",
        },
        "operational_domains": {
            "arkhe_hardware_lab": {
                "scope": "PHYSICAL_HARDWARE_RD_AND_BENCH_VERIFICATION",
                "owns_physical_rd": True,
                "phase0_operational_state": "NOT_INVENTORIED",
            },
            "external_research_network": {
                "scope": "COLLABORATIVE_NON_AUTHORITATIVE_RESEARCH",
                "phase0_operational_state": "NOT_ESTABLISHED",
                "may_issue_authoritative_readiness_verdict": False,
            },
            "arkhe_os": {
                "scope": "OS_HARDWARE_ABSTRACTION_AND_DISCOVERY_ONLY",
                "os_layer_only": True,
                "owns_physical_rd": False,
            },
        },
        "aos_hw_001_boundary": {
            "target_contract_id": "AOS-HW-001",
            "target_schema_path": "docs/contracts/AOS-HW-001.schema.json",
            "target_schema_id": EXPECTED_AOS_HW_001_ID,
            "target_schema_version": "aos.hw.inventory.v1",
            "target_reference_profile": "AOS-HW-REF-001",
            "target_schema_sha256": EXPECTED_AOS_HW_001_SHA256,
            "access_mode": "READ_ONLY",
            "mutation_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            "os_layer_only": True,
            "arkhe_os_absorbs_physical_lab_rd": False,
        },
        "supply_chain_p7": {
            "pillar_id": "P7",
            "supplier_qualification": {
                "default_status_phase0": "NOT_QUALIFIED",
                "reject_unqualified_suppliers": True,
                "required_checks": [
                    "LEGAL_ENTITY_AND_ORIGIN_VERIFICATION",
                    "SANCTIONS_AND_EXPORT_CONTROL_SCREENING",
                    "QUALITY_AND_ANTI_COUNTERFEIT_AUDIT",
                    "CONFLICT_MINERALS_AND_CHAIN_OF_CUSTODY_REVIEW",
                ],
                "sanctions_and_origin_screening_required": True,
            },
            "lot_component_traceability": {
                "lot_and_serial_tracking_required": True,
                "chain_of_custody_required": True,
                "bom_and_certificate_sha256_required": True,
                "incoming_inspection_record_required": True,
                "quarantine_on_unverified_lot": True,
            },
            "external_partner_evidence_non_delegation": {
                "delegation_permitted": False,
                "external_partner_may_authoritatively_certify": False,
                "independent_internal_verification_required": True,
                "external_reports_classification": "NON_AUTHORITATIVE_INPUT_ONLY",
                "fail_closed_on_unverified_external_claim": True,
            },
        },
    }


def _validator() -> Draft202012Validator:
    schema = _load_json(BOUNDARY_SCHEMA_REL_PATH)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def test_enforces_aos_hw_001_readonly_boundary_and_phase0_inventory_locks() -> None:
    """Teste consumidor principal: valida fronteira read-only AOS-HW-001 e travas Fase 0."""
    boundary_schema = _load_json(BOUNDARY_SCHEMA_REL_PATH)
    aos_hw_schema = _load_json(AOS_HW_001_REL_PATH)

    assert boundary_schema["$schema"] == EXPECTED_DRAFT
    Draft202012Validator.check_schema(boundary_schema)
    _assert_recursive_closed_objects(boundary_schema)

    # 1. Garante que AOS-HW-001.schema.json não sofreu mutação (read-only estrito).
    actual_sha256 = _sha256_file(AOS_HW_001_REL_PATH)
    assert actual_sha256 == EXPECTED_AOS_HW_001_SHA256, (
        "FAIL_CLOSED: docs/contracts/AOS-HW-001.schema.json foi alterado; "
        f"esperado {EXPECTED_AOS_HW_001_SHA256}, obtido {actual_sha256}"
    )
    assert aos_hw_schema["$id"] == EXPECTED_AOS_HW_001_ID
    assert aos_hw_schema["properties"]["contract_id"]["const"] == "AOS-HW-001"
    assert aos_hw_schema["properties"]["schema_version"]["const"] == "aos.hw.inventory.v1"
    assert aos_hw_schema["properties"]["hardware_profile_id"]["enum"] == ["AOS-HW-REF-001"]
    assert aos_hw_schema["properties"]["substrate"]["const"] == "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
    assert aos_hw_schema["additionalProperties"] is False

    # 2. Metadados do contrato refletem o SHA-256 exato e as 4 travas Fase 0.
    meta = boundary_schema["x-arkhe-contract"]
    assert meta["epistemic_status"] == "SPECIFIED_DRAFT"
    assert meta["authority_eligible"] is False
    assert meta["phase0_locks"] == {
        "FACILITIES": "NOT_INVENTORIED",
        "EQUIPMENT": "NOT_INVENTORIED",
        "PARTNERSHIPS": "NOT_ESTABLISHED",
        "EXTERNAL_RESEARCH_NETWORK": "NOT_ESTABLISHED",
    }
    assert meta["immutable_contract_refs"]["AOS-HW-001"]["sha256"] == actual_sha256

    # 3. Instância canônica Fase 0 passa com zero erros.
    validator = Draft202012Validator(boundary_schema)
    errors = list(validator.iter_errors(_valid_phase0_instance()))
    assert not errors, f"Instância Fase 0 canônica falhou na validação: {errors}"


@pytest.mark.parametrize(
    ("section", "field", "bad_value"),
    [
        ("aos_hw_001_boundary", "arkhe_os_absorbs_physical_lab_rd", True),
        ("aos_hw_001_boundary", "os_layer_only", False),
        ("aos_hw_001_boundary", "access_mode", "READ_WRITE"),
        ("aos_hw_001_boundary", "mutation_policy", "ALLOW_SCHEMA_MUTATION"),
        ("aos_hw_001_boundary", "target_schema_sha256", "0" * 64),
    ],
)
def test_rejects_physical_rd_absorption_or_mutation_of_aos_hw_001(
    section: str, field: str, bad_value: Any
) -> None:
    """Rejeita qualquer tentativa de atribuir P&D físico ao Arkhe-OS ou mutar AOS-HW-001."""
    payload = _valid_phase0_instance()
    payload[section][field] = bad_value
    errors = list(_validator().iter_errors(payload))
    assert errors, f"FAIL_CLOSED: mutação inválida aceita em {section}.{field}={bad_value!r}"


def test_rejects_arkhe_os_domain_owning_physical_rd() -> None:
    """Rejeita declaração de que o domínio Arkhe-OS possui P&D físico."""
    for field, bad_value in (("owns_physical_rd", True), ("os_layer_only", False)):
        payload = _valid_phase0_instance()
        payload["operational_domains"]["arkhe_os"][field] = bad_value
        errors = list(_validator().iter_errors(payload))
        assert errors, f"FAIL_CLOSED: operational_domains.arkhe_os.{field}={bad_value!r} aceito"


@pytest.mark.parametrize(
    ("lock_key", "bad_value"),
    [
        ("FACILITIES", "ESTABLISHED"),
        ("FACILITIES", "INVENTORIED"),
        ("EQUIPMENT", "ESTABLISHED"),
        ("EQUIPMENT", "INVENTORIED"),
        ("PARTNERSHIPS", "ESTABLISHED"),
        ("PARTNERSHIPS", "ACTIVE"),
        ("EXTERNAL_RESEARCH_NETWORK", "ESTABLISHED"),
        ("EXTERNAL_RESEARCH_NETWORK", "ACTIVE"),
    ],
)
def test_rejects_established_or_inventoried_phase0_locks(lock_key: str, bad_value: str) -> None:
    """Rejeita declaração de FACILITIES/EQUIPMENT/PARTNERSHIPS/EXTERNAL_RESEARCH_NETWORK ativos em Fase 0."""
    payload = _valid_phase0_instance()
    payload["phase0_inventory_locks"][lock_key] = bad_value
    errors = list(_validator().iter_errors(payload))
    assert errors, f"FAIL_CLOSED: trava Fase 0 violada ({lock_key}={bad_value!r}) foi aceita"


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("hardware_readiness_stage", "H1"),
        ("hardware_readiness_stage", "H6"),
        ("authority_eligible", True),
        ("epistemic_status", "VERIFIED_IN_SCOPE"),
        ("phase", "PHASE_1"),
    ],
)
def test_rejects_premature_stage_or_epistemic_promotion(field: str, bad_value: Any) -> None:
    """Rejeita promoção prematura de estágio H1–H6, autoridade ou status epistêmico."""
    payload = _valid_phase0_instance()
    payload[field] = bad_value
    errors = list(_validator().iter_errors(payload))
    assert errors, f"FAIL_CLOSED: promoção indevida aceita em {field}={bad_value!r}"


@pytest.mark.parametrize(
    ("subsection", "field", "bad_value"),
    [
        ("supplier_qualification", "default_status_phase0", "QUALIFIED"),
        ("supplier_qualification", "reject_unqualified_suppliers", False),
        ("supplier_qualification", "sanctions_and_origin_screening_required", False),
        (
            "supplier_qualification",
            "required_checks",
            ["LEGAL_ENTITY_AND_ORIGIN_VERIFICATION"],
        ),
        ("lot_component_traceability", "lot_and_serial_tracking_required", False),
        ("lot_component_traceability", "chain_of_custody_required", False),
        ("lot_component_traceability", "bom_and_certificate_sha256_required", False),
        ("lot_component_traceability", "incoming_inspection_record_required", False),
        ("lot_component_traceability", "quarantine_on_unverified_lot", False),
        ("external_partner_evidence_non_delegation", "delegation_permitted", True),
        (
            "external_partner_evidence_non_delegation",
            "external_partner_may_authoritatively_certify",
            True,
        ),
        (
            "external_partner_evidence_non_delegation",
            "independent_internal_verification_required",
            False,
        ),
        (
            "external_partner_evidence_non_delegation",
            "external_reports_classification",
            "AUTHORITATIVE_CERTIFICATION",
        ),
        (
            "external_partner_evidence_non_delegation",
            "fail_closed_on_unverified_external_claim",
            False,
        ),
    ],
)
def test_rejects_p7_supply_chain_and_evidence_delegation_weakening(
    subsection: str, field: str, bad_value: Any
) -> None:
    """Rejeita enfraquecimento de P7 (qualificação, rastreabilidade ou não-delegação)."""
    payload = _valid_phase0_instance()
    payload["supply_chain_p7"][subsection][field] = bad_value
    errors = list(_validator().iter_errors(payload))
    assert errors, (
        f"FAIL_CLOSED: enfraquecimento P7 aceito em "
        f"supply_chain_p7.{subsection}.{field}={bad_value!r}"
    )


def test_rejects_unknown_additional_properties() -> None:
    """Garante comportamento fail-closed para propriedades desconhecidas na raiz e subobjetos."""
    validator = _validator()

    root_extra = _valid_phase0_instance()
    root_extra["undocumented_lab_claim"] = True
    assert list(validator.iter_errors(root_extra))

    nested_extra = copy.deepcopy(_valid_phase0_instance())
    nested_extra["aos_hw_001_boundary"]["extra_mutation_hook"] = "forbidden"
    assert list(validator.iter_errors(nested_extra))


def test_contracts_guard_workflow_executes_this_suite() -> None:
    """Confirma que .github/workflows/contracts-guard.yml cobre esta suíte de contrato."""
    workflow_text = (REPO_ROOT / CONTRACTS_GUARD_WORKFLOW_REL_PATH).read_text(encoding="utf-8")
    assert "test_*contract*.py" in workflow_text
    assert Path(__file__).name.startswith("test_")
    assert "contract" in Path(__file__).name
