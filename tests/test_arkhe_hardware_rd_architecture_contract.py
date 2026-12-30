"""Suíte consumidora fail-closed para ARKHE-HARDWARE-R&D-ARCHITECTURE-v0.1 (Fase 0).

Valida o contrato raiz normativo JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json` (descoberto
automaticamente por `.github/workflows/contracts-guard.yml`), garantindo:
- conformidade de meta-schema Draft 2020-12 e fechamento recursivo
  (`additionalProperties: false`);
- travamento por `const` das 10 chaves epistêmicas obrigatórias de Fase 0 em
  `normative_status`, rejeitando qualquer promoção prematura;
- modelo institucional híbrido (`Arkhe Hardware Laboratory`,
  `Arkhe Hardware Research Network`) e regra epistêmica
  `partner_participation_is_independent_validation: false`;
- cobertura integral e fechada de 10 planos (`P1..P10`), 30 módulos (`M01..M30`),
  12 invariantes (`HW-I01..HW-I12`), 15 ameaças (`HW-T01..HW-T15`), 10 trilhas de
  verificação (`VT01..VT10`), 7 estados de maturidade (`H0..H6`) e 6 fases de
  implantação (`Fase 0..Fase 5`);
- fronteiras explícitas `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` para
  `AOS-HW-001.schema.json` e `AOS-PROVENANCE-001.schema.json` e restrição da AACA
  (`SCIENTIFIC_ENGINEERING_OBSERVATION_ONLY`, `aaca_hse_authority: false`,
  `aaca_metrology_certifier: false`).
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json")
AOS_HW_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
AOS_PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json"
)
EXPECTED_AOS_HW_ID = "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json"
EXPECTED_AOS_PROVENANCE_ID = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"

EXPECTED_NORMATIVE_STATUS: dict[str, str] = {
    "Estado": "ARCHITECTURE_DRAFT",
    "INTERNAL_LAB_CAPABILITY": "NOT_ESTABLISHED",
    "EXTERNAL_RESEARCH_NETWORK": "NOT_ESTABLISHED",
    "PARTNERSHIPS": "NOT_ESTABLISHED",
    "FACILITIES": "NOT_INVENTORIED",
    "EQUIPMENT": "NOT_INVENTORIED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PHYSICAL_TESTS": "NOT_AUTHORIZED",
    "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

PREMATURE_PROMOTION_CASES: tuple[tuple[str, str], ...] = (
    ("Estado", "FROZEN"),
    ("INTERNAL_LAB_CAPABILITY", "ESTABLISHED"),
    ("EXTERNAL_RESEARCH_NETWORK", "ESTABLISHED"),
    ("PARTNERSHIPS", "ESTABLISHED"),
    ("FACILITIES", "INVENTORIED"),
    ("EQUIPMENT", "INVENTORIED"),
    ("IMPLEMENTATION", "AUTHORIZED"),
    ("PHYSICAL_TESTS", "AUTHORIZED"),
    ("INDUSTRIAL_VALIDATION", "ESTABLISHED"),
    ("FREEZE", "AUTHORIZED"),
)

EXPECTED_PLANS: tuple[str, ...] = tuple(f"P{idx}" for idx in range(1, 11))
EXPECTED_MODULES: tuple[str, ...] = tuple(f"M{idx:02d}" for idx in range(1, 31))
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"HW-I{idx:02d}" for idx in range(1, 13))
EXPECTED_THREATS: tuple[str, ...] = tuple(f"HW-T{idx:02d}" for idx in range(1, 16))
EXPECTED_VERIFICATION_TRACKS: tuple[str, ...] = tuple(f"VT{idx:02d}" for idx in range(1, 11))
EXPECTED_MATURITY_STATES: tuple[str, ...] = tuple(f"H{idx}" for idx in range(0, 7))
EXPECTED_DEPLOYMENT_PHASES: tuple[str, ...] = tuple(f"Fase {idx}" for idx in range(0, 6))


def _load_root_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o schema raiz de arquitetura de P&D de Hardware em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "contains", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _phase0_reference_payload() -> dict[str, Any]:
    """Constrói o payload de referência completo e válido para Fase 0."""
    return {
        "schema_version": "arkhe.hardware_rd.architecture.v0.1",
        "contract_id": "ARKHE-HARDWARE-R&D-ARCHITECTURE-v0.1",
        "normative_status": dict(EXPECTED_NORMATIVE_STATUS),
        "institutional_model": {
            "internal_unit": "Arkhe Hardware Laboratory",
            "external_network": "Arkhe Hardware Research Network",
            "partner_participation_is_independent_validation": False,
        },
        "plans": [
            {
                "id": plan_id,
                "name": f"Plano Arquitetural {plan_id}",
                "scope": f"Escopo normativo de Fase 0 para {plan_id}.",
            }
            for plan_id in EXPECTED_PLANS
        ],
        "modules": [
            {
                "id": module_id,
                "plan_id": EXPECTED_PLANS[idx % len(EXPECTED_PLANS)],
                "name": f"Módulo de Hardware {module_id}",
                "responsibility": f"Responsabilidade normativa do módulo {module_id} na Fase 0.",
            }
            for idx, module_id in enumerate(EXPECTED_MODULES)
        ],
        "invariants": [
            {
                "id": inv_id,
                "statement": f"Invariante normativo fail-closed {inv_id} da Fase 0.",
                "enforcement_mode": "FAIL_CLOSED_CI",
            }
            for inv_id in EXPECTED_INVARIANTS
        ],
        "threats": [
            {
                "id": threat_id,
                "description": f"Ameaça normativa catalogada {threat_id} em P&D de Hardware.",
                "mitigated_by_invariants": [EXPECTED_INVARIANTS[idx % len(EXPECTED_INVARIANTS)]],
            }
            for idx, threat_id in enumerate(EXPECTED_THREATS)
        ],
        "verification_tracks": [
            {
                "id": track_id,
                "name": f"Trilha de Verificação {track_id}",
                "target_scope": f"Escopo de verificação normativa para {track_id}.",
            }
            for track_id in EXPECTED_VERIFICATION_TRACKS
        ],
        "maturity_states": [
            {
                "id": state_id,
                "label": f"Estado de Maturidade {state_id}",
                "entry_criteria": f"Critérios normativos de entrada para o estado {state_id}.",
            }
            for state_id in EXPECTED_MATURITY_STATES
        ],
        "deployment_phases": [
            {
                "id": phase_id,
                "label": f"Implantação {phase_id}",
                "authorization_gate": f"Portão de autorização fail-closed da {phase_id}.",
            }
            for phase_id in EXPECTED_DEPLOYMENT_PHASES
        ],
        "boundaries": {
            "canonical_schemas_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            "replaces_canonical_aos_schemas": False,
            "canonical_schema_refs": {
                "aos_hw_001": {
                    "schema_path": "docs/contracts/AOS-HW-001.schema.json",
                    "schema_id": EXPECTED_AOS_HW_ID,
                    "access_mode": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
                },
                "aos_provenance_001": {
                    "schema_path": "docs/contracts/AOS-PROVENANCE-001.schema.json",
                    "schema_id": EXPECTED_AOS_PROVENANCE_ID,
                    "access_mode": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
                },
            },
            "aaca_role": "SCIENTIFIC_ENGINEERING_OBSERVATION_ONLY",
            "aaca_hse_authority": False,
            "aaca_metrology_certifier": False,
        },
    }


def _validate_errors(schema: dict[str, Any], payload: dict[str, Any]) -> list[str]:
    """Executa Draft202012Validator e retorna mensagens de erro encontradas."""
    validator = Draft202012Validator(schema)
    return [error.message for error in validator.iter_errors(payload)]


def test_meta_schema_and_phase0_reference_payload() -> None:
    """Valida meta-schema Draft 2020-12, fechamento de objetos e payload de referência Fase 0."""
    schema = _load_root_schema(REPO_ROOT)

    assert schema.get("$schema") == EXPECTED_DRAFT
    assert schema.get("$id") == EXPECTED_SCHEMA_ID
    Draft202012Validator.check_schema(schema)

    closure_errors: list[str] = []
    _check_closed_objects(schema, "$", closure_errors)
    assert not closure_errors, f"Objetos estruturais abertos encontrados: {closure_errors}"

    reference = _phase0_reference_payload()
    errors = _validate_errors(schema, reference)
    assert not errors, f"Payload de referência Fase 0 deveria ser válido: {errors}"


def test_phase0_epistemic_locks_fail_closed() -> None:
    """Teste consumidor obrigatório: rejeita fail-closed qualquer promoção prematura na Fase 0."""
    schema = _load_root_schema(REPO_ROOT)

    normative_props = schema["$defs"]["NormativeStatus"]["properties"]
    for key, expected_const in EXPECTED_NORMATIVE_STATUS.items():
        assert normative_props[key]["const"] == expected_const, (
            f"Chave epistêmica {key} deve estar travada por const={expected_const!r}"
        )

    for key, promoted_value in PREMATURE_PROMOTION_CASES:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate["normative_status"][key] = promoted_value
        errors = _validate_errors(schema, candidate)
        assert errors, (
            f"FAIL_CLOSED: promoção prematura {key}={promoted_value!r} deveria ser rejeitada"
        )

    institutional_negative_cases: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        (
            "partner_participation_as_independent_validation",
            lambda doc: doc["institutional_model"].__setitem__(
                "partner_participation_is_independent_validation", True
            ),
        ),
        (
            "internal_unit_tampered",
            lambda doc: doc["institutional_model"].__setitem__(
                "internal_unit", "External Partner Lab"
            ),
        ),
        (
            "external_network_tampered",
            lambda doc: doc["institutional_model"].__setitem__(
                "external_network", "Unverified Network"
            ),
        ),
        (
            "aaca_hse_authority_true",
            lambda doc: doc["boundaries"].__setitem__("aaca_hse_authority", True),
        ),
        (
            "aaca_metrology_certifier_true",
            lambda doc: doc["boundaries"].__setitem__("aaca_metrology_certifier", True),
        ),
        (
            "aaca_role_elevated_to_hse_authority",
            lambda doc: doc["boundaries"].__setitem__("aaca_role", "HSE_AUTHORITY"),
        ),
        (
            "aaca_role_elevated_to_metrology_certifier",
            lambda doc: doc["boundaries"].__setitem__("aaca_role", "METROLOGY_CERTIFIER"),
        ),
        (
            "canonical_schemas_policy_mutated",
            lambda doc: doc["boundaries"].__setitem__(
                "canonical_schemas_policy", "MUTATION_ALLOWED"
            ),
        ),
        (
            "replaces_canonical_aos_schemas_true",
            lambda doc: doc["boundaries"].__setitem__("replaces_canonical_aos_schemas", True),
        ),
        (
            "aos_hw_001_access_mode_mutated",
            lambda doc: doc["boundaries"]["canonical_schema_refs"]["aos_hw_001"].__setitem__(
                "access_mode", "READ_WRITE"
            ),
        ),
        (
            "aos_provenance_001_access_mode_mutated",
            lambda doc: doc["boundaries"]["canonical_schema_refs"][
                "aos_provenance_001"
            ].__setitem__("access_mode", "READ_WRITE"),
        ),
        (
            "undeclared_root_property_rejected",
            lambda doc: doc.__setitem__("silent_phase_promotion", True),
        ),
        (
            "undeclared_normative_status_key_rejected",
            lambda doc: doc["normative_status"].__setitem__("UNDECLARED_GATE", "AUTHORIZED"),
        ),
    ]

    for label, mutator in institutional_negative_cases:
        candidate = copy.deepcopy(_phase0_reference_payload())
        mutator(candidate)
        errors = _validate_errors(schema, candidate)
        assert errors, f"FAIL_CLOSED: vetor negativo deveria ser rejeitado ({label})"


def test_root_schema_covers_all_invariants_and_threats() -> None:
    """Teste consumidor obrigatório: garante cobertura integral de P1..P10, M01..M30, HW-I01..I12, HW-T01..T15, VT01..VT10, H0..H6 e Fase 0..5."""
    schema = _load_root_schema(REPO_ROOT)
    defs = schema["$defs"]

    assert tuple(defs["PlanId"]["enum"]) == EXPECTED_PLANS
    assert tuple(defs["ModuleId"]["enum"]) == EXPECTED_MODULES
    assert tuple(defs["InvariantId"]["enum"]) == EXPECTED_INVARIANTS
    assert tuple(defs["ThreatId"]["enum"]) == EXPECTED_THREATS
    assert tuple(defs["VerificationTrackId"]["enum"]) == EXPECTED_VERIFICATION_TRACKS
    assert tuple(defs["MaturityStateId"]["enum"]) == EXPECTED_MATURITY_STATES
    assert tuple(defs["DeploymentPhaseId"]["enum"]) == EXPECTED_DEPLOYMENT_PHASES

    # Omissão de qualquer HW-I01..HW-I12 deve falhar fechado (tanto por remoção quanto por substituição duplicada)
    for missing_inv in EXPECTED_INVARIANTS:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate["invariants"] = [
            entry for entry in candidate["invariants"] if entry["id"] != missing_inv
        ]
        assert _validate_errors(schema, candidate), (
            f"FAIL_CLOSED: omissão do invariante {missing_inv} deveria ser rejeitada"
        )

        # Mesmo mantendo 12 itens (duplicando outro ID para mascarar a omissão), deve falhar fechado
        replacement_id = "HW-I02" if missing_inv == "HW-I01" else "HW-I01"
        candidate["invariants"].append(
            {
                "id": replacement_id,
                "statement": f"Duplicata para mascarar ausência de {missing_inv}.",
                "enforcement_mode": "FAIL_CLOSED_CI",
            }
        )
        assert _validate_errors(schema, candidate), (
            f"FAIL_CLOSED: substituição mascarada de {missing_inv} deveria ser rejeitada"
        )

    # Omissão de qualquer HW-T01..HW-T15 deve falhar fechado
    for missing_threat in EXPECTED_THREATS:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate["threats"] = [
            entry for entry in candidate["threats"] if entry["id"] != missing_threat
        ]
        assert _validate_errors(schema, candidate), (
            f"FAIL_CLOSED: omissão da ameaça {missing_threat} deveria ser rejeitada"
        )

        replacement_id = "HW-T02" if missing_threat == "HW-T01" else "HW-T01"
        candidate["threats"].append(
            {
                "id": replacement_id,
                "description": f"Duplicata para mascarar ausência de {missing_threat}.",
                "mitigated_by_invariants": ["HW-I01"],
            }
        )
        assert _validate_errors(schema, candidate), (
            f"FAIL_CLOSED: substituição mascarada de {missing_threat} deveria ser rejeitada"
        )

    # Omissão representativa em planos, módulos, trilhas, estados de maturidade e fases de implantação
    catalog_omission_checks: tuple[tuple[str, str], ...] = (
        ("plans", "P10"),
        ("modules", "M30"),
        ("verification_tracks", "VT10"),
        ("maturity_states", "H6"),
        ("deployment_phases", "Fase 5"),
    )
    for field_name, omitted_id in catalog_omission_checks:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate[field_name] = [
            entry for entry in candidate[field_name] if entry["id"] != omitted_id
        ]
        assert _validate_errors(schema, candidate), (
            f"FAIL_CLOSED: omissão de {omitted_id} em {field_name} deveria ser rejeitada"
        )


def test_canonical_schemas_intact_and_readonly() -> None:
    """Verifica em modo somente leitura que AOS-HW-001 e AOS-PROVENANCE-001 existem intactos e sem mutação."""
    aos_hw_path = REPO_ROOT / AOS_HW_SCHEMA_REL_PATH
    aos_prov_path = REPO_ROOT / AOS_PROVENANCE_SCHEMA_REL_PATH

    assert aos_hw_path.is_file(), f"Schema canônico ausente: {AOS_HW_SCHEMA_REL_PATH.as_posix()}"
    assert aos_prov_path.is_file(), (
        f"Schema canônico ausente: {AOS_PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
    )

    aos_hw_raw = aos_hw_path.read_text(encoding="utf-8")
    aos_prov_raw = aos_prov_path.read_text(encoding="utf-8")

    aos_hw = json.loads(aos_hw_raw)
    aos_prov = json.loads(aos_prov_raw)

    Draft202012Validator.check_schema(aos_hw)
    Draft202012Validator.check_schema(aos_prov)

    assert aos_hw.get("$schema") == EXPECTED_DRAFT
    assert aos_hw.get("$id") == EXPECTED_AOS_HW_ID
    assert aos_hw.get("additionalProperties") is False
    assert aos_hw.get("properties", {}).get("contract_id", {}).get("const") == "AOS-HW-001"

    assert aos_prov.get("$schema") == EXPECTED_DRAFT
    assert aos_prov.get("$id") == EXPECTED_AOS_PROVENANCE_ID
    assert aos_prov.get("additionalProperties") is False
    assert (
        aos_prov.get("properties", {}).get("contract_id", {}).get("const") == "AOS-PROVENANCE-001"
    )

    # Garante que nenhuma mutação ou acoplamento reverso foi introduzido nos schemas canônicos
    for forbidden_token in ("ARKHE-HARDWARE-R&D", "ARKHE-HARDWARE-RD", "HW-I01", "HW-T01"):
        assert forbidden_token not in aos_hw_raw, (
            f"Mutação indevida detectada em AOS-HW-001.schema.json: {forbidden_token}"
        )
        assert forbidden_token not in aos_prov_raw, (
            f"Mutação indevida detectada em AOS-PROVENANCE-001.schema.json: {forbidden_token}"
        )


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Ausência do contrato raiz deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        _load_root_schema(tmp_path)
