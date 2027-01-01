"""Suíte consumidora fail-closed para ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.

Valida o contrato normativo JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json` (executado por
`.github/workflows/contracts-guard.yml`), garantindo:
- cobertura exata dos 5 domínios científico-tecnológicos (`H01–H05`), dos 7 estados de
  maturidade (`H0 RESEARCH` até `H6 INDUSTRIALLY_VALIDATED`), das 6 fases de implantação
  (`Fase 0` até `Fase 5`) e das 10 trilhas de verificação (`VT01–VT10`) por domínio;
- separação fail-closed entre pesquisa computacional/simulada (alinhada à disciplina VVUQ de
  `arkhe-chain/python/reality_compiler/ir_contracts.py`), ensaio físico/metrológico
  independente e validação industrial;
- rejeição fail-closed de promoção direta `H0 → H4/H5/H6` baseada apenas em simulação
  computacional ou sem evidência metrológica independente, bem como rejeição em `Fase 0` de
  qualquer transição que exija `PHYSICAL_TESTS` ou `INDUSTRIAL_VALIDATION`;
- presença obrigatória e imutável das declarações de não-duplicação frente aos loops irmãos
  (`DSqVlhPf-uU`, `jAXBUDt-oNI`, `3GLRNV1z9q4`, `yCnepnbMC1c`, `hsLTY1YMqeM`, `m63xFJ767Fo`).
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:  # pragma: no cover - fallback stdlib quando jsonschema não está instalado
    Draft202012Validator = None  # type: ignore[assignment]
    FormatChecker = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
)
EXPECTED_DOMAINS: dict[str, str] = {
    "H01": "Computing Hardware",
    "H02": "Battery & Energy Storage",
    "H03": "Photovoltaics & Solar Energy",
    "H04": "Electronic Systems",
    "H05": "Advanced Materials & Manufacturing",
}
EXPECTED_MATURITY_STATES: tuple[str, ...] = (
    "H0_RESEARCH",
    "H1_THEORETICAL_MODEL",
    "H2_COMPUTATIONAL_SIMULATION",
    "H3_LAB_PROTOTYPE",
    "H4_INDEPENDENT_METROLOGY",
    "H5_PILOT_QUALIFICATION",
    "H6_INDUSTRIALLY_VALIDATED",
)
EXPECTED_PHASES: tuple[str, ...] = (
    "FASE_0",
    "FASE_1",
    "FASE_2",
    "FASE_3",
    "FASE_4",
    "FASE_5",
)
EXPECTED_VERIFICATION_TRACKS: tuple[str, ...] = (
    "VT01_SPECIFICATION_AND_BOUNDARY_AUDIT",
    "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
    "VT03_NUMERICAL_VVUQ_CONVERGENCE",
    "VT04_PROVENANCE_AND_REPRODUCIBILITY",
    "VT05_BENCH_PROTOTYPE_CHARACTERIZATION",
    "VT06_INDEPENDENT_ACCREDITED_METROLOGY",
    "VT07_ENVIRONMENTAL_AND_RELIABILITY_STRESS",
    "VT08_SAFETY_CONTAINMENT_AND_FAILURE_MODES",
    "VT09_PILOT_LOT_YIELD_AND_PROCESS_CONTROL",
    "VT10_INDUSTRIAL_STANDARDS_AND_SUPPLY_AUDIT",
)
EXPECTED_SIBLING_LOOPS: dict[str, str] = {
    "experimental_physics_nanophotonics_loop_id": "DSqVlhPf-uU",
    "emw_thz_materials_loop_id": "jAXBUDt-oNI",
    "photonics_cpo_ietf_loop_id": "3GLRNV1z9q4",
    "reality_compiler_loop_id": "yCnepnbMC1c",
    "robotics_primary_loop_id": "hsLTY1YMqeM",
    "robotics_secondary_loop_id": "m63xFJ767Fo",
}


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _json_equal(left: Any, right: Any) -> bool:
    """Compara valores JSON preservando distinção estrita entre bool e int/float."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_json_equal(left[k], right[k]) for k in left)
    return bool(left == right)


def _matches_json_type(value: Any, expected_type: str) -> bool:
    """Valida o tipo primitivo JSON Schema excluindo bool de integer/number."""
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def _resolve_json_pointer(root_schema: dict[str, Any], pointer: str) -> dict[str, Any]:
    """Resolve ponteiro JSON local (`#/$defs/...`) em modo fail-closed."""
    if not pointer.startswith("#/"):
        raise ValueError(f"FAIL_CLOSED: ponteiro JSON não suportado: {pointer!r}")
    current: Any = root_schema
    for raw_part in pointer[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"FAIL_CLOSED: referência local inexistente: {pointer!r}")
        current = current[part]
    if not isinstance(current, dict):
        raise ValueError(f"FAIL_CLOSED: alvo de referência não é objeto de schema: {pointer!r}")
    return current


def _check_strict_rfc3339_utc(value: str) -> bool:
    """Valida timestamp RFC 3339 UTC estrito."""
    if not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _evaluate_schema_stdlib(
    instance: Any,
    subschema: dict[str, Any],
    *,
    root_schema: dict[str, Any],
    path: str = "$",
) -> list[str]:
    """Avaliador JSON Schema Draft 2020-12 em Python stdlib (fail-closed)."""
    errors: list[str] = []

    if "$ref" in subschema:
        ref = subschema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return [f"{path}: $ref não suportado: {ref!r}"]
        target = _resolve_json_pointer(root_schema, ref)
        errors.extend(_evaluate_schema_stdlib(instance, target, root_schema=root_schema, path=path))

    if "type" in subschema:
        expected = subschema["type"]
        allowed_types = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_json_type(instance, t) for t in allowed_types):
            errors.append(
                f"{path}: tipo inválido (esperado {expected!r}, obtido {type(instance).__name__})"
            )
            return errors

    if "const" in subschema and not _json_equal(instance, subschema["const"]):
        errors.append(
            f"{path}: valor divergente de const {subschema['const']!r} (obtido {instance!r})"
        )

    if "enum" in subschema:
        if not any(_json_equal(instance, candidate) for candidate in subschema["enum"]):
            errors.append(
                f"{path}: valor {instance!r} fora do enum permitido {subschema['enum']!r}"
            )

    if isinstance(instance, str):
        if "minLength" in subschema and len(instance) < subschema["minLength"]:
            errors.append(f"{path}: comprimento menor que minLength={subschema['minLength']}")
        if "maxLength" in subschema and len(instance) > subschema["maxLength"]:
            errors.append(f"{path}: comprimento maior que maxLength={subschema['maxLength']}")
        if "pattern" in subschema and re.search(subschema["pattern"], instance) is None:
            errors.append(
                f"{path}: string {instance!r} não satisfaz pattern {subschema['pattern']!r}"
            )
        if subschema.get("format") == "date-time" and not _check_strict_rfc3339_utc(instance):
            errors.append(f"{path}: timestamp RFC 3339 UTC inválido: {instance!r}")

    if isinstance(instance, list):
        if "minItems" in subschema and len(instance) < subschema["minItems"]:
            errors.append(f"{path}: lista com menos itens que minItems={subschema['minItems']}")
        if "maxItems" in subschema and len(instance) > subschema["maxItems"]:
            errors.append(f"{path}: lista com mais itens que maxItems={subschema['maxItems']}")
        if subschema.get("uniqueItems") is True:
            seen: list[Any] = []
            for item in instance:
                if any(_json_equal(item, prev) for prev in seen):
                    errors.append(f"{path}: lista viola uniqueItems com item duplicado {item!r}")
                    break
                seen.append(item)
        if "items" in subschema and isinstance(subschema["items"], dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    _evaluate_schema_stdlib(
                        item,
                        subschema["items"],
                        root_schema=root_schema,
                        path=f"{path}[{idx}]",
                    )
                )
        if "contains" in subschema and isinstance(subschema["contains"], dict):
            matched = any(
                not _evaluate_schema_stdlib(
                    item,
                    subschema["contains"],
                    root_schema=root_schema,
                    path=f"{path}[{idx}]",
                )
                for idx, item in enumerate(instance)
            )
            if not matched:
                errors.append(f"{path}: lista não contém item compatível com contains")

    if isinstance(instance, dict):
        for req_key in subschema.get("required", []):
            if req_key not in instance:
                errors.append(f"{path}: propriedade obrigatória ausente: {req_key!r}")

        declared_props = subschema.get("properties", {})
        if subschema.get("additionalProperties") is False:
            for key in instance:
                if key not in declared_props:
                    errors.append(f"{path}: propriedade adicional proibida: {key!r}")

        for key, prop_schema in declared_props.items():
            if key in instance and isinstance(prop_schema, dict):
                errors.extend(
                    _evaluate_schema_stdlib(
                        instance[key],
                        prop_schema,
                        root_schema=root_schema,
                        path=f"{path}.{key}",
                    )
                )

    if "allOf" in subschema:
        for branch in subschema["allOf"]:
            errors.extend(
                _evaluate_schema_stdlib(instance, branch, root_schema=root_schema, path=path)
            )

    if "if" in subschema:
        cond_errors = _evaluate_schema_stdlib(
            instance, subschema["if"], root_schema=root_schema, path=path
        )
        if not cond_errors:
            if "then" in subschema:
                errors.extend(
                    _evaluate_schema_stdlib(
                        instance, subschema["then"], root_schema=root_schema, path=path
                    )
                )
        elif "else" in subschema:
            errors.extend(
                _evaluate_schema_stdlib(
                    instance, subschema["else"], root_schema=root_schema, path=path
                )
            )

    return errors


def validate_record(schema: dict[str, Any], instance: dict[str, Any]) -> list[str]:
    """Valida instância usando jsonschema Draft 2020-12 (quando disponível) e stdlib."""
    stdlib_errors = _evaluate_schema_stdlib(instance, schema, root_schema=schema)
    if Draft202012Validator is not None and FormatChecker is not None:
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        js_errors = [err.message for err in validator.iter_errors(instance)]
        _require(
            bool(stdlib_errors) == bool(js_errors),
            f"Divergência entre avaliador stdlib e jsonschema: "
            f"stdlib={stdlib_errors!r}, jsonschema={js_errors!r}",
        )
        return js_errors
    return stdlib_errors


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


def _load_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o contrato JSON Schema em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)
    return schema


def _base_record(
    *,
    domain_id: str = "H01",
    deployment_phase: str = "FASE_0",
    from_maturity_state: str = "H0_RESEARCH",
    to_maturity_state: str = "H1_THEORETICAL_MODEL",
    data_origin: str = "theoretical",
    epistemic_category: str = "MODEL",
    physical_evidence_accredited: bool = False,
    independent_metrology_verified: bool = False,
    industrial_validation_verified: bool = False,
    evidence_gates_satisfied: list[str] | None = None,
    verification_tracks: list[str] | None = None,
) -> dict[str, Any]:
    """Constrói um registro normativo base para avaliação contra o schema."""
    return {
        "schema_version": "arkhe.hardware_rd.domains_maturity.v0.1",
        "contract_id": "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1",
        "record_id": f"hrd-{domain_id.lower()}-{from_maturity_state.lower()}-to-{to_maturity_state.lower()}",
        "domain_id": domain_id,
        "deployment_phase": deployment_phase,
        "from_maturity_state": from_maturity_state,
        "to_maturity_state": to_maturity_state,
        "authority_eligible": False,
        "self_verification_allowed": False,
        "data_origin": data_origin,
        "epistemic_category": epistemic_category,
        "physical_evidence_accredited": physical_evidence_accredited,
        "independent_metrology_verified": independent_metrology_verified,
        "industrial_validation_verified": industrial_validation_verified,
        "evidence_gates_satisfied": (
            evidence_gates_satisfied
            if evidence_gates_satisfied is not None
            else ["LITERATURE_REVIEW", "DIMENSIONAL_CONSISTENCY"]
        ),
        "verification_tracks": (
            verification_tracks
            if verification_tracks is not None
            else [
                "VT01_SPECIFICATION_AND_BOUNDARY_AUDIT",
                "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
            ]
        ),
        "vvuq_discipline": {
            "specification_id": "REALITY-COMPILER-ARCHITECTURE-v0.1-draft",
            "canonical_contract_path": "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py",
            "reality_ir_extension": "RealityIR.Physical",
            "uncertainty_quantified": True,
            "approximations_declared": True,
        },
        "boundary_non_duplication": {
            "experimental_physics_nanophotonics_loop_id": "DSqVlhPf-uU",
            "replaces_experimental_physics_nanophotonics": False,
            "emw_thz_materials_loop_id": "jAXBUDt-oNI",
            "replaces_emw_thz_materials": False,
            "photonics_cpo_ietf_loop_id": "3GLRNV1z9q4",
            "replaces_photonics_cpo_ietf": False,
            "reality_compiler_loop_id": "yCnepnbMC1c",
            "replaces_reality_compiler": False,
            "robotics_primary_loop_id": "hsLTY1YMqeM",
            "replaces_robotics_primary": False,
            "robotics_secondary_loop_id": "m63xFJ767Fo",
            "replaces_robotics_secondary": False,
        },
        "artifact_digest": "sha256:" + "a" * 64,
        "summary": "Avaliação normativa de transição na matriz H01–H05 / H0–H6.",
        "recorded_at_utc": "2026-12-30T12:00:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
        },
    }


def test_exact_coverage_of_domains_maturity_states_phases_and_tracks() -> None:
    """Verifica cobertura exata de H01–H05, H0–H6, Fase 0–5 e 10 trilhas por domínio."""
    schema = _load_schema()

    _require(
        schema["$schema"] == EXPECTED_DRAFT,
        'Falha de asserção de contrato: schema["$schema"] == EXPECTED_DRAFT',
    )
    _require(
        schema["$id"] == EXPECTED_SCHEMA_ID,
        'Falha de asserção de contrato: schema["$id"] == EXPECTED_SCHEMA_ID',
    )

    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    _require(not closed_errors, f"Objetos abertos encontrados no schema: {closed_errors}")

    defs = schema["$defs"]
    _require(
        tuple(defs["HardwareRdDomainId"]["enum"]) == tuple(EXPECTED_DOMAINS.keys()),
        'Falha de asserção de contrato: tuple(defs["HardwareRdDomainId"]["enum"]) == tuple(EXPECTED_DOMAINS.keys())',
    )
    _require(
        tuple(defs["MaturityStateId"]["enum"]) == EXPECTED_MATURITY_STATES,
        'Falha de asserção de contrato: tuple(defs["MaturityStateId"]["enum"]) == EXPECTED_MATURITY_STATES',
    )
    _require(
        tuple(defs["DeploymentPhaseId"]["enum"]) == EXPECTED_PHASES,
        'Falha de asserção de contrato: tuple(defs["DeploymentPhaseId"]["enum"]) == EXPECTED_PHASES',
    )
    _require(
        tuple(defs["VerificationTrackId"]["enum"]) == EXPECTED_VERIFICATION_TRACKS,
        'Falha de asserção de contrato: tuple(defs["VerificationTrackId"]["enum"]) == EXPECTED_VERIFICATION_TRACKS',
    )

    meta = schema["x-arkhe-contract"]
    domains_meta = meta["domains"]
    _require(
        set(domains_meta.keys()) == set(EXPECTED_DOMAINS.keys()),
        "Falha de asserção de contrato: set(domains_meta.keys()) == set(EXPECTED_DOMAINS.keys())",
    )
    for code, expected_name in EXPECTED_DOMAINS.items():
        domain_entry = domains_meta[code]
        _require(
            domain_entry["code"] == code,
            'Falha de asserção de contrato: domain_entry["code"] == code',
        )
        _require(
            domain_entry["name"] == expected_name,
            'Falha de asserção de contrato: domain_entry["name"] == expected_name',
        )
        _require(
            tuple(domain_entry["verification_tracks"]) == EXPECTED_VERIFICATION_TRACKS,
            'Falha de asserção de contrato: tuple(domain_entry["verification_tracks"]) == EXPECTED_VERIFICATION_TRACKS',
        )

    maturity_meta = meta["maturity_states"]
    _require(
        tuple(item["state_id"] for item in maturity_meta) == EXPECTED_MATURITY_STATES,
        'Falha de asserção de contrato: tuple(item["state_id"] for item in maturity_meta) == EXPECTED_MATURITY_STATES',
    )
    _require(
        [item["code"] for item in maturity_meta] == [f"H{i}" for i in range(7)],
        'Falha de asserção de contrato: [item["code"] for item in maturity_meta] == [f"H{i}" for i in range(7)]',
    )
    _require(
        maturity_meta[0]["label"] == "RESEARCH",
        'Falha de asserção de contrato: maturity_meta[0]["label"] == "RESEARCH"',
    )
    _require(
        maturity_meta[-1]["label"] == "INDUSTRIALLY_VALIDATED",
        'Falha de asserção de contrato: maturity_meta[-1]["label"] == "INDUSTRIALLY_VALIDATED"',
    )

    phases_meta = meta["deployment_phases"]
    _require(
        tuple(item["phase_id"] for item in phases_meta) == EXPECTED_PHASES,
        'Falha de asserção de contrato: tuple(item["phase_id"] for item in phases_meta) == EXPECTED_PHASES',
    )
    _require(
        [item["label"] for item in phases_meta] == [f"Fase {i}" for i in range(6)],
        'Falha de asserção de contrato: [item["label"] for item in phases_meta] == [f"Fase {i}" for i in range(6)]',
    )
    _require(
        set(phases_meta[0]["rejected_evidence_gates"])
        == {
            "PHYSICAL_TESTS",
            "INDUSTRIAL_VALIDATION",
        },
        'Falha de asserção de contrato: set(phases_meta[0]["rejected_evidence_gates"]) == { "PHYSICAL_TESTS", "INDUSTRIAL_VALIDATION", }',
    )

    _require(
        tuple(meta["verification_tracks_catalog"]) == EXPECTED_VERIFICATION_TRACKS,
        'Falha de asserção de contrato: tuple(meta["verification_tracks_catalog"]) == EXPECTED_VERIFICATION_TRACKS',
    )
    _require(
        len(meta["verification_tracks_catalog"]) == 10,
        'Falha de asserção de contrato: len(meta["verification_tracks_catalog"]) == 10',
    )


def test_valid_progression_across_all_domains_states_and_phases() -> None:
    """Valida transições legítimas cobrindo H01–H05, H0–H6 e Fase 0–5."""
    schema = _load_schema()

    valid_records = [
        _base_record(
            domain_id="H01",
            deployment_phase="FASE_0",
            from_maturity_state="H0_RESEARCH",
            to_maturity_state="H1_THEORETICAL_MODEL",
            data_origin="theoretical",
            epistemic_category="MODEL",
            evidence_gates_satisfied=["LITERATURE_REVIEW", "DIMENSIONAL_CONSISTENCY"],
            verification_tracks=[
                "VT01_SPECIFICATION_AND_BOUNDARY_AUDIT",
                "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
            ],
        ),
        _base_record(
            domain_id="H02",
            deployment_phase="FASE_0",
            from_maturity_state="H1_THEORETICAL_MODEL",
            to_maturity_state="H2_COMPUTATIONAL_SIMULATION",
            data_origin="simulation",
            epistemic_category="PREDICTION",
            evidence_gates_satisfied=[
                "LITERATURE_REVIEW",
                "DIMENSIONAL_CONSISTENCY",
                "VVUQ_COMPUTATIONAL",
            ],
            verification_tracks=[
                "VT03_NUMERICAL_VVUQ_CONVERGENCE",
                "VT04_PROVENANCE_AND_REPRODUCIBILITY",
            ],
        ),
        _base_record(
            domain_id="H03",
            deployment_phase="FASE_1",
            from_maturity_state="H2_COMPUTATIONAL_SIMULATION",
            to_maturity_state="H3_LAB_PROTOTYPE",
            data_origin="experiment",
            epistemic_category="OBSERVATION",
            physical_evidence_accredited=True,
            independent_metrology_verified=False,
            industrial_validation_verified=False,
            evidence_gates_satisfied=["VVUQ_COMPUTATIONAL", "PHYSICAL_TESTS"],
            verification_tracks=["VT05_BENCH_PROTOTYPE_CHARACTERIZATION"],
        ),
        _base_record(
            domain_id="H04",
            deployment_phase="FASE_2",
            from_maturity_state="H3_LAB_PROTOTYPE",
            to_maturity_state="H4_INDEPENDENT_METROLOGY",
            data_origin="experiment",
            epistemic_category="EVIDENCE",
            physical_evidence_accredited=True,
            independent_metrology_verified=True,
            industrial_validation_verified=False,
            evidence_gates_satisfied=["VVUQ_COMPUTATIONAL", "PHYSICAL_TESTS"],
            verification_tracks=[
                "VT06_INDEPENDENT_ACCREDITED_METROLOGY",
                "VT07_ENVIRONMENTAL_AND_RELIABILITY_STRESS",
            ],
        ),
        _base_record(
            domain_id="H04",
            deployment_phase="FASE_3",
            from_maturity_state="H4_INDEPENDENT_METROLOGY",
            to_maturity_state="H4_INDEPENDENT_METROLOGY",
            data_origin="sensor",
            epistemic_category="EVIDENCE",
            physical_evidence_accredited=True,
            independent_metrology_verified=True,
            industrial_validation_verified=False,
            evidence_gates_satisfied=["PHYSICAL_TESTS"],
            verification_tracks=["VT08_SAFETY_CONTAINMENT_AND_FAILURE_MODES"],
        ),
        _base_record(
            domain_id="H05",
            deployment_phase="FASE_4",
            from_maturity_state="H4_INDEPENDENT_METROLOGY",
            to_maturity_state="H5_PILOT_QUALIFICATION",
            data_origin="experiment",
            epistemic_category="EVIDENCE",
            physical_evidence_accredited=True,
            independent_metrology_verified=True,
            industrial_validation_verified=True,
            evidence_gates_satisfied=[
                "VVUQ_COMPUTATIONAL",
                "PHYSICAL_TESTS",
                "INDUSTRIAL_VALIDATION",
            ],
            verification_tracks=["VT09_PILOT_LOT_YIELD_AND_PROCESS_CONTROL"],
        ),
        _base_record(
            domain_id="H05",
            deployment_phase="FASE_5",
            from_maturity_state="H5_PILOT_QUALIFICATION",
            to_maturity_state="H6_INDUSTRIALLY_VALIDATED",
            data_origin="experiment",
            epistemic_category="EVIDENCE",
            physical_evidence_accredited=True,
            independent_metrology_verified=True,
            industrial_validation_verified=True,
            evidence_gates_satisfied=[
                "LITERATURE_REVIEW",
                "DIMENSIONAL_CONSISTENCY",
                "VVUQ_COMPUTATIONAL",
                "PHYSICAL_TESTS",
                "INDUSTRIAL_VALIDATION",
            ],
            verification_tracks=list(EXPECTED_VERIFICATION_TRACKS),
        ),
    ]

    for record in valid_records:
        errors = validate_record(schema, record)
        _require(
            not errors,
            f"Registro válido rejeitado ({record['domain_id']} {record['deployment_phase']} "
            f"{record['from_maturity_state']} -> {record['to_maturity_state']}): {errors}",
        )


def test_simulation_cannot_promote_to_physical_or_industrial_state() -> None:
    """Teste consumidor obrigatório (fail-closed): simulação nunca promove para H3–H6 nem viola Fase 0."""
    schema = _load_schema()

    # 1. Rejeição de promoção direta H0 -> H4/H5/H6 baseada apenas em simulação computacional.
    for target_state, phase in (
        ("H4_INDEPENDENT_METROLOGY", "FASE_2"),
        ("H5_PILOT_QUALIFICATION", "FASE_4"),
        ("H6_INDUSTRIALLY_VALIDATED", "FASE_5"),
    ):
        direct_sim_jump = _base_record(
            domain_id="H01",
            deployment_phase=phase,
            from_maturity_state="H0_RESEARCH",
            to_maturity_state=target_state,
            data_origin="simulation",
            epistemic_category="PREDICTION",
            physical_evidence_accredited=False,
            independent_metrology_verified=False,
            industrial_validation_verified=False,
            evidence_gates_satisfied=["VVUQ_COMPUTATIONAL"],
        )
        errors = validate_record(schema, direct_sim_jump)
        _require(errors, f"Salto direto H0 -> {target_state} via simulação deveria falhar!")

    # 2. Mesmo em transição passo-a-passo H2 -> H3, dados simulados/sintéticos/teóricos são bloqueados.
    for forbidden_origin in ("simulation", "synthetic", "theoretical", "derived", "unknown"):
        sim_to_h3 = _base_record(
            domain_id="H02",
            deployment_phase="FASE_1",
            from_maturity_state="H2_COMPUTATIONAL_SIMULATION",
            to_maturity_state="H3_LAB_PROTOTYPE",
            data_origin=forbidden_origin,
            epistemic_category="EVIDENCE",
            physical_evidence_accredited=True,
            independent_metrology_verified=False,
            industrial_validation_verified=False,
            evidence_gates_satisfied=["VVUQ_COMPUTATIONAL", "PHYSICAL_TESTS"],
        )
        errors = validate_record(schema, sim_to_h3)
        _require(
            errors, f"Promoção H2 -> H3 com data_origin={forbidden_origin!r} deveria ser rejeitada!"
        )

    # 3. Categorias epistêmicas não-empíricas (MODEL/PREDICTION/HYPOTHESIS) não promovem para H3+.
    for forbidden_category in ("MODEL", "HYPOTHESIS", "ASSUMPTION", "INFERENCE", "PREDICTION"):
        non_empirical_h3 = _base_record(
            domain_id="H03",
            deployment_phase="FASE_1",
            from_maturity_state="H2_COMPUTATIONAL_SIMULATION",
            to_maturity_state="H3_LAB_PROTOTYPE",
            data_origin="experiment",
            epistemic_category=forbidden_category,
            physical_evidence_accredited=True,
            independent_metrology_verified=False,
            industrial_validation_verified=False,
            evidence_gates_satisfied=["PHYSICAL_TESTS"],
        )
        errors = validate_record(schema, non_empirical_h3)
        _require(
            errors,
            f"Promoção H2 -> H3 com epistemic_category={forbidden_category!r} deveria ser rejeitada!",
        )

    # 4. H4/H5/H6 sem evidência metrológica independente devem ser rejeitados.
    h4_without_metrology = _base_record(
        domain_id="H04",
        deployment_phase="FASE_2",
        from_maturity_state="H3_LAB_PROTOTYPE",
        to_maturity_state="H4_INDEPENDENT_METROLOGY",
        data_origin="experiment",
        epistemic_category="EVIDENCE",
        physical_evidence_accredited=True,
        independent_metrology_verified=False,
        industrial_validation_verified=False,
        evidence_gates_satisfied=["PHYSICAL_TESTS"],
    )
    _require(
        validate_record(schema, h4_without_metrology),
        "H4 sem independent_metrology_verified=True deveria ser rejeitado!",
    )

    # 5. H5/H6 sem validação industrial devem ser rejeitados.
    h5_without_industrial = _base_record(
        domain_id="H05",
        deployment_phase="FASE_4",
        from_maturity_state="H4_INDEPENDENT_METROLOGY",
        to_maturity_state="H5_PILOT_QUALIFICATION",
        data_origin="experiment",
        epistemic_category="EVIDENCE",
        physical_evidence_accredited=True,
        independent_metrology_verified=True,
        industrial_validation_verified=False,
        evidence_gates_satisfied=["PHYSICAL_TESTS"],
    )
    _require(
        validate_record(schema, h5_without_industrial),
        "H5 sem industrial_validation_verified=True deveria ser rejeitado!",
    )

    # 6. Em Fase 0, toda transição que exija PHYSICAL_TESTS ou INDUSTRIAL_VALIDATION é rejeitada.
    phase0_physical_gate = _base_record(
        domain_id="H01",
        deployment_phase="FASE_0",
        from_maturity_state="H2_COMPUTATIONAL_SIMULATION",
        to_maturity_state="H3_LAB_PROTOTYPE",
        data_origin="experiment",
        epistemic_category="OBSERVATION",
        physical_evidence_accredited=True,
        independent_metrology_verified=False,
        industrial_validation_verified=False,
        evidence_gates_satisfied=["VVUQ_COMPUTATIONAL", "PHYSICAL_TESTS"],
    )
    _require(
        validate_record(schema, phase0_physical_gate),
        "Fase 0 deveria rejeitar transição para H3 exigindo PHYSICAL_TESTS!",
    )

    phase0_industrial_gate = _base_record(
        domain_id="H01",
        deployment_phase="FASE_0",
        from_maturity_state="H1_THEORETICAL_MODEL",
        to_maturity_state="H2_COMPUTATIONAL_SIMULATION",
        data_origin="simulation",
        epistemic_category="PREDICTION",
        physical_evidence_accredited=False,
        independent_metrology_verified=False,
        industrial_validation_verified=False,
        evidence_gates_satisfied=["VVUQ_COMPUTATIONAL", "INDUSTRIAL_VALIDATION"],
    )
    _require(
        validate_record(schema, phase0_industrial_gate),
        "Fase 0 deveria rejeitar registro declarando INDUSTRIAL_VALIDATION!",
    )


def test_boundary_non_duplication_with_all_sibling_loops_is_mandatory() -> None:
    """Garante presença obrigatória e imutável das declarações de não-duplicação com os 6 loops irmãos."""
    schema = _load_schema()

    meta_boundaries = schema["x-arkhe-contract"]["boundary_non_duplication"]
    meta_loop_ids = {entry["loop_id"] for entry in meta_boundaries.values()}
    _require(
        meta_loop_ids == set(EXPECTED_SIBLING_LOOPS.values()),
        "Falha de asserção de contrato: meta_loop_ids == set(EXPECTED_SIBLING_LOOPS.values())",
    )
    _require(
        all(entry["replaces_loop"] is False for entry in meta_boundaries.values()),
        'Falha de asserção de contrato: all(entry["replaces_loop"] is False for entry in meta_boundaries.values())',
    )

    base = _base_record()
    _require(
        not validate_record(schema, base),
        "Falha de asserção de contrato: not validate_record(schema, base)",
    )

    # Remover qualquer loop irmão ou tentar marcar replaces_*=True deve falhar fechado.
    for loop_key, expected_loop_id in EXPECTED_SIBLING_LOOPS.items():
        replaces_key = "replaces_" + loop_key.removesuffix("_loop_id")

        missing_loop = copy.deepcopy(base)
        del missing_loop["boundary_non_duplication"][loop_key]
        _require(
            validate_record(schema, missing_loop), f"Ausência de {loop_key} deveria ser rejeitada!"
        )

        wrong_loop_id = copy.deepcopy(base)
        wrong_loop_id["boundary_non_duplication"][loop_key] = f"{expected_loop_id}-tampered"
        _require(
            validate_record(schema, wrong_loop_id),
            f"Adulteração de {loop_key} deveria ser rejeitada!",
        )

        replaces_true = copy.deepcopy(base)
        replaces_true["boundary_non_duplication"][replaces_key] = True
        _require(
            validate_record(schema, replaces_true),
            f"{replaces_key}=True deveria ser rejeitado fail-closed!",
        )


def test_fails_closed_on_missing_schema_or_authority_tampering(tmp_path: Path) -> None:
    """Verifica comportamento fail-closed quando o schema está ausente ou há tentativa de autoridade/autoverificação."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        _load_schema(tmp_path)

    schema = _load_schema()

    authority_tampered = _base_record()
    authority_tampered["authority_eligible"] = True
    _require(
        validate_record(schema, authority_tampered),
        "authority_eligible=True deveria ser rejeitado!",
    )

    self_verify_tampered = _base_record()
    self_verify_tampered["self_verification_allowed"] = True
    _require(
        validate_record(schema, self_verify_tampered),
        "self_verification_allowed=True deveria ser rejeitado!",
    )

    unknown_domain = _base_record(domain_id="H06")
    _require(
        validate_record(schema, unknown_domain),
        "Domínio fora do catálogo fechado H01–H05 deveria ser rejeitado!",
    )
