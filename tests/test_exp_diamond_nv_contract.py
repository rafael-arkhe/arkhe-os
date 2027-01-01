"""Suíte consumidora fail-closed para ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1 (PR A).

Valida o contrato normativo em JSON Schema Draft 2020-12
`docs/contracts/ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1.json`, garantindo:
- fechamento recursivo de objetos (`additionalProperties: false`);
- presença íntegra dos 8 invariantes `EXP-DNV-I01..EXP-DNV-I08`;
- travas epistêmicas fail-closed (`authority_eligible = false`,
  `simulation_equals_hardware = false`, `IMPLEMENTATION = NOT_AUTHORIZED`,
  `FREEZE = NOT_AUTHORIZED`, `HARDWARE_FABRICATION = NOT_AUTHORIZED`);
- referência canônica viva para `ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json`
  sem ponteiros mortos de `deferred_scope` para PR B/C;
- validação determinística de payloads positivos e rejeição fail-closed de
  payloads negativos mesmo em ambientes sem `jsonschema` (como `contracts-guard.yml`),
  além de validação completa Draft 2020-12 quando `jsonschema` está disponível.
"""

from __future__ import annotations

import copy
import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/exp/v1/ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1.json"
)
EXPECTED_INVARIANTS = tuple(f"EXP-DNV-I0{i}" for i in range(1, 9))
EXPECTED_FORBIDDEN_CLAIMS = (
    "HARDWARE_FABRICATED",
    "EXPERIMENTAL_MEASUREMENT_VERIFIED",
    "QUANTUM_ADVANTAGE_DEMONSTRATED",
    "IMPLEMENTATION_AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "AUTHORITY_ELIGIBLE",
)
IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{2,127}$")
DIGEST_RE = re.compile(r"^(sha256|blake3):[0-9a-f]{64}$")
RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$"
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


def _valid_diamond_nv_payload() -> dict[str, Any]:
    """Retorna payload mínimo fisicamente consistente para simulação FEM de diamante NV-."""
    return {
        "schema_version": "arkhe.exp.diamond_nv_fem.v0.1",
        "contract_id": "ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1",
        "record_id": "exp-dnv-2026-0001",
        "experiment_id": "dnv-nanobeam-zpl-sweep-v1",
        "substrate_parameters": {
            "material_system": "SINGLE_CRYSTAL_DIAMOND",
            "color_center": "NV_MINUS",
            "refractive_index": 2.41,
            "zpl_wavelength_nm": 637.2,
            "operating_wavelength_nm": 637.2,
            "temperature_k": 4.2,
            "dipole_orientation": "IN_PLANE_TE_ALIGNED",
        },
        "geometry_spec": {
            "structure_class": "DIAMOND_NANOBEAM_PHC_CAVITY",
            "geometry_digest": "sha256:" + "a" * 64,
            "characteristic_thickness_nm": 220.0,
            "nv_depth_nm": 110.0,
        },
        "fem_solver_config": {
            "solver_regime": "FREQUENCY_DOMAIN_FEM",
            "solver_name": "gmsh-fenicsx-maxwell",
            "solver_version": "0.9.0",
            "mesh_digest": "blake3:" + "b" * 64,
            "mesh_points_per_wavelength": 14,
            "pml_layers": 8,
            "pml_reflection_bound_db": -60.0,
            "mesh_convergence_verified": True,
            "random_seed": 42,
        },
        "optical_figures_of_merit": {
            "quality_factor_q": 12500.0,
            "effective_mode_volume_lambda_n_cubed": 0.85,
            "purcell_factor": 1117.5,
            "collection_efficiency": 0.72,
            "zpl_branching_ratio": 0.42,
            "negative_result_recorded": False,
        },
        "epistemic_guards": {
            "authority_eligible": False,
            "evidence_regime": "FEM_IN_SILICO_SIMULATION",
            "simulation_equals_hardware": False,
            "hardware_fabrication_status": "NOT_AUTHORIZED",
            "implementation_status": "NOT_AUTHORIZED",
            "freeze_status": "NOT_AUTHORIZED",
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


def _build_jsonschema_validator(schema: dict[str, Any]) -> Any | None:
    """Instancia Draft202012Validator com FormatChecker RFC 3339 quando jsonschema está disponível."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError:
        return None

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


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _validate_object_against_def(
    obj: Any,
    schema_node: dict[str, Any],
    defs: dict[str, Any],
    path: str,
    errors: list[str],
) -> None:
    """Validador determinístico puro em Python alinhado ao subconjunto Draft 2020-12 do contrato."""
    if "$ref" in schema_node:
        ref = schema_node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
            errors.append(f"{path}: referência $ref não suportada: {ref!r}")
            return
        def_name = ref.removeprefix("#/$defs/")
        target = defs.get(def_name)
        if not isinstance(target, dict):
            errors.append(f"{path}: definição ausente em $defs: {def_name}")
            return
        _validate_object_against_def(obj, target, defs, path, errors)
        return

    expected_type = schema_node.get("type")
    if expected_type == "object":
        if not isinstance(obj, dict):
            errors.append(f"{path}: esperado objeto, recebido {type(obj).__name__}")
            return
        required = schema_node.get("required", [])
        props = schema_node.get("properties", {})
        for req_key in required:
            if req_key not in obj:
                errors.append(f"{path}: campo obrigatório ausente: {req_key}")
        if schema_node.get("additionalProperties") is False:
            extra_keys = sorted(set(obj.keys()) - set(props.keys()))
            if extra_keys:
                errors.append(f"{path}: campos adicionais proibidos: {extra_keys}")
        for key, value in obj.items():
            if key in props:
                _validate_object_against_def(value, props[key], defs, f"{path}.{key}", errors)
        return

    if "const" in schema_node and (
        obj != schema_node["const"] or type(obj) is not type(schema_node["const"])
    ):
        errors.append(f"{path}: esperado const {schema_node['const']!r}, recebido {obj!r}")
        return

    if "enum" in schema_node and obj not in schema_node["enum"]:
        errors.append(f"{path}: valor {obj!r} fora do enum permitido {schema_node['enum']!r}")
        return

    if expected_type == "string":
        if not isinstance(obj, str):
            errors.append(f"{path}: esperado string, recebido {type(obj).__name__}")
            return
        if "minLength" in schema_node and len(obj) < schema_node["minLength"]:
            errors.append(f"{path}: comprimento menor que minLength={schema_node['minLength']}")
        if "maxLength" in schema_node and len(obj) > schema_node["maxLength"]:
            errors.append(f"{path}: comprimento maior que maxLength={schema_node['maxLength']}")
        if "pattern" in schema_node and re.match(schema_node["pattern"], obj) is None:
            errors.append(f"{path}: string {obj!r} não corresponde ao padrão obrigatório")
        if schema_node.get("format") == "date-time":
            if not RFC3339_UTC_RE.match(obj):
                errors.append(f"{path}: timestamp UTC RFC 3339 inválido: {obj!r}")
            else:
                try:
                    datetime.fromisoformat(obj[:-1] + "+00:00")
                except ValueError:
                    errors.append(f"{path}: data/hora UTC inexistente: {obj!r}")
    elif expected_type == "boolean":
        if not isinstance(obj, bool):
            errors.append(f"{path}: esperado boolean, recebido {type(obj).__name__}")
    elif expected_type == "integer":
        if not isinstance(obj, int) or isinstance(obj, bool):
            errors.append(f"{path}: esperado integer, recebido {type(obj).__name__}")
            return
        if "minimum" in schema_node and obj < schema_node["minimum"]:
            errors.append(f"{path}: valor {obj} < minimum={schema_node['minimum']}")
        if "maximum" in schema_node and obj > schema_node["maximum"]:
            errors.append(f"{path}: valor {obj} > maximum={schema_node['maximum']}")
    elif expected_type == "number":
        if not _is_finite_number(obj):
            errors.append(f"{path}: esperado número finito, recebido {obj!r}")
            return
        if "minimum" in schema_node and obj < schema_node["minimum"]:
            errors.append(f"{path}: valor {obj} < minimum={schema_node['minimum']}")
        if "exclusiveMinimum" in schema_node and obj <= schema_node["exclusiveMinimum"]:
            errors.append(
                f"{path}: valor {obj} <= exclusiveMinimum={schema_node['exclusiveMinimum']}"
            )
        if "maximum" in schema_node and obj > schema_node["maximum"]:
            errors.append(f"{path}: valor {obj} > maximum={schema_node['maximum']}")


def validate_payload_fail_closed(schema: dict[str, Any], payload: dict[str, Any]) -> list[str]:
    """Valida payload contra o schema em modo fail-closed (puro Python + jsonschema se presente)."""
    errors: list[str] = []
    _validate_object_against_def(payload, schema, schema.get("$defs", {}), "$", errors)

    # Consistência física adicional: limite teórico superior de Purcell (3 / (4*pi^2)) * (Q / V_eff)
    fom = payload.get("optical_figures_of_merit")
    if isinstance(fom, dict):
        q_val = fom.get("quality_factor_q")
        v_eff = fom.get("effective_mode_volume_lambda_n_cubed")
        fp_val = fom.get("purcell_factor")
        if _is_finite_number(q_val) and _is_finite_number(v_eff) and _is_finite_number(fp_val):
            if q_val > 0 and v_eff > 0:
                ideal_fp_bound = (3.0 / (4.0 * math.pi**2)) * (q_val / v_eff)
                if fp_val > ideal_fp_bound * 1.05:
                    errors.append(
                        "optical_figures_of_merit.purcell_factor excede o teto físico ideal "
                        f"3/(4*pi^2)*(Q/V_eff)={ideal_fp_bound:.3f}"
                    )

    validator = _build_jsonschema_validator(schema)
    if validator is not None:
        for err in validator.iter_errors(payload):
            errors.append(f"jsonschema: {err.message}")

    return errors


def validate_diamond_nv_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1 em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato ausente: {CONTRACT_REL_PATH.as_posix()}")

    schema = json.loads(contract_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    meta = schema.get("x-arkhe-contract", {})
    if meta.get("contract_id") != "ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1":
        errors.append("x-arkhe-contract.contract_id divergente")
    if meta.get("track") != "EXP-NANOPHOTONICS-PR-A":
        errors.append("x-arkhe-contract.track deve ser EXP-NANOPHOTONICS-PR-A")
    if meta.get("substrate") != "SINGLE_CRYSTAL_DIAMOND_NV_MINUS":
        errors.append("x-arkhe-contract.substrate deve ser SINGLE_CRYSTAL_DIAMOND_NV_MINUS")

    locks = meta.get("governance_locks", {})
    if locks.get("implementation_status") != "NOT_AUTHORIZED":
        errors.append("governance_locks.implementation_status deve ser NOT_AUTHORIZED")
    if locks.get("freeze_status") != "NOT_AUTHORIZED":
        errors.append("governance_locks.freeze_status deve ser NOT_AUTHORIZED")
    if locks.get("hardware_fabrication_status") != "NOT_AUTHORIZED":
        errors.append("governance_locks.hardware_fabrication_status deve ser NOT_AUTHORIZED")
    if locks.get("authority_eligible") is not False:
        errors.append("governance_locks.authority_eligible deve ser false")
    if locks.get("simulation_equals_hardware") is not False:
        errors.append("governance_locks.simulation_equals_hardware deve ser false")
    if locks.get("experimental_advantage_demonstrated") is not False:
        errors.append("governance_locks.experimental_advantage_demonstrated deve ser false")

    forbidden = set(locks.get("forbidden_claims", []))
    for claim in EXPECTED_FORBIDDEN_CLAIMS:
        if claim not in forbidden:
            errors.append(
                f"alegação proibida ausente em governance_locks.forbidden_claims: {claim}"
            )

    inv_ids = tuple(item.get("id") for item in meta.get("invariants", []) if isinstance(item, dict))
    if inv_ids != EXPECTED_INVARIANTS:
        errors.append(f"invariantes divergentes: esperado {EXPECTED_INVARIANTS}, obtido {inv_ids}")

    if "deferred_scope" in meta:
        errors.append(
            "x-arkhe-contract.deferred_scope não pode manter ponteiros mortos para PR B/C"
        )

    canonical_ref = meta.get("canonical_registry_ref")
    if not isinstance(canonical_ref, dict):
        errors.append("x-arkhe-contract.canonical_registry_ref ausente ou inválido")
    else:
        if canonical_ref.get("contract_id") != "ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1":
            errors.append(
                "canonical_registry_ref.contract_id deve ser "
                "ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1"
            )
        if canonical_ref.get("status") != "CONSOLIDATED_IN_CANONICAL_CONTRACT":
            errors.append(
                "canonical_registry_ref.status deve ser CONSOLIDATED_IN_CANONICAL_CONTRACT"
            )
        for path_key in ("contract_path", "test_path"):
            rel_val = canonical_ref.get(path_key)
            if not isinstance(rel_val, str) or not rel_val.strip():
                errors.append(f"canonical_registry_ref.{path_key} ausente ou vazio")
            elif repo_root == REPO_ROOT and not (repo_root / rel_val).is_file():
                errors.append(
                    f"canonical_registry_ref.{path_key} aponta para arquivo inexistente: {rel_val}"
                )

    defs = schema.get("$defs", {})
    epistemic_props = defs.get("EpistemicGuards", {}).get("properties", {})
    if epistemic_props.get("authority_eligible", {}).get("const") is not False:
        errors.append("EpistemicGuards.authority_eligible.const deve ser false")
    if epistemic_props.get("simulation_equals_hardware", {}).get("const") is not False:
        errors.append("EpistemicGuards.simulation_equals_hardware.const deve ser false")
    if epistemic_props.get("hardware_fabrication_status", {}).get("const") != "NOT_AUTHORIZED":
        errors.append("EpistemicGuards.hardware_fabrication_status.const deve ser NOT_AUTHORIZED")
    if epistemic_props.get("implementation_status", {}).get("const") != "NOT_AUTHORIZED":
        errors.append("EpistemicGuards.implementation_status.const deve ser NOT_AUTHORIZED")
    if epistemic_props.get("freeze_status", {}).get("const") != "NOT_AUTHORIZED":
        errors.append("EpistemicGuards.freeze_status.const deve ser NOT_AUTHORIZED")

    evidence_enum = epistemic_props.get("evidence_regime", {}).get("enum", [])
    for forbidden_regime in ("FABRICATED_HARDWARE", "EXPERIMENTAL_MEASUREMENT", "PRODUCTION_QPU"):
        if forbidden_regime in evidence_enum:
            errors.append(f"EpistemicGuards.evidence_regime não pode autorizar {forbidden_regime}")

    fem_props = defs.get("FemSolverConfig", {}).get("properties", {})
    if fem_props.get("mesh_points_per_wavelength", {}).get("minimum", 0) < 10:
        errors.append("FemSolverConfig.mesh_points_per_wavelength.minimum deve ser >= 10")
    if fem_props.get("pml_reflection_bound_db", {}).get("maximum", 0.0) > -40.0:
        errors.append("FemSolverConfig.pml_reflection_bound_db.maximum deve ser <= -40.0")
    if fem_props.get("mesh_convergence_verified", {}).get("const") is not True:
        errors.append("FemSolverConfig.mesh_convergence_verified.const deve ser true")

    payload_errors = validate_payload_fail_closed(schema, _valid_diamond_nv_payload())
    for perr in payload_errors:
        errors.append(f"payload positivo válido rejeitado: {perr}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-EXP-DIAMOND-NV-FEM-CONTRACT-v0.1:\n - {joined}"
        )


def test_diamond_nv_fem_contract_fail_closed() -> None:
    """Teste consumidor principal: valida contrato real em docs/contracts/."""
    validate_diamond_nv_contract(REPO_ROOT)


def test_diamond_nv_fails_closed_when_contract_missing(tmp_path: Path) -> None:
    """Remoção do contrato deve falhar fechado imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato ausente"):
        validate_diamond_nv_contract(tmp_path)


def test_diamond_nv_fails_closed_when_hardware_fabrication_authorized(tmp_path: Path) -> None:
    """Enfraquecer trava HARDWARE_FABRICATION=NOT_AUTHORIZED deve falhar fechado."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["governance_locks"]["hardware_fabrication_status"] = "AUTHORIZED"
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="hardware_fabrication_status deve ser NOT_AUTHORIZED"):
        validate_diamond_nv_contract(tmp_path)


def test_diamond_nv_fails_closed_when_object_not_closed(tmp_path: Path) -> None:
    """Remover additionalProperties: false de qualquer subobjeto deve falhar fechado."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["FemSolverConfig"]["additionalProperties"] = True
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="objeto estrutural sem additionalProperties: false"):
        validate_diamond_nv_contract(tmp_path)


def test_diamond_nv_fails_closed_when_dead_deferred_scope_reintroduced(tmp_path: Path) -> None:
    """Reintroduzir deferred_scope morto ou adulterar canonical_registry_ref deve falhar fechado."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["deferred_scope"] = {
        "pr_b_cis_metasurface_router": {
            "contract_id": "ARKHE-EXP-CIS-METASURFACE-ROUTER-CONTRACT-v0.1",
            "status": "DEFERRED_TO_SUBSEQUENT_PR",
        }
    }
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="deferred_scope"):
        validate_diamond_nv_contract(tmp_path)

    tampered = json.loads((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"))
    tampered["x-arkhe-contract"]["canonical_registry_ref"]["status"] = "BROKEN"
    target.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="CONSOLIDATED_IN_CANONICAL_CONTRACT"):
        validate_diamond_nv_contract(tmp_path)


def test_diamond_nv_accepts_mesh_convergence_study_with_negative_result() -> None:
    """Aceita estudo de convergência FEM que registra resultado negativo (EXP-DNV-I06)."""
    schema = json.loads((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"))
    payload = _valid_diamond_nv_payload()
    payload["epistemic_guards"]["evidence_regime"] = "FEM_MESH_CONVERGENCE_STUDY"
    payload["geometry_spec"]["structure_class"] = "DIAMOND_NANOPILLAR"
    payload["fem_solver_config"]["solver_regime"] = "EIGENMODE_FEM"
    payload["optical_figures_of_merit"]["quality_factor_q"] = 180.0
    payload["optical_figures_of_merit"]["effective_mode_volume_lambda_n_cubed"] = 2.4
    payload["optical_figures_of_merit"]["purcell_factor"] = 1.2
    payload["optical_figures_of_merit"]["negative_result_recorded"] = True

    errors = validate_payload_fail_closed(schema, payload)
    assert errors == []


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "authority_eligible_true",
            lambda p: p["epistemic_guards"].__setitem__("authority_eligible", True),
        ),
        (
            "simulation_equals_hardware_true",
            lambda p: p["epistemic_guards"].__setitem__("simulation_equals_hardware", True),
        ),
        (
            "evidence_regime_fabricated_hardware",
            lambda p: p["epistemic_guards"].__setitem__("evidence_regime", "FABRICATED_HARDWARE"),
        ),
        (
            "hardware_fabrication_authorized",
            lambda p: p["epistemic_guards"].__setitem__(
                "hardware_fabrication_status", "AUTHORIZED"
            ),
        ),
        (
            "mesh_underresolved",
            lambda p: p["fem_solver_config"].__setitem__("mesh_points_per_wavelength", 6),
        ),
        (
            "pml_reflection_too_high",
            lambda p: p["fem_solver_config"].__setitem__("pml_reflection_bound_db", -20.0),
        ),
        (
            "mesh_convergence_unverified",
            lambda p: p["fem_solver_config"].__setitem__("mesh_convergence_verified", False),
        ),
        (
            "refractive_index_not_diamond",
            lambda p: p["substrate_parameters"].__setitem__("refractive_index", 1.45),
        ),
        (
            "collection_efficiency_above_unity",
            lambda p: p["optical_figures_of_merit"].__setitem__("collection_efficiency", 1.15),
        ),
        (
            "purcell_exceeds_physical_bound",
            lambda p: p["optical_figures_of_merit"].__setitem__("purcell_factor", 99999.0),
        ),
        (
            "invalid_geometry_digest",
            lambda p: p["geometry_spec"].__setitem__("geometry_digest", "md5:deadbeef"),
        ),
        (
            "invalid_utc_timestamp",
            lambda p: p.__setitem__("evaluated_at_utc", "2026-13-45T99:99:99Z"),
        ),
        (
            "unknown_extra_property",
            lambda p: p.__setitem__("unexpected_field", "tamper"),
        ),
    ],
)
def test_diamond_nv_rejects_invalid_payloads(label: str, mutator: Any) -> None:
    """Rejeita em modo fail-closed qualquer violação física, numérica ou epistêmica."""
    schema = json.loads((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"))
    payload = copy.deepcopy(_valid_diamond_nv_payload())
    mutator(payload)
    errors = validate_payload_fail_closed(schema, payload)
    assert errors, f"payload negativo deveria ser rejeitado pelo contrato ({label})"
