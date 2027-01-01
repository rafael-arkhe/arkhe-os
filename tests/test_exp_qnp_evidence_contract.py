"""Suíte consumidora fail-closed para ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json` usando apenas
a biblioteca padrão do Python + `pytest` (compatível com `.github/workflows/contracts-guard.yml`
sem dependências externas), garantindo:
- fechamento recursivo de objetos estruturais (`additionalProperties: false`);
- enum fechado de cinco níveis epistêmicos (`evidence_tier`);
- composição somente leitura por `$ref` com `docs/contracts/AOS-PROVENANCE-001.schema.json`;
- referência explícita à disciplina VVUQ de `RealityIR.Physical` e `RealityIR.Quantum`;
- fronteiras imutáveis de não-duplicação frente a `Reality Compiler` (`yCnepnbMC1c`),
  `Fotônica CPO` (`3GLRNV1z9q4`), `Computação Quântica` (`iY9itmBSEs0`) e
  `Hardware R&D` (`MT50apLf6HA`);
- desacoplamento de `chip_electrical_photoresponse_measured` por `device_domain`,
  obrigando `true` em `FABRICATED_DEVICE_MEASURED` apenas para
  `CIS_ELECTRICAL_PHOTORESPONSE` e permitindo `false` para dispositivos
  ópticos/quânticos não-CIS;
- travas explícitas `post_selected_regime` (bloqueando `deterministic_scalable_generation: true`)
  e `optical_bench_only` (bloqueando `quantum_gate_fidelity_measured: true`);
- rejeição fail-closed de promoção epistêmica silenciosa (FEM fabricado/SNR experimental,
  substrato de quartzo com fotoresposta CIS, revisão bibliográfica homologada e
  `authority_eligible: true`).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/exp-qnp/v0.1/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_EVIDENCE_TIERS: tuple[str, ...] = (
    "LITERATURE_REVIEW",
    "ANALYTICAL_MODEL",
    "NUMERICAL_FEM",
    "TEST_SUBSTRATE_OPTICAL",
    "FABRICATED_DEVICE_MEASURED",
)
EXPECTED_BOUNDARY_LOOP_IDS: dict[str, str] = {
    "reality_compiler_loop_id": "yCnepnbMC1c",
    "fotonica_cpo_loop_id": "3GLRNV1z9q4",
    "computacao_quantica_loop_id": "iY9itmBSEs0",
    "hardware_rd_loop_id": "MT50apLf6HA",
}
EXPECTED_NON_CIS_DOMAINS: tuple[str, ...] = (
    "NON_CIS_OPTICAL_QUANTUM",
    "INTEGRATED_PHOTONIC_DEVICE",
    "QUANTUM_EMITTER_CAVITY",
    "METASURFACE_OPTICAL_DEVICE",
    "FREE_ELECTRON_PHOTON_TEM",
)
EXPECTED_DEVICE_DOMAINS: tuple[str, ...] = (
    "CIS_ELECTRICAL_PHOTORESPONSE",
    *EXPECTED_NON_CIS_DOMAINS,
)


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
    """Valida timestamp RFC 3339 UTC estrito (ex.: rejeita 2026-02-30)."""
    if not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def evaluate_schema(
    instance: Any,
    subschema: dict[str, Any],
    *,
    root_schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
    path: str = "$",
) -> list[str]:
    """Avaliador JSON Schema Draft 2020-12 em Python stdlib (fail-closed)."""
    errors: list[str] = []

    if "$ref" in subschema:
        ref = subschema["$ref"]
        if not isinstance(ref, str):
            return [f"{path}: $ref inválido {ref!r}"]
        if ref.startswith("#/"):
            target = _resolve_json_pointer(root_schema, ref)
            errors.extend(
                evaluate_schema(
                    instance,
                    target,
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )
        elif ref in registry:
            target_root = registry[ref]
            errors.extend(
                evaluate_schema(
                    instance,
                    target_root,
                    root_schema=target_root,
                    registry=registry,
                    path=path,
                )
            )
        else:
            return [f"{path}: $ref externo não registrado em modo offline: {ref!r}"]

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

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor {instance!r} menor que minimum={subschema['minimum']}")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor {instance!r} maior que maximum={subschema['maximum']}")
        if "exclusiveMinimum" in subschema and instance <= subschema["exclusiveMinimum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz exclusiveMinimum={subschema['exclusiveMinimum']}"
            )
        if "exclusiveMaximum" in subschema and instance >= subschema["exclusiveMaximum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz exclusiveMaximum={subschema['exclusiveMaximum']}"
            )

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
                    evaluate_schema(
                        item,
                        subschema["items"],
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}[{idx}]",
                    )
                )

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
                    evaluate_schema(
                        instance[key],
                        prop_schema,
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}.{key}",
                    )
                )

    if "allOf" in subschema:
        for branch in subschema["allOf"]:
            errors.extend(
                evaluate_schema(
                    instance,
                    branch,
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )

    if "if" in subschema:
        cond_errors = evaluate_schema(
            instance,
            subschema["if"],
            root_schema=root_schema,
            registry=registry,
            path=path,
        )
        if not cond_errors:
            if "then" in subschema:
                errors.extend(
                    evaluate_schema(
                        instance,
                        subschema["then"],
                        root_schema=root_schema,
                        registry=registry,
                        path=path,
                    )
                )
        elif "else" in subschema:
            errors.extend(
                evaluate_schema(
                    instance,
                    subschema["else"],
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )

    if "oneOf" in subschema:
        matching_branches = 0
        for branch in subschema["oneOf"]:
            branch_errors = evaluate_schema(
                instance,
                branch,
                root_schema=root_schema,
                registry=registry,
                path=path,
            )
            if not branch_errors:
                matching_branches += 1
        if matching_branches != 1:
            errors.append(
                f"{path}: oneOf exige exatamente 1 ramo válido (encontrados {matching_branches})"
            )

    return errors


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


def _load_schema_and_registry(
    repo_root: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Carrega o schema principal e o schema AOS-PROVENANCE-001 em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))
    registry = {EXPECTED_PROVENANCE_REF: provenance_schema}
    return schema, registry


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-exp-qnp-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "exp-qnp-runner-01",
        "independent_verifier_identity_ref": "exp-qnp-independent-verifier-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2026-12-30T10:00:00Z",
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
        "provenance_record_id": "prov-exp-qnp-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["DEVICE_FABRICATION_NOT_IMPLIED_BY_PROVENANCE"],
            "trust_anchor_ref": "arkhe-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-30T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _base_evidence_record(
    *,
    evidence_tier: str,
    protocol_homologation_status: str,
    device_fabricated: bool,
    experimental_snr_measured: bool,
    chip_electrical_photoresponse_measured: bool,
    summary: str,
    device_domain: str = "CIS_ELECTRICAL_PHOTORESPONSE",
    post_selected_regime: bool = False,
    deterministic_scalable_generation: bool = False,
    optical_bench_only: bool = False,
    quantum_gate_fidelity_measured: bool = False,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói registro completo válido para um nível epistêmico específico."""
    return {
        "schema_version": "arkhe.exp_qnp.evidence.v0.1",
        "contract_id": "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1",
        "evidence_id": f"exp-qnp-{evidence_tier.lower()}-001",
        "evidence_tier": evidence_tier,
        "device_domain": device_domain,
        "protocol_homologation_status": protocol_homologation_status,
        "authority_eligible": False,
        "device_fabricated": device_fabricated,
        "experimental_snr_measured": experimental_snr_measured,
        "chip_electrical_photoresponse_measured": chip_electrical_photoresponse_measured,
        "post_selected_regime": post_selected_regime,
        "deterministic_scalable_generation": deterministic_scalable_generation,
        "optical_bench_only": optical_bench_only,
        "quantum_gate_fidelity_measured": quantum_gate_fidelity_measured,
        "artifact_digest": "sha256:" + "a" * 64,
        "summary": summary,
        "vvuq_discipline": {
            "specification_id": "REALITY-COMPILER-ARCHITECTURE-v0.1-draft",
            "canonical_contract_path": "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py",
            "reality_ir_extensions": ["RealityIR.Physical", "RealityIR.Quantum"],
            "uncertainty_quantified": True,
            "approximations_declared": True,
        },
        "boundary_non_duplication": {
            "reality_compiler_loop_id": "yCnepnbMC1c",
            "replaces_reality_compiler": False,
            "fotonica_cpo_loop_id": "3GLRNV1z9q4",
            "replaces_fotonica_cpo": False,
            "computacao_quantica_loop_id": "iY9itmBSEs0",
            "replaces_computacao_quantica": False,
            "hardware_rd_loop_id": "MT50apLf6HA",
            "replaces_hardware_rd": False,
        },
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_literature_review_record() -> dict[str, Any]:
    return _base_evidence_record(
        evidence_tier="LITERATURE_REVIEW",
        protocol_homologation_status="NOT_HOMOLOGATED",
        device_fabricated=False,
        experimental_snr_measured=False,
        chip_electrical_photoresponse_measured=False,
        summary="Revisão bibliográfica de metassuperfícies nanofotônicas; protocolo não homologado.",
    )


def _valid_analytical_model_record() -> dict[str, Any]:
    return _base_evidence_record(
        evidence_tier="ANALYTICAL_MODEL",
        protocol_homologation_status="NOT_HOMOLOGATED",
        device_fabricated=False,
        experimental_snr_measured=False,
        chip_electrical_photoresponse_measured=False,
        summary="Modelo analítico acoplado de dispersão de Mie com aproximações declaradas.",
    )


def _valid_numerical_fem_record() -> dict[str, Any]:
    return _base_evidence_record(
        evidence_tier="NUMERICAL_FEM",
        protocol_homologation_status="NOT_HOMOLOGATED",
        device_fabricated=False,
        experimental_snr_measured=False,
        chip_electrical_photoresponse_measured=False,
        summary="Simulação numérica FEM em malha convergente sem fabricação ou SNR experimental.",
    )


def _valid_test_substrate_optical_record() -> dict[str, Any]:
    return _base_evidence_record(
        evidence_tier="TEST_SUBSTRATE_OPTICAL",
        protocol_homologation_status="BENCH_PRELIMINARY",
        device_fabricated=False,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=False,
        summary="Caracterização óptica em substrato de quartzo sem fotoresposta elétrica em chip CIS.",
        provenance=_valid_provenance_v04(),
    )


def _valid_fabricated_device_measured_record() -> dict[str, Any]:
    return _base_evidence_record(
        evidence_tier="FABRICATED_DEVICE_MEASURED",
        device_domain="CIS_ELECTRICAL_PHOTORESPONSE",
        protocol_homologation_status="INDEPENDENTLY_REPRODUCED",
        device_fabricated=True,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=True,
        summary="Dispositivo nanofotônico integrado fabricado e caracterizado com SNR e fotoresposta CIS.",
        provenance=_valid_provenance_v04(),
    )


def _valid_fabricated_non_cis_device_record(
    device_domain: str = "NON_CIS_OPTICAL_QUANTUM",
) -> dict[str, Any]:
    return _base_evidence_record(
        evidence_tier="FABRICATED_DEVICE_MEASURED",
        device_domain=device_domain,
        protocol_homologation_status="INDEPENDENTLY_REPRODUCED",
        device_fabricated=True,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=False,
        summary=(
            "Dispositivo óptico/quântico não-CIS fabricado e medido com SNR experimental "
            "sem fotoresposta elétrica CIS."
        ),
        provenance=_valid_provenance_v04(),
    )


def validate_exp_qnp_evidence_contract(repo_root: Path) -> None:
    """Valida a estrutura fechada do schema e os cinco níveis positivos em modo fail-closed."""
    schema, registry = _load_schema_and_registry(repo_root)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1":
        errors.append("x-arkhe-contract.contract_id divergente")

    vvuq_meta = contract.get("vvuq_discipline_ref", {})
    if vvuq_meta.get("extensions") != ["RealityIR.Physical", "RealityIR.Quantum"]:
        errors.append(
            "x-arkhe-contract.vvuq_discipline_ref.extensions deve referenciar RealityIR.Physical e RealityIR.Quantum"
        )

    props = schema.get("properties", {})
    actual_tiers = tuple(props.get("evidence_tier", {}).get("enum", []))
    if actual_tiers != EXPECTED_EVIDENCE_TIERS:
        errors.append(
            f"evidence_tier.enum divergente: esperado {EXPECTED_EVIDENCE_TIERS}, obtido {actual_tiers}"
        )

    actual_domains = tuple(props.get("device_domain", {}).get("enum", []))
    if actual_domains != EXPECTED_DEVICE_DOMAINS:
        errors.append(
            f"device_domain.enum divergente: esperado {EXPECTED_DEVICE_DOMAINS}, obtido {actual_domains}"
        )

    if props.get("authority_eligible", {}).get("const") is not False:
        errors.append("properties.authority_eligible deve declarar const: false")

    provenance_ref = props.get("provenance", {}).get("$ref")
    if provenance_ref != EXPECTED_PROVENANCE_REF:
        errors.append(
            f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_REF}, obtido {provenance_ref!r}"
        )

    contract_boundary = contract.get("boundary_non_duplication", {})
    hardware_rd_meta = contract_boundary.get("hardware_rd", {})
    if hardware_rd_meta.get("loop_id") != "MT50apLf6HA":
        errors.append(
            "x-arkhe-contract.boundary_non_duplication.hardware_rd.loop_id deve ser 'MT50apLf6HA'"
        )
    if hardware_rd_meta.get("replaces_loop") is not False:
        errors.append(
            "x-arkhe-contract.boundary_non_duplication.hardware_rd.replaces_loop deve ser false"
        )

    boundary_props = schema.get("$defs", {}).get("BoundaryNonDuplication", {}).get("properties", {})
    for field_name, expected_loop_id in EXPECTED_BOUNDARY_LOOP_IDS.items():
        actual_const = boundary_props.get(field_name, {}).get("const")
        if actual_const != expected_loop_id:
            errors.append(
                f"$defs.BoundaryNonDuplication.properties.{field_name}.const divergente: "
                f"esperado {expected_loop_id!r}, obtido {actual_const!r}"
            )
    if boundary_props.get("replaces_hardware_rd", {}).get("const") is not False:
        errors.append(
            "$defs.BoundaryNonDuplication.properties.replaces_hardware_rd deve declarar const: false"
        )

    for positive_record in (
        _valid_literature_review_record(),
        _valid_analytical_model_record(),
        _valid_numerical_fem_record(),
        _valid_test_substrate_optical_record(),
        _valid_fabricated_device_measured_record(),
        _valid_fabricated_non_cis_device_record(),
    ):
        record_errors = evaluate_schema(
            positive_record,
            schema,
            root_schema=schema,
            registry=registry,
        )
        if record_errors:
            errors.append(
                f"vetor positivo {positive_record['evidence_tier']} rejeitado: {record_errors[0]}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1:\n - {joined}"
        )


def test_exp_qnp_evidence_contract_structure_and_positive_tiers() -> None:
    """Valida o contrato fechado, composição AOS-PROVENANCE-001 e vetores positivos dos 5 níveis."""
    validate_exp_qnp_evidence_contract(REPO_ROOT)


def test_rejects_epistemic_conflation_across_five_tiers() -> None:
    """Teste consumidor obrigatório: rejeita fail-closed conflação epistêmica entre os 5 níveis."""
    schema, registry = _load_schema_and_registry(REPO_ROOT)

    negative_vectors: list[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]]
    ] = [
        (
            "fem_marked_device_fabricated",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("device_fabricated", True),
        ),
        (
            "fem_marked_experimental_snr_measured",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("experimental_snr_measured", True),
        ),
        (
            "fem_marked_cis_photoresponse_measured",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("chip_electrical_photoresponse_measured", True),
        ),
        (
            "fem_marked_protocol_homologated",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("protocol_homologation_status", "HOMOLOGATED"),
        ),
        (
            "quartz_substrate_marked_cis_electrical_photoresponse",
            _valid_test_substrate_optical_record,
            lambda doc: doc.__setitem__("chip_electrical_photoresponse_measured", True),
        ),
        (
            "quartz_substrate_marked_device_fabricated",
            _valid_test_substrate_optical_record,
            lambda doc: doc.__setitem__("device_fabricated", True),
        ),
        (
            "quartz_substrate_marked_protocol_homologated",
            _valid_test_substrate_optical_record,
            lambda doc: doc.__setitem__("protocol_homologation_status", "HOMOLOGATED"),
        ),
        (
            "literature_review_marked_protocol_homologated",
            _valid_literature_review_record,
            lambda doc: doc.__setitem__("protocol_homologation_status", "HOMOLOGATED"),
        ),
        (
            "literature_review_marked_bench_preliminary",
            _valid_literature_review_record,
            lambda doc: doc.__setitem__("protocol_homologation_status", "BENCH_PRELIMINARY"),
        ),
        (
            "literature_review_marked_device_fabricated",
            _valid_literature_review_record,
            lambda doc: doc.__setitem__("device_fabricated", True),
        ),
        (
            "analytical_model_marked_protocol_homologated",
            _valid_analytical_model_record,
            lambda doc: doc.__setitem__("protocol_homologation_status", "HOMOLOGATED"),
        ),
        (
            "analytical_model_marked_experimental_snr_measured",
            _valid_analytical_model_record,
            lambda doc: doc.__setitem__("experimental_snr_measured", True),
        ),
        (
            "fabricated_device_tier_without_fabrication",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.__setitem__("device_fabricated", False),
        ),
        (
            "fabricated_device_tier_without_snr",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.__setitem__("experimental_snr_measured", False),
        ),
        (
            "fabricated_device_tier_without_cis_photoresponse",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.__setitem__("chip_electrical_photoresponse_measured", False),
        ),
        (
            "authority_eligible_true_forbidden",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.__setitem__("authority_eligible", True),
        ),
        (
            "unknown_evidence_tier_outside_five_tiers",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("evidence_tier", "SIMULATED_DEVICE_PROVEN"),
        ),
        (
            "boundary_replaces_reality_compiler",
            _valid_literature_review_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "replaces_reality_compiler", True
            ),
        ),
        (
            "boundary_replaces_fotonica_cpo",
            _valid_numerical_fem_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__("replaces_fotonica_cpo", True),
        ),
        (
            "boundary_replaces_computacao_quantica",
            _valid_analytical_model_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "replaces_computacao_quantica", True
            ),
        ),
        (
            "boundary_loop_id_tampered",
            _valid_test_substrate_optical_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "reality_compiler_loop_id", "tampered-loop-id"
            ),
        ),
        (
            "vvuq_uncertainty_unquantified",
            _valid_numerical_fem_record,
            lambda doc: doc["vvuq_discipline"].__setitem__("uncertainty_quantified", False),
        ),
        (
            "provenance_v01_allows_self_verification",
            _valid_numerical_fem_record,
            lambda doc: doc["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "provenance_v04_integrity_implies_trust",
            _valid_test_substrate_optical_record,
            lambda doc: doc["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "unknown_additional_property_rejected",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.__setitem__("undeclared_claim", "silent-promotion"),
        ),
        (
            "invalid_rfc3339_utc_timestamp_rejected",
            _valid_literature_review_record,
            lambda doc: doc.__setitem__("recorded_at_utc", "2026-02-30T10:00:00Z"),
        ),
    ]

    for label, factory, mutator in negative_vectors:
        candidate = copy.deepcopy(factory())
        mutator(candidate)
        validation_errors = evaluate_schema(
            candidate,
            schema,
            root_schema=schema,
            registry=registry,
        )
        assert validation_errors, (
            f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo schema ({label})"
        )


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Ausência do arquivo de schema deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_exp_qnp_evidence_contract(tmp_path)


def test_fails_closed_when_provenance_ref_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do $ref para AOS-PROVENANCE-001.schema.json deve falhar fechado."""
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
        validate_exp_qnp_evidence_contract(tmp_path)


def test_fabricated_non_cis_device_allowed_without_fake_cis_flag() -> None:
    """Dispositivo fabricado não-CIS deve ser aceito com chip_electrical_photoresponse_measured=False."""
    schema, registry = _load_schema_and_registry(REPO_ROOT)

    for domain in EXPECTED_NON_CIS_DOMAINS:
        record = _valid_fabricated_non_cis_device_record(device_domain=domain)
        errors = evaluate_schema(
            record,
            schema,
            root_schema=schema,
            registry=registry,
        )
        assert not errors, (
            f"FAIL_CLOSED: dispositivo fabricado não-CIS ({domain}) deveria ser aceito sem "
            f"flag CIS artificial: {errors}"
        )

    # Declaração honesta de regime pós-selecionado e bancada óptica sem promoção indevida é permitida.
    honest_regime_record = _valid_fabricated_non_cis_device_record()
    honest_regime_record["post_selected_regime"] = True
    honest_regime_record["deterministic_scalable_generation"] = False
    honest_regime_record["optical_bench_only"] = True
    honest_regime_record["quantum_gate_fidelity_measured"] = False
    assert not evaluate_schema(
        honest_regime_record,
        schema,
        root_schema=schema,
        registry=registry,
    )

    # Para domínio CIS, chip_electrical_photoresponse_measured=False continua estritamente bloqueado.
    cis_without_photoresponse = _valid_fabricated_device_measured_record()
    cis_without_photoresponse["chip_electrical_photoresponse_measured"] = False
    cis_errors = evaluate_schema(
        cis_without_photoresponse,
        schema,
        root_schema=schema,
        registry=registry,
    )
    assert cis_errors, (
        "FAIL_CLOSED: dispositivo CIS fabricado sem chip_electrical_photoresponse_measured=True "
        "deve continuar sendo rejeitado"
    )


def test_rejects_missing_mt50_boundary_and_postselected_or_bench_promotion(
    tmp_path: Path,
) -> None:
    """Rejeita fail-closed ausência/adulteração de MT50apLf6HA e promoções pós-selecionadas ou de bancada."""
    schema, registry = _load_schema_and_registry(REPO_ROOT)

    negative_vectors: list[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]]
    ] = [
        (
            "boundary_missing_hardware_rd_loop_id",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc["boundary_non_duplication"].pop("hardware_rd_loop_id"),
        ),
        (
            "boundary_missing_replaces_hardware_rd",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc["boundary_non_duplication"].pop("replaces_hardware_rd"),
        ),
        (
            "boundary_tampered_hardware_rd_loop_id",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "hardware_rd_loop_id", "WRONG_LOOP_ID"
            ),
        ),
        (
            "boundary_replaces_hardware_rd_true",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__("replaces_hardware_rd", True),
        ),
        (
            "post_selected_regime_claims_deterministic_scalable_generation_non_cis",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc.update(
                {
                    "post_selected_regime": True,
                    "deterministic_scalable_generation": True,
                }
            ),
        ),
        (
            "post_selected_regime_claims_deterministic_scalable_generation_cis",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.update(
                {
                    "post_selected_regime": True,
                    "deterministic_scalable_generation": True,
                }
            ),
        ),
        (
            "post_selected_regime_claims_deterministic_scalable_generation_substrate",
            _valid_test_substrate_optical_record,
            lambda doc: doc.update(
                {
                    "post_selected_regime": True,
                    "deterministic_scalable_generation": True,
                }
            ),
        ),
        (
            "optical_bench_only_claims_quantum_gate_fidelity_non_cis",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc.update(
                {
                    "optical_bench_only": True,
                    "quantum_gate_fidelity_measured": True,
                }
            ),
        ),
        (
            "optical_bench_only_claims_quantum_gate_fidelity_cis",
            _valid_fabricated_device_measured_record,
            lambda doc: doc.update(
                {
                    "optical_bench_only": True,
                    "quantum_gate_fidelity_measured": True,
                }
            ),
        ),
        (
            "optical_bench_only_claims_quantum_gate_fidelity_substrate",
            _valid_test_substrate_optical_record,
            lambda doc: doc.update(
                {
                    "optical_bench_only": True,
                    "quantum_gate_fidelity_measured": True,
                }
            ),
        ),
        (
            "fem_claims_deterministic_scalable_generation",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("deterministic_scalable_generation", True),
        ),
        (
            "fem_claims_quantum_gate_fidelity_measured",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("quantum_gate_fidelity_measured", True),
        ),
        (
            "unknown_device_domain_rejected",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc.__setitem__("device_domain", "UNDECLARED_OPTICAL_DOMAIN"),
        ),
        (
            "missing_post_selected_regime_rejected",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc.pop("post_selected_regime"),
        ),
        (
            "missing_optical_bench_only_rejected",
            _valid_fabricated_non_cis_device_record,
            lambda doc: doc.pop("optical_bench_only"),
        ),
    ]

    for label, factory, mutator in negative_vectors:
        candidate = copy.deepcopy(factory())
        mutator(candidate)
        validation_errors = evaluate_schema(
            candidate,
            schema,
            root_schema=schema,
            registry=registry,
        )
        assert validation_errors, (
            f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo schema ({label})"
        )

    # Adulteração do const da fronteira MT50apLf6HA no próprio schema deve falhar fechado.
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    wrong_const_schema = copy.deepcopy(schema)
    wrong_const_schema["$defs"]["BoundaryNonDuplication"]["properties"]["hardware_rd_loop_id"][
        "const"
    ] = "WRONG-LOOP"
    target.write_text(json.dumps(wrong_const_schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match=r"hardware_rd_loop_id\.const"):
        validate_exp_qnp_evidence_contract(tmp_path)

    # Remoção da fronteira MT50apLf6HA do próprio schema deve falhar fechado na auditoria estrutural.
    tampered_schema = copy.deepcopy(schema)
    tampered_schema["x-arkhe-contract"]["boundary_non_duplication"].pop("hardware_rd")
    tampered_schema["$defs"]["BoundaryNonDuplication"]["properties"].pop("hardware_rd_loop_id")
    tampered_schema["$defs"]["BoundaryNonDuplication"]["required"].remove("hardware_rd_loop_id")
    target.write_text(json.dumps(tampered_schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="MT50apLf6HA"):
        validate_exp_qnp_evidence_contract(tmp_path)


LOCAL_POINTER_KEYS: frozenset[str] = frozenset({"contract_path", "test_path"})


def _collect_front_ids_and_pointers(
    node: Any,
    *,
    json_path: str,
    front_ids: list[tuple[str, str]],
    local_pointers: list[tuple[str, str, str]],
) -> None:
    """Coleta recursivamente todas as chaves front_id e ponteiros locais em um contrato JSON."""
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{json_path}.{key}"
            if key == "front_id":
                if not isinstance(value, str) or not value.strip():
                    front_ids.append(("", child_path))
                else:
                    front_ids.append((value.strip(), child_path))
            elif key in LOCAL_POINTER_KEYS and isinstance(value, str):
                local_pointers.append((key, value, child_path))
            else:
                _collect_front_ids_and_pointers(
                    value,
                    json_path=child_path,
                    front_ids=front_ids,
                    local_pointers=local_pointers,
                )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _collect_front_ids_and_pointers(
                item,
                json_path=f"{json_path}[{idx}]",
                front_ids=front_ids,
                local_pointers=local_pointers,
            )


def validate_exp_contracts_front_id_uniqueness(repo_root: Path) -> dict[str, Path]:
    """Garante fail-closed que cada front_id pertence a exatamente 1 contrato ARKHE-EXP-*
    e que não existem ponteiros locais mortos em docs/contracts/ARKHE-EXP-*.json."""
    contracts_dir = repo_root / "docs/contracts"
    contract_files = sorted(contracts_dir.glob("ARKHE-EXP-*.json"))
    if not contract_files:
        raise ValueError("FAIL_CLOSED: nenhum contrato docs/contracts/ARKHE-EXP-*.json encontrado.")

    owner_by_front_id: dict[str, tuple[Path, str]] = {}
    errors: list[str] = []

    for contract_path in contract_files:
        rel_path = contract_path.relative_to(repo_root)
        try:
            payload = json.loads(contract_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{rel_path.as_posix()}: falha ao carregar JSON ({exc})")
            continue

        found_front_ids: list[tuple[str, str]] = []
        found_pointers: list[tuple[str, str, str]] = []
        _collect_front_ids_and_pointers(
            payload,
            json_path="$",
            front_ids=found_front_ids,
            local_pointers=found_pointers,
        )

        for front_id, jpath in found_front_ids:
            if not front_id:
                errors.append(f"{rel_path.as_posix()} ({jpath}): front_id vazio ou inválido")
                continue
            if front_id in owner_by_front_id:
                prev_rel, prev_jpath = owner_by_front_id[front_id]
                errors.append(
                    f"front_id duplicado {front_id!r}: já pertence a "
                    f"{prev_rel.as_posix()} ({prev_jpath}) e reaparece em "
                    f"{rel_path.as_posix()} ({jpath})"
                )
            else:
                owner_by_front_id[front_id] = (rel_path, jpath)

        for ptr_key, ptr_value, jpath in found_pointers:
            if not ptr_value.strip() or not (repo_root / ptr_value).is_file():
                errors.append(
                    f"ponteiro morto em {rel_path.as_posix()} ({jpath}): "
                    f"{ptr_key}={ptr_value!r} não existe no repositório"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de unicidade de front_id ou ponteiro morto em ARKHE-EXP-*:\n - {joined}"
        )

    return {fid: rel_path for fid, (rel_path, _jpath) in owner_by_front_id.items()}


def test_exp_contracts_front_id_uniqueness_and_live_pointers() -> None:
    """Invariante de índice: cada front_id pertence a exatamente 1 contrato ARKHE-EXP-* sem ponteiros mortos."""
    index = validate_exp_contracts_front_id_uniqueness(REPO_ROOT)

    expected_device_fronts = {
        "FRONT-2",
        "FRONT-4",
        "FRONT-5",
        "FRONT-7",
        "FRONT-8",
        "FRONT-19",
        "FRONT-20",
        "FRONT-25",
        "FRONT-28",
    }
    expected_registry_fronts = {
        "FRONT-6",
        "FRONT-9",
        "FRONT-10",
        "FRONT-11",
        "FRONT-12",
        "FRONT-13",
        "FRONT-14",
        "FRONT-15",
        "FRONT-16",
        "FRONT-17",
        "FRONT-18",
        "FRONT-21",
        "FRONT-22",
        "FRONT-23",
        "FRONT-24",
        "FRONT-26",
        "FRONT-27",
    }
    expected_all = expected_device_fronts | expected_registry_fronts
    if set(index.keys()) != expected_all:
        raise ValueError(
            f"FAIL_CLOSED: conjunto de front_id divergente: esperado={sorted(expected_all)}, "
            f"obtido={sorted(index.keys())}"
        )

    device_contract = Path("docs/contracts/ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json")
    registry_contract = Path("docs/contracts/ARKHE-EXP-QNP-THEORY-SIM-BENCH-REGISTRY-v0.1.json")
    for fid in expected_device_fronts:
        if index[fid] != device_contract:
            raise ValueError(
                f"FAIL_CLOSED: {fid} deve pertencer a {device_contract.as_posix()}, "
                f"obtido {index[fid].as_posix()}"
            )
    for fid in expected_registry_fronts:
        if index[fid] != registry_contract:
            raise ValueError(
                f"FAIL_CLOSED: {fid} deve pertencer a {registry_contract.as_posix()}, "
                f"obtido {index[fid].as_posix()}"
            )


def test_exp_contracts_front_id_uniqueness_fails_closed_on_duplicate_or_dead_pointer(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório: falha se o mesmo front_id aparecer em dois contratos ARKHE-EXP-* ou houver ponteiro morto."""
    contracts_dir = tmp_path / "docs/contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)

    dummy_test = tests_dir / "test_dummy.py"
    dummy_test.write_text("# dummy\n", encoding="utf-8")

    primary_path = contracts_dir / "ARKHE-EXP-PRIMARY-v0.1.json"
    secondary_path = contracts_dir / "ARKHE-EXP-SECONDARY-v0.1.json"

    # 1. Controle positivo: front_id disjuntos e ponteiro vivo.
    primary_path.write_text(
        json.dumps(
            {
                "contract_id": "ARKHE-EXP-PRIMARY-v0.1",
                "fronts": {
                    "front_7": {
                        "front_id": "FRONT-7",
                        "evidence_tier": "OPTICAL_BENCH_MEASURED",
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    secondary_path.write_text(
        json.dumps(
            {
                "contract_id": "ARKHE-EXP-SECONDARY-v0.1",
                "canonical_owner_contract": {
                    "contract_path": "docs/contracts/ARKHE-EXP-PRIMARY-v0.1.json",
                    "test_path": "tests/test_dummy.py",
                },
                "entries": [
                    {
                        "front_id": "FRONT-6",
                        "evidence_tier": "NUMERICAL_FEM",
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    index = validate_exp_contracts_front_id_uniqueness(tmp_path)
    if set(index.keys()) != {"FRONT-6", "FRONT-7"}:
        raise ValueError(f"FAIL_CLOSED: índice positivo inesperado: {index!r}")

    # 2. Negativo: mesmo front_id com definição divergente em dois contratos ARKHE-EXP-*.
    secondary_path.write_text(
        json.dumps(
            {
                "contract_id": "ARKHE-EXP-SECONDARY-v0.1",
                "fronts": {
                    "front_7_dup": {
                        "front_id": "FRONT-7",
                        "evidence_tier": "BENCH_OPTICAL_MEASURED",
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"(?s)FAIL_CLOSED.*FRONT-7"):
        validate_exp_contracts_front_id_uniqueness(tmp_path)

    # 3. Negativo: ponteiro morto (contract_path para arquivo inexistente).
    secondary_path.write_text(
        json.dumps(
            {
                "contract_id": "ARKHE-EXP-SECONDARY-v0.1",
                "deferred_scope": {
                    "pr_b": {
                        "contract_path": "docs/contracts/ARKHE-EXP-NONEXISTENT-v0.1.json",
                        "test_path": "tests/test_nonexistent.py",
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"(?s)FAIL_CLOSED.*ponteiro morto"):
        validate_exp_contracts_front_id_uniqueness(tmp_path)
