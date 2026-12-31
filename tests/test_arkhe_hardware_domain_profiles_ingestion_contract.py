"""Suíte consumidora fail-closed para ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1.

Valida o contrato normativo JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1.schema.json` (descoberto e
executado automaticamente por `.github/workflows/contracts-guard.yml`), garantindo:
- perfis de calibração e unidades/dimensões SI canônicas fechadas por domínio (`H01–H05`),
  incerteza expandida (GUM) e travas de evidência de literatura bloqueando promoção de revisão
  sistemática Scopus, telemetria BIM+MQTT, cristal criogênico 36 K, protótipo sEMG acadêmico ou
  DSE/AIG em simulador para `H4–H6`;
- máquina de estados determinística de ingestão (`ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1`):
  `PARTNER_AUTHENTICATION → ... → ACCEPTED | QUARANTINED | REJECTED`, vedação de sobrescrita
  silenciosa de originais e regras fail-closed de deduplicação/anti-replay;
- controles de execução além da assinatura criptográfica (cadeia de custódia física e testemunho
  independente ou reprodução independente obrigatórios para elegibilidade `H4+`) e lista
  explícita de arrays tratados como conjuntos ordenados por bytes UTF-8.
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
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1.schema.json"
)
EXPECTED_DOMAINS: dict[str, str] = {
    "H01": "Computing Hardware",
    "H02": "Battery & Energy Storage",
    "H03": "Photovoltaics & Solar Energy",
    "H04": "Electronic Systems",
    "H05": "Advanced Materials & Manufacturing",
}
BLOCKED_LITERATURE_CLASSES: tuple[str, ...] = (
    "SCOPUS_SYSTEMATIC_REVIEW",
    "BIM_MQTT_TELEMETRY",
    "CRYOGENIC_CRYSTAL_36K",
    "ACADEMIC_SEMG_PROTOTYPE",
    "SIMULATOR_DSE_AIG",
    "SENSORS_2026",
    "MOHSIN_2026",
    "NENCIU_2026",
    "CHOI_2025",
    "YAN_2026",
    "PIETRALUNGA_2026",
    "SUN_2025",
    "UNILATERAL_SNR_OR_INSUFFICIENT_INFO_SUPPORT",
    "INDICATIVE_EV_SECOND_LIFE_OR_WEEE_TRIAGE",
    "SURFACE_SOIL_SPECTROMETRY_IOT_DRIFT",
    "UNENCAPSULATED_MXENE_BENCH_DRIFT",
    "SATURATED_8BIT_OPEN_RESERVOIR_ELECTROKINETIC_BENCH",
    "IDEAL_RAYTRACING_OR_ISC_ONLY_PV_PROTOTYPE",
    "SYNTHETIC_PNL_FASTICA_WITHOUT_LEO_HIL",
)
H4_PLUS_STATES: tuple[str, ...] = (
    "H4_INDEPENDENT_METROLOGY",
    "H5_PILOT_QUALIFICATION",
    "H6_INDUSTRIALLY_VALIDATED",
)
ORDERED_PIPELINE_STATES: tuple[str, ...] = (
    "PARTNER_AUTHENTICATION",
    "CANONICALIZATION_AND_DIGEST_CHECK",
    "SCHEMA_AND_SI_PROFILE_VALIDATION",
    "ANTI_REPLAY_AND_DEDUP_CHECK",
    "CUSTODY_AND_WITNESS_VERIFICATION",
    "METROLOGY_AND_LITERATURE_GATE",
)
TERMINAL_INGESTION_STATES: tuple[str, ...] = (
    "ACCEPTED",
    "QUARANTINED",
    "REJECTED",
)
EXPECTED_CANONICAL_SET_POINTERS: tuple[str, ...] = (
    "/canonical_set_arrays/set_pointers",
    "/evidence_tags",
    "/metrology_profile/referenced_standards",
    "/verification_tracks",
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


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    """Faz parse de timestamp RFC 3339 UTC estrito."""
    if not value.endswith("Z"):
        return None
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None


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
        if subschema.get("format") == "date-time" and _parse_strict_rfc3339_utc(instance) is None:
            errors.append(f"{path}: timestamp RFC 3339 UTC inválido: {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor {instance!r} menor que minimum={subschema['minimum']}")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor {instance!r} maior que maximum={subschema['maximum']}")
        if "exclusiveMinimum" in subschema and instance <= subschema["exclusiveMinimum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz "
                f"exclusiveMinimum={subschema['exclusiveMinimum']}"
            )
        if "exclusiveMaximum" in subschema and instance >= subschema["exclusiveMaximum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz "
                f"exclusiveMaximum={subschema['exclusiveMaximum']}"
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

    if "anyOf" in subschema:
        branch_results = [
            _evaluate_schema_stdlib(instance, branch, root_schema=root_schema, path=path)
            for branch in subschema["anyOf"]
        ]
        if all(branch_results):
            errors.append(f"{path}: instância não satisfaz nenhuma ramificação de anyOf")

    if "oneOf" in subschema:
        matches = sum(
            not _evaluate_schema_stdlib(instance, branch, root_schema=root_schema, path=path)
            for branch in subschema["oneOf"]
        )
        if matches != 1:
            errors.append(f"{path}: oneOf exige exatamente 1 correspondência (obtido {matches})")

    if "not" in subschema:
        if not _evaluate_schema_stdlib(
            instance, subschema["not"], root_schema=root_schema, path=path
        ):
            errors.append(f"{path}: instância violou restrição negativa 'not'")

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


def _resolve_instance_pointer(instance: dict[str, Any], pointer: str) -> Any:
    """Resolve JSON Pointer RFC 6901 sobre uma instância JSON em modo fail-closed."""
    if not pointer.startswith("/"):
        raise ValueError(f"FAIL_CLOSED: JSON Pointer inválido: {pointer!r}")
    current: Any = instance
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"FAIL_CLOSED: caminho {pointer!r} ausente na instância")
        current = current[part]
    return current


def _validate_cross_field_invariants(schema: dict[str, Any], instance: dict[str, Any]) -> list[str]:
    """Avalia invariantes cruzados fail-closed complementares ao JSON Schema."""
    errors: list[str] = []

    metrology = instance.get("metrology_profile", {})
    if isinstance(metrology, dict):
        calibrated_at = metrology.get("calibrated_at_utc")
        valid_until = metrology.get("calibration_valid_until_utc")
        if isinstance(calibrated_at, str) and isinstance(valid_until, str):
            dt_start = _parse_strict_rfc3339_utc(calibrated_at)
            dt_end = _parse_strict_rfc3339_utc(valid_until)
            if dt_start is not None and dt_end is not None and dt_end <= dt_start:
                errors.append(
                    "FAIL_CLOSED: calibration_valid_until_utc deve ser estritamente posterior "
                    "a calibrated_at_utc"
                )

        domain_id = instance.get("domain_id")
        profiles = schema.get("x-arkhe-contract", {}).get("domain_calibration_profiles", {})
        if isinstance(domain_id, str) and domain_id in profiles:
            domain_profile = profiles[domain_id]
            quantity = metrology.get("quantity")
            si_dim = metrology.get("si_dimension")
            expected_dim = domain_profile.get("si_dimensions", {}).get(quantity)
            if expected_dim is not None and si_dim != expected_dim:
                errors.append(
                    f"FAIL_CLOSED: dimensão SI {si_dim!r} incompatível com grandeza "
                    f"{quantity!r} em {domain_id} (esperado {expected_dim!r})"
                )

    controls = instance.get("beyond_signature_controls", {})
    transition = instance.get("ingestion_state_transition", {})
    if isinstance(controls, dict):
        submitter = controls.get("submitter_entity_id")
        witness = controls.get("witness_or_reproduction_entity_id")
        partner = transition.get("partner_entity_id") if isinstance(transition, dict) else None
        if witness is not None:
            if submitter == witness:
                errors.append(
                    "FAIL_CLOSED: autoverificação proibida — submitter_entity_id não pode "
                    "coincidir com witness_or_reproduction_entity_id"
                )
            if partner == witness:
                errors.append(
                    "FAIL_CLOSED: parceiro remetente não pode atuar como testemunha ou "
                    "reprodutor independente"
                )

    canonical_decl = instance.get("canonical_set_arrays", {})
    if isinstance(canonical_decl, dict):
        declared_pointers = canonical_decl.get("set_pointers", [])
        expected_pointers = (
            schema.get("x-arkhe-contract", {})
            .get("canonical_utf8_byte_ordered_sets", {})
            .get("set_pointers", [])
        )
        if declared_pointers != expected_pointers:
            errors.append(
                "FAIL_CLOSED: canonical_set_arrays.set_pointers diverge do catálogo canônico "
                f"ordenado por bytes UTF-8: obtido={declared_pointers!r}, "
                f"esperado={expected_pointers!r}"
            )
        if isinstance(declared_pointers, list):
            for pointer in declared_pointers:
                if not isinstance(pointer, str):
                    continue
                try:
                    arr = _resolve_instance_pointer(instance, pointer)
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                if not isinstance(arr, list) or not all(isinstance(x, str) for x in arr):
                    errors.append(f"FAIL_CLOSED: {pointer} deve ser lista de strings")
                    continue
                encoded = [item.encode("utf-8") for item in arr]
                if len(set(encoded)) != len(encoded):
                    errors.append(f"FAIL_CLOSED: conjunto canônico {pointer} contém duplicatas")
                elif encoded != sorted(encoded):
                    errors.append(
                        f"FAIL_CLOSED: conjunto canônico {pointer} não está ordenado "
                        "estritamente por bytes UTF-8"
                    )

    return errors


def validate_record(schema: dict[str, Any], instance: dict[str, Any]) -> list[str]:
    """Valida instância com jsonschema Draft 2020-12 (quando instalado), stdlib e invariantes cruzados."""
    stdlib_errors = _evaluate_schema_stdlib(instance, schema, root_schema=schema)
    if Draft202012Validator is not None and FormatChecker is not None:
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        js_errors = [err.message for err in validator.iter_errors(instance)]
        assert bool(stdlib_errors) == bool(js_errors), (
            f"Divergência entre avaliador stdlib e jsonschema: "
            f"stdlib={stdlib_errors!r}, jsonschema={js_errors!r}"
        )
        schema_errors = js_errors
    else:
        schema_errors = stdlib_errors

    cross_errors = _validate_cross_field_invariants(schema, instance)
    return schema_errors + cross_errors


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


def _resolve_schema_property_pointer(schema: dict[str, Any], pointer: str) -> dict[str, Any]:
    """Resolve JSON Pointer de instância sobre a árvore de `properties`/$ref do JSON Schema."""
    if not pointer.startswith("/"):
        raise ValueError(f"FAIL_CLOSED: JSON Pointer inválido: {pointer!r}")
    node: dict[str, Any] = schema
    for segment in pointer[1:].split("/"):
        if "$ref" in node:
            node = _resolve_json_pointer(schema, node["$ref"])
        props = node.get("properties", {})
        if segment not in props:
            raise ValueError(f"FAIL_CLOSED: ponteiro {pointer!r} não existe no schema")
        node = props[segment]
        if "$ref" in node:
            node = _resolve_json_pointer(schema, node["$ref"])
    return node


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
    quantity: str = "CLOCK_FREQUENCY",
    canonical_si_unit: str = "Hz",
    si_dimension: str = "T^-1",
    measured_value: float = 3.2e9,
    target_maturity_state: str = "H4_INDEPENDENT_METROLOGY",
    evidence_classification: str = "INDEPENDENT_METROLOGY_REPORT",
    h4_plus_eligible: bool = True,
    from_state: str = "METROLOGY_AND_LITERATURE_GATE",
    to_state: str = "ACCEPTED",
    replay_detected: bool = False,
    duplicate_conflict_detected: bool = False,
    custody_continuous: bool = True,
    independent_witness_present: bool = True,
    independent_reproduction_verified: bool = False,
    witness_or_reproduction_entity_id: str | None = "nmi-independent-witness-01",
    witness_or_reproduction_evidence_digest: str | None = "sha256:" + "d" * 64,
    referenced_standards: list[str] | None = None,
    verification_tracks: list[str] | None = None,
    evidence_tags: list[str] | None = None,
) -> dict[str, Any]:
    """Constrói registro normativo base válido para avaliação contra o contrato."""
    return {
        "schema_version": "arkhe.hardware.domain_profiles_ingestion.v0.1",
        "contract_id": "ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1",
        "state_machine_id": "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1",
        "record_id": f"hdpi-{domain_id.lower()}-{from_state.lower()}-to-{to_state.lower()}",
        "domain_id": domain_id,
        "target_maturity_state": target_maturity_state,
        "authority_eligible": False,
        "self_verification_allowed": False,
        "metrology_profile": {
            "quantity": quantity,
            "canonical_si_unit": canonical_si_unit,
            "si_dimension": si_dimension,
            "measured_value": measured_value,
            "expanded_uncertainty": {
                "value": 0.015,
                "unit": canonical_si_unit,
                "coverage_factor_k": 2.0,
                "confidence_level_percent": 95.45,
            },
            "calibration_certificate_id": "cert-iso17025-2026-0001",
            "calibrated_at_utc": "2026-06-01T10:00:00Z",
            "calibration_valid_until_utc": "2027-06-01T10:00:00Z",
            "referenced_standards": (
                referenced_standards
                if referenced_standards is not None
                else ["ISO/IEC 17025", "JCGM 100:2008 (GUM)"]
            ),
        },
        "evidence_classification": evidence_classification,
        "h4_plus_eligible": h4_plus_eligible,
        "ingestion_state_transition": {
            "from_state": from_state,
            "to_state": to_state,
            "partner_entity_id": "partner-lab-external-01",
            "transition_reason": "Transição determinística auditada no pipeline de ingestão.",
            "original_preservation": {
                "silent_original_overwrite_allowed": False,
                "original_artifact_immutable": True,
                "append_only_supersession_required": True,
                "original_artifact_digest": "sha256:" + "a" * 64,
                "supersedes_artifact_digest": None,
            },
            "dedup_and_anti_replay": {
                "idempotency_key": "idem-partner-lab-01-seq-0001",
                "nonce": "nonce-20261231-00000001",
                "ingestion_sequence_number": 1,
                "replay_window_seconds": 300,
                "replay_detected": replay_detected,
                "duplicate_conflict_detected": duplicate_conflict_detected,
                "duplicate_payload_policy": (
                    "IDEMPOTENT_RETURN_EXISTING_ON_EXACT_DIGEST_REJECT_CONFLICT"
                ),
                "conflicting_digest_action": "REJECTED",
                "replay_detected_action": "REJECTED",
            },
        },
        "beyond_signature_controls": {
            "signature_alone_sufficient": False,
            "submitter_entity_id": "arkhe-submitter-team-01",
            "physical_chain_of_custody": {
                "sample_id": "sample-hw-001",
                "tamper_evident_seal_id": "seal-te-2026-991",
                "custody_handoff_log_digest": "sha256:" + "b" * 64,
                "custodian_entity_id": "custodian-accredited-vault-01",
                "custody_continuous": custody_continuous,
            },
            "independent_witness_present": independent_witness_present,
            "independent_reproduction_verified": independent_reproduction_verified,
            "witness_or_reproduction_entity_id": witness_or_reproduction_entity_id,
            "witness_or_reproduction_evidence_digest": witness_or_reproduction_evidence_digest,
        },
        "canonical_set_arrays": {
            "sort_order": "UTF8_BYTE_ORDER_ASC",
            "duplicate_policy": "REJECT_FAIL_CLOSED",
            "set_pointers": list(EXPECTED_CANONICAL_SET_POINTERS),
        },
        "verification_tracks": (
            verification_tracks
            if verification_tracks is not None
            else [
                "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
                "VT06_INDEPENDENT_ACCREDITED_METROLOGY",
            ]
        ),
        "evidence_tags": (
            evidence_tags if evidence_tags is not None else ["custody-verified", "si-calibrated"]
        ),
        "artifact_digest": "sha256:" + "c" * 64,
        "summary": "Registro de ingestão metrológica SI com custódia física e testemunho independente.",
        "recorded_at_utc": "2026-12-31T12:00:00Z",
        "immutable_contract_refs": {
            "domains_maturity_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
            ),
            "metrology_hse_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json"
            ),
            "provenance_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
            ),
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def test_exact_coverage_of_h01_h05_si_profiles_state_machine_and_canonical_sets() -> None:
    """Valida cobertura exata de H01–H05, máquina de estados, objetos fechados e conjuntos UTF-8."""
    schema = _load_schema()

    assert schema["$schema"] == EXPECTED_DRAFT
    assert schema["$id"] == EXPECTED_SCHEMA_ID

    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    assert not closed_errors, f"Objetos abertos encontrados no schema: {closed_errors}"

    meta = schema["x-arkhe-contract"]
    assert meta["contract_id"] == "ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1"
    assert meta["state_machine_id"] == "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1"

    # 1. Perfis de calibração e unidades/dimensões SI por domínio H01–H05.
    profiles = meta["domain_calibration_profiles"]
    assert set(profiles.keys()) == set(EXPECTED_DOMAINS.keys())
    for code, expected_name in EXPECTED_DOMAINS.items():
        entry = profiles[code]
        assert entry["code"] == code
        assert entry["name"] == expected_name
        assert len(entry["admissible_quantities"]) >= 6
        assert len(entry["canonical_si_units"]) >= 5
        assert set(entry["si_dimensions"].keys()) == set(entry["admissible_quantities"])
        assert entry["min_coverage_factor_k"] >= 2
        assert entry["min_confidence_level_percent"] >= 95

    # 2. Travas explícitas de classificação de evidência de literatura bloqueadas para H4–H6.
    blocked_entries = meta["literature_evidence_locks"]["blocked_for_h4_h6"]
    assert len(blocked_entries) == 19
    assert tuple(item["classification"] for item in blocked_entries) == BLOCKED_LITERATURE_CLASSES
    assert all(item["h4_plus_eligible"] is False for item in blocked_entries)
    assert all(item["max_maturity_state"] not in H4_PLUS_STATES for item in blocked_entries)

    # 3. Máquina de estados determinística ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.
    sm = meta["ingestion_state_machine"]
    assert sm["state_machine_id"] == "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1"
    assert sm["initial_state"] == "PARTNER_AUTHENTICATION"
    assert tuple(sm["ordered_pipeline_states"]) == ORDERED_PIPELINE_STATES
    assert tuple(sm["terminal_states"]) == TERMINAL_INGESTION_STATES
    for term in TERMINAL_INGESTION_STATES:
        assert sm["transitions"][term] == []

    # 4. Lista explícita de arrays tratados como conjuntos ordenados por bytes UTF-8.
    canonical_sets = meta["canonical_utf8_byte_ordered_sets"]
    assert canonical_sets["sort_order"] == "UTF8_BYTE_ORDER_ASC"
    assert canonical_sets["duplicate_policy"] == "REJECT_FAIL_CLOSED"
    pointers = canonical_sets["set_pointers"]
    assert tuple(pointers) == EXPECTED_CANONICAL_SET_POINTERS
    assert [p.encode("utf-8") for p in pointers] == sorted(p.encode("utf-8") for p in pointers)
    for pointer in pointers:
        prop_schema = _resolve_schema_property_pointer(schema, pointer)
        assert prop_schema.get("type") == "array", f"{pointer} não é array no schema"
        assert prop_schema.get("uniqueItems") is True, f"{pointer} deve declarar uniqueItems: true"


def test_valid_records_across_domains_transitions_and_h4_plus_custody() -> None:
    """Valida registros legítimos nos 5 domínios, na máquina de estados e em H4+."""
    schema = _load_schema()

    # 1. Um registro válido H4+ por domínio H01–H05 (alternando testemunho e reprodução).
    domain_samples = [
        ("H01", "CLOCK_FREQUENCY", "Hz", "T^-1", 3.5e9, True, False),
        ("H02", "SPECIFIC_ENERGY", "J/kg", "L^2*T^-2", 9.0e5, False, True),
        ("H03", "SOLAR_IRRADIANCE", "W/m^2", "M*T^-3", 1000.0, True, False),
        ("H04", "ELECTRICAL_RESISTANCE", "Ohm", "M*L^2*T^-3*I^-2", 50.0, False, True),
        ("H05", "TENSILE_STRESS", "Pa", "M*L^-1*T^-2", 4.5e8, True, True),
    ]
    for domain_id, qty, unit, dim, val, witness_ok, repro_ok in domain_samples:
        rec = _base_record(
            domain_id=domain_id,
            quantity=qty,
            canonical_si_unit=unit,
            si_dimension=dim,
            measured_value=val,
            independent_witness_present=witness_ok,
            independent_reproduction_verified=repro_ok,
        )
        errors = validate_record(schema, rec)
        assert not errors, f"Registro válido de {domain_id} rejeitado: {errors}"

    # 2. Todas as transições determinísticas legais do pipeline e saídas QUARANTINED/REJECTED.
    legal_edges = [
        ("PARTNER_AUTHENTICATION", "CANONICALIZATION_AND_DIGEST_CHECK"),
        ("CANONICALIZATION_AND_DIGEST_CHECK", "SCHEMA_AND_SI_PROFILE_VALIDATION"),
        ("SCHEMA_AND_SI_PROFILE_VALIDATION", "ANTI_REPLAY_AND_DEDUP_CHECK"),
        ("ANTI_REPLAY_AND_DEDUP_CHECK", "CUSTODY_AND_WITNESS_VERIFICATION"),
        ("CUSTODY_AND_WITNESS_VERIFICATION", "METROLOGY_AND_LITERATURE_GATE"),
        ("METROLOGY_AND_LITERATURE_GATE", "ACCEPTED"),
        ("PARTNER_AUTHENTICATION", "QUARANTINED"),
        ("ANTI_REPLAY_AND_DEDUP_CHECK", "REJECTED"),
        ("METROLOGY_AND_LITERATURE_GATE", "QUARANTINED"),
    ]
    for src, dst in legal_edges:
        rec = _base_record(from_state=src, to_state=dst)
        errors = validate_record(schema, rec)
        assert not errors, f"Transição legal {src} -> {dst} rejeitada: {errors}"

    # 3. Classes de literatura/protótipo/simulador aceitas apenas abaixo de H4 (H0–H3).
    literature_allowed = [
        ("SCOPUS_SYSTEMATIC_REVIEW", "H1_THEORETICAL_MODEL"),
        ("BIM_MQTT_TELEMETRY", "H3_LAB_PROTOTYPE"),
        ("CRYOGENIC_CRYSTAL_36K", "H3_LAB_PROTOTYPE"),
        ("ACADEMIC_SEMG_PROTOTYPE", "H3_LAB_PROTOTYPE"),
        ("SIMULATOR_DSE_AIG", "H2_COMPUTATIONAL_SIMULATION"),
        ("SENSORS_2026", "H3_LAB_PROTOTYPE"),
        ("MOHSIN_2026", "H3_LAB_PROTOTYPE"),
        ("NENCIU_2026", "H3_LAB_PROTOTYPE"),
        ("CHOI_2025", "H3_LAB_PROTOTYPE"),
        ("YAN_2026", "H3_LAB_PROTOTYPE"),
        ("PIETRALUNGA_2026", "H3_LAB_PROTOTYPE"),
        ("SUN_2025", "H3_LAB_PROTOTYPE"),
        ("UNILATERAL_SNR_OR_INSUFFICIENT_INFO_SUPPORT", "H3_LAB_PROTOTYPE"),
        ("INDICATIVE_EV_SECOND_LIFE_OR_WEEE_TRIAGE", "H3_LAB_PROTOTYPE"),
        ("SURFACE_SOIL_SPECTROMETRY_IOT_DRIFT", "H3_LAB_PROTOTYPE"),
        ("UNENCAPSULATED_MXENE_BENCH_DRIFT", "H3_LAB_PROTOTYPE"),
        ("SATURATED_8BIT_OPEN_RESERVOIR_ELECTROKINETIC_BENCH", "H3_LAB_PROTOTYPE"),
        ("IDEAL_RAYTRACING_OR_ISC_ONLY_PV_PROTOTYPE", "H3_LAB_PROTOTYPE"),
        ("SYNTHETIC_PNL_FASTICA_WITHOUT_LEO_HIL", "H2_COMPUTATIONAL_SIMULATION"),
    ]
    for classification, target_state in literature_allowed:
        rec = _base_record(
            target_maturity_state=target_state,
            evidence_classification=classification,
            h4_plus_eligible=False,
            independent_witness_present=False,
            independent_reproduction_verified=False,
            witness_or_reproduction_entity_id=None,
            witness_or_reproduction_evidence_digest=None,
        )
        errors = validate_record(schema, rec)
        assert not errors, (
            f"Registro não-H4+ ({classification} -> {target_state}) rejeitado: {errors}"
        )


def test_domain_profiles_ingestion_transitions_and_literature_locks_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório (fail-closed): bloqueia literatura em H4–H6, saltos de estado, sobrescrita, replay, falta de custódia/testemunho e conjuntos fora de ordem UTF-8."""
    # 0. Falha fechada quando o schema está ausente.
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        _load_schema(tmp_path)

    schema = _load_schema()

    # 1. Bloqueio de promoção de todas as 5 classes de literatura/protótipo/simulador para H4–H6.
    for blocked_class in BLOCKED_LITERATURE_CLASSES:
        for h4_plus_state in H4_PLUS_STATES:
            promoted_lit = _base_record(
                target_maturity_state=h4_plus_state,
                evidence_classification=blocked_class,
                h4_plus_eligible=True,
            )
            assert validate_record(schema, promoted_lit), (
                f"{blocked_class} promovido para {h4_plus_state} deveria ser rejeitado fail-closed!"
            )

            # Mesmo com h4_plus_eligible=False, tentar atingir H4–H6 deve falhar fechado.
            promoted_lit_false = _base_record(
                target_maturity_state=h4_plus_state,
                evidence_classification=blocked_class,
                h4_plus_eligible=False,
            )
            assert validate_record(schema, promoted_lit_false), (
                f"{blocked_class} com target {h4_plus_state} deveria ser rejeitado fail-closed!"
            )

    # Scopus, simulador DSE/AIG e simulação sintética PNL/FastICA tampouco podem promover para H3_LAB_PROTOTYPE.
    for non_physical_class in (
        "SCOPUS_SYSTEMATIC_REVIEW",
        "SIMULATOR_DSE_AIG",
        "SYNTHETIC_PNL_FASTICA_WITHOUT_LEO_HIL",
    ):
        bad_h3 = _base_record(
            target_maturity_state="H3_LAB_PROTOTYPE",
            evidence_classification=non_physical_class,
            h4_plus_eligible=False,
        )
        assert validate_record(schema, bad_h3), (
            f"{non_physical_class} não pode promover para H3_LAB_PROTOTYPE!"
        )

    # 2. Máquina de estados: bloqueia saltos diretos para ACCEPTED, regressões e saída de estado terminal.
    illegal_edges = [
        ("PARTNER_AUTHENTICATION", "ACCEPTED"),
        ("CANONICALIZATION_AND_DIGEST_CHECK", "ACCEPTED"),
        ("SCHEMA_AND_SI_PROFILE_VALIDATION", "ACCEPTED"),
        ("ANTI_REPLAY_AND_DEDUP_CHECK", "ACCEPTED"),
        ("CUSTODY_AND_WITNESS_VERIFICATION", "ACCEPTED"),
        ("PARTNER_AUTHENTICATION", "ANTI_REPLAY_AND_DEDUP_CHECK"),
        ("METROLOGY_AND_LITERATURE_GATE", "PARTNER_AUTHENTICATION"),
        ("ACCEPTED", "REJECTED"),
        ("QUARANTINED", "ACCEPTED"),
        ("REJECTED", "PARTNER_AUTHENTICATION"),
    ]
    for src, dst in illegal_edges:
        bad_edge = _base_record(from_state=src, to_state=dst)
        assert validate_record(schema, bad_edge), (
            f"Transição ilegal {src} -> {dst} deveria ser rejeitada fail-closed!"
        )

    # 3. Vedação de sobrescrita silenciosa de originais e regras de deduplicação/anti-replay.
    silent_overwrite = _base_record()
    silent_overwrite["ingestion_state_transition"]["original_preservation"][
        "silent_original_overwrite_allowed"
    ] = True
    assert validate_record(schema, silent_overwrite), (
        "Sobrescrita silenciosa de originais deveria ser rejeitada!"
    )

    mutable_original = _base_record()
    mutable_original["ingestion_state_transition"]["original_preservation"][
        "original_artifact_immutable"
    ] = False
    assert validate_record(schema, mutable_original), (
        "original_artifact_immutable=False deveria ser rejeitado!"
    )

    replay_not_rejected = _base_record(
        from_state="ANTI_REPLAY_AND_DEDUP_CHECK",
        to_state="CUSTODY_AND_WITNESS_VERIFICATION",
        replay_detected=True,
    )
    assert validate_record(schema, replay_not_rejected), (
        "Replay detectado sem transição para REJECTED deveria ser rejeitado!"
    )

    conflict_not_rejected = _base_record(
        from_state="ANTI_REPLAY_AND_DEDUP_CHECK",
        to_state="QUARANTINED",
        duplicate_conflict_detected=True,
    )
    assert validate_record(schema, conflict_not_rejected), (
        "Conflito de digest em deduplicação sem transição para REJECTED deveria ser rejeitado!"
    )

    # 4. Controles além da assinatura: H4+ exige custódia física contínua e testemunho OU reprodução independente.
    signature_only = _base_record()
    signature_only["beyond_signature_controls"]["signature_alone_sufficient"] = True
    assert validate_record(schema, signature_only), (
        "signature_alone_sufficient=True deveria ser rejeitado!"
    )

    broken_custody_h4 = _base_record(custody_continuous=False)
    assert validate_record(schema, broken_custody_h4), (
        "H4+ com cadeia de custódia física descontínua deveria ser rejeitado!"
    )

    no_witness_or_repro_h4 = _base_record(
        independent_witness_present=False,
        independent_reproduction_verified=False,
    )
    assert validate_record(schema, no_witness_or_repro_h4), (
        "H4+ sem testemunho independente nem reprodução independente deveria ser rejeitado!"
    )

    self_witness_h4 = _base_record(
        witness_or_reproduction_entity_id="arkhe-submitter-team-01",
    )
    assert validate_record(schema, self_witness_h4), (
        "Autotestemunho (submitter == witness) deveria ser rejeitado fail-closed!"
    )

    aaca_witness_h4 = _base_record(
        witness_or_reproduction_entity_id="aaca-observer-01",
    )
    assert validate_record(schema, aaca_witness_h4), (
        "AACA como testemunha ou reprodutor independente deveria ser rejeitado fail-closed!"
    )

    # 5. Perfil metrológico SI por domínio: unidade/dimensão incompatível e calibração expirada falham fechado.
    wrong_domain_unit = _base_record(
        domain_id="H02",
        quantity="CELL_VOLTAGE",
        canonical_si_unit="Hz",
        si_dimension="M*L^2*T^-3*I^-1",
    )
    assert validate_record(schema, wrong_domain_unit), (
        "Unidade SI incompatível com domínio H02 deveria ser rejeitada!"
    )

    wrong_dimension = _base_record(
        domain_id="H01",
        quantity="CLOCK_FREQUENCY",
        canonical_si_unit="Hz",
        si_dimension="M*L^2*T^-3",
    )
    assert validate_record(schema, wrong_dimension), (
        "Dimensão SI incompatível com CLOCK_FREQUENCY deveria ser rejeitada!"
    )

    expired_calibration = _base_record()
    expired_calibration["metrology_profile"]["calibration_valid_until_utc"] = "2026-05-01T10:00:00Z"
    assert validate_record(schema, expired_calibration), (
        "Calibração com validade anterior a calibrated_at_utc deveria ser rejeitada!"
    )

    zero_uncertainty = _base_record()
    zero_uncertainty["metrology_profile"]["expanded_uncertainty"]["value"] = 0
    assert validate_record(schema, zero_uncertainty), (
        "Incerteza expandida nula deveria ser rejeitada!"
    )

    # 6. Conjuntos canônicos ordenados por bytes UTF-8: desordenação ou duplicatas falham fechado.
    unsorted_tags = _base_record(evidence_tags=["si-calibrated", "custody-verified"])
    assert validate_record(schema, unsorted_tags), (
        "Array /evidence_tags fora da ordem de bytes UTF-8 deveria ser rejeitado!"
    )

    unsorted_standards = _base_record(referenced_standards=["JCGM 100:2008 (GUM)", "ISO/IEC 17025"])
    assert validate_record(schema, unsorted_standards), (
        "Array /metrology_profile/referenced_standards fora da ordem UTF-8 deveria ser rejeitado!"
    )

    duplicate_tracks = copy.deepcopy(_base_record())
    duplicate_tracks["verification_tracks"] = [
        "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
        "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
    ]
    assert validate_record(schema, duplicate_tracks), (
        "Duplicata em /verification_tracks deveria ser rejeitada fail-closed!"
    )

    # 7. Autoridade executiva e autoverificação continuam estritamente bloqueadas.
    authority_tampered = _base_record()
    authority_tampered["authority_eligible"] = True
    assert validate_record(schema, authority_tampered), (
        "authority_eligible=True deveria ser rejeitado!"
    )


@pytest.mark.parametrize("blocked_class", BLOCKED_LITERATURE_CLASSES)
@pytest.mark.parametrize("h4_plus_state", H4_PLUS_STATES)
def test_all_12_blocked_literature_categories_block_h4_h6_promotion(
    blocked_class: str,
    h4_plus_state: str,
) -> None:
    """Verifica que todas as 19 categorias bloqueadas de literatura e extrapolação impedem promoção H4–H6 (fail-closed)."""
    schema = _load_schema()
    assert len(BLOCKED_LITERATURE_CLASSES) == 19

    promoted_true = _base_record(
        target_maturity_state=h4_plus_state,
        evidence_classification=blocked_class,
        h4_plus_eligible=True,
    )
    assert validate_record(schema, promoted_true), (
        f"{blocked_class} promovido para {h4_plus_state} com h4_plus_eligible=True "
        "deveria ser rejeitado fail-closed!"
    )

    promoted_false = _base_record(
        target_maturity_state=h4_plus_state,
        evidence_classification=blocked_class,
        h4_plus_eligible=False,
    )
    assert validate_record(schema, promoted_false), (
        f"{blocked_class} promovido para {h4_plus_state} com h4_plus_eligible=False "
        "deveria ser rejeitado fail-closed!"
    )
