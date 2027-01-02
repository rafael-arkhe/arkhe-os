"""Suíte consumidora fail-closed para ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json` usando apenas
a biblioteca padrão do Python + `pytest` (compatível com `.github/workflows/contracts-guard.yml`
sem dependências externas, executando também validação cruzada com `jsonschema` quando
disponível), garantindo:
- fechamento recursivo de objetos estruturais (`additionalProperties: false`);
- fronteira estritamente somente leitura (`access_mode: READ_ONLY`, `mutates_aos_hw_001: false`,
  `redefines_os_hardware_contract: false`) composta por `$ref` com `AOS-HW-001.schema.json`
  (perfil `AOS-HW-REF-001` em nível de SO sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`);
- composição somente leitura por `$ref` com `AOS-PROVENANCE-001.schema.json`;
- vínculo fechado aos invariantes `HW-I01..I12` e à escada de homologação `H0–H6`;
- travas fail-closed de inventário de Fase 0 (`PHASE_0_INVENTORY`), bloqueando promoção
  silenciosa de implementação, congelamento, aquisição de hardware, tapeout, portões
  `H1–H6` ou atestações de cadeia de suprimentos;
- propagação fail-closed de `BOOT_BLOCKED` em `AOS-HW-001` para `BLOCKED` e `H0`, além
  da proibição permanente de elegibilidade de autoridade (`authority_eligible: false`).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json")
AOS_HW_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json"
)
EXPECTED_AOS_HW_REF = "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json"
EXPECTED_AOS_HW_SHA256 = "024ac415e3e76804bff12f1b6f026dc24a4f8ed50268e9eb46453f031543b1a7"
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"HW-I{idx:02d}" for idx in range(1, 13))
EXPECTED_HOMOLOGATION_GATES: tuple[str, ...] = ("H0", "H1", "H2", "H3", "H4", "H5", "H6")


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


def _ecma_pattern_to_python(pattern: str) -> str:
    """Converte âncora `$` não escapada fora de `[...]` em `\\Z` (paridade ECMA-262)."""
    out: list[str] = []
    in_char_class = False
    char_class_pos = 0
    escaped = False
    for ch in pattern:
        if escaped:
            out.append(ch)
            escaped = False
            if in_char_class:
                char_class_pos += 1
        elif ch == "\\":
            out.append(ch)
            escaped = True
        elif in_char_class:
            out.append(ch)
            if ch == "]" and char_class_pos > 0:
                in_char_class = False
            elif ch == "^" and char_class_pos == 0:
                pass
            else:
                char_class_pos += 1
        elif ch == "[":
            in_char_class = True
            char_class_pos = 0
            out.append(ch)
        elif ch == "$":
            out.append(r"\Z")
        else:
            out.append(ch)
    return "".join(out)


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
        if (
            "pattern" in subschema
            and re.search(_ecma_pattern_to_python(subschema["pattern"]), instance) is None
        ):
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


def _evaluate_with_jsonschema_if_installed(
    instance: Any,
    schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
) -> list[str] | None:
    """Executa validação cruzada com jsonschema Draft202012Validator quando disponível."""
    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        return None

    jsonschema.Draft202012Validator.check_schema(schema)
    ref_registry = Registry().with_resources(
        [(uri, Resource.from_contents(doc)) for uri, doc in registry.items()]
    )
    format_checker = jsonschema.FormatChecker()

    @format_checker.checks("date-time")
    def _check_dt(val: object) -> bool:
        return isinstance(val, str) and _check_strict_rfc3339_utc(val)

    validator = jsonschema.Draft202012Validator(
        schema,
        registry=ref_registry,
        format_checker=format_checker,
    )
    return [err.message for err in validator.iter_errors(instance)]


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
    """Carrega o schema principal e os schemas referenciados em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    hw_path = repo_root / AOS_HW_SCHEMA_REL_PATH
    if not hw_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {AOS_HW_SCHEMA_REL_PATH.as_posix()}"
        )

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    hw_schema = json.loads(hw_path.read_text(encoding="utf-8"))
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))
    registry = {
        EXPECTED_AOS_HW_REF: hw_schema,
        EXPECTED_PROVENANCE_REF: provenance_schema,
    }
    return schema, registry


def _valid_aos_hw_001_snapshot(*, compliance_status: str = "CONFORMANT") -> dict[str, Any]:
    """Retorna snapshot válido conforme docs/contracts/AOS-HW-001.schema.json."""
    if compliance_status == "BOOT_BLOCKED":
        return {
            "schema_version": "aos.hw.inventory.v1",
            "contract_id": "AOS-HW-001",
            "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
            "hardware_profile_id": "AOS-HW-REF-001",
            "discovery_id": "disc-hw-rd-blocked-001",
            "boot_id": "boot-hw-rd-blocked-001",
            "observed_at_monotonic_ns": 1_500_000_000,
            "cpu": {
                "architecture": "x86_64",
                "virtualization_extensions": True,
                "nx_bit_enabled": True,
                "logical_cores": 8,
            },
            "firmware": {
                "firmware_type": "UEFI",
                "secure_boot_supported": True,
                "secure_boot_mode": "ENFORCING",
                "vendor": "Arkhe Reference Firmware",
                "version": "1.0.0",
            },
            "tpm": {
                "present": False,
                "spec_version": None,
                "policy_on_absence": "BLOCK_BOOT",
                "pcr_banks": [],
            },
            "memory": {
                "total_mib": 16384,
                "recommended_mib": 16384,
            },
            "storage": {
                "device_kind": "NVME",
                "trim_supported": True,
                "smart_supported": True,
                "luks2_capable": True,
                "recovery_key_off_volume": True,
            },
            "iommu": {
                "present": True,
                "technology": "INTEL_VTD",
                "dma_remapping_enforced": True,
            },
            "recovery_media": {
                "external_signed_media_supported": True,
                "signature_verified": True,
            },
            "compliance_status": "BOOT_BLOCKED",
            "blocking_reasons": ["TPM 2.0 ausente sob política BLOCK_BOOT (AOS-FX-034)."],
            "inventory_digest": "sha256:" + "d" * 64,
        }

    return {
        "schema_version": "aos.hw.inventory.v1",
        "contract_id": "AOS-HW-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "hardware_profile_id": "AOS-HW-REF-001",
        "discovery_id": "disc-hw-rd-001",
        "boot_id": "boot-hw-rd-001",
        "observed_at_monotonic_ns": 1_200_000_000,
        "cpu": {
            "architecture": "x86_64",
            "virtualization_extensions": True,
            "nx_bit_enabled": True,
            "logical_cores": 8,
        },
        "firmware": {
            "firmware_type": "UEFI",
            "secure_boot_supported": True,
            "secure_boot_mode": "ENFORCING",
            "vendor": "Arkhe Reference Firmware",
            "version": "1.0.0",
        },
        "tpm": {
            "present": True,
            "spec_version": "TPM_2_0",
            "policy_on_absence": "BLOCK_BOOT",
            "pcr_banks": ["SHA256"],
        },
        "memory": {
            "total_mib": 16384,
            "recommended_mib": 16384,
        },
        "storage": {
            "device_kind": "NVME",
            "trim_supported": True,
            "smart_supported": True,
            "luks2_capable": True,
            "recovery_key_off_volume": True,
        },
        "iommu": {
            "present": True,
            "technology": "INTEL_VTD",
            "dma_remapping_enforced": True,
        },
        "recovery_media": {
            "external_signed_media_supported": True,
            "signature_verified": True,
        },
        "compliance_status": "CONFORMANT",
        "blocking_reasons": [],
        "inventory_digest": "sha256:" + "c" * 64,
    }


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hw-rd-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "hw-rd-inventory-collector-01",
        "independent_verifier_identity_ref": "hw-rd-independent-verifier-02",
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


def _valid_phase0_inventory_record() -> dict[str, Any]:
    """Retorna registro válido em PHASE_0_INVENTORY com todas as travas ativas."""
    return {
        "schema_version": "arkhe.hardware_rd.supply_chain_boundary.v0.1",
        "contract_id": "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1",
        "record_id": "hw-rd-phase0-001",
        "epistemic_status": "SPECIFIED_DRAFT",
        "authority_eligible": False,
        "homologation_gate": "H0",
        "invariants_bound": list(EXPECTED_INVARIANTS),
        "phase_0_locks": {
            "phase": "PHASE_0_INVENTORY",
            "implementation_authorized": False,
            "freeze_authorized": False,
            "hardware_procurement_authorized": False,
            "manufacturing_tapeout_authorized": False,
            "legacy_artifacts_demarcated": False,
            "FACILITIES": "NOT_INVENTORIED",
            "EQUIPMENT": "NOT_INVENTORIED",
            "PARTNERSHIPS": "NOT_ESTABLISHED",
            "EXTERNAL_RESEARCH_NETWORK": "NOT_ESTABLISHED",
            "lock_reason": (
                "Fase 0 de inventário ativa: implementação, congelamento, aquisição e tapeout "
                "permanecem bloqueados até demarcação de artefatos legados e evidência H1–H6."
            ),
        },
        "aos_hw_001_boundary": {
            "target_contract_id": "AOS-HW-001",
            "target_schema_id": EXPECTED_AOS_HW_REF,
            "target_schema_sha256": EXPECTED_AOS_HW_SHA256,
            "target_substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
            "reference_hardware_profile": "AOS-HW-REF-001",
            "access_mode": "READ_ONLY",
            "mutation_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            "os_layer_only": True,
            "arkhe_os_absorbs_physical_lab_rd": False,
            "mutates_aos_hw_001": False,
            "redefines_os_hardware_contract": False,
            "os_inventory_snapshot": _valid_aos_hw_001_snapshot(compliance_status="CONFORMANT"),
        },
        "supply_chain_scope": {
            "stage": "RD_LITERATURE_AND_INVENTORY",
            "bom_digest": "sha256:" + "a" * 64,
            "supplier_attestation_verified": False,
            "origin_traceability_verified": False,
            "counterfeit_screening_passed": False,
            "export_control_reviewed": False,
            "reject_unqualified_suppliers": True,
            "lot_and_serial_traceability_required": True,
            "quarantine_on_unverified_lot": True,
            "external_partner_evidence_delegation_permitted": False,
            "external_partner_may_authoritatively_certify": False,
            "independent_internal_verification_required": True,
            "external_reports_classification": "NON_AUTHORITATIVE_INPUT_ONLY",
        },
        "provenance": _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:15:00Z",
        "immutable_contract_refs": {
            "hw_contract_id": EXPECTED_AOS_HW_REF,
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_boot_blocked_record() -> dict[str, Any]:
    """Retorna registro válido com propagação fail-closed de BOOT_BLOCKED em AOS-HW-001."""
    doc = _valid_phase0_inventory_record()
    doc["record_id"] = "hw-rd-boot-blocked-001"
    doc["epistemic_status"] = "BLOCKED"
    doc["homologation_gate"] = "H0"
    doc["aos_hw_001_boundary"]["os_inventory_snapshot"] = _valid_aos_hw_001_snapshot(
        compliance_status="BOOT_BLOCKED"
    )
    return doc


def _valid_post_phase0_h4_record() -> dict[str, Any]:
    """Retorna registro válido pós-Fase 0 qualificado em H4 com todos os controles verificados."""
    doc = _valid_phase0_inventory_record()
    doc["record_id"] = "hw-rd-pilot-h4-001"
    doc["epistemic_status"] = "VERIFIED_IN_SCOPE"
    doc["homologation_gate"] = "H4"
    doc["phase_0_locks"] = {
        "phase": "PHASE_2_PILOT_SUPPLY_CHAIN",
        "implementation_authorized": True,
        "freeze_authorized": False,
        "hardware_procurement_authorized": True,
        "manufacturing_tapeout_authorized": False,
        "legacy_artifacts_demarcated": True,
        "FACILITIES": "INVENTORIED_VERIFIED",
        "EQUIPMENT": "INVENTORIED_VERIFIED",
        "PARTNERSHIPS": "FORMALLY_ESTABLISHED",
        "EXTERNAL_RESEARCH_NETWORK": "FORMALLY_ESTABLISHED",
        "lock_reason": "Piloto H4 autorizado após fechamento da Fase 0 e demarcação de legados.",
    }
    doc["supply_chain_scope"] = {
        "stage": "FOUNDRY_PILOT",
        "bom_digest": "blake3:" + "b" * 64,
        "supplier_attestation_verified": True,
        "origin_traceability_verified": True,
        "counterfeit_screening_passed": True,
        "export_control_reviewed": True,
        "reject_unqualified_suppliers": True,
        "lot_and_serial_traceability_required": True,
        "quarantine_on_unverified_lot": True,
        "external_partner_evidence_delegation_permitted": False,
        "external_partner_may_authoritatively_certify": False,
        "independent_internal_verification_required": True,
        "external_reports_classification": "NON_AUTHORITATIVE_INPUT_ONLY",
    }
    return doc


def validate_hardware_rd_supply_chain_boundary_contract(repo_root: Path) -> None:
    """Valida a estrutura fechada do schema, a fronteira AOS-HW-001 e vetores positivos."""
    schema, registry = _load_schema_and_registry(repo_root)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("epistemic_status") != "SPECIFIED_DRAFT":
        errors.append("x-arkhe-contract.epistemic_status deve permanecer SPECIFIED_DRAFT")
    if tuple(contract.get("invariants", [])) != EXPECTED_INVARIANTS:
        errors.append("x-arkhe-contract.invariants deve listar exatamente HW-I01..HW-I12")
    if tuple(contract.get("homologation_gates", [])) != EXPECTED_HOMOLOGATION_GATES:
        errors.append("x-arkhe-contract.homologation_gates deve listar exatamente H0..H6")

    hw_meta = contract.get("aos_hw_001_readonly_boundary", {})
    if hw_meta.get("access_mode") != "READ_ONLY":
        errors.append("x-arkhe-contract.aos_hw_001_readonly_boundary.access_mode != READ_ONLY")
    if hw_meta.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        errors.append("x-arkhe-contract.aos_hw_001_readonly_boundary.mutation_policy divergente")
    if hw_meta.get("os_layer_only") is not True:
        errors.append("x-arkhe-contract.aos_hw_001_readonly_boundary.os_layer_only deve ser true")
    if hw_meta.get("arkhe_os_absorbs_physical_lab_rd") is not False:
        errors.append(
            "x-arkhe-contract.aos_hw_001_readonly_boundary.arkhe_os_absorbs_physical_lab_rd "
            "deve ser false"
        )
    if hw_meta.get("redefines_os_hardware_contract") is not False:
        errors.append("x-arkhe-contract.aos_hw_001_readonly_boundary deve proibir redefinição")
    if hw_meta.get("target_schema_id") != EXPECTED_AOS_HW_REF:
        errors.append("x-arkhe-contract.aos_hw_001_readonly_boundary.target_schema_id divergente")
    if hw_meta.get("target_schema_sha256") != EXPECTED_AOS_HW_SHA256:
        errors.append(
            "x-arkhe-contract.aos_hw_001_readonly_boundary.target_schema_sha256 divergente"
        )

    actual_aos_hw_sha256 = hashlib.sha256(
        (repo_root / AOS_HW_SCHEMA_REL_PATH).read_bytes()
    ).hexdigest()
    if actual_aos_hw_sha256 != EXPECTED_AOS_HW_SHA256:
        errors.append(
            "docs/contracts/AOS-HW-001.schema.json sofreu mutação não autorizada: "
            f"esperado sha256={EXPECTED_AOS_HW_SHA256}, obtido {actual_aos_hw_sha256}"
        )

    props = schema.get("properties", {})
    if props.get("authority_eligible", {}).get("const") is not False:
        errors.append("properties.authority_eligible deve declarar const: false")

    actual_gates = tuple(props.get("homologation_gate", {}).get("enum", []))
    if actual_gates != EXPECTED_HOMOLOGATION_GATES:
        errors.append(
            f"homologation_gate.enum divergente: esperado {EXPECTED_HOMOLOGATION_GATES}, "
            f"obtido {actual_gates}"
        )

    actual_invariants = tuple(props.get("invariants_bound", {}).get("items", {}).get("enum", []))
    if actual_invariants != EXPECTED_INVARIANTS:
        errors.append(
            f"invariants_bound.items.enum divergente: esperado {EXPECTED_INVARIANTS}, "
            f"obtido {actual_invariants}"
        )

    boundary_defs = (
        schema.get("$defs", {}).get("AosHw001ReadonlyBoundary", {}).get("properties", {})
    )
    if boundary_defs.get("access_mode", {}).get("const") != "READ_ONLY":
        errors.append("$defs.AosHw001ReadonlyBoundary.properties.access_mode deve ser READ_ONLY")
    if boundary_defs.get("target_schema_sha256", {}).get("const") != EXPECTED_AOS_HW_SHA256:
        errors.append(
            "$defs.AosHw001ReadonlyBoundary.properties.target_schema_sha256 deve fixar "
            f"{EXPECTED_AOS_HW_SHA256}"
        )
    if (
        boundary_defs.get("mutation_policy", {}).get("const")
        != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"
    ):
        errors.append("$defs.AosHw001ReadonlyBoundary.properties.mutation_policy divergente")
    if boundary_defs.get("os_layer_only", {}).get("const") is not True:
        errors.append("$defs.AosHw001ReadonlyBoundary.properties.os_layer_only deve ser true")
    if boundary_defs.get("arkhe_os_absorbs_physical_lab_rd", {}).get("const") is not False:
        errors.append(
            "$defs.AosHw001ReadonlyBoundary.properties.arkhe_os_absorbs_physical_lab_rd "
            "deve ser false"
        )
    if boundary_defs.get("mutates_aos_hw_001", {}).get("const") is not False:
        errors.append("$defs.AosHw001ReadonlyBoundary.properties.mutates_aos_hw_001 deve ser false")
    if boundary_defs.get("redefines_os_hardware_contract", {}).get("const") is not False:
        errors.append(
            "$defs.AosHw001ReadonlyBoundary.properties.redefines_os_hardware_contract deve ser false"
        )
    if boundary_defs.get("os_inventory_snapshot", {}).get("$ref") != EXPECTED_AOS_HW_REF:
        errors.append(
            "$defs.AosHw001ReadonlyBoundary.properties.os_inventory_snapshot.$ref deve apontar "
            f"para {EXPECTED_AOS_HW_REF}"
        )

    if props.get("provenance", {}).get("$ref") != EXPECTED_PROVENANCE_REF:
        errors.append(f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_REF}")

    for positive_record in (
        _valid_phase0_inventory_record(),
        _valid_boot_blocked_record(),
        _valid_post_phase0_h4_record(),
    ):
        stdlib_errors = evaluate_schema(
            positive_record,
            schema,
            root_schema=schema,
            registry=registry,
        )
        if stdlib_errors:
            errors.append(
                f"vetor positivo {positive_record['record_id']} rejeitado (stdlib): "
                f"{stdlib_errors[0]}"
            )
        js_errors = _evaluate_with_jsonschema_if_installed(positive_record, schema, registry)
        if js_errors:
            errors.append(
                f"vetor positivo {positive_record['record_id']} rejeitado (jsonschema): "
                f"{js_errors[0]}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1:\n - {joined}"
        )


def test_enforces_aos_hw_001_readonly_boundary_and_phase0_inventory_locks() -> None:
    """Teste consumidor obrigatório: impõe fronteira somente leitura AOS-HW-001 e travas de Fase 0."""
    validate_hardware_rd_supply_chain_boundary_contract(REPO_ROOT)
    schema, registry = _load_schema_and_registry(REPO_ROOT)

    negative_vectors: list[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]]
    ] = [
        (
            "aos_hw_001_access_mode_read_write_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__("access_mode", "READ_WRITE"),
        ),
        (
            "aos_hw_001_mutation_flag_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__("mutates_aos_hw_001", True),
        ),
        (
            "aos_hw_001_redefinition_flag_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__(
                "redefines_os_hardware_contract", True
            ),
        ),
        (
            "aos_hw_001_target_profile_tampered",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__(
                "reference_hardware_profile", "CUSTOM-ASIC-001"
            ),
        ),
        (
            "aos_hw_001_embedded_snapshot_violates_os_contract",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"]["os_inventory_snapshot"]["tpm"].__setitem__(
                "present", False
            ),
        ),
        (
            "phase0_implementation_authorized_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("implementation_authorized", True),
        ),
        (
            "phase0_freeze_authorized_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("freeze_authorized", True),
        ),
        (
            "phase0_hardware_procurement_authorized_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("hardware_procurement_authorized", True),
        ),
        (
            "phase0_manufacturing_tapeout_authorized_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("manufacturing_tapeout_authorized", True),
        ),
        (
            "phase0_homologation_gate_promoted_beyond_h0",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("homologation_gate", "H1"),
        ),
        (
            "phase0_epistemic_status_promoted_to_verified",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("epistemic_status", "VERIFIED_IN_SCOPE"),
        ),
        (
            "phase0_supply_chain_stage_promoted_beyond_inventory",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__("stage", "BENCH_PROTOTYPE"),
        ),
        (
            "phase0_supplier_attestation_verified_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "supplier_attestation_verified", True
            ),
        ),
        (
            "phase0_origin_traceability_verified_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__("origin_traceability_verified", True),
        ),
        (
            "phase0_counterfeit_screening_passed_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__("counterfeit_screening_passed", True),
        ),
        (
            "boot_blocked_snapshot_without_blocked_epistemic_status",
            _valid_boot_blocked_record,
            lambda doc: doc.__setitem__("epistemic_status", "SPECIFIED_DRAFT"),
        ),
        (
            "h4_without_legacy_artifacts_demarcated",
            _valid_post_phase0_h4_record,
            lambda doc: doc["phase_0_locks"].__setitem__("legacy_artifacts_demarcated", False),
        ),
        (
            "h4_without_export_control_reviewed",
            _valid_post_phase0_h4_record,
            lambda doc: doc["supply_chain_scope"].__setitem__("export_control_reviewed", False),
        ),
        (
            "authority_eligible_true_forbidden",
            _valid_post_phase0_h4_record,
            lambda doc: doc.__setitem__("authority_eligible", True),
        ),
        (
            "unknown_invariant_outside_hw_i01_i12",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("invariants_bound", ["HW-I01", "HW-I99"]),
        ),
        (
            "duplicate_invariant_rejected",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("invariants_bound", ["HW-I01", "HW-I01"]),
        ),
        (
            "unknown_homologation_gate_outside_h0_h6",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("homologation_gate", "H7"),
        ),
        (
            "provenance_allows_self_verification_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "unknown_additional_property_rejected",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("undeclared_override", True),
        ),
        (
            "invalid_rfc3339_utc_timestamp_rejected",
            _valid_phase0_inventory_record,
            lambda doc: doc.__setitem__("recorded_at_utc", "2026-02-30T10:15:00Z"),
        ),
        (
            "aos_hw_001_target_schema_sha256_tampered",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__("target_schema_sha256", "0" * 64),
        ),
        (
            "aos_hw_001_mutation_policy_tampered",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__(
                "mutation_policy", "ALLOW_SCHEMA_EXTENSION"
            ),
        ),
        (
            "aos_hw_001_os_layer_only_false_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__("os_layer_only", False),
        ),
        (
            "aos_hw_001_absorbs_physical_lab_rd_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["aos_hw_001_boundary"].__setitem__(
                "arkhe_os_absorbs_physical_lab_rd", True
            ),
        ),
        (
            "phase0_facilities_inventoried_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("FACILITIES", "INVENTORIED_VERIFIED"),
        ),
        (
            "phase0_equipment_inventoried_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("EQUIPMENT", "INVENTORIED_VERIFIED"),
        ),
        (
            "phase0_partnerships_established_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__("PARTNERSHIPS", "FORMALLY_ESTABLISHED"),
        ),
        (
            "phase0_external_research_network_established_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["phase_0_locks"].__setitem__(
                "EXTERNAL_RESEARCH_NETWORK", "FORMALLY_ESTABLISHED"
            ),
        ),
        (
            "p7_reject_unqualified_suppliers_false_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "reject_unqualified_suppliers", False
            ),
        ),
        (
            "p7_lot_and_serial_traceability_false_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "lot_and_serial_traceability_required", False
            ),
        ),
        (
            "p7_quarantine_on_unverified_lot_false_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "quarantine_on_unverified_lot", False
            ),
        ),
        (
            "p7_external_partner_evidence_delegation_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "external_partner_evidence_delegation_permitted", True
            ),
        ),
        (
            "p7_external_partner_authoritative_certify_true_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "external_partner_may_authoritatively_certify", True
            ),
        ),
        (
            "p7_independent_internal_verification_false_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "independent_internal_verification_required", False
            ),
        ),
        (
            "p7_external_reports_classification_authoritative_forbidden",
            _valid_phase0_inventory_record,
            lambda doc: doc["supply_chain_scope"].__setitem__(
                "external_reports_classification", "AUTHORITATIVE_CERTIFICATION"
            ),
        ),
    ]

    for label, factory, mutator in negative_vectors:
        candidate = copy.deepcopy(factory())
        mutator(candidate)
        stdlib_errors = evaluate_schema(
            candidate,
            schema,
            root_schema=schema,
            registry=registry,
        )
        if not stdlib_errors:
            pytest.fail(
                f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo avaliador stdlib ({label})"
            )
        js_errors = _evaluate_with_jsonschema_if_installed(candidate, schema, registry)
        if js_errors is not None and not js_errors:
            pytest.fail(
                f"FAIL_CLOSED: vetor negativo deveria ser rejeitado por jsonschema ({label})"
            )


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Ausência do arquivo de schema deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_hardware_rd_supply_chain_boundary_contract(tmp_path)


def test_fails_closed_when_aos_hw_001_ref_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do $ref para AOS-HW-001.schema.json deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["AosHw001ReadonlyBoundary"]["properties"]["os_inventory_snapshot"] = {
        "type": "object",
        "additionalProperties": False,
    }
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    for rel_path in (AOS_HW_SCHEMA_REL_PATH, PROVENANCE_SCHEMA_REL_PATH):
        dst = tmp_path / rel_path
        dst.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(ValueError, match=r"os_inventory_snapshot\.\$ref"):
        validate_hardware_rd_supply_chain_boundary_contract(tmp_path)


def test_fails_closed_when_aos_hw_001_sha256_tampered(tmp_path: Path) -> None:
    """Mutação byte-a-byte de AOS-HW-001.schema.json deve falhar fechado na verificação SHA-256."""
    for rel_path in (SCHEMA_REL_PATH, AOS_HW_SCHEMA_REL_PATH, PROVENANCE_SCHEMA_REL_PATH):
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((REPO_ROOT / rel_path).read_bytes())

    aos_hw_copy = tmp_path / AOS_HW_SCHEMA_REL_PATH
    aos_hw_copy.write_text(aos_hw_copy.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match=r"AOS-HW-001\.schema\.json sofreu mutação"):
        validate_hardware_rd_supply_chain_boundary_contract(tmp_path)
