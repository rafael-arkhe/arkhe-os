"""Suíte consumidora fail-closed para `windows11-surface-approval-v0.1.schema.json` (W11-BR-09).

Valida o contrato JSON Schema Draft 2020-12 de Aprovações Segregadas por Superfície
(`E1-G`, `E1-H` e `E1-X` — `W11-BR-09` / `CAT-B07`, `CAT-B08`, `CAT-B09`) com
`jsonschema.Draft202012Validator` (incluindo `check_schema`) e avaliador determinístico stdlib.

Cobertura normativa:
- fechamento recursivo de todos os objetos estruturais (`additionalProperties: false`);
- validação `Draft202012Validator.check_schema`;
- paridade 1-para-1 com a matriz `W11-SEPARATE-SURFACE-APPROVALS` de
  `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` e `windows11-blockers-status-v0.1.json`;
- segregação estrita de aprovações `E1-G`, `E1-H` e `E1-X` (proibição de ato combinado);
- exigência exata dos pré-requisitos `W11-BR-01..W11-BR-08` por superfície;
- travas epistêmicas literais preservadas (`E2_PRIVILEGED_EFFECTS=BLOCKED`, proibição de
  SHA-256 fabricado no schema e rejeição de aprovação com pré-requisito `BLOCKED`).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-surface-approval-v0.1.schema.json")
BLOCKER_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")
STATUS_REL_PATH = Path("docs/contracts/windows11-blockers-status-v0.1.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "urn:arkhe:os:windows11:surface-approval:json-schema:0.1.0"
EXPECTED_TITLE = "ARKHE-WINDOWS11-SURFACE-APPROVAL-v0.1"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"

EXPECTED_ROOT_FIELDS: tuple[str, ...] = (
    "schema_id",
    "schema_version",
    "approval_id",
    "environment_id",
    "blocker_ref",
    "surface",
    "excluded_surfaces",
    "approval_status",
    "combined_approval_prohibited",
    "e2_privileged_effects",
    "prerequisite_blockers",
    "reviewer_attestation",
)

EXPECTED_SURFACE_PREREQUISITES: dict[str, tuple[str, ...]] = {
    "E1-G": ("W11-BR-01", "W11-BR-02", "W11-BR-03", "W11-BR-04", "W11-BR-05", "W11-BR-08"),
    "E1-H": ("W11-BR-02", "W11-BR-05", "W11-BR-06", "W11-BR-08"),
    "E1-X": ("W11-BR-02", "W11-BR-07", "W11-BR-08"),
}

EXPECTED_EXCLUDED_SURFACES: dict[str, tuple[str, str]] = {
    "E1-G": ("E1-H", "E1-X"),
    "E1-H": ("E1-G", "E1-X"),
    "E1-X": ("E1-G", "E1-H"),
}

EXPECTED_STATUS_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
W11_BR_RE = re.compile(r"W11-BR-0[1-8]")


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado em caso de chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Lê um arquivo JSON exigindo objeto raiz válido e ausência de chaves duplicadas."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {path.as_posix()}")
    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: schema vazio: {path.as_posix()}")
    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz do schema deve ser objeto JSON: {path.as_posix()}")
    return raw_text, parsed


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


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


def _resolve_local_ref(root_schema: dict[str, Any], ref: str) -> dict[str, Any]:
    """Resolve referência JSON local (`#` ou `#/$defs/...`)."""
    if ref == "#":
        return root_schema
    if not ref.startswith("#/"):
        raise ValueError(f"FAIL_CLOSED: referência $ref não suportada: {ref!r}")
    current: Any = root_schema
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"FAIL_CLOSED: referência local inexistente: {ref!r}")
        current = current[part]
    if not isinstance(current, dict):
        raise ValueError(f"FAIL_CLOSED: alvo de $ref não é objeto de schema: {ref!r}")
    return current


def evaluate_schema(
    instance: Any,
    subschema: dict[str, Any],
    *,
    root_schema: dict[str, Any],
    path: str = "$",
) -> list[str]:
    """Avaliador Draft 2020-12 determinístico (stdlib) para o schema de aprovações segregadas."""
    errors: list[str] = []

    if "$ref" in subschema:
        target = _resolve_local_ref(root_schema, subschema["$ref"])
        errors.extend(evaluate_schema(instance, target, root_schema=root_schema, path=path))

    if "type" in subschema:
        expected_type = subschema["type"]
        if not _matches_json_type(instance, expected_type):
            errors.append(
                f"{path}: esperado tipo {expected_type!r}, obtido {type(instance).__name__}"
            )
            return errors

    if "const" in subschema and not _json_equal(instance, subschema["const"]):
        errors.append(
            f"{path}: valor deve ser exatamente {subschema['const']!r}, obtido {instance!r}"
        )

    if "enum" in subschema and not any(_json_equal(instance, opt) for opt in subschema["enum"]):
        errors.append(f"{path}: valor {instance!r} fora do enum permitido")

    if "not" in subschema:
        not_errors = evaluate_schema(instance, subschema["not"], root_schema=root_schema, path=path)
        if not not_errors:
            errors.append(f"{path}: valor {instance!r} violou restrição proibida 'not'")

    if isinstance(instance, str):
        if "minLength" in subschema and len(instance) < subschema["minLength"]:
            errors.append(
                f"{path}: comprimento {len(instance)} < minLength {subschema['minLength']}"
            )
        if "maxLength" in subschema and len(instance) > subschema["maxLength"]:
            errors.append(
                f"{path}: comprimento {len(instance)} > maxLength {subschema['maxLength']}"
            )
        if "pattern" in subschema and re.search(subschema["pattern"], instance) is None:
            errors.append(
                f"{path}: string {instance!r} não casa com pattern {subschema['pattern']!r}"
            )

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor {instance} < minimum {subschema['minimum']}")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor {instance} > maximum {subschema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in subschema and len(instance) < subschema["minItems"]:
            errors.append(f"{path}: {len(instance)} itens < minItems {subschema['minItems']}")
        if "maxItems" in subschema and len(instance) > subschema["maxItems"]:
            errors.append(f"{path}: {len(instance)} itens > maxItems {subschema['maxItems']}")
        if subschema.get("uniqueItems") is True:
            for idx_a in range(len(instance)):
                for idx_b in range(idx_a + 1, len(instance)):
                    if _json_equal(instance[idx_a], instance[idx_b]):
                        errors.append(f"{path}: itens duplicados nos índices {idx_a} e {idx_b}")
                        break
        if "items" in subschema and isinstance(subschema["items"], dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    evaluate_schema(
                        item,
                        subschema["items"],
                        root_schema=root_schema,
                        path=f"{path}[{idx}]",
                    )
                )
        if "contains" in subschema and isinstance(subschema["contains"], dict):
            if not any(
                not evaluate_schema(
                    item,
                    subschema["contains"],
                    root_schema=root_schema,
                    path=f"{path}[{idx}]",
                )
                for idx, item in enumerate(instance)
            ):
                errors.append(f"{path}: nenhum item satisfez restrição 'contains'")

    if isinstance(instance, dict):
        if "minProperties" in subschema and len(instance) < subschema["minProperties"]:
            errors.append(
                f"{path}: {len(instance)} propriedades < minProperties {subschema['minProperties']}"
            )
        if "maxProperties" in subschema and len(instance) > subschema["maxProperties"]:
            errors.append(
                f"{path}: {len(instance)} propriedades > maxProperties {subschema['maxProperties']}"
            )
        for req_key in subschema.get("required", ()):
            if req_key not in instance:
                errors.append(f"{path}: campo obrigatório ausente: {req_key!r}")

        props = subschema.get("properties", {})
        if subschema.get("additionalProperties") is False:
            extra_keys = sorted(set(instance.keys()) - set(props.keys()))
            if extra_keys:
                errors.append(
                    f"{path}: campos desconhecidos rejeitados (schema fechado): {extra_keys}"
                )

        for key, prop_schema in props.items():
            if key in instance:
                errors.extend(
                    evaluate_schema(
                        instance[key],
                        prop_schema,
                        root_schema=root_schema,
                        path=f"{path}.{key}",
                    )
                )

    if "if" in subschema:
        cond_errors = evaluate_schema(instance, subschema["if"], root_schema=root_schema, path=path)
        if not cond_errors and "then" in subschema:
            errors.extend(
                evaluate_schema(instance, subschema["then"], root_schema=root_schema, path=path)
            )
        elif cond_errors and "else" in subschema:
            errors.extend(
                evaluate_schema(instance, subschema["else"], root_schema=root_schema, path=path)
            )

    for idx, branch in enumerate(subschema.get("allOf", ())):
        errors.extend(
            evaluate_schema(instance, branch, root_schema=root_schema, path=f"{path}(allOf[{idx}])")
        )

    return errors


def _validate_with_optional_jsonschema(
    schema: dict[str, Any],
    instance: Any,
    *,
    def_name: str | None = None,
) -> list[str] | None:
    """Executa validação cruzada com jsonschema.Draft202012Validator quando disponível."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None

    Draft202012Validator.check_schema(schema)
    if def_name is None:
        validator = Draft202012Validator(schema)
    else:
        resolved = copy.deepcopy(schema)
        wrapper = {
            "$schema": schema["$schema"],
            "$defs": {
                **resolved["$defs"],
                "_root": {
                    k: v for k, v in resolved.items() if k not in ("$schema", "$id", "$defs")
                },
            },
            "$ref": f"#/$defs/{def_name}",
        }
        # Reescreve "$ref": "#" nos campos da tríade para "#/$defs/_root"
        triad_props = wrapper["$defs"][def_name]["properties"]
        for key in ("e1_g_approval", "e1_h_approval", "e1_x_approval"):
            triad_props[key]["allOf"][0]["$ref"] = "#/$defs/_root"
        Draft202012Validator.check_schema(wrapper)
        validator = Draft202012Validator(wrapper)
    return [err.message for err in validator.iter_errors(instance)]


def _assert_instance_valid(schema: dict[str, Any], instance: dict[str, Any]) -> None:
    """Garante que a instância passa no avaliador stdlib e no Draft202012Validator."""
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema)
    if stdlib_errors:
        raise AssertionError(f"instância válida rejeitada inesperadamente: {stdlib_errors}")

    js_errors = _validate_with_optional_jsonschema(schema, instance)
    if js_errors is not None and js_errors:
        raise AssertionError(f"Draft202012Validator rejeitou instância válida: {js_errors}")


def _assert_instance_invalid(schema: dict[str, Any], instance: dict[str, Any]) -> list[str]:
    """Garante que a instância é rejeitada pelo avaliador stdlib e pelo Draft202012Validator."""
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema)
    if not stdlib_errors:
        raise AssertionError("instância inválida foi aceita indevidamente pelo avaliador stdlib")

    js_errors = _validate_with_optional_jsonschema(schema, instance)
    if js_errors is not None and not js_errors:
        raise AssertionError(
            "instância inválida foi aceita indevidamente pelo Draft202012Validator"
        )
    return stdlib_errors


def _valid_not_approved_act(surface: str) -> dict[str, Any]:
    """Constrói ato de aprovação válido pré-homologação (`NOT_APPROVED`) para uma superfície."""
    return {
        "schema_id": EXPECTED_TITLE,
        "schema_version": "0.1.0",
        "approval_id": f"W11-APP-{surface}-0001",
        "environment_id": EXPECTED_ENVIRONMENT_ID,
        "blocker_ref": "W11-BR-09",
        "surface": surface,
        "excluded_surfaces": list(EXPECTED_EXCLUDED_SURFACES[surface]),
        "approval_status": "NOT_APPROVED",
        "combined_approval_prohibited": True,
        "e2_privileged_effects": "BLOCKED",
        "prerequisite_blockers": [
            {
                "blocker_id": br_id,
                "status": "BLOCKED",
                "evidence_bundle_ref": "NOT_COLLECTED",
                "evidence_sha256": "HASH_PENDING",
            }
            for br_id in EXPECTED_SURFACE_PREREQUISITES[surface]
        ],
        "reviewer_attestation": {
            "reviewer_id": "PENDING_ASSIGNMENT",
            "independent_reviewer": True,
            "wsl2_not_adversarial_sandbox_acknowledged": True,
            "signature_algorithm": "Ed25519",
            "signature_status": "UNSIGNED_PENDING",
            "signed_at_utc": "NOT_SIGNED",
        },
    }


def _valid_approved_act(surface: str) -> dict[str, Any]:
    """Constrói ato de aprovação válido pós-VM auditada (`APPROVED`) para uma superfície."""
    act = _valid_not_approved_act(surface)
    act["approval_status"] = "APPROVED"
    act["prerequisite_blockers"] = [
        {
            "blocker_id": br_id,
            "status": "CLOSED_VERIFIED",
            "evidence_bundle_ref": f"evidence/{br_id.lower()}/bundle-001.tar.zst",
            "evidence_sha256": "e" * 64,
        }
        for br_id in EXPECTED_SURFACE_PREREQUISITES[surface]
    ]
    act["reviewer_attestation"] = {
        "reviewer_id": f"reviewer-{surface.lower()}-01",
        "independent_reviewer": True,
        "wsl2_not_adversarial_sandbox_acknowledged": True,
        "signature_algorithm": "Ed25519",
        "signature_status": "SIGNED_VERIFIED",
        "signed_at_utc": "2026-12-31T12:00:00Z",
    }
    return act


def validate_surface_approval_schema(repo_root: Path) -> dict[str, Any]:
    """Valida estruturalmente e epistemicamente o schema W11-BR-09 em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    raw_text, schema = _load_strict_json(schema_path)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema deve ser {EXPECTED_DRAFT!r}, obtido {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id deve ser {EXPECTED_SCHEMA_ID!r}, obtido {schema.get('$id')!r}")
    if schema.get("title") != EXPECTED_TITLE:
        errors.append(f"title deve ser {EXPECTED_TITLE!r}, obtido {schema.get('title')!r}")

    if schema.get("type") != "object":
        errors.append(f"type raiz deve ser 'object', obtido {schema.get('type')!r}")
    if schema.get("additionalProperties") is not False:
        errors.append("raiz deve declarar additionalProperties: false")
    if schema.get("minProperties") != len(EXPECTED_ROOT_FIELDS) or schema.get(
        "maxProperties"
    ) != len(EXPECTED_ROOT_FIELDS):
        errors.append(
            f"raiz deve fixar minProperties={len(EXPECTED_ROOT_FIELDS)} e "
            f"maxProperties={len(EXPECTED_ROOT_FIELDS)}"
        )

    if schema.get("required") != list(EXPECTED_ROOT_FIELDS):
        errors.append(
            f"required esperado {list(EXPECTED_ROOT_FIELDS)}, obtido {schema.get('required')!r}"
        )

    properties = schema.get("properties")
    if not isinstance(properties, dict) or list(properties.keys()) != list(EXPECTED_ROOT_FIELDS):
        errors.append("properties raiz deve conter exatamente os campos normativos na ordem")

    _check_closed_objects(schema, "$", errors)

    fabricated = SHA256_HEX_RE.findall(raw_text)
    if fabricated:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido no schema: {fabricated[:3]}"
        )

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        errors.append("metadado normativo x-arkhe-contract ausente ou inválido")
    else:
        if meta.get("covered_blockers") != ["W11-BR-09"]:
            errors.append(
                f"x-arkhe-contract.covered_blockers divergente: {meta.get('covered_blockers')!r}"
            )
        if meta.get("prerequisite_blockers") != [f"W11-BR-{i:02d}" for i in range(1, 9)]:
            errors.append("x-arkhe-contract.prerequisite_blockers deve cobrir W11-BR-01..W11-BR-08")
        if meta.get("segregated_surfaces") != ["E1-G", "E1-H", "E1-X"]:
            errors.append("x-arkhe-contract.segregated_surfaces deve ser ['E1-G', 'E1-H', 'E1-X']")
        if meta.get("surface_prerequisites") != {
            k: list(v) for k, v in EXPECTED_SURFACE_PREREQUISITES.items()
        }:
            errors.append("x-arkhe-contract.surface_prerequisites divergente")
        if meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
            errors.append("x-arkhe-contract.target_environment_id divergente")
        if meta.get("status_locks") != EXPECTED_STATUS_LOCKS:
            errors.append(f"x-arkhe-contract.status_locks divergente: {meta.get('status_locks')!r}")

        boundary = meta.get("epistemic_boundary")
        if not isinstance(boundary, dict):
            errors.append("x-arkhe-contract.epistemic_boundary ausente ou inválido")
        else:
            if boundary.get("wsl2_not_adversarial_sandbox") is not True:
                errors.append("epistemic_boundary.wsl2_not_adversarial_sandbox deve ser true")
            if boundary.get("fabricated_sha256_prohibited") is not True:
                errors.append("epistemic_boundary.fabricated_sha256_prohibited deve ser true")
            if boundary.get("combined_surface_approval_prohibited") is not True:
                errors.append(
                    "epistemic_boundary.combined_surface_approval_prohibited deve ser true"
                )
            if boundary.get("e2_privileged_effects_permanently_blocked") is not True:
                errors.append(
                    "epistemic_boundary.e2_privileged_effects_permanently_blocked deve ser true"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_TITLE}:\n - {joined}")
    return schema


def test_surface_approval_schema_valid_draft202012() -> None:
    """Valida o schema via Draft202012Validator.check_schema e invariantes estruturais."""
    schema = validate_surface_approval_schema(REPO_ROOT)
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(schema)


def test_cross_contract_parity_with_separate_surface_approvals_matrix() -> None:
    """Garante paridade 1-para-1 com a tabela W11-SEPARATE-SURFACE-APPROVALS e status JSON."""
    schema = validate_surface_approval_schema(REPO_ROOT)
    blocker_text = (REPO_ROOT / BLOCKER_REL_PATH).read_text(encoding="utf-8")
    _, status_doc = _load_strict_json(REPO_ROOT / STATUS_REL_PATH)

    rows = _extract_marked_table_rows(blocker_text, "W11-SEPARATE-SURFACE-APPROVALS")
    md_map = {row[0].strip("`"): W11_BR_RE.findall(row[2]) for row in rows}
    assert md_map == schema["x-arkhe-contract"]["surface_prerequisites"], (
        f"divergência de pré-requisitos entre protocolo MD ({md_map}) e schema "
        f"({schema['x-arkhe-contract']['surface_prerequisites']})"
    )

    assert status_doc["environment_id"] == schema["x-arkhe-contract"]["target_environment_id"]
    assert status_doc["epistemic_locks"] == schema["x-arkhe-contract"]["status_locks"]


@pytest.mark.parametrize("surface", ("E1-G", "E1-H", "E1-X"))
def test_accepts_valid_not_approved_and_approved_acts_per_surface(surface: str) -> None:
    """Aceita atos segregados válidos (NOT_APPROVED e APPROVED) para E1-G, E1-H e E1-X."""
    schema = validate_surface_approval_schema(REPO_ROOT)
    _assert_instance_valid(schema, _valid_not_approved_act(surface))
    _assert_instance_valid(schema, _valid_approved_act(surface))


def test_accepts_valid_segregated_approval_triad_and_rejects_swapped_surface() -> None:
    """Valida a tríade completa de 3 atos independentes e rejeita troca de superfície."""
    schema = validate_surface_approval_schema(REPO_ROOT)
    triad_schema = schema["$defs"]["segregated_approval_triad"]

    triad = {
        "schema_id": EXPECTED_TITLE,
        "environment_id": EXPECTED_ENVIRONMENT_ID,
        "blocker_ref": "W11-BR-09",
        "e1_g_approval": _valid_not_approved_act("E1-G"),
        "e1_h_approval": _valid_not_approved_act("E1-H"),
        "e1_x_approval": _valid_not_approved_act("E1-X"),
    }
    assert evaluate_schema(triad, triad_schema, root_schema=schema) == []
    js_errors = _validate_with_optional_jsonschema(
        schema, triad, def_name="segregated_approval_triad"
    )
    if js_errors is not None:
        assert js_errors == []

    # Mutação negativa: reutilizar ato E1-G na vaga de E1-H deve falhar fechado
    swapped = copy.deepcopy(triad)
    swapped["e1_h_approval"] = _valid_not_approved_act("E1-G")
    assert evaluate_schema(swapped, triad_schema, root_schema=schema)
    js_swapped = _validate_with_optional_jsonschema(
        schema, swapped, def_name="segregated_approval_triad"
    )
    if js_swapped is not None:
        assert js_swapped


def test_rejects_combined_approval_or_surface_segregation_breach() -> None:
    """W11-BR-09: aprovação combinada ou violação de excluded_surfaces deve falhar fechado."""
    schema = validate_surface_approval_schema(REPO_ROOT)

    # 1. Superfície combinada
    combined_surface = _valid_not_approved_act("E1-G")
    combined_surface["surface"] = "E1-G+E1-H"
    _assert_instance_invalid(schema, combined_surface)

    # 2. combined_approval_prohibited=false
    allow_combined = _valid_not_approved_act("E1-G")
    allow_combined["combined_approval_prohibited"] = False
    _assert_instance_invalid(schema, allow_combined)

    # 3. excluded_surfaces inclui a própria superfície aprovada
    self_excluded = _valid_not_approved_act("E1-G")
    self_excluded["excluded_surfaces"] = ["E1-G", "E1-H"]
    _assert_instance_invalid(schema, self_excluded)

    # 4. excluded_surfaces com apenas 1 superfície (omissão de exclusão explícita)
    partial_excluded = _valid_not_approved_act("E1-H")
    partial_excluded["excluded_surfaces"] = ["E1-G"]
    _assert_instance_invalid(schema, partial_excluded)

    # 5. Prefixo de approval_id de outra superfície
    mismatched_id = _valid_not_approved_act("E1-X")
    mismatched_id["approval_id"] = "W11-APP-E1-G-0001"
    _assert_instance_invalid(schema, mismatched_id)


@pytest.mark.parametrize(
    ("surface", "omitted_blocker"),
    [
        ("E1-G", "W11-BR-01"),
        ("E1-G", "W11-BR-03"),
        ("E1-G", "W11-BR-04"),
        ("E1-H", "W11-BR-06"),
        ("E1-X", "W11-BR-07"),
    ],
)
def test_rejects_missing_or_wrong_prerequisite_blocker(
    surface: str,
    omitted_blocker: str,
) -> None:
    """Rejeita omissão ou substituição de pré-requisito obrigatório da superfície."""
    schema = validate_surface_approval_schema(REPO_ROOT)

    # Omissão de um pré-requisito
    missing_prereq = _valid_not_approved_act(surface)
    missing_prereq["prerequisite_blockers"] = [
        item
        for item in missing_prereq["prerequisite_blockers"]
        if item["blocker_id"] != omitted_blocker
    ]
    _assert_instance_invalid(schema, missing_prereq)

    # Substituição por bloqueio fora do escopo da superfície
    wrong_id = "W11-BR-07" if surface == "E1-G" else "W11-BR-01"
    swapped_prereq = _valid_not_approved_act(surface)
    for item in swapped_prereq["prerequisite_blockers"]:
        if item["blocker_id"] == omitted_blocker:
            item["blocker_id"] = wrong_id
    _assert_instance_invalid(schema, swapped_prereq)


def test_rejects_premature_approval_or_e2_unblocking() -> None:
    """Rejeita APPROVED com pré-requisito BLOCKED/HASH_PENDING, sem revisor ou E2 desbloqueado."""
    schema = validate_surface_approval_schema(REPO_ROOT)

    # 1. APPROVED com um pré-requisito ainda BLOCKED
    blocked_prereq = _valid_approved_act("E1-X")
    blocked_prereq["prerequisite_blockers"][0] = {
        "blocker_id": "W11-BR-02",
        "status": "BLOCKED",
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }
    _assert_instance_invalid(schema, blocked_prereq)

    # 2. APPROVED com reviewer_id ainda PENDING_ASSIGNMENT
    unassigned_reviewer = _valid_approved_act("E1-H")
    unassigned_reviewer["reviewer_attestation"]["reviewer_id"] = "PENDING_ASSIGNMENT"
    _assert_instance_invalid(schema, unassigned_reviewer)

    # 3. NOT_APPROVED com signature_status=SIGNED_VERIFIED
    signed_not_approved = _valid_not_approved_act("E1-G")
    signed_not_approved["reviewer_attestation"]["signature_status"] = "SIGNED_VERIFIED"
    signed_not_approved["reviewer_attestation"]["signed_at_utc"] = "2026-12-31T12:00:00Z"
    _assert_instance_invalid(schema, signed_not_approved)

    # 4. Tentativa de desbloquear E2_PRIVILEGED_EFFECTS
    e2_unblocked = _valid_approved_act("E1-H")
    e2_unblocked["e2_privileged_effects"] = "AUTHORIZED"
    _assert_instance_invalid(schema, e2_unblocked)

    # 5. Revisor não independente ou sem reconhecimento de WSL2 não-sandbox
    non_independent = _valid_approved_act("E1-G")
    non_independent["reviewer_attestation"]["independent_reviewer"] = False
    _assert_instance_invalid(schema, non_independent)

    no_wsl2_ack = _valid_approved_act("E1-G")
    no_wsl2_ack["reviewer_attestation"]["wsl2_not_adversarial_sandbox_acknowledged"] = False
    _assert_instance_invalid(schema, no_wsl2_ack)


@pytest.mark.parametrize("missing_field", EXPECTED_ROOT_FIELDS)
def test_rejects_missing_required_root_field(missing_field: str) -> None:
    """Remover qualquer campo obrigatório raiz deve falhar fechado."""
    schema = validate_surface_approval_schema(REPO_ROOT)
    act = _valid_not_approved_act("E1-G")
    del act[missing_field]
    _assert_instance_invalid(schema, act)


def test_rejects_unknown_extra_fields_on_root_and_nested_objects() -> None:
    """Campos desconhecidos na raiz ou em subobjetos devem ser rejeitados."""
    schema = validate_surface_approval_schema(REPO_ROOT)

    root_extra = _valid_not_approved_act("E1-H")
    root_extra["combined_override"] = True
    _assert_instance_invalid(schema, root_extra)

    attest_extra = _valid_not_approved_act("E1-X")
    attest_extra["reviewer_attestation"]["bypass"] = True
    _assert_instance_invalid(schema, attest_extra)

    prereq_extra = _valid_not_approved_act("E1-X")
    prereq_extra["prerequisite_blockers"][0]["waived"] = True
    _assert_instance_invalid(schema, prereq_extra)


def test_fails_closed_when_schema_file_missing_or_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do schema (ex.: SHA-256 fabricado ou trava alterada) falha fechado."""
    with pytest.raises(ValueError, match="schema ausente"):
        validate_surface_approval_schema(tmp_path)

    schema_copy = tmp_path / SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    original_data = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))

    opened = copy.deepcopy(original_data)
    opened["properties"]["reviewer_attestation"]["additionalProperties"] = True
    schema_copy.write_text(
        json.dumps(opened, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="additionalProperties: false"):
        validate_surface_approval_schema(tmp_path)

    tampered_hash = copy.deepcopy(original_data)
    tampered_hash["description"] = f"tampered {'f' * 64}"
    schema_copy.write_text(
        json.dumps(tampered_hash, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_surface_approval_schema(tmp_path)

    tampered_lock = copy.deepcopy(original_data)
    tampered_lock["x-arkhe-contract"]["status_locks"]["HOMOLOGATION"] = "ESTABLISHED"
    schema_copy.write_text(
        json.dumps(tampered_lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="status_locks divergente"):
        validate_surface_approval_schema(tmp_path)
