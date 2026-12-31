"""Suíte consumidora fail-closed para `windows11-e1g-binary-manifest-v0.1.schema.json` (PR 1 / E1-G).

Valida o contrato JSON Schema Draft 2020-12 do manifesto de binários `E1-G` (`W11-BR-03` /
`CAT-B03`, `CAT-B04`) usando apenas a biblioteca padrão do Python + `pytest` (compatível com
`.github/workflows/contracts-guard.yml` sem dependências externas) e executa validação cruzada
com `jsonschema.Draft202012Validator` quando o pacote estiver disponível no ambiente.

Cobertura normativa:
- fechamento recursivo de todos os objetos estruturais (`additionalProperties: false`);
- exatamente 13 campos obrigatórios na entrada do manifesto (`CAT-T008`);
- paridade 1-para-1 com `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md` e
  `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` (operações `G-001..G-008`, caminhos canônicos,
  perfis `G-READ..G-WORKSPACE` e 9 travas epistêmicas);
- segregação explícita de `E1-G` (PR 1) vs. `E1-X` (PR 2), espelhando `W11-BR-09`;
- proibição absoluta de SHA-256 fabricado no schema e sob `manifest_lock_state=NOT_GENERATED`;
- rejeição fail-closed de binários proibidos, variáveis de injeção (`LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `PATH`, `WSLENV`), campos extras, campos ausentes e descompasso de perfil.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-e1g-binary-manifest-v0.1.schema.json")
CATALOG_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")
BLOCKER_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "urn:arkhe:os:windows11:e1g:binary-manifest:json-schema:0.1.0"
EXPECTED_TITLE = "ARKHE-WINDOWS11-E1G-BINARY-MANIFEST-v0.1"

EXPECTED_13_FIELDS: tuple[str, ...] = (
    "binary_id",
    "operation_id",
    "canonical_path",
    "sha256_digest",
    "package_name",
    "package_version",
    "image_origin_id",
    "architecture",
    "capability_profile",
    "argument_constraints",
    "env_allowlist",
    "review_status",
    "manifest_lock_state",
)

EXPECTED_G_OPERATION_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("G-001", "/usr/bin/head", "G-READ", "coreutils"),
    ("G-002", "/usr/bin/stat", "G-READ", "coreutils"),
    ("G-003", "/usr/bin/sha256sum", "G-READ", "coreutils"),
    ("G-004", "/usr/bin/grep", "G-READ", "grep"),
    ("G-005", "/usr/bin/jq", "G-TRANSFORM", "jq"),
    ("G-006", "/usr/bin/diff", "G-TRANSFORM", "diffutils"),
    ("G-007", "/usr/bin/tar", "G-PACKAGE", "tar"),
    ("G-008", "/usr/bin/install", "G-WORKSPACE", "coreutils"),
)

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
    """Avaliador Draft 2020-12 determinístico (stdlib) para subconjunto usado pelo schema E1-G."""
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
    subschema: dict[str, Any] | None = None,
) -> list[str] | None:
    """Executa validação cruzada com jsonschema.Draft202012Validator quando disponível."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None

    Draft202012Validator.check_schema(schema)
    target_schema = schema if subschema is None else {**subschema, "$defs": schema.get("$defs", {})}
    if subschema is not None:
        # Quando validando $defs.binary_manifest_collection, resolvemos "#" via referência ao root.
        validator = Draft202012Validator(schema)
        resolved = target_schema
        if "properties" in resolved and "entries" in resolved["properties"]:
            resolved = copy.deepcopy(resolved)
            resolved["properties"]["entries"]["items"] = {
                k: v for k, v in schema.items() if k not in ("$schema", "$id", "$defs")
            }
        validator = Draft202012Validator(resolved)
    else:
        validator = Draft202012Validator(schema)
    return [err.message for err in validator.iter_errors(instance)]


def _assert_instance_valid(schema: dict[str, Any], instance: dict[str, Any]) -> None:
    """Garante que a instância passa no avaliador stdlib e (se instalado) no jsonschema."""
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema)
    assert stdlib_errors == [], f"instância válida rejeitada inesperadamente: {stdlib_errors}"

    js_errors = _validate_with_optional_jsonschema(schema, instance)
    if js_errors is not None:
        assert js_errors == [], f"Draft202012Validator rejeitou instância válida: {js_errors}"


def _assert_instance_invalid(schema: dict[str, Any], instance: dict[str, Any]) -> list[str]:
    """Garante que a instância é rejeitada pelo avaliador stdlib e (se instalado) pelo jsonschema."""
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema)
    assert stdlib_errors, "instância inválida foi aceita indevidamente pelo avaliador stdlib"

    js_errors = _validate_with_optional_jsonschema(schema, instance)
    if js_errors is not None:
        assert js_errors, "instância inválida foi aceita indevidamente pelo Draft202012Validator"
    return stdlib_errors


def _valid_pre_vm_entry(
    operation_id: str = "G-001",
    canonical_path: str = "/usr/bin/head",
    capability_profile: str = "G-READ",
    package_name: str = "coreutils",
) -> dict[str, Any]:
    """Constrói entrada mínima válida pré-VM (HASH_PENDING / NOT_GENERATED / PENDING_GENERATION)."""
    bin_suffix = canonical_path.rsplit("/", maxsplit=1)[-1]
    return {
        "binary_id": f"e1g-{operation_id.lower()}-{bin_suffix}",
        "operation_id": operation_id,
        "canonical_path": canonical_path,
        "sha256_digest": "HASH_PENDING",
        "package_name": package_name,
        "package_version": "PENDING_VM_COLLECTION",
        "image_origin_id": "ARKHE-WIN11-WSL2-E1-001:ArkheExec:ubuntu-24.04.5-amd64",
        "architecture": "amd64",
        "capability_profile": capability_profile,
        "argument_constraints": {
            "allowed_flags": ["-n", "--bytes"],
            "max_arity": 4,
            "forbid_shell_metacharacters": True,
            "forbid_path_traversal": True,
            "forbid_symlinks": True,
            "workspace_root_confined": True,
        },
        "env_allowlist": ["LC_ALL", "LANG", "TZ"],
        "review_status": "PENDING_GENERATION",
        "manifest_lock_state": "NOT_GENERATED",
    }


def validate_e1g_binary_manifest_schema(repo_root: Path) -> dict[str, Any]:
    """Valida estruturalmente e epistemicamente o schema E1-G em modo fail-closed."""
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
    if schema.get("minProperties") != 13 or schema.get("maxProperties") != 13:
        errors.append("raiz deve fixar minProperties=13 e maxProperties=13")

    required = schema.get("required")
    if required != list(EXPECTED_13_FIELDS):
        errors.append(f"required esperado {list(EXPECTED_13_FIELDS)}, obtido {required!r}")

    properties = schema.get("properties")
    if not isinstance(properties, dict) or list(properties.keys()) != list(EXPECTED_13_FIELDS):
        errors.append(
            "properties raiz deve conter exatamente os 13 campos normativos na ordem canônica"
        )

    # Endurecimento pré-VM de sha256_digest e manifest_lock_state
    if isinstance(properties, dict):
        if properties.get("sha256_digest", {}).get("const") != "HASH_PENDING":
            errors.append("properties.sha256_digest.const deve ser 'HASH_PENDING' em modo pré-VM")
        if properties.get("manifest_lock_state", {}).get("const") != "NOT_GENERATED":
            errors.append(
                "properties.manifest_lock_state.const deve ser 'NOT_GENERATED' em modo pré-VM"
            )

    if "windows11-e1x-staging-manifest-v0.1.schema.json" in raw_text:
        errors.append(
            "referência obsoleta a windows11-e1x-staging-manifest-v0.1.schema.json proibida"
        )

    _check_closed_objects(schema, "$", errors)

    # Proibição absoluta de SHA-256 hexadecimal de 64 caracteres no arquivo do schema
    fabricated = SHA256_HEX_RE.findall(raw_text)
    if fabricated:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido no schema: {fabricated[:3]}"
        )

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        errors.append("metadado normativo x-arkhe-contract ausente ou inválido")
    else:
        if meta.get("surface") != "E1-G":
            errors.append(
                f"x-arkhe-contract.surface deve ser 'E1-G', obtido {meta.get('surface')!r}"
            )
        if meta.get("blocker_ref") != "W11-BR-03":
            errors.append(
                f"x-arkhe-contract.blocker_ref deve ser 'W11-BR-03', obtido {meta.get('blocker_ref')!r}"
            )
        if meta.get("approval_segregation_ref") != "W11-BR-09":
            errors.append("x-arkhe-contract.approval_segregation_ref deve ser 'W11-BR-09'")
        if meta.get("manifest_entry_fields_count") != 13:
            errors.append("x-arkhe-contract.manifest_entry_fields_count deve ser 13")
        if meta.get("target_environment_id") != "ARKHE-WIN11-WSL2-E1-001":
            errors.append(
                "x-arkhe-contract.target_environment_id deve ser 'ARKHE-WIN11-WSL2-E1-001'"
            )

        locks = meta.get("status_locks")
        if locks != EXPECTED_STATUS_LOCKS:
            errors.append(f"x-arkhe-contract.status_locks divergente: {locks!r}")

        boundary = meta.get("epistemic_boundary")
        if not isinstance(boundary, dict):
            errors.append("x-arkhe-contract.epistemic_boundary ausente ou inválido")
        else:
            if boundary.get("wsl2_not_adversarial_sandbox") is not True:
                errors.append("epistemic_boundary.wsl2_not_adversarial_sandbox deve ser true")
            if boundary.get("fabricated_sha256_prohibited") is not True:
                errors.append("epistemic_boundary.fabricated_sha256_prohibited deve ser true")
            if boundary.get("disposable_vm_required") is not True:
                errors.append("epistemic_boundary.disposable_vm_required deve ser true")

        plan = meta.get("delivery_plan")
        if not isinstance(plan, dict):
            errors.append("x-arkhe-contract.delivery_plan ausente ou inválido")
        else:
            if plan.get("segregation_mode") != "PHYSICAL_PER_SURFACE_W11_BR_09":
                errors.append(
                    "delivery_plan.segregation_mode deve ser 'PHYSICAL_PER_SURFACE_W11_BR_09'"
                )
            if plan.get("e1g_surface") != [
                "docs/contracts/windows11-e1g-binary-manifest-v0.1.schema.json",
                "tests/test_windows11_e1g_binary_manifest_schema.py",
            ]:
                errors.append(f"delivery_plan.e1g_surface divergente: {plan.get('e1g_surface')!r}")
            if plan.get("e1x_surface") != [
                "docs/contracts/windows11-e1-manifests-v0.1.schema.json",
                "tests/test_windows11_e1_manifests_schema.py",
            ]:
                errors.append(f"delivery_plan.e1x_surface divergente: {plan.get('e1x_surface')!r}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_TITLE}:\n - {joined}")
    return schema


def test_e1g_binary_manifest_schema_fail_closed() -> None:
    """Teste consumidor principal: valida o schema Draft 2020-12 real de E1-G."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    assert len(schema["required"]) == 13


def test_cross_contract_parity_with_catalog_and_blocker_resolution() -> None:
    """Garante paridade 1-para-1 entre o schema E1-G e os contratos normativos Markdown."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)

    catalog_text = (REPO_ROOT / CATALOG_REL_PATH).read_text(encoding="utf-8")
    blocker_text = (REPO_ROOT / BLOCKER_REL_PATH).read_text(encoding="utf-8")

    # Paridade dos 13 campos da tabela E1-G-BINARY-MANIFEST-FIELDS
    field_rows = _extract_marked_table_rows(catalog_text, "E1-G-BINARY-MANIFEST-FIELDS")
    catalog_fields = [row[1].strip("`") for row in field_rows]
    assert catalog_fields == schema["required"], (
        f"divergência nos 13 campos entre catálogo ({catalog_fields}) e schema ({schema['required']})"
    )

    # Paridade das 8 operações G-001..G-008, caminhos canônicos e perfis
    op_rows = _extract_marked_table_rows(catalog_text, "E1-G-OPERATIONS")
    catalog_ops = [row[0].strip("`") for row in op_rows]
    catalog_paths = [row[2].strip("`") for row in op_rows]
    catalog_profiles = [row[3].strip("`") for row in op_rows]

    assert catalog_ops == schema["properties"]["operation_id"]["enum"]
    assert catalog_paths == schema["properties"]["canonical_path"]["enum"]
    assert set(catalog_profiles) == set(schema["properties"]["capability_profile"]["enum"])

    # Paridade com W11-BR-03 e W11-BR-09 no protocolo de resolução de bloqueios
    assert "`W11-BR-03`" in blocker_text
    assert "`W11-BR-09`" in blocker_text
    for field_name in EXPECTED_13_FIELDS:
        assert f"`{field_name}`" in blocker_text, (
            f"campo {field_name!r} ausente na especificação W11-BR-03 do protocolo de bloqueios"
        )


@pytest.mark.parametrize(
    ("operation_id", "canonical_path", "capability_profile", "package_name"),
    EXPECTED_G_OPERATION_SPECS,
)
def test_accepts_valid_pre_vm_entry_for_all_registered_g_operations(
    operation_id: str,
    canonical_path: str,
    capability_profile: str,
    package_name: str,
) -> None:
    """Aceita entradas válidas pré-VM (HASH_PENDING / NOT_GENERATED) para G-001..G-008."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    entry = _valid_pre_vm_entry(
        operation_id=operation_id,
        canonical_path=canonical_path,
        capability_profile=capability_profile,
        package_name=package_name,
    )
    _assert_instance_valid(schema, entry)


def test_accepts_full_8_entry_pre_vm_collection_and_rejects_premature_post_vm_sha256() -> None:
    """Aceita lote completo pré-VM de 8 entradas e rejeita SHA-256 sintético mesmo sob GENERATED_LOCKED."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    synthetic_digest = "a" * 64

    premature_post_vm = _valid_pre_vm_entry()
    premature_post_vm["sha256_digest"] = synthetic_digest
    premature_post_vm["package_version"] = "9.4-3ubuntu6"
    premature_post_vm["review_status"] = "REVIEWED_APPROVED"
    premature_post_vm["manifest_lock_state"] = "GENERATED_LOCKED"
    _assert_instance_invalid(schema, premature_post_vm)

    collection = {
        "schema_id": EXPECTED_TITLE,
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "surface": "E1-G",
        "entries": [
            _valid_pre_vm_entry(op_id, path, prof, pkg)
            for op_id, path, prof, pkg in EXPECTED_G_OPERATION_SPECS
        ],
    }
    col_schema = schema["$defs"]["binary_manifest_collection"]
    stdlib_errors = evaluate_schema(collection, col_schema, root_schema=schema)
    assert stdlib_errors == [], f"coleção válida de 8 entradas rejeitada: {stdlib_errors}"
    js_errors = _validate_with_optional_jsonschema(schema, collection, subschema=col_schema)
    if js_errors is not None:
        assert js_errors == [], f"Draft202012Validator rejeitou coleção válida: {js_errors}"


@pytest.mark.parametrize("missing_field", EXPECTED_13_FIELDS)
def test_rejects_entry_with_any_missing_required_field(missing_field: str) -> None:
    """CAT-T008: remover qualquer um dos 13 campos obrigatórios deve falhar fechado."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    entry = _valid_pre_vm_entry()
    del entry[missing_field]
    _assert_instance_invalid(schema, entry)


def test_rejects_unknown_extra_fields_on_root_and_argument_constraints() -> None:
    """CAT-T008: campo desconhecido na raiz ou em argument_constraints deve ser rejeitado."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)

    root_extra = _valid_pre_vm_entry()
    root_extra["unexpected_field"] = "tamper"
    _assert_instance_invalid(schema, root_extra)

    nested_extra = _valid_pre_vm_entry()
    nested_extra["argument_constraints"]["allow_shell"] = True
    _assert_instance_invalid(schema, nested_extra)


@pytest.mark.parametrize(
    ("bad_op", "bad_path"),
    [
        ("G-009", "/usr/bin/head"),
        ("H-001", "/usr/bin/head"),
        ("G-001", "/bin/bash"),
        ("G-001", "/usr/bin/curl"),
        ("G-001", "/usr/bin/sudo"),
        ("G-001", "cmd.exe"),
        ("G-001", "/usr/bin/stat"),
    ],
)
def test_rejects_forbidden_binaries_and_operation_path_mismatch(
    bad_op: str,
    bad_path: str,
) -> None:
    """CAT-T003: rejeita binários proibidos, operações não registradas e descompasso de caminho."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    entry = _valid_pre_vm_entry()
    entry["operation_id"] = bad_op
    entry["canonical_path"] = bad_path
    _assert_instance_invalid(schema, entry)


def test_rejects_capability_profile_mismatch_cat_t007() -> None:
    """CAT-T007: rejeita G-008 com perfil G-READ (segregação estrita entre perfis)."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    entry = _valid_pre_vm_entry(
        operation_id="G-008",
        canonical_path="/usr/bin/install",
        capability_profile="G-READ",
        package_name="coreutils",
    )
    _assert_instance_invalid(schema, entry)


def test_rejects_fabricated_sha256_or_premature_approval_under_not_generated() -> None:
    """Rejeita hash SHA-256 sob NOT_GENERATED, aprovação com HASH_PENDING e lock incompleto."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    synthetic_digest = "b" * 64

    # 1. Hash SHA-256 preenchido enquanto manifest_lock_state=NOT_GENERATED
    fabricated_under_not_generated = _valid_pre_vm_entry()
    fabricated_under_not_generated["sha256_digest"] = synthetic_digest
    _assert_instance_invalid(schema, fabricated_under_not_generated)

    # 2. Aprovação REVIEWED_APPROVED mantendo HASH_PENDING
    approved_with_pending_hash = _valid_pre_vm_entry()
    approved_with_pending_hash["review_status"] = "REVIEWED_APPROVED"
    _assert_instance_invalid(schema, approved_with_pending_hash)

    # 3. GENERATED_LOCKED mantendo HASH_PENDING
    locked_with_pending_hash = _valid_pre_vm_entry()
    locked_with_pending_hash["manifest_lock_state"] = "GENERATED_LOCKED"
    _assert_instance_invalid(schema, locked_with_pending_hash)

    # 4. GENERATED_LOCKED + REVIEWED_APPROVED sem versão dpkg coletada
    locked_without_dpkg_version = _valid_pre_vm_entry()
    locked_without_dpkg_version["sha256_digest"] = synthetic_digest
    locked_without_dpkg_version["review_status"] = "REVIEWED_APPROVED"
    locked_without_dpkg_version["manifest_lock_state"] = "GENERATED_LOCKED"
    _assert_instance_invalid(schema, locked_without_dpkg_version)


@pytest.mark.parametrize(
    "forbidden_env",
    ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PATH", "WSLENV", "BASH_ENV"],
)
def test_rejects_forbidden_dynamic_loader_or_shell_env_vars(forbidden_env: str) -> None:
    """W11-BR-04: rejeita variáveis proibidas de carregador dinâmico e PATH mutável."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)
    entry = _valid_pre_vm_entry()
    entry["env_allowlist"] = ["LC_ALL", forbidden_env]
    _assert_instance_invalid(schema, entry)


@pytest.mark.parametrize(
    "constraint_key",
    [
        "forbid_shell_metacharacters",
        "forbid_path_traversal",
        "forbid_symlinks",
        "workspace_root_confined",
    ],
)
def test_rejects_weakened_argument_constraints_or_non_amd64_architecture(
    constraint_key: str,
) -> None:
    """Rejeita enfraquecimento de restrições de argumentos ou arquitetura diferente de amd64."""
    schema = validate_e1g_binary_manifest_schema(REPO_ROOT)

    weakened = _valid_pre_vm_entry()
    weakened["argument_constraints"][constraint_key] = False
    _assert_instance_invalid(schema, weakened)

    wrong_arch = _valid_pre_vm_entry()
    wrong_arch["architecture"] = "arm64"
    _assert_instance_invalid(schema, wrong_arch)


def test_fails_closed_when_schema_file_missing_or_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do arquivo de schema (ex.: SHA-256 fabricado) deve falhar fechado."""
    with pytest.raises(ValueError, match="schema ausente"):
        validate_e1g_binary_manifest_schema(tmp_path)

    schema_copy = tmp_path / SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    original_data = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))

    # Adulteração 1: abrir additionalProperties na raiz
    opened = copy.deepcopy(original_data)
    opened["additionalProperties"] = True
    schema_copy.write_text(
        json.dumps(opened, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="additionalProperties: false"):
        validate_e1g_binary_manifest_schema(tmp_path)

    # Adulteração 2: injetar SHA-256 hexadecimal de 64 caracteres no schema
    tampered_hash = copy.deepcopy(original_data)
    tampered_hash["description"] = f"tampered {'c' * 64}"
    schema_copy.write_text(
        json.dumps(tampered_hash, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_e1g_binary_manifest_schema(tmp_path)

    # Adulteração 3: alterar trava epistêmica
    tampered_lock = copy.deepcopy(original_data)
    tampered_lock["x-arkhe-contract"]["status_locks"]["BINARY_MANIFEST"] = "GENERATED"
    schema_copy.write_text(
        json.dumps(tampered_lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="status_locks divergente"):
        validate_e1g_binary_manifest_schema(tmp_path)
