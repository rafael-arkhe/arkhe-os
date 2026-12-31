"""Suíte consumidora fail-closed para `windows11-environment-lock-v0.1.schema.json` (W11-BR-01/02).

Valida o contrato JSON Schema Draft 2020-12 do Lock de Ambiente Windows 11 + WSL2
(`W11-BR-01` e `W11-BR-02` / `CAT-B01` e `CAT-B02`) com `jsonschema.Draft202012Validator`
(incluindo `check_schema`) e avaliador determinístico em biblioteca padrão do Python.

Cobertura normativa:
- fechamento recursivo de todos os objetos estruturais (`additionalProperties: false`);
- validação `Draft202012Validator.check_schema`;
- paridade com `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` e `windows11-blockers-status-v0.1.json`
  (build `>= 26300.10253`, `Pro`/`Enterprise`, WSL 2 `3.1.0`, kernel `6.18.58.1`, Ubuntu
  `24.04.5 LTS` `amd64`, distro `ArkheExec`, usuário `arkhe-runner`, 6 diretivas de
  `/etc/wsl.conf`, `network_profile=DISABLED` e `dpkg-query`);
- travas epistêmicas literais preservadas e proibição absoluta de SHA-256 fabricado no schema;
- fixtures negativas fail-closed para qualquer violação de envelope, diretiva ou trava epistêmica.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-environment-lock-v0.1.schema.json")
BLOCKER_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")
STATUS_REL_PATH = Path("docs/contracts/windows11-blockers-status-v0.1.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "urn:arkhe:os:windows11:environment-lock:json-schema:0.1.0"
EXPECTED_TITLE = "ARKHE-WINDOWS11-ENVIRONMENT-LOCK-v0.1"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"

EXPECTED_ROOT_FIELDS: tuple[str, ...] = (
    "schema_id",
    "schema_version",
    "environment_id",
    "environment_lock_status",
    "disposable_vm_only",
    "wsl2_is_adversarial_sandbox",
    "host",
    "wsl2",
    "ubuntu_image",
    "wsl_conf",
    "dpkg_inventory",
)

EXPECTED_WSL_CONF_DIRECTIVES: tuple[str, ...] = (
    "automount.enabled=false",
    "mountFsTab=false",
    "interop.enabled=false",
    "appendWindowsPath=false",
    "user.default=arkhe-runner",
    "boot.systemd=false",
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
    """Avaliador Draft 2020-12 determinístico (stdlib) para o schema de lock de ambiente."""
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
) -> list[str] | None:
    """Executa validação cruzada com jsonschema.Draft202012Validator quando disponível."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None

    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    return [err.message for err in validator.iter_errors(instance)]


def _assert_instance_valid(schema: dict[str, Any], instance: dict[str, Any]) -> None:
    """Garante que a instância passa no avaliador stdlib e no Draft202012Validator."""
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema)
    assert stdlib_errors == [], f"instância válida rejeitada inesperadamente: {stdlib_errors}"

    js_errors = _validate_with_optional_jsonschema(schema, instance)
    if js_errors is not None:
        assert js_errors == [], f"Draft202012Validator rejeitou instância válida: {js_errors}"


def _assert_instance_invalid(schema: dict[str, Any], instance: dict[str, Any]) -> list[str]:
    """Garante que a instância é rejeitada pelo avaliador stdlib e pelo Draft202012Validator."""
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema)
    assert stdlib_errors, "instância inválida foi aceita indevidamente pelo avaliador stdlib"

    js_errors = _validate_with_optional_jsonschema(schema, instance)
    if js_errors is not None:
        assert js_errors, "instância inválida foi aceita indevidamente pelo Draft202012Validator"
    return stdlib_errors


def _valid_pre_vm_environment_lock(
    *,
    edition: str = "Pro",
    build_major: int = 26300,
    build_ubr: int = 10253,
) -> dict[str, Any]:
    """Constrói registro válido pré-VM (environment_lock_status=NOT_GENERATED)."""
    return {
        "schema_id": EXPECTED_TITLE,
        "schema_version": "0.1.0",
        "environment_id": EXPECTED_ENVIRONMENT_ID,
        "environment_lock_status": "NOT_GENERATED",
        "disposable_vm_only": True,
        "wsl2_is_adversarial_sandbox": False,
        "host": {
            "os_family": "Windows 11",
            "os_release": "26H2",
            "architecture": "x64",
            "build_major": build_major,
            "build_ubr": build_ubr,
            "build_string": f"{build_major}.{build_ubr}",
            "edition": edition,
            "windows_baseline_protection_excluded": True,
        },
        "wsl2": {
            "wsl_version": "3.1.0",
            "kernel_version": "6.18.58.1",
            "distro_name": "ArkheExec",
            "default_user": "arkhe-runner",
            "network_profile": "DISABLED",
        },
        "ubuntu_image": {
            "distro": "Ubuntu",
            "version": "24.04.5 LTS",
            "codename": "Noble Numbat",
            "architecture": "amd64",
            "canonical_origin_url": (
                "https://cloud-images.ubuntu.com/wsl/noble/20260212/"
                "ubuntu-noble-wsl-amd64-24.04.5lts.rootfs.tar.gz"
            ),
            "gpg_signature_status": "PENDING_VM_VERIFICATION",
            "sha256_digest": "HASH_PENDING",
        },
        "wsl_conf": {
            "path": "/etc/wsl.conf",
            "automount_enabled": False,
            "mount_fs_tab": False,
            "interop_enabled": False,
            "append_windows_path": False,
            "user_default": "arkhe-runner",
            "boot_systemd": False,
        },
        "dpkg_inventory": {
            "command": "dpkg-query -W",
            "collection_status": "NOT_COLLECTED",
            "dump_sha256": "HASH_PENDING",
            "package_count": 0,
            "packages": [],
        },
    }


def _valid_post_vm_environment_lock() -> dict[str, Any]:
    """Constrói registro válido pós-VM auditada (GENERATED_VERIFIED com digests sintéticos)."""
    lock = _valid_pre_vm_environment_lock(edition="Enterprise", build_major=26300, build_ubr=10253)
    lock["environment_lock_status"] = "GENERATED_VERIFIED"
    lock["ubuntu_image"]["gpg_signature_status"] = "VERIFIED_OFFICIAL_KEY"
    lock["ubuntu_image"]["sha256_digest"] = "a" * 64
    lock["dpkg_inventory"]["collection_status"] = "COLLECTED_VERIFIED"
    lock["dpkg_inventory"]["dump_sha256"] = "b" * 64
    lock["dpkg_inventory"]["package_count"] = 2
    lock["dpkg_inventory"]["packages"] = [
        {
            "package_name": "coreutils",
            "package_version": "9.4-3ubuntu6",
            "architecture": "amd64",
        },
        {
            "package_name": "jq",
            "package_version": "1.7.1-3build1",
            "architecture": "amd64",
        },
    ]
    return lock


def validate_environment_lock_schema(repo_root: Path) -> dict[str, Any]:
    """Valida estruturalmente e epistemicamente o schema W11-BR-01/02 em modo fail-closed."""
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
        if meta.get("covered_blockers") != ["W11-BR-01", "W11-BR-02"]:
            errors.append(
                f"x-arkhe-contract.covered_blockers divergente: {meta.get('covered_blockers')!r}"
            )
        if meta.get("catalog_blockers") != ["CAT-B01", "CAT-B02"]:
            errors.append(
                f"x-arkhe-contract.catalog_blockers divergente: {meta.get('catalog_blockers')!r}"
            )
        if meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
            errors.append("x-arkhe-contract.target_environment_id divergente")
        if meta.get("environment_lock_status") != "NOT_GENERATED":
            errors.append("x-arkhe-contract.environment_lock_status deve ser 'NOT_GENERATED'")
        if meta.get("wsl_conf_directives") != list(EXPECTED_WSL_CONF_DIRECTIVES):
            errors.append("x-arkhe-contract.wsl_conf_directives divergente")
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
            if boundary.get("disposable_vm_required") is not True:
                errors.append("epistemic_boundary.disposable_vm_required deve ser true")
            if boundary.get("windows_baseline_protection_excluded") is not True:
                errors.append(
                    "epistemic_boundary.windows_baseline_protection_excluded deve ser true"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_TITLE}:\n - {joined}")
    return schema


def test_environment_lock_schema_valid_draft202012() -> None:
    """Valida o schema via Draft202012Validator.check_schema e invariantes estruturais."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(schema)


def test_cross_contract_parity_with_blocker_resolution_and_status() -> None:
    """Garante paridade entre o schema W11-BR-01/02, o protocolo MD e windows11-blockers-status."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    blocker_text = (REPO_ROOT / BLOCKER_REL_PATH).read_text(encoding="utf-8")
    _, status_doc = _load_strict_json(REPO_ROOT / STATUS_REL_PATH)

    assert "`W11-BR-01`" in blocker_text
    assert "`W11-BR-02`" in blocker_text
    assert "26300.10253" in blocker_text
    assert "3.1.0" in blocker_text
    assert "6.18.58.1" in blocker_text
    assert "24.04.5 LTS" in blocker_text
    assert "network_profile=DISABLED" in blocker_text
    assert "dpkg-query" in blocker_text
    for directive in EXPECTED_WSL_CONF_DIRECTIVES:
        assert directive in blocker_text, f"diretiva ausente no protocolo: {directive}"

    assert status_doc["environment_id"] == schema["x-arkhe-contract"]["target_environment_id"]
    assert status_doc["epistemic_locks"] == schema["x-arkhe-contract"]["status_locks"]


@pytest.mark.parametrize(
    ("edition", "build_major", "build_ubr"),
    [
        ("Pro", 26300, 10253),
        ("Enterprise", 26300, 10254),
        ("Pro", 26301, 0),
        ("Enterprise", 26400, 1),
    ],
)
def test_accepts_valid_pre_vm_environment_locks(
    edition: str,
    build_major: int,
    build_ubr: int,
) -> None:
    """Aceita locks pré-VM válidos para builds >= 26300.10253 e edições Pro/Enterprise."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    _assert_instance_valid(
        schema,
        _valid_pre_vm_environment_lock(
            edition=edition,
            build_major=build_major,
            build_ubr=build_ubr,
        ),
    )


def test_accepts_valid_post_vm_verified_environment_lock() -> None:
    """Aceita lock pós-VM auditado com SHA-256 real, GPG verificado e inventário dpkg-query."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    _assert_instance_valid(schema, _valid_post_vm_environment_lock())


@pytest.mark.parametrize(
    ("build_major", "build_ubr"),
    [
        (26300, 10252),
        (26300, 9999),
        (26299, 99999),
        (22631, 4037),
    ],
)
def test_rejects_host_build_below_26300_10253(build_major: int, build_ubr: int) -> None:
    """W11-BR-02: builds inferiores a 26300.10253 devem falhar fechado."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    lock = _valid_pre_vm_environment_lock(build_major=build_major, build_ubr=build_ubr)
    _assert_instance_invalid(schema, lock)


@pytest.mark.parametrize("bad_edition", ["Home", "Education", "Pro Education", "Server"])
def test_rejects_non_pro_enterprise_edition(bad_edition: str) -> None:
    """W11-BR-02: edições fora de Pro/Enterprise devem falhar fechado."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    lock = _valid_pre_vm_environment_lock(edition=bad_edition)
    _assert_instance_invalid(schema, lock)


def test_rejects_windows_baseline_protection_excluded_false_or_missing() -> None:
    """W11-BR-02: windows_baseline_protection_excluded=false ou ausente deve falhar fechado."""
    schema = validate_environment_lock_schema(REPO_ROOT)

    false_lock = _valid_pre_vm_environment_lock()
    false_lock["host"]["windows_baseline_protection_excluded"] = False
    _assert_instance_invalid(schema, false_lock)

    missing_lock = _valid_pre_vm_environment_lock()
    del missing_lock["host"]["windows_baseline_protection_excluded"]
    _assert_instance_invalid(schema, missing_lock)


@pytest.mark.parametrize(
    ("section", "field", "bad_value"),
    [
        ("host", "os_release", "24H2"),
        ("host", "architecture", "arm64"),
        ("wsl2", "wsl_version", "2.4.0"),
        ("wsl2", "kernel_version", "5.15.153.1"),
        ("wsl2", "distro_name", "Ubuntu"),
        ("wsl2", "default_user", "root"),
        ("wsl2", "network_profile", "NAT"),
        ("ubuntu_image", "version", "22.04.5 LTS"),
        ("ubuntu_image", "architecture", "arm64"),
        ("ubuntu_image", "canonical_origin_url", "http://mirror.example.invalid/ubuntu.tar.gz"),
        ("wsl_conf", "automount_enabled", True),
        ("wsl_conf", "mount_fs_tab", True),
        ("wsl_conf", "interop_enabled", True),
        ("wsl_conf", "append_windows_path", True),
        ("wsl_conf", "user_default", "root"),
        ("wsl_conf", "boot_systemd", True),
        ("dpkg_inventory", "command", "apt list --installed"),
    ],
)
def test_rejects_environment_pin_or_wsl_conf_violations(
    section: str,
    field: str,
    bad_value: Any,
) -> None:
    """Rejeita qualquer deriva de pinagem do ambiente alvo ou das 6 diretivas de /etc/wsl.conf."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    lock = _valid_pre_vm_environment_lock()
    lock[section][field] = bad_value
    _assert_instance_invalid(schema, lock)


def test_rejects_epistemic_lock_and_dpkg_violations() -> None:
    """Rejeita SHA-256 sob NOT_GENERATED, GENERATED_VERIFIED sem dpkg-query e alegação de sandbox."""
    schema = validate_environment_lock_schema(REPO_ROOT)

    # 1. Alegação de que WSL2 é sandbox adversarial
    sandbox_claim = _valid_pre_vm_environment_lock()
    sandbox_claim["wsl2_is_adversarial_sandbox"] = True
    _assert_instance_invalid(schema, sandbox_claim)

    # 2. Execução fora de VM descartável
    non_disposable = _valid_pre_vm_environment_lock()
    non_disposable["disposable_vm_only"] = False
    _assert_instance_invalid(schema, non_disposable)

    # 3. Hash SHA-256 preenchido enquanto environment_lock_status=NOT_GENERATED
    premature_hash = _valid_pre_vm_environment_lock()
    premature_hash["ubuntu_image"]["sha256_digest"] = "c" * 64
    _assert_instance_invalid(schema, premature_hash)

    # 4. GENERATED_VERIFIED mantendo HASH_PENDING na imagem Ubuntu
    verified_pending_hash = _valid_post_vm_environment_lock()
    verified_pending_hash["ubuntu_image"]["sha256_digest"] = "HASH_PENDING"
    _assert_instance_invalid(schema, verified_pending_hash)

    # 5. GENERATED_VERIFIED sem inventário dpkg-query coletado
    verified_no_dpkg = _valid_post_vm_environment_lock()
    verified_no_dpkg["dpkg_inventory"]["collection_status"] = "NOT_COLLECTED"
    _assert_instance_invalid(schema, verified_no_dpkg)

    # 6. GENERATED_VERIFIED com lista de pacotes vazia
    verified_empty_pkgs = _valid_post_vm_environment_lock()
    verified_empty_pkgs["dpkg_inventory"]["packages"] = []
    verified_empty_pkgs["dpkg_inventory"]["package_count"] = 0
    _assert_instance_invalid(schema, verified_empty_pkgs)

    # 7. Pacote dpkg-query com arquitetura não-amd64
    bad_pkg_arch = _valid_post_vm_environment_lock()
    bad_pkg_arch["dpkg_inventory"]["packages"][0]["architecture"] = "i386"
    _assert_instance_invalid(schema, bad_pkg_arch)


@pytest.mark.parametrize("missing_field", EXPECTED_ROOT_FIELDS)
def test_rejects_missing_required_root_field(missing_field: str) -> None:
    """Remover qualquer campo obrigatório raiz deve falhar fechado."""
    schema = validate_environment_lock_schema(REPO_ROOT)
    lock = _valid_pre_vm_environment_lock()
    del lock[missing_field]
    _assert_instance_invalid(schema, lock)


def test_rejects_unknown_extra_fields_on_root_and_nested_objects() -> None:
    """Campos desconhecidos na raiz ou em qualquer subobjeto devem ser rejeitados."""
    schema = validate_environment_lock_schema(REPO_ROOT)

    root_extra = _valid_pre_vm_environment_lock()
    root_extra["extra_field"] = "tamper"
    _assert_instance_invalid(schema, root_extra)

    wsl_conf_extra = _valid_pre_vm_environment_lock()
    wsl_conf_extra["wsl_conf"]["network_generate_hosts"] = True
    _assert_instance_invalid(schema, wsl_conf_extra)

    pkg_extra = _valid_post_vm_environment_lock()
    pkg_extra["dpkg_inventory"]["packages"][0]["extra"] = "bad"
    _assert_instance_invalid(schema, pkg_extra)


def test_fails_closed_when_schema_file_missing_or_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do schema (ex.: SHA-256 fabricado ou trava alterada) falha fechado."""
    with pytest.raises(ValueError, match="schema ausente"):
        validate_environment_lock_schema(tmp_path)

    schema_copy = tmp_path / SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    original_data = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))

    opened = copy.deepcopy(original_data)
    opened["properties"]["wsl_conf"]["additionalProperties"] = True
    schema_copy.write_text(
        json.dumps(opened, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="additionalProperties: false"):
        validate_environment_lock_schema(tmp_path)

    tampered_hash = copy.deepcopy(original_data)
    tampered_hash["description"] = f"tampered {'d' * 64}"
    schema_copy.write_text(
        json.dumps(tampered_hash, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_environment_lock_schema(tmp_path)

    tampered_lock = copy.deepcopy(original_data)
    tampered_lock["x-arkhe-contract"]["status_locks"]["ENVIRONMENT_INSTALLED"] = "VERIFIED"
    schema_copy.write_text(
        json.dumps(tampered_lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="status_locks divergente"):
        validate_environment_lock_schema(tmp_path)
