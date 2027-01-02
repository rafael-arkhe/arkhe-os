"""Suíte consumidora fail-closed para `docs/contracts/windows11-runtime-audits-v0.1.schema.json`.

Valida o JSON Schema Draft 2020-12 fechado (`additionalProperties: false`) cobrindo os 3
bloqueios de auditoria de runtime definidos em `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md`:
1. `DynamicDependenciesAuditW11BR04` (`W11-BR-04`): auditoria ELF/ldd dos 8 binários `G-001..G-008`,
   caminhos canônicos POSIX, `pt_interp`, `dt_needed[]`, `dt_rpath`/`dt_runpath` sem caminhos
   relativos ou graváveis, `dlopen_plugins_detected=false`, ausência das 5 variáveis proibidas
   (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`, `NODE_OPTIONS`, `WSLENV`) e vínculo ao
   inventário `dpkg` de `W11-BR-02`.
2. `ResourceLimitsEnforcementW11BR05` (`W11-BR-05`): evidência bilateral obrigatória de Host
   Windows (`Job Objects` com `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_JOB_MEMORY`,
   `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, taxa de CPU e prova
   negativa sem vazamento de filhos) e Guest Linux (`cgroups v2` `memory.max`/`pids.max`/`cpu.max`
   + `rlimits` `RLIMIT_AS`/`RLIMIT_FSIZE`/`RLIMIT_NOFILE` e prova negativa de corte determinístico).
3. `E1HUserModeApiAuditW11BR06` (`W11-BR-06`): cobertura das operações `H-001..H-008`, token
   *user-mode* não elevado (`elevated=false`, `uac_prompted=false`, `is_admin_or_system=false`) e
   tabela de imports Win32 comprovando zero ocorrências de `ShellExecute`, `ShellExecuteEx`,
   `WinExec`, `cmd.exe`, `powershell.exe` e `wscript.exe`.
4. Registro canônico em `docs/contracts/windows11-crosswalk-index-v0.1.json`, preservação das 9
   travas epistêmicas, compatibilidade estrita com `python3 -O` (zero `assert` em helpers) e
   roteamento CLI via `scripts/verify_windows11_qualification_gate.py --bundle-dir`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-runtime-audits-v0.1.schema.json")
PROTOCOL_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")
CATALOG_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")
CROSSWALK_REL_PATH = Path("docs/contracts/windows11-crosswalk-index-v0.1.json")
CLI_SCRIPT_REL_PATH = Path("scripts/verify_windows11_qualification_gate.py")

REQUIRED_STATUS_LOCKS: dict[str, str] = {
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_COVERED_BLOCKERS: list[str] = ["W11-BR-04", "W11-BR-05", "W11-BR-06"]

EXPECTED_G_OPERATIONS: tuple[tuple[str, str], ...] = (
    ("G-001", "/usr/bin/head"),
    ("G-002", "/usr/bin/stat"),
    ("G-003", "/usr/bin/sha256sum"),
    ("G-004", "/usr/bin/grep"),
    ("G-005", "/usr/bin/jq"),
    ("G-006", "/usr/bin/diff"),
    ("G-007", "/usr/bin/tar"),
    ("G-008", "/usr/bin/install"),
)

EXPECTED_H_OPERATIONS: tuple[tuple[str, list[str]], ...] = (
    ("H-001", ["CreateFileW", "ReadFile", "GetFileInformationByHandleEx"]),
    ("H-002", ["CreateFileW", "GetFileInformationByHandleEx"]),
    ("H-003", ["FindFirstFileExW", "FindNextFileW"]),
    ("H-004", ["CreateFileW", "ReadFile", "BCryptCreateHash", "BCryptHashData"]),
    ("H-005", ["CreateDirectoryW"]),
    ("H-006", ["CreateFileW", "WriteFile", "FlushFileBuffers"]),
    ("H-007", ["MoveFileExW"]),
    ("H-008", ["CreateFileW", "SetFileInformationByHandle"]),
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado diante de chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Carrega e valida sintaticamente um arquivo JSON em modo fail-closed."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")

    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz deve ser um objeto JSON em {path.as_posix()}")

    return raw_text, parsed


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"FAIL_CLOSED: marcadores BEGIN/END ausentes para {block_name}")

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


def _iter_object_schemas(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    """Percorre recursivamente todos os subschemas JSON de tipo object (fora de x-arkhe-contract)."""
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            found.extend(_iter_object_schemas(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_object_schemas(item, f"{path}[{idx}]"))
    return found


def _build_def_validator(schema: dict[str, Any], def_name: str) -> Draft202012Validator:
    """Retorna Draft202012Validator focado em um dos $defs raiz do schema."""
    sub_schema: dict[str, Any] = {
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": f"#/$defs/{def_name}",
    }
    Draft202012Validator.check_schema(sub_schema)
    return Draft202012Validator(sub_schema)


def _validate_payload_fail_closed(
    payload: dict[str, Any],
    schema_or_validator: dict[str, Any] | Draft202012Validator,
    *,
    artifact_label: str = "runtime_audits_fixture",
) -> list[str]:
    """Carrega e invoca `validate_windows11_payload_fail_closed` como camada de entrada estrita."""
    module_name = "verify_windows11_qualification_gate"
    module = sys.modules.get(module_name)
    if module is None:
        script_path = REPO_ROOT / CLI_SCRIPT_REL_PATH
        spec = importlib.util.spec_from_file_location(module_name, script_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"FAIL_CLOSED: não foi possível carregar {script_path.as_posix()}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
    return module.validate_windows11_payload_fail_closed(
        payload,
        schema_or_validator,
        artifact_label=artifact_label,
        schema_label=SCHEMA_REL_PATH.as_posix(),
    )


def _sample_w11_br_04_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de DynamicDependenciesAuditW11BR04 no estado pré-VM."""
    return {
        "schema_version": "0.1.0",
        "record_type": "DYNAMIC_DEPENDENCIES_AUDIT_W11_BR_04",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "blocker_id": "W11-BR-04",
        "audit_status": "NOT_COLLECTED",
        "disposable_vm_only": True,
        "wsl2_is_adversarial_sandbox": False,
        "dpkg_inventory_binding": {
            "source_blocker_id": "W11-BR-02",
            "dpkg_dump_artifact_ref": "NOT_GENERATED",
            "dpkg_dump_sha256": "HASH_PENDING",
            "all_libraries_bound_to_dpkg": True,
        },
        "forbidden_env_vars_absent": {
            "LD_PRELOAD": True,
            "LD_LIBRARY_PATH": True,
            "PYTHONPATH": True,
            "NODE_OPTIONS": True,
            "WSLENV": True,
        },
        "binaries": [
            {
                "operation_id": op_id,
                "canonical_path": cpath,
                "binary_sha256": "HASH_PENDING",
                "pt_interp": "/lib64/ld-linux-x86-64.so.2",
                "dt_needed": ["libc.so.6"],
                "ldd_resolved_libraries": [
                    {
                        "soname": "libc.so.6",
                        "canonical_path": "/usr/lib/x86_64-linux-gnu/libc.so.6",
                        "dpkg_package_name": "libc6",
                        "dpkg_package_version": "2.39-0ubuntu8.3",
                    }
                ],
                "dt_rpath": [],
                "dt_runpath": [],
                "dlopen_plugins_detected": False,
            }
            for op_id, cpath in EXPECTED_G_OPERATIONS
        ],
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }


def _sample_w11_br_04_post_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de DynamicDependenciesAuditW11BR04 no estado pós-VM."""
    synthetic_digest = "0123456789abcdef" * 4
    doc = _sample_w11_br_04_pre_vm()
    doc["audit_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    doc["dpkg_inventory_binding"]["dpkg_dump_artifact_ref"] = (
        "evidence/w11-br-02/dpkg-query-001.txt"
    )
    doc["dpkg_inventory_binding"]["dpkg_dump_sha256"] = synthetic_digest
    for entry in doc["binaries"]:
        entry["binary_sha256"] = synthetic_digest
    doc["evidence_bundle_ref"] = "evidence/w11-br-04/dynamic-deps-audit-001.tar.zst"
    doc["evidence_sha256"] = synthetic_digest
    return doc


def _sample_w11_br_05_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de ResourceLimitsEnforcementW11BR05 no estado pré-VM."""
    return {
        "schema_version": "0.1.0",
        "record_type": "RESOURCE_LIMITS_ENFORCEMENT_W11_BR_05",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "blocker_id": "W11-BR-05",
        "audit_status": "NOT_COLLECTED",
        "disposable_vm_only": True,
        "wsl2_is_adversarial_sandbox": False,
        "windows_host_job_objects": {
            "mechanism": "WINDOWS_JOB_OBJECTS",
            "required_limit_flags": [
                "JOB_OBJECT_LIMIT_PROCESS_MEMORY",
                "JOB_OBJECT_LIMIT_JOB_MEMORY",
                "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
                "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
            ],
            "process_memory_limit_bytes": 268435456,
            "job_memory_limit_bytes": 536870912,
            "active_process_limit": 8,
            "cpu_rate_control": {
                "hard_cap_enabled": True,
                "cpu_rate_percent": 50,
            },
            "wall_time_limit_ms": 30000,
            "negative_exhaustion_proof": {
                "deterministic_termination_verified": True,
                "child_process_leaks_count": 0,
                "host_degradation_detected": False,
                "test_status": "NOT_RUN",
            },
        },
        "linux_guest_cgroups_rlimits": {
            "distro_name": "ArkheExec",
            "cgroup_version": "v2",
            "cgroup_limits": {
                "memory_max_bytes": 536870912,
                "pids_max": 32,
                "cpu_max": "50000 100000",
            },
            "posix_rlimits": {
                "RLIMIT_AS": 536870912,
                "RLIMIT_FSIZE": 67108864,
                "RLIMIT_NOFILE": 256,
            },
            "negative_exhaustion_proof": {
                "deterministic_cutoff_verified": True,
                "orphan_processes_count": 0,
                "test_status": "NOT_RUN",
            },
        },
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }


def _sample_w11_br_05_post_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de ResourceLimitsEnforcementW11BR05 no estado pós-VM."""
    synthetic_digest = "fedcba9876543210" * 4
    doc = _sample_w11_br_05_pre_vm()
    doc["audit_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    doc["windows_host_job_objects"]["negative_exhaustion_proof"]["test_status"] = (
        "PASSED_IN_DISPOSABLE_VM"
    )
    doc["linux_guest_cgroups_rlimits"]["negative_exhaustion_proof"]["test_status"] = (
        "PASSED_IN_DISPOSABLE_VM"
    )
    doc["evidence_bundle_ref"] = "evidence/w11-br-05/resource-limits-proof-001.tar.zst"
    doc["evidence_sha256"] = synthetic_digest
    return doc


def _sample_w11_br_06_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de E1HUserModeApiAuditW11BR06 no estado pré-VM."""
    return {
        "schema_version": "0.1.0",
        "record_type": "E1H_USER_MODE_API_AUDIT_W11_BR_06",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "blocker_id": "W11-BR-06",
        "audit_status": "NOT_COLLECTED",
        "disposable_vm_only": True,
        "e2_privileged_effects_status": "BLOCKED",
        "process_token": {
            "execution_ring": "USER_MODE",
            "elevated": False,
            "uac_prompted": False,
            "is_admin_or_system": False,
            "integrity_level": "MEDIUM",
        },
        "win32_import_table_audit": {
            "imported_symbols": [
                "CreateFileW",
                "ReadFile",
                "WriteFile",
                "FlushFileBuffers",
                "GetFileInformationByHandleEx",
                "FindFirstFileExW",
                "FindNextFileW",
                "BCryptCreateHash",
                "BCryptHashData",
                "CreateDirectoryW",
                "MoveFileExW",
                "SetFileInformationByHandle",
            ],
            "forbidden_symbols_checked": [
                "ShellExecute",
                "ShellExecuteEx",
                "WinExec",
                "cmd.exe",
                "powershell.exe",
                "wscript.exe",
            ],
            "forbidden_symbol_occurrences": {
                "ShellExecute": 0,
                "ShellExecuteEx": 0,
                "WinExec": 0,
                "cmd.exe": 0,
                "powershell.exe": 0,
                "wscript.exe": 0,
            },
            "implicit_shell_invocations_detected": 0,
        },
        "operations": [
            {
                "operation_id": op_id,
                "explicit_win32_apis": list(apis),
                "user_mode_non_elevated_verified": True,
                "reparse_point_rejection_verified": True,
                "negative_elevation_and_shell_test_status": "NOT_RUN",
            }
            for op_id, apis in EXPECTED_H_OPERATIONS
        ],
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }


def _sample_w11_br_06_post_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de E1HUserModeApiAuditW11BR06 no estado pós-VM."""
    synthetic_digest = "abcdef0123456789" * 4
    doc = _sample_w11_br_06_pre_vm()
    doc["audit_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    for op in doc["operations"]:
        op["negative_elevation_and_shell_test_status"] = "PASSED_IN_DISPOSABLE_VM"
    doc["evidence_bundle_ref"] = "evidence/w11-br-06/e1h-usermode-audit-001.tar.zst"
    doc["evidence_sha256"] = synthetic_digest
    return doc


def validate_windows11_runtime_audits_schema_parity(repo_root: Path) -> dict[str, Any]:
    """Valida schema Draft 2020-12, travas, paridade com protocolo/catálogo e crosswalk."""
    schema_path = repo_root / SCHEMA_REL_PATH
    raw_text, schema = _load_strict_json(schema_path)

    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError("FAIL_CLOSED: $schema deve ser Draft 2020-12 exato")

    Draft202012Validator.check_schema(schema)

    fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
    if fabricated_hashes:
        raise ValueError(
            f"FAIL_CLOSED: hash SHA-256 fabricado detectado no schema: {fabricated_hashes[:3]}"
        )

    contract_meta = schema.get("x-arkhe-contract")
    if not isinstance(contract_meta, dict):
        raise ValueError("FAIL_CLOSED: metadados x-arkhe-contract ausentes")
    if contract_meta.get("schema_id") != "ARKHE-WINDOWS11-RUNTIME-AUDITS-v0.1":
        raise ValueError("FAIL_CLOSED: schema_id divergente em x-arkhe-contract")
    if contract_meta.get("target_environment_id") != "ARKHE-WIN11-WSL2-E1-001":
        raise ValueError("FAIL_CLOSED: target_environment_id divergente em x-arkhe-contract")
    if contract_meta.get("environment_lock_status") != "NOT_GENERATED":
        raise ValueError(
            "FAIL_CLOSED: x-arkhe-contract.environment_lock_status deve ser NOT_GENERATED"
        )
    if contract_meta.get("covered_blockers") != EXPECTED_COVERED_BLOCKERS:
        raise ValueError(
            "FAIL_CLOSED: covered_blockers deve ser ['W11-BR-04', 'W11-BR-05', 'W11-BR-06'], "
            f"obtido {contract_meta.get('covered_blockers')!r}"
        )

    status_locks = contract_meta.get("status_locks")
    if not isinstance(status_locks, dict):
        raise ValueError("FAIL_CLOSED: x-arkhe-contract.status_locks ausente")
    for lock_key, expected_value in REQUIRED_STATUS_LOCKS.items():
        if status_locks.get(lock_key) != expected_value:
            raise ValueError(
                f"FAIL_CLOSED: trava {lock_key} deve permanecer {expected_value!r}, "
                f"obtido {status_locks.get(lock_key)!r}"
            )

    epistemic_boundary = contract_meta.get("epistemic_boundary")
    if not isinstance(epistemic_boundary, dict):
        raise ValueError("FAIL_CLOSED: x-arkhe-contract.epistemic_boundary ausente")
    for boundary_key in (
        "wsl2_not_adversarial_sandbox",
        "fabricated_sha256_forbidden",
        "disposable_vm_required",
        "e2_privileged_effects_permanently_blocked",
    ):
        if epistemic_boundary.get(boundary_key) is not True:
            raise ValueError(f"FAIL_CLOSED: epistemic_boundary.{boundary_key} deve ser true")

    defs = schema.get("$defs")
    expected_defs = {
        "DynamicDependenciesAuditW11BR04",
        "ResourceLimitsEnforcementW11BR05",
        "E1HUserModeApiAuditW11BR06",
    }
    if not isinstance(defs, dict) or set(defs.keys()) != expected_defs:
        raise ValueError(
            f"FAIL_CLOSED: $defs raiz deve conter exatamente {sorted(expected_defs)}, "
            f"obtido {sorted(defs.keys()) if isinstance(defs, dict) else None}"
        )

    for obj_path, obj_schema in _iter_object_schemas(defs, "$.$defs"):
        if obj_schema.get("additionalProperties") is not False:
            raise ValueError(
                f"FAIL_CLOSED: additionalProperties=false obrigatório violado em {obj_path}"
            )

    # Paridade com ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md (W11-BR-04/05/06 em BLOCKED)
    protocol_path = repo_root / PROTOCOL_REL_PATH
    if not protocol_path.is_file():
        raise ValueError(f"FAIL_CLOSED: protocolo ausente: {PROTOCOL_REL_PATH.as_posix()}")
    protocol_rows = _extract_marked_table_rows(
        protocol_path.read_text(encoding="utf-8"), "W11-BLOCKER-RESOLUTION-MATRIX"
    )
    protocol_status = {row[0].strip("`"): row[-1].strip("`") for row in protocol_rows}
    for br_id in EXPECTED_COVERED_BLOCKERS:
        if protocol_status.get(br_id) != "BLOCKED":
            raise ValueError(
                f"FAIL_CLOSED: bloqueio {br_id} deve permanecer BLOCKED no protocolo MD"
            )

    # Paridade 1:1 com ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md (G-001..G-008 e H-001..H-008)
    catalog_path = repo_root / CATALOG_REL_PATH
    if not catalog_path.is_file():
        raise ValueError(f"FAIL_CLOSED: catálogo ausente: {CATALOG_REL_PATH.as_posix()}")
    catalog_text = catalog_path.read_text(encoding="utf-8")
    g_rows = _extract_marked_table_rows(catalog_text, "E1-G-OPERATIONS")
    catalog_g_pairs = tuple((row[0].strip("`"), row[2].strip("`")) for row in g_rows)
    if catalog_g_pairs != EXPECTED_G_OPERATIONS:
        raise ValueError(
            f"FAIL_CLOSED: operações E1-G no catálogo divergem do esperado: {catalog_g_pairs}"
        )

    h_rows = _extract_marked_table_rows(catalog_text, "E1-H-OPERATIONS")
    catalog_h_ids = tuple(row[0].strip("`") for row in h_rows)
    if catalog_h_ids != tuple(op_id for op_id, _ in EXPECTED_H_OPERATIONS):
        raise ValueError(
            f"FAIL_CLOSED: operações E1-H no catálogo divergem do esperado: {catalog_h_ids}"
        )

    # Registro obrigatório em windows11-crosswalk-index-v0.1.json
    _, crosswalk = _load_strict_json(repo_root / CROSSWALK_REL_PATH)
    registered_path = crosswalk.get("source_artifacts", {}).get("runtime_audits_schema")
    if registered_path != SCHEMA_REL_PATH.as_posix():
        raise ValueError(
            f"FAIL_CLOSED: {SCHEMA_REL_PATH.as_posix()} não registrado corretamente em "
            f"{CROSSWALK_REL_PATH.as_posix()} (obtido {registered_path!r})"
        )

    return schema


def test_schema_draft202012_parity_and_positive_fixtures() -> None:
    """Teste consumidor principal: valida Draft 2020-12, paridade e fixtures pré-VM/pós-VM."""
    schema = validate_windows11_runtime_audits_schema_parity(REPO_ROOT)
    root_validator = Draft202012Validator(schema)

    for fixture in (
        _sample_w11_br_04_pre_vm(),
        _sample_w11_br_04_post_vm(),
        _sample_w11_br_05_pre_vm(),
        _sample_w11_br_05_post_vm(),
        _sample_w11_br_06_pre_vm(),
        _sample_w11_br_06_post_vm(),
    ):
        assert _validate_payload_fail_closed(fixture, root_validator) == []


def test_fails_closed_when_schema_deleted_or_corrupted(tmp_path: Path) -> None:
    """Deletar o schema ou inserir chave JSON duplicada deve falhar imediatamente."""
    with pytest.raises(ValueError, match="arquivo JSON ausente"):
        validate_windows11_runtime_audits_schema_parity(tmp_path)

    schema_copy = tmp_path / SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    schema_copy.write_text('{"$schema": "a", "$schema": "b"}', encoding="utf-8")
    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_windows11_runtime_audits_schema_parity(tmp_path)


def test_w11_br_04_rejects_dlopen_ld_preload_writable_rpath_and_fabricated_hash() -> None:
    """W11-BR-04 rejeita dlopen=true, LD_PRELOAD, RPATH gravável/relativo, campo extra e hash fabricado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "DynamicDependenciesAuditW11BR04")

    # 1. dlopen_plugins_detected=true
    bad_dlopen = _sample_w11_br_04_pre_vm()
    bad_dlopen["binaries"][0]["dlopen_plugins_detected"] = True
    with pytest.raises(ValidationError):
        validator.validate(bad_dlopen)

    # 2. LD_PRELOAD presente (e demais variáveis proibidas)
    for env_var in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "NODE_OPTIONS", "WSLENV"):
        bad_env = _sample_w11_br_04_pre_vm()
        bad_env["forbidden_env_vars_absent"][env_var] = False
        with pytest.raises(ValidationError):
            validator.validate(bad_env)

    # 3. dt_rpath / dt_runpath graváveis ou relativos
    for bad_path in (
        "/tmp",
        "/var/tmp/libs",
        "/home/arkhe-runner/lib",
        "./lib",
        "../lib",
        "$ORIGIN",
    ):
        for field in ("dt_rpath", "dt_runpath"):
            bad_rp = _sample_w11_br_04_pre_vm()
            bad_rp["binaries"][0][field] = [bad_path]
            with pytest.raises(ValidationError):
                validator.validate(bad_rp)

    # 4. Mapeamento canônico G-001 -> caminho trocado
    wrong_path = _sample_w11_br_04_pre_vm()
    wrong_path["binaries"][0]["canonical_path"] = "/usr/bin/stat"
    with pytest.raises(ValidationError):
        validator.validate(wrong_path)

    # 5. Cobertura incompleta de G-001..G-008
    missing_g008 = _sample_w11_br_04_pre_vm()
    missing_g008["binaries"].pop()
    with pytest.raises(ValidationError):
        validator.validate(missing_g008)

    # 6. Hash SHA-256 fabricado no estado pré-VM (NOT_COLLECTED)
    fabricated = "a" * 64
    bad_hash_bin = _sample_w11_br_04_pre_vm()
    bad_hash_bin["binaries"][0]["binary_sha256"] = fabricated
    with pytest.raises(ValidationError):
        validator.validate(bad_hash_bin)

    bad_hash_ev = _sample_w11_br_04_pre_vm()
    bad_hash_ev["evidence_sha256"] = fabricated
    with pytest.raises(ValidationError):
        validator.validate(bad_hash_ev)

    # 7. Campo extra desconhecido (additionalProperties: false)
    extra_field = _sample_w11_br_04_pre_vm()
    extra_field["unexpected_bypass"] = True
    with pytest.raises(ValidationError):
        validator.validate(extra_field)


def test_w11_br_05_rejects_missing_kill_on_job_close_cgroups_and_fabricated_hash() -> None:
    """W11-BR-05 rejeita Job Objects sem KILL_ON_JOB_CLOSE, falha em cgroups/rlimits, campo extra e hash fabricado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "ResourceLimitsEnforcementW11BR05")

    # 1. Job Objects sem JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    no_kill = _sample_w11_br_05_pre_vm()
    no_kill["windows_host_job_objects"]["required_limit_flags"] = [
        "JOB_OBJECT_LIMIT_PROCESS_MEMORY",
        "JOB_OBJECT_LIMIT_JOB_MEMORY",
        "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
        "JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION",
    ]
    with pytest.raises(ValidationError):
        validator.validate(no_kill)

    # 2. Vazamento de processo filho
    child_leak = _sample_w11_br_05_post_vm()
    child_leak["windows_host_job_objects"]["negative_exhaustion_proof"][
        "child_process_leaks_count"
    ] = 1
    with pytest.raises(ValidationError):
        validator.validate(child_leak)

    # 3. Guest Linux sem cgroups v2 ou com cpu.max ilimitado ("max 100000")
    bad_cg_ver = _sample_w11_br_05_pre_vm()
    bad_cg_ver["linux_guest_cgroups_rlimits"]["cgroup_version"] = "v1"
    with pytest.raises(ValidationError):
        validator.validate(bad_cg_ver)

    unlimited_cpu = _sample_w11_br_05_pre_vm()
    unlimited_cpu["linux_guest_cgroups_rlimits"]["cgroup_limits"]["cpu_max"] = "max 100000"
    with pytest.raises(ValidationError):
        validator.validate(unlimited_cpu)

    # 4. Evidência unilateral (remoção de linux_guest_cgroups_rlimits)
    unilateral = _sample_w11_br_05_pre_vm()
    del unilateral["linux_guest_cgroups_rlimits"]
    with pytest.raises(ValidationError):
        validator.validate(unilateral)

    # 5. Hash SHA-256 fabricado no estado pré-VM
    bad_hash = _sample_w11_br_05_pre_vm()
    bad_hash["evidence_sha256"] = "b" * 64
    with pytest.raises(ValidationError):
        validator.validate(bad_hash)

    # 6. Campo extra desconhecido
    extra_field = _sample_w11_br_05_pre_vm()
    extra_field["windows_host_job_objects"]["unexpected_flag"] = True
    with pytest.raises(ValidationError):
        validator.validate(extra_field)


def test_w11_br_06_rejects_shellexecute_elevated_token_and_fabricated_hash() -> None:
    """W11-BR-06 rejeita ShellExecuteEx em imports, elevated=true, UAC/Admin, campo extra e hash fabricado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "E1HUserModeApiAuditW11BR06")

    # 1. Símbolos proibidos na tabela de imports Win32
    for forbidden_sym in (
        "ShellExecute",
        "ShellExecuteEx",
        "ShellExecuteExW",
        "WinExec",
        "cmd.exe",
        "powershell.exe",
        "wscript.exe",
    ):
        bad_import = _sample_w11_br_06_pre_vm()
        bad_import["win32_import_table_audit"]["imported_symbols"].append(forbidden_sym)
        with pytest.raises(ValidationError):
            validator.validate(bad_import)

    # 2. Contagem não-zero de ShellExecuteEx ou invocação implícita de shell
    nonzero_occ = _sample_w11_br_06_pre_vm()
    nonzero_occ["win32_import_table_audit"]["forbidden_symbol_occurrences"]["ShellExecuteEx"] = 1
    with pytest.raises(ValidationError):
        validator.validate(nonzero_occ)

    implicit_shell = _sample_w11_br_06_pre_vm()
    implicit_shell["win32_import_table_audit"]["implicit_shell_invocations_detected"] = 1
    with pytest.raises(ValidationError):
        validator.validate(implicit_shell)

    # 3. Token elevado, UAC ou admin/SYSTEM
    for token_field in ("elevated", "uac_prompted", "is_admin_or_system"):
        bad_token = _sample_w11_br_06_pre_vm()
        bad_token["process_token"][token_field] = True
        with pytest.raises(ValidationError):
            validator.validate(bad_token)

    high_il = _sample_w11_br_06_pre_vm()
    high_il["process_token"]["integrity_level"] = "HIGH"
    with pytest.raises(ValidationError):
        validator.validate(high_il)

    # 4. Cobertura incompleta de H-001..H-008
    missing_h008 = _sample_w11_br_06_pre_vm()
    missing_h008["operations"].pop()
    with pytest.raises(ValidationError):
        validator.validate(missing_h008)

    # 5. Hash SHA-256 fabricado no estado pré-VM
    bad_hash = _sample_w11_br_06_pre_vm()
    bad_hash["evidence_sha256"] = "c" * 64
    with pytest.raises(ValidationError):
        validator.validate(bad_hash)

    # 6. Campo extra desconhecido
    extra_field = _sample_w11_br_06_pre_vm()
    extra_field["process_token"]["extra_privilege"] = "SeDebugPrivilege"
    with pytest.raises(ValidationError):
        validator.validate(extra_field)


def test_cli_bundle_dir_routes_and_validates_runtime_audits_under_python_o(tmp_path: Path) -> None:
    """Valida roteamento determinístico em `verify_windows11_qualification_gate.py --bundle-dir` sob `python3 -O`."""
    valid_dir = tmp_path / "valid_bundle"
    valid_dir.mkdir()
    (valid_dir / "audit-br04.json").write_text(
        json.dumps(_sample_w11_br_04_post_vm(), indent=2), encoding="utf-8"
    )
    (valid_dir / "audit-br05.json").write_text(
        json.dumps(_sample_w11_br_05_post_vm(), indent=2), encoding="utf-8"
    )
    (valid_dir / "audit-br06.json").write_text(
        json.dumps(_sample_w11_br_06_post_vm(), indent=2), encoding="utf-8"
    )

    ok_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / CLI_SCRIPT_REL_PATH),
            "--bundle-dir",
            str(valid_dir),
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, f"stderr={ok_proc.stderr}\nstdout={ok_proc.stdout}"
    ok_report = json.loads(ok_proc.stdout)
    assert ok_report["passed"] is True
    bundle_check = {c["name"]: c for c in ok_report["checks"]}["vm_bundle_dir_validation"]
    assert bundle_check["passed"] is True
    assert bundle_check["details"]["files_inspected"] == 3
    assert all(
        item["schema"] == SCHEMA_REL_PATH.as_posix()
        for item in bundle_check["details"]["validated_files"]
    )

    # Caso negativo no CLI: artefato W11-BR-06 com ShellExecuteEx deve falhar fechado
    invalid_dir = tmp_path / "invalid_bundle"
    invalid_dir.mkdir()
    bad_br06 = copy.deepcopy(_sample_w11_br_06_post_vm())
    bad_br06["win32_import_table_audit"]["imported_symbols"].append("ShellExecuteEx")
    (invalid_dir / "audit-br06-bad.json").write_text(
        json.dumps(bad_br06, indent=2), encoding="utf-8"
    )

    fail_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / CLI_SCRIPT_REL_PATH),
            "--bundle-dir",
            str(invalid_dir),
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    fail_report = json.loads(fail_proc.stdout)
    assert fail_report["passed"] is False
    assert any("audit-br06-bad.json" in err for err in fail_report["errors"])


def test_fail_closed_layer_rejects_line_breaks_and_degenerate_sha256_with_trailing_newline() -> (
    None
):
    """Camada fail-closed rejeita `\\n`/`\\r` em chaves/valores e digests degenerados com `\\n`."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    root_validator = Draft202012Validator(schema)

    bad_br04 = _sample_w11_br_04_post_vm()
    bad_br04["binaries"][0]["binary_sha256"] = f"{'0' * 64}\n"
    bad_br04["dpkg_inventory_binding"]["dpkg_dump_sha256"] = f"{'f' * 64}\n"
    br04_errs = _validate_payload_fail_closed(bad_br04, root_validator)
    assert any("quebra de linha proibida" in err for err in br04_errs)
    assert any("digest SHA-256 degenerado proibido" in err for err in br04_errs)

    bad_br05 = _sample_w11_br_05_post_vm()
    bad_br05["linux_guest_cgroups_rlimits"]["cgroup_limits"]["cpu_max"] = "50000 100000\r"
    br05_errs = _validate_payload_fail_closed(bad_br05, root_validator)
    assert any("quebra de linha proibida" in err for err in br05_errs)

    bad_key_br06 = _sample_w11_br_06_post_vm()
    bad_key_br06["unexpected\n"] = "forbidden"
    key_errs = _validate_payload_fail_closed(bad_key_br06, root_validator)
    assert any("quebra de linha proibida" in err for err in key_errs)


def test_sha256_fields_enforce_min_max_length_64_and_reject_trailing_newline() -> None:
    """Draft202012Validator direto deve rejeitar `\"0\"*64 + \"\\n\"` (comprimento 65) nos 10 campos SHA-256."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)

    # Checagem estrutural das 10 ocorrências de `^[0-9a-f]{64}$` no schema
    sha_nodes: list[dict[str, Any]] = []

    def _collect_sha_nodes(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("pattern") == "^[0-9a-f]{64}$":
                sha_nodes.append(node)
            for key, value in node.items():
                if key == "x-arkhe-contract":
                    continue
                _collect_sha_nodes(value)
        elif isinstance(node, list):
            for item in node:
                _collect_sha_nodes(item)

    _collect_sha_nodes(schema)
    assert len(sha_nodes) == 10, f"esperadas 10 ocorrências SHA-256, encontradas {len(sha_nodes)}"
    for node in sha_nodes:
        assert node.get("minLength") == 64, f"minLength=64 ausente em {node}"
        assert node.get("maxLength") == 64, f"maxLength=64 ausente em {node}"

    digest_with_newline = ("0" * 64) + "\n"
    root_validator = Draft202012Validator(schema)

    # W11-BR-04: dpkg_dump_sha256, binary_sha256 e evidence_sha256
    br04_dpkg = _sample_w11_br_04_post_vm()
    br04_dpkg["dpkg_inventory_binding"]["dpkg_dump_sha256"] = digest_with_newline
    with pytest.raises(ValidationError):
        root_validator.validate(br04_dpkg)

    br04_bin = _sample_w11_br_04_post_vm()
    br04_bin["binaries"][0]["binary_sha256"] = digest_with_newline
    with pytest.raises(ValidationError):
        root_validator.validate(br04_bin)

    br04_ev = _sample_w11_br_04_post_vm()
    br04_ev["evidence_sha256"] = digest_with_newline
    with pytest.raises(ValidationError):
        root_validator.validate(br04_ev)

    # W11-BR-05: evidence_sha256
    br05_ev = _sample_w11_br_05_post_vm()
    br05_ev["evidence_sha256"] = digest_with_newline
    with pytest.raises(ValidationError):
        root_validator.validate(br05_ev)

    # W11-BR-06: evidence_sha256
    br06_ev = _sample_w11_br_06_post_vm()
    br06_ev["evidence_sha256"] = digest_with_newline
    with pytest.raises(ValidationError):
        root_validator.validate(br06_ev)
