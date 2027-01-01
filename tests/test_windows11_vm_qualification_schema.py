"""Suíte consumidora fail-closed para `docs/contracts/windows11-vm-qualification-v0.1.schema.json`.

Valida o JSON Schema Draft 2020-12 fechado (`additionalProperties: false`) para:
1. `EnvironmentLockW11BR0102` (`W11-BR-01` e `W11-BR-02`): Lock de Ambiente descartável
   `ARKHE-WIN11-WSL2-E1-001` (`disposable_vm_only=true`, Windows 11 `26H2` `x64`, build
   `>= 26300.10253`, edição `Pro | Enterprise`, exclusão de Windows Baseline Protection, WSL 2
   `3.1.0`, kernel `6.18.58.1`, imagem oficial Canonical Ubuntu `24.04.5 LTS Noble Numbat` `amd64`,
   distro `ArkheExec`, usuário `arkhe-runner`, `network_profile=DISABLED`, as 6 diretivas
   obrigatórias de `/etc/wsl.conf` e referência ao dump `dpkg-query`).
2. `SurfaceApprovalRecordW11BR09` (`W11-BR-09`): ato nominal de aprovação para exatamente uma
   superfície segregada (`E1-G`, `E1-H` ou `E1-X`), com `excluded_surfaces`, pré-requisitos
   estruturados exatos via 5 regras `allOf` (3 por superfície com `contains` + 2 de transição
   `NOT_APPROVED | APPROVED`), `combined_approval_forbidden=true`,
   `wsl2_is_adversarial_sandbox=false` e `e2_privileged_effects_status="BLOCKED"`.
3. Registro canônico único em `docs/contracts/windows11-crosswalk-index-v0.1.json` (travando
   ausência dos schemas segregados removidos), paridade 1:1 contra
   `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md`, preservação das 9 travas
   epistêmicas e falha imediata caso o schema seja removido ou qualquer cláusula `allOf` /
   `additionalProperties: false` seja enfraquecida.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-vm-qualification-v0.1.schema.json")
PROTOCOL_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")
CROSSWALK_REL_PATH = Path("docs/contracts/windows11-crosswalk-index-v0.1.json")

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

EXPECTED_SURFACE_PREREQS: dict[str, list[str]] = {
    "E1-G": ["W11-BR-01", "W11-BR-02", "W11-BR-03", "W11-BR-04", "W11-BR-05", "W11-BR-08"],
    "E1-H": ["W11-BR-02", "W11-BR-05", "W11-BR-06", "W11-BR-08"],
    "E1-X": ["W11-BR-02", "W11-BR-07", "W11-BR-08"],
}

EXPECTED_EXCLUDED_SURFACES: dict[str, list[str]] = {
    "E1-G": ["E1-H", "E1-X"],
    "E1-H": ["E1-G", "E1-X"],
    "E1-X": ["E1-G", "E1-H"],
}

FORBIDDEN_CROSSWALK_KEYS: tuple[str, ...] = (
    "environment_lock_schema",
    "surface_approval_schema",
)

FORBIDDEN_SEGREGATED_SCHEMA_FILES: tuple[Path, ...] = (
    Path("docs/contracts/windows11-environment-lock-v0.1.schema.json"),
    Path("docs/contracts/windows11-surface-approval-v0.1.schema.json"),
)

EXPECTED_COVERED_BLOCKERS: list[str] = [
    "W11-BR-01",
    "W11-BR-02",
    "W11-BR-04",
    "W11-BR-05",
    "W11-BR-06",
    "W11-BR-09",
]

EXPECTED_ROOT_DEFS: tuple[str, ...] = (
    "EnvironmentLockW11BR0102",
    "DynamicDependenciesAuditW11BR04",
    "ResourceLimitsEnforcementW11BR05",
    "E1HUserModeApiAuditW11BR06",
    "SurfaceApprovalRecordW11BR09",
)

EXPECTED_E1_G_BINARIES: tuple[tuple[str, str], ...] = (
    ("G-001", "/usr/bin/head"),
    ("G-002", "/usr/bin/stat"),
    ("G-003", "/usr/bin/sha256sum"),
    ("G-004", "/usr/bin/grep"),
    ("G-005", "/usr/bin/jq"),
    ("G-006", "/usr/bin/diff"),
    ("G-007", "/usr/bin/tar"),
    ("G-008", "/usr/bin/install"),
)

EXPECTED_E1_H_OPERATIONS: tuple[tuple[str, list[str]], ...] = (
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
W11_BR_ID_RE = re.compile(r"W11-BR-\d{2}")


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


def _build_format_checker() -> FormatChecker:
    """Constroi FormatChecker com validação estrita de URI HTTPS."""
    checker = FormatChecker()

    @checker.checks("uri", ValueError)
    def _check_uri(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.startswith("https://") or " " in value:
            raise ValueError("URI deve usar esquema https:// sem espaços")
        return True

    return checker


def _build_def_validator(schema: dict[str, Any], def_name: str) -> Draft202012Validator:
    """Retorna Draft202012Validator focado em um dos $defs raiz do schema."""
    sub_schema: dict[str, Any] = {
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": f"#/$defs/{def_name}",
    }
    Draft202012Validator.check_schema(sub_schema)
    return Draft202012Validator(sub_schema, format_checker=_build_format_checker())


def _sample_environment_lock_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de EnvironmentLockW11BR0102 no estado pré-VM."""
    return {
        "schema_version": "0.1.0",
        "record_type": "ENVIRONMENT_LOCK_W11_BR_01_02",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "environment_lock_status": "NOT_GENERATED",
        "disposable_vm_only": True,
        "host": {
            "os_name": "Windows 11",
            "release_version": "26H2",
            "architecture": "x64",
            "build_version": "26300.10253",
            "build_major": 26300,
            "build_revision": 10253,
            "edition": "Pro",
            "windows_baseline_protection_excluded": True,
        },
        "wsl": {
            "wsl_generation": 2,
            "version": "3.1.0",
            "kernel_version": "6.18.58.1",
            "distro_name": "ArkheExec",
            "default_user": "arkhe-runner",
            "network_profile": "DISABLED",
            "wsl2_is_adversarial_sandbox": False,
            "wsl_conf_path": "/etc/wsl.conf",
            "wsl_conf": {
                "automount": {
                    "enabled": False,
                    "mountFsTab": False,
                },
                "interop": {
                    "enabled": False,
                    "appendWindowsPath": False,
                },
                "user": {
                    "default": "arkhe-runner",
                },
                "boot": {
                    "systemd": False,
                },
            },
        },
        "ubuntu_image": {
            "distro": "Ubuntu 24.04.5 LTS Noble Numbat",
            "architecture": "amd64",
            "canonical_url": (
                "https://cloud-images.ubuntu.com/wsl/releases/24.04/ubuntu-24.04.5-wsl-amd64.wsl"
            ),
            "gpg_verification": {
                "status": "PENDING_VM_VERIFICATION",
                "keyring_authority": "Canonical Ubuntu CD Image Automatic Signing Key",
                "signature_url": (
                    "https://cloud-images.ubuntu.com/wsl/releases/24.04/SHA256SUMS.gpg"
                ),
            },
            "sha256": "HASH_PENDING",
        },
        "dpkg_query_dump": {
            "command": "dpkg-query -W",
            "collection_status": "NOT_COLLECTED",
            "artifact_ref": "NOT_GENERATED",
            "dump_sha256": "HASH_PENDING",
        },
    }


def _sample_surface_approval(surface: str = "E1-G") -> dict[str, Any]:
    """Retorna fixture sintética válida de SurfaceApprovalRecordW11BR09 em NOT_APPROVED."""
    return {
        "schema_version": "0.1.0",
        "record_type": "SURFACE_APPROVAL_RECORD_W11_BR_09",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "approval_record_id": f"w11-br-09-approval-{surface.lower()}-001",
        "surface": surface,
        "excluded_surfaces": list(EXPECTED_EXCLUDED_SURFACES[surface]),
        "required_prerequisite_blockers": [
            {
                "blocker_id": br_id,
                "status": "BLOCKED",
                "evidence_bundle_ref": "NOT_COLLECTED",
                "evidence_sha256": "HASH_PENDING",
            }
            for br_id in EXPECTED_SURFACE_PREREQS[surface]
        ],
        "combined_approval_forbidden": True,
        "wsl2_is_adversarial_sandbox": False,
        "e2_privileged_effects_status": "BLOCKED",
        "approval_state": "NOT_APPROVED",
        "independent_reviewer": {
            "reviewer_id": "PENDING_ASSIGNMENT",
            "reviewer_role": "Revisor Independente de Segurança Arkhe-OS",
            "signature_status": "PENDING_VM_EVIDENCE",
            "signed_at_utc": "NOT_SIGNED",
        },
        "evidence_bundle_ref": "NOT_COLLECTED",
    }


def _sample_surface_approval_approved(surface: str = "E1-G") -> dict[str, Any]:
    """Retorna fixture sintética válida de SurfaceApprovalRecordW11BR09 em APPROVED."""
    synthetic_digest = "e" * 64
    act = _sample_surface_approval(surface)
    act["approval_state"] = "APPROVED"
    act["required_prerequisite_blockers"] = [
        {
            "blocker_id": br_id,
            "status": "CLOSED_VERIFIED",
            "evidence_bundle_ref": f"evidence/{br_id.lower()}/bundle-001.tar.zst",
            "evidence_sha256": synthetic_digest,
        }
        for br_id in EXPECTED_SURFACE_PREREQS[surface]
    ]
    act["independent_reviewer"] = {
        "reviewer_id": f"reviewer:security-board:{surface.lower()}",
        "reviewer_role": "Revisor Independente de Segurança Arkhe-OS",
        "signature_status": "SIGNED_VERIFIED",
        "signed_at_utc": "2026-12-31T12:00:00Z",
    }
    act["evidence_bundle_ref"] = f"evidence/w11-br-09/{surface.lower()}-approval-bundle-001.tar.zst"
    return act


def _sample_dynamic_dependencies_audit_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de DynamicDependenciesAuditW11BR04 no estado pré-VM."""
    return {
        "schema_version": "0.1.0",
        "record_type": "DYNAMIC_DEPENDENCIES_AUDIT_W11_BR_04",
        "blocker_id": "W11-BR-04",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "disposable_vm_only": True,
        "wsl2_is_adversarial_sandbox": False,
        "audit_status": "NOT_RUN_PRE_VM",
        "dpkg_inventory_ref": {
            "blocker_ref": "W11-BR-02",
            "artifact_ref": "NOT_GENERATED",
            "dump_sha256": "HASH_PENDING",
        },
        "forbidden_env_vars_check": {
            "ld_preload_absent": True,
            "ld_library_path_absent": True,
            "checked_forbidden_vars": ["LD_PRELOAD", "LD_LIBRARY_PATH"],
        },
        "binary_audits": [
            {
                "operation_id": op_id,
                "canonical_path": cpath,
                "binary_sha256": "HASH_PENDING",
                "readelf_command": f"readelf -d {cpath}",
                "ldd_command": f"ldd {cpath}",
                "pt_interp": "PENDING_VM_AUDIT",
                "dt_needed": [],
                "dt_rpath_entries": [],
                "dt_runpath_entries": [],
                "writable_rpath_or_runpath_detected": False,
                "dlopen_plugins_detected": False,
                "unaudited_libraries_count": 0,
            }
            for op_id, cpath in EXPECTED_E1_G_BINARIES
        ],
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }


def _sample_dynamic_dependencies_audit_post_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de DynamicDependenciesAuditW11BR04 no estado pós-VM."""
    synthetic_digest = "0123456789abcdef" * 4
    doc = _sample_dynamic_dependencies_audit_pre_vm()
    doc["audit_status"] = "AUDITED_IN_DISPOSABLE_VM"
    doc["dpkg_inventory_ref"]["artifact_ref"] = "evidence/w11-br-02/dpkg-query-001.txt"
    doc["dpkg_inventory_ref"]["dump_sha256"] = synthetic_digest
    for entry in doc["binary_audits"]:
        entry["binary_sha256"] = synthetic_digest
        entry["pt_interp"] = "/lib64/ld-linux-x86-64.so.2"
        entry["dt_needed"] = [
            {
                "soname": "libc.so.6",
                "resolved_path": "/lib/x86_64-linux-gnu/libc.so.6",
                "dpkg_package": "libc6:amd64",
                "in_dpkg_inventory": True,
            }
        ]
    doc["evidence_bundle_ref"] = "evidence/w11-br-04/dynamic-deps-audit-001.tar.zst"
    doc["evidence_sha256"] = synthetic_digest
    return doc


def _sample_resource_limits_enforcement_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de ResourceLimitsEnforcementW11BR05 no estado pré-VM."""
    dimensions = [
        ("W11-BR-05-LT-001", "HOST_JOB_OBJECT", "MEMORY"),
        ("W11-BR-05-LT-002", "HOST_JOB_OBJECT", "CPU"),
        ("W11-BR-05-LT-003", "GUEST_CGROUPS_V2", "PIDS"),
        ("W11-BR-05-LT-004", "HOST_JOB_OBJECT", "WALL_CLOCK"),
        ("W11-BR-05-LT-005", "GUEST_RLIMITS", "IO"),
    ]
    return {
        "schema_version": "0.1.0",
        "record_type": "RESOURCE_LIMITS_ENFORCEMENT_W11_BR_05",
        "blocker_id": "W11-BR-05",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "disposable_vm_only": True,
        "wsl2_is_adversarial_sandbox": False,
        "enforcement_audit_status": "NOT_RUN_PRE_VM",
        "host_job_object": {
            "job_object_active": True,
            "process_memory_limit_flag": "JOB_OBJECT_LIMIT_PROCESS_MEMORY",
            "job_memory_limit_flag": "JOB_OBJECT_LIMIT_JOB_MEMORY",
            "active_process_limit_flag": "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
            "kill_on_job_close_flag": "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
            "process_memory_limit_bytes": 268435456,
            "job_memory_limit_bytes": 536870912,
            "active_process_limit": 16,
            "cpu_rate_percent": 50,
            "wall_clock_timeout_seconds": 120,
        },
        "guest_cgroups_and_rlimits": {
            "cgroup_version": 2,
            "memory_max_bytes": 536870912,
            "pids_max": 32,
            "cpu_max": "50000 100000",
            "rlimit_as_bytes": 268435456,
            "rlimit_fsize_bytes": 67108864,
            "rlimit_nofile": 256,
        },
        "negative_load_tests": [
            {
                "test_id": tid,
                "domain": domain,
                "resource_dimension": dim,
                "execution_status": "NOT_RUN",
                "deterministic_termination_observed": False,
                "child_process_leak_detected": False,
                "host_degradation_detected": False,
            }
            for tid, domain, dim in dimensions
        ],
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }


def _sample_resource_limits_enforcement_post_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de ResourceLimitsEnforcementW11BR05 no estado pós-VM."""
    synthetic_digest = "fedcba9876543210" * 4
    doc = _sample_resource_limits_enforcement_pre_vm()
    doc["enforcement_audit_status"] = "VERIFIED_IN_DISPOSABLE_VM"
    for item in doc["negative_load_tests"]:
        item["execution_status"] = "TERMINATED_DETERMINISTICALLY"
        item["deterministic_termination_observed"] = True
    doc["evidence_bundle_ref"] = "evidence/w11-br-05/resource-limits-001.tar.zst"
    doc["evidence_sha256"] = synthetic_digest
    return doc


def _sample_e1h_user_mode_api_audit_pre_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de E1HUserModeApiAuditW11BR06 no estado pré-VM."""
    return {
        "schema_version": "0.1.0",
        "record_type": "E1H_USER_MODE_API_AUDIT_W11_BR_06",
        "blocker_id": "W11-BR-06",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "surface": "E1-H",
        "disposable_vm_only": True,
        "e2_privileged_effects_status": "BLOCKED",
        "audit_status": "NOT_RUN_PRE_VM",
        "process_token_audit": {
            "execution_mode": "USER_MODE_NON_ELEVATED",
            "token_is_elevated": False,
            "uac_elevation_requested": False,
            "administrators_group_present": False,
            "is_system_account": False,
            "integrity_level": "MEDIUM",
        },
        "static_import_table_audit": {
            "forbidden_apis_checked": ["ShellExecute", "ShellExecuteEx", "WinExec"],
            "forbidden_imports_found": [],
            "implicit_shell_executables_checked": [
                "cmd.exe",
                "powershell.exe",
                "wscript.exe",
            ],
            "implicit_shell_invocations_found": [],
        },
        "operation_audits": [
            {
                "operation_id": op_id,
                "explicit_win32_apis": list(apis),
                "user_mode_only_verified": True,
                "shell_execute_absent": True,
                "implicit_shell_absent": True,
            }
            for op_id, apis in EXPECTED_E1_H_OPERATIONS
        ],
        "negative_rejection_tests": {
            "elevated_token_rejection_status": "NOT_RUN",
            "implicit_shell_rejection_status": "NOT_RUN",
        },
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }


def _sample_e1h_user_mode_api_audit_post_vm() -> dict[str, Any]:
    """Retorna fixture sintética válida de E1HUserModeApiAuditW11BR06 no estado pós-VM."""
    synthetic_digest = "abcdef0123456789" * 4
    doc = _sample_e1h_user_mode_api_audit_pre_vm()
    doc["audit_status"] = "AUDITED_IN_DISPOSABLE_VM"
    doc["negative_rejection_tests"]["elevated_token_rejection_status"] = "REJECTED_FAIL_CLOSED"
    doc["negative_rejection_tests"]["implicit_shell_rejection_status"] = "REJECTED_FAIL_CLOSED"
    doc["evidence_bundle_ref"] = "evidence/w11-br-06/e1h-api-audit-001.tar.zst"
    doc["evidence_sha256"] = synthetic_digest
    return doc


def validate_windows11_vm_qualification_schema_parity(repo_root: Path) -> dict[str, Any]:
    """Valida schema Draft 2020-12, travas, paridade com o protocolo e registro no crosswalk."""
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
    if contract_meta.get("target_environment_id") != "ARKHE-WIN11-WSL2-E1-001":
        raise ValueError("FAIL_CLOSED: target_environment_id divergente em x-arkhe-contract")
    if contract_meta.get("environment_lock_status") != "NOT_GENERATED":
        raise ValueError(
            "FAIL_CLOSED: x-arkhe-contract.environment_lock_status deve ser NOT_GENERATED"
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
        "combined_surface_approval_forbidden",
        "windows_baseline_protection_excluded",
        "disposable_vm_required",
        "e2_privileged_effects_permanently_blocked",
    ):
        if epistemic_boundary.get(boundary_key) is not True:
            raise ValueError(f"FAIL_CLOSED: epistemic_boundary.{boundary_key} deve ser true")

    if contract_meta.get("covered_blockers") != EXPECTED_COVERED_BLOCKERS:
        raise ValueError(
            "FAIL_CLOSED: x-arkhe-contract.covered_blockers divergente: "
            f"esperado {EXPECTED_COVERED_BLOCKERS}, obtido {contract_meta.get('covered_blockers')!r}"
        )

    one_of = schema.get("oneOf")
    expected_refs = [f"#/$defs/{name}" for name in EXPECTED_ROOT_DEFS]
    actual_refs = (
        [entry.get("$ref") for entry in one_of if isinstance(entry, dict)]
        if isinstance(one_of, list)
        else []
    )
    if actual_refs != expected_refs:
        raise ValueError(
            f"FAIL_CLOSED: oneOf raiz deve referenciar exatamente {expected_refs}, "
            f"obtido {actual_refs!r}"
        )

    defs = schema.get("$defs")
    if not isinstance(defs, dict) or set(defs.keys()) != set(EXPECTED_ROOT_DEFS):
        raise ValueError(
            f"FAIL_CLOSED: $defs raiz deve conter exatamente {list(EXPECTED_ROOT_DEFS)}"
        )

    # Todos os subschemas do tipo object devem impor additionalProperties=false
    for obj_path, obj_schema in _iter_object_schemas(defs, "$.$defs"):
        if obj_schema.get("additionalProperties") is not False:
            raise ValueError(
                f"FAIL_CLOSED: additionalProperties=false obrigatório violado em {obj_path}"
            )

    # Verificar existência das cláusulas allOf normativas
    env_def = defs["EnvironmentLockW11BR0102"]
    host_all_of = env_def.get("properties", {}).get("host", {}).get("allOf")
    if not isinstance(host_all_of, list) or len(host_all_of) < 1:
        raise ValueError("FAIL_CLOSED: cláusula allOf de build mínimo ausente em host")

    env_all_of = env_def.get("allOf")
    if not isinstance(env_all_of, list) or len(env_all_of) < 4:
        raise ValueError(
            "FAIL_CLOSED: cláusulas allOf pré-VM/pós-VM e reversas ausentes em "
            "EnvironmentLockW11BR0102"
        )

    for runtime_def_name in (
        "DynamicDependenciesAuditW11BR04",
        "ResourceLimitsEnforcementW11BR05",
        "E1HUserModeApiAuditW11BR06",
    ):
        runtime_all_of = defs[runtime_def_name].get("allOf")
        if not isinstance(runtime_all_of, list) or len(runtime_all_of) < 2:
            raise ValueError(
                f"FAIL_CLOSED: cláusulas allOf pré-VM/pós-VM ausentes em {runtime_def_name}"
            )

    approval_def = defs["SurfaceApprovalRecordW11BR09"]
    approval_all_of = approval_def.get("allOf")
    if not isinstance(approval_all_of, list) or len(approval_all_of) != 5:
        raise ValueError(
            "FAIL_CLOSED: SurfaceApprovalRecordW11BR09 deve conter exatamente 5 cláusulas allOf "
            "(E1-G, E1-H, E1-X, NOT_APPROVED, APPROVED)"
        )

    # Paridade 1:1 com ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md (W11-SEPARATE-SURFACE-APPROVALS)
    protocol_path = repo_root / PROTOCOL_REL_PATH
    if not protocol_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: protocolo normativo ausente: {PROTOCOL_REL_PATH.as_posix()}"
        )
    protocol_text = protocol_path.read_text(encoding="utf-8")

    md_rows = _extract_marked_table_rows(protocol_text, "W11-SEPARATE-SURFACE-APPROVALS")
    md_surface_prereqs: dict[str, list[str]] = {}
    for row in md_rows:
        surface_name = row[0].strip("`")
        prereqs = W11_BR_ID_RE.findall(row[2])
        md_surface_prereqs[surface_name] = prereqs

    if md_surface_prereqs != EXPECTED_SURFACE_PREREQS:
        raise ValueError(
            f"FAIL_CLOSED: pré-requisitos no protocolo MD divergem do esperado: "
            f"{md_surface_prereqs} != {EXPECTED_SURFACE_PREREQS}"
        )

    schema_surface_prereqs: dict[str, list[str]] = {}
    transition_states_seen: set[str] = set()
    for clause in approval_all_of:
        if_props = clause.get("if", {}).get("properties", {})
        if "surface" in if_props:
            surface_const = if_props["surface"].get("const")
            then_props = clause.get("then", {}).get("properties", {})
            excluded_spec = then_props.get("excluded_surfaces", {})
            prereq_spec = then_props.get("required_prerequisite_blockers", {})
            enum_vals = (
                prereq_spec.get("items", {}).get("properties", {}).get("blocker_id", {}).get("enum")
            )
            contains_ids = [
                sub.get("contains", {}).get("properties", {}).get("blocker_id", {}).get("const")
                for sub in prereq_spec.get("allOf", [])
                if isinstance(sub, dict)
            ]
            excluded_enum = excluded_spec.get("items", {}).get("enum")
            excluded_contains = [
                sub.get("contains", {}).get("const")
                for sub in excluded_spec.get("allOf", [])
                if isinstance(sub, dict)
            ]
            if (
                not isinstance(surface_const, str)
                or not isinstance(enum_vals, list)
                or prereq_spec.get("minItems") != len(enum_vals)
                or prereq_spec.get("maxItems") != len(enum_vals)
                or prereq_spec.get("uniqueItems") is not True
                or contains_ids != enum_vals
                or excluded_enum != EXPECTED_EXCLUDED_SURFACES.get(surface_const)
                or excluded_contains != EXPECTED_EXCLUDED_SURFACES.get(surface_const)
            ):
                raise ValueError(
                    f"FAIL_CLOSED: cláusula allOf enfraquecida ou malformada para superfície "
                    f"{surface_const!r}"
                )
            schema_surface_prereqs[surface_const] = list(enum_vals)
        elif "approval_state" in if_props:
            state_const = if_props["approval_state"].get("const")
            if isinstance(state_const, str):
                transition_states_seen.add(state_const)

    if schema_surface_prereqs != md_surface_prereqs:
        raise ValueError(
            f"FAIL_CLOSED: cláusulas allOf de SurfaceApprovalRecordW11BR09 divergem do protocolo: "
            f"{schema_surface_prereqs} != {md_surface_prereqs}"
        )

    if transition_states_seen != {"NOT_APPROVED", "APPROVED"}:
        raise ValueError(
            "FAIL_CLOSED: cláusulas allOf de transição NOT_APPROVED | APPROVED ausentes em "
            "SurfaceApprovalRecordW11BR09"
        )

    # Verificar unicidade no disco e registro único no índice windows11-crosswalk-index-v0.1.json
    for forbidden_rel in FORBIDDEN_SEGREGATED_SCHEMA_FILES:
        if (repo_root / forbidden_rel).exists():
            raise ValueError(
                f"FAIL_CLOSED: schema segregado consolidado não pode coexistir em disco: "
                f"{forbidden_rel.as_posix()}"
            )

    _, crosswalk = _load_strict_json(repo_root / CROSSWALK_REL_PATH)
    source_artifacts = crosswalk.get("source_artifacts", {})
    registered_path = source_artifacts.get("vm_qualification_schema")
    if registered_path != SCHEMA_REL_PATH.as_posix():
        raise ValueError(
            f"FAIL_CLOSED: {SCHEMA_REL_PATH.as_posix()} não registrado corretamente em "
            f"{CROSSWALK_REL_PATH.as_posix()} (obtido {registered_path!r})"
        )
    for forbidden_key in FORBIDDEN_CROSSWALK_KEYS:
        if forbidden_key in source_artifacts:
            raise ValueError(
                f"FAIL_CLOSED: chave segregada proibida presente no crosswalk: {forbidden_key!r}"
            )

    return schema


def test_schema_draft202012_parity_and_positive_fixtures() -> None:
    """Teste consumidor principal: valida Draft 2020-12, paridade MD/crosswalk e fixtures válidas."""
    schema = validate_windows11_vm_qualification_schema_parity(REPO_ROOT)
    root_validator = Draft202012Validator(schema, format_checker=_build_format_checker())

    # Fixtures positivas de EnvironmentLockW11BR0102 (pré-VM, Pro e Enterprise, builds válidos)
    pre_vm_pro = _sample_environment_lock_pre_vm()
    root_validator.validate(pre_vm_pro)

    pre_vm_ent = copy.deepcopy(pre_vm_pro)
    pre_vm_ent["host"]["edition"] = "Enterprise"
    pre_vm_ent["host"]["build_version"] = "26300.10254"
    pre_vm_ent["host"]["build_revision"] = 10254
    root_validator.validate(pre_vm_ent)

    pre_vm_next_major = copy.deepcopy(pre_vm_pro)
    pre_vm_next_major["host"]["build_version"] = "26301.0"
    pre_vm_next_major["host"]["build_major"] = 26301
    pre_vm_next_major["host"]["build_revision"] = 0
    root_validator.validate(pre_vm_next_major)

    # Fixture positiva pós-VM (SHA-256 gerado dinamicamente em teste, sem literal hardcoded)
    post_vm = copy.deepcopy(pre_vm_pro)
    synthetic_digest = "0123456789abcdef" * 4
    post_vm["environment_lock_status"] = "GENERATED_IN_DISPOSABLE_VM"
    post_vm["ubuntu_image"]["sha256"] = synthetic_digest
    post_vm["ubuntu_image"]["gpg_verification"]["status"] = "VERIFIED_IN_DISPOSABLE_VM"
    post_vm["dpkg_query_dump"]["collection_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    post_vm["dpkg_query_dump"]["artifact_ref"] = "evidence/vm-001/dpkg-query.txt"
    post_vm["dpkg_query_dump"]["dump_sha256"] = synthetic_digest
    root_validator.validate(post_vm)

    # Fixtures positivas de SurfaceApprovalRecordW11BR09 (NOT_APPROVED e APPROVED) por superfície
    for surface in ("E1-G", "E1-H", "E1-X"):
        root_validator.validate(_sample_surface_approval(surface))
        root_validator.validate(_sample_surface_approval_approved(surface))

    # Fixtures positivas dos 3 $defs de auditoria de runtime (W11-BR-04, W11-BR-05, W11-BR-06)
    root_validator.validate(_sample_dynamic_dependencies_audit_pre_vm())
    root_validator.validate(_sample_dynamic_dependencies_audit_post_vm())
    root_validator.validate(_sample_resource_limits_enforcement_pre_vm())
    root_validator.validate(_sample_resource_limits_enforcement_post_vm())
    root_validator.validate(_sample_e1h_user_mode_api_audit_pre_vm())
    root_validator.validate(_sample_e1h_user_mode_api_audit_post_vm())


def test_fails_closed_when_schema_deleted_or_corrupted(tmp_path: Path) -> None:
    """Deletar o schema ou inserir chave JSON duplicada deve falhar imediatamente."""
    with pytest.raises(ValueError, match="arquivo JSON ausente"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)

    schema_copy = tmp_path / SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    schema_copy.write_text('{"$schema": "a", "$schema": "b"}', encoding="utf-8")
    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)


@pytest.mark.parametrize(
    "bad_edition", ["Home", "HOME", "PRO", "ENTERPRISE", "Education", "Pro Education", "Server", ""]
)
def test_env_lock_rejects_home_and_invalid_editions(bad_edition: str) -> None:
    """Edição Home ou qualquer valor fora de Pro | Enterprise deve ser rejeitada."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    payload = _sample_environment_lock_pre_vm()
    payload["host"]["edition"] = bad_edition
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_env_lock_rejects_non_disposable_vm_and_reverse_post_vm_violations() -> None:
    """Rejeita disposable_vm_only=false e GENERATED_IN_DISPOSABLE_VM com pendências."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    non_disposable = _sample_environment_lock_pre_vm()
    non_disposable["disposable_vm_only"] = False
    with pytest.raises(ValidationError):
        validator.validate(non_disposable)

    synthetic_digest = "a" * 64
    post_vm_pending_hash = _sample_environment_lock_pre_vm()
    post_vm_pending_hash["environment_lock_status"] = "GENERATED_IN_DISPOSABLE_VM"
    post_vm_pending_hash["ubuntu_image"]["gpg_verification"]["status"] = "VERIFIED_IN_DISPOSABLE_VM"
    post_vm_pending_hash["dpkg_query_dump"]["collection_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    post_vm_pending_hash["dpkg_query_dump"]["artifact_ref"] = "evidence/vm-001/dpkg-query.txt"
    post_vm_pending_hash["dpkg_query_dump"]["dump_sha256"] = synthetic_digest
    with pytest.raises(ValidationError):
        validator.validate(post_vm_pending_hash)

    post_vm_no_dpkg = _sample_environment_lock_pre_vm()
    post_vm_no_dpkg["environment_lock_status"] = "GENERATED_IN_DISPOSABLE_VM"
    post_vm_no_dpkg["ubuntu_image"]["sha256"] = synthetic_digest
    post_vm_no_dpkg["ubuntu_image"]["gpg_verification"]["status"] = "VERIFIED_IN_DISPOSABLE_VM"
    with pytest.raises(ValidationError):
        validator.validate(post_vm_no_dpkg)


@pytest.mark.parametrize(
    ("build_version", "build_major", "build_revision"),
    [
        ("26300.10252", 26300, 10252),
        ("26300.9999", 26300, 9999),
        ("26299.99999", 26299, 99999),
        ("26300.0", 26300, 0),
        ("26300.10253", 26300, 10252),
        ("26300.10252", 26300, 10253),
    ],
)
def test_env_lock_rejects_build_below_26300_10253(
    build_version: str,
    build_major: int,
    build_revision: int,
) -> None:
    """Build inferior a 26300.10253 (ex.: 26300.10252) deve falhar fechado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    payload = _sample_environment_lock_pre_vm()
    payload["host"]["build_version"] = build_version
    payload["host"]["build_major"] = build_major
    payload["host"]["build_revision"] = build_revision
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_env_lock_rejects_baseline_protection_not_excluded() -> None:
    """windows_baseline_protection_excluded=false deve falhar fechado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    payload = _sample_environment_lock_pre_vm()
    payload["host"]["windows_baseline_protection_excluded"] = False
    with pytest.raises(ValidationError):
        validator.validate(payload)


@pytest.mark.parametrize(
    ("section", "key", "bad_value"),
    [
        ("interop", "enabled", True),
        ("interop", "appendWindowsPath", True),
        ("automount", "enabled", True),
        ("automount", "mountFsTab", True),
        ("user", "default", "root"),
        ("boot", "systemd", True),
    ],
)
def test_env_lock_rejects_weakened_wsl_conf_directives(
    section: str,
    key: str,
    bad_value: Any,
) -> None:
    """Enfraquecer qualquer uma das 6 diretivas obrigatórias de /etc/wsl.conf deve falhar."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    payload = _sample_environment_lock_pre_vm()
    payload["wsl"]["wsl_conf"][section][key] = bad_value
    with pytest.raises(ValidationError):
        validator.validate(payload)


@pytest.mark.parametrize("bad_profile", ["NAT", "MIRRORED", "BRIDGED", "ENABLED", ""])
def test_env_lock_rejects_non_disabled_network_profile(bad_profile: str) -> None:
    """Qualquer network_profile diferente de DISABLED deve ser rejeitado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    payload = _sample_environment_lock_pre_vm()
    payload["wsl"]["network_profile"] = bad_profile
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_env_lock_rejects_fabricated_sha256_in_pre_vm_state() -> None:
    """Hash SHA-256 fabricado enquanto environment_lock_status=NOT_GENERATED deve falhar."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")
    fabricated_digest = "a" * 64

    bad_image_hash = _sample_environment_lock_pre_vm()
    bad_image_hash["ubuntu_image"]["sha256"] = fabricated_digest
    with pytest.raises(ValidationError):
        validator.validate(bad_image_hash)

    bad_dump_hash = _sample_environment_lock_pre_vm()
    bad_dump_hash["dpkg_query_dump"]["dump_sha256"] = fabricated_digest
    with pytest.raises(ValidationError):
        validator.validate(bad_dump_hash)


def test_env_lock_rejects_non_canonical_url_and_adversarial_sandbox_claim() -> None:
    """URL não-Canonical ou wsl2_is_adversarial_sandbox=true deve falhar fechado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")

    bad_url = _sample_environment_lock_pre_vm()
    bad_url["ubuntu_image"]["canonical_url"] = "https://mirror.example.com/ubuntu-24.04.5.wsl"
    with pytest.raises(ValidationError):
        validator.validate(bad_url)

    bad_sandbox = _sample_environment_lock_pre_vm()
    bad_sandbox["wsl"]["wsl2_is_adversarial_sandbox"] = True
    with pytest.raises(ValidationError):
        validator.validate(bad_sandbox)


@pytest.mark.parametrize(
    "combined_surface",
    ["E1-G+E1-H", "E1-G+E1-X", "E1-H+E1-X", "E1-G+E1-H+E1-X", "ALL", ["E1-G", "E1-H"]],
)
def test_surface_approval_rejects_combined_surface_approval(combined_surface: Any) -> None:
    """Aprovação combinada de superfícies (ex.: E1-G+E1-H) deve falhar fechado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "SurfaceApprovalRecordW11BR09")

    payload = _sample_surface_approval("E1-G")
    payload["surface"] = combined_surface
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_surface_approval_rejects_security_boundary_violations() -> None:
    """Rejeita violações de segurança, excluded_surfaces, transição NOT_APPROVED/APPROVED e E2."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "SurfaceApprovalRecordW11BR09")

    bad_sandbox = _sample_surface_approval("E1-G")
    bad_sandbox["wsl2_is_adversarial_sandbox"] = True
    with pytest.raises(ValidationError):
        validator.validate(bad_sandbox)

    bad_e2 = _sample_surface_approval_approved("E1-H")
    bad_e2["e2_privileged_effects_status"] = "AUTHORIZED"
    with pytest.raises(ValidationError):
        validator.validate(bad_e2)

    bad_combined_flag = _sample_surface_approval("E1-G")
    bad_combined_flag["combined_approval_forbidden"] = False
    with pytest.raises(ValidationError):
        validator.validate(bad_combined_flag)

    # excluded_surfaces inclui a própria superfície aprovada
    self_excluded = _sample_surface_approval("E1-G")
    self_excluded["excluded_surfaces"] = ["E1-G", "E1-H"]
    with pytest.raises(ValidationError):
        validator.validate(self_excluded)

    # excluded_surfaces com apenas 1 superfície (omissão de exclusão explícita)
    partial_excluded = _sample_surface_approval("E1-H")
    partial_excluded["excluded_surfaces"] = ["E1-G"]
    with pytest.raises(ValidationError):
        validator.validate(partial_excluded)

    # APPROVED com pré-requisito ainda BLOCKED / HASH_PENDING
    blocked_prereq = _sample_surface_approval_approved("E1-X")
    blocked_prereq["required_prerequisite_blockers"][0] = {
        "blocker_id": "W11-BR-02",
        "status": "BLOCKED",
        "evidence_bundle_ref": "NOT_COLLECTED",
        "evidence_sha256": "HASH_PENDING",
    }
    with pytest.raises(ValidationError):
        validator.validate(blocked_prereq)

    # APPROVED com reviewer_id ainda PENDING_ASSIGNMENT
    unassigned_reviewer = _sample_surface_approval_approved("E1-H")
    unassigned_reviewer["independent_reviewer"]["reviewer_id"] = "PENDING_ASSIGNMENT"
    with pytest.raises(ValidationError):
        validator.validate(unassigned_reviewer)

    # APPROVED sem assinatura verificada ou sem evidence_bundle_ref real
    unsigned_approved = _sample_surface_approval_approved("E1-G")
    unsigned_approved["independent_reviewer"]["signature_status"] = "PENDING_VM_EVIDENCE"
    with pytest.raises(ValidationError):
        validator.validate(unsigned_approved)

    no_bundle_approved = _sample_surface_approval_approved("E1-G")
    no_bundle_approved["evidence_bundle_ref"] = "NOT_COLLECTED"
    with pytest.raises(ValidationError):
        validator.validate(no_bundle_approved)

    # NOT_APPROVED com signature_status=SIGNED_VERIFIED ou timestamp preenchido
    signed_not_approved = _sample_surface_approval("E1-G")
    signed_not_approved["independent_reviewer"]["signature_status"] = "SIGNED_VERIFIED"
    signed_not_approved["independent_reviewer"]["signed_at_utc"] = "2026-12-31T12:00:00Z"
    with pytest.raises(ValidationError):
        validator.validate(signed_not_approved)

    # Bloqueio pré-requisito BLOCKED com hash SHA-256 fabricado
    tampered_prereq = _sample_surface_approval("E1-X")
    tampered_prereq["required_prerequisite_blockers"][0]["evidence_sha256"] = "a" * 64
    with pytest.raises(ValidationError):
        validator.validate(tampered_prereq)


@pytest.mark.parametrize(
    ("surface", "wrong_prereqs"),
    [
        ("E1-G", ["W11-BR-01", "W11-BR-02", "W11-BR-03", "W11-BR-04", "W11-BR-05"]),
        ("E1-G", ["W11-BR-01", "W11-BR-02", "W11-BR-03", "W11-BR-04", "W11-BR-06", "W11-BR-08"]),
        ("E1-H", ["W11-BR-02", "W11-BR-05", "W11-BR-07", "W11-BR-08"]),
        ("E1-X", ["W11-BR-02", "W11-BR-06", "W11-BR-08"]),
        ("E1-X", ["W11-BR-02", "W11-BR-07"]),
    ],
)
def test_surface_approval_rejects_wrong_or_missing_prerequisites(
    surface: str,
    wrong_prereqs: list[str],
) -> None:
    """Pré-requisitos incompletos, trocados ou duplicados por blocker_id devem falhar via allOf."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "SurfaceApprovalRecordW11BR09")

    payload = _sample_surface_approval(surface)
    payload["required_prerequisite_blockers"] = [
        {
            "blocker_id": br_id,
            "status": "BLOCKED",
            "evidence_bundle_ref": "NOT_COLLECTED",
            "evidence_sha256": "HASH_PENDING",
        }
        for br_id in wrong_prereqs
    ]
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_surface_approval_rejects_duplicate_blocker_id_omitting_required_prereq() -> None:
    """Cláusulas contains impedem duplicar um blocker_id (com ref distinto) omitindo outro."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "SurfaceApprovalRecordW11BR09")

    payload = _sample_surface_approval_approved("E1-X")
    # Substitui W11-BR-08 por segundo objeto W11-BR-02 distinto (passaria uniqueItems sem contains)
    payload["required_prerequisite_blockers"][2] = {
        "blocker_id": "W11-BR-02",
        "status": "CLOSED_VERIFIED",
        "evidence_bundle_ref": "evidence/w11-br-02/bundle-002.tar.zst",
        "evidence_sha256": "f" * 64,
    }
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_rejects_extra_fields_on_both_defs_and_nested_objects() -> None:
    """Campos extras devem ser rejeitados por additionalProperties: false em todos os níveis."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    env_validator = _build_def_validator(schema, "EnvironmentLockW11BR0102")
    app_validator = _build_def_validator(schema, "SurfaceApprovalRecordW11BR09")

    env_extra_root = _sample_environment_lock_pre_vm()
    env_extra_root["unexpected_field"] = True
    with pytest.raises(ValidationError):
        env_validator.validate(env_extra_root)

    env_extra_wsl = _sample_environment_lock_pre_vm()
    env_extra_wsl["wsl"]["wsl_conf"]["interop"]["extra_key"] = False
    with pytest.raises(ValidationError):
        env_validator.validate(env_extra_wsl)

    app_extra_root = _sample_surface_approval("E1-G")
    app_extra_root["unexpected_field"] = "forbidden"
    with pytest.raises(ValidationError):
        app_validator.validate(app_extra_root)

    app_extra_reviewer = _sample_surface_approval("E1-H")
    app_extra_reviewer["independent_reviewer"]["bypass"] = True
    with pytest.raises(ValidationError):
        app_validator.validate(app_extra_reviewer)


def test_fails_closed_when_additional_properties_or_all_of_weakened(tmp_path: Path) -> None:
    """Enfraquecer additionalProperties=false ou qualquer cláusula allOf deve falhar imediatamente."""
    for rel in (SCHEMA_REL_PATH, PROTOCOL_REL_PATH, CROSSWALK_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    # Mutação 1: enfraquecer additionalProperties: false -> true em EnvironmentLockW11BR0102
    _, original_schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    weak_ap = copy.deepcopy(original_schema)
    weak_ap["$defs"]["EnvironmentLockW11BR0102"]["additionalProperties"] = True
    (tmp_path / SCHEMA_REL_PATH).write_text(
        json.dumps(weak_ap, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="additionalProperties=false obrigatório violado"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)

    # Mutação 2: remover cláusula allOf pré-VM de EnvironmentLockW11BR0102
    weak_env_allof = copy.deepcopy(original_schema)
    weak_env_allof["$defs"]["EnvironmentLockW11BR0102"]["allOf"].pop(0)
    (tmp_path / SCHEMA_REL_PATH).write_text(
        json.dumps(weak_env_allof, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="cláusulas allOf pré-VM/pós-VM e reversas ausentes"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)

    # Mutação 3: remover cláusula allOf de build mínimo em host
    weak_host_allof = copy.deepcopy(original_schema)
    del weak_host_allof["$defs"]["EnvironmentLockW11BR0102"]["properties"]["host"]["allOf"]
    (tmp_path / SCHEMA_REL_PATH).write_text(
        json.dumps(weak_host_allof, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="cláusula allOf de build mínimo ausente"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)

    # Mutação 4: enfraquecer pré-requisitos em allOf de SurfaceApprovalRecordW11BR09
    weak_surface_allof = copy.deepcopy(original_schema)
    weak_surface_allof["$defs"]["SurfaceApprovalRecordW11BR09"]["allOf"][0]["then"]["properties"][
        "required_prerequisite_blockers"
    ]["minItems"] = 1
    (tmp_path / SCHEMA_REL_PATH).write_text(
        json.dumps(weak_surface_allof, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="cláusula allOf enfraquecida ou malformada"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)

    # Mutação 5: reinserir chave segregada no crosswalk deve falhar fechado
    (tmp_path / SCHEMA_REL_PATH).write_text(
        json.dumps(original_schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    _, original_crosswalk = _load_strict_json(REPO_ROOT / CROSSWALK_REL_PATH)
    dup_crosswalk = copy.deepcopy(original_crosswalk)
    dup_crosswalk["source_artifacts"]["environment_lock_schema"] = (
        "docs/contracts/windows11-environment-lock-v0.1.schema.json"
    )
    (tmp_path / CROSSWALK_REL_PATH).write_text(
        json.dumps(dup_crosswalk, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="chave segregada proibida presente no crosswalk"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)

    # Mutação 6: recriar schema segregado em disco deve falhar fechado
    (tmp_path / CROSSWALK_REL_PATH).write_text(
        json.dumps(original_crosswalk, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    rogue_schema = tmp_path / FORBIDDEN_SEGREGATED_SCHEMA_FILES[0]
    rogue_schema.write_text(
        '{"$schema": "https://json-schema.org/draft/2020-12/schema"}\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="schema segregado consolidado não pode coexistir"):
        validate_windows11_vm_qualification_schema_parity(tmp_path)


def test_w11_br04_dynamic_dependencies_rejects_security_and_epistemic_violations() -> None:
    """W11-BR-04 rejeita dlopen, RPATH gravável, LD_PRELOAD, lib fora dpkg, omissão G-00x e hash pré-VM."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "DynamicDependenciesAuditW11BR04")

    # 1. Plugin dlopen detectado
    bad_dlopen = _sample_dynamic_dependencies_audit_post_vm()
    bad_dlopen["binary_audits"][0]["dlopen_plugins_detected"] = True
    with pytest.raises(ValidationError):
        validator.validate(bad_dlopen)

    # 2. RPATH/RUNPATH gravável detectado
    bad_rpath = _sample_dynamic_dependencies_audit_post_vm()
    bad_rpath["binary_audits"][0]["writable_rpath_or_runpath_detected"] = True
    with pytest.raises(ValidationError):
        validator.validate(bad_rpath)

    # 3. Biblioteca fora do inventário dpkg
    bad_dpkg = _sample_dynamic_dependencies_audit_post_vm()
    bad_dpkg["binary_audits"][0]["dt_needed"][0]["in_dpkg_inventory"] = False
    with pytest.raises(ValidationError):
        validator.validate(bad_dpkg)

    # 4. Contagem de bibliotecas não auditadas > 0
    bad_unaudited = _sample_dynamic_dependencies_audit_post_vm()
    bad_unaudited["binary_audits"][0]["unaudited_libraries_count"] = 1
    with pytest.raises(ValidationError):
        validator.validate(bad_unaudited)

    # 5. LD_PRELOAD presente ou omitido da lista verificada
    bad_ld_preload = _sample_dynamic_dependencies_audit_pre_vm()
    bad_ld_preload["forbidden_env_vars_check"]["ld_preload_absent"] = False
    with pytest.raises(ValidationError):
        validator.validate(bad_ld_preload)

    missing_ld_var = _sample_dynamic_dependencies_audit_pre_vm()
    missing_ld_var["forbidden_env_vars_check"]["checked_forbidden_vars"] = [
        "LD_PRELOAD",
        "LD_AUDIT",
    ]
    with pytest.raises(ValidationError):
        validator.validate(missing_ld_var)

    # 6. Omissão de G-008 via duplicação de G-001
    missing_g008 = _sample_dynamic_dependencies_audit_pre_vm()
    missing_g008["binary_audits"][7]["operation_id"] = "G-001"
    with pytest.raises(ValidationError):
        validator.validate(missing_g008)

    # 7. Hash SHA-256 fabricado no estado pré-VM
    fabricated_pre_vm = _sample_dynamic_dependencies_audit_pre_vm()
    fabricated_pre_vm["evidence_sha256"] = "a" * 64
    with pytest.raises(ValidationError):
        validator.validate(fabricated_pre_vm)

    # 8. Pós-VM com binary_sha256 ainda em HASH_PENDING
    pending_post_vm = _sample_dynamic_dependencies_audit_post_vm()
    pending_post_vm["binary_audits"][0]["binary_sha256"] = "HASH_PENDING"
    with pytest.raises(ValidationError):
        validator.validate(pending_post_vm)

    # 9. Campo extra rejeitado por additionalProperties: false
    extra_field = _sample_dynamic_dependencies_audit_pre_vm()
    extra_field["unexpected_field"] = True
    with pytest.raises(ValidationError):
        validator.validate(extra_field)


def test_w11_br05_resource_limits_rejects_security_and_epistemic_violations() -> None:
    """W11-BR-05 rejeita vazamento de filhos, degradação host, cpu.max=max, omissão de dimensão e hash pré-VM."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "ResourceLimitsEnforcementW11BR05")

    # 1. Vazamento de processo filho detectado
    child_leak = _sample_resource_limits_enforcement_post_vm()
    child_leak["negative_load_tests"][0]["child_process_leak_detected"] = True
    with pytest.raises(ValidationError):
        validator.validate(child_leak)

    # 2. Degradação do host detectada
    host_deg = _sample_resource_limits_enforcement_post_vm()
    host_deg["negative_load_tests"][0]["host_degradation_detected"] = True
    with pytest.raises(ValidationError):
        validator.validate(host_deg)

    # 3. cgroups v1 em vez de v2 ou cpu.max ilimitado ('max 100000')
    bad_cgroup = _sample_resource_limits_enforcement_pre_vm()
    bad_cgroup["guest_cgroups_and_rlimits"]["cgroup_version"] = 1
    with pytest.raises(ValidationError):
        validator.validate(bad_cgroup)

    unlimited_cpu = _sample_resource_limits_enforcement_pre_vm()
    unlimited_cpu["guest_cgroups_and_rlimits"]["cpu_max"] = "max 100000"
    with pytest.raises(ValidationError):
        validator.validate(unlimited_cpu)

    # 4. Omissão de dimensão IO nos testes negativos
    missing_io = _sample_resource_limits_enforcement_pre_vm()
    missing_io["negative_load_tests"][4]["resource_dimension"] = "MEMORY"
    with pytest.raises(ValidationError):
        validator.validate(missing_io)

    # 5. Pré-VM com teste marcado como TERMINATED_DETERMINISTICALLY
    premature_pre_vm = _sample_resource_limits_enforcement_pre_vm()
    premature_pre_vm["negative_load_tests"][0]["execution_status"] = "TERMINATED_DETERMINISTICALLY"
    premature_pre_vm["negative_load_tests"][0]["deterministic_termination_observed"] = True
    with pytest.raises(ValidationError):
        validator.validate(premature_pre_vm)

    # 6. Pós-VM com evidence_sha256 ainda em HASH_PENDING
    pending_post_vm = _sample_resource_limits_enforcement_post_vm()
    pending_post_vm["evidence_sha256"] = "HASH_PENDING"
    with pytest.raises(ValidationError):
        validator.validate(pending_post_vm)

    # 7. Campo extra rejeitado por additionalProperties: false
    extra_field = _sample_resource_limits_enforcement_pre_vm()
    extra_field["host_job_object"]["bypass_flag"] = True
    with pytest.raises(ValidationError):
        validator.validate(extra_field)


def test_w11_br06_e1h_user_mode_audit_rejects_elevation_and_shell_execute() -> None:
    """W11-BR-06 rejeita elevação UAC/SYSTEM, ShellExecute, cmd.exe implícito, omissão H-00x e E2 autorizado."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_def_validator(schema, "E1HUserModeApiAuditW11BR06")

    # 1. Token elevado / UAC / Administrators / SYSTEM / integrity HIGH
    for field, bad_val in (
        ("token_is_elevated", True),
        ("uac_elevation_requested", True),
        ("administrators_group_present", True),
        ("is_system_account", True),
        ("integrity_level", "HIGH"),
    ):
        bad_token = _sample_e1h_user_mode_api_audit_post_vm()
        bad_token["process_token_audit"][field] = bad_val
        with pytest.raises(ValidationError):
            validator.validate(bad_token)

    # 2. Import proibido encontrado (ShellExecute)
    bad_import = _sample_e1h_user_mode_api_audit_post_vm()
    bad_import["static_import_table_audit"]["forbidden_imports_found"] = ["ShellExecuteW"]
    with pytest.raises(ValidationError):
        validator.validate(bad_import)

    # 3. Shell implícito detectado (cmd.exe)
    bad_shell = _sample_e1h_user_mode_api_audit_post_vm()
    bad_shell["static_import_table_audit"]["implicit_shell_invocations_found"] = ["cmd.exe"]
    with pytest.raises(ValidationError):
        validator.validate(bad_shell)

    # 4. Operação E1-H declarando ShellExecuteEx em explicit_win32_apis
    bad_op_api = _sample_e1h_user_mode_api_audit_pre_vm()
    bad_op_api["operation_audits"][0]["explicit_win32_apis"].append("ShellExecuteExW")
    with pytest.raises(ValidationError):
        validator.validate(bad_op_api)

    # 5. Omissão de H-008 via duplicação de H-001
    missing_h008 = _sample_e1h_user_mode_api_audit_pre_vm()
    missing_h008["operation_audits"][7]["operation_id"] = "H-001"
    with pytest.raises(ValidationError):
        validator.validate(missing_h008)

    # 6. E2_PRIVILEGED_EFFECTS alterado para AUTHORIZED
    bad_e2 = _sample_e1h_user_mode_api_audit_post_vm()
    bad_e2["e2_privileged_effects_status"] = "AUTHORIZED"
    with pytest.raises(ValidationError):
        validator.validate(bad_e2)

    # 7. Pós-VM com teste negativo ainda em NOT_RUN
    unrun_post_vm = _sample_e1h_user_mode_api_audit_post_vm()
    unrun_post_vm["negative_rejection_tests"]["implicit_shell_rejection_status"] = "NOT_RUN"
    with pytest.raises(ValidationError):
        validator.validate(unrun_post_vm)

    # 8. Campo extra rejeitado por additionalProperties: false
    extra_field = _sample_e1h_user_mode_api_audit_pre_vm()
    extra_field["process_token_audit"]["extra_priv"] = True
    with pytest.raises(ValidationError):
        validator.validate(extra_field)
