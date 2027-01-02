"""Suíte consumidora fail-closed do verificador CLI Windows 11 & WSL2 sob `python3 -O`.

Executa `scripts/verify_windows11_qualification_gate.py` via `subprocess` com a flag `-O`
(otimização que remove instruções `assert`), validando:
1. Ausência total de instruções `ast.Assert` no código do verificador CLI.
2. Casos positivos: modo padrão (`--json`), `--self-test --json`, `--check-locks --json` e
   `--bundle-dir <path> --json` com artefato válido do oráculo de 16 campos.
3. Casos negativos fail-closed: artefato `*windows11*` não registrado, artefato ausente,
   `$id` duplicado de schema, mutação de trava epistêmica (`IMPLEMENTATION=AUTHORIZED`),
   hash SHA-256 fabricado de 64 hexadecimais, schema Draft 2020-12 corrompido e
   `--bundle-dir` ausente, vazio, não roteável ou violando `DENY => NoProtectedEffect`.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "scripts/verify_windows11_qualification_gate.py"
CONTRACTS_DIR = REPO_ROOT / "docs/contracts"
ORACLE_FIXTURES_PATH = (
    REPO_ROOT / "docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json"
)

EXPECTED_CANONICAL_LOCKS: dict[str, str] = {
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


def _run_cli_optimized(*args: str) -> subprocess.CompletedProcess[str]:
    """Executa o verificador CLI via `subprocess` obrigatoriamente sob `python3 -O`."""
    return subprocess.run(
        [sys.executable, "-O", str(CLI_SCRIPT), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _copy_windows11_repo_fixture(tmp_path: Path) -> Path:
    """Cria cópia isolada de `docs/contracts/` para testes negativos determinísticos."""
    fake_root = tmp_path / "repo"
    target_contracts = fake_root / "docs" / "contracts"
    target_contracts.mkdir(parents=True, exist_ok=True)
    for src in CONTRACTS_DIR.rglob("*"):
        if src.is_file() and "windows11" in src.name.lower():
            rel = src.relative_to(CONTRACTS_DIR)
            dst = target_contracts / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    return fake_root


def _parse_json_stdout(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed, dict):
        raise AssertionError(
            f"FAIL_CLOSED: saída JSON esperada como objeto dict, obtido: {type(parsed).__name__}"
        )
    return parsed


def test_cli_script_exists_and_contains_zero_assert_statements() -> None:
    """Garante ausência absoluta de `assert` no verificador CLI (resistente a `python3 -O`)."""
    assert CLI_SCRIPT.is_file(), f"FAIL_CLOSED: script CLI ausente em {CLI_SCRIPT}"
    tree = ast.parse(CLI_SCRIPT.read_text(encoding="utf-8"), filename=str(CLI_SCRIPT))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_lines, (
        "FAIL_CLOSED: `scripts/verify_windows11_qualification_gate.py` não pode conter "
        f"instruções `assert` (encontradas nas linhas {assert_lines})."
    )


def test_cli_default_mode_passes_under_python_optimized() -> None:
    """Modo padrão sob `python3 -O --json` deve aprovar todas as 3 verificações centrais."""
    proc = _run_cli_optimized("--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)

    assert report["passed"] is True
    assert report["mode"] == "default"
    assert report["environment_id"] == "ARKHE-WIN11-WSL2-E1-001"
    assert report["canonical_locks"] == EXPECTED_CANONICAL_LOCKS
    assert report["errors"] == []

    check_names = [item["name"] for item in report["checks"]]
    assert check_names == [
        "crosswalk_inventory",
        "schemas_and_oracle_fixtures",
        "epistemic_locks_and_no_fabricated_hashes",
    ]
    assert all(item["passed"] is True for item in report["checks"])


def test_cli_self_test_mode_passes_under_python_optimized() -> None:
    """Modo `--self-test --json` sob `python3 -O` deve aprovar todos os vetores negativos."""
    proc = _run_cli_optimized("--self-test", "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)

    assert report["passed"] is True
    assert report["mode"] == "self_test"
    assert report["errors"] == []

    checks_by_name = {item["name"]: item for item in report["checks"]}
    assert "self_test_negative_mutations" in checks_by_name
    st_check = checks_by_name["self_test_negative_mutations"]
    assert st_check["passed"] is True
    assert st_check["details"]["vector_count"] >= 10
    assert all(v["passed"] is True for v in st_check["details"]["vectors"])
    vector_names = {v["name"] for v in st_check["details"]["vectors"]}
    assert {
        "reject_trailing_newline_in_utc_iso_timestamp",
        "reject_line_breaks_in_keys_and_values",
        "reject_degenerate_sha256_with_trailing_newline",
    }.issubset(vector_names)


def test_cli_check_locks_mode_passes_under_python_optimized() -> None:
    """Modo `--check-locks --json` sob `python3 -O` deve validar todas as 9 travas epistêmicas."""
    proc = _run_cli_optimized("--check-locks", "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)

    assert report["passed"] is True
    assert report["mode"] == "check_locks"
    assert report["canonical_locks"] == EXPECTED_CANONICAL_LOCKS
    assert len(report["checks"]) == 1
    assert report["checks"][0]["name"] == "epistemic_locks_and_no_fabricated_hashes"
    assert report["checks"][0]["passed"] is True


def test_cli_bundle_dir_accepts_valid_oracle_artifact(tmp_path: Path) -> None:
    """Modo `--bundle-dir` aceita artefato JSON válido do oráculo de 16 campos."""
    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    valid_payload = fixtures_doc["positive_fixtures"][0]["payload"]

    bundle_dir = tmp_path / "vm_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "oracle-result-001.json").write_text(
        json.dumps(valid_payload, indent=2), encoding="utf-8"
    )

    proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)

    assert report["passed"] is True
    assert report["mode"] == "bundle_validation"
    checks_by_name = {item["name"]: item for item in report["checks"]}
    assert checks_by_name["vm_bundle_dir_validation"]["passed"] is True
    assert checks_by_name["vm_bundle_dir_validation"]["details"]["files_inspected"] == 1


def test_cli_bundle_dir_accepts_environment_lock_and_surface_approval_artifacts(
    tmp_path: Path,
) -> None:
    """Modo `--bundle-dir` roteia `environment-lock.json` e `surface-approval.json` ao schema consolidado."""
    environment_lock_payload: dict[str, Any] = {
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
                "automount": {"enabled": False, "mountFsTab": False},
                "interop": {"enabled": False, "appendWindowsPath": False},
                "user": {"default": "arkhe-runner"},
                "boot": {"systemd": False},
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
    surface_approval_payload: dict[str, Any] = {
        "schema_version": "0.1.0",
        "record_type": "SURFACE_APPROVAL_RECORD_W11_BR_09",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "approval_record_id": "w11-br-09-approval-e1-g-001",
        "surface": "E1-G",
        "excluded_surfaces": ["E1-H", "E1-X"],
        "required_prerequisite_blockers": [
            {
                "blocker_id": br_id,
                "status": "BLOCKED",
                "evidence_bundle_ref": "NOT_COLLECTED",
                "evidence_sha256": "HASH_PENDING",
            }
            for br_id in (
                "W11-BR-01",
                "W11-BR-02",
                "W11-BR-03",
                "W11-BR-04",
                "W11-BR-05",
                "W11-BR-08",
            )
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

    bundle_dir = tmp_path / "vm_qualification_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "environment-lock.json").write_text(
        json.dumps(environment_lock_payload, indent=2), encoding="utf-8"
    )
    (bundle_dir / "surface-approval.json").write_text(
        json.dumps(surface_approval_payload, indent=2), encoding="utf-8"
    )

    proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)

    assert report["passed"] is True
    assert report["mode"] == "bundle_validation"
    checks_by_name = {item["name"]: item for item in report["checks"]}
    bundle_check = checks_by_name["vm_bundle_dir_validation"]
    assert bundle_check["passed"] is True
    assert bundle_check["details"]["files_inspected"] == 2
    assert bundle_check["details"]["validated_files"] == [
        {
            "artifact": "environment-lock.json",
            "schema": "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
        },
        {
            "artifact": "surface-approval.json",
            "schema": "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
        },
    ]


def test_cli_rejects_unregistered_windows11_artifact(tmp_path: Path) -> None:
    """Falha fechado quando existe artefato `*windows11*` fora do índice crosswalk."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    (fake_root / "docs/contracts/windows11-unregistered-orphan-v0.1.json").write_text(
        json.dumps({"orphan": True}), encoding="utf-8"
    )

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any("não registrado" in err for err in report["errors"])


def test_cli_rejects_missing_registered_artifact(tmp_path: Path) -> None:
    """Falha fechado quando um artefato registrado em `source_artifacts` é removido."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    (fake_root / "docs/contracts/windows11-aos-bridge-mapping-v0.1.json").unlink()

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any("ausente" in err for err in report["errors"])


def test_cli_rejects_duplicate_schema_id(tmp_path: Path) -> None:
    """Falha fechado quando dois schemas Windows 11 declaram o mesmo `$id`."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    vm_qual_schema = fake_root / "docs/contracts/windows11-vm-qualification-v0.1.schema.json"
    e1_manifests_schema = fake_root / "docs/contracts/windows11-e1-manifests-v0.1.schema.json"

    vm_doc = json.loads(vm_qual_schema.read_text(encoding="utf-8"))
    e1_doc = json.loads(e1_manifests_schema.read_text(encoding="utf-8"))
    e1_doc["$id"] = vm_doc["$id"]
    e1_manifests_schema.write_text(json.dumps(e1_doc, indent=2), encoding="utf-8")

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any("$id" in err and "duplicado" in err for err in report["errors"])


def test_cli_rejects_duplicate_record_type_const_across_schemas(tmp_path: Path) -> None:
    """Falha fechado quando dois schemas Windows 11 declaram o mesmo `record_type.const`."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    vm_qual_schema = fake_root / "docs/contracts/windows11-vm-qualification-v0.1.schema.json"
    vm_doc = json.loads(vm_qual_schema.read_text(encoding="utf-8"))
    vm_doc["$defs"]["DuplicateRuntimeAuditSplitBrain"] = {
        "type": "object",
        "additionalProperties": False,
        "required": ["record_type"],
        "properties": {
            "record_type": {
                "type": "string",
                "const": "DYNAMIC_DEPENDENCIES_AUDIT_W11_BR_04",
            }
        },
    }
    vm_qual_schema.write_text(json.dumps(vm_doc, indent=2), encoding="utf-8")

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any(
        "record_type.const" in err
        and "duplicado" in err
        and "DYNAMIC_DEPENDENCIES_AUDIT_W11_BR_04" in err
        for err in report["errors"]
    )


def test_cli_rejects_mutated_epistemic_lock(tmp_path: Path) -> None:
    """Falha fechado sob `--check-locks` quando uma trava epistêmica é promovida."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    blockers_path = fake_root / "docs/contracts/windows11-blockers-status-v0.1.json"
    blockers_doc = json.loads(blockers_path.read_text(encoding="utf-8"))
    blockers_doc["epistemic_locks"]["IMPLEMENTATION"] = "AUTHORIZED"
    blockers_path.write_text(json.dumps(blockers_doc, indent=2), encoding="utf-8")

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--check-locks", "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any("IMPLEMENTATION" in err for err in report["errors"])


def test_cli_rejects_fabricated_sha256_hash(tmp_path: Path) -> None:
    """Falha fechado quando um hash SHA-256 fabricado de 64 hex aparece em contrato."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    catalog_path = fake_root / "docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md"
    fabricated = "deadbeef" * 8
    catalog_path.write_text(
        catalog_path.read_text(encoding="utf-8") + f"\nsha256: {fabricated}\n",
        encoding="utf-8",
    )

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--check-locks", "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any("SHA-256 fabricado" in err for err in report["errors"])


def test_cli_rejects_corrupted_draft_2020_12_schema(tmp_path: Path) -> None:
    """Falha fechado quando um schema Windows 11 viola o meta-schema Draft 2020-12."""
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    schema_path = fake_root / "docs/contracts/windows11-vm-qualification-v0.1.schema.json"
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    schema_doc["type"] = "invalid_json_schema_type"
    schema_path.write_text(json.dumps(schema_doc, indent=2), encoding="utf-8")

    proc = _run_cli_optimized("--repo-root", str(fake_root), "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    assert any("Draft 2020-12" in err for err in report["errors"])


def test_cli_bundle_dir_rejects_missing_empty_and_invalid_payloads(tmp_path: Path) -> None:
    """Modo `--bundle-dir` rejeita diretório ausente, vazio, não roteável ou oráculo inválido."""
    missing_proc = _run_cli_optimized("--bundle-dir", str(tmp_path / "does-not-exist"), "--json")
    assert missing_proc.returncode == 1
    assert _parse_json_stdout(missing_proc)["passed"] is False

    empty_dir = tmp_path / "empty_bundle"
    empty_dir.mkdir()
    empty_proc = _run_cli_optimized("--bundle-dir", str(empty_dir), "--json")
    assert empty_proc.returncode == 1
    assert _parse_json_stdout(empty_proc)["passed"] is False

    unknown_dir = tmp_path / "unknown_bundle"
    unknown_dir.mkdir()
    (unknown_dir / "mystery.json").write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    unknown_proc = _run_cli_optimized("--bundle-dir", str(unknown_dir), "--json")
    assert unknown_proc.returncode == 1
    assert _parse_json_stdout(unknown_proc)["passed"] is False

    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    bad_payload = dict(fixtures_doc["positive_fixtures"][0]["payload"])
    bad_payload["decision"] = "DENY"
    bad_payload["protected_effect_executed"] = True
    bad_payload["protected_effect_count"] = 1
    bad_payload["protected_effect_outcome"] = "PROTECTED_EFFECT_APPLIED"

    invalid_dir = tmp_path / "invalid_oracle_bundle"
    invalid_dir.mkdir()
    (invalid_dir / "oracle-deny-violation.json").write_text(
        json.dumps(bad_payload, indent=2), encoding="utf-8"
    )
    invalid_proc = _run_cli_optimized("--bundle-dir", str(invalid_dir), "--json")
    assert invalid_proc.returncode == 1
    report = _parse_json_stdout(invalid_proc)
    assert report["passed"] is False
    assert any("oracle-deny-violation.json" in err for err in report["errors"])


def test_cli_bundle_dir_routes_and_validates_w11_br04_05_06_runtime_audits(tmp_path: Path) -> None:
    """Modo `--bundle-dir` roteia via `record_type` ao SSOT e valida W11-BR-04, W11-BR-05 e W11-BR-06."""
    from tests.test_windows11_runtime_audits_schema import (
        _sample_w11_br_04_post_vm,
        _sample_w11_br_05_post_vm,
        _sample_w11_br_06_post_vm,
    )

    bundle_dir = tmp_path / "runtime_audits_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "w11-br-04-audit.json").write_text(
        json.dumps(_sample_w11_br_04_post_vm(), indent=2), encoding="utf-8"
    )
    (bundle_dir / "w11-br-05-limits.json").write_text(
        json.dumps(_sample_w11_br_05_post_vm(), indent=2), encoding="utf-8"
    )
    (bundle_dir / "w11-br-06-e1h.json").write_text(
        json.dumps(_sample_w11_br_06_post_vm(), indent=2), encoding="utf-8"
    )

    proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)
    assert report["passed"] is True
    checks_by_name = {item["name"]: item for item in report["checks"]}
    bundle_check = checks_by_name["vm_bundle_dir_validation"]
    assert bundle_check["details"]["files_inspected"] == 3
    assert bundle_check["details"]["validated_files"] == [
        {
            "artifact": "w11-br-04-audit.json",
            "schema": "docs/contracts/windows11-runtime-audits-v0.1.schema.json",
        },
        {
            "artifact": "w11-br-05-limits.json",
            "schema": "docs/contracts/windows11-runtime-audits-v0.1.schema.json",
        },
        {
            "artifact": "w11-br-06-e1h.json",
            "schema": "docs/contracts/windows11-runtime-audits-v0.1.schema.json",
        },
    ]

    # Mutação negativa: ShellExecuteW encontrado em W11-BR-06 deve falhar fechado no bundle
    bad_e1h = _sample_w11_br_06_post_vm()
    bad_e1h["win32_import_table_audit"]["imported_symbols"].append("ShellExecuteW")
    (bundle_dir / "w11-br-06-e1h.json").write_text(json.dumps(bad_e1h, indent=2), encoding="utf-8")

    bad_proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
    assert bad_proc.returncode == 1
    bad_report = _parse_json_stdout(bad_proc)
    assert bad_report["passed"] is False
    assert any("w11-br-06-e1h.json" in err for err in bad_report["errors"])


def _valid_environment_lock_payload() -> dict[str, Any]:
    """Retorna payload válido pré-VM de EnvironmentLockW11BR0102."""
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
                "automount": {"enabled": False, "mountFsTab": False},
                "interop": {"enabled": False, "appendWindowsPath": False},
                "user": {"default": "arkhe-runner"},
                "boot": {"systemd": False},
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


def _valid_surface_approval_payload() -> dict[str, Any]:
    """Retorna payload válido pré-aprovação de SurfaceApprovalRecordW11BR09 (E1-G)."""
    return {
        "schema_version": "0.1.0",
        "record_type": "SURFACE_APPROVAL_RECORD_W11_BR_09",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "approval_record_id": "w11-br-09-approval-e1-g-001",
        "surface": "E1-G",
        "excluded_surfaces": ["E1-H", "E1-X"],
        "required_prerequisite_blockers": [
            {
                "blocker_id": br_id,
                "status": "BLOCKED",
                "evidence_bundle_ref": "NOT_COLLECTED",
                "evidence_sha256": "HASH_PENDING",
            }
            for br_id in (
                "W11-BR-01",
                "W11-BR-02",
                "W11-BR-03",
                "W11-BR-04",
                "W11-BR-05",
                "W11-BR-08",
            )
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


def _valid_e1g_binary_manifest_entry_payload() -> dict[str, Any]:
    """Retorna entrada válida de 13 campos de E1GBinaryManifestEntry (G-001)."""
    return {
        "binary_id": "arkhe-e1g-bin-g-001-head",
        "operation_id": "G-001",
        "canonical_path": "/usr/bin/head",
        "sha256_digest": "HASH_PENDING",
        "package_name": "coreutils",
        "package_version": "9.4-3ubuntu6",
        "image_origin_id": "ARKHE-WIN11-WSL2-E1-001:ArkheExec",
        "architecture": "amd64",
        "capability_profile": "G-READ",
        "argument_constraints": {
            "allowed_flags": ["-n", "-c"],
            "max_arity": 4,
            "forbid_shell_metacharacters": True,
            "forbid_path_traversal": True,
            "forbid_symlinks": True,
            "workspace_root_confined": True,
        },
        "env_allowlist": ["LC_ALL", "LANG"],
        "review_status": "PENDING_GENERATION",
        "manifest_lock_state": "NOT_GENERATED",
    }


def _valid_e1x_staging_manifest_payload() -> dict[str, Any]:
    """Retorna payload válido de 20 campos de E1XStagingManifest (HOST_TO_GUEST)."""
    return {
        "manifest_version": "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1",
        "transfer_id": "xfer-win11-e1x-00000001",
        "direction": "HOST_TO_GUEST",
        "source_surface": "E1-H",
        "target_surface": "E1-G",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "actor_identity": "arkhe-user:operator-local",
        "capability_token_ref": "cap-tok:e1x:host-to-guest:0001",
        "operation_id": "H-006",
        "artifact_name_canonical": "input_payload_01.json",
        "artifact_media_type": "application/json",
        "artifact_size_bytes": 4096,
        "chunk_size_limit_bytes": 1_048_576,
        "batch_total_size_bytes": 4096,
        "declared_sha256": "HASH_PENDING",
        "source_file_identity": {
            "platform": "WINDOWS",
            "open_api": "CreateFileW",
            "open_flags": ["FILE_FLAG_OPEN_REPARSE_POINT", "dwShareMode=0"],
            "reparse_point_rejected": True,
            "identity_api": "GetFileInformationByHandleEx",
            "info_class": "FILE_ID_INFO",
            "volume_serial_number": "A1B2-C3D4",
            "file_id_128": "00010002-0003-0004-0005-000600070008",
        },
        "created_at_utc": "2026-12-30T10:00:00Z",
        "expires_at_utc": "2026-12-30T10:05:00Z",
        "quarantine_state": "VALIDATING_SCHEMA",
        "manifest_signature_ref": "sig:staging-authority:00000001",
    }


def test_cli_bundle_dir_validates_all_canonical_schemas_by_discriminator(tmp_path: Path) -> None:
    """Modo `--bundle-dir` roteia e valida todos os schemas canônicos sob `python3 -O`."""
    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    oracle_payload = fixtures_doc["positive_fixtures"][0]["payload"]
    env_lock_payload = _valid_environment_lock_payload()
    surface_approval_payload = _valid_surface_approval_payload()
    e1g_entry_payload = _valid_e1g_binary_manifest_entry_payload()
    e1x_staging_payload = _valid_e1x_staging_manifest_payload()

    bundle_dir = tmp_path / "canonical_bundle"
    bundle_dir.mkdir()

    artifacts: dict[str, tuple[dict[str, Any], str]] = {
        "a.json": (
            env_lock_payload,
            "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
        ),
        "b.json": (
            surface_approval_payload,
            "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
        ),
        "c.json": (
            e1g_entry_payload,
            "docs/contracts/windows11-e1-manifests-v0.1.schema.json",
        ),
        "d.json": (
            e1x_staging_payload,
            "docs/contracts/windows11-e1-manifests-v0.1.schema.json",
        ),
        "e.json": (
            oracle_payload,
            "docs/contracts/windows11-host-guest-oracle-v0.3.schema.json",
        ),
        "environment-lock.json": (
            env_lock_payload,
            "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
        ),
        "surface-approval.json": (
            surface_approval_payload,
            "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
        ),
    }

    for filename, (payload, _) in artifacts.items():
        (bundle_dir / filename).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)

    assert report["passed"] is True
    assert report["mode"] == "bundle_validation"
    assert report["errors"] == []

    checks_by_name = {item["name"]: item for item in report["checks"]}
    bundle_check = checks_by_name["vm_bundle_dir_validation"]
    assert bundle_check["passed"] is True
    assert bundle_check["details"]["files_inspected"] == len(artifacts)

    routed_by_artifact = {
        entry["artifact"]: entry["schema"] for entry in bundle_check["details"]["validated_files"]
    }
    expected_routing = {filename: schema_path for filename, (_, schema_path) in artifacts.items()}
    assert routed_by_artifact == expected_routing


def test_cli_bundle_schema_map_has_no_missing_paths(tmp_path: Path) -> None:
    """Garante que todo destino em `BUNDLE_SCHEMA_BY_ID` existe e falha fechado se ausente."""
    spec = importlib.util.spec_from_file_location("verify_windows11_qualification_gate", CLI_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    bundle_map: dict[str, str] = module.BUNDLE_SCHEMA_BY_ID
    assert bundle_map == {
        "ARKHE-WINDOWS11-VM-QUALIFICATION-v0.1": (
            "docs/contracts/windows11-vm-qualification-v0.1.schema.json"
        ),
        "ARKHE-WINDOWS11-E1-MANIFESTS-v0.1": (
            "docs/contracts/windows11-e1-manifests-v0.1.schema.json"
        ),
        "ARKHE-WINDOWS11-HOST-GUEST-ORACLE-v0.3": (
            "docs/contracts/windows11-host-guest-oracle-v0.3.schema.json"
        ),
        "ARKHE-WINDOWS11-RUNTIME-AUDITS-v0.1": (
            "docs/contracts/windows11-runtime-audits-v0.1.schema.json"
        ),
    }

    missing_paths = [
        f"{schema_id} -> {rel_path}"
        for schema_id, rel_path in bundle_map.items()
        if not (REPO_ROOT / rel_path).is_file()
    ]
    assert not missing_paths, (
        f"FAIL_CLOSED: destinos ausentes em BUNDLE_SCHEMA_BY_ID: {missing_paths}"
    )

    removed_legacy_schemas = {
        "docs/contracts/windows11-environment-lock-v0.1.schema.json",
        "docs/contracts/windows11-surface-approval-v0.1.schema.json",
    }
    assert removed_legacy_schemas.isdisjoint(bundle_map.values())

    fake_root = _copy_windows11_repo_fixture(tmp_path)
    (fake_root / "docs/contracts/windows11-vm-qualification-v0.1.schema.json").unlink()
    proc = _run_cli_optimized("--repo-root", str(fake_root), "--self-test", "--json")
    assert proc.returncode == 1
    report = _parse_json_stdout(proc)
    assert report["passed"] is False
    checks_by_name = {item["name"]: item for item in report["checks"]}
    st_vectors = {
        vector["name"]: vector
        for vector in checks_by_name["self_test_negative_mutations"]["details"]["vectors"]
    }
    assert st_vectors["verify_bundle_schema_map_paths_exist"]["passed"] is False


def test_cli_bundle_dir_rejects_trailing_newlines_and_degenerate_sha256_across_all_4_schemas(
    tmp_path: Path,
) -> None:
    """Modo `--bundle-dir` sob `python3 -O` rejeita `\\n`/`\\r` e digests degenerados nos 4 schemas."""
    from tests.test_windows11_runtime_audits_schema import _sample_w11_br_04_post_vm

    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    oracle_base = fixtures_doc["positive_fixtures"][0]["payload"]

    # 1. windows11-vm-qualification-v0.1.schema.json (W11-BR-01/02)
    vm_qual_bad = _valid_environment_lock_payload()
    vm_qual_bad["environment_lock_status"] = "GENERATED_IN_DISPOSABLE_VM"
    vm_qual_bad["host"]["build_version"] = "26300.10253\n"
    vm_qual_bad["ubuntu_image"]["gpg_verification"]["status"] = "VERIFIED_IN_DISPOSABLE_VM"
    vm_qual_bad["ubuntu_image"]["sha256"] = f"{'0' * 64}\n"
    vm_qual_bad["dpkg_query_dump"]["collection_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    vm_qual_bad["dpkg_query_dump"]["artifact_ref"] = "evidence/vm-001/dpkg-query.txt"
    vm_qual_bad["dpkg_query_dump"]["dump_sha256"] = f"{'f' * 64}\n"

    # 2. windows11-e1-manifests-v0.1.schema.json (W11-BR-07)
    e1_bad = _valid_e1x_staging_manifest_payload()
    e1_bad["artifact_name_canonical"] = f"{e1_bad['artifact_name_canonical']}\n"
    e1_bad["created_at_utc"] = f"{e1_bad['created_at_utc']}\n"
    e1_bad["declared_sha256"] = f"{'0' * 64}\n"

    # 3. windows11-runtime-audits-v0.1.schema.json (W11-BR-04)
    runtime_bad = _sample_w11_br_04_post_vm()
    runtime_bad["binaries"][0]["binary_sha256"] = f"{'0' * 64}\n"
    runtime_bad["dpkg_inventory_binding"]["dpkg_dump_sha256"] = f"{'f' * 64}\n"

    # 4. windows11-host-guest-oracle-v0.3.schema.json (W11-BR-08)
    oracle_bad = dict(oracle_base)
    oracle_bad["test_case_id"] = f"{oracle_bad['test_case_id']}\n"
    oracle_bad["operation_id"] = f"{oracle_bad['operation_id']}\n"

    # 5. Chave JSON contendo `\r` no objeto do oráculo
    oracle_bad_key = dict(oracle_base)
    oracle_bad_key["bad_key\r"] = "forbidden"

    cases: list[tuple[str, str, dict[str, Any], tuple[str, ...]]] = [
        (
            "vm_qual",
            "environment-lock.json",
            vm_qual_bad,
            ("quebra de linha proibida", "digest SHA-256 degenerado proibido"),
        ),
        (
            "e1_manifests",
            "e1x-staging.json",
            e1_bad,
            ("quebra de linha proibida", "digest SHA-256 degenerado proibido"),
        ),
        (
            "runtime_audits",
            "w11-br-04-audit.json",
            runtime_bad,
            ("quebra de linha proibida", "digest SHA-256 degenerado proibido"),
        ),
        (
            "oracle_values",
            "oracle-result.json",
            oracle_bad,
            ("quebra de linha proibida",),
        ),
        (
            "oracle_key",
            "oracle-key.json",
            oracle_bad_key,
            ("quebra de linha proibida",),
        ),
    ]

    for case_name, filename, payload, expected_tokens in cases:
        bundle_dir = tmp_path / f"bundle_{case_name}"
        bundle_dir.mkdir()
        (bundle_dir / filename).write_text(json.dumps(payload, indent=2), encoding="utf-8")

        proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
        assert proc.returncode == 1, f"case={case_name} stdout={proc.stdout} stderr={proc.stderr}"
        report = _parse_json_stdout(proc)
        assert report["passed"] is False, f"case={case_name} foi aceito indevidamente"

        checks_by_name = {item["name"]: item for item in report["checks"]}
        bundle_check = checks_by_name["vm_bundle_dir_validation"]
        assert bundle_check["passed"] is False
        assert bundle_check["details"]["validated_files"] == []
        for token in expected_tokens:
            assert any(token in err for err in bundle_check["errors"]), (
                f"case={case_name}: token {token!r} ausente em {bundle_check['errors']}"
            )


def test_cli_bundle_dir_rejects_trailing_newline_and_degenerate_sha256_across_all_schemas(
    tmp_path: Path,
) -> None:
    """Falha fechado sob `python3 -O` para `\\n`/`\\r` e SHA-256 degenerado nos 4 schemas."""
    from tests.test_windows11_runtime_audits_schema import _sample_w11_br_04_post_vm

    # 1. W11-BR-01/02 (`windows11-vm-qualification-v0.1.schema.json`)
    vm_qual_payload = _valid_environment_lock_payload()
    vm_qual_payload["environment_lock_status"] = "GENERATED_IN_DISPOSABLE_VM"
    vm_qual_payload["host"]["build_version"] = "26300.10253\n"
    vm_qual_payload["ubuntu_image"]["gpg_verification"]["status"] = "VERIFIED_IN_DISPOSABLE_VM"
    vm_qual_payload["ubuntu_image"]["sha256"] = ("0" * 64) + "\n"
    vm_qual_payload["dpkg_query_dump"]["collection_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    vm_qual_payload["dpkg_query_dump"]["artifact_ref"] = "evidence/w11-br-02/dpkg-query.txt"
    vm_qual_payload["dpkg_query_dump"]["dump_sha256"] = ("f" * 64) + "\n"

    # 2. W11-BR-04 (`windows11-runtime-audits-v0.1.schema.json`)
    runtime_audit_payload = _sample_w11_br_04_post_vm()
    runtime_audit_payload["binaries"][0]["binary_sha256"] = ("0" * 64) + "\n"
    runtime_audit_payload["dpkg_inventory_binding"]["dpkg_dump_sha256"] = ("f" * 64) + "\n"

    # 3. W11-BR-07 (`windows11-e1-manifests-v0.1.schema.json`)
    e1x_staging_payload = _valid_e1x_staging_manifest_payload()
    e1x_staging_payload["artifact_name_canonical"] = "input_payload_01.json\n"
    e1x_staging_payload["created_at_utc"] = "2026-12-30T10:00:00Z\n"

    # 4. W11-BR-08 (`windows11-host-guest-oracle-v0.3.schema.json`)
    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    oracle_payload = dict(fixtures_doc["positive_fixtures"][0]["payload"])
    oracle_payload["test_case_id"] = f"{oracle_payload['test_case_id']}\n"
    oracle_payload["operation_id"] = f"{oracle_payload['operation_id']}\n"

    cases: list[tuple[str, str, dict[str, Any], bool]] = [
        ("w11_br_01_02", "environment-lock.json", vm_qual_payload, True),
        ("w11_br_04", "w11-br-04-audit.json", runtime_audit_payload, True),
        ("w11_br_07", "e1x-staging.json", e1x_staging_payload, False),
        ("w11_br_08", "oracle-result.json", oracle_payload, False),
    ]

    for case_name, filename, payload, expect_degenerate_sha in cases:
        bundle_dir = tmp_path / f"bundle_{case_name}"
        bundle_dir.mkdir()
        (bundle_dir / filename).write_text(json.dumps(payload, indent=2), encoding="utf-8")

        proc = _run_cli_optimized("--bundle-dir", str(bundle_dir), "--json")
        assert proc.returncode == 1, (
            f"FAIL_CLOSED: {case_name} ({filename}) aceitou payload com quebra de linha "
            f"(rc={proc.returncode}, stdout={proc.stdout})"
        )
        report = _parse_json_stdout(proc)
        assert report["passed"] is False
        assert any(filename in err and "quebra de linha" in err for err in report["errors"]), (
            f"erro de quebra de linha ausente para {case_name}: {report['errors']}"
        )
        if expect_degenerate_sha:
            assert any(
                filename in err and "SHA-256 degenerado" in err for err in report["errors"]
            ), f"erro de SHA-256 degenerado ausente para {case_name}: {report['errors']}"

    # 5. Chave JSON contendo `\r` ou `\n` também deve ser rejeitada em `--bundle-dir`
    key_nl_dir = tmp_path / "bundle_key_newline"
    key_nl_dir.mkdir()
    bad_key_payload = dict(fixtures_doc["positive_fixtures"][0]["payload"])
    bad_key_payload["extra\nkey"] = "forbidden"
    (key_nl_dir / "oracle-bad-key.json").write_text(
        json.dumps(bad_key_payload, indent=2), encoding="utf-8"
    )
    key_nl_proc = _run_cli_optimized("--bundle-dir", str(key_nl_dir), "--json")
    assert key_nl_proc.returncode == 1
    key_nl_report = _parse_json_stdout(key_nl_proc)
    assert key_nl_report["passed"] is False
    assert any(
        "oracle-bad-key.json" in err and "quebra de linha" in err for err in key_nl_report["errors"]
    )

    # 6. Fixture positiva do oráculo contendo `\n` final deve ser rejeitada em `--repo-root`
    fake_root = _copy_windows11_repo_fixture(tmp_path)
    fake_fixtures_path = (
        fake_root / "docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json"
    )
    fake_fixtures_doc = json.loads(fake_fixtures_path.read_text(encoding="utf-8"))
    fake_fixtures_doc["positive_fixtures"][0]["payload"]["test_case_id"] += "\n"
    fake_fixtures_path.write_text(json.dumps(fake_fixtures_doc, indent=2), encoding="utf-8")

    oracle_proc = _run_cli_optimized("--repo-root", str(fake_root), "--json")
    assert oracle_proc.returncode == 1
    oracle_report = _parse_json_stdout(oracle_proc)
    assert oracle_report["passed"] is False
    assert any("quebra de linha" in err for err in oracle_report["errors"])


def test_utc_iso_re_rejects_trailing_newline_and_self_test_covers_new_vectors() -> None:
    """Valida âncoras `\\A...\\Z` em `UTC_ISO_RE` e os vetores negativos em `--self-test`."""
    spec = importlib.util.spec_from_file_location("verify_windows11_qualification_gate", CLI_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    pattern_str: str = module.UTC_ISO_RE.pattern
    assert pattern_str.startswith(r"\A") and pattern_str.endswith(r"\Z"), (
        f"UTC_ISO_RE deve usar âncoras \\A...\\Z, encontrado: {pattern_str!r}"
    )
    assert module.UTC_ISO_RE.fullmatch("2026-12-30T10:00:00Z") is not None
    assert module.UTC_ISO_RE.fullmatch("2026-12-30T10:00:00.123456+00:00") is not None
    assert module.UTC_ISO_RE.fullmatch("2026-12-30T10:00:00Z\n") is None
    assert module.UTC_ISO_RE.match("2026-12-30T10:00:00Z\n") is None
    assert module.UTC_ISO_RE.fullmatch("2026-12-30T10:00:00Z\r\n") is None

    proc = _run_cli_optimized("--self-test", "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = _parse_json_stdout(proc)
    checks_by_name = {item["name"]: item for item in report["checks"]}
    st_vectors = {
        vector["name"]: vector
        for vector in checks_by_name["self_test_negative_mutations"]["details"]["vectors"]
    }
    assert "reject_trailing_newline_in_bundle_payload" in st_vectors
    assert st_vectors["reject_trailing_newline_in_bundle_payload"]["passed"] is True
    assert "reject_degenerate_sha256_with_trailing_newline" in st_vectors
    assert st_vectors["reject_degenerate_sha256_with_trailing_newline"]["passed"] is True
    assert "reject_unicode_line_separators_and_nul_in_bundle_payload" in st_vectors
    assert st_vectors["reject_unicode_line_separators_and_nul_in_bundle_payload"]["passed"] is True
    assert "reject_mixed_case_degenerate_sha256" in st_vectors
    assert st_vectors["reject_mixed_case_degenerate_sha256"]["passed"] is True
    assert "reject_symlink_in_bundle_dir" in st_vectors
    assert st_vectors["reject_symlink_in_bundle_dir"]["passed"] is True


def test_cli_bundle_dir_rejects_symlinks_and_root_escape(tmp_path: Path) -> None:
    """Falha fechado sob `python3 -O` para symlink em `--bundle-dir`, subdiretório ou arquivo `.json`."""
    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    valid_payload = fixtures_doc["positive_fixtures"][0]["payload"]

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "oracle-outside.json"
    outside_file.write_text(json.dumps(valid_payload, indent=2), encoding="utf-8")

    # 1. `--bundle-dir` apontando diretamente para um symlink
    symlink_root = tmp_path / "bundle_root_symlink"
    symlink_root.symlink_to(outside_dir, target_is_directory=True)
    root_proc = _run_cli_optimized("--bundle-dir", str(symlink_root), "--json")
    assert root_proc.returncode == 1
    root_report = _parse_json_stdout(root_proc)
    assert root_report["passed"] is False
    assert any("symlink" in err.lower() for err in root_report["errors"])

    # 2. Arquivo `.json` symlink dentro de `--bundle-dir` escapando para fora da raiz
    file_link_bundle = tmp_path / "bundle_with_file_symlink"
    file_link_bundle.mkdir()
    (file_link_bundle / "escaped-oracle.json").symlink_to(outside_file)
    file_proc = _run_cli_optimized("--bundle-dir", str(file_link_bundle), "--json")
    assert file_proc.returncode == 1
    file_report = _parse_json_stdout(file_proc)
    assert file_report["passed"] is False
    assert any("symlink" in err.lower() for err in file_report["errors"])

    # 3. Diretório intermediário symlink dentro de `--bundle-dir` escapando para fora da raiz
    dir_link_bundle = tmp_path / "bundle_with_dir_symlink"
    dir_link_bundle.mkdir()
    (dir_link_bundle / "oracle-valid.json").write_text(
        json.dumps(valid_payload, indent=2), encoding="utf-8"
    )
    (dir_link_bundle / "nested_link").symlink_to(outside_dir, target_is_directory=True)
    dir_proc = _run_cli_optimized("--bundle-dir", str(dir_link_bundle), "--json")
    assert dir_proc.returncode == 1
    dir_report = _parse_json_stdout(dir_proc)
    assert dir_report["passed"] is False
    assert any("symlink" in err.lower() for err in dir_report["errors"])


def test_cli_bundle_dir_rejects_mixed_case_degenerate_sha256_and_unicode_nul(
    tmp_path: Path,
) -> None:
    """Falha fechado para SHA-256 degenerado em caixa mista e caracteres `\\u2028`/`\\u2029`/`\\x00`."""
    # 1. Caixa mista ("F"*32 + "f"*32) deve ser detectada como SHA-256 degenerado
    mixed_case_bundle = tmp_path / "bundle_mixed_case_sha"
    mixed_case_bundle.mkdir()
    mixed_payload = _valid_environment_lock_payload()
    mixed_payload["environment_lock_status"] = "GENERATED_IN_DISPOSABLE_VM"
    mixed_payload["ubuntu_image"]["gpg_verification"]["status"] = "VERIFIED_IN_DISPOSABLE_VM"
    mixed_payload["ubuntu_image"]["sha256"] = ("F" * 32) + ("f" * 32)
    mixed_payload["dpkg_query_dump"]["collection_status"] = "COLLECTED_IN_DISPOSABLE_VM"
    mixed_payload["dpkg_query_dump"]["artifact_ref"] = "evidence/w11-br-02/dpkg-query.txt"
    mixed_payload["dpkg_query_dump"]["dump_sha256"] = "0123456789abcdef" * 4
    (mixed_case_bundle / "environment-lock.json").write_text(
        json.dumps(mixed_payload, indent=2), encoding="utf-8"
    )

    mixed_proc = _run_cli_optimized("--bundle-dir", str(mixed_case_bundle), "--json")
    assert mixed_proc.returncode == 1
    mixed_report = _parse_json_stdout(mixed_proc)
    assert mixed_report["passed"] is False
    assert any(
        "environment-lock.json" in err and "SHA-256 degenerado" in err
        for err in mixed_report["errors"]
    ), f"erro de SHA-256 degenerado em caixa mista ausente: {mixed_report['errors']}"

    # 2. Separadores de linha Unicode (`\u2028`, `\u2029`) e byte NUL (`\x00`) em valores e chaves
    fixtures_doc = json.loads(ORACLE_FIXTURES_PATH.read_text(encoding="utf-8"))
    for label, bad_char in (("u2028", "\u2028"), ("u2029", "\u2029"), ("nul", "\x00")):
        char_bundle = tmp_path / f"bundle_disallowed_{label}"
        char_bundle.mkdir()
        payload = dict(fixtures_doc["positive_fixtures"][0]["payload"])
        payload["test_case_id"] = f"{payload['test_case_id']}{bad_char}"
        (char_bundle / f"oracle-{label}.json").write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        proc = _run_cli_optimized("--bundle-dir", str(char_bundle), "--json")
        assert proc.returncode == 1
        report = _parse_json_stdout(proc)
        assert report["passed"] is False
        assert any(
            f"oracle-{label}.json" in err and "quebra de linha" in err for err in report["errors"]
        ), f"erro de caractere proibido ({label}) ausente: {report['errors']}"
