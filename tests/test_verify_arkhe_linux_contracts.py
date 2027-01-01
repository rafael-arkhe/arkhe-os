"""Suíte consumidora fail-closed para `tools/scripts/verify_arkhe_linux_contracts.py`.

Valida a execução real do verificador CLI offline sob `python3 -O` (garantindo ausência
de `assert` no caminho de verificação), cobrindo:
- `--self-test` e `--check-locks` sobre a árvore real do repositório;
- `--verify-boot-rim <path>` em casos positivos (`VERIFIED_WITHIN_SCOPE`) e negativos
  (mutação de SHA-256 no Event Log, downgrade SHA-1, truncamento, `nonce` curto,
  `nonce` reutilizado, assinatura de `Quote` adulterada e papel incorreto de `AK`);
- `--verify-dns-manifest <path>` em casos positivos (Draft 2020-12 válido) e negativos
  (campo desconhecido, FQDN cru, `NOT_RUN` com `exit_code`, promoção prematura de
  `VALIDATION_PASS`, chave JSON duplicada e arquivo ausente);
- `--check-locks` negativo em árvore temporária quando falta qualquer uma das 5 travas F0
  obrigatórias ou quando uma promoção prematura é injetada.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "tools/scripts/verify_arkhe_linux_contracts.py"
BOOT_RIM_SCHEMA = REPO_ROOT / "docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
PYTHON_LINT_WORKFLOW = REPO_ROOT / ".github/workflows/python-lint.yml"


def _load_verifier_module() -> Any:
    """Importa dinamicamente `tools/scripts/verify_arkhe_linux_contracts.py`."""
    spec = importlib.util.spec_from_file_location("verify_arkhe_linux_contracts", CLI_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_arkhe_linux_contracts"] = module
    spec.loader.exec_module(module)
    return module


VERIFIER = _load_verifier_module()


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Executa o verificador CLI real sob `python3 -O` em modo offline."""
    return subprocess.run(
        [sys.executable, "-O", str(CLI_SCRIPT), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _clone_arkhe_linux_contracts(tmp_path: Path) -> Path:
    """Clona os 11 contratos ARKHE-LINUX/PCR e os schemas Boot RIM e DNS para um repositório temporário."""
    rel_paths = [
        *VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS.keys(),
        VERIFIER.BOOT_RIM_SCHEMA_REL_PATH,
        VERIFIER.DNS_SCHEMA_REL_PATH,
    ]
    for rel_path in rel_paths:
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / rel_path, dst)
    return tmp_path


# ---------------------------------------------------------------------------
# Guardas Estruturais (-O / Zero assert / Integração CI)
# ---------------------------------------------------------------------------


def test_cli_script_contains_no_assert_statements() -> None:
    """Garante por AST que o verificador CLI não usa `assert` (seguro sob `python3 -O`)."""
    tree = ast.parse(CLI_SCRIPT.read_text(encoding="utf-8"), filename=str(CLI_SCRIPT))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_lines, (
        f"FAIL_CLOSED: verify_arkhe_linux_contracts.py contém `assert` removível por -O "
        f"nas linhas {assert_lines}"
    )


def test_contracts_guard_workflow_invokes_cli_verifier_with_python_O() -> None:
    """Garante que `.github/workflows/contracts-guard.yml` executa o verificador sob `-O`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    expected_cmd = (
        "python3 -O tools/scripts/verify_arkhe_linux_contracts.py --self-test --check-locks"
    )
    assert expected_cmd in workflow_text
    assert "tools/scripts/verify_arkhe_linux_contracts.py" in workflow_text
    assert "tests/test_verify_arkhe_linux_contracts.py" in workflow_text


def test_python_lint_workflow_includes_verify_arkhe_linux_contracts_suite() -> None:
    """Garante que `.github/workflows/python-lint.yml` inclui `tests/test_verify_arkhe_linux_contracts.py`."""
    workflow_text = PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    assert "tests/test_verify_arkhe_linux_contracts.py" in workflow_text


def test_cli_without_actions_fails_closed() -> None:
    """Invocar o verificador sem nenhuma flag de ação deve falhar fechado (exit code != 0)."""
    proc = _run_cli()
    assert proc.returncode != 0
    assert "FAIL_CLOSED" in proc.stderr


# ---------------------------------------------------------------------------
# Casos Positivos (--self-test, --check-locks, --verify-boot-rim, --verify-dns-manifest)
# ---------------------------------------------------------------------------


def test_cli_self_test_and_check_locks_pass_under_python_O() -> None:
    """Execução combinada `--self-test --check-locks` sob `python3 -O` deve passar."""
    proc = _run_cli("--self-test", "--check-locks", "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["status"] == "PASS"
    checks = {item["check"]: item for item in payload["results"]}
    assert checks["self_test"]["status"] == "PASS"
    assert checks["locks"]["status"] == "PASS"
    assert checks["locks"]["contracts_checked"] == 11


def test_cli_boot_rim_bundle_conforms_to_official_schema(tmp_path: Path) -> None:
    """Teste consumidor: payload Boot RIM do CLI deve validar 100% no schema oficial Draft 2020-12."""
    schema = json.loads(BOOT_RIM_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    bundle = VERIFIER.build_synthetic_boot_rim_bundle()
    schema_errors = list(validator.iter_errors(bundle))
    assert schema_errors == [], (
        "FAIL_CLOSED: build_synthetic_boot_rim_bundle() divergiu de "
        f"ARKHE-LINUX-BOOT-RIM-v0.1.schema.json: {[e.message for e in schema_errors]}"
    )

    # Verifica também que --verify-boot-rim rejeita violação de schema ANTES do replay TPM 2.0
    extra_field_bundle = copy.deepcopy(bundle)
    extra_field_bundle["unexpected_root_field"] = True
    bad_path = tmp_path / "extra_field_boot_rim.json"
    bad_path.write_text(json.dumps(extra_field_bundle), encoding="utf-8")
    proc = _run_cli("--verify-boot-rim", str(bad_path))
    assert proc.returncode != 0
    assert "schema oficial" in proc.stderr


def test_cli_verify_boot_rim_accepts_valid_bundle(tmp_path: Path) -> None:
    """Bundle Boot RIM válido com replay SHA-256 + Quote/nonce/AK íntegros retorna exit 0."""
    bundle = VERIFIER.build_synthetic_boot_rim_bundle()
    bundle_path = tmp_path / "valid_boot_rim.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    proc = _run_cli("--verify-boot-rim", str(bundle_path), "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["status"] == "PASS"
    assert payload["results"][0]["state"] == "VERIFIED_WITHIN_SCOPE"


def test_cli_verify_dns_manifest_accepts_valid_payload(tmp_path: Path) -> None:
    """Manifesto DNS válido segundo Draft 2020-12 retorna exit 0."""
    manifest = VERIFIER.build_synthetic_valid_dns_manifest()
    manifest_path = tmp_path / "valid_dns_manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    proc = _run_cli("--verify-dns-manifest", str(manifest_path), "--json")
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["status"] == "PASS"
    assert payload["results"][0]["schema_id"] == "ARKHE-LINUX-DNS-VALIDATION-MANIFEST"


# ---------------------------------------------------------------------------
# Casos Negativos — Boot RIM (Schema Oficial + Replay SHA-256 + Quote/Nonce/AK)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "unknown_root_field",
            lambda b: b.__setitem__("extra_unknown_field", True),
        ),
        (
            "unknown_evidence_field",
            lambda b: b["evidence"].__setitem__("extra_evidence_field", True),
        ),
        (
            "sha1_downgrade_rim",
            lambda b: b.__setitem__("hash_bank", "SHA-1"),
        ),
        (
            "sha1_downgrade_evidence",
            lambda b: b["evidence"].__setitem__("tpm_hash_bank", "SHA-1"),
        ),
        (
            "short_nonce_under_32_bytes",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "challenge_nonce", "deadbeef"
            ),
        ),
        (
            "wrong_ak_key_role",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "ak_key_role", "ARKHE-BOOT-SIGNING-KEY"
            ),
        ),
        (
            "tpm_profile_not_frozen_with_verified_state",
            lambda b: b.__setitem__("tpm_profile_status", "NOT_FROZEN"),
        ),
        (
            "pcr_profile_draft_with_verified_state",
            lambda b: b.__setitem__("pcr_profile_status", "SPECIFIED_DRAFT"),
        ),
    ],
)
def test_cli_verify_boot_rim_rejects_schema_violations(
    tmp_path: Path,
    case_name: str,
    mutator: Any,
) -> None:
    """Violações do schema oficial Draft 2020-12 devem ser rejeitadas antes do replay TPM 2.0."""
    bundle = copy.deepcopy(VERIFIER.build_synthetic_boot_rim_bundle())
    mutator(bundle)
    bundle_path = tmp_path / f"invalid_schema_boot_rim_{case_name}.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    proc = _run_cli("--verify-boot-rim", str(bundle_path))
    assert proc.returncode != 0, f"Violação de schema {case_name!r} deveria falhar fechado"
    assert "FAIL_CLOSED" in proc.stderr
    assert "schema oficial" in proc.stderr


@pytest.mark.parametrize(
    ("case_name", "mutator", "expected_state"),
    [
        (
            "sha256_event_log_mutation",
            lambda b: b["expected_event_log_entries"][2].__setitem__(
                "digest_sha256", hashlib.sha256(b"mutated-uki-payload").hexdigest()
            ),
            "REJECTED",
        ),
        (
            "out_of_order_event_log",
            lambda b: b["expected_event_log_entries"][1].__setitem__("sequence_index", 9),
            "REJECTED",
        ),
        (
            "tampered_quote_signature",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "quote_signature_hex", "0" * 64
            ),
            "REJECTED",
        ),
        (
            "tampered_pcr_composite_digest",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "pcr_composite_digest_sha256", "f" * 64
            ),
            "REJECTED",
        ),
        (
            "cmdline_mismatch",
            lambda b: b["evidence"].__setitem__(
                "kernel_cmdline_effective", "ro quiet init=/bin/sh"
            ),
            "REJECTED",
        ),
        (
            "unverified_ak_cert_chain",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "ak_cert_chain_verified", False
            ),
            "INDETERMINATE",
        ),
        (
            "pcr_profile_not_specified",
            lambda b: (
                b.__setitem__("pcr_profile_status", "NOT_SPECIFIED"),
                b["evidence"].__setitem__("boot_integrity_state", "INDETERMINATE"),
            ),
            "INDETERMINATE",
        ),
        (
            "tpm_profile_not_frozen",
            lambda b: (
                b.__setitem__("tpm_profile_status", "NOT_FROZEN"),
                b["evidence"].__setitem__("boot_integrity_state", "INDETERMINATE"),
            ),
            "INDETERMINATE",
        ),
        (
            "corrupted_bootloader_chain",
            lambda b: b["evidence"].__setitem__("bootloader_chain_status", "CORRUPTED"),
            "RECOVERY_REQUIRED",
        ),
    ],
)
def test_cli_verify_boot_rim_rejects_negative_mutations(
    tmp_path: Path,
    case_name: str,
    mutator: Any,
    expected_state: str,
) -> None:
    """Payloads válidos no schema mas adulterados no replay/Quote devem falhar fechado."""
    bundle = copy.deepcopy(VERIFIER.build_synthetic_boot_rim_bundle())
    mutator(bundle)
    bundle_path = tmp_path / f"invalid_boot_rim_{case_name}.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    proc = _run_cli("--verify-boot-rim", str(bundle_path))
    assert proc.returncode != 0, f"Caso negativo {case_name!r} deveria falhar fechado"
    assert f"estado={expected_state}" in proc.stderr


def test_evaluate_boot_rim_state_rejects_replayed_nonce() -> None:
    """Reutilizar o mesmo challenge_nonce em uma segunda avaliação deve retornar REJECTED."""
    bundle = VERIFIER.build_synthetic_boot_rim_bundle()
    consumed: set[str] = set()
    assert VERIFIER.evaluate_boot_rim_state(bundle, consumed_nonces=consumed) == (
        "VERIFIED_WITHIN_SCOPE"
    )
    assert VERIFIER.evaluate_boot_rim_state(bundle, consumed_nonces=consumed) == "REJECTED"


# ---------------------------------------------------------------------------
# Casos Negativos — Travas F0 (--check-locks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("contract_rel", "missing_lock"),
    [
        (
            Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md"),
            "PCR_PROFILE=SPECIFIED_DRAFT",
        ),
        (
            Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md"),
            "TPM_PROFILE=NOT_FROZEN",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md"),
            "IMPLEMENTATION=NOT_AUTHORIZED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md"),
            "FREEZE=NOT_AUTHORIZED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md"),
            "VM_CREATION=NOT_PERFORMED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md"),
            "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md"),
            "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
        ),
    ],
)
def test_cli_check_locks_fails_when_mandatory_lock_is_missing(
    tmp_path: Path,
    contract_rel: Path,
    missing_lock: str,
) -> None:
    """Remover qualquer uma das 5 travas F0 obrigatórias deve falhar fechado no CLI."""
    fake_repo = _clone_arkhe_linux_contracts(tmp_path)
    target = fake_repo / contract_rel
    original = target.read_text(encoding="utf-8")
    target.write_text(original.replace(missing_lock, "LOCK_REMOVED"), encoding="utf-8")

    proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
    assert proc.returncode != 0
    assert missing_lock in proc.stderr


def test_cli_check_locks_fails_on_premature_promotion_token(tmp_path: Path) -> None:
    """Injetar token de promoção prematura (`IMPLEMENTATION=AUTHORIZED`) deve falhar fechado."""
    fake_repo = _clone_arkhe_linux_contracts(tmp_path)
    target = fake_repo / "docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md"
    target.write_text(
        target.read_text(encoding="utf-8") + "\nIMPLEMENTATION=AUTHORIZED\n",
        encoding="utf-8",
    )

    proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
    assert proc.returncode != 0
    assert "IMPLEMENTATION=AUTHORIZED" in proc.stderr


# ---------------------------------------------------------------------------
# Casos Negativos — Manifesto DNS Draft 2020-12 (--verify-dns-manifest)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "unknown_root_field",
            lambda m: m.__setitem__("extra_unknown_field", True),
        ),
        (
            "raw_fqdn_in_reason",
            lambda m: m["tests"][0].update(
                {"status": "FAIL", "reason": "Falha ao resolver secret.corp.internal"}
            ),
        ),
        (
            "not_run_with_fabricated_exit_code",
            lambda m: m["tests"][0].update(
                {
                    "status": "NOT_RUN",
                    "started_at": None,
                    "finished_at": None,
                    "exit_code": 0,
                    "reason": None,
                    "evidence": [],
                }
            ),
        ),
        (
            "premature_validation_pass_missing_provenance",
            lambda m: m["provenance"].__setitem__("IMAGE_IDENTITY_VERIFIED", False),
        ),
    ],
)
def test_cli_verify_dns_manifest_rejects_invalid_payloads(
    tmp_path: Path,
    case_name: str,
    mutator: Any,
) -> None:
    """Payloads DNS inválidos devem ser rejeitados pelo validador Draft 2020-12."""
    manifest = copy.deepcopy(VERIFIER.build_synthetic_valid_dns_manifest())
    mutator(manifest)
    manifest_path = tmp_path / f"invalid_dns_{case_name}.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    proc = _run_cli("--verify-dns-manifest", str(manifest_path))
    assert proc.returncode != 0, f"Caso DNS negativo {case_name!r} deveria falhar fechado"
    assert "FAIL_CLOSED" in proc.stderr


def test_cli_verify_dns_manifest_rejects_duplicate_json_keys_and_missing_file(
    tmp_path: Path,
) -> None:
    """Chaves JSON duplicadas e arquivos ausentes devem falhar fechado."""
    dup_path = tmp_path / "dup.json"
    dup_path.write_text('{"schema_id": "A", "schema_id": "B"}', encoding="utf-8")
    proc_dup = _run_cli("--verify-dns-manifest", str(dup_path))
    assert proc_dup.returncode != 0
    assert "duplicada" in proc_dup.stderr

    missing_path = tmp_path / "does_not_exist.json"
    proc_missing = _run_cli("--verify-dns-manifest", str(missing_path))
    assert proc_missing.returncode != 0
    assert "ausente" in proc_missing.stderr
