"""Suíte consumidora fail-closed para `tools/scripts/verify_arkhe_linux_contracts.py`.

Valida a execução real do verificador CLI offline sob `python3 -O` (garantindo ausência
de `assert` no caminho de verificação), cobrindo:
- `--self-test` e `--check-locks` sobre a árvore real do repositório (incluindo
  `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`);
- `--verify-boot-rim <path>` em conformidade integral com
  `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, casos positivos
  (`VERIFIED_WITHIN_SCOPE`), trava `SPECIFIED_DRAFT`/`NOT_FROZEN` -> `INDETERMINATE` e
  mutações negativas (chave extra, mutação de SHA-256 no Event Log, downgrade SHA-1,
  `nonce` curto/reutilizado, assinatura de `Quote` adulterada e papel incorreto de `AK`);
- `--verify-dns-manifest <path>`, `--verify-dns-inventory <path>` e
  `--verify-dns-egress <path>` em casos positivos (Draft 2020-12 válido) e negativos
  (campo desconhecido, FQDN cru, `NOT_RUN` com `exit_code`, promoção prematura de
  `VALIDATION_PASS`, chave JSON duplicada e arquivo ausente);
- `--check-locks` negativo em árvore temporária quando falta qualquer uma das travas F0
  obrigatórias (incluindo `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) ou quando uma promoção
  prematura é injetada.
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
from jsonschema import Draft202012Validator
from jsonschema.exceptions import FormatError

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "tools/scripts/verify_arkhe_linux_contracts.py"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"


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
    """Clona os contratos Markdown, os 3 JSONs de estado ARKHE-LINUX e os schemas JSON para um repositório temporário."""
    rel_paths = [
        *VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS.keys(),
        *VERIFIER.ARKHE_LINUX_STATE_JSON_LOCKS.keys(),
        VERIFIER.BOOT_RIM_SCHEMA_REL_PATH,
        VERIFIER.DNS_SCHEMA_REL_PATH,
        *VERIFIER.ADDITIONAL_DNS_SCHEMA_LOCKS.keys(),
        VERIFIER.ASFC_SCHEMA_REL_PATH,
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
    expected_contracts_count = len(VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS)
    assert expected_contracts_count == 15
    assert checks["locks"]["contracts_checked"] == expected_contracts_count
    assert checks["locks"]["state_jsons_checked"] == 3


def test_cli_boot_rim_bundle_conforms_to_official_schema(tmp_path: Path) -> None:
    """Teste consumidor: bundle Boot RIM do CLI passa em ARKHE-LINUX-BOOT-RIM-v0.1.schema.json e trata SPECIFIED_DRAFT/NOT_FROZEN como INDETERMINATE."""
    schema_path = REPO_ROOT / "docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=VERIFIER._build_utc_format_checker())

    # 1. Bundle padrão (FROZEN) tem 0 erros no schema oficial
    frozen_bundle = VERIFIER.build_synthetic_boot_rim_bundle()
    assert list(validator.iter_errors(frozen_bundle)) == []
    assert VERIFIER.evaluate_boot_rim_state(frozen_bundle) == "VERIFIED_WITHIN_SCOPE"

    # 2. Bundle com PCR_PROFILE=SPECIFIED_DRAFT passa no schema oficial e retorna INDETERMINATE
    draft_bundle = VERIFIER.build_synthetic_boot_rim_bundle(
        pcr_profile_status="SPECIFIED_DRAFT",
        tpm_profile_status="FROZEN",
    )
    assert list(validator.iter_errors(draft_bundle)) == []
    assert VERIFIER.evaluate_boot_rim_state(draft_bundle) == "INDETERMINATE"

    draft_path = tmp_path / "boot_rim_specified_draft.json"
    draft_path.write_text(json.dumps(draft_bundle), encoding="utf-8")
    proc_draft = _run_cli("--verify-boot-rim", str(draft_path))
    assert proc_draft.returncode != 0
    assert "estado=INDETERMINATE" in proc_draft.stderr

    # 3. Bundle com TPM_PROFILE=NOT_FROZEN passa no schema oficial e retorna INDETERMINATE
    not_frozen_bundle = VERIFIER.build_synthetic_boot_rim_bundle(
        pcr_profile_status="FROZEN",
        tpm_profile_status="NOT_FROZEN",
    )
    assert list(validator.iter_errors(not_frozen_bundle)) == []
    assert VERIFIER.evaluate_boot_rim_state(not_frozen_bundle) == "INDETERMINATE"

    not_frozen_path = tmp_path / "boot_rim_tpm_not_frozen.json"
    not_frozen_path.write_text(json.dumps(not_frozen_bundle), encoding="utf-8")
    proc_not_frozen = _run_cli("--verify-boot-rim", str(not_frozen_path))
    assert proc_not_frozen.returncode != 0
    assert "estado=INDETERMINATE" in proc_not_frozen.stderr

    # 4. Chave extra (additionalProperties: false) é rejeitada antes do replay
    extra_key_bundle = copy.deepcopy(frozen_bundle)
    extra_key_bundle["unexpected_extra_key"] = True
    extra_path = tmp_path / "boot_rim_extra_key.json"
    extra_path.write_text(json.dumps(extra_key_bundle), encoding="utf-8")
    proc_extra = _run_cli("--verify-boot-rim", str(extra_path))
    assert proc_extra.returncode != 0
    assert "FAIL_CLOSED" in proc_extra.stderr
    assert "payload Boot RIM inválido" in proc_extra.stderr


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
# Casos Negativos — Boot RIM (Mutação SHA-256, Nonce Curto, Replay, AK)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_name", "mutator", "expected_stderr_token"),
    [
        (
            "sha256_event_log_mutation",
            lambda b: b["expected_event_log_entries"][2].__setitem__(
                "digest_sha256", hashlib.sha256(b"mutated-uki-payload").hexdigest()
            ),
            "estado=REJECTED",
        ),
        (
            "sha1_downgrade_rejected_by_schema",
            lambda b: b["evidence"].__setitem__("tpm_hash_bank", "SHA-1"),
            "payload Boot RIM inválido",
        ),
        (
            "short_nonce_under_32_bytes_rejected_by_schema",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "challenge_nonce", "deadbeef"
            ),
            "payload Boot RIM inválido",
        ),
        (
            "tampered_quote_signature",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "quote_signature_hex", "0" * 64
            ),
            "estado=REJECTED",
        ),
        (
            "wrong_ak_key_role_rejected_by_schema",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "ak_key_role", "ARKHE-BOOT-SIGNING-KEY"
            ),
            "payload Boot RIM inválido",
        ),
        (
            "pcr_profile_specified_draft_returns_indeterminate",
            lambda b: (
                b.__setitem__("pcr_profile_status", "SPECIFIED_DRAFT"),
                b["evidence"].__setitem__("boot_integrity_state", "INDETERMINATE"),
            ),
            "estado=INDETERMINATE",
        ),
        (
            "tpm_profile_not_frozen_returns_indeterminate",
            lambda b: (
                b.__setitem__("tpm_profile_status", "NOT_FROZEN"),
                b["evidence"].__setitem__("boot_integrity_state", "INDETERMINATE"),
            ),
            "estado=INDETERMINATE",
        ),
        (
            "pcr_profile_not_specified_returns_indeterminate",
            lambda b: (
                b.__setitem__("pcr_profile_status", "NOT_SPECIFIED"),
                b["evidence"].__setitem__("boot_integrity_state", "INDETERMINATE"),
            ),
            "estado=INDETERMINATE",
        ),
        (
            "unknown_evidence_field_rejected_by_schema",
            lambda b: b["evidence"].__setitem__("extra_evidence_field", True),
            "payload Boot RIM inválido",
        ),
        (
            "sha1_downgrade_rim_rejected_by_schema",
            lambda b: b.__setitem__("hash_bank", "SHA-1"),
            "payload Boot RIM inválido",
        ),
        (
            "tpm_profile_not_frozen_with_verified_state_rejected_by_schema",
            lambda b: b.__setitem__("tpm_profile_status", "NOT_FROZEN"),
            "payload Boot RIM inválido",
        ),
        (
            "pcr_profile_draft_with_verified_state_rejected_by_schema",
            lambda b: b.__setitem__("pcr_profile_status", "SPECIFIED_DRAFT"),
            "payload Boot RIM inválido",
        ),
        (
            "out_of_order_event_log",
            lambda b: b["expected_event_log_entries"][1].__setitem__("sequence_index", 9),
            "estado=REJECTED",
        ),
        (
            "tampered_pcr_composite_digest",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "pcr_composite_digest_sha256", "f" * 64
            ),
            "estado=REJECTED",
        ),
        (
            "cmdline_mismatch",
            lambda b: b["evidence"].__setitem__(
                "kernel_cmdline_effective", "ro quiet init=/bin/sh"
            ),
            "estado=REJECTED",
        ),
        (
            "unverified_ak_cert_chain",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "ak_cert_chain_verified", False
            ),
            "estado=INDETERMINATE",
        ),
        (
            "corrupted_bootloader_chain",
            lambda b: b["evidence"].__setitem__("bootloader_chain_status", "CORRUPTED"),
            "estado=RECOVERY_REQUIRED",
        ),
    ],
)
def test_cli_verify_boot_rim_rejects_negative_mutations(
    tmp_path: Path,
    case_name: str,
    mutator: Any,
    expected_stderr_token: str,
) -> None:
    """Qualquer mutação criptográfica ou estrutural no Boot RIM deve falhar fechado."""
    bundle = copy.deepcopy(VERIFIER.build_synthetic_boot_rim_bundle())
    mutator(bundle)
    bundle_path = tmp_path / f"invalid_boot_rim_{case_name}.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    proc = _run_cli("--verify-boot-rim", str(bundle_path))
    assert proc.returncode != 0, f"Caso negativo {case_name!r} deveria falhar fechado"
    assert expected_stderr_token in proc.stderr


def test_evaluate_boot_rim_state_rejects_replayed_nonce() -> None:
    """Reutilizar o mesmo challenge_nonce em uma segunda avaliação deve retornar REJECTED."""
    bundle = VERIFIER.build_synthetic_boot_rim_bundle()
    consumed: set[str] = set()
    assert (
        VERIFIER.evaluate_boot_rim_state(bundle, consumed_nonces=consumed)
        == "VERIFIED_WITHIN_SCOPE"
    )
    assert VERIFIER.evaluate_boot_rim_state(bundle, consumed_nonces=consumed) == "REJECTED"


# ---------------------------------------------------------------------------
# Casos Negativos — Travas F0 (--check-locks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("contract_rel", "missing_lock"),
    [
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
        (
            Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"),
            "RECOVERY=NOT_IMPLEMENTED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"),
            "UPDATE_PIPELINE=NOT_IMPLEMENTED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"),
            "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"),
            "FENCING != ROLLBACK",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md"),
            "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md"),
            "FENCING != ROLLBACK",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md"),
            "EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md"),
            "WSL_VARIANT_IMAGE=NOT_IMPLEMENTED",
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


def test_cli_check_locks_covers_pcr_profile(tmp_path: Path) -> None:
    """Teste consumidor: remover qualquer trava obrigatória em ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md falha --check-locks."""
    pcr_rel = Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md")
    assert pcr_rel in VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS

    required_pcr_locks = (
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "ATTESTATION=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    )
    for lock_literal in required_pcr_locks:
        fake_repo = _clone_arkhe_linux_contracts(tmp_path / lock_literal.replace("=", "_"))
        target = fake_repo / pcr_rel
        original = target.read_text(encoding="utf-8")
        target.write_text(original.replace(lock_literal, "LOCK_REMOVED"), encoding="utf-8")

        proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
        assert proc.returncode != 0, (
            f"Remoção de {lock_literal} em {pcr_rel.as_posix()} deveria falhar --check-locks"
        )
        assert lock_literal in proc.stderr


def test_cli_check_locks_covers_base_distribution_adr(tmp_path: Path) -> None:
    """Teste consumidor: remover qualquer trava obrigatória em ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md falha --check-locks."""
    adr_rel = Path("docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md")
    assert adr_rel in VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS

    required_adr_locks = (
        "BASE_DISTRIBUTION=PROPOSED",
        "KERNEL_BASELINE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    )
    for lock_literal in required_adr_locks:
        fake_repo = _clone_arkhe_linux_contracts(tmp_path / lock_literal.replace("=", "_"))
        target = fake_repo / adr_rel
        original = target.read_text(encoding="utf-8")
        target.write_text(original.replace(lock_literal, "LOCK_REMOVED"), encoding="utf-8")

        proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
        assert proc.returncode != 0, (
            f"Remoção de {lock_literal} em {adr_rel.as_posix()} deveria falhar --check-locks"
        )
        assert lock_literal in proc.stderr

    # Promoção prematura BASE_DISTRIBUTION=FROZEN também deve falhar fechado
    fake_repo_promo = _clone_arkhe_linux_contracts(tmp_path / "promo_frozen")
    target_promo = fake_repo_promo / adr_rel
    target_promo.write_text(
        target_promo.read_text(encoding="utf-8") + "\nBASE_DISTRIBUTION=FROZEN\n",
        encoding="utf-8",
    )
    proc_promo = _run_cli("--check-locks", "--repo-root", str(fake_repo_promo))
    assert proc_promo.returncode != 0
    assert "BASE_DISTRIBUTION=FROZEN" in proc_promo.stderr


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


def test_cli_check_locks_covers_key_ceremony_and_uki_profile_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor sob python3 -O: mutações de trava ou promoções em KEY-CEREMONY-AND-UKI-PROFILE falham --check-locks."""
    kcu_rel = Path("docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md")
    assert kcu_rel in VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS

    for lock_literal in VERIFIER.ARKHE_LINUX_LOCK_CONTRACTS[kcu_rel]:
        fake_repo = _clone_arkhe_linux_contracts(tmp_path / f"rm_{lock_literal.replace('=', '_')}")
        target = fake_repo / kcu_rel
        original = target.read_text(encoding="utf-8")
        target.write_text(original.replace(lock_literal, "LOCK_REMOVED"), encoding="utf-8")

        proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
        assert proc.returncode != 0, (
            f"Remoção de {lock_literal} em {kcu_rel.as_posix()} deveria falhar --check-locks"
        )
        assert lock_literal in proc.stderr

    for forbidden_token in (
        "KEY_CEREMONY=EXECUTED",
        "TRUST_ANCHORS=SELECTED",
        "UKI_PROFILE=FROZEN",
        "UKI_PROFILE=PROPOSED",
    ):
        fake_repo = _clone_arkhe_linux_contracts(
            tmp_path / f"forb_{forbidden_token.replace('=', '_')}"
        )
        target = fake_repo / kcu_rel
        target.write_text(
            target.read_text(encoding="utf-8") + f"\n{forbidden_token}\n",
            encoding="utf-8",
        )

        proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
        assert proc.returncode != 0, (
            f"Injeção de {forbidden_token} em {kcu_rel.as_posix()} deveria falhar --check-locks"
        )
        assert forbidden_token in proc.stderr


@pytest.mark.parametrize(
    ("json_rel", "locks_field", "lock_key", "mutated_value"),
    [
        (
            Path("docs/contracts/arkhe-linux-baseline-status-v0.1.json"),
            "lock_states",
            "IMPLEMENTATION",
            "AUTHORIZED",
        ),
        (
            Path("docs/contracts/arkhe-linux-baseline-status-v0.1.json"),
            "lock_states",
            "FREEZE",
            "AUTHORIZED",
        ),
        (
            Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json"),
            "mandatory_locks",
            "UKI_PROFILE",
            "PROPOSED",
        ),
        (
            Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json"),
            "mandatory_locks",
            "UKI_PROFILE",
            "FROZEN",
        ),
        (
            Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json"),
            "mandatory_locks",
            "KEY_CEREMONY",
            "EXECUTED",
        ),
        (
            Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json"),
            "mandatory_locks",
            "TRUST_ANCHORS",
            "SELECTED",
        ),
        (
            Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json"),
            "epistemic_and_integration_locks",
            "ARKHE_GOVERNANCE",
            "IMPLEMENTED",
        ),
        (
            Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json"),
            "epistemic_and_integration_locks",
            "AGI_RUNTIME",
            "INTEGRATED",
        ),
        (
            Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json"),
            "epistemic_and_integration_locks",
            "fail_closed_default",
            False,
        ),
    ],
)
def test_cli_check_locks_fails_on_state_json_lock_mutations_under_python_O(
    tmp_path: Path,
    json_rel: Path,
    locks_field: str,
    lock_key: str,
    mutated_value: Any,
) -> None:
    """Teste consumidor sob python3 -O: mutar ou remover travas nos 3 JSONs de estado falha --check-locks."""
    # 1. Mutação de valor da trava
    fake_repo_mut = _clone_arkhe_linux_contracts(tmp_path / "mutated")
    target_mut = fake_repo_mut / json_rel
    data_mut = json.loads(target_mut.read_text(encoding="utf-8"))
    data_mut[locks_field][lock_key] = mutated_value
    target_mut.write_text(json.dumps(data_mut, indent=2), encoding="utf-8")

    proc_mut = _run_cli("--check-locks", "--repo-root", str(fake_repo_mut))
    assert proc_mut.returncode != 0, (
        f"Mutação {locks_field}.{lock_key}={mutated_value!r} em {json_rel.as_posix()} "
        "deveria falhar --check-locks"
    )
    assert lock_key in proc_mut.stderr

    # 2. Remoção da chave de trava
    fake_repo_del = _clone_arkhe_linux_contracts(tmp_path / "deleted")
    target_del = fake_repo_del / json_rel
    data_del = json.loads(target_del.read_text(encoding="utf-8"))
    del data_del[locks_field][lock_key]
    target_del.write_text(json.dumps(data_del, indent=2), encoding="utf-8")

    proc_del = _run_cli("--check-locks", "--repo-root", str(fake_repo_del))
    assert proc_del.returncode != 0, (
        f"Remoção de {locks_field}.{lock_key} em {json_rel.as_posix()} deveria falhar --check-locks"
    )
    assert lock_key in proc_del.stderr


def test_cli_check_locks_enforces_asfc_readonly_binding_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor sob python3 -O: mutações no vínculo ASFC-v0.1 ou em suas travas falham --check-locks."""
    # 1. Mutar fencing_is_rollback=True na ponte JSON falha --check-locks
    repo_fencing = _clone_arkhe_linux_contracts(tmp_path / "asfc_fencing")
    bridge_path = repo_fencing / VERIFIER.GOVERNANCE_MAC_BRIDGE_REL_PATH
    bridge_data = json.loads(bridge_path.read_text(encoding="utf-8"))
    bridge_data["asfc_v01_readonly_binding"]["execution_fence_rules"]["fencing_is_rollback"] = True
    bridge_path.write_text(json.dumps(bridge_data, indent=2), encoding="utf-8")
    proc_fencing = _run_cli("--check-locks", "--repo-root", str(repo_fencing))
    assert proc_fencing.returncode != 0
    assert "fencing_is_rollback" in proc_fencing.stderr

    # 2. Mutar unknown_effect_rule na ponte JSON falha --check-locks
    repo_unknown = _clone_arkhe_linux_contracts(tmp_path / "asfc_unknown")
    bridge_unknown_path = repo_unknown / VERIFIER.GOVERNANCE_MAC_BRIDGE_REL_PATH
    bridge_unknown = json.loads(bridge_unknown_path.read_text(encoding="utf-8"))
    bridge_unknown["asfc_v01_readonly_binding"]["effect_reconciliation_rules"][
        "unknown_effect_rule"
    ] = "EFFECT_STATE_UNKNOWN => PROCEED"
    bridge_unknown_path.write_text(json.dumps(bridge_unknown, indent=2), encoding="utf-8")
    proc_unknown = _run_cli("--check-locks", "--repo-root", str(repo_unknown))
    assert proc_unknown.returncode != 0
    assert "unknown_effect_rule" in proc_unknown.stderr

    # 3. Mutar epistemic_locks no schema ASFC-v0.1 falha --check-locks
    repo_schema = _clone_arkhe_linux_contracts(tmp_path / "asfc_schema_lock")
    asfc_path = repo_schema / VERIFIER.ASFC_SCHEMA_REL_PATH
    asfc_data = json.loads(asfc_path.read_text(encoding="utf-8"))
    asfc_data["x-arkhe-contract"]["epistemic_locks"]["CROSS_CONTRACT_SEMANTIC_CONSISTENCY"] = (
        "ESTABLISHED"
    )
    asfc_path.write_text(json.dumps(asfc_data, indent=2), encoding="utf-8")
    proc_schema = _run_cli("--check-locks", "--repo-root", str(repo_schema))
    assert proc_schema.returncode != 0
    assert "CROSS_CONTRACT_SEMANTIC_CONSISTENCY" in proc_schema.stderr

    # 4. Injetar promoção prematura ASFC no contrato Update/Recovery falha --check-locks
    repo_promo = _clone_arkhe_linux_contracts(tmp_path / "asfc_promo")
    upd_path = repo_promo / "docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"
    upd_path.write_text(
        upd_path.read_text(encoding="utf-8")
        + "\nCROSS_CONTRACT_SEMANTIC_CONSISTENCY=ESTABLISHED\n",
        encoding="utf-8",
    )
    proc_promo = _run_cli("--check-locks", "--repo-root", str(repo_promo))
    assert proc_promo.returncode != 0
    assert "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=ESTABLISHED" in proc_promo.stderr

    # 5. Injetar chave legada/duplicada asfc_authority_serialization_and_fencing na ponte JSON falha --check-locks
    repo_legacy = _clone_arkhe_linux_contracts(tmp_path / "asfc_legacy_key")
    bridge_legacy_path = repo_legacy / VERIFIER.GOVERNANCE_MAC_BRIDGE_REL_PATH
    bridge_legacy = json.loads(bridge_legacy_path.read_text(encoding="utf-8"))
    bridge_legacy["asfc_authority_serialization_and_fencing"] = {
        "short_id": "ASFC-v0.1",
        "access_mode": "READ_ONLY",
    }
    bridge_legacy_path.write_text(json.dumps(bridge_legacy, indent=2), encoding="utf-8")
    proc_legacy = _run_cli("--check-locks", "--repo-root", str(repo_legacy))
    assert proc_legacy.returncode != 0
    assert "asfc_authority_serialization_and_fencing" in proc_legacy.stderr

    # 6. Mutar bound_selinux_domains em asfc_v01_readonly_binding falha --check-locks
    repo_domains = _clone_arkhe_linux_contracts(tmp_path / "asfc_domains")
    bridge_domains_path = repo_domains / VERIFIER.GOVERNANCE_MAC_BRIDGE_REL_PATH
    bridge_domains = json.loads(bridge_domains_path.read_text(encoding="utf-8"))
    bridge_domains["asfc_v01_readonly_binding"]["bound_selinux_domains"].pop()
    bridge_domains_path.write_text(json.dumps(bridge_domains, indent=2), encoding="utf-8")
    proc_domains = _run_cli("--check-locks", "--repo-root", str(repo_domains))
    assert proc_domains.returncode != 0
    assert "bound_selinux_domains" in proc_domains.stderr

    # 7. Mutar arkhe_linux_bound_invariants em asfc_v01_readonly_binding falha --check-locks
    repo_invs = _clone_arkhe_linux_contracts(tmp_path / "asfc_invs")
    bridge_invs_path = repo_invs / VERIFIER.GOVERNANCE_MAC_BRIDGE_REL_PATH
    bridge_invs = json.loads(bridge_invs_path.read_text(encoding="utf-8"))
    bridge_invs["asfc_v01_readonly_binding"]["arkhe_linux_bound_invariants"].pop()
    bridge_invs_path.write_text(json.dumps(bridge_invs, indent=2), encoding="utf-8")
    proc_invs = _run_cli("--check-locks", "--repo-root", str(repo_invs))
    assert proc_invs.returncode != 0
    assert "arkhe_linux_bound_invariants" in proc_invs.stderr


@pytest.mark.parametrize(
    ("case_name", "mutator", "expected_stderr_token"),
    [
        (
            "remove_parallel_asfc_block",
            lambda b: b.pop("asfc_authority_serialization_and_fencing"),
            "asfc_authority_serialization_and_fencing",
        ),
        (
            "parallel_fencing_is_rollback_true",
            lambda b: b["asfc_authority_serialization_and_fencing"]["execution_fence"].__setitem__(
                "fencing_is_rollback", True
            ),
            "execution_fence",
        ),
        (
            "parallel_accepts_snapshot_only",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "accepted_revocation_models"
            ].append("SNAPSHOT_ONLY"),
            "accepted_revocation_models",
        ),
        (
            "parallel_epistemic_lock_promoted",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "upstream_epistemic_locks"
            ].__setitem__("IMPLEMENTATION", "AUTHORIZED"),
            "upstream_epistemic_locks",
        ),
        (
            "parallel_automatic_retry_enabled",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "effect_reconciliation"
            ].__setitem__("automatic_retry_allowed_on_unknown", True),
            "automatic_retry_allowed_on_unknown",
        ),
        (
            "parallel_unknown_disposition_weakened",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "effect_reconciliation"
            ].__setitem__("unknown_effect_disposition", "PROCEED"),
            "unknown_effect_disposition",
        ),
        (
            "parallel_schema_path_diverged",
            lambda b: b["asfc_authority_serialization_and_fencing"].__setitem__(
                "schema_path", "docs/contracts/OTHER.schema.json"
            ),
            "schema_path",
        ),
        (
            "parallel_invariants_prefix_mismatch",
            lambda b: b["asfc_authority_serialization_and_fencing"]["asfc_invariants"].__setitem__(
                0, "ASFC-I99-INVALID"
            ),
            "asfc_invariants",
        ),
    ],
)
def test_cli_check_locks_enforces_asfc_dual_blocks_equivalence_under_python_O(
    tmp_path: Path,
    case_name: str,
    mutator: Any,
    expected_stderr_token: str,
) -> None:
    """Teste consumidor sob python3 -O: qualquer remoção ou deriva entre os dois blocos ASFC-v0.1 falha --check-locks."""
    fake_repo = _clone_arkhe_linux_contracts(tmp_path / case_name)
    bridge_path = fake_repo / VERIFIER.GOVERNANCE_MAC_BRIDGE_REL_PATH
    bridge_data = json.loads(bridge_path.read_text(encoding="utf-8"))
    mutator(bridge_data)
    bridge_path.write_text(json.dumps(bridge_data, indent=2), encoding="utf-8")

    proc = _run_cli("--check-locks", "--repo-root", str(fake_repo))
    assert proc.returncode != 0, (
        f"Deriva ASFC-v0.1 ({case_name}) deveria falhar --check-locks em modo fail-closed"
    )
    assert expected_stderr_token in proc.stderr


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


def test_cli_verify_dns_inventory_and_egress_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor: --verify-dns-inventory e --verify-dns-egress aceitam válidos e rejeitam FQDN cru, chave extra e chave JSON duplicada."""
    # 1. Inventário de rede do host DNS: positivo
    valid_inv = VERIFIER.build_synthetic_valid_dns_inventory()
    inv_path = tmp_path / "valid_dns_inventory.json"
    inv_path.write_text(json.dumps(valid_inv), encoding="utf-8")
    proc_inv_ok = _run_cli("--verify-dns-inventory", str(inv_path), "--json")
    assert proc_inv_ok.returncode == 0, f"stderr={proc_inv_ok.stderr}\nstdout={proc_inv_ok.stdout}"
    inv_report = json.loads(proc_inv_ok.stdout)
    assert inv_report["status"] == "PASS"
    assert inv_report["results"][0]["check"] == "dns_inventory"
    assert inv_report["results"][0]["schema_id"] == "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA"

    # 2. Inventário de rede do host DNS: negativos (FQDN cru, chave extra, chave JSON duplicada)
    inv_fqdn = copy.deepcopy(valid_inv)
    inv_fqdn["vpns"][0]["split_dns_zones_hashed"].append("secret.corp.internal")
    inv_fqdn_path = tmp_path / "invalid_dns_inventory_fqdn.json"
    inv_fqdn_path.write_text(json.dumps(inv_fqdn), encoding="utf-8")
    proc_inv_fqdn = _run_cli("--verify-dns-inventory", str(inv_fqdn_path))
    assert proc_inv_fqdn.returncode != 0
    assert "FAIL_CLOSED" in proc_inv_fqdn.stderr

    inv_extra = copy.deepcopy(valid_inv)
    inv_extra["extra_unknown_field"] = True
    inv_extra_path = tmp_path / "invalid_dns_inventory_extra.json"
    inv_extra_path.write_text(json.dumps(inv_extra), encoding="utf-8")
    proc_inv_extra = _run_cli("--verify-dns-inventory", str(inv_extra_path))
    assert proc_inv_extra.returncode != 0
    assert "FAIL_CLOSED" in proc_inv_extra.stderr

    inv_dup_path = tmp_path / "invalid_dns_inventory_dup.json"
    inv_dup_path.write_text('{"schema_id": "A", "schema_id": "B"}', encoding="utf-8")
    proc_inv_dup = _run_cli("--verify-dns-inventory", str(inv_dup_path))
    assert proc_inv_dup.returncode != 0
    assert "duplicada" in proc_inv_dup.stderr

    # 3. Proposta de política de egresso DNS: positivo
    valid_egress = VERIFIER.build_synthetic_valid_dns_egress()
    egress_path = tmp_path / "valid_dns_egress.json"
    egress_path.write_text(json.dumps(valid_egress), encoding="utf-8")
    proc_eg_ok = _run_cli("--verify-dns-egress", str(egress_path), "--json")
    assert proc_eg_ok.returncode == 0, f"stderr={proc_eg_ok.stderr}\nstdout={proc_eg_ok.stdout}"
    eg_report = json.loads(proc_eg_ok.stdout)
    assert eg_report["status"] == "PASS"
    assert eg_report["results"][0]["check"] == "dns_egress"
    assert eg_report["results"][0]["schema_id"] == "ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL"

    # 4. Proposta de política de egresso DNS: negativos (FQDN cru, chave extra, chave JSON duplicada)
    eg_fqdn = copy.deepcopy(valid_egress)
    eg_fqdn["inventory_domains"]["upstreams"].append("dns.example.com")
    eg_fqdn_path = tmp_path / "invalid_dns_egress_fqdn.json"
    eg_fqdn_path.write_text(json.dumps(eg_fqdn), encoding="utf-8")
    proc_eg_fqdn = _run_cli("--verify-dns-egress", str(eg_fqdn_path))
    assert proc_eg_fqdn.returncode != 0
    assert "FAIL_CLOSED" in proc_eg_fqdn.stderr

    eg_extra = copy.deepcopy(valid_egress)
    eg_extra["extra_unknown_field"] = True
    eg_extra_path = tmp_path / "invalid_dns_egress_extra.json"
    eg_extra_path.write_text(json.dumps(eg_extra), encoding="utf-8")
    proc_eg_extra = _run_cli("--verify-dns-egress", str(eg_extra_path))
    assert proc_eg_extra.returncode != 0
    assert "FAIL_CLOSED" in proc_eg_extra.stderr

    eg_dup_path = tmp_path / "invalid_dns_egress_dup.json"
    eg_dup_path.write_text('{"policy_id": "A", "policy_id": "B"}', encoding="utf-8")
    proc_eg_dup = _run_cli("--verify-dns-egress", str(eg_dup_path))
    assert proc_eg_dup.returncode != 0
    assert "duplicada" in proc_eg_dup.stderr


# ---------------------------------------------------------------------------
# Casos Negativos — Âncoras Estritas (\A...\Z + fullmatch) contra '\n' final
# ---------------------------------------------------------------------------


def test_is_valid_sha256_hex_rejects_trailing_newline() -> None:
    """`_is_valid_sha256_hex` deve rejeitar digest SHA-256 com '\\n' ou '\\r\\n' final."""
    valid_digest = "a" * 64
    assert VERIFIER._is_valid_sha256_hex(valid_digest) is True
    assert VERIFIER._is_valid_sha256_hex(f"{valid_digest}\n") is False
    assert VERIFIER._is_valid_sha256_hex(f"{valid_digest}\r\n") is False
    assert VERIFIER._is_valid_sha256_hex(f"\n{valid_digest}") is False


def test_normalize_expected_pcr_digests_rejects_trailing_newline() -> None:
    """`_normalize_expected_pcr_digests` deve rejeitar chaves PCR e digests com '\\n' final."""
    valid_digest = "a" * 64
    assert VERIFIER._normalize_expected_pcr_digests({"0": valid_digest, "7": "b" * 64}) == {
        0: valid_digest,
        7: "b" * 64,
    }
    assert VERIFIER._normalize_expected_pcr_digests({"0\n": valid_digest}) is None
    assert VERIFIER._normalize_expected_pcr_digests({"7\n": valid_digest}) is None
    assert VERIFIER._normalize_expected_pcr_digests({"0": f"{valid_digest}\n"}) is None


def test_utc_format_checker_rejects_trailing_newline() -> None:
    """`_build_utc_format_checker` deve rejeitar timestamps UTC ISO-8601 com '\\n' final."""
    checker = VERIFIER._build_utc_format_checker()
    checker.check("2026-01-01T00:00:00Z", "date-time")
    checker.check("2026-01-01T00:00:00.123456Z", "date-time")

    with pytest.raises(FormatError):
        checker.check("2026-01-01T00:00:00Z\n", "date-time")

    with pytest.raises(FormatError):
        checker.check("2026-01-01T00:00:00.123456Z\n", "date-time")


# ---------------------------------------------------------------------------
# Casos Negativos — Smuggling por Quebra de Linha (\n / \r) em Boot RIM e DNS
# ---------------------------------------------------------------------------


def test_verify_boot_rim_rejects_trailing_newline_smuggling(tmp_path: Path) -> None:
    """Boot RIM deve retornar REJECTED (e exit != 0 sob python3 -O) para \\n/\\r em chaves, digests ou strings."""
    base_bundle = VERIFIER.build_synthetic_boot_rim_bundle()

    # Helpers de regex devem rejeitar \n e \r finais (âncoras \A...\Z + fullmatch)
    assert not VERIFIER._is_valid_sha256_hex(("a" * 64) + "\n")
    assert not VERIFIER._is_valid_sha256_hex(("a" * 64) + "\r")
    assert VERIFIER._normalize_expected_pcr_digests({"0\n": "a" * 64}) is None
    assert VERIFIER._normalize_expected_pcr_digests({"0\r": "a" * 64}) is None
    assert VERIFIER._normalize_expected_pcr_digests({"0": ("a" * 64) + "\n"}) is None

    def _mutate_pcr_key_newline(bundle: dict[str, Any]) -> None:
        bundle["expected_pcr_digests"]["0\n"] = bundle["expected_pcr_digests"].pop("0")

    def _mutate_pcr_digest_newline(bundle: dict[str, Any]) -> None:
        bundle["expected_pcr_digests"]["0"] += "\n"

    def _mutate_event_digest_newline(bundle: dict[str, Any]) -> None:
        bundle["expected_event_log_entries"][0]["digest_sha256"] += "\n"

    def _mutate_rim_id_newline(bundle: dict[str, Any]) -> None:
        bundle["rim_id"] += "\n"

    def _mutate_rim_id_cr(bundle: dict[str, Any]) -> None:
        bundle["rim_id"] += "\r"

    cases = [
        ("pcr_key_newline", _mutate_pcr_key_newline),
        ("pcr_digest_newline", _mutate_pcr_digest_newline),
        ("event_digest_newline", _mutate_event_digest_newline),
        ("rim_id_newline", _mutate_rim_id_newline),
        ("rim_id_cr", _mutate_rim_id_cr),
    ]
    for case_name, mutator in cases:
        bundle = copy.deepcopy(base_bundle)
        mutator(bundle)

        assert VERIFIER.evaluate_boot_rim_state(bundle) == "REJECTED", (
            f"evaluate_boot_rim_state deveria retornar REJECTED para {case_name!r}"
        )

        bundle_path = tmp_path / f"boot_rim_newline_{case_name}.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

        with pytest.raises(VERIFIER.VerificationError, match="REJECTED"):
            VERIFIER.verify_boot_rim_file(bundle_path, repo_root=REPO_ROOT)

        proc = _run_cli("--verify-boot-rim", str(bundle_path))
        assert proc.returncode != 0, f"CLI --verify-boot-rim deveria falhar para {case_name!r}"
        assert "REJECTED" in proc.stderr, f"stderr inesperado para {case_name!r}: {proc.stderr}"

        proc_json = _run_cli("--verify-boot-rim", str(bundle_path), "--json")
        assert proc_json.returncode != 0
        report = json.loads(proc_json.stdout)
        assert report["status"] == "FAIL"
        assert "REJECTED" in report["error"]


def test_verify_dns_validators_reject_trailing_newline_smuggling(tmp_path: Path) -> None:
    """Os 3 validadores DNS Draft 2020-12 devem retornar FAIL (exit != 0) para \\n/\\r em qualquer campo."""
    manifest_cases = [
        (
            "provenance_image_sha256_nl",
            lambda m: m["provenance"].__setitem__(
                "image_sha256", m["provenance"]["image_sha256"] + "\n"
            ),
        ),
        (
            "tests_0_started_at_nl",
            lambda m: m["tests"][0].__setitem__("started_at", m["tests"][0]["started_at"] + "\n"),
        ),
        (
            "tests_0_evidence_0_sha256_nl",
            lambda m: m["tests"][0]["evidence"][0].__setitem__(
                "sha256", m["tests"][0]["evidence"][0]["sha256"] + "\n"
            ),
        ),
        (
            "tests_0_started_at_cr",
            lambda m: m["tests"][0].__setitem__("started_at", m["tests"][0]["started_at"] + "\r"),
        ),
    ]
    for case_name, mutator in manifest_cases:
        payload = copy.deepcopy(VERIFIER.build_synthetic_valid_dns_manifest())
        mutator(payload)
        path = tmp_path / f"dns_manifest_{case_name}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(VERIFIER.VerificationError, match="FAIL_CLOSED"):
            VERIFIER.verify_dns_manifest_file(path, repo_root=REPO_ROOT)

        proc = _run_cli("--verify-dns-manifest", str(path), "--json")
        assert proc.returncode != 0, f"--verify-dns-manifest deveria falhar para {case_name!r}"
        report = json.loads(proc.stdout)
        assert report["status"] == "FAIL"

    inventory_cases = [
        (
            "capture_id_nl",
            lambda inv: inv["capture"].__setitem__(
                "capture_id", inv["capture"]["capture_id"] + "\n"
            ),
        ),
        (
            "capture_payload_sha256_nl",
            lambda inv: inv["capture"].__setitem__(
                "payload_sha256", inv["capture"]["payload_sha256"] + "\n"
            ),
        ),
        (
            "capture_id_cr",
            lambda inv: inv["capture"].__setitem__(
                "capture_id", inv["capture"]["capture_id"] + "\r"
            ),
        ),
    ]
    for case_name, mutator in inventory_cases:
        payload = copy.deepcopy(VERIFIER.build_synthetic_valid_dns_inventory())
        mutator(payload)
        path = tmp_path / f"dns_inventory_{case_name}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(VERIFIER.VerificationError, match="FAIL_CLOSED"):
            VERIFIER.verify_dns_inventory_file(path, repo_root=REPO_ROOT)

        proc = _run_cli("--verify-dns-inventory", str(path), "--json")
        assert proc.returncode != 0, f"--verify-dns-inventory deveria falhar para {case_name!r}"
        report = json.loads(proc.stdout)
        assert report["status"] == "FAIL"

    egress_cases = [
        (
            "authority_mutated_by_nl",
            lambda eg: eg["authority"].__setitem__(
                "mutated_by", eg["authority"]["mutated_by"] + "\n"
            ),
        ),
        (
            "authority_mutated_by_cr",
            lambda eg: eg["authority"].__setitem__(
                "mutated_by", eg["authority"]["mutated_by"] + "\r"
            ),
        ),
    ]
    for case_name, mutator in egress_cases:
        payload = copy.deepcopy(VERIFIER.build_synthetic_valid_dns_egress())
        mutator(payload)
        path = tmp_path / f"dns_egress_{case_name}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(VERIFIER.VerificationError, match="FAIL_CLOSED"):
            VERIFIER.verify_dns_egress_file(path, repo_root=REPO_ROOT)

        proc = _run_cli("--verify-dns-egress", str(path), "--json")
        assert proc.returncode != 0, f"--verify-dns-egress deveria falhar para {case_name!r}"
        report = json.loads(proc.stdout)
        assert report["status"] == "FAIL"
