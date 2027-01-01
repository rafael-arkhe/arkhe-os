"""Suíte de testes fail-closed para `scripts/verify_aos_homologation_package.py`.

Valida o verificador CLI determinístico offline de `AOS-HOMOLOGATION-PACKAGE-v0.1`:
- `--check-schema`, `--self-test` e `--report` (inclusive via subprocesso `python3 -O`);
- preservação das travas `HOMOLOGATION = NOT_ESTABLISHED` e `FREEZE = NOT_AUTHORIZED`;
- rejeição fail-closed de auto-atestação (`SELF_ATTESTATION_DETECTED`), ausência/formato
  inválido de `evidence_sha256`, adulteração das travas `PREF/PEI`, inconsistência entre
  `report_verdict` e `violation_codes`, cobertura incompleta de `AOS-AC01..AC20` e `G0..G12`,
  `FREEZE_AUTHORIZED` sem homologação, campo desconhecido, JSON estrito e schema ausente ou
  adulterado;
- guarda de integração obrigatória em `.github/workflows/contracts-guard.yml`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_aos_homologation_package as verifier  # noqa: E402

SCRIPT_PATH = REPO_ROOT / "scripts/verify_aos_homologation_package.py"
SCHEMA_PATH = REPO_ROOT / verifier.DEFAULT_SCHEMA_REL
POST_G0_FIXTURES_PATH = REPO_ROOT / verifier.DEFAULT_POST_G0_FIXTURES_REL
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/contracts-guard.yml"


def _load_canonical_schema() -> tuple[dict[str, Any], str]:
    return verifier.load_strict_json_file(SCHEMA_PATH)


def _violation_codes(report: verifier.VerificationReport) -> set[str]:
    return {v.code for v in report.violations}


def _run_cli_optimized(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", str(SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_canonical_schema_passes_and_preserves_epistemic_locks() -> None:
    report = verifier.verify_schema_file(SCHEMA_PATH)
    assert report.passed is True
    assert report.status == "VERIFIED_SCHEMA"
    assert report.violations == ()
    payload = report.to_dict()
    assert payload["contract_id"] == verifier.CONTRACT_ID
    assert payload["package_id"] == verifier.PACKAGE_ID
    assert payload["substrate"] == verifier.CANONICAL_SUBSTRATE
    assert payload["pref_pei_epistemic_lock"] == verifier.PREF_PEI_DISCLAIMER
    assert verifier.EXPECTED_X_AOS_SCALARS["homologation_status"] == "NOT_ESTABLISHED"
    assert verifier.EXPECTED_X_AOS_SCALARS["freeze_status"] == "FREEZE_NOT_AUTHORIZED"
    assert (
        verifier.EXPECTED_X_AOS_SCALARS["g12_independent_verifier_rule"]
        == verifier.G12_IDENTITY_RULE
    )


def test_self_test_cli_under_python_optimized_is_deterministic() -> None:
    run1 = _run_cli_optimized("--self-test", "--json")
    run2 = _run_cli_optimized("--self-test", "--json")
    assert run1.returncode == 0, run1.stderr
    assert run2.returncode == 0, run2.stderr
    assert run1.stdout == run2.stdout

    payload = json.loads(run1.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SELF_TEST"
    assert payload["mode"] == "self_test"
    assert payload["pref_pei_epistemic_lock"] == verifier.PREF_PEI_DISCLAIMER
    assert payload["self_test_summary"]["schema_verified"] is True
    assert payload["self_test_summary"]["cases_failed"] == 0
    assert payload["self_test_summary"]["cases_total"] >= 21
    assert (
        payload["self_test_summary"]["cases_passed"] == payload["self_test_summary"]["cases_total"]
    )


def test_check_schema_cli_under_python_optimized() -> None:
    proc = _run_cli_optimized("--check-schema", "--json")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SCHEMA"
    assert payload["mode"] == "schema_only"
    assert payload["schema_sha256"].startswith("sha256:")


def test_report_cli_accepts_valid_reports_and_rejects_tampered_under_python_o(
    tmp_path: Path,
) -> None:
    draft_path = tmp_path / "draft_report.json"
    draft_path.write_text(
        json.dumps(verifier.build_self_test_report_fixture(verified=False), indent=2),
        encoding="utf-8",
    )
    proc_draft = _run_cli_optimized("--report", str(draft_path), "--json")
    assert proc_draft.returncode == 0, proc_draft.stderr
    draft_payload = json.loads(proc_draft.stdout)
    assert draft_payload["passed"] is True
    assert draft_payload["status"] == "VERIFIED_REPORT"
    assert draft_payload["report_summary"]["report_verdict"] == "DRAFT_NOT_ESTABLISHED"

    verified_path = tmp_path / "verified_report.json"
    verified_path.write_text(
        json.dumps(verifier.build_self_test_report_fixture(verified=True), indent=2),
        encoding="utf-8",
    )
    proc_verified = _run_cli_optimized("--report", str(verified_path), "--json")
    assert proc_verified.returncode == 0, proc_verified.stderr
    verified_payload = json.loads(proc_verified.stdout)
    assert verified_payload["passed"] is True
    assert verified_payload["report_summary"]["criteria_count"] == 20
    assert verified_payload["report_summary"]["gates_count"] == 13

    tampered = verifier.build_self_test_report_fixture(verified=True)
    tampered["independent_verification"]["verifier_identity"] = tampered[
        "independent_verification"
    ]["executor_identity"]
    tampered_path = tmp_path / "self_attestation_report.json"
    tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    proc_tampered = _run_cli_optimized("--report", str(tampered_path), "--json")
    assert proc_tampered.returncode == 1
    tampered_payload = json.loads(proc_tampered.stdout)
    assert tampered_payload["passed"] is False
    assert tampered_payload["status"] == "REJECTED_FAIL_CLOSED"
    codes = {item["code"] for item in tampered_payload["violations"]}
    assert "SELF_ATTESTATION_DETECTED" in codes


@pytest.mark.parametrize(
    ("verifier_identity",),
    [
        ("aos-executor-ci-runner-01",),
        ("  AOS-EXECUTOR-CI-RUNNER-01  ",),
    ],
)
def test_rejects_self_attestation_fail_closed(verifier_identity: str) -> None:
    schema, schema_sha = _load_canonical_schema()
    envelope = verifier.build_self_test_report_fixture(verified=True)
    envelope["independent_verification"]["verifier_identity"] = verifier_identity
    report = verifier.verify_homologation_report(
        schema,
        envelope,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert report.passed is False
    assert report.status == "REJECTED_FAIL_CLOSED"
    assert "SELF_ATTESTATION_DETECTED" in _violation_codes(report)


@pytest.mark.parametrize(
    ("bad_digest",),
    [
        (None,),
        ("",),
        ("sha256:1234",),
        ("sha256:" + "A" * 64,),
        ("md5:" + "0" * 64,),
    ],
)
def test_blocks_ac_promotion_without_canonical_sha256(bad_digest: Any) -> None:
    schema, schema_sha = _load_canonical_schema()
    envelope = verifier.build_self_test_report_fixture(verified=True)
    envelope["acceptance_criteria_results"][3]["evidence_sha256"] = bad_digest
    report = verifier.verify_homologation_report(
        schema,
        envelope,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert report.passed is False
    assert "MISSING_EVIDENCE_SHA256" in _violation_codes(report)


def test_rejects_pref_pei_tampering() -> None:
    schema, schema_sha = _load_canonical_schema()

    for field, bad_value in (
        ("pref_pei_is_cryptographic_proof", True),
        ("pref_pei_is_formal_non_leakage_guarantee", True),
        ("pref_pei_disclaimer", "PREF/PEI garante não-vazamento"),
    ):
        envelope = verifier.build_self_test_report_fixture(verified=False)
        envelope["epistemic_boundaries"][field] = bad_value
        report = verifier.verify_homologation_report(
            schema,
            envelope,
            schema_path=str(SCHEMA_PATH),
            schema_sha256=schema_sha,
        )
        assert report.passed is False
        assert "PREF_PEI_OVERCLAIM_FORBIDDEN" in _violation_codes(report)


def test_enforces_verdict_violation_codes_and_full_ac_gate_coverage() -> None:
    schema, schema_sha = _load_canonical_schema()

    rejected_empty = verifier.build_self_test_report_fixture(verified=False)
    rejected_empty["report_verdict"] = "REJECTED_FAIL_CLOSED"
    rejected_empty["violation_codes"] = []
    rep_empty = verifier.verify_homologation_report(
        schema,
        rejected_empty,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_empty.passed is False
    assert "VIOLATION_CODES_INVALID" in _violation_codes(rep_empty)

    dup_ac = verifier.build_self_test_report_fixture(verified=False)
    dup_ac["acceptance_criteria_results"][19]["criterion_id"] = "AOS-AC01"
    rep_ac = verifier.verify_homologation_report(
        schema,
        dup_ac,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_ac.passed is False
    assert "INCOMPLETE_CRITERIA_COVERAGE" in _violation_codes(rep_ac)

    dup_gate = verifier.build_self_test_report_fixture(verified=False)
    dup_gate["gate_evaluations"][12]["gate_id"] = "G0"
    rep_gate = verifier.verify_homologation_report(
        schema,
        dup_gate,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_gate.passed is False
    assert "INCOMPLETE_GATE_COVERAGE" in _violation_codes(rep_gate)


def test_rejects_unknown_fields_and_strict_json_violations(tmp_path: Path) -> None:
    schema, schema_sha = _load_canonical_schema()

    extra_root = verifier.build_self_test_report_fixture(verified=False)
    extra_root["unexpected_field"] = "forged"
    rep_root = verifier.verify_homologation_report(
        schema,
        extra_root,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_root.passed is False
    assert "UNKNOWN_FIELD_REJECTED" in _violation_codes(rep_root)

    dup_json = tmp_path / "dup_keys.json"
    dup_json.write_text('{"report_id": "a", "report_id": "b"}', encoding="utf-8")
    proc_dup = _run_cli_optimized("--report", str(dup_json), "--json")
    assert proc_dup.returncode == 1
    assert json.loads(proc_dup.stdout)["passed"] is False

    nan_json = tmp_path / "nan.json"
    nan_json.write_text('{"report_id": NaN}', encoding="utf-8")
    proc_nan = _run_cli_optimized("--report", str(nan_json), "--json")
    assert proc_nan.returncode == 1
    assert json.loads(proc_nan.stdout)["passed"] is False


def test_fails_closed_when_schema_is_missing_or_tampered(tmp_path: Path) -> None:
    missing_schema = tmp_path / "nonexistent.schema.json"
    proc_missing = _run_cli_optimized("--schema", str(missing_schema), "--check-schema", "--json")
    assert proc_missing.returncode == 1
    assert json.loads(proc_missing.stdout)["passed"] is False

    schema, _ = _load_canonical_schema()

    open_schema = copy.deepcopy(schema)
    open_schema["properties"]["epistemic_boundaries"]["additionalProperties"] = True
    open_schema_path = tmp_path / "open.schema.json"
    open_schema_path.write_text(json.dumps(open_schema, indent=2), encoding="utf-8")
    proc_open = _run_cli_optimized("--schema", str(open_schema_path), "--check-schema", "--json")
    assert proc_open.returncode == 1
    open_codes = {item["code"] for item in json.loads(proc_open.stdout)["violations"]}
    assert "UNKNOWN_FIELD_REJECTED" in open_codes

    tampered_lock = copy.deepcopy(schema)
    tampered_lock["x-aos-contract"]["homologation_status"] = "HOMOLOGATION_ESTABLISHED"
    tampered_lock["x-aos-contract"]["freeze_status"] = "FREEZE_AUTHORIZED"
    tampered_lock_path = tmp_path / "tampered_lock.schema.json"
    tampered_lock_path.write_text(json.dumps(tampered_lock, indent=2), encoding="utf-8")
    proc_lock = _run_cli_optimized("--schema", str(tampered_lock_path), "--check-schema", "--json")
    assert proc_lock.returncode == 1
    lock_codes = {item["code"] for item in json.loads(proc_lock.stdout)["violations"]}
    assert "SCHEMA_VALIDATION_FAILED" in lock_codes


def test_contracts_guard_workflow_enforces_homologation_verifier_and_suite() -> None:
    """Teste consumidor: falha se o verificador, corpus pós-G0 ou suíte forem removidos do CI."""
    assert SCRIPT_PATH.is_file(), "scripts/verify_aos_homologation_package.py ausente"
    assert SCHEMA_PATH.is_file(), "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json ausente"
    assert POST_G0_FIXTURES_PATH.is_file(), (
        "docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json ausente"
    )
    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "scripts/verify_aos_homologation_package.py" in workflow_text
    assert "tests/test_aos_homologation_package_verifier.py" in workflow_text
    assert "test_aos_homologation_package_verifier.py" in workflow_text
    assert "docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json" in workflow_text
    assert (
        "python3 -O scripts/verify_aos_homologation_package.py --self-test --json" in workflow_text
    )
    assert (
        "python3 -O scripts/verify_aos_homologation_package.py --verify-post-g0-fixtures --json"
        in workflow_text
    )


def _require(condition: bool, message: str) -> None:
    """Asserção fail-closed compatível com `python3 -O`."""
    if not condition:
        raise AssertionError(message)


def test_post_g0_fixture_corpus_cross_validation_and_negative_rejection(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: valida corpus pós-G0 AOS-FX-001..040 e rejeita adulterações."""
    _require(
        POST_G0_FIXTURES_PATH.is_file(),
        "corpus canônico pós-G0 ausente em docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json",
    )

    # 1. Execução positiva determinística sob python3 -O.
    run1 = _run_cli_optimized("--verify-post-g0-fixtures", "--json")
    run2 = _run_cli_optimized("--verify-post-g0-fixtures", "--json")
    _require(run1.returncode == 0, f"CLI falhou: {run1.stdout}\n{run1.stderr}")
    _require(run2.returncode == 0, f"CLI falhou na 2ª execução: {run2.stdout}\n{run2.stderr}")
    _require(
        run1.stdout == run2.stdout, "saída JSON de --verify-post-g0-fixtures não determinística"
    )

    payload = json.loads(run1.stdout)
    _require(payload["passed"] is True, "verificação positiva do corpus pós-G0 deve passar")
    _require(payload["mode"] == "post_g0_fixtures", f"mode inesperado: {payload['mode']!r}")
    _require(
        payload["status"] == "VERIFIED_POST_G0_FIXTURES",
        f"status inesperado: {payload['status']!r}",
    )
    _require(payload["violations"] == [], f"violações inesperadas: {payload['violations']!r}")

    summary = payload["post_g0_fixtures_summary"]
    _require(summary["fixtures_expected"] == 40, "fixtures_expected deve ser 40")
    _require(summary["fixtures_count"] == 40, "fixtures_count deve ser 40")
    _require(summary["cases_failed"] == 0, "cases_failed deve ser 0")
    _require(
        summary["cases_passed"] == summary["cases_total"] and summary["cases_total"] >= 40,
        f"contagem de casos inválida: {summary!r}",
    )
    _require(
        summary["epistemic_status"] == "SPECIFIED_DRAFT",
        "epistemic_status deve permanecer SPECIFIED_DRAFT",
    )
    _require(
        summary["implementation_status"] == "NOT_AUTHORIZED",
        "implementation_status deve permanecer NOT_AUTHORIZED",
    )
    _require(
        summary["homologation_status"] == "NOT_ESTABLISHED",
        "homologation_status deve permanecer NOT_ESTABLISHED",
    )
    _require(
        summary["freeze_status"] == "FREEZE_NOT_AUTHORIZED",
        "freeze_status deve permanecer FREEZE_NOT_AUTHORIZED",
    )
    _require(
        set(summary["contract_case_counts"].keys())
        == set(verifier.POST_G0_CONTRACT_SCHEMAS.keys()),
        "cobertura de contratos pós-G0 divergente",
    )
    for cid, counts in summary["contract_case_counts"].items():
        _require(
            counts["positive"] >= 1 and counts["negative"] >= 1,
            f"contrato {cid} deve possuir casos positivos e negativos: {counts!r}",
        )

    expected_corpus_sha = f"sha256:{hashlib.sha256(POST_G0_FIXTURES_PATH.read_bytes()).hexdigest()}"
    _require(
        summary["corpus_sha256"] == expected_corpus_sha,
        "corpus_sha256 diverge do arquivo em disco",
    )

    # 2. Integração obrigatória no --self-test.
    self_test_proc = _run_cli_optimized("--self-test", "--json")
    _require(self_test_proc.returncode == 0, f"--self-test falhou: {self_test_proc.stdout}")
    self_test_payload = json.loads(self_test_proc.stdout)
    _require(
        self_test_payload["self_test_summary"]["post_g0_fixtures_verified"] is True,
        "--self-test deve validar o corpus pós-G0",
    )
    _require(
        self_test_payload["self_test_summary"]["post_g0_fixtures_sha256"] == expected_corpus_sha,
        "--self-test deve reportar o SHA-256 exato do corpus pós-G0",
    )

    # 3. Negativos fail-closed em corpus isolado.
    missing_corpus = tmp_path / "missing-post-g0-fixtures.json"
    proc_missing = _run_cli_optimized(
        "--verify-post-g0-fixtures", "--post-g0-fixtures", str(missing_corpus), "--json"
    )
    _require(proc_missing.returncode == 1, "corpus ausente deve falhar fechado")
    _require(
        json.loads(proc_missing.stdout)["passed"] is False,
        "corpus ausente deve retornar passed=False",
    )

    base_corpus = json.loads(POST_G0_FIXTURES_PATH.read_text(encoding="utf-8"))

    # 3a. Digest de payload adulterado.
    bad_digest = copy.deepcopy(base_corpus)
    bad_digest["cases"][0]["payload_sha256"] = "sha256:" + ("0" * 64)
    bad_digest_path = tmp_path / "bad_payload_digest.json"
    bad_digest_path.write_text(json.dumps(bad_digest, indent=2), encoding="utf-8")
    proc_bad_digest = _run_cli_optimized(
        "--verify-post-g0-fixtures", "--post-g0-fixtures", str(bad_digest_path), "--json"
    )
    _require(proc_bad_digest.returncode == 1, "payload_sha256 adulterado deve falhar")
    _require(
        "POST_G0_DIGEST_MISMATCH"
        in {item["code"] for item in json.loads(proc_bad_digest.stdout)["violations"]},
        "código POST_G0_DIGEST_MISMATCH esperado",
    )

    # 3b. Digest de schema adulterado.
    bad_schema_sha = copy.deepcopy(base_corpus)
    bad_schema_sha["canonical_digests"]["schema_sha256"][
        "docs/contracts/AOS-HW-001.schema.json"
    ] = "sha256:" + ("f" * 64)
    bad_schema_sha_path = tmp_path / "bad_schema_sha.json"
    bad_schema_sha_path.write_text(json.dumps(bad_schema_sha, indent=2), encoding="utf-8")
    proc_bad_schema_sha = _run_cli_optimized(
        "--verify-post-g0-fixtures", "--post-g0-fixtures", str(bad_schema_sha_path), "--json"
    )
    _require(proc_bad_schema_sha.returncode == 1, "schema_sha256 adulterado deve falhar")
    _require(
        "POST_G0_SCHEMA_DIGEST_MISMATCH"
        in {item["code"] for item in json.loads(proc_bad_schema_sha.stdout)["violations"]},
        "código POST_G0_SCHEMA_DIGEST_MISMATCH esperado",
    )

    # 3c. Inversão de expectativa (caso negativo declarado como expected_valid=True).
    flipped_expect = copy.deepcopy(base_corpus)
    for item in flipped_expect["cases"]:
        if item["expected_valid"] is False:
            item["expected_valid"] = True
            break
    flipped_path = tmp_path / "flipped_expect.json"
    flipped_path.write_text(json.dumps(flipped_expect, indent=2), encoding="utf-8")
    proc_flipped = _run_cli_optimized(
        "--verify-post-g0-fixtures", "--post-g0-fixtures", str(flipped_path), "--json"
    )
    _require(proc_flipped.returncode == 1, "expected_valid invertido deve falhar")
    _require(
        "POST_G0_EXPECTATION_MISMATCH"
        in {item["code"] for item in json.loads(proc_flipped.stdout)["violations"]},
        "código POST_G0_EXPECTATION_MISMATCH esperado",
    )

    # 3d. Promoção epistêmica forjada no corpus.
    forged_lock = copy.deepcopy(base_corpus)
    forged_lock["epistemic_locks"]["epistemic_status"] = "VERIFIED_IN_SCOPE"
    forged_lock["epistemic_locks"]["freeze_status"] = "FREEZE_AUTHORIZED"
    forged_lock_path = tmp_path / "forged_lock.json"
    forged_lock_path.write_text(json.dumps(forged_lock, indent=2), encoding="utf-8")
    proc_lock = _run_cli_optimized(
        "--verify-post-g0-fixtures", "--post-g0-fixtures", str(forged_lock_path), "--json"
    )
    _require(proc_lock.returncode == 1, "promoção epistêmica forjada deve falhar")
    _require(
        "POST_G0_EPISTEMIC_LOCK_VIOLATED"
        in {item["code"] for item in json.loads(proc_lock.stdout)["violations"]},
        "código POST_G0_EPISTEMIC_LOCK_VIOLATED esperado",
    )

    # 3e. Cobertura incompleta (remoção de AOS-FX-040).
    missing_fx = copy.deepcopy(base_corpus)
    missing_fx["cases"] = [
        item for item in missing_fx["cases"] if item.get("fixture_id") != "AOS-FX-040"
    ]
    missing_fx["total_cases"] = len(missing_fx["cases"])
    missing_fx_path = tmp_path / "missing_fx040.json"
    missing_fx_path.write_text(json.dumps(missing_fx, indent=2), encoding="utf-8")
    proc_missing_fx = _run_cli_optimized(
        "--verify-post-g0-fixtures", "--post-g0-fixtures", str(missing_fx_path), "--json"
    )
    _require(proc_missing_fx.returncode == 1, "cobertura incompleta AOS-FX-001..040 deve falhar")
    _require(
        "POST_G0_FIXTURE_COVERAGE_INVALID"
        in {item["code"] for item in json.loads(proc_missing_fx.stdout)["violations"]},
        "código POST_G0_FIXTURE_COVERAGE_INVALID esperado",
    )

    # 3f. Conflito de argumentos CLI.
    proc_conflict = _run_cli_optimized("--verify-post-g0-fixtures", "--self-test", "--json")
    _require(proc_conflict.returncode == 1, "conflito de flags CLI deve falhar")
    _require(
        "CLI_ARGUMENT_CONFLICT"
        in {item["code"] for item in json.loads(proc_conflict.stdout)["violations"]},
        "código CLI_ARGUMENT_CONFLICT esperado",
    )


def _materialize_agi_go_f0_fixture_repo(dest_root: Path) -> None:
    """Copia apenas os artefatos mínimos da Fase F0 do AGI-GO para testes isolados em `dest_root`."""
    matrix_src = REPO_ROOT / verifier.AGI_GO_MATRIX_REL
    matrix_doc = json.loads(matrix_src.read_text(encoding="utf-8"))

    rel_paths: set[str] = {verifier.AGI_GO_MATRIX_REL.as_posix(), *verifier.AGI_GO_F0_SCHEMAS}
    for blocker in matrix_doc.get("blockers", []):
        if isinstance(blocker, dict) and blocker.get("id") in verifier.AGI_GO_F0_BLOCKERS:
            for artifact in blocker.get("required_artifacts", []):
                if isinstance(artifact, str):
                    rel_paths.add(artifact)

    for rel_str in sorted(rel_paths):
        src = REPO_ROOT / rel_str
        dst = dest_root / rel_str
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


class TestAgiGoF0Check(unittest.TestCase):
    """Testes positivos e negativos para `--check-agi-go-f0` (compatível com `python3 -O -m unittest`)."""

    def test_check_agi_go_f0_positive_cli_is_deterministic_and_leaves_default_unchanged(
        self,
    ) -> None:
        run1 = _run_cli_optimized("--check-agi-go-f0", "--json")
        run2 = _run_cli_optimized("--check-agi-go-f0", "--json")
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertEqual(run1.stdout, run2.stdout)

        payload = json.loads(run1.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["mode"], "agi_go_f0")
        self.assertEqual(payload["status"], "VERIFIED_AGI_GO_F0")
        self.assertEqual(payload["violations"], [])

        summary = payload["agi_go_f0_summary"]
        self.assertEqual(summary["schemas_expected"], 8)
        self.assertEqual(summary["schemas_count"], 8)
        self.assertEqual(set(summary["schema_sha256"].keys()), set(verifier.AGI_GO_F0_SCHEMAS))
        self.assertEqual(summary["go_files_count"], 0)
        self.assertEqual(summary["go_files"], [])
        self.assertFalse(summary["go_runtime_files_permitted"])
        self.assertEqual(set(summary["blockers"].keys()), set(verifier.AGI_GO_F0_BLOCKERS))

        for rel_path, digest in summary["artifact_sha256"].items():
            expected_sha = (
                f"sha256:{hashlib.sha256((REPO_ROOT / rel_path).read_bytes()).hexdigest()}"
            )
            self.assertEqual(digest, expected_sha)

        # Execução padrão de AOS-HOMOLOGATION-PACKAGE-v0.1 permanece inalterada.
        default_proc = _run_cli_optimized("--check-schema", "--json")
        self.assertEqual(default_proc.returncode, 0, default_proc.stderr)
        default_payload = json.loads(default_proc.stdout)
        self.assertEqual(default_payload["mode"], "schema_only")
        self.assertNotIn("agi_go_f0_summary", default_payload)

    def test_check_agi_go_f0_negative_rejects_go_files_under_f0_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            _materialize_agi_go_f0_fixture_repo(tmp_root)

            # Sanidade positiva no fixture isolado antes de injetar .go.
            clean_proc = _run_cli_optimized(
                "--repo-root", str(tmp_root), "--check-agi-go-f0", "--json"
            )
            self.assertEqual(clean_proc.returncode, 0, clean_proc.stdout)

            forbidden_go = tmp_root / "cmd/agi-go/main.go"
            forbidden_go.parent.mkdir(parents=True, exist_ok=True)
            forbidden_go.write_text("package main\nfunc main() {}\n", encoding="utf-8")

            proc = _run_cli_optimized("--repo-root", str(tmp_root), "--check-agi-go-f0", "--json")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
            codes = {item["code"] for item in payload["violations"]}
            self.assertIn("AGI_GO_F0_GO_FILES_FORBIDDEN", codes)
            self.assertEqual(payload["agi_go_f0_summary"]["go_files_count"], 1)
            self.assertEqual(payload["agi_go_f0_summary"]["go_files"], ["cmd/agi-go/main.go"])

    def test_check_agi_go_f0_negative_rejects_schema_inventory_drift_and_missing_artifact(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            _materialize_agi_go_f0_fixture_repo(tmp_root)

            # Remove um dos 8 schemas AGI-GO-*.schema.json.
            (tmp_root / verifier.AGI_GO_F0_SCHEMAS[0]).unlink()
            proc_missing_schema = _run_cli_optimized(
                "--repo-root", str(tmp_root), "--check-agi-go-f0", "--json"
            )
            self.assertEqual(proc_missing_schema.returncode, 1)
            codes_schema = {
                item["code"] for item in json.loads(proc_missing_schema.stdout)["violations"]
            }
            self.assertIn("AGI_GO_F0_SCHEMA_INVENTORY_MISMATCH", codes_schema)
            self.assertIn("AGI_GO_F0_ARTIFACT_MISSING", codes_schema)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            _materialize_agi_go_f0_fixture_repo(tmp_root)

            # Remove artefato obrigatório de AGI-GO-B01 (baseline markdown).
            (tmp_root / "docs/ARKHE-AGI-GO-V0.1-BASELINE.md").unlink()
            proc_missing_art = _run_cli_optimized(
                "--repo-root", str(tmp_root), "--check-agi-go-f0", "--json"
            )
            self.assertEqual(proc_missing_art.returncode, 1)
            codes_art = {item["code"] for item in json.loads(proc_missing_art.stdout)["violations"]}
            self.assertIn("AGI_GO_F0_ARTIFACT_MISSING", codes_art)

    def test_check_agi_go_f0_negative_rejects_tampered_epistemic_lock_and_cli_conflict(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            _materialize_agi_go_f0_fixture_repo(tmp_root)

            matrix_file = tmp_root / verifier.AGI_GO_MATRIX_REL
            matrix_doc = json.loads(matrix_file.read_text(encoding="utf-8"))
            matrix_doc["epistemic_locks"]["go_runtime_files_permitted"] = True
            matrix_file.write_text(json.dumps(matrix_doc, indent=2), encoding="utf-8")

            proc_lock = _run_cli_optimized(
                "--repo-root", str(tmp_root), "--check-agi-go-f0", "--json"
            )
            self.assertEqual(proc_lock.returncode, 1)
            codes_lock = {item["code"] for item in json.loads(proc_lock.stdout)["violations"]}
            self.assertIn("AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED", codes_lock)

        proc_conflict = _run_cli_optimized("--check-agi-go-f0", "--self-test", "--json")
        self.assertEqual(proc_conflict.returncode, 1)
        codes_conflict = {item["code"] for item in json.loads(proc_conflict.stdout)["violations"]}
        self.assertIn("CLI_ARGUMENT_CONFLICT", codes_conflict)


def test_rejects_ed25519_only_homologation_report_post_2028_cutoff(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: rejeita ED25519 isolado pós-2028-01-01 e valida pré/pós-corte."""
    schema, schema_sha = _load_canonical_schema()

    # 1. Negativo pós-corte (2028-01-01 e 2028-06-15): ED25519 isolado em sign falha fechado.
    for post_cutoff_date in ("2028-01-01", "2028-06-15"):
        post_ed25519 = verifier.build_self_test_report_fixture(verified=True)
        post_ed25519["pqc_policy_compliance"] = {
            "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
            "cutoff_date": "2028-01-01",
            "operation": "sign",
            "signature_profile": "ED25519",
            "evaluated_date": post_cutoff_date,
            "usage_mode": "standard",
            "legacy_provenance": None,
            "policy_verdict": "ALLOW_DEPRECATED_WINDOW",
            "rejection_code": None,
        }
        rep_post = verifier.verify_homologation_report(
            schema,
            post_ed25519,
            schema_path=str(SCHEMA_PATH),
            schema_sha256=schema_sha,
        )
        assert rep_post.passed is False
        assert rep_post.status == "REJECTED_FAIL_CLOSED"
        assert "ED25519_SIGN_DISALLOWED_POST_2028" in _violation_codes(rep_post)

    # Mesmo quando policy_verdict=REJECT_FAIL_CLOSED, envelope não pode ser promovido nem aceito como draft.
    inconsistent_verdict = verifier.build_self_test_report_fixture(verified=True)
    inconsistent_verdict["pqc_policy_compliance"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "cutoff_date": "2028-01-01",
        "operation": "sign",
        "signature_profile": "ED25519",
        "evaluated_date": "2028-01-01",
        "usage_mode": "standard",
        "legacy_provenance": None,
        "policy_verdict": "REJECT_FAIL_CLOSED",
        "rejection_code": "ED25519_SIGN_DISALLOWED_POST_2028",
    }
    inconsistent_path = tmp_path / "post_2028_ed25519_report.json"
    inconsistent_path.write_text(json.dumps(inconsistent_verdict, indent=2), encoding="utf-8")
    proc_post = _run_cli_optimized("--report", str(inconsistent_path), "--json")
    assert proc_post.returncode == 1
    post_payload = json.loads(proc_post.stdout)
    assert post_payload["passed"] is False
    assert "ED25519_SIGN_DISALLOWED_POST_2028" in {
        item["code"] for item in post_payload["violations"]
    }

    # 2. Positivo pré-corte (2027-12-31): ED25519 isolado em janela deprecated é aceito.
    pre_ed25519 = verifier.build_self_test_report_fixture(verified=False)
    pre_ed25519["pqc_policy_compliance"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "cutoff_date": "2028-01-01",
        "operation": "sign",
        "signature_profile": "ED25519",
        "evaluated_date": "2027-12-31",
        "usage_mode": "standard",
        "legacy_provenance": None,
        "policy_verdict": "ALLOW_DEPRECATED_WINDOW",
        "rejection_code": None,
    }
    rep_pre = verifier.verify_homologation_report(
        schema,
        pre_ed25519,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_pre.passed is True
    assert rep_pre.violations == ()

    # 3. Positivo pós-corte (2028-01-01): HYBRID_ED25519_ML_DSA_65 e ML_DSA_65 aceitos.
    for target_profile in ("HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"):
        post_pqc = verifier.build_self_test_report_fixture(verified=True)
        post_pqc["pqc_policy_compliance"]["signature_profile"] = target_profile
        post_pqc["pqc_policy_compliance"]["evaluated_date"] = "2028-01-01"
        rep_target = verifier.verify_homologation_report(
            schema,
            post_pqc,
            schema_path=str(SCHEMA_PATH),
            schema_sha256=schema_sha,
        )
        assert rep_target.passed is True, rep_target.violations

    # 4. Verify ED25519 pós-corte exige legacy-use + legacy-provenance pré-corte.
    verify_no_prov = verifier.build_self_test_report_fixture(verified=False)
    verify_no_prov["pqc_policy_compliance"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "cutoff_date": "2028-01-01",
        "operation": "verify",
        "signature_profile": "ED25519",
        "evaluated_date": "2028-01-01",
        "usage_mode": "standard",
        "legacy_provenance": None,
        "policy_verdict": "ALLOW",
        "rejection_code": None,
    }
    rep_no_prov = verifier.verify_homologation_report(
        schema,
        verify_no_prov,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_no_prov.passed is False
    assert "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE" in _violation_codes(rep_no_prov)

    verify_with_prov = verifier.build_self_test_report_fixture(verified=False)
    verify_with_prov["pqc_policy_compliance"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "cutoff_date": "2028-01-01",
        "operation": "verify",
        "signature_profile": "ED25519",
        "evaluated_date": "2028-01-01",
        "usage_mode": "legacy-use",
        "legacy_provenance": {
            "provenance_id": "legacy-homologation-2027-12-31-01",
            "origin_signed_date": "2027-12-31",
            "artifact_digest": "sha256:" + "a" * 64,
        },
        "policy_verdict": "ALLOW_LEGACY_VERIFY_ONLY",
        "rejection_code": None,
    }
    rep_with_prov = verifier.verify_homologation_report(
        schema,
        verify_with_prov,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
    )
    assert rep_with_prov.passed is True, rep_with_prov.violations

    # 5. Contrato consumidor AOS-EVIDENCE-001.schema.json referencia AOS-PQC-TRANSITION-POLICY-v0.1 e perfis.
    evidence_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / "docs/contracts/AOS-EVIDENCE-001.schema.json"
    )
    ev_meta = evidence_schema["x-aos-contract"]
    assert ev_meta["epistemic_status"] == "SPECIFIED_DRAFT"
    assert ev_meta["freeze_status"] == "FREEZE_NOT_AUTHORIZED"
    assert ev_meta["pqc_transition_policy_ref"] == "AOS-PQC-TRANSITION-POLICY-v0.1"
    assert ev_meta["pqc_cutoff_date"] == "2028-01-01"
    assert ev_meta["pqc_signature_profiles"] == [
        "ED25519",
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
    ]
    assert evidence_schema["properties"]["export_manifest"]["properties"]["pqc_signature_profile"][
        "enum"
    ] == [
        "ED25519",
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
    ]


POST_G0_SCRIPT_PATH = REPO_ROOT / "scripts/verify_aos_post_g0_fixtures.py"
POST_G0_CORPUS_PATH = REPO_ROOT / "docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json"
CORE_G0_CONTRACTS: frozenset[str] = frozenset(
    {"AOS-AUTH-001", "AOS-EFFECT-001", "AOS-RECOVERY-001"}
)


def _run_post_g0_cli_optimized(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", str(POST_G0_SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_post_g0_cli_cross_validation_matches_homologation_catalog() -> None:
    """Teste consumidor obrigatório: falha se o corpus ou verificador pós-G0 forem removidos."""
    assert POST_G0_SCRIPT_PATH.is_file(), "scripts/verify_aos_post_g0_fixtures.py ausente"
    assert POST_G0_CORPUS_PATH.is_file(), (
        "docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json ausente"
    )

    run1 = _run_post_g0_cli_optimized("--self-test", "--json")
    run2 = _run_post_g0_cli_optimized("--self-test", "--json")
    assert run1.returncode == 0, run1.stderr
    assert run2.returncode == 0, run2.stderr
    assert run1.stdout == run2.stdout

    payload = json.loads(run1.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SELF_TEST"
    assert payload["mode"] == "self_test"
    assert payload["violations"] == []
    assert payload["substrate"] == verifier.CANONICAL_SUBSTRATE
    assert payload["pref_pei_epistemic_lock"] == verifier.PREF_PEI_DISCLAIMER
    assert payload["corpus_sha256"].startswith("sha256:")

    expected_post_g0_contracts = [
        cid for cid in verifier.REQUIRED_CONTRACTS if cid not in CORE_G0_CONTRACTS
    ]
    assert len(expected_post_g0_contracts) == 8
    assert payload["contracts_verified"] == expected_post_g0_contracts
    assert sorted(payload["schema_sha256"].keys()) == sorted(expected_post_g0_contracts)
    assert payload["fixture_catalog"] == list(verifier.REQUIRED_FIXTURES)

    coverage = payload["coverage_summary"]
    assert coverage["contracts_count"] == 8
    assert coverage["fixtures_expected_count"] == 40
    assert coverage["fixtures_covered_count"] == 40
    assert coverage["cases_positive"] > 0
    assert coverage["cases_negative"] > 0
    assert coverage["cases_total"] == coverage["cases_positive"] + coverage["cases_negative"]

    self_test = payload["self_test_summary"]
    assert self_test["corpus_verified"] is True
    assert self_test["cases_failed"] == 0
    assert self_test["cases_total"] >= 8
    assert self_test["cases_passed"] == self_test["cases_total"]

    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "scripts/verify_aos_post_g0_fixtures.py" in workflow_text
    assert "python3 -O scripts/verify_aos_post_g0_fixtures.py --self-test --json" in workflow_text


def test_post_g0_cli_rejects_missing_bom_duplicate_keys_and_tampered_corpus(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "missing.json"
    proc_missing = _run_post_g0_cli_optimized("--corpus", str(missing), "--json")
    assert proc_missing.returncode == 1
    assert json.loads(proc_missing.stdout)["passed"] is False

    bom_path = tmp_path / "bom.json"
    bom_path.write_bytes(b"\xef\xbb\xbf{}")
    proc_bom = _run_post_g0_cli_optimized("--corpus", str(bom_path), "--json")
    assert proc_bom.returncode == 1
    bom_codes = {item["code"] for item in json.loads(proc_bom.stdout)["violations"]}
    assert "STRICT_JSON_VIOLATION" in bom_codes

    dup_path = tmp_path / "dup.json"
    dup_path.write_text('{"corpus_id": "a", "corpus_id": "b"}', encoding="utf-8")
    proc_dup = _run_post_g0_cli_optimized("--corpus", str(dup_path), "--json")
    assert proc_dup.returncode == 1
    dup_codes = {item["code"] for item in json.loads(proc_dup.stdout)["violations"]}
    assert "STRICT_JSON_VIOLATION" in dup_codes

    tampered = json.loads(POST_G0_CORPUS_PATH.read_text(encoding="utf-8"))
    tampered["cases"][0]["expected_valid"] = not tampered["cases"][0]["expected_valid"]
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    proc_tampered = _run_post_g0_cli_optimized("--corpus", str(tampered_path), "--json")
    assert proc_tampered.returncode == 1
    tampered_payload = json.loads(proc_tampered.stdout)
    assert tampered_payload["passed"] is False
    assert tampered_payload["status"] == "REJECTED_FAIL_CLOSED"


ASFC_SCRIPT_PATH = REPO_ROOT / "scripts/verify_asfc_contract.py"
ASFC_SCHEMA_PATH = (
    REPO_ROOT / "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)


def _run_asfc_cli_optimized(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", str(ASFC_SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_asfc_contract_verifier_cli_deterministic_and_ci_wired() -> None:
    """Teste consumidor obrigatório: falha se o contrato ASFC, verificador ou passo de CI forem removidos."""
    _require(ASFC_SCRIPT_PATH.is_file(), "scripts/verify_asfc_contract.py ausente")
    _require(
        ASFC_SCHEMA_PATH.is_file(),
        "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json ausente",
    )

    run1 = _run_asfc_cli_optimized("--self-test", "--json")
    run2 = _run_asfc_cli_optimized("--self-test", "--json")
    _require(run1.returncode == 0, f"ASFC --self-test falhou: {run1.stdout}\n{run1.stderr}")
    _require(run2.returncode == 0, f"ASFC --self-test (2ª execução) falhou: {run2.stderr}")
    _require(run1.stdout == run2.stdout, "saída JSON de verify_asfc_contract.py não determinística")

    payload = json.loads(run1.stdout)
    _require(payload["passed"] is True, "ASFC --self-test deve retornar passed=True")
    _require(payload["status"] == "PASS", f"status inesperado: {payload['status']!r}")
    _require(payload["violations"] == [], f"violações inesperadas: {payload['violations']!r}")
    _require(
        payload["contract_id"] == "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1",
        f"contract_id inesperado: {payload['contract_id']!r}",
    )

    schema_summary = payload["schema_summary"]
    _require(schema_summary["invariants_count"] == 7, "esperados 7 invariantes ASFC-01..07")
    _require(schema_summary["ra_01_2_rules_count"] == 8, "esperadas 8 regras RA-01.2-R01..R08")
    _require(schema_summary["scenarios_count"] == 20, "esperados 20 cenários ASFC-41..60")

    self_test_summary = payload["self_test_summary"]
    _require(
        self_test_summary["total_cases"] >= 20
        and self_test_summary["passed_cases"] == self_test_summary["total_cases"],
        f"resumo de self-test inválido: {self_test_summary!r}",
    )

    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    _require(
        "scripts/verify_asfc_contract.py" in workflow_text,
        "scripts/verify_asfc_contract.py ausente em .github/workflows/contracts-guard.yml",
    )
    _require(
        "python3 -O scripts/verify_asfc_contract.py --self-test --json" in workflow_text,
        "execução fail-closed de verify_asfc_contract.py ausente em contracts-guard.yml",
    )


def test_asfc_verifier_rejects_snapshot_only_and_stale_generation_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: rejeita explicitamente SNAPSHOT_ONLY e geração obsoleta (< e ==)."""
    import verify_asfc_contract as asfc_verifier

    # 1. Negativo: SNAPSHOT_ONLY autorizado deve falhar com SNAPSHOT_ONLY_FORBIDDEN.
    snapshot_rec = asfc_verifier.build_valid_record_fixture(
        scenario_id="ASFC-42",
        invariant_id="ASFC-01",
        ra_01_2_rule="RA-01.2-R02",
    )
    snapshot_rec["serialization_context"]["isolation_level"] = "SNAPSHOT_ONLY"
    snapshot_path = tmp_path / "asfc_snapshot_only.json"
    snapshot_path.write_text(json.dumps(snapshot_rec, indent=2), encoding="utf-8")
    proc_snapshot = _run_asfc_cli_optimized("--record", str(snapshot_path), "--json")
    _require(proc_snapshot.returncode == 1, "SNAPSHOT_ONLY deve falhar fechado")
    snapshot_payload = json.loads(proc_snapshot.stdout)
    _require(snapshot_payload["passed"] is False, "SNAPSHOT_ONLY deve retornar passed=False")
    _require(snapshot_payload["status"] == "FAIL_CLOSED", "status esperado FAIL_CLOSED")
    snapshot_codes = {item["code"] for item in snapshot_payload["violations"]}
    _require(
        "SNAPSHOT_ONLY_FORBIDDEN" in snapshot_codes,
        f"código SNAPSHOT_ONLY_FORBIDDEN ausente: {snapshot_codes!r}",
    )

    # 2. Negativo: geração obsoleta (< e ==) deve falhar com STALE_GENERATION_FORBIDDEN.
    for scenario_id, bad_gen in (("ASFC-45", 40), ("ASFC-46", 41)):
        stale_rec = asfc_verifier.build_valid_record_fixture(
            scenario_id=scenario_id,
            invariant_id="ASFC-02",
            ra_01_2_rule="RA-01.2-R04",
        )
        stale_rec["fencing_context"]["fencing_generation"] = bad_gen
        stale_rec["fencing_context"]["last_committed_generation"] = 41
        stale_path = tmp_path / f"asfc_stale_{bad_gen}.json"
        stale_path.write_text(json.dumps(stale_rec, indent=2), encoding="utf-8")
        proc_stale = _run_asfc_cli_optimized("--record", str(stale_path), "--json")
        _require(proc_stale.returncode == 1, f"geração obsoleta {bad_gen} deve falhar fechado")
        stale_payload = json.loads(proc_stale.stdout)
        _require(stale_payload["passed"] is False, "geração obsoleta deve retornar passed=False")
        stale_codes = {item["code"] for item in stale_payload["violations"]}
        _require(
            "STALE_GENERATION_FORBIDDEN" in stale_codes,
            f"código STALE_GENERATION_FORBIDDEN ausente para gen={bad_gen}: {stale_codes!r}",
        )
