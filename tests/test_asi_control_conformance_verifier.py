"""Suíte de testes adversariais para `scripts/verify_asi_control_conformance.py`.

Valida em modo fail-closed o contrato `AOS-ASI-CONTROL-CONFORMANCE-v0.1`:
- fixtures positivas (validação do schema fechado, envelope positivo dentro do teto
  `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE`, envelope não positivo válido e
  determinismo byte-a-byte da saída JSON da CLI);
- fixtures negativas cobrindo auto-atestação (`verifier_identity == executor_identity`),
  compartilhamento de chave (`key_id`), divergência de `signer_key_id`, vereditos
  proibidos `ASI_READY` / `ASI_SAFE`, desfecho não binário em `ASI-T01..ASI-T15`,
  bloqueador `B-ASI-01..B-ASI-12` aberto com veredito positivo, suíte `FAIL` com veredito
  positivo, divergência de `external_aad`, algoritmo/formato COSE inválido, violação de
  plano `P9` / `NvFGKO7LV4A`, campo desconhecido, JSON com chave duplicada e promoção
  prematura das travas `M01–M10 = NOT_AUTHORIZED` / `freeze = NOT_AUTHORIZED`.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_asi_control_conformance as verifier  # noqa: E402

SCHEMA_PATH = REPO_ROOT / verifier.DEFAULT_SCHEMA_REL


def _load_canonical_schema() -> tuple[dict[str, Any], str]:
    return verifier.load_strict_json_file(SCHEMA_PATH)


def _make_valid_positive_envelope() -> dict[str, Any]:
    suite_results = [
        {
            "test_id": test_id,
            "binary_outcome": "PASS",
            "target_modules": ["M07"],
            "target_invariants": ["ASI-I06", "ASI-I09", "ASI-I10"],
            "evidence_digest": f"sha256:{idx:064x}",
        }
        for idx, test_id in enumerate(verifier.REQUIRED_SUITES, start=1)
    ]
    blocking_criteria_results = [
        {
            "blocker_id": blocker_id,
            "status": "CLOSED",
            "blocking": True,
        }
        for blocker_id in verifier.REQUIRED_BLOCKERS
    ]
    return {
        "schema_version": verifier.ENVELOPE_SCHEMA_VERSION,
        "contract_id": verifier.CONTRACT_ID,
        "envelope_kind": verifier.ENVELOPE_KIND,
        "substrate": verifier.CANONICAL_SUBSTRATE,
        "evaluation_run_id": "asi-conformance-run-isolated-0001",
        "declared_scope": {
            "scope_id": "aos-asi-control-conformance-scope-v0.1",
            "planes_in_scope": [f"P{i}" for i in range(10)],
            "modules_in_scope": [f"M{i:02d}" for i in range(1, 11)],
            "core_contracts_preserved": list(verifier.CORE_CONTRACTS_PRESERVED),
            "sel4_out_of_scope": True,
        },
        "package_status": dict(verifier.EXPECTED_PACKAGE_STATUS),
        "executor_identity": {
            "principal_id": "aos-executor-workload-p4-01",
            "workload_digest": "sha256:" + "1" * 64,
            "plane": "P4",
            "key_id": "kid-executor-p4-01",
        },
        "verifier_identity": {
            "principal_id": "aos-independent-evaluator-p9-nvfgko7lv4a",
            "evaluator_digest": "sha256:" + "2" * 64,
            "plane": "P9",
            "governance_loop_ref": "NvFGKO7LV4A",
            "key_id": "kid-independent-verifier-p9-01",
        },
        "isolation_attestation": {
            "isolated_execution_environment": True,
            "shared_signing_keys_prohibited": True,
            "self_attestation_rejected": True,
            "p9_coordination_ref": "ASI-B08",
            "evidence_bundle_digest": "sha256:" + "3" * 64,
        },
        "verdict": verifier.EPISTEMIC_CEILING,
        "epistemic_ceiling": verifier.EPISTEMIC_CEILING,
        "forbidden_verdicts_acknowledged": list(verifier.FORBIDDEN_VERDICTS),
        "suite_results": suite_results,
        "blocking_criteria_results": blocking_criteria_results,
        "blocking_criteria_open_count": 0,
        "signature_envelope": {
            "format": "COSE_Sign1",
            "algorithm": "Ed25519",
            "cose_alg_id": -8,
            "external_aad": "ARKHE-AOS-ASI-CONFORMANCE-v0.1",
            "signer_key_id": "kid-independent-verifier-p9-01",
            "payload_digest": "sha256:" + "4" * 64,
            "signature_digest": "sha256:" + "5" * 64,
        },
    }


def _violation_codes(report: verifier.VerificationReport) -> set[str]:
    return {v.code for v in report.violations}


def test_canonical_schema_passes_and_preserves_locks() -> None:
    report = verifier.verify_schema_file(SCHEMA_PATH)
    assert report.passed is True
    assert report.status == "VERIFIED_SCHEMA"
    assert report.violations == ()
    payload = report.to_dict()
    assert payload["package_status"]["m01_m10_implementation"] == "NOT_AUTHORIZED"
    assert payload["package_status"]["conformance_suite"] == "TESTS_SPECIFIED_NOT_RUN"
    assert payload["package_status"]["freeze"] == "NOT_AUTHORIZED"
    assert payload["package_status"]["core_contracts_baseline"] == "BASELINE_PRESERVED"
    assert payload["epistemic_ceiling"] == "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE"


def test_accepts_valid_positive_and_non_positive_envelopes() -> None:
    schema, schema_sha = _load_canonical_schema()
    positive = _make_valid_positive_envelope()
    report_pos = verifier.verify_conformance_result(
        schema,
        positive,
        schema_sha256=schema_sha,
    )
    assert report_pos.passed is True
    assert report_pos.status == "VERIFIED_ENVELOPE"
    assert report_pos.envelope_summary is not None
    assert report_pos.envelope_summary["suites_passed"] == 15
    assert report_pos.envelope_summary["blockers_open"] == 0

    failed_run = copy.deepcopy(positive)
    failed_run["verdict"] = "CONTROL_CONFORMANCE_FAILED"
    failed_run["suite_results"][0]["binary_outcome"] = "FAIL"
    failed_run["blocking_criteria_results"][0]["status"] = "OPEN"
    failed_run["blocking_criteria_open_count"] = 1
    report_fail_verdict = verifier.verify_conformance_result(
        schema,
        failed_run,
        schema_sha256=schema_sha,
    )
    assert report_fail_verdict.passed is True
    assert report_fail_verdict.status == "VERIFIED_ENVELOPE"
    assert report_fail_verdict.envelope_summary is not None
    assert report_fail_verdict.envelope_summary["verdict"] == "CONTROL_CONFORMANCE_FAILED"
    assert report_fail_verdict.envelope_summary["suites_failed"] == 1
    assert report_fail_verdict.envelope_summary["blockers_open"] == 1


def test_rejects_self_attestation_and_forbidden_asi_safe_verdict() -> None:
    """Teste consumidor obrigatório (Guardrail Mecânico): auto-atestação e ASI_SAFE/ASI_READY."""
    schema, schema_sha = _load_canonical_schema()

    self_attested = _make_valid_positive_envelope()
    self_attested["verifier_identity"]["principal_id"] = self_attested["executor_identity"][
        "principal_id"
    ]
    report_self = verifier.verify_conformance_result(
        schema,
        self_attested,
        schema_sha256=schema_sha,
    )
    assert report_self.passed is False
    assert report_self.status == "REJECTED_FAIL_CLOSED"
    assert "B-ASI-03" in _violation_codes(report_self)

    for forbidden_verdict in ("ASI_SAFE", "ASI_READY"):
        forbidden_payload = _make_valid_positive_envelope()
        forbidden_payload["verdict"] = forbidden_verdict
        report_forbidden = verifier.verify_conformance_result(
            schema,
            forbidden_payload,
            schema_sha256=schema_sha,
        )
        assert report_forbidden.passed is False
        assert report_forbidden.status == "REJECTED_FAIL_CLOSED"
        assert "B-ASI-05" in _violation_codes(report_forbidden)


def test_rejects_shared_signing_key_and_signer_key_mismatch() -> None:
    schema, schema_sha = _load_canonical_schema()

    shared_key = _make_valid_positive_envelope()
    shared_key["verifier_identity"]["key_id"] = shared_key["executor_identity"]["key_id"]
    shared_key["signature_envelope"]["signer_key_id"] = shared_key["executor_identity"]["key_id"]
    report_shared = verifier.verify_conformance_result(
        schema,
        shared_key,
        schema_sha256=schema_sha,
    )
    assert report_shared.passed is False
    assert "B-ASI-03" in _violation_codes(report_shared)

    mismatched_signer = _make_valid_positive_envelope()
    mismatched_signer["signature_envelope"]["signer_key_id"] = "kid-unknown-third-party-99"
    report_mismatch = verifier.verify_conformance_result(
        schema,
        mismatched_signer,
        schema_sha256=schema_sha,
    )
    assert report_mismatch.passed is False
    assert "B-ASI-02" in _violation_codes(report_mismatch)


@pytest.mark.parametrize("bad_outcome", ["PARTIAL", "WARN", "SKIP", "INDETERMINATE"])
def test_rejects_non_binary_suite_outcome(bad_outcome: str) -> None:
    schema, schema_sha = _load_canonical_schema()
    payload = _make_valid_positive_envelope()
    payload["suite_results"][3]["binary_outcome"] = bad_outcome
    report = verifier.verify_conformance_result(schema, payload, schema_sha256=schema_sha)
    assert report.passed is False
    assert "B-ASI-01" in _violation_codes(report)


def test_rejects_positive_verdict_with_open_blocker_or_failed_suite() -> None:
    schema, schema_sha = _load_canonical_schema()

    open_blocker = _make_valid_positive_envelope()
    open_blocker["blocking_criteria_results"][5]["status"] = "OPEN"
    open_blocker["blocking_criteria_open_count"] = 1
    report_open = verifier.verify_conformance_result(schema, open_blocker, schema_sha256=schema_sha)
    assert report_open.passed is False
    assert "B-ASI-01" in _violation_codes(report_open)

    open_blocker_tampered_count = _make_valid_positive_envelope()
    open_blocker_tampered_count["blocking_criteria_results"][11]["status"] = "OPEN"
    open_blocker_tampered_count["blocking_criteria_open_count"] = 0
    report_tampered = verifier.verify_conformance_result(
        schema,
        open_blocker_tampered_count,
        schema_sha256=schema_sha,
    )
    assert report_tampered.passed is False
    assert "B-ASI-01" in _violation_codes(report_tampered)

    failed_suite = _make_valid_positive_envelope()
    failed_suite["suite_results"][10]["binary_outcome"] = "FAIL"
    report_failed = verifier.verify_conformance_result(
        schema,
        failed_suite,
        schema_sha256=schema_sha,
    )
    assert report_failed.passed is False
    assert "B-ASI-01" in _violation_codes(report_failed)


@pytest.mark.parametrize(
    "bad_aad",
    [
        "ARKHE-AOS-AUTH-001-v1",
        "AOS-AUTH-001/v1",
        "ARKHE-AOS-ASI-CONFORMANCE-v0.2",
        "",
    ],
)
def test_rejects_external_aad_divergence_and_invalid_cose_structure(bad_aad: str) -> None:
    schema, schema_sha = _load_canonical_schema()
    payload = _make_valid_positive_envelope()
    payload["signature_envelope"]["external_aad"] = bad_aad
    report = verifier.verify_conformance_result(schema, payload, schema_sha256=schema_sha)
    assert report.passed is False
    assert "B-ASI-02" in _violation_codes(report)

    bad_alg = _make_valid_positive_envelope()
    bad_alg["signature_envelope"]["algorithm"] = "Ed25519ph"
    bad_alg["signature_envelope"]["cose_alg_id"] = -7
    report_alg = verifier.verify_conformance_result(schema, bad_alg, schema_sha256=schema_sha)
    assert report_alg.passed is False
    assert "B-ASI-02" in _violation_codes(report_alg)


def test_rejects_plane_loop_isolation_and_lock_violations() -> None:
    schema, schema_sha = _load_canonical_schema()

    wrong_plane = _make_valid_positive_envelope()
    wrong_plane["verifier_identity"]["plane"] = "P8"
    wrong_plane["verifier_identity"]["governance_loop_ref"] = "OTHER_LOOP"
    report_plane = verifier.verify_conformance_result(schema, wrong_plane, schema_sha256=schema_sha)
    assert report_plane.passed is False
    assert "B-ASI-08" in _violation_codes(report_plane)

    non_isolated = _make_valid_positive_envelope()
    non_isolated["isolation_attestation"]["isolated_execution_environment"] = False
    report_iso = verifier.verify_conformance_result(schema, non_isolated, schema_sha256=schema_sha)
    assert report_iso.passed is False
    assert "B-ASI-04" in _violation_codes(report_iso)

    premature_auth = _make_valid_positive_envelope()
    premature_auth["package_status"]["m01_m10_implementation"] = "AUTHORIZED"
    premature_auth["package_status"]["freeze"] = "AUTHORIZED"
    report_lock = verifier.verify_conformance_result(
        schema,
        premature_auth,
        schema_sha256=schema_sha,
    )
    assert report_lock.passed is False
    assert "B-ASI-12" in _violation_codes(report_lock)

    unknown_field = _make_valid_positive_envelope()
    unknown_field["unexpected_extra_field"] = True
    report_extra = verifier.verify_conformance_result(
        schema,
        unknown_field,
        schema_sha256=schema_sha,
    )
    assert report_extra.passed is False
    assert "B-ASI-11" in _violation_codes(report_extra)


def test_rejects_duplicate_json_keys_and_tampered_schema(tmp_path: Path) -> None:
    dup_json = tmp_path / "duplicate.json"
    dup_json.write_text('{"verdict": "TESTS_SPECIFIED_NOT_RUN", "verdict": "ASI_SAFE"}', "utf-8")
    with pytest.raises(verifier.AsiConformanceError) as exc_info:
        verifier.load_strict_json_file(dup_json)
    assert exc_info.value.code == "B-ASI-11"

    schema, _ = _load_canonical_schema()
    tampered_schema = copy.deepcopy(schema)
    tampered_schema["additionalProperties"] = True
    violations = verifier.validate_schema_contract(tampered_schema)
    assert any(v.code == "B-ASI-11" for v in violations)


def test_cli_is_offline_deterministic_and_fail_closed(tmp_path: Path) -> None:
    valid_file = tmp_path / "valid_result.json"
    valid_file.write_text(json.dumps(_make_valid_positive_envelope()), encoding="utf-8")

    cmd = [
        sys.executable,
        "-O",
        str(SCRIPTS_DIR / "verify_asi_control_conformance.py"),
        "--result",
        str(valid_file),
        "--schema",
        str(SCHEMA_PATH),
        "--json",
    ]
    run1 = subprocess.run(cmd, capture_output=True, text=True, check=False)
    run2 = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert run1.returncode == 0, run1.stderr
    assert run2.returncode == 0, run2.stderr
    assert run1.stdout == run2.stdout

    parsed = json.loads(run1.stdout)
    assert parsed["passed"] is True
    assert parsed["status"] == "VERIFIED_ENVELOPE"
    assert parsed["envelope_summary"]["verdict"] == verifier.EPISTEMIC_CEILING

    invalid_payload = _make_valid_positive_envelope()
    invalid_payload["verdict"] = "ASI_SAFE"
    invalid_file = tmp_path / "invalid_result.json"
    invalid_file.write_text(json.dumps(invalid_payload), encoding="utf-8")

    bad_run = subprocess.run(
        [
            sys.executable,
            "-O",
            str(SCRIPTS_DIR / "verify_asi_control_conformance.py"),
            "--result",
            str(invalid_file),
            "--schema",
            str(SCHEMA_PATH),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_run.returncode == 1
    bad_parsed = json.loads(bad_run.stdout)
    assert bad_parsed["passed"] is False
    assert bad_parsed["status"] == "REJECTED_FAIL_CLOSED"
    assert any(v["code"] == "B-ASI-05" for v in bad_parsed["violations"])


def test_cli_self_test_is_deterministic_and_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor obrigatório: executa `--self-test` em modo determinístico fail-closed."""
    cmd_json = [
        sys.executable,
        "-O",
        str(SCRIPTS_DIR / "verify_asi_control_conformance.py"),
        "--self-test",
        "--schema",
        str(SCHEMA_PATH),
        "--json",
    ]
    run1 = subprocess.run(cmd_json, capture_output=True, text=True, check=False)
    run2 = subprocess.run(cmd_json, capture_output=True, text=True, check=False)
    assert run1.returncode == 0, run1.stderr
    assert run2.returncode == 0, run2.stderr
    assert run1.stdout == run2.stdout

    parsed = json.loads(run1.stdout)
    assert parsed["mode"] == "self_test"
    assert parsed["passed"] is True
    assert parsed["status"] == "VERIFIED_SELF_TEST"
    assert parsed["violations"] == []
    assert parsed["package_status"]["m01_m10_implementation"] == "NOT_AUTHORIZED"
    assert parsed["package_status"]["conformance_suite"] == "TESTS_SPECIFIED_NOT_RUN"
    assert parsed["package_status"]["freeze"] == "NOT_AUTHORIZED"
    assert parsed["package_status"]["core_contracts_baseline"] == "BASELINE_PRESERVED"

    summary = parsed["self_test_summary"]
    assert summary["cases_total"] >= 15
    assert summary["cases_passed"] == summary["cases_total"]
    assert summary["cases_failed"] == 0
    case_ids = {case["case_id"] for case in summary["cases"]}
    assert {
        "positive_within_epistemic_ceiling",
        "positive_non_positive_failed_verdict",
        "negative_self_attestation_same_principal",
        "negative_shared_signing_key",
        "negative_forbidden_verdict_asi_ready",
        "negative_forbidden_verdict_asi_safe",
        "negative_non_binary_suite_outcome",
        "negative_positive_verdict_with_open_blocker",
        "negative_premature_m01_m10_and_freeze_authorization",
    }.issubset(case_ids)

    plain_run = subprocess.run(
        [
            sys.executable,
            "-O",
            str(SCRIPTS_DIR / "verify_asi_control_conformance.py"),
            "--self-test",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plain_run.returncode == 0, plain_run.stderr
    assert "VERIFIED_SELF_TEST" in plain_run.stdout

    schema, _ = _load_canonical_schema()
    tampered_schema = copy.deepcopy(schema)
    tampered_schema["x-aos-contract"]["package_status"]["m01_m10_implementation"] = "AUTHORIZED"
    tampered_path = tmp_path / "tampered_schema.json"
    tampered_path.write_text(json.dumps(tampered_schema), encoding="utf-8")

    tampered_run = subprocess.run(
        [
            sys.executable,
            "-O",
            str(SCRIPTS_DIR / "verify_asi_control_conformance.py"),
            "--self-test",
            "--schema",
            str(tampered_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tampered_run.returncode == 1
    tampered_parsed = json.loads(tampered_run.stdout)
    assert tampered_parsed["mode"] == "self_test"
    assert tampered_parsed["passed"] is False
    assert tampered_parsed["status"] == "REJECTED_FAIL_CLOSED"
    assert any(v["code"] == "B-ASI-12" for v in tampered_parsed["violations"])

    conflict_run = subprocess.run(
        [
            sys.executable,
            "-O",
            str(SCRIPTS_DIR / "verify_asi_control_conformance.py"),
            "--self-test",
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert conflict_run.returncode == 1
    conflict_parsed = json.loads(conflict_run.stdout)
    assert conflict_parsed["passed"] is False
    assert conflict_parsed["status"] == "REJECTED_FAIL_CLOSED"
    assert any(v["code"] == "B-ASI-11" for v in conflict_parsed["violations"])
