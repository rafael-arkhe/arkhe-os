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

import ast
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
VERIFIER_SCRIPT_PATH = SCRIPTS_DIR / "verify_asi_control_conformance.py"
PINNED_CRYPTOGRAPHY = "cryptography==46.0.7"
REQUIRED_ASI_CHECK_SCHEMA_CMD = (
    "python3 -O scripts/verify_asi_control_conformance.py --check-schema --json"
)
REQUIRED_ASI_SELF_TEST_CMD = (
    "python3 -O scripts/verify_asi_control_conformance.py --self-test --json"
)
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
            "signature_profile": "ED25519",
            "algorithm": "Ed25519",
            "cose_alg_id": -8,
            "signed_date": "2027-12-31",
            "pqc_policy_ref": "AOS-PQC-TRANSITION-POLICY-v0.1",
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


@pytest.mark.parametrize(
    ("case_name", "raw_payload"),
    [
        ("nfc_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}'),
        ("ieee754_overflow", '{"a": 1e309}'),
        ("utf8_surrogate", r'{"a": "\ud800"}'),
    ],
)
def test_rejects_strict_json_f01_violations_fail_closed(
    tmp_path: Path,
    case_name: str,
    raw_payload: str,
) -> None:
    """Teste consumidor fail-closed AACA/F0.1: colisão NFC, overflow IEEE-754 e surrogate UTF-8."""
    with pytest.raises(verifier.AsiConformanceError) as exc_info:
        verifier.loads_strict_json(raw_payload)
    assert exc_info.value.code == "B-ASI-11"

    bad_file = tmp_path / f"{case_name}.json"
    bad_file.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(verifier.AsiConformanceError) as file_exc:
        verifier.load_strict_json_file(bad_file)
    assert file_exc.value.code == "B-ASI-11"

    helper_path = SCRIPTS_DIR / "_strict_json_f01.py"
    tree = ast.parse(helper_path.read_text(encoding="utf-8"), filename=str(helper_path))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_lines == [], (
        f"scripts/_strict_json_f01.py contém assert nas linhas {assert_lines}"
    )


@pytest.mark.parametrize(
    ("case_id", "poisoned_json"),
    [
        ("nfc_key_collision", '{"caf\u00e9": 1, "cafe\u0301": 2}'),
        ("nested_nfc_key_collision", '{"outer": {"caf\u00e9": 1, "cafe\u0301": 2}}'),
        ("float_overflow_pos", '{"score": 1e309}'),
        ("float_overflow_neg", '{"score": -1e309}'),
        ("surrogate_in_value", '{"bad": "\\ud800"}'),
        ("surrogate_in_key", '{"\\ud800": 1}'),
        ("surrogate_nested_list", '{"items": [{"nested": "\\udfff"}]}'),
    ],
)
def test_f01_strict_json_rejects_nfc_collision_overflow_and_surrogates(
    tmp_path: Path,
    case_id: str,
    poisoned_json: str,
) -> None:
    """Contrato F0.1: loads_strict_json rejeita colisão NFC, overflow 1e309 e surrogate \\ud800."""
    with pytest.raises(verifier.AsiConformanceError) as exc_direct:
        verifier.loads_strict_json(poisoned_json)
    if exc_direct.value.code != "B-ASI-11":
        raise AssertionError(f"{case_id}: esperado B-ASI-11, obtido {exc_direct.value.code!r}")

    poisoned_file = tmp_path / f"{case_id}.json"
    poisoned_file.write_text(poisoned_json, encoding="utf-8")
    with pytest.raises(verifier.AsiConformanceError) as exc_file:
        verifier.load_strict_json_file(poisoned_file)
    if exc_file.value.code != "B-ASI-11":
        raise AssertionError(
            f"{case_id} (arquivo): esperado B-ASI-11, obtido {exc_file.value.code!r}"
        )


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


def _extract_job_run_lines(workflow_text: str, job_name: str) -> tuple[str, ...]:
    """Extrai linhas ativas (não comentadas) de blocos `run:` de um job sem depender de `PyYAML`."""
    lines = workflow_text.splitlines()
    in_jobs = False
    in_target_job = False
    job_indent = -1
    in_run_block = False
    run_key_indent = -1
    collected: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_jobs:
            if not stripped.startswith("#") and indent == 0 and stripped == "jobs:":
                in_jobs = True
            continue

        if not stripped.startswith("#") and indent == 0:
            break

        if not in_target_job:
            if not stripped.startswith("#") and stripped == f"{job_name}:":
                in_target_job = True
                job_indent = indent
            continue

        if in_run_block:
            if indent <= run_key_indent:
                in_run_block = False
            else:
                if not stripped.startswith("#"):
                    collected.append(stripped)
                continue

        if stripped.startswith("#"):
            continue

        if indent <= job_indent:
            break

        run_line = stripped[2:].lstrip() if stripped.startswith("- ") else stripped
        if run_line.startswith("run:"):
            cmd = run_line[len("run:") :].strip().strip("'\"")
            if cmd in {"|", "|-", "|+", ">", ">-", ">+"}:
                in_run_block = True
                run_key_indent = indent + (2 if stripped.startswith("- ") else 0)
            elif cmd:
                collected.append(cmd)

    return tuple(collected)


def _find_assert_nodes(source_text: str, filename: str = "<memory>") -> list[int]:
    """Retorna as linhas de quaisquer instruções `assert` no código-fonte Python."""
    tree = ast.parse(source_text, filename=filename)
    return sorted(node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert))


def _has_pinned_cryptography_install(run_lines: tuple[str, ...]) -> bool:
    return any("pip install" in line and PINNED_CRYPTOGRAPHY in line for line in run_lines)


def _has_asi_self_test_invocation(run_lines: tuple[str, ...]) -> bool:
    return any(
        "python3 -O scripts/verify_asi_control_conformance.py" in line and "--self-test" in line
        for line in run_lines
    )


def test_contracts_guard_pins_cryptography_and_enforces_asi_self_test() -> None:
    """Teste consumidor fail-closed: exige `cryptography==46.0.7` e `--self-test` em CI."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    cg_run_lines = _extract_job_run_lines(workflow_text, "contracts-guard")
    ucf_run_lines = _extract_job_run_lines(workflow_text, "aos-json-c14n-ucf-guard")

    assert cg_run_lines, (
        "FAIL_CLOSED: nenhum comando `run:` ativo encontrado no job `contracts-guard`."
    )
    assert _has_pinned_cryptography_install(ucf_run_lines), (
        f"FAIL_CLOSED: pin de referência `{PINNED_CRYPTOGRAPHY}` ausente em `aos-json-c14n-ucf-guard`."
    )
    assert _has_pinned_cryptography_install(cg_run_lines), (
        f"FAIL_CLOSED: job `contracts-guard` deve instalar `{PINNED_CRYPTOGRAPHY}` pinada "
        f"(comandos encontrados: {cg_run_lines!r})."
    )
    assert REQUIRED_ASI_CHECK_SCHEMA_CMD in cg_run_lines, (
        f"FAIL_CLOSED: comando obrigatório `{REQUIRED_ASI_CHECK_SCHEMA_CMD}` ausente no job "
        f"`contracts-guard` (encontrados: {cg_run_lines!r})."
    )
    assert REQUIRED_ASI_SELF_TEST_CMD in cg_run_lines, (
        f"FAIL_CLOSED: comando obrigatório `{REQUIRED_ASI_SELF_TEST_CMD}` ausente no job "
        f"`contracts-guard` (encontrados: {cg_run_lines!r})."
    )
    assert _has_asi_self_test_invocation(cg_run_lines)

    # Testes negativos anti-vacuidade: reduzir para apenas `--check-schema` ou remover o pin deve falhar.
    reduced_to_check_schema = workflow_text.replace(
        REQUIRED_ASI_SELF_TEST_CMD,
        f"# {REQUIRED_ASI_SELF_TEST_CMD}",
    )
    assert reduced_to_check_schema != workflow_text
    reduced_lines = _extract_job_run_lines(reduced_to_check_schema, "contracts-guard")
    assert not _has_asi_self_test_invocation(reduced_lines), (
        "FAIL_CLOSED: mutação negativa inválida — comentar `--self-test` deveria falhar a guarda."
    )

    without_crypto_in_cg = workflow_text.replace(
        f"jsonschema==4.23.0 {PINNED_CRYPTOGRAPHY}",
        "jsonschema==4.23.0",
        1,
    )
    assert without_crypto_in_cg != workflow_text
    no_crypto_lines = _extract_job_run_lines(without_crypto_in_cg, "contracts-guard")
    assert not _has_pinned_cryptography_install(no_crypto_lines), (
        "FAIL_CLOSED: mutação negativa inválida — remover `cryptography==46.0.7` de "
        "`contracts-guard` deveria falhar a guarda mesmo com o pin em `aos-json-c14n-ucf-guard`."
    )


def test_verifier_script_forbids_assert_and_runs_self_test_under_python_o() -> None:
    """Garante ausência de `assert` no verificador e aprovação de `--self-test` sob `python3 -O`."""
    source_text = VERIFIER_SCRIPT_PATH.read_text(encoding="utf-8")
    assert_lines = _find_assert_nodes(source_text, filename=str(VERIFIER_SCRIPT_PATH))
    assert not assert_lines, (
        "FAIL_CLOSED: `scripts/verify_asi_control_conformance.py` não pode depender de `assert` "
        f"em código de validação (linhas encontradas: {assert_lines})."
    )

    # Teste negativo anti-vacuidade do scanner AST.
    synthetic_asserts = _find_assert_nodes("def _validate(x):\n    assert x\n", filename="<synth>")
    assert synthetic_asserts == [2], (
        f"FAIL_CLOSED: scanner AST não detectou `assert` sintético: {synthetic_asserts!r}"
    )

    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--self-test",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["mode"] == "self_test"
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SELF_TEST"
    assert payload["package_status"]["conformance_suite"] == "TESTS_SPECIFIED_NOT_RUN"
    assert payload["package_status"]["m01_m10_implementation"] == "NOT_AUTHORIZED"
    assert payload["package_status"]["freeze"] == "NOT_AUTHORIZED"


def test_enforces_bidirectional_pqc_transition_policy_cutoff_2028(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: exige vínculo PQC 2028-01-01 no schema ASI, matriz e schema PQC."""
    schema, _ = _load_canonical_schema()
    matrix_path = REPO_ROOT / verifier.DEFAULT_MATRIX_REL
    pqc_schema_path = REPO_ROOT / verifier.DEFAULT_PQC_POLICY_SCHEMA_REL
    assert matrix_path.is_file(), f"matriz ASI ausente: {matrix_path}"
    assert pqc_schema_path.is_file(), f"schema PQC ausente: {pqc_schema_path}"

    matrix, _ = verifier.load_strict_json_file(matrix_path)
    pqc_schema, _ = verifier.load_strict_json_file(pqc_schema_path)

    # 1. Vínculo canônico válido passa na validação direta e na CLI sob python3 -O.
    assert verifier.validate_pqc_transition_binding(schema, matrix, pqc_schema) == []
    proc_ok = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert json.loads(proc_ok.stdout)["passed"] is True

    # 2. Negativo A: alterar cutoff_date no SSOT do schema ASI falha fechado com B-ASI-02.
    tampered_schema = copy.deepcopy(schema)
    tampered_schema["x-aos-contract"]["read_only_contract_references"][
        "aos_pqc_transition_policy_v0_1"
    ]["cutoff_date"] = "2099-01-01"
    tampered_schema_path = tmp_path / "asi_bad_pqc_cutoff.schema.json"
    tampered_schema_path.write_text(json.dumps(tampered_schema, indent=2), encoding="utf-8")
    proc_bad_schema = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--schema",
            str(tampered_schema_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_schema.returncode == 1
    assert any(v["code"] == "B-ASI-02" for v in json.loads(proc_bad_schema.stdout)["violations"])

    # 3. Negativo B: alterar cutoff_date no SSOT de asi-reconciliation-matrix-v0.1.json falha fechado com B-ASI-02.
    tampered_matrix = copy.deepcopy(matrix)
    tampered_matrix["read_only_contract_references"]["aos_pqc_transition_policy_v0_1"][
        "cutoff_date"
    ] = "2030-01-01"
    tampered_matrix_path = tmp_path / "matrix_bad_pqc_cutoff.json"
    tampered_matrix_path.write_text(json.dumps(tampered_matrix, indent=2), encoding="utf-8")
    proc_bad_matrix = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--matrix",
            str(tampered_matrix_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_matrix.returncode == 1
    assert any(v["code"] == "B-ASI-02" for v in json.loads(proc_bad_matrix.stdout)["violations"])

    # 4. Negativo C: remover AOS-ASI-CONTROL-CONFORMANCE-v0.1 de related_contracts no schema PQC falha fechado.
    tampered_pqc = copy.deepcopy(pqc_schema)
    tampered_pqc["x-aos-contract"]["related_contracts"] = [
        item
        for item in tampered_pqc["x-aos-contract"]["related_contracts"]
        if item != verifier.CONTRACT_ID
    ]
    tampered_pqc_path = tmp_path / "pqc_missing_asi_ref.schema.json"
    tampered_pqc_path.write_text(json.dumps(tampered_pqc, indent=2), encoding="utf-8")
    proc_bad_pqc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--pqc-policy-schema",
            str(tampered_pqc_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_pqc.returncode == 1
    assert any(v["code"] == "B-ASI-02" for v in json.loads(proc_bad_pqc.stdout)["violations"])

    # 5. Autoteste sob python3 -O inclui e aprova os casos negativos PQC bidirecionais.
    proc_self = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--self-test",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_self.returncode == 0, proc_self.stderr
    self_payload = json.loads(proc_self.stdout)
    case_ids = {case["case_id"]: case for case in self_payload["self_test_summary"]["cases"]}
    assert "negative_schema_pqc_cutoff_drift" in case_ids
    assert case_ids["negative_schema_pqc_cutoff_drift"]["passed"] is True
    assert "negative_matrix_pqc_cutoff_drift" in case_ids
    assert case_ids["negative_matrix_pqc_cutoff_drift"]["passed"] is True
    assert "negative_pqc_policy_schema_missing_asi_related_contract" in case_ids
    assert case_ids["negative_pqc_policy_schema_missing_asi_related_contract"]["passed"] is True
    assert "negative_schema_duplicate_top_level_pqc_key" in case_ids
    assert case_ids["negative_schema_duplicate_top_level_pqc_key"]["passed"] is True
    assert "negative_matrix_duplicate_top_level_pqc_key" in case_ids
    assert case_ids["negative_matrix_duplicate_top_level_pqc_key"]["passed"] is True


@pytest.mark.parametrize("dup_key", verifier.FORBIDDEN_DUPLICATE_SCHEMA_PQC_KEYS)
def test_rejects_duplicate_top_level_pqc_keys_outside_ssot_in_asi_schema(
    tmp_path: Path,
    dup_key: str,
) -> None:
    """Teste negativo fail-closed: reinserir chave PQC duplicada fora do SSOT no schema ASI falha."""
    schema, _ = _load_canonical_schema()
    matrix, _ = verifier.load_strict_json_file(REPO_ROOT / verifier.DEFAULT_MATRIX_REL)
    pqc_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_PQC_POLICY_SCHEMA_REL
    )

    mutated = copy.deepcopy(schema)
    mutated["x-aos-contract"][dup_key] = "AOS-PQC-TRANSITION-POLICY-v0.1"

    schema_violations = verifier.validate_schema_contract(mutated)
    assert any(v.code == "B-ASI-02" and dup_key in v.message for v in schema_violations)

    binding_violations = verifier.validate_pqc_transition_binding(mutated, matrix, pqc_schema)
    assert any(v.code == "B-ASI-02" and dup_key in v.message for v in binding_violations)

    mutated_path = tmp_path / f"asi_dup_{dup_key}.schema.json"
    mutated_path.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--schema",
            str(mutated_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert any(v["code"] == "B-ASI-02" for v in json.loads(proc.stdout)["violations"])


def test_rejects_duplicate_top_level_pqc_key_outside_ssot_in_asi_matrix(tmp_path: Path) -> None:
    """Teste negativo fail-closed: reinserir pqc_transition_policy fora do SSOT na matriz ASI falha."""
    schema, _ = _load_canonical_schema()
    matrix, _ = verifier.load_strict_json_file(REPO_ROOT / verifier.DEFAULT_MATRIX_REL)
    pqc_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_PQC_POLICY_SCHEMA_REL
    )

    mutated_matrix = copy.deepcopy(matrix)
    mutated_matrix["pqc_transition_policy"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "cutoff_date": "2028-01-01",
    }
    binding_violations = verifier.validate_pqc_transition_binding(
        schema, mutated_matrix, pqc_schema
    )
    assert any(
        v.code == "B-ASI-02" and "pqc_transition_policy" in v.message for v in binding_violations
    )

    mutated_matrix_path = tmp_path / "matrix_dup_pqc.json"
    mutated_matrix_path.write_text(json.dumps(mutated_matrix, indent=2), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--matrix",
            str(mutated_matrix_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert any(v["code"] == "B-ASI-02" for v in json.loads(proc.stdout)["violations"])


@pytest.mark.parametrize("post_cutoff_date", ["2028-01-01", "2028-06-15", "2030-01-01"])
def test_rejects_pure_ed25519_conformance_result_post_2028_cutoff(post_cutoff_date: str) -> None:
    """Teste fail-first: rejeita ConformanceResult com Ed25519 puro a partir de 2028-01-01."""
    schema, schema_sha = _load_canonical_schema()
    payload = _make_valid_positive_envelope()
    payload["signature_envelope"]["signature_profile"] = "ED25519"
    payload["signature_envelope"]["algorithm"] = "Ed25519"
    payload["signature_envelope"]["cose_alg_id"] = -8
    payload["signature_envelope"]["signed_date"] = post_cutoff_date

    report = verifier.verify_conformance_result(schema, payload, schema_sha256=schema_sha)
    assert report.passed is False
    assert report.status == "REJECTED_FAIL_CLOSED"
    assert "B-ASI-02" in _violation_codes(report)
    assert any("ED25519_SIGN_DISALLOWED_POST_2028" in v.message for v in report.violations)


@pytest.mark.parametrize(
    ("profile", "algorithm", "cose_alg_id"),
    [
        ("HYBRID_ED25519_ML_DSA_65", "Ed25519 + ML-DSA-65", -49),
        ("ML_DSA_65", "ML-DSA-65", -49),
    ],
)
def test_accepts_pqc_target_profiles_post_2028_and_rejects_profile_mismatch(
    profile: str,
    algorithm: str,
    cose_alg_id: int,
) -> None:
    """Aceita HYBRID_ED25519_ML_DSA_65 e ML_DSA_65 pós-2028 e rejeita divergência de perfil."""
    schema, schema_sha = _load_canonical_schema()
    payload = _make_valid_positive_envelope()
    payload["signature_envelope"]["signature_profile"] = profile
    payload["signature_envelope"]["algorithm"] = algorithm
    payload["signature_envelope"]["cose_alg_id"] = cose_alg_id
    payload["signature_envelope"]["signed_date"] = "2028-01-01"

    report = verifier.verify_conformance_result(schema, payload, schema_sha256=schema_sha)
    assert report.passed is True
    assert report.status == "VERIFIED_ENVELOPE"

    mismatched = copy.deepcopy(payload)
    mismatched["signature_envelope"]["algorithm"] = "Ed25519"
    mismatched["signature_envelope"]["cose_alg_id"] = -8
    mismatch_report = verifier.verify_conformance_result(
        schema,
        mismatched,
        schema_sha256=schema_sha,
    )
    assert mismatch_report.passed is False
    assert "B-ASI-02" in _violation_codes(mismatch_report)


def test_rejects_asfc_and_pqc_readonly_reference_drift_in_schema_and_matrix(
    tmp_path: Path,
) -> None:
    """Teste fail-first: detecta drift nas referências somente-leitura ASFC-v0.1 e PQC."""
    schema, _ = _load_canonical_schema()

    # Drift 1: remoção/alteração da referência somente-leitura ASFC-v0.1 no schema.
    drifted_asfc = copy.deepcopy(schema)
    drifted_asfc["x-aos-contract"]["read_only_contract_references"]["asfc_v0_1"][
        "rejected_revocation_models"
    ] = {}
    asfc_violations = verifier.validate_schema_contract(drifted_asfc)
    assert any(v.code == "B-ASI-06" for v in asfc_violations)

    # Drift 2: alteração da data de corte PQC no schema.
    drifted_pqc = copy.deepcopy(schema)
    drifted_pqc["x-aos-contract"]["read_only_contract_references"][
        "aos_pqc_transition_policy_v0_1"
    ]["cutoff_date"] = "2030-01-01"
    pqc_violations = verifier.validate_schema_contract(drifted_pqc)
    assert any(v.code == "B-ASI-02" for v in pqc_violations)

    # Drift 3: remoção de vínculo ASFC-v0.1 em M08 na matriz asi-reconciliation-matrix-v0.1.json.
    matrix_path = REPO_ROOT / "docs/contracts/asi-reconciliation-matrix-v0.1.json"
    matrix_data, _ = verifier.load_strict_json_file(matrix_path)
    drifted_matrix = copy.deepcopy(matrix_data)
    for mod in drifted_matrix["modules"]:
        if mod["id"] == "M08":
            mod.pop("asfc_v0_1_binding", None)
    drifted_matrix_path = tmp_path / "drifted_matrix.json"
    drifted_matrix_path.write_text(json.dumps(drifted_matrix), encoding="utf-8")

    binding_violations = verifier.validate_readonly_contract_bindings(
        schema,
        repo_root=REPO_ROOT,
        matrix_path=drifted_matrix_path,
    )
    assert any(v.code == "B-ASI-06" and "M08" in v.message for v in binding_violations)

    # Caso positivo: bindings em disco íntegros sem drift.
    clean_violations = verifier.validate_readonly_contract_bindings(
        schema,
        repo_root=REPO_ROOT,
    )
    assert clean_violations == []


def test_rejects_pqc_top_level_vs_readonly_reference_cutoff_divergence(
    tmp_path: Path,
) -> None:
    """Teste consumidor negativo (Guardrail Mecânico): rejeita chave PQC duplicada e drift no SSOT."""
    assert not hasattr(verifier, "DEFAULT_PQC_SCHEMA_REL"), (
        "constante duplicada DEFAULT_PQC_SCHEMA_REL deve permanecer removida"
    )

    schema, _ = _load_canonical_schema()
    matrix_path = REPO_ROOT / verifier.DEFAULT_MATRIX_REL
    pqc_schema_path = REPO_ROOT / verifier.DEFAULT_PQC_POLICY_SCHEMA_REL
    matrix, _ = verifier.load_strict_json_file(matrix_path)
    pqc_schema, _ = verifier.load_strict_json_file(pqc_schema_path)

    # 1. Reinserir chave PQC top-level no schema (mantendo read_only_contract_references intacto).
    schema_top_tampered = copy.deepcopy(schema)
    schema_top_tampered["x-aos-contract"]["pqc_cutoff_date"] = "2030-01-01"
    v_schema_top = verifier.validate_pqc_transition_binding(schema_top_tampered, matrix, pqc_schema)
    assert any(
        v.code == "B-ASI-02" and "chave PQC duplicada proibida fora do SSOT" in v.message
        for v in v_schema_top
    )
    v_schema_contract_top = verifier.validate_schema_contract(schema_top_tampered)
    assert any(
        v.code == "B-ASI-02" and "chave PQC duplicada proibida fora do SSOT" in v.message
        for v in v_schema_contract_top
    )

    # 2. Adulterar read_only_contract_references.aos_pqc_transition_policy_v0_1.cutoff_date no schema.
    schema_ref_tampered = copy.deepcopy(schema)
    schema_ref_tampered["x-aos-contract"]["read_only_contract_references"][
        "aos_pqc_transition_policy_v0_1"
    ]["cutoff_date"] = "2030-01-01"
    v_schema_ref = verifier.validate_pqc_transition_binding(schema_ref_tampered, matrix, pqc_schema)
    assert any(v.code == "B-ASI-02" and "cutoff_date" in v.message for v in v_schema_ref)
    schema_ref_path = tmp_path / "schema_pqc_ref_cutoff_tampered.json"
    schema_ref_path.write_text(json.dumps(schema_ref_tampered, indent=2), encoding="utf-8")
    proc_schema_ref = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--schema",
            str(schema_ref_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_schema_ref.returncode == 1
    assert any(
        v["code"] == "B-ASI-02" and "cutoff_date" in v["message"]
        for v in json.loads(proc_schema_ref.stdout)["violations"]
    )

    # 3. Reinserir bloco top-level duplicado pqc_transition_policy em asi-reconciliation-matrix-v0.1.json.
    matrix_top_tampered = copy.deepcopy(matrix)
    matrix_top_tampered["pqc_transition_policy"] = {"cutoff_date": "2030-01-01"}
    v_matrix_top = verifier.validate_pqc_transition_binding(schema, matrix_top_tampered, pqc_schema)
    assert any(
        v.code == "B-ASI-02" and "chave PQC duplicada proibida fora do SSOT" in v.message
        for v in v_matrix_top
    )

    # 4. Adulterar read_only_contract_references.aos_pqc_transition_policy_v0_1.cutoff_date na matriz.
    matrix_ref_tampered = copy.deepcopy(matrix)
    matrix_ref_tampered["read_only_contract_references"]["aos_pqc_transition_policy_v0_1"][
        "cutoff_date"
    ] = "2030-01-01"
    v_matrix_ref = verifier.validate_pqc_transition_binding(schema, matrix_ref_tampered, pqc_schema)
    assert any(v.code == "B-ASI-02" and "cutoff_date" in v.message for v in v_matrix_ref)
    matrix_ref_path = tmp_path / "matrix_pqc_ref_cutoff_tampered.json"
    matrix_ref_path.write_text(json.dumps(matrix_ref_tampered, indent=2), encoding="utf-8")
    proc_matrix_ref = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT_PATH),
            "--matrix",
            str(matrix_ref_path),
            "--check-schema",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_matrix_ref.returncode == 1
    assert any(
        v["code"] == "B-ASI-02" and "cutoff_date" in v["message"]
        for v in json.loads(proc_matrix_ref.stdout)["violations"]
    )


@pytest.mark.parametrize("suffix", ["\n", "\r", "\x00"])
def test_asi_conformance_rejects_trailing_newline_and_control_chars_fail_closed(
    suffix: str,
) -> None:
    """Teste consumidor sob python3 -O: rejeita \\n/\\r/\\x00 em signed_date, digests e identidades."""
    schema, schema_sha = _load_canonical_schema()
    mutations: tuple[tuple[str, Any, str], ...] = (
        (
            "signed_date",
            lambda d: d["signature_envelope"].__setitem__(
                "signed_date", f"{d['signature_envelope']['signed_date']}{suffix}"
            ),
            "B-ASI-02",
        ),
        (
            "payload_digest",
            lambda d: d["signature_envelope"].__setitem__(
                "payload_digest", f"{d['signature_envelope']['payload_digest']}{suffix}"
            ),
            "B-ASI-02",
        ),
        (
            "signature_digest",
            lambda d: d["signature_envelope"].__setitem__(
                "signature_digest", f"{d['signature_envelope']['signature_digest']}{suffix}"
            ),
            "B-ASI-02",
        ),
        (
            "suite_evidence_digest",
            lambda d: d["suite_results"][0].__setitem__(
                "evidence_digest", f"{d['suite_results'][0]['evidence_digest']}{suffix}"
            ),
            "B-ASI-11",
        ),
        (
            "executor_principal_id",
            lambda d: d["executor_identity"].__setitem__(
                "principal_id", f"{d['executor_identity']['principal_id']}{suffix}"
            ),
            "B-ASI-11",
        ),
    )
    for label, mutator, expected_code in mutations:
        candidate = _make_valid_positive_envelope()
        mutator(candidate)
        report = verifier.verify_conformance_result(schema, candidate, schema_sha256=schema_sha)
        if report.passed is not False:
            raise AssertionError(f"{label} com {suffix!r} deve falhar fechado")
        codes = _violation_codes(report)
        if expected_code not in codes:
            raise AssertionError(
                f"{label} com {suffix!r}: esperado {expected_code!r}, obtido {codes!r}"
            )
