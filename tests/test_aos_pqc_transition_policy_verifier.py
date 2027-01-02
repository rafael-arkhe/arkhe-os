"""Suíte de testes consumidora fail-closed para `scripts/verify_aos_pqc_transition_policy.py`.

Valida o verificador CLI determinístico offline de `AOS-PQC-TRANSITION-POLICY-v0.1`:
- execução em `python3 -O` (`--check-schema`, `--self-test` determinístico, `--evaluation`) e
  ausência mecânica de instruções `assert` no verificador;
- validação contra `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (Draft 2020-12
  fechado) e paridade estrita com `docs/contracts/AOS-JSON-C14N-1-PROFILE.json`
  (`PROFILE_PARITY_DRIFT`);
- rejeição de `Ed25519` isolado em `sign` para `evaluated_date >= 2028-01-01`
  (`ED25519_SIGN_DISALLOWED_POST_2028`);
- rejeição de `Ed25519` isolado em `verify` pós-corte sem `legacy-use` / `legacy_provenance` ou
  com `origin_signed_date >= 2028-01-01` (`ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE`,
  `ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID`);
- rejeição de qualquer remoção ou promoção das travas `IMPLEMENTATION = NOT_AUTHORIZED` e
  `FREEZE = NOT_AUTHORIZED` (`EPISTEMIC_PROMOTION_FORBIDDEN`);
- guarda de integração obrigatória em `.github/workflows/contracts-guard.yml`.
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
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_aos_pqc_transition_policy as verifier  # noqa: E402

SCRIPT_PATH = REPO_ROOT / "scripts/verify_aos_pqc_transition_policy.py"
SCHEMA_PATH = REPO_ROOT / verifier.DEFAULT_SCHEMA_REL
C14N_PROFILE_PATH = REPO_ROOT / verifier.DEFAULT_C14N_PROFILE_REL
DOC_PATH = REPO_ROOT / verifier.DEFAULT_DOC_REL
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/contracts-guard.yml"


def _load_canonical_artifacts() -> tuple[dict[str, Any], str, dict[str, Any], str, str, str]:
    schema, schema_sha = verifier.load_strict_json_file(SCHEMA_PATH)
    c14n_profile, c14n_sha = verifier.load_strict_json_file(C14N_PROFILE_PATH)
    doc_content, doc_sha = verifier.load_text_file(DOC_PATH)
    return schema, schema_sha, c14n_profile, c14n_sha, doc_content, doc_sha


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


def test_verifier_contains_no_assert_statements_for_python_o_safety() -> None:
    tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"), filename=str(SCRIPT_PATH))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_lines == [], (
        f"scripts/verify_aos_pqc_transition_policy.py contém assert nas linhas {assert_lines}"
    )


def test_verifier_has_no_duplicate_top_level_definitions_and_sha256_uses_control_char_guard() -> (
    None
):
    """Guarda AST fail-closed (imune a python3 -O): bloqueia redefinições top-level duplicadas."""
    tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"), filename=str(SCRIPT_PATH))
    definitions: dict[str, list[int]] = {}
    sha256_fn: ast.FunctionDef | None = None

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            definitions.setdefault(node.name, []).append(node.lineno)
            if isinstance(node, ast.FunctionDef) and node.name == "_is_valid_sha256_prefixed":
                sha256_fn = node
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    definitions.setdefault(target.id, []).append(node.lineno)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            definitions.setdefault(node.target.id, []).append(node.lineno)

    duplicates = {name: lines for name, lines in definitions.items() if len(lines) > 1}
    if duplicates:
        raise AssertionError(
            "scripts/verify_aos_pqc_transition_policy.py contém definições top-level "
            f"duplicadas: {duplicates}"
        )

    if sha256_fn is None:
        raise AssertionError(
            "scripts/verify_aos_pqc_transition_policy.py não define _is_valid_sha256_prefixed"
        )

    calls_control_char_guard = any(
        isinstance(child, ast.Call)
        and isinstance(child.func, ast.Name)
        and child.func.id == "_contains_control_chars"
        for child in ast.walk(sha256_fn)
    )
    if not calls_control_char_guard:
        raise AssertionError(
            "_is_valid_sha256_prefixed deve referenciar e invocar _contains_control_chars"
        )


def test_check_schema_cli_under_python_optimized_verifies_schema_parity_and_locks() -> None:
    proc = _run_cli_optimized("--check-schema", "--json")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SCHEMA"
    assert payload["mode"] == "schema_only"
    assert payload["contract_id"] == verifier.CONTRACT_ID
    assert payload["cutoff_date"] == "2028-01-01"
    assert payload["substrate"] == verifier.CANONICAL_SUBSTRATE
    assert payload["epistemic_locks"] == {
        "epistemic_status": "SPECIFIED_DRAFT",
        "freeze": "NOT_AUTHORIZED",
        "implementation": "NOT_AUTHORIZED",
    }
    assert payload["schema_sha256"].startswith("sha256:")
    assert payload["c14n_profile_sha256"].startswith("sha256:")
    assert payload["doc_sha256"].startswith("sha256:")
    assert payload["violations"] == []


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
    summary = payload["self_test_summary"]
    assert summary["schema_verified"] is True
    assert summary["cases_failed"] == 0
    assert summary["cases_total"] >= 26
    assert summary["cases_passed"] == summary["cases_total"]


def test_evaluation_cli_accepts_valid_and_rejects_disallowed_post_2028_under_python_o(
    tmp_path: Path,
) -> None:
    valid_payload = verifier.build_policy_evaluation_fixture(
        operation="sign",
        signature_profile="HYBRID_ED25519_ML_DSA_65",
        evaluated_date="2028-01-01",
        usage_mode="standard",
        legacy_provenance=None,
        verdict="ALLOW",
        rejection_code=None,
    )
    valid_path = tmp_path / "valid_hybrid.json"
    valid_path.write_text(json.dumps(valid_payload, indent=2), encoding="utf-8")

    proc_ok = _run_cli_optimized("--evaluation", str(valid_path), "--json")
    assert proc_ok.returncode == 0, proc_ok.stderr
    ok_data = json.loads(proc_ok.stdout)
    assert ok_data["passed"] is True
    assert ok_data["status"] == "VERIFIED_EVALUATION"
    assert ok_data["evaluation_summary"]["signature_profile"] == "HYBRID_ED25519_ML_DSA_65"

    bad_payload = verifier.build_policy_evaluation_fixture(
        operation="sign",
        signature_profile="ED25519",
        evaluated_date="2028-01-01",
        usage_mode="standard",
        legacy_provenance=None,
        verdict="ALLOW_DEPRECATED_WINDOW",
        rejection_code=None,
    )
    bad_path = tmp_path / "bad_ed25519_sign.json"
    bad_path.write_text(json.dumps(bad_payload, indent=2), encoding="utf-8")

    proc_bad = _run_cli_optimized("--evaluation", str(bad_path), "--json")
    assert proc_bad.returncode == 1
    bad_data = json.loads(proc_bad.stdout)
    assert bad_data["passed"] is False
    assert bad_data["status"] == "REJECTED_FAIL_CLOSED"
    codes = {item["code"] for item in bad_data["violations"]}
    assert verifier.CODE_ED25519_SIGN_DISALLOWED_POST_2028 in codes


@pytest.mark.parametrize(
    ("evaluated_date", "verdict"),
    [
        ("2028-01-01", "ALLOW_DEPRECATED_WINDOW"),
        ("2028-01-01", "ALLOW"),
        ("2028-06-15", "ALLOW_DEPRECATED_WINDOW"),
        ("2030-12-31", "ALLOW"),
    ],
)
def test_rejects_isolated_ed25519_sign_post_2028(evaluated_date: str, verdict: str) -> None:
    schema, schema_sha, c14n, c14n_sha, doc, doc_sha = _load_canonical_artifacts()
    payload = verifier.build_policy_evaluation_fixture(
        operation="sign",
        signature_profile="ED25519",
        evaluated_date=evaluated_date,
        usage_mode="standard",
        legacy_provenance=None,
        verdict=verdict,
        rejection_code=None,
    )
    report = verifier.verify_policy_evaluation(
        schema,
        c14n,
        doc,
        payload,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
        c14n_profile_path=str(C14N_PROFILE_PATH),
        c14n_profile_sha256=c14n_sha,
        doc_path=str(DOC_PATH),
        doc_sha256=doc_sha,
    )
    assert report.passed is False
    assert report.status == "REJECTED_FAIL_CLOSED"
    assert verifier.CODE_ED25519_SIGN_DISALLOWED_POST_2028 in _violation_codes(report)


@pytest.mark.parametrize(
    ("usage_mode", "legacy_provenance", "verdict", "expected_code"),
    [
        (
            "standard",
            None,
            "ALLOW",
            verifier.CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        ),
        (
            "legacy-use",
            None,
            "ALLOW_LEGACY_VERIFY_ONLY",
            verifier.CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        ),
        (
            "legacy-use",
            {
                "provenance_id": "forged-at-cutoff",
                "origin_signed_date": "2028-01-01",
                "artifact_digest": "sha256:" + "a" * 64,
            },
            "ALLOW_LEGACY_VERIFY_ONLY",
            verifier.CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        ),
        (
            "legacy-use",
            {
                "provenance_id": "forged-post-cutoff",
                "origin_signed_date": "2028-05-20",
                "artifact_digest": "sha256:" + "b" * 64,
            },
            "ALLOW_LEGACY_VERIFY_ONLY",
            verifier.CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        ),
    ],
)
def test_rejects_isolated_ed25519_verify_post_cutoff_without_valid_pre_cutoff_provenance(
    usage_mode: str,
    legacy_provenance: dict[str, Any] | None,
    verdict: str,
    expected_code: str,
) -> None:
    schema, schema_sha, c14n, c14n_sha, doc, doc_sha = _load_canonical_artifacts()
    payload = verifier.build_policy_evaluation_fixture(
        operation="verify",
        signature_profile="ED25519",
        evaluated_date="2028-06-01",
        usage_mode=usage_mode,
        legacy_provenance=legacy_provenance,
        verdict=verdict,
        rejection_code=None,
    )
    report = verifier.verify_policy_evaluation(
        schema,
        c14n,
        doc,
        payload,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
        c14n_profile_path=str(C14N_PROFILE_PATH),
        c14n_profile_sha256=c14n_sha,
        doc_path=str(DOC_PATH),
        doc_sha256=doc_sha,
    )
    assert report.passed is False
    assert expected_code in _violation_codes(report)


def test_detects_c14n_profile_parity_drift(tmp_path: Path) -> None:
    _, _, c14n, _, _, _ = _load_canonical_artifacts()

    drifted_enum = copy.deepcopy(c14n)
    drifted_enum["signature_profiles"]["closed_enum"] = ["ED25519", "ML_DSA_65"]
    drifted_enum_path = tmp_path / "drifted_enum.json"
    drifted_enum_path.write_text(json.dumps(drifted_enum, indent=2), encoding="utf-8")

    proc_enum = _run_cli_optimized(
        "--c14n-profile",
        str(drifted_enum_path),
        "--check-schema",
        "--json",
    )
    assert proc_enum.returncode == 1
    enum_codes = {item["code"] for item in json.loads(proc_enum.stdout)["violations"]}
    assert verifier.CODE_PROFILE_PARITY_DRIFT in enum_codes

    drifted_policy = copy.deepcopy(c14n)
    drifted_policy["signature_profiles"]["profiles"]["HYBRID_ED25519_ML_DSA_65"][
        "acceptance_policy"
    ] = "EITHER_SIGNATURE_ALLOWED"
    drifted_policy_path = tmp_path / "drifted_policy.json"
    drifted_policy_path.write_text(json.dumps(drifted_policy, indent=2), encoding="utf-8")

    proc_policy = _run_cli_optimized(
        "--c14n-profile",
        str(drifted_policy_path),
        "--check-schema",
        "--json",
    )
    assert proc_policy.returncode == 1
    policy_codes = {item["code"] for item in json.loads(proc_policy.stdout)["violations"]}
    assert verifier.CODE_PROFILE_PARITY_DRIFT in policy_codes


def test_rejects_removal_or_promotion_of_implementation_and_freeze_locks(tmp_path: Path) -> None:
    schema, _, c14n, _, doc, _ = _load_canonical_artifacts()

    tampered_schema = copy.deepcopy(schema)
    tampered_schema["x-aos-contract"]["implementation_status"] = "IMPLEMENTATION_AUTHORIZED"
    tampered_schema["x-aos-contract"]["freeze_status"] = "FREEZE_AUTHORIZED"
    tampered_schema_path = tmp_path / "tampered.schema.json"
    tampered_schema_path.write_text(json.dumps(tampered_schema, indent=2), encoding="utf-8")
    proc_schema = _run_cli_optimized(
        "--schema",
        str(tampered_schema_path),
        "--check-schema",
        "--json",
    )
    assert proc_schema.returncode == 1
    assert verifier.CODE_EPISTEMIC_PROMOTION_FORBIDDEN in {
        item["code"] for item in json.loads(proc_schema.stdout)["violations"]
    }

    tampered_doc = doc.replace("IMPLEMENTATION = NOT_AUTHORIZED", "IMPLEMENTATION = AUTHORIZED")
    tampered_doc = tampered_doc.replace("FREEZE = NOT_AUTHORIZED", "FREEZE = AUTHORIZED")
    tampered_doc_path = tmp_path / "tampered.md"
    tampered_doc_path.write_text(tampered_doc, encoding="utf-8")
    proc_doc = _run_cli_optimized("--doc", str(tampered_doc_path), "--check-schema", "--json")
    assert proc_doc.returncode == 1
    assert verifier.CODE_EPISTEMIC_PROMOTION_FORBIDDEN in {
        item["code"] for item in json.loads(proc_doc.stdout)["violations"]
    }

    tampered_c14n = copy.deepcopy(c14n)
    tampered_c14n["epistemic_state"]["implementation"] = "AUTHORIZED"
    tampered_c14n["epistemic_state"]["freeze"] = "AUTHORIZED"
    tampered_c14n_path = tmp_path / "tampered_c14n.json"
    tampered_c14n_path.write_text(json.dumps(tampered_c14n, indent=2), encoding="utf-8")
    proc_c14n = _run_cli_optimized(
        "--c14n-profile",
        str(tampered_c14n_path),
        "--check-schema",
        "--json",
    )
    assert proc_c14n.returncode == 1
    assert verifier.CODE_EPISTEMIC_PROMOTION_FORBIDDEN in {
        item["code"] for item in json.loads(proc_c14n.stdout)["violations"]
    }


def test_rejects_open_schema_strict_json_violations_and_cli_conflicts(tmp_path: Path) -> None:
    schema, _, _, _, _, _ = _load_canonical_artifacts()

    open_schema = copy.deepcopy(schema)
    open_schema["properties"]["transition_policy"]["additionalProperties"] = True
    open_schema_path = tmp_path / "open.schema.json"
    open_schema_path.write_text(json.dumps(open_schema, indent=2), encoding="utf-8")
    proc_open = _run_cli_optimized("--schema", str(open_schema_path), "--check-schema", "--json")
    assert proc_open.returncode == 1
    assert verifier.CODE_UNKNOWN_FIELD_REJECTED in {
        item["code"] for item in json.loads(proc_open.stdout)["violations"]
    }

    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"contract_id": "a", "contract_id": "b"}', encoding="utf-8")
    proc_dup = _run_cli_optimized("--evaluation", str(dup_json), "--json")
    assert proc_dup.returncode == 1
    assert json.loads(proc_dup.stdout)["passed"] is False

    nan_json = tmp_path / "nan.json"
    nan_json.write_text('{"contract_id": NaN}', encoding="utf-8")
    proc_nan = _run_cli_optimized("--evaluation", str(nan_json), "--json")
    assert proc_nan.returncode == 1
    assert json.loads(proc_nan.stdout)["passed"] is False

    proc_conflict = _run_cli_optimized("--self-test", "--check-schema", "--json")
    assert proc_conflict.returncode == 1
    assert verifier.CODE_CLI_ARGUMENT_CONFLICT in {
        item["code"] for item in json.loads(proc_conflict.stdout)["violations"]
    }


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
    with pytest.raises(verifier.PqcPolicyVerifierError) as exc_info:
        verifier.loads_strict_json(raw_payload)
    assert exc_info.value.code == verifier.CODE_SCHEMA_VALIDATION_FAILED

    bad_file = tmp_path / f"{case_name}.json"
    bad_file.write_text(raw_payload, encoding="utf-8")
    proc_bad = _run_cli_optimized("--evaluation", str(bad_file), "--json")
    assert proc_bad.returncode == 1
    payload = json.loads(proc_bad.stdout)
    assert payload["passed"] is False
    assert verifier.CODE_SCHEMA_VALIDATION_FAILED in {
        item["code"] for item in payload["violations"]
    }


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
    with pytest.raises(verifier.PqcPolicyVerifierError) as exc_direct:
        verifier.loads_strict_json(poisoned_json)
    if exc_direct.value.code != verifier.CODE_SCHEMA_VALIDATION_FAILED:
        raise AssertionError(
            f"{case_id}: esperado {verifier.CODE_SCHEMA_VALIDATION_FAILED!r}, "
            f"obtido {exc_direct.value.code!r}"
        )

    poisoned_file = tmp_path / f"{case_id}.json"
    poisoned_file.write_text(poisoned_json, encoding="utf-8")
    with pytest.raises(verifier.PqcPolicyVerifierError) as exc_file:
        verifier.load_strict_json_file(poisoned_file)
    if exc_file.value.code != verifier.CODE_SCHEMA_VALIDATION_FAILED:
        raise AssertionError(
            f"{case_id} (arquivo): esperado {verifier.CODE_SCHEMA_VALIDATION_FAILED!r}, "
            f"obtido {exc_file.value.code!r}"
        )

    proc = _run_cli_optimized("--evaluation", str(poisoned_file), "--json")
    if proc.returncode != 1:
        raise AssertionError(f"{case_id} (CLI): esperado returncode 1, obtido {proc.returncode}")
    payload = json.loads(proc.stdout)
    if payload.get("passed") is not False:
        raise AssertionError(f"{case_id} (CLI): esperado passed=False, obtido {payload!r}")


def test_contracts_guard_workflow_enforces_pqc_transition_policy_verifier_and_suite() -> None:
    """Teste consumidor: falha se o verificador, suíte ou triggers forem removidos do CI."""
    assert SCRIPT_PATH.is_file(), "scripts/verify_aos_pqc_transition_policy.py ausente"
    assert SCHEMA_PATH.is_file(), (
        "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json ausente"
    )
    assert DOC_PATH.is_file(), "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md ausente"
    assert C14N_PROFILE_PATH.is_file(), "docs/contracts/AOS-JSON-C14N-1-PROFILE.json ausente"

    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "docs/contracts/AOS-PQC-TRANSITION-POLICY-*" in workflow_text
    assert "scripts/verify_aos_pqc_transition_policy.py" in workflow_text
    assert "tests/test_aos_pqc_transition_policy_verifier.py" in workflow_text
    assert "test_aos_pqc_transition_policy_verifier.py" in workflow_text
    assert (
        "python3 -O scripts/verify_aos_pqc_transition_policy.py --self-test --json" in workflow_text
    )


def test_impacted_contracts_explicitly_reference_pqc_transition_policy(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: exige vínculo explícito pqc_transition_policy nos 5 contratos."""
    assert "AOS-ASI-CONTROL-CONFORMANCE-v0.1" in verifier.REQUIRED_IMPACTED_CONTRACTS
    assert "AOS-ASI-CONTROL-CONFORMANCE-v0.1" in verifier.EXPECTED_X_AOS_LISTS["related_contracts"]

    homologation_path = REPO_ROOT / verifier.DEFAULT_HOMOLOGATION_SCHEMA_REL
    evidence_path = REPO_ROOT / verifier.DEFAULT_EVIDENCE_SCHEMA_REL
    wss_doc_path = REPO_ROOT / verifier.DEFAULT_WSS_CONTRACT_DOC_REL
    wss_conformance_path = REPO_ROOT / verifier.DEFAULT_WSS_CONFORMANCE_DOC_REL
    asi_conformance_path = REPO_ROOT / verifier.DEFAULT_ASI_CONFORMANCE_SCHEMA_REL

    assert homologation_path.is_file(), f"consumidor ausente: {homologation_path}"
    assert evidence_path.is_file(), f"consumidor ausente: {evidence_path}"
    assert wss_doc_path.is_file(), f"consumidor ausente: {wss_doc_path}"
    assert wss_conformance_path.is_file(), f"consumidor ausente: {wss_conformance_path}"
    assert asi_conformance_path.is_file(), f"consumidor ausente: {asi_conformance_path}"

    homologation_schema, _ = verifier.load_strict_json_file(homologation_path)
    evidence_schema, _ = verifier.load_strict_json_file(evidence_path)
    wss_doc, _ = verifier.load_text_file(wss_doc_path)
    wss_conformance_doc, _ = verifier.load_text_file(wss_conformance_path)
    asi_conformance_schema, _ = verifier.load_strict_json_file(asi_conformance_path)

    assert (
        homologation_schema["x-aos-contract"][verifier.PQC_POLICY_CROSS_REF_KEY]
        == verifier.CONTRACT_ID
    )
    assert (
        evidence_schema["x-aos-contract"][verifier.PQC_POLICY_CROSS_REF_KEY] == verifier.CONTRACT_ID
    )
    asi_pqc_ssot = asi_conformance_schema["x-aos-contract"][verifier.ASI_READONLY_REFS_KEY][
        verifier.ASI_PQC_SSOT_KEY
    ]
    assert asi_pqc_ssot["contract_id"] == verifier.CONTRACT_ID
    assert asi_pqc_ssot["cutoff_date"] == verifier.CUTOFF_DATE
    for dup_key in verifier.ASI_FORBIDDEN_DUPLICATE_PQC_KEYS:
        assert dup_key not in asi_conformance_schema["x-aos-contract"]
    assert verifier.WSS_PQC_POLICY_BINDING_RE.search(wss_doc) is not None
    assert verifier.CUTOFF_DATE in wss_doc
    assert "ML-DSA-65" in wss_doc
    assert verifier.WSS_PQC_POLICY_BINDING_RE.search(wss_conformance_doc) is not None
    assert verifier.CUTOFF_DATE in wss_conformance_doc
    assert verifier.CODE_ED25519_SIGN_DISALLOWED_POST_2028 in wss_conformance_doc
    assert "HYBRID_ED25519_ML_DSA_65" in wss_conformance_doc
    assert "ML_DSA_65" in wss_conformance_doc
    assert "ML-DSA-65" in wss_conformance_doc
    assert "legacy-use" in wss_conformance_doc
    assert "legacy-provenance" in wss_conformance_doc
    assert (
        verifier.validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_doc,
            wss_conformance_doc,
            asi_conformance_schema,
        )
        == ()
    )

    proc_ok = _run_cli_optimized("--check-schema", "--json")
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert json.loads(proc_ok.stdout)["passed"] is True

    # Negativo 1: remover referência em AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json falha fechado.
    tampered_hom = copy.deepcopy(homologation_schema)
    tampered_hom["x-aos-contract"].pop(verifier.PQC_POLICY_CROSS_REF_KEY)
    tampered_hom_path = tmp_path / "homologation_missing_ref.schema.json"
    tampered_hom_path.write_text(json.dumps(tampered_hom, indent=2), encoding="utf-8")
    proc_hom = _run_cli_optimized(
        "--homologation-schema",
        str(tampered_hom_path),
        "--check-schema",
        "--json",
    )
    assert proc_hom.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_hom.stdout)["violations"]
    }

    # Negativo 2: alterar referência em AOS-EVIDENCE-001.schema.json falha fechado.
    tampered_ev = copy.deepcopy(evidence_schema)
    tampered_ev["x-aos-contract"][verifier.PQC_POLICY_CROSS_REF_KEY] = "AOS-PQC-LEGACY-INVALID"
    tampered_ev_path = tmp_path / "evidence_wrong_ref.schema.json"
    tampered_ev_path.write_text(json.dumps(tampered_ev, indent=2), encoding="utf-8")
    proc_ev = _run_cli_optimized(
        "--evidence-schema",
        str(tampered_ev_path),
        "--check-schema",
        "--json",
    )
    assert proc_ev.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_ev.stdout)["violations"]
    }

    # Negativo 3: remover referência em ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md falha fechado.
    tampered_wss = wss_doc.replace(verifier.CONTRACT_ID, "REMOVED_POLICY")
    tampered_wss_path = tmp_path / "wss_missing_ref.md"
    tampered_wss_path.write_text(tampered_wss, encoding="utf-8")
    proc_wss = _run_cli_optimized(
        "--wss-contract-doc",
        str(tampered_wss_path),
        "--check-schema",
        "--json",
    )
    assert proc_wss.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_wss.stdout)["violations"]
    }

    # Negativo 4: artefato consumidor ausente falha fechado com código canônico.
    missing_path = tmp_path / "nonexistent_consumer.schema.json"
    proc_missing = _run_cli_optimized(
        "--homologation-schema",
        str(missing_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing.stdout)["violations"]
    }


def test_rejects_missing_pqc_binding_in_wss_endpoint_conformance(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: falha se AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md perder o vínculo PQC, corte 2028-01-01 ou regra da Camada C."""
    homologation_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_HOMOLOGATION_SCHEMA_REL
    )
    evidence_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_EVIDENCE_SCHEMA_REL
    )
    wss_doc, _ = verifier.load_text_file(REPO_ROOT / verifier.DEFAULT_WSS_CONTRACT_DOC_REL)
    wss_conformance_path = REPO_ROOT / verifier.DEFAULT_WSS_CONFORMANCE_DOC_REL
    assert wss_conformance_path.is_file(), f"consumidor ausente: {wss_conformance_path}"
    wss_conformance_doc, _ = verifier.load_text_file(wss_conformance_path)
    asi_conformance_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_ASI_CONFORMANCE_SCHEMA_REL
    )

    # 1. Contrato canônico válido passa na API direta e via CLI sob python3 -O.
    assert verifier.WSS_PQC_POLICY_BINDING_RE.search(wss_conformance_doc) is not None
    assert verifier.CUTOFF_DATE in wss_conformance_doc
    assert "ML-DSA-65" in wss_conformance_doc
    assert (
        verifier.validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_doc,
            wss_conformance_doc,
            asi_conformance_schema,
        )
        == ()
    )

    # 2. Negativo A: remover vínculo pqc_transition_policy em AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md falha fechado.
    missing_binding_doc = wss_conformance_doc.replace(verifier.CONTRACT_ID, "REMOVED_POLICY")
    missing_binding_path = tmp_path / "wss_conformance_missing_pqc_binding.md"
    missing_binding_path.write_text(missing_binding_doc, encoding="utf-8")
    proc_missing_binding = _run_cli_optimized(
        "--wss-conformance-doc",
        str(missing_binding_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_binding.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_binding.stdout)["violations"]
    }

    # 3. Negativo B: remover data de corte 2028-01-01 em AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md falha fechado.
    missing_cutoff_doc = wss_conformance_doc.replace(verifier.CUTOFF_DATE, "2099-12-31")
    missing_cutoff_path = tmp_path / "wss_conformance_missing_cutoff.md"
    missing_cutoff_path.write_text(missing_cutoff_doc, encoding="utf-8")
    proc_missing_cutoff = _run_cli_optimized(
        "--wss-conformance-doc",
        str(missing_cutoff_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_cutoff.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_cutoff.stdout)["violations"]
    }

    # 4. Negativo C: remover regra normativa da Camada C (código de rejeição pós-2028) falha fechado.
    tampered_layer_c = wss_conformance_doc.replace(
        verifier.CODE_ED25519_SIGN_DISALLOWED_POST_2028,
        "REMOVED_CODE",
    )
    tampered_layer_c_path = tmp_path / "wss_conformance_missing_layer_c_rule.md"
    tampered_layer_c_path.write_text(tampered_layer_c, encoding="utf-8")
    proc_layer_c = _run_cli_optimized(
        "--wss-conformance-doc",
        str(tampered_layer_c_path),
        "--check-schema",
        "--json",
    )
    assert proc_layer_c.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_layer_c.stdout)["violations"]
    }

    # 5. Negativo D: arquivo AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md ausente falha fechado.
    missing_file_path = tmp_path / "nonexistent_wss_conformance.md"
    proc_missing_file = _run_cli_optimized(
        "--wss-conformance-doc",
        str(missing_file_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_file.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_file.stdout)["violations"]
    }

    # 6. Negativo E: chamada direta com wss_conformance_doc=None falha fechado.
    direct_violations = verifier.validate_impacted_contract_references(
        homologation_schema,
        evidence_schema,
        wss_doc,
        None,
        asi_conformance_schema,
    )
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {v.code for v in direct_violations}

    # 7. Autoteste sob python3 -O inclui e aprova a mutação negativa do 4º consumidor.
    proc_self_test = _run_cli_optimized("--self-test", "--json")
    assert proc_self_test.returncode == 0, proc_self_test.stderr
    self_test_payload = json.loads(proc_self_test.stdout)
    assert self_test_payload["passed"] is True
    case_ids = {case["case_id"]: case for case in self_test_payload["self_test_summary"]["cases"]}
    assert "negative_wss_endpoint_conformance_missing_pqc_policy_ref" in case_ids
    assert case_ids["negative_wss_endpoint_conformance_missing_pqc_policy_ref"]["passed"] is True
    assert (
        case_ids["negative_wss_endpoint_conformance_missing_pqc_policy_ref"]["expected_code"]
        == verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING
    )


def test_rejects_missing_pqc_binding_or_cutoff_drift_in_asi_control_conformance(
    tmp_path: Path,
) -> None:
    """Teste consumidor bidirecional fail-closed: exige vínculo PQC 2028-01-01 em AOS-ASI-CONTROL-CONFORMANCE-v0.1."""
    assert "AOS-ASI-CONTROL-CONFORMANCE-v0.1" in verifier.REQUIRED_IMPACTED_CONTRACTS

    homologation_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_HOMOLOGATION_SCHEMA_REL
    )
    evidence_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_EVIDENCE_SCHEMA_REL
    )
    wss_doc, _ = verifier.load_text_file(REPO_ROOT / verifier.DEFAULT_WSS_CONTRACT_DOC_REL)
    wss_conformance_doc, _ = verifier.load_text_file(
        REPO_ROOT / verifier.DEFAULT_WSS_CONFORMANCE_DOC_REL
    )
    asi_conformance_path = REPO_ROOT / verifier.DEFAULT_ASI_CONFORMANCE_SCHEMA_REL
    assert asi_conformance_path.is_file(), f"consumidor ASI ausente: {asi_conformance_path}"
    asi_conformance_schema, _ = verifier.load_strict_json_file(asi_conformance_path)

    # 1. Vínculo canônico válido passa na API direta.
    assert (
        verifier.validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_doc,
            wss_conformance_doc,
            asi_conformance_schema,
        )
        == ()
    )

    # 2. Negativo A: remover referência SSOT aos_pqc_transition_policy_v0_1 em AOS-ASI-CONTROL-CONFORMANCE-v0.1 falha fechado.
    tampered_missing_ref = copy.deepcopy(asi_conformance_schema)
    tampered_missing_ref["x-aos-contract"][verifier.ASI_READONLY_REFS_KEY].pop(
        verifier.ASI_PQC_SSOT_KEY, None
    )
    tampered_missing_ref_path = tmp_path / "asi_missing_pqc_ref.schema.json"
    tampered_missing_ref_path.write_text(
        json.dumps(tampered_missing_ref, indent=2), encoding="utf-8"
    )
    proc_missing_ref = _run_cli_optimized(
        "--asi-conformance-schema",
        str(tampered_missing_ref_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_ref.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_ref.stdout)["violations"]
    }

    # 3. Negativo B: deriva na data de corte 2028-01-01 no SSOT de AOS-ASI-CONTROL-CONFORMANCE-v0.1 falha fechado.
    tampered_cutoff = copy.deepcopy(asi_conformance_schema)
    tampered_cutoff["x-aos-contract"][verifier.ASI_READONLY_REFS_KEY][verifier.ASI_PQC_SSOT_KEY][
        "cutoff_date"
    ] = "2099-01-01"
    tampered_cutoff_path = tmp_path / "asi_drifted_cutoff.schema.json"
    tampered_cutoff_path.write_text(json.dumps(tampered_cutoff, indent=2), encoding="utf-8")
    proc_cutoff = _run_cli_optimized(
        "--asi-conformance-schema",
        str(tampered_cutoff_path),
        "--check-schema",
        "--json",
    )
    assert proc_cutoff.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_cutoff.stdout)["violations"]
    }

    # 3b. Negativo B2: reinserir chave PQC duplicada no topo de x-aos-contract falha fechado.
    for dup_key in verifier.ASI_FORBIDDEN_DUPLICATE_PQC_KEYS:
        tampered_dup = copy.deepcopy(asi_conformance_schema)
        tampered_dup["x-aos-contract"][dup_key] = verifier.CONTRACT_ID
        dup_violations = verifier.validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_doc,
            wss_conformance_doc,
            tampered_dup,
        )
        assert any(
            v.code == verifier.CODE_UNKNOWN_FIELD_REJECTED and dup_key in v.message
            for v in dup_violations
        )

    tampered_dup_cli = copy.deepcopy(asi_conformance_schema)
    tampered_dup_cli["x-aos-contract"]["pqc_transition_policy"] = verifier.CONTRACT_ID
    tampered_dup_path = tmp_path / "asi_duplicate_pqc_key.schema.json"
    tampered_dup_path.write_text(json.dumps(tampered_dup_cli, indent=2), encoding="utf-8")
    proc_dup = _run_cli_optimized(
        "--asi-conformance-schema",
        str(tampered_dup_path),
        "--check-schema",
        "--json",
    )
    assert proc_dup.returncode == 1
    assert verifier.CODE_UNKNOWN_FIELD_REJECTED in {
        item["code"] for item in json.loads(proc_dup.stdout)["violations"]
    }

    # 4. Negativo C: arquivo consumidor ASI ausente falha fechado.
    missing_asi_path = tmp_path / "nonexistent_asi_conformance.schema.json"
    proc_missing_file = _run_cli_optimized(
        "--asi-conformance-schema",
        str(missing_asi_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_file.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_file.stdout)["violations"]
    }

    # 5. Negativo D: chamada direta com asi_conformance_schema=None falha fechado.
    direct_missing_asi = verifier.validate_impacted_contract_references(
        homologation_schema,
        evidence_schema,
        wss_doc,
        wss_conformance_doc,
        None,
    )
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {v.code for v in direct_missing_asi}

    # 6. Autoteste sob python3 -O inclui e aprova a mutação negativa do 5º consumidor (ASI).
    proc_self_test = _run_cli_optimized("--self-test", "--json")
    assert proc_self_test.returncode == 0, proc_self_test.stderr
    self_test_payload = json.loads(proc_self_test.stdout)
    assert self_test_payload["passed"] is True
    case_ids = {case["case_id"]: case for case in self_test_payload["self_test_summary"]["cases"]}
    assert "negative_asi_conformance_schema_missing_pqc_policy_ref" in case_ids
    assert case_ids["negative_asi_conformance_schema_missing_pqc_policy_ref"]["passed"] is True
    assert (
        case_ids["negative_asi_conformance_schema_missing_pqc_policy_ref"]["expected_code"]
        == verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING
    )
    assert "negative_asi_conformance_schema_cutoff_date_drift" in case_ids
    assert case_ids["negative_asi_conformance_schema_cutoff_date_drift"]["passed"] is True
    assert "negative_asi_conformance_schema_duplicate_top_level_pqc_key" in case_ids
    assert case_ids["negative_asi_conformance_schema_duplicate_top_level_pqc_key"]["passed"] is True


@pytest.mark.parametrize("suffix", ["\n", "\r", "\r\n"])
def test_rejects_trailing_newline_and_cr_in_policy_digest_and_provenance_under_python_o(
    tmp_path: Path,
    suffix: str,
) -> None:
    """Teste consumidor fail-closed (imune a python3 -O): rejeita \\n/\\r em policy_digest e provenance."""
    schema, schema_sha, c14n, c14n_sha, doc, doc_sha = _load_canonical_artifacts()

    bad_digest_payload = verifier.build_policy_evaluation_fixture()
    bad_digest_payload["policy_digest"] = bad_digest_payload["policy_digest"] + suffix
    report = verifier.verify_policy_evaluation(
        schema,
        c14n,
        doc,
        bad_digest_payload,
        schema_path=str(SCHEMA_PATH),
        schema_sha256=schema_sha,
        c14n_profile_path=str(C14N_PROFILE_PATH),
        c14n_profile_sha256=c14n_sha,
        doc_path=str(DOC_PATH),
        doc_sha256=doc_sha,
    )
    if report.passed is not False or report.status != "REJECTED_FAIL_CLOSED":
        raise AssertionError(f"policy_digest com {suffix!r} foi aceito indevidamente: {report!r}")
    if verifier.CODE_SCHEMA_VALIDATION_FAILED not in _violation_codes(report):
        raise AssertionError(
            f"esperado {verifier.CODE_SCHEMA_VALIDATION_FAILED!r} para policy_digest com {suffix!r}"
        )

    bad_digest_path = tmp_path / f"policy_digest_{repr(suffix).strip(chr(39))}.json"
    bad_digest_path.write_text(json.dumps(bad_digest_payload, indent=2), encoding="utf-8")
    proc = _run_cli_optimized("--evaluation", str(bad_digest_path), "--json")
    if proc.returncode != 1:
        raise AssertionError(
            f"CLI sob python3 -O aceitou policy_digest com {suffix!r}: {proc.stdout}"
        )
    cli_payload = json.loads(proc.stdout)
    if cli_payload.get("passed") is not False:
        raise AssertionError(f"CLI retornou passed!=False para policy_digest com {suffix!r}")

    for prov_field in ("provenance_id", "artifact_digest"):
        prov = {
            "provenance_id": "legacy-receipt-2027-12-31-0001",
            "origin_signed_date": "2027-12-31",
            "artifact_digest": "sha256:" + "a" * 64,
        }
        prov[prov_field] = prov[prov_field] + suffix
        bad_prov_payload = verifier.build_policy_evaluation_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="legacy-use",
            legacy_provenance=prov,
            verdict="ALLOW_LEGACY_VERIFY_ONLY",
            rejection_code=None,
        )
        prov_report = verifier.verify_policy_evaluation(
            schema,
            c14n,
            doc,
            bad_prov_payload,
            schema_path=str(SCHEMA_PATH),
            schema_sha256=schema_sha,
            c14n_profile_path=str(C14N_PROFILE_PATH),
            c14n_profile_sha256=c14n_sha,
            doc_path=str(DOC_PATH),
            doc_sha256=doc_sha,
        )
        if prov_report.passed is not False:
            raise AssertionError(
                f"legacy_provenance.{prov_field} com {suffix!r} foi aceito indevidamente"
            )


@pytest.mark.parametrize("suffix", ["\n", "\r", "\x00"])
def test_pqc_verifier_rejects_trailing_newline_and_control_chars_fail_closed(
    tmp_path: Path,
    suffix: str,
) -> None:
    """Teste consumidor sob python3 -O: rejeita \\n/\\r/\\x00 em policy_digest, datas e legacy_provenance."""
    # 1. policy_digest com caractere de controle final.
    bad_policy = verifier.build_policy_evaluation_fixture()
    bad_policy["policy_digest"] = f"{bad_policy['policy_digest']}{suffix}"
    bad_policy_path = tmp_path / f"bad_policy_{ord(suffix)}.json"
    bad_policy_path.write_text(json.dumps(bad_policy, indent=2), encoding="utf-8")
    proc_policy = _run_cli_optimized("--evaluation", str(bad_policy_path), "--json")
    if proc_policy.returncode != 1:
        raise AssertionError(
            f"policy_digest com {suffix!r} deveria falhar fechado (rc={proc_policy.returncode})"
        )
    policy_payload = json.loads(proc_policy.stdout)
    if policy_payload["passed"] is not False:
        raise AssertionError("policy_digest com caractere de controle deve retornar passed=False")

    # 2. evaluated_date com caractere de controle final.
    bad_date = verifier.build_policy_evaluation_fixture()
    bad_date["signature_evaluation"]["evaluated_date"] = (
        f"{bad_date['signature_evaluation']['evaluated_date']}{suffix}"
    )
    date_violations = verifier.validate_evaluation_semantics(bad_date)
    if not any(v.code == verifier.CODE_INVALID_ISO_DATE for v in date_violations):
        raise AssertionError(
            f"evaluated_date com {suffix!r} deve falhar com {verifier.CODE_INVALID_ISO_DATE}"
        )

    # 3. legacy_provenance.artifact_digest com caractere de controle final.
    legacy_prov = {
        "provenance_id": "prov-legacy-2027-01",
        "origin_signed_date": "2027-12-31",
        "artifact_digest": f"sha256:{'a' * 64}{suffix}",
    }
    bad_legacy = verifier.build_policy_evaluation_fixture(
        operation="verify",
        signature_profile="ED25519",
        evaluated_date=verifier.CUTOFF_DATE,
        usage_mode="legacy-use",
        legacy_provenance=legacy_prov,
        verdict="ALLOW_LEGACY_VERIFY_ONLY",
        rejection_code=None,
    )
    legacy_violations = verifier.validate_evaluation_semantics(bad_legacy)
    if not any(v.code == verifier.CODE_SCHEMA_VALIDATION_FAILED for v in legacy_violations):
        raise AssertionError(
            f"legacy_provenance.artifact_digest com {suffix!r} deve falhar fechado"
        )


def test_rejects_missing_pqc_binding_or_cutoff_drift_in_ersc(tmp_path: Path) -> None:
    """Teste consumidor bidirecional fail-closed: exige vínculo PQC 2028-01-01 no ERSC-v0.1."""
    assert verifier.ERSC_CONTRACT_ID in verifier.REQUIRED_IMPACTED_CONTRACTS
    assert verifier.ERSC_CONTRACT_ID in verifier.EXPECTED_X_AOS_LISTS["related_contracts"]

    homologation_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_HOMOLOGATION_SCHEMA_REL
    )
    evidence_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_EVIDENCE_SCHEMA_REL
    )
    wss_doc, _ = verifier.load_text_file(REPO_ROOT / verifier.DEFAULT_WSS_CONTRACT_DOC_REL)
    wss_conformance_doc, _ = verifier.load_text_file(
        REPO_ROOT / verifier.DEFAULT_WSS_CONFORMANCE_DOC_REL
    )
    asi_conformance_schema, _ = verifier.load_strict_json_file(
        REPO_ROOT / verifier.DEFAULT_ASI_CONFORMANCE_SCHEMA_REL
    )
    ersc_path = REPO_ROOT / verifier.DEFAULT_ERSC_SCHEMA_REL
    assert ersc_path.is_file(), f"consumidor ERSC ausente: {ersc_path}"
    ersc_schema, _ = verifier.load_strict_json_file(ersc_path)

    # 1. Vínculo canônico válido passa na API direta.
    assert (
        verifier.validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            ersc_schema,
        )
        == ()
    )

    # 2. Negativo A: remover AOS-PQC-TRANSITION-POLICY-v0.1 de $defs.ReadonlyContractRefs falha fechado.
    tampered_missing_ref = copy.deepcopy(ersc_schema)
    ro_contracts = tampered_missing_ref["$defs"]["ReadonlyContractRefs"]["properties"]["contracts"]
    ro_contracts["allOf"] = [
        clause
        for clause in ro_contracts["allOf"]
        if clause.get("contains", {}).get("properties", {}).get("contract_id", {}).get("const")
        != verifier.CONTRACT_ID
    ]
    tampered_missing_ref_path = tmp_path / "ersc_missing_pqc_ref.schema.json"
    tampered_missing_ref_path.write_text(
        json.dumps(tampered_missing_ref, indent=2), encoding="utf-8"
    )
    proc_missing_ref = _run_cli_optimized(
        "--ersc-schema",
        str(tampered_missing_ref_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_ref.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_ref.stdout)["violations"]
    }

    # 3. Negativo B: deriva na data de corte 2028-01-01 em ProvenanceBinding falha fechado.
    tampered_prov_cutoff = copy.deepcopy(ersc_schema)
    tampered_prov_cutoff["$defs"]["ProvenanceBinding"]["properties"]["pqc_cutoff_date"]["const"] = (
        "2099-01-01"
    )
    tampered_prov_path = tmp_path / "ersc_prov_cutoff_drift.schema.json"
    tampered_prov_path.write_text(json.dumps(tampered_prov_cutoff, indent=2), encoding="utf-8")
    proc_prov = _run_cli_optimized(
        "--ersc-schema",
        str(tampered_prov_path),
        "--check-schema",
        "--json",
    )
    assert proc_prov.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_prov.stdout)["violations"]
    }

    # 4. Negativo C: deriva em AdkControls (ToolCallIntegrityPlugin alegando conformidade PQC) falha fechado.
    tampered_adk = copy.deepcopy(ersc_schema)
    tampered_adk["$defs"]["AdkControls"]["properties"][
        "tool_call_integrity_plugin_satisfies_pqc_transition_policy"
    ]["const"] = True
    tampered_adk_path = tmp_path / "ersc_adk_pqc_tampered.schema.json"
    tampered_adk_path.write_text(json.dumps(tampered_adk, indent=2), encoding="utf-8")
    proc_adk = _run_cli_optimized(
        "--ersc-schema",
        str(tampered_adk_path),
        "--check-schema",
        "--json",
    )
    assert proc_adk.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_adk.stdout)["violations"]
    }

    # 5. Negativo D: arquivo ERSC ausente falha fechado.
    missing_ersc_path = tmp_path / "nonexistent_ersc.schema.json"
    proc_missing_file = _run_cli_optimized(
        "--ersc-schema",
        str(missing_ersc_path),
        "--check-schema",
        "--json",
    )
    assert proc_missing_file.returncode == 1
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        item["code"] for item in json.loads(proc_missing_file.stdout)["violations"]
    }

    # 6. Negativo E: chamada direta com ersc_schema=None falha fechado.
    direct_missing_ersc = verifier.validate_impacted_contract_references(
        homologation_schema,
        evidence_schema,
        wss_doc,
        wss_conformance_doc,
        asi_conformance_schema,
        None,
    )
    assert verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING in {
        v.code for v in direct_missing_ersc
    }

    # 7. Autoteste sob python3 -O inclui e aprova as mutações negativas do consumidor ERSC.
    proc_self_test = _run_cli_optimized("--self-test", "--json")
    assert proc_self_test.returncode == 0, proc_self_test.stderr
    self_test_payload = json.loads(proc_self_test.stdout)
    assert self_test_payload["passed"] is True
    case_ids = {case["case_id"]: case for case in self_test_payload["self_test_summary"]["cases"]}
    for case_id in (
        "negative_ersc_schema_missing_pqc_policy_ref",
        "negative_ersc_schema_cutoff_date_drift",
    ):
        assert case_id in case_ids
        assert case_ids[case_id]["passed"] is True
        assert (
            case_ids[case_id]["expected_code"] == verifier.CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING
        )
