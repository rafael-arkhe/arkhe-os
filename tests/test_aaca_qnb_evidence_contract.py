"""Suíte consumidora fail-closed para AACA-QNB-EVIDENCE-001 e verificador CLI offline.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/AACA-QNB-EVIDENCE-001.schema.json`, os 8 invariantes `QNB-I01..QNB-I08`,
a composição somente-leitura por `$ref` com `docs/contracts/AOS-PROVENANCE-001.schema.json`,
o verificador CLI offline `scripts/verify_aaca_qnb_contracts.py --self-test --json` e a
integração fail-closed em `.github/workflows/contracts-guard.yml`.

Compatível com `python3 -O` (nenhuma asserção crítica depende de `assert`).

Verificação local obrigatória:
`uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 python -O -m pytest tests/test_aaca_qnb_evidence_contract.py -v`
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
if SCRIPTS_DIR.as_posix() not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR.as_posix())

import verify_aaca_qnb_contracts as verifier  # noqa: E402

SCHEMA_REL_PATH = verifier.EVIDENCE_SCHEMA_REL
PROVENANCE_SCHEMA_REL_PATH = verifier.PROVENANCE_SCHEMA_REL
CLI_SCRIPT_REL_PATH = Path("scripts/verify_aaca_qnb_contracts.py")
CONTRACTS_GUARD_REL_PATH = Path(".github/workflows/contracts-guard.yml")


def validate_aaca_qnb_evidence_contract(repo_root: Path) -> None:
    """Valida o contrato AACA-QNB-EVIDENCE-001 em modo estritamente fail-closed."""
    evidence_schema, _ = verifier.load_strict_json_file(repo_root / SCHEMA_REL_PATH)
    provenance_schema, _ = verifier.load_strict_json_file(repo_root / PROVENANCE_SCHEMA_REL_PATH)

    violations = verifier.validate_evidence_schema(evidence_schema, provenance_schema)
    validator = verifier.build_l1_validator(evidence_schema, provenance_schema)

    for sample in (
        verifier.sample_ai_hypothesis_record(),
        verifier.sample_simulation_result_record(),
        verifier.sample_experimental_measurement_record(),
        verifier.sample_validation_report_record(),
    ):
        rec_violations = verifier.validate_record_2_layers(sample, validator)
        if rec_violations:
            violations.extend(rec_violations)

    if violations:
        details = "\n - ".join(f"[{item.code}] {item.message}" for item in violations)
        raise ValueError(f"FAIL_CLOSED: violação de AACA-QNB-EVIDENCE-001:\n - {details}")


def _copy_valid_schemas(tmp_path: Path) -> tuple[Path, Path]:
    ev_dst = tmp_path / SCHEMA_REL_PATH
    ev_dst.parent.mkdir(parents=True, exist_ok=True)
    ev_dst.write_text((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return ev_dst, prov_dst


def test_aaca_qnb_evidence_contract_fail_closed() -> None:
    """Teste consumidor principal: valida AACA-QNB-EVIDENCE-001 e $ref AOS-PROVENANCE-001."""
    validate_aaca_qnb_evidence_contract(REPO_ROOT)


def test_aaca_qnb_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do schema AACA-QNB-EVIDENCE-001 deve falhar imediatamente."""
    with pytest.raises(verifier.AacaQnbVerifierError, match="MISSING_ARTIFACT"):
        validate_aaca_qnb_evidence_contract(tmp_path)


def test_aaca_qnb_fails_closed_when_provenance_ref_removed(tmp_path: Path) -> None:
    """Remover ou adulterar o $ref para AOS-PROVENANCE-001.schema.json deve falhar fechado."""
    ev_dst, _ = _copy_valid_schemas(tmp_path)
    schema = json.loads(ev_dst.read_text(encoding="utf-8"))
    schema["properties"]["provenance"] = {"type": "object", "additionalProperties": False}
    ev_dst.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="QNB_I03_PROVENANCE_REF_MISSING"):
        validate_aaca_qnb_evidence_contract(tmp_path)


def test_aaca_qnb_fails_closed_when_invariant_or_lock_tampered(tmp_path: Path) -> None:
    """Remover invariante QNB-I01..I08 ou afrouxar trava epistêmica deve falhar fechado."""
    ev_dst, _ = _copy_valid_schemas(tmp_path)
    original = json.loads(ev_dst.read_text(encoding="utf-8"))

    missing_inv = copy.deepcopy(original)
    missing_inv["x-arkhe-contract"]["invariants"].pop()
    ev_dst.write_text(json.dumps(missing_inv, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="QNB_INVARIANTS_MISMATCH"):
        validate_aaca_qnb_evidence_contract(tmp_path)

    unlocked = copy.deepcopy(original)
    unlocked["x-arkhe-contract"]["epistemic_locks"]["IMPLEMENTATION"] = "AUTHORIZED"
    ev_dst.write_text(json.dumps(unlocked, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="QNB_I08_EPISTEMIC_LOCKS_MISMATCH"):
        validate_aaca_qnb_evidence_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "record_factory", "mutator"),
    [
        (
            "qnb_i01_theoretical_claims_experimental_measurement",
            verifier.sample_ai_hypothesis_record,
            lambda r: r.__setitem__("experimental_measurement_performed", True),
        ),
        (
            "qnb_i01_theoretical_claims_homologated",
            verifier.sample_ai_hypothesis_record,
            lambda r: r.__setitem__("protocol_homologation_status", "HOMOLOGATED"),
        ),
        (
            "qnb_i01_silent_promotion_enabled",
            verifier.sample_experimental_measurement_record,
            lambda r: r.__setitem__("no_silent_promotion", False),
        ),
        (
            "qnb_i02_ai_hypothesis_promoted_to_experimental",
            verifier.sample_ai_hypothesis_record,
            lambda r: r["payload"].__setitem__("promoted_to_experimental_evidence", True),
        ),
        (
            "qnb_i02_simulation_skips_independent_experiment",
            verifier.sample_simulation_result_record,
            lambda r: r["payload"].__setitem__("requires_independent_experiment", False),
        ),
        (
            "qnb_i02_experimental_with_non_empirical_tier",
            verifier.sample_experimental_measurement_record,
            lambda r: r.__setitem__("evidence_tier", "NUMERICAL_SIMULATION"),
        ),
        (
            "qnb_i03_provenance_v01_self_verification_allowed",
            verifier.sample_ai_hypothesis_record,
            lambda r: r["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "qnb_i03_provenance_v04_integrity_implies_trust",
            verifier.sample_experimental_measurement_record,
            lambda r: r["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "qnb_i04_producer_equals_verifier",
            verifier.sample_experimental_measurement_record,
            lambda r: r.__setitem__("verifier_identity_ref", r["producer_identity_ref"]),
        ),
        (
            "qnb_i04_validator_equals_producer",
            verifier.sample_validation_report_record,
            lambda r: r["payload"].__setitem__(
                "validator_identity_ref", r["producer_identity_ref"]
            ),
        ),
        (
            "qnb_i04_self_verification_flag_true",
            verifier.sample_validation_report_record,
            lambda r: r.__setitem__("self_verification_allowed", True),
        ),
        (
            "qnb_i05_authority_eligible_true",
            verifier.sample_validation_report_record,
            lambda r: r.__setitem__("authority_eligible", True),
        ),
        (
            "qnb_i05_action_gate_disabled",
            verifier.sample_experimental_measurement_record,
            lambda r: r.__setitem__("action_gate_required", False),
        ),
        (
            "qnb_i05_clinical_intervention_authorized",
            verifier.sample_experimental_measurement_record,
            lambda r: r.__setitem__("clinical_or_human_intervention_authorized", True),
        ),
        (
            "qnb_i06_suppress_negative_results_true",
            verifier.sample_simulation_result_record,
            lambda r: r.__setitem__("suppress_negative_results", True),
        ),
        (
            "qnb_i06_negative_closure_claims_homologated",
            verifier.sample_validation_report_record,
            lambda r: r.update(
                {
                    "negative_closure_state": "NULL_EFFECT_OBSERVED",
                    "protocol_homologation_status": "HOMOLOGATED",
                }
            ),
        ),
        (
            "qnb_i06_inverted_uncertainty_bounds",
            verifier.sample_ai_hypothesis_record,
            lambda r: r["payload"]["uncertainty_interval"].update(
                {"lower_bound": 0.85, "upper_bound": 0.15}
            ),
        ),
        (
            "qnb_i07_invalid_gregorian_utc_timestamp",
            verifier.sample_ai_hypothesis_record,
            lambda r: r.__setitem__("recorded_at_utc", "2026-02-30T10:00:00Z"),
        ),
        (
            "qnb_i07_non_utc_offset_timestamp",
            verifier.sample_ai_hypothesis_record,
            lambda r: r.__setitem__("recorded_at_utc", "2026-12-31T10:00:00-03:00"),
        ),
        (
            "qnb_i07_degenerate_entry_digest",
            verifier.sample_experimental_measurement_record,
            lambda r: r.__setitem__("entry_digest", "sha256:" + "0" * 64),
        ),
        (
            "qnb_i07_unknown_extra_property",
            verifier.sample_validation_report_record,
            lambda r: r.__setitem__("unexpected_field", "tamper"),
        ),
        (
            "qnb_i08_epistemic_lock_freeze_authorized",
            verifier.sample_ai_hypothesis_record,
            lambda r: r["epistemic_locks"].__setitem__("FREEZE", "AUTHORIZED"),
        ),
        (
            "qnb_i08_invariant_attestation_false",
            verifier.sample_ai_hypothesis_record,
            lambda r: r["invariants_attestation"].__setitem__(
                "qnb_i01_tiered_epistemic_separation", False
            ),
        ),
    ],
)
def test_aaca_qnb_rejects_invalid_records(
    label: str,
    record_factory: Any,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed violações de QNB-I01..QNB-I08 e de AOS-PROVENANCE-001."""
    evidence_schema, _ = verifier.load_strict_json_file(REPO_ROOT / SCHEMA_REL_PATH)
    provenance_schema, _ = verifier.load_strict_json_file(REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH)
    validator = verifier.build_l1_validator(evidence_schema, provenance_schema)

    record = copy.deepcopy(record_factory())
    mutator(record)
    violations = verifier.validate_record_2_layers(record, validator)
    if not violations:
        pytest.fail(f"entrada negativa deveria ser rejeitada ({label})")


def test_cli_self_test_json_under_python_optimized() -> None:
    """Executa scripts/verify_aaca_qnb_contracts.py --self-test --json sob python -O."""
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            (REPO_ROOT / CLI_SCRIPT_REL_PATH).as_posix(),
            "--self-test",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.fail(
            f"CLI --self-test --json falhou (rc={proc.returncode}): "
            f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
        )

    report = json.loads(proc.stdout)
    if report.get("status") != "PASS":
        pytest.fail(f"status esperado PASS, obtido {report.get('status')!r}")
    if report.get("verdict") != "VERIFIED_WITHIN_DECLARED_SCOPE":
        pytest.fail(
            f"verdict esperado VERIFIED_WITHIN_DECLARED_SCOPE, obtido {report.get('verdict')!r}"
        )
    if report.get("passed") is not True:
        pytest.fail("report.passed deve ser True")
    if tuple(report.get("invariants", [])) != verifier.EXPECTED_INVARIANTS:
        pytest.fail(f"invariants divergentes no relatório JSON: {report.get('invariants')!r}")


def test_cli_record_positive_and_negative_fail_closed(tmp_path: Path) -> None:
    """Valida --record positivo (rc=0) e negativo/BOM (rc=1, INDETERMINATE) no CLI offline."""
    pos_path = tmp_path / "valid_qnb_record.json"
    pos_path.write_text(
        json.dumps(verifier.sample_experimental_measurement_record(), indent=2),
        encoding="utf-8",
    )
    pos_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            (REPO_ROOT / CLI_SCRIPT_REL_PATH).as_posix(),
            "--record",
            pos_path.as_posix(),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if pos_proc.returncode != 0:
        pytest.fail(f"CLI --record positivo falhou: {pos_proc.stdout} {pos_proc.stderr}")
    pos_report = json.loads(pos_proc.stdout)
    if pos_report.get("verdict") != "VERIFIED_WITHIN_DECLARED_SCOPE":
        pytest.fail(f"verdict inesperado para registro válido: {pos_report.get('verdict')!r}")

    neg_record = verifier.sample_ai_hypothesis_record()
    neg_record["authority_eligible"] = True
    neg_path = tmp_path / "invalid_qnb_record.json"
    neg_path.write_text(json.dumps(neg_record, indent=2), encoding="utf-8")

    neg_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            (REPO_ROOT / CLI_SCRIPT_REL_PATH).as_posix(),
            "--record",
            neg_path.as_posix(),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if neg_proc.returncode != 1:
        pytest.fail(f"CLI --record negativo deveria retornar rc=1, obtido {neg_proc.returncode}")
    neg_report = json.loads(neg_proc.stdout)
    if neg_report.get("status") != "FAIL_CLOSED" or neg_report.get("verdict") != "INDETERMINATE":
        pytest.fail(f"relatório negativo divergente: {neg_report!r}")

    bom_path = tmp_path / "bom_qnb_record.json"
    bom_path.write_bytes(
        b"\xef\xbb\xbf" + json.dumps(verifier.sample_ai_hypothesis_record()).encode("utf-8")
    )
    bom_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            (REPO_ROOT / CLI_SCRIPT_REL_PATH).as_posix(),
            "--record",
            bom_path.as_posix(),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if bom_proc.returncode != 1:
        pytest.fail("CLI deveria rejeitar arquivo JSON com UTF-8 BOM")
    bom_report = json.loads(bom_proc.stdout)
    codes = [item["code"] for item in bom_report.get("violations", [])]
    if "JSON_UTF8_BOM_FORBIDDEN" not in codes:
        pytest.fail(f"esperado JSON_UTF8_BOM_FORBIDDEN, obtido {codes!r}")


def test_contracts_guard_workflow_wires_aaca_qnb_verifier() -> None:
    """Garante que contracts-guard.yml dispara e executa o verificador AACA-QNB sob python3 -O."""
    workflow_text = (REPO_ROOT / CONTRACTS_GUARD_REL_PATH).read_text(encoding="utf-8")
    required_snippets = (
        "scripts/verify_aaca_qnb_contracts.py",
        "python3 -O scripts/verify_aaca_qnb_contracts.py --self-test --json",
        "python3 -O -m pytest tests/test_aaca_qnb_evidence_contract.py -v",
    )
    for snippet in required_snippets:
        if snippet not in workflow_text:
            pytest.fail(f"contracts-guard.yml deve conter {snippet!r}")
