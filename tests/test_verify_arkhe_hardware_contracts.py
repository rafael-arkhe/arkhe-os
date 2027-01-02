"""Suíte unitária e adversarial (fail-closed) para `scripts/verify_arkhe_hardware_contracts.py`.

Compatível com `python3 -O -m unittest tests/test_verify_arkhe_hardware_contracts.py`
sem nenhum uso de `assert` nu:
- valida o inventário fechado dos 18 contratos `ARKHE-HARDWARE-*` (13 top-level + 5 v0.2);
- valida paridade das 16 travas canônicas em `NormativeStatus` e reconciliação
  explícita/conservadora de `Phase0Locks` nos 3 contratos operacionais;
- valida vinculação dos 5 schemas v0.2 a `ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1`
  (incluindo `partner_package.schema.json` `package_digest.description`) e ausência
  de floats IEEE-754 (`type: "number"`);
- valida mutações negativas sob `python3 -O`, códigos de saída `0`/`2` e fiação
  obrigatória em `.github/workflows/contracts-guard.yml`.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _strict_json_f01 as strict_json_f01  # noqa: E402
import verify_arkhe_hardware_contracts as verifier  # noqa: E402

SCRIPT_PATH = REPO_ROOT / "scripts/verify_arkhe_hardware_contracts.py"
STRICT_JSON_HELPER_PATH = REPO_ROOT / "scripts/_strict_json_f01.py"
TEST_PATH = Path(__file__).resolve()
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/contracts-guard.yml"
SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def _run_cli_optimized(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", str(SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


class TestVerifyArkheHardwareContracts(unittest.TestCase):
    """Testes positivos, negativos e de contrato CI do verificador ARKHE-HARDWARE-*."""

    def _stage_clean_workspace(self, tmp_dir: str) -> Path:
        tmp_root = Path(tmp_dir)
        verifier._stage_contracts_workspace(REPO_ROOT, tmp_root)
        return tmp_root

    def test_verifier_and_tests_contain_zero_assert_statements(self) -> None:
        for path in (SCRIPT_PATH, STRICT_JSON_HELPER_PATH, TEST_PATH):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=path.as_posix())
            assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                assert_nodes,
                [],
                f"{path.name} não pode usar `assert` nu (incompatível com python3 -O)",
            )

    def test_cli_verifier_self_test_and_lock_reconciliation_under_python_O(self) -> None:
        run1 = _run_cli_optimized("--check-locks", "--self-test", "--json")
        run2 = _run_cli_optimized("--check-locks", "--self-test", "--json")
        self.assertEqual(run1.returncode, verifier.EXIT_PASS, run1.stderr)
        self.assertEqual(run2.returncode, verifier.EXIT_PASS, run2.stderr)
        self.assertEqual(run1.stdout, run2.stdout)

        payload = json.loads(run1.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["status"], "VERIFIED_SELF_TEST")
        self.assertEqual(payload["mode"], "self_test")
        self.assertEqual(payload["contract_id"], verifier.CONTRACT_ID)
        self.assertEqual(payload["schema_version"], verifier.REPORT_SCHEMA_VERSION)
        self.assertEqual(payload["contracts_verified"], 18)
        self.assertEqual(payload["normative_locks_verified"], 16)
        self.assertEqual(payload["violations"], [])
        self.assertIsNotNone(SHA256_PREFIXED_RE.fullmatch(payload["report_digest"]))

        reconciliations = payload["phase0_lock_reconciliation"]
        self.assertEqual(len(reconciliations), 17)
        for entry in reconciliations:
            self.assertTrue(entry["reconciled"])
            if entry["phase0_lock_key"] == "authority_eligible":
                self.assertIs(entry["phase0_lock_const"], False)

        summary = payload["self_test_summary"]
        self.assertTrue(summary["baseline_verified"])
        self.assertEqual(summary["cases_failed"], 0)
        self.assertEqual(summary["cases_passed"], summary["cases_total"])
        self.assertGreaterEqual(summary["cases_total"], 25)

        cases_by_name = {entry["case"]: entry for entry in summary["cases"]}
        for sectoral_case in (
            "sectoral_gate_sg01_packaging_relaxation",
            "sectoral_gate_sg02_nextgen_battery_relaxation",
            "sectoral_gate_sg03_sic_gan_igbt_800vdc_relaxation",
            "sectoral_gate_sg04_space_radhard_tvac_drift",
            "sectoral_gate_sg05_rtl_post_silicon_relaxation",
            "sectoral_gate_sg05_esp32_s31_bench_lock_relaxation",
        ):
            self.assertIn(sectoral_case, cases_by_name)
            self.assertTrue(cases_by_name[sectoral_case]["rejected_fail_closed"])
            self.assertEqual(
                cases_by_name[sectoral_case]["expected_code"],
                "SECTORAL_H4_GATE_VIOLATION",
            )

        self.assertIn("literature_ref_agora_2026_factual_drift", cases_by_name)
        self.assertTrue(
            cases_by_name["literature_ref_agora_2026_factual_drift"]["rejected_fail_closed"]
        )
        self.assertEqual(
            cases_by_name["literature_ref_agora_2026_factual_drift"]["expected_code"],
            verifier.VIOLATION_LITERATURE_FACTUAL_DRIFT,
        )

        for fixed_len_case in (
            "fixed_length_bounds_missing_prefixed_digest_max_length",
            "fixed_length_bounds_missing_c14n_signature_hex_max_length",
            "fixed_length_bounds_missing_partner_utc_timestamp_max_length",
        ):
            self.assertIn(fixed_len_case, cases_by_name)
            self.assertTrue(cases_by_name[fixed_len_case]["rejected_fail_closed"])
            self.assertEqual(
                cases_by_name[fixed_len_case]["expected_code"],
                verifier.VIOLATION_FIXED_LENGTH_BOUNDS_MISSING,
            )

        for strict_json_case in (
            "strict_json_f01_non_finite_nan",
            "strict_json_f01_nfc_key_collision",
        ):
            self.assertIn(strict_json_case, cases_by_name)
            self.assertTrue(cases_by_name[strict_json_case]["rejected_fail_closed"])
            self.assertEqual(
                cases_by_name[strict_json_case]["expected_code"],
                "INVALID_JSON_DOCUMENT",
            )

    def test_partner_package_digest_description_uses_hardware_c14n_profile(self) -> None:
        partner_path = REPO_ROOT / verifier.PARTNER_PACKAGE_SCHEMA_REL
        doc = json.loads(partner_path.read_text(encoding="utf-8"))
        desc = doc["properties"]["package_digest"]["description"]
        self.assertIn(verifier.EXPECTED_CANONICALIZATION_PROFILE, desc)
        self.assertNotIn(verifier.EXPECTED_PARENT_CANONICALIZATION_PROFILE, desc)

    def test_cli_returns_exit_code_2_on_fail_closed_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            arch_path = tmp_root / verifier.ARCHITECTURE_SCHEMA_REL
            doc = json.loads(arch_path.read_text(encoding="utf-8"))
            doc["$defs"]["NormativeStatus"]["properties"]["FREEZE"]["const"] = "AUTHORIZED"
            arch_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            proc = _run_cli_optimized("--check-locks", "--repo-root", str(tmp_root), "--json")
            self.assertEqual(proc.returncode, verifier.EXIT_FAIL_CLOSED)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
            codes = {v["code"] for v in payload["violations"]}
            self.assertIn("NORMATIVE_STATUS_MISMATCH", codes)

    def test_rejects_phase0_relaxation_and_authority_eligible_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            target = (
                tmp_root
                / "docs/contracts/ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json"
            )
            doc = json.loads(target.read_text(encoding="utf-8"))
            doc["$defs"]["Phase0Locks"]["properties"]["CALIBRATION_EVIDENCE"]["const"] = "VERIFIED"
            doc["$defs"]["Phase0Locks"]["properties"]["authority_eligible"]["const"] = True
            target.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            report = verifier.verify_hardware_contracts(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("PHASE0_LOCK_RECONCILIATION_FAILED", codes)
            self.assertIn("AUTHORITY_ELIGIBLE_VIOLATION", codes)

    def test_rejects_premature_h4_float_and_c14n_drift_in_v02(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            partner = tmp_root / verifier.PARTNER_PACKAGE_SCHEMA_REL
            doc = json.loads(partner.read_text(encoding="utf-8"))
            doc["$defs"]["PartnerMaturityDeclaration"]["enum"].append("H4")
            doc["properties"]["bad_float"] = {"type": "number"}
            doc["x-arkhe-contract"]["canonicalization_profile"] = "AOS-JSON-C14N-1"
            partner.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            report = verifier.verify_hardware_contracts(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("PREMATURE_H4_PROMOTION_FORBIDDEN", codes)
            self.assertIn("IEEE754_FLOAT_TYPE_FORBIDDEN", codes)
            self.assertIn("CANONICALIZATION_PROFILE_DRIFT", codes)

    def test_contracts_guard_workflow_wires_hardware_verifier(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        active_workflow_text = "\n".join(
            line for line in workflow_text.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertIn("scripts/verify_arkhe_hardware_contracts.py", active_workflow_text)
        self.assertIn(
            "python3 -O scripts/verify_arkhe_hardware_contracts.py --check-locks --self-test --json",
            active_workflow_text,
        )
        self.assertGreaterEqual(
            workflow_text.count("'tests/test_verify_arkhe_hardware_contracts.py'"),
            2,
            "contracts-guard.yml deve incluir tests/test_verify_arkhe_hardware_contracts.py "
            "nos filtros paths de push e pull_request.",
        )
        self.assertIn(
            "python3 -O -m unittest tests/test_verify_arkhe_hardware_contracts.py",
            active_workflow_text,
        )
        self.assertIn("cargo test --locked -p arkhe-usf", active_workflow_text)
        self.assertIn("--test hardware_promotion_gate_fc10_test", active_workflow_text)
        self.assertIn("--test actuator_hil_fail_closed_p4_r1_test", active_workflow_text)

    def test_pqc_cutoff_2028_policy_evaluator_and_binding(self) -> None:
        rejected = verifier.evaluate_hardware_signature_pqc_policy(
            "COSE_SIGN1_ED25519_PURE",
            "2028-01-01T00:00:00.000000000Z",
            operation="sign",
            usage_mode="standard",
        )
        self.assertFalse(rejected.allowed)
        self.assertEqual(rejected.verdict, "REJECT_FAIL_CLOSED")
        self.assertEqual(
            rejected.rejection_code,
            verifier.VIOLATION_PQC_ED25519_POST_2028_DISALLOWED,
        )

        for profile in ("HYBRID_ED25519_ML_DSA_65", "ML_DSA_65_FIPS_204"):
            accepted = verifier.evaluate_hardware_signature_pqc_policy(
                profile,
                "2028-01-01T00:00:00.000000000Z",
                operation="sign",
                usage_mode="standard",
            )
            self.assertTrue(accepted.allowed)
            self.assertEqual(accepted.verdict, "ALLOW")
            self.assertIsNone(accepted.rejection_code)

        legacy_ok = verifier.evaluate_hardware_signature_pqc_policy(
            "COSE_SIGN1_ED25519_PURE",
            "2027-12-31T23:59:59.999999999Z",
            operation="verify",
            usage_mode="legacy-use",
        )
        self.assertTrue(legacy_ok.allowed)
        self.assertEqual(legacy_ok.verdict, "ALLOW_LEGACY_VERIFY_ONLY")
        self.assertIsNone(legacy_ok.rejection_code)

    def test_pqc_timestamp_rejects_trailing_newline_fail_closed(self) -> None:
        for malformed_ts in (
            "2028-01-01T00:00:00.000000000Z\n",
            "2027-12-31T23:59:59.999999999Z\n",
            "2028-01-01T00:00:00Z\r\n",
            "\n2028-01-01T00:00:00.000000000Z",
        ):
            self.assertIsNone(verifier._parse_strict_rfc3339_utc_ns(malformed_ts))
            decision = verifier.evaluate_hardware_signature_pqc_policy(
                "HYBRID_ED25519_ML_DSA_65",
                malformed_ts,
                operation="sign",
                usage_mode="standard",
            )
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.verdict, "REJECT_FAIL_CLOSED")
            self.assertEqual(decision.rejection_code, verifier.VIOLATION_PQC_INVALID_TIMESTAMP)

    def test_parse_strict_rfc3339_utc_ns_rejects_trailing_newlines_and_non_ascii_digits(
        self,
    ) -> None:
        self.assertIsNotNone(verifier._parse_strict_rfc3339_utc_ns("2027-01-02T12:00:00Z"))
        self.assertIsNotNone(
            verifier._parse_strict_rfc3339_utc_ns("2027-01-02T12:00:00.123456789Z")
        )

        self.assertIsNone(verifier._parse_strict_rfc3339_utc_ns("2027-01-02T12:00:00Z\n"))
        self.assertIsNone(verifier._parse_strict_rfc3339_utc_ns("2027-01-02T12:00:00Z\r\n"))
        self.assertIsNone(verifier._parse_strict_rfc3339_utc_ns("٢٠٢٧-٠١-٠٢T١٢:٠٠:٠٠Z"))
        self.assertIsNone(
            verifier._parse_strict_rfc3339_utc_ns("２０２７-０１-０２T１２:００:００Z")
        )

        rejected = verifier.evaluate_hardware_signature_pqc_policy(
            "HYBRID_ED25519_ML_DSA_65",
            "2027-01-02T12:00:00Z\n",
            operation="sign",
            usage_mode="standard",
        )
        self.assertFalse(rejected.allowed)
        self.assertEqual(rejected.verdict, "REJECT_FAIL_CLOSED")
        self.assertEqual(rejected.rejection_code, verifier.VIOLATION_PQC_INVALID_TIMESTAMP)

    def test_adv_sa_14_fc10_blocks_local_aer_ideal_and_tau_inconclusive_with_freeze_gate(
        self,
    ) -> None:
        valid_digest = "sha256:4f2c9a7b8d1e3056a2c4f6e8b0d1a3c5e7f90123456789abcdef0123456789ab"

        sim_artifact = verifier.HardwareEvidenceArtifact(
            artifact_id="py-hw-local-aer-ideal-001",
            origin=verifier.EvidenceOrigin.LOCAL_AER_IDEAL,
            tau_state=verifier.TauEpistemicState.VERIFIED,
            verdict="PASS",
            artifact_digest=valid_digest,
            requested_authority_eligible=True,
        )
        sim_decision = verifier.evaluate_hardware_evidence_promotion(sim_artifact)
        self.assertTrue(sim_decision.promotion_blocked)
        self.assertIs(sim_decision.authority_eligible, False)
        self.assertTrue(sim_decision.freeze_gate.active)
        self.assertEqual(sim_decision.freeze_gate.status, verifier.FreezeGateStatus.ACTIVE_FROZEN)
        self.assertEqual(sim_decision.freeze_gate.gate_code, verifier.FREEZE_GATE_ACTIVE_CODE)
        self.assertIn(verifier.VIOLATION_FC10_LOCAL_AER_IDEAL, sim_decision.violation_codes)

        inconclusive_artifact = verifier.HardwareEvidenceArtifact(
            artifact_id="py-hw-tau-inconclusive-002",
            origin=verifier.EvidenceOrigin.CALIBRATED_PHYSICAL_HARDWARE,
            tau_state=verifier.TauEpistemicState.INCONCLUSIVE,
            verdict="PASS",
            artifact_digest=valid_digest,
            requested_authority_eligible=True,
        )
        inc_decision = verifier.evaluate_hardware_evidence_promotion(inconclusive_artifact)
        self.assertTrue(inc_decision.promotion_blocked)
        self.assertIs(inc_decision.authority_eligible, False)
        self.assertTrue(inc_decision.freeze_gate.active)
        self.assertEqual(inc_decision.freeze_gate.status, verifier.FreezeGateStatus.ACTIVE_FROZEN)
        self.assertIn(verifier.VIOLATION_FC10_TAU_INCONCLUSIVE, inc_decision.violation_codes)

        physical_artifact = verifier.HardwareEvidenceArtifact(
            artifact_id="py-hw-physical-verified-003",
            origin=verifier.EvidenceOrigin.CALIBRATED_PHYSICAL_HARDWARE,
            tau_state=verifier.TauEpistemicState.VERIFIED,
            verdict="PASS",
            artifact_digest=valid_digest,
            requested_authority_eligible=True,
        )
        phys_decision = verifier.evaluate_hardware_evidence_promotion(physical_artifact)
        self.assertFalse(phys_decision.promotion_blocked)
        self.assertIs(phys_decision.authority_eligible, True)
        self.assertFalse(phys_decision.freeze_gate.active)
        self.assertEqual(
            phys_decision.freeze_gate.status, verifier.FreezeGateStatus.STANDBY_NOT_AUTHORIZED
        )
        self.assertEqual(phys_decision.violation_codes, ())

    def test_trailing_newline_rejected_in_evidence_and_verifier_regexes(self) -> None:
        valid_digest = "sha256:" + ("a" * 64)
        trailing_nl_digest = valid_digest + "\n"
        self.assertIsNotNone(SHA256_PREFIXED_RE.fullmatch(valid_digest))
        self.assertRegex(valid_digest, SHA256_PREFIXED_RE)
        self.assertIsNone(SHA256_PREFIXED_RE.fullmatch(trailing_nl_digest))
        self.assertIsNone(SHA256_PREFIXED_RE.match(trailing_nl_digest))
        self.assertIsNone(SHA256_PREFIXED_RE.match(valid_digest + "\r\n"))
        self.assertNotRegex(trailing_nl_digest, SHA256_PREFIXED_RE)

    def test_rejects_mutation_removing_max_length_on_fixed_length_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)

            arch_path = tmp_root / verifier.ARCHITECTURE_SCHEMA_REL
            arch_doc = json.loads(arch_path.read_text(encoding="utf-8"))
            arch_doc["$defs"]["PrefixedDigest"].pop("maxLength", None)
            arch_path.write_text(json.dumps(arch_doc, indent=2), encoding="utf-8")

            c14n_path = tmp_root / verifier.CANONICALIZATION_PROFILE_REL
            c14n_doc = json.loads(c14n_path.read_text(encoding="utf-8"))
            c14n_doc["hardware_signature_envelope"]["envelope_schema"]["properties"][
                "payload_digest"
            ].pop("maxLength", None)
            c14n_path.write_text(json.dumps(c14n_doc, indent=2), encoding="utf-8")

            partner_path = tmp_root / verifier.PARTNER_PACKAGE_SCHEMA_REL
            partner_doc = json.loads(partner_path.read_text(encoding="utf-8"))
            partner_doc["$defs"]["UtcTimestamp"].pop("maxLength", None)
            partner_path.write_text(json.dumps(partner_doc, indent=2), encoding="utf-8")

            proc = _run_cli_optimized("--check-locks", "--repo-root", str(tmp_root), "--json")
            self.assertEqual(proc.returncode, verifier.EXIT_FAIL_CLOSED)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")

            length_violations = [
                v
                for v in payload["violations"]
                if v["code"] == verifier.VIOLATION_FIXED_LENGTH_BOUNDS_MISSING
            ]
            violation_paths = {v["path"] for v in length_violations}
            self.assertIn(
                f"{verifier.ARCHITECTURE_SCHEMA_REL}#/$defs/PrefixedDigest",
                violation_paths,
            )
            self.assertIn(
                f"{verifier.CANONICALIZATION_PROFILE_REL}#/hardware_signature_envelope/"
                "envelope_schema/properties/payload_digest",
                violation_paths,
            )
            self.assertIn(
                f"{verifier.PARTNER_PACKAGE_SCHEMA_REL}#/$defs/UtcTimestamp",
                violation_paths,
            )

    def test_all_17_fixed_length_nodes_enforce_exact_bounds_and_reject_trailing_newline(
        self,
    ) -> None:
        self.assertEqual(len(verifier.EXPECTED_FIXED_LENGTH_SCHEMA_NODES), 17)
        target_files = {rel for rel, _, _ in verifier.EXPECTED_FIXED_LENGTH_SCHEMA_NODES}
        self.assertEqual(len(target_files), 14)

        sample_by_length: dict[int, tuple[str, str, str]] = {
            71: ("sha256:" + ("a" * 64), "sha256:" + ("a" * 63), "sha256:" + ("a" * 65)),
            64: ("a" * 64, "a" * 63, "a" * 65),
            128: ("b" * 128, "b" * 127, "b" * 129),
            30: (
                "2027-01-02T12:34:56.123456789Z",
                "2027-01-02T12:34:56.12345678Z",
                "2027-01-02T12:34:56.1234567890Z",
            ),
        }

        validator_cls = verifier.Draft202012Validator
        for rel_path, node_path, expected_len in verifier.EXPECTED_FIXED_LENGTH_SCHEMA_NODES:
            doc = json.loads((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
            node = verifier._resolve_json_node(doc, node_path)
            pointer = "/".join(node_path)
            with self.subTest(schema=rel_path, node=pointer):
                self.assertIsInstance(node, dict)
                self.assertTrue(
                    verifier._is_exact_int(node.get("minLength"), expected_len),
                    f"{rel_path}#/{pointer}: minLength deve ser {expected_len}",
                )
                self.assertTrue(
                    verifier._is_exact_int(node.get("maxLength"), expected_len),
                    f"{rel_path}#/{pointer}: maxLength deve ser {expected_len}",
                )
                if validator_cls is not None:
                    valid_val, short_val, long_val = sample_by_length[expected_len]
                    validator = validator_cls(node)
                    self.assertTrue(
                        validator.is_valid(valid_val),
                        f"{rel_path}#/{pointer}: valor canônico de {expected_len} chars deve ser aceito",
                    )
                    self.assertFalse(
                        validator.is_valid(valid_val + "\n"),
                        f"{rel_path}#/{pointer}: valor com '\\n' final deve ser rejeitado",
                    )
                    self.assertFalse(
                        validator.is_valid(short_val),
                        f"{rel_path}#/{pointer}: valor curto deve ser rejeitado",
                    )
                    self.assertFalse(
                        validator.is_valid(long_val),
                        f"{rel_path}#/{pointer}: valor longo deve ser rejeitado",
                    )

    def test_load_json_strict_rejects_f01_vectors_fail_closed(self) -> None:
        f01_vectors: tuple[tuple[str, str, str], ...] = (
            ("nan_constant", '{"value": NaN}', "JSON_NON_FINITE"),
            ("infinity_constant", '{"value": Infinity}', "JSON_NON_FINITE"),
            ("ieee754_overflow_1e309", '{"value": 1e309}', "JSON_NON_FINITE"),
            (
                "unicode_nfc_key_collision",
                r'{"caf\u00e9": 1, "cafe\u0301": 2}',
                "JSON_NFC_KEY_COLLISION",
            ),
            ("utf8_surrogate_ud800", r'{"bad": "\uD800"}', "JSON_UTF8_SURROGATE"),
            ("duplicate_literal_key", '{"a": 1, "a": 2}', "JSON_DUPLICATE_KEY"),
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            for case_name, raw_payload, expected_code in f01_vectors:
                with self.subTest(case=case_name):
                    bad_path = tmp_root / f"{case_name}.json"
                    bad_path.write_text(raw_payload, encoding="utf-8")
                    with self.assertRaises(ValueError) as ctx:
                        verifier._load_json_strict(bad_path)
                    self.assertIn(expected_code, str(ctx.exception))

            non_object_path = tmp_root / "non_object_root.json"
            non_object_path.write_text("[1, 2, 3]", encoding="utf-8")
            with self.subTest(case="non_object_root"):
                with self.assertRaises(ValueError):
                    verifier._load_json_strict(non_object_path)

    def test_load_json_strict_uses_f01_ssot_and_rejects_non_f01_payloads(self) -> None:
        self.assertFalse(
            hasattr(verifier, "_reject_duplicate_keys"),
            "_reject_duplicate_keys deve ser removido após migração para _strict_json_f01.",
        )

        poisoned_cases: tuple[tuple[str, str, str], ...] = (
            ("duplicate_key", '{"a": 1, "a": 2}', strict_json_f01.CODE_JSON_DUPLICATE_KEY),
            (
                "nfc_key_collision",
                r'{"caf\u00e9": 1, "cafe\u0301": 2}',
                strict_json_f01.CODE_JSON_NFC_KEY_COLLISION,
            ),
            ("nan_constant", '{"v": NaN}', strict_json_f01.CODE_JSON_NON_FINITE),
            ("infinity_constant", '{"v": Infinity}', strict_json_f01.CODE_JSON_NON_FINITE),
            ("neg_infinity_constant", '{"v": -Infinity}', strict_json_f01.CODE_JSON_NON_FINITE),
            ("float_overflow_pos", '{"v": 1e309}', strict_json_f01.CODE_JSON_NON_FINITE),
            ("float_overflow_neg", '{"v": -1e309}', strict_json_f01.CODE_JSON_NON_FINITE),
            ("utf8_surrogate_value", r'{"v": "\ud800"}', strict_json_f01.CODE_JSON_UTF8_SURROGATE),
            ("utf8_surrogate_key", r'{"\udfff": 1}', strict_json_f01.CODE_JSON_UTF8_SURROGATE),
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            for case_name, raw_payload, expected_code in poisoned_cases:
                with self.subTest(case=case_name):
                    probe_file = tmp_root / f"{case_name}.json"
                    probe_file.write_text(raw_payload, encoding="utf-8")
                    with self.assertRaises(strict_json_f01.StrictJsonF01Error) as ctx:
                        verifier._load_json_strict(probe_file)
                    self.assertEqual(ctx.exception.code, expected_code)

        for case_name, raw_payload in (
            ("nan_contract_mutation", '{"_f01_nan_probe": NaN}\n'),
            ("nfc_collision_contract_mutation", '{"caf\\u00e9": 1, "cafe\\u0301": 2}\n'),
        ):
            with self.subTest(e2e_case=case_name):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = self._stage_clean_workspace(tmp_dir)
                    target = tmp_root / verifier.CANONICALIZATION_PROFILE_REL
                    target.write_text(raw_payload, encoding="utf-8")
                    report = verifier.verify_hardware_contracts(tmp_root)
                    self.assertFalse(report.passed)
                    codes = {v.code for v in report.violations}
                    self.assertIn("INVALID_JSON_DOCUMENT", codes)


if __name__ == "__main__":
    unittest.main()
