"""Suíte unitária e adversarial (fail-closed) para `scripts/verify_agi_go_f0_readiness.py`.

Compatível com `python3 -O -m unittest tests/test_verify_agi_go_f0_readiness.py`:
- valida o inventário fechado dos 8 schemas `docs/contracts/AGI-GO-*.schema.json`
  (Draft 2020-12 e uniformidade `x-aos-contract`);
- valida a paridade da trava epistêmica em `docs/ARKHE-AGI-GO-V0.1-BASELINE.md` e
  `docs/contracts/agi-go-adversarial-matrix-v0.1.json` + ausência de arquivos `.go`;
- valida o inventário e hashes `sha256:` dos `required_artifacts` de `AGI-GO-B01..B05`
  e a guarda fail-closed contra promoção prematura em todo o conjunto `AGI-GO-B01..B18`
  (`OPEN (BLOCKING)`, `evidence_status == "NOT_COLLECTED"`, `evidence_ref is None`);
- valida determinismo JSON (`sort_keys=True`), invariância de `report_digest` entre
  diretórios `repo_root` distintos, tratamento fail-closed estruturado
  (`DEPENDENCY_MISSING`) na ausência de `jsonschema`, contrato de revisão independente
  (`verifier_identity != executor_identity`, `D-004`/`AGI-GO-I09`), ausência de `assert`
  no verificador e fiação obrigatória em `.github/workflows/contracts-guard.yml`.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_agi_go_f0_readiness as verifier  # noqa: E402

SCRIPT_PATH = REPO_ROOT / "scripts/verify_agi_go_f0_readiness.py"
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/contracts-guard.yml"
SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _run_cli_optimized(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", str(SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


class TestVerifyAgiGoF0Readiness(unittest.TestCase):
    """Testes positivos, negativos e de contrato CI do verificador AGI-GO F0."""

    def _stage_clean_workspace(self, tmp_dir: str) -> Path:
        tmp_root = Path(tmp_dir)
        verifier._stage_minimal_f0_workspace(REPO_ROOT, tmp_root)
        return tmp_root

    def test_verifier_contains_zero_assert_statements(self) -> None:
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=SCRIPT_PATH.as_posix())
        assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(
            assert_nodes,
            [],
            "verify_agi_go_f0_readiness.py não pode usar `assert` (incompatível com python3 -O)",
        )

    def test_cli_readiness_json_under_python_o_is_deterministic(self) -> None:
        run1 = _run_cli_optimized("--json")
        run2 = _run_cli_optimized("--json")
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertEqual(run1.stdout, run2.stdout)

        payload = json.loads(run1.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["status"], "READY_FOR_INDEPENDENT_F0_REVIEW")
        self.assertEqual(payload["mode"], "readiness")
        self.assertEqual(payload["contract_id"], verifier.CONTRACT_ID)
        self.assertEqual(payload["schema_version"], verifier.REPORT_SCHEMA_VERSION)
        self.assertEqual(payload["violations"], [])
        self.assertRegex(payload["report_digest"], SHA256_PREFIXED_RE)

        # Contrato de revisão independente (D-004 / AGI-GO-I09).
        review = payload["independent_review_contract"]
        self.assertEqual(review["decision_ref"], "D-004")
        self.assertEqual(review["invariant_ref"], "AGI-GO-I09")
        self.assertEqual(
            review["identity_separation_rule"], "verifier_identity != executor_identity"
        )
        self.assertFalse(review["self_attestation_allowed"])
        self.assertTrue(review["independent_verifier_required"])
        self.assertTrue(review["read_only"])
        self.assertFalse(review["auto_promotion_allowed"])

        # Verificação semântica da matriz, paridade AACA e resolução de refs AOS.
        checks_by_name = {check["name"]: check for check in payload["checks"]}
        self.assertIn("semantic_matrix_and_ref_integrity", checks_by_name)
        semantic_check = checks_by_name["semantic_matrix_and_ref_integrity"]
        self.assertTrue(semantic_check["passed"])
        self.assertEqual(semantic_check["details"]["epistemic_ladder_count"], 6)
        self.assertEqual(semantic_check["details"]["verified_invariants_count"], 12)
        self.assertEqual(semantic_check["details"]["verified_threats_count"], 20)
        self.assertEqual(semantic_check["details"]["verified_logical_contracts_count"], 18)
        self.assertEqual(
            semantic_check["details"]["verified_schema_logical_contracts_union_count"], 18
        )
        self.assertEqual(semantic_check["details"]["verified_schema_substrate_count"], 8)
        self.assertEqual(semantic_check["details"]["aaca_mapping_mode"], "READ_ONLY")
        self.assertEqual(semantic_check["details"]["aaca_target_loop_id"], "u9d5cRrs1Gw")
        self.assertEqual(semantic_check["details"]["aaca_states_count"], 10)
        self.assertEqual(semantic_check["details"]["aaca_correspondence_keys_count"], 6)
        self.assertGreater(semantic_check["details"]["resolved_immutable_refs_count"], 0)

        # Inventário fechado dos 8 schemas AGI-GO.
        self.assertEqual(len(payload["schemas"]), 8)
        schema_paths = tuple(item["path"] for item in payload["schemas"])
        self.assertEqual(schema_paths, verifier.EXPECTED_AGI_GO_SCHEMAS)
        for item in payload["schemas"]:
            self.assertEqual(item["version"], "1.0.0-draft")
            self.assertEqual(item["epistemic_status"], "SPECIFIED")
            self.assertEqual(item["implementation_lock"], "NOT_AUTHORIZED")
            self.assertFalse(item["go_code_authorized"])
            self.assertRegex(item["sha256"], SHA256_PREFIXED_RE)

        # Inventário de AGI-GO-B01..B05 e digests sha256: de todos os required_artifacts.
        blocker_ids = tuple(item["id"] for item in payload["blockers"])
        self.assertEqual(blocker_ids, verifier.EXPECTED_F0_BLOCKER_IDS)
        for blocker in payload["blockers"]:
            self.assertEqual(blocker["phase_gate"], "F0")
            self.assertEqual(blocker["status"], "OPEN (BLOCKING)")
            self.assertEqual(blocker["evidence_status"], "NOT_COLLECTED")
            self.assertIsNone(blocker["evidence_ref"])
            self.assertTrue(blocker["requires_independent_verification"])
            self.assertGreater(len(blocker["required_artifacts"]), 0)
            for artifact in blocker["required_artifacts"]:
                self.assertRegex(artifact["sha256"], SHA256_PREFIXED_RE)

        self.assertGreaterEqual(len(payload["required_artifacts_sha256"]), 15)
        for digest in payload["required_artifacts_sha256"].values():
            self.assertRegex(digest, SHA256_PREFIXED_RE)

    def test_cli_self_test_under_python_o_passes_and_is_deterministic(self) -> None:
        run1 = _run_cli_optimized("--self-test", "--json")
        run2 = _run_cli_optimized("--self-test", "--json")
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertEqual(run1.stdout, run2.stdout)

        payload = json.loads(run1.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["status"], "VERIFIED_SELF_TEST")
        self.assertEqual(payload["mode"], "self_test")
        summary = payload["self_test_summary"]
        self.assertTrue(summary["baseline_verified"])
        self.assertEqual(summary["cases_failed"], 0)
        self.assertEqual(summary["cases_total"], 27)
        self.assertEqual(summary["cases_passed"], summary["cases_total"])
        case_ids = {item["case_id"]: item["passed"] for item in summary["cases"]}
        self.assertTrue(case_ids.get("reject_b05_missing_required_artifact"))
        self.assertTrue(case_ids.get("reject_aaca_correspondence_table_premature_homologation"))
        self.assertTrue(case_ids.get("reject_b02_missing_required_artifact"))
        self.assertTrue(case_ids.get("reject_b06_phase_gate_f0"))
        self.assertTrue(case_ids.get("reject_invariant_threat_broken_traceability"))
        self.assertTrue(case_ids.get("reject_aaca_correspondence_table_drift"))
        self.assertTrue(case_ids.get("reject_schema_disallowed_line_break"))
        self.assertTrue(case_ids.get("reject_matrix_disallowed_line_break_key"))
        self.assertTrue(case_ids.get("reject_schema_id_mismatch"))
        self.assertTrue(case_ids.get("reject_schema_contract_id_mismatch"))
        self.assertTrue(case_ids.get("reject_schema_sha256_missing_length_bounds"))

    def test_rejects_missing_and_extra_agi_go_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            (tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]).unlink()
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("SCHEMA_INVENTORY_MISMATCH", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            extra = tmp_root / "docs/contracts/AGI-GO-EXTRA-999.schema.json"
            shutil.copy2(tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0], extra)
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("SCHEMA_INVENTORY_MISMATCH", codes)

    def test_rejects_schema_metadata_and_draft_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["epistemic_status"] = "IMPLEMENTED"
            doc["x-aos-contract"]["version"] = "0.9.0"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("SCHEMA_METADATA_MISMATCH", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[1]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["type"] = "not-a-valid-draft202012-type"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("SCHEMA_VALIDATION_FAILED", codes)

    def test_rejects_injected_go_file_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            go_file = tmp_root / "cmd" / "agi" / "main.go"
            go_file.parent.mkdir(parents=True, exist_ok=True)
            go_file.write_text("package main\nfunc main() {}\n", encoding="utf-8")

            proc = _run_cli_optimized("--repo-root", str(tmp_root), "--json")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
            codes = {v["code"] for v in payload["violations"]}
            self.assertIn("GO_SOURCE_FILE_FORBIDDEN", codes)

    def test_rejects_mutated_epistemic_locks_in_matrix_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            doc["epistemic_locks"]["implementation"] = "AUTHORIZED"
            doc["epistemic_locks"]["go_runtime_files_permitted"] = True
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("EPISTEMIC_LOCK_VIOLATION", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            baseline_path = tmp_root / verifier.BASELINE_DOC_REL
            text = baseline_path.read_text(encoding="utf-8")
            baseline_path.write_text(
                text + "\nStatus atualizado: IMPLEMENTATION = AUTHORIZED\n",
                encoding="utf-8",
            )
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("EPISTEMIC_LOCK_VIOLATION", codes)

    def test_rejects_premature_blocker_promotion_and_missing_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            doc["blockers"][0]["status"] = "CLOSED_VERIFIED"
            doc["blockers"][0]["evidence_status"] = "COLLECTED"
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("BLOCKER_PREMATURE_PROMOTION", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            (tmp_root / "docs/contracts/AOS-AUTH-001.schema.json").unlink()
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("REQUIRED_ARTIFACT_MISSING", codes)

    def test_report_digest_is_invariant_across_distinct_repo_roots(self) -> None:
        with tempfile.TemporaryDirectory() as parent_dir:
            root_a = Path(parent_dir) / "workspace_a"
            root_b = Path(parent_dir) / "workspace_b"
            root_a.mkdir()
            root_b.mkdir()
            verifier._stage_minimal_f0_workspace(REPO_ROOT, root_a)
            verifier._stage_minimal_f0_workspace(REPO_ROOT, root_b)

            proc_a = _run_cli_optimized("--repo-root", str(root_a), "--json")
            proc_b = _run_cli_optimized("--repo-root", str(root_b), "--json")
            self.assertEqual(proc_a.returncode, 0, proc_a.stderr)
            self.assertEqual(proc_b.returncode, 0, proc_b.stderr)

            payload_a = json.loads(proc_a.stdout)
            payload_b = json.loads(proc_b.stdout)
            self.assertNotEqual(payload_a["repo_root"], payload_b["repo_root"])
            self.assertRegex(payload_a["report_digest"], SHA256_PREFIXED_RE)
            self.assertEqual(
                payload_a["report_digest"],
                payload_b["report_digest"],
                "report_digest deve ser invariante ao caminho local repo_root",
            )

    def test_rejects_premature_promotion_and_inventory_drift_for_b06_to_b18(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B06":
                    entry["status"] = "CLOSED_VERIFIED"
                    break
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("BLOCKER_PREMATURE_PROMOTION", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B18":
                    entry["evidence_status"] = "COLLECTED"
                    entry["evidence_ref"] = "evidence/agi-go/premature.json"
                    break
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("BLOCKER_PREMATURE_PROMOTION", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            doc["blockers"] = [
                entry for entry in doc["blockers"] if entry.get("id") != "AGI-GO-B06"
            ]
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("BLOCKER_INVENTORY_MISMATCH", codes)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            extra = dict(doc["blockers"][-1])
            extra["id"] = "AGI-GO-B19"
            doc["blockers"].append(extra)
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            report = verifier.verify_f0_readiness(tmp_root)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("BLOCKER_INVENTORY_MISMATCH", codes)

    def test_missing_jsonschema_fails_closed_with_dependency_missing_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = self._stage_clean_workspace(tmp_dir)
            with (
                mock.patch.object(verifier, "_HAS_JSONSCHEMA", False),
                mock.patch.object(verifier, "Draft202012Validator", None),
            ):
                for cli_args in (
                    ["--repo-root", str(tmp_root), "--json"],
                    ["--repo-root", str(tmp_root), "--self-test", "--json"],
                ):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = verifier.main(cli_args)
                    self.assertEqual(rc, 1)
                    payload = json.loads(buf.getvalue())
                    self.assertFalse(payload["passed"])
                    self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
                    self.assertRegex(payload["report_digest"], SHA256_PREFIXED_RE)
                    codes = {v["code"] for v in payload["violations"]}
                    self.assertIn("DEPENDENCY_MISSING", codes)

    def test_rejects_semantic_matrix_epistemic_aaca_and_ref_mutations(self) -> None:
        def mutate_epistemic_label_enum(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["epistemic_label"]["enum"][1] = "SPECIFIED_DRAFT"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_epistemic_label_aaca_vocabulary_mix(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["epistemic_label"]["enum"].append("HOMOLOGATED")
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aaca_auto_homologation(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["aaca_epistemic_mapping"]["auto_homologation_allowed"] = True
            doc["x-aos-contract"]["aaca_epistemic_mapping"]["mode"] = "READ_WRITE"
            doc["x-aos-contract"]["aaca_epistemic_mapping"]["target_loop_id"] = "tamperedLoopId"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_missing_aaca_mapping(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            del doc["x-aos-contract"]["aaca_epistemic_mapping"]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_unresolved_immutable_ref(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            first_key = next(iter(doc["x-aos-contract"]["immutable_contract_refs"]))
            doc["x-aos-contract"]["immutable_contract_refs"][first_key] = (
                "https://arkhe.computer/schemas/aos/v1/AOS-NONEXISTENT-999.schema.json"
            )
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_matrix_semantic_inventory(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            doc["invariants"] = []
            doc["threats"] = []
            doc["logical_message_contracts"] = doc["logical_message_contracts"][:-1]
            doc["epistemic_ladder"] = list(reversed(doc["epistemic_ladder"]))
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_schema_logical_contracts_missing_effect_outcome(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.DURABLE_EXECUTION_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["logical_contracts"] = [
                item
                for item in doc["x-aos-contract"]["logical_contracts"]
                if item != "EFFECT_OUTCOME"
            ]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_schema_logical_contracts_empty_list(tmp_root: Path) -> None:
            schema_path = tmp_root / "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json"
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["logical_contracts"] = []
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_schema_logical_contracts_unregistered_entry(tmp_root: Path) -> None:
            schema_path = tmp_root / "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json"
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["logical_contracts"].append("UNREGISTERED_CONTRACT")
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_schema_x_aos_substrate_drift(tmp_root: Path) -> None:
            schema_a = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc_a = json.loads(schema_a.read_text(encoding="utf-8"))
            doc_a["x-aos-contract"]["substrate"] = "NON-CANONICAL-SUBSTRATE"
            schema_a.write_text(json.dumps(doc_a, indent=2), encoding="utf-8")

            schema_b = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[1]
            doc_b = json.loads(schema_b.read_text(encoding="utf-8"))
            doc_b["x-aos-contract"].pop("substrate", None)
            schema_b.write_text(json.dumps(doc_b, indent=2), encoding="utf-8")

        def mutate_non_canonical_immutable_ref_key_and_target_mismatch(tmp_root: Path) -> None:
            # 1) Alias curto não canônico ("auth") com URI válida de AOS-AUTH-001.
            evidence_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            evidence_doc = json.loads(evidence_path.read_text(encoding="utf-8"))
            refs = evidence_doc["x-aos-contract"]["immutable_contract_refs"]
            auth_uri = refs.pop("AOS-AUTH-001")
            refs["auth"] = auth_uri
            evidence_path.write_text(json.dumps(evidence_doc, indent=2), encoding="utf-8")

            # 2) Chave canônica AOS-AUTH-001 apontando para o $id de AOS-RECOVERY-001.
            containment_path = tmp_root / "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json"
            containment_doc = json.loads(containment_path.read_text(encoding="utf-8"))
            containment_refs = containment_doc["x-aos-contract"]["immutable_contract_refs"]
            containment_refs["AOS-AUTH-001"] = containment_refs["AOS-RECOVERY-001"]
            containment_path.write_text(json.dumps(containment_doc, indent=2), encoding="utf-8")

        def mutate_b05_missing_required_artifact(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B05":
                    entry["required_artifacts"] = [
                        item
                        for item in entry["required_artifacts"]
                        if item != "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json"
                    ]
                    break
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_b02_missing_required_artifact(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B02":
                    entry["required_artifacts"] = [
                        item
                        for item in entry["required_artifacts"]
                        if item != "docs/contracts/AOS-AUTH-001.schema.json"
                    ]
                    break
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_b02_extra_and_b01_duplicate_required_artifact(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B01":
                    entry["required_artifacts"].append("docs/ARKHE-AGI-GO-V0.1-BASELINE.md")
                elif entry.get("id") == "AGI-GO-B02":
                    entry["required_artifacts"].append("docs/ARKHE-AGI-GO-V0.1-BASELINE.md")
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_b01_duplicate_and_extra_required_artifact(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B01":
                    entry["required_artifacts"].append("docs/ARKHE-AGI-GO-V0.1-BASELINE.md")
                    entry["required_artifacts"].append("docs/contracts/AOS-AUTH-001.schema.json")
                    break
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_b06_phase_gate_f0_and_b18_invalid(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            for entry in doc["blockers"]:
                if entry.get("id") == "AGI-GO-B06":
                    entry["phase_gate"] = "F0"
                elif entry.get("id") == "AGI-GO-B18":
                    entry["phase_gate"] = "F1"
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_invariant_and_threat_broken_traceability(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            doc["invariants"][0]["threat_ids"] = []
            doc["invariants"][1]["module_ids"].append("M99")
            doc["threats"][0]["invariant_ids"] = ["AGI-GO-I99"]
            doc["threats"][1]["expected_evidence_artifact"] = ""
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aaca_states_drift(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["aaca_epistemic_mapping"]["aaca_states"] = doc["x-aos-contract"][
                "aaca_epistemic_mapping"
            ]["aaca_states"][:-1]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aaca_correspondence_premature_homologation(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["aaca_epistemic_mapping"]["correspondence_table"][
                "EXPERIMENTALLY_VALIDATED"
            ] = ["TESTED_PASS", "HOMOLOGATED"]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aaca_correspondence_non_progressive_target(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["aaca_epistemic_mapping"]["correspondence_table"][
                "HYPOTHESIS"
            ] = ["NOT_STARTED", "BLOCKED"]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aaca_correspondence_missing_key(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            del doc["x-aos-contract"]["aaca_epistemic_mapping"]["correspondence_table"][
                "REPLICATED"
            ]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aaca_states_and_correspondence_table(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EVIDENCE_REPLAY_SCHEMA_REL
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            mapping = doc["x-aos-contract"]["aaca_epistemic_mapping"]
            mapping["aaca_states"] = mapping["aaca_states"][:-1]
            mapping["non_progressive_aaca_states"] = ["BLOCKED"]
            mapping["correspondence_table"]["SPECIFIED"] = ["HOMOLOGATED"]
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        cases = (
            (
                "epistemic_label_enum_drift",
                mutate_epistemic_label_enum,
                "EPISTEMIC_LADDER_PARITY_VIOLATION",
                "properties.epistemic_label.enum",
            ),
            (
                "epistemic_label_aaca_vocabulary_mix",
                mutate_epistemic_label_aaca_vocabulary_mix,
                "EPISTEMIC_LADDER_PARITY_VIOLATION",
                "properties.epistemic_label.enum",
            ),
            (
                "aaca_mapping_mutation",
                mutate_aaca_auto_homologation,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "auto_homologation_allowed",
            ),
            (
                "aaca_mapping_missing",
                mutate_missing_aaca_mapping,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "aaca_epistemic_mapping",
            ),
            (
                "unresolved_immutable_contract_ref",
                mutate_unresolved_immutable_ref,
                "IMMUTABLE_REF_UNRESOLVED",
                "immutable_contract_refs",
            ),
            (
                "matrix_semantic_inventory_emptied",
                mutate_matrix_semantic_inventory,
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                "epistemic_ladder",
            ),
            (
                "schema_logical_contracts_missing_effect_outcome",
                mutate_schema_logical_contracts_missing_effect_outcome,
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                "EFFECT_OUTCOME",
            ),
            (
                "schema_logical_contracts_empty_list",
                mutate_schema_logical_contracts_empty_list,
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                "logical_contracts",
            ),
            (
                "schema_logical_contracts_unregistered_entry",
                mutate_schema_logical_contracts_unregistered_entry,
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                "UNREGISTERED_CONTRACT",
            ),
            (
                "schema_x_aos_substrate_drift",
                mutate_schema_x_aos_substrate_drift,
                "SCHEMA_METADATA_MISMATCH",
                "x-aos-contract.substrate",
            ),
            (
                "non_canonical_immutable_ref_key_and_target_mismatch",
                mutate_non_canonical_immutable_ref_key_and_target_mismatch,
                "IMMUTABLE_REF_UNRESOLVED",
                "chave não canônica",
            ),
            (
                "b05_missing_required_artifact",
                mutate_b05_missing_required_artifact,
                "REQUIRED_ARTIFACT_MISSING",
                "AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
            ),
            (
                "b02_extra_and_b01_duplicate_required_artifact",
                mutate_b02_extra_and_b01_duplicate_required_artifact,
                "BLOCKER_INVENTORY_MISMATCH",
                "artefato duplicado em required_artifacts",
            ),
            (
                "aaca_states_drift",
                mutate_aaca_states_drift,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "aaca_states",
            ),
            (
                "aaca_correspondence_premature_homologation",
                mutate_aaca_correspondence_premature_homologation,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "proíbe auto-homologação",
            ),
            (
                "aaca_correspondence_non_progressive_target",
                mutate_aaca_correspondence_non_progressive_target,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "não-progressivo",
            ),
            (
                "aaca_correspondence_missing_key",
                mutate_aaca_correspondence_missing_key,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "correspondence_table",
            ),
            (
                "b02_missing_required_artifact",
                mutate_b02_missing_required_artifact,
                "REQUIRED_ARTIFACT_MISSING",
                "omitido(s) de required_artifacts",
            ),
            (
                "b01_duplicate_and_extra_required_artifact",
                mutate_b01_duplicate_and_extra_required_artifact,
                "BLOCKER_INVENTORY_MISMATCH",
                "artefato duplicado em required_artifacts",
            ),
            (
                "b06_phase_gate_f0_and_b18_invalid",
                mutate_b06_phase_gate_f0_and_b18_invalid,
                "BLOCKER_INVENTORY_MISMATCH",
                "phase_gate pós-F0 inválido",
            ),
            (
                "invariant_and_threat_broken_traceability",
                mutate_invariant_and_threat_broken_traceability,
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                "invariants[AGI-GO-I01].threat_ids",
            ),
            (
                "aaca_states_and_correspondence_table_drift",
                mutate_aaca_states_and_correspondence_table,
                "AACA_MAPPING_CONTRACT_VIOLATION",
                "proíbe auto-homologação",
            ),
        )

        for label, mutator, expected_code, expected_msg_fragment in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = self._stage_clean_workspace(tmp_dir)
                    mutator(tmp_root)
                    proc = _run_cli_optimized("--repo-root", str(tmp_root), "--json")
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    payload = json.loads(proc.stdout)
                    self.assertFalse(payload["passed"])
                    self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
                    codes = {v["code"] for v in payload["violations"]}
                    self.assertIn(expected_code, codes)
                    self.assertTrue(
                        any(expected_msg_fragment in v["message"] for v in payload["violations"]),
                        f"fragmento esperado {expected_msg_fragment!r} ausente em "
                        f"{payload['violations']!r}",
                    )

    def test_all_26_sha256_fields_reject_trailing_newline_under_draft202012_validator(
        self,
    ) -> None:
        validator_cls = verifier.Draft202012Validator
        self.assertIsNotNone(
            validator_cls,
            "jsonschema.Draft202012Validator é obrigatório para a guarda anti-regressão sha256",
        )
        valid_digest = "sha256:" + ("a" * 64)
        trailing_newline_digest = valid_digest + "\n"
        short_digest = "sha256:" + ("a" * 63)
        long_digest = "sha256:" + ("a" * 65)

        discovered: list[tuple[str, str, dict[str, object]]] = []

        def collect(node: object, schema_rel: str, path: str) -> None:
            if isinstance(node, dict):
                if node.get("pattern") == "^sha256:[0-9a-f]{64}$":
                    discovered.append((schema_rel, path, node))
                for key, sub in node.items():
                    collect(sub, schema_rel, f"{path}.{key}")
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    collect(item, schema_rel, f"{path}[{idx}]")

        for schema_rel in verifier.EXPECTED_AGI_GO_SCHEMAS:
            doc = json.loads((REPO_ROOT / schema_rel).read_text(encoding="utf-8"))
            collect(doc, schema_rel, "$")

        self.assertEqual(
            len(discovered),
            26,
            f"esperados exatamente 26 campos ^sha256:[0-9a-f]{{64}}$ nos 8 schemas AGI-GO, "
            f"encontrados {len(discovered)}",
        )

        for schema_rel, field_path, field_schema in discovered:
            with self.subTest(schema=schema_rel, field=field_path):
                self.assertEqual(
                    field_schema.get("minLength"),
                    71,
                    f"{schema_rel} ({field_path}): minLength deve ser 71",
                )
                self.assertEqual(
                    field_schema.get("maxLength"),
                    71,
                    f"{schema_rel} ({field_path}): maxLength deve ser 71",
                )
                validator = validator_cls(field_schema)
                self.assertTrue(
                    validator.is_valid(valid_digest),
                    f"{schema_rel} ({field_path}): digest canônico de 71 chars deve ser aceito",
                )
                self.assertFalse(
                    validator.is_valid(trailing_newline_digest),
                    f"{schema_rel} ({field_path}): digest com '\\n' final deve ser rejeitado",
                )
                self.assertFalse(
                    validator.is_valid(short_digest),
                    f"{schema_rel} ({field_path}): digest curto (70 chars) deve ser rejeitado",
                )
                self.assertFalse(
                    validator.is_valid(long_digest),
                    f"{schema_rel} ({field_path}): digest longo (72 chars) deve ser rejeitado",
                )

    def test_rejects_disallowed_line_breaks_in_schemas_matrix_and_keys(self) -> None:
        # 1. Verificação direta do helper recursivo `_find_disallowed_line_break_paths`.
        self.assertEqual(
            verifier._find_disallowed_line_break_paths(
                {
                    "previous_artifact_digest": "sha256:" + ("a" * 64),
                    "nested": [{"lineage_digest": "sha256:" + ("b" * 64)}],
                }
            ),
            [],
        )
        direct_hits = verifier._find_disallowed_line_break_paths(
            {
                "previous_artifact_digest": "sha256:" + ("a" * 64) + "\n",
                "nested": [{"lineage_digest": "sha256:" + ("b" * 64) + "\r\n"}],
                "bad\rkey": "value",
            }
        )
        self.assertIn("$.previous_artifact_digest", direct_hits)
        self.assertIn("$.nested[0].lineage_digest", direct_hits)
        self.assertIn("$.key['bad\\rkey']", direct_hits)

        # 2. Verificação CLI fail-closed sob `python3 -O` para schemas, matriz e refs AOS.
        def mutate_change_approval_value_lf(tmp_root: Path) -> None:
            schema_path = tmp_root / "docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json"
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["previous_artifact_digest"]["description"] += "\n"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_identity_lineage_value_crlf(tmp_root: Path) -> None:
            schema_path = tmp_root / "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json"
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["lineage_digest"]["description"] += "\r\n"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_matrix_key_lf(tmp_root: Path) -> None:
            matrix_path = tmp_root / verifier.ADVERSARIAL_MATRIX_REL
            doc = json.loads(matrix_path.read_text(encoding="utf-8"))
            doc["extra\nkey"] = "forbidden"
            matrix_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_aos_ref_schema_key_cr(tmp_root: Path) -> None:
            aos_path = tmp_root / "docs/contracts/AOS-AUTH-001.schema.json"
            doc = json.loads(aos_path.read_text(encoding="utf-8"))
            doc["bad\rkey"] = "forbidden"
            aos_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        cases = (
            ("change_approval_value_lf", mutate_change_approval_value_lf),
            ("identity_lineage_value_crlf", mutate_identity_lineage_value_crlf),
            ("matrix_key_lf", mutate_matrix_key_lf),
            ("aos_ref_schema_key_cr", mutate_aos_ref_schema_key_cr),
        )
        for label, mutator in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = self._stage_clean_workspace(tmp_dir)
                    mutator(tmp_root)
                    proc = _run_cli_optimized("--repo-root", str(tmp_root), "--json")
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    payload = json.loads(proc.stdout)
                    self.assertFalse(payload["passed"])
                    self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
                    codes = {v["code"] for v in payload["violations"]}
                    self.assertIn("SCHEMA_VALIDATION_FAILED", codes)
                    self.assertTrue(
                        any("quebra de linha" in v["message"] for v in payload["violations"]),
                        f"mensagem de quebra de linha ausente em {payload['violations']!r}",
                    )

    def test_rejects_schema_id_contract_id_and_sha256_length_bounds_via_cli(self) -> None:
        def mutate_schema_id(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["$id"] = "https://arkhe.computer/schemas/aos/v1/AGI-GO-TAMPERED-999.schema.json"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_contract_id(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["x-aos-contract"]["contract_id"] = "AGI-GO-TAMPERED-999"
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_sha256_remove_min_length(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["previous_artifact_digest"].pop("minLength", None)
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        def mutate_sha256_remove_max_length(tmp_root: Path) -> None:
            schema_path = tmp_root / verifier.EXPECTED_AGI_GO_SCHEMAS[0]
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            doc["properties"]["previous_artifact_digest"].pop("maxLength", None)
            schema_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        cases = (
            ("schema_id_mismatch", mutate_schema_id, "SCHEMA_METADATA_MISMATCH", "$id deve ser"),
            (
                "contract_id_mismatch",
                mutate_contract_id,
                "SCHEMA_METADATA_MISMATCH",
                "x-aos-contract.contract_id deve ser",
            ),
            (
                "sha256_missing_min_length",
                mutate_sha256_remove_min_length,
                "SCHEMA_VALIDATION_FAILED",
                "minLength == 71",
            ),
            (
                "sha256_missing_max_length",
                mutate_sha256_remove_max_length,
                "SCHEMA_VALIDATION_FAILED",
                "maxLength == 71",
            ),
        )
        for label, mutator, expected_code, expected_fragment in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = self._stage_clean_workspace(tmp_dir)
                    mutator(tmp_root)
                    proc = _run_cli_optimized("--repo-root", str(tmp_root), "--json")
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    payload = json.loads(proc.stdout)
                    self.assertFalse(payload["passed"])
                    self.assertEqual(payload["status"], "REJECTED_FAIL_CLOSED")
                    codes = {v["code"] for v in payload["violations"]}
                    self.assertIn(expected_code, codes)
                    self.assertTrue(
                        any(expected_fragment in v["message"] for v in payload["violations"]),
                        f"fragmento esperado {expected_fragment!r} ausente em "
                        f"{payload['violations']!r}",
                    )

    def test_contracts_guard_workflow_wires_verifier_and_unittest_suite(self) -> None:
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        for required_token in (
            "'scripts/verify_agi_go_f0_readiness.py'",
            "'tests/test_verify_agi_go_f0_readiness.py'",
            "python3 -O scripts/verify_agi_go_f0_readiness.py --self-test --json",
            "python3 -O scripts/verify_agi_go_f0_readiness.py --json",
            "python3 -O -m unittest tests/test_verify_agi_go_f0_readiness.py",
        ):
            self.assertIn(
                required_token,
                workflow,
                f"fiação obrigatória ausente em {WORKFLOW_PATH.as_posix()}: {required_token}",
            )


if __name__ == "__main__":
    unittest.main()
