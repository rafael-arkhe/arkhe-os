"""Suíte unitária e adversarial (fail-closed) para `scripts/verify_agi_go_f0_readiness.py`.

Compatível com `python3 -O -m unittest tests/test_verify_agi_go_f0_readiness.py`:
- valida o inventário fechado dos 8 schemas `docs/contracts/AGI-GO-*.schema.json`
  (Draft 2020-12 e uniformidade `x-aos-contract`);
- valida a paridade da trava epistêmica em `docs/ARKHE-AGI-GO-V0.1-BASELINE.md` e
  `docs/contracts/agi-go-adversarial-matrix-v0.1.json` + ausência de arquivos `.go`;
- valida o inventário e hashes `sha256:` dos `required_artifacts` de `AGI-GO-B01..B05`
  em `OPEN (BLOCKING)` com `evidence_status == "NOT_COLLECTED"`;
- valida determinismo JSON (`sort_keys=True`), contrato de revisão independente
  (`verifier_identity != executor_identity`, `D-004`/`AGI-GO-I09`), ausência de `assert`
  no verificador e fiação obrigatória em `.github/workflows/contracts-guard.yml`.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.assertGreaterEqual(summary["cases_total"], 8)
        self.assertEqual(summary["cases_passed"], summary["cases_total"])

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
