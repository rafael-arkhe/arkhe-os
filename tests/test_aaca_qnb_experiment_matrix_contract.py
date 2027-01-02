"""Suíte consumidora fail-closed para `AACA-QNB-EXPERIMENT-MATRIX-v0.1`.

Valida diretamente do disco (em modo somente leitura) a matriz experimental normativa fechada
`docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`, garantindo sob `python3 -O`:
- os 8 experimentos fechados `QNB-01..QNB-08` com envelope físico/estatístico `D02` (`QNB-I05`),
  modelos nulos clássicos (`QNB-I03`), não-equivalência a emaranhamento (`QNB-I04`), replicação
  multi-laboratório (`QNB-I07`) e travas normativas `IMPLEMENTATION = NOT_APPLICABLE` e
  `SPECIFICATION = NOT_FROZEN`;
- cardinalidade fechada dos 8 subdomínios (`QNB-01` Myelin Electrodynamics até
  `QNB-08` Cognitive Causality), cada um inicializado estritamente em
  `E1: NOT_TESTED`, `E2: NOT_PROPOSED` e `E3: NOT_PROPOSED` (sem promoção implícita);
- cardinalidade fechada dos 5 protocolos experimentais obrigatórios (`QNB-EXP-01..05`)
  com blocos obrigatórios `classical_null_models_required` (`QNB-I03`),
  `forbidden_conflations` (`QNB-I04`), `physiological_controls` (`QNB-I05`),
  `causal_identification_requirements` (`QNB-I06`), `multi_lab_replication_min_labs >= 2`
  (`QNB-I07`) e `epistemic_locks` (`EXPERIMENTAL_PROTOCOLS: NOT_ESTABLISHED`,
  `INDEPENDENT_REPLICATION: NOT_ESTABLISHED`, `ARCHITECTURE_FREEZE: NOT_AUTHORIZED`);
- mapeamento explícito de integração AACA (`D02`, `D03`, `D04` sem dependência
  obrigatória da AGI, `D11`) e fronteira de não-duplicação (`yCnepnbMC1c`, `DSqVlhPf-uU`,
  `iY9itmBSEs0`, `KznDTqcAhNc`, `5AbRU8ztsm4`);
- aderência cruzada com `AACA-QNB-EVIDENCE-001.schema.json` e `AOS-PROVENANCE-001.schema.json`;
- cobertura explícita no passo AACA-QNB em `.github/workflows/contracts-guard.yml`.

Executa mutações adversariais que DEVEM falhar fechado (sem depender de `assert` nos validadores,
100% seguro sob `python -O`).
"""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_aaca_qnb_contracts as verifier  # noqa: E402

MATRIX_REL_PATH = verifier.EXPERIMENT_MATRIX_REL
MATRIX_PATH = REPO_ROOT / MATRIX_REL_PATH
EVIDENCE_SCHEMA_REL_PATH = verifier.EVIDENCE_SCHEMA_REL
PROVENANCE_SCHEMA_REL_PATH = verifier.PROVENANCE_SCHEMA_REL
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")
VERIFIER_CLI_PATH = SCRIPTS_DIR / "verify_aaca_qnb_contracts.py"

EXPECTED_EVIDENCE_SCHEMA_REF = verifier.EXPECTED_EVIDENCE_SCHEMA_ID
EXPECTED_SUBDOMAIN_COUNT = verifier.EXPECTED_SUBDOMAIN_COUNT
EXPECTED_PROTOCOL_COUNT = verifier.EXPECTED_PROTOCOL_COUNT
EXPECTED_SUBDOMAIN_IDS = verifier.EXPECTED_SUBDOMAIN_IDS
EXPECTED_EXPERIMENT_IDS = verifier.EXPECTED_EXPERIMENT_IDS
EXPECTED_SUBDOMAIN_NAMES = verifier.EXPECTED_SUBDOMAIN_NAMES
EXPECTED_EVIDENCE_AXIS_ENUMS = verifier.EXPECTED_EVIDENCE_AXIS_ENUMS
EXPECTED_PROTOCOL_IDS = verifier.EXPECTED_PROTOCOL_IDS
EXPECTED_NON_DUPLICATION_LOOPS = verifier.EXPECTED_NON_DUPLICATION_LOOPS
FORBIDDEN_PT_PT_TERMS = verifier.FORBIDDEN_PT_PT_TERMS

_fail = verifier._fail
_load_matrix_strict = verifier.load_experiment_matrix_strict
validate_cross_adherence_with_evidence_schema = (
    verifier.validate_cross_adherence_with_evidence_schema
)
validate_aaca_qnb_experiment_matrix = verifier.validate_aaca_qnb_experiment_matrix


def _load_matrix(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    matrix, _ = _load_matrix_strict(repo_root)
    return matrix


def test_aaca_qnb_experiment_matrix_valid_on_disk() -> None:
    """A matriz normativa em disco satisfaz integralmente QNB-01..QNB-08 e QNB-I01..QNB-I08."""
    matrix, raw_text = _load_matrix_strict()
    validate_aaca_qnb_experiment_matrix(matrix, raw_text=raw_text)


def test_aaca_qnb_normative_state_locks_fail_closed() -> None:
    """Qualquer alteração em IMPLEMENTATION=NOT_APPLICABLE ou SPECIFICATION=NOT_FROZEN falha."""
    base, _ = _load_matrix_strict()

    for key, bad_val in (
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("IMPLEMENTATION", "IMPLEMENTED"),
        ("SPECIFICATION", "FROZEN"),
    ):
        mutated = copy.deepcopy(base)
        mutated["normative_state"][key] = bad_val
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(mutated)


def test_aaca_qnb_missing_experiment_fails_closed() -> None:
    """A remoção de qualquer experimento QNB-01..QNB-08 falha fechado."""
    base, _ = _load_matrix_strict()
    for idx in range(len(EXPECTED_EXPERIMENT_IDS)):
        mutated = copy.deepcopy(base)
        mutated["experiments"].pop(idx)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(mutated)


def test_aaca_qnb_i03_classical_null_models_fail_closed() -> None:
    """QNB-I03: omitir modelos nulos clássicos ou marcar mandatory=False falha fechado."""
    base, _ = _load_matrix_strict()

    empty_nulls = copy.deepcopy(base)
    empty_nulls["experiments"][0]["classical_null_models"] = []
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(empty_nulls)

    optional_null = copy.deepcopy(base)
    optional_null["experiments"][3]["classical_null_models"][0]["mandatory"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(optional_null)


def test_aaca_qnb_i04_non_equivalence_to_entanglement_fail_closed() -> None:
    """QNB-I04: equiparar coerência/correlação clássica a emaranhamento falha fechado."""
    base, _ = _load_matrix_strict()

    for field, bad_val in (
        ("coherence_implies_entanglement", True),
        ("classical_correlation_implies_entanglement", True),
        ("entanglement_witness_required", False),
    ):
        mutated = copy.deepcopy(base)
        mutated["experiments"][1]["non_equivalence_to_entanglement"][field] = bad_val
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(mutated)


def test_aaca_qnb_i07_multi_lab_replication_fail_closed() -> None:
    """QNB-I07: laboratório único ou remoção de cegamento/pré-registro falha fechado."""
    base, _ = _load_matrix_strict()

    single_lab = copy.deepcopy(base)
    single_lab["experiments"][4]["multi_lab_replication"]["min_independent_labs"] = 1
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(single_lab)

    sufficient_single = copy.deepcopy(base)
    sufficient_single["experiments"][4]["multi_lab_replication"]["single_lab_sufficient"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(sufficient_single)

    unblinded = copy.deepcopy(base)
    unblinded["experiments"][4]["multi_lab_replication"]["blinded_protocol_required"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(unblinded)


def test_aaca_qnb_d02_bounds_and_promotion_locks_fail_closed() -> None:
    """QNB-I05 e travas de promoção: rejeita D02 inválido, authority_eligible=True e pt-PT."""
    base, _ = _load_matrix_strict()

    bad_alpha = copy.deepcopy(base)
    bad_alpha["experiments"][2]["d02_physical_statistical_profile"]["alpha_max"] = 0.2
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(bad_alpha)

    bad_power = copy.deepcopy(base)
    bad_power["experiments"][2]["d02_physical_statistical_profile"]["min_statistical_power"] = 0.5
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(bad_power)

    promoted = copy.deepcopy(base)
    promoted["experiments"][5]["epistemic_locks"]["authority_eligible"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(promoted)

    pt_pt = copy.deepcopy(base)
    pt_pt["experiments"][0]["epistemic_boundary"] = "Este registo viola governança pt-BR."
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(pt_pt)


def test_canonical_aaca_qnb_experiment_matrix_is_valid() -> None:
    """Garante que a matriz normativa publicada em disco passa na validação fail-closed e pt-BR."""
    matrix = _load_matrix()
    validate_aaca_qnb_experiment_matrix(matrix)

    raw_text = MATRIX_PATH.read_text(encoding="utf-8").lower()
    for forbidden in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(forbidden)}\b", raw_text):
            _fail(f"termo pt-PT proibido encontrado na matriz: {forbidden!r}.")


def test_all_eight_qnb_subdomains_present(tmp_path: Path) -> None:
    """Guardrail mecânico: valida os 8 subdomínios QNB-01..QNB-08 e rejeita remoção ou promoção."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: matriz ausente"):
        _load_matrix(tmp_path)

    baseline = _load_matrix()
    validate_aaca_qnb_experiment_matrix(baseline)

    subdomain_ids = [item["subdomain_id"] for item in baseline["subdomains"]]
    if subdomain_ids != list(EXPECTED_SUBDOMAIN_IDS):
        _fail(
            f"subdomains deve listar exatamente {list(EXPECTED_SUBDOMAIN_IDS)}; "
            f"obtido {subdomain_ids!r}."
        )
    for item in baseline["subdomains"]:
        sub_id = item["subdomain_id"]
        expected_name = EXPECTED_SUBDOMAIN_NAMES[sub_id]
        if item["name"] != expected_name:
            _fail(f"{sub_id} deve corresponder a {expected_name!r}; obtido {item['name']!r}.")

    bad_exp_subdomain = copy.deepcopy(baseline)
    bad_exp_subdomain["experiments"][0]["subdomain_id"] = "QNB-99"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(bad_exp_subdomain)

    for idx in range(EXPECTED_SUBDOMAIN_COUNT):
        mutated = copy.deepcopy(baseline)
        mutated["subdomains"].pop(idx)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(mutated)

    for level_key, promoted_value in (
        ("E1", "PRELIMINARY"),
        ("E2", "INDEPENDENTLY_REPLICATED"),
        ("E3", "ESTABLISHED"),
    ):
        promoted = copy.deepcopy(baseline)
        promoted["subdomains"][0]["evidence_levels"][level_key] = promoted_value
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(promoted)

    implicit_promo = copy.deepcopy(baseline)
    implicit_promo["subdomains"][0]["implicit_promotion_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(implicit_promo)


def test_five_required_experimental_protocols_have_classical_nulls() -> None:
    """Guardrail mecânico: valida os 5 protocolos obrigatórios e exige nulos clássicos (QNB-I03)."""
    baseline = _load_matrix()
    validate_aaca_qnb_experiment_matrix(baseline)

    protocol_ids = [item["protocol_id"] for item in baseline["experimental_protocols"]]
    if protocol_ids != list(EXPECTED_PROTOCOL_IDS):
        _fail(
            f"experimental_protocols deve listar exatamente {list(EXPECTED_PROTOCOL_IDS)}; "
            f"obtido {protocol_ids!r}."
        )

    for idx in range(EXPECTED_PROTOCOL_COUNT):
        missing_proto = copy.deepcopy(baseline)
        missing_proto["experimental_protocols"].pop(idx)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(missing_proto)

    for idx in range(EXPECTED_PROTOCOL_COUNT):
        empty_nulls = copy.deepcopy(baseline)
        empty_nulls["experimental_protocols"][idx]["classical_null_models_required"] = []
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(empty_nulls)

        deleted_nulls = copy.deepcopy(baseline)
        del deleted_nulls["experimental_protocols"][idx]["classical_null_models_required"]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(deleted_nulls)


def test_multi_lab_replication_floor_enforced() -> None:
    """Guardrail mecânico: rejeita replicação mono-laboratório (< 2) na raiz e nos protocolos."""
    baseline = _load_matrix()
    validate_aaca_qnb_experiment_matrix(baseline)

    for invalid_labs in (1, 0, -1, True, False, "2"):
        root_mutated = copy.deepcopy(baseline)
        root_mutated["epistemic_locks"]["multi_lab_replication_min_labs"] = invalid_labs
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(root_mutated)

        for idx in range(EXPECTED_PROTOCOL_COUNT):
            proto_mutated = copy.deepcopy(baseline)
            proto_mutated["experimental_protocols"][idx]["multi_lab_replication_min_labs"] = (
                invalid_labs
            )
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                validate_aaca_qnb_experiment_matrix(proto_mutated)

    single_lab_allowed = copy.deepcopy(baseline)
    single_lab_allowed["epistemic_locks"]["single_lab_replication_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(single_lab_allowed)


def test_protocol_mandatory_blocks_and_epistemic_locks_fail_closed() -> None:
    """Rejeita remoção de QNB-I04/I05/I06 ou alteração de travas epistêmicas."""
    baseline = _load_matrix()
    validate_aaca_qnb_experiment_matrix(baseline)

    for mandatory_block in (
        "forbidden_conflations",
        "physiological_controls",
        "causal_identification_requirements",
    ):
        mutated = copy.deepcopy(baseline)
        mutated["experimental_protocols"][0][mandatory_block] = []
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(mutated)

    for lock_key, tampered_val in (
        ("EXPERIMENTAL_PROTOCOLS", "ESTABLISHED"),
        ("INDEPENDENT_REPLICATION", "ESTABLISHED"),
        ("ARCHITECTURE_FREEZE", "AUTHORIZED"),
    ):
        root_tampered = copy.deepcopy(baseline)
        root_tampered["epistemic_locks"][lock_key] = tampered_val
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(root_tampered)

        proto_tampered = copy.deepcopy(baseline)
        proto_tampered["experimental_protocols"][0]["epistemic_locks"][lock_key] = tampered_val
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(proto_tampered)


def test_aaca_integration_and_non_duplication_boundaries_enforced() -> None:
    """Valida integração AACA (D02, D03, D04 sem dependência AGI, D11) e fronteira de loops."""
    baseline = _load_matrix()
    validate_aaca_qnb_experiment_matrix(baseline)

    d04_agi_dep = copy.deepcopy(baseline)
    d04_agi_dep["aaca_integration_mapping"]["D04"]["mandatory_agi_dependency"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(d04_agi_dep)

    d04_core_dep = copy.deepcopy(baseline)
    d04_core_dep["aaca_integration_mapping"]["D04"]["agi_core_depends_on_qnb"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(d04_core_dep)

    missing_d11 = copy.deepcopy(baseline)
    del missing_d11["aaca_integration_mapping"]["D11"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aaca_qnb_experiment_matrix(missing_d11)

    for b_key in EXPECTED_NON_DUPLICATION_LOOPS:
        tampered_loop = copy.deepcopy(baseline)
        tampered_loop["boundary_non_duplication"][b_key]["loop_id"] = "tampered-loop"
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(tampered_loop)

        replaces_true = copy.deepcopy(baseline)
        replaces_true["boundary_non_duplication"][b_key]["replaces_loop"] = True
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_aaca_qnb_experiment_matrix(replaces_true)


def test_cross_adherence_with_aaca_qnb_evidence_schema(tmp_path: Path) -> None:
    """Valida aderência cruzada com AACA-QNB-EVIDENCE-001.schema.json (referência e schema)."""
    baseline = _load_matrix()
    validate_cross_adherence_with_evidence_schema(baseline, repo_root=REPO_ROOT)

    tampered_ref = copy.deepcopy(baseline)
    tampered_ref["immutable_contract_refs"]["aaca_qnb_evidence_contract_id"] = (
        "https://arkhe.computer/schemas/aaca-qnb/v1/WRONG.schema.json"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_cross_adherence_with_evidence_schema(tampered_ref, repo_root=REPO_ROOT)

    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    (contracts_dir / "AOS-PROVENANCE-001.schema.json").write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    # Anti-vacuidade: ausência do schema de evidência deve falhar fechado.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)

    matching_evidence_schema: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": EXPECTED_EVIDENCE_SCHEMA_REF,
        "type": "object",
        "required": [
            "subdomain_id",
            "phenomenon_status",
            "mechanism_status",
            "cognitive_function_status",
        ],
        "properties": {
            "subdomain_id": {"type": "string", "enum": list(EXPECTED_SUBDOMAIN_IDS)},
            "phenomenon_status": {
                "type": "string",
                "enum": list(EXPECTED_EVIDENCE_AXIS_ENUMS["E1"]),
            },
            "mechanism_status": {
                "type": "string",
                "enum": list(EXPECTED_EVIDENCE_AXIS_ENUMS["E2"]),
            },
            "cognitive_function_status": {
                "type": "string",
                "enum": list(EXPECTED_EVIDENCE_AXIS_ENUMS["E3"]),
            },
        },
    }
    evidence_file = contracts_dir / "AACA-QNB-EVIDENCE-001.schema.json"
    evidence_file.write_text(json.dumps(matching_evidence_schema), encoding="utf-8")
    validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)

    # Anti-vacuidade: qualquer chave de aderência ausente (0 enums) deve falhar fechado.
    for missing_key in (
        "subdomain_id",
        "phenomenon_status",
        "mechanism_status",
        "cognitive_function_status",
    ):
        vacuous_schema = copy.deepcopy(matching_evidence_schema)
        del vacuous_schema["properties"][missing_key]
        evidence_file.write_text(json.dumps(vacuous_schema), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)

    # Remoção de valor inicial obrigatório (NOT_TESTED / NOT_PROPOSED) deve falhar fechado.
    for axis_prop, initial_val in (
        ("phenomenon_status", "NOT_TESTED"),
        ("mechanism_status", "NOT_PROPOSED"),
        ("cognitive_function_status", "NOT_PROPOSED"),
    ):
        missing_initial = copy.deepcopy(matching_evidence_schema)
        missing_initial["properties"][axis_prop]["enum"] = [
            val for val in missing_initial["properties"][axis_prop]["enum"] if val != initial_val
        ]
        evidence_file.write_text(json.dumps(missing_initial), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)

    drifted_subdomains = copy.deepcopy(matching_evidence_schema)
    drifted_subdomains["properties"]["subdomain_id"]["enum"] = list(EXPECTED_SUBDOMAIN_IDS[:-1])
    evidence_file.write_text(json.dumps(drifted_subdomains), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)

    # Divergência nos enums E1/E2/E3 ou ausência de nível inicial deve falhar fechado.
    for axis_prop in ("phenomenon_status", "mechanism_status", "cognitive_function_status"):
        drifted_axis = copy.deepcopy(matching_evidence_schema)
        drifted_axis["properties"][axis_prop]["enum"] = ["DRIFTED_ONLY"]
        evidence_file.write_text(json.dumps(drifted_axis), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)

    drifted_id = copy.deepcopy(matching_evidence_schema)
    drifted_id["$id"] = "https://arkhe.computer/schemas/aaca-qnb/v1/DRIFTED.schema.json"
    evidence_file.write_text(json.dumps(drifted_id), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_cross_adherence_with_evidence_schema(baseline, repo_root=tmp_path)


def test_matrix_is_covered_by_contracts_guard_workflow() -> None:
    """Confirma que a matriz e esta suíte estão acopladas em contracts-guard.yml sob python3 -O."""
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    if not workflow_path.is_file():
        _fail(f"workflow ausente em {WORKFLOW_REL_PATH.as_posix()}.")
    workflow_text = workflow_path.read_text(encoding="utf-8")

    required_snippets = (
        "docs/contracts/**",
        "test_*contract*.py",
        "python3 -O -m pytest tests/test_aaca_qnb_experiment_matrix_contract.py",
    )
    for snippet in required_snippets:
        if snippet not in workflow_text:
            _fail(f"trecho obrigatório {snippet!r} ausente em {WORKFLOW_REL_PATH.as_posix()}.")


def test_cli_check_contracts_covers_experiment_matrix_and_fails_closed(tmp_path: Path) -> None:
    """Confirma que o CLI SSOT cobre a matriz em --check-contracts --json e falha fechado em mutação."""
    proc = subprocess.run(
        [sys.executable, "-O", str(VERIFIER_CLI_PATH), "--check-contracts", "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        _fail(f"CLI --check-contracts falhou (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}")
    report = json.loads(proc.stdout)
    artifact_paths = {item.get("path") for item in report.get("artifacts", [])}
    if MATRIX_REL_PATH.as_posix() not in artifact_paths:
        _fail(
            f"CLI --check-contracts --json não listou {MATRIX_REL_PATH.as_posix()} em artifacts: "
            f"{sorted(str(p) for p in artifact_paths)}"
        )
    matrix_check = report.get("checks_summary", {}).get("aaca_qnb_experiment_matrix", {})
    if matrix_check.get("passed") is not True or matrix_check.get("violation_count") != 0:
        _fail(f"checks_summary.aaca_qnb_experiment_matrix inesperado: {matrix_check!r}")

    # Repositório isolado com matriz adulterada deve falhar fechado no CLI.
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    for rel_path in (EVIDENCE_SCHEMA_REL_PATH, PROVENANCE_SCHEMA_REL_PATH):
        (tmp_path / rel_path).write_text(
            (REPO_ROOT / rel_path).read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    tampered_matrix = copy.deepcopy(_load_matrix())
    tampered_matrix["normative_state"]["SPECIFICATION"] = "FROZEN"
    (tmp_path / MATRIX_REL_PATH).write_text(
        json.dumps(tampered_matrix, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    bad_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_CLI_PATH),
            "--repo-root",
            str(tmp_path),
            "--check-contracts",
            "--json",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if bad_proc.returncode != 1:
        _fail(
            f"CLI deveria retornar exit 1 para matriz adulterada; obtido rc={bad_proc.returncode}."
        )
    bad_report = json.loads(bad_proc.stdout)
    if bad_report.get("status") != "FAIL_CLOSED" or bad_report.get("verdict") != "INDETERMINATE":
        _fail(f"relatório CLI inesperado para matriz adulterada: {bad_report!r}")
    if bad_report.get("checks_summary", {}).get("aaca_qnb_experiment_matrix", {}).get("passed"):
        _fail("checks_summary.aaca_qnb_experiment_matrix.passed deveria ser False.")
