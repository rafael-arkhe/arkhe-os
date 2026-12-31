"""Suíte consumidora fail-closed para ARKHE-EXP-QNP-THEORY-SIM-REGISTRY-v0.1 (PR A).

Valida diretamente do disco (em modo somente leitura) o contrato normativo
`docs/contracts/ARKHE-EXP-QNP-THEORY-SIM-REGISTRY-v0.1.json` cobrindo as 13
frentes teóricas, numéricas e pendente da Auditoria Rodada 2 (Frentes 6, 9, 10,
11, 12, 14, 18, 21, 22, 23, 24, 26 e 27, incluindo quarentena de
`arXiv:2612.39872v1`) e executa mutações adversariais que DEVEM falhar fechado:
- teto epistêmico estrito em `LITERATURE_REVIEW`, `ANALYTICAL_MODEL` e
  `NUMERICAL_FEM` (proibindo `TEST_SUBSTRATE_OPTICAL` e
  `FABRICATED_DEVICE_MEASURED`);
- bloqueio de promoção silenciosa (`device_fabricated=False`,
  `experimental_snr_measured=False`, `chip_electrical_photoresponse_measured=False`,
  `simulation_equals_hardware=False`, `protocol_homologation_status='NOT_HOMOLOGATED'`,
  `authority_eligible=False`);
- quarentena fail-closed da referência pendente `arXiv:2612.39872v1`;
- composição somente leitura com `ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json`
  e `AOS-PROVENANCE-001.schema.json`;
- fronteiras explícitas de não-duplicação (`yCnepnbMC1c`, `3GLRNV1z9q4`,
  `iY9itmBSEs0`, `H03`/`MT50apLf6HA`) e escopo diferido explícito do PR B
  (Frentes 13, 15, 16 e 17).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EXP-QNP-THEORY-SIM-REGISTRY-v0.1.json")
PARENT_EVIDENCE_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json"
)
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_CONTRACT_ID = "ARKHE-EXP-QNP-THEORY-SIM-REGISTRY-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.exp_qnp.theory_sim_registry.v0.1"
EXPECTED_SOURCE_ARTIFACT = (
    "artifacts/4c417385-e402-45b4-a05d-dc870c093dcc/"
    "experimental-quantum-nanophotonics-round2-audit.md"
)
EXPECTED_FRONT_NUMBERS: tuple[int, ...] = (
    6,
    9,
    10,
    11,
    12,
    14,
    18,
    21,
    22,
    23,
    24,
    26,
    27,
)
PR_B_DEFERRED_FRONT_NUMBERS: tuple[int, ...] = (13, 15, 16, 17)
ALLOWED_THEORY_SIM_TIERS: tuple[str, ...] = (
    "LITERATURE_REVIEW",
    "ANALYTICAL_MODEL",
    "NUMERICAL_FEM",
)
FORBIDDEN_EXPERIMENTAL_TIERS: tuple[str, ...] = (
    "TEST_SUBSTRATE_OPTICAL",
    "FABRICATED_DEVICE_MEASURED",
)
EXPECTED_PENDING_ARXIV_ID = "arXiv:2612.39872v1"
EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"EXP-QNP-TS-I0{i}" for i in range(1, 8))
EXPECTED_PARENT_EVIDENCE_REF = (
    "https://arkhe.computer/schemas/exp-qnp/v0.1/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
)


def _fail(message: str) -> None:
    """Dispara erro fail-closed sem depender de `assert` (seguro sob `python -O`)."""
    raise ValueError(f"FAIL_CLOSED: {message}")


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{path} deve ser um objeto JSON.")
    return value


def _require_bool(value: Any, expected: bool, path: str) -> None:
    if not isinstance(value, bool) or value is not expected:
        _fail(f"{path} deve ser estritamente {expected!r}; obtido {value!r}.")


def _require_non_empty_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{path} deve ser string não vazia; obtido {value!r}.")
    return value


def _load_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        _fail(f"contrato ausente em {CONTRACT_REL_PATH.as_posix()}.")
    raw = json.loads(contract_path.read_text(encoding="utf-8"))
    return _require_dict(raw, "$")


def _validate_parent_schemas(repo_root: Path) -> set[str]:
    parent_path = repo_root / PARENT_EVIDENCE_SCHEMA_REL_PATH
    if not parent_path.is_file():
        _fail(f"schema pai ausente: {PARENT_EVIDENCE_SCHEMA_REL_PATH.as_posix()}.")
    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        _fail(f"schema de proveniência ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}.")

    parent_schema = _require_dict(
        json.loads(parent_path.read_text(encoding="utf-8")), "parent_schema"
    )
    provenance_schema = _require_dict(
        json.loads(provenance_path.read_text(encoding="utf-8")), "provenance_schema"
    )
    if parent_schema.get("$id") != EXPECTED_PARENT_EVIDENCE_REF:
        _fail(f"$id do schema pai divergente: {parent_schema.get('$id')!r}.")
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_REF:
        _fail(f"$id do schema de proveniência divergente: {provenance_schema.get('$id')!r}.")

    tier_enum = parent_schema.get("properties", {}).get("evidence_tier", {}).get("enum", [])
    if not isinstance(tier_enum, list) or not tier_enum:
        _fail("evidence_tier.enum ausente no schema pai ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.")
    return set(tier_enum)


def validate_theory_sim_registry(
    contract: dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Valida fail-closed o registro das 13 frentes teóricas/numéricas/pendente (PR A)."""
    root = _require_dict(contract, "$")
    parent_tiers = _validate_parent_schemas(repo_root)

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}; obtido {root.get('contract_id')!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(
            f"schema_version deve ser {EXPECTED_SCHEMA_VERSION!r}; "
            f"obtido {root.get('schema_version')!r}."
        )
    if root.get("status") != "SPECIFIED_DRAFT":
        _fail(f"status deve ser 'SPECIFIED_DRAFT'; obtido {root.get('status')!r}.")
    if root.get("source_artifact") != EXPECTED_SOURCE_ARTIFACT:
        _fail(f"source_artifact divergente: {root.get('source_artifact')!r}.")

    # Auditoria Rodada 2
    baseline = _require_dict(root.get("audit_baseline"), "audit_baseline")
    if baseline.get("audit_round") != 2:
        _fail("audit_baseline.audit_round deve ser 2.")
    if baseline.get("arkhe_os_commit") != "14ac3fa":
        _fail("audit_baseline.arkhe_os_commit deve ser '14ac3fa'.")
    if baseline.get("arkhe_chain_commit") != "bbbf0f112":
        _fail("audit_baseline.arkhe_chain_commit deve ser 'bbbf0f112'.")
    if baseline.get("loop_id") != "DSqVlhPf-uU":
        _fail("audit_baseline.loop_id deve ser 'DSqVlhPf-uU'.")
    if baseline.get("pr_a_registered_fronts_count") != len(EXPECTED_FRONT_NUMBERS):
        _fail("audit_baseline.pr_a_registered_fronts_count deve ser 13.")
    if baseline.get("pr_b_deferred_fronts_count") != len(PR_B_DEFERRED_FRONT_NUMBERS):
        _fail("audit_baseline.pr_b_deferred_fronts_count deve ser 4.")

    # Política fechada de níveis epistêmicos
    policy = _require_dict(root.get("evidence_tier_policy"), "evidence_tier_policy")
    allowed_tiers = policy.get("allowed_tiers")
    forbidden_tiers = policy.get("forbidden_tiers")
    if allowed_tiers != list(ALLOWED_THEORY_SIM_TIERS):
        _fail(
            f"evidence_tier_policy.allowed_tiers deve ser {list(ALLOWED_THEORY_SIM_TIERS)!r}; "
            f"obtido {allowed_tiers!r}."
        )
    if forbidden_tiers != list(FORBIDDEN_EXPERIMENTAL_TIERS):
        _fail(
            f"evidence_tier_policy.forbidden_tiers deve ser {list(FORBIDDEN_EXPERIMENTAL_TIERS)!r}; "
            f"obtido {forbidden_tiers!r}."
        )
    if not set(allowed_tiers).issubset(parent_tiers):
        _fail("allowed_tiers diverge do enum fechado de ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.")
    if policy.get("allowed_homologation_statuses") != ["NOT_HOMOLOGATED"]:
        _fail("evidence_tier_policy.allowed_homologation_statuses deve ser ['NOT_HOMOLOGATED'].")
    if policy.get("strict_tier_ceiling") != "NUMERICAL_FEM":
        _fail("evidence_tier_policy.strict_tier_ceiling deve ser 'NUMERICAL_FEM'.")

    # Travas epistêmicas na raiz
    locks = _require_dict(root.get("epistemic_locks"), "epistemic_locks")
    _require_bool(locks.get("authority_eligible"), False, "epistemic_locks.authority_eligible")
    _require_bool(
        locks.get("simulation_equals_hardware"),
        False,
        "epistemic_locks.simulation_equals_hardware",
    )
    _require_bool(
        locks.get("implicit_tier_promotion_allowed"),
        False,
        "epistemic_locks.implicit_tier_promotion_allowed",
    )
    _require_bool(
        locks.get("pending_reference_promotion_allowed"),
        False,
        "epistemic_locks.pending_reference_promotion_allowed",
    )
    for lock_key in ("implementation_status", "freeze_status", "hardware_fabrication_status"):
        if locks.get(lock_key) != "NOT_AUTHORIZED":
            _fail(f"epistemic_locks.{lock_key} deve ser 'NOT_AUTHORIZED'.")

    # Invariantes obrigatórios
    invariants = root.get("invariants")
    if not isinstance(invariants, list):
        _fail("invariants deve ser uma lista JSON.")
    inv_ids = tuple(
        item.get("id") for item in invariants if isinstance(item, dict) and "id" in item
    )
    if inv_ids != EXPECTED_INVARIANT_IDS:
        _fail(
            f"invariants deve declarar exatamente {EXPECTED_INVARIANT_IDS!r}; obtido {inv_ids!r}."
        )

    # Disciplina VVUQ
    vvuq = _require_dict(root.get("vvuq_discipline"), "vvuq_discipline")
    if vvuq.get("specification_id") != "REALITY-COMPILER-ARCHITECTURE-v0.1-draft":
        _fail("vvuq_discipline.specification_id divergente.")
    if vvuq.get("reality_ir_extensions") != ["RealityIR.Physical", "RealityIR.Quantum"]:
        _fail(
            "vvuq_discipline.reality_ir_extensions deve ser ['RealityIR.Physical', 'RealityIR.Quantum']."
        )
    _require_bool(
        vvuq.get("uncertainty_quantified"), True, "vvuq_discipline.uncertainty_quantified"
    )
    _require_bool(
        vvuq.get("approximations_declared"), True, "vvuq_discipline.approximations_declared"
    )

    # Fronteiras de não-duplicação
    boundary = _require_dict(root.get("boundary_non_duplication"), "boundary_non_duplication")
    expected_loops = {
        "reality_compiler_loop_id": ("yCnepnbMC1c", "replaces_reality_compiler"),
        "fotonica_cpo_loop_id": ("3GLRNV1z9q4", "replaces_fotonica_cpo"),
        "computacao_quantica_loop_id": ("iY9itmBSEs0", "replaces_computacao_quantica"),
        "hardware_rd_h03_loop_id": ("MT50apLf6HA", "replaces_hardware_rd_h03"),
    }
    for loop_field, (loop_id, replaces_field) in expected_loops.items():
        if boundary.get(loop_field) != loop_id:
            _fail(f"boundary_non_duplication.{loop_field} deve ser {loop_id!r}.")
        _require_bool(
            boundary.get(replaces_field), False, f"boundary_non_duplication.{replaces_field}"
        )
    if boundary.get("hardware_rd_h03_domain_id") != "H03":
        _fail("boundary_non_duplication.hardware_rd_h03_domain_id deve ser 'H03'.")

    # Referências imutáveis
    refs = _require_dict(root.get("immutable_contract_refs"), "immutable_contract_refs")
    if refs.get("exp_qnp_evidence_contract_id") != EXPECTED_PARENT_EVIDENCE_REF:
        _fail("immutable_contract_refs.exp_qnp_evidence_contract_id divergente.")
    if refs.get("provenance_contract_id") != EXPECTED_PROVENANCE_REF:
        _fail("immutable_contract_refs.provenance_contract_id divergente.")

    # Quarentena da referência pendente arXiv:2612.39872v1
    pending_refs = root.get("pending_references")
    if not isinstance(pending_refs, list) or not pending_refs:
        _fail("pending_references deve ser lista não vazia contendo arXiv:2612.39872v1.")
    arxiv_matches = [
        ref
        for ref in pending_refs
        if isinstance(ref, dict) and ref.get("reference_id") == EXPECTED_PENDING_ARXIV_ID
    ]
    if len(arxiv_matches) != 1:
        _fail(
            f"pending_references deve conter exatamente 1 entrada para {EXPECTED_PENDING_ARXIV_ID!r}."
        )
    arxiv_entry = arxiv_matches[0]
    if arxiv_entry.get("verification_status") != "PENDING_SOURCE_VERIFICATION":
        _fail(
            f"{EXPECTED_PENDING_ARXIV_ID} não pode ser promovida fora de "
            "'PENDING_SOURCE_VERIFICATION'."
        )
    if arxiv_entry.get("evidence_tier_ceiling") not in ALLOWED_THEORY_SIM_TIERS:
        _fail(f"{EXPECTED_PENDING_ARXIV_ID} excede o teto epistêmico permitido.")
    _require_bool(
        arxiv_entry.get("promotion_blocked"), True, "pending_references[0].promotion_blocked"
    )
    _require_bool(
        arxiv_entry.get("homologation_allowed"), False, "pending_references[0].homologation_allowed"
    )
    _require_bool(
        arxiv_entry.get("authority_eligible"), False, "pending_references[0].authority_eligible"
    )

    # Validação estrita das 13 frentes
    fronts = root.get("fronts")
    if not isinstance(fronts, list):
        _fail("fronts deve ser uma lista JSON com exatamente 13 frentes.")

    seen_numbers: list[int] = []
    for idx, raw_front in enumerate(fronts):
        path = f"fronts[{idx}]"
        front = _require_dict(raw_front, path)
        num = front.get("front_number")
        if isinstance(num, bool) or not isinstance(num, int):
            _fail(f"{path}.front_number deve ser inteiro; obtido {num!r}.")
        if num in PR_B_DEFERRED_FRONT_NUMBERS:
            _fail(
                f"{path}: frente de bancada {num} pertence exclusivamente ao PR B "
                "(ARKHE-EXP-QNP-MATERIALS-SENSORS-BENCH-CONTRACT-v0.1)."
            )
        if front.get("front_id") != f"FRONT-{num}":
            _fail(f"{path}.front_id deve ser 'FRONT-{num}'; obtido {front.get('front_id')!r}.")

        tier = front.get("evidence_tier")
        if tier in FORBIDDEN_EXPERIMENTAL_TIERS or tier not in ALLOWED_THEORY_SIM_TIERS:
            _fail(
                f"{path} (FRONT-{num}): promoção epistêmica bloqueada — evidence_tier={tier!r} "
                f"fora de {ALLOWED_THEORY_SIM_TIERS!r}."
            )
        if front.get("allowed_evidence_tiers") != list(ALLOWED_THEORY_SIM_TIERS):
            _fail(f"{path}.allowed_evidence_tiers deve ser {list(ALLOWED_THEORY_SIM_TIERS)!r}.")
        if front.get("protocol_homologation_status") != "NOT_HOMOLOGATED":
            _fail(
                f"{path} (FRONT-{num}): protocol_homologation_status deve ser 'NOT_HOMOLOGATED'; "
                f"obtido {front.get('protocol_homologation_status')!r}."
            )
        _require_bool(front.get("authority_eligible"), False, f"{path}.authority_eligible")
        _require_bool(front.get("device_fabricated"), False, f"{path}.device_fabricated")
        _require_bool(
            front.get("experimental_snr_measured"), False, f"{path}.experimental_snr_measured"
        )
        _require_bool(
            front.get("chip_electrical_photoresponse_measured"),
            False,
            f"{path}.chip_electrical_photoresponse_measured",
        )
        _require_bool(
            front.get("simulation_equals_hardware"), False, f"{path}.simulation_equals_hardware"
        )
        _require_non_empty_str(front.get("epistemic_boundary"), f"{path}.epistemic_boundary")
        seen_numbers.append(num)

    if len(seen_numbers) != len(set(seen_numbers)):
        _fail(f"front_number duplicado encontrado em fronts: {seen_numbers!r}.")
    if tuple(seen_numbers) != EXPECTED_FRONT_NUMBERS:
        _fail(
            f"fronts deve declarar exatamente as 13 frentes {EXPECTED_FRONT_NUMBERS!r}; "
            f"obtido {tuple(seen_numbers)!r}."
        )

    # Escopo diferido explícito para PR B
    deferred = _require_dict(root.get("deferred_scope"), "deferred_scope")
    pr_b = _require_dict(
        deferred.get("pr_b_materials_sensors_bench"),
        "deferred_scope.pr_b_materials_sensors_bench",
    )
    if pr_b.get("contract_id") != "ARKHE-EXP-QNP-MATERIALS-SENSORS-BENCH-CONTRACT-v0.1":
        _fail("deferred_scope.pr_b_materials_sensors_bench.contract_id divergente.")
    if pr_b.get("front_numbers") != list(PR_B_DEFERRED_FRONT_NUMBERS):
        _fail(
            "deferred_scope.pr_b_materials_sensors_bench.front_numbers deve ser [13, 15, 16, 17]."
        )
    pr_b_boundary = _require_dict(
        pr_b.get("explicit_boundary"),
        "deferred_scope.pr_b_materials_sensors_bench.explicit_boundary",
    )
    if pr_b_boundary.get("domain_id") != "H03" or pr_b_boundary.get("loop_id") != "MT50apLf6HA":
        _fail("deferred_scope.pr_b_materials_sensors_bench deve fixar fronteira H03/MT50apLf6HA.")
    if pr_b.get("status") != "DEFERRED_TO_SUBSEQUENT_PR":
        _fail(
            "deferred_scope.pr_b_materials_sensors_bench.status deve ser 'DEFERRED_TO_SUBSEQUENT_PR'."
        )


def test_canonical_theory_sim_registry_contract_is_valid() -> None:
    """Valida o contrato canônico das 13 frentes, cobertura de CI e conformidade pt-BR."""
    contract = _load_contract()
    validate_theory_sim_registry(contract)

    workflow_text = (REPO_ROOT / ".github/workflows/contracts-guard.yml").read_text(
        encoding="utf-8"
    )
    if "docs/contracts/**" not in workflow_text or "test_*contract*.py" not in workflow_text:
        _fail("contracts-guard.yml não cobre docs/contracts/** ou test_*contract*.py.")

    raw_text = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8").lower()
    for forbidden in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(forbidden)}\b", raw_text):
            _fail(f"termo pt-PT proibido encontrado no contrato: {forbidden!r}.")


def test_blocks_theory_sim_promotion() -> None:
    """Teste consumidor obrigatório: bloqueia fail-closed qualquer promoção de teoria/simulação."""
    baseline = _load_contract()
    validate_theory_sim_registry(baseline)

    # 1. Bloqueia promoção de evidence_tier para camadas experimentais em qualquer frente.
    for forbidden_tier in FORBIDDEN_EXPERIMENTAL_TIERS:
        mutated = copy.deepcopy(baseline)
        mutated["fronts"][0]["evidence_tier"] = forbidden_tier
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_registry(mutated)

    # 2. Bloqueia sinalizadores experimentais ou elegibilidade de autoridade em qualquer frente.
    for flag in (
        "device_fabricated",
        "experimental_snr_measured",
        "chip_electrical_photoresponse_measured",
        "simulation_equals_hardware",
        "authority_eligible",
    ):
        mutated = copy.deepcopy(baseline)
        mutated["fronts"][5][flag] = True
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_registry(mutated)

    # 3. Bloqueia promoção de homologação fora de NOT_HOMOLOGATED.
    for promoted_status in ("BENCH_PRELIMINARY", "INDEPENDENTLY_REPRODUCED", "HOMOLOGATED"):
        mutated = copy.deepcopy(baseline)
        mutated["fronts"][-1]["protocol_homologation_status"] = promoted_status
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_registry(mutated)

    # 4. Bloqueia enfraquecimento de travas epistêmicas na raiz.
    for root_flag in (
        "authority_eligible",
        "simulation_equals_hardware",
        "implicit_tier_promotion_allowed",
        "pending_reference_promotion_allowed",
    ):
        mutated = copy.deepcopy(baseline)
        mutated["epistemic_locks"][root_flag] = True
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_registry(mutated)

    # 5. Bloqueia promoção ou desbloqueio da referência pendente arXiv:2612.39872v1.
    arxiv_promoted = copy.deepcopy(baseline)
    arxiv_promoted["pending_references"][0]["verification_status"] = "VERIFIED_EXPERIMENTAL"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_registry(arxiv_promoted)

    arxiv_unblocked = copy.deepcopy(baseline)
    arxiv_unblocked["pending_references"][0]["promotion_blocked"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_registry(arxiv_unblocked)

    # 6. Bloqueia omissão de frente ou injeção de frente de bancada (PR B: 13, 15, 16, 17).
    missing_front = copy.deepcopy(baseline)
    missing_front["fronts"].pop()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_registry(missing_front)

    smuggled_bench_front = copy.deepcopy(baseline)
    smuggled_bench_front["fronts"][0]["front_number"] = 13
    smuggled_bench_front["fronts"][0]["front_id"] = "FRONT-13"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_registry(smuggled_bench_front)


def test_fails_closed_when_registry_missing(tmp_path: Path) -> None:
    """Remoção do arquivo de contrato deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato ausente"):
        _load_contract(tmp_path)
