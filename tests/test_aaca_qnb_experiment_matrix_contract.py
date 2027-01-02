"""Suíte consumidora fail-closed para `AACA-QNB-EXPERIMENT-MATRIX-v0.1`.

Valida diretamente do disco (em modo somente leitura) a matriz experimental normativa
`docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`, cobrindo:
- Os 8 experimentos fechados `QNB-01..QNB-08`;
- As travas normativas `IMPLEMENTATION = NOT_APPLICABLE` e `SPECIFICATION = NOT_FROZEN`;
- Modelos nulos clássicos obrigatórios (`QNB-I03`);
- Critérios de não-equivalência a emaranhamento (`QNB-I04`);
- Envelope físico/estatístico `D02` (`QNB-I05`);
- Replicação multi-laboratório independente (`QNB-I07`);
- Fronteiras de não-duplicação (`yCnepnbMC1c`, `DSqVlhPf-uU`, `iY9itmBSEs0`, `KznDTqcAhNc`) e
  governança linguística `pt-BR` (`QNB-I08`).

Executa mutações adversariais que DEVEM falhar fechado (sem depender de `assert` nos validadores,
100% seguro sob `python -O`).
"""

from __future__ import annotations

import copy
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MATRIX_REL_PATH = Path("docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json")
MATRIX_PATH = REPO_ROOT / MATRIX_REL_PATH

EXPECTED_CONTRACT_ID = "AACA-QNB-EXPERIMENT-MATRIX-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.aaca.qnb_experiment_matrix.v0.1"
EXPECTED_DOMAIN_PROFILE_REF = "D02"
EXPECTED_NORMATIVE_STATE: dict[str, str] = {
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "SPECIFICATION": "NOT_FROZEN",
}
EXPECTED_EXPERIMENT_IDS: tuple[str, ...] = tuple(f"QNB-{i:02d}" for i in range(1, 9))
EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(1, 9))
EXPECTED_BOUNDARY_LOOPS: dict[str, str] = {
    "reality_compiler": "yCnepnbMC1c",
    "exp_qnp": "DSqVlhPf-uU",
    "computacao_quantica": "iY9itmBSEs0",
    "biomedical": "KznDTqcAhNc",
}
FORBIDDEN_PROMOTION_FLAGS: tuple[str, ...] = (
    "compiled_in_reality_ir",
    "authority_eligible",
    "entanglement_established",
    "production_promoted",
)
FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
)
ALLOWED_TARGET_EXTENSIONS: frozenset[str] = frozenset({"RealityIR.Physical", "RealityIR.Quantum"})


def _fail(message: str) -> None:
    """Lança erro fail-closed sem depender de `assert` (seguro sob `python -O`)."""
    raise ValueError(f"FAIL_CLOSED: {message}")


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{path} deve ser um objeto JSON.")
    return value


def _require_list(value: Any, path: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(f"{path} deve ser uma lista JSON.")
    return value


def _require_bool(value: Any, expected: bool, path: str) -> None:
    if not isinstance(value, bool) or value is not expected:
        _fail(f"{path} deve ser estritamente {expected!r}; obtido {value!r}.")


def _require_non_empty_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{path} deve ser uma string não vazia.")
    return value


def _require_finite_number(value: Any, path: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{path} deve ser numérico finito; obtido {value!r}.")
    num = float(value)
    if not math.isfinite(num):
        _fail(f"{path} deve ser finito; obtido {value!r}.")
    return num


def _require_positive_int(value: Any, path: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _fail(f"{path} deve ser inteiro >= {minimum}; obtido {value!r}.")
    return value


def _reject_non_finite_json_constant(token: str) -> Any:
    _fail(f"constante JSON não finita proibida: {token!r}.")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            _fail(f"chave JSON duplicada proibida: {key!r}.")
        result[key] = val
    return result


def _load_matrix_strict(repo_root: Path = REPO_ROOT) -> tuple[dict[str, Any], str]:
    path = repo_root / MATRIX_REL_PATH
    if not path.is_file():
        _fail(f"matriz ausente em {MATRIX_REL_PATH.as_posix()}.")
    raw_text = path.read_text(encoding="utf-8")
    parsed = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    return _require_dict(parsed, "$"), raw_text


def _validate_pt_br_text(text: str, path: str) -> None:
    lowered = text.lower()
    for term in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(term)}\b", lowered):
            _fail(f"{path} contém termo pt-PT proibido: {term!r}.")


def _validate_d02_profile(profile: Any, path: str) -> None:
    node = _require_dict(profile, path)
    if node.get("domain_code") != EXPECTED_DOMAIN_PROFILE_REF:
        _fail(f"{path}.domain_code deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

    t_min = _require_finite_number(node.get("temperature_min_k"), f"{path}.temperature_min_k")
    t_max = _require_finite_number(node.get("temperature_max_k"), f"{path}.temperature_max_k")
    if t_min <= 0.0 or t_max <= t_min:
        _fail(f"{path} exige 0 < temperature_min_k < temperature_max_k; obtido ({t_min}, {t_max}).")

    decoherence = _require_finite_number(
        node.get("expected_decoherence_max_s"), f"{path}.expected_decoherence_max_s"
    )
    if decoherence <= 0.0:
        _fail(f"{path}.expected_decoherence_max_s deve ser > 0.")

    obs_win = _require_finite_number(
        node.get("observation_window_min_s"), f"{path}.observation_window_min_s"
    )
    if obs_win <= 0.0:
        _fail(f"{path}.observation_window_min_s deve ser > 0.")

    min_snr = _require_finite_number(node.get("min_snr_db"), f"{path}.min_snr_db")
    if min_snr <= 0.0:
        _fail(f"{path}.min_snr_db deve ser > 0.")

    _require_positive_int(node.get("min_sample_size"), f"{path}.min_sample_size", minimum=30)

    alpha_max = _require_finite_number(node.get("alpha_max"), f"{path}.alpha_max")
    if not (0.0 < alpha_max <= 0.05):
        _fail(f"{path}.alpha_max deve estar em (0, 0.05]; obtido {alpha_max!r}.")

    power = _require_finite_number(
        node.get("min_statistical_power"), f"{path}.min_statistical_power"
    )
    if not (0.8 <= power < 1.0):
        _fail(f"{path}.min_statistical_power deve estar em [0.8, 1.0); obtido {power!r}.")

    _require_non_empty_str(node.get("primary_observable"), f"{path}.primary_observable")


def _validate_classical_null_models(models: Any, exp_id: str, path: str) -> None:
    items = _require_list(models, path)
    if not items:
        _fail(f"{path} deve declarar ao menos um modelo nulo clássico obrigatório (QNB-I03).")

    seen_ids: set[str] = set()
    for idx, raw_item in enumerate(items):
        item_path = f"{path}[{idx}]"
        item = _require_dict(raw_item, item_path)
        null_id = _require_non_empty_str(item.get("null_model_id"), f"{item_path}.null_model_id")
        if not null_id.startswith(f"{exp_id}-NULL-"):
            _fail(
                f"{item_path}.null_model_id deve iniciar com '{exp_id}-NULL-'; obtido {null_id!r}."
            )
        if null_id in seen_ids:
            _fail(f"{item_path}.null_model_id duplicado: {null_id!r}.")
        seen_ids.add(null_id)
        _require_non_empty_str(item.get("mechanism"), f"{item_path}.mechanism")
        _require_non_empty_str(
            item.get("falsification_criterion"), f"{item_path}.falsification_criterion"
        )
        _require_bool(item.get("mandatory"), True, f"{item_path}.mandatory")


def _validate_non_equivalence_to_entanglement(section: Any, path: str) -> None:
    node = _require_dict(section, path)
    _require_bool(
        node.get("coherence_implies_entanglement"),
        False,
        f"{path}.coherence_implies_entanglement",
    )
    _require_bool(
        node.get("classical_correlation_implies_entanglement"),
        False,
        f"{path}.classical_correlation_implies_entanglement",
    )
    _require_bool(
        node.get("entanglement_witness_required"),
        True,
        f"{path}.entanglement_witness_required",
    )
    signatures = _require_list(node.get("confounding_signatures"), f"{path}.confounding_signatures")
    if not signatures or any(not isinstance(s, str) or not s.strip() for s in signatures):
        _fail(f"{path}.confounding_signatures deve listar assinaturas confundidoras não vazias.")
    _require_non_empty_str(node.get("rationale"), f"{path}.rationale")


def _validate_multi_lab_replication(section: Any, path: str) -> None:
    node = _require_dict(section, path)
    _require_positive_int(
        node.get("min_independent_labs"), f"{path}.min_independent_labs", minimum=2
    )
    _require_bool(node.get("blinded_protocol_required"), True, f"{path}.blinded_protocol_required")
    _require_bool(node.get("preregistration_required"), True, f"{path}.preregistration_required")
    _require_bool(
        node.get("independent_analysis_pipeline_required"),
        True,
        f"{path}.independent_analysis_pipeline_required",
    )
    _require_bool(
        node.get("raw_data_open_audit_required"),
        True,
        f"{path}.raw_data_open_audit_required",
    )
    _require_bool(node.get("single_lab_sufficient"), False, f"{path}.single_lab_sufficient")


def validate_aaca_qnb_experiment_matrix(
    matrix: dict[str, Any], *, raw_text: str | None = None
) -> None:
    """Validador puro fail-closed para `AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`."""
    root = _require_dict(matrix, "$")

    if raw_text is not None:
        _validate_pt_br_text(raw_text, "$")
    else:
        _validate_pt_br_text(json.dumps(root, ensure_ascii=False), "$")

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id divergente: esperado {EXPECTED_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(f"schema_version divergente: esperado {EXPECTED_SCHEMA_VERSION!r}.")
    if root.get("domain_profile_ref") != EXPECTED_DOMAIN_PROFILE_REF:
        _fail(f"domain_profile_ref deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

    normative_state = _require_dict(root.get("normative_state"), "$.normative_state")
    for key, expected_val in EXPECTED_NORMATIVE_STATE.items():
        if normative_state.get(key) != expected_val:
            _fail(
                f"$.normative_state.{key} deve ser {expected_val!r}; "
                f"obtido {normative_state.get(key)!r}."
            )

    locks = _require_dict(root.get("epistemic_locks"), "$.epistemic_locks")
    _require_positive_int(
        locks.get("closed_experiment_count"), "$.epistemic_locks.closed_experiment_count", minimum=8
    )
    if locks.get("closed_experiment_count") != len(EXPECTED_EXPERIMENT_IDS):
        _fail("$.epistemic_locks.closed_experiment_count deve ser exatamente 8.")
    for false_lock in (
        "authority_eligible",
        "simulation_equals_hardware",
        "implicit_promotion_allowed",
        "classical_null_model_bypass_allowed",
        "coherence_implies_entanglement",
        "classical_correlation_implies_entanglement",
        "single_lab_claim_sufficient",
    ):
        _require_bool(locks.get(false_lock), False, f"$.epistemic_locks.{false_lock}")

    forbidden_flags = _require_list(
        locks.get("forbidden_promotion_flags"), "$.epistemic_locks.forbidden_promotion_flags"
    )
    if set(forbidden_flags) != set(FORBIDDEN_PROMOTION_FLAGS):
        _fail(
            f"$.epistemic_locks.forbidden_promotion_flags deve conter exatamente "
            f"{list(FORBIDDEN_PROMOTION_FLAGS)}; obtido {forbidden_flags!r}."
        )

    invariants = _require_dict(root.get("invariants"), "$.invariants")
    if set(invariants.keys()) != set(EXPECTED_INVARIANT_IDS):
        _fail(
            f"$.invariants deve cobrir exatamente {list(EXPECTED_INVARIANT_IDS)}; "
            f"obtido {sorted(invariants.keys())!r}."
        )
    for inv_id in EXPECTED_INVARIANT_IDS:
        inv_node = _require_dict(invariants.get(inv_id), f"$.invariants.{inv_id}")
        _require_non_empty_str(inv_node.get("title"), f"$.invariants.{inv_id}.title")
        _require_non_empty_str(inv_node.get("rule"), f"$.invariants.{inv_id}.rule")
        if inv_node.get("enforcement") != "FAIL_CLOSED":
            _fail(f"$.invariants.{inv_id}.enforcement deve ser 'FAIL_CLOSED'.")

    boundaries = _require_dict(root.get("boundary_non_duplication"), "$.boundary_non_duplication")
    for boundary_key, expected_loop_id in EXPECTED_BOUNDARY_LOOPS.items():
        b_node = _require_dict(
            boundaries.get(boundary_key), f"$.boundary_non_duplication.{boundary_key}"
        )
        if b_node.get("loop_id") != expected_loop_id:
            _fail(
                f"$.boundary_non_duplication.{boundary_key}.loop_id esperado="
                f"{expected_loop_id!r}, obtido={b_node.get('loop_id')!r}."
            )
        _require_bool(
            b_node.get("replaces_loop"),
            False,
            f"$.boundary_non_duplication.{boundary_key}.replaces_loop",
        )

    experiments = _require_list(root.get("experiments"), "$.experiments")
    if len(experiments) != len(EXPECTED_EXPERIMENT_IDS):
        _fail(
            f"$.experiments deve conter exatamente {len(EXPECTED_EXPERIMENT_IDS)} entradas "
            f"(QNB-01..QNB-08); obtido {len(experiments)}."
        )

    seen_ids: list[str] = []
    seen_keys: set[str] = set()
    for idx, raw_exp in enumerate(experiments):
        exp_path = f"$.experiments[{idx}]"
        exp = _require_dict(raw_exp, exp_path)
        exp_id = _require_non_empty_str(exp.get("experiment_id"), f"{exp_path}.experiment_id")
        if exp_id in seen_ids:
            _fail(f"experiment_id duplicado: {exp_id!r}.")
        seen_ids.append(exp_id)

        entry_key = _require_non_empty_str(exp.get("entry_key"), f"{exp_path}.entry_key")
        if entry_key in seen_keys:
            _fail(f"entry_key duplicado: {entry_key!r}.")
        seen_keys.add(entry_key)

        _require_non_empty_str(exp.get("title"), f"{exp_path}.title")
        _require_non_empty_str(exp.get("physical_domain"), f"{exp_path}.physical_domain")
        if exp.get("domain_profile_ref") != EXPECTED_DOMAIN_PROFILE_REF:
            _fail(f"{exp_path}.domain_profile_ref deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

        extensions = _require_list(
            exp.get("target_reality_extensions"), f"{exp_path}.target_reality_extensions"
        )
        if not extensions or not set(extensions).issubset(ALLOWED_TARGET_EXTENSIONS):
            _fail(
                f"{exp_path}.target_reality_extensions deve ser subconjunto não vazio de "
                f"{sorted(ALLOWED_TARGET_EXTENSIONS)}."
            )

        exp_locks = _require_dict(exp.get("epistemic_locks"), f"{exp_path}.epistemic_locks")
        for flag in FORBIDDEN_PROMOTION_FLAGS:
            _require_bool(exp_locks.get(flag), False, f"{exp_path}.epistemic_locks.{flag}")
        _require_bool(
            exp_locks.get("promotion_blocked"),
            True,
            f"{exp_path}.epistemic_locks.promotion_blocked",
        )

        _validate_d02_profile(
            exp.get("d02_physical_statistical_profile"),
            f"{exp_path}.d02_physical_statistical_profile",
        )
        _validate_classical_null_models(
            exp.get("classical_null_models"), exp_id, f"{exp_path}.classical_null_models"
        )
        _validate_non_equivalence_to_entanglement(
            exp.get("non_equivalence_to_entanglement"),
            f"{exp_path}.non_equivalence_to_entanglement",
        )
        _validate_multi_lab_replication(
            exp.get("multi_lab_replication"), f"{exp_path}.multi_lab_replication"
        )

        inv_refs = _require_list(exp.get("invariant_refs"), f"{exp_path}.invariant_refs")
        if set(inv_refs) != set(EXPECTED_INVARIANT_IDS):
            _fail(
                f"{exp_path}.invariant_refs deve referenciar exatamente QNB-I01..QNB-I08; "
                f"obtido {inv_refs!r}."
            )
        _require_non_empty_str(exp.get("epistemic_boundary"), f"{exp_path}.epistemic_boundary")

    if tuple(seen_ids) != EXPECTED_EXPERIMENT_IDS:
        _fail(
            f"$.experiments deve listar exatamente {list(EXPECTED_EXPERIMENT_IDS)} em ordem "
            f"canônica; obtido {seen_ids!r}."
        )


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
