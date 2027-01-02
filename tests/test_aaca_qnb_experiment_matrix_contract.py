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
import math
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MATRIX_REL_PATH = Path("docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json")
MATRIX_PATH = REPO_ROOT / MATRIX_REL_PATH
EVIDENCE_SCHEMA_REL_PATH = Path("docs/contracts/AACA-QNB-EVIDENCE-001.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_CONTRACT_ID = "AACA-QNB-EXPERIMENT-MATRIX-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.aaca.qnb_experiment_matrix.v0.1"
EXPECTED_DOMAIN_PROFILE_REF = "D02"
EXPECTED_PARENT_CONTRACT_ID = "AACA-QNB-EVIDENCE-001"
EXPECTED_EVIDENCE_SCHEMA_REF = (
    "https://arkhe.computer/schemas/aaca-qnb/v1/AACA-QNB-EVIDENCE-001.schema.json"
)
EXPECTED_PROVENANCE_SCHEMA_REF = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)

EXPECTED_NORMATIVE_STATE: dict[str, str] = {
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "SPECIFICATION": "NOT_FROZEN",
}
EXPECTED_SUBDOMAIN_COUNT = 8
EXPECTED_PROTOCOL_COUNT = 5
MIN_REPLICATION_LABS = 2

EXPECTED_SUBDOMAIN_IDS: tuple[str, ...] = tuple(f"QNB-{i:02d}" for i in range(1, 9))
EXPECTED_EXPERIMENT_IDS: tuple[str, ...] = tuple(f"QNB-BENCH-{i:02d}" for i in range(1, 9))
EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(1, 9))
EXPECTED_SUBDOMAIN_NAMES: dict[str, str] = {
    "QNB-01": "Myelin Electrodynamics",
    "QNB-02": "Microtubule Biophysics",
    "QNB-03": "Quantum Photonics",
    "QNB-04": "Radical Pair Dynamics",
    "QNB-05": "Quantum Coherence",
    "QNB-06": "Molecular Resonance",
    "QNB-07": "Neuronal Information Transfer",
    "QNB-08": "Cognitive Causality",
}
EXPECTED_INITIAL_EVIDENCE_LEVELS: dict[str, str] = {
    "E1": "NOT_TESTED",
    "E2": "NOT_PROPOSED",
    "E3": "NOT_PROPOSED",
}
EVIDENCE_AXIS_PROPERTY_BY_LEVEL: dict[str, str] = {
    "E1": "phenomenon_status",
    "E2": "mechanism_status",
    "E3": "cognitive_function_status",
}
EXPECTED_EVIDENCE_AXIS_ENUMS: dict[str, tuple[str, ...]] = {
    "E1": ("NOT_TESTED", "OBSERVED", "REPLICATED", "REFUTED", "INCONCLUSIVE"),
    "E2": (
        "NOT_PROPOSED",
        "PROPOSED",
        "MODEL_SUPPORTED",
        "EXPERIMENTALLY_SUPPORTED",
        "REPLICATED",
        "REFUTED",
    ),
    "E3": (
        "NOT_PROPOSED",
        "HYPOTHESIS",
        "CORRELATION_OBSERVED",
        "CAUSAL_CONTRIBUTION_SUPPORTED",
        "REPLICATED",
        "INDEPENDENTLY_REPRODUCED",
        "REFUTED",
    ),
}
EXPECTED_PROTOCOL_IDS: tuple[str, ...] = tuple(f"QNB-EXP-{i:02d}" for i in range(1, 6))
EXPECTED_PROTOCOL_KEYS: dict[str, str] = {
    "QNB-EXP-01": "myelin_photonic_cavity",
    "QNB-EXP-02": "myelin_photon_entanglement",
    "QNB-EXP-03": "microtubule_oscillations",
    "QNB-EXP-04": "tubulin_entanglement",
    "QNB-EXP-05": "memory_cognitive_integration",
}
REQUIRED_INVARIANTS: tuple[str, ...] = (
    "QNB-I03",
    "QNB-I04",
    "QNB-I05",
    "QNB-I06",
    "QNB-I07",
)
REQUIRED_EPISTEMIC_LOCKS: dict[str, str] = {
    "EXPERIMENTAL_PROTOCOLS": "NOT_ESTABLISHED",
    "INDEPENDENT_REPLICATION": "NOT_ESTABLISHED",
    "ARCHITECTURE_FREEZE": "NOT_AUTHORIZED",
}
REQUIRED_AACA_DOMAINS: tuple[str, ...] = ("D02", "D03", "D04", "D11")
EXPECTED_BOUNDARY_LOOPS: dict[str, str] = {
    "reality_compiler": "yCnepnbMC1c",
    "exp_qnp": "DSqVlhPf-uU",
    "computacao_quantica": "iY9itmBSEs0",
    "biomedical": "KznDTqcAhNc",
    "arkhe_qgen": "5AbRU8ztsm4",
    "biomedical_evidence": "KznDTqcAhNc",
    "experimental_quantum_nanophotonics": "DSqVlhPf-uU",
}
EXPECTED_NON_DUPLICATION_LOOPS: dict[str, str] = {
    "arkhe_qgen": "5AbRU8ztsm4",
    "biomedical_evidence": "KznDTqcAhNc",
    "experimental_quantum_nanophotonics": "DSqVlhPf-uU",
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
    """Lança erro fail-closed sem depender de `assert` (seguro sob `python3 -O`)."""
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


def _require_non_empty_str_list(value: Any, path: str) -> list[str]:
    if not isinstance(value, list) or not value:
        _fail(f"{path} deve ser uma lista não vazia de strings.")
    result: list[str] = []
    for idx, item in enumerate(value):
        result.append(_require_non_empty_str(item, f"{path}[{idx}]"))
    return result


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


def _require_min_int(value: Any, minimum: int, path: str) -> int:
    return _require_positive_int(value, path, minimum=minimum)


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


def _load_matrix(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    matrix, _ = _load_matrix_strict(repo_root)
    return matrix


def _validate_pt_br_text(text: str, path: str) -> None:
    lowered = text.lower()
    for term in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(term)}\b", lowered):
            _fail(f"{path} contém termo pt-PT proibido: {term!r}.")


def _extract_schema_enums(node: Any, key_name: str, found: list[list[Any]]) -> None:
    """Coleta recursivamente listas `enum` declaradas sob uma propriedade específica.

    Ignora sub-schemas condicionais (`if`, `then`, `else`) e metadados `x-arkhe-contract`
    para não confundir restrições condicionais em `allOf` com definições de propriedades.
    """
    if isinstance(node, dict):
        prop = node.get(key_name)
        if isinstance(prop, dict) and isinstance(prop.get("enum"), list):
            found.append(prop["enum"])
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _extract_schema_enums(value, key_name, found)
    elif isinstance(node, list):
        for item in node:
            _extract_schema_enums(item, key_name, found)


def validate_cross_adherence_with_evidence_schema(
    matrix: dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Valida aderência cruzada com `AOS-PROVENANCE-001.schema.json` e `AACA-QNB-EVIDENCE-001.schema.json`."""
    root = _require_dict(matrix, "$")

    if root.get("parent_evidence_contract_id") != EXPECTED_PARENT_CONTRACT_ID:
        _fail(
            f"parent_evidence_contract_id deve ser {EXPECTED_PARENT_CONTRACT_ID!r}; "
            f"obtido {root.get('parent_evidence_contract_id')!r}."
        )
    if root.get("parent_evidence_schema_rel_path") != EVIDENCE_SCHEMA_REL_PATH.as_posix():
        _fail(
            f"parent_evidence_schema_rel_path deve ser {EVIDENCE_SCHEMA_REL_PATH.as_posix()!r}; "
            f"obtido {root.get('parent_evidence_schema_rel_path')!r}."
        )

    refs = _require_dict(root.get("immutable_contract_refs"), "immutable_contract_refs")
    evidence_ref = _require_non_empty_str(
        refs.get("aaca_qnb_evidence_contract_id"),
        "immutable_contract_refs.aaca_qnb_evidence_contract_id",
    )
    if evidence_ref != EXPECTED_EVIDENCE_SCHEMA_REF:
        _fail(
            "immutable_contract_refs.aaca_qnb_evidence_contract_id deve ser "
            f"{EXPECTED_EVIDENCE_SCHEMA_REF!r}; obtido {evidence_ref!r}."
        )
    provenance_ref = _require_non_empty_str(
        refs.get("provenance_contract_id"),
        "immutable_contract_refs.provenance_contract_id",
    )
    if provenance_ref != EXPECTED_PROVENANCE_SCHEMA_REF:
        _fail(
            "immutable_contract_refs.provenance_contract_id deve ser "
            f"{EXPECTED_PROVENANCE_SCHEMA_REF!r}; obtido {provenance_ref!r}."
        )

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        _fail(f"schema de proveniência ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}.")
    provenance_schema = _require_dict(
        json.loads(provenance_path.read_text(encoding="utf-8")),
        "AOS-PROVENANCE-001.schema.json",
    )
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_REF:
        _fail(
            f"$id de AOS-PROVENANCE-001.schema.json divergente: {provenance_schema.get('$id')!r}."
        )

    evidence_schema_path = repo_root / EVIDENCE_SCHEMA_REL_PATH
    if not evidence_schema_path.is_file():
        _fail(
            "aderência cruzada violada: schema de evidência ausente em "
            f"{EVIDENCE_SCHEMA_REL_PATH.as_posix()}."
        )

    evidence_schema = _require_dict(
        json.loads(evidence_schema_path.read_text(encoding="utf-8")),
        "AACA-QNB-EVIDENCE-001.schema.json",
    )
    schema_id = evidence_schema.get("$id")
    if schema_id != evidence_ref:
        _fail(
            "aderência cruzada violada: $id de AACA-QNB-EVIDENCE-001.schema.json "
            f"({schema_id!r}) diverge de immutable_contract_refs ({evidence_ref!r})."
        )

    evidence_props = _require_dict(
        evidence_schema.get("properties"),
        "AACA-QNB-EVIDENCE-001.schema.json.properties",
    )
    evidence_required = _require_list(
        evidence_schema.get("required"),
        "AACA-QNB-EVIDENCE-001.schema.json.required",
    )
    if "subdomain_id" not in evidence_required:
        _fail(
            "aderência cruzada violada: AACA-QNB-EVIDENCE-001.schema.json deve exigir "
            "subdomain_id em required."
        )

    subdomain_enums: list[list[Any]] = []
    _extract_schema_enums(evidence_props, "subdomain_id", subdomain_enums)
    if len(subdomain_enums) < 1:
        _fail(
            "aderência cruzada violada (anti-vacuidade): nenhum enum encontrado para "
            "subdomain_id em AACA-QNB-EVIDENCE-001.schema.json."
        )
    for enum_values in subdomain_enums:
        if set(enum_values) != set(EXPECTED_SUBDOMAIN_IDS):
            _fail(
                "aderência cruzada violada: enum de subdomain_id em "
                f"AACA-QNB-EVIDENCE-001.schema.json ({enum_values!r}) diverge de "
                f"{list(EXPECTED_SUBDOMAIN_IDS)}."
            )

    baseline_policy = _require_dict(
        root.get("evidence_tier_baseline_policy"),
        "evidence_tier_baseline_policy",
    )
    initial_levels = _require_dict(
        baseline_policy.get("initial_levels"),
        "evidence_tier_baseline_policy.initial_levels",
    )

    for level_key, prop_name in EVIDENCE_AXIS_PROPERTY_BY_LEVEL.items():
        if level_key not in initial_levels:
            _fail(
                "aderência cruzada violada: nível inicial ausente em "
                f"evidence_tier_baseline_policy.initial_levels para {level_key!r}."
            )
        expected_initial = initial_levels[level_key]
        level_enums: list[list[Any]] = []
        _extract_schema_enums(evidence_props, prop_name, level_enums)
        if len(level_enums) < 1:
            _fail(
                "aderência cruzada violada (anti-vacuidade): nenhum enum encontrado para "
                f"{prop_name!r} ({level_key}) em AACA-QNB-EVIDENCE-001.schema.json."
            )
        for enum_values in level_enums:
            if expected_initial not in enum_values:
                _fail(
                    f"aderência cruzada violada: valor inicial {expected_initial!r} de "
                    f"{level_key} ({prop_name}) ausente no enum de "
                    "AACA-QNB-EVIDENCE-001.schema.json."
                )
            if tuple(enum_values) != EXPECTED_EVIDENCE_AXIS_ENUMS[level_key]:
                _fail(
                    f"aderência cruzada violada: enum de {prop_name!r} ({level_key}) em "
                    f"AACA-QNB-EVIDENCE-001.schema.json ({enum_values!r}) diverge do "
                    f"canônico {list(EXPECTED_EVIDENCE_AXIS_ENUMS[level_key])}."
                )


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
    matrix: dict[str, Any],
    *,
    raw_text: str | None = None,
    repo_root: Path = REPO_ROOT,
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
    if root.get("status") != "NORMATIVE_CLOSED_MATRIX":
        _fail(f"status deve ser 'NORMATIVE_CLOSED_MATRIX'; obtido {root.get('status')!r}.")
    if root.get("domain_profile_ref") != EXPECTED_DOMAIN_PROFILE_REF:
        _fail(f"domain_profile_ref deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

    validate_cross_adherence_with_evidence_schema(root, repo_root=repo_root)

    # Travas normativas na raiz
    normative_state = _require_dict(root.get("normative_state"), "$.normative_state")
    for key, expected_val in EXPECTED_NORMATIVE_STATE.items():
        if normative_state.get(key) != expected_val:
            _fail(
                f"$.normative_state.{key} deve ser {expected_val!r}; "
                f"obtido {normative_state.get(key)!r}."
            )

    # Travas epistêmicas na raiz
    locks = _require_dict(root.get("epistemic_locks"), "$.epistemic_locks")
    for lock_key, expected_val in REQUIRED_EPISTEMIC_LOCKS.items():
        if locks.get(lock_key) != expected_val:
            _fail(
                f"epistemic_locks.{lock_key} deve ser {expected_val!r}; "
                f"obtido {locks.get(lock_key)!r}."
            )
    _require_positive_int(
        locks.get("closed_experiment_count"), "$.epistemic_locks.closed_experiment_count", minimum=8
    )
    if locks.get("closed_experiment_count") != len(EXPECTED_EXPERIMENT_IDS):
        _fail("$.epistemic_locks.closed_experiment_count deve ser exatamente 8.")
    if locks.get("closed_subdomain_count") != EXPECTED_SUBDOMAIN_COUNT:
        _fail(f"epistemic_locks.closed_subdomain_count deve ser {EXPECTED_SUBDOMAIN_COUNT}.")
    if locks.get("closed_protocol_count") != EXPECTED_PROTOCOL_COUNT:
        _fail(f"epistemic_locks.closed_protocol_count deve ser {EXPECTED_PROTOCOL_COUNT}.")
    _require_min_int(
        locks.get("multi_lab_replication_min_labs"),
        MIN_REPLICATION_LABS,
        "epistemic_locks.multi_lab_replication_min_labs",
    )
    for false_lock in (
        "authority_eligible",
        "simulation_equals_hardware",
        "implicit_promotion_allowed",
        "classical_null_model_bypass_allowed",
        "coherence_implies_entanglement",
        "classical_correlation_implies_entanglement",
        "classical_correlation_equals_entanglement",
        "single_lab_claim_sufficient",
        "single_lab_replication_allowed",
        "agi_mandatory_dependency_allowed",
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

    # Política de linha de base E1/E2/E3
    baseline_policy = _require_dict(
        root.get("evidence_tier_baseline_policy"),
        "evidence_tier_baseline_policy",
    )
    initial_levels = _require_dict(
        baseline_policy.get("initial_levels"),
        "evidence_tier_baseline_policy.initial_levels",
    )
    if initial_levels != EXPECTED_INITIAL_EVIDENCE_LEVELS:
        _fail(
            "evidence_tier_baseline_policy.initial_levels deve ser "
            f"{EXPECTED_INITIAL_EVIDENCE_LEVELS!r}; obtido {initial_levels!r}."
        )
    _require_bool(
        baseline_policy.get("implicit_promotion_allowed"),
        False,
        "evidence_tier_baseline_policy.implicit_promotion_allowed",
    )

    # Invariantes QNB-I01..QNB-I08 e registro QNB-I03..QNB-I07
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

    inv_registry = _require_dict(root.get("invariants_registry"), "invariants_registry")
    if not set(REQUIRED_INVARIANTS).issubset(set(inv_registry.keys())):
        missing_inv = sorted(set(REQUIRED_INVARIANTS) - set(inv_registry.keys()))
        _fail(f"invariants_registry sem invariantes obrigatórios: {missing_inv}.")
    for inv_id in REQUIRED_INVARIANTS:
        _require_non_empty_str(inv_registry.get(inv_id), f"invariants_registry.{inv_id}")

    # Mapeamento de integração AACA (D02, D03, D04 sem dependência obrigatória da AGI, D11)
    aaca_map = _require_dict(root.get("aaca_integration_mapping"), "aaca_integration_mapping")
    if set(aaca_map.keys()) != set(REQUIRED_AACA_DOMAINS):
        _fail(
            "aaca_integration_mapping deve conter exatamente os domínios "
            f"{list(REQUIRED_AACA_DOMAINS)}; obtido {sorted(aaca_map.keys())}."
        )
    for dom_code in REQUIRED_AACA_DOMAINS:
        dom_node = _require_dict(aaca_map.get(dom_code), f"aaca_integration_mapping.{dom_code}")
        if dom_node.get("domain_code") != dom_code:
            _fail(f"aaca_integration_mapping.{dom_code}.domain_code deve ser {dom_code!r}.")
        _require_non_empty_str(
            dom_node.get("coupling_mode"),
            f"aaca_integration_mapping.{dom_code}.coupling_mode",
        )
        _require_bool(
            dom_node.get("mandatory_agi_dependency"),
            False,
            f"aaca_integration_mapping.{dom_code}.mandatory_agi_dependency",
        )
        _require_non_empty_str(
            dom_node.get("boundary_rule"),
            f"aaca_integration_mapping.{dom_code}.boundary_rule",
        )
    _require_bool(
        aaca_map["D04"].get("agi_core_depends_on_qnb"),
        False,
        "aaca_integration_mapping.D04.agi_core_depends_on_qnb",
    )

    # Fronteira de não-duplicação
    boundaries = _require_dict(root.get("boundary_non_duplication"), "$.boundary_non_duplication")
    if set(boundaries.keys()) != set(EXPECTED_BOUNDARY_LOOPS.keys()):
        _fail(
            "$.boundary_non_duplication deve conter exatamente "
            f"{sorted(EXPECTED_BOUNDARY_LOOPS.keys())}; obtido {sorted(boundaries.keys())}."
        )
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
        _require_non_empty_str(
            b_node.get("boundary_rule"),
            f"$.boundary_non_duplication.{boundary_key}.boundary_rule",
        )

    # Validação dos 8 subdomínios (QNB-01..QNB-08)
    subdomains = root.get("subdomains")
    if not isinstance(subdomains, list):
        _fail("subdomains deve ser uma lista JSON.")
    if len(subdomains) != EXPECTED_SUBDOMAIN_COUNT:
        _fail(
            f"subdomains deve conter exatamente {EXPECTED_SUBDOMAIN_COUNT} subdomínios; "
            f"obtido {len(subdomains)}."
        )

    seen_subdomains: set[str] = set()
    for idx, raw_sub in enumerate(subdomains):
        sub = _require_dict(raw_sub, f"subdomains[{idx}]")
        sub_id = _require_non_empty_str(sub.get("subdomain_id"), f"subdomains[{idx}].subdomain_id")
        if sub_id not in EXPECTED_SUBDOMAIN_NAMES:
            _fail(f"subdomains[{idx}].subdomain_id inválido: {sub_id!r}.")
        if sub_id in seen_subdomains:
            _fail(f"subdomain_id duplicado na matriz: {sub_id!r}.")
        seen_subdomains.add(sub_id)

        expected_name = EXPECTED_SUBDOMAIN_NAMES[sub_id]
        if sub.get("name") != expected_name:
            _fail(
                f"subdomains[{sub_id}].name deve ser {expected_name!r}; obtido {sub.get('name')!r}."
            )
        _require_non_empty_str(sub.get("title_pt_br"), f"subdomains[{sub_id}].title_pt_br")
        _require_non_empty_str(sub.get("scope_summary"), f"subdomains[{sub_id}].scope_summary")

        levels = _require_dict(sub.get("evidence_levels"), f"subdomains[{sub_id}].evidence_levels")
        if levels != EXPECTED_INITIAL_EVIDENCE_LEVELS:
            _fail(
                f"subdomains[{sub_id}].evidence_levels deve ser "
                f"{EXPECTED_INITIAL_EVIDENCE_LEVELS!r} (sem promoção implícita); "
                f"obtido {levels!r}."
            )
        _require_bool(
            sub.get("implicit_promotion_allowed"),
            False,
            f"subdomains[{sub_id}].implicit_promotion_allowed",
        )
        _require_bool(
            sub.get("promotion_blocked"),
            True,
            f"subdomains[{sub_id}].promotion_blocked",
        )
        _require_bool(
            sub.get("authority_eligible"),
            False,
            f"subdomains[{sub_id}].authority_eligible",
        )
        covered_by = _require_non_empty_str_list(
            sub.get("covered_by_protocols"),
            f"subdomains[{sub_id}].covered_by_protocols",
        )
        for proto_ref in covered_by:
            if proto_ref not in EXPECTED_PROTOCOL_KEYS:
                _fail(f"subdomains[{sub_id}].covered_by_protocols referencia {proto_ref!r}.")

    if seen_subdomains != set(EXPECTED_SUBDOMAIN_IDS):
        missing = sorted(set(EXPECTED_SUBDOMAIN_IDS) - seen_subdomains)
        _fail(f"subdomínios ausentes na matriz: {missing}.")

    # Validação dos 5 protocolos experimentais obrigatórios (QNB-EXP-01..QNB-EXP-05)
    protocols = root.get("experimental_protocols")
    if not isinstance(protocols, list):
        _fail("experimental_protocols deve ser uma lista JSON.")
    if len(protocols) != EXPECTED_PROTOCOL_COUNT:
        _fail(
            f"experimental_protocols deve conter exatamente {EXPECTED_PROTOCOL_COUNT} protocolos; "
            f"obtido {len(protocols)}."
        )

    seen_protocols: set[str] = set()
    covered_subdomains_by_protocols: set[str] = set()
    for idx, raw_proto in enumerate(protocols):
        proto = _require_dict(raw_proto, f"experimental_protocols[{idx}]")
        proto_id = _require_non_empty_str(
            proto.get("protocol_id"),
            f"experimental_protocols[{idx}].protocol_id",
        )
        if proto_id not in EXPECTED_PROTOCOL_KEYS:
            _fail(f"experimental_protocols[{idx}].protocol_id inválido: {proto_id!r}.")
        if proto_id in seen_protocols:
            _fail(f"protocol_id duplicado na matriz: {proto_id!r}.")
        seen_protocols.add(proto_id)

        expected_key = EXPECTED_PROTOCOL_KEYS[proto_id]
        if proto.get("protocol_key") != expected_key:
            _fail(
                f"experimental_protocols[{proto_id}].protocol_key deve ser {expected_key!r}; "
                f"obtido {proto.get('protocol_key')!r}."
            )
        _require_non_empty_str(proto.get("title"), f"experimental_protocols[{proto_id}].title")
        _require_non_empty_str(
            proto.get("modality"),
            f"experimental_protocols[{proto_id}].modality",
        )
        if proto.get("status") != "NOT_ESTABLISHED":
            _fail(
                f"experimental_protocols[{proto_id}].status deve ser 'NOT_ESTABLISHED'; "
                f"obtido {proto.get('status')!r}."
            )

        targets = _require_non_empty_str_list(
            proto.get("target_subdomains"),
            f"experimental_protocols[{proto_id}].target_subdomains",
        )
        for target_sub in targets:
            if target_sub not in EXPECTED_SUBDOMAIN_NAMES:
                _fail(
                    f"experimental_protocols[{proto_id}].target_subdomains inválido: {target_sub!r}."
                )
            covered_subdomains_by_protocols.add(target_sub)

        _require_non_empty_str_list(
            proto.get("classical_null_models_required"),
            f"experimental_protocols[{proto_id}].classical_null_models_required",
        )
        _require_non_empty_str_list(
            proto.get("forbidden_conflations"),
            f"experimental_protocols[{proto_id}].forbidden_conflations",
        )
        _require_non_empty_str_list(
            proto.get("physiological_controls"),
            f"experimental_protocols[{proto_id}].physiological_controls",
        )
        _require_non_empty_str_list(
            proto.get("causal_identification_requirements"),
            f"experimental_protocols[{proto_id}].causal_identification_requirements",
        )
        _require_min_int(
            proto.get("multi_lab_replication_min_labs"),
            MIN_REPLICATION_LABS,
            f"experimental_protocols[{proto_id}].multi_lab_replication_min_labs",
        )

        proto_locks = _require_dict(
            proto.get("epistemic_locks"),
            f"experimental_protocols[{proto_id}].epistemic_locks",
        )
        for lock_key, expected_val in REQUIRED_EPISTEMIC_LOCKS.items():
            if proto_locks.get(lock_key) != expected_val:
                _fail(
                    f"experimental_protocols[{proto_id}].epistemic_locks.{lock_key} deve ser "
                    f"{expected_val!r}; obtido {proto_locks.get(lock_key)!r}."
                )

        invs = _require_non_empty_str_list(
            proto.get("invariants_enforced"),
            f"experimental_protocols[{proto_id}].invariants_enforced",
        )
        if not set(REQUIRED_INVARIANTS).issubset(set(invs)):
            missing_invs = sorted(set(REQUIRED_INVARIANTS) - set(invs))
            _fail(f"experimental_protocols[{proto_id}].invariants_enforced sem {missing_invs}.")

    if seen_protocols != set(EXPECTED_PROTOCOL_IDS):
        missing_protos = sorted(set(EXPECTED_PROTOCOL_IDS) - seen_protocols)
        _fail(f"protocolos experimentais ausentes na matriz: {missing_protos}.")

    if covered_subdomains_by_protocols != set(EXPECTED_SUBDOMAIN_IDS):
        uncovered = sorted(set(EXPECTED_SUBDOMAIN_IDS) - covered_subdomains_by_protocols)
        _fail(f"subdomínios sem cobertura por nenhum protocolo experimental: {uncovered}.")

    # Validação dos 8 experimentos normativos D02 (QNB-BENCH-01..QNB-BENCH-08)
    experiments = _require_list(root.get("experiments"), "$.experiments")
    if len(experiments) != len(EXPECTED_EXPERIMENT_IDS):
        _fail(
            f"$.experiments deve conter exatamente {len(EXPECTED_EXPERIMENT_IDS)} entradas "
            f"(QNB-BENCH-01..QNB-BENCH-08); obtido {len(experiments)}."
        )

    seen_ids: list[str] = []
    seen_keys: set[str] = set()
    for idx, raw_exp in enumerate(experiments):
        exp_path = f"$.experiments[{idx}]"
        exp = _require_dict(raw_exp, exp_path)
        exp_id = _require_non_empty_str(exp.get("experiment_id"), f"{exp_path}.experiment_id")
        if exp_id in seen_ids:
            _fail(f"experiment_id duplicado: {exp_id!r}.")
        if exp_id in EXPECTED_SUBDOMAIN_NAMES:
            _fail(
                f"colisão semântica proibida: {exp_path}.experiment_id ({exp_id!r}) não pode "
                "reutilizar namespace de subdomains (QNB-01..QNB-08)."
            )
        seen_ids.append(exp_id)

        exp_subdomain_id = _require_non_empty_str(
            exp.get("subdomain_id"), f"{exp_path}.subdomain_id"
        )
        if exp_subdomain_id not in EXPECTED_SUBDOMAIN_NAMES:
            _fail(
                f"{exp_path}.subdomain_id inválido: {exp_subdomain_id!r}; esperado um de "
                f"{list(EXPECTED_SUBDOMAIN_IDS)}."
            )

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
