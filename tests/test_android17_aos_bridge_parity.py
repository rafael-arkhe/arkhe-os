"""Suíte consumidora fail-closed de paridade contratual Android 17 <-> Arkhe-OS.

Carrega diretamente do disco:
- `docs/contracts/AOS-AUTH-001.schema.json`
- `docs/contracts/AOS-EFFECT-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`
- `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`
- `docs/contracts/android17-aos-bridge-mapping-v0.1.json`

Verifica paridade estrita de todos os enums fechados, invariantes (`verifier_identity !=
executor_identity`, `AND-I07`, `C1–C11`, `F1–F7`) e transições proibidas sem alterar os
schemas canônicos de `dHi93Ie89Sc`.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
MAPPING_REL_PATH = Path("docs/contracts/android17-aos-bridge-mapping-v0.1.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")
EFFECT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-EFFECT-001.schema.json")
RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
PQC_POLICY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
ASFC_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
SPT_TXN_SCHEMA_REL_PATH = Path("docs/contracts/android17-spt-txn-issuance-v0.1.schema.json")

REQUIRED_P4_RUNTIME_STATES: tuple[str, ...] = (
    "CREATED",
    "VALIDATING",
    "DENIED",
    "AUTHORIZED",
    "REVOKED",
    "INTENT_DURABLE",
    "DISPATCHING",
    "DISPATCHED",
    "ACKNOWLEDGED",
    "OUTCOME_PENDING",
    "COMPLETED",
    "FAILED",
    "PARTIAL",
    "CANCELLED_BEFORE_DISPATCH",
    "UNCONFIRMED",
    "INDETERMINATE",
    "QUARANTINED",
)

EXPECTED_RECOVERY_STATE_COUNT = 13


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo contratual ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_canonical_schemas(
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Carrega os 3 schemas canônicos de dHi93Ie89Sc diretamente do disco."""
    auth_schema = _load_json(repo_root / AUTH_SCHEMA_REL_PATH)
    effect_schema = _load_json(repo_root / EFFECT_SCHEMA_REL_PATH)
    recovery_schema = _load_json(repo_root / RECOVERY_SCHEMA_REL_PATH)
    return auth_schema, effect_schema, recovery_schema


def load_bridge_mapping(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o mapeamento Android 17 <-> Arkhe-OS diretamente do disco."""
    return _load_json(repo_root / MAPPING_REL_PATH)


def load_pqc_transition_policy_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o schema canônico AOS-PQC-TRANSITION-POLICY-v0.1 diretamente do disco."""
    return _load_json(repo_root / PQC_POLICY_SCHEMA_REL_PATH)


def load_asfc_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o schema canônico ASFC-v0.1 (RA-01.2) diretamente do disco em modo somente leitura."""
    return _load_json(repo_root / ASFC_SCHEMA_REL_PATH)


def load_spt_txn_issuance_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o schema fechado android17-spt-txn-issuance-v0.1.schema.json diretamente do disco."""
    return _load_json(repo_root / SPT_TXN_SCHEMA_REL_PATH)


def _extract_auth_denial_reason_enum(auth_schema: dict[str, Any]) -> list[str]:
    for clause in auth_schema.get("allOf", []):
        if_decision = clause.get("if", {}).get("properties", {}).get("decision", {})
        if "enum" in if_decision:
            return list(if_decision["enum"])
    raise ValueError("FAIL_CLOSED: regra allOf de denial_reason não encontrada em AOS-AUTH-001")


def validate_auth_parity(mapping: dict[str, Any], auth_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre ActionGate P2 e AOS-AUTH-001.schema.json."""
    auth_section = mapping["p2_action_gate_to_aos_auth"]
    schema_decision_enum: list[str] = auth_schema["properties"]["decision"]["enum"]
    schema_denial_reason_enum = _extract_auth_denial_reason_enum(auth_schema)

    if auth_section["canonical_decision_enum"] != schema_decision_enum:
        raise ValueError(
            "FAIL_CLOSED: canonical_decision_enum diverge de AOS-AUTH-001.schema.json: "
            f"mapeamento={auth_section['canonical_decision_enum']!r}, "
            f"schema={schema_decision_enum!r}"
        )

    if auth_section["denial_reason_required_for"] != schema_denial_reason_enum:
        raise ValueError(
            "FAIL_CLOSED: denial_reason_required_for diverge de AOS-AUTH-001.schema.json: "
            f"mapeamento={auth_section['denial_reason_required_for']!r}, "
            f"schema={schema_denial_reason_enum!r}"
        )

    verdict_mappings = auth_section["verdict_mappings"]
    mapped_decisions = [item["aos_auth_decision"] for item in verdict_mappings]
    mapped_p2_verdicts = [item["android_p2_verdict"] for item in verdict_mappings]

    if mapped_decisions != schema_decision_enum:
        raise ValueError(
            "FAIL_CLOSED: verdict_mappings.aos_auth_decision não bate 1:1 com AOS-AUTH-001: "
            f"{mapped_decisions!r} != {schema_decision_enum!r}"
        )

    if mapped_p2_verdicts != schema_decision_enum:
        raise ValueError(
            "FAIL_CLOSED: android_p2_verdict deve adotar exatamente o enum fechado de "
            f"AOS-AUTH-001 (sem REQUIRE_HUMAN_APPROVAL): {mapped_p2_verdicts!r}"
        )

    if (
        "REQUIRE_HUMAN_APPROVAL" in mapped_p2_verdicts
        or "REQUIRE_HUMAN_APPROVAL" in mapped_decisions
    ):
        raise ValueError(
            "FAIL_CLOSED: alias legado REQUIRE_HUMAN_APPROVAL não pode aparecer como veredito canônico"
        )

    by_decision = {item["aos_auth_decision"]: item for item in verdict_mappings}

    rha = by_decision["REQUIRES_HUMAN_APPROVAL"]
    if rha.get("legacy_drifted_alias") != "REQUIRE_HUMAN_APPROVAL":
        raise ValueError(
            "FAIL_CLOSED: REQUIRES_HUMAN_APPROVAL deve registrar correção explícita de REQUIRE_HUMAN_APPROVAL"
        )
    if (
        not rha["fail_closed"]
        or rha["allows_dispatch"]
        or not rha["requires_human_approval_reference"]
    ):
        raise ValueError(
            "FAIL_CLOSED: REQUIRES_HUMAN_APPROVAL deve bloquear despacho até approval_reference"
        )

    policy_unavail = by_decision["POLICY_UNAVAILABLE"]
    if not policy_unavail["fail_closed"] or policy_unavail["allows_dispatch"]:
        raise ValueError(
            "FAIL_CLOSED: POLICY_UNAVAILABLE deve ser fail-closed obrigatório (allows_dispatch=False)"
        )

    indeterminate = by_decision["INDETERMINATE"]
    if not indeterminate["fail_closed"] or indeterminate["allows_dispatch"]:
        raise ValueError(
            "FAIL_CLOSED: INDETERMINATE deve ser fail-closed obrigatório (allows_dispatch=False)"
        )

    for decision in schema_denial_reason_enum:
        entry = by_decision[decision]
        if not entry["requires_denial_reason"] or entry["allows_dispatch"]:
            raise ValueError(
                f"FAIL_CLOSED: decisão {decision} deve exigir denial_reason e proibir despacho"
            )

    allow_entry = by_decision["ALLOW"]
    if allow_entry["requires_denial_reason"] or not allow_entry["allows_dispatch"]:
        raise ValueError("FAIL_CLOSED: ALLOW deve permitir despacho sem exigir denial_reason")


def validate_effect_parity(mapping: dict[str, Any], effect_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre Execution Runtime P4 e AOS-EFFECT-001.schema.json."""
    effect_section = mapping["p4_execution_runtime_to_aos_effect"]

    schema_effect_states: set[str] = set(effect_schema["$defs"]["EffectState"]["enum"])
    schema_outcome_states: list[str] = effect_schema["$defs"]["OutcomeState"]["enum"]
    schema_signed_states: list[str] = effect_schema["$defs"]["SignedOutcomeReport"]["properties"][
        "reported_state"
    ]["enum"]
    schema_terminal_states: list[str] = effect_schema["x-state-machine"]["terminal_states"]
    schema_revocation_alias: dict[str, str] = effect_schema["x-state-machine"][
        "revocation_state_alias"
    ]
    schema_verifier_rule: str = effect_schema["x-aos-contract"]["independent_verification_rule"]

    if effect_section["independent_verification_rule"] != schema_verifier_rule:
        raise ValueError(
            "FAIL_CLOSED: regra verifier_identity != executor_identity divergente de AOS-EFFECT-001"
        )

    if effect_section["terminal_states"] != schema_terminal_states:
        raise ValueError("FAIL_CLOSED: terminal_states diverge de AOS-EFFECT-001")

    if effect_section["outcome_states"] != schema_outcome_states:
        raise ValueError("FAIL_CLOSED: outcome_states diverge de AOS-EFFECT-001")

    if effect_section["signed_outcome_reported_states"] != schema_signed_states:
        raise ValueError("FAIL_CLOSED: signed_outcome_reported_states diverge de AOS-EFFECT-001")

    if effect_section["revocation_state_alias"] != schema_revocation_alias:
        raise ValueError("FAIL_CLOSED: revocation_state_alias diverge de AOS-EFFECT-001")

    if effect_section.get("silent_unconfirmed_to_completed_forbidden") is not True:
        raise ValueError(
            "FAIL_CLOSED: proibição de promoção silenciosa UNCONFIRMED -> COMPLETED deve ser True"
        )

    state_mappings = effect_section["state_mappings"]
    p4_states = [item["p4_runtime_state"] for item in state_mappings]
    if len(p4_states) != len(set(p4_states)):
        raise ValueError("FAIL_CLOSED: estados P4 duplicados em state_mappings")

    missing_p4 = set(REQUIRED_P4_RUNTIME_STATES) - set(p4_states)
    if missing_p4:
        raise ValueError(f"FAIL_CLOSED: estados P4 obrigatórios ausentes: {sorted(missing_p4)}")

    mapped_targets = {item["aos_effect_state"] for item in state_mappings}
    invalid_targets = mapped_targets - schema_effect_states
    if invalid_targets:
        raise ValueError(
            f"FAIL_CLOSED: estados destino fora de AOS-EFFECT-001#/$defs/EffectState: {sorted(invalid_targets)}"
        )

    uncovered_canonical = schema_effect_states - mapped_targets
    if uncovered_canonical:
        raise ValueError(
            f"FAIL_CLOSED: estados canônicos de AOS-EFFECT-001 sem cobertura P4: {sorted(uncovered_canonical)}"
        )

    by_p4 = {item["p4_runtime_state"]: item for item in state_mappings}
    if by_p4["CREATED"]["aos_effect_state"] != "REQUESTED":
        raise ValueError("FAIL_CLOSED: CREATED deve mapear para REQUESTED")
    if by_p4["INDETERMINATE"]["aos_effect_state"] != "UNCONFIRMED":
        raise ValueError(
            "FAIL_CLOSED: INDETERMINATE em P4 deve mapear fail-closed para UNCONFIRMED"
        )
    if by_p4["QUARANTINED"]["aos_effect_state"] != "CONTAINED":
        raise ValueError("FAIL_CLOSED: QUARANTINED em P4 deve mapear fail-closed para CONTAINED")
    if not by_p4["COMPLETED"]["requires_independent_verifier"]:
        raise ValueError("FAIL_CLOSED: COMPLETED deve exigir verificador independente")

    # Paridade estrita de x-aos-contract.forbidden_transitions
    schema_contract_forbidden = {
        (t["from"], t["to"], t["condition"])
        for t in effect_schema["x-aos-contract"]["forbidden_transitions"]
    }
    mapped_contract_forbidden = {
        (t["from"], t["to"], t["condition"])
        for t in effect_section["contract_forbidden_transitions"]
    }
    if mapped_contract_forbidden != schema_contract_forbidden:
        raise ValueError(
            "FAIL_CLOSED: contract_forbidden_transitions diverge de AOS-EFFECT-001: "
            f"faltando={sorted(schema_contract_forbidden - mapped_contract_forbidden)}, "
            f"extras={sorted(mapped_contract_forbidden - schema_contract_forbidden)}"
        )

    if (
        "UNCONFIRMED",
        "COMPLETED",
        "WITHOUT_NEW_INDEPENDENT_EVIDENCE",
    ) not in mapped_contract_forbidden:
        raise ValueError("FAIL_CLOSED: proibição UNCONFIRMED -> COMPLETED ausente")

    # Paridade estrita de x-state-machine.forbidden_transitions
    schema_sm_forbidden = {
        (t["from"], t["to"]) for t in effect_schema["x-state-machine"]["forbidden_transitions"]
    }
    mapped_sm_forbidden = {
        (t["from"], t["to"]) for t in effect_section["state_machine_forbidden_transitions"]
    }
    if mapped_sm_forbidden != schema_sm_forbidden:
        raise ValueError(
            "FAIL_CLOSED: state_machine_forbidden_transitions diverge de AOS-EFFECT-001: "
            f"faltando={sorted(schema_sm_forbidden - mapped_sm_forbidden)}, "
            f"extras={sorted(mapped_sm_forbidden - schema_sm_forbidden)}"
        )


def validate_recovery_parity(mapping: dict[str, Any], recovery_schema: dict[str, Any]) -> None:
    """Valida paridade estrita dos 13 estados de recuperação Android-Arkhe contra AOS-RECOVERY-001."""
    rec_section = mapping["android_arkhe_recovery_to_aos_recovery"]

    schema_c_criteria: list[str] = recovery_schema["$defs"]["CompletionCriterion"]["enum"]
    schema_f_criteria: list[str] = recovery_schema["$defs"]["FailureCriterion"]["enum"]
    schema_stages: list[str] = recovery_schema["$defs"]["RecoveryStage"]["enum"]
    schema_os_states: set[str] = set(recovery_schema["$defs"]["OsState"]["enum"])
    schema_decisions: set[str] = set(recovery_schema["$defs"]["ReconciliationDecision"]["enum"])
    schema_allowed_os: dict[str, list[str]] = recovery_schema["x-os-transition-matrix"][
        "allowed_transitions"
    ]
    schema_blind_retry_const: bool = recovery_schema["$defs"]["ReconciliationEntry"]["properties"][
        "blind_retry_attempted"
    ]["const"]

    # Validação AND-I07 (não-interferência na recuperação nativa Android)
    and_i07 = rec_section["android_native_recovery_non_interference"]
    if and_i07.get("invariant_id") != "AND-I07":
        raise ValueError(
            "FAIL_CLOSED: invariante AND-I07 ausente em android_native_recovery_non_interference"
        )
    if and_i07.get("interference_permitted") is not False:
        raise ValueError(
            "FAIL_CLOSED: AND-I07 proíbe qualquer interferência na recuperação nativa Android"
        )
    if not and_i07.get("protected_android_native_mechanisms"):
        raise ValueError(
            "FAIL_CLOSED: mecanismos nativos Android protegidos por AND-I07 devem ser listados"
        )

    if rec_section["completion_criteria"] != schema_c_criteria:
        raise ValueError("FAIL_CLOSED: completion_criteria diverge de C1–C11 em AOS-RECOVERY-001")
    if rec_section["failure_criteria"] != schema_f_criteria:
        raise ValueError("FAIL_CLOSED: failure_criteria diverge de F1–F7 em AOS-RECOVERY-001")
    if rec_section["recovery_stages"] != schema_stages:
        raise ValueError("FAIL_CLOSED: recovery_stages diverge de R0–R8 em AOS-RECOVERY-001")
    if rec_section["blind_retry_attempted_const"] is not schema_blind_retry_const:
        raise ValueError(
            "FAIL_CLOSED: blind_retry_attempted_const deve ser False conforme AOS-RECOVERY-001"
        )
    if rec_section.get("preserve_partial_distinct_from_failed") is not True:
        raise ValueError("FAIL_CLOSED: PARTIAL deve permanecer estritamente distinto de FAILED")

    # Regras C1–C11 e F1–F7
    comp_req = rec_section["completion_promotion_requirements"]
    if comp_req["required_criteria"] != schema_c_criteria:
        raise ValueError("FAIL_CLOSED: promoção COMPLETED exige todos os critérios C1–C11")
    if (
        comp_req["receiver_ack_only_must_be"] is not False
        or not comp_req["evidence_digest_required"]
    ):
        raise ValueError(
            "FAIL_CLOSED: promoção COMPLETED proíbe ACK isolado e exige evidence_digest"
        )

    fail_req = rec_section["failure_declaration_requirements"]
    if fail_req["required_criteria"] != schema_f_criteria:
        raise ValueError("FAIL_CLOSED: declaração FAILED exige todos os critérios F1–F7")
    if (
        fail_req["timeout_or_closed_socket_satisfies_f2_f3"] is not False
        or not fail_req["evidence_digest_required"]
    ):
        raise ValueError("FAIL_CLOSED: timeout/socket fechado nunca satisfaz F2–F3")

    # Verificação dos 13 estados de recuperação Android-Arkhe
    states = rec_section["recovery_states"]
    if rec_section.get("recovery_states_count") != EXPECTED_RECOVERY_STATE_COUNT:
        raise ValueError(
            f"FAIL_CLOSED: recovery_states_count deve ser {EXPECTED_RECOVERY_STATE_COUNT}"
        )
    if len(states) != EXPECTED_RECOVERY_STATE_COUNT:
        raise ValueError(
            f"FAIL_CLOSED: esperados exatamente {EXPECTED_RECOVERY_STATE_COUNT} estados de recuperação, "
            f"obtidos {len(states)}"
        )

    indices = [s["index"] for s in states]
    if indices != list(range(1, EXPECTED_RECOVERY_STATE_COUNT + 1)):
        raise ValueError(f"FAIL_CLOSED: índices de estados de recuperação inválidos: {indices!r}")

    names = [s["android_arkhe_state"] for s in states]
    if len(names) != len(set(names)):
        raise ValueError("FAIL_CLOSED: nomes de estados de recuperação duplicados")

    bound_c: set[str] = set()
    bound_f: set[str] = set()
    bound_stages: set[str] = set()
    bound_decisions: set[str] = set()

    for state in states:
        state_name = state["android_arkhe_state"]
        if state.get("android_native_recovery_interference") is not False:
            raise ValueError(
                f"FAIL_CLOSED: estado {state_name} viola AND-I07 (android_native_recovery_interference != False)"
            )

        invalid_os = set(state["aos_os_states"]) - schema_os_states
        if invalid_os or not state["aos_os_states"]:
            raise ValueError(
                f"FAIL_CLOSED: estado {state_name} possui aos_os_states inválidos: {sorted(invalid_os)}"
            )

        invalid_stages = set(state["aos_recovery_stages"]) - set(schema_stages)
        if invalid_stages:
            raise ValueError(
                f"FAIL_CLOSED: estado {state_name} possui estágios inválidos: {sorted(invalid_stages)}"
            )

        invalid_decisions = set(state["allowed_reconciliation_decisions"]) - schema_decisions
        if invalid_decisions:
            raise ValueError(
                f"FAIL_CLOSED: estado {state_name} possui decisões inválidas: {sorted(invalid_decisions)}"
            )

        invalid_c = set(state["completion_criteria_bound"]) - set(schema_c_criteria)
        if invalid_c:
            raise ValueError(
                f"FAIL_CLOSED: estado {state_name} possui critérios C inválidos: {sorted(invalid_c)}"
            )

        invalid_f = set(state["failure_criteria_bound"]) - set(schema_f_criteria)
        if invalid_f:
            raise ValueError(
                f"FAIL_CLOSED: estado {state_name} possui critérios F inválidos: {sorted(invalid_f)}"
            )

        bound_c.update(state["completion_criteria_bound"])
        bound_f.update(state["failure_criteria_bound"])
        bound_stages.update(state["aos_recovery_stages"])
        bound_decisions.update(state["allowed_reconciliation_decisions"])

    if bound_c != set(schema_c_criteria):
        raise ValueError(
            f"FAIL_CLOSED: critérios C1–C11 sem vínculo nos 13 estados: {sorted(set(schema_c_criteria) - bound_c)}"
        )
    if bound_f != set(schema_f_criteria):
        raise ValueError(
            f"FAIL_CLOSED: critérios F1–F7 sem vínculo nos 13 estados: {sorted(set(schema_f_criteria) - bound_f)}"
        )
    if bound_stages != set(schema_stages):
        raise ValueError(
            f"FAIL_CLOSED: estágios R0–R8 sem vínculo nos 13 estados: {sorted(set(schema_stages) - bound_stages)}"
        )
    if bound_decisions != schema_decisions:
        raise ValueError(
            f"FAIL_CLOSED: decisões de reconciliação sem vínculo: {sorted(schema_decisions - bound_decisions)}"
        )

    # Verifica que todas as transições proibidas do OS declaradas realmente são proibidas em §13.2
    forbidden_os = rec_section["forbidden_os_transitions"]
    if not forbidden_os:
        raise ValueError("FAIL_CLOSED: forbidden_os_transitions não pode estar vazio")

    for edge in forbidden_os:
        src = edge["from_state"]
        dst = edge["to_state"]
        if src not in schema_os_states or dst not in schema_os_states:
            raise ValueError(
                f"FAIL_CLOSED: transição proibida referencia estado OS inválido: {src} -> {dst}"
            )
        if dst in schema_allowed_os.get(src, []):
            raise ValueError(
                f"FAIL_CLOSED: transição {src} -> {dst} declarada proibida é permitida em AOS-RECOVERY-001"
            )


def validate_pqc_transition_policy_readonly_ref(
    mapping: dict[str, Any],
    pqc_policy_schema: dict[str, Any],
    spt_txn_schema: dict[str, Any] | None = None,
) -> None:
    """Valida a referência somente leitura a AOS-PQC-TRANSITION-POLICY-v0.1 e alinhamento com SPT-Txn."""
    sources = mapping.get("canonical_contract_sources", {})
    if sources.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError("FAIL_CLOSED: política de imutabilidade dos schemas canônicos ausente")

    schemas_map = sources.get("schemas")
    expected_schema_path = PQC_POLICY_SCHEMA_REL_PATH.as_posix()
    if (
        not isinstance(schemas_map, dict)
        or schemas_map.get("AOS-PQC-TRANSITION-POLICY-v0.1") != expected_schema_path
    ):
        raise ValueError(
            "FAIL_CLOSED: entrada AOS-PQC-TRANSITION-POLICY-v0.1 ausente ou divergente em "
            "canonical_contract_sources.schemas"
        )

    pqc_ref = mapping.get("aos_pqc_transition_policy_ref")
    if not isinstance(pqc_ref, dict):
        raise ValueError("FAIL_CLOSED: bloco aos_pqc_transition_policy_ref ausente no mapeamento")

    x_aos = pqc_policy_schema["x-aos-contract"]
    tp_props = pqc_policy_schema["properties"]["transition_policy"]["properties"]
    dep_props = tp_props["ed25519_deprecation_window"]["properties"]
    post_props = tp_props["post_cutoff_policy"]["properties"]

    if pqc_ref.get("target_contract") != x_aos["contract_id"]:
        raise ValueError(
            "FAIL_CLOSED: target_contract diverge de AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
        )
    if pqc_ref.get("target_schema_path") != expected_schema_path:
        raise ValueError(
            "FAIL_CLOSED: target_schema_path diverge de docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
        )
    if pqc_ref.get("access_mode") != "READ_ONLY":
        raise ValueError(
            "FAIL_CLOSED: referência a AOS-PQC-TRANSITION-POLICY-v0.1 deve declarar access_mode=READ_ONLY"
        )
    if pqc_ref.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError(
            "FAIL_CLOSED: mutation_policy em aos_pqc_transition_policy_ref deve ser READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"
        )
    if "spt_txn_schema_mutated" in pqc_ref:
        raise ValueError(
            "FAIL_CLOSED: campo contraditório spt_txn_schema_mutated não pode constar em "
            "aos_pqc_transition_policy_ref"
        )
    if pqc_ref.get("canonical_aos_pqc_schema_mutated") is not False:
        raise ValueError(
            "FAIL_CLOSED: canonical_aos_pqc_schema_mutated deve ser False "
            "(AOS-PQC-TRANSITION-POLICY-v0.1.schema.json de dHi93Ie89Sc não pode ser mutado)"
        )
    if pqc_ref.get("spt_txn_schema_pqc_ref_aligned") is not True:
        raise ValueError(
            "FAIL_CLOSED: spt_txn_schema_pqc_ref_aligned deve ser True "
            "(android17-spt-txn-issuance-v0.1.schema.json está alinhado à política PQC)"
        )
    semantics = pqc_ref.get("semantics")
    if not isinstance(semantics, str) or not semantics.strip():
        raise ValueError("FAIL_CLOSED: semantics ausente em aos_pqc_transition_policy_ref")
    if "sem mutar android17-spt-txn-issuance-v0.1.schema.json" in semantics:
        raise ValueError(
            "FAIL_CLOSED: texto obsoleto em semantics contradiz o alinhamento aditivo em "
            "android17-spt-txn-issuance-v0.1.schema.json"
        )
    if "android17-spt-txn-issuance-v0.1.schema.json" not in semantics:
        raise ValueError(
            "FAIL_CLOSED: semantics deve citar explicitamente o alinhamento em "
            "android17-spt-txn-issuance-v0.1.schema.json"
        )

    if (
        pqc_ref.get("cutoff_date") != x_aos["cutoff_date"]
        or pqc_ref.get("cutoff_date") != tp_props["cutoff_date"]["const"]
    ):
        raise ValueError(
            "FAIL_CLOSED: cutoff_date em aos_pqc_transition_policy_ref diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )
    if (
        pqc_ref.get("ed25519_deprecated_until") != x_aos["ed25519_deprecated_until"]
        or pqc_ref.get("ed25519_deprecated_until") != dep_props["deprecated_until"]["const"]
    ):
        raise ValueError(
            "FAIL_CLOSED: ed25519_deprecated_until diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )
    if (
        pqc_ref.get("ed25519_sign_disallowed_from") != x_aos["ed25519_sign_disallowed_from"]
        or pqc_ref.get("ed25519_sign_disallowed_from") != post_props["effective_from"]["const"]
    ):
        raise ValueError(
            "FAIL_CLOSED: ed25519_sign_disallowed_from diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )
    if (
        pqc_ref.get("ed25519_post_cutoff_verify_mode") != x_aos["ed25519_post_cutoff_verify_mode"]
        or pqc_ref.get("ed25519_post_cutoff_verify_mode")
        != post_props["ed25519_verify_mode"]["const"]
    ):
        raise ValueError(
            "FAIL_CLOSED: ed25519_post_cutoff_verify_mode diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )
    if (
        pqc_ref.get("ed25519_post_cutoff_verify_requirement")
        != x_aos["ed25519_post_cutoff_verify_requirement"]
        or pqc_ref.get("ed25519_post_cutoff_verify_requirement")
        != post_props["ed25519_verify_requires"]["const"]
    ):
        raise ValueError(
            "FAIL_CLOSED: ed25519_post_cutoff_verify_requirement diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )
    if (
        pqc_ref.get("isolated_ed25519_post_cutoff_action")
        != post_props["isolated_ed25519_post_cutoff_action"]["const"]
    ):
        raise ValueError(
            "FAIL_CLOSED: isolated_ed25519_post_cutoff_action diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )
    if pqc_ref.get("target_profiles") != x_aos["target_profiles"]:
        raise ValueError("FAIL_CLOSED: target_profiles diverge de AOS-PQC-TRANSITION-POLICY-v0.1")
    if pqc_ref.get("c14n_target_profile_ids") != x_aos["c14n_target_profile_ids"]:
        raise ValueError(
            "FAIL_CLOSED: c14n_target_profile_ids diverge de AOS-PQC-TRANSITION-POLICY-v0.1"
        )

    if spt_txn_schema is not None:
        spt_pqc = spt_txn_schema.get("x-arkhe-contract", {}).get("pqc_transition_policy")
        if not isinstance(spt_pqc, dict):
            raise ValueError(
                "FAIL_CLOSED: x-arkhe-contract.pqc_transition_policy ausente em "
                "android17-spt-txn-issuance-v0.1.schema.json"
            )
        if spt_pqc.get("policy_id") != pqc_ref.get("target_contract"):
            raise ValueError(
                "FAIL_CLOSED: policy_id em android17-spt-txn-issuance-v0.1.schema.json "
                "diverge de target_contract no bridge mapping"
            )
        if spt_pqc.get("schema_path") != pqc_ref.get("target_schema_path"):
            raise ValueError(
                "FAIL_CLOSED: schema_path em android17-spt-txn-issuance-v0.1.schema.json "
                "diverge de target_schema_path no bridge mapping"
            )
        if spt_pqc.get("consumption_mode") != "READ_ONLY_NO_MUTATION":
            raise ValueError(
                "FAIL_CLOSED: consumption_mode em android17-spt-txn-issuance-v0.1.schema.json "
                "deve ser READ_ONLY_NO_MUTATION"
            )
        for field_name in (
            "cutoff_date",
            "ed25519_deprecated_until",
            "ed25519_sign_disallowed_from",
            "ed25519_post_cutoff_verify_mode",
            "ed25519_post_cutoff_verify_requirement",
            "target_profiles",
            "c14n_target_profile_ids",
        ):
            if spt_pqc.get(field_name) != pqc_ref.get(field_name):
                raise ValueError(
                    f"FAIL_CLOSED: campo {field_name!r} em android17-spt-txn-issuance-v0.1.schema.json "
                    "diverge de aos_pqc_transition_policy_ref no bridge mapping"
                )


def validate_asfc_serialization_fencing_readonly_ref(
    mapping: dict[str, Any],
    asfc_schema: dict[str, Any],
) -> None:
    """Valida a referência SSOT somente leitura a ASFC-v0.1 (RA-01.2) na ponte AOS."""
    sources = mapping.get("canonical_contract_sources", {})
    if sources.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError("FAIL_CLOSED: política de imutabilidade dos schemas canônicos ausente")

    schemas_map = sources.get("schemas")
    expected_schema_path = ASFC_SCHEMA_REL_PATH.as_posix()
    if not isinstance(schemas_map, dict) or schemas_map.get("ASFC-v0.1") != expected_schema_path:
        raise ValueError(
            "FAIL_CLOSED: entrada ASFC-v0.1 ausente ou divergente em "
            "canonical_contract_sources.schemas"
        )

    if "asfc_v01_ref" in mapping:
        raise ValueError(
            "FAIL_CLOSED: chave duplicada asfc_v01_ref proibida; "
            "referência SSOT ASFC-v0.1 deve residir apenas em aos_asfc_serialization_fencing_ref"
        )

    asfc_ref = mapping.get("aos_asfc_serialization_fencing_ref")
    if not isinstance(asfc_ref, dict):
        raise ValueError(
            "FAIL_CLOSED: bloco aos_asfc_serialization_fencing_ref ausente no mapeamento"
        )

    x_arkhe = asfc_schema["x-arkhe-contract"]
    trace_matrix = x_arkhe["ra_01_2_traceability_matrix"]
    if asfc_ref.get("target_contract") != x_arkhe["contract_id"]:
        raise ValueError(
            "FAIL_CLOSED: target_contract em aos_asfc_serialization_fencing_ref diverge de ASFC-v0.1"
        )
    if asfc_ref.get("short_id") != x_arkhe["short_id"]:
        raise ValueError("FAIL_CLOSED: short_id em aos_asfc_serialization_fencing_ref diverge")
    if asfc_ref.get("delta_id") != x_arkhe["delta_id"]:
        raise ValueError("FAIL_CLOSED: delta_id em aos_asfc_serialization_fencing_ref diverge")
    if asfc_ref.get("target_schema_path") != expected_schema_path:
        raise ValueError(
            "FAIL_CLOSED: target_schema_path em aos_asfc_serialization_fencing_ref diverge"
        )
    if asfc_ref.get("target_schema_id") != asfc_schema.get("$id"):
        raise ValueError(
            "FAIL_CLOSED: target_schema_id em aos_asfc_serialization_fencing_ref diverge de $id de ASFC-v0.1"
        )
    if asfc_ref.get("access_mode") != "READ_ONLY":
        raise ValueError("FAIL_CLOSED: referência a ASFC-v0.1 deve declarar access_mode=READ_ONLY")
    if asfc_ref.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError(
            "FAIL_CLOSED: mutation_policy em aos_asfc_serialization_fencing_ref deve ser "
            "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"
        )
    if asfc_ref.get("canonical_asfc_schema_mutated") is not False:
        raise ValueError(
            "FAIL_CLOSED: canonical_asfc_schema_mutated deve ser False "
            "(ASFC-v0.1 de dHi93Ie89Sc não pode ser mutado)"
        )
    if (
        asfc_ref.get("gate_g0_mutation_allowed") is not False
        or asfc_ref.get("gate_g0_mutation_allowed") != trace_matrix["gate_g0_mutation_allowed"]
    ):
        raise ValueError(
            "FAIL_CLOSED: gate_g0_mutation_allowed em aos_asfc_serialization_fencing_ref "
            "deve permanecer False"
        )

    expected_state_machine = "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)"
    if asfc_ref.get("authority_state_machine") != expected_state_machine:
        raise ValueError(
            "FAIL_CLOSED: authority_state_machine diverge de "
            "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)"
        )

    expected_invariants = [f"ASFC-I0{idx}" for idx in range(1, 7)]
    if asfc_ref.get("bound_invariants") != expected_invariants:
        raise ValueError("FAIL_CLOSED: bound_invariants deve cobrir exatamente ASFC-I01..ASFC-I06")

    if asfc_ref.get("accepted_revocation_models") != x_arkhe["accepted_revocation_models"]:
        raise ValueError("FAIL_CLOSED: accepted_revocation_models diverge de ASFC-v0.1")
    if asfc_ref.get("rejected_revocation_models") != x_arkhe["rejected_revocation_models"]:
        raise ValueError("FAIL_CLOSED: rejected_revocation_models diverge de ASFC-v0.1")

    plane_mappings = asfc_ref.get("android17_plane_mappings")
    if not isinstance(plane_mappings, dict):
        raise ValueError(
            "FAIL_CLOSED: android17_plane_mappings ausente em aos_asfc_serialization_fencing_ref"
        )

    rev_epoch_map = plane_mappings.get("revocation_epoch_binding")
    if (
        not isinstance(rev_epoch_map, dict)
        or rev_epoch_map.get("source_planes") != ["P2"]
        or rev_epoch_map.get("source_field") != "revocation_binding.revocation_epoch"
        or rev_epoch_map.get("target_construct") != expected_state_machine
        or rev_epoch_map.get("invariants") != expected_invariants
    ):
        raise ValueError(
            "FAIL_CLOSED: mapeamento P2 de revocation_binding.revocation_epoch para "
            "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch) (ASFC-I01..I06) inválido"
        )

    sync_rev_map = plane_mappings.get("synchronous_revocation_binding")
    if (
        not isinstance(sync_rev_map, dict)
        or sync_rev_map.get("source_planes") != ["P2", "P4"]
        or sync_rev_map.get("source_mode") != "SYNCHRONOUS_AUTHORITATIVE"
        or sync_rev_map.get("target_construct") != expected_state_machine
        or sync_rev_map.get("accepted_revocation_models") != x_arkhe["accepted_revocation_models"]
        or sync_rev_map.get("snapshot_only_rejected_with") != "REVOCATION_COVERAGE_NOT_ESTABLISHED"
        or sync_rev_map.get("invariants") != expected_invariants
    ):
        raise ValueError(
            "FAIL_CLOSED: mapeamento P2/P4 de SYNCHRONOUS_AUTHORITATIVE para "
            "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch) (ASFC-I01..I06) inválido"
        )

    epistemic_locks = asfc_ref.get("epistemic_locks")
    schema_locks = x_arkhe["epistemic_locks"]
    if (
        not isinstance(epistemic_locks, dict)
        or epistemic_locks != schema_locks
        or epistemic_locks.get("epistemic_status") != "SPECIFIED_DRAFT"
        or epistemic_locks.get("CROSS_CONTRACT_SEMANTIC_CONSISTENCY") != "NOT_ESTABLISHED"
        or epistemic_locks.get("FORMAL_VERIFICATION") != "NOT_PERFORMED"
        or epistemic_locks.get("IMPLEMENTATION") != "NOT_AUTHORIZED"
        or epistemic_locks.get("FREEZE") != "NOT_AUTHORIZED"
    ):
        raise ValueError(
            "FAIL_CLOSED: travas epistêmicas em aos_asfc_serialization_fencing_ref devem "
            "preservar paridade literal com ASFC-v0.1 (epistemic_status=SPECIFIED_DRAFT, "
            "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED, "
            "FORMAL_VERIFICATION=NOT_PERFORMED, "
            "IMPLEMENTATION=NOT_AUTHORIZED e FREEZE=NOT_AUTHORIZED)"
        )

    semantics = asfc_ref.get("semantics")
    if not isinstance(semantics, str) or not semantics.strip():
        raise ValueError("FAIL_CLOSED: semantics ausente em aos_asfc_serialization_fencing_ref")
    if "ASFC-v0.1" not in semantics:
        raise ValueError(
            "FAIL_CLOSED: semantics em aos_asfc_serialization_fencing_ref deve citar ASFC-v0.1"
        )


def validate_bridge_mapping(
    mapping: dict[str, Any],
    auth_schema: dict[str, Any],
    effect_schema: dict[str, Any],
    recovery_schema: dict[str, Any],
    pqc_policy_schema: dict[str, Any] | None = None,
    spt_txn_schema: dict[str, Any] | None = None,
    asfc_schema: dict[str, Any] | None = None,
) -> None:
    """Valida a paridade completa de android17-aos-bridge-mapping-v0.1.json contra os schemas."""
    if mapping.get("canonical_contract_sources", {}).get("source_loop_id") != "dHi93Ie89Sc":
        raise ValueError("FAIL_CLOSED: referência ao loop canônico dHi93Ie89Sc ausente")
    if (
        mapping.get("canonical_contract_sources", {}).get("mutation_policy")
        != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"
    ):
        raise ValueError("FAIL_CLOSED: política de imutabilidade dos schemas canônicos ausente")

    validate_auth_parity(mapping, auth_schema)
    validate_effect_parity(mapping, effect_schema)
    validate_recovery_parity(mapping, recovery_schema)
    if pqc_policy_schema is not None:
        validate_pqc_transition_policy_readonly_ref(mapping, pqc_policy_schema, spt_txn_schema)
    if asfc_schema is not None:
        validate_asfc_serialization_fencing_readonly_ref(mapping, asfc_schema)


# ---------------------------------------------------------------------------
# Testes positivos (paridade real com os arquivos no disco)
# ---------------------------------------------------------------------------


def test_canonical_schemas_and_bridge_mapping_exist_on_disk() -> None:
    assert (REPO_ROOT / AUTH_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / EFFECT_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / RECOVERY_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / PQC_POLICY_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / ASFC_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / SPT_TXN_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / MAPPING_REL_PATH).is_file()


def test_full_android17_aos_bridge_parity_against_disk_schemas() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    pqc_policy_schema = load_pqc_transition_policy_schema()
    spt_txn_schema = load_spt_txn_issuance_schema()
    asfc_schema = load_asfc_schema()
    mapping = load_bridge_mapping()
    validate_bridge_mapping(
        mapping,
        auth_schema,
        effect_schema,
        recovery_schema,
        pqc_policy_schema,
        spt_txn_schema,
        asfc_schema,
    )


def test_bridge_consumes_aos_pqc_transition_policy_readonly() -> None:
    if not (REPO_ROOT / PQC_POLICY_SCHEMA_REL_PATH).is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: schema canônico ausente: {PQC_POLICY_SCHEMA_REL_PATH}"
        )
    if not (REPO_ROOT / SPT_TXN_SCHEMA_REL_PATH).is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: schema SPT-Txn ausente: {SPT_TXN_SCHEMA_REL_PATH}")
    mapping = load_bridge_mapping()
    pqc_policy_schema = load_pqc_transition_policy_schema()
    spt_txn_schema = load_spt_txn_issuance_schema()
    validate_pqc_transition_policy_readonly_ref(mapping, pqc_policy_schema, spt_txn_schema)


def test_bridge_consumes_asfc_v01_readonly_and_fails_on_drift(tmp_path: Path) -> None:
    """Valida consumo SSOT read-only de ASFC-v0.1 na ponte (aos_asfc_serialization_fencing_ref + CLI -O)."""
    if not (REPO_ROOT / ASFC_SCHEMA_REL_PATH).is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: schema canônico ausente: {ASFC_SCHEMA_REL_PATH}")

    bridge = load_bridge_mapping()
    asfc_schema = load_asfc_schema()
    assert "asfc_v01_ref" not in bridge
    validate_asfc_serialization_fencing_readonly_ref(bridge, asfc_schema)
    assert (
        bridge["aos_asfc_serialization_fencing_ref"]["epistemic_locks"]
        == asfc_schema["x-arkhe-contract"]["epistemic_locks"]
    )
    assert (
        bridge["aos_asfc_serialization_fencing_ref"]["epistemic_locks"]["IMPLEMENTATION"]
        == "NOT_AUTHORIZED"
    )

    duplicated_ref = copy.deepcopy(bridge)
    duplicated_ref["asfc_v01_ref"] = copy.deepcopy(bridge["aos_asfc_serialization_fencing_ref"])
    with pytest.raises(ValueError, match="asfc_v01_ref"):
        validate_asfc_serialization_fencing_readonly_ref(duplicated_ref, asfc_schema)

    missing_schema_entry = copy.deepcopy(bridge)
    del missing_schema_entry["canonical_contract_sources"]["schemas"]["ASFC-v0.1"]
    with pytest.raises(ValueError, match="ASFC-v0.1"):
        validate_asfc_serialization_fencing_readonly_ref(missing_schema_entry, asfc_schema)

    missing_fencing_block = copy.deepcopy(bridge)
    del missing_fencing_block["aos_asfc_serialization_fencing_ref"]
    with pytest.raises(ValueError, match="aos_asfc_serialization_fencing_ref"):
        validate_asfc_serialization_fencing_readonly_ref(missing_fencing_block, asfc_schema)

    writable_fencing_mode = copy.deepcopy(bridge)
    writable_fencing_mode["aos_asfc_serialization_fencing_ref"]["access_mode"] = "READ_WRITE"
    with pytest.raises(ValueError, match="READ_ONLY"):
        validate_asfc_serialization_fencing_readonly_ref(writable_fencing_mode, asfc_schema)

    mutated_asfc_flag = copy.deepcopy(bridge)
    mutated_asfc_flag["aos_asfc_serialization_fencing_ref"]["canonical_asfc_schema_mutated"] = True
    with pytest.raises(ValueError, match="canonical_asfc_schema_mutated"):
        validate_asfc_serialization_fencing_readonly_ref(mutated_asfc_flag, asfc_schema)

    mutated_gate_g0_flag = copy.deepcopy(bridge)
    mutated_gate_g0_flag["aos_asfc_serialization_fencing_ref"]["gate_g0_mutation_allowed"] = True
    with pytest.raises(ValueError, match="gate_g0_mutation_allowed"):
        validate_asfc_serialization_fencing_readonly_ref(mutated_gate_g0_flag, asfc_schema)

    drifted_revocation_models = copy.deepcopy(bridge)
    drifted_revocation_models["aos_asfc_serialization_fencing_ref"][
        "accepted_revocation_models"
    ].append("SNAPSHOT_ONLY")
    with pytest.raises(ValueError, match="accepted_revocation_models"):
        validate_asfc_serialization_fencing_readonly_ref(drifted_revocation_models, asfc_schema)

    drifted_rejected_models = copy.deepcopy(bridge)
    drifted_rejected_models["aos_asfc_serialization_fencing_ref"]["rejected_revocation_models"] = {}
    with pytest.raises(ValueError, match="rejected_revocation_models"):
        validate_asfc_serialization_fencing_readonly_ref(drifted_rejected_models, asfc_schema)

    drifted_fencing_schema_id = copy.deepcopy(bridge)
    drifted_fencing_schema_id["aos_asfc_serialization_fencing_ref"]["target_schema_id"] = (
        "https://example.invalid/drifted-asfc.schema.json"
    )
    with pytest.raises(ValueError, match="target_schema_id"):
        validate_asfc_serialization_fencing_readonly_ref(drifted_fencing_schema_id, asfc_schema)

    for lock_key, invalid_value in (
        ("epistemic_status", "FROZEN"),
        ("CROSS_CONTRACT_SEMANTIC_CONSISTENCY", "ESTABLISHED"),
        ("FORMAL_VERIFICATION", "VERIFIED"),
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("IMPLEMENTATION", "IMPLEMENTATION_NOT_AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
    ):
        drifted_locks = copy.deepcopy(bridge)
        drifted_locks["aos_asfc_serialization_fencing_ref"]["epistemic_locks"][lock_key] = (
            invalid_value
        )
        with pytest.raises(ValueError, match=lock_key):
            validate_asfc_serialization_fencing_readonly_ref(drifted_locks, asfc_schema)

    drifted_plane_map = copy.deepcopy(bridge)
    drifted_plane_map["aos_asfc_serialization_fencing_ref"]["android17_plane_mappings"][
        "synchronous_revocation_binding"
    ]["source_mode"] = "SNAPSHOT_ONLY"
    with pytest.raises(ValueError, match="SYNCHRONOUS_AUTHORITATIVE"):
        validate_asfc_serialization_fencing_readonly_ref(drifted_plane_map, asfc_schema)

    drifted_impl_lock = copy.deepcopy(bridge)
    drifted_impl_lock["aos_asfc_serialization_fencing_ref"]["epistemic_locks"]["IMPLEMENTATION"] = (
        "IMPLEMENTATION_NOT_AUTHORIZED"
    )
    with pytest.raises(ValueError, match="IMPLEMENTATION=NOT_AUTHORIZED"):
        validate_asfc_serialization_fencing_readonly_ref(drifted_impl_lock, asfc_schema)

    # Verifica que o CLI SPT-Txn também rejeita fail-closed sob python3 -O quando ASFC-v0.1 deriva
    # ou quando a chave duplicada asfc_v01_ref é reintroduzida.
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    for filename, mutated_payload in (
        ("drifted_asfc_bridge.json", drifted_fencing_schema_id),
        ("duplicated_asfc_bridge.json", duplicated_ref),
        ("drifted_asfc_impl_lock_bridge.json", drifted_impl_lock),
    ):
        tampered_bridge_path = tmp_path / filename
        tampered_bridge_path.write_text(json.dumps(mutated_payload), encoding="utf-8")

        cli_proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(script_path),
                "--self-test",
                "--bridge",
                str(tampered_bridge_path),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_proc.returncode == 1
        cli_report = json.loads(cli_proc.stdout)
        assert cli_report.get("passed") is False
        observed_vector_codes = {
            code
            for vec in cli_report.get("self_test_summary", {}).get("vectors", [])
            if vec.get("expected_valid")
            for code in vec.get("observed_codes", [])
        }
        assert "AND_SPT_BRIDGE_PARITY_MISMATCH" in observed_vector_codes

    # Verifica que --self-test --json sob python3 -O inclui e aprova os vetores negativos ASFC-v0.1
    clean_self_test = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_self_test.returncode == 0, clean_self_test.stdout + clean_self_test.stderr
    clean_report = json.loads(clean_self_test.stdout)
    assert clean_report.get("passed") is True
    clean_vectors = {
        vec["name"]: vec for vec in clean_report.get("self_test_summary", {}).get("vectors", [])
    }
    assert "negative_asfc_v01_duplicate_key_coexistence" in clean_vectors
    assert clean_vectors["negative_asfc_v01_duplicate_key_coexistence"]["passed"] is True
    assert "negative_asfc_v01_epistemic_lock_drift" in clean_vectors
    assert clean_vectors["negative_asfc_v01_epistemic_lock_drift"]["passed"] is True


# ---------------------------------------------------------------------------
# Testes negativos / consumidores fail-closed (provam que qualquer deriva falha)
# ---------------------------------------------------------------------------


def test_missing_mapping_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        load_bridge_mapping(repo_root=tmp_path)


def test_drifted_require_human_approval_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    for item in mutated["p2_action_gate_to_aos_auth"]["verdict_mappings"]:
        if item["android_p2_verdict"] == "REQUIRES_HUMAN_APPROVAL":
            item["android_p2_verdict"] = "REQUIRE_HUMAN_APPROVAL"

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated, auth_schema, effect_schema, recovery_schema)


def test_omitting_policy_unavailable_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["p2_action_gate_to_aos_auth"]["verdict_mappings"] = [
        item
        for item in mutated["p2_action_gate_to_aos_auth"]["verdict_mappings"]
        if item["aos_auth_decision"] != "POLICY_UNAVAILABLE"
    ]

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated, auth_schema, effect_schema, recovery_schema)


def test_policy_unavailable_allowing_dispatch_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    for item in mutated["p2_action_gate_to_aos_auth"]["verdict_mappings"]:
        if item["aos_auth_decision"] == "POLICY_UNAVAILABLE":
            item["allows_dispatch"] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated, auth_schema, effect_schema, recovery_schema)


def test_weakening_verifier_identity_rule_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["p4_execution_runtime_to_aos_effect"]["independent_verification_rule"] = (
        "verifier_identity == executor_identity"
    )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated, auth_schema, effect_schema, recovery_schema)


def test_removing_unconfirmed_to_completed_prohibition_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["p4_execution_runtime_to_aos_effect"]["contract_forbidden_transitions"] = [
        t
        for t in mutated["p4_execution_runtime_to_aos_effect"]["contract_forbidden_transitions"]
        if not (t["from"] == "UNCONFIRMED" and t["to"] == "COMPLETED")
    ]

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated, auth_schema, effect_schema, recovery_schema)


def test_unknown_p4_target_effect_state_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    for item in mutated["p4_execution_runtime_to_aos_effect"]["state_mappings"]:
        if item["p4_runtime_state"] == "QUARANTINED":
            item["aos_effect_state"] = "QUARANTINED"

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated, auth_schema, effect_schema, recovery_schema)


def test_missing_recovery_state_or_and_i07_violation_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()

    # Menos de 13 estados falha
    mutated_count = copy.deepcopy(load_bridge_mapping())
    mutated_count["android_arkhe_recovery_to_aos_recovery"]["recovery_states"].pop()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated_count, auth_schema, effect_schema, recovery_schema)

    # Violação de AND-I07 em qualquer estado falha
    mutated_and_i07 = copy.deepcopy(load_bridge_mapping())
    mutated_and_i07["android_arkhe_recovery_to_aos_recovery"]["recovery_states"][0][
        "android_native_recovery_interference"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated_and_i07, auth_schema, effect_schema, recovery_schema)


def test_missing_c1_c11_or_f1_f7_criterion_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema = load_canonical_schemas()

    mutated_c = copy.deepcopy(load_bridge_mapping())
    mutated_c["android_arkhe_recovery_to_aos_recovery"]["completion_promotion_requirements"][
        "required_criteria"
    ].remove("C6")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated_c, auth_schema, effect_schema, recovery_schema)

    mutated_f = copy.deepcopy(load_bridge_mapping())
    mutated_f["android_arkhe_recovery_to_aos_recovery"]["failure_declaration_requirements"][
        "required_criteria"
    ].remove("F4")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(mutated_f, auth_schema, effect_schema, recovery_schema)


def test_missing_or_drifted_aos_pqc_transition_policy_ref_fails_closed() -> None:
    pqc_policy_schema = load_pqc_transition_policy_schema()
    spt_txn_schema = load_spt_txn_issuance_schema()

    missing_schema_entry = copy.deepcopy(load_bridge_mapping())
    del missing_schema_entry["canonical_contract_sources"]["schemas"][
        "AOS-PQC-TRANSITION-POLICY-v0.1"
    ]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_readonly_ref(
            missing_schema_entry, pqc_policy_schema, spt_txn_schema
        )

    missing_ref_block = copy.deepcopy(load_bridge_mapping())
    del missing_ref_block["aos_pqc_transition_policy_ref"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_readonly_ref(
            missing_ref_block, pqc_policy_schema, spt_txn_schema
        )

    writable_access_mode = copy.deepcopy(load_bridge_mapping())
    writable_access_mode["aos_pqc_transition_policy_ref"]["access_mode"] = "READ_WRITE"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_readonly_ref(
            writable_access_mode, pqc_policy_schema, spt_txn_schema
        )

    drifted_cutoff = copy.deepcopy(load_bridge_mapping())
    drifted_cutoff["aos_pqc_transition_policy_ref"]["cutoff_date"] = "2030-01-01"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_readonly_ref(
            drifted_cutoff, pqc_policy_schema, spt_txn_schema
        )

    mutated_canonical_flag = copy.deepcopy(load_bridge_mapping())
    mutated_canonical_flag["aos_pqc_transition_policy_ref"]["canonical_aos_pqc_schema_mutated"] = (
        True
    )
    with pytest.raises(ValueError, match="canonical_aos_pqc_schema_mutated"):
        validate_pqc_transition_policy_readonly_ref(
            mutated_canonical_flag, pqc_policy_schema, spt_txn_schema
        )

    unaligned_spt_flag = copy.deepcopy(load_bridge_mapping())
    unaligned_spt_flag["aos_pqc_transition_policy_ref"]["spt_txn_schema_pqc_ref_aligned"] = False
    with pytest.raises(ValueError, match="spt_txn_schema_pqc_ref_aligned"):
        validate_pqc_transition_policy_readonly_ref(
            unaligned_spt_flag, pqc_policy_schema, spt_txn_schema
        )

    obsolete_field_reintroduced = copy.deepcopy(load_bridge_mapping())
    obsolete_field_reintroduced["aos_pqc_transition_policy_ref"]["spt_txn_schema_mutated"] = False
    with pytest.raises(ValueError, match="spt_txn_schema_mutated"):
        validate_pqc_transition_policy_readonly_ref(
            obsolete_field_reintroduced, pqc_policy_schema, spt_txn_schema
        )

    obsolete_semantics = copy.deepcopy(load_bridge_mapping())
    obsolete_semantics["aos_pqc_transition_policy_ref"]["semantics"] = (
        "Referência somente leitura sem mutar android17-spt-txn-issuance-v0.1.schema.json."
    )
    with pytest.raises(ValueError, match="texto obsoleto em semantics"):
        validate_pqc_transition_policy_readonly_ref(
            obsolete_semantics, pqc_policy_schema, spt_txn_schema
        )

    drifted_spt_schema = copy.deepcopy(spt_txn_schema)
    drifted_spt_schema["x-arkhe-contract"]["pqc_transition_policy"]["cutoff_date"] = "2029-01-01"
    with pytest.raises(ValueError, match="diverge de aos_pqc_transition_policy_ref"):
        validate_pqc_transition_policy_readonly_ref(
            load_bridge_mapping(), pqc_policy_schema, drifted_spt_schema
        )


def test_spt_txn_cli_verifier_enforces_pqc_cutoff_2028_01_01(tmp_path: Path) -> None:
    """Valida corte PQC 2028-01-01 e paridade fail-closed do bridge via CLI sob python3 -O."""
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    assert script_path.is_file(), (
        "FAIL_CLOSED: verificador CLI ausente em scripts/verify_android17_spt_txn_and_bridge.py"
    )

    base_eddsa_payload: dict[str, Any] = {
        "schema_version": "aos.android17.spt-txn.issuance.v0.1",
        "contract_id": "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "immutable_contract_refs": {
            "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "pqc_transition_policy": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
            ),
        },
        "spt_txn_id": "spt-txn-pqc-cutoff-probe-001",
        "representation_mode": "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "decision": "ALLOW",
        "denial_reason": None,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-pqc-probe-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-pqc-probe-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": None,
        "binding_proof": {
            "algorithm": "EdDSA",
            "key_id": "arkhe-p2-ed25519-k1",
            "value": "cose-sign1-ed25519-probe",
        },
    }

    eddsa_path = tmp_path / "spt_eddsa.json"
    eddsa_path.write_text(json.dumps(base_eddsa_payload), encoding="utf-8")

    # 1. Pré-corte (2027-12-31): EdDSA ainda permitido na janela deprecated
    pre_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--payload",
            str(eddsa_path),
            "--evaluation-date",
            "2027-12-31",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert pre_proc.returncode == 0, (
        f"FAIL_CLOSED: EdDSA pré-corte (2027-12-31) deveria passar: "
        f"stdout={pre_proc.stdout!r} stderr={pre_proc.stderr!r}"
    )
    assert json.loads(pre_proc.stdout).get("passed") is True

    # 2. Pós-corte (2028-01-01): EdDSA isolado deve falhar fechado
    post_eddsa_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--payload",
            str(eddsa_path),
            "--evaluation-date",
            "2028-01-01",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert post_eddsa_proc.returncode == 1
    post_eddsa_report = json.loads(post_eddsa_proc.stdout)
    assert post_eddsa_report.get("passed") is False
    post_eddsa_codes = {v["code"] for v in post_eddsa_report.get("violations", [])}
    assert "AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN" in post_eddsa_codes

    # 3. Pós-corte (2028-01-01): ML-DSA-65 é aceito
    mldsa_payload = copy.deepcopy(base_eddsa_payload)
    mldsa_payload["binding_proof"]["algorithm"] = "ML-DSA-65"
    mldsa_payload["binding_proof"]["pqc_transition_compliance"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "policy_schema_id": (
            "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
        ),
        "cutoff_date": "2028-01-01",
        "ed25519_deprecated_until": "2027-12-31",
        "target_c14n_profile": "ML_DSA_65",
    }
    mldsa_path = tmp_path / "spt_mldsa65.json"
    mldsa_path.write_text(json.dumps(mldsa_payload), encoding="utf-8")

    post_mldsa_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--payload",
            str(mldsa_path),
            "--evaluation-date",
            "2028-01-01",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert post_mldsa_proc.returncode == 0, (
        f"FAIL_CLOSED: ML-DSA-65 pós-corte (2028-01-01) deveria passar: "
        f"stdout={post_mldsa_proc.stdout!r} stderr={post_mldsa_proc.stderr!r}"
    )
    assert json.loads(post_mldsa_proc.stdout).get("passed") is True

    # 4. Bridge adulterado (canonical_aos_pqc_schema_mutated=True) deve falhar fechado
    tampered_bridge = copy.deepcopy(load_bridge_mapping())
    tampered_bridge["aos_pqc_transition_policy_ref"]["canonical_aos_pqc_schema_mutated"] = True
    tampered_bridge_path = tmp_path / "tampered_bridge.json"
    tampered_bridge_path.write_text(json.dumps(tampered_bridge), encoding="utf-8")

    bridge_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--payload",
            str(mldsa_path),
            "--evaluation-date",
            "2028-01-01",
            "--bridge",
            str(tampered_bridge_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bridge_proc.returncode == 1
    bridge_report = json.loads(bridge_proc.stdout)
    assert bridge_report.get("passed") is False
    bridge_codes = {v["code"] for v in bridge_report.get("violations", [])}
    assert "AND_SPT_BRIDGE_PARITY_MISMATCH" in bridge_codes


def test_spt_txn_cli_verifier_rejects_degenerate_digest_nonce_and_allow_with_denial_reason(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: rejeita arguments_digest all-zero, nonce all-zero e ALLOW com denial_reason."""
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    assert script_path.is_file()

    base_payload: dict[str, Any] = {
        "schema_version": "aos.android17.spt-txn.issuance.v0.1",
        "contract_id": "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "immutable_contract_refs": {
            "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "pqc_transition_policy": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
            ),
        },
        "spt_txn_id": "spt-txn-hardening-probe-001",
        "representation_mode": "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "decision": "ALLOW",
        "denial_reason": None,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-hardening-probe-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-hardening-probe-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": None,
        "binding_proof": {
            "algorithm": "EdDSA",
            "key_id": "arkhe-p2-ed25519-k1",
            "value": "cose-sign1-ed25519-probe",
        },
    }

    cases: list[tuple[str, dict[str, Any], str]] = []

    zero_digest = copy.deepcopy(base_payload)
    zero_digest["arguments_digest"] = f"sha256:{'0' * 64}"
    cases.append(("zero_digest", zero_digest, "/arguments_digest"))

    zero_nonce = copy.deepcopy(base_payload)
    zero_nonce["nonce"] = "0" * 32
    cases.append(("zero_nonce", zero_nonce, "/nonce"))

    allow_with_denial = copy.deepcopy(base_payload)
    allow_with_denial["decision"] = "ALLOW"
    allow_with_denial["denial_reason"] = "DENIED_BY_POLICY"
    cases.append(("allow_with_denial_reason", allow_with_denial, "/denial_reason"))

    for case_name, mutated_payload, expected_path in cases:
        payload_path = tmp_path / f"spt_{case_name}.json"
        payload_path.write_text(json.dumps(mutated_payload), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(script_path),
                "--payload",
                str(payload_path),
                "--evaluation-date",
                "2027-12-31",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1, (
            f"FAIL_CLOSED: caso {case_name} deveria falhar fechado (rc={proc.returncode}): "
            f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
        )
        report = json.loads(proc.stdout)
        assert report.get("passed") is False
        assert any(
            v.get("code") == "AND_SPT_SCHEMA_ERROR" and v.get("path") == expected_path
            for v in report.get("violations", [])
        ), (
            f"violação esperada em {expected_path} ausente para {case_name}: {report.get('violations')!r}"
        )

    # Verifica que --self-test --json sob python3 -O inclui e aprova os 3 novos vetores negativos
    self_test_proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert self_test_proc.returncode == 0, self_test_proc.stdout + self_test_proc.stderr
    self_test_report = json.loads(self_test_proc.stdout)
    assert self_test_report.get("passed") is True
    vectors_by_name = {
        vec["name"]: vec for vec in self_test_report.get("self_test_summary", {}).get("vectors", [])
    }
    for expected_vector in (
        "negative_degenerate_all_zero_arguments_digest",
        "negative_degenerate_all_zero_nonce",
        "negative_allow_with_non_null_denial_reason",
        "negative_trailing_newline_arguments_digest",
        "negative_trailing_newline_all_zero_arguments_digest",
        "negative_trailing_newline_nonce",
        "negative_trailing_newline_all_zero_nonce",
    ):
        assert expected_vector in vectors_by_name
        assert vectors_by_name[expected_vector]["passed"] is True


def test_spt_txn_cli_verifier_rejects_newlines_and_trailing_newline_all_zero_bypass(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed (compatível com python3 -O): rejeita \\n/\\r em escalares textuais e bypass all-zero com \\n final."""
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    if not script_path.is_file():
        raise AssertionError(f"FAIL_CLOSED: verificador CLI ausente: {script_path}")

    base_payload: dict[str, Any] = {
        "schema_version": "aos.android17.spt-txn.issuance.v0.1",
        "contract_id": "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "immutable_contract_refs": {
            "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "pqc_transition_policy": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
            ),
        },
        "spt_txn_id": "spt-txn-newline-probe-001",
        "representation_mode": "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "decision": "ALLOW",
        "denial_reason": None,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-newline-probe-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-newline-probe-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": None,
        "binding_proof": {
            "algorithm": "EdDSA",
            "key_id": "arkhe-p2-ed25519-k1",
            "value": "cose-sign1-ed25519-probe",
        },
    }

    cases: list[tuple[str, dict[str, Any], str]] = []

    for case_name, field_name, bad_value in (
        ("zero_digest_trailing_lf", "arguments_digest", f"sha256:{'0' * 64}\n"),
        ("zero_nonce_trailing_lf", "nonce", f"{'0' * 32}\n"),
        ("nonzero_digest_trailing_lf", "arguments_digest", f"sha256:{'a' * 64}\n"),
        ("nonzero_digest_trailing_cr", "arguments_digest", f"sha256:{'a' * 64}\r"),
        ("nonzero_nonce_trailing_lf", "nonce", "0123456789abcdef0123456789abcdef\n"),
        ("nonzero_nonce_trailing_cr", "nonce", "0123456789abcdef0123456789abcdef\r"),
        ("root_scalar_lf", "spt_txn_id", "spt-txn-newline-probe-001\n"),
        ("root_scalar_trailing_cr", "spt_txn_id", "spt-txn-newline-probe-001\r"),
        ("root_scalar_cr", "capability_id", "cap-android17-newline\rprobe-001"),
    ):
        mutated = copy.deepcopy(base_payload)
        mutated[field_name] = bad_value
        cases.append((case_name, mutated, f"/{field_name}"))

    nested_boot_id_lf = copy.deepcopy(base_payload)
    nested_boot_id_lf["process_start_identity"]["boot_id"] = (
        "boot-00000000-0000-4000-8000-000000000001\n"
    )
    cases.append(("nested_boot_id_lf", nested_boot_id_lf, "/process_start_identity/boot_id"))

    nested_rev_handle_cr = copy.deepcopy(base_payload)
    nested_rev_handle_cr["revocation_binding"]["revocation_handle"] = (
        "rev:android17:cap-android17-newline-probe-001\r"
    )
    cases.append(
        ("nested_rev_handle_cr", nested_rev_handle_cr, "/revocation_binding/revocation_handle")
    )

    list_action_lf = copy.deepcopy(base_payload)
    list_action_lf["authority_scope"]["permitted_actions"] = ["read_status\n"]
    cases.append(("list_action_lf", list_action_lf, "/authority_scope/permitted_actions/0"))

    proof_key_crlf = copy.deepcopy(base_payload)
    proof_key_crlf["binding_proof"]["key_id"] = "arkhe-p2-ed25519-k1\r\n"
    cases.append(("proof_key_crlf", proof_key_crlf, "/binding_proof/key_id"))

    proof_value_lf = copy.deepcopy(base_payload)
    proof_value_lf["binding_proof"]["value"] = "cose-sign1-ed25519-probe\n"
    cases.append(("proof_value_lf", proof_value_lf, "/binding_proof/value"))

    for case_name, mutated_payload, expected_path in cases:
        payload_path = tmp_path / f"spt_{case_name}.json"
        payload_path.write_text(json.dumps(mutated_payload), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(script_path),
                "--payload",
                str(payload_path),
                "--evaluation-date",
                "2027-12-31",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 1:
            raise AssertionError(
                f"FAIL_CLOSED: caso {case_name} deveria falhar fechado (rc={proc.returncode}): "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
        report = json.loads(proc.stdout)
        if report.get("passed") is not False:
            raise AssertionError(
                f"FAIL_CLOSED: caso {case_name} deveria emitir passed=False: {report!r}"
            )
        if report.get("python_optimize") is not True:
            raise AssertionError(
                f"FAIL_CLOSED: caso {case_name} deve rodar sob python3 -O: {report!r}"
            )
        if not any(
            v.get("code") == "AND_SPT_SCHEMA_ERROR" and v.get("path") == expected_path
            for v in report.get("violations", [])
        ):
            raise AssertionError(
                f"violação AND_SPT_SCHEMA_ERROR esperada em {expected_path} ausente para "
                f"{case_name}: {report.get('violations')!r}"
            )

    self_test_proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if self_test_proc.returncode != 0:
        raise AssertionError(self_test_proc.stdout + self_test_proc.stderr)
    self_test_report = json.loads(self_test_proc.stdout)
    if self_test_report.get("passed") is not True:
        raise AssertionError(f"FAIL_CLOSED: --self-test deveria passar: {self_test_report!r}")
    if self_test_report.get("python_optimize") is not True:
        raise AssertionError(
            f"FAIL_CLOSED: --self-test deve reportar python_optimize=True: {self_test_report!r}"
        )
    vectors_by_name = {
        vec["name"]: vec for vec in self_test_report.get("self_test_summary", {}).get("vectors", [])
    }
    for expected_vector in (
        "negative_trailing_newline_arguments_digest",
        "negative_trailing_newline_all_zero_arguments_digest",
        "negative_trailing_newline_nonce",
        "negative_trailing_newline_all_zero_nonce",
        "negative_crlf_in_textual_scalar_field",
    ):
        if expected_vector not in vectors_by_name:
            raise AssertionError(
                f"vetor negativo esperado ausente em --self-test: {expected_vector}"
            )
        if vectors_by_name[expected_vector].get("passed") is not True:
            raise AssertionError(
                f"vetor negativo {expected_vector} falhou em --self-test: "
                f"{vectors_by_name[expected_vector]!r}"
            )


def test_spt_txn_rejects_self_delegation_and_c0_controls(tmp_path: Path) -> None:
    """Teste consumidor fail-closed (compatível com python3 -O): rejeita auto-delegação, delegable+max_depth=0 e controles C0."""
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    if not script_path.is_file():
        raise AssertionError(f"FAIL_CLOSED: verificador CLI ausente: {script_path}")

    base_payload: dict[str, Any] = {
        "schema_version": "aos.android17.spt-txn.issuance.v0.1",
        "contract_id": "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "immutable_contract_refs": {
            "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "pqc_transition_policy": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
            ),
        },
        "spt_txn_id": "spt-txn-deleg-c0-probe-001",
        "representation_mode": "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "decision": "ALLOW",
        "denial_reason": None,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-deleg-c0-probe-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-deleg-c0-probe-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": None,
        "binding_proof": {
            "algorithm": "EdDSA",
            "key_id": "arkhe-p2-ed25519-k1",
            "value": "cose-sign1-ed25519-probe",
        },
    }

    cases: list[tuple[str, dict[str, Any], str, str]] = []

    # 1. Ciclo de auto-delegação (parent_capability_id == capability_id)
    self_deleg = copy.deepcopy(base_payload)
    self_deleg["delegable"] = True
    self_deleg["delegation_depth"] = 1
    self_deleg["max_delegation_depth"] = 2
    self_deleg["parent_capability_id"] = self_deleg["capability_id"]
    cases.append(
        (
            "self_delegation_cycle",
            self_deleg,
            "AND_SPT_DELEGATION_DEPTH_EXCEEDED",
            "/parent_capability_id",
        )
    )

    # 2. Contradição delegable=True com max_delegation_depth=0
    deleg_zero = copy.deepcopy(base_payload)
    deleg_zero["delegable"] = True
    deleg_zero["delegation_depth"] = 0
    deleg_zero["max_delegation_depth"] = 0
    deleg_zero["parent_capability_id"] = None
    cases.append(
        (
            "delegable_with_zero_max_depth",
            deleg_zero,
            "AND_SPT_DELEGATION_DEPTH_EXCEEDED",
            "/max_delegation_depth",
        )
    )

    # 3. Controles C0 (\x00, \x1b, \t, \x7f) nos 14 campos escalares textuais do payload SPT-Txn
    c0_root_cases = (
        ("spt_txn_id_nul", "spt_txn_id", "spt-txn-deleg-c0-probe-001\x00"),
        ("bound_principal_esc", "bound_principal_id", "arkhe:android17:u0:app10142\x1b"),
        ("capability_id_tab", "capability_id", "cap-android17\tdeleg-c0-probe-001"),
        ("issuer_id_del", "issuer_id", "arkhe:p2:capability-authority:android17\x7f"),
        ("policy_version_nul", "policy_version", "policy-android17-2026.01\x00"),
        ("arguments_digest_nul", "arguments_digest", f"sha256:{'a' * 64}\x00"),
        ("nonce_esc", "nonce", "0123456789abcdef0123456789abcdef\x1b"),
    )
    for case_name, field_name, bad_value in c0_root_cases:
        mutated = copy.deepcopy(base_payload)
        mutated[field_name] = bad_value
        cases.append((case_name, mutated, "AND_SPT_SCHEMA_ERROR", f"/{field_name}"))

    nested_c0_targets: tuple[tuple[str, tuple[Any, ...], str, str], ...] = (
        (
            "resource_scope_nul",
            ("authority_scope", "resource_scope"),
            "service:arkhe.telemetry/readout\x00",
            "/authority_scope/resource_scope",
        ),
        (
            "permitted_actions_tab",
            ("authority_scope", "permitted_actions", 0),
            "read_status\t",
            "/authority_scope/permitted_actions/0",
        ),
        (
            "scope_profile_id_esc",
            ("authority_scope", "scope_validation_profile_id"),
            "aos-scope-profile-android17\x1b",
            "/authority_scope/scope_validation_profile_id",
        ),
        (
            "scope_profile_ver_del",
            ("authority_scope", "scope_validation_profile_version"),
            "0.1.0\x7f",
            "/authority_scope/scope_validation_profile_version",
        ),
        (
            "boot_id_nul",
            ("process_start_identity", "boot_id"),
            "boot-00000000-0000-4000-8000-000000000001\x00",
            "/process_start_identity/boot_id",
        ),
        (
            "revocation_handle_esc",
            ("revocation_binding", "revocation_handle"),
            "rev:android17:cap-android17-deleg-c0-probe-001\x1b",
            "/revocation_binding/revocation_handle",
        ),
        (
            "binding_proof_key_tab",
            ("binding_proof", "key_id"),
            "arkhe-p2-ed25519-k1\t",
            "/binding_proof/key_id",
        ),
        (
            "binding_proof_val_nul",
            ("binding_proof", "value"),
            "cose-sign1-ed25519-probe\x00",
            "/binding_proof/value",
        ),
    )
    for case_name, key_path, bad_value, expected_pointer in nested_c0_targets:
        mutated = copy.deepcopy(base_payload)
        cursor: Any = mutated
        for step in key_path[:-1]:
            cursor = cursor[step]
        cursor[key_path[-1]] = bad_value
        cases.append((case_name, mutated, "AND_SPT_SCHEMA_ERROR", expected_pointer))

    for case_name, mutated_payload, expected_code, expected_path in cases:
        payload_path = tmp_path / f"spt_c0_{case_name}.json"
        payload_path.write_text(json.dumps(mutated_payload), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(script_path),
                "--payload",
                str(payload_path),
                "--evaluation-date",
                "2027-12-31",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 1:
            raise AssertionError(
                f"FAIL_CLOSED: caso {case_name} deveria falhar fechado (rc={proc.returncode}): "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
        report = json.loads(proc.stdout)
        if report.get("passed") is not False:
            raise AssertionError(
                f"FAIL_CLOSED: caso {case_name} deveria emitir passed=False: {report!r}"
            )
        if report.get("python_optimize") is not True:
            raise AssertionError(
                f"FAIL_CLOSED: caso {case_name} deve rodar sob python3 -O: {report!r}"
            )
        if not any(
            v.get("code") == expected_code and v.get("path") == expected_path
            for v in report.get("violations", [])
        ):
            raise AssertionError(
                f"violação {expected_code} esperada em {expected_path} ausente para "
                f"{case_name}: {report.get('violations')!r}"
            )

    # Verifica que --self-test --json sob python3 -O inclui e aprova os 3 novos vetores negativos
    self_test_proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if self_test_proc.returncode != 0:
        raise AssertionError(self_test_proc.stdout + self_test_proc.stderr)
    self_test_report = json.loads(self_test_proc.stdout)
    if self_test_report.get("passed") is not True:
        raise AssertionError(f"FAIL_CLOSED: --self-test deveria passar: {self_test_report!r}")
    vectors_by_name = {
        vec["name"]: vec for vec in self_test_report.get("self_test_summary", {}).get("vectors", [])
    }
    for expected_vector in (
        "negative_self_delegation_cycle",
        "negative_delegable_with_zero_max_depth",
        "negative_c0_control_char_in_scalar",
    ):
        if expected_vector not in vectors_by_name:
            raise AssertionError(
                f"vetor negativo esperado ausente em --self-test: {expected_vector}"
            )
        if vectors_by_name[expected_vector].get("passed") is not True:
            raise AssertionError(
                f"vetor negativo {expected_vector} falhou em --self-test: "
                f"{vectors_by_name[expected_vector]!r}"
            )


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_spt_txn_schema_direct_validator_rejects_trailing_newlines(suffix: str) -> None:
    """Teste consumidor direto Draft202012Validator: rejeita trailing \\n/\\r em todos os patterns endurecidos do SPT-Txn."""
    schema = load_spt_txn_issuance_schema(REPO_ROOT)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    base_payload: dict[str, Any] = {
        "schema_version": "aos.android17.spt-txn.issuance.v0.1",
        "contract_id": "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "immutable_contract_refs": {
            "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "pqc_transition_policy": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
            ),
        },
        "spt_txn_id": "spt-txn-direct-schema-probe-001",
        "representation_mode": "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "decision": "ALLOW",
        "denial_reason": None,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-direct-schema-probe-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-direct-schema-probe-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": None,
        "binding_proof": {
            "algorithm": "EdDSA",
            "key_id": "arkhe-p2-ed25519-k1",
            "value": "cose-sign1-ed25519-probe",
            "pqc_transition_compliance": {
                "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
                "policy_schema_id": (
                    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
                ),
                "cutoff_date": "2028-01-01",
                "ed25519_deprecated_until": "2027-12-31",
                "target_c14n_profile": "HYBRID_ED25519_ML_DSA_65",
            },
        },
    }
    base_errors = list(validator.iter_errors(base_payload))
    if base_errors:
        raise AssertionError(f"Payload canônico válido falhou no schema SPT-Txn: {base_errors!r}")

    cases: list[tuple[str, dict[str, Any]]] = []

    bad_digest = copy.deepcopy(base_payload)
    bad_digest["arguments_digest"] += suffix
    cases.append(("arguments_digest", bad_digest))

    bad_nonce = copy.deepcopy(base_payload)
    bad_nonce["nonce"] += suffix
    cases.append(("nonce", bad_nonce))

    bad_opaque = copy.deepcopy(base_payload)
    bad_opaque["representation_mode"] = "OPAQUE_AUTHORITY_HANDLE"
    bad_opaque["binding_proof"] = None
    bad_opaque["opaque_handle_ref"] = f"spt-opaque:{'b' * 32}{suffix}"
    cases.append(("opaque_handle_ref", bad_opaque))

    bad_resource_scope = copy.deepcopy(base_payload)
    bad_resource_scope["authority_scope"]["resource_scope"] += suffix
    cases.append(("authority_scope.resource_scope", bad_resource_scope))

    bad_action_scope = copy.deepcopy(base_payload)
    bad_action_scope["authority_scope"]["permitted_actions"] = [f"read_status{suffix}"]
    cases.append(("authority_scope.permitted_actions[0]", bad_action_scope))

    bad_cutoff = copy.deepcopy(base_payload)
    bad_cutoff["binding_proof"]["pqc_transition_compliance"]["cutoff_date"] += suffix
    cases.append(("binding_proof.pqc_transition_compliance.cutoff_date", bad_cutoff))

    bad_deprecated = copy.deepcopy(base_payload)
    bad_deprecated["binding_proof"]["pqc_transition_compliance"]["ed25519_deprecated_until"] += (
        suffix
    )
    cases.append(
        ("binding_proof.pqc_transition_compliance.ed25519_deprecated_until", bad_deprecated)
    )

    for field_path, mutated in cases:
        if not list(validator.iter_errors(mutated)):
            raise AssertionError(
                f"FAIL_CLOSED: Draft202012Validator aceitou {field_path} com sufixo {suffix!r}"
            )

    # Verifica diretamente os subschemas de data sem `const` para garantir que minLength/maxLength=10 fecham o pattern
    pqc_props = schema["$defs"]["PqcTransitionCompliance"]["properties"]
    for date_field, sample in (
        ("cutoff_date", "2028-01-01"),
        ("ed25519_deprecated_until", "2027-12-31"),
    ):
        subschema = {k: v for k, v in pqc_props[date_field].items() if k != "const"}
        sub_validator = Draft202012Validator(subschema)
        if list(sub_validator.iter_errors(sample)):
            raise AssertionError(f"Subschema de {date_field} rejeitou data válida {sample!r}")
        if not list(sub_validator.iter_errors(f"{sample}{suffix}")):
            raise AssertionError(
                f"FAIL_CLOSED: subschema de {date_field} (sem const) aceitou {sample + suffix!r}"
            )


@pytest.mark.parametrize(
    ("vector_name", "raw_payload", "expected_message_fragment"),
    [
        ("nfc_key_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}', "NFC"),
        ("ieee754_overflow", '{"ttl_ns": 1e309}', "não finito"),
        ("utf8_surrogate", r'{"spt_txn_id": "\ud800"}', "surrogate"),
    ],
)
def test_spt_txn_cli_rejects_f01_nfc_overflow_surrogate(
    tmp_path: Path,
    vector_name: str,
    raw_payload: str,
    expected_message_fragment: str,
) -> None:
    """Teste consumidor fail-closed F0.1: rejeita colisão NFC, overflow 1e309 e surrogate \\ud800."""
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    payload_file = tmp_path / f"f01_{vector_name}.json"
    payload_file.write_text(raw_payload, encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--payload",
            str(payload_file),
            "--evaluation-date",
            "2027-12-31",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1, (
        f"FAIL_CLOSED: vetor F0.1 `{vector_name}` deveria retornar exit 1: "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )
    report = json.loads(proc.stdout)
    assert report.get("passed") is False
    assert report.get("status") == "REJECTED_FAIL_CLOSED"
    assert report.get("python_optimize") is True
    assert any(
        item.get("code") == "AND_SPT_JSON_PARSE_ERROR"
        and expected_message_fragment in item.get("message", "")
        for item in report.get("violations", [])
    ), f"violação F0.1 esperada ausente para `{vector_name}`: {report.get('violations')!r}"

    self_test_proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert self_test_proc.returncode == 0, self_test_proc.stdout + self_test_proc.stderr
    self_test_report = json.loads(self_test_proc.stdout)
    assert self_test_report.get("passed") is True
    vectors_by_name = {
        vec["name"]: vec for vec in self_test_report.get("self_test_summary", {}).get("vectors", [])
    }
    for expected_vector in (
        "negative_f01_nfc_key_collision",
        "negative_f01_ieee754_overflow",
        "negative_f01_utf8_surrogate",
    ):
        assert vectors_by_name[expected_vector]["passed"] is True
