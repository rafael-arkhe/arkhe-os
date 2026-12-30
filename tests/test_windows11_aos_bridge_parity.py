"""Suíte consumidora cruzada fail-closed de paridade Windows 11 & WSL2 <-> Arkhe-OS.

Carrega diretamente do disco:
- `docs/contracts/AOS-AUTH-001.schema.json`
- `docs/contracts/AOS-EFFECT-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`
- `docs/contracts/windows11-aos-bridge-mapping-v0.1.json`

Valida paridade estrita entre `DOMAIN-A` (`ARKHE_GOVERNANCE`) e os 4 contratos canônicos de
`dHi93Ie89Sc`, garantindo que todos os enums fechados, campos obrigatórios, invariantes
(`AUTHORIZATION_INDETERMINATE` fail-closed, `verifier_identity != executor_identity`,
`EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED`, `ACKNOWLEDGED -> COMPLETED`
proibida, `IdempotencyMode`, `C1–C11`, `F1–F7`, `blind_retry_attempted=false`,
`grants_arkhe_authority=false`, `Identity != Capability` e `WindowsAuthority != WSLAuthority`)
existem de fato nos schemas canônicos em disco e falham fechado em qualquer deriva.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MAPPING_REL_PATH = Path("docs/contracts/windows11-aos-bridge-mapping-v0.1.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")
EFFECT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-EFFECT-001.schema.json")
RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
IDENTITY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-IDENTITY-BINDING-001.schema.json")

REQUIRED_AUTH_FIELDS: tuple[str, ...] = (
    "arguments_digest",
    "revocation_epoch",
    "nonce",
    "process_start_identity",
    "parent_capability_id",
    "delegation_depth",
    "monotonic_deadline_ns",
)

REQUIRED_PROCESS_START_IDENTITY_FIELDS: tuple[str, ...] = (
    "pid",
    "start_time_ns",
    "boot_id",
)

REQUIRED_NOMINAL_LIFECYCLE_STATES: tuple[str, ...] = (
    "PREPARED",
    "AUTHORIZED",
    "CONTAINED",
    "EXECUTING",
    "OBSERVED",
    "RECEIPTED",
)

REQUIRED_AUXILIARY_LIFECYCLE_STATES: tuple[str, ...] = (
    "DENIED",
    "INDETERMINATE",
    "CANCELLED",
    "UNCONFIRMED",
    "RECONCILIATION_REQUIRED",
    "QUARANTINED",
)

REQUIRED_DOMAIN_A_LIFECYCLE_STATES: tuple[str, ...] = (
    REQUIRED_NOMINAL_LIFECYCLE_STATES + REQUIRED_AUXILIARY_LIFECYCLE_STATES
)

REQUIRED_EXECUTION_STAGES: tuple[str, ...] = (
    "EXECUTION_ACCEPTED",
    "EXECUTION_STARTED",
    "EXECUTION_COMPLETED",
)

REQUIRED_EXECUTION_NON_EQUIVALENCES: tuple[str, ...] = (
    "EXECUTION_ACCEPTED != EXECUTION_STARTED",
    "EXECUTION_STARTED != EXECUTION_COMPLETED",
    "EXECUTION_ACCEPTED != EXECUTION_COMPLETED",
)

REQUIRED_RECOVERY_UNCERTAIN_STATES: tuple[str, ...] = (
    "UNCONFIRMED",
    "RECONCILIATION_REQUIRED",
)

REQUIRED_PRINCIPALS: tuple[str, ...] = (
    "WindowsPrincipal",
    "WSLPrincipal",
    "GuestInstancePrincipal",
    "ArkhePrincipal",
)

REQUIRED_AUTHORITY_SEPARATION_RULES: tuple[str, ...] = (
    "Identity != Capability",
    "WindowsAuthority != WSLAuthority",
    "ProtocolIdentity != ArkheAuthority",
)


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo contratual ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_canonical_schemas(
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Carrega os 4 schemas canônicos de dHi93Ie89Sc diretamente do disco."""
    auth_schema = _load_json(repo_root / AUTH_SCHEMA_REL_PATH)
    effect_schema = _load_json(repo_root / EFFECT_SCHEMA_REL_PATH)
    recovery_schema = _load_json(repo_root / RECOVERY_SCHEMA_REL_PATH)
    identity_schema = _load_json(repo_root / IDENTITY_SCHEMA_REL_PATH)
    return auth_schema, effect_schema, recovery_schema, identity_schema


def load_bridge_mapping(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o mapeamento normativo Windows 11 DOMAIN-A <-> Arkhe-OS diretamente do disco."""
    return _load_json(repo_root / MAPPING_REL_PATH)


def _extract_auth_denial_reason_enum(auth_schema: dict[str, Any]) -> list[str]:
    for clause in auth_schema.get("allOf", []):
        if_decision = clause.get("if", {}).get("properties", {}).get("decision", {})
        if "enum" in if_decision:
            return list(if_decision["enum"])
    raise ValueError("FAIL_CLOSED: regra allOf de denial_reason não encontrada em AOS-AUTH-001")


def validate_auth_parity(mapping: dict[str, Any], auth_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre ActionGate/SPT-Txn (DOMAIN-A) e AOS-AUTH-001.schema.json."""
    auth_section = mapping["domain_a_action_gate_to_aos_auth"]
    schema_decision_enum: list[str] = auth_schema["properties"]["decision"]["enum"]
    schema_denial_reason_enum = _extract_auth_denial_reason_enum(auth_schema)
    schema_required: set[str] = set(auth_schema["required"])
    schema_psi_required: set[str] = set(
        auth_schema["properties"]["process_start_identity"]["required"]
    )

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

    declared_req_fields = auth_section["required_auth_fields"]
    missing_mandated = set(REQUIRED_AUTH_FIELDS) - set(declared_req_fields)
    if missing_mandated:
        raise ValueError(
            f"FAIL_CLOSED: campos obrigatórios de AOS-AUTH-001 ausentes no mapeamento: {sorted(missing_mandated)}"
        )
    not_in_schema = set(declared_req_fields) - schema_required
    if not_in_schema:
        raise ValueError(
            f"FAIL_CLOSED: campos declarados fora de AOS-AUTH-001#/required: {sorted(not_in_schema)}"
        )

    declared_psi_fields = auth_section["required_process_start_identity_fields"]
    if set(declared_psi_fields) != set(REQUIRED_PROCESS_START_IDENTITY_FIELDS) or not set(
        declared_psi_fields
    ).issubset(schema_psi_required):
        raise ValueError(
            "FAIL_CLOSED: campos de process_start_identity divergem de AOS-AUTH-001.schema.json"
        )

    # Validação fail-closed de AUTHORIZATION_INDETERMINATE
    auth_indet = auth_section["authorization_indeterminate_policy"]
    if auth_indet.get("source_verdict") != "AUTHORIZATION_INDETERMINATE":
        raise ValueError("FAIL_CLOSED: política de AUTHORIZATION_INDETERMINATE ausente")
    if auth_indet.get("canonical_aos_auth_decision") != "INDETERMINATE":
        raise ValueError("FAIL_CLOSED: AUTHORIZATION_INDETERMINATE deve mapear para INDETERMINATE")
    if auth_indet.get("policy_unavailable_fallback") != "POLICY_UNAVAILABLE":
        raise ValueError("FAIL_CLOSED: fallback de indisponibilidade deve ser POLICY_UNAVAILABLE")
    if (
        auth_indet.get("fail_closed") is not True
        or auth_indet.get("allows_dispatch") is not False
        or auth_indet.get("equivalent_to_allow") is not False
        or auth_indet.get("requires_denial_reason") is not True
    ):
        raise ValueError(
            "FAIL_CLOSED: AUTHORIZATION_INDETERMINATE deve ser fail-closed e nunca equivaler a ALLOW"
        )

    verdict_mappings = auth_section["verdict_mappings"]
    mapped_decisions = [item["aos_auth_decision"] for item in verdict_mappings]
    mapped_sources = [item["action_gate_spt_txn_verdict"] for item in verdict_mappings]

    if mapped_decisions != schema_decision_enum:
        raise ValueError(
            "FAIL_CLOSED: verdict_mappings.aos_auth_decision não bate 1:1 com AOS-AUTH-001: "
            f"{mapped_decisions!r} != {schema_decision_enum!r}"
        )

    if mapped_sources != schema_decision_enum:
        raise ValueError(
            "FAIL_CLOSED: action_gate_spt_txn_verdict deve cobrir exatamente o enum fechado de "
            f"AOS-AUTH-001: {mapped_sources!r}"
        )

    by_decision = {item["aos_auth_decision"]: item for item in verdict_mappings}

    for non_allow in schema_denial_reason_enum:
        entry = by_decision[non_allow]
        if (
            not entry["fail_closed"]
            or entry["allows_dispatch"]
            or not entry["requires_denial_reason"]
        ):
            raise ValueError(
                f"FAIL_CLOSED: decisão {non_allow} deve ser fail-closed, bloquear despacho e exigir denial_reason"
            )

    rha = by_decision["REQUIRES_HUMAN_APPROVAL"]
    if not rha["requires_human_approval_reference"]:
        raise ValueError(
            "FAIL_CLOSED: REQUIRES_HUMAN_APPROVAL deve exigir approval_reference vinculada"
        )

    allow_entry = by_decision["ALLOW"]
    if allow_entry["requires_denial_reason"] or not allow_entry["allows_dispatch"]:
        raise ValueError("FAIL_CLOSED: ALLOW deve permitir despacho sem exigir denial_reason")

    aliases = auth_section["spt_txn_fail_closed_aliases"]
    alias_map = {item["source_verdict"]: item for item in aliases}
    if "AUTHORIZATION_INDETERMINATE" not in alias_map:
        raise ValueError(
            "FAIL_CLOSED: alias AUTHORIZATION_INDETERMINATE ausente em spt_txn_fail_closed_aliases"
        )
    for alias_name, alias_entry in alias_map.items():
        if alias_entry["aos_auth_decision"] not in {"INDETERMINATE", "POLICY_UNAVAILABLE"}:
            raise ValueError(
                f"FAIL_CLOSED: alias {alias_name} deve mapear apenas para INDETERMINATE ou POLICY_UNAVAILABLE"
            )
        if (
            alias_entry["fail_closed"] is not True
            or alias_entry["allows_dispatch"] is not False
            or alias_entry["requires_denial_reason"] is not True
        ):
            raise ValueError(f"FAIL_CLOSED: alias {alias_name} violou política fail-closed")


def validate_effect_parity(mapping: dict[str, Any], effect_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre o ciclo de vida de efeitos DOMAIN-A e AOS-EFFECT-001."""
    effect_section = mapping["domain_a_effect_lifecycle_to_aos_effect"]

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
    schema_outcome_req: set[str] = set(effect_schema["$defs"]["OutcomeReport"]["required"])
    schema_signed_req: set[str] = set(effect_schema["$defs"]["SignedOutcomeReport"]["required"])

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

    if not set(effect_section["outcome_report_required_fields"]).issubset(schema_outcome_req):
        raise ValueError(
            "FAIL_CLOSED: outcome_report_required_fields referencia campo ausente em OutcomeReport"
        )
    if not set(effect_section["signed_outcome_report_required_fields"]).issubset(schema_signed_req):
        raise ValueError(
            "FAIL_CLOSED: signed_outcome_report_required_fields referencia campo ausente em SignedOutcomeReport"
        )

    # Separação EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED
    stage_sep = effect_section["execution_stage_separation"]
    if tuple(stage_sep["stages"]) != REQUIRED_EXECUTION_STAGES:
        raise ValueError(
            "FAIL_CLOSED: estágios de execução devem preservar EXECUTION_ACCEPTED, EXECUTION_STARTED e EXECUTION_COMPLETED"
        )
    missing_non_eq = set(REQUIRED_EXECUTION_NON_EQUIVALENCES) - set(
        stage_sep["pairwise_non_equivalence"]
    )
    if missing_non_eq:
        raise ValueError(
            f"FAIL_CLOSED: não-equivalências de estágio de execução ausentes: {sorted(missing_non_eq)}"
        )
    if stage_sep.get("acknowledged_to_completed_forbidden") is not True:
        raise ValueError("FAIL_CLOSED: proibição de ACKNOWLEDGED -> COMPLETED deve ser True")
    stage_map = stage_sep["stage_to_aos_effect_state"]
    if (
        stage_map.get("EXECUTION_ACCEPTED") != "ACKNOWLEDGED"
        or stage_map.get("EXECUTION_STARTED") != "DISPATCHING"
        or stage_map.get("EXECUTION_COMPLETED") != "COMPLETED"
    ):
        raise ValueError(
            "FAIL_CLOSED: mapeamento de estágios EXECUTION_* diverge dos estados canônicos de AOS-EFFECT-001"
        )
    if len(set(stage_map.values())) != 3:
        raise ValueError(
            "FAIL_CLOSED: EXECUTION_ACCEPTED, EXECUTION_STARTED e EXECUTION_COMPLETED devem mapear para estados distintos"
        )

    # Validação da sequência nominal e estados auxiliares DOMAIN-A
    if tuple(effect_section["nominal_lifecycle_sequence"]) != REQUIRED_NOMINAL_LIFECYCLE_STATES:
        raise ValueError(
            "FAIL_CLOSED: sequência nominal PREPARED -> AUTHORIZED -> CONTAINED -> EXECUTING -> OBSERVED -> RECEIPTED alterada"
        )
    if tuple(effect_section["auxiliary_lifecycle_states"]) != REQUIRED_AUXILIARY_LIFECYCLE_STATES:
        raise ValueError("FAIL_CLOSED: estados auxiliares de DOMAIN-A alterados")

    state_mappings = effect_section["state_mappings"]
    domain_states = [item["domain_a_state"] for item in state_mappings]
    if len(domain_states) != len(set(domain_states)):
        raise ValueError("FAIL_CLOSED: estados DOMAIN-A duplicados em state_mappings")

    missing_domain = set(REQUIRED_DOMAIN_A_LIFECYCLE_STATES) - set(domain_states)
    if missing_domain:
        raise ValueError(
            f"FAIL_CLOSED: estados DOMAIN-A obrigatórios ausentes: {sorted(missing_domain)}"
        )

    covered_canonical: set[str] = set()
    for item in state_mappings:
        target = item["aos_effect_state"]
        if target not in schema_effect_states:
            raise ValueError(
                f"FAIL_CLOSED: estado destino {target!r} fora de AOS-EFFECT-001#/$defs/EffectState"
            )
        covered_list = item["covered_aos_effect_states"]
        if target not in covered_list:
            raise ValueError(
                f"FAIL_CLOSED: estado primário {target!r} ausente em covered_aos_effect_states"
            )
        invalid_covered = set(covered_list) - schema_effect_states
        if invalid_covered:
            raise ValueError(
                f"FAIL_CLOSED: estados cobertos fora de AOS-EFFECT-001#/$defs/EffectState: {sorted(invalid_covered)}"
            )
        covered_canonical.update(covered_list)

    uncovered_canonical = schema_effect_states - covered_canonical
    if uncovered_canonical:
        raise ValueError(
            f"FAIL_CLOSED: estados canônicos de AOS-EFFECT-001 sem cobertura DOMAIN-A: {sorted(uncovered_canonical)}"
        )

    by_domain = {item["domain_a_state"]: item for item in state_mappings}
    if by_domain["INDETERMINATE"]["aos_effect_state"] != "UNCONFIRMED":
        raise ValueError(
            "FAIL_CLOSED: INDETERMINATE em DOMAIN-A deve mapear fail-closed para UNCONFIRMED"
        )
    if by_domain["RECONCILIATION_REQUIRED"]["aos_effect_state"] != "UNCONFIRMED":
        raise ValueError(
            "FAIL_CLOSED: RECONCILIATION_REQUIRED deve mapear fail-closed para UNCONFIRMED"
        )
    if by_domain["QUARANTINED"]["aos_effect_state"] != "CONTAINED":
        raise ValueError("FAIL_CLOSED: QUARANTINED deve mapear fail-closed para CONTAINED")
    if by_domain["CANCELLED"]["aos_effect_state"] != "CANCELLED_BEFORE_DISPATCH":
        raise ValueError("FAIL_CLOSED: CANCELLED deve mapear para CANCELLED_BEFORE_DISPATCH")
    if not by_domain["OBSERVED"]["requires_independent_verifier"]:
        raise ValueError("FAIL_CLOSED: OBSERVED deve exigir verificador independente")
    if not by_domain["RECEIPTED"]["requires_independent_verifier"]:
        raise ValueError("FAIL_CLOSED: RECEIPTED deve exigir verificador independente")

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
        "ACKNOWLEDGED",
        "COMPLETED",
        "ALWAYS_DIRECT_WITHOUT_VERIFICATION",
    ) not in mapped_contract_forbidden:
        raise ValueError("FAIL_CLOSED: proibição ACKNOWLEDGED -> COMPLETED ausente")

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
    if ("ACKNOWLEDGED", "COMPLETED") not in mapped_sm_forbidden:
        raise ValueError(
            "FAIL_CLOSED: proibição ACKNOWLEDGED -> COMPLETED ausente em state_machine_forbidden_transitions"
        )


def validate_recovery_parity(mapping: dict[str, Any], recovery_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre UNCONFIRMED/RECONCILIATION_REQUIRED e AOS-RECOVERY-001."""
    rec_section = mapping["domain_a_recovery_to_aos_recovery"]

    schema_idempotency_modes: list[str] = recovery_schema["$defs"]["IdempotencyMode"]["enum"]
    schema_wal_idempotency_modes: list[str] = recovery_schema["$defs"]["WalIdempotencyMode"]["enum"]
    schema_c_criteria: list[str] = recovery_schema["$defs"]["CompletionCriterion"]["enum"]
    schema_f_criteria: list[str] = recovery_schema["$defs"]["FailureCriterion"]["enum"]
    schema_stages: list[str] = recovery_schema["$defs"]["RecoveryStage"]["enum"]
    schema_pending_states: set[str] = set(recovery_schema["$defs"]["PendingEffectState"]["enum"])
    schema_resolved_states: set[str] = set(recovery_schema["$defs"]["ResolvedEffectState"]["enum"])
    schema_decisions: set[str] = set(recovery_schema["$defs"]["ReconciliationDecision"]["enum"])
    schema_os_states: set[str] = set(recovery_schema["$defs"]["OsState"]["enum"])
    schema_allowed_os: dict[str, list[str]] = recovery_schema["x-os-transition-matrix"][
        "allowed_transitions"
    ]
    schema_blind_retry_const: bool = recovery_schema["$defs"]["ReconciliationEntry"]["properties"][
        "blind_retry_attempted"
    ]["const"]

    if rec_section["idempotency_modes"] != schema_idempotency_modes:
        raise ValueError("FAIL_CLOSED: idempotency_modes diverge de AOS-RECOVERY-001")
    if rec_section["wal_idempotency_modes"] != schema_wal_idempotency_modes:
        raise ValueError("FAIL_CLOSED: wal_idempotency_modes diverge de AOS-RECOVERY-001")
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

    # Políticas por IdempotencyMode (sem retry cego)
    mode_policies = rec_section["idempotency_mode_policies"]
    policy_modes = [p["idempotency_mode"] for p in mode_policies]
    if policy_modes != schema_idempotency_modes:
        raise ValueError(
            "FAIL_CLOSED: idempotency_mode_policies deve cobrir 1:1 o enum IdempotencyMode de AOS-RECOVERY-001"
        )
    for policy in mode_policies:
        mode = policy["idempotency_mode"]
        if policy.get("blind_retry_permitted") is not False:
            raise ValueError(f"FAIL_CLOSED: modo {mode} não pode permitir retry cego")
        if policy.get("requires_independent_evidence_before_promotion") is not True:
            raise ValueError(
                f"FAIL_CLOSED: modo {mode} deve exigir evidência independente antes de promoção"
            )
        invalid_dec = set(policy["allowed_reconciliation_decisions"]) - schema_decisions
        if invalid_dec or not policy["allowed_reconciliation_decisions"]:
            raise ValueError(f"FAIL_CLOSED: decisões inválidas para {mode}: {sorted(invalid_dec)}")

    # Vínculos de UNCONFIRMED e RECONCILIATION_REQUIRED
    bindings = rec_section["uncertain_state_bindings"]
    bound_states = [b["domain_a_state"] for b in bindings]
    if tuple(bound_states) != REQUIRED_RECOVERY_UNCERTAIN_STATES:
        raise ValueError(
            f"FAIL_CLOSED: uncertain_state_bindings deve vincular {REQUIRED_RECOVERY_UNCERTAIN_STATES!r}, obtido {bound_states!r}"
        )

    for binding in bindings:
        state_name = binding["domain_a_state"]
        if binding.get("blind_retry_permitted") is not False:
            raise ValueError(f"FAIL_CLOSED: {state_name} proíbe retry cego")
        if set(binding["idempotency_modes_governed"]) != set(schema_idempotency_modes):
            raise ValueError(
                f"FAIL_CLOSED: {state_name} deve cobrir todos os modos de IdempotencyMode"
            )
        if binding["completion_criteria_required"] != schema_c_criteria:
            raise ValueError(f"FAIL_CLOSED: {state_name} deve exigir C1–C11 completos")
        if binding["failure_criteria_required"] != schema_f_criteria:
            raise ValueError(f"FAIL_CLOSED: {state_name} deve exigir F1–F7 completos")
        if binding["aos_recovery_stages"] != schema_stages:
            raise ValueError(f"FAIL_CLOSED: {state_name} deve cobrir todos os estágios R0–R8")
        invalid_pending = set(binding["aos_pending_effect_states"]) - schema_pending_states
        if invalid_pending or not binding["aos_pending_effect_states"]:
            raise ValueError(
                f"FAIL_CLOSED: {state_name} possui PendingEffectState inválido: {sorted(invalid_pending)}"
            )
        invalid_resolved = set(binding["allowed_resolved_states"]) - schema_resolved_states
        if invalid_resolved or not binding["allowed_resolved_states"]:
            raise ValueError(
                f"FAIL_CLOSED: {state_name} possui ResolvedEffectState inválido: {sorted(invalid_resolved)}"
            )

    # Verifica transições proibidas do OS contra §13.2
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


def validate_identity_binding_parity(
    mapping: dict[str, Any],
    identity_schema: dict[str, Any],
    auth_schema: dict[str, Any],
    effect_schema: dict[str, Any],
    recovery_schema: dict[str, Any],
) -> None:
    """Valida paridade estrita entre os 4 principais DOMAIN-A e AOS-IDENTITY-BINDING-001."""
    id_section = mapping["domain_a_principals_to_aos_identity_binding"]

    schema_grants_const: bool = identity_schema["properties"]["grants_arkhe_authority"]["const"]
    schema_versions: list[str] = identity_schema["properties"]["schema_version"]["enum"]
    schema_required: set[str] = set(identity_schema["required"])
    schema_lifecycle: list[str] = identity_schema["$defs"]["IdentityLifecycleState"]["enum"]
    schema_proto_types: list[str] = identity_schema["$defs"]["ProtocolIdentityType"]["enum"]
    schema_not_equiv: list[str] = identity_schema["$defs"]["BindingScopeDeclaration"]["properties"][
        "not_equivalent_to"
    ]["items"]["enum"]
    schema_forb_unscoped: dict[str, str] = identity_schema["$defs"]["ScopedVerificationAssertion"][
        "x-forbidden-unscoped-status"
    ]
    schema_core_refs = identity_schema["$defs"]["ImmutableCoreContractRefs"]["properties"]
    expected_core_refs = {
        "auth_contract_id": schema_core_refs["auth_contract_id"]["const"],
        "effect_contract_id": schema_core_refs["effect_contract_id"]["const"],
        "recovery_contract_id": schema_core_refs["recovery_contract_id"]["const"],
    }

    if id_section.get("grants_arkhe_authority") is not False or schema_grants_const is not False:
        raise ValueError(
            "FAIL_CLOSED: grants_arkhe_authority deve ser estritamente False conforme AOS-IDENTITY-BINDING-001"
        )
    if id_section["supported_schema_versions"] != schema_versions:
        raise ValueError(
            "FAIL_CLOSED: supported_schema_versions diverge de AOS-IDENTITY-BINDING-001"
        )
    if not set(id_section["required_identity_binding_fields"]).issubset(schema_required):
        raise ValueError(
            "FAIL_CLOSED: required_identity_binding_fields referencia campo ausente em AOS-IDENTITY-BINDING-001#/required"
        )
    if id_section["lifecycle_states"] != schema_lifecycle:
        raise ValueError(
            "FAIL_CLOSED: lifecycle_states diverge de AOS-IDENTITY-BINDING-001#/$defs/IdentityLifecycleState"
        )
    if id_section["protocol_identity_types"] != schema_proto_types:
        raise ValueError(
            "FAIL_CLOSED: protocol_identity_types diverge de AOS-IDENTITY-BINDING-001#/$defs/ProtocolIdentityType"
        )
    if id_section["not_equivalent_to"] != schema_not_equiv:
        raise ValueError(
            "FAIL_CLOSED: not_equivalent_to diverge de AOS-IDENTITY-BINDING-001#/$defs/BindingScopeDeclaration"
        )
    if id_section["forbidden_unscoped_status"] != schema_forb_unscoped:
        raise ValueError(
            "FAIL_CLOSED: forbidden_unscoped_status diverge de ScopedVerificationAssertion"
        )

    # Verifica $id cruzado contra os outros 3 schemas canônicos em disco
    if id_section["immutable_contract_refs"] != expected_core_refs:
        raise ValueError("FAIL_CLOSED: immutable_contract_refs diverge de AOS-IDENTITY-BINDING-001")
    if (
        expected_core_refs["auth_contract_id"] != auth_schema["$id"]
        or expected_core_refs["effect_contract_id"] != effect_schema["$id"]
        or expected_core_refs["recovery_contract_id"] != recovery_schema["$id"]
    ):
        raise ValueError(
            "FAIL_CLOSED: immutable_contract_refs diverge dos $id canônicos carregados do disco"
        )

    missing_sep_rules = set(REQUIRED_AUTHORITY_SEPARATION_RULES) - set(
        id_section["authority_separation_rules"]
    )
    if missing_sep_rules:
        raise ValueError(
            f"FAIL_CLOSED: regras de separação de autoridade ausentes: {sorted(missing_sep_rules)}"
        )

    # Valida os 4 principais obrigatórios
    bindings = id_section["principal_bindings"]
    principal_types = [b["principal_type"] for b in bindings]
    if tuple(principal_types) != REQUIRED_PRINCIPALS:
        raise ValueError(
            f"FAIL_CLOSED: principal_bindings deve cobrir {REQUIRED_PRINCIPALS!r}, obtido {principal_types!r}"
        )

    for binding in bindings:
        ptype = binding["principal_type"]
        if binding.get("grants_arkhe_authority") is not False:
            raise ValueError(f"FAIL_CLOSED: principal {ptype} violou grants_arkhe_authority=False")
        if binding.get("identity_equals_capability") is not False:
            raise ValueError(f"FAIL_CLOSED: principal {ptype} violou Identity != Capability")
        if binding.get("transfers_authority_across_windows_wsl_boundary") is not False:
            raise ValueError(
                f"FAIL_CLOSED: principal {ptype} violou WindowsAuthority != WSLAuthority"
            )
        if binding.get("requires_aos_auth_token_for_effects") is not True:
            raise ValueError(
                f"FAIL_CLOSED: principal {ptype} deve exigir token AOS-AUTH-001 para efeitos"
            )
        if binding.get("revoked_or_unknown_requires_null_authority_token") is not True:
            raise ValueError(
                f"FAIL_CLOSED: principal {ptype} deve anular authority_token_ref em REVOKED/UNKNOWN"
            )
        invalid_proto = set(binding["allowed_protocol_identity_types"]) - set(schema_proto_types)
        if invalid_proto or not binding["allowed_protocol_identity_types"]:
            raise ValueError(
                f"FAIL_CLOSED: principal {ptype} possui ProtocolIdentityType inválido: {sorted(invalid_proto)}"
            )
        invalid_lc = set(binding["allowed_lifecycle_states"]) - set(schema_lifecycle)
        if invalid_lc or not binding["allowed_lifecycle_states"]:
            raise ValueError(
                f"FAIL_CLOSED: principal {ptype} possui IdentityLifecycleState inválido: {sorted(invalid_lc)}"
            )


def validate_bridge_mapping(
    mapping: dict[str, Any],
    auth_schema: dict[str, Any],
    effect_schema: dict[str, Any],
    recovery_schema: dict[str, Any],
    identity_schema: dict[str, Any],
) -> None:
    """Valida paridade completa de windows11-aos-bridge-mapping-v0.1.json contra os 4 schemas."""
    if mapping.get("source_domain") != "DOMAIN-A":
        raise ValueError("FAIL_CLOSED: source_domain deve ser DOMAIN-A")
    if mapping.get("source_governance_plane") != "ARKHE_GOVERNANCE":
        raise ValueError("FAIL_CLOSED: source_governance_plane deve ser ARKHE_GOVERNANCE")

    sources = mapping.get("canonical_contract_sources", {})
    if sources.get("source_loop_id") != "dHi93Ie89Sc":
        raise ValueError("FAIL_CLOSED: referência ao loop canônico dHi93Ie89Sc ausente")
    if sources.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError("FAIL_CLOSED: política de imutabilidade dos schemas canônicos ausente")

    expected_schema_paths = {
        "AOS-AUTH-001": AUTH_SCHEMA_REL_PATH.as_posix(),
        "AOS-EFFECT-001": EFFECT_SCHEMA_REL_PATH.as_posix(),
        "AOS-RECOVERY-001": RECOVERY_SCHEMA_REL_PATH.as_posix(),
        "AOS-IDENTITY-BINDING-001": IDENTITY_SCHEMA_REL_PATH.as_posix(),
    }
    if sources.get("schemas") != expected_schema_paths:
        raise ValueError(
            "FAIL_CLOSED: mapa de caminhos dos 4 schemas canônicos diverge do esperado"
        )

    validate_auth_parity(mapping, auth_schema)
    validate_effect_parity(mapping, effect_schema)
    validate_recovery_parity(mapping, recovery_schema)
    validate_identity_binding_parity(
        mapping, identity_schema, auth_schema, effect_schema, recovery_schema
    )


# ---------------------------------------------------------------------------
# Testes positivos (paridade real com os 4 schemas canônicos no disco)
# ---------------------------------------------------------------------------


def test_canonical_schemas_and_bridge_mapping_exist_on_disk() -> None:
    assert (REPO_ROOT / AUTH_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / EFFECT_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / RECOVERY_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / IDENTITY_SCHEMA_REL_PATH).is_file()
    assert (REPO_ROOT / MAPPING_REL_PATH).is_file()


def test_full_windows11_aos_bridge_parity_against_disk_schemas() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mapping = load_bridge_mapping()
    validate_bridge_mapping(mapping, auth_schema, effect_schema, recovery_schema, identity_schema)


# ---------------------------------------------------------------------------
# Testes negativos / consumidores fail-closed (provam que qualquer deriva falha)
# ---------------------------------------------------------------------------


def test_missing_mapping_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        load_bridge_mapping(repo_root=tmp_path)


def test_missing_canonical_schema_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        load_canonical_schemas(repo_root=tmp_path)


@pytest.mark.parametrize("required_field", REQUIRED_AUTH_FIELDS)
def test_omitting_required_aos_auth_field_fails_closed(required_field: str) -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_action_gate_to_aos_auth"]["required_auth_fields"].remove(required_field)

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_authorization_indeterminate_allowing_dispatch_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_action_gate_to_aos_auth"]["authorization_indeterminate_policy"][
        "allows_dispatch"
    ] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


@pytest.mark.parametrize("fail_closed_verdict", ["INDETERMINATE", "POLICY_UNAVAILABLE"])
def test_indeterminate_or_policy_unavailable_allowing_dispatch_fails_closed(
    fail_closed_verdict: str,
) -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    for item in mutated["domain_a_action_gate_to_aos_auth"]["verdict_mappings"]:
        if item["aos_auth_decision"] == fail_closed_verdict:
            item["allows_dispatch"] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_weakening_verifier_identity_rule_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_effect_lifecycle_to_aos_effect"]["independent_verification_rule"] = (
        "verifier_identity == executor_identity"
    )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_collapsing_execution_stages_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_effect_lifecycle_to_aos_effect"]["execution_stage_separation"][
        "stage_to_aos_effect_state"
    ]["EXECUTION_ACCEPTED"] = "COMPLETED"

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_removing_acknowledged_to_completed_prohibition_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_effect_lifecycle_to_aos_effect"]["contract_forbidden_transitions"] = [
        t
        for t in mutated["domain_a_effect_lifecycle_to_aos_effect"][
            "contract_forbidden_transitions"
        ]
        if not (t["from"] == "ACKNOWLEDGED" and t["to"] == "COMPLETED")
    ]

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_unknown_effect_target_state_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    for item in mutated["domain_a_effect_lifecycle_to_aos_effect"]["state_mappings"]:
        if item["domain_a_state"] == "QUARANTINED":
            item["aos_effect_state"] = "QUARANTINED"

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_enabling_blind_retry_in_recovery_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_recovery_to_aos_recovery"]["idempotency_mode_policies"][0][
        "blind_retry_permitted"
    ] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_missing_c1_c11_or_f1_f7_criterion_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()

    mutated_c = copy.deepcopy(load_bridge_mapping())
    mutated_c["domain_a_recovery_to_aos_recovery"]["uncertain_state_bindings"][0][
        "completion_criteria_required"
    ].remove("C6")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated_c, auth_schema, effect_schema, recovery_schema, identity_schema
        )

    mutated_f = copy.deepcopy(load_bridge_mapping())
    mutated_f["domain_a_recovery_to_aos_recovery"]["uncertain_state_bindings"][1][
        "failure_criteria_required"
    ].remove("F4")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated_f, auth_schema, effect_schema, recovery_schema, identity_schema
        )


@pytest.mark.parametrize("principal_name", REQUIRED_PRINCIPALS)
def test_principal_granting_arkhe_authority_fails_closed(principal_name: str) -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    for item in mutated["domain_a_principals_to_aos_identity_binding"]["principal_bindings"]:
        if item["principal_type"] == principal_name:
            item["grants_arkhe_authority"] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_collapsing_windows_and_wsl_authority_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_principals_to_aos_identity_binding"]["principal_bindings"][0][
        "transfers_authority_across_windows_wsl_boundary"
    ] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )


def test_drifted_immutable_contract_ref_fails_closed() -> None:
    auth_schema, effect_schema, recovery_schema, identity_schema = load_canonical_schemas()
    mutated = copy.deepcopy(load_bridge_mapping())
    mutated["domain_a_principals_to_aos_identity_binding"]["immutable_contract_refs"][
        "auth_contract_id"
    ] = "https://example.invalid/AOS-AUTH-001.schema.json"

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_mapping(
            mutated, auth_schema, effect_schema, recovery_schema, identity_schema
        )
