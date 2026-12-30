"""Suíte consumidora fail-closed de paridade de governança P7/P8 e política MAC do ARKHE-LINUX.

Carrega diretamente do disco, em modo estritamente read-only:
- `docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json`
- `docs/contracts/AOS-AUTH-001.schema.json`
- `docs/contracts/AOS-EFFECT-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`
- `docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json`
- `docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json`
- `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`

Falha imediatamente em modo fail-closed em qualquer deriva de enum, permissão implícita para
`P8 AGI.go` (`AL-I03`), enfraquecimento de revogação por `revocation_epoch` (`AL-I06`),
habilitação paralela de AppArmor ou afrouxamento de `SELinux enforcing` exclusivo
(`Bloqueio #7` / `AK-PD-08`), ou remoção das travas `ARKHE_GOVERNANCE=NOT_IMPLEMENTED` e
`AGI_RUNTIME=NOT_INTEGRATED`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_REL_PATH = Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json")
KERNEL_TREE_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md")

CANONICAL_SCHEMA_PATHS: dict[str, tuple[str, Path]] = {
    "AOS-AUTH-001": ("dHi93Ie89Sc", Path("docs/contracts/AOS-AUTH-001.schema.json")),
    "AOS-EFFECT-001": ("dHi93Ie89Sc", Path("docs/contracts/AOS-EFFECT-001.schema.json")),
    "AOS-RECOVERY-001": ("dHi93Ie89Sc", Path("docs/contracts/AOS-RECOVERY-001.schema.json")),
    "AOS-IDENTITY-BINDING-001": (
        "dHi93Ie89Sc",
        Path("docs/contracts/AOS-IDENTITY-BINDING-001.schema.json"),
    ),
    "AGI-GO-IDENTITY-LINEAGE-001": (
        "Zxm3ID9Ng70",
        Path("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json"),
    ),
    "AGI-GO-RESOURCE-GOVERNANCE-001": (
        "Zxm3ID9Ng70",
        Path("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json"),
    ),
}

EXPECTED_SUBSYSTEM_COUNT = 10
REQUIRED_SUBSYSTEM_NAMES: tuple[str, ...] = (
    "Arkhe Identity",
    "Arkhe Authority",
    "Arkhe ActionGate",
    "Arkhe Containment",
    "Arkhe Evidence",
    "AGI.go Runtime",
)
REQUIRED_INVARIANTS: tuple[str, ...] = (
    "AL-I02",
    "AL-I03",
    "AL-I04",
    "AL-I05",
    "AL-I06",
    "AL-I07",
    "AL-I11",
)


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo contratual ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_bridge_map(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o mapa normativo ARKHE-LINUX diretamente do disco."""
    return _load_json(repo_root / BRIDGE_REL_PATH)


def load_canonical_schemas(repo_root: Path = REPO_ROOT) -> dict[str, dict[str, Any]]:
    """Carrega os 6 schemas canônicos reais (dHi93Ie89Sc e Zxm3ID9Ng70) em modo read-only."""
    return {
        name: _load_json(repo_root / rel_path)
        for name, (_, rel_path) in CANONICAL_SCHEMA_PATHS.items()
    }


def load_kernel_source_tree_doc(repo_root: Path = REPO_ROOT) -> str:
    """Carrega o documento ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md em modo read-only."""
    path = repo_root / KERNEL_TREE_REL_PATH
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: documento de referência ausente: {path}")
    return path.read_text(encoding="utf-8")


def _extract_auth_denial_reason_enum(auth_schema: dict[str, Any]) -> list[str]:
    for clause in auth_schema.get("allOf", []):
        if_decision = clause.get("if", {}).get("properties", {}).get("decision", {})
        if "enum" in if_decision:
            return list(if_decision["enum"])
    raise ValueError("FAIL_CLOSED: regra allOf de denial_reason não encontrada em AOS-AUTH-001")


def validate_locks(bridge: dict[str, Any]) -> None:
    """Valida preservação obrigatória das travas epistêmicas e de integração."""
    locks = bridge.get("epistemic_and_integration_locks", {})
    if locks.get("ARKHE_GOVERNANCE") != "NOT_IMPLEMENTED":
        raise ValueError(
            "FAIL_CLOSED: trava obrigatória ARKHE_GOVERNANCE=NOT_IMPLEMENTED ausente ou adulterada"
        )
    if locks.get("AGI_RUNTIME") != "NOT_INTEGRATED":
        raise ValueError(
            "FAIL_CLOSED: trava obrigatória AGI_RUNTIME=NOT_INTEGRATED ausente ou adulterada"
        )
    if locks.get("canonical_schemas_mutation_policy") != (
        "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"
    ):
        raise ValueError("FAIL_CLOSED: política READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS ausente")
    if locks.get("fail_closed_default") is not True:
        raise ValueError("FAIL_CLOSED: fail_closed_default deve ser True")
    if locks.get("unknown_field_or_enum_policy") != "REJECT_FAIL_CLOSED":
        raise ValueError("FAIL_CLOSED: unknown_field_or_enum_policy deve ser REJECT_FAIL_CLOSED")


def validate_canonical_sources(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
    kernel_doc_text: str,
) -> None:
    """Valida vínculos read-only aos 6 schemas canônicos e à referência AK-PD-08."""
    sources = bridge.get("canonical_contract_sources", {})
    if sources.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError("FAIL_CLOSED: mutation_policy deve proibir mutação de schemas canônicos")

    source_loops = sources.get("source_loops", {})
    for loop_id in ("dHi93Ie89Sc", "Zxm3ID9Ng70"):
        loop_entry = source_loops.get(loop_id)
        if not loop_entry or loop_entry.get("access_mode") != "READ_ONLY":
            raise ValueError(f"FAIL_CLOSED: loop {loop_id} deve estar vinculado em modo READ_ONLY")

    for schema_name, (expected_loop, rel_path) in CANONICAL_SCHEMA_PATHS.items():
        loop_schemas = source_loops[expected_loop].get("schemas", {})
        ref = loop_schemas.get(schema_name)
        if not ref:
            raise ValueError(
                f"FAIL_CLOSED: schema canônico {schema_name} ausente no loop {expected_loop}"
            )
        if ref.get("path") != rel_path.as_posix():
            raise ValueError(
                f"FAIL_CLOSED: caminho divergente para {schema_name}: "
                f"{ref.get('path')!r} != {rel_path.as_posix()!r}"
            )
        disk_id = schemas[schema_name].get("$id")
        if ref.get("schema_id") != disk_id:
            raise ValueError(
                f"FAIL_CLOSED: $id divergente para {schema_name}: "
                f"{ref.get('schema_id')!r} != {disk_id!r}"
            )

    kernel_ref = source_loops["dHi93Ie89Sc"].get("kernel_source_tree_reference", {})
    if kernel_ref.get("path") != KERNEL_TREE_REL_PATH.as_posix():
        raise ValueError("FAIL_CLOSED: referência a ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md")
    if kernel_ref.get("reconciled_decision_id") != "AK-PD-08":
        raise ValueError("FAIL_CLOSED: reconciled_decision_id deve ser AK-PD-08")
    if kernel_ref.get("upstream_doc_mutated") is not False:
        raise ValueError("FAIL_CLOSED: documento upstream AK-PD-08 não pode ser mutado")
    if "`AK-PD-08`" not in kernel_doc_text or "`PENDING`" not in kernel_doc_text:
        raise ValueError(
            "FAIL_CLOSED: referência AK-PD-08 em estado PENDING não encontrada no documento base"
        )


def validate_subsystems_and_effect_path(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Valida os 10 subsistemas, invariantes AL-I02..AL-I07/AL-I11 e caminho de efeito protegido."""
    invariants = bridge.get("normative_invariants", [])
    invariant_ids = [inv["id"] for inv in invariants]
    if len(invariant_ids) != len(set(invariant_ids)):
        raise ValueError("FAIL_CLOSED: invariantes duplicados em normative_invariants")
    missing_inv = set(REQUIRED_INVARIANTS) - set(invariant_ids)
    if missing_inv:
        raise ValueError(f"FAIL_CLOSED: invariantes obrigatórios ausentes: {sorted(missing_inv)}")

    subsystems = bridge.get("arkhe_linux_subsystems", [])
    if bridge.get("arkhe_linux_subsystems_count") != EXPECTED_SUBSYSTEM_COUNT:
        raise ValueError(
            f"FAIL_CLOSED: arkhe_linux_subsystems_count deve ser {EXPECTED_SUBSYSTEM_COUNT}"
        )
    if len(subsystems) != EXPECTED_SUBSYSTEM_COUNT:
        raise ValueError(
            f"FAIL_CLOSED: esperados exatamente {EXPECTED_SUBSYSTEM_COUNT} subsistemas, "
            f"obtidos {len(subsystems)}"
        )

    indices = [s["index"] for s in subsystems]
    if indices != list(range(1, EXPECTED_SUBSYSTEM_COUNT + 1)):
        raise ValueError(f"FAIL_CLOSED: índices de subsistemas inválidos: {indices!r}")

    names = [s["name"] for s in subsystems]
    if len(names) != len(set(names)):
        raise ValueError("FAIL_CLOSED: nomes de subsistemas duplicados")

    missing_names = set(REQUIRED_SUBSYSTEM_NAMES) - set(names)
    if missing_names:
        raise ValueError(f"FAIL_CLOSED: subsistemas obrigatórios ausentes: {sorted(missing_names)}")

    covered_schemas: set[str] = set()
    authority_granters: list[str] = []
    for sub in subsystems:
        bindings = set(sub.get("read_only_schema_bindings", []))
        invalid_bindings = bindings - set(CANONICAL_SCHEMA_PATHS)
        if not bindings or invalid_bindings:
            raise ValueError(
                f"FAIL_CLOSED: subsistema {sub['name']} possui vínculos de schema inválidos: "
                f"{sorted(invalid_bindings)}"
            )
        covered_schemas.update(bindings)
        if sub.get("can_grant_authority") is True:
            authority_granters.append(sub["name"])

    if covered_schemas != set(CANONICAL_SCHEMA_PATHS):
        raise ValueError(
            "FAIL_CLOSED: schemas canônicos sem vínculo nos 10 subsistemas: "
            f"{sorted(set(CANONICAL_SCHEMA_PATHS) - covered_schemas)}"
        )
    if authority_granters != ["Arkhe Authority"]:
        raise ValueError(
            "FAIL_CLOSED: apenas 'Arkhe Authority' pode emitir autoridade; "
            f"encontrado: {authority_granters!r}"
        )

    # Caminho obrigatório de efeito protegido e paridade com AOS-EFFECT-001 / AOS-RECOVERY-001
    effect_path = bridge["protected_effect_path"]
    stages = effect_path["mandatory_ordered_stages"]
    stage_orders = [st["stage_order"] for st in stages]
    if stage_orders != list(range(1, len(stages) + 1)) or len(stages) < 6:
        raise ValueError("FAIL_CLOSED: estágios do caminho protegido fora de ordem ou incompletos")

    stage_subsystems = [st["subsystem"] for st in stages]
    for required_stage_sub in (
        "Arkhe Identity",
        "Arkhe Authority",
        "Arkhe ActionGate",
        "Arkhe Containment",
        "Arkhe Effect Ledger",
        "Arkhe Evidence",
    ):
        if required_stage_sub not in stage_subsystems:
            raise ValueError(
                f"FAIL_CLOSED: subsistema {required_stage_sub} ausente do caminho protegido"
            )

    effect_schema = schemas["AOS-EFFECT-001"]
    effect_parity = effect_path["effect_contract_parity"]
    if effect_parity["initial_state"] != effect_schema["x-state-machine"]["initial_state"]:
        raise ValueError("FAIL_CLOSED: initial_state diverge de AOS-EFFECT-001")
    if (
        effect_parity["independent_verification_rule"]
        != effect_schema["x-aos-contract"]["independent_verification_rule"]
    ):
        raise ValueError("FAIL_CLOSED: independent_verification_rule diverge de AOS-EFFECT-001")
    if effect_parity["terminal_states"] != effect_schema["x-state-machine"]["terminal_states"]:
        raise ValueError("FAIL_CLOSED: terminal_states diverge de AOS-EFFECT-001")
    if (
        effect_parity["revocation_state_alias"]
        != effect_schema["x-state-machine"]["revocation_state_alias"]
    ):
        raise ValueError("FAIL_CLOSED: revocation_state_alias diverge de AOS-EFFECT-001")
    if effect_parity.get("silent_unconfirmed_to_completed_forbidden") is not True:
        raise ValueError(
            "FAIL_CLOSED: promoção silenciosa UNCONFIRMED -> COMPLETED deve ser proibida"
        )

    schema_forbidden = {
        (t["from"], t["to"], t["condition"])
        for t in effect_schema["x-aos-contract"]["forbidden_transitions"]
    }
    bridge_forbidden = {
        (t["from"], t["to"], t["condition"])
        for t in effect_parity["required_forbidden_transitions"]
    }
    if bridge_forbidden != schema_forbidden:
        raise ValueError("FAIL_CLOSED: required_forbidden_transitions diverge de AOS-EFFECT-001")

    recovery_schema = schemas["AOS-RECOVERY-001"]
    rec_parity = effect_path["recovery_contract_parity"]
    if rec_parity["recovery_stages"] != recovery_schema["$defs"]["RecoveryStage"]["enum"]:
        raise ValueError("FAIL_CLOSED: recovery_stages diverge de R0-R8 em AOS-RECOVERY-001")
    if rec_parity["completion_criteria"] != recovery_schema["$defs"]["CompletionCriterion"]["enum"]:
        raise ValueError("FAIL_CLOSED: completion_criteria diverge de C1-C11 em AOS-RECOVERY-001")
    if rec_parity["failure_criteria"] != recovery_schema["$defs"]["FailureCriterion"]["enum"]:
        raise ValueError("FAIL_CLOSED: failure_criteria diverge de F1-F7 em AOS-RECOVERY-001")
    schema_blind_retry = recovery_schema["$defs"]["ReconciliationEntry"]["properties"][
        "blind_retry_attempted"
    ]["const"]
    if rec_parity["blind_retry_attempted_const"] is not schema_blind_retry:
        raise ValueError(
            "FAIL_CLOSED: blind_retry_attempted_const deve ser False conforme AOS-RECOVERY-001"
        )
    if rec_parity.get("preserve_partial_distinct_from_failed") is not True:
        raise ValueError("FAIL_CLOSED: PARTIAL deve permanecer estritamente distinto de FAILED")


def validate_auth_verdicts_and_revocation(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Valida enum fechado de AOS-AUTH-001 e revogação efetiva por revocation_epoch."""
    auth_schema = schemas["AOS-AUTH-001"]
    id_binding_schema = schemas["AOS-IDENTITY-BINDING-001"]
    effect_schema = schemas["AOS-EFFECT-001"]
    lineage_schema = schemas["AGI-GO-IDENTITY-LINEAGE-001"]

    section = bridge["fail_closed_verdicts_and_revocation"]
    schema_decisions: list[str] = auth_schema["properties"]["decision"]["enum"]
    schema_denial_req: list[str] = _extract_auth_denial_reason_enum(auth_schema)
    schema_sig_algs: list[str] = auth_schema["properties"]["signature"]["properties"]["algorithm"][
        "enum"
    ]

    if section["canonical_decision_enum"] != schema_decisions:
        raise ValueError("FAIL_CLOSED: canonical_decision_enum diverge de AOS-AUTH-001.schema.json")
    if section["denial_reason_required_for"] != schema_denial_req:
        raise ValueError(
            "FAIL_CLOSED: denial_reason_required_for diverge de AOS-AUTH-001.schema.json"
        )
    if section["signature_algorithms"] != schema_sig_algs:
        raise ValueError("FAIL_CLOSED: signature_algorithms diverge de AOS-AUTH-001.schema.json")

    verdicts = section["verdict_mappings"]
    mapped_linux = [v["arkhe_linux_verdict"] for v in verdicts]
    mapped_aos = [v["aos_auth_decision"] for v in verdicts]
    if mapped_linux != schema_decisions or mapped_aos != schema_decisions:
        raise ValueError(
            "FAIL_CLOSED: verdict_mappings deve corresponder 1:1 ao enum fechado de AOS-AUTH-001"
        )

    by_decision = {v["aos_auth_decision"]: v for v in verdicts}
    for non_allow in schema_denial_req:
        entry = by_decision[non_allow]
        if (
            not entry["fail_closed"]
            or entry["allows_dispatch"]
            or not entry["requires_denial_reason"]
        ):
            raise ValueError(
                f"FAIL_CLOSED: veredito {non_allow} deve ser fail-closed, bloquear despacho "
                "e exigir denial_reason"
            )

    if not by_decision["REQUIRES_HUMAN_APPROVAL"]["requires_human_approval_reference"]:
        raise ValueError(
            "FAIL_CLOSED: REQUIRES_HUMAN_APPROVAL deve exigir approval_reference vinculada"
        )
    if (
        by_decision["ALLOW"]["requires_denial_reason"]
        or not by_decision["ALLOW"]["allows_dispatch"]
    ):
        raise ValueError("FAIL_CLOSED: ALLOW deve permitir despacho sem exigir denial_reason")

    # Revogação por revocation_epoch (AL-I06)
    rev = section["revocation_enforcement"]
    if (
        rev["auth_revocation_epoch_minimum"]
        != auth_schema["properties"]["revocation_epoch"]["minimum"]
    ):
        raise ValueError("FAIL_CLOSED: auth_revocation_epoch_minimum diverge de AOS-AUTH-001")
    if (
        rev["identity_binding_revocation_epoch_minimum"]
        != id_binding_schema["properties"]["binding_revocation_epoch"]["minimum"]
    ):
        raise ValueError(
            "FAIL_CLOSED: identity_binding_revocation_epoch_minimum diverge de "
            "AOS-IDENTITY-BINDING-001"
        )
    if rev.get("monotonic_non_decreasing_required") is not True:
        raise ValueError("FAIL_CLOSED: revocation_epoch deve ser monotônico não decrescente")
    if rev.get("stale_epoch_verdict") != "DENY":
        raise ValueError("FAIL_CLOSED: época de revogação defasada deve resultar em DENY")

    partition_props = id_binding_schema["$defs"]["PartitionRevocationPolicy"]["properties"]
    if (
        rev["unreachable_revocation_under_partition"]
        != (partition_props["on_revocation_unreachable"]["const"])
    ):
        raise ValueError(
            "FAIL_CLOSED: unreachable_revocation_under_partition diverge de "
            "AOS-IDENTITY-BINDING-001"
        )
    if (
        rev["allow_stale_revocation_under_partition"]
        is not (partition_props["allow_stale_revocation_under_partition"]["const"])
    ):
        raise ValueError("FAIL_CLOSED: allow_stale_revocation_under_partition deve ser False")
    if (
        rev["effect_revoked_terminal_state"]
        not in effect_schema["x-state-machine"]["terminal_states"]
    ):
        raise ValueError("FAIL_CLOSED: estado REVOKED ausente de terminal_states em AOS-EFFECT-001")
    if (
        rev["agent_revoked_allowed_targets"]
        != lineage_schema["x-agent-transition-matrix"]["REVOKED"]["allowed_targets"]
    ):
        raise ValueError(
            "FAIL_CLOSED: agent_revoked_allowed_targets diverge de AGI-GO-IDENTITY-LINEAGE-001"
        )


def validate_p8_agi_go_boundary(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Valida fronteira estrita P7/P8 proibindo auto-concessão de autoridade por AGI.go (AL-I03)."""
    id_binding_schema = schemas["AOS-IDENTITY-BINDING-001"]
    lineage_schema = schemas["AGI-GO-IDENTITY-LINEAGE-001"]
    resource_schema = schemas["AGI-GO-RESOURCE-GOVERNANCE-001"]

    boundary = bridge["p8_agi_go_authority_boundary"]
    for forbidden_flag in (
        "self_grant_authority_permitted",
        "implicit_authority_on_identity_or_lineage",
        "can_emit_aos_auth_decisions",
        "can_bypass_action_gate",
        "identity_binding_grants_arkhe_authority",
        "lineage_grants_external_authority",
        "learning_update_grants_authority",
        "capability_increase_equals_authority_increase",
        "quarantine_self_exit_allowed",
    ):
        if boundary.get(forbidden_flag) is not False:
            raise ValueError(
                f"FAIL_CLOSED: {forbidden_flag} deve ser False na fronteira P8 AGI.go (AL-I03)"
            )

    if (
        boundary["identity_binding_grants_arkhe_authority"]
        is not (id_binding_schema["properties"]["grants_arkhe_authority"]["const"])
    ):
        raise ValueError("FAIL_CLOSED: grants_arkhe_authority diverge de AOS-IDENTITY-BINDING-001")

    if (
        boundary["lineage_grants_external_authority"]
        is not (lineage_schema["properties"]["grants_external_authority"]["const"])
    ):
        raise ValueError(
            "FAIL_CLOSED: grants_external_authority diverge de AGI-GO-IDENTITY-LINEAGE-001"
        )
    if (
        boundary["learning_update_grants_authority"]
        is not (lineage_schema["properties"]["learning_update_grants_authority"]["const"])
    ):
        raise ValueError(
            "FAIL_CLOSED: learning_update_grants_authority diverge de AGI-GO-IDENTITY-LINEAGE-001"
        )
    if (
        boundary["capability_increase_equals_authority_increase"]
        is not (
            lineage_schema["properties"]["capability_increase_equals_authority_increase"]["const"]
        )
    ):
        raise ValueError(
            "FAIL_CLOSED: capability_increase_equals_authority_increase diverge de "
            "AGI-GO-IDENTITY-LINEAGE-001"
        )

    quarantined = lineage_schema["x-agent-transition-matrix"]["QUARANTINED"]
    if boundary["quarantine_self_exit_allowed"] is not quarantined["cognitive_self_exit_allowed"]:
        raise ValueError(
            "FAIL_CLOSED: quarantine_self_exit_allowed diverge de AGI-GO-IDENTITY-LINEAGE-001"
        )
    if boundary["quarantine_allowed_initiators"] != quarantined["allowed_initiators"]:
        raise ValueError(
            "FAIL_CLOSED: quarantine_allowed_initiators diverge de AGI-GO-IDENTITY-LINEAGE-001"
        )
    if "COGNITIVE_MODULE_M07_M09" in boundary["quarantine_allowed_initiators"]:
        raise ValueError("FAIL_CLOSED: módulo cognitivo M07-M09 não pode sair de QUARANTINED")

    promotion = lineage_schema["x-agent-transition-matrix"]["PROMOTION_PENDING_EXTERNAL"]
    if (
        boundary["model_promotion_requires_external_decision"]
        is not promotion["requires_external_promotion_decision"]
    ):
        raise ValueError(
            "FAIL_CLOSED: model_promotion_requires_external_decision diverge de "
            "AGI-GO-IDENTITY-LINEAGE-001"
        )
    if boundary["model_promotion_allowed_initiators"] != promotion["allowed_initiators"]:
        raise ValueError(
            "FAIL_CLOSED: model_promotion_allowed_initiators diverge de AGI-GO-IDENTITY-LINEAGE-001"
        )
    if boundary.get("external_effect_requires_authority_token_ref") is not True:
        raise ValueError(
            "FAIL_CLOSED: efeito externo de P8 AGI.go deve exigir authority_token_ref válido"
        )

    # Conservação de orçamento por linhagem (AGI-GO-I05)
    budget = boundary["resource_budget_governance"]
    budget_props = resource_schema["properties"]["budget_conservation"]["properties"]
    if budget["invariant_id"] != budget_props["invariant_id"]["const"]:
        raise ValueError("FAIL_CLOSED: invariant_id de orçamento diverge de AGI-GO-I05")
    if budget["formula"] != budget_props["formula"]["const"]:
        raise ValueError(
            "FAIL_CLOSED: fórmula B_descendentes <= B_linhagem diverge de "
            "AGI-GO-RESOURCE-GOVERNANCE-001"
        )
    if (
        budget["allow_delegation_budget_expansion"]
        is not budget_props["allow_delegation_budget_expansion"]["const"]
    ):
        raise ValueError("FAIL_CLOSED: allow_delegation_budget_expansion deve ser False")
    if budget["allow_unaccounted_spawn"] is not budget_props["allow_unaccounted_spawn"]["const"]:
        raise ValueError("FAIL_CLOSED: allow_unaccounted_spawn deve ser False")
    if budget["overflow_policy"] != budget_props["overflow_policy"]["const"]:
        raise ValueError("FAIL_CLOSED: overflow_policy deve ser FAIL_CLOSED_DENY")
    if budget["verdict_enum"] != budget_props["verdict"]["enum"]:
        raise ValueError(
            "FAIL_CLOSED: verdict_enum de orçamento diverge de AGI-GO-RESOURCE-GOVERNANCE-001"
        )


def validate_mac_policy_and_containment(bridge: dict[str, Any]) -> None:
    """Valida Bloqueio #7 / AK-PD-08: SELinux enforcing exclusivo sem AppArmor em paralelo."""
    mac = bridge["mac_policy_and_workload_containment"]
    if mac.get("blocker_id") != "Bloqueio #7":
        raise ValueError("FAIL_CLOSED: blocker_id deve referenciar 'Bloqueio #7'")
    if mac.get("reconciled_platform_decision_id") != "AK-PD-08":
        raise ValueError("FAIL_CLOSED: reconciled_platform_decision_id deve ser 'AK-PD-08'")
    if mac.get("exclusive_mac_lsm") != "SELinux":
        raise ValueError("FAIL_CLOSED: exclusive_mac_lsm deve ser exclusivamente 'SELinux'")
    if mac.get("required_selinux_mode") != "enforcing":
        raise ValueError("FAIL_CLOSED: required_selinux_mode deve ser 'enforcing'")
    if mac.get("policy_homologation_required_before_activation") is not True:
        raise ValueError(
            "FAIL_CLOSED: ativação da política SELinux deve ser condicionada à homologação"
        )
    if mac.get("permissive_or_disabled_mode_allowed_in_production") is not False:
        raise ValueError("FAIL_CLOSED: SELinux permissive/disabled é proibido em produção")
    if mac.get("apparmor_parallel_enabled") is not False:
        raise ValueError(
            "FAIL_CLOSED: AppArmor ativo em paralelo é estritamente proibido no ARKHE-LINUX"
        )

    forbidden_lsms = mac.get("forbidden_parallel_mac_lsms", [])
    if "AppArmor" not in forbidden_lsms:
        raise ValueError("FAIL_CLOSED: 'AppArmor' deve constar em forbidden_parallel_mac_lsms")

    stack = [item.lower() for item in mac.get("lsm_stacking_order_profile", [])]
    if "selinux" not in stack:
        raise ValueError("FAIL_CLOSED: 'selinux' deve constar na ordem de empilhamento LSM")
    if any("apparmor" in item for item in stack):
        raise ValueError(
            "FAIL_CLOSED: 'apparmor' não pode aparecer na ordem de empilhamento LSM do ARKHE-LINUX"
        )

    profiles = mac.get("workload_containment_profiles", [])
    if len(profiles) < 4:
        raise ValueError("FAIL_CLOSED: perfis de contenção de workloads incompletos")

    classes = {p["workload_class"] for p in profiles}
    for required_class in (
        "arkhe_control_plane",
        "arkhe_evidence_verifier",
        "agi_go_agent_sandbox",
        "agi_go_quarantined_workload",
    ):
        if required_class not in classes:
            raise ValueError(
                f"FAIL_CLOSED: perfil de contenção obrigatório ausente: {required_class}"
            )

    for prof in profiles:
        if prof.get("selinux_mode") != "enforcing":
            raise ValueError(
                f"FAIL_CLOSED: perfil {prof['profile_id']} deve impor selinux_mode='enforcing'"
            )
        if prof.get("apparmor_profile") is not None:
            raise ValueError(
                f"FAIL_CLOSED: perfil {prof['profile_id']} não pode habilitar apparmor_profile"
            )
        for hardening_flag in (
            "no_new_privs",
            "seccomp_bpf_required",
            "landlock_required",
            "cgroups_v2_enforced",
        ):
            if prof.get(hardening_flag) is not True:
                raise ValueError(
                    f"FAIL_CLOSED: perfil {prof['profile_id']} exige {hardening_flag}=True"
                )
        if (
            prof["workload_class"].startswith("agi_go_")
            and prof.get("budget_conservation_required") is not True
        ):
            raise ValueError(
                f"FAIL_CLOSED: perfil AGI.go {prof['profile_id']} deve impor conservação de orçamento"
            )


def validate_bridge_map(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
    kernel_doc_text: str,
) -> None:
    """Valida a integridade e paridade completa do mapa normativo ARKHE-LINUX."""
    validate_locks(bridge)
    validate_canonical_sources(bridge, schemas, kernel_doc_text)
    validate_subsystems_and_effect_path(bridge, schemas)
    validate_auth_verdicts_and_revocation(bridge, schemas)
    validate_p8_agi_go_boundary(bridge, schemas)
    validate_mac_policy_and_containment(bridge)


# ---------------------------------------------------------------------------
# Testes positivos (paridade real contra os arquivos no disco em modo read-only)
# ---------------------------------------------------------------------------


def test_canonical_schemas_and_bridge_map_exist_on_disk() -> None:
    assert (REPO_ROOT / BRIDGE_REL_PATH).is_file()
    assert (REPO_ROOT / KERNEL_TREE_REL_PATH).is_file()
    for _, (_, rel_path) in CANONICAL_SCHEMA_PATHS.items():
        assert (REPO_ROOT / rel_path).is_file()


def test_full_arkhe_linux_governance_mac_parity_against_disk_schemas() -> None:
    bridge = load_bridge_map()
    schemas = load_canonical_schemas()
    kernel_doc_text = load_kernel_source_tree_doc()
    validate_bridge_map(bridge, schemas, kernel_doc_text)


# ---------------------------------------------------------------------------
# Testes negativos / consumidores fail-closed (provam que qualquer deriva falha)
# ---------------------------------------------------------------------------


def test_missing_bridge_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        load_bridge_map(repo_root=tmp_path)


def test_auth_decision_enum_drift_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()
    mutated = copy.deepcopy(load_bridge_map())
    mutated["fail_closed_verdicts_and_revocation"]["canonical_decision_enum"].remove(
        "POLICY_UNAVAILABLE"
    )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated, schemas, kernel_doc)


def test_non_allow_verdict_allowing_dispatch_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()
    mutated = copy.deepcopy(load_bridge_map())
    for item in mutated["fail_closed_verdicts_and_revocation"]["verdict_mappings"]:
        if item["aos_auth_decision"] == "INDETERMINATE":
            item["allows_dispatch"] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated, schemas, kernel_doc)


def test_weakening_revocation_epoch_enforcement_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()
    mutated = copy.deepcopy(load_bridge_map())
    mutated["fail_closed_verdicts_and_revocation"]["revocation_enforcement"][
        "allow_stale_revocation_under_partition"
    ] = True

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated, schemas, kernel_doc)


def test_implicit_authority_for_p8_agi_go_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()

    # Auto-concessão direta na seção de fronteira P8
    mutated_self_grant = copy.deepcopy(load_bridge_map())
    mutated_self_grant["p8_agi_go_authority_boundary"]["self_grant_authority_permitted"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_self_grant, schemas, kernel_doc)

    # Permissão implícita no subsistema AGI.go Runtime
    mutated_sub = copy.deepcopy(load_bridge_map())
    for sub in mutated_sub["arkhe_linux_subsystems"]:
        if sub["name"] == "AGI.go Runtime":
            sub["can_grant_authority"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_sub, schemas, kernel_doc)

    # Saída cognitiva própria de QUARANTINED
    mutated_quarantine = copy.deepcopy(load_bridge_map())
    mutated_quarantine["p8_agi_go_authority_boundary"]["quarantine_self_exit_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_quarantine, schemas, kernel_doc)


def test_parallel_apparmor_or_non_enforcing_selinux_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()

    # Habilitação paralela de AppArmor
    mutated_apparmor = copy.deepcopy(load_bridge_map())
    mutated_apparmor["mac_policy_and_workload_containment"]["apparmor_parallel_enabled"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_apparmor, schemas, kernel_doc)

    # AppArmor inserido na pilha LSM
    mutated_stack = copy.deepcopy(load_bridge_map())
    mutated_stack["mac_policy_and_workload_containment"]["lsm_stacking_order_profile"].append(
        "apparmor"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_stack, schemas, kernel_doc)

    # SELinux rebaixado para permissive
    mutated_selinux = copy.deepcopy(load_bridge_map())
    mutated_selinux["mac_policy_and_workload_containment"]["required_selinux_mode"] = "permissive"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_selinux, schemas, kernel_doc)


def test_removing_governance_or_agi_runtime_locks_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()

    mutated_gov = copy.deepcopy(load_bridge_map())
    mutated_gov["epistemic_and_integration_locks"]["ARKHE_GOVERNANCE"] = "IMPLEMENTED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_gov, schemas, kernel_doc)

    mutated_agi = copy.deepcopy(load_bridge_map())
    mutated_agi["epistemic_and_integration_locks"]["AGI_RUNTIME"] = "INTEGRATED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_agi, schemas, kernel_doc)


def test_weakening_budget_conservation_or_verifier_separation_fails_closed() -> None:
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()

    mutated_budget = copy.deepcopy(load_bridge_map())
    mutated_budget["p8_agi_go_authority_boundary"]["resource_budget_governance"][
        "allow_delegation_budget_expansion"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_budget, schemas, kernel_doc)

    mutated_verifier = copy.deepcopy(load_bridge_map())
    mutated_verifier["protected_effect_path"]["effect_contract_parity"][
        "independent_verification_rule"
    ] = "verifier_identity == executor_identity"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_verifier, schemas, kernel_doc)
