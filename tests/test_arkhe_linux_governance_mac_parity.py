"""Suíte consumidora fail-closed de governança P7/P8 e política MAC do ARKHE-LINUX v0.1.

Valida em modo estritamente read-only e fail-closed:
1. O contrato Markdown `docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md`
   e sua paridade read-only contra os 10 schemas canônicos `AOS-*`, `ASFC-v0.1` e `AGI-GO-*`.
2. O mapa normativo JSON `docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json`
   e sua paridade read-only contra os 7 schemas canônicos (`dHi93Ie89Sc`, incluindo `ASFC-v0.1`
   Delta `RA-01.2`, e `Zxm3ID9Ng70`) e
   `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` (`AK-PD-08`).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------------------
# Parte 1: Contrato Markdown ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1
# ---------------------------------------------------------------------------
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md")
UNIFIED_TREE_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md")

REQUIRED_LOCK_AND_HEADER_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1",
    "v0.1.0",
    "SPECIFIED_DRAFT",
    "rafael-arkhe/arkhe-os",
    "ARKHE-LINUX",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1",
    "AK-PD-08",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "ARKHE_GOVERNANCE=NOT_IMPLEMENTED",
    "AGI_RUNTIME=NOT_INTEGRATED",
    "MAC_POLICY_COMPILED=NOT_GENERATED",
    "PRODUCTION_CONFIG=NOT_GENERATED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED",
    "FORMAL_VERIFICATION=NOT_PERFORMED",
    "FREEZE=NOT_AUTHORIZED",
    "arkhe-linux-governance-mac-bridge-v0.1.json",
    "ASFC-v0.1",
    "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)",
    "REVOCATION_COVERAGE_NOT_ESTABLISHED",
    "FENCING != ROLLBACK",
    "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
    "MAC_ALLOW ∧ AOS_AUTH_ALLOW",
    "IDENTITY != AUTHORITY",
    "CAPABILITY_INCREASE != AUTHORITY_INCREASE",
    "verifier_identity != executor_identity",
    "self_usage + descendants_allocated_sum <= allocated_budget",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "ARKHE_GOVERNANCE=IMPLEMENTED",
    "AGI_RUNTIME=INTEGRATED",
    "MAC_POLICY_COMPILED=GENERATED",
    "PRODUCTION_CONFIG=GENERATED",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=ESTABLISHED",
    "FORMAL_VERIFICATION=PERFORMED",
    "FREEZE=AUTHORIZED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"ALGM-I{i:02d}" for i in range(1, 13))
REQUIRED_P7_P8_RULES: tuple[str, ...] = tuple(f"P7P8-R{i:02d}" for i in range(1, 9))
REQUIRED_NEVERALLOW_RULES: tuple[str, ...] = tuple(f"MAC-NA-{i:02d}" for i in range(1, 9))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"ALGM-B{i:02d}" for i in range(1, 11))
REQUIRED_VERIFICATION_CRITERIA: tuple[str, ...] = tuple(f"ALGM-T{i:02d}" for i in range(1, 13))

REQUIRED_MAC_DOMAINS: tuple[str, ...] = (
    "arkhe_trust_authority_t",
    "arkhe_effect_ledger_t",
    "arkhe_outcome_verifier_t",
    "arkhe_recovery_mgr_t",
    "arkhe_p7_memory_ctx_t",
    "arkhe_p8_tool_exec_t",
    "arkhe_p8_egress_proxy_t",
    "arkhe_quarantine_t",
)

REQUIRED_MAC_COMPARISON_ENTRIES: tuple[str, ...] = (
    "SELinux",
    "AppArmor",
    "Landlock",
    "Lockdown",
    "arkhe/lsm/",
)

CANONICAL_SCHEMA_SPECS: tuple[tuple[str, str], ...] = (
    ("AOS-AUTH-001", "docs/contracts/AOS-AUTH-001.schema.json"),
    ("AOS-EFFECT-001", "docs/contracts/AOS-EFFECT-001.schema.json"),
    ("AOS-RECOVERY-001", "docs/contracts/AOS-RECOVERY-001.schema.json"),
    ("AOS-IDENTITY-BINDING-001", "docs/contracts/AOS-IDENTITY-BINDING-001.schema.json"),
    ("AOS-RESOURCE-001", "docs/contracts/AOS-RESOURCE-001.schema.json"),
    ("AOS-NET-CONTAINMENT-001", "docs/contracts/AOS-NET-CONTAINMENT-001.schema.json"),
    ("AGI-GO-IDENTITY-LINEAGE-001", "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json"),
    (
        "AGI-GO-RESOURCE-GOVERNANCE-001",
        "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
    ),
    ("AGI-GO-DURABLE-EXECUTION-001", "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json"),
    (
        "ASFC-v0.1",
        "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json",
    ),
)

ASFC_REQUIRED_DISPATCH_AND_QUARANTINE_DOMAINS: tuple[str, ...] = (
    "arkhe_effect_ledger_t",
    "arkhe_p8_tool_exec_t",
    "arkhe_p8_egress_proxy_t",
    "arkhe_quarantine_t",
)

ASFC_REQUIRED_FORBIDDEN_EQUIVALENCES: tuple[str, ...] = (
    "FENCING == ROLLBACK",
    "SNAPSHOT_ONLY == REVOCATION_COVERAGE_ESTABLISHED",
    "EFFECT_STATE_UNKNOWN == SAFE_BLIND_RETRY",
)

ASFC_REQUIRED_INVARIANTS: tuple[str, ...] = (
    "AL-I04",
    "AL-I05",
    "AL-I06",
)


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def _load_json_readonly(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema canônico ausente no disco: {path.as_posix()}")
    return json.loads(path.read_text(encoding="utf-8"))


def validate_markdown_contract(repo_root: Path) -> str:
    """Valida a estrutura normativa do contrato Markdown em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    for token in REQUIRED_LOCK_AND_HEADER_TOKENS:
        if token not in content:
            errors.append(f"trava ou marcador normativo obrigatório ausente: {token}")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada no contrato: {forbidden}")

    # 12 invariantes ALGM-I01..ALGM-I12
    try:
        inv_rows = _extract_marked_table_rows(content, "ALGM-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        errors.append(f"invariantes esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}")

    # 8 regras de fronteira P7 <-> P8
    try:
        boundary_rows = _extract_marked_table_rows(content, "P7-P8-BOUNDARY-MATRIX")
    except ValueError as exc:
        errors.append(str(exc))
        boundary_rows = []
    boundary_ids = [row[0].strip("`") for row in boundary_rows]
    if boundary_ids != list(REQUIRED_P7_P8_RULES):
        errors.append(
            f"regras P7/P8 esperadas {list(REQUIRED_P7_P8_RULES)}, encontradas {boundary_ids}"
        )

    # Matriz comparativa AK-PD-08 (SELinux vs AppArmor vs empilhamento LSM)
    try:
        mac_cmp_rows = _extract_marked_table_rows(content, "AK-PD-08-MAC-COMPARISON")
    except ValueError as exc:
        errors.append(str(exc))
        mac_cmp_rows = []
    mac_cmp_text = "\n".join(" | ".join(row) for row in mac_cmp_rows)
    for entry in REQUIRED_MAC_COMPARISON_ENTRIES:
        if entry not in mac_cmp_text:
            errors.append(f"camada LSM obrigatória ausente em AK-PD-08-MAC-COMPARISON: {entry}")

    # 8 domínios MAC canônicos do ARKHE-LINUX
    try:
        domain_rows = _extract_marked_table_rows(content, "ARKHE-LINUX-MAC-DOMAINS")
    except ValueError as exc:
        errors.append(str(exc))
        domain_rows = []
    domain_names = [row[0].strip("`") for row in domain_rows]
    if domain_names != list(REQUIRED_MAC_DOMAINS):
        errors.append(
            f"domínios MAC esperados {list(REQUIRED_MAC_DOMAINS)}, encontrados {domain_names}"
        )

    # 8 regras neverallow MAC-NA-01..MAC-NA-08
    try:
        na_rows = _extract_marked_table_rows(content, "ARKHE-LINUX-MAC-NEVERALLOW")
    except ValueError as exc:
        errors.append(str(exc))
        na_rows = []
    na_ids = [row[0].strip("`") for row in na_rows]
    if na_ids != list(REQUIRED_NEVERALLOW_RULES):
        errors.append(
            f"regras neverallow esperadas {list(REQUIRED_NEVERALLOW_RULES)}, encontradas {na_ids}"
        )

    # 10 bloqueios ALGM-B01..ALGM-B10 (ALGM-B06 RESOLVED; demais BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "ALGM-BLOCKERS")
    except ValueError as exc:
        errors.append(str(exc))
        blocker_rows = []
    blocker_ids = [row[0].strip("`") for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKERS):
        errors.append(f"bloqueios esperados {list(REQUIRED_BLOCKERS)}, encontrados {blocker_ids}")
    for row in blocker_rows:
        blk_id = row[0].strip("`")
        status_cell = row[-1].strip("`")
        expected_status = "RESOLVED" if blk_id == "ALGM-B06" else "BLOCKED"
        if status_cell != expected_status:
            errors.append(
                f"bloqueio {blk_id} deve permanecer com status {expected_status} "
                f"(encontrado: {status_cell!r})"
            )

    # 12 critérios de verificação ALGM-T01..ALGM-T12 (todos NOT_RUN)
    try:
        crit_rows = _extract_marked_table_rows(content, "ALGM-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
        crit_rows = []
    crit_ids = [row[0].strip("`") for row in crit_rows]
    if crit_ids != list(REQUIRED_VERIFICATION_CRITERIA):
        errors.append(
            f"critérios esperados {list(REQUIRED_VERIFICATION_CRITERIA)}, encontrados {crit_ids}"
        )
    for row in crit_rows:
        crit_id = row[0].strip("`")
        status_cell = row[-1].strip("`")
        if status_cell != "NOT_RUN":
            errors.append(
                f"critério {crit_id} deve permanecer com status NOT_RUN (encontrado: {status_cell!r})"
            )

    # Checagem read-only de que AK-PD-08 permanece PENDING no inventário da árvore unificada
    unified_tree_path = repo_root / UNIFIED_TREE_REL_PATH
    if not unified_tree_path.is_file():
        errors.append(f"documento de referência ausente: {UNIFIED_TREE_REL_PATH.as_posix()}")
    else:
        unified_text = unified_tree_path.read_text(encoding="utf-8")
        if not re.search(r"\|\s*`AK-PD-08`\s*\|[^\n]*\|\s*`PENDING`\s*\|", unified_text):
            errors.append(
                "AK-PD-08 não permanece com status explícito PENDING em "
                "ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação estrutural de "
            f"ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1:\n - {joined}"
        )

    return content


def validate_readonly_schema_parity(repo_root: Path, contract_content: str) -> None:
    """Valida em modo read-only a paridade entre o contrato Markdown e os 9 schemas no disco."""
    errors: list[str] = []

    try:
        parity_rows = _extract_marked_table_rows(contract_content, "CANONICAL-SCHEMA-PARITY")
    except ValueError as exc:
        raise ValueError(f"FAIL_CLOSED: {exc}") from exc

    listed_contracts = [(row[0].strip("`"), row[1].strip("`")) for row in parity_rows]
    if listed_contracts != list(CANONICAL_SCHEMA_SPECS):
        errors.append(
            "tabela CANONICAL-SCHEMA-PARITY diverge do catálogo esperado: "
            f"esperado={list(CANONICAL_SCHEMA_SPECS)}, encontrado={listed_contracts}"
        )

    parity_by_contract: dict[str, list[str]] = {row[0].strip("`"): row for row in parity_rows}
    loaded_schemas: dict[str, dict[str, Any]] = {}

    for contract_id, rel_path in CANONICAL_SCHEMA_SPECS:
        schema = _load_json_readonly(repo_root / rel_path)
        loaded_schemas[contract_id] = schema

        schema_id = schema.get("$id")
        row = parity_by_contract.get(contract_id)
        if not schema_id or row is None:
            errors.append(f"$id ausente ou linha faltante para {contract_id}")
            continue
        doc_schema_id = row[2].strip("`")
        if doc_schema_id != schema_id:
            errors.append(
                f"$id divergente para {contract_id}: contrato={doc_schema_id!r}, schema={schema_id!r}"
            )

    # 1. AOS-AUTH-001
    auth = loaded_schemas["AOS-AUTH-001"]
    auth_decisions = auth["properties"]["decision"]["enum"]
    expected_auth_decisions = [
        "ALLOW",
        "DENY",
        "REQUIRES_HUMAN_APPROVAL",
        "INDETERMINATE",
        "POLICY_UNAVAILABLE",
    ]
    if auth_decisions != expected_auth_decisions:
        errors.append(
            f"enum decision de AOS-AUTH-001 divergiu: {auth_decisions!r} != {expected_auth_decisions!r}"
        )
    for decision in expected_auth_decisions:
        if decision not in contract_content:
            errors.append(f"decisão canônica AOS-AUTH-001 ausente no contrato: {decision}")
    if auth.get("additionalProperties") is not False:
        errors.append("AOS-AUTH-001 deve manter additionalProperties=false")
    if auth["properties"]["delegation_depth"]["maximum"] != 8:
        errors.append("AOS-AUTH-001 deve manter delegation_depth.maximum == 8")

    # 2. AOS-EFFECT-001
    effect = loaded_schemas["AOS-EFFECT-001"]
    effect_states = effect["$defs"]["EffectState"]["enum"]
    if len(effect_states) != 16:
        errors.append(
            f"AOS-EFFECT-001 deve conter 16 EffectState, encontrados {len(effect_states)}"
        )
    if (
        effect["x-aos-contract"]["independent_verification_rule"]
        != "verifier_identity != executor_identity"
    ):
        errors.append("regra verifier_identity != executor_identity ausente em AOS-EFFECT-001")
    if effect["x-state-machine"]["terminal_states"] != [
        "COMPLETED",
        "FAILED",
        "PARTIAL",
        "REVOKED",
    ]:
        errors.append("terminal_states de AOS-EFFECT-001 divergiram do contrato")
    forbidden_pairs = {
        (t["from"], t["to"]) for t in effect["x-aos-contract"]["forbidden_transitions"]
    }
    for required_pair in (("ACKNOWLEDGED", "COMPLETED"), ("UNCONFIRMED", "COMPLETED")):
        if required_pair not in forbidden_pairs:
            errors.append(f"transição proibida {required_pair} ausente em AOS-EFFECT-001")

    # 3. AOS-RECOVERY-001
    recovery = loaded_schemas["AOS-RECOVERY-001"]
    if len(recovery["$defs"]["OsState"]["enum"]) != 15:
        errors.append("AOS-RECOVERY-001 deve conter 15 estados OsState")
    if len(recovery["$defs"]["RecoveryStage"]["enum"]) != 9:
        errors.append("AOS-RECOVERY-001 deve conter 9 estágios RecoveryStage (R0-R8)")
    if len(recovery["$defs"]["CompletionCriterion"]["enum"]) != 11:
        errors.append("AOS-RECOVERY-001 deve conter 11 critérios C1-C11")
    if len(recovery["$defs"]["FailureCriterion"]["enum"]) != 7:
        errors.append("AOS-RECOVERY-001 deve conter 7 critérios F1-F7")
    if (
        recovery["$defs"]["ReconciliationEntry"]["properties"]["blind_retry_attempted"]["const"]
        is not False
    ):
        errors.append("AOS-RECOVERY-001 deve manter blind_retry_attempted const=false")

    # 4. AOS-IDENTITY-BINDING-001
    id_binding = loaded_schemas["AOS-IDENTITY-BINDING-001"]
    if id_binding["properties"]["grants_arkhe_authority"]["const"] is not False:
        errors.append("AOS-IDENTITY-BINDING-001 deve manter grants_arkhe_authority const=false")
    if len(id_binding["$defs"]["IdentityLifecycleState"]["enum"]) != 7:
        errors.append("AOS-IDENTITY-BINDING-001 deve manter 7 estados IdentityLifecycleState")
    if (
        id_binding["$defs"]["ScopedVerificationAssertion"]["properties"][
            "unscoped_verified_policy"
        ]["const"]
        != "FORB"
    ):
        errors.append("AOS-IDENTITY-BINDING-001 deve manter unscoped_verified_policy const='FORB'")
    if (
        id_binding["$defs"]["PartitionRevocationPolicy"]["properties"]["on_revocation_unreachable"][
            "const"
        ]
        != "FAIL_CLOSED_HOLD"
    ):
        errors.append(
            "AOS-IDENTITY-BINDING-001 deve manter on_revocation_unreachable const='FAIL_CLOSED_HOLD'"
        )

    # 5. AOS-RESOURCE-001
    resource = loaded_schemas["AOS-RESOURCE-001"]
    if (
        resource["$defs"]["ResourceQuotaBounds"]["properties"]["allow_delegation_budget_expansion"][
            "const"
        ]
        is not False
    ):
        errors.append("AOS-RESOURCE-001 deve manter allow_delegation_budget_expansion const=false")
    if resource["properties"]["epistemic_local_equals_verified"]["const"] is not False:
        errors.append("AOS-RESOURCE-001 deve manter epistemic_local_equals_verified const=false")
    if resource["properties"]["implementation_lock"]["const"] != "IMPLEMENTATION_NOT_AUTHORIZED":
        errors.append(
            "AOS-RESOURCE-001 deve manter implementation_lock=IMPLEMENTATION_NOT_AUTHORIZED"
        )

    # 6. AOS-NET-CONTAINMENT-001
    net_contain = loaded_schemas["AOS-NET-CONTAINMENT-001"]
    net_modes = net_contain["properties"]["containment_mode"]["enum"]
    if net_modes != ["ISOLATE_PEER", "QUORUM_HOLD", "AIRGAP_LOCKDOWN"]:
        errors.append(f"containment_mode de AOS-NET-CONTAINMENT-001 divergiu: {net_modes!r}")
    for mode in net_modes:
        if mode not in contract_content:
            errors.append(f"modo de contenção de rede ausente no contrato: {mode}")
    if net_contain["properties"]["triggers_fail_closed_hold"]["const"] is not True:
        errors.append("AOS-NET-CONTAINMENT-001 deve manter triggers_fail_closed_hold const=true")
    if net_contain["properties"]["allows_direct_operational_return"]["const"] is not False:
        errors.append(
            "AOS-NET-CONTAINMENT-001 deve manter allows_direct_operational_return const=false"
        )

    # 7. AGI-GO-IDENTITY-LINEAGE-001
    lineage = loaded_schemas["AGI-GO-IDENTITY-LINEAGE-001"]
    if len(lineage["properties"]["agent_lifecycle_state"]["enum"]) != 12:
        errors.append("AGI-GO-IDENTITY-LINEAGE-001 deve manter 12 estados de ciclo de vida")
    if lineage["properties"]["grants_external_authority"]["const"] is not False:
        errors.append(
            "AGI-GO-IDENTITY-LINEAGE-001 deve manter grants_external_authority const=false"
        )
    if lineage["properties"]["learning_update_grants_authority"]["const"] is not False:
        errors.append(
            "AGI-GO-IDENTITY-LINEAGE-001 deve manter learning_update_grants_authority const=false"
        )
    if lineage["properties"]["capability_increase_equals_authority_increase"]["const"] is not False:
        errors.append(
            "AGI-GO-IDENTITY-LINEAGE-001 deve manter capability_increase_equals_authority_increase const=false"
        )
    if (
        lineage["x-agent-transition-matrix"]["QUARANTINED"]["cognitive_self_exit_allowed"]
        is not False
    ):
        errors.append(
            "AGI-GO-IDENTITY-LINEAGE-001 deve manter QUARANTINED.cognitive_self_exit_allowed=false"
        )
    if lineage["properties"]["delegation_depth"]["maximum"] != 8:
        errors.append("AGI-GO-IDENTITY-LINEAGE-001 deve manter delegation_depth.maximum == 8")

    # 8. AGI-GO-RESOURCE-GOVERNANCE-001 (v0.2)
    res_gov = loaded_schemas["AGI-GO-RESOURCE-GOVERNANCE-001"]
    expected_rule = "self_usage + descendants_allocated_sum <= allocated_budget"
    if (
        res_gov["properties"]["lineage_budget"]["properties"]["conservation_rule"]["const"]
        != expected_rule
    ):
        errors.append(
            "regra de conservação de orçamento divergiu em AGI-GO-RESOURCE-GOVERNANCE-001"
        )
    sandbox_profiles = res_gov["properties"]["agent_isolation"]["properties"]["sandbox_profile"][
        "enum"
    ]
    for profile in sandbox_profiles:
        if profile not in contract_content:
            errors.append(f"sandbox_profile {profile} ausente no contrato normativo")
    if (
        res_gov["properties"]["agent_isolation"]["properties"]["allow_shared_mutable_memory"][
            "const"
        ]
        is not False
    ):
        errors.append(
            "AGI-GO-RESOURCE-GOVERNANCE-001 deve manter allow_shared_mutable_memory=false"
        )
    if (
        res_gov["properties"]["agent_isolation"]["properties"]["allow_implicit_storage_sharing"][
            "const"
        ]
        is not False
    ):
        errors.append(
            "AGI-GO-RESOURCE-GOVERNANCE-001 deve manter allow_implicit_storage_sharing=false"
        )
    if (
        res_gov["properties"]["on_budget_exceeded"]["properties"]["emit_event"]["const"]
        != "CONTAINMENT_REQUEST"
    ):
        errors.append("AGI-GO-RESOURCE-GOVERNANCE-001 deve emitir CONTAINMENT_REQUEST no estouro")
    if (
        res_gov["properties"]["on_budget_exceeded"]["properties"]["fail_closed"]["const"]
        is not True
    ):
        errors.append(
            "AGI-GO-RESOURCE-GOVERNANCE-001 deve manter on_budget_exceeded.fail_closed=true"
        )

    # 9. AGI-GO-DURABLE-EXECUTION-001 (SSOT consolidado)
    durable = loaded_schemas["AGI-GO-DURABLE-EXECUTION-001"]
    logical_catalog = durable["x-state-models"]["logical_contracts"]
    if len(logical_catalog) != 18:
        errors.append(
            f"AGI-GO-DURABLE-EXECUTION-001 deve manter 18 contratos lógicos, encontrados {len(logical_catalog)}"
        )
    if durable["x-aos-contract"]["epistemic_status"] != "SPECIFIED":
        errors.append("AGI-GO-DURABLE-EXECUTION-001 deve manter epistemic_status='SPECIFIED'")
    if durable["x-aos-contract"]["implementation_lock"] != "NOT_AUTHORIZED":
        errors.append(
            "AGI-GO-DURABLE-EXECUTION-001 deve manter implementation_lock='NOT_AUTHORIZED'"
        )

    # 10. ASFC-v0.1 (Delta RA-01.2 de dHi93Ie89Sc — estritamente read-only)
    asfc = loaded_schemas["ASFC-v0.1"]
    asfc_meta = asfc["x-arkhe-contract"]
    if asfc_meta["contract_id"] != "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1":
        errors.append("contract_id de ASFC-v0.1 divergiu do contrato fechado")
    if asfc_meta["short_id"] != "ASFC-v0.1":
        errors.append("short_id de ASFC-v0.1 divergiu do contrato fechado")
    if asfc_meta["delta_id"] != "RA-01.2":
        errors.append(f"delta_id de ASFC-v0.1 deve ser 'RA-01.2', obtido {asfc_meta['delta_id']!r}")
    for model_id in asfc_meta["accepted_revocation_models"]:
        if model_id not in contract_content:
            errors.append(
                f"modelo de revogação aceito de ASFC-v0.1 ausente no contrato: {model_id}"
            )
    if asfc_meta["rejected_revocation_models"].get("SNAPSHOT_ONLY") != (
        "REVOCATION_COVERAGE_NOT_ESTABLISHED"
    ):
        errors.append(
            "ASFC-v0.1 deve rejeitar SNAPSHOT_ONLY com REVOCATION_COVERAGE_NOT_ESTABLISHED"
        )
    if "SNAPSHOT_ONLY" in asfc_meta["accepted_revocation_models"]:
        errors.append("SNAPSHOT_ONLY nunca pode constar em accepted_revocation_models de ASFC-v0.1")

    fence_props = asfc["$defs"]["ExecutionFence"]["properties"]
    if fence_props["stale_token_rule"]["const"] != (
        "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT"
    ):
        errors.append("regra ExecutionFence.stale_token_rule divergiu em ASFC-v0.1")
    if fence_props["fencing_is_rollback"]["const"] is not False:
        errors.append("ASFC-v0.1 deve manter ExecutionFence.fencing_is_rollback const=false")
    if fence_props["fencing_semantics_lock"]["const"] != "FENCING != ROLLBACK":
        errors.append(
            "ASFC-v0.1 deve manter ExecutionFence.fencing_semantics_lock='FENCING != ROLLBACK'"
        )

    reconcile_props = asfc["$defs"]["EffectReconciliation"]["properties"]
    if reconcile_props["unknown_effect_rule"]["const"] != (
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE"
    ):
        errors.append("regra EffectReconciliation.unknown_effect_rule divergiu em ASFC-v0.1")
    if reconcile_props["blind_retry_prohibited"]["const"] is not True:
        errors.append(
            "ASFC-v0.1 deve manter EffectReconciliation.blind_retry_prohibited const=true"
        )

    expected_asfc_locks = {
        "epistemic_status": "SPECIFIED_DRAFT",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
        "FORMAL_VERIFICATION": "NOT_PERFORMED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    if asfc_meta.get("epistemic_locks") != expected_asfc_locks:
        errors.append("travas epistêmicas de ASFC-v0.1 divergiram do contrato esperado")

    for required_asfc_token in (
        asfc_meta["contract_id"],
        asfc_meta["short_id"],
        asfc_meta["delta_id"],
        "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)",
        "ExecutionFence",
        fence_props["stale_token_rule"]["const"],
        fence_props["fencing_semantics_lock"]["const"],
        "SNAPSHOT_ONLY",
        "REVOCATION_COVERAGE_NOT_ESTABLISHED",
        reconcile_props["unknown_effect_rule"]["const"],
    ):
        if required_asfc_token not in contract_content:
            errors.append(
                f"referência normativa obrigatória de ASFC-v0.1 ausente no contrato Markdown: "
                f"{required_asfc_token}"
            )

    domain_rows = _extract_marked_table_rows(contract_content, "ARKHE-LINUX-MAC-DOMAINS")
    domain_row_by_name = {row[0].strip("`"): " | ".join(row) for row in domain_rows}
    for domain in ASFC_REQUIRED_DISPATCH_AND_QUARANTINE_DOMAINS:
        row_text = domain_row_by_name.get(domain, "")
        if "ASFC-v0.1" not in row_text or "QUARANTINE_OR_RECONCILE" not in row_text:
            errors.append(
                f"domínio MAC {domain} no contrato Markdown deve referenciar ASFC-v0.1 e "
                "QUARANTINE_OR_RECONCILE"
            )
        if domain != "arkhe_quarantine_t" and (
            "ExecutionFence" not in row_text
            or "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT" not in row_text
        ):
            errors.append(
                f"domínio de despacho {domain} no contrato Markdown deve exigir ExecutionFence "
                "(TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT)"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: divergência de paridade read-only contra schemas canônicos:\n - {joined}"
        )


def validate_all(repo_root: Path) -> None:
    """Executa validação estrutural completa do contrato e paridade read-only com schemas."""
    content = validate_markdown_contract(repo_root)
    validate_readonly_schema_parity(repo_root, content)


def _clone_workspace_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato, árvore unificada e schemas canônicos em tmp_path."""
    rel_paths = [
        CONTRACT_REL_PATH,
        UNIFIED_TREE_REL_PATH,
        *(Path(schema_rel) for _, schema_rel in CANONICAL_SCHEMA_SPECS),
    ]
    for rel in rel_paths:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / CONTRACT_REL_PATH


# ---------------------------------------------------------------------------
# Testes positivos (contrato real e schemas canônicos no disco)
# ---------------------------------------------------------------------------


def test_arkhe_linux_governance_mac_contract_and_schema_parity() -> None:
    """Teste consumidor principal: falha se o contrato ou a paridade com schemas derivar."""
    validate_all(REPO_ROOT)


# ---------------------------------------------------------------------------
# Testes negativos / consumidores fail-closed
# ---------------------------------------------------------------------------


def test_fails_closed_when_contract_missing(tmp_path: Path) -> None:
    """Remoção do contrato normativo deve falhar imediatamente."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_all(tmp_path)


def test_fails_closed_when_contract_empty(tmp_path: Path) -> None:
    """Contrato vazio deve falhar imediatamente."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_all(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "ARKHE_GOVERNANCE=NOT_IMPLEMENTED",
        "AGI_RUNTIME=NOT_INTEGRATED",
        "MAC_POLICY_COMPILED=NOT_GENERATED",
        "PRODUCTION_CONFIG=NOT_GENERATED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
        "FREEZE=NOT_AUTHORIZED",
        "AK-PD-08",
        "ALGM-I01",
        "ALGM-I12",
        "P7P8-R01",
        "P7P8-R08",
        "MAC-NA-01",
        "MAC-NA-08",
        "arkhe_p7_memory_ctx_t",
        "arkhe_p8_tool_exec_t",
        "arkhe_quarantine_t",
        "SELinux",
        "AppArmor",
        "ALGM-B01",
        "ALGM-B10",
        "ALGM-T01",
        "ALGM-T12",
        "ASFC-v0.1",
        "REVOCATION_COVERAGE_NOT_ESTABLISHED",
        "FENCING != ROLLBACK",
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED",
        "FORMAL_VERIFICATION=NOT_PERFORMED",
    ],
)
def test_fails_closed_when_critical_token_tampered(tmp_path: Path, critical_token: str) -> None:
    """Remoção de qualquer trava, invariante, domínio MAC ou regra deve falhar fechado."""
    contract_copy = _clone_workspace_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_all(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(tmp_path: Path, forbidden_claim: str) -> None:
    """Injeção de alegação prematura de implementação/governança/AGI deve falhar fechado."""
    contract_copy = _clone_workspace_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_all(tmp_path)


def test_fails_closed_when_verification_criterion_claims_pass(tmp_path: Path) -> None:
    """Alterar ALGM-T01 de NOT_RUN para PASS deve falhar fechado."""
    contract_copy = _clone_workspace_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`ALGM-T01`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="ALGM-T01"):
        validate_all(tmp_path)


def test_fails_closed_when_blocker_prematurely_closed(tmp_path: Path) -> None:
    """Alterar ALGM-B01 de BLOCKED para CLOSED deve falhar fechado."""
    contract_copy = _clone_workspace_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`ALGM-B01`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="ALGM-B01"):
        validate_all(tmp_path)


def test_fails_closed_when_algm_b06_reverted_to_blocked(tmp_path: Path) -> None:
    """Reverter ALGM-B06 de RESOLVED para BLOCKED (ignorando ponte JSON publicada) deve falhar."""
    contract_copy = _clone_workspace_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`ALGM-B06`\s*\|[^\n]*\|\s*)`RESOLVED`(\s*\|)",
        r"\1`BLOCKED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="ALGM-B06"):
        validate_all(tmp_path)


def test_fails_closed_when_canonical_schema_drifts(tmp_path: Path) -> None:
    """Deriva em invariante de schema canônico (ex.: QUARANTINED self-exit) deve falhar fechado."""
    _clone_workspace_to_tmp(tmp_path)
    lineage_path = tmp_path / "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json"
    schema = json.loads(lineage_path.read_text(encoding="utf-8"))
    schema["x-agent-transition-matrix"]["QUARANTINED"]["cognitive_self_exit_allowed"] = True
    lineage_path.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="QUARANTINED.cognitive_self_exit_allowed=false"):
        validate_all(tmp_path)


def test_fails_closed_when_schema_id_mismatches_contract(tmp_path: Path) -> None:
    """Alteração do $id canônico de AOS-AUTH-001 no contrato deve falhar fechado."""
    contract_copy = _clone_workspace_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
        "https://example.invalid/AOS-AUTH-001.schema.json",
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=r"\$id divergente para AOS-AUTH-001"):
        validate_all(tmp_path)


# ---------------------------------------------------------------------------
# Parte 2: Ponte normativa JSON arkhe-linux-governance-mac-bridge-v0.1.json
# ---------------------------------------------------------------------------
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
    "ASFC-v0.1": (
        "dHi93Ie89Sc",
        Path("docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"),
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
REQUIRED_BRIDGE_INVARIANTS: tuple[str, ...] = (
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
    missing_inv = set(REQUIRED_BRIDGE_INVARIANTS) - set(invariant_ids)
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

    # Conservação de orçamento por linhagem (AGI-GO-I05) no schema consolidado
    budget = boundary["resource_budget_governance"]
    lineage_budget_props = resource_schema["properties"]["lineage_budget"]["properties"]
    on_exceeded_props = resource_schema["properties"]["on_budget_exceeded"]["properties"]
    if budget["invariant_id"] not in resource_schema["x-aos-contract"]["invariants"]:
        raise ValueError("FAIL_CLOSED: invariant_id de orçamento diverge de AGI-GO-I05")
    if budget["formula"] != "B_descendentes <= B_linhagem":
        raise ValueError(
            "FAIL_CLOSED: fórmula B_descendentes <= B_linhagem diverge de "
            "AGI-GO-RESOURCE-GOVERNANCE-001"
        )
    if (
        budget["allow_delegation_budget_expansion"]
        is not lineage_budget_props["allow_delegation_budget_expansion"]["const"]
    ):
        raise ValueError("FAIL_CLOSED: allow_delegation_budget_expansion deve ser False")
    if budget["allow_unaccounted_spawn"] is not False:
        raise ValueError("FAIL_CLOSED: allow_unaccounted_spawn deve ser False")
    if budget["overflow_policy"] != "FAIL_CLOSED_DENY" or (
        on_exceeded_props["fail_closed"]["const"] is not True
    ):
        raise ValueError("FAIL_CLOSED: overflow_policy deve ser FAIL_CLOSED_DENY")
    if budget["verdict_enum"] != ["CONSERVED_ALLOW", "OVERFLOW_DENY", "INDETERMINATE_DENY"]:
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


def validate_asfc_v01_readonly_binding(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Valida vínculo estritamente read-only da ponte JSON com ASFC-v0.1 (Delta RA-01.2)."""
    asfc_schema = schemas["ASFC-v0.1"]
    asfc_meta = asfc_schema["x-arkhe-contract"]
    binding = bridge.get("asfc_v01_readonly_binding")
    if not isinstance(binding, dict):
        raise ValueError("FAIL_CLOSED: seção asfc_v01_readonly_binding ausente na ponte JSON")

    if binding.get("target_contract") != asfc_meta["contract_id"]:
        raise ValueError("FAIL_CLOSED: target_contract diverge de ASFC-v0.1")
    if binding.get("short_id") != asfc_meta["short_id"]:
        raise ValueError("FAIL_CLOSED: short_id diverge de ASFC-v0.1")
    if binding.get("delta_id") != asfc_meta["delta_id"]:
        raise ValueError("FAIL_CLOSED: delta_id diverge de ASFC-v0.1")
    if binding.get("target_schema_id") != asfc_schema["$id"]:
        raise ValueError("FAIL_CLOSED: target_schema_id diverge do $id de ASFC-v0.1")
    if binding.get("access_mode") != "READ_ONLY":
        raise ValueError("FAIL_CLOSED: access_mode de ASFC-v0.1 deve ser READ_ONLY")
    if binding.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError("FAIL_CLOSED: mutation_policy de ASFC-v0.1 deve proibir mutação")
    if binding.get("canonical_asfc_schema_mutated") is not False:
        raise ValueError("FAIL_CLOSED: canonical_asfc_schema_mutated deve ser False")
    if binding.get("gate_g0_mutation_allowed") is not False:
        raise ValueError("FAIL_CLOSED: gate_g0_mutation_allowed deve ser False")
    if (
        binding.get("authority_state_machine")
        != "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)"
    ):
        raise ValueError(
            "FAIL_CLOSED: authority_state_machine diverge de AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)"
        )

    expected_invs = [f"ASFC-I{i:02d}" for i in range(1, 12)]
    if binding.get("bound_invariants") != expected_invs:
        raise ValueError("FAIL_CLOSED: bound_invariants deve cobrir ASFC-I01..ASFC-I11")

    if binding.get("accepted_revocation_models") != asfc_meta["accepted_revocation_models"]:
        raise ValueError("FAIL_CLOSED: accepted_revocation_models diverge de ASFC-v0.1")
    if "SNAPSHOT_ONLY" in binding.get("accepted_revocation_models", []):
        raise ValueError(
            "FAIL_CLOSED: SNAPSHOT_ONLY nunca pode constar em accepted_revocation_models"
        )
    if binding.get("rejected_revocation_models") != asfc_meta["rejected_revocation_models"]:
        raise ValueError("FAIL_CLOSED: rejected_revocation_models diverge de ASFC-v0.1")

    rev_sem_lock = asfc_schema["$defs"]["RevocationEffectivenessSemantics"]["properties"][
        "semantic_lock"
    ]["const"]
    if binding.get("authority_ingestion_order_semantic_lock") != rev_sem_lock:
        raise ValueError(
            "FAIL_CLOSED: authority_ingestion_order_semantic_lock diverge de ASFC-v0.1"
        )

    fence_props = asfc_schema["$defs"]["ExecutionFence"]["properties"]
    fence_rules = binding.get("execution_fence_rules", {})
    if fence_rules.get("stale_token_rule") != fence_props["stale_token_rule"]["const"]:
        raise ValueError("FAIL_CLOSED: stale_token_rule diverge de ASFC-v0.1")
    if (
        fence_rules.get("monotonic_generation_rule")
        != fence_props["monotonic_generation_rule"]["const"]
    ):
        raise ValueError("FAIL_CLOSED: monotonic_generation_rule diverge de ASFC-v0.1")
    if fence_rules.get("fencing_is_rollback") is not fence_props["fencing_is_rollback"]["const"]:
        raise ValueError("FAIL_CLOSED: fencing_is_rollback deve ser False (FENCING != ROLLBACK)")
    if fence_rules.get("fencing_semantics_lock") != fence_props["fencing_semantics_lock"]["const"]:
        raise ValueError("FAIL_CLOSED: fencing_semantics_lock deve ser 'FENCING != ROLLBACK'")

    rec_props = asfc_schema["$defs"]["EffectReconciliation"]["properties"]
    rec_rules = binding.get("effect_reconciliation_rules", {})
    if rec_rules.get("unknown_effect_rule") != rec_props["unknown_effect_rule"]["const"]:
        raise ValueError(
            "FAIL_CLOSED: unknown_effect_rule deve ser 'EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE'"
        )
    if rec_rules.get("automatic_retry_allowed_on_unknown") is not False:
        raise ValueError("FAIL_CLOSED: automatic_retry_allowed_on_unknown deve ser False")
    if rec_rules.get("blind_retry_prohibited") is not rec_props["blind_retry_prohibited"]["const"]:
        raise ValueError("FAIL_CLOSED: blind_retry_prohibited deve ser True")

    if binding.get("epistemic_locks") != asfc_meta["epistemic_locks"]:
        raise ValueError(
            "FAIL_CLOSED: epistemic_locks de asfc_v01_readonly_binding diverge de ASFC-v0.1"
        )


def validate_asfc_v0_1_parity(
    bridge: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Valida vínculo read-only e paridade fail-closed da ponte JSON com ASFC-v0.1 (RA-01.2)."""
    asfc_schema = schemas["ASFC-v0.1"]
    asfc_meta = asfc_schema["x-arkhe-contract"]
    fence_props = asfc_schema["$defs"]["ExecutionFence"]["properties"]
    reconcile_props = asfc_schema["$defs"]["EffectReconciliation"]["properties"]
    rev_sem_props = asfc_schema["$defs"]["RevocationEffectivenessSemantics"]["properties"]

    # 1. Registro read-only em canonical_contract_sources.source_loops.dHi93Ie89Sc.schemas
    dhi_schemas = bridge["canonical_contract_sources"]["source_loops"]["dHi93Ie89Sc"]["schemas"]
    asfc_ref = dhi_schemas.get("ASFC-v0.1")
    if not isinstance(asfc_ref, dict):
        raise ValueError("FAIL_CLOSED: ASFC-v0.1 ausente em source_loops.dHi93Ie89Sc.schemas")
    if asfc_ref.get("contract_id") != asfc_meta["contract_id"]:
        raise ValueError("FAIL_CLOSED: contract_id de ASFC-v0.1 diverge do schema no disco")
    if asfc_ref.get("delta_id") != asfc_meta["delta_id"] or asfc_ref.get("delta_id") != "RA-01.2":
        raise ValueError("FAIL_CLOSED: delta_id de ASFC-v0.1 deve ser 'RA-01.2'")

    # 2. Equivalências proibidas do ASFC-v0.1 em epistemic_and_integration_locks
    forbidden_eq = set(
        bridge.get("epistemic_and_integration_locks", {}).get("forbidden_equivalences", [])
    )
    missing_eq = set(ASFC_REQUIRED_FORBIDDEN_EQUIVALENCES) - forbidden_eq
    if missing_eq:
        raise ValueError(
            f"FAIL_CLOSED: equivalências proibidas do ASFC-v0.1 ausentes: {sorted(missing_eq)}"
        )

    # 3. Associação de ASFC-v0.1 aos invariantes AL-I04, AL-I05, AL-I06
    inv_by_id = {inv["id"]: inv for inv in bridge.get("normative_invariants", [])}
    for inv_id in ASFC_REQUIRED_INVARIANTS:
        inv = inv_by_id.get(inv_id)
        if not inv or "ASFC-v0.1" not in inv.get("bound_schemas", []):
            raise ValueError(
                f"FAIL_CLOSED: invariante {inv_id} deve vincular ASFC-v0.1 em bound_schemas"
            )

    # 4. Seção estruturada asfc_authority_serialization_and_fencing
    section = bridge.get("asfc_authority_serialization_and_fencing")
    if not isinstance(section, dict):
        raise ValueError(
            "FAIL_CLOSED: seção asfc_authority_serialization_and_fencing ausente na ponte JSON"
        )
    if section.get("source_loop") != "dHi93Ie89Sc" or section.get("access_mode") != "READ_ONLY":
        raise ValueError(
            "FAIL_CLOSED: ASFC-v0.1 deve permanecer vinculado a dHi93Ie89Sc em modo READ_ONLY"
        )
    if section.get("target_contract") != asfc_meta["contract_id"]:
        raise ValueError("FAIL_CLOSED: target_contract diverge de ASFC-v0.1 no disco")
    if section.get("short_id") != asfc_meta["short_id"]:
        raise ValueError("FAIL_CLOSED: short_id diverge de ASFC-v0.1 no disco")
    if section.get("delta_id") != asfc_meta["delta_id"]:
        raise ValueError("FAIL_CLOSED: delta_id diverge de ASFC-v0.1 no disco")
    if section.get("schema_path") != CANONICAL_SCHEMA_PATHS["ASFC-v0.1"][1].as_posix():
        raise ValueError("FAIL_CLOSED: schema_path de ASFC-v0.1 diverge do caminho canônico")
    if section.get("schema_id") != asfc_schema.get("$id"):
        raise ValueError("FAIL_CLOSED: schema_id de ASFC-v0.1 diverge de $id no disco")
    if set(section.get("bound_invariants", [])) != set(ASFC_REQUIRED_INVARIANTS):
        raise ValueError("FAIL_CLOSED: bound_invariants de ASFC-v0.1 deve cobrir AL-I04..AL-I06")
    if section.get("bound_selinux_domains") != list(ASFC_REQUIRED_DISPATCH_AND_QUARANTINE_DOMAINS):
        raise ValueError(
            "FAIL_CLOSED: bound_selinux_domains deve cobrir exatamente "
            f"{list(ASFC_REQUIRED_DISPATCH_AND_QUARANTINE_DOMAINS)}"
        )
    if section.get("asfc_invariants") != asfc_meta["invariants"]:
        raise ValueError("FAIL_CLOSED: asfc_invariants diverge de x-arkhe-contract.invariants")
    accepted_models = section.get("accepted_revocation_models", [])
    if (
        "SNAPSHOT_ONLY" in accepted_models
        or accepted_models != asfc_meta["accepted_revocation_models"]
    ):
        raise ValueError(
            "FAIL_CLOSED: accepted_revocation_models diverge de ASFC-v0.1 ou aceita SNAPSHOT_ONLY"
        )
    if section.get("rejected_revocation_models") != asfc_meta["rejected_revocation_models"]:
        raise ValueError(
            "FAIL_CLOSED: rejected_revocation_models deve rejeitar SNAPSHOT_ONLY com "
            "REVOCATION_COVERAGE_NOT_ESTABLISHED"
        )
    if (
        section.get("revocation_effectiveness_semantic_lock")
        != rev_sem_props["semantic_lock"]["const"]
    ):
        raise ValueError("FAIL_CLOSED: revocation_effectiveness_semantic_lock diverge de ASFC-v0.1")

    fence = section.get("execution_fence", {})
    if fence.get("stale_token_rule") != fence_props["stale_token_rule"]["const"]:
        raise ValueError("FAIL_CLOSED: execution_fence.stale_token_rule diverge de ASFC-v0.1")
    if fence.get("monotonic_generation_rule") != fence_props["monotonic_generation_rule"]["const"]:
        raise ValueError(
            "FAIL_CLOSED: execution_fence.monotonic_generation_rule diverge de ASFC-v0.1"
        )
    if fence.get("fencing_is_rollback") is not False:
        raise ValueError("FAIL_CLOSED: FENCING == ROLLBACK é proibido (fencing_is_rollback=False)")
    if fence.get("fencing_semantics_lock") != fence_props["fencing_semantics_lock"]["const"]:
        raise ValueError(
            "FAIL_CLOSED: execution_fence.fencing_semantics_lock deve ser 'FENCING != ROLLBACK'"
        )

    reconcile = section.get("effect_reconciliation", {})
    if reconcile.get("unknown_effect_rule") != reconcile_props["unknown_effect_rule"]["const"]:
        raise ValueError(
            "FAIL_CLOSED: effect_reconciliation.unknown_effect_rule diverge de ASFC-v0.1"
        )
    if reconcile.get("unknown_effect_disposition") != "QUARANTINE_OR_RECONCILE":
        raise ValueError(
            "FAIL_CLOSED: EFFECT_STATE_UNKNOWN deve exigir disposição QUARANTINE_OR_RECONCILE"
        )
    if reconcile.get("automatic_retry_allowed_on_unknown") is not False:
        raise ValueError(
            "FAIL_CLOSED: retry automático em EFFECT_STATE_UNKNOWN é estritamente proibido"
        )
    if (
        reconcile.get("blind_retry_prohibited")
        is not reconcile_props["blind_retry_prohibited"]["const"]
    ):
        raise ValueError("FAIL_CLOSED: blind_retry_prohibited deve ser True conforme ASFC-v0.1")

    if section.get("upstream_epistemic_locks") != asfc_meta["epistemic_locks"]:
        raise ValueError("FAIL_CLOSED: upstream_epistemic_locks diverge de ASFC-v0.1 no disco")

    # 5. Domínios SELinux de despacho e quarentena vinculados ao ExecutionFence e QUARANTINE_OR_RECONCILE
    mac_domains = bridge["mac_policy_and_workload_containment"].get(
        "asfc_dispatch_and_quarantine_domains", []
    )
    domain_names = [entry.get("selinux_domain") for entry in mac_domains]
    if domain_names != list(ASFC_REQUIRED_DISPATCH_AND_QUARANTINE_DOMAINS):
        raise ValueError(
            "FAIL_CLOSED: asfc_dispatch_and_quarantine_domains deve listar exatamente "
            f"{list(ASFC_REQUIRED_DISPATCH_AND_QUARANTINE_DOMAINS)}, obtido {domain_names!r}"
        )
    for entry in mac_domains:
        dom = entry["selinux_domain"]
        if entry.get("bound_contract") != "ASFC-v0.1":
            raise ValueError(f"FAIL_CLOSED: domínio {dom} deve vincular bound_contract='ASFC-v0.1'")
        if entry.get("execution_fence_required") is not True:
            raise ValueError(
                f"FAIL_CLOSED: domínio {dom} deve exigir execution_fence_required=True"
            )
        if entry.get("stale_token_rule") != fence_props["stale_token_rule"]["const"]:
            raise ValueError(f"FAIL_CLOSED: domínio {dom} diverge da regra stale_token_rule")
        if entry.get("unknown_effect_transition") != "QUARANTINE_OR_RECONCILE":
            raise ValueError(
                f"FAIL_CLOSED: domínio {dom} deve transitar para QUARANTINE_OR_RECONCILE em "
                "EFFECT_STATE_UNKNOWN"
            )
        if entry.get("blind_retry_prohibited") is not True:
            raise ValueError(f"FAIL_CLOSED: domínio {dom} deve proibir retry cego")
        if entry.get("fencing_is_rollback") is not False:
            raise ValueError(f"FAIL_CLOSED: domínio {dom} não pode equiparar fencing a rollback")


def _strict_json_equal(left: Any, right: Any) -> bool:
    """Compara valores JSON exigindo igualdade de valor e tipo exato (ex.: False != 0)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_strict_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_strict_json_equal(a, b) for a, b in zip(left, right, strict=True))
    return bool(left == right)


ASFC_DUAL_BLOCK_MAPPED_FIELDS: tuple[tuple[str, str], ...] = (
    ("target_contract", "target_contract"),
    ("short_id", "short_id"),
    ("delta_id", "delta_id"),
    ("target_schema_path", "schema_path"),
    ("target_schema_id", "schema_id"),
    ("access_mode", "access_mode"),
    ("accepted_revocation_models", "accepted_revocation_models"),
    ("rejected_revocation_models", "rejected_revocation_models"),
    ("authority_ingestion_order_semantic_lock", "revocation_effectiveness_semantic_lock"),
)

ASFC_SHARED_RECONCILIATION_KEYS: tuple[str, ...] = (
    "unknown_effect_rule",
    "automatic_retry_allowed_on_unknown",
    "blind_retry_prohibited",
)


def validate_asfc_blocks_strict_equivalence(bridge: dict[str, Any]) -> None:
    """Impõe equivalência estrita fail-closed entre asfc_v01_readonly_binding e asfc_authority_serialization_and_fencing."""
    binding = bridge.get("asfc_v01_readonly_binding")
    parallel = bridge.get("asfc_authority_serialization_and_fencing")
    if not isinstance(binding, dict):
        raise ValueError(
            "FAIL_CLOSED: seção asfc_v01_readonly_binding ausente ou inválida na checagem de equivalência"
        )
    if not isinstance(parallel, dict):
        raise ValueError(
            "FAIL_CLOSED: seção asfc_authority_serialization_and_fencing ausente ou inválida "
            "na checagem de equivalência"
        )

    errors: list[str] = []

    for key_a, key_b in ASFC_DUAL_BLOCK_MAPPED_FIELDS:
        if key_a not in binding:
            errors.append(f"campo ausente em asfc_v01_readonly_binding: {key_a}")
            continue
        if key_b not in parallel:
            errors.append(f"campo ausente em asfc_authority_serialization_and_fencing: {key_b}")
            continue
        val_a = binding[key_a]
        val_b = parallel[key_b]
        if not _strict_json_equal(val_a, val_b):
            errors.append(
                f"asfc_v01_readonly_binding.{key_a}={val_a!r} != "
                f"asfc_authority_serialization_and_fencing.{key_b}={val_b!r}"
            )

    short_invs = binding.get("bound_invariants")
    full_invs = parallel.get("asfc_invariants")
    if (
        not isinstance(short_invs, list)
        or not short_invs
        or not all(isinstance(item, str) and item for item in short_invs)
        or len(set(short_invs)) != len(short_invs)
    ):
        errors.append("asfc_v01_readonly_binding.bound_invariants inválido")
    elif (
        not isinstance(full_invs, list)
        or not full_invs
        or not all(isinstance(item, str) and item for item in full_invs)
        or len(set(full_invs)) != len(full_invs)
    ):
        errors.append("asfc_authority_serialization_and_fencing.asfc_invariants inválido")
    elif len(short_invs) != len(full_invs):
        errors.append(
            f"quantidade de invariantes diverge: bound_invariants={len(short_invs)} != "
            f"asfc_invariants={len(full_invs)}"
        )
    else:
        for idx, (short_id, full_id) in enumerate(zip(short_invs, full_invs, strict=True)):
            if not (full_id.startswith(f"{short_id}-") and len(full_id) > len(short_id) + 1):
                errors.append(
                    f"invariante[{idx}] diverge: bound_invariants[{idx}]={short_id!r} vs "
                    f"asfc_invariants[{idx}]={full_id!r}"
                )

    fence_a = binding.get("execution_fence_rules")
    fence_b = parallel.get("execution_fence")
    if not isinstance(fence_a, dict) or not isinstance(fence_b, dict):
        errors.append("blocos execution_fence_rules/execution_fence ausentes ou inválidos")
    elif not _strict_json_equal(fence_a, fence_b):
        errors.append("execution_fence_rules diverge de execution_fence")

    rec_a = binding.get("effect_reconciliation_rules")
    rec_b = parallel.get("effect_reconciliation")
    if not isinstance(rec_a, dict) or not isinstance(rec_b, dict):
        errors.append(
            "blocos effect_reconciliation_rules/effect_reconciliation ausentes ou inválidos"
        )
    else:
        expected_keys_a = set(ASFC_SHARED_RECONCILIATION_KEYS)
        expected_keys_b = expected_keys_a | {"unknown_effect_disposition"}
        if set(rec_a.keys()) != expected_keys_a:
            errors.append(
                f"chaves inesperadas em effect_reconciliation_rules: {sorted(rec_a.keys())!r}"
            )
        if set(rec_b.keys()) != expected_keys_b:
            errors.append(f"chaves inesperadas em effect_reconciliation: {sorted(rec_b.keys())!r}")
        for shared_key in ASFC_SHARED_RECONCILIATION_KEYS:
            if shared_key in rec_a and shared_key in rec_b:
                if not _strict_json_equal(rec_a[shared_key], rec_b[shared_key]):
                    errors.append(
                        f"effect_reconciliation_rules.{shared_key}={rec_a[shared_key]!r} != "
                        f"effect_reconciliation.{shared_key}={rec_b[shared_key]!r}"
                    )
        disposition = rec_b.get("unknown_effect_disposition")
        unknown_rule = rec_a.get("unknown_effect_rule")
        if (
            not isinstance(disposition, str)
            or disposition != "QUARANTINE_OR_RECONCILE"
            or not isinstance(unknown_rule, str)
            or not unknown_rule.endswith(f"=> {disposition}")
        ):
            errors.append(
                f"unknown_effect_disposition={disposition!r} incompatível com "
                f"unknown_effect_rule={unknown_rule!r}"
            )

    locks_a = binding.get("epistemic_locks")
    locks_b = parallel.get("upstream_epistemic_locks")
    if not isinstance(locks_a, dict) or not isinstance(locks_b, dict):
        errors.append("blocos epistemic_locks/upstream_epistemic_locks ausentes ou inválidos")
    elif not _strict_json_equal(locks_a, locks_b):
        errors.append("epistemic_locks diverge de upstream_epistemic_locks")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: divergência de equivalência estrita entre "
            f"asfc_v01_readonly_binding e asfc_authority_serialization_and_fencing:\n - {joined}"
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
    validate_asfc_v01_readonly_binding(bridge, schemas)
    validate_asfc_v0_1_parity(bridge, schemas)
    validate_asfc_blocks_strict_equivalence(bridge)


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


def test_asfc_v01_readonly_binding_mutations_fail_closed() -> None:
    """Mutar qualquer regra ASFC-v0.1 (SNAPSHOT_ONLY, FENCING != ROLLBACK, EFFECT_STATE_UNKNOWN) falha fechado."""
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()

    # 1. Aceitar SNAPSHOT_ONLY deve falhar fechado
    mutated_snapshot = copy.deepcopy(load_bridge_map())
    mutated_snapshot["asfc_v01_readonly_binding"]["accepted_revocation_models"].append(
        "SNAPSHOT_ONLY"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_snapshot, schemas, kernel_doc)

    # 2. Equiparar fencing a rollback deve falhar fechado
    mutated_fencing = copy.deepcopy(load_bridge_map())
    mutated_fencing["asfc_v01_readonly_binding"]["execution_fence_rules"]["fencing_is_rollback"] = (
        True
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_fencing, schemas, kernel_doc)

    # 3. Permitir retry automático em EFFECT_STATE_UNKNOWN deve falhar fechado
    mutated_retry = copy.deepcopy(load_bridge_map())
    mutated_retry["asfc_v01_readonly_binding"]["effect_reconciliation_rules"][
        "automatic_retry_allowed_on_unknown"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_retry, schemas, kernel_doc)

    # 4. Promover trava epistêmica ASFC-v0.1 deve falhar fechado
    mutated_lock = copy.deepcopy(load_bridge_map())
    mutated_lock["asfc_v01_readonly_binding"]["epistemic_locks"][
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY"
    ] = "ESTABLISHED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_lock, schemas, kernel_doc)


PUBLISHED_KDOC_BLOCKER_CONTRACTS: dict[str, tuple[str, Path]] = {
    "ALGM-B02": (
        "KDOC-05",
        Path("docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md"),
    ),
    "ALGM-B03": (
        "KDOC-09",
        Path("docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md"),
    ),
    "ALGM-B04": (
        "KDOC-10",
        Path("docs/contracts/ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1.md"),
    ),
    "ALGM-B05": (
        "KDOC-13",
        Path("docs/contracts/ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1.md"),
    ),
}


def validate_algm_blockers_kdoc_parity(repo_root: Path = REPO_ROOT) -> None:
    """Valida existência em disco de KDOC-05/09/10/13 e aderência de ALGM-B02..ALGM-B05."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}"
        )
    content = contract_path.read_text(encoding="utf-8")
    blocker_rows = _extract_marked_table_rows(content, "ALGM-BLOCKERS")
    rows_by_id = {row[0].strip("`"): row for row in blocker_rows}

    errors: list[str] = []
    for blocker_id, (kdoc_id, kdoc_rel_path) in PUBLISHED_KDOC_BLOCKER_CONTRACTS.items():
        kdoc_abs_path = repo_root / kdoc_rel_path
        if not kdoc_abs_path.is_file():
            errors.append(
                f"contrato publicado {kdoc_id} ausente em disco: {kdoc_rel_path.as_posix()}"
            )
        else:
            kdoc_text = kdoc_abs_path.read_text(encoding="utf-8")
            if not kdoc_text.strip():
                errors.append(
                    f"contrato publicado {kdoc_id} está vazio: {kdoc_rel_path.as_posix()}"
                )
            if kdoc_rel_path.stem not in kdoc_text:
                errors.append(
                    f"contrato publicado {kdoc_id} não declara identificador "
                    f"{kdoc_rel_path.stem}: {kdoc_rel_path.as_posix()}"
                )
            if "DRAFT" not in kdoc_text or "NOT_AUTHORIZED" not in kdoc_text:
                errors.append(
                    f"contrato publicado {kdoc_id} deve preservar rascunho normativo "
                    f"(DRAFT e NOT_AUTHORIZED): {kdoc_rel_path.as_posix()}"
                )

        row = rows_by_id.get(blocker_id)
        if row is None:
            errors.append(f"bloqueio obrigatório ausente em ALGM-BLOCKERS: {blocker_id}")
            continue
        row_text = " | ".join(row)
        status_cell = row[-1].strip("`")
        if status_cell != "BLOCKED":
            errors.append(
                f"{blocker_id} deve permanecer BLOCKED enquanto revisão adversarial/AK-PD-08 "
                f"estiverem pendentes (obtido {status_cell!r})"
            )
        if re.search(r"(?i)aus[êe]ncia\s+d[oa]\s+(?:contrato|especifica[çc][ãa]o)", row_text):
            errors.append(
                f"{blocker_id} alega falsamente ausência documental de {kdoc_id}, já publicado em "
                f"{kdoc_rel_path.as_posix()}"
            )
        for required_token in (
            kdoc_id,
            kdoc_rel_path.as_posix(),
            "SPECIFIED_DRAFT",
            "revisão adversarial",
            "AK-PD-08",
        ):
            if required_token not in row_text:
                errors.append(f"{blocker_id} deve referenciar {required_token!r} em ALGM-BLOCKERS")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: divergência entre ALGM-B02..ALGM-B05 e contratos KDOC-05/09/10/13:\n"
            f" - {joined}"
        )


def test_algm_blockers_reflect_published_kdoc_contracts(tmp_path: Path) -> None:
    """Valida existência em disco de KDOC-05/09/10/13 e aderência fail-closed de ALGM-B02..ALGM-B05."""
    validate_algm_blockers_kdoc_parity(REPO_ROOT)

    # Clona contrato e os 4 KDOCs para testar mutações negativas
    def _clone_kdoc_bundle(dest: Path) -> None:
        for rel in (
            CONTRACT_REL_PATH,
            *(path for _, path in PUBLISHED_KDOC_BLOCKER_CONTRACTS.values()),
        ):
            dst = dest / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    # 1. Negativo: remover qualquer KDOC publicado do disco falha fechado
    missing_dir = tmp_path / "missing_kdoc"
    _clone_kdoc_bundle(missing_dir)
    (missing_dir / PUBLISHED_KDOC_BLOCKER_CONTRACTS["ALGM-B02"][1]).unlink()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_algm_blockers_kdoc_parity(missing_dir)

    # 2. Negativo: regressão alegando ausência documental de KDOC-05 falha fechado
    false_absence_dir = tmp_path / "false_absence"
    _clone_kdoc_bundle(false_absence_dir)
    contract_copy = false_absence_dir / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"\| `ALGM-B02` \|[^\n]+",
        "| `ALGM-B02` | Ausência do contrato `KDOC-05` (`ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`) | Publicação pendente. | `BLOCKED` |",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_algm_blockers_kdoc_parity(false_absence_dir)


# ---------------------------------------------------------------------------
# Parte 3: Paridade read-only e testes negativos fail-closed do ASFC-v0.1 (RA-01.2)
# ---------------------------------------------------------------------------


def test_governance_mac_bridge_binds_asfc_v0_1_read_only() -> None:
    """Valida vínculo read-only da ponte JSON ao ASFC-v0.1 (Delta RA-01.2) sem mutar dHi93Ie89Sc."""
    bridge = load_bridge_map()
    schemas = load_canonical_schemas()
    validate_locks(bridge)
    validate_asfc_v01_readonly_binding(bridge, schemas)
    validate_asfc_v0_1_parity(bridge, schemas)
    validate_asfc_blocks_strict_equivalence(bridge)


def test_asfc_dual_blocks_strict_equivalence_against_disk_bridge() -> None:
    """Valida equivalência estrita entre asfc_v01_readonly_binding e asfc_authority_serialization_and_fencing."""
    bridge = load_bridge_map()
    validate_asfc_blocks_strict_equivalence(bridge)


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "missing_readonly_binding_block",
            lambda b: b.pop("asfc_v01_readonly_binding"),
        ),
        (
            "missing_parallel_asfc_block",
            lambda b: b.pop("asfc_authority_serialization_and_fencing"),
        ),
        (
            "diverged_target_contract",
            lambda b: b["asfc_authority_serialization_and_fencing"].__setitem__(
                "target_contract", "OTHER-CONTRACT-v0.1"
            ),
        ),
        (
            "diverged_schema_path",
            lambda b: b["asfc_authority_serialization_and_fencing"].__setitem__(
                "schema_path", "docs/contracts/OTHER.schema.json"
            ),
        ),
        (
            "diverged_schema_id",
            lambda b: b["asfc_authority_serialization_and_fencing"].__setitem__(
                "schema_id", "https://example.invalid/asfc.schema.json"
            ),
        ),
        (
            "diverged_access_mode",
            lambda b: b["asfc_authority_serialization_and_fencing"].__setitem__(
                "access_mode", "READ_WRITE"
            ),
        ),
        (
            "diverged_accepted_revocation_models",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "accepted_revocation_models"
            ].append("SNAPSHOT_ONLY"),
        ),
        (
            "diverged_rejected_revocation_models",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "rejected_revocation_models"
            ].__setitem__("SNAPSHOT_ONLY", "ALLOWED"),
        ),
        (
            "diverged_revocation_semantic_lock",
            lambda b: b["asfc_authority_serialization_and_fencing"].__setitem__(
                "revocation_effectiveness_semantic_lock", "GLOBAL_IMMEDIATE_REVOCATION"
            ),
        ),
        (
            "diverged_invariants_prefix",
            lambda b: b["asfc_authority_serialization_and_fencing"]["asfc_invariants"].__setitem__(
                0, "ASFC-I99-MISMATCHED-PREFIX"
            ),
        ),
        (
            "diverged_invariants_length",
            lambda b: b["asfc_authority_serialization_and_fencing"]["asfc_invariants"].pop(),
        ),
        (
            "diverged_execution_fence_bool",
            lambda b: b["asfc_authority_serialization_and_fencing"]["execution_fence"].__setitem__(
                "fencing_is_rollback", True
            ),
        ),
        (
            "diverged_execution_fence_type_int_vs_bool",
            lambda b: b["asfc_authority_serialization_and_fencing"]["execution_fence"].__setitem__(
                "fencing_is_rollback", 0
            ),
        ),
        (
            "diverged_execution_fence_extra_key",
            lambda b: b["asfc_authority_serialization_and_fencing"]["execution_fence"].__setitem__(
                "extra_unmapped_key", True
            ),
        ),
        (
            "diverged_reconciliation_unknown_rule",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "effect_reconciliation"
            ].__setitem__("unknown_effect_rule", "EFFECT_STATE_UNKNOWN => PROCEED"),
        ),
        (
            "diverged_reconciliation_disposition",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "effect_reconciliation"
            ].__setitem__("unknown_effect_disposition", "PROCEED"),
        ),
        (
            "diverged_reconciliation_retry_flag",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "effect_reconciliation"
            ].__setitem__("automatic_retry_allowed_on_unknown", True),
        ),
        (
            "diverged_reconciliation_extra_key",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "effect_reconciliation"
            ].__setitem__("unexpected_flag", False),
        ),
        (
            "diverged_epistemic_locks_value",
            lambda b: b["asfc_authority_serialization_and_fencing"][
                "upstream_epistemic_locks"
            ].__setitem__("IMPLEMENTATION", "AUTHORIZED"),
        ),
        (
            "diverged_epistemic_locks_extra_key",
            lambda b: b["asfc_v01_readonly_binding"]["epistemic_locks"].__setitem__(
                "EXTRA_LOCK", "NOT_AUTHORIZED"
            ),
        ),
    ],
)
def test_asfc_dual_blocks_divergence_fails_closed(case_name: str, mutator: Any) -> None:
    """Qualquer ausência, deriva de valor, tipo ou chave entre os dois blocos ASFC-v0.1 falha fechado."""
    mutated = copy.deepcopy(load_bridge_map())
    mutator(mutated)

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_asfc_blocks_strict_equivalence(mutated)


def test_governance_mac_contract_references_asfc_fencing_and_quarantine(tmp_path: Path) -> None:
    """Valida vínculo read-only do contrato Markdown ao ASFC-v0.1, ExecutionFence e quarentena."""
    content = validate_markdown_contract(REPO_ROOT)
    validate_readonly_schema_parity(REPO_ROOT, content)

    # Negativo 1: remover regra ExecutionFence do contrato Markdown falha fechado
    missing_fence_dir = tmp_path / "missing_fence"
    contract_copy = _clone_workspace_to_tmp(missing_fence_dir)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT",
        "FENCE_RULE_REMOVED",
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_all(missing_fence_dir)

    # Negativo 2: remover transição QUARANTINE_OR_RECONCILE do contrato Markdown falha fechado
    missing_quarantine_dir = tmp_path / "missing_quarantine"
    contract_copy_q = _clone_workspace_to_tmp(missing_quarantine_dir)
    tampered_q = original.replace("QUARANTINE_OR_RECONCILE", "BLIND_RETRY_ALLOWED")
    assert tampered_q != original
    contract_copy_q.write_text(tampered_q, encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_all(missing_quarantine_dir)


def test_asfc_v0_1_snapshot_only_fencing_rollback_and_lock_mutations_fail_closed() -> None:
    """Testes negativos fail-closed rejeitando SNAPSHOT_ONLY, FENCING == ROLLBACK e mutação de travas."""
    schemas = load_canonical_schemas()
    kernel_doc = load_kernel_source_tree_doc()

    # 1. Rejeita aceitação de SNAPSHOT_ONLY em accepted_revocation_models
    mutated_snapshot = copy.deepcopy(load_bridge_map())
    mutated_snapshot["asfc_authority_serialization_and_fencing"][
        "accepted_revocation_models"
    ].append("SNAPSHOT_ONLY")
    with pytest.raises(ValueError, match="SNAPSHOT_ONLY"):
        validate_bridge_map(mutated_snapshot, schemas, kernel_doc)

    # 2. Rejeita remoção da equivalência proibida SNAPSHOT_ONLY == REVOCATION_COVERAGE_ESTABLISHED
    mutated_eq_snapshot = copy.deepcopy(load_bridge_map())
    mutated_eq_snapshot["epistemic_and_integration_locks"]["forbidden_equivalences"].remove(
        "SNAPSHOT_ONLY == REVOCATION_COVERAGE_ESTABLISHED"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_eq_snapshot, schemas, kernel_doc)

    # 3. Rejeita FENCING == ROLLBACK (flag booleana, trava semântica e equivalência proibida)
    mutated_fencing_bool = copy.deepcopy(load_bridge_map())
    mutated_fencing_bool["asfc_authority_serialization_and_fencing"]["execution_fence"][
        "fencing_is_rollback"
    ] = True
    with pytest.raises(ValueError, match="FENCING == ROLLBACK"):
        validate_bridge_map(mutated_fencing_bool, schemas, kernel_doc)

    mutated_fencing_lock = copy.deepcopy(load_bridge_map())
    mutated_fencing_lock["asfc_authority_serialization_and_fencing"]["execution_fence"][
        "fencing_semantics_lock"
    ] = "FENCING == ROLLBACK"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_fencing_lock, schemas, kernel_doc)

    mutated_eq_fencing = copy.deepcopy(load_bridge_map())
    mutated_eq_fencing["epistemic_and_integration_locks"]["forbidden_equivalences"].remove(
        "FENCING == ROLLBACK"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_eq_fencing, schemas, kernel_doc)

    # 4. Rejeita retry cego / automático em EFFECT_STATE_UNKNOWN
    mutated_retry = copy.deepcopy(load_bridge_map())
    mutated_retry["asfc_authority_serialization_and_fencing"]["effect_reconciliation"][
        "automatic_retry_allowed_on_unknown"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_retry, schemas, kernel_doc)

    # 5. Rejeita mutação de travas epistêmicas do ASFC-v0.1 (IMPLEMENTATION / FREEZE)
    mutated_lock_impl = copy.deepcopy(load_bridge_map())
    mutated_lock_impl["asfc_authority_serialization_and_fencing"]["upstream_epistemic_locks"][
        "IMPLEMENTATION"
    ] = "AUTHORIZED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_lock_impl, schemas, kernel_doc)

    mutated_lock_freeze = copy.deepcopy(load_bridge_map())
    mutated_lock_freeze["asfc_authority_serialization_and_fencing"]["upstream_epistemic_locks"][
        "FREEZE"
    ] = "AUTHORIZED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_lock_freeze, schemas, kernel_doc)

    # 6. Rejeita desvinculação de domínio SELinux obrigatório (ex.: arkhe_quarantine_t)
    mutated_domains = copy.deepcopy(load_bridge_map())
    mutated_domains["mac_policy_and_workload_containment"][
        "asfc_dispatch_and_quarantine_domains"
    ].pop()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_bridge_map(mutated_domains, schemas, kernel_doc)
