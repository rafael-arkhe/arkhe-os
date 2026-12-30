"""Suíte consumidora fail-closed para ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.

Valida em modo fail-closed:
1. Checagens estruturais sobre `docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md`:
   - Presença das travas mecânicas e epistêmicas (`IMPLEMENTATION=NOT_AUTHORIZED`,
     `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`, `AGI_RUNTIME=NOT_INTEGRATED`,
     `MAC_POLICY_COMPILED=NOT_GENERATED`, `PRODUCTION_CONFIG=NOT_GENERATED`,
     `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`);
   - Invariantes `ALGM-I01..ALGM-I12`, fronteira `P7` <-> `P8` (`P7P8-R01..P7P8-R08`),
     matriz comparativa `AK-PD-08` (`SELinux`, `AppArmor`, `Landlock`, `arkhe/lsm/`),
     8 domínios MAC (`arkhe_trust_authority_t..arkhe_quarantine_t`),
     8 regras `neverallow` (`MAC-NA-01..MAC-NA-08`), 10 bloqueios `ALGM-B01..ALGM-B10` (`BLOCKED`)
     e 12 critérios `ALGM-T01..ALGM-T12` (`NOT_RUN`);
   - Proibição absoluta de alegações prematuras de implementação, governança ativa ou integração AGI;
   - Preservação read-only de `AK-PD-08` como `PENDING` em
     `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`.
2. Paridade read-only contra os 9 schemas canônicos `AOS-*` e `AGI-GO-*` no disco sem mutá-los.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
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
    "FREEZE=NOT_AUTHORIZED",
    "arkhe-linux-governance-mac-bridge-v0.1.json",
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
        "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json",
    ),
    ("AGI-GO-DURABLE-EXECUTION-001", "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json"),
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

    # 10 bloqueios ALGM-B01..ALGM-B10 (todos BLOCKED)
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
        if status_cell != "BLOCKED":
            errors.append(
                f"bloqueio {blk_id} deve permanecer com status BLOCKED (encontrado: {status_cell!r})"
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

    # 9. AGI-GO-DURABLE-EXECUTION-001
    durable = loaded_schemas["AGI-GO-DURABLE-EXECUTION-001"]
    logical_catalog = durable["x-aos-contract"]["logical_contracts_catalog"]
    if len(logical_catalog) != 18:
        errors.append(
            f"AGI-GO-DURABLE-EXECUTION-001 deve manter 18 contratos lógicos, encontrados {len(logical_catalog)}"
        )
    if durable["x-aos-contract"]["epistemic_status"] != "SPECIFIED_DRAFT":
        errors.append("AGI-GO-DURABLE-EXECUTION-001 deve manter epistemic_status='SPECIFIED_DRAFT'")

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
