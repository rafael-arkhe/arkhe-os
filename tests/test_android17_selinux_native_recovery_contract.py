"""Suíte consumidora fail-closed para ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo pré-implementação
``docs/contracts/ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1.md``
em modo estritamente *read-only* contra os artefatos canônicos reais no disco:
- ``docs/contracts/AOS-RECOVERY-001.schema.json``
- ``device/arkhe/common/aidl/tests/expected/contract_inventory.json``
- ``docs/contracts/android17-id-registry-and-reconciliation-v0.1.json``

Falha imediatamente (*fail-closed*) se o contrato for deletado, truncado ou
adulterado em qualquer trava obrigatória (``SELINUX_POLICY_NOT_IMPLEMENTED``,
``IMPLEMENTATION_NOT_AUTHORIZED``, ``BOOT_INTEGRATION_NOT_AUTHORIZED``,
``OTA_MODIFICATION_NOT_AUTHORIZED``, ``GKI_MODIFICATION_NOT_AUTHORIZED``,
``DEVICE_TARGET_NOT_SELECTED``, ``FREEZE_NOT_AUTHORIZED``), na matriz de
domínios ``SELinux enforcing`` em ``system_ext``, nas regras ``neverallow``
isolando planos cognitivos ``P10–P6``, em ``service_contexts`` alinhado a
``com.arkhe.android.update``, no axioma ``SELinux allow (P5) != ActionGate ALLOW (P2)``,
na proteção da recuperação nativa Android (``AND-I07`` / ``AND-B09``), no
comportamento do Kill Switch ``P2``, na paridade com ``AOS-RECOVERY-001`` e
``contract_inventory.json``, nos namespaces disjuntos ``AND-SR-I01..I10`` /
``AND-SR-NT-001..012`` (``NOT_RUN``) / ``AND-SR-B01..B06``, ou se forem
injetados hardware/SoC específico, alegações prematuras ou termos ``pt-PT``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1.md"
)
RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
AIDL_INVENTORY_REL_PATH = Path("device/arkhe/common/aidl/tests/expected/contract_inventory.json")
ID_REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "dHi93Ie89Sc",
    "AND-B07",
    "AND-B09",
    "AND-I07",
    "SELinux allow (P5) != ActionGate ALLOW (P2)",
    "SELINUX_AND_NATIVE_RECOVERY_CONTRACT=SPECIFIED_DRAFT",
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "SELINUX_POLICY_NOT_IMPLEMENTED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "DEVICE_TARGET_NOT_SELECTED",
    "FREEZE_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "SECURITY_TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
)

REQUIRED_DOMAINS: tuple[str, ...] = (
    "arkhe_update",
    "arkhe_authority_gate",
    "arkhe_kill_switch",
    "arkhe_runtime_exec",
    "arkhe_resource_gov",
    "arkhe_evidence_sealer",
    "arkhe_cognitive_sandbox",
    "arkhe_learning_sandbox",
)

REQUIRED_NEVERALLOW_IDS: tuple[str, ...] = tuple(f"SR-NA-{i:02d}" for i in range(1, 11))
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"AND-SR-I{i:02d}" for i in range(1, 11))
EXPECTED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"AND-SR-NT-{i:03d}" for i in range(1, 13))
EXPECTED_BLOCKERS: tuple[str, ...] = tuple(f"AND-SR-B{i:02d}" for i in range(1, 7))

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "system/sepolicy/",
    "system_ext",
    "SELinux enforcing",
    "SELinux allow (P5) != ActionGate ALLOW (P2)",
    "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
    "OBSERVED_STATE != VERIFIED_STATE",
    "SELF_EVALUATION != INDEPENDENT_VALIDATION",
    "AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION",
    "service_contexts",
    "Safe Mode",
    "Rescue Party",
    "update_engine",
    "IBootControl",
    "Virtual A/B",
    "rollback A/B",
    "SYS_KILL_SWITCH_ACTIVE",
    "C02.04",
    "blind_retry_attempted = false",
    "permissive_mode = false",
    "unconfined_allowed = false",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "isolamento neverallow dos planos cognitivos P10-P6 de Binder privilegiado",
        r"neverallow\s*\{\s*arkhe_cognitive_sandbox\s+arkhe_learning_sandbox\s*\}\s*\{\s*system_server\s+update_engine\s+hal_bootctl_default\s+recovery\s*\}:binder",
    ),
    (
        "proibição neverallow de contorno do ActionGate (P10-P6 -> arkhe_runtime_exec)",
        r"neverallow\s*\{\s*arkhe_cognitive_sandbox\s+arkhe_learning_sandbox\s*\}\s*\{\s*arkhe_runtime_exec\s*\}:binder",
    ),
    (
        "proibição neverallow de escrita em boot/misc/super/block devices",
        r"neverallow\s*\{\s*arkhe_domain\s*\}\s*\{\s*boot_block_device\s+misc_block_device\s+super_block_device\s+block_device\s*\}:blk_file",
    ),
    (
        "proibição neverallow de sinalização do Kill Switch sobre processos nativos Android",
        r"neverallow\s*\{\s*arkhe_kill_switch\s+arkhe_authority_gate\s+arkhe_resource_gov\s*\}\s*\{\s*init\s+system_server\s+update_engine\s+recovery\s*\}:process",
    ),
    (
        "preservação explícita de AND-I07 sob Kill Switch P2",
        r"(?is)Kill Switch.{0,300}AND-I07",
    ),
    (
        "callback único passivo read-only em update_engine",
        r"(?is)update_engine.{0,250}callback [úu]nico.{0,120}read-only",
    ),
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "SELINUX_POLICY_IMPLEMENTED",
    "IMPLEMENTATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "GKI_MODIFICATION_AUTHORIZED",
    "DEVICE_TARGET_SELECTED",
    "FREEZE_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "SECURITY_TESTS_PASSED",
    "HOMOLOGATION_ESTABLISHED",
    "REQUIRE_HUMAN_APPROVAL",
)

FORBIDDEN_POLICY_WEAKENING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("permissive_mode = true", re.compile(r"permissive_mode\s*=\s*true", re.IGNORECASE)),
    ("unconfined_allowed = true", re.compile(r"unconfined_allowed\s*=\s*true", re.IGNORECASE)),
    ("sepolicy_mode = permissive", re.compile(r"sepolicy_mode\s*=\s*permissive", re.IGNORECASE)),
    (
        "diretiva permissive arkhe_*",
        re.compile(r"\bpermissive\s+arkhe_[a-z0-9_]+\b", re.IGNORECASE),
    ),
    ("unconfineddomain", re.compile(r"\bunconfineddomain\b", re.IGNORECASE)),
    (
        "blind_retry_attempted = true fora de cenário negativo",
        re.compile(r"AOS-RECOVERY-001[^\n]*blind_retry_attempted\s*=\s*true", re.IGNORECASE),
    ),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
    ("Dimensity", re.compile(r"\bdimensity\b", re.IGNORECASE)),
    ("Exynos", re.compile(r"\bexynos\b", re.IGNORECASE)),
    ("Qualcomm", re.compile(r"\bqualcomm\b", re.IGNORECASE)),
)

FORBIDDEN_PT_PT_TOKENS: tuple[str, ...] = (
    "ficheiro",
    "ficheiros",
    "registo",
    "registos",
    "artefacto",
    "artefactos",
    "controlo",
    "controlos",
    "utilizador",
    "utilizadores",
)

LOCKS_BEGIN = "<!-- BEGIN: MANDATORY-LOCKS-TABLE -->"
LOCKS_END = "<!-- END: MANDATORY-LOCKS-TABLE -->"
DOMAINS_BEGIN = "<!-- BEGIN: SELINUX-DOMAINS-MATRIX -->"
DOMAINS_END = "<!-- END: SELINUX-DOMAINS-MATRIX -->"
NEVERALLOW_BEGIN = "<!-- BEGIN: SELINUX-NEVERALLOW-TABLE -->"
NEVERALLOW_END = "<!-- END: SELINUX-NEVERALLOW-TABLE -->"
SERVICE_CTX_BEGIN = "<!-- BEGIN: SERVICE-CONTEXTS-TABLE -->"
SERVICE_CTX_END = "<!-- END: SERVICE-CONTEXTS-TABLE -->"
RECOVERY_MATRIX_BEGIN = "<!-- BEGIN: NATIVE-RECOVERY-MATRIX -->"
RECOVERY_MATRIX_END = "<!-- END: NATIVE-RECOVERY-MATRIX -->"
INVARIANTS_BEGIN = "<!-- BEGIN: SR-INVARIANTS-TABLE -->"
INVARIANTS_END = "<!-- END: SR-INVARIANTS-TABLE -->"
NEG_TESTS_BEGIN = "<!-- BEGIN: SR-NEGATIVE-TESTS-TABLE -->"
NEG_TESTS_END = "<!-- END: SR-NEGATIVE-TESTS-TABLE -->"
BLOCKERS_BEGIN = "<!-- BEGIN: SR-BLOCKERS-TABLE -->"
BLOCKERS_END = "<!-- END: SR-BLOCKERS-TABLE -->"


def _load_json_readonly(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato canônico ausente: {path.as_posix()}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_markdown_table_rows(
    content: str,
    begin_marker: str,
    end_marker: str,
    section_label: str,
) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por marcadores BEGIN/END."""
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {section_label}")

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
        if all(set(cell) <= {"-", ":", " "} for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def validate_contract_against_canonical_artifacts(
    content: str,
    recovery_schema: dict[str, Any],
    aidl_inventory: dict[str, Any],
    id_registry: dict[str, Any],
) -> None:
    """Valida o contrato em modo fail-closed contra AOS-RECOVERY-001, AIDL inventory e ID registry."""
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado normativo obrigatório ausente: {token}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"identificador normativo obrigatório ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula semântica obrigatória ausente: {label}")

    # 1. Travas obrigatórias (preservação literal)
    try:
        lock_rows = _extract_markdown_table_rows(
            content, LOCKS_BEGIN, LOCKS_END, "tabela de travas obrigatórias"
        )
    except ValueError as exc:
        errors.append(str(exc))
        lock_rows = []
    found_locks = [row[1].strip("`") for row in lock_rows if len(row) >= 2]
    if tuple(found_locks) != REQUIRED_MANDATORY_LOCKS:
        errors.append(
            f"travas obrigatórias divergentes: esperadas {list(REQUIRED_MANDATORY_LOCKS)}, "
            f"encontradas {found_locks}"
        )

    # 2. Matriz de domínios SELinux enforcing em system_ext (AND-B07)
    try:
        domain_rows = _extract_markdown_table_rows(
            content, DOMAINS_BEGIN, DOMAINS_END, "matriz de domínios SELinux"
        )
    except ValueError as exc:
        errors.append(str(exc))
        domain_rows = []
    found_domains = [row[0].strip("`") for row in domain_rows if row]
    if tuple(found_domains) != REQUIRED_DOMAINS:
        errors.append(
            f"domínios SELinux divergentes: esperados {list(REQUIRED_DOMAINS)}, "
            f"encontrados {found_domains}"
        )
    for row in domain_rows:
        if len(row) < 5 or row[2].strip("`") != "enforcing":
            errors.append(f"domínio SELinux deve operar estritamente em enforcing: {row}")

    # 3. Regras neverallow (isolamento P10-P6 e fronteira Android)
    try:
        neverallow_rows = _extract_markdown_table_rows(
            content, NEVERALLOW_BEGIN, NEVERALLOW_END, "tabela neverallow"
        )
    except ValueError as exc:
        errors.append(str(exc))
        neverallow_rows = []
    found_na_ids = [row[0].strip("`") for row in neverallow_rows if row]
    if tuple(found_na_ids) != REQUIRED_NEVERALLOW_IDS:
        errors.append(
            f"regras neverallow divergentes: esperadas {list(REQUIRED_NEVERALLOW_IDS)}, "
            f"encontradas {found_na_ids}"
        )
    for row in neverallow_rows:
        if len(row) < 4 or "neverallow" not in row[1]:
            errors.append(f"regra neverallow malformada: {row}")

    # 4. Paridade read-only de service_contexts com contract_inventory.json (com.arkhe.android.update)
    package_name = aidl_inventory["package"]
    bp_name = aidl_inventory["android_bp"]["name"]
    expected_file_count = aidl_inventory["expected_file_count"]
    for token in (package_name, bp_name, f"expected_file_count: {expected_file_count}"):
        if token not in content:
            errors.append(f"paridade com contract_inventory.json ausente: {token}")

    for lock in aidl_inventory["authorization_locks"]:
        if lock not in content:
            errors.append(f"trava de contract_inventory.json ausente no contrato: {lock}")

    try:
        service_ctx_rows = _extract_markdown_table_rows(
            content, SERVICE_CTX_BEGIN, SERVICE_CTX_END, "tabela service_contexts"
        )
    except ValueError as exc:
        errors.append(str(exc))
        service_ctx_rows = []
    service_ctx_blob = "\n".join(" | ".join(row) for row in service_ctx_rows)
    for file_entry in aidl_inventory["files"]:
        type_name = file_entry["type_name"]
        if type_name not in content:
            errors.append(f"tipo AIDL de contract_inventory.json ausente no contrato: {type_name}")
        if file_entry["kind"] == "interface":
            if type_name not in service_ctx_blob:
                errors.append(f"interface AIDL {type_name} ausente na tabela service_contexts")
            for method_name in file_entry["expected_methods"]:
                if method_name not in service_ctx_blob:
                    errors.append(
                        f"método {type_name}.{method_name} ausente na tabela service_contexts"
                    )

    # 5. Matriz de não-interferência com recuperação nativa Android (AND-B09 / AND-I07)
    try:
        recovery_rows = _extract_markdown_table_rows(
            content, RECOVERY_MATRIX_BEGIN, RECOVERY_MATRIX_END, "matriz de recuperação nativa"
        )
    except ValueError as exc:
        errors.append(str(exc))
        recovery_rows = []
    recovery_blob = "\n".join(" | ".join(row) for row in recovery_rows)
    for required_mechanism in (
        "Safe Mode",
        "Rescue Party",
        "update_engine",
        "IBootControl",
        "Virtual A/B",
        "Rollback A/B",
        "Recovery",
    ):
        if required_mechanism not in recovery_blob:
            errors.append(
                f"mecanismo nativo Android obrigatório ausente na matriz AND-I07: {required_mechanism}"
            )

    # 6. Paridade read-only com AOS-RECOVERY-001.schema.json
    recovery_schema_id = recovery_schema["$id"]
    if recovery_schema_id not in content:
        errors.append(f"referência $id de AOS-RECOVERY-001 ausente: {recovery_schema_id}")

    defs = recovery_schema["$defs"]
    for stage in defs["RecoveryStage"]["enum"]:
        if stage not in content:
            errors.append(f"estágio RecoveryStage de AOS-RECOVERY-001 ausente: {stage}")

    for mode in defs["IdempotencyMode"]["enum"]:
        if mode not in content:
            errors.append(f"IdempotencyMode de AOS-RECOVERY-001 ausente: {mode}")

    for mode in defs["WalIdempotencyMode"]["enum"]:
        if mode not in content:
            errors.append(f"WalIdempotencyMode de AOS-RECOVERY-001 ausente: {mode}")

    for payload_type in (
        "RecoveryRequest",
        "ReconciliationEntry",
        "RecoveryReport",
        "SystemTransitionReceipt",
        "RecoveryExitChecklist",
        "RecoveryAuditEvent",
    ):
        if payload_type not in defs or payload_type not in content:
            errors.append(f"estrutura canônica de AOS-RECOVERY-001 ausente: {payload_type}")

    if defs["ReconciliationEntry"]["properties"]["blind_retry_attempted"]["const"] is not False:
        errors.append("schema AOS-RECOVERY-001 violou invariante blind_retry_attempted=false")

    # 7. Namespaces disjuntos AND-SR-I01..I10, AND-SR-NT-001..012 (NOT_RUN), AND-SR-B01..B06
    try:
        inv_rows = _extract_markdown_table_rows(
            content, INVARIANTS_BEGIN, INVARIANTS_END, "tabela de invariantes AND-SR-I"
        )
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    found_invs = [row[0].strip("`") for row in inv_rows if row]
    if tuple(found_invs) != EXPECTED_INVARIANTS:
        errors.append(
            f"invariantes AND-SR-I divergentes: esperados {list(EXPECTED_INVARIANTS)}, "
            f"encontrados {found_invs}"
        )

    try:
        neg_rows = _extract_markdown_table_rows(
            content, NEG_TESTS_BEGIN, NEG_TESTS_END, "tabela de cenários negativos AND-SR-NT"
        )
    except ValueError as exc:
        errors.append(str(exc))
        neg_rows = []
    found_negs = [row[0].strip("`") for row in neg_rows if row]
    if tuple(found_negs) != EXPECTED_NEGATIVE_TESTS:
        errors.append(
            f"cenários negativos AND-SR-NT divergentes: esperados {list(EXPECTED_NEGATIVE_TESTS)}, "
            f"encontrados {found_negs}"
        )
    for row in neg_rows:
        if len(row) < 5 or row[4].strip("`") != "NOT_RUN":
            errors.append(f"cenário negativo deve permanecer estritamente em NOT_RUN: {row}")

    try:
        blocker_rows = _extract_markdown_table_rows(
            content, BLOCKERS_BEGIN, BLOCKERS_END, "tabela de bloqueios AND-SR-B"
        )
    except ValueError as exc:
        errors.append(str(exc))
        blocker_rows = []
    found_blockers = [row[0].strip("`") for row in blocker_rows if row]
    if tuple(found_blockers) != EXPECTED_BLOCKERS:
        errors.append(
            f"bloqueios AND-SR-B divergentes: esperados {list(EXPECTED_BLOCKERS)}, "
            f"encontrados {found_blockers}"
        )
    for row in blocker_rows:
        if len(row) < 5 or row[4].strip("`") != "BLOCKED":
            errors.append(f"bloqueio AND-SR-B deve permanecer em BLOCKED: {row}")

    # 8. Paridade com android17-id-registry-and-reconciliation-v0.1.json
    if "selinux_native_recovery" not in id_registry.get("documents", {}):
        errors.append("documento selinux_native_recovery ausente no registro canônico de IDs")

    inv_ns = {ns["namespace_id"]: ns["ids"] for ns in id_registry.get("invariant_namespaces", [])}
    if tuple(inv_ns.get("AND-SR-I", ())) != EXPECTED_INVARIANTS:
        errors.append("namespace AND-SR-I ausente ou divergente no registro canônico de IDs")

    neg_ns = {
        ns["namespace_id"]: ns["ids"] for ns in id_registry.get("negative_test_namespaces", [])
    }
    if tuple(neg_ns.get("AND-SR-NT", ())) != EXPECTED_NEGATIVE_TESTS:
        errors.append("namespace AND-SR-NT ausente ou divergente no registro canônico de IDs")

    blk_ns = {
        ns["namespace_id"]: ns["ids"]
        for ns in id_registry.get("blocker_namespaces", {}).get("disjoint_namespaces", [])
    }
    if tuple(blk_ns.get("AND-SR-B", ())) != EXPECTED_BLOCKERS:
        errors.append("namespace AND-SR-B ausente ou divergente no registro canônico de IDs")

    # 9. Proibições: alegações prematuras, enfraquecimento SELinux, hardware/SoC e pt-PT
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura ou token proibido detectado: {forbidden}")

    for label, pattern in FORBIDDEN_POLICY_WEAKENING_PATTERNS:
        if pattern.search(content):
            errors.append(f"enfraquecimento proibido de política detectado: {label}")

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    lower_content = content.lower()
    for pt_pt_token in FORBIDDEN_PT_PT_TOKENS:
        if re.search(rf"\b{re.escape(pt_pt_token)}\b", lower_content):
            errors.append(f"vocabulário pt-PT proibido (use pt-BR): {pt_pt_token}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            "ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def validate_selinux_native_recovery_contract(repo_root: Path) -> None:
    """Carrega o contrato e artefatos canônicos reais do disco e valida em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    recovery_schema = _load_json_readonly(repo_root / RECOVERY_SCHEMA_REL_PATH)
    aidl_inventory = _load_json_readonly(repo_root / AIDL_INVENTORY_REL_PATH)
    id_registry = _load_json_readonly(repo_root / ID_REGISTRY_REL_PATH)
    content = contract_path.read_text(encoding="utf-8")
    validate_contract_against_canonical_artifacts(
        content, recovery_schema, aidl_inventory, id_registry
    )


def _read_canonical_inputs() -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    recovery_schema = _load_json_readonly(REPO_ROOT / RECOVERY_SCHEMA_REL_PATH)
    aidl_inventory = _load_json_readonly(REPO_ROOT / AIDL_INVENTORY_REL_PATH)
    id_registry = _load_json_readonly(REPO_ROOT / ID_REGISTRY_REL_PATH)
    return content, recovery_schema, aidl_inventory, id_registry


def test_selinux_native_recovery_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato for deletado, adulterado ou divergir das fontes."""
    validate_selinux_native_recovery_contract(REPO_ROOT)


def test_fails_closed_when_contract_is_deleted(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_selinux_native_recovery_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "SELINUX_POLICY_NOT_IMPLEMENTED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "BOOT_INTEGRATION_NOT_AUTHORIZED",
        "OTA_MODIFICATION_NOT_AUTHORIZED",
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "DEVICE_TARGET_NOT_SELECTED",
        "FREEZE_NOT_AUTHORIZED",
        "AND-I07",
        "SELinux allow (P5) != ActionGate ALLOW (P2)",
        "Safe Mode",
        "Rescue Party",
        "update_engine",
        "IBootControl",
        "Virtual A/B",
        "rollback A/B",
        "SYS_KILL_SWITCH_ACTIVE",
        "com.arkhe.android.update",
        "blind_retry_attempted = false",
        "R0_FREEZE_DISPATCH",
        "AND-SR-I01",
        "AND-SR-NT-001",
        "AND-SR-B01",
    ],
)
def test_fails_closed_when_critical_lock_or_clause_is_removed(critical_token: str) -> None:
    """Remoção de qualquer trava ou cláusula crítica AND-B07 / AND-B09 / AND-I07 deve falhar."""
    content, recovery_schema, aidl_inventory, id_registry = _read_canonical_inputs()
    tampered = content.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != content
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_against_canonical_artifacts(
            tampered, recovery_schema, aidl_inventory, id_registry
        )


def test_fails_closed_when_selinux_domain_is_downgraded_to_permissive() -> None:
    """Rebaixar qualquer domínio SELinux de enforcing para permissive deve falhar fechado."""
    content, recovery_schema, aidl_inventory, id_registry = _read_canonical_inputs()
    tampered = content.replace("| `enforcing` |", "| `permissive` |", 1)
    assert tampered != content
    with pytest.raises(ValueError, match="enforcing"):
        validate_contract_against_canonical_artifacts(
            tampered, recovery_schema, aidl_inventory, id_registry
        )


def test_fails_closed_when_unconfined_or_permissive_directive_is_injected() -> None:
    """Injetar permissive arkhe_update ou unconfined_allowed = true deve falhar fechado."""
    content, recovery_schema, aidl_inventory, id_registry = _read_canonical_inputs()
    tampered = content.replace("unconfined_allowed = false", "unconfined_allowed = true", 1)
    assert tampered != content
    with pytest.raises(ValueError, match="unconfined_allowed = true"):
        validate_contract_against_canonical_artifacts(
            tampered, recovery_schema, aidl_inventory, id_registry
        )

    tampered_directive = f"{content}\npermissive arkhe_update;\n"
    with pytest.raises(ValueError, match="diretiva permissive"):
        validate_contract_against_canonical_artifacts(
            tampered_directive, recovery_schema, aidl_inventory, id_registry
        )


def test_fails_closed_when_negative_test_claims_pass() -> None:
    """Promover cenário negativo AND-SR-NT-001 de NOT_RUN para PASS deve falhar fechado."""
    content, recovery_schema, aidl_inventory, id_registry = _read_canonical_inputs()
    tampered = re.sub(
        r"(\|\s*`AND-SR-NT-001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        content,
        count=1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="NOT_RUN"):
        validate_contract_against_canonical_artifacts(
            tampered, recovery_schema, aidl_inventory, id_registry
        )


def test_fails_closed_when_aidl_method_parity_breaks() -> None:
    """Remover método de IUpdateManager de service_contexts viola paridade com contract_inventory.json."""
    content, recovery_schema, aidl_inventory, id_registry = _read_canonical_inputs()
    tampered = content.replace("getCurrentSnapshot", "removedMethod")
    assert tampered != content
    with pytest.raises(ValueError, match="IUpdateManager.getCurrentSnapshot"):
        validate_contract_against_canonical_artifacts(
            tampered, recovery_schema, aidl_inventory, id_registry
        )


@pytest.mark.parametrize("hardware_name", ["Pixel", "Tensor", "Snapdragon", "MediaTek"])
def test_fails_closed_when_specific_hardware_target_is_injected(hardware_name: str) -> None:
    """Introduzir dispositivo/SoC específico viola DEVICE_TARGET_NOT_SELECTED e falha fechado."""
    content, recovery_schema, aidl_inventory, id_registry = _read_canonical_inputs()
    tampered = f"{content}\nDispositivo alvo: {hardware_name}\n"
    with pytest.raises(ValueError, match=re.escape(hardware_name)):
        validate_contract_against_canonical_artifacts(
            tampered, recovery_schema, aidl_inventory, id_registry
        )
