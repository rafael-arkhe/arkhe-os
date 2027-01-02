"""Suíte consumidora fail-closed para ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo
`docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md` e falha
imediatamente em modo fail-closed (inclusive sob `python3 -O`) se o documento
estiver ausente, vazio ou adulterado — cobrindo:
- critério global `ACCEPT_UPDATE`, travas obrigatórias e proibição de alegações prematuras;
- máquina de estados atômica A/B (`SLOT_A`, `SLOT_B`, `max_boot_attempts <= 3`, `dm-verity`);
- proteção anti-rollback monotônica (`Valid-Until`, `SVN`, `AL-I12`);
- independência estrita de `P8 AGI.go` (`ARKHE-RECOVERY` sem pacotes `AGI.go`, `AL-I10`);
- paridade *read-only* direta com `docs/contracts/AOS-RECOVERY-001.schema.json`
  (estágios `R0–R8`, 4 payloads, `IdempotencyMode`, `C1–C11`, `F1–F7`,
  `blind_retry_attempted = false`, `PARTIAL != FAILED` e transições de `RECOVERY`);
- paridade taxonômica F0 (zero `AL-I13+` e zero rótulos legados de `P7`/`P8`/`P9`);
- critérios `AL-UPD-T001..AL-UPD-T012` obrigatoriamente em `NOT_RUN` e bloqueios
  `AL-B08`, `AL-B09`, `AL-B10` obrigatoriamente em `BLOCKED`.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md")
AOS_RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
ASFC_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
READONLY_BOUND_CONTRACTS: tuple[Path, ...] = (
    Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md"),
    AOS_RECOVERY_SCHEMA_REL_PATH,
    ASFC_SCHEMA_REL_PATH,
    Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md"),
    Path("docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md"),
    Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md"),
)

GLOBAL_ACCEPT_UPDATE_CRITERION = (
    "ACCEPT_UPDATE = SignatureValid ∧ DigestMatchesManifest ∧ FreshnessValid ∧ "
    "MonotonicVersion ∧ AntiRollbackCounterValid ∧ TargetSlotVerified ∧ "
    "SbomAndProvenanceValid ∧ RecoveryPathIntact"
)

MANDATORY_EXECUTION_PATH = (
    "Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt"
)

REQUIRED_INVARIANTS: tuple[str, ...] = (
    "AL-I01",
    "AL-I04",
    "AL-I10",
    "AL-I11",
    "AL-I12",
    "AL-UPD-I01",
    "AL-UPD-I02",
    "AL-UPD-I03",
    "AL-UPD-I04",
)

REQUIRED_THREATS: tuple[str, ...] = tuple(f"AL-UPD-TM-{i:02d}" for i in range(1, 7))

REQUIRED_AB_STATES: tuple[str, ...] = (
    "IDLE_VERIFIED",
    "STAGING_DOWNLOAD",
    "STAGING_VERIFIED",
    "PENDING_REBOOT_TRIAL",
    "BOOT_TRIAL_ACTIVE",
    "COMMITTED_ACTIVE",
    "ROLLBACK_TRIGGERED",
    "RECOVERY_FALLBACK",
    "UPDATE_BLOCKED",
)

REQUIRED_RECOVERY_STAGE_CODES: tuple[str, ...] = tuple(f"R{i}" for i in range(0, 9))
REQUIRED_VERIFICATION_CRITERIA: tuple[str, ...] = tuple(f"AL-UPD-T{i:03d}" for i in range(1, 13))
REQUIRED_BLOCKERS: tuple[str, ...] = ("AL-B08", "AL-B09", "AL-B10")

ORPHAN_AL_INVARIANT_RE = re.compile(r"\bAL-I(?:1[3-9]|[2-9]\d|\d{3,})\b")

FORBIDDEN_LEGACY_PLANE_LABELS: tuple[str, ...] = (
    "P7 Evidência",
    "P8 Atualização",
    "P9 Execução cognitiva",
    "P9 AGI.go",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "UPDATE_PIPELINE=NOT_IMPLEMENTED",
    "AB_STATE_MACHINE=SPECIFIED_DRAFT",
    "RECOVERY=NOT_IMPLEMENTED",
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "IMAGE_BUILD=NOT_AUTHORIZED",
    "PACKAGE_REPO=NOT_PROVISIONED",
    "ANTI_ROLLBACK=PLATFORM_DEPENDENT",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "SECURITY_HOMOLOGATION=NOT_ESTABLISHED",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED",
    "FORMAL_VERIFICATION=NOT_PERFORMED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "UPDATE_PIPELINE=IMPLEMENTED",
    "AB_STATE_MACHINE=FROZEN",
    "RECOVERY=IMPLEMENTED",
    "BUILD_PIPELINE=IMPLEMENTED",
    "IMAGE_BUILD=AUTHORIZED",
    "TESTS=PASSED",
    "TESTS=PASS",
    "HOMOLOGATION=ESTABLISHED",
    "SECURITY_HOMOLOGATION=ESTABLISHED",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=ESTABLISHED",
    "FORMAL_VERIFICATION=PERFORMED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1",
    "ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1",
    "rafael-arkhe/arkhe-os",
    "AL-SUB-08",
    "AL-SUB-09",
    "Capacidade ≠ autoridade",
    "Identidade ≠ privilégio",
    "Execução ≠ autorização",
    MANDATORY_EXECUTION_PATH,
    "SLOT_A",
    "SLOT_B",
    "ARKHE-RECOVERY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "recovery_key_off_volume = true",
    "dm-verity",
    "max_boot_attempts <= 3",
    "Yocto/OpenEmbedded",
    "packages.arkhe.computer",
    "Valid-Until",
    "<= 14 dias",
    "<= 7 dias",
    "SPDX",
    "CycloneDX",
    "AOS-RECOVERY-001",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "P8 AGI.go",
    "AGI.go Runtime",
    "blind_retry_attempted = false",
    "receiver_ack_only = false",
    "PARTIAL != FAILED",
    "C1–C11",
    "F1–F7",
    "verifier_identity != executor_identity",
    "ASFC-v0.1",
    "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
    "FENCING != ROLLBACK",
    "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT",
    "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)",
)


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por BEGIN/END."""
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
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def _strip_code_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_arkhe_linux_update_recovery_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed o contrato ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio em {CONTRACT_REL_PATH}")

    errors: list[str] = []

    if GLOBAL_ACCEPT_UPDATE_CRITERION not in content:
        errors.append(f"critério global ausente: {GLOBAL_ACCEPT_UPDATE_CRITERION}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"token obrigatório ausente no contrato: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de status ausente: {lock}")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no contrato: {forbidden}")

    orphan_ids = sorted(set(ORPHAN_AL_INVARIANT_RE.findall(content)))
    if orphan_ids:
        errors.append(
            f"identificador(es) órfão(s) fora do conjunto fechado AL-I01..AL-I12: {orphan_ids}"
        )

    for legacy_label in FORBIDDEN_LEGACY_PLANE_LABELS:
        if legacy_label in content:
            errors.append(f"rótulo legado de plano proibido detectado: {legacy_label!r}")

    # Tabela de invariantes
    try:
        inv_rows = _extract_marked_table_rows(content, "AL-UPD-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        inv_ids = tuple(_strip_code_ticks(row[0]) for row in inv_rows if row)
        if inv_ids != REQUIRED_INVARIANTS:
            errors.append(
                f"tabela AL-UPD-INVARIANTS deve conter exatamente {REQUIRED_INVARIANTS}, "
                f"encontrado: {inv_ids}"
            )

    # Tabela de ameaças STRIDE
    try:
        threat_rows = _extract_marked_table_rows(content, "AL-UPD-THREATS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        threat_ids = tuple(_strip_code_ticks(row[0]) for row in threat_rows if row)
        if threat_ids != REQUIRED_THREATS:
            errors.append(
                f"tabela AL-UPD-THREATS deve conter exatamente {REQUIRED_THREATS}, "
                f"encontrado: {threat_ids}"
            )

    # Tabela da máquina de estados A/B
    try:
        ab_rows = _extract_marked_table_rows(content, "AL-UPD-AB-STATES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        ab_states = tuple(_strip_code_ticks(row[0]) for row in ab_rows if row)
        if ab_states != REQUIRED_AB_STATES:
            errors.append(
                f"máquina de estados A/B deve conter exatamente {REQUIRED_AB_STATES}, "
                f"encontrado: {ab_states}"
            )

    # Tabela dos 9 estágios R0-R8
    try:
        stage_rows = _extract_marked_table_rows(content, "AL-UPD-RECOVERY-STAGES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        stage_codes = tuple(_strip_code_ticks(row[0]) for row in stage_rows if row)
        if stage_codes != REQUIRED_RECOVERY_STAGE_CODES:
            errors.append(
                f"tabela AL-UPD-RECOVERY-STAGES deve cobrir exatamente "
                f"{REQUIRED_RECOVERY_STAGE_CODES}, encontrado: {stage_codes}"
            )
        for row in stage_rows:
            if len(row) >= 4 and "Nenhuma" not in row[3]:
                errors.append(
                    f"estágio {row[0]} deve declarar independência total de P8 AGI.go (Nenhuma)"
                )

    # Critérios de verificação (todos obrigatoriamente NOT_RUN)
    try:
        crit_rows = _extract_marked_table_rows(content, "AL-UPD-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        crit_map = {_strip_code_ticks(row[0]): row for row in crit_rows if len(row) >= 5}
        if tuple(crit_map.keys()) != REQUIRED_VERIFICATION_CRITERIA:
            errors.append(
                f"critérios de verificação devem cobrir exatamente "
                f"{REQUIRED_VERIFICATION_CRITERIA}, encontrado: {tuple(crit_map.keys())}"
            )
        for crit_id, row in crit_map.items():
            status = _strip_code_ticks(row[4])
            if status != "NOT_RUN":
                errors.append(
                    f"critério {crit_id} deve permanecer em NOT_RUN, encontrado: {status}"
                )

    # Bloqueios (todos obrigatoriamente BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "AL-UPD-BLOCKERS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        blocker_map = {_strip_code_ticks(row[0]): row for row in blocker_rows if len(row) >= 5}
        if tuple(blocker_map.keys()) != REQUIRED_BLOCKERS:
            errors.append(
                f"tabela AL-UPD-BLOCKERS deve cobrir exatamente {REQUIRED_BLOCKERS}, "
                f"encontrado: {tuple(blocker_map.keys())}"
            )
        for blocker_id, row in blocker_map.items():
            status = _strip_code_ticks(row[4])
            if status != "BLOCKED":
                errors.append(f"{blocker_id} deve permanecer em BLOCKED, encontrado: {status}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1:\n - {joined}"
        )


def validate_update_recovery_aos_schema_parity(repo_root: Path) -> None:
    """Valida paridade read-only direta contra docs/contracts/AOS-RECOVERY-001.schema.json."""
    contract_path = repo_root / CONTRACT_REL_PATH
    schema_path = repo_root / AOS_RECOVERY_SCHEMA_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema canônico ausente em {AOS_RECOVERY_SCHEMA_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    defs = schema.get("$defs", {})
    errors: list[str] = []

    # 1. Estágios R0-R8 canônicos
    for stage_name in defs.get("RecoveryStage", {}).get("enum", []):
        if stage_name not in content:
            errors.append(f"estágio canônico de AOS-RECOVERY-001 ausente no contrato: {stage_name}")

    # 2. Enum IdempotencyMode completo
    for mode in defs.get("IdempotencyMode", {}).get("enum", []):
        if mode not in content:
            errors.append(f"IdempotencyMode de AOS-RECOVERY-001 ausente no contrato: {mode}")

    # 3. 4 payloads fechados
    for payload_name in (
        "RecoveryRequest",
        "ReconciliationEntry",
        "RecoveryReport",
        "SystemTransitionReceipt",
    ):
        if payload_name not in defs:
            errors.append(
                f"payload esperado ausente em AOS-RECOVERY-001.schema.json: {payload_name}"
            )
        if payload_name not in content:
            errors.append(f"payload de AOS-RECOVERY-001 ausente no contrato: {payload_name}")

    # 4. Todos os 15 estados do OS da matriz §13.2
    for os_state in schema.get("x-os-transition-matrix", {}).get("states", []):
        if os_state not in content:
            errors.append(f"estado OS de AOS-RECOVERY-001 ausente no contrato: {os_state}")

    # 5. Entradas/saídas de RECOVERY na matriz §13.2
    allowed_transitions = schema.get("x-os-transition-matrix", {}).get("allowed_transitions", {})
    recovery_exits = allowed_transitions.get("RECOVERY", [])
    if sorted(recovery_exits) != ["HALTED", "OPERATIONAL"]:
        errors.append(
            f"saídas de RECOVERY em AOS-RECOVERY-001.schema.json divergiram: {recovery_exits}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: divergência de paridade com AOS-RECOVERY-001.schema.json:\n - {joined}"
        )


def validate_update_recovery_asfc_schema_parity(repo_root: Path) -> None:
    """Valida paridade read-only direta contra ASFC-v0.1 (EFFECT_STATE_UNKNOWN e FENCING != ROLLBACK)."""
    contract_path = repo_root / CONTRACT_REL_PATH
    schema_path = repo_root / ASFC_SCHEMA_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema canônico ausente em {ASFC_SCHEMA_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    meta = schema.get("x-arkhe-contract", {})
    defs = schema.get("$defs", {})
    errors: list[str] = []

    schema_id = schema.get("$id", "")
    if not schema_id or schema_id not in content:
        errors.append(f"$id canônico de ASFC-v0.1 ausente no contrato: {schema_id}")

    rec_props = defs.get("EffectReconciliation", {}).get("properties", {})
    unknown_rule = rec_props.get("unknown_effect_rule", {}).get("const")
    if unknown_rule != "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE":
        errors.append(f"unknown_effect_rule divergiu em ASFC-v0.1.schema.json: {unknown_rule!r}")
    elif unknown_rule not in content:
        errors.append(f"regra canônica ASFC-v0.1 ausente no contrato: {unknown_rule}")
    if rec_props.get("blind_retry_prohibited", {}).get("const") is not True:
        errors.append("ASFC-v0.1.schema.json deve manter blind_retry_prohibited const=true")

    fence_props = defs.get("ExecutionFence", {}).get("properties", {})
    fencing_lock = fence_props.get("fencing_semantics_lock", {}).get("const")
    if fencing_lock != "FENCING != ROLLBACK":
        errors.append(f"fencing_semantics_lock divergiu em ASFC-v0.1.schema.json: {fencing_lock!r}")
    elif fencing_lock not in content:
        errors.append(f"trava canônica ASFC-v0.1 ausente no contrato: {fencing_lock}")
    if fence_props.get("fencing_is_rollback", {}).get("const") is not False:
        errors.append("ASFC-v0.1.schema.json deve manter fencing_is_rollback const=false")

    for rule_key in ("stale_token_rule", "monotonic_generation_rule"):
        rule_val = fence_props.get(rule_key, {}).get("const")
        if not rule_val or rule_val not in content:
            errors.append(f"regra ExecutionFence ({rule_key}) ausente no contrato: {rule_val!r}")

    expected_locks = {
        "epistemic_status": "SPECIFIED_DRAFT",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
        "FORMAL_VERIFICATION": "NOT_PERFORMED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    if meta.get("epistemic_locks") != expected_locks:
        errors.append("travas epistêmicas em ASFC-v0.1.schema.json divergiram do esperado")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: divergência de paridade read-only com ASFC-v0.1:\n - {joined}"
        )


def validate_update_recovery_readonly_bindings(repo_root: Path) -> None:
    """Valida existência em disco e citação das referências normativas read-only."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []
    for ref_rel in READONLY_BOUND_CONTRACTS:
        ref_path = repo_root / ref_rel
        if not ref_path.is_file():
            errors.append(f"referência read-only ausente em disco: {ref_rel.as_posix()}")
        elif not ref_path.read_text(encoding="utf-8").strip():
            errors.append(f"referência read-only vazia em disco: {ref_rel.as_posix()}")
        if ref_rel.as_posix() not in content:
            errors.append(f"referência read-only não citada no contrato: {ref_rel.as_posix()}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de vínculos read-only em "
            f"ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def _load_f0_taxonomy_validator():
    module_path = Path(__file__).with_name("test_arkhe_linux_distribution_architecture.py")
    spec = importlib.util.spec_from_file_location("arkhe_linux_f0_taxonomy_upd", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FAIL_CLOSED: não foi possível carregar {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate_f0_planes_and_invariants_taxonomy_parity


def test_arkhe_linux_update_recovery_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato, paridade AOS-RECOVERY-001/ASFC-v0.1 e vínculos read-only."""
    validate_arkhe_linux_update_recovery_contract(REPO_ROOT)
    validate_update_recovery_aos_schema_parity(REPO_ROOT)
    validate_update_recovery_asfc_schema_parity(REPO_ROOT)
    validate_update_recovery_readonly_bindings(REPO_ROOT)


def test_f0_planes_and_invariants_taxonomy_parity() -> None:
    """Guarda consumidora F0: valida paridade de P1–P10, AL-I01..AL-I12 e zero AL-I13+."""
    validator = _load_f0_taxonomy_validator()
    validator(REPO_ROOT)


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do contrato deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        GLOBAL_ACCEPT_UPDATE_CRITERION,
        "SLOT_A",
        "SLOT_B",
        "ARKHE-RECOVERY",
        "ARKHE-RECOVERY-SIGNING-KEY",
        "dm-verity",
        "max_boot_attempts <= 3",
        "Yocto/OpenEmbedded",
        "AOS-RECOVERY-001",
        "blind_retry_attempted = false",
        "receiver_ack_only = false",
        "PARTIAL != FAILED",
        "AL-I10",
        "AL-I11",
        "AL-I12",
        "AL-B08",
        "AL-B09",
        "UPDATE_PIPELINE=NOT_IMPLEMENTED",
        "RECOVERY=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "ASFC-v0.1",
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        "FENCING != ROLLBACK",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED",
        "FORMAL_VERIFICATION=NOT_PERFORMED",
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer token, trava ou cláusula crítica deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    if tampered == original:
        raise AssertionError(f"Mutação inválida: token {critical_token!r} não encontrado.")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Injeção de qualquer alegação prematura de implementação/freeze/homologação deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


@pytest.mark.parametrize("orphan_id", ("AL-I13", "AL-I14"))
def test_fails_closed_when_orphan_al_invariant_injected(tmp_path: Path, orphan_id: str) -> None:
    """Reintroduzir AL-I13 ou AL-I14 no contrato deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n- Órfão proibido: `{orphan_id}`\n", encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(orphan_id)):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


def test_fails_closed_when_verification_criterion_claims_pass(tmp_path: Path) -> None:
    """Promover AL-UPD-T001 de NOT_RUN para PASS deve falhar em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-UPD-T001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    if tampered == original:
        raise AssertionError("Mutação inválida: AL-UPD-T001 NOT_RUN não substituído.")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-UPD-T001"):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


def test_fails_closed_when_blocker_changed_from_blocked(tmp_path: Path) -> None:
    """Alterar AL-B08 de BLOCKED para RESOLVED deve falhar em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-B08`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`RESOLVED`\2",
        original,
        count=1,
    )
    if tampered == original:
        raise AssertionError("Mutação inválida: AL-B08 BLOCKED não substituído.")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-B08"):
        validate_arkhe_linux_update_recovery_contract(tmp_path)


def test_fails_closed_when_aos_recovery_stage_removed(tmp_path: Path) -> None:
    """Remover um estágio R0–R8 de AOS-RECOVERY-001 deve falhar na paridade de schema."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    schema_dst = tmp_path / AOS_RECOVERY_SCHEMA_REL_PATH
    schema_dst.parent.mkdir(parents=True, exist_ok=True)
    schema_dst.write_text(
        (REPO_ROOT / AOS_RECOVERY_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace("R4_QUERY_RECEIVER", "REMOVED_STAGE")
    if tampered == original:
        raise AssertionError("Mutação inválida: R4_QUERY_RECEIVER não encontrado.")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="R4_QUERY_RECEIVER"):
        validate_update_recovery_aos_schema_parity(tmp_path)


@pytest.mark.parametrize(
    "asfc_clause",
    (
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        "FENCING != ROLLBACK",
    ),
)
def test_fails_closed_when_asfc_clause_removed_from_update_recovery_contract(
    tmp_path: Path,
    asfc_clause: str,
) -> None:
    """Remover cláusula ASFC-v0.1 obrigatória deve falhar na paridade read-only contra ASFC-v0.1."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    schema_dst = tmp_path / ASFC_SCHEMA_REL_PATH
    schema_dst.parent.mkdir(parents=True, exist_ok=True)
    schema_dst.write_text(
        (REPO_ROOT / ASFC_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(asfc_clause, "REMOVED_ASFC_CLAUSE")
    if tampered == original:
        raise AssertionError(f"Mutação inválida: {asfc_clause!r} não encontrado.")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(asfc_clause)):
        validate_update_recovery_asfc_schema_parity(tmp_path)
