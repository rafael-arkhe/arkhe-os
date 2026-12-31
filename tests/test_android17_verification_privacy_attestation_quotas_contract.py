"""Suíte consumidora fail-closed para ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.

Valida mecanicamente o contrato consolidado pré-implementação
`docs/contracts/ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md`
cobrindo:
- `AND-B10` (Verificador Independente `P1`, `EV-01..EV-18`, consumo read-only de `AACA` / `u9d5cRrs1Gw`)
- `AND-B11` (Exclusão de Dados Pessoais LGPD em `P7`/`P1` via segregação, crypto-shredding e túmulo auditável)
- `AND-B12` (Protocolo de Atestação KeyMint/StrongBox, consumo read-only de `AOS-BOOT-001.schema.json` e limites de `ro.boot.*`)
- `AND-B13` (Matriz de Orçamentos e Quotas `P3` protegendo serviços nativos Android `AND-I07`)

Falha imediatamente (fail-closed) se o contrato for deletado, se qualquer trava
obrigatória ou axioma (`OBSERVED_STATE != VERIFIED_STATE`,
`SELF_EVALUATION != INDEPENDENT_VALIDATION`) for removido ou enfraquecido, se
`ro.boot.*` for promovido para `VERIFIED_STATE`, se houver divergência com
`docs/contracts/AOS-BOOT-001.schema.json` ou com o registro canônico
`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`, ou se
alegações prematuras, hardware/SoC específico ou vocabulário pt-PT forem injetados.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md"
)
BOOT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-BOOT-001.schema.json")
REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "Normative Contract Draft",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "AND-B10",
    "AND-B11",
    "AND-B12",
    "AND-B13",
    "AACA",
    "u9d5cRrs1Gw",
    "docs/contracts/AOS-BOOT-001.schema.json",
    "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json",
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "SELINUX_POLICY_NOT_IMPLEMENTED",
    "SECURITY_TESTS_NOT_RUN",
    "FREEZE_NOT_AUTHORIZED",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "AGI/ASI_VALIDATION = NOT_ESTABLISHED",
    "SOONG_GRAPH = NOT_VALIDATED",
    "FULL_REPOSITORY_REVISION_LOCK_PENDING",
)

REQUIRED_EPISTEMIC_AXIOMS: tuple[str, ...] = (
    "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
    "OBSERVED_STATE != VERIFIED_STATE",
    "SELF_EVALUATION != INDEPENDENT_VALIDATION",
    "AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "SELF_EVALUATION_REJECTED",
    "VERIFIED_WITHIN_SCOPE",
    "COLLECTED -> SEALED -> ATTESTATION_BOUND",
    "INDEPENDENTLY_CHECKED",
    "LGPD",
    "crypto-shredding",
    "TOMBSTONE_ERASED",
    "DEK_pii",
    "PII_LEAK_BLOCKED",
    "ERASURE_FAILED_HOLD",
    "ro.boot.*",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro_boot_promotes_to_verified_state = false",
    "RO_BOOT_PROMOTION_FORBIDDEN",
    "KeyMint",
    "StrongBox",
    "ATTESTATION_FAILED",
    "storage_encryption.proves_boot_integrity = false",
    "AND-I07",
    "AND-I13",
    "AND-I15",
    "QUOTA_IPC_EXCEEDED",
    "cpu_cgroup_quota_pct",
    "ram_rss_hard_limit_mb",
    "energy_budget_mwh_per_window",
    "thermal_status_ceiling",
    "storage_quota_mb_p7",
    "binder_ipc_rate_limit_qps",
)

REQUIRED_EV_IDS: tuple[str, ...] = tuple(f"EV-{i:02d}" for i in range(1, 19))
REQUIRED_VQ_INVARIANTS: tuple[str, ...] = tuple(f"AND-VQ-I{i:02d}" for i in range(1, 13))
REQUIRED_VQ_NEG_TESTS: tuple[str, ...] = tuple(f"AND-VQ-NT-{i:03d}" for i in range(1, 13))
REQUIRED_VQ_BLOCKERS: tuple[str, ...] = tuple(f"AND-VQ-B{i:02d}" for i in range(1, 7))

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "proibição de promoção de ro.boot.* de OBSERVED_STATE para VERIFIED_STATE",
        r"(?is)proibido\s+promover\s+`?ro\.boot\.\*`?\s+de\s+`?OBSERVED_STATE`?\s+para\s+`?VERIFIED_STATE`?",
    ),
    (
        "exclusão LGPD sobreposta à imutabilidade sem corromper provas estruturais",
        r"(?is)LGPD_DELETION_AND_CONSENT_REVOCATION\s*>\s*HISTORICAL_LOG_IMMUTABILITY",
    ),
    (
        "isolamento de produtor vs verificador independente",
        r"producer_identity\s*!=\s*verifier_identity",
    ),
    (
        "conservação linear de suborçamentos P9/P3",
        r"sum\(sub_budgets\)\s*<=\s*parent_remaining_budget",
    ),
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "SELINUX_POLICY_IMPLEMENTED",
    "SECURITY_TESTS_PASSED",
    "DEVICE_TARGET_SELECTED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "HOMOLOGATION_ESTABLISHED",
    "FREEZE_AUTHORIZED",
    "REQUIRE_HUMAN_APPROVAL",
)

FORBIDDEN_VIOLATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ro_boot_promotes_to_verified_state = true",
        re.compile(r"ro_boot_promotes_to_verified_state\s*=\s*true", re.IGNORECASE),
    ),
    (
        "proves_boot_integrity = true fora de cenário negativo",
        re.compile(r"proves_boot_integrity\s*=\s*true(?!`?\s+ou\s+violando)", re.IGNORECASE),
    ),
    (
        "OBSERVED_STATE == VERIFIED_STATE",
        re.compile(r"OBSERVED_STATE\s*==\s*VERIFIED_STATE"),
    ),
    (
        "SELF_EVALUATION == INDEPENDENT_VALIDATION",
        re.compile(r"SELF_EVALUATION\s*==\s*INDEPENDENT_VALIDATION"),
    ),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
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
EV_BEGIN = "<!-- BEGIN: EV-CONTRACTS-TABLE -->"
EV_END = "<!-- END: EV-CONTRACTS-TABLE -->"
LGPD_BEGIN = "<!-- BEGIN: LGPD-ERASURE-TABLE -->"
LGPD_END = "<!-- END: LGPD-ERASURE-TABLE -->"
ATTEST_BEGIN = "<!-- BEGIN: ATTESTATION-BOUNDARY-TABLE -->"
ATTEST_END = "<!-- END: ATTESTATION-BOUNDARY-TABLE -->"
QUOTAS_BEGIN = "<!-- BEGIN: P3-QUOTAS-MATRIX -->"
QUOTAS_END = "<!-- END: P3-QUOTAS-MATRIX -->"
INVARIANTS_BEGIN = "<!-- BEGIN: VQ-INVARIANTS-TABLE -->"
INVARIANTS_END = "<!-- END: VQ-INVARIANTS-TABLE -->"
NEG_TESTS_BEGIN = "<!-- BEGIN: VQ-NEGATIVE-TESTS-TABLE -->"
NEG_TESTS_END = "<!-- END: VQ-NEGATIVE-TESTS-TABLE -->"
BLOCKERS_BEGIN = "<!-- BEGIN: VQ-BLOCKERS-TABLE -->"
BLOCKERS_END = "<!-- END: VQ-BLOCKERS-TABLE -->"


def _load_json_readonly(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato JSON canônico ausente: {path.as_posix()}")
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


def validate_contract_content(
    content: str,
    boot_schema: dict[str, Any],
    id_registry: dict[str, Any],
) -> None:
    """Valida o contrato consolidado B10..B13 em modo fail-closed contra AOS-BOOT-001 e o registro."""
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado obrigatório ausente: {token}")

    for axiom in REQUIRED_EPISTEMIC_AXIOMS:
        if axiom not in content:
            errors.append(f"axioma epistêmico obrigatório ausente: {axiom}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"identificador normativo obrigatório ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula semântica obrigatória ausente: {label}")

    # 1. Travas obrigatórias de não-autorização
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

    # 2. AND-B10: Contratos de entrada/saída EV-01..EV-18
    try:
        ev_rows = _extract_markdown_table_rows(
            content, EV_BEGIN, EV_END, "tabela de contratos EV-01..EV-18"
        )
    except ValueError as exc:
        errors.append(str(exc))
        ev_rows = []
    found_evs = [row[0].strip("`") for row in ev_rows if row]
    if tuple(found_evs) != REQUIRED_EV_IDS:
        errors.append(
            f"classes de evidência EV-01..EV-18 divergentes: esperadas {list(REQUIRED_EV_IDS)}, "
            f"encontradas {found_evs}"
        )

    # 3. AND-B11: Matriz de segregação e exclusão LGPD P7/P1
    try:
        lgpd_rows = _extract_markdown_table_rows(
            content, LGPD_BEGIN, LGPD_END, "tabela de segregação e exclusão LGPD"
        )
    except ValueError as exc:
        errors.append(str(exc))
        lgpd_rows = []
    if len(lgpd_rows) < 4:
        errors.append(
            f"tabela de segregação LGPD incompleta: esperadas >= 4 linhas, encontradas {len(lgpd_rows)}"
        )

    # 4. AND-B12: Alinhamento read-only com docs/contracts/AOS-BOOT-001.schema.json
    boot_schema_id = boot_schema["$id"]
    if boot_schema_id not in content:
        errors.append(f"referência $id de AOS-BOOT-001 ausente: {boot_schema_id}")

    boot_schema_ver = boot_schema["properties"]["schema_version"]["const"]
    if boot_schema_ver not in content:
        errors.append(f"schema_version de AOS-BOOT-001 ausente: {boot_schema_ver}")

    for verdict in boot_schema["properties"]["verdict"]["enum"]:
        if verdict not in content:
            errors.append(f"veredito canônico de AOS-BOOT-001 ausente: {verdict}")

    for att_status in boot_schema["properties"]["measured_boot"]["properties"][
        "attestation_status"
    ]["enum"]:
        if att_status not in content:
            errors.append(f"attestation_status de AOS-BOOT-001 ausente: {att_status}")

    for fcode in boot_schema["properties"]["failure_codes"]["items"]["enum"]:
        if fcode not in content:
            errors.append(f"failure_code de AOS-BOOT-001 ausente: {fcode}")

    proves_boot_const = boot_schema["properties"]["storage_encryption"]["properties"][
        "proves_boot_integrity"
    ]["const"]
    if proves_boot_const is not False:
        errors.append("AOS-BOOT-001.schema.json violou proves_boot_integrity == false")

    try:
        attest_rows = _extract_markdown_table_rows(
            content, ATTEST_BEGIN, ATTEST_END, "tabela de fronteira de atestação"
        )
    except ValueError as exc:
        errors.append(str(exc))
        attest_rows = []
    ro_boot_rows = [row for row in attest_rows if row and "ro.boot.*" in row[0]]
    if not ro_boot_rows or "RO_BOOT_PROMOTION_FORBIDDEN" not in ro_boot_rows[0][2]:
        errors.append(
            "linha de ro.boot.* na tabela de atestação ausente ou sem trava RO_BOOT_PROMOTION_FORBIDDEN"
        )

    # 5. AND-B13: Matriz de quotas P3 (CPU, RAM, Energia, Temperatura, Armazenamento, Binder IPC)
    try:
        quota_rows = _extract_markdown_table_rows(
            content, QUOTAS_BEGIN, QUOTAS_END, "matriz de quotas P3"
        )
    except ValueError as exc:
        errors.append(str(exc))
        quota_rows = []
    quota_blob = " ".join(row[0].lower() for row in quota_rows if row)
    for required_dim in ("cpu", "ram", "energia", "temperatura", "armazenamento", "binder"):
        if required_dim not in quota_blob:
            errors.append(f"dimensão obrigatória ausente na matriz de quotas P3: {required_dim}")
    for row in quota_rows:
        if len(row) < 6 or "AND-I07" not in row[5]:
            errors.append(f"linha da matriz P3 sem proteção explícita de AND-I07: {row}")

    # 6. Namespaces disjuntos AND-VQ-I01..I12, AND-VQ-NT-001..012 (NOT_RUN), AND-VQ-B01..B06
    try:
        inv_rows = _extract_markdown_table_rows(
            content, INVARIANTS_BEGIN, INVARIANTS_END, "tabela AND-VQ-I01..I12"
        )
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    found_invs = [row[0].strip("`") for row in inv_rows if row]
    if tuple(found_invs) != REQUIRED_VQ_INVARIANTS:
        errors.append(
            f"invariantes AND-VQ-I divergentes: esperados {list(REQUIRED_VQ_INVARIANTS)}, "
            f"encontrados {found_invs}"
        )

    try:
        neg_rows = _extract_markdown_table_rows(
            content, NEG_TESTS_BEGIN, NEG_TESTS_END, "tabela AND-VQ-NT-001..012"
        )
    except ValueError as exc:
        errors.append(str(exc))
        neg_rows = []
    found_negs = [row[0].strip("`") for row in neg_rows if row]
    if tuple(found_negs) != REQUIRED_VQ_NEG_TESTS:
        errors.append(
            f"testes negativos AND-VQ-NT divergentes: esperados {list(REQUIRED_VQ_NEG_TESTS)}, "
            f"encontrados {found_negs}"
        )
    for row in neg_rows:
        if len(row) < 5 or row[4].strip("`") != "NOT_RUN":
            errors.append(f"cenário negativo {row[0] if row else '?'} deve permanecer em NOT_RUN")

    try:
        blk_rows = _extract_markdown_table_rows(
            content, BLOCKERS_BEGIN, BLOCKERS_END, "tabela AND-VQ-B01..B06"
        )
    except ValueError as exc:
        errors.append(str(exc))
        blk_rows = []
    found_blks = [row[0].strip("`") for row in blk_rows if row]
    if tuple(found_blks) != REQUIRED_VQ_BLOCKERS:
        errors.append(
            f"bloqueios AND-VQ-B divergentes: esperados {list(REQUIRED_VQ_BLOCKERS)}, "
            f"encontrados {found_blks}"
        )
    for row in blk_rows:
        if len(row) < 5 or row[4].strip("`") != "OPEN_BLOCKER":
            errors.append(f"bloqueio {row[0] if row else '?'} deve permanecer em OPEN_BLOCKER")

    # 7. Paridade com android17-id-registry-and-reconciliation-v0.1.json
    docs_map = id_registry.get("documents", {})
    if "verification_privacy_attestation_quotas" not in docs_map:
        errors.append(
            "documento verification_privacy_attestation_quotas ausente no registro canônico de IDs"
        )
    else:
        reg_path = docs_map["verification_privacy_attestation_quotas"].get("path")
        if reg_path != CONTRACT_REL_PATH.as_posix():
            errors.append(
                f"caminho divergente no registro de IDs: {reg_path!r} != {CONTRACT_REL_PATH.as_posix()!r}"
            )

    inv_ns = {ns["namespace_id"]: ns for ns in id_registry.get("invariant_namespaces", [])}
    if "AND-VQ-I" not in inv_ns or tuple(inv_ns["AND-VQ-I"]["ids"]) != REQUIRED_VQ_INVARIANTS:
        errors.append("namespace AND-VQ-I ausente ou divergente no registro canônico de IDs")

    neg_ns = {ns["namespace_id"]: ns for ns in id_registry.get("negative_test_namespaces", [])}
    if "AND-VQ-NT" not in neg_ns or tuple(neg_ns["AND-VQ-NT"]["ids"]) != REQUIRED_VQ_NEG_TESTS:
        errors.append("namespace AND-VQ-NT ausente ou divergente no registro canônico de IDs")

    blk_ns = {
        ns["namespace_id"]: ns
        for ns in id_registry.get("blocker_namespaces", {}).get("disjoint_namespaces", [])
    }
    if "AND-VQ-B" not in blk_ns or tuple(blk_ns["AND-VQ-B"]["ids"]) != REQUIRED_VQ_BLOCKERS:
        errors.append("namespace AND-VQ-B ausente ou divergente no registro canônico de IDs")

    # 8. Proibições: alegações prematuras, violações de axioma, hardware específico e pt-PT
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura ou token proibido detectado: {forbidden}")

    for label, pattern in FORBIDDEN_VIOLATION_PATTERNS:
        if pattern.search(content):
            errors.append(f"violação de axioma ou invariante detectada: {label}")

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    lower_content = content.lower()
    for pt_pt in FORBIDDEN_PT_PT_TOKENS:
        if re.search(rf"\b{re.escape(pt_pt)}\b", lower_content):
            errors.append(f"vocabulário pt-PT proibido no contrato (use pt-BR): {pt_pt}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            "ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def validate_vq_contract(repo_root: Path) -> None:
    """Carrega contrato, AOS-BOOT-001.schema.json e registro de IDs do disco e valida fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    boot_schema = _load_json_readonly(repo_root / BOOT_SCHEMA_REL_PATH)
    id_registry = _load_json_readonly(repo_root / REGISTRY_REL_PATH)
    content = contract_path.read_text(encoding="utf-8")
    validate_contract_content(content, boot_schema, id_registry)


def _read_canonical_inputs() -> tuple[str, dict[str, Any], dict[str, Any]]:
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_schema = _load_json_readonly(REPO_ROOT / BOOT_SCHEMA_REL_PATH)
    id_registry = _load_json_readonly(REPO_ROOT / REGISTRY_REL_PATH)
    return content, boot_schema, id_registry


def test_vq_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato for deletado, adulterado ou divergir."""
    validate_vq_contract(REPO_ROOT)


def test_fails_closed_when_contract_is_deleted(tmp_path: Path) -> None:
    """Se o contrato consolidado for deletado, o verificador falha fechado imediatamente."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_vq_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "DEVICE_TARGET_NOT_SELECTED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "BOOT_INTEGRATION_NOT_AUTHORIZED",
        "OTA_MODIFICATION_NOT_AUTHORIZED",
        "AIDL_COMPILATION_NOT_RUN",
        "FREEZE_NOT_AUTHORIZED",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "OBSERVED_STATE != VERIFIED_STATE",
        "SELF_EVALUATION != INDEPENDENT_VALIDATION",
        "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
        "AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION",
        "ro_boot_promotes_to_verified_state = false",
        "RO_BOOT_PROMOTION_FORBIDDEN",
        "storage_encryption.proves_boot_integrity = false",
        "u9d5cRrs1Gw",
        "crypto-shredding",
        "TOMBSTONE_ERASED",
        "KeyMint",
        "StrongBox",
        "AND-I07",
        "binder_ipc_rate_limit_qps",
    ],
)
def test_fails_closed_when_critical_lock_axiom_or_limit_is_removed(critical_token: str) -> None:
    """Remover qualquer trava, axioma ou limite de ro.boot.*/LGPD/P1/P3 deve falhar fechado."""
    content, boot_schema, id_registry = _read_canonical_inputs()
    tampered = content.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != content
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_content(tampered, boot_schema, id_registry)


def test_fails_closed_when_ro_boot_is_promoted_to_verified_state() -> None:
    """Promover ro.boot.* para VERIFIED_STATE viola AND-B12 e falha fechado."""
    content, boot_schema, id_registry = _read_canonical_inputs()
    tampered = content.replace(
        "ro_boot_promotes_to_verified_state = false",
        "ro_boot_promotes_to_verified_state = true",
        1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="ro_boot_promotes_to_verified_state = true"):
        validate_contract_content(tampered, boot_schema, id_registry)


def test_fails_closed_when_aos_boot_schema_reference_is_removed() -> None:
    """Remover o consumo read-only de AOS-BOOT-001.schema.json deve falhar fechado."""
    content, boot_schema, id_registry = _read_canonical_inputs()
    tampered = content.replace(boot_schema["$id"], "https://invalid.example/removed")
    assert tampered != content
    with pytest.raises(ValueError, match="AOS-BOOT-001"):
        validate_contract_content(tampered, boot_schema, id_registry)


def test_fails_closed_when_negative_test_claims_pass() -> None:
    """Promover qualquer AND-VQ-NT-* de NOT_RUN para PASS deve falhar fechado."""
    content, boot_schema, id_registry = _read_canonical_inputs()
    tampered = re.sub(
        r"(\|\s*`AND-VQ-NT-007`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        content,
        count=1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="AND-VQ-NT-007"):
        validate_contract_content(tampered, boot_schema, id_registry)


@pytest.mark.parametrize("hardware_name", ["Pixel", "Tensor", "Snapdragon", "MediaTek", "Exynos"])
def test_fails_closed_when_specific_hardware_target_is_injected(hardware_name: str) -> None:
    """Injetar hardware/SoC específico viola DEVICE_TARGET_NOT_SELECTED e falha fechado."""
    content, boot_schema, id_registry = _read_canonical_inputs()
    tampered = f"{content}\nDispositivo alvo: {hardware_name}\n"
    with pytest.raises(ValueError, match=re.escape(hardware_name)):
        validate_contract_content(tampered, boot_schema, id_registry)


@pytest.mark.parametrize("premature_claim", ["IMPLEMENTATION_AUTHORIZED", "FREEZE_AUTHORIZED"])
def test_fails_closed_when_premature_claim_is_injected(premature_claim: str) -> None:
    """Injetar alegação prematura de autorização ou congelamento deve falhar fechado."""
    content, boot_schema, id_registry = _read_canonical_inputs()
    tampered = f"{content}\n{premature_claim}\n"
    with pytest.raises(ValueError, match=re.escape(premature_claim)):
        validate_contract_content(tampered, boot_schema, id_registry)
