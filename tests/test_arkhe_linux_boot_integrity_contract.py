"""Suíte consumidora fail-closed para ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.

Valida diretamente do disco (em modo somente leitura sobre os schemas canônicos):
- `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`
- `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
- `docs/contracts/AOS-HW-001.schema.json`
- `docs/contracts/AOS-BOOT-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service`

Falha imediatamente em modo fail-closed diante de remoção, truncamento, quebra das travas
(`KERNEL_BASELINE=NOT_FROZEN`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`,
`FREEZE=NOT_AUTHORIZED`), deriva de enums/transições contra `AOS-HW-001`, `AOS-BOOT-001` ou
`AOS-RECOVERY-001`, ou divergência com `arkhe-boot-verify.service`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_MD_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")
MATRIX_JSON_REL_PATH = Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json")
HW_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
BOOT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-BOOT-001.schema.json")
RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
BOOT_VERIFY_UNIT_REL_PATH = Path("packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service")

EXPECTED_VARIANTS: tuple[str, ...] = (
    "ARKHE-LINUX-CORE",
    "ARKHE-LINUX-WORKSTATION",
    "ARKHE-LINUX-SERVER",
    "ARKHE-LINUX-EDGE",
    "ARKHE-LINUX-CLOUD",
)

EXPECTED_MANDATORY_LOCKS: dict[str, str] = {
    "KERNEL_BASELINE": "NOT_FROZEN",
    "BOOT_CHAIN": "NOT_IMPLEMENTED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "PRODUCTION_CONFIG": "NOT_GENERATED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "KEY_CEREMONY": "NOT_EXECUTED",
    "TRUST_ANCHORS": "NOT_SELECTED",
}

REQUIRED_MD_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
    "docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "SPECIFIED_DRAFT",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "KERNEL_BASELINE=NOT_FROZEN",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "PRODUCTION_CONFIG=NOT_GENERATED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "KEY_CEREMONY=NOT_EXECUTED",
    "TRUST_ANCHORS=NOT_SELECTED",
    "x86_64",
    "ARM64",
    "EXTENSION_PENDING_SCHEMA_V0_2",
    "AOS-HW-REF-001",
    "AOS-HW-001",
    "AOS-BOOT-001",
    "AOS-RECOVERY-001",
    "ARKHE-RECOVERY",
    "storage_encryption.proves_boot_integrity",
    "security_version_number",
    "packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"LBI-I{i:02d}" for i in range(1, 11))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"LBI-TM-{i:02d}" for i in range(1, 9))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"LBI-B{i:02d}" for i in range(1, 9))

REQUIRED_KEY_ROLES: tuple[str, ...] = (
    "PK",
    "KEK",
    "db",
    "dbx",
    "KERNEL_SIGNING_KEY",
    "ROOTFS_VERITY_KEY",
    "RECOVERY_SIGNING_KEY",
)

FORBIDDEN_MD_TOKENS: tuple[str, ...] = (
    "KERNEL_BASELINE=FROZEN",
    "BOOT_CHAIN=IMPLEMENTED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "Kernel Arkhe",
    "Arkhe Kernel",
)

VARIANTS_BEGIN_MARKER = "<!-- BEGIN: ARKHE-LINUX-VARIANTS-MATRIX -->"
VARIANTS_END_MARKER = "<!-- END: ARKHE-LINUX-VARIANTS-MATRIX -->"


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo JSON ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _load_text(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo documental ausente: {path}")
    return path.read_text(encoding="utf-8")


def load_artifacts(
    repo_root: Path = REPO_ROOT,
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], str]:
    """Carrega contrato Markdown, matriz JSON, 3 schemas canônicos e unidade systemd."""
    contract_md = _load_text(repo_root / CONTRACT_MD_REL_PATH)
    matrix = _load_json(repo_root / MATRIX_JSON_REL_PATH)
    hw_schema = _load_json(repo_root / HW_SCHEMA_REL_PATH)
    boot_schema = _load_json(repo_root / BOOT_SCHEMA_REL_PATH)
    recovery_schema = _load_json(repo_root / RECOVERY_SCHEMA_REL_PATH)
    systemd_unit = _load_text(repo_root / BOOT_VERIFY_UNIT_REL_PATH)
    return contract_md, matrix, hw_schema, boot_schema, recovery_schema, systemd_unit


def _parse_variants_from_markdown(contract_md: str) -> list[str]:
    begin_idx = contract_md.find(VARIANTS_BEGIN_MARKER)
    end_idx = contract_md.find(VARIANTS_END_MARKER)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(
            "FAIL_CLOSED: marcadores BEGIN/END de ARKHE-LINUX-VARIANTS-MATRIX ausentes ou inválidos"
        )

    block = contract_md[begin_idx + len(VARIANTS_BEGIN_MARKER) : end_idx]
    variant_ids: list[str] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        first = cells[0].strip("`")
        if first.startswith("Variante") or set(first) <= {"-", ":"}:
            continue
        variant_ids.append(first)
    return variant_ids


def _parse_systemd_unit(unit_text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in unit_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key.strip()] = value.strip()
    return parsed


def validate_markdown_contract(contract_md: str) -> None:
    """Valida cláusulas normativas, travas obrigatórias e tabela de variantes no Markdown."""
    for token in REQUIRED_MD_TOKENS:
        if token not in contract_md:
            raise ValueError(f"FAIL_CLOSED: token obrigatório ausente no contrato: {token!r}")

    for inv in REQUIRED_INVARIANTS:
        if f"`{inv}`" not in contract_md:
            raise ValueError(f"FAIL_CLOSED: invariante obrigatório ausente: {inv}")

    for threat in REQUIRED_THREATS:
        if f"`{threat}`" not in contract_md:
            raise ValueError(f"FAIL_CLOSED: ameaça STRIDE obrigatória ausente: {threat}")

    for blocker in REQUIRED_BLOCKERS:
        if f"`{blocker}`" not in contract_md:
            raise ValueError(f"FAIL_CLOSED: bloqueio obrigatório ausente: {blocker}")

    for key_role in REQUIRED_KEY_ROLES:
        if f"`{key_role}`" not in contract_md:
            raise ValueError(f"FAIL_CLOSED: papel de chave ausente no contrato: {key_role}")

    for forbidden in FORBIDDEN_MD_TOKENS:
        if forbidden in contract_md:
            raise ValueError(f"FAIL_CLOSED: termo ou promoção proibida detectada: {forbidden!r}")

    md_variants = _parse_variants_from_markdown(contract_md)
    if tuple(md_variants) != EXPECTED_VARIANTS:
        raise ValueError(
            "FAIL_CLOSED: variantes na tabela Markdown divergem do conjunto fechado: "
            f"obtido={md_variants!r}, esperado={list(EXPECTED_VARIANTS)!r}"
        )


def validate_matrix_structure_and_locks(matrix: dict[str, Any]) -> None:
    """Valida metadados, travas obrigatórias, arquiteturas, 5 variantes, chaves e anti-rollback."""
    if matrix.get("contract_id") != "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1":
        raise ValueError(f"FAIL_CLOSED: contract_id inválido: {matrix.get('contract_id')!r}")
    if matrix.get("epistemic_status") != "SPECIFIED_DRAFT":
        raise ValueError(
            f"FAIL_CLOSED: epistemic_status inválido: {matrix.get('epistemic_status')!r}"
        )
    if matrix.get("substrate") != "ARKHE-OS / LINUX-KERNEL-SUBSTRATE":
        raise ValueError(f"FAIL_CLOSED: substrate inválido: {matrix.get('substrate')!r}")

    locks = matrix.get("mandatory_locks")
    if not isinstance(locks, dict):
        raise ValueError("FAIL_CLOSED: mandatory_locks ausente ou inválido")
    for lock_key, expected_val in EXPECTED_MANDATORY_LOCKS.items():
        if locks.get(lock_key) != expected_val:
            raise ValueError(
                f"FAIL_CLOSED: trava obrigatória violada: {lock_key}={locks.get(lock_key)!r} "
                f"(esperado {expected_val!r})"
            )

    sources = matrix.get("canonical_sources", {})
    if sources.get("mutation_policy") != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS":
        raise ValueError("FAIL_CLOSED: mutation_policy deve ser READ_ONLY")

    archs = matrix.get("architectures", {})
    if set(archs.keys()) != {"x86_64", "ARM64"}:
        raise ValueError(f"FAIL_CLOSED: arquiteturas inválidas: {sorted(archs.keys())!r}")
    if archs["x86_64"].get("aos_hw_001_binding_status") != "DIRECT_SCHEMA_MATCH":
        raise ValueError("FAIL_CLOSED: x86_64 deve ter DIRECT_SCHEMA_MATCH com AOS-HW-001")
    if archs["ARM64"].get("aos_hw_001_binding_status") != "EXTENSION_PENDING_SCHEMA_V0_2":
        raise ValueError("FAIL_CLOSED: ARM64 deve ser demarcado como EXTENSION_PENDING_SCHEMA_V0_2")

    variants = matrix.get("variants")
    if not isinstance(variants, list) or len(variants) != 5:
        raise ValueError(f"FAIL_CLOSED: matriz deve conter exatamente 5 variantes: {variants!r}")

    variant_ids = tuple(v.get("variant_id") for v in variants)
    if variant_ids != EXPECTED_VARIANTS:
        raise ValueError(
            f"FAIL_CLOSED: variant_ids divergem: {variant_ids!r} != {EXPECTED_VARIANTS!r}"
        )

    for variant in variants:
        vid = variant["variant_id"]
        hw_bind = variant["aos_hw_001_binding"]
        boot_bind = variant["aos_boot_001_binding"]
        anti_rb = variant["anti_rollback"]
        rec_prof = variant["recovery_profile"]

        if hw_bind["hardware_profile_id"] != "AOS-HW-REF-001":
            raise ValueError(f"FAIL_CLOSED: variante {vid} sem hardware_profile_id AOS-HW-REF-001")
        if hw_bind["minimum_memory_mib"] < 8192 or hw_bind["recommended_memory_mib"] < 16384:
            raise ValueError(f"FAIL_CLOSED: variante {vid} abaixo do piso de memória AOS-HW-001")
        if hw_bind["recovery_key_off_volume"] is not True or hw_bind["iommu_required"] is not True:
            raise ValueError(f"FAIL_CLOSED: variante {vid} deve exigir IOMMU e chave off-volume")

        if boot_bind["secure_boot_mode_required"] != "ENFORCING":
            raise ValueError(f"FAIL_CLOSED: variante {vid} deve exigir Secure Boot ENFORCING")
        if boot_bind["proves_boot_integrity"] is not False:
            raise ValueError(
                f"FAIL_CLOSED: variante {vid} violou storage_encryption.proves_boot_integrity=False"
            )
        if boot_bind["tpm_required_by_profile"] is not True:
            raise ValueError(f"FAIL_CLOSED: variante {vid} deve exigir TPM no perfil")
        if boot_bind["tpm_policy_on_absence"] != "BLOCK_BOOT":
            raise ValueError(f"FAIL_CLOSED: variante {vid} deve ter política padrão BLOCK_BOOT")

        if (
            anti_rb["svn_enforced"] is not True
            or anti_rb["on_downgrade_verdict"] != "BOOT_BLOCKED"
            or anti_rb["on_counter_unavailable_verdict"] != "BOOT_BLOCKED"
            or anti_rb["advance_floor_only_after_state"] != "OPERATIONAL"
        ):
            raise ValueError(f"FAIL_CLOSED: política anti-rollback inválida na variante {vid}")

        if (
            rec_prof["mode"] != "ARKHE-RECOVERY"
            or rec_prof["external_signed_media_supported"] is not True
            or rec_prof["signature_verified_required"] is not True
            or rec_prof["aos_recovery_contract"] != "AOS-RECOVERY-001"
        ):
            raise ValueError(f"FAIL_CLOSED: recovery_profile inválido na variante {vid}")

    key_hierarchy = matrix.get("key_hierarchy", {})
    if key_hierarchy.get("key_ceremony_status") != "NOT_EXECUTED":
        raise ValueError("FAIL_CLOSED: key_ceremony_status deve permanecer NOT_EXECUTED")
    if key_hierarchy.get("trust_anchor_status") != "NOT_SELECTED":
        raise ValueError("FAIL_CLOSED: trust_anchor_status deve permanecer NOT_SELECTED")
    roles = tuple(item.get("key_role") for item in key_hierarchy.get("roles", []))
    if roles != REQUIRED_KEY_ROLES:
        raise ValueError(
            f"FAIL_CLOSED: hierarquia de chaves diverge: {roles!r} != {REQUIRED_KEY_ROLES!r}"
        )


def validate_aos_hw_001_parity(matrix: dict[str, Any], hw_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre a matriz JSON e docs/contracts/AOS-HW-001.schema.json."""
    hw_ref = matrix["canonical_sources"]["schemas"]["AOS-HW-001"]
    if hw_ref["schema_id"] != hw_schema["$id"]:
        raise ValueError("FAIL_CLOSED: $id de AOS-HW-001 diverge")
    if hw_ref["schema_version_const"] != hw_schema["properties"]["schema_version"]["const"]:
        raise ValueError("FAIL_CLOSED: schema_version.const de AOS-HW-001 diverge")

    parity = matrix["aos_hw_001_parity"]
    props = hw_schema["properties"]

    checks: list[tuple[str, Any, Any]] = [
        ("substrate", parity["substrate"], props["substrate"]["const"]),
        (
            "hardware_profile_id_enum",
            parity["hardware_profile_id_enum"],
            props["hardware_profile_id"]["enum"],
        ),
        (
            "cpu_architecture_enum",
            parity["cpu_architecture_enum"],
            props["cpu"]["properties"]["architecture"]["enum"],
        ),
        (
            "firmware_type_enum",
            parity["firmware_type_enum"],
            props["firmware"]["properties"]["firmware_type"]["enum"],
        ),
        (
            "secure_boot_mode_enum",
            parity["secure_boot_mode_enum"],
            props["firmware"]["properties"]["secure_boot_mode"]["enum"],
        ),
        (
            "tpm_spec_version_enum",
            parity["tpm_spec_version_enum"],
            props["tpm"]["properties"]["spec_version"]["oneOf"][1]["enum"],
        ),
        (
            "tpm_policy_on_absence_enum",
            parity["tpm_policy_on_absence_enum"],
            props["tpm"]["properties"]["policy_on_absence"]["enum"],
        ),
        (
            "tpm_pcr_banks_enum",
            parity["tpm_pcr_banks_enum"],
            props["tpm"]["properties"]["pcr_banks"]["items"]["enum"],
        ),
        (
            "memory_minimum_mib",
            parity["memory_minimum_mib"],
            props["memory"]["properties"]["total_mib"]["minimum"],
        ),
        (
            "memory_recommended_mib",
            parity["memory_recommended_mib"],
            props["memory"]["properties"]["recommended_mib"]["minimum"],
        ),
        (
            "storage_device_kind_enum",
            parity["storage_device_kind_enum"],
            props["storage"]["properties"]["device_kind"]["enum"],
        ),
        (
            "iommu_technology_enum",
            parity["iommu_technology_enum"],
            props["iommu"]["properties"]["technology"]["enum"],
        ),
        (
            "compliance_status_enum",
            parity["compliance_status_enum"],
            props["compliance_status"]["enum"],
        ),
    ]
    for label, actual, expected in checks:
        if actual != expected:
            raise ValueError(
                f"FAIL_CLOSED: paridade AOS-HW-001 falhou em {label}: "
                f"matriz={actual!r} != schema={expected!r}"
            )


def validate_aos_boot_001_parity(matrix: dict[str, Any], boot_schema: dict[str, Any]) -> None:
    """Valida paridade estrita entre a matriz JSON e docs/contracts/AOS-BOOT-001.schema.json."""
    boot_ref = matrix["canonical_sources"]["schemas"]["AOS-BOOT-001"]
    if boot_ref["schema_id"] != boot_schema["$id"]:
        raise ValueError("FAIL_CLOSED: $id de AOS-BOOT-001 diverge")
    if boot_ref["schema_version_const"] != boot_schema["properties"]["schema_version"]["const"]:
        raise ValueError("FAIL_CLOSED: schema_version.const de AOS-BOOT-001 diverge")

    parity = matrix["aos_boot_001_parity"]
    props = boot_schema["properties"]

    checks: list[tuple[str, Any, Any]] = [
        ("substrate", parity["substrate"], props["substrate"]["const"]),
        ("from_os_state", parity["from_os_state"], props["from_os_state"]["const"]),
        ("verdict_enum", parity["verdict_enum"], props["verdict"]["enum"]),
        (
            "target_os_state_enum",
            parity["target_os_state_enum"],
            props["target_os_state"]["enum"],
        ),
        (
            "attestation_status_enum",
            parity["attestation_status_enum"],
            props["measured_boot"]["properties"]["attestation_status"]["enum"],
        ),
        (
            "failure_codes_enum",
            parity["failure_codes_enum"],
            props["failure_codes"]["items"]["enum"],
        ),
        (
            "storage_encryption_proves_boot_integrity",
            parity["storage_encryption_proves_boot_integrity"],
            props["storage_encryption"]["properties"]["proves_boot_integrity"]["const"],
        ),
        (
            "allowed_os_transitions",
            parity["allowed_os_transitions"],
            boot_schema["x-aos-contract"]["allowed_os_transitions"],
        ),
    ]
    for label, actual, expected in checks:
        if actual != expected:
            raise ValueError(
                f"FAIL_CLOSED: paridade AOS-BOOT-001 falhou em {label}: "
                f"matriz={actual!r} != schema={expected!r}"
            )

    if parity["storage_encryption_proves_boot_integrity"] is not False:
        raise ValueError("FAIL_CLOSED: proves_boot_integrity nunca pode ser True")


def validate_aos_recovery_001_parity(
    matrix: dict[str, Any], recovery_schema: dict[str, Any]
) -> None:
    """Valida paridade estrita entre ARKHE-RECOVERY e docs/contracts/AOS-RECOVERY-001.schema.json."""
    rec_ref = matrix["canonical_sources"]["schemas"]["AOS-RECOVERY-001"]
    if rec_ref["schema_id"] != recovery_schema["$id"]:
        raise ValueError("FAIL_CLOSED: $id de AOS-RECOVERY-001 diverge")
    if (
        rec_ref["contract_schema_version"]
        != recovery_schema["x-contract-metadata"]["schema_version"]
    ):
        raise ValueError(
            "FAIL_CLOSED: x-contract-metadata.schema_version de AOS-RECOVERY-001 diverge"
        )

    rec = matrix["arkhe_recovery_contract"]
    defs = recovery_schema["$defs"]
    tx_matrix = recovery_schema["x-os-transition-matrix"]

    checks: list[tuple[str, Any, Any]] = [
        ("os_states", rec["os_states"], tx_matrix["states"]),
        ("os_states_defs", rec["os_states"], defs["OsState"]["enum"]),
        ("allowed_transitions", rec["allowed_transitions"], tx_matrix["allowed_transitions"]),
        ("recovery_stages", rec["recovery_stages"], defs["RecoveryStage"]["enum"]),
        ("completion_criteria", rec["completion_criteria"], defs["CompletionCriterion"]["enum"]),
        ("failure_criteria", rec["failure_criteria"], defs["FailureCriterion"]["enum"]),
        ("idempotency_modes", rec["idempotency_modes"], defs["IdempotencyMode"]["enum"]),
        (
            "recovery_trigger_reasons",
            rec["recovery_trigger_reasons"],
            defs["RecoveryTriggerReason"]["enum"],
        ),
    ]
    for label, actual, expected in checks:
        if actual != expected:
            raise ValueError(
                f"FAIL_CLOSED: paridade AOS-RECOVERY-001 falhou em {label}: "
                f"matriz={actual!r} != schema={expected!r}"
            )

    if rec["boot_blocked_is_terminal"] is not True or rec["allowed_transitions"]["BOOT_BLOCKED"]:
        raise ValueError("FAIL_CLOSED: BOOT_BLOCKED deve permanecer estado terminal ([])")
    if rec["recovery_key_off_volume"] is not True or rec["signed_media_required"] is not True:
        raise ValueError("FAIL_CLOSED: ARKHE-RECOVERY exige mídia assinada e chave off-volume")


def validate_systemd_unit_binding(matrix: dict[str, Any], systemd_unit_text: str) -> None:
    """Valida vínculo somente leitura com arkhe-boot-verify.service."""
    binding = matrix["systemd_boot_verify_binding"]
    parsed = _parse_systemd_unit(systemd_unit_text)

    if binding["boot_chain_status"] != "NOT_IMPLEMENTED":
        raise ValueError("FAIL_CLOSED: systemd_boot_verify_binding deve manter NOT_IMPLEMENTED")
    if parsed.get("ExecStart") != binding["exec_start"]:
        raise ValueError(
            f"FAIL_CLOSED: ExecStart diverge de arkhe-boot-verify.service: "
            f"{parsed.get('ExecStart')!r} != {binding['exec_start']!r}"
        )
    if parsed.get("Before") != binding["before_target"]:
        raise ValueError("FAIL_CLOSED: Before target diverge de arkhe-boot-verify.service")
    if parsed.get("WantedBy") != binding["wanted_by"]:
        raise ValueError("FAIL_CLOSED: WantedBy diverge de arkhe-boot-verify.service")
    if parsed.get("Type") != binding["service_type"]:
        raise ValueError("FAIL_CLOSED: Type diverge de arkhe-boot-verify.service")

    for flag_key, expected_val in binding["hardening_flags"].items():
        if parsed.get(flag_key) != expected_val:
            raise ValueError(
                f"FAIL_CLOSED: flag de hardening {flag_key} diverge em arkhe-boot-verify.service: "
                f"{parsed.get(flag_key)!r} != {expected_val!r}"
            )


def validate_full_contract(repo_root: Path = REPO_ROOT) -> None:
    """Executa validação ponta a ponta fail-closed do contrato ARKHE-LINUX."""
    contract_md, matrix, hw_schema, boot_schema, recovery_schema, systemd_unit = load_artifacts(
        repo_root
    )
    validate_markdown_contract(contract_md)
    validate_matrix_structure_and_locks(matrix)
    validate_aos_hw_001_parity(matrix, hw_schema)
    validate_aos_boot_001_parity(matrix, boot_schema)
    validate_aos_recovery_001_parity(matrix, recovery_schema)
    validate_systemd_unit_binding(matrix, systemd_unit)


# ---------------------------------------------------------------------------
# Testes Positivos (Consumo Real do Repositório)
# ---------------------------------------------------------------------------


def test_arkhe_linux_boot_integrity_contract_full_parity() -> None:
    """Valida todos os artefatos reais em disco contra AOS-HW/BOOT/RECOVERY e systemd."""
    validate_full_contract(REPO_ROOT)


# ---------------------------------------------------------------------------
# Testes Negativos Fail-Closed
# ---------------------------------------------------------------------------


def test_fails_closed_when_contract_files_removed(tmp_path: Path) -> None:
    """Remoção do contrato ou da matriz JSON deve falhar imediatamente."""
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_full_contract(tmp_path)


@pytest.mark.parametrize(
    "lock_key,tampered_value",
    [
        ("KERNEL_BASELINE", "FROZEN"),
        ("BOOT_CHAIN", "IMPLEMENTED"),
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
    ],
)
def test_fails_closed_when_mandatory_lock_weakened_in_matrix(
    lock_key: str, tampered_value: str
) -> None:
    """Adulterar qualquer trava mecânica na matriz JSON deve falhar fechado."""
    _, matrix, _, _, _, _ = load_artifacts(REPO_ROOT)
    mutated = copy.deepcopy(matrix)
    mutated["mandatory_locks"][lock_key] = tampered_value
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_matrix_structure_and_locks(mutated)


@pytest.mark.parametrize(
    "forbidden_claim",
    [
        "KERNEL_BASELINE=FROZEN",
        "BOOT_CHAIN=IMPLEMENTED",
        "IMPLEMENTATION=AUTHORIZED",
        "FREEZE=AUTHORIZED",
        "Kernel Arkhe",
        "Arkhe Kernel",
    ],
)
def test_fails_closed_when_forbidden_claim_injected_in_markdown(forbidden_claim: str) -> None:
    """Injeção de alegação proibida ou terminologia vedada no Markdown deve falhar fechado."""
    contract_md, _, _, _, _, _ = load_artifacts(REPO_ROOT)
    tampered = f"{contract_md}\n{forbidden_claim}\n"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_markdown_contract(tampered)


def test_fails_closed_when_variant_missing_or_proves_boot_integrity_true() -> None:
    """Remover uma das 5 variantes ou marcar proves_boot_integrity=True deve falhar fechado."""
    _, matrix, _, _, _, _ = load_artifacts(REPO_ROOT)

    missing_variant = copy.deepcopy(matrix)
    missing_variant["variants"].pop()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_matrix_structure_and_locks(missing_variant)

    bad_luks = copy.deepcopy(matrix)
    bad_luks["variants"][0]["aos_boot_001_binding"]["proves_boot_integrity"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_matrix_structure_and_locks(bad_luks)


def test_fails_closed_on_aos_hw_001_enum_drift() -> None:
    """Deriva de enum contra AOS-HW-001.schema.json deve falhar fechado."""
    _, matrix, hw_schema, _, _, _ = load_artifacts(REPO_ROOT)
    drifted = copy.deepcopy(matrix)
    drifted["aos_hw_001_parity"]["cpu_architecture_enum"].append("ARM64")
    with pytest.raises(ValueError, match="FAIL_CLOSED: paridade AOS-HW-001"):
        validate_aos_hw_001_parity(drifted, hw_schema)


def test_fails_closed_on_aos_boot_001_failure_code_drift() -> None:
    """Deriva de códigos de falha contra AOS-BOOT-001.schema.json deve falhar fechado."""
    _, matrix, _, boot_schema, _, _ = load_artifacts(REPO_ROOT)
    drifted = copy.deepcopy(matrix)
    drifted["aos_boot_001_parity"]["failure_codes_enum"].pop()
    with pytest.raises(ValueError, match="FAIL_CLOSED: paridade AOS-BOOT-001"):
        validate_aos_boot_001_parity(drifted, boot_schema)


def test_fails_closed_on_aos_recovery_001_boot_blocked_escape() -> None:
    """Permitir transição saindo de BOOT_BLOCKED viola AOS-RECOVERY-001 e deve falhar fechado."""
    _, matrix, _, _, recovery_schema, _ = load_artifacts(REPO_ROOT)
    drifted = copy.deepcopy(matrix)
    drifted["arkhe_recovery_contract"]["allowed_transitions"]["BOOT_BLOCKED"] = ["OPERATIONAL"]
    with pytest.raises(ValueError, match="FAIL_CLOSED: paridade AOS-RECOVERY-001"):
        validate_aos_recovery_001_parity(drifted, recovery_schema)


def test_fails_closed_on_systemd_unit_drift() -> None:
    """Divergência em arkhe-boot-verify.service deve falhar fechado."""
    _, matrix, _, _, _, systemd_unit = load_artifacts(REPO_ROOT)
    tampered_unit = systemd_unit.replace("ProtectSystem=strict", "ProtectSystem=no")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_systemd_unit_binding(matrix, tampered_unit)
