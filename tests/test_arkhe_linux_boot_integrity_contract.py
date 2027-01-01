"""Suíte consumidora fail-closed para ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.

Valida diretamente do disco (em modo somente leitura sobre os schemas canônicos):
- `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`
- `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
- `docs/contracts/AOS-HW-001.schema.json`
- `docs/contracts/AOS-BOOT-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service`

Falha imediatamente em modo fail-closed diante de remoção, truncamento, quebra das
travas epistêmicas, violação de separação arquitetural, adulteração dos invariantes
(`AL-BOOT-I01..AL-BOOT-I12`, `LBI-I01..LBI-I10` e `AL-I01..AL-I12`), cadeia UKI,
hierarquia de chaves, seções técnicas, máquina de estados (9 estados), critérios de
aceitação (`BOOT-AT-001..BOOT-AT-018` em `NOT_RUN`), campos de evidência (19),
limitações (9), bloqueios (`AL-BOOT-B01..AL-BOOT-B12`, `Bloqueio #1`–`Bloqueio #4` e
`LBI-B01..LBI-B08`), alegações prematuras, omissão de variantes de implantação ou
operacionais (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`), introdução de
dependência de `AGI.go`/`P8 AGI.go` em `ARKHE-RECOVERY`, presença de artefatos
proibidos (`.config`, `.iso`, instalador), deriva de enums/transições contra
`AOS-HW-001`, `AOS-BOOT-001` ou `AOS-RECOVERY-001`, ou divergência com
`arkhe-boot-verify.service`.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_MD_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")
CONTRACT_REL_PATH = CONTRACT_MD_REL_PATH
RIM_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md")
PACKAGING_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md"
)
PQC_POLICY_MD_REL_PATH = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md")
PQC_POLICY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
PCR_PROFILE_REL_PATH = Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md")
KEY_CEREMONY_UKI_REL_PATH = Path("docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md")
AOS_PQC_POLICY_MD_REL_PATH = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md")
AOS_PQC_POLICY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
RIM_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json")
DISTRO_ARCH_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md")
MATRIX_JSON_REL_PATH = Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json")
HW_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
BOOT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-BOOT-001.schema.json")
RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
BOOT_VERIFY_UNIT_REL_PATH = Path("packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service")
SYSTEMD_SERVICE_REL_PATH = BOOT_VERIFY_UNIT_REL_PATH

EXPECTED_VARIANTS: tuple[str, ...] = (
    "ARKHE-LINUX-CORE",
    "ARKHE-LINUX-WORKSTATION",
    "ARKHE-LINUX-SERVER",
    "ARKHE-LINUX-EDGE",
    "ARKHE-LINUX-CLOUD",
)

REQUIRED_VARIANTS: tuple[str, ...] = (
    "DESKTOP",
    "SERVER",
    "WSL",
    "EDGE",
    "ARKHE-RECOVERY",
)

EXPECTED_MANDATORY_LOCKS: dict[str, str] = {
    "CONTRACT": "SPECIFIED_DRAFT",
    "KERNEL_BASELINE": "NOT_FROZEN",
    "BOOT_CHAIN": "NOT_IMPLEMENTED",
    "UKI_PROFILE": "SPECIFIED_DRAFT",
    "KEY_HIERARCHY": "SPECIFIED_DRAFT",
    "KEY_CEREMONY": "NOT_EXECUTED",
    "TRUST_ANCHORS": "NOT_SELECTED",
    "TPM_PROFILE": "NOT_FROZEN",
    "PCR_PROFILE": "SPECIFIED_DRAFT",
    "ATTESTATION": "NOT_IMPLEMENTED",
    "ANTI_ROLLBACK": "PLATFORM_DEPENDENT",
    "RECOVERY": "NOT_IMPLEMENTED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "KERNEL_CONFIG": "NOT_GENERATED",
    "PRODUCTION_CONFIG": "NOT_GENERATED",
    "ISO": "NOT_GENERATED",
    "INSTALLER": "NOT_GENERATED",
    "KERNEL_CUSTOMIZATION": "NOT_AUTHORIZED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_LOCKS: tuple[str, ...] = (
    "KERNEL_BASELINE=NOT_FROZEN",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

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

REQUIRED_BASE_AND_SCOPE_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "Ubuntu 26.04 LTS",
    "AOS-HW-REF-001",
    "AOS-HW-001.schema.json",
    "AOS-BOOT-001.schema.json",
    "AOS-RECOVERY-001.schema.json",
    "arkhe-boot-verify.service",
    "proves_boot_integrity = false",
    "blind_retry_attempted = false",
    "Sem `.config`",
    "Sem ISO",
    "Sem instalador",
    "Sem kernel customizado",
)

REQUIRED_LBI_INVARIANTS: tuple[str, ...] = tuple(f"LBI-I{i:02d}" for i in range(1, 11))
REQUIRED_AL_INVARIANTS: tuple[str, ...] = ("AL-I01", "AL-I10", "AL-I12")
REQUIRED_THREATS: tuple[str, ...] = tuple(f"LBI-TM-{i:02d}" for i in range(1, 9))
REQUIRED_LBI_BLOCKERS: tuple[str, ...] = tuple(f"LBI-B{i:02d}" for i in range(1, 9))
REQUIRED_AL_BLOCKERS: tuple[str, ...] = (
    "Bloqueio #1",
    "Bloqueio #2",
    "Bloqueio #3",
    "Bloqueio #4",
)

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
    "UKI_PROFILE=PROPOSED",
    "UKI_PROFILE=FROZEN",
    "KEY_CEREMONY=EXECUTED",
    "TRUST_ANCHORS=SELECTED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "Kernel Arkhe",
    "Arkhe Kernel",
)

VARIANTS_BEGIN_MARKER = "<!-- BEGIN: ARKHE-LINUX-VARIANTS-MATRIX -->"
VARIANTS_END_MARKER = "<!-- END: ARKHE-LINUX-VARIANTS-MATRIX -->"
HARDWARE_MATRIX_BEGIN = "<!-- BEGIN: ARKHE-LINUX-HARDWARE-MATRIX -->"
HARDWARE_MATRIX_END = "<!-- END: ARKHE-LINUX-HARDWARE-MATRIX -->"
VARIANT_MATRIX_BEGIN = "<!-- BEGIN: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->"
VARIANT_MATRIX_END = "<!-- END: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->"
RECOVERY_INDEP_BEGIN = "<!-- BEGIN: ARKHE-RECOVERY-INDEPENDENCE -->"
RECOVERY_INDEP_END = "<!-- END: ARKHE-RECOVERY-INDEPENDENCE -->"
PQC_KEY_MAPPING_BEGIN = "<!-- BEGIN: ARKHE-LINUX-PQC-KEY-MAPPING -->"
PQC_KEY_MAPPING_END = "<!-- END: ARKHE-LINUX-PQC-KEY-MAPPING -->"

AGI_DEPENDENCY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(?<!não\s)(?<!sem\s)\b(?:depende|requer|exige|needs|requires|depends\s+on)\b"
        r"[^\n.;]{0,60}(?:P8\s+)?AGI\.go"
    ),
    re.compile(
        r"(?i)ARKHE-RECOVERY[^\n.;]{0,80}\b(?:usa|carrega|invoca|chama)\b\s+`?(?:P8\s+)?AGI\.go`?"
    ),
    re.compile(r"(?i)AGI\.go\s+(?:é\s+)?obrigat[óo]ri[oa]\s+(?:em|para|no)\s+ARKHE-RECOVERY"),
)

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "Normative Security Contract",
    "ARKHE-LINUX",
    "Boot Integrity, Verified Boot, Measured Boot and Recovery",
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
)

REQUIRED_SEPARATION_TOKEN = "Boot verification ≠ Measured boot ≠ Remote attestation"

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "UKI_PROFILE=SPECIFIED_DRAFT",
    "KEY_HIERARCHY=SPECIFIED_DRAFT",
    "TPM_PROFILE=NOT_FROZEN",
    "PCR_PROFILE=SPECIFIED_DRAFT",
    "ATTESTATION=NOT_IMPLEMENTED",
    "ANTI_ROLLBACK=PLATFORM_DEPENDENT",
    "RECOVERY=NOT_IMPLEMENTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "KERNEL_CONFIG=NOT_GENERATED",
    "ISO=NOT_GENERATED",
    "INSTALLER=NOT_GENERATED",
    "KERNEL_CUSTOMIZATION=NOT_AUTHORIZED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AL-BOOT-I{i:02d}" for i in range(1, 13))

REQUIRED_UKI_CHAIN_LINKS: tuple[str, ...] = (
    "UEFI Firmware",
    "First-Stage Bootloader (shim)",
    "Second-Stage Bootloader",
    "Signed Unified Kernel Image",
    "Linux Kernel",
    "Initramfs",
    "Root Filesystem",
    "Essential Services",
)

REQUIRED_UEFI_VARIABLES: tuple[str, ...] = (
    "PK",
    "KEK",
    "db",
    "dbx",
    "BootOrder",
    "Boot####",
)

REQUIRED_FIVE_KEYS: tuple[str, ...] = (
    "ARKHE-ROOT-RELEASE-KEY",
    "ARKHE-BOOT-SIGNING-KEY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "ARKHE-REPOSITORY-KEY",
    "ARKHE-ATTESTATION-AK",
)

REQUIRED_TECHNICAL_TOKENS: tuple[str, ...] = (
    "UKI Integrity",
    "Kernel Integrity",
    "TPM Measured Boot",
    "Attestation Protocol",
    "Anti-Rollback",
    "Recovery",
    "SHA-256",
    "Event Log",
    "Quote",
    "AK",
    "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
    "nonce",
    "NOT_ENFORCED",
    "AGI.go",
    "Arkhe Governance Runtime",
    "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1",
)

REQUIRED_STATE_MACHINE_STATES: tuple[str, ...] = (
    "UNVERIFIED",
    "VERIFIED_BOOT_CHAIN",
    "MEASURED_BOOT_AVAILABLE",
    "VERIFIED_WITHIN_SCOPE",
    "INDETERMINATE",
    "REJECTED",
    "RECOVERY_REQUIRED",
    "RECOVERY_BOOTED",
    "QUARANTINED",
)

REQUIRED_ACCEPTANCE_CRITERIA: tuple[str, ...] = tuple(f"BOOT-AT-{i:03d}" for i in range(1, 19))

REQUIRED_EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_schema_version",
    "boot_session_id",
    "timestamp_utc",
    "platform_identity_ref",
    "uefi_secure_boot_state",
    "uefi_trust_variables_digest",
    "bootloader_chain_status",
    "uki_digest_sha256",
    "uki_signer_key_id",
    "kernel_cmdline_effective",
    "kernel_lockdown_mode",
    "kernel_module_enforcement_state",
    "rootfs_integrity_state",
    "tpm_hash_bank",
    "tpm_pcr_profile_ref",
    "tpm_event_log_digest_sha256",
    "attestation_quote_envelope",
    "anti_rollback_status",
    "boot_integrity_state",
)

REQUIRED_LIMITATIONS: tuple[str, ...] = tuple(f"AL-BOOT-L{i:02d}" for i in range(1, 10))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AL-BOOT-B{i:02d}" for i in range(1, 13))

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "regra fail-closed impedindo VERIFIED_WITHIN_SCOPE sob incerteza/ausência de evidência",
        r"(?is)incerteza.*VERIFIED_WITHIN_SCOPE.*INDETERMINATE.*REJECTED.*RECOVERY_REQUIRED",
    ),
    (
        "ressalva explícita de que shim + segundo estágio não foi compilada nem homologada",
        r"(?is)shim\s*\+\s*segundo estágio[^\n]*não foi compilada nem homologada",
    ),
    (
        "preservação de chaves OEM e certificados Microsoft sem substituição destrutiva",
        r"(?is)preservando chaves OEM e certificados Microsoft",
    ),
    (
        "UKI Integrity cobrindo kernel, initramfs, cmdline e metadados",
        r"(?is)UKI Integrity.*kernel.*initramfs.*cmdline.*metadados",
    ),
    (
        "Kernel Integrity exigindo lockdown, módulos assinados e sem autorização implícita de DKMS/terceiros",
        r"(?is)Kernel Integrity.*lockdown.*módulos assinados.*DKMS.*terceiros",
    ),
    (
        "TPM Measured Boot com SHA-256, Event Log, Quote, AK e PCR profile pendente",
        r"(?is)TPM Measured Boot.*SHA-256.*Event Log.*Quote.*AK.*ARKHE-BOOT-PCR-PROFILE-x86_64-v0\.1",
    ),
    (
        "Attestation Protocol com anti-replay baseado em nonce e Quote assinado pela AK",
        r"(?is)Attestation Protocol.*anti-replay.*nonce.*Quote.*AK",
    ),
    (
        "Anti-Rollback exigindo NOT_ENFORCED sem contador monotônico validado em hardware/plataforma",
        r"(?is)Anti-Rollback.*contador monotônico validado em hardware/plataforma.*NOT_ENFORCED",
    ),
    (
        "Recovery independente de rede, AGI.go e Arkhe Governance Runtime",
        r"(?is)Recovery.*independente de rede.*AGI\.go.*Arkhe Governance Runtime",
    ),
)

FORBIDDEN_PREMATURE_CLAIM_TOKENS: tuple[str, ...] = (
    "KERNEL_CONFIG=GENERATED",
    "ISO=GENERATED",
    "INSTALLER=GENERATED",
    "UKI_PROFILE=PROPOSED",
    "UKI_PROFILE=FROZEN",
    "KEY_CEREMONY=EXECUTED",
    "TRUST_ANCHORS=SELECTED",
    "PCR_PROFILE=NOT_SPECIFIED",
    "PCR_PROFILE=FROZEN",
    "TPM_PROFILE=FROZEN",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "KERNEL_CUSTOMIZATION=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "BOOT_CHAIN=IMPLEMENTED",
    "ATTESTATION=IMPLEMENTED",
    "RECOVERY=IMPLEMENTED",
    "TESTS=PASS",
    "TESTS=PASSED",
)


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo JSON ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _load_text(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo documental ausente: {path}")
    return path.read_text(encoding="utf-8")


def _load_schema_readonly(repo_root: Path, rel_path: Path) -> dict[str, Any]:
    """Carrega um JSON Schema em modo somente leitura ou falha fechado se ausente."""
    schema_path = repo_root / rel_path
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema obrigatório ausente: {rel_path.as_posix()}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    """Extrai bloco delimitado por marcadores HTML ou lança ValueError."""
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")
    return content[start + len(begin_marker) : end]


def _parse_markdown_table_rows(block: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown dentro de um bloco."""
    rows: list[list[str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        first = cells[0].strip("`")
        if first in ("Arquitetura", "Variante") or set(first) <= {"-", ":"}:
            continue
        rows.append(cells)
    return rows


def _find_forbidden_artifacts(repo_root: Path) -> list[str]:
    """Detecta artefatos proibidos (`.config`, `.iso`, instalador) no repositório."""
    found: list[str] = []

    for dot_config in (repo_root / ".config", repo_root / "docs" / "contracts" / ".config"):
        if dot_config.exists():
            found.append(dot_config.relative_to(repo_root).as_posix())

    for root_candidate in (repo_root, repo_root / "docs" / "contracts"):
        if not root_candidate.exists():
            continue
        for item in root_candidate.iterdir():
            if item.is_file() and item.suffix.lower() == ".iso":
                found.append(item.relative_to(repo_root).as_posix())

    installer_dir = repo_root / "installer"
    if installer_dir.exists():
        for path in installer_dir.rglob("*"):
            if path.is_file():
                found.append(path.relative_to(repo_root).as_posix())

    return sorted(set(found))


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

    for inv in REQUIRED_LBI_INVARIANTS:
        if f"`{inv}`" not in contract_md:
            raise ValueError(f"FAIL_CLOSED: invariante obrigatório ausente: {inv}")

    for threat in REQUIRED_THREATS:
        if f"`{threat}`" not in contract_md:
            raise ValueError(f"FAIL_CLOSED: ameaça STRIDE obrigatória ausente: {threat}")

    for blocker in REQUIRED_LBI_BLOCKERS:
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


def validate_contract_content(content: str) -> None:
    """Valida o conteúdo textual do contrato UKI/Atestação/Recovery em modo fail-closed."""
    if not content or not content.strip():
        raise ValueError(
            "FAIL_CLOSED: contrato normativo ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1 está vazio"
        )

    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado obrigatório ausente: {token}")

    if REQUIRED_SEPARATION_TOKEN not in content:
        errors.append(f"separação arquitetural obrigatória ausente: {REQUIRED_SEPARATION_TOKEN}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava de status obrigatória ausente: {lock}")

    for inv_id in REQUIRED_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", content):
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for link in REQUIRED_UKI_CHAIN_LINKS:
        if link not in content:
            errors.append(f"elo obrigatório da cadeia UKI ausente: {link}")

    for uefi_var in REQUIRED_UEFI_VARIABLES:
        if f"`{uefi_var}`" not in content:
            errors.append(f"variável UEFI obrigatória ausente: {uefi_var}")

    for key_id in REQUIRED_FIVE_KEYS:
        if f"`{key_id}`" not in content:
            errors.append(f"chave obrigatória da hierarquia ausente: {key_id}")

    for tech_token in REQUIRED_TECHNICAL_TOKENS:
        if tech_token not in content:
            errors.append(f"elemento técnico obrigatório ausente: {tech_token}")

    for state in REQUIRED_STATE_MACHINE_STATES:
        if not re.search(rf"\|\s*`{re.escape(state)}`\s*\|", content):
            errors.append(f"estado obrigatório da máquina de estados ausente na tabela: {state}")

    for criterion_id in REQUIRED_ACCEPTANCE_CRITERIA:
        if re.search(
            rf"\|\s*`{re.escape(criterion_id)}`\s*\|[^\n]*\|\s*`?(?:PASS|PASSED)`?\s*\|",
            content,
            re.IGNORECASE,
        ):
            errors.append(
                f"alegação proibida de aprovação (PASS/PASSED) detectada em {criterion_id}"
            )
        if not re.search(
            rf"\|\s*`{re.escape(criterion_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|",
            content,
        ):
            errors.append(
                f"critério de aceitação {criterion_id} ausente ou sem status explícito NOT_RUN"
            )

    if len(REQUIRED_EVIDENCE_FIELDS) != 19:
        errors.append("definição interna inválida: modelo de evidência deve ter 19 campos")

    for field_name in REQUIRED_EVIDENCE_FIELDS:
        if not re.search(rf"\|\s*`{re.escape(field_name)}`\s*\|", content):
            errors.append(f"campo obrigatório do modelo de evidência ausente: {field_name}")

    for lim_id in REQUIRED_LIMITATIONS:
        if not re.search(rf"\|\s*`{re.escape(lim_id)}`\s*\|", content):
            errors.append(f"limitação explícita obrigatória ausente: {lim_id}")

    for blocker_id in REQUIRED_BLOCKERS:
        expected_status = "SPECIFIED_DRAFT" if blocker_id == "AL-BOOT-B02" else "BLOCKED"
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`{expected_status}`\s*\|",
            content,
        ):
            errors.append(
                f"bloqueio da fase de boot ausente ou sem status {expected_status}: {blocker_id}"
            )

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula normativa obrigatória ausente: {label}")

    for forbidden_claim in FORBIDDEN_PREMATURE_CLAIM_TOKENS:
        if forbidden_claim in content:
            errors.append(f"alegação prematura proibida detectada: {forbidden_claim}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1:\n - {joined}"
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
    pqc_source = sources.get("pqc_transition_policy", {})
    if (
        pqc_source.get("path") != PQC_POLICY_MD_REL_PATH.as_posix()
        or pqc_source.get("access_mode") != "READ_ONLY"
    ):
        raise ValueError(
            "FAIL_CLOSED: canonical_sources.pqc_transition_policy deve referenciar "
            f"{PQC_POLICY_MD_REL_PATH.as_posix()} em modo READ_ONLY"
        )
    key_ceremony_source = sources.get("key_ceremony_and_uki_profile", {})
    if (
        key_ceremony_source.get("path") != KEY_CEREMONY_UKI_REL_PATH.as_posix()
        or key_ceremony_source.get("access_mode") != "READ_ONLY"
        or key_ceremony_source.get("status") != "SPECIFIED_DRAFT"
    ):
        raise ValueError(
            "FAIL_CLOSED: canonical_sources.key_ceremony_and_uki_profile deve referenciar "
            f"{KEY_CEREMONY_UKI_REL_PATH.as_posix()} em modo READ_ONLY e status SPECIFIED_DRAFT"
        )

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
    if key_hierarchy.get("key_hierarchy_status") != "SPECIFIED_DRAFT":
        raise ValueError("FAIL_CLOSED: key_hierarchy_status deve permanecer SPECIFIED_DRAFT")
    if key_hierarchy.get("key_ceremony_status") != "NOT_EXECUTED":
        raise ValueError("FAIL_CLOSED: key_ceremony_status deve permanecer NOT_EXECUTED")
    if key_hierarchy.get("trust_anchor_status") != "NOT_SELECTED":
        raise ValueError("FAIL_CLOSED: trust_anchor_status deve permanecer NOT_SELECTED")
    if key_hierarchy.get("uki_profile_status") != "SPECIFIED_DRAFT":
        raise ValueError("FAIL_CLOSED: uki_profile_status deve permanecer SPECIFIED_DRAFT")
    if key_hierarchy.get("pqc_transition_policy_ref") != PQC_POLICY_MD_REL_PATH.as_posix():
        raise ValueError(
            "FAIL_CLOSED: key_hierarchy.pqc_transition_policy_ref deve referenciar "
            f"{PQC_POLICY_MD_REL_PATH.as_posix()}"
        )
    if (
        key_hierarchy.get("key_ceremony_and_uki_profile_ref")
        != KEY_CEREMONY_UKI_REL_PATH.as_posix()
    ):
        raise ValueError(
            "FAIL_CLOSED: key_hierarchy.key_ceremony_and_uki_profile_ref deve referenciar "
            f"{KEY_CEREMONY_UKI_REL_PATH.as_posix()}"
        )
    logical_keys = tuple(item.get("key_id") for item in key_hierarchy.get("logical_keys", []))
    if logical_keys != REQUIRED_FIVE_KEYS:
        raise ValueError(
            f"FAIL_CLOSED: 5 chaves nomeadas na matriz divergem: {logical_keys!r} != {REQUIRED_FIVE_KEYS!r}"
        )
    roles = tuple(item.get("key_role") for item in key_hierarchy.get("roles", []))
    if roles != REQUIRED_KEY_ROLES:
        raise ValueError(
            f"FAIL_CLOSED: hierarquia de chaves diverge: {roles!r} != {REQUIRED_KEY_ROLES!r}"
        )

    x86_mb = archs["x86_64"].get("measured_boot", {})
    if x86_mb.get("pcr_profile_ref") != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1":
        raise ValueError(
            "FAIL_CLOSED: x86_64.measured_boot.pcr_profile_ref deve referenciar "
            "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1"
        )
    if x86_mb.get("pcr_profile_status") != "SPECIFIED_DRAFT":
        raise ValueError(
            "FAIL_CLOSED: x86_64.measured_boot.pcr_profile_status deve permanecer SPECIFIED_DRAFT"
        )
    if x86_mb.get("pcr_profile_path") != PCR_PROFILE_REL_PATH.as_posix():
        raise ValueError(
            "FAIL_CLOSED: x86_64.measured_boot.pcr_profile_path deve referenciar "
            f"{PCR_PROFILE_REL_PATH.as_posix()}"
        )

    state_machine = matrix.get("boot_integrity_state_machine", {})
    matrix_states = tuple(state_machine.get("states", []))
    if matrix_states != REQUIRED_STATE_MACHINE_STATES:
        raise ValueError(
            f"FAIL_CLOSED: 9 estados normativos na matriz divergem: "
            f"{matrix_states!r} != {REQUIRED_STATE_MACHINE_STATES!r}"
        )

    matrix_invariants = tuple(matrix.get("boot_integrity_invariants", []))
    if matrix_invariants != REQUIRED_INVARIANTS:
        raise ValueError(
            f"FAIL_CLOSED: invariantes AL-BOOT-I01..I12 na matriz divergem: "
            f"{matrix_invariants!r} != {REQUIRED_INVARIANTS!r}"
        )

    criteria = matrix.get("acceptance_criteria", [])
    if not isinstance(criteria, list) or len(criteria) != len(REQUIRED_ACCEPTANCE_CRITERIA):
        raise ValueError(
            f"FAIL_CLOSED: acceptance_criteria na matriz deve conter exatamente "
            f"{len(REQUIRED_ACCEPTANCE_CRITERIA)} itens"
        )
    criteria_ids = tuple(item.get("id") for item in criteria)
    if criteria_ids != REQUIRED_ACCEPTANCE_CRITERIA:
        raise ValueError(
            f"FAIL_CLOSED: IDs de acceptance_criteria na matriz divergem: "
            f"{criteria_ids!r} != {REQUIRED_ACCEPTANCE_CRITERIA!r}"
        )
    for item in criteria:
        if item.get("status") != "NOT_RUN":
            raise ValueError(
                f"FAIL_CLOSED: critério {item.get('id')!r} na matriz deve permanecer NOT_RUN "
                f"(obtido {item.get('status')!r})"
            )

    rim = matrix.get("reference_integrity_manifest", {})
    if rim.get("document_id") != "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1":
        raise ValueError(
            "FAIL_CLOSED: reference_integrity_manifest.document_id deve referenciar "
            "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1"
        )
    if rim.get("pcr_profile_status") != "SPECIFIED_DRAFT":
        raise ValueError(
            "FAIL_CLOSED: reference_integrity_manifest.pcr_profile_status deve ser SPECIFIED_DRAFT"
        )
    if rim.get("pcr_profile_path") != PCR_PROFILE_REL_PATH.as_posix():
        raise ValueError(
            "FAIL_CLOSED: reference_integrity_manifest.pcr_profile_path deve referenciar "
            f"{PCR_PROFILE_REL_PATH.as_posix()}"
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


def validate_arkhe_linux_boot_integrity_contract(repo_root: Path) -> None:
    """Valida ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1 em modo fail-closed.

    Carrega AOS-HW-001, AOS-BOOT-001 e AOS-RECOVERY-001 em modo read-only e lança
    ValueError detalhado em caso de remoção, divergência de enums, omissão de variantes,
    dependência de AGI.go em ARKHE-RECOVERY, adulteração de travas ou artefatos proibidos.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    validate_contract_content(content)

    hw_schema = _load_schema_readonly(repo_root, HW_SCHEMA_REL_PATH)
    boot_schema = _load_schema_readonly(repo_root, BOOT_SCHEMA_REL_PATH)
    recovery_schema = _load_schema_readonly(repo_root, RECOVERY_SCHEMA_REL_PATH)

    errors: list[str] = []

    service_path = repo_root / SYSTEMD_SERVICE_REL_PATH
    if not service_path.is_file():
        errors.append(
            f"unidade systemd referenciada ausente: {SYSTEMD_SERVICE_REL_PATH.as_posix()}"
        )

    for lock in REQUIRED_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória ausente: {lock}")

    for token in REQUIRED_BASE_AND_SCOPE_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente: {token}")

    for inv_id in REQUIRED_AL_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for blocker_id in REQUIRED_AL_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for forbidden in FORBIDDEN_MD_TOKENS:
        if forbidden in content:
            errors.append(f"alegação ou termo proibido detectado no contrato: {forbidden}")

    # 1. Paridade read-only de enums com AOS-HW-001.schema.json
    hw_props = hw_schema["properties"]
    hw_enums: dict[str, list[str]] = {
        "AOS-HW-001.hardware_profile_id": hw_props["hardware_profile_id"]["enum"],
        "AOS-HW-001.cpu.architecture": hw_props["cpu"]["properties"]["architecture"]["enum"],
        "AOS-HW-001.firmware.firmware_type": hw_props["firmware"]["properties"]["firmware_type"][
            "enum"
        ],
        "AOS-HW-001.firmware.secure_boot_mode": hw_props["firmware"]["properties"][
            "secure_boot_mode"
        ]["enum"],
        "AOS-HW-001.tpm.policy_on_absence": hw_props["tpm"]["properties"]["policy_on_absence"][
            "enum"
        ],
        "AOS-HW-001.tpm.pcr_banks": hw_props["tpm"]["properties"]["pcr_banks"]["items"]["enum"],
        "AOS-HW-001.storage.device_kind": hw_props["storage"]["properties"]["device_kind"]["enum"],
        "AOS-HW-001.iommu.technology": hw_props["iommu"]["properties"]["technology"]["enum"],
        "AOS-HW-001.compliance_status": hw_props["compliance_status"]["enum"],
    }
    for enum_name, values in hw_enums.items():
        for value in values:
            if value not in content:
                errors.append(f"divergência de enum ({enum_name}): valor ausente {value!r}")

    # 2. Paridade read-only de enums com AOS-BOOT-001.schema.json
    boot_props = boot_schema["properties"]
    boot_verdicts: list[str] = boot_props["verdict"]["enum"]
    boot_enums: dict[str, list[str]] = {
        "AOS-BOOT-001.verdict": boot_verdicts,
        "AOS-BOOT-001.from_os_state": [boot_props["from_os_state"]["const"]],
        "AOS-BOOT-001.target_os_state": boot_props["target_os_state"]["enum"],
        "AOS-BOOT-001.measured_boot.attestation_status": boot_props["measured_boot"]["properties"][
            "attestation_status"
        ]["enum"],
        "AOS-BOOT-001.failure_codes": boot_props["failure_codes"]["items"]["enum"],
    }
    for enum_name, values in boot_enums.items():
        for value in values:
            if value not in content:
                errors.append(f"divergência de enum ({enum_name}): valor ausente {value!r}")

    if (
        boot_props["storage_encryption"]["properties"]["proves_boot_integrity"]["const"]
        is not False
    ):
        errors.append("AOS-BOOT-001.storage_encryption.proves_boot_integrity deve ser const=false")

    # 3. Paridade read-only de enums e transições com AOS-RECOVERY-001.schema.json
    rec_defs = recovery_schema["$defs"]
    rec_matrix = recovery_schema["x-os-transition-matrix"]
    rec_enums: dict[str, list[str]] = {
        "AOS-RECOVERY-001.OsState": rec_defs["OsState"]["enum"],
        "AOS-RECOVERY-001.RecoveryRequest.source_os_state": rec_defs["RecoveryRequest"][
            "properties"
        ]["source_os_state"]["enum"],
        "AOS-RECOVERY-001.RecoveryReport.recommended_os_state": rec_defs["RecoveryReport"][
            "properties"
        ]["recommended_os_state"]["enum"],
        "AOS-RECOVERY-001.RecoveryStage": rec_defs["RecoveryStage"]["enum"],
    }
    for enum_name, values in rec_enums.items():
        for value in values:
            if value not in content:
                errors.append(f"divergência de enum ({enum_name}): valor ausente {value!r}")

    allowed_transitions = rec_matrix["allowed_transitions"]
    if allowed_transitions.get("RECOVERY") != ["OPERATIONAL", "HALTED"]:
        errors.append(
            "AOS-RECOVERY-001: transições de RECOVERY divergiram de [OPERATIONAL, HALTED]"
        )
    if allowed_transitions.get("BOOT_BLOCKED") != []:
        errors.append("AOS-RECOVERY-001: BOOT_BLOCKED deve permanecer estado terminal sem saídas")
    if allowed_transitions.get("HALTED") != []:
        errors.append("AOS-RECOVERY-001: HALTED deve permanecer estado terminal sem saídas")

    # 4. Matriz de hardware (x86_64 inicial, ARM64 futuro, RISC-V pesquisa)
    try:
        hw_block = _extract_block(
            content, HARDWARE_MATRIX_BEGIN, HARDWARE_MATRIX_END, "ARKHE-LINUX-HARDWARE-MATRIX"
        )
        hw_rows = {row[0].strip("`"): row for row in _parse_markdown_table_rows(hw_block)}
    except ValueError as exc:
        errors.append(str(exc))
        hw_rows = {}

    for arch, stage_kw in (("x86_64", "Inicial"), ("ARM64", "Futuro"), ("RISC-V", "Pesquisa")):
        row = hw_rows.get(arch)
        if row is None:
            errors.append(f"arquitetura obrigatória ausente na matriz de hardware: {arch}")
        elif stage_kw.lower() not in row[1].lower():
            errors.append(f"arquitetura {arch} sem estágio esperado ({stage_kw}) na matriz")

    # 5. Matriz das 5 variantes operacionais e paridade estrita dos vereditos AOS-BOOT-001
    try:
        variant_block = _extract_block(
            content,
            VARIANT_MATRIX_BEGIN,
            VARIANT_MATRIX_END,
            "ARKHE-LINUX-VARIANT-BOOT-MATRIX",
        )
        variant_rows = {row[0].strip("`"): row for row in _parse_markdown_table_rows(variant_block)}
    except ValueError as exc:
        errors.append(str(exc))
        variant_rows = {}

    missing_variants = [v for v in REQUIRED_VARIANTS if v not in variant_rows]
    if missing_variants:
        errors.append(f"variantes obrigatórias ausentes na matriz de boot: {missing_variants}")

    extra_variants = sorted(set(variant_rows) - set(REQUIRED_VARIANTS))
    if extra_variants:
        errors.append(f"variantes não autorizadas na matriz de boot: {extra_variants}")

    boot_verdict_set = set(boot_verdicts)
    seen_verdicts: set[str] = set()
    for variant, row in variant_rows.items():
        if len(row) < 6:
            errors.append(f"linha da variante {variant} incompleta na matriz de boot")
            continue
        listed_verdicts = re.findall(r"`([A-Z0-9_]+)`", row[5])
        if not listed_verdicts:
            errors.append(f"variante {variant} sem vereditos AOS-BOOT-001 declarados")
        for verdict in listed_verdicts:
            if verdict not in boot_verdict_set:
                errors.append(
                    f"variante {variant} declara veredito fora de AOS-BOOT-001.verdict: {verdict!r}"
                )
            seen_verdicts.add(verdict)

    if variant_rows and seen_verdicts != boot_verdict_set:
        uncovered = sorted(boot_verdict_set - seen_verdicts)
        errors.append(
            f"vereditos de AOS-BOOT-001 sem cobertura na matriz de variantes: {uncovered}"
        )

    # 6. Independência de ARKHE-RECOVERY em relação a P8 AGI.go (AL-I10)
    try:
        rec_indep_block = _extract_block(
            content,
            RECOVERY_INDEP_BEGIN,
            RECOVERY_INDEP_END,
            "ARKHE-RECOVERY-INDEPENDENCE",
        )
    except ValueError as exc:
        errors.append(str(exc))
        rec_indep_block = ""

    if rec_indep_block:
        if "P8 AGI.go" not in rec_indep_block or "AGI.go" not in rec_indep_block:
            errors.append("bloco ARKHE-RECOVERY deve referenciar explicitamente P8 AGI.go")
        if not re.search(r"(?i)independente\s+de\s+`?P8\s+AGI\.go`?", rec_indep_block):
            errors.append(
                "bloco ARKHE-RECOVERY sem declaração explícita de independência de P8 AGI.go"
            )
        if not re.search(r"(?i)n[ãa]o\s+depende", rec_indep_block):
            errors.append("bloco ARKHE-RECOVERY sem proibição explícita de dependência de AGI.go")

    recovery_texts = [rec_indep_block]
    if "ARKHE-RECOVERY" in variant_rows:
        recovery_texts.append(" | ".join(variant_rows["ARKHE-RECOVERY"]))

    for text_chunk in recovery_texts:
        for pattern in AGI_DEPENDENCY_PATTERNS:
            if pattern.search(text_chunk):
                errors.append(
                    "violação de AL-I10: dependência proibida de AGI.go detectada em ARKHE-RECOVERY"
                )

    # 7. Verificação de artefatos proibidos
    forbidden_artifacts = _find_forbidden_artifacts(repo_root)
    if forbidden_artifacts:
        errors.append(f"artefatos proibidos detectados no repositório: {forbidden_artifacts}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1:\n - {joined}"
        )


def validate_pcr_profile_and_rim_schema_parity(repo_root: Path = REPO_ROOT) -> None:
    """Valida ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md, ARKHE-LINUX-BOOT-RIM-v0.1.schema.json e índice."""
    pcr_path = repo_root / PCR_PROFILE_REL_PATH
    rim_schema_path = repo_root / RIM_SCHEMA_REL_PATH
    arch_path = repo_root / DISTRO_ARCH_REL_PATH

    if not pcr_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: perfil PCR normativo ausente: {PCR_PROFILE_REL_PATH.as_posix()}"
        )
    if not rim_schema_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: JSON Schema do Boot RIM ausente: {RIM_SCHEMA_REL_PATH.as_posix()}"
        )
    if not arch_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: contrato de arquitetura ausente: {DISTRO_ARCH_REL_PATH.as_posix()}"
        )

    pcr_text = pcr_path.read_text(encoding="utf-8")
    required_pcr_tokens = (
        "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "ATTESTATION=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "SHA-256",
        "SHA-1",
        "0x00^32",
        "PCR 0",
        "PCR 7",
        "PCR 11",
        "PCR 14",
        "systemd-stub",
        "shim",
        "MOK",
        "VERIFIED_WITHIN_SCOPE",
        "INDETERMINATE",
    )
    for token in required_pcr_tokens:
        if token not in pcr_text:
            raise ValueError(
                f"FAIL_CLOSED: token obrigatório ausente em {PCR_PROFILE_REL_PATH.as_posix()}: {token}"
            )

    for forbidden in (
        "PCR_PROFILE=FROZEN",
        "TPM_PROFILE=FROZEN",
        "ATTESTATION=IMPLEMENTED",
        "IMPLEMENTATION=AUTHORIZED",
        "FREEZE=AUTHORIZED",
    ):
        if forbidden in pcr_text:
            raise ValueError(
                f"FAIL_CLOSED: alegação prematura proibida em {PCR_PROFILE_REL_PATH.as_posix()}: "
                f"{forbidden}"
            )

    rim_schema = json.loads(rim_schema_path.read_text(encoding="utf-8"))
    if rim_schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError(
            "FAIL_CLOSED: ARKHE-LINUX-BOOT-RIM-v0.1.schema.json deve usar Draft 2020-12"
        )
    if rim_schema.get("additionalProperties") is not False:
        raise ValueError(
            "FAIL_CLOSED: ARKHE-LINUX-BOOT-RIM-v0.1.schema.json deve fechar propriedades"
        )
    Draft202012Validator.check_schema(rim_schema)

    evidence_def = rim_schema.get("$defs", {}).get("BootEvidence", {})
    if evidence_def.get("additionalProperties") is not False:
        raise ValueError("FAIL_CLOSED: BootEvidence deve declarar additionalProperties=false")
    if set(evidence_def.get("required", ())) != set(REQUIRED_EVIDENCE_FIELDS):
        raise ValueError(
            "FAIL_CLOSED: BootEvidence no JSON Schema deve exigir exatamente os 19 campos de evidência"
        )

    arch_text = arch_path.read_text(encoding="utf-8")
    for indexed_rel in (PCR_PROFILE_REL_PATH.as_posix(), RIM_SCHEMA_REL_PATH.as_posix()):
        if indexed_rel not in arch_text:
            raise ValueError(
                f"FAIL_CLOSED: artefato {indexed_rel} não indexado em {DISTRO_ARCH_REL_PATH.as_posix()}"
            )


def validate_key_ceremony_and_uki_profile_parity(repo_root: Path = REPO_ROOT) -> None:
    """Valida ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md em paridade read-only com AOS-PQC."""
    required_files = (
        KEY_CEREMONY_UKI_REL_PATH,
        AOS_PQC_POLICY_MD_REL_PATH,
        AOS_PQC_POLICY_SCHEMA_REL_PATH,
        RIM_SCHEMA_REL_PATH,
        CONTRACT_REL_PATH,
        DISTRO_ARCH_REL_PATH,
    )
    for rel_path in required_files:
        if not (repo_root / rel_path).is_file():
            raise FileNotFoundError(
                f"FAIL_CLOSED: artefato normativo obrigatório ausente: {rel_path.as_posix()}"
            )

    doc_text = (repo_root / KEY_CEREMONY_UKI_REL_PATH).read_text(encoding="utf-8")
    pqc_schema = json.loads(
        (repo_root / AOS_PQC_POLICY_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    )
    rim_schema = json.loads((repo_root / RIM_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    boot_contract_text = (repo_root / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    arch_text = (repo_root / DISTRO_ARCH_REL_PATH).read_text(encoding="utf-8")

    # 1. Meta-validação read-only de AOS-PQC-TRANSITION-POLICY-v0.1.schema.json
    if pqc_schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError(
            "FAIL_CLOSED: AOS-PQC-TRANSITION-POLICY-v0.1.schema.json deve usar Draft 2020-12"
        )
    if pqc_schema.get("additionalProperties") is not False:
        raise ValueError(
            "FAIL_CLOSED: AOS-PQC-TRANSITION-POLICY-v0.1.schema.json deve declarar additionalProperties=false"
        )
    Draft202012Validator.check_schema(pqc_schema)

    x_aos = pqc_schema.get("x-aos-contract", {})
    tp_props = pqc_schema["properties"]["transition_policy"]["properties"]
    pqc_expected_tokens = (
        x_aos["contract_id"],
        AOS_PQC_POLICY_MD_REL_PATH.as_posix(),
        AOS_PQC_POLICY_SCHEMA_REL_PATH.as_posix(),
        "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
        x_aos["cutoff_date"],
        x_aos["ed25519_deprecated_until"],
        tp_props["ed25519_deprecation_window"]["properties"]["status"]["const"],
        tp_props["post_cutoff_policy"]["properties"]["ed25519_sign_status"]["const"],
        x_aos["ed25519_post_cutoff_verify_mode"],
        x_aos["ed25519_post_cutoff_verify_requirement"],
        *x_aos["target_profiles"],
        *x_aos["c14n_target_profile_ids"],
        tp_props["target_profiles"]["properties"]["pqc_only"]["properties"]["standard"]["const"],
    )
    for token in pqc_expected_tokens:
        if token not in doc_text:
            raise ValueError(
                f"FAIL_CLOSED: paridade read-only com AOS-PQC-TRANSITION-POLICY-v0.1 violada "
                f"(token ausente em {KEY_CEREMONY_UKI_REL_PATH.as_posix()}): {token!r}"
            )

    # 2. Preservação das travas obrigatórias e proibição de promoções prematuras
    required_locks = (
        "KEY_CEREMONY=NOT_EXECUTED",
        "TRUST_ANCHORS=NOT_SELECTED",
        "UKI_PROFILE=SPECIFIED_DRAFT",
        "KERNEL_CONFIG=NOT_GENERATED",
        "ISO=NOT_GENERATED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    )
    for lock in required_locks:
        if lock not in doc_text:
            raise ValueError(
                f"FAIL_CLOSED: trava obrigatória ausente em {KEY_CEREMONY_UKI_REL_PATH.as_posix()}: "
                f"{lock!r}"
            )

    forbidden_claims = (
        "KEY_CEREMONY=EXECUTED",
        "TRUST_ANCHORS=SELECTED",
        "UKI_PROFILE=FROZEN",
        "KERNEL_CONFIG=GENERATED",
        "ISO=GENERATED",
        "IMPLEMENTATION=AUTHORIZED",
        "FREEZE=AUTHORIZED",
        "Kernel Arkhe",
        "Arkhe Kernel",
    )
    for forbidden in forbidden_claims:
        if forbidden in doc_text:
            raise ValueError(
                f"FAIL_CLOSED: alegação prematura ou terminologia proibida em "
                f"{KEY_CEREMONY_UKI_REL_PATH.as_posix()}: {forbidden!r}"
            )

    # 3. Cobertura das 5 chaves, cerimônia HSM/offline, quórum, rotação, dbx/SBAT e perfil UKI
    for key_id in REQUIRED_FIVE_KEYS:
        if f"`{key_id}`" not in doc_text:
            raise ValueError(
                f"FAIL_CLOSED: chave obrigatória ausente em {KEY_CEREMONY_UKI_REL_PATH.as_posix()}: "
                f"{key_id}"
            )

    required_technical = (
        "HSM",
        "quórum",
        "dbx",
        "SBAT",
        "systemd-stub",
        "initramfs",
        "cmdline",
        "PE/COFF",
        RIM_SCHEMA_REL_PATH.as_posix(),
        "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    )
    for token in required_technical:
        if token not in doc_text:
            raise ValueError(
                f"FAIL_CLOSED: requisito técnico ausente em {KEY_CEREMONY_UKI_REL_PATH.as_posix()}: "
                f"{token!r}"
            )

    uki_ref_required = rim_schema.get("$defs", {}).get("UkiReference", {}).get("required", ())
    for field_name in uki_ref_required:
        if field_name not in doc_text:
            raise ValueError(
                f"FAIL_CLOSED: campo de UkiReference ({RIM_SCHEMA_REL_PATH.as_posix()}) ausente "
                f"em {KEY_CEREMONY_UKI_REL_PATH.as_posix()}: {field_name!r}"
            )

    # 4. Indexação em AL-CHILD-CONTRACTS e referência em ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md
    if KEY_CEREMONY_UKI_REL_PATH.as_posix() not in arch_text:
        raise ValueError(
            f"FAIL_CLOSED: {KEY_CEREMONY_UKI_REL_PATH.as_posix()} não indexado em "
            f"{DISTRO_ARCH_REL_PATH.as_posix()}"
        )
    for ref_token in (
        "AOS-PQC-TRANSITION-POLICY-v0.1",
        "ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1",
    ):
        if ref_token not in boot_contract_text:
            raise ValueError(
                f"FAIL_CLOSED: referência obrigatória {ref_token!r} ausente em "
                f"{CONTRACT_REL_PATH.as_posix()}"
            )


def validate_aos_pqc_transition_policy_binding(repo_root: Path = REPO_ROOT) -> None:
    """Valida vínculo normativo read-only a AOS-PQC-TRANSITION-POLICY-v0.1 em boot e packaging."""
    pqc_md = _load_text(repo_root / PQC_POLICY_MD_REL_PATH)
    pqc_schema = _load_json(repo_root / PQC_POLICY_SCHEMA_REL_PATH)
    boot_md = _load_text(repo_root / CONTRACT_MD_REL_PATH)
    packaging_md = _load_text(repo_root / PACKAGING_CONTRACT_REL_PATH)

    if not pqc_md.strip():
        raise ValueError(
            f"FAIL_CLOSED: política PQC normativa vazia: {PQC_POLICY_MD_REL_PATH.as_posix()}"
        )

    Draft202012Validator.check_schema(pqc_schema)
    policy_id = pqc_schema["properties"]["contract_id"]["const"]
    transition_props = pqc_schema["properties"]["transition_policy"]["properties"]
    cutoff_date = transition_props["cutoff_date"]["const"]
    deprecated_until = transition_props["ed25519_deprecation_window"]["properties"][
        "deprecated_until"
    ]["const"]
    deprecated_status = transition_props["ed25519_deprecation_window"]["properties"]["status"][
        "const"
    ]
    post_cutoff_props = transition_props["post_cutoff_policy"]["properties"]
    sign_status = post_cutoff_props["ed25519_sign_status"]["const"]
    verify_mode = post_cutoff_props["ed25519_verify_mode"]["const"]
    verify_requires = post_cutoff_props["ed25519_verify_requires"]["const"]
    target_props = transition_props["target_profiles"]["properties"]
    hybrid_profile = target_props["hybrid"]["properties"]["c14n_profile_id"]["const"]
    hybrid_acceptance = target_props["hybrid"]["properties"]["acceptance_policy"]["const"]
    pqc_only_profile = target_props["pqc_only"]["properties"]["c14n_profile_id"]["const"]

    errors: list[str] = []
    shared_required_tokens = (
        PQC_POLICY_MD_REL_PATH.as_posix(),
        PQC_POLICY_SCHEMA_REL_PATH.as_posix(),
        policy_id,
        cutoff_date,
        deprecated_until,
        deprecated_status,
        sign_status,
        verify_mode,
        verify_requires,
        hybrid_profile,
        hybrid_acceptance,
        pqc_only_profile,
        "KEY_CEREMONY=NOT_EXECUTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    )

    for label, doc_text in (
        (CONTRACT_MD_REL_PATH.as_posix(), boot_md),
        (PACKAGING_CONTRACT_REL_PATH.as_posix(), packaging_md),
    ):
        for token in shared_required_tokens:
            if token not in doc_text:
                errors.append(f"referência PQC obrigatória ausente em {label}: {token!r}")

    for key_ref in ("ARKHE-ROOT-RELEASE-KEY", "ARKHE-REPOSITORY-KEY"):
        if key_ref not in packaging_md:
            errors.append(
                f"chave lógica {key_ref!r} ausente no vínculo PQC de "
                f"{PACKAGING_CONTRACT_REL_PATH.as_posix()}"
            )

    try:
        mapping_block = _extract_block(
            boot_md,
            PQC_KEY_MAPPING_BEGIN,
            PQC_KEY_MAPPING_END,
            "ARKHE-LINUX-PQC-KEY-MAPPING",
        )
    except ValueError as exc:
        errors.append(str(exc))
    else:
        mapped_rows: list[list[str]] = []
        header_seen = False
        for raw_line in mapping_block.splitlines():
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
            mapped_rows.append(cells)

        mapped_keys = tuple(row[0].strip("`") for row in mapped_rows if row)
        if mapped_keys != REQUIRED_FIVE_KEYS:
            errors.append(
                "tabela de mapeamento PQC das 5 chaves diverge do conjunto fechado: "
                f"obtido={mapped_keys!r}, esperado={REQUIRED_FIVE_KEYS!r}"
            )

        for row in mapped_rows:
            if len(row) < 5:
                errors.append(f"linha incompleta na tabela de mapeamento PQC: {row!r}")
                continue
            key_id = row[0].strip("`")
            row_text = " | ".join(row)
            for required_cell_token in (
                hybrid_profile,
                pqc_only_profile,
                verify_mode,
                verify_requires,
                "KEY_CEREMONY=NOT_EXECUTED",
                "IMPLEMENTATION=NOT_AUTHORIZED",
            ):
                if required_cell_token not in row_text:
                    errors.append(
                        f"mapeamento PQC de {key_id} sem marcador obrigatório "
                        f"{required_cell_token!r}"
                    )

    for blocker_id in ("AL-BOOT-B04", "AL-BOOT-B06"):
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            boot_md,
        ):
            errors.append(
                f"bloqueio {blocker_id} deve permanecer BLOCKED sem documento dedicado HSM/UKI"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de vínculo read-only AOS-PQC-TRANSITION-POLICY-v0.1:\n"
            f" - {joined}"
        )


def validate_full_contract(repo_root: Path = REPO_ROOT) -> None:
    """Executa validação ponta a ponta fail-closed do contrato ARKHE-LINUX."""
    contract_md, matrix, hw_schema, boot_schema, recovery_schema, systemd_unit = load_artifacts(
        repo_root
    )
    validate_markdown_contract(contract_md)
    validate_contract_content(contract_md)
    validate_matrix_structure_and_locks(matrix)
    validate_aos_hw_001_parity(matrix, hw_schema)
    validate_aos_boot_001_parity(matrix, boot_schema)
    validate_aos_recovery_001_parity(matrix, recovery_schema)
    validate_systemd_unit_binding(matrix, systemd_unit)
    validate_arkhe_linux_boot_integrity_contract(repo_root)
    validate_pcr_profile_and_rim_schema_parity(repo_root)
    validate_key_ceremony_and_uki_profile_parity(repo_root)
    validate_aos_pqc_transition_policy_binding(repo_root)


def _clone_bundle_to_tmp(tmp_path: Path) -> Path:
    """Copia contrato, schemas AOS-*-001 (read-only) e unidade systemd para tmp_path."""
    for rel in (
        CONTRACT_REL_PATH,
        HW_SCHEMA_REL_PATH,
        BOOT_SCHEMA_REL_PATH,
        RECOVERY_SCHEMA_REL_PATH,
        SYSTEMD_SERVICE_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / CONTRACT_REL_PATH


def _read_canonical_contract() -> str:
    return (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Testes Positivos (Consumo Real do Repositório)
# ---------------------------------------------------------------------------


def test_arkhe_linux_boot_integrity_contract_full_parity() -> None:
    """Valida todos os artefatos reais em disco contra AOS-HW/BOOT/RECOVERY e systemd."""
    validate_full_contract(REPO_ROOT)


def test_arkhe_linux_boot_integrity_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato real for removido ou adulterado."""
    validate_arkhe_linux_boot_integrity_contract(REPO_ROOT)


def test_boot_contract_references_aos_pqc_transition_policy() -> None:
    """Teste consumidor fail-closed: valida vínculo read-only a AOS-PQC-TRANSITION-POLICY-v0.1."""
    validate_aos_pqc_transition_policy_binding(REPO_ROOT)


# ---------------------------------------------------------------------------
# Testes Negativos Fail-Closed (Matriz JSON + Paridade AOS-HW/BOOT/RECOVERY + Systemd)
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
        ("PCR_PROFILE", "NOT_SPECIFIED"),
        ("PCR_PROFILE", "FROZEN"),
        ("TPM_PROFILE", "FROZEN"),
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


def test_fails_closed_when_matrix_states_keys_invariants_or_criteria_tampered() -> None:
    """Adulteração nos 9 estados, 5 chaves nomeadas, AL-BOOT-I* ou BOOT-AT-* na matriz falha."""
    _, matrix, _, _, _, _ = load_artifacts(REPO_ROOT)

    missing_key = copy.deepcopy(matrix)
    missing_key["key_hierarchy"]["logical_keys"].pop()
    with pytest.raises(ValueError, match="5 chaves nomeadas"):
        validate_matrix_structure_and_locks(missing_key)

    missing_state = copy.deepcopy(matrix)
    missing_state["boot_integrity_state_machine"]["states"].pop()
    with pytest.raises(ValueError, match="9 estados normativos"):
        validate_matrix_structure_and_locks(missing_state)

    missing_inv = copy.deepcopy(matrix)
    missing_inv["boot_integrity_invariants"].pop()
    with pytest.raises(ValueError, match="AL-BOOT-I01..I12"):
        validate_matrix_structure_and_locks(missing_inv)

    fake_pass = copy.deepcopy(matrix)
    fake_pass["acceptance_criteria"][0]["status"] = "PASS"
    with pytest.raises(ValueError, match="NOT_RUN"):
        validate_matrix_structure_and_locks(fake_pass)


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


# ---------------------------------------------------------------------------
# Testes Negativos Fail-Closed (Cláusulas UKI, Atestação, Estados, Variantes Operacionais e AL-I10)
# ---------------------------------------------------------------------------


def test_fails_closed_when_contract_document_is_missing(tmp_path: Path) -> None:
    """Ausência do documento normativo deve falhar imediatamente."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_when_contract_document_is_empty(tmp_path: Path) -> None:
    """Arquivo de contrato vazio deve falhar imediatamente."""
    empty_doc = tmp_path / CONTRACT_REL_PATH
    empty_doc.parent.mkdir(parents=True, exist_ok=True)
    empty_doc.write_text("   \n", encoding="utf-8")
    with pytest.raises(ValueError, match="está vazio"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_when_contract_removed(tmp_path: Path) -> None:
    """Remoção do contrato normativo deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    contract_copy.unlink()
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize(
    "schema_rel_path",
    [HW_SCHEMA_REL_PATH, BOOT_SCHEMA_REL_PATH, RECOVERY_SCHEMA_REL_PATH],
)
def test_fails_closed_when_readonly_schema_missing(
    tmp_path: Path,
    schema_rel_path: Path,
) -> None:
    """Ausência de qualquer um dos 3 schemas AOS-*-001 deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    (tmp_path / schema_rel_path).unlink()
    with pytest.raises(ValueError, match="schema obrigatório ausente"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_on_aos_boot_verdict_enum_divergence(tmp_path: Path) -> None:
    """Divergência de enum em AOS-BOOT-001.schema.json deve falhar imediatamente."""
    _clone_bundle_to_tmp(tmp_path)
    boot_schema_copy = tmp_path / BOOT_SCHEMA_REL_PATH
    schema = json.loads(boot_schema_copy.read_text(encoding="utf-8"))
    schema["properties"]["verdict"]["enum"].append("BOOT_UNVERIFIED_CUSTOM")
    boot_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="divergência de enum \\(AOS-BOOT-001\\.verdict\\)"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_on_aos_hw_enum_divergence(tmp_path: Path) -> None:
    """Divergência de enum em AOS-HW-001.schema.json deve falhar imediatamente."""
    _clone_bundle_to_tmp(tmp_path)
    hw_schema_copy = tmp_path / HW_SCHEMA_REL_PATH
    schema = json.loads(hw_schema_copy.read_text(encoding="utf-8"))
    schema["properties"]["compliance_status"]["enum"].append("UNSUPPORTED_MODE")
    hw_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(
        ValueError, match="divergência de enum \\(AOS-HW-001\\.compliance_status\\)"
    ):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_on_aos_recovery_enum_divergence(tmp_path: Path) -> None:
    """Divergência de enum em AOS-RECOVERY-001.schema.json deve falhar imediatamente."""
    _clone_bundle_to_tmp(tmp_path)
    rec_schema_copy = tmp_path / RECOVERY_SCHEMA_REL_PATH
    schema = json.loads(rec_schema_copy.read_text(encoding="utf-8"))
    schema["$defs"]["OsState"]["enum"].append("CUSTOM_UNTRACKED_STATE")
    rec_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="divergência de enum \\(AOS-RECOVERY-001\\.OsState\\)"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize("variant", REQUIRED_VARIANTS)
def test_fails_closed_when_any_variant_omitted(tmp_path: Path, variant: str) -> None:
    """Omissão de qualquer uma das 5 variantes obrigatórias deve falhar fechado."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    lines = contract_copy.read_text(encoding="utf-8").splitlines()
    filtered = [line for line in lines if not line.startswith(f"| `{variant}` |")]
    assert len(filtered) == len(lines) - 1
    contract_copy.write_text("\n".join(filtered) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="variantes obrigatórias ausentes"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_when_arkhe_recovery_depends_on_agi_go(tmp_path: Path) -> None:
    """Introduzir dependência de P8 AGI.go em ARKHE-RECOVERY deve violar AL-I10 e falhar fechado."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        RECOVERY_INDEP_END,
        "5. Exceção indevida: `ARKHE-RECOVERY` depende de `P8 AGI.go` para autenticar mídia.\n"
        + RECOVERY_INDEP_END,
        1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="violação de AL-I10"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "Normative Security Contract",
        "ARKHE-LINUX",
        "Boot Integrity, Verified Boot, Measured Boot and Recovery",
        REQUIRED_SEPARATION_TOKEN,
        *REQUIRED_STATUS_LOCKS,
        "AL-BOOT-I01",
        "AL-BOOT-I06",
        "AL-BOOT-I12",
        "UEFI Firmware",
        "First-Stage Bootloader (shim)",
        "Second-Stage Bootloader",
        "Signed Unified Kernel Image",
        "Essential Services",
        "Boot####",
        "ARKHE-ROOT-RELEASE-KEY",
        "ARKHE-BOOT-SIGNING-KEY",
        "ARKHE-RECOVERY-SIGNING-KEY",
        "ARKHE-REPOSITORY-KEY",
        "ARKHE-ATTESTATION-AK",
        "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "NOT_ENFORCED",
        "AGI.go",
        "Arkhe Governance Runtime",
        "UNVERIFIED",
        "VERIFIED_WITHIN_SCOPE",
        "RECOVERY_BOOTED",
        "QUARANTINED",
        "BOOT-AT-001",
        "BOOT-AT-018",
        "evidence_schema_version",
        "boot_integrity_state",
        "AL-BOOT-L01",
        "AL-BOOT-L09",
        "AL-BOOT-B01",
        "AL-BOOT-B12",
        "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1",
    ],
)
def test_fails_closed_when_critical_clause_is_removed(critical_token: str) -> None:
    """Remoção ou adulteração de qualquer cláusula, trava, chave, estado ou item obrigatório falha."""
    tampered = _read_canonical_contract().replace(critical_token, "REMOVED_BY_MUTATION_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_content(tampered)


@pytest.mark.parametrize(
    ("criterion_id", "fake_status"),
    [
        ("BOOT-AT-001", "PASS"),
        ("BOOT-AT-009", "PASSED"),
        ("BOOT-AT-018", "PASS"),
    ],
)
def test_fails_closed_when_acceptance_criterion_claims_pass(
    criterion_id: str, fake_status: str
) -> None:
    """Marcar qualquer critério BOOT-AT-* como PASS/PASSED deve falhar imediatamente."""
    original = _read_canonical_contract()
    tampered = re.sub(
        rf"(\|\s*`{re.escape(criterion_id)}`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        rf"\1`{fake_status}`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match=re.escape(criterion_id)):
        validate_contract_content(tampered)


def test_fails_closed_when_blocker_status_is_cleared() -> None:
    """Remover o status BLOCKED de um bloqueio AL-BOOT-B* deve falhar imediatamente."""
    original = _read_canonical_contract()
    tampered = re.sub(
        r"(\|\s*`AL-BOOT-B05`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match="AL-BOOT-B05"):
        validate_contract_content(tampered)


@pytest.mark.parametrize(
    "premature_claim",
    [
        "KERNEL_CONFIG=GENERATED",
        "ISO=GENERATED",
        "INSTALLER=GENERATED",
        "PCR_PROFILE=FROZEN",
        "TPM_PROFILE=FROZEN",
        "IMPLEMENTATION=AUTHORIZED",
        "FREEZE=AUTHORIZED",
        "KERNEL_CUSTOMIZATION=AUTHORIZED",
        "HOMOLOGATION=ESTABLISHED",
    ],
)
def test_fails_closed_when_premature_claim_is_injected(premature_claim: str) -> None:
    """Injeção de qualquer alegação prematura de artefato gerado, freeze ou autorização deve falhar."""
    tampered = f"{_read_canonical_contract()}\nStatus adulterado: {premature_claim}\n"
    with pytest.raises(ValueError, match=re.escape(premature_claim)):
        validate_contract_content(tampered)


@pytest.mark.parametrize(
    "critical_token",
    [
        "KERNEL_BASELINE=NOT_FROZEN",
        "BOOT_CHAIN=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "AL-I01",
        "AL-I10",
        "AL-I12",
        "Ubuntu 26.04 LTS",
        "Bloqueio #1",
        "Bloqueio #4",
        "BOOT_VERIFIED",
        "RECOVERY_LIMITED",
    ],
)
def test_fails_closed_when_lock_or_clause_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava ou cláusula crítica deve falhar fechado."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize(
    "forbidden_rel_path",
    [
        ".config",
        "docs/contracts/.config",
        "arkhe-linux.iso",
        "installer/install.sh",
    ],
)
def test_fails_closed_when_forbidden_artifact_exists(
    tmp_path: Path,
    forbidden_rel_path: str,
) -> None:
    """Existência de `.config`, `.iso` ou instalador deve falhar imediatamente em modo fail-closed."""
    _clone_bundle_to_tmp(tmp_path)
    forbidden_file = tmp_path / forbidden_rel_path
    forbidden_file.parent.mkdir(parents=True, exist_ok=True)
    forbidden_file.write_text("prohibited artifact\n", encoding="utf-8")

    with pytest.raises(ValueError, match="artefatos proibidos detectados"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_when_al_boot_b02_status_is_cleared() -> None:
    """Alterar AL-BOOT-B02 de SPECIFIED_DRAFT para CLOSED/RESOLVED deve falhar fechado."""
    original = _read_canonical_contract()
    tampered = re.sub(
        r"(\|\s*`AL-BOOT-B02`\s*\|[^\n]*\|\s*)`SPECIFIED_DRAFT`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match="AL-BOOT-B02"):
        validate_contract_content(tampered)


def test_fails_closed_when_pcr_profile_or_rim_schema_removed(tmp_path: Path) -> None:
    """Remover ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md ou ARKHE-LINUX-BOOT-RIM-v0.1.schema.json falha."""
    for rel in (PCR_PROFILE_REL_PATH, RIM_SCHEMA_REL_PATH, DISTRO_ARCH_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    validate_pcr_profile_and_rim_schema_parity(tmp_path)

    (tmp_path / PCR_PROFILE_REL_PATH).unlink()
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_pcr_profile_and_rim_schema_parity(tmp_path)

    (tmp_path / PCR_PROFILE_REL_PATH).write_text(
        (REPO_ROOT / PCR_PROFILE_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / RIM_SCHEMA_REL_PATH).unlink()
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_pcr_profile_and_rim_schema_parity(tmp_path)


def test_fails_closed_when_pcr_profile_claims_frozen(tmp_path: Path) -> None:
    """Injetar TPM_PROFILE=FROZEN ou PCR_PROFILE=FROZEN no perfil PCR deve falhar fechado."""
    for rel in (PCR_PROFILE_REL_PATH, RIM_SCHEMA_REL_PATH, DISTRO_ARCH_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    pcr_copy = tmp_path / PCR_PROFILE_REL_PATH
    pcr_copy.write_text(
        pcr_copy.read_text(encoding="utf-8") + "\nTPM_PROFILE=FROZEN\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pcr_profile_and_rim_schema_parity(tmp_path)


def test_key_ceremony_and_uki_profile_binds_aos_pqc_readonly() -> None:
    """Teste consumidor principal: valida paridade read-only com AOS-PQC-TRANSITION-POLICY-v0.1 e travas."""
    validate_key_ceremony_and_uki_profile_parity(REPO_ROOT)


def _clone_key_ceremony_bundle(tmp_path: Path) -> Path:
    for rel in (
        KEY_CEREMONY_UKI_REL_PATH,
        AOS_PQC_POLICY_MD_REL_PATH,
        AOS_PQC_POLICY_SCHEMA_REL_PATH,
        RIM_SCHEMA_REL_PATH,
        CONTRACT_REL_PATH,
        DISTRO_ARCH_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / KEY_CEREMONY_UKI_REL_PATH


def test_fails_closed_when_key_ceremony_uki_profile_removed(tmp_path: Path) -> None:
    """Remover ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md deve falhar fechado."""
    doc_copy = _clone_key_ceremony_bundle(tmp_path)
    validate_key_ceremony_and_uki_profile_parity(tmp_path)

    doc_copy.unlink()
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_key_ceremony_and_uki_profile_parity(tmp_path)


@pytest.mark.parametrize(
    ("lock_to_tamper", "replacement"),
    [
        ("KEY_CEREMONY=NOT_EXECUTED", "KEY_CEREMONY=EXECUTED"),
        ("UKI_PROFILE=SPECIFIED_DRAFT", "UKI_PROFILE=FROZEN"),
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
    ],
)
def test_fails_closed_when_key_ceremony_uki_locks_weakened(
    tmp_path: Path,
    lock_to_tamper: str,
    replacement: str,
) -> None:
    """Enfraquecer travas KEY_CEREMONY/UKI_PROFILE/IMPLEMENTATION/FREEZE deve falhar fechado."""
    doc_copy = _clone_key_ceremony_bundle(tmp_path)
    doc_copy.write_text(
        doc_copy.read_text(encoding="utf-8").replace(lock_to_tamper, replacement),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_key_ceremony_and_uki_profile_parity(tmp_path)


def test_fails_closed_when_aos_pqc_schema_drifts_from_key_ceremony_profile(tmp_path: Path) -> None:
    """Deriva de data de corte em AOS-PQC-TRANSITION-POLICY-v0.1.schema.json deve falhar fechado."""
    _clone_key_ceremony_bundle(tmp_path)
    pqc_schema_copy = tmp_path / AOS_PQC_POLICY_SCHEMA_REL_PATH
    schema = json.loads(pqc_schema_copy.read_text(encoding="utf-8"))
    schema["x-aos-contract"]["cutoff_date"] = "2029-01-01"
    pqc_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="paridade read-only com AOS-PQC-TRANSITION-POLICY-v0.1"):
        validate_key_ceremony_and_uki_profile_parity(tmp_path)


def validate_four_boot_artifacts_pcr_profile_parity(repo_root: Path = REPO_ROOT) -> None:
    """Valida paridade exata de PCR_PROFILE=SPECIFIED_DRAFT entre os 4 artefatos de boot."""
    md_artifacts = (
        PCR_PROFILE_REL_PATH,
        CONTRACT_MD_REL_PATH,
        RIM_CONTRACT_REL_PATH,
    )
    for rel in (*md_artifacts, MATRIX_JSON_REL_PATH):
        if not (repo_root / rel).is_file():
            raise FileNotFoundError(f"FAIL_CLOSED: artefato de boot ausente: {rel.as_posix()}")

    for rel in md_artifacts:
        text = (repo_root / rel).read_text(encoding="utf-8")
        for required in (
            "PCR_PROFILE=SPECIFIED_DRAFT",
            "TPM_PROFILE=NOT_FROZEN",
            "ATTESTATION=NOT_IMPLEMENTED",
            "INDETERMINATE",
            "VERIFIED_WITHIN_SCOPE",
        ):
            if required not in text:
                raise ValueError(
                    f"FAIL_CLOSED: marcador obrigatório ausente em {rel.as_posix()}: {required}"
                )
        if rel != PCR_PROFILE_REL_PATH and PCR_PROFILE_REL_PATH.as_posix() not in text:
            raise ValueError(
                f"FAIL_CLOSED: {rel.as_posix()} deve referenciar {PCR_PROFILE_REL_PATH.as_posix()}"
            )
        for forbidden in ("PCR_PROFILE=NOT_SPECIFIED", "PCR_PROFILE=FROZEN", "TPM_PROFILE=FROZEN"):
            if forbidden in text:
                raise ValueError(
                    f"FAIL_CLOSED: status contraditório ou prematuro em {rel.as_posix()}: "
                    f"{forbidden}"
                )

    matrix = json.loads((repo_root / MATRIX_JSON_REL_PATH).read_text(encoding="utf-8"))
    locks = matrix.get("mandatory_locks", {})
    if locks.get("PCR_PROFILE") != "SPECIFIED_DRAFT":
        raise ValueError("FAIL_CLOSED: matrix.mandatory_locks.PCR_PROFILE deve ser SPECIFIED_DRAFT")
    if locks.get("TPM_PROFILE") != "NOT_FROZEN":
        raise ValueError("FAIL_CLOSED: matrix.mandatory_locks.TPM_PROFILE deve ser NOT_FROZEN")
    if locks.get("ATTESTATION") != "NOT_IMPLEMENTED":
        raise ValueError("FAIL_CLOSED: matrix.mandatory_locks.ATTESTATION deve ser NOT_IMPLEMENTED")

    x86_mb = matrix.get("architectures", {}).get("x86_64", {}).get("measured_boot", {})
    rim_ref = matrix.get("reference_integrity_manifest", {})
    if x86_mb.get("pcr_profile_status") != "SPECIFIED_DRAFT":
        raise ValueError(
            "FAIL_CLOSED: matrix.architectures.x86_64.measured_boot.pcr_profile_status "
            "deve ser SPECIFIED_DRAFT"
        )
    if rim_ref.get("pcr_profile_status") != "SPECIFIED_DRAFT":
        raise ValueError(
            "FAIL_CLOSED: matrix.reference_integrity_manifest.pcr_profile_status "
            "deve ser SPECIFIED_DRAFT"
        )


def test_boot_artifacts_agree_on_pcr_profile_specified_draft(tmp_path: Path) -> None:
    """Exige paridade exata PCR_PROFILE=SPECIFIED_DRAFT entre os 4 artefatos de boot e bloqueio de VERIFIED_WITHIN_SCOPE."""
    validate_four_boot_artifacts_pcr_profile_parity(REPO_ROOT)

    # Verifica também que o JSON Schema do RIM proíbe VERIFIED_WITHIN_SCOPE sob SPECIFIED_DRAFT / NOT_FROZEN
    rim_schema = json.loads((REPO_ROOT / RIM_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    all_of = rim_schema.get("allOf", [])
    schema_text = json.dumps(all_of)
    assert "SPECIFIED_DRAFT" in schema_text
    assert "NOT_FROZEN" in schema_text
    assert "VERIFIED_WITHIN_SCOPE" in schema_text

    # Mutações negativas: qualquer regressão para NOT_SPECIFIED ou FROZEN em qualquer um dos 4 artefatos falha fechado
    boot_four = (
        PCR_PROFILE_REL_PATH,
        CONTRACT_MD_REL_PATH,
        RIM_CONTRACT_REL_PATH,
        MATRIX_JSON_REL_PATH,
    )
    for target_rel in boot_four:
        case_dir = tmp_path / target_rel.stem
        for rel in boot_four:
            dst = case_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

        mutated_path = case_dir / target_rel
        original = mutated_path.read_text(encoding="utf-8")
        if target_rel.suffix == ".json":
            tampered = original.replace(
                '"PCR_PROFILE": "SPECIFIED_DRAFT"',
                '"PCR_PROFILE": "NOT_SPECIFIED"',
                1,
            )
        else:
            tampered = original.replace("PCR_PROFILE=SPECIFIED_DRAFT", "PCR_PROFILE=NOT_SPECIFIED")
        assert tampered != original
        mutated_path.write_text(tampered, encoding="utf-8")

        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_four_boot_artifacts_pcr_profile_parity(case_dir)


def _clone_pqc_binding_bundle_to_tmp(tmp_path: Path) -> None:
    """Copia política PQC (.md/.schema.json) e contratos de boot e empacotamento para tmp_path."""
    for rel in (
        PQC_POLICY_MD_REL_PATH,
        PQC_POLICY_SCHEMA_REL_PATH,
        CONTRACT_MD_REL_PATH,
        PACKAGING_CONTRACT_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")


@pytest.mark.parametrize(
    ("target_rel_path", "removed_token"),
    [
        (CONTRACT_MD_REL_PATH, PQC_POLICY_MD_REL_PATH.as_posix()),
        (CONTRACT_MD_REL_PATH, PQC_POLICY_SCHEMA_REL_PATH.as_posix()),
        (PACKAGING_CONTRACT_REL_PATH, PQC_POLICY_MD_REL_PATH.as_posix()),
        (PACKAGING_CONTRACT_REL_PATH, PQC_POLICY_SCHEMA_REL_PATH.as_posix()),
    ],
)
def test_fails_closed_when_pqc_policy_reference_removed_from_boot_or_packaging_contract(
    tmp_path: Path,
    target_rel_path: Path,
    removed_token: str,
) -> None:
    """Remover referência à política PQC (.md ou .schema.json) em boot ou packaging falha fechado."""
    _clone_pqc_binding_bundle_to_tmp(tmp_path)
    target = tmp_path / target_rel_path
    original = target.read_text(encoding="utf-8")
    tampered = original.replace(removed_token, "REMOVED_BY_PQC_TEST")
    assert tampered != original
    target.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aos_pqc_transition_policy_binding(tmp_path)


@pytest.mark.parametrize("omitted_key", REQUIRED_FIVE_KEYS)
def test_fails_closed_when_pqc_key_mapping_omits_any_of_five_keys(
    tmp_path: Path,
    omitted_key: str,
) -> None:
    """Omitir qualquer uma das 5 chaves da tabela de mapeamento PQC deve falhar fechado."""
    _clone_pqc_binding_bundle_to_tmp(tmp_path)
    boot_copy = tmp_path / CONTRACT_MD_REL_PATH
    lines = boot_copy.read_text(encoding="utf-8").splitlines()
    filtered = [line for line in lines if not line.startswith(f"| `{omitted_key}` |")]
    assert len(filtered) == len(lines) - 1
    boot_copy.write_text("\n".join(filtered) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_aos_pqc_transition_policy_binding(tmp_path)


@pytest.mark.parametrize("missing_rel_path", [PQC_POLICY_MD_REL_PATH, PQC_POLICY_SCHEMA_REL_PATH])
def test_fails_closed_when_pqc_policy_files_missing(
    tmp_path: Path,
    missing_rel_path: Path,
) -> None:
    """Ausência de AOS-PQC-TRANSITION-POLICY-v0.1.md ou .schema.json deve falhar fechado."""
    _clone_pqc_binding_bundle_to_tmp(tmp_path)
    (tmp_path / missing_rel_path).unlink()

    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_aos_pqc_transition_policy_binding(tmp_path)


def validate_uki_profile_and_readonly_references_parity(repo_root: Path = REPO_ROOT) -> None:
    """Valida reconciliação UKI_PROFILE=SPECIFIED_DRAFT e referências read-only nos 3 artefatos de boot/RIM."""
    boot_contract = (repo_root / CONTRACT_MD_REL_PATH).read_text(encoding="utf-8")
    if "UKI_PROFILE=SPECIFIED_DRAFT" not in boot_contract:
        raise ValueError(
            "FAIL_CLOSED: ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md deve declarar "
            "UKI_PROFILE=SPECIFIED_DRAFT"
        )
    for forbidden in ("UKI_PROFILE=PROPOSED", "UKI_PROFILE=FROZEN"):
        if forbidden in boot_contract:
            raise ValueError(
                f"FAIL_CLOSED: contradição ou promoção prematura em "
                f"{CONTRACT_MD_REL_PATH.as_posix()}: {forbidden}"
            )

    matrix = json.loads((repo_root / MATRIX_JSON_REL_PATH).read_text(encoding="utf-8"))
    if matrix.get("mandatory_locks", {}).get("UKI_PROFILE") != "SPECIFIED_DRAFT":
        raise ValueError("FAIL_CLOSED: matrix.mandatory_locks.UKI_PROFILE deve ser SPECIFIED_DRAFT")

    schemas = matrix.get("canonical_sources", {}).get("schemas", {})
    pqc_src = schemas.get("AOS-PQC-TRANSITION-POLICY-v0.1", {})
    if (
        pqc_src.get("access_mode") != "READ_ONLY"
        or pqc_src.get("document_path") != PQC_POLICY_MD_REL_PATH.as_posix()
        or pqc_src.get("path") != PQC_POLICY_SCHEMA_REL_PATH.as_posix()
    ):
        raise ValueError(
            "FAIL_CLOSED: matrix.canonical_sources.schemas['AOS-PQC-TRANSITION-POLICY-v0.1'] "
            "deve referenciar em modo READ_ONLY a política PQC (.md e .schema.json)"
        )

    kcu_src = matrix.get("canonical_sources", {}).get("key_ceremony_and_uki_profile", {})
    if (
        kcu_src.get("access_mode") != "READ_ONLY"
        or kcu_src.get("path") != KEY_CEREMONY_UKI_REL_PATH.as_posix()
        or kcu_src.get("uki_profile_status") != "SPECIFIED_DRAFT"
    ):
        raise ValueError(
            "FAIL_CLOSED: matrix.canonical_sources.key_ceremony_and_uki_profile deve referenciar "
            "ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md em modo READ_ONLY com SPECIFIED_DRAFT"
        )

    kh = matrix.get("key_hierarchy", {})
    if (
        kh.get("uki_profile_status") != "SPECIFIED_DRAFT"
        or kh.get("pqc_transition_policy_ref") != PQC_POLICY_MD_REL_PATH.as_posix()
        or kh.get("key_ceremony_and_uki_profile_ref") != KEY_CEREMONY_UKI_REL_PATH.as_posix()
    ):
        raise ValueError(
            "FAIL_CLOSED: matrix.key_hierarchy deve referenciar AOS-PQC-TRANSITION-POLICY-v0.1 "
            "e ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1 com uki_profile_status=SPECIFIED_DRAFT"
        )

    rim_ref = matrix.get("reference_integrity_manifest", {})
    if rim_ref.get("schema_path") != RIM_SCHEMA_REL_PATH.as_posix():
        raise ValueError(
            "FAIL_CLOSED: matrix.reference_integrity_manifest.schema_path deve referenciar "
            f"{RIM_SCHEMA_REL_PATH.as_posix()}"
        )

    rim_md = (repo_root / RIM_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    if RIM_SCHEMA_REL_PATH.as_posix() not in rim_md:
        raise ValueError(
            f"FAIL_CLOSED: {RIM_CONTRACT_REL_PATH.as_posix()} deve referenciar "
            f"{RIM_SCHEMA_REL_PATH.as_posix()}"
        )


def test_boot_artifacts_agree_on_uki_profile_specified_draft_and_readonly_refs(
    tmp_path: Path,
) -> None:
    """Teste consumidor: reconciliação UKI_PROFILE=SPECIFIED_DRAFT e referências read-only nos 3 artefatos."""
    validate_uki_profile_and_readonly_references_parity(REPO_ROOT)

    artifacts = (
        CONTRACT_MD_REL_PATH,
        MATRIX_JSON_REL_PATH,
        RIM_CONTRACT_REL_PATH,
    )

    def _clone_three(case_dir: Path) -> None:
        for rel in artifacts:
            dst = case_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    # Mutação 1: regredir UKI_PROFILE=SPECIFIED_DRAFT para PROPOSED no contrato MD
    dir_md = tmp_path / "md_proposed"
    _clone_three(dir_md)
    md_path = dir_md / CONTRACT_MD_REL_PATH
    md_path.write_text(
        md_path.read_text(encoding="utf-8").replace(
            "UKI_PROFILE=SPECIFIED_DRAFT", "UKI_PROFILE=PROPOSED", 1
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_uki_profile_and_readonly_references_parity(dir_md)

    # Mutação 2: regredir UKI_PROFILE na matriz JSON para PROPOSED
    dir_mat = tmp_path / "matrix_proposed"
    _clone_three(dir_mat)
    mat_path = dir_mat / MATRIX_JSON_REL_PATH
    mat_path.write_text(
        mat_path.read_text(encoding="utf-8").replace(
            '"UKI_PROFILE": "SPECIFIED_DRAFT"', '"UKI_PROFILE": "PROPOSED"', 1
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_uki_profile_and_readonly_references_parity(dir_mat)

    # Mutação 3: remover referência ao .schema.json no RIM Markdown
    dir_rim = tmp_path / "rim_no_schema"
    _clone_three(dir_rim)
    rim_path = dir_rim / RIM_CONTRACT_REL_PATH
    rim_path.write_text(
        rim_path.read_text(encoding="utf-8").replace(RIM_SCHEMA_REL_PATH.as_posix(), "REMOVED"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_uki_profile_and_readonly_references_parity(dir_rim)


def test_boot_artifacts_have_no_uki_profile_proposed_and_keep_rim_cross_refs() -> None:
    """Teste consumidor fail-closed: elimina UKI_PROFILE=PROPOSED e garante referências cruzadas do RIM."""
    boot_md = _load_text(REPO_ROOT / CONTRACT_MD_REL_PATH)
    rim_md = _load_text(REPO_ROOT / RIM_CONTRACT_REL_PATH)
    kcu_md = _load_text(REPO_ROOT / KEY_CEREMONY_UKI_REL_PATH)
    matrix = _load_json(REPO_ROOT / MATRIX_JSON_REL_PATH)

    for label, text in (
        (CONTRACT_MD_REL_PATH.as_posix(), boot_md),
        (RIM_CONTRACT_REL_PATH.as_posix(), rim_md),
        (KEY_CEREMONY_UKI_REL_PATH.as_posix(), kcu_md),
    ):
        assert "UKI_PROFILE=PROPOSED" not in text, (
            f"FAIL_CLOSED: contradição UKI_PROFILE=PROPOSED encontrada em {label}"
        )
        assert "UKI_PROFILE=SPECIFIED_DRAFT" in text, (
            f"FAIL_CLOSED: UKI_PROFILE=SPECIFIED_DRAFT ausente em {label}"
        )

    assert matrix["mandatory_locks"]["UKI_PROFILE"] == "SPECIFIED_DRAFT"
    assert RIM_SCHEMA_REL_PATH.as_posix() in rim_md
    assert KEY_CEREMONY_UKI_REL_PATH.as_posix() in rim_md

    # Mutação negativa: reintroduzir UKI_PROFILE=PROPOSED no contrato Markdown falha fechado
    tampered_md = boot_md.replace("UKI_PROFILE=SPECIFIED_DRAFT", "UKI_PROFILE=PROPOSED", 1)
    with pytest.raises(ValueError, match="UKI_PROFILE=PROPOSED"):
        validate_contract_content(tampered_md)
    with pytest.raises(ValueError, match="UKI_PROFILE=PROPOSED"):
        validate_markdown_contract(tampered_md)

    # Mutação negativa: reverter mandatory_locks.UKI_PROFILE para PROPOSED na matriz JSON falha fechado
    tampered_matrix = copy.deepcopy(matrix)
    tampered_matrix["mandatory_locks"]["UKI_PROFILE"] = "PROPOSED"
    with pytest.raises(ValueError, match="UKI_PROFILE"):
        validate_matrix_structure_and_locks(tampered_matrix)
