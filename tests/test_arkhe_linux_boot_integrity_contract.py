"""Suíte consumidora fail-closed para ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.

Valida o contrato normativo
`docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` e falha
imediatamente se o arquivo estiver ausente/vazio ou se qualquer metadado,
regra de separação arquitetural, semântica fail-closed, invariante
(`AL-BOOT-I01..AL-BOOT-I12`), elo da cadeia UKI, seção técnica obrigatória,
estado da máquina de estados (9 estados), critério de aceitação
(`BOOT-AT-001..BOOT-AT-018` em `NOT_RUN`), campo do modelo de evidência (19),
limitação explícita (9), bloqueio da fase de boot (12), referência ao próximo
documento recomendado (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`)
ou qualquer uma das 17 travas de status for removida ou adulterada — ou se
houver qualquer alegação prematura de geração de artefatos, congelamento ou
autorização.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")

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
    "UKI_PROFILE=PROPOSED",
    "KEY_HIERARCHY=SPECIFIED_DRAFT",
    "TPM_PROFILE=NOT_FROZEN",
    "PCR_PROFILE=NOT_SPECIFIED",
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


def validate_contract_content(content: str) -> None:
    """Valida o conteúdo textual do contrato em modo fail-closed.

    Lança ValueError detalhado se o documento estiver vazio ou se qualquer
    metadado, regra fail-closed, invariante, elo UKI, seção técnica, estado,
    critério de aceitação em `NOT_RUN`, campo de evidência, limitação,
    bloqueio, referência ao próximo documento ou trava de status estiver
    ausente ou adulterada — ou se houver qualquer alegação prematura proibida.
    """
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
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio da fase de boot ausente ou sem status BLOCKED: {blocker_id}")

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


def validate_arkhe_linux_boot_integrity_contract(repo_root: Path) -> None:
    """Valida o arquivo do contrato no repositório alvo em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    validate_contract_content(content)


def _read_canonical_contract() -> str:
    return (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")


def test_arkhe_linux_boot_integrity_contract_fail_closed() -> None:
    """Teste consumidor principal: valida integralmente o contrato real no repositório."""
    validate_arkhe_linux_boot_integrity_contract(REPO_ROOT)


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
