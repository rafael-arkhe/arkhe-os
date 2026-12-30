"""Suíte consumidora fail-closed para ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.

Valida o contrato normativo
`docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
(loop `atgpc2aVieE`) e falha imediatamente se o documento ou qualquer trava de
não-autorização, identidade, invariante (`AND-ID-I01..I12`), ameaça
(`AND-ID-T01..T18`), regra de atenuação de delegação, pipeline vinculado a
`request_digest`, regra Binder, integração declarativa AIDL, teste especificado
(`AND-ID-P001..P010` / `AND-ID-N001..N018` em `NOT_RUN`) ou bloqueio
(`AND-ID-B01..B15` em `BLOCKED`) for removido ou adulterado — ou se hardware/SoC
específico ou alegação prematura de aprovação/autorização for introduzido.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md"
)

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1",
    "atgpc2aVieE",
    "IDENTITY_CONTRACT=SPECIFIED_DRAFT",
)

REQUIRED_NON_AUTH_LOCKS: tuple[str, ...] = (
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "AIDL_COMPILATION=NOT_RUN",
    "SELINUX_VALIDATION=NOT_RUN",
    "SECURITY_TESTING=NOT_RUN",
    "DEVICE_HOMOLOGATION=NOT_ESTABLISHED",
    "DEVICE_TARGET_NOT_SELECTED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_FOUR_IDENTITIES: tuple[str, ...] = (
    "CallerIdentity",
    "ReceiverServiceIdentity",
    "DelegatedSubjectIdentity",
    "PolicyAuditAuthorityIdentity",
    "CALLER_BINDER_IDENTITY ≠ RECEIVER_SERVICE_IDENTITY ≠ DELEGATED_SUBJECT_IDENTITY ≠ POLICY_AUDIT_AUTHORITY_IDENTITY",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AND-ID-I{i:02d}" for i in range(1, 13))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AND-ID-T{i:02d}" for i in range(1, 19))
REQUIRED_POSITIVE_TESTS: tuple[str, ...] = tuple(f"AND-ID-P{i:03d}" for i in range(1, 11))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"AND-ID-N{i:03d}" for i in range(1, 19))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AND-ID-B{i:02d}" for i in range(1, 16))

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "atenuação de delegação (escopo, TTL, capacidades, alvo)",
        r"(?is)atenuação de delegação.*escopo.*ttl.*capacidades.*alvo",
    ),
    (
        "interseção monotônica de autoridade efetiva",
        r"EffectiveAuthority\s*=\s*Issuer\s*∩\s*Parent\s*∩\s*Delegation\s*∩\s*Policy\s*∩\s*Runtime",
    ),
    (
        "pipeline ordenado de autorização vinculado a request_digest",
        r"(?is)Estágio 1.*getCallingUid.*Estágio 2.*SELinux.*Estágio 3.*delegação.*Estágio 4.*request_digest.*Estágio 5.*fail-closed.*Estágio 6.*auditoria",
    ),
    (
        "proteção anti-TOCTOU vinculada a request_digest",
        r"(?i)TOCTOU[^\n]*request_digest|request_digest[^\n]*TOCTOU",
    ),
    (
        "disciplina de getCallingUid e getCallingPid estritamente auxiliar",
        r"(?is)getCallingUid.*getCallingPid[^\n]*(?:auxiliar|nunca)",
    ),
    (
        "pareamento simétrico clearCallingIdentity / restoreCallingIdentity com try/finally ou RAII",
        r"(?is)clearCallingIdentity.*restoreCallingIdentity.*(?:try/finally|RAII)",
    ),
    (
        "regras obrigatórias para transações oneway",
        r"(?is)oneway[^\n]*(?:segredo|estado sensível|pipeline)",
    ),
    (
        "tratamento explícito para chamadas locais / in-process",
        r"(?is)(?:chamadas locais\s*/\s*\*?in-process\*?[^\n]*getCallingUid|in-process.*getCallingUid)",
    ),
    (
        "integração declarativa AIDL (com.arkhe.android.update) sem congelar assinaturas",
        r"(?is)(?:com\.arkhe\.android\.update.*FREEZE=NOT_AUTHORIZED|FREEZE=NOT_AUTHORIZED.*com\.arkhe\.android\.update)",
    ),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
)

FORBIDDEN_PREMATURE_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "AIDL_COMPILATION=PASS",
    "AIDL_COMPILATION=PASSED",
    "SELINUX_VALIDATION=PASS",
    "SELINUX_VALIDATION=PASSED",
    "SECURITY_TESTING=PASS",
    "SECURITY_TESTING=PASSED",
    "DEVICE_HOMOLOGATION=ESTABLISHED",
    "GKI_MODIFICATION_AUTHORIZED",
    "FREEZE=AUTHORIZED",
)


def validate_contract_content(content: str) -> None:
    """Valida o conteúdo textual do contrato em modo fail-closed.

    Lança ValueError detalhado se qualquer trava, identidade, invariante, ameaça,
    regra normativa, teste especificado em `NOT_RUN` ou bloqueio em `BLOCKED`
    estiver ausente ou adulterado, ou se houver menção a hardware/SoC específico
    ou alegação prematura de autorização/aprovação.
    """
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado obrigatório ausente: {token}")

    for lock in REQUIRED_NON_AUTH_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de não-autorização ausente: {lock}")

    for identity_token in REQUIRED_FOUR_IDENTITIES:
        if identity_token not in content:
            errors.append(f"identidade ou regra de separação obrigatória ausente: {identity_token}")

    for inv_id in REQUIRED_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", content):
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for idx, threat_id in enumerate(REQUIRED_THREATS, start=1):
        expected_neg_id = f"AND-ID-N{idx:03d}"
        if not re.search(
            rf"\|\s*`{re.escape(threat_id)}`\s*\|[^\n]*`{re.escape(expected_neg_id)}`",
            content,
        ):
            errors.append(
                f"ameaça obrigatória {threat_id} ausente ou sem mapeamento para {expected_neg_id}"
            )

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula normativa obrigatória ausente: {label}")

    for test_id in (*REQUIRED_POSITIVE_TESTS, *REQUIRED_NEGATIVE_TESTS):
        if re.search(
            rf"\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*`?(?:PASS|PASSED)`?\s*\|",
            content,
            re.IGNORECASE,
        ):
            errors.append(
                f"alegação proibida de execução aprovada (PASS/PASSED) detectada em {test_id}"
            )
        if not re.search(
            rf"\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|",
            content,
        ):
            errors.append(f"teste especificado {test_id} ausente ou sem status explícito NOT_RUN")

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido detectado sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    for forbidden_claim in FORBIDDEN_PREMATURE_CLAIM_TOKENS:
        if forbidden_claim in content:
            errors.append(f"alegação prematura proibida detectada: {forbidden_claim}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            f"ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1:\n - {joined}"
        )


def validate_android17_identity_binder_trust_contract(repo_root: Path) -> None:
    """Valida o arquivo do contrato no repositório alvo em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    validate_contract_content(content)


def _read_canonical_contract() -> str:
    return (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")


def test_android17_identity_binder_trust_contract_fail_closed() -> None:
    """Teste consumidor principal: valida integralmente o contrato real no repositório."""
    validate_android17_identity_binder_trust_contract(REPO_ROOT)


def test_fails_closed_when_contract_document_is_missing(tmp_path: Path) -> None:
    """Remoção ou ausência do documento normativo deve falhar imediatamente."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_android17_identity_binder_trust_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "IDENTITY_CONTRACT=SPECIFIED_DRAFT",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "AIDL_COMPILATION=NOT_RUN",
        "SELINUX_VALIDATION=NOT_RUN",
        "SECURITY_TESTING=NOT_RUN",
        "DEVICE_HOMOLOGATION=NOT_ESTABLISHED",
        "DEVICE_TARGET_NOT_SELECTED",
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "CallerIdentity",
        "ReceiverServiceIdentity",
        "DelegatedSubjectIdentity",
        "PolicyAuditAuthorityIdentity",
        "AND-ID-I01",
        "AND-ID-I12",
        "AND-ID-T01",
        "AND-ID-T18",
        "AND-ID-P001",
        "AND-ID-P010",
        "AND-ID-N001",
        "AND-ID-N018",
        "AND-ID-B01",
        "AND-ID-B15",
        "getCallingUid",
        "clearCallingIdentity",
        "restoreCallingIdentity",
        "request_digest",
        "com.arkhe.android.update",
    ],
)
def test_fails_closed_when_critical_clause_is_tampered(critical_token: str) -> None:
    """Remoção ou adulteração de qualquer trava, identidade, invariante, ameaça ou bloqueio falha."""
    tampered = _read_canonical_contract().replace(critical_token, "REMOVED_BY_MUTATION_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_content(tampered)


@pytest.mark.parametrize(
    ("test_id", "fake_status"),
    [
        ("AND-ID-P001", "PASS"),
        ("AND-ID-P010", "PASSED"),
        ("AND-ID-N001", "PASS"),
        ("AND-ID-N018", "PASSED"),
    ],
)
def test_fails_closed_when_specified_test_claims_pass(test_id: str, fake_status: str) -> None:
    """Marcar qualquer teste especificado AND-ID-P* ou AND-ID-N* como PASS/PASSED deve falhar."""
    original = _read_canonical_contract()
    tampered = re.sub(
        rf"(\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        rf"\1`{fake_status}`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match=re.escape(test_id)):
        validate_contract_content(tampered)


@pytest.mark.parametrize("hardware_name", ["Pixel", "Tensor", "Snapdragon", "MediaTek"])
def test_fails_closed_when_specific_hardware_target_is_injected(hardware_name: str) -> None:
    """Introdução de dispositivo/SoC específico deve violar DEVICE_TARGET_NOT_SELECTED e falhar."""
    tampered = f"{_read_canonical_contract()}\nAlvo selecionado: {hardware_name}\n"
    with pytest.raises(ValueError, match=re.escape(hardware_name)):
        validate_contract_content(tampered)


def test_fails_closed_when_blocker_status_is_cleared() -> None:
    """Remover status BLOCKED de um bloqueio AND-ID-B* deve falhar imediatamente."""
    original = _read_canonical_contract()
    tampered = re.sub(
        r"(\|\s*`AND-ID-B07`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match="AND-ID-B07"):
        validate_contract_content(tampered)
