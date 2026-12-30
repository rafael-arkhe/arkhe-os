"""Suíte consumidora fail-closed para ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.

Valida a especificação arquitetural da distribuição Arkhe Linux em
`docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` e falha imediatamente se o
documento for removido, truncado ou adulterado — incluindo classificação normativa,
princípios constitucionais, independência operacional da AGI, base tecnológica proposta,
5 variantes oficiais + fronteira Android, 10 planos arquiteturais (`P1`..`P10`),
10 subsistemas + caminho obrigatório de autorização e efeito, 12 invariantes
(`AL-I01`..`AL-I12`), 14 vetores do modelo de ameaças (`AL-T01`..`AL-T14`), política de
construção reproduzível, fases `F0`..`F6`, próximo documento recomendado
(`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`), 10 bloqueios (`AL-B01`..`AL-B10`),
12 travas de não-autorização e ausência de alegações prematuras de implementação.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md")

REQUIRED_CLASSIFICATION_AND_PRINCIPLES: tuple[str, ...] = (
    "ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1",
    "PROPOSED DISTRIBUTION ARCHITECTURE",
    "ARCHITECTURE_DRAFT",
    "Capacidade ≠ autoridade",
    "Identidade ≠ privilégio",
    "Execução ≠ autorização",
    "não depende da AGI",
)

REQUIRED_TECH_BASE_TOKENS: tuple[str, ...] = (
    "Ubuntu 26.04 LTS",
    ".deb",
    "APT/DPKG",
    "x86_64",
    "ARM64",
    "RISC-V",
    "sem fork inicial",
    "systemd",
    "SELinux enforcing",
    "sem ativar AppArmor em paralelo",
    "packages.arkhe.computer",
    "SPDX",
    "CycloneDX",
    "Yocto/OpenEmbedded",
    "Ubuntu 24.04.5 LTS",
    "não é substituída",
)

REQUIRED_VARIANTS: tuple[str, ...] = (
    "ARKHE-LINUX DESKTOP",
    "ARKHE-LINUX SERVER",
    "ARKHE-LINUX WSL",
    "ARKHE-LINUX EDGE",
    "ARKHE-RECOVERY",
)

REQUIRED_ANDROID_BOUNDARY_TOKENS: tuple[str, ...] = (
    "Android permanece como projeto de integração separado",
    "fora das 5 variantes desta distribuição",
)

REQUIRED_PLANES: tuple[tuple[str, str], ...] = (
    ("P1", "P1 Hardware"),
    ("P2", "P2 Integridade de boot"),
    ("P3", "P3 Kernel e políticas de acesso"),
    ("P4", "P4 Sistema base e gerenciamento de serviços"),
    ("P5", "P5 Identidade e autoridade"),
    ("P6", "P6 Mediação de ações e contenção"),
    ("P7", "P7 Evidência, auditoria e cadeia de suprimentos"),
    ("P8", "P8 Atualização e recuperação"),
    ("P9", "P9 Execução cognitiva isolada (AGI.go Runtime)"),
    ("P10", "P10 Experiência e interfaces"),
)

REQUIRED_SUBSYSTEMS: tuple[str, ...] = (
    "Arkhe Boot",
    "Arkhe Kernel Policy",
    "Arkhe Identity",
    "Arkhe Authority",
    "Arkhe ActionGate",
    "Arkhe Containment",
    "Arkhe Evidence",
    "Arkhe Update",
    "Arkhe Recovery",
    "AGI.go Runtime",
)

MANDATORY_EXECUTION_PATH = (
    "Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt"
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AL-I{i:02d}" for i in range(1, 13))
REQUIRED_THREAT_VECTORS: tuple[str, ...] = tuple(f"AL-T{i:02d}" for i in range(1, 15))
REQUIRED_PHASES: tuple[str, ...] = tuple(f"F{i}" for i in range(0, 7))
REQUIRED_NEXT_DOCUMENT = "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1"
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AL-B{i:02d}" for i in range(1, 11))

REQUIRED_NON_AUTHORIZATION_LOCKS: tuple[str, ...] = (
    "ARCHITECTURE=SPECIFIED_DRAFT",
    "BASE_DISTRIBUTION=PROPOSED",
    "KERNEL_BASELINE=NOT_FROZEN",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "ARKHE_GOVERNANCE=NOT_IMPLEMENTED",
    "AGI_RUNTIME=NOT_INTEGRATED",
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "REPRODUCIBLE_BUILD=NOT_VERIFIED",
    "SBOM=NOT_GENERATED",
    "SECURITY_HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "REPRODUCIBLE_BUILD=VERIFIED",
    "SBOM=GENERATED",
    "BOOT_CHAIN=IMPLEMENTED",
    "ARKHE_GOVERNANCE=IMPLEMENTED",
    "AGI_RUNTIME=INTEGRATED",
    "BUILD_PIPELINE=IMPLEMENTED",
    "SECURITY_HOMOLOGATION=ESTABLISHED",
    "KERNEL_BASELINE=FROZEN",
    "BASE_DISTRIBUTION=FROZEN",
    "ARCHITECTURE=FROZEN",
)


def validate_arkhe_linux_distribution_architecture_text(content: str) -> None:
    """Valida o conteúdo textual de ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1 em modo fail-closed.

    Lança ValueError detalhado se qualquer cláusula normativa, variante, plano, subsistema,
    invariante, vetor de ameaça, fase, bloqueio ou trava obrigatória estiver ausente, ou se
    qualquer alegação prematura de implementação/freeze/homologação estiver presente.
    """
    errors: list[str] = []

    for token in REQUIRED_CLASSIFICATION_AND_PRINCIPLES:
        if token not in content:
            errors.append(f"classificação, princípio ou regra de independência ausente: {token}")

    for token in REQUIRED_TECH_BASE_TOKENS:
        if token not in content:
            errors.append(f"requisito da base tecnológica proposta ausente: {token}")

    if not re.search(
        r"Yocto/OpenEmbedded[^\n]*ARKHE-LINUX EDGE|ARKHE-LINUX EDGE[^\n]*Yocto/OpenEmbedded",
        content,
    ):
        errors.append("vínculo exclusivo entre Yocto/OpenEmbedded e ARKHE-LINUX EDGE ausente")

    for variant in REQUIRED_VARIANTS:
        if f"| `{variant}` |" not in content:
            errors.append(f"variante oficial obrigatória ausente na tabela: {variant}")

    for token in REQUIRED_ANDROID_BOUNDARY_TOKENS:
        if token not in content:
            errors.append(f"fronteira explícita do projeto Android ausente: {token}")

    for plane_id, plane_name in REQUIRED_PLANES:
        if not re.search(
            rf"\|\s*`{re.escape(plane_id)}`\s*\|\s*`{re.escape(plane_name)}`\s*\|",
            content,
        ):
            errors.append(f"plano arquitetural obrigatório ausente na tabela: {plane_name}")

    for subsystem in REQUIRED_SUBSYSTEMS:
        if not re.search(rf"\|\s*\d+\s*\|\s*`{re.escape(subsystem)}`\s*\|", content):
            errors.append(f"subsistema obrigatório ausente na tabela: {subsystem}")

    if MANDATORY_EXECUTION_PATH not in content:
        errors.append(
            f"caminho obrigatório de autorização e efeito ausente: {MANDATORY_EXECUTION_PATH}"
        )

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante normativo obrigatório ausente na tabela: {inv_id}")

    for threat_id in REQUIRED_THREAT_VECTORS:
        if f"| `{threat_id}` |" not in content:
            errors.append(f"vetor obrigatório do modelo de ameaças ausente na tabela: {threat_id}")

    for phase_id in REQUIRED_PHASES:
        if f"| `{phase_id}` |" not in content:
            errors.append(f"fase obrigatória ausente na tabela F0-F6: {phase_id}")

    if REQUIRED_NEXT_DOCUMENT not in content:
        errors.append(
            f"referência ao próximo documento recomendado ausente: {REQUIRED_NEXT_DOCUMENT}"
        )

    for blocker_id in REQUIRED_BLOCKERS:
        if f"| `{blocker_id}` |" not in content:
            errors.append(f"bloqueio explícito obrigatório ausente na tabela: {blocker_id}")

    for lock in REQUIRED_NON_AUTHORIZATION_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de não-autorização ausente: {lock}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada no documento: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1:\n - {joined}"
        )


def validate_arkhe_linux_distribution_architecture_contract(repo_root: Path) -> None:
    """Lê e valida o documento normativo a partir da raiz do repositório em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")
    content = contract_path.read_text(encoding="utf-8")
    validate_arkhe_linux_distribution_architecture_text(content)


def _read_contract_text() -> str:
    return (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")


def test_arkhe_linux_distribution_architecture_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato real estiver inválido."""
    validate_arkhe_linux_distribution_architecture_contract(REPO_ROOT)


def test_fails_closed_when_contract_document_is_missing(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


@pytest.mark.parametrize("inv_id", REQUIRED_INVARIANTS)
def test_fails_closed_when_any_invariant_is_removed(inv_id: str) -> None:
    """Remover qualquer invariante AL-I01..AL-I12 deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(inv_id, "REMOVED_INVARIANT")
    with pytest.raises(ValueError, match=re.escape(inv_id)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize("variant", REQUIRED_VARIANTS)
def test_fails_closed_when_any_variant_is_removed(variant: str) -> None:
    """Remover qualquer uma das 5 variantes oficiais deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(variant, "REMOVED_VARIANT")
    with pytest.raises(ValueError, match=re.escape(variant)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize(("plane_id", "plane_name"), REQUIRED_PLANES)
def test_fails_closed_when_any_plane_is_removed(plane_id: str, plane_name: str) -> None:
    """Remover qualquer plano arquitetural P1..P10 deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(plane_name, f"REMOVED_{plane_id}")
    with pytest.raises(ValueError, match=re.escape(plane_name)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize("subsystem", REQUIRED_SUBSYSTEMS)
def test_fails_closed_when_any_subsystem_is_removed(subsystem: str) -> None:
    """Remover qualquer um dos 10 subsistemas deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(subsystem, "REMOVED_SUBSYSTEM")
    with pytest.raises(ValueError, match=re.escape(subsystem)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize("lock", REQUIRED_NON_AUTHORIZATION_LOCKS)
def test_fails_closed_when_any_non_authorization_lock_is_removed(lock: str) -> None:
    """Remover qualquer uma das 12 travas de não-autorização deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(lock, "REMOVED_LOCK")
    with pytest.raises(ValueError, match=re.escape(lock)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize("blocker_id", REQUIRED_BLOCKERS)
def test_fails_closed_when_any_blocker_is_removed(blocker_id: str) -> None:
    """Remover qualquer um dos 10 bloqueios AL-B01..AL-B10 deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(blocker_id, "REMOVED_BLOCKER")
    with pytest.raises(ValueError, match=re.escape(blocker_id)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize("threat_id", REQUIRED_THREAT_VECTORS)
def test_fails_closed_when_any_threat_vector_is_removed(threat_id: str) -> None:
    """Remover qualquer um dos 14 vetores de ameaça AL-T01..AL-T14 deve fazer a validação falhar."""
    tampered = _read_contract_text().replace(threat_id, "REMOVED_THREAT")
    with pytest.raises(ValueError, match=re.escape(threat_id)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize(
    "critical_clause",
    [
        "PROPOSED DISTRIBUTION ARCHITECTURE",
        "ARCHITECTURE_DRAFT",
        "Capacidade ≠ autoridade",
        "Identidade ≠ privilégio",
        "Execução ≠ autorização",
        "não depende da AGI",
        "Ubuntu 26.04 LTS",
        "SELinux enforcing",
        "sem ativar AppArmor em paralelo",
        "packages.arkhe.computer",
        "Ubuntu 24.04.5 LTS",
        MANDATORY_EXECUTION_PATH,
        REQUIRED_NEXT_DOCUMENT,
        "Android permanece como projeto de integração separado",
    ],
)
def test_fails_closed_when_critical_clause_is_removed(critical_clause: str) -> None:
    """Remover princípios, caminho obrigatório, base tecnológica ou fronteiras deve falhar."""
    tampered = _read_contract_text().replace(critical_clause, "REMOVED_CRITICAL_CLAUSE")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize("premature_claim", FORBIDDEN_PREMATURE_CLAIMS)
def test_fails_closed_on_premature_implementation_or_freeze_claims(
    premature_claim: str,
) -> None:
    """Injetar qualquer alegação prematura de implementação/freeze/SBOM/homologação deve falhar."""
    tampered = f"{_read_contract_text()}\n- {premature_claim}\n"
    with pytest.raises(ValueError, match=re.escape(premature_claim)):
        validate_arkhe_linux_distribution_architecture_text(tampered)
