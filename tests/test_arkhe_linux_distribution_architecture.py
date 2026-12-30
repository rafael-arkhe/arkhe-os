"""Suíte consumidora fail-closed para ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`
e as notas de reconciliação em `docs/rfcs/RFC-0001-ArkheOS-Distro.md` e
`docs/PC_INSTALLATION.md`. Falha imediatamente em modo fail-closed se qualquer artefato
for removido, esvaziado ou adulterado — cobrindo exatamente os 10 planos (`P1–P10`),
10 subsistemas (`AL-SUB-01..AL-SUB-10`), 5 variantes (`DESKTOP`, `SERVER`, `WSL`,
`EDGE`, `ARKHE-RECOVERY`), 12 invariantes (`AL-I01..AL-I12`), 14 ameaças
(`AL-T01..AL-T14`), 10 bloqueios (`AL-B01..AL-B10`), 12 travas de não-autorização
(`IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `BUILD_PIPELINE=NOT_IMPLEMENTED`,
etc.), separação da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`) e aviso de
superação/correção epistêmica em `RFC-0001` e `PC_INSTALLATION.md`.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md")
RFC_0001_REL_PATH = Path("docs/rfcs/RFC-0001-ArkheOS-Distro.md")
PC_INSTALL_REL_PATH = Path("docs/PC_INSTALLATION.md")

REQUIRED_PLANES: tuple[str, ...] = tuple(f"P{i}" for i in range(1, 11))
REQUIRED_SUBSYSTEMS: tuple[str, ...] = tuple(f"AL-SUB-{i:02d}" for i in range(1, 11))
REQUIRED_VARIANTS: tuple[str, ...] = (
    "DESKTOP",
    "SERVER",
    "WSL",
    "EDGE",
    "ARKHE-RECOVERY",
)
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AL-I{i:02d}" for i in range(1, 13))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AL-T{i:02d}" for i in range(1, 15))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AL-B{i:02d}" for i in range(1, 11))

REQUIRED_LOCK_IDS: tuple[str, ...] = tuple(f"AL-L{i:02d}" for i in range(1, 13))
REQUIRED_NON_AUTH_LOCKS: tuple[str, ...] = (
    "ARTIFACT_STATUS=ARCHITECTURE_PROPOSAL",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "KERNEL_CONFIG=NOT_GENERATED",
    "BOOTABLE_ISO=NOT_IMPLEMENTED",
    "IMAGE_BUILD=NOT_AUTHORIZED",
    "PACKAGE_REPO=NOT_PROVISIONED",
    "HARDWARE_TARGET=NOT_SELECTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "PRODUCTION_RELEASE=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_WSL_SEPARATION_TOKENS: tuple[str, ...] = (
    "Ubuntu 24.04.5 LTS",
    "NXocXGO8Ww4",
    "ARKHE-WIN11-WSL2-E1-001",
    "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md",
)

REQUIRED_CONTRACT_META_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "AOS-I20",
    "crates/arkhe-iso/src/builder.rs",
    "docs/rfcs/RFC-0001-ArkheOS-Distro.md",
    "docs/PC_INSTALLATION.md",
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "BUILD_PIPELINE=IMPLEMENTED",
    "BOOTABLE_ISO=IMPLEMENTED",
    "IMAGE_BUILD=AUTHORIZED",
    "KERNEL_CONFIG=GENERATED",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "PRODUCTION_RELEASE=AUTHORIZED",
)

RFC_0001_REQUIRED_SUPERSESSION_TOKENS: tuple[str, ...] = (
    "SUPERSEDED",
    "ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "FREEZE=NOT_AUTHORIZED",
)

PC_INSTALL_REQUIRED_SECTION3_TOKENS: tuple[str, ...] = (
    "crates/arkhe-iso/src/builder.rs",
    "ISO 9660",
    "não-bootável",
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "BOOTABLE_ISO=NOT_IMPLEMENTED",
    "ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md",
)

PC_INSTALL_FORBIDDEN_SECTION3_CLAIMS: tuple[str, ...] = (
    "imagens ISO inicializáveis bare-metal",
    "pronta para gravação em pendrive USB",
    "qemu-system-x86_64 -cdrom target/arkhe.iso",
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


def _extract_pc_installation_section_3(content: str) -> str:
    """Extrai o texto da seção 3 de docs/PC_INSTALLATION.md."""
    match = re.search(r"^## 3\..*$", content, flags=re.MULTILINE)
    if match is None:
        raise ValueError("seção 3 ausente em docs/PC_INSTALLATION.md")
    start = match.start()
    next_section = re.search(r"^## [4-9]\.", content[match.end() :], flags=re.MULTILINE)
    if next_section is None:
        return content[start:]
    return content[start : match.end() + next_section.start()]


def validate_arkhe_linux_distribution_architecture_contract(repo_root: Path) -> None:
    """Valida ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1 e reconciliações em modo fail-closed.

    Lança ValueError detalhado se o contrato normativo ou as notas de reconciliação em
    RFC-0001 / PC_INSTALLATION.md estiverem ausentes, vazias ou adulteradas.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    for token in REQUIRED_CONTRACT_META_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente no contrato: {token}")

    # 12 Travas de não-autorização (AL-L01..AL-L12)
    try:
        lock_rows = _extract_marked_table_rows(content, "AL-LOCKS")
    except ValueError as exc:
        errors.append(str(exc))
        lock_rows = []
    lock_ids = [row[0].strip("`") for row in lock_rows]
    lock_values = [row[1].strip("`") for row in lock_rows if len(row) > 1]
    if lock_ids != list(REQUIRED_LOCK_IDS):
        errors.append(f"IDs de travas esperados {list(REQUIRED_LOCK_IDS)}, encontrados {lock_ids}")
    if lock_values != list(REQUIRED_NON_AUTH_LOCKS):
        errors.append(
            f"travas de não-autorização esperadas {list(REQUIRED_NON_AUTH_LOCKS)}, "
            f"encontradas {lock_values}"
        )
    for lock in REQUIRED_NON_AUTH_LOCKS:
        if lock not in content:
            errors.append(f"trava literal obrigatória ausente no contrato: {lock}")

    # 10 Planos arquiteturais (P1..P10)
    try:
        plane_rows = _extract_marked_table_rows(content, "AL-PLANES")
    except ValueError as exc:
        errors.append(str(exc))
        plane_rows = []
    plane_ids = [row[0].strip("`") for row in plane_rows]
    if plane_ids != list(REQUIRED_PLANES):
        errors.append(f"planos esperados {list(REQUIRED_PLANES)}, encontrados {plane_ids}")

    # 10 Subsistemas (AL-SUB-01..AL-SUB-10)
    try:
        subsystem_rows = _extract_marked_table_rows(content, "AL-SUBSYSTEMS")
    except ValueError as exc:
        errors.append(str(exc))
        subsystem_rows = []
    subsystem_ids = [row[0].strip("`") for row in subsystem_rows]
    if subsystem_ids != list(REQUIRED_SUBSYSTEMS):
        errors.append(
            f"subsistemas esperados {list(REQUIRED_SUBSYSTEMS)}, encontrados {subsystem_ids}"
        )

    # 5 Variantes (DESKTOP, SERVER, WSL, EDGE, ARKHE-RECOVERY)
    try:
        variant_rows = _extract_marked_table_rows(content, "AL-VARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        variant_rows = []
    variant_ids = [row[0].strip("`") for row in variant_rows]
    if variant_ids != list(REQUIRED_VARIANTS):
        errors.append(f"variantes esperadas {list(REQUIRED_VARIANTS)}, encontradas {variant_ids}")

    # 12 Invariantes (AL-I01..AL-I12)
    try:
        inv_rows = _extract_marked_table_rows(content, "AL-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        errors.append(f"invariantes esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}")

    # 14 Ameaças (AL-T01..AL-T14)
    try:
        threat_rows = _extract_marked_table_rows(content, "AL-THREATS")
    except ValueError as exc:
        errors.append(str(exc))
        threat_rows = []
    threat_ids = [row[0].strip("`") for row in threat_rows]
    if threat_ids != list(REQUIRED_THREATS):
        errors.append(f"ameaças esperadas {list(REQUIRED_THREATS)}, encontradas {threat_ids}")

    # 10 Bloqueios (AL-B01..AL-B10), todos BLOCKED
    try:
        blocker_rows = _extract_marked_table_rows(content, "AL-BLOCKERS")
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

    # Separação estrita da baseline WSL Ubuntu 24.04.5 LTS (NXocXGO8Ww4)
    for token in REQUIRED_WSL_SEPARATION_TOKENS:
        if token not in content:
            errors.append(
                f"marcador obrigatório de separação da baseline WSL (NXocXGO8Ww4) ausente: {token}"
            )
    if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
        errors.append("declaração explícita de que WSL2 não é sandbox adversarial ausente")

    # Proibição de alegações prematuras
    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada no contrato: {forbidden}")

    # Proibição de arquivo .config na raiz do repositório
    if (repo_root / ".config").exists():
        errors.append("arquivo .config não autorizado detectado na raiz do repositório")

    # Reconciliação 1: nota de superação no topo de docs/rfcs/RFC-0001-ArkheOS-Distro.md
    rfc_path = repo_root / RFC_0001_REL_PATH
    if not rfc_path.is_file():
        errors.append(f"documento histórico ausente: {RFC_0001_REL_PATH.as_posix()}")
    else:
        rfc_content = rfc_path.read_text(encoding="utf-8")
        rfc_top = "\n".join(rfc_content.splitlines()[:25])
        for token in RFC_0001_REQUIRED_SUPERSESSION_TOKENS:
            if token not in rfc_top:
                errors.append(
                    f"aviso de superação no topo de {RFC_0001_REL_PATH.as_posix()} "
                    f"deve conter: {token}"
                )

    # Reconciliação 2: correção epistêmica na seção 3 de docs/PC_INSTALLATION.md
    pc_path = repo_root / PC_INSTALL_REL_PATH
    if not pc_path.is_file():
        errors.append(f"guia de instalação ausente: {PC_INSTALL_REL_PATH.as_posix()}")
    else:
        pc_content = pc_path.read_text(encoding="utf-8")
        try:
            section3 = _extract_pc_installation_section_3(pc_content)
        except ValueError as exc:
            errors.append(str(exc))
            section3 = ""
        if section3:
            for token in PC_INSTALL_REQUIRED_SECTION3_TOKENS:
                if token not in section3:
                    errors.append(
                        f"correção epistêmica na seção 3 de {PC_INSTALL_REL_PATH.as_posix()} "
                        f"deve conter: {token}"
                    )
            for forbidden in PC_INSTALL_FORBIDDEN_SECTION3_CLAIMS:
                if forbidden in section3:
                    errors.append(
                        f"alegação imprecisa de ISO bootável ainda presente na seção 3 de "
                        f"{PC_INSTALL_REL_PATH.as_posix()}: {forbidden}"
                    )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1:\n - {joined}"
        )


def _clone_workspace_docs_to_tmp(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada do contrato e dos documentos reconciliados em tmp_path."""
    paths: list[Path] = []
    for rel in (CONTRACT_REL_PATH, RFC_0001_REL_PATH, PC_INSTALL_REL_PATH):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
        paths.append(target)
    return paths[0], paths[1], paths[2]


def test_arkhe_linux_distribution_architecture_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato ou reconciliações faltarem."""
    validate_arkhe_linux_distribution_architecture_contract(REPO_ROOT)


def test_fails_closed_when_contract_deleted(tmp_path: Path) -> None:
    """Remoção do contrato normativo deve falhar imediatamente em modo fail-closed."""
    contract_copy, _, _ = _clone_workspace_docs_to_tmp(tmp_path)
    contract_copy.unlink()

    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


def test_fails_closed_when_contract_empty(tmp_path: Path) -> None:
    """Contrato normativo vazio deve falhar imediatamente em modo fail-closed."""
    contract_copy, _, _ = _clone_workspace_docs_to_tmp(tmp_path)
    contract_copy.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "P1",
        "P10",
        "AL-SUB-01",
        "AL-SUB-10",
        "DESKTOP",
        "SERVER",
        "WSL",
        "EDGE",
        "ARKHE-RECOVERY",
        "AL-I01",
        "AL-I12",
        "AL-T01",
        "AL-T14",
        "AL-B01",
        "AL-B10",
        "AL-L01",
        "AL-L12",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "BUILD_PIPELINE=NOT_IMPLEMENTED",
        "BOOTABLE_ISO=NOT_IMPLEMENTED",
        "Ubuntu 24.04.5 LTS",
        "NXocXGO8Ww4",
        "ARKHE-WIN11-WSL2-E1-001",
    ],
)
def test_fails_closed_when_critical_contract_token_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Adulteração ou remoção de qualquer plano, subsistema, variante, invariante, ameaça, bloqueio ou trava deve falhar."""
    contract_copy, _, _ = _clone_workspace_docs_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


def test_fails_closed_when_blocker_status_changed_from_blocked(tmp_path: Path) -> None:
    """Alterar status de AL-B04 de BLOCKED para RESOLVED deve falhar fechado."""
    contract_copy, _, _ = _clone_workspace_docs_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-B04`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`RESOLVED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-B04"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_PREMATURE_CLAIMS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Alegação prematura de implementação, build, ISO bootável ou freeze deve falhar fechado."""
    contract_copy, _, _ = _clone_workspace_docs_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


def test_fails_closed_when_rfc0001_supersession_notice_removed(tmp_path: Path) -> None:
    """Remoção do aviso de superação no topo de RFC-0001 deve falhar fechado."""
    _, rfc_copy, _ = _clone_workspace_docs_to_tmp(tmp_path)
    original = rfc_copy.read_text(encoding="utf-8")
    tampered = original.replace("SUPERSEDED", "DRAFT")
    rfc_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="aviso de superação no topo"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


def test_fails_closed_when_pc_installation_epistemic_correction_removed(tmp_path: Path) -> None:
    """Remoção da correção epistêmica na seção 3 de PC_INSTALLATION.md deve falhar fechado."""
    _, _, pc_copy = _clone_workspace_docs_to_tmp(tmp_path)
    original = pc_copy.read_text(encoding="utf-8")
    tampered = original.replace("BUILD_PIPELINE=NOT_IMPLEMENTED", "REMOVED")
    pc_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="correção epistêmica na seção 3"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


def test_fails_closed_when_dot_config_present_at_repo_root(tmp_path: Path) -> None:
    """Presença de arquivo .config na raiz do repositório deve falhar fechado."""
    _clone_workspace_docs_to_tmp(tmp_path)
    (tmp_path / ".config").write_text("CONFIG_FOO=y\n", encoding="utf-8")

    with pytest.raises(ValueError, match=r"\.config não autorizado"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)
