"""Suíte consumidora fail-closed para ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.

Valida a especificação arquitetural normativa da distribuição Arkhe Linux em
`docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` e as notas de
reconciliação em `docs/rfcs/RFC-0001-ArkheOS-Distro.md` e `docs/PC_INSTALLATION.md`.
Falha imediatamente em modo fail-closed se qualquer artefato for removido, esvaziado
ou adulterado — cobrindo classificação normativa, princípios constitucionais,
independência operacional da AGI, base tecnológica proposta, 5 variantes oficiais
(`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) + fronteira Android,
10 planos arquiteturais (`P1–P10`), 10 subsistemas (`AL-SUB-01..AL-SUB-10`) + caminho
obrigatório de autorização e efeito, 12 invariantes (`AL-I01..AL-I12`), 14 vetores do
modelo de ameaças (`AL-T01..AL-T14`), política de construção reproduzível, fases
`F0–F6`, próximo documento recomendado (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`),
10 bloqueios (`AL-B01..AL-B10`), travas obrigatórias de não-autorização
(`AL-L01..AL-L12` e travas de rascunho arquitetural), separação da baseline WSL
`Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`) e reconciliação de `RFC-0001` e
`PC_INSTALLATION.md`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md")
BASELINE_STATUS_REL_PATH = Path("docs/contracts/arkhe-linux-baseline-status-v0.1.json")
RFC_0001_REL_PATH = Path("docs/rfcs/RFC-0001-ArkheOS-Distro.md")
PC_INSTALL_REL_PATH = Path("docs/PC_INSTALLATION.md")
HARDWARE_BOOT_MATRIX_JSON_NAME = "arkhe-linux-hardware-boot-matrix-v0.1.json"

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

REQUIRED_VARIANT_CODES: tuple[str, ...] = (
    "DESKTOP",
    "SERVER",
    "WSL",
    "EDGE",
    "ARKHE-RECOVERY",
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

REQUIRED_EDGE_USE_CASE_IDS: tuple[str, ...] = (
    "AL-EDGE-UC01",
    "AL-EDGE-UC02",
    "AL-EDGE-UC03",
    "AL-EDGE-UC04",
)

REQUIRED_EDGE_USE_CASES: tuple[str, ...] = (
    "Wi-Fi home automation",
    "IoT weather station",
    "Smart energy monitoring",
    "Real-time industrial monitoring",
)

REQUIRED_EDGE_TELEMETRY_AXIOM = "telemetria ≠ autoridade"

REQUIRED_CHILD_CONTRACTS: tuple[tuple[str, str], ...] = (
    (
        "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
        "docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md",
    ),
    (
        "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1",
        "docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md",
    ),
    (
        "ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1",
        "docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md",
    ),
    (
        "ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1",
        "docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md",
    ),
)

RIM_CONTRACT_ID = "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1"
RIM_CONTRACT_REL_PATH = "docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md"
REQUIRED_CROSSWALK_SECTION_HEADING = "Crosswalk de Planos e Invariantes F0"
REQUIRED_CROSSWALK_PLANES: tuple[str, ...] = ("P7", "P8", "P9")
REQUIRED_ORPHAN_INVARIANTS: tuple[str, ...] = ("AL-I13", "AL-I14")
REQUIRED_CROSSWALK_INVARIANTS: tuple[str, ...] = (
    *(f"AL-I{i:02d}" for i in range(1, 13)),
    *REQUIRED_ORPHAN_INVARIANTS,
)

REQUIRED_PLANE_IDS: tuple[str, ...] = tuple(f"P{i}" for i in range(1, 11))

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

REQUIRED_SUBSYSTEM_IDS: tuple[str, ...] = tuple(f"AL-SUB-{i:02d}" for i in range(1, 11))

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
    "REPRODUCIBLE_BUILD=VERIFIED",
    "SBOM=GENERATED",
    "BOOT_CHAIN=IMPLEMENTED",
    "ARKHE_GOVERNANCE=IMPLEMENTED",
    "AGI_RUNTIME=INTEGRATED",
    "BUILD_PIPELINE=IMPLEMENTED",
    "BOOTABLE_ISO=IMPLEMENTED",
    "IMAGE_BUILD=AUTHORIZED",
    "KERNEL_CONFIG=GENERATED",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "SECURITY_HOMOLOGATION=ESTABLISHED",
    "PRODUCTION_RELEASE=AUTHORIZED",
    "KERNEL_BASELINE=FROZEN",
    "BASE_DISTRIBUTION=FROZEN",
    "ARCHITECTURE=FROZEN",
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


def validate_arkhe_linux_distribution_architecture_text(content: str) -> None:
    """Valida o conteúdo textual de ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1 em modo fail-closed.

    Lança ValueError detalhado se qualquer cláusula normativa, variante, plano, subsistema,
    invariante, vetor de ameaça, fase, bloqueio ou trava obrigatória estiver ausente, ou se
    qualquer alegação prematura de implementação/freeze/homologação estiver presente.
    """
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    for token in REQUIRED_CONTRACT_META_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente no contrato: {token}")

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

    for lock in REQUIRED_NON_AUTHORIZATION_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de não-autorização ausente: {lock}")

    # 10 Planos arquiteturais (P1..P10)
    try:
        plane_rows = _extract_marked_table_rows(content, "AL-PLANES")
    except ValueError as exc:
        errors.append(str(exc))
        plane_rows = []
    plane_ids = [row[0].strip("`") for row in plane_rows]
    if plane_ids != list(REQUIRED_PLANE_IDS):
        errors.append(f"planos esperados {list(REQUIRED_PLANE_IDS)}, encontrados {plane_ids}")

    for plane_id, plane_name in REQUIRED_PLANES:
        if not re.search(
            rf"\|\s*`{re.escape(plane_id)}`\s*\|\s*`{re.escape(plane_name)}`\s*\|",
            content,
        ):
            errors.append(f"plano arquitetural obrigatório ausente na tabela: {plane_name}")

    # 10 Subsistemas (AL-SUB-01..AL-SUB-10 + nomes canônicos)
    try:
        subsystem_rows = _extract_marked_table_rows(content, "AL-SUBSYSTEMS")
    except ValueError as exc:
        errors.append(str(exc))
        subsystem_rows = []
    subsystem_ids = [row[0].strip("`") for row in subsystem_rows]
    if subsystem_ids != list(REQUIRED_SUBSYSTEM_IDS):
        errors.append(
            f"subsistemas esperados {list(REQUIRED_SUBSYSTEM_IDS)}, encontrados {subsystem_ids}"
        )

    for subsystem in REQUIRED_SUBSYSTEMS:
        if not re.search(rf"\|\s*\d+\s*\|\s*`{re.escape(subsystem)}`\s*\|", content):
            errors.append(f"subsistema obrigatório ausente na tabela: {subsystem}")

    if MANDATORY_EXECUTION_PATH not in content:
        errors.append(
            f"caminho obrigatório de autorização e efeito ausente: {MANDATORY_EXECUTION_PATH}"
        )

    # 5 Variantes (DESKTOP, SERVER, WSL, EDGE, ARKHE-RECOVERY) + fronteira Android
    try:
        variant_rows = _extract_marked_table_rows(content, "AL-VARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        variant_rows = []
    variant_codes = [row[0].strip("`") for row in variant_rows]
    if variant_codes != list(REQUIRED_VARIANT_CODES):
        errors.append(
            f"variantes esperadas {list(REQUIRED_VARIANT_CODES)}, encontradas {variant_codes}"
        )

    for variant in REQUIRED_VARIANTS:
        if f"| `{variant}` |" not in content:
            errors.append(f"variante oficial obrigatória ausente na tabela: {variant}")

    for token in REQUIRED_ANDROID_BOUNDARY_TOKENS:
        if token not in content:
            errors.append(f"fronteira explícita do projeto Android ausente: {token}")

    # 4 Casos de uso IoT/Edge (ARKHE-LINUX EDGE) e regra telemetria != autoridade
    try:
        edge_rows = _extract_marked_table_rows(content, "AL-EDGE-USE-CASES")
    except ValueError as exc:
        errors.append(str(exc))
        edge_rows = []
    edge_ids = [row[0].strip("`") for row in edge_rows]
    if edge_ids != list(REQUIRED_EDGE_USE_CASE_IDS):
        errors.append(
            f"casos de uso IoT/Edge esperados {list(REQUIRED_EDGE_USE_CASE_IDS)}, "
            f"encontrados {edge_ids}"
        )
    edge_table_text = "\n".join(" | ".join(row) for row in edge_rows)
    for use_case in REQUIRED_EDGE_USE_CASES:
        if use_case not in edge_table_text:
            errors.append(
                f"caso de uso IoT/Edge obrigatório ausente em AL-EDGE-USE-CASES: {use_case}"
            )
    if REQUIRED_EDGE_TELEMETRY_AXIOM not in edge_table_text:
        errors.append(
            f"regra constitucional obrigatória ausente em AL-EDGE-USE-CASES: "
            f"{REQUIRED_EDGE_TELEMETRY_AXIOM}"
        )

    # Índice normativo dos contratos filhos (Boot + RIM + 5 DNS + Governança/MAC + Empacotamento)
    try:
        child_rows = _extract_marked_table_rows(content, "AL-CHILD-CONTRACTS")
    except ValueError as exc:
        errors.append(str(exc))
        child_rows = []
    child_pairs = [(row[1].strip("`"), row[2].strip("`")) for row in child_rows if len(row) >= 3]
    if child_pairs != list(REQUIRED_CHILD_CONTRACTS):
        errors.append(
            f"índice de contratos filhos esperado {list(REQUIRED_CHILD_CONTRACTS)}, "
            f"encontrado {child_pairs}"
        )

    # Crosswalk normativo de planos (P7/P8/P9) e invariantes F0 (AL-I01..AL-I12 + AL-I13/AL-I14)
    if REQUIRED_CROSSWALK_SECTION_HEADING not in content:
        errors.append(
            f"seção obrigatória de crosswalk ausente no contrato: "
            f"{REQUIRED_CROSSWALK_SECTION_HEADING}"
        )

    try:
        plane_cw_rows = _extract_marked_table_rows(content, "AL-PLANE-CROSSWALK")
    except ValueError as exc:
        errors.append(str(exc))
        plane_cw_rows = []
    plane_cw_ids = [row[0].strip("`") for row in plane_cw_rows]
    if plane_cw_ids != list(REQUIRED_CROSSWALK_PLANES):
        errors.append(
            f"crosswalk de planos esperado {list(REQUIRED_CROSSWALK_PLANES)}, "
            f"encontrado {plane_cw_ids}"
        )
    plane_cw_text = "\n".join(" | ".join(row) for row in plane_cw_rows)
    for token in ("P8 AGI.go", "P7_ARKHE_TRUST_LAYER", "P8_AGI_GO_RUNTIME"):
        if token not in plane_cw_text:
            errors.append(f"referência obrigatória ausente em AL-PLANE-CROSSWALK: {token}")

    try:
        inv_cw_rows = _extract_marked_table_rows(content, "AL-INVARIANT-CROSSWALK")
    except ValueError as exc:
        errors.append(str(exc))
        inv_cw_rows = []
    inv_cw_ids = [row[0].strip("`") for row in inv_cw_rows]
    if inv_cw_ids != list(REQUIRED_CROSSWALK_INVARIANTS):
        errors.append(
            f"crosswalk de invariantes esperado {list(REQUIRED_CROSSWALK_INVARIANTS)}, "
            f"encontrado {inv_cw_ids}"
        )
    inv_cw_by_id = {row[0].strip("`"): row for row in inv_cw_rows if len(row) >= 5}
    for orphan_id in REQUIRED_ORPHAN_INVARIANTS:
        row = inv_cw_by_id.get(orphan_id)
        if row is None or "ORPHAN_MAPPED_DEFERRED_RENUMBERING" not in row[-1]:
            errors.append(
                f"invariante órfão {orphan_id} deve estar mapeado com status "
                f"ORPHAN_MAPPED_DEFERRED_RENUMBERING em AL-INVARIANT-CROSSWALK"
            )

    # 12 Invariantes (AL-I01..AL-I12)
    try:
        inv_rows = _extract_marked_table_rows(content, "AL-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        errors.append(f"invariantes esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}")

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante normativo obrigatório ausente na tabela: {inv_id}")

    # 14 Ameaças (AL-T01..AL-T14)
    try:
        threat_rows = _extract_marked_table_rows(content, "AL-THREATS")
    except ValueError as exc:
        errors.append(str(exc))
        threat_rows = []
    threat_ids = [row[0].strip("`") for row in threat_rows]
    if threat_ids != list(REQUIRED_THREAT_VECTORS):
        errors.append(
            f"ameaças esperadas {list(REQUIRED_THREAT_VECTORS)}, encontradas {threat_ids}"
        )

    for threat_id in REQUIRED_THREAT_VECTORS:
        if f"| `{threat_id}` |" not in content:
            errors.append(f"vetor obrigatório do modelo de ameaças ausente na tabela: {threat_id}")

    # Fases F0..F6 e próximo documento recomendado
    for phase_id in REQUIRED_PHASES:
        if f"| `{phase_id}` |" not in content:
            errors.append(f"fase obrigatória ausente na tabela F0-F6: {phase_id}")

    if REQUIRED_NEXT_DOCUMENT not in content:
        errors.append(
            f"referência ao próximo documento recomendado ausente: {REQUIRED_NEXT_DOCUMENT}"
        )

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

    for blocker_id in REQUIRED_BLOCKERS:
        if f"| `{blocker_id}` |" not in content:
            errors.append(f"bloqueio explícito obrigatório ausente na tabela: {blocker_id}")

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

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1:\n - {joined}"
        )


def validate_arkhe_linux_distribution_architecture_contract(repo_root: Path) -> None:
    """Valida ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1 e reconciliações em modo fail-closed.

    Lança ValueError detalhado se o contrato normativo ou as notas de reconciliação em
    RFC-0001 / PC_INSTALLATION.md estiverem ausentes, vazias ou adulteradas.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    validate_arkhe_linux_distribution_architecture_text(content)

    errors: list[str] = []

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


def validate_arkhe_linux_baseline_status_manifest(repo_root: Path) -> None:
    """Valida em modo fail-closed o manifesto docs/contracts/arkhe-linux-baseline-status-v0.1.json."""
    manifest_path = repo_root / BASELINE_STATUS_REL_PATH
    if not manifest_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: manifesto baseline-status ausente: {BASELINE_STATUS_REL_PATH.as_posix()}"
        )

    raw_text = manifest_path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: JSON inválido em {BASELINE_STATUS_REL_PATH.as_posix()}: {exc}"
        ) from exc

    errors: list[str] = []

    if data.get("contract_id") != "ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1":
        errors.append(f"contract_id divergente no manifesto: {data.get('contract_id')!r}")

    base_distro = data.get("base_distribution")
    if not isinstance(base_distro, dict):
        errors.append("bloco base_distribution ausente ou inválido no manifesto")
    else:
        if base_distro.get("proposed") != "Ubuntu 26.04 LTS":
            errors.append(
                f"base_distribution.proposed deve ser 'Ubuntu 26.04 LTS', "
                f"encontrado {base_distro.get('proposed')!r}"
            )
        if base_distro.get("status") != "PROPOSED":
            errors.append(
                f"base_distribution.status deve ser 'PROPOSED', "
                f"encontrado {base_distro.get('status')!r}"
            )

    lock_states = data.get("lock_states")
    if not isinstance(lock_states, dict):
        errors.append("bloco lock_states ausente ou inválido no manifesto")
    else:
        if "BASE_DISTRO_SELECTION" in lock_states:
            errors.append("chave obsoleta BASE_DISTRO_SELECTION não pode permanecer em lock_states")
        required_locks = {
            "BASE_DISTRIBUTION": "PROPOSED",
            "IMPLEMENTATION": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
            "BUILD_PIPELINE": "NOT_IMPLEMENTED",
            "BOOTABLE_ISO": "NOT_IMPLEMENTED",
            "IMAGE_BUILD": "NOT_AUTHORIZED",
        }
        for key, expected in required_locks.items():
            if lock_states.get(key) != expected:
                errors.append(
                    f"lock_states[{key!r}] deve ser {expected!r}, encontrado {lock_states.get(key)!r}"
                )

    variants = data.get("variants")
    if not isinstance(variants, list):
        errors.append("lista variants ausente ou inválida no manifesto")
    else:
        codes = [item.get("code") for item in variants if isinstance(item, dict)]
        names = [item.get("name") for item in variants if isinstance(item, dict)]
        if tuple(codes) != REQUIRED_VARIANT_CODES:
            errors.append(
                f"variantes no manifesto devem ter códigos {list(REQUIRED_VARIANT_CODES)}, "
                f"encontrados {codes}"
            )
        if tuple(names) != REQUIRED_VARIANTS:
            errors.append(
                f"variantes no manifesto devem ter nomes {list(REQUIRED_VARIANTS)}, "
                f"encontrados {names}"
            )
        if any(
            isinstance(item, dict) and str(item.get("id", "")).startswith("AL-VAR-")
            for item in variants
        ):
            errors.append("variantes obsoletas AL-VAR-01..05 não podem permanecer no manifesto")

    inv_ids = [item.get("id") for item in data.get("invariants", []) if isinstance(item, dict)]
    if tuple(inv_ids) != REQUIRED_INVARIANTS:
        errors.append(
            f"invariantes no manifesto esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}"
        )

    blockers = data.get("blockers", [])
    blocker_ids = [item.get("id") for item in blockers if isinstance(item, dict)]
    if tuple(blocker_ids) != REQUIRED_BLOCKERS:
        errors.append(
            f"bloqueios no manifesto esperados {list(REQUIRED_BLOCKERS)}, encontrados {blocker_ids}"
        )
    for item in blockers:
        if isinstance(item, dict) and item.get("status") != "BLOCKED":
            errors.append(
                f"bloqueio {item.get('id')} no manifesto deve permanecer BLOCKED, "
                f"encontrado {item.get('status')!r}"
            )

    conflicts = data.get("baseline_audit_conflicts")
    if not isinstance(conflicts, list):
        errors.append("baseline_audit_conflicts ausente ou inválido no manifesto")
    else:
        conflict_map = {
            item.get("id"): item.get("status") for item in conflicts if isinstance(item, dict)
        }
        for audit_id in ("AL-AUDIT-01", "AL-AUDIT-02"):
            if conflict_map.get(audit_id) != "RECONCILED":
                errors.append(
                    f"{audit_id} deve estar RECONCILED no manifesto, "
                    f"encontrado {conflict_map.get(audit_id)!r}"
                )

    if "OPEN_DEFERRED_TO_PR2" in raw_text:
        errors.append("marcador obsoleto OPEN_DEFERRED_TO_PR2 ainda presente no manifesto")

    crosswalk = data.get("f0_taxonomy_crosswalk")
    if not isinstance(crosswalk, dict):
        errors.append("bloco f0_taxonomy_crosswalk ausente ou inválido no manifesto")
    else:
        if crosswalk.get("child_contracts_renumbered") is not False:
            errors.append(
                "f0_taxonomy_crosswalk.child_contracts_renumbered deve ser false nesta etapa"
            )
        rim_entry = crosswalk.get("rim_indexed_in_child_contracts")
        if not isinstance(rim_entry, dict) or (
            rim_entry.get("contract_id") != RIM_CONTRACT_ID
            or rim_entry.get("path") != RIM_CONTRACT_REL_PATH
        ):
            errors.append(
                f"f0_taxonomy_crosswalk.rim_indexed_in_child_contracts deve referenciar "
                f"{RIM_CONTRACT_ID} ({RIM_CONTRACT_REL_PATH})"
            )

        cw_planes = crosswalk.get("planes")
        if not isinstance(cw_planes, list):
            errors.append("f0_taxonomy_crosswalk.planes ausente ou inválido no manifesto")
        else:
            cw_plane_ids = [
                item.get("canonical_plane") for item in cw_planes if isinstance(item, dict)
            ]
            if tuple(cw_plane_ids) != REQUIRED_CROSSWALK_PLANES:
                errors.append(
                    f"f0_taxonomy_crosswalk.planes esperados {list(REQUIRED_CROSSWALK_PLANES)}, "
                    f"encontrados {cw_plane_ids}"
                )

        cw_invs = crosswalk.get("invariants")
        if not isinstance(cw_invs, list):
            errors.append("f0_taxonomy_crosswalk.invariants ausente ou inválido no manifesto")
        else:
            cw_inv_ids = [item.get("id") for item in cw_invs if isinstance(item, dict)]
            if tuple(cw_inv_ids) != REQUIRED_CROSSWALK_INVARIANTS:
                errors.append(
                    f"f0_taxonomy_crosswalk.invariants esperados "
                    f"{list(REQUIRED_CROSSWALK_INVARIANTS)}, encontrados {cw_inv_ids}"
                )
            cw_inv_map = {item.get("id"): item for item in cw_invs if isinstance(item, dict)}
            for orphan_id in REQUIRED_ORPHAN_INVARIANTS:
                entry = cw_inv_map.get(orphan_id)
                if not isinstance(entry, dict) or entry.get("orphan_in_root") is not True:
                    errors.append(
                        f"f0_taxonomy_crosswalk.invariants[{orphan_id!r}] deve marcar "
                        f"orphan_in_root=true"
                    )
                elif not entry.get("root_equivalents"):
                    errors.append(
                        f"f0_taxonomy_crosswalk.invariants[{orphan_id!r}] deve declarar "
                        f"root_equivalents não vazio"
                    )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de {BASELINE_STATUS_REL_PATH.as_posix()}:\n - {joined}"
        )


def validate_all_arkhe_linux_json_manifests_fail_closed(repo_root: Path) -> None:
    """Garante que nenhum docs/contracts/arkhe-linux-*.json fique órfão ou divirja das 5 variantes."""
    contracts_dir = repo_root / "docs/contracts"
    tests_dir = repo_root / "tests"
    json_files = sorted(contracts_dir.glob("arkhe-linux-*.json"))
    if not json_files:
        raise ValueError(
            "FAIL_CLOSED: nenhum manifesto docs/contracts/arkhe-linux-*.json encontrado"
        )

    test_files = sorted(tests_dir.glob("test_arkhe_linux_*.py"))
    test_corpus = {
        path.name: path.read_text(encoding="utf-8") for path in test_files if path.is_file()
    }

    errors: list[str] = []
    for json_path in json_files:
        filename = json_path.name
        referenced = any(filename in body for body in test_corpus.values())
        if not referenced:
            errors.append(
                f"JSON órfão sem teste consumidor em tests/test_arkhe_linux_*.py: "
                f"docs/contracts/{filename}"
            )

        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"JSON inválido em docs/contracts/{filename}: {exc}")
            continue

        if isinstance(payload, dict) and isinstance(payload.get("variants"), list):
            if filename == HARDWARE_BOOT_MATRIX_JSON_NAME:
                # Matriz de perfis de hardware validada por test_arkhe_linux_boot_integrity_contract.py;
                # exige preservação do modo de recuperação oficial ARKHE-RECOVERY.
                recovery_mode = payload.get("arkhe_recovery_contract", {})
                if recovery_mode.get("mode_id") != "ARKHE-RECOVERY":
                    errors.append(
                        f"{filename} deve preservar arkhe_recovery_contract.mode_id='ARKHE-RECOVERY'"
                    )
            else:
                extracted_codes = [
                    item.get("code") or item.get("variant_id") or item.get("id")
                    for item in payload["variants"]
                    if isinstance(item, dict)
                ]
                if tuple(extracted_codes) != REQUIRED_VARIANT_CODES:
                    errors.append(
                        f"docs/contracts/{filename} diverge das 5 variantes oficiais "
                        f"{list(REQUIRED_VARIANT_CODES)}: encontrado {extracted_codes}"
                    )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de integridade em docs/contracts/arkhe-linux-*.json:\n - {joined}"
        )


def validate_arkhe_linux_child_contracts_exist(repo_root: Path) -> None:
    """Confirma que todos os contratos filhos indexados em AL-CHILD-CONTRACTS existem no disco."""
    missing = [
        rel_path for _, rel_path in REQUIRED_CHILD_CONTRACTS if not (repo_root / rel_path).is_file()
    ]
    if missing:
        joined = "\n - ".join(missing)
        raise ValueError(
            f"FAIL_CLOSED: contratos filhos indexados ausentes no repositório:\n - {joined}"
        )


def _read_contract_text() -> str:
    return (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")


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
    """Teste consumidor principal: falha se o contrato, reconciliações, filhos ou JSONs falharem."""
    validate_arkhe_linux_distribution_architecture_contract(REPO_ROOT)
    validate_arkhe_linux_baseline_status_manifest(REPO_ROOT)
    validate_all_arkhe_linux_json_manifests_fail_closed(REPO_ROOT)
    validate_arkhe_linux_child_contracts_exist(REPO_ROOT)


def test_child_contracts_and_crosswalk() -> None:
    """Teste consumidor do crosswalk taxonômico F0 (P7/P8/P9, AL-I01..AL-I14) e indexação do RIM."""
    content = _read_contract_text()
    assert REQUIRED_CROSSWALK_SECTION_HEADING in content

    child_rows = _extract_marked_table_rows(content, "AL-CHILD-CONTRACTS")
    child_pairs = [(row[1].strip("`"), row[2].strip("`")) for row in child_rows if len(row) >= 3]
    assert (RIM_CONTRACT_ID, RIM_CONTRACT_REL_PATH) in child_pairs
    assert (REPO_ROOT / RIM_CONTRACT_REL_PATH).is_file()

    plane_cw_rows = _extract_marked_table_rows(content, "AL-PLANE-CROSSWALK")
    assert [row[0].strip("`") for row in plane_cw_rows] == list(REQUIRED_CROSSWALK_PLANES)

    inv_cw_rows = _extract_marked_table_rows(content, "AL-INVARIANT-CROSSWALK")
    assert [row[0].strip("`") for row in inv_cw_rows] == list(REQUIRED_CROSSWALK_INVARIANTS)

    manifest = json.loads((REPO_ROOT / BASELINE_STATUS_REL_PATH).read_text(encoding="utf-8"))
    crosswalk = manifest["f0_taxonomy_crosswalk"]
    assert crosswalk["child_contracts_renumbered"] is False
    assert crosswalk["rim_indexed_in_child_contracts"]["contract_id"] == RIM_CONTRACT_ID
    assert crosswalk["rim_indexed_in_child_contracts"]["path"] == RIM_CONTRACT_REL_PATH
    assert [p["canonical_plane"] for p in crosswalk["planes"]] == list(REQUIRED_CROSSWALK_PLANES)
    assert [i["id"] for i in crosswalk["invariants"]] == list(REQUIRED_CROSSWALK_INVARIANTS)

    validate_arkhe_linux_distribution_architecture_text(content)
    validate_arkhe_linux_baseline_status_manifest(REPO_ROOT)
    validate_arkhe_linux_child_contracts_exist(REPO_ROOT)


def test_fails_closed_when_contract_document_is_missing(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_distribution_architecture_contract(tmp_path)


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


@pytest.mark.parametrize("premature_claim", FORBIDDEN_PREMATURE_CLAIMS)
def test_fails_closed_on_premature_implementation_or_freeze_claims(
    premature_claim: str,
) -> None:
    """Injetar qualquer alegação prematura de implementação/freeze/SBOM/homologação deve falhar."""
    tampered = f"{_read_contract_text()}\n- {premature_claim}\n"
    with pytest.raises(ValueError, match=re.escape(premature_claim)):
        validate_arkhe_linux_distribution_architecture_text(tampered)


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


@pytest.mark.parametrize(
    "edge_token",
    [
        *REQUIRED_EDGE_USE_CASES,
        REQUIRED_EDGE_TELEMETRY_AXIOM,
    ],
)
def test_fails_closed_when_edge_use_case_or_telemetry_axiom_removed(edge_token: str) -> None:
    """Remover qualquer um dos 4 casos de uso IoT/Edge ou telemetria != autoridade deve falhar."""
    tampered = _read_contract_text().replace(edge_token, "REMOVED_EDGE_ITEM")
    with pytest.raises(ValueError, match="AL-EDGE-USE-CASES"):
        validate_arkhe_linux_distribution_architecture_text(tampered)


@pytest.mark.parametrize(("contract_id", "_rel_path"), REQUIRED_CHILD_CONTRACTS)
def test_fails_closed_when_child_contract_removed_from_index(
    contract_id: str,
    _rel_path: str,
) -> None:
    """Remover qualquer contrato filho (Boot + 5 DNS + Governança/MAC + Empacotamento) deve falhar."""
    tampered = _read_contract_text().replace(contract_id, "REMOVED_CHILD_CONTRACT")
    with pytest.raises(ValueError, match="AL-CHILD-CONTRACTS|FAIL_CLOSED"):
        validate_arkhe_linux_distribution_architecture_text(tampered)


def test_fails_closed_when_baseline_status_json_diverges_from_official_variants(
    tmp_path: Path,
) -> None:
    """Divergência nas 5 variantes oficiais em arkhe-linux-baseline-status-v0.1.json deve falhar."""
    target = tmp_path / BASELINE_STATUS_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads((REPO_ROOT / BASELINE_STATUS_REL_PATH).read_text(encoding="utf-8"))
    data["variants"][0]["code"] = "AL-VAR-01"
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="variantes no manifesto devem ter códigos"):
        validate_arkhe_linux_baseline_status_manifest(tmp_path)


def test_fails_closed_when_baseline_status_json_reverts_distro_or_audit_status(
    tmp_path: Path,
) -> None:
    """Reverter BASE_DISTRIBUTION ou AL-AUDIT-01 em baseline-status JSON deve falhar fechado."""
    target = tmp_path / BASELINE_STATUS_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads((REPO_ROOT / BASELINE_STATUS_REL_PATH).read_text(encoding="utf-8"))
    data["lock_states"]["BASE_DISTRO_SELECTION"] = "NOT_SELECTED"
    data["baseline_audit_conflicts"][0]["status"] = "OPEN_DEFERRED_TO_PR2"
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="BASE_DISTRO_SELECTION"):
        validate_arkhe_linux_baseline_status_manifest(tmp_path)


def test_fails_closed_when_any_arkhe_linux_json_is_orphaned(tmp_path: Path) -> None:
    """Qualquer JSON em docs/contracts/arkhe-linux-*.json sem teste consumidor deve falhar."""
    contracts_dir = tmp_path / "docs/contracts"
    tests_dir = tmp_path / "tests"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    tests_dir.mkdir(parents=True, exist_ok=True)

    (contracts_dir / "arkhe-linux-orphan-v0.1.json").write_text("{}", encoding="utf-8")
    (tests_dir / "test_arkhe_linux_dummy.py").write_text("# sem referência\n", encoding="utf-8")

    with pytest.raises(ValueError, match="JSON órfão"):
        validate_all_arkhe_linux_json_manifests_fail_closed(tmp_path)


def test_fails_closed_when_arkhe_linux_json_diverges_from_official_variants(
    tmp_path: Path,
) -> None:
    """Qualquer docs/contracts/arkhe-linux-*.json com variantes fora das 5 oficiais deve falhar."""
    contracts_dir = tmp_path / "docs/contracts"
    tests_dir = tmp_path / "tests"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    tests_dir.mkdir(parents=True, exist_ok=True)

    divergent_name = "arkhe-linux-divergent-v0.1.json"
    (contracts_dir / divergent_name).write_text(
        json.dumps({"variants": [{"code": "CORE"}, {"code": "AIRGAP"}]}),
        encoding="utf-8",
    )
    (tests_dir / "test_arkhe_linux_dummy.py").write_text(
        f"# referencia {divergent_name}\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="diverge das 5 variantes oficiais"):
        validate_all_arkhe_linux_json_manifests_fail_closed(tmp_path)


@pytest.mark.parametrize(
    "crosswalk_marker",
    [
        "AL-PLANE-CROSSWALK",
        "AL-INVARIANT-CROSSWALK",
        "AL-I13",
        "AL-I14",
        "P7_ARKHE_TRUST_LAYER",
        "P8_AGI_GO_RUNTIME",
    ],
)
def test_fails_closed_when_f0_crosswalk_is_removed_from_contract(
    crosswalk_marker: str,
) -> None:
    """Remover marcadores, planos ou invariantes órfãos do crosswalk F0 deve falhar fechado."""
    tampered = _read_contract_text().replace(crosswalk_marker, "REMOVED_CROSSWALK_ITEM")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_distribution_architecture_text(tampered)


def test_fails_closed_when_f0_crosswalk_is_missing_from_baseline_json(tmp_path: Path) -> None:
    """Remover f0_taxonomy_crosswalk ou AL-I13/AL-I14 de baseline-status JSON deve falhar fechado."""
    target = tmp_path / BASELINE_STATUS_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads((REPO_ROOT / BASELINE_STATUS_REL_PATH).read_text(encoding="utf-8"))
    del data["f0_taxonomy_crosswalk"]
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="f0_taxonomy_crosswalk"):
        validate_arkhe_linux_baseline_status_manifest(tmp_path)
