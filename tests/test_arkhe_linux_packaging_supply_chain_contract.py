"""Suíte consumidora fail-closed para ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo
`docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` e falha
imediatamente se o documento estiver ausente, vazio ou adulterado — incluindo
cobertura das 5 variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`),
repositório `packages.arkhe.computer`, empacotamento `.deb` (`APT/DPKG`) sobre
`Ubuntu 26.04 LTS` (`x86_64`), política anti-downgrade, SBOM (`SPDX`/`CycloneDX`),
proveniência assinada, critérios de build reproduzível bit-a-bit, independência
estrita da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`), reserva de
`Yocto/OpenEmbedded` para `EDGE`, exclusão de pacotes `AGI.go` em `ARKHE-RECOVERY`,
bloqueios `#5`, `#8`, `#9`, `#10`, invariantes `AL-I08`/`AL-I09`/`AL-I12`, critérios
`AL-T001..AL-T012` em `NOT_RUN` e preservação integral das travas obrigatórias.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md")
COMPANION_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md")

EXPECTED_SCOPE_BOUNDARY_ROWS: tuple[tuple[str, str, str, str], ...] = (
    (
        "docs/contracts/ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md",
        "#566",
        "Bloqueio #5",
        "AL-I08",
    ),
    (
        "docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md",
        "#562",
        "Bloqueios #8–#10",
        "AL-I09",
    ),
)

GLOBAL_ACCEPT_CRITERION = (
    "ACCEPT_ARTIFACT = SignatureValid ∧ DigestMatchesIndex ∧ FreshnessValid ∧ "
    "MonotonicVersion ∧ SbomAttached ∧ ProvenanceVerified ∧ ReproducibleBitForBit ∧ "
    "VariantBoundaryValid"
)

REQUIRED_INVARIANTS: tuple[str, ...] = (
    "AL-I08",
    "AL-I09",
    "AL-I12",
    "AL-I13",
    "AL-I14",
)

REQUIRED_VARIANTS: tuple[str, ...] = (
    "DESKTOP",
    "SERVER",
    "WSL",
    "EDGE",
    "ARKHE-RECOVERY",
)

REQUIRED_BLOCKERS: tuple[str, ...] = (
    "Bloqueio #5",
    "Bloqueio #8",
    "Bloqueio #9",
    "Bloqueio #10",
)

REQUIRED_VERIFICATION_CRITERIA: tuple[str, ...] = tuple(f"AL-T{i:03d}" for i in range(1, 13))

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1",
    "rafael-arkhe/arkhe-os",
    ".deb",
    "APT/DPKG",
    "Ubuntu 26.04 LTS",
    "x86_64",
    "packages.arkhe.computer",
    "InRelease",
    "Release.gpg",
    "Valid-Until",
    "Signed-By",
    "/usr/share/keyrings/arkhe-archive-keyring.gpg",
    "SPDX",
    "CycloneDX",
    "SOURCE_DATE_EPOCH",
    "bit-a-bit",
    "Ubuntu 24.04.5 LTS",
    "NXocXGO8Ww4",
    "Yocto/OpenEmbedded",
    "AGI.go",
    "packaging/debian/control",
    "packaging/debian/rules",
    ".github/workflows/packaging.yml",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "REPRODUCIBLE_BUILD=NOT_VERIFIED",
    "SBOM=NOT_GENERATED",
    "SECURITY_HOMOLOGATION=NOT_ESTABLISHED",
    "TESTS=NOT_RUN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "BUILD_PIPELINE=IMPLEMENTED",
    "REPRODUCIBLE_BUILD=VERIFIED",
    "SBOM=GENERATED",
    "SECURITY_HOMOLOGATION=ESTABLISHED",
    "TESTS=PASSED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "política de bloqueio de downgrade vulnerável",
        r"(?i)bloqueio[^\n]*downgrade[^\n]*vulner[áa]vel",
    ),
    (
        "obrigatoriedade de SBOM SPDX ou CycloneDX",
        r"(?i)SBOM[^\n]*SPDX[^\n]*CycloneDX",
    ),
    (
        "proveniência assinada acompanhando toda release",
        r"(?i)proveni[êe]ncia assinada",
    ),
    (
        "independência estrita da baseline WSL Ubuntu 24.04.5 LTS de NXocXGO8Ww4",
        r"(?i)independ[êe]ncia estrita da baseline[^\n]*Ubuntu 24\.04\.5 LTS[^\n]*NXocXGO8Ww4",
    ),
    (
        "reserva de Yocto/OpenEmbedded para EDGE",
        r"(?i)EDGE[^\n]*Yocto/OpenEmbedded[^\n]*reservad[oa]",
    ),
    (
        "proibição de pacotes AGI.go em ARKHE-RECOVERY",
        r"(?i)ARKHE-RECOVERY[^\n]*sem pacotes[^\n]*AGI\.go",
    ),
)


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por marcadores BEGIN/END."""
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


def validate_arkhe_linux_packaging_supply_chain_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed o contrato de empacotamento e supply chain Linux."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio em {CONTRACT_REL_PATH}")

    errors: list[str] = []

    if GLOBAL_ACCEPT_CRITERION not in content:
        errors.append(f"critério global ausente: {GLOBAL_ACCEPT_CRITERION}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"token obrigatório ausente no contrato: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de status ausente: {lock}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"regra semântica obrigatória ausente: {label}")

    # Tabela de fronteira não-sobreposta (#566 vs #562) e referência cruzada
    try:
        boundary_rows = _extract_marked_table_rows(content, "AL-PKG-SCOPE-BOUNDARY")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        boundary_tuples = [
            (
                _strip_code_ticks(row[0]),
                _strip_code_ticks(row[1]),
                _strip_code_ticks(row[2]),
                _strip_code_ticks(row[3]),
            )
            for row in boundary_rows
            if len(row) >= 4
        ]
        if boundary_tuples != list(EXPECTED_SCOPE_BOUNDARY_ROWS):
            errors.append(
                "tabela AL-PKG-SCOPE-BOUNDARY divergente: "
                f"esperado {list(EXPECTED_SCOPE_BOUNDARY_ROWS)}, obtido {boundary_tuples}"
            )

    companion_path = repo_root / COMPANION_CONTRACT_REL_PATH
    if not companion_path.is_file():
        errors.append(
            f"contrato complementar #566 ausente: {COMPANION_CONTRACT_REL_PATH.as_posix()}"
        )
    else:
        companion_content = companion_path.read_text(encoding="utf-8")
        try:
            comp_rows = _extract_marked_table_rows(companion_content, "AL-PKG-SCOPE-BOUNDARY")
        except ValueError as exc:
            errors.append(f"contrato complementar #566 sem fronteira explícita: {exc}")
        else:
            comp_tuples = [
                (
                    _strip_code_ticks(row[0]),
                    _strip_code_ticks(row[1]),
                    _strip_code_ticks(row[2]),
                    _strip_code_ticks(row[3]),
                )
                for row in comp_rows
                if len(row) >= 4
            ]
            if comp_tuples != list(EXPECTED_SCOPE_BOUNDARY_ROWS):
                errors.append(
                    "referência cruzada AL-PKG-SCOPE-BOUNDARY divergente em #566: "
                    f"esperado {list(EXPECTED_SCOPE_BOUNDARY_ROWS)}, obtido {comp_tuples}"
                )

    # Tabela de invariantes normativos
    try:
        inv_rows = _extract_marked_table_rows(content, "AL-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        inv_ids = [_strip_code_ticks(row[0]) for row in inv_rows if row]
        for inv_id in REQUIRED_INVARIANTS:
            if inv_id not in inv_ids:
                errors.append(f"invariante obrigatório ausente na tabela AL-INVARIANTS: {inv_id}")

    # Tabela das 5 variantes
    try:
        variant_rows = _extract_marked_table_rows(content, "VARIANTS-MATRIX")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        variant_map = {_strip_code_ticks(row[0]): row for row in variant_rows if len(row) >= 6}
        if tuple(variant_map.keys()) != REQUIRED_VARIANTS:
            errors.append(
                f"matriz de variantes deve conter exatamente {REQUIRED_VARIANTS}, "
                f"encontrado: {tuple(variant_map.keys())}"
            )
        else:
            for deb_variant in ("DESKTOP", "SERVER"):
                row_text = " | ".join(variant_map[deb_variant])
                for required in ("Ubuntu 26.04 LTS", ".deb", "APT/DPKG", "packages.arkhe.computer"):
                    if required not in row_text:
                        errors.append(
                            f"variante {deb_variant} deve declarar '{required}' na matriz"
                        )

            wsl_text = " | ".join(variant_map["WSL"])
            for required in ("Ubuntu 24.04.5 LTS", "NXocXGO8Ww4", "26.04 LTS"):
                if required not in wsl_text:
                    errors.append(
                        f"variante WSL deve declarar independência com '{required}' na matriz"
                    )

            edge_text = " | ".join(variant_map["EDGE"])
            if "Yocto/OpenEmbedded" not in edge_text or "RESERVED" not in edge_text:
                errors.append(
                    "variante EDGE deve declarar Yocto/OpenEmbedded com status RESERVED na matriz"
                )

            recovery_text = " | ".join(variant_map["ARKHE-RECOVERY"])
            if "AGI.go" not in recovery_text or not re.search(
                r"(?i)sem pacotes[^\n]*AGI\.go", recovery_text
            ):
                errors.append(
                    "variante ARKHE-RECOVERY deve proibir explicitamente pacotes AGI.go na matriz"
                )

    # Tabela de critérios de verificação (todos obrigatoriamente NOT_RUN)
    try:
        criteria_rows = _extract_marked_table_rows(content, "VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        criteria_map = {_strip_code_ticks(row[0]): row for row in criteria_rows if len(row) >= 5}
        if tuple(criteria_map.keys()) != REQUIRED_VERIFICATION_CRITERIA:
            errors.append(
                f"critérios de verificação devem cobrir exatamente {REQUIRED_VERIFICATION_CRITERIA}, "
                f"encontrado: {tuple(criteria_map.keys())}"
            )
        for crit_id, row in criteria_map.items():
            status = _strip_code_ticks(row[4])
            if status != "NOT_RUN":
                errors.append(
                    f"critério {crit_id} deve permanecer em NOT_RUN, encontrado: {status}"
                )

    # Tabela de bloqueios (todos obrigatoriamente BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "BLOCKERS-TABLE")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        blocker_map = {_strip_code_ticks(row[0]): row for row in blocker_rows if len(row) >= 5}
        if tuple(blocker_map.keys()) != REQUIRED_BLOCKERS:
            errors.append(
                f"tabela de bloqueios deve cobrir exatamente {REQUIRED_BLOCKERS}, "
                f"encontrado: {tuple(blocker_map.keys())}"
            )
        for blocker_id, row in blocker_map.items():
            status = _strip_code_ticks(row[4])
            if status != "BLOCKED":
                errors.append(f"{blocker_id} deve permanecer em BLOCKED, encontrado: {status}")

    # Proibição absoluta de alegações prematuras
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato e do contrato complementar #566 em tmp_path."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    companion = tmp_path / COMPANION_CONTRACT_REL_PATH
    companion.write_text(
        (REPO_ROOT / COMPANION_CONTRACT_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return target


def test_arkhe_linux_packaging_supply_chain_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato real estiver ausente ou adulterado."""
    validate_arkhe_linux_packaging_supply_chain_contract(REPO_ROOT)


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        GLOBAL_ACCEPT_CRITERION,
        "AL-I08",
        "AL-I09",
        "AL-I12",
        "Bloqueio #5",
        "Bloqueio #8",
        "Bloqueio #9",
        "Bloqueio #10",
        "Ubuntu 26.04 LTS",
        "x86_64",
        "APT/DPKG",
        "packages.arkhe.computer",
        "SPDX",
        "CycloneDX",
        "SOURCE_DATE_EPOCH",
        "Ubuntu 24.04.5 LTS",
        "NXocXGO8Ww4",
        "Yocto/OpenEmbedded",
        "AGI.go",
        "DESKTOP",
        "SERVER",
        "WSL",
        "EDGE",
        "ARKHE-RECOVERY",
        "BUILD_PIPELINE=NOT_IMPLEMENTED",
        "REPRODUCIBLE_BUILD=NOT_VERIFIED",
        "SBOM=NOT_GENERATED",
        "SECURITY_HOMOLOGATION=NOT_ESTABLISHED",
        "TESTS=NOT_RUN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer invariante, variante, trava ou requisito crítico deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Alegação prematura de build/SBOM/reprodutibilidade/homologação/autorização deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


def test_fails_closed_when_variant_row_removed(tmp_path: Path) -> None:
    """Remover uma das 5 variantes da matriz deve falhar em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(
        line for line in original.splitlines() if not line.startswith("| `ARKHE-RECOVERY` |")
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="matriz de variantes deve conter exatamente"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


def test_fails_closed_when_verification_criterion_claims_pass(tmp_path: Path) -> None:
    """Alterar status de AL-T001 de NOT_RUN para PASS deve falhar em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-T001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-T001"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


def test_fails_closed_when_scope_boundary_table_tampered(tmp_path: Path) -> None:
    """Adulterar a tabela de fronteira #566/#562 deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace("| `#566` |", "| `#999` |", 1)
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-PKG-SCOPE-BOUNDARY divergente"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)
