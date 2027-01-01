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

import importlib.util
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md")
DEPRECATED_DUPLICATE_REL_PATH = Path("docs/contracts/ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md")
READONLY_BOUND_CONTRACTS: tuple[Path, ...] = (
    Path("docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md"),
    Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md"),
    Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json"),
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
    "AL-PKG-I01",
    "AL-PKG-I02",
)

ORPHAN_AL_INVARIANT_RE = re.compile(r"\bAL-I(?:1[3-9]|[2-9]\d|\d{3,})\b")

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
    ".github/workflows/contracts-guard.yml",
    "DEB822",
    "version clobbering",
    "<= 14 dias",
    "<= 7 dias",
    "30 dias",
    "KDOC-15",
    "ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1",
    "docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md",
    "AOS-HOMOLOGATION-PACKAGE-v0.1",
    "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md",
    "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
    "AL-B10",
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
    (
        "vínculo read-only com KDOC-15",
        r"(?i)(?:read-only[^\n]*KDOC-15|KDOC-15[^\n]*read-only)",
    ),
    (
        "vínculo read-only com AOS-HOMOLOGATION-PACKAGE-v0.1",
        r"(?i)(?:read-only[^\n]*AOS-HOMOLOGATION-PACKAGE-v0\.1|AOS-HOMOLOGATION-PACKAGE-v0\.1[^\n]*read-only)",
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

    # Tabela de invariantes normativos
    orphan_ids = sorted(set(ORPHAN_AL_INVARIANT_RE.findall(content)))
    if orphan_ids:
        errors.append(
            f"identificador(es) órfão(s) fora do conjunto fechado AL-I01..AL-I12: {orphan_ids}"
        )

    try:
        inv_rows = _extract_marked_table_rows(content, "AL-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        inv_map = {_strip_code_ticks(row[0]): " | ".join(row) for row in inv_rows if row}
        for inv_id in REQUIRED_INVARIANTS:
            if inv_id not in inv_map:
                errors.append(f"invariante obrigatório ausente na tabela AL-INVARIANTS: {inv_id}")
        for local_id in ("AL-PKG-I01", "AL-PKG-I02"):
            if local_id in inv_map:
                for canonical_ref in ("AL-I08", "AL-I09", "AL-I10"):
                    if canonical_ref not in inv_map[local_id]:
                        errors.append(
                            f"invariante local {local_id} deve vincular-se a {canonical_ref}"
                        )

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

    # Proibição de duplicidade com o contrato redundante #566 absorvido
    if (repo_root / DEPRECATED_DUPLICATE_REL_PATH).exists():
        errors.append(
            "contrato redundante #566 reintroduzido (deve permanecer consolidado em #562): "
            f"{DEPRECATED_DUPLICATE_REL_PATH.as_posix()}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def validate_packaging_readonly_bindings(repo_root: Path) -> None:
    """Valida existência em disco e referências read-only a KDOC-15 e AOS-HOMOLOGATION-PACKAGE."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio em {CONTRACT_REL_PATH}")

    errors: list[str] = []

    for ref_rel in READONLY_BOUND_CONTRACTS:
        ref_path = repo_root / ref_rel
        if not ref_path.is_file():
            errors.append(f"contrato referenciado read-only ausente em disco: {ref_rel.as_posix()}")
        elif not ref_path.read_text(encoding="utf-8").strip():
            errors.append(f"contrato referenciado read-only vazio em disco: {ref_rel.as_posix()}")
        if ref_rel.as_posix() not in content:
            errors.append(f"referência read-only ausente no contrato: {ref_rel.as_posix()}")

    for required_token in ("KDOC-15", "AOS-HOMOLOGATION-PACKAGE-v0.1", "AL-B10"):
        if required_token not in content:
            errors.append(f"identificador de vínculo read-only ausente: {required_token}")

    if not re.search(r"(?i)(?:read-only[^\n]*KDOC-15|KDOC-15[^\n]*read-only)", content):
        errors.append("cláusula explícita de vínculo read-only com KDOC-15 ausente")
    if not re.search(
        r"(?i)(?:read-only[^\n]*AOS-HOMOLOGATION-PACKAGE-v0\.1|AOS-HOMOLOGATION-PACKAGE-v0\.1[^\n]*read-only)",
        content,
    ):
        errors.append(
            "cláusula explícita de vínculo read-only com AOS-HOMOLOGATION-PACKAGE-v0.1 ausente"
        )

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de status ausente após vínculo read-only: {lock}")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de vínculo read-only em "
            f"ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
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
        "KDOC-15",
        "ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1",
        "docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md",
        "AOS-HOMOLOGATION-PACKAGE-v0.1",
        "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md",
        "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
        "AL-B10",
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


def _load_f0_taxonomy_validator():
    """Carrega o validador taxonômico F0 sem depender de sys.path do runner pytest."""
    module_path = Path(__file__).with_name("test_arkhe_linux_distribution_architecture.py")
    spec = importlib.util.spec_from_file_location("arkhe_linux_f0_taxonomy", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FAIL_CLOSED: não foi possível carregar {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate_f0_planes_and_invariants_taxonomy_parity


def test_f0_planes_and_invariants_taxonomy_parity() -> None:
    """Guarda consumidora F0: valida paridade de P1–P10, AL-I01..AL-I12, zero AL-I13+ e RIM."""
    validator = _load_f0_taxonomy_validator()
    validator(REPO_ROOT)


@pytest.mark.parametrize("orphan_id", ("AL-I13", "AL-I14"))
def test_fails_closed_when_orphan_al_invariant_injected(tmp_path: Path, orphan_id: str) -> None:
    """Reintroduzir AL-I13 ou AL-I14 no contrato de empacotamento deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(
        f"{original}\n- Invariante órfão proibido: `{orphan_id}`\n", encoding="utf-8"
    )

    with pytest.raises(ValueError, match=re.escape(orphan_id)):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


def test_fails_closed_when_redundant_package_repo_contract_reintroduced(tmp_path: Path) -> None:
    """Reintroduzir o contrato duplicado #566 deve falhar em modo fail-closed."""
    _clone_contract_to_tmp(tmp_path)
    duplicate = tmp_path / DEPRECATED_DUPLICATE_REL_PATH
    duplicate.parent.mkdir(parents=True, exist_ok=True)
    duplicate.write_text("# Duplicata proibida\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato redundante #566 reintroduzido"):
        validate_arkhe_linux_packaging_supply_chain_contract(tmp_path)


def test_packaging_contract_binds_kdoc15_and_aos_homologation_readonly() -> None:
    """Teste consumidor: valida existência em disco e vínculo read-only a KDOC-15 e AOS-HOMOLOGATION-PACKAGE."""
    validate_packaging_readonly_bindings(REPO_ROOT)


@pytest.mark.parametrize("missing_ref", READONLY_BOUND_CONTRACTS)
def test_fails_closed_when_readonly_bound_contract_missing_on_disk(
    tmp_path: Path,
    missing_ref: Path,
) -> None:
    """Ausência em disco de KDOC-15 ou AOS-HOMOLOGATION-PACKAGE-v0.1 (.md/.schema.json) deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    for ref_rel in READONLY_BOUND_CONTRACTS:
        if ref_rel == missing_ref:
            continue
        dst = tmp_path / ref_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / ref_rel).read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(missing_ref.as_posix())):
        validate_packaging_readonly_bindings(tmp_path)
