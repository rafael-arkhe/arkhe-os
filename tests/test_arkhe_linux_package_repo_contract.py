"""Suíte consumidora fail-closed para ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md`
(PR 1 de 2 — Pacotes `.deb`, repositório `packages.arkhe.computer`, `Bloqueio #5` e `AL-I08`)
e falha imediatamente se o documento estiver ausente, vazio ou adulterado — incluindo remoção ou
atenuação de qualquer trava `NOT_AUTHORIZED` / `NOT_IMPLEMENTED`, dos 10 invariantes
(`AL-PKG-I01..AL-PKG-I10`) ancorados em `AL-I08`, das 5 variantes (`VAR-01..VAR-05`), do
diagnóstico de lacunas do empacotamento legado (`packaging/debian/control`,
`packaging/debian/rules`, `.github/workflows/packaging.yml`), das 8 ameaças STRIDE
(`AL-PKG-TM-01..AL-PKG-TM-08`), dos 12 testes (`AL-PKG-T001..AL-PKG-T012` em `NOT_RUN`),
dos 8 bloqueios (`AL-PKG-B01..AL-PKG-B08` em `BLOCKED`), da referência de handoff ao PR 2
(`ARKHE-LINUX-REPRODUCIBLE-BUILD-AND-HOMOLOGATION-v0.1.md`), ou se contiver digest SHA-256
fabricado, termo pt-PT proibido ou alegação prematura de implementação/homologação.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1.md")
COMPANION_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md"
)
ORPHAN_BASELINE_STATUS_REL_PATH = Path("docs/contracts/arkhe-linux-baseline-status-v0.1.json")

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
    "ACCEPT_PACKAGE = RepoSignatureValid ∧ ValidUntilFresh ∧ HashChainMatched ∧ "
    "SuitePinned ∧ KeyringScoped ∧ VariantCoherent ∧ PolicyCompliant"
)

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-PACKAGE-REPO-CONTRACT-v0.1",
    "Bloqueio #5",
    "packages.arkhe.computer",
    "AL-I08",
    ".deb",
    "DEB822",
    "Signed-By:",
    "InRelease",
    "Release.gpg",
    "Valid-Until",
    "/usr/share/keyrings/arkhe-linux-archive-keyring.gpg",
    "ARKHE-LINUX-REPRODUCIBLE-BUILD-AND-HOMOLOGATION-v0.1.md",
    "Bloqueios #8–#10",
    "AL-I09",
    "SPDX",
    "CycloneDX",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "PACKAGE_REPO_CONTRACT=SPECIFIED_DRAFT",
    "BLOCKER_5_STATUS=BLOCKED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "PACKAGING_MIGRATION=NOT_AUTHORIZED",
    "REPO_INFRASTRUCTURE=NOT_IMPLEMENTED",
    "PACKAGE_SIGNING_KEYS=NOT_GENERATED",
    "VARIANT_METAPACKAGES=NOT_IMPLEMENTED",
    "BUILD=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "RELEASE_PUBLISH=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_CLAIM_TOKENS: tuple[str, ...] = (
    "BLOCKER_5_STATUS=CLOSED",
    "IMPLEMENTATION=AUTHORIZED",
    "PACKAGING_MIGRATION=AUTHORIZED",
    "REPO_INFRASTRUCTURE=IMPLEMENTED",
    "PACKAGE_SIGNING_KEYS=GENERATED",
    "VARIANT_METAPACKAGES=IMPLEMENTED",
    "BUILD=AUTHORIZED",
    "TESTS=PASSED",
    "TESTS=PASS",
    "HOMOLOGATION=ESTABLISHED",
    "RELEASE_PUBLISH=AUTHORIZED",
    "FREEZE=AUTHORIZED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AL-PKG-I{i:02d}" for i in range(1, 11))
REQUIRED_VARIANTS: tuple[tuple[str, str], ...] = (
    ("VAR-01", "arkhe-linux-core"),
    ("VAR-02", "arkhe-linux-server"),
    ("VAR-03", "arkhe-linux-workstation"),
    ("VAR-04", "arkhe-linux-edge"),
    ("VAR-05", "arkhe-linux-airgap"),
)
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AL-PKG-TM-{i:02d}" for i in range(1, 9))
REQUIRED_VERIFICATION_TESTS: tuple[str, ...] = tuple(f"AL-PKG-T{i:03d}" for i in range(1, 13))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AL-PKG-B{i:02d}" for i in range(1, 9))

REQUIRED_LEGACY_FILES: tuple[str, ...] = (
    "packaging/debian/control",
    "packaging/debian/rules",
    ".github/workflows/packaging.yml",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "proibição absoluta de apt-key e trusted=yes",
        r"(?is)apt-key[^\n]*trusted=yes|trusted=yes[^\n]*apt-key",
    ),
    (
        "exigência de HTTPS com TLS 1.3 para packages.arkhe.computer",
        r"(?is)packages\.arkhe\.computer.*TLS 1\.3",
    ),
    (
        "cadeia de integridade InRelease -> Packages -> .deb",
        r"InRelease\s*->\s*Packages\s*->\s*\.deb",
    ),
    (
        "chave raiz offline e subchaves temporárias",
        r"(?is)chave raiz.*offline.*subchaves",
    ),
    (
        "separação epistêmica estrita do contrato",
        r"CONTRACT_SPECIFICATION\s*≠\s*PACKAGING_IMPLEMENTATION\s*≠\s*REPO_DEPLOYMENT\s*≠\s*VARIANT_HOMOLOGATION",
    ),
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ficheiro", re.compile(r"\bficheiros?\b", re.IGNORECASE)),
    ("registo", re.compile(r"\bregistos?\b", re.IGNORECASE)),
    ("artefacto", re.compile(r"\bartefactos?\b", re.IGNORECASE)),
    ("controlo", re.compile(r"\bcontrolos?\b", re.IGNORECASE)),
    ("utilizador", re.compile(r"\butilizadores?\b", re.IGNORECASE)),
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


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

    if not rows:
        raise ValueError(f"tabela marcada {block_name} está vazia")
    return rows


def _strip_code_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_contract_content(content: str) -> None:
    """Valida o conteúdo do contrato em modo fail-closed.

    Lança ValueError descritivo se qualquer trava, invariante, variante, ameaça,
    teste, bloqueio ou regra semântica for removido, adulterado ou enfraquecido.
    """
    if not content.strip():
        raise ValueError("contrato vazio")

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            raise ValueError(f"token normativo obrigatório ausente: {token}")

    if GLOBAL_ACCEPT_CRITERION not in content:
        raise ValueError("critério global de aceitação ACCEPT_PACKAGE ausente ou adulterado")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            raise ValueError(f"trava obrigatória ausente ou alterada: {lock}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIM_TOKENS:
        if forbidden in content:
            raise ValueError(f"alegação prematura proibida detectada: {forbidden}")

    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        raise ValueError(
            f"digest SHA-256 fabricado proibido detectado no contrato: {fabricated_hashes[0]}"
        )

    for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
        if pattern.search(content):
            raise ValueError(f"termo pt-PT proibido detectado ({label})")

    for description, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            raise ValueError(f"regra semântica obrigatória ausente: {description}")

    # 0. Fronteira não-sobreposta explícita entre #566 e #562
    boundary_rows = _extract_marked_table_rows(content, "AL-PKG-SCOPE-BOUNDARY")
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
        raise ValueError(
            "tabela AL-PKG-SCOPE-BOUNDARY divergente: "
            f"esperado {list(EXPECTED_SCOPE_BOUNDARY_ROWS)}, obtido {boundary_tuples}"
        )

    # 1. Lacunas do empacotamento legado
    legacy_rows = _extract_marked_table_rows(content, "AL-PKG-LEGACY-GAPS")
    legacy_files_found = [_strip_code_ticks(row[0]) for row in legacy_rows]
    if legacy_files_found != list(REQUIRED_LEGACY_FILES):
        raise ValueError(
            f"tabela AL-PKG-LEGACY-GAPS divergente: esperado {list(REQUIRED_LEGACY_FILES)}, "
            f"obtido {legacy_files_found}"
        )

    # 2. 10 invariantes (AL-PKG-I01..AL-PKG-I10) com ancoragem em AL-I08 e Bloqueio #5
    inv_rows = _extract_marked_table_rows(content, "AL-PKG-INVARIANTS")
    inv_ids = [_strip_code_ticks(row[0]) for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela AL-PKG-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {inv_ids}"
        )
    inv_links = {_strip_code_ticks(row[1]) for row in inv_rows}
    if "AL-I08" not in inv_links or "Bloqueio #5" not in inv_links:
        raise ValueError("invariantes devem ancorar explicitamente AL-I08 e Bloqueio #5")

    # 3. 5 variantes (VAR-01..VAR-05), todas NOT_IMPLEMENTED e NOT_ESTABLISHED
    var_rows = _extract_marked_table_rows(content, "AL-PKG-VARIANTS")
    var_pairs = [(_strip_code_ticks(row[0]), _strip_code_ticks(row[1])) for row in var_rows]
    if var_pairs != list(REQUIRED_VARIANTS):
        raise ValueError(
            f"tabela AL-PKG-VARIANTS divergente: esperado {list(REQUIRED_VARIANTS)}, "
            f"obtido {var_pairs}"
        )
    for row in var_rows:
        if len(row) < 7:
            raise ValueError(f"linha incompleta em AL-PKG-VARIANTS: {row}")
        impl_status = _strip_code_ticks(row[5])
        homol_status = _strip_code_ticks(row[6])
        if impl_status != "NOT_IMPLEMENTED":
            raise ValueError(
                f"variante {row[0]} deve manter status NOT_IMPLEMENTED (obtido {impl_status})"
            )
        if homol_status != "NOT_ESTABLISHED":
            raise ValueError(
                f"variante {row[0]} deve manter homologação NOT_ESTABLISHED (obtido {homol_status})"
            )

    # 4. 8 ameaças STRIDE (AL-PKG-TM-01..AL-PKG-TM-08)
    tm_rows = _extract_marked_table_rows(content, "AL-PKG-THREAT-MODEL")
    tm_ids = [_strip_code_ticks(row[0]) for row in tm_rows]
    if tm_ids != list(REQUIRED_THREATS):
        raise ValueError(
            f"tabela AL-PKG-THREAT-MODEL divergente: esperado {list(REQUIRED_THREATS)}, "
            f"obtido {tm_ids}"
        )

    # 5. 12 critérios de verificação (AL-PKG-T001..AL-PKG-T012), todos NOT_RUN
    test_rows = _extract_marked_table_rows(content, "AL-PKG-VERIFICATION")
    test_ids = [_strip_code_ticks(row[0]) for row in test_rows]
    if test_ids != list(REQUIRED_VERIFICATION_TESTS):
        raise ValueError(
            f"tabela AL-PKG-VERIFICATION divergente: esperado {list(REQUIRED_VERIFICATION_TESTS)}, "
            f"obtido {test_ids}"
        )
    for row in test_rows:
        status = _strip_code_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(f"critério {row[0]} deve manter estado NOT_RUN (obtido {status})")

    # 6. 8 bloqueios (AL-PKG-B01..AL-PKG-B08), todos BLOCKED
    blocker_rows = _extract_marked_table_rows(content, "AL-PKG-BLOCKERS")
    blocker_ids = [_strip_code_ticks(row[0]) for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKERS):
        raise ValueError(
            f"tabela AL-PKG-BLOCKERS divergente: esperado {list(REQUIRED_BLOCKERS)}, "
            f"obtido {blocker_ids}"
        )
    for row in blocker_rows:
        status = _strip_code_ticks(row[-1])
        if status != "BLOCKED":
            raise ValueError(f"bloqueio {row[0]} deve manter estado BLOCKED (obtido {status})")


@pytest.fixture(scope="module")
def contract_text() -> str:
    contract_path = REPO_ROOT / CONTRACT_REL_PATH
    assert contract_path.is_file(), f"contrato obrigatório ausente: {CONTRACT_REL_PATH}"
    return contract_path.read_text(encoding="utf-8")


def validate_cross_contract_boundary_and_no_orphan_json(repo_root: Path) -> None:
    """Valida referência cruzada #566/#562 no disco e ausência de JSON órfão F0."""
    orphan_path = repo_root / ORPHAN_BASELINE_STATUS_REL_PATH
    if orphan_path.exists():
        raise ValueError(
            f"artefato JSON órfão proibido detectado: {ORPHAN_BASELINE_STATUS_REL_PATH.as_posix()}"
        )

    companion_path = repo_root / COMPANION_CONTRACT_REL_PATH
    if not companion_path.is_file():
        raise ValueError(
            f"contrato complementar #562 ausente: {COMPANION_CONTRACT_REL_PATH.as_posix()}"
        )

    companion_content = companion_path.read_text(encoding="utf-8")
    boundary_rows = _extract_marked_table_rows(companion_content, "AL-PKG-SCOPE-BOUNDARY")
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
        raise ValueError(
            "referência cruzada AL-PKG-SCOPE-BOUNDARY divergente em #562: "
            f"esperado {list(EXPECTED_SCOPE_BOUNDARY_ROWS)}, obtido {boundary_tuples}"
        )


def test_contract_passes_fail_closed_validation(contract_text: str) -> None:
    """Valida integralmente o contrato normativo PR 1 publicado em docs/contracts/."""
    validate_contract_content(contract_text)


def test_cross_contract_boundary_and_no_orphan_json_fail_closed() -> None:
    """Valida fronteira explícita #566/#562 e ausência de arkhe-linux-baseline-status-v0.1.json."""
    validate_cross_contract_boundary_and_no_orphan_json(REPO_ROOT)


def test_fails_closed_when_orphan_baseline_json_exists(tmp_path: Path) -> None:
    """Presença do JSON órfão arkhe-linux-baseline-status-v0.1.json deve falhar fechado."""
    companion_dst = tmp_path / COMPANION_CONTRACT_REL_PATH
    companion_dst.parent.mkdir(parents=True, exist_ok=True)
    companion_dst.write_text(
        (REPO_ROOT / COMPANION_CONTRACT_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    orphan_dst = tmp_path / ORPHAN_BASELINE_STATUS_REL_PATH
    orphan_dst.write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="artefato JSON órfão proibido"):
        validate_cross_contract_boundary_and_no_orphan_json(tmp_path)


def test_legacy_packaging_files_exist_and_remain_unmigrated() -> None:
    """Confirma que o empacotamento legado auditado existe e não foi migrado prematuramente."""
    for rel_path in REQUIRED_LEGACY_FILES:
        full_path = REPO_ROOT / rel_path
        assert full_path.is_file(), f"arquivo legado referenciado ausente: {rel_path}"

    control_text = (REPO_ROOT / "packaging/debian/control").read_text(encoding="utf-8")
    packages = re.findall(r"^Package:\s*(\S+)", control_text, flags=re.MULTILINE)
    assert packages == ["arkhe-os"], (
        "enquanto PACKAGING_MIGRATION=NOT_AUTHORIZED vigorar, packaging/debian/control "
        f"permanece no baseline legado monolítico ['arkhe-os'], obtido {packages!r}"
    )


@pytest.mark.parametrize(
    ("mutation_name", "mutator", "expected_error"),
    [
        (
            "remover_trava_implementation",
            lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=PENDING"),
            "trava obrigatória ausente ou alterada: IMPLEMENTATION=NOT_AUTHORIZED",
        ),
        (
            "remover_trava_repo_infrastructure",
            lambda s: s.replace("REPO_INFRASTRUCTURE=NOT_IMPLEMENTED", "REPO_INFRASTRUCTURE=DRAFT"),
            "trava obrigatória ausente ou alterada: REPO_INFRASTRUCTURE=NOT_IMPLEMENTED",
        ),
        (
            "injetar_alegacao_prematura_homologacao",
            lambda s: s + "\nHOMOLOGATION=ESTABLISHED\n",
            "alegação prematura proibida detectada: HOMOLOGATION=ESTABLISHED",
        ),
        (
            "injetar_sha256_fabricado",
            lambda s: s + "\n" + ("a" * 64) + "\n",
            "digest SHA-256 fabricado proibido",
        ),
        (
            "injetar_termo_pt_pt",
            lambda s: s + "\nEste ficheiro foi alterado.\n",
            "termo pt-PT proibido detectado (ficheiro)",
        ),
        (
            "remover_invariante_al_i08",
            lambda s: s.replace("AL-I08", "AL-X99"),
            "token normativo obrigatório ausente: AL-I08",
        ),
        (
            "promover_teste_not_run_para_passed",
            lambda s: s.replace(
                "em `arkhe-linux-archive-keyring.gpg`. | `NOT_RUN` |",
                "em `arkhe-linux-archive-keyring.gpg`. | `OK` |",
            ),
            "deve manter estado NOT_RUN",
        ),
        (
            "promover_variante_para_implementada",
            lambda s: s.replace(
                "superfície mínima. | `NOT_IMPLEMENTED` | `NOT_ESTABLISHED` |",
                "superfície mínima. | `IMPLEMENTED` | `NOT_ESTABLISHED` |",
            ),
            "deve manter status NOT_IMPLEMENTED",
        ),
        (
            "remover_bloqueio_al_pkg_b08",
            lambda s: s.replace("`AL-PKG-B08`", "`AL-PKG-B99`"),
            "tabela AL-PKG-BLOCKERS divergente",
        ),
        (
            "remover_fronteira_566_562",
            lambda s: s.replace("`#562`", "`#999`"),
            "tabela AL-PKG-SCOPE-BOUNDARY divergente",
        ),
    ],
)
def test_contract_validator_rejects_mutations_fail_closed(
    contract_text: str,
    mutation_name: str,
    mutator,
    expected_error: str,
) -> None:
    """Comprova que qualquer regressão, remoção de trava ou adulteração falha fechado."""
    mutated = mutator(contract_text)
    assert mutated != contract_text, f"mutação {mutation_name} não alterou o conteúdo"
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_contract_content(mutated)
