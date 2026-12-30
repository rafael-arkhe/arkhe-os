"""Suíte consumidora fail-closed para ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.

Valida o contrato normativo raiz `docs/contracts/ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md`
em `rafael-arkhe/arkhe-os` e falha imediatamente se o documento estiver ausente, vazio ou
adulterado — cobrindo:
- alvo e escopo fechado (Windows 11 `26H2` `x64`, build mínimo `26300.10253`, edições `Pro` e
  `Enterprise`, exclusão de `Home`, exclusão explícita de *Windows Baseline Protection*, WSL 2
  `3.1.0`, kernel `6.18.58.1`, Ubuntu `24.04.5 LTS Noble Numbat` `amd64`);
- controles nativos obrigatórios (`CreateRestrictedToken`, `Job Objects` antes do spawn,
  `App Control for Business`, `TPM 2.0` / `Measured Boot`);
- arquitetura em 10 planos (`P1–P10`) e 16 módulos (`WIN-M01..WIN-M10`, `WSL-M01..WSL-M06`);
- classes de autoridade (`E0`/`OBSERVE`, `E1-G`, `E1-H`, `E1-X`, `E2`/`BLOCKED`,
  `E3`/`UNSUPPORTED`) e composição `ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION`;
- 17 invariantes (`WIN-I01..WIN-I17`), 25 ameaças (`WIN-T01..WIN-T25`) e 34 testes
  (`WIN-T001..WIN-T018`, `WSL-T001..WSL-T008`, `GOV-T001..GOV-T008`), todos `NOT_RUN`;
- fronteira de não-duplicação (consumo read-only de `AOS-AUTH-001`, `AOS-EFFECT-001`,
  `AOS-RECOVERY-001` de `dHi93Ie89Sc` sem colisão com `atgpc2aVieE`);
- travas de status, ausência de hashes SHA-256 fabricados e ausência de alegações prematuras.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md")

CROSS_BOUNDARY_COMPOSITION = "ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION"

REQUIRED_PLANES: tuple[str, ...] = tuple(f"P{i}" for i in range(1, 11))
REQUIRED_WIN_MODULES: tuple[str, ...] = tuple(f"WIN-M{i:02d}" for i in range(1, 11))
REQUIRED_WSL_MODULES: tuple[str, ...] = tuple(f"WSL-M{i:02d}" for i in range(1, 7))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"WIN-I{i:02d}" for i in range(1, 18))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"WIN-T{i:02d}" for i in range(1, 26))
REQUIRED_WIN_TESTS: tuple[str, ...] = tuple(f"WIN-T{i:03d}" for i in range(1, 19))
REQUIRED_WSL_TESTS: tuple[str, ...] = tuple(f"WSL-T{i:03d}" for i in range(1, 9))
REQUIRED_GOV_TESTS: tuple[str, ...] = tuple(f"GOV-T{i:03d}" for i in range(1, 9))

REQUIRED_AUTHORITY_CLASSES: tuple[tuple[str, str], ...] = (
    ("E0", "OBSERVE"),
    ("E1-G", "Guest WSL2 Delimitado"),
    ("E1-H", "Host Windows User-Mode"),
    ("E1-X", "Fronteira Host ↔ Guest"),
    ("E2", "BLOCKED"),
    ("E3", "UNSUPPORTED"),
)

REQUIRED_TARGET_SCOPE_TOKENS: tuple[str, ...] = (
    "ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2",
    "ARKHE-WIN11-WSL2-E1-001",
    "26H2",
    "x64",
    "26300.10253",
    "Pro",
    "Enterprise",
    "Home",
    "Windows Baseline Protection",
    "3.1.0",
    "6.18.58.1",
    "24.04.5 LTS Noble Numbat",
    "amd64",
    "ArkheExec",
    "arkhe-runner",
    "network_profile=DISABLED",
)

REQUIRED_NATIVE_CONTROL_TOKENS: tuple[str, ...] = (
    "CreateRestrictedToken",
    "Job Objects",
    "antes do spawn",
    "App Control for Business",
    "TPM 2.0",
    "Measured Boot",
)

REQUIRED_NON_DUPLICATION_TOKENS: tuple[str, ...] = (
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "dHi93Ie89Sc",
    "atgpc2aVieE",
    "read-only",
    "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "CONTRACT_STATUS=SPECIFIED_DRAFT",
    "ENVIRONMENT_INSTALLED=NOT_VERIFIED",
    "ENVIRONMENT_LOCK=NOT_GENERATED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "E1_PRODUCTION=NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS=BLOCKED",
    "E3_EFFECTS=UNSUPPORTED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "ENVIRONMENT_LOCK=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
    "E3_EFFECTS=SUPPORTED",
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
    return rows


def validate_windows11_integration_contract(repo_root: Path) -> None:
    """Valida ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 em modo fail-closed.

    Lança ValueError detalhado se o contrato estiver ausente, vazio ou se qualquer
    parâmetro de escopo, exclusão, controle nativo, plano, módulo, classe de autoridade,
    lei de composição, invariante, ameaça, teste `NOT_RUN`, fronteira de não-duplicação
    ou trava de status for removido ou adulterado — ou se houver SHA-256 fabricado ou
    alegação prematura proibida.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    if CROSS_BOUNDARY_COMPOSITION not in content:
        errors.append("lei de composição cruzada ALLOW_X exata ausente ou alterada")

    if not re.search(r"(?i)Home[^\n]*(excluíd|fora do escopo)", content):
        errors.append("exclusão explícita da edição Home fora do escopo inicial ausente")

    if not re.search(r"(?i)Windows Baseline Protection[^\n]*excluíd", content):
        errors.append("exclusão explícita de Windows Baseline Protection ausente")

    if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
        errors.append("declaração explícita de que WSL2 não é sandbox adversarial ausente")

    for token in REQUIRED_TARGET_SCOPE_TOKENS:
        if token not in content:
            errors.append(f"parâmetro obrigatório de alvo/escopo ausente: {token}")

    for token in REQUIRED_NATIVE_CONTROL_TOKENS:
        if token not in content:
            errors.append(f"controle nativo obrigatório ausente: {token}")

    for token in REQUIRED_NON_DUPLICATION_TOKENS:
        if token not in content:
            errors.append(f"marcador obrigatório de fronteira de não-duplicação ausente: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava literal de status obrigatória ausente: {lock}")

    # 10 Planos P1..P10
    try:
        plane_rows = _extract_marked_table_rows(content, "WIN-PLANES")
    except ValueError as exc:
        errors.append(str(exc))
        plane_rows = []
    plane_ids = [row[0].strip("`") for row in plane_rows]
    if plane_ids != list(REQUIRED_PLANES):
        errors.append(f"planos esperados {list(REQUIRED_PLANES)}, encontrados {plane_ids}")

    # 10 Módulos Host Windows WIN-M01..WIN-M10
    try:
        win_mod_rows = _extract_marked_table_rows(content, "WIN-HOST-MODULES")
    except ValueError as exc:
        errors.append(str(exc))
        win_mod_rows = []
    win_mod_ids = [row[0].strip("`") for row in win_mod_rows]
    if win_mod_ids != list(REQUIRED_WIN_MODULES):
        errors.append(
            f"módulos host esperados {list(REQUIRED_WIN_MODULES)}, encontrados {win_mod_ids}"
        )

    # 6 Módulos Guest/Fronteira WSL2 WSL-M01..WSL-M06 (total 16 módulos)
    try:
        wsl_mod_rows = _extract_marked_table_rows(content, "WSL-GUEST-MODULES")
    except ValueError as exc:
        errors.append(str(exc))
        wsl_mod_rows = []
    wsl_mod_ids = [row[0].strip("`") for row in wsl_mod_rows]
    if wsl_mod_ids != list(REQUIRED_WSL_MODULES):
        errors.append(
            f"módulos WSL2 esperados {list(REQUIRED_WSL_MODULES)}, encontrados {wsl_mod_ids}"
        )
    if len(win_mod_ids) + len(wsl_mod_ids) != 16:
        errors.append(
            f"arquitetura deve declarar exatamente 16 módulos, encontrados "
            f"{len(win_mod_ids) + len(wsl_mod_ids)}"
        )

    # 6 Classes de Autoridade (E0, E1-G, E1-H, E1-X, E2, E3)
    try:
        auth_rows = _extract_marked_table_rows(content, "AUTHORITY-CLASSES")
    except ValueError as exc:
        errors.append(str(exc))
        auth_rows = []
    auth_pairs = [(row[0].strip("`"), row[1].strip("`")) for row in auth_rows if len(row) > 1]
    if auth_pairs != list(REQUIRED_AUTHORITY_CLASSES):
        errors.append(
            f"classes de autoridade esperadas {list(REQUIRED_AUTHORITY_CLASSES)}, "
            f"encontradas {auth_pairs}"
        )

    # 17 Invariantes WIN-I01..WIN-I17
    try:
        inv_rows = _extract_marked_table_rows(content, "WIN-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        errors.append(f"invariantes esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}")

    # 25 Ameaças WIN-T01..WIN-T25
    try:
        threat_rows = _extract_marked_table_rows(content, "WIN-THREATS")
    except ValueError as exc:
        errors.append(str(exc))
        threat_rows = []
    threat_ids = [row[0].strip("`") for row in threat_rows]
    if threat_ids != list(REQUIRED_THREATS):
        errors.append(f"ameaças esperadas {list(REQUIRED_THREATS)}, encontradas {threat_ids}")

    # 34 Testes de Verificação (18 WIN + 8 WSL + 8 GOV), todos estritamente NOT_RUN
    test_blocks: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("WIN-VERIFICATION-TESTS", REQUIRED_WIN_TESTS),
        ("WSL-VERIFICATION-TESTS", REQUIRED_WSL_TESTS),
        ("GOV-VERIFICATION-TESTS", REQUIRED_GOV_TESTS),
    )
    total_tests_count = 0
    for block_name, expected_ids in test_blocks:
        try:
            t_rows = _extract_marked_table_rows(content, block_name)
        except ValueError as exc:
            errors.append(str(exc))
            t_rows = []
        found_ids = [row[0].strip("`") for row in t_rows]
        total_tests_count += len(found_ids)
        if found_ids != list(expected_ids):
            errors.append(
                f"testes em {block_name} esperados {list(expected_ids)}, encontrados {found_ids}"
            )
        for row in t_rows:
            test_id = row[0].strip("`")
            status_cell = row[-1].strip("`")
            if status_cell != "NOT_RUN":
                errors.append(
                    f"teste {test_id} deve permanecer com status NOT_RUN "
                    f"(encontrado: {status_cell!r})"
                )

    if total_tests_count != 34:
        errors.append(
            f"plano de verificação deve conter exatamente 34 testes, encontrados {total_tests_count}"
        )

    # Fronteira de Não-Duplicação (AOS-AUTH-001, AOS-EFFECT-001, AOS-RECOVERY-001, atgpc2aVieE)
    try:
        boundary_rows = _extract_marked_table_rows(content, "NON-DUPLICATION-BOUNDARY")
    except ValueError as exc:
        errors.append(str(exc))
        boundary_rows = []
    boundary_text = "\n".join(" | ".join(row) for row in boundary_rows)
    for required_ref in (
        "AOS-AUTH-001",
        "AOS-EFFECT-001",
        "AOS-RECOVERY-001",
        "dHi93Ie89Sc",
        "atgpc2aVieE",
    ):
        if required_ref not in boundary_text:
            errors.append(
                f"referência obrigatória ausente na tabela NON-DUPLICATION-BOUNDARY: {required_ref}"
            )

    # Proibição absoluta de SHA-256 hexadecimal de 64 caracteres preenchido no documento
    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido detectado no contrato: "
            f"{fabricated_hashes[:3]}"
        )

    # Proibição absoluta de alegações prematuras de execução/homologação/autorização
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_windows11_integration_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato raiz estiver ausente ou adulterado."""
    validate_windows11_integration_contract(REPO_ROOT)


def test_readonly_aos_core_schemas_exist_on_disk() -> None:
    """Confirma existência dos 3 schemas canônicos consumidos em modo read-only de dHi93Ie89Sc."""
    for schema_name in (
        "AOS-AUTH-001.schema.json",
        "AOS-EFFECT-001.schema.json",
        "AOS-RECOVERY-001.schema.json",
    ):
        schema_path = REPO_ROOT / "docs" / "contracts" / schema_name
        assert schema_path.is_file(), f"schema canônico ausente: {schema_path}"


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_windows11_integration_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_windows11_integration_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        CROSS_BOUNDARY_COMPOSITION,
        "26H2",
        "26300.10253",
        "Pro",
        "Enterprise",
        "Home",
        "Windows Baseline Protection",
        "3.1.0",
        "6.18.58.1",
        "24.04.5 LTS Noble Numbat",
        "amd64",
        "CreateRestrictedToken",
        "Job Objects",
        "antes do spawn",
        "App Control for Business",
        "TPM 2.0",
        "Measured Boot",
        "WIN-M01",
        "WIN-M10",
        "WSL-M01",
        "WSL-M06",
        "WIN-I01",
        "WIN-I17",
        "WIN-T01",
        "WIN-T25",
        "WIN-T001",
        "WIN-T018",
        "WSL-T001",
        "WSL-T008",
        "GOV-T001",
        "GOV-T008",
        "AOS-AUTH-001",
        "AOS-EFFECT-001",
        "AOS-RECOVERY-001",
        "dHi93Ie89Sc",
        "atgpc2aVieE",
        "CONTRACT_STATUS=SPECIFIED_DRAFT",
        "ENVIRONMENT_INSTALLED=NOT_VERIFIED",
        "ENVIRONMENT_LOCK=NOT_GENERATED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
        "E1_PRODUCTION=NOT_AUTHORIZED",
        "E2_PRIVILEGED_EFFECTS=BLOCKED",
        "E3_EFFECTS=UNSUPPORTED",
        "FREEZE=NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer invariante, módulo, ameaça, controle, exclusão ou trava deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_windows11_integration_contract(tmp_path)


@pytest.mark.parametrize("test_id", ["WIN-T001", "WSL-T001", "GOV-T001"])
def test_fails_closed_when_verification_test_claims_pass(
    tmp_path: Path,
    test_id: str,
) -> None:
    """Trocar status de qualquer um dos 34 testes de NOT_RUN para PASS deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        rf"(\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=test_id):
        validate_windows11_integration_contract(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção de hash SHA-256 hexadecimal de 64 caracteres deve falhar imediatamente."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    fake_sha256 = "f" * 64
    contract_copy.write_text(f"{original}\n<!-- {fake_sha256} -->\n", encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_integration_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Alegação indevida de execução/homologação/autorização/suporte E3 deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_windows11_integration_contract(tmp_path)


def test_fails_closed_when_invariant_row_removed(tmp_path: Path) -> None:
    """Remover um dos 17 invariantes deve falhar na verificação exata da tabela."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(
        line for line in original.splitlines() if not line.startswith("| `WIN-I17`")
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="invariantes esperados"):
        validate_windows11_integration_contract(tmp_path)


def test_fails_closed_when_module_row_removed(tmp_path: Path) -> None:
    """Remover um dos 16 módulos deve falhar na contagem e lista exata de módulos."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(
        line for line in original.splitlines() if not line.startswith("| `WSL-M06`")
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="módulos WSL2 esperados"):
        validate_windows11_integration_contract(tmp_path)
