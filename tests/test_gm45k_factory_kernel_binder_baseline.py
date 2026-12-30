"""Suíte consumidora fail-closed para ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.

Valida o documento normativo
`docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md` e falha
imediatamente em modo fail-closed se o documento for removido, truncado ou adulterado —
incluindo campos do dispositivo de referência (`GM45K`), os 15 marcadores de separação entre
evidência documental/comunitária e verificação direta (com `6.12.69`, `android16-6.12` e
proibição de deduzir `android17-6.12`), os 12 marcadores de estado/travas preservadas +
`DEVICE_TARGET_NOT_SELECTED`, os 12 invariantes `GM-I01..GM-I12`, os 9 componentes da matriz
de reconciliação, as proibições explícitas de Fastboot destrutivo, as 6 regras de adaptação
Binder, o threat model, a verificação necessária e os critérios de fechamento.
"""

from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md")
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
ANDROID_TEST_GLOB = "test_android*.py"
GM45K_TEST_GLOB = "test_gm45k*.py"
ANDROID_WORKFLOW_PATH_GLOB = "tests/test_android*.py"
GM45K_WORKFLOW_PATH_GLOB = "tests/test_gm45k*.py"

REQUIRED_REFERENCE_DEVICE_TOKENS: tuple[str, ...] = (
    "ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1",
    "PRODUCT=GOOGLE_PIXEL_11_PRO",
    "MODEL=GM45K",
    "CODENAME=GRIZZLY",
    "SOC_PLATFORM=MALIBU",
    "ANDROID=17",
    "API_LEVEL=37",
    "REGULATORY_JURISDICTION=BR",
)

REQUIRED_EVIDENCE_SEPARATION_TOKENS: tuple[str, ...] = (
    "OFFICIAL_FACTORY_IMAGES=AVAILABLE",
    "DEVICE_CODENAME=DOCUMENTED",
    "HARDWARE_REVISION=COMMUNITY_OBSERVED",
    "FACTORY_BUILD=COMMUNITY_OBSERVED",
    "KERNEL_VERSION=COMMUNITY_OBSERVED",
    "GKI_FAMILY=COMMUNITY_OBSERVED",
    "KMI_BRANCH=INDICATED_NOT_RECONCILED",
    "KERNEL_COMMIT=NOT_VERIFIED",
    "KERNEL_MANIFEST=NOT_VERIFIED",
    "KMI_SYMBOL_LIST=NOT_VERIFIED",
    "DEVICE_TREE=NOT_VERIFIED",
    "AVB_CHAIN=PARTIALLY_OBSERVED",
    "KEYMINT_ATTESTATION=NOT_VERIFIED",
    "BOOT_CONTROL=NOT_VERIFIED",
    "ANATEL=NOT_VERIFIED",
)

REQUIRED_KMI_NON_DEDUCTION_TOKENS: tuple[str, ...] = (
    "6.12.69",
    "android16-6.12",
    "android17-6.12",
)

REQUIRED_LOCK_AND_STATE_TOKENS: tuple[str, ...] = (
    "FACTORY_INVENTORY=PARTIALLY_DOCUMENTED",
    "DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY",
    "KERNEL_RECONCILIATION=BLOCKED",
    "GKI_RECONCILIATION=PARTIAL",
    "KMI_RECONCILIATION=BLOCKED",
    "BINDER_ADAPTATION=SPECIFIED_DRAFT",
    "AIDL_IMPLEMENTATION=NOT_AUTHORIZED",
    "GKI_MODIFICATION=NOT_AUTHORIZED",
    "FIRMWARE_MODIFICATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "FREEZE=NOT_AUTHORIZED",
    "DEVICE_TARGET_NOT_SELECTED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"GM-I{i:02d}" for i in range(1, 13))

REQUIRED_RECONCILIATION_COMPONENTS: tuple[str, ...] = (
    "AOSP",
    "Kernel ACK",
    "Kernel Pixel",
    "GKI",
    "KMI",
    "Vendor modules",
    "Kleaf",
    "Device tree",
    "AVB",
)

REQUIRED_FORBIDDEN_FASTBOOT_TOKENS: tuple[str, ...] = (
    "fastboot flashing unlock",
    "flash",
    "erase",
    "set_active",
)

REQUIRED_BINDER_TOKENS: tuple[str, ...] = (
    "getCallingUid()",
    "getCallingPid()",
    "oneway",
    "producerId",
    "hop-by-hop",
    "delegation_depth",
    "INDETERMINATE",
    "clearCallingIdentity()",
    "restoreCallingIdentity()",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "proibição explícita de deduzir android17-6.12 a partir de 6.12.69",
        r"(?i)proibido deduzir[^\n]*android17-6\.12",
    ),
    (
        "getCallingPid() auxiliar/opcional e 0 em oneway",
        r"(?i)getCallingPid\(\)[^\n]*0[^\n]*oneway",
    ),
    (
        "rejeição de producerId autodeclarado",
        r"(?i)rejei[^\n]*producerId|producerId[^\n]*rejei",
    ),
    (
        "verificação hop-by-hop com recálculo de delegation_depth",
        r"(?i)hop-by-hop[^\n]*delegation_depth|delegation_depth[^\n]*recalcul",
    ),
    (
        "revogação síncrona com resultado fail-closed INDETERMINATE",
        r"(?i)revoga[^\n]*síncron[^\n]*INDETERMINATE|INDETERMINATE[^\n]*fail-closed",
    ),
    (
        "uso disciplinado de clearCallingIdentity() / restoreCallingIdentity()",
        r"(?i)clearCallingIdentity\(\)[^\n]*restoreCallingIdentity\(\)",
    ),
    (
        "seção de Threat Model",
        r"(?i)Threat Model",
    ),
    (
        "seção de Verificação Necessária",
        r"(?i)Verificação Necessária",
    ),
    (
        "seção de Critérios de Fechamento",
        r"(?i)Critérios[^\n]*Fechamento",
    ),
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "AIDL_IMPLEMENTATION=AUTHORIZED",
    "GKI_MODIFICATION=AUTHORIZED",
    "FIRMWARE_MODIFICATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "KERNEL_RECONCILIATION=COMPLETE",
    "KMI_RECONCILIATION=COMPLETE",
    "KMI_BRANCH=android17-6.12",
)

MATRIX_BEGIN_MARKER = "<!-- BEGIN: ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 -->"
MATRIX_END_MARKER = "<!-- END: ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 -->"


def _parse_reconciliation_matrix(content: str) -> dict[str, tuple[str, str, str]]:
    """Extrai linhas (componente -> (status, bloqueadores, artefato)) da matriz de reconciliação."""
    begin_idx = content.find(MATRIX_BEGIN_MARKER)
    end_idx = content.find(MATRIX_END_MARKER)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(
            "marcadores BEGIN/END de ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 ausentes ou inválidos"
        )

    block = content[begin_idx + len(MATRIX_BEGIN_MARKER) : end_idx]
    rows: dict[str, tuple[str, str, str]] = {}
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        component = cells[0].strip("`")
        if component == "Componente" or set(component) <= {"-", ":"}:
            continue
        status = cells[1].strip("`")
        blockers = cells[2]
        artifact = cells[3]
        rows[component] = (status, blockers, artifact)
    return rows


def validate_gm45k_factory_kernel_binder_baseline_contract(repo_root: Path) -> None:
    """Valida ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1 em modo fail-closed.

    Lança ValueError detalhado com prefixo `FAIL_CLOSED:` se o documento não existir,
    não for legível ou tiver qualquer marcador, invariante, linha da matriz, proibição
    de coleta ou regra Binder removida ou violada.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    for token in REQUIRED_REFERENCE_DEVICE_TOKENS:
        if token not in content:
            errors.append(f"campo obrigatório do dispositivo de referência ausente: {token}")

    if len(REQUIRED_EVIDENCE_SEPARATION_TOKENS) != 15:
        errors.append(
            "catálogo interno inválido: esperados 15 marcadores de separação evidência/verificação"
        )
    for token in REQUIRED_EVIDENCE_SEPARATION_TOKENS:
        if token not in content:
            errors.append(
                f"marcador obrigatório de separação evidência/verificação ausente: {token}"
            )

    for token in REQUIRED_KMI_NON_DEDUCTION_TOKENS:
        if token not in content:
            errors.append(f"referência obrigatória de não-dedução KMI ausente: {token}")

    for token in REQUIRED_LOCK_AND_STATE_TOKENS:
        if token not in content:
            errors.append(f"estado ou trava obrigatória preservada ausente: {token}")

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    try:
        matrix_rows = _parse_reconciliation_matrix(content)
    except ValueError as exc:
        errors.append(str(exc))
        matrix_rows = {}

    for component in REQUIRED_RECONCILIATION_COMPONENTS:
        if component not in matrix_rows:
            errors.append(f"componente obrigatório ausente na matriz de reconciliação: {component}")
        else:
            status, blockers, artifact = matrix_rows[component]
            if not status or not blockers or not artifact:
                errors.append(
                    f"linha incompleta na matriz de reconciliação para componente: {component}"
                )

    prohibitions_section_match = re.search(
        r"##\s*6\.2\s+Operações Estritamente Proibidas(.*?)(?:\n---|\n##\s*7\.)",
        content,
        flags=re.DOTALL,
    )
    if prohibitions_section_match is None:
        errors.append("seção obrigatória de operações Fastboot estritamente proibidas ausente")
    else:
        prohibitions_text = prohibitions_section_match.group(1)
        for cmd in REQUIRED_FORBIDDEN_FASTBOOT_TOKENS:
            if f"`{cmd}`" not in prohibitions_text:
                errors.append(f"proibição explícita de comando destrutivo Fastboot ausente: {cmd}")

    for token in REQUIRED_BINDER_TOKENS:
        if token not in content:
            errors.append(f"marcador obrigatório de adaptação Binder ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula normativa obrigatória ausente ou alterada: {label}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura ou proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            f"ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_gm45k_factory_kernel_binder_baseline_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato real no repositório em modo fail-closed."""
    validate_gm45k_factory_kernel_binder_baseline_contract(REPO_ROOT)


def test_gm45k_baseline_fails_closed_when_document_removed(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato normativo ausente"):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "PRODUCT=GOOGLE_PIXEL_11_PRO",
        "MODEL=GM45K",
        "CODENAME=GRIZZLY",
        "SOC_PLATFORM=MALIBU",
        "ANDROID=17",
        "API_LEVEL=37",
        "REGULATORY_JURISDICTION=BR",
        "OFFICIAL_FACTORY_IMAGES=AVAILABLE",
        "DEVICE_CODENAME=DOCUMENTED",
        "HARDWARE_REVISION=COMMUNITY_OBSERVED",
        "FACTORY_BUILD=COMMUNITY_OBSERVED",
        "KERNEL_VERSION=COMMUNITY_OBSERVED",
        "GKI_FAMILY=COMMUNITY_OBSERVED",
        "KMI_BRANCH=INDICATED_NOT_RECONCILED",
        "6.12.69",
        "android16-6.12",
        "android17-6.12",
        "KERNEL_COMMIT=NOT_VERIFIED",
        "KERNEL_MANIFEST=NOT_VERIFIED",
        "KMI_SYMBOL_LIST=NOT_VERIFIED",
        "DEVICE_TREE=NOT_VERIFIED",
        "AVB_CHAIN=PARTIALLY_OBSERVED",
        "KEYMINT_ATTESTATION=NOT_VERIFIED",
        "BOOT_CONTROL=NOT_VERIFIED",
        "ANATEL=NOT_VERIFIED",
        "FACTORY_INVENTORY=PARTIALLY_DOCUMENTED",
        "DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY",
        "KERNEL_RECONCILIATION=BLOCKED",
        "GKI_RECONCILIATION=PARTIAL",
        "KMI_RECONCILIATION=BLOCKED",
        "BINDER_ADAPTATION=SPECIFIED_DRAFT",
        "AIDL_IMPLEMENTATION=NOT_AUTHORIZED",
        "GKI_MODIFICATION=NOT_AUTHORIZED",
        "FIRMWARE_MODIFICATION=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
        "FREEZE=NOT_AUTHORIZED",
        "DEVICE_TARGET_NOT_SELECTED",
        "GM-I01",
        "GM-I12",
        "fastboot flashing unlock",
        "`set_active`",
        "getCallingUid()",
        "getCallingPid()",
        "producerId",
        "delegation_depth",
        "INDETERMINATE",
        "clearCallingIdentity()",
        "restoreCallingIdentity()",
    ],
)
def test_gm45k_baseline_fails_closed_when_critical_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava, marcador, invariante ou regra deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


@pytest.mark.parametrize(
    "component_name",
    [
        "AOSP",
        "Kernel ACK",
        "Kernel Pixel",
        "GKI",
        "KMI",
        "Vendor modules",
        "Kleaf",
        "Device tree",
        "AVB",
    ],
)
def test_gm45k_baseline_fails_closed_when_reconciliation_component_removed(
    tmp_path: Path,
    component_name: str,
) -> None:
    """Remoção de qualquer um dos 9 componentes da matriz de reconciliação deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        rf"^\| `{re.escape(component_name)}` \|[^\n]*\n",
        "",
        original,
        count=1,
        flags=re.MULTILINE,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(component_name)):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


@pytest.mark.parametrize(
    ("original_lock", "premature_claim"),
    [
        ("AIDL_IMPLEMENTATION=NOT_AUTHORIZED", "AIDL_IMPLEMENTATION=AUTHORIZED"),
        ("GKI_MODIFICATION=NOT_AUTHORIZED", "GKI_MODIFICATION=AUTHORIZED"),
        ("FIRMWARE_MODIFICATION=NOT_AUTHORIZED", "FIRMWARE_MODIFICATION=AUTHORIZED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        ("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=ESTABLISHED"),
        ("KMI_BRANCH=INDICATED_NOT_RECONCILED", "KMI_BRANCH=android17-6.12"),
    ],
)
def test_gm45k_baseline_fails_closed_on_premature_authorization_claim(
    tmp_path: Path,
    original_lock: str,
    premature_claim: str,
) -> None:
    """Trocar qualquer trava obrigatória por alegação prematura deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(original_lock, premature_claim)
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


def _discover_suites_on_disk(glob_pattern: str) -> list[str]:
    """Retorna todas as suítes correspondentes ao glob presentes em `tests/`."""
    return sorted(p.relative_to(REPO_ROOT).as_posix() for p in TESTS_DIR.glob(glob_pattern))


def _extract_contracts_guard_patterns(workflow_text: str) -> tuple[str, ...]:
    """Extrai a tupla `patterns` do script Python em `contracts-guard.yml`."""
    match = re.search(r"patterns\s*=\s*(\([^)]*\))", workflow_text, flags=re.DOTALL)
    assert match is not None, (
        "FAIL_CLOSED: tupla `patterns` não encontrada em .github/workflows/contracts-guard.yml."
    )
    parsed = ast.literal_eval(match.group(1))
    assert isinstance(parsed, tuple) and parsed, (
        "FAIL_CLOSED: `patterns` em contracts-guard.yml deve ser uma tupla não vazia."
    )
    assert all(isinstance(item, str) and item.strip() for item in parsed), (
        f"FAIL_CLOSED: entradas inválidas em `patterns`: {parsed!r}"
    )
    return parsed


def _extract_trigger_paths(workflow_text: str, trigger: str) -> tuple[str, ...]:
    """Extrai a lista `paths:` sob `on.<trigger>:` sem depender de `PyYAML`."""
    lines = workflow_text.splitlines()
    in_on = False
    in_trigger = False
    in_paths = False
    trigger_indent = -1
    paths_indent = -1
    collected: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_on:
            if indent == 0 and stripped == "on:":
                in_on = True
            continue

        if indent == 0:
            break

        if not in_trigger:
            if stripped == f"{trigger}:":
                in_trigger = True
                trigger_indent = indent
            continue

        if indent <= trigger_indent:
            break

        if not in_paths:
            if stripped == "paths:":
                in_paths = True
                paths_indent = indent
            continue

        if indent <= paths_indent:
            break

        if stripped.startswith("- "):
            entry = stripped[2:].strip().strip("'\"")
            if entry:
                collected.append(entry)

    return tuple(collected)


def _select_suites_by_tests_dir_patterns(patterns: tuple[str, ...]) -> set[str]:
    """Reproduz a lógica de seleção de `contracts-guard.yml` sobre `tests/`."""
    return {
        p.relative_to(REPO_ROOT).as_posix() for pattern in patterns for p in TESTS_DIR.glob(pattern)
    }


def _uncovered_by_trigger_paths(suites: list[str], trigger_paths: tuple[str, ...]) -> list[str]:
    """Retorna suítes não casadas por nenhum padrão em `on.<trigger>.paths`."""
    return sorted(
        suite for suite in suites if not any(fnmatch.fnmatch(suite, pat) for pat in trigger_paths)
    )


def test_contracts_guard_covers_all_android_and_gm45k_suites() -> None:
    """Falha fechado se qualquer `tests/test_android*.py` ou `tests/test_gm45k*.py` ficar fora."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)
    assert android_suites, (
        "FAIL_CLOSED: nenhuma suíte `tests/test_android*.py` encontrada em disco."
    )
    assert gm45k_suites, "FAIL_CLOSED: nenhuma suíte `tests/test_gm45k*.py` encontrada em disco."
    assert f"tests/{Path(__file__).name}" in gm45k_suites

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)
    for required_pattern in (ANDROID_TEST_GLOB, GM45K_TEST_GLOB):
        assert required_pattern in patterns, (
            f"FAIL_CLOSED: glob `{required_pattern}` ausente em `patterns` de "
            f"{CONTRACTS_GUARD_WORKFLOW.relative_to(REPO_ROOT)}: {patterns!r}"
        )

    all_required_suites = sorted(set(android_suites) | set(gm45k_suites))
    selected = _select_suites_by_tests_dir_patterns(patterns)
    missing_from_patterns = sorted(set(all_required_suites) - selected)
    assert not missing_from_patterns, (
        "FAIL_CLOSED: suíte(s) Android/GM45K existente(s) em disco não selecionada(s) "
        f"por `patterns` em `contracts-guard.yml`: {missing_from_patterns}"
    )

    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_trigger_paths(workflow_text, trigger)
        for required_path_glob in (ANDROID_WORKFLOW_PATH_GLOB, GM45K_WORKFLOW_PATH_GLOB):
            assert required_path_glob in trigger_paths, (
                f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
                f"`{required_path_glob}`: {trigger_paths!r}"
            )
        uncovered_by_trigger = _uncovered_by_trigger_paths(all_required_suites, trigger_paths)
        assert not uncovered_by_trigger, (
            f"FAIL_CLOSED: suíte(s) Android/GM45K não coberta(s) por `on.{trigger}.paths` "
            f"em `contracts-guard.yml`: {uncovered_by_trigger}"
        )


def test_removing_android_or_gm45k_glob_leaves_real_suites_uncovered() -> None:
    """Teste negativo anti-vacuidade: remover glob Android/GM45K deixa suítes reais descobertas."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)

    for glob_pattern, expected_suites in (
        (ANDROID_TEST_GLOB, android_suites),
        (GM45K_TEST_GLOB, gm45k_suites),
    ):
        patterns_without = tuple(p for p in patterns if p != glob_pattern)
        uncovered = sorted(
            set(expected_suites) - _select_suites_by_tests_dir_patterns(patterns_without)
        )
        assert uncovered, (
            f"FAIL_CLOSED: mutação negativa inválida — remover `{glob_pattern}` de "
            "contracts-guard.yml deveria deixar suítes reais descobertas."
        )

    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_trigger_paths(workflow_text, trigger)
        for path_glob, expected_suites in (
            (ANDROID_WORKFLOW_PATH_GLOB, android_suites),
            (GM45K_WORKFLOW_PATH_GLOB, gm45k_suites),
        ):
            paths_without = tuple(p for p in trigger_paths if p != path_glob)
            uncovered = _uncovered_by_trigger_paths(expected_suites, paths_without)
            assert uncovered, (
                f"FAIL_CLOSED: mutação negativa inválida — remover `{path_glob}` de "
                f"`on.{trigger}.paths` deveria deixar suítes reais descobertas."
            )

    for hypothetical_suite in (
        "test_android17_future_guard_probe.py",
        "test_gm45k_future_guard_probe.py",
    ):
        assert any(fnmatch.fnmatch(hypothetical_suite, pat) for pat in patterns)
        for trigger in ("push", "pull_request"):
            trigger_paths = _extract_trigger_paths(workflow_text, trigger)
            assert any(fnmatch.fnmatch(f"tests/{hypothetical_suite}", pat) for pat in trigger_paths)
