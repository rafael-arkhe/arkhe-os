"""Meta-teste fail-closed de cobertura CI para suítes `tests/test_arkhe_linux_*.py`.

Garante que 100% das suítes `tests/test_arkhe_linux_*.py` presentes em disco sejam
efetivamente selecionadas e executadas em:
- `.github/workflows/contracts-guard.yml` (tupla `patterns` do passo fail-closed e
  gatilhos `on.push.paths` / `on.pull_request.paths`);
- `.github/workflows/python-lint.yml` (array `contract_suites`).

Usa exclusivamente biblioteca padrão do Python + `pytest` (sem `PyYAML`), mantendo
compatibilidade direta com ambos os workflows.
"""

from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
PYTHON_LINT_WORKFLOW = REPO_ROOT / ".github/workflows/python-lint.yml"

ARKHE_LINUX_DISK_GLOB = "test_arkhe_linux_*.py"
ARKHE_LINUX_CI_PATTERN = "test_arkhe_linux*.py"
ARKHE_LINUX_WORKFLOW_PATH_GLOB = "tests/test_arkhe_linux*.py"


def _discover_arkhe_linux_suites_on_disk() -> list[str]:
    """Retorna todas as suítes `tests/test_arkhe_linux_*.py` presentes em disco."""
    return sorted(
        p.relative_to(REPO_ROOT).as_posix() for p in TESTS_DIR.glob(ARKHE_LINUX_DISK_GLOB)
    )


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


def _extract_python_lint_contract_suites(workflow_text: str) -> tuple[str, ...]:
    """Extrai os padrões do array bash `contract_suites=(...)` em `python-lint.yml`."""
    match = re.search(r"contract_suites=\(([^)]*)\)", workflow_text, flags=re.DOTALL)
    assert match is not None, (
        "FAIL_CLOSED: array `contract_suites` não encontrado em .github/workflows/python-lint.yml."
    )
    entries: list[str] = []
    for raw_line in match.group(1).splitlines():
        cleaned = raw_line.split("#", 1)[0].strip().strip("'\"")
        if cleaned:
            entries.append(cleaned)
    assert entries, "FAIL_CLOSED: array `contract_suites` está vazio em python-lint.yml."
    return tuple(entries)


def _select_suites_by_tests_dir_patterns(patterns: tuple[str, ...]) -> set[str]:
    """Reproduz a lógica de seleção de `contracts-guard.yml` sobre `tests/`."""
    return {
        p.relative_to(REPO_ROOT).as_posix() for pattern in patterns for p in TESTS_DIR.glob(pattern)
    }


def _select_suites_by_repo_globs(globs: tuple[str, ...]) -> set[str]:
    """Reproduz a expansão de globs de `contract_suites` em `python-lint.yml`."""
    return {
        p.relative_to(REPO_ROOT).as_posix() for pattern in globs for p in REPO_ROOT.glob(pattern)
    }


def test_all_arkhe_linux_suites_covered_by_contracts_guard_ci() -> None:
    """Falha fechado se qualquer `tests/test_arkhe_linux_*.py` ficar fora de `contracts-guard.yml`."""
    arkhe_linux_suites = _discover_arkhe_linux_suites_on_disk()
    assert arkhe_linux_suites, (
        "FAIL_CLOSED: nenhuma suíte `tests/test_arkhe_linux_*.py` encontrada em disco."
    )
    assert f"tests/{Path(__file__).name}" in arkhe_linux_suites

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)
    selected = _select_suites_by_tests_dir_patterns(patterns)
    missing = sorted(set(arkhe_linux_suites) - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) `tests/test_arkhe_linux_*.py` existente(s) em disco não "
        f"selecionada(s) pelos padrões de `contracts-guard.yml`: {missing}"
    )
    assert ARKHE_LINUX_CI_PATTERN in patterns, (
        f"FAIL_CLOSED: glob `{ARKHE_LINUX_CI_PATTERN}` ausente em `patterns` de "
        f"{CONTRACTS_GUARD_WORKFLOW.relative_to(REPO_ROOT)}: {patterns!r}"
    )


def test_contracts_guard_triggers_include_arkhe_linux_glob() -> None:
    """Garante que `on.push.paths` e `on.pull_request.paths` incluem `tests/test_arkhe_linux*.py`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")

    for trigger in ("push", "pull_request"):
        paths = _extract_trigger_paths(workflow_text, trigger)
        assert ARKHE_LINUX_WORKFLOW_PATH_GLOB in paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
            f"`{ARKHE_LINUX_WORKFLOW_PATH_GLOB}`: {paths!r}"
        )


def test_python_lint_contract_suites_cover_all_arkhe_linux_suites() -> None:
    """Garante que `python-lint.yml` inclui e seleciona 100% das suítes `tests/test_arkhe_linux_*.py`."""
    arkhe_linux_suites = _discover_arkhe_linux_suites_on_disk()
    workflow_text = PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    contract_suites = _extract_python_lint_contract_suites(workflow_text)

    assert ARKHE_LINUX_WORKFLOW_PATH_GLOB in contract_suites, (
        f"FAIL_CLOSED: `{ARKHE_LINUX_WORKFLOW_PATH_GLOB}` ausente em `contract_suites` de "
        f"{PYTHON_LINT_WORKFLOW.relative_to(REPO_ROOT)}: {contract_suites!r}"
    )

    selected = _select_suites_by_repo_globs(contract_suites)
    missing = sorted(set(arkhe_linux_suites) - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) `tests/test_arkhe_linux_*.py` não coberta(s) por "
        f"`contract_suites` em `python-lint.yml`: {missing}"
    )


def test_removing_arkhe_linux_glob_fails_closed_on_real_suites() -> None:
    """Teste negativo anti-vacuidade: remover o glob ARKHE-LINUX deixa suítes reais descobertas."""
    arkhe_linux_suites = _discover_arkhe_linux_suites_on_disk()

    cg_patterns = _extract_contracts_guard_patterns(
        CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    )
    cg_without_linux = tuple(p for p in cg_patterns if p != ARKHE_LINUX_CI_PATTERN)
    cg_uncovered = sorted(
        set(arkhe_linux_suites) - _select_suites_by_tests_dir_patterns(cg_without_linux)
    )
    assert cg_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `test_arkhe_linux*.py` de "
        "contracts-guard.yml deveria deixar suítes ARKHE-LINUX descobertas."
    )

    pl_globs = _extract_python_lint_contract_suites(
        PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    )
    pl_without_linux = tuple(g for g in pl_globs if g != ARKHE_LINUX_WORKFLOW_PATH_GLOB)
    pl_uncovered = sorted(set(arkhe_linux_suites) - _select_suites_by_repo_globs(pl_without_linux))
    assert pl_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `tests/test_arkhe_linux*.py` de "
        "python-lint.yml deveria deixar suítes ARKHE-LINUX descobertas."
    )

    hypothetical_suite = "test_arkhe_linux_future_guard_probe.py"
    assert any(fnmatch.fnmatch(hypothetical_suite, pat) for pat in cg_patterns)
    assert any(fnmatch.fnmatch(f"tests/{hypothetical_suite}", glob) for glob in pl_globs)
