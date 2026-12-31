"""Teste consumidor fail-closed de cobertura CI para suítes `tests/test_windows11*.py`.

Garante que todas as suítes `tests/test_windows11*.py` existentes em disco sejam
efetivamente selecionadas e executadas em:
- `.github/workflows/contracts-guard.yml` (gatilhos `push.paths` e `pull_request.paths`,
  tupla `patterns` do passo de execução fail-closed e dependência `jsonschema==4.23.0`);
- `.github/workflows/python-lint.yml` (array `contract_suites` e `--with jsonschema==4.23.0`).

Usa exclusivamente biblioteca padrão do Python + `pytest` (sem `PyYAML`), preservando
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

WINDOWS11_TEST_GLOB = "test_windows11*.py"
WINDOWS11_WORKFLOW_PATH_GLOB = "tests/test_windows11*.py"
PINNED_JSONSCHEMA = "jsonschema==4.23.0"


def _discover_windows11_suites_on_disk() -> list[str]:
    """Retorna todas as suítes `tests/test_windows11*.py` presentes em disco."""
    return sorted(p.relative_to(REPO_ROOT).as_posix() for p in TESTS_DIR.glob(WINDOWS11_TEST_GLOB))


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


def test_contracts_guard_selects_all_windows11_suites_on_disk() -> None:
    """Falha fechado se qualquer `tests/test_windows11*.py` em disco ficar fora de `contracts-guard.yml`."""
    windows11_suites = _discover_windows11_suites_on_disk()
    assert windows11_suites, (
        "FAIL_CLOSED: nenhuma suíte `tests/test_windows11*.py` encontrada em disco."
    )
    assert f"tests/{Path(__file__).name}" in windows11_suites

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)
    assert WINDOWS11_TEST_GLOB in patterns, (
        f"FAIL_CLOSED: glob `{WINDOWS11_TEST_GLOB}` ausente em `patterns` de "
        f"{CONTRACTS_GUARD_WORKFLOW.relative_to(REPO_ROOT)}: {patterns!r}"
    )

    selected = _select_suites_by_tests_dir_patterns(patterns)
    missing = sorted(set(windows11_suites) - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) `tests/test_windows11*.py` existente(s) em disco não selecionada(s) "
        f"por `contracts-guard.yml`: {missing}"
    )


def test_contracts_guard_triggers_and_jsonschema_pin() -> None:
    """Garante gatilhos `push`/`pull_request` e pin `jsonschema==4.23.0` em `contracts-guard.yml`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")

    for trigger in ("push", "pull_request"):
        paths = _extract_trigger_paths(workflow_text, trigger)
        assert WINDOWS11_WORKFLOW_PATH_GLOB in paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
            f"`{WINDOWS11_WORKFLOW_PATH_GLOB}`: {paths!r}"
        )

    assert PINNED_JSONSCHEMA in workflow_text, (
        f"FAIL_CLOSED: dependência fixada `{PINNED_JSONSCHEMA}` ausente em contracts-guard.yml."
    )
    assert "pytest==9.2.0" in workflow_text, (
        "FAIL_CLOSED: dependência fixada `pytest==9.2.0` ausente em contracts-guard.yml."
    )


def test_python_lint_contract_suites_covers_all_windows11_suites_on_disk() -> None:
    """Garante que `python-lint.yml` inclui e seleciona todas as suítes `tests/test_windows11*.py`."""
    windows11_suites = _discover_windows11_suites_on_disk()
    workflow_text = PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    contract_suites = _extract_python_lint_contract_suites(workflow_text)

    assert WINDOWS11_WORKFLOW_PATH_GLOB in contract_suites, (
        f"FAIL_CLOSED: `{WINDOWS11_WORKFLOW_PATH_GLOB}` ausente em `contract_suites` de "
        f"{PYTHON_LINT_WORKFLOW.relative_to(REPO_ROOT)}: {contract_suites!r}"
    )

    selected = _select_suites_by_repo_globs(contract_suites)
    missing = sorted(set(windows11_suites) - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) `tests/test_windows11*.py` não coberta(s) por `contract_suites` "
        f"em `python-lint.yml`: {missing}"
    )

    assert f"--with {PINNED_JSONSCHEMA}" in workflow_text, (
        f"FAIL_CLOSED: `--with {PINNED_JSONSCHEMA}` ausente na execução de `contract_suites` "
        "em python-lint.yml."
    )


def test_removing_windows11_glob_leaves_real_suites_uncovered() -> None:
    """Teste negativo anti-vacuidade: remover o glob Windows 11 deixa suítes reais descobertas."""
    windows11_suites = _discover_windows11_suites_on_disk()

    cg_patterns = _extract_contracts_guard_patterns(
        CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    )
    cg_without_w11 = tuple(p for p in cg_patterns if p != WINDOWS11_TEST_GLOB)
    cg_uncovered = sorted(
        set(windows11_suites) - _select_suites_by_tests_dir_patterns(cg_without_w11)
    )
    assert cg_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `test_windows11*.py` de "
        "contracts-guard.yml deveria deixar suítes Windows 11 descobertas."
    )

    pl_globs = _extract_python_lint_contract_suites(
        PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    )
    pl_without_w11 = tuple(g for g in pl_globs if g != WINDOWS11_WORKFLOW_PATH_GLOB)
    pl_uncovered = sorted(set(windows11_suites) - _select_suites_by_repo_globs(pl_without_w11))
    assert pl_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `tests/test_windows11*.py` de "
        "python-lint.yml deveria deixar suítes Windows 11 descobertas."
    )

    hypothetical_suite = "test_windows11_future_guard_probe.py"
    assert any(fnmatch.fnmatch(hypothetical_suite, pat) for pat in cg_patterns)
    assert any(fnmatch.fnmatch(f"tests/{hypothetical_suite}", glob) for glob in pl_globs)


def test_contracts_guard_runs_windows11_qualification_gate_cli() -> None:
    """Garante gatilhos e execução `python3 -O --self-test --json` do CLI Windows 11 no CI."""
    cli_rel_path = "scripts/verify_windows11_qualification_gate.py"
    expected_cmd = f"python3 -O {cli_rel_path} --self-test --json"

    assert (REPO_ROOT / cli_rel_path).is_file(), (
        f"FAIL_CLOSED: verificador CLI Windows 11 ausente em disco: {cli_rel_path}"
    )

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    for trigger in ("push", "pull_request"):
        paths = _extract_trigger_paths(workflow_text, trigger)
        assert cli_rel_path in paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
            f"`{cli_rel_path}`: {paths!r}"
        )

    assert expected_cmd in workflow_text, (
        f"FAIL_CLOSED: passo `{expected_cmd}` ausente em .github/workflows/contracts-guard.yml."
    )
