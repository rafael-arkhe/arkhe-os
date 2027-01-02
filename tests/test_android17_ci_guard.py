"""Teste consumidor fail-closed de cobertura CI para suítes Android 17 e GM45K.

Garante que todas as suítes `tests/test_android*.py` e `tests/test_gm45k*.py`
existentes em disco e os scripts validadores Android 17 / GM45K sejam
efetivamente cobertos em:
- `.github/workflows/contracts-guard.yml` (gatilhos `on.push.paths` e
  `on.pull_request.paths` incluindo `scripts/verify_android17_phase1_gate.py`
  e `scripts/verify_gm45k_readonly_inventory.py`, tupla `patterns` do passo de
  execução fail-closed, passos `python3 -O scripts/verify_android17_phase1_gate.py --json`,
  `python3 -O scripts/verify_android17_phase1_gate.py --self-test --json` e
  `python3 -O scripts/verify_gm45k_readonly_inventory.py --self-test --json`
  no job `contracts-guard` e dependências fixadas `pytest==9.2.0` e
  `jsonschema==4.23.0`);
- `.github/workflows/python-lint.yml` (array `contract_suites` para
  `tests/test_android*.py` e `tests/test_gm45k*.py` e pins `--with pytest==9.2.0`
  e `--with jsonschema==4.23.0`).

Usa exclusivamente biblioteca padrão do Python + `pytest` (sem `PyYAML`),
preservando compatibilidade direta com ambos os workflows.
"""

from __future__ import annotations

import ast
import fnmatch
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
PYTHON_LINT_WORKFLOW = REPO_ROOT / ".github/workflows/python-lint.yml"

ANDROID_TEST_GLOB = "test_android*.py"
ANDROID_WORKFLOW_PATH_GLOB = "tests/test_android*.py"
GM45K_TEST_GLOB = "test_gm45k*.py"
GM45K_WORKFLOW_PATH_GLOB = "tests/test_gm45k*.py"
REQUIRED_VALIDATOR_SCRIPTS: tuple[str, ...] = (
    "scripts/verify_android17_homologation_envelope.py",
    "scripts/verify_android17_phase1_gate.py",
    "scripts/verify_android17_spt_txn_and_bridge.py",
    "scripts/verify_gm45k_readonly_inventory.py",
)
REQUIRED_ANDROID17_GATE_CMD = "python3 -O scripts/verify_android17_phase1_gate.py --json"
REQUIRED_ANDROID17_SELF_TEST_CMD = (
    "python3 -O scripts/verify_android17_phase1_gate.py --self-test --json"
)
REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD = (
    "python3 -O scripts/verify_android17_homologation_envelope.py --self-test --json"
)
REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD = (
    "python3 -O scripts/verify_android17_spt_txn_and_bridge.py --self-test --json"
)
REQUIRED_GM45K_SELF_TEST_CMD = (
    "python3 -O scripts/verify_gm45k_readonly_inventory.py --self-test --json"
)
REQUIRED_CONTRACTS_GUARD_OPTIMIZED_COMMANDS: tuple[str, ...] = (
    REQUIRED_ANDROID17_GATE_CMD,
    REQUIRED_ANDROID17_SELF_TEST_CMD,
    REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD,
    REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD,
    REQUIRED_GM45K_SELF_TEST_CMD,
)

PINNED_PYTEST = "pytest==9.2.0"
PINNED_JSONSCHEMA = "jsonschema==4.23.0"


def _discover_suites_on_disk(glob_pattern: str) -> list[str]:
    """Retorna todas as suítes em `tests/` que casam com `glob_pattern`."""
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


def _extract_job_run_commands(workflow_text: str, job_name: str) -> tuple[str, ...]:
    """Extrai comandos `run:` ativos (não comentados) de um job específico sem depender de `PyYAML`."""
    lines = workflow_text.splitlines()
    in_jobs = False
    in_target_job = False
    job_indent = -1
    collected: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_jobs:
            if indent == 0 and stripped == "jobs:":
                in_jobs = True
            continue

        if indent == 0:
            break

        if not in_target_job:
            if stripped == f"{job_name}:":
                in_target_job = True
                job_indent = indent
            continue

        if indent <= job_indent:
            break

        run_line = stripped[2:].lstrip() if stripped.startswith("- ") else stripped
        if run_line.startswith("run:"):
            cmd = run_line[len("run:") :].strip().strip("'\"")
            if cmd and cmd not in {"|", "|-", "|+", ">", ">-", ">+"}:
                collected.append(cmd)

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


def test_contracts_guard_covers_android17_and_gm45k_suites() -> None:
    """Falha fechado se qualquer `tests/test_android*.py` ou `tests/test_gm45k*.py` ficar fora de `contracts-guard.yml`."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)

    assert android_suites, (
        "FAIL_CLOSED: nenhuma suíte `tests/test_android*.py` encontrada em disco."
    )
    assert gm45k_suites, "FAIL_CLOSED: nenhuma suíte `tests/test_gm45k*.py` encontrada em disco."
    assert f"tests/{Path(__file__).name}" in android_suites
    assert "tests/test_gm45k_factory_kernel_binder_baseline.py" in gm45k_suites

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)

    for required_glob in (ANDROID_TEST_GLOB, GM45K_TEST_GLOB):
        assert required_glob in patterns, (
            f"FAIL_CLOSED: glob `{required_glob}` ausente em `patterns` de "
            f"{CONTRACTS_GUARD_WORKFLOW.relative_to(REPO_ROOT)}: {patterns!r}"
        )

    selected = _select_suites_by_tests_dir_patterns(patterns)
    expected = set(android_suites) | set(gm45k_suites)
    missing = sorted(expected - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) Android 17 / GM45K existente(s) em disco não selecionada(s) "
        f"por `contracts-guard.yml`: {missing}"
    )


def test_contracts_guard_triggers_and_pinned_dependencies() -> None:
    """Garante gatilhos `push`/`pull_request` (suítes e scripts validadores) e pins `pytest==9.2.0` + `jsonschema==4.23.0`."""
    for script_rel_path in REQUIRED_VALIDATOR_SCRIPTS:
        assert (REPO_ROOT / script_rel_path).is_file(), (
            f"FAIL_CLOSED: script validador obrigatório ausente em disco: {script_rel_path}"
        )

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")

    required_trigger_paths = (
        ANDROID_WORKFLOW_PATH_GLOB,
        GM45K_WORKFLOW_PATH_GLOB,
        *REQUIRED_VALIDATOR_SCRIPTS,
    )
    for trigger in ("push", "pull_request"):
        paths = _extract_trigger_paths(workflow_text, trigger)
        for required_path in required_trigger_paths:
            assert required_path in paths, (
                f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
                f"`{required_path}`: {paths!r}"
            )

    assert PINNED_PYTEST in workflow_text, (
        f"FAIL_CLOSED: dependência fixada `{PINNED_PYTEST}` ausente em contracts-guard.yml."
    )
    assert PINNED_JSONSCHEMA in workflow_text, (
        f"FAIL_CLOSED: dependência fixada `{PINNED_JSONSCHEMA}` ausente em contracts-guard.yml."
    )


def test_contracts_guard_runs_android17_and_gm45k_validators_under_python_optimized() -> None:
    """Exige execução direta sob `python3 -O` dos validadores Android 17 e GM45K no job `contracts-guard`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")
    assert run_commands, (
        "FAIL_CLOSED: nenhum comando `run:` encontrado no job `contracts-guard` de contracts-guard.yml."
    )

    for required_cmd in REQUIRED_CONTRACTS_GUARD_OPTIMIZED_COMMANDS:
        assert required_cmd in run_commands, (
            f"FAIL_CLOSED: comando obrigatório sob python3 -O ausente no job `contracts-guard` "
            f"de contracts-guard.yml: `{required_cmd}` (encontrados: {run_commands!r})"
        )

    # Teste negativo anti-vacuidade: comentar ou remover qualquer um dos dois comandos deixa-o descoberto
    for required_cmd in REQUIRED_CONTRACTS_GUARD_OPTIMIZED_COMMANDS:
        commented_out = workflow_text.replace(f"run: {required_cmd}", f"# run: {required_cmd}")
        assert required_cmd not in _extract_job_run_commands(commented_out, "contracts-guard"), (
            f"FAIL_CLOSED: mutação negativa inválida — comentar `{required_cmd}` deve falhar a verificação."
        )
        commands_without = tuple(cmd for cmd in run_commands if cmd != required_cmd)
        assert required_cmd not in commands_without
        assert len(commands_without) == len(run_commands) - 1


def test_contracts_guard_invokes_android17_phase1_gate_under_python_O() -> None:
    """Falha fechado se `contracts-guard.yml` deixar de executar `verify_android17_phase1_gate.py` sob `python3 -O`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")

    assert REQUIRED_ANDROID17_GATE_CMD in run_commands, (
        "FAIL_CLOSED: job `contracts-guard` em .github/workflows/contracts-guard.yml deve "
        f"executar `{REQUIRED_ANDROID17_GATE_CMD}` (comandos encontrados: {run_commands!r})."
    )

    commented_out = workflow_text.replace(
        f"run: {REQUIRED_ANDROID17_GATE_CMD}",
        f"# run: {REQUIRED_ANDROID17_GATE_CMD}",
    )
    assert REQUIRED_ANDROID17_GATE_CMD not in _extract_job_run_commands(
        commented_out, "contracts-guard"
    ), (
        "FAIL_CLOSED: mutação negativa inválida — comentar o step de "
        "`verify_android17_phase1_gate.py` deve falhar a verificação."
    )


def test_contracts_guard_runs_android17_phase1_gate_self_test_optimized() -> None:
    """Exige `verify_android17_phase1_gate.py --self-test --json` sob `python3 -O` em `contracts-guard.yml` e valida sua execução."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")

    assert REQUIRED_ANDROID17_SELF_TEST_CMD in run_commands, (
        "FAIL_CLOSED: job `contracts-guard` em .github/workflows/contracts-guard.yml deve "
        f"executar `{REQUIRED_ANDROID17_SELF_TEST_CMD}` (comandos encontrados: {run_commands!r})."
    )

    commented_out = workflow_text.replace(
        f"run: {REQUIRED_ANDROID17_SELF_TEST_CMD}",
        f"# run: {REQUIRED_ANDROID17_SELF_TEST_CMD}",
    )
    assert REQUIRED_ANDROID17_SELF_TEST_CMD not in _extract_job_run_commands(
        commented_out, "contracts-guard"
    ), (
        "FAIL_CLOSED: mutação negativa inválida — comentar o passo `--self-test` de "
        "`verify_android17_phase1_gate.py` deve falhar a verificação."
    )

    script_path = REPO_ROOT / "scripts/verify_android17_phase1_gate.py"
    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"FAIL_CLOSED: `{REQUIRED_ANDROID17_SELF_TEST_CMD}` falhou (rc={proc.returncode}): "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout)
    assert payload.get("passed") is True, (
        f"FAIL_CLOSED: relatório JSON de `--self-test` deve reportar passed=True: {payload!r}"
    )

    checks_by_id = {item["gate_id"]: item for item in payload.get("checks", [])}
    assert "A17-SELF-TEST" in checks_by_id, (
        "FAIL_CLOSED: check `A17-SELF-TEST` ausente na saída de `--self-test --json`."
    )
    self_test_check = checks_by_id["A17-SELF-TEST"]
    assert self_test_check.get("status") == "PASS"
    assert self_test_check.get("code") == "OK"
    assert self_test_check.get("details", {}).get("python_optimize") is True

    vectors_by_name = {
        vec["name"]: vec for vec in self_test_check.get("details", {}).get("vectors", [])
    }
    for required_vector in (
        "reject_kernel_changed_path",
        "reject_update_engine_changed_path",
        "reject_existing_kernel_directory",
        "reject_existing_update_engine_directory",
        "reject_forbidden_system_sepolicy_te",
        "reject_hardcoded_soc_reference_in_phase1_contract",
        "reject_gm45k_grizzly_malibu_changed_paths",
        "reject_gm45k_grizzly_malibu_content_in_aidl",
        "reject_mutation_method_in_interface",
    ):
        assert required_vector in vectors_by_name, (
            f"FAIL_CLOSED: vetor estrutural obrigatório ausente em `--self-test`: {required_vector}"
        )
        assert vectors_by_name[required_vector].get("passed") is True, (
            f"FAIL_CLOSED: vetor estrutural reprovado em `--self-test`: "
            f"{vectors_by_name[required_vector]!r}"
        )


def test_contracts_guard_runs_android17_homologation_envelope_self_test_optimized() -> None:
    """Exige `verify_android17_homologation_envelope.py --self-test --json` sob `python3 -O` em `contracts-guard.yml`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")

    assert REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD in run_commands, (
        "FAIL_CLOSED: job `contracts-guard` em .github/workflows/contracts-guard.yml deve "
        f"executar `{REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD}` "
        f"(comandos encontrados: {run_commands!r})."
    )

    commented_out = workflow_text.replace(
        f"run: {REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD}",
        f"# run: {REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD}",
    )
    assert REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD not in _extract_job_run_commands(
        commented_out, "contracts-guard"
    ), (
        "FAIL_CLOSED: mutação negativa inválida — comentar o passo `--self-test` de "
        "`verify_android17_homologation_envelope.py` deve falhar a verificação."
    )

    script_path = REPO_ROOT / "scripts/verify_android17_homologation_envelope.py"
    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"FAIL_CLOSED: `{REQUIRED_ANDROID17_HOMOLOGATION_ENVELOPE_SELF_TEST_CMD}` falhou "
        f"(rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout)
    assert payload.get("passed") is True
    assert payload.get("python_optimize") is True
    assert payload.get("self_test_summary", {}).get("negative_vectors", 0) >= 8


def test_contracts_guard_runs_android17_spt_txn_verifier_self_test_optimized() -> None:
    """Exige `verify_android17_spt_txn_and_bridge.py --self-test --json` sob `python3 -O` em `contracts-guard.yml`."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")

    assert REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD in run_commands, (
        "FAIL_CLOSED: job `contracts-guard` em .github/workflows/contracts-guard.yml deve "
        f"executar `{REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD}` "
        f"(comandos encontrados: {run_commands!r})."
    )

    commented_out = workflow_text.replace(
        f"run: {REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD}",
        f"# run: {REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD}",
    )
    assert REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD not in _extract_job_run_commands(
        commented_out, "contracts-guard"
    ), (
        "FAIL_CLOSED: mutação negativa inválida — comentar o passo `--self-test` de "
        "`verify_android17_spt_txn_and_bridge.py` deve falhar a verificação."
    )

    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"FAIL_CLOSED: `{REQUIRED_ANDROID17_SPT_TXN_SELF_TEST_CMD}` falhou "
        f"(rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout)
    assert payload.get("passed") is True
    assert payload.get("python_optimize") is True
    summary = payload.get("self_test_summary", {})
    assert summary.get("total_vectors", 0) >= 10
    assert summary.get("positive_vectors", 0) >= 2
    assert summary.get("negative_vectors", 0) >= 8
    assert summary.get("passed_vectors") == summary.get("total_vectors")


def test_python_lint_contract_suites_covers_all_android_and_gm45k_suites_on_disk() -> None:
    """Garante que `python-lint.yml` inclui e seleciona todas as suítes `tests/test_android*.py` e `tests/test_gm45k*.py`."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)
    workflow_text = PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    contract_suites = _extract_python_lint_contract_suites(workflow_text)

    for required_glob in (ANDROID_WORKFLOW_PATH_GLOB, GM45K_WORKFLOW_PATH_GLOB):
        assert required_glob in contract_suites, (
            f"FAIL_CLOSED: `{required_glob}` ausente em `contract_suites` de "
            f"{PYTHON_LINT_WORKFLOW.relative_to(REPO_ROOT)}: {contract_suites!r}"
        )

    selected = _select_suites_by_repo_globs(contract_suites)
    expected = set(android_suites) | set(gm45k_suites)
    missing = sorted(expected - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) Android 17 / GM45K não coberta(s) por `contract_suites` "
        f"em `python-lint.yml`: {missing}"
    )

    assert f"--with {PINNED_PYTEST}" in workflow_text, (
        f"FAIL_CLOSED: `--with {PINNED_PYTEST}` ausente na execução de `contract_suites` "
        "em python-lint.yml."
    )
    assert f"--with {PINNED_JSONSCHEMA}" in workflow_text, (
        f"FAIL_CLOSED: `--with {PINNED_JSONSCHEMA}` ausente na execução de `contract_suites` "
        "em python-lint.yml."
    )


def test_removing_android_or_gm45k_glob_leaves_real_suites_uncovered() -> None:
    """Teste negativo anti-vacuidade: remover os globs Android 17 ou GM45K deixa suítes reais descobertas."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)

    cg_patterns = _extract_contracts_guard_patterns(
        CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    )

    cg_without_android = tuple(p for p in cg_patterns if p != ANDROID_TEST_GLOB)
    android_uncovered = sorted(
        set(android_suites) - _select_suites_by_tests_dir_patterns(cg_without_android)
    )
    assert android_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `test_android*.py` de "
        "contracts-guard.yml deveria deixar suítes Android 17 descobertas."
    )

    cg_without_gm45k = tuple(p for p in cg_patterns if p != GM45K_TEST_GLOB)
    gm45k_uncovered = sorted(
        set(gm45k_suites) - _select_suites_by_tests_dir_patterns(cg_without_gm45k)
    )
    assert gm45k_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `test_gm45k*.py` de "
        "contracts-guard.yml deveria deixar suítes GM45K descobertas."
    )

    pl_globs = _extract_python_lint_contract_suites(
        PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    )
    pl_without_android = tuple(g for g in pl_globs if g != ANDROID_WORKFLOW_PATH_GLOB)
    pl_uncovered = sorted(set(android_suites) - _select_suites_by_repo_globs(pl_without_android))
    assert pl_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `tests/test_android*.py` de "
        "python-lint.yml deveria deixar suítes Android 17 descobertas."
    )

    pl_without_gm45k = tuple(g for g in pl_globs if g != GM45K_WORKFLOW_PATH_GLOB)
    pl_gm45k_uncovered = sorted(set(gm45k_suites) - _select_suites_by_repo_globs(pl_without_gm45k))
    assert pl_gm45k_uncovered, (
        "FAIL_CLOSED: mutação negativa inválida — remover `tests/test_gm45k*.py` de "
        "python-lint.yml deveria deixar suítes GM45K descobertas."
    )

    cg_workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_trigger_paths(cg_workflow_text, trigger)
        for validator_script in REQUIRED_VALIDATOR_SCRIPTS:
            paths_without_script = tuple(p for p in trigger_paths if p != validator_script)
            assert not any(
                fnmatch.fnmatch(validator_script, pattern) for pattern in paths_without_script
            ), (
                f"FAIL_CLOSED: mutação negativa inválida — remover `{validator_script}` de "
                f"`on.{trigger}.paths` em contracts-guard.yml deveria deixar o script descoberto."
            )

    hypothetical_android = "test_android17_future_guard_probe.py"
    hypothetical_gm45k = "test_gm45k_future_guard_probe.py"
    assert any(fnmatch.fnmatch(hypothetical_android, pat) for pat in cg_patterns)
    assert any(fnmatch.fnmatch(hypothetical_gm45k, pat) for pat in cg_patterns)
    assert any(fnmatch.fnmatch(f"tests/{hypothetical_android}", glob) for glob in pl_globs)
    assert any(fnmatch.fnmatch(f"tests/{hypothetical_gm45k}", glob) for glob in pl_globs)


def _load_phase1_gate_module() -> ModuleType:
    """Carrega dinamicamente `scripts/verify_android17_phase1_gate.py` para testes consumidores."""
    script_path = REPO_ROOT / "scripts/verify_android17_phase1_gate.py"
    assert script_path.is_file(), (
        f"FAIL_CLOSED: script obrigatório ausente: {script_path.relative_to(REPO_ROOT)}"
    )
    module_name = "_verify_android17_phase1_gate_ci_guard"
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    assert spec is not None and spec.loader is not None, (
        f"FAIL_CLOSED: não foi possível carregar {script_path}."
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def test_phase1_gate_rejects_gm45k_grizzly_malibu_forbidden_paths() -> None:
    """Teste consumidor fail-closed: rejeita caminhos com tokens gm45k, grizzly e malibu."""
    gate = _load_phase1_gate_module()

    forbidden_cases = (
        ("gm45k", "device/arkhe/common/gm45k.bp"),
        ("grizzly", "device/arkhe/common/grizzly_overlay.xml"),
        ("malibu", "device/arkhe/common/malibu_hal.aidl"),
    )

    for token, forbidden_path in forbidden_cases:
        assert token in gate.FORBIDDEN_DEVICE_SOC_TOKENS, (
            f"FAIL_CLOSED: token proibido `{token}` ausente em FORBIDDEN_DEVICE_SOC_TOKENS."
        )

        direct_errors: list[str] = []
        gate._check_forbidden_changed_path(forbidden_path, direct_errors)
        assert direct_errors, (
            f"FAIL_CLOSED: _check_forbidden_changed_path aceitou caminho proibido {forbidden_path!r}."
        )
        assert any(
            f"({token})" in err and "DEVICE_TARGET_NOT_SELECTED" in err for err in direct_errors
        ), (
            f"FAIL_CLOSED: erro esperado com `({token})` e `DEVICE_TARGET_NOT_SELECTED` "
            f"ausente para {forbidden_path!r}: {direct_errors!r}"
        )

        result = gate.validate_gki_kmi_non_interference(REPO_ROOT, changed_paths=[forbidden_path])
        assert result.status == "FAIL" and result.code == "FAIL_CLOSED", (
            f"FAIL_CLOSED: validate_gki_kmi_non_interference não reprovou {forbidden_path!r}: "
            f"status={result.status!r} code={result.code!r}"
        )
        assert any(
            f"({token})" in err and "DEVICE_TARGET_NOT_SELECTED" in err for err in result.errors
        ), (
            f"FAIL_CLOSED: resultado de validate_gki_kmi_non_interference sem token `({token})` "
            f"para {forbidden_path!r}: {result.errors!r}"
        )

    clean_errors: list[str] = []
    gate._check_forbidden_changed_path("device/arkhe/common/aidl/Android.bp", clean_errors)
    assert clean_errors == [], (
        f"FAIL_CLOSED: caminho neutro em device/arkhe/common/ gerou falso-positivo: {clean_errors!r}"
    )


@pytest.mark.parametrize(
    ("token", "changed_path"),
    [
        ("gm45k", "device/arkhe/common/gm45k.bp"),
        ("grizzly", "device/arkhe/common/grizzly_overlay.xml"),
        ("malibu", "device/arkhe/common/malibu_hal.aidl"),
    ],
)
def test_phase1_gate_rejects_gm45k_grizzly_malibu_changed_paths(
    token: str,
    changed_path: str,
) -> None:
    """Teste consumidor: caminhos com gm45k/grizzly/malibu devem falhar com A17-B03 sob DEVICE_TARGET_NOT_SELECTED."""
    gate = _load_phase1_gate_module()

    direct_errors: list[str] = []
    gate._check_forbidden_changed_path(changed_path, direct_errors)
    assert any(
        "A17-B03" in err and "DEVICE_TARGET_NOT_SELECTED" in err and f"({token})" in err
        for err in direct_errors
    ), (
        f"FAIL_CLOSED: _check_forbidden_changed_path não rejeitou {changed_path!r} "
        f"com A17-B03/DEVICE_TARGET_NOT_SELECTED ({token}): {direct_errors!r}"
    )

    result = gate.validate_gki_kmi_non_interference(REPO_ROOT, changed_paths=[changed_path])
    assert result.status == "FAIL", (
        f"FAIL_CLOSED: validate_gki_kmi_non_interference deveria falhar para {changed_path!r}."
    )
    assert any(
        "A17-B03" in err and "DEVICE_TARGET_NOT_SELECTED" in err and f"({token})" in err
        for err in result.errors
    ), f"FAIL_CLOSED: erro A17-B03 esperado ausente para {changed_path!r}: {result.errors!r}"


def test_phase1_gate_allows_non_device_gm45k_script_paths() -> None:
    """Caminhos de governança fora de device/sepolicy/vendor não devem gerar falso positivo A17-B03."""
    gate = _load_phase1_gate_module()

    direct_errors: list[str] = []
    gate._check_forbidden_changed_path("scripts/verify_gm45k_readonly_inventory.py", direct_errors)
    assert direct_errors == []


@pytest.mark.parametrize(
    ("codename", "expected_label"),
    [
        ("GM45K", "referência a GM45K"),
        ("grizzly", "referência a grizzly"),
        ("malibu", "referência a malibu"),
    ],
)
def test_phase1_gate_rejects_gm45k_grizzly_malibu_in_aidl_content(
    tmp_path: Path,
    codename: str,
    expected_label: str,
) -> None:
    """Teste consumidor: conteúdo .aidl citando GM45K/grizzly/malibu deve falhar com A17-B03."""
    gate = _load_phase1_gate_module()

    ws = tmp_path / f"aidl_{codename.lower()}"
    shutil.copytree(REPO_ROOT / gate.AIDL_ROOT_REL, ws / gate.AIDL_ROOT_REL)

    aidl_file = ws / gate.AIDL_PKG_DIR_REL / "IUpdateManager.aidl"
    original_text = aidl_file.read_text(encoding="utf-8")
    aidl_file.write_text(
        original_text + f"\n// Referência proibida de hardware alvo: {codename}\n",
        encoding="utf-8",
    )

    result = gate.validate_gki_kmi_non_interference(ws)
    assert result.status == "FAIL", (
        f"FAIL_CLOSED: conteúdo .aidl com {codename!r} deveria falhar em A17-B03."
    )
    assert any(
        "A17-B03" in err and expected_label in err and "IUpdateManager.aidl" in err
        for err in result.errors
    ), (
        f"FAIL_CLOSED: erro A17-B03 ({expected_label}) esperado ausente para {codename!r}: "
        f"{result.errors!r}"
    )
