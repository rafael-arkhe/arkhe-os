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
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
PYTHON_LINT_WORKFLOW = REPO_ROOT / ".github/workflows/python-lint.yml"
PACKAGING_WORKFLOW = REPO_ROOT / ".github/workflows/packaging.yml"
ARKHE_LINUX_CLI_VERIFIER_REL_PATH = "tools/scripts/verify_arkhe_linux_contracts.py"
ARKHE_LINUX_CLI_VERIFIER = REPO_ROOT / ARKHE_LINUX_CLI_VERIFIER_REL_PATH

ARKHE_LINUX_DISK_GLOB = "test_arkhe_linux_*.py"
ARKHE_LINUX_CI_PATTERN = "test_arkhe_linux*.py"
ARKHE_LINUX_WORKFLOW_PATH_GLOB = "tests/test_arkhe_linux*.py"
PACKAGING_WORKFLOW_PATH_GLOB = "packaging/**"
PACKAGING_CONTRACT_SUITE_REL_PATH = "tests/test_arkhe_linux_packaging_supply_chain_contract.py"


def _load_arkhe_linux_verifier_module() -> Any:
    """Importa dinamicamente `tools/scripts/verify_arkhe_linux_contracts.py`."""
    spec = importlib.util.spec_from_file_location(
        "verify_arkhe_linux_contracts", ARKHE_LINUX_CLI_VERIFIER
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_arkhe_linux_contracts"] = module
    spec.loader.exec_module(module)
    return module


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


def test_contracts_guard_triggers_on_packaging_changes() -> None:
    """Garante que alterações em `packaging/**` acionam `contracts-guard.yml` (contrato e locks)."""
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    real_packaging_files = (
        "packaging/debian/control",
        "packaging/debian/rules",
    )
    for rel_path in real_packaging_files:
        assert (REPO_ROOT / rel_path).is_file(), (
            f"FAIL_CLOSED: artefato real de packaging ausente em disco: {rel_path}"
        )

    for trigger in ("push", "pull_request"):
        paths = _extract_trigger_paths(workflow_text, trigger)
        assert PACKAGING_WORKFLOW_PATH_GLOB in paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
            f"`{PACKAGING_WORKFLOW_PATH_GLOB}`: {paths!r}"
        )
        paths_without_packaging = tuple(p for p in paths if p != PACKAGING_WORKFLOW_PATH_GLOB)
        for rel_path in real_packaging_files:
            assert any(fnmatch.fnmatch(rel_path, pat) for pat in paths), (
                f"FAIL_CLOSED: `{rel_path}` não é coberto por `on.{trigger}.paths`."
            )
            assert not any(fnmatch.fnmatch(rel_path, pat) for pat in paths_without_packaging), (
                f"FAIL_CLOSED: mutação negativa inválida — remover `{PACKAGING_WORKFLOW_PATH_GLOB}` "
                f"de `on.{trigger}.paths` deveria deixar `{rel_path}` descoberto."
            )

    patterns = _extract_contracts_guard_patterns(workflow_text)
    selected = _select_suites_by_tests_dir_patterns(patterns)
    assert PACKAGING_CONTRACT_SUITE_REL_PATH in selected, (
        "FAIL_CLOSED: suíte de empacotamento ausente da seleção de `contracts-guard.yml`: "
        f"{PACKAGING_CONTRACT_SUITE_REL_PATH}"
    )

    expected_cmd = f"python3 -O {ARKHE_LINUX_CLI_VERIFIER_REL_PATH} --self-test --check-locks"
    assert expected_cmd in workflow_text, (
        "FAIL_CLOSED: verificador CLI `--check-locks` ausente em `contracts-guard.yml` "
        f"(esperado `{expected_cmd}`)."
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


def test_python_lint_contract_suites_cover_cli_verifier_suite() -> None:
    """Teste consumidor: garante que `python-lint.yml` inclui `tests/test_verify_arkhe_linux_contracts.py` em `contract_suites`."""
    cli_suite_rel = "tests/test_verify_arkhe_linux_contracts.py"
    assert (REPO_ROOT / cli_suite_rel).is_file(), (
        f"FAIL_CLOSED: suíte do verificador CLI ausente em disco: {cli_suite_rel}"
    )

    workflow_text = PYTHON_LINT_WORKFLOW.read_text(encoding="utf-8")
    contract_suites = _extract_python_lint_contract_suites(workflow_text)
    assert cli_suite_rel in contract_suites, (
        f"FAIL_CLOSED: `{cli_suite_rel}` ausente em `contract_suites` de "
        f"{PYTHON_LINT_WORKFLOW.relative_to(REPO_ROOT)}: {contract_suites!r}"
    )

    selected = _select_suites_by_repo_globs(contract_suites)
    assert cli_suite_rel in selected, (
        f"FAIL_CLOSED: `{cli_suite_rel}` não foi selecionada por `contract_suites` em `python-lint.yml`."
    )

    # Anti-vacuidade: remover a entrada de contract_suites deixa a suíte descoberta
    without_cli = tuple(g for g in contract_suites if g != cli_suite_rel)
    assert cli_suite_rel not in _select_suites_by_repo_globs(without_cli), (
        "FAIL_CLOSED: mutação negativa inválida — remover `tests/test_verify_arkhe_linux_contracts.py` "
        "de `contract_suites` deveria deixar a suíte descoberta."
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


def test_cli_verifier_self_test_and_ci_wiring(tmp_path: Path) -> None:
    """Executa o verificador CLI offline sob `python3 -O` e audita sua fiação no CI."""
    assert ARKHE_LINUX_CLI_VERIFIER.is_file(), (
        f"FAIL_CLOSED: verificador CLI ausente em disco: {ARKHE_LINUX_CLI_VERIFIER_REL_PATH}"
    )

    # 1. Garantia estrutural de compatibilidade com `python3 -O`: zero instruções `assert`
    source = ARKHE_LINUX_CLI_VERIFIER.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=ARKHE_LINUX_CLI_VERIFIER_REL_PATH)
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_lines, (
        f"FAIL_CLOSED: `{ARKHE_LINUX_CLI_VERIFIER_REL_PATH}` contém `assert` nas linhas "
        f"{assert_lines}; verificadores executados sob `python3 -O` devem falhar fechado sem `assert`."
    )

    # 2. Execução positiva offline com `--self-test --check-locks --json` sob `-O`
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(ARKHE_LINUX_CLI_VERIFIER),
            "--self-test",
            "--check-locks",
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        "FAIL_CLOSED: verificador CLI ARKHE-LINUX falhou sob `-O`.\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    report = json.loads(proc.stdout)
    assert report["status"] == "PASS"
    checks = {item["check"]: item for item in report["results"]}
    assert checks["self_test"]["status"] == "PASS"
    assert checks["locks"]["status"] == "PASS"
    verify_arkhe_linux_contracts = _load_arkhe_linux_verifier_module()
    lock_contracts = verify_arkhe_linux_contracts.ARKHE_LINUX_LOCK_CONTRACTS
    assert len(lock_contracts) >= 15, (
        "FAIL_CLOSED: piso mínimo de contratos em ARKHE_LINUX_LOCK_CONTRACTS violado "
        f"(obtido={len(lock_contracts)}, esperado>=15)."
    )
    for required_contract in (
        Path("docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md"),
        Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"),
        Path("docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md"),
    ):
        assert required_contract in lock_contracts, (
            "FAIL_CLOSED: contrato obrigatório ausente em ARKHE_LINUX_LOCK_CONTRACTS: "
            f"{required_contract.as_posix()}"
        )
    assert checks["locks"]["contracts_checked"] == len(lock_contracts)

    # 3. Caminhos negativos fail-closed via subprocesso sob `-O`
    no_mode = subprocess.run(
        [sys.executable, "-O", str(ARKHE_LINUX_CLI_VERIFIER), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_mode.returncode != 0, "FAIL_CLOSED: CLI sem modo explícito não pode retornar 0."
    assert json.loads(no_mode.stdout)["status"] == "FAIL"

    missing_repo = subprocess.run(
        [
            sys.executable,
            "-O",
            str(ARKHE_LINUX_CLI_VERIFIER),
            "--repo-root",
            str(tmp_path),
            "--check-locks",
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_repo.returncode != 0, (
        "FAIL_CLOSED: `--check-locks` em diretório vazio deveria falhar fechado."
    )
    missing_report = json.loads(missing_repo.stdout)
    assert missing_report["status"] == "FAIL"
    assert "FAIL_CLOSED" in missing_report["error"]

    bad_manifest_path = tmp_path / "invalid_dns_manifest.json"
    bad_manifest_path.write_text(
        json.dumps({"schema_id": "ARKHE-LINUX-DNS-VALIDATION-MANIFEST", "extra": True}),
        encoding="utf-8",
    )
    bad_manifest = subprocess.run(
        [
            sys.executable,
            "-O",
            str(ARKHE_LINUX_CLI_VERIFIER),
            "--verify-dns-manifest",
            str(bad_manifest_path),
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_manifest.returncode != 0, (
        "FAIL_CLOSED: `--verify-dns-manifest` inválido deveria falhar fechado."
    )
    assert json.loads(bad_manifest.stdout)["status"] == "FAIL"

    # 4. Fiação obrigatória em `.github/workflows/contracts-guard.yml`
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    for trigger in ("push", "pull_request"):
        paths = _extract_trigger_paths(workflow_text, trigger)
        assert ARKHE_LINUX_CLI_VERIFIER_REL_PATH in paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml deve incluir "
            f"`{ARKHE_LINUX_CLI_VERIFIER_REL_PATH}`."
        )

    expected_cmd = f"python3 -O {ARKHE_LINUX_CLI_VERIFIER_REL_PATH} --self-test --check-locks"
    assert expected_cmd in workflow_text, (
        "FAIL_CLOSED: passo do verificador CLI ARKHE-LINUX ausente em "
        f"contracts-guard.yml (esperado `{expected_cmd}`)."
    )


def _extract_job_block(workflow_text: str, job_name: str) -> str:
    """Extrai o bloco YAML de um job sob `jobs:` sem depender de `PyYAML`."""
    lines = workflow_text.splitlines()
    in_jobs = False
    in_target_job = False
    job_indent = -1
    collected: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_jobs:
            if indent == 0 and stripped == "jobs:":
                in_jobs = True
            continue

        if stripped and not stripped.startswith("#") and indent == 0:
            break

        if not in_target_job:
            if stripped == f"{job_name}:":
                in_target_job = True
                job_indent = indent
                collected.append(raw_line)
            continue

        if stripped and not stripped.startswith("#") and indent <= job_indent:
            break
        collected.append(raw_line)

    if not collected:
        raise ValueError(f"FAIL_CLOSED: job `{job_name}` não encontrado no workflow.")
    return "\n".join(collected)


def _validate_packaging_workflow_arkhe_linux_guards(workflow_text: str) -> None:
    """Valida em modo fail-closed que `packaging-lint` executa as guardas ARKHE-LINUX."""
    job_block = _extract_job_block(workflow_text, "packaging-lint")
    errors: list[str] = []

    if not re.search(r"uses:\s*actions/setup-python@[0-9a-f]{40}\b", job_block):
        errors.append(
            "`actions/setup-python` pinado por SHA de 40 caracteres ausente em packaging-lint"
        )

    for pinned_dep in ("pytest==9.2.0", "jsonschema==4.23.0"):
        if pinned_dep not in job_block:
            errors.append(f"dependência pinada ausente em packaging-lint: {pinned_dep}")

    expected_pytest_cmd = (
        "pytest tests/test_arkhe_linux_packaging_supply_chain_contract.py "
        "tests/test_arkhe_linux_boot_integrity_contract.py -v"
    )
    if expected_pytest_cmd not in job_block:
        errors.append(
            f"comando pytest ARKHE-LINUX ausente em packaging-lint (esperado `{expected_pytest_cmd}`)"
        )

    expected_cli_cmd = f"python3 -O {ARKHE_LINUX_CLI_VERIFIER_REL_PATH} --check-locks"
    if expected_cli_cmd not in job_block:
        errors.append(
            f"comando CLI sob python3 -O ausente em packaging-lint (esperado `{expected_cli_cmd}`)"
        )

    for line in job_block.splitlines():
        if (
            "test_arkhe_linux_packaging_supply_chain_contract.py" in line
            or "verify_arkhe_linux_contracts.py" in line
        ) and "|| true" in line:
            errors.append(f"mascaramento de falha `|| true` proibido na linha: {line.strip()}")

    if "continue-on-error: true" in job_block:
        errors.append("`continue-on-error: true` proibido em packaging-lint")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: guarda ARKHE-LINUX ausente ou enfraquecida em packaging.yml:\n - {joined}"
        )


def test_packaging_workflow_enforces_arkhe_linux_guards() -> None:
    """Teste consumidor: garante que `.github/workflows/packaging.yml` invoca as guardas ARKHE-LINUX e `--check-locks` sob `python3 -O`."""
    assert PACKAGING_WORKFLOW.is_file(), (
        "FAIL_CLOSED: workflow `.github/workflows/packaging.yml` ausente em disco."
    )
    workflow_text = PACKAGING_WORKFLOW.read_text(encoding="utf-8")
    _validate_packaging_workflow_arkhe_linux_guards(workflow_text)

    # Mutações negativas anti-vacuidade: remover qualquer guarda ou pin deve falhar fechado
    for token_to_remove in (
        "pytest==9.2.0",
        "jsonschema==4.23.0",
        "pytest tests/test_arkhe_linux_packaging_supply_chain_contract.py "
        "tests/test_arkhe_linux_boot_integrity_contract.py -v",
        f"python3 -O {ARKHE_LINUX_CLI_VERIFIER_REL_PATH} --check-locks",
    ):
        tampered = workflow_text.replace(token_to_remove, "REMOVED_BY_NEGATIVE_TEST")
        assert tampered != workflow_text
        try:
            _validate_packaging_workflow_arkhe_linux_guards(tampered)
        except ValueError as exc:
            assert "FAIL_CLOSED" in str(exc)
        else:
            raise AssertionError(
                f"FAIL_CLOSED: mutação negativa deveria falhar ao remover `{token_to_remove}`."
            )

    without_optimize = workflow_text.replace(
        f"python3 -O {ARKHE_LINUX_CLI_VERIFIER_REL_PATH} --check-locks",
        f"python3 {ARKHE_LINUX_CLI_VERIFIER_REL_PATH} --check-locks",
    )
    assert without_optimize != workflow_text
    try:
        _validate_packaging_workflow_arkhe_linux_guards(without_optimize)
    except ValueError as exc:
        assert "FAIL_CLOSED" in str(exc)
    else:
        raise AssertionError(
            "FAIL_CLOSED: mutação negativa deveria falhar ao remover `-O` do comando CLI."
        )
