"""Guarda de contrato fail-closed para o job `arkhe-ffi-guard` em `contracts-guard.yml`.

Garante que a fronteira C-ABI (`crates/arkhe-ffi` + `bindings/c/arkhe_ffi.h`) permaneça
protegida contra UB, buffer overflow, memory leaks e regressão de `catch_unwind`.
Descoberto automaticamente pelo job `contracts-guard` via padrão `test_*contract*.py`.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/contracts-guard.yml"
C_HEADER_PATH = REPO_ROOT / "bindings/c/arkhe_ffi.h"
C_ASAN_TEST_PATH = REPO_ROOT / "bindings/c/test_arkhe_ffi_asan.c"
FFI_LIB_PATH = REPO_ROOT / "crates/arkhe-ffi/src/lib.rs"

REQUIRED_FFI_JOB_TOKENS = (
    "cargo test --locked -p arkhe-ffi",
    "cargo build --locked -p arkhe-ffi",
    "clang -std=c11 -Wall -Wextra -Werror -pedantic -x c -fsyntax-only bindings/c/arkhe_ffi.h",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
    "bindings/c/test_arkhe_ffi_asan.c",
    "-larkhe_ffi",
    "detect_leaks=1",
    "halt_on_error=1",
    "abort_on_error=1",
    "UBSAN_OPTIONS=",
    "LSAN_OPTIONS=",
    "exitcode=23",
    "python3 bindings/python/arkhe_ffi.py",
)

REQUIRED_C_ABI_SYMBOLS = (
    "arkhe_ffi_abi_version",
    "arkhe_ffi_version",
    "arkhe_ffi_verify_module",
    "arkhe_ffi_verify_module_json",
    "arkhe_ffi_execute_mcp",
    "arkhe_ffi_free_string",
)


def _extract_arkhe_ffi_guard_block(workflow_text: str) -> str:
    match = re.search(
        r"(?ms)^  arkhe-ffi-guard:\n(?P<body>.*?)(?=^\S|^  [a-zA-Z0-9_-]+:\n|\Z)",
        workflow_text,
    )
    if match is None:
        raise AssertionError(
            "FAIL_CLOSED: job `arkhe-ffi-guard` ausente em .github/workflows/contracts-guard.yml."
        )
    return match.group("body")


def validate_arkhe_ffi_guard_workflow(workflow_text: str) -> None:
    """Valida em modo fail-closed os controles de segurança de memória do job `arkhe-ffi-guard`."""
    for watched_path in ("'crates/arkhe-ffi/**'", "'bindings/**'"):
        if workflow_text.count(watched_path) < 2:
            raise AssertionError(
                f"FAIL_CLOSED: gatilhos push/pull_request de contracts-guard.yml devem incluir {watched_path}."
            )

    job_block = _extract_arkhe_ffi_guard_block(workflow_text)
    for token in REQUIRED_FFI_JOB_TOKENS:
        if token not in job_block:
            raise AssertionError(
                f"FAIL_CLOSED: controle obrigatório `{token}` ausente no job `arkhe-ffi-guard`."
            )


def test_arkhe_ffi_guard_workflow_enforces_fail_closed_memory_safety() -> None:
    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    validate_arkhe_ffi_guard_workflow(workflow_text)


def test_c11_asan_harness_covers_all_exported_c_abi_symbols() -> None:
    if not C_HEADER_PATH.is_file():
        raise AssertionError(f"FAIL_CLOSED: cabeçalho C ausente: {C_HEADER_PATH}")
    if not C_ASAN_TEST_PATH.is_file():
        raise AssertionError(f"FAIL_CLOSED: harness C11 ASan/UBSan ausente: {C_ASAN_TEST_PATH}")

    header_text = C_HEADER_PATH.read_text(encoding="utf-8")
    harness_text = C_ASAN_TEST_PATH.read_text(encoding="utf-8")

    if '#include "arkhe_ffi.h"' not in harness_text:
        raise AssertionError(
            'FAIL_CLOSED: bindings/c/test_arkhe_ffi_asan.c deve incluir `#include "arkhe_ffi.h"`.'
        )

    for symbol in REQUIRED_C_ABI_SYMBOLS:
        if symbol not in header_text:
            raise AssertionError(f"FAIL_CLOSED: símbolo `{symbol}` ausente em {C_HEADER_PATH}.")
        if symbol not in harness_text:
            raise AssertionError(
                f"FAIL_CLOSED: símbolo `{symbol}` não exercitado em {C_ASAN_TEST_PATH}."
            )


def test_rust_ffi_boundary_retains_catch_unwind_containment() -> None:
    lib_text = FFI_LIB_PATH.read_text(encoding="utf-8")
    for required in (
        "panic::catch_unwind",
        "ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED",
        "fn test_ffi_panic_containment()",
    ):
        if required not in lib_text:
            raise AssertionError(
                f"FAIL_CLOSED: proteção de contenção de pânico `{required}` ausente em {FFI_LIB_PATH}."
            )


@pytest.mark.parametrize(
    "removed_token",
    [
        "-fsanitize=address,undefined",
        "-fno-sanitize-recover=all",
        "detect_leaks=1",
        "abort_on_error=1",
        "UBSAN_OPTIONS=",
        "LSAN_OPTIONS=",
        "cargo test --locked -p arkhe-ffi",
    ],
)
def test_negative_missing_memory_safety_control_fails_closed(removed_token: str) -> None:
    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    tampered = workflow_text.replace(removed_token, "")
    with pytest.raises(AssertionError, match="FAIL_CLOSED"):
        validate_arkhe_ffi_guard_workflow(tampered)
