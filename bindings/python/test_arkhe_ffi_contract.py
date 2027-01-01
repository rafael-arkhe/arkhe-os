"""
Testes de contrato para os bindings Python do Arkhe OS FFI (`bindings/python/arkhe_ffi.py`)
contra a biblioteca compartilhada compilada `crates/arkhe-ffi` (`libarkhe_ffi`), além da
guarda de contrato fail-closed para o job `arkhe-ffi-guard` em `contracts-guard.yml`.
"""

import ast
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BINDINGS_PYTHON_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(BINDINGS_PYTHON_DIR))
REPO_ROOT_PATH = Path(REPO_ROOT)

WORKFLOW_PATH = REPO_ROOT_PATH / ".github/workflows/contracts-guard.yml"
C_HEADER_PATH = REPO_ROOT_PATH / "bindings/c/arkhe_ffi.h"
C_ASAN_TEST_PATH = REPO_ROOT_PATH / "bindings/c/test_arkhe_ffi_asan.c"
FFI_LIB_PATH = REPO_ROOT_PATH / "crates/arkhe-ffi/src/lib.rs"
PYTHON_FFI_PATH = REPO_ROOT_PATH / "bindings/python/arkhe_ffi.py"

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
    "python3 -O bindings/python/arkhe_ffi.py",
    "python3 -O -m unittest bindings/python/test_arkhe_ffi_contract.py",
)

FORBIDDEN_DUPLICATE_FFI_JOB_TOKENS = (
    "arkhe_ffi_asan_harness",
    "detect_leaks=0",
)

REQUIRED_C_ABI_SYMBOLS = (
    "arkhe_ffi_abi_version",
    "arkhe_ffi_version",
    "arkhe_ffi_verify_module",
    "arkhe_ffi_verify_module_json",
    "arkhe_ffi_execute_mcp",
    "arkhe_ffi_free_string",
)

if BINDINGS_PYTHON_DIR not in sys.path:
    sys.path.insert(0, BINDINGS_PYTHON_DIR)

from arkhe_ffi import ArkheFFI  # noqa: E402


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

    for forbidden in FORBIDDEN_DUPLICATE_FFI_JOB_TOKENS:
        if forbidden in job_block:
            raise AssertionError(
                f"FAIL_CLOSED: step inline duplicado `{forbidden}` não deve coexistir no job `arkhe-ffi-guard`."
            )


def _cdylib_filename() -> str:
    if sys.platform == "darwin":
        return "libarkhe_ffi.dylib"
    if sys.platform == "win32":
        return "arkhe_ffi.dll"
    return "libarkhe_ffi.so"


def _find_compiled_cdylib() -> str:
    lib_name = _cdylib_filename()
    candidates = [
        os.path.join(REPO_ROOT, "target", "release", lib_name),
        os.path.join(REPO_ROOT, "target", "debug", lib_name),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    raise AssertionError(
        f"Biblioteca compartilhada {lib_name} não encontrada em {candidates}. "
        "Compile antes com: cargo build -p arkhe-ffi"
    )


class TestArkheFFIContract(unittest.TestCase):
    """Verifica paridade exata entre ArkheFFI (Python) e crates/arkhe-ffi/src/lib.rs."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.lib_path = _find_compiled_cdylib()
        cls.ffi = ArkheFFI(lib_path=cls.lib_path)

    def test_version_matches_cargo_pkg_version(self) -> None:
        version = self.ffi.version()
        self.assertEqual(version, "0.1.0")
        self.assertNotEqual(version, "0.1.0-fallback")

    def test_verify_module_fails_closed_without_signature_and_proof(self) -> None:
        # Paridade com crates/arkhe-ffi/src/lib.rs::tests::test_ffi_verify_module:
        # bytes isolados sem assinatura Ed25519 e prova de inclusão retornam 1 (Fail).
        self.assertEqual(self.ffi.verify_module(b"12345678"), 1)
        self.assertEqual(self.ffi.verify_module(b"123"), 1)
        self.assertEqual(self.ffi.verify_module(b""), 1)

    def test_verify_module_json_matches_rust_contract(self) -> None:
        payload_resp = json.loads(self.ffi.verify_module_json(b"12345678"))
        self.assertEqual(
            payload_resp,
            {
                "status": "fail",
                "error": "GATE_EVIDENCE_REQUIRED: Assinatura Ed25519 e prova de inclusão são obrigatórias.",
            },
        )

        empty_resp = json.loads(self.ffi.verify_module_json(b""))
        self.assertEqual(
            empty_resp,
            {
                "status": "fail",
                "error": "GATE_EMPTY_INPUT: Entrada vazia.",
            },
        )

    def test_execute_mcp_returns_unavailable_fail_closed(self) -> None:
        mcp_resp = json.loads(self.ffi.execute_mcp("test prompt"))
        self.assertEqual(
            mcp_resp,
            {
                "status": "unavailable",
                "fail_closed": True,
                "detail": "MCP execution is not bound to a verified model",
            },
        )


class TestArkheFFISeam(unittest.TestCase):
    """Testes de costura do consumidor: caminho válido vs ausente/inválido (fail-closed)."""

    def test_valid_library_path_loads_cdylib_and_serves_real_calls(self) -> None:
        lib_path = _find_compiled_cdylib()
        ffi = ArkheFFI(lib_path=lib_path)

        self.assertIsNotNone(ffi.lib)
        self.assertEqual(ffi.version(), "0.1.0")
        self.assertEqual(ffi.verify_module(b"12345678"), 1)

        verify_json = json.loads(ffi.verify_module_json(b"12345678"))
        self.assertEqual(verify_json["status"], "fail")

        mcp_json = json.loads(ffi.execute_mcp("ping"))
        self.assertEqual(mcp_json["status"], "unavailable")
        self.assertTrue(mcp_json["fail_closed"])

    def test_missing_library_path_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_path = os.path.join(tmpdir, "nonexistent_libarkhe_ffi.so")
            with self.assertRaises(RuntimeError):
                ArkheFFI(lib_path=missing_path)

    def test_invalid_library_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            invalid_path = os.path.join(tmpdir, "corrupt_libarkhe_ffi.so")
            with open(invalid_path, "wb") as handle:
                handle.write(b"not a valid shared library")

            with self.assertRaises(RuntimeError):
                ArkheFFI(lib_path=invalid_path)

    def test_default_discovery_missing_library_fails_closed(self) -> None:
        with mock.patch("os.path.exists", return_value=False):
            with self.assertRaises(RuntimeError):
                ArkheFFI()


class TestArkheFFIGuardContract(unittest.TestCase):
    """Guarda de contrato fail-closed para o job `arkhe-ffi-guard` em `contracts-guard.yml`."""

    def test_arkhe_ffi_guard_workflow_enforces_fail_closed_memory_safety(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        validate_arkhe_ffi_guard_workflow(workflow_text)

    def test_c11_asan_harness_covers_all_exported_c_abi_symbols(self) -> None:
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

    def test_rust_ffi_boundary_retains_catch_unwind_containment(self) -> None:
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

    def test_python_ffi_module_has_no_bare_asserts(self) -> None:
        source = PYTHON_FFI_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(PYTHON_FFI_PATH))
        bare_assert_lines = sorted(
            node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
        )
        if bare_assert_lines:
            raise AssertionError(
                f"FAIL_CLOSED: {PYTHON_FFI_PATH} contém assert(s) nu(s) nas linhas "
                f"{bare_assert_lines}, removidos sob `python3 -O`."
            )

    def test_negative_missing_memory_safety_control_fails_closed(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        critical_tokens = (
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "bindings/c/test_arkhe_ffi_asan.c",
            "detect_leaks=1",
            "abort_on_error=1",
            "UBSAN_OPTIONS=",
            "LSAN_OPTIONS=",
            "cargo test --locked -p arkhe-ffi",
            "python3 -O bindings/python/arkhe_ffi.py",
            "python3 -O -m unittest bindings/python/test_arkhe_ffi_contract.py",
        )
        for removed_token in critical_tokens:
            with self.subTest(removed_token=removed_token):
                tampered = workflow_text.replace(removed_token, "")
                with self.assertRaisesRegex(AssertionError, "FAIL_CLOSED"):
                    validate_arkhe_ffi_guard_workflow(tampered)

    def test_negative_reintroduced_duplicate_inline_harness_fails_closed(self) -> None:
        workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        job_block = _extract_arkhe_ffi_guard_block(workflow_text)
        for forbidden_token in FORBIDDEN_DUPLICATE_FFI_JOB_TOKENS:
            with self.subTest(forbidden_token=forbidden_token):
                duplicate_step = f"\n      - name: Duplicate\n        run: {forbidden_token}\n"
                tampered = workflow_text.replace(job_block, f"{job_block}{duplicate_step}", 1)
                with self.assertRaisesRegex(AssertionError, "FAIL_CLOSED"):
                    validate_arkhe_ffi_guard_workflow(tampered)


if __name__ == "__main__":
    unittest.main()
