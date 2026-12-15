"""
Testes de contrato para os bindings Python do Arkhe OS FFI (`bindings/python/arkhe_ffi.py`)
contra a biblioteca compartilhada compilada `crates/arkhe-ffi` (`libarkhe_ffi`).
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

BINDINGS_PYTHON_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(BINDINGS_PYTHON_DIR))

if BINDINGS_PYTHON_DIR not in sys.path:
    sys.path.insert(0, BINDINGS_PYTHON_DIR)

from arkhe_ffi import ArkheFFI  # noqa: E402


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
                "error": "Assinatura Ed25519 e prova de inclusão são obrigatórias",
            },
        )

        empty_resp = json.loads(self.ffi.verify_module_json(b""))
        self.assertEqual(
            empty_resp,
            {
                "status": "fail",
                "error": "Entrada vazia",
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


if __name__ == "__main__":
    unittest.main()
