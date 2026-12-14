"""
Arkhe OS FFI Python Bindings (ctypes interface to arkhe_ffi cdylib)
"""

import ctypes
import os
import sys

class ArkheFFILoadError(RuntimeError):
    """Erro lançado em modo fail-closed quando a cdylib libarkhe_ffi não pode ser carregada."""


class ArkheFFI:
    def __init__(self, lib_path=None):
        searched_paths = []
        if lib_path is None:
            # Localiza libarkhe_ffi em target/release ou target/debug
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            if sys.platform == "darwin":
                lib_name = "libarkhe_ffi.dylib"
            elif sys.platform == "win32":
                lib_name = "arkhe_ffi.dll"
            else:
                lib_name = "libarkhe_ffi.so"

            searched_paths = [
                os.path.join(base_dir, "target", "release", lib_name),
                os.path.join(base_dir, "target", "debug", lib_name),
            ]
            for p in searched_paths:
                if os.path.exists(p):
                    lib_path = p
                    break

        if not lib_path or not os.path.exists(lib_path):
            location_detail = (
                f"caminho informado: {lib_path!r}"
                if lib_path
                else f"caminhos verificados: {searched_paths}"
            )
            raise ArkheFFILoadError(
                f"Biblioteca compartilhada arkhe-ffi não encontrada ({location_detail}). "
                "Compile a cdylib com `cargo build -p arkhe-ffi`."
            )

        try:
            self.lib = ctypes.CDLL(lib_path)
        except OSError as exc:
            raise ArkheFFILoadError(
                f"Falha ao carregar a biblioteca compartilhada arkhe-ffi em {lib_path!r}: {exc}"
            ) from exc

        self._setup_prototypes()

    def _setup_prototypes(self):
        # Use c_void_p for pointers allocated by Rust so ctypes does not attempt automatic conversion or free
        self.lib.arkhe_ffi_version.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_version.argtypes = []

        self.lib.arkhe_ffi_verify_module.restype = ctypes.c_int32
        self.lib.arkhe_ffi_verify_module.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]

        self.lib.arkhe_ffi_verify_module_json.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_verify_module_json.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]

        self.lib.arkhe_ffi_execute_mcp.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_execute_mcp.argtypes = [ctypes.c_char_p]

        self.lib.arkhe_ffi_free_string.restype = None
        self.lib.arkhe_ffi_free_string.argtypes = [ctypes.c_void_p]

    def _read_and_free_c_str(self, ptr_val) -> str:
        if not ptr_val:
            return ""
        res_bytes = ctypes.string_at(ptr_val)
        res_str = res_bytes.decode("utf-8")
        self.lib.arkhe_ffi_free_string(ptr_val)
        return res_str

    def version(self) -> str:
        if not self.lib:
            raise ArkheFFILoadError("Biblioteca arkhe-ffi não carregada (fail-closed).")
        raw_ptr = self.lib.arkhe_ffi_version()
        return self._read_and_free_c_str(raw_ptr)

    def verify_module(self, data: bytes) -> int:
        if not self.lib:
            raise ArkheFFILoadError("Biblioteca arkhe-ffi não carregada (fail-closed).")
        arr = (ctypes.c_uint8 * len(data))(*data)
        return self.lib.arkhe_ffi_verify_module(arr, len(data))

    def verify_module_json(self, data: bytes) -> str:
        if not self.lib:
            raise ArkheFFILoadError("Biblioteca arkhe-ffi não carregada (fail-closed).")
        arr = (ctypes.c_uint8 * len(data))(*data)
        raw_ptr = self.lib.arkhe_ffi_verify_module_json(arr, len(data))
        return self._read_and_free_c_str(raw_ptr)

    def execute_mcp(self, prompt: str) -> str:
        if not self.lib:
            raise ArkheFFILoadError("Biblioteca arkhe-ffi não carregada (fail-closed).")
        prompt_bytes = prompt.encode("utf-8")
        raw_ptr = self.lib.arkhe_ffi_execute_mcp(prompt_bytes)
        return self._read_and_free_c_str(raw_ptr)


if __name__ == "__main__":
    ffi = ArkheFFI()
    print(f"Arkhe FFI Version: {ffi.version()}")
    test_data = b"12345678"
    result = ffi.verify_module(test_data)
    print(f"Module verify result (12345678): {result}")
    assert result == 1, "Bytes sem assinatura/prova devem falhar em modo fail-closed"
    json_res = ffi.verify_module_json(test_data)
    print(f"Module verify JSON: {json_res}")
    assert '"status":"fail"' in json_res
    mcp_res = ffi.execute_mcp("smoke-test")
    print(f"MCP execute result: {mcp_res}")
    assert '"status":"unavailable"' in mcp_res and '"fail_closed":true' in mcp_res
    print("Python FFI smoke test passed!")
