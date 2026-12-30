"""
Arkhe OS FFI Python Bindings (ctypes interface to arkhe_ffi cdylib)
"""

import ctypes
import json
import os
import sys

ARKHE_FFI_ABI_MAJOR = 1
ARKHE_FFI_ABI_MINOR = 0
ARKHE_FFI_ABI_VERSION = (ARKHE_FFI_ABI_MAJOR << 16) | ARKHE_FFI_ABI_MINOR
ARKHE_FFI_MAX_PAYLOAD_BYTES = 16 * 1024 * 1024  # 16 MiB

ARKHE_FFI_OK = 0
ARKHE_FFI_FAIL = 1
ARKHE_FFI_ERR_INVALID_INPUT = -1
ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE = -2
ARKHE_FFI_ERR_UNSUPPORTED_VERSION = -3
ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED = -4


class ArkheFFILoadError(RuntimeError):
    """Erro lançado em modo fail-closed quando a cdylib libarkhe_ffi não pode ser carregada."""


class ArkheFFIUnsupportedVersionError(ArkheFFILoadError):
    """Erro lançado em modo fail-closed quando há drift na versão da ABI FFI."""

    code = ARKHE_FFI_ERR_UNSUPPORTED_VERSION


class ArkheFFIPayloadTooLargeError(ValueError):
    """Erro lançado em modo fail-closed quando o payload excede o teto de 16 MiB."""

    code = ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE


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
        self._validate_abi_version()

    def _setup_prototypes(self):
        # Valida existência do símbolo de versão ABI em modo fail-closed
        try:
            abi_fn = self.lib.arkhe_ffi_abi_version
        except AttributeError as exc:
            raise ArkheFFIUnsupportedVersionError(
                "UNSUPPORTED_VERSION (code=-3): símbolo `arkhe_ffi_abi_version` ausente na cdylib."
            ) from exc
        abi_fn.restype = ctypes.c_uint32
        abi_fn.argtypes = []

        # Usa c_void_p para ponteiros alocados em Rust para evitar conversão/liberação automática pelo ctypes
        self.lib.arkhe_ffi_version.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_version.argtypes = []

        # Usa c_char_p para passagem direta de buffer sem cópia byte-a-byte lenta
        self.lib.arkhe_ffi_verify_module.restype = ctypes.c_int32
        self.lib.arkhe_ffi_verify_module.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]

        self.lib.arkhe_ffi_verify_module_json.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_verify_module_json.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]

        self.lib.arkhe_ffi_execute_mcp.restype = ctypes.c_void_p
        self.lib.arkhe_ffi_execute_mcp.argtypes = [ctypes.c_char_p]

        self.lib.arkhe_ffi_free_string.restype = None
        self.lib.arkhe_ffi_free_string.argtypes = [ctypes.c_void_p]

    def _validate_abi_version(self) -> None:
        actual = int(self.lib.arkhe_ffi_abi_version())
        if actual != ARKHE_FFI_ABI_VERSION:
            actual_major = (actual >> 16) & 0xFFFF
            actual_minor = actual & 0xFFFF
            raise ArkheFFIUnsupportedVersionError(
                f"UNSUPPORTED_VERSION (code={ARKHE_FFI_ERR_UNSUPPORTED_VERSION}): "
                f"drift de ABI detectado; esperado {ARKHE_FFI_ABI_MAJOR}.{ARKHE_FFI_ABI_MINOR} "
                f"(0x{ARKHE_FFI_ABI_VERSION:08x}), obtido {actual_major}.{actual_minor} "
                f"(0x{actual:08x})."
            )

    @staticmethod
    def _validate_payload_bytes(data: bytes) -> bytes:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(
                f"Payload deve ser bytes, bytearray ou memoryview; recebido {type(data).__name__}."
            )
        if len(data) > ARKHE_FFI_MAX_PAYLOAD_BYTES:
            raise ArkheFFIPayloadTooLargeError(
                f"PAYLOAD_TOO_LARGE (code={ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE}): "
                f"payload de {len(data)} bytes excede o limite de "
                f"{ARKHE_FFI_MAX_PAYLOAD_BYTES} bytes (16 MiB)."
            )
        return data if isinstance(data, bytes) else bytes(data)

    def _read_and_free_c_str(self, ptr_val) -> str:
        if not ptr_val:
            return ""
        try:
            res_bytes = ctypes.string_at(ptr_val)
            return res_bytes.decode("utf-8")
        finally:
            self.lib.arkhe_ffi_free_string(ptr_val)

    def abi_version(self) -> int:
        return int(self.lib.arkhe_ffi_abi_version())

    def version(self) -> str:
        raw_ptr = self.lib.arkhe_ffi_version()
        return self._read_and_free_c_str(raw_ptr)

    def verify_module(self, data: bytes) -> int:
        payload = self._validate_payload_bytes(data)
        return int(self.lib.arkhe_ffi_verify_module(payload, len(payload)))

    def verify_module_json(self, data: bytes) -> str:
        payload = self._validate_payload_bytes(data)
        raw_ptr = self.lib.arkhe_ffi_verify_module_json(payload, len(payload))
        return self._read_and_free_c_str(raw_ptr)

    def execute_mcp(self, prompt: str) -> str:
        if not isinstance(prompt, str):
            raise TypeError(f"Prompt deve ser str; recebido {type(prompt).__name__}.")
        prompt_bytes = prompt.encode("utf-8")
        if len(prompt_bytes) > ARKHE_FFI_MAX_PAYLOAD_BYTES:
            raise ArkheFFIPayloadTooLargeError(
                f"PAYLOAD_TOO_LARGE (code={ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE}): "
                f"prompt de {len(prompt_bytes)} bytes excede o limite de "
                f"{ARKHE_FFI_MAX_PAYLOAD_BYTES} bytes (16 MiB)."
            )
        if b"\x00" in prompt_bytes:
            raise ValueError("Prompt não pode conter byte NUL embutido.")
        raw_ptr = self.lib.arkhe_ffi_execute_mcp(prompt_bytes)
        return self._read_and_free_c_str(raw_ptr)


def _run_adversarial_self_tests(ffi: ArkheFFI) -> None:
    from unittest import mock

    # 1. ABI version deve corresponder exatamente ao contrato
    assert ffi.abi_version() == ARKHE_FFI_ABI_VERSION

    # 2. Drift de ABI no __init__ deve falhar fechado com UNSUPPORTED_VERSION
    fake_lib = mock.MagicMock()
    fake_lib.arkhe_ffi_abi_version.return_value = ((ARKHE_FFI_ABI_MAJOR + 1) << 16) | 0
    with mock.patch("ctypes.CDLL", return_value=fake_lib):
        try:
            ArkheFFI(lib_path=__file__)
        except ArkheFFIUnsupportedVersionError as exc:
            assert "UNSUPPORTED_VERSION" in str(exc)
        else:
            raise AssertionError("Drift de ABI deveria levantar ArkheFFIUnsupportedVersionError")

    # 3. Payload > 16 MiB deve ser bloqueado no consumidor Python antes de alocar buffer ctypes
    oversized = b"\x00" * (ARKHE_FFI_MAX_PAYLOAD_BYTES + 1)
    for fn in (ffi.verify_module, ffi.verify_module_json):
        try:
            fn(oversized)
        except ArkheFFIPayloadTooLargeError as exc:
            assert "PAYLOAD_TOO_LARGE" in str(exc)
        else:
            raise AssertionError("Payload > 16 MiB deveria levantar ArkheFFIPayloadTooLargeError")

    # 4. Ponteiro nulo e data_len > 16 MiB diretamente na fronteira C retornam -1 e -2
    assert ffi.lib.arkhe_ffi_verify_module(None, 0) == ARKHE_FFI_ERR_INVALID_INPUT
    assert (
        ffi.lib.arkhe_ffi_verify_module(b"x", ARKHE_FFI_MAX_PAYLOAD_BYTES + 1)
        == ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE
    )

    # 5. Payload vazio e payload binário com byte NUL embutido permanecem fail-closed sem crash
    assert ffi.verify_module(b"") == ARKHE_FFI_FAIL
    assert ffi.verify_module(b"\x00\x01\x02\x03") == ARKHE_FFI_FAIL

    # 6. UTF-8 inválido na fronteira C de execute_mcp retorna erro estruturado
    raw_bad_utf8_ptr = ffi.lib.arkhe_ffi_execute_mcp(b"\xff\xfe\xfd")
    bad_utf8_resp = json.loads(ffi._read_and_free_c_str(raw_bad_utf8_ptr))
    assert bad_utf8_resp["status"] == "error"
    assert bad_utf8_resp["code"] == ARKHE_FFI_ERR_INVALID_INPUT
    assert bad_utf8_resp["message"] == "invalid utf-8"


if __name__ == "__main__":
    ffi = ArkheFFI()
    print(f"Arkhe FFI Version: {ffi.version()} (ABI 0x{ffi.abi_version():08x})")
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
    _run_adversarial_self_tests(ffi)
    print("Python FFI smoke & adversarial tests passed!")
