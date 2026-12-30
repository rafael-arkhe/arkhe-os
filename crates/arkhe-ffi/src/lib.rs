use arkhe_os_core::types::GateResult;
use arkhe_os_verify::verify::verify_4_gates;
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{self, AssertUnwindSafe};

unsafe fn bounded_cstr_bytes<'a>(ptr: *const c_char, max_len: usize) -> Option<&'a [u8]> {
    let mut len = 0usize;
    while len <= max_len {
        if *ptr.add(len) == 0 {
            return Some(std::slice::from_raw_parts(ptr.cast::<u8>(), len));
        }
        len += 1;
    }
    None
}

/// Versão maior canônica da ABI C do Arkhe FFI (espelha `ARKHE_FFI_ABI_MAJOR`).
pub const ARKHE_FFI_ABI_MAJOR: u16 = 1;
/// Versão menor canônica da ABI C do Arkhe FFI (espelha `ARKHE_FFI_ABI_MINOR`).
pub const ARKHE_FFI_ABI_MINOR: u16 = 0;
/// Versão empacotada da ABI C do Arkhe FFI: `(MAJOR << 16) | MINOR`.
pub const ARKHE_FFI_ABI_VERSION: u32 =
    ((ARKHE_FFI_ABI_MAJOR as u32) << 16) | (ARKHE_FFI_ABI_MINOR as u32);

/// Limite máximo aceito para payloads na fronteira FFI (16 MiB).
pub const ARKHE_FFI_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Códigos de retorno explícitos em modo fail-closed (espelham `bindings/c/arkhe_ffi.h`).
pub const ARKHE_FFI_OK: i32 = 0;
pub const ARKHE_FFI_FAIL: i32 = 1;
pub const ARKHE_FFI_ERR_INVALID_INPUT: i32 = -1;
pub const ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE: i32 = -2;
pub const ARKHE_FFI_ERR_UNSUPPORTED_VERSION: i32 = -3;
pub const ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED: i32 = -4;

const PANIC_CONTAINED_JSON: &str = r#"{"status":"error","code":-4,"error_code":"INTERNAL_PANIC_CONTAINED","message":"internal panic contained"}"#;

fn cstring_into_raw(text: &str) -> *mut c_char {
    match CString::new(text) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => {
            let sanitized = text.replace('\0', "");
            CString::new(sanitized).unwrap_or_default().into_raw()
        }
    }
}

fn run_contained_i32<F>(f: F) -> i32
where
    F: FnOnce() -> i32 + panic::UnwindSafe,
{
    panic::catch_unwind(f).unwrap_or(ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED)
}

fn run_contained_cstring<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> *mut c_char + panic::UnwindSafe,
{
    panic::catch_unwind(f).unwrap_or_else(|_| cstring_into_raw(PANIC_CONTAINED_JSON))
}

/// Retorna a versão empacotada da ABI C do Arkhe FFI: `(MAJOR << 16) | MINOR`.
#[no_mangle]
pub extern "C" fn arkhe_ffi_abi_version() -> u32 {
    panic::catch_unwind(|| ARKHE_FFI_ABI_VERSION).unwrap_or(0)
}

/// Retorna a versão textual da ponte Arkhe FFI.
///
/// # Safety
/// O ponteiro retornado deve ser liberado com `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_version() -> *mut c_char {
    run_contained_cstring(|| cstring_into_raw(env!("CARGO_PKG_VERSION")))
}

/// Verifica um payload binário no pipeline de 4 portões do Arkhe.
///
/// Retorna:
///   0 = Aprovado (`GateResult::Pass`)
///   1 = Reprovado (`GateResult::Fail`)
///  -1 = Entrada inválida / ponteiro nulo (`ARKHE_FFI_ERR_INVALID_INPUT`)
///  -2 = Payload excede 16 MiB (`ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE`)
///  -4 = Pânico interno contido (`ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED`)
///
/// # Safety
/// `data_ptr` deve apontar para `data_len` bytes válidos (quando `data_len > 0` e dentro do limite) ou ser nulo.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_verify_module(data_ptr: *const u8, data_len: usize) -> i32 {
    run_contained_i32(AssertUnwindSafe(|| {
        if data_ptr.is_null() {
            return ARKHE_FFI_ERR_INVALID_INPUT;
        }
        if data_len > ARKHE_FFI_MAX_PAYLOAD_BYTES {
            return ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE;
        }

        let data_slice: &[u8] = if data_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(data_ptr, data_len)
        };

        match verify_4_gates(data_slice) {
            GateResult::Pass => ARKHE_FFI_OK,
            GateResult::Fail(_) => ARKHE_FFI_FAIL,
        }
    }))
}

/// Verifica um payload no pipeline de 4 portões do Arkhe e retorna um resumo JSON.
///
/// # Safety
/// `data_ptr` deve apontar para `data_len` bytes válidos (quando `data_len > 0` e dentro do limite) ou ser nulo.
/// O ponteiro de string retornado deve ser liberado com `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_verify_module_json(
    data_ptr: *const u8,
    data_len: usize,
) -> *mut c_char {
    run_contained_cstring(AssertUnwindSafe(|| {
        if data_ptr.is_null() {
            return cstring_into_raw(
                r#"{"status":"error","code":-1,"error_code":"INVALID_INPUT","message":"null pointer"}"#,
            );
        }
        if data_len > ARKHE_FFI_MAX_PAYLOAD_BYTES {
            return cstring_into_raw(
                r#"{"status":"error","code":-2,"error_code":"PAYLOAD_TOO_LARGE","message":"payload exceeds 16 MiB limit"}"#,
            );
        }

        let data_slice: &[u8] = if data_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(data_ptr, data_len)
        };

        let response = match verify_4_gates(data_slice) {
            GateResult::Pass => r#"{"status":"pass","gate_count":4}"#.to_string(),
            GateResult::Fail(err) => {
                serde_json::json!({"status": "fail", "error": err}).to_string()
            }
        };

        cstring_into_raw(&response)
    }))
}

/// Executa uma requisição MCP através da ponte FFI.
///
/// # Safety
/// `prompt_json` deve ser uma C-string UTF-8 válida terminada em nulo ou ponteiro nulo.
/// O ponteiro retornado deve ser liberado com `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_execute_mcp(prompt_json: *const c_char) -> *mut c_char {
    run_contained_cstring(AssertUnwindSafe(|| {
        if prompt_json.is_null() {
            return cstring_into_raw(
                r#"{"status":"error","code":-1,"error_code":"INVALID_INPUT","message":"null prompt"}"#,
            );
        }

        let Some(raw_bytes) = bounded_cstr_bytes(prompt_json, ARKHE_FFI_MAX_PAYLOAD_BYTES) else {
            return cstring_into_raw(
                r#"{"status":"error","code":-2,"error_code":"PAYLOAD_TOO_LARGE","message":"payload exceeds 16 MiB limit"}"#,
            );
        };

        let prompt = match std::str::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(_) => {
                return cstring_into_raw(
                    r#"{"status":"error","code":-1,"error_code":"INVALID_INPUT","message":"invalid utf-8"}"#,
                );
            }
        };

        let _ = prompt;
        let response = r#"{"status":"unavailable","fail_closed":true,"detail":"MCP execution is not bound to a verified model"}"#;

        cstring_into_raw(response)
    }))
}

/// Libera C-strings alocadas pelas funções da ponte Arkhe FFI.
///
/// # Safety
/// `ptr` deve ser um ponteiro retornado por uma função do Arkhe FFI ou nulo.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_free_string(ptr: *mut c_char) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            let _ = CString::from_raw(ptr);
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn test_ffi_abi_version() {
        let abi = arkhe_ffi_abi_version();
        assert_eq!(abi, ARKHE_FFI_ABI_VERSION);
        assert_eq!((abi >> 16) as u16, ARKHE_FFI_ABI_MAJOR);
        assert_eq!((abi & 0xFFFF) as u16, ARKHE_FFI_ABI_MINOR);
        assert_ne!(abi, 0);
    }

    #[test]
    fn test_ffi_version() {
        unsafe {
            let ver_ptr = arkhe_ffi_version();
            assert!(!ver_ptr.is_null());
            let ver_str = CStr::from_ptr(ver_ptr).to_str().unwrap();
            assert_eq!(ver_str, env!("CARGO_PKG_VERSION"));
            arkhe_ffi_free_string(ver_ptr);
        }
    }

    #[test]
    fn test_ffi_verify_module() {
        unsafe {
            let valid_payload = b"12345678";
            let res = arkhe_ffi_verify_module(valid_payload.as_ptr(), valid_payload.len());
            assert_eq!(res, ARKHE_FFI_FAIL);

            let invalid_payload = b"123";
            let res_inv = arkhe_ffi_verify_module(invalid_payload.as_ptr(), invalid_payload.len());
            assert_eq!(res_inv, ARKHE_FFI_FAIL);

            let res_null = arkhe_ffi_verify_module(std::ptr::null(), 0);
            assert_eq!(res_null, ARKHE_FFI_ERR_INVALID_INPUT);

            let res_null_nonzero = arkhe_ffi_verify_module(std::ptr::null(), 64);
            assert_eq!(res_null_nonzero, ARKHE_FFI_ERR_INVALID_INPUT);

            let empty_non_null = [0u8; 1];
            let res_empty = arkhe_ffi_verify_module(empty_non_null.as_ptr(), 0);
            assert_eq!(res_empty, ARKHE_FFI_FAIL);
        }
    }

    #[test]
    fn test_ffi_verify_module_rejects_payload_over_16_mib_without_deref() {
        unsafe {
            let sentinel = [0u8; 1];
            let oversized_len = ARKHE_FFI_MAX_PAYLOAD_BYTES + 1;

            let code = arkhe_ffi_verify_module(sentinel.as_ptr(), oversized_len);
            assert_eq!(code, ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE);
            assert_eq!(
                arkhe_ffi_verify_module(sentinel.as_ptr(), usize::MAX),
                ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE
            );

            let json_ptr = arkhe_ffi_verify_module_json(sentinel.as_ptr(), oversized_len);
            assert!(!json_ptr.is_null());
            let json_str = CStr::from_ptr(json_ptr).to_str().unwrap();
            let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
            assert_eq!(parsed["status"], "error");
            assert_eq!(parsed["code"], ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE);
            assert_eq!(parsed["error_code"], "PAYLOAD_TOO_LARGE");
            arkhe_ffi_free_string(json_ptr);
        }
    }

    #[test]
    fn test_ffi_verify_module_json() {
        unsafe {
            let valid_payload = b"12345678";
            let json_ptr =
                arkhe_ffi_verify_module_json(valid_payload.as_ptr(), valid_payload.len());
            let json_str = CStr::from_ptr(json_ptr).to_str().unwrap();
            assert!(json_str.contains(r#""status":"fail""#));
            arkhe_ffi_free_string(json_ptr);

            let null_ptr = arkhe_ffi_verify_module_json(std::ptr::null(), 0);
            let null_str = CStr::from_ptr(null_ptr).to_str().unwrap();
            let parsed_null: serde_json::Value = serde_json::from_str(null_str).unwrap();
            assert_eq!(parsed_null["status"], "error");
            assert_eq!(parsed_null["code"], ARKHE_FFI_ERR_INVALID_INPUT);
            assert_eq!(parsed_null["error_code"], "INVALID_INPUT");
            arkhe_ffi_free_string(null_ptr);

            let empty_non_null = [0u8; 1];
            let empty_ptr = arkhe_ffi_verify_module_json(empty_non_null.as_ptr(), 0);
            let empty_str = CStr::from_ptr(empty_ptr).to_str().unwrap();
            let parsed_empty: serde_json::Value = serde_json::from_str(empty_str).unwrap();
            assert_eq!(parsed_empty["status"], "fail");
            assert!(parsed_empty["error"]
                .as_str()
                .unwrap_or_default()
                .contains("Entrada vazia"));
            arkhe_ffi_free_string(empty_ptr);
        }
    }

    #[test]
    fn test_ffi_execute_mcp_and_adversarial_inputs() {
        unsafe {
            let prompt_c = CString::new("test prompt").unwrap();
            let res_ptr = arkhe_ffi_execute_mcp(prompt_c.as_ptr());
            let res_str = CStr::from_ptr(res_ptr).to_str().unwrap();
            assert!(res_str.contains("unavailable"));
            assert!(res_str.contains("fail_closed"));
            arkhe_ffi_free_string(res_ptr);

            // Ponteiro nulo
            let null_ptr = arkhe_ffi_execute_mcp(std::ptr::null());
            let null_str = CStr::from_ptr(null_ptr).to_str().unwrap();
            let parsed_null: serde_json::Value = serde_json::from_str(null_str).unwrap();
            assert_eq!(parsed_null["status"], "error");
            assert_eq!(parsed_null["code"], ARKHE_FFI_ERR_INVALID_INPUT);
            arkhe_ffi_free_string(null_ptr);

            // Sequência UTF-8 inválida terminada em NUL
            let invalid_utf8: [u8; 4] = [0xFF, 0xFE, 0xFD, 0x00];
            let bad_utf8_ptr = arkhe_ffi_execute_mcp(invalid_utf8.as_ptr() as *const c_char);
            let bad_utf8_str = CStr::from_ptr(bad_utf8_ptr).to_str().unwrap();
            let parsed_utf8: serde_json::Value = serde_json::from_str(bad_utf8_str).unwrap();
            assert_eq!(parsed_utf8["status"], "error");
            assert_eq!(parsed_utf8["code"], ARKHE_FFI_ERR_INVALID_INPUT);
            assert_eq!(parsed_utf8["message"], "invalid utf-8");
            arkhe_ffi_free_string(bad_utf8_ptr);

            // Prompt acima do teto de 16 MiB (validado de forma limitada por bounded_cstr_bytes)
            let mut oversized_prompt = vec![b'a'; ARKHE_FFI_MAX_PAYLOAD_BYTES + 1];
            oversized_prompt.push(0);
            let oversized_mcp_ptr =
                arkhe_ffi_execute_mcp(oversized_prompt.as_ptr().cast::<c_char>());
            assert!(!oversized_mcp_ptr.is_null());
            let oversized_mcp_str = CStr::from_ptr(oversized_mcp_ptr).to_str().unwrap();
            let parsed_oversized_mcp: serde_json::Value =
                serde_json::from_str(oversized_mcp_str).unwrap();
            assert_eq!(parsed_oversized_mcp["status"], "error");
            assert_eq!(
                parsed_oversized_mcp["code"],
                ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE
            );
            assert_eq!(parsed_oversized_mcp["error_code"], "PAYLOAD_TOO_LARGE");
            arkhe_ffi_free_string(oversized_mcp_ptr);
        }
    }

    #[test]
    fn test_ffi_panic_containment() {
        let code = run_contained_i32(|| panic!("pânico simulado na fronteira FFI"));
        assert_eq!(code, ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED);

        unsafe {
            let json_ptr = run_contained_cstring(|| panic!("pânico JSON simulado"));
            assert!(!json_ptr.is_null());
            let json_str = CStr::from_ptr(json_ptr).to_str().unwrap();
            let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
            assert_eq!(parsed["status"], "error");
            assert_eq!(parsed["code"], ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED);
            assert_eq!(parsed["error_code"], "INTERNAL_PANIC_CONTAINED");
            arkhe_ffi_free_string(json_ptr);

            // Liberar ponteiro nulo deve permanecer no-op seguro
            arkhe_ffi_free_string(std::ptr::null_mut());
        }
    }
}
