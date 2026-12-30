use arkhe_os_core::types::GateResult;
use arkhe_os_verify::verify::verify_4_gates;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Teto máximo de tamanho (16 MiB) aceito para payloads recebidos pela fronteira FFI.
pub const ARKHE_FFI_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const PANIC_FALLBACK_JSON: &CStr = c"{\"status\":\"error\",\"message\":\"internal panic\"}";
const SERIALIZE_FALLBACK_JSON: &CStr =
    c"{\"status\":\"error\",\"message\":\"serialization error\"}";

fn into_c_string_lossy(s: String) -> *mut c_char {
    let sanitized = if s.as_bytes().contains(&0) {
        s.replace('\0', "")
    } else {
        s
    };

    match CString::new(sanitized) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => CString::from(SERIALIZE_FALLBACK_JSON).into_raw(),
    }
}

fn json_error_c_string(message: &str) -> *mut c_char {
    match serde_json::to_string(&serde_json::json!({
        "status": "error",
        "message": message,
    })) {
        Ok(serialized) => into_c_string_lossy(serialized),
        Err(_) => CString::from(SERIALIZE_FALLBACK_JSON).into_raw(),
    }
}

fn ffi_catch_unwind_c_string<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> *mut c_char,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(ptr) => ptr,
        Err(_) => CString::from(PANIC_FALLBACK_JSON).into_raw(),
    }
}

fn ffi_catch_unwind_i32<F>(f: F) -> i32
where
    F: FnOnce() -> i32,
{
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(-1)
}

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

/// Returns the Arkhe FFI bridge version.
///
/// # Safety
/// The returned pointer must be freed with `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_version() -> *mut c_char {
    ffi_catch_unwind_c_string(|| {
        let ver = env!("CARGO_PKG_VERSION");
        into_c_string_lossy(ver.to_string())
    })
}

/// Verifies a binary payload through Arkhe's 4-gate verification pipeline.
///
/// Returns:
///  0 = Pass (GateResult::Pass)
///  1 = Fail (GateResult::Fail)
/// -1 = Invalid input / Null pointer / Payload exceeds `ARKHE_FFI_MAX_PAYLOAD_BYTES` / Internal panic
///
/// # Safety
/// `data_ptr` must point to `data_len` valid bytes or be null.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_verify_module(data_ptr: *const u8, data_len: usize) -> i32 {
    ffi_catch_unwind_i32(|| {
        if data_ptr.is_null() || data_len > ARKHE_FFI_MAX_PAYLOAD_BYTES {
            return -1;
        }

        let data_slice = std::slice::from_raw_parts(data_ptr, data_len);
        match verify_4_gates(data_slice) {
            GateResult::Pass => 0,
            GateResult::Fail(_) => 1,
        }
    })
}

/// Verifies a payload through Arkhe's 4-gate verification pipeline and returns a JSON summary.
///
/// # Safety
/// `data_ptr` must point to `data_len` valid bytes.
/// The returned string pointer must be freed with `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_verify_module_json(
    data_ptr: *const u8,
    data_len: usize,
) -> *mut c_char {
    ffi_catch_unwind_c_string(|| {
        if data_ptr.is_null() {
            return json_error_c_string("null pointer");
        }
        if data_len > ARKHE_FFI_MAX_PAYLOAD_BYTES {
            return json_error_c_string("payload exceeds maximum allowed size");
        }

        let data_slice = std::slice::from_raw_parts(data_ptr, data_len);
        let response = match verify_4_gates(data_slice) {
            GateResult::Pass => r#"{"status":"pass","gate_count":4}"#.to_string(),
            GateResult::Fail(err) => {
                serde_json::json!({"status": "fail", "error": err}).to_string()
            }
        };

        into_c_string_lossy(response)
    })
}

/// Executes an MCP request through FFI bridge.
///
/// # Safety
/// `prompt_json` must be a valid null-terminated UTF-8 C string.
/// The returned pointer must be freed with `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_execute_mcp(prompt_json: *const c_char) -> *mut c_char {
    ffi_catch_unwind_c_string(|| {
        if prompt_json.is_null() {
            return json_error_c_string("null prompt");
        }

        let Some(prompt_bytes) = bounded_cstr_bytes(prompt_json, ARKHE_FFI_MAX_PAYLOAD_BYTES)
        else {
            return json_error_c_string("payload exceeds maximum allowed size");
        };

        let prompt = match std::str::from_utf8(prompt_bytes) {
            Ok(s) => s,
            Err(_) => return json_error_c_string("invalid utf-8"),
        };

        let _ = prompt;
        let response = r#"{"status":"unavailable","fail_closed":true,"detail":"MCP execution is not bound to a verified model"}"#;

        into_c_string_lossy(response.to_string())
    })
}

/// Frees C-strings allocated by Arkhe FFI bridge functions.
///
/// # Safety
/// `ptr` must be a pointer returned by an Arkhe FFI function or null.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            let _ = CString::from_raw(ptr);
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!(res, 1);

            let invalid_payload = b"123";
            let res_inv = arkhe_ffi_verify_module(invalid_payload.as_ptr(), invalid_payload.len());
            assert_eq!(res_inv, 1); // Fail

            let res_null = arkhe_ffi_verify_module(std::ptr::null(), 0);
            assert_eq!(res_null, -1); // Null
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
        }
    }

    #[test]
    fn test_ffi_execute_mcp() {
        unsafe {
            let prompt_c = CString::new("test prompt").unwrap();
            let res_ptr = arkhe_ffi_execute_mcp(prompt_c.as_ptr());
            let res_str = CStr::from_ptr(res_ptr).to_str().unwrap();
            assert!(res_str.contains("unavailable"));
            assert!(res_str.contains("fail_closed"));
            arkhe_ffi_free_string(res_ptr);
        }
    }

    #[test]
    fn test_ffi_rejects_oversized_payload_and_contains_panic() {
        assert_eq!(ARKHE_FFI_MAX_PAYLOAD_BYTES, 16 * 1024 * 1024);

        unsafe {
            let sample = [0x41u8; 8];
            let oversized_len = ARKHE_FFI_MAX_PAYLOAD_BYTES + 1;

            // Rejeição de payload acima do teto em arkhe_ffi_verify_module (antes de from_raw_parts)
            assert_eq!(arkhe_ffi_verify_module(sample.as_ptr(), oversized_len), -1);
            assert_eq!(arkhe_ffi_verify_module(sample.as_ptr(), usize::MAX), -1);

            // Rejeição de payload acima do teto em arkhe_ffi_verify_module_json
            let json_ptr = arkhe_ffi_verify_module_json(sample.as_ptr(), oversized_len);
            assert!(!json_ptr.is_null());
            let json_str = CStr::from_ptr(json_ptr).to_str().unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(json_str).expect("oversized response must be valid JSON");
            assert_eq!(parsed["status"], "error");
            assert_eq!(parsed["message"], "payload exceeds maximum allowed size");
            arkhe_ffi_free_string(json_ptr);

            // Rejeição de prompt acima do teto em arkhe_ffi_execute_mcp
            let mut oversized_prompt = vec![b'a'; oversized_len];
            oversized_prompt.push(0);
            let mcp_ptr = arkhe_ffi_execute_mcp(oversized_prompt.as_ptr().cast::<c_char>());
            assert!(!mcp_ptr.is_null());
            let mcp_str = CStr::from_ptr(mcp_ptr).to_str().unwrap();
            let parsed_mcp: serde_json::Value =
                serde_json::from_str(mcp_str).expect("oversized mcp response must be valid JSON");
            assert_eq!(parsed_mcp["status"], "error");
            assert_eq!(
                parsed_mcp["message"],
                "payload exceeds maximum allowed size"
            );
            arkhe_ffi_free_string(mcp_ptr);

            // Contenção de panic via std::panic::catch_unwind sem atravessar fronteira FFI
            let panic_ptr = ffi_catch_unwind_c_string(|| panic!("simulated ffi panic"));
            assert!(!panic_ptr.is_null());
            let panic_str = CStr::from_ptr(panic_ptr).to_str().unwrap();
            let parsed_panic: serde_json::Value =
                serde_json::from_str(panic_str).expect("panic fallback must be valid JSON");
            assert_eq!(parsed_panic["status"], "error");
            assert_eq!(parsed_panic["message"], "internal panic");
            arkhe_ffi_free_string(panic_ptr);

            let panic_code = ffi_catch_unwind_i32(|| panic!("simulated ffi panic"));
            assert_eq!(panic_code, -1);
        }
    }
}
