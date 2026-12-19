use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileInitConfig {
    pub trust_anchor: String,
    pub max_memory_mb: u32,
    pub enable_pqc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileStatus {
    pub initialized: bool,
    pub layer: u8,
    pub version: String,
    pub trust_anchor: String,
}

static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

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

fn json_value_to_c_string(value: &serde_json::Value) -> *mut c_char {
    match serde_json::to_string(value) {
        Ok(serialized) => into_c_string_lossy(serialized),
        Err(_) => CString::from(SERIALIZE_FALLBACK_JSON).into_raw(),
    }
}

fn json_error_c_string(message: &str) -> *mut c_char {
    json_value_to_c_string(&json!({
        "status": "error",
        "message": message,
    }))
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

/// Initializes the Arkhe OS kernel context for mobile execution.
///
/// # Safety
/// `config_json` must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_init(config_json: *const c_char) -> *mut c_char {
    ffi_catch_unwind_c_string(|| {
        if config_json.is_null() {
            return json_error_c_string("null pointer");
        }

        let c_str = match CStr::from_ptr(config_json).to_str() {
            Ok(s) => s,
            Err(_) => return json_error_c_string("invalid utf-8"),
        };

        let config: MobileInitConfig = match serde_json::from_str(c_str) {
            Ok(cfg) => cfg,
            Err(e) => return json_error_c_string(&e.to_string()),
        };

        INITIALIZED.store(true, std::sync::atomic::Ordering::SeqCst);

        json_value_to_c_string(&json!({
            "status": "ok",
            "trust_anchor": config.trust_anchor,
            "pqc_requested": config.enable_pqc,
            "pqc_active": false,
        }))
    })
}

/// Verifies a cryptographic payload hash against Arkhe zero-trust invariants on mobile.
///
/// # Safety
/// `hash_ptr` must be a valid null-terminated C string.
/// Returns 1 on success, 0 on verification failure, -1 on invalid input.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_verify(hash_ptr: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if hash_ptr.is_null() {
            return -1;
        }

        let hash_str = match CStr::from_ptr(hash_ptr).to_str() {
            Ok(s) => s,
            Err(_) => return -1,
        };

        match arkhe_os_verify::verify::verify_4_gates(hash_str.as_bytes()) {
            arkhe_os_core::types::GateResult::Pass => 1,
            arkhe_os_core::types::GateResult::Fail(_) => 0,
        }
    }))
    .unwrap_or(-1)
}

/// Executes an MCP AI context route directly on mobile device.
///
/// # Safety
/// `prompt_json` must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_execute_mcp(prompt_json: *const c_char) -> *mut c_char {
    ffi_catch_unwind_c_string(|| {
        if prompt_json.is_null() {
            return json_error_c_string("null prompt");
        }

        let prompt = match CStr::from_ptr(prompt_json).to_str() {
            Ok(s) => s,
            Err(_) => return json_error_c_string("invalid utf-8"),
        };

        let _ = prompt;
        json_value_to_c_string(&json!({
            "status": "unavailable",
            "fail_closed": true,
            "detail": "MCP execution is not bound to a verified model",
        }))
    })
}

/// Returns the current state status of Arkhe mobile runtime.
#[no_mangle]
pub extern "C" fn arkhe_mobile_status() -> *mut c_char {
    ffi_catch_unwind_c_string(|| {
        let status = MobileStatus {
            initialized: INITIALIZED.load(std::sync::atomic::Ordering::SeqCst),
            layer: 3,
            version: env!("CARGO_PKG_VERSION").to_string(),
            trust_anchor: "arkhe:mobile-node-2026".to_string(),
        };

        match serde_json::to_string(&status) {
            Ok(json) => into_c_string_lossy(json),
            Err(_) => CString::from(SERIALIZE_FALLBACK_JSON).into_raw(),
        }
    })
}

/// Frees C-strings allocated by Arkhe FFI functions.
///
/// # Safety
/// `ptr` must be a pointer returned by an Arkhe FFI function or null.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_free_string(ptr: *mut c_char) {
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
    fn test_mobile_init_and_status() {
        unsafe {
            let config =
                r#"{"trust_anchor":"arkhe:test-anchor","max_memory_mb":16,"enable_pqc":true}"#;
            let config_c = CString::new(config).unwrap();
            let init_res_ptr = arkhe_mobile_init(config_c.as_ptr());
            let init_res = CStr::from_ptr(init_res_ptr).to_str().unwrap();
            assert!(init_res.contains("ok"));
            arkhe_mobile_free_string(init_res_ptr);

            let status_ptr = arkhe_mobile_status();
            let status = CStr::from_ptr(status_ptr).to_str().unwrap();
            assert!(status.contains("initialized\":true"));
            arkhe_mobile_free_string(status_ptr);

            let hash_c = CString::new("blake3_hash_1234567890").unwrap();
            let verify_res = arkhe_mobile_verify(hash_c.as_ptr());
            assert_eq!(verify_res, 0);
        }
    }

    #[test]
    fn arkhe_mobile_init_escapes_quotes_and_handles_embedded_nul_without_panic() {
        unsafe {
            let config = r#"{"trust_anchor":"arkhe:\"quoted\"\u0000tail","max_memory_mb":32,"enable_pqc":true}"#;
            let config_c = CString::new(config).unwrap();
            let init_res_ptr = arkhe_mobile_init(config_c.as_ptr());
            assert!(!init_res_ptr.is_null());

            let init_res = CStr::from_ptr(init_res_ptr).to_str().unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(init_res).expect("init response must be well-formed JSON");
            assert_eq!(parsed["status"], "ok");
            assert_eq!(parsed["trust_anchor"], "arkhe:\"quoted\"\0tail");
            assert_eq!(parsed["pqc_requested"], true);
            assert_eq!(parsed["pqc_active"], false);

            arkhe_mobile_free_string(init_res_ptr);
        }
    }

    #[test]
    fn arkhe_mobile_init_invalid_json_returns_well_formed_error_json() {
        unsafe {
            let invalid = CString::new(r#"{"trust_anchor":"unterminated"#).unwrap();
            let res_ptr = arkhe_mobile_init(invalid.as_ptr());
            assert!(!res_ptr.is_null());

            let res = CStr::from_ptr(res_ptr).to_str().unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(res).expect("error response must be well-formed JSON");
            assert_eq!(parsed["status"], "error");
            assert!(parsed["message"].as_str().is_some_and(|m| !m.is_empty()));

            arkhe_mobile_free_string(res_ptr);
        }
    }

    #[test]
    fn into_c_string_lossy_strips_embedded_nul_without_panic() {
        unsafe {
            let ptr = into_c_string_lossy("hello\0world".to_string());
            assert!(!ptr.is_null());
            let res = CStr::from_ptr(ptr).to_str().unwrap();
            assert_eq!(res, "helloworld");
            arkhe_mobile_free_string(ptr);
        }
    }

    #[test]
    fn ffi_catch_unwind_returns_static_error_json_on_panic() {
        unsafe {
            let ptr = ffi_catch_unwind_c_string(|| panic!("simulated ffi panic"));
            assert!(!ptr.is_null());
            let res = CStr::from_ptr(ptr).to_str().unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(res).expect("panic fallback must be well-formed JSON");
            assert_eq!(parsed["status"], "error");
            assert_eq!(parsed["message"], "internal panic");
            arkhe_mobile_free_string(ptr);
        }
    }

    #[test]
    fn arkhe_mobile_execute_mcp_returns_well_formed_json() {
        unsafe {
            let null_ptr = arkhe_mobile_execute_mcp(std::ptr::null());
            assert!(!null_ptr.is_null());
            let null_res: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(null_ptr).to_str().unwrap())
                    .expect("null prompt error must be well-formed JSON");
            assert_eq!(null_res["status"], "error");
            assert_eq!(null_res["message"], "null prompt");
            arkhe_mobile_free_string(null_ptr);

            let prompt = CString::new(r#"{"prompt":"test \"quoted\""}"#).unwrap();
            let ok_ptr = arkhe_mobile_execute_mcp(prompt.as_ptr());
            assert!(!ok_ptr.is_null());
            let ok_res: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(ok_ptr).to_str().unwrap())
                    .expect("mcp response must be well-formed JSON");
            assert_eq!(ok_res["status"], "unavailable");
            assert_eq!(ok_res["fail_closed"], true);
            arkhe_mobile_free_string(ok_ptr);
        }
    }
}
