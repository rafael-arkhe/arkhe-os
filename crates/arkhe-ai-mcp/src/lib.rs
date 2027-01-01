pub mod catalog;
pub mod frame;
pub mod guarded_effect_adapter;
pub mod http;
pub mod preamble;
pub mod rpc;
mod rpc_runtime_client;
mod rpc_types;
pub mod server;
pub mod session;
pub mod stdio;
pub mod strict_json;

pub use crate::guarded_effect_adapter::{
    ClassifiedEffectDispatch, EffectProtectionClass, ExecutionBrokerEffectAdapter,
    GuardedDispatchOutcome, GuardedExternalEffectAdapter, GuardedExternalEffectBundle,
    GuardedExternalEffectError, ProtectedExternalEffectRequest,
    ERROR_CODE_USF_GUARDED_DISPATCH_DENIED,
};
pub use crate::server::{AdapterManifestError, McpAdapterManifest, ValidatedAdapterManifest};

#[cfg(test)]
mod tests {
    use super::frame::*;
    use super::preamble::*;

    #[test]
    fn test_mcp_frame_and_preamble() {
        let frame = McpFrame {
            payload: vec![1, 2, 3, 4],
        };
        let encoded = frame.encode();
        assert!(validate_preamble(&encoded));
    }
}
