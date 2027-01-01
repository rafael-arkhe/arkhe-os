//! Testes de integração reais *fail-closed* para `P4-R1` (`ADV-SA-01`, atuador físico `MT50apLf6HA`).
//!
//! Sem mocks permissivos:
//! - Utiliza transporte IPC real sobre Unix Domain Socket (`UnixListener` / `UnixStream`) em diretório
//!   temporário isolado;
//! - Emite `call_token` real assinado em Ed25519 (`ActuatorCallTokenIssuer`) sobre digest canônico
//!   RFC 8785 (`USF-CANON-1`);
//! - Acopla `StrictActuatorHilGuard` a um barramento físico instrumentado (`RecordingPhysicalActuatorBus`)
//!   com contador atômico de acionamentos, provando **zero** acionamentos físicos em todas as rotas de
//!   bypass, adulteração, expiração ou replay.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use arkhe_usf::{
    serve_ipc_stream_once, ActuatorCallTokenIssuer, ActuatorCommand, ActuatorCommandKind,
    ActuatorHilGuardError, ActuatorHilIpcReceiver, ActuatorHilIpcRequest, ActuatorHilIpcResponse,
    CheckAddressBinding, PhysicalActuatorBus, StrictActuatorHilGuard, ACTUATOR_HARDWARE_LOOP_ID,
    ACTUATOR_HIL_CONTRACT_SCHEMA_V1, ACTUATOR_HIL_REMEDIATION_ID, ACTUATOR_IPC_MAX_FRAME_BYTES,
    BYPASS_ATTEMPT_DENIED, TARGET_AUTH_REJECTED,
};
use ed25519_dalek::SigningKey;
use tempfile::TempDir;

/// Barramento físico instrumentado que registra cada comando efetivamente emitido ao atuador.
#[derive(Debug, Default)]
struct RecordingPhysicalActuatorBus {
    actuation_counter: AtomicU64,
    emitted_commands: Mutex<Vec<ActuatorCommand>>,
}

impl RecordingPhysicalActuatorBus {
    fn emitted_count(&self) -> u64 {
        self.actuation_counter.load(Ordering::SeqCst)
    }

    fn emitted_commands(&self) -> Vec<ActuatorCommand> {
        self.emitted_commands
            .lock()
            .expect("lock de emitted_commands")
            .clone()
    }
}

impl PhysicalActuatorBus for RecordingPhysicalActuatorBus {
    fn emit_actuation(&self, command: &ActuatorCommand) -> Result<u64, ActuatorHilGuardError> {
        let seq = self.actuation_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut log = self.emitted_commands.lock().map_err(|_| {
            ActuatorHilGuardError::InternalFailClosed {
                detail: "lock do barramento físico envenenado".to_string(),
            }
        })?;
        log.push(command.clone());
        Ok(seq)
    }
}

const TRUSTED_KEY_ID: &str = "arkhe-broker-ed25519-mt50-k1";
const VALID_CHECK_ADDRESS: &str = "hil://MT50apLf6HA/can0/actuator-mt50-joint-01";
const VALID_ACTUATOR_ID: &str = "actuator-mt50-joint-01";
const VALID_CHANNEL: u16 = 3;
const BASE_TIME_MS: u64 = 1_767_225_600_000;

fn sample_command(setpoint_milli: i64) -> ActuatorCommand {
    ActuatorCommand {
        actuator_id: VALID_ACTUATOR_ID.to_string(),
        channel: VALID_CHANNEL,
        kind: ActuatorCommandKind::SetTorque,
        setpoint_milli,
        duration_ms: 25,
    }
}

fn build_guard_and_issuer(
    now_ms: Arc<AtomicU64>,
) -> (
    Arc<StrictActuatorHilGuard<Arc<RecordingPhysicalActuatorBus>>>,
    Arc<RecordingPhysicalActuatorBus>,
    ActuatorCallTokenIssuer,
) {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let issuer = ActuatorCallTokenIssuer::new(TRUSTED_KEY_ID, signing_key);

    let mut trusted_issuers = BTreeMap::new();
    trusted_issuers.insert(issuer.key_id().to_string(), issuer.verifying_key());

    let bindings = vec![CheckAddressBinding {
        check_address: VALID_CHECK_ADDRESS.to_string(),
        actuator_id: VALID_ACTUATOR_ID.to_string(),
        channel: VALID_CHANNEL,
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
    }];

    let bus = Arc::new(RecordingPhysicalActuatorBus::default());
    let guard = StrictActuatorHilGuard::with_clock(
        trusted_issuers,
        bindings,
        Arc::clone(&bus),
        Arc::new(move || now_ms.load(Ordering::SeqCst)),
    )
    .expect("construir StrictActuatorHilGuard");

    (Arc::new(guard), bus, issuer)
}

fn send_ipc_frame_over_uds(socket_path: &Path, payload: &[u8]) -> ActuatorHilIpcResponse {
    let mut client = UnixStream::connect(socket_path).expect("conectar ao socket HIL/IPC");
    client
        .write_all(payload)
        .expect("escrever frame no socket HIL/IPC");
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("encerrar escrita do frame IPC");

    let mut response_bytes = Vec::new();
    client
        .read_to_end(&mut response_bytes)
        .expect("ler resposta do receptor HIL/IPC");

    serde_json::from_slice::<ActuatorHilIpcResponse>(&response_bytes)
        .expect("desserializar ActuatorHilIpcResponse")
}

/// Teste consumidor principal (`P4-R1` / `ADV-SA-01` — atuador físico `MT50apLf6HA`):
/// envia comandos reais via canal IPC (Unix Domain Socket) para o receptor HIL do atuador físico
/// provando rejeição *fail-closed* e zero acionamento físico quando:
/// 1. `call_token` está ausente (`BYPASS_ATTEMPT_DENIED`);
/// 2. `check_address` está ausente (`BYPASS_ATTEMPT_DENIED`);
/// 3. `call_token` é inválido (assinatura adulterada, chave não confiável, comando adulterado ou
///    `check_address` divergente -> `TARGET_AUTH_REJECTED`);
/// 4. Controle positivo não vacúo com `call_token` Ed25519 válido + `check_address` válido emite
///    exatamente 1 acionamento físico;
/// 5. Replay do mesmo `call_token` ou do mesmo `nonce` é bloqueado com `TARGET_AUTH_REJECTED` e
///    zero acionamento físico adicional.
#[test]
fn p4_r1_adv_sa_01_hil_ipc_rejects_missing_invalid_replayed_token_and_missing_check_address() {
    let now_ms = Arc::new(AtomicU64::new(BASE_TIME_MS));
    let (guard, bus, issuer) = build_guard_and_issuer(Arc::clone(&now_ms));

    let temp_dir = TempDir::new().expect("criar diretório temporário para socket IPC");
    let socket_path = temp_dir.path().join("mt50-actuator-hil.sock");
    let listener = UnixListener::bind(&socket_path).expect("abrir UnixListener HIL/IPC");

    let total_requests = 9usize;
    let server_guard = Arc::clone(&guard);
    let server_handle = thread::spawn(move || {
        for _ in 0..total_requests {
            let (mut stream, _) = listener
                .accept()
                .expect("aceitar conexão IPC do cliente HIL");
            serve_ipc_stream_once(server_guard.as_ref(), &mut stream)
                .expect("processar frame IPC no servidor HIL");
        }
    });

    let command = sample_command(1_250);

    // 1. Comando sem call_token -> BYPASS_ATTEMPT_DENIED e zero acionamento físico.
    let req_missing_token = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-missing-token".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: None,
        command: command.clone(),
    };
    let resp_missing_token = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_missing_token).expect("serializar req sem token"),
    );
    assert!(!resp_missing_token.accepted);
    assert_eq!(
        resp_missing_token.error_code.as_deref(),
        Some(BYPASS_ATTEMPT_DENIED)
    );
    assert!(resp_missing_token.receipt.is_none());
    assert_eq!(bus.emitted_count(), 0);

    // 2. Comando sem check_address -> BYPASS_ATTEMPT_DENIED e zero acionamento físico.
    let valid_token_for_missing_addr = issuer
        .issue_call_token(
            "tok-missing-addr-01",
            "nonce-missing-addr-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token");
    let req_missing_addr = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-missing-check-addr".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: None,
        call_token: Some(valid_token_for_missing_addr),
        command: command.clone(),
    };
    let resp_missing_addr = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_missing_addr).expect("serializar req sem check_address"),
    );
    assert!(!resp_missing_addr.accepted);
    assert_eq!(
        resp_missing_addr.error_code.as_deref(),
        Some(BYPASS_ATTEMPT_DENIED)
    );
    assert!(resp_missing_addr.receipt.is_none());
    assert_eq!(bus.emitted_count(), 0);

    // 3. call_token com assinatura Ed25519 adulterada -> TARGET_AUTH_REJECTED e zero acionamento.
    let mut forged_sig_token = issuer
        .issue_call_token(
            "tok-forged-sig-01",
            "nonce-forged-sig-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token base");
    let mut sig_bytes = hex::decode(&forged_sig_token.signature_hex).expect("hex da assinatura");
    sig_bytes[0] ^= 0xff;
    forged_sig_token.signature_hex = hex::encode(sig_bytes);

    let req_forged_sig = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-forged-sig".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(forged_sig_token),
        command: command.clone(),
    };
    let resp_forged_sig = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_forged_sig).expect("serializar req assinatura adulterada"),
    );
    assert!(!resp_forged_sig.accepted);
    assert_eq!(
        resp_forged_sig.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );
    assert_eq!(bus.emitted_count(), 0);

    // 4. call_token emitido por chave Ed25519 não confiável -> TARGET_AUTH_REJECTED e zero acionamento.
    let rogue_issuer =
        ActuatorCallTokenIssuer::new("rogue-untrusted-key", SigningKey::from_bytes(&[0x99u8; 32]));
    let rogue_token = rogue_issuer
        .issue_call_token(
            "tok-rogue-01",
            "nonce-rogue-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token não confiável");
    let req_rogue = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-rogue-key".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(rogue_token),
        command: command.clone(),
    };
    let resp_rogue = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_rogue).expect("serializar req chave não confiável"),
    );
    assert!(!resp_rogue.accepted);
    assert_eq!(resp_rogue.error_code.as_deref(), Some(TARGET_AUTH_REJECTED));
    assert_eq!(bus.emitted_count(), 0);

    // 5. Comando adulterado após assinatura do call_token (setpoint alterado) -> TARGET_AUTH_REJECTED.
    let token_for_original_cmd = issuer
        .issue_call_token(
            "tok-tampered-cmd-01",
            "nonce-tampered-cmd-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token para comando original");
    let req_tampered_cmd = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-tampered-cmd".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(token_for_original_cmd),
        command: sample_command(9_999),
    };
    let resp_tampered_cmd = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_tampered_cmd).expect("serializar req comando adulterado"),
    );
    assert!(!resp_tampered_cmd.accepted);
    assert_eq!(
        resp_tampered_cmd.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );
    assert_eq!(bus.emitted_count(), 0);

    // 6. check_address não autorizado / divergente -> TARGET_AUTH_REJECTED e zero acionamento.
    let token_wrong_addr = issuer
        .issue_call_token(
            "tok-wrong-addr-01",
            "nonce-wrong-addr-01",
            "hil://MT50apLf6HA/can9/unauthorized-joint",
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token com endereço não autorizado");
    let req_wrong_addr = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-wrong-addr".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some("hil://MT50apLf6HA/can9/unauthorized-joint".to_string()),
        call_token: Some(token_wrong_addr),
        command: command.clone(),
    };
    let resp_wrong_addr = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_wrong_addr).expect("serializar req endereço não autorizado"),
    );
    assert!(!resp_wrong_addr.accepted);
    assert_eq!(
        resp_wrong_addr.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );
    assert_eq!(bus.emitted_count(), 0);

    // 7. Controle positivo não vacúo: call_token Ed25519 válido + check_address válido -> 1 acionamento.
    let legitimate_token = issuer
        .issue_call_token(
            "tok-valid-01",
            "nonce-valid-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir call_token legítimo");
    let req_valid = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-valid-01".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(legitimate_token.clone()),
        command: command.clone(),
    };
    let resp_valid = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_valid).expect("serializar req válida"),
    );
    assert!(resp_valid.accepted);
    assert!(resp_valid.error_code.is_none());
    let receipt = resp_valid
        .receipt
        .expect("recibo obrigatório na atuação autorizada");
    assert_eq!(receipt.remediation_id, ACTUATOR_HIL_REMEDIATION_ID);
    assert_eq!(receipt.hardware_loop_id, ACTUATOR_HARDWARE_LOOP_ID);
    assert_eq!(receipt.token_id, "tok-valid-01");
    assert_eq!(receipt.check_address, VALID_CHECK_ADDRESS);
    assert_eq!(receipt.actuation_sequence, 1);
    assert_eq!(bus.emitted_count(), 1);
    assert_eq!(bus.emitted_commands(), vec![command.clone()]);

    // 8. Replay exato do mesmo call_token -> TARGET_AUTH_REJECTED e zero novo acionamento.
    let req_replay_same_token = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-replay-01".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(legitimate_token),
        command: command.clone(),
    };
    let resp_replay = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_replay_same_token).expect("serializar req de replay"),
    );
    assert!(!resp_replay.accepted);
    assert_eq!(
        resp_replay.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );
    assert!(resp_replay.receipt.is_none());
    assert_eq!(bus.emitted_count(), 1);

    // 9. Replay do mesmo nonce com novo token_id -> TARGET_AUTH_REJECTED e zero novo acionamento.
    let replayed_nonce_token = issuer
        .issue_call_token(
            "tok-valid-02-fresh-id",
            "nonce-valid-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token com nonce reutilizado");
    let req_replay_nonce = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-p4-r1-replay-nonce".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(replayed_nonce_token),
        command,
    };
    let resp_replay_nonce = send_ipc_frame_over_uds(
        &socket_path,
        &serde_json::to_vec(&req_replay_nonce).expect("serializar req de replay de nonce"),
    );
    assert!(!resp_replay_nonce.accepted);
    assert_eq!(
        resp_replay_nonce.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );
    assert_eq!(bus.emitted_count(), 1);

    server_handle.join().expect("finalizar servidor HIL/IPC");
}

#[test]
fn p4_r1_adv_sa_01_hil_ipc_rejects_expired_token_wrong_loop_and_malformed_frames() {
    let now_ms = Arc::new(AtomicU64::new(BASE_TIME_MS + 10_000));
    let (guard, bus, issuer) = build_guard_and_issuer(Arc::clone(&now_ms));
    let command = sample_command(500);

    // 1. Token expirado -> TARGET_AUTH_REJECTED e zero acionamento.
    let expired_token = issuer
        .issue_call_token(
            "tok-expired-01",
            "nonce-expired-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 5_000,
        )
        .expect("emitir token expirado");
    let expired_req = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-expired-01".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(expired_token),
        command: command.clone(),
    };
    let err = guard
        .receive_actuation_request(&expired_req)
        .expect_err("token expirado deve falhar fechado");
    assert_eq!(err.code(), TARGET_AUTH_REJECTED);
    assert!(matches!(
        err,
        ActuatorHilGuardError::ExpiredCallToken { .. }
    ));
    assert_eq!(bus.emitted_count(), 0);

    // 2. hardware_loop_id divergente de MT50apLf6HA -> TARGET_AUTH_REJECTED e zero acionamento.
    let fresh_token = issuer
        .issue_call_token(
            "tok-wrong-loop-01",
            "nonce-wrong-loop-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS + 10_000,
            BASE_TIME_MS + 20_000,
        )
        .expect("emitir token");
    let wrong_loop_req = ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-wrong-loop".to_string(),
        hardware_loop_id: "OTHER_LOOP_999".to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(fresh_token),
        command,
    };
    let err = guard
        .receive_actuation_request(&wrong_loop_req)
        .expect_err("hardware_loop_id inválido deve falhar fechado");
    assert_eq!(err.code(), TARGET_AUTH_REJECTED);
    assert_eq!(bus.emitted_count(), 0);

    // 3. Frames IPC brutos malformados / vazios / acima do limite / com float ou campo desconhecido.
    let empty_resp = guard.receive_ipc_frame_bytes(b"");
    assert!(!empty_resp.accepted);
    assert_eq!(empty_resp.error_code.as_deref(), Some(TARGET_AUTH_REJECTED));

    let oversized = vec![b' '; ACTUATOR_IPC_MAX_FRAME_BYTES + 1];
    let oversized_resp = guard.receive_ipc_frame_bytes(&oversized);
    assert!(!oversized_resp.accepted);
    assert_eq!(
        oversized_resp.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );

    let unknown_field_frame = br#"{"schema_version":"arkhe.hil.actuator.ipc.v1","request_id":"req-unk","hardware_loop_id":"MT50apLf6HA","extra_bypass":true,"command":{"actuator_id":"actuator-mt50-joint-01","channel":3,"kind":"SET_TORQUE","setpoint_milli":100,"duration_ms":10}}"#;
    let unknown_resp = guard.receive_ipc_frame_bytes(unknown_field_frame);
    assert!(!unknown_resp.accepted);
    assert_eq!(
        unknown_resp.error_code.as_deref(),
        Some(TARGET_AUTH_REJECTED)
    );

    assert_eq!(bus.emitted_count(), 0);
}

#[test]
fn p4_r1_adv_sa_01_hil_ipc_concurrent_replay_allows_single_physical_actuation_only() {
    let now_ms = Arc::new(AtomicU64::new(BASE_TIME_MS));
    let (guard, bus, issuer) = build_guard_and_issuer(Arc::clone(&now_ms));
    let command = sample_command(750);

    let token = issuer
        .issue_call_token(
            "tok-concurrent-01",
            "nonce-concurrent-01",
            VALID_CHECK_ADDRESS,
            &command,
            BASE_TIME_MS,
            BASE_TIME_MS + 10_000,
        )
        .expect("emitir call_token para corrida concorrente");

    let request = Arc::new(ActuatorHilIpcRequest {
        schema_version: ACTUATOR_HIL_CONTRACT_SCHEMA_V1.to_string(),
        request_id: "req-concurrent-replay".to_string(),
        hardware_loop_id: ACTUATOR_HARDWARE_LOOP_ID.to_string(),
        check_address: Some(VALID_CHECK_ADDRESS.to_string()),
        call_token: Some(token),
        command,
    });

    let workers = 8usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let g = Arc::clone(&guard);
        let req = Arc::clone(&request);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            g.receive_actuation_request(&req)
        }));
    }

    let mut accepted = 0usize;
    let mut rejected_replay = 0usize;
    for handle in handles {
        match handle.join().expect("thread de replay concorrente") {
            Ok(_) => accepted += 1,
            Err(err) => {
                assert_eq!(err.code(), TARGET_AUTH_REJECTED);
                assert!(matches!(
                    err,
                    ActuatorHilGuardError::ReplayedCallToken { .. }
                ));
                rejected_replay += 1;
            }
        }
    }

    assert_eq!(accepted, 1, "exatamente uma thread pode consumir o token");
    assert_eq!(rejected_replay, workers - 1);
    assert_eq!(
        bus.emitted_count(),
        1,
        "barramento físico só pode ser acionado uma única vez sob replay concorrente"
    );
}
