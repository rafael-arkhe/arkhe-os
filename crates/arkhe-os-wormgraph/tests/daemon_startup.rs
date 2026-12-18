use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn arkhe_wormgraph_initializes_data_dir_and_exits_cleanly_on_sigterm() {
    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph");

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-wormgraph");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..20 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }

    assert!(ready, "arkhe-wormgraph não sinalizou inicialização");
    assert!(
        data_dir.is_dir(),
        "diretório de dados do wormgraph não foi criado"
    );
    assert!(
        data_dir
            .join(arkhe_os_wormgraph::wal::DB_FILE_NAME)
            .is_file(),
        "banco SQLite WAL não foi criado em {}",
        data_dir.display()
    );

    // Uma segunda instância apontando para o mesmo diretório deve falhar imediatamente.
    let second = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .output()
        .expect("falha ao executar segunda instância de arkhe-wormgraph");
    assert!(
        !second.status.success(),
        "segunda instância concorrente de arkhe-wormgraph deveria falhar pelo bloqueio exclusivo"
    );

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-wormgraph");
    assert!(
        status.success(),
        "arkhe-wormgraph não encerrou com código 0 após SIGTERM: {status:?}"
    );
}

#[cfg(unix)]
#[test]
fn arkhe_wormgraph_rejects_second_instance_on_same_data_dir() {
    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph");

    let mut first = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar primeira instância do arkhe-wormgraph");

    let stdout = first.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..20 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }
    assert!(ready, "primeira instância não sinalizou inicialização");

    let second = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .output()
        .expect("falha ao iniciar segunda instância do arkhe-wormgraph");

    assert!(
        !second.status.success(),
        "segunda instância deveria falhar pelo bloqueio exclusivo do WAL SQLite"
    );

    let kill_status = Command::new("kill")
        .args(["-TERM", &first.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = first
        .wait()
        .expect("falha ao aguardar encerramento da primeira instância");
    assert!(status.success());
}

#[cfg(unix)]
#[tokio::test]
async fn arkhe_core_reads_wormgraph_snapshot_over_uds_while_daemon_holds_exclusive_lock() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use arkhe_os_core::http::{build_router, RuntimeProbeState};
    use arkhe_os_core::status::NodeTelemetry;
    use arkhe_os_core::wormgraph_client::WORMGRAPH_SOCKET_ENV;
    use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog};
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph");
    let socket_path = tmp.path().join("wormgraph-live.sock");

    // Pré-popula registros reais no WAL para que o daemon os reidrate e indexe com BLAKE3.
    {
        let mut wal = WriteAheadLog::open(WalConfig {
            dir: data_dir.clone(),
            ..WalConfig::default()
        })
        .expect("falha ao abrir WAL inicial");
        wal.append(b"evidencia-persistida-0")
            .expect("falha ao gravar registro 0");
        wal.append(b"evidencia-persistida-1")
            .expect("falha ao gravar registro 1");
        wal.append(b"evidencia-persistida-2")
            .expect("falha ao gravar registro 2");
    }

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .env(WORMGRAPH_SOCKET_ENV, &socket_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-wormgraph");

    let stdout = daemon.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    for _ in 0..20 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }
    assert!(ready, "arkhe-wormgraph não sinalizou inicialização");

    // Verifica que o socket Unix foi criado com permissão 0660.
    assert!(
        socket_path.exists(),
        "socket Unix não foi criado em {}",
        socket_path.display()
    );
    let mode = std::fs::metadata(&socket_path)
        .expect("falha ao ler metadados do socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "permissão do socket Unix deve ser 0660");

    // Confirma que o daemon mantém PRAGMA locking_mode = EXCLUSIVE durante toda a execução.
    let contender = WriteAheadLog::open(WalConfig {
        dir: data_dir.clone(),
        ..WalConfig::default()
    });
    assert!(
        contender.is_err(),
        "arkhe-wormgraph deve manter PRAGMA locking_mode = EXCLUSIVE enquanto serve UDS"
    );

    // Outra instância em diretório diferente apontando para o mesmo socket ativo deve falhar.
    let other_dir = tmp.path().join("wormgraph-other");
    let socket_conflict = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &other_dir)
        .env(WORMGRAPH_SOCKET_ENV, &socket_path)
        .output()
        .expect("falha ao iniciar segunda instância com socket compartilhado");
    assert!(
        !socket_conflict.status.success(),
        "arkhe-wormgraph não deve sobrescrever socket ativo de outro daemon"
    );

    // Conecta arkhe_os_core::http::build_router ao socket UDS do daemon em execução.
    let socket_timeout = Duration::from_millis(250);
    let telemetry =
        NodeTelemetry::default().with_wormgraph_socket_timeout(socket_path.clone(), socket_timeout);
    let app = build_router(RuntimeProbeState::new(true).with_telemetry(telemetry));

    async fn call_json(app: &axum::Router, uri: &str) -> (u16, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .expect("falha na chamada HTTP ao router");
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).expect("resposta JSON inválida");
        (status, json)
    }

    let (ev_status, ev_body) = call_json(&app, "/v1/wormgraph/events?limit=10").await;
    assert_eq!(ev_status, 200);
    assert_eq!(ev_body["total"], 3);
    let events = ev_body["events"].as_array().expect("lista de eventos");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["sequence"], 2);
    assert_eq!(events[1]["sequence"], 1);
    assert_eq!(events[2]["sequence"], 0);
    let head_hash = events[0]["record_hash"]
        .as_str()
        .expect("record_hash real do head esperado")
        .to_string();
    assert_eq!(head_hash.len(), 64);

    let (st_status, st_body) = call_json(&app, "/status").await;
    assert_eq!(st_status, 200);
    let wg_comp = st_body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "wormgraph")
        .expect("componente wormgraph ausente");
    assert_eq!(wg_comp["state"], "VERIFIED");
    assert_eq!(wg_comp["record_hash"], head_hash);

    let (inv_status, inv_body) = call_json(&app, "/v1/invariants").await;
    assert_eq!(inv_status, 200);
    let inv2 = inv_body
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "INV-OS-02")
        .expect("invariante INV-OS-02 ausente");
    assert_eq!(inv2["status"], "VERIFIED");

    // Encerra o daemon com SIGTERM e valida limpeza do arquivo de socket.
    let kill_status = Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success());
    let exit_status = daemon
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-wormgraph");
    assert!(
        exit_status.success(),
        "arkhe-wormgraph não encerrou com código 0 após SIGTERM: {exit_status:?}"
    );
    assert!(
        !socket_path.exists(),
        "arquivo de socket Unix deveria ter sido removido no SIGTERM"
    );

    // Após o daemon parar, arkhe-os-core deve falhar fechado dentro do timeout e incrementar métrica.
    let started = Instant::now();
    let (down_st_status, down_st_body) = call_json(&app, "/status").await;
    let (down_inv_status, down_inv_body) = call_json(&app, "/v1/invariants").await;
    let (down_ev_status, down_ev_body) = call_json(&app, "/v1/wormgraph/events?limit=10").await;
    assert!(
        started.elapsed() <= socket_timeout,
        "falha fechada UDS demorou mais que o timeout configurado: {:?}",
        started.elapsed()
    );

    assert_eq!(down_st_status, 200);
    let wg_down = down_st_body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "wormgraph")
        .expect("componente wormgraph ausente");
    assert_eq!(wg_down["state"], "UNAVAILABLE");
    assert!(wg_down.get("record_hash").is_none());

    assert_eq!(down_inv_status, 200);
    let inv2_down = down_inv_body
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "INV-OS-02")
        .expect("invariante INV-OS-02 ausente");
    assert_eq!(inv2_down["status"], "FAILED");

    assert_eq!(down_ev_status, 200);
    assert_eq!(down_ev_body["total"], 0);
    assert!(down_ev_body["events"].as_array().unwrap().is_empty());

    let metrics = arkhe_observability::render_metrics();
    assert!(
        metrics.contains("arkhe_wormgraph_telemetry_read_errors_total"),
        "métrica arkhe_wormgraph_telemetry_read_errors_total não foi incrementada:\n{metrics}"
    );
}
