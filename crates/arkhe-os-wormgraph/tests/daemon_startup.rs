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
        .env("ARKHE_WORMGRAPH_HEALTH_ADDR", "127.0.0.1:0")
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
        .env("ARKHE_WORMGRAPH_HEALTH_ADDR", "127.0.0.1:0")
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
        .env("ARKHE_WORMGRAPH_HEALTH_ADDR", "127.0.0.1:0")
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
        .env("ARKHE_WORMGRAPH_HEALTH_ADDR", "127.0.0.1:0")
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
async fn arkhe_wormgraph_allows_concurrent_core_telemetry_reads() {
    use arkhe_os_core::http::{build_router, serve, RuntimeProbeState};
    use arkhe_os_core::status::{BudgetDto, NodeTelemetry};
    use arkhe_os_core::test_support::{get_telemetry_json, probe_state_with_test_token};
    use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog, WRITER_LOCK_FILE_NAME};
    use arkhe_os_wormgraph::WormGraph;
    use tokio::net::TcpListener;

    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph");

    let payloads = [
        b"evento-persistido-0".as_slice(),
        b"evento-persistido-1".as_slice(),
        b"evento-persistido-2".as_slice(),
    ];

    // Semeia registros persistidos no WAL antes de iniciar o daemon arkhe-wormgraph.
    {
        let mut wal = WriteAheadLog::open(WalConfig {
            dir: data_dir.clone(),
            ..WalConfig::default()
        })
        .expect("falha ao semear WAL");
        for payload in payloads {
            wal.append(payload).expect("falha ao gravar entrada no WAL");
        }
    }

    // Calcula o record_hash esperado da cabeça exatamente como arkhe-wormgraph reidrata.
    let mut expected_graph = WormGraph::new();
    let mut expected_head_hash = String::new();
    for (idx, payload) in payloads.iter().enumerate() {
        let hash = expected_graph
            .append(idx as u64, payload.to_vec(), 0)
            .await
            .expect("falha ao calcular record_hash esperado");
        expected_head_hash = hex::encode(hash.0);
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .env("ARKHE_WORMGRAPH_HEALTH_ADDR", "127.0.0.1:0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-wormgraph");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut child_guard = ChildGuard(Some(child));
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
        data_dir.join(WRITER_LOCK_FILE_NAME).is_file(),
        "arquivo de lock de escritor {} não foi criado",
        WRITER_LOCK_FILE_NAME
    );

    // 1. Fail-closed (503) quando o token de telemetria não está configurado.
    let unconfigured_telemetry =
        NodeTelemetry::new(Some(data_dir.clone()), BudgetDto::unconfigured());
    let unconfigured_state = RuntimeProbeState::new(true).with_telemetry(unconfigured_telemetry);
    let unconfigured_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("falha ao vincular TcpListener sem token");
    let unconfigured_addr = unconfigured_listener
        .local_addr()
        .expect("local_addr ausente");
    let unconfigured_app = build_router(unconfigured_state);
    let unconfigured_server = tokio::spawn(async move {
        let _ = serve(unconfigured_listener, unconfigured_app).await;
    });

    let (unconfigured_status, unconfigured_body) =
        get_telemetry_json(unconfigured_addr, "/v1/wormgraph/events?limit=10", None).await;
    assert_eq!(
        unconfigured_status, 503,
        "sem ARKHE_OS_TELEMETRY_TOKEN o endpoint deve falhar fechado com HTTP 503: {unconfigured_body}"
    );
    assert_eq!(unconfigured_body["error"], "TELEMETRY_AUTH_UNCONFIGURED");
    unconfigured_server.abort();

    // 2. Serve o roteador HTTP do arkhe-os-core autenticado apontando para o mesmo diretório
    // enquanto arkhe-wormgraph permanece ativo.
    let telemetry = NodeTelemetry::new(Some(data_dir.clone()), BudgetDto::unconfigured());
    let (probe_state, token) = probe_state_with_test_token(telemetry);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("falha ao vincular TcpListener");
    let addr = listener.local_addr().expect("local_addr ausente");
    let app = build_router(probe_state);
    let server = tokio::spawn(async move {
        let _ = serve(listener, app).await;
    });

    // Asserções negativas 401: ausência de Bearer ou token inválido devem ser rejeitados.
    let (missing_status, missing_body) =
        get_telemetry_json(addr, "/v1/wormgraph/events?limit=10", None).await;
    assert_eq!(missing_status, 401);
    assert_eq!(missing_body["error"], "AUTH_REQUIRED");

    let (wrong_status, wrong_body) = get_telemetry_json(
        addr,
        "/status",
        Some("wrong-telemetry-bearer-token-32-bytes-minimum"),
    )
    .await;
    assert_eq!(wrong_status, 401);
    assert_eq!(wrong_body["error"], "AUTH_REQUIRED");

    let (ev_status, ev_body) =
        get_telemetry_json(addr, "/v1/wormgraph/events?limit=10", Some(token)).await;
    assert_eq!(ev_status, 200);
    assert_eq!(
        ev_body["total"], 3,
        "arkhe-os-core deve ler todos os eventos persistidos em vez do boot_event efêmero: {ev_body}"
    );
    let events = ev_body["events"]
        .as_array()
        .expect("campo events deve ser array");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["sequence"], 2);
    assert_eq!(events[0]["record_hash"], expected_head_hash);

    let (st_status, st_body) = get_telemetry_json(addr, "/status", Some(token)).await;
    assert_eq!(st_status, 200);
    let wg_comp = st_body
        .as_array()
        .expect("/status deve retornar lista de componentes")
        .iter()
        .find(|c| c["name"] == "wormgraph")
        .expect("componente wormgraph ausente em /status");
    assert_eq!(wg_comp["state"], "VERIFIED");
    assert_eq!(wg_comp["record_hash"], expected_head_hash);

    let (inv_status, inv_body) = get_telemetry_json(addr, "/v1/invariants", Some(token)).await;
    assert_eq!(inv_status, 200);
    let inv_os_02 = inv_body
        .as_array()
        .expect("/v1/invariants deve retornar lista")
        .iter()
        .find(|i| i["id"] == "INV-OS-02")
        .expect("INV-OS-02 ausente em /v1/invariants");
    assert_eq!(inv_os_02["status"], "VERIFIED");

    server.abort();

    let mut running = child_guard.0.take().expect("processo filho ausente");
    let kill_status = Command::new("kill")
        .args(["-TERM", &running.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let exit_status = running
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-wormgraph");
    assert!(
        exit_status.success(),
        "arkhe-wormgraph não encerrou com código 0 após SIGTERM: {exit_status:?}"
    );
}
