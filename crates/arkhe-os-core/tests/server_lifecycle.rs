use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
fn init_wormgraph_db(ledger_dir: &Path) {
    let conn = rusqlite::Connection::open(ledger_dir.join("wormgraph.db"))
        .expect("falha ao inicializar wormgraph.db temporário");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS events (
             sequence INTEGER PRIMARY KEY,
             kind INTEGER NOT NULL,
             timestamp_ns INTEGER NOT NULL,
             cid TEXT NOT NULL UNIQUE,
             record_hash BLOB NOT NULL,
             payload_hash BLOB NOT NULL
         );",
    )
    .expect("falha ao criar tabela events em wormgraph.db temporário");
}

#[cfg(unix)]
#[test]
fn arkhe_os_serves_health_and_exits_cleanly_on_sigterm() {
    let ledger_dir =
        std::env::temp_dir().join(format!("arkhe-os-lifecycle-ledger-{}", std::process::id()));
    std::fs::create_dir_all(&ledger_dir).expect("falha ao criar diretório temporário de ledger");
    init_wormgraph_db(&ledger_dir);

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-os"))
        .env("ARKHE_OS_ADDR", "127.0.0.1:0")
        .env("ARKHE_OS_TELEMETRY_ADDR", "127.0.0.1:0")
        .env("ARKHE_LEDGER_DIR", &ledger_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-os");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut bound_addr = None;

    for _ in 0..10 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if let Some(idx) = line.find("127.0.0.1:") {
            let candidate: String = line[idx..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ':')
                .collect();
            bound_addr = Some(candidate);
            break;
        }
    }

    let addr = bound_addr.expect("arkhe-os não imprimiu endereço vinculado");

    let probe_status = Command::new(env!("CARGO_BIN_EXE_arkhe-os"))
        .arg("--probe-readyz")
        .env("ARKHE_OS_ADDR", &addr)
        .status()
        .expect("falha ao executar --probe-readyz");
    assert!(
        probe_status.success(),
        "arkhe-os --probe-readyz falhou contra instância saudável: {probe_status:?}"
    );

    let mut stream = TcpStream::connect(&addr).expect("falha ao conectar ao arkhe-os");
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("falha ao enviar requisição /health");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("falha ao ler resposta /health");
    assert!(
        response.contains("200 OK") && response.ends_with("OK"),
        "resposta inesperada de /health: {response:?}"
    );

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-os");
    assert!(
        status.success(),
        "arkhe-os não encerrou com código 0 após SIGTERM: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&ledger_dir);
}

#[test]
fn arkhe_os_exits_nonzero_without_panicking_on_bind_conflict() {
    let occupied = TcpListener::bind("127.0.0.1:0").expect("falha ao reservar porta");
    let addr = occupied.local_addr().expect("endereço local");

    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-os"))
        .env("ARKHE_OS_ADDR", addr.to_string())
        .output()
        .expect("falha ao executar arkhe-os");

    assert!(
        !output.status.success(),
        "arkhe-os deveria falhar ao tentar vincular porta já ocupada"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "arkhe-os não deve entrar em pânico ao falhar no bind: {stderr}"
    );
    assert!(
        stderr.contains("arkhe-os: erro:"),
        "erro estruturado esperado em stderr: {stderr}"
    );
}

fn http_get_raw(addr: &str, path: &str, bearer_token: Option<&str>) -> String {
    let mut stream = TcpStream::connect(addr).expect("falha ao conectar ao arkhe-os");
    let auth_header = bearer_token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth_header}Connection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .expect("falha ao enviar requisição HTTP");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("falha ao ler resposta HTTP");
    response
}

#[cfg(unix)]
#[test]
fn arkhe_os_isolates_probes_from_loopback_telemetry_and_shuts_down_both_on_sigterm() {
    const TELEMETRY_TOKEN: &str = "arkhe-os-lifecycle-split-bearer-token-32-bytes-min";

    let ledger_dir = std::env::temp_dir().join(format!(
        "arkhe-os-lifecycle-split-ledger-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&ledger_dir).expect("falha ao criar diretório temporário de ledger");
    init_wormgraph_db(&ledger_dir);

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-os"))
        .env("ARKHE_OS_ADDR", "127.0.0.1:0")
        .env("ARKHE_OS_TELEMETRY_ADDR", "127.0.0.1:0")
        .env("ARKHE_OS_TELEMETRY_TOKEN", TELEMETRY_TOKEN)
        .env("ARKHE_LEDGER_DIR", &ledger_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-os");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut addrs = Vec::new();

    for _ in 0..20 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if let Some(idx) = line.find("127.0.0.1:") {
            let candidate: String = line[idx..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ':')
                .collect();
            if !addrs.contains(&candidate) {
                addrs.push(candidate);
            }
            if addrs.len() == 2 {
                break;
            }
        }
    }

    assert_eq!(
        addrs.len(),
        2,
        "arkhe-os deve registrar os endereços dos listeners de sondas e de telemetria"
    );
    let probe_addr = &addrs[0];
    let telemetry_addr = &addrs[1];
    assert_ne!(probe_addr, telemetry_addr);

    assert!(http_get_raw(probe_addr, "/health", None).starts_with("HTTP/1.1 200"));
    assert!(http_get_raw(probe_addr, "/healthz", None).starts_with("HTTP/1.1 200"));
    assert!(http_get_raw(probe_addr, "/readyz", None).starts_with("HTTP/1.1 200"));
    for blocked in [
        "/status",
        "/v1/budget",
        "/v1/wormgraph/events",
        "/v1/invariants",
        "/metrics",
    ] {
        let resp = http_get_raw(probe_addr, blocked, Some(TELEMETRY_TOKEN));
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "listener de sondas deve retornar 404 para {blocked}, recebido: {resp:?}"
        );
    }

    for allowed in [
        "/status",
        "/v1/budget",
        "/v1/wormgraph/events",
        "/v1/invariants",
        "/metrics",
    ] {
        let unauth = http_get_raw(telemetry_addr, allowed, None);
        assert!(
            unauth.starts_with("HTTP/1.1 401"),
            "listener de telemetria loopback deve retornar 401 sem Bearer para {allowed}, recebido: {unauth:?}"
        );
        let resp = http_get_raw(telemetry_addr, allowed, Some(TELEMETRY_TOKEN));
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "listener de telemetria loopback deve retornar 200 com Bearer para {allowed}, recebido: {resp:?}"
        );
    }

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-os");
    assert!(
        status.success(),
        "arkhe-os não encerrou com código 0 após SIGTERM: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&ledger_dir);
}

#[test]
fn arkhe_os_rejects_non_loopback_telemetry_addr_at_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-os"))
        .env("ARKHE_OS_ADDR", "127.0.0.1:0")
        .env("ARKHE_OS_TELEMETRY_ADDR", "0.0.0.0:8081")
        .output()
        .expect("falha ao executar arkhe-os");

    assert!(
        !output.status.success(),
        "arkhe-os deve falhar ao iniciar com ARKHE_OS_TELEMETRY_ADDR não loopback"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "arkhe-os não deve entrar em pânico ao rejeitar endereço de telemetria: {stderr}"
    );
    assert!(
        stderr.contains("arkhe-os: erro:") && stderr.contains("loopback"),
        "erro estruturado de loopback esperado em stderr: {stderr}"
    );
}
